/* Embed the production health owner as in test_conditional_policy. Synthetic
 * configuration only. Never start collectors, issue a command or open a socket. */
#include "../src/core/agent.c"
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#if defined(__linux__) && defined(EDR_HAVE_CURL_HTTP2)
#include <curl/curl.h>
#endif
#include "cJSON.h"
#include "edr/egress_request_policy.h"

static void transport(const char *url, const char *tenant, const char *endpoint,
                      const char *bearer, int mtls, int signer) {
  edr_ingest_http_configure(url, tenant, "", bearer, endpoint, "test",
      "", mtls ? "fixture.pem" : "", mtls ? "fixture.key" : "", "pem",
      "", "", "direct", "", "");
  EdrRequestSigningConfig request = {0};
  request.enabled = signer != 0;
  snprintf(request.key_id, sizeof(request.key_id), "fixture");
  if (signer == 1) memset(request.secret, 'a', 64);
  if (signer == 2) snprintf(request.secret, sizeof(request.secret), "%%%s", "!");
  edr_ingest_http_configure_request_signing(&request);
}

static void check_report(EdrAgent *agent, const char *expected, int policy, int signed_request) {
  EdrIngestHttpRuntime rt = {0};
  edr_ingest_http_get_runtime(&rt);
  char manifest[16384], report[18000], reason[128];
  assert(edr_agent_capability_manifest_json(agent, &rt, NULL, manifest, sizeof(manifest)) == 0);
  snprintf(report, sizeof(report), "{\"endpoint_id\":\"ep\",\"agent_version\":\"test\","
      "\"policy_version\":\"test\",\"engine_health\":{\"capability_manifest\":%s}}", manifest);
  char *wire = edr_egress_health_project(report, reason, sizeof(reason));
  assert(wire && !strstr(wire, "fixture.key") && !strstr(wire, "fixture.pem"));
  cJSON *root = cJSON_Parse(wire);
  cJSON *caps = cJSON_GetObjectItem(cJSON_GetObjectItem(root,"engine_health"),"capability_manifest");
  cJSON *upload = cJSON_GetObjectItem(cJSON_GetObjectItem(caps,"features"),"artifact_upload");
  cJSON *commands = cJSON_GetObjectItem(caps,"commands");
  cJSON *status = cJSON_GetObjectItem(upload, "runtime_status");
  assert(cJSON_IsString(status));
  fprintf(stderr, "upload=%s expected=%s\n", status->valuestring, expected);
  assert(!strcmp(status->valuestring, expected));
  assert(cJSON_IsTrue(cJSON_GetObjectItem(upload,"build_supported")));
  assert(cJSON_IsBool(cJSON_GetObjectItem(upload,"policy_enabled")));
  assert(cJSON_IsTrue(cJSON_GetObjectItem(upload,"policy_enabled")) == policy);
  assert(cJSON_IsBool(cJSON_GetObjectItem(upload,"request_signing_configured")));
  assert(cJSON_IsTrue(cJSON_GetObjectItem(upload,"request_signing_configured")) == signed_request);
  assert(cJSON_IsTrue(cJSON_GetObjectItem(cJSON_GetObjectItem(commands,"targeted_forensic_file"),"artifact_upload_required")));
  assert(cJSON_IsTrue(cJSON_GetObjectItem(cJSON_GetObjectItem(commands,"memory_dump"),"artifact_upload_required")));
  assert(cJSON_IsFalse(cJSON_GetObjectItem(cJSON_GetObjectItem(commands,"targeted_forensic"),"policy_enabled")));
  assert(cJSON_IsTrue(cJSON_GetObjectItem(cJSON_GetObjectItem(commands,"targeted_forensic_file"),"policy_enabled")) ==
         agent->cfg.command.allow_dangerous);
  cJSON_Delete(root);
  free(wire);
}

int main(void) {
  EdrAgent *agent = edr_agent_create();
  assert(agent);
  edr_command_bind_config(&agent->cfg);
  const char *base = "https://localhost/api/v1";
#ifdef _WIN32
  _putenv_s("EDR_FORENSIC_COLLECTOR","0");
  _putenv_s("EDR_FORENSIC_COPY_PATHS","0");
#else
  setenv("EDR_FORENSIC_COLLECTOR","0",1);
  setenv("EDR_FORENSIC_COPY_PATHS","0",1);
#endif
  agent->cfg.command.allow_dangerous = true;
  snprintf(agent->cfg.command.signing_public_key_path, sizeof(agent->cfg.command.signing_public_key_path), "fixture-signing.pub");
  transport(base, "tenant", "ep", "fixture", 1, 1);
  check_report(agent, "idle", 1, 1);
  edr_ingest_http_configure_transport_options(1, 1, 0, 0, 0, "protobuf", "none");
  EdrIngestHttpRuntime rt = {0};
  edr_ingest_http_get_runtime(&rt);
  assert(rt.http2_required);
#if defined(__linux__) && defined(EDR_HAVE_CURL_HTTP2)
  const curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
  if (rt.http2_enabled && info && info->version_num >= 0x075000 &&
      LIBCURL_VERSION_NUM >= 0x075000 && info->ssl_version && !strncmp(info->ssl_version, "OpenSSL/", 8))
    check_report(agent, "idle", 1, 1);
#endif
  if (!rt.http2_enabled) check_report(agent, "unavailable", 1, 1);
  edr_ingest_http_configure_transport_options(0, 0, 0, 0, 0, "protobuf", "none");
  agent->cfg.command.allow_dangerous = false;
  check_report(agent, "disabled", 0, 1);
  agent->cfg.command.allow_dangerous = true;
  agent->cfg.command.signing_public_key_path[0] = 0;
  check_report(agent, "unavailable", 1, 1);
  snprintf(agent->cfg.command.signing_public_key_path, sizeof(agent->cfg.command.signing_public_key_path), "fixture-signing.pub");
  transport(base, "tenant", "ep", "fixture", 1, 0);
  check_report(agent, "unavailable", 1, 0);
  transport(base, "tenant", "ep", "fixture", 1, 2);
  check_report(agent, "unavailable", 1, 0);
  transport(base, "tenant", "ep", "fixture", 0, 1);
  check_report(agent, "unavailable", 1, 1);
  transport("http://localhost/api/v1", "tenant", "ep", "fixture", 1, 1);
  check_report(agent, "unavailable", 1, 1);
  transport(base, "", "ep", "fixture", 1, 1);
  check_report(agent, "unavailable", 1, 1);
  transport(base, "tenant", "", "fixture", 1, 1);
  check_report(agent, "unavailable", 1, 1);
  transport(base, "tenant", "ep", "", 1, 1);
  check_report(agent, "unavailable", 1, 1);
  transport(base, "tenant", "ep", "fixture", 1, 1);
  check_report(agent, "idle", 1, 1);
  edr_command_bind_config(NULL);
  free(agent); /* Not initialized. No service or engine resources. */
  return 0;
}
