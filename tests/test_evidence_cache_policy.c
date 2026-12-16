/* Exercise the production signed-policy owner against a loopback TLS fixture.
 * No endpoint service, collector or installed configuration is needed. */
#include "../src/core/agent.c"
#include <assert.h>

static void snapshot(const EdrAgent *agent, unsigned pull) {
  EdrConfig persisted = {0};
  EdrEvidenceCachePolicyReceipt receipt = edr_local_evidence_cache_policy_receipt();
  const EdrEvidenceCachePolicy *p = &receipt.policy;
  assert(edr_config_load(agent->config_path, &persisted) == EDR_OK);
  assert(!memcmp(&persisted.evidence_cache, p, sizeof(*p)));
  assert(!memcmp(&agent->cfg.evidence_cache, p, sizeof(*p)));
  assert(edr_evidence_cache_history_valid(receipt.ordinary_history));
  printf("{\"pull\":%u,\"configured\":%s,\"include_runtime_writes\":%s,"
         "\"include_system_dll\":%s,\"ordinary_dedup\":%s,"
         "\"file_write_coalesce_ms\":%u,\"ordinary_history\":\"%s\"}\n",
         pull, p->configured ? "true" : "false", p->include_runtime_writes ? "true" : "false",
         p->include_system_dll ? "true" : "false", p->ordinary_dedup ? "true" : "false",
         (unsigned)p->file_write_coalesce_ms, receipt.ordinary_history);
  edr_config_free_heap(&persisted);
}

int main(int argc, char **argv) {
  const char prefix[] = "https://127.0.0.1:";
  char expected_url[256];
  const char *url = getenv("EDR_REMOTE_CONFIG_URL");
  if (argc != 8 || strncmp(argv[1], prefix, sizeof(prefix) - 1u)) return 2;
  const char *port = argv[1] + sizeof(prefix) - 1u;
  const size_t len = strspn(port, "0123456789");
  if (!len || len > 5u || strcmp(port + len, "/api/v1")) return 2;
  snprintf(expected_url, sizeof(expected_url), "%s/agent/runtime-policy.toml", argv[1]);
  if (url && url[0] && strcmp(url, expected_url)) return 2;
  unsigned pulls = (unsigned)strtoul(argv[7], NULL, 10);
  if (pulls > 24u) return 2;
  EdrAgent *agent = edr_agent_create();
  assert(agent);
  agent->config_path = EDR_AGENT_STRDUP(argv[6]);
  assert(agent->config_path && edr_config_load(agent->config_path, &agent->cfg) == EDR_OK);
  agent->cfg.platform.relay_url[0] = '\0';
  snprintf(agent->cfg.platform.rest_base_url, sizeof(agent->cfg.platform.rest_base_url), "%s", argv[1]);
  snprintf(agent->cfg.offline.queue_db_path, sizeof(agent->cfg.offline.queue_db_path), "%s", argv[5]);
  edr_ingest_http_configure(argv[1], agent->cfg.agent.tenant_id, "", "",
      agent->cfg.agent.endpoint_id, EDR_AGENT_VERSION_STRING, argv[2], argv[3], argv[4],
      "pem", "", "", "direct", "", "");
  edr_resource_init(&agent->cfg);
  edr_local_evidence_cache_apply_policy(&agent->cfg.evidence_cache);
  snapshot(agent, 0u);
  uint64_t last_remote = 0;
  for (unsigned pull = 1u; pull <= pulls; ++pull) {
    agent->maintenance_schedule[0].interval_s = 60u;
    agent->maintenance_schedule[0].next_ns = 1u;
    edr_agent_poll_remote_config(agent, &last_remote, NULL);
    snapshot(agent, pull);
  }
  edr_resource_shutdown();
  edr_config_free_heap(&agent->cfg);
  free(agent->config_path);
  free(agent->cached_remote_body);
  free(agent);
  return 0;
}
