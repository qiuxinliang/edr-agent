#include "edr/egress_request_policy.h"
#include "edr/validation_trace.h"
#include "edr/agent.h"

#include "edr/adaptive_collection.h"
#include "edr/alert_governor.h"
#include "edr/ave_sdk.h"
#include "edr/behavior_alert_emit.h"
#include "edr/correlation_engine.h"
#include "edr/config.h"
#include "../config/config_atomic.h"
#include "edr/deep_collector.h"
#include "edr/detection_mode.h"
#include "edr/event_bus.h"
#include "edr/response.h"
#include "edr/response_utils.h"
#include "edr/preprocess.h"
#include "edr/resource.h"
#include "cgroup_limits.h"
#include "edr/heartbeat.h"
#include "edr/edr_log.h"
#include "health_cadence.h"
#include "edr/periodic_schedule.h"
#include "edr/self_protect.h"
#include "edr/watchdog.h"
#include "edr/sensor_interest.h"
#include "edr/sha256.h"
#include "edr/shell_session.h"
#include "edr/shellcode_detector.h"
#include "edr/shellcode_known.h"
#include "edr/time_util.h"
#include "edr/command_result_json.h"
#include "edr/command_util.h"

#include "edr/attack_surface_report.h"
#include "edr/collector.h"
#include "collector_health_json.h"
#include "etw_loss.h"
#include "agent_storage_footprint.h"
#include "evidence_cache_health_json.h"
#include "queue_retention_health_json.h"
#include "edr/command.h"
#include "edr/command_executor.h"
#include "edr/command_util.h"
#include "edr/response_capability_manifest.h"
#include "edr/agent_update_command.h"
#include "edr/agent_update_manifest.h"
#include "edr/agent_lifecycle_command.h"
#include "edr/ingest_http.h"
#include "edr/local_evidence_cache.h"
#include "edr/local_baseline_sidecar.h"
#include "edr/p0_rule_direct_emit.h"
#include "edr/enrich_parent_info.h"
#include "edr/process_tree_cache.h"
#include "edr/process_create_coalescer.h"
#include "edr/process_evidence_worker.h"
#include "edr/p0_rule_ir.h"
#include "edr/policy_v2.h"
#include "edr/managed_ransom_bait.h"
#include "edr/wfp_self_check.h"
#include "edr/pmfe.h"
#include "edr/storage_queue.h"
#include "edr/storage_physical_guard.h"
#include "edr/storage_space_policy.h"
#include "edr/transport_sink.h"
#include "edr/transport_v2.h"
#include "edr/windows_event_policy.h"
#include "edr/webshell_detector.h"
#include "cJSON.h"
#ifdef _WIN32
#include <windows.h>
#include <ntsecapi.h>
#include "registry_audit_policy.h"
static void edr_ms_sleep(unsigned ms) { Sleep(ms); }

_Static_assert(EDR_SYSTEM_AUDIT_SUCCESS == POLICY_AUDIT_EVENT_SUCCESS &&
               EDR_SYSTEM_AUDIT_FAILURE == POLICY_AUDIT_EVENT_FAILURE &&
               EDR_SYSTEM_AUDIT_NONE == POLICY_AUDIT_EVENT_NONE, "Windows system audit flags");

/* Query the machine Success setting on the Agent's control path. This is
 * independent of 4657 delivery, per-user policy and any registry key's SACL. */
static void edr_agent_sample_registry_system_audit(void) {
  static const GUID registry = {0x0cce921eu, 0x69aeu, 0x11d9u,
                                {0xbeu, 0xd3u, 0x50u, 0x50u, 0x54u, 0x50u, 0x30u, 0x30u}};
  PAUDIT_POLICY_INFORMATION policy = NULL;
  const int success = AuditQuerySystemPolicy(&registry, 1, &policy) != 0;
  const int returned = success && policy;
  const EdrRegistrySystemAuditState state = edr_registry_system_audit_query_state(
      success, returned ? &policy->AuditSubCategoryGuid : NULL, &registry, sizeof(registry),
      returned ? policy->AuditingInformation : 0u);
  if (policy) AuditFree(policy);
  FILETIME clock;
  GetSystemTimePreciseAsFileTime(&clock);
  const uint64_t filetime = ((uint64_t)clock.dwHighDateTime << 32u) | clock.dwLowDateTime;
  const uint64_t epoch = UINT64_C(116444736000000000);
  const int64_t ns = filetime > epoch && filetime - epoch <= (uint64_t)INT64_MAX / 100u
      ? (int64_t)((filetime - epoch) * 100u) : 0;
  edr_local_evidence_cache_observe_registry_system_audit(state, ns);
}
#else
#include <errno.h>
#include <time.h>
#include <unistd.h>
static void edr_ms_sleep(unsigned ms) {
  struct timespec request;
  request.tv_sec = (time_t)(ms / 1000u);
  request.tv_nsec = (long)(ms % 1000u) * 1000000L;
  while (nanosleep(&request, &request) != 0 && errno == EINTR) { }
}
#endif

#include <stdio.h>
#include <stdarg.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#include <sys/stat.h>

#ifdef EDR_HAVE_OPENSSL_HTTP
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/pem.h>
#endif

#ifdef _WIN32
#define EDR_AGENT_STRDUP _strdup
#else
#define EDR_AGENT_STRDUP strdup
#endif

#ifndef EDR_AGENT_VERSION_STRING
#define EDR_AGENT_VERSION_STRING "unknown"
#endif

#define EDR_REMOTE_POLICY_COLLECTION_CHANGED 0x01

/* Build optional JSON fragments all-or-nothing.  A partial fragment would
 * corrupt the enclosing health payload, so callers discard it on truncation. */
static int edr_agent_append_json_fragment(char *dst, size_t capacity, size_t *used,
                                          const char *format, ...) {
  va_list args;
  int written;
  if (!dst || !used || !format || capacity == 0u || *used >= capacity) return 0;
  va_start(args, format);
  written = vsnprintf(dst + *used, capacity - *used, format, args);
  va_end(args);
  if (written < 0 || (size_t)written >= capacity - *used) return 0;
  *used += (size_t)written;
  return 1;
}
#define EDR_REMOTE_POLICY_HEALTH_MONITOR_CHANGED 0x02
#define EDR_REMOTE_POLICY_DETECTION_CHANGED 0x04
#define EDR_REMOTE_POLICY_PMFE_LIFECYCLE_CHANGED 0x08

typedef enum {
  EDR_AGENT_POLL_RESOURCE = 0,
  EDR_AGENT_POLL_SELF_PROTECT,
  EDR_AGENT_POLL_CONFIG_RELOAD,
  EDR_AGENT_POLL_REMOTE_CONFIG,
  EDR_AGENT_POLL_RULES,
  EDR_AGENT_POLL_P0_BUNDLE,
  EDR_AGENT_POLL_SENSOR_INTEREST,
  EDR_AGENT_POLL_ATTACK_SURFACE,
  EDR_AGENT_POLL_ENGINE_HEALTH,
  EDR_AGENT_POLL_SHELL_SESSION,
  EDR_AGENT_POLL_COMMAND_DELIVERY,
  EDR_AGENT_POLL_COUNT
} EdrAgentPollProbeId;

typedef struct {
  uint64_t calls;
  uint64_t last_us;
  uint64_t max_us;
  uint64_t total_us;
} EdrAgentPollProbe;

static EdrAgentPollProbe s_agent_poll_probe[EDR_AGENT_POLL_COUNT];
static uint64_t s_agent_loop_count;
static uint64_t s_agent_loop_last_start_ns;
static uint64_t s_agent_loop_interval_last_ms;
static uint64_t s_agent_loop_interval_max_ms;
static uint64_t s_agent_loop_elapsed_last_us;
static uint64_t s_agent_loop_elapsed_max_us;
#ifdef _WIN32
static uint32_t s_agent_main_thread_id;
#endif

static uint64_t edr_ns_to_ms(uint64_t ns) { return ns / 1000000ULL; }

static void edr_agent_poll_probe_done(EdrAgentPollProbeId id, uint64_t started_ns) {
  if ((int)id < 0 || id >= EDR_AGENT_POLL_COUNT || started_ns == 0u) {
    return;
  }
  uint64_t now_ns = edr_monotonic_ns();
  uint64_t elapsed_us = now_ns > started_ns ? (now_ns - started_ns) / 1000ULL : 0u;
  s_agent_poll_probe[id].calls++;
  s_agent_poll_probe[id].last_us = elapsed_us;
  s_agent_poll_probe[id].total_us += elapsed_us;
  if (elapsed_us > s_agent_poll_probe[id].max_us) {
    s_agent_poll_probe[id].max_us = elapsed_us;
  }
}

static uint64_t edr_agent_loop_probe_begin(void) {
  uint64_t now_ns = edr_monotonic_ns();
  if (s_agent_loop_last_start_ns != 0u && now_ns > s_agent_loop_last_start_ns) {
    uint64_t interval_ms = edr_ns_to_ms(now_ns - s_agent_loop_last_start_ns);
    s_agent_loop_interval_last_ms = interval_ms;
    if (interval_ms > s_agent_loop_interval_max_ms) {
      s_agent_loop_interval_max_ms = interval_ms;
    }
  }
  s_agent_loop_last_start_ns = now_ns;
  s_agent_loop_count++;
  return now_ns;
}

static void edr_agent_loop_probe_end(uint64_t started_ns) {
  if (started_ns == 0u) {
    return;
  }
  uint64_t now_ns = edr_monotonic_ns();
  uint64_t elapsed_us = now_ns > started_ns ? (now_ns - started_ns) / 1000ULL : 0u;
  s_agent_loop_elapsed_last_us = elapsed_us;
  if (elapsed_us > s_agent_loop_elapsed_max_us) {
    s_agent_loop_elapsed_max_us = elapsed_us;
  }
}

#define EDR_AGENT_TIMED_POLL(id, expr)      \
  do {                                      \
    uint64_t edr_poll_started_ns__ = edr_monotonic_ns(); \
    expr;                                  \
    edr_agent_poll_probe_done((id), edr_poll_started_ns__); \
  } while (0)

static int edr_agent_download_text_file(const char *url, const char *tmp, size_t max_bytes,
                                        const char *label, EdrAgentConfigHeaders *headers) {
  int rc;
  int timeout_ms = 5000;
  const char *timeout_env = getenv("EDR_AGENT_MAINTENANCE_TIMEOUT_MS");
  EdrIngestHttpRuntime runtime;
  if (!url || !url[0] || !tmp || !tmp[0]) {
    return -1;
  }
  if (timeout_env && timeout_env[0]) {
    int configured = atoi(timeout_env);
    if (configured >= 1000 && configured <= 15000) {
      timeout_ms = configured;
    }
  }
  rc = edr_ingest_http_get_url_to_file_meta_bounded(
      url, tmp, max_bytes, headers, timeout_ms, 1);
  if (rc == 0) {
    return 0;
  }
  memset(&runtime, 0, sizeof(runtime));
  edr_ingest_http_get_runtime(&runtime);
  fprintf(stderr, "[config] %s pull failed via native HTTPS client%s%s\n",
          label && label[0] ? label : "remote config",
          runtime.last_error[0] ? ": " : "",
          runtime.last_error[0] ? runtime.last_error : "");
  return -1;
}

static int edr_agent_rules_signature_required(void) {
  const char *v = getenv("EDR_RULES_SIGNATURE_REQUIRED");
  if (v && (v[0] == '0' || v[0] == 'f' || v[0] == 'F' || v[0] == 'n' || v[0] == 'N')) {
    return 0;
  }
  return 1;
}

static const char *edr_agent_config_signing_key_id(const EdrConfig *cfg) {
  const char *v = getenv("EDR_AGENT_CONFIG_SIGNING_KEY_ID");
  if (v && v[0]) {
    return v;
  }
  if (cfg && cfg->config_signing.signing_key_id[0]) {
    return cfg->config_signing.signing_key_id;
  }
  return "";
}

#ifdef EDR_HAVE_OPENSSL_HTTP
static const char *edr_agent_config_signing_secret(void) {
  const char *v = getenv("EDR_AGENT_CONFIG_SIGNING_SECRET");
  if (v && v[0]) {
    return v;
  }
  return "dev-agent-config-signing-secret";
}

static const char *edr_agent_config_public_key_pem(const EdrConfig *cfg) {
  const char *v = getenv("EDR_AGENT_CONFIG_SIGNING_PUBLIC_KEY_PEM");
  if (v && v[0]) {
    return v;
  }
  if (cfg && cfg->config_signing.public_key_pem[0]) {
    return cfg->config_signing.public_key_pem;
  }
  return "";
}
#endif

static int b64url_val(char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '-' || c == '+') return 62;
  if (c == '_' || c == '/') return 63;
  return -1;
}

static int b64url_decode(const char *in, unsigned char *out, size_t out_cap, size_t *out_len) {
  int val = 0;
  int valb = -8;
  size_t n = 0;
  if (!in || !out || !out_len) {
    return -1;
  }
  for (; *in; in++) {
    if (*in == '=') break;
    int d = b64url_val(*in);
    if (d < 0) {
      if (*in == '\r' || *in == '\n' || *in == ' ' || *in == '\t') continue;
      return -1;
    }
    val = (val << 6) | d;
    valb += 6;
    if (valb >= 0) {
      if (n >= out_cap) return -1;
      out[n++] = (unsigned char)((val >> valb) & 0xFF);
      valb -= 8;
    }
  }
  *out_len = n;
  return 0;
}

#ifdef EDR_HAVE_OPENSSL_HTTP
static void b64url_encode(const unsigned char *in, size_t in_len, char *out, size_t out_cap) {
  static const char *tab = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  size_t o = 0;
  unsigned int val = 0;
  int valb = -6;
  if (!out || out_cap == 0u) return;
  for (size_t i = 0; i < in_len; i++) {
    val = (val << 8) | in[i];
    valb += 8;
    while (valb >= 0) {
      if (o + 1u >= out_cap) {
        out[o] = '\0';
        return;
      }
      out[o++] = tab[(val >> valb) & 0x3F];
      valb -= 6;
    }
  }
  if (valb > -6 && o + 1u < out_cap) {
    out[o++] = tab[((val << 8) >> (valb + 8)) & 0x3F];
  }
  out[o < out_cap ? o : out_cap - 1u] = '\0';
}
#endif

static time_t edr_agent_timegm_utc(struct tm *tmv) {
#ifdef _WIN32
  return _mkgmtime(tmv);
#else
  return timegm(tmv);
#endif
}

static int edr_agent_rfc3339_expired(const char *raw) {
  int y = 0, mo = 0, d = 0, h = 0, mi = 0, s = 0;
  struct tm tmv;
  time_t t;
  if (!raw || !raw[0]) {
    return 0;
  }
  if (sscanf(raw, "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6) {
    return 0;
  }
  memset(&tmv, 0, sizeof(tmv));
  tmv.tm_year = y - 1900;
  tmv.tm_mon = mo - 1;
  tmv.tm_mday = d;
  tmv.tm_hour = h;
  tmv.tm_min = mi;
  tmv.tm_sec = s;
  t = edr_agent_timegm_utc(&tmv);
  if (t <= 0) {
    return 0;
  }
  return time(NULL) > t ? 1 : 0;
}

#ifdef EDR_HAVE_OPENSSL_HTTP
static int edr_agent_verify_ed25519_signature(const char *public_key_pem,
                                              const unsigned char *payload, size_t payload_len,
                                              const unsigned char *sig, size_t sig_len) {
  BIO *bio = NULL;
  EVP_PKEY *pkey = NULL;
  EVP_MD_CTX *ctx = NULL;
  int ok = 0;
  if (!public_key_pem || !public_key_pem[0] || !payload || !sig || sig_len == 0u) {
    return -1;
  }
  bio = BIO_new_mem_buf(public_key_pem, -1);
  if (!bio) {
    return -1;
  }
  pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
  BIO_free(bio);
  if (!pkey) {
    return -1;
  }
  ctx = EVP_MD_CTX_new();
  if (ctx && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, pkey) == 1 &&
      EVP_DigestVerify(ctx, sig, sig_len, payload, payload_len) == 1) {
    ok = 1;
  }
  EVP_MD_CTX_free(ctx);
  EVP_PKEY_free(pkey);
  return ok ? 0 : -1;
}
#endif

static int edr_agent_file_sha256_hex(const char *path, char out65[65]) {
  FILE *fp;
  unsigned char buf[8192];
  EdrSha256Ctx ctx;
  size_t n;
  uint8_t d[EDR_SHA256_DIGEST_LEN];
  static const char *hx = "0123456789abcdef";
  if (!path || !out65) return -1;
  fp = fopen(path, "rb");
  if (!fp) return -1;
  edr_sha256_init(&ctx);
  while ((n = fread(buf, 1u, sizeof(buf), fp)) > 0u) {
    edr_sha256_update(&ctx, buf, n);
  }
  fclose(fp);
  edr_sha256_final(&ctx, d);
  for (int i = 0; i < 32; i++) {
    out65[i * 2] = hx[d[i] >> 4];
    out65[i * 2 + 1] = hx[d[i] & 15];
  }
  out65[64] = '\0';
  return 0;
}

static void edr_agent_config_state_path(const char *queue_db_path, char *out, size_t cap) {
  const char *base = queue_db_path && queue_db_path[0] ? queue_db_path : "edr_queue.db";
  size_t len;
  if (!out || cap == 0u) return;
  snprintf(out, cap, "%s", base);
  len = strlen(out);
  while (len > 0u && out[len - 1u] != '/' && out[len - 1u] != '\\') {
    out[--len] = '\0';
  }
  if (len == 0u) {
    snprintf(out, cap, "agent_config_sequence.state");
  } else {
    snprintf(out + len, cap - len, "agent_config_sequence.state");
  }
}

static long long edr_agent_read_config_sequence_state(const char *queue_db_path) {
  char path[1024];
  FILE *fp;
  long long v = 0;
  edr_agent_config_state_path(queue_db_path, path, sizeof(path));
  fp = fopen(path, "r");
  if (!fp) return 0;
  if (fscanf(fp, "%lld", &v) != 1) v = 0;
  fclose(fp);
  return v;
}

static void edr_agent_write_config_sequence_state(const char *queue_db_path, long long seq) {
  char path[1024];
  FILE *fp;
  if (seq <= 0) return;
  edr_agent_config_state_path(queue_db_path, path, sizeof(path));
  fp = fopen(path, "w");
  if (!fp) return;
  fprintf(fp, "%lld\n", seq);
  fclose(fp);
}

static int edr_agent_parse_config_sequence(const char *text, long long *out) {
  unsigned long long value = 0u;
  const unsigned char *p = (const unsigned char *)text;
  if (!p || !*p || !out) return -1;
  while (*p) {
    const unsigned digit = (unsigned)(*p - (unsigned char)'0');
    if (*p < (unsigned char)'0' || *p > (unsigned char)'9' ||
        value > ((unsigned long long)LLONG_MAX - digit) / 10u) {
      return -1;
    }
    value = value * 10u + digit;
    ++p;
  }
  if (value == 0u) return -1;
  *out = (long long)value;
  return 0;
}

static int edr_agent_signed_config_identity_matches_headers(
    const EdrAgentConfigHeaders *headers, char *reason, size_t reason_cap) {
  unsigned char payload[2049];
  size_t payload_len = 0u;
  cJSON *root = NULL;
  const cJSON *schema;
  const cJSON *version;
  const cJSON *sequence;
  const cJSON *config_hash;
  const cJSON *previous_hash;
  const cJSON *nonce;
  const cJSON *expires_at;
  const cJSON *signing_key_id;
  long long signed_sequence;
  char signed_sequence_text[32];
  int matched = 0;
  if (!headers ||
      b64url_decode(headers->signed_payload_b64, payload, sizeof(payload) - 1u,
                    &payload_len) != 0 ||
      payload_len == 0u || payload_len >= sizeof(payload)) {
    snprintf(reason, reason_cap, "signed payload decode failed");
    return -1;
  }
  payload[payload_len] = '\0';
  root = cJSON_Parse((const char *)payload);
  if (!cJSON_IsObject(root)) {
    snprintf(reason, reason_cap, "signed payload JSON invalid");
    goto done;
  }
  schema = cJSON_GetObjectItemCaseSensitive(root, "schema");
  version = cJSON_GetObjectItemCaseSensitive(root, "version");
  sequence = cJSON_GetObjectItemCaseSensitive(root, "sequence");
  config_hash = cJSON_GetObjectItemCaseSensitive(root, "configHash");
  previous_hash = cJSON_GetObjectItemCaseSensitive(root, "previousHash");
  nonce = cJSON_GetObjectItemCaseSensitive(root, "nonce");
  expires_at = cJSON_GetObjectItemCaseSensitive(root, "expiresAt");
  signing_key_id = cJSON_GetObjectItemCaseSensitive(root, "signingKeyId");
  signed_sequence = cJSON_IsNumber(sequence) && sequence->valuedouble > 0.0 &&
                            sequence->valuedouble <= 9007199254740991.0
                        ? (long long)sequence->valuedouble
                        : 0;
  snprintf(signed_sequence_text, sizeof(signed_sequence_text), "%lld", signed_sequence);
  if (!cJSON_IsString(schema) || !schema->valuestring ||
      strcmp(schema->valuestring, "agent-config-signature-v1") != 0 ||
      !cJSON_IsString(version) || !version->valuestring || !headers->policy_version[0] ||
      strcmp(version->valuestring, headers->policy_version) != 0 ||
      !cJSON_IsNumber(sequence) || signed_sequence <= 0 ||
      sequence->valuedouble != (double)signed_sequence ||
      strcmp(signed_sequence_text, headers->sequence) != 0 ||
      !cJSON_IsString(config_hash) || !config_hash->valuestring ||
      strcmp(config_hash->valuestring, headers->config_hash) != 0 ||
      !cJSON_IsString(previous_hash) || !previous_hash->valuestring ||
      strcmp(previous_hash->valuestring, headers->previous_hash) != 0 ||
      !cJSON_IsString(nonce) || !nonce->valuestring ||
      strcmp(nonce->valuestring, headers->nonce) != 0 ||
      !cJSON_IsString(expires_at) || !expires_at->valuestring ||
      strcmp(expires_at->valuestring, headers->expires_at) != 0 ||
      !cJSON_IsString(signing_key_id) || !signing_key_id->valuestring ||
      strcmp(signing_key_id->valuestring, headers->signing_key_id) != 0) {
    snprintf(reason, reason_cap, "signed payload identity mismatch");
    goto done;
  }
  matched = 1;
done:
  cJSON_Delete(root);
  return matched ? 0 : -1;
}

static int edr_agent_verify_config_headers(const EdrConfig *cfg, const char *queue_db_path, const char *tmp,
                                           const EdrAgentConfigHeaders *headers,
                                           char *reason, size_t reason_cap) {
  char actual_hash[65];
  long long seq;
  long long seen;
  const char *trusted_key_id;
#ifdef EDR_HAVE_OPENSSL_HTTP
  const char *public_key_pem;
#endif
  if (reason && reason_cap) reason[0] = '\0';
  if (!headers || !headers->signature[0] || !headers->signed_payload_b64[0] || !headers->sequence[0] || !headers->config_hash[0]) {
    if (edr_config_signature_required(cfg)) {
      snprintf(reason, reason_cap, "missing signed config headers");
      return -1;
    }
    return 0;
  }
  trusted_key_id = edr_agent_config_signing_key_id(cfg);
  if (trusted_key_id && trusted_key_id[0] && strcmp(trusted_key_id, headers->signing_key_id) != 0) {
    /* Key identifiers can originate in an unbounded environment variable.
     * Do not turn a rejection explanation into a partially copied identifier:
     * the received key id remains in the signed-config failure report, while
     * this stable reason is safe for every bounded caller. */
    snprintf(reason, reason_cap, "untrusted signing key id");
    return -1;
  }
  if (edr_agent_rfc3339_expired(headers->expires_at)) {
    snprintf(reason, reason_cap, "signed config expired at %s", headers->expires_at);
    return -1;
  }
  if (edr_agent_file_sha256_hex(tmp, actual_hash) != 0 || strcmp(actual_hash, headers->config_hash) != 0) {
    snprintf(reason, reason_cap, "config hash mismatch");
    return -1;
  }
  if (edr_agent_parse_config_sequence(headers->sequence, &seq) != 0) {
    snprintf(reason, reason_cap, "config sequence invalid");
    return -1;
  }
  seen = edr_agent_read_config_sequence_state(queue_db_path);
  if (cfg && cfg->applied_remote_policy.sequence > (uint64_t)(seen > 0 ? seen : 0)) {
    seen = (long long)cfg->applied_remote_policy.sequence;
  }
  if (seq > 0 && seen > 0 && seq < seen) {
    snprintf(reason, reason_cap, "config rollback detected sequence=%lld seen=%lld", seq, seen);
    return -1;
  }
#ifdef EDR_HAVE_OPENSSL_HTTP
  public_key_pem = edr_agent_config_public_key_pem(cfg);
  if (public_key_pem && public_key_pem[0]) {
    unsigned char payload[2048];
    size_t payload_len = 0u;
    unsigned char sig[128];
    size_t sig_len = 0u;
    if (b64url_decode(headers->signed_payload_b64, payload, sizeof(payload), &payload_len) != 0) {
      snprintf(reason, reason_cap, "signed payload decode failed");
      return -1;
    }
    if (b64url_decode(headers->signature, sig, sizeof(sig), &sig_len) != 0) {
      snprintf(reason, reason_cap, "signature decode failed");
      return -1;
    }
    if (edr_agent_verify_ed25519_signature(public_key_pem, payload, payload_len, sig, sig_len) != 0) {
      snprintf(reason, reason_cap, "ed25519 signature mismatch");
      return -1;
    }
    return edr_agent_signed_config_identity_matches_headers(headers, reason, reason_cap);
  }
  {
    unsigned char payload[2048];
    size_t payload_len = 0u;
    unsigned char mac[EVP_MAX_MD_SIZE];
    unsigned int mac_len = 0u;
    char encoded[192];
    const char *secret = edr_agent_config_signing_secret();
    if (b64url_decode(headers->signed_payload_b64, payload, sizeof(payload), &payload_len) != 0) {
      snprintf(reason, reason_cap, "signed payload decode failed");
      return -1;
    }
    if (!HMAC(EVP_sha256(), secret, (int)strlen(secret), payload, payload_len, mac, &mac_len)) {
      snprintf(reason, reason_cap, "hmac failed");
      return -1;
    }
    b64url_encode(mac, mac_len, encoded, sizeof(encoded));
    if (strcmp(encoded, headers->signature) != 0) {
      snprintf(reason, reason_cap, "signature mismatch");
      return -1;
    }
  }
#else
  if (edr_config_signature_required(cfg)) {
    snprintf(reason, reason_cap, "OpenSSL signature verification unavailable");
    return -1;
  }
#endif
  return edr_agent_signed_config_identity_matches_headers(headers, reason, reason_cap);
}

/* A conditional response is useful only with fresh authenticated metadata,
 * even when legacy unsigned 200 policies are accepted by local configuration. */
static int edr_agent_verify_policy_response(const EdrConfig *cfg, const char *queue_db_path,
    const char *tmp, const EdrAgentConfigHeaders *headers, int not_modified,
    char *reason, size_t reason_cap) {
  if (not_modified) {
#ifndef EDR_HAVE_OPENSSL_HTTP
    snprintf(reason, reason_cap, "conditional policy signature verification unavailable");
    return -1;
#endif
    if (!headers || !headers->signature[0] || !headers->signed_payload_b64[0] ||
        !headers->sequence[0] || !headers->config_hash[0] || !headers->nonce[0] ||
        !headers->expires_at[0] || !headers->signing_key_id[0]) {
      snprintf(reason, reason_cap, "conditional policy missing fresh signed metadata");
      return -1;
    }
  }
  return edr_agent_verify_config_headers(cfg, queue_db_path, tmp, headers, reason, reason_cap);
}

struct EdrAgent {
  EdrEventBus *event_bus;
  EdrEtwLossCursor etw_loss;
  char *config_path;
  EdrConfig cfg;
  struct {
    uint32_t owner_budget_mb, min_free_mb, selected_hours;
  } storage_startup_policy;
  time_t config_mtime;
  int shutdown;
  int collector_started;
  int config_recovery_active;
  int config_recovery_safe_mode;
  int config_recovery_last_good_used;
  int config_recovery_fields_extracted;
  int config_recovery_auto_repaired;
  char config_recovery_mode[48];
  char config_recovery_reason[256];
  char config_recovery_source[1024];
  char config_recovery_recovered_path[1024];
  char config_recovery_backup_path[1024];
  /** §19.8 周期快照：上次全量定时采集单调时钟（ns） */
  uint64_t asurf_last_post_ns;
  /** §19.6 上次轮询 refresh-request 的时间（ns） */
  uint64_t asurf_last_pending_check_ns;
  /** 安装/注册后补采集：endpoint_id 首次变为有效时仅执行一次。 */
  int asurf_enrolled_posted;
  /** 本进程已成功应用的可信远程策略身份；用于消除相同策略轮询的重复副作用。 */
  EdrPeriodicSchedule heartbeat_schedule;
  EdrPeriodicSchedule health_schedule;
  EdrHealthCadenceState health_cadence;
  EdrPeriodicSchedule maintenance_schedule[4];
  EdrPeriodicSchedule attack_surface_schedule[4];
  char applied_rules_hash[65];
  char *cached_remote_body;
  size_t cached_remote_body_len;
  char cached_remote_body_hash[65];
  char applied_remote_config_hash[65];
  char applied_remote_config_sequence[32];
  int applied_remote_config_status_reported;
  int policy_restart_required;
  uint64_t remote_config_unchanged_count;
  uint64_t remote_config_last_unchanged_log_ns;
  EdrManagedRansomBait managed_bait;
  EdrManagedBaitLocation managed_bait_locations[EDR_BAIT_LOCATIONS_MAX];
  size_t managed_bait_location_count;
  char managed_bait_policy_hash[65];
  uint64_t managed_bait_last_check_ns;
  int managed_bait_policy_pending;
};

static void edr_agent_clear_config_recovery(EdrAgent *agent) {
  if (!agent) {
    return;
  }
  agent->config_recovery_active = 0;
  agent->config_recovery_safe_mode = 0;
  agent->config_recovery_last_good_used = 0;
  agent->config_recovery_fields_extracted = 0;
  agent->config_recovery_auto_repaired = 0;
  snprintf(agent->config_recovery_mode, sizeof(agent->config_recovery_mode), "%s", "normal");
  agent->config_recovery_reason[0] = '\0';
  agent->config_recovery_source[0] = '\0';
  agent->config_recovery_recovered_path[0] = '\0';
  agent->config_recovery_backup_path[0] = '\0';
}

static void edr_agent_copy_string(char *dst, size_t cap, const char *src) {
  size_t length;
  const char *value = src ? src : "";
  if (!dst || cap == 0u) {
    return;
  }
  length = strlen(value);
  if (length >= cap) {
    length = cap - 1u;
  }
  if (length > 0u) {
    memcpy(dst, value, length);
  }
  dst[length] = '\0';
}

static const char *edr_agent_path_sep_for(const char *path) {
  return (path && strchr(path, '\\')) ? "\\" : "/";
}

static void edr_agent_config_dir(const char *config_path, char *out, size_t cap) {
  const char *last1;
  const char *last2;
  const char *last;
  size_t n;
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!config_path || !config_path[0]) {
    snprintf(out, cap, "%s", ".");
    return;
  }
  last1 = strrchr(config_path, '/');
  last2 = strrchr(config_path, '\\');
  last = last1;
  if (last2 && (!last || last2 > last)) {
    last = last2;
  }
  if (!last) {
    snprintf(out, cap, "%s", ".");
    return;
  }
  n = (size_t)(last - config_path);
  if (n == 0u) {
    n = 1u;
  }
  if (n >= cap) {
    n = cap - 1u;
  }
  memcpy(out, config_path, n);
  out[n] = '\0';
}

static void edr_agent_join_path(const char *dir, const char *name, char *out, size_t cap) {
  const char *sep;
  size_t len;
  if (!out || cap == 0u) {
    return;
  }
  if (!dir || !dir[0]) {
    snprintf(out, cap, "%s", name ? name : "");
    return;
  }
  sep = edr_agent_path_sep_for(dir);
  len = strlen(dir);
  if (len > 0u && (dir[len - 1u] == '/' || dir[len - 1u] == '\\')) {
    snprintf(out, cap, "%s%s", dir, name ? name : "");
  } else {
    snprintf(out, cap, "%s%s%s", dir, sep, name ? name : "");
  }
}

static int edr_agent_ensure_dir(const char *path) {
  struct stat st;
  if (!path || !path[0]) {
    return -1;
  }
  if (stat(path, &st) == 0) {
    return 0;
  }
#ifdef _WIN32
  return CreateDirectoryA(path, NULL) ? 0 : -1;
#else
  return mkdir(path, 0700);
#endif
}

static void edr_agent_state_file_path(const char *config_path, const char *name, char *out, size_t cap) {
  char dir[1024];
  char state_dir[1024];
  edr_agent_config_dir(config_path, dir, sizeof(dir));
  edr_agent_join_path(dir, "state", state_dir, sizeof(state_dir));
  (void)edr_agent_ensure_dir(state_dir);
  edr_agent_join_path(state_dir, name, out, cap);
}

static void edr_agent_neighbor_file_path(const char *config_path, const char *suffix, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  if (!config_path || !config_path[0]) {
    snprintf(out, cap, "%s", suffix ? suffix : "");
    return;
  }
  snprintf(out, cap, "%s%s", config_path, suffix ? suffix : "");
}

static int edr_agent_copy_file(const char *src, const char *dst) {
  return edr_config_atomic_copy(src, dst);
}

static void edr_agent_toml_escape(const char *in, char *out, size_t cap) {
  size_t o = 0u;
  if (!out || cap == 0u) {
    return;
  }
  if (!in) {
    out[0] = '\0';
    return;
  }
  for (const unsigned char *p = (const unsigned char *)in; *p && o + 1u < cap; p++) {
    if (*p == '\\' || *p == '"') {
      if (o + 2u >= cap) {
        break;
      }
      out[o++] = '\\';
      out[o++] = (char)*p;
    } else if (*p == '\r' || *p == '\n') {
      if (o + 2u >= cap) {
        break;
      }
      out[o++] = '\\';
      out[o++] = 'n';
    } else {
      out[o++] = (char)*p;
    }
  }
  out[o] = '\0';
}

static void edr_agent_write_toml_string(FILE *fp, const char *key, const char *value) {
  char esc[2048];
  edr_agent_toml_escape(value, esc, sizeof(esc));
  fprintf(fp, "%s = \"%s\"\n", key, esc);
}

static int edr_agent_write_config_snapshot(const char *path, const EdrConfig *cfg) {
  char tmp_path[2304];
  FILE *fp;
  EdrConfig check;
  EdrError ce;
  if (!path || !path[0] || !cfg) {
    return -1;
  }
  fp = edr_config_atomic_open(path, tmp_path, sizeof(tmp_path));
  if (!fp) {
    return -1;
  }
	  fprintf(fp, "# Generated by FDSensor config recovery. Do not edit while Agent is running.\n");
	  fprintf(fp, "\n[server]\n");
	  edr_agent_write_toml_string(fp, "address", cfg->server.address);
	  edr_agent_write_toml_string(fp, "ca_cert", cfg->server.ca_cert);
  edr_agent_write_toml_string(fp, "client_cert", cfg->server.client_cert);
  edr_agent_write_toml_string(fp, "client_key", cfg->server.client_key);
  edr_agent_write_toml_string(fp, "client_key_provider", cfg->server.client_key_provider);
  fprintf(fp, "\n[agent]\n");
  edr_agent_write_toml_string(fp, "endpoint_id", cfg->agent.endpoint_id);
  edr_agent_write_toml_string(fp, "tenant_id", cfg->agent.tenant_id);
  fprintf(fp, "\n[platform]\n");
  edr_agent_write_toml_string(fp, "rest_base_url", cfg->platform.rest_base_url);
  if (cfg->platform.base_urls_csv[0]) {
    edr_agent_write_toml_string(fp, "base_urls_csv", cfg->platform.base_urls_csv);
  }
  edr_agent_write_toml_string(fp, "relay_url", cfg->platform.relay_url);
  edr_agent_write_toml_string(fp, "proxy_mode", cfg->platform.proxy_mode);
  edr_agent_write_toml_string(fp, "proxy_url", cfg->platform.proxy_url);
  edr_agent_write_toml_string(fp, "rest_bearer_token", cfg->platform.rest_bearer_token);
  fprintf(fp, "http2_enabled = %s\n", cfg->platform.http2_enabled ? "true" : "false");
  fprintf(fp, "http2_require = %s\n", cfg->platform.http2_require ? "true" : "false");
  fprintf(fp, "control_http2_enabled = %s\n", cfg->platform.control_http2_enabled ? "true" : "false");
  fprintf(fp, "control_http2_require = %s\n", cfg->platform.control_http2_require ? "true" : "false");
  fprintf(fp, "control_http1_fallback = %s\n", cfg->platform.control_http1_fallback ? "true" : "false");
  fprintf(fp, "control_stream_enabled = %s\n", cfg->platform.control_stream_enabled ? "true" : "false");
  fprintf(fp, "long_poll_fallback = %s\n", cfg->platform.long_poll_fallback ? "true" : "false");
  fprintf(fp, "report_events_v2_enabled = %s\n", cfg->platform.report_events_v2_enabled ? "true" : "false");
  fprintf(fp, "\n[collection]\n");
  fprintf(fp, "etw_enabled = %s\n", cfg->collection.etw_enabled ? "true" : "false");
#ifdef __linux__
  fprintf(fp, "ebpf_enabled = %s\n", cfg->collection.ebpf_enabled ? "true" : "false");
  fprintf(fp, "auditd_enabled = %s\n", cfg->collection.auditd_enabled ? "true" : "false");
  edr_agent_write_toml_string(fp, "auditd_log_path", cfg->collection.auditd_log_path);
#endif
  fprintf(fp, "etw_powershell_provider = %s\n", cfg->collection.etw_powershell_provider ? "true" : "false");
  fprintf(fp, "etw_amsi_provider = %s\n", cfg->collection.etw_amsi_provider ? "true" : "false");
  fprintf(fp, "etw_security_audit_provider = %s\n", cfg->collection.etw_security_audit_provider ? "true" : "false");
  fprintf(fp, "max_event_queue_size = %u\n", cfg->collection.max_event_queue_size);
  fprintf(fp, "adaptive_enabled = %s\n", cfg->collection.adaptive_enabled ? "true" : "false");
  fprintf(fp, "\n[detection]\n");
  fprintf(fp, "auto_profile = %s\n", cfg->detection.auto_profile ? "true" : "false");
  fprintf(fp, "shellcode_mode = %d\n", cfg->detection.shellcode_mode);
  fprintf(fp, "webshell_mode = %d\n", cfg->detection.webshell_mode);
  fprintf(fp, "pmfe_mode = %d\n", cfg->detection.pmfe_mode);
  if (cfg->correlation.configured) {
    fprintf(fp, "\n[correlation]\n");
    fprintf(fp, "enabled = %s\n", cfg->correlation.enabled ? "true" : "false");
    fprintf(fp, "inject_feedback_enabled = %s\n",
            cfg->correlation.inject_feedback_enabled ? "true" : "false");
  }
  fprintf(fp, "\n[policy_v2]\n");
  static const char *policy_modes[] = {"off", "observe", "alert", "block"};
#define EDR_WRITE_POLICY_MODE(name, value) fprintf(fp, name " = \"%s\"\n", policy_modes[(value) >= 0 && (value) <= 3 ? (value) : 2])
  EDR_WRITE_POLICY_MODE("credential_mode", cfg->policy_v2.credential_mode);
  EDR_WRITE_POLICY_MODE("lateral_mode", cfg->policy_v2.lateral_mode);
  EDR_WRITE_POLICY_MODE("privilege_mode", cfg->policy_v2.privilege_mode);
  EDR_WRITE_POLICY_MODE("evasion_mode", cfg->policy_v2.evasion_mode);
  EDR_WRITE_POLICY_MODE("persistence_mode", cfg->policy_v2.persistence_mode);
  EDR_WRITE_POLICY_MODE("script_mode", cfg->policy_v2.script_mode);
  EDR_WRITE_POLICY_MODE("webshell_mode", cfg->policy_v2.webshell_mode);
  EDR_WRITE_POLICY_MODE("exfil_mode", cfg->policy_v2.exfil_mode);
  EDR_WRITE_POLICY_MODE("impact_mode", cfg->policy_v2.impact_mode);
#undef EDR_WRITE_POLICY_MODE
  fprintf(fp, "ransomware_behavior = %s\n", cfg->policy_v2.ransomware_behavior ? "true" : "false");
  fprintf(fp, "ransomware_mass_write = %s\n", cfg->policy_v2.ransomware_mass_write ? "true" : "false");
  fprintf(fp, "ransomware_vss = %s\n", cfg->policy_v2.ransomware_vss ? "true" : "false");
  fprintf(fp, "ransomware_spread = %s\n", cfg->policy_v2.ransomware_spread ? "true" : "false");
  fprintf(fp, "ransomware_honey = %s\n", cfg->policy_v2.ransomware_honey ? "true" : "false");
  fprintf(fp, "ransomware_auto_contain_mode = \"%s\"\n",
          (strcmp(cfg->policy_v2.ransomware_auto_contain_mode, "kill_tree") == 0 ||
           strcmp(cfg->policy_v2.ransomware_auto_contain_mode, "kill_tree_isolate") == 0)
              ? cfg->policy_v2.ransomware_auto_contain_mode
              : "off");
  fprintf(fp, "ransomware_managed_bait = %s\n", cfg->policy_v2.ransomware_managed_bait ? "true" : "false");
  if (cfg->policy_v2.ransomware_managed_bait_locations[0]) {
    char locations[EDR_BAIT_LOCATIONS_CAP * 2u];
    edr_agent_toml_escape(cfg->policy_v2.ransomware_managed_bait_locations, locations, sizeof(locations));
    fprintf(fp, "ransomware_managed_bait_locations = \"%s\"\n", locations);
  }
  if (cfg->policy_v2.ransomware_managed_bait_interval_s) {
    fprintf(fp, "ransomware_managed_bait_interval_s = %u\n", cfg->policy_v2.ransomware_managed_bait_interval_s);
  }
  fprintf(fp, "ransomware_forensic = %s\n", cfg->policy_v2.ransomware_forensic ? "true" : "false");
  fprintf(fp, "\n[offline]\n");
  edr_agent_write_toml_string(fp, "queue_db_path", cfg->offline.queue_db_path);
  edr_agent_write_toml_string(fp, "evidence_cache_path", cfg->offline.evidence_cache_path);
  fprintf(fp, "max_queue_size_mb = %u\n", cfg->offline.max_queue_size_mb);
  fprintf(fp, "evidence_cache_max_size_mb = %u\n", cfg->offline.evidence_cache_max_size_mb);
  fprintf(fp, "retention_hours = %u\n", cfg->offline.retention_hours);
  fprintf(fp, "evidence_cache_retention_hours = %u\n", cfg->offline.evidence_cache_retention_hours);
  fprintf(fp, "evidence_cache_selected_retention_hours = %u\n", cfg->offline.evidence_cache_selected_retention_hours);
  fprintf(fp, "command_state_owner_budget_mb = %u\n", cfg->offline.command_state_owner_budget_mb);
  fprintf(fp, "storage_min_free_mb = %u\n", cfg->offline.storage_min_free_mb);
  if (cfg->offline.evidence_cache_adaptive_retention_enabled) {
    fprintf(fp, "evidence_cache_adaptive_retention_enabled = true\n");
    fprintf(fp, "evidence_cache_adaptive_retention_min_hours = %u\n",
            cfg->offline.evidence_cache_adaptive_retention_min_hours);
    fprintf(fp, "evidence_cache_adaptive_retention_max_hours = %u\n",
            cfg->offline.evidence_cache_adaptive_retention_max_hours);
    fprintf(fp, "evidence_cache_adaptive_target_utilization_bps = %u\n",
            cfg->offline.evidence_cache_adaptive_target_utilization_bps);
  }
  if (cfg->offline.process_flood_per_min != 2000u) {
    fprintf(fp, "process_flood_per_min = %u\n", cfg->offline.process_flood_per_min);
  }
  if (cfg->offline.storage.ordinary_history_configured || cfg->offline.storage.ordinary_history) {
    fprintf(fp, "ordinary_history = %s\n", cfg->offline.storage.ordinary_history ? "true" : "false");
  }
  if (cfg->offline.storage.ordinary_history_engine_configured ||
      cfg->offline.storage.ordinary_history_engine[0]) {
    edr_agent_write_toml_string(fp, "ordinary_history_engine",
                                cfg->offline.storage.ordinary_history_engine);
  }
  if (cfg->offline.storage.evidence_owner_ranges_configured ||
      cfg->offline.storage.evidence_owner_ranges) {
    fprintf(fp, "evidence_owner_ranges = %s\n",
            cfg->offline.storage.evidence_owner_ranges ? "true" : "false");
  }
  if (cfg->offline.storage.evidence_field_encrypt_configured ||
      cfg->offline.storage.evidence_field_encrypt) {
    fprintf(fp, "evidence_field_encrypt = %s\n",
            cfg->offline.storage.evidence_field_encrypt ? "true" : "false");
  }
  if (cfg->offline.storage.p0_post_script_cas_configured ||
      cfg->offline.storage.p0_post_script_cas) {
    fprintf(fp, "p0_post_script_cas = %s\n",
            cfg->offline.storage.p0_post_script_cas ? "true" : "false");
  }
  if (cfg->offline.storage.baseline_sidecar_encrypt_configured ||
      cfg->offline.storage.baseline_sidecar_encrypt) {
    fprintf(fp, "baseline_sidecar_encrypt = %s\n",
            cfg->offline.storage.baseline_sidecar_encrypt ? "true" : "false");
  }
  if (cfg->offline.storage.compress_owner_manifests_configured ||
      !cfg->offline.storage.compress_owner_manifests) {
    fprintf(fp, "evidence_cache_compress_owner_manifests = %s\n",
            cfg->offline.storage.compress_owner_manifests ? "true" : "false");
  }
  fprintf(fp, "\n[resource_limit]\n");
  fprintf(fp, "cpu_limit_percent = %u\n", cfg->resource_limit.cpu_limit_percent);
  fprintf(fp, "memory_limit_mb = %u\n", cfg->resource_limit.memory_limit_mb);
  fprintf(fp, "pmfe_scans_per_min = %u\n", cfg->resource_limit.pmfe_scans_per_min);
  fprintf(fp, "\n[health_monitor]\n");
  fprintf(fp, "enabled = %s\n", cfg->health_monitor.enabled ? "true" : "false");
  edr_agent_write_toml_string(fp, "profile", cfg->health_monitor.profile);
  fprintf(fp, "interval_s = %u\n", cfg->health_monitor.interval_s);
  fprintf(fp, "expires_at_unix_ms = %llu\n", (unsigned long long)cfg->health_monitor.expires_at_unix_ms);
  edr_agent_write_toml_string(fp, "request_id", cfg->health_monitor.request_id);
  if (!cfg->health_monitor.steady_backoff_enabled) {
    fprintf(fp, "steady_backoff_enabled = false\n");
  }
  if (cfg->health_monitor.heartbeat_interval_s != 60u) {
    fprintf(fp, "heartbeat_interval_s = %u\n", cfg->health_monitor.heartbeat_interval_s);
  }
  fprintf(fp, "\n[command]\n");
  fprintf(fp, "allow_dangerous = %s\n", cfg->command.allow_dangerous ? "true" : "false");
  fprintf(fp, "allow_rtq_readonly = %s\n", cfg->command.allow_rtq_readonly ? "true" : "false");
  fprintf(fp, "allow_lifecycle_maintenance = %s\n",
          cfg->command.allow_lifecycle_maintenance ? "true" : "false");
  edr_agent_write_toml_string(fp, "signing_public_key_path", cfg->command.signing_public_key_path);
  fprintf(fp, "\n[forensic_auto]\n");
  fprintf(fp, "enabled = %s\n", cfg->forensic_auto.enabled ? "true" : "false");
  fprintf(fp, "trigger_on_p0 = %s\n", cfg->forensic_auto.trigger_on_p0 ? "true" : "false");
  fprintf(fp, "cooldown_s = %u\n", cfg->forensic_auto.cooldown_s);
  fprintf(fp, "per_pid_cooldown_s = %u\n", cfg->forensic_auto.per_pid_cooldown_s);
  fprintf(fp, "max_per_hour = %u\n", cfg->forensic_auto.max_per_hour);
  fprintf(fp, "collect_process_tree = %s\n", cfg->forensic_auto.collect_process_tree ? "true" : "false");
  fprintf(fp, "\n[ave]\n");
  fprintf(fp, "enabled = %s\n", cfg->ave.enabled ? "true" : "false");
  fprintf(fp, "behavior_monitor_enabled = %s\n", cfg->ave.behavior_monitor_enabled ? "true" : "false");
  fprintf(fp, "\n[attack_surface]\n");
  fprintf(fp, "enabled = %s\n", cfg->attack_surface.enabled ? "true" : "false");
  fprintf(fp, "listeners_enabled = %s\n", cfg->attack_surface.listeners_enabled ? "true" : "false");
  fprintf(fp, "public_service_enabled = %s\n", cfg->attack_surface.public_service_enabled ? "true" : "false");
  fprintf(fp, "local_admins_enabled = %s\n", cfg->attack_surface.local_admins_enabled ? "true" : "false");
  fprintf(fp, "services_enabled = %s\n", cfg->attack_surface.services_enabled ? "true" : "false");
  fprintf(fp, "shares_enabled = %s\n", cfg->attack_surface.shares_enabled ? "true" : "false");
  fprintf(fp, "browser_enabled = %s\n", cfg->attack_surface.browser_enabled ? "true" : "false");
  fprintf(fp, "software_enabled = %s\n", cfg->attack_surface.software_enabled ? "true" : "false");
  fprintf(fp, "defender_enabled = %s\n", cfg->attack_surface.defender_enabled ? "true" : "false");
  fprintf(fp, "egress_enabled = %s\n", cfg->attack_surface.egress_enabled ? "true" : "false");
  fprintf(fp, "\n[shellcode_detector]\n");
  fprintf(fp, "enabled = %s\n", cfg->shellcode_detector.enabled ? "true" : "false");
  fprintf(fp, "pmfe_followup_enabled = %s\n", cfg->shellcode_detector.pmfe_followup_enabled ? "true" : "false");
  fprintf(fp, "pmfe_heuristic_threshold = %.2f\n", cfg->shellcode_detector.pmfe_heuristic_threshold);
  fprintf(fp, "flow_scan_first_bytes = %u\n", cfg->shellcode_detector.flow_scan_first_bytes);
  fprintf(fp, "reassembly_max_flows = %u\n", cfg->shellcode_detector.reassembly_max_flows);
  fprintf(fp, "reassembly_memory_limit_kb = %u\n", cfg->shellcode_detector.reassembly_memory_limit_kb);
  fprintf(fp, "reassembly_idle_timeout_s = %u\n", cfg->shellcode_detector.reassembly_idle_timeout_s);
  fprintf(fp, "detector_threads = %u\n", cfg->shellcode_detector.detector_threads);
  fprintf(fp, "scan_queue_capacity = %u\n", cfg->shellcode_detector.scan_queue_capacity);
  fprintf(fp, "\n[webshell_detector]\n");
  fprintf(fp, "enabled = %s\n", cfg->webshell_detector.enabled ? "true" : "false");
  edr_agent_write_toml_string(fp, "roots", cfg->webshell_detector.roots);
  if (ferror(fp) || fflush(fp)) return edr_config_atomic_finish(fp, tmp_path, path, 1);

  memset(&check, 0, sizeof(check));
  ce = edr_config_load(tmp_path, &check);
  edr_config_free_heap(&check);
  return edr_config_atomic_finish(fp, tmp_path, path, ce != EDR_OK);
}

static void edr_agent_apply_config_recovery_safe_mode(EdrConfig *cfg) {
  if (!cfg) {
    return;
  }
  cfg->collection.etw_enabled = false;
  cfg->collection.etw_dns_client_provider = false;
  cfg->collection.etw_powershell_provider = false;
  cfg->collection.etw_amsi_provider = false;
  cfg->collection.etw_schannel_provider = false;
  cfg->collection.etw_security_audit_provider = false;
  cfg->collection.etw_wmi_provider = false;
  cfg->collection.etw_tcpip_provider = false;
  cfg->collection.etw_firewall_provider = false;
  cfg->collection.ebpf_enabled = false;
  cfg->collection.auditd_enabled = false;
  cfg->collection.max_event_queue_size = 512u;
  cfg->collection.adaptive_enabled = false;
  cfg->ave.enabled = false;
  cfg->ave.behavior_monitor_enabled = false;
  cfg->command.allow_dangerous = false;
  cfg->command.allow_rtq_readonly = true;
  cfg->command.allow_lifecycle_maintenance = true;
  cfg->forensic_auto.enabled = false;
  cfg->attack_surface.enabled = false;
  cfg->shellcode_detector.enabled = false;
  cfg->webshell_detector.enabled = false;
  cfg->resource_limit.cpu_limit_percent = 1u;
  cfg->resource_limit.memory_limit_mb = 100u;
  cfg->resource_limit.pmfe_scans_per_min = 0u;
  cfg->resource_limit.webshell_scan_mb_per_min = 0u;
  cfg->resource_limit.shellcode_packets_per_sec = 0u;
  cfg->health_monitor.enabled = true;
  snprintf(cfg->health_monitor.profile, sizeof(cfg->health_monitor.profile), "%s", "basic");
  cfg->health_monitor.interval_s = 60u;
  cfg->health_monitor.expires_at_unix_ms = 0u;
  snprintf(cfg->health_monitor.request_id, sizeof(cfg->health_monitor.request_id), "%s", "config-recovery");
}

static char *edr_agent_trim(char *s) {
  char *e;
  if (!s) {
    return s;
  }
  while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') {
    s++;
  }
  e = s + strlen(s);
  while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) {
    *--e = '\0';
  }
  return s;
}

static void edr_agent_strip_toml_value(char *raw, char *out, size_t cap) {
  char *p;
  size_t o = 0u;
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  p = edr_agent_trim(raw);
  if (!p || !p[0]) {
    return;
  }
  if (*p == '"') {
    p++;
    while (*p && o + 1u < cap) {
      if (*p == '"' && (p == raw || p[-1] != '\\')) {
        break;
      }
      if (*p == '\\' && p[1]) {
        p++;
      }
      out[o++] = *p++;
    }
    out[o] = '\0';
    return;
  }
  while (*p && *p != '#' && o + 1u < cap) {
    out[o++] = *p++;
  }
  out[o] = '\0';
  p = edr_agent_trim(out);
  if (p != out) {
    memmove(out, p, strlen(p) + 1u);
  }
}

static int edr_agent_parse_bool_value(const char *v, bool *out) {
  if (!v || !out) {
    return 0;
  }
  if (strcmp(v, "true") == 0 || strcmp(v, "1") == 0 || strcmp(v, "yes") == 0) {
    *out = true;
    return 1;
  }
  if (strcmp(v, "false") == 0 || strcmp(v, "0") == 0 || strcmp(v, "no") == 0) {
    *out = false;
    return 1;
  }
  return 0;
}

static int edr_agent_extract_scalar_from_broken_toml(const char *path, EdrConfig *cfg) {
  FILE *fp;
  char line[4096];
  char section[64] = "";
  int count = 0;
  if (!path || !path[0] || !cfg) {
    return 0;
  }
  fp = fopen(path, "r");
  if (!fp) {
    return 0;
  }
  while (fgets(line, sizeof(line), fp)) {
    char *p = edr_agent_trim(line);
    char *eq;
    char key[128];
    char val[2048];
    size_t key_len;
    if (!p || !p[0] || *p == '#') {
      continue;
    }
    if (*p == '[' && p[1] != '[') {
      char *end = strchr(p, ']');
      if (end) {
        size_t n = (size_t)(end - p - 1);
        if (n >= sizeof(section)) {
          n = sizeof(section) - 1u;
        }
        memcpy(section, p + 1, n);
        section[n] = '\0';
      }
      continue;
    }
    eq = strchr(p, '=');
    if (!eq) {
      continue;
    }
    key_len = (size_t)(eq - p);
    while (key_len > 0u && (p[key_len - 1u] == ' ' || p[key_len - 1u] == '\t')) {
      key_len--;
    }
    if (key_len == 0u || key_len >= sizeof(key)) {
      continue;
    }
    memcpy(key, p, key_len);
    key[key_len] = '\0';
    edr_agent_strip_toml_value(eq + 1, val, sizeof(val));
    if (!val[0]) {
      continue;
    }
#define EDR_REC_STR(sec, name, dst)                         \
    if (strcmp(section, (sec)) == 0 && strcmp(key, (name)) == 0) { \
      edr_agent_copy_string((dst), sizeof(dst), val);       \
      count++;                                              \
      continue;                                             \
    }
    EDR_REC_STR("server", "address", cfg->server.address)
    EDR_REC_STR("server", "ca_cert", cfg->server.ca_cert)
    EDR_REC_STR("server", "client_cert", cfg->server.client_cert)
    EDR_REC_STR("server", "client_key", cfg->server.client_key)
    EDR_REC_STR("server", "client_key_provider", cfg->server.client_key_provider)
    EDR_REC_STR("agent", "endpoint_id", cfg->agent.endpoint_id)
    EDR_REC_STR("agent", "tenant_id", cfg->agent.tenant_id)
    EDR_REC_STR("platform", "rest_base_url", cfg->platform.rest_base_url)
    EDR_REC_STR("platform", "base_urls_csv", cfg->platform.base_urls_csv)
    EDR_REC_STR("platform", "relay_url", cfg->platform.relay_url)
    EDR_REC_STR("platform", "proxy_mode", cfg->platform.proxy_mode)
    EDR_REC_STR("platform", "proxy_url", cfg->platform.proxy_url)
    EDR_REC_STR("platform", "rest_bearer_token", cfg->platform.rest_bearer_token)
    EDR_REC_STR("offline", "queue_db_path", cfg->offline.queue_db_path)
    EDR_REC_STR("offline", "evidence_cache_path", cfg->offline.evidence_cache_path)
    EDR_REC_STR("logging", "log_dir", cfg->logging.log_dir)
    EDR_REC_STR("command", "signing_public_key_path", cfg->command.signing_public_key_path)
#undef EDR_REC_STR
    if (strcmp(section, "server") == 0 && strcmp(key, "grpc_enabled") == 0) {
      if (edr_agent_parse_bool_value(val, &cfg->server.grpc_enabled)) count++;
    } else if (strcmp(section, "server") == 0 && strcmp(key, "grpc_insecure") == 0) {
      if (edr_agent_parse_bool_value(val, &cfg->server.grpc_insecure)) count++;
    } else if (strcmp(section, "health_monitor") == 0 && strcmp(key, "enabled") == 0) {
      if (edr_agent_parse_bool_value(val, &cfg->health_monitor.enabled)) count++;
    } else if (strcmp(section, "health_monitor") == 0 && strcmp(key, "profile") == 0) {
      edr_agent_copy_string(cfg->health_monitor.profile, sizeof(cfg->health_monitor.profile), val);
      count++;
    } else if (strcmp(section, "health_monitor") == 0 && strcmp(key, "interval_s") == 0) {
      long v = atol(val);
      if (v >= 30 && v <= 3600) {
        cfg->health_monitor.interval_s = (uint32_t)v;
        count++;
      }
    }
  }
  fclose(fp);
  return count;
}

static int edr_agent_save_last_good_config(EdrAgent *agent, const char *source_path) {
  char lkg[1100];
  if (!agent || !source_path || !source_path[0]) {
    return -1;
  }
  edr_agent_state_file_path(source_path, "last_good_agent.toml", lkg, sizeof(lkg));
  return edr_agent_copy_file(source_path, lkg);
}

static EdrError edr_agent_try_last_good_config(EdrAgent *agent, const char *load_path, const char *reason) {
  char lkg[1100];
  EdrError ce;
  if (!agent || !load_path || !load_path[0]) {
    return EDR_ERR_CONFIG_PARSE;
  }
  edr_agent_state_file_path(load_path, "last_good_agent.toml", lkg, sizeof(lkg));
  ce = edr_config_load(lkg, &agent->cfg);
  if (ce != EDR_OK) {
    return ce;
  }
  agent->config_recovery_active = 1;
  agent->config_recovery_safe_mode = 0;
  agent->config_recovery_last_good_used = 1;
  agent->config_recovery_auto_repaired = 0;
  snprintf(agent->config_recovery_mode, sizeof(agent->config_recovery_mode), "%s", "last_good");
  edr_agent_copy_string(agent->config_recovery_reason, sizeof(agent->config_recovery_reason), reason);
  edr_agent_copy_string(agent->config_recovery_source, sizeof(agent->config_recovery_source), lkg);
  fprintf(stderr, "[config] strict load failed; using last-known-good config: %s\n", lkg);
  return EDR_OK;
}

static EdrError edr_agent_recover_config(EdrAgent *agent, const char *load_path, EdrError strict_error) {
  char reason[256];
  char recovered[1100];
  char backup[1100];
  int fields;
  snprintf(reason, sizeof(reason), "strict TOML load failed: %d", (int)strict_error);
  if (!agent) {
    return EDR_ERR_INVALID_ARG;
  }
  if (edr_agent_try_last_good_config(agent, load_path, reason) == EDR_OK) {
    return EDR_OK;
  }
  (void)edr_config_load(NULL, &agent->cfg);
  edr_agent_apply_config_recovery_safe_mode(&agent->cfg);
  fields = edr_agent_extract_scalar_from_broken_toml(load_path, &agent->cfg);
  if (agent->cfg.health_monitor.interval_s < 30u) {
    agent->cfg.health_monitor.interval_s = 60u;
  }
  agent->cfg.health_monitor.enabled = true;
  agent->config_recovery_active = 1;
  agent->config_recovery_safe_mode = 1;
  agent->config_recovery_last_good_used = 0;
  agent->config_recovery_fields_extracted = fields;
  snprintf(agent->config_recovery_mode, sizeof(agent->config_recovery_mode), "%s",
           fields > 0 ? "safe_extracted" : "safe_defaults");
  edr_agent_copy_string(agent->config_recovery_reason, sizeof(agent->config_recovery_reason), reason);
  edr_agent_copy_string(agent->config_recovery_source, sizeof(agent->config_recovery_source),
                        load_path ? load_path : "");
  if (load_path && load_path[0]) {
    char invalid_suffix[80];
    edr_agent_neighbor_file_path(load_path, ".recovered", recovered, sizeof(recovered));
    if (edr_agent_write_config_snapshot(recovered, &agent->cfg) == 0) {
      agent->config_recovery_auto_repaired = 1;
      edr_agent_copy_string(agent->config_recovery_recovered_path,
                            sizeof(agent->config_recovery_recovered_path), recovered);
    }
    snprintf(invalid_suffix, sizeof(invalid_suffix), ".invalid.%llu",
             (unsigned long long)time(NULL));
    edr_agent_neighbor_file_path(load_path, invalid_suffix, backup, sizeof(backup));
    if (edr_agent_copy_file(load_path, backup) == 0) {
      edr_agent_copy_string(agent->config_recovery_backup_path,
                            sizeof(agent->config_recovery_backup_path), backup);
    }
  }
  fprintf(stderr,
          "[config] strict load failed; recovery mode=%s extracted_fields=%d recovered=%s\n",
          agent->config_recovery_mode, fields,
          agent->config_recovery_recovered_path[0] ? agent->config_recovery_recovered_path : "-");
  return EDR_OK;
}

/* AVE 行为裁决中判定为“进程注入类”的 behavior_flags 掩码（纯注入技法，不含
 * DNS 隧道 / LSASS dump / NTDS 等凭证/外泄类，避免误把非注入信号回灌注入序列）。 */
#define EDR_AVE_BEH_INJECTION_MASK                                                   \
  (AVE_BEH_INJECT_LSASS | AVE_BEH_ALLOC_EXEC_REMOTE | AVE_BEH_CREATE_REMOTE_THREAD | \
   AVE_BEH_MODULE_STOMP | AVE_BEH_HOLLOW_PROCESS | AVE_BEH_REFLECTIVE_LOAD)
/* 凭证转储类裁决（纯转储，非注入）：LSASS 内存转储 / NTDS / SAM。INJECT_LSASS 归注入掩码。 */
#define EDR_AVE_BEH_CREDACCESS_MASK (AVE_BEH_LSASS_DUMP | AVE_BEH_NTDS_ACCESS | AVE_BEH_SAM_DUMP)

static void AVE_CALL edr_agent_on_behavior_alert(const AVEBehaviorAlert *alert, void *user_data) {
  (void)user_data;
  /* The Agent callback is the single transport owner for AVE verdicts. */
  edr_behavior_alert_emit_to_batch(alert);
  if (alert) {
    int64_t now_ns = (int64_t)time(NULL) * 1000000000LL;
    EdrBaselineObservation obs;
    EdrBaselineVerdict verdict;
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = now_ns;
    obs.child_family_hash = (uint64_t)alert->pid;
    obs.hard_ioa_score = 0.95f;
    (void)edr_local_baseline_runtime_evaluate(&obs, &verdict);
    edr_local_baseline_runtime_on_alert(now_ns);
  }
  /* AVE 裁决回灌：Windows 上注入/凭证转储由 AVE 引擎内部多事件推理得出裁决，不以离散
   * 事件流经 process_one_slot。此处仅在这两类高价值裁决（低频、高置信）时：
   *   1) 对已核实的进程代际提升自适应采集，使其后续 net/file 事件可获额外准入，跨引擎关联
   *      （注入后外联 / 凭证转储后外联）方能拿到第二步事件；
   *   2) 把信号回灌关联引擎（经无锁 pending 环，实际入表在预处理线程）。
   * 非命中裁决零额外开销（两次位与判断）；不新增采集、无新线程、不碰 ETW 热路径。 */
  {
    const uint32_t bf = alert ? alert->behavior_flags : 0u;
    if (!alert || alert->pid == 0u) {
      return;
    }
    if ((bf & (EDR_AVE_BEH_INJECTION_MASK | EDR_AVE_BEH_CREDACCESS_MASK)) == 0u) {
      return; /* 非注入/凭证裁决，无需回灌 */
    }
    /* 独立开关：EDR_CORRELATION_INJECT_FEEDBACK=0 单独关掉 AVE 回灌（含提采集），
     * 不影响其余关联规则。用于评估 AVE 判定误报率期间灰度/回滚。默认开。 */
    if (!edr_correlation_inject_feedback_enabled()) {
      return;
    }
    EdrLiveProcessGeneration generation =
        edr_correlation_ave_generation(alert->pid, alert->timestamp_ns);
    if (bf & EDR_AVE_BEH_INJECTION_MASK) {
      const char *tech = (bf & AVE_BEH_HOLLOW_PROCESS)         ? "hollowing"
                         : (bf & AVE_BEH_REFLECTIVE_LOAD)      ? "reflective"
                         : (bf & AVE_BEH_INJECT_LSASS)         ? "lsass"
                         : (bf & AVE_BEH_CREATE_REMOTE_THREAD) ? "remote_thread"
                         : (bf & AVE_BEH_ALLOC_EXEC_REMOTE)    ? "alloc_exec"
                         : (bf & AVE_BEH_MODULE_STOMP)         ? "module_stomp"
                                                               : "generic";
      edr_adaptive_collection_raise_for_generation(4, "R-CORR-INJECT", &generation);
      edr_correlation_note_injection_for_generation(alert->pid, &generation, alert->process_name,
                                                   alert->timestamp_ns, tech);
    }
    if (bf & EDR_AVE_BEH_CREDACCESS_MASK) {
      /* 凭证转储 → 合成凭证访问信号，接入 R-CORR-CRED-EXFIL-001（凭证访问后外联）。
       * 覆盖 LSASS 内存转储这一头号手法（无落地文件，file_read 规则抓不到）。 */
      const char *ctech = (bf & AVE_BEH_LSASS_DUMP)    ? "lsass_dump"
                          : (bf & AVE_BEH_NTDS_ACCESS) ? "ntds"
                          : (bf & AVE_BEH_SAM_DUMP)    ? "sam_dump"
                                                       : "cred_access";
      edr_adaptive_collection_raise_for_generation(4, "R-CORR-CRED", &generation);
      edr_correlation_note_cred_access(alert->pid, alert->process_name, alert->timestamp_ns, ctech);
    }
  }
}

static void edr_agent_register_ave_behavior_callbacks(EdrAgent *agent) {
  if (!agent || !agent->cfg.ave.behavior_monitor_enabled) {
    AVEStatus st;
    memset(&st, 0, sizeof(st));
    (void)AVE_GetStatus(&st);
    fprintf(stderr, "[ave] behavior_monitor=0 mode=rules_and_heuristics l4_th=%.2f\n",
            agent ? (double)agent->cfg.ave.l4_realtime_anomaly_threshold : 0.0);
    return;
  }
  AVECallbacks callbacks;
  memset(&callbacks, 0, sizeof(callbacks));
  callbacks.on_behavior_alert = edr_agent_on_behavior_alert;
  callbacks.user_data = agent;

  int cr = AVE_RegisterCallbacks(&callbacks);
  if (cr != AVE_OK) {
    fprintf(stderr, "[ave] AVE_RegisterCallbacks failed: %d\n", cr);
    return;
  }
  int mr = AVE_StartBehaviorMonitor();
  if (mr != AVE_OK) {
    fprintf(stderr, "[ave] AVE_StartBehaviorMonitor failed: %d\n", mr);
  }
  AVEStatus st;
  memset(&st, 0, sizeof(st));
  (void)AVE_GetStatus(&st);
  fprintf(stderr, "[ave] on_behavior_alert=1 behavior_monitor=%d mode=rules_and_heuristics l4_th=%.2f\n",
          st.behavior_monitor_running ? 1 : 0,
          agent ? (double)agent->cfg.ave.l4_realtime_anomaly_threshold : 0.0);
}

static void edr_agent_apply_event_filter_config(const EdrConfig *cfg) {
  EdrWindowsEventFilterConfig fc;
  memset(&fc, 0, sizeof(fc));
  if (!cfg) {
    edr_windows_event_policy_configure(NULL);
    return;
  }
  fc.enabled = cfg->event_filter.enabled ? 1u : 0u;
  fc.agent_internal_forensic = cfg->event_filter.agent_internal_forensic ? 1u : 0u;
  fc.low_value_file_process = cfg->event_filter.low_value_file_process ? 1u : 0u;
  fc.low_value_file_suffix = cfg->event_filter.low_value_file_suffix ? 1u : 0u;
  fc.temp_xml = cfg->event_filter.temp_xml ? 1u : 0u;
  fc.disable_builtin_windows_noise = cfg->event_filter.builtin_windows_noise ? 0u : 1u;
  fc.disable_builtin_registry_noise = cfg->event_filter.builtin_registry_noise ? 0u : 1u;
  fc.disable_powershell_startup_cache_noise =
      cfg->event_filter.powershell_startup_cache_noise ? 0u : 1u;
  snprintf(fc.version, sizeof(fc.version), "%s", cfg->event_filter.version);
  snprintf(fc.low_value_process_names, sizeof(fc.low_value_process_names), "%s",
           cfg->event_filter.low_value_process_names);
  snprintf(fc.low_value_suffixes, sizeof(fc.low_value_suffixes), "%s",
           cfg->event_filter.low_value_suffixes);
  snprintf(fc.temp_xml_patterns, sizeof(fc.temp_xml_patterns), "%s",
           cfg->event_filter.temp_xml_patterns);
  snprintf(fc.agent_internal_patterns, sizeof(fc.agent_internal_patterns), "%s",
           cfg->event_filter.agent_internal_patterns);
  snprintf(fc.low_value_noise_dirs, sizeof(fc.low_value_noise_dirs), "%s",
           cfg->event_filter.low_value_noise_dirs);
  snprintf(fc.low_value_process_path_rules, sizeof(fc.low_value_process_path_rules), "%s",
           cfg->event_filter.low_value_process_path_rules);
  snprintf(fc.low_value_registry_keys, sizeof(fc.low_value_registry_keys), "%s",
           cfg->event_filter.low_value_registry_keys);
  snprintf(fc.noise_exclude_paths, sizeof(fc.noise_exclude_paths), "%s",
           cfg->event_filter.noise_exclude_paths);
  snprintf(fc.noise_exclude_processes, sizeof(fc.noise_exclude_processes), "%s",
           cfg->event_filter.noise_exclude_processes);
  edr_windows_event_policy_configure(&fc);
}

EdrAgent *edr_agent_create(void) {
  return (EdrAgent *)calloc(1, sizeof(EdrAgent));
}

void edr_agent_destroy(EdrAgent *agent) {
  if (!agent) {
    return;
  }
  if (agent->collector_started) {
    if (!edr_collector_stop(NULL)) {
      fprintf(stderr, "[agent] destroy deferred: collector still owns dependencies\n");
      return;
    }
    agent->collector_started = 0;
  }
  if (!edr_preprocess_stop()) {
    fprintf(stderr, "[agent] destroy deferred: preprocessing still owns dependencies\n");
    return;
  }
  if (AVE_DrainBehaviorMonitor(30000u) != AVE_OK) {
    fprintf(stderr, "[agent] destroy deferred: AVE still owns dependencies\n");
    return;
  }
  edr_p0_rule_ir_shutdown();
  edr_self_protect_shutdown();
  edr_resource_shutdown();
  AVE_Shutdown();
  edr_event_bus_destroy(agent->event_bus);
  edr_config_free_heap(&agent->cfg);
  free(agent->config_path);
  free(agent->cached_remote_body);
  free(agent);
}

/* 取证采集器按需下载环境初始化：
 * - 导出 agent 配置的 ca_cert 到 EDR_FORENSIC_CA_CERT 供 curl --cacert 使用，避免私有 CA 校验失败。
 * - 不再把 EDR_FORENSIC_COLLECTOR_MANIFEST_URL / EDR_FORENSIC_ADAPTER_MANIFEST_URL 冻结在
 *   启动时的 rest_base_url 上；未显式配置 env 时由 deep_collector.c 的 dc_effective_manifest_url()
 *   实时读取 edr_ingest_http_get_rest_base()，从而自动跟随路由故障切换后的活跃节点。 */
static void edr_agent_derive_forensic_manifest_env(const EdrConfig *cfg) {
  if (!cfg) {
    return;
  }
  /* 取证下载(dc_download 裸 curl)需信任平台 CA——把 agent 配置里的 ca_cert 导出供其 --cacert 使用，
   * 否则私有 CA(如 mkcert)下 manifest/二进制拉取会 TLS 校验失败。已显式设置则不覆盖。 */
  const char *ca_env = getenv("EDR_FORENSIC_CA_CERT");
  if (!(ca_env && ca_env[0]) && cfg->server.ca_cert[0]) {
#if defined(_WIN32)
    _putenv_s("EDR_FORENSIC_CA_CERT", cfg->server.ca_cert);
#else
    setenv("EDR_FORENSIC_CA_CERT", cfg->server.ca_cert, 1);
#endif
  }
}

EdrError edr_agent_init(EdrAgent *agent, const char *config_path) {
  if (!agent) {
    return EDR_ERR_INVALID_ARG;
  }
  if (config_path && config_path[0]) {
    agent->config_path = EDR_AGENT_STRDUP(config_path);
    if (!agent->config_path) {
      return EDR_ERR_INTERNAL;
    }
  }
  {
    const char *load_path =
        (config_path && config_path[0]) ? config_path : NULL;
    EdrError ce = edr_config_load(load_path, &agent->cfg);
    if (ce != EDR_OK) {
      EdrError re = edr_agent_recover_config(agent, load_path, ce);
      if (re != EDR_OK) {
        return ce;
      }
    } else {
      edr_agent_clear_config_recovery(agent);
      (void)edr_agent_save_last_good_config(agent, load_path);
    }
    agent->config_mtime = (time_t)0;
    if (load_path) {
      struct stat st;
      if (stat(load_path, &st) == 0) {
        agent->config_mtime = st.st_mtime;
      }
      char fp[80];
      edr_config_fingerprint(load_path, fp, sizeof(fp));
      if (fp[0]) {
        fprintf(stderr, "[config] fingerprint=%s path=%s\n", fp, load_path);
      }
    }
  }
  /* Bind only accepted startup configuration; parsing and reload validation
   * alone do not alter the active storage environment. */
  agent->storage_startup_policy.owner_budget_mb = agent->cfg.offline.command_state_owner_budget_mb;
  agent->storage_startup_policy.min_free_mb = agent->cfg.offline.storage_min_free_mb;
  agent->storage_startup_policy.selected_hours = agent->cfg.offline.evidence_cache_selected_retention_hours;
  int storage_policy_rc = edr_storage_policy_apply(&agent->cfg, EDR_STORAGE_POLICY_STARTUP);
  if (storage_policy_rc == -1) return EDR_ERR_INTERNAL;
  if (storage_policy_rc == -2)
    fprintf(stderr, "[storage] command owner accounting unavailable; disk admission held\n");
  edr_detection_apply_profile(&agent->cfg);
  edr_policy_v2_configure(&agent->cfg);
  edr_correlation_set_adaptive_raise_fn(edr_adaptive_collection_raise_for_generation);
  edr_preprocess_set_adaptive_network_admit_fn(edr_adaptive_collection_should_admit_record);
  if (agent->cfg.correlation.configured) {
    edr_correlation_configure(agent->cfg.correlation.enabled ? 1 : 0,
                              agent->cfg.correlation.inject_feedback_enabled ? 1 : 0);
  }
  edr_self_protect_init();
  edr_agent_derive_forensic_manifest_env(&agent->cfg);
  edr_deep_collector_schedule_runtime_refresh();
  edr_adaptive_collection_configure(&agent->cfg);
  edr_agent_apply_event_filter_config(&agent->cfg);
  edr_local_evidence_cache_apply_policy(&agent->cfg.evidence_cache);
  edr_local_evidence_cache_configure_adaptive_retention(
      agent->cfg.offline.evidence_cache_adaptive_retention_enabled ? 1 : 0,
      agent->cfg.offline.evidence_cache_adaptive_retention_min_hours,
      agent->cfg.offline.evidence_cache_adaptive_retention_max_hours,
      agent->cfg.offline.evidence_cache_adaptive_target_utilization_bps);
  edr_local_evidence_cache_set_process_flood_limit(agent->cfg.offline.process_flood_per_min);
  edr_resource_init(&agent->cfg);
  {
    int ar = AVE_InitFromEdrConfig(&agent->cfg);
    if (ar != AVE_OK) {
      fprintf(stderr, "[ave] AVE_InitFromEdrConfig failed: %d\n", ar);
    } else {
      edr_agent_register_ave_behavior_callbacks(agent);
    }
  }
#ifdef _WIN32
  agent->event_bus = edr_event_bus_create_windows_collector(agent->cfg.collection.max_event_queue_size);
#else
  agent->event_bus = edr_event_bus_create(agent->cfg.collection.max_event_queue_size);
#endif
  if (!agent->event_bus) {
    AVE_Shutdown();
    edr_resource_shutdown();
    edr_self_protect_shutdown();
    return EDR_ERR_INTERNAL;
  }
  edr_self_protect_apply_config(&agent->cfg);
  edr_self_protect_set_event_bus(agent->event_bus);
  return EDR_OK;
}

static void edr_agent_poll_config_reload(EdrAgent *agent, uint64_t *last_reload_ns);
static void edr_agent_poll_remote_config(EdrAgent *agent, uint64_t *last_remote_ns,
                                         uint64_t *last_health_ns);
static void edr_agent_poll_rules(EdrAgent *agent, uint64_t *last_rules_ns);
static void edr_agent_poll_p0_bundle(EdrAgent *agent, uint64_t *last_p0_bundle_ns);
static void edr_agent_poll_sensor_interest(EdrAgent *agent, uint64_t *last_sensor_interest_ns);
static void edr_agent_poll_attack_surface(EdrAgent *agent);
static void edr_agent_poll_heartbeat(EdrAgent *agent, uint64_t *last_heartbeat_ns);
static void edr_agent_poll_engine_health(EdrAgent *agent, uint64_t *last_health_ns, int force);

static const char *edr_agent_native_architecture(const char *process_architecture,
                                                 int *emulated) {
  if (emulated) *emulated = 0;
#ifdef _WIN32
  typedef BOOL(WINAPI *PFN_IsWow64Process2)(HANDLE, USHORT *, USHORT *);
  HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
  PFN_IsWow64Process2 query = kernel
      ? (PFN_IsWow64Process2)GetProcAddress(kernel, "IsWow64Process2")
      : NULL;
  USHORT process_machine = 0;
  USHORT native_machine = 0;
  if (query && query(GetCurrentProcess(), &process_machine, &native_machine)) {
    if (emulated) *emulated = process_machine != IMAGE_FILE_MACHINE_UNKNOWN;
    if (native_machine == IMAGE_FILE_MACHINE_ARM64) return "arm64";
    if (native_machine == IMAGE_FILE_MACHINE_AMD64) return "amd64";
    if (native_machine == IMAGE_FILE_MACHINE_I386) return "386";
  }
#endif
  return process_architecture;
}

static int edr_agent_capability_manifest_json(const EdrAgent *agent,
                                              const EdrIngestHttpRuntime *http_rt,
                                              const EdrEvidenceCacheStatus *evidence_status,
                                              char *out, size_t out_cap) {
  if (!out || out_cap == 0u) return -1;
#ifdef _WIN32
  const char *platform = "windows";
#elif defined(__APPLE__)
  const char *platform = "darwin";
#else
  const char *platform = "linux";
#endif
#if defined(_M_ARM64) || defined(_ARM64_) || defined(__aarch64__)
  const char *architecture = "arm64";
#elif defined(_M_X64) || defined(_AMD64_) || defined(__x86_64__)
  const char *architecture = "amd64";
#else
  const char *architecture = "unknown";
#endif
  int architecture_emulated = 0;
  const char *native_architecture =
      edr_agent_native_architecture(architecture, &architecture_emulated);
  if (native_architecture && strcmp(native_architecture, architecture) != 0) {
    architecture_emulated = 1;
  }
#ifdef EDR_HAVE_PCRE2
  const int pcre2_build = 1;
#else
  const int pcre2_build = 0;
#endif
  const char *pcre2_release_class = pcre2_build ? "production" : "nonproduction_stub";
#ifdef EDR_HAVE_YARA
  const int yara_build = 1;
#else
  const int yara_build = 0;
#endif
  size_t yara_rules_count = 0u;
  char yara_rules_source[32];
  char yara_rules_error[192];
  yara_rules_source[0] = '\0';
  yara_rules_error[0] = '\0';
  int yara_rules_ready = yara_build &&
      edr_response_yara_runtime_status(NULL, 0u, &yara_rules_count,
                                       yara_rules_source, sizeof(yara_rules_source),
                                       yara_rules_error, sizeof(yara_rules_error));
  const char *yara_runtime = !yara_build ? "unavailable"
                               : yara_rules_ready ? "healthy" : "degraded";
  const int ort_build = 0;
#ifdef EDR_HAVE_SQLITE
  const int sqlite_build = 1;
#else
  const int sqlite_build = 0;
#endif
#ifdef EDR_HAVE_CURL_HTTP2
  const int http2_build = 1;
#else
  const int http2_build = 0;
#endif
#ifdef EDR_HAVE_ZSTD
  const int zstd_build = 1;
#else
  const int zstd_build = 0;
#endif
#if defined(EDR_HAVE_OPENSSL_HTTP) || defined(EDR_HAVE_OPENSSL_FL)
  const int signing_build = 1;
#else
  const int signing_build = 0;
#endif
#ifdef _WIN32
  const int windows_native = 1;
#else
  const int windows_native = 0;
#endif
#if defined(_WIN32) || defined(__linux__)
  const int inventory_native = 1;
#else
  const int inventory_native = 0;
#endif
  int rtq_policy = agent && (agent->cfg.command.allow_rtq_readonly ||
                              agent->cfg.command.allow_dangerous);
  /* This view reads only the durable local owner; a compiled SQLite backend
   * alone does not establish that the store opened successfully. */
  const char *parent_context_runtime = !sqlite_build ? "unavailable"
      : !rtq_policy ? "disabled"
      : evidence_status && evidence_status->db_open ? "healthy" : "unavailable";
  const char *command_enabled_env = getenv("EDR_CMD_ENABLED");
  const char *command_dangerous_env = getenv("EDR_CMD_DANGEROUS");
  int dangerous_policy = (agent && agent->cfg.command.allow_dangerous) ||
                         (command_enabled_env && command_enabled_env[0] == '1') ||
                         (command_dangerous_env && command_dangerous_env[0] == '1');
  const int response_command_build = windows_native || inventory_native;
  char response_command_capability[2304];
  if (edr_response_capability_manifest_json(response_command_build, dangerous_policy,
                                            response_command_capability,
                                            sizeof(response_command_capability)) < 0) {
    response_command_capability[0] = '\0';
  }
#ifdef __linux__
  if (edr_command_linux_containment_observation_available()) {
    size_t used = strlen(response_command_capability);
    snprintf(response_command_capability + used, sizeof(response_command_capability) - used,
      "\"containment_observation_v2\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":true,\"runtime_status\":\"idle\"},");
  }
  const char *listener_endpoint = getenv("EDR_MANUAL_LISTENER_ENDPOINT_ID");
  if (agent && listener_endpoint && *listener_endpoint &&
      strcmp(agent->cfg.agent.endpoint_id,"auto") &&
      !strcmp(listener_endpoint,agent->cfg.agent.endpoint_id) &&
      access("/proc/net/tcp", R_OK) == 0 && access("/proc/net/tcp6", R_OK) == 0) {
    size_t used = strlen(response_command_capability);
    snprintf(response_command_capability + used,sizeof(response_command_capability)-used,
      "\"listener_summary_v1\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":true,\"runtime_status\":\"idle\"},");
  }
#endif
  {
    size_t used = strlen(response_command_capability);
    int enabled = agent && agent->cfg.attack_surface.enabled;
    snprintf(response_command_capability + used, sizeof(response_command_capability) - used,
             "\"attack_surface_task_v1\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},",
             enabled ? "true" : "false", enabled ? "idle" : "disabled");
  }
#ifdef __linux__
  if (agent && agent->cfg.attack_surface.enabled) {
    size_t used = strlen(response_command_capability);
    snprintf(response_command_capability + used, sizeof(response_command_capability) - used,
      "\"attack_surface_schedule_v1\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":true,\"runtime_status\":\"idle\"},");
  }
#endif
  const char *lifecycle_enabled_env = getenv("EDR_LIFECYCLE_MAINTENANCE_ENABLED");
  int lifecycle_policy = windows_native && agent && agent->cfg.command.allow_lifecycle_maintenance;
  if (lifecycle_enabled_env && lifecycle_enabled_env[0] == '1') lifecycle_policy = windows_native;
  if (lifecycle_enabled_env && lifecycle_enabled_env[0] == '0') lifecycle_policy = 0;
  const int ort_policy = 0;
  int sqlite_policy = agent && agent->cfg.offline.queue_db_path[0];
  int velo_policy = edr_response_forensic_external_enabled();
  const int targeted_policy = dangerous_policy && (velo_policy || response_forensic_copy_paths_enabled());
  int yara_external_policy = edr_response_yara_external_enabled();
  int memory_command_build = windows_native || velo_policy;
  const char *allow_unsigned = getenv("EDR_COMMAND_ALLOW_UNSIGNED");
  int signing_policy = !(allow_unsigned && allow_unsigned[0] == '1');
  int public_key_configured = agent &&
      (agent->cfg.command.signing_public_key_pem[0] ||
       agent->cfg.command.signing_public_key_path[0]);
  int signing_key_configured = public_key_configured;
  if (!signing_key_configured) {
    const char *legacy_key = getenv("EDR_COMMAND_SIGNING_KEY");
    signing_key_configured = legacy_key && legacy_key[0];
  }
  const char *signing_runtime = !signing_build ? "unavailable"
                                : !signing_policy ? "disabled"
                                : signing_key_configured ? "healthy" : "degraded";
  /* Only the existing signed, task-scoped forensic purpose is eligible.
   * Idle describes readiness, never a successful upload or authority to
   * read a file. The durable task and expiry checks still run per upload. */
#if defined(EDR_HAVE_OPENSSL_HTTP) || defined(EDR_HAVE_CURL_HTTP2)
  const int artifact_upload_build = inventory_native && signing_build;
#else
  const int artifact_upload_build = 0;
#endif
  const int artifact_upload_policy = dangerous_policy && edr_command_dangerous_enabled() && signing_policy;
  const char *artifact_upload_runtime =
      !artifact_upload_build ? "unavailable" : !artifact_upload_policy ? "disabled" :
      !signing_key_configured || !http_rt || !http_rt->artifact_upload_transport_ready
          ? "unavailable" : "idle";
  int yara_command_build = yara_build || velo_policy;
  int yara_command_policy = yara_external_policy ? (velo_policy && artifact_upload_policy)
                                                  : (yara_build && yara_rules_ready);
  const char *yara_command_runtime = !yara_command_build ? "unavailable"
                                     : !yara_command_policy ? "degraded"
                                     : yara_external_policy ? artifact_upload_runtime : "healthy";
#ifdef __linux__
  if (signing_build && signing_policy && signing_key_configured &&
      http_rt && http_rt->alert_window_transport_ready) {
    size_t used = strlen(response_command_capability);
    snprintf(response_command_capability + used, sizeof(response_command_capability) - used,
        "\"alert_file_metadata_v1\":{\"code_supported\":true,\"build_supported\":true,"
        "\"policy_enabled\":true,\"runtime_status\":\"idle\"},");
  }
#endif
  if (windows_native && dangerous_policy && edr_command_dangerous_enabled() &&
      signing_build && signing_policy && signing_key_configured &&
      edr_ingest_http_case_original_ready()) {
    size_t used = strlen(response_command_capability);
    snprintf(response_command_capability + used, sizeof(response_command_capability) - used,
        "\"collect_case_original_v1\":{\"code_supported\":true,\"build_supported\":true,"
        "\"policy_enabled\":true,\"runtime_status\":\"idle\"},");
  }
  int window_build = sqlite_build && signing_build;
  int window_policy = agent && edr_command_rtq_readonly_enabled() && signing_policy;
  const char *window_runtime = !window_build ? "unavailable" : !window_policy ? "disabled" :
      signing_key_configured && evidence_status && evidence_status->db_open &&
      http_rt && http_rt->alert_window_transport_ready ? "healthy" : "unavailable";
  /* Never advertise ordinary paging for the protected P0-only store.
   * Both modes require the same signing and private transport checks. */
  char history_capability[256] = "";
  int history_ready = evidence_status &&
      (evidence_status->ordinary_history_open || evidence_status->ordinary_history_idle);
  if (windows_native && public_key_configured && !strcmp(window_runtime, "healthy") && evidence_status &&
      (history_ready || evidence_status->p0_script_available)) {
    snprintf(history_capability, sizeof(history_capability),
             "\"%s\":{\"code_supported\":true,\"build_supported\":true,"
             "\"policy_enabled\":true,\"runtime_status\":\"%s\"%s%s},",
             history_ready ? EDR_ORDINARY_HISTORY_COMMAND : EDR_P0_SCRIPT_ONLY_CAPABILITY,
             history_ready && !evidence_status->ordinary_history_open ? "idle" : "healthy",
             history_ready ? ",\"history_edges_v1\":true" : "",
             evidence_status->p0_script_available ? ",\"p0_script_v1\":true,\"p0_script_trigger_v1\":true,\"p0_script_post_v1\":true" : "");
  }
  char agent_update_script[4096];
  EdrAgentUpdateRuntimeInfo agent_update_info;
  (void)edr_agent_update_get_runtime_info(&agent_update_info, agent_update_script, sizeof(agent_update_script));
  char lifecycle_runtime_identity[65];
  memset(lifecycle_runtime_identity, 0, sizeof(lifecycle_runtime_identity));
  int lifecycle_runtime_ready = edr_agent_lifecycle_runtime_identity(lifecycle_runtime_identity);
  const char *lifecycle_runtime = !windows_native ? "unavailable"
                                  : !lifecycle_policy ? "disabled"
                                  : lifecycle_runtime_ready ? "healthy" : "degraded";
  /* Remote teardown is performed by the detached native finalizer, which
   * validates the Schannel store certificate again after the Agent exits.
   * Do not advertise that proof path as healthy from the package manifest
   * alone: the configured store, thumbprint, and live mTLS setup are all
   * required prerequisites. Windows still performs the actual chain and
   * endpoint trust verification during the finalizer preflight/attestation. */
  int lifecycle_attestation_ready = lifecycle_runtime_ready && agent && http_rt &&
      http_rt->mtls_configured &&
      strcmp(http_rt->mtls_status, "schannel_store_ready") == 0 &&
      agent->cfg.server.client_cert_store[0] &&
      agent->cfg.server.client_cert_thumbprint[0];
  const char *lifecycle_attestation_runtime = !windows_native ? "unavailable"
                                             : !lifecycle_policy ? "disabled"
                                             : lifecycle_attestation_ready ? "healthy" : "degraded";
  snprintf(agent_update_info.runtime_identity_sha256, sizeof(agent_update_info.runtime_identity_sha256), "%s", lifecycle_runtime_identity);
  char agent_update_manifest_fragment[1024];
  if (edr_agent_update_manifest_fragment(&agent_update_info, agent_update_manifest_fragment,
                                         sizeof(agent_update_manifest_fragment)) != 0) {
    agent_update_manifest_fragment[0] = '\0';
  }
  const char *ort_runtime = "unavailable";
  const char *http2_runtime = !http2_build ? "unavailable"
                              : !(http_rt && http_rt->http2_enabled) ? "disabled"
                              : http_rt->http2_negotiated ? "healthy" : "degraded";
  const char *zstd_runtime = !zstd_build ? "unavailable"
                             : !(http_rt && http_rt->zstd_requested) ? "idle"
                             : http_rt->zstd_available ? "healthy" : "degraded";
  EdrVelociraptorRuntime velo_rt;
  memset(&velo_rt, 0, sizeof(velo_rt));
  edr_deep_collector_get_velociraptor_runtime(&velo_rt);
  const char *velo_runtime = !velo_policy ? "disabled"
                             : !velo_rt.ready ? "unavailable"
                             : edr_deep_collector_is_running() ? "healthy" : "idle";
  const char *velo_query_runtime = !dangerous_policy ? "disabled"
                                   : !velo_rt.ready ? "unavailable"
                                   : edr_deep_collector_is_running() ? "healthy" : "idle";
  EdrAlertGovernorStats alert_stats;
  EdrShellcodeDetectorRuntime shellcode_rt;
  EdrWebshellDetectorRuntime webshell_rt;
  char endpoint_policy_capability[2048];
  char artifact_upload_capability[512];
  memset(&alert_stats, 0, sizeof(alert_stats));
  memset(&shellcode_rt, 0, sizeof(shellcode_rt));
  memset(&webshell_rt, 0, sizeof(webshell_rt));
  edr_alert_governor_get_stats(&alert_stats);
  edr_shellcode_detector_get_runtime(&shellcode_rt);
  edr_webshell_detector_get_runtime(&webshell_rt);
  snprintf(artifact_upload_capability, sizeof(artifact_upload_capability),
           "\"artifact_upload\":{\"code_supported\":true,\"build_supported\":%s,"
           "\"policy_enabled\":%s,\"runtime_status\":\"%s\","
           "\"request_signing_configured\":%s,\"upload_status\":\"%s\"},",
           artifact_upload_build ? "true" : "false",
           artifact_upload_policy ? "true" : "false", artifact_upload_runtime,
           http_rt && http_rt->request_signing_configured ? "true" : "false",
           http_rt && http_rt->upload_status[0] ? http_rt->upload_status : "unknown");
  snprintf(endpoint_policy_capability, sizeof(endpoint_policy_capability),
           "\"endpoint_policy\":{\"schema\":\"edr.endpoint.policy.v2\","
           "\"category_modes\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":true,\"runtime_status\":\"healthy\"},"
           "\"impact_block\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
           "\"ransomware_controls\":{\"behavior\":%s,\"mass_write\":%s,\"vss\":%s,\"spread\":%s,\"honey\":%s,\"forensic\":%s},"
           "\"attack_surface_collectors\":{\"listeners\":%s,\"public_service\":%s,\"local_admins\":%s,\"services\":%s,\"shares\":%s,\"browser\":%s,\"software\":%s,\"defender\":%s,\"egress\":%s}},",
           windows_native ? "true" : "false",
           agent && agent->cfg.policy_v2.impact_mode == EDR_POLICY_MODE_BLOCK ? "true" : "false",
           windows_native ? "healthy" : "unavailable",
           agent && agent->cfg.policy_v2.ransomware_behavior ? "true" : "false",
           agent && agent->cfg.policy_v2.ransomware_mass_write ? "true" : "false",
           inventory_native && agent && agent->cfg.policy_v2.ransomware_vss ? "true" : "false",
           agent && agent->cfg.policy_v2.ransomware_spread ? "true" : "false",
           agent && agent->cfg.policy_v2.ransomware_honey ? "true" : "false",
           agent && agent->cfg.policy_v2.ransomware_forensic ? "true" : "false",
           agent && agent->cfg.attack_surface.listeners_enabled ? "true" : "false",
           agent && agent->cfg.attack_surface.public_service_enabled ? "true" : "false",
           inventory_native && agent && agent->cfg.attack_surface.local_admins_enabled ? "true" : "false",
           inventory_native && agent && agent->cfg.attack_surface.services_enabled ? "true" : "false",
           inventory_native && agent && agent->cfg.attack_surface.shares_enabled ? "true" : "false",
           windows_native && agent && agent->cfg.attack_surface.browser_enabled ? "true" : "false",
           windows_native && agent && agent->cfg.attack_surface.software_enabled ? "true" : "false",
           windows_native && agent && agent->cfg.attack_surface.defender_enabled ? "true" : "false",
           agent && agent->cfg.attack_surface.egress_enabled ? "true" : "false");
  int written = snprintf(
      out, out_cap,
      "{\"schema\":\"edr.agent.capabilities.v1\",\"platform\":\"%s\",\"architecture\":\"%s\","
      "\"native_architecture\":\"%s\",\"emulated\":%s,"
      "\"telemetry\":{\"alert_governor\":{\"admitted\":%llu,\"suppressed\":%llu,"
      "\"summaries\":%llu,\"critical_bypassed\":%llu}},"
      "%s"
      "\"features\":{"
      "\"pcre2\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\",\"production_ready\":%s,\"release_class\":\"%s\"},"
      "\"yara\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,"
      "\"runtime_status\":\"%s\",\"rules_ready\":%s,\"rules_count\":%u,\"rules_source\":\"%s\"},"
      "\"shellcode_network\":{\"code_supported\":%s,\"build_supported\":%s,\"policy_enabled\":%s,"
      "\"runtime_status\":\"%s\",\"provider\":\"windivert\",\"windivert_source\":\"%s\",\"dll_loaded\":%s,"
      "\"driver_open\":%s,\"capture_threads\":%u,\"scan_workers\":%u,"
      "\"scan_queue_capacity\":%u,\"win32_error\":%u,\"detail\":\"%s\"},"
      "\"webshell\":{\"code_supported\":%s,\"build_supported\":%s,\"policy_enabled\":%s,"
      "\"runtime_status\":\"%s\",\"root_count\":%u,\"watch_count\":%u,\"detail\":\"%s\"},"
      "\"pmfe\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\","
      "\"result_schema\":\"pmfe_result_v1\",\"region_metadata\":%s,\"region_dump\":%s,\"yara_memory\":%s,"
      "\"vad_allocation_metadata\":%s,\"thread_start_snapshot\":%s,\"pe_reconstruction\":%s},"
      "\"onnxruntime\":{\"code_supported\":false,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"sqlite\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"http2\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"zstd\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"velociraptor\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"%s\","
      "\"binary_arch\":\"%s\",\"execution_mode\":\"%s\",\"emulation_supported\":%s,\"detail\":\"%s\","
      "\"network_packet_capture\":false},"
      "%s"
      "\"command_signing\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"}},"
      "\"commands\":{"
      "%s"
      "\"result_delivery_renewal\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":true,\"runtime_status\":\"%s\"},"
      "\"rtq_execute\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"healthy\"},"
      "\"" EDR_ALERT_WINDOW_COMMAND "\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\",\"window_gap_detail_v1\":true,\"coverage_gaps_v1\":true},"
      "%s"
      "\"parent_context_query_v1\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"rtq_registry\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"rtq_eventlog\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"yara_scan\":{\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\",\"artifact_upload_required\":%s},"
      "\"memory_dump\":{\"artifact_upload_required\":true,\"code_supported\":true,\"build_supported\":%s,\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"targeted_forensic\":{\"artifact_upload_required\":true,\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"healthy\"},"
      "\"targeted_forensic_file\":{\"artifact_upload_required\":true,\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"healthy\"},"
      "\"targeted_forensic_process\":{\"code_supported\":false,\"build_supported\":false,\"policy_enabled\":false,\"runtime_status\":\"unsupported\"},"
      "\"targeted_forensic_registry\":{\"code_supported\":false,\"build_supported\":false,\"policy_enabled\":false,\"runtime_status\":\"unsupported\"},"
      "\"targeted_forensic_memory\":{\"code_supported\":false,\"build_supported\":false,\"policy_enabled\":false,\"runtime_status\":\"unsupported\"},"
      "%s"
      "\"endpoint_lifecycle_v1\":{\"code_supported\":true,\"build_supported\":%s,"
      "\"policy_enabled\":%s,\"runtime_status\":\"%s\",\"actions\":[\"restart\",\"offboard\",\"uninstall\"]},"
      "\"endpoint_uninstall_attestation_v1\":{\"code_supported\":true,\"build_supported\":%s,"
      "\"policy_enabled\":%s,\"runtime_status\":\"%s\"},"
      "\"velociraptor_query\":{\"code_supported\":true,\"build_supported\":true,\"policy_enabled\":%s,\"runtime_status\":\"%s\"}}}",
      platform, architecture, native_architecture,
      architecture_emulated ? "true" : "false",
      (unsigned long long)alert_stats.admitted,
      (unsigned long long)alert_stats.suppressed,
      (unsigned long long)alert_stats.summaries,
      (unsigned long long)alert_stats.critical_bypassed,
      endpoint_policy_capability,
      pcre2_build ? "true" : "false", pcre2_build ? "true" : "false", pcre2_build ? "healthy" : "unavailable",
      pcre2_build ? "true" : "false", pcre2_release_class,
      yara_build ? "true" : "false", yara_build ? "true" : "false", yara_runtime,
      yara_rules_ready ? "true" : "false", (unsigned)yara_rules_count,
      yara_rules_source[0] ? yara_rules_source : "unavailable",
      shellcode_rt.code_supported ? "true" : "false", shellcode_rt.build_supported ? "true" : "false",
      shellcode_rt.policy_enabled ? "true" : "false",
      shellcode_rt.runtime_status[0] ? shellcode_rt.runtime_status : "unavailable",
      shellcode_rt.windivert_source[0] ? shellcode_rt.windivert_source : "none",
      shellcode_rt.dll_loaded ? "true" : "false", shellcode_rt.driver_open ? "true" : "false",
      shellcode_rt.capture_threads, shellcode_rt.scan_workers, shellcode_rt.scan_queue_capacity,
      shellcode_rt.win32_error,
      shellcode_rt.detail[0] ? shellcode_rt.detail : "unknown",
      webshell_rt.code_supported ? "true" : "false", webshell_rt.build_supported ? "true" : "false",
      webshell_rt.policy_enabled ? "true" : "false",
      webshell_rt.runtime_status[0] ? webshell_rt.runtime_status : "unavailable",
      webshell_rt.root_count, webshell_rt.watch_count,
      webshell_rt.detail[0] ? webshell_rt.detail : "unknown",
      inventory_native ? "true" : "false",
      (agent && agent->cfg.detection.pmfe_mode != 0 &&
       agent->cfg.resource_limit.pmfe_scans_per_min > 0u) ? "true" : "false",
      edr_pmfe_is_running() ? "healthy" : "disabled", windows_native ? "true" : "false",
      windows_native ? "true" : "false", yara_build ? "true" : "false",
      windows_native ? "true" : "false", windows_native ? "true" : "false",
      windows_native ? "true" : "false",
      ort_build ? "true" : "false", ort_policy ? "true" : "false", ort_runtime,
      sqlite_build ? "true" : "false", sqlite_policy ? "true" : "false", sqlite_build && sqlite_policy ? "healthy" : (sqlite_build ? "disabled" : "unavailable"),
      http2_build ? "true" : "false", http_rt && http_rt->http2_enabled ? "true" : "false", http2_runtime,
      zstd_build ? "true" : "false", http_rt && http_rt->zstd_requested ? "true" : "false", zstd_runtime,
      velo_policy ? "true" : "false", velo_runtime,
      velo_rt.binary_arch[0] ? velo_rt.binary_arch : "unavailable",
      velo_rt.execution_mode[0] ? velo_rt.execution_mode : "unavailable",
      velo_rt.emulation_supported ? "true" : "false",
      velo_rt.detail[0] ? velo_rt.detail : "unknown",
      artifact_upload_capability,
      signing_build ? "true" : "false", signing_policy ? "true" : "false", signing_runtime,
      response_command_capability,
      signing_build ? "true" : "false", !signing_build ? "unavailable" : signing_key_configured ? "healthy" : "degraded",
      rtq_policy ? "true" : "false",
      window_build ? "true" : "false", window_policy ? "true" : "false", window_runtime,
      history_capability,
      sqlite_build ? "true" : "false", rtq_policy ? "true" : "false", parent_context_runtime,
      windows_native ? "true" : "false", rtq_policy ? "true" : "false", windows_native ? "healthy" : "unavailable",
      windows_native ? "true" : "false", rtq_policy ? "true" : "false", windows_native ? "healthy" : "unavailable",
      yara_command_build ? "true" : "false", yara_command_policy ? "true" : "false",
      yara_command_runtime, yara_external_policy ? "true" : "false",
      memory_command_build ? "true" : "false", dangerous_policy ? "true" : "false",
      windows_native ? "healthy" : (velo_policy ? "idle" : "unavailable"),
      targeted_policy ? "true" : "false",
      dangerous_policy ? "true" : "false",
      agent_update_manifest_fragment,
      windows_native ? "true" : "false", lifecycle_policy ? "true" : "false", lifecycle_runtime,
      windows_native ? "true" : "false", lifecycle_policy ? "true" : "false", lifecycle_attestation_runtime,
      dangerous_policy ? "true" : "false", velo_query_runtime);
  if (written < 0 || (size_t)written >= out_cap) {
    out[0] = '\0';
    return -1;
  }
  return 0;
}

#ifndef EDR_HAVE_LINUX_COLLECTOR
static int edr_agent_collection_enabled(const EdrConfig *cfg) {
  if (!cfg) {
    return 0;
  }
  return cfg->collection.etw_enabled || cfg->collection.ebpf_enabled || cfg->collection.auditd_enabled;
}
#endif

static void edr_agent_queue_attack_surface(const char *reason, uint64_t now_ns);
#ifdef EDR_HAVE_LINUX_COLLECTOR
static void edr_agent_apply_linux_collectors(EdrAgent *agent) {
  EdrError rc = edr_collector_apply_linux_policy(agent->event_bus, &agent->cfg);
  if (rc == EDR_OK) agent->collector_started = 1;
  else fprintf(stderr, "[collector] Linux policy reconciliation failed: %d\n", (int)rc);
}

static int edr_linux_collectors_explicit(const EdrConfig *config) {
  return config->linux_collectors.inotify >= 0 || config->linux_collectors.auditd >= 0 ||
         config->linux_collectors.ebpf >= 0;
}
#else
static int edr_agent_restart_collector(EdrAgent *agent, const char *reason);
#endif

#ifdef _WIN32
static char *edr_agent_managed_bait_mapping_utf8(const wchar_t *mapping) {
  int size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, mapping, -1, NULL, 0, NULL, NULL);
  if (size <= 0 || (size_t)size > EDR_BAIT_LOCAL_MAPPINGS_MAX * (1024u + EDR_BAIT_LOCATION_ID_MAX + 1u)) return NULL;
  char *utf8 = malloc((size_t)size);
  if (utf8 && !WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, mapping, -1, utf8, size, NULL, NULL)) {
    free(utf8);
    return NULL;
  }
  return utf8;
}
#endif

static void edr_agent_poll_wfp_self_check(EdrAgent *agent) {
#ifdef _WIN32
  static uint64_t s_last_wfp_check_ns = 0u;
  if (!agent || !edr_policy_v2_ransomware_enabled("behavior")) return;
  uint64_t now = edr_monotonic_ns();
  if (s_last_wfp_check_ns != 0u && now - s_last_wfp_check_ns < 30000000000ULL) return;
  s_last_wfp_check_ns = now;
  const char *env_rec = getenv("EDR_WFP_AUTO_RECOVER");
  int auto_recover = (!env_rec || strcmp(env_rec, "0") != 0) ? 1 : 0;
  EdrWfpSelfCheckReport rep;
  if (edr_wfp_self_check_scan(auto_recover, &rep) > 0 && agent->event_bus) {
    fprintf(stderr, "[wfp] wfp_self_block_detected blocked=%u removed=%u layers=%u\n",
            (unsigned)rep.blocked_count, (unsigned)rep.removed_count,
            (unsigned)rep.scanned_layers);
    EdrEventSlot slot;
    memset(&slot, 0, sizeof(slot));
    slot.timestamp_ns = (uint64_t)time(NULL) * 1000000000ULL;
    slot.type = EDR_EVENT_FIREWALL_RULE_CHANGE;
    slot.priority = 0u;
    slot.p0_critical = 1u;
    (void)snprintf((char *)slot.data, sizeof(slot.data),
                   "ETW1\nprov=wfp\nop=0\nsource=wfp_self_check\n"
                   "script=wfp_self_block_detected=1 blocked_count=%u removed_count=%u\n",
                   (unsigned)rep.blocked_count, (unsigned)rep.removed_count);
    slot.size = (uint32_t)strlen((const char *)slot.data);
    (void)edr_event_bus_try_push(agent->event_bus, &slot);
  }
#else
  (void)agent;
#endif
}

static void edr_agent_poll_managed_bait(EdrAgent *agent) {
#if defined(_WIN32) || defined(__linux__)
  const char *hash = agent->cfg.applied_remote_policy.hash;
  const char *inactive = NULL;
  if (!agent->cfg.policy_v2.ransomware_managed_bait || !agent->cfg.policy_v2.ransomware_honey)
    inactive = "disabled";
  else if (!hash[0] || !agent->config_path || agent->managed_bait_policy_pending || agent->config_recovery_safe_mode ||
           !agent->cfg.agent.tenant_id[0] || !agent->cfg.agent.endpoint_id[0] ||
           strcmp(agent->cfg.agent.endpoint_id, "auto") == 0)
    inactive = "policy_pending";
  if (inactive) {
    if (strcmp(inactive, "disabled") == 0 && agent->managed_bait_location_count > 0 && agent->config_path) {
      char cleanup_state[1024];
      edr_agent_state_file_path(agent->config_path, "managed-ransom-bait", cleanup_state, sizeof(cleanup_state));
      (void)edr_managed_bait_cleanup_locations(agent->managed_bait_locations, agent->managed_bait_location_count,
                                               cleanup_state, agent->cfg.agent.tenant_id,
                                               agent->cfg.agent.endpoint_id);
    }
    agent->managed_bait = (EdrManagedRansomBait){.status = inactive, .last_mutation = ""};
    agent->managed_bait_location_count = 0;
    agent->managed_bait_last_check_ns = 0;
    edr_managed_bait_register_canary_paths(NULL, 0u);
    snprintf(agent->managed_bait_policy_hash, sizeof(agent->managed_bait_policy_hash), "%s", hash);
    return;
  }
  uint64_t now = edr_monotonic_ns();
  if (!edr_bait_check_due(now, agent->managed_bait_last_check_ns, agent->cfg.policy_v2.ransomware_managed_bait_interval_s) &&
      strcmp(hash, agent->managed_bait_policy_hash) == 0) return;
  agent->managed_bait_last_check_ns = now;
  char state_path[1024];
  const uint64_t wall_ms = (uint64_t)time(NULL) * 1000ULL;
  const char *selection = agent->cfg.policy_v2.ransomware_managed_bait_locations;
  if (selection[0]) {
    edr_agent_state_file_path(agent->config_path, "managed-ransom-bait", state_path, sizeof(state_path));
    char auto_mapping[2048] = {0};
#ifdef _WIN32
    const wchar_t *wide_mapping = _wgetenv(L"EDR_MANAGED_RANSOM_BAIT_LOCATIONS");
    char *utf8_mapping = wide_mapping ? edr_agent_managed_bait_mapping_utf8(wide_mapping) : NULL;
    const char *mapping = wide_mapping && !utf8_mapping ? "-" : utf8_mapping;
#else
    const char *mapping = getenv("EDR_MANAGED_RANSOM_BAIT_LOCATIONS");
#endif
    if (!mapping || !mapping[0]) {
      if (edr_managed_bait_auto_discover_mapping(auto_mapping, sizeof(auto_mapping)) > 0) {
        mapping = auto_mapping;
      }
    }
    agent->managed_bait_location_count = edr_managed_bait_locations_check(
        agent->managed_bait_locations, selection, mapping, state_path,
        agent->cfg.agent.tenant_id, agent->cfg.agent.endpoint_id, wall_ms);
    {
      const char *active_paths[EDR_BAIT_LOCATIONS_MAX];
      size_t active_n = 0u;
      for (size_t i = 0u; i < agent->managed_bait_location_count; ++i) {
        if (agent->managed_bait_locations[i].resolved_path[0] &&
            (strcmp(agent->managed_bait_locations[i].bait.status, "monitoring") == 0 ||
             strcmp(agent->managed_bait_locations[i].bait.status, "modified") == 0 ||
             strcmp(agent->managed_bait_locations[i].bait.status, "missing") == 0 ||
             strcmp(agent->managed_bait_locations[i].bait.status, "replaced") == 0)) {
          active_paths[active_n++] = agent->managed_bait_locations[i].resolved_path;
        }
      }
      edr_managed_bait_register_canary_paths(active_paths, active_n);
    }
#ifdef _WIN32
    free(utf8_mapping);
#endif
    /* The legacy fields describe only the single-location mode. */
    agent->managed_bait = (EdrManagedRansomBait){
        .status = agent->managed_bait_location_count ? "disabled" : "invalid_location",
        .last_mutation = "", .checked_at_ms = wall_ms};
  } else {
    agent->managed_bait_location_count = 0;
    const char *single_path = getenv("EDR_MANAGED_RANSOM_BAIT_PATH");
    edr_agent_state_file_path(agent->config_path, "managed-ransom-bait.v1", state_path, sizeof(state_path));
    edr_managed_ransom_bait_check(&agent->managed_bait, single_path, state_path,
                                agent->cfg.agent.tenant_id, agent->cfg.agent.endpoint_id, wall_ms);
    if (single_path && single_path[0] && strcmp(agent->managed_bait.status, "monitoring") == 0) {
      edr_managed_bait_register_canary_paths(&single_path, 1u);
    } else {
      edr_managed_bait_register_canary_paths(NULL, 0u);
    }
  }
  snprintf(agent->managed_bait_policy_hash, sizeof(agent->managed_bait_policy_hash), "%s", hash);
#else
  (void)agent;
#endif
}

EdrError edr_agent_run(EdrAgent *agent, const EdrShutdownObserver *shutdown_observer) {
  if (!agent || !agent->event_bus) {
    return EDR_ERR_INVALID_ARG;
  }
#ifdef _WIN32
  s_agent_main_thread_id = (uint32_t)GetCurrentThreadId();
#endif
  edr_validation_trace_start_from_env();
  {
    EdrError pe = edr_preprocess_start(agent->event_bus, &agent->cfg);
    if (pe != EDR_OK) {
      return pe;
    }
  }
  {
    uint64_t last_reload_ns = 0;
    uint64_t last_remote_ns = 0;
    uint64_t last_rules_ns = 0;
    uint64_t last_p0_bundle_ns = 0;
    uint64_t last_sensor_interest_ns = 0;
    uint64_t last_heartbeat_ns = 0;
    uint64_t last_health_ns = 0;
    uint64_t last_forensic_refresh_ns = 0;
#ifdef _WIN32
    uint64_t last_file_read_gate_restart_ns = 0;
#endif
    uint32_t maintenance_slot = 0u;
    {
      EdrError e = edr_collector_start(agent->event_bus, edr_agent_get_config(agent));
      if (e != EDR_OK) {
        fprintf(stderr, "[collector] start failed: %d; continuing in degraded mode\n", (int)e);
#ifdef EDR_HAVE_LINUX_COLLECTOR
      } else {
#else
      } else if (edr_agent_collection_enabled(&agent->cfg)) {
#endif
        agent->collector_started = 1;
#ifdef _WIN32
        edr_agent_sample_registry_system_audit();
#endif
      }
      if (agent->cfg.attack_surface.enabled && agent->cfg.agent.endpoint_id[0] &&
          strcmp(agent->cfg.agent.endpoint_id, "auto") != 0) {
        uint64_t now_ns = edr_monotonic_ns();
        edr_agent_queue_attack_surface("agent_start", now_ns);
        agent->asurf_enrolled_posted = 1;
#ifndef __linux__
        fprintf(stderr, "[attack_surface] startup snapshot queued\n");
#endif
      } else if (agent->cfg.attack_surface.enabled) {
        fprintf(stderr, "[attack_surface] startup pending: endpoint_id is not valid yet\n");
      } else {
        fprintf(stderr, "[attack_surface] disabled by config; startup snapshot skipped\n");
      }
      {
        uint64_t t0 = edr_monotonic_ns();
        agent->asurf_last_post_ns = t0;
        memset(agent->attack_surface_schedule, 0, sizeof(agent->attack_surface_schedule));
        agent->asurf_last_pending_check_ns = t0;
      }
      /* §B2 伴生 watchdog：启用时 spawn/adopt 互守进程（抗 kill）。 */
      (void)edr_watchdog_maybe_spawn_companion(&agent->cfg);
      while (!agent->shutdown) {
        uint64_t edr_loop_started_ns = edr_agent_loop_probe_begin();
        edr_ms_sleep(200u);
        edr_validation_trace_flush();
        edr_health_beat(EDR_HEALTH_MAIN_LOOP);
        edr_watchdog_agent_tick(&agent->cfg);
#ifdef _WIN32
        /* A durable FileRead metadata gate has no safe per-handle recovery:
         * stop/join invalidates every old FileKey, then only a successfully
         * started new ETW epoch clears the collector fuse.  Bound retries so
         * a provider-start failure remains observable without stalling the
         * main loop. */
        if (edr_collector_file_read_metadata_gate_restart_required()) {
          uint64_t restart_now_ns = edr_monotonic_ns();
          if (last_file_read_gate_restart_ns == 0u ||
              restart_now_ns - last_file_read_gate_restart_ns >= 5000000000ULL) {
            last_file_read_gate_restart_ns = restart_now_ns;
            edr_collector_file_read_metadata_gate_restart_attempted();
            int restart_result =
                edr_agent_restart_collector(agent, "file_read_metadata_recovery");
            if (restart_result == 0) {
              edr_collector_file_read_metadata_gate_restart_failed();
            }
          }
        }
#endif
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_RESOURCE, edr_resource_poll());
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_SELF_PROTECT, edr_self_protect_poll());
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_CONFIG_RELOAD,
                             edr_agent_poll_config_reload(agent, &last_reload_ns));
        (void)edr_log_configure(&agent->cfg);
        edr_log_poll(edr_monotonic_ns());
        /* At most one potentially blocking maintenance download per loop. */
        switch (maintenance_slot++ & 3u) {
        case 0u:
          EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_REMOTE_CONFIG,
                               edr_agent_poll_remote_config(agent, &last_remote_ns, &last_health_ns));
          break;
        case 1u:
          EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_RULES,
                               edr_agent_poll_rules(agent, &last_rules_ns));
          break;
        case 2u:
          EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_P0_BUNDLE,
                               edr_agent_poll_p0_bundle(agent, &last_p0_bundle_ns));
          break;
        default:
          EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_SENSOR_INTEREST,
                               edr_agent_poll_sensor_interest(agent, &last_sensor_interest_ns));
          break;
        }
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_ATTACK_SURFACE, edr_agent_poll_attack_surface(agent));
        edr_agent_poll_managed_bait(agent);
        edr_agent_poll_wfp_self_check(agent);
        edr_agent_poll_heartbeat(agent, &last_heartbeat_ns);
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_ENGINE_HEALTH,
                             edr_agent_poll_engine_health(agent, &last_health_ns, last_health_ns == 0u));
        /* The init-time collector prefetch may run before HTTP transport is
         * configured. Retry after transport becomes ready and keep retrying at
         * a bounded interval so transient TLS/API startup failures do not leave
         * adapter/Velociraptor absent for the lifetime of the service. */
        if (edr_ingest_http_configured()) {
          uint64_t refresh_now_ns = edr_monotonic_ns();
          uint64_t refresh_interval_ns = 900ULL * 1000000000ULL;
          const char *refresh_interval = getenv("EDR_FORENSIC_PREFETCH_RETRY_SEC");
          if (refresh_interval && refresh_interval[0]) {
            long seconds = atol(refresh_interval);
            if (seconds >= 30 && seconds <= 3600) {
              refresh_interval_ns = (uint64_t)seconds * 1000000000ULL;
            }
          }
          if (last_forensic_refresh_ns == 0u ||
              refresh_now_ns - last_forensic_refresh_ns >= refresh_interval_ns) {
            last_forensic_refresh_ns = refresh_now_ns;
            edr_deep_collector_schedule_runtime_refresh();
          }
        }
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_SHELL_SESSION, edr_shell_session_poll());
        EDR_AGENT_TIMED_POLL(EDR_AGENT_POLL_COMMAND_DELIVERY, edr_command_poll_reliable_delivery());
        edr_behavior_alert_emit_periodic_summary();
        (void)edr_local_baseline_runtime_tick((int64_t)time(NULL) * 1000000000LL);
        (void)edr_ingest_http_tuf_health_tick(1);
        edr_agent_loop_probe_end(edr_loop_started_ns);
      }
      /* §B2 干净退出：写 stop stamp，阻止伴生 watchdog 复活本进程。 */
      /* 取证异步:agent 退出前 kill 在跑的 velo(POSIX fork 子进程不随父退出消失)并补报。 */
      edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_MAIN_LOOP_EXITED);
      edr_response_forensic_async_abort_shutdown();
      edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_FORENSIC_ABORT_RETURNED);
      edr_watchdog_agent_on_shutdown(&agent->cfg);
      edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_WATCHDOG_STOP_RETURNED);
      if (agent->collector_started) {
        if (edr_collector_stop(shutdown_observer)) {
          agent->collector_started = 0;
        } else {
          fprintf(stderr,
                  "[collector] shutdown join timed out; retained collector-owned resources\n");
          return EDR_ERR_INTERNAL;
        }
      }
    }
  }
  /* main stops control producers before draining preprocessing and AVE. */
  return EDR_OK;
}

static void json_escape_small(const char *in, char *out, size_t cap) {
  size_t o = 0;
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!in) {
    return;
  }
  for (size_t i = 0; in[i] && o + 2u < cap; i++) {
    unsigned char c = (unsigned char)in[i];
    if (c == '"' || c == '\\') {
      if (o + 3u >= cap) {
        break;
      }
      out[o++] = '\\';
      out[o++] = (char)c;
    } else if (c >= 0x20u && c < 0x7fu) {
      out[o++] = (char)c;
    }
  }
  out[o] = '\0';
}

#ifdef __linux__
static void edr_agent_linux_collector_reason(const char *diagnostic, char *out, size_t capacity) {
  char code[96];
  /* The egress contract accepts closed reason codes. OS error text stays local. */
  snprintf(code, sizeof(code), "%.*s", (int)strcspn(diagnostic, ":"), diagnostic);
  json_escape_small(code, out, capacity);
}

static void edr_agent_linux_collectors_json(const EdrAgent *agent, const EdrCollectorHealth *health,
                                            char *out, size_t capacity) {
  out[0] = '\0';
  if (!health->linux_collector_control) return;
  char hash[132], inotify_reason[192], audit_reason[192], ebpf_reason[192];
  json_escape_small(agent->applied_remote_config_hash, hash, sizeof(hash));
  edr_agent_linux_collector_reason(health->inotify_last_error, inotify_reason, sizeof(inotify_reason));
  edr_agent_linux_collector_reason(health->auditd_last_error, audit_reason, sizeof(audit_reason));
  edr_agent_linux_collector_reason(health->ebpf_probe_error[0] ? health->ebpf_probe_error : health->ebpf_last_error,
                                   ebpf_reason, sizeof(ebpf_reason));
  int n = snprintf(out, capacity,
      "\"linux_collectors\":{\"policy_hash\":\"%s\",\"sources\":{"
      "\"inotify\":{\"enabled\":%s,\"running\":%s,\"events\":%llu,\"reason\":\"%s\"},"
      "\"auditd\":{\"enabled\":%s,\"running\":%s,\"events\":%llu,\"reason\":\"%s\"},"
      "\"ebpf\":{\"enabled\":%s,\"running\":%s,\"events\":%llu,\"reason\":\"%s\"}}},",
      hash, health->inotify_enabled ? "true" : "false",
      health->etw_or_inotify_enabled ? "true" : "false",
      (unsigned long long)health->inotify_events, inotify_reason,
      health->auditd_enabled ? "true" : "false", health->auditd_running ? "true" : "false",
      (unsigned long long)health->auditd_session_events, audit_reason,
      health->ebpf_enabled ? "true" : "false", health->ebpf_running ? "true" : "false",
      (unsigned long long)health->ebpf_session_events, ebpf_reason);
  if (n < 0 || (size_t)n >= capacity) out[0] = '\0';
}

static int edr_audit_dir_safe(const char *p) {
  if (!p || p[0] != '/' || p[1] == '\0') return 0;
  for (const unsigned char *s = (const unsigned char *)p; *s; ++s) {
    if (!((*s >= 'A' && *s <= 'Z') || (*s >= 'a' && *s <= 'z') ||
          (*s >= '0' && *s <= '9') || *s == '.' || *s == '_' || *s == '-' || *s == '/')) {
      return 0;
    }
  }
  return 1;
}

static void edr_linux_business_data_audit_fragment(char *out, size_t cap) {
  static const char *const rule_files[] = {
      "/etc/audit/rules.d/edr-agent.rules",
      "/etc/audit/rules.d/52-edr-file-coverage.rules",
  };
  char dirs[8][128];
  size_t count = 0u;
  if (!out || cap == 0u) return;
  out[0] = '\0';
  for (size_t fi = 0u; fi < sizeof(rule_files) / sizeof(rule_files[0]); ++fi) {
    FILE *fp = fopen(rule_files[fi], "r");
    if (!fp) continue;
    size_t read_total = 0u;
    char line[512];
    while (read_total < 65536u && fgets(line, sizeof(line), fp) != NULL) {
      read_total += strlen(line);
      char path[128], perm[16], key[64];
      if (sscanf(line, " -w %127s -p %15s -k %63s", path, perm, key) != 3) continue;
      if (strcmp(key, "edr_business_data") != 0) continue;
      if (!edr_audit_dir_safe(path)) continue;
      int dup = 0;
      for (size_t j = 0u; j < count; ++j) {
        if (strcmp(dirs[j], path) == 0) { dup = 1; break; }
      }
      if (!dup && count < 8u) {
        snprintf(dirs[count++], sizeof(dirs[0]), "%s", path);
      }
    }
    fclose(fp);
  }
  size_t pos = 0u;
  int n = snprintf(out, cap, "\"business_data_audit_dirs\":\"");
  if (n < 0 || (size_t)n >= cap) { out[0] = '\0'; return; }
  pos = (size_t)n;
  if (count == 0u) {
    n = snprintf(out + pos, cap - pos, "none");
    if (n < 0 || pos + (size_t)n >= cap) { out[0] = '\0'; return; }
    pos += (size_t)n;
  } else {
    for (size_t i = 0u; i < count; ++i) {
      n = snprintf(out + pos, cap - pos, "%s%s", i ? "," : "", dirs[i]);
      if (n < 0 || pos + (size_t)n >= cap) { out[0] = '\0'; return; }
      pos += (size_t)n;
    }
  }
  n = snprintf(out + pos, cap - pos, "\",");
  if (n < 0 || pos + (size_t)n >= cap) out[0] = '\0';
}
#endif

#ifdef _WIN32
typedef struct {
  GUID AuditSubCategoryGuid;
  ULONG AuditingInformation;
  GUID AuditCategoryGuid;
} EdrAuditPolicyInfo;

typedef BOOLEAN (WINAPI *EdrAuditQuerySystemPolicyFn)(const GUID *, ULONG, EdrAuditPolicyInfo **);
typedef VOID (WINAPI *EdrAuditFreeFn)(PVOID);

static void edr_windows_smb_share_audit_fragment(char *out, size_t cap) {
  static const GUID k_file_share = {
      0x0CCE9224u, 0x69AEu, 0x11D9u, {0xBEu, 0xD3u, 0x50u, 0x50u, 0x54u, 0x50u, 0x30u, 0x30u}};
  static const GUID k_detailed_file_share = {
      0x0CCE9244u, 0x69AEu, 0x11D9u, {0xBEu, 0xD3u, 0x50u, 0x50u, 0x54u, 0x50u, 0x30u, 0x30u}};
  if (!out || cap == 0u) return;
  out[0] = '\0';
  HMODULE adv = GetModuleHandleW(L"advapi32.dll");
  if (!adv) return;
  EdrAuditQuerySystemPolicyFn query_fn =
      (EdrAuditQuerySystemPolicyFn)(void *)GetProcAddress(adv, "AuditQuerySystemPolicy");
  EdrAuditFreeFn free_fn =
      (EdrAuditFreeFn)(void *)GetProcAddress(adv, "AuditFree");
  if (!query_fn || !free_fn) return;
  const GUID guids[2] = {k_file_share, k_detailed_file_share};
  EdrAuditPolicyInfo *info = NULL;
  if (!query_fn(guids, 2u, &info) || !info) return;
  int enabled = (((info[0].AuditingInformation & 0x1u) != 0u) ||
                 ((info[1].AuditingInformation & 0x1u) != 0u)) ? 1 : 0;
  free_fn(info);
  int n = snprintf(out, cap, "\"smb_share_audit_enabled\":%s,", enabled ? "true" : "false");
  if (n < 0 || (size_t)n >= cap) out[0] = '\0';
}
#endif

static void edr_agent_config_recovery_json(const EdrAgent *agent, char *out, size_t cap) {
  char mode[80];
  char reason[320];
  char source[1200];
  char recovered[1200];
  char backup[1200];
  if (!out || cap == 0u) {
    return;
  }
  if (!agent) {
    snprintf(out, cap, "{\"active\":false}");
    return;
  }
  json_escape_small(agent->config_recovery_mode, mode, sizeof(mode));
  json_escape_small(agent->config_recovery_reason, reason, sizeof(reason));
  json_escape_small(agent->config_recovery_source, source, sizeof(source));
  json_escape_small(agent->config_recovery_recovered_path, recovered, sizeof(recovered));
  json_escape_small(agent->config_recovery_backup_path, backup, sizeof(backup));
  snprintf(out, cap,
           "{\"active\":%s,\"safe_mode\":%s,\"mode\":\"%s\",\"source\":\"%s\","
           "\"reason\":\"%s\",\"last_good_used\":%s,\"fields_extracted\":%d,"
           "\"recovered_path\":\"%s\",\"backup_path\":\"%s\",\"auto_repaired\":%s}",
           agent->config_recovery_active ? "true" : "false",
           agent->config_recovery_safe_mode ? "true" : "false",
           mode[0] ? mode : "normal", source, reason,
           agent->config_recovery_last_good_used ? "true" : "false",
           agent->config_recovery_fields_extracted,
           recovered, backup,
           agent->config_recovery_auto_repaired ? "true" : "false");
}

static void edr_agent_poll_heartbeat(EdrAgent *agent, uint64_t *last_heartbeat_ns) {
  int interval = 60;
  int policy_non_default = 0;
  int env_override = 0;
  const char *iv;
  uint64_t now;
  if (!agent || !last_heartbeat_ns || !edr_ingest_http_configured()) {
    return;
  }
  if (agent->cfg.health_monitor.heartbeat_interval_s >= 30u &&
      agent->cfg.health_monitor.heartbeat_interval_s <= 600u) {
    interval = (int)agent->cfg.health_monitor.heartbeat_interval_s;
    policy_non_default = (interval != 60);
  }
  iv = getenv("EDR_AGENT_HEARTBEAT_INTERVAL_S");
  if (iv && iv[0]) {
    int v = atoi(iv);
    if (v >= 30 && v <= 600) {
      interval = v;
      env_override = 1;
    }
  }
  /* Only relax standalone REST heartbeat into [5m, 30m] while the HTTP/2
   * control stream lease is valid and keeping backend last_seen fresh; fall
   * back immediately to 60s otherwise so OfflineAfter (240s) is never tripped. */
  if (!env_override && !policy_non_default &&
      agent->cfg.health_monitor.steady_backoff_enabled &&
      edr_ingest_http_control_stream_active()) {
    uint64_t seed = edr_health_cadence_fnv1a_str(
        edr_health_cadence_fnv1a_init(), agent->cfg.agent.endpoint_id);
    interval = (int)edr_health_cadence_jittered_steady_s(seed);
  }
  now = edr_monotonic_ns();
  if (!edr_periodic_schedule_due(&agent->heartbeat_schedule, now, (uint32_t)interval,
                                 agent->cfg.agent.endpoint_id, "heartbeat", 1, 0)) {
    return;
  }
  *last_heartbeat_ns = now;
  (void)edr_ingest_http_post_heartbeat();
}

static void edr_agent_poll_probe_json(char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  snprintf(
      out, cap,
      "\"poll_latency_us\":{\"resource\":%llu,\"self_protect\":%llu,"
      "\"config_reload\":%llu,\"remote_config\":%llu,\"rules\":%llu,\"p0_bundle\":%llu,"
      "\"sensor_interest\":%llu,\"attack_surface\":%llu,\"engine_health\":%llu,"
      "\"shell_session\":%llu,\"command_delivery\":%llu},"
      "\"poll_latency_max_us\":{\"resource\":%llu,\"self_protect\":%llu,"
      "\"config_reload\":%llu,\"remote_config\":%llu,\"rules\":%llu,\"p0_bundle\":%llu,"
      "\"sensor_interest\":%llu,\"attack_surface\":%llu,\"engine_health\":%llu,"
      "\"shell_session\":%llu,\"command_delivery\":%llu},"
      "\"poll_calls\":{\"resource\":%llu,\"self_protect\":%llu,"
      "\"config_reload\":%llu,\"remote_config\":%llu,\"rules\":%llu,\"p0_bundle\":%llu,"
      "\"sensor_interest\":%llu,\"attack_surface\":%llu,\"engine_health\":%llu,"
      "\"shell_session\":%llu,\"command_delivery\":%llu},",
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RESOURCE].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SELF_PROTECT].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_CONFIG_RELOAD].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_REMOTE_CONFIG].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RULES].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_P0_BUNDLE].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SENSOR_INTEREST].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ATTACK_SURFACE].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ENGINE_HEALTH].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SHELL_SESSION].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_COMMAND_DELIVERY].last_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RESOURCE].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SELF_PROTECT].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_CONFIG_RELOAD].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_REMOTE_CONFIG].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RULES].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_P0_BUNDLE].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SENSOR_INTEREST].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ATTACK_SURFACE].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ENGINE_HEALTH].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SHELL_SESSION].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_COMMAND_DELIVERY].max_us,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RESOURCE].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SELF_PROTECT].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_CONFIG_RELOAD].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_REMOTE_CONFIG].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_RULES].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_P0_BUNDLE].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SENSOR_INTEREST].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ATTACK_SURFACE].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_ENGINE_HEALTH].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_SHELL_SESSION].calls,
      (unsigned long long)s_agent_poll_probe[EDR_AGENT_POLL_COMMAND_DELIVERY].calls);
}

static void edr_agent_poll_engine_health(EdrAgent *agent, uint64_t *last_health_ns, int force) {
  if (!agent || !last_health_ns || !edr_ingest_http_configured()) {
    return;
  }
  uint64_t wall_ms = (uint64_t)time(NULL) * 1000ULL;
  edr_agent_poll_managed_bait(agent);
  char managed_bait_json[512 + EDR_BAIT_LOCATIONS_MAX * 288u] = "{}";
  if (agent->managed_bait.status) {
    const EdrManagedRansomBait *bait = &agent->managed_bait;
    const uint32_t check_interval = bait->checked_at_ms
        ? edr_bait_check_interval_s(agent->cfg.policy_v2.ransomware_managed_bait_interval_s) : 0u;
    char hash[80];
    json_escape_small(agent->managed_bait_policy_hash, hash, sizeof(hash));
    int used = snprintf(managed_bait_json, sizeof(managed_bait_json),
        "{\"status\":\"%s\",\"policy_hash\":\"%s\",\"bait_id\":\"%s\","
        "\"checked_at_unix_ms\":%llu,\"last_trigger_unix_ms\":%llu,\"last_mutation\":\"%s\",\"check_interval_s\":%u",
        bait->status, hash, bait->bait_id, (unsigned long long)bait->checked_at_ms,
        (unsigned long long)bait->last_trigger_ms, bait->last_mutation, check_interval);
    for (size_t i = 0; i < agent->managed_bait_location_count &&
         used > 0 && (size_t)used < sizeof(managed_bait_json); ++i) {
      const EdrManagedBaitLocation *location = &agent->managed_bait_locations[i];
      const EdrManagedRansomBait *observation = &location->bait;
      int n = snprintf(managed_bait_json + used, sizeof(managed_bait_json) - (size_t)used,
          "%s{\"location_id\":\"%s\",\"status\":\"%s\",\"bait_id\":\"%s\","
          "\"checked_at_unix_ms\":%llu,\"last_trigger_unix_ms\":%llu,\"last_mutation\":\"%s\"}",
          i ? "," : ",\"locations\":[", location->id, observation->status, observation->bait_id,
          (unsigned long long)observation->checked_at_ms, (unsigned long long)observation->last_trigger_ms,
          observation->last_mutation);
      used = n < 0 ? -1 : used + n;
    }
    if (used > 0 && (size_t)used + 3u <= sizeof(managed_bait_json)) {
      strcpy(managed_bait_json + used, agent->managed_bait_location_count ? "]}" : "}");
    } else {
      fprintf(stderr, "[health] managed bait report exceeds its bounded buffer\n");
      strcpy(managed_bait_json, "{}");
    }
  }
  /* Diagnostic monitoring is leased; the capability/communication baseline is not. */
  const int monitor_lease_active = agent->cfg.health_monitor.enabled &&
      (agent->cfg.health_monitor.expires_at_unix_ms == 0u ||
       wall_ms < agent->cfg.health_monitor.expires_at_unix_ms);
  int interval = (int)agent->cfg.health_monitor.interval_s;
  if (interval < 30 || interval > 3600) {
    interval = 60;
  }
  int env_override = 0;
  const char *iv = getenv("EDR_ENGINE_HEALTH_INTERVAL_S");
  if (iv && iv[0]) {
    int v = atoi(iv);
    if (v >= 30 && v <= 3600) {
      interval = v;
      env_override = 1;
    }
  }
  const char *bo = getenv("EDR_ENGINE_HEALTH_STEADY_BACKOFF");
  const int backoff_enabled = (bo && bo[0])
      ? (strcmp(bo, "0") != 0)
      : (agent->cfg.health_monitor.steady_backoff_enabled ? 1 : 0);
  EdrEvidenceCacheStatus pre_ev;
  EdrCollectorHealth pre_ch;
  memset(&pre_ev, 0, sizeof(pre_ev));
  memset(&pre_ch, 0, sizeof(pre_ch));
  edr_local_evidence_cache_get_status(&pre_ev);
  (void)edr_collector_get_health(&pre_ch);
  const int pre_degraded = pre_ev.pressure_active || pre_ch.agent_self_fuse_active;
  const int diagnostic_lease_active = monitor_lease_active &&
      strcmp(agent->cfg.health_monitor.profile, "diagnostic") == 0;
  const uint64_t health_seed = edr_health_cadence_fnv1a_str(
      edr_health_cadence_fnv1a_init(), agent->cfg.agent.endpoint_id);
  const uint32_t effective_interval = edr_health_cadence_effective_interval_jittered_s(
      &agent->health_cadence, (uint32_t)interval, diagnostic_lease_active,
      env_override, pre_degraded, backoff_enabled, health_seed);
  uint64_t now = edr_monotonic_ns();
  if (agent->health_schedule.next_ns != 0u && *last_health_ns != 0u &&
      agent->health_schedule.interval_s != effective_interval) {
    agent->health_schedule.interval_s = effective_interval;
    agent->health_schedule.next_ns =
        *last_health_ns + (uint64_t)effective_interval * 1000000000ULL;
  }
  if (!edr_periodic_schedule_due(&agent->health_schedule, now, effective_interval,
                                 agent->cfg.agent.endpoint_id, "engine_health", 1, force)) {
    return;
  }
  *last_health_ns = now;
  char cgroup_limits[128];
  edr_cgroup_limits_json(cgroup_limits);

  EdrEventBusRejections bus_rejected;
  char bus_rejected_json[EDR_EVENT_BUS_REJECTION_TYPES * 80u + 3u];
  size_t bus_rejected_used = 0u;
  uint64_t bus_ordinary_rejected = 0u, bus_p0_rejected = 0u;
  edr_event_bus_rejection_snapshot(agent->event_bus, &bus_rejected);
  int bus_json_ok = edr_agent_append_json_fragment(bus_rejected_json,
      sizeof(bus_rejected_json), &bus_rejected_used, "{");
  int bus_separator = 0;
  for (uint32_t i = 0u; i < EDR_EVENT_BUS_REJECTION_TYPES; ++i) {
    bus_ordinary_rejected += bus_rejected.ordinary[i];
    bus_p0_rejected += bus_rejected.p0[i];
    if (!bus_rejected.ordinary[i] && !bus_rejected.p0[i]) continue;
    if (bus_json_ok) bus_json_ok = edr_agent_append_json_fragment(bus_rejected_json,
        sizeof(bus_rejected_json), &bus_rejected_used,
        "%s\"%u\":{\"ordinary\":%llu,\"p0\":%llu}", bus_separator ? "," : "", i,
        (unsigned long long)bus_rejected.ordinary[i], (unsigned long long)bus_rejected.p0[i]);
    bus_separator = 1;
  }
  if (bus_json_ok) bus_json_ok = edr_agent_append_json_fragment(bus_rejected_json,
      sizeof(bus_rejected_json), &bus_rejected_used, "}");
  if (!bus_json_ok) {
    fprintf(stderr, "[health] event bus rejection counters exceed JSON buffer\n");
    return;
  }

  unsigned long pmfe_sub = 0, pmfe_done = 0, pmfe_drop = 0;
  unsigned long pmfe_q = 0;
  EdrPmfeRuntimeStats pmfe_runtime;
  memset(&pmfe_runtime, 0, sizeof(pmfe_runtime));

  AVEStatus avst;
  memset(&avst, 0, sizeof(avst));
  int ave_ok = 0;

  char source_only_reason[512];
  char rules_ver[96], runtime_policy_raw[96], runtime_policy_ver[96];
  char static_ver[48], behavior_ver[48], ioc_ver[48];
  char health_profile[48], health_request_id[160];
  char det_policy_source[64], det_policy_version[96], det_policy_rollback[96], det_policy_audit[160];
  char http_err[192], command_result_error[192], evidence_json[16384], sensor_interest_ver[160], sensor_interest_rules[160];
  char sensor_interest_artifact_sha[80], sensor_interest_coverage_sha[80];
  char sensor_interest_manifest_sha[80], sensor_interest_manifest_hash_mode[80];
  char corr_health_json[600], p0_health_json[8192];
  char event_filter_ver[96];
  char event_filter_last_reason[128], event_filter_last_process[128];
  char event_filter_last_path[320], event_filter_last_cmdline[320];
  char adaptive_last_rule[96];
  char http_conn_mode[48], http_base_url[640], http_relay_url[640], http_proxy_mode[48];
  char http_proxy_url[640], http_proxy_status[128], http_circuit_reason[160];
  char http_mtls_status[128], http_key_provider[48];
  char http_negotiated_protocol[32], http_control_status[48], http_upload_status[48];
  char http_last_command_ack_id[192], http_last_command_ack_failure_id[192];
  char http2_last_error[192];
  char http_data_encoding[48], http_data_compression[48], http_envelope_format[64];
  char http_dict_ver[96], http_schema_ver[96], http_profile_id[96];
  char http_zstd_dict_path[640];
  char http_qos_dscp[48], http_threshold[48];
  char command_quarantine_kind[48], command_quarantine_reason[128];
  char tv2_active_channel[48], tv2_last_operation[48], tv2_last_error[192];
  char tv2_envelope_format[64];
  char resource_pressure_reason[96];
  char poll_probe_json[1600];
  char config_recovery_json[1600];
  char capability_manifest_json[16384];
  char p0_ir_version[256], p0_ir_artifact_sha[80], p0_ir_degrade_reason[192];
  char p0_artifact_reason[192];
  char p0_artifact_reason_raw[96];
  char context_ref_sources_json[8192];
  const char *p0_bundle_sha256 = "";
  const char *hot_thread_role = "unknown";
  EdrIngestHttpRuntime http_rt;
  EdrTransportV2Runtime tv2_rt;
  EdrResourceSample rs;
  EdrCollectorHealth ch;
  EdrParentEnrichmentMetrics parent_metrics;
  EdrProcessTreeCacheMetrics process_cache_metrics;
  EdrProcessCoalescerMetrics process_coalescer_metrics;
  EdrProcessEvidenceMetrics process_evidence_metrics;
  EdrCommandDeliveryHealth cdh;
  EdrCommandExecutorHealth ceh;
  EdrEvidenceCacheStatus evidence_status;
  EdrWindowsEventFilterStatus event_filter_status;
  EdrP0RuleIrBinding p0_ir_binding;
  int p0_ir_ready;
  int p0_artifact_healthy;
  memset(&http_rt, 0, sizeof(http_rt));
  memset(&tv2_rt, 0, sizeof(tv2_rt));
  memset(&rs, 0, sizeof(rs));
  memset(&ch, 0, sizeof(ch));
  memset(&parent_metrics, 0, sizeof(parent_metrics));
  memset(&process_cache_metrics, 0, sizeof(process_cache_metrics));
  memset(&process_coalescer_metrics, 0, sizeof(process_coalescer_metrics));
  memset(&process_evidence_metrics, 0, sizeof(process_evidence_metrics));
  memset(&cdh, 0, sizeof(cdh));
  memset(&ceh, 0, sizeof(ceh));
  memset(&evidence_status, 0, sizeof(evidence_status));
  memset(&event_filter_status, 0, sizeof(event_filter_status));
  memset(&p0_ir_binding, 0, sizeof(p0_ir_binding));
  edr_ingest_http_get_runtime(&http_rt);
  edr_transport_v2_get_runtime(&tv2_rt);
  edr_resource_get_sample(&rs);
  (void)edr_collector_get_health(&ch);
#ifdef _WIN32
  if (ch.etw_or_inotify_enabled) edr_agent_sample_registry_system_audit();
#endif
  if (agent && agent->cfg.agent.tenant_id[0] && agent->cfg.agent.endpoint_id[0] &&
      strcmp(agent->cfg.agent.endpoint_id, "auto") != 0) {
    static uint64_t s_gap_prev_bus_dropped;
    static int64_t s_gap_prev_poll_ns;
    static int s_gap_audit_recorded;
    struct timespec gap_ts;
    int64_t gap_now_ns = timespec_get(&gap_ts, TIME_UTC) == TIME_UTC
        ? (int64_t)gap_ts.tv_sec * 1000000000LL + (int64_t)gap_ts.tv_nsec
        : (int64_t)time(NULL) * 1000000000LL;
    int64_t gap_from_ns = s_gap_prev_poll_ns > 0 && s_gap_prev_poll_ns <= gap_now_ns
        ? s_gap_prev_poll_ns : gap_now_ns;
    EdrEtwLossCursor next_etw = agent->etw_loss;
    int64_t etw_from_ns;
    int etw_exact;
    uint64_t etw_count = edr_etw_loss_observe(
        &next_etw, &ch, gap_now_ns, &etw_from_ns, &etw_exact);
    if (!etw_count || edr_local_evidence_cache_record_coverage_gap(
            "etw_session", "etw_buffer_loss", agent->cfg.agent.tenant_id,
            agent->cfg.agent.endpoint_id, 0u, 0u, 0u, etw_from_ns, gap_now_ns,
            etw_count, etw_exact, "") == 0) {
      agent->etw_loss = next_etw;
    } else {
      fprintf(stderr, "[health] ETW coverage gap not persisted, retaining last successful sample\n");
    }
    if (ch.queue_dropped > s_gap_prev_bus_dropped) {
      (void)edr_local_evidence_cache_record_coverage_gap(
          "event_bus", "consumer_backlog", agent->cfg.agent.tenant_id,
          agent->cfg.agent.endpoint_id, 0u, 0u, 0u, gap_from_ns, gap_now_ns,
          ch.queue_dropped - s_gap_prev_bus_dropped, 1, "");
      s_gap_prev_bus_dropped = ch.queue_dropped;
    }
    if (!ch.security_subscription_ready && ch.security_sub_error && !s_gap_audit_recorded) {
      (void)edr_local_evidence_cache_record_coverage_gap(
          "audit_policy",
          ch.security_sub_error == 5u ? "access_denied" : "audit_policy_disabled",
          agent->cfg.agent.tenant_id, agent->cfg.agent.endpoint_id, 0u, 0u, 0u,
          gap_from_ns, gap_now_ns, 1u, 1, "");
      s_gap_audit_recorded = 1;
    }
    static int s_gap_persist_sub_recorded;
    if ((!ch.security_persistence_sub_ready && ch.security_persistence_sub_error) ||
        (!ch.task_sched_sub_ready && ch.task_sched_sub_error)) {
      if (!s_gap_persist_sub_recorded) {
        uint32_t perr = ch.security_persistence_sub_error
            ? ch.security_persistence_sub_error : ch.task_sched_sub_error;
        (void)edr_local_evidence_cache_record_coverage_gap(
            "audit_policy",
            perr == 5u ? "access_denied" : "audit_policy_disabled",
            agent->cfg.agent.tenant_id, agent->cfg.agent.endpoint_id, 0u, 0u, 0u,
            gap_from_ns, gap_now_ns, 1u, 1, "");
        s_gap_persist_sub_recorded = 1;
      }
    }
    s_gap_prev_poll_ns = gap_now_ns;
  }
  char collector_health_json[4096];
#ifdef __linux__
  char linux_collectors_json[1152];
  char ransom_audit_fragment[1088];
  edr_agent_linux_collectors_json(agent, &ch, linux_collectors_json, sizeof(linux_collectors_json));
  edr_linux_business_data_audit_fragment(ransom_audit_fragment, sizeof(ransom_audit_fragment));
#elif defined(_WIN32)
  const char linux_collectors_json[] = "";
  char ransom_audit_fragment[64];
  edr_windows_smb_share_audit_fragment(ransom_audit_fragment, sizeof(ransom_audit_fragment));
#else
  const char linux_collectors_json[] = "";
  const char ransom_audit_fragment[] = "";
#endif
  edr_parent_enrichment_get_metrics(&parent_metrics);
  edr_pt_cache_get_metrics(&process_cache_metrics);
  edr_process_coalescer_get_metrics(&process_coalescer_metrics);
  edr_process_evidence_worker_get_metrics(&process_evidence_metrics);
  edr_command_get_delivery_health(&cdh);
  edr_command_executor_get_health(&ceh);
  edr_local_evidence_cache_get_status(&evidence_status);
  static uint64_t s_health_diag_log_tick = 0u;
  int emit_health_diag_log = ((s_health_diag_log_tick++ % 10u) == 0u);
  /* Report the writer's own committed byte count, not just the requested
   * mode or file reservation. Keep the remote health contract unchanged. */
  if (evidence_status.ordinary_history_engine_error[0] ||
      (emit_health_diag_log && !strcmp(evidence_status.ordinary_history_engine, "dual"))) {
    fprintf(stderr, "[ordinary-history] engine=%.15s open=%d idle=%d segments=%u "
                    "reserved_bytes=%llu committed_bytes=%llu error=%.63s\n",
            evidence_status.ordinary_history_engine,
            (int)evidence_status.ordinary_history_open, (int)evidence_status.ordinary_history_idle,
            (unsigned)evidence_status.ordinary_history_segments,
            (unsigned long long)evidence_status.ordinary_history_segment_bytes,
            (unsigned long long)evidence_status.ordinary_history_segment_used,
            evidence_status.ordinary_history_engine_error[0] ? evidence_status.ordinary_history_engine_error : "none");
  }
  if (emit_health_diag_log && evidence_status.db_open && evidence_status.mutex_lock_samples > 0u) {
    fprintf(stderr,
            "[evidence-cache] lock_observability samples=%llu wait_p95_ns=%llu wait_p99_ns=%llu "
            "wait_max_ns=%llu hold_p95_ns=%llu hold_p99_ns=%llu hold_max_ns=%llu "
            "candidate_deduped=%llu file_coalesced=%llu\n",
            (unsigned long long)evidence_status.mutex_lock_samples,
            (unsigned long long)evidence_status.mutex_wait_p95_ns,
            (unsigned long long)evidence_status.mutex_wait_p99_ns,
            (unsigned long long)evidence_status.mutex_wait_max_ns,
            (unsigned long long)evidence_status.mutex_hold_p95_ns,
            (unsigned long long)evidence_status.mutex_hold_p99_ns,
            (unsigned long long)evidence_status.mutex_hold_max_ns,
            (unsigned long long)evidence_status.candidate_deduped,
            (unsigned long long)evidence_status.file_coalesced);
  }
  ave_ok = (AVE_GetStatus(&avst) == AVE_OK);
  int capability_manifest_ok = edr_agent_capability_manifest_json(
      agent, &http_rt, &evidence_status, capability_manifest_json,
      sizeof(capability_manifest_json));
  if (capability_manifest_ok != 0) {
    snprintf(capability_manifest_json, sizeof(capability_manifest_json),
             "{\"schema\":\"edr.agent.capabilities.v1\",\"truncated\":true,\"commands\":{}}");
  }
#ifdef _WIN32
  if (rs.hot_thread_id != 0u && ch.collector_thread_id != 0u &&
      rs.hot_thread_id == ch.collector_thread_id) {
    hot_thread_role = "collector_etw";
  } else if (rs.hot_thread_id != 0u && s_agent_main_thread_id != 0u &&
             rs.hot_thread_id == s_agent_main_thread_id) {
    hot_thread_role = "agent_main_loop";
  } else if (rs.hot_thread_id != 0u) {
    hot_thread_role = "background_worker";
  }
#endif
  json_escape_small(agent->cfg.health_monitor.profile, health_profile, sizeof(health_profile));
  json_escape_small(agent->cfg.health_monitor.request_id, health_request_id, sizeof(health_request_id));
  if (!monitor_lease_active) {
    snprintf(health_profile, sizeof(health_profile), "%s", "basic");
  }
  if (edr_collector_health_json(&ch, strcmp(health_profile, "diagnostic") == 0,
                              collector_health_json, sizeof(collector_health_json)) != 0) {
    fprintf(stderr, "[health] collector disposition counters exceed JSON buffer\n");
    return;
  }
  json_escape_small(agent->cfg.preprocessing.rules_version, rules_ver, sizeof(rules_ver));
  runtime_policy_raw[0] = '\0';
  edr_ingest_http_copy_policy_version(runtime_policy_raw, sizeof(runtime_policy_raw));
  json_escape_small(runtime_policy_raw, runtime_policy_ver, sizeof(runtime_policy_ver));
  json_escape_small(http_rt.last_error, http_err, sizeof(http_err));
  json_escape_small(http_rt.command_result_last_error, command_result_error,
                    sizeof(command_result_error));
  json_escape_small(http_rt.connection_mode, http_conn_mode, sizeof(http_conn_mode));
  json_escape_small(http_rt.effective_base_url, http_base_url, sizeof(http_base_url));
  char http_route_profile[128];
  char http_active_route_url[640];
  json_escape_small(http_rt.route_profile_version, http_route_profile, sizeof(http_route_profile));
  json_escape_small(http_rt.active_route_url, http_active_route_url, sizeof(http_active_route_url));
  json_escape_small(http_rt.relay_url, http_relay_url, sizeof(http_relay_url));
  json_escape_small(http_rt.proxy_mode, http_proxy_mode, sizeof(http_proxy_mode));
  json_escape_small(http_rt.proxy_url, http_proxy_url, sizeof(http_proxy_url));
  json_escape_small(http_rt.proxy_status, http_proxy_status, sizeof(http_proxy_status));
  json_escape_small(http_rt.circuit_reason, http_circuit_reason, sizeof(http_circuit_reason));
  json_escape_small(http_rt.mtls_status, http_mtls_status, sizeof(http_mtls_status));
  json_escape_small(http_rt.client_key_provider, http_key_provider, sizeof(http_key_provider));
  json_escape_small(http_rt.negotiated_protocol, http_negotiated_protocol, sizeof(http_negotiated_protocol));
  json_escape_small(http_rt.http2_last_error, http2_last_error, sizeof(http2_last_error));
  json_escape_small(http_rt.control_stream_status, http_control_status, sizeof(http_control_status));
  json_escape_small(http_rt.upload_status, http_upload_status, sizeof(http_upload_status));
  json_escape_small(http_rt.last_command_ack_id, http_last_command_ack_id, sizeof(http_last_command_ack_id));
  json_escape_small(http_rt.last_command_ack_failure_id, http_last_command_ack_failure_id,
                    sizeof(http_last_command_ack_failure_id));
  json_escape_small(http_rt.data_plane_encoding, http_data_encoding, sizeof(http_data_encoding));
  json_escape_small(http_rt.data_plane_compression, http_data_compression, sizeof(http_data_compression));
  json_escape_small(http_rt.envelope_format, http_envelope_format, sizeof(http_envelope_format));
  json_escape_small(http_rt.dict_ver, http_dict_ver, sizeof(http_dict_ver));
  json_escape_small(http_rt.schema_ver, http_schema_ver, sizeof(http_schema_ver));
  json_escape_small(http_rt.profile_id, http_profile_id, sizeof(http_profile_id));
  json_escape_small(http_rt.zstd_dict_path, http_zstd_dict_path, sizeof(http_zstd_dict_path));
  json_escape_small(http_rt.qos_dscp, http_qos_dscp, sizeof(http_qos_dscp));
  json_escape_small(http_rt.telemetry_threshold, http_threshold, sizeof(http_threshold));
  json_escape_small(cdh.last_quarantine_kind, command_quarantine_kind,
                    sizeof(command_quarantine_kind));
  json_escape_small(cdh.last_quarantine_reason, command_quarantine_reason,
                    sizeof(command_quarantine_reason));
  json_escape_small(tv2_rt.active_channel, tv2_active_channel, sizeof(tv2_active_channel));
  json_escape_small(tv2_rt.last_operation, tv2_last_operation, sizeof(tv2_last_operation));
  json_escape_small(tv2_rt.last_error, tv2_last_error, sizeof(tv2_last_error));
  json_escape_small(tv2_rt.envelope_format, tv2_envelope_format, sizeof(tv2_envelope_format));
  json_escape_small(rs.pressure_reason, resource_pressure_reason, sizeof(resource_pressure_reason));
  (void)edr_p0_rule_ir_get_binding(&p0_ir_binding);
  p0_ir_ready = edr_p0_rule_ir_is_ready();
  (void)edr_p0_rule_ir_get_bundle_info(NULL, NULL, &p0_bundle_sha256);
  p0_artifact_healthy = edr_p0_rule_ir_artifact_healthy(
      p0_artifact_reason_raw, sizeof(p0_artifact_reason_raw));
  json_escape_small(p0_artifact_reason_raw, p0_artifact_reason,
                    sizeof(p0_artifact_reason));
  json_escape_small(p0_ir_binding.rules_bundle_version, p0_ir_version,
                    sizeof(p0_ir_version));
  json_escape_small(p0_ir_binding.artifact_sha256[0]
                        ? p0_ir_binding.artifact_sha256
                        : p0_bundle_sha256,
                    p0_ir_artifact_sha, sizeof(p0_ir_artifact_sha));
  json_escape_small(!p0_artifact_healthy && p0_artifact_reason_raw[0]
                        ? p0_artifact_reason_raw
                        : (p0_ir_ready ? "" : "p0_ir_not_ready"),
                    p0_ir_degrade_reason, sizeof(p0_ir_degrade_reason));
  edr_agent_config_recovery_json(agent, config_recovery_json, sizeof(config_recovery_json));
  /* P0 acceptance metrics are required in every health profile.  The basic
   * profile is the normal production profile and cannot hide the exact
   * dedup/cache/durability state used by release validation. */
  EdrP0DedupMetrics p0_metrics;
  EdrP0EmitMetrics p0_emit_metrics;
  EdrStorageQueueCapacityMetrics queue_capacity_metrics;
  EdrEnforcementTerminalJournalMetrics terminal_journal_metrics;
  memset(&p0_metrics, 0, sizeof(p0_metrics));
  memset(&p0_emit_metrics, 0, sizeof(p0_emit_metrics));
  memset(&queue_capacity_metrics, 0, sizeof(queue_capacity_metrics));
  char evidence_accounting_json[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES];
  if (edr_local_evidence_cache_accounting_json(&evidence_status, evidence_accounting_json,
                                              sizeof(evidence_accounting_json)) != 0)
    snprintf(evidence_accounting_json, sizeof(evidence_accounting_json), "{\"status\":\"unavailable\"}");
  edr_p0_rule_get_dedup_metrics(&p0_metrics);
  edr_p0_rule_get_emit_metrics(&p0_emit_metrics);
  json_escape_small(p0_emit_metrics.source_only_terminal_reason, source_only_reason, sizeof(source_only_reason));
  edr_storage_queue_get_capacity_metrics(&queue_capacity_metrics);
  EdrCommandStateCapacityStats owner_capacity = {0};
  int owner_capacity_ok = edr_command_state_get_capacity_stats(&owner_capacity) == 0;
  EdrStoragePhysicalSnapshot queue_volume = {0}, evidence_volume = {0};
  int queue_volume_rc = edr_storage_physical_admit(agent->cfg.offline.queue_db_path, 0, 0, &queue_volume);
  const char *evidence_path = getenv("EDR_EVIDENCE_CACHE_PATH");
  if (!evidence_path || !evidence_path[0]) evidence_path = agent->cfg.offline.evidence_cache_path;
  if (evidence_status.path[0]) evidence_path = evidence_status.path;
  int evidence_volume_rc = edr_storage_physical_admit(evidence_path, 0, 0, &evidence_volume);
  EdrAgentStorageFootprint agent_footprint;
  edr_agent_storage_footprint_get(&agent->cfg, edr_monotonic_ns() / 1000000ULL, 0, &agent_footprint);
  char storage_protection_json[2048];
  snprintf(storage_protection_json, sizeof(storage_protection_json),
      "{\"directory_hard_limit\":false,\"policy_restart_required\":%s,\"min_free_bytes\":%llu,"
      "\"queue_probe_ok\":%s,\"queue_space_available\":%s,\"queue_available_bytes\":%llu,"
      "\"evidence_probe_ok\":%s,\"evidence_space_available\":%s,\"evidence_available_bytes\":%llu,"
      "\"command_owner\":{\"accounting_available\":%s,\"budget_bytes\":%llu,"
      "\"new_record_bytes\":%llu,\"legacy_bytes\":%llu,\"reserved_bytes\":%llu,"
      "\"protected_floor_bytes\":%llu,\"reserved_owner_count\":%llu,\"update_headroom_bytes\":%llu,"
      "\"record_count\":%llu,\"reserved_record_slots\":%llu,"
      "\"admission_rejected\":%llu,\"persistence_failed\":%llu},"
      "\"agent_footprint\":{\"evidence_bytes\":%llu,\"queue_bytes\":%llu,"
      "\"logs_bytes\":%llu,\"program_data_other_bytes\":%llu,"
      "\"total_bytes\":%llu,\"truncated\":%s}}",
      (agent->policy_restart_required ||
       agent->storage_startup_policy.owner_budget_mb != agent->cfg.offline.command_state_owner_budget_mb ||
       agent->storage_startup_policy.min_free_mb != agent->cfg.offline.storage_min_free_mb ||
       agent->storage_startup_policy.selected_hours != agent->cfg.offline.evidence_cache_selected_retention_hours)
          ? "true" : "false",
      (unsigned long long)queue_volume.min_free_bytes,
      queue_volume_rc != -2 ? "true" : "false", queue_volume_rc == 0 ? "true" : "false",
      (unsigned long long)queue_volume.available_bytes,
      evidence_volume_rc != -2 ? "true" : "false", evidence_volume_rc == 0 ? "true" : "false",
      (unsigned long long)evidence_volume.available_bytes,
      owner_capacity_ok ? "true" : "false",
      (unsigned long long)owner_capacity.budget_bytes,
      (unsigned long long)owner_capacity.new_record_bytes,
      (unsigned long long)owner_capacity.legacy_bytes,
      (unsigned long long)owner_capacity.reserved_bytes,
      (unsigned long long)owner_capacity.protected_floor_bytes,
      (unsigned long long)owner_capacity.reserved_owner_count,
      (unsigned long long)owner_capacity.update_headroom_bytes,
      (unsigned long long)owner_capacity.record_count,
      (unsigned long long)owner_capacity.reserved_record_slots,
      (unsigned long long)owner_capacity.admission_rejected,
      (unsigned long long)owner_capacity.persistence_failed,
      (unsigned long long)agent_footprint.evidence_bytes,
      (unsigned long long)agent_footprint.queue_bytes,
      (unsigned long long)agent_footprint.logs_bytes,
      (unsigned long long)agent_footprint.program_data_other_bytes,
      (unsigned long long)agent_footprint.total_bytes,
      agent_footprint.truncated ? "true" : "false");
  char queue_retention_json[2048];
  if (edr_queue_retention_health_json(&queue_capacity_metrics, queue_retention_json,
                                      sizeof(queue_retention_json)) != 0)
    snprintf(queue_retention_json, sizeof(queue_retention_json), "{\"accounting_available\":false}");
  edr_storage_queue_enforcement_terminal_get_metrics(&terminal_journal_metrics);
  if (edr_local_evidence_cache_context_ref_write_sources_json_from_status(
          &evidence_status, context_ref_sources_json, sizeof(context_ref_sources_json)) < 0) {
    snprintf(context_ref_sources_json, sizeof(context_ref_sources_json), "{}");
  }
  char evidence_health_json[EDR_EVIDENCE_HEALTH_JSON_BYTES];
  if (edr_evidence_cache_health_json(&evidence_status, evidence_accounting_json,
          context_ref_sources_json, evidence_health_json, sizeof(evidence_health_json)) != 0) {
    fprintf(stderr, "[engine-health] cache snapshot formatting failed\n");
    snprintf(evidence_health_json, sizeof(evidence_health_json), "{}");
  }
  char local_baseline_health_json[384];
  {
    EdrLocalBaselineRuntimeStats lb_st;
    if (edr_local_baseline_runtime_get_stats(&lb_st) == 0) {
      snprintf(local_baseline_health_json, sizeof(local_baseline_health_json),
               "{\"state\":\"%s\",\"warmup_ready\":%s,\"evaluated_count\":%llu,"
               "\"matured_count\":%llu,\"anomaly_count\":%llu,"
               "\"sidecar_open\":%s,\"sidecar_encrypted\":%s}",
               edr_local_baseline_state_name(lb_st.state),
               lb_st.warmup_ready ? "true" : "false",
               (unsigned long long)lb_st.evaluated_count,
               (unsigned long long)lb_st.matured_count,
               (unsigned long long)lb_st.anomaly_count,
               lb_st.sidecar_open ? "true" : "false",
               lb_st.sidecar_encrypted ? "true" : "false");
    } else {
      snprintf(local_baseline_health_json, sizeof(local_baseline_health_json),
               "{\"state\":\"UNINITIALIZED\",\"warmup_ready\":false,"
               "\"evaluated_count\":0,\"matured_count\":0,\"anomaly_count\":0,"
               "\"sidecar_open\":false,\"sidecar_encrypted\":false}");
    }
  }
  edr_windows_event_policy_get_status(&event_filter_status);
  /* 关联引擎状态（含注入回灌/发射限流指标）随健康周期上报，供后端看板评估误报/数据量。
   * 拼成 `,"correlation":{...}` 片段（basic 与 diagnostic 共用）；关闭时留空，
   * 既不改 body 结构也不产生悬挂逗号。同时打一行 stderr 便于本地/验证脚本读取。 */
  corr_health_json[0] = '\0';
  if (edr_correlation_enabled()) {
    char corr_json[512];
    if (edr_correlation_status_json(corr_json, sizeof(corr_json)) > 0) {
      if (emit_health_diag_log) {
        fprintf(stderr, "[correlation] %s\n", corr_json);
      }
      (void)snprintf(corr_health_json, sizeof(corr_health_json), ",\"correlation\":%s", corr_json);
    }
  }
  if (strcmp(health_profile, "diagnostic") != 0) {
    char body_basic[49152];
    int n_basic = snprintf(
        body_basic, sizeof(body_basic),
        "{\"endpoint_id\":\"%s\",\"agent_version\":\"%s\",\"policy_version\":\"%s\","
        "\"engine_health\":{"
        "\"reported_at_unix_ms\":%llu,"
        "\"capability_manifest\":%s,"
        "\"managed_ransom_bait\":%s,"
        "\"evidence_cache\":{\"pressure_active\":%s},"
        "\"local_baseline\":%s,"
        "\"egress\":{\"policy_version\":\"" EDR_EGRESS_POLICY_VERSION "\",\"task_results_supported\":true,\"result_delivery_renewal_supported\":true,\"denied_requests\":%lu,"
        "\"policy_held_rows\":%llu,\"local_evidence_rows\":%llu,\"capacity_limit_defaulted\":%s,"
        "\"terminal_policy_held_frames\":%llu,\"terminal_local_retained\":%llu,\"legacy_owner_unacknowledged\":%llu,"
        "\"retained_unresolved_rows\":%llu,\"projection_pending_rows\":%llu,\"projection_acked_rows\":%llu},"
        "\"config_recovery\":%s,"
        "\"monitor\":{\"enabled\":true,\"profile\":\"%s\","
        "\"interval_s\":%u,\"expires_at_unix_ms\":%llu,\"request_id\":\"%s\"},"
        "\"communication\":{\"http_fallback\":%s,"
        "\"http_ok\":%lu,\"http_fail\":%lu,"
        "\"control_ack\":{\"ok\":%lu,\"fail\":%lu,\"pending\":%lu,\"pending_count_complete\":%s,"
        "\"retry_attempt\":%lu,\"retry_ok\":%lu,\"retry_fail\":%lu,"
        "\"outbox_persist_fail\":%lu,\"last_failure_unix_ms\":%lld,"
        "\"last_failure_id\":\"%s\",\"next_retry_unix_ms\":%lld},"
        "\"offline_queue_pending\":%llu,"
        "\"last_success_unix_ms\":%lld,\"last_failure_unix_ms\":%lld,"
        "\"last_failure_reason\":\"%s%s%s\","
        "\"enterprise\":{\"connection_mode\":\"%s\",\"effective_base_url\":\"%s\","
        "\"relay_url\":\"%s\",\"mtls_configured\":%s,\"websocket_ready\":%s,"
        "\"mtls_status\":\"%s\",\"client_key_provider\":\"%s\","
        "\"proxy_mode\":\"%s\",\"proxy_url\":\"%s\",\"proxy_status\":\"%s\","
        "\"last_success_unix_ms\":%lld,\"last_failure_unix_ms\":%lld,"
        "\"failure_reason\":\"%s%s%s\",\"poll_backoff_ms\":%d,\"ws_backoff_ms\":%d,"
        "\"circuit_open\":%s,\"circuit_until_unix_ms\":%lld,"
        "\"circuit_reason\":\"%s\",\"pending_upload_queue\":%llu,"
        "\"route\":{\"profile_version\":\"%s\",\"active_base_url\":\"%s\","
        "\"route_count\":%d,\"active_index\":%d,\"failover_count\":%lu},"
        "\"budget\":{\"requests_this_minute\":%lu,\"request_limit_per_minute\":%lu,"
        "\"bytes_this_minute\":%llu,\"byte_limit_per_minute\":%llu,"
        "\"tls_handshakes_this_minute\":%lu,\"tls_handshake_limit_per_minute\":%lu,"
        "\"budget_drops\":%lu},\"slo\":{\"success_rate_pct\":%u},"
        "\"protocol\":{\"http2_enabled\":%s,\"http2_required\":%s,"
        "\"control_http2_enabled\":%s,\"control_http2_required\":%s,"
        "\"control_http1_fallback\":%s,"
        "\"http2_negotiated\":%s,\"negotiated_protocol\":\"%s\","
        "\"http2_last_error\":\"%s\",\"http2_cert_error_count\":%lu,"
        "\"control_stream_enabled\":%s,\"control_stream_ready\":%s,"
        "\"control_stream_lease_valid\":%s,\"control_stream_last_activity_unix_ms\":%lld,"
        "\"control_stream_lease_deadline_unix_ms\":%lld,\"control_stream_lease_expired\":%lu,"
        "\"control_stream_status\":\"%s\",\"long_poll_fallback\":%s,"
        "\"long_poll_ready\":%s,\"long_poll_last_success_unix_ms\":%lld,"
        "\"long_poll_last_failure_unix_ms\":%lld,"
        "\"upload_status\":\"%s\",\"report_events_v2_enabled\":%s,"
        "\"report_events_v2_ok\":%lu,\"report_events_v2_fail\":%lu,"
        "\"data_plane_encoding\":\"%s\",\"data_plane_compression\":\"%s\","
        "\"envelope_format\":\"%s\",\"dict_ver\":\"%s\",\"schema_ver\":\"%s\","
        "\"profile_id\":\"%s\",\"qos_dscp\":\"%s\",\"telemetry_threshold\":\"%s\","
        "\"telemetry_sampling_pct\":%u,"
        "\"zstd_runtime\":{\"available\":%s,\"dict_loaded\":%s,"
        "\"dict_path\":\"%s\",\"raw_bytes\":%llu,\"wire_bytes\":%llu,"
        "\"dict_bytes\":%llu,\"compress_ok\":%lu,\"compress_fail\":%lu},"
        "\"http2_multiplex\":{\"enabled\":%s,\"active\":%s,"
        "\"ok\":%lu,\"fail\":%lu},"
        "\"command_result_delivery\":{\"ok\":%lu,\"fail\":%lu,"
        "\"last_success_unix_ms\":%lld,\"last_failure_unix_ms\":%lld,"
        "\"retryable\":%s,\"last_error\":\"%s\"},"
        "\"transport_v2\":{\"enabled\":%s,\"opened_streams\":%lu,"
        "\"send_attempts\":%lu,\"send_ok\":%lu,\"send_fail\":%lu,\"ack_ok\":%lu,\"ack_fail\":%lu,"
        "\"resume_count\":%lu,\"control_frames\":%lu,"
        "\"active_channel\":\"%s\",\"last_operation\":\"%s\","
        "\"envelope_format\":\"%s\",\"last_error\":\"%s\"}}}},"
        "\"event_delivery\":{\"post_ok_count\":%lu,\"post_ok_body_bytes\":%llu,"
        "\"post_attempt_body_bytes\":%llu,\"baseline_rename_upload_skipped\":%llu,"
        "\"baseline_file_upload_skipped\":%llu,\"baseline_process_upload_skipped\":%llu,\"baseline_registry_upload_skipped\":%llu},"
        "\"event_bus\":{\"capacity\":%u,\"used\":%u,\"p0_reserved\":%u,"
        "\"ordinary_reserve_rejected\":%llu,\"p0_reserve_rejected\":%llu,\"pushed\":%llu,"
        "\"dropped\":%llu,\"high_water_hits\":%llu,\"static_bytes\":%llu,\"rejected_by_type\":%s},"
        "\"main_loop\":{\"count\":%llu,\"interval_last_ms\":%llu,"
        "\"interval_max_ms\":%llu,\"elapsed_last_us\":%llu,\"elapsed_max_us\":%llu},"
        "\"command_delivery\":{\"executor\":{\"started\":%s,\"accepting\":%s,"
        "\"active\":%s,\"workers\":%u,\"live_workers\":%u,\"pending\":%u,\"reserved\":%u,"
        "\"capacity\":%u,\"critical_reserve\":%u,"
        "\"lane_workers\":{\"critical\":%u,\"interactive\":%u,\"bulk\":%u,\"scan\":%u},"
        "\"queue_rejected\":%llu}},"
        "\"resource\":{%s\"cpu_budget_percent\":%u,\"memory_budget_mb\":%u,"
        "\"pmfe_scans_per_min\":%u,"
        "\"cpu_percent\":%u,\"cpu_percent_x100\":%u,"
        "\"cpu_avg_10s_x100\":%u,\"cpu_avg_60s_x100\":%u,"
        "\"cpu_max_60s_x100\":%u,\"cpu_p95_60s_x100\":%u,"
        "\"cpu_sample_window_ms\":%u,\"process_id\":%u,\"process_start_unix_ms\":%llu,\"logical_processors\":%u,"
        "\"process_cpu_delta_100ns\":%llu,\"wall_delta_100ns\":%llu,"
        "\"peak_rss_mb\":%llu,\"memory_sample_valid\":%s,\"thread_sample_valid\":%s,\"rss_mb\":%llu,"
        "\"working_set_mb\":%llu,\"private_bytes_mb\":%llu,\"pagefile_mb\":%llu,"
        "\"thread_count\":%u,\"handle_count\":%u,"
        "\"hot_thread_id\":%u,\"hot_thread_cpu_percent\":%u,"
        "\"thread_sample_interval_ms\":%u,\"thread_sample_age_ms\":%u,"
        "\"thread_sample_count\":%llu,"
        "\"hot_thread_role\":\"%s\","
        "\"throttle_active\":%s,\"pressure\":%s,\"pressure_level\":%u,"
        "\"pressure_reason\":\"%s\",\"sample_count\":%llu,\"sampler_reset_count\":%llu},"
        "\"p0_rule\":{\"enabled\":%s,\"mode\":\"resident\",\"ready\":%s,"
        "\"artifact_healthy\":%s,\"rule_version\":\"%s\",\"rules_count\":%u,"
        "\"artifact_sha256\":\"%s\",\"snapshot_epoch\":%llu,"
        "\"last_degrade_reason\":\"%s\"},"
        "\"preprocessing_rules\":{\"enabled\":true,\"mode\":\"resident\","
        "\"rule_version\":\"%s\",\"rules_count\":%u,"
        "\"last_degrade_reason\":\"%s\"},"
        "\"p0_acceptance\":{"
        "\"dedup\":{\"suppressed_total\":%llu,\"exact_suppressed\":%llu,"
        "\"pre_rule_event_duplicates\":%llu,\"pending_backpressure\":%llu},"
        "\"source_only\":{\"terminal_unhealthy\":%s,\"unhealthy_families_mask\":%u,\"loss_detected\":%s,"
        "\"retry_pending\":%llu,\"retry_committed\":%llu,\"reason\":\"%s\"},"
        "\"evidence_cache\":%s,"
        "\"process_evidence_worker\":{\"slots_used\":%u,\"capacity\":%u,"
        "\"requests_total\":%llu,\"ready_hits\":%llu,\"pending_reuse\":%llu,"
        "\"misses\":%llu,\"backpressure\":%llu,\"evictions\":%llu,"
        "\"stale_rejected\":%llu,\"wait_timeouts\":%llu,\"queue_deadlines\":%llu},"
        "\"offline_queue\":{\"accounting_available\":%s,\"utilization_bps\":%u,"
        "\"used_bytes\":%llu,\"max_bytes\":%llu,\"pending_rows\":%llu,"
        "\"p0_source_only_rejected\":%llu,\"deferred_pending\":%llu,\"deferred_failed\":%llu,"
        "\"deferred_storage_failures\":%llu,\"deferred_retry_degraded\":%s}},"
        "\"storage_protection\":%s,\"queue_local_retention\":%s,"
        "\"p0_offline_queue_capacity\":{\"delivery\":{\"selected\":%llu,\"sent\":%llu,\"acked\":%llu,\"requeued\":%llu,\"failed\":%llu,\"resource_deferred\":%llu,\"receipt_failures\":%llu}},"
        "\"sensor_health\":{%s%s\"etw_or_inotify_enabled\":%s,"
        "\"powershell_visible\":%s,\"amsi_visible\":%s,"
        "\"security_audit_visible\":%s,\"auditd_enabled\":%s,\"auditd_running\":%s,\"auditd_events\":%llu,\"ebpf_enabled\":%s,\"ebpf_loaded\":%s,\"ebpf_events\":%llu,\"collector_thread_id\":%u,"
        "\"etw_callbacks\":{\"total\":%llu,\"process\":%llu,\"file\":%llu,"
        "\"network\":%llu,\"registry\":%llu,\"prefilter_dropped\":%llu},"
        "%s"
        "\"file_read_collection\":{\"name_bindings\":%llu,\"name_cache_misses\":%llu,"
        "\"critical_binding_capacity_exhausted\":%llu,\"file_key_ambiguities\":%llu,\"generation_unavailable\":%llu,\"actor_generation_unavailable\":%llu,"
        "\"metadata_gate\":{\"healthy\":%s,\"reason\":\"%s\",\"staged\":%llu,\"coalesced\":%llu,\"enqueue_attempts\":%llu,\"queue_rejected\":%llu,\"durable_successes\":%llu,\"durable_failures\":%llu,\"retry_attempts\":%llu,\"paused_events\":%llu,\"epoch_restart_attempts\":%llu,\"epoch_restart_successes\":%llu,\"epoch_restart_failures\":%llu,\"recovery_episodes\":%llu,\"post_reset_recovery\":{\"bindings\":%llu,\"failures\":%llu,\"reason\":\"%s\"}},"
        "\"kernel_file_start_key\":{\"requested\":%s,\"enabled\":%s,"
        "\"enable_failures\":%llu,\"reason\":\"%s\"}},"
        "\"process_identity\":{\"audit_seen\":%llu,\"audit_before_kernel\":%llu,\"audit_merged\":%llu,"
        "\"audit_missing\":%llu,\"audit_backpressure\":%llu,\"kernel_backpressure\":%llu,"
        "\"missing_create\":%llu,\"collector_cache_hits\":%llu,"
        "\"collector_cache_misses\":%llu,\"snapshot_hits\":%llu,\"snapshot_misses\":%llu,"
        "\"snapshot_rejects\":%llu,\"exit_invalid\":%llu,\"exit_duplicate\":%llu,\"exit_conflict\":%llu,"
        "\"pending_exits\":%u,\"pending_exits_stored\":%llu,\"pending_exits_applied\":%llu,"
        "\"pending_exits_expired\":%llu,\"pending_exits_capacity_rejected\":%llu},"
        "\"agent_self_sources\":{\"direct_pid\":%llu,\"security_event\":%llu,"
        "\"record\":%llu,\"interest\":%llu,\"fuse_provider\":%llu},"
        "\"agent_self_fuse\":{\"active\":%s,\"provider_degraded\":%s,"
        "\"fast_drop\":%s,"
        "\"until_unix_ms\":%llu,\"trips\":%llu,\"suppressed\":%llu,"
        "\"current_minute_count\":%llu,\"threshold_per_min\":%llu,"
        "\"cooldown_s\":%llu},"
        "\"drop_breakdown\":{\"agent_self\":%llu,\"lifecycle\":%llu,"
        "\"auth\":%llu,\"invalid_process\":%llu,\"ordinary_file\":%llu,"
        "\"ordinary_registry\":%llu,\"ordinary_network\":%llu,"
        "\"metadata\":%llu},"
        "\"event_filter\":{\"enabled\":%s,\"evaluated\":%llu,\"dropped\":%llu},"
        "\"adaptive_collection\":{\"enabled\":%s,\"active\":%s,\"min_severity\":%u,\"boosts\":%llu},"
        "\"sensor_interest\":{\"enabled\":%s,\"loaded\":%s,\"checked\":%llu,\"matched\":%llu,\"dropped\":%llu,\"adaptive_hits\":%llu}}"
        "%s"
        "}}",
        agent->cfg.agent.endpoint_id, EDR_AGENT_VERSION_STRING,
        runtime_policy_ver[0] ? runtime_policy_ver : (rules_ver[0] ? rules_ver : "local"),
        (unsigned long long)wall_ms, capability_manifest_json, managed_bait_json,
        evidence_status.pressure_active ? "true" : "false",
        local_baseline_health_json,
        http_rt.egress_denied_count,
        (unsigned long long)queue_capacity_metrics.policy_held_rows,
        (unsigned long long)queue_capacity_metrics.local_evidence_rows,
        queue_capacity_metrics.capacity_limit_defaulted ? "true" : "false",
        (unsigned long long)terminal_journal_metrics.policy_held_frames,
        (unsigned long long)terminal_journal_metrics.local_retained,
        (unsigned long long)queue_capacity_metrics.legacy_owner_unacknowledged,
        (unsigned long long)queue_capacity_metrics.retained_unresolved_rows,
        (unsigned long long)queue_capacity_metrics.projection_pending_rows,
        (unsigned long long)queue_capacity_metrics.projection_acked_rows,
        config_recovery_json,
        health_profile[0] ? health_profile : "basic",
        (uint32_t)interval,
        (unsigned long long)agent->cfg.health_monitor.expires_at_unix_ms, health_request_id,
        http_rt.http_fallback_available ? "true" : "false", http_rt.ok_count, http_rt.fail_count,
        http_rt.control_ack_ok_count, http_rt.control_ack_fail_count, http_rt.control_ack_pending_count,
        http_rt.control_ack_pending_count_complete ? "true" : "false",
        http_rt.control_ack_retry_attempt_count, http_rt.control_ack_retry_ok_count,
        http_rt.control_ack_retry_fail_count, http_rt.control_ack_outbox_persist_fail_count,
        (long long)http_rt.last_command_ack_failure_unix_ms, http_last_command_ack_failure_id,
        (long long)http_rt.next_control_ack_retry_unix_ms,
        (unsigned long long)edr_storage_queue_pending_count(),
        (long long)http_rt.last_success_unix_ms,
        (long long)http_rt.last_failure_unix_ms,
        "", "", http_err,
        http_conn_mode[0] ? http_conn_mode : "direct", http_base_url, http_relay_url,
        http_rt.mtls_configured ? "true" : "false", http_rt.websocket_ready ? "true" : "false",
        http_mtls_status[0] ? http_mtls_status : "not_configured",
        http_key_provider[0] ? http_key_provider : "pem",
        http_proxy_mode[0] ? http_proxy_mode : "auto", http_proxy_url, http_proxy_status,
        (long long)http_rt.last_success_unix_ms,
        (long long)http_rt.last_failure_unix_ms,
        "", "", http_err,
        http_rt.poll_backoff_ms, http_rt.ws_backoff_ms,
        http_rt.circuit_open ? "true" : "false", (long long)http_rt.circuit_until_unix_ms,
        http_circuit_reason, (unsigned long long)edr_storage_queue_pending_count(),
        http_route_profile, http_active_route_url, http_rt.route_count,
        http_rt.active_route_index, http_rt.route_failover_count,
        http_rt.requests_this_minute, http_rt.request_limit_per_minute,
        (unsigned long long)http_rt.bytes_this_minute,
        (unsigned long long)http_rt.byte_limit_per_minute,
        http_rt.tls_handshakes_this_minute, http_rt.tls_handshake_limit_per_minute,
        http_rt.budget_drop_count, http_rt.slo_success_rate_pct,
        http_rt.http2_enabled ? "true" : "false", http_rt.http2_required ? "true" : "false",
        http_rt.control_http2_enabled ? "true" : "false",
        http_rt.control_http2_required ? "true" : "false",
        http_rt.control_http1_fallback ? "true" : "false",
        http_rt.http2_negotiated ? "true" : "false", http_negotiated_protocol,
        http2_last_error, http_rt.http2_cert_error_count,
        http_rt.control_stream_enabled ? "true" : "false",
        http_rt.control_stream_ready ? "true" : "false",
        http_rt.control_stream_lease_valid ? "true" : "false",
        (long long)http_rt.control_stream_last_activity_unix_ms,
        (long long)http_rt.control_stream_lease_deadline_unix_ms,
        http_rt.control_stream_lease_expired_count,
        http_control_status, http_rt.long_poll_fallback ? "true" : "false",
        http_rt.long_poll_ready ? "true" : "false",
        (long long)http_rt.long_poll_last_success_unix_ms,
        (long long)http_rt.long_poll_last_failure_unix_ms, http_upload_status,
        http_rt.report_events_v2_enabled ? "true" : "false",
        http_rt.report_events_v2_ok_count, http_rt.report_events_v2_fail_count,
        http_data_encoding, http_data_compression, http_envelope_format,
        http_dict_ver, http_schema_ver, http_profile_id, http_qos_dscp, http_threshold,
        http_rt.telemetry_sampling_pct,
        http_rt.zstd_available ? "true" : "false", http_rt.zstd_dict_loaded ? "true" : "false",
        http_zstd_dict_path,
        (unsigned long long)http_rt.zstd_raw_bytes,
        (unsigned long long)http_rt.zstd_wire_bytes,
        (unsigned long long)http_rt.zstd_dict_bytes,
        http_rt.zstd_compress_ok_count, http_rt.zstd_compress_fail_count,
        http_rt.http2_multiplex_enabled ? "true" : "false",
        http_rt.http2_multiplex_active ? "true" : "false",
        http_rt.http2_multiplex_ok_count, http_rt.http2_multiplex_fail_count,
        http_rt.command_result_ok_count, http_rt.command_result_fail_count,
        (long long)http_rt.command_result_last_success_unix_ms,
        (long long)http_rt.command_result_last_failure_unix_ms,
        http_rt.command_result_last_error_retryable ? "true" : "false",
        command_result_error,
        tv2_rt.enabled ? "true" : "false", tv2_rt.opened_streams,
        tv2_rt.send_attempts, tv2_rt.send_ok, tv2_rt.send_fail, tv2_rt.ack_ok, tv2_rt.ack_fail,
        tv2_rt.resume_count, tv2_rt.control_frames,
        tv2_active_channel, tv2_last_operation, tv2_envelope_format, tv2_last_error,
        http_rt.report_events_post_ok_count,
        (unsigned long long)http_rt.report_events_post_ok_body_bytes,
        (unsigned long long)http_rt.report_events_post_attempt_body_bytes,
        (unsigned long long)edr_preprocess_baseline_rename_upload_skipped_count(),
        (unsigned long long)edr_preprocess_baseline_file_upload_skipped_count(),
        (unsigned long long)edr_preprocess_baseline_process_upload_skipped_count(),
        (unsigned long long)edr_preprocess_baseline_registry_upload_skipped_count(),
        edr_event_bus_capacity(agent->event_bus),
        edr_event_bus_used_approx(agent->event_bus),
        edr_event_bus_p0_reserved_slots(agent->event_bus),
        (unsigned long long)bus_ordinary_rejected,
        (unsigned long long)bus_p0_rejected,
        (unsigned long long)edr_event_bus_pushed_total(agent->event_bus),
        (unsigned long long)(bus_ordinary_rejected + bus_p0_rejected),
        (unsigned long long)edr_event_bus_high_water_hits(agent->event_bus),
        (unsigned long long)edr_event_bus_static_bytes(agent->event_bus), bus_rejected_json,
        (unsigned long long)s_agent_loop_count,
        (unsigned long long)s_agent_loop_interval_last_ms,
        (unsigned long long)s_agent_loop_interval_max_ms,
        (unsigned long long)s_agent_loop_elapsed_last_us,
        (unsigned long long)s_agent_loop_elapsed_max_us,
        ceh.started ? "true" : "false", ceh.accepting ? "true" : "false",
        ceh.active ? "true" : "false", ceh.worker_count, ceh.live_worker_count,
        ceh.pending_count,
        ceh.admission_reservations, ceh.queue_capacity, ceh.queue_critical_reserve,
        ceh.lane_worker_count[EDR_COMMAND_LANE_CRITICAL],
        ceh.lane_worker_count[EDR_COMMAND_LANE_INTERACTIVE],
        ceh.lane_worker_count[EDR_COMMAND_LANE_BULK],
        ceh.lane_worker_count[EDR_COMMAND_LANE_SCAN],
        (unsigned long long)ceh.queue_rejected_count,
        cgroup_limits, agent->cfg.resource_limit.cpu_limit_percent, agent->cfg.resource_limit.memory_limit_mb,
        agent->cfg.resource_limit.pmfe_scans_per_min,
        rs.cpu_percent, rs.cpu_percent_x100, rs.cpu_avg_10s_x100, rs.cpu_avg_60s_x100,
        rs.cpu_max_60s_x100, rs.cpu_p95_60s_x100, rs.cpu_sample_window_ms,
        rs.process_id, (unsigned long long)rs.process_start_unix_ms, rs.logical_processor_count,
        (unsigned long long)rs.process_cpu_delta_100ns,
        (unsigned long long)rs.wall_delta_100ns,
        (unsigned long long)rs.peak_rss_mb, rs.memory_sample_valid ? "true" : "false", rs.thread_sample_valid ? "true" : "false",
        (unsigned long long)rs.rss_mb,
        (unsigned long long)rs.working_set_mb,
        (unsigned long long)rs.private_bytes_mb,
        (unsigned long long)rs.pagefile_mb,
        rs.thread_count, rs.handle_count,
        rs.hot_thread_id, rs.hot_thread_cpu_percent,
        rs.thread_sample_interval_ms, rs.thread_sample_age_ms,
        (unsigned long long)rs.thread_sample_count, hot_thread_role,
        rs.throttle_active ? "true" : "false", rs.throttle_active ? "true" : "false",
        rs.pressure_level, resource_pressure_reason[0] ? resource_pressure_reason : "ok",
        (unsigned long long)rs.sample_count, (unsigned long long)rs.sampler_reset_count,
        p0_ir_ready ? "true" : "false", p0_ir_ready ? "true" : "false",
        p0_artifact_healthy ? "true" : "false", p0_ir_version,
        p0_ir_binding.rule_count, p0_ir_artifact_sha,
        (unsigned long long)p0_ir_binding.snapshot_epoch, p0_ir_degrade_reason,
        rules_ver, agent->cfg.preprocessing.rules_count,
        rs.throttle_active ? "resource_throttle" : "",
        (unsigned long long)p0_metrics.suppressed_total,
        (unsigned long long)p0_metrics.exact_suppressed,
        (unsigned long long)p0_metrics.pre_rule_event_duplicates,
        (unsigned long long)p0_metrics.pending_backpressure,
        p0_emit_metrics.source_only_terminal_unhealthy ? "true" : "false",
        p0_emit_metrics.source_only_unhealthy_families,
        p0_emit_metrics.source_only_loss_detected ? "true" : "false",
        (unsigned long long)p0_emit_metrics.source_only_retry_pending,
        (unsigned long long)p0_emit_metrics.source_only_retry_committed, source_only_reason,
        evidence_health_json,
        process_evidence_metrics.slots_used, process_evidence_metrics.capacity,
        (unsigned long long)process_evidence_metrics.requests_total,
        (unsigned long long)process_evidence_metrics.ready_hits,
        (unsigned long long)process_evidence_metrics.pending_reuse,
        (unsigned long long)process_evidence_metrics.misses,
        (unsigned long long)process_evidence_metrics.backpressure,
        (unsigned long long)process_evidence_metrics.cache_evictions,
        (unsigned long long)process_evidence_metrics.stale_rejected,
        (unsigned long long)process_evidence_metrics.wait_timeouts,
        (unsigned long long)process_evidence_metrics.queue_deadlines,
        queue_capacity_metrics.accounting_available ? "true" : "false",
        queue_capacity_metrics.utilization_bps,
        (unsigned long long)queue_capacity_metrics.used_bytes,
        (unsigned long long)queue_capacity_metrics.max_bytes,
        (unsigned long long)queue_capacity_metrics.pending_rows,
        (unsigned long long)queue_capacity_metrics.p0_source_only_rejected,
        (unsigned long long)queue_capacity_metrics.p0_deferred_pending_rows,
        (unsigned long long)queue_capacity_metrics.p0_deferred_failed_rows,
        (unsigned long long)p0_emit_metrics.deferred_storage_failures,
        p0_emit_metrics.deferred_retry_degraded ? "true" : "false",
        storage_protection_json, queue_retention_json,
        (unsigned long long)queue_capacity_metrics.delivery_selected,
        (unsigned long long)queue_capacity_metrics.delivery_sent,
        (unsigned long long)queue_capacity_metrics.delivery_acked,
        (unsigned long long)queue_capacity_metrics.delivery_requeued,
        (unsigned long long)queue_capacity_metrics.delivery_failed,
        (unsigned long long)queue_capacity_metrics.delivery_resource_deferred,
        (unsigned long long)queue_capacity_metrics.delivery_receipt_failures,
        linux_collectors_json, ransom_audit_fragment, ch.etw_or_inotify_enabled ? "true" : "false", ch.powershell_visible ? "true" : "false",
        ch.amsi_visible ? "true" : "false", ch.security_audit_visible ? "true" : "false",
        ch.auditd_enabled ? "true" : "false", ch.auditd_running ? "true" : "false",
        (unsigned long long)ch.auditd_events,
        ch.ebpf_enabled ? "true" : "false", ch.ebpf_loaded ? "true" : "false",
        (unsigned long long)ch.ebpf_events,
        ch.collector_thread_id,
        (unsigned long long)ch.etw_callbacks_total,
        (unsigned long long)ch.etw_callbacks_process,
        (unsigned long long)ch.etw_callbacks_file,
        (unsigned long long)ch.etw_callbacks_network,
        (unsigned long long)ch.etw_callbacks_registry,
        (unsigned long long)ch.etw_prefilter_dropped,
        collector_health_json,
        (unsigned long long)ch.file_read_name_bindings,
        (unsigned long long)ch.file_read_name_cache_misses,
        (unsigned long long)ch.file_read_critical_binding_capacity_exhausted,
        (unsigned long long)ch.file_read_file_key_ambiguities,
        (unsigned long long)ch.file_read_generation_unavailable,
        (unsigned long long)ch.file_read_actor_generation_unavailable,
        ch.file_read_p0_capability_healthy ? "true" : "false",
        ch.file_read_p0_capability_reason[0] ? ch.file_read_p0_capability_reason : "healthy",
        (unsigned long long)ch.file_read_metadata_gate_staged,
        (unsigned long long)ch.file_read_metadata_gate_coalesced,
        (unsigned long long)ch.file_read_metadata_gate_enqueue_attempts,
        (unsigned long long)ch.file_read_metadata_gate_queue_rejected,
        (unsigned long long)ch.file_read_metadata_gate_durable_successes,
        (unsigned long long)ch.file_read_metadata_gate_durable_failures,
        (unsigned long long)ch.file_read_metadata_gate_retry_attempts,
        (unsigned long long)ch.file_read_metadata_gate_paused_events,
        (unsigned long long)ch.file_read_metadata_gate_epoch_restart_attempts,
        (unsigned long long)ch.file_read_metadata_gate_epoch_restart_successes,
        (unsigned long long)ch.file_read_metadata_gate_epoch_restart_failures,
        (unsigned long long)ch.file_read_metadata_gate_recovery_episodes,
        (unsigned long long)ch.file_read_metadata_gate_post_reset_recovery_bindings,
        (unsigned long long)ch.file_read_metadata_gate_post_reset_recovery_failures,
        ch.file_read_metadata_gate_post_reset_recovery_reason[0] ?
            ch.file_read_metadata_gate_post_reset_recovery_reason : "none",
        ch.kernel_file_start_key_requested ? "true" : "false",
        ch.kernel_file_start_key_enabled ? "true" : "false",
        (unsigned long long)ch.kernel_file_start_key_enable_failures,
        ch.kernel_file_start_key_reason[0] ? ch.kernel_file_start_key_reason : "not_requested",
        (unsigned long long)process_coalescer_metrics.audit_seen,
        (unsigned long long)process_coalescer_metrics.audit_before_kernel,
        (unsigned long long)process_coalescer_metrics.audit_merged,
        (unsigned long long)process_coalescer_metrics.audit_missing,
        (unsigned long long)process_coalescer_metrics.security_backpressure,
        (unsigned long long)process_coalescer_metrics.kernel_backpressure,
        (unsigned long long)ch.process_create_missing_identity,
        (unsigned long long)ch.process_identity_cache_hits,
        (unsigned long long)ch.process_identity_cache_misses,
        (unsigned long long)process_cache_metrics.snapshot_hits,
        (unsigned long long)process_cache_metrics.snapshot_misses,
        (unsigned long long)process_cache_metrics.snapshot_time_rejects,
        (unsigned long long)process_cache_metrics.exit_observations_invalid,
        (unsigned long long)process_cache_metrics.exit_observations_duplicate,
        (unsigned long long)process_cache_metrics.exit_observations_conflict,
        process_cache_metrics.pending_exits,
        (unsigned long long)process_cache_metrics.pending_exits_stored,
        (unsigned long long)process_cache_metrics.pending_exits_applied,
        (unsigned long long)process_cache_metrics.pending_exits_expired,
        (unsigned long long)process_cache_metrics.pending_exits_capacity_rejected,
        (unsigned long long)ch.agent_self_direct_pid_suppressed,
        (unsigned long long)ch.agent_self_security_event_suppressed,
        (unsigned long long)ch.agent_self_record_suppressed,
        (unsigned long long)ch.agent_self_interest_suppressed,
        (unsigned long long)ch.agent_self_fuse_provider_suppressed,
        ch.agent_self_fuse_active ? "true" : "false",
        ch.agent_self_fuse_provider_degraded ? "true" : "false",
        ch.agent_self_fuse_fast_drop ? "true" : "false",
        (unsigned long long)ch.agent_self_fuse_until_unix_ms,
        (unsigned long long)ch.agent_self_fuse_trips,
        (unsigned long long)ch.agent_self_fuse_suppressed,
        (unsigned long long)ch.agent_self_fuse_current_minute_count,
        (unsigned long long)ch.agent_self_fuse_threshold_per_min,
        (unsigned long long)ch.agent_self_fuse_cooldown_s,
        (unsigned long long)ch.agent_self_suppressed,
        (unsigned long long)ch.lifecycle_dropped,
        (unsigned long long)ch.auth_dropped,
        (unsigned long long)ch.invalid_process_dropped,
        (unsigned long long)ch.ordinary_file_dropped,
        (unsigned long long)ch.ordinary_registry_dropped,
        (unsigned long long)ch.ordinary_network_dropped,
        (unsigned long long)ch.metadata_dropped,
        event_filter_status.enabled ? "true" : "false",
        (unsigned long long)event_filter_status.evaluated,
        (unsigned long long)event_filter_status.dropped,
        ch.adaptive_collection_enabled ? "true" : "false",
        ch.adaptive_collection_active ? "true" : "false",
        ch.adaptive_collection_min_severity,
        (unsigned long long)ch.adaptive_collection_boosts,
        ch.sensor_interest_enabled ? "true" : "false",
        ch.sensor_interest_loaded ? "true" : "false",
        (unsigned long long)ch.sensor_interest_checked,
        (unsigned long long)ch.sensor_interest_matched,
        (unsigned long long)ch.sensor_interest_dropped,
        (unsigned long long)ch.sensor_interest_adaptive_hits,
        corr_health_json);
    if (n_basic > 0 && (size_t)n_basic < sizeof(body_basic)) {
      int health_rc = edr_ingest_http_post_engine_health_json(body_basic);
      uint64_t cadence_sig = edr_health_cadence_fnv1a_init();
      cadence_sig = edr_health_cadence_fnv1a_str(
          cadence_sig, runtime_policy_ver[0] ? runtime_policy_ver : (rules_ver[0] ? rules_ver : "local"));
      cadence_sig = edr_health_cadence_fnv1a_str(cadence_sig, rules_ver);
      cadence_sig = edr_health_cadence_fnv1a_u64(cadence_sig, (uint64_t)(evidence_status.pressure_active != 0));
      cadence_sig = edr_health_cadence_fnv1a_u64(cadence_sig, (uint64_t)(ch.agent_self_fuse_active != 0));
      cadence_sig = edr_health_cadence_fnv1a_u64(cadence_sig, (uint64_t)(ch.adaptive_collection_active != 0));
      cadence_sig = edr_health_cadence_fnv1a_u64(cadence_sig, (uint64_t)(http_rt.http2_negotiated != 0));
      cadence_sig = edr_health_cadence_fnv1a_u64(cadence_sig, (uint64_t)(edr_storage_queue_pending_count() > 0u));
      edr_health_cadence_observe(&agent->health_cadence, cadence_sig, health_rc == 0,
                                 evidence_status.pressure_active || ch.agent_self_fuse_active);
      fprintf(stderr, "[engine-health] post %s profile=basic interval_s=%u effective_s=%u stable=%u http2_enabled=%d negotiated=%s protocol=%s\n",
              health_rc == 0 ? "ok" : "failed", (unsigned)interval, (unsigned)effective_interval,
              (unsigned)agent->health_cadence.stable_streak, http_rt.http2_enabled ? 1 : 0,
              http_rt.http2_negotiated ? "true" : "false",
              http_negotiated_protocol[0] ? http_negotiated_protocol : "unknown");
    } else {
      edr_health_cadence_reset(&agent->health_cadence);
      char capability_only[18432];
      int n_capability_only = snprintf(
          capability_only, sizeof(capability_only),
          "{\"endpoint_id\":\"%s\",\"agent_version\":\"%s\",\"policy_version\":\"%s\","
          "\"engine_health\":{\"reported_at_unix_ms\":%llu,\"capability_manifest\":%s,"
          "\"evidence_cache\":{\"pressure_active\":%s},"
          "\"monitor\":{\"enabled\":true,\"profile\":\"basic\",\"interval_s\":%u},"
          "\"health_status\":\"degraded\",\"health_error\":\"basic health payload too large\"}}",
          agent->cfg.agent.endpoint_id, EDR_AGENT_VERSION_STRING,
          runtime_policy_ver[0] ? runtime_policy_ver : (rules_ver[0] ? rules_ver : "local"),
          (unsigned long long)wall_ms, capability_manifest_json,
          evidence_status.pressure_active ? "true" : "false",
          (uint32_t)interval);
      if (n_capability_only > 0 && (size_t)n_capability_only < sizeof(capability_only)) {
        (void)edr_ingest_http_post_engine_health_json(capability_only);
        fprintf(stderr, "[engine-health] posted capability-only fallback profile=basic\n");
      } else {
        fprintf(stderr, "[engine-health] capability fallback formatting failed profile=basic\n");
      }
    }
    return;
  }

  edr_pmfe_get_stats(&pmfe_sub, &pmfe_done, &pmfe_drop);
  edr_pmfe_get_runtime_stats(&pmfe_runtime);
  pmfe_q = edr_pmfe_queue_depth();
  edr_local_evidence_cache_status_json(evidence_json, sizeof(evidence_json));
  size_t p0_health_used = 0u;
  int p0_health_ok;
  p0_health_json[0] = '\0';
  p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_dedup\":{\"suppressed_total\":%llu,\"exact_suppressed\":%llu,\"equal_quality_suppressed\":%llu,\"identity_upgrade_allowed\":%llu,\"lower_quality_suppressed\":%llu,\"intermediate_upgrade_suppressed\":%llu,\"pre_rule_event_duplicates\":%llu,\"pending_backpressure\":%llu}",
                 (unsigned long long)p0_metrics.suppressed_total, (unsigned long long)p0_metrics.exact_suppressed,
                 (unsigned long long)p0_metrics.equal_quality_suppressed, (unsigned long long)p0_metrics.identity_upgrade_seen,
                 (unsigned long long)p0_metrics.lower_quality_suppressed, (unsigned long long)p0_metrics.intermediate_upgrade_suppressed, (unsigned long long)p0_metrics.pre_rule_event_duplicates, (unsigned long long)p0_metrics.pending_backpressure);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"process_create_coalescer\":{\"slots_used\":%u,\"capacity\":%u,\"security_stored\":%llu,\"security_backpressure\":%llu,\"kernel_backpressure\":%llu,\"timeouts\":%llu,\"shutdown_drained\":%llu,\"stale_rejects\":%llu,\"ambiguous_rejects\":%llu}",
                 process_coalescer_metrics.slots_used, process_coalescer_metrics.capacity,
                 (unsigned long long)process_coalescer_metrics.security_stored,
                 (unsigned long long)process_coalescer_metrics.security_backpressure,
                 (unsigned long long)process_coalescer_metrics.kernel_backpressure,
                 (unsigned long long)process_coalescer_metrics.timed_out,
                 (unsigned long long)process_coalescer_metrics.shutdown_drained,
                 (unsigned long long)process_coalescer_metrics.stale_rejects,
                 (unsigned long long)process_coalescer_metrics.ambiguous_rejects);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"process_evidence_worker\":{\"slots_used\":%u,\"capacity\":%u,\"requests_total\":%llu,\"queued\":%llu,\"ready_hits\":%llu,\"pending_reuse\":%llu,\"misses\":%llu,\"backpressure\":%llu,\"evictions\":%llu,\"stale_rejected\":%llu,\"hash_admissions\":%llu,\"hash_attempts\":%llu,\"signature_admissions\":%llu,\"signature_attempts\":%llu,\"wait_timeouts\":%llu,\"queue_deadlines\":%llu,\"shutdown_timeouts\":%llu,\"terminal_unhealthy\":%u,\"worker_stalled\":%u}",
                 process_evidence_metrics.slots_used, process_evidence_metrics.capacity,
                 (unsigned long long)process_evidence_metrics.requests_total,
                 (unsigned long long)process_evidence_metrics.queued,
                 (unsigned long long)process_evidence_metrics.ready_hits,
                 (unsigned long long)process_evidence_metrics.pending_reuse,
                 (unsigned long long)process_evidence_metrics.misses,
                 (unsigned long long)process_evidence_metrics.backpressure,
                 (unsigned long long)process_evidence_metrics.cache_evictions,
                 (unsigned long long)process_evidence_metrics.stale_rejected,
                 (unsigned long long)process_evidence_metrics.hash_admissions,
                 (unsigned long long)process_evidence_metrics.hash_attempts,
                 (unsigned long long)process_evidence_metrics.signature_admissions,
                 (unsigned long long)process_evidence_metrics.signature_attempts,
                 (unsigned long long)process_evidence_metrics.wait_timeouts,
                 (unsigned long long)process_evidence_metrics.queue_deadlines,
                 (unsigned long long)process_evidence_metrics.shutdown_timeouts,
                 process_evidence_metrics.terminal_unhealthy,
                 process_evidence_metrics.worker_stalled);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_emit_context\":{\"user_subject_full\":%llu,\"user_subject_degraded\":%llu,\"alerts_with_optional_omission\":%llu,\"values_truncated\":%llu,\"escape_overflow_values\":%llu,\"minimal_failures\":%llu,\"emitted_without_full_context\":%llu}",
                 (unsigned long long)p0_emit_metrics.user_subject_full, (unsigned long long)p0_emit_metrics.user_subject_degraded,
                 (unsigned long long)p0_emit_metrics.alerts_with_optional_omission, (unsigned long long)p0_emit_metrics.values_truncated,
                 (unsigned long long)p0_emit_metrics.escape_overflow_values, (unsigned long long)p0_emit_metrics.minimal_failures, (unsigned long long)p0_emit_metrics.emitted_without_full_context);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
                 p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_enforcement_admission\":{\"critical_reservations\":%llu,\"governor_suppressed\":%llu,\"source_only_backpressure_emitted\":%llu,\"source_only_backpressure_failed\":%llu}",
                 (unsigned long long)p0_emit_metrics.critical_reservations,
                 (unsigned long long)p0_emit_metrics.governor_suppressed,
                 (unsigned long long)p0_emit_metrics.source_only_backpressure_emitted,
                 (unsigned long long)p0_emit_metrics.source_only_backpressure_failed);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
                 p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_source_only_durability\":{\"retry_pending\":%llu,\"retry_attempts\":%llu,\"retry_committed\":%llu,\"retry_capacity_exhausted\":%llu,\"terminal_unhealthy\":%s,\"unhealthy_families_mask\":%u,\"reason\":\"%s\"}",
                 (unsigned long long)p0_emit_metrics.source_only_retry_pending,
                 (unsigned long long)p0_emit_metrics.source_only_retry_attempts,
                 (unsigned long long)p0_emit_metrics.source_only_retry_committed,
                 (unsigned long long)p0_emit_metrics.source_only_retry_capacity_exhausted,
                 p0_emit_metrics.source_only_terminal_unhealthy ? "true" : "false",
                 p0_emit_metrics.source_only_unhealthy_families, source_only_reason);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_rule_bundle\":{\"plaintext_sha256\":\"%s\"}",
                 p0_bundle_sha256 ? p0_bundle_sha256 : "");
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
                 p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_artifact_recovery\":{\"healthy\":%s,\"reason\":\"%s\"}",
                 p0_artifact_healthy ? "true" : "false", p0_artifact_reason);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_queue_dead_letter\":%llu",
                 (unsigned long long)edr_storage_queue_dead_letter_count());
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
                 p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_enforcement_terminal_journal\":{\"pending\":%llu,\"backpressure\":%llu,\"failed\":%llu,\"outcome_unknown\":%llu,\"replay_selection_transient_failures\":%llu,\"replay_metadata_corruption_failures\":%llu,\"precreate_metadata_corruption_failures\":%llu,\"owner_metadata_unresolved\":%llu,\"precreate\":{\"requests\":%llu,\"attempts\":%llu,\"created\":%llu,\"existing\":%llu,\"conflicts\":%llu,\"rejected\":%llu,\"transaction_failures\":%llu,\"commit_failures\":%llu}}",
                 (unsigned long long)terminal_journal_metrics.pending,
                 (unsigned long long)terminal_journal_metrics.backpressure,
                 (unsigned long long)terminal_journal_metrics.failed,
                 (unsigned long long)terminal_journal_metrics.outcome_unknown,
                 (unsigned long long)terminal_journal_metrics.replay_selection_transient_failures,
                 (unsigned long long)terminal_journal_metrics.replay_metadata_corruption_failures,
                 (unsigned long long)terminal_journal_metrics.precreate_metadata_corruption_failures,
                 (unsigned long long)terminal_journal_metrics.owner_metadata_unresolved,
                 (unsigned long long)terminal_journal_metrics.precreate_requests,
                 (unsigned long long)terminal_journal_metrics.precreate_attempts,
                 (unsigned long long)terminal_journal_metrics.precreate_created,
                 (unsigned long long)terminal_journal_metrics.precreate_existing,
                 (unsigned long long)terminal_journal_metrics.precreate_conflicts,
                 (unsigned long long)terminal_journal_metrics.precreate_rejected,
                 (unsigned long long)terminal_journal_metrics.precreate_transaction_failures,
                 (unsigned long long)terminal_journal_metrics.precreate_commit_failures);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
                 p0_health_json, sizeof(p0_health_json), &p0_health_used,
                 ",\"p0_offline_queue_capacity\":{\"budget_scope\":\"retained_logical\",\"physical_limit_enforced\":false,\"used_bytes\":%llu,\"retained_nonpending_bytes\":%llu,\"max_bytes\":%llu,\"utilization_bps\":%u,\"ordinary_limit_bytes\":%llu,\"critical_reserve_bytes\":%llu,\"terminal_reserve_bytes\":%llu,\"p0_source_only_reserve_bytes\":%llu,\"ordinary_rejected\":%llu,\"high_priority_rejected\":%llu,\"p0_source_only_rejected\":%llu,\"event_queue_metadata_corruption_failures\":%llu,\"retention_evicted_rows\":%llu,\"pending_rows\":%llu,\"oldest_pending_created_unix_s\":%llu,\"oldest_pending_age_s\":%llu,\"enqueue\":{\"requests\":%llu,\"reused\":%llu,\"conflicts\":%llu,\"admission_attempts\":%llu,\"admitted\":%llu,\"capacity_rejected\":%llu,\"transaction_failures\":%llu,\"commit_failures\":%llu},\"delivery\":{\"selected\":%llu,\"sent\":%llu,\"acked\":%llu,\"requeued\":%llu,\"failed\":%llu,\"resource_deferred\":%llu,\"receipt_failures\":%llu},\"db_bytes\":%llu,\"wal_bytes\":%llu,\"shm_bytes\":%llu,\"physical_bytes\":%llu,\"accounting_available\":%u}",
                 (unsigned long long)queue_capacity_metrics.used_bytes,
                 (unsigned long long)queue_capacity_metrics.retained_nonpending_bytes,
                 (unsigned long long)queue_capacity_metrics.max_bytes,
                 queue_capacity_metrics.utilization_bps,
                 (unsigned long long)queue_capacity_metrics.ordinary_limit_bytes,
                 (unsigned long long)queue_capacity_metrics.critical_reserve_bytes,
                 (unsigned long long)queue_capacity_metrics.terminal_reserve_bytes,
                 (unsigned long long)queue_capacity_metrics.p0_source_only_reserve_bytes,
                 (unsigned long long)queue_capacity_metrics.ordinary_rejected,
                 (unsigned long long)queue_capacity_metrics.high_priority_rejected,
                 (unsigned long long)queue_capacity_metrics.p0_source_only_rejected,
                 (unsigned long long)queue_capacity_metrics.event_queue_metadata_corruption_failures,
                 (unsigned long long)queue_capacity_metrics.retention_evicted_rows,
                 (unsigned long long)queue_capacity_metrics.pending_rows,
                 (unsigned long long)queue_capacity_metrics.oldest_pending_created_unix_s,
                 (unsigned long long)queue_capacity_metrics.oldest_pending_age_s,
                 (unsigned long long)queue_capacity_metrics.enqueue_requests,
                 (unsigned long long)queue_capacity_metrics.enqueue_reused,
                 (unsigned long long)queue_capacity_metrics.enqueue_conflicts,
                 (unsigned long long)queue_capacity_metrics.enqueue_admission_attempts,
                 (unsigned long long)queue_capacity_metrics.enqueue_admitted,
                 (unsigned long long)queue_capacity_metrics.enqueue_capacity_rejected,
                 (unsigned long long)queue_capacity_metrics.enqueue_transaction_failures,
                 (unsigned long long)queue_capacity_metrics.enqueue_commit_failures,
                 (unsigned long long)queue_capacity_metrics.delivery_selected,
                 (unsigned long long)queue_capacity_metrics.delivery_sent,
                 (unsigned long long)queue_capacity_metrics.delivery_acked,
                 (unsigned long long)queue_capacity_metrics.delivery_requeued,
                 (unsigned long long)queue_capacity_metrics.delivery_failed,
                 (unsigned long long)queue_capacity_metrics.delivery_resource_deferred,
                 (unsigned long long)queue_capacity_metrics.delivery_receipt_failures,
                 (unsigned long long)queue_capacity_metrics.db_bytes,
                 (unsigned long long)queue_capacity_metrics.wal_bytes,
                 (unsigned long long)queue_capacity_metrics.shm_bytes,
                 (unsigned long long)queue_capacity_metrics.physical_bytes,
                 queue_capacity_metrics.accounting_available);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
      p0_health_json, sizeof(p0_health_json), &p0_health_used,
      ",\"storage_protection\":%s,\"queue_local_retention\":%s", storage_protection_json, queue_retention_json);
  if (p0_health_ok) p0_health_ok = edr_agent_append_json_fragment(
      p0_health_json, sizeof(p0_health_json), &p0_health_used,
      ",\"egress\":{\"policy_version\":\"" EDR_EGRESS_POLICY_VERSION "\",\"task_results_supported\":true,\"result_delivery_renewal_supported\":true,\"denied_requests\":%lu,"
      "\"policy_held_rows\":%llu,\"local_evidence_rows\":%llu,\"capacity_limit_defaulted\":%s,"
        "\"terminal_policy_held_frames\":%llu,\"terminal_local_retained\":%llu,\"legacy_owner_unacknowledged\":%llu,"
        "\"retained_unresolved_rows\":%llu,\"projection_pending_rows\":%llu,\"projection_acked_rows\":%llu}",
      http_rt.egress_denied_count,
      (unsigned long long)queue_capacity_metrics.policy_held_rows,
      (unsigned long long)queue_capacity_metrics.local_evidence_rows,
      queue_capacity_metrics.capacity_limit_defaulted ? "true" : "false",
        (unsigned long long)terminal_journal_metrics.policy_held_frames,
        (unsigned long long)terminal_journal_metrics.local_retained,
        (unsigned long long)queue_capacity_metrics.legacy_owner_unacknowledged,
        (unsigned long long)queue_capacity_metrics.retained_unresolved_rows,
        (unsigned long long)queue_capacity_metrics.projection_pending_rows,
        (unsigned long long)queue_capacity_metrics.projection_acked_rows);
  if (!p0_health_ok) {
    /* Omit optional P0 metrics rather than append a syntactically incomplete
     * fragment to the enclosing engine-health JSON document. */
    p0_health_json[0] = '\0';
  }
  EdrShellcodeRulesStatus shell_rules;
  EdrShellcodeDetectorRuntime shell_runtime;
  EdrWebshellDetectorRuntime webshell_runtime;
  memset(&shell_rules, 0, sizeof(shell_rules));
  memset(&shell_runtime, 0, sizeof(shell_runtime));
  memset(&webshell_runtime, 0, sizeof(webshell_runtime));
  edr_shellcode_known_get_status(&shell_rules);
  edr_shellcode_detector_get_runtime(&shell_runtime);
  edr_webshell_detector_get_runtime(&webshell_runtime);
  char shell_source[48], shell_version[128], shell_error[192], shell_rb[128], shell_last_rule[128], shell_last_src[48];
  char shell_runtime_detail[192], shell_runtime_source[32];
  char audit_err[192], ebpf_err[192];
  json_escape_small(agent->cfg.health_monitor.profile, health_profile, sizeof(health_profile));
  json_escape_small(agent->cfg.health_monitor.request_id, health_request_id, sizeof(health_request_id));
  json_escape_small(agent->cfg.preprocessing.rules_version, rules_ver, sizeof(rules_ver));
  json_escape_small(shell_runtime.detail, shell_runtime_detail, sizeof(shell_runtime_detail));
  json_escape_small(shell_runtime.windivert_source, shell_runtime_source, sizeof(shell_runtime_source));
  runtime_policy_raw[0] = '\0';
  edr_ingest_http_copy_policy_version(runtime_policy_raw, sizeof(runtime_policy_raw));
  json_escape_small(runtime_policy_raw, runtime_policy_ver, sizeof(runtime_policy_ver));
  json_escape_small(agent->cfg.detection_policy.source, det_policy_source, sizeof(det_policy_source));
  json_escape_small(agent->cfg.detection_policy.policy_version, det_policy_version, sizeof(det_policy_version));
  json_escape_small(agent->cfg.detection_policy.rollback_version, det_policy_rollback, sizeof(det_policy_rollback));
  json_escape_small(agent->cfg.detection_policy.audit_id, det_policy_audit, sizeof(det_policy_audit));
  json_escape_small(ave_ok ? avst.static_model_version : "", static_ver, sizeof(static_ver));
  json_escape_small(ave_ok ? avst.behavior_model_version : "", behavior_ver, sizeof(behavior_ver));
  json_escape_small(ave_ok ? avst.ioc_rules_version : "", ioc_ver, sizeof(ioc_ver));
  json_escape_small(shell_rules.source, shell_source, sizeof(shell_source));
  json_escape_small(shell_rules.version, shell_version, sizeof(shell_version));
  json_escape_small(shell_rules.last_error, shell_error, sizeof(shell_error));
  json_escape_small(shell_rules.rollback_version, shell_rb, sizeof(shell_rb));
  json_escape_small(shell_rules.last_match_rule, shell_last_rule, sizeof(shell_last_rule));
  json_escape_small(shell_rules.last_match_source, shell_last_src, sizeof(shell_last_src));
  json_escape_small(http_rt.last_error, http_err, sizeof(http_err));
  json_escape_small(http_rt.connection_mode, http_conn_mode, sizeof(http_conn_mode));
  json_escape_small(http_rt.effective_base_url, http_base_url, sizeof(http_base_url));
  json_escape_small(http_rt.relay_url, http_relay_url, sizeof(http_relay_url));
  json_escape_small(http_rt.proxy_mode, http_proxy_mode, sizeof(http_proxy_mode));
  json_escape_small(http_rt.proxy_url, http_proxy_url, sizeof(http_proxy_url));
  json_escape_small(http_rt.proxy_status, http_proxy_status, sizeof(http_proxy_status));
  json_escape_small(http_rt.circuit_reason, http_circuit_reason, sizeof(http_circuit_reason));
  json_escape_small(http_rt.mtls_status, http_mtls_status, sizeof(http_mtls_status));
  json_escape_small(http_rt.client_key_provider, http_key_provider, sizeof(http_key_provider));
  json_escape_small(rs.pressure_reason, resource_pressure_reason, sizeof(resource_pressure_reason));
  edr_agent_poll_probe_json(poll_probe_json, sizeof(poll_probe_json));
  json_escape_small(ch.auditd_last_error, audit_err, sizeof(audit_err));
  json_escape_small(ch.ebpf_last_error, ebpf_err, sizeof(ebpf_err));
  json_escape_small(ch.sensor_interest_version, sensor_interest_ver, sizeof(sensor_interest_ver));
  json_escape_small(ch.sensor_interest_rules_version, sensor_interest_rules, sizeof(sensor_interest_rules));
  json_escape_small(ch.sensor_interest_p0_artifact_sha256, sensor_interest_artifact_sha,
                    sizeof(sensor_interest_artifact_sha));
  json_escape_small(ch.sensor_interest_p0_rule_coverage_sha256, sensor_interest_coverage_sha,
                    sizeof(sensor_interest_coverage_sha));
  json_escape_small(ch.sensor_interest_manifest_sha256, sensor_interest_manifest_sha,
                    sizeof(sensor_interest_manifest_sha));
  json_escape_small(ch.sensor_interest_manifest_hash_mode, sensor_interest_manifest_hash_mode,
                    sizeof(sensor_interest_manifest_hash_mode));
  json_escape_small(ch.adaptive_collection_last_rule_id, adaptive_last_rule, sizeof(adaptive_last_rule));
  json_escape_small(event_filter_status.version, event_filter_ver, sizeof(event_filter_ver));
  json_escape_small(event_filter_status.last_drop_reason, event_filter_last_reason,
                    sizeof(event_filter_last_reason));
  json_escape_small(event_filter_status.last_drop_process, event_filter_last_process,
                    sizeof(event_filter_last_process));
  json_escape_small(event_filter_status.last_drop_path, event_filter_last_path,
                    sizeof(event_filter_last_path));
  json_escape_small(event_filter_status.last_drop_cmdline, event_filter_last_cmdline,
                    sizeof(event_filter_last_cmdline));
  edr_agent_config_recovery_json(agent, config_recovery_json, sizeof(config_recovery_json));

  char body[49152 + EDR_EVIDENCE_HEALTH_JSON_BYTES];
  int n = snprintf(
      body, sizeof(body),
      "{\"endpoint_id\":\"%s\",\"agent_version\":\"%s\",\"policy_version\":\"%s\","
      "\"engine_health\":{"
      "\"reported_at_unix_ms\":%llu,"
      "\"capability_manifest\":%s,"
      "\"managed_ransom_bait\":%s,"
      "\"config_recovery\":%s,"
      "\"local_baseline\":%s,"
      "\"monitor\":{\"enabled\":true,\"profile\":\"%s\","
      "\"interval_s\":%u,\"expires_at_unix_ms\":%llu,\"request_id\":\"%s\"},"
      "\"communication\":{\"http_fallback\":%s,"
      "\"http_insecure\":%s,"
      "\"http_ok\":%lu,\"http_fail\":%lu,"
      "\"counters\":{\"legacy_ok\":%lu,\"legacy_fail\":%lu,"
      "\"http_request_ok\":%lu,\"http_request_fail\":%lu,"
      "\"ws_message_ok\":%lu,\"ws_message_fail\":%lu,\"ws_pong\":%lu,"
      "\"command_result_ok\":%lu,\"command_result_fail\":%lu,"
      "\"upload_ok\":%lu,\"upload_fail\":%lu,"
      "\"long_poll_ok\":%lu,\"long_poll_fail\":%lu,"
	      "\"control_stream_ok\":%lu,\"control_stream_fail\":%lu,"
	      "\"control_stream_heartbeat\":%lu,"
      "\"control_ack_ok\":%lu,\"control_ack_fail\":%lu,"
      "\"control_ack_retry_attempt\":%lu,\"control_ack_retry_ok\":%lu,"
      "\"control_ack_retry_fail\":%lu,\"control_ack_outbox_persist_fail\":%lu,"
      "\"control_ack_pending\":%lu,\"control_ack_pending_count_complete\":%s,"
      "\"last_command_ack_unix_ms\":%lld,\"last_command_ack_id\":\"%s\","
      "\"last_command_ack_failure_unix_ms\":%lld,\"last_command_ack_failure_id\":\"%s\","
      "\"next_control_ack_retry_unix_ms\":%lld,"
	      "\"http2_request_ok\":%lu,\"http2_request_fail\":%lu,"
      "\"http2_negotiated\":%lu,\"http2_fallback\":%lu,"
      "\"http2_cert_error\":%lu},"
      "\"send_queue_depth\":%llu,\"send_queue_capacity\":%llu,"
      "\"batch_queue_owner\":\"sqlite\",\"batch_admission_failed\":%lu,"
      "\"queue_full_total\":%lu,\"queue_full_persisted\":%lu,"
      "\"queue_full_sampled\":%lu,\"queue_full_dropped\":%lu,"
      "\"offline_queue_pending\":%llu,\"last_success_unix_ms\":%lld,"
      "\"last_failure_unix_ms\":%lld,\"last_failure_reason\":\"%s%s%s\","
      "\"enterprise\":{\"connection_mode\":\"%s\",\"effective_base_url\":\"%s\","
      "\"relay_url\":\"%s\",\"mtls_configured\":%s,\"websocket_ready\":%s,"
      "\"mtls_status\":\"%s\",\"client_key_provider\":\"%s\","
      "\"proxy_mode\":\"%s\",\"proxy_url\":\"%s\",\"proxy_status\":\"%s\","
      "\"last_success_unix_ms\":%lld,\"last_failure_unix_ms\":%lld,"
      "\"failure_reason\":\"%s%s%s\",\"poll_backoff_ms\":%d,\"ws_backoff_ms\":%d,"
      "\"circuit_open\":%s,\"circuit_until_unix_ms\":%lld,\"circuit_reason\":\"%s\","
      "\"pending_upload_queue\":%llu,"
      "\"budget\":{\"requests_this_minute\":%lu,\"request_limit_per_minute\":%lu,"
      "\"bytes_this_minute\":%llu,\"byte_limit_per_minute\":%llu,"
      "\"tls_handshakes_this_minute\":%lu,\"tls_handshake_limit_per_minute\":%lu,"
      "\"budget_drops\":%lu},"
      "\"slo\":{\"success_rate_pct\":%u},"
      "\"protocol\":{\"http2_enabled\":%s,\"http2_required\":%s,"
      "\"control_http2_enabled\":%s,\"control_http2_required\":%s,"
      "\"control_http1_fallback\":%s,"
      "\"http2_negotiated\":%s,\"negotiated_protocol\":\"%s\","
      "\"http2_last_error\":\"%s\",\"http2_cert_error_count\":%lu,"
      "\"control_stream_enabled\":%s,\"control_stream_ready\":%s,"
      "\"control_stream_lease_valid\":%s,\"control_stream_last_activity_unix_ms\":%lld,"
      "\"control_stream_lease_deadline_unix_ms\":%lld,\"control_stream_lease_expired\":%lu,"
      "\"control_stream_status\":\"%s\",\"long_poll_fallback\":%s,"
      "\"long_poll_ready\":%s,\"long_poll_last_success_unix_ms\":%lld,"
      "\"long_poll_last_failure_unix_ms\":%lld,"
      "\"upload_status\":\"%s\",\"report_events_v2_enabled\":%s,"
      "\"report_events_v2_ok\":%lu,\"report_events_v2_fail\":%lu,"
      "\"data_plane_encoding\":\"%s\",\"data_plane_compression\":\"%s\","
      "\"envelope_format\":\"%s\",\"dict_ver\":\"%s\",\"schema_ver\":\"%s\","
      "\"profile_id\":\"%s\",\"qos_dscp\":\"%s\",\"telemetry_threshold\":\"%s\","
      "\"telemetry_sampling_pct\":%u,"
      "\"zstd_runtime\":{\"available\":%s,\"dict_loaded\":%s,"
      "\"dict_path\":\"%s\",\"raw_bytes\":%llu,\"wire_bytes\":%llu,"
      "\"dict_bytes\":%llu,\"compress_ok\":%lu,\"compress_fail\":%lu},"
      "\"http2_multiplex\":{\"enabled\":%s,\"active\":%s,"
      "\"ok\":%lu,\"fail\":%lu},"
      "\"command_result_delivery\":{\"ok\":%lu,\"fail\":%lu,"
      "\"last_success_unix_ms\":%lld,\"last_failure_unix_ms\":%lld,"
      "\"retryable\":%s,\"last_error\":\"%s\"},"
      "\"transport_v2\":{\"enabled\":%s,\"opened_streams\":%lu,"
      "\"send_attempts\":%lu,\"send_ok\":%lu,\"send_fail\":%lu,\"ack_ok\":%lu,\"ack_fail\":%lu,"
      "\"resume_count\":%lu,\"control_frames\":%lu,"
      "\"channel_control\":%lu,\"channel_high_sev\":%lu,"
      "\"channel_normal\":%lu,\"channel_backfill\":%lu,"
      "\"channel_upload\":%lu,\"channel_command_result\":%lu,"
      "\"active_channel\":\"%s\",\"last_operation\":\"%s\","
      "\"envelope_format\":\"%s\",\"last_error\":\"%s\"}}}},"
      "%s"
      "\"event_delivery\":{\"post_ok_count\":%lu,\"post_ok_body_bytes\":%llu,"
      "\"post_attempt_body_bytes\":%llu,\"baseline_rename_upload_skipped\":%llu,"
      "\"baseline_file_upload_skipped\":%llu,\"baseline_process_upload_skipped\":%llu,\"baseline_registry_upload_skipped\":%llu},"
      "\"event_bus\":{\"capacity\":%u,\"used\":%u,\"p0_reserved\":%u,"
      "\"ordinary_reserve_rejected\":%llu,\"p0_reserve_rejected\":%llu,\"pushed\":%llu,"
      "\"dropped\":%llu,\"high_water_hits\":%llu,\"static_bytes\":%llu,\"rejected_by_type\":%s},"
      "\"main_loop\":{\"count\":%llu,\"interval_last_ms\":%llu,"
      "\"interval_max_ms\":%llu,\"elapsed_last_us\":%llu,\"elapsed_max_us\":%llu},"
      "\"command_delivery\":{\"poll_count\":%llu,\"last_poll_unix_ms\":%lld,"
      "\"last_total_ms\":%u,\"max_total_ms\":%u,"
      "\"last_upload_ms\":%u,\"max_upload_ms\":%u,"
      "\"last_result_ms\":%u,\"max_result_ms\":%u,"
      "\"last_compact_ms\":%u,\"max_compact_ms\":%u,"
      "\"upload_pending_seen\":%u,\"upload_attempted\":%u,"
      "\"upload_succeeded\":%u,\"upload_failed\":%u,"
      "\"upload_skipped_backoff\":%u,\"upload_fail_streak\":%u,"
      "\"upload_next_retry_unix_ms\":%lld,"
      "\"quarantine\":{\"inbox_records\":%llu,\"ack_records\":%llu,"
      "\"move_failures\":%llu,\"last_unix_ms\":%lld,\"last_kind\":\"%s\","
      "\"last_reason\":\"%s\"},"
      "\"executor\":{\"started\":%s,\"accepting\":%s,\"active\":%s,"
      "\"workers\":%u,\"live_workers\":%u,\"pending\":%u,\"reserved\":%u,\"capacity\":%u,\"critical_reserve\":%u,"
      "\"lane_workers\":{\"critical\":%u,\"interactive\":%u,\"bulk\":%u,\"scan\":%u},"
      "\"wake_count\":%llu,\"executed_count\":%llu,\"replay_errors\":%llu,"
      "\"queue_rejected\":%llu,\"critical_executed\":%llu,"
      "\"interactive_executed\":%llu,\"bulk_executed\":%llu,\"scan_executed\":%llu}},"
      "\"resource\":{%s\"cpu_budget_percent\":%u,\"memory_budget_mb\":%u,"
      "\"ave_infer_per_min\":%u,"
      "\"pmfe_scans_per_min\":%u,\"webshell_scan_mb_per_min\":%u,"
      "\"shellcode_packets_per_sec\":%u,\"low_priority_keep_percent_under_pressure\":%u,"
      "\"cpu_percent\":%u,\"cpu_percent_x100\":%u,"
      "\"cpu_avg_10s_x100\":%u,\"cpu_avg_60s_x100\":%u,"
      "\"cpu_max_60s_x100\":%u,\"cpu_p95_60s_x100\":%u,"
      "\"cpu_sample_window_ms\":%u,\"process_id\":%u,\"process_start_unix_ms\":%llu,\"logical_processors\":%u,"
      "\"process_cpu_delta_100ns\":%llu,\"wall_delta_100ns\":%llu,"
      "\"peak_rss_mb\":%llu,\"memory_sample_valid\":%s,\"thread_sample_valid\":%s,\"rss_mb\":%llu,"
      "\"working_set_mb\":%llu,\"private_bytes_mb\":%llu,\"pagefile_mb\":%llu,"
      "\"thread_count\":%u,\"handle_count\":%u,"
      "\"hot_thread_id\":%u,\"hot_thread_cpu_percent\":%u,"
      "\"thread_sample_interval_ms\":%u,\"thread_sample_age_ms\":%u,"
      "\"thread_sample_count\":%llu,"
      "\"hot_thread_role\":\"%s\","
      "\"hot_thread_kernel_delta_100ns\":%llu,\"hot_thread_user_delta_100ns\":%llu,"
      "\"hot_thread_total_delta_100ns\":%llu,"
      "\"throttle_active\":%s,\"pressure\":%s,\"pressure_level\":%u,"
      "\"pressure_reason\":\"%s\",\"sample_count\":%llu,\"sampler_reset_count\":%llu},"
      "\"p0_rule\":{\"enabled\":%s,\"mode\":\"resident\",\"ready\":%s,"
      "\"artifact_healthy\":%s,\"rule_version\":\"%s\",\"rules_count\":%u,"
      "\"artifact_sha256\":\"%s\",\"snapshot_epoch\":%llu,"
      "\"last_degrade_reason\":\"%s\"},"
      "\"preprocessing_rules\":{\"enabled\":true,\"mode\":\"resident\","
      "\"rule_version\":\"%s\",\"rules_count\":%u,"
      "\"last_degrade_reason\":\"%s\"},"
      "\"suppression_policy\":{\"source\":\"%s\",\"policy_version\":\"%s\","
      "\"rollback_version\":\"%s\",\"audit_id\":\"%s\"},"
      "\"sensor_health\":{%s%s\"etw_or_inotify_enabled\":%s,\"powershell_visible\":%s,"
      "\"amsi_visible\":%s,\"security_audit_visible\":%s,"
      "\"security_subscription_ready\":%s,\"security_4688_received\":%llu,"
      "\"security_4657_received\":%llu,"
      "\"security_4688_payload\":{\"full\":%llu,\"degraded\":%llu,\"values_rejected\":%llu,\"identity_capacity_omitted_fields\":%llu,\"identity_none_events\":%llu,\"effective_identity_present_events\":%llu,\"creator_identity_present_events\":%llu,\"required_overflow_dropped\":%llu},"
      "\"auditd_enabled\":%s,\"auditd_running\":%s,\"auditd_events\":%llu,"
      "\"ebpf_enabled\":%s,\"ebpf_loaded\":%s,\"ebpf_events\":%llu,"
      "\"collector_thread_id\":%u,"
      "\"registry_provider\":{\"events\":%llu,\"unmapped\":%llu,"
      "\"payload_missing\":%llu,\"admitted\":%llu,\"attributed\":%llu,"
      "\"unattributed\":%llu},"
      "\"etw_callbacks\":{\"total\":%llu,\"process\":%llu,\"file\":%llu,"
      "\"network\":%llu,\"registry\":%llu,\"prefilter_dropped\":%llu},"
      "%s"
      "\"file_read_collection\":{\"name_bindings\":%llu,\"name_cache_misses\":%llu,"
      "\"critical_binding_capacity_exhausted\":%llu,\"file_key_ambiguities\":%llu,\"generation_unavailable\":%llu,\"actor_generation_unavailable\":%llu,"
      "\"metadata_gate\":{\"healthy\":%s,\"reason\":\"%s\",\"staged\":%llu,\"coalesced\":%llu,\"enqueue_attempts\":%llu,\"queue_rejected\":%llu,\"durable_successes\":%llu,\"durable_failures\":%llu,\"retry_attempts\":%llu,\"paused_events\":%llu,\"epoch_restart_attempts\":%llu,\"epoch_restart_successes\":%llu,\"epoch_restart_failures\":%llu,\"recovery_episodes\":%llu,\"post_reset_recovery\":{\"bindings\":%llu,\"failures\":%llu,\"reason\":\"%s\"}},"
      "\"kernel_file_start_key\":{\"requested\":%s,\"enabled\":%s,"
      "\"enable_failures\":%llu,\"reason\":\"%s\"}},"
      "\"process_identity\":{\"audit_seen\":%llu,\"audit_before_kernel\":%llu,\"audit_merged\":%llu,"
      "\"audit_missing\":%llu,\"audit_backpressure\":%llu,\"kernel_backpressure\":%llu,"
      "\"missing_create\":%llu,\"collector_cache_hits\":%llu,"
      "\"collector_cache_misses\":%llu,\"snapshot_hits\":%llu,\"snapshot_misses\":%llu,"
      "\"snapshot_rejects\":%llu,\"cache_entries\":%u,\"cache_puts\":%llu,"
      "\"cache_updates\":%llu,\"cache_put_rejects\":%llu,\"cache_exits\":%llu,\"cache_evictions\":%llu,"
      "\"exit_invalid\":%llu,\"exit_duplicate\":%llu,\"exit_conflict\":%llu,\"pending_exits\":%u,"
      "\"pending_exits_stored\":%llu,\"pending_exits_applied\":%llu,\"pending_exits_expired\":%llu,"
      "\"pending_exits_capacity_rejected\":%llu,"
      "\"parent_attempts\":%llu,\"parent_succeeded\":%llu,\"parent_access_denied\":%llu,"
      "\"parent_exited\":%llu,\"parent_other_failed\":%llu},"
      "\"agent_self_fuse\":{\"active\":%s,\"provider_degraded\":%s,"
      "\"fast_drop\":%s,"
      "\"until_unix_ms\":%llu,\"trips\":%llu,\"suppressed\":%llu,"
      "\"current_minute_count\":%llu,\"threshold_per_min\":%llu,"
      "\"cooldown_s\":%llu},"
      "\"agent_self_sources\":{\"direct_pid\":%llu,\"security_event\":%llu,"
      "\"record\":%llu,\"interest\":%llu,\"fuse_provider\":%llu},"
      "\"drop_breakdown\":{\"agent_self\":%llu,\"lifecycle\":%llu,"
      "\"auth\":%llu,\"invalid_process\":%llu,\"ordinary_file\":%llu,"
      "\"ordinary_registry\":%llu,\"ordinary_network\":%llu,\"metadata\":%llu},"
      "\"auditd_last_error\":\"%s\",\"ebpf_last_error\":\"%s\","
      "\"event_filter\":{\"enabled\":%s,\"version\":\"%s\","
      "\"evaluated\":%llu,\"dropped\":%llu,"
      "\"agent_internal_forensic\":%llu,\"low_value_file_process\":%llu,"
      "\"low_value_file_suffix\":%llu,\"temp_xml\":%llu,"
      "\"windows_noise_path\":%llu,\"metadata_only\":%llu,"
      "\"last_drop\":{\"reason\":\"%s\",\"process\":\"%s\","
      "\"path\":\"%s\",\"cmdline\":\"%s\"}},"
      "\"adaptive_collection\":{\"enabled\":%s,\"active\":%s,\"ttl_s\":%u,"
      "\"remaining_s\":%u,\"min_severity\":%u,\"level\":%d,"
      "\"boosts\":%llu,\"last_boost_unix_ms\":%llu,\"last_rule_id\":\"%s\"},"
      "\"sensor_interest\":{\"enabled\":%s,\"loaded\":%s,\"version\":\"%s\","
      "\"rules_version\":\"%s\",\"process_names\":%u,\"process_prefixes\":%u,"
      "\"ports\":%u,\"file_prefixes\":%u,\"file_contains\":%u,"
      "\"registry_prefixes\":%u,\"registry_contains\":%u,\"cmd_tokens\":%u,"
      "\"parent_child_pairs\":%u,\"required_fields\":%u,"
      "\"full_admission\":{\"file_read\":%s,\"file_write\":%s,\"registry_set\":%s,"
      "\"contract_valid\":%s,\"p0_binding_valid\":%s},"
      "\"p0_artifact_sha256\":\"%s\",\"p0_rule_coverage_sha256\":\"%s\","
      "\"manifest_sha256\":\"%s\",\"manifest_hash_mode\":\"%s\","
      "\"p0_artifact_rule_count\":%u,\"snapshot_epoch\":%llu,"
      "\"checked\":%llu,\"matched\":%llu,\"dropped\":%llu,"
      "\"provider_hits\":%llu,\"adaptive_hits\":%llu,\"process_hits\":%llu,\"port_hits\":%llu,"
      "\"path_hits\":%llu,\"registry_hits\":%llu,\"parent_child_hits\":%llu}},"
      "\"ave\":{\"enabled\":%s,\"mode\":\"triggered\",\"static_model_version\":\"%s\","
      "\"behavior_model_version\":\"%s\",\"ioc_rules_version\":\"%s\","
      "\"queue_depth\":%d,\"queue_capacity\":%u,\"active_scans\":%d,"
      "\"feed_total\":%llu,\"queue_enqueued\":%llu,\"queue_full_dropped\":%llu,"
      "\"queue_full_sync_fallback\":%llu,\"feed_sync_bypass\":%llu,"
      "\"worker_dequeued\":%llu,\"infer_ok\":%llu,\"infer_fail\":%llu,"
      "\"infer_budget_per_min\":%u,\"infer_budget_dropped\":%llu,"
      "\"infer_effective_budget_per_min\":%u,\"pressure_active\":%s,"
      "\"pressure_feed_dropped\":%llu,\"pressure_infer_dropped\":%llu,"
      "\"infer_latency_last_ms\":%u,\"infer_latency_p95_ms\":%u,"
      "\"pid_history_used\":%u,\"pid_history_capacity\":%u,"
      "\"pid_history_static_bytes\":%llu,"
      "\"last_degrade_reason\":\"%s\"},"
      "\"detection_readiness\":{\"behavior_monitor_enabled\":%s,"
      "\"behavior_monitor_running\":%s,\"ioc_precheck_enabled\":%s,"
      "\"ioc_db_configured\":%s,\"ioc_rules_version\":\"%s\","
      "\"pmfe_budget_configured\":%s,\"shellcode_configured\":%s,"
      "\"webshell_configured\":%s},"
      "\"pmfe\":{\"enabled\":true,\"mode\":\"alert_single_process\",\"queue_depth\":%lu,"
      "\"submitted\":%lu,\"completed\":%lu,\"dropped\":%lu,"
      "\"active\":%lu,\"failed\":%lu,\"duration_last_ms\":%llu,"
      "\"duration_max_ms\":%llu,\"duration_avg_ms\":%llu,"
      "\"last_degrade_reason\":\"%s\"},"
      "\"shellcode\":{\"configured\":%s,\"enabled\":%s,\"runtime_status\":\"%s\","
      "\"provider\":\"windivert\",\"windivert_source\":\"%s\",\"dll_loaded\":%s,\"driver_open\":%s,"
      "\"capture_threads\":%u,\"scan_workers\":%u,\"scan_queue_depth\":%u,"
      "\"scan_queue_capacity\":%u,\"win32_error\":%u,\"packets_received\":%llu,"
      "\"receive_errors\":%llu,\"scan_queue_dropped\":%llu,\"scan_jobs_processed\":%llu,"
      "\"runtime_detail\":\"%s\","
      "\"reassembly\":{\"active_streams\":%u,\"memory_bytes\":%llu,\"out_of_order\":%llu,"
      "\"evicted\":%llu,\"memory_drops\":%llu},"
      "\"mode\":\"%s\",\"watch_count\":%zu,"
      "\"threads\":%u,\"max_payload_inspect\":%u,\"rule_version\":\"%s\","
      "\"rules_source\":\"%s\",\"rules_loaded\":%u,\"last_reload_unix_s\":%llu,"
      "\"gray_percent\":%u,\"rollback_available\":%s,\"rollback_active\":%s,"
      "\"rollback_version\":\"%s\",\"matches_total\":%llu,\"yara_matches\":%llu,"
      "\"builtin_matches\":%llu,\"gray_shadow_matches\":%llu,"
      "\"last_match_rule\":\"%s\",\"last_match_source\":\"%s\","
      "\"last_error\":\"%s\",\"last_degrade_reason\":\"%s\"},"
      "\"webshell\":{\"configured\":%s,\"enabled\":%s,\"policy_enabled\":%s,"
      "\"code_supported\":%s,\"build_supported\":%s,\"runtime_status\":\"%s\","
      "\"runtime_detail\":\"%s\",\"mode\":\"web_roots_only\",\"root_count\":%u,\"watch_count\":%u,"
      "\"max_file_size_mb\":%u,\"scan_threads\":%u,\"last_degrade_reason\":\"%s\"},"
      "\"p0_acceptance\":{\"evidence_cache\":%s},%s%s%s"
      "}}",
      agent->cfg.agent.endpoint_id, EDR_AGENT_VERSION_STRING,
      runtime_policy_ver[0] ? runtime_policy_ver : (rules_ver[0] ? rules_ver : "local"),
      (unsigned long long)wall_ms, capability_manifest_json, managed_bait_json, config_recovery_json,
      local_baseline_health_json,
      health_profile[0] ? health_profile : "basic", (uint32_t)interval,
      (unsigned long long)agent->cfg.health_monitor.expires_at_unix_ms, health_request_id,
	      http_rt.http_fallback_available ? "true" : "false", http_rt.insecure_http ? "true" : "false",
	      http_rt.ok_count, http_rt.fail_count,
	      http_rt.ok_count, http_rt.fail_count,
	      http_rt.http_request_ok_count, http_rt.http_request_fail_count,
	      http_rt.ws_message_ok_count, http_rt.ws_message_fail_count, http_rt.ws_pong_count,
	      http_rt.command_result_ok_count, http_rt.command_result_fail_count,
	      http_rt.upload_ok_count, http_rt.upload_fail_count,
	      http_rt.long_poll_ok_count, http_rt.long_poll_fail_count,
	      http_rt.control_stream_ok_count, http_rt.control_stream_fail_count,
      http_rt.control_stream_heartbeat_count,
      http_rt.control_ack_ok_count, http_rt.control_ack_fail_count,
      http_rt.control_ack_retry_attempt_count, http_rt.control_ack_retry_ok_count,
      http_rt.control_ack_retry_fail_count, http_rt.control_ack_outbox_persist_fail_count,
      http_rt.control_ack_pending_count,
      http_rt.control_ack_pending_count_complete ? "true" : "false",
      (long long)http_rt.last_command_ack_unix_ms, http_last_command_ack_id,
      (long long)http_rt.last_command_ack_failure_unix_ms, http_last_command_ack_failure_id,
      (long long)http_rt.next_control_ack_retry_unix_ms,
	      http_rt.http2_request_ok_count, http_rt.http2_request_fail_count,
	      http_rt.http2_negotiated_count, http_rt.http2_fallback_count,
	      http_rt.http2_cert_error_count,
	      (unsigned long long)edr_transport_send_queue_depth(),
	      (unsigned long long)edr_transport_send_queue_capacity(),
	      edr_transport_batch_rejected_count(),
	      edr_transport_queue_full_count(), edr_transport_queue_full_persisted_count(),
	      edr_transport_queue_full_sampled_count(), edr_transport_queue_full_dropped_count(),
	      (unsigned long long)edr_storage_queue_pending_count(),
      (long long)http_rt.last_success_unix_ms,
      (long long)http_rt.last_failure_unix_ms,
      "", "", http_err,
	      http_conn_mode[0] ? http_conn_mode : "direct", http_base_url, http_relay_url,
	      http_rt.mtls_configured ? "true" : "false", http_rt.websocket_ready ? "true" : "false",
	      http_mtls_status[0] ? http_mtls_status : "not_configured",
	      http_key_provider[0] ? http_key_provider : "pem",
	      http_proxy_mode[0] ? http_proxy_mode : "auto", http_proxy_url, http_proxy_status,
      (long long)http_rt.last_success_unix_ms,
      (long long)http_rt.last_failure_unix_ms,
	      "", "", http_err,
	      http_rt.poll_backoff_ms, http_rt.ws_backoff_ms,
	      http_rt.circuit_open ? "true" : "false", (long long)http_rt.circuit_until_unix_ms,
	      http_circuit_reason,
	      (unsigned long long)edr_storage_queue_pending_count(),
	      http_rt.requests_this_minute, http_rt.request_limit_per_minute,
	      (unsigned long long)http_rt.bytes_this_minute,
	      (unsigned long long)http_rt.byte_limit_per_minute,
	      http_rt.tls_handshakes_this_minute, http_rt.tls_handshake_limit_per_minute,
      http_rt.budget_drop_count, http_rt.slo_success_rate_pct,
      http_rt.http2_enabled ? "true" : "false", http_rt.http2_required ? "true" : "false",
      http_rt.control_http2_enabled ? "true" : "false",
      http_rt.control_http2_required ? "true" : "false",
      http_rt.control_http1_fallback ? "true" : "false",
      http_rt.http2_negotiated ? "true" : "false", http_negotiated_protocol,
      http2_last_error, http_rt.http2_cert_error_count,
      http_rt.control_stream_enabled ? "true" : "false",
      http_rt.control_stream_ready ? "true" : "false",
      http_rt.control_stream_lease_valid ? "true" : "false",
      (long long)http_rt.control_stream_last_activity_unix_ms,
      (long long)http_rt.control_stream_lease_deadline_unix_ms,
      http_rt.control_stream_lease_expired_count,
	      http_control_status, http_rt.long_poll_fallback ? "true" : "false",
      http_rt.long_poll_ready ? "true" : "false",
      (long long)http_rt.long_poll_last_success_unix_ms,
      (long long)http_rt.long_poll_last_failure_unix_ms, http_upload_status,
      http_rt.report_events_v2_enabled ? "true" : "false",
      http_rt.report_events_v2_ok_count, http_rt.report_events_v2_fail_count,
      http_data_encoding, http_data_compression, http_envelope_format,
      http_dict_ver, http_schema_ver, http_profile_id, http_qos_dscp, http_threshold,
      http_rt.telemetry_sampling_pct,
      http_rt.zstd_available ? "true" : "false", http_rt.zstd_dict_loaded ? "true" : "false",
      http_zstd_dict_path,
      (unsigned long long)http_rt.zstd_raw_bytes,
      (unsigned long long)http_rt.zstd_wire_bytes,
      (unsigned long long)http_rt.zstd_dict_bytes,
      http_rt.zstd_compress_ok_count, http_rt.zstd_compress_fail_count,
      http_rt.http2_multiplex_enabled ? "true" : "false",
      http_rt.http2_multiplex_active ? "true" : "false",
      http_rt.http2_multiplex_ok_count, http_rt.http2_multiplex_fail_count,
      http_rt.command_result_ok_count, http_rt.command_result_fail_count,
      (long long)http_rt.command_result_last_success_unix_ms,
      (long long)http_rt.command_result_last_failure_unix_ms,
      http_rt.command_result_last_error_retryable ? "true" : "false",
      command_result_error,
      tv2_rt.enabled ? "true" : "false", tv2_rt.opened_streams,
      tv2_rt.send_attempts, tv2_rt.send_ok, tv2_rt.send_fail, tv2_rt.ack_ok, tv2_rt.ack_fail,
      tv2_rt.resume_count, tv2_rt.control_frames,
      tv2_rt.channel_control, tv2_rt.channel_high_sev, tv2_rt.channel_normal,
      tv2_rt.channel_backfill, tv2_rt.channel_upload, tv2_rt.channel_command_result,
      tv2_active_channel, tv2_last_operation, tv2_envelope_format, tv2_last_error,
      poll_probe_json,
      http_rt.report_events_post_ok_count,
      (unsigned long long)http_rt.report_events_post_ok_body_bytes,
      (unsigned long long)http_rt.report_events_post_attempt_body_bytes,
      (unsigned long long)edr_preprocess_baseline_rename_upload_skipped_count(),
      (unsigned long long)edr_preprocess_baseline_file_upload_skipped_count(),
      (unsigned long long)edr_preprocess_baseline_process_upload_skipped_count(),
        (unsigned long long)edr_preprocess_baseline_registry_upload_skipped_count(),
      edr_event_bus_capacity(agent->event_bus),
      edr_event_bus_used_approx(agent->event_bus),
      edr_event_bus_p0_reserved_slots(agent->event_bus),
      (unsigned long long)bus_ordinary_rejected,
      (unsigned long long)bus_p0_rejected,
      (unsigned long long)edr_event_bus_pushed_total(agent->event_bus),
      (unsigned long long)(bus_ordinary_rejected + bus_p0_rejected),
      (unsigned long long)edr_event_bus_high_water_hits(agent->event_bus),
      (unsigned long long)edr_event_bus_static_bytes(agent->event_bus), bus_rejected_json,
      (unsigned long long)s_agent_loop_count,
      (unsigned long long)s_agent_loop_interval_last_ms,
      (unsigned long long)s_agent_loop_interval_max_ms,
      (unsigned long long)s_agent_loop_elapsed_last_us,
      (unsigned long long)s_agent_loop_elapsed_max_us,
      (unsigned long long)cdh.poll_count, (long long)cdh.last_poll_unix_ms,
      cdh.last_total_ms, cdh.max_total_ms,
      cdh.last_upload_ms, cdh.max_upload_ms,
      cdh.last_result_ms, cdh.max_result_ms,
      cdh.last_compact_ms, cdh.max_compact_ms,
      cdh.upload_pending_seen, cdh.upload_attempted,
      cdh.upload_succeeded, cdh.upload_failed,
      cdh.upload_skipped_backoff, cdh.upload_fail_streak,
      (long long)cdh.upload_next_retry_unix_ms,
      (unsigned long long)cdh.inbox_quarantined,
      (unsigned long long)cdh.ack_quarantined,
      (unsigned long long)cdh.quarantine_move_failed,
      (long long)cdh.last_quarantine_unix_ms,
      command_quarantine_kind, command_quarantine_reason,
      ceh.started ? "true" : "false", ceh.accepting ? "true" : "false",
      ceh.active ? "true" : "false", ceh.worker_count, ceh.live_worker_count,
      ceh.pending_count,
      ceh.admission_reservations, ceh.queue_capacity, ceh.queue_critical_reserve,
      ceh.lane_worker_count[EDR_COMMAND_LANE_CRITICAL],
      ceh.lane_worker_count[EDR_COMMAND_LANE_INTERACTIVE],
      ceh.lane_worker_count[EDR_COMMAND_LANE_BULK],
      ceh.lane_worker_count[EDR_COMMAND_LANE_SCAN],
      (unsigned long long)ceh.wake_count, (unsigned long long)ceh.executed_count,
      (unsigned long long)ceh.replay_error_count,
      (unsigned long long)ceh.queue_rejected_count,
      (unsigned long long)ceh.lane_executed[EDR_COMMAND_LANE_CRITICAL],
      (unsigned long long)ceh.lane_executed[EDR_COMMAND_LANE_INTERACTIVE],
      (unsigned long long)ceh.lane_executed[EDR_COMMAND_LANE_BULK],
      (unsigned long long)ceh.lane_executed[EDR_COMMAND_LANE_SCAN],
      cgroup_limits, agent->cfg.resource_limit.cpu_limit_percent, agent->cfg.resource_limit.memory_limit_mb,
      0u,
      agent->cfg.resource_limit.pmfe_scans_per_min,
      agent->cfg.resource_limit.webshell_scan_mb_per_min,
      agent->cfg.resource_limit.shellcode_packets_per_sec,
      agent->cfg.resource_limit.low_priority_keep_percent_under_pressure,
      rs.cpu_percent, rs.cpu_percent_x100, rs.cpu_avg_10s_x100, rs.cpu_avg_60s_x100,
      rs.cpu_max_60s_x100, rs.cpu_p95_60s_x100, rs.cpu_sample_window_ms,
      rs.process_id, (unsigned long long)rs.process_start_unix_ms, rs.logical_processor_count,
      (unsigned long long)rs.process_cpu_delta_100ns,
      (unsigned long long)rs.wall_delta_100ns,
      (unsigned long long)rs.peak_rss_mb, rs.memory_sample_valid ? "true" : "false", rs.thread_sample_valid ? "true" : "false",
        (unsigned long long)rs.rss_mb,
      (unsigned long long)rs.working_set_mb,
      (unsigned long long)rs.private_bytes_mb,
      (unsigned long long)rs.pagefile_mb,
      rs.thread_count, rs.handle_count,
      rs.hot_thread_id, rs.hot_thread_cpu_percent,
      rs.thread_sample_interval_ms, rs.thread_sample_age_ms,
      (unsigned long long)rs.thread_sample_count, hot_thread_role,
      (unsigned long long)rs.hot_thread_kernel_delta_100ns,
      (unsigned long long)rs.hot_thread_user_delta_100ns,
      (unsigned long long)rs.hot_thread_total_delta_100ns,
      rs.throttle_active ? "true" : "false", rs.throttle_active ? "true" : "false",
      rs.pressure_level, resource_pressure_reason[0] ? resource_pressure_reason : "ok",
      (unsigned long long)rs.sample_count, (unsigned long long)rs.sampler_reset_count,
      p0_ir_ready ? "true" : "false", p0_ir_ready ? "true" : "false",
      p0_artifact_healthy ? "true" : "false", p0_ir_version,
      p0_ir_binding.rule_count, p0_ir_artifact_sha,
      (unsigned long long)p0_ir_binding.snapshot_epoch, p0_ir_degrade_reason,
      rules_ver, agent->cfg.preprocessing.rules_count,
      rs.throttle_active ? "resource_throttle" : "",
      det_policy_source, det_policy_version, det_policy_rollback, det_policy_audit,
      linux_collectors_json, ransom_audit_fragment, ch.etw_or_inotify_enabled ? "true" : "false", ch.powershell_visible ? "true" : "false",
      ch.amsi_visible ? "true" : "false", ch.security_audit_visible ? "true" : "false",
      ch.security_subscription_ready ? "true" : "false",
      (unsigned long long)ch.security_4688_received,
      (unsigned long long)ch.security_4657_received,
      (unsigned long long)ch.security_4688_payload_full,
      (unsigned long long)ch.security_4688_payload_degraded,
      (unsigned long long)ch.security_4688_values_rejected,
      (unsigned long long)ch.security_4688_identity_capacity_omitted_fields,
      (unsigned long long)ch.security_4688_identity_none_events,
      (unsigned long long)ch.security_4688_effective_identity_present_events,
      (unsigned long long)ch.security_4688_creator_identity_present_events,
      (unsigned long long)ch.security_4688_required_overflow_dropped,
      ch.auditd_enabled ? "true" : "false", ch.auditd_running ? "true" : "false",
      (unsigned long long)ch.auditd_events,
      ch.ebpf_enabled ? "true" : "false", ch.ebpf_loaded ? "true" : "false",
      (unsigned long long)ch.ebpf_events, ch.collector_thread_id,
      (unsigned long long)ch.registry_provider_events,
      (unsigned long long)ch.registry_provider_unmapped,
      (unsigned long long)ch.registry_payload_missing,
      (unsigned long long)ch.registry_events_admitted,
      (unsigned long long)ch.registry_attributed_events,
      (unsigned long long)ch.registry_unattributed_events,
      (unsigned long long)ch.etw_callbacks_total,
      (unsigned long long)ch.etw_callbacks_process,
      (unsigned long long)ch.etw_callbacks_file,
      (unsigned long long)ch.etw_callbacks_network,
      (unsigned long long)ch.etw_callbacks_registry,
      (unsigned long long)ch.etw_prefilter_dropped,
      collector_health_json,
      (unsigned long long)ch.file_read_name_bindings,
      (unsigned long long)ch.file_read_name_cache_misses,
      (unsigned long long)ch.file_read_critical_binding_capacity_exhausted,
      (unsigned long long)ch.file_read_file_key_ambiguities,
      (unsigned long long)ch.file_read_generation_unavailable,
      (unsigned long long)ch.file_read_actor_generation_unavailable,
      ch.file_read_p0_capability_healthy ? "true" : "false",
      ch.file_read_p0_capability_reason[0] ? ch.file_read_p0_capability_reason : "healthy",
      (unsigned long long)ch.file_read_metadata_gate_staged,
      (unsigned long long)ch.file_read_metadata_gate_coalesced,
      (unsigned long long)ch.file_read_metadata_gate_enqueue_attempts,
      (unsigned long long)ch.file_read_metadata_gate_queue_rejected,
      (unsigned long long)ch.file_read_metadata_gate_durable_successes,
      (unsigned long long)ch.file_read_metadata_gate_durable_failures,
      (unsigned long long)ch.file_read_metadata_gate_retry_attempts,
      (unsigned long long)ch.file_read_metadata_gate_paused_events,
      (unsigned long long)ch.file_read_metadata_gate_epoch_restart_attempts,
      (unsigned long long)ch.file_read_metadata_gate_epoch_restart_successes,
      (unsigned long long)ch.file_read_metadata_gate_epoch_restart_failures,
      (unsigned long long)ch.file_read_metadata_gate_recovery_episodes,
      (unsigned long long)ch.file_read_metadata_gate_post_reset_recovery_bindings,
      (unsigned long long)ch.file_read_metadata_gate_post_reset_recovery_failures,
      ch.file_read_metadata_gate_post_reset_recovery_reason[0] ?
          ch.file_read_metadata_gate_post_reset_recovery_reason : "none",
      ch.kernel_file_start_key_requested ? "true" : "false",
      ch.kernel_file_start_key_enabled ? "true" : "false",
      (unsigned long long)ch.kernel_file_start_key_enable_failures,
      ch.kernel_file_start_key_reason[0] ? ch.kernel_file_start_key_reason : "not_requested",
      (unsigned long long)process_coalescer_metrics.audit_seen,
      (unsigned long long)process_coalescer_metrics.audit_before_kernel,
      (unsigned long long)process_coalescer_metrics.audit_merged,
      (unsigned long long)process_coalescer_metrics.audit_missing,
      (unsigned long long)process_coalescer_metrics.security_backpressure,
      (unsigned long long)process_coalescer_metrics.kernel_backpressure,
      (unsigned long long)ch.process_create_missing_identity,
      (unsigned long long)ch.process_identity_cache_hits,
      (unsigned long long)ch.process_identity_cache_misses,
      (unsigned long long)process_cache_metrics.snapshot_hits,
      (unsigned long long)process_cache_metrics.snapshot_misses,
      (unsigned long long)process_cache_metrics.snapshot_time_rejects,
      process_cache_metrics.entries,
      (unsigned long long)process_cache_metrics.puts,
      (unsigned long long)process_cache_metrics.updates,
      (unsigned long long)process_cache_metrics.put_time_rejects,
      (unsigned long long)process_cache_metrics.exits_marked,
      (unsigned long long)process_cache_metrics.evictions,
      (unsigned long long)process_cache_metrics.exit_observations_invalid,
      (unsigned long long)process_cache_metrics.exit_observations_duplicate,
      (unsigned long long)process_cache_metrics.exit_observations_conflict,
      process_cache_metrics.pending_exits,
      (unsigned long long)process_cache_metrics.pending_exits_stored,
      (unsigned long long)process_cache_metrics.pending_exits_applied,
      (unsigned long long)process_cache_metrics.pending_exits_expired,
      (unsigned long long)process_cache_metrics.pending_exits_capacity_rejected,
      (unsigned long long)parent_metrics.attempts,
      (unsigned long long)parent_metrics.succeeded,
      (unsigned long long)parent_metrics.access_denied,
      (unsigned long long)parent_metrics.process_exited,
      (unsigned long long)parent_metrics.other_failed,
      ch.agent_self_fuse_active ? "true" : "false",
      ch.agent_self_fuse_provider_degraded ? "true" : "false",
      ch.agent_self_fuse_fast_drop ? "true" : "false",
      (unsigned long long)ch.agent_self_fuse_until_unix_ms,
      (unsigned long long)ch.agent_self_fuse_trips,
      (unsigned long long)ch.agent_self_fuse_suppressed,
      (unsigned long long)ch.agent_self_fuse_current_minute_count,
      (unsigned long long)ch.agent_self_fuse_threshold_per_min,
      (unsigned long long)ch.agent_self_fuse_cooldown_s,
      (unsigned long long)ch.agent_self_direct_pid_suppressed,
      (unsigned long long)ch.agent_self_security_event_suppressed,
      (unsigned long long)ch.agent_self_record_suppressed,
      (unsigned long long)ch.agent_self_interest_suppressed,
      (unsigned long long)ch.agent_self_fuse_provider_suppressed,
      (unsigned long long)ch.agent_self_suppressed,
      (unsigned long long)ch.lifecycle_dropped,
      (unsigned long long)ch.auth_dropped,
      (unsigned long long)ch.invalid_process_dropped,
      (unsigned long long)ch.ordinary_file_dropped,
      (unsigned long long)ch.ordinary_registry_dropped,
      (unsigned long long)ch.ordinary_network_dropped,
      (unsigned long long)ch.metadata_dropped,
      audit_err, ebpf_err,
      event_filter_status.enabled ? "true" : "false",
      event_filter_ver[0] ? event_filter_ver : "agent-event-filter-v1",
      (unsigned long long)event_filter_status.evaluated,
      (unsigned long long)event_filter_status.dropped,
      (unsigned long long)event_filter_status.agent_internal_forensic,
      (unsigned long long)event_filter_status.low_value_file_process,
      (unsigned long long)event_filter_status.low_value_file_suffix,
      (unsigned long long)event_filter_status.temp_xml,
      (unsigned long long)event_filter_status.windows_noise_path,
      (unsigned long long)event_filter_status.metadata_only,
      event_filter_last_reason,
      event_filter_last_process,
      event_filter_last_path,
      event_filter_last_cmdline,
      ch.adaptive_collection_enabled ? "true" : "false",
      ch.adaptive_collection_active ? "true" : "false",
      ch.adaptive_collection_ttl_s,
      ch.adaptive_collection_remaining_s,
      ch.adaptive_collection_min_severity,
      ch.adaptive_collection_level,
      (unsigned long long)ch.adaptive_collection_boosts,
      (unsigned long long)ch.adaptive_collection_last_boost_unix_ms,
      adaptive_last_rule,
      ch.sensor_interest_enabled ? "true" : "false",
      ch.sensor_interest_loaded ? "true" : "false",
      sensor_interest_ver[0] ? sensor_interest_ver : "builtin",
      sensor_interest_rules[0] ? sensor_interest_rules : rules_ver,
      ch.sensor_interest_process_names, ch.sensor_interest_process_prefixes,
      ch.sensor_interest_ports, ch.sensor_interest_file_prefixes, ch.sensor_interest_file_contains,
      ch.sensor_interest_registry_prefixes, ch.sensor_interest_registry_contains,
      ch.sensor_interest_cmd_tokens, ch.sensor_interest_parent_child_pairs,
      ch.sensor_interest_required_fields,
      ch.sensor_interest_file_read_full_admission ? "true" : "false",
      ch.sensor_interest_file_write_full_admission ? "true" : "false",
      ch.sensor_interest_registry_set_full_admission ? "true" : "false",
      ch.sensor_interest_full_admission_contract_valid ? "true" : "false",
      ch.sensor_interest_p0_binding_valid ? "true" : "false",
      sensor_interest_artifact_sha, sensor_interest_coverage_sha,
      sensor_interest_manifest_sha, sensor_interest_manifest_hash_mode,
      ch.sensor_interest_p0_artifact_rule_count,
      (unsigned long long)ch.sensor_interest_snapshot_epoch,
      (unsigned long long)ch.sensor_interest_checked,
      (unsigned long long)ch.sensor_interest_matched, (unsigned long long)ch.sensor_interest_dropped,
      (unsigned long long)ch.sensor_interest_provider_hits,
      (unsigned long long)ch.sensor_interest_adaptive_hits,
      (unsigned long long)ch.sensor_interest_process_hits,
      (unsigned long long)ch.sensor_interest_port_hits,
      (unsigned long long)ch.sensor_interest_path_hits,
      (unsigned long long)ch.sensor_interest_registry_hits,
      (unsigned long long)ch.sensor_interest_parent_child_hits,
      ave_ok && avst.initialized ? "true" : "false", static_ver, behavior_ver, ioc_ver,
      ave_ok ? avst.behavior_event_queue_size : 0, ave_ok ? avst.behavior_queue_capacity : 0u,
      ave_ok ? avst.active_scan_count : 0,
      (unsigned long long)(ave_ok ? avst.behavior_feed_total : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_queue_enqueued : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_queue_full_dropped : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_queue_full_sync_fallback : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_feed_sync_bypass : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_worker_dequeued : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_infer_ok : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_infer_fail : 0u),
      ave_ok ? avst.behavior_infer_budget_per_min : 0u,
      (unsigned long long)(ave_ok ? avst.behavior_infer_budget_dropped : 0u),
      ave_ok ? avst.behavior_infer_effective_budget_per_min : 0u,
      (ave_ok && avst.behavior_pressure_active) ? "true" : "false",
      (unsigned long long)(ave_ok ? avst.behavior_pressure_feed_dropped : 0u),
      (unsigned long long)(ave_ok ? avst.behavior_pressure_infer_dropped : 0u),
      ave_ok ? avst.behavior_infer_latency_last_ms : 0u,
      ave_ok ? avst.behavior_infer_latency_p95_ms : 0u,
      ave_ok ? avst.behavior_pid_history_used : 0u,
      ave_ok ? avst.behavior_pid_history_capacity : 0u,
      (unsigned long long)(ave_ok ? avst.behavior_pid_history_static_bytes : 0u),
      (ave_ok && avst.behavior_queue_capacity > 0u &&
       avst.behavior_event_queue_size >= (int)avst.behavior_queue_capacity) ? "queue_full" : "",
      agent->cfg.ave.behavior_monitor_enabled ? "true" : "false",
      (ave_ok && avst.behavior_monitor_running) ? "true" : "false",
      agent->cfg.ave.ioc_precheck_enabled ? "true" : "false",
      agent->cfg.ave.ioc_db_path[0] ? "true" : "false",
      ioc_ver,
      agent->cfg.resource_limit.pmfe_scans_per_min > 0u ? "true" : "false",
      agent->cfg.shellcode_detector.enabled ? "true" : "false",
      agent->cfg.webshell_detector.enabled ? "true" : "false",
      pmfe_q, pmfe_sub, pmfe_done, pmfe_drop,
      pmfe_runtime.active, pmfe_runtime.failed,
      (unsigned long long)pmfe_runtime.duration_last_ms,
      (unsigned long long)pmfe_runtime.duration_max_ms,
      (unsigned long long)(pmfe_done ? pmfe_runtime.duration_total_ms / pmfe_done : 0u),
      pmfe_drop ? "queue_drop" : "",
      agent->cfg.shellcode_detector.enabled ? "true" : "false",
      edr_shellcode_detector_active() ? "true" : "false",
      shell_runtime.runtime_status[0] ? shell_runtime.runtime_status : "unavailable",
      shell_runtime_source[0] ? shell_runtime_source : "none",
      shell_runtime.dll_loaded ? "true" : "false", shell_runtime.driver_open ? "true" : "false",
      shell_runtime.capture_threads, shell_runtime.scan_workers, shell_runtime.scan_queue_depth,
      shell_runtime.scan_queue_capacity, shell_runtime.win32_error,
      (unsigned long long)shell_runtime.packets_received,
      (unsigned long long)shell_runtime.receive_errors,
      (unsigned long long)shell_runtime.scan_queue_dropped,
      (unsigned long long)shell_runtime.scan_jobs_processed,
      shell_runtime_detail[0] ? shell_runtime_detail : "unknown",
      shell_runtime.reassembly_active_streams,
      (unsigned long long)shell_runtime.reassembly_memory_bytes,
      (unsigned long long)shell_runtime.reassembly_out_of_order,
      (unsigned long long)shell_runtime.reassembly_evicted,
      (unsigned long long)shell_runtime.reassembly_memory_drops,
      agent->cfg.shellcode_detector.windivert_ports_is_custom ? "custom_ports" : "lateral_movement_ports",
      agent->cfg.shellcode_detector.windivert_ports_is_custom
          ? agent->cfg.shellcode_detector.windivert_tcp_ports_parsed_count
          : (size_t)((agent->cfg.shellcode_detector.monitor_smb ? 1 : 0) +
                     (agent->cfg.shellcode_detector.monitor_rdp ? 1 : 0) +
                     (agent->cfg.shellcode_detector.monitor_winrm ? 1 : 0) +
                     (agent->cfg.shellcode_detector.monitor_msrpc ? 1 : 0) +
                     (agent->cfg.shellcode_detector.monitor_ldap ? 1 : 0) +
                     (agent->cfg.shellcode_detector.monitor_tls ? 1 : 0)),
      agent->cfg.shellcode_detector.detector_threads, agent->cfg.shellcode_detector.max_payload_inspect,
      shell_version[0] ? shell_version : "builtin-embedded", shell_source[0] ? shell_source : "builtin",
      shell_rules.files_loaded, (unsigned long long)shell_rules.last_reload_unix_s,
      shell_rules.gray_percent, shell_rules.rollback_available ? "true" : "false",
      shell_rules.rollback_active ? "true" : "false", shell_rb,
      (unsigned long long)shell_rules.matches_total, (unsigned long long)shell_rules.yara_matches,
      (unsigned long long)shell_rules.builtin_matches, (unsigned long long)shell_rules.gray_shadow_matches,
      shell_last_rule, shell_last_src, shell_error,
      shell_error[0] ? "rules_error" : "",
      agent->cfg.webshell_detector.roots[0] ? "true" : "false",
      webshell_runtime.started ? "true" : "false",
      webshell_runtime.policy_enabled ? "true" : "false",
      webshell_runtime.code_supported ? "true" : "false",
      webshell_runtime.build_supported ? "true" : "false",
      webshell_runtime.runtime_status[0] ? webshell_runtime.runtime_status : "unavailable",
      webshell_runtime.detail[0] ? webshell_runtime.detail : "unknown",
      webshell_runtime.root_count, webshell_runtime.watch_count,
      agent->cfg.webshell_detector.max_file_size_mb, agent->cfg.webshell_detector.scan_threads,
      (webshell_runtime.policy_enabled && !webshell_runtime.started) ? webshell_runtime.detail : "",
      evidence_health_json, evidence_json, corr_health_json, p0_health_json);
  if (n > 0 && (size_t)n < sizeof(body)) {
    int health_rc = edr_ingest_http_post_engine_health_json(body);
    edr_health_cadence_reset(&agent->health_cadence);
    fprintf(stderr, "[engine-health] post %s profile=diagnostic http2_enabled=%d negotiated=%s protocol=%s\n",
            health_rc == 0 ? "ok" : "failed", http_rt.http2_enabled ? 1 : 0,
            http_rt.http2_negotiated ? "true" : "false",
            http_negotiated_protocol[0] ? http_negotiated_protocol : "unknown");
  } else {
    fprintf(stderr, "[engine-health] skipped: payload too large or formatting failed profile=diagnostic\n");
  }
}

void edr_agent_shutdown(EdrAgent *agent) {
  if (!agent) {
    return;
  }
  agent->shutdown = 1;
}

const EdrConfig *edr_agent_get_config(const EdrAgent *agent) {
  if (!agent) {
    return NULL;
  }
  return &agent->cfg;
}

EdrEventBus *edr_agent_event_bus(EdrAgent *agent) {
  if (!agent) {
    return NULL;
  }
  return agent->event_bus;
}

static void edr_agent_poll_config_reload(EdrAgent *agent, uint64_t *last_reload_ns) {
  const char *rs = getenv("EDR_CONFIG_RELOAD_S");
  if (!agent->config_path || !agent->config_path[0] || !rs || rs[0] == '0') {
    return;
  }
  int interval = atoi(rs);
  if (interval < 1) {
    interval = 2;
  }
  uint64_t now = edr_monotonic_ns();
  if (now - *last_reload_ns < (uint64_t)interval * 1000000000ULL) {
    return;
  }
  *last_reload_ns = now;
  int rel = 0;
  const EdrEvidenceCachePolicy previous_cache = agent->cfg.evidence_cache;
  EdrError cr =
      edr_config_reload_if_modified(agent->config_path, &agent->cfg, &agent->config_mtime, &rel);
  if (cr == EDR_OK && rel) {
    edr_agent_clear_config_recovery(agent);
    (void)edr_agent_save_last_good_config(agent, agent->config_path);
    agent->applied_rules_hash[0] = '\0';
    edr_preprocess_apply_config(&agent->cfg);
    edr_adaptive_collection_configure(&agent->cfg);
    edr_agent_apply_event_filter_config(&agent->cfg);
    if (memcmp(&previous_cache, &agent->cfg.evidence_cache, sizeof(previous_cache)) != 0) {
      /* A local edit cannot stand in for the next signed policy receipt. */
      agent->applied_remote_config_hash[0] = '\0';
      edr_local_evidence_cache_apply_policy(&agent->cfg.evidence_cache);
    }
    edr_local_evidence_cache_configure_adaptive_retention(
        agent->cfg.offline.evidence_cache_adaptive_retention_enabled ? 1 : 0,
        agent->cfg.offline.evidence_cache_adaptive_retention_min_hours,
        agent->cfg.offline.evidence_cache_adaptive_retention_max_hours,
        agent->cfg.offline.evidence_cache_adaptive_target_utilization_bps);
    edr_local_evidence_cache_set_process_flood_limit(agent->cfg.offline.process_flood_per_min);
    edr_resource_reconfigure(&agent->cfg);
    edr_self_protect_apply_config(&agent->cfg);
    agent->asurf_last_post_ns = 0;
    memset(agent->attack_surface_schedule, 0, sizeof(agent->attack_surface_schedule));
    {
      const char *post_reload = getenv("EDR_ATTACK_SURFACE_POST_ON_CONFIG_RELOAD");
      if ((!agent->asurf_enrolled_posted || (post_reload && post_reload[0] == '1')) &&
          agent->cfg.attack_surface.enabled &&
          agent->cfg.agent.endpoint_id[0] && strcmp(agent->cfg.agent.endpoint_id, "auto") != 0) {
        const char *reason = agent->asurf_enrolled_posted ? "config_reload" : "policy_enable_initial";
        edr_agent_queue_attack_surface(reason, now);
        agent->asurf_enrolled_posted = 1;
        fprintf(stderr, "[attack_surface] %s snapshot queued\n", reason);
      }
    }
    {
      int av = AVE_SyncFromEdrConfig(&agent->cfg);
      if (av != AVE_OK && av != AVE_ERR_NOT_INITIALIZED) {
        fprintf(stderr, "[ave] AVE_SyncFromEdrConfig failed: %d\n", av);
      }
    }
    fprintf(stderr,
            "[config] hot reload applied: preprocessing + event_filter + resource_limit + self_protect + attack_surface tick + ave\n");
    char fp[80];
    edr_config_fingerprint(agent->config_path, fp, sizeof(fp));
    if (fp[0]) {
      fprintf(stderr, "[config] hot reload fingerprint=%s\n", fp);
    }
  }
}

static int edr_agent_toml_has_section(const char *path, const char *section) {
  FILE *fp;
  char line[256];
  char needle[96];
  size_t nlen;
  if (!path || !path[0] || !section || !section[0]) {
    return 0;
  }
  snprintf(needle, sizeof(needle), "[%s]", section);
  nlen = strlen(needle);
  fp = fopen(path, "r");
  if (!fp) {
    return 0;
  }
  while (fgets(line, sizeof(line), fp)) {
    char *p = line;
    while (*p == ' ' || *p == '\t') {
      p++;
    }
    if (*p == '#' || *p == '\0' || p[0] != '[' || p[1] == '[') {
      continue;
    }
    if (strncmp(p, needle, nlen) == 0) {
      char tail = p[nlen];
      if (tail == '\0' || tail == '\r' || tail == '\n' || tail == ' ' || tail == '\t' || tail == '#') {
        fclose(fp);
        return 1;
      }
    }
  }
  fclose(fp);
  return 0;
}

static int edr_agent_toml_section_has_key(const char *path, const char *section,
                                          const char *key) {
  FILE *fp;
  char line[512];
  char section_header[96];
  int in_section = 0;
  if (!path || !path[0] || !section || !section[0] || !key || !key[0]) {
    return 0;
  }
  snprintf(section_header, sizeof(section_header), "[%s]", section);
  fp = fopen(path, "r");
  if (!fp) {
    return 0;
  }
  while (fgets(line, sizeof(line), fp)) {
    char *p = line;
    while (*p == ' ' || *p == '\t') p++;
    if (*p == '#' || *p == '\0' || *p == '\r' || *p == '\n') continue;
    if (*p == '[') {
      char *end = strchr(p, ']');
      if (!end || p[1] == '[') {
        in_section = 0;
        continue;
      }
      end[1] = '\0';
      in_section = strcmp(p, section_header) == 0;
      continue;
    }
    if (in_section) {
      char *eq = strchr(p, '=');
      if (!eq) continue;
      char *end = eq;
      while (end > p && (end[-1] == ' ' || end[-1] == '\t')) end--;
      if ((size_t)(end - p) == strlen(key) && strncmp(p, key, (size_t)(end - p)) == 0) {
        fclose(fp);
        return 1;
      }
    }
  }
  fclose(fp);
  return 0;
}

static void edr_agent_apply_remote_command_policy(EdrConfig *cfg, const EdrConfig *remote,
                                                   const char *toml_path) {
  if (!cfg || !remote || !toml_path) return;
#define EDR_REMOTE_COMMAND_BOOL(field)                                                        \
  do {                                                                                         \
    if (edr_agent_toml_section_has_key(toml_path, "command", #field))                         \
      cfg->command.field = remote->command.field;                                               \
  } while (0)
#define EDR_REMOTE_COMMAND_U32(field) EDR_REMOTE_COMMAND_BOOL(field)
#define EDR_REMOTE_COMMAND_STRING(field)                                                       \
  do {                                                                                         \
    if (edr_agent_toml_section_has_key(toml_path, "command", #field))                         \
      snprintf(cfg->command.field, sizeof(cfg->command.field), "%s", remote->command.field);  \
  } while (0)
  EDR_REMOTE_COMMAND_BOOL(allow_dangerous);
  EDR_REMOTE_COMMAND_BOOL(allow_rtq_readonly);
  EDR_REMOTE_COMMAND_BOOL(allow_lifecycle_maintenance);
  EDR_REMOTE_COMMAND_STRING(rtr_shell_allowlist);
  EDR_REMOTE_COMMAND_U32(rtr_shell_max_timeout_sec);
  EDR_REMOTE_COMMAND_STRING(signing_public_key_path);
  EDR_REMOTE_COMMAND_STRING(signing_public_key_pem);
  EDR_REMOTE_COMMAND_STRING(forensic_yara_rules_dir);

  if (edr_agent_toml_section_has_key(toml_path, "command.rtr_shell", "allowlist")) {
    snprintf(cfg->command.rtr_shell_allowlist, sizeof(cfg->command.rtr_shell_allowlist), "%s",
             remote->command.rtr_shell_allowlist);
  }
  if (edr_agent_toml_section_has_key(toml_path, "command.rtr_shell", "max_timeout_sec")) {
    cfg->command.rtr_shell_max_timeout_sec = remote->command.rtr_shell_max_timeout_sec;
  }
  EDR_REMOTE_COMMAND_STRING(isolate_allow_cidrs);
  EDR_REMOTE_COMMAND_STRING(isolate_allow_ports);
  edr_command_set_isolate_policy_allowlist(cfg->command.isolate_allow_cidrs, cfg->command.isolate_allow_ports);
#undef EDR_REMOTE_COMMAND_STRING
#undef EDR_REMOTE_COMMAND_U32
#undef EDR_REMOTE_COMMAND_BOOL
}

static int edr_collection_policy_changed(const EdrConfig *current, const EdrConfig *remote) {
  if (!current || !remote) {
    return 0;
  }
  return current->collection.etw_enabled != remote->collection.etw_enabled ||
         current->collection.etw_dns_client_provider != remote->collection.etw_dns_client_provider ||
         current->collection.etw_powershell_provider != remote->collection.etw_powershell_provider ||
         current->collection.etw_amsi_provider != remote->collection.etw_amsi_provider ||
         current->collection.etw_schannel_provider != remote->collection.etw_schannel_provider ||
         current->collection.etw_security_audit_provider != remote->collection.etw_security_audit_provider ||
         current->collection.etw_wmi_provider != remote->collection.etw_wmi_provider ||
         current->collection.etw_tcpip_provider != remote->collection.etw_tcpip_provider ||
         current->collection.etw_firewall_provider != remote->collection.etw_firewall_provider;
}

#ifndef EDR_HAVE_LINUX_COLLECTOR
static int edr_agent_restart_collector(EdrAgent *agent, const char *reason) {
  const char *restart_reason = reason && reason[0] ? reason : "unspecified";
  if (!agent || !agent->event_bus) {
    return 0;
  }
  if (agent->collector_started) {
    if (!edr_collector_stop(NULL)) {
      /* A timed-out ETW/A4.4 join retains thread-owned buffers.  It is not a
       * recoverable start failure: do not create a second provider epoch. */
#ifdef _WIN32
      edr_collector_file_read_metadata_gate_restart_timeout();
#endif
      fprintf(stderr, "[collector] restart failed reason=%s stage=stop_join_timeout\n",
              restart_reason);
      return -1;
    }
    agent->collector_started = 0;
  }
  if (!edr_agent_collection_enabled(&agent->cfg)) {
    fprintf(stderr, "[collector] stopped reason=%s collection_disabled=true\n",
            restart_reason);
    return 0;
  }
  {
    EdrError e = edr_collector_start(agent->event_bus, &agent->cfg);
    if (e != EDR_OK) {
      fprintf(stderr,
              "[collector] restart failed reason=%s stage=start error=%d; continuing in degraded mode\n",
              restart_reason, (int)e);
      return 0;
    }
    agent->collector_started = 1;
#ifdef _WIN32
    edr_agent_sample_registry_system_audit();
#endif
    fprintf(stderr, "[collector] restarted reason=%s\n", restart_reason);
    return 1;
  }
}

#endif

static int edr_health_monitor_policy_changed(const EdrConfig *current, const EdrConfig *remote) {
  if (!current || !remote) {
    return 0;
  }
  return current->health_monitor.enabled != remote->health_monitor.enabled ||
         current->health_monitor.interval_s != remote->health_monitor.interval_s ||
         current->health_monitor.expires_at_unix_ms != remote->health_monitor.expires_at_unix_ms ||
         strcmp(current->health_monitor.profile, remote->health_monitor.profile) != 0 ||
         strcmp(current->health_monitor.request_id, remote->health_monitor.request_id) != 0;
}

static int edr_attack_surface_policy_changed(const EdrConfig *current, const EdrConfig *remote) {
  if (!current || !remote) {
    return 0;
  }
  return current->attack_surface.enabled != remote->attack_surface.enabled ||
         current->attack_surface.listeners_enabled != remote->attack_surface.listeners_enabled ||
         current->attack_surface.public_service_enabled != remote->attack_surface.public_service_enabled ||
         current->attack_surface.local_admins_enabled != remote->attack_surface.local_admins_enabled ||
         current->attack_surface.services_enabled != remote->attack_surface.services_enabled ||
         current->attack_surface.shares_enabled != remote->attack_surface.shares_enabled ||
         current->attack_surface.browser_enabled != remote->attack_surface.browser_enabled ||
         current->attack_surface.software_enabled != remote->attack_surface.software_enabled ||
         current->attack_surface.defender_enabled != remote->attack_surface.defender_enabled ||
         current->attack_surface.egress_enabled != remote->attack_surface.egress_enabled ||
         current->attack_surface.port_interval_s != remote->attack_surface.port_interval_s ||
         current->attack_surface.conn_interval_s != remote->attack_surface.conn_interval_s ||
         current->attack_surface.service_interval_s != remote->attack_surface.service_interval_s ||
         current->attack_surface.policy_interval_s != remote->attack_surface.policy_interval_s ||
         current->attack_surface.full_snapshot_interval_s != remote->attack_surface.full_snapshot_interval_s ||
         current->attack_surface.outbound_top_n != remote->attack_surface.outbound_top_n ||
         current->attack_surface.egress_top_n != remote->attack_surface.egress_top_n ||
         current->attack_surface.outbound_exclude_loopback != remote->attack_surface.outbound_exclude_loopback ||
         current->attack_surface.firewall_rule_detail_max != remote->attack_surface.firewall_rule_detail_max ||
         current->attack_surface.etw_refresh_triggers_snapshot != remote->attack_surface.etw_refresh_triggers_snapshot ||
         current->attack_surface.etw_refresh_debounce_s != remote->attack_surface.etw_refresh_debounce_s ||
         current->attack_surface.win_listen_cache_ttl_ms != remote->attack_surface.win_listen_cache_ttl_ms ||
         current->attack_surface.high_risk_immediate_ports_count != remote->attack_surface.high_risk_immediate_ports_count ||
         strcmp(current->attack_surface.geoip_db_path, remote->attack_surface.geoip_db_path) != 0 ||
         (current->attack_surface.high_risk_immediate_ports_count > 0u &&
          remote->attack_surface.high_risk_immediate_ports_count > 0u &&
          current->attack_surface.high_risk_immediate_ports &&
          remote->attack_surface.high_risk_immediate_ports &&
          memcmp(current->attack_surface.high_risk_immediate_ports,
                 remote->attack_surface.high_risk_immediate_ports,
                 current->attack_surface.high_risk_immediate_ports_count * sizeof(uint16_t)) != 0);
}

static void edr_agent_apply_attack_surface_policy(EdrConfig *cfg, const EdrConfig *remote) {
  uint16_t *ports = NULL;
  size_t ports_count = 0u;
  if (!cfg || !remote) {
    return;
  }
  if (remote->attack_surface.high_risk_immediate_ports &&
      remote->attack_surface.high_risk_immediate_ports_count > 0u) {
    size_t n = remote->attack_surface.high_risk_immediate_ports_count;
    ports = (uint16_t *)malloc(n * sizeof(uint16_t));
    if (ports) {
      memcpy(ports, remote->attack_surface.high_risk_immediate_ports, n * sizeof(uint16_t));
      ports_count = n;
    }
  }
  free(cfg->attack_surface.high_risk_immediate_ports);
  cfg->attack_surface.high_risk_immediate_ports = ports;
  cfg->attack_surface.high_risk_immediate_ports_count = ports_count;
  cfg->attack_surface.enabled = remote->attack_surface.enabled;
  cfg->attack_surface.listeners_enabled = remote->attack_surface.listeners_enabled;
  cfg->attack_surface.public_service_enabled = remote->attack_surface.public_service_enabled;
  cfg->attack_surface.local_admins_enabled = remote->attack_surface.local_admins_enabled;
  cfg->attack_surface.services_enabled = remote->attack_surface.services_enabled;
  cfg->attack_surface.shares_enabled = remote->attack_surface.shares_enabled;
  cfg->attack_surface.browser_enabled = remote->attack_surface.browser_enabled;
  cfg->attack_surface.software_enabled = remote->attack_surface.software_enabled;
  cfg->attack_surface.defender_enabled = remote->attack_surface.defender_enabled;
  cfg->attack_surface.egress_enabled = remote->attack_surface.egress_enabled;
  cfg->attack_surface.port_interval_s = remote->attack_surface.port_interval_s;
  cfg->attack_surface.conn_interval_s = remote->attack_surface.conn_interval_s;
  cfg->attack_surface.service_interval_s = remote->attack_surface.service_interval_s;
  cfg->attack_surface.policy_interval_s = remote->attack_surface.policy_interval_s;
  cfg->attack_surface.full_snapshot_interval_s = remote->attack_surface.full_snapshot_interval_s;
  cfg->attack_surface.outbound_top_n = remote->attack_surface.outbound_top_n;
  cfg->attack_surface.egress_top_n = remote->attack_surface.egress_top_n;
  cfg->attack_surface.outbound_exclude_loopback = remote->attack_surface.outbound_exclude_loopback;
  snprintf(cfg->attack_surface.geoip_db_path, sizeof(cfg->attack_surface.geoip_db_path), "%s",
           remote->attack_surface.geoip_db_path);
  cfg->attack_surface.firewall_rule_detail_max = remote->attack_surface.firewall_rule_detail_max;
  cfg->attack_surface.etw_refresh_triggers_snapshot = remote->attack_surface.etw_refresh_triggers_snapshot;
  cfg->attack_surface.etw_refresh_debounce_s = remote->attack_surface.etw_refresh_debounce_s;
  cfg->attack_surface.win_listen_cache_ttl_ms = remote->attack_surface.win_listen_cache_ttl_ms;
}

static int edr_agent_apply_remote_policy(EdrAgent *agent, const EdrConfig *remote, const char *tmp) {
  int changed = 0;
  int pmfe_was_enabled;
  if (!agent || !remote || !tmp || !tmp[0]) {
    return 0;
  }
  pmfe_was_enabled = agent->cfg.detection.pmfe_mode != 0 &&
                     agent->cfg.resource_limit.pmfe_scans_per_min > 0u;
  if (edr_agent_toml_has_section(tmp, "preprocessing")) {
    snprintf(agent->cfg.preprocessing.rules_version, sizeof(agent->cfg.preprocessing.rules_version), "%s",
             remote->preprocessing.rules_version);
  }
  if (edr_agent_toml_has_section(tmp, "collection")) {
    if (edr_collection_policy_changed(&agent->cfg, remote)) {
      changed |= EDR_REMOTE_POLICY_COLLECTION_CHANGED;
    }
    if (agent->cfg.collection.max_event_queue_size != remote->collection.max_event_queue_size) {
      agent->policy_restart_required = 1;
      fprintf(stderr, "[config] remote max_event_queue_size changed; applies after agent restart\n");
    }
    agent->cfg.collection.etw_enabled = remote->collection.etw_enabled;
    agent->cfg.collection.etw_dns_client_provider = remote->collection.etw_dns_client_provider;
    agent->cfg.collection.etw_powershell_provider = remote->collection.etw_powershell_provider;
    agent->cfg.collection.etw_amsi_provider = remote->collection.etw_amsi_provider;
    agent->cfg.collection.etw_schannel_provider = remote->collection.etw_schannel_provider;
    agent->cfg.collection.etw_security_audit_provider = remote->collection.etw_security_audit_provider;
    agent->cfg.collection.etw_wmi_provider = remote->collection.etw_wmi_provider;
    agent->cfg.collection.etw_tcpip_provider = remote->collection.etw_tcpip_provider;
    agent->cfg.collection.etw_firewall_provider = remote->collection.etw_firewall_provider;
    agent->cfg.collection.max_event_queue_size = remote->collection.max_event_queue_size;
    agent->cfg.collection.adaptive_enabled = remote->collection.adaptive_enabled;
    agent->cfg.collection.adaptive_boost_seconds = remote->collection.adaptive_boost_seconds;
    agent->cfg.collection.adaptive_min_severity = remote->collection.adaptive_min_severity;
    agent->cfg.collection.adaptive_admit_budget_per_min = remote->collection.adaptive_admit_budget_per_min;
    agent->cfg.collection.boost_expires_at_unix_ms = remote->collection.boost_expires_at_unix_ms;
    edr_adaptive_collection_configure(&agent->cfg);
  }
#ifdef EDR_HAVE_LINUX_COLLECTOR
  /* An omitted override restores the locally configured source. */
  if (agent->cfg.linux_collectors.inotify != remote->linux_collectors.inotify ||
      agent->cfg.linux_collectors.auditd != remote->linux_collectors.auditd ||
      agent->cfg.linux_collectors.ebpf != remote->linux_collectors.ebpf) {
    agent->cfg.linux_collectors = remote->linux_collectors;
    changed |= EDR_REMOTE_POLICY_COLLECTION_CHANGED;
  }
#endif
  if (edr_agent_toml_has_section(tmp, "event_filter")) {
    agent->cfg.event_filter = remote->event_filter;
    edr_agent_apply_event_filter_config(&agent->cfg);
  }
  if (edr_agent_toml_has_section(tmp, "detection_policy")) {
    /* edr_config_load installed the authenticated detection channels in the
     * engine environment; retain the same policy for primary/LKG recovery. */
    agent->cfg.detection_policy = remote->detection_policy;
  }
  if (edr_agent_toml_has_section(tmp, "detection")) {
    if (edr_detection_apply_remote_modes(&agent->cfg, remote)) {
      changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
    }
  }
  if (edr_agent_toml_has_section(tmp, "webshell_detector")) {
    if (strcmp(agent->cfg.webshell_detector.roots, remote->webshell_detector.roots) != 0) {
      changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
    }
    snprintf(agent->cfg.webshell_detector.roots, sizeof(agent->cfg.webshell_detector.roots), "%s",
             remote->webshell_detector.roots);
    if (edr_agent_toml_section_has_key(tmp, "webshell_detector", "upload_webshell_files")) {
      agent->cfg.webshell_detector.upload_webshell_files = remote->webshell_detector.upload_webshell_files;
    }
    if (edr_agent_toml_section_has_key(tmp, "webshell_detector", "alert_threshold")) {
      if (agent->cfg.webshell_detector.alert_threshold != remote->webshell_detector.alert_threshold) {
        changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
      }
      agent->cfg.webshell_detector.alert_threshold = remote->webshell_detector.alert_threshold;
    }
    if (edr_agent_toml_section_has_key(tmp, "webshell_detector", "max_file_size_mb")) {
      if (agent->cfg.webshell_detector.max_file_size_mb != remote->webshell_detector.max_file_size_mb) {
        changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
      }
      agent->cfg.webshell_detector.max_file_size_mb = remote->webshell_detector.max_file_size_mb;
    }
    if (edr_agent_toml_section_has_key(tmp, "webshell_detector", "max_upload_size_mb")) {
      agent->cfg.webshell_detector.max_upload_size_mb = remote->webshell_detector.max_upload_size_mb;
    }
    if (edr_agent_toml_section_has_key(tmp, "webshell_detector", "monitor_subdirs")) {
      if (agent->cfg.webshell_detector.monitor_subdirs != remote->webshell_detector.monitor_subdirs) {
        changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
      }
      agent->cfg.webshell_detector.monitor_subdirs = remote->webshell_detector.monitor_subdirs;
    }
  }
  if (edr_agent_toml_has_section(tmp, "shellcode_detector")) {
    int sc_changed = 0;
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_smb")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_smb != remote->shellcode_detector.monitor_smb;
      agent->cfg.shellcode_detector.monitor_smb = remote->shellcode_detector.monitor_smb;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_rdp")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_rdp != remote->shellcode_detector.monitor_rdp;
      agent->cfg.shellcode_detector.monitor_rdp = remote->shellcode_detector.monitor_rdp;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_winrm")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_winrm != remote->shellcode_detector.monitor_winrm;
      agent->cfg.shellcode_detector.monitor_winrm = remote->shellcode_detector.monitor_winrm;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_msrpc")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_msrpc != remote->shellcode_detector.monitor_msrpc;
      agent->cfg.shellcode_detector.monitor_msrpc = remote->shellcode_detector.monitor_msrpc;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_ldap")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_ldap != remote->shellcode_detector.monitor_ldap;
      agent->cfg.shellcode_detector.monitor_ldap = remote->shellcode_detector.monitor_ldap;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "monitor_tls")) {
      sc_changed |= agent->cfg.shellcode_detector.monitor_tls != remote->shellcode_detector.monitor_tls;
      agent->cfg.shellcode_detector.monitor_tls = remote->shellcode_detector.monitor_tls;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "scan_tls_appdata")) {
      sc_changed |= agent->cfg.shellcode_detector.scan_tls_appdata != remote->shellcode_detector.scan_tls_appdata;
      agent->cfg.shellcode_detector.scan_tls_appdata = remote->shellcode_detector.scan_tls_appdata;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "exclude_self_traffic")) {
      sc_changed |= agent->cfg.shellcode_detector.exclude_self_traffic != remote->shellcode_detector.exclude_self_traffic;
      agent->cfg.shellcode_detector.exclude_self_traffic = remote->shellcode_detector.exclude_self_traffic;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "flow_scan_first_bytes")) {
      agent->cfg.shellcode_detector.flow_scan_first_bytes = remote->shellcode_detector.flow_scan_first_bytes;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "reassembly_max_flows")) {
      agent->cfg.shellcode_detector.reassembly_max_flows = remote->shellcode_detector.reassembly_max_flows;
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "windivert_tcp_ports")) {
      sc_changed |= strcmp(agent->cfg.shellcode_detector.windivert_tcp_ports,
                           remote->shellcode_detector.windivert_tcp_ports) != 0;
      snprintf(agent->cfg.shellcode_detector.windivert_tcp_ports,
               sizeof(agent->cfg.shellcode_detector.windivert_tcp_ports), "%s",
               remote->shellcode_detector.windivert_tcp_ports);
      agent->cfg.shellcode_detector.windivert_ports_is_custom = remote->shellcode_detector.windivert_ports_is_custom;
      agent->cfg.shellcode_detector.windivert_tcp_ports_parsed_count =
          remote->shellcode_detector.windivert_tcp_ports_parsed_count;
      memcpy(agent->cfg.shellcode_detector.windivert_tcp_ports_parsed,
             remote->shellcode_detector.windivert_tcp_ports_parsed,
             sizeof(agent->cfg.shellcode_detector.windivert_tcp_ports_parsed));
    }
    if (edr_agent_toml_section_has_key(tmp, "shellcode_detector", "forensic_save_pcap")) {
      agent->cfg.shellcode_detector.forensic_save_pcap = remote->shellcode_detector.forensic_save_pcap;
    }
    if (sc_changed) {
      changed |= EDR_REMOTE_POLICY_DETECTION_CHANGED;
    }
  }
  if (edr_agent_toml_has_section(tmp, "policy_v2")) {
    (void)edr_policy_v2_apply_remote(&agent->cfg, remote);
  } else {
    agent->cfg.policy_v2.ransomware_managed_bait = false;
    agent->cfg.policy_v2.ransomware_managed_bait_locations[0] = 0;
    agent->cfg.policy_v2.ransomware_managed_bait_interval_s = 0;
  }
  if (edr_agent_toml_has_section(tmp, "correlation")) {
    agent->cfg.correlation = remote->correlation;
    edr_correlation_configure(agent->cfg.correlation.enabled ? 1 : 0,
                              agent->cfg.correlation.inject_feedback_enabled ? 1 : 0);
  }
  if (edr_agent_toml_has_section(tmp, "upload")) {
    agent->cfg.upload = remote->upload;
  }
  if (edr_agent_toml_has_section(tmp, "resource_limit")) {
    agent->cfg.resource_limit = remote->resource_limit;
  }
  if (edr_agent_toml_has_section(tmp, "health_monitor")) {
    if (edr_health_monitor_policy_changed(&agent->cfg, remote)) {
      changed |= EDR_REMOTE_POLICY_HEALTH_MONITOR_CHANGED;
    }
    agent->cfg.health_monitor = remote->health_monitor;
  }
  if (edr_agent_toml_has_section(tmp, "command")) {
    edr_agent_apply_remote_command_policy(&agent->cfg, remote, tmp);
  }
  if (edr_agent_toml_has_section(tmp, "forensic_auto")) {
    agent->cfg.forensic_auto = remote->forensic_auto;
  }
  if (edr_agent_toml_has_section(tmp, "platform")) {
    snprintf(agent->cfg.platform.proxy_mode, sizeof(agent->cfg.platform.proxy_mode), "%s",
             remote->platform.proxy_mode);
    snprintf(agent->cfg.platform.proxy_url, sizeof(agent->cfg.platform.proxy_url), "%s",
             remote->platform.proxy_url);
    snprintf(agent->cfg.platform.relay_url, sizeof(agent->cfg.platform.relay_url), "%s",
             remote->platform.relay_url);
    agent->cfg.platform.http2_enabled = remote->platform.http2_enabled;
    agent->cfg.platform.http2_require = remote->platform.http2_require;
    agent->cfg.platform.control_http2_enabled = remote->platform.control_http2_enabled;
    agent->cfg.platform.control_http2_require = remote->platform.control_http2_require;
    agent->cfg.platform.control_http1_fallback = remote->platform.control_http1_fallback;
    agent->cfg.platform.control_stream_enabled = remote->platform.control_stream_enabled;
    agent->cfg.platform.long_poll_fallback = remote->platform.long_poll_fallback;
    agent->cfg.platform.report_events_v2_enabled = remote->platform.report_events_v2_enabled;
    snprintf(agent->cfg.platform.data_plane_encoding, sizeof(agent->cfg.platform.data_plane_encoding), "%s",
             remote->platform.data_plane_encoding);
    snprintf(agent->cfg.platform.data_plane_compression, sizeof(agent->cfg.platform.data_plane_compression), "%s",
             remote->platform.data_plane_compression);
    snprintf(agent->cfg.platform.control_dict_version, sizeof(agent->cfg.platform.control_dict_version), "%s",
             remote->platform.control_dict_version);
    snprintf(agent->cfg.platform.control_schema_version, sizeof(agent->cfg.platform.control_schema_version), "%s",
             remote->platform.control_schema_version);
    snprintf(agent->cfg.platform.control_profile_id, sizeof(agent->cfg.platform.control_profile_id), "%s",
             remote->platform.control_profile_id);
    snprintf(agent->cfg.platform.qos_dscp, sizeof(agent->cfg.platform.qos_dscp), "%s",
             remote->platform.qos_dscp);
    snprintf(agent->cfg.platform.telemetry_threshold, sizeof(agent->cfg.platform.telemetry_threshold), "%s",
             remote->platform.telemetry_threshold);
    agent->cfg.platform.telemetry_sampling_pct = remote->platform.telemetry_sampling_pct;
    agent->cfg.platform.backpressure_enabled = remote->platform.backpressure_enabled;
    edr_transport_v2_init_from_config(&agent->cfg);
    edr_ingest_http_configure_transport_options(
        agent->cfg.platform.http2_enabled ? 1 : 0,
        agent->cfg.platform.http2_require ? 1 : 0,
        agent->cfg.platform.control_stream_enabled ? 1 : 0,
        agent->cfg.platform.long_poll_fallback ? 1 : 0,
        agent->cfg.platform.report_events_v2_enabled ? 1 : 0,
        agent->cfg.platform.data_plane_encoding,
        agent->cfg.platform.data_plane_compression);
    edr_ingest_http_configure_control_transport_options(
        agent->cfg.platform.control_http2_enabled ? 1 : 0,
        agent->cfg.platform.control_http2_require ? 1 : 0,
        agent->cfg.platform.control_http1_fallback ? 1 : 0);
    edr_ingest_http_apply_telemetry_profile(
        agent->cfg.platform.control_dict_version,
        agent->cfg.platform.control_schema_version,
        agent->cfg.platform.control_profile_id,
        agent->cfg.platform.http2_enabled ? 1 : 0,
        strcmp(agent->cfg.platform.data_plane_compression, "zstd") == 0 ? 1 : 0,
        agent->cfg.platform.qos_dscp,
        agent->cfg.platform.telemetry_sampling_pct,
        agent->cfg.platform.telemetry_threshold,
        agent->cfg.platform.backpressure_enabled ? 1 : 0);
  }
  if (edr_agent_toml_has_section(tmp, "ave")) {
    agent->cfg.ave.behavior_monitor_enabled = false;
    agent->cfg.ave.scan_threads = remote->ave.scan_threads;
    agent->cfg.ave.max_file_size_mb = remote->ave.max_file_size_mb;
    snprintf(agent->cfg.ave.sensitivity, sizeof(agent->cfg.ave.sensitivity), "%s", remote->ave.sensitivity);
  }
  if (edr_agent_toml_has_section(tmp, "attack_surface")) {
    if (edr_attack_surface_policy_changed(&agent->cfg, remote)) {
      agent->asurf_last_post_ns = 0u;
      memset(agent->attack_surface_schedule, 0, sizeof(agent->attack_surface_schedule));
      agent->asurf_last_pending_check_ns = 0u;
    }
    edr_agent_apply_attack_surface_policy(&agent->cfg, remote);
  }
  if (edr_agent_toml_has_section(tmp, "self_protect")) {
    agent->cfg.self_protect.event_bus_pressure_warn_pct = remote->self_protect.event_bus_pressure_warn_pct;
    if (edr_agent_toml_section_has_key(tmp, "self_protect", "anti_debug")) {
      agent->cfg.self_protect.anti_debug = remote->self_protect.anti_debug;
    }
    if (edr_agent_toml_section_has_key(tmp, "self_protect", "subsystem_stale_timeout_s")) {
      agent->cfg.self_protect.subsystem_stale_timeout_s = remote->self_protect.subsystem_stale_timeout_s;
    }
    if (edr_agent_toml_section_has_key(tmp, "self_protect", "watchdog_process")) {
      agent->cfg.self_protect.watchdog_process = remote->self_protect.watchdog_process;
    }
    if (edr_agent_toml_section_has_key(tmp, "self_protect", "watchdog_max_restarts_per_min")) {
      agent->cfg.self_protect.watchdog_max_restarts_per_min = remote->self_protect.watchdog_max_restarts_per_min;
    }
  }
  if (edr_agent_toml_has_section(tmp, "pmfe")) {
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "idle_scan_enabled")) {
      agent->cfg.pmfe.idle_scan_enabled = remote->pmfe.idle_scan_enabled;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "idle_scan_interval_min")) {
      agent->cfg.pmfe.idle_scan_interval_min = remote->pmfe.idle_scan_interval_min;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "idle_scan_max_procs")) {
      agent->cfg.pmfe.idle_scan_max_procs = remote->pmfe.idle_scan_max_procs;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "idle_cpu_threshold")) {
      agent->cfg.pmfe.idle_cpu_threshold = remote->pmfe.idle_cpu_threshold;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "idle_skip_on_battery")) {
      agent->cfg.pmfe.idle_skip_on_battery = remote->pmfe.idle_skip_on_battery;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "stomp_bytes")) {
      agent->cfg.pmfe.stomp_bytes = remote->pmfe.stomp_bytes;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "yara_enabled")) {
      agent->cfg.pmfe.yara_enabled = remote->pmfe.yara_enabled;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "dns_scan_enabled")) {
      agent->cfg.pmfe.dns_scan_enabled = remote->pmfe.dns_scan_enabled;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "linux_anon_exec_only")) {
      agent->cfg.pmfe.linux_anon_exec_only = remote->pmfe.linux_anon_exec_only;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_outbound_hosts")) {
      agent->cfg.pmfe.target_outbound_hosts = remote->pmfe.target_outbound_hosts;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_linux_unbacked_exec")) {
      agent->cfg.pmfe.target_linux_unbacked_exec = remote->pmfe.target_linux_unbacked_exec;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_profile_browsers")) {
      agent->cfg.pmfe.target_profile_browsers = remote->pmfe.target_profile_browsers;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_profile_office")) {
      agent->cfg.pmfe.target_profile_office = remote->pmfe.target_profile_office;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_profile_lolbins")) {
      agent->cfg.pmfe.target_profile_lolbins = remote->pmfe.target_profile_lolbins;
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "target_custom_procs")) {
      snprintf(agent->cfg.pmfe.target_custom_procs, sizeof(agent->cfg.pmfe.target_custom_procs), "%s",
               remote->pmfe.target_custom_procs);
    }
    if (edr_agent_toml_section_has_key(tmp, "pmfe", "skip_idle_above_rss_mb")) {
      agent->cfg.pmfe.skip_idle_above_rss_mb = remote->pmfe.skip_idle_above_rss_mb;
    }
    changed |= EDR_REMOTE_POLICY_PMFE_LIFECYCLE_CHANGED;
  }
  if (edr_agent_toml_has_section(tmp, "local_baseline")) {
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "enabled")) {
      agent->cfg.local_baseline.enabled = remote->local_baseline.enabled;
    }
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "cohort_tag")) {
      snprintf(agent->cfg.local_baseline.cohort_tag, sizeof(agent->cfg.local_baseline.cohort_tag), "%s",
               remote->local_baseline.cohort_tag);
    }
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "staging_hours")) {
      agent->cfg.local_baseline.staging_hours = remote->local_baseline.staging_hours;
    }
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "rollback_hours")) {
      agent->cfg.local_baseline.rollback_hours = remote->local_baseline.rollback_hours;
    }
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "maintenance_until_unix_ms")) {
      agent->cfg.local_baseline.maintenance_until_unix_ms = remote->local_baseline.maintenance_until_unix_ms;
    }
    if (edr_agent_toml_section_has_key(tmp, "local_baseline", "trusted_publishers")) {
      snprintf(agent->cfg.local_baseline.trusted_publishers, sizeof(agent->cfg.local_baseline.trusted_publishers), "%s",
               remote->local_baseline.trusted_publishers);
    }
  }
  {
    int merge_restart_req = 0;
    unsigned merge_mask = edr_config_merge_remote_fields(&agent->cfg, remote, tmp, &merge_restart_req);
    if (merge_restart_req) {
      agent->policy_restart_required = 1;
    }
    if ((merge_mask & EDR_CONFIG_MERGE_OFFLINE_ADAPTIVE) != 0u) {
      edr_local_evidence_cache_configure_adaptive_retention(
          agent->cfg.offline.evidence_cache_adaptive_retention_enabled ? 1 : 0,
          agent->cfg.offline.evidence_cache_adaptive_retention_min_hours,
          agent->cfg.offline.evidence_cache_adaptive_retention_max_hours,
          agent->cfg.offline.evidence_cache_adaptive_target_utilization_bps);
    }
    if ((merge_mask & EDR_CONFIG_MERGE_OFFLINE_FLOOD) != 0u) {
      edr_local_evidence_cache_set_process_flood_limit(agent->cfg.offline.process_flood_per_min);
    }
  }
  if (pmfe_was_enabled != (agent->cfg.detection.pmfe_mode != 0 &&
                           agent->cfg.resource_limit.pmfe_scans_per_min > 0u)) {
    changed |= EDR_REMOTE_POLICY_PMFE_LIFECYCLE_CHANGED;
  }
  return changed;
}

static uint64_t s_remote_config_failure_report_ns = 0u;
static char s_remote_config_failure_reason[192];

static void edr_agent_report_remote_config_failure(EdrAgent *agent,
                                                   const EdrAgentConfigHeaders *headers,
                                                   const char *reason,
                                                   uint64_t now) {
  EdrIngestHttpRuntime runtime;
  char detail[192];
  char applied_policy_version[128];
  const char *failure = reason && reason[0] ? reason : "remote_config_failed";
  const uint64_t repeat_ns = 15ULL * 60ULL * 1000000000ULL;
  if (!agent) {
    return;
  }
  memset(&runtime, 0, sizeof(runtime));
  edr_ingest_http_copy_policy_version(applied_policy_version,
                                      sizeof(applied_policy_version));
  edr_ingest_http_get_runtime(&runtime);
  if (runtime.last_error[0] && strcmp(failure, "remote_config_download_failed") == 0) {
    snprintf(detail, sizeof(detail), "%.64s: %.116s", failure, runtime.last_error);
    failure = detail;
  }
  if (strcmp(s_remote_config_failure_reason, failure) == 0 &&
      s_remote_config_failure_report_ns != 0u &&
      now - s_remote_config_failure_report_ns < repeat_ns) {
    return;
  }
  if (edr_ingest_http_post_config_status(
          agent->cfg.agent.tenant_id,
          agent->cfg.agent.endpoint_id,
          EDR_AGENT_VERSION_STRING,
          applied_policy_version,
          agent->applied_remote_config_hash,
          headers ? headers->sequence : "",
          headers ? headers->nonce : "",
          headers ? headers->signature : "",
          headers ? headers->signing_key_id : "",
          0,
          failure,
          headers ? headers->policy_version : "",
          headers ? headers->config_hash : "",
          "failed",
          0, NULL) == 0) {
    s_remote_config_failure_report_ns = now;
    snprintf(s_remote_config_failure_reason, sizeof(s_remote_config_failure_reason), "%s", failure);
    /* A failure receipt replaces the applied receipt on the server. Re-arm the
     * acknowledgement so the next verified fetch of the unchanged applied
     * policy re-acknowledges it instead of leaving a stale failed receipt. */
    agent->applied_remote_config_status_reported = 0;
  }
}

static void edr_agent_clear_remote_config_failure(void) {
  s_remote_config_failure_report_ns = 0u;
  s_remote_config_failure_reason[0] = '\0';
}

static int edr_agent_ack_remote_config(EdrAgent *agent, const EdrAgentConfigHeaders *headers) {
  EdrEvidenceCachePolicyReceipt receipt;
  if (agent->cfg.evidence_cache.configured) receipt = edr_local_evidence_cache_policy_receipt();
  return edr_ingest_http_post_config_status(
      agent->cfg.agent.tenant_id, agent->cfg.agent.endpoint_id,
      EDR_AGENT_VERSION_STRING, headers->policy_version,
      headers->config_hash, headers->sequence, headers->nonce,
      headers->signature, headers->signing_key_id, 1, "",
      headers->policy_version, headers->config_hash, "applied",
      agent->policy_restart_required ? 1 : 0,
      agent->cfg.evidence_cache.configured ? &receipt : NULL);
}

static void edr_agent_cache_remote_body(EdrAgent *agent, const char *path, const char *hash) {
  FILE *f = fopen(path, "rb");
  char *body = NULL;
  long length = -1;
  if (!f) return;
  if (fseek(f, 0L, SEEK_END) == 0) length = ftell(f);
  if (length > 0 && length <= 1024L * 1024L && fseek(f, 0L, SEEK_SET) == 0) {
    body = (char *)malloc((size_t)length);
    if (body && fread(body, 1u, (size_t)length, f) != (size_t)length) {
      free(body);
      body = NULL;
    }
  }
  fclose(f);
  if (!body) return; /* Optimization unavailable; the next pull keeps its full body. */
  free(agent->cached_remote_body);
  agent->cached_remote_body = body;
  agent->cached_remote_body_len = (size_t)length;
  snprintf(agent->cached_remote_body_hash, sizeof(agent->cached_remote_body_hash), "%s", hash);
}

static int edr_agent_restore_cached_remote_body(EdrAgent *agent, const char *path) {
  if (!agent->cached_remote_body || !agent->cached_remote_body_len) return -1;
  FILE *f = fopen(path, "wb");
  if (!f) return -1;
  int ok = fwrite(agent->cached_remote_body, 1u, agent->cached_remote_body_len, f) == agent->cached_remote_body_len;
  if (fclose(f) != 0) ok = 0;
  return ok ? 0 : -1;
}

static void edr_agent_poll_remote_config(EdrAgent *agent, uint64_t *last_remote_ns,
                                         uint64_t *last_health_ns) {
  const char *url = getenv("EDR_REMOTE_CONFIG_URL");
  const char *auto_pull = getenv("EDR_REMOTE_CONFIG_AUTO_PULL");
  const char *ps = getenv("EDR_REMOTE_CONFIG_POLL_S");
  char derived[768];
  int interval = 60;
  if (!agent) {
    return;
  }
  if (auto_pull && (auto_pull[0] == '0' || auto_pull[0] == 'n' || auto_pull[0] == 'N')) {
    return;
  }
  if (!url || !url[0]) {
    const char *base = agent->cfg.platform.relay_url[0]
                           ? agent->cfg.platform.relay_url
                           : agent->cfg.platform.rest_base_url;
    if (!base[0]) {
      return;
    }
    snprintf(derived, sizeof(derived), "%s/agent/runtime-policy.toml", base);
    url = derived;
  }
  if (ps && ps[0]) {
    int v = atoi(ps);
    if (v >= 60 && v <= 86400) {
      interval = v;
    }
  }
  uint64_t now = edr_monotonic_ns();
  if (!edr_periodic_schedule_due(&agent->maintenance_schedule[0], now, (uint32_t)interval,
                                 agent->cfg.agent.endpoint_id, "remote_config", 0, 0)) {
    return;
  }
  *last_remote_ns = now;

  char tmp[2304];
#ifdef _WIN32
  const char *t = getenv("TEMP");
  if (!t || !t[0]) {
    t = ".";
  }
  snprintf(tmp, sizeof(tmp), "%s\\edr_remote_%lu.toml", t, (unsigned long)GetCurrentProcessId());
#else
  snprintf(tmp, sizeof(tmp), "/tmp/edr_remote_%d.toml", (int)getpid());
#endif
  EdrAgentConfigHeaders config_headers;
  memset(&config_headers, 0, sizeof(config_headers));
  const char *conditional_hash = agent->cached_remote_body &&
      agent->cached_remote_body_len &&
      strcmp(agent->cached_remote_body_hash, agent->applied_remote_config_hash) == 0
          ? agent->cached_remote_body_hash : NULL;
  int timeout_ms = 5000;
  const char *timeout_env = getenv("EDR_AGENT_MAINTENANCE_TIMEOUT_MS");
  if (timeout_env && atoi(timeout_env) >= 1000 && atoi(timeout_env) <= 15000)
    timeout_ms = atoi(timeout_env);
  int download_rc = edr_ingest_http_get_url_to_file_conditional(
      url, tmp, 1024u * 1024u, &config_headers, timeout_ms, 1, conditional_hash);
  if (download_rc < 0 || (download_rc == 1 && edr_agent_restore_cached_remote_body(agent, tmp) != 0)) {
    edr_agent_report_remote_config_failure(agent, NULL, "remote_config_download_failed", now);
    free(agent->cached_remote_body);
    agent->cached_remote_body = NULL;
    agent->cached_remote_body_len = 0u;
    (void)remove(tmp);
    return;
  }
  {
    char verify_reason[192];
    if (edr_agent_verify_policy_response(&agent->cfg, agent->cfg.offline.queue_db_path, tmp, &config_headers, download_rc == 1, verify_reason, sizeof(verify_reason)) != 0) {
      fprintf(stderr, "[config] remote TOML signature rejected: %s\n", verify_reason);
      edr_agent_report_remote_config_failure(agent, &config_headers, verify_reason, now);
      /* A bad 304 must not pin a corrupt cache. Re-fetch a full signed body
       * on the next bounded maintenance attempt. */
      if (download_rc == 1) {
        free(agent->cached_remote_body);
        agent->cached_remote_body = NULL;
        agent->cached_remote_body_len = 0u;
      }
      (void)remove(tmp);
      return;
    }
  }

  int authenticated = 0;
#ifdef EDR_HAVE_OPENSSL_HTTP
  authenticated = config_headers.signature[0] && config_headers.signed_payload_b64[0] &&
                  config_headers.sequence[0] && config_headers.config_hash[0];
#endif
  /* An unsigned legacy response must neither withdraw nor re-ack an override. */
  if (agent->cfg.evidence_cache.configured && !authenticated) {
    edr_agent_report_remote_config_failure(agent, &config_headers, "evidence_cache_requires_signed_policy", now);
    (void)remove(tmp);
    return;
  }
  if (config_headers.config_hash[0] && authenticated &&
      strcmp(agent->applied_remote_config_hash, config_headers.config_hash) == 0) {
    long long sequence = 0;
    (void)edr_agent_parse_config_sequence(config_headers.sequence, &sequence);
    /* The authenticated content hash is the policy identity. A newer
     * delivery sequence still advances anti-rollback state and may be acked,
     * but must not reapply identical collection settings or restart ETW. */
    if (sequence > 0) {
      edr_agent_write_config_sequence_state(agent->cfg.offline.queue_db_path, sequence);
    }
    if (strcmp(agent->applied_remote_config_sequence, config_headers.sequence) != 0) {
      snprintf(agent->applied_remote_config_sequence,
               sizeof(agent->applied_remote_config_sequence), "%s", config_headers.sequence);
      agent->applied_remote_config_status_reported = 0;
    }
    if (!agent->applied_remote_config_status_reported &&
        edr_agent_ack_remote_config(agent, &config_headers) == 0) {
      agent->applied_remote_config_status_reported = 1;
    }
    agent->remote_config_unchanged_count++;
    if (agent->remote_config_last_unchanged_log_ns == 0u ||
        now - agent->remote_config_last_unchanged_log_ns >= 15ULL * 60ULL * 1000000000ULL) {
      fprintf(stderr,
              "[config] verified remote policy unchanged sequence=%s hash=%s skipped=%llu\n",
              config_headers.sequence, config_headers.config_hash,
              (unsigned long long)agent->remote_config_unchanged_count);
      agent->remote_config_last_unchanged_log_ns = now;
    }
    if (download_rc == 0) edr_agent_cache_remote_body(agent, tmp, config_headers.config_hash);
    edr_agent_clear_remote_config_failure();
    (void)remove(tmp);
    return;
  }

  EdrConfig remote;
  memset(&remote, 0, sizeof(remote));
  EdrError ce = edr_config_load(tmp, &remote);
  char fp[80];
  int changed = 0;

  edr_config_fingerprint(tmp, fp, sizeof(fp));
  if (ce != EDR_OK) {
    char parse_reason[96];
    fprintf(stderr, "[config] remote TOML parse failed: %d\n", (int)ce);
    snprintf(parse_reason, sizeof(parse_reason), "remote_config_parse_failed:%d", (int)ce);
    edr_agent_report_remote_config_failure(agent, &config_headers, parse_reason, now);
    (void)remove(tmp);
    return;
  }
  {
    const int managed_bait_requires_signature = remote.policy_v2.ransomware_managed_bait ||
        agent->cfg.policy_v2.ransomware_managed_bait || remote.policy_v2.ransomware_managed_bait_locations[0] ||
        agent->cfg.policy_v2.ransomware_managed_bait_locations[0] ||
        remote.policy_v2.ransomware_managed_bait_interval_s ||
        agent->cfg.policy_v2.ransomware_managed_bait_interval_s;
    int collector_requires_signature = 0;
#ifdef EDR_HAVE_LINUX_COLLECTOR
    collector_requires_signature = edr_linux_collectors_explicit(&remote) || edr_linux_collectors_explicit(&agent->cfg);
#endif
    if (remote.evidence_cache.configured && !authenticated) {
      edr_agent_report_remote_config_failure(agent, &config_headers, "evidence_cache_requires_signed_policy", now);
      edr_config_free_heap(&remote);
      (void)remove(tmp);
      return;
    }
#ifndef EDR_HAVE_SQLITE
    if (remote.evidence_cache.configured) {
      edr_agent_report_remote_config_failure(agent, &config_headers, "evidence_cache_unsupported", now);
      edr_config_free_heap(&remote);
      (void)remove(tmp);
      return;
    }
#endif
    if (!authenticated && (managed_bait_requires_signature || collector_requires_signature)) {
      edr_agent_report_remote_config_failure(agent, &config_headers, managed_bait_requires_signature
          ? "managed_bait_requires_signed_policy" : "linux_collectors_require_signed_policy", now);
      edr_config_free_heap(&remote);
      (void)remove(tmp);
      return;
    }
  }
  agent->managed_bait_policy_pending = 1;
  changed = edr_agent_apply_remote_policy(agent, &remote, tmp);
  const EdrEvidenceCachePolicy next_cache = remote.evidence_cache;
  edr_config_free_heap(&remote);
  if ((changed & EDR_REMOTE_POLICY_COLLECTION_CHANGED) != 0) {
#ifdef EDR_HAVE_LINUX_COLLECTOR
    edr_agent_apply_linux_collectors(agent);
#else
    (void)edr_agent_restart_collector(agent, "remote_policy_changed");
#endif
  }
  if ((changed & EDR_REMOTE_POLICY_DETECTION_CHANGED) != 0) {
    edr_shellcode_detector_shutdown();
    if (edr_shellcode_detector_init(&agent->cfg, agent->event_bus) != EDR_OK) {
      fprintf(stderr, "[config] shellcode detector hot reload failed\n");
    }
    edr_webshell_detector_shutdown();
    if (edr_webshell_detector_init(&agent->cfg, agent->event_bus) != EDR_OK) {
      fprintf(stderr, "[config] webshell detector hot reload failed\n");
    }
  }
  if ((changed & (EDR_REMOTE_POLICY_DETECTION_CHANGED |
                  EDR_REMOTE_POLICY_PMFE_LIFECYCLE_CHANGED)) != 0) {
    int pmfe_should_run = agent->cfg.detection.pmfe_mode != 0 &&
                          agent->cfg.resource_limit.pmfe_scans_per_min > 0u;
    edr_pmfe_bind_config(&agent->cfg);
    if (!pmfe_should_run && edr_pmfe_is_running()) {
      edr_pmfe_shutdown();
      fprintf(stderr, "[config] PMFE stopped by remote policy\n");
    } else if (pmfe_should_run && !edr_pmfe_is_running()) {
      EdrError pe = edr_pmfe_init();
      if (pe != EDR_OK) {
        fprintf(stderr, "[config] PMFE hot reload failed: %d\n", (int)pe);
      } else {
        fprintf(stderr, "[config] PMFE started by remote policy\n");
      }
    }
  }
  agent->applied_rules_hash[0] = '\0';
  edr_local_baseline_runtime_apply_config(&agent->cfg);
  edr_preprocess_apply_config(&agent->cfg);
  edr_resource_reconfigure(&agent->cfg);
  edr_self_protect_apply_config(&agent->cfg);
  {
    long long sequence = 0;
    struct stat persisted;
    const char *source = agent->config_recovery_active && agent->config_recovery_source[0]
                             ? agent->config_recovery_source : agent->config_path;
    (void)edr_agent_parse_config_sequence(config_headers.sequence, &sequence);
    /* A signed omission withdraws any cache override. Publish to writers only
     * after persistence, preserving the previous snapshot on failure. */
    const EdrEvidenceCachePolicy previous_cache = agent->cfg.evidence_cache;
    unsigned char previous_identity[sizeof(agent->cfg.applied_remote_policy)];
    memcpy(previous_identity, &agent->cfg.applied_remote_policy, sizeof(previous_identity));
    agent->cfg.evidence_cache = next_cache;
    snprintf(agent->cfg.applied_remote_policy.version,
             sizeof(agent->cfg.applied_remote_policy.version), "%s", config_headers.policy_version);
    snprintf(agent->cfg.applied_remote_policy.hash,
             sizeof(agent->cfg.applied_remote_policy.hash), "%s", config_headers.config_hash);
    if (sequence > 0) agent->cfg.applied_remote_policy.sequence = (uint64_t)sequence;
    int saved = agent->config_path &&
        edr_config_save_effective_policy(source, agent->config_path, &agent->cfg) == 0;
    if (!saved || edr_agent_save_last_good_config(agent, agent->config_path) != 0) {
      agent->cfg.evidence_cache = previous_cache;
      memcpy(&agent->cfg.applied_remote_policy, previous_identity, sizeof(previous_identity));
      if (saved && edr_config_save_effective_policy(source, agent->config_path, &agent->cfg) != 0)
        fprintf(stderr, "[config] could not restore prior persisted policy after last-good failure\n");
      edr_agent_report_remote_config_failure(agent, &config_headers,
                                             "remote_config_persistence_failed", now);
      /* Keep the old applied identity so the next delivery retries persistence.
       * The live policy may be active; it must not be acknowledged as durable. */
      (void)remove(tmp);
      return;
    }
    if (stat(agent->config_path, &persisted) == 0) agent->config_mtime = persisted.st_mtime;
    edr_agent_clear_config_recovery(agent);
  }
  edr_local_evidence_cache_apply_policy(&agent->cfg.evidence_cache);
  agent->managed_bait_policy_pending = 0;
  edr_ingest_http_set_policy_version(config_headers.policy_version);
  if (config_headers.sequence[0] || config_headers.config_hash[0]) {
    long long seq = 0;
    (void)edr_agent_parse_config_sequence(config_headers.sequence, &seq);
    if (seq > 0) {
      edr_agent_write_config_sequence_state(agent->cfg.offline.queue_db_path, seq);
    }
    snprintf(agent->applied_remote_config_hash, sizeof(agent->applied_remote_config_hash), "%s",
             config_headers.config_hash);
    snprintf(agent->applied_remote_config_sequence, sizeof(agent->applied_remote_config_sequence), "%s",
             config_headers.sequence);
    agent->applied_remote_config_status_reported =
        edr_agent_ack_remote_config(agent, &config_headers) == 0;
    fprintf(stderr, "[config] signed remote policy applied sequence=%s hash=%s rollout=%s/%s\n",
            config_headers.sequence[0] ? config_headers.sequence : "0",
            config_headers.config_hash[0] ? config_headers.config_hash : "-",
            config_headers.rollout_id[0] ? config_headers.rollout_id : "-",
            config_headers.rollout_bucket[0] ? config_headers.rollout_bucket : "-");
  }
  unsigned health_changes = EDR_REMOTE_POLICY_HEALTH_MONITOR_CHANGED;
#ifdef EDR_HAVE_LINUX_COLLECTOR
  health_changes |= EDR_REMOTE_POLICY_COLLECTION_CHANGED;
#endif
  if ((changed & health_changes) != 0 && agent->cfg.health_monitor.enabled && last_health_ns) {
    *last_health_ns = 0u;
    edr_agent_poll_engine_health(agent, last_health_ns, 1);
  }
  edr_agent_cache_remote_body(agent, tmp, config_headers.config_hash);
  (void)remove(tmp);
  edr_agent_clear_remote_config_failure();
  {
    const char *post_reload = getenv("EDR_ATTACK_SURFACE_POST_ON_CONFIG_RELOAD");
    if ((!agent->asurf_enrolled_posted || (post_reload && post_reload[0] == '1')) &&
        agent->cfg.attack_surface.enabled &&
        agent->cfg.agent.endpoint_id[0] && strcmp(agent->cfg.agent.endpoint_id, "auto") != 0) {
      const char *reason = agent->asurf_enrolled_posted ? "remote_config_reload" : "policy_enable_initial";
      edr_agent_queue_attack_surface(reason, now);
      agent->asurf_enrolled_posted = 1;
      fprintf(stderr, "[attack_surface] %s snapshot queued\n", reason);
    }
  }
  {
    uint64_t t0 = edr_monotonic_ns();
    agent->asurf_last_post_ns = t0;
    memset(agent->attack_surface_schedule, 0, sizeof(agent->attack_surface_schedule));
    agent->asurf_last_pending_check_ns = t0;
  }
  {
    int av = AVE_SyncFromEdrConfig(&agent->cfg);
    if (av != AVE_OK && av != AVE_ERR_NOT_INITIALIZED) {
      fprintf(stderr, "[ave] AVE_SyncFromEdrConfig(remote) failed: %d\n", av);
    }
  }
  fprintf(stderr,
          "[config] remote policy applied: preprocessing + event_filter + resource_limit + self_protect + attack_surface tick + ave");
  if (fp[0]) {
    fprintf(stderr, " fingerprint=%s", fp);
  }
  fprintf(stderr, "\n");
}

static void edr_agent_poll_rules(EdrAgent *agent, uint64_t *last_rules_ns) {
  const char *url = getenv("EDR_RULES_URL");
  const char *auto_pull = getenv("EDR_RULES_AUTO_PULL");
  const char *iv = getenv("EDR_RULES_POLL_S");
  int interval = 300;
  uint64_t now;
  char derived[768];
  char tmp[520];
  char fp[80];
  char verify_reason[192];
  const char *base;
  EdrError load_rc;
  EdrAgentConfigHeaders rules_headers;
  if (!agent || !last_rules_ns) {
    return;
  }
  if (auto_pull && (auto_pull[0] == '0' || auto_pull[0] == 'n' || auto_pull[0] == 'N')) {
    return;
  }
  if (!url || !url[0]) {
    base = agent->cfg.platform.relay_url[0]
               ? agent->cfg.platform.relay_url
               : agent->cfg.platform.rest_base_url;
    if (!base[0]) {
      return;
    }
    snprintf(derived, sizeof(derived), "%s/agent/rules.toml", base);
    url = derived;
  }
  if (iv && iv[0]) {
    int v = atoi(iv);
    if (v >= 30 && v <= 86400) {
      interval = v;
    }
  }
  now = edr_monotonic_ns();
  if (!edr_periodic_schedule_due(&agent->maintenance_schedule[1], now, (uint32_t)interval,
                                 agent->cfg.agent.endpoint_id, "rules", 0, 0)) {
    return;
  }
  *last_rules_ns = now;

#ifdef _WIN32
  {
    const char *t = getenv("TEMP");
    if (!t || !t[0]) {
      t = ".";
    }
    snprintf(tmp, sizeof(tmp), "%s\\edr_preprocess_rules_%lu.toml", t,
             (unsigned long)GetCurrentProcessId());
  }
#else
  snprintf(tmp, sizeof(tmp), "/tmp/edr_preprocess_rules_%d.toml", (int)getpid());
#endif
  memset(&rules_headers, 0, sizeof(rules_headers));
  if (edr_agent_download_text_file(url, tmp, 1024u * 1024u, "preprocess rules", &rules_headers) != 0) {
    return;
  }
  verify_reason[0] = '\0';
  if (edr_agent_rules_signature_required() &&
      (!rules_headers.signature[0] || !rules_headers.signed_payload_b64[0] ||
       !rules_headers.sequence[0] || !rules_headers.config_hash[0])) {
    snprintf(verify_reason, sizeof(verify_reason), "missing signed rules headers");
  } else if (edr_agent_verify_config_headers(
                 &agent->cfg, agent->cfg.offline.queue_db_path, tmp,
                 &rules_headers, verify_reason, sizeof(verify_reason)) != 0) {
    /* verify_reason is populated by the shared policy verifier. */
  }
  if (verify_reason[0]) {
    fprintf(stderr, "[emit_rules] remote rules signature rejected: %s\n", verify_reason);
    (void)remove(tmp);
    return;
  }
  if (rules_headers.config_hash[0] &&
      strcmp(agent->applied_rules_hash, rules_headers.config_hash) == 0) {
    (void)remove(tmp);
    return;
  }
  fp[0] = '\0';
  edr_config_fingerprint(tmp, fp, sizeof(fp));
  load_rc = edr_config_load_preprocessing_rules(tmp, &agent->cfg);
  (void)remove(tmp);
  if (load_rc != EDR_OK) {
    fprintf(stderr, "[emit_rules] remote rules rejected: rc=%d\n", (int)load_rc);
    return;
  }
  agent->applied_rules_hash[0] = '\0';
  edr_local_baseline_runtime_apply_config(&agent->cfg);
  edr_preprocess_apply_config(&agent->cfg);
  snprintf(agent->applied_rules_hash, sizeof(agent->applied_rules_hash), "%s", rules_headers.config_hash);
  fprintf(stderr, "[emit_rules] remote rules hot-reloaded: version=%s rules=%u fingerprint=%s\n",
          agent->cfg.preprocessing.rules_version[0]
              ? agent->cfg.preprocessing.rules_version
              : "unknown",
          agent->cfg.preprocessing.rules_count, fp[0] ? fp : "unknown");
}

static void edr_agent_poll_p0_bundle(EdrAgent *agent, uint64_t *last_p0_bundle_ns) {
  const char *url = getenv("EDR_P0_BUNDLE_URL");
  const char *auto_pull = getenv("EDR_P0_BUNDLE_AUTO_PULL");
  const char *iv = getenv("EDR_P0_BUNDLE_POLL_S");
  int interval = 1800;
  uint64_t now;
  char derived[768];
  char tmp[520];
  char dst[2048];
  const char *base;
  if (!agent || !last_p0_bundle_ns) {
    return;
  }
  if (auto_pull && (auto_pull[0] == '0' || auto_pull[0] == 'n' || auto_pull[0] == 'N')) {
    return;
  }
  if (!url || !url[0]) {
    base = agent->cfg.platform.relay_url[0]
               ? agent->cfg.platform.relay_url
               : agent->cfg.platform.rest_base_url;
    if (!base[0]) {
      return;
    }
    snprintf(derived, sizeof(derived), "%s/agent/p0-bundle.enc", base);
    url = derived;
  }
  if (iv && iv[0]) {
    int v = atoi(iv);
    if (v >= 60 && v <= 86400) {
      interval = v;
    }
  }
  now = edr_monotonic_ns();
  if (!edr_periodic_schedule_due(&agent->maintenance_schedule[2], now, (uint32_t)interval,
                                 agent->cfg.agent.endpoint_id, "p0_bundle",
                                 !edr_p0_rule_ir_is_ready(), 0)) {
    return;
  }
  *last_p0_bundle_ns = now;

  if (edr_p0_bundle_dst_path(dst, sizeof(dst)) != 0 || !dst[0]) {
    fprintf(stderr, "[p0_rule_ir] remote bundle rejected: cannot resolve destination path\n");
    return;
  }
  if (!edr_p0_rule_ir_prepare_download_path(dst)) {
    fprintf(stderr, "[p0_rule_ir] remote bundle rejected: cache parent unavailable or unsafe: %s\n", dst);
    return;
  }
#ifdef _WIN32
  if ((size_t)snprintf(tmp, sizeof(tmp), "%s.staged.%lu.%llu", dst,
                       (unsigned long)GetCurrentProcessId(),
                       (unsigned long long)edr_monotonic_ns()) >= sizeof(tmp)) {
#else
  if ((size_t)snprintf(tmp, sizeof(tmp), "%s.staged.%ld.%llu", dst, (long)getpid(),
                       (unsigned long long)edr_monotonic_ns()) >= sizeof(tmp)) {
#endif
    fprintf(stderr, "[p0_rule_ir] remote bundle rejected: staged path too long\n");
    return;
  }

  if (edr_agent_download_text_file(url, tmp, 4u * 1024u * 1024u, "P0 bundle", NULL) != 0) {
    return;
  }
  EdrP0RuleIrBinding before = {0}, after = {0};
  (void)edr_p0_rule_ir_get_binding(&before);
  if (!edr_p0_rule_ir_install_staged_bundle(tmp, dst)) {
    fprintf(stderr, "[p0_rule_ir] remote bundle rejected or install failed: %s\n", dst);
    (void)remove(tmp);
    return;
  }
  if (edr_p0_rule_ir_get_binding(&after) && before.snapshot_epoch != after.snapshot_epoch) {
    /* The manifest may have polled just before this IR changed. Recheck it
     * in its own maintenance slot; the normal cadence still bounds retries. */
    agent->maintenance_schedule[3].next_ns = now;
  }
  {
    const char *source = "";
    const char *sha = "";
    size_t plain_size = 0u;
    (void)edr_p0_rule_ir_get_bundle_info(&source, &plain_size, &sha);
    fprintf(stderr, "[p0_rule_ir] remote bundle applied: rules=%d sha256=%s source=%s\n",
            edr_p0_rule_ir_rule_count(), sha && sha[0] ? sha : "unknown",
            source && source[0] ? source : dst);
    (void)plain_size;
  }
}

static void edr_agent_poll_sensor_interest(EdrAgent *agent, uint64_t *last_sensor_interest_ns) {
  const char *url = getenv("EDR_SENSOR_INTEREST_URL");
  const char *auto_pull = getenv("EDR_SENSOR_INTEREST_AUTO_PULL");
  int interval = 1800;
  const char *iv = getenv("EDR_SENSOR_INTEREST_POLL_S");
  uint64_t now;
  char derived[768];
  char tmp[520];
  if (!agent || !last_sensor_interest_ns) {
    return;
  }
  if (auto_pull && (auto_pull[0] == '0' || auto_pull[0] == 'n' || auto_pull[0] == 'N')) {
    return;
  }
  if (!url || !url[0]) {
    const char *base = agent->cfg.platform.relay_url[0]
                           ? agent->cfg.platform.relay_url
                           : agent->cfg.platform.rest_base_url;
    if (!base[0]) {
      return;
    }
    snprintf(derived, sizeof(derived), "%s/agent/sensor-interest.json", base);
    url = derived;
  }
  if (iv && iv[0]) {
    int v = atoi(iv);
    if (v >= 60 && v <= 86400) {
      interval = v;
    }
  }
  now = edr_monotonic_ns();
  EdrSensorInterestStatus sensor_status;
  memset(&sensor_status, 0, sizeof(sensor_status));
  edr_sensor_interest_get_status(&sensor_status);
  if (!edr_periodic_schedule_due(&agent->maintenance_schedule[3], now, (uint32_t)interval,
                                 agent->cfg.agent.endpoint_id, "sensor_interest",
                                 !sensor_status.loaded, 0)) {
    return;
  }
  *last_sensor_interest_ns = now;

#ifdef _WIN32
  {
    const char *t = getenv("TEMP");
    if (!t || !t[0]) {
      t = ".";
    }
    snprintf(tmp, sizeof(tmp), "%s\\edr_sensor_interest_%lu.json", t, (unsigned long)GetCurrentProcessId());
    if (edr_agent_download_text_file(url, tmp, 1024u * 1024u, "sensor interest", NULL) != 0) {
      return;
    }
  }
#else
  {
    snprintf(tmp, sizeof(tmp), "/tmp/edr_sensor_interest_%d.json", (int)getpid());
    if (edr_agent_download_text_file(url, tmp, 1024u * 1024u, "sensor interest", NULL) != 0) {
      return;
    }
  }
#endif
  if (edr_sensor_interest_replace_manifest_from_file(tmp) == 0) {
    fprintf(stderr, "[sensor_interest] remote manifest applied\n");
  }
  (void)remove(tmp);
}

static void edr_agent_queue_attack_surface(const char *reason, uint64_t now_ns) {
  char command_id[96];
  char payload[192];
  snprintf(command_id, sizeof(command_id), "auto-asurf-%llu",
           (unsigned long long)(now_ns / 1000000ULL));
  snprintf(payload, sizeof(payload), "{\"reason\":\"%s\"}", reason ? reason : "periodic");
  edr_command_on_internal_envelope(command_id, "GET_ATTACK_SURFACE",
                                   (const uint8_t *)payload, strlen(payload), NULL);
}

/**
 * Full attack-surface collection requires a signed REFRESH_ATTACK_SURFACE
 * task from the platform; drain any ETW flush flag here without queuing
 * unsigned internal GET_ATTACK_SURFACE commands that egress policy rejects.
 */
static void edr_agent_poll_attack_surface(EdrAgent *agent) {
  if (!agent || agent->shutdown) {
    return;
  }
  const EdrConfig *cfg = &agent->cfg;
  if (!cfg->attack_surface.enabled || !cfg->attack_surface.etw_refresh_triggers_snapshot) {
    return;
  }
  uint32_t ds = cfg->attack_surface.etw_refresh_debounce_s;
  if (ds < 1u) ds = 1u;
  if (ds > 300u) ds = 300u;
  (void)edr_attack_surface_take_etw_flush(edr_monotonic_ns(), (uint64_t)ds * 1000000000ULL);
}
