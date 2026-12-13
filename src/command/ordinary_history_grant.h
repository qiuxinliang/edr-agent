#ifndef EDR_ORDINARY_HISTORY_GRANT_H
#define EDR_ORDINARY_HISTORY_GRANT_H

/* Authenticated, generation-bound local ordinary-history query consumer (WP8).
 * Verifies Ed25519 signature, command domain, endpoint identity, replay policy,
 * and closed scope before reading .ordinary-history or writing the private
 * ACL-protected receipt file. */
#include "local_history_grant.h"
#include "edr/local_evidence_cache.h"
#include <stdlib.h>

#define ORDINARY_HISTORY_COMMAND "ordinary_history_v1"
#define ORDINARY_HISTORY_GRANT_ENV "EDR_ORDINARY_HISTORY_GRANT"
#define ORDINARY_HISTORY_RECEIPT ".ordinary-history-receipt.json"

typedef struct EdrOrdinaryHistoryGrantScope {
  char tenant_id[128];
  char endpoint_id[128];
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t from_ns;
  int64_t until_ns;
  uint32_t limit;
  uint32_t max_bytes;
  int64_t expires_unix_ms;
} EdrOrdinaryHistoryGrantScope;

static int ordinary_decimal_or_zero(const cJSON *object, const char *key,
                                    uint64_t max, uint64_t *result) {
  const char *s = window_string(object, key);
  if (s && strcmp(s, "0") == 0) {
    *result = 0u;
    return 1;
  }
  return window_decimal(object, key, max, result);
}

static int ordinary_history_grant_scope(const cJSON *request, const EdrConfig *cfg,
                                        EdrOrdinaryHistoryGrantScope *q) {
  uint64_t from = 0u, until = 0u;
  const char *tenant = window_string(request, "tenant_id");
  const char *endpoint = window_string(request, "endpoint_id");
  if (!request || !cfg || !q || cJSON_GetArraySize(request) != 9 ||
      !window_identifier(tenant, sizeof(q->tenant_id) - 1u) ||
      !window_identifier(endpoint, sizeof(q->endpoint_id) - 1u) ||
      strcmp(tenant, cfg->agent.tenant_id) != 0 ||
      strcmp(endpoint, cfg->agent.endpoint_id) != 0 ||
      !window_uint(request, "pid", 0u, UINT32_MAX, &q->pid) ||
      !window_uint(request, "limit", 1u, 200u, &q->limit) ||
      !window_uint(request, "max_bytes", 512u, 8192u, &q->max_bytes) ||
      !ordinary_decimal_or_zero(request, "process_start_key", UINT64_MAX,
                                &q->process_start_key) ||
      !ordinary_decimal_or_zero(request, "process_creation_filetime_100ns",
                                UINT64_MAX,
                                &q->process_creation_filetime_100ns) ||
      !window_decimal(request, "from_ns", INT64_MAX, &from) ||
      !window_decimal(request, "until_ns", INT64_MAX, &until) ||
      from == 0u || from > until || until - from > UINT64_C(1800000000000)) {
    return 0;
  }
  if (q->pid == 0u) {
    if (q->process_start_key != 0u || q->process_creation_filetime_100ns != 0u) {
      return 0;
    }
  } else if (q->process_start_key == 0u || q->process_creation_filetime_100ns == 0u) {
    return 0;
  }
  memcpy(q->tenant_id, tenant, strlen(tenant) + 1u);
  memcpy(q->endpoint_id, endpoint, strlen(endpoint) + 1u);
  q->from_ns = (int64_t)from;
  q->until_ns = (int64_t)until;
  return 1;
}

static int ordinary_history_grant_consume(const EdrConfig *cfg,
                                          const char *cache_path,
                                          const char *wire) {
  if (!cfg || !cache_path || !wire) return -1;
  EdrOrdinaryHistoryGrantScope query = {0};
  EdrSoarCommandMeta meta = {0};
  char id[41] = {0};
  cJSON *scope = history_pilot_authorize(wire, ORDINARY_HISTORY_COMMAND, &meta, id);
  char *detail = NULL;
  int result = -1;
  query.expires_unix_ms = meta.issued_at_unix_ms + (int64_t)meta.deadline_ms;
  if (!cJSON_IsObject(scope) || !ordinary_history_grant_scope(scope, cfg, &query)) {
    goto done;
  }
  if (edr_command_state_replay_begin_policy(id, ORDINARY_HISTORY_COMMAND, &meta,
                                            0, NULL, NULL) !=
      EDR_COMMAND_STATE_BEGIN_READY) {
    goto done;
  }
  detail = (char *)calloc((size_t)query.max_bytes + 1u, 1u);
  if (!detail) goto done;
  int rc = edr_local_evidence_cache_query_ordinary_history_receipt_json(
      query.tenant_id, query.endpoint_id, query.pid, query.process_start_key,
      query.process_creation_filetime_100ns, query.from_ns, query.until_ns,
      query.limit, detail, (size_t)query.max_bytes + 1u);
  const int64_t finished = history_pilot_now_ms();
  if (rc == 0 && finished >= meta.issued_at_unix_ms &&
      finished < query.expires_unix_ms) {
    rc = history_pilot_publish(cache_path, ORDINARY_HISTORY_RECEIPT, id, detail);
  } else {
    rc = -1;
  }
  if (edr_command_state_finish_once(id, ORDINARY_HISTORY_COMMAND, &meta,
                                    rc ? "failed" : "success", rc ? 3 : 1,
                                    rc ? 1 : 0, "", "", 0) == 0 &&
      rc == 0) {
    result = 0;
  }
done:
  free(detail);
  cJSON_Delete(scope);
  return result;
}

#endif
