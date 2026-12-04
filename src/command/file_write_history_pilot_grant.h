#ifndef EDR_FILE_WRITE_HISTORY_PILOT_GRANT_H
#define EDR_FILE_WRITE_HISTORY_PILOT_GRANT_H

/* One-shot, local laboratory reader. The regular service registers no remote
 * command and never sends these rows to a command-result or telemetry sink. */
#include "local_history_grant.h"

#define HISTORY_PILOT_COMMAND "file_write_history_v1"

static int history_pilot_scope(const cJSON *request, const EdrConfig *cfg,
                               EdrFileWriteHistoryQuery *q) {
  uint64_t from, until;
  const char *tenant = window_string(request, "tenant_id");
  const char *endpoint = window_string(request, "endpoint_id");
  if (cJSON_GetArraySize(request) != 9 ||
      !window_identifier(tenant, sizeof(q->tenant_id) - 1u) ||
      !window_identifier(endpoint, sizeof(q->endpoint_id) - 1u) ||
      strcmp(tenant, cfg->agent.tenant_id) || strcmp(endpoint, cfg->agent.endpoint_id) ||
      !window_uint(request, "pid", 1, UINT32_MAX, &q->pid) ||
      !window_uint(request, "limit", 1, 50, &q->limit) ||
      !window_uint(request, "max_bytes", 512, 8192, &q->max_bytes) ||
      !window_decimal(request, "process_start_key", UINT64_MAX, &q->process_start_key) ||
      !window_decimal(request, "process_creation_filetime_100ns", UINT64_MAX, &q->process_creation_filetime_100ns) ||
      !window_decimal(request, "from_ns", INT64_MAX, &from) ||
      !window_decimal(request, "until_ns", INT64_MAX, &until) ||
      from > until || until - from > UINT64_C(14400000000000)) return 0;
  memcpy(q->tenant_id, tenant, strlen(tenant) + 1u);
  memcpy(q->endpoint_id, endpoint, strlen(endpoint) + 1u);
  q->from_ns = (int64_t)from;
  q->until_ns = (int64_t)until;
  return 1;
}

/* No task state is touched before authenticating exact bytes, endpoint,
 * purpose and deadline. The receipt file is private, exclusive, and separate
 * from the normal command ledger. The latter keeps only a terminal status. */
static int history_pilot_consume(const EdrConfig *cfg, const char *cache_path,
                                 const char *wire) {
  if (!cfg || !cache_path) return -1;
  EdrFileWriteHistoryQuery query = {0};
  EdrSoarCommandMeta meta = {0};
  char id[41];
  cJSON *scope = history_pilot_authorize(wire, HISTORY_PILOT_COMMAND, &meta, id);
  int result = -1;
  query.expires_unix_ms = meta.issued_at_unix_ms + meta.deadline_ms;
  if (!cJSON_IsObject(scope) || !history_pilot_scope(scope, cfg, &query)) goto done;
  if (edr_command_state_replay_begin_policy(id, HISTORY_PILOT_COMMAND, &meta, 0, NULL, NULL) !=
      EDR_COMMAND_STATE_BEGIN_READY) goto done;
  char detail[8193] = {0};
  int rc = edr_local_evidence_cache_query_file_write_history_json(&query, detail, sizeof(detail));
  const int64_t finished = history_pilot_now_ms();
  if (!rc && finished >= meta.issued_at_unix_ms && finished < query.expires_unix_ms)
    rc = history_pilot_publish(cache_path, ".file-write-history-receipt.json", id, detail);
  else rc = -1;
  if (edr_command_state_finish_once(id, HISTORY_PILOT_COMMAND, &meta, rc ? "failed" : "success",
          rc ? 3 : 1, rc ? 1 : 0, "", "", 0) == 0 && rc == 0) result = 0;
done:
  cJSON_Delete(scope);
  return result;
}
#endif
