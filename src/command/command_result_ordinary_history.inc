#include "../storage/ordinary_history_fields.h"

/* Closed projection of the v1 ordinary columns. No arbitrary object, extra
 * field, repeated key or unbound continuation can pass the durable outbox. */
static cJSON *result_ordinary_page(const cJSON *root, const cJSON *contract,
                                   const EdrCommandResultAuthorization *auth) {
  const cJSON *request = cJSON_GetObjectItemCaseSensitive(contract, "request");
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(root, "rows");
  const cJSON *cut = cJSON_GetObjectItemCaseSensitive(root, "output_truncated");
  const char *snapshot = window_string(root, "snapshot_sha256");
  EdrOrdinaryHistoryPageQuery page;
  if (!ordinary_page_scope(request, &page) || !cJSON_IsObject(root) || cJSON_GetArraySize(root) != 7 ||
      strcmp(result_text(root, "schema"), "edr.ordinary-history.v2") ||
      !cJSON_Compare(cJSON_GetObjectItemCaseSensitive(root, "scope"), request, 1) ||
      auth->expires_unix_ms <= 0 || auth->expires_unix_ms > page.expires_unix_ms ||
      strcmp(auth->tenant_id, page.scope.tenant_id) || strcmp(auth->endpoint_id, page.scope.endpoint_id) ||
      !strcmp(auth->command_id, page.previous_task_id) ||
      !result_integer(contract, "max_bytes", page.scope.max_bytes, page.scope.max_bytes, NULL) ||
      !result_integer(contract, "max_rows", page.scope.limit, page.scope.limit, NULL) ||
      !edr_window_hex(snapshot, 64) || (page.consumed && strcmp(snapshot, page.snapshot_sha256)) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")) ||
      !result_integer(root, "integrity_errors", 0, 0, NULL) || !cJSON_IsBool(cut) || !cJSON_IsArray(rows) ||
      (!rows->child && (page.p0_script_v1 || page.consumed || cJSON_IsTrue(cut))) ||
      (page.p0_script_v1 && page.scope.until_ns == page.scope.source_time_ns &&
       (cJSON_IsTrue(cut) || cJSON_GetArraySize(rows) != 1)) ||
      (page.p0_script_v1 && cJSON_IsTrue(cut) &&
       (uint32_t)cJSON_GetArraySize(rows) == page.scope.limit - page.consumed) ||
      (uint32_t)cJSON_GetArraySize(rows) > page.scope.limit - page.consumed) return NULL;

  uint64_t previous_first = (uint64_t)page.after_first_ns, previous_seq = page.after_host_seq;
  uint64_t next_seq = page.consumed + 1u;
  const cJSON *row;
  cJSON_ArrayForEach(row, rows) {
    static const struct { const char *key; size_t cap; } fields[] = {
      {"source_event_id", EDR_BR_ID_LEN}, {"path", EDR_BR_STR_LONG}, {"old_path", EDR_BR_STR_LONG},
      {"cmdline", ORDINARY_CMDLINE_CAP}, {"net_dst", 64}, {"dns_query", EDR_BR_STR_MID}, {"reg_key", ORDINARY_REG_CAP},
      {"reg_op", 32}, {"task_path", ORDINARY_TASK_CAP}, {"logon_id", 64}
    };
    uint64_t first, last, seq;
    uint32_t type;
    if (!cJSON_IsObject(row) || cJSON_GetArraySize(row) != 16 ||
        !window_decimal(row, "first_ns", (uint64_t)page.scope.until_ns, &first) ||
        !window_decimal(row, "last_ns", INT64_MAX, &last) || last < first || last < (uint64_t)page.scope.from_ns ||
        !window_decimal(row, "host_seq", INT64_MAX, &seq) ||
        first < previous_first || (first == previous_first && seq <= previous_seq) ||
        !window_uint(row, "type", 1, UINT32_MAX, &type) || !ordinary_history_type_selected(type) ||
        !result_integer(row, "count", 1, UINT32_MAX, NULL) ||
        !result_integer(row, "net_dport", 0, UINT16_MAX, NULL)) return NULL;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
      const char *text = window_string(row, fields[i].key);
      size_t cap = fields[i].cap;
      if (page.p0_script_v1) {
        if (!strcmp(fields[i].key, "cmdline")) cap = sizeof(((EdrBehaviorRecord *)0)->script_snippet);
        else if (strcmp(fields[i].key, "source_event_id")) cap = 1;
      }
      if (!text || strlen(text) >= cap) return NULL;
    }
    if (page.p0_script_v1) {
      const char *source = window_string(row, "source_event_id");
      const char *script = window_string(row, "cmdline");
      if (type != EDR_EVENT_SCRIPT_POWERSHELL || last != first || seq != next_seq++ ||
          !window_identifier(source, EDR_BR_ID_LEN - 1u) || !*script || !strncmp(script, "enc:v1:", 7) ||
          !strcmp(script, "[ENCRYPTED_INTEGRITY_ERROR]") || !strcmp(script, "[ENCRYPTED_CRYPTO_UNAVAILABLE]") ||
          !result_integer(row, "count", 1, 1, NULL) || !result_integer(row, "net_dport", 0, 0, NULL) ||
          (seq == 1 ? first != (uint64_t)page.scope.source_time_ns || strcmp(source, page.scope.source_event_id)
                    : first <= (uint64_t)page.scope.source_time_ns || !strcmp(source, page.scope.source_event_id)))
        return NULL;
      for (const cJSON *seen = rows->child; seen != row; seen = seen->next)
        if (!strcmp(source, window_string(seen, "source_event_id"))) return NULL;
    }
    previous_first = first;
    previous_seq = seq;
  }
  return cJSON_Duplicate(root, 1);
}
