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
  if (!ordinary_page_scope(request, &page) || !cJSON_IsObject(root) ||
      cJSON_GetArraySize(root) != (page.p0_script_post_v1 ? 8 : 7) ||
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
      (!rows->child && (edr_ordinary_page_is_script(&page) || page.consumed || cJSON_IsTrue(cut))) ||
      (page.p0_script_v1 && page.scope.until_ns == page.scope.source_time_ns &&
       (cJSON_IsTrue(cut) || cJSON_GetArraySize(rows) != 1)) ||
      (edr_ordinary_page_is_script(&page) && cJSON_IsTrue(cut) &&
       (uint32_t)cJSON_GetArraySize(rows) == page.scope.limit - page.consumed) ||
      (uint32_t)cJSON_GetArraySize(rows) > page.scope.limit - page.consumed) return NULL;

  uint64_t planned_until = (uint64_t)page.scope.until_ns;
  if (page.p0_script_post_v1) {
    const cJSON *window = cJSON_GetObjectItemCaseSensitive(root, "script_window");
    if (!cJSON_IsObject(window) || cJSON_GetArraySize(window) != 2 ||
        !cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(window, "interrupted")) ||
        !window_decimal(window, "planned_until_ns", INT64_MAX, &planned_until) ||
        planned_until <= (uint64_t)page.scope.source_time_ns ||
        planned_until - (uint64_t)page.scope.source_time_ns > ALERT_WINDOW_RADIUS_NS) return NULL;
  }
  uint64_t previous_first = (uint64_t)page.after_first_ns, previous_seq = page.after_host_seq;
  uint64_t next_seq = page.consumed + 1u;
  uint32_t pending_index = 0, pending_total = 0;
  const char *pending_digest = NULL, *pending_source = NULL;
  const cJSON *row;
  cJSON_ArrayForEach(row, rows) {
    static const struct { const char *key; size_t cap; } fields[] = {
      {"source_event_id", EDR_BR_ID_LEN}, {"path", EDR_BR_STR_LONG}, {"old_path", EDR_BR_STR_LONG},
      {"cmdline", ORDINARY_CMDLINE_CAP}, {"net_dst", 64}, {"dns_query", EDR_BR_STR_MID}, {"reg_key", ORDINARY_REG_CAP},
      {"reg_op", 32}, {"task_path", ORDINARY_TASK_CAP}, {"logon_id", 64}
    };
    uint64_t first, last, seq;
    uint32_t type;
    const cJSON *part = cJSON_GetObjectItemCaseSensitive(row, "script_part");
    if (!cJSON_IsObject(row) || cJSON_GetArraySize(row) != (part ? 17 : 16) ||
        (part && !page.p0_script_post_v1) ||
        !window_decimal(row, "first_ns", (uint64_t)page.scope.until_ns, &first) ||
        !window_decimal(row, "last_ns", INT64_MAX, &last) || last < first || last < (uint64_t)page.scope.from_ns ||
        !window_decimal(row, "host_seq", INT64_MAX, &seq) ||
        first > planned_until || first < previous_first || (first == previous_first && seq <= previous_seq) ||
        !window_uint(row, "type", 1, UINT32_MAX, &type) || !ordinary_history_type_selected(type) ||
        !result_integer(row, "count", 1, UINT32_MAX, NULL) ||
        !result_integer(row, "net_dport", 0, UINT16_MAX, NULL)) return NULL;
    for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
      const char *text = window_string(row, fields[i].key);
      size_t cap = fields[i].cap;
      if (edr_ordinary_page_is_script(&page)) {
        if (!strcmp(fields[i].key, "cmdline")) cap = sizeof(((EdrBehaviorRecord *)0)->script_snippet);
        else if (strcmp(fields[i].key, "source_event_id")) cap = 1;
      }
      if (!text || strlen(text) >= cap) return NULL;
    }
    if (edr_ordinary_page_is_script(&page)) {
      const char *source = window_string(row, "source_event_id");
      const char *script = window_string(row, "cmdline");
      if (type != EDR_EVENT_SCRIPT_POWERSHELL || last != first || seq != next_seq++ ||
          !window_identifier(source, EDR_BR_ID_LEN - 1u) || !*script || !strncmp(script, "enc:v1:", 7) ||
          !strcmp(script, "[ENCRYPTED_INTEGRITY_ERROR]") || !strcmp(script, "[ENCRYPTED_CRYPTO_UNAVAILABLE]") ||
          !result_integer(row, "count", 1, 1, NULL) || !result_integer(row, "net_dport", 0, 0, NULL) ||
          (page.p0_script_v1 && seq == 1
               ? first != (uint64_t)page.scope.source_time_ns || strcmp(source, page.scope.source_event_id)
               : first <= (uint64_t)page.scope.source_time_ns || !strcmp(source, page.scope.source_event_id)))
        return NULL;
      uint32_t index = 0, total = 0;
      const char *digest = part ? window_string(part, "sha256") : NULL;
      if (part && (!cJSON_IsObject(part) || cJSON_GetArraySize(part) != 3 ||
          !window_uint(part, "total", 2, 65, &total) || !window_uint(part, "index", 1, total, &index) ||
          !edr_window_hex(digest, 64) || seq + total - index > page.scope.limit)) return NULL;
      if (pending_index) {
        if (index != pending_index || first != previous_first || total != pending_total ||
            strcmp(pending_source, source) || strcmp(pending_digest, digest)) return NULL;
      } else {
        if (index > 1 && (row != rows->child || index > seq || first != previous_first)) return NULL;
        for (const cJSON *seen = rows->child; seen != row; seen = seen->next)
          if (!strcmp(source, window_string(seen, "source_event_id"))) return NULL;
      }
      pending_index = index < total ? index + 1u : 0u;
      pending_digest = digest;
      pending_total = total;
      pending_source = source;
    }
    previous_first = first;
    previous_seq = seq;
  }
  if (pending_index && !cJSON_IsTrue(cut)) return NULL;
  return cJSON_Duplicate(root, 1);
}
