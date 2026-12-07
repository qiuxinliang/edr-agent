/* Called only after checking the signed purpose, command type and byte cap.
 * Validate the entire closed receipt before copying it into the durable result.
 * Every allowed key is required on its branch, so an extra or missing key fails. */
static int window_literal_ip(const char *address) {
  unsigned char binary[16];
  if (!address || !*address || strchr(address, '%')) return 0;
#ifdef _WIN32
  return InetPtonA(AF_INET, address, binary) == 1 || InetPtonA(AF_INET6, address, binary) == 1;
#else
  return inet_pton(AF_INET, address, binary) == 1 || inet_pton(AF_INET6, address, binary) == 1;
#endif
}

static int window_result_row(const cJSON *row, const EdrAlertWindowQuery *q, uint64_t from, uint64_t until,
                             const cJSON *rows) {
  uint64_t stamp, start, birth;
  uint32_t pid, slot = 0, port;
  const char *id = NULL;
  if (!cJSON_IsObject(row) || !window_decimal(row, "event_time_ns", INT64_MAX, &stamp) || stamp < from ||
      stamp > until || stamp < (uint64_t)q->from_ns || stamp > (uint64_t)q->until_ns ||
      !window_uint(row, "pid", 1, UINT32_MAX, &pid) || pid != q->pid ||
      !window_decimal(row, "process_start_key", UINT64_MAX, &start) || start != q->process_start_key ||
      !window_decimal(row, "process_creation_filetime_100ns", UINT64_MAX, &birth) ||
      birth != q->process_creation_filetime_100ns)
    return 0;
  const char *phase = result_text(row, "phase");
  if (!strcmp(phase, "pre")) {
    if (stamp > (uint64_t)q->source_time_ns || !window_uint(row, "slot", q->pre_start_slot, 31, &slot)) return 0;
  } else if (!strcmp(phase, "post")) {
    if (q->pre_snapshot_sha256) return 0;
    id = window_string(row, "fact_id");
    if (stamp < (uint64_t)q->source_time_ns || !id || strlen(id) != 64 || strspn(id, "0123456789abcdef") != 64)
      return 0;
  } else
    return 0;
  for (const cJSON *prior = rows->child; prior != row; prior = prior->next) {
    uint32_t previous;
    if (id ? !strcmp(id, result_text(prior, "fact_id"))
           : (window_uint(prior, "slot", 0, 31, &previous) && (q->pre_snapshot_sha256 ? previous >= slot : previous == slot)))
      return 0;
  }
  if (!strcmp(q->kind, "network") || !strcmp(q->kind, "network_port"))
    return cJSON_GetArraySize(row) == 8 && window_literal_ip(window_string(row, "remote_ip")) &&
           window_uint(row, "remote_port", 1, 65535, &port) && (!q->remote_port || port == q->remote_port);
  if (!strcmp(q->kind, "file_write")) {
    const char *path = window_string(row, "file_path");
    const char *quality = result_text(row, "file_path_quality");
    if (cJSON_GetArraySize(row) != 8 || !path) return 0;
    size_t len = strlen(path);
    if (len >= (id ? EDR_BR_STR_LONG : 256u)) return 0;
    if (!len) return !strcmp(quality, "missing");
    if (!strcmp(quality, "observed")) return !id && len < 255u;
    return result_member(quality, "truncated|unconfirmed");
  }
  const char *op = result_text(row, "registry_op");
  const char *value = window_string(row, "registry_value");
  const int transition = edr_registry_transition_window(q->kind);
  if (cJSON_GetArraySize(row) != 9 + transition || !*result_text(row, "registry_key") || !value ||
      !result_member(op, "set_value|create_key|delete_key|delete_value")) return 0;
  if (!transition) return 1;
  const cJSON *metadata = cJSON_GetObjectItemCaseSensitive(row, EDR_REGISTRY_TRANSITION_KIND);
  if (!edr_registry_transition_valid(metadata, op, 1)) return 0;
  if (!strcmp(edr_registry_transition_string(metadata, "source"), "unknown"))
    return *value || strcmp(op, "delete_value");
  return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(metadata, "default_name_observed")) == !*value;
}

static cJSON *result_alert_window(const cJSON *root, const cJSON *contract,
                                  const EdrCommandResultAuthorization *auth) {
  EdrAlertWindowQuery scope = {0}, echo = {0};
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(root, "rows");
  const cJSON *gaps = cJSON_GetObjectItemCaseSensitive(root, "gap_reasons");
  const cJSON *gap_detail = cJSON_GetObjectItemCaseSensitive(root, "window_gap_detail");
  const cJSON *coverage_gaps = cJSON_GetObjectItemCaseSensitive(root, "coverage_gaps");
  const cJSON *scan = cJSON_GetObjectItemCaseSensitive(root, "scan_limited");
  const cJSON *truncated = cJSON_GetObjectItemCaseSensitive(root, "output_truncated");
  if (!cJSON_IsObject(root) || !window_scope(cJSON_GetObjectItemCaseSensitive(contract, "request"), &scope) ||
      strcmp(result_text(root, "schema"), scope.pre_snapshot_sha256 ? EDR_WINDOW_PRE_PAGE_SCHEMA : "edr.alert-window.v1") ||
      strcmp(scope.endpoint_id, auth->endpoint_id) || strcmp(scope.tenant_id, auth->tenant_id) ||
      !result_integer(contract, "max_bytes", scope.max_bytes, scope.max_bytes, NULL) ||
      !result_integer(contract, "max_rows", scope.limit, scope.limit, NULL) ||
      !window_scope(cJSON_GetObjectItemCaseSensitive(root, "scope"), &echo) || !window_same_scope(&scope, &echo) ||
      !cJSON_IsArray(rows) || (unsigned)cJSON_GetArraySize(rows) > scope.limit || !cJSON_IsBool(scan) ||
      !cJSON_IsBool(truncated) || !cJSON_IsArray(gaps) || cJSON_GetArraySize(gaps) < 1 ||
      cJSON_GetArraySize(gaps) > 5)
    return NULL;
  const int audit = edr_registry_audit_window(scope.kind);
  if (audit) {
    const cJSON *limits = cJSON_GetObjectItemCaseSensitive(root, "output_limits");
    const cJSON *row_limit = cJSON_GetObjectItemCaseSensitive(limits, "row_limit_hit");
    const cJSON *byte_limit = cJSON_GetObjectItemCaseSensitive(limits, "byte_limit_hit");
    if (!cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")) ||
        !cJSON_IsObject(limits) || cJSON_GetArraySize(limits) != 2 ||
        !cJSON_IsBool(row_limit) || !cJSON_IsBool(byte_limit) ||
        (cJSON_IsTrue(row_limit) && !cJSON_IsTrue(byte_limit) &&
         (unsigned)cJSON_GetArraySize(rows) != scope.limit) ||
        cJSON_IsTrue(truncated) != (cJSON_IsTrue(row_limit) || cJSON_IsTrue(byte_limit)))
      return NULL;
  }
  int owner_missing = 0, unknown = 0, interrupted = 0;
  for (const cJSON *item = gaps->child; item; item = item->next) {
    const char *reason = cJSON_GetStringValue(item);
    if (!reason ||
        !result_member(reason,
                       "unknown|owner_unavailable|pre_window_truncated|window_interrupted|registry_fields_missing|activation_gap") ||
        (!strcmp(reason, "activation_gap") && (strcmp(scope.kind, "file_write") || item != gaps->child)) ||
        (!strcmp(reason, "registry_fields_missing") && strcmp(scope.kind, "registry") &&
         !edr_registry_transition_window(scope.kind)) ||
        (item == gaps->child && strcmp(reason, result_text(root, "gap_reason"))))
      return NULL;
    for (const cJSON *prior = gaps->child; prior != item; prior = prior->next)
      if (!strcmp(reason, prior->valuestring)) return NULL;
    owner_missing |= !strcmp(reason, "owner_unavailable");
    unknown |= !strcmp(reason, "unknown");
    interrupted |= !strcmp(reason, "window_interrupted");
  }
  if (gap_detail && (!scope.include_gap_detail || owner_missing || !interrupted ||
                     !edr_window_gap_detail(cJSON_GetStringValue(gap_detail)))) return NULL;
  int gaps_present = coverage_gaps != NULL;
  if (gaps_present) {
    if (!scope.include_coverage_gaps || scope.pre_snapshot_sha256 ||
        !cJSON_IsArray(coverage_gaps) ||
        (unsigned)cJSON_GetArraySize(coverage_gaps) > EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS)
      return NULL;
    for (const cJSON *g = coverage_gaps->child; g; g = g->next) {
      uint64_t g_first = 0u, g_last = 0u, g_epoch = 0u, g_count = 0u;
      const cJSON *exact = cJSON_GetObjectItemCaseSensitive(g, "count_exact");
      if (!cJSON_IsObject(g) || cJSON_GetArraySize(g) != 8 ||
          !edr_coverage_gap_source(window_string(g, "source")) ||
          !edr_coverage_gap_reason(window_string(g, "reason")) ||
          !edr_coverage_gap_scope_kind(window_string(g, "scope")) ||
          !window_decimal(g, "first_ns", INT64_MAX, &g_first) ||
          !window_decimal(g, "last_ns", INT64_MAX, &g_last) || g_first > g_last ||
          g_last < (uint64_t)scope.from_ns || g_first > (uint64_t)scope.until_ns ||
          !window_decimal(g, "agent_epoch", UINT64_MAX, &g_epoch) ||
          !window_decimal(g, "count", UINT64_MAX, &g_count) || !cJSON_IsBool(exact))
        return NULL;
    }
  }
  if (owner_missing) {
    if (cJSON_GetArraySize(root) != 8 + 2 * audit + gaps_present ||
        strcmp(result_text(root, "coverage"), "owner_unavailable") || rows->child ||
        cJSON_GetArraySize(gaps) != 1 || cJSON_IsTrue(scan) || cJSON_IsTrue(truncated))
      return NULL;
  } else {
    uint64_t from, until;
    if (scope.pre_snapshot_sha256) {
      const char *digest = window_string(root, "snapshot_sha256");
      uint32_t last = 0;
      if (!edr_window_hex(digest, 64) || (scope.pre_start_slot && strcmp(digest, scope.pre_snapshot_sha256)) ||
          cJSON_IsTrue(scan) || (cJSON_IsTrue(truncated) && (!rows->child ||
             !window_uint(rows->child->prev, "slot", scope.pre_start_slot, 30, &last)))) return NULL;
    }
    if (cJSON_GetArraySize(root) != (scope.pre_snapshot_sha256 ? 11 : 10) + 3 * audit + (gap_detail != NULL) + gaps_present ||
        !unknown || strcmp(result_text(root, "coverage"), "retained_window") ||
        !window_decimal(root, "window_from_ns", INT64_MAX, &from) ||
        !window_decimal(root, "window_until_ns", INT64_MAX, &until) || from < (uint64_t)scope.from_ns ||
        from > (uint64_t)scope.source_time_ns || until < (uint64_t)scope.source_time_ns ||
        (!audit && ((uint64_t)scope.source_time_ns - from < UINT64_C(30000000000) ||
         ((uint64_t)scope.source_time_ns - from) % UINT64_C(1000000000) || until == (uint64_t)scope.source_time_ns)) ||
        until > (uint64_t)scope.until_ns)
      return NULL;
    if (audit) {
      int64_t sample;
      if (!edr_registry_audit_json(cJSON_GetObjectItemCaseSensitive(root, EDR_REGISTRY_SYSTEM_AUDIT_FIELD),
                                  (int64_t)from, scope.source_time_ns, &sample))
        return NULL;
    }
    const int ordered = edr_registry_transition_window(scope.kind);
    const cJSON *previous = NULL;
    for (const cJSON *row = rows->child; row; row = row->next) {
      if (!window_result_row(row, &scope, from, until, rows) ||
          (ordered && previous && edr_registry_transition_row_compare(previous, row) >= 0))
        return NULL;
      previous = row;
    }
  }
  return cJSON_Duplicate(root, 1);
}
