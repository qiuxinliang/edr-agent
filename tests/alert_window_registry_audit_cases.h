#include "../src/core/registry_audit_policy.h"

static const char audit_kind[] = "registry_transition_observations";
static const uint8_t audit_registry_category[] = {
    0x1e, 0x92, 0xce, 0x0c, 0xae, 0x69, 0xd9, 0x11,
    0xbe, 0xd3, 0x50, 0x50, 0x54, 0x50, 0x30, 0x30};

static EdrRegistrySystemAuditState registry_audit_fixture_read(
    int success, const uint8_t *returned, uint32_t flags) {
  return edr_registry_system_audit_query_state(
      success, returned, audit_registry_category, sizeof(audit_registry_category), flags);
}

static void registry_audit_raw_policy_cases(void) {
  static const struct {
    uint32_t flags;
    EdrRegistrySystemAuditState expected;
  } cases[] = {
      /* Original 760 native GET before, during and after the isolated audit. */
      {0u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED},
      {1u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_ENABLED},
      {0u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED},
      {2u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED},
      {3u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_ENABLED},
      {4u, EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED},
      {5u, EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN},
      {6u, EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN},
      {0x80000001u, EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i)
    assert(registry_audit_fixture_read(1, audit_registry_category, cases[i].flags) == cases[i].expected);
  uint8_t wrong_category[sizeof(audit_registry_category)];
  memcpy(wrong_category, audit_registry_category, sizeof(wrong_category));
  wrong_category[0] ^= 1u;
  assert(registry_audit_fixture_read(0, audit_registry_category, 1u) == EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN);
  assert(registry_audit_fixture_read(1, NULL, 0u) == EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN);
  assert(registry_audit_fixture_read(1, wrong_category, 0u) == EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN);
}

static void registry_audit_scope_field(const char *field, const char *value) {
  cJSON *request = cJSON_Parse(payload);
  assert(request && cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(request, field), value));
  char *rendered = cJSON_PrintUnformatted(request);
  assert(rendered && strlen(rendered) < sizeof(payload));
  strcpy(payload, rendered);
  cJSON_free(rendered);
  cJSON_Delete(request);
}

static void registry_audit_expect(const cJSON *receipt, const char *state, int64_t captured,
                                  unsigned rows, int row_limit, int byte_limit, int scan_limit) {
  assert(receipt && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "absence_is_evidence")));
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(receipt, "rows")) == (int)rows);
  const cJSON *limits = cJSON_GetObjectItemCaseSensitive(receipt, "output_limits");
  assert(cJSON_GetArraySize(limits) == 2);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(limits, "row_limit_hit")) == row_limit);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(limits, "byte_limit_hit")) == byte_limit);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "scan_limited")) == scan_limit);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")) == (row_limit || byte_limit));
  const cJSON *point = cJSON_GetObjectItemCaseSensitive(receipt, "system_success_audit");
  if (!state) {
    assert(!point && !strcmp(fixture_string(receipt, "coverage"), "owner_unavailable"));
    return;
  }
  assert(!strcmp(fixture_string(point, "state"), state));
  if (captured) {
    char stamp[32];
    snprintf(stamp, sizeof(stamp), "%lld", (long long)captured);
    assert(cJSON_GetArraySize(point) == 2 && !strcmp(fixture_string(point, "observed_at_ns"), stamp));
  } else {
    assert(cJSON_GetArraySize(point) == 1);
  }
}

static void registry_audit_scan_fixture(int64_t stamp, uint64_t birth) {
  EdrBehaviorRecord *record = calloc(1, sizeof(*record));
  assert(record);
  strcpy(record->tenant_id, "t");
  strcpy(record->endpoint_id, "ep");
  strcpy(record->net_dst, "192.0.2.80");
  strcpy(record->process_generation_source, "etw_start_key_live_telemetry");
  record->type = EDR_EVENT_NET_CONNECT;
  record->priority = 2;
  record->pid = 42;
  record->process_start_key = UINT64_MAX;
  record->process_creation_filetime_100ns = birth;
  record->net_dport = 24000;
  assert(!edr_local_evidence_cache_is_candidate(record));
  for (unsigned i = 1; i <= 125; ++i) {
    snprintf(record->event_id, sizeof(record->event_id), "audit-scan-control-%u", i);
    record->event_time_ns = stamp + (int64_t)i;
    edr_local_evidence_cache_record_behavior(record);
  }
  free(record);
}

static void registry_audit_observation_replay(const char *arm) {
  const int candidate = !strcmp(arm, "candidate");
  const int read_old = !strcmp(arm, "read-old-library");
  assert(candidate || read_old || !strcmp(arm, "baseline"));
  setvbuf(stdout, NULL, _IONBF, 0);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR", "registry-audit-command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
  int64_t stamp = transition_stamp();
  const char *fixed = getenv("EDR_TEST_TRANSITION_STAMP");
  if (fixed) stamp = strtoll(fixed, NULL, 10);
  assert(stamp > 0);
  const int64_t second_ns = INT64_C(1000000000);
  const int64_t captured = stamp - second_ns;
  if (candidate) {
    registry_audit_raw_policy_cases();
    edr_local_evidence_cache_observe_registry_system_audit(
        registry_audit_fixture_read(1, audit_registry_category, 0u), captured);
  }
  if (read_old) {
    long long stored;
    FILE *anchor = fopen("fixture-anchor", "rb");
    assert(anchor && fscanf(anchor, "%lld", &stored) == 1 && fclose(anchor) == 0);
    stamp = (int64_t)stored;
  } else {
    transition_seed(stamp, 0);
  }
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  const uint64_t birth = UINT64_C(133700000000000001);
  transition_request(stamp, "registry_transition", 50, 8192, "e", birth);
  cJSON *old = transition_signed(key, "audit-control-legacy-transition", 1);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(old, "rows")) == 3);
  assert(!cJSON_GetObjectItemCaseSensitive(old, "system_success_audit"));
  transition_request(stamp, audit_kind, 50, 8192, "e", birth);
  cJSON *wide = transition_signed(key, "audit-observations-fixed-owner", candidate || read_old);
  if (read_old) {
    registry_audit_expect(wide, "unknown", 0, 3, 0, 0, 0);
    assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(wide, "rows"),
                        cJSON_GetObjectItemCaseSensitive(old, "rows"), 1));
  } else if (wide) {
    registry_audit_expect(wide, "success_disabled", captured, 3, 0, 0, 0);
    const cJSON *old_rows = cJSON_GetObjectItemCaseSensitive(old, "rows");
    assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(wide, "rows"), old_rows, 1));

    transition_request(stamp, "registry", 50, 8192, "e", birth);
    cJSON *legacy = transition_signed(key, "audit-control-legacy-registry", 1);
    const cJSON *r = cJSON_GetObjectItemCaseSensitive(legacy, "rows");
    assert(cJSON_GetArraySize(r) == 3 && !cJSON_GetObjectItemCaseSensitive(legacy, "system_success_audit"));
    for (const cJSON *item = r->child; item; item = item->next) assert(cJSON_GetArraySize(item) == 9);
    cJSON_Delete(legacy);

    transition_request(stamp, audit_kind, 1, 8192, "e", birth);
    cJSON *x = transition_signed(key, "audit-row-limited", 1);
    registry_audit_expect(x, "success_disabled", captured, 1, 1, 0, 0);
    cJSON_Delete(x);
    transition_request(stamp, audit_kind, 50, 1500, "e", birth);
    x = transition_signed(key, "audit-byte-limited", 1);
    registry_audit_expect(x, "success_disabled", captured, 1, 0, 1, 0);
    cJSON_Delete(x);
    transition_request(stamp, audit_kind, 50, 8192, "missing-owner", birth);
    x = transition_signed(key, "audit-missing-owner", 1);
    registry_audit_expect(x, NULL, 0, 0, 0, 0, 0);
    cJSON_Delete(x);
    transition_request(stamp, audit_kind, 50, 8192, "e", birth + 1);
    x = transition_signed(key, "audit-other-generation", 1);
    registry_audit_expect(x, NULL, 0, 0, 0, 0, 0);
    cJSON_Delete(x);
    transition_request(stamp, audit_kind, 50, 8192, "e", birth);
    char signed_from[32];
    snprintf(signed_from, sizeof(signed_from), "%lld", (long long)(stamp - 2));
    registry_audit_scope_field("from_ns", signed_from);
    x = transition_signed(key, "audit-same-owner-sample-outside-grant", 1);
    registry_audit_expect(x, "unknown", 0, 3, 0, 0, 0);
    assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(x, "rows"), old_rows, 1));
    cJSON_Delete(x);

    EdrSoarCommandMeta old_grant = {0};
    old_grant.issued_at_unix_ms = transition_stamp() / INT64_C(1000000) + 1000;
    old_grant.deadline_ms = 60000;
    transition_request(stamp, "registry_transition", 50, 8192, "e", birth);
    sign_command(key, "audit-tampered-old-signature", &old_grant);
    transition_request(stamp, audit_kind, 50, 8192, "e", birth);
    assert(edr_command_receive_envelope("audit-tampered-old-signature", type, (const uint8_t *)payload,
        strlen(payload), &old_grant) == 0);
    registry_audit_scope_field("tenant_id", "other");
    assert(!transition_signed(key, "audit-other-tenant", 0));
    transition_request(stamp, audit_kind, 50, 8192, "e", birth);
    registry_audit_scope_field("endpoint_id", "other");
    assert(!transition_signed(key, "audit-other-endpoint", 0));

    const int64_t next = stamp + second_ns;
    edr_local_evidence_cache_observe_registry_system_audit(
        registry_audit_fixture_read(1, audit_registry_category, 1u), next - 1);
    /* A new sample and a replay of the first owner cannot change its frozen point. */
    transition_named_owner(stamp, "e");
    transition_named_owner(next, "enabled-owner");
    transition_request(next, audit_kind, 50, 8192, "enabled-owner", birth);
    x = transition_signed(key, "audit-enabled-no-registry-rows", 1);
    registry_audit_expect(x, "success_enabled", next - 1, 0, 0, 0, 0);
    cJSON_Delete(x);
    transition_request(stamp, audit_kind, 50, 8192, "e", birth);
    x = transition_signed(key, "audit-wide-again-after-change", 1);
    registry_audit_expect(x, "success_disabled", captured, 3, 0, 0, 0);
    assert(cJSON_Compare(wide, x, 1));
    cJSON_Delete(x);

    const int64_t restored = next + second_ns;
    edr_local_evidence_cache_observe_registry_system_audit(
        registry_audit_fixture_read(1, audit_registry_category, 0u), restored - 1);
    transition_named_owner(restored, "restored-owner");
    transition_request(restored, audit_kind, 50, 8192, "restored-owner", birth);
    x = transition_signed(key, "audit-restored-zero-no-registry-rows", 1);
    registry_audit_expect(x, "success_disabled", restored - 1, 0, 0, 0, 0);
    cJSON_Delete(x);

    const int64_t later = restored + second_ns;
    edr_local_evidence_cache_observe_registry_system_audit(
        registry_audit_fixture_read(0, NULL, 0u), later - 1);
    transition_named_owner(later, "unknown-owner");
    transition_request(later, audit_kind, 50, 8192, "unknown-owner", birth);
    x = transition_signed(key, "audit-unavailable-no-registry-rows", 1);
    registry_audit_expect(x, "unknown", 0, 0, 0, 0, 0);
    cJSON_Delete(x);

    const int64_t last = later + second_ns;
    edr_local_evidence_cache_observe_registry_system_audit(
        registry_audit_fixture_read(1, audit_registry_category, 0u), last + 1);
    transition_named_owner(last, "scan-owner");
    registry_audit_scan_fixture(last, birth);
    transition_request(last, audit_kind, 1, 8192, "scan-owner", birth);
    x = transition_signed(key, "audit-future-sample-and-scan-limit", 1);
    registry_audit_expect(x, "unknown", 0, 0, 0, 0, 1);
    cJSON_Delete(x);
  }
  cJSON_Delete(wide);
  cJSON_Delete(old);
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
}
