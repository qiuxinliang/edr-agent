#include "../src/command/registry_content_pilot_grant.h"
#include "edr/preprocess.h"
#include "edr/behavior_alert_emit.h"
#include "edr/storage_physical_guard.h"

static const char pilot_key[] = "HKLM\\SOFTWARE\\SyntheticContent\\FirewallPolicy\\Fixture";
static const char pilot_a[] = "benign-a&";
static const char pilot_b[] = "benign-b=中文";
static const char pilot_db[] = "synthetic-cache.db";

static void pilot_content_event(const char *id, unsigned record_id, int64_t ns, const char *key,
                                const char *name, const char *operation, const char *before,
                                const char *after, uint64_t birth, int check_ordinary) {
  char xml[4300], old_xml[1280] = "", new_xml[1280] = "";
  if (before) {
    const int n = snprintf(old_xml, sizeof(old_xml), "<Data Name='OldValueType'>%%%%1873</Data>"
        "<Data Name='OldValue'>%s</Data>", before);
    assert(n > 0 && (size_t)n < sizeof(old_xml));
  }
  if (after) {
    const int n = snprintf(new_xml, sizeof(new_xml), "<Data Name='NewValueType'>%%%%1873</Data>"
        "<Data Name='NewValue'>%s</Data>", after);
    assert(n > 0 && (size_t)n < sizeof(new_xml));
  }
  const int n = snprintf(xml, sizeof(xml),
      "<Event><System><EventRecordID>%u</EventRecordID></System><EventData>"
      "<Data Name='ProcessId'>0x2a</Data><Data Name='ProcessName'>C:\\Synthetic\\observer.exe</Data>"
      "<Data Name='ObjectName'>\\REGISTRY\\MACHINE\\%s</Data><Data Name='ObjectValueName'>%s</Data>"
      "<Data Name='OperationType'>%s</Data>%s%s</EventData></Event>",
      record_id, key + 5, name, operation, old_xml, new_xml);
  assert(n > 0 && (size_t)n < sizeof(xml));
  EdrEventSlot slot;
  int attributed;
  assert(edr_security_build_registry_4657(xml, (uint64_t)ns, &slot, &attributed) == EDR_SECURITY_4657_READY);
  assert(attributed);
  EdrBehaviorRecord *record = calloc(1, sizeof(*record));
  assert(record);
  edr_behavior_from_slot(&slot, record);
  assert(record->pid == 42 && !strcmp(record->reg_key_path, key));
  record->priority = 2;
  strcpy(record->tenant_id, "t");
  strcpy(record->endpoint_id, "ep");
  strcpy(record->event_id, id);
  record->process_start_key = UINT64_MAX;
  record->process_creation_filetime_100ns = birth;
  strcpy(record->process_generation_source, "etw_start_key_live_telemetry");
  edr_local_evidence_cache_record_behavior(record);
  if (check_ordinary) {
    assert(!strcmp(record->reg_old_value_data, pilot_a) && !strcmp(record->reg_value_data, pilot_b));
    strcpy(record->detection_context,
           "{\"other\":\"kept\",\"registry\":{\"value_data\":\"benign-b\",\"old_value_data\":\"benign-a\"}}");
    edr_preprocess_project_registry_pilot_egress(record);
    assert(!record->reg_old_value_data[0] && !record->reg_value_data[0] &&
           strstr(record->detection_context, "\"other\":\"kept\"") &&
           !strstr(record->detection_context, "benign-"));
    uint8_t frame[16384];
    size_t size = edr_behavior_record_encode_frame(record, NULL, frame, sizeof(frame));
    assert(size);
    for (size_t i = 0; i + 7u < size; ++i) assert(memcmp(frame + i, "benign-", 7u));
  }
  free(record);
}

static char *pilot_content_grant(EVP_PKEY *key, EdrConfig *cfg, const char *cache,
                                 int64_t stamp, uint64_t birth, unsigned nonce, const char *domain,
                                 const char *tenant, const char *registry_key, int expired, int expect) {
  char id[41], issued[32], request[1250];
  assert(snprintf(id, sizeof(id), "history-%032u", nonce) == 40);
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = history_pilot_now_ms() - (expired ? 61000 : 0);
  meta.deadline_ms = 60000;
  snprintf(issued, sizeof(issued), "%lld", (long long)meta.issued_at_unix_ms);
  cJSON *path = cJSON_CreateString(registry_key);
  char *quoted_key = cJSON_PrintUnformatted(path);
  cJSON_Delete(path);
  assert(quoted_key);
  int n = snprintf(request, sizeof(request),
      "{\"tenant_id\":\"%s\",\"endpoint_id\":\"ep\",\"alert_id\":\"a\",\"source_event_id\":\"e\","
      "\"pid\":42,\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"%llu\","
      "\"source_time_ns\":\"%lld\",\"kind\":\"registry_transition_content\",\"registry_key\":%s,"
      "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":50,\"max_bytes\":8192}",
      tenant, (unsigned long long)birth, (long long)stamp, quoted_key,
      (long long)(stamp - INT64_C(120000000000)), (long long)(stamp + INT64_C(120000000000)));
  cJSON_free(quoted_key);
  assert(n > 0 && (size_t)n < sizeof(request));
  sign_named_command(key, id, domain, request, &meta);
  const char *sig = strrchr(meta.idempotency_key, '|');
  cJSON *wire = cJSON_CreateObject();
  assert(wire && sig && cJSON_AddStringToObject(wire, "command_id", id) &&
         cJSON_AddStringToObject(wire, "issued_ms", issued) &&
         cJSON_AddNumberToObject(wire, "deadline_ms", meta.deadline_ms) &&
         cJSON_AddStringToObject(wire, "payload", request) &&
         cJSON_AddStringToObject(wire, "signature", sig + 1));
  char *encoded = cJSON_PrintUnformatted(wire);
  cJSON_Delete(wire);
  assert(encoded && (registry_content_pilot_consume(cfg, cache, encoded) == 0) == expect);
  return encoded;
}

static const cJSON *pilot_saved_row(const cJSON *rows, const char *record_id) {
  const cJSON *row;
  cJSON_ArrayForEach(row, rows) {
    const cJSON *metadata = cJSON_GetObjectItemCaseSensitive(row, EDR_REGISTRY_TRANSITION_KIND);
    const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(metadata, "record_id"));
    if (id && !strcmp(id, record_id)) return row;
  }
  return NULL;
}

static void pilot_content_expected(const cJSON *row, const char *before, const char *after) {
  const cJSON *content = cJSON_GetObjectItemCaseSensitive(row, "registry_content");
  assert(content && !strcmp(fixture_string(content, "representation"), "security_4657_audit_utf8"));
  const cJSON *items[] = {cJSON_GetObjectItemCaseSensitive(content, "before_text"),
                          cJSON_GetObjectItemCaseSensitive(content, "after_text")};
  const char *truth[] = {before, after};
  for (unsigned i = 0u; i < 2u; ++i)
    assert(truth[i] ? cJSON_IsString(items[i]) && !strcmp(items[i]->valuestring, truth[i])
                    : cJSON_IsNull(items[i]));
}

static void registry_content_pilot_replay(const char *arm) {
  const int enabled = !strcmp(arm, "enabled");
  assert(enabled || !strcmp(arm, "disabled"));
  char cache[1024];
#ifdef _WIN32
  DWORD length = GetFullPathNameA(pilot_db, sizeof(cache), cache, NULL);
  assert(length > 0 && length < sizeof(cache));
#else
  assert(getcwd(cache, sizeof(cache)));
  const size_t length = strlen(cache);
  assert(length + 1u + sizeof(pilot_db) < sizeof(cache));
  memcpy(cache + length, "/", 1);
  memcpy(cache + length + 1u, pilot_db, sizeof(pilot_db));
#endif
  char receipt[1100], sidecar[1100];
  assert(snprintf(receipt, sizeof(receipt), "%s%s", cache, REGISTRY_CONTENT_PILOT_RECEIPT) > 0);
  assert(snprintf(sidecar, sizeof(sidecar), "%s.registry-content-pilot", cache) > 0);
  assert(test_env(EDR_REGISTRY_CONTENT_KEY_ENV, enabled ? pilot_key : "") == 0);
  assert(test_env("EDR_COMMAND_STATE_DIR", "registry-pilot-command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy(cache, 16, 1, 4) == 0);
  int64_t stamp = transition_stamp();
  const char *fixed = getenv("EDR_TEST_TRANSITION_STAMP");
  if (fixed) stamp = strtoll(fixed, NULL, 10);
  const uint64_t birth = UINT64_C(133700000000000001);
  char long_text[1027];
  memset(long_text, 'z', 1022);
  memcpy(long_text + 1022, "中文", 3);
  long_text[1025] = 0;
  pilot_content_event("pilot-ab", 101, stamp - 1, pilot_key, "", "%%1905", "benign-a&amp;", pilot_b, birth, enabled);
  char fact[65];
  record_evidence(stamp, fact);
  pilot_content_event("pilot-ba", 102, stamp + 1, pilot_key, "", "%%1905", pilot_b, "benign-a&amp;", birth, 0);
  pilot_content_event("pilot-empty", 103, stamp + 2, pilot_key, "Named", "%%1905", "", "benign-a&amp;", birth, 0);
  pilot_content_event("pilot-truncated", 104, stamp + 3, pilot_key, "", "%%1905", pilot_b, long_text, birth, 0);
  pilot_content_event("pilot-delete", 105, stamp + 4, pilot_key, "", "%%1906", pilot_b, NULL, birth, 0);
  pilot_content_event("pilot-generation", 106, stamp + 5, pilot_key, "", "%%1905", pilot_b, "benign-a&amp;", birth + 1, 0);
  pilot_content_event("pilot-sibling", 107, stamp + 6,
      "HKLM\\SOFTWARE\\SyntheticContent\\FirewallPolicy\\FixtureAdjacent", "", "%%1905", pilot_b, "benign-a&amp;", birth, 0);
  pilot_content_event("pilot-both-truncated", 108, stamp + 7, pilot_key, "Both", "%%1905",
                      long_text, long_text, birth, 0);
  pilot_content_event("pilot-normalized", 109, stamp + 8, pilot_key, "Normalized", "%%1905",
                      "first\nsecond", pilot_b, birth, 0);
  edr_local_evidence_cache_close();
  const uint64_t sidecar_bytes = edr_storage_file_size(sidecar);
  assert(enabled ? sidecar_bytes > 0 && sidecar_bytes <= 1048576u : sidecar_bytes == 0);
  assert(test_env(EDR_REGISTRY_CONTENT_KEY_ENV, pilot_key) == 0);
  assert(edr_local_evidence_cache_open_with_policy(cache, 16, 1, 4) == 0);

  EVP_PKEY *key = test_signer();
  start_replay_executor();
  for (unsigned i = 0u; i < 2u; ++i) {
    transition_request(stamp, i ? "registry_transition" : "registry", 50, 8192, "e", birth);
    cJSON *legacy = transition_signed(key, i ? "pilot-legacy-transition" : "pilot-legacy-registry", 1);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(legacy, "rows");
    assert(cJSON_GetArraySize(rows) >= 7);
    char *encoded = cJSON_PrintUnformatted(legacy);
    assert(encoded && !strstr(encoded, "registry_content") && !strstr(encoded, "benign-"));
    char digest[65];
    assert(!edr_sha256_hex((const uint8_t *)encoded, strlen(encoded), digest));
    printf("legacy_receipt=%s sha256=%s\n", i ? "registry_transition" : "registry", digest);
    cJSON_free(encoded);
    cJSON_Delete(legacy);
  }

  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth, 1, ALERT_WINDOW_COMMAND, "t", pilot_key, 0, 0));
  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth, 2, REGISTRY_CONTENT_PILOT_COMMAND,
      "other-tenant", pilot_key, 0, 0));
  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth, 3, REGISTRY_CONTENT_PILOT_COMMAND,
      "t", "HKLM\\SOFTWARE\\Other", 0, 0));
  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth, 4, REGISTRY_CONTENT_PILOT_COMMAND,
      "t", pilot_key, 1, 0));
  assert(edr_storage_file_size(receipt) == 0);

  char wire[9000];
  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth + 1u, 5, REGISTRY_CONTENT_PILOT_COMMAND,
      "t", pilot_key, 0, 1));
  cJSON *envelope = fixture_object(receipt, wire, sizeof(wire));
  cJSON *body = cJSON_GetObjectItemCaseSensitive(envelope, "receipt");
  assert(!strcmp(fixture_string(body, "coverage"), "owner_unavailable") &&
      cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(body, "rows")) == 0);
  cJSON_Delete(envelope);
  assert(remove(receipt) == 0);

  char *grant = pilot_content_grant(key, &cfg, cache, stamp, birth, 6, REGISTRY_CONTENT_PILOT_COMMAND,
      "t", pilot_key, 0, 1);
  envelope = fixture_object(receipt, wire, sizeof(wire));
  body = cJSON_GetObjectItemCaseSensitive(envelope, "receipt");
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(body, "rows");
  assert(!strcmp(fixture_string(body, "schema"), EDR_REGISTRY_CONTENT_SCHEMA));
  assert(cJSON_GetArraySize(rows) == 7);
  pilot_content_expected(pilot_saved_row(rows, "101"), enabled ? pilot_a : NULL, enabled ? pilot_b : NULL);
  pilot_content_expected(pilot_saved_row(rows, "102"), enabled ? pilot_b : NULL, enabled ? pilot_a : NULL);
  pilot_content_expected(pilot_saved_row(rows, "103"), enabled ? "" : NULL, enabled ? pilot_a : NULL);
  pilot_content_expected(pilot_saved_row(rows, "104"), enabled ? pilot_b : NULL, NULL);
  pilot_content_expected(pilot_saved_row(rows, "105"), enabled ? pilot_b : NULL, NULL);
  pilot_content_expected(pilot_saved_row(rows, "108"), NULL, NULL);
  pilot_content_expected(pilot_saved_row(rows, "109"), NULL, enabled ? pilot_b : NULL);
  assert(!pilot_saved_row(rows, "106") && !pilot_saved_row(rows, "107"));
  assert(!strcmp(fixture_string(pilot_saved_row(rows, "101"), "phase"), "pre"));
  assert(!strcmp(fixture_string(pilot_saved_row(rows, "102"), "phase"), "post"));
  cJSON_Delete(envelope);
  assert(remove(receipt) == 0);
  assert(registry_content_pilot_consume(&cfg, cache, grant) != 0 && edr_storage_file_size(receipt) == 0);
  cJSON_free(grant);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  EVP_PKEY_free(key);
  printf("registry_pilot=%s rows=7 readable_sides=%u sidecar_bytes=%llu\n", arm,
         enabled ? 9u : 0u, (unsigned long long)sidecar_bytes);
}
