#include "../src/command/registry_content_pilot_grant.h"
#include "edr/preprocess.h"
#include "edr/behavior_alert_emit.h"
#include "edr/event_bus.h"
#include "edr/process_tree_cache.h"
#include "edr/storage_physical_guard.h"

static const char pilot_key[] = "HKLM\\SOFTWARE\\SyntheticContent\\FirewallPolicy\\Fixture";
static const char pilot_a[] = "benign-a&";
static const char pilot_b[] = "benign-b=中文";
static const char pilot_db[] = "synthetic-cache.db";
static const char pilot_actor_image[] = "C:\\Synthetic\\observer.exe";

static void pilot_content_seed_actor(int64_t stamp, uint64_t birth, uint64_t live_through) {
  assert(!edr_pt_cache_put_generation(42, 0, "observer.exe", "", pilot_actor_image, "",
      (uint64_t)(stamp - INT64_C(1000000000)), UINT64_MAX, birth));
  assert(!edr_pt_cache_mark_alive_generation(42, UINT64_MAX, birth, live_through));
}

static void pilot_content_slot(EdrEventSlot *slot, unsigned record_id, int64_t ns, const char *key,
                               const char *name, const char *operation, const char *before,
                               const char *after, const char *actor_id, const char *actor_image) {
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
      "<Data Name='ProcessId'>%s</Data><Data Name='ProcessName'>%s</Data>"
      "<Data Name='ObjectName'>\\REGISTRY\\MACHINE\\%s</Data><Data Name='ObjectValueName'>%s</Data>"
      "<Data Name='OperationType'>%s</Data>%s%s</EventData></Event>",
      record_id, actor_id, actor_image, key + 5, name, operation, old_xml, new_xml);
  assert(n > 0 && (size_t)n < sizeof(xml));
  int attributed;
  assert(edr_security_build_registry_4657(xml, (uint64_t)ns, slot, &attributed) == EDR_SECURITY_4657_READY);
  assert(attributed);
}

static void pilot_content_event(const char *id, unsigned record_id, int64_t ns, const char *key,
                                const char *name, const char *operation, const char *before,
                                const char *after, uint64_t birth, int check_ordinary) {
  EdrEventSlot slot;
  pilot_content_slot(&slot, record_id, ns, key, name, operation, before, after, "0x2a", pilot_actor_image);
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
  if (!strcmp(domain, ALERT_WINDOW_COMMAND))
    assert(!edr_command_receive_envelope(id, domain, (const uint8_t *)request, strlen(request), &meta));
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

static void pilot_content_absolute_cache(char *cache, size_t cap) {
#ifdef _WIN32
  DWORD length = GetFullPathNameA(pilot_db, (DWORD)cap, cache, NULL);
  assert(length > 0 && length < cap);
#else
  assert(getcwd(cache, cap));
  const size_t length = strlen(cache);
  assert(length + 1u + sizeof(pilot_db) < cap);
  cache[length] = '/';
  memcpy(cache + length + 1u, pilot_db, sizeof(pilot_db));
#endif
}

static void registry_content_pilot_replay(const char *arm) {
  const int enabled = !strcmp(arm, "enabled");
  assert(enabled || !strcmp(arm, "disabled"));
  char cache[1024];
  pilot_content_absolute_cache(cache, sizeof(cache));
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
  const int64_t audit_ns = stamp - INT64_C(1000000000);
  edr_local_evidence_cache_observe_registry_system_audit(
      registry_audit_fixture_read(1, audit_registry_category, 0u), audit_ns);
  const uint64_t birth = UINT64_C(133700000000000001);
  edr_pt_cache_init();
  pilot_content_seed_actor(stamp, birth, (uint64_t)stamp + INT64_C(1000000));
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
  edr_pt_cache_shutdown();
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
  /* The same retained owner has both audit metadata and, when enabled, a
   * separately authorized local value receipt. Neither grant lends its fields. */
  transition_request(stamp, audit_kind, 50, 8192, "e", birth);
  cJSON *observations = transition_signed(key, "pilot-same-owner-audit-observations", 1);
  registry_audit_expect(observations, "success_disabled", audit_ns, 8, 0, 0, 0);
  char *observation_wire = cJSON_PrintUnformatted(observations);
  assert(observation_wire && !strstr(observation_wire, "\"registry_content\"") &&
      !strstr(observation_wire, "benign-"));
  char audit_digest[65];
  assert(!edr_sha256_hex((const uint8_t *)observation_wire, strlen(observation_wire), audit_digest));
  printf("audit_observation_receipt=registry_transition_observations sha256=%s\n", audit_digest);
  cJSON_free(observation_wire);
  cJSON_Delete(observations);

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
  assert(!cJSON_GetObjectItemCaseSensitive(body, "system_success_audit") &&
      !cJSON_GetObjectItemCaseSensitive(body, "output_limits"));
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

/* Deliver the raw 4657 slot through the production worker. Only its
 * independently observed process lifecycle is seeded by the fixture. */
static void pilot_content_run_actor_slots(const EdrConfig *cfg, int64_t stamp, uint64_t birth, int pre) {
  EdrEventBus *bus = edr_event_bus_create(32);
  assert(bus && edr_preprocess_start(bus, cfg) == EDR_OK);
  const char *image = pilot_actor_image;
  pilot_content_seed_actor(stamp, birth, (uint64_t)stamp + INT64_C(1000000));
  EdrEventSlot slot;
  if (pre) {
    pilot_content_slot(&slot, 201, stamp - 1000, pilot_key, "", "%%1905", "benign-a&amp;", pilot_b,
        "0x2a", image);
    assert(edr_event_bus_try_push(bus, &slot));
  } else {
    pilot_content_slot(&slot, 202, stamp + 1000, pilot_key, "", "%%1905", pilot_b, "benign-a&amp;",
        "0x2a", image);
    assert(edr_event_bus_try_push(bus, &slot));
    /* The same path in an open but unproved lifetime can remain metadata. */
    pilot_content_slot(&slot, 203, stamp + INT64_C(2000000), pilot_key, "OpenInterval", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", image);
    assert(edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 217, stamp + INT64_C(1000000), pilot_key, "UnprovedAtUpperBoundary", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", image);
    assert(edr_event_bus_try_push(bus, &slot));
    /* Generic process enrichment may fill a display path. */
    pilot_content_slot(&slot, 204, stamp + 2000, pilot_key, "MissingAuditImage", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", "");
    assert(edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 205, stamp + 3000, pilot_key, "DifferentAuditImage", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", "C:\\Synthetic\\other.exe");
    assert(edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 206, stamp + 4000, pilot_key, "PartialAuditPid", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a-invalid", image);
    assert(!slot.registry_transition.content_actor_pid && edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 207, stamp + 5000, pilot_key, "RepeatedAuditImage", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a",
        "C:\\Synthetic\\observer.exe</Data><Data Name='ProcessName'>C:\\Synthetic\\observer.exe");
    assert(!slot.registry_transition.content_actor_pid && edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 208, stamp + 6000, pilot_key, "RepeatedAuditPid", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a</Data><Data Name='ProcessId'>0x2a", image);
    assert(!slot.registry_transition.content_actor_pid && edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 209, stamp + 7000, pilot_key, "HalfGeneration", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", image);
    assert(edr_collector_slot_append_kv(&slot, "process_start_key", "18446744073709551615") ==
        EDR_SLOT_KV_APPENDED && edr_event_bus_try_push(bus, &slot));

    /* These process lifecycles are owned by a different PID from the
     * signed query. Inspect the companion's timestamps to catch any
     * accidental cross-generation retention hidden from that receipt. */
    const int64_t late_ns = stamp + INT64_C(10000000);
    const int64_t exit_ns = stamp + INT64_C(11000000);
    const int64_t replacement_ns = ((stamp + INT64_C(13000000)) / 100) * 100;
    const uint64_t replacement_birth = UINT64_C(116444736000000000) + (uint64_t)replacement_ns / 100u;
    assert(!edr_pt_cache_put_generation(440042, 0, "observer.exe", "", image, "",
        (uint64_t)stamp, 1, birth));
    assert(!edr_pt_cache_mark_exit_generation(440042, 1, (uint64_t)exit_ns));
    assert(!edr_pt_cache_put_generation(440042, 0, "observer.exe", "", image, "",
        (uint64_t)replacement_ns, 2, replacement_birth));
    pilot_content_slot(&slot, 210, late_ns, pilot_key, "LateKnownActor", "%%1905",
        pilot_b, "benign-a&amp;", "440042", image);
    assert(edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 211, exit_ns, pilot_key, "ExitBoundary", "%%1905",
        pilot_b, "benign-a&amp;", "440042", image);
    assert(edr_event_bus_try_push(bus, &slot));

    assert(!edr_pt_cache_put_generation(442042, 0, "observer.exe", "", image, "",
        (uint64_t)replacement_ns, 3, replacement_birth));
    pilot_content_slot(&slot, 212, late_ns + 1000, pilot_key, "ReplacementOnly", "%%1905",
        pilot_b, "benign-a&amp;", "442042", image);
    assert(edr_event_bus_try_push(bus, &slot));
    assert(!edr_pt_cache_put_generation(443042, 0, "observer.exe", "", image, "",
        (uint64_t)stamp, 4, birth));
    assert(!edr_pt_cache_put_generation(443042, 0, "observer.exe", "", image, "",
        (uint64_t)stamp, 5, birth));
    pilot_content_slot(&slot, 213, late_ns + 2000, pilot_key, "ConflictingGeneration", "%%1905",
        pilot_b, "benign-a&amp;", "443042", image);
    assert(edr_event_bus_try_push(bus, &slot));

    char clipped_image[1030];
    memset(clipped_image, 'x', sizeof(clipped_image) - 1u);
    clipped_image[sizeof(clipped_image) - 1u] = 0;
    pilot_content_slot(&slot, 214, late_ns + 3000, pilot_key, "ClippedAuditImage", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", clipped_image);
    assert(!slot.registry_transition.content_actor_pid);

    pilot_content_slot(&slot, 215, stamp + 8000, pilot_key, "WrongCompleteGeneration", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", image);
    assert(edr_collector_slot_append_kv(&slot, "process_start_key", "18446744073709551614") ==
        EDR_SLOT_KV_APPENDED &&
        edr_collector_slot_append_kv(&slot, "process_creation_filetime_100ns", "133700000000000001") ==
        EDR_SLOT_KV_APPENDED && edr_event_bus_try_push(bus, &slot));
    pilot_content_slot(&slot, 216, late_ns + 4000, pilot_key, "WrongActorPid", "%%1905",
        pilot_b, "benign-a&amp;", "0x2a", image);
    assert(slot.registry_transition.content_actor_pid == 42u &&
        edr_collector_slot_append_kv(&slot, "pid", "440042") == EDR_SLOT_KV_APPENDED &&
        edr_event_bus_try_push(bus, &slot));
  }
  assert(edr_preprocess_stop());
  edr_event_bus_destroy(bus);
}

static void registry_content_pilot_actor_replay(void) {
  char cache[1024], receipt[1100], sidecar[1100];
  pilot_content_absolute_cache(cache, sizeof(cache));
  assert(snprintf(receipt, sizeof(receipt), "%s%s", cache, REGISTRY_CONTENT_PILOT_RECEIPT) > 0);
  assert(snprintf(sidecar, sizeof(sidecar), "%s.registry-content-pilot", cache) > 0);
  assert(test_env(EDR_REGISTRY_CONTENT_KEY_ENV, pilot_key) == 0);
  assert(test_env("EDR_COMMAND_STATE_DIR", "registry-actor-command-state") == 0);
  /* There is no signed IR in this fixture. Exercise the ordinary worker
   * route without invoking the unrelated missing-IR delivery gate. */
  assert(test_env("EDR_P0_DIRECT_EMIT", "0") == 0);
  EdrConfig cfg;
  edr_config_apply_defaults(&cfg);
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy(cache, 16, 1, 4) == 0);
  const int64_t stamp = transition_stamp();
  const uint64_t birth = UINT64_C(133700000000000001);
  pilot_content_run_actor_slots(&cfg, stamp, birth, 1);
  char fact[65];
  record_evidence(stamp, fact);
  pilot_content_run_actor_slots(&cfg, stamp, birth, 0);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open_with_policy(cache, 16, 1, 4) == 0);
  EVP_PKEY *key = test_signer();
  cJSON_free(pilot_content_grant(key, &cfg, cache, stamp, birth, 12, REGISTRY_CONTENT_PILOT_COMMAND,
      "t", pilot_key, 0, 1));
  char wire[9000];
  cJSON *envelope = fixture_object(receipt, wire, sizeof(wire));
  const cJSON *body = cJSON_GetObjectItemCaseSensitive(envelope, "receipt");
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(body, "rows");
  const cJSON *pre = pilot_saved_row(rows, "201"), *post = pilot_saved_row(rows, "202");
  assert(pre && post);
  assert(!strcmp(fixture_string(pre, "phase"), "pre"));
  assert(!strcmp(fixture_string(post, "phase"), "post"));
  const cJSON *pre_text = cJSON_GetObjectItemCaseSensitive(pre, "registry_content");
  const cJSON *post_text = cJSON_GetObjectItemCaseSensitive(post, "registry_content");
  const unsigned returned = cJSON_IsString(cJSON_GetObjectItemCaseSensitive(pre_text, "before_text")) +
      cJSON_IsString(cJSON_GetObjectItemCaseSensitive(pre_text, "after_text")) +
      cJSON_IsString(cJSON_GetObjectItemCaseSensitive(post_text, "before_text")) +
      cJSON_IsString(cJSON_GetObjectItemCaseSensitive(post_text, "after_text"));
  printf("raw_4657_actor_before_after_rows=2 private_readable_sides=%u sidecar_bytes=%llu\n", returned,
         (unsigned long long)edr_storage_file_size(sidecar));
  fflush(stdout);
  assert(returned == 4u);
  pilot_content_expected(pre, pilot_a, pilot_b);
  pilot_content_expected(post, pilot_b, pilot_a);
  pilot_content_expected(pilot_saved_row(rows, "203"), NULL, NULL);
  pilot_content_expected(pilot_saved_row(rows, "204"), NULL, NULL);
  assert(!pilot_saved_row(rows, "205"));
  for (unsigned id = 206u; id <= 208u; ++id) {
    char audit_id[8];
    snprintf(audit_id, sizeof(audit_id), "%u", id);
    pilot_content_expected(pilot_saved_row(rows, audit_id), NULL, NULL);
  }
  assert(!pilot_saved_row(rows, "209") && !pilot_saved_row(rows, "215"));
  pilot_content_expected(pilot_saved_row(rows, "217"), NULL, NULL);
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2(sidecar, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT ts FROM registry_content ORDER BY ts", -1, &st, NULL) == SQLITE_OK);
  const int64_t retained[] = {stamp - 1000, stamp + 1000, stamp + INT64_C(10000000)};
  for (size_t i = 0; i < sizeof(retained) / sizeof(retained[0]); ++i)
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == retained[i]);
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);
  sqlite3_close(db);
  printf("raw_4657_verified_content_rows=3 retained_late_old_actor=1 after_exit_or_conflict_rows=0\n");
  assert(remove(receipt) == 0);
  cJSON_Delete(envelope);
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
}

#if defined(EDR_REGISTRY_CONTENT_HOST_TEST_ONLY) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
#include "file_write_history_input.h"

static void registry_content_pilot_headroom(const char *arm) {
  const int dual = !strcmp(arm, "dual");
  assert(dual || !strcmp(arm, "file-only"));
  assert(test_env(EDR_FILE_WRITE_HISTORY_ROOT_ENV, "C:\\UserData") == 0);
  assert(test_env(EDR_REGISTRY_CONTENT_KEY_ENV, dual ? pilot_key : "") == 0);
  assert(edr_local_evidence_cache_open_with_policy(pilot_db, 16, 1, 4) == 0);
  const int64_t stamp = transition_stamp();
  const uint64_t available = 3u * 1024u * 1024u + 8192u;
  edr_local_evidence_cache_test_set_pilot_available_bytes(available);
  edr_pt_cache_init();
  pilot_content_seed_actor(stamp, UINT64_C(133700000000000001), (uint64_t)stamp + INT64_C(1000000));
  pilot_content_event("dual-guard-registry", 101, stamp, pilot_key, "", "%%1905", "benign-a&amp;",
      pilot_b, UINT64_C(133700000000000001), 0);
  edr_local_evidence_cache_poll_registry_content_pilot();
  const uint64_t registry_bytes = edr_storage_file_size("synthetic-cache.db.registry-content-pilot");
  assert(registry_bytes < available);
  edr_local_evidence_cache_test_set_pilot_available_bytes(available - registry_bytes);
  assert(history_fixture_seed(stamp) == 0);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_pilot_available_bytes(UINT64_MAX);
  edr_pt_cache_shutdown();
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  const char *name = "synthetic-cache.db.file-write-history-pilot";
  assert(sqlite3_open_v2(name, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT source_event_id FROM file_write_history ORDER BY source_event_id",
      -1, &st, NULL) == SQLITE_OK);
  const char *ids[] = {"post-one", "post-two", "pre"};
  for (size_t i = 0u; i < sizeof(ids) / sizeof(ids[0]); ++i) {
    assert(sqlite3_step(st) == SQLITE_ROW && !strcmp((const char *)sqlite3_column_text(st, 0), ids[i]));
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);
  sqlite3_close(db);
  printf("pilot_volume=%s initial_usable_bytes=%llu registry_bytes=%llu retained_file_rows=3 file_bytes=%llu\n",
      arm, (unsigned long long)available, (unsigned long long)registry_bytes,
      (unsigned long long)edr_storage_file_size(name));
  assert(registry_bytes == 0);
}
#endif
