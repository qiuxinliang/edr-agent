/* Use the same parser, cache writer and signed reader for all four arms.
 * Only the synthetic alert owner and the current replay clock are supplied
 * by the fixture. Optional recorded inputs are kept outside the repository. */
static void transition_deliver(const char *id, const char *xml, int64_t stamp, int recycled) {
  EdrEventSlot slot;
  int attributed = 0;
  assert(edr_security_build_registry_4657(xml, (uint64_t)stamp, &slot, &attributed) ==
         EDR_SECURITY_4657_READY);
  assert(attributed);
  EdrBehaviorRecord *record = calloc(1, sizeof(*record));
  assert(record);
  edr_behavior_from_slot(&slot, record);
  assert(record->pid == 42 || record->pid == 4228);
  if (record->pid != 42) {
    /* Keep the original parser/record boundary visible independently of
     * the synthetic owner used to drive the window below. */
    printf("{\"parsed\":\"%s\",\"before_captured\":%zu,\"after_captured\":%zu,"
           "\"legacy_before_loss\":%u,\"legacy_after_loss\":%u}\n",
           id, strlen(record->reg_old_value_data), strlen(record->reg_value_data),
           slot.registry_old_value_data_incomplete, slot.registry_value_data_incomplete);
  }
  record->pid = 42;
  record->priority = 2;
  strcpy(record->tenant_id, "t");
  strcpy(record->endpoint_id, "ep");
  strcpy(record->event_id, id);
  record->process_start_key = UINT64_MAX;
  record->process_creation_filetime_100ns = UINT64_C(133700000000000001) + recycled;
  strcpy(record->process_generation_source, "etw_start_key_live_telemetry");
  if (getenv("EDR_TEST_TRANSITION_RAW")) {
    uint8_t wire[16384];
    char slot_digest[65], wire_digest[65];
    const size_t bytes = edr_behavior_record_encode_protobuf(record, wire, sizeof(wire));
    assert(bytes && !edr_sha256_hex(slot.data, slot.size, slot_digest) &&
           !edr_sha256_hex(wire, bytes, wire_digest));
    printf("{\"wire_control\":\"%s\",\"slot_bytes\":%u,\"slot_sha256\":\"%s\","
           "\"behavior_bytes\":%zu,\"behavior_sha256\":\"%s\"}\n",
           id, slot.size, slot_digest, bytes, wire_digest);
  }
  if (strncmp(id, "os-4657-", 8)) assert(!edr_local_evidence_cache_is_candidate(record));
  edr_local_evidence_cache_record_behavior(record);
  free(record);
}

static void transition_input(const char *id, const char *rid, const char *op,
                             const char *name_data, const char *values, int64_t stamp,
                             int recycled) {
  char xml[4800];
  const int n = snprintf(xml, sizeof(xml),
      "<Event><System><EventRecordID>%s</EventRecordID></System><EventData>"
      "<Data Name='ProcessId'>0x2a</Data><Data Name='ProcessName'>C:\\Synthetic\\fixture.exe</Data>"
      "<Data Name='ObjectName'>\\REGISTRY\\MACHINE\\SOFTWARE\\SyntheticTransition</Data>"
      "%s<Data Name='OperationType'>%s</Data>%s</EventData></Event>", rid, name_data, op, values);
  assert(n > 0 && (size_t)n < sizeof(xml));
  transition_deliver(id, xml, stamp, recycled);
}

static int64_t transition_stamp(void) {
  struct timespec now;
  assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  return ((int64_t)now.tv_sec - 1) * INT64_C(1000000000) + now.tv_nsec;
}

static void transition_extra(int64_t stamp, const char *name) {
  const char both_types[] =
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>";
  transition_input("type-changed", "60", "%%1905", name,
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1874</Data>"
      "<Data Name='OldValue'>same</Data><Data Name='NewValue'>same</Data>", stamp + 60, 0);
  transition_input("delete-default", "61", "%%1906", name,
      "<Data Name='OldValueType'>%%1873</Data><Data Name='OldValue'>previous</Data>", stamp + 61, 0);
  transition_input("delete-unknown", "62", "%%1906", "",
      "<Data Name='OldValueType'>%%1873</Data><Data Name='OldValue'>previous</Data>", stamp + 62, 0);
  transition_input("create-missing", "63", "%%1904", name,
      "<Data Name='NewValueType'>%%1873</Data>", stamp + 63, 0);
  transition_input("duplicate-and-unknown-entity", "64", "%%1905", name,
      "<Data Name='OldValueType'>%%8888</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'>a</Data><Data Name=\"OldValue\">b</Data>"
      "<Data Name='NewValue'>&#x41;</Data>", stamp + 64, 0);
  transition_input("normalized", "65", "%%1905", name,
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'>a b</Data><Data Name='NewValue'>a\nb</Data>", stamp + 65, 0);
  transition_input("same-rendering", "66", "%%1905", name,
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'>a&amp;b</Data><Data Name='NewValue'>a&amp;b</Data>", stamp + 66, 0);
  char prefix[1023], long_values[2300];
  memset(prefix, 'a', sizeof(prefix) - 1);
  prefix[sizeof(prefix) - 1] = 0;
  int bytes = snprintf(long_values, sizeof(long_values), "%s<Data Name='OldValue'>%s\xe4\xb8\xad</Data>"
      "<Data Name='NewValue'>%s\xe6\x96\x87</Data>", both_types, prefix, prefix);
  assert(bytes > 0 && (size_t)bytes < sizeof(long_values));
  transition_input("long-equal-prefix", "67", "%%1905", name, long_values, stamp + 67, 0);
  transition_deliver("body-rid", "<Event><EventData><System><EventRecordID>68</EventRecordID></System>"
      "<Data Name='ProcessId'>42</Data><Data Name='ObjectName'>SyntheticRegistry</Data>"
      "<Data Name='ObjectValueName'>named</Data><Data Name='OperationType'>%%1905</Data>"
      "<Data Name='OldValue'>a</Data><Data Name='NewValue'>b</Data></EventData></Event>", stamp + 68, 0);
  EdrBehaviorRecord *ordinary = calloc(1, sizeof(*ordinary));
  assert(ordinary);
  ordinary->pid = 42;
  ordinary->priority = 2;
  ordinary->event_time_ns = stamp + 70;
  ordinary->type = EDR_EVENT_REG_SET_VALUE;
  ordinary->process_start_key = UINT64_MAX;
  ordinary->process_creation_filetime_100ns = UINT64_C(133700000000000001);
  strcpy(ordinary->process_generation_source, "etw_start_key_live_telemetry");
  strcpy(ordinary->tenant_id, "t");
  strcpy(ordinary->endpoint_id, "ep");
  strcpy(ordinary->event_id, "non-4657");
  strcpy(ordinary->reg_key_path, "HKCU\\Synthetic");
  strcpy(ordinary->reg_value_name, "named");
  strcpy(ordinary->reg_op, "set_value");
  strcpy(ordinary->reg_source, "kernel_registry");
  assert(!edr_local_evidence_cache_is_candidate(ordinary));
  edr_local_evidence_cache_record_behavior(ordinary);
  free(ordinary);
}

static void transition_named_owner(int64_t stamp, const char *id) {
  EdrBehaviorRecord *record = calloc(1, sizeof(*record));
  assert(record);
  record->pid = 42;
  record->priority = 1;
  record->type = EDR_EVENT_FILE_WRITE;
  record->event_time_ns = stamp;
  record->process_start_key = UINT64_MAX;
  record->process_creation_filetime_100ns = UINT64_C(133700000000000001);
  record->file_actor_generation_validated = 1;
  strcpy(record->tenant_id, "t");
  strcpy(record->endpoint_id, "ep");
  snprintf(record->event_id, sizeof(record->event_id), "%s", id);
  snprintf(record->file_path, sizeof(record->file_path), "C:/synthetic/window-%s.exe", id);
  strcpy(record->detection_context, "{\"severity\":\"P1\"}");
  assert(edr_local_evidence_cache_is_candidate(record));
  edr_local_evidence_cache_record_behavior(record);
  free(record);
}

static void transition_seed(int64_t stamp, int extra) {
  const char def[] = "<Data Name='ObjectValueName'/>";
  const char zero[] =
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'/><Data Name='NewValue'>0</Data>";
  const char ab[] =
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'>synthetic-A</Data><Data Name='NewValue'>synthetic-different-B</Data>";
  const char ba[] =
      "<Data Name='OldValueType'>%%1873</Data><Data Name='NewValueType'>%%1873</Data>"
      "<Data Name='OldValue'>synthetic-different-B</Data><Data Name='NewValue'>synthetic-A</Data>";
  transition_input("ab", "18446744073709551614", "%%1905", def, ab, stamp - 1, 0);
  transition_input("zero", "18446744073709551613", "%%1905", def, zero, stamp - 1, 0);

  char fact[65];
  record_evidence(stamp, fact);
  if (extra) transition_named_owner(stamp, "e2");
  transition_input("ba", "18446744073709551615", "%%1905", def, ba, stamp + 1, 0);
  transition_input("wrong-generation", "52", "%%1905", def, ba, stamp + 2, 1);
  transition_input("unknown-name", "53", "%%1905", "", ba, stamp + 3, 0);
  if (extra) transition_extra(stamp, def);
  if (getenv("EDR_TEST_TRANSITION_RAW")) {
    for (unsigned number = 3346; number <= 3347; ++number) {
      char name[32], body[16384];
      snprintf(name, sizeof(name), "os-4657-%u.xml", number);
      FILE *f = fopen(name, "rb");
      assert(f);
      size_t bytes = fread(body, 1, sizeof(body) - 1, f);
      assert(feof(f) && !ferror(f) && bytes > 0);
      fclose(f);
      body[bytes] = 0;
      transition_deliver(name, body, stamp + (int64_t)number, 0);
    }
  }
  edr_local_evidence_cache_close();
  FILE *saved = fopen("fixture-anchor", "wb");
  assert(saved);
  assert(fprintf(saved, "%lld\n", (long long)stamp) > 0);
  assert(fclose(saved) == 0);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
}

static void transition_request(int64_t stamp, const char *kind, uint32_t limit, uint32_t bytes,
                               const char *owner, uint64_t birth) {
  const int n = snprintf(payload, sizeof(payload),
      "{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"alert_id\":\"a\",\"source_event_id\":\"%s\",\"pid\":42,"
      "\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"%llu\","
      "\"source_time_ns\":\"%lld\",\"kind\":\"%s\",\"from_ns\":\"%lld\",\"until_ns\":\"%lld\","
      "\"limit\":%u,\"max_bytes\":%u}",
      owner, (unsigned long long)birth, (long long)stamp, kind,
      (long long)(stamp - INT64_C(120000000000)), (long long)(stamp + INT64_C(120000000000)), limit, bytes);
  assert(n > 0 && (size_t)n < sizeof(payload));
}

static void transition_reject_detail(const EdrCommandStateRecord *result, cJSON *changed) {
  char projected[8193];
  char *wire = cJSON_PrintUnformatted(changed);
  assert(wire);
  assert(edr_command_result_project_detail(&result->result_authorization, type, 1, 0,
      wire, projected, sizeof(projected)) < 0);
  cJSON_free(wire);
  cJSON_Delete(changed);
}

static void transition_check_projector(const EdrCommandStateRecord *result, const cJSON *receipt) {
  const cJSON *scope = cJSON_GetObjectItemCaseSensitive(receipt, "scope");
  const int old_kind = !strcmp(fixture_string(scope, "kind"), "registry");
  cJSON *changed = cJSON_Duplicate(receipt, 1);
  assert(changed);
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(changed, "rows");
  if (old_kind) {
    assert(rows->child && cJSON_AddObjectToObject(rows->child, "registry_transition"));
    transition_reject_detail(result, changed);
    return;
  }
  cJSON *first = cJSON_DetachItemFromArray(rows, 0);
  assert(first && rows->child && cJSON_AddItemToArray(rows, first));
  transition_reject_detail(result, changed);
  const char *fields[] = {"raw", "data", "preview", "hash"};
  for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    changed = cJSON_Duplicate(receipt, 1);
    assert(changed);
    rows = cJSON_GetObjectItemCaseSensitive(changed, "rows");
    cJSON *metadata = cJSON_GetObjectItemCaseSensitive(rows->child, "registry_transition");
    cJSON *target = i % 2 ? cJSON_GetObjectItemCaseSensitive(metadata, "before") : metadata;
    assert(cJSON_AddStringToObject(target, fields[i], "synthetic-forbidden"));
    transition_reject_detail(result, changed);
  }
  struct Mutation { const char *section; const char *key; const char *json; };
  const struct Mutation bad[] = {
    {"before", "status", "\"arbitrary\""}, {"before", "type_token", "1871"},
    {"before", "captured_text_bytes", "1"}, {NULL, "record_id", "\"18446744073709551616\""},
    {NULL, "comparison", "\"same_rendered_text\""}, {NULL, "default_name_observed", "false"},
    {NULL, "source", "\"kernel_registry\""}
  };
  for (unsigned i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
    changed = cJSON_Duplicate(receipt, 1);
    assert(changed);
    rows = cJSON_GetObjectItemCaseSensitive(changed, "rows");
    cJSON *metadata = cJSON_GetObjectItemCaseSensitive(rows->child, "registry_transition");
    cJSON *target = bad[i].section ? cJSON_GetObjectItemCaseSensitive(metadata, bad[i].section) : metadata;
    cJSON *value = cJSON_Parse(bad[i].json);
    assert(value && cJSON_ReplaceItemInObjectCaseSensitive(target, bad[i].key, value));
    transition_reject_detail(result, changed);
  }
}

static cJSON *transition_signed(EVP_PKEY *key, const char *id, int expected) {
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = transition_stamp() / INT64_C(1000000) + 1000;
  meta.deadline_ms = 60000;
  sign_command(key, id, &meta);
  assert(edr_command_cancel_begin(id));
  int received = edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta);
  if (!received) {
    edr_command_cancel_end(id);
    printf("{\"command\":\"%s\",\"admitted\":false}\n", id);
  }
  assert(received == expected);
  if (!received) return NULL;
  replay_held_command(id, &meta);
  EdrCommandStateRecord *result = calloc(1, sizeof(*result));
  assert(result && edr_command_state_begin(id, type, &meta, NULL, result) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(result->execution_status == 1 && !result->exit_code && result->report_pending && !result->report_policy_held);
  cJSON *receipt = cJSON_Parse(result->detail);
  assert(receipt);
  char *http = edr_command_result_http_json("ep", "test", id, type, 1, 0, result->detail,
      result->result_finished_unix_ms, result->soar_correlation_id, "", "");
  char why[128];
  assert(http && edr_egress_request_validate_for_scope("POST", EDR_ALERT_WINDOW_RESULT_SUFFIX,
      "application/json", http, strlen(http), "t", "ep", why, sizeof(why)) == 0);
  assert(!strstr(result->detail, "synthetic-different-B") && !strstr(result->detail, "synthetic-A"));
  if (!strcmp(id, "transition-extended-entitled") || !strcmp(id, "transition-extended-legacy-kind"))
    transition_check_projector(result, receipt);
  printf("{\"command\":\"%s\",\"admitted\":true,\"receipt\":%s}\n", id, result->detail);
  edr_command_result_json_free(http);
  free(result);
  return receipt;
}

static const cJSON *transition_by_rid(const cJSON *rows, const char *id) {
  const cJSON *row = NULL;
  cJSON_ArrayForEach(row, rows) {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(row, "registry_transition");
    const char *rid = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(item, "record_id"));
    if (rid && !strcmp(rid, id)) return item;
  }
  return NULL;
}

static void transition_assert_side(const cJSON *metadata, const char *name, const char *state,
                                   int type, int source, int captured) {
  const cJSON *side = cJSON_GetObjectItemCaseSensitive(metadata, name);
  assert(side && !strcmp(fixture_string(side, "status"), state));
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(side, "type_token");
  assert(type ? cJSON_IsNumber(item) && item->valueint == type : !item);
  item = cJSON_GetObjectItemCaseSensitive(side, "source_text_bytes");
  assert(source >= 0 ? cJSON_IsNumber(item) && item->valueint == source : !item);
  item = cJSON_GetObjectItemCaseSensitive(side, "captured_text_bytes");
  assert(captured >= 0 ? cJSON_IsNumber(item) && item->valueint == captured : !item);
}

static void transition_check_receipt(const cJSON *rows, int extra) {
  const cJSON *item = transition_by_rid(rows, "18446744073709551613");
  transition_assert_side(item, "before", "empty", 1873, 0, 0);
  transition_assert_side(item, "after", "complete", 1873, 1, 1);
  item = transition_by_rid(rows, "18446744073709551614");
  transition_assert_side(item, "before", "complete", 1873, 11, 11);
  transition_assert_side(item, "after", "complete", 1873, 21, 21);
  item = transition_by_rid(rows, "18446744073709551615");
  transition_assert_side(item, "before", "complete", 1873, 21, 21);
  transition_assert_side(item, "after", "complete", 1873, 11, 11);
  assert(!transition_by_rid(rows, "52") && !transition_by_rid(rows, "53"));
  if (getenv("EDR_TEST_TRANSITION_RAW")) {
    item = transition_by_rid(rows, "3346");
    transition_assert_side(item, "before", "complete", 1873, 4, 4);
    transition_assert_side(item, "after", "complete", 1873, 5, 5);
    item = transition_by_rid(rows, "3347");
    transition_assert_side(item, "before", "complete", 1873, 5, 5);
    transition_assert_side(item, "after", "truncated", 1873, 1024, 1023);
    assert(!strcmp(fixture_string(item, "comparison"), "unknown"));
  }
  if (!extra) return;
  item = transition_by_rid(rows, "60");
  transition_assert_side(item, "before", "complete", 1873, 4, 4);
  transition_assert_side(item, "after", "complete", 1874, 4, 4);
  assert(!strcmp(fixture_string(item, "comparison"), "unknown"));
  item = transition_by_rid(rows, "61");
  transition_assert_side(item, "after", "not_applicable", 0, -1, -1);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(item, "default_name_observed")));
  assert(!transition_by_rid(rows, "62"));
  item = transition_by_rid(rows, "63");
  transition_assert_side(item, "before", "not_applicable", 0, -1, -1);
  transition_assert_side(item, "after", "missing", 1873, -1, -1);
  item = transition_by_rid(rows, "64");
  transition_assert_side(item, "before", "unavailable", 0, -1, -1);
  transition_assert_side(item, "after", "unavailable", 1873, -1, -1);
  item = transition_by_rid(rows, "65");
  transition_assert_side(item, "after", "normalized", 1873, 3, 3);
  assert(!strcmp(fixture_string(item, "comparison"), "unknown"));
  item = transition_by_rid(rows, "66");
  transition_assert_side(item, "before", "complete", 1873, 3, 3);
  assert(!strcmp(fixture_string(item, "comparison"), "same_rendered_text"));
  item = transition_by_rid(rows, "67");
  transition_assert_side(item, "before", "truncated", 1873, 1025, 1022);
  transition_assert_side(item, "after", "truncated", 1873, 1025, 1022);
  assert(!strcmp(fixture_string(item, "comparison"), "unknown"));
  assert(!transition_by_rid(rows, "68") && !transition_by_rid(rows, "18446744073709551616"));
  const cJSON *last = cJSON_GetArrayItem(rows, cJSON_GetArraySize(rows) - 1);
  item = cJSON_GetObjectItemCaseSensitive(last, "registry_transition");
  assert(!strcmp(fixture_string(item, "source"), "unknown") && cJSON_GetArraySize(item) == 1);
}

static void registry_transition_replay(const char *arm) {
  const int extra = !strcmp(arm, "extended");
  const int expect_new = extra || !strcmp(arm, "candidate") || !strcmp(arm, "read-baseline");
  const int seed = extra || !strcmp(arm, "candidate") || !strcmp(arm, "baseline");
  assert(expect_new || seed || !strcmp(arm, "old-read-candidate"));
  setvbuf(stdout, NULL, _IONBF, 0);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR", "transition-command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
  int64_t stamp = transition_stamp();
  if (seed) {
    const char *fixed = getenv("EDR_TEST_TRANSITION_STAMP");
    if (fixed) {
      char *end = NULL;
      stamp = strtoll(fixed, &end, 10);
      assert(stamp > 0 && end && !*end);
    }
    transition_seed(stamp, extra);
  } else {
    long long stored;
    FILE *f = fopen("fixture-anchor", "rb");
    assert(f && fscanf(f, "%lld", &stored) == 1 && fclose(f) == 0);
    stamp = (int64_t)stored;
  }
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  const uint64_t birth = UINT64_C(133700000000000001);
  char id[96];
  transition_request(stamp, "registry", 50, 8192, "e", birth);
  snprintf(id, sizeof(id), "transition-%s-legacy-kind", arm);
  cJSON *legacy = transition_signed(key, id, 1);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(legacy, "rows");
  const int row_count = (getenv("EDR_TEST_TRANSITION_RAW") ? 5 : 3) + (extra ? 9 : 0);
  assert(cJSON_GetArraySize(rows) == row_count);
  for (const cJSON *row = rows->child; row; row = row->next)
    assert(cJSON_GetArraySize(row) == 9 && !cJSON_GetObjectItemCaseSensitive(row, "registry_transition"));
  cJSON_Delete(legacy);
  transition_request(stamp, "registry_transition", 50, 8192, "e", birth);
  snprintf(id, sizeof(id), "transition-%s-entitled", arm);
  cJSON *enriched = transition_signed(key, id, expect_new);
  if (enriched) {
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(enriched, "rows");
    assert(cJSON_GetArraySize(rows) == row_count);
    const cJSON *transition = cJSON_GetObjectItemCaseSensitive(rows->child, "registry_transition");
    assert(!strcmp(fixture_string(transition, "source"), seed ? "security_4657" : "unknown"));
    if (seed) {
      assert(!strcmp(fixture_string(transition, "record_id"), "18446744073709551613"));
      transition_check_receipt(rows, extra);
    } else {
      for (const cJSON *row = rows->child; row; row = row->next) {
        const cJSON *legacy_metadata = cJSON_GetObjectItemCaseSensitive(row, "registry_transition");
        assert(cJSON_GetArraySize(legacy_metadata) == 1 &&
               !strcmp(fixture_string(legacy_metadata, "source"), "unknown"));
      }
    }
    cJSON_Delete(enriched);
  }
  if (extra) {
    transition_request(stamp, "registry", 50, 8192, "e", birth);
    EdrSoarCommandMeta meta = {0};
    meta.issued_at_unix_ms = transition_stamp() / INT64_C(1000000) + 1000;
    meta.deadline_ms = 60000;
    sign_command(key, "transition-altered-kind", &meta);
    transition_request(stamp, "registry_transition", 50, 8192, "e", birth);
    assert(!edr_command_receive_envelope("transition-altered-kind", type, (const uint8_t *)payload,
        strlen(payload), &meta));
    assert(edr_command_state_count_inbox() == 0);
    const char *alien_fields[] = {"tenant_id", "endpoint_id"};
    for (unsigned i = 0; i < sizeof(alien_fields) / sizeof(alien_fields[0]); ++i) {
      transition_request(stamp, "registry_transition", 50, 8192, "e", birth);
      cJSON *query = cJSON_Parse(payload);
      assert(query && cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(query, alien_fields[i]), "wrong"));
      char *wire = cJSON_PrintUnformatted(query);
      assert(wire && strlen(wire) < sizeof(payload));
      strcpy(payload, wire);
      cJSON_free(wire);
      cJSON_Delete(query);
      snprintf(id, sizeof(id), "transition-wrong-%s", alien_fields[i]);
      cJSON *other = transition_signed(key, id, 0);
      assert(!other);
    }
    transition_request(stamp, "registry_transition", 50, 8192, "e2", birth);
    cJSON *second = transition_signed(key, "transition-second-owner", 1);
    transition_check_receipt(cJSON_GetObjectItemCaseSensitive(second, "rows"), 1);
    cJSON_Delete(second);
    transition_request(stamp, "registry_transition", 50, 8192, "e", birth + 1);
    cJSON *wrong = transition_signed(key, "transition-wrong-generation", 1);
    assert(!strcmp(fixture_string(wrong, "coverage"), "owner_unavailable"));
    assert(!cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(wrong, "rows")));
    cJSON_Delete(wrong);
    transition_request(stamp, "registry_transition", 50, 8192, "missing-owner", birth);
    wrong = transition_signed(key, "transition-missing-owner", 1);
    assert(!strcmp(fixture_string(wrong, "coverage"), "owner_unavailable"));
    assert(!cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(wrong, "rows")));
    cJSON_Delete(wrong);
    transition_request(stamp, "registry_transition", 1, 8192, "e", birth);
    cJSON *limited = transition_signed(key, "transition-row-limit", 1);
    const cJSON *first = cJSON_GetObjectItemCaseSensitive(limited, "rows");
    assert(cJSON_GetArraySize(first) == 1 && transition_by_rid(first, "18446744073709551613") &&
           cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(limited, "output_truncated")));
    cJSON_Delete(limited);
    transition_request(stamp, "registry_transition", 50, 1100, "e", birth);
    limited = transition_signed(key, "transition-zero-row-budget", 1);
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(limited, "rows")) == 0 &&
           cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(limited, "output_truncated")));
    cJSON_Delete(limited);
    transition_request(stamp, "registry_transition", 50, 1280, "e", birth);
    limited = transition_signed(key, "transition-byte-limit", 1);
    first = cJSON_GetObjectItemCaseSensitive(limited, "rows");
    assert(cJSON_GetArraySize(first) == 1 && transition_by_rid(first, "18446744073709551613") &&
           cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(limited, "output_truncated")));
    cJSON_Delete(limited);
  }
  printf("{\"event_slot_bytes\":%zu,\"record_bytes\":%zu,\"payload_bytes\":%u}\n",
         sizeof(EdrEventSlot), sizeof(EdrBehaviorRecord), EDR_MAX_EVENT_PAYLOAD);
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
}
