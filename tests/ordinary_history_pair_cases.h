/* T22. Synthetic script alerts sharing one process generation. The caller
 * supplies a private directory and the same T to each independent process. */
#define PAIR_DB "pair.db"
static const struct { int offset; const char *id; } pair_inputs[] = {
  {-20, "a-only"}, {-10, "both-pre"}, {0, "source-a"}, {10, "between"},
  {15, "source-b"}, {20, "shared"}, {21, "wrong-birth"}, {35, "b-only"}
};

static void pair_script(EdrBehaviorRecord *r, int64_t t, unsigned i) {
  history_actor(r, t + pair_inputs[i].offset * HISTORY_NS, i);
  strcpy(r->event_id, pair_inputs[i].id);
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  strcpy(r->process_generation_source, "process_tree_cache_verified");
  strcpy(r->source_completeness, "COMPLETE");
  if (i == 6) ++r->process_creation_filetime_100ns;
  replay_profile_preview(r->script_snippet, "typical", i);
  if (i == 2 || i == 4) strcpy(r->detection_context, "{\"severity\":\"P0\"}");
}

static int pair_count(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  assert(!sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL));
  int count = overlap_count(db, sql);
  assert(!sqlite3_close(db));
  return count;
}

static int pair_owners(void) {
  return pair_count(PAIR_DB, "SELECT count(*) FROM p0_candidates");
}

static void pair_seed(EdrBehaviorRecord *r, int64_t t) {
  for (unsigned i = 0; i < 8; ++i) {
    pair_script(r, t, i);
    edr_local_evidence_cache_test_set_now_unix_ns(r->event_time_ns);
    if (i == 4) edr_local_evidence_cache_test_set_retention_monotonic_ms(16000);
    /* Use the real alert writer. No script execution or detector is implied. */
    if (r->detection_context[0]) assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_local_evidence_cache_close();
  assert(pair_owners() == 2 && pair_count(PAIR_DB, "SELECT count(*) FROM p0_candidates c "
      "JOIN artifacts a USING(tenant_id,endpoint_id,candidate_id) WHERE c.type=40 AND c.pid=42 "
      "AND a.artifact_type='p0_context_bundle' AND json_extract(a.manifest_json,'$.source_event_id') "
      "IN ('source-a','source-b')") == 2);
  assert(pair_count(PAIR_DB ".ordinary-history", "SELECT count(*) FROM ordinary_events "
      "WHERE event_type=40 AND pid=42 AND cmdline LIKE 'enc:v1:%'") == 8);
  assert(pair_count(PAIR_DB ".ordinary-history", "SELECT count(*) FROM ordinary_events WHERE "
      "source_event_id='wrong-birth' AND process_creation_filetime_100ns='133700000000000002'") == 1);
  puts("pair_seed stored=8 owners=2");
}

/* A signed network query attests owner availability only. All observations
 * in this fixture are scripts, so an empty network projection is required. */
static int pair_network(EVP_PKEY *key, int64_t anchor, const char *alert, const char *source) {
  make_request(anchor);
  cJSON *q = cJSON_Parse(payload);
  history_v2_replace(q, "alert_id", alert);
  history_v2_replace(q, "source_event_id", source);
  assert(cJSON_AddBoolToObject(q, "include_gap_detail", 1));
  char *wire = cJSON_PrintUnformatted(q);
  assert(wire && strlen(wire) < sizeof(payload));
  strcpy(payload, wire);
  cJSON_free(wire);
  char id[48];
  snprintf(id, sizeof(id), "pair-%s-%llu", alert, (unsigned long long)edr_monotonic_ns());
  cJSON *receipt = transition_signed(key, id, 1);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  assert(cJSON_Compare(q, cJSON_GetObjectItemCaseSensitive(receipt, "scope"), 1) &&
         cJSON_IsArray(rows) && !cJSON_GetArraySize(rows) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "scan_limited")) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
  const char *coverage = fixture_string(receipt, "coverage");
  const cJSON *detail = cJSON_GetObjectItemCaseSensitive(receipt, "window_gap_detail");
  assert(!detail || cJSON_IsString(detail));
  printf("pair_read owner=%s alert_window_coverage=%s window_gap_detail=%s\n",
         alert, coverage, detail ? detail->valuestring : "-");
  int retained = !strcmp(coverage, "retained_window");
  if (retained) {
    assert(strtoll(fixture_string(receipt, "window_from_ns"), NULL, 10) == anchor - 30 * HISTORY_NS &&
           strtoll(fixture_string(receipt, "window_until_ns"), NULL, 10) == anchor + 30 * HISTORY_NS);
  } else assert(!strcmp(coverage, "owner_unavailable"));
  cJSON_Delete(receipt);
  cJSON_Delete(q);
  return retained;
}

static void pair_read(EVP_PKEY *key, EdrCommandStateRecord *record, EdrBehaviorRecord *r,
                      int64_t t, unsigned owner, int owners) {
  const char *alert = owner ? "alert-b" : "alert-a";
  const char *source = owner ? "source-b" : "source-a";
  int64_t anchor = t + owner * 15 * HISTORY_NS;
  int retained = pair_network(key, anchor, alert, source);
  assert(retained == (owners == 2 || (owners == 1 && owner)));
  int64_t issued = history_pilot_now_ms();
  cJSON *q = edges_request(anchor, issued, 30, source, 0);
  history_v2_replace(q, "alert_id", alert);
  char until[32];
  snprintf(until, sizeof(until), "%lld", (long long)(anchor + 30 * HISTORY_NS));
  history_v2_replace(q, "until_ns", until);
  cJSON *receipt = history_v2_run(key, q, issued, 0, 0, NULL, record);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
  size_t bytes = history_window_body(record);
  assert(cJSON_IsArray(rows) && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")) &&
         bytes > 0);
  char ids[128] = "";
  unsigned previous = 0;
  cJSON_ArrayForEach(row, rows) {
    unsigned long long seq = strtoull(fixture_string(row, "host_seq"), NULL, 10);
    assert(seq > previous && seq <= 8 && seq != 7);
    previous = (unsigned)seq;
    pair_script(r, t, previous - 1);
    assert(r->event_time_ns >= anchor - 30 * HISTORY_NS && r->event_time_ns <= anchor + 30 * HISTORY_NS &&
           !strcmp(fixture_string(row, "source_event_id"), r->event_id) &&
           !strcmp(fixture_string(row, "cmdline"), r->script_snippet) &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) == EDR_EVENT_SCRIPT_POWERSHELL &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count")) == 1 &&
           strtoll(fixture_string(row, "first_ns"), NULL, 10) == r->event_time_ns &&
           strtoll(fixture_string(row, "last_ns"), NULL, 10) == r->event_time_ns);
    assert(strlen(ids) + strlen(r->event_id) + 2 <= sizeof(ids));
    if (ids[0]) strcat(ids, ",");
    strcat(ids, r->event_id);
  }
  printf("pair_read owner=%s rows=%d ids=%s result_bytes=%zu\n", alert,
         cJSON_GetArraySize(rows), ids[0] ? ids : "-", bytes);
  cJSON_Delete(receipt);
  cJSON_Delete(q);
}

static void pair_sweep(EdrBehaviorRecord *r, int64_t t) {
  assert(pair_count(PAIR_DB ".ordinary-history", "SELECT count(*) FROM ordinary_events") == 8);
  for (unsigned i = 0; i < 64; ++i) {
    history_actor(r, t + 86446 * HISTORY_NS, 500 + i);
    ++r->pid;
    ++r->process_creation_filetime_100ns;
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_local_evidence_cache_close();
  assert(pair_owners() == 2 && pair_count(PAIR_DB ".ordinary-history",
      "SELECT count(*) FROM ordinary_events WHERE pid=43") == 64);
  int kept = pair_count(PAIR_DB ".ordinary-history", "SELECT count(*) FROM ordinary_events WHERE pid=42");
  printf("pair_sweep before=8 kept=%d added=64\n", kept);
}

static void history_trial_pair(const char *phase, int64_t t) {
  int seed = !strcmp(phase, "seed"), read = !strcmp(phase, "read"), sweep = !strcmp(phase, "sweep");
  int retire_a = !strcmp(phase, "retire_a"), retire_b = !strcmp(phase, "retire_b");
  assert(seed || read || sweep || retire_a || retire_b);
  assert(t > 120 * HISTORY_NS && t < INT64_MAX - 90016 * HISTORY_NS);
  assert(getenv("EDR_TEST_HISTORY_SEGMENTS") && !strcmp(getenv("EDR_TEST_HISTORY_SEGMENTS"), "0"));
  assert(history_v2_exists(PAIR_DB) == !seed && history_v2_exists(PAIR_DB ".ordinary-history") == !seed);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "30"));
  int owners = seed ? 0 : pair_owners();
  int64_t now = seed ? t - 20 * HISTORY_NS : owners == 2 ? t + 46 * HISTORY_NS :
                t + (owners ? 90000 : 90015) * HISTORY_NS + 1;
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  edr_local_evidence_cache_test_set_window_recovery_identity(1);
  assert(!edr_local_evidence_cache_open_with_policy(PAIR_DB, 16, 1, 25));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  if (seed) pair_seed(r, t);
  else if (sweep) pair_sweep(r, t);
  else if (read) {
    /* Restore real time before issuing or checking any signed grant. */
    edr_local_evidence_cache_test_set_now_unix_ns(0);
    EVP_PKEY *key = test_signer();
    EdrCommandStateRecord *record = calloc(1, sizeof(*record));
    assert(record);
    start_replay_executor();
    pair_read(key, record, r, t, 0, owners);
    pair_read(key, record, r, t, 1, owners);
    assert(edr_command_executor_shutdown_timeout(1000));
    free(record);
    EVP_PKEY_free(key);
    edr_local_evidence_cache_close();
  } else {
    /* As in --overlap, replay the original trigger to commit elapsed active
     * time. The caller must allow 30 real seconds for the window to age. */
    assert(owners == (retire_a ? 2 : 1));
    edr_local_evidence_cache_test_set_now_unix_ns(t + (retire_a ? 90000 : 90015) * HISTORY_NS + 1);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000 + (retire_a ? 90000000 - 15000 : 15000));
    pair_script(r, t, retire_a ? 2 : 4);
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    edr_local_evidence_cache_close();
    assert(!edr_local_evidence_cache_open_with_policy(PAIR_DB, 16, 1, 25));
    edr_local_evidence_cache_close();
    int remaining = pair_owners();
    assert(remaining == owners - 1);
    printf("pair_retire owner=%c remaining=%d\n", retire_a ? 'a' : 'b', remaining);
  }
  free(r);
  edr_command_bind_config(NULL);
}
