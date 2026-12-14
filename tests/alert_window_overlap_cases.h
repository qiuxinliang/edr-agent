/* T22. Build the Debug replay target with -DCMAKE_C_FLAGS=-DEDR_LOCAL_EVIDENCE_CACHE_TESTING=1.
 * Run --overlap in a fresh directory. Fixture hooks model wall time, active
 * residence and matching live generations. Window age uses 30 real seconds. */
#define OVERLAP_DB "overlap.db"

static const int64_t overlap_offsets[] = {
    15 * HISTORY_NS - 1, 15 * HISTORY_NS, 15 * HISTORY_NS + 1,
    30 * HISTORY_NS - 1, 30 * HISTORY_NS, 30 * HISTORY_NS + 1,
    45 * HISTORY_NS - 1, 45 * HISTORY_NS, 45 * HISTORY_NS + 1};
static char overlap_facts[8][65];

static void overlap_trigger(EdrBehaviorRecord *r, int64_t t, unsigned owner) {
  history_actor(r, t + owner * 15 * HISTORY_NS, owner);
  strcpy(r->event_id, owner ? "source-b" : "source-a");
  r->type = EDR_EVENT_FILE_WRITE;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  r->file_actor_generation_validated = 1;
  strcpy(r->file_path, "C:/synthetic/window-source.exe");
  strcpy(r->detection_context, "{\"severity\":\"P0\"}");
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
}

static void overlap_network(EdrBehaviorRecord *r, int64_t t, unsigned first, unsigned last) {
  for (unsigned i = first; i <= last; ++i) {
    history_actor(r, t + overlap_offsets[i], i);
    edr_local_evidence_cache_record_behavior(r);
  }
}

static void overlap_open(void) {
  assert(!edr_local_evidence_cache_open_with_policy(OVERLAP_DB, 16, 1, 25));
}

static int overlap_count(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  int count = sqlite3_column_int(st, 0);
  assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
  return count;
}

static void overlap_reopen(int history_rows) {
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(OVERLAP_DB ".ordinary-history", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(overlap_count(db, "SELECT count(*) FROM ordinary_events WHERE pid=42") == history_rows);
  if (!history_rows) assert(overlap_count(db, "SELECT count(*) FROM ordinary_events WHERE pid=43") == 64);
  assert(sqlite3_close(db) == SQLITE_OK);
  overlap_open();
}

static void overlap_rows(sqlite3 *db, const cJSON *rows, int64_t t, unsigned owner, unsigned count) {
  assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) == (int)count);
  unsigned seen = 0;
  const cJSON *row;
  cJSON_ArrayForEach(row, rows) {
    uint32_t port;
    assert(window_uint(row, "remote_port", 51000, 51007, &port));
    unsigned i = port - 51000;
    assert(i < count && !(seen & (1u << i)));
    seen |= 1u << i;
    assert(cJSON_GetArraySize(row) == 8 && !strcmp(fixture_string(row, "remote_ip"), "192.0.2.74") &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "pid")) == 42 &&
           !strcmp(fixture_string(row, "process_start_key"), "18446744073709551615") &&
           !strcmp(fixture_string(row, "process_creation_filetime_100ns"), "133700000000000001") &&
           strtoll(fixture_string(row, "event_time_ns"), NULL, 10) == t + overlap_offsets[i]);
    if (owner && !i) {
      /* A's first post event is B's pre event, one ns before B starts. */
      assert(!strcmp(fixture_string(row, "phase"), "pre") &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "slot")) == 0);
      continue;
    }
    const char *fact = fixture_string(row, "fact_id");
    assert(!strcmp(fixture_string(row, "phase"), "post") && strlen(fact) == 64);
    if (!overlap_facts[i][0]) strcpy(overlap_facts[i], fact);
    assert(!strcmp(fact, overlap_facts[i]));
    /* The same fact_id must be bound once to each entitled owner. */
    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT count(*) FROM context_reference_projection r JOIN p0_candidates p "
        "ON p.candidate_id=r.candidate_id JOIN context_facts f ON f.fact_id=r.fact_id "
        "WHERE p.event_time_ns=?1 AND r.fact_id=?2 AND "
        "json_extract(f.manifest_template_json,'$.source_event_id')=printf('history-%03d',?3)";
    assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
           sqlite3_bind_int64(st, 1, t + owner * 15 * HISTORY_NS) == SQLITE_OK &&
           sqlite3_bind_text(st, 2, fact, -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_int(st, 3, (int)i) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
           sqlite3_column_int(st, 0) == 1 && sqlite3_finalize(st) == SQLITE_OK);
  }
}

static void overlap_stage(EVP_PKEY *key, int64_t t, unsigned stage, unsigned owners) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(OVERLAP_DB, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  unsigned expected_refs = !stage ? 11 : owners == 2 ? 14 : owners * 8;
  unsigned expected_facts = expected_refs - (owners == 2 ? 4 : 0);
  assert(overlap_count(db, "SELECT count(*) FROM p0_candidates") == (int)owners);
  assert(overlap_count(db, "SELECT count(*) FROM artifacts") == (int)owners);
  assert(overlap_count(db, "SELECT count(*) FROM context_retirement_progress") == 0);
  assert(overlap_count(db, "SELECT count(*) FROM context_reference_projection") == (int)expected_refs);
  assert(overlap_count(db, "SELECT count(*) FROM context_facts") == (int)expected_facts);
  for (unsigned owner = 0; owner < 2; ++owner) {
    int64_t anchor = t + owner * 15 * HISTORY_NS;
    int live = owners == 2 || (owners == 1 && owner);
    unsigned count = !live ? 0 : owner && stage ? 8 : 5;
    make_request(anchor);
    cJSON *q = cJSON_Parse(payload);
    history_v2_replace(q, "alert_id", owner ? "alert-b" : "alert-a");
    history_v2_replace(q, "source_event_id", owner ? "source-b" : "source-a");
    assert(cJSON_AddBoolToObject(q, "include_gap_detail", 1));
    char *wire = cJSON_PrintUnformatted(q);
    assert(wire && strlen(wire) < sizeof(payload));
    strcpy(payload, wire);
    cJSON_free(wire);
    char id[48];
    snprintf(id, sizeof(id), "t22-%u-%u", stage, owner);
    cJSON *receipt = transition_signed(key, id, 1);
    assert(cJSON_Compare(q, cJSON_GetObjectItemCaseSensitive(receipt, "scope"), 1));
    assert(!strcmp(fixture_string(receipt, "coverage"), live ? "retained_window" : "owner_unavailable") &&
           cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "scan_limited")) &&
           cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
    if (live) {
      assert(strtoll(fixture_string(receipt, "window_from_ns"), NULL, 10) == anchor - 30 * HISTORY_NS &&
             strtoll(fixture_string(receipt, "window_until_ns"), NULL, 10) == anchor + 30 * HISTORY_NS);
      int active = !stage || (stage == 1 && owner);
      const char *gap = !stage ? "" : active ? "service_restart_gap" : "restart_after_window";
      if (stage) assert(!strcmp(fixture_string(receipt, "window_gap_detail"), gap));
      char sql[512];
      snprintf(sql, sizeof(sql), "SELECT count(*) FROM p0_candidates WHERE event_time_ns=%lld AND "
          "context_post_until_ns=%lld AND alert_context_protect_until_active_ms=%u AND "
          "retention_value_class=%u AND context_window_state='%s' AND context_window_gap_reason='%s'",
          (long long)anchor, (long long)(anchor + 30 * HISTORY_NS), 90000000u + owner * 15000u,
          owner + 1, active ? "active" : "expired", gap);
      assert(overlap_count(db, sql) == 1);
    }
    overlap_rows(db, cJSON_GetObjectItemCaseSensitive(receipt, "rows"), t, owner, count);
    printf("T22 stage=%u owner=%c rows=%u refs=%u facts=%u\n", stage, 'A' + owner, count, expected_refs, expected_facts);
    cJSON_Delete(receipt);
    cJSON_Delete(q);
  }
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void overlap_test(void) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  assert(!history_v2_exists(OVERLAP_DB) && !history_v2_exists(OVERLAP_DB ".ordinary-history"));
  history_v2_configure(&cfg);
  assert(!test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "30"));
  EVP_PKEY *key = test_signer();
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  int64_t t = transition_stamp() - 26 * 3600 * HISTORY_NS;
  edr_local_evidence_cache_test_set_now_unix_ns(t);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  edr_local_evidence_cache_test_set_window_recovery_identity(1);
  overlap_open();
  overlap_trigger(r, t, 0);
  overlap_network(r, t, 0, 0);
  edr_local_evidence_cache_test_set_now_unix_ns(t + 15 * HISTORY_NS);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(16000);
  overlap_trigger(r, t, 1);
  overlap_network(r, t, 1, 4);
  history_actor(r, t + 20 * HISTORY_NS, 100);
  ++r->process_creation_filetime_100ns;
  edr_local_evidence_cache_record_behavior(r);
  start_replay_executor();
  overlap_stage(key, t, 0, 2);
#ifdef _WIN32
  Sleep(30001);
#else
  struct timespec delay = {30, 1000000};
  assert(!nanosleep(&delay, NULL));
#endif
  replay_deadline_ns = edr_monotonic_ns() + UINT64_C(20000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(t + 30 * HISTORY_NS + 1);
  overlap_reopen(6);
  overlap_network(r, t, 5, 8);
  overlap_stage(key, t, 1, 2);
  /* Tick the real 64-write TTL sweep with an unrelated PID. Replaying an
   * existing trigger commits the active clock without extending the floor. */
  edr_local_evidence_cache_test_set_now_unix_ns(t + 86446 * HISTORY_NS);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(86447000);
  for (unsigned i = 0; i < 64; ++i) {
    history_actor(r, t + 86446 * HISTORY_NS + i, 500 + i);
    ++r->pid;
    edr_local_evidence_cache_record_behavior(r);
  }
  overlap_trigger(r, t, 0);
  overlap_reopen(0);
  overlap_stage(key, t, 2, 2);
  /* A has no pre-context: the 1h base TTL has elapsed. Its 25h active
   * protection alone holds it until precisely the last millisecond. */
  edr_local_evidence_cache_test_set_now_unix_ns(t + 90000 * HISTORY_NS);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(90000999);
  overlap_trigger(r, t, 0);
  overlap_reopen(0);
  overlap_stage(key, t, 3, 2);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(90001000);
  overlap_trigger(r, t, 0);
  overlap_reopen(0);
  overlap_stage(key, t, 4, 1);

  /* B's pre-context also earns the selected TTL, strict in wall time.
   * The last reference goes away one ns past B's 25h boundary. */
  edr_local_evidence_cache_test_set_now_unix_ns(t + 90015 * HISTORY_NS);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(90016000);
  overlap_trigger(r, t, 1);
  overlap_reopen(0);
  overlap_stage(key, t, 5, 1);
  edr_local_evidence_cache_test_set_now_unix_ns(t + 90015 * HISTORY_NS + 1);
  overlap_reopen(0);
  overlap_stage(key, t, 6, 0);
  edr_local_evidence_cache_close();
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_command_bind_config(NULL);
  free(r);
  EVP_PKEY_free(key);
}
