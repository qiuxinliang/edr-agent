/* The test process owns a private directory. Never open an installed cache.
 * The reader runs in a fresh process, with a newly signed ordinary-history
 * request. Verify useful, non-empty evidence, not only an enabled flag. */
#define DUAL_DB "ordinary-dual.db"

static void dual_fixture_write(int64_t t, unsigned index) {
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  history_actor(r, t + index, index);
  if (index < 2) {
    r->type = EDR_EVENT_FILE_WRITE;
    r->file_actor_generation_validated = 1;
    r->file_key = 1701;
    strcpy(r->process_name, "editor.exe");
    strcpy(r->file_path, "C:/synthetic/dual-private-file.txt");
    strcpy(r->cmdline, "editor dual-command-private");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 2) {
    r->type = EDR_EVENT_REG_SET_VALUE;
    strcpy(r->reg_key_path, "HKCU/Synthetic/dual-reg-private");
    strcpy(r->reg_op, "set");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 4) {
    r->type = EDR_EVENT_FILE_RENAME;
    strcpy(r->file_path, "C:/synthetic/renamed.txt");
    strcpy(r->file_old_path, "C:/synthetic/dual-private-file.txt");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 5) {
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    strcpy(r->script_snippet, "Write-Output 'dual-preview-private'");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 6) {
    r->type = EDR_EVENT_NET_DNS_QUERY;
    strcpy(r->dns_query, "dual-query.example.test");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 7) {
    r->type = EDR_EVENT_SCHEDULED_TASK_CREATE;
    strcpy(r->scheduled_task_path, "/synthetic/task");
    strcpy(r->logon_id, "0x010203");
    r->net_dst[0] = 0;
    r->net_dport = 0;
  } else if (index == 9) {
    strcpy(r->cmdline, "appended-private");
  } else if (index == 8) {
    ++r->process_creation_filetime_100ns;
  }
  edr_local_evidence_cache_record_behavior(r);
  free(r);
}

static void dual_fixture_check(const cJSON *answer, int appended) {
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows");
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  assert(cJSON_GetArraySize(rows) == 7 + appended);
  const cJSON *first = cJSON_GetArrayItem(rows, 0);
  assert(!strcmp(fixture_string(first, "path"), "C:/synthetic/dual-private-file.txt"));
  assert(!strcmp(fixture_string(first, "cmdline"), "editor dual-command-private"));
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(first, "count")) == 2);
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 1), "reg_key"), "HKCU/Synthetic/dual-reg-private"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 1), "reg_op"), "set"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 2), "net_dst"), "192.0.2.74"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 3), "old_path"), "C:/synthetic/dual-private-file.txt"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 4), "cmdline"), "Write-Output 'dual-preview-private'"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 5), "dns_query"), "dual-query.example.test"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 6), "task_path"), "/synthetic/task"));
  assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 6), "logon_id"), "0x010203"));
  if (appended) assert(!strcmp(fixture_string(cJSON_GetArrayItem(rows, 7), "source_event_id"), "history-009"));
}

/* Real production owner, with a real clock. Reopen an idle pressure
 * fixture without ever using an ordinary writer. A bounded cycle consists
 * of at most 32 separately polled statements and never more than 16 MiB. */
static sqlite3_int64 dual_free_pages(void) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2(DUAL_DB, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "PRAGMA freelist_count", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  sqlite3_int64 value = sqlite3_column_int64(st, 0);
  assert(value >= 0 && sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  return value;
}

static void dual_idle_case(int shrink) {
  sqlite3_int64 initial = shrink ? dual_free_pages() : 0;
  assert(!edr_local_evidence_cache_open(DUAL_DB, shrink ? 1 : 64, 24));
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.db_open && !st.ordinary_history_open);
  if (!shrink) {
    assert(edr_local_evidence_cache_record_command_result("keep", "test", "complete", 0, 0,
           "retained", "[]") == EDR_EVIDENCE_COMMAND_RESULT_STORED);
  } else {
    sqlite3_int64 remaining = dual_free_pages();
    assert(initial >= remaining && initial - remaining <= 256);
    if (st.db_bytes + st.wal_bytes > (1u << 20)) {
      assert(edr_local_evidence_cache_record_command_result("over", "test", "complete", 0, 0,
             "refuse", "[]") == EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
    }
    uint64_t runs = st.maintenance_runs;
    for (unsigned i = 0; i < 52; ++i) {
      edr_local_evidence_cache_poll_maintenance();
      sqlite3_int64 next = dual_free_pages();
      assert(next <= remaining && remaining - next <= 256);
      if (i >= 32) assert(next == remaining);
      remaining = next;
    }
    edr_local_evidence_cache_get_status(&st);
    assert(st.maintenance_runs == runs && !st.db_capacity_evicted);
    printf("reclaim-pages=%lld\n", (long long)(initial - remaining));
  }
  edr_local_evidence_cache_close();
}

static void history_dual_case(const char *mode, int64_t t) {
  if (!strcmp(mode, "idle") || !strcmp(mode, "shrink")) {
    dual_idle_case(!strcmp(mode, "shrink"));
    return;
  }
  int create = !strcmp(mode, "write"), append = !strcmp(mode, "append"), read = !strcmp(mode, "read");
  int blocked = !strcmp(mode, "blocked"), damaged = !strcmp(mode, "damaged");
  assert(t > 0 && (create || append || read || blocked || damaged));
  assert(!!history_v2_exists(DUAL_DB) == !create);
  assert(!test_env("EDR_TEST_P0_INSTALL_PROFILE", "1"));
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!edr_local_evidence_cache_open_with_policy(DUAL_DB, 16, 1, 4));
  EdrEvidenceCacheStatus before, after;
  edr_local_evidence_cache_get_status(&before);
  const char *mode_env = getenv("EDR_ORDINARY_HISTORY_ENGINE");
  int dual = mode_env && !strcmp(mode_env, "dual");
  if (create) {
    assert(!before.ordinary_history_open && !before.ordinary_history_idle);
    for (unsigned i = 0; i < 9; ++i) dual_fixture_write(t, i);
  } else if (blocked) {
    assert(!strcmp(before.ordinary_history_engine, "blocked") && before.ordinary_history_engine_error[0]);
    dual_fixture_write(t, 9);
  } else {
    assert(!before.ordinary_history_open && before.ordinary_history_idle);
    if (append) dual_fixture_write(t, 9);
  }
  char path[1024];
#ifdef _WIN32
  DWORD len = GetFullPathNameA(DUAL_DB, (DWORD)sizeof(path), path, NULL);
  assert(len && len < sizeof(path));
#else
  assert(getcwd(path, sizeof(path)) && strlen(path) + sizeof(DUAL_DB) + 1 < sizeof(path));
  strcat(path, "/" DUAL_DB);
#endif
  /* Fresh IDs across native processes. Keep the persisted anti-replay state. */
  history_wire_sequence = create ? 0u : read ? 100u : append ? 200u : 300u;
  EVP_PKEY *key = test_signer();
  cJSON *answer = history_signed(key, &cfg, path, t, t + 10, 15, !blocked && !damaged);
  if (!blocked && !damaged) {
    dual_fixture_check(answer, append);
    cJSON_Delete(answer);
    EdrCommandStateRecord *record = calloc(1, sizeof(*record));
    assert(record);
    start_replay_executor();
    int64_t issued = history_pilot_now_ms();
    cJSON *req = edges_request(t + 10, issued, 60, "history-007", 1);
    answer = history_v2_run(key, req, issued, 0, 0, NULL, record);
    dual_fixture_check(answer, append);
    cJSON_Delete(req);
    cJSON_Delete(answer);
    assert(edr_command_executor_shutdown_timeout(1000));
    free(record);
  }
  EVP_PKEY_free(key);
  edr_local_evidence_cache_get_status(&after);
  assert(after.db_open);
  if (blocked || damaged) {
    assert(!strcmp(after.ordinary_history_engine, "blocked"));
    assert(after.ordinary_history_engine_error[0] && !after.ordinary_history_idle && !after.ordinary_history_open);
  } else {
    assert(!strcmp(after.ordinary_history_engine, dual ? "dual" : "sqlite"));
    assert(!after.ordinary_history_engine_error[0]);
    if (dual) {
      assert(after.ordinary_history_segments && after.ordinary_history_segment_used);
      assert(after.ordinary_history_segment_bytes / 131072u == after.ordinary_history_segments);
      if (create || append) assert(after.ordinary_history_segment_bytes % 131072u == 0);
      assert(after.ordinary_history_segment_used < after.ordinary_history_segment_bytes);
      if (append) assert(before.ordinary_history_segment_used < after.ordinary_history_segment_used);
    }
  }
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  printf("dual-check engine=%s signed=%d used=%llu allocated=%llu error=%s\n",
         after.ordinary_history_engine, !blocked && !damaged,
         (unsigned long long)after.ordinary_history_segment_used,
         (unsigned long long)after.ordinary_history_segment_bytes, after.ordinary_history_engine_error);
}
