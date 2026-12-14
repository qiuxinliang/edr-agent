/* A process-create alert authorizes a generation, not just its trigger.
 * Share the same synthetic inputs across the local and Go-signed readers. */
static void history_script_seed(EdrBehaviorRecord *r, const EdrConfig *cfg, int64_t t,
                                uint32_t pid, uint64_t start, uint64_t birth) {
  assert(t > 0 && t <= INT64_MAX - 13 * HISTORY_NS);
  for (unsigned i = 0; i <= 13; ++i) {
    /* The excluded generation shares an interior timestamp with a returned
     * script. An exclusive window endpoint cannot explain its absence. */
    history_actor(r, t + (i == 13 ? 8 : i) * HISTORY_NS, i);
    strcpy(r->tenant_id, cfg->agent.tenant_id);
    strcpy(r->endpoint_id, cfg->agent.endpoint_id);
    r->pid = pid;
    r->process_start_key = start;
    r->process_creation_filetime_100ns = birth + (i == 13);
    r->net_dst[0] = 0;
    r->net_dport = 0;
    r->type = i ? EDR_EVENT_SCRIPT_POWERSHELL : EDR_EVENT_PROCESS_CREATE;
    if (!i) {
      strcpy(r->event_id, "e");
      strcpy(r->cmdline, "synthetic");
    } else if (i == 7) {
      assert(!r->cmdline[0] && !r->script_snippet[0]);
    } else if (i <= 9) {
      size_t n = i == 8 ? 2049 : i == 9 ? 2048 : 940;
      memset(r->script_snippet, i >= 8 ? 'I' : 'A' + i - 1, n);
      r->script_snippet[n] = 0;
    } else if (i == 10) {
      memset(r->script_snippet, 'J', 2047);
      strcpy(r->script_snippet + 2047, "界Z");
    } else if (i == 11) {
      strcpy(r->script_snippet, "synthetic-body");
      strcpy(r->cmdline, "synthetic-command");
    } else {
      strcpy(r->script_snippet, i == 12 ? "保全测试\ndone" : "other-generation");
    }
    edr_local_evidence_cache_record_behavior(r);
  }
  history_v2_status(1, 0);

  /* Verify ciphertext on the committed sidecar, including the in-range
   * wrong generation. Both I records must survive with 2048-byte payloads. */
  char health[32768];
  edr_local_evidence_cache_status_json(health, sizeof(health));
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2(HISTORY_V2_DB ".ordinary-history", &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT host_seq,source_event_id,first_ns,process_start_key,"
      "process_creation_filetime_100ns,length(cmdline) FROM ordinary_events "
      "WHERE tenant_id=? AND endpoint_id=? AND pid=? AND (cmdline LIKE 'enc:v1:%' "
      "OR (source_event_id='history-007' AND cmdline='')) ORDER BY host_seq",
      -1, &st, NULL));
  assert(!sqlite3_bind_text(st, 1, cfg->agent.tenant_id, -1, SQLITE_STATIC) &&
         !sqlite3_bind_text(st, 2, cfg->agent.endpoint_id, -1, SQLITE_STATIC) &&
         !sqlite3_bind_int64(st, 3, pid));
  for (unsigned i = 0; i <= 13; ++i) {
    char id[24];
    snprintf(id, sizeof(id), "history-%03u", i);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == i + 1 &&
           !strcmp((const char *)sqlite3_column_text(st, 1), i ? id : "e") &&
           sqlite3_column_int64(st, 2) == t + (i == 13 ? 8 : i) * HISTORY_NS &&
           scope_identity_matches(st, 3, start) && scope_identity_matches(st, 4, birth + (i == 13)));
    if (i == 7) assert(sqlite3_column_int(st, 5) == 0);
    if (i >= 8 && i <= 10)
      assert(sqlite3_column_int(st, 5) == 65 + 2 * (i == 10 ? 2047 : 2048));
  }
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));
}

static void history_script_check(const cJSON *row, unsigned i, int64_t t) {
  char id[24];
  snprintf(id, sizeof(id), "history-%03u", i);
  assert(i <= 12 && cJSON_GetArraySize(row) == 16 &&
         !strcmp(fixture_string(row, "source_event_id"), i ? id : "e") &&
         strtoull(fixture_string(row, "host_seq"), NULL, 10) == i + 1 &&
         strtoll(fixture_string(row, "first_ns"), NULL, 10) == t + i * HISTORY_NS &&
         strtoll(fixture_string(row, "last_ns"), NULL, 10) == t + i * HISTORY_NS &&
         cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) ==
             (i ? EDR_EVENT_SCRIPT_POWERSHELL : EDR_EVENT_PROCESS_CREATE) &&
         cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count")) == 1 &&
         cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "net_dport")) == 0);
  const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "cmdline"));
  assert(text);
  if (!i) assert(!strcmp(text, "synthetic"));
  else if (i == 7) assert(!*text);
  else if (i <= 10) {
    size_t n = i <= 6 ? 940 : i <= 9 ? 2048 : 2047;
    char expected = i <= 6 ? 'A' + i - 1 : i <= 9 ? 'I' : 'J';
    assert(strlen(text) == n);
    for (size_t j = 0; j < n; ++j) assert(text[j] == expected);
  } else assert(!strcmp(text, i == 11 ? "synthetic-command" : "保全测试\ndone"));
}

static void history_script_pages(void) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  assert(!history_v2_exists(HISTORY_V2_DB) && !history_v2_exists(HISTORY_V2_DB ".ordinary-history"));
  history_v2_configure(&cfg);
  assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record);
  int64_t t = transition_stamp() - 14 * HISTORY_NS;
  history_script_seed(r, &cfg, t, 42, UINT64_MAX, HISTORY_BIRTH);
  free(r);
  edr_local_evidence_cache_close();
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  char until[32];
  snprintf(until, sizeof(until), "%lld", (long long)(t + 13 * HISTORY_NS));
  history_v2_replace(request, "from_ns", fixture_string(request, "source_time_ns"));
  history_v2_replace(request, "until_ns", until);
  unsigned seen = 0, pages = 0;
  while (seen < 13) {
    assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
    history_v2_status(0, 1);
    cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued, 0, 0, NULL, record);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    assert(history_window_body(record) > 0 && cJSON_IsArray(rows) && cJSON_GetArraySize(rows) > 0 &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
    if (pages) {
      const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
      assert(!strcmp(fixture_string(cursor, "snapshot_sha256"), fixture_string(receipt, "snapshot_sha256")));
    }
    cJSON_ArrayForEach(row, rows) history_script_check(row, seen++, t);
    const cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
    assert(cJSON_IsBool(cut) && cJSON_IsTrue(cut) == (seen < 13));
    if (seen < 13) history_v2_next(request, receipt, record);
    printf("script_page page=%u rows=%d detail=%zu\n", ++pages, cJSON_GetArraySize(rows), strlen(record->detail));
    cJSON_Delete(receipt);
    edr_local_evidence_cache_close();
  }
  assert(pages > 1 && seen == 13 && edr_command_executor_shutdown_timeout(1000));
  cJSON_Delete(request);
  EVP_PKEY_free(key);
  free(record);
  edr_command_bind_config(NULL);
  puts("script_delivery stored=14 source=1 scripts=12 excluded=1");
}
