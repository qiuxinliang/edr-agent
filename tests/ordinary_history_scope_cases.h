/* D11. Keep the target, timestamps and signed budgets fixed. The seven
 * background subjects carry shorter previews so the same rows fit HSP1. */
static void scope_script(EdrBehaviorRecord *r, int64_t t, unsigned subject, unsigned i) {
  replay_script(r, t, i);
  if (subject) {
    snprintf(r->event_id, sizeof(r->event_id), "bg-%u-%03u", subject, i);
    /* The first three controls differ in just one component of (pid, key, birth). */
    if (subject == 1 || subject >= 4) r->process_creation_filetime_100ns += subject;
    if (subject == 2 || subject >= 4) r->process_start_key -= subject;
    if (subject >= 3) r->pid += subject;
  }
  replay_profile_preview(r->script_snippet, subject ? "short" : "typical", i);
}

/* Verify each accepted generation before the alert, including the rows
 * that a correct query must never return. replay_check_owner verifies the
 * resulting chain after the alert, both protected deliveries and reopen. */
static void scope_verify_ingress(EdrBehaviorRecord *r, int64_t t, unsigned subjects,
                                 int interleaved, char hash[65]) {
  char health[32768];
  edr_local_evidence_cache_status_json(health, sizeof(health));
  sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
  sqlite3_stmt *st = NULL;
  assert(db && sqlite3_get_autocommit(db) &&
         !sqlite3_prepare_v2(db, "SELECT host_seq,agent_epoch,source_event_id,pid,process_start_key,"
             "process_creation_filetime_100ns,first_ns FROM ordinary_events WHERE event_type=40 "
             "AND coalesce_count=1 AND length(cmdline)>0 ORDER BY host_seq", -1, &st, NULL));
  memset(hash, '0', 64);
  hash[64] = 0;
  for (unsigned pos = 0; pos < subjects * 112; ++pos) {
    scope_script(r, t, interleaved ? pos % subjects : pos / 112,
                 interleaved ? pos / subjects : pos % 112);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == pos + 1 &&
           !strcmp((const char *)sqlite3_column_text(st, 2), r->event_id) &&
           sqlite3_column_int64(st, 3) == r->pid &&
           scope_identity_matches(st, 4, r->process_start_key) &&
           scope_identity_matches(st, 5, r->process_creation_filetime_100ns) &&
           sqlite3_column_int64(st, 6) == r->event_time_ns);
    replay_chain_step(hash, sqlite3_column_int64(st, 1), pos + 1, r->event_id);
  }
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st));
}

static void scope_query(EVP_PKEY *key, EdrCommandStateRecord *record, EdrBehaviorRecord *r,
                        int64_t t, unsigned n, unsigned stride, unsigned seconds) {
  unsigned scripts = seconds < 112 ? seconds : 112;
  unsigned i = 112 - scripts, pages = 0;
  size_t plain = 0, body = 0;
  uint64_t reads = 0, expanded = 0, wall_us = 0;
  double cpu_ms = 0;
  int64_t issued = history_pilot_now_ms();
  cJSON *request = edges_request(t, issued, seconds, "e", 0);
  while (i <= 112) {
    ReplayStats before = replay_profile_stats();
    clock_t start = clock();
    uint64_t begin = edr_monotonic_ns();
    cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued, 0, 0, NULL, record);
    uint64_t elapsed = (edr_monotonic_ns() - begin) / 1000;
    clock_t end = clock();
    ReplayStats after = replay_profile_stats();
    assert(start != (clock_t)-1 && end >= start && after.reads >= before.reads && after.expanded >= before.expanded);
    double ms = 1000.0 * (double)(end - start) / CLOCKS_PER_SEC;
    size_t bytes = history_window_body(record);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    assert(cJSON_GetArraySize(rows) > 0);
    cJSON_ArrayForEach(row, rows) {
      assert(i <= 112);
      int trigger = i == 112;
      if (!trigger) {
        scope_script(r, t, 0, i);
        assert(!strcmp(fixture_string(row, "cmdline"), r->script_snippet));
        plain += strlen(r->script_snippet);
      }
      int64_t when = trigger ? t : t - (112 - i) * HISTORY_NS;
      assert(!strcmp(fixture_string(row, "source_event_id"), trigger ? "e" : r->event_id) &&
             strtoull(fixture_string(row, "host_seq"), NULL, 10) == (trigger ? n : i * stride) + 1 &&
             strtoll(fixture_string(row, "first_ns"), NULL, 10) == when &&
             strtoll(fixture_string(row, "last_ns"), NULL, 10) == when &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) ==
                 (trigger ? EDR_EVENT_FILE_WRITE : EDR_EVENT_SCRIPT_POWERSHELL));
      ++i;
    }
    const cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
    assert(cJSON_IsBool(cut) && cJSON_IsTrue(cut) == (i <= 112));
    if (i <= 112) history_v2_next(request, receipt, record);
    ++pages;
    reads += after.reads - before.reads;
    expanded += after.expanded - before.expanded;
    cpu_ms += ms;
    wall_us += elapsed;
    body += bytes;
    /* Compare the observed facts without per-grant IDs or expiration times. */
    char rows_sha256[65];
    char *json = cJSON_PrintUnformatted(rows);
    assert(json && !edr_sha256_hex((const uint8_t *)json, strlen(json), rows_sha256));
    cJSON_free(json);
    printf("scope_page seconds=%u page=%u rows=%d reads=%llu expanded=%llu body=%zu cpu_ms=%.3f wall_us=%llu rows_sha256=%s\n",
           seconds, pages, cJSON_GetArraySize(rows), (unsigned long long)(after.reads - before.reads),
           (unsigned long long)(after.expanded - before.expanded), bytes, ms, (unsigned long long)elapsed, rows_sha256);
    cJSON_Delete(receipt);
  }
  cJSON_Delete(request);
  printf("scope seconds=%u rows=%u scripts=%u plain=%zu pages=%u reads=%llu expanded=%llu body=%zu cpu_ms=%.3f wall_us=%llu\n",
         seconds, scripts + 1, scripts, plain, pages, (unsigned long long)reads,
         (unsigned long long)expanded, body, cpu_ms, (unsigned long long)wall_us);
}

static void history_trial_scope(const char *order, int64_t t) {
  const char *path = "ingress.db";
  int interleaved = !strcmp(order, "interleaved");
  unsigned subjects = !strcmp(order, "solo") ? 1 : 8;
  assert((subjects == 1 || interleaved || !strcmp(order, "grouped")) &&
         t > 270 * HISTORY_NS && t < INT64_MAX - 120 * HISTORY_NS);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!history_v2_exists(path) && !edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record);
  size_t target = 0, total = 0;
  for (unsigned j = 0; j < (interleaved ? 112 : subjects); ++j) {
    for (unsigned k = 0; k < (interleaved ? subjects : 112); ++k) {
      unsigned subject = interleaved ? k : j;
      scope_script(r, t, subject, interleaved ? j : k);
      size_t len = strlen(r->script_snippet);
      if (!subject) target += len;
      total += len;
      edr_local_evidence_cache_record_behavior(r);
    }
  }
  char hash[65];
  scope_verify_ingress(r, t, subjects, interleaved, hash);
  replay_commit_post(r, t, 0);
  scope_check_manifest(path, t);
  EVP_PKEY *key = replay_reopen(path, t, subjects * 112, hash, record, 1);
  printf("admission order=%s stored=%u subjects=%u target=112 target_bytes=%zu total_bytes=%zu post=1 protected=2\n",
         order, subjects * 112, subjects, target, total);
  unsigned seconds[] = {270, 60, 13, 1};
  for (unsigned i = 0; i < sizeof(seconds) / sizeof(seconds[0]); ++i)
    scope_query(key, record, r, t, subjects * 112, interleaved ? subjects : 1, seconds[i]);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}
