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

typedef struct { unsigned peer, scripts, late, source, pages; } HoldRead;

static void scope_query(EVP_PKEY *key, EdrCommandStateRecord *record, EdrBehaviorRecord *r,
                        int64_t t, unsigned n, unsigned stride, unsigned seconds, HoldRead *hold) {
  unsigned scripts = seconds < 112 ? seconds : 112;
  unsigned i = 112 - scripts, pages = 0;
  size_t plain = 0, body = 0;
  uint64_t reads = 0, expanded = 0, wall_us = 0;
  double cpu_ms = 0;
  int64_t issued = history_pilot_now_ms();
  cJSON *request = edges_request(t, issued, seconds, "e", 0);
  if (hold && hold->peer) {
    /* A distinct locally signed grant. This does not assert platform admission. */
    history_v2_replace(request, "alert_id", "b");
    history_v2_replace(request, "source_event_id", "other");
  }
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
    assert(cJSON_IsArray(rows) && (cJSON_GetArraySize(rows) > 0 || (hold && !pages)));
    cJSON_ArrayForEach(row, rows) {
      /* At T+24h strict TTL can leave just the event at T. */
      if (hold && !hold->scripts && !hold->source && !strcmp(fixture_string(row, "source_event_id"), "e"))
        i = 112;
      assert(i <= 112);
      /* Reconcile the separate delivery at T-1 by sequence and event ID.
       * It shares the last original preview and must precede T in the reply. */
      int late = hold && !strcmp(fixture_string(row, "source_event_id"), "late-script");
      if (late) assert(i == 112 && hold->scripts == scripts && !hold->late);
      int trigger = i == 112 && !late;
      if (!trigger) {
        scope_script(r, t, 0, late ? 111 : i);
        if (late) strcpy(r->event_id, "late-script");
        assert(!strcmp(fixture_string(row, "cmdline"), r->script_snippet));
        plain += strlen(r->script_snippet);
      }
      int64_t when = late ? t - HISTORY_NS : t - (112 - i) * HISTORY_NS;
      unsigned sequence = late ? 901 : (trigger ? n : i * stride) + 1;
      assert(!strcmp(fixture_string(row, "source_event_id"), trigger ? "e" : r->event_id) &&
             strtoull(fixture_string(row, "host_seq"), NULL, 10) == sequence &&
             strtoll(fixture_string(row, "first_ns"), NULL, 10) == when &&
             strtoll(fixture_string(row, "last_ns"), NULL, 10) == when &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) ==
                 (trigger ? EDR_EVENT_FILE_WRITE : EDR_EVENT_SCRIPT_POWERSHELL));
      if (hold) {
        if (late) ++hold->late;
        else if (trigger) ++hold->source;
        else ++hold->scripts;
      }
      if (!late) ++i;
    }
    const cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
    assert(cJSON_IsBool(cut));
    if (!hold) assert(cJSON_IsTrue(cut) == (i <= 112));
    if (cJSON_IsTrue(cut)) {
      assert(i <= 112 && cJSON_GetArraySize(rows) > 0);
      history_v2_next(request, receipt, record);
    }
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
    int done = cJSON_IsFalse(cut);
    cJSON_Delete(receipt);
    if (done) break;
  }
  cJSON_Delete(request);
  if (hold) {
    assert((!hold->scripts || hold->scripts == scripts) && hold->source <= 1);
    hold->pages = pages;
    return;
  }
  printf("scope seconds=%u rows=%u scripts=%u plain=%zu pages=%u reads=%llu expanded=%llu body=%zu cpu_ms=%.3f wall_us=%llu\n",
         seconds, scripts + 1, scripts, plain, pages, (unsigned long long)reads,
         (unsigned long long)expanded, body, cpu_ms, (unsigned long long)wall_us);
}

static void scope_ingress(EdrBehaviorRecord *r, int64_t t, unsigned subjects, int interleaved,
                          size_t *target, size_t *total, char hash[65]) {
  for (unsigned j = 0; j < (interleaved ? 112 : subjects); ++j) {
    for (unsigned k = 0; k < (interleaved ? subjects : 112); ++k) {
      unsigned subject = interleaved ? k : j;
      scope_script(r, t, subject, interleaved ? j : k);
      size_t len = strlen(r->script_snippet);
      if (!subject) *target += len;
      *total += len;
      edr_local_evidence_cache_record_behavior(r);
    }
  }
  scope_verify_ingress(r, t, subjects, interleaved, hash);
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
  char hash[65];
  scope_ingress(r, t, subjects, interleaved, &target, &total, hash);
  replay_commit_post(r, t, 0);
  scope_check_manifest(path, t);
  EVP_PKEY *key = replay_reopen(path, t, subjects * 112, hash, record, 1);
  printf("admission order=%s stored=%u subjects=%u target=112 target_bytes=%zu total_bytes=%zu post=1 protected=2\n",
         order, subjects * 112, subjects, target, total);
  unsigned seconds[] = {270, 60, 13, 1};
  for (unsigned i = 0; i < sizeof(seconds) / sizeof(seconds[0]); ++i)
    scope_query(key, record, r, t, subjects * 112, interleaved ? subjects : 1, seconds[i], NULL);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}

/* P04. A fresh test process owns each step in a single private directory.
 * Count only physical rows here. Visibility is checked by the signed reader. */
static unsigned hold_count(unsigned added) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2("ingress.db.ordinary-history", &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT count(*),count(DISTINCT CASE WHEN source_event_id LIKE 'sweep-%' "
      "THEN source_event_id END),count(CASE WHEN event_type=40 AND cmdline NOT LIKE 'enc:v1:%' THEN 1 END) "
      "FROM ordinary_events", -1, &st, NULL));
  assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 1) == added &&
         sqlite3_column_int(st, 2) == 0 && sqlite3_column_int64(st, 0) >= added);
  unsigned kept = (unsigned)sqlite3_column_int64(st, 0) - added;
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));
  return kept;
}

/* The plain POSIX restart has no live Windows generation proof. Never
 * accept a missing network observation just because coverage is unknown. */
static void hold_check_interruption(int64_t t) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2("ingress.db", &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT 1 FROM p0_candidates WHERE tenant_id='t' AND endpoint_id='ep' "
      "AND event_time_ns=? AND pid=42 AND context_window_state='interrupted' "
      "AND context_window_gap_reason='live_generation_unverified'", -1, &st, NULL));
  assert(!sqlite3_bind_int64(st, 1, t) && sqlite3_step(st) == SQLITE_ROW &&
         sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));
}

static void hold_read(EdrBehaviorRecord *r, int64_t t, int peer) {
  EVP_PKEY *key = test_signer();
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(record);
  start_replay_executor();
  HoldRead result = {0};
  result.peer = peer;
  scope_query(key, record, r, t, 896, 1, 60, &result);
  if (peer) {
    printf("hold_peer scripts=%u late=%u source=%u pages=%u\n",
           result.scripts, result.late, result.source, result.pages);
  } else {
    /* The two signed ranges share the event at exactly T. */
    if (result.source) {
      replay_check_post(key, t, record);
    } else {
      int64_t issued = history_pilot_now_ms();
      cJSON *q = history_v2_request(t, issued);
      char until[32];
      snprintf(until, sizeof(until), "%lld", (long long)(t + 2 * HISTORY_NS));
      history_v2_replace(q, "from_ns", fixture_string(q, "source_time_ns"));
      history_v2_replace(q, "until_ns", until);
      cJSON *answer = history_v2_run(key, q, issued, 0, 0, NULL, record);
      const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows");
      assert(cJSON_IsArray(rows) && !cJSON_GetArraySize(rows) &&
             cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
      cJSON_Delete(answer);
      cJSON_Delete(q);
    }
    cJSON *answer = history_alert_answer(key, t, 8192, 0);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows");
    assert(cJSON_IsArray(rows) && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
    int network = cJSON_GetArraySize(rows);
    if (network) {
      const cJSON *net = cJSON_GetArrayItem(rows, 0);
      assert(network == 1 && !strcmp(fixture_string(net, "phase"), "post") &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(net, "remote_port")) == 51700 &&
             strtoll(fixture_string(net, "event_time_ns"), NULL, 10) == t + HISTORY_NS);
    } else {
      assert(history_has_gap(answer, "unknown"));
      hold_check_interruption(t);
    }
    printf("hold_read scripts=%u late=%u source=%u pages=%u post=%d network=%d port=%d truncated=%d unknown=%d\n",
           result.scripts, result.late, result.source, result.pages, result.source ? 4 : 0, network, network ? 51700 : 0,
           history_has_gap(answer, "pre_window_truncated"), history_has_gap(answer, "unknown"));
    cJSON_Delete(answer);
  }
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  free(record);
}

static void history_trial_hold(const char *phase, int64_t t) {
  const char *path = "ingress.db";
  int seed = !strcmp(phase, "seed"), post = !strcmp(phase, "post"), peer = !strcmp(phase, "peer");
  int late = !strcmp(phase, "post_late"), sweep0 = !strcmp(phase, "sweep0"), sweep = !strcmp(phase, "sweep");
  int unverified = !strcmp(phase, "post_unverified");
  assert(seed || post || late || unverified || peer || sweep0 || sweep || !strcmp(phase, "read"));
  assert(t > 270 * HISTORY_NS && t <= INT64_MAX - 86404 * HISTORY_NS);
  assert(getenv("EDR_TEST_HISTORY_SEGMENTS") && !strcmp(getenv("EDR_TEST_HISTORY_SEGMENTS"), "0"));
  assert(history_v2_exists(path) == !seed && history_v2_exists("ingress.db.ordinary-history") == !seed);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  /* Positive controls simulate a service restart with a verified generation.
   * post_unverified exercises unmodified POSIX recovery, without the hook. */
  if (!seed && !unverified) edr_local_evidence_cache_test_set_window_recovery_identity(1);
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  if (seed) {
    char hash[65];
    size_t target = 0, total = 0;
    scope_ingress(r, t, 8, 0, &target, &total, hash);
    history_trigger(r, t);
    edr_local_evidence_cache_close();
    assert(hold_count(0) == 897);
    scope_check_manifest(path, t);
    printf("hold_seed stored=896 target=112 target_bytes=%zu total_bytes=%zu\n", target, total);
  } else if (post || late || unverified) {
    assert(hold_count(0) == 897);
    assert(replay_write_post(r, t) == 900);
    if (late) {
      /* Same generation and T-1 preview, first observed after the trigger. */
      scope_script(r, t, 0, 111);
      strcpy(r->event_id, "late-script");
      edr_local_evidence_cache_record_behavior(r);
      assert(replay_rows("late-script", 1) == 901);
    }
    edr_local_evidence_cache_close();
    assert(hold_count(0) == 900u + late);
    if (unverified) hold_check_interruption(t);
    printf("hold_post network=1 protected=2%s\n", late ? " late=1" : "");
  } else if (sweep || sweep0) {
    unsigned before = hold_count(0);
    assert(before == 900);
    /* The 64th ordinary insertion runs native TTL with this event clock.
     * It does not advance the wall clock or the P0 retention clock. */
    for (unsigned i = 0; i < 64; ++i) {
      history_actor(r, t + (sweep0 ? 86400 : 86404) * HISTORY_NS, 900 + i);
      r->pid += 100;
      r->process_start_key -= 100;
      r->process_creation_filetime_100ns += 100;
      snprintf(r->event_id, sizeof(r->event_id), "sweep-%03u", i);
      edr_local_evidence_cache_record_behavior(r);
    }
    edr_local_evidence_cache_close();
    printf("hold_sweep before=%u kept=%u added=64\n", before, hold_count(64));
  } else {
    hold_read(r, t, peer);
    edr_local_evidence_cache_close();
  }
  edr_command_bind_config(NULL);
  free(r);
}
