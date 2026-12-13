/* T19 uses the same real IR and external transport recorder as command_fact_transport.
 * Each phase runs in a fresh process inside one synthetic case directory. */
#define T19_SEC INT64_C(1000000000)

static void t19_net(const EdrBehaviorRecord *src, int offset, unsigned port) {
  EdrBehaviorRecord *net = calloc(1, sizeof(*net));
  assert(net);
  identity(net, src->pid);
  net->type = EDR_EVENT_NET_CONNECT;
  net->priority = 1;
  net->process_creation_filetime_100ns = src->process_creation_filetime_100ns;
  net->event_time_ns = src->event_time_ns + offset * T19_SEC;
  snprintf(net->event_id, sizeof(net->event_id), "t19-net-%u", port);
  strcpy(net->net_dst, "192.0.2.74");
  net->net_dport = port;
  assert(!edr_local_evidence_cache_is_candidate(net));
  edr_local_evidence_cache_record_behavior(net);
  free(net);
}

static void t19_read(const EdrBehaviorRecord *r, const char *phase) {
  EdrAlertWindowQuery q = {0};
  char out[8193];
  q.tenant_id = r->tenant_id;
  q.endpoint_id = r->endpoint_id;
  q.pid = r->pid;
  q.process_start_key = r->process_start_key;
  q.process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  q.from_ns = r->event_time_ns - 120 * T19_SEC;
  q.until_ns = r->event_time_ns + 120 * T19_SEC;
  q.expires_unix_ms = r->event_time_ns / 1000000 + 75000;
  q.include_gap_detail = 1;
  q.kind = "network";
  q.limit = 50;
  q.max_bytes = 8192;
  q.alert_id = "alert-t19";
  q.source_event_id = r->event_id;
  q.source_time_ns = r->event_time_ns;
  assert(edr_local_evidence_cache_query_alert_window_json(&q, out, sizeof(out)) == 0);
  printf("WINDOW %s %s\n", phase, out);
}

static void t19_limit_first_bundle(const char *path) {
  sqlite3 *db = edr_local_evidence_cache_test_sqlite_connection();
  char sql[96];
  /* This connection alone needs additional pages on the bundle insert.
   * Reopening removes both the TEMP trigger and the connection's page cap. */
  assert(db && sqlite3_exec(db,
      "CREATE TABLE manifest_growth(payload BLOB);"
      "CREATE TEMP TRIGGER manifest_full BEFORE INSERT ON main.artifacts "
      "WHEN NEW.artifact_type='p0_context_bundle' BEGIN "
      "INSERT INTO manifest_growth VALUES(zeroblob(1048576)); END;",
      NULL, NULL, NULL) == SQLITE_OK);
  snprintf(sql, sizeof(sql), "PRAGMA max_page_count=%d", sql_number(path, "PRAGMA page_count") + 2);
  assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
}

static int test_p0_retention(const char *step, int deferred, int full, int64_t t) {
  const char *queue = "t19-queue.db", *cache = "t19-cache.db";
  int start = !strcmp(step, "start"), promote = !strcmp(step, "promote");
  EdrEvidenceCacheStatus s;
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r && (start || promote || !strcmp(step, "finish")));
  assert(getenv("EDR_P0_PURPOSE_ARCHIVE_BASE") && *getenv("EDR_P0_PURPOSE_ARCHIVE_BASE"));
  identity(r, 9000);
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 3;
  r->ppid = 8740;
  r->process_creation_filetime_100ns = UINT64_C(116444736000000000) + t / 100 - 50000000;
  r->parent_pid_state = EDR_PARENT_PID_KNOWN;
  r->parent_process_start_key = 8740;
  r->parent_process_creation_filetime_100ns = r->process_creation_filetime_100ns - 10000000;
  strcpy(r->parent_name, "inert-parent.exe");
  strcpy(r->parent_path, "C:/test/inert-parent.exe");
  strcpy(r->parent_cmdline, "inert-parent.exe --test");
  strcpy(r->parent_resolution_source, "live_parent_generation");
  strcpy(r->parent_resolution_status, "RESOLVED");
  edr_behavior_bind_parent_context(r);
  strcpy(r->event_id, "t19-trigger");
  r->event_time_ns = t;
  strcpy(r->process_name, "powershell.exe");
  strcpy(r->exe_path, "C:/test/powershell.exe");
  strcpy(r->cmdline, "inert.exe --synthetic -enc");
  strcpy(r->image_path_resolution_status, "RESOLVED");

  edr_local_evidence_cache_test_set_now_unix_ns(t + (start ? 0 : promote ? 45 : 47) * T19_SEC);
  /* Isolate the original cutoff from a failed generation check on restart.
   * On the final reopen explicitly exercise the unverified-generation path. */
  edr_local_evidence_cache_test_set_window_recovery_identity(promote);
  assert(!edr_local_evidence_cache_open(cache, 16, 24));
  assert(edr_storage_queue_open(queue) == EDR_OK);
  edr_p0_rule_source_only_set_runtime_identity(r->tenant_id, r->endpoint_id);
  assert(has_rule(r, NULL, "R-EXEC-001") && edr_local_evidence_cache_is_candidate(r));
  edr_p0_rule_register_projection_authority();
  if (!start || !deferred) assert(edr_p0_rule_source_only_recover_after_queue_open() == 1);
  if (start) {
    t19_net(r, -1, 51741);
    if (full) t19_limit_first_bundle(cache);
    assert(edr_p0_rule_try_emit(r) == !deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == (unsigned)!deferred);
    /* The regular cache consumer also runs after a deferred or emitted match. */
    edr_local_evidence_cache_record_behavior(r);
    assert(!edr_p0_rule_try_emit(r));
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == 2u - (unsigned)deferred);
    assert(s.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] == (full ? s.candidate_requests : 0));
    assert(!s.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] && !s.db_capacity_evicted);
    assert(!full || strstr(s.last_error, "sqlite=13"));
    assert(s.p0_candidates_written == (unsigned)!full);
    edr_local_evidence_cache_test_set_now_unix_ns(t + 2 * T19_SEC);
    t19_net(r, 2, 51742);
  } else if (promote) {
    t19_net(r, 44, 51743);
    assert(edr_p0_rule_poll_deferred_match() == deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(!s.candidate_requests);
    t19_read(r, "poll");
    assert(sql_number(queue, "SELECT count(*) FROM event_queue WHERE status='pending'") == 1);
    assert(edr_p0_rule_try_emit(r) == !deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == (unsigned)!deferred && s.candidate_admitted == (unsigned)(full && !deferred));
    edr_local_evidence_cache_record_behavior(r);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == 2u - (unsigned)deferred && s.candidate_admitted == (unsigned)full);
    t19_read(r, "redelivery");
    edr_local_evidence_cache_test_set_now_unix_ns(t + 46 * T19_SEC);
    t19_net(r, 46, 51744);
  } else {
    AVEBehaviorAlert alert = {0};
    assert(!edr_p0_rule_poll_deferred_match());
    expected_wire = capture_produced_wire(queue, &expected_size, &alert);
    assert(alert.pid == r->pid && strstr(alert.user_subject_json, "t19-trigger"));
    edr_storage_queue_poll_drain();
    assert(delivered == 1);
    free(expected_wire);
  }
  t19_read(r, step);
  edr_local_evidence_cache_close();
  edr_storage_queue_close();
  free(r);
  return 0;
}
