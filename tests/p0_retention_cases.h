/* T19 uses the same real IR and external transport recorder as command_fact_transport.
 * Each phase runs in a fresh process inside one synthetic case directory. */
#define T19_SEC INT64_C(1000000000)
#ifdef EDR_HAVE_ZSTD
#include <zstd.h>

/* Check the actual committed storage and fingerprint the uncompressed bytes.
 * Compare this to the corresponding TEXT case outside the process. */
static void t19_verify_owner(int framed) {
  sqlite3_stmt *st = NULL;
  sqlite3 *db = edr_local_evidence_cache_test_sqlite_connection();
  assert(db && sqlite3_prepare_v2(db,
      "SELECT manifest_json FROM artifacts WHERE artifact_type='p0_context_bundle'",
      -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  assert(sqlite3_column_type(st, 0) == (framed ? SQLITE_BLOB : SQLITE_TEXT));
  const unsigned char *blob = sqlite3_column_blob(st, 0);
  int n = sqlite3_column_bytes(st, 0);
  assert(blob && n > 0);
  size_t length = (size_t)n;
  unsigned char *decoded = NULL;
  if (framed) {
    assert(n >= 10 && (blob[4] & 0x1fu) == 4u);
    assert(ZSTD_findFrameCompressedSize(blob, n) == (size_t)n);
    unsigned long long bytes = ZSTD_getFrameContentSize(blob, n);
    assert(bytes > (unsigned)n && bytes <= 1024u * 1024u);
    length = (size_t)bytes;
    decoded = malloc(length);
    assert(decoded && ZSTD_decompress(decoded, length, blob, n) == length);
  }
  char digest[65];
  assert(edr_sha256_hex(decoded ? decoded : blob, length, digest) == 0);
  printf("OWNER %d %zu %s\n", n, length, digest);
  free(decoded);
  assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
}
#endif

static void t19_net_input(const EdrBehaviorRecord *src, int offset, unsigned port,
                          int prior_generation) {
  EdrBehaviorRecord *net = calloc(1, sizeof(*net));
  assert(net);
  identity(net, src->pid);
  net->type = EDR_EVENT_NET_CONNECT;
  net->priority = 1;
  net->process_creation_filetime_100ns = src->process_creation_filetime_100ns;
  if (prior_generation) {
    --net->process_start_key;
    net->process_creation_filetime_100ns -= UINT64_C(100000000);
  }
  net->event_time_ns = src->event_time_ns + offset * T19_SEC;
  snprintf(net->event_id, sizeof(net->event_id), "t19-net-%u", port);
  strcpy(net->net_dst, "192.0.2.74");
  net->net_dport = port;
  assert(!edr_local_evidence_cache_is_candidate(net));
  edr_local_evidence_cache_record_behavior(net);
  free(net);
}

static void t19_net(const EdrBehaviorRecord *src, int offset, unsigned port) {
  t19_net_input(src, offset, port, 0);
}

static void t19_read_network(const EdrBehaviorRecord *r, const char *phase, unsigned port) {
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
  q.kind = port ? "network_port" : "network";
  q.remote_port = port;
  q.limit = 50;
  q.max_bytes = 8192;
  q.alert_id = !strcmp(r->event_id, "t19-other") ? "alert-t19-b" : "alert-t19";
  q.source_event_id = r->event_id;
  q.source_time_ns = r->event_time_ns;
  assert(edr_local_evidence_cache_query_alert_window_json(&q, out, sizeof(out)) == 0);
  printf("WINDOW %s %s\n", phase, out);
}

static void t19_read(const EdrBehaviorRecord *r, const char *phase) {
  t19_read_network(r, phase, 0);
}

static void t19_limit_first_bundle(const char *path, int page_cap, int headroom) {
  sqlite3 *db = edr_local_evidence_cache_test_sqlite_connection();
  sqlite3_stmt *st = NULL;
  char sql[96];
  assert(db);
  if (!page_cap) {
    /* Only the original fault injection needs the TEMP trigger. */
    assert(sqlite3_exec(db,
        "CREATE TABLE manifest_growth(payload BLOB);"
        "CREATE TEMP TRIGGER manifest_full BEFORE INSERT ON main.artifacts "
        "WHEN NEW.artifact_type='p0_context_bundle' BEGIN "
        "INSERT INTO manifest_growth VALUES(zeroblob(1048576)); END;",
        NULL, NULL, NULL) == SQLITE_OK);
  } else {
    assert(sql_number(path, "PRAGMA page_size") == 4096 && !sql_number(path, "PRAGMA freelist_count"));
  }
  int limit = sql_number(path, "PRAGMA page_count") + headroom;
  snprintf(sql, sizeof(sql), "PRAGMA max_page_count=%d", limit);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == limit);
  assert(sqlite3_finalize(st) == SQLITE_OK);
}

static void t19_assert_bundle_full(const EdrEvidenceCacheStatus *s) {
  assert(strstr(s->last_error, "insert artifacts failed") && strstr(s->last_error, "sqlite=13"));
  assert(!s->candidate_admitted && !s->p0_candidates_written && !s->artifacts_written);
  assert(sqlite3_get_autocommit(edr_local_evidence_cache_test_sqlite_connection()));
}

static int test_p0_retention(const char *step, int deferred, int tight, int64_t t) {
  const char *queue = "t19-queue.db", *cache = "t19-cache.db";
  int start = !strcmp(step, "start"), promote = !strcmp(step, "promote");
  int retry = !strcmp(step, "retry");
  int page_cap = getenv("EDR_TEST_T19_PAGE_CAP") != NULL;
  int dual_flow = getenv("EDR_TEST_T19_DUAL_FLOW") != NULL;
  int framed = getenv("EDR_TEST_T19_FRAME") != NULL;
  int full = tight && !(page_cap && framed);
  const char *burst = getenv("EDR_TEST_T19_BURST_PAGES");
  const char *stress = getenv("EDR_TEST_T19_STRESS");
  int pair = stress && !strcmp(stress, "pair");
  int replay = stress && !strcmp(stress, "replay");
  assert(!stress || (page_cap && !burst && !framed && (start || promote) &&
                     (pair || replay || !strcmp(stress, "distinct"))));
  int headroom = burst ? atoi(burst) : page_cap && tight ? 1 : 2;
  const char *profile = getenv("EDR_TEST_T19_PROFILE");
  assert(!burst || (page_cap && profile &&
                    (tight ? (full && headroom == 1) : headroom >= 2 && headroom <= 5)));
#ifdef EDR_HAVE_ZSTD
  edr_local_evidence_cache_test_set_owner_frames(framed);
#else
  assert(!framed && !profile);
#endif
  unsigned port = getenv("EDR_TEST_T19_OTHER_PORTS") ? 51841u : 51741u;
  EdrEvidenceCacheStatus s;
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r && (start || retry || promote || !strcmp(step, "finish")));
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
  if (page_cap) {
    /* Identical nested image path in both cases. The bundle needs an
     * overflow page after the first page of candidate metadata. */
    for (size_t i = 0; i < 2500; ++i) r->exe_path[3 + i] = i % 24 == 23 ? '/' : 'x';
    unsigned varied = !profile || !strcmp(profile, "repeated") ? 0u :
                      !strcmp(profile, "mixed") ? 1750u : 2500u;
    uint32_t seed = 1u;
    for (unsigned i = 0; i < varied; ++i) {
      seed = seed * 1664525u + 1013904223u;
      if (i % 24u != 23u) r->exe_path[3 + i] = (char)('a' + (seed >> 20) % 26u);
    }
    strcpy(r->exe_path + 2503, "/powershell.exe");
  }
  strcpy(r->cmdline, "inert.exe --synthetic -enc");
  strcpy(r->image_path_resolution_status, "RESOLVED");

  EdrBehaviorRecord *other = NULL;
  if (pair) {
    other = malloc(sizeof(*other));
    assert(other);
    *other = *r;
    other->pid++;
    other->process_start_key++;
    other->process_creation_filetime_100ns++;
    strcpy(other->event_id, "t19-other");
    edr_behavior_bind_parent_context(other);
  }

  edr_local_evidence_cache_test_set_now_unix_ns(t + (start ? 0 : retry ? 3 : promote ? 45 : 47) * T19_SEC);
  /* Isolate the original cutoff from a failed generation check on restart.
   * On the final reopen explicitly exercise the unverified-generation path. */
  edr_local_evidence_cache_test_set_window_recovery_identity(promote || retry);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(10000);
  /* A restart can also change the minimum parent residence. The original
   * floor, not a fresh 72 hours, must survive the burst and its replay. */
  assert(!edr_local_evidence_cache_open(cache, 16, burst && !start ? 72 : 24));
  if (retry) {
    /* Read and ingest under sustained pressure before opening the queue. */
    t19_read(r, "blocked");
    assert(!sql_number(cache, "SELECT count(*) FROM p0_candidates"));
    t19_net_input(r, 3, 51739, 1);
    const char *gap = getenv("EDR_TEST_T19_RETRY_GAP");
    if (gap) {
      EdrBehaviorRecord *extra = calloc(1, sizeof(*extra));
      assert(extra);
      identity(extra, r->pid);
      extra->event_time_ns = t + 3 * T19_SEC;
      strcpy(extra->event_id, "t19-extra");
      if (!strcmp(gap, "parent")) {
        extra->pid = r->ppid;
        extra->process_start_key = r->parent_process_start_key;
        extra->process_creation_filetime_100ns = r->parent_process_creation_filetime_100ns;
        extra->type = EDR_EVENT_NET_CONNECT;
        extra->net_dport = 51738;
        strcpy(extra->net_dst, "192.0.2.74");
      } else {
        assert(!strcmp(gap, "script"));
        extra->type = EDR_EVENT_SCRIPT_POWERSHELL;
        extra->process_creation_filetime_100ns = r->process_creation_filetime_100ns;
      }
      edr_local_evidence_cache_record_behavior(extra);
      free(extra);
    }
    t19_net(r, 3, 51743);
    edr_local_evidence_cache_close();
    free(r);
    return 0;
  }
  if (promote) {
    t19_read(r, "reopened");
    if (pair) t19_read(other, "other_before");
    if (stress && !pair) {
      /* The 8 KiB general reply can truncate. Verify each input separately
       * against the original owner before opening the queue. */
      t19_read_network(r, "pre", port);
      for (unsigned i = 0; i <= 32; ++i) {
        if (!replay || i == 0 || i == 32) t19_read_network(r, "post", 51900u + i);
      }
      edr_local_evidence_cache_close();
      free(r);
      return 0;
    }
    printf("FLOORS %d %d\n",
           sql_number(cache, "SELECT coalesce(max(context_window_protect_until_active_ms),0) FROM p0_candidates"),
           sql_number(cache, "SELECT coalesce(max(alert_context_protect_until_active_ms),0) FROM p0_candidates"));
    edr_local_evidence_cache_test_set_retention_monotonic_ms(15750);
  }
  assert(edr_storage_queue_open(queue) == EDR_OK);
  edr_p0_rule_source_only_set_runtime_identity(r->tenant_id, r->endpoint_id);
  assert(has_rule(r, NULL, "R-EXEC-001") && edr_local_evidence_cache_is_candidate(r));
  edr_p0_rule_register_projection_authority();
  if (!start || !deferred) assert(edr_p0_rule_source_only_recover_after_queue_open() == 1);
  if (start) {
    /* Reuse the PID with a different identity before the current process starts at T-5. */
    if (dual_flow) t19_net_input(r, -6, 51740, 1);
    t19_net(r, -1, port);
    /* Anchor both expected floors to the first attempt. The replay runs at
     * a deliberately different active clock value. */
    assert(!sql_number(cache, "SELECT value FROM metrics WHERE metric_name='local_retention_v1_active_ms'"));
    edr_local_evidence_cache_test_set_retention_monotonic_ms(11750);
    printf("FIRST_TICK 1750\n");
    if (tight || (page_cap && !stress)) t19_limit_first_bundle(cache, page_cap, headroom);
    assert(edr_p0_rule_try_emit(r) == !deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == (unsigned)!deferred);
    if (full && !deferred) t19_assert_bundle_full(&s);
    /* The regular cache consumer also runs after a deferred or emitted match. */
    edr_local_evidence_cache_record_behavior(r);
    if (full) {
      edr_local_evidence_cache_get_status(&s);
      t19_assert_bundle_full(&s);
    }
    assert(!edr_p0_rule_try_emit(r));
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == 2u - (unsigned)deferred);
    assert(s.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] == (full ? s.candidate_requests : 0));
    assert(!s.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] && !s.db_capacity_evicted);
    assert(!full || strstr(s.last_error, "sqlite=13"));
    assert(s.p0_candidates_written == (unsigned)!full);
    if (dual_flow) t19_read(r, "initial");
    if (pair) {
      t19_net(other, -1, 51751);
      assert(edr_p0_rule_try_emit(other) == !deferred);
      edr_local_evidence_cache_record_behavior(other);
      edr_local_evidence_cache_test_set_now_unix_ns(t + 2 * T19_SEC);
      t19_net(r, 2, 51742);
      t19_net(other, 2, 51752);
      t19_read(other, "other_start");
    } else if (stress) {
      for (int i = 0; i <= 32; ++i) {
        int index = replay && i < 32 ? 0 : i;
        edr_local_evidence_cache_test_set_now_unix_ns(t + (i / 2) * T19_SEC);
        t19_net(r, index / 2, 51900u + (unsigned)index);
      }
    } else if (burst) {
      for (int i = 0; i <= 4; ++i) {
        edr_local_evidence_cache_test_set_now_unix_ns(t + i * T19_SEC);
        t19_net(r, i, 51900u + (unsigned)i);
        edr_local_evidence_cache_get_status(&s);
        if (full) {
          /* The first owner transaction rolled back. Check actual recovery
           * before opening the queue, independently of later write stats. */
          assert(!s.candidate_admitted && !s.p0_candidates_written);
          continue;
        }
        int failed = !deferred && i == 4 && headroom < (framed ? 3 : 4);
        assert(s.context_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] == (unsigned)failed);
        /* The direct path also writes a normalized parent fact. */
        assert(s.context_facts_written == (unsigned)(2 + i - deferred - failed));
        if (failed) {
          assert(strstr(s.last_error, "upsert context fact failed: sqlite=13 ("));
          assert(sqlite3_get_autocommit(edr_local_evidence_cache_test_sqlite_connection()));
        }
      }
    } else {
      edr_local_evidence_cache_test_set_now_unix_ns(t + 2 * T19_SEC);
      t19_net(r, 2, port + 1);
    }
  } else if (promote && pair) {
    /* One normal poll, then re-deliver B alone under the wider setting. */
    assert(edr_p0_rule_poll_deferred_match() == deferred);
    assert(edr_p0_rule_try_emit(other) == !deferred);
    edr_local_evidence_cache_record_behavior(other);
    edr_local_evidence_cache_test_set_now_unix_ns(t + 46 * T19_SEC);
    t19_net(r, 46, 51744);
    t19_net(other, 46, 51754);
    t19_read(other, "other_after");
  } else if (promote) {
    int needs_owner = !sql_number(cache, "SELECT count(*) FROM p0_candidates");
    t19_net(r, 44, 51743);
    assert(edr_p0_rule_poll_deferred_match() == deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(!s.candidate_requests);
    t19_read(r, "poll");
    assert(sql_number(queue, "SELECT count(*) FROM event_queue WHERE status='pending'") == 1);
    assert(edr_p0_rule_try_emit(r) == !deferred);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == (unsigned)!deferred && s.candidate_admitted == (unsigned)(needs_owner && !deferred));
    edr_local_evidence_cache_record_behavior(r);
    edr_local_evidence_cache_get_status(&s);
    assert(s.candidate_requests == 2u - (unsigned)deferred && s.candidate_admitted == (unsigned)needs_owner);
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
    if (dual_flow) printf("T19_DELIVERED %u\n", delivered);
    free(expected_wire);
  }
  t19_read(r, step);
#ifdef EDR_HAVE_ZSTD
  if ((profile || framed) && !(start && full)) t19_verify_owner(framed);
#endif
  edr_local_evidence_cache_close();
  edr_storage_queue_close();
  free(other);
  free(r);
  return 0;
}
