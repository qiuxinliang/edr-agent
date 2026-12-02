/* Synthetic, exact-page-cap startup fixtures. Included after shared helpers. */
#if defined(EDR_HAVE_SQLITE)
static void window_budget_fill(sqlite3 *db, const char *state, const char *gap) {
  startup_fill_pages(db, 256);
  compact_exec(db, "PRAGMA max_page_count=256;");
  sqlite3_stmt *pad = NULL, *metadata = NULL;
  assert(sqlite3_prepare_v2(db,"UPDATE p0_candidates SET cmdline=?1",-1,&pad,NULL)==SQLITE_OK);
  assert(sqlite3_prepare_v2(db,"UPDATE p0_candidates SET context_window_state=?1,context_window_gap_reason=?2",-1,&metadata,NULL)==SQLITE_OK);
  char padding[4096]; memset(padding,'p',sizeof(padding));
  int found = 0; unsigned length = 0;
  for (; length < sizeof(padding); ++length) {
    compact_exec(db,"BEGIN IMMEDIATE;");
    assert(sqlite3_bind_text(pad,1,padding,(int)length,SQLITE_STATIC)==SQLITE_OK);
    int pad_rc=sqlite3_step(pad); sqlite3_reset(pad);
    if (pad_rc==SQLITE_DONE) {
      assert(sqlite3_bind_text(metadata,1,state,-1,SQLITE_STATIC)==SQLITE_OK);
      assert(sqlite3_bind_text(metadata,2,gap,-1,SQLITE_STATIC)==SQLITE_OK);
      int rc=sqlite3_step(metadata); sqlite3_reset(metadata);
      if(rc==SQLITE_FULL) found=1; else assert(rc==SQLITE_DONE);
    } else assert(pad_rc==SQLITE_FULL);
    if(!sqlite3_get_autocommit(db)) compact_exec(db,"ROLLBACK;");
    if(found) break;
  }
  assert(found);
  assert(sqlite3_bind_text(pad,1,padding,(int)length,SQLITE_STATIC)==SQLITE_OK);
  assert(sqlite3_step(pad)==SQLITE_DONE); sqlite3_finalize(pad);
  assert(sqlite3_step(metadata)==SQLITE_FULL); sqlite3_finalize(metadata);
  assert(sqlite3_get_autocommit(db));
  compact_exec(db,"PRAGMA wal_checkpoint(TRUNCATE);");
  printf("window_budget_fixture padding=%u pages=%lld free=%lld state=%s original_sqlite=13\n",length,
      (long long)compact_scalar(db,"PRAGMA page_count"),(long long)compact_scalar(db,"PRAGMA freelist_count"),state);
}


/* Use the existing delegating test VFS to refuse the WAL commit frame.
 * A current-schema fixture performs no earlier startup mutation. The test
 * requires a retained first FULL plus this I/O cause, so a failure at another
 * phase cannot accidentally satisfy the recovery contract. */
static sqlite3_io_methods window_budget_failure_methods;
static int window_budget_commit_denied;
static int window_budget_commit_write(sqlite3_file *file, const void *data, int amount, sqlite3_int64 offset) {
  const unsigned char *bytes=(const unsigned char *)data;
  if(!window_budget_commit_denied && amount>=8 && offset>=32 && (offset-32)%4120==0 &&
      (bytes[4] || bytes[5] || bytes[6] || bytes[7])) {
    window_budget_commit_denied=1; return SQLITE_IOERR_WRITE;
  }
  RetentionBenchFile *f=(RetentionBenchFile *)file;
  return f->real->pMethods->xWrite(f->real,data,amount,offset);
}
static int window_budget_failure_open(sqlite3_vfs *v, const char *name, sqlite3_file *file, int flags, int *out) {
  int rc=retention_bench_open(v,name,file,flags,out);
  if(file->pMethods && (flags&SQLITE_OPEN_WAL)) file->pMethods=&window_budget_failure_methods;
  return rc;
}

static void window_budget_query(const char *state, const char *gap, int64_t now) {
  char out[16384]; EdrSoarCommandMeta meta; memset(&meta,0,sizeof(meta));
  meta.issued_at_unix_ms=now/1000000LL;meta.deadline_ms=60000;
  EdrCommandResultAuthorization *a=&meta.result_authorization;
  strcpy(a->command_id,"window-budget-query");strcpy(a->command_type,"rtq_query");
  strcpy(a->tenant_id,"tenant-window");strcpy(a->endpoint_id,"ep-window-replacement");
  a->expires_unix_ms=meta.issued_at_unix_ms+60000;
  snprintf(a->content_contract,sizeof(a->content_contract),
      "{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"cached_rtq\",\"max_bytes\":16383,\"max_rows\":20,\"window_s\":600,\"issued_unix_ms\":%lld,\"request\":{\"limit\":20,\"time_window_s\":600}}",(long long)meta.issued_at_unix_ms);
  int rc=edr_local_evidence_cache_query_authorized_json(a->command_id,&meta,out,sizeof(out));
  if(rc) fprintf(stderr,"window_budget_query rc=%d error=%s\n",rc,out);
  assert(rc==0);
  cJSON *root=cJSON_Parse(out); assert(root);
  const cJSON *rows=cJSON_GetObjectItemCaseSensitive(root,"rows"), *row=NULL;
  int found=0;
  cJSON_ArrayForEach(row,rows) {
    const cJSON *observed_state=cJSON_GetObjectItemCaseSensitive(row,"context_window_state");
    if(!observed_state) continue;
    const cJSON *observed_gap=cJSON_GetObjectItemCaseSensitive(row,"context_window_gap_reason");
    assert(cJSON_IsString(observed_state) && !strcmp(observed_state->valuestring,state));
    assert(cJSON_IsString(observed_gap) && !strcmp(observed_gap->valuestring,gap));
    ++found;
  }
  assert(found==1);
  const cJSON *manifest=cJSON_GetObjectItemCaseSensitive(root,"manifest");
  const cJSON *coverage=cJSON_GetObjectItemCaseSensitive(manifest,"coverage_status");
  assert(cJSON_IsString(coverage) && !strcmp(coverage->valuestring,"partial"));
  assert(strstr(out,"window_observation_gap")); cJSON_Delete(root);
}

/* Exceed the connection's real pager limit during the blocked owner's
 * UPDATE. SQLite rolls the trigger's allocation back with the statement. */
static void test_window_recovery_terminal_peers(int64_t base) {
  enum { PEER_FITS, NO_PEER, INVALID_PEER, LIVE_PEER, PEER_REFUSED, STILL_FULL, BUDGET_SPENT };
  static const struct { int mode, peers, interrupted; } cases[] = {
    {PEER_FITS,1,2}, {NO_PEER,0,0}, {INVALID_PEER,1,0}, {LIVE_PEER,1,0},
    {PEER_REFUSED,1,0}, {STILL_FULL,1,1}, {BUDGET_SPENT,255,255}
  };
  for (size_t n=0; n<sizeof(cases)/sizeof(cases[0]); ++n) {
    const int mode=cases[n].mode, peers=cases[n].peers;
    char path[640], floors[65], after[65];
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    s_test_monotonic_ns=UINT64_C(1000000000);
    assert(edr_local_evidence_cache_open(path,8,1)==0);
    EdrBehaviorRecord candidate;
    for (int i=0; i<=peers; ++i) {
      init_window_replacement_candidate(&candidate,(unsigned)i,base);
      edr_local_evidence_cache_record_behavior(&candidate);
    }
    edr_local_evidence_cache_close();
    sqlite3 *db=NULL;
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(compact_scalar(db,"SELECT count(*) FROM p0_candidates WHERE context_window_state='active' "
                             "AND context_window_protect_until_active_ms>0")==peers+1);
    compact_exec(db,"CREATE TABLE blocked_owner AS SELECT min(candidate_id) AS id FROM p0_candidates;");
    if (mode==INVALID_PEER)
      compact_exec(db,"UPDATE p0_candidates SET context_window_spec='{}' WHERE candidate_id NOT IN (SELECT id FROM blocked_owner);");
    if (mode==LIVE_PEER)
      compact_exec(db,"UPDATE p0_candidates SET context_window_spec=json_set(context_window_spec,'$.created_mono_ns','1') "
                      "WHERE candidate_id NOT IN (SELECT id FROM blocked_owner);");
    if (mode==PEER_REFUSED)
      compact_exec(db,"CREATE TRIGGER peer_refused BEFORE UPDATE OF context_window_state ON p0_candidates "
                      "WHEN OLD.candidate_id NOT IN (SELECT id FROM blocked_owner) BEGIN SELECT RAISE(ABORT,'terminal peer refused'); END;");
    compact_exec(db,"CREATE TABLE peer_padding(payload BLOB); CREATE TRIGGER blocked_window BEFORE UPDATE OF context_window_state ON p0_candidates "
      "WHEN OLD.candidate_id IN (SELECT id FROM blocked_owner) AND (NOT EXISTS(SELECT 1 FROM p0_candidates WHERE candidate_id NOT IN (SELECT id FROM blocked_owner)) "
      "OR EXISTS(SELECT 1 FROM p0_candidates WHERE candidate_id NOT IN (SELECT id FROM blocked_owner) AND context_window_state='active')) "
      "BEGIN INSERT INTO peer_padding VALUES(zeroblob(9*1024*1024)); END;");
    if (mode==STILL_FULL)
      compact_exec(db,"CREATE TRIGGER still_blocked BEFORE UPDATE OF context_window_state ON p0_candidates "
        "WHEN OLD.candidate_id IN (SELECT id FROM blocked_owner) BEGIN INSERT INTO peer_padding VALUES(zeroblob(9*1024*1024)); END;");
    const char *protected_rows="SELECT candidate_id,context_window_protect_until_active_ms,alert_context_protect_until_active_ms,"
        "event_time_ns,context_post_until_ns FROM p0_candidates ORDER BY candidate_id";
    compact_startup_rowset_hash(db,protected_rows,floors);
    s_test_monotonic_ns=UINT64_C(500000000);
    edr_local_evidence_cache_test_set_window_recovery_identity(1);
    int rc=edr_local_evidence_cache_open(path,8,1);
    EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
    assert((rc==0)==(mode==PEER_FITS));
    assert(status.context_windows_used==0 && compact_scalar(db,"SELECT count(*) FROM peer_padding")==0);
    assert(compact_scalar(db,"SELECT count(*) FROM p0_candidates")==peers+1);
    const int terminated=cases[n].interrupted;
    assert(compact_scalar(db,"SELECT count(*) FROM p0_candidates WHERE context_window_state='interrupted' "
                             "AND context_window_gap_reason='monotonic_clock_reset'")==terminated);
    assert(compact_scalar(db,"SELECT count(*) FROM p0_candidates WHERE context_window_state='active'")==peers+1-terminated);
    if (!rc) assert(!strstr(status.last_error,"FULL") && !strstr(status.last_error,"disk is full"));
    else if(mode==PEER_REFUSED) assert(strstr(status.last_error,"FULL") && strstr(status.last_error,"terminal peer refused"));
    else assert(strstr(status.last_error,"FULL"));
    compact_startup_rowset_hash(db,protected_rows,after); assert(!strcmp(floors,after));
    edr_local_evidence_cache_close();
    if (mode==PEER_FITS || mode==BUDGET_SPENT) {
      assert(edr_local_evidence_cache_open(path,8,1)==0);
      assert(compact_scalar(db,"SELECT count(*) FROM p0_candidates WHERE context_window_state='active'")==0);
      assert(compact_scalar(db,"SELECT count(*) FROM peer_padding")==0);
      compact_startup_rowset_hash(db,protected_rows,after); assert(!strcmp(floors,after));
      edr_local_evidence_cache_close();
    }
    assert(sqlite3_close(db)==SQLITE_OK); cleanup_test_sqlite_path(path);
  }
}

/* Natural b-tree boundary, not a trigger-generated FULL. The original record
 * uses overflow pages; both growing state/gap and clearing its plan can require
 * an extra local b-tree page. Twelve identically sized owners leave no peer
 * whose ordinary retry can provide headroom. */
static void test_window_recovery_natural_full(int enforce) {
  const int64_t base = INT64_C(1793100000000000000);
  static const char *queries[] = {
    "SELECT * FROM artifacts ORDER BY artifact_id",
    "SELECT * FROM context_facts ORDER BY fact_id",
    "SELECT * FROM context_reference_projection ORDER BY artifact_id",
    ("SELECT candidate_id,event_time_ns,context_post_until_ns,alert_context_protect_until_active_ms,"
      "context_window_protect_until_active_ms,retention_policy_version,local_retention_state,cmdline FROM p0_candidates ORDER BY candidate_id")
  };
  /* terminal, live->capacity interruption, spare pages, pinned reader,
   * activation gap, UTF-8 gap, third UPDATE refusal, phase-2 fence/drain,
   * third COMMIT refusal, serial-header mismatch, UTF-16 inapplicability. */
  for (unsigned mode = 0; mode < 11u; ++mode) {
    char path[640], before[4][65], after[65]; sqlite3 *db = NULL, *reader = NULL;
    EdrBehaviorRecord candidate;
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    s_test_monotonic_ns = UINT64_C(1000000000);
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    if (mode == 10) {
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      compact_exec(db, "PRAGMA encoding='UTF-16le';CREATE TABLE encoding_marker(x);");
      assert(sqlite3_close(db) == SQLITE_OK); db = NULL;
    }
    assert(edr_local_evidence_cache_open(path, 8, 72) == 0);
    for (unsigned i = 0; i < 12; ++i) {
      init_window_replacement_candidate(&candidate, i, base);
      edr_local_evidence_cache_record_behavior(&candidate);
    }
    EdrBehaviorRecord file = candidate;
    file.type = EDR_EVENT_FILE_WRITE; file.net_dport = 0; file.net_dst[0] = '\0';
    file.event_time_ns = base + INT64_C(1000000000);
    strcpy(file.event_id, "natural-full-saved-file"); strcpy(file.file_path, "C:\\UserData\\natural-full.bin");
    assert(!edr_local_evidence_cache_is_candidate(&file));
    edr_local_evidence_cache_record_behavior(&file);
    edr_local_evidence_cache_close(); assert(sqlite3_open(path, &db) == SQLITE_OK);
    if (mode == 7) {
      EdrContextStore store; EdrContextRetirement retired;
      retention_group_fixture(db, "resume", 1, 1, 1, 1);
      compact_exec(db, "WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<64) "
          "INSERT INTO context_facts SELECT printf('natural-retire-%d',x),'retention-endpoint','retention-tenant','{}',1,1 FROM n;");
      for (unsigned i = 1; i <= 64; ++i) {
        char fact[40]; snprintf(fact, sizeof(fact), "natural-retire-%u", i);
        retention_ref_fixture(db, "resume", fact, 1);
      }
      assert(edr_context_store_open(&store, db) == 0);
      for (unsigned turn = 0; compact_scalar(db, "SELECT count(*) FROM context_retirement_progress WHERE phase=2") == 0; ++turn) {
        int retirement_rc = retirement_test_step(&store, 16u, 0, 1, &retired);
        if (retirement_rc != 2 || turn >= 64) fprintf(stderr, "natural phase2 setup turn=%u rc=%d cause=%s\n", turn, retirement_rc, store.error);
        assert(turn < 64 && retirement_rc == 2);
      }
      assert(compact_scalar(db, "PRAGMA user_version") == 4);
      s_test_pressure = true; /* Inspect startup before the separate drain owner. */
    }
    const char *old_gap = mode == 4 ? "activation_gap" : mode == 5 ? "\xe5\x90\xaf\xe5\x8a\xa8" :
        mode == 9 ? "012345678901234567890123456789012345678901234567890123456789" : "";
    sqlite3_stmt *st = NULL;
    assert(sqlite3_prepare_v2(db, "UPDATE p0_candidates SET context_window_gap_reason=?1,"
        "cmdline=replace(hex(zeroblob(?2)),'00','p') WHERE context_window_state='active'", -1, &st, NULL) == SQLITE_OK);
    sqlite3_bind_text(st, 1, old_gap, -1, SQLITE_STATIC);
    sqlite3_bind_int(st, 2, 3732 - (int)strlen(old_gap));
    assert(sqlite3_step(st) == SQLITE_DONE); sqlite3_finalize(st);
    if (mode == 6) compact_exec(db, "CREATE TRIGGER sized_retry_refused BEFORE UPDATE OF context_window_spec ON p0_candidates "
        "WHEN substr(NEW.context_window_spec,1,4)='null' BEGIN SELECT RAISE(ABORT,'sized retry refused'); END;");
    if (mode == 9 || mode == 10) compact_exec(db, "CREATE TABLE sized_forced_full(payload);"
        "CREATE TRIGGER sized_forced_full BEFORE UPDATE OF context_window_spec ON p0_candidates "
        "WHEN substr(NEW.context_window_spec,1,4)!='null' BEGIN INSERT INTO sized_forced_full VALUES(zeroblob(2097152)); END;");
    startup_fill_pages(db, 256);
    for (unsigned i = 0; i < 4u; ++i) compact_startup_rowset_hash(db, queries[i], before[i]);
    if (mode == 3) {
      assert(sqlite3_open_v2(path, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
      compact_exec(reader, "BEGIN;");
      assert(compact_scalar(reader, "SELECT count(*) FROM p0_candidates WHERE context_window_state='active'") == 12);
    }
    sqlite3_vfs failure_vfs;
    if (mode == 8) {
      window_budget_commit_denied = 0;
      retention_bench_vfs_parent = sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
      failure_vfs = *retention_bench_vfs_parent; failure_vfs.pNext = NULL;
      failure_vfs.zName = "window-sized-commit-refusal";
      failure_vfs.szOsFile += (int)sizeof(RetentionBenchFile); failure_vfs.xOpen = window_budget_failure_open;
      window_budget_failure_methods = retention_bench_methods; window_budget_failure_methods.xWrite = window_budget_commit_write;
      assert(sqlite3_vfs_register(&failure_vfs, 1) == SQLITE_OK);
    }
    edr_local_evidence_cache_test_set_window_recovery_identity(mode == 1 ? 1 : 0);
    int rc = edr_local_evidence_cache_open(path, mode == 2 ? 2 : 1, 72);
    if (mode == 8) {
      assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
      assert(sqlite3_vfs_unregister(&failure_vfs) == SQLITE_OK && window_budget_commit_denied);
    }
    EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
    printf("window_natural_full mode=%u open=%d windows=%u sized=%lld error=%s\n", mode, rc, status.context_windows_used,
        (long long)compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE trim(context_window_spec)='null'"), status.last_error); fflush(stdout);
    if (enforce) {
      const int fails = mode == 6 || mode >= 8;
      assert((rc == 0) == !fails);
      assert(!status.context_windows_used);
      for (unsigned i = 0; i < 4u; ++i) {
        compact_startup_rowset_hash(db, queries[i], after); assert(!strcmp(before[i], after));
      }
      if (fails) {
        assert(strstr(status.last_error, "first sqlite=13 FULL") && strstr(status.last_error, "sized retry"));
        if (mode == 8) assert(strstr(status.last_error, "disk I/O error"));
        if (mode == 9 || mode == 10) assert(compact_scalar(db, "SELECT count(*) FROM sized_forced_full") == 0);
        if (mode == 10) assert(strstr(status.last_error, "UTF-8"));
        assert(compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE context_window_state='active'") == 12);
      } else {
        assert(compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE context_window_state='interrupted'") == 12);
        if (mode != 2) {
          assert(compact_scalar(db, "PRAGMA page_count") == 256);
          sqlite3_int64 sized = compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE trim(context_window_spec)='null'");
          assert(mode == 5 || mode == 7 ? sized > 0 : sized == 12);
        }
        const char *gap = mode == 1 ? "window_capacity_replaced" : mode == 4 ?
            "activation_gap+live_generation_unverified" : "live_generation_unverified";
        assert(sqlite3_prepare_v2(db, "SELECT count(*) FROM p0_candidates WHERE context_window_gap_reason=?1", -1, &st, NULL) == SQLITE_OK);
        sqlite3_bind_text(st, 1, gap, -1, SQLITE_STATIC); assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 12); sqlite3_finalize(st);
        if (reader) {
          assert(compact_scalar(reader, "SELECT count(*) FROM p0_candidates WHERE context_window_state='active'") == 12);
          assert(status.wal_bytes > 0);
        }
        edr_local_evidence_cache_close();
        assert(edr_local_evidence_cache_open(path, mode == 2 ? 2 : 1, 72) == 0);
        assert_file_scope_activation_gap(&candidate, base, mode == 4, 1);
        edr_local_evidence_cache_record_behavior(&candidate);
        assert(compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE context_window_state='active'") == 0);
        for (unsigned i = 0; i < 4u; ++i) {
          compact_startup_rowset_hash(db, queries[i], after); assert(!strcmp(before[i], after));
        }
      }
      assert(compact_scalar(db, "SELECT count(*) FROM pragma_integrity_check WHERE integrity_check!='ok'") == 0);
      if (mode == 7) {
        assert(compact_scalar(db, "PRAGMA user_version") == 4);
        assert(compact_scalar(db, "SELECT count(*) FROM context_retirement_progress WHERE candidate_id='resume' AND phase=2") == 1);
        assert(sqlite3_exec(db, "UPDATE p0_candidates SET local_retention_state='retained' WHERE candidate_id='resume'", NULL, NULL, NULL) != SQLITE_OK);
        s_test_pressure = false;
        for (unsigned turn = 0; turn < 16 && compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE candidate_id='resume'"); ++turn)
          retention_poll();
        assert(compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE candidate_id='resume'") == 0);
        assert(compact_scalar(db, "SELECT count(*) FROM p0_candidates WHERE context_window_state='interrupted'") == 12);
        assert(compact_scalar(db, "PRAGMA user_version") == 1);
      }
    }
    s_test_pressure = false;
    edr_local_evidence_cache_close();
    if (reader) { compact_exec(reader, "ROLLBACK;"); assert(sqlite3_close(reader) == SQLITE_OK); }
    assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
    edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static void test_window_recovery_budget(int enforce) {
  const int64_t base=INT64_C(1793100000000000000);
  char queue_path[640];assert(make_test_sqlite_path(queue_path,sizeof(queue_path))==0);
  edr_storage_queue_configure(8,1);assert(edr_storage_queue_open(queue_path)==EDR_OK);
  static const char *evidence_queries[]={
    "SELECT * FROM artifacts ORDER BY artifact_id",
    "SELECT * FROM context_facts ORDER BY fact_id",
    "SELECT * FROM candidate_context_refs ORDER BY artifact_id",
    "SELECT * FROM materialized_artifacts ORDER BY artifact_id",
    "SELECT * FROM context_reference_projection ORDER BY artifact_id",
    "SELECT * FROM compact_context_refs ORDER BY id",
    "SELECT * FROM context_fact_keys ORDER BY id",
    "SELECT * FROM context_candidates ORDER BY id"
  };
  /* FULL terminal/live, invalid spec, normal terminal/live, retry UPDATE
   * refusal, non-FULL refusal, retry COMMIT refusal, activation gap, expiry. */
  for(unsigned mode=0;mode<(enforce?10u:2u);++mode) {
    const int full=mode!=3 && mode!=4 && mode!=6;
    const int live=mode==1 || mode==4 || mode==7 || mode==8;
    const int fails=mode==2 || mode==5 || mode==6 || mode==7;
    const char *initial_state=live?"active":mode==9?"expired":"interrupted";
    const char *initial_gap=live?"service_restart_gap":mode==2?"invalid_window_metadata":
        mode==9?"restart_after_window":"live_generation_unverified";
    char combined[96];
    if(mode==8) { snprintf(combined,sizeof(combined),"activation_gap+%s",initial_gap); initial_gap=combined; }
    const char *final_state=full&&live?"interrupted":initial_state;
    const char *final_gap=full&&live?(mode==8?"activation_gap+window_capacity_replaced":"window_capacity_replaced"):initial_gap;
    char path[640],before[8][65],after[65],owner[65],sql[384];
    sqlite3 *db=NULL; sqlite3_vfs failure_vfs; EdrBehaviorRecord candidate,context; EdrEvidenceCacheStatus status;
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    s_test_monotonic_ns=UINT64_C(1000000000);
    test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S","60");
    assert(edr_local_evidence_cache_open(path,8,1)==0);
    init_window_replacement_candidate(&candidate,0,base);
    context=candidate;context.type=EDR_EVENT_FILE_WRITE;context.net_dport=0;context.net_dst[0]='\0';
    context.event_time_ns=base-INT64_C(1000000000);
    strcpy(context.event_id,"budget-pre-context");strcpy(context.file_path,"C:\\UserData\\budget-pre.bin");
    assert(!edr_local_evidence_cache_is_candidate(&context));
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_record_behavior(&candidate);
    context.event_time_ns=base+INT64_C(500000000);
    strcpy(context.event_id,"budget-post-context");strcpy(context.file_path,"C:\\UserData\\budget-post.bin");
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_close();
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active'")==1);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection")>0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM context_facts")>0);
    if(mode==2) compact_exec(db,"UPDATE p0_candidates SET context_window_spec='{\"roles\":[]}'");
    if(mode==8) compact_exec(db,"UPDATE p0_candidates SET context_window_gap_reason='activation_gap'");
    if(mode==5 || mode==6) compact_exec(db,mode==5?
        "CREATE TRIGGER window_budget_refusal BEFORE UPDATE ON p0_candidates WHEN NEW.context_window_spec='' BEGIN SELECT RAISE(ABORT,'budget retry refused'); END;":
        "CREATE TRIGGER window_budget_refusal BEFORE UPDATE ON p0_candidates BEGIN SELECT RAISE(ABORT,'budget non-full refused'); END;");
    if(full) window_budget_fill(db,initial_state,initial_gap);
    sqlite3_int64 pages=compact_scalar(db,"PRAGMA page_count");
    compact_exec(db,"CREATE TEMP TABLE window_budget_expected AS SELECT * FROM p0_candidates;");
    compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",owner);
    if(!fails) {
      snprintf(sql,sizeof(sql),"UPDATE window_budget_expected SET context_window_state='%s',context_window_gap_reason='%s'%s;",
          final_state,final_gap,full?",context_window_spec=''":"");
      compact_exec(db,sql);
    }
    for(unsigned i=0;i<8;++i)compact_startup_rowset_hash(db,evidence_queries[i],before[i]);
    edr_local_evidence_cache_test_set_window_recovery_identity(live?1:0);
    s_test_monotonic_ns=mode==9?UINT64_C(62000000000):UINT64_C(2000000000);
    edr_local_evidence_cache_test_set_now_unix_ns(base+(mode==9?INT64_C(61000000000):INT64_C(1000000000)));
    if(mode==7) {
      window_budget_commit_denied=0;
      retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);
      failure_vfs=*retention_bench_vfs_parent;failure_vfs.pNext=NULL;
      failure_vfs.zName="window-budget-commit-refusal";
      failure_vfs.szOsFile+=(int)sizeof(RetentionBenchFile);failure_vfs.xOpen=window_budget_failure_open;
      window_budget_failure_methods=retention_bench_methods;window_budget_failure_methods.xWrite=window_budget_commit_write;
      assert(sqlite3_vfs_register(&failure_vfs,1)==SQLITE_OK);
    }
    int rc=edr_local_evidence_cache_open(path,1,1);
    if(mode==7) {
      assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
      assert(sqlite3_vfs_unregister(&failure_vfs)==SQLITE_OK);
      assert(window_budget_commit_denied==1);
    }
    edr_local_evidence_cache_get_status(&status);
    printf("window_budget_reopen mode=%u rc=%d error=%s\n",mode,rc,status.last_error);fflush(stdout);
    if(enforce) {
      assert(fails?rc<0:rc==0);
      assert(compact_scalar(db,"PRAGMA page_count")<=pages);
      compact_startup_rowset_hash(db,"SELECT * FROM window_budget_expected ORDER BY candidate_id",after);
      char actual[65];compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",actual);
      assert(!strcmp(after,actual));
      for(unsigned i=0;i<8;++i) {
        compact_startup_rowset_hash(db,evidence_queries[i],after);assert(!strcmp(before[i],after));
      }
      if(fails) {
        assert(!status.db_open && status.last_error[0]);
        assert(!strcmp(owner,actual));
        assert(strstr(status.last_error,mode==6?"sqlite=1811":"sqlite=13"));
        if(mode==5 || mode==7) assert(strstr(status.last_error,"retry:"));
        if(mode==5) assert(strstr(status.last_error,"sqlite=1811"));
        if(mode==7) assert(strstr(status.last_error,"disk I/O error"));
      } else {
        assert(status.context_windows_used==(live&&!full?1u:0u));
        window_budget_query(final_state,final_gap,base+(mode==9?INT64_C(61000000000):INT64_C(1000000000)));
        edr_local_evidence_cache_close();
        assert(edr_local_evidence_cache_open(path,1,1)==0);
        window_budget_query(final_state,final_gap,base+(mode==9?INT64_C(61000000000):INT64_C(1000000000)));
        compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",after);
        assert(!strcmp(after,actual));
        /* Replay of the original event cannot rearm a consumed terminal plan. */
        edr_local_evidence_cache_record_behavior(&candidate);
        compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",after);
        assert(!strcmp(after,actual));
        edr_local_evidence_cache_get_status(&status);
        assert(status.context_windows_used==(live&&!full?1u:0u));
      }
    }
    edr_local_evidence_cache_close();assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
  }
  if (enforce) {
    test_window_recovery_terminal_peers(base);
    test_window_recovery_natural_full(1);
  }
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns=UINT64_C(1000000000);
  edr_storage_queue_close();cleanup_test_sqlite_path(queue_path);
  if(enforce) puts("window_budget_contract full_terminal_live=1 ordinary_spec_preserved=1 invalid_spec_preserved=1 evidence_refs_floor_preserved=1 retry_rollback=1 legacy_gap_enum=1 query_and_replay=1");
  else puts("window_budget_probe observations_only=1");
}
#endif
