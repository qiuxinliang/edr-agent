static void assert_pilot_file_writes(const EdrFileWriteHistoryQuery *q, int expected, int limited) {
  const char *const ids[] = { "pre", "post-one", "post-two" };
  const char *const paths[] = { "C:\\UserData\\required-pre.bin",
      "C:\\UserData\\required-post.bin", "C:\\UserData\\required-post.bin" };
  const char *const times[] = { "1793099999000000000", "1793100001000000000", "1793100001001000000" };
  char out[8193];
  assert(edr_local_evidence_cache_query_file_write_history_json(q, out, sizeof(out)) == 0);
  assert(strlen(out) <= q->max_bytes);
  cJSON *root = cJSON_Parse(out);
  assert(root && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")));
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "output_truncated")) == limited);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(root, "coverage_status")),
                 limited ? "partial" : "unknown"));
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(root, "rows");
  assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) == expected);
  for (int i = 0; i < expected; i++) {
    const cJSON *row = cJSON_GetArrayItem(rows, i);
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "source_event_id")), ids[i]));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "event_time_ns")), times[i]));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "file_path")), paths[i]));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "file_path_quality")), "observed"));
  }
  cJSON_Delete(root);
}

static void assert_pilot_refusals(const EdrFileWriteHistoryQuery *q, int buffer, int pressure,
                                 int unavailable) {
  char out[8193];
  assert(edr_local_evidence_cache_query_file_write_history_json(q, out, sizeof(out)) == 0);
  assert(strlen(out) <= q->max_bytes);
  cJSON *root = cJSON_Parse(out);
  assert(root && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")));
  const cJSON *observed = cJSON_GetObjectItemCaseSensitive(root, "observed_refusals");
  if (buffer || pressure || unavailable) {
    assert(cJSON_IsObject(observed));
    const cJSON *full_count = cJSON_GetObjectItemCaseSensitive(observed, "pending_buffer_full");
    const cJSON *pressure_count = cJSON_GetObjectItemCaseSensitive(observed, "cache_pressure");
    assert(buffer ? cJSON_GetNumberValue(full_count) == buffer : !full_count);
    assert(pressure ? cJSON_GetNumberValue(pressure_count) == pressure : !pressure_count);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(observed, "unavailable")) == unavailable);
  } else {
    assert(!observed);
  }
  cJSON_Delete(root);
}

static size_t s_history_allocations, s_history_fail_allocation;

static void *history_count_cjson_allocation(size_t bytes) {
  if (++s_history_allocations == s_history_fail_allocation) return NULL;
  return malloc(bytes);
}

static void test_optional_refusal_allocation_failure(const EdrFileWriteHistoryQuery *q) {
  char out[8193];
  cJSON_Hooks hooks = {history_count_cjson_allocation, free};
  s_history_allocations = s_history_fail_allocation = 0;
  cJSON_InitHooks(&hooks);
  int rc = edr_local_evidence_cache_query_file_write_history_json(q, out, sizeof(out));
  cJSON_InitHooks(NULL);
  const size_t allocations = s_history_allocations;
  assert(rc == 0 && allocations >= 4u && strstr(out, "\"cache_pressure\":1"));

  /* The final four allocations create the optional object, two field
   * names and one count. Fail the object itself and then the count's key. */
  for (size_t i = 0; i <= 3u; i += 3u) {
    s_history_allocations = 0;
    s_history_fail_allocation = allocations - i;
    cJSON_InitHooks(&hooks);
    rc = edr_local_evidence_cache_query_file_write_history_json(q, out, sizeof(out));
    cJSON_InitHooks(NULL);
    assert(rc == 0 && strlen(out) <= q->max_bytes);
    cJSON *root = cJSON_Parse(out);
    assert(root && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "output_truncated")));
    assert(!cJSON_GetObjectItemCaseSensitive(root, "observed_refusals"));
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")));
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(root, "rows")) == 3);
    cJSON_Delete(root);
  }
}

static void pilot_file_write(EdrBehaviorRecord *r, const char *id, const char *path, int64_t ns) {
  snprintf(r->event_id, sizeof(r->event_id), "%s", id);
  snprintf(r->file_path, sizeof(r->file_path), "%s", path);
  r->event_time_ns = ns;
  assert(!edr_local_evidence_cache_is_candidate(r));
  edr_local_evidence_cache_record_behavior(r);
}

static void test_file_write_history_pilot(void) {
  const int64_t base = INT64_C(1793100000000000000);
  const int64_t hour_ns = INT64_C(3600000000000);
  const char *root_var = "EDR_FILE_WRITE_HISTORY_PILOT_ROOT";
  const char *pre_path = "C:\\UserData\\required-pre.bin";
  const char *post_path = "C:\\UserData\\required-post.bin";
  char db_path[512], sidecar[640], out[8193];
  assert(make_test_sqlite_path(db_path, sizeof(db_path)) == 0);
#ifndef _WIN32
  /* SQLite's NOFOLLOW rejects the system /tmp alias on macOS. */
  char *canonical = realpath(db_path, NULL);
  assert(canonical && strlen(canonical) < sizeof(db_path));
  strcpy(db_path, canonical);
  free(canonical);
#endif
  assert(snprintf(sidecar, sizeof(sidecar), "%s.file-write-history-pilot", db_path) > 0);
  EdrFileWriteHistoryQuery q = {
      .tenant_id = "demand-tenant", .endpoint_id = "demand-endpoint",
      .pid = 97000, .limit = 50, .max_bytes = 8192, .process_start_key = UINT64_MAX,
      .process_creation_filetime_100ns = UINT64_C(133700000000097000),
      .from_ns = base - INT64_C(2000000000), .until_ns = base + INT64_C(2000000000),
      .expires_unix_ms = base / INT64_C(1000000) + INT64_C(300000)
  };
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r));
  assert(r);
  init_record(r, EDR_EVENT_FILE_WRITE);
  r->pid = q.pid;
  r->process_start_key = q.process_start_key;
  r->process_creation_filetime_100ns = q.process_creation_filetime_100ns;
  strcpy(r->tenant_id, q.tenant_id);
  strcpy(r->endpoint_id, q.endpoint_id);
  strcpy(r->process_name, "validation.exe");
  strcpy(r->exe_path, "C:\\Validation\\validation.exe");
  strcpy(r->source_completeness, "COMPLETE");
  edr_local_evidence_cache_test_set_now_unix_ns(base + INT64_C(2000000000));
  edr_pt_cache_init();
  test_unsetenv(root_var);
  assert(edr_local_evidence_cache_open(db_path, 16, 24) == 0);
  r->file_actor_generation_validated = 1u;
  pilot_file_write(r, "pre", pre_path, base - INT64_C(1000000000));
  pilot_file_write(r, "post-one", post_path, base + INT64_C(1000000000));
  pilot_file_write(r, "post-two", post_path, base + INT64_C(1001000000));
  edr_local_evidence_cache_close();
  assert(fopen(sidecar, "rb") == NULL && errno == ENOENT);
  assert(edr_local_evidence_cache_query_file_write_history_json(&q, out, sizeof(out)) ==
      EDR_PARENT_CONTEXT_ERROR_STORAGE && !out[0]);

  test_setenv(root_var, "c:/userdata/");
  assert(edr_local_evidence_cache_open(db_path, 16, 24) == 0);
  r->file_actor_generation_validated = 0u;
  pilot_file_write(r, "unverified", pre_path, base);
  r->file_actor_generation_validated = 1u;
  pilot_file_write(r, "outside", "C:\\UserData-other\\outside.bin", base);
  pilot_file_write(r, "pre", pre_path, base - INT64_C(1000000000));
  pilot_file_write(r, "post-one", post_path, base + INT64_C(1000000000));
  pilot_file_write(r, "post-two", post_path, base + INT64_C(1001000000));
  pilot_file_write(r, "post-two", post_path, base + INT64_C(1001000000));
  pilot_file_write(r, "post-two", pre_path, base + INT64_C(1001000100));
  s_test_pressure = true;
  pilot_file_write(r, "pressure", pre_path, base + INT64_C(1001000101));
  pilot_file_write(r, "pressure", pre_path, base + INT64_C(1001000101));
  pilot_file_write(r, "pressure", pre_path, base + INT64_C(1001000102));
  /* A path with an unproved suffix cannot establish directory scope. */
  strcpy(r->source_truncated_fields, "source.file_path");
  pilot_file_write(r, "unknown-path", pre_path, base + INT64_C(1001000101));
  r->source_truncated_fields[0] = '\0';
  pilot_file_write(r, "pressure-outside", "C:\\UserData-other\\outside.bin",
                   base + INT64_C(1001000101));
  s_test_pressure = false;
  edr_local_evidence_cache_close();

  test_setenv(root_var, "C:\\USERDATA");
  assert(edr_local_evidence_cache_open(db_path, 16, 24) == 0);
  assert_pilot_file_writes(&q, 3, 0);
  assert_pilot_refusals(&q, 0, 1, 0);
  test_optional_refusal_allocation_failure(&q);
  EdrFileWriteHistoryQuery scoped = q;
  strcpy(scoped.tenant_id, "another-tenant");
  assert_pilot_file_writes(&scoped, 0, 0);
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped = q;
  strcpy(scoped.endpoint_id, "another-endpoint");
  assert_pilot_file_writes(&scoped, 0, 0);
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped = q;
  scoped.process_creation_filetime_100ns += 1;
  assert_pilot_file_writes(&scoped, 0, 0);
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped = q;
  ++scoped.pid;
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped = q;
  --scoped.process_start_key;
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped = q;
  scoped.limit = 2;
  assert_pilot_file_writes(&scoped, 2, 1);
  scoped = q;
  scoped.expires_unix_ms = base / INT64_C(1000000);
  assert(edr_local_evidence_cache_query_file_write_history_json(&scoped, out, sizeof(out)) ==
      EDR_PARENT_CONTEXT_ERROR_EXPIRED && !out[0]);
  sqlite3 *reader = NULL;
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(reader, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK);
  pilot_file_write(r, "busy", pre_path, base + INT64_C(1200000000));
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert(sqlite3_exec(reader, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(reader) == SQLITE_OK);
  assert_pilot_file_writes(&q, 3, 0);
  scoped = q;
  scoped.from_ns = scoped.until_ns = base + INT64_C(1200000000);
  assert_pilot_file_writes(&scoped, 0, 0);
  assert_pilot_refusals(&scoped, 0, 0, 0);
  scoped.from_ns = scoped.until_ns = base + INT64_C(1001000101);
  scoped.max_bytes = 512u;
  assert_pilot_file_writes(&scoped, 0, 0);
  assert_pilot_refusals(&scoped, 0, 1, 0);
  ++scoped.from_ns;
  ++scoped.until_ns;
  assert_pilot_refusals(&scoped, 0, 0, 0);

  /* The same source can be retried successfully. A new refusal is carried
   * across polls under pressure and remains an observed attempt after retry. */
  EdrFileWriteHistoryQuery recovered = scoped;
  recovered.pid += 100u;
  r->pid = recovered.pid;
  const int64_t recovery_ns = base + INT64_C(1600000000);
  recovered.from_ns = recovered.until_ns = recovery_ns;
  s_test_pressure = true;
  pilot_file_write(r, "replayed-refusal", pre_path, recovery_ns);
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_refusals(&recovered, 0, 0, 0);
  s_test_pressure = false;
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_refusals(&recovered, 0, 1, 0);
  recovered.max_bytes = 8192u;
  pilot_file_write(r, "replayed-refusal", pre_path, recovery_ns);
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_refusals(&recovered, 0, 1, 0);
  assert(edr_local_evidence_cache_query_file_write_history_json(&recovered, out, sizeof(out)) == 0);
  assert(strstr(out, "\"source_event_id\":\"replayed-refusal\""));

  /* A reused source ID in another generation carries no information into
   * this query. Exercise the fact arriving on either side of the refusal. */
  for (int order = 0; order < 2; ++order) {
    const char *id = order ? "refusal-first" : "fact-first";
    EdrFileWriteHistoryQuery same_actor = recovered;
    same_actor.from_ns = same_actor.until_ns = recovery_ns + 20 + order;
    EdrFileWriteHistoryQuery other_actor = same_actor;
    --other_actor.process_start_key;
    ++other_actor.process_creation_filetime_100ns;
    for (int i = 0; i < 2; ++i) {
      s_test_pressure = i != order;
      const EdrFileWriteHistoryQuery *generation = s_test_pressure ? &other_actor : &same_actor;
      r->process_start_key = generation->process_start_key;
      r->process_creation_filetime_100ns = generation->process_creation_filetime_100ns;
      pilot_file_write(r, id, pre_path, same_actor.from_ns);
      s_test_pressure = false;
      s_test_monotonic_ns += UINT64_C(1000000000);
      edr_local_evidence_cache_poll_file_write_history_pilot();
    }
    assert_pilot_refusals(&same_actor, 0, 0, 0);
    assert_pilot_file_writes(&other_actor, 0, 0);
    assert_pilot_refusals(&other_actor, 0, 1, 0);
    /* A conflicting normal retry is rejected by the fact transaction. */
    r->process_start_key = other_actor.process_start_key;
    r->process_creation_filetime_100ns = other_actor.process_creation_filetime_100ns;
    pilot_file_write(r, id, post_path, same_actor.from_ns);
    s_test_monotonic_ns += UINT64_C(1000000000);
    edr_local_evidence_cache_poll_file_write_history_pilot();
    assert_pilot_file_writes(&other_actor, 0, 0);
    assert_pilot_refusals(&other_actor, 0, 1, 0);
  }
  r->process_start_key = recovered.process_start_key;
  r->process_creation_filetime_100ns = recovered.process_creation_filetime_100ns;

  /* An auxiliary schema fault must preserve the original fact transaction
   * and expose the auxiliary failure to signed readers. */
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  compact_exec(reader, "ALTER TABLE file_write_history_refusals RENAME TO saved_refusals;"
                       "CREATE TABLE file_write_history_refusals(incompatible INTEGER)");
  assert(sqlite3_close(reader) == SQLITE_OK);
  ++recovered.pid;
  r->pid = recovered.pid;
  recovered.from_ns = recovered.until_ns = recovery_ns + 1;
  pilot_file_write(r, "fact-during-optional-failure", pre_path, recovery_ns + 1);
  s_test_pressure = true;
  pilot_file_write(r, "refusal-write-failure", pre_path, recovery_ns + 2);
  s_test_pressure = false;
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_refusals(&recovered, 0, 0, 1);
  assert(edr_local_evidence_cache_query_file_write_history_json(&recovered, out, sizeof(out)) == 0);
  assert(strstr(out, "\"source_event_id\":\"fact-during-optional-failure\""));
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  compact_exec(reader, "DROP TABLE file_write_history_refusals;"
                       "ALTER TABLE saved_refusals RENAME TO file_write_history_refusals");
  assert(sqlite3_close(reader) == SQLITE_OK);

  /* The intentionally separate alert writer may preserve a noncandidate
   * source. Its exact ordinary replay must stay out of independent history. */
  scoped = q;
  ++scoped.pid;
  r->pid = scoped.pid;
  strcpy(r->event_id, "alert-source");
  strcpy(r->file_path, pre_path);
  r->event_time_ns = base + INT64_C(1500000000);
  assert(edr_local_evidence_cache_record_alert_context(r, NULL) >= 0);
  pilot_file_write(r, "alert-source", pre_path, base + INT64_C(1500000000));
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_file_writes(&scoped, 0, 0);
  r->pid = q.pid;
  edr_local_evidence_cache_close();

  /* Force SQLITE_FULL in a multi-row transaction and verify that the
   * previously committed rows survive without a partially committed batch. */
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(reader, "PRAGMA max_page_count=256; CREATE TABLE pilot_fixture_padding(data BLOB)",
      NULL, NULL, NULL) == SQLITE_OK);
  sqlite3_stmt *padding;
  assert(sqlite3_prepare_v2(reader, "INSERT INTO pilot_fixture_padding VALUES(zeroblob(?1))",
      -1, &padding, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(padding, 1, (256 - compact_scalar(reader, "PRAGMA page_count")) * 4092) == SQLITE_OK);
  assert(sqlite3_step(padding) == SQLITE_DONE);
  assert(sqlite3_finalize(padding) == SQLITE_OK);
  assert(compact_scalar(reader, "PRAGMA page_count") == 256);
  assert(sqlite3_close(reader) == SQLITE_OK);
  assert(edr_local_evidence_cache_open(db_path, 16, 24) == 0);
  char long_path[1000];
  memset(long_path, 'x', sizeof(long_path));
  memcpy(long_path, "C:\\UserData\\", sizeof("C:\\UserData\\") - 1u);
  memcpy(long_path + sizeof(long_path) - sizeof(".bin"), ".bin", sizeof(".bin"));
  for (unsigned i = 0; i < 16u; i++) {
    char id[32];
    snprintf(id, sizeof(id), "full-%u", i);
    pilot_file_write(r, i ? id : "pre", long_path, base + INT64_C(1400000000) + i);
  }
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_file_writes(&q, 3, 0);
  assert_pilot_refusals(&q, 0, 0, 0);
  edr_local_evidence_cache_close();

  /* A bounded primary cache with 5+ MiB used has insufficient room for a
   * separate 3 MiB pilot reserve. The existing cache owns this headroom. */
  assert(edr_local_evidence_cache_open(db_path, 8, 24) == 0);
  sqlite3 *primary = edr_local_evidence_cache_test_sqlite_connection();
  assert(sqlite3_exec(primary, "CREATE TABLE pilot_fixture_fill(data BLOB);"
      "INSERT INTO pilot_fixture_fill VALUES(zeroblob(5242880))", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_wal_checkpoint_v2(primary, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);
  assert(compact_scalar(primary, "PRAGMA page_count") * compact_scalar(primary, "PRAGMA page_size") > 5242880);
  pilot_file_write(r, "headroom", pre_path, base + INT64_C(1300000000));
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db_path, 16, 24) == 0);
  assert_pilot_file_writes(&q, 3, 0);
  assert(compact_scalar(edr_local_evidence_cache_test_sqlite_connection(),
      "SELECT count(*) FROM p0_candidates") == 1);
  assert(compact_scalar(edr_local_evidence_cache_test_sqlite_connection(),
      "SELECT count(*) FROM sqlite_master WHERE name='file_write_history'") == 0);

  /* No new file activity is needed to expire old sidecar rows after reopen. */
  edr_local_evidence_cache_test_set_now_unix_ns(base + 5 * hour_ns);
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  q.expires_unix_ms = (base + 6 * hour_ns) / INT64_C(1000000);
  assert_pilot_file_writes(&q, 0, 0);
  assert_pilot_refusals(&q, 0, 0, 0);
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(compact_scalar(reader, "SELECT count(*) FROM file_write_history") == 0);
  assert(sqlite3_close(reader) == SQLITE_OK);

  /* More than 64 uniquely observed refusals cannot grow the disk table
   * without bound. Remove the synthetic padding before testing this bound. */
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  compact_exec(reader, "DROP TABLE pilot_fixture_padding");
  assert(sqlite3_close(reader) == SQLITE_OK);
  r->pid = recovered.pid;
  recovered.from_ns = base + 5 * hour_ns;
  recovered.until_ns = recovered.from_ns + 79;
  recovered.expires_unix_ms = (base + 6 * hour_ns) / INT64_C(1000000);
  for (unsigned i = 0; i < 80u; ++i) {
    char id[32];
    snprintf(id, sizeof(id), "pressure-capacity-%02u", i);
    s_test_pressure = true;
    pilot_file_write(r, id, pre_path, recovered.from_ns + i);
    s_test_pressure = false;
    if ((i + 1u) % 16u == 0u) {
      s_test_monotonic_ns += UINT64_C(1000000000);
      edr_local_evidence_cache_poll_file_write_history_pilot();
    }
  }
  assert_pilot_file_writes(&recovered, 0, 0);
  assert_pilot_refusals(&recovered, 0, 64, 0);
  edr_local_evidence_cache_test_set_now_unix_ns(base + 10 * hour_ns);
  recovered.expires_unix_ms = (base + 11 * hour_ns) / INT64_C(1000000);
  s_test_monotonic_ns += UINT64_C(61000000000);
  edr_local_evidence_cache_poll_file_write_history_pilot();
  assert_pilot_refusals(&recovered, 0, 0, 0);
  assert(sqlite3_open_v2(sidecar, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(compact_scalar(reader, "SELECT count(*) FROM file_write_history_refusals") == 0);
  assert(sqlite3_close(reader) == SQLITE_OK);
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = UINT64_C(1000000000);
  test_unsetenv(root_var);
  cleanup_test_sqlite_path(db_path);
  cleanup_test_sqlite_path(sidecar);
  free(r);
  puts("file write history: 0/3 disabled, 3/3 reopened; scoped refusals, replay, optional fault, capacity and expiry checked");
}
