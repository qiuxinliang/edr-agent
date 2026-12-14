/* Reject overflow and trailing characters even for UINT64_MAX. */
static int scope_identity_matches(sqlite3_stmt *st, int col, uint64_t value) {
  char text[32];
  int n = snprintf(text, sizeof(text), "%llu", (unsigned long long)value);
  return sqlite3_column_type(st, col) == SQLITE_TEXT && sqlite3_column_bytes(st, col) == n &&
         !memcmp(sqlite3_column_text(st, col), text, (size_t)n);
}

/* D11: inspect the frozen P0 artifact independently of ordinary history.
 * The compact ring has no source ID. In this fixture one target script
 * occurs per second, so generation and exact nanoseconds identify a row. */
static void scope_check_manifest(const char *path, int64_t t) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  const char *sql =
      "SELECT json_extract(a.manifest_json,'$.pre_window_s'),"
      "json_extract(a.manifest_json,'$.pre_context_count'),"
      "json_extract(a.manifest_json,'$.serialized_context_count'),"
      "json_extract(a.manifest_json,'$.omitted_context_count'),"
      "json_extract(a.manifest_json,'$.context_truncated'),"
      "json_type(a.manifest_json,'$.pre_subject_evicted'),"
      "json_extract(a.manifest_json,'$.context') "
      "FROM p0_candidates c JOIN artifacts a USING(candidate_id,tenant_id,endpoint_id) "
      "WHERE a.artifact_type='p0_context_bundle' AND c.tenant_id='t' AND c.endpoint_id='ep' "
      "AND c.event_time_ns=? AND json_extract(a.manifest_json,'$.source_event_id')='e' "
      "AND json_type(a.manifest_json,'$.context')='array'";
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
         sqlite3_bind_int64(st, 1, t) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  for (int j = 0; j < 5; ++j) assert(sqlite3_column_type(st, j) == SQLITE_INTEGER);
  int seconds = sqlite3_column_int(st, 0), observed = sqlite3_column_int(st, 1);
  int frozen = sqlite3_column_int(st, 2), omitted = sqlite3_column_int(st, 3);
  int evicted = sqlite3_column_type(st, 5) != SQLITE_NULL;
  assert(!evicted || !strcmp((const char *)sqlite3_column_text(st, 5), "true"));
  assert(seconds == 60 && observed >= frozen && observed <= seconds && frozen >= 0 &&
         observed == frozen + omitted && sqlite3_column_int(st, 4) == (omitted > 0));

  sqlite3_stmt *events = NULL;
  const char *items =
      "SELECT json_extract(value,'$.event_time_ns'),json_extract(value,'$.type'),"
      "json_extract(value,'$.pid'),json_extract(value,'$.process_start_key'),"
      "json_extract(value,'$.process_creation_filetime_100ns') FROM json_each(?) ORDER BY key";
  assert(sqlite3_prepare_v2(db, items, -1, &events, NULL) == SQLITE_OK &&
         sqlite3_bind_value(events, 1, sqlite3_column_value(st, 6)) == SQLITE_OK);
  for (int i = 1; i <= frozen; ++i) {
    assert(sqlite3_step(events) == SQLITE_ROW &&
           sqlite3_column_type(events, 0) == SQLITE_INTEGER && sqlite3_column_int64(events, 0) == t - i * HISTORY_NS &&
           sqlite3_column_int(events, 1) == EDR_EVENT_SCRIPT_POWERSHELL && sqlite3_column_int(events, 2) == 42);
    assert(scope_identity_matches(events, 3, UINT64_MAX) && scope_identity_matches(events, 4, HISTORY_BIRTH));
  }
  assert(sqlite3_step(events) == SQLITE_DONE && sqlite3_finalize(events) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  printf("manifest seconds=%d observed=%d frozen=%d omitted=%d evicted=%d\n",
         seconds, observed, frozen, omitted, evicted);
}
