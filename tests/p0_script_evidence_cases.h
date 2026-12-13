/* Storage-only complement to p0_script_marker_recall's signed command and
 * real matcher. No detector or transport is replaced by this fixture. */
static void script_evidence_sql(const char *sql) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(script_cache, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void script_evidence_read(const EdrBehaviorRecord *source, int64_t until, int expected, int count) {
  EdrOrdinaryHistoryPageQuery page = {0};
  EdrAlertWindowQuery *q = &page.scope;
  q->tenant_id = source->tenant_id;
  q->endpoint_id = source->endpoint_id;
  q->alert_id = "fixture";
  q->source_event_id = source->event_id;
  q->kind = EDR_ORDINARY_HISTORY_COMMAND;
  q->pid = source->pid;
  q->process_start_key = source->process_start_key;
  q->process_creation_filetime_100ns = source->process_creation_filetime_100ns;
  q->source_time_ns = q->from_ns = source->event_time_ns;
  q->until_ns = until;
  q->max_bytes = EDR_ALERT_WINDOW_RESULT_LIMIT;
  q->limit = 200;
  q->expires_unix_ms = until / 1000000 + 60000;
  page.expires_unix_ms = until / 1000000 + 300000;
  page.snapshot_sha256 = page.previous_task_id = page.previous_result_sha256 = "";
  page.p0_script_v1 = 1;
  char body[EDR_ALERT_WINDOW_RESULT_LIMIT + 1];
  int rc = edr_local_evidence_cache_query_ordinary_history_page_json(&page, body, sizeof(body));
  assert(rc == expected);
  if (rc) { assert(!body[0]); return; }
  cJSON *result = cJSON_Parse(body), *rows = cJSON_GetObjectItemCaseSensitive(result, "rows");
  assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) == count &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "output_truncated")) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "absence_is_evidence")));
  const char *ids[] = {"trigger", "alpha", "bravo", "deadline"};
  for (int i = 0; i < count; ++i) {
    const cJSON *row = cJSON_GetArrayItem(rows, i);
    assert(!strcmp(script_text(row, "source_event_id"), ids[i]) &&
           !strcmp(script_text(row, "cmdline"), i ? ids[i] : source->script_snippet) &&
           script_decimal(row, "host_seq") == (uint64_t)i + 1);
  }
  cJSON_Delete(result);
}

static int test_p0_script_evidence(void) {
  assert(!getenv("EDR_EVIDENCE_FIELD_KEY_HEX"));
  FILE *new_db = fopen(script_cache, "wbx");
  assert(new_db && !fclose(new_db));
  script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  script_test_env("EDR_ORDINARY_HISTORY", "1");
  script_test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  const int64_t t = INT64_C(1797195603874472001), end = t + INT64_C(60000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(t);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  assert(!sql_number(script_cache, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'"));
  EdrBehaviorRecord *source = calloc(2, sizeof(*source));
  assert(source);
  EdrBehaviorRecord *post = source + 1;
  edr_behavior_record_init(source);
  source->type = EDR_EVENT_SCRIPT_POWERSHELL;
  source->pid = 42;
  source->priority = 1;
  source->event_time_ns = t;
  source->process_start_key = 10234;
  source->process_creation_filetime_100ns = UINT64_C(133000000000000111);
  strcpy(source->process_generation_source, "process_tree_cache_verified");
  strcpy(source->tenant_id, "tenant");
  strcpy(source->endpoint_id, "endpoint");
  strcpy(source->event_id, "trigger");
  memset(source->script_snippet, 'x', sizeof(source->script_snippet) - 1);
  source->script_snippet[0] = '#';
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  const char *ids[] = {"same-instant", "bravo", "alpha", "wrong-birth", "deadline", "late"};
  const int64_t at[] = {t, t + 1, t + 1, t + 2, end, end + 1};
  for (unsigned i = 0; i < sizeof(ids) / sizeof(*ids); ++i) {
    *post = *source;
    strcpy(post->event_id, ids[i]);
    strcpy(post->script_snippet, ids[i]);
    post->event_time_ns = at[i];
    if (i == 3) ++post->process_creation_filetime_100ns;
    edr_local_evidence_cache_record_behavior(post);
  }
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 4);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence WHERE typeof(body)='blob' "
      "AND length(body)=4123 AND instr(body,CAST('xxxxxxxxxxxxxxxxxxxx' AS BLOB))=0") == 1);
  edr_local_evidence_cache_close();
#ifdef _WIN32
  const char *key = "ps4104-cache.db.key.dpapi";
#else
  const char *key = "ps4104-cache.db.key";
#endif
  assert(!rename(key, "held.key"));
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read(source, end, EDR_PARENT_CONTEXT_ERROR_STORAGE, 0);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  edr_local_evidence_cache_close();
  assert(!fopen(key, "rb") && !rename("held.key", key));
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read(source, t + 1, 0, 3);
  script_evidence_read(source, end + 1, 0, 4);
  ++source->process_creation_filetime_100ns;
  script_evidence_read(source, end, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  --source->process_creation_filetime_100ns;
  /* Exact replay retains one body. Conflicting bytes must never silently
   * return either version as undisputed evidence. */
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_read(source, end, 0, 4);
  /* A damaged later body must not downgrade to a shorter answer. A query
   * ending before its timestamp still covers the same earlier facts. */
  script_evidence_sql("UPDATE p0_script_evidence SET body=zeroblob(length(body)) WHERE length(body)=36;");
  script_evidence_read(source, end, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  script_evidence_read(source, t + 1, 0, 3);
  source->script_snippet[3000] = 'y';
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_read(source, t + 1, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence WHERE conflict=1") == 1);
  edr_local_evidence_cache_close();
  /* Fail the optional INSERT, not a candidate statement. A committed
   * trigger always keeps its parent edge even when the supplement fails. */
  script_evidence_sql("CREATE TRIGGER deny_body BEFORE INSERT ON p0_script_evidence "
                      "BEGIN SELECT RAISE(ABORT,'test body unavailable'); END;");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  strcpy(source->event_id, "another");
  source->event_time_ns += 3;
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == 2);
  script_evidence_read(source, end, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  edr_local_evidence_cache_close();
  free(source);
  puts("P0 script storage: trigger=4095 exact_deadline=1 conflict=denied body_failure=owner_retained");
  return 0;
}
