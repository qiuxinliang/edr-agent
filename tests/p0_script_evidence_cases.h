/* Storage-only complement to p0_script_marker_recall's signed command and
 * real matcher. No detector or transport is replaced by this fixture. */
static void script_evidence_sql_at(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  int rc = sqlite3_exec(db, sql, NULL, NULL, NULL);
  if (rc != SQLITE_OK) fprintf(stderr, "script fixture SQL error %d\n", sqlite3_extended_errcode(db));
  assert(rc == SQLITE_OK);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void script_evidence_sql(const char *sql) {
  script_evidence_sql_at(script_cache, sql);
}

static EdrOrdinaryHistoryPageQuery script_evidence_page(const EdrBehaviorRecord *source, int64_t until) {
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
  return page;
}

static cJSON *script_evidence_query(const EdrOrdinaryHistoryPageQuery *page, int expected) {
  char body[EDR_ALERT_WINDOW_RESULT_LIMIT + 1];
  int rc = edr_local_evidence_cache_query_ordinary_history_page_json(page, body, sizeof(body));
  if (rc != expected) fprintf(stderr, "script selection post=%d expected=%d actual=%d until=%lld\n",
                               page->p0_script_post_v1, expected, rc, (long long)page->scope.until_ns);
  assert(rc == expected);
  if (rc) { assert(!body[0]); return NULL; }
  cJSON *result = cJSON_Parse(body);
  assert(result);
  if (!page->p0_script_post_v1) assert(!cJSON_GetObjectItemCaseSensitive(result, "script_window"));
  return result;
}

static void script_evidence_read_rows(const EdrBehaviorRecord *source, int64_t until, int expected,
                                      int count, const char *alpha) {
  EdrOrdinaryHistoryPageQuery page = script_evidence_page(source, until);
  cJSON *result = script_evidence_query(&page, expected);
  if (!result) return;
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(result, "rows");
  assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) == count &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "output_truncated")) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "absence_is_evidence")));
  const char *ids[] = {source->event_id, "alpha", "bravo", "deadline"};
  for (int i = 0; i < count; ++i) {
    const cJSON *row = cJSON_GetArrayItem(rows, i);
    assert(!strcmp(script_text(row, "source_event_id"), ids[i]) &&
           !strcmp(script_text(row, "cmdline"), i == 1 ? alpha : i ? ids[i] : source->script_snippet) &&
           script_decimal(row, "host_seq") == (uint64_t)i + 1);
  }
  cJSON_Delete(result);
}

static void script_evidence_read(const EdrBehaviorRecord *source, int64_t until, int expected, int count) {
  script_evidence_read_rows(source, until, expected, count, "alpha");
}

/* A missing prerequisite at capture time must not turn ordinary history
 * into protected evidence, even after reopening with both options on. */
static void script_evidence_switches(EdrBehaviorRecord *source, EdrBehaviorRecord *post,
                                     int ordinary, int encrypt) {
  int captured = ordinary && encrypt;
  edr_local_evidence_cache_record_behavior(source);
  *post = *source;
  strcpy(post->event_id, "alpha");
  strcpy(post->script_snippet, "alpha");
  ++post->event_time_ns;
  edr_local_evidence_cache_record_behavior(post);
  for (int reopen = 0; reopen < 2; ++reopen) {
    if (reopen) {
      script_test_env("EDR_ORDINARY_HISTORY", "1");
      script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
      assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
    }
    EdrEvidenceCacheStatus status;
    edr_local_evidence_cache_get_status(&status);
    assert(status.p0_script_available == (reopen || captured));
    assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == 1);
    assert(sql_number(script_cache, "SELECT count(*) FROM context_reference_projection") == 2);
    int has_table = sql_number(script_cache, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'");
    int bodies = has_table ? sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") : 0;
    assert(bodies == 2 * captured);
    int expected = captured ? 0 : EDR_PARENT_CONTEXT_ERROR_STORAGE;
    script_evidence_read(source, source->event_time_ns, expected, captured);
    script_evidence_read(source, post->event_time_ns, expected, 2 * captured);
    edr_local_evidence_cache_close();
  }
  if (ordinary)
    assert(sql_number("ps4104-cache.db.ordinary-history", "SELECT count(*) FROM ordinary_events "
                      "WHERE source_event_id IN ('trigger','alpha') AND length(cmdline)>0") == 2);
  printf("P0 script history=%d encrypt=%d protected=%d reopen_rows=%d\n", ordinary, encrypt, captured, 2 * captured);
}

static void script_evidence_source(EdrBehaviorRecord *source, int64_t t) {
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
  source->script_snippet[sizeof(source->script_snippet) - 1] = 0;
}

static void script_stage_original(EdrBehaviorRecord *post, uint64_t first, const char *text, size_t len) {
  post->ps4104_ticket = edr_behavior_stage_ps4104(post->pid, post->process_start_key,
      post->process_creation_filetime_100ns, first, (uint64_t)post->event_time_ns, text, len);
  assert(post->ps4104_ticket);
  edr_local_evidence_cache_record_behavior(post);
  edr_behavior_release_ps4104(post->ps4104_ticket);
  post->ps4104_ticket = 0;
}

/* A real process-start owner is an authorization anchor, never the first
 * script. No ordinary-history row, neighbouring process or earlier script
 * may fill a missing grant. Exercise creation of the first body on post. */
static void script_evidence_process(EdrBehaviorRecord *source, EdrBehaviorRecord *post, int64_t t) {
  const char *path = "process-post.db";
  const int64_t sec = INT64_C(1000000000);
  FILE *fresh = fopen(path, "wbx");
  assert(fresh && !fclose(fresh));
  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  script_evidence_source(source, t);
  source->type = EDR_EVENT_PROCESS_CREATE;
  source->script_snippet[0] = 0;
  strcpy(source->process_name, "not-powershell.exe");
  strcpy(source->cmdline, "process-metadata-only");
  strcpy(source->process_generation_source, "kernel_payload_live_telemetry");
  strcpy(source->source_completeness, "COALESCED");
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_source(post, t + 1);
  strcpy(post->event_id, "earlier");
  script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
  assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'"));

  t += sec;
  source->event_time_ns = t;
  strcpy(source->event_id, "process");
  strcpy(source->process_name, "PowerShell.EXE");
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  EdrOrdinaryHistoryPageQuery page = script_evidence_page(source, t + 60 * sec);
  page.p0_script_v1 = 0;
  page.p0_script_post_v1 = 1;
  strcpy(post->event_id, "same-instant");
  post->event_time_ns = t;
  script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
  strcpy(post->event_id, "wrong-generation");
  ++post->event_time_ns;
  ++post->process_creation_filetime_100ns;
  script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
  --post->process_creation_filetime_100ns;
  assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'"));
  script_evidence_query(&page, EDR_PARENT_CONTEXT_ERROR_INTEGRITY);

  post->script_snippet[1024] = 0;
  strcpy(post->source_completeness, "COMPLETE");
  const char *ids[] = {"post-a", "post-b"};
  for (unsigned i = 0; i < 2; ++i) {
    strcpy(post->event_id, ids[i]);
    post->event_time_ns = t + (i + 1) * sec;
    script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
    script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
  }
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 2);
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence e JOIN context_reference_projection p "
      "USING(candidate_id,fact_id) WHERE p.artifact_id LIKE '%:post_context:%' "
      "AND typeof(body)='blob' AND instr(body,CAST('xxxxxxxxxxxxxxxxxxxx' AS BLOB))=0") == 2);
  for (int reopen = 0; reopen < 2; ++reopen) {
    if (reopen) {
      char error[256];
      edr_local_evidence_cache_close();
      assert(!edr_local_evidence_cache_test_p0_restore(path, 16, 20000, error, sizeof(error)));
      assert(!edr_local_evidence_cache_open(path, 16, 24));
    }
    cJSON *doc = script_evidence_query(&page, 0);
    const cJSON *scope = cJSON_GetObjectItemCaseSensitive(doc, "scope");
    const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(scope, "history_page");
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(doc, "rows");
    assert(!strcmp(script_text(cursor, "selection"), "p0_script_post_v1") &&
           cJSON_GetArraySize(rows) == 2 && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(doc, "output_truncated")));
    for (int i = 0; i < 2; ++i) {
      const cJSON *row = cJSON_GetArrayItem(rows, i);
      assert(script_decimal(row, "host_seq") == (uint64_t)i + 1 &&
             script_decimal(row, "first_ns") == (uint64_t)(t + (i + 1) * sec) &&
             !strcmp(script_text(row, "source_event_id"), ids[i]) &&
             !cJSON_GetObjectItemCaseSensitive(row, "script_part") &&
             !strcmp(script_text(row, "cmdline"), post->script_snippet));
    }
    cJSON_Delete(doc);
  }
  script_evidence_read(source, t + 60 * sec, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  EdrOrdinaryHistoryPageQuery bad = page;
  bad.p0_script_v1 = 1;
  script_evidence_query(&bad, EDR_PARENT_CONTEXT_ERROR_INVALID);
  bad = page;
  --bad.scope.from_ns;
  script_evidence_query(&bad, EDR_PARENT_CONTEXT_ERROR_INVALID);
  bad = page;
  ++bad.scope.process_start_key;
  script_evidence_query(&bad, EDR_PARENT_CONTEXT_ERROR_INTEGRITY);

  /* A truncated post remains a visible gap. Earlier complete grants are
   * still readable within a narrower, independently authorized interval. */
  t += 3 * sec;
  source->event_time_ns = t;
  strcpy(source->event_id, "another-process");
  post->process_start_key = ++source->process_start_key;
  strcpy(source->process_generation_source, "target_live_telemetry");
  strcpy(source->process_name, "pwsh.exe");
  strcpy(source->source_completeness, "COMPLETE");
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  page = script_evidence_page(source, t + 60 * sec);
  page.p0_script_v1 = 0;
  page.p0_script_post_v1 = 1;
  post->event_time_ns = t + sec;
  strcpy(post->event_id, "complete-body");
  script_stage_original(post, (uint64_t)post->event_time_ns, post->script_snippet, strlen(post->script_snippet));
  post->event_time_ns = t + 3 * sec;
  strcpy(post->event_id, "missing-body");
  strcpy(post->source_completeness, "TRUNCATED");
  strcpy(post->source_truncated_fields, "script_snippet");
  edr_local_evidence_cache_record_behavior(post);
  /* A complete-looking preview cannot replace a missing ticket. A ticket
   * starting at T0 is outside the grant even if its last part is later. */
  strcpy(post->source_completeness, "COMPLETE");
  post->source_truncated_fields[0] = 0;
  strcpy(post->event_id, "crossing");
  post->event_time_ns = t + 4 * sec;
  script_stage_original(post, (uint64_t)t, post->script_snippet, strlen(post->script_snippet));
  strcpy(post->event_id, "preview-only");
  post->event_time_ns = t + 5 * sec;
  edr_local_evidence_cache_record_behavior(post);
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 3);
  script_evidence_query(&page, EDR_PARENT_CONTEXT_ERROR_INTEGRITY);
  page.scope.until_ns = t + 2 * sec;
  cJSON_Delete(script_evidence_query(&page, 0));
  edr_local_evidence_cache_close();
  puts("P0 process script: anchor=verified post_only=2 restore=ok truncated=denied");
}

static void script_window_status(const cJSON *doc, int64_t start, int interrupted) {
  const cJSON *window = cJSON_GetObjectItemCaseSensitive(doc, "script_window");
  const cJSON *flag = cJSON_GetObjectItemCaseSensitive(window, "interrupted");
  assert(cJSON_IsObject(window) && cJSON_IsBool(flag) && !!cJSON_IsTrue(flag) == interrupted &&
         script_decimal(window, "planned_until_ns") == (uint64_t)start + UINT64_C(60000000000) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(doc, "absence_is_evidence")));
}

/* Verify page bytes, order and digest against the independent raw input.
 * The preview intentionally contains different bytes and stays truncated. */
static void script_original_pages(const EdrBehaviorRecord *source, const EdrBehaviorRecord *post,
                                  const char *original, size_t len, int interrupted) {
  EdrOrdinaryHistoryPageQuery page = script_evidence_page(source, post->event_time_ns);
  page.p0_script_v1 = 0;
  page.p0_script_post_v1 = 1;
  char digest[65], snapshot[65];
  assert(!edr_sha256_hex((const uint8_t *)original, len, digest));
  unsigned parts = 0, total = 0, pages = 0;
  size_t offset = 0;
  int more;
  do {
    assert(++pages <= 65);
    cJSON *doc = script_evidence_query(&page, 0);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(doc, "rows"), *row;
    script_window_status(doc, source->event_time_ns, interrupted);
    const char *hash = script_text(doc, "snapshot_sha256");
    assert(strlen(hash) == 64 && cJSON_GetArraySize(rows) > 0);
    if (!parts) strcpy(snapshot, hash);
    assert(!strcmp(snapshot, hash));
    cJSON_ArrayForEach(row, rows) {
      const cJSON *part = cJSON_GetObjectItemCaseSensitive(row, "script_part");
      const char *text = script_text(row, "cmdline");
      size_t bytes = strlen(text);
      if (!parts) total = script_number(part, "total");
      ++parts;
      assert(total >= 2 && total <= 65 && parts <= total &&
             script_number(part, "index") == parts && script_number(part, "total") == total &&
             !strcmp(script_text(part, "sha256"), digest) &&
             !strcmp(script_text(row, "source_event_id"), post->event_id) &&
             script_decimal(row, "host_seq") == parts &&
             script_decimal(row, "first_ns") == (uint64_t)post->event_time_ns &&
             script_decimal(row, "last_ns") == (uint64_t)post->event_time_ns &&
             bytes && bytes <= 4095 && bytes <= len - offset && !memcmp(original + offset, text, bytes));
      offset += bytes;
    }
    more = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(doc, "output_truncated"));
    cJSON_Delete(doc);
    page.consumed = parts;
    page.after_first_ns = post->event_time_ns;
    page.after_host_seq = parts;
    page.snapshot_sha256 = snapshot;
    page.previous_task_id = "lcq-000000000000000000000000000000000000000000000000";
    page.previous_result_sha256 = snapshot;
  } while (more);
  assert(offset == len && parts == total && pages >= 2);
  printf("P0 4104 original bytes=%u parts=%u pages=%u digest=verified\n", (unsigned)len, parts, pages);
}

static void script_evidence_original(EdrBehaviorRecord *source, EdrBehaviorRecord *post,
                                     int64_t t, const char *path, size_t len) {
  const int64_t sec = INT64_C(1000000000);
  FILE *fresh = fopen(path, "wbx");
  assert(fresh && !fclose(fresh));
  char *original = malloc(len + 1);
  assert(original);
  memset(original, len == 29096 ? 'z' : '"', len);
  original[len] = 0;
  original[0] = '#';
  for (size_t i = 4093; i + 8 < len; i += 4095)
    memcpy(original + i, "\xf0\x9f\x8d\x8e\r\n\\\"", 8);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  script_evidence_source(source, t);
  source->type = EDR_EVENT_PROCESS_CREATE;
  source->script_snippet[0] = 0;
  strcpy(source->process_name, "powershell.exe");
  strcpy(source->process_generation_source, "kernel_payload_live_telemetry");
  strcpy(source->source_completeness, "COALESCED");
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_source(post, t + 2 * sec);
  strcpy(post->event_id, "verified-script");
  strcpy(post->script_snippet, "preview-only");
  strcpy(post->source_completeness, "TRUNCATED");
  strcpy(post->source_truncated_fields, "script_snippet");
  script_stage_original(post, (uint64_t)(t + sec), original, len);
  assert(sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'") == 1);
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence WHERE typeof(body)='blob' "
      "AND conflict=0 AND instr(body,CAST('zzzzzzzzzzzzzzzzzzzz' AS BLOB))=0") == 1);
  assert(sql_number(path, "SELECT length(body) FROM p0_script_evidence") > (int)len);
  assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'"));
  /* This request ends at +2s, but the planned deadline is +60s. Losing
   * continuity invalidates an old cursor, not previously retained bytes. */
  EdrOrdinaryHistoryPageQuery next = script_evidence_page(source, post->event_time_ns);
  next.p0_script_v1 = 0;
  next.p0_script_post_v1 = 1;
  cJSON *first = script_evidence_query(&next, 0);
  script_window_status(first, t, 0);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(first, "output_truncated")));
  next.consumed = cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(first, "rows"));
  next.after_first_ns = post->event_time_ns;
  next.after_host_seq = next.consumed;
  next.snapshot_sha256 = next.previous_result_sha256 = script_text(first, "snapshot_sha256");
  next.previous_task_id = "lcq-000000000000000000000000000000000000000000000000";
  edr_local_evidence_cache_close();
  char error[256];
  assert(!edr_local_evidence_cache_test_p0_restore(path, 16, 20000, error, sizeof(error)));
  int interrupted = len == 29096;
  if (!interrupted) {
    /* Persist the same terminal metadata as a normally expired slot. */
    script_evidence_sql_at(path, "UPDATE p0_candidates SET context_window_state='expired' "
        "WHERE context_window_state='active' AND context_window_gap_reason=''");
  }
  edr_local_evidence_cache_test_set_window_recovery_identity(0);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  assert(sql_number(path, interrupted ?
      "SELECT count(*) FROM p0_candidates WHERE context_window_state='interrupted' "
      "AND context_window_gap_reason='live_generation_unverified'" :
      "SELECT count(*) FROM p0_candidates WHERE context_window_state='expired' AND context_window_gap_reason=''") == 1);
  cJSON_Delete(script_evidence_query(&next, interrupted ? EDR_PARENT_CONTEXT_ERROR_INTEGRITY : 0));
  cJSON_Delete(first);
  script_original_pages(source, post, original, len, interrupted);
  edr_local_evidence_cache_close();
  script_evidence_sql_at(path, "UPDATE p0_script_evidence SET body=CAST(substr(body,1,length(body)-1) AS BLOB)");
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  EdrOrdinaryHistoryPageQuery denied = script_evidence_page(source, t + 2 * sec);
  denied.p0_script_v1 = 0;
  denied.p0_script_post_v1 = 1;
  script_evidence_query(&denied, EDR_PARENT_CONTEXT_ERROR_INTEGRITY);
  edr_local_evidence_cache_close();
  free(original);
}

static int test_p0_script_evidence(const char *flags) {
  assert(!getenv("EDR_EVIDENCE_FIELD_KEY_HEX"));
  FILE *new_db = fopen(script_cache, "wbx");
  assert(new_db && !fclose(new_db));
  if (flags) {
    assert(strlen(flags) == 2 && strspn(flags, "01") == 2);
    assert(!getenv("EDR_ORDINARY_HISTORY") && !getenv("EDR_EVIDENCE_FIELD_ENCRYPT"));
  }
  script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", flags && flags[1] == '0' ? "0" : "1");
  script_test_env("EDR_ORDINARY_HISTORY", flags && flags[0] == '0' ? "0" : "1");
  script_test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  const int64_t t = INT64_C(1797195603874472001), end = t + INT64_C(60000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(t);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  assert(!sql_number(script_cache, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'"));
  EdrBehaviorRecord *source = calloc(2, sizeof(*source));
  assert(source);
  EdrBehaviorRecord *post = source + 1;
  script_evidence_source(source, t);
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  if (flags) {
    script_evidence_switches(source, post, flags[0] == '1', flags[1] == '1');
    free(source);
    return 0;
  }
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
  script_evidence_process(source, post, t);
  script_evidence_original(source, post, t, "process-original.db", 29096);
  script_evidence_original(source, post, t, "process-limit.db", EDR_PS4104_ORIGINAL_MAX);
  free(source);
  puts("P0 script storage: trigger=4095 exact_deadline=1 conflict=denied body_failure=owner_retained");
  return 0;
}

#include "p0_script_cas_cases.h"
