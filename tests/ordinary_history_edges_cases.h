/* T17 signed comparison. Only export the 30-minute edges run. All other
 * requests in this directory are independently signed controls. */
static cJSON *edges_request(int64_t t, int64_t issued, unsigned pre, const char *source, int edges) {
  cJSON *request = history_v2_request(t, issued);
  char from[32];
  snprintf(from, sizeof(from), "%lld", (long long)(t - pre * HISTORY_NS));
  history_v2_replace(request, "from_ns", from);
  history_v2_replace(request, "source_event_id", source);
  if (edges)
    assert(cJSON_AddStringToObject(cJSON_GetObjectItemCaseSensitive(request, "history_page"),
                                   "selection", "edges_v1"));
  return request;
}

static void edges_rejections(EVP_PKEY *key, int64_t t, EdrCommandStateRecord *record) {
  static const char *names[] = {"invalid-strategy", "invalid-type", "invalid-post", "invalid-limit"};
  for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    int64_t issued = history_pilot_now_ms();
    /* Keep the total span legal so the post-source case isolates the extra nanosecond. */
    cJSON *request = edges_request(t, issued, 600, "history-246", 1);
    history_v2_replace(request, "alert_id", names[i]);
    cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
    if (i == 0) history_v2_replace(cursor, "selection", "edges_v2");
    if (i == 1) assert(cJSON_ReplaceItemInObjectCaseSensitive(cursor, "selection", cJSON_CreateTrue()));
    if (i == 2) {
      char after[32];
      snprintf(after, sizeof(after), "%lld", (long long)(t + 1));
      history_v2_replace(request, "until_ns", after);
    }
    if (i == 3) assert(cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(request, "limit"), 199) == 199);
    cJSON_Delete(history_v2_run(key, request, issued, 19, 0, NULL, record));
    edr_command_cancel_end(record->command_id);
    cJSON_Delete(request);
  }
}

static void edges_read(EVP_PKEY *key, EdrCommandStateRecord *record, int64_t t, unsigned pre,
                       const char *source, int edges, const int64_t stamps[], const unsigned ids[],
                       unsigned truth, int export_pages) {
  const unsigned limit = truth > 200 ? 200 : truth;
  unsigned pages = 0, seen = 0;
  size_t bytes = 0;
  int64_t issued = history_pilot_now_ms();
  cJSON *request = edges_request(t, issued, pre, source, edges);
  while (seen < limit) {
    cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued,
                                    0, export_pages ? (int)pages + 1 : 0, NULL, record);
    assert(history_window_body(record) > 0);
    bytes += strlen(record->detail);
    const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
    assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(cursor, "consumed")) == seen);
    if (pages) assert(!strcmp(fixture_string(cursor, "snapshot_sha256"), fixture_string(receipt, "snapshot_sha256")));
    ++pages;
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) > 0);
    assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
    cJSON_ArrayForEach(row, rows) {
      assert(seen < limit);
      unsigned i = ids[seen++];
      history_window_row(row, i, stamps[i]);
    }
    const cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
    assert(cJSON_IsBool(cut) && cJSON_IsTrue(cut) == (seen < truth));
    if (seen < limit) history_v2_next(request, receipt, record);
    cJSON_Delete(receipt);
    if (pages == 1 && pre == 600) {
      /* Identical facts in both modes. A changed policy must still break
       * the snapshot, even when the preceding row and cursor match. */
      cJSON *switched = cJSON_Duplicate(request, 1);
      cJSON *page = cJSON_GetObjectItemCaseSensitive(switched, "history_page");
      if (edges) cJSON_DeleteItemFromObjectCaseSensitive(page, "selection");
      else assert(cJSON_AddStringToObject(page, "selection", "edges_v1"));
      cJSON_Delete(history_v2_run(key, switched, history_pilot_now_ms(), 6, 0, NULL, record));
      cJSON_Delete(switched);
    }
    if (pages == 1 && export_pages) {
      edr_local_evidence_cache_close();
      assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
      history_v2_status(0, 1);
      /* Changing a selected but as-yet unread fact must invalidate page two. */
      history_v2_update("UPDATE ordinary_events SET net_dport=1 WHERE source_event_id='history-246'");
      cJSON_Delete(history_v2_run(key, request, history_pilot_now_ms(), 6, 0, NULL, record));
      history_v2_update("UPDATE ordinary_events SET net_dport=51246 WHERE source_event_id='history-246'");
    }
  }
  printf("T17 selection=%s pre=%u source=%s truth=%u rows=%u pages=%u detail=%zu first=%u last=%u\n",
         edges ? "edges_v1" : "default", pre, source, truth, seen, pages, bytes, ids[0], ids[seen - 1]);
  cJSON_Delete(request);
}

static void history_v2_edges(void) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  assert(!history_v2_exists(HISTORY_V2_DB) && !history_v2_exists(HISTORY_V2_DB ".ordinary-history"));
  history_v2_configure(&cfg);
  assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
  EVP_PKEY *key = test_signer();
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(record);
  int64_t t = (history_pilot_now_ms() - 301000) * INT64_C(1000000), stamps[HISTORY_INPUTS];
  history_window_seed(t, stamps);
  assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
  history_v2_status(0, 1);
  start_replay_executor();
  unsigned ids[HISTORY_INPUTS], selected[200], n = 0;
  for (unsigned i = 0; i < HISTORY_INPUTS; ++i)
    if (stamps[i] >= t - 1800 * HISTORY_NS && stamps[i] <= t) ids[n++] = i;
  assert(n == 232 && ids[199] == 208 && stamps[208] == t - 250 * HISTORY_NS &&
         ids[231] == 246 && stamps[246] == t);
  edges_read(key, record, t, 1800, "history-246", 0, stamps, ids, n, 0);
  /* 32 displaced IDs: 103..125,128..136. The same-generation additions
   * skip both wrong-key controls at each of the three later boundaries. */
  for (unsigned i = 0; i < 32; ++i) {
    assert(ids[100 + i] == 103 + i + (i >= 23 ? 2 : 0));
    assert(ids[200 + i] == 209 + i + 2 * (i / 8));
  }
  memcpy(selected, ids, 100 * sizeof(*ids));
  memcpy(selected + 100, ids + 132, 100 * sizeof(*ids));
  edges_read(key, record, t, 1800, "history-246", 1, stamps, selected, n, 1);
  assert(stamps[ids[121]] < t - 600 * HISTORY_NS && stamps[ids[122]] == t - 600 * HISTORY_NS);
  for (int edges = 0; edges <= 1; ++edges)
    edges_read(key, record, t, 600, "history-246", edges, stamps, ids + 122, 110, 0);
  edges_rejections(key, t, record);
  edr_local_evidence_cache_close();

  /* At T0 a tie of 221 rows places the exact source in the omitted middle.
   * A timestamp mismatch of one nanosecond must not reserve that row. */
  const char *path = "history-ties.db";
  assert(!history_v2_exists(path) && !history_v2_exists("history-ties.db.ordinary-history"));
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  for (unsigned i = 0; i < 200; ++i) {
    history_actor(r, t, i);
    history_v2_record(r);
    stamps[i] = t;
    selected[i] = i;
  }
  edges_read(key, record, t, 1800, "history-110", 1, stamps, selected, 200, 0);

  /* A late T0 fact displaces ID 100 while leaving the first page intact.
   * The pre-arrival cursor must fail, even across a cold reopen. */
  int64_t issued = history_pilot_now_ms();
  cJSON *next = edges_request(t, issued, 1800, "history-110", 1);
  cJSON *first = history_v2_run(key, next, issued, 0, 0, NULL, record);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(first, "rows")) < 100);
  history_v2_next(next, first, record);
  cJSON_Delete(first);
  history_actor(r, t, 200);
  history_v2_record(r);
  stamps[200] = t;
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  cJSON_Delete(history_v2_run(key, next, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(next);
  for (unsigned i = 100; i < 200; ++i) selected[i] = i + 1;
  edges_read(key, record, t, 1800, "history-110", 1, stamps, selected, 201, 0);

  for (unsigned i = 201; i < 221; ++i) {
    history_actor(r, t, i);
    history_v2_record(r);
    stamps[i] = t;
  }
  free(r);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  selected[100] = 110;
  for (unsigned i = 101; i < 200; ++i) selected[i] = i + 21;
  edges_read(key, record, t, 1800, "history-110", 1, stamps, selected, 221, 0);
  selected[100] = 121;
  edges_read(key, record, t + 1, 1800, "history-110", 1, stamps, selected, 221, 0);
  edr_local_evidence_cache_close();
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_command_bind_config(NULL);
  free(record);
  EVP_PKEY_free(key);
}

#ifdef EDR_TEST_HISTORY_SEGMENTS
/* The outer harness chooses the storage layout. Every layout sees the same
 * 221 facts, including three metadata-only rows and the long T0 source. */
static void history_trial_edges(void) {
  const char *path = "script-edges.db";
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record && !history_v2_exists(path) && !edr_local_evidence_cache_open(path, 16, 24));
  for (unsigned i = 0; i < 221; ++i) {
    history_actor(r, t, i);
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    r->net_dport = 0;
    r->net_dst[0] = r->cmdline[0] = r->script_snippet[0] = 0;
    if (i == 110) {
      memset(r->script_snippet, 'x', 2048);
      r->script_snippet[2048] = 0;
    } else if (i != 7 && i != 122 && i != 220) {
      snprintf(r->script_snippet, sizeof(r->script_snippet), "Write-Output 'fixture-%03u'", i);
    }
    edr_local_evidence_cache_record_behavior(r);
  }
  free(r);
  edr_local_evidence_cache_close();
  history_trial_anchor(path, 221);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  history_v2_status(0, 1);
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  int64_t issued = history_pilot_now_ms();
  cJSON *request = edges_request(t, issued, 1800, "history-110", 1);
  unsigned seen = 0, pages = 0;
  size_t detail = 0, body = 0;
  char when[32];
  snprintf(when, sizeof(when), "%lld", (long long)t);
  while (seen < 200) {
    cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued,
                                    0, 0, NULL, record);
    const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
    if (pages) assert(!strcmp(fixture_string(cursor, "snapshot_sha256"), fixture_string(receipt, "snapshot_sha256")));
    ++pages;
    detail += strlen(record->detail);
    body += history_window_body(record);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
    assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) > 0);
    cJSON_ArrayForEach(row, rows) {
      assert(seen < 200);
      unsigned i = seen < 100 ? seen : seen == 100 ? 110 : seen + 21;
      char id[32], expected[40];
      snprintf(id, sizeof(id), "history-%03u", i);
      assert(!strcmp(fixture_string(row, "source_event_id"), id));
      assert(strtoul(fixture_string(row, "host_seq"), NULL, 10) == i + 1);
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) == EDR_EVENT_SCRIPT_POWERSHELL);
      assert(!strcmp(fixture_string(row, "first_ns"), when) && !strcmp(fixture_string(row, "last_ns"), when));
      const char *preview = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "cmdline"));
      assert(preview);
      if (i == 110) assert(strlen(preview) == 2048 && strspn(preview, "x") == 2048);
      else if (i == 7 || i == 122 || i == 220) assert(!*preview);
      else {
        snprintf(expected, sizeof(expected), "Write-Output 'fixture-%03u'", i);
        assert(!strcmp(preview, expected));
      }
      ++seen;
    }
    if (seen < 200) history_v2_next(request, receipt, record);
    cJSON_Delete(receipt);
  }
  cJSON_Delete(request);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  printf("T17 trial-edges pages=%u detail=%zu body=%zu rows=%u prefix=%s\n", pages, detail, body, seen, path);
}
#endif
