/* Keep the WP10 anchor counts independent. Exercise 3008 decoding, the
 * ordinary writer, and both existing signed v1 scopes in a fresh sidecar. */
static void history_dns_signed(void) {
  static const struct { const char *tenant, *endpoint; int start, birth; } cases[] = {
      {"t","ep",0,0}, {"t","ep",0,1}, {"t","ep",1,0}, {"t","ep",1,1},
      {"t","other",1,0}, {"other","ep",0,0}, {"t","other",1,1}, {"other","ep",1,1}};
  const char *name = "dns-history.db";
  char path[1024], destination[1200], id[41], query[48];
#ifdef _WIN32
  DWORD n = GetFullPathNameA(name, (DWORD)sizeof(path), path, NULL);
  assert(n > 0 && n < sizeof(path));
#else
  assert(getcwd(path, sizeof(path)));
  size_t len = strlen(path);
  assert(snprintf(path + len, sizeof(path) - len, "/%s", name) == (int)strlen(name) + 1);
#endif
  snprintf(destination, sizeof(destination), "%s%s", path, ORDINARY_HISTORY_RECEIPT);
  assert(!test_env("EDR_ORDINARY_HISTORY", "1") && !history_v2_exists(path));
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  const int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    EdrEventSlot slot = {0};
    slot.type = EDR_EVENT_NET_DNS_QUERY;
    slot.timestamp_ns = (uint64_t)t + i;
    snprintf(query, sizeof(query), "dns-%u.test", i);
    int bytes = snprintf((char *)slot.data, sizeof(slot.data),
        "ETW1\nprov=dns\neid=3008\nop=0\npid=42\n%s%sqname=%s\nqtype=1\ndns_rcode=0\n",
        cases[i].start ? "process_start_key=18446744073709551615\n" : "",
        cases[i].birth ? "process_creation_filetime_100ns=133700000000000001\n" : "", query);
    assert(bytes > 0 && (size_t)bytes < sizeof(slot.data));
    slot.size = (uint32_t)bytes;
    edr_behavior_from_slot(&slot, r);
    assert(r->type == EDR_EVENT_NET_DNS_QUERY && r->pid == 42 && !strcmp(r->dns_query, query));
    assert(r->process_start_key == (cases[i].start ? UINT64_MAX : 0) &&
           r->process_creation_filetime_100ns == (cases[i].birth ? HISTORY_BIRTH : 0));
    strcpy(r->tenant_id, cases[i].tenant);
    strcpy(r->endpoint_id, cases[i].endpoint);
    snprintf(r->event_id, sizeof(r->event_id), "dns-%u", i);
    edr_local_evidence_cache_record_behavior(r);
  }
  free(r);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2("dns-history.db.ordinary-history", &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT source_event_id,pid,process_start_key,process_creation_filetime_100ns,"
      "tenant_id,endpoint_id FROM ordinary_events ORDER BY host_seq", -1, &st, NULL));
  for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    snprintf(id, sizeof(id), "dns-%u", i);
    assert(sqlite3_step(st) == SQLITE_ROW && !strcmp((const char *)sqlite3_column_text(st, 0), id));
    assert(sqlite3_column_int(st, 1) == 42 &&
           !strcmp((const char *)sqlite3_column_text(st, 2), cases[i].start ? "18446744073709551615" : "0") &&
           !strcmp((const char *)sqlite3_column_text(st, 3), cases[i].birth ? "133700000000000001" : "0") &&
           !strcmp((const char *)sqlite3_column_text(st, 4), cases[i].tenant) &&
           !strcmp((const char *)sqlite3_column_text(st, 5), cases[i].endpoint));
  }
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));

  assert(!edr_local_evidence_cache_open(path, 16, 24));
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  EVP_PKEY *key = test_signer();
  cJSON *generation = history_signed(key, &cfg, path, t, t + 7, 16, 1);
  const cJSON *matches = cJSON_GetObjectItemCaseSensitive(generation, "rows");
  assert(cJSON_GetArraySize(matches) == 1 &&
         !strcmp(fixture_string(cJSON_GetArrayItem(matches, 0), "source_event_id"), "dns-3"));
  cJSON_Delete(generation);
  for (unsigned i = 0; i <= 3; ++i) {
    /* PID 42 plus either missing key (or both) cannot claim a generation.
     * Only the separate all-zero host scope may retrieve unbound facts. */
    char request[512], result[8448];
    snprintf(request, sizeof(request),
        "{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"pid\":%u,"
        "\"process_start_key\":\"%s\",\"process_creation_filetime_100ns\":\"%s\","
        "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
        i == 3 ? 0u : 42u, i == 2 ? "18446744073709551615" : "0", i == 1 ? "133700000000000001" : "0",
        (long long)t, (long long)(t + 7));
    char *wire = history_test_wire(key, ORDINARY_HISTORY_COMMAND, request, history_pilot_now_ms(), 60000, id);
    int rc = ordinary_history_grant_consume(&cfg, path, wire);
    cJSON_free(wire);
    if (i < 3) {
      assert(rc != 0 && !history_v2_exists(destination));
      continue;
    }
    assert(!rc);
    cJSON *body = fixture_object(destination, result, sizeof(result));
    assert(!strcmp(fixture_string(body, "command_id"), id));
    const cJSON *receipt = cJSON_GetObjectItemCaseSensitive(body, "receipt");
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
    fprintf(stderr, "ETW 3008 signed v1 retained=8 matched=1 partial_rejected=3 host=%d/3\n", cJSON_GetArraySize(rows));
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")) &&
           cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "absence_is_evidence")) &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
    assert(cJSON_GetArraySize(rows) == 3);
    for (int j = 0; j < 3; ++j) {
      const cJSON *row = cJSON_GetArrayItem(rows, j);
      snprintf(id, sizeof(id), "dns-%d", j);
      snprintf(query, sizeof(query), "%s.test", id);
      assert(!strcmp(fixture_string(row, "source_event_id"), id) && !strcmp(fixture_string(row, "dns_query"), query));
    }
    cJSON_Delete(body);
    assert(!remove(destination));
  }
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
  assert(!test_env("EDR_ORDINARY_HISTORY", ""));
}
