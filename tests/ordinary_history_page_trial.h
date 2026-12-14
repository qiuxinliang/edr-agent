/* P07/T18 feasibility only. This domain exists in the isolated signed replay
 * fixture. A separate ordinary-history grant covers the tie at T-270, never
 * the alert's +/-120 s authorization. No live command or v1 extension.
 * This two-page experiment keeps its grant chain in this process only.
 * The digest covers projected rows, including their event timestamps. */
#define TRIAL_COMMAND "test_ordinary_page"
#define TRIAL_RECEIPT ".page-trial.json"
#define TRIAL_DB "history-on.db.ordinary-history"

typedef struct {
  cJSON *grant;
  cJSON *expected_after;
  int64_t expires;
  unsigned pages;
} PageTrial;

enum { PAGE_OK, PAGE_AUTH, PAGE_REPLAY, PAGE_SCOPE, PAGE_LINK, PAGE_EXPIRY, PAGE_DATA };

static void trial_hash_end(EdrSha256Ctx *hash, char out[65]) {
  unsigned char raw[32];
  edr_sha256_final(hash, raw);
  for (int i = 0; i < 32; ++i) snprintf(out + 2*i, 3, "%02x", (unsigned)raw[i]);
}

/* Only synthetic, plain network facts. Never select protected fields for
 * output. Each transaction streams a bounded snapshot and then seeks a
 * fresh page using both ordering columns. No whole-result buffer or offset. */
static int trial_read_page(const EdrOrdinaryHistoryGrantScope *q, const cJSON *after,
                           cJSON *rows, char snapshot[65]) {
  const char *sql =
      "SELECT first_ns,host_seq,CASE WHEN event_type=?11 AND "
      "length(cmdline)+length(reg_key)+length(task_path)=0 THEN json_object("
      "'host_seq',CAST(host_seq AS TEXT),'type',event_type,'source_event_id',source_event_id,"
      "'first_ns',CAST(first_ns AS TEXT),'last_ns',CAST(last_ns AS TEXT),'count',coalesce_count,"
      "'path',path,'old_path',old_path,'cmdline','','net_dst',net_dst,'net_dport',net_dport,"
      "'dns_query',dns_query,'reg_key','','reg_op',reg_op,'task_path','','logon_id',logon_id) END "
      "FROM ordinary_events WHERE tenant_id=?1 AND endpoint_id=?2 AND pid=?3 "
      "AND process_start_key=?4 AND process_creation_filetime_100ns=?5 "
      "AND last_ns>=?6 AND first_ns<=?7 AND (first_ns,host_seq)>(?8,?9) "
      "ORDER BY first_ns,host_seq LIMIT ?10";
  uint64_t at = 0, seq = 0;
  if (after && (!window_decimal(after, "first_ns", INT64_MAX, &at) ||
                !window_decimal(after, "host_seq", INT64_MAX, &seq))) return 0;
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2(TRIAL_DB, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, "BEGIN", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  char key[32], birth[32];
  snprintf(key, sizeof(key), "%llu", (unsigned long long)q->process_start_key);
  snprintf(birth, sizeof(birth), "%llu", (unsigned long long)q->process_creation_filetime_100ns);
  assert(sqlite3_bind_text(st, 1, q->tenant_id, -1, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 2, q->endpoint_id, -1, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 3, q->pid) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 4, key, -1, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 5, birth, -1, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 6, q->from_ns) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 7, q->until_ns) == SQLITE_OK);
  assert(sqlite3_bind_int(st, 11, EDR_EVENT_NET_CONNECT) == SQLITE_OK);
  EdrSha256Ctx hash;
  edr_sha256_init(&hash);
  int ok = 0, steps[2], counts[2], sorts[2];
  for (int page = 0; page <= 1; ++page) {
    int64_t last_ns = page ? (int64_t)at : 0, last_seq = page ? (int64_t)seq : 0;
    assert(sqlite3_bind_int64(st, 8, last_ns) == SQLITE_OK);
    assert(sqlite3_bind_int64(st, 9, last_seq) == SQLITE_OK);
    assert(sqlite3_bind_int(st, 10, page ? 21 : (int)q->limit + 1) == SQLITE_OK);
    int rc, count = 0;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
      int64_t stamp = sqlite3_column_int64(st, 0), host = sqlite3_column_int64(st, 1);
      const unsigned char *json = sqlite3_column_text(st, 2);
      if (!json || stamp < last_ns || (stamp == last_ns && host <= last_seq)) goto done;
      last_ns = stamp;
      last_seq = host;
      ++count;
      if (!page) edr_sha256_update(&hash, json, (size_t)sqlite3_column_bytes(st, 2) + 1);
      else if (count <= 20) {
        cJSON *row = cJSON_Parse((const char *)json);
        assert(row && cJSON_AddItemToArray(rows, row));
      }
    }
    counts[page] = count;
    steps[page] = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_VM_STEP, 1);
    sorts[page] = sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 1);
    if (rc != SQLITE_DONE || count != (page ? (after ? 20 : 21) : 40)) goto done;
    if (!page) {
      trial_hash_end(&hash, snapshot);
      if (after && strcmp(fixture_string(after, "snapshot_sha256"), snapshot)) goto done;
      assert(sqlite3_reset(st) == SQLITE_OK);
    }
  }
  printf("P07 SQL page=%d snapshot_rows=%d seek_rows=%d vm_steps=%d+%d sorts=%d+%d\n",
         after ? 2 : 1, counts[0], counts[1], steps[0], steps[1], sorts[0], sorts[1]);
  ok = 1;
done:
  assert(sqlite3_finalize(st) == SQLITE_OK);
  assert(sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  return ok;
}

/* The next signature binds the exact receipt, not just the caller's cursor. */
static cJSON *trial_proof(const cJSON *receipt) {
  char digest[65];
  char *body = cJSON_PrintUnformatted(receipt);
  assert(body && !edr_sha256_hex((const uint8_t *)body, strlen(body), digest));
  cJSON_free(body);
  const cJSON *end = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(receipt, "rows"), 19);
  cJSON *proof = cJSON_CreateObject();
  assert(proof && cJSON_AddStringToObject(proof, "previous_sha256", digest) &&
         cJSON_AddStringToObject(proof, "previous_id", fixture_string(receipt, "id")) &&
         cJSON_AddStringToObject(proof, "grant_sha256", fixture_string(receipt, "grant_sha256")) &&
         cJSON_AddStringToObject(proof, "snapshot_sha256", fixture_string(receipt, "snapshot_sha256")) &&
         cJSON_AddStringToObject(proof, "first_ns", fixture_string(end, "first_ns")) &&
         cJSON_AddStringToObject(proof, "host_seq", fixture_string(end, "host_seq")));
  return proof;
}

static int trial_consume(PageTrial *s, const EdrConfig *cfg, const char *path, const char *wire) {
  char id[41], snapshot[65], grant_digest[65];
  EdrSoarCommandMeta meta = {0};
  EdrOrdinaryHistoryGrantScope q = {0};
  cJSON *request = history_pilot_authorize(wire, TRIAL_COMMAND, &meta, id);
  if (!request) return PAGE_AUTH;
  int replay = edr_command_state_replay_begin_policy(id, TRIAL_COMMAND, &meta, 0, NULL, NULL);
  if (replay != EDR_COMMAND_STATE_BEGIN_READY) {
    assert(replay == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
    cJSON_Delete(request);
    return PAGE_REPLAY;
  }
  int result = PAGE_SCOPE;
  const cJSON *grant = cJSON_GetObjectItemCaseSensitive(request, "grant");
  const cJSON *after = cJSON_GetObjectItemCaseSensitive(request, "after");
  cJSON *receipt = cJSON_CreateObject(), *rows = cJSON_AddArrayToObject(receipt, "rows");
  char *detail = NULL;
  int64_t expires = meta.issued_at_unix_ms + meta.deadline_ms;
  if (!cJSON_Compare(grant, s->grant, 1) ||
      !ordinary_history_grant_scope(cJSON_GetObjectItemCaseSensitive(grant, "scope"), cfg, &q) ||
      q.limit != 40 || !q.pid) goto done;
  result = PAGE_LINK;
  if (s->pages >= 2 || cJSON_GetArraySize(request) != 1 + (int)s->pages ||
      (s->pages ? !cJSON_Compare(after, s->expected_after, 1) : after != NULL)) goto done;
  result = PAGE_EXPIRY;
  if (s->pages && expires > s->expires) goto done;
  result = PAGE_DATA;
  if (!trial_read_page(&q, after, rows, snapshot)) goto done;
  if (after) strcpy(grant_digest, fixture_string(after, "grant_sha256"));
  else assert(!edr_sha256_hex((const uint8_t *)wire, strlen(wire), grant_digest));
  assert(cJSON_AddStringToObject(receipt, "id", id) &&
         cJSON_AddStringToObject(receipt, "grant_sha256", grant_digest) &&
         cJSON_AddStringToObject(receipt, "snapshot_sha256", snapshot) &&
         cJSON_AddFalseToObject(receipt, "absence_is_evidence") &&
         cJSON_AddBoolToObject(receipt, "more", !after));
  detail = cJSON_PrintUnformatted(receipt);
  if (!detail || strlen(detail) > q.max_bytes) goto done;
  result = PAGE_EXPIRY;
  int64_t now = history_pilot_now_ms();
  if (now < meta.issued_at_unix_ms || now >= expires) goto done;
  assert(!history_pilot_publish(path, TRIAL_RECEIPT, id, detail));
  if (!after) {
    s->expected_after = trial_proof(receipt);
    s->expires = expires;
  }
  ++s->pages;
  result = PAGE_OK;
done:
  assert(!edr_command_state_finish_once(id, TRIAL_COMMAND, &meta, result ? "failed" : "success",
                                       result ? 3 : 1, !!result, "", "", 0));
  cJSON_free(detail);
  cJSON_Delete(receipt);
  cJSON_Delete(request);
  return result;
}

static char *trial_sign(EVP_PKEY *key, const cJSON *request, int64_t issued, unsigned ttl) {
  char id[41];
  char *payload_text = cJSON_PrintUnformatted(request);
  char *wire = history_test_wire(key, TRIAL_COMMAND, payload_text, issued, ttl, id);
  cJSON_free(payload_text);
  return wire;
}

static void history_page_trial(EVP_PKEY *key, const EdrConfig *cfg, const char *path, int64_t t,
                               const cJSON *alert_scope) {
  const long long tie = (long long)(t - 270 * HISTORY_NS);
  char text[640], destination[1200], file[8448], expected_hash[65], initial_hash[65];
  snprintf(text, sizeof(text),
      "{\"grant\":{\"alert_id\":\"a\",\"source_event_id\":\"e\",\"source_time_ns\":\"%lld\","
      "\"scope\":{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"pid\":42,"
      "\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"133700000000000001\","
      "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":40,\"max_bytes\":8192}}}", (long long)t, tie, tie);
  cJSON *request = cJSON_Parse(text);
  PageTrial session = {.grant = cJSON_Duplicate(cJSON_GetObjectItemCaseSensitive(request, "grant"), 1)};
  /* Bind case and generation to an actual signed alert lookup. Only the
   * new, separately signed history grant authorizes the T-270 interval. */
  const char *binding[] = {"alert_id", "source_event_id", "source_time_ns", "tenant_id", "endpoint_id",
                           "pid", "process_start_key", "process_creation_filetime_100ns"};
  const cJSON *scope = cJSON_GetObjectItemCaseSensitive(session.grant, "scope");
  for (unsigned i = 0; i < sizeof(binding)/sizeof(binding[0]); ++i)
    assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(i < 3 ? session.grant : scope, binding[i]),
                         cJSON_GetObjectItemCaseSensitive(alert_scope, binding[i]), 1));
  int64_t issued = history_pilot_now_ms();
  char v1_id[41];
  char *v1 = history_test_wire(key, ORDINARY_HISTORY_COMMAND, text, issued, 45000, v1_id);
  assert(ordinary_history_grant_consume(cfg, path, v1) != 0);
  cJSON_free(v1);
  char *expired = trial_sign(key, request, issued - 65000, 45000);
  assert(trial_consume(&session, cfg, path, expired) == PAGE_AUTH);
  cJSON_free(expired);
  int n = snprintf(destination, sizeof(destination), "%s%s", path, TRIAL_RECEIPT);
  assert(n > 0 && (size_t)n < sizeof(destination));
  EdrSha256Ctx seen;
  edr_sha256_init(&seen);
  cJSON *control = NULL;
  int v1_rows = 0;
  uint64_t previous_seq = 0;
  size_t bytes[2];
  for (unsigned page = 0; page < 2; ++page) {
    char *wire = trial_sign(key, request, issued, 45000);
    if (!page) {
      assert(!edr_sha256_hex((const uint8_t *)wire, strlen(wire), initial_hash));
      assert(ordinary_history_grant_consume(cfg, path, wire) != 0);
      char *sig = strstr(wire, "\"signature\":\"");
      assert(sig);
      sig += strlen("\"signature\":\"");
      char original = *sig;
      *sig = original == 'A' ? 'B' : 'A';
      assert(trial_consume(&session, cfg, path, wire) == PAGE_AUTH);
      *sig = original;
    }
    assert(trial_consume(&session, cfg, path, wire) == PAGE_OK);
    cJSON *body = fixture_object(destination, file, sizeof(file));
    bytes[page] = strlen(file);
    assert(bytes[page] <= 8192 && !remove(destination));
    assert(trial_consume(&session, cfg, path, wire) == PAGE_REPLAY);
    cJSON_free(wire);
    const cJSON *receipt = cJSON_GetObjectItemCaseSensitive(body, "receipt");
    assert(!strcmp(fixture_string(body, "command_id"), fixture_string(receipt, "id")));
    assert(!strcmp(fixture_string(receipt, "grant_sha256"), initial_hash));
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "more")) == !page);
    if (!page) strcpy(expected_hash, fixture_string(receipt, "snapshot_sha256"));
    assert(!strcmp(fixture_string(receipt, "snapshot_sha256"), expected_hash));
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
    assert(cJSON_GetArraySize(rows) == 20);
    /* Independent bounded v1 projection oracle, never a page data source. */
    if (!page) {
      char prefix[8193];
      assert(!edr_local_evidence_cache_query_ordinary_history_receipt_json(
          "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, tie, tie, 40, prefix, sizeof(prefix)));
      control = cJSON_Parse(prefix);
      v1_rows = cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(control, "rows"));
      assert(v1_rows >= 20 && v1_rows < 40 &&
             cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(control, "output_truncated")));
    }
    for (unsigned i = 0; i < 20; ++i) {
      const cJSON *row = cJSON_GetArrayItem(rows, (int)i);
      uint64_t seq = strtoull(fixture_string(row, "host_seq"), NULL, 10);
      char event[32];
      snprintf(event, sizeof(event), "history-%03u", 100 + page * 20 + i);
      assert(cJSON_GetArraySize(row) == 16);
      assert(strtoll(fixture_string(row, "last_ns"), NULL, 10) == tie);
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count")) == 1);
      assert(!strcmp(fixture_string(row, "net_dst"), "192.0.2.74"));
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) == EDR_EVENT_NET_CONNECT);
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "net_dport")) == 51100 + page * 20 + i);
      int index = (int)(page * 20 + i);
      if (index < v1_rows)
        assert(cJSON_Compare(row, cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(control, "rows"), index), 1));
      assert(!strcmp(fixture_string(row, "source_event_id"), event));
      assert(seq > previous_seq && strtoll(fixture_string(row, "first_ns"), NULL, 10) == tie);
      previous_seq = seq;
      char *encoded = cJSON_PrintUnformatted(row);
      edr_sha256_update(&seen, (const uint8_t *)encoded, strlen(encoded) + 1);
      cJSON_free(encoded);
    }
    if (!page) assert(cJSON_AddItemToObject(request, "after", trial_proof(receipt)));
    cJSON_Delete(body);
    if (page) break;

    /* Freshly signed but conflicting authority or continuation. */
    const char *names[] = {"alert_id", "source_event_id", "source_time_ns", "from_ns", "process_start_key",
                           "process_creation_filetime_100ns", "previous_sha256", "previous_id",
                           "grant_sha256", "snapshot_sha256", "host_seq", "first_ns"};
    for (unsigned i = 0; i < sizeof(names)/sizeof(names[0]); ++i) {
      cJSON *bad = cJSON_Duplicate(request, 1);
      cJSON *group = cJSON_GetObjectItemCaseSensitive(bad, i < 6 ? "grant" : "after");
      if (i >= 3 && i < 6) group = cJSON_GetObjectItemCaseSensitive(group, "scope");
      char wider[32];
      snprintf(wider, sizeof(wider), "%lld", tie - 1);
      assert(cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(group, names[i]), i == 3 ? wider : "1"));
      wire = trial_sign(key, bad, issued, 45000);
      assert(trial_consume(&session, cfg, path, wire) == (i < 6 ? PAGE_SCOPE : PAGE_LINK));
      cJSON_free(wire);
      cJSON_Delete(bad);
    }
    wire = trial_sign(key, request, issued, 60000);
    assert(trial_consume(&session, cfg, path, wire) == PAGE_EXPIRY);
    cJSON_free(wire);
    /* Change an unseen row without changing its key. A fresh DB read must
     * reject this correctly signed continuation, then accept the restoration. */
    sqlite3 *db = NULL;
    assert(sqlite3_open_v2(TRIAL_DB, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
    assert(sqlite3_exec(db, "UPDATE ordinary_events SET net_dport=9 WHERE source_event_id='history-139'",
                        NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1);
    wire = trial_sign(key, request, issued, 45000);
    assert(trial_consume(&session, cfg, path, wire) == PAGE_DATA);
    cJSON_free(wire);
    assert(sqlite3_exec(db, "UPDATE ordinary_events SET net_dport=51139 WHERE source_event_id='history-139'",
                        NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1);
    assert(sqlite3_close(db) == SQLITE_OK && !fopen(destination, "rb"));
  }
  char actual_hash[65];
  trial_hash_end(&seen, actual_hash);
  assert(!strcmp(actual_hash, expected_hash));
  char *duplicate = trial_sign(key, request, issued, 45000);
  assert(trial_consume(&session, cfg, path, duplicate) == PAGE_LINK && !fopen(destination, "rb"));
  cJSON_free(duplicate);
  printf("P07 trial ties=40 pages=20+20 bytes=%zu,%zu v1_equal=%d fields=16 sha256=%s "
         "replay=reject scope=reject mutation=reject\n", bytes[0], bytes[1], v1_rows, actual_hash);
  cJSON_Delete(control);
  cJSON_Delete(session.expected_after);
  cJSON_Delete(session.grant);
  cJSON_Delete(request);
}
