/* T18. Only run inside the isolated CTest directory. Exercise the real cache
 * writer and both existing signed consumers with independent synthetic IDs. */
#define HISTORY_NS INT64_C(1000000000)
#define HISTORY_BIRTH UINT64_C(133700000000000001)

static int64_t history_stamp(int64_t t, unsigned i) {
  const int seconds_before[] = {240, 120, 60, 39};
  return t - (seconds_before[i / 10] - (int)(i % 10)) * HISTORY_NS;
}

static void history_actor(EdrBehaviorRecord *r, int64_t when, unsigned i) {
  edr_behavior_record_init(r);
  strcpy(r->tenant_id, "t");
  strcpy(r->endpoint_id, "ep");
  snprintf(r->event_id, sizeof(r->event_id), "history-%03u", i);
  r->pid = 42;
  r->process_start_key = UINT64_MAX;
  r->process_creation_filetime_100ns = HISTORY_BIRTH;
  r->event_time_ns = when;
  r->priority = 1;
  r->type = EDR_EVENT_NET_CONNECT;
  strcpy(r->net_dst, "192.0.2.74");
  r->net_dport = 51000u + i;
  assert(!edr_local_evidence_cache_is_candidate(r));
}

static void history_trigger(EdrBehaviorRecord *r, int64_t t) {
  history_actor(r, t, 0);
  strcpy(r->event_id, "e");
  r->type = EDR_EVENT_FILE_WRITE;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  r->file_actor_generation_validated = 1;
  strcpy(r->file_path, "C:/synthetic/window-source.exe");
  strcpy(r->detection_context, "{\"severity\":\"P0\"}");
  assert(edr_local_evidence_cache_record_alert_context(r, NULL) == 0);
  edr_local_evidence_cache_record_behavior(r);
}

static unsigned history_wire_sequence;
static char *history_test_wire(EVP_PKEY *key, const char *command, const char *request,
                               int64_t issued_ms, unsigned deadline_ms, char id[41]) {
  char issued[32];
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = issued_ms;
  meta.deadline_ms = deadline_ms;
  assert(snprintf(id, 41, "history-%032x", ++history_wire_sequence) == 40);
  snprintf(issued, sizeof(issued), "%lld", (long long)issued_ms);
  sign_named_command(key, id, command, request, &meta);
  const char *sig = strrchr(meta.idempotency_key, '|');
  cJSON *env = cJSON_CreateObject();
  assert(sig && env && cJSON_AddStringToObject(env, "command_id", id) &&
         cJSON_AddStringToObject(env, "issued_ms", issued) &&
         cJSON_AddNumberToObject(env, "deadline_ms", meta.deadline_ms) &&
         cJSON_AddStringToObject(env, "payload", request) && cJSON_AddStringToObject(env, "signature", sig + 1));
  char *wire = cJSON_PrintUnformatted(env);
  cJSON_Delete(env);
  assert(wire);
  return wire;
}

/* Separately sign each scope, including rejected requests. Every successful
 * one consumes a new private receipt and deletes only its own fixture file. */
static cJSON *history_signed_actor(EVP_PKEY *key, const EdrConfig *cfg, const char *path,
                                    uint32_t pid, uint64_t start, uint64_t birth,
                                    int64_t from, int64_t until, unsigned limit,
                                    unsigned max_bytes, int expect_ok) {
  char request[640], id[41], destination[1200], result[8448];
  int size = snprintf(request, sizeof(request),
      "{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"pid\":%u,"
      "\"process_start_key\":\"%llu\",\"process_creation_filetime_100ns\":\"%llu\","
      "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":%u,\"max_bytes\":%u}",
      (unsigned)pid, (unsigned long long)start, (unsigned long long)birth,
      (long long)from, (long long)until, limit, max_bytes);
  assert(size > 0 && (size_t)size < sizeof(request));
  char *wire = history_test_wire(key, ORDINARY_HISTORY_COMMAND, request,
                                 history_pilot_now_ms(), 60000, id);
  int rc = ordinary_history_grant_consume(cfg, path, wire);
  cJSON_free(wire);
  assert((rc == 0) == expect_ok);
  size = snprintf(destination, sizeof(destination), "%s%s", path, ORDINARY_HISTORY_RECEIPT);
  assert(size > 0 && (size_t)size < sizeof(destination));
  if (!expect_ok) {
    assert(fopen(destination, "rb") == NULL);
    return NULL;
  }
  cJSON *body = fixture_object(destination, result, sizeof(result));
  assert(!strcmp(fixture_string(body, "command_id"), id));
  cJSON *receipt = cJSON_DetachItemFromObjectCaseSensitive(body, "receipt");
  cJSON_Delete(body);
  assert(receipt && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "absence_is_evidence")));
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
  char *detail = cJSON_PrintUnformatted(receipt);
  assert(detail && strlen(detail) <= max_bytes);
  cJSON_free(detail);
  assert(remove(destination) == 0);
  return receipt;
}

static cJSON *history_signed_budget(EVP_PKEY *key, const EdrConfig *cfg, const char *path,
                                    int64_t from, int64_t until, unsigned limit,
                                    unsigned max_bytes, int expect_ok) {
  return history_signed_actor(key, cfg, path, 42, UINT64_MAX, HISTORY_BIRTH,
                              from, until, limit, max_bytes, expect_ok);
}

static cJSON *history_signed(EVP_PKEY *key, const EdrConfig *cfg, const char *path,
                             int64_t from, int64_t until, unsigned limit, int expect_ok) {
  return history_signed_budget(key, cfg, path, from, until, limit, 8192u, expect_ok);
}

static cJSON *history_alert_window(EVP_PKEY *key, int64_t t, unsigned budget,
                                   int paged, unsigned seconds) {
  char request_id[80], task_id[53];
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = history_pilot_now_ms();
  meta.deadline_ms = 60000;
  make_request(t);
  if (budget != 8192 || paged) {
    cJSON *q = cJSON_Parse(payload);
    assert(q && cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(q, "max_bytes"), budget) == budget);
    if (paged) {
      cJSON *page = cJSON_AddObjectToObject(q, "pre_page");
      assert(cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(q, "kind"), "registry"));
      assert(page && cJSON_AddNumberToObject(page, "start_slot", 0) &&
             cJSON_AddStringToObject(page, "snapshot_sha256", "") &&
             cJSON_AddStringToObject(page, "previous_task_id", "") &&
             cJSON_AddStringToObject(page, "previous_result_sha256", ""));
    }
    char *wire = cJSON_PrintUnformatted(q);
    assert(wire && strlen(wire) < sizeof(payload));
    strcpy(payload, wire);
    cJSON_free(wire);
    cJSON_Delete(q);
  }
  make_investigation_ids(meta.issued_at_unix_ms, request_id, task_id);
  sign_command(key, task_id, &meta);
  assert(edr_command_cancel_begin(task_id));
  assert(edr_command_receive_envelope(task_id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  replay_held_command(task_id, &meta);
  EdrCommandStateRecord *state = calloc(1, sizeof(*state));
  assert(state && edr_command_state_begin(task_id, type, &meta, NULL, state) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(state->execution_status == 1 && state->exit_code == 0);
  cJSON *answer = cJSON_Parse(state->detail);
  free(state);
  assert(answer && !strcmp(fixture_string(answer, "coverage"), "retained_window"));
  const cJSON *scope = cJSON_GetObjectItemCaseSensitive(answer, "scope");
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(scope, "limit")) == 50);
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(scope, "max_bytes")) == budget);
  assert(strtoll(fixture_string(scope, "from_ns"), NULL, 10) == t - 120 * HISTORY_NS);
  assert(strtoll(fixture_string(scope, "until_ns"), NULL, 10) == t + 120 * HISTORY_NS);
  assert(strtoll(fixture_string(answer, "window_from_ns"), NULL, 10) == t - seconds * HISTORY_NS);
  assert(strtoll(fixture_string(answer, "window_until_ns"), NULL, 10) == t + seconds * HISTORY_NS);
  return answer;
}

static cJSON *history_alert_answer(EVP_PKEY *key, int64_t t, unsigned budget, int paged) {
  return history_alert_window(key, t, budget, paged, 60);
}

/* Same 40 facts: 60 s must return indices 20..39, 120 s returns 10..39. */
static cJSON *history_alert_scope(EVP_PKEY *key, int64_t t, unsigned seconds) {
  unsigned first = seconds == 60 ? 20 : 10;
  cJSON *answer = history_alert_window(key, t, 8192, 0, seconds);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  uint64_t mask = 0;
  cJSON_ArrayForEach(row, rows) {
    unsigned i = (unsigned)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "remote_port")) - 51000u;
    assert(i >= first && i < 40 && !(mask & (UINT64_C(1) << i)));
    assert(!strcmp(fixture_string(row, "phase"), "pre"));
    assert(strtoll(fixture_string(row, "event_time_ns"), NULL, 10) == history_stamp(t, i));
    mask |= UINT64_C(1) << i;
  }
  assert(cJSON_GetArraySize(rows) == (int)(40 - first));
  printf("T17 owner=%us signed=120s indices=%u..39 rows=%d/40\n", seconds, first, cJSON_GetArraySize(rows));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  cJSON *scope = cJSON_DetachItemFromObjectCaseSensitive(answer, "scope");
  cJSON_Delete(answer);
  return scope;
}

static void history_witness(int64_t t) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  const char *sql =
      "SELECT source_event_id,process_start_key,process_creation_filetime_100ns,first_ns "
      "FROM ordinary_events WHERE tenant_id='t' AND endpoint_id='ep' AND pid=42 "
      "AND first_ns BETWEEN ?1 AND ?2 ORDER BY first_ns,host_seq";
  assert(sqlite3_open_v2("history-on.db.ordinary-history", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 1, history_stamp(t, 0)) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 2, history_stamp(t, 39)) == SQLITE_OK);
  for (unsigned i = 0; i <= 40; ++i) {
    char id[24];
    snprintf(id, sizeof(id), "history-%03u", i < 40 ? i : 900);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(!strcmp((const char *)sqlite3_column_text(st, 0), id));
    assert(strtoull((const char *)sqlite3_column_text(st, 1), NULL, 10) == UINT64_MAX - (i == 40));
    assert(strtoull((const char *)sqlite3_column_text(st, 2), NULL, 10) == HISTORY_BIRTH + (i == 40));
    assert(sqlite3_column_int64(st, 3) == history_stamp(t, i < 40 ? i : 39));
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  assert(sqlite3_reset(st) == SQLITE_OK);
  const int64_t tie = t - 270 * HISTORY_NS;
  assert(sqlite3_bind_int64(st, 1, tie) == SQLITE_OK && sqlite3_bind_int64(st, 2, tie) == SQLITE_OK);
  for (unsigned i = 0; i < 40; ++i) {
    char id[24];
    snprintf(id, sizeof(id), "history-%03u", i + 100);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(!strcmp((const char *)sqlite3_column_text(st, 0), id));
    assert(strtoull((const char *)sqlite3_column_text(st, 1), NULL, 10) == UINT64_MAX);
    assert(strtoull((const char *)sqlite3_column_text(st, 2), NULL, 10) == HISTORY_BIRTH);
    assert(sqlite3_column_int64(st, 3) == tie);
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}

/* Independent test oracle. The strict local reader must still fail on 40.
 * Find the largest legal prefix for this fixture and compare all fields. */
static unsigned history_budget_prefix(EVP_PKEY *key, const EdrConfig *cfg, const char *path,
                                      int64_t from, int64_t until) {
  char out[8193];
  assert(edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, from, until, 40, out, sizeof(out)) ==
      EDR_PARENT_CONTEXT_ERROR_BUDGET && !out[0]);
  unsigned fits = 0, fails = 40;
  while (fails - fits > 1) {
    unsigned limit = (fits + fails) / 2;
    int rc = edr_local_evidence_cache_query_ordinary_history_json(
        "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, from, until, limit, out, sizeof(out));
    if (!rc) fits = limit;
    else {
      assert(rc == EDR_PARENT_CONTEXT_ERROR_BUDGET && !out[0]);
      fails = limit;
    }
  }
  assert(fits > 1 && fits < 40);
  assert(!edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, from, until, fits, out, sizeof(out)));
  cJSON *expected = cJSON_Parse(out);
  assert(expected && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(expected, "output_truncated")));
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(expected, "rows")) == (int)fits);
  for (unsigned trial = 0; trial < 3; ++trial) {
    cJSON *answer = history_signed(key, cfg, path, from, until, trial < 2 ? 40 : fails, 1);
    assert(cJSON_Compare(answer, expected, 1));
    cJSON_Delete(answer);
  }
  unsigned exact = (unsigned)strlen(out);
  cJSON *answer = history_signed_budget(key, cfg, path, from, until, 40, exact, 1);
  assert(cJSON_Compare(answer, expected, 1));
  cJSON_Delete(answer);
  cJSON_Delete(expected);
  answer = history_signed_budget(key, cfg, path, from, until, 40, exact - 1, 1);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")) == (int)fits - 1);
  cJSON_Delete(answer);
  return fits;
}

static void history_readback(EVP_PKEY *key, const EdrConfig *cfg, const char *path, int64_t t) {
  char out[8193];
  int64_t from = history_stamp(t, 0), until = history_stamp(t, 39);
  assert(edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, 0, 0, from, until, 40, out, sizeof(out)) == EDR_PARENT_CONTEXT_ERROR_INVALID);
  unsigned fits = history_budget_prefix(key, cfg, path, from, until);
  /* A complete receipt one byte over budget cannot become a truthful
   * truncated receipt just by changing false to true. */
  int64_t cut = history_stamp(t, 19);
  assert(!edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, from, cut, 20, out, sizeof(out)));
  cJSON *shorter = history_signed_budget(key, cfg, path, from, cut, 20, (unsigned)strlen(out) - 1, 1);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(shorter, "output_truncated")));
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(shorter, "rows")) == 19);
  cJSON_Delete(shorter);
  uint64_t previous_seq = 0;
  for (unsigned start = 0; start < 40; start += 20) {
    cJSON *receipt = history_signed(key, cfg, path, history_stamp(t, start),
                                    history_stamp(t, start + 19), 20, 1);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
    assert(cJSON_GetArraySize(rows) == 20);
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
    for (unsigned i = start; i < start + 20; ++i) {
      const cJSON *row = cJSON_GetArrayItem(rows, (int)(i - start));
      char id[24];
      snprintf(id, sizeof(id), "history-%03u", i);
      assert(!strcmp(fixture_string(row,"source_event_id"), id));
      assert(strtoll(fixture_string(row,"first_ns"), NULL, 10) == history_stamp(t, i));
      assert(strtoll(fixture_string(row,"last_ns"), NULL, 10) == history_stamp(t, i));
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row,"net_dport")) == 51000 + i);
      uint64_t seq = strtoull(fixture_string(row,"host_seq"), NULL, 10);
      assert(seq > previous_seq);
      previous_seq = seq;
    }
    cJSON_Delete(receipt);
  }
  printf("T18 target=40 signed_alert=20/40 signed_history_1x40=%u/40 truncated=1 "
         "signed_history_2x20=40/40 wrong_generation=0\n", fits);
}

/* The signed scope has integer-nanosecond endpoints but no (first_ns,
 * host_seq) continuation. Check ties separately from interval overlap. */
static void history_boundaries_write(EdrBehaviorRecord *r, int64_t t) {
  for (unsigned i = 0; i < 40; ++i) {
    history_actor(r, t - 270 * HISTORY_NS, 100 + i);
    edr_local_evidence_cache_record_behavior(r);
  }
  history_actor(r, t - 260 * HISTORY_NS - INT64_C(250000000), 201);
  r->priority = 2;
  r->type = EDR_EVENT_FILE_WRITE;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  r->file_key = 0xabc111ULL;
  strcpy(r->file_path, "C:/Work/doc.txt");
  edr_local_evidence_cache_record_behavior(r);
  strcpy(r->event_id, "history-202");
  r->event_time_ns += INT64_C(250000000);
  edr_local_evidence_cache_record_behavior(r);
}

static void history_boundaries_read(EVP_PKEY *key, const EdrConfig *cfg, const char *path, int64_t t) {
  const int64_t tie = t - 270 * HISTORY_NS, end = t - 260 * HISTORY_NS;
  unsigned fits = history_budget_prefix(key, cfg, path, tie, tie);
  uint64_t first_seq = 0;
  for (int retry = 0; retry < 2; ++retry) {
    cJSON *answer = history_signed(key, cfg, path, tie, tie, fits, 1);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows");
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
    assert(cJSON_GetArraySize(rows) == (int)fits);
    uint64_t previous = 0;
    for (unsigned i = 0; i < fits; ++i) {
      const cJSON *row = cJSON_GetArrayItem(rows, (int)i);
      uint64_t seq = strtoull(fixture_string(row, "host_seq"), NULL, 10);
      char id[24];
      snprintf(id, sizeof(id), "history-%03u", 100 + i);
      assert(!strcmp(fixture_string(row, "source_event_id"), id));
      assert(strtoll(fixture_string(row, "first_ns"), NULL, 10) == tie && seq > previous);
      if (!retry && !i) first_seq = seq;
      if (!i) assert(first_seq == seq);
      previous = seq;
    }
    cJSON_Delete(answer);
  }
  cJSON *answer = history_signed(key, cfg, path, tie + 1, tie + HISTORY_NS, 16, 1);
  assert(!cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")));
  cJSON_Delete(answer);
  for (int i = 0; i < 2; ++i) {
    answer = history_signed(key, cfg, path, end + i, end + i, 16, 1);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows");
    assert(cJSON_GetArraySize(rows) == 1 - i);
    if (!i) {
      const cJSON *row = rows->child;
      assert(!strcmp(fixture_string(row, "source_event_id"), "history-201"));
      assert(strtoll(fixture_string(row, "first_ns"), NULL, 10) == end - INT64_C(250000000));
      assert(strtoll(fixture_string(row, "last_ns"), NULL, 10) == end);
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count")) == 2);
    }
    cJSON_Delete(answer);
  }
  /* A damaged row beyond the fitting prefix must still reject the grant.
   * This database belongs only to the isolated 40-row fixture. */
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2("history-on.db.ordinary-history", &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, "UPDATE ordinary_events SET cmdline=hex(zeroblob(300)) "
                           "WHERE source_event_id='history-100'", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_changes(db) == 1);
  history_signed_budget(key, cfg, path, tie, tie, 40, 512, 0);
  answer = history_signed(key, cfg, path, tie, tie, 40, 1);
  const cJSON *prefix = cJSON_GetObjectItemCaseSensitive(answer, "rows");
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  assert(cJSON_GetArraySize(prefix) > 0 && cJSON_GetArraySize(prefix) < (int)fits);
  assert(strlen(fixture_string(prefix->child, "cmdline")) == 600);
  cJSON_Delete(answer);
  assert(sqlite3_exec(db, "UPDATE ordinary_events SET cmdline='enc:v1:invalid' "
                           "WHERE source_event_id='history-139'", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_changes(db) == 1 && sqlite3_close(db) == SQLITE_OK);
  history_signed(key, cfg, path, tie, tie, 40, 0);
  printf("T18 ties=40 budget=8192 largest_prefix=%u strict_rejected=%u repeat=same_prefix "
         "next_ns=0 overlap=closed_interval first_id_only=1 first_oversize=reject integrity=reject\n", fits, fits + 1);
}

static int history_has_gap(const cJSON *answer, const char *gap) {
  const cJSON *item;
  cJSON_ArrayForEach(item, cJSON_GetObjectItemCaseSensitive(answer, "gap_reasons"))
    if (!strcmp(cJSON_GetStringValue(item), gap)) return 1;
  return 0;
}

/* Only the oldest input and the last five are related in the budget pair.
 * Change the oldest tenant for a control with the exact same retained rows. */
static void history_capacity(EdrBehaviorRecord *r, int64_t t, EVP_PKEY *key) {
  enum { CONTROL, BUDGET, COUNT, MIX, KEY, BIRTH, NO_ID, TENANT, ENDPOINT, NO_EP, EARLY, LATE,
         FIRST_NS, LAST_NS, FORGOTTEN, WRONG_PID, NO_TENANT, TRUNCATED, LEGACY_BOTH };
  const struct { int mode, total, observed, evicted; } cases[] = {
    {TRUNCATED, 257, 33, 0}, {LEGACY_BOTH, 257, 33, 1},
    {CONTROL, 257, 5, 0}, {BUDGET, 257, 5, 1},
    {COUNT, 31, 31, 0}, {COUNT, 32, 32, 0}, {COUNT, 33, 33, 0}, {COUNT, 40, 40, 0},
    {MIX, 255, 1, 0}, {MIX, 256, 1, 0}, {MIX, 257, 0, 1},
    {KEY, 257, 0, 0}, {BIRTH, 257, 0, 0}, {NO_ID, 257, 0, 0},
    {TENANT, 257, 0, 0}, {ENDPOINT, 257, 0, 0}, {NO_EP, 257, 0, 0},
    {EARLY, 257, 0, 0}, {LATE, 257, 0, 0}, {FIRST_NS, 257, 0, 1}, {LAST_NS, 257, 0, 1},
    {FORGOTTEN, 289, 0, 0}, {WRONG_PID, 257, 0, 0}, {NO_TENANT, 257, 0, 0}
  };
  unsigned budget = 8192;
  assert(test_env("EDR_ORDINARY_HISTORY", "") == 0);
  for (unsigned n = 0; n < sizeof(cases) / sizeof(cases[0]); ++n) {
    int total = cases[n].total, mode = cases[n].mode, observed = cases[n].observed;
    int retained = observed > 32 ? 32 : observed;
    int overlap = mode == TRUNCATED || mode == LEGACY_BOTH;
    char path[64];
    snprintf(path, sizeof(path), "capacity-%u.db", n);
    assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
    for (int i = 0; i < total; ++i) {
      history_actor(r, t - HISTORY_NS + i, (unsigned)i);
      if (!i) {
        if (mode == WRONG_PID) ++r->pid;
        if (mode == NO_TENANT) r->tenant_id[0] = 0;
        if (mode == KEY) --r->process_start_key;
        if (mode == BIRTH) ++r->process_creation_filetime_100ns;
        if (mode == NO_ID) r->process_start_key = r->process_creation_filetime_100ns = 0;
        if (mode == TENANT || mode == CONTROL) strcpy(r->tenant_id, "other");
        if (mode == ENDPOINT) strcpy(r->endpoint_id, "other");
        if (mode == NO_EP) r->endpoint_id[0] = 0;
        if (mode == FIRST_NS || mode == EARLY) r->event_time_ns = t - 60 * HISTORY_NS - (mode == EARLY);
        if (mode == LAST_NS || mode == LATE) r->event_time_ns = t + (mode == LATE);
      } else if (mode != COUNT && !(overlap && i >= total - 33) &&
                 !((mode == CONTROL || mode == BUDGET) && i >= total - 5)) {
        r->pid = 89;
        r->process_start_key = 89;
        r->process_creation_filetime_100ns = HISTORY_BIRTH + 89;
      }
      edr_local_evidence_cache_record_behavior(r);
    }
    history_trigger(r, t);
    edr_local_evidence_cache_close();
    if (mode == LEGACY_BOTH) {
      /* Recreate an 80125b52 TEXT owner with both flags already frozen. */
      sqlite3 *legacy = NULL;
      assert(sqlite3_open_v2(path, &legacy, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
      assert(sqlite3_exec(legacy, "UPDATE artifacts SET manifest_json="
          "json_set(manifest_json,'$.pre_subject_evicted',json('true')) "
          "WHERE artifact_type='p0_context_bundle' AND json_extract(manifest_json,'$.context_truncated')=1",
          NULL, NULL, NULL) == SQLITE_OK);
      assert(sqlite3_changes(legacy) == 1 && sqlite3_close(legacy) == SQLITE_OK);
    }
    assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
    cJSON *answer = history_alert_answer(key, t, 8192, 0);
    assert(history_has_gap(answer, "unknown"));
    assert(history_has_gap(answer, "pre_window_truncated") == (observed > 32 || cases[n].evicted));
    if (mode == CONTROL || mode == BUDGET) {
      char *wire = cJSON_PrintUnformatted(answer);
      assert(wire);
      unsigned full = (unsigned)strlen(wire);
      if (mode == CONTROL) budget = full;
      cJSON_free(wire);
      cJSON_Delete(answer);
      answer = history_alert_answer(key, t, budget, 0);
      printf("T18 budget=%u rows=%d gap=%d truncated=%d\n", budget,
              cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")),
              history_has_gap(answer, "pre_window_truncated"),
              cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
      assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")) == retained);
      assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
      assert(history_has_gap(answer, "unknown") && !history_has_gap(answer, "pre_window_truncated"));
      if (mode == BUDGET) {
        assert(full > budget);
        for (unsigned limit = full - 1; limit <= full; ++limit) {
          cJSON_Delete(answer);
          answer = history_alert_answer(key, t, limit, 0);
          assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")) == retained);
          assert(history_has_gap(answer, "unknown") &&
                 history_has_gap(answer, "pre_window_truncated") == (limit == full));
        }
      }
    }
    if (mode == CONTROL || mode == BUDGET || overlap) {
      cJSON_Delete(answer);
      /* Replay against the opposite live ring. The original owner and
       * registry paging snapshot must not gain or lose a witness. */
      cJSON *before = history_alert_answer(key, t, 8192, 1);
      if (mode == CONTROL) {
        for (unsigned i = 0; i < 257; ++i) {
          history_actor(r, t - 10 * HISTORY_NS + i, 1000 + i);
          edr_local_evidence_cache_record_behavior(r);
        }
      }
      if (overlap) {
        strcpy(r->process_name, "replayed.exe");
        assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
      } else history_trigger(r, t);
      edr_local_evidence_cache_close();
      assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
      answer = history_alert_answer(key, t, 8192, 1);
      assert(!strcmp(fixture_string(before, "snapshot_sha256"), fixture_string(answer, "snapshot_sha256")));
      assert(history_has_gap(answer, "unknown") &&
             history_has_gap(answer, "pre_window_truncated") == (observed > 32 || cases[n].evicted));
      cJSON_Delete(before);
    }
    cJSON_Delete(answer);
    edr_local_evidence_cache_close();
    sqlite3 *db = NULL;
    sqlite3_stmt *st = NULL;
    const char *sql = "SELECT json_extract(manifest_json,'$.pre_context_count'),"
        "json_extract(manifest_json,'$.serialized_context_count'),"
        "json_extract(manifest_json,'$.omitted_context_count'),"
        "json_extract(manifest_json,'$.context_truncated'),"
        "json_type(manifest_json,'$.pre_subject_evicted'),json_extract(manifest_json,'$.process_name') "
        "FROM artifacts WHERE artifact_type='p0_context_bundle' AND json_extract(manifest_json,'$.source_event_id')='e'";
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
    printf("T18 mode=%d inputs=%d observed=%d retained=%d omitted=%d evicted=%d\n", mode, total,
           sqlite3_column_int(st, 0), sqlite3_column_int(st, 1), sqlite3_column_int(st, 2), cases[n].evicted);
    for (int col = 0; col < 4; ++col) assert(sqlite3_column_type(st, col) == SQLITE_INTEGER);
    assert(sqlite3_column_int(st, 0) == observed && sqlite3_column_int(st, 1) == retained);
    assert(sqlite3_column_int(st, 2) == observed - retained && sqlite3_column_int(st, 3) == (observed > 32));
    if (cases[n].evicted) assert(sqlite3_column_text(st, 4) && !strcmp((const char *)sqlite3_column_text(st, 4), "true"));
    else assert(sqlite3_column_type(st, 4) == SQLITE_NULL);
    if (overlap) assert(!strcmp((const char *)sqlite3_column_text(st, 5), "replayed.exe"));
    assert(sqlite3_step(st) == SQLITE_DONE);
    assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  }
}

/* T17. The two distinct facts at T0 arrive on opposite sides of the trigger.
 * With a 60 s owner expect indices [4,7] pre and [8,14] post. With 120 s
 * expect [1,7] pre and [8,17] post. All other indices and both recycled
 * controls must be absent under the identical signed +/-120 s scope. */
static void history_window_edges(EdrBehaviorRecord *r, int64_t t, EVP_PKEY *key, unsigned seconds) {
  const int64_t offsets[] = {
    -120 * HISTORY_NS - 1, -120 * HISTORY_NS, -120 * HISTORY_NS + 1,
     -60 * HISTORY_NS - 1,  -60 * HISTORY_NS,  -60 * HISTORY_NS + 1,
     -1, 0, 0, 1,
      45 * HISTORY_NS - 1,   45 * HISTORY_NS,   45 * HISTORY_NS + 1,
      60 * HISTORY_NS - 1,   60 * HISTORY_NS,   60 * HISTORY_NS + 1,
     120 * HISTORY_NS - 1,  120 * HISTORY_NS,  120 * HISTORY_NS + 1
  };
  const unsigned first = seconds == 60 ? 4 : 1, last = seconds == 60 ? 14 : 17;
  const char *path = seconds == 60 ? "edges-60.db" : "edges-120.db";
  assert(test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", seconds == 60 ? "60" : "120") == 0);
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  for (unsigned i = 0; i < sizeof(offsets) / sizeof(offsets[0]); ++i) {
    if (i == 8) history_trigger(r, t);
    history_actor(r, t + offsets[i], i);
    edr_local_evidence_cache_record_behavior(r);
    if (i == 6 || i == 11) {
      history_actor(r, t + offsets[i], 1000 + i);
      --r->process_start_key;
      ++r->process_creation_filetime_100ns;
      edr_local_evidence_cache_record_behavior(r);
    }
  }
  edr_local_evidence_cache_close();

  /* Read owner-linked facts independently, including the precise integer
   * event timestamp. These IDs must also appear in the signed response. */
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  char facts[sizeof(offsets) / sizeof(offsets[0])][65] = {{0}};
  const char *sql =
      "SELECT f.fact_id,json_extract(f.manifest_template_json,'$.event_time_ns'),"
      "json_extract(f.manifest_template_json,'$.remote_port') "
      "FROM context_facts f JOIN context_reference_projection x ON f.fact_id=x.fact_id "
      "JOIN artifacts a ON a.candidate_id=x.candidate_id AND a.artifact_type='p0_context_bundle' "
      "WHERE a.tenant_id='t' AND a.endpoint_id='ep' AND json_extract(a.manifest_json,'$.source_event_id')='e' "
      "AND json_extract(f.manifest_template_json,'$.type')=?1 ORDER BY 2";
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int(st, 1, EDR_EVENT_NET_CONNECT) == SQLITE_OK);
  for (unsigned i = 8; i <= last; ++i) {
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) == 64);
    assert(sqlite3_column_int64(st, 1) == t + offsets[i] && sqlite3_column_int(st, 2) == (int)i + 51000);
    memcpy(facts[i], sqlite3_column_text(st, 0), 64);
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  assert(test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", seconds == 60 ? "120" : "60") == 0);
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  cJSON *answer = history_alert_window(key, t, 8192, 0, seconds);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  unsigned seen = 0;
  cJSON_ArrayForEach(row, rows) {
    unsigned i = (unsigned)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "remote_port")) - 51000u;
    assert(i >= first && i <= last && !(seen & (1u << i)));
    assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "pid")) == 42);
    assert(!strcmp(fixture_string(row, "process_start_key"), "18446744073709551615"));
    assert(!strcmp(fixture_string(row, "process_creation_filetime_100ns"), "133700000000000001"));
    assert(strtoll(fixture_string(row, "event_time_ns"), NULL, 10) == t + offsets[i]);
    assert(!strcmp(fixture_string(row, "phase"), i < 8 ? "pre" : "post"));
    if (i >= 8) assert(!strcmp(fixture_string(row, "fact_id"), facts[i]));
    seen |= 1u << i;
  }
  assert(cJSON_GetArraySize(rows) == (int)(last - first + 1));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  assert(history_has_gap(answer, "unknown") && history_has_gap(answer, "window_interrupted"));
  printf("T17 edges=%us pre=%u post=%u linked_post=%u recycled=0 restart_gap=1\n",
         seconds, 8 - first, last - 7, last - 7);
  cJSON_Delete(answer);
  edr_local_evidence_cache_close();
}

#include "ordinary_history_page_trial.h"

static void test_ordinary_history_window(int page_trial) {
  EdrConfig cfg = {0};
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  char path[1024];
  assert(r);
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR", "command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  assert(test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "") == 0);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  for (int pass = 0; pass < 3; ++pass) {
    const int enabled = pass == 1;
    if (page_trial && !enabled) continue;
    const unsigned seconds = pass == 2 ? 120 : 60;
    const char *name = pass == 2 ? "history-wide.db" : enabled ? "history-on.db" : "history-off.db";
    assert(test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", seconds == 120 ? "120" : "") == 0);
#ifdef _WIN32
    DWORD n = GetFullPathNameA(name, (DWORD)sizeof(path), path, NULL);
    assert(n > 0 && n < sizeof(path));
#else
    assert(getcwd(path, sizeof(path)));
    size_t len = strlen(path);
    assert(snprintf(path + len, sizeof(path) - len, "/%s", name) == (int)strlen(name) + 1);
#endif
    assert(test_env("EDR_ORDINARY_HISTORY", enabled ? "1" : "") == 0);
    assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
    history_boundaries_write(r, t);
    for (unsigned i = 0; i < 40; ++i) {
      history_actor(r, history_stamp(t, i), i);
      edr_local_evidence_cache_record_behavior(r);
    }
    history_actor(r, t - 30 * HISTORY_NS, 900);
    r->process_start_key--;
    r->process_creation_filetime_100ns++;
    edr_local_evidence_cache_record_behavior(r);
    history_actor(r, t - 30 * HISTORY_NS, 901);
    r->process_start_key = r->process_creation_filetime_100ns = 0;
    edr_local_evidence_cache_record_behavior(r);
    history_trigger(r, t);
    edr_local_evidence_cache_close();
    if (enabled) history_witness(t);
    assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
    cJSON *scope = history_alert_scope(key, t, seconds);
    if (page_trial) {
      history_page_trial(key, &cfg, path, t, scope);
    } else if (enabled) {
      history_readback(key, &cfg, path, t);
      history_boundaries_read(key, &cfg, path, t);
    } else if (pass == 0) {
      history_signed(key, &cfg, path, history_stamp(t, 0), history_stamp(t, 19), 20, 0);
      assert(!fopen("history-off.db.ordinary-history", "rb"));
    }
    cJSON_Delete(scope);
    edr_local_evidence_cache_close();
  }
  if (!page_trial) {
    history_window_edges(r, t, key, 60);
    history_window_edges(r, t, key, 120);
    assert(test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "") == 0);
    history_capacity(r, t, key);
  }
  assert(edr_command_executor_shutdown_timeout(1000));
  free(r);
  EVP_PKEY_free(key);
  edr_command_bind_config(NULL);
}
