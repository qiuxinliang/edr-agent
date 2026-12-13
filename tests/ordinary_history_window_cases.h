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

/* Separately sign each scope, including rejected requests. Every successful
 * one consumes a new private receipt and deletes only its own fixture file. */
static cJSON *history_signed(EVP_PKEY *key, const EdrConfig *cfg, const char *path,
                             int64_t from, int64_t until, unsigned limit, int expect_ok) {
  static unsigned seq;
  char request[640], id[41], issued[32], destination[1200], result[8448];
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = history_pilot_now_ms();
  meta.deadline_ms = 60000;
  assert(snprintf(id, sizeof(id), "history-%032x", ++seq) == 40);
  snprintf(issued, sizeof(issued), "%lld", (long long)meta.issued_at_unix_ms);
  int size = snprintf(request, sizeof(request),
      "{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"pid\":42,"
      "\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"133700000000000001\","
      "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":%u,\"max_bytes\":8192}",
      (long long)from, (long long)until, limit);
  assert(size > 0 && (size_t)size < sizeof(request));
  sign_named_command(key, id, ORDINARY_HISTORY_COMMAND, request, &meta);
  const char *sig = strrchr(meta.idempotency_key, '|');
  cJSON *env = cJSON_CreateObject();
  assert(sig && env && cJSON_AddStringToObject(env, "command_id", id) &&
         cJSON_AddStringToObject(env, "issued_ms", issued) &&
         cJSON_AddNumberToObject(env, "deadline_ms", meta.deadline_ms) &&
         cJSON_AddStringToObject(env, "payload", request) && cJSON_AddStringToObject(env, "signature", sig + 1));
  char *wire = cJSON_PrintUnformatted(env);
  cJSON_Delete(env);
  assert(wire);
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
  assert(remove(destination) == 0);
  return receipt;
}

static void history_alert_scope(EVP_PKEY *key, int64_t t) {
  char request_id[80], task_id[53];
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = history_pilot_now_ms();
  meta.deadline_ms = 60000;
  make_request(t);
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
  assert(strtoll(fixture_string(scope, "from_ns"), NULL, 10) == t - 120 * HISTORY_NS);
  assert(strtoll(fixture_string(scope, "until_ns"), NULL, 10) == t + 120 * HISTORY_NS);
  assert(strtoll(fixture_string(answer, "window_from_ns"), NULL, 10) == t - 60 * HISTORY_NS);
  assert(strtoll(fixture_string(answer, "window_until_ns"), NULL, 10) == t + 60 * HISTORY_NS);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  uint64_t mask = 0;
  cJSON_ArrayForEach(row, rows) {
    unsigned i = (unsigned)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "remote_port")) - 51000u;
    assert(i >= 20 && i < 40 && !(mask & (UINT64_C(1) << i)));
    assert(!strcmp(fixture_string(row, "phase"), "pre"));
    assert(strtoll(fixture_string(row, "event_time_ns"), NULL, 10) == history_stamp(t, i));
    mask |= UINT64_C(1) << i;
  }
  assert(cJSON_GetArraySize(rows) == 20);
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  cJSON_Delete(answer);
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
  assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}

static void history_readback(EVP_PKEY *key, const EdrConfig *cfg, const char *path, int64_t t) {
  char out[8193];
  int64_t from = history_stamp(t, 0), until = history_stamp(t, 39);
  assert(edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, 0, 0, from, until, 40, out, sizeof(out)) == EDR_PARENT_CONTEXT_ERROR_INVALID);
  assert(edr_local_evidence_cache_query_ordinary_history_json(
      "t", "ep", 42, UINT64_MAX, HISTORY_BIRTH, from, until, 40, out, sizeof(out)) ==
      EDR_PARENT_CONTEXT_ERROR_BUDGET && !out[0]);
  history_signed(key, cfg, path, from, until, 40, 0);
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
  printf("T18 target=40 signed_alert=20/40 signed_history_1x40=budget signed_history_2x20=40/40 wrong_generation=0\n");
}

static void test_ordinary_history_window(void) {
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
  for (int enabled = 0; enabled < 2; ++enabled) {
    const char *name = enabled ? "history-on.db" : "history-off.db";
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
    history_alert_scope(key, t);
    if (enabled) {
      history_readback(key, &cfg, path, t);
    } else {
      history_signed(key, &cfg, path, history_stamp(t, 0), history_stamp(t, 19), 20, 0);
      assert(!fopen("history-off.db.ordinary-history", "rb"));
    }
    edr_local_evidence_cache_close();
  }
  free(r);
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_command_bind_config(NULL);
}
