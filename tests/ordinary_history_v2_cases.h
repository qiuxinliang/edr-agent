/* Production command replay in an isolated synthetic cache. Every page is
 * signed independently. No process-wide grant or test-only query path. */
#define HISTORY_V2_DB "signed-history.db"
#include "../src/collector/ps4104_reassembler.h"

static void history_v2_status(int open, int idle) {
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(status.ordinary_history_open == open && status.ordinary_history_idle == idle);
}

static void history_v2_replace(cJSON *object, const char *key, const char *text) {
  assert(cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(object, key), text));
}

static cJSON *history_v2_request(int64_t t, int64_t issued) {
  make_request(t);
  cJSON *request = cJSON_Parse(payload);
  char decimal[32];
  history_v2_replace(request, "kind", EDR_ORDINARY_HISTORY_COMMAND);
  snprintf(decimal, sizeof(decimal), "%lld", (long long)(t - 270 * HISTORY_NS));
  history_v2_replace(request, "from_ns", decimal);
  history_v2_replace(request, "until_ns", fixture_string(request, "source_time_ns"));
  assert(cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(request, "limit"), 200) == 200);
  snprintf(decimal, sizeof(decimal), "%lld", (long long)(issued + 300000));
  cJSON *cursor = cJSON_AddObjectToObject(request, "history_page");
  assert(cursor && cJSON_AddStringToObject(cursor, "expires_unix_ms", decimal) &&
         cJSON_AddNumberToObject(cursor, "consumed", 0) &&
         cJSON_AddStringToObject(cursor, "after_first_ns", "0") &&
         cJSON_AddStringToObject(cursor, "after_host_seq", "0") &&
         cJSON_AddStringToObject(cursor, "snapshot_sha256", "") &&
         cJSON_AddStringToObject(cursor, "previous_task_id", "") &&
         cJSON_AddStringToObject(cursor, "previous_result_sha256", ""));
  return request;
}

static cJSON *history_v2_run(EVP_PKEY *key, cJSON *request, int64_t issued, int expected,
                             int export_page, const char *base, EdrCommandStateRecord *record) {
  const char *name = EDR_ORDINARY_HISTORY_COMMAND;
  char request_id[80], task[53];
  fixture_investigation_ids(issued, fixture_string(request, "tenant_id"), fixture_string(request, "alert_id"),
                            request_id, task);
  const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  const char *parent = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(cursor, "previous_task_id"));
  if (!expected && parent && *parent) {
    /* The platform issues only one child per antecedent. Negative tests
     * deliberately use fresh IDs so durable replay cannot hide a bad scope. */
    char seed[sizeof(EDR_ORDINARY_HISTORY_COMMAND) + 52], digest[65];
    assert(strlen(parent) == 52);
    memcpy(seed, EDR_ORDINARY_HISTORY_COMMAND, sizeof(EDR_ORDINARY_HISTORY_COMMAND));
    memcpy(seed + sizeof(EDR_ORDINARY_HISTORY_COMMAND), parent, 52);
    assert(!edr_sha256_hex((const uint8_t *)seed, sizeof(seed), digest));
    assert(snprintf(task, sizeof(task), "lcq-%.48s", digest) == 52);
  }
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = issued;
  meta.deadline_ms = 60000;
  char *wire = cJSON_PrintUnformatted(request);
  assert(wire);
  sign_named_command(key, task, name, wire, &meta);
  assert(edr_command_cancel_begin(task));
  /* An oversized window or another endpoint is rejected before replay. */
  int accepted = edr_command_receive_envelope(task, name, (const uint8_t *)wire, strlen(wire), &meta);
  assert(accepted == (expected != 19));
  if (accepted) replay_held_command(task, &meta);
  assert(edr_command_state_begin(task, name, &meta, NULL, record) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  if (record->exit_code != expected || (record->execution_status == 1) != (expected == 0)) {
    fprintf(stderr, "history status=%d exit=%d expected=%d held=%d\n", record->execution_status,
            record->exit_code, expected, record->report_policy_held);
    assert(0);
  }
  assert(edr_command_receive_envelope(task, name, (const uint8_t *)wire, strlen(wire), &meta) == 0);
  assert(edr_command_state_count_inbox() == 0);
  cJSON *result = cJSON_Parse(record->detail);
  assert(result && !record->report_policy_held && record->report_pending);
  if (expected) {
    assert(!cJSON_HasObjectItem(result, "rows"));
  } else {
    assert(!strcmp(fixture_string(result, "schema"), "edr.ordinary-history.v2") &&
           cJSON_Compare(request, cJSON_GetObjectItemCaseSensitive(result, "scope"), 1) &&
           cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "absence_is_evidence")) &&
           record->result_authorization.expires_unix_ms == strtoll(fixture_string(cursor, "expires_unix_ms"), NULL, 10) &&
           strlen(record->detail) <= 8192);
    if (base) private_transport(base, record, &meta);
    if (export_page) {
      /* Optional cross-language fixture. Only synthetic command and receipt
       * bytes leave this process. The signing key is never written. */
      cJSON *o = cJSON_CreateObject();
      assert(o && cJSON_AddStringToObject(o, "task_id", task) && cJSON_AddStringToObject(o, "request_id", request_id) &&
             cJSON_AddNumberToObject(o, "issued_unix_ms", (double)issued) &&
             cJSON_AddNumberToObject(o, "deadline_ms", meta.deadline_ms) &&
             cJSON_AddStringToObject(o, "payload", wire) && cJSON_AddStringToObject(o, "detail", record->detail));
      char *json = cJSON_PrintUnformatted(o);
      char path[48];
      int n = snprintf(path, sizeof(path), "history-page-%d.json", export_page);
      assert(n > 0 && (size_t)n < sizeof(path));
      FILE *f = fopen(path, "wb");
      assert(json && f && fputs(json, f) >= 0 && fclose(f) == 0);
      cJSON_free(json);
      cJSON_Delete(o);
    }
  }
  cJSON_free(wire);
  return result;
}

static void history_v2_next(cJSON *request, const cJSON *receipt, const EdrCommandStateRecord *record) {
  cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  cJSON *consumed = cJSON_GetObjectItemCaseSensitive(cursor, "consumed");
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  int count = cJSON_GetArraySize(rows);
  assert(count > 0 && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
  const cJSON *last = cJSON_GetArrayItem(rows, count - 1);
  char hash[65];
  assert(!edr_sha256_hex((const uint8_t *)record->detail, strlen(record->detail), hash));
  cJSON_SetNumberValue(consumed, consumed->valueint + count);
  history_v2_replace(cursor, "after_first_ns", fixture_string(last, "first_ns"));
  history_v2_replace(cursor, "after_host_seq", fixture_string(last, "host_seq"));
  history_v2_replace(cursor, "snapshot_sha256", fixture_string(receipt, "snapshot_sha256"));
  history_v2_replace(cursor, "previous_task_id", record->command_id);
  history_v2_replace(cursor, "previous_result_sha256", hash);
}

static void history_v2_admission(EVP_PKEY *key, const cJSON *request, int64_t issued) {
  const char *name = EDR_ORDINARY_HISTORY_COMMAND;
  char request_id[80], id[53];
  make_investigation_ids(issued, request_id, id);
  char *wire = cJSON_PrintUnformatted(request);
  assert(wire);
  EdrSoarCommandMeta m = {0};
  m.issued_at_unix_ms = issued;
  m.deadline_ms = 60000;
  edr_command_on_internal_envelope("auto-history", name, (const uint8_t *)wire, strlen(wire), NULL);
  assert(!edr_command_state_count_inbox() && !edr_command_state_has_final("auto-history", NULL));
  assert(!edr_command_receive_envelope(id, name, (const uint8_t *)wire, strlen(wire), &m));
  sign_named_command(key, id, EDR_ALERT_WINDOW_COMMAND, wire, &m);
  assert(!edr_command_receive_envelope(id, name, (const uint8_t *)wire, strlen(wire), &m));
  sign_named_command(key, id, name, wire, &m);
  assert(!edr_command_receive_envelope(id, name, (const uint8_t *)"{}", 2, &m));
  assert(!edr_command_state_count_inbox() && !edr_command_state_has_final(id, &m));
  cJSON_free(wire);
}

static void history_v2_update(const char *sql) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(HISTORY_V2_DB ".ordinary-history", &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void history_v2_byte_boundary(EVP_PKEY *key, int64_t t, EdrCommandStateRecord *record) {
  int64_t issued = history_pilot_now_ms();
  cJSON *root = history_v2_request(t, issued);
  cJSON *result = history_v2_run(key, root, issued, 0, 0, NULL, record);
  int rows = cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(result, "rows"));
  cJSON_Delete(result);
  unsigned padding = 8192u - (unsigned)strlen(record->detail);
  assert(padding < EDR_BR_STR_LONG - 1 && rows > 1);
  for (unsigned plus = 0; plus < 2; ++plus) {
    char sql[160];
    snprintf(sql, sizeof(sql), "UPDATE ordinary_events SET path=printf('%%*s',%u,'') WHERE host_seq=1", padding + plus);
    history_v2_update(sql);
    result = history_v2_run(key, root, history_pilot_now_ms(), 0, 0, NULL, record);
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(result, "rows")) == rows - (int)plus &&
           cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(result, "output_truncated")));
    if (!plus) assert(strlen(record->detail) == 8192);
    printf("P07 signed v2 prefix_cost=%u bytes=%zu rows=%d\n", 8192 + plus, strlen(record->detail), rows - (int)plus);
    cJSON_Delete(result);
  }
  history_v2_update("UPDATE ordinary_events SET path=printf('%4095s',''),old_path=printf('%4095s','') WHERE host_seq=1");
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 5, 0, NULL, record));
  history_v2_update("UPDATE ordinary_events SET path='',old_path='' WHERE host_seq=1");
  cJSON_Delete(root);
}

static void history_v2_counterexamples(EVP_PKEY *key, int64_t t, cJSON *next, EdrCommandStateRecord *record) {
  /* The server owns the previous ACK. Even a newly signed cursor cannot
   * alter that snapshot, process generation, case or consumed position. */
  cJSON *bad = cJSON_Duplicate(next, 1);
  history_v2_replace(cJSON_GetObjectItemCaseSensitive(bad, "history_page"), "after_host_seq", "1");
  cJSON_Delete(history_v2_run(key, bad, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(bad);
  bad = cJSON_Duplicate(next, 1);
  history_v2_replace(bad, "alert_id", "different");
  cJSON_Delete(history_v2_run(key, bad, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(bad);
  bad = cJSON_Duplicate(next, 1);
  history_v2_replace(bad, "process_creation_filetime_100ns", "133700000000000002");
  cJSON_Delete(history_v2_run(key, bad, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(bad);

  int64_t issued = history_pilot_now_ms();
  bad = history_v2_request(t, issued);
  char expiry[32];
  snprintf(expiry, sizeof(expiry), "%lld", (long long)(issued + 59999));
  history_v2_replace(cJSON_GetObjectItemCaseSensitive(bad, "history_page"), "expires_unix_ms", expiry);
  cJSON_Delete(history_v2_run(key, bad, issued, 2, 0, NULL, record));
  cJSON_Delete(bad);

  /* Previously emitted prefix and unreturned suffix both affect the hash. */
  history_v2_update("UPDATE ordinary_events SET net_dport=1 WHERE host_seq=1");
  cJSON_Delete(history_v2_run(key, next, history_pilot_now_ms(), 6, 0, NULL, record));
  history_v2_update("UPDATE ordinary_events SET net_dport=51000 WHERE host_seq=1");
  history_v2_update("UPDATE ordinary_events SET net_dport=1 WHERE host_seq=40");
  cJSON_Delete(history_v2_run(key, next, history_pilot_now_ms(), 6, 0, NULL, record));
  history_v2_update("UPDATE ordinary_events SET net_dport=51039 WHERE host_seq=40");

  /* Check encrypted storage for all three protected columns. A valid
   * ciphertext from a different seq must fail before publishing page one. */
  history_v2_update("UPDATE ordinary_events SET cmdline=(SELECT cmdline FROM ordinary_events WHERE host_seq=1) "
                    "WHERE host_seq=40 AND cmdline LIKE 'enc:v1:%' AND reg_key LIKE 'enc:v1:%' AND task_path LIKE 'enc:v1:%'");
  issued = history_pilot_now_ms();
  cJSON *root = history_v2_request(t, issued);
  cJSON_Delete(history_v2_run(key, root, issued, 6, 0, NULL, record));
  /* The v1 plaintext reader clips to 2199 bytes. V2 must fail before
   * hashing a lossy projection, including on a not-yet-emitted row. */
  history_v2_update("UPDATE ordinary_events SET cmdline=printf('%2199s','a') WHERE host_seq=40");
  cJSON *first = history_v2_run(key, root, history_pilot_now_ms(), 0, 0, NULL, record);
  cJSON *tail = cJSON_Duplicate(root, 1);
  history_v2_next(tail, first, record);
  cJSON_Delete(first);
  cJSON *complete = history_v2_run(key, tail, history_pilot_now_ms(), 0, 0, NULL, record);
  const cJSON *last_rows = cJSON_GetObjectItemCaseSensitive(complete, "rows");
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(complete, "output_truncated")));
  assert(strlen(fixture_string(cJSON_GetArrayItem(last_rows, cJSON_GetArraySize(last_rows) - 1), "cmdline")) == 2199);
  cJSON_Delete(complete);
  history_v2_update("UPDATE ordinary_events SET cmdline=cmdline||'b' WHERE host_seq=40");
  cJSON_Delete(history_v2_run(key, tail, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 6, 0, NULL, record));
  history_v2_update("UPDATE ordinary_events SET cmdline=cmdline||'c' WHERE host_seq=40");
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 6, 0, NULL, record));
  cJSON_Delete(tail);
  history_v2_update("UPDATE ordinary_events SET cmdline='',reg_key=printf('%1024s','r') WHERE host_seq=40");
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 6, 0, NULL, record));
  history_v2_update("UPDATE ordinary_events SET reg_key='',task_path=printf('%1024s','t') WHERE host_seq=40");
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 6, 0, NULL, record));
  printf("P07 signed v2 cleartext cmdline=2199 accepted, 2200/2201, reg_key/task_path=1024 rejected\n");
  assert(!test_env("EDR_RTQ_READONLY_ENABLED", "0"));
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 2, 0, NULL, record));
  assert(!test_env("EDR_RTQ_READONLY_ENABLED", "1"));

  edr_local_evidence_cache_close();
  assert(!test_env("EDR_ORDINARY_HISTORY", ""));
  assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
  history_v2_status(0, 0);
  cJSON_Delete(history_v2_run(key, root, history_pilot_now_ms(), 8, 0, NULL, record));
  edr_local_evidence_cache_close();
  cJSON_Delete(root);
  printf("P07 signed v2 rejected cursor, case, generation, root overrun, prefix, suffix, GCM splice, disabled policy/store\n");
}

static void history_v2_limit(EVP_PKEY *key, EdrBehaviorRecord *r, EdrCommandStateRecord *record, int64_t t) {
  assert(!test_env("EDR_ORDINARY_HISTORY", "1"));
  assert(!edr_local_evidence_cache_open_with_policy("limit-history.db", 16, 1, 4));
  int64_t issued = history_pilot_now_ms();
  cJSON *scope = history_v2_request(t, issued);
  /* A missing sidecar cannot be created by the remote query. */
  cJSON_Delete(history_v2_run(key, scope, issued, 8, 0, NULL, record));
  assert(!fopen("limit-history.db.ordinary-history", "rb"));
  history_actor(r, t + 1, 900);
  edr_local_evidence_cache_record_behavior(r);
  cJSON *empty = history_v2_run(key, scope, history_pilot_now_ms(), 0, 0, NULL, record);
  assert(!cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(empty, "rows")) &&
         cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(empty, "output_truncated")));
  cJSON_Delete(empty);
  cJSON_Delete(scope);
  const unsigned sizes[] = {39, 41, 200, 201};
  unsigned written = 0;
  for (size_t i = 0; i < sizeof(sizes)/sizeof(sizes[0]); ++i) {
    while (written < sizes[i]) {
      history_actor(r, t, written++);
      edr_local_evidence_cache_record_behavior(r);
    }
    unsigned expected = written > 200 ? 200 : written;
    unsigned seen = 0, pages = 0;
    issued = history_pilot_now_ms();
    scope = history_v2_request(t, issued);
    while (seen < expected) {
      cJSON *result = history_v2_run(key, scope, pages ? history_pilot_now_ms() : issued, 0, 0, NULL, record);
      const cJSON *rows = cJSON_GetObjectItemCaseSensitive(result, "rows"), *row;
      assert(cJSON_GetArraySize(rows) > 0);
      cJSON_ArrayForEach(row, rows) {
        assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "net_dport")) == 51000 + seen);
        ++seen;
      }
      assert(seen <= expected && ++pages <= expected);
      assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(result, "output_truncated")) == (seen < written));
      if (seen < expected) history_v2_next(scope, result, record);
      cJSON_Delete(result);
    }
    cJSON_Delete(scope);
    printf("P07 signed v2 cumulative=%u/%u pages=%u final_truncated=%d\n", seen, written, pages, seen < written);
  }
}

static void history_v2_configure(EdrConfig *cfg) {
  cfg->command.allow_rtq_readonly = 1;
  edr_command_bind_config(cfg);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(!test_env("EDR_COMMAND_STATE_DIR", "command-state") && !test_env("EDR_SOAR_REPORT_ALWAYS", "1"));
  if (getenv("EDR_TEST_P0_INSTALL_PROFILE")) return;
  assert(!test_env("EDR_ORDINARY_HISTORY", "1") && !test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1"));
  assert(!test_env("EDR_EVIDENCE_FIELD_KEY_HEX", ""));
}

static void history_v2_record(EdrBehaviorRecord *r) {
  strcpy(r->cmdline, "synthetic");
  strcpy(r->reg_key_path, "HKCU/synthetic");
  strcpy(r->scheduled_task_path, "Task");
  edr_local_evidence_cache_record_behavior(r);
}

static void history_v2_seed(EdrBehaviorRecord *r, const EdrConfig *cfg, int64_t t,
                            uint32_t pid, uint64_t start, uint64_t birth) {
  for (unsigned i = 0; i < 41; ++i) {
    history_actor(r, t - 270 * HISTORY_NS, i);
    strcpy(r->tenant_id, cfg->agent.tenant_id);
    strcpy(r->endpoint_id, cfg->agent.endpoint_id);
    r->pid = pid;
    r->process_start_key = start;
    r->process_creation_filetime_100ns = birth + (i == 40);
    history_v2_record(r);
  }
  history_v2_status(1, 0);
}

static int history_v2_exists(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) { assert(errno == ENOENT); return 0; }
  assert(!fclose(f));
  return 1;
}

/* Prime the real worker before releasing the held command. A cold initial
 * scan that already sees the terminal would hide the wait for the next poll. */
static void history_delivery_start(void) {
  EdrCommandDeliveryHealth health;
  edr_command_poll_reliable_delivery();
  do {
    assert(edr_monotonic_ns() < replay_deadline_ns);
    replay_pause();
    edr_command_get_delivery_health(&health);
  } while (!health.poll_count);
  for (int i = 0; i < 10; ++i) replay_pause();
}

/* Without a transport the first real attempt must leave a durable retry.
 * Do not report a successful network receipt in this offline regression. */
static void history_delivery_retry(EdrCommandStateRecord *r) {
  char id[sizeof(r->command_id)];
  strcpy(id, r->command_id);
  uint64_t end = edr_monotonic_ns() + UINT64_C(2000000000);
  do {
    assert(edr_monotonic_ns() < end);
    replay_pause();
    assert(edr_command_state_begin(id, EDR_ORDINARY_HISTORY_COMMAND, NULL, NULL, r) ==
           EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  } while (!r->report_attempts);
  assert(r->report_pending && !r->report_policy_held && r->report_attempts == 1 &&
         r->report_next_retry_unix_ms > r->report_last_failure_unix_ms);
}

/* The post-ACK ledger entry omits the original completion time. Observe it
 * only on the exact request accepted by the production durable owner. */
static const char *history_delivery_id;
static int64_t history_delivery_finished;
static int history_delivery_validator(const char *tenant, const char *endpoint,
                                      const void *body, size_t len) {
  int rc = edr_command_state_result_authorized(tenant, endpoint, body, len);
  if (rc == 1) {
    cJSON *root = cJSON_ParseWithLength(body, len);
    const cJSON *result = cJSON_GetObjectItemCaseSensitive(root, "result");
    assert(!strcmp(fixture_string(result, "command_id"), history_delivery_id));
    double finished = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(result, "finished_unix_ms"));
    assert(finished > 0 && finished < 9007199254740992.0 && finished == (double)(int64_t)finished);
    history_delivery_finished = (int64_t)finished;
    cJSON_Delete(root);
  }
  return rc;
}

static EdrCommandStateRecord *history_delivery_result(const char *id, const char *name,
                                                       EdrSoarCommandMeta *meta) {
  history_delivery_id = id;
  edr_egress_set_command_result_validator(history_delivery_validator);
  history_delivery_start();
  replay_held_command(id, meta);
  EdrCommandStateRecord *r = calloc(1, sizeof(*r));
  do {
    assert(edr_monotonic_ns() < replay_deadline_ns);
    replay_pause();
    assert(r && edr_command_state_begin(id, name, meta, NULL, r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
    assert(r->execution_status == 1 && !r->exit_code && !r->report_attempts && !r->report_last_error[0]);
    assert(!r->report_pending || !r->report_policy_held);
  } while (r->report_pending);
  assert(edr_command_delivery_shutdown_timeout(3000));
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(history_delivery_finished > 0);
  r->result_finished_unix_ms = history_delivery_finished;
  return r;
}

/* One Go-signed command per process. Export the exact durable detail only
 * after the loopback receiver has acknowledged it and the ledger is updated. */
/* Exercise the actual XML, isolated encrypted writer and signed reader.
 * Only the Windows process lifetime observation is supplied by this fixture. */
static void history_post_generation(EdrPs4104Source *s, uint64_t at) {
  assert(at && (s->pid == 42 || s->pid == 105));
  s->start_key = s->pid == 42 ? UINT64_MAX : 10234;
  s->creation_time = s->pid == 42 ? HISTORY_BIRTH : UINT64_C(133000000000000111);
}

#define HISTORY_POST_SHORT "# lab & \xe4\xb8\xad\r\n# second"
#define HISTORY_POST_TAIL "\r\n# \xe4\xb8\xad\xf0\x9f\x8c\x90\r\n"
#define HISTORY_POST_LENGTH 29096u
static void history_post_original(char *body) {
  size_t prefix = HISTORY_POST_LENGTH - strlen(HISTORY_POST_TAIL);
  memset(body, 'B', prefix);
  body[0] = '#';
  strcpy(body + prefix, HISTORY_POST_TAIL);
}

static void history_post_seed(EdrBehaviorRecord *r, const EdrConfig *cfg, int64_t t, uint32_t pid) {
  EdrPs4104Source s = {0};
  s.pid = pid;
  history_post_generation(&s, t);
  edr_behavior_record_init(r);
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 1;
  r->pid = pid;
  r->event_time_ns = t;
  r->process_start_key = s.start_key;
  r->process_creation_filetime_100ns = s.creation_time;
  strcpy(r->tenant_id, cfg->agent.tenant_id);
  strcpy(r->endpoint_id, cfg->agent.endpoint_id);
  strcpy(r->event_id, "e");
  strcpy(r->process_name, "PowerShell.EXE");
  strcpy(r->process_generation_source, "kernel_payload_live_telemetry");
  strcpy(r->source_completeness, "COALESCED");
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));

  EdrPs4104Reassembler reasm;
  edr_ps4104_reassembler_init(&reasm);
  reasm.resolve_generation = history_post_generation;
  reasm.stage_original = edr_behavior_stage_ps4104;
  char *body = malloc(HISTORY_POST_LENGTH + 1u), *xml = malloc(17000);
  assert(body && xml);
  history_post_original(body);
  for (unsigned i = 0; i < 3; ++i) {
    EdrEventSlot slot;
    const char *fragment = i ? body + (i - 1) * (HISTORY_POST_LENGTH / 2u) : "# lab &amp; \xe4\xb8\xad\r\n# second";
    int n = snprintf(xml, 17000,
        "<Event><System><Channel>Microsoft-Windows-PowerShell/Operational</Channel><EventID>4104</EventID>"
        "<Execution ProcessID='%u'/></System><EventData><Data Name='MessageNumber'>%u</Data>"
        "<Data Name='MessageTotal'>%u</Data><Data Name='ScriptBlockId'>lab-%u</Data>"
        "<Data Name='ScriptBlockText'>%.*s</Data><Data Name='Path'/></EventData></Event>",
        pid, i ? i : 1, i ? 2 : 1, i != 0, (int)(HISTORY_POST_LENGTH / 2u), fragment);
    assert(n > 0 && n < 17000);
    assert(edr_ps4104_process_xml(&reasm, xml, t + (i + 1) * HISTORY_NS, 1000 + i, &slot) == (i != 1));
    if (i == 1) continue;
    edr_behavior_from_slot(&slot, r);
    assert(r->type == EDR_EVENT_SCRIPT_POWERSHELL && r->pid == pid && r->ps4104_ticket);
    uint64_t first = 0;
    size_t len = 0;
    char *copy = edr_behavior_copy_ps4104(r, &first, &len);
    assert(copy && first == (uint64_t)(t + (i ? 2 : 1) * HISTORY_NS) &&
           len == (i ? HISTORY_POST_LENGTH : strlen(HISTORY_POST_SHORT)) &&
           !strcmp(copy, i ? body : HISTORY_POST_SHORT) && strcmp(copy, r->script_snippet));
    free(copy);
    strcpy(r->tenant_id, cfg->agent.tenant_id);
    strcpy(r->endpoint_id, cfg->agent.endpoint_id);
    edr_local_evidence_cache_record_behavior(r);
    edr_behavior_release_ps4104(r->ps4104_ticket);
    assert(!edr_behavior_copy_ps4104(r, &first, &len));
  }
  free(body);
  free(xml);
  edr_ps4104_reassembler_shutdown(&reasm);
}

static void history_v2_signed_input(void (*seed)(EdrBehaviorRecord *, const EdrConfig *, int64_t,
                                                uint32_t, uint64_t, uint64_t), int use_delivery) {
  char wire[16384], raw[4097];
  cJSON *job = fixture_object("history-envelope.json", wire, sizeof(wire));
  cJSON *request = fixture_object("payload.json", raw, sizeof(raw));
  const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  int first = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(cursor, "consumed")) == 0;
  const char *selection = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(cursor, "selection"));
  int scripts = selection && !strcmp(selection, "p0_script_v1");
  int process = selection && !strcmp(selection, "p0_script_post_v1");
  assert(!use_delivery || scripts);
  if (scripts) {
    /* Created by the isolated native 4104 writer. Never seed a substitute. */
    assert(history_v2_exists("ps4104-cache.db"));
  } else {
    assert(history_v2_exists(HISTORY_V2_DB) == !first);
    assert(history_v2_exists(HISTORY_V2_DB ".ordinary-history") == !first);
  }
  assert(!history_v2_exists("history-detail.json"));
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, scripts ? "tenant-command-fact" : "tenant-cache");
  strcpy(cfg.agent.endpoint_id, scripts ? "ep-command-fact" : "ep-cache");
  history_v2_configure(&cfg);
  configure_go_transport("transport.json", &cfg);
  EdrSoarCommandMeta meta = {0};
  const char *name = EDR_ORDINARY_HISTORY_COMMAND;
  const char *id = admit_go_fixture(job, request, raw, name, &meta);
  if (scripts) {
    assert(!edr_local_evidence_cache_open("ps4104-cache.db", 16, 24));
  } else {
    assert(!strcmp(fixture_string(request, "alert_id"), "alert-cache"));
    assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
    history_v2_status(0, !first);
  }
  if (first && !scripts) {
    EdrBehaviorRecord *r = calloc(1, sizeof(*r));
    int64_t t = strtoll(fixture_string(request, "source_time_ns"), NULL, 10);
    assert(r && t > 270 * HISTORY_NS);
    if (process) {
      history_post_seed(r, &cfg, t, 105);
      /* Reopen before freezing the cursor. A different collection state
       * between pages cannot be combined into one snapshot. */
      edr_local_evidence_cache_close();
      assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
    } else seed(r, &cfg, t, 105, 10234, UINT64_C(133000000000000111));
    free(r);
  }
  EdrCommandStateRecord *r = use_delivery ? history_delivery_result(id, name, &meta) :
                                           go_fixture_result(id, name, &meta);
  if (!first && !scripts) history_v2_status(0, 1);
  if (!use_delivery) post_go_fixture(r, &meta);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  FILE *finished = fopen("history-finished.txt", "wb");
  assert(finished && fprintf(finished, "%lld", (long long)r->result_finished_unix_ms) > 0 && !fclose(finished));
  FILE *detail = fopen("history-detail.json", "wb");
  assert(detail && fputs(r->detail, detail) >= 0 && !fclose(detail));
  free(r);
  cJSON_Delete(request);
  cJSON_Delete(job);
}

/* T17: run --history-v2-windows in a fresh directory. Read the same retained
 * synthetic facts after each reopen. This does not measure trigger delivery. */
static const struct { int pre, post; unsigned truth; } history_windows[] = {
    {60,45,19}, {120,45,27}, {180,45,35}, {300,45,88},
    {300,60,92}, {300,120,100}, {300,180,108}, {300,300,122},
    {120,120,39}, {180,180,55}, {600,0,110}, {1800,0,232}, {1800,1,235}};
enum { HISTORY_WINDOWS = sizeof(history_windows) / sizeof(history_windows[0]), HISTORY_INPUTS = 306 };

static void history_window_seed(int64_t t, int64_t *stamps) {
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  unsigned n = 0;
  /* Ten-second grid, both sides of each inclusive endpoint, 40 ties and
   * two wrong-generation controls at each endpoint and at the ties. */
  for (int s = -1800; s <= 300; ++s) {
    int edge = 0;
    for (unsigned w = 0; w < HISTORY_WINDOWS; ++w)
      if (s == -history_windows[w].pre || s == history_windows[w].post) edge = 1;
    if (!edge && s % 10) continue;
    for (int delta = -edge; delta <= edge; ++delta) {
      int copies = !delta && s == -270 ? 40 : 1;
      int controls = !delta && (edge || s == -270) ? 2 : 0;
      for (int j = 0; j < copies + controls; ++j) {
        int64_t ns = t + s * HISTORY_NS + delta;
        assert(n < HISTORY_INPUTS);
        history_actor(r, ns, n);
        if (j == copies) --r->process_start_key;
        if (j == copies + 1) ++r->process_creation_filetime_100ns;
        history_v2_record(r);
        stamps[n++] = j < copies ? ns : 0;
      }
    }
  }
  assert(n == HISTORY_INPUTS);
  free(r);
  history_v2_status(1, 0);
  edr_local_evidence_cache_close();

  /* Prove both sets of controls were retained before testing exclusion. */
  sqlite3 *db = NULL;
  sqlite3_stmt *q = NULL;
  assert(sqlite3_open_v2(HISTORY_V2_DB ".ordinary-history", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT count(*),sum(process_start_key='18446744073709551614'),"
                            "sum(process_creation_filetime_100ns='133700000000000002') FROM ordinary_events",
                            -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == HISTORY_INPUTS &&
         sqlite3_column_int(q, 1) == 14 && sqlite3_column_int(q, 2) == 14);
  assert(sqlite3_finalize(q) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
}

static void history_window_row(const cJSON *row, unsigned i, int64_t ns) {
  char text[512];
  int n = snprintf(text, sizeof(text),
      "{\"host_seq\":\"%u\",\"type\":20,\"source_event_id\":\"history-%03u\","
      "\"first_ns\":\"%lld\",\"last_ns\":\"%lld\",\"count\":1,\"path\":\"\",\"old_path\":\"\","
      "\"cmdline\":\"synthetic\",\"net_dst\":\"192.0.2.74\",\"net_dport\":%u,\"dns_query\":\"\","
      "\"reg_key\":\"HKCU/synthetic\",\"reg_op\":\"\",\"task_path\":\"Task\",\"logon_id\":\"\"}",
      i + 1, i, (long long)ns, (long long)ns, 51000 + i);
  assert(n > 0 && (size_t)n < sizeof(text));
  cJSON *expected = cJSON_Parse(text);
  assert(expected && cJSON_GetArraySize(row) == 16 && cJSON_Compare(expected, row, 1));
  cJSON_Delete(expected);
}

static size_t history_window_body(const EdrCommandStateRecord *r) {
  char reason[256];
  char *body = edr_command_result_http_json("ep", "test", r->command_id, r->command_type, r->execution_status,
      r->exit_code, r->detail, r->result_finished_unix_ms, r->soar_correlation_id, r->playbook_run_id, r->playbook_step_id);
  assert(body);
  size_t bytes = strlen(body);
  assert(!edr_egress_request_validate_for_scope("POST", EDR_ALERT_WINDOW_RESULT_SUFFIX, "application/json",
                                                body, bytes, "t", "ep", reason, sizeof(reason)));
  assert(edr_egress_request_validate_for_scope("POST", "ingest/report-command-result", "application/json",
                                               body, bytes, "t", "ep", reason, sizeof(reason)));
  assert(edr_egress_request_validate_for_scope("POST", EDR_ALERT_WINDOW_RESULT_SUFFIX, "application/json",
                                               body, bytes, "other", "ep", reason, sizeof(reason)));
  edr_command_result_json_free(body);
  return bytes;
}

static void history_v2_windows(void) {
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
  start_replay_executor();
  for (unsigned w = 0; w < HISTORY_WINDOWS; ++w) {
    int pre = history_windows[w].pre, post = history_windows[w].post;
    int64_t from = t - pre * HISTORY_NS, until = t + post * HISTORY_NS;
    unsigned ids[HISTORY_INPUTS], truth = 0, seen = 0, pages = 0;
    for (unsigned i = 0; i < HISTORY_INPUTS; ++i)
      if (stamps[i] >= from && stamps[i] <= until) ids[truth++] = i;
    assert(truth == history_windows[w].truth);
    assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
    history_v2_status(0, 1);
    int64_t issued = history_pilot_now_ms();
    cJSON *request = history_v2_request(t, issued);
    char text[32];
    snprintf(text, sizeof(text), "%lld", (long long)from);
    history_v2_replace(request, "from_ns", text);
    snprintf(text, sizeof(text), "%lld", (long long)until);
    history_v2_replace(request, "until_ns", text);
    unsigned limit = truth > 200 ? 200 : truth;
    int reject = pre + post > 1800;
    size_t detail = 0, body = 0;
    do {
      cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued,
                                      reject ? 19 : 0, 0, NULL, record);
      body += history_window_body(record);
      detail += strlen(record->detail);
      if (reject) {
        assert(record->execution_status == 2 && !strcmp(fixture_string(receipt, "schema"), "edr.command.status.v1"));
        cJSON_Delete(receipt);
        break;
      }
      const cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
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
    } while (seen < limit);
    assert(seen == (reject ? 0 : limit));
    if (seen) {
      int64_t last = stamps[ids[seen - 1]] - t;
      assert(last == (pre == 1800 ? -250 * HISTORY_NS : post * HISTORY_NS));
      snprintf(text, sizeof(text), "%lld", (long long)last);
    }
    printf("T17 pre=%d post=%d truth=%u read=%u pages=%u detail=%zu body=%zu exit=%d last_offset_ns=%s\n",
           pre, post, truth, seen, pages, detail, body, record->exit_code, seen ? text : "-");
    cJSON_Delete(request);
    history_v2_status(0, 1);
    edr_local_evidence_cache_close();
  }
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_command_bind_config(NULL);
  free(record);
  EVP_PKEY_free(key);
}

/* Synthetic collector lifetime lookup. Same PID, one recycled generation
 * and one event with no lifetime. Never populate the parsed record by hand. */
#define HISTORY_PS_TIME UINT64_C(1797140000000000000)
static void history_ps_generation(EdrPs4104Source *source, uint64_t when) {
  assert(source->pid == 42 && when >= HISTORY_PS_TIME && when <= HISTORY_PS_TIME + 4);
  if (when == HISTORY_PS_TIME + 2) return;
  source->start_key = UINT64_MAX;
  source->creation_time = HISTORY_BIRTH + (when == HISTORY_PS_TIME + 1);
}

static void history_ps_signed(EVP_PKEY *key, EdrBehaviorRecord *r, EdrCommandStateRecord *record) {
  const char *texts[] = {"Write-Output &apos;same &amp; verified&apos;", "Write-Output other", "Write-Output unknown"};
  EdrPs4104Reassembler reasm;
  EdrEventSlot slot;
  char source[5][EDR_BR_ID_LEN], preview[5][2049];
  edr_ps4104_reassembler_init(&reasm);
  reasm.resolve_generation = history_ps_generation;
  assert(!edr_local_evidence_cache_open_with_policy("script.db", 16, 1, 4));
  for (unsigned i = 0; i < 5; ++i) {
    unsigned parts = i == 4 ? 12 : 1;
    char fragment[6145], xml[7000];
    memset(fragment, i == 3 ? 'L' : 'M', sizeof(fragment) - 1);
    fragment[sizeof(fragment) - 1] = 0;
    for (unsigned n = 1; n <= parts; ++n) {
      int len = snprintf(xml, sizeof(xml),
          "<Event><System><Channel>Microsoft-Windows-PowerShell/Operational</Channel><EventID>4104</EventID>"
          "<Execution ProcessID='42'/></System><EventData><Data Name='MessageNumber'>%u</Data>"
          "<Data Name='MessageTotal'>%u</Data><Data Name='ScriptBlockId'>synthetic-%u</Data>"
          "<Data Name='ScriptBlockText'>%s</Data><Data Name='Path'>C:/Synthetic/sample.ps1</Data></EventData></Event>",
          n, parts, i, i < 3 ? texts[i] : fragment);
      assert(len > 0 && (size_t)len < sizeof(xml));
      assert(edr_ps4104_process_xml(&reasm, xml, HISTORY_PS_TIME + i, 1000 + n, &slot) == (n == parts));
    }
    edr_behavior_from_slot(&slot, r);
    assert(r->type == EDR_EVENT_SCRIPT_POWERSHELL && r->pid == 42 && r->event_id[0]);
    assert(!strcmp(r->process_generation_source, i == 2 ? "ps4104_unverified" : "process_tree_cache_verified"));
    strcpy(r->tenant_id, "t");
    strcpy(r->endpoint_id, "ep");
    strcpy(source[i], r->event_id);
    size_t bytes = strlen(r->script_snippet);
    assert(i < 3 ? bytes < 1024 : bytes > 2048);
    if (bytes > 2048) bytes = 2048; /* AES-GCM plaintext limit includes sensor metadata. */
    memcpy(preview[i], r->script_snippet, bytes);
    preview[i][bytes] = 0;
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_ps4104_reassembler_shutdown(&reasm);
  edr_local_evidence_cache_close();

  /* Both excluded controls must actually be present in the encrypted store. */
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2("script.db.ordinary-history", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  const char *sql = "SELECT count(*),sum(process_start_key='0' AND process_creation_filetime_100ns='0'),"
      "sum(process_start_key='18446744073709551615' AND process_creation_filetime_100ns='133700000000000002') "
      "FROM ordinary_events WHERE pid=42 AND cmdline LIKE 'enc:v1:%'";
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  assert(sqlite3_column_int(st, 0) == 5 && sqlite3_column_int(st, 1) == 1 && sqlite3_column_int(st, 2) == 1);
  assert(sqlite3_finalize(st) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
  assert(!edr_local_evidence_cache_open_with_policy("script.db", 16, 1, 4));
  history_v2_status(0, 1);
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(HISTORY_PS_TIME + 4, issued);
  cJSON *receipt = history_v2_run(key, request, issued, 0, 0, NULL, record);
  assert(history_window_body(record) > 0);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  assert(cJSON_GetArraySize(rows) == 3 && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
  for (int j = 0; j < 3; ++j) {
    unsigned i = j ? (unsigned)j + 2 : 0;
    const cJSON *row = cJSON_GetArrayItem(rows, j);
    const char *body = fixture_string(row, "cmdline");
    assert(!strcmp(source[i], fixture_string(row, "source_event_id")) && !strcmp(body, preview[i]) &&
           !strcmp(fixture_string(row, "path"), "C:/Synthetic/sample.ps1") &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "type")) == EDR_EVENT_SCRIPT_POWERSHELL);
    /* Independent SHA-256 of the entire 6144-byte single and the first
     * 65536 retained bytes of the 73728-byte multipart script. */
    if (!i) assert(strstr(body, "Write-Output 'same & verified'"));
    else if (i == 3) assert(strstr(body, "original_length=6144") && strstr(body, "script_hash_scope=full") &&
        strstr(body, "script_hash=46648b7c357c5181c2b8bacd70b07f2167721495d57d67bff4a237541438fcdc"));
    else assert(strstr(body, "original_length=73728") && strstr(body, "script_hash_scope=retained") &&
        strstr(body, "script_hash=876e939784ea8cec38a15e77b3d5b1b44877c8a4e5a8029982d6710c474fecec"));
  }
  printf("P07 signed 4104 encrypted=5 returned=3 preview_bytes=%zu/%zu/%zu\n",
         strlen(preview[0]), strlen(preview[3]), strlen(preview[4]));
  cJSON_Delete(receipt);
  cJSON_Delete(request);
}

/* Check exact, split-three-byte and split-four-byte cuts after a cold
 * encrypted reopen. Complete pages may still contain only previews. */
static void history_signed_utf8(EVP_PKEY *key, EdrBehaviorRecord *r, EdrCommandStateRecord *record) {
  static const struct { size_t prefix; const char *suffix; size_t projected; } cases[] = {
    {2045, "\xe4\xb8\xad!", 2048}, {2047, "\xe4\xb8\xad", 2047}, {2046, "\xf0\x9f\x8c\x90", 2046}
  };
  const char *path = "signed-utf8.db";
  const int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  for (unsigned i = 0; i < 3; ++i) {
    history_actor(r, t - 2 + i, i);
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    r->net_dport = 0;
    r->net_dst[0] = 0;
    memset(r->script_snippet, 'A' + i, cases[i].prefix);
    strcpy(r->script_snippet + cases[i].prefix, cases[i].suffix);
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  history_v2_replace(request, "source_event_id", r->event_id);
  cJSON *receipt = history_v2_run(key, request, issued, 0, 0, NULL, record);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  assert(cJSON_GetArraySize(rows) == 3 && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
  for (int i = 0; i < 3; ++i) {
    const char *text = fixture_string(cJSON_GetArrayItem(rows, i), "cmdline");
    assert(strlen(text) == cases[i].projected);
    for (size_t j = 0; j < cases[i].prefix; ++j) assert(text[j] == 'A' + i);
    if (!i) assert(!strcmp(text + cases[i].prefix, "\xe4\xb8\xad"));
  }
  cJSON_Delete(receipt);
  cJSON_Delete(request);
}

static void history_script_rejections(EVP_PKEY *key, const cJSON *request, int64_t t,
                                      EdrCommandStateRecord *record) {
  /* Invalid ranges and unrelated identities must fail even when a
   * preview is present. The trigger itself is a valid closed interval. */
  const char *fields[] = {"from_ns", "until_ns", "until_ns", "limit", "source_event_id",
                          "process_creation_filetime_100ns"};
  int64_t values[] = {t - 1, t - 1, t + 120 * HISTORY_NS + 1};
  for (int i = 0; i < 6; ++i) {
    cJSON *bad = cJSON_Duplicate(request, 1);
    assert(bad);
    char alert[32];
    snprintf(alert, sizeof(alert), "bad-script-%d", i);
    history_v2_replace(bad, "alert_id", alert);
    if (i < 3) {
      char time[32];
      snprintf(time, sizeof(time), "%lld", (long long)values[i]);
      history_v2_replace(bad, fields[i], time);
    } else if (i == 3) {
      assert(cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(bad, fields[i]), 199) == 199);
    } else {
      history_v2_replace(bad, fields[i], i == 4 ? "another-source" : "133700000000000002");
    }
    cJSON_Delete(history_v2_run(key, bad, history_pilot_now_ms(), i < 4 ? 19 : 6, 0, NULL, record));
    edr_command_cancel_end(record->command_id);
    cJSON_Delete(bad);
  }
}

static void history_script_invalid_receipt(const cJSON *receipt, const EdrCommandStateRecord *record) {
  char *wire = cJSON_PrintUnformatted(receipt), out[8193];
  assert(wire && edr_command_result_project_detail(&record->result_authorization, EDR_ORDINARY_HISTORY_COMMAND,
                                                   1, 0, wire, out, sizeof(out)) != 0);
  cJSON_free(wire);
}

static void history_post_signed(EVP_PKEY *key, EdrBehaviorRecord *r, EdrCommandStateRecord *record,
                                const EdrConfig *cfg) {
  const char *path = "signed-post.db";
  const int64_t t = history_pilot_now_ms() * INT64_C(1000000) - 60 * HISTORY_NS;
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  history_post_seed(r, cfg, t, 42);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  cJSON *request = history_v2_request(t, history_pilot_now_ms());
  history_v2_replace(request, "from_ns", fixture_string(request, "source_time_ns"));
  history_v2_replace(request, "alert_id", "process-post");
  char end[32], digest[65], id[EDR_BR_ID_LEN] = "";
  snprintf(end, sizeof(end), "%lld", (long long)(t + 45 * HISTORY_NS));
  history_v2_replace(request, "until_ns", end);
  cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  assert(cJSON_AddStringToObject(cursor, "selection", "p0_script_post_v1"));
  char *body = malloc(HISTORY_POST_LENGTH + 1u);
  assert(body);
  history_post_original(body);
  assert(!edr_sha256_hex((const uint8_t *)body, HISTORY_POST_LENGTH, digest));
  unsigned used = 0, index = 0, total = 0, pages = 0, rows = 0;
  for (;;) {
    assert(++pages <= 66);
    cJSON *receipt = history_v2_run(key, request, history_pilot_now_ms(), 0, 0, NULL, record);
    const cJSON *window = cJSON_GetObjectItemCaseSensitive(receipt, "script_window");
    assert(window && cJSON_IsBool(cJSON_GetObjectItemCaseSensitive(window, "interrupted")) &&
           strtoll(fixture_string(window, "planned_until_ns"), NULL, 10) > t);
    const cJSON *row;
    cJSON_ArrayForEach(row, cJSON_GetObjectItemCaseSensitive(receipt, "rows")) {
      const char *text = fixture_string(row, "cmdline");
      const char *source = fixture_string(row, "source_event_id");
      const cJSON *part = cJSON_GetObjectItemCaseSensitive(row, "script_part");
      assert(strcmp(source, "e"));
      if (!rows++) {
        assert(!part && !strcmp(text, HISTORY_POST_SHORT));
        continue;
      }
      assert(part && !strcmp(fixture_string(part, "sha256"), digest));
      if (!index) {
        strcpy(id, source);
        total = (unsigned)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(part, "total"));
        assert(total >= 2 && total <= 65);
      }
      ++index;
      assert(!strcmp(id, source) && cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(part, "index")) == index &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(part, "total")) == total &&
             strlen(text) <= HISTORY_POST_LENGTH - used && !memcmp(body + used, text, strlen(text)));
      used += (unsigned)strlen(text);
    }
    int more = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated"));
    if (more) history_v2_next(request, receipt, record);
    else {
      cJSON *missing = cJSON_Duplicate(receipt, 1);
      cJSON_DeleteItemFromObjectCaseSensitive(missing, "script_window");
      history_script_invalid_receipt(missing, record);
      cJSON_Delete(missing);
      cJSON *tail = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(receipt, "rows"), 0);
      cJSON *part = cJSON_GetObjectItemCaseSensitive(tail, "script_part");
      assert(part && cJSON_AddNumberToObject(part, "extra", 1));
      history_script_invalid_receipt(receipt, record);
    }
    cJSON_Delete(receipt);
    if (!more) break;
  }
  assert(pages > 1 && index == total && used == HISTORY_POST_LENGTH);
  printf("P0 process 4104 signed original_bytes=%u short_bytes=%zu pages=%u parts=%u\n",
         used, strlen(HISTORY_POST_SHORT), pages, total);
  free(body);
  cJSON_Delete(request);
}

/* An admitted script task cannot release other columns, a preview in
 * place of the trigger, or a body beyond the normalized source capacity. */
static void history_script_projection(const cJSON *receipt, const EdrCommandStateRecord *record) {
  const char *fields[] = {"path", "old_path", "net_dst", "dns_query", "reg_key", "reg_op",
                          "task_path", "logon_id", "source_event_id", "host_seq", "cmdline",
                          "first_ns", "last_ns"};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    cJSON *changed = cJSON_Duplicate(receipt, 1);
    cJSON *row = cJSON_GetArrayItem(cJSON_GetObjectItemCaseSensitive(changed, "rows"), 0);
    assert(row);
    history_v2_replace(row, fields[i], !strcmp(fields[i], "cmdline") ? "" : "2");
    history_script_invalid_receipt(changed, record);
    cJSON_Delete(changed);
  }
}

/* Even the smallest positive interval selects 201 references. A fresh
 * grant for [T0,T0] must still authenticate the original trigger. */
static void history_script_trigger_only(EVP_PKEY *key, EdrBehaviorRecord *r, EdrCommandStateRecord *record) {
  const char *path = "signed-trigger.db";
  const int64_t t = INT64_C(1797195603874472001);
  char trigger[33];
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  for (unsigned i = 0; i <= 200; ++i) {
    history_actor(r, t + (i != 0), i ? 201 - i : 0);
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    r->net_dst[0] = 0;
    r->net_dport = 0;
    strcpy(r->process_generation_source, "process_tree_cache_verified");
    strcpy(r->source_completeness, "COMPLETE");
    memset(r->script_snippet, i ? 'B' : 'A', 32);
    r->script_snippet[0] = '#';
    r->script_snippet[32] = 0;
    if (!i) {
      memcpy(trigger, r->script_snippet, sizeof(trigger));
      strcpy(r->event_id, "e");
      assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    }
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  cJSON *request = history_v2_request(t, history_pilot_now_ms());
  const char *anchor = fixture_string(request, "source_time_ns");
  history_v2_replace(request, "from_ns", anchor);
  cJSON *cursor = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  assert(cJSON_AddStringToObject(cursor, "selection", "p0_script_v1"));
  history_script_rejections(key, request, t, record);
  const int64_t suffix[] = {1, HISTORY_NS, 120 * HISTORY_NS};
  for (unsigned i = 0; i < 3; ++i) {
    char end[32];
    snprintf(end, sizeof(end), "%lld", (long long)(t + suffix[i]));
    history_v2_replace(request, "until_ns", end);
    cJSON_Delete(history_v2_run(key, request, history_pilot_now_ms(), 5, 0, NULL, record));
  }
  history_v2_replace(request, "until_ns", anchor);
  cJSON *receipt = history_v2_run(key, request, history_pilot_now_ms(), 0, 0, NULL, record);
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  cJSON *row = cJSON_GetArrayItem(rows, 0);
  cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
  assert(cJSON_IsFalse(cut) && cJSON_GetArraySize(rows) == 1 &&
         !strcmp(fixture_string(row, "first_ns"), anchor) && !strcmp(fixture_string(row, "last_ns"), anchor) &&
         !strcmp(fixture_string(row, "source_event_id"), "e") && !strcmp(fixture_string(row, "host_seq"), "1"));
  assert(!strcmp(fixture_string(row, "cmdline"), trigger));
  history_script_projection(receipt, record);
  /* A fabricated continuation using the real first row and digest must
   * fail admission, as must even one predecessor field on a new root. */
  cJSON *next = cJSON_Duplicate(request, 1);
  assert(next && cJSON_SetBoolValue(cut, 1));
  history_v2_next(next, receipt, record);
  history_v2_replace(cursor, "previous_task_id", record->command_id);
  history_script_invalid_receipt(receipt, record); /* truncated */
  cJSON_SetBoolValue(cut, 0);
  assert(cJSON_AddItemToArray(rows, cJSON_Duplicate(row, 1)));
  history_script_invalid_receipt(receipt, record); /* duplicate trigger */
  cJSON_DeleteItemFromArray(rows, 1);
  cJSON_DeleteItemFromArray(rows, 0);
  history_script_invalid_receipt(receipt, record); /* empty */
  history_v2_replace(request, "alert_id", "root-with-predecessor");
  cJSON_Delete(history_v2_run(key, request, history_pilot_now_ms(), 19, 0, NULL, record));
  edr_command_cancel_end(record->command_id);
  cJSON_Delete(history_v2_run(key, next, history_pilot_now_ms(), 19, 0, NULL, record));
  edr_command_cancel_end(record->command_id);
  cJSON_Delete(next);
  cJSON_Delete(receipt);
  cJSON_Delete(request);
  printf("P0 signed trigger-only rows=1, 201 references rejected at +1ns, +1s, +120s\n");
}

/* Only for the private --p0-4104-sequence lab directory. Use the unique
 * recorded candidate, never a replacement row or a wall-clock PID lookup.
 * The alert ID belongs to the test analyst, not the source event. */
static void history_native_script(const char *mode, int64_t issued, int64_t source_ns) {
  const char *path = "ps4104-cache.db";
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "tenant-command-fact");
  strcpy(cfg.agent.endpoint_id, "ep-command-fact");
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT c.pid,c.process_start_key,c.process_creation_filetime_100ns,c.event_time_ns,"
      "c.context_post_until_ns,a.manifest_json FROM p0_candidates c JOIN artifacts a "
      "USING(candidate_id,tenant_id,endpoint_id) WHERE c.tenant_id=? AND c.endpoint_id=? "
      "AND a.artifact_type='p0_context_bundle' AND (?3=0 OR c.event_time_ns=?3)", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, cfg.agent.tenant_id, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_text(st, 2, cfg.agent.endpoint_id, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_int64(st, 3, source_ns) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  int64_t t = sqlite3_column_int64(st, 3), until = sqlite3_column_int64(st, 4);
  int64_t pid = sqlite3_column_int64(st, 0);
  cJSON *manifest = cJSON_Parse((const char *)sqlite3_column_text(st, 5));
  double pre = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(manifest, "pre_window_s"));
  assert(pid > 0 && pid <= UINT32_MAX && pre >= 1 && pre <= 1800 && pre == (int)pre &&
         t > 1800 * HISTORY_NS && until > t && until - t <= (1800 - (int)pre) * HISTORY_NS);
  /* Paired test processes use the same fresh grant. Admission and expiry
   * are still enforced by the real command receiver in each process. */
  if (!issued) issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  history_v2_replace(request, "tenant_id", cfg.agent.tenant_id);
  history_v2_replace(request, "endpoint_id", cfg.agent.endpoint_id);
  int scripts = !strncmp(mode, "p0-", 3);
  if (scripts) {
    mode += 3;
    assert(cJSON_AddStringToObject(cJSON_GetObjectItemCaseSensitive(request, "history_page"),
                                   "selection", "p0_script_v1"));
  }
  int paged = !strcmp(mode, "paged-lab-4104-A") || !strcmp(mode, "paged-lab-4104-B");
  if (paged) mode += strlen("paged-");
  int trigger_only = scripts && !strcmp(mode, "trigger-lab-4104-A");
  if (trigger_only) mode += strlen("trigger-");
  int cold = !strcmp(mode, "lab-4104-A") || !strcmp(mode, "lab-4104-B");
  history_v2_replace(request, "alert_id", cold ? mode : "lab-4104");
  history_v2_replace(request, "source_event_id", fixture_string(manifest, "source_event_id"));
  history_v2_replace(request, "process_start_key", (const char *)sqlite3_column_text(st, 1));
  history_v2_replace(request, "process_creation_filetime_100ns", (const char *)sqlite3_column_text(st, 2));
  assert(cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(request, "pid"), pid) == pid);
  char decimal[32];
  snprintf(decimal, sizeof(decimal), "%lld", (long long)(scripts ? t : t - (int64_t)pre * HISTORY_NS));
  history_v2_replace(request, "from_ns", decimal);
  /* Request the full allowed radius. The real owner's shorter post
   * interval must exclude events that are valid only for ordinary recall. */
  int64_t finish = trigger_only ? t : scripts ? t + 120 * HISTORY_NS : until;
  snprintf(decimal, sizeof(decimal), "%lld", (long long)finish);
  history_v2_replace(request, "until_ns", decimal);
  cJSON_Delete(manifest);
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));

  int expected = 0;
  int export_page = cold || !strcmp(mode, "encrypted");
  if (scripts && !strcmp(mode, "budget")) {
    expected = 5;
  } else if (scripts && !strcmp(mode, "incomplete")) {
    expected = 6;
  } else if (!strcmp(mode, "recycled")) {
    const char *birth = fixture_string(request, "process_creation_filetime_100ns");
    history_v2_replace(request, "process_creation_filetime_100ns", !strcmp(birth, "1") ? "2" : "1");
  } else if (!strcmp(mode, "other-endpoint")) {
    history_v2_replace(request, "endpoint_id", "ep-other-lab");
    expected = 19;
  } else if (!strcmp(mode, "corrupt") || !strcmp(mode, "clear")) {
    expected = 6;
  } else if (!strcmp(mode, "unavailable")) {
    expected = 8;
  } else assert(export_page);
  history_v2_configure(&cfg);
  if (!strcmp(mode, "clear")) assert(!test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "0"));
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  EVP_PKEY *key = test_signer();
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(key && record);
  start_replay_executor();
  int offline = scripts && paged && !strcmp(mode, "lab-4104-A");
  char rejected[sizeof(record->command_id)];
  if (offline) {
    assert(!edr_ingest_http_configured());
    history_delivery_start();
    history_script_rejections(key, request, t, record);
    strcpy(rejected, record->command_id);
  }
  cJSON *receipt = history_v2_run(key, request, issued, expected, export_page, NULL, record);
  if (offline) history_delivery_retry(record);
  if (paged) {
    if (scripts) history_script_projection(receipt, record);
    /* Escaped whitespace forces the post-alert observation onto a second
     * page. Reopen the same writer's cache before signing the continuation. */
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(receipt, "rows")) == (scripts ? 1 : 2) &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
    history_v2_next(request, receipt, record);
    cJSON_Delete(receipt);
    if (scripts) {
      cJSON *bad = cJSON_Duplicate(request, 1);
      assert(bad);
      history_v2_replace(bad, "alert_id", "other-alert");
      cJSON_Delete(history_v2_run(key, bad, history_pilot_now_ms(), 6, 0, NULL, record));
      cJSON_Delete(bad);
    }
    edr_local_evidence_cache_close();
    assert(!edr_local_evidence_cache_open(path, 16, 24));
    receipt = history_v2_run(key, request, history_pilot_now_ms(), 0, 2, NULL, record);
    if (offline) {
      history_delivery_retry(record);
      assert(edr_command_delivery_shutdown_timeout(1000));
      EdrCommandDeliveryHealth health;
      edr_command_get_delivery_health(&health);
      assert(health.poll_count == 1 && !health.upload_attempted);
      EdrCommandStateRecord *other = calloc(1, sizeof(*other));
      assert(other && edr_command_state_begin(rejected, EDR_ORDINARY_HISTORY_COMMAND, NULL, NULL,
             other) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
      assert(other->report_pending && other->exit_code == 6 && !other->report_attempts);
      free(other);
    }
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(receipt, "rows")) == 1);
  }
  if (!expected) {
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
    /* The cold test compares the exact rows with a pre-query SQLite copy. */
    int count = cJSON_GetArraySize(rows);
    if (trigger_only) assert(count == 1);
    assert(cJSON_IsArray(rows) && (cold ? count <= 3 : count == (export_page ? 3 : 0)) &&
           cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")) &&
           cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(receipt, "integrity_errors")) == 0);
  }
  printf("native-script exit=%d rows=%d\n", record->exit_code,
         cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(receipt, "rows")));
  cJSON_Delete(receipt);
  cJSON_Delete(request);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
}

#ifdef EDR_TEST_HISTORY_SEGMENTS
static void history_trial_anchor(const char *path, int expected) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT committed_seq FROM evidence_anchor WHERE id=1", -1, &st, NULL));
  assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == expected);
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));
}

/* Verify that a missing preview cannot erase a source identity between two
 * visible script events. Exercise the same owner and cold signed grant. */
static void history_trial_metadata(int check_format) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  const char *path = "script-metadata.db";
  int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record && !edr_local_evidence_cache_open(path, 16, 24));
  for (unsigned i = 1; i <= 3; ++i) {
    history_actor(r, t - 3 + i, i);
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    r->net_dport = 0;
    r->net_dst[0] = r->cmdline[0] = r->script_snippet[0] = 0;
    if (i != 2) strcpy(r->script_snippet, i == 1 ? "before" : "after");
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_local_evidence_cache_close();
  history_trial_anchor(path, 3);
  if (check_format) {
    const char *level = getenv("EDR_TEST_HISTORY_ZSTD");
    assert(level && (!strcmp(level, "0") || !strcmp(level, "1")));
    int compressed = *level == '1';
    assert(!test_env("EDR_TEST_HISTORY_ZSTD", compressed ? "0" : "1"));
    assert(!edr_local_evidence_cache_open(path, 16, 24));
    history_v2_status(0, 0);
    edr_local_evidence_cache_record_behavior(r);
    history_v2_status(0, 0);
    assert(!edr_local_evidence_cache_test_ordinary_connection());
    edr_local_evidence_cache_close();
    history_trial_anchor(path, 3);
    /* Encoder level may change without changing the reader format. */
    assert(!test_env("EDR_TEST_HISTORY_ZSTD", compressed ? "5" : "0"));
  }
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  history_v2_replace(request, "source_event_id", r->event_id);
  cJSON *receipt = history_v2_run(key, request, issued, 0, 0, NULL, record);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  fprintf(stderr, "script metadata cold read rows=%d\n", cJSON_GetArraySize(rows));
  assert(cJSON_GetArraySize(rows) == 3);
  for (int i = 0; i < 3; ++i) {
    const cJSON *row = cJSON_GetArrayItem(rows, i);
    char id[32], when[32];
    snprintf(id, sizeof(id), "history-%03d", i + 1);
    snprintf(when, sizeof(when), "%lld", (long long)(t - 2 + i));
    assert(!strcmp(fixture_string(row, "source_event_id"), id));
    assert(!strcmp(fixture_string(row, "first_ns"), when));
    const cJSON *preview = cJSON_GetObjectItemCaseSensitive(row, "cmdline");
    assert(cJSON_IsString(preview) && !strcmp(preview->valuestring, i == 0 ? "before" : i == 1 ? "" : "after"));
  }
  cJSON_Delete(receipt);
  cJSON_Delete(request);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}

static int history_trial_tail(sqlite3 *db, int compact) {
  sqlite3_stmt *st = NULL;
  const char *query = compact ? "SELECT sum(length(cmdline)) FROM ordinary_events" :
                                "SELECT tail FROM history_segment_state";
  assert(sqlite3_prepare_v2(db, query, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  int tail = sqlite3_column_int(st, 0);
  assert(tail > 32 && !sqlite3_finalize(st));
  return tail;
}

/* A later page is inside the original authorization and must be checked
 * even when the byte budget prevents its inclusion in the first receipt. */
extern void edr_test_preview_damage_next(void);
static void history_segment_pages(int compact, int damaged_frame) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!test_env("EDR_TEST_HISTORY_SEGMENTS", "1"));
  assert(!test_env("EDR_TEST_HISTORY_COMPACT", compact == 2 ? "direct" : compact ? "1" : "0"));
  const char *path = "segment-page.db";
  const char *level = getenv("EDR_TEST_HISTORY_ZSTD");
  int zstd = level && *level && strcmp(level, "0");
  assert(!damaged_frame || zstd);
  int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record && !edr_local_evidence_cache_open(path, 16, 24));
  for (unsigned i = 0; i < 5; ++i) {
    history_actor(r, t - 4 + i, i);
    if (!i) ++r->process_creation_filetime_100ns;
    r->type = EDR_EVENT_SCRIPT_POWERSHELL;
    r->net_dport = 0;
    r->net_dst[0] = 0;
    memset(r->script_snippet, 'A' + i, 2048);
    r->script_snippet[2048] = 0;
    if (zstd && i == 3) strcpy(r->script_snippet + 2047, "界");
    if (damaged_frame && i == 4) edr_test_preview_damage_next();
    edr_local_evidence_cache_record_behavior(r);
    if (i == 1) {
      sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
      int before = history_trial_tail(db, compact);
      assert(!sqlite3_exec(db, "CREATE TEMP TRIGGER reject_row BEFORE INSERT ON ordinary_events "
                               "BEGIN SELECT RAISE(ABORT,'test rollback'); END", NULL, NULL, NULL));
      strcpy(r->event_id, "insert-rejected");
      edr_local_evidence_cache_record_behavior(r);
      if (compact == 2) {
        EdrEvidenceCacheStatus status;
        edr_local_evidence_cache_get_status(&status);
        assert(strstr(status.last_error, "direct history insert"));
      }
      assert(history_trial_tail(db, compact) == before);
      assert(!sqlite3_exec(db, "DROP TRIGGER reject_row", NULL, NULL, NULL));
      edr_local_evidence_cache_close();
      history_trial_anchor(path, 2);
      assert(!edr_local_evidence_cache_open(path, 16, 24));
    }
  }
  int tail = history_trial_tail(edr_local_evidence_cache_test_ordinary_connection(), compact);
  edr_local_evidence_cache_close();
  history_trial_anchor(path, 5);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  history_v2_status(0, 1);
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  history_v2_replace(request, "source_event_id", r->event_id);
  if (damaged_frame) {
    /* Row four would not fit page one. Both authenticators succeed,
     * but the inner Zstd frame is short and no rows can be returned. */
    cJSON_Delete(history_v2_run(key, request, issued, 6, 0, NULL, record));
    EdrEvidenceCacheStatus status;
    edr_local_evidence_cache_get_status(&status);
    assert(strstr(status.last_error, "preview authentication or decoding"));
    cJSON_Delete(request);
    goto done;
  }
  int seen = 0;
  for (int page = 0; page < 2; ++page) {
    cJSON *receipt = history_v2_run(key, request, page ? history_pilot_now_ms() : issued, 0, 0, NULL, record);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    cJSON_ArrayForEach(row, rows) {
      ++seen;
      char id[32];
      snprintf(id, sizeof(id), "history-%03d", seen);
      assert(!strcmp(fixture_string(row, "source_event_id"), id));
      const char *preview = fixture_string(row, "cmdline");
      size_t len = zstd && seen == 3 ? 2047u : 2048u;
      assert(strlen(preview) == len);
      for (size_t i = 0; i < len; ++i) assert(preview[i] == 'A' + seen);
    }
    if (!page) {
      assert(seen > 0 && seen < 4);
      history_v2_next(request, receipt, record);
      edr_local_evidence_cache_close();
      assert(!edr_local_evidence_cache_open(path, 16, 24));
    } else assert(seen == 4 && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
    cJSON_Delete(receipt);
  }
  cJSON_Delete(request);
  if (compact) {
    /* Reacquire a writer using another generation, then change an encrypted
     * field outside page one without damaging the SQLCipher page itself. */
    EdrBehaviorRecord *other = malloc(sizeof(*other));
    assert(other);
    *other = *r;
    ++other->process_creation_filetime_100ns;
    strcpy(other->event_id, "other-birth");
    edr_local_evidence_cache_record_behavior(other);
    free(other);
    sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
    assert(db && !sqlite3_exec(db, "UPDATE ordinary_events SET cmdline=zeroblob(length(cmdline)) "
                  "WHERE source_event_id='history-004'", NULL, NULL, NULL) && sqlite3_changes(db) == 1);
    edr_local_evidence_cache_close();
    assert(!edr_local_evidence_cache_open(path, 16, 24));
  } else {
    FILE *f = fopen("segment-page.db.ordinary-history.trial.segments", "r+b");
    assert(f && !fseek(f, tail-1, SEEK_SET));
    int byte = fgetc(f);
    assert(byte != EOF && !fseek(f, tail-1, SEEK_SET) && fputc(byte ^ 1, f) != EOF && !fclose(f));
  }
  issued = history_pilot_now_ms();
  request = history_v2_request(t, issued);
  history_v2_replace(request, "source_event_id", r->event_id);
  cJSON_Delete(history_v2_run(key, request, issued, 6, 0, NULL, record));
  cJSON_Delete(request);
done:
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}
#endif

static void test_ordinary_v2(const char *base, int export_pages) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
  history_v2_status(0, 0);
  assert(!fopen(HISTORY_V2_DB ".ordinary-history", "rb"));
  EVP_PKEY *key = test_signer();
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record);
  int64_t t = history_pilot_now_ms() * INT64_C(1000000);
  history_v2_seed(r, &cfg, t, 42, UINT64_MAX, HISTORY_BIRTH);
  start_replay_executor();
  int64_t issued = history_pilot_now_ms();
  cJSON *request = history_v2_request(t, issued);
  if (!base) history_v2_admission(key, request, issued);
  unsigned seen = 0;
  for (int page = 1; page <= 2; ++page) {
    cJSON *receipt = history_v2_run(key, request, page == 1 ? issued : history_pilot_now_ms(), 0,
                                    export_pages ? page : 0, page == 1 ? base : NULL, record);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    cJSON_ArrayForEach(row, rows) {
      assert(cJSON_GetArraySize(row) == 16 && strtoul(fixture_string(row, "host_seq"), NULL, 10) == seen + 1 &&
             !strcmp(fixture_string(row, "cmdline"), "synthetic") &&
             !strcmp(fixture_string(row, "reg_key"), "HKCU/synthetic") && !strcmp(fixture_string(row, "task_path"), "Task") &&
             cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "net_dport")) == 51000 + seen);
      ++seen;
    }
    printf("P07 signed v2 page=%d rows=%d bytes=%zu cumulative=%u\n", page, cJSON_GetArraySize(rows), strlen(record->detail), seen);
    if (page == 1) {
      history_v2_next(request, receipt, record);
      edr_local_evidence_cache_close();
      history_v2_status(0, 0);
      assert(!edr_local_evidence_cache_open_with_policy(HISTORY_V2_DB, 16, 1, 4));
      history_v2_status(0, 1);
    } else {
      assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")) && seen == 40);
      assert(!strcmp(fixture_string(receipt, "snapshot_sha256"),
                     fixture_string(cJSON_GetObjectItemCaseSensitive(request, "history_page"), "snapshot_sha256")));
    }
    cJSON_Delete(receipt);
  }
  if (!base && !export_pages) {
    history_v2_byte_boundary(key, t, record);
    history_v2_counterexamples(key, t, request, record);
    history_v2_limit(key, r, record, t);
    edr_local_evidence_cache_close();
    history_ps_signed(key, r, record);
    edr_local_evidence_cache_close();
    history_signed_utf8(key, r, record);
    edr_local_evidence_cache_close();
    history_script_trigger_only(key, r, record);
    edr_local_evidence_cache_close();
    history_post_signed(key, r, record, &cfg);
  }
  cJSON_Delete(request);
  edr_local_evidence_cache_close();
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}
