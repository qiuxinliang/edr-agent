/* Test-only offline recovery. Never run normal cache startup, retention,
 * schema upgrade, or field key creation against the selected copy. */
#ifdef EDR_HAVE_FIELD_AES_GCM
static int p0_restore_expired(void *arg) {
  uint64_t now = evidence_cache_clock_ns();
  return !now || now >= *(const uint64_t *)arg;
}

/* A foreign trigger must not mutate grants, owners, or unrelated state. */
static int p0_restore_authorize(void *arg, int action, const char *table, const char *column,
                                const char *db, const char *origin) {
  (void)arg;
  if (action != SQLITE_INSERT && action != SQLITE_UPDATE && action != SQLITE_DELETE) return SQLITE_OK;
  if (!db || strcmp(db, "main") || !table || origin) return SQLITE_DENY;
  if (action == SQLITE_DELETE &&
      (!strcmp(table, "p0_script_cas") || !strcmp(table, "p0_script_post_cas"))) return SQLITE_OK;
  return action == SQLITE_UPDATE && !strcmp(table, "p0_script_evidence") &&
      column && !strcmp(column, "body") ? SQLITE_OK : SQLITE_DENY;
}

static sqlite3_int64 p0_restore_number(const char *sql) {
  sqlite3_stmt *st = NULL;
  sqlite3_int64 n = -1;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER)
    n = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  return n;
}

/* Spilling is disabled for this transaction. Budget every cached page as
 * a possible new WAL frame, including checkpoint overlap and frame headers. */
static int p0_restore_room(uint64_t cap, uint64_t wal) {
  uint64_t bytes, page, main_bytes = path_size_bytes(s_status.path);
  int used, high;
  if (!sqlite_database_page_bytes(&bytes, &page) || main_bytes > cap || wal > cap ||
      sqlite3_db_status(s_db, SQLITE_DBSTATUS_CACHE_USED, &used, &high, 0) != SQLITE_OK || used < 0)
    return 0;
  if (main_bytes > bytes) bytes = main_bytes;
  uint64_t cached = (uint64_t)used;
  return bytes + wal + cached + 24u * ((cached + page - 1) / page) + 131072u <= cap;
}

static int p0_restore_ref(const EdrAlertWindowQuery *scope, const char *owner, const P0ScriptRef *ref) {
  uint8_t preview[EDR_BR_STR_LONG], verify[EDR_BR_STR_LONG], sealed[EDR_BR_STR_LONG + 28], key[32];
  size_t cap = ref->process_post ? EDR_PS4104_ORIGINAL_MAX + 1u : sizeof(preview);
  uint8_t *plain = ref->process_post ? malloc(cap) : preview;
  uint8_t *post_sealed = NULL, *post_verify = NULL;
  size_t post_sealed_cap = 0u, post_verify_cap = 0u;
  if (!plain) return 0;
  sqlite3_stmt *get = NULL, *write = NULL;
  int ok = 0, pooled = 0;
  if (sqlite3_prepare_v2(s_db, "SELECT body,conflict FROM p0_script_evidence "
      "WHERE candidate_id=?1 AND fact_id=?2", -1, &get, NULL) != SQLITE_OK ||
      sqlite3_bind_text(get, 1, owner, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(get, 2, ref->fact, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_step(get) != SQLITE_ROW || sqlite3_column_type(get, 0) != SQLITE_BLOB ||
      sqlite3_column_type(get, 1) != SQLITE_INTEGER || sqlite3_column_int64(get, 1) ||
      !p0_script_open(scope, owner, ref, sqlite3_column_blob(get, 0), sqlite3_column_bytes(get, 0),
                      plain, cap, &pooled)) goto done;
  if (!pooled) { ok = sqlite3_step(get) == SQLITE_DONE; goto done; }
  const uint8_t *blob = (const uint8_t *)sqlite3_column_blob(get, 0);
  int n = (int)strlen((char *)plain);
  if (ref->process_post) {
    P0ScriptRef inline_ref = *ref;
    inline_ref.first_ns = 0u;
    memcpy(key, blob + P0_POST_CAS_MARK, sizeof(key));
    for (unsigned i = 0; i < 8; ++i)
      inline_ref.first_ns = (inline_ref.first_ns << 8) | blob[P0_POST_CAS_MARK + 32u + i];
    post_sealed_cap = (size_t)n + P0_POST_OVERHEAD;
    post_verify_cap = (size_t)n + 1u;
    post_sealed = malloc(post_sealed_cap);
    post_verify = malloc(post_verify_cap);
    if (!post_sealed || !post_verify) goto done;
    int slen = p0_script_seal(scope, owner, &inline_ref, (const char *)plain, n, NULL, NULL, post_sealed);
    if (slen != n + (int)P0_POST_OVERHEAD ||
        sqlite3_step(get) != SQLITE_DONE || sqlite3_reset(get) != SQLITE_OK ||
        sqlite3_prepare_v2(s_db, "UPDATE p0_script_evidence SET body=?3 "
            "WHERE candidate_id=?1 AND fact_id=?2 AND conflict=0", -1, &write, NULL) != SQLITE_OK ||
        sqlite3_bind_text(write, 1, owner, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_text(write, 2, ref->fact, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_blob(write, 3, post_sealed, slen, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(write) != SQLITE_DONE || sqlite3_changes(s_db) != 1) goto done;
    sqlite3_finalize(write); write = NULL;
    if (sqlite3_step(get) != SQLITE_ROW || sqlite3_column_type(get, 0) != SQLITE_BLOB ||
        sqlite3_column_type(get, 1) != SQLITE_INTEGER || sqlite3_column_int64(get, 1) ||
        sqlite3_column_bytes(get, 0) != slen) goto done;
    const uint8_t *rblob = (const uint8_t *)sqlite3_column_blob(get, 0);
    P0ScriptRef rebound = *ref;
    rebound.first_ns = 0u;
    if (memcmp(rblob, P0_POST_MAGIC, P0_POST_MARK) != 0) goto done;
    for (unsigned i = 0; i < 8; ++i)
      rebound.first_ns = (rebound.first_ns << 8) | rblob[P0_POST_MARK + i];
    if (rebound.first_ns != inline_ref.first_ns ||
        !p0_script_crypt(0, scope, owner, &rebound, NULL, rblob + P0_POST_HEADER, n, post_verify) ||
        CRYPTO_memcmp(plain, post_verify, (size_t)n) != 0 ||
        sqlite3_step(get) != SQLITE_DONE) goto done;
    ok = sqlite3_prepare_v2(s_db, "DELETE FROM p0_script_post_cas WHERE key_id=?1 AND NOT EXISTS("
        "SELECT 1 FROM p0_script_evidence WHERE substr(body,1,12)=" P0_POST_CAS_SQL
        " AND substr(body,13,32)=?1)", -1, &write, NULL) == SQLITE_OK &&
        sqlite3_bind_blob(write, 1, key, sizeof(key), SQLITE_STATIC) == SQLITE_OK &&
        sqlite3_step(write) == SQLITE_DONE && sqlite3_changes(s_db) <= 1;
    goto done;
  }
  memcpy(key, blob + P0_CAS_MARK, sizeof(key));
  if (sqlite3_step(get) != SQLITE_DONE || sqlite3_reset(get) != SQLITE_OK ||
      !p0_script_crypt(1, scope, owner, ref, NULL, plain, n, sealed) ||
      sqlite3_prepare_v2(s_db, "UPDATE p0_script_evidence SET body=?3 "
          "WHERE candidate_id=?1 AND fact_id=?2 AND conflict=0", -1, &write, NULL) != SQLITE_OK ||
      sqlite3_bind_text(write, 1, owner, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(write, 2, ref->fact, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_blob(write, 3, sealed, n + 28, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_step(write) != SQLITE_DONE || sqlite3_changes(s_db) != 1) goto done;
  sqlite3_finalize(write); write = NULL;
  /* Force the old v1 AAD on a fresh read, never the mixed decoder. */
  if (sqlite3_step(get) != SQLITE_ROW || sqlite3_column_type(get, 0) != SQLITE_BLOB ||
      sqlite3_column_type(get, 1) != SQLITE_INTEGER || sqlite3_column_int64(get, 1) ||
      sqlite3_column_bytes(get, 0) != n + 28 ||
      !p0_script_crypt(0, scope, owner, ref, NULL, sqlite3_column_blob(get, 0), n, verify) ||
      CRYPTO_memcmp(plain, verify, (size_t)n) || sqlite3_step(get) != SQLITE_DONE) goto done;
  /* UPDATE does not invoke the ordinary AFTER DELETE last-reference trigger.
   * Only the authenticated key just released is eligible for retirement. */
  ok = sqlite3_prepare_v2(s_db, "DELETE FROM p0_script_cas WHERE key_id=?1 AND NOT EXISTS("
      "SELECT 1 FROM p0_script_evidence WHERE substr(body,1,12)=" P0_CAS_SQL
      " AND substr(body,13,32)=?1)", -1, &write, NULL) == SQLITE_OK &&
      sqlite3_bind_blob(write, 1, key, sizeof(key), SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(write) == SQLITE_DONE && sqlite3_changes(s_db) <= 1;
done:
  sqlite3_finalize(get);
  sqlite3_finalize(write);
  OPENSSL_cleanse(plain, cap);
  if (ref->process_post) free(plain);
  if (post_sealed) { OPENSSL_cleanse(post_sealed, post_sealed_cap); free(post_sealed); }
  if (post_verify) { OPENSSL_cleanse(post_verify, post_verify_cap); free(post_verify); }
  OPENSSL_cleanse(verify, sizeof(verify));
  return ok;
}

static int p0_restore_owner(sqlite3_stmt *st, uint64_t until) {
  EdrAlertWindowQuery q = {0};
  AlertWindowRead read = {0};
  const char *raw, *owner = window_column(st, 0, 159);
  char *scratch = NULL;
  int bytes, restored = 0;
  cJSON *bundle = NULL;
  q.tenant_id = window_column(st, 1, 63);
  q.endpoint_id = window_column(st, 2, 127);
  sqlite3_int64 pid = sqlite3_column_int64(st, 3);
  q.source_time_ns = q.from_ns = sqlite3_column_int64(st, 4);
  q.kind = EDR_ORDINARY_HISTORY_COMMAND;
  q.limit = 200;
  if (!owner || !q.tenant_id || !q.endpoint_id || pid <= 0 || pid > UINT32_MAX ||
      q.source_time_ns <= 0 || !sqlite_decimal_u64(window_column(st, 5, 31), &q.process_start_key) ||
      !sqlite_decimal_u64(window_column(st, 6, 31), &q.process_creation_filetime_100ns) ||
      read_owner_manifest(st, 7, &raw, &bytes, &scratch) != SQLITE_OK) goto done;
  bundle = edr_egress_parse_purpose_object(raw, (size_t)bytes);
  if (!bundle) goto done;
  q.source_event_id = parent_context_text(bundle, "source_event_id");
  q.pid = (uint32_t)pid;
  read.query = &q;
  sqlite_u64_decimal(q.process_start_key, read.start);
  sqlite_u64_decimal(q.process_creation_filetime_100ns, read.birth);
  read.scripts = calloc(1, sizeof(*read.scripts));
  if (!read.scripts || !parent_context_scope_text(q.source_event_id, EDR_BR_ID_LEN)) goto done;
  uint32_t type;
  if (!parent_context_number(bundle, "type", &type)) goto done;
  read.scripts->process_post = type == EDR_EVENT_PROCESS_CREATE;
  read.scripts->count = !read.scripts->process_post;
  if (window_read_owner(&read) || !read.owner[0] || strcmp(read.owner, owner) ||
      window_check_projection(&read)) goto done;
  q.until_ns = read.last_ns;
  if (window_read_post(&read) || read.scan_limited || !read.scripts->anchor_seen || !read.scripts->count) goto done;
  for (unsigned i = 0; i < read.scripts->count; ++i) {
    const P0ScriptRef *ref = &read.scripts->refs[i];
    for (unsigned j = 0; j < i; ++j)
      if (!strcmp(ref->id, read.scripts->refs[j].id) || !strcmp(ref->fact, read.scripts->refs[j].fact)) goto done;
    if (p0_restore_expired(&until) || !p0_restore_ref(&q, owner, ref)) goto done;
  }
  restored = (int)read.scripts->count;
done:
  free(read.scripts);
  cJSON_Delete(bundle);
  sqlite3_free(scratch);
  return restored;
}

static const char *p0_restore_copy(uint64_t cap, uint64_t until) {
  char wal_path[sizeof(s_status.path) + 5];
  snprintf(wal_path, sizeof(wal_path), "%s-wal", s_status.path);
  uint64_t wal = path_size_bytes(wal_path), bytes, page, actual;
  sqlite3_int64 version = p0_restore_number("PRAGMA user_version");
  if (version < 0 || version > 2 || p0_restore_number("PRAGMA cache_spill") ||
      p0_restore_number("SELECT journal_mode='wal' FROM pragma_journal_mode") != 1 ||
      p0_restore_number("SELECT count(*) FROM sqlite_master WHERE type='table' AND name='p0_candidates'") != 1 ||
      p0_restore_number(P0_SCRIPT_INVALID_SCHEMA_SQL))
    return "unsupported cache layout; require an offline WAL cache in format 0..2";
  s_context_store.format = (int)version;
  if (!sqlite_database_page_bytes(&bytes, &page) || bytes > cap || page > cap ||
      sqlite_startup_max_pages(cap / page, &actual) || actual > cap / page ||
      !p0_restore_room(cap, wal)) return "insufficient restore budget for main database and WAL";
  sqlite3_int64 refs = p0_restore_number("SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence' COLLATE NOCASE");
  sqlite3_int64 pool = p0_restore_number("SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas' COLLATE NOCASE");
  sqlite3_int64 post_pool = p0_restore_number("SELECT count(*) FROM sqlite_master WHERE name='p0_script_post_cas' COLLATE NOCASE");
  if (refs == 1) refs = p0_restore_number("SELECT count(*) FROM "
      "(SELECT candidate_id,fact_id,body,conflict FROM p0_script_evidence)");
  if (refs < 0 || pool < 0 || post_pool < 0) return "cannot inspect script tables";
  if (refs) {
    if (!evidence_field_crypto_enabled() || evidence_field_crypto_load_key_locked(0) != 1)
      return "original field encryption key unavailable; preserve copy and supply original key";
    if (!sqlite_physical_write_allow(cap)) return "insufficient physical disk reserve for script restore";
    if (sqlite3_set_authorizer(s_db, p0_restore_authorize, NULL) != SQLITE_OK)
      return "cannot enforce script-only restore writes";
    sqlite3_stmt *st = NULL;
    const char *sql =
        "SELECT p.candidate_id,p.tenant_id,p.endpoint_id,p.pid,p.event_time_ns,p.process_start_key,"
        "p.process_creation_filetime_100ns,a.manifest_json FROM p0_candidates p JOIN artifacts a "
        "ON a.candidate_id=p.candidate_id AND a.artifact_type='p0_context_bundle' "
        "WHERE EXISTS(SELECT 1 FROM p0_script_evidence e WHERE e.candidate_id=p.candidate_id)";
    if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK)
      return "cannot inspect original P0 owners";
    int step;
    while ((step = sqlite3_step(st)) == SQLITE_ROW) {
      int n = p0_restore_owner(st, until);
      if (!n || n > refs || !p0_restore_room(cap, wal)) {
        int code = sqlite3_errcode(s_db);
        sqlite3_finalize(st);
        if (code == SQLITE_AUTH) return "unexpected side effects blocked; inspect script table triggers";
        if (code == SQLITE_FULL) return "restore budget or disk exhausted; preserve copy";
        if (code == SQLITE_CONSTRAINT || code == SQLITE_IOERR)
          return "script restore write failed; inspect copy constraints and storage";
        return !n || n > refs ? "script owner, reference, conflict, or ciphertext verification failed" :
                               "insufficient restore budget for database and WAL growth";
      }
      refs -= n;
    }
    sqlite3_finalize(st);
    if (step != SQLITE_DONE || refs) return "hidden or orphaned script references; preserve copy";
  }
  if (pool && p0_restore_number("SELECT count(*) FROM (SELECT key_id,body FROM p0_script_cas)"))
    return "unverified or orphaned script objects remain; preserve copy";
  if (post_pool && p0_restore_number("SELECT count(*) FROM (SELECT key_id,body FROM p0_script_post_cas)"))
    return "unverified or orphaned post script objects remain; preserve copy";
  return NULL;
}
#endif

int edr_local_evidence_cache_test_p0_restore(const char *path, uint32_t max_db_mb,
                                             uint32_t timeout_ms, char *error, size_t error_cap) {
  if (!error || !error_cap) return -1;
  error[0] = 0;
#ifdef EDR_HAVE_FIELD_AES_GCM
  const char *reason = "require an existing offline copy, positive budget and timeout of 1..600000 ms";
  uint64_t now = evidence_cache_clock_ns(), duration = (uint64_t)timeout_ms * 1000000u;
  if (!path || !*path || strlen(path) >= sizeof(s_status.path) || !max_db_mb || !timeout_ms ||
      timeout_ms > 600000 || !now || now > UINT64_MAX - duration) goto failed;
  uint64_t until = now + duration;
  reason = "cache busy; close the local cache and stop all copy readers and writers";
  if (!evidence_cache_try_query_lock()) goto failed;
  if (s_db || s_context_rollback.db || s_field_crypto.key_state) {
    evidence_cache_unlock();
    goto failed;
  }
  EdrEvidenceCacheStatus saved = s_status;
  int format = s_context_store.format;
  copy_s(s_status.path, sizeof(s_status.path), path);
  reason = "cannot open the existing offline copy for recovery";
  if (sqlite3_open_v2(path, &s_db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK) {
    sqlite3_progress_handler(s_db, 1000, p0_restore_expired, &until);
    reason = "cannot acquire exclusive access; stop copy readers and writers";
    if (sqlite3_exec(s_db, "PRAGMA locking_mode=EXCLUSIVE;PRAGMA synchronous=FULL;"
        "PRAGMA cache_size=-128;PRAGMA cache_spill=OFF;PRAGMA wal_autocheckpoint=0;BEGIN EXCLUSIVE;",
        NULL, NULL, NULL) == SQLITE_OK) {
      reason = p0_restore_copy((uint64_t)max_db_mb * 1048576u, until);
      /* Test binary only. Leave an uncommitted conversion for the next process. */
      if (!reason && getenv("EDR_TEST_P0_RESTORE_EXIT_BEFORE_COMMIT")) _Exit(73);
      if (p0_restore_expired(&until)) reason = "script restore timed out; retry with a larger deadline";
      if (!reason && sqlite3_exec(s_db, "COMMIT;", NULL, NULL, NULL) != SQLITE_OK)
        reason = "script restore commit failed; preserve copy and check disk space";
      if (reason) {
        sqlite3_progress_handler(s_db, 0, NULL, NULL);
        if (!sqlite3_get_autocommit(s_db) && sqlite3_exec(s_db, "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK)
          reason = "script restore rollback failed; preserve and inspect the offline copy";
      }
    }
  }
  if (sqlite3_close(s_db) != SQLITE_OK) reason = "cannot close offline recovery copy";
  s_db = NULL;
  OPENSSL_cleanse(s_field_crypto.key, sizeof(s_field_crypto.key));
  s_field_crypto.key_state = 0;
  s_status = saved;
  s_context_store.format = format;
  evidence_cache_unlock();
  if (!reason) return 0;
failed:
  snprintf(error, error_cap, "%s", reason);
#else
  (void)path; (void)max_db_mb; (void)timeout_ms;
  snprintf(error, error_cap, "field encryption support required to restore script evidence");
#endif
  return -1;
}
