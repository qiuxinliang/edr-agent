/* Included by the cache owner. The isolated writer holds only the explicitly
 * selected lab path. The signed reader can also select an existing linked
 * source fact without authorizing its candidate or inspecting its relatives. */
#define FILE_HISTORY_TTL_NS INT64_C(14400000000000)
#define FILE_HISTORY_POLL_NS UINT64_C(250000000)
#define FILE_HISTORY_PATH_CAP EDR_FILE_WRITE_HISTORY_PATH_CAP
#define FILE_HISTORY_MAX_BYTES 8192u
#define FILE_HISTORY_MAX_ROWS 50u
#define FILE_HISTORY_APP_ID 1162105416  /* EDRH */
#define FILE_HISTORY_MAX_DB_BYTES UINT64_C(1048576)
#define FILE_HISTORY_PHYSICAL_RESERVE (3u * FILE_HISTORY_MAX_DB_BYTES)
#define FILE_HISTORY_SUFFIX ".file-write-history-pilot"
#define FILE_HISTORY_MAX_REFUSALS 64u
#define FILE_HISTORY_WRITE_BATCH 16u
#define FILE_HISTORY_CONTEXT_SCAN_ROWS 1024
#define FILE_HISTORY_CONTEXT_VM_STEPS 200000u
#define FILE_HISTORY_CONTEXT_READ_NS UINT64_C(200000000)
#define FILE_HISTORY_CONTEXT_COLUMNS "SELECT fact_id,manifest_template_json,CASE WHEN " \
    "typeof(manifest_template_json)='text' AND length(CAST(manifest_template_json AS BLOB))<=?5 " \
    "THEN CASE WHEN json_valid(manifest_template_json) THEN json_extract(manifest_template_json," \
    "'$.event_time_ns','$.event_time_ns') END END FROM context_facts "
/* Keep page allocation near the cap for the next batch of original facts. */
#define FILE_HISTORY_REFUSAL_FLOOR_PAGES FILE_HISTORY_WRITE_BATCH

typedef struct {
  char tenant_id[64], endpoint_id[48], source_id[EDR_BR_ID_LEN];
  uint32_t pid;
  uint64_t start_key, birth;
  int64_t event_ns;
} PilotFileSource;

typedef struct {
  PilotFileSource source;
  char path[FILE_HISTORY_PATH_CAP];
  const char *quality;
} PilotFileWrite;

typedef enum {
  FILE_HISTORY_REFUSAL_BUFFER = 1,
  FILE_HISTORY_REFUSAL_PRESSURE,
  FILE_HISTORY_REFUSAL_KINDS
} PilotFileRefusalKind;

typedef struct {
  PilotFileSource source;
  PilotFileRefusalKind reason;
} PilotFileRefusal;

typedef struct {
  uint8_t identity[EDR_SHA256_DIGEST_LEN];
  int64_t timestamp_ns;
  EdrFileWriteRequest request;
} PilotFileRequest;

static struct {
  sqlite3 *db;
  char root[FILE_HISTORY_PATH_CAP];
  uint8_t root_digest[EDR_SHA256_DIGEST_LEN];
  char primary_path[sizeof(s_status.path)];
  char path[sizeof(s_status.path) + sizeof(FILE_HISTORY_SUFFIX)];
  uint64_t primary_limit;
  PilotFileWrite pending[FILE_HISTORY_WRITE_BATCH];
  size_t count;
  PilotFileRequest pending_requests[FILE_HISTORY_WRITE_BATCH];
  size_t request_count;
  PilotFileRefusal pending_refusals[16];
  size_t refusal_count;
  uint64_t next_poll_ns;
  uint64_t next_prune_ns;
  uint64_t refused;
  const char *diagnostic;
} s_file_history;

static atomic_int s_file_history_enabled;
#ifdef _WIN32
static SRWLOCK s_file_history_lock = SRWLOCK_INIT;
static int file_history_try_lock(void) { return TryAcquireSRWLockExclusive(&s_file_history_lock) != 0; }
static void file_history_lock(void) { AcquireSRWLockExclusive(&s_file_history_lock); }
static void file_history_unlock(void) { ReleaseSRWLockExclusive(&s_file_history_lock); }
#else
static pthread_mutex_t s_file_history_lock = PTHREAD_MUTEX_INITIALIZER;
static int file_history_try_lock(void) { return pthread_mutex_trylock(&s_file_history_lock) == 0; }
static void file_history_lock(void) { (void)pthread_mutex_lock(&s_file_history_lock); }
static void file_history_unlock(void) { (void)pthread_mutex_unlock(&s_file_history_lock); }
#endif

static int file_history_text(const char *s, size_t cap) {
  const char *end = s ? memchr(s, 0, cap) : NULL;
  return end && end != s && edr_utf8_text_valid(s, (size_t)(end - s));
}

static int file_history_in_scope(const char *path, const char *root) {
  return edr_file_write_path_in_scope(path, root, strlen(root));
}

static void file_history_request_id(uint8_t *identity, const char *tenant, const char *endpoint,
                                    uint32_t pid, uint64_t start, uint64_t birth, int64_t stamp,
                                    const char *source_id, const char *path) {
  EdrSha256Ctx digest;
  edr_sha256_init(&digest);
  candidate_digest_text(&digest, "edr.file-write-source.v1");
  candidate_digest_text(&digest, tenant);
  candidate_digest_text(&digest, endpoint);
  candidate_digest_u64(&digest, pid);
  candidate_digest_u64(&digest, start);
  candidate_digest_u64(&digest, birth);
  candidate_digest_u64(&digest, (uint64_t)stamp);
  candidate_digest_text(&digest, source_id);
  candidate_digest_text(&digest, path);
  edr_sha256_final(&digest, identity);
}

static void file_history_refused(const char *reason, size_t count) {
  uint64_t old = s_file_history.refused;
  s_file_history.refused = edr_storage_add_bytes(old, count);
  /* Emit in the idle poll or at controlled shutdown. */
  if (!old || ((old ^ s_file_history.refused) > old)) s_file_history.diagnostic = reason;
}

static void file_history_report(void) {
  if (s_file_history.diagnostic) {
    fprintf(stderr, "[file-write-history-pilot] %s, refused=%llu\n", s_file_history.diagnostic,
            (unsigned long long)s_file_history.refused);
    s_file_history.diagnostic = NULL;
  }
}

static int file_history_extra_headroom(uint64_t extra) {
  if (evidence_cache_pressure_active()) return 0;
  char companion[sizeof(s_file_history.primary_path) + 5u];
  snprintf(companion, sizeof(companion), "%s-wal", s_file_history.primary_path);
  uint64_t used = edr_storage_add_bytes(path_size_bytes(s_file_history.primary_path), path_size_bytes(companion));
  snprintf(companion, sizeof(companion), "%s-shm", s_file_history.primary_path);
  used = edr_storage_add_bytes(used, path_size_bytes(companion));
  uint64_t limit = s_file_history.primary_limit;
  const uint64_t reserve = FILE_HISTORY_PHYSICAL_RESERVE + extra;
  return limit >= reserve && used <= limit - reserve &&
         optional_pilot_physical_admit(s_file_history.path, reserve) == 0;
}

static void file_write_history_pilot_open(void) {
  const char *root = getenv(EDR_FILE_WRITE_HISTORY_ROOT_ENV);
  if (!root || !*root) return;
  const size_t len = edr_file_write_scope_length(root);
  if (!len || !manifest_utf8_valid(root)) {
    fprintf(stderr, "[file-write-history-pilot] expected an absolute lab directory below a drive root\n");
    return;
  }
  if (!s_status.path[0]) return;
  file_history_lock();
  for (size_t i = 0; i < len; ++i)
    s_file_history.root[i] = (char)edr_file_write_path_fold((unsigned char)root[i]);
  s_file_history.root[len] = '\0';
  EdrSha256Ctx digest;
  edr_sha256_init(&digest);
  edr_sha256_update(&digest, (const uint8_t *)s_file_history.root, len);
  edr_sha256_final(&digest, s_file_history.root_digest);
  copy_s(s_file_history.primary_path, sizeof(s_file_history.primary_path), s_status.path);
  s_file_history.primary_limit = sqlite_capacity_live_target();
  snprintf(s_file_history.path, sizeof(s_file_history.path), "%s%s", s_status.path, FILE_HISTORY_SUFFIX);
  atomic_store(&s_file_history_enabled, 1);
  file_history_unlock();
}

static void file_history_set_source(PilotFileSource *source, const EdrBehaviorRecord *r) {
  copy_s(source->source_id, sizeof(source->source_id), r->event_id);
  copy_s(source->tenant_id, sizeof(source->tenant_id), r->tenant_id);
  copy_s(source->endpoint_id, sizeof(source->endpoint_id), r->endpoint_id);
  source->pid = r->pid;
  source->start_key = r->process_start_key;
  source->birth = r->process_creation_filetime_100ns;
  source->event_ns = r->event_time_ns;
}

static void file_history_capture_locked(const EdrBehaviorRecord *r, int pressure, int retain_history) {
  if (!s_file_history.path[0] || !file_history_text(r->file_path, sizeof(r->file_path)) ||
      !file_history_in_scope(r->file_path, s_file_history.root)) return;
  EdrWindowsEventPolicy policy;
  edr_windows_event_policy_evaluate(r, &policy);
  if (policy.noisy) return;
  uint64_t birth_ns;
  if (!r->file_actor_generation_validated || !r->pid || !r->process_start_key ||
      !generation_birth_unix_ns(r->process_creation_filetime_100ns, &birth_ns) ||
      r->event_time_ns <= 0 || (uint64_t)r->event_time_ns < birth_ns ||
      r->collector_evidence_gate[0] || !file_history_text(r->event_id, sizeof(r->event_id)) ||
      !file_history_text(r->tenant_id, sizeof(r->tenant_id)) ||
      !file_history_text(r->endpoint_id, sizeof(r->endpoint_id))) {
    if (retain_history) file_history_refused("source identity unavailable", 1u);
    return;
  }
  int path_truncated = edr_behavior_source_field_truncated(r, "source.file_path") ||
                       edr_behavior_source_field_truncated(r, "file_path");
  if (!pressure && !path_truncated && !edr_behavior_p0_source_quality_hard_reject(r) &&
      strlen(r->file_path) < FILE_HISTORY_PATH_CAP && r->kernel_file_write &&
      r->file_write_request.observed && r->file_write_request.event_version <= 1u &&
      s_file_history.request_count < FILE_HISTORY_WRITE_BATCH) {
    PilotFileRequest *request = &s_file_history.pending_requests[s_file_history.request_count++];
    file_history_request_id(request->identity, r->tenant_id, r->endpoint_id, r->pid,
        r->process_start_key, r->process_creation_filetime_100ns, r->event_time_ns, r->event_id, r->file_path);
    request->timestamp_ns = r->event_time_ns;
    request->request = r->file_write_request;
  }
  if (!retain_history) return;
  if (pressure || s_file_history.count == sizeof(s_file_history.pending) / sizeof(s_file_history.pending[0])) {
    file_history_refused(pressure ? "cache pressure" : "pending buffer full", 1u);
    /* Report only refusals with a source and a scoped path. The optional
     * buffer adds no disk work or blocking to the capture path. */
    if (!path_truncated && !edr_behavior_p0_source_quality_hard_reject(r) &&
        s_file_history.refusal_count < sizeof(s_file_history.pending_refusals) /
                                       sizeof(s_file_history.pending_refusals[0])) {
      PilotFileRefusal *refusal = &s_file_history.pending_refusals[s_file_history.refusal_count++];
      file_history_set_source(&refusal->source, r);
      refusal->reason = pressure ? FILE_HISTORY_REFUSAL_PRESSURE : FILE_HISTORY_REFUSAL_BUFFER;
    }
    return;
  }
  PilotFileWrite *row = &s_file_history.pending[s_file_history.count++];
  size_t path_len = strlen(r->file_path);
  const char *quality = !strcmp(r->source_completeness, "COMPLETE") && !r->source_truncated_fields[0] ?
      "observed" : "unconfirmed";
  if (path_truncated) quality = "truncated";
  if (path_len >= sizeof(row->path)) {
    path_len = sizeof(row->path) - 1u;
    while (((unsigned char)r->file_path[path_len] & 0xc0u) == 0x80u) --path_len;
    quality = "truncated";
  }
  memcpy(row->path, r->file_path, path_len);
  row->path[path_len] = '\0';
  row->quality = quality;
  file_history_set_source(&row->source, r);
}

static void file_write_history_pilot_capture(const EdrBehaviorRecord *r, int pressure, int retain_history) {
  /* A P0/ingestion caller holding the main cache lock never waits for disk. */
  if (r->type != EDR_EVENT_FILE_WRITE || (!retain_history && !r->file_write_request.observed) ||
      !atomic_load(&s_file_history_enabled) || !file_history_try_lock()) return;
  file_history_capture_locked(r, pressure, retain_history);
  file_history_unlock();
}

static int file_history_sql_int(sqlite3 *db, const char *sql, sqlite3_int64 *out) {
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &stmt, NULL);
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER) {
      *out = sqlite3_column_int64(stmt, 0);
      rc = SQLITE_OK;
    } else if (rc == SQLITE_ROW || rc == SQLITE_DONE) {
      rc = SQLITE_CORRUPT;
    }
  }
  sqlite3_finalize(stmt);
  return rc;
}

static int file_history_open_flags(int flags) {
#ifdef SQLITE_OPEN_NOFOLLOW
  return flags | SQLITE_OPEN_NOFOLLOW;
#else
  return flags;
#endif
}

static int file_history_open_writer(void) {
  static const char create[] =
      "BEGIN IMMEDIATE;"
      "PRAGMA application_id=1162105416;"
      "CREATE TABLE file_write_history("
      "tenant_id TEXT NOT NULL,endpoint_id TEXT NOT NULL,source_event_id TEXT NOT NULL,"
      "pid INTEGER NOT NULL,process_start_key TEXT NOT NULL,process_birth TEXT NOT NULL,"
      "event_time_ns INTEGER NOT NULL,file_path TEXT NOT NULL,file_path_quality TEXT NOT NULL,"
      "PRIMARY KEY(tenant_id,endpoint_id,source_event_id));"
      "CREATE INDEX file_write_history_scope ON file_write_history("
      "tenant_id,endpoint_id,pid,process_start_key,process_birth,event_time_ns,source_event_id);"
      "CREATE INDEX file_write_history_age ON file_write_history(event_time_ns);"
      "COMMIT;";
  sqlite3 *db = NULL;
  int rc = sqlite3_open_v2(s_file_history.path, &db,
      file_history_open_flags(SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE), NULL);
  sqlite3_int64 app_id = 0, schema_rows = 0, page_size = 0, pages = 0;
  if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA application_id", &app_id);
  if (rc == SQLITE_OK && app_id == 0) {
    rc = file_history_sql_int(db, "SELECT count(*) FROM sqlite_master", &schema_rows);
    if (rc == SQLITE_OK && schema_rows != 0) rc = SQLITE_NOTADB;
    if (rc == SQLITE_OK) rc = sqlite3_exec(db, "PRAGMA page_size=4096", NULL, NULL, NULL);
  } else if (rc == SQLITE_OK && app_id != FILE_HISTORY_APP_ID) {
    rc = SQLITE_NOTADB;
  }
  sqlite3_stmt *journal = NULL;
  if (rc == SQLITE_OK) rc = sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &journal, NULL);
  if (rc == SQLITE_OK) {
    rc = sqlite3_step(journal);
    const char *mode = rc == SQLITE_ROW ? (const char *)sqlite3_column_text(journal, 0) : NULL;
    if (rc == SQLITE_ROW) rc = mode && !strcmp(mode, "delete") ? SQLITE_OK : SQLITE_FORMAT;
  }
  sqlite3_finalize(journal);
  if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA page_size", &page_size);
  if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA max_page_count=256", &pages);
  if (rc == SQLITE_OK && (page_size != 4096 || pages != 256)) rc = SQLITE_FULL;
  if (rc == SQLITE_OK && app_id == 0) rc = sqlite3_exec(db, create, NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
    sqlite3_close(db);
    return rc;
  }
  s_file_history.db = db;
  return SQLITE_OK;
}

static int file_history_bind_scope(sqlite3_stmt *stmt, const char *tenant, const char *endpoint,
                                   uint32_t pid, uint64_t key, uint64_t birth) {
  char start_text[21], birth_text[21];
  snprintf(start_text, sizeof(start_text), "%llu", (unsigned long long)key);
  snprintf(birth_text, sizeof(birth_text), "%llu", (unsigned long long)birth);
  return sqlite3_bind_text(stmt, 1, tenant, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_text(stmt, 2, endpoint, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_int64(stmt, 3, pid) == SQLITE_OK &&
         sqlite3_bind_text(stmt, 4, start_text, -1, SQLITE_TRANSIENT) == SQLITE_OK &&
         sqlite3_bind_text(stmt, 5, birth_text, -1, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int file_history_bind_source(sqlite3_stmt *stmt, const PilotFileSource *source) {
  return file_history_bind_scope(stmt, source->tenant_id, source->endpoint_id, source->pid,
                                 source->start_key, source->birth) &&
         sqlite3_bind_text(stmt, 6, source->source_id, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_int64(stmt, 7, source->event_ns) == SQLITE_OK;
}

static int file_history_bind_record(sqlite3_stmt *stmt, const PilotFileWrite *r) {
  return file_history_bind_source(stmt, &r->source) &&
         sqlite3_bind_text(stmt, 8, r->path, -1, SQLITE_STATIC) == SQLITE_OK &&
         sqlite3_bind_text(stmt, 9, r->quality, -1, SQLITE_STATIC) == SQLITE_OK;
}

static int file_history_flush(int64_t cutoff, int prune) {
  sqlite3_stmt *insert = NULL, *same = NULL, *expire = NULL;
  const char *refusals[FILE_HISTORY_WRITE_BATCH] = {0};
  sqlite3 *db = s_file_history.db;
  int rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
  if (rc != SQLITE_OK) return rc;
  if (prune) {
    rc = sqlite3_prepare_v2(db, "DELETE FROM file_write_history WHERE rowid IN ("
        "SELECT rowid FROM file_write_history WHERE event_time_ns<?1 ORDER BY event_time_ns LIMIT 32)",
        -1, &expire, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(expire, 1, cutoff);
    if (rc == SQLITE_OK) {
      rc = sqlite3_step(expire);
      if (rc == SQLITE_DONE) rc = SQLITE_OK;
    }
  }
  if (rc == SQLITE_OK && s_file_history.count) rc = sqlite3_prepare_v2(db,
      "INSERT INTO file_write_history(tenant_id,endpoint_id,pid,process_start_key,process_birth,"
      "source_event_id,event_time_ns,file_path,file_path_quality) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) "
      "ON CONFLICT(tenant_id,endpoint_id,source_event_id) DO NOTHING", -1, &insert, NULL);
  for (size_t i = 0; rc == SQLITE_OK && i < s_file_history.count; ++i) {
    const PilotFileWrite *row = &s_file_history.pending[i];
    if (row->source.event_ns < cutoff) {
      refusals[i] = "source outside retention";
      continue;
    }
    rc = file_history_bind_record(insert, row) ? sqlite3_step(insert) : SQLITE_ERROR;
    if (rc != SQLITE_DONE) break;
    rc = sqlite3_reset(insert);
    if (rc != SQLITE_OK || sqlite3_changes(db)) continue;
    if (!same) rc = sqlite3_prepare_v2(db,
        "SELECT pid=?3 AND process_start_key=?4 AND process_birth=?5 AND event_time_ns=?7 "
        "AND file_path=?8 AND file_path_quality=?9 FROM file_write_history "
        "WHERE tenant_id=?1 AND endpoint_id=?2 AND source_event_id=?6", -1, &same, NULL);
    if (rc != SQLITE_OK) break;
    rc = file_history_bind_record(same, row) ? sqlite3_step(same) : SQLITE_ERROR;
    if (rc != SQLITE_ROW) break;
    if (!sqlite3_column_int(same, 0)) refusals[i] = "conflicting source identity";
    rc = sqlite3_reset(same);
  }
  sqlite3_finalize(expire);
  sqlite3_finalize(insert);
  sqlite3_finalize(same);
  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
    (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  } else {
    /* Counts describe the committed outcome. A whole-batch retry must not
     * report per-source refusals twice. */
    for (size_t i = 0; i < s_file_history.count; ++i) {
      if (refusals[i]) file_history_refused(refusals[i], 1u);
    }
  }
  return rc;
}

static int file_history_refusal_table_exists(sqlite3 *db, sqlite3_int64 *present) {
  return file_history_sql_int(db, "SELECT EXISTS(SELECT 1 FROM sqlite_master "
      "WHERE type='table' AND name='file_write_history_refusals')", present);
}

static int file_history_reclaim_refusals(sqlite3 *db) {
  sqlite3_int64 present = 0;
  /* Only release the optional table, and only after a fact transaction
   * exceeded capacity. Its pages can then be reused by normal history. */
  if (file_history_refusal_table_exists(db, &present) != SQLITE_OK || !present) return 0;
  const int rc = sqlite3_exec(db, "DROP TABLE file_write_history_refusals", NULL, NULL, NULL);
  if (rc != SQLITE_OK) return 0;
  fprintf(stderr, "[file-write-history-pilot] refusal records released after history write reached capacity\n");
  return 1;
}

/* Follow the fact commit in a separate transaction. A busy/full side store
 * or a failed auxiliary write must never roll back ordinary history rows. */
static int file_history_flush_refusals(int64_t cutoff) {
  sqlite3 *db = s_file_history.db;
  sqlite3_int64 present = 0;
  int rc = file_history_refusal_table_exists(db, &present);
  if (rc != SQLITE_OK) return rc;
  int append = s_file_history.refusal_count != 0u;
  int append_at_capacity = 0;
  if (append) {
    sqlite3_int64 pages = 0, free_pages = 0;
    rc = file_history_sql_int(db, "PRAGMA page_count", &pages);
    if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA freelist_count", &free_pages);
    if (rc != SQLITE_OK) return rc;
    /* The writer has already verified 4 KiB pages and the 1 MiB cap. */
    const sqlite3_int64 max_pages = (sqlite3_int64)(FILE_HISTORY_MAX_DB_BYTES / UINT64_C(4096));
    sqlite3_int64 available = max_pages - (pages - free_pages);
    if (available <= FILE_HISTORY_REFUSAL_FLOOR_PAGES) {
      if (!present) return SQLITE_FULL;
      append = 0;
      append_at_capacity = 1;
    }
  }
  if (!present) {
    size_t i = 0;
    while (i < s_file_history.refusal_count &&
           s_file_history.pending_refusals[i].source.event_ns < cutoff) ++i;
    if (i == s_file_history.refusal_count) return SQLITE_OK;
  }
  rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
  if (rc != SQLITE_OK) return rc;
  if (!present) rc = sqlite3_exec(db, "CREATE TABLE IF NOT EXISTS file_write_history_refusals("
      "root_digest BLOB NOT NULL,tenant_id TEXT NOT NULL,endpoint_id TEXT NOT NULL,"
      "pid INTEGER NOT NULL,process_start_key TEXT NOT NULL,process_birth TEXT NOT NULL,"
      "source_event_id TEXT NOT NULL,event_time_ns INTEGER NOT NULL,reason INTEGER NOT NULL,"
      "UNIQUE(root_digest,tenant_id,endpoint_id,pid,process_start_key,process_birth,"
      "source_event_id,reason))", NULL, NULL, NULL);

  sqlite3_stmt *expire = NULL, *insert = NULL, *bound = NULL;
  if (rc == SQLITE_OK) rc = sqlite3_prepare_v2(db, "DELETE FROM file_write_history_refusals "
      "WHERE event_time_ns<?1", -1, &expire, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_bind_int64(expire, 1, cutoff);
  if (rc == SQLITE_OK && (rc = sqlite3_step(expire)) == SQLITE_DONE) rc = SQLITE_OK;
  if (rc == SQLITE_OK && append)
    rc = sqlite3_prepare_v2(db, "INSERT INTO file_write_history_refusals("
        "tenant_id,endpoint_id,pid,process_start_key,process_birth,source_event_id,event_time_ns,"
        "root_digest,reason) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9) ON CONFLICT DO NOTHING",
        -1, &insert, NULL);
  for (size_t i = 0; rc == SQLITE_OK && append && i < s_file_history.refusal_count; ++i) {
    const PilotFileRefusal *refusal = &s_file_history.pending_refusals[i];
    if (refusal->source.event_ns < cutoff) continue;
    if (!file_history_bind_source(insert, &refusal->source)) {
      rc = SQLITE_ERROR;
      break;
    }
    rc = sqlite3_bind_blob(insert, 8, s_file_history.root_digest, EDR_SHA256_DIGEST_LEN, SQLITE_STATIC);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int(insert, 9, refusal->reason);
    if (rc == SQLITE_OK && (rc = sqlite3_step(insert)) == SQLITE_DONE) rc = sqlite3_reset(insert);
  }

  if (rc == SQLITE_OK && append)
    rc = sqlite3_prepare_v2(db, "DELETE FROM file_write_history_refusals WHERE rowid IN ("
        "SELECT rowid FROM file_write_history_refusals ORDER BY event_time_ns DESC,rowid DESC "
        "LIMIT -1 OFFSET ?1)", -1, &bound, NULL);
  if (rc == SQLITE_OK && bound) rc = sqlite3_bind_int(bound, 1, FILE_HISTORY_MAX_REFUSALS);
  if (rc == SQLITE_OK && bound && (rc = sqlite3_step(bound)) == SQLITE_DONE) rc = SQLITE_OK;
  sqlite3_finalize(bound);
  sqlite3_finalize(insert);
  sqlite3_finalize(expire);
  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
  if (rc != SQLITE_OK) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  return rc == SQLITE_OK && append_at_capacity ? SQLITE_FULL : rc;
}

#include "file_write_request_pilot.inc"

static void file_history_poll_locked(uint64_t now) {
  if (!s_file_history.path[0] || now < s_file_history.next_poll_ns) return;
  int prune = now >= s_file_history.next_prune_ns;
  int has_pending = s_file_history.count || s_file_history.refusal_count || s_file_history.request_count;
  if (!has_pending && prune && !s_file_history.db) {
    s_file_history.next_prune_ns = now + UINT64_C(60000000000);
    uint64_t bytes = path_size_bytes(s_file_history.path);
    if (bytes == 0u || bytes == UINT64_MAX) return;
  }
  if (!has_pending && !prune) return;
  s_file_history.next_poll_ns = now + FILE_HISTORY_POLL_NS;
  if (!file_history_extra_headroom(0)) {
    if (s_file_history.count) file_history_refused("disk or cache headroom unavailable", s_file_history.count);
  } else {
    int rc = s_file_history.db ? SQLITE_OK : file_history_open_writer();
    if (rc == SQLITE_OK) {
      int64_t wall = now_unix_ns();
      int64_t cutoff = wall > FILE_HISTORY_TTL_NS ? wall - FILE_HISTORY_TTL_NS : 0;
      if (s_file_history.count || prune) {
        rc = file_history_flush(cutoff, prune);
        if (rc == SQLITE_FULL && file_history_reclaim_requests(s_file_history.db))
          rc = file_history_flush(cutoff, prune);
        if (rc == SQLITE_FULL && file_history_reclaim_refusals(s_file_history.db))
          rc = file_history_flush(cutoff, prune);
      }
      if (rc == SQLITE_OK && (s_file_history.refusal_count || prune)) {
        int refusal_rc = file_history_flush_refusals(cutoff);
        if (refusal_rc != SQLITE_OK)
          fprintf(stderr, "[file-write-history-pilot] refusal persistence failed: %s\n",
                  sqlite3_errstr(refusal_rc));
      }
      if (rc == SQLITE_OK && (s_file_history.request_count || prune) &&
          file_history_flush_requests(cutoff, prune) != SQLITE_OK)
        fprintf(stderr, "[file-write-history-pilot] optional write-request evidence unavailable\n");
    }
    if (rc != SQLITE_OK) {
      if (s_file_history.count) file_history_refused(sqlite3_errstr(rc), s_file_history.count);
      else fprintf(stderr, "[file-write-history-pilot] expiry failed: %s\n", sqlite3_errstr(rc));
    }
    s_file_history.refusal_count = 0;
    if (s_file_history.db && !sqlite3_get_autocommit(s_file_history.db)) {
      sqlite3_close(s_file_history.db);
      s_file_history.db = NULL;
    }
  }
  if (prune || s_file_history.next_prune_ns == 0)
    s_file_history.next_prune_ns = now + UINT64_C(60000000000);
  s_file_history.count = 0;
  s_file_history.request_count = 0;
}

void edr_local_evidence_cache_poll_file_write_history_pilot(void) {
  if (!atomic_load(&s_file_history_enabled) || !file_history_try_lock()) return;
  file_history_poll_locked(edr_monotonic_ns());
  file_history_report();
  file_history_unlock();
}

static void file_write_history_pilot_close(void) {
  if (!atomic_exchange(&s_file_history_enabled, 0)) return;
  /* Only cache lifecycle calls wait on this lock. A running maintenance
   * turn never acquires the original cache mutex. */
  file_history_lock();
  if (s_file_history.count || s_file_history.refusal_count || s_file_history.request_count) {
    s_file_history.next_poll_ns = 0;
    file_history_poll_locked(edr_monotonic_ns());
  }
  file_history_report();
  if (s_file_history.db) sqlite3_close(s_file_history.db);
  memset(&s_file_history, 0, sizeof(s_file_history));
  file_history_unlock();
}

static int file_history_add_decimal(cJSON *object, const char *name, uint64_t value) {
  char text[21];
  snprintf(text, sizeof(text), "%llu", (unsigned long long)value);
  return cJSON_AddStringToObject(object, name, text) != NULL;
}

static int file_history_show_scope(cJSON *scope, const EdrFileWriteHistoryQuery *q) {
  return cJSON_AddStringToObject(scope, "tenant_id", q->tenant_id) &&
         cJSON_AddStringToObject(scope, "endpoint_id", q->endpoint_id) &&
         cJSON_AddNumberToObject(scope, "pid", q->pid) &&
         file_history_add_decimal(scope, "process_start_key", q->process_start_key) &&
         file_history_add_decimal(scope, "process_creation_filetime_100ns", q->process_creation_filetime_100ns) &&
         file_history_add_decimal(scope, "from_ns", (uint64_t)q->from_ns) &&
         file_history_add_decimal(scope, "until_ns", (uint64_t)q->until_ns) &&
         cJSON_AddNumberToObject(scope, "limit", q->limit) &&
         cJSON_AddNumberToObject(scope, "max_bytes", q->max_bytes);
}

static const char *file_history_sql_text(sqlite3_stmt *stmt, int column, size_t cap) {
  if (sqlite3_column_type(stmt, column) != SQLITE_TEXT) return NULL;
  const char *s = (const char *)sqlite3_column_text(stmt, column);
  int len = sqlite3_column_bytes(stmt, column);
  return len > 0 && (size_t)len < cap && edr_utf8_text_valid(s, (size_t)len) ? s : NULL;
}

static int file_history_query_error(int rc) {
  return rc == SQLITE_BUSY || rc == SQLITE_LOCKED ? EDR_PARENT_CONTEXT_ERROR_BUSY :
                                                   EDR_PARENT_CONTEXT_ERROR_STORAGE;
}

typedef struct {
  char id[EDR_BR_ID_LEN], path[FILE_HISTORY_PATH_CAP];
  int64_t ns;
  const char *quality;
  int sidecar_prefix;
} FileHistoryReadRow;

typedef struct {
  FileHistoryReadRow *rows;
  size_t count, capacity;
  int partial;
} FileHistoryReadRows;

static int file_history_read_add(FileHistoryReadRows *result, const char *id,
                                 int64_t ns, const char *path, const char *quality) {
  if (result->count == result->capacity) {
    size_t cap = result->capacity ? 2 * result->capacity : FILE_HISTORY_MAX_ROWS;
    FileHistoryReadRow *rows = realloc(result->rows, cap * sizeof(*rows));
    if (!rows) return 0;
    result->rows = rows;
    result->capacity = cap;
  }
  FileHistoryReadRow *row = &result->rows[result->count++];
  copy_s(row->id, sizeof(row->id), id);
  copy_s(row->path, sizeof(row->path), path);
  row->ns = ns;
  row->quality = quality;
  row->sidecar_prefix = 0;
  return 1;
}

static int file_history_source_order(const void *a, const void *b) {
  const FileHistoryReadRow *left = a, *right = b;
  return strcmp(left->id, right->id);
}

static int file_history_time_order(const void *a, const void *b) {
  const FileHistoryReadRow *left = a, *right = b;
  if (left->ns != right->ns) return left->ns < right->ns ? -1 : 1;
  return file_history_source_order(a, b);
}

static void file_history_reconcile(FileHistoryReadRows *result, size_t sidecar_count, int sidecar_only) {
  if (result->count < 2u) {
    if (sidecar_only) result->count = sidecar_count;
    return;
  }
  for (size_t i = 0u; i < sidecar_count; ++i) result->rows[i].sidecar_prefix = 1;
  qsort(result->rows, result->count, sizeof(*result->rows), file_history_source_order);
  size_t kept = 0u;
  for (size_t i = 0u; i < result->count;) {
    FileHistoryReadRow *first = &result->rows[i++];
    int conflict = 0;
    while (i < result->count && !strcmp(first->id, result->rows[i].id)) {
      const FileHistoryReadRow *duplicate = &result->rows[i++];
      if (first->ns != duplicate->ns || strcmp(first->path, duplicate->path)) conflict = 1;
      first->sidecar_prefix |= duplicate->sidecar_prefix;
      /* The legacy projection can make fewer claims about the same path. */
      if (!strcmp(duplicate->quality, "truncated") ||
          (!strcmp(first->quality, "observed") && !strcmp(duplicate->quality, "unconfirmed")))
        first->quality = duplicate->quality;
    }
    if (conflict) result->partial = 1;
    else if (!sidecar_only || first->sidecar_prefix) result->rows[kept++] = *first;
  }
  result->count = kept;
  qsort(result->rows, kept, sizeof(*result->rows), file_history_time_order);
}

static int file_history_sidecar_missing(const char *path) {
#ifdef _WIN32
  wchar_t wide[sizeof(s_file_history.path)];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide,
                           (int)(sizeof(wide) / sizeof(*wide)))) return 0;
  if (GetFileAttributesW(wide) != INVALID_FILE_ATTRIBUTES) return 0;
  DWORD error = GetLastError();
  return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
#else
  struct stat st;
  return lstat(path, &st) != 0 && errno == ENOENT;
#endif
}

typedef struct {
  uint64_t start;
  unsigned calls;
} FileHistoryReadBudget;

static int file_history_read_interrupted(void *opaque) {
  FileHistoryReadBudget *budget = opaque;
  uint64_t now = edr_monotonic_ns();
  return ++budget->calls >= FILE_HISTORY_CONTEXT_VM_STEPS / 100u ||
         (budget->start && now >= budget->start && now - budget->start >= FILE_HISTORY_CONTEXT_READ_NS);
}

static int file_history_read_sidecar_row(sqlite3_stmt *stmt, const EdrFileWriteHistoryQuery *q,
    const char *lab_root, int64_t from, uint64_t birth_ns, FileHistoryReadRows *result) {
  int64_t ns = sqlite3_column_int64(stmt, 1);
  const char *id = file_history_sql_text(stmt, 0, EDR_BR_ID_LEN);
  const char *path = file_history_sql_text(stmt, 2, FILE_HISTORY_PATH_CAP);
  const char *quality = file_history_sql_text(stmt, 3, 16u);
  if (!id || !path || !quality || !file_history_in_scope(path, lab_root) ||
      (strcmp(quality, "observed") && strcmp(quality, "unconfirmed") && strcmp(quality, "truncated")) ||
      sqlite3_column_type(stmt, 1) != SQLITE_INTEGER || ns < from ||
      ns > q->until_ns || (uint64_t)ns < birth_ns) return SQLITE_CORRUPT;
  const char *label = !strcmp(quality, "observed") ? "observed" :
                      !strcmp(quality, "unconfirmed") ? "unconfirmed" : "truncated";
  return file_history_read_add(result, id, ns, path, label) ? SQLITE_OK : SQLITE_NOMEM;
}

/* The selected sidecar prefix is capped by the response limit. Check each
 * linked source against the sidecar's unique source key, including rows
 * outside that prefix, before trusting that source in the merged response. */
static int file_history_recheck_sidecar(const char *path, const EdrFileWriteHistoryQuery *q,
    const char *lab_root, int64_t from, uint64_t birth_ns, FileHistoryReadRows *result,
    size_t first_linked, FileHistoryReadBudget *budget) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_open_v2(path, &db, file_history_open_flags(SQLITE_OPEN_READONLY), NULL);
  if (rc != SQLITE_OK) goto done;
  sqlite3_progress_handler(db, 100, file_history_read_interrupted, budget);
  rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
  if (rc != SQLITE_OK) goto done;
  sqlite3_int64 app_id;
  rc = file_history_sql_int(db, "PRAGMA application_id", &app_id);
  if (rc != SQLITE_OK) goto done;
  if (app_id != FILE_HISTORY_APP_ID) { rc = SQLITE_CORRUPT; goto done; }
  rc = sqlite3_prepare_v2(db, "SELECT source_event_id,event_time_ns,file_path,file_path_quality "
      "FROM file_write_history WHERE tenant_id=?1 AND endpoint_id=?2 AND pid=?3 "
      "AND process_start_key=?4 AND process_birth=?5 AND event_time_ns>=?6 AND event_time_ns<=?7 "
      "AND source_event_id=?8", -1, &stmt, NULL);
  if (rc != SQLITE_OK) goto done;
  if (!file_history_bind_scope(stmt, q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
          q->process_creation_filetime_100ns) ||
      sqlite3_bind_int64(stmt, 6, from) != SQLITE_OK || sqlite3_bind_int64(stmt, 7, q->until_ns) != SQLITE_OK) {
    rc = SQLITE_ERROR;
    goto done;
  }
  size_t end = result->count;
  for (size_t i = first_linked; i < end; ++i) {
    sqlite3_reset(stmt);
    rc = sqlite3_bind_text(stmt, 8, result->rows[i].id, -1, SQLITE_TRANSIENT);
    if (rc != SQLITE_OK) goto done;
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) continue;
    if (rc != SQLITE_ROW) goto done;
    rc = file_history_read_sidecar_row(stmt, q, lab_root, from, birth_ns, result);
    if (rc != SQLITE_OK) goto done;
  }
  rc = SQLITE_OK;
done:
  sqlite3_finalize(stmt);
  sqlite3_close(db);
  return rc;
}

/* Scope the source before following any edge. A retained owner supplies
 * evidence of a committed fact, never a PID, generation or path selector. */
static int file_history_read_context_row(sqlite3_stmt *facts, sqlite3_stmt *link,
    EdrBehaviorRecord *source, const EdrFileWriteHistoryQuery *q, const char *lab_root,
    const char *start_key, const char *creation, int64_t from, uint64_t birth_ns,
    FileHistoryReadRows *result) {
  const char *fid = file_history_sql_text(facts, 0, 65u);
  const char *raw = file_history_sql_text(facts, 1, EDR_EVIDENCE_MANIFEST_MAX_BYTES + 1u);
  int64_t ns;
  if (!fid || !raw || !authorized_context_timestamp(facts, 2, &ns) ||
      ns < from || ns > q->until_ns || (uint64_t)ns < birth_ns) return SQLITE_OK;
  cJSON *event = edr_egress_parse_purpose_object(raw, strlen(raw));
  const char *schema = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "schema"));
  const char *key = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "process_start_key"));
  const char *birth = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "process_creation_filetime_100ns"));
  const char *generation = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "process_generation_source"));
  const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "source_event_id"));
  const char *path = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "path"));
  const char *quality = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "source_completeness"));
  const char *omitted = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(event, "source_truncated_fields"));
  int rc = SQLITE_OK;
  if (!schema || strcmp(schema, "p0_post_context_event.v1") ||
      !cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(event, "candidate_id")) ||
      cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(event, "type")) != EDR_EVENT_FILE_WRITE ||
      cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(event, "pid")) != q->pid ||
      !key || strcmp(key, start_key) || !birth || strcmp(birth, creation) ||
      /* These three labels come from successful file actor binding. Older
       * unlabelled/source-record tuples do not prove that check occurred. */
      !generation || (strcmp(generation, "etw_start_key_live_telemetry") &&
                      strcmp(generation, "file_activity_pid_event_time_live_telemetry") &&
                      strcmp(generation, "file_activity_process_tree_cache_generation")) ||
      !file_history_text(id, sizeof(source->event_id)) || !file_history_text(path, EDR_BR_STR_LONG) ||
      !file_history_in_scope(path, lab_root) || !quality || !omitted ||
      !strcmp(quality, "NOT_EVALUABLE") || strlen(omitted) >= sizeof(source->source_truncated_fields))
    goto done;

  char origin[65], expected[65], candidate[160];
  copy_s(source->event_id, sizeof(source->event_id), id);
  artifact_source_identity_for(source, origin, sizeof(origin));
  if (context_fact_id_for_identity(q->endpoint_id, q->tenant_id, origin, raw, expected) ||
      strcmp(fid, expected)) goto done;
  candidate_id_for(source, candidate, sizeof(candidate));
  sqlite3_reset(link);
  if (sqlite3_bind_text(link, 1, fid, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_text(link, 2, origin, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_text(link, 3, candidate, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int64(link, 9, ns) != SQLITE_OK) {
    rc = SQLITE_ERROR;
    goto done;
  }
  rc = sqlite3_step(link);
  sqlite3_reset(link);
  if (rc == SQLITE_DONE) {
    rc = SQLITE_OK;
    goto done;
  }
  if (rc != SQLITE_ROW) goto done;
  copy_s(source->source_truncated_fields, sizeof(source->source_truncated_fields), omitted);
  int cut = edr_behavior_source_field_truncated(source, "source.file_path") ||
            edr_behavior_source_field_truncated(source, "file_path");
  char bounded[FILE_HISTORY_PATH_CAP];
  size_t len = strlen(path);
  if (len >= sizeof(bounded)) {
    len = sizeof(bounded) - 1u;
    while (((unsigned char)path[len] & 0xc0u) == 0x80u) --len;
    cut = 1;
  }
  memcpy(bounded, path, len);
  bounded[len] = '\0';
  /* A v1 context path has no format-level observed-target claim. */
  const char *label = cut ? "truncated" : "unconfirmed";
  rc = file_history_in_scope(bounded, lab_root) && !file_history_read_add(result, id, ns, bounded, label)
      ? SQLITE_NOMEM : SQLITE_OK;
done:
  cJSON_Delete(event);
  return rc;
}

/* When the physical scan ends at its row budget, an older committed edge
 * can still contradict a selected sidecar fact. Find these existing links
 * by owner and source, independently of how many other facts were written. */
static int file_history_check_context_sources(sqlite3 *db, int format, sqlite3_stmt *link,
    EdrBehaviorRecord *source, const EdrFileWriteHistoryQuery *q, const char *lab_root,
    const char *start_key, const char *creation, int64_t from, uint64_t birth_ns,
    FileHistoryReadRows *result, size_t sidecar_count) {
  static const char owners_sql[] = "SELECT candidate_id FROM p0_candidates "
      "INDEXED BY idx_candidates_query_scope_time WHERE endpoint_id=?1 AND tenant_id=?2 "
      "AND event_time_ns<=?3 AND (context_post_until_ns>=?4 OR context_post_until_ns IS NULL "
      "OR context_post_until_ns=0) AND local_retention_state='retained' "
      "ORDER BY event_time_ns DESC LIMIT ?5";
  static const char legacy_sql[] = FILE_HISTORY_CONTEXT_COLUMNS
      "WHERE fact_id=(SELECT fact_id FROM candidate_context_refs WHERE artifact_id=?1)";
  static const char compact_sql[] = FILE_HISTORY_CONTEXT_COLUMNS
      "WHERE fact_id IN (SELECT fact_id FROM candidate_context_refs WHERE artifact_id=?1 "
      "UNION SELECT f.fact_id FROM context_candidates c JOIN compact_context_refs r ON r.candidate_key=c.id "
      "JOIN context_fact_keys f ON f.id=r.fact_key WHERE c.candidate_id=?2 AND r.source_identity=?3 "
      "UNION SELECT f.fact_id FROM compact_context_refs r JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.artifact_override=?1)";
  static const char compact_ranges_sql[] = FILE_HISTORY_CONTEXT_COLUMNS
      "WHERE fact_id IN (SELECT fact_id FROM candidate_context_refs WHERE artifact_id=?1 "
      "UNION SELECT f.fact_id FROM context_candidates c JOIN compact_context_refs r ON r.candidate_key=c.id "
      "JOIN context_fact_keys f ON f.id=r.fact_key WHERE c.candidate_id=?2 AND r.source_identity=?3 "
      "UNION SELECT f.fact_id FROM compact_context_refs r JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.artifact_override=?1 "
      "UNION SELECT f.fact_id FROM compact_context_owner_ranges g JOIN context_candidates c ON c.candidate_id=?2 "
      "JOIN context_fact_keys f ON f.id=g.fact_key "
      "WHERE g.source_identity=?3 AND g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id)";
  const char *facts_sql = format >= 3 ? compact_ranges_sql : (format ? compact_sql : legacy_sql);
  sqlite3_stmt *owners = NULL, *facts = NULL;
  int rc = sqlite3_prepare_v2(db, owners_sql, -1, &owners, NULL);
  if (rc != SQLITE_OK) goto done;
  rc = sqlite3_prepare_v2(db, facts_sql, -1, &facts, NULL);
  if (rc != SQLITE_OK) goto done;
  if (sqlite3_bind_text(owners, 1, q->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(owners, 2, q->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int64(owners, 3, q->until_ns) != SQLITE_OK ||
      sqlite3_bind_int64(owners, 4, from) != SQLITE_OK ||
      sqlite3_bind_int(owners, 5, FILE_HISTORY_CONTEXT_SCAN_ROWS + 1) != SQLITE_OK ||
      sqlite3_bind_int(facts, 5, EDR_EVIDENCE_MANIFEST_MAX_BYTES) != SQLITE_OK) {
    rc = SQLITE_ERROR;
    goto done;
  }
  char origins[FILE_HISTORY_MAX_ROWS][65];
  for (size_t i = 0u; i < sidecar_count; ++i) {
    copy_s(source->event_id, sizeof(source->event_id), result->rows[i].id);
    artifact_source_identity_for(source, origins[i], sizeof(origins[i]));
  }
  int scanned = 0;
  while ((rc = sqlite3_step(owners)) == SQLITE_ROW) {
    if (scanned++ == FILE_HISTORY_CONTEXT_SCAN_ROWS) { rc = SQLITE_INTERRUPT; goto done; }
    const char *owner = file_history_sql_text(owners, 0, 160u);
    if (!owner) { rc = SQLITE_CORRUPT; goto done; }
    for (size_t i = 0u; i < sidecar_count; ++i) {
      char artifact[256];
      snprintf(artifact, sizeof(artifact), "%s:post_context:%s", owner, origins[i]);
      sqlite3_reset(facts);
      rc = sqlite3_bind_text(facts, 1, artifact, -1, SQLITE_TRANSIENT);
      if (rc != SQLITE_OK) goto done;
      if (format) {
        unsigned char digest[EDR_SHA256_DIGEST_LEN];
        for (size_t byte = 0u; byte < sizeof(digest); ++byte) {
          unsigned char hi = (unsigned char)origins[i][byte * 2u];
          unsigned char lo = (unsigned char)origins[i][byte * 2u + 1u];
          digest[byte] = (unsigned char)(((hi <= '9' ? hi - '0' : hi - 'a' + 10) << 4) |
                                         (lo <= '9' ? lo - '0' : lo - 'a' + 10));
        }
        if (sqlite3_bind_text(facts, 2, owner, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_blob(facts, 3, digest, sizeof(digest), SQLITE_TRANSIENT) != SQLITE_OK) {
          rc = SQLITE_ERROR;
          goto done;
        }
      }
      while ((rc = sqlite3_step(facts)) == SQLITE_ROW) {
        rc = file_history_read_context_row(facts, link, source, q, lab_root, start_key, creation,
                                           from, birth_ns, result);
        if (rc != SQLITE_OK) goto done;
      }
      if (rc != SQLITE_DONE) goto done;
    }
  }
  if (rc == SQLITE_DONE) rc = SQLITE_OK;
done:
  sqlite3_finalize(owners);
  sqlite3_finalize(facts);
  return rc;
}

static int file_history_read_context(const char *primary, const EdrFileWriteHistoryQuery *q,
    const char *lab_root, int64_t from, uint64_t birth_ns, FileHistoryReadRows *result,
    FileHistoryReadBudget *budget, size_t sidecar_count) {
  if (from > q->until_ns) return SQLITE_OK;
  static const char prefix[] = FILE_HISTORY_CONTEXT_COLUMNS "INDEXED BY idx_context_facts_ep_time "
      "WHERE endpoint_id=?1 AND tenant_id=?2 AND updated_ns";
  static const char *const order[] = {">=?3 ORDER BY updated_ns LIMIT ?4",
                                      "<?3 ORDER BY updated_ns DESC LIMIT ?4"};
  static const char link_sql[] = "SELECT 1 FROM context_reference_projection r JOIN p0_candidates p "
      "ON p.candidate_id=r.candidate_id WHERE r.fact_id=?1 AND r.upload_status='local_manifest' "
      "AND p.endpoint_id=?4 AND p.tenant_id=?5 AND p.local_retention_state='retained' "
      "AND r.artifact_id=r.candidate_id||':post_context:'||?2 "
      "AND CASE WHEN json_valid(r.candidate_id_json) THEN json_extract(r.candidate_id_json,'$')=r.candidate_id END "
      "AND NOT EXISTS(SELECT 1 FROM p0_candidates a WHERE a.candidate_id=?3 "
      "AND a.endpoint_id=?4 AND a.tenant_id=?5 AND a.pid=?6 AND a.process_start_key=?7 "
      "AND a.process_creation_filetime_100ns=?8 AND a.event_time_ns=?9) LIMIT 1";
  sqlite3 *db = NULL;
  sqlite3_stmt *facts = NULL, *link = NULL;
  EdrBehaviorRecord *source = NULL;
  int rc = sqlite3_open_v2(primary, &db, file_history_open_flags(SQLITE_OPEN_READONLY), NULL);
  if (rc != SQLITE_OK) goto done;
  sqlite3_limit(db, SQLITE_LIMIT_LENGTH, EDR_EVIDENCE_MANIFEST_MAX_BYTES + 4096u);
  sqlite3_progress_handler(db, 100, file_history_read_interrupted, budget);
  rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
  if (rc != SQLITE_OK) goto done;
  EdrContextStore shape;
  if (edr_context_store_check_format(&shape, db) != 0) { rc = SQLITE_CORRUPT; goto done; }
  rc = sqlite3_prepare_v2(db, link_sql, -1, &link, NULL);
  if (rc != SQLITE_OK) goto done;
  source = calloc(1u, sizeof(*source));
  if (!source) { rc = SQLITE_NOMEM; goto done; }
  copy_s(source->endpoint_id, sizeof(source->endpoint_id), q->endpoint_id);
  copy_s(source->tenant_id, sizeof(source->tenant_id), q->tenant_id);
  char start_key[21], creation[21];
  snprintf(start_key, sizeof(start_key), "%llu", (unsigned long long)q->process_start_key);
  snprintf(creation, sizeof(creation), "%llu", (unsigned long long)q->process_creation_filetime_100ns);
  if (sqlite3_bind_text(link, 4, q->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(link, 5, q->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int64(link, 6, q->pid) != SQLITE_OK ||
      sqlite3_bind_text(link, 7, start_key, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(link, 8, creation, -1, SQLITE_STATIC) != SQLITE_OK) {
    rc = SQLITE_ERROR;
    goto done;
  }
  /* updated_ns is the write clock. Seek near the original source interval
   * first, but look past its end for late writes and behind it for clock
   * skew. Only the original event timestamp authorizes a returned row. */
  int scan_limited = 0;
  for (size_t pass = 0u; pass < sizeof(order) / sizeof(*order); ++pass) {
    char sql[sizeof(prefix) + 48u];
    snprintf(sql, sizeof(sql), "%s%s", prefix, order[pass]);
    rc = sqlite3_prepare_v2(db, sql, -1, &facts, NULL);
    if (rc != SQLITE_OK) goto done;
    if (sqlite3_bind_text(facts, 1, q->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_text(facts, 2, q->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int64(facts, 3, from) != SQLITE_OK ||
        sqlite3_bind_int(facts, 4, FILE_HISTORY_CONTEXT_SCAN_ROWS + 1) != SQLITE_OK ||
        sqlite3_bind_int(facts, 5, EDR_EVIDENCE_MANIFEST_MAX_BYTES) != SQLITE_OK) {
      rc = SQLITE_ERROR;
      goto done;
    }
    int scanned = 0;
    while ((rc = sqlite3_step(facts)) == SQLITE_ROW) {
      if (scanned++ == FILE_HISTORY_CONTEXT_SCAN_ROWS) {
        result->partial = scan_limited = 1;
        break;
      }
      rc = file_history_read_context_row(facts, link, source, q, lab_root, start_key, creation,
                                         from, birth_ns, result);
      if (rc != SQLITE_OK) goto done;
    }
    if (rc != SQLITE_DONE && rc != SQLITE_ROW) goto done;
    sqlite3_finalize(facts);
    facts = NULL;
  }
  rc = SQLITE_OK;
  if (scan_limited && sidecar_count)
    rc = file_history_check_context_sources(db, shape.format, link, source, q, lab_root,
                                            start_key, creation, from, birth_ns, result, sidecar_count);
done:
  free(source);
  sqlite3_finalize(facts);
  sqlite3_finalize(link);
  sqlite3_close(db);
  return rc;
}

static int file_history_query_refusals(sqlite3 *db, const EdrFileWriteHistoryQuery *q,
                                       const uint8_t *root_digest, int64_t from,
                                       unsigned counts[FILE_HISTORY_REFUSAL_KINDS]) {
  sqlite3_int64 present = 0;
  int rc = file_history_refusal_table_exists(db, &present);
  if (rc != SQLITE_OK || !present) return rc;
  sqlite3_stmt *stmt = NULL;
  /* Refusals describe observed attempts. A later successful replay is a
   * distinct outcome, and a different generation cannot affect this count. */
  rc = sqlite3_prepare_v2(db, "SELECT r.reason,count(*) FROM file_write_history_refusals r "
      "WHERE r.tenant_id=?1 AND r.endpoint_id=?2 AND r.pid=?3 AND r.process_start_key=?4 "
      "AND r.process_birth=?5 AND r.event_time_ns>=?6 AND r.event_time_ns<=?7 AND r.root_digest=?8 "
      "GROUP BY r.reason",
      -1, &stmt, NULL);
  if (rc == SQLITE_OK &&
      (!file_history_bind_scope(stmt, q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
                               q->process_creation_filetime_100ns) ||
       sqlite3_bind_int64(stmt, 6, from) != SQLITE_OK ||
       sqlite3_bind_int64(stmt, 7, q->until_ns) != SQLITE_OK ||
       sqlite3_bind_blob(stmt, 8, root_digest, EDR_SHA256_DIGEST_LEN, SQLITE_STATIC) != SQLITE_OK))
    rc = SQLITE_ERROR;
  if (rc == SQLITE_OK) {
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
      sqlite3_int64 kind = sqlite3_column_int64(stmt, 0);
      sqlite3_int64 count = sqlite3_column_int64(stmt, 1);
      if (sqlite3_column_type(stmt, 0) != SQLITE_INTEGER || kind < FILE_HISTORY_REFUSAL_BUFFER ||
          kind >= FILE_HISTORY_REFUSAL_KINDS || count < 1 || count > FILE_HISTORY_MAX_REFUSALS) {
        rc = SQLITE_CORRUPT;
        break;
      }
      counts[kind] = (unsigned)count;
    }
    if (rc == SQLITE_DONE) rc = SQLITE_OK;
  }
  sqlite3_finalize(stmt);
  return rc;
}

int edr_local_evidence_cache_query_file_write_history_json(
    const EdrFileWriteHistoryQuery *q, char *out, size_t cap) {
  if (!out || !cap) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  out[0] = '\0';
  uint64_t birth_ns;
  if (!q || !file_history_text(q->tenant_id, sizeof(q->tenant_id)) ||
      !file_history_text(q->endpoint_id, sizeof(q->endpoint_id)) || !q->pid || !q->process_start_key ||
      !generation_birth_unix_ns(q->process_creation_filetime_100ns, &birth_ns) || q->from_ns <= 0 ||
      q->until_ns < q->from_ns || q->until_ns - q->from_ns > FILE_HISTORY_TTL_NS || q->include_request > 1u ||
      !q->limit || q->limit > FILE_HISTORY_MAX_ROWS || q->max_bytes < 512u ||
      q->max_bytes > FILE_HISTORY_MAX_BYTES || cap <= q->max_bytes || q->expires_unix_ms <= 0)
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
  int64_t wall = now_unix_ns();
  if (wall / INT64_C(1000000) >= q->expires_unix_ms) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
  char db_path[sizeof(s_file_history.path)], primary[sizeof(s_file_history.primary_path)];
  char lab_root[sizeof(s_file_history.root)];
  uint8_t root_digest[EDR_SHA256_DIGEST_LEN];
  if (!atomic_load(&s_file_history_enabled)) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  if (!file_history_try_lock()) return EDR_PARENT_CONTEXT_ERROR_BUSY;
  copy_s(db_path, sizeof(db_path), s_file_history.path);
  copy_s(primary, sizeof(primary), s_file_history.primary_path);
  copy_s(lab_root, sizeof(lab_root), s_file_history.root);
  memcpy(root_digest, s_file_history.root_digest, sizeof(root_digest));
  file_history_unlock();
  if (!db_path[0]) return EDR_PARENT_CONTEXT_ERROR_STORAGE;

  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL, *request_stmt = NULL;
  cJSON *root = NULL;
  FileHistoryReadRows collected = {0};
  unsigned refusals[FILE_HISTORY_REFUSAL_KINDS] = {0};
  int refusal_rc = SQLITE_OK;
  int64_t cutoff = wall > FILE_HISTORY_TTL_NS ? wall - FILE_HISTORY_TTL_NS : 0;
  int64_t from = q->from_ns > cutoff ? q->from_ns : cutoff;
  int rc = sqlite3_open_v2(db_path, &db, file_history_open_flags(SQLITE_OPEN_READONLY), NULL);
  sqlite3_int64 app_id = 0;
  int result = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  int have_sidecar = rc == SQLITE_OK;
  if (have_sidecar) {
    rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
    if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA application_id", &app_id);
    if (rc != SQLITE_OK) { result = file_history_query_error(rc); goto done; }
    if (app_id != FILE_HISTORY_APP_ID) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
    rc = sqlite3_prepare_v2(db, "SELECT source_event_id,event_time_ns,file_path,file_path_quality "
        "FROM file_write_history INDEXED BY file_write_history_scope "
        "WHERE tenant_id=?1 AND endpoint_id=?2 AND pid=?3 AND process_start_key=?4 "
        "AND process_birth=?5 AND event_time_ns>=?6 AND event_time_ns<=?7 "
        "ORDER BY event_time_ns,source_event_id LIMIT ?8", -1, &stmt, NULL);
    if (rc != SQLITE_OK) { result = file_history_query_error(rc); goto done; }
    if (!file_history_bind_scope(stmt, q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
            q->process_creation_filetime_100ns) ||
        sqlite3_bind_int64(stmt, 6, from) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 7, q->until_ns) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 8, q->limit + 1u) != SQLITE_OK) goto done;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
      if (collected.count == q->limit) break;
      rc = file_history_read_sidecar_row(stmt, q, lab_root, from, birth_ns, &collected);
      if (rc != SQLITE_OK) {
        result = rc == SQLITE_CORRUPT ? EDR_PARENT_CONTEXT_ERROR_INTEGRITY : file_history_query_error(rc);
        goto done;
      }
    }
    if (rc == SQLITE_ROW) collected.partial = 1;
    else if (rc != SQLITE_DONE) { result = file_history_query_error(rc); goto done; }
    sqlite3_finalize(stmt);
    stmt = NULL;
    refusal_rc = file_history_query_refusals(db, q, root_digest, from, refusals);
  } else if (rc != SQLITE_CANTOPEN || !file_history_sidecar_missing(db_path)) {
    result = file_history_query_error(rc);
    goto done;
  }
  sqlite3_close(db);
  db = NULL;
  size_t sidecar_count = collected.count;
  FileHistoryReadBudget budget = {edr_monotonic_ns(), 0u};
  rc = file_history_read_context(primary, q, lab_root, from, birth_ns, &collected, &budget, sidecar_count);
  if (rc != SQLITE_OK) {
    if (rc != SQLITE_INTERRUPT && !have_sidecar && !collected.count) {
      result = file_history_query_error(rc);
      goto done;
    }
    collected.partial = 1;
    /* An incomplete source check cannot establish agreement with the main
     * store. Keep independently selected sidecar facts and explicit quality. */
    for (size_t i = 0u; i < sidecar_count; ++i)
      if (!strcmp(collected.rows[i].quality, "observed")) collected.rows[i].quality = "unconfirmed";
    fprintf(stderr, "[file-write-history-pilot] linked context query incomplete: %s\n", sqlite3_errstr(rc));
  }
  int sidecar_only = 0;
  if (have_sidecar && collected.count > sidecar_count) {
    rc = file_history_recheck_sidecar(db_path, q, lab_root, from, birth_ns, &collected, sidecar_count, &budget);
    if (rc != SQLITE_OK) {
      /* Keep independently read sidecar rows, suppressing contradictions
       * already seen even when later cross-store checks are interrupted. */
      sidecar_only = 1;
      collected.partial = 1;
      fprintf(stderr, "[file-write-history-pilot] cross-store source check incomplete: %s\n", sqlite3_errstr(rc));
    }
  }
  file_history_reconcile(&collected, sidecar_count, sidecar_only);
  root = cJSON_CreateObject();
  if (!root || !cJSON_AddStringToObject(root, "schema",
      q->include_request ? "edr.file-write-source.v1" : "edr.file-write-history.v1")) goto done;
  if (q->include_request && have_sidecar) {
    rc = sqlite3_open_v2(db_path, &db, file_history_open_flags(SQLITE_OPEN_READONLY), NULL);
    if (rc == SQLITE_OK) rc = file_history_open_request_reader(db, &request_stmt);
    if (rc != SQLITE_OK) {
      fprintf(stderr, "[file-write-history-pilot] optional write-request read unavailable\n");
      collected.partial = 1;
    }
  }
  cJSON *scope = cJSON_AddObjectToObject(root, "scope");
  cJSON *coverage = cJSON_AddStringToObject(root, "coverage_status", "unknown");
  cJSON *truncated = cJSON_AddFalseToObject(root, "output_truncated");
  cJSON *rows = cJSON_AddArrayToObject(root, "rows");
  if (!scope || !coverage || !truncated || !rows || !cJSON_AddFalseToObject(root, "absence_is_evidence") ||
      !file_history_show_scope(scope, q)) goto done;
  char wire[FILE_HISTORY_MAX_BYTES + 6u];
  size_t count = 0u;
  for (; count < collected.count && count < q->limit; ++count) {
    const FileHistoryReadRow *fact = &collected.rows[count];
    cJSON *row = cJSON_CreateObject();
    if (!row) goto done;
    if (!cJSON_AddStringToObject(row, "source_event_id", fact->id) ||
        !file_history_add_decimal(row, "event_time_ns", (uint64_t)fact->ns) ||
        !cJSON_AddStringToObject(row, "file_path", fact->path) ||
        !cJSON_AddStringToObject(row, "file_path_quality", fact->quality) ||
        (q->include_request && !file_history_write_request_row(request_stmt, row, q, fact->id, fact->ns, fact->path)) ||
        !cJSON_AddItemToArray(rows, row)) {
      cJSON_Delete(row);
      goto done;
    }
    if (!cJSON_PrintPreallocated(root, wire, (int)q->max_bytes + 6, 0) || strlen(wire) > q->max_bytes) {
      cJSON_DeleteItemFromArray(rows, (int)count);
      break;
    }
  }
  if (count < collected.count || collected.partial) {
    cJSON_SetBoolValue(truncated, 1);
    if (!cJSON_SetValuestring(coverage, "partial")) goto done;
  }
  if (refusal_rc != SQLITE_OK) {
    fprintf(stderr, "[file-write-history-pilot] refusal query failed: %s\n", sqlite3_errstr(refusal_rc));
  }
  if (refusal_rc != SQLITE_OK || refusals[FILE_HISTORY_REFUSAL_BUFFER] || refusals[FILE_HISTORY_REFUSAL_PRESSURE]) {
    cJSON *observed = cJSON_AddObjectToObject(root, "observed_refusals");
    int complete = 0;
    if (observed) {
      if (refusal_rc != SQLITE_OK) {
        complete = cJSON_AddTrueToObject(observed, "unavailable") != NULL;
      } else {
        complete = (!refusals[FILE_HISTORY_REFUSAL_BUFFER] || cJSON_AddNumberToObject(observed,
                        "pending_buffer_full", refusals[FILE_HISTORY_REFUSAL_BUFFER])) &&
                   (!refusals[FILE_HISTORY_REFUSAL_PRESSURE] || cJSON_AddNumberToObject(observed,
                        "cache_pressure", refusals[FILE_HISTORY_REFUSAL_PRESSURE]));
      }
    }
    if (!complete || !cJSON_PrintPreallocated(root, wire, (int)q->max_bytes + 6, 0) ||
        strlen(wire) > q->max_bytes) {
      cJSON_DeleteItemFromObjectCaseSensitive(root, "observed_refusals");
      cJSON_SetBoolValue(truncated, 1);
    }
  }
  if (!cJSON_PrintPreallocated(root, wire, (int)q->max_bytes + 6, 0) || strlen(wire) > q->max_bytes) {
    result = EDR_PARENT_CONTEXT_ERROR_BUDGET;
    goto done;
  }
  if (now_unix_ns() / INT64_C(1000000) >= q->expires_unix_ms) {
    result = EDR_PARENT_CONTEXT_ERROR_EXPIRED;
    goto done;
  }
  memcpy(out, wire, strlen(wire) + 1u);
  result = 0;
done:
  free(collected.rows);
  cJSON_Delete(root);
  sqlite3_finalize(stmt);
  sqlite3_finalize(request_stmt);
  sqlite3_close(db);
  return result;
}
