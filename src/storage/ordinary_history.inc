/* WP8 + WP9: Bounded, opt-in ordinary history sidecar with at most 250ms safe
 * interval coalescing (never crossing rename/delete/execute/alert boundaries)
 * and generation-bound query (ordinary_history_v1).
 * Included inside local_evidence_cache.c under EDR_HAVE_SQLITE. */

#include "ordinary_history_fields.h"
#include "history_probe_file.h"
#include "edr/command_result_json.h"

#define ORDINARY_HISTORY_SUFFIX ".ordinary-history"
#ifdef EDR_TEST_HISTORY_SEGMENTS
#define ORDINARY_TRIAL_SUFFIX ".ordinary-history.trial"
#define ORDINARY_TEXT_SUFFIX ".ordinary-history.text"
#endif
#define ORDINARY_HISTORY_DEFAULT_QUOTA (64ULL * 1024ULL * 1024ULL)
#define ORDINARY_HISTORY_DEFAULT_TTL_NS (24LL * 3600LL * 1000000000LL)
#define ORDINARY_HISTORY_BATCH_ROWS 32u
#define ORDINARY_HISTORY_DUAL_BATCH_ROWS 64u

/* Only the immediately preceding write in this IMMEDIATE transaction can
 * extend its interval. No plaintext command or stale row survives a commit. */
typedef struct {
  sqlite3_int64 rowid;
  int64_t first_ns, last_ns;
  char last_event_id[EDR_BR_ID_LEN];
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
} OrdinaryWriteInterval;

static struct {
  sqlite3 *db;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  char path[sizeof(s_status.path) + sizeof(ORDINARY_TRIAL_SUFFIX)];
  int segmented;
  int cipher_text;
  int test_replay;
  int replay_ready;
  unsigned char replay_digest[EDR_SHA256_DIGEST_LEN];
#else
  char path[sizeof(s_status.path) + sizeof(ORDINARY_HISTORY_SUFFIX)];
#endif
  uint64_t host_seq;
  uint64_t quota_bytes;
  int64_t ttl_ns;
  uint64_t tx_started_clock_ns;
  uint32_t tx_pending;
  uint32_t writes_since_gc;
  int in_tx;
  int enabled;
  int dual, blocked;
  int tx_anchor_dirty;
  uint64_t tx_anchor_epoch;
  uint64_t tx_anchor_seq;
  char tx_anchor_sha256[65];
  OrdinaryWriteInterval previous;
  sqlite3_stmt *stmt_insert;
  int stmt_insert_dual;
  sqlite3_stmt *stmt_merge;
} s_ordinary_history;

static unsigned ordinary_history_batch_rows(void) {
  return s_ordinary_history.dual ? ORDINARY_HISTORY_DUAL_BATCH_ROWS : ORDINARY_HISTORY_BATCH_ROWS;
}

static void ordinary_history_finalize_stmts_locked(void) {
  if (s_ordinary_history.stmt_insert) {
    sqlite3_finalize(s_ordinary_history.stmt_insert);
    s_ordinary_history.stmt_insert = NULL;
  }
  s_ordinary_history.stmt_insert_dual = -1;
  if (s_ordinary_history.stmt_merge) {
    sqlite3_finalize(s_ordinary_history.stmt_merge);
    s_ordinary_history.stmt_merge = NULL;
  }
}

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
sqlite3 *edr_local_evidence_cache_test_ordinary_connection(void) {
  return s_ordinary_history.db;
}
#endif

static uint64_t ordinary_history_size(const char *suffix);
#include "ordinary_history_dual.inc"

static void ordinary_history_release_db_locked(sqlite3 *db) {
  if (!db) return;
  if (db == s_ordinary_history.db) ordinary_history_finalize_stmts_locked();
#ifdef EDR_DUAL_HISTORY
  hd_detach_db(db);
#endif
}

static int ordinary_history_block_locked(const char *reason) {
  s_ordinary_history.blocked = 1;
  s_status.ordinary_history_open = s_status.ordinary_history_idle = 0;
  copy_s(s_status.ordinary_history_engine, sizeof(s_status.ordinary_history_engine), "blocked");
  copy_s(s_status.ordinary_history_engine_error, sizeof(s_status.ordinary_history_engine_error), reason);
  set_error(reason);
  return 0;
}

static void ordinary_history_reset_tx_locked(void) {
#ifdef EDR_DUAL_HISTORY
  hd_reset_batch();
#endif
#ifdef EDR_TEST_HISTORY_SEGMENTS
  s_ordinary_history.replay_ready = 0;
#endif
  s_ordinary_history.previous.rowid = 0;
  s_ordinary_history.tx_anchor_dirty = 0;
  s_ordinary_history.in_tx = 0;
  s_ordinary_history.tx_pending = 0u;
  s_ordinary_history.tx_started_clock_ns = 0u;
}

#ifdef EDR_TEST_HISTORY_SEGMENTS
#include "../../tests/ordinary_history_segment_owner.h"
#endif

static void ordinary_history_abort_locked(const char *reason) {
  sqlite3 *db = s_ordinary_history.db;
  if (db && !sqlite3_get_autocommit(db)) {
    if (sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK) {
      ordinary_history_release_db_locked(db);
      sqlite3_close_v2(db);
      s_ordinary_history.db = NULL;
    }
  }
#ifdef EDR_DUAL_HISTORY
  hd_invalidate_alloc();
#endif
  ordinary_history_reset_tx_locked();
  ordinary_history_block_locked(reason);
}

static int ordinary_history_commit_tx_locked(void) {
  sqlite3 *db = s_ordinary_history.db;
  if (!db || !s_ordinary_history.in_tx) return 0;
  int rc = SQLITE_OK;
#ifdef EDR_DUAL_HISTORY
  if (s_ordinary_history.dual && !hd_flush(db)) rc = SQLITE_IOERR;
#endif
  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
#ifdef EDR_DUAL_HISTORY
    hd_invalidate_alloc();
#endif
    int rollback = sqlite3_get_autocommit(db) ? SQLITE_OK :
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    char error[128];
    snprintf(error, sizeof(error), "ordinary history commit failed (rc=%d), rollback rc=%d", rc, rollback);
    set_error(error);
    if (!sqlite3_get_autocommit(db)) {
      /* Never reuse a connection whose failed batch is still visible. */
      ordinary_history_release_db_locked(db);
      sqlite3_close_v2(db);
      s_ordinary_history.db = NULL;
      s_status.ordinary_history_open = 0;
    }
    if (s_ordinary_history.dual)
      ordinary_history_block_locked(rc == SQLITE_IOERR ? "history_dual_frame_failed" : "history_dual_commit_failed");
  }
#ifdef EDR_DUAL_HISTORY
  else if (s_ordinary_history.dual) {
    hd_commit_alloc();
    s_status.ordinary_history_segment_used += s_hd->staged;
  }
#endif
  if (rc == SQLITE_OK && s_ordinary_history.tx_anchor_dirty && s_db) {
    s_unpublished_anchor.loaded = 1;
    s_unpublished_anchor.agent_epoch = s_ordinary_history.tx_anchor_epoch;
    s_unpublished_anchor.committed_seq = s_ordinary_history.tx_anchor_seq;
    memcpy(s_unpublished_anchor.chain_sha256, s_ordinary_history.tx_anchor_sha256,
           sizeof(s_unpublished_anchor.chain_sha256));
    if (evidence_anchor_flush_locked(s_db) != 0) rc = SQLITE_ERROR;
  }
  ordinary_history_reset_tx_locked();
  return rc == SQLITE_OK ? 0 : -1;
}

static void ordinary_history_begin_tx_locked(void) {
  if (s_ordinary_history.db && !s_ordinary_history.in_tx) {
    char *err = NULL;
    if (sqlite3_exec(s_ordinary_history.db, "BEGIN IMMEDIATE;", NULL, NULL, &err) == SQLITE_OK) {
      s_ordinary_history.in_tx = 1;
      s_ordinary_history.tx_started_clock_ns = evidence_cache_clock_ns();
    }
    sqlite3_free(err);
  }
}

static void ordinary_history_maybe_flush_tx_locked(void) {
  if (!s_ordinary_history.db || !s_ordinary_history.in_tx) return;
  uint64_t now_clock = evidence_cache_clock_ns();
  if (s_ordinary_history.tx_pending >= ordinary_history_batch_rows() ||
      (s_ordinary_history.tx_started_clock_ns > 0u &&
       now_clock >= s_ordinary_history.tx_started_clock_ns &&
       now_clock - s_ordinary_history.tx_started_clock_ns >= UINT64_C(1000000000))) {
    ordinary_history_commit_tx_locked();
  }
}

static int ordinary_history_enabled(void) {
  return cache_opt_bool("EDR_ORDINARY_HISTORY",
                        s_storage_opts.ordinary_history,
                        s_storage_opts.ordinary_history_configured, 0);
}

static void ordinary_history_close_locked(void) {
#ifdef EDR_TEST_HISTORY_SEGMENTS
  memset(&s_preview, 0, sizeof(s_preview));
#endif
  ordinary_history_commit_tx_locked();
  if (s_db) (void)evidence_anchor_flush_locked(s_db);
  if (s_ordinary_history.db) {
    ordinary_history_release_db_locked(s_ordinary_history.db);
    sqlite3_close(s_ordinary_history.db);
    s_ordinary_history.db = NULL;
  }
#ifdef EDR_DUAL_HISTORY
  hd_close();
#endif
  memset(&s_ordinary_history, 0, sizeof(s_ordinary_history));
  s_status.ordinary_history_idle = 0;
  s_status.ordinary_history_open = 0;
}

static int ordinary_history_pragma_int_locked(const char *sql, int *out) {
  if (!s_ordinary_history.db || !sql || !out) return -1;
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(s_ordinary_history.db, sql, -1, &st, NULL) != SQLITE_OK) {
    return -1;
  }
  int rc = -1;
  if (sqlite3_step(st) == SQLITE_ROW) {
    *out = sqlite3_column_int(st, 0);
    rc = 0;
  }
  sqlite3_finalize(st);
  return rc;
}

static void ordinary_history_reclaim_locked(int trim_wal) {
  if (!s_ordinary_history.db || s_ordinary_history.in_tx) return;
  int free_pages = 0;
  if (ordinary_history_pragma_int_locked("PRAGMA freelist_count;", &free_pages) != 0) {
    set_error("ordinary history freelist unavailable");
  } else if (free_pages > 256) {
    int limit = s_ordinary_history.dual ? 128 : 1024;
    int n = free_pages > limit ? limit : free_pages;
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA incremental_vacuum(%d);", n);
    if (sqlite3_exec(s_ordinary_history.db, sql, NULL, NULL, NULL) != SQLITE_OK)
      set_error("ordinary history incremental vacuum failed");
    trim_wal = 1;
  }
#ifdef EDR_DUAL_HISTORY
  if (s_ordinary_history.dual && !hd_inventory(s_ordinary_history.db, 0)) {
    ordinary_history_block_locked("history_dual_inventory_failed");
    return;
  }
#endif
  if (trim_wal) {
    /* This private connection has no busy handler. Never wait for readers. */
    int rc = sqlite3_wal_checkpoint_v2(
        s_ordinary_history.db, "main", SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
    if (rc != SQLITE_OK) {
      char error[96];
      snprintf(error, sizeof(error), "ordinary history WAL reset blocked or failed (rc=%d)", rc);
      set_error(error);
    }
  }
}

#define HISTORY_PROJECTION "host_seq,event_type,source_event_id,first_ns,last_ns,coalesce_count," \
    "path,old_path,cmdline,net_dst,net_dport,dns_query,reg_key,reg_op,task_path,logon_id "
#define HISTORY_GENERATION "FROM ordinary_events WHERE tenant_id=?1 AND endpoint_id=?2 AND pid=?3 " \
    "AND process_start_key=?4 AND process_creation_filetime_100ns=?5 AND last_ns>=?6 AND first_ns<=?7 "
/* Dual payloads are authenticated before any of the nine fields are
 * returned. Keep the same positions for scope, time, count and port. */
#define HISTORY_DUAL_PROJECTION "host_seq,event_type,source_event_id,first_ns,last_ns,coalesce_count," \
    "block_id,payload_at,payload_len,pid,net_dport,process_start_key,process_creation_filetime_100ns "
static const char ordinary_generation_sql[] = "SELECT %s " HISTORY_GENERATION
    "ORDER BY first_ns ASC, host_seq ASC LIMIT ?8;";

/* One SQLite snapshot. Bound the candidate IDs before projecting any fields.
 * The extra ID on the right detects an omitted middle even at exactly 201.
 * Preserve a source at the alarm timestamp when a large tie would hide it.
 * The result stays chronological, including when the two ends overlap. */
static const char ordinary_edges_sql[] =
    "WITH early AS (SELECT id " HISTORY_GENERATION "ORDER BY first_ns,host_seq LIMIT 100),"
    "late AS (SELECT id " HISTORY_GENERATION "ORDER BY first_ns DESC,host_seq DESC LIMIT 101),"
    "source AS (SELECT id " HISTORY_GENERATION
        "AND first_ns=?7 AND source_event_id=?9 ORDER BY host_seq DESC LIMIT 1),"
    "pool AS (SELECT id FROM early UNION SELECT id FROM late UNION SELECT id FROM source),"
    "chosen AS (SELECT id FROM ordinary_events WHERE id IN (SELECT id FROM pool) "
        "ORDER BY CASE WHEN id IN (SELECT id FROM early) THEN 0 "
        "WHEN id IN (SELECT id FROM source) THEN 1 ELSE 2 END,first_ns DESC,host_seq DESC LIMIT ?8) "
    "SELECT %s,(SELECT count(*) FROM pool)>?8 FROM ordinary_events "
    "WHERE id IN (SELECT id FROM chosen) ORDER BY first_ns,host_seq;";
#undef HISTORY_GENERATION
static int ordinary_history_prepare(sqlite3 *db, const char *format, sqlite3_stmt **stmt) {
  char *sql = sqlite3_mprintf(format, s_ordinary_history.dual ? HISTORY_DUAL_PROJECTION : HISTORY_PROJECTION);
  int rc = sql ? sqlite3_prepare_v2(db, sql, -1, stmt, NULL) : SQLITE_NOMEM;
  sqlite3_free(sql);
  return rc;
}
#undef HISTORY_PROJECTION
#undef HISTORY_DUAL_PROJECTION

/* Restart before the first ordinary write must neither create a sidecar nor
 * run the writer's DDL/VACUUM. Prepare the exact projection without reading
 * any event. A failed probe disables idle reads, never the primary cache. */
static sqlite3 *ordinary_history_readonly_locked(void) {
  sqlite3 *db = NULL;
  if (sqlite3_open_v2(s_ordinary_history.path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK) {
#ifdef EDR_DUAL_HISTORY
    if (s_ordinary_history.dual && !hd_open(db, 0, 0)) {
      ordinary_history_release_db_locked(db);
      sqlite3_close(db);
      ordinary_history_block_locked("history_dual_probe_failed");
      return NULL;
    }
#endif
#ifdef EDR_TEST_HISTORY_SEGMENTS
    if (((s_ordinary_history.segmented || s_ordinary_history.cipher_text) && !trial_key_index(db, 0)) ||
        (s_ordinary_history.segmented && !trial_attach_segments(db, 0))) {
      ordinary_history_release_db_locked(db);
      sqlite3_close(db);
      return NULL;
    }
#endif
    return db;
  }
  ordinary_history_release_db_locked(db);
  sqlite3_close(db);
  return NULL;
}

static void ordinary_history_set_path_locked(void) {
  const char *suffix = ORDINARY_HISTORY_SUFFIX;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  const char *trial = getenv("EDR_TEST_HISTORY_SEGMENTS");
  const char *replay = getenv("EDR_TEST_HISTORY_REPLAY");
  s_ordinary_history.test_replay = replay && !strcmp(replay, "1");
  if (replay && !strcmp(replay, "sparse")) s_ordinary_history.test_replay = 2;
  s_ordinary_history.segmented = trial && !strcmp(trial, "1");
  s_preview.level = s_ordinary_history.segmented ? trial_preview_level() : 0;
  s_ordinary_history.cipher_text = trial && !strcmp(trial, "text");
  if (s_ordinary_history.segmented) suffix = ORDINARY_TRIAL_SUFFIX;
  if (s_ordinary_history.cipher_text) suffix = ORDINARY_TEXT_SUFFIX;
#endif
  snprintf(s_ordinary_history.path, sizeof(s_ordinary_history.path), "%s%s", s_status.path, suffix);
}

static uint64_t ordinary_history_size(const char *suffix) {
  char path[sizeof(s_ordinary_history.path) + 16];
  snprintf(path, sizeof(path), "%s%s", s_ordinary_history.path, suffix);
  return path_size_bytes(path);
}

#ifdef EDR_DUAL_HISTORY
static int ordinary_history_dual_encryption(void) {
  return cache_opt_bool("EDR_EVIDENCE_FIELD_ENCRYPT",
                        s_storage_opts.evidence_field_encrypt,
                        s_storage_opts.evidence_field_encrypt_configured, 0);
}

static int ordinary_history_dual_room(const char *path) {
  return !edr_storage_physical_admit(path, 2u * 1024u * 1024u, 0, NULL);
}
#endif

/* Eligibility for changing a *new main file*, not authority to open history.
 * The writer still performs its complete checks before admitting any event. */
static int ordinary_history_new_dual_pair(void) {
#ifdef EDR_DUAL_HISTORY
  const char *mode = cache_opt_history_engine();
  const char *external = getenv("EDR_EVIDENCE_FIELD_KEY_HEX");
  if (!ordinary_history_enabled() || !mode || strcmp(mode, "dual") ||
      !ordinary_history_dual_encryption() || (external && *external)) return 0;
  static const char *const suffixes[] = {
    "", "-wal", "-shm", "-journal", ".key", ".key.dpapi", ORDINARY_HISTORY_SUFFIX,
    ORDINARY_HISTORY_SUFFIX "-wal", ORDINARY_HISTORY_SUFFIX "-shm",
    ORDINARY_HISTORY_SUFFIX "-journal", ORDINARY_HISTORY_SUFFIX ".segments"
  };
  for (size_t i = 0; i < sizeof(suffixes)/sizeof(*suffixes); ++i) {
    char path[sizeof(s_status.path) + 40];
    snprintf(path, sizeof(path), "%s%s", s_status.path, suffixes[i]);
    if (history_probe_file(path, NULL, 0) != 0) return 0;
  }
  return ordinary_history_dual_room(s_status.path);
#else
  return 0;
#endif
}

static int ordinary_history_select_locked(int writable) {
  ordinary_history_set_path_locked();
  const char *mode = cache_opt_history_engine();
  s_ordinary_history.dual = mode && !strcmp(mode, "dual");
  if (mode && *mode && !s_ordinary_history.dual && strcmp(mode, "sqlite"))
    return ordinary_history_block_locked("history_engine_unsupported");
  uint64_t bytes = ordinary_history_size(""), segments = ordinary_history_size(".segments");
  char ext[sizeof(s_ordinary_history.path)+16];
  unsigned char header[100];
  snprintf(ext, sizeof(ext), "%s.segments", s_ordinary_history.path);
  int file = history_probe_file(s_ordinary_history.path, bytes ? header : NULL, bytes ? sizeof(header) : 0);
  int data = history_probe_file(ext, NULL, 0);
  if (bytes == UINT64_MAX || segments == UINT64_MAX || file < 0 || data < 0 ||
      (bytes && !file) || (segments && !data))
    return ordinary_history_block_locked("history_inventory_failed");
  if (bytes && (s_ordinary_history.dual == !memcmp(header, "SQLite format 3", 16) ||
                (!s_ordinary_history.dual && !memcmp(header+68, "EDH1", 4))))
    return ordinary_history_block_locked("history_format_mismatch");
  if (!s_ordinary_history.dual) {
    if (data) return ordinary_history_block_locked("history_requires_dual");
#if defined(EDR_HAVE_FIELD_AES_GCM)
    if (writable && evidence_field_crypto_enabled() &&
        evidence_field_crypto_load_key_locked(1) != 1)
      return ordinary_history_block_locked("history_key_unavailable");
#endif
  } else {
#ifndef EDR_DUAL_HISTORY
    (void)writable;
    return ordinary_history_block_locked("history_dual_not_built");
#else
    if (!ordinary_history_dual_encryption())
      return ordinary_history_block_locked("history_dual_requires_encryption");
    if (!bytes && (data || ordinary_history_size("-wal") || ordinary_history_size("-journal") ||
                   ordinary_history_size("-shm")))
      return ordinary_history_block_locked("history_dual_detached_files");
    if (writable && !ordinary_history_dual_room(s_ordinary_history.path))
      return ordinary_history_block_locked("history_dual_reserve_failed");
    if ((bytes || writable) && evidence_field_crypto_load_key_locked(writable && !bytes) != 1)
      return ordinary_history_block_locked("history_dual_key_unavailable");
#endif
  }
  copy_s(s_status.ordinary_history_engine, sizeof(s_status.ordinary_history_engine),
         s_ordinary_history.dual ? "dual" : "sqlite");
  return 1;
}

static void ordinary_history_probe_locked(void) {
  copy_s(s_status.ordinary_history_engine, sizeof(s_status.ordinary_history_engine), "disabled");
  if (!ordinary_history_enabled() || !s_status.path[0] || !ordinary_history_select_locked(0) ||
      !ordinary_history_size("")) return;
  sqlite3 *db = ordinary_history_readonly_locked();
  if (!db) return;
  sqlite3_stmt *st = NULL;
  s_status.ordinary_history_idle =
      ordinary_history_prepare(db, ordinary_generation_sql, &st) == SQLITE_OK &&
      sqlite3_bind_int(st, 8, 0) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  if (!s_status.ordinary_history_idle && sqlite3_errcode(db) == SQLITE_NOTADB)
    ordinary_history_block_locked("history_format_mismatch");
  ordinary_history_release_db_locked(db);
  sqlite3_close(db);
}

/* Do not treat a failed probe of an existing file as a new idle store. */
static int ordinary_history_dual_reclaim(void) {
  return !strcmp(s_status.ordinary_history_engine, "dual") &&
         (s_status.ordinary_history_open || s_status.ordinary_history_idle || !ordinary_history_size(""));
}

static int ordinary_history_ensure_open_locked(void) {
  if (!ordinary_history_enabled() || s_ordinary_history.blocked) return 0;
  if (s_ordinary_history.db) return 1;
  if (!s_status.path[0]) return 0;
  s_status.ordinary_history_idle = 0;
  if (!ordinary_history_select_locked(1)) return 0;
  s_ordinary_history.quota_bytes = ORDINARY_HISTORY_DEFAULT_QUOTA;
  s_ordinary_history.ttl_ns = ORDINARY_HISTORY_DEFAULT_TTL_NS;
#ifdef EDR_DUAL_HISTORY
  int fresh = s_ordinary_history.dual && !ordinary_history_size("");
#endif
  if (sqlite3_open(s_ordinary_history.path, &s_ordinary_history.db) != SQLITE_OK ||
      !s_ordinary_history.db) {
    if (s_ordinary_history.db) {
      sqlite3_close(s_ordinary_history.db);
      s_ordinary_history.db = NULL;
    }
    return 0;
  }
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if ((s_ordinary_history.segmented || s_ordinary_history.cipher_text) &&
      !trial_key_index(s_ordinary_history.db, 1)) {
    set_error("trial history SQLCipher key unavailable");
    ordinary_history_close_locked();
    return 0;
  }
#endif
#ifdef EDR_DUAL_HISTORY
  if (s_ordinary_history.dual) {
    if (!hd_open(s_ordinary_history.db, fresh, 1)) {
      ordinary_history_close_locked();
      return ordinary_history_block_locked("history_dual_open_failed");
    }
  } else
#endif
  {
  const char *ddl =
      "PRAGMA journal_mode=WAL;"
      "PRAGMA synchronous=NORMAL;"
      "PRAGMA cache_size=-2048;"
      "PRAGMA auto_vacuum=INCREMENTAL;"
      "CREATE TABLE IF NOT EXISTS ordinary_events ("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
      "boot_id TEXT NOT NULL,"
      "agent_epoch INTEGER NOT NULL,"
      "host_seq INTEGER NOT NULL,"
      "tenant_id TEXT NOT NULL,"
      "endpoint_id TEXT NOT NULL,"
      "pid INTEGER NOT NULL,"
      "process_start_key TEXT NOT NULL,"
      "process_creation_filetime_100ns TEXT NOT NULL,"
      "parent_pid INTEGER NOT NULL DEFAULT 0,"
      "event_type INTEGER NOT NULL,"
      "source_event_id TEXT NOT NULL,"
      "first_ns INTEGER NOT NULL,"
      "last_ns INTEGER NOT NULL,"
      "coalesce_count INTEGER NOT NULL DEFAULT 1,"
      "file_key TEXT NOT NULL DEFAULT '',"
      "path TEXT NOT NULL DEFAULT '',"
      "old_path TEXT NOT NULL DEFAULT '',"
      "cmdline TEXT NOT NULL DEFAULT '',"
      "net_dst TEXT NOT NULL DEFAULT '',"
      "net_dport INTEGER NOT NULL DEFAULT 0,"
      "dns_query TEXT NOT NULL DEFAULT '',"
      "reg_key TEXT NOT NULL DEFAULT '',"
      "reg_op TEXT NOT NULL DEFAULT '',"
      "task_path TEXT NOT NULL DEFAULT '',"
      "logon_id TEXT NOT NULL DEFAULT '',"
      "completeness TEXT NOT NULL DEFAULT '');"
      /* New databases index the generation, not repeated host labels.
       * Both query scopes still require tenant and endpoint equality.
       * Existing wider indexes are valid and need no rebuild. */
      "CREATE INDEX IF NOT EXISTS idx_ord_hist_gen_time "
      "ON ordinary_events(pid,process_start_key,"
      "process_creation_filetime_100ns,first_ns);"
      "CREATE INDEX IF NOT EXISTS idx_ord_hist_time ON ordinary_events(last_ns);";
  char *err = NULL;
  if (sqlite3_exec(s_ordinary_history.db, ddl, NULL, NULL, &err) != SQLITE_OK) {
    sqlite3_free(err);
    ordinary_history_close_locked();
    return 0;
  }
#ifdef EDR_TEST_HISTORY_SEGMENTS
  /* Compare the same SQLite durability setting on both measured paths. */
  if ((s_ordinary_history.segmented || s_ordinary_history.cipher_text || getenv("EDR_TEST_HISTORY_ALLOCATION")) &&
      sqlite3_exec(s_ordinary_history.db, "PRAGMA synchronous=FULL", NULL, NULL, NULL) != SQLITE_OK) {
    set_error("trial history full synchronization unavailable");
    ordinary_history_close_locked();
    return 0;
  }
  if (s_ordinary_history.segmented && !trial_attach_segments(s_ordinary_history.db, 1)) {
    set_error("trial history index or segment unavailable");
    ordinary_history_close_locked();
    return 0;
  }
#endif
  if (!s_ordinary_history.in_tx) {
    int av_mode = 0;
    if (ordinary_history_pragma_int_locked("PRAGMA auto_vacuum;", &av_mode) == 0 &&
        av_mode != 2) {
      char *vac_err = NULL;
      (void)sqlite3_exec(s_ordinary_history.db,
                         "PRAGMA auto_vacuum=INCREMENTAL; VACUUM;",
                         NULL, NULL, &vac_err);
      if (vac_err) sqlite3_free(vac_err);
      (void)sqlite3_wal_checkpoint_v2(
          s_ordinary_history.db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
    }
  }
  }
  sqlite3_stmt *st = NULL;
  const char *last = s_ordinary_history.dual ?
      "SELECT coalesce((SELECT seq FROM sqlite_sequence WHERE name='ordinary_events'),0)" :
      "SELECT COALESCE(MAX(host_seq), 0) FROM ordinary_events;";
  if (sqlite3_prepare_v2(s_ordinary_history.db, last,
                         -1, &st, NULL) == SQLITE_OK) {
    if (sqlite3_step(st) == SQLITE_ROW) {
      s_ordinary_history.host_seq = (uint64_t)sqlite3_column_int64(st, 0);
      s_ordinary_history.enabled = 1;
    }
    sqlite3_finalize(st);
  }
  if (!s_ordinary_history.enabled || s_ordinary_history.host_seq >= INT64_MAX) {
    ordinary_history_close_locked();
    return ordinary_history_block_locked("history_sequence_invalid");
  }
  s_status.ordinary_history_open = 1;
  return 1;
}

/* Pure scope check shared with the pre-lock file identity lookup. */
static int ordinary_history_scope_supported(const EdrBehaviorRecord *r) {
  if (!r || !r->tenant_id[0] || !r->endpoint_id[0]) return 0;
  if (r->pid && r->process_start_key && r->process_creation_filetime_100ns) return 1;
  if (r->type == EDR_EVENT_AUTH_LOGIN ||
      r->type == EDR_EVENT_SERVICE_CREATE ||
      r->type == EDR_EVENT_SCHEDULED_TASK_CREATE ||
      r->type == EDR_EVENT_SCRIPT_POWERSHELL ||
      r->type == EDR_EVENT_SCRIPT_WMI ||
      r->type == EDR_EVENT_LOG_CLEARED ||
      r->type == EDR_EVENT_DEFENDER_ALERT) {
    return 1;
  }
  return r->type == EDR_EVENT_NET_DNS_QUERY && r->pid != 0u;
}

static int ordinary_history_process_has_active_window_locked(const EdrBehaviorRecord *r,
                                                             int64_t ts) {
  EvidenceProcessGeneration gen;
  if (!r || !r->pid || !record_process_generation(r, &gen)) return 0;
  for (size_t i = 0u; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
    const ContextWindowSlot *w = &s_context_windows[i];
    if (w->pid == r->pid && w->candidate_id[0] &&
        w->from_ns <= ts && ts <= w->until_ns &&
        same_context_scope(w, r) &&
        generation_equal(&w->generation, &gen)) {
      return 1;
    }
  }
  return 0;
}

/* Compare the complete projection before encryption (AAD binds the stored
 * command to its host_seq), plus provenance that must split an interval. */
static void ordinary_write_digest(const EdrBehaviorRecord *r, uint64_t file_key, uint8_t *out) {
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, r->tenant_id);
  candidate_digest_text(&ctx, r->endpoint_id);
  candidate_digest_u64(&ctx, r->pid);
  candidate_digest_u64(&ctx, r->process_start_key);
  candidate_digest_u64(&ctx, r->process_creation_filetime_100ns);
  candidate_digest_u64(&ctx, r->priority);
  candidate_digest_text(&ctx, r->process_generation_source);
  candidate_digest_u64(&ctx, r->file_actor_generation_validated);
  candidate_digest_u64(&ctx, r->ppid);
  candidate_digest_u64(&ctx, r->parent_pid_state);
  candidate_digest_u64(&ctx, r->parent_process_start_key);
  candidate_digest_u64(&ctx, r->parent_process_creation_filetime_100ns);
  candidate_digest_u64(&ctx, r->session_id);
  candidate_digest_text(&ctx, r->logon_id);
  candidate_digest_text(&ctx, r->user_sid);
  candidate_digest_text(&ctx, r->process_name);
  candidate_digest_text(&ctx, r->exe_path);
  candidate_digest_text(&ctx, r->exe_hash);
  candidate_digest_text(&ctx, r->cmdline);
  candidate_digest_text(&ctx, r->source_completeness);
  candidate_digest_u64(&ctx, file_key);
  candidate_digest_text(&ctx, r->file_path);
  candidate_digest_text(&ctx, r->detection_context);
  candidate_digest_u64(&ctx, evidence_field_crypto_enabled());
  edr_sha256_final(&ctx, out);
}

static int ordinary_extend_write_locked(const EdrBehaviorRecord *r, int64_t ts,
                                        const uint8_t *digest, sqlite3_int64 rowid) {
  OrdinaryWriteInterval *last = &s_ordinary_history.previous;
  if (!rowid || !s_ordinary_history.in_tx || sqlite3_get_autocommit(s_ordinary_history.db) ||
      ts < last->last_ns || memcmp(last->digest, digest, sizeof(last->digest))) return 0;
  if (!strcmp(last->last_event_id, r->event_id)) {
    if (ts != last->last_ns) return 0;
    last->rowid = rowid; /* exact immediate replay */
    ordinary_history_maybe_flush_tx_locked();
    return 1;
  }
  if (!last->first_ns || !s_cache_policy.file_write_coalesce_ms ||
      ts - last->first_ns > (int64_t)s_cache_policy.file_write_coalesce_ms * INT64_C(1000000)) return 0;
  int updated = 0;
  if (!s_ordinary_history.stmt_merge &&
      sqlite3_prepare_v2(s_ordinary_history.db,
          "UPDATE ordinary_events SET last_ns=?1,coalesce_count=coalesce_count+1 WHERE id=?2;",
          -1, &s_ordinary_history.stmt_merge, NULL) != SQLITE_OK) {
    s_ordinary_history.stmt_merge = NULL;
  }
  if (s_ordinary_history.stmt_merge) {
    sqlite3_stmt *upd = s_ordinary_history.stmt_merge;
    if (sqlite3_bind_int64(upd, 1, ts) == SQLITE_OK &&
        sqlite3_bind_int64(upd, 2, rowid) == SQLITE_OK) {
      updated = sqlite3_step(upd) == SQLITE_DONE && sqlite3_changes(s_ordinary_history.db) == 1;
    }
    sqlite3_reset(upd);
    sqlite3_clear_bindings(upd);
  }
  if (!updated) {
    /* SQLite may have rolled back the whole batch. In that case the new
     * observation needs a fresh transaction and a fresh anchor snapshot. */
    if (sqlite3_get_autocommit(s_ordinary_history.db)) ordinary_history_reset_tx_locked();
    set_error("ordinary history interval update failed; retaining a separate write");
    return 0;
  }
  last->rowid = rowid;
  last->last_ns = ts;
  copy_s(last->last_event_id, sizeof(last->last_event_id), r->event_id);
  ordinary_history_maybe_flush_tx_locked();
  return 1;
}

static int ordinary_history_is_generation_bound_actor_event(EdrEventType type) {
  switch (type) {
    case EDR_EVENT_PROCESS_CREATE:
    case EDR_EVENT_FILE_CREATE:
    case EDR_EVENT_FILE_WRITE:
    case EDR_EVENT_FILE_RENAME:
    case EDR_EVENT_FILE_DELETE:
    case EDR_EVENT_FILE_READ:
    case EDR_EVENT_NET_CONNECT:
    case EDR_EVENT_NET_LISTEN:
    case EDR_EVENT_REG_CREATE_KEY:
    case EDR_EVENT_REG_SET_VALUE:
    case EDR_EVENT_REG_DELETE_KEY:
      return 1;
    default:
      return 0;
  }
}

static void ordinary_history_record_locked(const EdrBehaviorRecord *r,
                                           int64_t ts,
                                           uint64_t resolved_file_key, int protected_event) {
  sqlite3_int64 previous_id = s_ordinary_history.previous.rowid;
  s_ordinary_history.previous.rowid = 0;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  int previous_script = s_ordinary_history.replay_ready;
  s_ordinary_history.replay_ready = 0;
#endif
  if (r && r->tenant_id[0] && r->endpoint_id[0] && r->pid != 0u &&
      (!r->process_start_key || !r->process_creation_filetime_100ns) &&
      ordinary_history_is_generation_bound_actor_event(r->type) &&
      ordinary_history_type_selected(r->type) && ts > 0 &&
      ordinary_history_enabled()) {
    s_status.ordinary_history_unbound_generation_skipped++;
  }
  if (!ordinary_history_scope_supported(r) || !ordinary_history_type_selected(r->type) || ts <= 0) {
    return;
  }
  if (r->type == EDR_EVENT_DLL_LOAD && r->priority != 0u &&
      r->cert_revoked_ancestor == 0u) {
    const char *dll_path = r->file_path[0] ? r->file_path : r->exe_path;
    if (!dll_path[0] || (!s_cache_policy.include_system_dll && edr_path_is_os_system_dll(dll_path))) {
      if (!ordinary_history_process_has_active_window_locked(r, ts)) {
        return;
      }
    }
  }
  if (!ordinary_history_ensure_open_locked()) return;
  if (s_db && evidence_anchor_ensure_loaded_locked(s_db) != 0) return;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  unsigned char script_digest[EDR_SHA256_DIGEST_LEN];
  int remember_script = trial_script_identity(r, protected_event, script_digest);
  /* High-signal screening is required only when suppression is possible.
   * The fingerprint includes all signal inputs, not the clipped preview. */
  if (remember_script && previous_script && s_ordinary_history.in_tx &&
      !sqlite3_get_autocommit(s_ordinary_history.db) &&
      !memcmp(s_ordinary_history.replay_digest, script_digest, sizeof(script_digest)) &&
      trial_script_may_skip(r)) {
    s_ordinary_history.replay_ready = 1;
    ordinary_history_maybe_flush_tx_locked();
    return;
  }
#endif
  coverage_init_boot_id();
  uint64_t epoch = s_coverage_agent_epoch ? s_coverage_agent_epoch : 1u;
  uint64_t effective_file_key = resolved_file_key ? resolved_file_key : r->file_key;
  char start_str[32], birth_str[32], fkey_str[32] = "";
  sqlite_u64_decimal(r->process_start_key, start_str);
  sqlite_u64_decimal(r->process_creation_filetime_100ns, birth_str);
  if (effective_file_key) sqlite_u64_decimal(effective_file_key, fkey_str);

  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  int can_merge = r->type == EDR_EVENT_FILE_WRITE && !protected_event &&
      r->event_id[0] && r->event_time_ns > 0 && effective_file_key && r->file_path[0] &&
      !r->source_truncated_fields[0] &&
      (!r->source_completeness[0] || !strcmp(r->source_completeness, "COMPLETE")) &&
      !r->file_old_path[0] && !r->reg_key_path[0] && !r->reg_op[0] &&
      !r->scheduled_task_path[0] && !r->net_dst[0] && !r->net_dport &&
      !r->dns_query[0] && !evidence_is_high_signal_record(r, 0);
  if (can_merge) {
    ordinary_write_digest(r, effective_file_key, digest);
    if (ordinary_extend_write_locked(r, ts, digest, previous_id)) return;
  }

  /* Enforce 24h TTL and bounded main+WAL quota periodically (every 64 writes). */
  s_ordinary_history.writes_since_gc++;
  if (s_ordinary_history.writes_since_gc >= 64u) {
    s_ordinary_history.writes_since_gc = 0u;
    ordinary_history_commit_tx_locked();
    if (!s_ordinary_history.db || s_ordinary_history.blocked) return;
    if (s_ordinary_history.ttl_ns > 0 && ts > s_ordinary_history.ttl_ns) {
      int64_t cutoff_ns = ts - s_ordinary_history.ttl_ns;
      sqlite3_stmt *ttl_q = NULL;
      int64_t ttl_first = 0, ttl_last = 0;
      uint64_t ttl_cnt = 0u;
      if (sqlite3_prepare_v2(
              s_ordinary_history.db,
              s_ordinary_history.dual ?
              "SELECT MIN(first_ns),MAX(last_ns),COUNT(*) FROM (SELECT first_ns,last_ns FROM ordinary_events "
              "WHERE last_ns<?1 ORDER BY last_ns,id LIMIT 256);" :
              "SELECT MIN(first_ns),MAX(last_ns),COUNT(*) FROM ordinary_events WHERE last_ns<?1;",
              -1, &ttl_q, NULL) == SQLITE_OK) {
        sqlite3_bind_int64(ttl_q, 1, cutoff_ns);
        if (sqlite3_step(ttl_q) == SQLITE_ROW) {
          ttl_first = sqlite3_column_int64(ttl_q, 0);
          ttl_last = sqlite3_column_int64(ttl_q, 1);
          ttl_cnt = (uint64_t)sqlite3_column_int64(ttl_q, 2);
        }
        sqlite3_finalize(ttl_q);
      }
      if (ttl_cnt > 0u) {
        sqlite3_stmt *ttl_del = NULL;
        int deleted = 0;
        if (sqlite3_prepare_v2(s_ordinary_history.db,
                               s_ordinary_history.dual ?
                               "DELETE FROM ordinary_events WHERE id IN (SELECT id FROM ordinary_events "
                               "WHERE last_ns<?1 ORDER BY last_ns,id LIMIT 256);" :
                               "DELETE FROM ordinary_events WHERE last_ns<?1;",
                               -1, &ttl_del, NULL) == SQLITE_OK) {
          sqlite3_bind_int64(ttl_del, 1, cutoff_ns);
          if (sqlite3_step(ttl_del) == SQLITE_DONE)
            deleted = sqlite3_changes(s_ordinary_history.db);
          sqlite3_finalize(ttl_del);
        }
#ifdef EDR_DUAL_HISTORY
        hd_invalidate_alloc();
#endif
        if ((uint64_t)deleted != ttl_cnt) set_error("ordinary history TTL delete incomplete");
        if (deleted > 0 && ttl_first > 0 && ttl_last >= ttl_first) {
          (void)coverage_gaps_record_locked(
              "cache_capacity", "retention_evicted", r->tenant_id, r->endpoint_id,
              0u, 0u, 0u, ttl_first, ttl_last, (uint64_t)deleted, 1, "");
        }
        ordinary_history_reclaim_locked(0);
      }
    }
    char wal_path[sizeof(s_ordinary_history.path) + 8];
    snprintf(wal_path, sizeof(wal_path), "%s-wal", s_ordinary_history.path);
    uint64_t db_sz = path_size_bytes(s_ordinary_history.path);
    uint64_t wal_sz = path_size_bytes(wal_path);
    uint64_t total_sz = (db_sz == UINT64_MAX ? 0u : db_sz) +
                        (wal_sz == UINT64_MAX ? 0u : wal_sz);
    if (total_sz > s_ordinary_history.quota_bytes) {
      /* The WAL may hold already checkpointed frames. Try one reset before
       * evicting live rows. Limit the extra hot-path work to an 8 MiB WAL. */
      ordinary_history_reclaim_locked(db_sz < s_ordinary_history.quota_bytes &&
                                      wal_sz <= 8u * 1024u * 1024u);
      db_sz = path_size_bytes(s_ordinary_history.path);
      wal_sz = path_size_bytes(wal_path);
      total_sz = (db_sz == UINT64_MAX ? 0u : db_sz) +
                 (wal_sz == UINT64_MAX ? 0u : wal_sz);
    }
    int pressure = total_sz > s_ordinary_history.quota_bytes;
#ifdef EDR_DUAL_HISTORY
    if (s_ordinary_history.dual) {
      int result = hd_pressure(s_ordinary_history.db);
      if (result < 0) {
        ordinary_history_block_locked("history_dual_pressure_unknown");
        return;
      }
      pressure = result;
    }
#endif
    if (pressure) {
      sqlite3_stmt *ev = NULL;
      int64_t ev_first = 0, ev_last = 0;
      uint64_t ev_cnt = 0u;
      if (sqlite3_prepare_v2(
              s_ordinary_history.db,
              "SELECT MIN(first_ns),MAX(last_ns),COUNT(*) FROM "
              "(SELECT first_ns,last_ns FROM ordinary_events ORDER BY id ASC LIMIT 256);",
              -1, &ev, NULL) == SQLITE_OK) {
        if (sqlite3_step(ev) == SQLITE_ROW) {
          ev_first = sqlite3_column_int64(ev, 0);
          ev_last = sqlite3_column_int64(ev, 1);
          ev_cnt = (uint64_t)sqlite3_column_int64(ev, 2);
        }
        sqlite3_finalize(ev);
      }
      if (ev_cnt > 0u && ev_first > 0 && ev_last >= ev_first) {
        int rc = sqlite3_exec(
            s_ordinary_history.db,
            "DELETE FROM ordinary_events WHERE id IN "
            "(SELECT id FROM ordinary_events ORDER BY id ASC LIMIT 256);",
            NULL, NULL, NULL);
        int deleted = rc == SQLITE_OK ? sqlite3_changes(s_ordinary_history.db) : 0;
#ifdef EDR_DUAL_HISTORY
        hd_invalidate_alloc();
#endif
        if (rc != SQLITE_OK || (uint64_t)deleted != ev_cnt)
          set_error("ordinary history capacity delete incomplete");
        if (deleted > 0) {
          (void)coverage_gaps_record_locked(
              "cache_capacity", "retention_evicted", r->tenant_id, r->endpoint_id,
              0u, 0u, 0u, ev_first, ev_last, (uint64_t)deleted, 1, "");
          if (sqlite3_wal_checkpoint_v2(s_ordinary_history.db, "main",
                                        SQLITE_CHECKPOINT_PASSIVE, NULL, NULL) != SQLITE_OK)
            set_error("ordinary history checkpoint after eviction failed");
          ordinary_history_reclaim_locked(0);
        }
      } else {
        set_error("ordinary history capacity range unavailable");
      }
    }
  }
  /* Leave the last row of the batch for non-mergeable events. Beginning
   * a new write run there would commit it before its first continuation. */
  if (can_merge && s_ordinary_history.tx_pending >= ordinary_history_batch_rows() - 1u)
    ordinary_history_commit_tx_locked();
  if (!s_ordinary_history.db) return;
  if (s_ordinary_history.blocked) return;
  ordinary_history_begin_tx_locked();
  if (s_ordinary_history.dual && (!s_ordinary_history.in_tx || sqlite3_get_autocommit(s_ordinary_history.db))) {
    ordinary_history_block_locked("history_dual_transaction_failed");
    return;
  }
  uint64_t seq = ++s_ordinary_history.host_seq;
  static char enc_cmdline[4400], enc_reg_key[4400], enc_task_path[4400];
  const char *cmd_text = r->cmdline[0] ? r->cmdline :
      (r->type == EDR_EVENT_SCRIPT_POWERSHELL ? r->script_snippet : "");
#ifdef EDR_TEST_HISTORY_SEGMENTS
  int segmented = s_ordinary_history.segmented && r->type == EDR_EVENT_SCRIPT_POWERSHELL;
  int direct = segmented && trial_direct(), packed = 0;
  if (!s_ordinary_history.dual && (trial_field_encrypt_locked("cmdline", seq, r->tenant_id, r->endpoint_id,
                                 cmd_text, enc_cmdline, sizeof(enc_cmdline), segmented, direct ? &packed : NULL) != 0 ||
#else
  if (!s_ordinary_history.dual && (evidence_field_encrypt_locked("cmdline", seq, r->tenant_id, r->endpoint_id,
                                    cmd_text, enc_cmdline, sizeof(enc_cmdline)) != 0 ||
#endif
      evidence_field_encrypt_locked("reg_key", seq, r->tenant_id, r->endpoint_id,
                                    r->reg_key_path, enc_reg_key, sizeof(enc_reg_key)) != 0 ||
      evidence_field_encrypt_locked("task_path", seq, r->tenant_id, r->endpoint_id,
                                    r->scheduled_task_path, enc_task_path, sizeof(enc_task_path)) != 0)) {
    return;
  }
  sqlite3_stmt *ins = s_ordinary_history.stmt_insert;
  if (!ins || s_ordinary_history.stmt_insert_dual != s_ordinary_history.dual) {
    if (ins) {
      sqlite3_finalize(ins);
      s_ordinary_history.stmt_insert = NULL;
      s_ordinary_history.stmt_insert_dual = -1;
    }
    const char *insert_sql = s_ordinary_history.dual ?
            "INSERT INTO ordinary_events(id,boot_id,agent_epoch,host_seq,tenant_id,"
            "endpoint_id,pid,process_start_key,process_creation_filetime_100ns,"
            "parent_pid,event_type,source_event_id,first_ns,last_ns,coalesce_count,"
            "file_key,net_dport,completeness,block_id,payload_at,payload_len)"
            " VALUES(?3,?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,1,?14,?15,?16,?17,?18,?19);" :
            "INSERT INTO ordinary_events(boot_id,agent_epoch,host_seq,tenant_id,"
            "endpoint_id,pid,process_start_key,process_creation_filetime_100ns,"
            "parent_pid,event_type,source_event_id,first_ns,last_ns,coalesce_count,"
            "file_key,path,old_path,cmdline,net_dst,net_dport,dns_query,reg_key,"
            "reg_op,task_path,logon_id,completeness) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,1,?14,?15,?16,"
            "?17,?18,?19,?20,?21,?22,?23,?24,?25);";
    if (sqlite3_prepare_v2(s_ordinary_history.db, insert_sql, -1, &ins, NULL) != SQLITE_OK) {
      if (s_ordinary_history.dual) ordinary_history_block_locked("history_dual_prepare_failed");
      return;
    }
    s_ordinary_history.stmt_insert = ins;
    s_ordinary_history.stmt_insert_dual = s_ordinary_history.dual;
  }
  sqlite3_reset(ins);
  sqlite3_clear_bindings(ins);
  bind_text(ins, 1, s_coverage_boot_id);
  sqlite3_bind_int64(ins, 2, (sqlite3_int64)epoch);
  sqlite3_bind_int64(ins, 3, (sqlite3_int64)seq);
  bind_text(ins, 4, r->tenant_id);
  bind_text(ins, 5, r->endpoint_id);
  sqlite3_bind_int64(ins, 6, (sqlite3_int64)r->pid);
  bind_text(ins, 7, start_str);
  bind_text(ins, 8, birth_str);
  sqlite3_bind_int64(ins, 9, (sqlite3_int64)r->ppid);
  sqlite3_bind_int64(ins, 10, (sqlite3_int64)r->type);
  bind_text(ins, 11, r->event_id);
  sqlite3_bind_int64(ins, 12, ts);
  sqlite3_bind_int64(ins, 13, ts);
  bind_text(ins, 14, fkey_str);
#ifdef EDR_DUAL_HISTORY
  int staged = 1;
  if (s_ordinary_history.dual) {
    staged = hd_stage(ins, r, seq, ts, start_str, birth_str, cmd_text);
  } else
#endif
  {
  bind_text(ins, 15, edr_behavior_event_path(r));
  bind_text(ins, 16, r->file_old_path);
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (direct) {
    /* One inline INSERT and no external frame or cursor to roll back. */
    if (!s_ordinary_history.in_tx || sqlite3_get_autocommit(s_ordinary_history.db) ||
        packed < HC_MIN || packed > HC_MAX ||
        sqlite3_bind_blob(ins, 17, enc_cmdline, packed, SQLITE_TRANSIENT) != SQLITE_OK) {
      set_error("trial direct history field binding failed");
      sqlite3_reset(ins);
      sqlite3_clear_bindings(ins);
      return;
    }
  } else if (segmented) {
    if (!trial_stage_segment(ins, seq, r->event_id, enc_cmdline)) {
      sqlite3_reset(ins);
      sqlite3_clear_bindings(ins);
      return;
    }
  } else
#endif
  bind_text(ins, 17, enc_cmdline);
  bind_text(ins, 18, r->net_dst);
  sqlite3_bind_int64(ins, 19, (sqlite3_int64)r->net_dport);
  bind_text(ins, 20, r->dns_query);
  bind_text(ins, 21, enc_reg_key);
  bind_text(ins, 22, r->reg_op);
  bind_text(ins, 23, enc_task_path);
  bind_text(ins, 24, r->logon_id);
  bind_text(ins, 25, edr_behavior_event_quality(r));
  }
#ifdef EDR_DUAL_HISTORY
  if (!staged && s_ordinary_history.dual) {
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    ordinary_history_abort_locked("history_dual_stage_failed");
    return;
  }
#endif
  int inserted = sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(s_ordinary_history.db) == 1;
  if (!inserted && s_ordinary_history.dual) {
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    ordinary_history_abort_locked("history_dual_insert_failed");
    return;
  }
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (direct && !inserted) {
    set_error("trial direct history insert failed");
    if (sqlite3_get_autocommit(s_ordinary_history.db)) ordinary_history_reset_tx_locked();
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    return;
  }
  if (segmented && !direct && !trial_finish_segment(inserted)) {
    sqlite3_reset(ins);
    sqlite3_clear_bindings(ins);
    return;
  }
#endif
  if (inserted) {
#ifdef EDR_TEST_HISTORY_SEGMENTS
    if (remember_script && s_ordinary_history.in_tx) {
      memcpy(s_ordinary_history.replay_digest, script_digest, sizeof(script_digest));
      s_ordinary_history.replay_ready = 1;
    }
#endif
    if (can_merge && s_ordinary_history.in_tx) {
      OrdinaryWriteInterval *last = &s_ordinary_history.previous;
      last->rowid = sqlite3_last_insert_rowid(s_ordinary_history.db);
      last->first_ns = last->last_ns = ts;
      copy_s(last->last_event_id, sizeof(last->last_event_id), r->event_id);
      memcpy(last->digest, digest, sizeof(last->digest));
    }
    if (s_db) {
      if (s_ordinary_history.in_tx) {
        if (!s_ordinary_history.tx_anchor_dirty) {
          const EvidenceAnchor *head = s_unpublished_anchor.loaded ?
              &s_unpublished_anchor : &s_evidence_anchor;
          s_ordinary_history.tx_anchor_epoch = head->agent_epoch;
          s_ordinary_history.tx_anchor_seq = head->committed_seq;
          memcpy(s_ordinary_history.tx_anchor_sha256, head->chain_sha256,
                 sizeof(s_ordinary_history.tx_anchor_sha256));
          s_ordinary_history.tx_anchor_dirty = 1;
        }
        if (epoch > s_ordinary_history.tx_anchor_epoch) {
          s_ordinary_history.tx_anchor_epoch = epoch;
        }
        s_ordinary_history.tx_anchor_seq++;
        evidence_anchor_compute_step(s_ordinary_history.tx_anchor_sha256,
                                     s_ordinary_history.tx_anchor_epoch,
                                     s_ordinary_history.tx_anchor_seq,
                                     r->event_id,
                                     s_ordinary_history.tx_anchor_sha256);
      } else {
        if (!s_unpublished_anchor.loaded) s_unpublished_anchor = s_evidence_anchor;
        if (epoch > s_unpublished_anchor.agent_epoch) s_unpublished_anchor.agent_epoch = epoch;
        ++s_unpublished_anchor.committed_seq;
        evidence_anchor_compute_step(s_unpublished_anchor.chain_sha256,
                                     s_unpublished_anchor.agent_epoch,
                                     s_unpublished_anchor.committed_seq, r->event_id,
                                     s_unpublished_anchor.chain_sha256);
        (void)evidence_anchor_flush_locked(s_db);
      }
    }
  } else {
    set_error("ordinary history insert failed");
    if (sqlite3_get_autocommit(s_ordinary_history.db)) ordinary_history_reset_tx_locked();
  }
  sqlite3_reset(ins);
  sqlite3_clear_bindings(ins);
  s_ordinary_history.tx_pending++;
  ordinary_history_maybe_flush_tx_locked();
}

static int window_scope_json(const EdrAlertWindowQuery *q, cJSON *root);
static int64_t alert_window_now_ms(void);
static uint64_t alert_window_clock_ns(void);
static int alert_window_acquire_lock(const AlertWindowRead *read);
static int alert_window_interrupted(void *arg);
static int alert_window_deadline_error(const AlertWindowRead *read);

static int ordinary_page_begin(const EdrOrdinaryHistoryPageQuery *page, AlertWindowRead *read,
                               EdrSha256Ctx *hash, cJSON *root) {
  const EdrAlertWindowQuery *q = &page->scope;
  int64_t now = alert_window_now_ms();
  if (q->expires_unix_ms <= now) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
  int64_t ms = q->expires_unix_ms - now;
  read->deadline.expires_ms = q->expires_unix_ms;
  read->started_mono_ns = alert_window_clock_ns();
  if (!read->started_mono_ns || read->started_mono_ns > UINT64_MAX - 2000000000ULL)
    return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  read->deadline.until_mono_ns = read->started_mono_ns + (uint64_t)(ms < 2000 ? ms : 2000) * 1000000ULL;

  /* Freeze the immutable scope and root expiry, not per-page deadlines,
   * offsets or receipt IDs. Bind length-prefixed compact projections in
   * SQL order below, including rows on either side of this byte prefix. */
  if (!window_scope_json(q, root)) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *scope = cJSON_GetObjectItemCaseSensitive(root, "scope");
  char *frozen = cJSON_PrintUnformatted(scope);
  if (!frozen) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  edr_sha256_init(hash);
  candidate_digest_text(hash, "edr.ordinary-history.v2");
  candidate_digest_text(hash, frozen);
  const char *selection = page->edges_v1 ? "edges_v1" : page->p0_script_v1 ? "p0_script_v1" :
                          page->p0_script_post_v1 ? "p0_script_post_v1" : NULL;
  if (selection) candidate_digest_text(hash, selection);
  cJSON_free(frozen);
  candidate_digest_u64(hash, (uint64_t)page->expires_unix_ms);
  cJSON *cursor = cJSON_AddObjectToObject(scope, "history_page");
  if (!cursor || !manifest_add_u64_text(cursor, "expires_unix_ms", (uint64_t)page->expires_unix_ms) ||
      (selection && !manifest_add_text(cursor, "selection", selection)) ||
      !manifest_add_u64(cursor, "consumed", page->consumed) ||
      !manifest_add_u64_text(cursor, "after_first_ns", (uint64_t)page->after_first_ns) ||
      !manifest_add_u64_text(cursor, "after_host_seq", page->after_host_seq) ||
      !manifest_add_text(cursor, "snapshot_sha256", page->snapshot_sha256) ||
      !manifest_add_text(cursor, "previous_task_id", page->previous_task_id) ||
      !manifest_add_text(cursor, "previous_result_sha256", page->previous_result_sha256))
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  return alert_window_acquire_lock(read);
}

/* Validate native storage classes and lengths before any integer cast or
 * decryption. Encrypted columns have the writer's 4400-byte buffer bound. */
static int ordinary_page_storage_row(sqlite3_stmt *st, int64_t prior, uint64_t seq) {
  static const int cap[] = {0, 0, EDR_BR_ID_LEN, 0, 0, 0, EDR_BR_STR_LONG, EDR_BR_STR_LONG,
                            ORDINARY_CMDLINE_CAP, 64, 0, EDR_BR_STR_MID, ORDINARY_REG_CAP, 32, ORDINARY_TASK_CAP, 64};
  for (int i = 0; i < (s_ordinary_history.dual ? 6 : 16); ++i) {
#ifdef EDR_TEST_HISTORY_SEGMENTS
    if (i == 8 && s_ordinary_history.segmented && trial_compact() &&
        sqlite3_column_int64(st, 1) == EDR_EVENT_SCRIPT_POWERSHELL) {
      if (!trial_compact_column(st, i)) return 0;
      continue;
    }
#endif
    if (!cap[i]) {
      if (sqlite3_column_type(st, i) != SQLITE_INTEGER) return 0;
    } else {
      if (sqlite3_column_type(st, i) != SQLITE_TEXT) return 0;
      const unsigned char *s = sqlite3_column_text(st, i);
      int n = sqlite3_column_bytes(st, i);
      if (!s || n < 0 || n >= 4400 || memchr(s, 0, (size_t)n)) return 0;
      /* Only a GCM envelope can exceed its projected plaintext capacity.
       * Legacy cleartext would otherwise be clipped before snapshot hashing. */
      int encrypted = (i == 8 || i == 12 || i == 14) && !strncmp((const char *)s, "enc:v1:", 7);
      if (!encrypted && n >= cap[i]) return 0;
    }
  }
  int64_t first = sqlite3_column_int64(st, 3), id = sqlite3_column_int64(st, 0);
  int64_t type = sqlite3_column_int64(st, 1), count = sqlite3_column_int64(st, 5);
  int64_t port = sqlite3_column_int64(st, 10);
  return id > 0 && first > 0 && first <= sqlite3_column_int64(st, 4) &&
         (first > prior || (first == prior && (uint64_t)id > seq)) &&
         type > 0 && type <= UINT32_MAX && ordinary_history_type_selected((uint32_t)type) &&
         count > 0 && count <= UINT32_MAX && port >= 0 && port <= UINT16_MAX;
}

/* Consume one complete row. Hash the entire authorized sequence even after
 * the first byte cut. Header accounting may shorten the prefix further. */
static int ordinary_page_append(cJSON *rows, cJSON *row, EdrSha256Ctx *hash, int consumed,
                                size_t *remaining, int *byte_cut) {
  char *text = cJSON_PrintUnformatted(row);
  if (!text) { cJSON_Delete(row); return 0; }
  candidate_digest_text(hash, text);
  size_t bytes = strlen(text);
  cJSON_free(text);
  if (!consumed && bytes >= *remaining) *byte_cut = 1;
  if (consumed || *byte_cut) {
    cJSON_Delete(row);
    return 1;
  }
  *remaining -= bytes;
  if (cJSON_AddItemToArray(rows, row)) return 1;
  cJSON_Delete(row);
  return 0;
}

typedef struct {
  const EdrOrdinaryHistoryPageQuery *page;
  cJSON *rows;
  EdrSha256Ctx *hash;
  size_t remaining;
  uint64_t prior;
  uint32_t scanned;
  int byte_cut;
} OrdinaryScriptCursor;

/* Take ownership of one decrypted row. Only the current page stays live
 * while the storage reader authenticates the rest of the selection. */
static int ordinary_script_emit(void *context, cJSON *row) {
  OrdinaryScriptCursor *cursor = context;
  const EdrOrdinaryHistoryPageQuery *page = cursor->page;
  const EdrAlertWindowQuery *q = &page->scope;
  uint64_t first, seq;
  const char *id = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "source_event_id"));
  if (++cursor->scanned > q->limit || !id || !*id ||
      !sqlite_decimal_u64(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "first_ns")), &first) ||
      !sqlite_decimal_u64(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "host_seq")), &seq) ||
      seq != cursor->scanned || first < cursor->prior || first > (uint64_t)q->until_ns ||
      (page->p0_script_v1 && seq == 1 ? first != (uint64_t)q->source_time_ns || strcmp(id, q->source_event_id)
                : first <= (uint64_t)q->source_time_ns || !strcmp(id, q->source_event_id)) ||
      (seq == page->consumed && first != (uint64_t)page->after_first_ns)) {
    cJSON_Delete(row);
    return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  }
  cursor->prior = first;
  return ordinary_page_append(cursor->rows, row, cursor->hash, seq <= page->consumed,
                              &cursor->remaining, &cursor->byte_cut) ? 0 : EDR_PARENT_CONTEXT_ERROR_STORAGE;
}

/* Read the owner, protected trigger and linked observations together from
 * the main cache. A missing case must never become an ordinary-history scan. */
static int ordinary_script_page_locked(OrdinaryScriptCursor *cursor, AlertWindowRead *read) {
  const EdrAlertWindowQuery *q = &cursor->page->scope;
  read->query = q;
  read->rows = cursor->rows;
  sqlite_u64_decimal(q->process_start_key, read->start);
  sqlite_u64_decimal(q->process_creation_filetime_100ns, read->birth);
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  sqlite3_progress_handler(s_db, 1000, alert_window_interrupted, read);
  int transaction = !exec_sql("BEGIN;");
  if (transaction) {
    rc = p0_script_rows_locked(cursor->page, read, cursor->hash, ordinary_script_emit, cursor);
    if (!rc && !cursor->scanned) rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (!rc && !exec_sql("COMMIT;")) transaction = 0;
    else if (!rc) rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  sqlite3_progress_handler(s_db, 0, NULL, NULL);
  if (transaction) sqlite_rollback_silent();
  return rc;
}

static int ordinary_history_query_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap,
    int signed_receipt, const EdrOrdinaryHistoryPageQuery *page) {
  if (!out || cap < 256u) return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  out[0] = '\0';
  int host_query = (pid == 0u && process_start_key == 0u &&
                    process_creation_filetime_100ns == 0u);
  if (!tenant_id || !tenant_id[0] || !endpoint_id || !endpoint_id[0] ||
      (!host_query && (!pid || !process_start_key || !process_creation_filetime_100ns)) ||
      from_ns <= 0 || until_ns < from_ns ||
      until_ns - from_ns > 1800000000000LL || limit == 0u || limit > 200u) {
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
  }
  cJSON *root = cJSON_CreateObject();
  cJSON *rows = root ? cJSON_AddArrayToObject(root, "rows") : NULL;
  if (!rows || !manifest_add_text(root, "schema", page ? "edr.ordinary-history.v2" : "edr.ordinary-history.v1") ||
      !cJSON_AddFalseToObject(root, "absence_is_evidence")) {
    cJSON_Delete(root);
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  AlertWindowRead read = {0};
  EdrSha256Ctx hash;
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  int truncated = 0, byte_cut = 0, omitted = 0, step;
  uint32_t integrity_errors = 0u, scanned = 0;
  size_t remaining = cap;
  if (page) {
    int start = ordinary_page_begin(page, &read, &hash, root);
    if (start) { cJSON_Delete(root); return start; }
    if (!s_db || !s_status.db_open || (!edr_ordinary_page_is_script(page) && !ordinary_history_enabled())) goto finish;
    if (edr_ordinary_page_is_script(page)) {
      OrdinaryScriptCursor cursor = {page, rows, &hash, cap, 0, 0, 0};
      int status = ordinary_script_page_locked(&cursor, &read);
      if (status) { rc = status; goto finish; }
      if (page->p0_script_post_v1) {
        /* The owner's planned deadline is already in p0_script_rows_locked's
         * snapshot. It is not a claim of capture through that instant. */
        cJSON *window = cJSON_AddObjectToObject(root, "script_window");
        if (!window || !cJSON_AddBoolToObject(window, "interrupted", read.interrupted) ||
            !manifest_add_u64_text(window, "planned_until_ns", (uint64_t)read.last_ns)) goto finish;
        candidate_digest_u64(&hash, (uint64_t)!!read.interrupted);
      }
      scanned = cursor.scanned;
      byte_cut = cursor.byte_cut;
      goto snapshot;
    }
  } else {
    evidence_cache_lock();
    if (!s_ordinary_history.dual && !ordinary_history_ensure_open_locked()) goto finish;
  }
  if (ordinary_history_commit_tx_locked() != 0 || s_ordinary_history.blocked) goto finish;
  db = s_ordinary_history.db;
  if (!db && s_status.ordinary_history_idle) {
    db = ordinary_history_readonly_locked();
    if (!db) s_status.ordinary_history_idle = 0;
  }
  if (!db) goto finish;
  if (page) {
    if (alert_window_deadline_error(&read)) goto finish;
    sqlite3_progress_handler(db, 1000, alert_window_interrupted, &read);
  }
  char start_str[32], birth_str[32];
  sqlite_u64_decimal(process_start_key, start_str);
  sqlite_u64_decimal(process_creation_filetime_100ns, birth_str);
  const char *sql_host =
      "SELECT %s "
      "FROM ordinary_events "
      "WHERE tenant_id=?1 AND endpoint_id=?2 "
      /* An ETW DNS observation with either lifetime key missing is a host
       * fact. Preserve the key that was observed, including in old caches. */
      "AND (event_type IN (?3,?4,?5,?10,?11,?12,?13) OR (event_type=?9 AND "
      "(process_start_key='0' OR (pid>0 AND process_creation_filetime_100ns='0')))) "
      "AND last_ns>=?6 AND first_ns<=?7 "
      "ORDER BY first_ns ASC, host_seq ASC LIMIT ?8;";
  int edges = page && page->edges_v1;
  if (ordinary_history_prepare(db, host_query ? sql_host : edges ? ordinary_edges_sql : ordinary_generation_sql,
                               &st) != SQLITE_OK) goto finish;
  bind_text(st, 1, tenant_id);
  bind_text(st, 2, endpoint_id);
  if (host_query) {
    sqlite3_bind_int64(st, 3, (sqlite3_int64)EDR_EVENT_AUTH_LOGIN);
    sqlite3_bind_int64(st, 4, (sqlite3_int64)EDR_EVENT_SERVICE_CREATE);
    sqlite3_bind_int64(st, 5, (sqlite3_int64)EDR_EVENT_SCHEDULED_TASK_CREATE);
    sqlite3_bind_int64(st, 9, (sqlite3_int64)EDR_EVENT_NET_DNS_QUERY);
    sqlite3_bind_int64(st, 10, (sqlite3_int64)EDR_EVENT_SCRIPT_WMI);
    sqlite3_bind_int64(st, 11, (sqlite3_int64)EDR_EVENT_LOG_CLEARED);
    sqlite3_bind_int64(st, 12, (sqlite3_int64)EDR_EVENT_DEFENDER_ALERT);
    sqlite3_bind_int64(st, 13, (sqlite3_int64)EDR_EVENT_SCRIPT_POWERSHELL);
  } else {
    sqlite3_bind_int64(st, 3, (sqlite3_int64)pid);
    bind_text(st, 4, start_str);
    bind_text(st, 5, birth_str);
  }
  sqlite3_bind_int64(st, 6, from_ns);
  sqlite3_bind_int64(st, 7, until_ns);
  if (sqlite3_bind_int(st, 8, (int)limit + !edges) != SQLITE_OK ||
      (edges && sqlite3_bind_text(st, 9, page->scope.source_event_id, -1, SQLITE_TRANSIENT) != SQLITE_OK))
    goto finish;

  int64_t prior_first = 0;
  uint64_t prior_seq = 0;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (scanned >= limit) {
      truncated = 1;
      break;
    }
    ++scanned;
    if (edges) omitted = sqlite3_column_int(st, s_ordinary_history.dual ? 13 : 16);
    if (page) {
      if (alert_window_deadline_error(&read)) goto finish;
      if (!ordinary_page_storage_row(st, prior_first, prior_seq)) {
        rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
        goto finish;
      }
      prior_first = sqlite3_column_int64(st, 3);
      prior_seq = (uint64_t)sqlite3_column_int64(st, 0);
      if (scanned == page->consumed &&
          (prior_first != page->after_first_ns || prior_seq != page->after_host_seq)) {
        rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
        goto finish;
      }
    }
    cJSON *row = cJSON_CreateObject();
    uint64_t row_seq = (uint64_t)sqlite3_column_int64(st, 0);
    const char *fields[9];
#ifdef EDR_DUAL_HISTORY
    if (s_ordinary_history.dual) {
      if (!hd_unpack(db, st, tenant_id, endpoint_id, fields)) {
        cJSON_Delete(row);
        ordinary_history_block_locked("history_dual_integrity_failure");
        s_field_crypto.integrity_failures++;
        rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
        goto finish;
      }
    } else
#endif
    {
    static char dec_cmdline[ORDINARY_CMDLINE_CAP], dec_reg_key[2200], dec_task_path[2200];
#ifdef EDR_TEST_HISTORY_SEGMENTS
    int c_rc;
    char envelope[HS_MAX_TEXT + 1];
    if (s_ordinary_history.segmented && sqlite3_column_int(st, 1) == EDR_EVENT_SCRIPT_POWERSHELL) {
      if (!trial_read_segment(db, st, envelope)) {
        cJSON_Delete(row);
        set_error("trial history segment failed verification");
        rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
        goto finish;
      }
      c_rc = trial_field_decrypt_locked("cmdline", row_seq, tenant_id, endpoint_id, envelope,
                                        dec_cmdline, sizeof(dec_cmdline), 1);
    } else {
      c_rc = evidence_field_decrypt_locked("cmdline", row_seq, tenant_id, endpoint_id,
          (const char *)sqlite3_column_text(st, 8), dec_cmdline, sizeof(dec_cmdline));
    }
#else
    const char *stored_command = (const char *)sqlite3_column_text(st, 8);
    int c_rc = evidence_field_decrypt_locked(
        "cmdline", row_seq, tenant_id, endpoint_id, stored_command, dec_cmdline, sizeof(dec_cmdline));
#endif
    int r_rc = evidence_field_decrypt_locked(
        "reg_key", row_seq, tenant_id, endpoint_id,
        (const char *)sqlite3_column_text(st, 12), dec_reg_key,
        sizeof(dec_reg_key));
    int t_rc = evidence_field_decrypt_locked(
        "task_path", row_seq, tenant_id, endpoint_id,
        (const char *)sqlite3_column_text(st, 14), dec_task_path,
        sizeof(dec_task_path));
    if (c_rc != 0 || r_rc != 0 || t_rc != 0 ||
        (page && (strlen(dec_reg_key) >= ORDINARY_REG_CAP || strlen(dec_task_path) >= ORDINARY_TASK_CAP))) {
      integrity_errors++;
    }
    fields[0] = (const char *)sqlite3_column_text(st, 6);
    fields[1] = (const char *)sqlite3_column_text(st, 7);
    fields[2] = dec_cmdline;
    fields[3] = (const char *)sqlite3_column_text(st, 9);
    fields[4] = (const char *)sqlite3_column_text(st, 11);
    fields[5] = dec_reg_key;
    fields[6] = (const char *)sqlite3_column_text(st, 13);
    fields[7] = dec_task_path;
    fields[8] = (const char *)sqlite3_column_text(st, 15);
    }
    if (!row ||
        !manifest_add_u64_text(row, "host_seq", row_seq) ||
        !manifest_add_u64(row, "type", (uint32_t)sqlite3_column_int64(st, 1)) ||
        !manifest_add_text(row, "source_event_id", (const char *)sqlite3_column_text(st, 2)) ||
        !manifest_add_u64_text(row, "first_ns", (uint64_t)sqlite3_column_int64(st, 3)) ||
        !manifest_add_u64_text(row, "last_ns", (uint64_t)sqlite3_column_int64(st, 4)) ||
        !manifest_add_u64(row, "count", (uint64_t)sqlite3_column_int64(st, 5)) ||
        !manifest_add_text(row, "path", fields[0]) ||
        !manifest_add_text(row, "old_path", fields[1]) ||
        !manifest_add_text(row, "cmdline", fields[2]) ||
        !manifest_add_text(row, "net_dst", fields[3]) ||
        !manifest_add_u64(row, "net_dport", (uint32_t)sqlite3_column_int64(st, 10)) ||
        !manifest_add_text(row, "dns_query", fields[4]) ||
        !manifest_add_text(row, "reg_key", fields[5]) ||
        !manifest_add_text(row, "reg_op", fields[6]) ||
        !manifest_add_text(row, "task_path", fields[7]) ||
        !manifest_add_text(row, "logon_id", fields[8])) {
      cJSON_Delete(row);
      goto finish;
    }
    if (page) {
      if (!ordinary_page_append(rows, row, &hash, scanned <= page->consumed, &remaining, &byte_cut)) goto finish;
    } else if (!cJSON_AddItemToArray(rows, row)) { cJSON_Delete(row); goto finish; }
  }
  /* Only limit+1 can exit before SQLITE_DONE. Byte cuts still verify the
   * remaining authorized rows and cannot mask a failed step or GCM tag. */
  int final_rc = sqlite3_finalize(st);
  st = NULL;
  if ((!truncated && step != SQLITE_DONE) || final_rc != SQLITE_OK) {
    char error[128];
    snprintf(error, sizeof(error), "ordinary history query failed (step=%d finalize=%d)", step, final_rc);
    set_error(error);
    goto finish;
  }
  if (signed_receipt && integrity_errors) {
    rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    goto finish;
  }
snapshot:
  if (page) {
    uint8_t digest[EDR_SHA256_DIGEST_LEN];
    char snapshot[65];
    truncated |= omitted;
    candidate_digest_u64(&hash, (uint64_t)truncated);
    edr_sha256_final(&hash, digest);
    hex_encode_bytes(digest, sizeof(digest), snapshot);
    if (page->consumed && (scanned <= page->consumed || strcmp(snapshot, page->snapshot_sha256))) {
      rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
      goto finish;
    }
    if (!manifest_add_text(root, "snapshot_sha256", snapshot)) goto finish;
    if (byte_cut && !rows->child) { rc = EDR_PARENT_CONTEXT_ERROR_BUDGET; goto finish; }
    truncated |= byte_cut;
  }
  if (!cJSON_AddBoolToObject(root, "output_truncated", truncated) ||
      !manifest_add_u64(root, "integrity_errors", integrity_errors)) goto finish;
  rc = 0;
finish:
#ifdef EDR_DUAL_HISTORY
  /* Never retain decoded bytes across queries or reuse them in a writer. */
  if (db && s_hd) hd_reset_batch();
#endif
  sqlite3_finalize(st);
  if (db) {
    if (page) sqlite3_progress_handler(db, 0, NULL, NULL);
    if (db != s_ordinary_history.db) {
      ordinary_history_release_db_locked(db);
      sqlite3_close(db);
    }
  }
  evidence_cache_unlock();
  if (page) {
    int deadline = alert_window_deadline_error(&read);
    if (deadline) rc = deadline;
  }
  if (rc) { cJSON_Delete(root); return rc; }
  char *json = cJSON_PrintUnformatted(root);
  if (signed_receipt && json && strlen(json) >= cap) {
    /* Trim only after the entire authorized scan and all integrity checks.
     * The detached tree is private. No retry can see a different snapshot.
     * Compact JSON costs one comma per extra row. Even if changing false to
     * true saves the one byte needed, truncation must actually omit a row. */
    size_t length = strlen(json);
    cJSON_free(json);
    cJSON *flag = cJSON_GetObjectItemCaseSensitive(root, "output_truncated");
    if (!truncated) {
      (void)cJSON_SetBoolValue(flag, 1);
      length -= sizeof("false") - sizeof("true");
    }
    int count = cJSON_GetArraySize(rows);
    do {
      if (count <= 1) {
        cJSON_Delete(root);
        return EDR_PARENT_CONTEXT_ERROR_BUDGET;
      }
      cJSON *last = cJSON_DetachItemFromArray(rows, --count);
      char *text = cJSON_PrintUnformatted(last);
      cJSON_Delete(last);
      if (!text) {
        cJSON_Delete(root);
        return EDR_PARENT_CONTEXT_ERROR_STORAGE;
      }
      length -= strlen(text) + 1u;
      cJSON_free(text);
    } while (length >= cap);
    json = cJSON_PrintUnformatted(root);
  }
  cJSON_Delete(root);
  if (!json) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  size_t len = strlen(json);
  if (len >= cap) {
    cJSON_free(json);
    return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  }
  if (page && (rc = alert_window_deadline_error(&read)) != 0) { cJSON_free(json); return rc; }
  memcpy(out, json, len + 1u);
  cJSON_free(json);
  return 0;
}

int edr_local_evidence_cache_query_ordinary_history_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap) {
  return ordinary_history_query_json(tenant_id, endpoint_id, pid, process_start_key,
                                     process_creation_filetime_100ns, from_ns, until_ns,
                                     limit, out, cap, 0, NULL);
}

int edr_local_evidence_cache_query_ordinary_history_receipt_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap) {
  return ordinary_history_query_json(tenant_id, endpoint_id, pid, process_start_key,
                                     process_creation_filetime_100ns, from_ns, until_ns,
                                     limit, out, cap, 1, NULL);
}

int edr_local_evidence_cache_query_ordinary_history_page_json(
    const EdrOrdinaryHistoryPageQuery *page, char *out, size_t cap) {
  if (!out || !cap) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  *out = 0;
  if (!page) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  const EdrAlertWindowQuery *q = &page->scope;
  if (!q->kind || strcmp(q->kind, EDR_ORDINARY_HISTORY_COMMAND) || !q->pid ||
      !parent_context_scope_text(q->alert_id, 128) || !parent_context_scope_text(q->source_event_id, EDR_BR_ID_LEN) ||
      !parent_context_scope_text(q->tenant_id, sizeof(((EdrBehaviorRecord *)0)->tenant_id)) ||
      !parent_context_scope_text(q->endpoint_id, EDR_BR_ID_LEN) || q->pre_snapshot_sha256 || !edr_window_page_valid(q) ||
      q->include_gap_detail || q->include_coverage_gaps || q->remote_port ||
      q->from_ns > q->source_time_ns || q->source_time_ns > q->until_ns ||
      (page->edges_v1 && (page->edges_v1 != 1 || q->until_ns != q->source_time_ns ||
                          q->from_ns >= q->source_time_ns || q->limit != 200)) ||
      (edr_ordinary_page_is_script(page) &&
       ((page->p0_script_v1 != 1 && page->p0_script_post_v1 != 1) ||
        (page->p0_script_v1 && page->p0_script_post_v1) || page->edges_v1 ||
        q->from_ns <= 0 || q->from_ns != q->source_time_ns || !q->process_start_key ||
        !q->process_creation_filetime_100ns || q->limit != 200 || page->after_host_seq != page->consumed ||
        q->until_ns - q->source_time_ns > INT64_C(120000000000) ||
        (page->p0_script_post_v1 && (q->until_ns - q->source_time_ns < INT64_C(1000000000) ||
                                   (q->until_ns - q->source_time_ns) % INT64_C(1000000000))) ||
        (q->until_ns == q->source_time_ns && page->consumed) ||
        (page->consumed && (page->p0_script_v1 && page->consumed == 1
                                ? page->after_first_ns != q->source_time_ns
                                : page->after_first_ns <= q->source_time_ns)))) ||
      q->expires_unix_ms > page->expires_unix_ms || page->consumed >= q->limit ||
      q->max_bytes < 512 || q->max_bytes > EDR_ALERT_WINDOW_RESULT_LIMIT || cap <= q->max_bytes ||
      !page->snapshot_sha256 || !page->previous_task_id || !page->previous_result_sha256)
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
  if (page->consumed) {
    if (page->after_first_ns <= 0 || page->after_first_ns > q->until_ns ||
        !page->after_host_seq || page->after_host_seq > INT64_MAX ||
        !edr_window_hex(page->snapshot_sha256, 64) || !edr_window_hex(page->previous_result_sha256, 64) ||
        strncmp(page->previous_task_id, "lcq-", 4) || !edr_window_hex(page->previous_task_id + 4, 48))
      return EDR_PARENT_CONTEXT_ERROR_INVALID;
  } else if (page->after_first_ns || page->after_host_seq || *page->snapshot_sha256 ||
             *page->previous_task_id || *page->previous_result_sha256) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  return ordinary_history_query_json(q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
                                     q->process_creation_filetime_100ns, q->from_ns, q->until_ns,
                                     q->limit, out, (size_t)q->max_bytes + 1u, 1, page);
}
