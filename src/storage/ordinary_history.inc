/* WP8 + WP9: Bounded, opt-in ordinary history sidecar with 250ms safe
 * interval coalescing (never crossing rename/delete/execute/alert boundaries)
 * and generation-bound query (ordinary_history_v1).
 * Included inside local_evidence_cache.c under EDR_HAVE_SQLITE. */

#define ORDINARY_HISTORY_SUFFIX ".ordinary-history"
#define ORDINARY_HISTORY_DEFAULT_QUOTA (64ULL * 1024ULL * 1024ULL)
#define ORDINARY_HISTORY_DEFAULT_TTL_NS (24LL * 3600LL * 1000000000LL)
#define ORDINARY_HISTORY_COALESCE_NS INT64_C(250000000)
#define ORDINARY_HISTORY_BATCH_ROWS 32u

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
  char path[sizeof(s_status.path) + sizeof(ORDINARY_HISTORY_SUFFIX)];
  uint64_t host_seq;
  uint64_t quota_bytes;
  int64_t ttl_ns;
  uint64_t tx_started_clock_ns;
  uint32_t tx_pending;
  uint32_t writes_since_gc;
  int in_tx;
  int enabled;
  int tx_anchor_dirty;
  uint64_t tx_anchor_epoch;
  uint64_t tx_anchor_seq;
  char tx_anchor_sha256[65];
  OrdinaryWriteInterval previous;
} s_ordinary_history;

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
sqlite3 *edr_local_evidence_cache_test_ordinary_connection(void) {
  return s_ordinary_history.db;
}
#endif

static void ordinary_history_reset_tx_locked(void) {
  s_ordinary_history.previous.rowid = 0;
  s_ordinary_history.tx_anchor_dirty = 0;
  s_ordinary_history.in_tx = 0;
  s_ordinary_history.tx_pending = 0u;
  s_ordinary_history.tx_started_clock_ns = 0u;
}

static int ordinary_history_commit_tx_locked(void) {
  sqlite3 *db = s_ordinary_history.db;
  if (!db || !s_ordinary_history.in_tx) return 0;
  int rc = sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL);
  if (rc != SQLITE_OK) {
    int rollback = sqlite3_get_autocommit(db) ? SQLITE_OK :
        sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
    char error[128];
    snprintf(error, sizeof(error), "ordinary history commit failed (rc=%d), rollback rc=%d", rc, rollback);
    set_error(error);
    if (!sqlite3_get_autocommit(db)) {
      /* Never reuse a connection whose failed batch is still visible. */
      sqlite3_close_v2(db);
      s_ordinary_history.db = NULL;
    }
  } else if (s_ordinary_history.tx_anchor_dirty && s_db) {
    evidence_anchor_ensure_loaded_locked(s_db);
    s_evidence_anchor.agent_epoch = s_ordinary_history.tx_anchor_epoch;
    s_evidence_anchor.committed_seq = s_ordinary_history.tx_anchor_seq;
    memcpy(s_evidence_anchor.chain_sha256, s_ordinary_history.tx_anchor_sha256,
           sizeof(s_evidence_anchor.chain_sha256));
    evidence_anchor_persist_locked(s_db);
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
  if (s_ordinary_history.tx_pending >= ORDINARY_HISTORY_BATCH_ROWS ||
      (s_ordinary_history.tx_started_clock_ns > 0u &&
       now_clock >= s_ordinary_history.tx_started_clock_ns &&
       now_clock - s_ordinary_history.tx_started_clock_ns >= UINT64_C(1000000000))) {
    ordinary_history_commit_tx_locked();
  }
}

static int ordinary_history_enabled(void) {
  const char *v = getenv("EDR_ORDINARY_HISTORY");
  return v && strcmp(v, "1") == 0;
}

static void ordinary_history_close_locked(void) {
  ordinary_history_commit_tx_locked();
  if (s_ordinary_history.db) {
    sqlite3_close(s_ordinary_history.db);
    s_ordinary_history.db = NULL;
  }
  memset(&s_ordinary_history, 0, sizeof(s_ordinary_history));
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
    int n = free_pages > 1024 ? 1024 : free_pages;
    char sql[64];
    snprintf(sql, sizeof(sql), "PRAGMA incremental_vacuum(%d);", n);
    if (sqlite3_exec(s_ordinary_history.db, sql, NULL, NULL, NULL) != SQLITE_OK)
      set_error("ordinary history incremental vacuum failed");
    trim_wal = 1;
  }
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

static int ordinary_history_ensure_open_locked(void) {
  if (!ordinary_history_enabled()) return 0;
  if (s_ordinary_history.db) return 1;
  if (!s_status.path[0]) return 0;
  snprintf(s_ordinary_history.path, sizeof(s_ordinary_history.path), "%s%s",
           s_status.path, ORDINARY_HISTORY_SUFFIX);
  s_ordinary_history.quota_bytes = ORDINARY_HISTORY_DEFAULT_QUOTA;
  s_ordinary_history.ttl_ns = ORDINARY_HISTORY_DEFAULT_TTL_NS;
  if (sqlite3_open(s_ordinary_history.path, &s_ordinary_history.db) != SQLITE_OK ||
      !s_ordinary_history.db) {
    if (s_ordinary_history.db) {
      sqlite3_close(s_ordinary_history.db);
      s_ordinary_history.db = NULL;
    }
    return 0;
  }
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
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(s_ordinary_history.db,
                         "SELECT COALESCE(MAX(host_seq), 0) FROM ordinary_events;",
                         -1, &st, NULL) == SQLITE_OK) {
    if (sqlite3_step(st) == SQLITE_ROW) {
      s_ordinary_history.host_seq = (uint64_t)sqlite3_column_int64(st, 0);
    }
    sqlite3_finalize(st);
  }
  s_ordinary_history.enabled = 1;
  return 1;
}

static int ordinary_history_type_selected(const EdrBehaviorRecord *r) {
  if (!r) return 0;
  switch (r->type) {
    case EDR_EVENT_PROCESS_CREATE:
    case EDR_EVENT_PROCESS_TERMINATE:
    case EDR_EVENT_FILE_CREATE:
    case EDR_EVENT_FILE_WRITE:
    case EDR_EVENT_FILE_RENAME:
    case EDR_EVENT_FILE_DELETE:
    case EDR_EVENT_REG_CREATE_KEY:
    case EDR_EVENT_REG_SET_VALUE:
    case EDR_EVENT_REG_DELETE_KEY:
    case EDR_EVENT_SERVICE_CREATE:
    case EDR_EVENT_SCHEDULED_TASK_CREATE:
    case EDR_EVENT_AUTH_LOGIN:
    case EDR_EVENT_NET_DNS_QUERY:
    case EDR_EVENT_NET_CONNECT:
    case EDR_EVENT_SCRIPT_POWERSHELL:
    case EDR_EVENT_SCRIPT_WMI:
    case EDR_EVENT_LOG_CLEARED:
    case EDR_EVENT_DEFENDER_ALERT:
    case EDR_EVENT_DLL_LOAD:
      return 1;
    default:
      return 0;
  }
}

static int ordinary_history_is_host_or_etw_unattributed(const EdrBehaviorRecord *r) {
  if (!r) return 0;
  if (r->type == EDR_EVENT_AUTH_LOGIN ||
      r->type == EDR_EVENT_SERVICE_CREATE ||
      r->type == EDR_EVENT_SCHEDULED_TASK_CREATE ||
      r->type == EDR_EVENT_SCRIPT_POWERSHELL ||
      r->type == EDR_EVENT_SCRIPT_WMI ||
      r->type == EDR_EVENT_LOG_CLEARED ||
      r->type == EDR_EVENT_DEFENDER_ALERT) {
    return 1;
  }
  if (r->type == EDR_EVENT_NET_DNS_QUERY && r->pid != 0u &&
      (!r->process_start_key || !r->process_creation_filetime_100ns)) {
    return 1;
  }
  return 0;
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
      ts < last->last_ns || ts - last->first_ns > ORDINARY_HISTORY_COALESCE_NS ||
      memcmp(last->digest, digest, sizeof(last->digest))) return 0;
  if (!strcmp(last->last_event_id, r->event_id)) {
    if (ts != last->last_ns) return 0;
    last->rowid = rowid; /* exact immediate replay */
    ordinary_history_maybe_flush_tx_locked();
    return 1;
  }
  sqlite3_stmt *upd = NULL;
  int updated = 0;
  if (sqlite3_prepare_v2(s_ordinary_history.db,
      "UPDATE ordinary_events SET last_ns=?1,coalesce_count=coalesce_count+1 WHERE id=?2;",
      -1, &upd, NULL) == SQLITE_OK) {
    sqlite3_bind_int64(upd, 1, ts);
    sqlite3_bind_int64(upd, 2, rowid);
    updated = sqlite3_step(upd) == SQLITE_DONE && sqlite3_changes(s_ordinary_history.db) == 1;
  }
  sqlite3_finalize(upd);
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

static void ordinary_history_record_locked(const EdrBehaviorRecord *r,
                                           int64_t ts,
                                           uint64_t resolved_file_key, int protected_event) {
  sqlite3_int64 previous_id = s_ordinary_history.previous.rowid;
  s_ordinary_history.previous.rowid = 0;
  int host_scoped = ordinary_history_is_host_or_etw_unattributed(r);
  if (!ordinary_history_type_selected(r) || ts <= 0 ||
      !r->tenant_id[0] || !r->endpoint_id[0]) {
    return;
  }
  if (!host_scoped &&
      (!r->pid || !r->process_start_key || !r->process_creation_filetime_100ns)) {
    return;
  }
  if (r->type == EDR_EVENT_DLL_LOAD && r->priority != 0u &&
      r->cert_revoked_ancestor == 0u) {
    const char *dll_path = r->file_path[0] ? r->file_path : r->exe_path;
    if (!dll_path[0] || edr_path_is_os_system_dll(dll_path)) {
      if (!ordinary_history_process_has_active_window_locked(r, ts)) {
        return;
      }
    }
  }
  if (!ordinary_history_ensure_open_locked()) return;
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
    if (!s_ordinary_history.db) return;
    if (s_ordinary_history.ttl_ns > 0 && ts > s_ordinary_history.ttl_ns) {
      int64_t cutoff_ns = ts - s_ordinary_history.ttl_ns;
      sqlite3_stmt *ttl_q = NULL;
      int64_t ttl_first = 0, ttl_last = 0;
      uint64_t ttl_cnt = 0u;
      if (sqlite3_prepare_v2(
              s_ordinary_history.db,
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
                               "DELETE FROM ordinary_events WHERE last_ns<?1;",
                               -1, &ttl_del, NULL) == SQLITE_OK) {
          sqlite3_bind_int64(ttl_del, 1, cutoff_ns);
          if (sqlite3_step(ttl_del) == SQLITE_DONE)
            deleted = sqlite3_changes(s_ordinary_history.db);
          sqlite3_finalize(ttl_del);
        }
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
    if (total_sz > s_ordinary_history.quota_bytes) {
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
  if (can_merge && s_ordinary_history.tx_pending >= ORDINARY_HISTORY_BATCH_ROWS - 1u)
    ordinary_history_commit_tx_locked();
  if (!s_ordinary_history.db) return;
  ordinary_history_begin_tx_locked();

  uint64_t seq = ++s_ordinary_history.host_seq;
  static char enc_cmdline[4400], enc_reg_key[4400], enc_task_path[4400];
  const char *cmd_text = r->cmdline[0] ? r->cmdline :
      (r->type == EDR_EVENT_SCRIPT_POWERSHELL ? r->script_snippet : "");
  if (evidence_field_encrypt_locked("cmdline", seq, r->tenant_id, r->endpoint_id,
                                    cmd_text, enc_cmdline, sizeof(enc_cmdline)) != 0 ||
      evidence_field_encrypt_locked("reg_key", seq, r->tenant_id, r->endpoint_id,
                                    r->reg_key_path, enc_reg_key, sizeof(enc_reg_key)) != 0 ||
      evidence_field_encrypt_locked("task_path", seq, r->tenant_id, r->endpoint_id,
                                    r->scheduled_task_path, enc_task_path, sizeof(enc_task_path)) != 0) {
    return;
  }
  sqlite3_stmt *ins = NULL;
  if (sqlite3_prepare_v2(
          s_ordinary_history.db,
          "INSERT INTO ordinary_events(boot_id,agent_epoch,host_seq,tenant_id,"
          "endpoint_id,pid,process_start_key,process_creation_filetime_100ns,"
          "parent_pid,event_type,source_event_id,first_ns,last_ns,coalesce_count,"
          "file_key,path,old_path,cmdline,net_dst,net_dport,dns_query,reg_key,"
          "reg_op,task_path,logon_id,completeness) "
          "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,1,?14,?15,?16,"
          "?17,?18,?19,?20,?21,?22,?23,?24,?25);",
          -1, &ins, NULL) != SQLITE_OK) {
    return;
  }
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
  bind_text(ins, 15, edr_behavior_event_path(r));
  bind_text(ins, 16, r->file_old_path);
  bind_text(ins, 17, enc_cmdline);
  bind_text(ins, 18, r->net_dst);
  sqlite3_bind_int64(ins, 19, (sqlite3_int64)r->net_dport);
  bind_text(ins, 20, r->dns_query);
  bind_text(ins, 21, enc_reg_key);
  bind_text(ins, 22, r->reg_op);
  bind_text(ins, 23, enc_task_path);
  bind_text(ins, 24, r->logon_id);
  bind_text(ins, 25, edr_behavior_event_quality(r));
  if (sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(s_ordinary_history.db) == 1) {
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
          evidence_anchor_ensure_loaded_locked(s_db);
          s_ordinary_history.tx_anchor_epoch = s_evidence_anchor.agent_epoch;
          s_ordinary_history.tx_anchor_seq = s_evidence_anchor.committed_seq;
          memcpy(s_ordinary_history.tx_anchor_sha256,
                 s_evidence_anchor.chain_sha256,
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
        evidence_anchor_advance_locked(s_db, epoch, r->event_id);
      }
    }
  } else {
    set_error("ordinary history insert failed");
    if (sqlite3_get_autocommit(s_ordinary_history.db)) ordinary_history_reset_tx_locked();
  }
  sqlite3_finalize(ins);
  s_ordinary_history.tx_pending++;
  ordinary_history_maybe_flush_tx_locked();
}

static int ordinary_history_query_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap,
    int signed_receipt) {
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
  evidence_cache_lock();
  if (!ordinary_history_ensure_open_locked() || ordinary_history_commit_tx_locked() != 0) {
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  char start_str[32], birth_str[32];
  sqlite_u64_decimal(process_start_key, start_str);
  sqlite_u64_decimal(process_creation_filetime_100ns, birth_str);
  sqlite3_stmt *st = NULL;
  const char *sql_gen =
      "SELECT host_seq,event_type,source_event_id,first_ns,last_ns,coalesce_count,"
      "path,old_path,cmdline,net_dst,net_dport,dns_query,reg_key,reg_op,task_path,logon_id "
      "FROM ordinary_events "
      "WHERE tenant_id=?1 AND endpoint_id=?2 AND pid=?3 "
      "AND process_start_key=?4 AND process_creation_filetime_100ns=?5 "
      "AND last_ns>=?6 AND first_ns<=?7 "
      "ORDER BY first_ns ASC, host_seq ASC LIMIT ?8;";
  const char *sql_host =
      "SELECT host_seq,event_type,source_event_id,first_ns,last_ns,coalesce_count,"
      "path,old_path,cmdline,net_dst,net_dport,dns_query,reg_key,reg_op,task_path,logon_id "
      "FROM ordinary_events "
      "WHERE tenant_id=?1 AND endpoint_id=?2 "
      "AND (event_type IN (?3,?4,?5,?10,?11,?12,?13) OR (event_type=?9 AND process_start_key='0')) "
      "AND last_ns>=?6 AND first_ns<=?7 "
      "ORDER BY first_ns ASC, host_seq ASC LIMIT ?8;";
  if (sqlite3_prepare_v2(s_ordinary_history.db, host_query ? sql_host : sql_gen,
                         -1, &st, NULL) != SQLITE_OK) {
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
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
  sqlite3_bind_int(st, 8, (int)limit + 1);

  cJSON *root = cJSON_CreateObject();
  cJSON *rows = root ? cJSON_AddArrayToObject(root, "rows") : NULL;
  int truncated = 0;
  uint32_t integrity_errors = 0u;
  if (!root || !rows ||
      !manifest_add_text(root, "schema", "edr.ordinary-history.v1") ||
      !cJSON_AddFalseToObject(root, "absence_is_evidence")) {
    cJSON_Delete(root);
    sqlite3_finalize(st);
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if ((unsigned)cJSON_GetArraySize(rows) >= limit) {
      truncated = 1;
      break;
    }
    cJSON *row = cJSON_CreateObject();
    uint64_t row_seq = (uint64_t)sqlite3_column_int64(st, 0);
    static char dec_cmdline[2200], dec_reg_key[2200], dec_task_path[2200];
    int c_rc = evidence_field_decrypt_locked(
        "cmdline", row_seq, tenant_id, endpoint_id,
        (const char *)sqlite3_column_text(st, 8), dec_cmdline,
        sizeof(dec_cmdline));
    int r_rc = evidence_field_decrypt_locked(
        "reg_key", row_seq, tenant_id, endpoint_id,
        (const char *)sqlite3_column_text(st, 12), dec_reg_key,
        sizeof(dec_reg_key));
    int t_rc = evidence_field_decrypt_locked(
        "task_path", row_seq, tenant_id, endpoint_id,
        (const char *)sqlite3_column_text(st, 14), dec_task_path,
        sizeof(dec_task_path));
    if (c_rc != 0 || r_rc != 0 || t_rc != 0) {
      integrity_errors++;
    }
    if (!row ||
        !manifest_add_u64_text(row, "host_seq", row_seq) ||
        !manifest_add_u64(row, "type", (uint32_t)sqlite3_column_int64(st, 1)) ||
        !manifest_add_text(row, "source_event_id", (const char *)sqlite3_column_text(st, 2)) ||
        !manifest_add_u64_text(row, "first_ns", (uint64_t)sqlite3_column_int64(st, 3)) ||
        !manifest_add_u64_text(row, "last_ns", (uint64_t)sqlite3_column_int64(st, 4)) ||
        !manifest_add_u64(row, "count", (uint64_t)sqlite3_column_int64(st, 5)) ||
        !manifest_add_text(row, "path", (const char *)sqlite3_column_text(st, 6)) ||
        !manifest_add_text(row, "old_path", (const char *)sqlite3_column_text(st, 7)) ||
        !manifest_add_text(row, "cmdline", dec_cmdline) ||
        !manifest_add_text(row, "net_dst", (const char *)sqlite3_column_text(st, 9)) ||
        !manifest_add_u64(row, "net_dport", (uint32_t)sqlite3_column_int64(st, 10)) ||
        !manifest_add_text(row, "dns_query", (const char *)sqlite3_column_text(st, 11)) ||
        !manifest_add_text(row, "reg_key", dec_reg_key) ||
        !manifest_add_text(row, "reg_op", (const char *)sqlite3_column_text(st, 13)) ||
        !manifest_add_text(row, "task_path", dec_task_path) ||
        !manifest_add_text(row, "logon_id", (const char *)sqlite3_column_text(st, 15)) ||
        !cJSON_AddItemToArray(rows, row)) {
      cJSON_Delete(row);
      cJSON_Delete(root);
      sqlite3_finalize(st);
      evidence_cache_unlock();
      return EDR_PARENT_CONTEXT_ERROR_STORAGE;
    }
  }
  /* The lookahead row is the only intentional exit before SQLITE_DONE.
   * An interrupted scan must not publish its prefix as a complete receipt. */
  int final_rc = sqlite3_finalize(st);
  if ((!truncated && step != SQLITE_DONE) || final_rc != SQLITE_OK) {
    char error[128];
    snprintf(error, sizeof(error), "ordinary history query failed (step=%d finalize=%d)", step, final_rc);
    set_error(error);
    cJSON_Delete(root);
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  if (signed_receipt && integrity_errors) {
    cJSON_Delete(root);
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  }
  if (!cJSON_AddBoolToObject(root, "output_truncated", truncated) ||
      !manifest_add_u64(root, "integrity_errors", integrity_errors)) {
    cJSON_Delete(root);
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  evidence_cache_unlock();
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
                                     limit, out, cap, 0);
}

int edr_local_evidence_cache_query_ordinary_history_receipt_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap) {
  return ordinary_history_query_json(tenant_id, endpoint_id, pid, process_start_key,
                                     process_creation_filetime_100ns, from_ns, until_ns,
                                     limit, out, cap, 1);
}
