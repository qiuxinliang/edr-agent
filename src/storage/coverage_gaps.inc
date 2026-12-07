/* Bounded, additive coverage-gap store and alert-window reader.
 * Included inside local_evidence_cache.c under EDR_HAVE_SQLITE. */
#include "edr/alert_window_gap.h"

static void coverage_init_boot_id(void) {
  if (s_coverage_boot_id[0]) return;
  int64_t now_ns = now_unix_ns();
  uint64_t up_ns = edr_monotonic_ns();
  if (now_ns > 0 && up_ns > 0u && (uint64_t)now_ns >= up_ns) {
    uint64_t boot_s = ((uint64_t)now_ns - up_ns) / 1000000000ULL;
    snprintf(s_coverage_boot_id, sizeof(s_coverage_boot_id), "boot-%llu",
             (unsigned long long)boot_s);
  } else {
    copy_s(s_coverage_boot_id, sizeof(s_coverage_boot_id), "boot-unknown");
  }
}

static int coverage_gaps_table_exists_locked(void) {
  if (!s_db) return 0;
  if (s_coverage_table_ready) return 1;
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(
          s_db,
          "SELECT 1 FROM sqlite_master WHERE type='table' AND name='coverage_gaps';",
          -1, &st, NULL) != SQLITE_OK) {
    return 0;
  }
  int exists = (sqlite3_step(st) == SQLITE_ROW);
  sqlite3_finalize(st);
  if (exists) {
    s_coverage_table_ready = 1;
    s_coverage_table_checked = 1;
  }
  return exists;
}

static int coverage_gaps_headroom_ok_locked(void) {
  if (!s_db || s_maintenance_pressure_pending) return 0;
  if (db_size_over_limit() != 0) return 0;
  uint64_t limit = (uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL;
  uint64_t total = edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes);
  if (limit == 0u || total + 262144ULL > limit) return 0;
  return 1;
}

static int coverage_gaps_ensure_table_locked(void) {
  if (!s_db) return 0;
  coverage_init_boot_id();
  if (coverage_gaps_table_exists_locked()) {
    if (s_coverage_agent_epoch == 0u) {
      sqlite3_stmt *st = NULL;
      if (sqlite3_prepare_v2(
              s_db, "SELECT COALESCE(MAX(agent_epoch), 0) FROM coverage_gaps;",
              -1, &st, NULL) == SQLITE_OK) {
        if (sqlite3_step(st) == SQLITE_ROW) {
          sqlite3_int64 prev = sqlite3_column_int64(st, 0);
          s_coverage_agent_epoch = prev > 0 ? (uint64_t)prev + 1u : 1u;
        }
        sqlite3_finalize(st);
      }
      if (s_coverage_agent_epoch == 0u) s_coverage_agent_epoch = 1u;
    }
    return 1;
  }
  if (!coverage_gaps_headroom_ok_locked()) return 0;
  const char *ddl =
      "CREATE TABLE IF NOT EXISTS coverage_gaps ("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,"
      "boot_id TEXT NOT NULL,"
      "agent_epoch INTEGER NOT NULL,"
      "source TEXT NOT NULL,"
      "reason TEXT NOT NULL,"
      "scope_tenant TEXT NOT NULL,"
      "scope_endpoint TEXT NOT NULL,"
      "pid INTEGER NOT NULL,"
      "process_start_key TEXT NOT NULL,"
      "process_creation_filetime_100ns TEXT NOT NULL,"
      "first_ns INTEGER NOT NULL,"
      "last_ns INTEGER NOT NULL,"
      "count INTEGER NOT NULL,"
      "count_exact INTEGER NOT NULL,"
      "policy_version TEXT NOT NULL DEFAULT '');"
      "CREATE INDEX IF NOT EXISTS idx_coverage_gaps_time "
      "ON coverage_gaps(scope_tenant,scope_endpoint,first_ns,last_ns);";
  if (exec_sql(ddl) != 0) {
    s_coverage_table_checked = 1;
    return 0;
  }
  s_coverage_table_ready = 1;
  s_coverage_table_checked = 1;
  if (s_coverage_agent_epoch == 0u) s_coverage_agent_epoch = 1u;
  return 1;
}

static int coverage_gaps_record_locked(
    const char *source, const char *reason, const char *tenant_id,
    const char *endpoint_id, uint32_t pid, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, int64_t first_ns, int64_t last_ns,
    uint64_t count, int count_exact, const char *policy_version) {
  if (!edr_coverage_gap_source(source) || !edr_coverage_gap_reason(reason) ||
      !tenant_id || !tenant_id[0] || !endpoint_id || !endpoint_id[0] ||
      first_ns <= 0 || last_ns < first_ns || count == 0u) {
    return -1;
  }
  if (!coverage_gaps_headroom_ok_locked()) {
    return 1;
  }
  if (!coverage_gaps_ensure_table_locked()) {
    return 1;
  }
  /* Require full 3-tuple for subject attribution; otherwise record as
   * unattributed endpoint-wide gap so PID reuse can never misattribute it. */
  char start_str[32] = "";
  char birth_str[32] = "";
  if (pid != 0u && process_start_key != 0u && process_creation_filetime_100ns != 0u) {
    sqlite_u64_decimal(process_start_key, start_str);
    sqlite_u64_decimal(process_creation_filetime_100ns, birth_str);
  } else {
    pid = 0u;
  }
  const int64_t merge_window_ns = 60000000000LL;
  int began = 0;
  sqlite3_stmt *st = NULL;
  if (exec_sql("BEGIN IMMEDIATE;") != 0) return 1;
  began = 1;

  sqlite3_int64 existing_id = 0;
  int64_t ex_first = 0, ex_last = 0;
  uint64_t ex_count = 0u;
  int ex_exact = 0;
  if (sqlite3_prepare_v2(
          s_db,
          "SELECT id,first_ns,last_ns,count,count_exact FROM coverage_gaps "
          "WHERE boot_id=?1 AND agent_epoch=?2 AND source=?3 AND reason=?4 "
          "AND scope_tenant=?5 AND scope_endpoint=?6 AND pid=?7 "
          "AND process_start_key=?8 AND process_creation_filetime_100ns=?9 "
          "AND last_ns>=?10 AND first_ns<=?11 "
          "ORDER BY id DESC LIMIT 1;",
          -1, &st, NULL) != SQLITE_OK) {
    goto yield_fail;
  }
  bind_text(st, 1, s_coverage_boot_id);
  sqlite3_bind_int64(st, 2, (sqlite3_int64)s_coverage_agent_epoch);
  bind_text(st, 3, source);
  bind_text(st, 4, reason);
  bind_text(st, 5, tenant_id);
  bind_text(st, 6, endpoint_id);
  sqlite3_bind_int64(st, 7, (sqlite3_int64)pid);
  bind_text(st, 8, start_str);
  bind_text(st, 9, birth_str);
  sqlite3_bind_int64(st, 10, first_ns > merge_window_ns ? first_ns - merge_window_ns : 0);
  sqlite3_bind_int64(st, 11, last_ns <= INT64_MAX - merge_window_ns ? last_ns + merge_window_ns : INT64_MAX);
  if (sqlite3_step(st) == SQLITE_ROW) {
    existing_id = sqlite3_column_int64(st, 0);
    ex_first = sqlite3_column_int64(st, 1);
    ex_last = sqlite3_column_int64(st, 2);
    ex_count = (uint64_t)sqlite3_column_int64(st, 3);
    ex_exact = sqlite3_column_int(st, 4);
  }
  sqlite3_finalize(st);
  st = NULL;

  if (existing_id > 0) {
    int64_t merged_first = first_ns < ex_first ? first_ns : ex_first;
    int64_t merged_last = last_ns > ex_last ? last_ns : ex_last;
    uint64_t merged_count = count <= UINT64_MAX - ex_count ? ex_count + count : UINT64_MAX;
    int merged_exact = (ex_exact && count_exact && merged_count <= (uint64_t)INT64_MAX) ? 1 : 0;
    if (merged_count > (uint64_t)INT64_MAX) merged_count = (uint64_t)INT64_MAX;
    if (sqlite3_prepare_v2(
            s_db,
            "UPDATE coverage_gaps SET first_ns=?1,last_ns=?2,count=?3,count_exact=?4 "
            "WHERE id=?5;",
            -1, &st, NULL) != SQLITE_OK) {
      goto yield_fail;
    }
    sqlite3_bind_int64(st, 1, merged_first);
    sqlite3_bind_int64(st, 2, merged_last);
    sqlite3_bind_int64(st, 3, (sqlite3_int64)merged_count);
    sqlite3_bind_int(st, 4, merged_exact);
    sqlite3_bind_int64(st, 5, existing_id);
    if (sqlite3_step(st) != SQLITE_DONE) goto yield_fail;
    sqlite3_finalize(st);
    st = NULL;
  } else {
    sqlite3_int64 row_count = 0;
    if (sqlite3_prepare_v2(s_db, "SELECT COUNT(*) FROM coverage_gaps;", -1, &st, NULL) != SQLITE_OK) {
      goto yield_fail;
    }
    if (sqlite3_step(st) == SQLITE_ROW) row_count = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    st = NULL;

    if (row_count >= (sqlite3_int64)EDR_COVERAGE_GAPS_MAX_ROWS) {
      sqlite3_int64 excess = row_count - (sqlite3_int64)EDR_COVERAGE_GAPS_COMPACT_ROWS + 1;
      if (sqlite3_prepare_v2(
              s_db,
              "DELETE FROM coverage_gaps WHERE id IN "
              "(SELECT id FROM coverage_gaps ORDER BY last_ns ASC, id ASC LIMIT ?1);",
              -1, &st, NULL) != SQLITE_OK) {
        goto yield_fail;
      }
      sqlite3_bind_int64(st, 1, excess);
      if (sqlite3_step(st) != SQLITE_DONE) goto yield_fail;
      sqlite3_finalize(st);
      st = NULL;
    }

    uint64_t clamped_count = count > (uint64_t)INT64_MAX ? (uint64_t)INT64_MAX : count;
    int exact_flag = (count_exact && count <= (uint64_t)INT64_MAX) ? 1 : 0;
    if (sqlite3_prepare_v2(
            s_db,
            "INSERT INTO coverage_gaps(boot_id,agent_epoch,source,reason,scope_tenant,"
            "scope_endpoint,pid,process_start_key,process_creation_filetime_100ns,"
            "first_ns,last_ns,count,count_exact,policy_version) "
            "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14);",
            -1, &st, NULL) != SQLITE_OK) {
      goto yield_fail;
    }
    bind_text(st, 1, s_coverage_boot_id);
    sqlite3_bind_int64(st, 2, (sqlite3_int64)s_coverage_agent_epoch);
    bind_text(st, 3, source);
    bind_text(st, 4, reason);
    bind_text(st, 5, tenant_id);
    bind_text(st, 6, endpoint_id);
    sqlite3_bind_int64(st, 7, (sqlite3_int64)pid);
    bind_text(st, 8, start_str);
    bind_text(st, 9, birth_str);
    sqlite3_bind_int64(st, 10, first_ns);
    sqlite3_bind_int64(st, 11, last_ns);
    sqlite3_bind_int64(st, 12, (sqlite3_int64)clamped_count);
    sqlite3_bind_int(st, 13, exact_flag);
    bind_text(st, 14, policy_version ? policy_version : "");
    if (sqlite3_step(st) != SQLITE_DONE) goto yield_fail;
    sqlite3_finalize(st);
    st = NULL;
  }

  if (exec_sql("COMMIT;") != 0) goto yield_fail;
  return 0;

yield_fail:
  sqlite3_finalize(st);
  if (began) sqlite_rollback_silent();
  return 1;
}

static int window_read_coverage_gaps(AlertWindowRead *r, cJSON *root) {
  const EdrAlertWindowQuery *q = r->query;
  if (!q->include_coverage_gaps || q->pre_snapshot_sha256) return 0;
  if (!coverage_gaps_table_exists_locked()) return 0;
  int64_t from = r->owner[0] ? r->first_ns : q->from_ns;
  int64_t until = r->owner[0] ? r->last_ns : q->until_ns;
  if (from < q->from_ns) from = q->from_ns;
  if (until > q->until_ns) until = q->until_ns;

  sqlite3_stmt *st = NULL;
  const char *sql =
      "SELECT source,reason,pid,first_ns,last_ns,agent_epoch,count,count_exact "
      "FROM coverage_gaps "
      "WHERE scope_tenant=?1 AND scope_endpoint=?2 AND last_ns>=?3 AND first_ns<=?4 "
      "AND (pid=0 OR (pid=?5 AND process_start_key=?6 AND process_creation_filetime_100ns=?7)) "
      "ORDER BY first_ns ASC, id ASC LIMIT ?8;";
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK) {
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  bind_text(st, 1, q->tenant_id);
  bind_text(st, 2, q->endpoint_id);
  sqlite3_bind_int64(st, 3, from);
  sqlite3_bind_int64(st, 4, until);
  sqlite3_bind_int64(st, 5, (sqlite3_int64)q->pid);
  bind_text(st, 6, r->start);
  bind_text(st, 7, r->birth);
  sqlite3_bind_int(st, 8, (int)EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS + 1);

  cJSON *arr = cJSON_CreateArray();
  if (!arr) {
    sqlite3_finalize(st);
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if ((unsigned)cJSON_GetArraySize(arr) >= EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS) {
      r->output_truncated = 1;
      break;
    }
    const char *src = (const char *)sqlite3_column_text(st, 0);
    const char *rsn = (const char *)sqlite3_column_text(st, 1);
    sqlite3_int64 g_pid = sqlite3_column_int64(st, 2);
    sqlite3_int64 g_first = sqlite3_column_int64(st, 3);
    sqlite3_int64 g_last = sqlite3_column_int64(st, 4);
    sqlite3_int64 g_epoch = sqlite3_column_int64(st, 5);
    sqlite3_int64 g_count = sqlite3_column_int64(st, 6);
    int g_exact = sqlite3_column_int(st, 7);
    if (!edr_coverage_gap_source(src) || !edr_coverage_gap_reason(rsn) ||
        g_first <= 0 || g_last < g_first || g_epoch <= 0 || g_count <= 0) {
      continue;
    }
    cJSON *item = cJSON_CreateObject();
    if (!item || !manifest_add_text(item, "source", src) ||
        !manifest_add_text(item, "reason", rsn) ||
        !manifest_add_text(item, "scope", g_pid > 0 ? "process_generation" : "endpoint") ||
        !manifest_add_u64_text(item, "first_ns", (uint64_t)g_first) ||
        !manifest_add_u64_text(item, "last_ns", (uint64_t)g_last) ||
        !manifest_add_u64_text(item, "agent_epoch", (uint64_t)g_epoch) ||
        !manifest_add_u64_text(item, "count", (uint64_t)g_count) ||
        !cJSON_AddBoolToObject(item, "count_exact", g_exact != 0) ||
        !cJSON_AddItemToArray(arr, item)) {
      cJSON_Delete(item);
      cJSON_Delete(arr);
      sqlite3_finalize(st);
      return EDR_PARENT_CONTEXT_ERROR_STORAGE;
    }
  }
  sqlite3_finalize(st);
  if (step != SQLITE_DONE && step != SQLITE_ROW) {
    cJSON_Delete(arr);
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  if (cJSON_GetArraySize(arr) == 0) {
    cJSON_Delete(arr);
    return 0;
  }
  if (!cJSON_AddItemToObject(root, "coverage_gaps", arr)) {
    cJSON_Delete(arr);
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  r->coverage_gaps = arr;
  return 0;
}
