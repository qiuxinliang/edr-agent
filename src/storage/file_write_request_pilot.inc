/* The optional request table uses the existing one-MiB pilot quota. Its
 * transaction starts after the original paths commit and may be reclaimed
 * before admitting another original path fact. */
static int file_history_requests_present(sqlite3 *db, sqlite3_int64 *present) {
  return file_history_sql_int(db, "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE "
      "type='table' AND name='file_write_requests')", present);
}

static int file_history_reclaim_requests(sqlite3 *db) {
  sqlite3_int64 present = 0;
  return file_history_requests_present(db, &present) == SQLITE_OK && present &&
      sqlite3_exec(db, "DROP TABLE file_write_requests", NULL, NULL, NULL) == SQLITE_OK;
}

static int file_history_flush_requests(int64_t cutoff, int prune) {
  sqlite3 *db = s_file_history.db;
  sqlite3_int64 present = 0;
  int rc = file_history_requests_present(db, &present);
  if (rc != SQLITE_OK || (!present && !s_file_history.request_count)) return rc;
  /* Keep the full old physical admission reserve after this optional write. */
  if (s_file_history.request_count && !file_history_extra_headroom(FILE_HISTORY_PHYSICAL_RESERVE))
    return SQLITE_FULL;
  rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
  if (rc != SQLITE_OK) return rc;
  if (!present)
    rc = sqlite3_exec(db, "CREATE TABLE file_write_requests(identity BLOB PRIMARY KEY NOT NULL,"
        "ts INTEGER NOT NULL,version INTEGER NOT NULL,byte_offset TEXT NOT NULL,"
        "requested_bytes INTEGER NOT NULL,io_flags INTEGER NOT NULL);"
        "CREATE INDEX file_write_requests_expiry ON file_write_requests(ts);", NULL, NULL, NULL);
  sqlite3_stmt *stmt = NULL, *expiry = NULL;
  if (rc == SQLITE_OK && prune)
    rc = sqlite3_prepare_v2(db, "DELETE FROM file_write_requests WHERE rowid IN "
        "(SELECT rowid FROM file_write_requests WHERE ts<?1 ORDER BY ts LIMIT 32)", -1, &expiry, NULL);
  if (rc == SQLITE_OK && expiry) {
    rc = sqlite3_bind_int64(expiry, 1, cutoff);
    if (rc == SQLITE_OK && (rc = sqlite3_step(expiry)) == SQLITE_DONE) rc = SQLITE_OK;
  }
  if (rc == SQLITE_OK && s_file_history.request_count)
    rc = sqlite3_prepare_v2(db,
        "INSERT INTO file_write_requests VALUES(?1,?2,?3,?4,?5,?6) "
        "ON CONFLICT(identity) DO UPDATE SET version=-1 WHERE file_write_requests.version<>excluded.version "
        "OR file_write_requests.byte_offset<>excluded.byte_offset "
        "OR file_write_requests.requested_bytes<>excluded.requested_bytes "
        "OR file_write_requests.io_flags<>excluded.io_flags", -1, &stmt, NULL);
  for (size_t i = 0u; rc == SQLITE_OK && i < s_file_history.request_count; ++i) {
    const PilotFileRequest *sample = &s_file_history.pending_requests[i];
    if (sample->timestamp_ns < cutoff) continue;
    char offset[32];
    sqlite_u64_decimal(sample->request.provider_byte_offset, offset);
    if (sqlite3_bind_blob(stmt, 1, sample->identity, EDR_SHA256_DIGEST_LEN, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 2, sample->timestamp_ns) != SQLITE_OK ||
        sqlite3_bind_int(stmt, 3, sample->request.event_version) != SQLITE_OK ||
        sqlite3_bind_text(stmt, 4, offset, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 5, sample->request.requested_bytes) != SQLITE_OK ||
        sqlite3_bind_int64(stmt, 6, sample->request.io_flags) != SQLITE_OK) {
      rc = SQLITE_ERROR;
      break;
    }
    rc = sqlite3_step(stmt);
    if (rc == SQLITE_DONE) rc = sqlite3_reset(stmt);
  }
  sqlite3_finalize(stmt);
  sqlite3_finalize(expiry);
  if (rc == SQLITE_OK) rc = sqlite3_exec(db, "COMMIT", NULL, NULL, NULL);
  if (rc != SQLITE_OK) (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  return rc;
}

static int file_history_open_request_reader(sqlite3 *db, sqlite3_stmt **stmt) {
  sqlite3_int64 app_id = 0, present = 0;
  int rc = sqlite3_exec(db, "BEGIN", NULL, NULL, NULL);
  if (rc == SQLITE_OK) rc = file_history_sql_int(db, "PRAGMA application_id", &app_id);
  if (rc != SQLITE_OK) return rc;
  if (app_id != FILE_HISTORY_APP_ID) return SQLITE_NOTADB;
  rc = file_history_requests_present(db, &present);
  if (rc != SQLITE_OK || !present) return rc;
  return sqlite3_prepare_v2(db, "SELECT version,byte_offset,requested_bytes,io_flags "
      "FROM file_write_requests WHERE identity=?1 AND ts=?2", -1, stmt, NULL);
}

static int file_history_write_request_row(sqlite3_stmt *stmt, cJSON *row, const EdrFileWriteHistoryQuery *q,
                                          const char *id, int64_t timestamp, const char *path) {
  /* The write initiation provider has neither a volume+file ID nor a
   * same-operation completion. A new object at the old path cannot fill either. */
  if (!cJSON_AddNullToObject(row, "file_identity") || !cJSON_AddNullToObject(row, "completed_bytes")) return 0;
  if (!stmt) return cJSON_AddNullToObject(row, "write_request") != NULL;
  uint8_t identity[EDR_SHA256_DIGEST_LEN];
  file_history_request_id(identity, q->tenant_id, q->endpoint_id, q->pid, q->process_start_key,
      q->process_creation_filetime_100ns, timestamp, id, path);
  if (sqlite3_bind_blob(stmt, 1, identity, EDR_SHA256_DIGEST_LEN, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int64(stmt, 2, timestamp) != SQLITE_OK) return 0;
  const int step = sqlite3_step(stmt);
  int ok = 0;
  if (step == SQLITE_DONE) {
    ok = cJSON_AddNullToObject(row, "write_request") != NULL;
  } else if (step == SQLITE_ROW && sqlite3_column_type(stmt, 0) == SQLITE_INTEGER) {
    const sqlite3_int64 version = sqlite3_column_int64(stmt, 0);
    const char *offset = (const char *)sqlite3_column_text(stmt, 1);
    uint64_t parsed_offset;
    const sqlite3_int64 bytes = sqlite3_column_int64(stmt, 2), flags = sqlite3_column_int64(stmt, 3);
    if (version == -1) {
      ok = cJSON_AddNullToObject(row, "write_request") != NULL;
    } else if (version >= 0 && version <= 1 &&
        sqlite3_column_type(stmt, 1) == SQLITE_TEXT && offset &&
        sqlite3_column_bytes(stmt, 1) == (int)strlen(offset) &&
        !edr_storage_parse_u64(offset, &parsed_offset) && (*offset != '0' || !offset[1]) &&
        sqlite3_column_type(stmt, 2) == SQLITE_INTEGER && bytes >= 0 && bytes <= UINT32_MAX &&
        sqlite3_column_type(stmt, 3) == SQLITE_INTEGER && flags >= 0 && flags <= UINT32_MAX) {
      cJSON *request = cJSON_AddObjectToObject(row, "write_request");
      ok = request && cJSON_AddStringToObject(request, "provider", "Microsoft-Windows-Kernel-File") &&
          cJSON_AddNumberToObject(request, "event_id", 16u) &&
          cJSON_AddNumberToObject(request, "event_version", (double)version) &&
          cJSON_AddStringToObject(request, "provider_byte_offset", offset) &&
          cJSON_AddNumberToObject(request, "requested_bytes", (double)bytes) &&
          cJSON_AddNumberToObject(request, "io_flags", (double)flags);
    }
  }
  return sqlite3_reset(stmt) == SQLITE_OK && ok;
}
