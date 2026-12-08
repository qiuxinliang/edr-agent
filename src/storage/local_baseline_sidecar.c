#include "edr/local_baseline_sidecar.h"

#include <sqlite3.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct EdrLocalBaselineSidecar {
  sqlite3 *db;
};

static uint64_t sidecar_fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

static const char *state_to_str(EdrBaselineState st) {
  switch (st) {
  case EDR_BASELINE_STATE_WARMING_UP:
    return "WARMING_UP";
  case EDR_BASELINE_STATE_ADAPTIVE_ACTIVE:
    return "ADAPTIVE_ACTIVE";
  case EDR_BASELINE_STATE_BENIGN_DRIFT_ADAPTING:
    return "BENIGN_DRIFT_ADAPTING";
  case EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT:
    return "FROZEN_SUSPICIOUS_DRIFT";
  default:
    return "WARMING_UP";
  }
}

static const char *kSidecarSchemaSQL =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=NORMAL;"
    "PRAGMA busy_timeout=1000;"
    "CREATE TABLE IF NOT EXISTS baseline_checkpoint ("
    "  id INTEGER PRIMARY KEY CHECK (id = 1),"
    "  cohort_tag TEXT NOT NULL,"
    "  state TEXT NOT NULL,"
    "  engine_blob BLOB NOT NULL,"
    "  updated_ns INTEGER NOT NULL,"
    "  anchor_hash TEXT NOT NULL"
    ");"
    "CREATE TABLE IF NOT EXISTS staging_maturity_queue ("
    "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
    "  event_ns INTEGER NOT NULL,"
    "  mature_at_ns INTEGER NOT NULL,"
    "  process_family TEXT NOT NULL,"
    "  signer_thumbprint TEXT NOT NULL,"
    "  sample_blob BLOB NOT NULL"
    ");"
    "CREATE INDEX IF NOT EXISTS idx_staging_event_ns ON staging_maturity_queue(event_ns);"
    "CREATE TABLE IF NOT EXISTS cohort_prior ("
    "  cohort_tag TEXT PRIMARY KEY,"
    "  prior_version INTEGER NOT NULL,"
    "  prior_blob BLOB NOT NULL,"
    "  loaded_ns INTEGER NOT NULL"
    ");";

EdrLocalBaselineSidecar *edr_baseline_sidecar_open(const char *db_path) {
  if (!db_path || db_path[0] == '\0') {
    return NULL;
  }
  EdrLocalBaselineSidecar *sc = (EdrLocalBaselineSidecar *)calloc(1, sizeof(*sc));
  if (!sc) {
    return NULL;
  }
  if (sqlite3_open(db_path, &sc->db) != SQLITE_OK) {
    if (sc->db) {
      sqlite3_close(sc->db);
    }
    free(sc);
    return NULL;
  }
  char *errmsg = NULL;
  if (sqlite3_exec(sc->db, kSidecarSchemaSQL, NULL, NULL, &errmsg) != SQLITE_OK) {
    if (errmsg) {
      sqlite3_free(errmsg);
    }
    sqlite3_close(sc->db);
    free(sc);
    return NULL;
  }
  return sc;
}

void edr_baseline_sidecar_close(EdrLocalBaselineSidecar *sc) {
  if (!sc) {
    return;
  }
  if (sc->db) {
    sqlite3_close(sc->db);
  }
  free(sc);
}

int edr_baseline_sidecar_save_checkpoint(EdrLocalBaselineSidecar *sc,
                                         const char *cohort_tag,
                                         const EdrLocalBaselineEngine *eng,
                                         int64_t now_ns) {
  if (!sc || !sc->db || !eng || !cohort_tag) {
    return -1;
  }
  size_t sz = edr_local_baseline_memory_bytes();
  char anchor[32];
  snprintf(anchor, sizeof(anchor), "%016llx",
           (unsigned long long)sidecar_fnv1a_64(eng, sz));

  const char *sql =
      "INSERT INTO baseline_checkpoint(id, cohort_tag, state, engine_blob, updated_ns, anchor_hash) "
      "VALUES(1, ?, ?, ?, ?, ?) "
      "ON CONFLICT(id) DO UPDATE SET "
      "  cohort_tag=excluded.cohort_tag, state=excluded.state, "
      "  engine_blob=excluded.engine_blob, updated_ns=excluded.updated_ns, "
      "  anchor_hash=excluded.anchor_hash;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  sqlite3_bind_text(stmt, 1, cohort_tag, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 2, state_to_str(edr_local_baseline_get_state(eng)), -1, SQLITE_STATIC);
  sqlite3_bind_blob(stmt, 3, eng, (int)sz, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 4, now_ns);
  sqlite3_bind_text(stmt, 5, anchor, -1, SQLITE_TRANSIENT);

  int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_DONE ? 0 : -3;
}

int edr_baseline_sidecar_load_checkpoint(EdrLocalBaselineSidecar *sc,
                                         EdrLocalBaselineEngine *eng,
                                         char *out_cohort_tag,
                                         size_t out_cohort_cap) {
  if (!sc || !sc->db || !eng) {
    return -1;
  }
  const char *sql =
      "SELECT cohort_tag, engine_blob, anchor_hash FROM baseline_checkpoint WHERE id = 1;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  int step_rc = sqlite3_step(stmt);
  if (step_rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return -3;
  }
  const unsigned char *cohort = sqlite3_column_text(stmt, 0);
  const void *blob = sqlite3_column_blob(stmt, 1);
  int blob_bytes = sqlite3_column_bytes(stmt, 1);
  const unsigned char *anchor = sqlite3_column_text(stmt, 2);

  size_t expected_sz = edr_local_baseline_memory_bytes();
  if (!blob || (size_t)blob_bytes != expected_sz || !anchor) {
    sqlite3_finalize(stmt);
    return -4;
  }
  char actual_anchor[32];
  snprintf(actual_anchor, sizeof(actual_anchor), "%016llx",
           (unsigned long long)sidecar_fnv1a_64(blob, expected_sz));
  if (strcmp(actual_anchor, (const char *)anchor) != 0) {
    sqlite3_finalize(stmt);
    return -5; /* tampered checkpoint */
  }
  memcpy(eng, blob, expected_sz);
  if (out_cohort_tag && out_cohort_cap > 0u) {
    snprintf(out_cohort_tag, out_cohort_cap, "%s", cohort ? (const char *)cohort : "");
  }
  sqlite3_finalize(stmt);
  return 0;
}

int edr_baseline_sidecar_enqueue_staging(EdrLocalBaselineSidecar *sc,
                                         int64_t event_ns,
                                         int64_t mature_at_ns,
                                         const char *process_family,
                                         const char *signer_thumbprint,
                                         const void *sample_blob,
                                         size_t sample_len) {
  if (!sc || !sc->db || !process_family || !signer_thumbprint || !sample_blob || sample_len == 0u) {
    return -1;
  }
  const char *sql =
      "INSERT INTO staging_maturity_queue(event_ns, mature_at_ns, process_family, signer_thumbprint, sample_blob) "
      "VALUES(?, ?, ?, ?, ?);";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  sqlite3_bind_int64(stmt, 1, event_ns);
  sqlite3_bind_int64(stmt, 2, mature_at_ns);
  sqlite3_bind_text(stmt, 3, process_family, -1, SQLITE_TRANSIENT);
  sqlite3_bind_text(stmt, 4, signer_thumbprint, -1, SQLITE_TRANSIENT);
  sqlite3_bind_blob(stmt, 5, sample_blob, (int)sample_len, SQLITE_TRANSIENT);
  int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_DONE ? 0 : -3;
}

int edr_baseline_sidecar_purge_staging_since(EdrLocalBaselineSidecar *sc,
                                             int64_t cutoff_ns,
                                             int *out_deleted) {
  if (!sc || !sc->db) {
    return -1;
  }
  const char *sql = "DELETE FROM staging_maturity_queue WHERE event_ns >= ?;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  sqlite3_bind_int64(stmt, 1, cutoff_ns);
  int rc = sqlite3_step(stmt);
  int changes = sqlite3_changes(sc->db);
  sqlite3_finalize(stmt);
  if (out_deleted) {
    *out_deleted = changes;
  }
  return rc == SQLITE_DONE ? 0 : -3;
}

int edr_baseline_sidecar_upsert_cohort_prior(EdrLocalBaselineSidecar *sc,
                                             const char *cohort_tag,
                                             int64_t prior_version,
                                             const void *prior_blob,
                                             size_t prior_len,
                                             int64_t now_ns) {
  if (!sc || !sc->db || !cohort_tag || !prior_blob || prior_len == 0u) {
    return -1;
  }
  const char *sql =
      "INSERT INTO cohort_prior(cohort_tag, prior_version, prior_blob, loaded_ns) "
      "VALUES(?, ?, ?, ?) "
      "ON CONFLICT(cohort_tag) DO UPDATE SET "
      "  prior_version=excluded.prior_version, prior_blob=excluded.prior_blob, "
      "  loaded_ns=excluded.loaded_ns;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  sqlite3_bind_text(stmt, 1, cohort_tag, -1, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 2, prior_version);
  sqlite3_bind_blob(stmt, 3, prior_blob, (int)prior_len, SQLITE_TRANSIENT);
  sqlite3_bind_int64(stmt, 4, now_ns);
  int rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  return rc == SQLITE_DONE ? 0 : -3;
}

int edr_baseline_sidecar_get_cohort_prior_version(EdrLocalBaselineSidecar *sc,
                                                  const char *cohort_tag,
                                                  int64_t *out_version) {
  if (!sc || !sc->db || !cohort_tag || !out_version) {
    return -1;
  }
  const char *sql = "SELECT prior_version FROM cohort_prior WHERE cohort_tag = ?;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  sqlite3_bind_text(stmt, 1, cohort_tag, -1, SQLITE_TRANSIENT);
  int rc = sqlite3_step(stmt);
  if (rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return -3;
  }
  *out_version = sqlite3_column_int64(stmt, 0);
  sqlite3_finalize(stmt);
  return 0;
}
