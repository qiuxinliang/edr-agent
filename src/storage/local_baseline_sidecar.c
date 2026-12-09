#include "edr/local_baseline_sidecar.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#endif

#ifdef EDR_HAVE_SQLITE
#include <sqlite3.h>
#endif

struct EdrLocalBaselineSidecar {
#ifdef EDR_HAVE_SQLITE
  sqlite3 *db;
#else
  int unused;
#endif
};

static int64_t baseline_now_ns(void) {
  return (int64_t)time(NULL) * 1000000000LL;
}

#ifdef EDR_HAVE_SQLITE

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

#else /* !EDR_HAVE_SQLITE */

EdrLocalBaselineSidecar *edr_baseline_sidecar_open(const char *db_path) {
  (void)db_path;
  return NULL;
}
void edr_baseline_sidecar_close(EdrLocalBaselineSidecar *sc) { (void)sc; }
int edr_baseline_sidecar_save_checkpoint(EdrLocalBaselineSidecar *sc, const char *cohort_tag,
                                         const EdrLocalBaselineEngine *eng, int64_t now_ns) {
  (void)sc; (void)cohort_tag; (void)eng; (void)now_ns;
  return -1;
}
int edr_baseline_sidecar_load_checkpoint(EdrLocalBaselineSidecar *sc, EdrLocalBaselineEngine *eng,
                                         char *out_cohort_tag, size_t out_cohort_cap) {
  (void)sc; (void)eng; (void)out_cohort_tag; (void)out_cohort_cap;
  return -1;
}
int edr_baseline_sidecar_enqueue_staging(EdrLocalBaselineSidecar *sc, int64_t event_ns,
                                         int64_t mature_at_ns, const char *process_family,
                                         const char *signer_thumbprint, const void *sample_blob,
                                         size_t sample_len) {
  (void)sc; (void)event_ns; (void)mature_at_ns; (void)process_family;
  (void)signer_thumbprint; (void)sample_blob; (void)sample_len;
  return -1;
}
int edr_baseline_sidecar_purge_staging_since(EdrLocalBaselineSidecar *sc, int64_t cutoff_ns,
                                             int *out_deleted) {
  (void)sc; (void)cutoff_ns; (void)out_deleted;
  return -1;
}
int edr_baseline_sidecar_upsert_cohort_prior(EdrLocalBaselineSidecar *sc, const char *cohort_tag,
                                             int64_t prior_version, const void *prior_blob,
                                             size_t prior_len, int64_t now_ns) {
  (void)sc; (void)cohort_tag; (void)prior_version; (void)prior_blob; (void)prior_len; (void)now_ns;
  return -1;
}
int edr_baseline_sidecar_get_cohort_prior_version(EdrLocalBaselineSidecar *sc, const char *cohort_tag,
                                                  int64_t *out_version) {
  (void)sc; (void)cohort_tag; (void)out_version;
  return -1;
}

#endif /* EDR_HAVE_SQLITE */

/* ============================================================================
 * Independent process-lifetime runtime facade (zero lock sharing with main DB)
 * ============================================================================ */

#ifdef _WIN32
static CRITICAL_SECTION s_rt_cs;
static int s_rt_cs_init = 0;
#define RT_LOCK() do { if (s_rt_cs_init) EnterCriticalSection(&s_rt_cs); } while (0)
#define RT_UNLOCK() do { if (s_rt_cs_init) LeaveCriticalSection(&s_rt_cs); } while (0)
#else
static pthread_mutex_t s_rt_mu = PTHREAD_MUTEX_INITIALIZER;
#define RT_LOCK() pthread_mutex_lock(&s_rt_mu)
#define RT_UNLOCK() pthread_mutex_unlock(&s_rt_mu)
#endif

static const char *baseline_state_label(EdrBaselineState st) {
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

static EdrLocalBaselineEngine *s_rt_eng = NULL;
static EdrLocalBaselineSidecar *s_rt_sc = NULL;
static char s_rt_cohort[64] = "default";
static EdrLocalBaselineRuntimeStats s_rt_stats;
static int s_rt_dirty = 0;
static int64_t s_rt_last_mature_ns = 0;

static void derive_sidecar_path(const char *evidence_cache_path, char *out, size_t out_cap) {
  if (!evidence_cache_path || !evidence_cache_path[0]) {
    snprintf(out, out_cap, "local_baseline.db");
    return;
  }
  const char *last_fwd = strrchr(evidence_cache_path, '/');
  const char *last_bck = strrchr(evidence_cache_path, '\\');
  const char *sep = last_fwd > last_bck ? last_fwd : last_bck;
  if (!sep) {
    snprintf(out, out_cap, "local_baseline.db");
    return;
  }
  size_t dir_len = (size_t)(sep - evidence_cache_path) + 1u;
  if (dir_len + strlen("local_baseline.db") + 1u > out_cap) {
    snprintf(out, out_cap, "local_baseline.db");
    return;
  }
  memcpy(out, evidence_cache_path, dir_len);
  snprintf(out + dir_len, out_cap - dir_len, "local_baseline.db");
}

int edr_local_baseline_runtime_init(const char *evidence_cache_path,
                                    const char *cohort_tag) {
#ifdef _WIN32
  if (!s_rt_cs_init) {
    InitializeCriticalSection(&s_rt_cs);
    s_rt_cs_init = 1;
  }
#endif
  RT_LOCK();
  if (s_rt_eng != NULL) {
    RT_UNLOCK();
    return 0;
  }
  memset(&s_rt_stats, 0, sizeof(s_rt_stats));
  s_rt_dirty = 0;
  s_rt_last_mature_ns = 0;
  if (cohort_tag && cohort_tag[0]) {
    snprintf(s_rt_cohort, sizeof(s_rt_cohort), "%s", cohort_tag);
  }
  s_rt_eng = edr_local_baseline_create(0);
  if (!s_rt_eng) {
    RT_UNLOCK();
    return -1;
  }
  char db_path[1024];
  derive_sidecar_path(evidence_cache_path, db_path, sizeof(db_path));
  s_rt_sc = edr_baseline_sidecar_open(db_path);
  if (s_rt_sc) {
    s_rt_stats.sidecar_open = 1u;
    char loaded_cohort[64] = {0};
    if (edr_baseline_sidecar_load_checkpoint(s_rt_sc, s_rt_eng, loaded_cohort, sizeof(loaded_cohort)) != 0) {
      /* Materialize initial checkpoint so local_baseline.db WAL tables exist on disk. */
      int64_t now_ns = baseline_now_ns();
      if (edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, s_rt_eng, now_ns) == 0) {
        s_rt_stats.checkpoint_saves++;
        s_rt_stats.last_checkpoint_ns = now_ns;
      }
    }
    fprintf(stderr, "[local_baseline] independent sidecar ready (path=%s, engine_bytes=%zu)\n",
            db_path, edr_local_baseline_memory_bytes());
  } else {
    fprintf(stderr, "[local_baseline] in-memory engine active (sidecar unavailable for %s, engine_bytes=%zu)\n",
            db_path, edr_local_baseline_memory_bytes());
  }
  s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
  RT_UNLOCK();
  return 0;
}

static void sanitize_process_basename(const char *src, char *dst, size_t cap) {
  if (!dst || cap == 0u) return;
  dst[0] = '\0';
  if (!src || !src[0]) return;
  const char *last_fwd = strrchr(src, '/');
  const char *last_bck = strrchr(src, '\\');
  const char *base = last_fwd > last_bck ? last_fwd + 1 : (last_bck ? last_bck + 1 : src);
  size_t j = 0u;
  for (size_t i = 0u; base[i] && j + 1u < cap; ++i) {
    unsigned char c = (unsigned char)base[i];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-') {
      dst[j++] = (char)c;
    }
  }
  dst[j] = '\0';
}

int edr_local_baseline_runtime_evaluate_named(const EdrBaselineObservation *obs,
                                              const char *process_name,
                                              EdrBaselineVerdict *out) {
  if (!obs || !out) {
    return -1;
  }
  RT_LOCK();
  if (!s_rt_eng) {
    RT_UNLOCK();
    return -2;
  }
  edr_local_baseline_evaluate(s_rt_eng, obs, out);
  s_rt_stats.evaluated_count++;
  if (obs->hard_ioa_score >= 0.5f) {
    s_rt_stats.alert_evaluated_count++;
  } else {
    s_rt_stats.benign_evaluated_count++;
  }
  if (out->admitted_to_staging) {
    s_rt_stats.staging_admitted_count++;
  }
  uint32_t matured = edr_local_baseline_matured_samples(s_rt_eng);
  if ((uint64_t)matured > s_rt_stats.matured_count) {
    s_rt_stats.matured_count = (uint64_t)matured;
  }
  int64_t ev_ns = obs->event_ns > 0 ? obs->event_ns : baseline_now_ns();
  s_rt_stats.last_event_ns = ev_ns;
  s_rt_stats.last_total_score = out->total_score;
  s_rt_stats.last_hst_score = out->hst_score;
  s_rt_stats.last_markov_score = out->markov_score;
  s_rt_stats.last_cms_score = out->cms_score;
  s_rt_stats.last_drift_triggered = out->drift_triggered;
  s_rt_stats.state = out->state;
  /* Once warmup has >= 32 matured samples, track P0-evasive local-baseline anomalies
   * (total_score >= 0.40 without hard IOA short-circuit) and retain peak anomaly context. */
  if (matured >= 32u && obs->hard_ioa_score < 0.5f && out->total_score >= 0.40f) {
    s_rt_stats.anomaly_count++;
    if (out->total_score >= s_rt_stats.peak_total_score) {
      s_rt_stats.peak_total_score = out->total_score;
      s_rt_stats.peak_hst_score = out->hst_score;
      s_rt_stats.peak_markov_score = out->markov_score;
      s_rt_stats.peak_cms_score = out->cms_score;
      s_rt_stats.peak_event_ns = ev_ns;
      sanitize_process_basename(process_name, s_rt_stats.peak_process, sizeof(s_rt_stats.peak_process));
    }
    if (s_rt_stats.anomaly_count <= 5u || (s_rt_stats.anomaly_count & (s_rt_stats.anomaly_count - 1u)) == 0u) {
      char proc_buf[64];
      sanitize_process_basename(process_name, proc_buf, sizeof(proc_buf));
      fprintf(stderr,
              "[local_baseline][anomaly] count=%llu proc=%s total=%.4f hst=%.3f markov=%.3f cms=%.3f matured=%u\n",
              (unsigned long long)s_rt_stats.anomaly_count,
              proc_buf[0] ? proc_buf : "unknown",
              (double)out->total_score,
              (double)out->hst_score,
              (double)out->markov_score,
              (double)out->cms_score,
              (unsigned)matured);
    }
  }
  s_rt_dirty = 1;
  RT_UNLOCK();
  return 0;
}

int edr_local_baseline_runtime_evaluate(const EdrBaselineObservation *obs,
                                        EdrBaselineVerdict *out) {
  return edr_local_baseline_runtime_evaluate_named(obs, NULL, out);
}

void edr_local_baseline_runtime_on_alert(int64_t now_ns) {
  RT_LOCK();
  if (s_rt_eng) {
    size_t purged = edr_local_baseline_rollback_on_alert(s_rt_eng, now_ns);
    s_rt_stats.rollback_count += (uint64_t)(purged > 0u ? purged : 1u);
    s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
    s_rt_dirty = 1;
  }
  if (s_rt_sc) {
    int64_t cutoff = now_ns - (48LL * 3600LL * 1000000000LL);
    (void)edr_baseline_sidecar_purge_staging_since(s_rt_sc, cutoff, NULL);
  }
  RT_UNLOCK();
}

size_t edr_local_baseline_runtime_tick(int64_t now_ns) {
  if (now_ns <= 0) {
    now_ns = baseline_now_ns();
  }
  size_t matured = 0u;
  RT_LOCK();
  if (!s_rt_eng) {
    RT_UNLOCK();
    return 0u;
  }
  /* Mature eligible 24h staging samples at most once per 60s. */
  if (s_rt_last_mature_ns == 0 ||
      (now_ns > s_rt_last_mature_ns && (now_ns - s_rt_last_mature_ns) >= 60LL * 1000000000LL)) {
    s_rt_last_mature_ns = now_ns;
    matured = edr_local_baseline_mature_staging(s_rt_eng, now_ns);
    if (matured > 0u) {
      s_rt_stats.matured_count += (uint64_t)matured;
      s_rt_dirty = 1;
    }
    s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
  }
  /* Periodic WAL checkpoint persistence: every 15 minutes when dirty, or early
   * warm flush after >= 16 observations when no post-learning checkpoint exists yet. */
  if (s_rt_sc && s_rt_dirty) {
    int64_t since_ckpt = now_ns - s_rt_stats.last_checkpoint_ns;
    int periodic_due = (s_rt_stats.last_checkpoint_ns > 0 && since_ckpt >= 900LL * 1000000000LL);
    int early_warm_due = (s_rt_stats.checkpoint_saves <= 1u &&
                          s_rt_stats.evaluated_count >= 16u &&
                          since_ckpt >= 30LL * 1000000000LL);
    if (periodic_due || early_warm_due) {
      if (edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, s_rt_eng, now_ns) == 0) {
        s_rt_stats.checkpoint_saves++;
        s_rt_stats.last_checkpoint_ns = now_ns;
        s_rt_dirty = 0;
      }
    }
  }
  RT_UNLOCK();
  return matured;
}

int edr_local_baseline_runtime_get_stats(EdrLocalBaselineRuntimeStats *out) {
  if (!out) {
    return -1;
  }
  RT_LOCK();
  if (!s_rt_eng) {
    memset(out, 0, sizeof(*out));
    RT_UNLOCK();
    return -2;
  }
  s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
  *out = s_rt_stats;
  RT_UNLOCK();
  return 0;
}

int edr_local_baseline_runtime_snapshot_json(char *out, size_t out_cap) {
  if (!out || out_cap < 64u) {
    return -1;
  }
  RT_LOCK();
  if (!s_rt_eng) {
    RT_UNLOCK();
    snprintf(out, out_cap,
             "{\"schema\":\"edr.local_baseline.snapshot.v1\",\"status\":\"uninitialized\"}");
    return -2;
  }
  s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
  int n = snprintf(
      out, out_cap,
      "{\"schema\":\"edr.local_baseline.snapshot.v1\","
      "\"status\":\"ok\","
      "\"state\":\"%s\","
      "\"cohort\":\"%s\","
      "\"sidecar_open\":%s,"
      "\"engine_bytes\":%zu,"
      "\"evaluated_count\":%llu,"
      "\"benign_evaluated_count\":%llu,"
      "\"alert_evaluated_count\":%llu,"
      "\"staging_admitted_count\":%llu,"
      "\"matured_count\":%llu,"
      "\"rollback_count\":%llu,"
      "\"checkpoint_saves\":%llu,"
      "\"anomaly_count\":%llu,"
      "\"last_total_score\":%.4f,"
      "\"last_hst_score\":%.4f,"
      "\"last_markov_score\":%.4f,"
      "\"last_cms_score\":%.4f,"
      "\"peak_total_score\":%.4f,"
      "\"peak_hst_score\":%.4f,"
      "\"peak_markov_score\":%.4f,"
      "\"peak_cms_score\":%.4f,"
      "\"peak_process\":\"%s\","
      "\"peak_event_ns\":%lld,"
      "\"last_drift_triggered\":%s,"
      "\"last_event_ns\":%lld,"
      "\"last_checkpoint_ns\":%lld}",
      baseline_state_label(s_rt_stats.state),
      s_rt_cohort,
      s_rt_stats.sidecar_open ? "true" : "false",
      edr_local_baseline_memory_bytes(),
      (unsigned long long)s_rt_stats.evaluated_count,
      (unsigned long long)s_rt_stats.benign_evaluated_count,
      (unsigned long long)s_rt_stats.alert_evaluated_count,
      (unsigned long long)s_rt_stats.staging_admitted_count,
      (unsigned long long)s_rt_stats.matured_count,
      (unsigned long long)s_rt_stats.rollback_count,
      (unsigned long long)s_rt_stats.checkpoint_saves,
      (unsigned long long)s_rt_stats.anomaly_count,
      (double)s_rt_stats.last_total_score,
      (double)s_rt_stats.last_hst_score,
      (double)s_rt_stats.last_markov_score,
      (double)s_rt_stats.last_cms_score,
      (double)s_rt_stats.peak_total_score,
      (double)s_rt_stats.peak_hst_score,
      (double)s_rt_stats.peak_markov_score,
      (double)s_rt_stats.peak_cms_score,
      s_rt_stats.peak_process,
      (long long)s_rt_stats.peak_event_ns,
      s_rt_stats.last_drift_triggered ? "true" : "false",
      (long long)s_rt_stats.last_event_ns,
      (long long)s_rt_stats.last_checkpoint_ns);
  RT_UNLOCK();
  if (n < 0 || (size_t)n >= out_cap) {
    return -3;
  }
  return 0;
}

void edr_local_baseline_runtime_shutdown(void) {
  RT_LOCK();
  if (s_rt_eng && s_rt_sc) {
    int64_t now_ns = baseline_now_ns();
    if (edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, s_rt_eng, now_ns) == 0) {
      s_rt_stats.checkpoint_saves++;
      s_rt_stats.last_checkpoint_ns = now_ns;
      s_rt_dirty = 0;
    }
  }
  if (s_rt_sc) {
    edr_baseline_sidecar_close(s_rt_sc);
    s_rt_sc = NULL;
  }
  if (s_rt_eng) {
    edr_local_baseline_destroy(s_rt_eng);
    s_rt_eng = NULL;
  }
  memset(&s_rt_stats, 0, sizeof(s_rt_stats));
  s_rt_dirty = 0;
  s_rt_last_mature_ns = 0;
  RT_UNLOCK();
}
