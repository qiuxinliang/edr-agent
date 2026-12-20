#include "edr/local_baseline_sidecar.h"
#include "edr/config.h"
#include "edr/sha256.h"

#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <wincrypt.h>
#else
#include <pthread.h>
#endif

#ifdef EDR_HAVE_SQLITE
#include <sqlite3.h>
#endif

#if defined(EDR_HAVE_OPENSSL_FL) || defined(EDR_HAVE_OPENSSL_HTTP)
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#define EDR_BASELINE_HAVE_AES_GCM 1
#endif

struct EdrLocalBaselineSidecar {
#ifdef EDR_HAVE_SQLITE
  sqlite3 *db;
  uint8_t enc_key[32];
  uint8_t enc_enabled;
  uint8_t alert_requires_crypto;
  uint8_t alert_time_index_checked;
  sqlite3_stmt *alert_insert;
  uint64_t alert_write_errors;
  int64_t loaded_checkpoint_ns;
  /* Across restarts only an authenticated envelope proves origin. */
  uint8_t weight_digests[4][EDR_SHA256_DIGEST_LEN];
  unsigned next_digest;
  int64_t verified_cutoff_ns;
  uint32_t verified_samples;
#else
  int unused;
#endif
};

static int64_t baseline_now_ns(void) {
  return (int64_t)time(NULL) * 1000000000LL;
}

static uint8_t s_rt_sidecar_encrypt_cfg = 0u;
static uint8_t s_rt_sidecar_encrypt_configured = 0u;

#ifdef EDR_HAVE_SQLITE
static const char kSidecarEncMagic[8] = {'E', 'D', 'R', 'B', 'E', 'N', 'C', '1'};
static int sidecar_hex_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static void sidecar_init_crypto(EdrLocalBaselineSidecar *sc, const char *db_path) {
  sc->enc_enabled = 0u;
  memset(sc->enc_key, 0, sizeof(sc->enc_key));
  const char *hex = getenv("EDR_BASELINE_KEY_HEX");
  const char *enc_flag = getenv("EDR_BASELINE_SIDECAR_ENCRYPT");
  int env_enc_set = enc_flag && enc_flag[0] != '\0';
  int want_enc = env_enc_set
      ? (strcmp(enc_flag, "1") == 0)
      : (s_rt_sidecar_encrypt_configured ? (s_rt_sidecar_encrypt_cfg != 0u) : 0);
  sc->alert_requires_crypto = (hex && hex[0]) || want_enc;
#ifdef EDR_BASELINE_HAVE_AES_GCM
  if (hex && strlen(hex) == 64u) {
    int ok = 1;
    for (size_t i = 0u; i < 32u; i++) {
      int hi = sidecar_hex_val(hex[i * 2u]);
      int lo = sidecar_hex_val(hex[i * 2u + 1u]);
      if (hi < 0 || lo < 0) {
        ok = 0;
        break;
      }
      sc->enc_key[i] = (uint8_t)((hi << 4) | lo);
    }
    if (ok) {
      sc->enc_enabled = 1u;
      return;
    }
    memset(sc->enc_key, 0, sizeof(sc->enc_key));
  }
  if (want_enc && db_path && db_path[0]) {
#ifdef _WIN32
    char dpapi_path[640];
    snprintf(dpapi_path, sizeof(dpapi_path), "%s.key.dpapi", db_path);
    HANDLE drf = CreateFileA(dpapi_path, GENERIC_READ, FILE_SHARE_READ, NULL,
                             OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (drf != INVALID_HANDLE_VALUE) {
      BYTE blob[4096];
      DWORD nr = 0;
      BOOL read_ok = ReadFile(drf, blob, sizeof(blob), &nr, NULL);
      CloseHandle(drf);
      if (read_ok && nr > 0u) {
        DATA_BLOB in_blob = {nr, blob};
        DATA_BLOB out_blob = {0, NULL};
        if (CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, 0, &out_blob)) {
          if (out_blob.cbData == sizeof(sc->enc_key)) {
            memcpy(sc->enc_key, out_blob.pbData, sizeof(sc->enc_key));
            sc->enc_enabled = 1u;
          }
          SecureZeroMemory(out_blob.pbData, out_blob.cbData);
          LocalFree(out_blob.pbData);
        }
      }
      SecureZeroMemory(blob, sizeof(blob));
      if (!sc->enc_enabled) {
        OPENSSL_cleanse(sc->enc_key, sizeof(sc->enc_key));
      }
      return;
    }
    /* Read-only fallback for legacy plaintext key files when .key.dpapi is absent. */
    char legacy_path[640];
    snprintf(legacy_path, sizeof(legacy_path), "%s.key", db_path);
    FILE *rf = fopen(legacy_path, "rb");
    if (rf) {
      size_t nr = fread(sc->enc_key, 1u, sizeof(sc->enc_key), rf);
      fclose(rf);
      if (nr == sizeof(sc->enc_key)) {
        sc->enc_enabled = 1u;
        return;
      }
      OPENSSL_cleanse(sc->enc_key, sizeof(sc->enc_key));
    }
    if (RAND_bytes(sc->enc_key, (int)sizeof(sc->enc_key)) == 1) {
      DATA_BLOB in_blob = {(DWORD)sizeof(sc->enc_key), sc->enc_key};
      DATA_BLOB out_blob = {0, NULL};
      if (CryptProtectData(&in_blob, L"edr-baseline-sidecar-key", NULL, NULL, NULL,
                           CRYPTPROTECT_LOCAL_MACHINE, &out_blob)) {
        HANDLE wf = CreateFileA(dpapi_path, GENERIC_WRITE, 0, NULL, CREATE_NEW,
                                FILE_ATTRIBUTE_NORMAL, NULL);
        int saved = 0;
        if (wf != INVALID_HANDLE_VALUE) {
          DWORD written = 0;
          saved = WriteFile(wf, out_blob.pbData, out_blob.cbData, &written, NULL) &&
                  written == out_blob.cbData && FlushFileBuffers(wf);
          if (!CloseHandle(wf)) saved = 0;
        }
        LocalFree(out_blob.pbData);
        if (saved) {
          sc->enc_enabled = 1u;
          return;
        }
      }
      OPENSSL_cleanse(sc->enc_key, sizeof(sc->enc_key));
    }
#else
    char key_path[640];
    snprintf(key_path, sizeof(key_path), "%s.key", db_path);
    FILE *rf = fopen(key_path, "rb");
    if (rf) {
      size_t nr = fread(sc->enc_key, 1u, sizeof(sc->enc_key), rf);
      fclose(rf);
      if (nr == sizeof(sc->enc_key)) {
        sc->enc_enabled = 1u;
        return;
      }
    }
    if (RAND_bytes(sc->enc_key, (int)sizeof(sc->enc_key)) == 1) {
      FILE *wf = fopen(key_path, "wb");
      if (wf) {
        if (fwrite(sc->enc_key, 1u, sizeof(sc->enc_key), wf) == sizeof(sc->enc_key)) {
          sc->enc_enabled = 1u;
        }
        fclose(wf);
      }
    }
#endif
  }
#else
  (void)db_path;
#endif
}

static int sidecar_seal_blob(const EdrLocalBaselineSidecar *sc, const void *plain, size_t plain_len,
                             uint8_t **out_buf, size_t *out_len) {
  *out_buf = NULL;
  *out_len = 0u;
#ifdef EDR_BASELINE_HAVE_AES_GCM
  if (!sc || !sc->enc_enabled || !plain || plain_len == 0u) return 1;
  uint8_t iv[12];
  if (RAND_bytes(iv, (int)sizeof(iv)) != 1) return -1;
  uint8_t *buf = (uint8_t *)malloc(8u + 12u + 16u + plain_len);
  if (!buf) return -1;
  memcpy(buf, kSidecarEncMagic, 8u);
  memcpy(buf + 8u, iv, 12u);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    free(buf);
    return -1;
  }
  int len = 0, total = 0;
  int ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_EncryptInit_ex(ctx, NULL, NULL, sc->enc_key, iv) == 1 &&
           EVP_EncryptUpdate(ctx, buf + 8u + 12u + 16u, &len, (const uint8_t *)plain, (int)plain_len) == 1;
  total = len;
  if (ok) ok = EVP_EncryptFinal_ex(ctx, buf + 8u + 12u + 16u + total, &len) == 1;
  total += len;
  if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, buf + 8u + 12u) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok || (size_t)total != plain_len) {
    free(buf);
    return -1;
  }
  *out_buf = buf;
  *out_len = 8u + 12u + 16u + (size_t)total;
  return 0;
#else
  (void)sc; (void)plain; (void)plain_len;
  return 1;
#endif
}

static int sidecar_open_blob(const EdrLocalBaselineSidecar *sc, const uint8_t *raw, size_t raw_len,
                             uint8_t **out_plain, size_t *out_len) {
  *out_plain = NULL;
  *out_len = 0u;
  if (!raw || raw_len < 8u || memcmp(raw, kSidecarEncMagic, 8u) != 0) return 1;
#ifdef EDR_BASELINE_HAVE_AES_GCM
  if (!sc || !sc->enc_enabled || raw_len <= 8u + 12u + 16u) return -1;
  size_t ct_len = raw_len - (8u + 12u + 16u);
  uint8_t *plain = (uint8_t *)malloc(ct_len);
  if (!plain) return -1;
  const uint8_t *iv = raw + 8u;
  uint8_t tag[16];
  memcpy(tag, raw + 8u + 12u, 16u);
  const uint8_t *ct = raw + 8u + 12u + 16u;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) {
    free(plain);
    return -1;
  }
  int len = 0, total = 0;
  int ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) == 1 &&
           EVP_DecryptInit_ex(ctx, NULL, NULL, sc->enc_key, iv) == 1 &&
           EVP_DecryptUpdate(ctx, plain, &len, ct, (int)ct_len) == 1;
  total = len;
  if (ok) ok = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1;
  if (ok) ok = EVP_DecryptFinal_ex(ctx, plain + total, &len) == 1;
  total += len;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok || (size_t)total != ct_len) {
    memset(plain, 0, ct_len);
    free(plain);
    return -2;
  }
  *out_plain = plain;
  *out_len = (size_t)total;
  return 0;
#else
  (void)sc; (void)raw_len;
  return -1;
#endif
}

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
  return edr_local_baseline_state_name(st);
}

static int sidecar_pragma_int(sqlite3 *db, const char *sql, int *out) {
  if (!db || !sql || !out) return -1;
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) != SQLITE_OK) return -1;
  int rc = -1;
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    *out = sqlite3_column_int(stmt, 0);
    rc = 0;
  }
  sqlite3_finalize(stmt);
  return rc;
}

#define BASELINE_STRING_(x) #x
#define BASELINE_STRING(x) BASELINE_STRING_(x)
#define SIDECAR_BUSY_MS 1000
static const char *kSidecarSchemaSQL =
    "PRAGMA journal_mode=WAL;"
    "PRAGMA synchronous=NORMAL;"
    "PRAGMA busy_timeout=" BASELINE_STRING(SIDECAR_BUSY_MS) ";"
    "PRAGMA auto_vacuum=INCREMENTAL;"
    "CREATE TABLE IF NOT EXISTS baseline_weights_v1("
    " saved_ns INTEGER PRIMARY KEY, payload BLOB NOT NULL);"
    "CREATE TRIGGER IF NOT EXISTS baseline_weights_bound AFTER INSERT ON baseline_weights_v1 BEGIN "
    " DELETE FROM baseline_weights_v1 WHERE saved_ns < "
    " (SELECT saved_ns FROM baseline_weights_v1 ORDER BY saved_ns DESC LIMIT 1 OFFSET 3); END;"
    "CREATE TABLE IF NOT EXISTS baseline_checkpoint ("
    "  id INTEGER PRIMARY KEY CHECK (id = 1),"
    "  cohort_tag TEXT NOT NULL,"
    "  state TEXT NOT NULL,"
    "  engine_blob BLOB NOT NULL,"
    "  updated_ns INTEGER NOT NULL,"
    "  anchor_hash TEXT NOT NULL,"
    "  adwin_v3 BLOB"
    ");"
    /* 3.2.790 treats an unreadable checkpoint as a new installation.
     * Its UPSERT must never replace authenticated state with plaintext. */
    "CREATE TRIGGER IF NOT EXISTS baseline_keep_ciphertext "
    "BEFORE UPDATE OF engine_blob ON baseline_checkpoint "
    "WHEN substr(OLD.engine_blob,1,8)=CAST('EDRBENC1' AS BLOB) "
    "AND substr(NEW.engine_blob,1,8)<>CAST('EDRBENC1' AS BLOB) "
    "BEGIN SELECT RAISE(ABORT,'encrypted learning checkpoint requires a compatible reader'); END;"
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

/* Lookups use the ref primary key. Only eviction needs time order. Keep
 * existing indexes and defer building a new one until the first eviction.
 * Trimming and deterministic tie breaking stay atomic with each insert. */
static const char kAlertSchemaSQL[] =
    "BEGIN IMMEDIATE;"
    "CREATE TABLE IF NOT EXISTS baseline_alert_v1("
    "ref BLOB PRIMARY KEY CHECK(length(ref)=32),"
    "event_ns INTEGER NOT NULL, evaluation BLOB NOT NULL) WITHOUT ROWID;"
    "CREATE TRIGGER IF NOT EXISTS baseline_alert_trim AFTER INSERT ON baseline_alert_v1 "
    "WHEN (SELECT COUNT(*) FROM baseline_alert_v1) > " BASELINE_STRING(EDR_BASELINE_ALERT_EVALUATIONS_CAP)
    " BEGIN DELETE FROM baseline_alert_v1 WHERE ref=("
    " SELECT ref FROM baseline_alert_v1 ORDER BY event_ns,ref LIMIT 1); END;"
    "COMMIT;";

/* Match the checkpoint's optional authenticated encryption and checksum.
 * Include the original digest and timestamp in the sealed data so moving
 * a blob between keys or changing its retention time fails verification. */
typedef struct {
  uint32_t version;
  uint8_t state, hard_prior_shortcircuit, drift_triggered, reserved;
  int64_t event_ns;
  uint8_t ref[32];
  float total, hst, markov, cms, hard_ioa, static_heur;
  uint64_t checksum;
} AlertEvaluation;

static int alert_evaluation_valid(const AlertEvaluation *ev) {
  return ev->version == 1u && ev->event_ns > 0 &&
         ev->state <= EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT &&
         ev->hard_prior_shortcircuit <= 1u && ev->drift_triggered <= 1u &&
         ev->total >= 0 && ev->total <= 1 && ev->hst >= 0 && ev->hst <= 1 &&
         ev->markov >= 0 && ev->markov <= 1 && ev->cms >= 0 && ev->cms <= 1 &&
         ev->hard_ioa >= 0.5f && ev->hard_ioa <= 1 && ev->static_heur >= 0 && ev->static_heur <= 1;
}

static int save_alert_evaluation(EdrLocalBaselineSidecar *sc, const uint8_t ref[32],
                                 const EdrBaselineObservation *obs, const EdrBaselineVerdict *v) {
  if (sc->alert_requires_crypto && !sc->enc_enabled) return -3;
  AlertEvaluation ev = {0};
  ev.version = 1u;
  ev.event_ns = obs->event_ns;
  memcpy(ev.ref, ref, sizeof(ev.ref));
  ev.state = (uint8_t)v->state;
  ev.hard_prior_shortcircuit = v->hard_prior_shortcircuit;
  ev.drift_triggered = v->drift_triggered;
  ev.total = v->total_score;
  ev.hst = v->hst_score;
  ev.markov = v->markov_score;
  ev.cms = v->cms_score;
  ev.hard_ioa = obs->hard_ioa_score;
  ev.static_heur = obs->static_heur_score;
  if (!alert_evaluation_valid(&ev)) return -2;
  ev.checksum = sidecar_fnv1a_64(&ev, offsetof(AlertEvaluation, checksum));
  uint8_t *sealed = NULL;
  size_t len = 0u;
  if (sidecar_seal_blob(sc, &ev, sizeof(ev), &sealed, &len) < 0) return -3;
  /* Create the optional table only on the first bound P0. Reuse the
   * statement under the runtime lock, clearing all borrowed buffers. */
  if (!sc->alert_insert) {
    /* A timestamp conflict is ambiguous. Keep only a tombstone until
     * expiration, so neither replay can return the other's evaluation. */
    const char *sql = "INSERT INTO baseline_alert_v1(ref,event_ns,evaluation) VALUES(?,?,?)"
                      " ON CONFLICT(ref) DO UPDATE SET evaluation=zeroblob(0)"
                      " WHERE event_ns<>excluded.event_ns AND length(evaluation)>0";
    if (sqlite3_exec(sc->db, kAlertSchemaSQL, NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(sc->db, sql, -1, &sc->alert_insert, NULL) != SQLITE_OK) {
      if (!sqlite3_get_autocommit(sc->db)) sqlite3_exec(sc->db, "ROLLBACK", NULL, NULL, NULL);
      free(sealed);
      return -1;
    }
  }
  sqlite3_stmt *stmt = sc->alert_insert;
  unsigned before = (unsigned)sqlite3_total_changes(sc->db);
  int ok = sqlite3_bind_blob(stmt, 1, ref, 32, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_int64(stmt, 2, ev.event_ns) == SQLITE_OK &&
           sqlite3_bind_blob(stmt, 3, sealed ? (const void *)sealed : (const void *)&ev,
                             sealed ? (int)len : (int)sizeof(ev), SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_step(stmt) == SQLITE_DONE;
  sqlite3_reset(stmt);
  sqlite3_clear_bindings(stmt);
  free(sealed);
  /* This connection is serialized by the runtime lock. total_changes
   * includes the trigger's DELETE, unlike changes(). A duplicate or a
   * conflict tombstone alone cannot trigger index creation. */
  if (ok && !sc->alert_time_index_checked &&
      (unsigned)sqlite3_total_changes(sc->db) - before > 1u) {
    sc->alert_time_index_checked = 1u;
    if (sqlite3_exec(sc->db, "CREATE INDEX IF NOT EXISTS baseline_alert_time "
                             "ON baseline_alert_v1(event_ns)", NULL, NULL, NULL) != SQLITE_OK) {
      /* The score has committed. The trigger still works without the index.
       * Retry on the next open rather than on every subsequent alert. */
      fprintf(stderr, "[local_baseline] alert eviction index unavailable: %s\n", sqlite3_errmsg(sc->db));
    }
  }
  return ok ? 0 : -4;
}

/* 1 found, 0 absent, -1 unavailable. Never expose unverified data. */
static int load_alert_evaluation(EdrLocalBaselineSidecar *sc, const uint8_t ref[32],
                                 AlertEvaluation *ev) {
  if (!sc || (sc->alert_requires_crypto && !sc->enc_enabled)) return -1;
  sqlite3_stmt *stmt = NULL;
  if (!sc->alert_insert) {
    const char *exists = "SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_alert_v1'";
    int rc = sqlite3_prepare_v2(sc->db, exists, -1, &stmt, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
    sqlite3_finalize(stmt);
    if (rc != SQLITE_ROW) return rc == SQLITE_DONE && !sc->alert_write_errors ? 0 : -1;
  }
  const char *sql = "SELECT event_ns,evaluation FROM baseline_alert_v1 WHERE ref=?";
  int rc = sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_bind_blob(stmt, 1, ref, 32, SQLITE_STATIC);
  if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
  int status = rc == SQLITE_DONE ? 0 : -1;
  if (rc == SQLITE_ROW && sqlite3_column_bytes(stmt, 1) == (int)sizeof(*ev) + (sc->enc_enabled ? 36 : 0)) {
    const void *blob = sqlite3_column_blob(stmt, 1);
    uint8_t *opened = NULL;
    size_t len = 0u;
    if (blob && (!sc->enc_enabled ||
        (sidecar_open_blob(sc, blob, (size_t)sqlite3_column_bytes(stmt, 1), &opened, &len) == 0 &&
         len == sizeof(*ev)))) {
      memcpy(ev, opened ? (const void *)opened : blob, sizeof(*ev));
      if (ev->checksum == sidecar_fnv1a_64(ev, offsetof(AlertEvaluation, checksum)) &&
          !memcmp(ev->ref, ref, sizeof(ev->ref)) &&
          ev->event_ns == sqlite3_column_int64(stmt, 0) && alert_evaluation_valid(ev)) status = 1;
    }
    free(opened);
  }
  sqlite3_finalize(stmt);
  return status;
}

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
  /* Smaller WAL frames for sparse alert writes. Set this only on an empty
   * store, before enabling WAL. Never repack an installed database. */
  int pages = 0;
  if (sidecar_pragma_int(sc->db, "PRAGMA page_count;", &pages) == 0 && pages == 0 &&
      sqlite3_exec(sc->db, "PRAGMA page_size=2048;", NULL, NULL, NULL) != SQLITE_OK) {
    fprintf(stderr, "[local_baseline] could not set initial page size: %s\n", sqlite3_errmsg(sc->db));
  }
  if (sqlite3_exec(sc->db, kSidecarSchemaSQL, NULL, NULL, &errmsg) != SQLITE_OK) {
    if (errmsg) {
      sqlite3_free(errmsg);
    }
    sqlite3_close(sc->db);
    free(sc);
    return NULL;
  }
  int has_adwin = 0;
  if (sidecar_pragma_int(sc->db,
          "SELECT count(*) FROM pragma_table_info('baseline_checkpoint') WHERE name='adwin_v3'",
          &has_adwin) != 0 ||
      (!has_adwin && sqlite3_exec(sc->db, "ALTER TABLE baseline_checkpoint ADD COLUMN adwin_v3 BLOB",
                                  NULL, NULL, NULL) != SQLITE_OK)) {
    fprintf(stderr, "[local_baseline] checkpoint schema unavailable: %s\n", sqlite3_errmsg(sc->db));
    sqlite3_close(sc->db);
    free(sc);
    return NULL;
  }
  int av_mode = 0, free_pages = 0;
  if (sidecar_pragma_int(sc->db, "PRAGMA auto_vacuum;", &av_mode) == 0 &&
      sidecar_pragma_int(sc->db, "PRAGMA freelist_count;", &free_pages) == 0) {
    if (av_mode != 2 && free_pages > 64) {
      char *vac_err = NULL;
      (void)sqlite3_exec(sc->db, "PRAGMA auto_vacuum=INCREMENTAL; VACUUM;", NULL, NULL, &vac_err);
      if (vac_err) sqlite3_free(vac_err);
      (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
    }
  }
  sidecar_init_crypto(sc, db_path);
  return sc;
}

void edr_baseline_sidecar_close(EdrLocalBaselineSidecar *sc) {
  if (!sc) {
    return;
  }
#ifdef EDR_BASELINE_HAVE_AES_GCM
  OPENSSL_cleanse(sc->enc_key, sizeof(sc->enc_key));
#elif defined(_WIN32)
  SecureZeroMemory(sc->enc_key, sizeof(sc->enc_key));
#else
  memset(sc->enc_key, 0, sizeof(sc->enc_key));
#endif
  if (sc->db) {
    sqlite3_finalize(sc->alert_insert);
    sqlite3_close(sc->db);
  }
  free(sc);
}

/* Plaintext readers through 3.2.795 require the exact v2 size and checksum.
 * Store only the v3 suffix separately in that same row. A legacy UPSERT
 * leaves unknown columns untouched, so bind the suffix to both the prefix
 * and save time. A timestamp alone cannot distinguish same-second saves. */
typedef struct {
  uint64_t checksum;
  uint64_t prefix_hash;
  int64_t updated_ns;
} AdwinHeader;

static uint64_t adwin_checksum(const void *data, size_t len) {
  size_t start = offsetof(AdwinHeader, prefix_hash);
  return sidecar_fnv1a_64((const uint8_t *)data + start, len - start);
}

int edr_baseline_sidecar_save_checkpoint(EdrLocalBaselineSidecar *sc,
                                         const char *cohort_tag,
                                         const EdrLocalBaselineEngine *eng,
                                         int64_t now_ns) {
  if (!sc || !sc->db || !eng || !cohort_tag) {
    return -1;
  }
  if (sc->alert_requires_crypto && !sc->enc_enabled) return -2;
  /* Encrypted checkpoints must remain one authenticated v3 payload. */
  size_t full = edr_local_baseline_memory_bytes();
  size_t sz = sc->enc_enabled ? full : edr_local_baseline_v2_memory_bytes();
  uint64_t prefix_hash = sidecar_fnv1a_64(eng, sz);
  char anchor[32];
  snprintf(anchor, sizeof(anchor), "%016llx", (unsigned long long)prefix_hash);

  uint8_t *sealed = NULL;
  size_t sealed_len = 0u;
  int seal_rc = sidecar_seal_blob(sc, eng, sz, &sealed, &sealed_len);
  if (seal_rc < 0 || (sc->enc_enabled && !sealed)) {
    return -2;
  }

  const char *sql =
      "INSERT INTO baseline_checkpoint(id, cohort_tag, state, engine_blob, updated_ns, anchor_hash, adwin_v3) "
      "VALUES(1, ?, ?, ?, ?, ?, ?) "
      "ON CONFLICT(id) DO UPDATE SET "
      "  cohort_tag=excluded.cohort_tag, state=excluded.state, "
      "  engine_blob=excluded.engine_blob, updated_ns=excluded.updated_ns, "
      "  anchor_hash=excluded.anchor_hash, adwin_v3=excluded.adwin_v3;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    free(sealed);
    return -2;
  }
  AdwinHeader *ext = NULL;
  size_t ext_size = sizeof(*ext) + full - sz;
  if (sz < full) {
    ext = (AdwinHeader *)malloc(ext_size);
    if (!ext) {
      sqlite3_finalize(stmt);
      return -2;
    }
    ext->prefix_hash = prefix_hash;
    ext->updated_ns = now_ns;
    memcpy(ext + 1, (const uint8_t *)eng + sz, full - sz);
    ext->checksum = adwin_checksum(ext, ext_size);
  }
  int ok = sqlite3_bind_text(stmt, 1, cohort_tag, -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_text(stmt, 2, state_to_str(edr_local_baseline_get_state(eng)), -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_blob(stmt, 3, sealed ? (const void *)sealed : (const void *)eng,
                             sealed ? (int)sealed_len : (int)sz, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_int64(stmt, 4, now_ns) == SQLITE_OK &&
           sqlite3_bind_text(stmt, 5, anchor, -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_blob(stmt, 6, ext, (int)ext_size, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_step(stmt) == SQLITE_DONE;
  sqlite3_finalize(stmt);
  free(ext);
  free(sealed);
  if (!ok) {
    return -3;
  }
  if (!sqlite3_get_autocommit(sc->db)) return 0;
  char *vac_err = NULL;
  (void)sqlite3_exec(sc->db, "PRAGMA incremental_vacuum(64);", NULL, NULL, &vac_err);
  if (vac_err) sqlite3_free(vac_err);
  int log_frames = 0, ckpt_frames = 0;
  (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_PASSIVE,
                                  &log_frames, &ckpt_frames);
  if (log_frames > 1024) {
    (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  }
  return 0;
}

int edr_baseline_sidecar_load_checkpoint(EdrLocalBaselineSidecar *sc,
                                         EdrLocalBaselineEngine *eng,
                                         char *out_cohort_tag,
                                         size_t out_cohort_cap) {
  if (!sc || !sc->db || !eng) {
    return -1;
  }
  if (sc->alert_requires_crypto && !sc->enc_enabled) return -5;
  const char *sql =
      "SELECT cohort_tag, engine_blob, anchor_hash, updated_ns, adwin_v3 "
      "FROM baseline_checkpoint WHERE id = 1;";
  sqlite3_stmt *stmt = NULL;
  if (sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL) != SQLITE_OK) {
    return -2;
  }
  int step_rc = sqlite3_step(stmt);
  if (step_rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return step_rc == SQLITE_DONE ? -3 : -2;
  }
  const unsigned char *cohort = sqlite3_column_text(stmt, 0);
  const void *blob = sqlite3_column_blob(stmt, 1);
  int blob_bytes = sqlite3_column_bytes(stmt, 1);
  const unsigned char *anchor = sqlite3_column_text(stmt, 2);

  size_t expected_sz = edr_local_baseline_memory_bytes();
  size_t v1_sz = edr_local_baseline_v1_memory_bytes();
  size_t v2_sz = edr_local_baseline_v2_memory_bytes();
  if (!blob || blob_bytes <= 0 || !anchor) {
    sqlite3_finalize(stmt);
    return -4;
  }
  uint8_t *opened = NULL;
  size_t opened_len = 0u;
  int open_rc = sidecar_open_blob(sc, (const uint8_t *)blob, (size_t)blob_bytes, &opened, &opened_len);
  if (open_rc < 0) {
    sqlite3_finalize(stmt);
    return -5;
  }
  const void *plain_ptr = opened ? (const void *)opened : blob;
  size_t load_sz = opened ? opened_len : (size_t)blob_bytes;
  if (load_sz != expected_sz && load_sz != v2_sz && load_sz != v1_sz) {
    free(opened);
    sqlite3_finalize(stmt);
    return -4;
  }
  uint64_t prefix_hash = sidecar_fnv1a_64(plain_ptr, load_sz);
  char actual_anchor[32];
  snprintf(actual_anchor, sizeof(actual_anchor), "%016llx", (unsigned long long)prefix_hash);
  if (sqlite3_column_bytes(stmt, 2) != 16 || memcmp(actual_anchor, anchor, 16) != 0) {
    free(opened);
    sqlite3_finalize(stmt);
    return -5; /* tampered checkpoint */
  }
  const uint8_t *suffix = NULL;
  if (!opened && load_sz == v2_sz && sqlite3_column_type(stmt, 4) != SQLITE_NULL) {
    const void *ext = sqlite3_column_blob(stmt, 4);
    size_t ext_size = sizeof(AdwinHeader) + expected_sz - v2_sz;
    if (!ext || sqlite3_column_bytes(stmt, 4) != (int)ext_size) {
      sqlite3_finalize(stmt);
      return -4;
    }
    AdwinHeader header;
    memcpy(&header, ext, sizeof(header));
    if (header.checksum != adwin_checksum(ext, ext_size)) {
      sqlite3_finalize(stmt);
      return -5;
    }
    if (header.prefix_hash == prefix_hash && header.updated_ns == sqlite3_column_int64(stmt, 3)) {
      suffix = (const uint8_t *)ext + sizeof(header);
    }
  }
  memset(eng, 0, expected_sz);
  memcpy(eng, plain_ptr, load_sz);
  if (suffix) memcpy((uint8_t *)eng + v2_sz, suffix, expected_sz - v2_sz);
  edr_local_baseline_recount_staging(eng);
  sc->loaded_checkpoint_ns = sqlite3_column_int64(stmt, 3);
  free(opened);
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
  if (rc != SQLITE_DONE) {
    return -3;
  }
  char *vac_err = NULL;
  (void)sqlite3_exec(sc->db, "PRAGMA incremental_vacuum(64);", NULL, NULL, &vac_err);
  if (vac_err) sqlite3_free(vac_err);
  int log_frames = 0, ckpt_frames = 0;
  (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_PASSIVE,
                                  &log_frames, &ckpt_frames);
  if (log_frames > 1024) {
    (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  }
  return 0;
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
  if (rc != SQLITE_DONE) {
    return -3;
  }
  char *vac_err = NULL;
  (void)sqlite3_exec(sc->db, "PRAGMA incremental_vacuum(64);", NULL, NULL, &vac_err);
  if (vac_err) sqlite3_free(vac_err);
  int log_frames = 0, ckpt_frames = 0;
  (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_PASSIVE,
                                  &log_frames, &ckpt_frames);
  if (log_frames > 1024) {
    (void)sqlite3_wal_checkpoint_v2(sc->db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  }
  return 0;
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
  return edr_local_baseline_state_name(st);
}

static EdrLocalBaselineEngine *s_rt_eng = NULL;
static EdrLocalBaselineSidecar *s_rt_sc = NULL;
static char s_rt_cohort[64] = "default";
static int s_rt_enabled = 1;
static uint32_t s_rt_staging_hours = 24u;
static uint32_t s_rt_rollback_hours = 48u;
static int64_t s_rt_maintenance_until_ms = 0;
static char s_rt_trusted_publishers[1024] = "";
static EdrLocalBaselineRuntimeStats s_rt_stats;
typedef struct {
  uint64_t untrusted_missing_path;
  uint64_t untrusted_revoked;
  uint64_t untrusted_unsigned;
  uint64_t untrusted_pending;
  uint64_t score_total;
  uint64_t score_hst;
  uint64_t score_heur;
  uint32_t last_untrusted_type;
  uint8_t last_untrusted_reason;
  char last_untrusted_proc[48];
  uint32_t last_score_type;
  float last_score_heur;
  float last_score_hst;
  float last_score_total;
  char last_score_proc[48];
} BaselineResetDiag;
static BaselineResetDiag s_rt_reset_diag;
static uint64_t s_rt_staging_full_count;
static EdrLocalBaselineAnomaly s_rt_anomalies[EDR_BASELINE_TOP_ANOMALIES_CAP];
static uint32_t s_rt_anomaly_used = 0u;
static int s_rt_anomalies_dirty = 0;
static int s_rt_dirty = 0;
static int64_t s_rt_last_mature_ns = 0;
static int64_t s_retry_cutoff_ns, s_retry_alert_ns;

#define EDR_BASELINE_SIGNED_CHANGE_CAP 64u
#define EDR_BASELINE_SIGNED_CHANGE_WINDOW_MS 86400000LL
typedef struct {
  int64_t ts_ms;
  char tag[48];
} BaselineSignedChangeEntry;
static BaselineSignedChangeEntry s_signed_changes[EDR_BASELINE_SIGNED_CHANGE_CAP];
static uint32_t s_signed_change_head = 0u;

#ifdef EDR_HAVE_SQLITE
#define EDR_TOP_ANOMALIES_MAGIC 0x45445441u /* 'EDTA' */
typedef struct {
  uint32_t magic;
  uint32_t version;
  uint32_t count;
  uint32_t entry_size;
  uint64_t anomaly_count;
  int64_t updated_ns;
} PersistedTopAnomaliesHeader;

static int top_anomaly_valid(const EdrLocalBaselineAnomaly *it) {
  return it->total_score >= 0.0f && it->total_score <= 1.0f &&
         it->hst_score >= 0.0f && it->hst_score <= 1.0f &&
         it->markov_score >= 0.0f && it->markov_score <= 1.0f &&
         it->cms_score >= 0.0f && it->cms_score <= 1.0f &&
         it->signer_trusted <= 1u;
}

static int save_top_anomalies(EdrLocalBaselineSidecar *sc, int64_t now_ns) {
  if (!sc || !sc->db || s_rt_anomaly_used == 0u || s_rt_anomaly_used > EDR_BASELINE_TOP_ANOMALIES_CAP) {
    return 0;
  }
  if (sc->alert_requires_crypto && !sc->enc_enabled) return -3;
  size_t entries_bytes = (size_t)s_rt_anomaly_used * sizeof(EdrLocalBaselineAnomaly);
  size_t raw_len = sizeof(PersistedTopAnomaliesHeader) + entries_bytes + sizeof(uint64_t);
  uint8_t *raw = (uint8_t *)calloc(1u, raw_len);
  if (!raw) return -2;
  PersistedTopAnomaliesHeader hdr;
  memset(&hdr, 0, sizeof(hdr));
  hdr.magic = EDR_TOP_ANOMALIES_MAGIC;
  hdr.version = 1u;
  hdr.count = s_rt_anomaly_used;
  hdr.entry_size = (uint32_t)sizeof(EdrLocalBaselineAnomaly);
  hdr.anomaly_count = s_rt_stats.anomaly_count;
  hdr.updated_ns = now_ns;
  memcpy(raw, &hdr, sizeof(hdr));
  memcpy(raw + sizeof(hdr), s_rt_anomalies, entries_bytes);
  uint64_t csum = sidecar_fnv1a_64(raw, raw_len - sizeof(uint64_t));
  memcpy(raw + raw_len - sizeof(uint64_t), &csum, sizeof(uint64_t));

  uint8_t *sealed = NULL;
  size_t sealed_len = 0u;
  if (sidecar_seal_blob(sc, raw, raw_len, &sealed, &sealed_len) < 0) {
    free(raw);
    return -3;
  }
  static const char *kCreateSQL =
      "CREATE TABLE IF NOT EXISTS baseline_top_anomalies_v1("
      "id INTEGER PRIMARY KEY CHECK(id=1),"
      "updated_ns INTEGER NOT NULL,"
      "payload BLOB NOT NULL);";
  if (sqlite3_exec(sc->db, kCreateSQL, NULL, NULL, NULL) != SQLITE_OK) {
    free(sealed);
    free(raw);
    return -1;
  }
  sqlite3_stmt *stmt = NULL;
  const char *sql =
      "INSERT INTO baseline_top_anomalies_v1(id,updated_ns,payload) VALUES(1,?,?) "
      "ON CONFLICT(id) DO UPDATE SET updated_ns=excluded.updated_ns,payload=excluded.payload;";
  int rc = sqlite3_prepare_v2(sc->db, sql, -1, &stmt, NULL);
  if (rc == SQLITE_OK) {
    int ok = sqlite3_bind_int64(stmt, 1, now_ns) == SQLITE_OK &&
             sqlite3_bind_blob(stmt, 2, sealed ? (const void *)sealed : (const void *)raw,
                               sealed ? (int)sealed_len : (int)raw_len, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(stmt) == SQLITE_DONE;
    rc = ok ? SQLITE_OK : SQLITE_ERROR;
  }
  sqlite3_finalize(stmt);
  free(sealed);
  free(raw);
  return rc == SQLITE_OK ? 0 : -4;
}

static int load_top_anomalies(EdrLocalBaselineSidecar *sc) {
  if (!sc || !sc->db || (sc->alert_requires_crypto && !sc->enc_enabled)) return -1;
  sqlite3_stmt *stmt = NULL;
  int rc = sqlite3_prepare_v2(
      sc->db,
      "SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_top_anomalies_v1'",
      -1, &stmt, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(stmt);
  sqlite3_finalize(stmt);
  if (rc != SQLITE_ROW) return rc == SQLITE_DONE ? 0 : -1;

  rc = sqlite3_prepare_v2(
      sc->db, "SELECT updated_ns,payload FROM baseline_top_anomalies_v1 WHERE id=1", -1, &stmt, NULL);
  if (rc != SQLITE_OK) return -1;
  rc = sqlite3_step(stmt);
  if (rc != SQLITE_ROW) {
    sqlite3_finalize(stmt);
    return rc == SQLITE_DONE ? 0 : -1;
  }
  int64_t col_ns = sqlite3_column_int64(stmt, 0);
  const void *blob = sqlite3_column_blob(stmt, 1);
  int blob_len = sqlite3_column_bytes(stmt, 1);
  int loaded = 0;
  uint8_t *opened = NULL;
  size_t raw_len = 0u;
  const uint8_t *raw = NULL;
  if (blob && blob_len > 0) {
    if (sc->enc_enabled) {
      if (sidecar_open_blob(sc, blob, (size_t)blob_len, &opened, &raw_len) == 0 && opened) {
        raw = opened;
      }
    } else {
      raw = (const uint8_t *)blob;
      raw_len = (size_t)blob_len;
    }
  }
  if (raw && raw_len >= sizeof(PersistedTopAnomaliesHeader) + sizeof(uint64_t)) {
    PersistedTopAnomaliesHeader hdr;
    memcpy(&hdr, raw, sizeof(hdr));
    if (hdr.magic == EDR_TOP_ANOMALIES_MAGIC &&
        hdr.version == 1u &&
        hdr.count > 0u &&
        hdr.count <= EDR_BASELINE_TOP_ANOMALIES_CAP &&
        hdr.entry_size == (uint32_t)sizeof(EdrLocalBaselineAnomaly) &&
        hdr.updated_ns == col_ns) {
      size_t entries_bytes = (size_t)hdr.count * sizeof(EdrLocalBaselineAnomaly);
      size_t expected = sizeof(hdr) + entries_bytes + sizeof(uint64_t);
      if (raw_len == expected) {
        uint64_t stored_csum = 0u;
        memcpy(&stored_csum, raw + expected - sizeof(uint64_t), sizeof(uint64_t));
        if (stored_csum == sidecar_fnv1a_64(raw, expected - sizeof(uint64_t))) {
          EdrLocalBaselineAnomaly tmp[EDR_BASELINE_TOP_ANOMALIES_CAP];
          memset(tmp, 0, sizeof(tmp));
          memcpy(tmp, raw + sizeof(hdr), entries_bytes);
          int all_ok = 1;
          for (uint32_t i = 0u; i < hdr.count; ++i) {
            tmp[i].parent_proc[sizeof(tmp[i].parent_proc) - 1u] = '\0';
            tmp[i].child_proc[sizeof(tmp[i].child_proc) - 1u] = '\0';
            tmp[i].detail[sizeof(tmp[i].detail) - 1u] = '\0';
            tmp[i].actor_signer[sizeof(tmp[i].actor_signer) - 1u] = '\0';
            if (!top_anomaly_valid(&tmp[i])) {
              all_ok = 0;
              break;
            }
          }
          if (all_ok) {
            memcpy(s_rt_anomalies, tmp, entries_bytes);
            s_rt_anomaly_used = hdr.count;
            s_rt_stats.top_anomaly_count = hdr.count;
            s_rt_stats.anomaly_count = hdr.anomaly_count >= hdr.count ? hdr.anomaly_count : hdr.count;
            uint32_t best = 0u;
            for (uint32_t i = 1u; i < hdr.count; ++i) {
              if (s_rt_anomalies[i].total_score > s_rt_anomalies[best].total_score) best = i;
            }
            s_rt_stats.peak_total_score = s_rt_anomalies[best].total_score;
            s_rt_stats.peak_hst_score = s_rt_anomalies[best].hst_score;
            s_rt_stats.peak_markov_score = s_rt_anomalies[best].markov_score;
            s_rt_stats.peak_cms_score = s_rt_anomalies[best].cms_score;
            s_rt_stats.peak_event_ns = s_rt_anomalies[best].event_ns;
            snprintf(s_rt_stats.peak_process, sizeof(s_rt_stats.peak_process), "%s",
                     s_rt_anomalies[best].child_proc);
            loaded = 1;
          }
        }
      }
    }
  }
  free(opened);
  sqlite3_finalize(stmt);
  return loaded ? 1 : 0;
}
#endif

static void ensure_rt_lock(void) {
#ifdef _WIN32
  if (!s_rt_cs_init) {
    InitializeCriticalSection(&s_rt_cs);
    s_rt_cs_init = 1;
  }
#endif
}

static int ci_strstr_ascii(const char *hay, const char *needle, size_t nlen) {
  if (!hay || !needle || nlen == 0u) return 0;
  for (size_t i = 0; hay[i]; i++) {
    size_t j = 0;
    while (j < nlen && hay[i + j] &&
           tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
      j++;
    }
    if (j == nlen) return 1;
  }
  return 0;
}

void edr_local_baseline_runtime_apply_config(const EdrConfig *cfg) {
  if (!cfg) return;
  ensure_rt_lock();
  RT_LOCK();
  s_rt_enabled = cfg->local_baseline.enabled ? 1 : 0;
#ifdef EDR_HAVE_SQLITE
  if (s_rt_sc) s_rt_sc->verified_cutoff_ns = 0;
#endif
  if (cfg->local_baseline.cohort_tag[0]) {
    snprintf(s_rt_cohort, sizeof(s_rt_cohort), "%s", cfg->local_baseline.cohort_tag);
  } else {
    snprintf(s_rt_cohort, sizeof(s_rt_cohort), "%s", "default");
  }
  s_rt_staging_hours = cfg->local_baseline.staging_hours >= 1u ? cfg->local_baseline.staging_hours : 24u;
  s_rt_rollback_hours = cfg->local_baseline.rollback_hours >= 1u ? cfg->local_baseline.rollback_hours : 48u;
  s_rt_maintenance_until_ms = cfg->local_baseline.maintenance_until_unix_ms;
  snprintf(s_rt_trusted_publishers, sizeof(s_rt_trusted_publishers), "%s",
           cfg->local_baseline.trusted_publishers);
  s_rt_sidecar_encrypt_cfg = cfg->offline.storage.baseline_sidecar_encrypt ? 1u : 0u;
  s_rt_sidecar_encrypt_configured = cfg->offline.storage.baseline_sidecar_encrypt_configured ? 1u : 0u;
  RT_UNLOCK();
}

int edr_local_baseline_runtime_in_maintenance(int64_t now_unix_ms) {
  ensure_rt_lock();
  RT_LOCK();
  int64_t until_ms = s_rt_maintenance_until_ms;
  RT_UNLOCK();
  if (until_ms <= 0) return 0;
  if (now_unix_ms <= 0) {
    now_unix_ms = (int64_t)time(NULL) * 1000LL;
  }
  return now_unix_ms <= until_ms ? 1 : 0;
}

void edr_local_baseline_runtime_record_signed_change(int64_t now_unix_ms, const char *source_tag) {
  int64_t ts = now_unix_ms > 0 ? now_unix_ms : (int64_t)time(NULL) * 1000LL;
  if (ts <= 0) return;
  ensure_rt_lock();
  RT_LOCK();
  BaselineSignedChangeEntry *slot =
      &s_signed_changes[s_signed_change_head % EDR_BASELINE_SIGNED_CHANGE_CAP];
  s_signed_change_head++;
  slot->ts_ms = ts;
  snprintf(slot->tag, sizeof(slot->tag), "%s", (source_tag && source_tag[0]) ? source_tag : "signed_change");
  RT_UNLOCK();
}

int edr_local_baseline_runtime_has_recent_signed_change(int64_t now_unix_ms) {
  int64_t ts = now_unix_ms > 0 ? now_unix_ms : (int64_t)time(NULL) * 1000LL;
  if (ts <= 0) return 0;
  int found = 0;
  ensure_rt_lock();
  RT_LOCK();
  for (size_t i = 0u; i < EDR_BASELINE_SIGNED_CHANGE_CAP; i++) {
    int64_t entry_ts = s_signed_changes[i].ts_ms;
    if (entry_ts > 0 && ts >= entry_ts && (ts - entry_ts) <= EDR_BASELINE_SIGNED_CHANGE_WINDOW_MS) {
      found = 1;
      break;
    }
  }
  RT_UNLOCK();
  return found;
}

int edr_local_baseline_runtime_drift_authorized(int64_t now_unix_ms) {
  return edr_local_baseline_runtime_in_maintenance(now_unix_ms) ||
         edr_local_baseline_runtime_has_recent_signed_change(now_unix_ms);
}

int edr_local_baseline_runtime_match_trusted_publisher(const char *signer_or_path) {
  if (!signer_or_path || !signer_or_path[0]) return 0;
  ensure_rt_lock();
  RT_LOCK();
  char pubs[1024];
  snprintf(pubs, sizeof(pubs), "%s", s_rt_trusted_publishers);
  RT_UNLOCK();
  if (!pubs[0]) return 0;
  const char *p = pubs;
  while (*p) {
    while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      p++;
    }
    if (!*p) break;
    const char *start = p;
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') {
      p++;
    }
    const char *end = p;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
      end--;
    }
    size_t len = (size_t)(end - start);
    if (len >= 3u && ci_strstr_ascii(signer_or_path, start, len)) {
      return 1;
    }
  }
  return 0;
}

static void derive_sidecar_path(const char *evidence_cache_path, char *out, size_t out_cap) {
  if (!evidence_cache_path || !evidence_cache_path[0]) {
    snprintf(out, out_cap, "local_baseline.db");
    return;
  }
  const char *last_fwd = strrchr(evidence_cache_path, '/');
  const char *last_bck = strrchr(evidence_cache_path, '\\');
  const char *sep = !last_bck || (last_fwd && last_fwd > last_bck) ? last_fwd : last_bck;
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

static int sidecar_path_exists(const char *path) {
  if (!path || !path[0]) return -1;
#ifdef _WIN32
  DWORD attr = GetFileAttributesA(path);
  if (attr == INVALID_FILE_ATTRIBUTES) {
    DWORD err = GetLastError();
    return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0 : -1;
  }
  if (attr & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) return -1;
  return 1;
#else
  struct stat st;
  if (lstat(path, &st)) return errno == ENOENT ? 0 : -1;
  return S_ISREG(st.st_mode) ? 1 : -1;
#endif
}

int edr_baseline_legacy_preflight_with_options(const char *evidence_cache_path,
                                               const EdrOfflineStorageOptions *opts) {
#ifndef EDR_HAVE_SQLITE
  (void)evidence_cache_path;
  (void)opts;
  return -1;
#else
  char path[1024];
  char aux[1040];
  if (evidence_cache_path && strlen(evidence_cache_path) + sizeof("local_baseline.db") > sizeof(path))
    return -1;
  derive_sidecar_path(evidence_cache_path, path, sizeof(path));
  const char *hex = getenv("EDR_BASELINE_KEY_HEX");
  const char *flag = getenv("EDR_BASELINE_SIDECAR_ENCRYPT");
  int want_enc = (hex && hex[0]) ||
      ((flag && flag[0]) ? !strcmp(flag, "1") : (opts && opts->baseline_sidecar_encrypt));
  if (want_enc) return 1;
  if (snprintf(aux, sizeof(aux), "%s.key.dpapi", path) < 0 ||
      strlen(path) + sizeof(".key.dpapi") > sizeof(aux)) {
    return -1;
  }
  int dpapi_state = sidecar_path_exists(aux);
  if (dpapi_state < 0) return -1;
  if (dpapi_state > 0) return 1;

  int db_state = sidecar_path_exists(path);
  if (db_state < 0) return -1;
  if (db_state == 0) {
    static const char *const kDetached[] = {"-wal", "-journal"};
    for (size_t i = 0; i < sizeof(kDetached) / sizeof(kDetached[0]); ++i) {
      if (snprintf(aux, sizeof(aux), "%s%s", path, kDetached[i]) < 0 ||
          sidecar_path_exists(aux) != 0) {
        return -1;
      }
    }
    return 0;
  }
  /* Use the live WAL. Never run schema initialization or provision a key here. */
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  int rc = -1;
  if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK &&
      sqlite3_exec(db, "PRAGMA query_only=ON;", NULL, NULL, NULL) == SQLITE_OK &&
      sqlite3_prepare_v2(db, "SELECT engine_blob,anchor_hash FROM baseline_checkpoint WHERE id=1",
                         -1, &stmt, NULL) == SQLITE_OK) {
    int step = sqlite3_step(stmt);
    if (step == SQLITE_DONE) rc = 0;
    if (step == SQLITE_ROW) {
      size_t len = (size_t)sqlite3_column_bytes(stmt, 0);
      if (len != edr_local_baseline_v1_memory_bytes() && len != edr_local_baseline_v2_memory_bytes()) {
        rc = 1;
      } else {
        const void *blob = sqlite3_column_blob(stmt, 0);
        const unsigned char *anchor = sqlite3_column_text(stmt, 1);
        if (blob && anchor && sqlite3_column_bytes(stmt, 1) == 16 &&
            memcmp(blob, kSidecarEncMagic, sizeof(kSidecarEncMagic)) != 0) {
          char expected[32];
          snprintf(expected, sizeof(expected), "%016llx", (unsigned long long)sidecar_fnv1a_64(blob, len));
          if (!memcmp(anchor, expected, 16)) rc = 0;
        }
      }
    }
  }
  sqlite3_finalize(stmt);
  stmt = NULL;
  if (rc == 0 && db) {
    int has_alerts = 0;
    if (sqlite3_prepare_v2(db,
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='baseline_alert_v1')",
            -1, &stmt, NULL) != SQLITE_OK ||
        sqlite3_step(stmt) != SQLITE_ROW) {
      rc = -1;
    } else {
      has_alerts = sqlite3_column_int(stmt, 0) != 0;
    }
    sqlite3_finalize(stmt);
    stmt = NULL;
    if (rc == 0 && has_alerts) {
      if (sqlite3_prepare_v2(db,
              "SELECT EXISTS(SELECT 1 FROM baseline_alert_v1 WHERE typeof(evaluation)='blob' "
              "AND length(evaluation)>=8 AND substr(evaluation,1,8)=CAST('EDRBENC1' AS BLOB))",
              -1, &stmt, NULL) != SQLITE_OK ||
          sqlite3_step(stmt) != SQLITE_ROW) {
        rc = -1;
      } else if (sqlite3_column_int(stmt, 0) != 0) {
        rc = 1;
      }
      sqlite3_finalize(stmt);
    }
  }
  if (db) sqlite3_close(db);
  return rc;
#endif
}

int edr_baseline_legacy_preflight(const char *evidence_cache_path) {
  return edr_baseline_legacy_preflight_with_options(evidence_cache_path, NULL);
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
  memset(&s_rt_reset_diag, 0, sizeof(s_rt_reset_diag));
  memset(s_rt_anomalies, 0, sizeof(s_rt_anomalies));
  memset(s_signed_changes, 0, sizeof(s_signed_changes));
  s_signed_change_head = 0u;
  s_rt_anomaly_used = 0u;
  s_rt_anomalies_dirty = 0;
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
#ifdef EDR_HAVE_SQLITE
    s_rt_stats.sidecar_encrypted = s_rt_sc->enc_enabled;
#endif
    char loaded_cohort[64] = {0};
    int rc = edr_baseline_sidecar_load_checkpoint(s_rt_sc, s_rt_eng, loaded_cohort, sizeof(loaded_cohort));
    const char *operation = "load";
#ifdef EDR_HAVE_SQLITE
    if (rc == 0) {
      int64_t stamp = s_rt_sc->loaded_checkpoint_ns, now = baseline_now_ns();
      s_rt_stats.last_checkpoint_ns = stamp > 0 && stamp <= now ? stamp : now;
    }
#endif
    if (rc == -3) { /* Only SQLITE_DONE establishes that no checkpoint exists. */
      operation = "initialize";
      int64_t now_ns = baseline_now_ns();
      rc = edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, s_rt_eng, now_ns);
      if (rc == 0) {
        s_rt_stats.checkpoint_saves++;
        s_rt_stats.last_checkpoint_ns = now_ns;
      }
    }
    if (rc != 0) {
      fprintf(stderr, "[local_baseline] checkpoint %s failed (rc=%d), learning stopped. "
                      "Check database access, checkpoint format, integrity and encryption key.\n",
              operation, rc);
      edr_baseline_sidecar_close(s_rt_sc);
      s_rt_sc = NULL;
      edr_local_baseline_destroy(s_rt_eng);
      s_rt_eng = NULL;
      s_rt_stats.sidecar_open = 0u;
      s_rt_stats.sidecar_encrypted = 0u;
      RT_UNLOCK();
      return rc;
    }
    fprintf(stderr, "[local_baseline] independent sidecar ready (path=%s, engine_bytes=%zu)\n",
            db_path, edr_local_baseline_memory_bytes());
#ifdef EDR_HAVE_SQLITE
    if (load_top_anomalies(s_rt_sc) > 0) {
      fprintf(stderr, "[local_baseline] restored persisted top_anomalies count=%u total=%llu\n",
              (unsigned)s_rt_anomaly_used, (unsigned long long)s_rt_stats.anomaly_count);
    }
#endif
  } else {
    fprintf(stderr, "[local_baseline] in-memory engine active (sidecar unavailable for %s, engine_bytes=%zu)\n",
            db_path, edr_local_baseline_memory_bytes());
  }
  s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
  {
    uint32_t m = edr_local_baseline_matured_samples(s_rt_eng);
    if ((uint64_t)m > s_rt_stats.matured_count) {
      s_rt_stats.matured_count = (uint64_t)m;
    }
    s_rt_stats.warmup_ready = (uint8_t)(m >= 512u ? 1u : 0u);
  }
  RT_UNLOCK();
  return 0;
}

static int sidecar_is_hex(unsigned char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

static size_t sidecar_match_guid(const char *s, size_t rem) {
  size_t pos = 0u;
  int braced = (rem > 0u && s[0] == '{') ? 1 : 0;
  if (braced) pos++;
  if (rem < pos + 36u + (size_t)braced) return 0u;
  static const size_t kG[5] = {8u, 4u, 4u, 4u, 12u};
  for (size_t g = 0u; g < 5u; ++g) {
    if (g > 0u) {
      if (s[pos] != '-') return 0u;
      pos++;
    }
    for (size_t k = 0u; k < kG[g]; ++k) {
      if (!sidecar_is_hex((unsigned char)s[pos++])) return 0u;
    }
  }
  if (braced) {
    if (s[pos] != '}') return 0u;
    pos++;
  }
  return pos;
}

static void sanitize_process_basename(const char *src, char *dst, size_t cap) {
  if (!dst || cap == 0u) return;
  dst[0] = '\0';
  if (!src || !src[0]) return;
  size_t len = strlen(src);
  while (len > 0u && (src[len - 1u] == '/' || src[len - 1u] == '\\')) {
    len--;
  }
  if (len == 0u) return;
  const char *base = src;
  for (size_t i = len; i > 0u; --i) {
    if (src[i - 1u] == '/' || src[i - 1u] == '\\') {
      base = src + i;
      break;
    }
  }
  size_t base_len = (size_t)((src + len) - base);
  size_t j = 0u;
  for (size_t i = 0u; i < base_len && j + 1u < cap;) {
    size_t guid_len = sidecar_match_guid(base + i, base_len - i);
    if (guid_len > 0u && j + 6u < cap) {
      memcpy(dst + j, "<GUID>", 6u);
      j += 6u;
      i += guid_len;
      continue;
    }
    unsigned char c = (unsigned char)base[i++];
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
        (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':') {
      dst[j++] = (char)c;
    }
  }
  dst[j] = '\0';
}

static void sanitize_json_detail_text(const char *src, char *dst, size_t cap) {
  if (!dst || cap == 0u) return;
  dst[0] = '\0';
  if (!src || !src[0]) return;
  size_t len = strlen(src);
  size_t j = 0u;
  for (size_t i = 0u; i < len && j + 1u < cap;) {
    size_t guid_len = sidecar_match_guid(src + i, len - i);
    if (guid_len > 0u && j + 6u < cap) {
      memcpy(dst + j, "<GUID>", 6u);
      j += 6u;
      i += guid_len;
      continue;
    }
    unsigned char c = (unsigned char)src[i++];
    if (c < 32u || c == '"' || c == '`') {
      c = ' ';
    } else if (c == '\\') {
      c = '/';
    }
    dst[j++] = (char)c;
  }
  while (j > 0u && dst[j - 1u] == ' ') j--;
  dst[j] = '\0';
}

static void record_top_anomaly_locked(int64_t ev_ns,
                                      uint32_t event_type,
                                      const char *parent_proc,
                                      const char *child_proc,
                                      const char *detail_text,
                                      const char *actor_signer,
                                      const EdrBaselineObservation *obs,
                                      const EdrBaselineVerdict *out) {
  char pbuf[48];
  char cbuf[48];
  sanitize_process_basename(parent_proc, pbuf, sizeof(pbuf));
  sanitize_process_basename(child_proc, cbuf, sizeof(cbuf));
  if (!pbuf[0]) snprintf(pbuf, sizeof(pbuf), "unknown");
  if (!cbuf[0]) snprintf(cbuf, sizeof(cbuf), "unknown");

  /* Count every hit but keep all other fields from one peak observation. */
  uint32_t target = s_rt_anomaly_used;
  uint32_t hits = 1u;
  for (uint32_t i = 0u; i < s_rt_anomaly_used; ++i) {
    EdrLocalBaselineAnomaly *it = &s_rt_anomalies[i];
    if (it->event_type == event_type &&
        strcmp(it->parent_proc, pbuf) == 0 &&
        strcmp(it->child_proc, cbuf) == 0) {
      it->hit_count++;
      s_rt_anomalies_dirty = 1;
      if (out->total_score < it->total_score) return;
      hits = it->hit_count;
      target = i;
      break;
    }
  }

  if (target == EDR_BASELINE_TOP_ANOMALIES_CAP) {
    /* Evict lowest-scoring slot only if the new anomaly outranks it. */
    uint32_t min_idx = 0u;
    for (uint32_t i = 1u; i < EDR_BASELINE_TOP_ANOMALIES_CAP; ++i) {
      if (s_rt_anomalies[i].total_score < s_rt_anomalies[min_idx].total_score) {
        min_idx = i;
      }
    }
    if (out->total_score <= s_rt_anomalies[min_idx].total_score) {
      return;
    }
    target = min_idx;
  } else if (target == s_rt_anomaly_used) {
    s_rt_anomaly_used++;
  }

  EdrLocalBaselineAnomaly *slot = &s_rt_anomalies[target];
  memset(slot, 0, sizeof(*slot));
  slot->event_ns = ev_ns;
  slot->event_type = event_type;
  slot->hit_count = hits;
  snprintf(slot->parent_proc, sizeof(slot->parent_proc), "%s", pbuf);
  snprintf(slot->child_proc, sizeof(slot->child_proc), "%s", cbuf);
  sanitize_json_detail_text(detail_text, slot->detail, sizeof(slot->detail));
  sanitize_json_detail_text(actor_signer, slot->actor_signer, sizeof(slot->actor_signer));
  slot->total_score = out->total_score;
  slot->hst_score = out->hst_score;
  slot->markov_score = out->markov_score;
  slot->cms_score = out->cms_score;
  slot->signer_trusted = obs->signer_trusted;
  s_rt_stats.top_anomaly_count = s_rt_anomaly_used;
  s_rt_anomalies_dirty = 1;
}

int edr_local_baseline_runtime_evaluate_detail(const EdrBaselineObservation *obs,
                                               uint32_t event_type,
                                               const char *parent_proc,
                                               const char *child_proc,
                                               const char *detail_text,
                                               const char *actor_signer,
                                               EdrBaselineVerdict *out) {
  return edr_local_baseline_runtime_evaluate_detail_with_ref(
      obs, event_type, parent_proc, child_proc, detail_text, actor_signer, NULL, out);
}

int edr_local_baseline_runtime_evaluate_detail_with_ref(
    const EdrBaselineObservation *obs, uint32_t event_type,
    const char *parent_proc, const char *child_proc, const char *detail_text,
    const char *actor_signer, const uint8_t alert_ref[32], EdrBaselineVerdict *out) {
  if (!obs || !out) {
    return -1;
  }
  RT_LOCK();
  if (!s_rt_enabled) {
    RT_UNLOCK();
    memset(out, 0, sizeof(*out));
    return 1;
  }
  if (!s_rt_eng) {
    RT_UNLOCK();
    return -2;
  }
  int64_t maturity_ns = (int64_t)(s_rt_staging_hours >= 1u ? s_rt_staging_hours : 24u) * 3600LL * 1000000000LL;
  edr_local_baseline_evaluate_with_delay(s_rt_eng, obs, maturity_ns, out);
  s_rt_stats.evaluated_count++;
  switch (out->recovery_reset) {
    case EDR_BASELINE_RESET_HARD_IOA: s_rt_stats.reset_hard_ioa++; break;
    case EDR_BASELINE_RESET_UNTRUSTED:
      s_rt_stats.reset_untrusted++;
      switch (obs->untrusted_reason) {
        case EDR_BASELINE_UNTRUSTED_MISSING_PATH: s_rt_reset_diag.untrusted_missing_path++; break;
        case EDR_BASELINE_UNTRUSTED_CERT_REVOKED: s_rt_reset_diag.untrusted_revoked++; break;
        case EDR_BASELINE_UNTRUSTED_EXPLICIT_UNSIGNED: s_rt_reset_diag.untrusted_unsigned++; break;
        case EDR_BASELINE_UNTRUSTED_PENDING_OR_PATH: s_rt_reset_diag.untrusted_pending++; break;
        default: break;
      }
      s_rt_reset_diag.last_untrusted_type = event_type;
      s_rt_reset_diag.last_untrusted_reason = obs->untrusted_reason;
      snprintf(s_rt_reset_diag.last_untrusted_proc, sizeof(s_rt_reset_diag.last_untrusted_proc),
               "%s", (child_proc && child_proc[0]) ? child_proc : "unknown");
      break;
    case EDR_BASELINE_RESET_SCORE:
      s_rt_stats.reset_score++;
      if (out->reset_score_reason & EDR_BASELINE_SCORE_REASON_TOTAL) s_rt_reset_diag.score_total++;
      if (out->reset_score_reason & EDR_BASELINE_SCORE_REASON_HST) s_rt_reset_diag.score_hst++;
      if (out->reset_score_reason & EDR_BASELINE_SCORE_REASON_HEUR) s_rt_reset_diag.score_heur++;
      s_rt_reset_diag.last_score_type = event_type;
      s_rt_reset_diag.last_score_heur = obs->static_heur_score;
      s_rt_reset_diag.last_score_hst = out->hst_score;
      s_rt_reset_diag.last_score_total = out->total_score;
      snprintf(s_rt_reset_diag.last_score_proc, sizeof(s_rt_reset_diag.last_score_proc),
               "%s", (child_proc && child_proc[0]) ? child_proc : "unknown");
      break;
    case EDR_BASELINE_RESET_NONE: break;
  }
  if (obs->hard_ioa_score >= 0.5f) {
    s_rt_stats.alert_evaluated_count++;
#ifdef EDR_HAVE_SQLITE
    /* Bind the first successful evaluation while still holding the runtime
     * lock. Persistence is best effort and never changes an alert verdict. */
    if (alert_ref && s_rt_sc) {
      /* Do not stall the preprocessing thread behind an external writer. */
      sqlite3_busy_timeout(s_rt_sc->db, 0);
      int rc = save_alert_evaluation(s_rt_sc, alert_ref, obs, out);
      sqlite3_busy_timeout(s_rt_sc->db, SIDECAR_BUSY_MS);
      if (rc) {
        uint64_t n = ++s_rt_sc->alert_write_errors;
        if ((n & (n - 1u)) == 0u) {
          fprintf(stderr, "[local_baseline] alert snapshot write failed rc=%d sqlite=%d count=%llu\n",
                  rc, sqlite3_extended_errcode(s_rt_sc->db), (unsigned long long)n);
        }
      }
    }
#else
    (void)alert_ref;
#endif
  } else {
    s_rt_stats.benign_evaluated_count++;
  }
  if (out->admitted_to_staging) {
    s_rt_stats.staging_admitted_count++;
  } else if (out->staging_full) {
    ++s_rt_staging_full_count;
    if ((s_rt_staging_full_count & (s_rt_staging_full_count - 1u)) == 0u) {
      fprintf(stderr, "[local_baseline] staging full capacity=%u refused=%llu\n",
              EDR_BASELINE_STAGING_CAP, (unsigned long long)s_rt_staging_full_count);
    }
  }
  uint32_t matured = edr_local_baseline_matured_samples(s_rt_eng);
  if ((uint64_t)matured > s_rt_stats.matured_count) {
    s_rt_stats.matured_count = (uint64_t)matured;
  }
  s_rt_stats.warmup_ready = (uint8_t)(matured >= 512u ? 1u : 0u);
  int64_t ev_ns = obs->event_ns > 0 ? obs->event_ns : baseline_now_ns();
  s_rt_stats.last_event_ns = ev_ns;
  s_rt_stats.last_total_score = out->total_score;
  s_rt_stats.last_hst_score = out->hst_score;
  s_rt_stats.last_markov_score = out->markov_score;
  s_rt_stats.last_cms_score = out->cms_score;
  s_rt_stats.last_drift_triggered = out->drift_triggered;
  s_rt_stats.state = out->state;
  s_rt_stats.last_adwin_delta = edr_local_baseline_last_adwin_delta(s_rt_eng);
  s_rt_stats.adwin_threshold = edr_local_baseline_adwin_threshold(s_rt_eng);
  s_rt_stats.last_pht_stat = edr_local_baseline_last_pht_stat(s_rt_eng);
  snprintf(s_rt_stats.last_drift_reason, sizeof(s_rt_stats.last_drift_reason), "%s",
           edr_local_baseline_last_drift_reason(s_rt_eng));
  /* Strict warmup silence gate: stay silent until HS-Trees has completed >= 2
   * full windows (512 matured samples), then require multi-dimensional anomaly
   * confirmation to keep steady-state FPR < 0.5%. */
  int is_anomaly = 0;
  if (matured >= 512u && obs->hard_ioa_score < 0.5f) {
    if (out->total_score >= 0.62f && (out->markov_score >= 0.45f || out->hst_score >= 0.40f)) {
      is_anomaly = 1;
      out->request_collection = (uint8_t)!obs->maintenance_or_signed_update;
    } else if (!obs->signer_trusted && out->total_score >= 0.42f &&
               out->markov_score >= 0.45f && out->cms_score >= 0.90f) {
      is_anomaly = 1;
    }
  }
  if (is_anomaly) {
    s_rt_stats.anomaly_count++;
    record_top_anomaly_locked(ev_ns, event_type, parent_proc, child_proc, detail_text, actor_signer, obs, out);
    if (out->total_score >= s_rt_stats.peak_total_score) {
      s_rt_stats.peak_total_score = out->total_score;
      s_rt_stats.peak_hst_score = out->hst_score;
      s_rt_stats.peak_markov_score = out->markov_score;
      s_rt_stats.peak_cms_score = out->cms_score;
      s_rt_stats.peak_event_ns = ev_ns;
      sanitize_process_basename(child_proc, s_rt_stats.peak_process, sizeof(s_rt_stats.peak_process));
    }
    if (s_rt_stats.anomaly_count <= 5u || (s_rt_stats.anomaly_count & (s_rt_stats.anomaly_count - 1u)) == 0u) {
      char proc_buf[64];
      sanitize_process_basename(child_proc, proc_buf, sizeof(proc_buf));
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

int edr_local_baseline_runtime_evaluate_ctx(const EdrBaselineObservation *obs,
                                            uint32_t event_type,
                                            const char *parent_proc,
                                            const char *child_proc,
                                            EdrBaselineVerdict *out) {
  return edr_local_baseline_runtime_evaluate_detail(
      obs, event_type, parent_proc, child_proc, NULL, NULL, out);
}

int edr_local_baseline_runtime_evaluate_named(const EdrBaselineObservation *obs,
                                              const char *process_name,
                                              EdrBaselineVerdict *out) {
  return edr_local_baseline_runtime_evaluate_ctx(obs, 0u, NULL, process_name, out);
}

int edr_local_baseline_runtime_evaluate(const EdrBaselineObservation *obs,
                                        EdrBaselineVerdict *out) {
  return edr_local_baseline_runtime_evaluate_ctx(obs, 0u, NULL, NULL, out);
}

#ifdef EDR_HAVE_SQLITE
/* Keep the time, cohort and count inside the model's protection envelope.
 * Never restore a historical staging queue, freeze state or alert receipt. */
typedef struct {
  uint64_t checksum;
  int64_t saved_ns;
  uint32_t version;
  uint32_t samples;
  char cohort[64];
  uint8_t policy[EDR_SHA256_DIGEST_LEN];
} WeightHeader;

static void weight_policy(uint8_t out[EDR_SHA256_DIGEST_LEN]) {
  /* A different feature mapping, model, publisher set or training policy
   * cannot supply an interchangeable generation. */
  static const uint8_t origin[] = "local-trusted-admission:hst-cms-markov-v1:features16-v1";
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  edr_sha256_update(&ctx, origin, sizeof(origin));
  edr_sha256_update(&ctx, (const uint8_t *)&s_rt_staging_hours, sizeof(s_rt_staging_hours));
  edr_sha256_update(&ctx, (const uint8_t *)&s_rt_rollback_hours, sizeof(s_rt_rollback_hours));
  edr_sha256_update(&ctx, (const uint8_t *)&s_rt_maintenance_until_ms, sizeof(s_rt_maintenance_until_ms));
  edr_sha256_update(&ctx, (const uint8_t *)s_rt_trusted_publishers, strlen(s_rt_trusted_publishers));
  edr_sha256_final(&ctx, out);
}

static void weight_digest(const uint8_t *p, size_t n, uint8_t out[EDR_SHA256_DIGEST_LEN]) {
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  edr_sha256_update(&ctx, p, n);
  edr_sha256_final(&ctx, out);
}

static uint64_t weight_checksum(const uint8_t *p, size_t len) {
  return sidecar_fnv1a_64(p + sizeof(uint64_t), len - sizeof(uint64_t));
}

/* At most twice per rollback window, only on an existing dirty flush. */
static int archive_weights(int64_t now) {
  EdrLocalBaselineSidecar *sc = s_rt_sc;
  uint32_t samples = edr_local_baseline_matured_samples(s_rt_eng);
  if (!samples || s_retry_alert_ns ||
      edr_local_baseline_get_state(s_rt_eng) != EDR_BASELINE_STATE_ADAPTIVE_ACTIVE) return 0;
  sqlite3_stmt *q = NULL;
  if (sqlite3_prepare_v2(sc->db, "SELECT max(saved_ns) FROM baseline_weights_v1", -1,
                         &q, NULL) != SQLITE_OK) return -1;
  int rc = sqlite3_step(q);
  int64_t last = rc == SQLITE_ROW ? sqlite3_column_int64(q, 0) : 0;
  sqlite3_finalize(q);
  if (rc != SQLITE_ROW) return -1;
  if (last > 0 && now - last < (int64_t)s_rt_rollback_hours * 1800LL * 1000000000LL) return 0;
  size_t bytes = edr_local_baseline_weight_bytes(), len = sizeof(WeightHeader) + bytes;
  WeightHeader *h = (WeightHeader *)calloc(1, len);
  if (!h) return -1;
  h->version = 1u;
  h->saved_ns = now;
  h->samples = samples;
  weight_policy(h->policy);
  snprintf(h->cohort, sizeof(h->cohort), "%s", s_rt_cohort);
  memcpy(h + 1, s_rt_eng, bytes);
  h->checksum = weight_checksum((const uint8_t *)h, len);
  uint8_t *sealed = NULL;
  size_t n = 0u;
  q = NULL;
  int ok = sidecar_seal_blob(sc, h, len, &sealed, &n) >= 0 &&
           (!(sc->enc_enabled || sc->alert_requires_crypto) || sealed) &&
           sqlite3_prepare_v2(sc->db, "INSERT INTO baseline_weights_v1 VALUES(?,?)", -1, &q, NULL) == SQLITE_OK &&
           sqlite3_bind_int64(q, 1, now) == SQLITE_OK &&
           sqlite3_bind_blob(q, 2, sealed ? (void *)sealed : (void *)h,
                             (int)(sealed ? n : len), SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_step(q) == SQLITE_DONE;
  sqlite3_finalize(q);
  if (ok && !sealed)
    weight_digest((const uint8_t *)h, len, sc->weight_digests[sc->next_digest++ % 4u]);
  free(sealed);
  free(h);
  return ok ? 0 : -1;
}

static int decode_weights(sqlite3_stmt *q, EdrLocalBaselineEngine *target) {
  size_t len = sizeof(WeightHeader) + edr_local_baseline_weight_bytes();
  size_t n = (size_t)sqlite3_column_bytes(q, 1);
  if (n != len + (s_rt_sc->enc_enabled ? 36u : 0u)) return -1;
  const uint8_t *raw = (const uint8_t *)sqlite3_column_blob(q, 1);
  uint8_t *opened = NULL;
  size_t decrypted = 0;
  int rc = -1;
  if (raw && sidecar_open_blob(s_rt_sc, raw, n, &opened, &decrypted) >= 0 &&
      (opened ? decrypted : n) == len && (!s_rt_sc->enc_enabled || opened)) {
    const uint8_t *plain = opened ? opened : raw;
    WeightHeader h;
    memcpy(&h, plain, sizeof(h));
    uint8_t policy[EDR_SHA256_DIGEST_LEN];
    weight_policy(policy);
    int trusted = opened != NULL;
    if (!trusted) {
      uint8_t digest[EDR_SHA256_DIGEST_LEN];
      weight_digest(plain, len, digest);
      for (unsigned i = 0; i < 4; ++i)
        if (!memcmp(digest, s_rt_sc->weight_digests[i], sizeof(digest))) trusted = 1;
    }
    if (trusted && !memcmp(h.policy, policy, sizeof(policy)) && h.version == 1 && h.checksum == weight_checksum(plain, len) &&
        h.saved_ns == sqlite3_column_int64(q, 0) && h.saved_ns > 0 &&
        !strncmp(h.cohort, s_rt_cohort, sizeof(h.cohort))) {
      rc = edr_local_baseline_restore_weights(target, plain + sizeof(h), len - sizeof(h), h.samples);
    }
  }
  free(opened);
  return rc;
}

/* The inclusive alert window rules out even a snapshot at the cutoff.
 * Remove later generations atomically with checkpoint replacement. */
static int rollback_weights(int64_t now, int64_t cutoff, int checkpoint_needed) {
  sqlite3 *db = s_rt_sc->db;
  if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return -2;
  EdrLocalBaselineEngine *copy = NULL;
  sqlite3_stmt *q = NULL;
  const char *sql = "SELECT saved_ns,payload FROM baseline_weights_v1 "
                    "WHERE saved_ns<? ORDER BY saved_ns DESC LIMIT 1";
  /* The weights only change on admission or maturity, both counted.
   * A burst with no intervening learning can reuse the already verified
   * in-memory model for later cutoffs. Still prune staging and history. */
  int current = s_rt_sc->verified_cutoff_ns > 0 && cutoff >= s_rt_sc->verified_cutoff_ns &&
                s_rt_sc->verified_samples == edr_local_baseline_matured_samples(s_rt_eng);
  int rc = current ? 0 : -1;
  if (!current && sqlite3_prepare_v2(db, sql, -1, &q, NULL) == SQLITE_OK &&
      sqlite3_bind_int64(q, 1, cutoff) == SQLITE_OK) {
    int step = sqlite3_step(q);
    if (step == SQLITE_DONE) rc = 1;
    if (step == SQLITE_ROW && (copy = (EdrLocalBaselineEngine *)malloc(edr_local_baseline_memory_bytes())) != NULL) {
      memcpy(copy, s_rt_eng, edr_local_baseline_memory_bytes());
      rc = decode_weights(q, copy);
    }
  }
  sqlite3_finalize(q);
  q = NULL;
  int changed = rc == 0 && copy &&
      (edr_local_baseline_matured_samples(copy) != edr_local_baseline_matured_samples(s_rt_eng) ||
       memcmp(copy, s_rt_eng, edr_local_baseline_weight_bytes()));
  int ok = sqlite3_prepare_v2(db, "DELETE FROM baseline_weights_v1 WHERE saved_ns>=?", -1, &q, NULL) == SQLITE_OK &&
           sqlite3_bind_int64(q, 1, cutoff) == SQLITE_OK && sqlite3_step(q) == SQLITE_DONE;
  sqlite3_finalize(q);
  int was_frozen = edr_local_baseline_get_state(s_rt_eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT;
  if (rc != 0) edr_local_baseline_freeze_learning(s_rt_eng, now);
  int persist = changed || checkpoint_needed || (rc && !was_frozen);
  ok = ok && edr_baseline_sidecar_purge_staging_since(s_rt_sc, cutoff, NULL) == 0 &&
       (!persist || edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, changed ? copy : s_rt_eng, now) == 0) &&
       sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK;
  if (!ok) {
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    rc = -2;
  } else {
    if (changed) {
      memcpy(s_rt_eng, copy, edr_local_baseline_memory_bytes());
      s_rt_stats.matured_count = edr_local_baseline_matured_samples(s_rt_eng);
      s_rt_stats.warmup_ready = (uint8_t)(s_rt_stats.matured_count >= 512);
      s_rt_stats.weight_restores++;
    }
    if (!current) {
      s_rt_sc->verified_cutoff_ns = rc == 0 ? cutoff : 0;
      s_rt_sc->verified_samples = edr_local_baseline_matured_samples(s_rt_eng);
    }
    if (persist) {
      s_rt_stats.checkpoint_saves++;
      s_rt_stats.last_checkpoint_ns = now;
      s_rt_dirty = 0;
    }
  }
  free(copy);
  return rc;
}
#endif

void edr_local_baseline_runtime_on_alert(int64_t now_ns) {
  if (now_ns <= 0) now_ns = baseline_now_ns();
  ensure_rt_lock();
  RT_LOCK();
  int64_t rollback_ns = (int64_t)(s_rt_rollback_hours >= 1u ? s_rt_rollback_hours : 48u) * 3600LL * 1000000000LL;
  if (s_rt_eng && s_rt_enabled) {
    if (s_retry_alert_ns && s_retry_cutoff_ns < now_ns - rollback_ns)
      rollback_ns = now_ns - s_retry_cutoff_ns;
#ifdef EDR_HAVE_SQLITE
    uint32_t previous_streak = edr_local_baseline_frozen_streak(s_rt_eng, NULL);
#endif
    size_t purged = edr_local_baseline_rollback_on_alert_window(s_rt_eng, now_ns, rollback_ns);
    if (edr_local_baseline_get_state(s_rt_eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT)
      s_rt_stats.reset_alert++;
    s_rt_stats.rollback_count += (uint64_t)(purged > 0u ? purged : 1u);
    s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
    s_rt_dirty = 1;
    int rc = 1;
#ifdef EDR_HAVE_SQLITE
    if (s_rt_sc) {
      sqlite3_busy_timeout(s_rt_sc->db, 0);
      rc = rollback_weights(now_ns, now_ns - rollback_ns, purged || previous_streak || s_retry_alert_ns);
      sqlite3_busy_timeout(s_rt_sc->db, SIDECAR_BUSY_MS);
    }
#endif
    s_retry_alert_ns = rc == -2 ? now_ns : 0;
    s_retry_cutoff_ns = rc == -2 ? now_ns - rollback_ns : 0;
    if (rc != 0) {
      if (!s_rt_sc || rc == -2) edr_local_baseline_freeze_learning(s_rt_eng, now_ns);
      s_rt_stats.state = edr_local_baseline_get_state(s_rt_eng);
      uint64_t gaps = ++s_rt_stats.weight_gaps;
      if ((gaps & (gaps - 1)) == 0)
        fprintf(stderr, "[local_baseline] weight rollback unavailable rc=%d count=%llu\n",
                rc, (unsigned long long)gaps);
    }
  }
  RT_UNLOCK();
}

static void runtime_stats_locked(EdrLocalBaselineRuntimeStats *out) {
  *out = s_rt_stats;
  out->frozen_clean_streak = edr_local_baseline_frozen_streak(s_rt_eng, &out->frozen_since_ns);
}

size_t edr_local_baseline_runtime_tick(int64_t now_ns) {
  if (now_ns <= 0) {
    now_ns = baseline_now_ns();
  }
  size_t matured = 0u;
  int report_frozen = 0;
  EdrLocalBaselineRuntimeStats frozen;
  BaselineResetDiag reset_diag;
  RT_LOCK();
  if (!s_rt_eng || !s_rt_enabled) {
    RT_UNLOCK();
    return 0u;
  }
  /* Mature eligible 24h staging samples at most once per 60s. */
  if (s_rt_last_mature_ns == 0 ||
      (now_ns > s_rt_last_mature_ns && (now_ns - s_rt_last_mature_ns) >= 60LL * 1000000000LL)) {
    s_rt_last_mature_ns = now_ns;
#ifdef EDR_HAVE_SQLITE
    if (s_retry_alert_ns && s_rt_sc &&
        rollback_weights(now_ns, s_retry_cutoff_ns, 1u) != -2)
      s_retry_alert_ns = s_retry_cutoff_ns = 0;
#endif
    if (s_retry_alert_ns) {
      RT_UNLOCK();
      return 0u;
    }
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
#ifdef EDR_HAVE_SQLITE
        if (archive_weights(now_ns) != 0)
          fprintf(stderr, "[local_baseline] weight archive failed sqlite=%d\n", sqlite3_extended_errcode(s_rt_sc->db));
        if (s_rt_anomalies_dirty && save_top_anomalies(s_rt_sc, now_ns) == 0) {
          s_rt_anomalies_dirty = 0;
        }
#endif
        if (edr_local_baseline_get_state(s_rt_eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT) {
          runtime_stats_locked(&frozen);
          reset_diag = s_rt_reset_diag;
          report_frozen = 1;
        }
      }
    }
  }
  RT_UNLOCK();
  /* No per-event I/O. Elapsed time follows the event clock used by recovery. */
  if (report_frozen) {
    int64_t elapsed = frozen.frozen_since_ns > 0 && frozen.last_event_ns > frozen.frozen_since_ns
                          ? frozen.last_event_ns - frozen.frozen_since_ns : 0;
    fprintf(stderr, "[local_baseline][frozen] streak=%u elapsed_event_s=%lld "
                    "matured=%llu drift=%s(pht=%.2f,adwin=%.2f/%.2f) "
                    "reset_hard_ioa=%llu "
                    "reset_untrusted=%llu(nopath=%llu,rev=%llu,unsig=%llu,pend=%llu,last=%s/t%u/r%u) "
                    "reset_score=%llu(tot=%llu,hst=%llu,heur=%llu,last=%s/t%u/h=%.2f/s=%.2f/tot=%.2f) "
                    "reset_alert=%llu\n",
            (unsigned)frozen.frozen_clean_streak, (long long)(elapsed / 1000000000LL),
            (unsigned long long)frozen.matured_count,
            frozen.last_drift_reason[0] ? frozen.last_drift_reason : "none",
            (double)frozen.last_pht_stat,
            (double)frozen.last_adwin_delta,
            (double)frozen.adwin_threshold,
            (unsigned long long)frozen.reset_hard_ioa,
            (unsigned long long)frozen.reset_untrusted,
            (unsigned long long)reset_diag.untrusted_missing_path,
            (unsigned long long)reset_diag.untrusted_revoked,
            (unsigned long long)reset_diag.untrusted_unsigned,
            (unsigned long long)reset_diag.untrusted_pending,
            reset_diag.last_untrusted_proc[0] ? reset_diag.last_untrusted_proc : "-",
            (unsigned)reset_diag.last_untrusted_type,
            (unsigned)reset_diag.last_untrusted_reason,
            (unsigned long long)frozen.reset_score,
            (unsigned long long)reset_diag.score_total,
            (unsigned long long)reset_diag.score_hst,
            (unsigned long long)reset_diag.score_heur,
            reset_diag.last_score_proc[0] ? reset_diag.last_score_proc : "-",
            (unsigned)reset_diag.last_score_type,
            (double)reset_diag.last_score_heur,
            (double)reset_diag.last_score_hst,
            (double)reset_diag.last_score_total,
            (unsigned long long)frozen.reset_alert);
  }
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
  {
    uint32_t m = edr_local_baseline_matured_samples(s_rt_eng);
    if ((uint64_t)m > s_rt_stats.matured_count) {
      s_rt_stats.matured_count = (uint64_t)m;
    }
    s_rt_stats.warmup_ready = (uint8_t)(m >= 512u ? 1u : 0u);
  }
  runtime_stats_locked(out);
  RT_UNLOCK();
  return 0;
}

#define ALERT_JSON_PREFIX "{\"schema\":\"edr.local_baseline.alert.v1\",\"status\":\"ok\",\"alert_evaluation\":"
static int format_alert_evaluation(const char *hex, char *out, size_t cap) {
  int status = -1;
#ifdef EDR_HAVE_SQLITE
  if (s_rt_eng && s_rt_enabled) {
    uint8_t ref[32];
    for (size_t i = 0; i < sizeof(ref); ++i) {
      ref[i] = (uint8_t)((sidecar_hex_val(hex[i * 2u]) << 4) | sidecar_hex_val(hex[i * 2u + 1u]));
    }
    AlertEvaluation ev;
    status = load_alert_evaluation(s_rt_sc, ref, &ev);
    if (status > 0) {
      return snprintf(out, cap,
          ALERT_JSON_PREFIX "{\"ref\":\"%s\",\"status\":\"found\",\"event_ns\":\"%lld\","
          "\"state\":\"%s\",\"total_score\":%.4f,\"hst_score\":%.4f,\"markov_score\":%.4f,"
          "\"cms_score\":%.4f,\"hard_ioa_score\":%.4f,\"static_heur_score\":%.4f,"
          "\"hard_prior_shortcircuit\":%s,\"drift_triggered\":%s}}",
          hex, (long long)ev.event_ns, baseline_state_label((EdrBaselineState)ev.state),
          (double)ev.total, (double)ev.hst, (double)ev.markov, (double)ev.cms,
          (double)ev.hard_ioa, (double)ev.static_heur,
          ev.hard_prior_shortcircuit ? "true" : "false", ev.drift_triggered ? "true" : "false");
    }
  }
#endif
  return snprintf(out, cap, ALERT_JSON_PREFIX "{\"ref\":\"%s\",\"status\":\"%s\"}}",
                  hex, status < 0 ? "unavailable" : "not_available");
}

int edr_local_baseline_runtime_alert_snapshot_json(const char *alert_ref, char *out, size_t cap) {
  if (!out || !cap) return -1;
  out[0] = '\0';
  if (!alert_ref || strlen(alert_ref) != 64u ||
      strspn(alert_ref, "0123456789abcdef") != 64u) return -1;
  RT_LOCK();
  int len = format_alert_evaluation(alert_ref, out, cap);
  RT_UNLOCK();
  if (len < 0 || (size_t)len >= cap) {
    out[0] = '\0';
    return -3;
  }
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
  s_rt_stats.warmup_ready = (uint8_t)(edr_local_baseline_matured_samples(s_rt_eng) >= 512u ? 1u : 0u);
  s_rt_stats.top_anomaly_count = s_rt_anomaly_used;
  int n = snprintf(
      out, out_cap,
      "{\"schema\":\"edr.local_baseline.snapshot.v1\","
      "\"status\":\"ok\","
      "\"state\":\"%s\","
      "\"cohort\":\"%s\","
      "\"sidecar_open\":%s,"
      "\"warmup_ready\":%s,"
      "\"engine_bytes\":%zu,"
      "\"evaluated_count\":%llu,"
      "\"benign_evaluated_count\":%llu,"
      "\"alert_evaluated_count\":%llu,"
      "\"staging_admitted_count\":%llu,"
      "\"matured_count\":%llu,"
      "\"rollback_count\":%llu,"
      "\"weight_restores\":%llu,\"weight_gaps\":%llu,"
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
      "\"adwin_delta\":%.4f,"
      "\"adwin_threshold\":%.4f,"
      "\"page_hinkley_stat\":%.4f,"
      "\"drift_reason\":\"%s\","
      "\"sidecar_encrypted\":%s,"
      "\"last_event_ns\":%lld,"
      "\"last_checkpoint_ns\":%lld,"
      "\"top_anomalies\":[",
      baseline_state_label(s_rt_stats.state),
      s_rt_cohort,
      s_rt_stats.sidecar_open ? "true" : "false",
      s_rt_stats.warmup_ready ? "true" : "false",
      edr_local_baseline_memory_bytes(),
      (unsigned long long)s_rt_stats.evaluated_count,
      (unsigned long long)s_rt_stats.benign_evaluated_count,
      (unsigned long long)s_rt_stats.alert_evaluated_count,
      (unsigned long long)s_rt_stats.staging_admitted_count,
      (unsigned long long)s_rt_stats.matured_count,
      (unsigned long long)s_rt_stats.rollback_count,
      (unsigned long long)s_rt_stats.weight_restores,
      (unsigned long long)s_rt_stats.weight_gaps,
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
      (double)edr_local_baseline_last_adwin_delta(s_rt_eng),
      (double)edr_local_baseline_adwin_threshold(s_rt_eng),
      (double)edr_local_baseline_last_pht_stat(s_rt_eng),
      edr_local_baseline_last_drift_reason(s_rt_eng),
#ifdef EDR_HAVE_SQLITE
      (s_rt_sc && s_rt_sc->enc_enabled) ? "true" : "false",
#else
      "false",
#endif
      (long long)s_rt_stats.last_event_ns,
      (long long)s_rt_stats.last_checkpoint_ns);
  if (n < 0 || (size_t)n >= out_cap - 4u) {
    RT_UNLOCK();
    return -3;
  }
  size_t pos = (size_t)n;
  /* Copy and sort indices descending by total_score for deterministic Top-K output. */
  uint32_t order[EDR_BASELINE_TOP_ANOMALIES_CAP];
  for (uint32_t i = 0u; i < s_rt_anomaly_used; ++i) order[i] = i;
  for (uint32_t i = 0u; i < s_rt_anomaly_used; ++i) {
    for (uint32_t j = i + 1u; j < s_rt_anomaly_used; ++j) {
      if (s_rt_anomalies[order[j]].total_score > s_rt_anomalies[order[i]].total_score) {
        uint32_t tmp = order[i];
        order[i] = order[j];
        order[j] = tmp;
      }
    }
  }
  for (uint32_t i = 0u; i < s_rt_anomaly_used; ++i) {
    const EdrLocalBaselineAnomaly *it = &s_rt_anomalies[order[i]];
    int m = snprintf(
        out + pos, out_cap - pos,
        "%s{\"event_ns\":%lld,\"event_type\":%u,\"hit_count\":%u,"
        "\"parent\":\"%s\",\"child\":\"%s\","
        "\"total_score\":%.4f,\"hst_score\":%.4f,\"markov_score\":%.4f,\"cms_score\":%.4f,"
        "\"signer_trusted\":%s%s%s%s%s%s%s}",
        i > 0u ? "," : "",
        (long long)it->event_ns,
        (unsigned)it->event_type,
        (unsigned)it->hit_count,
        it->parent_proc,
        it->child_proc,
        (double)it->total_score,
        (double)it->hst_score,
        (double)it->markov_score,
        (double)it->cms_score,
        it->signer_trusted ? "true" : "false",
        it->detail[0] ? ",\"detail\":\"" : "",
        it->detail[0] ? it->detail : "",
        it->detail[0] ? "\"" : "",
        it->actor_signer[0] ? ",\"actor_signer\":\"" : "",
        it->actor_signer[0] ? it->actor_signer : "",
        it->actor_signer[0] ? "\"" : "");
    if (m < 0 || pos + (size_t)m >= out_cap - 3u) {
      break;
    }
    pos += (size_t)m;
  }
  if (pos + 2u >= out_cap) {
    RT_UNLOCK();
    return -3;
  }
  out[pos++] = ']';
  out[pos++] = '}';
  out[pos] = '\0';
  RT_UNLOCK();
  return 0;
}

void edr_local_baseline_runtime_shutdown(void) {
  RT_LOCK();
  if (s_rt_eng && s_rt_sc && s_rt_enabled) {
    int64_t now_ns = baseline_now_ns();
#ifdef EDR_HAVE_SQLITE
    if (s_retry_alert_ns) (void)rollback_weights(now_ns, s_retry_cutoff_ns, 1u);
#endif
    if (edr_baseline_sidecar_save_checkpoint(s_rt_sc, s_rt_cohort, s_rt_eng, now_ns) == 0) {
      s_rt_stats.checkpoint_saves++;
      s_rt_stats.last_checkpoint_ns = now_ns;
      s_rt_dirty = 0;
    }
  }
#ifdef EDR_HAVE_SQLITE
  if (s_rt_sc && s_rt_anomalies_dirty && save_top_anomalies(s_rt_sc, baseline_now_ns()) == 0) {
    s_rt_anomalies_dirty = 0;
  }
#endif
  if (s_rt_sc) {
    edr_baseline_sidecar_close(s_rt_sc);
    s_rt_sc = NULL;
  }
  if (s_rt_eng) {
    edr_local_baseline_destroy(s_rt_eng);
    s_rt_eng = NULL;
  }
  memset(&s_rt_stats, 0, sizeof(s_rt_stats));
  memset(&s_rt_reset_diag, 0, sizeof(s_rt_reset_diag));
  memset(s_rt_anomalies, 0, sizeof(s_rt_anomalies));
  memset(s_signed_changes, 0, sizeof(s_signed_changes));
  s_signed_change_head = 0u;
  s_rt_anomaly_used = 0u;
  s_rt_anomalies_dirty = 0;
  s_rt_dirty = 0;
  s_rt_last_mature_ns = 0;
  s_retry_alert_ns = s_retry_cutoff_ns = 0;
  s_rt_enabled = 1;
  s_rt_staging_full_count = 0u;
  s_rt_staging_hours = 24u;
  s_rt_rollback_hours = 48u;
  s_rt_maintenance_until_ms = 0;
  s_rt_trusted_publishers[0] = '\0';
  snprintf(s_rt_cohort, sizeof(s_rt_cohort), "%s", "default");
  RT_UNLOCK();
}
