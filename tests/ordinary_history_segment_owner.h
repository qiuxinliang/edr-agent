/* Compiled into isolated test fixtures only. The owner still admits rows,
 * assigns host sequence, encrypts fields, commits the evidence anchor and
 * validates every signed page. No alternate production reader or key store. */
#include "ordinary_history_segment_trial.h"
#include "ordinary_history_compact_trial.h"
#include <errno.h>
#include <stdlib.h>
#if !defined(EDR_HAVE_FIELD_AES_GCM) || !defined(SQLITE_HAS_CODEC)
#error "Segment trials require field encryption and SQLCipher"
#endif

/* Compare a full hash with a lossless sparse representation. The record
 * size is fixed within this process. Offsets uniquely identify skipped
 * zero blocks, including a partial last block. No temporary record copy. */
static int trial_sparse_digest(const EdrBehaviorRecord *r, unsigned char *digest, unsigned *n) {
  static const unsigned char zero[256] = {0};
  const unsigned char *bytes = (const unsigned char *)r;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  if (!ctx) return 0;
  int ok = EVP_DigestInit_ex(ctx, EVP_sha256(), NULL);
  for (size_t i = 0; ok && i < sizeof(*r); i += sizeof(zero)) {
    size_t len = sizeof(*r) - i;
    if (len > sizeof(zero)) len = sizeof(zero);
    if (memcmp(bytes + i, zero, len))
      ok = EVP_DigestUpdate(ctx, &i, sizeof(i)) && EVP_DigestUpdate(ctx, bytes + i, len);
  }
  ok = ok && EVP_DigestFinal_ex(ctx, digest, n);
  EVP_MD_CTX_free(ctx);
  return ok;
}

/* Strict experimental upper bound on same-delivery suppression. Only
 * initialized copies in this one writer are comparable. Hash all bytes,
 * including facts beyond the stored preview. Different padding can only
 * cause extra retention. This is never an on-disk identity or wire hash. */
static int trial_script_identity(const EdrBehaviorRecord *r, int protected_event,
                                 unsigned char digest[EDR_SHA256_DIGEST_LEN]) {
  if (!s_ordinary_history.test_replay || protected_event || r->type != EDR_EVENT_SCRIPT_POWERSHELL ||
      !r->priority || r->cert_revoked_ancestor || r->pmfe_snapshot[0] || r->collector_evidence_gate[0] ||
      !r->event_id[0] || r->event_time_ns <= 0 || !r->pid || !r->process_start_key ||
      !r->process_creation_filetime_100ns || strcmp(r->process_generation_source, "process_tree_cache_verified") ||
      strcmp(r->source_completeness, "COMPLETE") || r->source_truncated_fields[0] ||
      r->evidence_revision || r->required_evidence_fields || r->evidence_projection_version ||
      r->operation_evidence[0] || !r->script_snippet[0] || !evidence_field_crypto_enabled()) return 0;
  unsigned n = 0;
  int ok = s_ordinary_history.test_replay == 2 ? trial_sparse_digest(r, digest, &n) :
      EVP_Digest(r, sizeof(*r), digest, &n, EVP_sha256(), NULL);
  if (!ok || n != EDR_SHA256_DIGEST_LEN) {
    set_error("trial script identity failed; retaining delivery");
    return 0;
  }
  return 1;
}

/* Never infer a low signal from missing parser output. */
static int trial_script_may_skip(const EdrBehaviorRecord *r) {
  if (r->detection_context[0]) {
    cJSON *ctx = cJSON_ParseWithOpts(r->detection_context, NULL, 1);
    int ok = cJSON_IsObject(ctx) && !evidence_context_has_priority(ctx) &&
             !evidence_context_has_positive_signal(ctx);
    cJSON_Delete(ctx);
    if (!ok) return 0;
  }
  return !evidence_is_high_signal_record(r, 0);
}

static int trial_derive(const char *purpose, uint8_t result[32]) {
  unsigned length = 0;
  return HMAC(EVP_sha256(), s_field_crypto.key, 32, (const unsigned char *)purpose,
              strlen(purpose), result, &length) && length == 32;
}

static int trial_key_index(sqlite3 *db, int writable) {
  char path[sizeof(s_status.path) + 5];
  snprintf(path, sizeof(path), "%s.key", s_status.path);
  /* Only a new private writer may initialize a field key. */
  if (!evidence_field_crypto_enabled() ||
      ((!writable || path_size_bytes(s_ordinary_history.path)) && access(path, R_OK)) ||
      evidence_field_crypto_ensure_key_locked() != 1) return 0;
  uint8_t key[32];
  /* A separate SQLCipher key domain rejects a mismatched layout before
   * either reader or writer can interpret a single legacy field. */
  if (s_preview.level < 0 ||
      !trial_derive(s_preview.level ? "edr.history.trial.d05.v1/index" :
                                      "edr.history.trial.v1/index", key)) return 0;
  char raw[68] = "x'";
  hex_encode_bytes(key, sizeof(key), raw + 2);
  raw[66] = '\'';
  raw[67] = 0;
  int ok = sqlite3_key(db, raw, 67) == SQLITE_OK;
  OPENSSL_cleanse(raw, sizeof(raw));
  OPENSSL_cleanse(key, sizeof(key));
  sqlite3_stmt *st = NULL;
  ok = ok && sqlite3_prepare_v2(db, "PRAGMA cipher_version", -1, &st, NULL) == SQLITE_OK &&
       sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) > 0;
  return sqlite3_finalize(st) == SQLITE_OK && ok;
}

static int trial_direct(void) {
  const char *value = getenv("EDR_TEST_HISTORY_COMPACT");
  return value && !strcmp(value, "direct");
}

static int trial_compact(void) {
  const char *value = getenv("EDR_TEST_HISTORY_COMPACT");
  return value && (!strcmp(value, "1") || !strcmp(value, "direct"));
}

/* HCB1 marks this private layout, including after the last row expires.
 * An unmarked reader must never create or guess a layout. */
static int trial_layout(sqlite3 *db) {
  sqlite3_stmt *st = NULL;
  int id = -1;
  if (sqlite3_prepare_v2(db, "PRAGMA main.application_id", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER)
    id = sqlite3_column_int(st, 0);
  return sqlite3_finalize(st) == SQLITE_OK ? id : -1;
}

static int trial_no_segments(sqlite3 *db) {
  char path[PATH_MAX];
  struct stat info;
  if (!hs_path(path, s_ordinary_history.path) || lstat(path, &info) == 0 || errno != ENOENT)
    return 0;
  sqlite3_stmt *st = NULL;
  int clear = sqlite3_prepare_v2(db, "SELECT 1 FROM main.sqlite_master "
      "WHERE name='history_segment_state' COLLATE NOCASE", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE;
  return sqlite3_finalize(st) == SQLITE_OK && clear;
}

static int trial_compact_attach(sqlite3 *db, int writable, int layout) {
  if (layout == 0x48434231) return trial_no_segments(db);
  if (layout || !writable ||
      sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return 0;
  sqlite3_stmt *st = NULL;
  int empty = trial_layout(db) == 0 && trial_no_segments(db) && sqlite3_prepare_v2(db,
      "SELECT 1 FROM main.ordinary_events UNION ALL SELECT 1 FROM main.sqlite_sequence "
      "WHERE name='ordinary_events' LIMIT 1", -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE;
  if (sqlite3_finalize(st) == SQLITE_OK && empty && sqlite3_exec(db,
      "PRAGMA main.application_id=0x48434231; COMMIT", NULL, NULL, NULL) == SQLITE_OK)
    return trial_layout(db) == 0x48434231;
  sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
  return 0;
}

static int trial_segment_key(uint8_t key[32]) {
  return trial_derive(s_preview.level ? "edr.history.trial.d05.v1/segment" :
                                       "edr.history.trial.v1/segment", key);
}

static int trial_attach_segments(sqlite3 *db, int writable) {
  sqlite3_stmt *st = NULL;
  int wal = sqlite3_prepare_v2(db, "PRAGMA journal_mode", -1, &st, NULL) == SQLITE_OK &&
            sqlite3_step(st) == SQLITE_ROW && sqlite3_column_text(st, 0) &&
            !strcmp((const char *)sqlite3_column_text(st, 0), "wal");
  if (sqlite3_finalize(st) != SQLITE_OK || !wal) return 0;
  int layout = trial_layout(db);
  if (trial_compact()) return trial_compact_attach(db, writable, layout);
  if (layout != 0) return 0;
  uint8_t key[32];
  int ok = trial_segment_key(key) &&
           !history_segment_register(db, s_ordinary_history.path, key, writable);
  OPENSSL_cleanse(key, sizeof(key));
  return ok;
}

/* The locator and tail must become durable in the same owner transaction.
 * A failed insert can leave an unreachable frame, never a published tail. */
static int trial_finish_segment(int inserted) {
  sqlite3 *db = s_ordinary_history.db;
  if (inserted && sqlite3_exec(db, "RELEASE history_frame", NULL, NULL, NULL) == SQLITE_OK) return 1;
  set_error("trial history frame or index insert failed");
  if (sqlite3_get_autocommit(db) ||
      sqlite3_exec(db, "ROLLBACK TO history_frame; RELEASE history_frame", NULL, NULL, NULL) != SQLITE_OK) {
    if (!sqlite3_get_autocommit(db) && sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK) {
      sqlite3_close_v2(db);
      s_ordinary_history.db = NULL;
      s_status.ordinary_history_open = 0;
    }
    ordinary_history_reset_tx_locked();
  }
  return 0;
}

static int trial_stage_segment(sqlite3_stmt *ins, uint64_t seq, const char *source, const char *encrypted) {
  sqlite3 *db = s_ordinary_history.db;
  if (!s_ordinary_history.in_tx || sqlite3_get_autocommit(db) ||
      sqlite3_exec(db, "SAVEPOINT history_frame", NULL, NULL, NULL) != SQLITE_OK) {
    set_error("trial history requires a write transaction");
    return 0;
  }
  if (trial_compact())
    return trial_compact_bind(ins, 17, encrypted) || trial_finish_segment(0);
  char locator[128];
  uint8_t key[32];
  int ok = trial_segment_key(key) &&
           !history_segment_append(db, s_ordinary_history.path, key, seq, source, encrypted, locator, sizeof(locator)) &&
           sqlite3_bind_text(ins, 17, locator, -1, SQLITE_TRANSIENT) == SQLITE_OK;
  OPENSSL_cleanse(key, sizeof(key));
  return ok || trial_finish_segment(0);
}

/* Both generation and host readers reach this point only after the original
 * WHERE clause selected a row. The page loop still visits the unseen tail. */
static int trial_read_segment(sqlite3 *db, sqlite3_stmt *row, char out[HS_MAX_TEXT + 1]) {
  if (trial_compact()) return trial_compact_read(row, 8, out);
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(db, "SELECT history_segment_read(?1,?2,?3)", -1, &st, NULL) == SQLITE_OK &&
           sqlite3_bind_value(st, 1, sqlite3_column_value(row, 8)) == SQLITE_OK &&
           sqlite3_bind_value(st, 2, sqlite3_column_value(row, 0)) == SQLITE_OK &&
           sqlite3_bind_value(st, 3, sqlite3_column_value(row, 2)) == SQLITE_OK &&
           sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_TEXT;
  if (ok) {
    const unsigned char *text = sqlite3_column_text(st, 0);
    int n = sqlite3_column_bytes(st, 0);
    ok = text && n > 0 && n <= HS_MAX_TEXT && !memchr(text, 0, (size_t)n);
    if (ok) memcpy(out, text, (size_t)n + 1);
  }
  return sqlite3_finalize(st) == SQLITE_OK && ok;
}
