/* WP10 + WP11: At-rest AES-256-GCM sensitive field encryption for ordinary
 * history and rolling SHA-256 monotonic anti-rollback anchor (evidence_anchor).
 * Included inside local_evidence_cache.c under EDR_HAVE_SQLITE. */

#if defined(EDR_HAVE_OPENSSL_FL) || defined(EDR_HAVE_OPENSSL_HTTP)
#include <openssl/evp.h>
#include "history_probe_file.h"
#include <openssl/rand.h>
#define EDR_HAVE_FIELD_AES_GCM 1
#endif
#if !defined(_WIN32)
#include <fcntl.h>
#include <sys/stat.h>
#endif

static struct {
  int key_state; /* 0=uninit, 1=ready, -1=error */
  uint8_t key[32];
  uint64_t integrity_failures;
  uint64_t encrypt_truncations;
} s_field_crypto;

/* After a failed compare-and-set, do not publish a stale cached head as
 * available or attach pending records to a different predecessor. */
static int s_anchor_recheck;

static void evidence_crypto_anchor_close_locked(void) {
  memset(s_field_crypto.key, 0, sizeof(s_field_crypto.key));
  s_field_crypto.key_state = 0;
  s_field_crypto.integrity_failures = 0u;
  s_field_crypto.encrypt_truncations = 0u;
  memset(&s_evidence_anchor, 0, sizeof(s_evidence_anchor));
  memset(&s_unpublished_anchor, 0, sizeof(s_unpublished_anchor));
  s_anchor_recheck = 0;
}

#if defined(EDR_HAVE_FIELD_AES_GCM)
static int hex_nibble_val(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
  if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
  return -1;
}

static int hex_decode_bytes(const char *hex, size_t hex_len, uint8_t *out, size_t out_cap) {
  if (!hex || (hex_len & 1u) != 0u || (hex_len / 2u) > out_cap) return -1;
  for (size_t i = 0; i < hex_len / 2u; ++i) {
    int hi = hex_nibble_val(hex[i * 2u]);
    int lo = hex_nibble_val(hex[i * 2u + 1u]);
    if (hi < 0 || lo < 0) return -1;
    out[i] = (uint8_t)((hi << 4) | lo);
  }
  return (int)(hex_len / 2u);
}
#endif

static void hex_encode_bytes(const uint8_t *in, size_t len, char *out) {
  static const char kHex[] = "0123456789abcdef";
  for (size_t i = 0; i < len; ++i) {
    out[i * 2u] = kHex[(in[i] >> 4) & 0x0f];
    out[i * 2u + 1u] = kHex[in[i] & 0x0f];
  }
  out[len * 2u] = '\0';
}

static int evidence_field_crypto_enabled(void) {
  const char *hex = getenv("EDR_EVIDENCE_FIELD_KEY_HEX");
  return cache_opt_bool("EDR_EVIDENCE_FIELD_ENCRYPT",
                        s_storage_opts.evidence_field_encrypt,
                        s_storage_opts.evidence_field_encrypt_configured, 0) ||
         (hex && hex[0] != '\0');
}

#if defined(EDR_HAVE_FIELD_AES_GCM)
/* A missing file is not permission to rotate the key of existing protected
 * scripts. No key creation on a read, failed open, or ambiguous inventory. */
static int evidence_field_table_empty(const char *table, const char *probe) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(s_db, "SELECT type='table' FROM main.sqlite_master WHERE name=? COLLATE NOCASE",
                              -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 1, table, -1, SQLITE_STATIC);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  if (rc == SQLITE_ROW && sqlite3_column_int(st, 0) != 1) rc = SQLITE_ERROR;
  sqlite3_finalize(st);
  if (rc != SQLITE_ROW) return rc == SQLITE_DONE;
  st = NULL;
  rc = sqlite3_prepare_v2(s_db, probe, -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  sqlite3_finalize(st);
  return rc == SQLITE_DONE;
}

static int evidence_field_inventory_timeout(void *p) {
  return evidence_cache_clock_ns() >= *(uint64_t *)p;
}

/* A plain ordinary-history database can predate field encryption. Distinguish
 * first provisioning from lost ciphertext. Only inspect a closed, recognizable
 * schema with no detached/recovery content and a bounded read-only scan. */
static int evidence_history_key_can_create(void) {
  char path[sizeof(s_status.path) + 40];
  const char *suffix[] = {".segments", "-wal", "-journal"};
  for (unsigned i = 0; i < sizeof(suffix)/sizeof(*suffix); ++i) {
    snprintf(path, sizeof(path), "%s.ordinary-history%s", s_status.path, suffix[i]);
    int found = history_probe_file(path, NULL, 0);
    if (found < 0 || (found && (i == 0 || path_size_bytes(path)))) return 0;
  }
  snprintf(path, sizeof(path), "%s.ordinary-history", s_status.path);
  unsigned char header[100];
  int found = history_probe_file(path, header, sizeof(header));
  if (!found) return 1;
  if (found < 0 || memcmp(header, "SQLite format 3", 16) || !memcmp(header+68, "EDH1", 4)) return 0;
  uint64_t until = evidence_cache_clock_ns() + 200000000u;
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK;
  if (ok) {
    sqlite3_progress_handler(db, 500, evidence_field_inventory_timeout, &until);
    const char *sql = "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='ordinary_events')"
        " AND NOT EXISTS(SELECT 1 FROM ordinary_events WHERE typeof(cmdline)<>'text' OR "
        "typeof(reg_key)<>'text' OR typeof(task_path)<>'text' OR cmdline GLOB 'enc:*' "
        "OR reg_key GLOB 'enc:*' OR task_path GLOB 'enc:*')";
    ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
         sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1;
  }
  int finalized = sqlite3_finalize(st);
  return sqlite3_close(db) == SQLITE_OK && finalized == SQLITE_OK && ok;
}

static int evidence_field_key_can_create(int allow_create) {
  if (!allow_create || errno != ENOENT || !s_db || !evidence_history_key_can_create()) return 0;
  /* An interrupted recovery may have removed the last reference but left
   * a protected object. Never replace its key, even when CAS writes are off. */
  return evidence_field_table_empty("p0_pending_owner_v1", "SELECT 1 FROM main.p0_pending_owner_v1 LIMIT 1") &&
         evidence_field_table_empty("p0_script_evidence", "SELECT 1 FROM main.p0_script_evidence LIMIT 1") &&
         evidence_field_table_empty("p0_script_cas", "SELECT 1 FROM main.p0_script_cas LIMIT 1");
}

static int evidence_field_crypto_load_key_locked(int allow_create) {
  if (s_field_crypto.key_state != 0) return s_field_crypto.key_state;
  const char *hex = getenv("EDR_EVIDENCE_FIELD_KEY_HEX");
  if (hex && hex[0] != '\0') {
    if (strlen(hex) != 64u || hex_decode_bytes(hex, 64u, s_field_crypto.key, 32u) != 32) {
      s_field_crypto.key_state = -1;
      return -1;
    }
    s_field_crypto.key_state = 1;
    return 1;
  }
  if (!s_status.path[0]) {
    s_field_crypto.key_state = -1;
    return -1;
  }
#if defined(_WIN32)
  char key_path[sizeof(s_status.path) + 16];
  snprintf(key_path, sizeof(key_path), "%s.key.dpapi", s_status.path);
  FILE *rf = fopen(key_path, "rb");
  if (rf) {
    uint8_t blob[4096];
    size_t n = fread(blob, 1, sizeof(blob), rf);
    if (ferror(rf) || !feof(rf)) n = 0;
    if (fclose(rf)) n = 0;
    DATA_BLOB in_blob = {(DWORD)n, blob};
    DATA_BLOB out_blob = {0, NULL};
    if (n > 0u && CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, 0, &out_blob)) {
      if (out_blob.cbData == 32u) {
        memcpy(s_field_crypto.key, out_blob.pbData, 32u);
        SecureZeroMemory(out_blob.pbData, out_blob.cbData);
        LocalFree(out_blob.pbData);
        s_field_crypto.key_state = 1;
        return 1;
      }
      SecureZeroMemory(out_blob.pbData, out_blob.cbData);
      LocalFree(out_blob.pbData);
    }
    s_field_crypto.key_state = -1;
    return -1;
  }
  if (evidence_field_key_can_create(allow_create) && RAND_bytes(s_field_crypto.key, 32) == 1) {
    DATA_BLOB in_blob = {32u, s_field_crypto.key};
    DATA_BLOB out_blob = {0, NULL};
    if (CryptProtectData(&in_blob, L"edr-evidence-field-key", NULL, NULL, NULL,
                         CRYPTPROTECT_LOCAL_MACHINE, &out_blob)) {
      HANDLE file = CreateFileA(key_path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
      int saved = 0;
      if (file != INVALID_HANDLE_VALUE) {
        DWORD written = 0;
        saved = WriteFile(file, out_blob.pbData, out_blob.cbData, &written, NULL) &&
                written == out_blob.cbData && FlushFileBuffers(file);
        if (!CloseHandle(file)) saved = 0;
      }
      LocalFree(out_blob.pbData);
      if (saved) return s_field_crypto.key_state = 1;
    }
  }
#else
  char key_path[sizeof(s_status.path) + 16];
  snprintf(key_path, sizeof(key_path), "%s.key", s_status.path);
  FILE *rf = fopen(key_path, "rb");
  if (rf) {
    char buf[80] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1u, rf);
    if (ferror(rf) || !feof(rf)) n = 0;
    if (fclose(rf)) n = 0;
    while (n > 0u && (buf[n - 1u] == '\n' || buf[n - 1u] == '\r' || buf[n - 1u] == ' ')) {
      buf[--n] = '\0';
    }
    if (n == 64u && hex_decode_bytes(buf, 64u, s_field_crypto.key, 32u) == 32) {
      s_field_crypto.key_state = 1;
      return 1;
    }
    s_field_crypto.key_state = -1;
    return -1;
  }
  if (evidence_field_key_can_create(allow_create) && RAND_bytes(s_field_crypto.key, 32) == 1) {
    int fd = open(key_path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    if (fd >= 0) {
      char khex[65];
      hex_encode_bytes(s_field_crypto.key, 32u, khex);
      khex[64] = '\n';
      int saved = write(fd, khex, sizeof(khex)) == (ssize_t)sizeof(khex) && fsync(fd) == 0;
      OPENSSL_cleanse(khex, sizeof(khex));
      if (close(fd)) saved = 0;
      if (saved) return s_field_crypto.key_state = 1;
    }
  }
#endif
  OPENSSL_cleanse(s_field_crypto.key, sizeof(s_field_crypto.key));
  set_error("evidence field key unavailable; existing ciphertext preserved");
  s_field_crypto.key_state = -1;
  return -1;
}

static int evidence_field_crypto_ensure_key_locked(void) {
  return evidence_field_crypto_load_key_locked(1);
}
#endif

/* Only move an existing byte cut on well-formed input. Do not repair
 * malformed source bytes or reinterpret authenticated historical fields. */
static size_t evidence_field_prefix(const char *text, size_t len, size_t limit) {
  if (len <= limit) return len;
  if (edr_utf8_text_valid(text, len)) {
    while (limit && ((unsigned char)text[limit] & 0xc0u) == 0x80u) --limit;
  }
  return limit;
}

static void evidence_field_copy_text(char *out, size_t cap, const char *text) {
  size_t len = evidence_field_prefix(text, strlen(text), cap - 1u);
  memcpy(out, text, len);
  out[len] = '\0';
}

#ifdef EDR_TEST_HISTORY_SEGMENTS
#include "../../tests/ordinary_history_preview_trial.h"
/* Only the private trial may seal an absent preview or request the binary
 * result. The nonce, field AAD, key, length bound and GCM tag are shared. */
static int trial_field_encrypt_locked(const char *field_name, uint64_t host_seq,
                                      const char *tenant_id, const char *endpoint_id,
                                      const char *plaintext, char *out, size_t cap,
                                      int seal_empty, int *packed_bytes) {
  if (packed_bytes) *packed_bytes = 0;
#else
static int evidence_field_encrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *plaintext, char *out, size_t cap) {
#endif
  if (!out || cap == 0u) return -1;
  out[0] = '\0';
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if ((seal_empty || packed_bytes) && (!plaintext || !evidence_field_crypto_enabled())) return -1;
  if (!seal_empty && (!plaintext || !plaintext[0])) return 0;
#else
  if (!plaintext || !plaintext[0]) return 0;
#endif
  if (!evidence_field_crypto_enabled()) {
    evidence_field_copy_text(out, cap, plaintext);
    return 0;
  }
#if !defined(EDR_HAVE_FIELD_AES_GCM)
  (void)field_name;
  (void)host_seq;
  (void)tenant_id;
  (void)endpoint_id;
  return -1;
#else
  if (evidence_field_crypto_ensure_key_locked() != 1) return -1;
  size_t pt_len = strlen(plaintext);
  if (pt_len > 2048u) {
    pt_len = evidence_field_prefix(plaintext, pt_len, 2048u);
    s_field_crypto.encrypt_truncations++;
  }
  uint8_t iv[12], tag[16], ct[2048];
  if (RAND_bytes(iv, sizeof(iv)) != 1) return -1;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (seal_empty && s_preview.level) field_name = "cmdline.preview.zstd.v1";
#endif
  char aad[256];
  int aad_len = snprintf(aad, sizeof(aad), "edr.oh.v1|%s|%s|%llu|%s",
                         tenant_id ? tenant_id : "", endpoint_id ? endpoint_id : "",
                         (unsigned long long)host_seq, field_name ? field_name : "");
  if (aad_len <= 0 || (size_t)aad_len >= sizeof(aad)) return -1;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return -1;
#ifdef EDR_TEST_HISTORY_SEGMENTS
  uint8_t preview[HP_HEADER + ZSTD_COMPRESSBOUND(HP_LIMIT)];
  if (seal_empty && !trial_preview_encode(&plaintext, &pt_len, preview)) {
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(preview, sizeof(preview));
    set_error("trial preview encode failed");
    return -1;
  }
#endif
  int len = 0, ct_len = 0, ok = 1;
  if (EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), NULL) != 1 ||
      EVP_EncryptInit_ex(ctx, NULL, NULL, s_field_crypto.key, iv) != 1 ||
      EVP_EncryptUpdate(ctx, NULL, &len, (const uint8_t *)aad, aad_len) != 1 ||
      EVP_EncryptUpdate(ctx, ct, &len, (const uint8_t *)plaintext, (int)pt_len) != 1) {
    ok = 0;
  } else {
    ct_len = len;
    if (EVP_EncryptFinal_ex(ctx, ct + ct_len, &len) != 1) {
      ok = 0;
    } else {
      ct_len += len;
      if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, sizeof(tag), tag) != 1) ok = 0;
    }
  }
  EVP_CIPHER_CTX_free(ctx);
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (seal_empty && s_preview.level) OPENSSL_cleanse(preview, sizeof(preview));
#endif
  if (!ok) return -1;

#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (packed_bytes) {
    if ((size_t)ct_len != pt_len || sizeof(iv) + pt_len + sizeof(tag) > cap) return -1;
    memcpy(out, iv, sizeof(iv));
    memcpy(out + sizeof(iv), ct, pt_len);
    memcpy(out + sizeof(iv) + pt_len, tag, sizeof(tag));
    *packed_bytes = (int)(sizeof(iv) + pt_len + sizeof(tag));
    return 0;
  }
#endif
  size_t needed = 7u + 24u + 1u + (size_t)ct_len * 2u + 1u + 32u + 1u;
  if (needed > cap) return -1;
  memcpy(out, "enc:v1:", 7u);
  hex_encode_bytes(iv, sizeof(iv), out + 7u);
  out[31] = ':';
  hex_encode_bytes(ct, (size_t)ct_len, out + 32u);
  out[32u + (size_t)ct_len * 2u] = ':';
  hex_encode_bytes(tag, sizeof(tag), out + 33u + (size_t)ct_len * 2u);
  return 0;
#endif
}

#ifdef EDR_TEST_HISTORY_SEGMENTS
static int evidence_field_encrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *plaintext, char *out, size_t cap) {
  return trial_field_encrypt_locked(field_name, host_seq, tenant_id, endpoint_id, plaintext, out, cap, 0, NULL);
}

static int trial_field_decrypt_locked(const char *field_name, uint64_t host_seq,
                                      const char *tenant_id, const char *endpoint_id,
                                      const char *stored, char *out, size_t cap, int sealed_empty);
static int evidence_field_decrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *stored, char *out, size_t cap) {
  return trial_field_decrypt_locked(field_name, host_seq, tenant_id, endpoint_id, stored, out, cap, 0);
}

static int trial_field_decrypt_locked(const char *field_name, uint64_t host_seq,
                                      const char *tenant_id, const char *endpoint_id,
                                      const char *stored, char *out, size_t cap, int sealed_empty) {
  if (sealed_empty && (!stored || strncmp(stored, "enc:v1:", 7u))) return -1;
#else
static int evidence_field_decrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *stored, char *out, size_t cap) {
#endif
  if (!out || cap == 0u) return -1;
  out[0] = '\0';
  if (!stored || !stored[0]) return 0;
  if (strncmp(stored, "enc:v1:", 7u) != 0) {
    evidence_field_copy_text(out, cap, stored);
    return 0;
  }
#if !defined(EDR_HAVE_FIELD_AES_GCM)
  (void)field_name;
  (void)host_seq;
  (void)tenant_id;
  (void)endpoint_id;
  s_field_crypto.integrity_failures++;
  snprintf(out, cap, "[ENCRYPTED_CRYPTO_UNAVAILABLE]");
  return -1;
#else
  const char *iv_hex = stored + 7u;
  const char *c1 = strchr(iv_hex, ':');
  if (!c1 || (size_t)(c1 - iv_hex) != 24u) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  const char *ct_hex = c1 + 1u;
  const char *c2 = strchr(ct_hex, ':');
  if (!c2 || strlen(c2 + 1u) != 32u) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  size_t ct_hex_len = (size_t)(c2 - ct_hex);
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if ((!sealed_empty && ct_hex_len == 0u) || (ct_hex_len & 1u) != 0u || ct_hex_len / 2u > 2048u) {
#else
  if (ct_hex_len == 0u || (ct_hex_len & 1u) != 0u || ct_hex_len / 2u > 2048u) {
#endif
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  uint8_t iv[12], tag[16], ct[2048], pt[2049];
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (sealed_empty && s_preview.level) field_name = "cmdline.preview.zstd.v1";
#endif
  if (hex_decode_bytes(iv_hex, 24u, iv, sizeof(iv)) != 12 ||
      hex_decode_bytes(ct_hex, ct_hex_len, ct, sizeof(ct)) != (int)(ct_hex_len / 2u) ||
      hex_decode_bytes(c2 + 1u, 32u, tag, sizeof(tag)) != 16 ||
      evidence_field_crypto_ensure_key_locked() != 1) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  char aad[256];
  int aad_len = snprintf(aad, sizeof(aad), "edr.oh.v1|%s|%s|%llu|%s",
                         tenant_id ? tenant_id : "", endpoint_id ? endpoint_id : "",
                         (unsigned long long)host_seq, field_name ? field_name : "");
  if (aad_len <= 0 || (size_t)aad_len >= sizeof(aad)) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return -1;
  int len = 0, pt_len = 0, ok = 1;
  if (EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), NULL) != 1 ||
      EVP_DecryptInit_ex(ctx, NULL, NULL, s_field_crypto.key, iv) != 1 ||
      EVP_DecryptUpdate(ctx, NULL, &len, (const uint8_t *)aad, aad_len) != 1 ||
      EVP_DecryptUpdate(ctx, pt, &len, ct, (int)(ct_hex_len / 2u)) != 1) {
    ok = 0;
  } else {
    pt_len = len;
    if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, sizeof(tag), tag) != 1 ||
        EVP_DecryptFinal_ex(ctx, pt + pt_len, &len) != 1) {
      ok = 0;
    } else {
      pt_len += len;
    }
  }
  EVP_CIPHER_CTX_free(ctx);
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (sealed_empty) {
    ok = ok && trial_preview_decode(pt, (size_t)pt_len, out, cap);
    OPENSSL_cleanse(pt, sizeof(pt));
    if (ok) return 0;
    OPENSSL_cleanse(out, cap);
    s_field_crypto.integrity_failures++;
    set_error("trial preview authentication or decoding failed");
    return -1;
  }
#endif
  if (!ok) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  pt[pt_len] = '\0';
  snprintf(out, cap, "%s", (const char *)pt);
  return 0;
#endif
}

static int evidence_anchor_ensure_loaded_locked(sqlite3 *db) {
  if (s_evidence_anchor.loaded && !s_anchor_recheck) return 0;
  sqlite3_stmt *st = NULL;
  EvidenceAnchor head = {0};
  int rc = sqlite3_prepare_v2(db,
      "SELECT agent_epoch,committed_seq,chain_sha256 FROM evidence_anchor WHERE id=1;",
      -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) {
    const unsigned char *hash = sqlite3_column_type(st, 2) == SQLITE_TEXT ?
        sqlite3_column_text(st, 2) : NULL;
    if (sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_int64(st, 0) < 0 ||
        sqlite3_column_type(st, 1) != SQLITE_INTEGER || sqlite3_column_int64(st, 1) <= 0 ||
        !hash || sqlite3_column_bytes(st, 2) != 64 ||
        strspn((const char *)hash, "0123456789abcdef") != 64) {
      rc = SQLITE_CORRUPT;
    } else {
      head.agent_epoch = (uint64_t)sqlite3_column_int64(st, 0);
      head.committed_seq = (uint64_t)sqlite3_column_int64(st, 1);
      memcpy(head.chain_sha256, hash, 64);
      rc = sqlite3_step(st);
    }
  } else if (rc == SQLITE_DONE) {
    memset(head.chain_sha256, '0', 64u);
  }
  sqlite3_finalize(st);
  if (rc != SQLITE_DONE) {
    set_error("evidence anchor read failed or invalid");
    return -1;
  }
  if (s_evidence_anchor.loaded &&
      (head.agent_epoch != s_evidence_anchor.agent_epoch ||
       head.committed_seq != s_evidence_anchor.committed_seq ||
       strcmp(head.chain_sha256, s_evidence_anchor.chain_sha256))) {
    set_error("evidence anchor predecessor changed; reopen required");
    return -1;
  }
  s_anchor_recheck = 0;
  head.loaded = 1;
  s_evidence_anchor = head;
  return 0;
}

static void evidence_anchor_compute_step(const char prev_hash[65], uint64_t epoch,
                                         uint64_t next_seq, const char *event_id,
                                         char out_hash[65]) {
  char preimage[320];
  int plen = snprintf(preimage, sizeof(preimage), "%s:%llu:%llu:%s",
                      prev_hash, (unsigned long long)epoch,
                      (unsigned long long)next_seq, event_id ? event_id : "");
  if (plen > 0) {
    EdrSha256Ctx ctx;
    uint8_t digest[32];
    edr_sha256_init(&ctx);
    edr_sha256_update(&ctx, (const uint8_t *)preimage, (size_t)plen);
    edr_sha256_final(&ctx, digest);
    hex_encode_bytes(digest, sizeof(digest), out_hash);
  }
}

/* Guard the expected predecessor. Missing, changed or malformed rows may
 * never be replaced with a freshly initialized chain. */
static int evidence_anchor_store_locked(sqlite3 *db, const EvidenceAnchor *next) {
  const EvidenceAnchor *old = &s_evidence_anchor;
  if (!old->loaded || next->agent_epoch > INT64_MAX || next->agent_epoch < old->agent_epoch ||
      next->committed_seq > INT64_MAX || next->committed_seq <= old->committed_seq) {
    set_error("evidence anchor invalid advance");
    return -1;
  }
  sqlite3_stmt *st = NULL;
  const char *sql = old->committed_seq ?
      "UPDATE evidence_anchor SET agent_epoch=?1,committed_seq=?2,chain_sha256=?3 "
      "WHERE id=1 AND agent_epoch=?4 AND committed_seq=?5 AND chain_sha256=?6;" :
      "INSERT INTO evidence_anchor(id,agent_epoch,committed_seq,chain_sha256) VALUES(1,?1,?2,?3);";
  int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 1, (sqlite3_int64)next->agent_epoch);
  if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 2, (sqlite3_int64)next->committed_seq);
  if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 3, next->chain_sha256, -1, SQLITE_STATIC);
  if (old->committed_seq) {
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 4, (sqlite3_int64)old->agent_epoch);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 5, (sqlite3_int64)old->committed_seq);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 6, old->chain_sha256, -1, SQLITE_STATIC);
  }
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  int changed = sqlite3_changes(db);
  sqlite3_finalize(st);
  if (rc != SQLITE_DONE || changed != 1) {
    s_anchor_recheck = 1;
    char error[sizeof(s_status.last_error)];
    snprintf(error, sizeof(error), "evidence anchor write failed: sqlite=%d changed=%d", rc, changed);
    set_error(error);
    return -1;
  }
  return 0;
}

static int evidence_anchor_flush_locked(sqlite3 *db) {
  if (!s_unpublished_anchor.loaded) return 0;
  if (!db || !sqlite3_get_autocommit(db) ||
      evidence_anchor_ensure_loaded_locked(db) != 0 ||
      evidence_anchor_store_locked(db, &s_unpublished_anchor) != 0) return -1;
  s_evidence_anchor = s_unpublished_anchor;
  s_unpublished_anchor.loaded = 0;
  return 0;
}

static int evidence_anchor_stage_locked(sqlite3 *db, uint64_t epoch,
                                        const char *event_id, EvidenceAnchor *next) {
  if (evidence_anchor_ensure_loaded_locked(db) != 0) return -1;
  *next = s_unpublished_anchor.loaded ? s_unpublished_anchor : s_evidence_anchor;
  if (epoch > next->agent_epoch) next->agent_epoch = epoch;
  ++next->committed_seq;
  evidence_anchor_compute_step(next->chain_sha256, next->agent_epoch,
                               next->committed_seq, event_id, next->chain_sha256);
  return evidence_anchor_store_locked(db, next);
}
