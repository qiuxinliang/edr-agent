/* WP10 + WP11: At-rest AES-256-GCM sensitive field encryption for ordinary
 * history and rolling SHA-256 monotonic anti-rollback anchor (evidence_anchor).
 * Included inside local_evidence_cache.c under EDR_HAVE_SQLITE. */

#if defined(EDR_HAVE_OPENSSL_FL) || defined(EDR_HAVE_OPENSSL_HTTP)
#include <openssl/evp.h>
#include <openssl/rand.h>
#define EDR_HAVE_FIELD_AES_GCM 1
#endif
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static struct {
  int key_state; /* 0=uninit, 1=ready, -1=error */
  uint8_t key[32];
  uint64_t integrity_failures;
  uint64_t encrypt_truncations;
} s_field_crypto;

static struct {
  int loaded;
  uint64_t agent_epoch;
  uint64_t committed_seq;
  char chain_sha256[65];
} s_evidence_anchor;

static void evidence_crypto_anchor_close_locked(void) {
  memset(s_field_crypto.key, 0, sizeof(s_field_crypto.key));
  s_field_crypto.key_state = 0;
  s_field_crypto.integrity_failures = 0u;
  s_field_crypto.encrypt_truncations = 0u;
  memset(&s_evidence_anchor, 0, sizeof(s_evidence_anchor));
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
  const char *enc = getenv("EDR_EVIDENCE_FIELD_ENCRYPT");
  const char *hex = getenv("EDR_EVIDENCE_FIELD_KEY_HEX");
  return (enc && strcmp(enc, "1") == 0) || (hex && hex[0] != '\0');
}

#if defined(EDR_HAVE_FIELD_AES_GCM)
static int evidence_field_crypto_ensure_key_locked(void) {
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
    fclose(rf);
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
#if defined(EDR_HAVE_FIELD_AES_GCM)
  if (RAND_bytes(s_field_crypto.key, 32) == 1) {
    DATA_BLOB in_blob = {32u, s_field_crypto.key};
    DATA_BLOB out_blob = {0, NULL};
    if (CryptProtectData(&in_blob, L"edr-evidence-field-key", NULL, NULL, NULL,
                         CRYPTPROTECT_LOCAL_MACHINE, &out_blob)) {
      FILE *wf = fopen(key_path, "wb");
      if (wf) {
        (void)fwrite(out_blob.pbData, 1, out_blob.cbData, wf);
        fclose(wf);
      }
      LocalFree(out_blob.pbData);
      s_field_crypto.key_state = 1;
      return 1;
    }
  }
#endif
  s_field_crypto.key_state = -1;
  return -1;
#else
  char key_path[sizeof(s_status.path) + 16];
  snprintf(key_path, sizeof(key_path), "%s.key", s_status.path);
  FILE *rf = fopen(key_path, "rb");
  if (rf) {
    char buf[80] = {0};
    size_t n = fread(buf, 1, sizeof(buf) - 1u, rf);
    fclose(rf);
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
#if defined(EDR_HAVE_FIELD_AES_GCM)
  if (RAND_bytes(s_field_crypto.key, 32) == 1) {
    FILE *wf = fopen(key_path, "wb");
    if (wf) {
      char khex[65];
      hex_encode_bytes(s_field_crypto.key, 32u, khex);
      fprintf(wf, "%s\n", khex);
      fclose(wf);
      (void)chmod(key_path, 0600);
      s_field_crypto.key_state = 1;
      return 1;
    }
  }
#endif
  s_field_crypto.key_state = -1;
  return -1;
#endif
}
#endif

static int evidence_field_encrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *plaintext, char *out, size_t cap) {
  if (!out || cap == 0u) return -1;
  out[0] = '\0';
  if (!plaintext || !plaintext[0]) return 0;
  if (!evidence_field_crypto_enabled()) {
    snprintf(out, cap, "%s", plaintext);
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
    pt_len = 2048u;
    s_field_crypto.encrypt_truncations++;
  }
  uint8_t iv[12], tag[16], ct[2048];
  if (RAND_bytes(iv, sizeof(iv)) != 1) return -1;
  char aad[256];
  int aad_len = snprintf(aad, sizeof(aad), "edr.oh.v1|%s|%s|%llu|%s",
                         tenant_id ? tenant_id : "", endpoint_id ? endpoint_id : "",
                         (unsigned long long)host_seq, field_name ? field_name : "");
  if (aad_len <= 0 || (size_t)aad_len >= sizeof(aad)) return -1;

  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return -1;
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
  if (!ok) return -1;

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

static int evidence_field_decrypt_locked(const char *field_name, uint64_t host_seq,
                                         const char *tenant_id, const char *endpoint_id,
                                         const char *stored, char *out, size_t cap) {
  if (!out || cap == 0u) return -1;
  out[0] = '\0';
  if (!stored || !stored[0]) return 0;
  if (strncmp(stored, "enc:v1:", 7u) != 0) {
    snprintf(out, cap, "%s", stored);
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
  if (ct_hex_len == 0u || (ct_hex_len & 1u) != 0u || ct_hex_len / 2u > 2048u) {
    s_field_crypto.integrity_failures++;
    snprintf(out, cap, "[ENCRYPTED_INTEGRITY_ERROR]");
    return -1;
  }
  uint8_t iv[12], tag[16], ct[2048], pt[2049];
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

static void evidence_anchor_ensure_loaded_locked(sqlite3 *db) {
  if (s_evidence_anchor.loaded || !db) return;
  char *err = NULL;
  (void)sqlite3_exec(
      db,
      "CREATE TABLE IF NOT EXISTS evidence_anchor ("
      "id INTEGER PRIMARY KEY CHECK (id=1),"
      "agent_epoch INTEGER NOT NULL,"
      "committed_seq INTEGER NOT NULL,"
      "chain_sha256 TEXT NOT NULL);",
      NULL, NULL, &err);
  sqlite3_free(err);
  memset(s_evidence_anchor.chain_sha256, '0', 64u);
  s_evidence_anchor.chain_sha256[64] = '\0';
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(
          db,
          "SELECT agent_epoch, committed_seq, chain_sha256 FROM evidence_anchor WHERE id=1;",
          -1, &st, NULL) == SQLITE_OK) {
    if (sqlite3_step(st) == SQLITE_ROW) {
      s_evidence_anchor.agent_epoch = (uint64_t)sqlite3_column_int64(st, 0);
      s_evidence_anchor.committed_seq = (uint64_t)sqlite3_column_int64(st, 1);
      const char *h = (const char *)sqlite3_column_text(st, 2);
      if (h && strlen(h) == 64u) {
        memcpy(s_evidence_anchor.chain_sha256, h, 65u);
      }
    }
    sqlite3_finalize(st);
  }
  s_evidence_anchor.loaded = 1;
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

static void evidence_anchor_persist_locked(sqlite3 *db) {
  if (!db) return;
  sqlite3_stmt *up = NULL;
  if (sqlite3_prepare_v2(
          db,
          "INSERT OR REPLACE INTO evidence_anchor (id, agent_epoch, committed_seq, chain_sha256) "
          "VALUES (1, ?1, ?2, ?3);",
          -1, &up, NULL) == SQLITE_OK) {
    sqlite3_bind_int64(up, 1, (sqlite3_int64)s_evidence_anchor.agent_epoch);
    sqlite3_bind_int64(up, 2, (sqlite3_int64)s_evidence_anchor.committed_seq);
    bind_text(up, 3, s_evidence_anchor.chain_sha256);
    (void)sqlite3_step(up);
    sqlite3_finalize(up);
  }
}

static void evidence_anchor_advance_locked(sqlite3 *db, uint64_t epoch, const char *event_id) {
  if (!db) return;
  evidence_anchor_ensure_loaded_locked(db);
  if (epoch > s_evidence_anchor.agent_epoch) {
    s_evidence_anchor.agent_epoch = epoch;
  }
  s_evidence_anchor.committed_seq++;
  evidence_anchor_compute_step(s_evidence_anchor.chain_sha256,
                               s_evidence_anchor.agent_epoch,
                               s_evidence_anchor.committed_seq, event_id,
                               s_evidence_anchor.chain_sha256);
  evidence_anchor_persist_locked(db);
}
