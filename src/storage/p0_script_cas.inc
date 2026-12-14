/* Included only with the P0 field crypto owner. A pool entry has no authority
 * of its own. The original owner, projection, window and 200-row limit still
 * govern every reference. The new writer is opt-in; reads follow the bytes. */
#include <openssl/hmac.h>

#define P0_CAS_MAGIC "EDR:P0:CAS:1"
#define P0_CAS_SQL "CAST('" P0_CAS_MAGIC "' AS BLOB)"
/* Even two incompressible 128-byte copies cost more pooled than inline.
 * Apply the write threshold to the shareable text, excluding block IDs. */
enum { P0_CAS_MARK = 12, P0_CAS_HEADER = 12 + 32, P0_CAS_MIN = 256, P0_CAS_SUFFIX = 256 };

static int p0_cas_schema(void) {
  /* The clear part of a reference contains only a format marker and an
   * opaque, keyed address. The index also bounds last-reference cleanup. */
  return !exec_sql(
      "CREATE TABLE IF NOT EXISTS p0_script_cas("
      "key_id BLOB NOT NULL PRIMARY KEY,body BLOB NOT NULL);"
      "CREATE INDEX IF NOT EXISTS p0_script_cas_refs ON p0_script_evidence(substr(body,13,32)) "
      "WHERE substr(body,1,12)=" P0_CAS_SQL ";"
      "CREATE TRIGGER IF NOT EXISTS p0_script_cas_retire AFTER DELETE ON p0_script_evidence "
      "WHEN substr(OLD.body,1,12)=" P0_CAS_SQL " BEGIN "
      "DELETE FROM p0_script_cas WHERE key_id=substr(OLD.body,13,32) AND NOT EXISTS("
      "SELECT 1 FROM p0_script_evidence WHERE substr(body,1,12)=" P0_CAS_SQL
      " AND substr(body,13,32)=substr(OLD.body,13,32)); END;");
}

/* One check after all eligible owners have been attached to this source.
 * Charge reference bytes (including identity), plus each pool entry once
 * within this verified generation. The database/WAL guard remains separate. */
static int p0_cas_generation_budget(const EdrBehaviorRecord *r) {
  uint32_t limit = 2u * 1024u * 1024u;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  limit = env_u32_clamped("EDR_TEST_P0_SCRIPT_CAS_BYTES", limit, 1, limit);
#endif
  /* A short-only workload has no pool. Never ignore a marked reference
   * if the pool cannot be opened. */
#define P0_CAS_SCOPE \
      "WITH refs(k,n) AS (SELECT CASE WHEN substr(e.body,1,12)=" P0_CAS_SQL \
      " THEN substr(e.body,13,32) END,sum(length(e.body)+length(e.candidate_id)+length(e.fact_id)) " \
      "FROM p0_candidates p INDEXED BY idx_candidates_retention_generation " \
      "CROSS JOIN p0_script_evidence e ON e.candidate_id=p.candidate_id " \
      "WHERE p.endpoint_id=?1 AND p.tenant_id=?2 AND p.pid=?3 AND p.process_start_key=?4 " \
      "AND p.process_creation_filetime_100ns=?5 GROUP BY 1) "
  const char *sql = sqlite3_table_column_metadata(s_db, "main", "p0_script_cas", "key_id",
      NULL, NULL, NULL, NULL, NULL) == SQLITE_OK ?
      P0_CAS_SCOPE "SELECT sum(refs.n+coalesce(32+length(c.body),0)) FROM refs "
      "LEFT JOIN p0_script_cas c ON c.key_id=refs.k HAVING count(refs.k)=count(c.key_id)" :
      P0_CAS_SCOPE "SELECT sum(n) FROM refs HAVING count(k)=0";
#undef P0_CAS_SCOPE
  sqlite3_stmt *st = NULL;
  char start[32], birth[32];
  sqlite_u64_decimal(r->process_start_key, start);
  sqlite_u64_decimal(r->process_creation_filetime_100ns, birth);
  int ok = -1;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_text(st, 1, r->endpoint_id, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_text(st, 2, r->tenant_id, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_int64(st, 3, r->pid) == SQLITE_OK &&
      sqlite3_bind_text(st, 4, start, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_text(st, 5, birth, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER)
    ok = sqlite3_column_int64(st, 0) <= limit;
  sqlite3_finalize(st);
  return ok;
}

/* Separate the collector's normalized, variable block metadata without
 * parsing or rebuilding the observed text. Unknown shapes stay whole. */
static int p0_cas_prefix(const char *text, int n) {
  static const char marker[] = " source=eventlog_ps_4104 scriptblock_id=";
  if (n < P0_CAS_MIN) return 0;
  const char *tail = text + (n > P0_CAS_SUFFIX ? n - P0_CAS_SUFFIX : 0), *last = NULL;
  while ((tail = strstr(tail, marker)) != NULL) { last = tail; tail += sizeof(marker) - 1; }
  if (!last) return n;
  const char *id = last + sizeof(marker) - 1;
  int braces = *id == '{';
  id += braces;
  for (int i = 0; i < 36; ++i) {
    if (i == 8 || i == 13 || i == 18 || i == 23) {
      if (id[i] != '-') return n;
    } else if (hex_nibble_val(id[i]) < 0) return n;
  }
  if (braces && id[36] != '}') return n;
  const char *length = id + 36 + braces;
  if (strncmp(length, " original_length=", 17)) return n;
  length += 17;
  size_t digits = strspn(length, "0123456789");
  if (!digits || digits > 20 || (length[digits] && length[digits] != ' ')) return n;
  return last - text >= P0_CAS_MIN ? (int)(last - text) : 0;
}

/* Do not expose a dictionary-testable digest, even for a short known script. */
static int p0_cas_key(const EdrAlertWindowQuery *scope, const void *text, int n, uint8_t *id) {
  EdrSha256Ctx hash;
  uint8_t digest[32];
  unsigned len = 0;
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, "edr.p0-script.cas.key.v1");
  candidate_digest_text(&hash, scope->tenant_id);
  candidate_digest_text(&hash, scope->endpoint_id);
  edr_sha256_update(&hash, text, (size_t)n);
  edr_sha256_final(&hash, digest);
  int ok = HMAC(EVP_sha256(), s_field_crypto.key, 32, digest, sizeof(digest), id, &len) && len == 32;
  OPENSSL_cleanse(digest, sizeof(digest));
  return ok;
}

static int p0_cas_box(int encrypt, const uint8_t *id, const void *src, int bytes, uint8_t *dst) {
  EdrSha256Ctx hash;
  uint8_t aad[32];
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, "edr.p0-script.cas.body.v1");
  edr_sha256_update(&hash, id, 32);
  candidate_digest_u64(&hash, (uint64_t)bytes);
  edr_sha256_final(&hash, aad);
  return p0_script_box(encrypt, aad, src, bytes, dst);
}

/* Returns 0 only for an absent entry. Never replace an unreadable body.
 * The codec byte and frame are authenticated before parsing or allocating. */
static int p0_cas_load(const EdrAlertWindowQuery *scope, const uint8_t *id, uint8_t *out, int cap) {
  sqlite3_stmt *st = NULL;
  uint8_t packed[EDR_BR_STR_LONG + 1], actual[32];
  int rc = -1;
  if (sqlite3_prepare_v2(s_db, "SELECT body FROM p0_script_cas WHERE key_id=?1",
                         -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_blob(st, 1, id, 32, SQLITE_STATIC) != SQLITE_OK) goto done;
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) { rc = 0; goto done; }
  if (step != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_BLOB) goto done;
  int n = sqlite3_column_bytes(st, 0) - 29;
  if (n <= 0 || n > cap || !p0_cas_box(0, id, sqlite3_column_blob(st, 0), n + 1, packed)) goto done;
  if (!packed[0]) {
    memcpy(out, packed + 1, (size_t)n);
#ifdef EDR_HAVE_ZSTD
  } else if (packed[0] == 1) {
    const void *frame = packed + 1;
    size_t size = (size_t)n;
    unsigned long long raw = ZSTD_getFrameContentSize(frame, size);
    if (raw <= size || raw > (unsigned)cap || ZSTD_getDictID_fromFrame(frame, size) ||
        ZSTD_findFrameCompressedSize(frame, size) != size ||
        ZSTD_decompress(out, (size_t)raw, frame, size) != raw) goto done;
    n = (int)raw;
#endif
  } else goto done;
  if (n >= P0_CAS_MIN && p0_cas_key(scope, out, n, actual) && !CRYPTO_memcmp(id, actual, 32)) rc = n;
done:
  OPENSSL_cleanse(packed, sizeof(packed));
  sqlite3_finalize(st);
  return rc;
}

static int p0_cas_save(const EdrAlertWindowQuery *scope, const uint8_t *id, const char *text, int n) {
  uint8_t packed[EDR_BR_STR_LONG], sealed[EDR_BR_STR_LONG + 28];
  int prior = p0_cas_load(scope, id, packed, n);
  int ok = 0;
  sqlite3_stmt *st = NULL;
  if (prior) { ok = prior == n && !CRYPTO_memcmp(text, packed, (size_t)n); goto done; }
  packed[0] = 0;
#ifdef EDR_HAVE_ZSTD
  size_t size = ZSTD_compress(packed + 1, (size_t)n - 1, text, (size_t)n, 1);
  if (!ZSTD_isError(size)) { packed[0] = 1; n = (int)size; }
  else if (ZSTD_getErrorCode(size) != ZSTD_error_dstSize_tooSmall) goto done;
#endif
  if (!packed[0]) memcpy(packed + 1, text, (size_t)n);
  ok = p0_cas_box(1, id, packed, n + 1, sealed) &&
      sqlite3_prepare_v2(s_db, "INSERT INTO p0_script_cas(key_id,body) VALUES(?1,?2)",
                         -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_blob(st, 1, id, 32, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_blob(st, 2, sealed, n + 29, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s_db) == 1;
done:
  OPENSSL_cleanse(packed, sizeof(packed));
  sqlite3_finalize(st);
  return ok;
}

static int p0_script_seal(const EdrAlertWindowQuery *scope, const char *owner, const P0ScriptRef *ref,
                         const char *text, int n, int shared, uint8_t *out) {
  if (!shared) return p0_script_crypt(1, scope, owner, ref, NULL, text, n, out) ? n + 28 : 0;
  memcpy(out, P0_CAS_MAGIC, P0_CAS_MARK);
  uint8_t *id = out + P0_CAS_MARK;
  if (!p0_cas_key(scope, text, shared, id) ||
      !p0_script_crypt(1, scope, owner, ref, id, text + shared, n - shared, out + P0_CAS_HEADER)) return 0;
  return P0_CAS_HEADER + n - shared + 28;
}

static int p0_script_open(const EdrAlertWindowQuery *scope, const char *owner, const P0ScriptRef *ref,
                         const uint8_t *src, int n, uint8_t *out) {
  if (!src || n < 29 || n > (int)EDR_BR_STR_LONG + 27) return 0;
  int bytes = n - 28, suffix = bytes - P0_CAS_HEADER;
  if (suffix >= 0 && suffix <= P0_CAS_SUFFIX && !memcmp(src, P0_CAS_MAGIC, P0_CAS_MARK) &&
      p0_script_crypt(0, scope, owner, ref, src + P0_CAS_MARK, src + P0_CAS_HEADER, suffix, out)) {
    uint8_t tail[P0_CAS_SUFFIX];
    memcpy(tail, out, (size_t)suffix);
    int shared = p0_cas_load(scope, src + P0_CAS_MARK, out, (int)EDR_BR_STR_LONG - 1 - suffix);
    if (shared <= 0) { OPENSSL_cleanse(tail, sizeof(tail)); return 0; }
    memcpy(out + shared, tail, (size_t)suffix);
    OPENSSL_cleanse(tail, sizeof(tail));
    bytes = shared + suffix;
  } else if (!p0_script_crypt(0, scope, owner, ref, NULL, src, bytes, out)) {
    /* An arbitrary v1 random IV can start with the marker. Require the
     * original v1 authentication even in this collision case. */
    return 0;
  }
  out[bytes] = 0;
  const char *text = (const char *)out;
  return !memchr(out, 0, (size_t)bytes) && edr_utf8_text_valid(text, (size_t)bytes) &&
      strncmp(text, "enc:v1:", 7) && strcmp(text, "[ENCRYPTED_INTEGRITY_ERROR]") &&
      strcmp(text, "[ENCRYPTED_CRYPTO_UNAVAILABLE]");
}

#undef P0_CAS_MAGIC
#undef P0_CAS_SQL
