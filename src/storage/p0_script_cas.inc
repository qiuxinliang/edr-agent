/* Included only with the P0 field crypto owner. A pool entry has no authority
 * of its own. The original owner, projection, window and 200-row limit still
 * govern every reference. The new writer is opt-in; reads follow the bytes. */
#include <openssl/hmac.h>

#include "p0_script_format.h"
/* Even two incompressible 128-byte copies cost more pooled than inline.
 * Apply the write threshold to the shareable text, excluding block IDs. */
enum { P0_CAS_MARK = 12, P0_CAS_HEADER = 12 + 32, P0_CAS_MIN = 256, P0_CAS_SUFFIX = 256 };

static int p0_cas_schema(int first_refs) {
  /* The clear part of a reference contains only a format marker and an
   * opaque, keyed address. The index also bounds last-reference cleanup. */
  int ok = !exec_sql(
      "CREATE TABLE IF NOT EXISTS p0_script_cas("
      "key_id BLOB NOT NULL PRIMARY KEY,body BLOB NOT NULL);"
      "CREATE INDEX IF NOT EXISTS p0_script_cas_refs ON p0_script_evidence(substr(body,13,32)) "
      "WHERE substr(body,1,12)=" P0_CAS_SQL ";"
      "CREATE TRIGGER IF NOT EXISTS p0_script_cas_retire AFTER DELETE ON p0_script_evidence "
      "WHEN substr(OLD.body,1,12)=" P0_CAS_SQL " BEGIN "
      "DELETE FROM p0_script_cas WHERE key_id=substr(OLD.body,13,32) AND NOT EXISTS("
      "SELECT 1 FROM p0_script_evidence WHERE substr(body,1,12)=" P0_CAS_SQL
      " AND substr(body,13,32)=substr(OLD.body,13,32)); END;");
  if (!ok || !first_refs) return ok;
  /* The first index build must find only this transaction's new grants.
   * Any surplus means a lost pool. Never let new bytes repair old grants. */
  sqlite3_stmt *st = NULL;
  ok = sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_script_evidence INDEXED BY p0_script_cas_refs "
      "WHERE substr(body,1,12)=" P0_CAS_SQL " LIMIT 1 OFFSET ?1", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_int(st, 1, first_refs) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

static uint32_t p0_cas_generation_budget_limit(void) {
  uint32_t limit = 2u * 1024u * 1024u;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  limit = env_u32_clamped("EDR_TEST_P0_SCRIPT_CAS_BYTES", limit, 1, limit);
#endif
  return limit;
}

/* Return 1 when within generation budget, 0 when over budget, or -1 on
 * missing/unreadable pool metadata so integrity gaps never masquerade as quota drops. */
static int p0_cas_generation_budget(const EdrBehaviorRecord *r) {
  uint32_t limit = p0_cas_generation_budget_limit();
  int have_cas = sqlite3_table_column_metadata(s_db, "main", "p0_script_cas", "key_id",
      NULL, NULL, NULL, NULL, NULL) == SQLITE_OK;
  int have_post = sqlite3_table_column_metadata(s_db, "main", "p0_script_post_cas", "key_id",
      NULL, NULL, NULL, NULL, NULL) == SQLITE_OK;
  /* Never ignore a marked reference when its backing pool cannot be opened. */
#define P0_CAS_SCOPE \
      "WITH refs(k,pk,n) AS (SELECT " \
      "CASE WHEN substr(e.body,1,12)=" P0_CAS_SQL " THEN substr(e.body,13,32) END," \
      "CASE WHEN substr(e.body,1,12)=" P0_POST_CAS_SQL " THEN substr(e.body,13,32) END," \
      "sum(length(e.body)+length(e.candidate_id)+length(e.fact_id)) " \
      "FROM p0_candidates p INDEXED BY idx_candidates_retention_generation " \
      "CROSS JOIN p0_script_evidence e ON e.candidate_id=p.candidate_id " \
      "WHERE p.endpoint_id=?1 AND p.tenant_id=?2 AND p.pid=?3 AND p.process_start_key=?4 " \
      "AND p.process_creation_filetime_100ns=?5 GROUP BY 1,2) "
  /* SQLite before 3.39 rejects HAVING without GROUP BY. A mismatched
   * reference count must still yield no integer budget, never zero bytes. */
  const char *sql =
      (have_cas && have_post) ?
          P0_CAS_SCOPE "SELECT CASE WHEN count(refs.k)=count(c.key_id) AND count(refs.pk)=count(pc.key_id) "
          "THEN sum(refs.n+coalesce(32+length(c.body),0)+coalesce(32+length(pc.body),0)) END "
          "FROM refs LEFT JOIN p0_script_cas c ON c.key_id=refs.k "
          "LEFT JOIN p0_script_post_cas pc ON pc.key_id=refs.pk" :
      have_cas ?
          P0_CAS_SCOPE "SELECT CASE WHEN count(refs.k)=count(c.key_id) AND count(refs.pk)=0 "
          "THEN sum(refs.n+coalesce(32+length(c.body),0)) END "
          "FROM refs LEFT JOIN p0_script_cas c ON c.key_id=refs.k" :
      have_post ?
          P0_CAS_SCOPE "SELECT CASE WHEN count(refs.k)=0 AND count(refs.pk)=count(pc.key_id) "
          "THEN sum(refs.n+coalesce(32+length(pc.body),0)) END "
          "FROM refs LEFT JOIN p0_script_post_cas pc ON pc.key_id=refs.pk" :
          P0_CAS_SCOPE "SELECT CASE WHEN count(k)=0 AND count(pk)=0 THEN sum(n) END FROM refs";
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

/* Admission estimate only. The decoder still accepts the original 256-byte
 * minimum. Allow for the reference header, key and boxed codec (105), both
 * index keys, the owner/fact PK copied into the reference index and record
 * overhead. SQLite page occupancy is measured separately. */
enum { P0_CAS_LOGICAL = 105, P0_CAS_COST = P0_CAS_LOGICAL + 2 * 32 + 159 + 64 + 56 };
typedef struct {
  int shared, packed_bytes, remember, first_pool;
  uint8_t id[32], packed[EDR_BR_STR_LONG];
} P0CasChoice;

/* A bounded hint for future writes only. A collision replaces a hint, never
 * an authenticated reference. A different open cannot inherit a hit. */
static int p0_cas_recent(const uint8_t *id, int remember) {
  static struct { uint64_t generation; uint8_t id[32]; } hints[64];
  unsigned slot = id[0] % 64u;
  uint64_t generation = s_status.accounting_generation;
  if (!generation) return 0;
  if (remember) {
    memcpy(hints[slot].id, id, 32);
    hints[slot].generation = generation;
  }
  return hints[slot].generation == generation && !CRYPTO_memcmp(hints[slot].id, id, 32);
}

/* A missing object with surviving grants is damage, not a first write.
 * Before pool creation only the schema needs inspection. Never scan all
 * protected scripts to infer that a key was previously unused. */
static int p0_cas_unused(int have_pool, const uint8_t *id) {
  const char *sql = have_pool ?
      "SELECT 1 FROM p0_script_evidence INDEXED BY p0_script_cas_refs "
      "WHERE substr(body,1,12)=" P0_CAS_SQL " AND substr(body,13,32)=?1 LIMIT 1" :
      "SELECT 1 FROM main.sqlite_master WHERE name COLLATE NOCASE IN "
      "('p0_script_cas','p0_script_cas_refs','p0_script_cas_retire') LIMIT 1";
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
      (!have_pool || sqlite3_bind_blob(st, 1, id, 32, SQLITE_STATIC) == SQLITE_OK) &&
      sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

/* Called once per newly eligible execution, inside the writer transaction.
 * Never substitute an inline copy for an existing unreadable object. */
static int p0_cas_choose(P0CasChoice *c, const EdrAlertWindowQuery *scope, const char *owner,
                         const char *text, int len) {
  int n = p0_cas_prefix(text, len);
  c->shared = c->packed_bytes = c->remember = 0;
  if (!n) return 1;
  if (!p0_cas_key(scope, text, n, c->id)) return 0;
  int have_pool = sqlite3_table_column_metadata(s_db, "main", "p0_script_cas", "key_id",
                                                NULL, NULL, NULL, NULL, NULL) == SQLITE_OK;
  int prior = have_pool ? p0_cas_load(scope, c->id, c->packed, n) : 0;
  if (prior) {
    if (prior != n || CRYPTO_memcmp(c->packed, text, (size_t)n)) return 0;
    c->shared = n;
    return 1;
  }
  if (!p0_cas_unused(have_pool, c->id)) return 0;
  int legacy = 0;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  const char *fixture = getenv("EDR_TEST_P0_FIXTURE_LEGACY_POOL");
  legacy = fixture && !strcmp(fixture, "1");
#endif
  /* WITHOUT ROWID uses SQLite index pages. Even ignoring record headers,
   * a v1 payload above (4096-12)*64/255-23 cannot fit locally. Favor the
   * generation's logical budget there. Large pool rows can still cost more
   * physical pages; neither estimate bypasses main DB/WAL admission. */
  int overflow = s_evidence_wal_page_size == 4096u &&
      (size_t)len + 28u + strlen(owner) + 64u > (4096u - 12u) * 64u / 255u - 23u;
  int cost = overflow ? P0_CAS_LOGICAL : P0_CAS_COST;
  if (!legacy && n <= cost) return 1;
  int stored = n;
  c->packed[0] = 0;
#ifdef EDR_HAVE_ZSTD
  size_t size = ZSTD_compress(c->packed + 1, (size_t)n - 1, text, (size_t)n, 1);
  if (!ZSTD_isError(size)) { c->packed[0] = 1; stored = (int)size; }
  else if (ZSTD_getErrorCode(size) != ZSTD_error_dstSize_tooSmall) return 0;
#endif
  if (!legacy && n - stored <= cost) {
    /* Never count or rewrite the earlier inline copy. Even two new pooled
     * references must have room to amortize the new object. */
    if (n <= 2 * P0_CAS_COST) return 1;
    if (!p0_cas_recent(c->id, 0)) { c->remember = 1; return 1; }
  }
  if (!c->packed[0]) memcpy(c->packed + 1, text, (size_t)n);
  c->packed_bytes = stored + 1;
  c->first_pool = !have_pool;
  c->shared = n;
  return 1;
}

static int p0_cas_save(const P0CasChoice *c) {
  uint8_t sealed[EDR_BR_STR_LONG + 28];
  sqlite3_stmt *st = NULL;
  int ok = p0_cas_box(1, c->id, c->packed, c->packed_bytes, sealed) &&
      sqlite3_prepare_v2(s_db, "INSERT INTO p0_script_cas(key_id,body) VALUES(?1,?2)",
                         -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_blob(st, 1, c->id, 32, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_blob(st, 2, sealed, c->packed_bytes + 28, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s_db) == 1;
  sqlite3_finalize(st);
  return ok;
}

/* One authenticated body per post fact, independent of page size. The
 * clear header has a format marker and the first fragment's big-endian
 * event time, which is bound into the AAD together with the last time. */
enum { P0_POST_MARK = sizeof(P0_POST_MAGIC) - 1, P0_POST_HEADER = P0_POST_MARK + 8,
       P0_POST_OVERHEAD = P0_POST_HEADER + 28,
       P0_POST_CAS_MARK = sizeof(P0_POST_CAS_MAGIC) - 1,
       P0_POST_CAS_HEADER = P0_POST_CAS_MARK + 32 + 8,
       P0_POST_CAS_REF_BYTES = P0_POST_CAS_HEADER + 28 };

typedef struct {
  int ready, save_needed, first_pool;
  uint8_t id[32];
  uint8_t *packed;
  int packed_bytes;
  size_t packed_cap;
} P0PostCasPlan;

static void p0_post_cas_plan_free(P0PostCasPlan *plan) {
  if (!plan) return;
  if (plan->packed) {
    OPENSSL_cleanse(plan->packed, plan->packed_cap);
    free(plan->packed);
  }
  OPENSSL_cleanse(plan, sizeof(*plan));
}

static int p0_post_cas_schema(int first_refs) {
  int ok = !exec_sql(
      "CREATE TABLE IF NOT EXISTS p0_script_post_cas("
      "key_id BLOB NOT NULL PRIMARY KEY,body BLOB NOT NULL);"
      "CREATE INDEX IF NOT EXISTS p0_script_post_cas_refs ON p0_script_evidence(substr(body,13,32)) "
      "WHERE substr(body,1,12)=" P0_POST_CAS_SQL ";"
      "CREATE TRIGGER IF NOT EXISTS p0_script_post_cas_retire AFTER DELETE ON p0_script_evidence "
      "WHEN substr(OLD.body,1,12)=" P0_POST_CAS_SQL " BEGIN "
      "DELETE FROM p0_script_post_cas WHERE key_id=substr(OLD.body,13,32) AND NOT EXISTS("
      "SELECT 1 FROM p0_script_evidence WHERE substr(body,1,12)=" P0_POST_CAS_SQL
      " AND substr(body,13,32)=substr(OLD.body,13,32)); END;");
  if (!ok || !first_refs) return ok;
  sqlite3_stmt *st = NULL;
  ok = sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_script_evidence INDEXED BY p0_script_post_cas_refs "
      "WHERE substr(body,1,12)=" P0_POST_CAS_SQL " LIMIT 1 OFFSET ?1", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_int(st, 1, first_refs) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

static int p0_post_cas_key(const EdrAlertWindowQuery *scope, const void *text, int n, uint8_t *id) {
  EdrSha256Ctx hash;
  uint8_t digest[32];
  unsigned len = 0;
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, "edr.p0-script.4104.cas.key.v1");
  candidate_digest_text(&hash, scope->tenant_id);
  candidate_digest_text(&hash, scope->endpoint_id);
  edr_sha256_update(&hash, text, (size_t)n);
  edr_sha256_final(&hash, digest);
  int ok = HMAC(EVP_sha256(), s_field_crypto.key, 32, digest, sizeof(digest), id, &len) && len == 32;
  OPENSSL_cleanse(digest, sizeof(digest));
  return ok;
}

static int p0_post_cas_box(int encrypt, const uint8_t *id, const void *src, int bytes, uint8_t *dst) {
  EdrSha256Ctx hash;
  uint8_t aad[32];
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, "edr.p0-script.4104.cas.body.v1");
  edr_sha256_update(&hash, id, 32);
  candidate_digest_u64(&hash, (uint64_t)bytes);
  edr_sha256_final(&hash, aad);
  return p0_script_box_bounded(encrypt, aad, src, bytes, dst, (int)EDR_PS4104_ORIGINAL_MAX + 1);
}

static int p0_post_cas_unused(int have_pool, const uint8_t *id) {
  const char *sql = have_pool ?
      "SELECT 1 FROM p0_script_evidence INDEXED BY p0_script_post_cas_refs "
      "WHERE substr(body,1,12)=" P0_POST_CAS_SQL " AND substr(body,13,32)=?1 LIMIT 1" :
      "SELECT 1 FROM main.sqlite_master WHERE name COLLATE NOCASE IN "
      "('p0_script_post_cas','p0_script_post_cas_refs','p0_script_post_cas_retire') LIMIT 1";
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
      (!have_pool || sqlite3_bind_blob(st, 1, id, 32, SQLITE_STATIC) == SQLITE_OK) &&
      sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return ok;
}

static int p0_post_cas_load(const EdrAlertWindowQuery *scope, const uint8_t *id, uint8_t *out, int cap) {
  sqlite3_stmt *st = NULL;
  size_t packed_cap = (size_t)EDR_PS4104_ORIGINAL_MAX + 1u;
  uint8_t *packed = malloc(packed_cap);
  uint8_t actual[32];
  int rc = -1;
  if (!packed) return -1;
  if (sqlite3_prepare_v2(s_db, "SELECT body FROM p0_script_post_cas WHERE key_id=?1",
                         -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_blob(st, 1, id, 32, SQLITE_STATIC) != SQLITE_OK) goto done;
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) { rc = 0; goto done; }
  if (step != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_BLOB) goto done;
  int n = sqlite3_column_bytes(st, 0) - 29;
  if (n <= 0 || n > (int)EDR_PS4104_ORIGINAL_MAX ||
      !p0_post_cas_box(0, id, sqlite3_column_blob(st, 0), n + 1, packed)) goto done;
  if (!packed[0]) {
    if (n > cap) goto done;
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
  if (n >= 1 && p0_post_cas_key(scope, out, n, actual) && !CRYPTO_memcmp(id, actual, 32)) rc = n;
done:
  OPENSSL_cleanse(packed, packed_cap);
  free(packed);
  sqlite3_finalize(st);
  return rc;
}

static int p0_post_cas_prepare(P0PostCasPlan *plan, const EdrAlertWindowQuery *scope,
                               const char *text, int len) {
  if (!plan || !text || len < 1 || len > (int)EDR_PS4104_ORIGINAL_MAX) return 0;
  p0_post_cas_plan_free(plan);
  if (!p0_post_cas_key(scope, text, len, plan->id)) return 0;
  int have_pool = sqlite3_table_column_metadata(s_db, "main", "p0_script_post_cas", "key_id",
                                                NULL, NULL, NULL, NULL, NULL) == SQLITE_OK;
  uint8_t *existing = malloc((size_t)len);
  if (!existing) return 0;
  int prior = have_pool ? p0_post_cas_load(scope, plan->id, existing, len) : 0;
  if (prior < 0) {
    OPENSSL_cleanse(existing, (size_t)len);
    free(existing);
    return 0;
  }
  if (prior > 0) {
    int match = prior == len && !CRYPTO_memcmp(existing, text, (size_t)len);
    OPENSSL_cleanse(existing, (size_t)len);
    free(existing);
    if (!match) return 0;
    plan->ready = 1;
    plan->save_needed = 0;
    return 1;
  }
  OPENSSL_cleanse(existing, (size_t)len);
  free(existing);
  if (!p0_post_cas_unused(have_pool, plan->id)) return 0;
  plan->packed_cap = (size_t)len + 1u;
  plan->packed = malloc(plan->packed_cap);
  if (!plan->packed) {
    plan->packed_cap = 0u;
    return 0;
  }
  int stored = len;
  plan->packed[0] = 0;
#ifdef EDR_HAVE_ZSTD
  if (len > 1) {
    size_t zsz = ZSTD_compress(plan->packed + 1, (size_t)len - 1u, text, (size_t)len, 1);
    if (!ZSTD_isError(zsz)) {
      plan->packed[0] = 1;
      stored = (int)zsz;
    } else if (ZSTD_getErrorCode(zsz) != ZSTD_error_dstSize_tooSmall) {
      p0_post_cas_plan_free(plan);
      return 0;
    }
  }
#endif
  if (!plan->packed[0]) memcpy(plan->packed + 1, text, (size_t)len);
  plan->packed_bytes = stored + 1;
  plan->first_pool = !have_pool;
  plan->save_needed = 1;
  plan->ready = 1;
  return 1;
}

static int p0_post_cas_save(const P0PostCasPlan *plan) {
  if (!plan || !plan->ready || !plan->save_needed || !plan->packed) return 0;
  size_t sealed_cap = (size_t)plan->packed_bytes + 28u;
  uint8_t *sealed = malloc(sealed_cap);
  if (!sealed) return 0;
  sqlite3_stmt *st = NULL;
  int ok = p0_post_cas_box(1, plan->id, plan->packed, plan->packed_bytes, sealed) &&
      sqlite3_prepare_v2(s_db, "INSERT INTO p0_script_post_cas(key_id,body) VALUES(?1,?2)",
                         -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_blob(st, 1, plan->id, 32, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_blob(st, 2, sealed, plan->packed_bytes + 28, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s_db) == 1;
  sqlite3_finalize(st);
  OPENSSL_cleanse(sealed, sealed_cap);
  free(sealed);
  return ok;
}

static int p0_script_seal(const EdrAlertWindowQuery *scope, const char *owner, const P0ScriptRef *ref,
                         const char *text, int n, const P0CasChoice *choice,
                         const P0PostCasPlan *post_cas, uint8_t *out) {
  if (ref->process_post) {
    if (choice) return 0;
    if (post_cas && post_cas->ready) {
      memcpy(out, P0_POST_CAS_MAGIC, P0_POST_CAS_MARK);
      memcpy(out + P0_POST_CAS_MARK, post_cas->id, sizeof(post_cas->id));
      for (unsigned i = 0; i < 8; ++i)
        out[P0_POST_CAS_MARK + 32u + i] = (uint8_t)(ref->first_ns >> (56 - 8 * i));
      return p0_script_crypt(1, scope, owner, ref, post_cas->id, "", 0, out + P0_POST_CAS_HEADER)
                 ? P0_POST_CAS_REF_BYTES : 0;
    }
    memcpy(out, P0_POST_MAGIC, P0_POST_MARK);
    for (unsigned i = 0; i < 8; ++i)
      out[P0_POST_MARK + i] = (uint8_t)(ref->first_ns >> (56 - 8 * i));
    return p0_script_crypt(1, scope, owner, ref, NULL, text, n, out + P0_POST_HEADER)
               ? n + P0_POST_OVERHEAD : 0;
  }
  int shared = choice ? choice->shared : 0;
  if (!shared) return p0_script_crypt(1, scope, owner, ref, NULL, text, n, out) ? n + 28 : 0;
  memcpy(out, P0_CAS_MAGIC, P0_CAS_MARK);
  memcpy(out + P0_CAS_MARK, choice->id, sizeof(choice->id));
  if (!p0_script_crypt(1, scope, owner, ref, choice->id, text + shared, n - shared, out + P0_CAS_HEADER)) return 0;
  return P0_CAS_HEADER + n - shared + 28;
}

static int p0_script_open(const EdrAlertWindowQuery *scope, const char *owner, const P0ScriptRef *ref,
                         const uint8_t *src, int n, uint8_t *out, size_t cap, int *pooled) {
  if (pooled) *pooled = 0;
  if (!src || n < 29 || cap < EDR_BR_STR_LONG) return 0;
  int bytes = n - 28, suffix = bytes - P0_CAS_HEADER;
  if (ref->process_post) {
    if (n == P0_POST_CAS_REF_BYTES && !memcmp(src, P0_POST_CAS_MAGIC, P0_POST_CAS_MARK)) {
      P0ScriptRef bound = *ref;
      uint8_t dummy = 0;
      bound.first_ns = 0;
      for (unsigned i = 0; i < 8; ++i)
        bound.first_ns = (bound.first_ns << 8) | src[P0_POST_CAS_MARK + 32u + i];
      if (!p0_script_crypt(0, scope, owner, &bound, src + P0_POST_CAS_MARK,
                           src + P0_POST_CAS_HEADER, 0, &dummy)) return 0;
      bytes = p0_post_cas_load(scope, src + P0_POST_CAS_MARK, out,
                               (int)(cap > EDR_PS4104_ORIGINAL_MAX + 1u ? EDR_PS4104_ORIGINAL_MAX : cap - 1u));
      if (bytes <= 0) return 0;
      if (pooled) *pooled = 1;
    } else {
      bytes = n - P0_POST_OVERHEAD;
      if (bytes < 1 || (size_t)bytes >= cap || (size_t)bytes > EDR_PS4104_ORIGINAL_MAX ||
          memcmp(src, P0_POST_MAGIC, P0_POST_MARK)) return 0;
      P0ScriptRef bound = *ref;
      bound.first_ns = 0;
      for (unsigned i = 0; i < 8; ++i)
        bound.first_ns = (bound.first_ns << 8) | src[P0_POST_MARK + i];
      if (!p0_script_crypt(0, scope, owner, &bound, NULL, src + P0_POST_HEADER, bytes, out)) return 0;
    }
  } else if (n > (int)EDR_BR_STR_LONG + 27) {
    return 0;
  } else if (suffix >= 0 && suffix <= P0_CAS_SUFFIX && !memcmp(src, P0_CAS_MAGIC, P0_CAS_MARK) &&
      p0_script_crypt(0, scope, owner, ref, src + P0_CAS_MARK, src + P0_CAS_HEADER, suffix, out)) {
    uint8_t tail[P0_CAS_SUFFIX];
    memcpy(tail, out, (size_t)suffix);
    int shared = p0_cas_load(scope, src + P0_CAS_MARK, out, (int)EDR_BR_STR_LONG - 1 - suffix);
    if (shared <= 0) { OPENSSL_cleanse(tail, sizeof(tail)); return 0; }
    memcpy(out + shared, tail, (size_t)suffix);
    OPENSSL_cleanse(tail, sizeof(tail));
    bytes = shared + suffix;
    if (pooled) *pooled = 1;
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
