/* Ordinary history only. The primary evidence lock serializes writer, GC and
 * signed readers. SQLCipher owns visibility. A frame is durable before its
 * directory and events commit together. No reader scans an uncommitted tail. */
#if defined(EDR_HAVE_SQLCIPHER) && defined(EDR_HAVE_ZSTD) && defined(EDR_HAVE_FIELD_AES_GCM)
#define EDR_DUAL_HISTORY 1
#include <openssl/hmac.h>
#include "ordinary_history_dual_core.h"

/* 64 MiB ordinary cap: 32 MiB directory, 28 MiB on-demand segments, 4 MiB
 * for WAL, SHM and checkpoint headroom. Never spill an open 64-row batch. */
_Static_assert(HD_FRAME + HD_PREFIX < HD_SEG, "history frame exceeds segment");
_Static_assert(HD_PAGES * HD_PAGE + HD_RESERVED + 4194304 == ORDINARY_HISTORY_DEFAULT_QUOTA,
               "ordinary history storage accounting");

static HistoryDualCore *s_hd;

static void hd_reset_batch(void) {
  hd_core_reset_batch(s_hd);
}

static void hd_commit_alloc(void) {
  hd_core_commit_alloc(s_hd);
}

static void hd_invalidate_alloc(void) {
  hd_core_invalidate_alloc(s_hd);
}

static void hd_detach_db(sqlite3 *db) {
  if (s_hd) {
    int close_seg = (db == s_ordinary_history.db || s_ordinary_history.db == NULL);
    hd_core_detach_db(s_hd, db, close_seg);
  }
}

static void hd_close(void) {
  if (s_hd) {
    hd_core_close(s_hd);
    free(s_hd);
    s_hd = NULL;
  }
}

static int hd_admit_storage(const char *path, uint64_t bytes, void *ctx) {
  (void)ctx;
  return edr_storage_physical_admit(path, bytes, 0, NULL);
}

static int hd_derive(const char *purpose, uint8_t key[32]) {
  unsigned n;
  return HMAC(EVP_sha256(), s_field_crypto.key, 32, (const unsigned char *)purpose,
              strlen(purpose), key, &n) != NULL && n == 32;
}

static int hd_key(sqlite3 *db) {
  uint8_t key[32];
  if (!hd_derive("edr.history.dual.v1/index", key)) return 0;
  char encoded[68] = "x'";
  hex_encode_bytes(key, sizeof(key), encoded + 2);
  encoded[66] = '\'';
  encoded[67] = 0;
  int ok = sqlite3_key_v2(db, "main", encoded, 67) == SQLITE_OK;
  OPENSSL_cleanse(key, sizeof(key));
  OPENSSL_cleanse(encoded, sizeof(encoded));
  sqlite3_stmt *st = NULL;
  ok = ok && sqlite3_prepare_v2(db, "PRAGMA cipher_version", -1, &st, NULL) == SQLITE_OK &&
       sqlite3_step(st) == SQLITE_ROW && sqlite3_column_bytes(st, 0) > 0;
  return sqlite3_finalize(st) == SQLITE_OK && ok;
}

/* The encrypted metadata connection has cache_spill disabled. At commit
 * every dirty page is still resident. Reserve a WAL frame for every cached
 * page, including clean ones. max_page_count independently limits the largest
 * checkpoint image, even when a reader retains older WAL frames. */
static int hd_admit_commit(void *context) {
  sqlite3 *db = context;
  int current = 0, high = 0;
  if (sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_USED, &current, &high, 0) != SQLITE_OK ||
      current < 0) return 1;
  uint64_t pages = ((uint64_t)current + HD_PAGE - 1) / HD_PAGE;
  uint64_t wal_growth = 32u + pages * (HD_PAGE + 24u);
  uint64_t sidecars = edr_storage_add_bytes(ordinary_history_size("-wal"), ordinary_history_size("-shm"));
  uint64_t reserve = ORDINARY_HISTORY_DEFAULT_QUOTA - HD_PAGES * HD_PAGE - HD_RESERVED;
  /* Allow additional WAL-index pages, including an initial SHM allocation. */
  if (edr_storage_add_bytes(sidecars, wal_growth + 131072u) > reserve) return 1;
  return edr_storage_physical_admit(s_ordinary_history.path,
                                   2u * wal_growth + 131072u, 0, NULL) != 0;
}

static int hd_pressure(sqlite3 *db) {
  if (!s_hd) return -1;
  return hd_core_pressure(s_hd, db, s_status.ordinary_history_segments);
}

static int hd_init(sqlite3 *db) {
  static const char ddl[] =
      "BEGIN IMMEDIATE;PRAGMA application_id=1162102833;PRAGMA user_version=1;"
      "CREATE TABLE history_installation(token BLOB NOT NULL CHECK(length(token)=16));"
      "INSERT INTO history_installation VALUES(randomblob(16));"
      "CREATE TABLE history_blocks(id INTEGER PRIMARY KEY,address INTEGER NOT NULL UNIQUE,"
      "frame_bytes INTEGER NOT NULL,decoded_bytes INTEGER NOT NULL,tag BLOB NOT NULL CHECK(length(tag)=16));"
      "CREATE TABLE ordinary_events("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,boot_id TEXT NOT NULL,agent_epoch INTEGER NOT NULL,"
      "host_seq INTEGER NOT NULL,tenant_id TEXT NOT NULL,endpoint_id TEXT NOT NULL,pid INTEGER NOT NULL,"
      "process_start_key TEXT NOT NULL,process_creation_filetime_100ns TEXT NOT NULL,"
      "parent_pid INTEGER NOT NULL,event_type INTEGER NOT NULL,source_event_id TEXT NOT NULL,"
      "first_ns INTEGER NOT NULL,last_ns INTEGER NOT NULL,coalesce_count INTEGER NOT NULL,"
      "file_key TEXT NOT NULL,net_dport INTEGER NOT NULL,completeness TEXT NOT NULL,"
      "block_id INTEGER NOT NULL REFERENCES history_blocks(id) DEFERRABLE INITIALLY DEFERRED,"
      "payload_at INTEGER NOT NULL,payload_len INTEGER NOT NULL);"
      "CREATE INDEX idx_ord_hist_gen_time ON ordinary_events(pid,process_start_key,"
      "process_creation_filetime_100ns,first_ns);"
      "CREATE INDEX idx_ord_hist_time ON ordinary_events(last_ns);"
      "CREATE INDEX idx_ord_hist_block ON ordinary_events(block_id);"
      "CREATE TRIGGER history_drop_unused AFTER DELETE ON ordinary_events BEGIN "
      "DELETE FROM history_blocks WHERE id=OLD.block_id AND NOT EXISTS("
      "SELECT 1 FROM ordinary_events WHERE block_id=OLD.block_id); END;COMMIT;";
  return sqlite3_exec(db, ddl, NULL, NULL, NULL) == SQLITE_OK;
}

/* No commit acquires a directory entry for a partial frame. An empty index
 * may be left by a crash between schema creation and the first reservation. */
static int hd_inventory(sqlite3 *db, int writable) {
  sqlite3_stmt *st = NULL;
  if (!s_hd) {
    s_hd = calloc(1, sizeof(*s_hd));
    if (!s_hd) return 0;
  }
  snprintf(s_hd->path, sizeof(s_hd->path), "%s.segments", s_ordinary_history.path);
  if (!hd_derive("edr.history.dual.v1/blocks", s_hd->key)) return 0;
  memcpy(s_hd->prefix, "EDROHS01", 8);
  int ok = sqlite3_prepare_v2(db, "SELECT token FROM history_installation", -1, &st, NULL) == SQLITE_OK &&
           sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_BLOB &&
           sqlite3_column_bytes(st, 0) == 16;
  if (ok) {
    memcpy(s_hd->prefix + 8, sqlite3_column_blob(st, 0), 16);
    ok = sqlite3_step(st) == SQLITE_DONE;
  }
  if (sqlite3_finalize(st) != SQLITE_OK || !ok) return 0;
  unsigned segs = 0u, bytes = 0u;
  uint64_t used = 0u;
  int keep_open = writable || (db == s_ordinary_history.db && s_ordinary_history.db != NULL);
  if (!hd_core_inventory(s_hd, db, writable, keep_open, hd_admit_storage, NULL,
                         history_probe_file, &segs, &bytes, &used)) return 0;
  s_status.ordinary_history_segments = segs;
  s_status.ordinary_history_segment_bytes = bytes;
  s_status.ordinary_history_segment_used = used;
  return 1;
}

static int hd_open(sqlite3 *db, int create, int writable) {
  if (!hd_key(db)) return 0;
  sqlite3_int64 value;
  if (!create && (!hd_core_scalar(db, "PRAGMA application_id", &value) || value != 0x45444831 ||
                  !hd_core_scalar(db, "PRAGMA user_version", &value) || value != 1)) return 0;
  if (writable) {
    if (sqlite3_exec(db, "PRAGMA auto_vacuum=INCREMENTAL;PRAGMA journal_mode=WAL;"
                     "PRAGMA synchronous=FULL;PRAGMA wal_autocheckpoint=128;PRAGMA journal_size_limit=0;"
                     "PRAGMA foreign_keys=ON;PRAGMA cache_size=-2048;PRAGMA cache_spill=OFF;",
                     NULL, NULL, NULL) != SQLITE_OK ||
        !hd_core_scalar(db, "PRAGMA max_page_count=8192", &value) || value != HD_PAGES ||
        !hd_core_scalar(db, "SELECT CAST(page_size AS INT) FROM pragma_page_size", &value) || value != HD_PAGE ||
        !hd_core_scalar(db, "PRAGMA synchronous", &value) || value != 2 ||
        !hd_core_scalar(db, "PRAGMA foreign_keys", &value) || value != 1 ||
        !hd_core_scalar(db, "SELECT journal_mode='wal' FROM pragma_journal_mode", &value) || value != 1 ||
        !hd_core_scalar(db, "PRAGMA cache_spill", &value) || value ||
        (create && !hd_init(db))) return 0;
    sqlite3_commit_hook(db, hd_admit_commit, db);
  }
  return hd_inventory(db, writable);
}

static int hd_flush(sqlite3 *db) {
  if (!s_hd || !s_hd->used) return 1;
  unsigned segs = s_status.ordinary_history_segments;
  unsigned bytes = s_status.ordinary_history_segment_bytes;
  if (!hd_core_flush(s_hd, db, s_ordinary_history.in_tx, 1, hd_admit_storage, NULL,
                     &segs, &bytes)) return 0;
  s_status.ordinary_history_segments = segs;
  s_status.ordinary_history_segment_bytes = bytes;
  return 1;
}

/* First/last/count remain in authenticated SQLCipher pages so coalescing
 * never rewrites an immutable frame. Bind the immutable case selectors to
 * their payload too, independently of the physical location. */
static void hd_identity(const char *tenant, const char *endpoint, uint32_t pid,
                        const char *start, const char *birth, uint64_t seq, uint32_t type,
                        const char *id, int64_t first, uint8_t digest[32]) {
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, tenant);
  candidate_digest_text(&ctx, endpoint);
  candidate_digest_u64(&ctx, pid);
  candidate_digest_text(&ctx, start);
  candidate_digest_text(&ctx, birth);
  candidate_digest_u64(&ctx, seq);
  candidate_digest_u64(&ctx, type);
  candidate_digest_text(&ctx, id);
  candidate_digest_u64(&ctx, (uint64_t)first);
  edr_sha256_final(&ctx, digest);
}

/* Nine variable fields in the existing projection order. Never persist
 * the plaintext in metadata. Keep the legacy 2048-byte command boundary. */
static const unsigned hd_caps[HD_FIELDS] = {
  EDR_BR_STR_LONG, EDR_BR_STR_LONG, 2049, 64, EDR_BR_STR_MID, ORDINARY_REG_CAP,
  32, ORDINARY_TASK_CAP, 64
};
static int hd_stage(sqlite3_stmt *st, const EdrBehaviorRecord *r, uint64_t seq, int64_t ts,
                    const char *start, const char *birth, const char *command) {
  const char *v[] = {edr_behavior_event_path(r), r->file_old_path, command, r->net_dst,
                     r->dns_query, r->reg_key_path, r->reg_op, r->scheduled_task_path, r->logon_id};
  unsigned required = 32, lengths[HD_FIELDS];
  for (int i = 0; i < HD_FIELDS; i++) {
    if (!v[i]) v[i] = "";
    size_t n = strlen(v[i]);
    if (i == 2 && n >= hd_caps[i]) {
      n = evidence_field_prefix(v[i], n, hd_caps[i] - 1);
      s_field_crypto.encrypt_truncations++;
    }
    if (n >= hd_caps[i]) return 0;
    lengths[i] = (unsigned)n;
    required += lengths[i] + 1u;
  }
  if (required > HD_RAW || (required + s_hd->used > HD_RAW && !hd_flush(s_ordinary_history.db))) return 0;
  if (!s_hd->used) s_hd->first = seq;
  if (sqlite3_bind_int64(st, 15, r->net_dport) ||
      sqlite3_bind_text(st, 16, edr_behavior_event_quality(r), -1, SQLITE_TRANSIENT) ||
      sqlite3_bind_int64(st, 17, (sqlite3_int64)s_hd->first) ||
      sqlite3_bind_int(st, 18, (int)s_hd->used) || sqlite3_bind_int(st, 19, (int)required)) return 0;
  uint8_t *p = s_hd->raw + s_hd->used;
  hd_identity(r->tenant_id, r->endpoint_id, r->pid, start, birth, seq,
              r->type, r->event_id, ts, p);
  p += 32;
  for (int i = 0; i < HD_FIELDS; ++i) {
    memcpy(p, v[i], lengths[i]);
    p += lengths[i];
    *p++ = 0;
  }
  s_hd->used += required;
  return 1;
}

/* Scratch is shared with the writer only while the evidence lock is held.
 * A read first commits its writer and always drops the decoded cache on exit. */
static int hd_unpack(sqlite3 *db, sqlite3_stmt *st, const char *tenant, const char *endpoint,
                     const char *fields[HD_FIELDS]) {
  for (int i = 0; i < 13; ++i) {
    if (i == 2 || i == 11 || i == 12) {
      if (sqlite3_column_type(st, i) != SQLITE_TEXT) return 0;
      const char *s = (const char *)sqlite3_column_text(st, i);
      int n = sqlite3_column_bytes(st, i);
      if (!s || n < 0 || (unsigned)n >= (i == 2 ? EDR_BR_ID_LEN : 32) ||
          memchr(s, 0, (size_t)n)) return 0;
    } else if (sqlite3_column_type(st, i) != SQLITE_INTEGER) return 0;
  }
  uint64_t block = (uint64_t)sqlite3_column_int64(st, 6);
  uint64_t pos = (uint64_t)sqlite3_column_int64(st, 7);
  uint64_t size = (uint64_t)sqlite3_column_int64(st, 8);
  uint64_t seq = (uint64_t)sqlite3_column_int64(st, 0);
  if (!block || block > seq || !seq || seq > INT64_MAX || size < 32u + HD_FIELDS ||
      (uint64_t)sqlite3_column_int64(st, 9) > UINT32_MAX ||
      size > HD_RAW || pos > HD_RAW - size) return 0;
  int keep_open = (db == s_ordinary_history.db && s_ordinary_history.db != NULL);
  if ((!s_hd->used || s_hd->first != block) && !hd_core_read_block(s_hd, db, block, keep_open)) return 0;
  if (pos + size > s_hd->used) return 0;
  const uint8_t *p = s_hd->raw + pos, *end = p + size;
  uint8_t expected[32];
  hd_identity(tenant, endpoint, (uint32_t)sqlite3_column_int64(st, 9),
              (const char *)sqlite3_column_text(st, 11), (const char *)sqlite3_column_text(st, 12),
              seq, (uint32_t)sqlite3_column_int64(st, 1), (const char *)sqlite3_column_text(st, 2),
              sqlite3_column_int64(st, 3), expected);
  if (CRYPTO_memcmp(p, expected, 32)) return 0;
  p += 32;
  for (int i = 0; i < HD_FIELDS; ++i) {
    const uint8_t *nul = memchr(p, 0, (size_t)(end - p));
    if (!nul || (unsigned)(nul - p) >= hd_caps[i]) return 0;
    fields[i] = (const char *)p;
    p = nul + 1;
  }
  return p == end;
}

#endif /* EDR_DUAL_HISTORY */
