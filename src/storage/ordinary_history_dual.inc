/* Ordinary history only. The primary evidence lock serializes writer, GC and
 * signed readers. SQLCipher owns visibility. A frame is durable before its
 * directory and events commit together. No reader scans an uncommitted tail. */
#if defined(EDR_HAVE_SQLCIPHER) && defined(EDR_HAVE_ZSTD) && defined(EDR_HAVE_FIELD_AES_GCM)
#define EDR_DUAL_HISTORY 1
#include <openssl/hmac.h>
#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#endif

/* 64 MiB ordinary cap: 32 MiB directory, 28 MiB on-demand segments, 4 MiB
 * for WAL, SHM and checkpoint headroom. Never spill an open 32-row batch. */
enum {
  HD_SEG = 128 * 1024, HD_RAW = 64 * 1024, HD_RESERVED = 28 * 1024 * 1024,
  HD_SLOTS = HD_RESERVED / HD_SEG, HD_PAGE = 4096, HD_PAGES = 8192,
  HD_NONCE = 12, HD_TAG = 16, HD_PREFIX = 24, HD_FIELDS = 9,
  HD_FRAME = HD_NONCE + ZSTD_COMPRESSBOUND(HD_RAW) + HD_TAG
};
_Static_assert(HD_FRAME + HD_PREFIX < HD_SEG, "history frame exceeds segment");
_Static_assert(HD_PAGES * HD_PAGE + HD_RESERVED + 4194304 == ORDINARY_HISTORY_DEFAULT_QUOTA,
               "ordinary history storage accounting");

typedef struct {
  uint8_t raw[HD_RAW], frame[HD_FRAME], key[32], prefix[HD_PREFIX];
  char path[sizeof(s_ordinary_history.path) + sizeof(".segments")];
  unsigned used;
  uint64_t first, staged;
} HistoryDual;
static HistoryDual *s_hd;

static void hd_reset_batch(void) {
  if (s_hd) {
    OPENSSL_cleanse(s_hd->raw, s_hd->used);
    s_hd->first = s_hd->used = s_hd->staged = 0;
  }
}

static void hd_close(void) {
  if (s_hd) {
    OPENSSL_cleanse(s_hd, sizeof(*s_hd));
    free(s_hd);
    s_hd = NULL;
  }
}

static int hd_sync(FILE *fp) {
  if (fflush(fp)) return 0;
#ifdef _WIN32
  return _commit(_fileno(fp)) == 0;
#else
  return fsync(fileno(fp)) == 0;
#endif
}

/* The segment file is private to this cache. Refuse reparse points, hard
 * links, devices and aliases. Only the first writer may create the file. */
static FILE *hd_file(int create, int writable, unsigned *bytes, int first) {
  int fd;
#ifdef _WIN32
  wchar_t wide[sizeof(s_hd->path)];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, s_hd->path, -1,
                            wide, (int)(sizeof(wide) / sizeof(*wide)))) return NULL;
  HANDLE h = CreateFileW(wide, writable ? GENERIC_READ | GENERIC_WRITE : GENERIC_READ,
                         FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, create ? CREATE_NEW : OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (h == INVALID_HANDLE_VALUE) return NULL;
  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
      info.nNumberOfLinks != 1 || info.nFileSizeHigh || info.nFileSizeLow > HD_RESERVED) {
    CloseHandle(h);
    return NULL;
  }
  *bytes = info.nFileSizeLow;
  fd = _open_osfhandle((intptr_t)h, _O_BINARY | (writable ? _O_RDWR : _O_RDONLY));
  if (fd < 0) { CloseHandle(h); return NULL; }
  FILE *fp = _fdopen(fd, writable ? "r+b" : "rb");
  if (!fp) _close(fd);
#else
  fd = open(s_hd->path, (writable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_NONBLOCK |
            (create ? O_CREAT | O_EXCL : 0), 0600);
  if (fd < 0) return NULL;
  struct stat info;
  if (fstat(fd, &info) || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
      info.st_size < 0 || info.st_size > HD_RESERVED) {
    close(fd);
    return NULL;
  }
  *bytes = (unsigned)info.st_size;
  FILE *fp = fdopen(fd, writable ? "r+b" : "rb");
  if (!fp) close(fd);
#endif
  if (!fp || create) return fp;
  uint8_t prefix[HD_PREFIX];
  unsigned n = first && *bytes < HD_PREFIX ? *bytes : HD_PREFIX;
  if (fread(prefix, 1u, n, fp) != n || CRYPTO_memcmp(prefix, s_hd->prefix, n)) {
    fclose(fp);
    return NULL;
  }
  return fp;
}

static int hd_reserve(FILE *fp, unsigned old, unsigned next) {
  static const uint8_t zeros[16384] = {0};
  if (old >= next || next > HD_RESERVED || next - old > HD_SEG || next % HD_SEG ||
      edr_storage_physical_admit(s_hd->path, HD_SEG, 0, NULL) ||
      fseek(fp, (long)old, SEEK_SET)) return 0;
  for (unsigned n = old; n < next; n += sizeof(zeros)) {
    size_t take = next - n < sizeof(zeros) ? next - n : sizeof(zeros);
    if (fwrite(zeros, 1u, take, fp) != take) return 0;
  }
  return 1;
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

static int hd_scalar(sqlite3 *db, const char *sql, sqlite3_int64 *out) {
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
           sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER;
  if (ok) *out = sqlite3_column_int64(st, 0);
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
  sqlite3_int64 live, occupied;
  if (!hd_scalar(db, "SELECT page_count-freelist_count FROM pragma_page_count,pragma_freelist_count",
                 &live)) return -1;
  /* Keep append room until the next bounded 64-write cleanup cycle. */
  if (live > HD_PAGES - 256) return 1;
  if (s_status.ordinary_history_segments < HD_SLOTS - 16) return 0;
  if (!hd_scalar(db, "SELECT count(DISTINCT address / 131072) FROM history_blocks", &occupied)) return -1;
  return occupied >= HD_SLOTS - 16;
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
    memcpy(s_hd->prefix+8, sqlite3_column_blob(st, 0), 16);
    ok = sqlite3_step(st) == SQLITE_DONE;
  }
  if (sqlite3_finalize(st) != SQLITE_OK || !ok) return 0;
  st = NULL;
  ok = sqlite3_prepare_v2(db, "SELECT coalesce(sum(frame_bytes),0),coalesce(max(address+frame_bytes),0)"
                          " FROM history_blocks", -1, &st, NULL) == SQLITE_OK &&
       sqlite3_step(st) == SQLITE_ROW;
  uint64_t used = ok ? (uint64_t)sqlite3_column_int64(st, 0) : 0;
  uint64_t end = ok ? (uint64_t)sqlite3_column_int64(st, 1) : 0;
  if (sqlite3_finalize(st) != SQLITE_OK || !ok || used > end || end > HD_RESERVED) return 0;
  sqlite3_int64 any = 1;
  if (!end && !hd_scalar(db, "SELECT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='ordinary_events')"
                             " OR EXISTS(SELECT 1 FROM ordinary_events)", &any)) return 0;
  int first = !end && !any;
  int present = history_probe_file(s_hd->path, NULL, 0);
  if (present < 0 || (!present && !first)) return 0;
  if (!present && !writable) return 1;
  unsigned bytes;
  FILE *file = hd_file(!present, writable, &bytes, first);
  if (!file) return 0;
  /* A crash while reserving the first or next slot may leave a short
   * unreferenced tail. Never extend across a short COMMITTED slot. A
   * reader ignores uncommitted bytes, while the writer finishes the
   * reservation from EOF, never by truncating or rewriting evidence. */
  ok = bytes - bytes % HD_SEG >= end;
  if (ok && writable && (!bytes || bytes % HD_SEG)) {
    unsigned next = (bytes / HD_SEG + 1u) * HD_SEG;
    if (bytes < HD_PREFIX) {
      ok = first && !fseek(file, (long)bytes, SEEK_SET) &&
           fwrite(s_hd->prefix+bytes, 1, HD_PREFIX-bytes, file) == HD_PREFIX-bytes;
      bytes = HD_PREFIX;
    }
    ok = ok && hd_reserve(file, bytes, next) && hd_sync(file);
    bytes = next;
  }
  if (fclose(file) || !ok) return 0;
  s_status.ordinary_history_segments = bytes / HD_SEG;
  s_status.ordinary_history_segment_bytes = bytes;
  s_status.ordinary_history_segment_used = used;
  return 1;
}

static int hd_open(sqlite3 *db, int create, int writable) {
  if (!hd_key(db)) return 0;
  sqlite3_int64 value;
  if (!create && (!hd_scalar(db, "PRAGMA application_id", &value) || value != 0x45444831 ||
                  !hd_scalar(db, "PRAGMA user_version", &value) || value != 1)) return 0;
  if (writable) {
    if (sqlite3_exec(db, "PRAGMA auto_vacuum=INCREMENTAL;PRAGMA journal_mode=WAL;"
                     "PRAGMA synchronous=FULL;PRAGMA wal_autocheckpoint=128;PRAGMA journal_size_limit=0;"
                     "PRAGMA foreign_keys=ON;PRAGMA cache_size=-2048;PRAGMA cache_spill=OFF;",
                     NULL, NULL, NULL) != SQLITE_OK ||
        !hd_scalar(db, "PRAGMA max_page_count=8192", &value) || value != HD_PAGES ||
        !hd_scalar(db, "SELECT CAST(page_size AS INT) FROM pragma_page_size", &value) || value != HD_PAGE ||
        !hd_scalar(db, "PRAGMA synchronous", &value) || value != 2 ||
        !hd_scalar(db, "PRAGMA foreign_keys", &value) || value != 1 ||
        !hd_scalar(db, "SELECT journal_mode='wal' FROM pragma_journal_mode", &value) || value != 1 ||
        !hd_scalar(db, "PRAGMA cache_spill", &value) || value ||
        (create && !hd_init(db))) return 0;
    sqlite3_commit_hook(db, hd_admit_commit, db);
  }
  return hd_inventory(db, writable);
}

static void hd_be(uint8_t *p, uint64_t v, unsigned n) {
  while (n) {
    p[--n] = (uint8_t)v;
    v >>= 8;
  }
}

/* Separate HMAC key domains for the two stores. Bind the logical block ID,
 * placement, extents and installation to each tag. Nonces never depend on a
 * transaction's sequence, which may be reused following an aborted commit. */
static int hd_crypt(int encrypt, uint64_t block, unsigned address, unsigned bytes, unsigned raw) {
  uint8_t aad[HD_PREFIX+20];
  memcpy(aad, s_hd->prefix, HD_PREFIX);
  hd_be(aad+HD_PREFIX, block, 8);
  hd_be(aad+HD_PREFIX+8, address, 4);
  hd_be(aad+HD_PREFIX+12, bytes, 4);
  hd_be(aad+HD_PREFIX+16, raw, 4);
  uint8_t *nonce = s_hd->frame, *body = nonce + HD_NONCE, *tag = nonce + bytes - HD_TAG;
  int size = (int)bytes - HD_NONCE - HD_TAG, n, last;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  if (!ctx) return 0;
  int ok = (!encrypt || RAND_bytes(nonce, HD_NONCE) == 1) &&
           EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, s_hd->key, nonce, encrypt) == 1 &&
           EVP_CipherUpdate(ctx, NULL, &n, aad, sizeof(aad)) == 1 &&
           EVP_CipherUpdate(ctx, body, &n, body, size) == 1 && n == size &&
           (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, HD_TAG, tag) == 1) &&
           EVP_CipherFinal_ex(ctx, body+n, &last) == 1 && last == 0 &&
           (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, HD_TAG, tag) == 1);
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

/* A slot becomes reusable only after its last reference was deleted and
 * committed by the ordinary-history TTL/capacity owner. Never publish a
 * directory for a write before its data and reservation have been synced. */
static int hd_next(sqlite3 *db, unsigned bytes, unsigned *address) {
  sqlite3_int64 tail;
  if (!hd_scalar(db, "SELECT coalesce((SELECT address+frame_bytes FROM history_blocks "
                     "ORDER BY id DESC LIMIT 1),24)", &tail) ||
      tail < HD_PREFIX || tail > HD_RESERVED) return 0;
  /* Exactly at a boundary the following slot may still be live. */
  if ((tail % HD_SEG) && (tail % HD_SEG) + bytes <= HD_SEG) {
    *address = (unsigned)tail;
    return 1;
  }
  sqlite3_stmt *slots = NULL;
  if (sqlite3_prepare_v2(db, "SELECT 1 FROM history_blocks WHERE address>=?1 "
                             "AND address<?2 LIMIT 1", -1, &slots, NULL) != SQLITE_OK) return 0;
  int found = 0;
  for (unsigned step = 1; step <= HD_SLOTS; ++step) {
    unsigned base = (((unsigned)(tail - 1) / HD_SEG + step) % HD_SLOTS) * HD_SEG;
    if (sqlite3_reset(slots) || sqlite3_bind_int(slots, 1, (int)base) ||
        sqlite3_bind_int(slots, 2, (int)(base+HD_SEG))) break;
    int rc = sqlite3_step(slots);
    if (rc == SQLITE_DONE) {
      *address = base ? base : HD_PREFIX;
      found = 1;
      break;
    }
    if (rc != SQLITE_ROW) break;
  }
  return sqlite3_finalize(slots) == SQLITE_OK && found;
}

static int hd_flush(sqlite3 *db) {
  if (!s_hd->used) return 1;
  if (!s_ordinary_history.in_tx || sqlite3_get_autocommit(db)) return 0;
  size_t packed = ZSTD_compress(s_hd->frame+HD_NONCE, HD_FRAME-HD_NONCE-HD_TAG,
                                s_hd->raw, s_hd->used, 1);
  if (ZSTD_isError(packed)) return 0;
  unsigned bytes = (unsigned)packed + HD_NONCE + HD_TAG, address;
  if (!hd_next(db, bytes, &address) ||
      !hd_crypt(1, s_hd->first, address, bytes, s_hd->used)) return 0;
  unsigned allocated;
  FILE *fp = hd_file(0, 1, &allocated, 0);
  if (!fp) return 0;
  unsigned required = (address / HD_SEG + 1u) * HD_SEG;
  int ok = allocated >= s_status.ordinary_history_segment_bytes &&
           (required <= allocated || hd_reserve(fp, allocated, required)) &&
           !fseek(fp, (long)address, SEEK_SET) &&
           fwrite(s_hd->frame, 1u, bytes, fp) == bytes && hd_sync(fp);
  if (fclose(fp) || !ok) return 0;
  if (required > allocated) allocated = required;
  s_status.ordinary_history_segments = allocated / HD_SEG;
  s_status.ordinary_history_segment_bytes = allocated;
  sqlite3_stmt *ins = NULL;
  ok = sqlite3_prepare_v2(db, "INSERT INTO history_blocks VALUES(?1,?2,?3,?4,?5)",
                          -1, &ins, NULL) == SQLITE_OK &&
       !sqlite3_bind_int64(ins, 1, (sqlite3_int64)s_hd->first) &&
       !sqlite3_bind_int(ins, 2, (int)address) && !sqlite3_bind_int(ins, 3, (int)bytes) &&
       !sqlite3_bind_int(ins, 4, (int)s_hd->used) &&
       !sqlite3_bind_blob(ins, 5, s_hd->frame+bytes-HD_TAG, HD_TAG, SQLITE_STATIC) &&
       sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 1;
  if (sqlite3_finalize(ins) != SQLITE_OK || !ok) return 0;
  s_hd->staged += bytes;
  OPENSSL_cleanse(s_hd->raw, s_hd->used);
  s_hd->used = 0;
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
      n = evidence_field_prefix(v[i], n, hd_caps[i]-1);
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

static int hd_read_block(sqlite3 *db, uint64_t block) {
  hd_reset_batch();
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(db, "SELECT address,frame_bytes,decoded_bytes,tag FROM history_blocks "
                             "WHERE id=?1", -1, &st, NULL) != SQLITE_OK) return 0;
  int ok = !sqlite3_bind_int64(st, 1, (sqlite3_int64)block) &&
           sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
           sqlite3_column_type(st, 1) == SQLITE_INTEGER && sqlite3_column_type(st, 2) == SQLITE_INTEGER &&
           sqlite3_column_type(st, 3) == SQLITE_BLOB && sqlite3_column_bytes(st, 3) == HD_TAG;
  unsigned address = 0, bytes = 0, raw = 0;
  uint8_t tag[HD_TAG];
  if (ok) {
    sqlite3_int64 a = sqlite3_column_int64(st, 0), b = sqlite3_column_int64(st, 1);
    sqlite3_int64 n = sqlite3_column_int64(st, 2);
    ok = a >= HD_PREFIX && a < HD_RESERVED && b > HD_NONCE + HD_TAG && b <= HD_FRAME &&
         a % HD_SEG + b <= HD_SEG && n > 0 && n <= HD_RAW;
    address = (unsigned)a;
    bytes = (unsigned)b;
    raw = (unsigned)n;
    memcpy(tag, sqlite3_column_blob(st, 3), sizeof(tag));
  }
  if (sqlite3_finalize(st) != SQLITE_OK || !ok) return 0;
  unsigned allocated;
  FILE *fp = hd_file(0, 0, &allocated, 0);
  if (!fp) return 0;
  ok = allocated >= s_status.ordinary_history_segment_bytes &&
       !fseek(fp, (long)address, SEEK_SET) &&
       fread(s_hd->frame, 1, bytes, fp) == bytes;
  if (fclose(fp) || !ok || CRYPTO_memcmp(s_hd->frame + bytes - HD_TAG, tag, HD_TAG) ||
      !hd_crypt(0, block, address, bytes, raw)) return 0;
  const void *compressed = s_hd->frame + HD_NONCE;
  size_t len = bytes - HD_NONCE - HD_TAG;
  s_hd->used = raw; /* Clear even a partial decode at read completion. */
  if (ZSTD_getFrameContentSize(compressed, len) != raw ||
      ZSTD_findFrameCompressedSize(compressed, len) != len ||
      ZSTD_decompress(s_hd->raw, raw, compressed, len) != raw) return 0;
  OPENSSL_cleanse(s_hd->frame, bytes);
  s_hd->first = block;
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
  if ((!s_hd->used || s_hd->first != block) && !hd_read_block(db, block)) return 0;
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
    const uint8_t *nul = memchr(p, 0, (size_t)(end-p));
    if (!nul || (unsigned)(nul-p) >= hd_caps[i]) return 0;
    fields[i] = (const char *)p;
    p = nul + 1;
  }
  return p == end;
}

#endif /* EDR_DUAL_HISTORY */
