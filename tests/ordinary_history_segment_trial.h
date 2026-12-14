/* Offline POSIX trial only. One SQLCipher writer owns the cursor. The caller
 * commits its ordinary_events row with the cursor or rolls back both. A
 * rollback may leave unreferenced ciphertext; it never frees a committed byte. */
#ifndef EDR_ORDINARY_HISTORY_SEGMENT_TRIAL_H
#define EDR_ORDINARY_HISTORY_SEGMENT_TRIAL_H
#if !defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING) || defined(_WIN32)
#error "The bounded segment trial is only for isolated POSIX cache tests"
#endif

#include <fcntl.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <zstd.h>

enum {
  HS_SLOT = 65536, HS_BYTES = 4 * HS_SLOT, HS_START = 32, HS_PAGE = 4096,
  HS_HEADER = 16, HS_MAX_TEXT = 4161, HS_MAX_ID = 47, HS_LOC = 58
};

typedef struct {
  uint8_t key[32];
  char path[PATH_MAX];
} HistorySegmentReader;

static void hs_free(void *ptr) {
  HistorySegmentReader *reader = ptr;
  OPENSSL_cleanse(reader->key, sizeof(reader->key));
  sqlite3_free(reader);
}

static void hs_be(uint8_t *out, uint64_t n, unsigned bytes) {
  while (bytes) {
    out[--bytes] = (uint8_t)n;
    n >>= 8;
  }
}

/* Change only the granularity of physical reservations. Frame boundaries and
 * the overall append budget stay identical across the segment variants. */
static unsigned hs_unit(void) {
  const char *value = getenv("EDR_TEST_HISTORY_GROW");
  return value && !strcmp(value, "page") ? HS_PAGE : HS_SLOT;
}

static const char *hs_format(void) {
  return hs_unit() == HS_PAGE ? "HSP1" : "HST1";
}

/* Authenticate the append position even when an in-range SQL value changes. */
static int hs_guard(const uint8_t key[32], const uint8_t id[16], unsigned tail, uint8_t mac[32]) {
  uint8_t msg[24];
  memcpy(msg, hs_format(), 4);
  memcpy(msg + 4, id, 16);
  hs_be(msg + 20, tail, 4);
  return HMAC(EVP_sha256(), key, 32, msg, sizeof(msg), mac, NULL) != NULL;
}

static int hs_state(sqlite3 *db, const uint8_t key[32], uint8_t id[16], unsigned *tail) {
  sqlite3_stmt *s = NULL;
  int ok = sqlite3_prepare_v2(db, "SELECT id,tail,file_id,guard FROM main.history_segment_state",
                              -1, &s, NULL) == SQLITE_OK &&
           sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int64(s, 0) == 1 &&
           sqlite3_column_type(s, 1) == SQLITE_INTEGER &&
           sqlite3_column_int64(s, 1) >= HS_START && sqlite3_column_int64(s, 1) <= HS_BYTES &&
           sqlite3_column_type(s, 2) == SQLITE_BLOB && sqlite3_column_bytes(s, 2) == 16 &&
           sqlite3_column_type(s, 3) == SQLITE_BLOB && sqlite3_column_bytes(s, 3) == 16;
  if (ok) {
    uint8_t mac[32];
    *tail = (unsigned)sqlite3_column_int(s, 1);
    memcpy(id, sqlite3_column_blob(s, 2), 16);
    ok = hs_guard(key, id, *tail, mac) &&
         !CRYPTO_memcmp(mac, sqlite3_column_blob(s, 3), 16) && sqlite3_step(s) == SQLITE_DONE;
  }
  return sqlite3_finalize(s) == SQLITE_OK && ok;
}

static int hs_save(sqlite3 *db, const uint8_t key[32], const uint8_t id[16],
                   unsigned prev, unsigned next) {
  sqlite3_stmt *s = NULL;
  uint8_t mac[32];
  const char *sql = prev ?
      "UPDATE main.history_segment_state SET tail=?1,guard=?2 WHERE id=1 AND file_id=?3 AND tail=?4" :
      "INSERT INTO main.history_segment_state(id,tail,guard,file_id) VALUES(1,?1,?2,?3)";
  int ok = hs_guard(key, id, next, mac) && sqlite3_prepare_v2(db, sql, -1, &s, NULL) == SQLITE_OK &&
           sqlite3_bind_int(s, 1, (int)next) == SQLITE_OK &&
           sqlite3_bind_blob(s, 2, mac, 16, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_blob(s, 3, id, 16, SQLITE_STATIC) == SQLITE_OK &&
           (!prev || sqlite3_bind_int(s, 4, (int)prev) == SQLITE_OK) &&
           sqlite3_step(s) == SQLITE_DONE && sqlite3_changes(db) == 1;
  return sqlite3_finalize(s) == SQLITE_OK && ok;
}

static int hs_path(char path[PATH_MAX], const char *index_path) {
  int n = snprintf(path, PATH_MAX, "%s.segments", index_path);
  return n > 0 && n < PATH_MAX;
}

static int hs_incremental(void) {
  const char *value = getenv("EDR_TEST_HISTORY_GROW");
  return value && (!strcmp(value, "1") || !strcmp(value, "page"));
}

static int hs_all_zero(int fd, unsigned start, unsigned limit) {
  static const uint8_t zero[4096] = {0};
  uint8_t block[sizeof(zero)];
  for (unsigned pos = start; pos < limit; pos += sizeof(block)) {
    size_t n = limit - pos < sizeof(block) ? limit - pos : sizeof(block);
    if (pread(fd, block, n, pos) != (ssize_t)n || memcmp(block, zero, n)) return 0;
  }
  return 1;
}

/* Append only beyond the physical end, including after a short reservation
 * write. No committed byte can be filled in by this operation. */
static int hs_reserve(int fd, unsigned start, unsigned limit) {
  static const uint8_t zero[16384] = {0};
  if (limit % hs_unit() || start >= limit || limit > HS_BYTES) return 0;
  for (unsigned pos = start; pos < limit; pos += sizeof(zero)) {
    size_t n = limit - pos < sizeof(zero) ? limit - pos : sizeof(zero);
    if (pwrite(fd, zero, n, pos) != (ssize_t)n) return 0;
  }
  return fsync(fd) == 0;
}

static int hs_open(const char *path, const uint8_t id[16], int writable, unsigned tail, unsigned required) {
  int fd = open(path, (writable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
  if (fd < 0) return -1;
  struct stat st;
  uint8_t header[HS_START], expected[HS_START] = {0};
  memcpy(expected, hs_format(), 4);
  memcpy(expected + 4, id, 16);
  if (!fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1 &&
      st.st_size >= tail && st.st_size <= HS_BYTES &&
      pread(fd, header, HS_START, 0) == HS_START && !memcmp(header, expected, HS_START)) {
    unsigned end = (unsigned)st.st_size, unit = hs_unit(), complete = end - end % unit;
    /* A torn extension above the authenticated prefix cannot hide committed
     * rows. Only the writer can finish it, and only if the suffix is blank. */
    if (tail <= complete) {
      if (required <= complete && (!writable || complete == end)) return fd;
      if (writable && hs_incremental() && required <= HS_BYTES && required <= complete + HS_SLOT) {
        unsigned next = required > complete ? ((required + unit - 1) / unit) * unit : complete + unit;
        if (hs_all_zero(fd, complete, end) && hs_reserve(fd, end, next)) return fd;
      }
    }
  }
  close(fd);
  return -1;
}

/* The initial allocation can reach disk before SQLite publishes its first
 * state row. Only an empty, private, completely initialized file is eligible.
 * Never truncate or overwrite an unknown artifact to make startup succeed. */
static int hs_empty_reservation(int fd, unsigned capacity, uint8_t header[HS_START]) {
  struct stat st;
  static const uint8_t zero[16] = {0};
  if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_uid != geteuid() ||
      (st.st_mode & 0077) || st.st_size != capacity || pread(fd, header, HS_START, 0) != HS_START ||
      memcmp(header, hs_format(), 4) || !memcmp(header + 4, zero, 16) || memcmp(header + 20, zero, 12)) return 0;
  return hs_all_zero(fd, HS_START, capacity) && fsync(fd) == 0;
}

static int hs_create(sqlite3 *db, const char *path, const uint8_t key[32]) {
  sqlite3_stmt *s = NULL;
  int empty = sqlite3_prepare_v2(db, "SELECT 1 FROM main.ordinary_events LIMIT 1", -1,
                                 &s, NULL) == SQLITE_OK && sqlite3_step(s) == SQLITE_DONE;
  if (sqlite3_finalize(s) != SQLITE_OK || !empty) return 0;
  uint8_t header[HS_START] = {0};
  memcpy(header, hs_format(), 4);
  if (RAND_bytes(header + 4, 16) != 1) return 0;
  unsigned capacity = hs_incremental() ? hs_unit() : HS_BYTES;
  int fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
  int ok;
  if (fd >= 0) {
    ok = hs_reserve(fd, 0, capacity) && pwrite(fd, header, HS_START, 0) == HS_START && !fsync(fd);
  } else {
    if (errno != EEXIST) return 0;
    fd = open(path, O_RDWR | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return 0;
    ok = hs_empty_reservation(fd, capacity, header);
  }
  if (close(fd) || !ok) return 0;
  char dir[PATH_MAX];
  strcpy(dir, path);
  char *slash = strrchr(dir, '/');
  if (slash) *(slash == dir ? dir + 1 : slash) = '\0';
  fd = open(slash ? dir : ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return 0;
  ok = !fsync(fd);
  if (close(fd) || !ok) return 0;
  return sqlite3_exec(db, "CREATE TABLE main.history_segment_state("
                      "id INTEGER PRIMARY KEY CHECK(id=1),tail INTEGER NOT NULL,"
                      "file_id BLOB NOT NULL,guard BLOB NOT NULL)", NULL, NULL, NULL) == SQLITE_OK &&
         hs_save(db, key, header + 4, 0, HS_START);
}

static int hs_hex(const char *s, unsigned n, unsigned *out) {
  unsigned v = 0;
  for (unsigned i = 0; i < n; ++i) {
    unsigned c = (unsigned char)s[i];
    if (c >= '0' && c <= '9') c -= '0';
    else if (c >= 'a' && c <= 'f') c -= 'a' - 10;
    else return 0;
    v = (v << 4) | c;
  }
  if (out) *out = v;
  return 1;
}

static int hs_envelope(const char *s, unsigned n) {
  return n >= 65 && n <= HS_MAX_TEXT && (n & 1u) && !memcmp(s, "enc:v1:", 7) &&
         s[31] == ':' && s[n - 33] == ':' && hs_hex(s + 7, 24, NULL) &&
         hs_hex(s + 32, n - 65, NULL) && hs_hex(s + n - 32, 32, NULL);
}

/* Frame = HS01 || random 12-byte nonce || ciphertext. The expected GCM
 * tag stays in the SQLCipher locator, never alongside a replaceable frame. */
static int hs_cipher(int encrypt, const uint8_t key[32], const uint8_t id[16], unsigned offset,
                     unsigned size, unsigned plain, uint64_t seq, const char *source,
                     const uint8_t *nonce, const uint8_t *in, uint8_t *out, uint8_t tag[16]) {
  uint8_t aad[42 + HS_MAX_ID] = "HS01";
  size_t n = strlen(source);
  if (!n || n > HS_MAX_ID || !seq || seq > INT64_MAX) return 0;
  memcpy(aad + 4, id, 16);
  hs_be(aad + 20, offset, 4);
  hs_be(aad + 24, size, 4);
  hs_be(aad + 28, plain, 4);
  hs_be(aad + 32, seq, 8);
  hs_be(aad + 40, n, 2);
  memcpy(aad + 42, source, n);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len, final;
  int ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, nonce, encrypt) == 1 &&
           EVP_CipherUpdate(ctx, NULL, &len, aad, (int)(42 + n)) == 1 &&
           EVP_CipherUpdate(ctx, out, &len, in, (int)size) == 1 && len == (int)size &&
           (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag) == 1) &&
           EVP_CipherFinal_ex(ctx, out + len, &final) == 1 && !final &&
           (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1);
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

static int history_segment_append(sqlite3 *db, const char *index_path, const uint8_t key[32],
                                  uint64_t seq, const char *source_event_id, const char *encrypted,
                                  char *locator, size_t cap) {
  if (!locator || !cap) return -1;
  *locator = 0;
  char path[PATH_MAX];
  uint8_t id[16], tag[16], compressed[ZSTD_COMPRESSBOUND(HS_MAX_TEXT)];
  uint8_t frame[HS_HEADER + sizeof(compressed)] = "HS01";
  unsigned tail;
  if (cap <= HS_LOC || !db || !key || !index_path || !*index_path || !source_event_id || !encrypted ||
      sqlite3_get_autocommit(db) || sqlite3_txn_state(db, "main") != SQLITE_TXN_WRITE ||
      !hs_path(path, index_path) || !hs_state(db, key, id, &tail)) return -1;
  size_t n = strlen(encrypted);
  if (n > HS_MAX_TEXT || !hs_envelope(encrypted, (unsigned)n)) return -1;
  size_t z = ZSTD_compress(compressed, sizeof(compressed), encrypted, n, 1);
  if (ZSTD_isError(z)) return -1;
  unsigned size = (unsigned)z, total = size + HS_HEADER, off = tail;
  if (off % HS_SLOT + total > HS_SLOT) off += HS_SLOT - off % HS_SLOT;
  if (off + total > HS_BYTES || RAND_bytes(frame + 4, 12) != 1 ||
      !hs_cipher(1, key, id, off, size, (unsigned)n, seq, source_event_id, frame + 4,
                 compressed, frame + HS_HEADER, tag)) return -1;
  int fd = hs_open(path, id, 1, tail, off + total);
  if (fd < 0) return -1;
  int ok = pwrite(fd, frame, total, off) == (ssize_t)total && !fsync(fd);
  if (close(fd) || !ok || !hs_save(db, key, id, tail, off + total)) return -1;
  snprintf(locator, cap, "seg:v1:%08x:%04x:%04x:", off, size, (unsigned)n);
  for (unsigned i = 0; i < 16; ++i) snprintf(locator + 26 + i * 2, 3, "%02x", tag[i]);
  return 0;
}

static int hs_read(sqlite3 *db, const HistorySegmentReader *reader, sqlite3_value **args,
                   char text[HS_MAX_TEXT]) {
  if (sqlite3_value_type(args[0]) != SQLITE_TEXT || sqlite3_value_bytes(args[0]) != HS_LOC ||
      sqlite3_value_type(args[1]) != SQLITE_INTEGER || sqlite3_value_int64(args[1]) <= 0 ||
      sqlite3_value_type(args[2]) != SQLITE_TEXT || sqlite3_value_bytes(args[2]) > HS_MAX_ID) return 0;
  const char *loc = (const char *)sqlite3_value_text(args[0]);
  const char *src = (const char *)sqlite3_value_text(args[2]);
  uint8_t id[16], tag[16], compressed[ZSTD_COMPRESSBOUND(HS_MAX_TEXT)];
  uint8_t frame[HS_HEADER + sizeof(compressed)];
  unsigned off, size, n, tail;
  if (!loc || !src || (int)strlen(src) != sqlite3_value_bytes(args[2]) ||
      memcmp(loc, "seg:v1:", 7) || loc[15] != ':' || loc[20] != ':' || loc[25] != ':' ||
      !hs_hex(loc + 7, 8, &off) || !hs_hex(loc + 16, 4, &size) || !hs_hex(loc + 21, 4, &n) ||
      !size || size > sizeof(compressed) || n < 65 || n > HS_MAX_TEXT ||
      off < HS_START || off > HS_BYTES || off % HS_SLOT + HS_HEADER + size > HS_SLOT ||
      !hs_state(db, reader->key, id, &tail) || off + HS_HEADER + size > tail) return 0;
  for (unsigned i = 0; i < 16; ++i) {
    unsigned byte;
    if (!hs_hex(loc + 26 + i * 2, 2, &byte)) return 0;
    tag[i] = (uint8_t)byte;
  }
  int fd = hs_open(reader->path, id, 0, tail, tail);
  if (fd < 0) return 0;
  int ok = pread(fd, frame, HS_HEADER + size, off) == (ssize_t)(HS_HEADER + size);
  if (close(fd) || !ok || memcmp(frame, "HS01", 4) ||
      !hs_cipher(0, reader->key, id, off, size, n, (uint64_t)sqlite3_value_int64(args[1]),
                 src, frame + 4, frame + HS_HEADER, compressed, tag) ||
      ZSTD_getFrameContentSize(compressed, size) != n ||
      ZSTD_findFrameCompressedSize(compressed, size) != size ||
      ZSTD_decompress(text, n, compressed, size) != n || !hs_envelope(text, n)) return 0;
  return (int)n;
}

static void hs_sql_read(sqlite3_context *ctx, int argc, sqlite3_value **args) {
  char text[HS_MAX_TEXT];
  int n = argc == 3 ? hs_read(sqlite3_context_db_handle(ctx), sqlite3_user_data(ctx), args, text) : 0;
  if (n) sqlite3_result_text(ctx, text, n, SQLITE_TRANSIENT);
  else sqlite3_result_error(ctx, "ordinary history segment unavailable or invalid", -1);
}

static int history_segment_register(sqlite3 *db, const char *index_path,
                                    const uint8_t key[32], int writable) {
  if (!db || !index_path || !*index_path || !key || !sqlite3_get_autocommit(db)) return -1;
  char path[PATH_MAX];
  if (!hs_path(path, index_path)) return -1;
  if (writable) {
    if (sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK) return -1;
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(db, "SELECT 1 FROM main.sqlite_master WHERE name='history_segment_state'",
                                -1, &s, NULL) == SQLITE_OK ? sqlite3_step(s) : SQLITE_ERROR;
    if (sqlite3_finalize(s) != SQLITE_OK || (rc != SQLITE_ROW && (rc != SQLITE_DONE ||
        !hs_create(db, path, key))) || sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) != SQLITE_OK) {
      sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
      return -1;
    }
  }
  unsigned tail;
  uint8_t id[16];
  if (!hs_state(db, key, id, &tail)) return -1;
  int fd = hs_open(path, id, writable, tail, tail);
  if (fd < 0 || close(fd)) return -1;
  HistorySegmentReader *reader = sqlite3_malloc((int)sizeof(*reader));
  if (!reader) return -1;
  memcpy(reader->key, key, 32);
  strcpy(reader->path, path);
  if (sqlite3_create_function_v2(db, "history_segment_read", 3, SQLITE_UTF8 | SQLITE_DIRECTONLY,
                                 reader, hs_sql_read, NULL, NULL, hs_free) != SQLITE_OK) return -1;
  if (writable) {
    /* An older, authentic (tail, guard) pair must not authorize overwriting
     * newer committed rows. Rowids increase with this append-only writer.
     * A reader, by contrast, should only verify frames in its own scope. */
    sqlite3_stmt *s = NULL;
    int rc = sqlite3_prepare_v2(db,
        "SELECT history_segment_read(cmdline,host_seq,source_event_id) FROM main.ordinary_events "
        "WHERE cmdline GLOB 'seg:v1:*' ORDER BY rowid DESC LIMIT 1", -1,
        &s, NULL) == SQLITE_OK ? sqlite3_step(s) : SQLITE_ERROR;
    if (sqlite3_finalize(s) != SQLITE_OK || (rc != SQLITE_ROW && rc != SQLITE_DONE)) {
      sqlite3_create_function(db, "history_segment_read", 3, SQLITE_UTF8, NULL, NULL, NULL, NULL);
      return -1;
    }
  }
  return 0;
}
#endif
