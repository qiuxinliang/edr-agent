#ifndef EDR_ORDINARY_HISTORY_DUAL_CORE_H
#define EDR_ORDINARY_HISTORY_DUAL_CORE_H

/* Shared segment-handle, Zstd/AES-GCM codec and O(1) slot-bitmap engine for
 * dual-engine ordinary history. Zero on-disk format changes; preserves full
 * compatibility with existing EDROHS01 / user_version=1 stores and readers. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sqlite3.h>
#include <zstd.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <windows.h>
#else
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

/* 64 MiB ordinary cap: 32 MiB directory, 28 MiB on-demand segments, 4 MiB
 * for WAL, SHM and checkpoint headroom. Never spill an open 64-row batch. */
enum {
  HD_SEG = 128 * 1024, HD_RAW = 64 * 1024, HD_RESERVED = 28 * 1024 * 1024,
  HD_SLOTS = HD_RESERVED / HD_SEG, HD_PAGE = 4096, HD_PAGES = 8192,
  HD_NONCE = 12, HD_TAG = 16, HD_PREFIX = 24, HD_FIELDS = 9,
  HD_FRAME = HD_NONCE + ZSTD_COMPRESSBOUND(HD_RAW) + HD_TAG,
  HD_SLOT_WORDS = (HD_SLOTS + 63) / 64
};

typedef int (*HdCoreAdmitFn)(const char *path, uint64_t bytes, void *ctx);

typedef struct {
  uint8_t raw[HD_RAW], frame[HD_FRAME], key[32], prefix[HD_PREFIX];
  char path[4096];
  unsigned used;
  uint64_t first, staged;
  FILE *seg_fp;
  int seg_writable;
  unsigned seg_allocated;
  ZSTD_CCtx *cctx;
  ZSTD_DCtx *dctx;
  EVP_CIPHER_CTX *cipher_ctx;
  sqlite3 *stmt_db;
  sqlite3_stmt *stmt_block_insert;
  sqlite3_stmt *stmt_block_read;
  int alloc_valid;
  uint64_t committed_slot_bits[HD_SLOT_WORDS];
  unsigned committed_tail;
  int staged_alloc_dirty;
  uint64_t staged_slot_bits[HD_SLOT_WORDS];
  unsigned staged_tail;
} HistoryDualCore;

static void hd_core_be(uint8_t *p, uint64_t v, unsigned n) {
  while (n) {
    p[--n] = (uint8_t)v;
    v >>= 8;
  }
}

static unsigned hd_core_popcount64(uint64_t v) {
  unsigned n = 0u;
  while (v) {
    v &= v - 1u;
    ++n;
  }
  return n;
}

static int hd_core_scalar(sqlite3 *db, const char *sql, sqlite3_int64 *out) {
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
           sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER;
  if (ok) *out = sqlite3_column_int64(st, 0);
  return sqlite3_finalize(st) == SQLITE_OK && ok;
}

static void hd_core_invalidate_alloc(HistoryDualCore *hd);

static void hd_core_reset_batch(HistoryDualCore *hd) {
  if (hd) {
    OPENSSL_cleanse(hd->raw, hd->used);
    hd->first = hd->used = hd->staged = 0;
    if (hd->staged_alloc_dirty) hd_core_invalidate_alloc(hd);
  }
}

static void hd_core_invalidate_alloc(HistoryDualCore *hd) {
  if (!hd) return;
  hd->alloc_valid = 0;
  hd->committed_tail = HD_PREFIX;
  memset(hd->committed_slot_bits, 0, sizeof(hd->committed_slot_bits));
  hd->staged_alloc_dirty = 0;
  hd->staged_tail = HD_PREFIX;
  memset(hd->staged_slot_bits, 0, sizeof(hd->staged_slot_bits));
}

static void hd_core_commit_alloc(HistoryDualCore *hd) {
  if (!hd || !hd->staged_alloc_dirty) return;
  memcpy(hd->committed_slot_bits, hd->staged_slot_bits, sizeof(hd->committed_slot_bits));
  hd->committed_tail = hd->staged_tail;
  hd->staged_alloc_dirty = 0;
  hd->alloc_valid = 1;
}

static void hd_core_finalize_stmts(HistoryDualCore *hd) {
  if (!hd) return;
  if (hd->stmt_block_insert) {
    sqlite3_finalize(hd->stmt_block_insert);
    hd->stmt_block_insert = NULL;
  }
  if (hd->stmt_block_read) {
    sqlite3_finalize(hd->stmt_block_read);
    hd->stmt_block_read = NULL;
  }
  hd->stmt_db = NULL;
}

static void hd_core_close_seg(HistoryDualCore *hd) {
  if (!hd) return;
  if (hd->seg_fp) {
    fclose(hd->seg_fp);
    hd->seg_fp = NULL;
  }
  hd->seg_writable = 0;
}

static void hd_core_detach_db(HistoryDualCore *hd, sqlite3 *db, int close_seg) {
  if (!hd) return;
  if (!db || hd->stmt_db == db) hd_core_finalize_stmts(hd);
  if (close_seg) hd_core_close_seg(hd);
}

/* Free handles, prepared statements and contexts BEFORE cleansing the struct. */
static void hd_core_close(HistoryDualCore *hd) {
  if (!hd) return;
  hd_core_finalize_stmts(hd);
  hd_core_close_seg(hd);
  if (hd->cctx) {
    ZSTD_freeCCtx(hd->cctx);
    hd->cctx = NULL;
  }
  if (hd->dctx) {
    ZSTD_freeDCtx(hd->dctx);
    hd->dctx = NULL;
  }
  if (hd->cipher_ctx) {
    EVP_CIPHER_CTX_free(hd->cipher_ctx);
    hd->cipher_ctx = NULL;
  }
  OPENSSL_cleanse(hd, sizeof(*hd));
}

static int hd_core_sync(FILE *fp) {
  if (fflush(fp)) return 0;
#ifdef _WIN32
  return _commit(_fileno(fp)) == 0;
#else
  return fsync(fileno(fp)) == 0;
#endif
}

static int hd_core_verify_handle(FILE *fp, unsigned min_bytes, unsigned *out_bytes) {
  if (!fp) return 0;
#ifdef _WIN32
  int fd = _fileno(fp);
#else
  int fd = fileno(fp);
#endif
  if (fd < 0) return 0;
#ifdef _WIN32
  intptr_t osf = _get_osfhandle(fd);
  if (osf == -1) return 0;
  HANDLE h = (HANDLE)osf;
  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(h) != FILE_TYPE_DISK || !GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) ||
      info.nNumberOfLinks != 1 || info.nFileSizeHigh ||
      info.nFileSizeLow > HD_RESERVED || info.nFileSizeLow < min_bytes) {
    return 0;
  }
  if (out_bytes) *out_bytes = (unsigned)info.nFileSizeLow;
#else
  struct stat info;
  if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode) || info.st_nlink != 1 ||
      info.st_size < (off_t)min_bytes || info.st_size > (off_t)HD_RESERVED) {
    return 0;
  }
  if (out_bytes) *out_bytes = (unsigned)info.st_size;
#endif
  return 1;
}

static FILE *hd_core_open_raw(const HistoryDualCore *hd, int create, int writable,
                              unsigned *bytes, int first) {
  int fd;
#ifdef _WIN32
  wchar_t wide[4096];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, hd->path, -1,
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
  fd = open(hd->path, (writable ? O_RDWR : O_RDONLY) | O_NOFOLLOW | O_NONBLOCK |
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
  if (!fp) return NULL;
  if (setvbuf(fp, NULL, _IONBF, 0) != 0) {
    fclose(fp);
    return NULL;
  }
  if (create) return fp;
  uint8_t prefix[HD_PREFIX];
  unsigned n = first && *bytes < HD_PREFIX ? *bytes : HD_PREFIX;
  if (fseek(fp, 0L, SEEK_SET) != 0 || fread(prefix, 1u, n, fp) != n ||
      CRYPTO_memcmp(prefix, hd->prefix, n)) {
    fclose(fp);
    return NULL;
  }
  return fp;
}

static FILE *hd_core_acquire_seg(HistoryDualCore *hd, int create, int writable, int first,
                                 int keep_open, unsigned min_bytes, unsigned *bytes,
                                 int *is_cached) {
  *is_cached = 0;
  if (hd->seg_fp) {
    if (create) {
      hd_core_close_seg(hd);
      return NULL;
    }
    unsigned actual = 0u;
    if (!hd_core_verify_handle(hd->seg_fp, min_bytes, &actual)) {
      hd_core_close_seg(hd);
      return NULL;
    }
    if (!writable || hd->seg_writable) {
      *bytes = actual;
      *is_cached = 1;
      return hd->seg_fp;
    }
    /* Upgrade cached read-only writer handle to RW. */
    hd_core_close_seg(hd);
  }
  FILE *fp = hd_core_open_raw(hd, create, writable, bytes, first);
  if (!fp) return NULL;
  if (*bytes < min_bytes) {
    fclose(fp);
    return NULL;
  }
  if (keep_open) {
    hd->seg_fp = fp;
    hd->seg_writable = writable;
    *is_cached = 1;
  }
  return fp;
}

static int hd_core_reserve(const HistoryDualCore *hd, FILE *fp, unsigned old, unsigned next,
                           HdCoreAdmitFn admit_fn, void *admit_ctx) {
  static const uint8_t zeros[16384] = {0};
  if (old >= next || next > HD_RESERVED || next - old > HD_SEG || next % HD_SEG ||
      (admit_fn && admit_fn(hd->path, HD_SEG, admit_ctx)) ||
      fseek(fp, (long)old, SEEK_SET)) return 0;
  for (unsigned n = old; n < next; n += sizeof(zeros)) {
    size_t take = next - n < sizeof(zeros) ? next - n : sizeof(zeros);
    if (fwrite(zeros, 1u, take, fp) != take) return 0;
  }
  return 1;
}

static int hd_core_hydrate_alloc(HistoryDualCore *hd, sqlite3 *db) {
  sqlite3_int64 tail = HD_PREFIX;
  if (!hd_core_scalar(db, "SELECT coalesce((SELECT address+frame_bytes FROM history_blocks "
                          "ORDER BY id DESC LIMIT 1),24)", &tail) ||
      tail < HD_PREFIX || tail > HD_RESERVED) {
    return 0;
  }
  uint64_t bits[HD_SLOT_WORDS] = {0};
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(db, "SELECT DISTINCT address / 131072 FROM history_blocks", -1, &st, NULL) != SQLITE_OK)
    return 0;
  int rc;
  int valid = 1;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    sqlite3_int64 slot = sqlite3_column_int64(st, 0);
    if (slot < 0 || slot >= HD_SLOTS) { valid = 0; break; }
    bits[(unsigned)slot >> 6] |= (UINT64_C(1) << ((unsigned)slot & 63u));
  }
  if (sqlite3_finalize(st) != SQLITE_OK || !valid || rc != SQLITE_DONE) return 0;
  memcpy(hd->committed_slot_bits, bits, sizeof(bits));
  hd->committed_tail = (unsigned)tail;
  hd->alloc_valid = 1;
  hd->staged_alloc_dirty = 0;
  return 1;
}

static unsigned hd_core_occupied_slots(const HistoryDualCore *hd) {
  const uint64_t *bits = hd->staged_alloc_dirty ? hd->staged_slot_bits : hd->committed_slot_bits;
  unsigned total = 0u;
  for (unsigned i = 0u; i < HD_SLOT_WORDS; ++i) total += hd_core_popcount64(bits[i]);
  return total;
}

static int hd_core_pressure(HistoryDualCore *hd, sqlite3 *db, unsigned segments) {
  sqlite3_int64 live = 0;
  if (!hd_core_scalar(db, "SELECT page_count-freelist_count FROM pragma_page_count,pragma_freelist_count",
                      &live)) return -1;
  /* Keep append room until the next bounded 64-write cleanup cycle. */
  if (live > HD_PAGES - 256) return 1;
  if (segments < HD_SLOTS - 16) return 0;
  if (!hd->alloc_valid && !hd_core_hydrate_alloc(hd, db)) return -1;
  return hd_core_occupied_slots(hd) >= HD_SLOTS - 16;
}

static int hd_core_crypt(HistoryDualCore *hd, int encrypt, uint64_t block,
                         unsigned address, unsigned bytes, unsigned raw) {
  uint8_t aad[HD_PREFIX + 20];
  memcpy(aad, hd->prefix, HD_PREFIX);
  hd_core_be(aad + HD_PREFIX, block, 8);
  hd_core_be(aad + HD_PREFIX + 8, address, 4);
  hd_core_be(aad + HD_PREFIX + 12, bytes, 4);
  hd_core_be(aad + HD_PREFIX + 16, raw, 4);
  uint8_t *nonce = hd->frame, *body = nonce + HD_NONCE, *tag = nonce + bytes - HD_TAG;
  int size = (int)bytes - HD_NONCE - HD_TAG, n = 0, last = 0;
  if (!hd->cipher_ctx) {
    hd->cipher_ctx = EVP_CIPHER_CTX_new();
    if (!hd->cipher_ctx) return 0;
  }
  EVP_CIPHER_CTX *ctx = hd->cipher_ctx;
  int ok = EVP_CIPHER_CTX_reset(ctx) == 1 &&
           (!encrypt || RAND_bytes(nonce, HD_NONCE) == 1) &&
           EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, hd->key, nonce, encrypt) == 1 &&
           EVP_CipherUpdate(ctx, NULL, &n, aad, sizeof(aad)) == 1 &&
           EVP_CipherUpdate(ctx, body, &n, body, size) == 1 && n == size &&
           (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, HD_TAG, tag) == 1) &&
           EVP_CipherFinal_ex(ctx, body + n, &last) == 1 && last == 0 &&
           (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, HD_TAG, tag) == 1);
  if (EVP_CIPHER_CTX_reset(ctx) != 1) ok = 0;
  OPENSSL_cleanse(aad, sizeof(aad));
  return ok;
}

static int hd_core_next(HistoryDualCore *hd, sqlite3 *db, unsigned bytes, unsigned *address) {
  if (!hd->alloc_valid && !hd_core_hydrate_alloc(hd, db)) return 0;
  if (!hd->staged_alloc_dirty) {
    memcpy(hd->staged_slot_bits, hd->committed_slot_bits, sizeof(hd->staged_slot_bits));
    hd->staged_tail = hd->committed_tail;
    hd->staged_alloc_dirty = 1;
  }
  unsigned tail = hd->staged_tail;
  /* Exactly at a boundary the following slot may still be live. */
  if ((tail % HD_SEG) && (tail % HD_SEG) + bytes <= HD_SEG) {
    *address = tail;
    return 1;
  }
  for (unsigned step = 1u; step <= HD_SLOTS; ++step) {
    unsigned base = (((tail - 1u) / HD_SEG + step) % HD_SLOTS) * HD_SEG;
    unsigned slot = base / HD_SEG;
    if (!(hd->staged_slot_bits[slot >> 6] & (UINT64_C(1) << (slot & 63u)))) {
      *address = base ? base : HD_PREFIX;
      return 1;
    }
  }
  return 0;
}

static int hd_core_inventory(HistoryDualCore *hd, sqlite3 *db, int writable, int keep_open,
                             HdCoreAdmitFn admit_fn, void *admit_ctx,
                             int (*probe_fn)(const char *, unsigned char *, size_t),
                             unsigned *segments_out, unsigned *bytes_out, uint64_t *used_out) {
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(db, "SELECT coalesce(sum(frame_bytes),0),coalesce(max(address+frame_bytes),0)"
                                  " FROM history_blocks", -1, &st, NULL) == SQLITE_OK &&
           sqlite3_step(st) == SQLITE_ROW;
  uint64_t used = ok ? (uint64_t)sqlite3_column_int64(st, 0) : 0;
  uint64_t end = ok ? (uint64_t)sqlite3_column_int64(st, 1) : 0;
  if (sqlite3_finalize(st) != SQLITE_OK || !ok || used > end || end > HD_RESERVED) return 0;
  sqlite3_int64 any = 1;
  if (!end && !hd_core_scalar(db, "SELECT EXISTS(SELECT 1 FROM sqlite_sequence WHERE name='ordinary_events')"
                                  " OR EXISTS(SELECT 1 FROM ordinary_events)", &any)) return 0;
  int first = !end && !any;
  int present = probe_fn ? probe_fn(hd->path, NULL, 0) : -1;
  if (present < 0 || (!present && !first)) return 0;
  if (!present && !writable) {
    if (!hd_core_hydrate_alloc(hd, db)) return 0;
    *segments_out = 0u;
    *bytes_out = 0u;
    *used_out = used;
    hd->seg_allocated = 0u;
    return 1;
  }
  unsigned bytes = 0u;
  int cached = 0;
  FILE *file = hd_core_acquire_seg(hd, !present, writable, first, keep_open, 0u, &bytes, &cached);
  if (!file) return 0;
  ok = bytes - bytes % HD_SEG >= end;
  if (ok && writable && (!bytes || bytes % HD_SEG)) {
    unsigned next = (bytes / HD_SEG + 1u) * HD_SEG;
    if (bytes < HD_PREFIX) {
      ok = first && !fseek(file, (long)bytes, SEEK_SET) &&
           fwrite(hd->prefix + bytes, 1u, HD_PREFIX - bytes, file) == HD_PREFIX - bytes;
      bytes = HD_PREFIX;
    }
    ok = ok && hd_core_reserve(hd, file, bytes, next, admit_fn, admit_ctx) && hd_core_sync(file);
    bytes = next;
  }
  if (!cached) {
    if (fclose(file)) ok = 0;
  } else if (!ok) {
    hd_core_close_seg(hd);
  }
  if (!ok || !hd_core_hydrate_alloc(hd, db)) return 0;
  hd->seg_allocated = bytes;
  *segments_out = bytes / HD_SEG;
  *bytes_out = bytes;
  *used_out = used;
  return 1;
}

static int hd_core_ensure_insert_stmt(HistoryDualCore *hd, sqlite3 *db) {
  if (hd->stmt_db != db) hd_core_finalize_stmts(hd);
  if (!hd->stmt_block_insert) {
    if (sqlite3_prepare_v2(db, "INSERT INTO history_blocks VALUES(?1,?2,?3,?4,?5)",
                           -1, &hd->stmt_block_insert, NULL) != SQLITE_OK) return 0;
    hd->stmt_db = db;
  }
  return 1;
}

static int hd_core_ensure_read_stmt(HistoryDualCore *hd, sqlite3 *db) {
  if (hd->stmt_db != db) hd_core_finalize_stmts(hd);
  if (!hd->stmt_block_read) {
    if (sqlite3_prepare_v2(db, "SELECT address,frame_bytes,decoded_bytes,tag FROM history_blocks "
                               "WHERE id=?1", -1, &hd->stmt_block_read, NULL) != SQLITE_OK) return 0;
    hd->stmt_db = db;
  }
  return 1;
}

static int hd_core_flush(HistoryDualCore *hd, sqlite3 *db, int in_tx, int keep_open,
                         HdCoreAdmitFn admit_fn, void *admit_ctx,
                         unsigned *segments_out, unsigned *bytes_out) {
  if (!hd->used) return 1;
  if (!in_tx || sqlite3_get_autocommit(db)) return 0;
  if (!hd->cctx) {
    hd->cctx = ZSTD_createCCtx();
    if (!hd->cctx) return 0;
  }
  size_t packed = ZSTD_compressCCtx(hd->cctx, hd->frame + HD_NONCE, HD_FRAME - HD_NONCE - HD_TAG,
                                    hd->raw, hd->used, 1);
  if (ZSTD_isError(packed)) return 0;
  unsigned bytes = (unsigned)packed + HD_NONCE + HD_TAG, address = 0u;
  if (!hd_core_next(hd, db, bytes, &address) ||
      !hd_core_crypt(hd, 1, hd->first, address, bytes, hd->used)) return 0;
  unsigned allocated = 0u;
  int cached = 0;
  FILE *fp = hd_core_acquire_seg(hd, 0, 1, 0, keep_open, hd->seg_allocated, &allocated, &cached);
  if (!fp) return 0;
  unsigned required = (address / HD_SEG + 1u) * HD_SEG;
  int ok = allocated >= hd->seg_allocated &&
           (required <= allocated || hd_core_reserve(hd, fp, allocated, required, admit_fn, admit_ctx)) &&
           !fseek(fp, (long)address, SEEK_SET) &&
           fwrite(hd->frame, 1u, bytes, fp) == bytes && hd_core_sync(fp);
  if (!cached) {
    if (fclose(fp)) ok = 0;
  } else if (!ok) {
    hd_core_close_seg(hd);
  }
  if (!ok) return 0;
  if (required > allocated) allocated = required;
  hd->seg_allocated = allocated;
  *segments_out = allocated / HD_SEG;
  *bytes_out = allocated;
  if (!hd_core_ensure_insert_stmt(hd, db)) return 0;
  sqlite3_stmt *ins = hd->stmt_block_insert;
  ok = !sqlite3_bind_int64(ins, 1, (sqlite3_int64)hd->first) &&
       !sqlite3_bind_int(ins, 2, (int)address) && !sqlite3_bind_int(ins, 3, (int)bytes) &&
       !sqlite3_bind_int(ins, 4, (int)hd->used) &&
       !sqlite3_bind_blob(ins, 5, hd->frame + bytes - HD_TAG, HD_TAG, SQLITE_STATIC) &&
       sqlite3_step(ins) == SQLITE_DONE && sqlite3_changes(db) == 1;
  sqlite3_reset(ins);
  sqlite3_clear_bindings(ins);
  if (!ok) return 0;
  hd->staged_tail = address + bytes;
  unsigned slot = address / HD_SEG;
  hd->staged_slot_bits[slot >> 6] |= (UINT64_C(1) << (slot & 63u));
  hd->staged += bytes;
  OPENSSL_cleanse(hd->raw, hd->used);
  hd->used = 0;
  return 1;
}

static int hd_core_read_block(HistoryDualCore *hd, sqlite3 *db, uint64_t block, int keep_open) {
  hd_core_reset_batch(hd);
  if (!hd_core_ensure_read_stmt(hd, db)) return 0;
  sqlite3_stmt *st = hd->stmt_block_read;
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
  sqlite3_reset(st);
  sqlite3_clear_bindings(st);
  if (!ok) return 0;
  unsigned allocated = 0u;
  int cached = 0;
  FILE *fp = hd_core_acquire_seg(hd, 0, 0, 0, keep_open, hd->seg_allocated, &allocated, &cached);
  if (!fp) return 0;
  ok = allocated >= hd->seg_allocated &&
       !fseek(fp, (long)address, SEEK_SET) &&
       fread(hd->frame, 1u, bytes, fp) == bytes;
  if (!cached) {
    if (fclose(fp)) ok = 0;
  } else if (!ok) {
    hd_core_close_seg(hd);
  }
  if (!ok || CRYPTO_memcmp(hd->frame + bytes - HD_TAG, tag, HD_TAG) ||
      !hd_core_crypt(hd, 0, block, address, bytes, raw)) {
    OPENSSL_cleanse(hd->frame, bytes);
    return 0;
  }
  if (!hd->dctx) {
    hd->dctx = ZSTD_createDCtx();
    if (!hd->dctx) { OPENSSL_cleanse(hd->frame, bytes); return 0; }
  }
  const void *compressed = hd->frame + HD_NONCE;
  size_t len = bytes - HD_NONCE - HD_TAG;
  hd->used = raw; /* Clear even a partial decode at read completion. */
  if (ZSTD_getFrameContentSize(compressed, len) != raw ||
      ZSTD_findFrameCompressedSize(compressed, len) != len ||
      ZSTD_decompressDCtx(hd->dctx, hd->raw, raw, compressed, len) != raw) {
    OPENSSL_cleanse(hd->frame, bytes);
    return 0;
  }
  OPENSSL_cleanse(hd->frame, bytes);
  hd->first = block;
  return 1;
}

#endif
