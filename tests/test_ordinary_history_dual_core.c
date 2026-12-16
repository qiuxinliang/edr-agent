/* Exercise ordinary_history_dual_core.h long-lived segment handles, Zstd/AES-GCM
 * reuse, O(1) slot bitmap wraparound, out-of-order TTL eviction, rollback
 * invalidation, handle-tamper fail-closed behavior and SQLite statement cleanup. */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <dirent.h>
#include <unistd.h>
#endif

#include "../src/storage/ordinary_history_dual_core.h"

static int test_probe_file(const char *path, unsigned char *header, size_t size) {
#ifdef _WIN32
  wchar_t wide[4096];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide,
                           (int)(sizeof(wide) / sizeof(*wide)))) return -1;
  HANDLE f = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (f == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0 : -1;
  }
  BY_HANDLE_FILE_INFORMATION info;
  DWORD n = 0;
  int ok = GetFileType(f) == FILE_TYPE_DISK && GetFileInformationByHandle(f, &info) &&
           !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
           info.nNumberOfLinks == 1;
  if (ok && header) ok = ReadFile(f, header, (DWORD)size, &n, NULL) && n == size;
  if (!CloseHandle(f)) ok = 0;
#else
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return errno == ENOENT ? 0 : -1;
  struct stat st;
  int ok = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_nlink == 1;
  if (ok && header) ok = read(fd, header, size) == (ssize_t)size;
  if (close(fd)) ok = 0;
#endif
  return ok ? 1 : -1;
}

static void test_exec(sqlite3 *db, const char *sql) {
  char *err = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) {
    fprintf(stderr, "sqlite error (%d): %s\nSQL: %s\n", rc, err ? err : "", sql);
    sqlite3_free(err);
    assert(0);
  }
}

static double monotonic_cpu_seconds(void) {
  struct timespec ts;
#if defined(CLOCK_PROCESS_CPUTIME_ID)
  if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) == 0)
    return (double)ts.tv_sec + (double)ts.tv_nsec * 1e-9;
#endif
  return (double)clock() / (double)CLOCKS_PER_SEC;
}

static sqlite3 *open_dual_test_db(const char *db_path, HistoryDualCore *hd) {
  sqlite3 *db = NULL;
  assert(sqlite3_open(db_path, &db) == SQLITE_OK);
  test_exec(db,
      "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA foreign_keys=ON;"
      "CREATE TABLE history_installation(token BLOB NOT NULL CHECK(length(token)=16));"
      "INSERT INTO history_installation VALUES(X'0102030405060708090a0b0c0d0e0f10');"
      "CREATE TABLE history_blocks(id INTEGER PRIMARY KEY,address INTEGER NOT NULL UNIQUE,"
      "frame_bytes INTEGER NOT NULL,decoded_bytes INTEGER NOT NULL,tag BLOB NOT NULL CHECK(length(tag)=16));"
      "CREATE TABLE ordinary_events(id INTEGER PRIMARY KEY AUTOINCREMENT,first_ns INTEGER NOT NULL,"
      "last_ns INTEGER NOT NULL,block_id INTEGER NOT NULL REFERENCES history_blocks(id) DEFERRABLE INITIALLY DEFERRED);"
      "CREATE TRIGGER history_drop_unused AFTER DELETE ON ordinary_events BEGIN "
      "DELETE FROM history_blocks WHERE id=OLD.block_id AND NOT EXISTS("
      "SELECT 1 FROM ordinary_events WHERE block_id=OLD.block_id); END;");
  memset(hd, 0, sizeof(*hd));
  snprintf(hd->path, sizeof(hd->path), "%s.segments", db_path);
  for (unsigned i = 0; i < 32u; ++i) hd->key[i] = (uint8_t)(0xa5u ^ i);
  memcpy(hd->prefix, "EDROHS01", 8);
  for (unsigned i = 0; i < 16u; ++i) hd->prefix[8u + i] = (uint8_t)(i + 1u);
  unsigned segs = 0u, bytes = 0u;
  uint64_t used = 0u;
  assert(hd_core_inventory(hd, db, 1, 1, NULL, NULL, test_probe_file, &segs, &bytes, &used) == 1);
  assert(segs == 1u && bytes == HD_SEG && used == 0u && hd->seg_fp != NULL);
  return db;
}

static void insert_dummy_event(sqlite3 *db, int64_t ts, uint64_t block_id) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, "INSERT INTO ordinary_events(first_ns,last_ns,block_id) VALUES(?1,?1,?2);",
                            -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 1, ts) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 2, (sqlite3_int64)block_id) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_DONE);
  assert(sqlite3_finalize(st) == SQLITE_OK);
}

static void fill_pattern(uint8_t *dst, unsigned len, uint32_t seed) {
  uint32_t x = seed ? seed : 1u;
  for (unsigned i = 0u; i < len; ++i) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    dst[i] = (uint8_t)(x & 0xffu);
  }
}

static void remove_tree(const char *path) {
  remove(path);
  char buf[4200];
  snprintf(buf, sizeof(buf), "%s-wal", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s-shm", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s.segments", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s.segments.hardlink", path); remove(buf);
  snprintf(buf, sizeof(buf), "%s.segments.fake", path); remove(buf);
}

static void test_multiflush_and_rollback(const char *tmp_dir) {
  char db_path[4096];
  snprintf(db_path, sizeof(db_path), "%s/dual_multiflush.db", tmp_dir);
  HistoryDualCore hd;
  sqlite3 *db = open_dual_test_db(db_path, &hd);

  unsigned segs = 0u, bytes = 0u;
  uint8_t p1[40000], p2[40000], p5[8192];
  fill_pattern(p1, sizeof(p1), 101u);
  fill_pattern(p2, sizeof(p2), 202u);
  fill_pattern(p5, sizeof(p5), 505u);

  /* Test 1a: Two flushes inside a single BEGIN IMMEDIATE transaction must not overwrite. */
  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 1u;
  hd.used = sizeof(p1);
  memcpy(hd.raw, p1, sizeof(p1));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  sqlite3_int64 addr1 = 0, bytes1 = 0;
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=1", &addr1) && addr1 == HD_PREFIX);
  assert(hd_core_scalar(db, "SELECT frame_bytes FROM history_blocks WHERE id=1", &bytes1) && bytes1 > 0);
  insert_dummy_event(db, 1000, 1u);

  hd.first = 2u;
  hd.used = sizeof(p2);
  memcpy(hd.raw, p2, sizeof(p2));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  sqlite3_int64 addr2 = 0, bytes2 = 0;
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=2", &addr2) &&
         addr2 == addr1 + bytes1);
  assert(hd_core_scalar(db, "SELECT frame_bytes FROM history_blocks WHERE id=2", &bytes2) && bytes2 > 0);
  insert_dummy_event(db, 2000, 2u);
  test_exec(db, "COMMIT;");
  hd_core_commit_alloc(&hd);

  /* Stock one-shot ZSTD_decompress check (verifies 3.2.802 reader compatibility) + hd_core_read_block. */
  assert(hd_core_read_block(&hd, db, 1u, 1) == 1 && hd.used == sizeof(p1) &&
         memcmp(hd.raw, p1, sizeof(p1)) == 0);
  assert(hd_core_read_block(&hd, db, 2u, 1) == 1 && hd.used == sizeof(p2) &&
         memcmp(hd.raw, p2, sizeof(p2)) == 0);
  {
    /* Verify frame decompresses with stock ZSTD_decompress too. */
    FILE *fp = fopen(hd.path, "rb");
    assert(fp && fseek(fp, (long)addr1, SEEK_SET) == 0);
    uint8_t *buf = malloc((size_t)bytes1), *out = malloc(sizeof(p1));
    assert(buf && out && fread(buf, 1u, (size_t)bytes1, fp) == (size_t)bytes1);
    fclose(fp);
    memcpy(hd.frame, buf, (size_t)bytes1);
    assert(hd_core_crypt(&hd, 0, 1u, (unsigned)addr1, (unsigned)bytes1, sizeof(p1)) == 1);
    assert(ZSTD_decompress(out, sizeof(p1), hd.frame + HD_NONCE, (size_t)bytes1 - HD_NONCE - HD_TAG) == sizeof(p1));
    assert(memcmp(out, p1, sizeof(p1)) == 0);
    free(buf);
    free(out);
  }

  /* Test 1b: Rollback multi-flush TX must invalidate staged bitmap & tail cleanly. */
  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 3u; hd.used = sizeof(p1); memcpy(hd.raw, p1, sizeof(p1));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 3000, 3u);
  hd.first = 4u; hd.used = sizeof(p2); memcpy(hd.raw, p2, sizeof(p2));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 4000, 4u);
  assert(hd.staged_alloc_dirty == 1);
  test_exec(db, "ROLLBACK;");
  hd_core_reset_batch(&hd);
  assert(hd.alloc_valid == 0 && hd.staged_alloc_dirty == 0);

  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 5u; hd.used = sizeof(p5); memcpy(hd.raw, p5, sizeof(p5));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 5000, 5u);
  test_exec(db, "COMMIT;");
  hd_core_commit_alloc(&hd);
  sqlite3_int64 addr5 = 0;
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=5", &addr5) &&
         addr5 == addr2 + bytes2);
  assert(hd_core_read_block(&hd, db, 5u, 1) == 1 && hd.used == sizeof(p5) &&
         memcmp(hd.raw, p5, sizeof(p5)) == 0);

  hd_core_close(&hd);
  assert(sqlite3_close(db) == SQLITE_OK);
  remove_tree(db_path);
  puts("dual_core test_multiflush_and_rollback=1");
}

static void test_tamper_and_crypto_isolation(const char *tmp_dir) {
  char db_path[4096], link_path[4200];
  snprintf(db_path, sizeof(db_path), "%s/dual_tamper.db", tmp_dir);
  snprintf(link_path, sizeof(link_path), "%s.segments.hardlink", db_path);
  HistoryDualCore hd;
  sqlite3 *db = open_dual_test_db(db_path, &hd);

  uint8_t p1[1024], p2[1024];
  fill_pattern(p1, sizeof(p1), 777u);
  fill_pattern(p2, sizeof(p2), 888u);
  unsigned segs = 0u, bytes = 0u;

  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 1u; hd.used = sizeof(p1); memcpy(hd.raw, p1, sizeof(p1));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 1000, 1u);
  test_exec(db, "COMMIT;");
  hd_core_commit_alloc(&hd);
  sqlite3_int64 addr1 = 0, bytes1 = 0;
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=1", &addr1));
  assert(hd_core_scalar(db, "SELECT frame_bytes FROM history_blocks WHERE id=1", &bytes1));

#ifndef _WIN32
  /* Test 2a: Hardlink added while seg_fp is cached open must fail closed & clear seg_fp. */
  assert(hd.seg_fp != NULL);
  assert(link(hd.path, link_path) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 0 && hd.seg_fp == NULL);
  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 2u; hd.used = sizeof(p2); memcpy(hd.raw, p2, sizeof(p2));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 0 && hd.seg_fp == NULL);
  test_exec(db, "ROLLBACK;");
  hd_core_invalidate_alloc(&hd);
  assert(unlink(link_path) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 1 && hd.seg_fp != NULL &&
         hd.used == sizeof(p1) && memcmp(hd.raw, p1, sizeof(p1)) == 0);

  /* Test 2b: Unlink + replace while seg_fp is cached open must fail closed (st_nlink==0). */
  char backup[4200];
  snprintf(backup, sizeof(backup), "%s.segments.fake", db_path);
  {
    FILE *src = fopen(hd.path, "rb"), *dst = fopen(backup, "wb");
    assert(src && dst);
    uint8_t cbuf[8192]; size_t cn;
    while ((cn = fread(cbuf, 1u, sizeof(cbuf), src)) > 0u) assert(fwrite(cbuf, 1u, cn, dst) == cn);
    assert(!ferror(src) && fclose(src) == 0 && fclose(dst) == 0);
  }
  assert(remove(hd.path) == 0);
  FILE *fake = fopen(hd.path, "wb");
  assert(fake);
  uint8_t zero[128] = {0};
  assert(fwrite(zero, 1u, sizeof(zero), fake) == sizeof(zero) && fclose(fake) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 0 && hd.seg_fp == NULL);
  remove(hd.path);
  assert(rename(backup, hd.path) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 1 && hd.seg_fp != NULL);
#endif

  /* Test 2c: Corrupt frame payload -> GCM verification failure -> cipher_ctx reset -> next valid op succeeds. */
  hd_core_detach_db(&hd, db, 1);
  assert(hd.seg_fp == NULL);
  FILE *fp = fopen(hd.path, "r+b");
  assert(fp && fseek(fp, (long)(addr1 + HD_NONCE + 2), SEEK_SET) == 0);
  int orig = fgetc(fp);
  assert(orig != EOF && fseek(fp, (long)(addr1 + HD_NONCE + 2), SEEK_SET) == 0);
  assert(fputc(orig ^ 0x5a, fp) != EOF && fclose(fp) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 0);

  fp = fopen(hd.path, "r+b");
  assert(fp && fseek(fp, (long)(addr1 + HD_NONCE + 2), SEEK_SET) == 0);
  assert(fputc(orig, fp) != EOF && fclose(fp) == 0);
  assert(hd_core_read_block(&hd, db, 1u, 1) == 1 && memcmp(hd.raw, p1, sizeof(p1)) == 0);

  test_exec(db, "BEGIN IMMEDIATE;");
  hd.first = 3u; hd.used = sizeof(p2); memcpy(hd.raw, p2, sizeof(p2));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 3000, 3u);
  test_exec(db, "COMMIT;");
  hd_core_commit_alloc(&hd);
  assert(hd_core_read_block(&hd, db, 3u, 1) == 1 && memcmp(hd.raw, p2, sizeof(p2)) == 0);

  /* Idle probe behavior: keep_open=0 must leave zero resident handles. */
  hd_core_detach_db(&hd, db, 1);
  assert(hd.seg_fp == NULL && hd.stmt_db == NULL);
  uint64_t used = 0u;
  assert(hd_core_inventory(&hd, db, 0, 0, NULL, NULL, test_probe_file, &segs, &bytes, &used) == 1);
  assert(hd.seg_fp == NULL);

  hd_core_close(&hd);
  assert(sqlite3_close(db) == SQLITE_OK);
  remove_tree(db_path);
  puts("dual_core test_tamper_and_crypto_isolation=1");
}

static void test_wraparound_partial_slot_and_ttl(const char *tmp_dir) {
  char db_path[4096];
  snprintf(db_path, sizeof(db_path), "%s/dual_wrap.db", tmp_dir);
  HistoryDualCore hd;
  sqlite3 *db = open_dual_test_db(db_path, &hd);

  /* Write two 50 KiB incompressible blocks per slot across 224 slots -> 448 blocks,
   * filling all 224 slots, exercising slot occupancy pressure and wraparound. */
  uint8_t blk[50000];
  unsigned segs = 0u, bytes = 0u;
  uint64_t next_id = 1u;
  while (next_id <= 448u) {
    test_exec(db, "BEGIN IMMEDIATE;");
    for (unsigned b = 0u; b < 32u && next_id <= 448u; ++b) {
      fill_pattern(blk, sizeof(blk), (uint32_t)next_id);
      hd.first = next_id;
      hd.used = sizeof(blk);
      memcpy(hd.raw, blk, sizeof(blk));
      assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
      insert_dummy_event(db, (int64_t)(next_id == 448u ? 5000000 : (sqlite3_int64)next_id * 1000), next_id);
      ++next_id;
    }
    test_exec(db, "COMMIT;");
    hd_core_commit_alloc(&hd);
  }
  assert(segs == HD_SLOTS && hd_core_occupied_slots(&hd) == HD_SLOTS);
  assert(hd_core_pressure(&hd, db, segs) == 1);

  /* Attempt insert when all 224 slots are full -> must fail cleanly. */
  test_exec(db, "BEGIN IMMEDIATE;");
  fill_pattern(blk, sizeof(blk), 999u);
  hd.first = next_id; hd.used = sizeof(blk); memcpy(hd.raw, blk, sizeof(blk));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 0);
  test_exec(db, "ROLLBACK;");
  hd_core_invalidate_alloc(&hd);

  /* Delete one block from slot 1 (leaving the sibling block in slot 1 alive!),
   * delete BOTH blocks from slot 2 (freeing slot 2 cleanly), and delete out-of-order max id=448. */
  test_exec(db, "DELETE FROM ordinary_events WHERE block_id IN (4, 5, 6, 448);");
  hd_core_invalidate_alloc(&hd);
  assert(hd_core_occupied_slots(&hd) == 0u);
  assert(hd_core_hydrate_alloc(&hd, db) == 1);
  assert(hd_core_occupied_slots(&hd) == HD_SLOTS - 1u);

  /* Write 449 (fits in slot 223 after surviving 447 after tail 448 deleted),
   * then 450 (wraps past occupied slot 0 and partial slot 1 straight into freed slot 2). */
  test_exec(db, "BEGIN IMMEDIATE;");
  fill_pattern(blk, sizeof(blk), 449u);
  hd.first = 449u; hd.used = sizeof(blk); memcpy(hd.raw, blk, sizeof(blk));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 6000000, 449u);
  fill_pattern(blk, sizeof(blk), 450u);
  hd.first = 450u; hd.used = sizeof(blk); memcpy(hd.raw, blk, sizeof(blk));
  assert(hd_core_flush(&hd, db, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  insert_dummy_event(db, 7000000, 450u);
  test_exec(db, "COMMIT;");
  hd_core_commit_alloc(&hd);
  sqlite3_int64 addr449 = 0, addr450 = 0;
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=449", &addr449) &&
         addr449 / HD_SEG == HD_SLOTS - 1);
  assert(hd_core_scalar(db, "SELECT address FROM history_blocks WHERE id=450", &addr450) &&
         addr450 == 2 * HD_SEG);

  /* Verify surviving blocks 3, 447 (partial slots) AND new 449/450 read back bit-exact. */
  uint8_t exp3[50000], exp447[50000], exp449[50000], exp450[50000];
  fill_pattern(exp3, sizeof(exp3), 3u);
  fill_pattern(exp447, sizeof(exp447), 447u);
  fill_pattern(exp449, sizeof(exp449), 449u);
  fill_pattern(exp450, sizeof(exp450), 450u);
  assert(hd_core_read_block(&hd, db, 3u, 1) == 1 && hd.used == sizeof(exp3) &&
         memcmp(hd.raw, exp3, sizeof(exp3)) == 0);
  assert(hd_core_read_block(&hd, db, 447u, 1) == 1 && hd.used == sizeof(exp447) &&
         memcmp(hd.raw, exp447, sizeof(exp447)) == 0);
  assert(hd_core_read_block(&hd, db, 449u, 1) == 1 && hd.used == sizeof(exp449) &&
         memcmp(hd.raw, exp449, sizeof(exp449)) == 0);
  assert(hd_core_read_block(&hd, db, 450u, 1) == 1 && hd.used == sizeof(exp450) &&
         memcmp(hd.raw, exp450, sizeof(exp450)) == 0);

  /* Verify hd_core_detach_db cleans prepared statements so sqlite3_close returns SQLITE_OK. */
  hd_core_detach_db(&hd, db, 1);
  assert(hd.seg_fp == NULL && hd.stmt_db == NULL);
  assert(sqlite3_close(db) == SQLITE_OK);
  hd_core_close(&hd);
  remove_tree(db_path);
  puts("dual_core test_wraparound_partial_slot_and_ttl=1");
}

static int legacy_flush_once(HistoryDualCore *hd, sqlite3 *db, unsigned *segs, unsigned *bytes) {
  size_t packed = ZSTD_compress(hd->frame + HD_NONCE, HD_FRAME - HD_NONCE - HD_TAG,
                                hd->raw, hd->used, 1);
  if (ZSTD_isError(packed)) return 0;
  unsigned sz = (unsigned)packed + HD_NONCE + HD_TAG;
  sqlite3_int64 tail = HD_PREFIX;
  if (!hd_core_scalar(db, "SELECT coalesce((SELECT address+frame_bytes FROM history_blocks "
                          "ORDER BY id DESC LIMIT 1),24)", &tail)) return 0;
  unsigned addr = (unsigned)tail;
  if (!(addr % HD_SEG) || (addr % HD_SEG) + sz > HD_SEG) {
    unsigned base = ((addr - 1u) / HD_SEG + 1u) * HD_SEG;
    addr = base;
  }
  uint8_t aad[HD_PREFIX + 20];
  memcpy(aad, hd->prefix, HD_PREFIX);
  hd_core_be(aad + HD_PREFIX, hd->first, 8);
  hd_core_be(aad + HD_PREFIX + 8, addr, 4);
  hd_core_be(aad + HD_PREFIX + 12, sz, 4);
  hd_core_be(aad + HD_PREFIX + 16, hd->used, 4);
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  uint8_t *nonce = hd->frame, *body = nonce + HD_NONCE, *tag = nonce + sz - HD_TAG;
  int n = 0, last = 0, size = (int)sz - HD_NONCE - HD_TAG;
  int ok = ctx && RAND_bytes(nonce, HD_NONCE) == 1 &&
           EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, hd->key, nonce, 1) == 1 &&
           EVP_CipherUpdate(ctx, NULL, &n, aad, sizeof(aad)) == 1 &&
           EVP_CipherUpdate(ctx, body, &n, body, size) == 1 &&
           EVP_CipherFinal_ex(ctx, body + n, &last) == 1 &&
           EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, HD_TAG, tag) == 1;
  EVP_CIPHER_CTX_free(ctx);
  if (!ok) return 0;
  FILE *fp = fopen(hd->path, "r+b");
  if (!fp) return 0;
  fseek(fp, 0L, SEEK_END);
  unsigned allocated = (unsigned)ftell(fp);
  unsigned required = (addr / HD_SEG + 1u) * HD_SEG;
  if (required > allocated) ok = hd_core_reserve(hd, fp, allocated, required, NULL, NULL);
  ok = ok && fseek(fp, (long)addr, SEEK_SET) == 0 && fwrite(hd->frame, 1u, sz, fp) == sz && hd_core_sync(fp);
  fclose(fp);
  if (!ok) return 0;
  if (required > allocated) allocated = required;
  *segs = allocated / HD_SEG; *bytes = allocated;
  sqlite3_stmt *ins = NULL;
  ok = sqlite3_prepare_v2(db, "INSERT INTO history_blocks VALUES(?1,?2,?3,?4,?5)", -1, &ins, NULL) == SQLITE_OK &&
       !sqlite3_bind_int64(ins, 1, (sqlite3_int64)hd->first) &&
       !sqlite3_bind_int(ins, 2, (int)addr) && !sqlite3_bind_int(ins, 3, (int)sz) &&
       !sqlite3_bind_int(ins, 4, (int)hd->used) &&
       !sqlite3_bind_blob(ins, 5, hd->frame + sz - HD_TAG, HD_TAG, SQLITE_STATIC) &&
       sqlite3_step(ins) == SQLITE_DONE;
  sqlite3_finalize(ins);
  hd->used = 0;
  return ok;
}

static void bench_dual_core_vs_legacy(const char *tmp_dir) {
  char p_old[4096], p_new[4096];
  snprintf(p_old, sizeof(p_old), "%s/bench_old.db", tmp_dir);
  snprintf(p_new, sizeof(p_new), "%s/bench_new.db", tmp_dir);
  uint8_t sample[4096];
  memset(sample, 'A', sizeof(sample));
  for (unsigned i = 0; i < sizeof(sample); i += 64u) {
    memcpy(sample + i, "powershell.exe -NoProfile C:/Windows/System32/cmd.exe /c dir", 58);
  }
  unsigned segs = 0u, bytes = 0u;

  HistoryDualCore hd_old;
  sqlite3 *db_old = open_dual_test_db(p_old, &hd_old);
  hd_core_detach_db(&hd_old, db_old, 1);
  double t0 = monotonic_cpu_seconds();
  test_exec(db_old, "BEGIN IMMEDIATE;");
  for (unsigned i = 1u; i <= 400u; ++i) {
    hd_old.first = i; hd_old.used = sizeof(sample); memcpy(hd_old.raw, sample, sizeof(sample));
    assert(legacy_flush_once(&hd_old, db_old, &segs, &bytes) == 1);
  }
  test_exec(db_old, "COMMIT;");
  double old_cpu = monotonic_cpu_seconds() - t0;
  hd_core_close(&hd_old);
  assert(sqlite3_close(db_old) == SQLITE_OK);
  remove_tree(p_old);

  HistoryDualCore hd_new;
  sqlite3 *db_new = open_dual_test_db(p_new, &hd_new);
  double t1 = monotonic_cpu_seconds();
  test_exec(db_new, "BEGIN IMMEDIATE;");
  for (unsigned i = 1u; i <= 400u; ++i) {
    hd_new.first = i; hd_new.used = sizeof(sample); memcpy(hd_new.raw, sample, sizeof(sample));
    assert(hd_core_flush(&hd_new, db_new, 1, 1, NULL, NULL, &segs, &bytes) == 1);
  }
  test_exec(db_new, "COMMIT;");
  hd_core_commit_alloc(&hd_new);
  for (unsigned i = 1u; i <= 400u; ++i) {
    assert(hd_core_read_block(&hd_new, db_new, i, 1) == 1);
  }
  double new_cpu = monotonic_cpu_seconds() - t1;
  hd_core_close(&hd_new);
  assert(sqlite3_close(db_new) == SQLITE_OK);
  remove_tree(p_new);

  printf("dual_core_bench blocks=400 legacy_write_cpu=%.6f stage2_write_plus_read_cpu=%.6f\n",
         old_cpu, new_cpu);
}

int main(void) {
  /* CTest supplies a writable work directory. Use a new relative ASCII
   * child so SQLite, the CRT and the wide segment API share one path. */
  char work[] = "dual-core-XXXXXX";
#ifdef _WIN32
  if (_mktemp_s(work, sizeof(work)) != 0 || _mkdir(work) != 0) {
#else
  if (!mkdtemp(work)) {
#endif
    perror("create dual core test directory");
    return 1;
  }

  test_multiflush_and_rollback(work);
  test_tamper_and_crypto_isolation(work);
  test_wraparound_partial_slot_and_ttl(work);
  bench_dual_core_vs_legacy(work);
#ifdef _WIN32
  if (_rmdir(work) != 0) {
#else
  if (rmdir(work) != 0) {
#endif
    perror("remove dual core test directory");
    return 1;
  }
  puts("test_ordinary_history_dual_core: ok");
  return 0;
}
