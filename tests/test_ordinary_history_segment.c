/* Offline storage contract. The inner field authentication and SQLCipher
 * index are exercised separately by the ordinary-history owner. */
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#elif !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdlib.h>
#include "ordinary_history_segment_trial.h"

static sqlite3 *db;
static char path[128], segments[144], text[4162];
static uint8_t key[32];

static void sql(const char *stmt) {
  assert(sqlite3_exec(db, stmt, NULL, NULL, NULL) == SQLITE_OK);
}

static void reopen(int writable, int expected) {
  if (db) assert(sqlite3_close(db) == SQLITE_OK);
  int flags = writable ? SQLITE_OPEN_READWRITE : SQLITE_OPEN_READONLY;
  assert(sqlite3_open_v2(path, &db, flags, NULL) == SQLITE_OK);
  assert(history_segment_register(db, path, key, writable) == expected);
}

static int append(int seq, char locator[128]) {
  if (history_segment_append(db, path, key, seq, "source", text, locator, 128)) {
    assert(!locator[0]);
    return -1;
  }
  sqlite3_stmt *s = NULL;
  assert(!sqlite3_prepare_v2(db, "INSERT INTO ordinary_events(host_seq,source_event_id,cmdline)"
      " VALUES(?1,'source',?2)", -1, &s, NULL));
  assert(!sqlite3_bind_int(s, 1, seq));
  assert(!sqlite3_bind_text(s, 2, locator, -1, SQLITE_STATIC));
  assert(sqlite3_step(s) == SQLITE_DONE && !sqlite3_finalize(s));
  return 0;
}

static void expect_error(const char *locator, int seq, const char *source) {
  sqlite3_stmt *s = NULL;
  assert(!sqlite3_prepare_v2(db, "SELECT history_segment_read(?1,?2,?3)", -1, &s, NULL));
  assert(!sqlite3_bind_text(s, 1, locator, -1, SQLITE_STATIC));
  assert(!sqlite3_bind_int(s, 2, seq));
  assert(!sqlite3_bind_text(s, 3, source, -1, SQLITE_STATIC));
  assert(sqlite3_step(s) == SQLITE_ERROR);
  assert(sqlite3_finalize(s) == SQLITE_ERROR);
}

static void interrupted_extension(const char *locator) {
  /* The writer stopped midway through reserving the next allocation. */
  int fd = open(segments, O_RDWR);
  unsigned unit = hs_unit();
  size_t chunk = unit / 4;
  uint8_t zeros[16384] = {0}, byte = 1;
  assert(fd >= 0 && pwrite(fd, zeros, chunk, unit) == (ssize_t)chunk && !fsync(fd));
  reopen(0, 0);
  sqlite3_stmt *s = NULL;
  assert(!sqlite3_prepare_v2(db, "SELECT history_segment_read(?1,1,'source')", -1, &s, NULL));
  assert(!sqlite3_bind_text(s, 1, locator, -1, SQLITE_STATIC));
  assert(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_bytes(s, 0) == (int)strlen(text));
  assert(!memcmp(sqlite3_column_text(s, 0), text, strlen(text)) && !sqlite3_finalize(s));
  struct stat st;
  assert(!fstat(fd, &st) && st.st_size == unit + (off_t)chunk);
  assert(pwrite(fd, &byte, 1, unit) == 1);
  reopen(1, -1);
  assert(pread(fd, &byte, 1, unit) == 1 && byte == 1);
  assert(!fstat(fd, &st) && st.st_size == unit + (off_t)chunk);
  /* Leave even a short write in the uncommitted suffix. */
  assert(pwrite(fd, zeros, chunk, unit) == (ssize_t)chunk);
  assert(pwrite(fd, zeros, 1, st.st_size) == 1);
  reopen(1, 0);
  assert(!fstat(fd, &st) && st.st_size == 2 * unit && !close(fd));
}

static void exercise(int grow) {
  assert(!setenv("EDR_TEST_HISTORY_GROW", grow == 2 ? "page" : grow ? "1" : "0", 1));
  char dir[] = "history-segment-XXXXXX", loc[128], rolled_back[128];
  assert(mkdtemp(dir));
  snprintf(path, sizeof(path), "%s/index.db", dir);
  snprintf(segments, sizeof(segments), "%s.segments", path);
  /* Use a maximum-sized synthetic hexadecimal envelope, never a live field. */
  assert(RAND_bytes(key, sizeof(key)) == 1 && RAND_bytes((uint8_t *)text, sizeof(text)) == 1);
  for (size_t i = 0; i < sizeof(text) - 1; ++i) text[i] = "0123456789abcdef"[text[i] & 15];
  memcpy(text, "enc:v1:", 7);
  text[31] = text[sizeof(text) - 34] = ':';
  text[sizeof(text) - 1] = '\0';
  assert(!sqlite3_open(path, &db));
  sql("CREATE TABLE ordinary_events(id INTEGER PRIMARY KEY AUTOINCREMENT,"
      "host_seq INTEGER,source_event_id TEXT,cmdline TEXT)");
  /* Interrupt the first transaction after syncing the empty reservation. */
  sql("BEGIN IMMEDIATE");
  assert(hs_create(db, segments, key));
  sql("ROLLBACK");
  struct stat st;
  assert(!stat(segments, &st) && st.st_size == (grow ? hs_unit() : HS_BYTES) && !(st.st_mode & 0077));
  uint8_t old_id[16], id[16], byte = 1;
  unsigned tail;
  int fd = open(segments, O_RDWR);
  assert(fd >= 0 && pread(fd, old_id, 16, 4) == 16);
  assert(pwrite(fd, &byte, 1, HS_START) == 1);
  reopen(1, -1);
  assert(pread(fd, &byte, 1, HS_START) == 1 && byte == 1);
  byte = 0;
  assert(pwrite(fd, &byte, 1, HS_START) == 1 && !close(fd));
  reopen(1, 0);
  assert(hs_state(db, key, id, &tail) && tail == HS_START && !memcmp(id, old_id, 16));
  assert(append(1, loc) == -1);
  sql("BEGIN IMMEDIATE");
  assert(!append(1, rolled_back));
  sql("ROLLBACK");
  reopen(1, 0);
  expect_error(rolled_back, 1, "source");
  sql("BEGIN IMMEDIATE");
  assert(!append(1, loc));
  sql("COMMIT");
  assert(strcmp(rolled_back, loc));
  expect_error(rolled_back, 1, "source");
  expect_error(loc, 2, "source");
  expect_error(loc, 1, "other");
  char altered[128];
  strcpy(altered, loc);
  size_t end = strlen(altered) - 1;
  altered[end] = altered[end] == '1' ? '0' : '1';
  expect_error(altered, 1, "source");
  if (grow) interrupted_extension(loc);
  if (grow == 2) {
    assert(!setenv("EDR_TEST_HISTORY_GROW", "1", 1));
    reopen(0, -1);
    reopen(1, -1);
    assert(!setenv("EDR_TEST_HISTORY_GROW", "page", 1));
    reopen(1, 0);
  }
  sql("CREATE TABLE saved AS SELECT tail,guard FROM history_segment_state");

  int seq = 2;
  unsigned seen = 1;
  for (; seq <= 256; ++seq) {
    sql("BEGIN IMMEDIATE");
    if (append(seq, loc)) {
      sql("ROLLBACK");
      break;
    }
    sql("COMMIT");
    unsigned offset, length;
    assert(sscanf(loc, "seg:v1:%8x:%4x:", &offset, &length) == 2);
    assert(offset < 4 * 65536 && offset % 65536 + 16 + length <= 65536);
    seen |= 1u << (offset / 65536);
    if (seq % 17 == 0) reopen(1, 0);
  }
  assert(seq <= 256 && seen == 15);
  assert(!stat(segments, &st) && st.st_size == HS_BYTES);
  reopen(1, 0);
  sql("BEGIN IMMEDIATE");
  assert(append(seq, loc) == -1);
  sql("ROLLBACK");
  reopen(0, 0);
  sqlite3_stmt *s = NULL;
  assert(!sqlite3_prepare_v2(db, "SELECT host_seq,history_segment_read(cmdline,host_seq,source_event_id)"
      " FROM ordinary_events ORDER BY id", -1, &s, NULL));
  for (int i = 1; i < seq; ++i) {
    assert(sqlite3_step(s) == SQLITE_ROW && sqlite3_column_int(s, 0) == i);
    assert(sqlite3_column_bytes(s, 1) == (int)strlen(text));
    assert(!memcmp(sqlite3_column_text(s, 1), text, strlen(text)));
  }
  assert(sqlite3_step(s) == SQLITE_DONE && !sqlite3_finalize(s));
  /* A partial allocation cannot be silently extended on restart. */
  fd = open(segments, O_RDWR);
  assert(fd >= 0 && pread(fd, &byte, 1, HS_BYTES - 1) == 1 && !ftruncate(fd, HS_BYTES - 1));
  reopen(1, -1);
  reopen(0, -1);
  assert(!fstat(fd, &st) && st.st_size == HS_BYTES - 1);
  assert(pwrite(fd, &byte, 1, HS_BYTES - 1) == 1 && !close(fd));
  /* A valid older cursor alone is not permission to overwrite newer frames. */
  reopen(1, 0);
  sql("UPDATE history_segment_state SET tail=(SELECT tail FROM saved),guard=(SELECT guard FROM saved)");
  reopen(1, -1);
  assert(!unlink(segments));
  reopen(1, -1);
  assert(access(segments, F_OK) != 0);
  assert(!sqlite3_close(db) && !unlink(path) && !rmdir(dir));
  db = NULL;
  printf("Segment trial (%s): %d rows across four slots, exact cold reads, rollback and full rejection\n",
         grow == 2 ? "page" : grow ? "incremental" : "fixed", seq - 1);
}

int main(void) {
  exercise(0);
  exercise(1);
  exercise(2);
  return 0;
}
