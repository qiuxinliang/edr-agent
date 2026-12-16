#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <sqlite3.h>

static void expect_value(sqlite3 *db, const char *sql, const char *value) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  const unsigned char *text = sqlite3_column_text(st, 0);
  assert(text && !strcmp((const char *)text, value));
  assert(sqlite3_finalize(st) == SQLITE_OK);
}

static sqlite3 *open_index(const void *key, int flags) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2("index.db", &db, flags, NULL) == SQLITE_OK);
  if (key) assert(sqlite3_key_v2(db, "main", key, 32) == SQLITE_OK);
  return db;
}

int main(void) {
  unsigned char key[32], other[32], header[16];
  sqlite3_randomness(sizeof(key), key);
  sqlite3_randomness(sizeof(other), other);

  /* The parent process creates and reopens legacy.db using stock SQLite. */
  sqlite3 *old = NULL;
  assert(sqlite3_open_v2("legacy.db", &old, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  expect_value(old, "SELECT value FROM items", "plain");
  expect_value(old, "PRAGMA journal_mode=WAL", "wal");
  assert(sqlite3_exec(old, "INSERT INTO items VALUES('retained')", NULL, NULL, NULL) == SQLITE_OK);

  sqlite3 *writer = open_index(key, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
  expect_value(writer, "PRAGMA cipher_version", EDR_SQLCIPHER_VERSION " community");
  expect_value(writer, "PRAGMA journal_mode=WAL", "wal");
  assert(sqlite3_exec(writer, "CREATE TABLE metadata(seq INTEGER); INSERT INTO metadata VALUES(1)",
                      NULL, NULL, NULL) == SQLITE_OK);
  sqlite3 *reader = open_index(key, SQLITE_OPEN_READONLY);
  expect_value(reader, "SELECT seq FROM metadata", "1");
  expect_value(old, "SELECT count(*) FROM items", "2");
  assert(sqlite3_close(reader) == SQLITE_OK);
  assert(sqlite3_close(writer) == SQLITE_OK);
  assert(sqlite3_close(old) == SQLITE_OK);

  FILE *fp = fopen("index.db", "rb");
  assert(fp && fread(header, 1, sizeof(header), fp) == sizeof(header));
  assert(fclose(fp) == 0 && memcmp(header, "SQLite format 3", sizeof(header)));
  for (int wrong = 0; wrong < 2; ++wrong) {
    reader = open_index(wrong ? other : NULL, SQLITE_OPEN_READONLY);
    assert(sqlite3_exec(reader, "SELECT * FROM metadata", NULL, NULL, NULL) == SQLITE_NOTADB);
    assert(sqlite3_close(reader) == SQLITE_OK);
  }
  reader = open_index(key, SQLITE_OPEN_READONLY);
  expect_value(reader, "SELECT seq FROM metadata", "1");
  assert(sqlite3_close(reader) == SQLITE_OK);
  puts("SQLCipher " EDR_SQLCIPHER_VERSION ": WAL, unkeyed legacy, wrong or missing key, reopen passed");
  return 0;
}
