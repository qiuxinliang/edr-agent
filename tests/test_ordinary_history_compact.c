/* Verify the wire representation independently from the authenticated reader. */
#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include "ordinary_history_compact_trial.h"
#include "ordinary_history_preview_trial.h"

static void preview_frames(void) {
  uint8_t buffer[HP_HEADER + ZSTD_COMPRESSBOUND(HP_LIMIT)];
  char input[HP_LIMIT + 1], output[HP_LIMIT + 1];
  s_preview.level = trial_preview_level();
  for (int level = 1; level <= 5; level += 2) {
    s_preview.level = level;
    memset(input, 'a', HP_LIMIT);
    input[HP_LIMIT] = 0;
    const char *payload = input;
    size_t n = HP_LIMIT;
    assert(trial_preview_encode(&payload, &n, buffer) && (const uint8_t *)payload == buffer);
    assert(n < HP_LIMIT && !buffer[0] && trial_preview_decode(buffer, n, output, sizeof(output)));
    assert(!strcmp(input, output));
    assert(!trial_preview_decode(buffer, n, output, HP_LIMIT));
    assert(!trial_preview_decode(buffer, HP_HEADER, output, sizeof(output)));
    assert(!trial_preview_decode(buffer, n - 1, output, sizeof(output)));
    buffer[n] = 1;
    assert(!trial_preview_decode(buffer, n + 1, output, sizeof(output)));
    memcpy(buffer + n, buffer + HP_HEADER, n - HP_HEADER);
    assert(!trial_preview_decode(buffer, n + n - HP_HEADER, output, sizeof(output)));
    buffer[1] = 9;
    assert(!trial_preview_decode(buffer, n, output, sizeof(output)));
    buffer[1] = 7;
    assert(!trial_preview_decode(buffer, n, output, sizeof(output)));
    buffer[1] = 8;
    input[4] = 0;
    n = ZSTD_compress(buffer + HP_HEADER, sizeof(buffer) - HP_HEADER, input, HP_LIMIT, level);
    assert(!ZSTD_isError(n) && !trial_preview_decode(buffer, n + HP_HEADER, output, sizeof(output)));
    assert(!trial_preview_decode((const uint8_t *)input, 5, output, sizeof(output)));
    input[1] = 0;
    payload = input;
    n = 1;
    assert(trial_preview_encode(&payload, &n, buffer) && payload == input && n == 1);
    assert(trial_preview_decode((const uint8_t *)payload, n, output, sizeof(output)) && !strcmp(output, "a"));
    assert(trial_preview_decode((const uint8_t *)"", 0, output, sizeof(output)) && !*output);
  }
}

static void round_trip(sqlite3 *db, sqlite3_stmt *ins, int n) {
  uint8_t expected[2076];
  char source[4162], result[4162];
  strcpy(source, "enc:v1:");
  int at = 7;
  for (int i = 0; i < n; ++i) {
    if (i == 12) source[at++] = ':';
    if (i == n - 16) source[at++] = ':';
    expected[i] = (uint8_t)(i * 17);
    assert(snprintf(source + at, 3, "%02x", (unsigned)expected[i]) == 2);
    at += 2;
  }
  assert(trial_compact_bind(ins, 1, source));
  assert(sqlite3_step(ins) == SQLITE_DONE && !sqlite3_reset(ins));
  sqlite3_stmt *row = NULL;
  assert(!sqlite3_prepare_v2(db, "SELECT cmdline FROM ordinary_events ORDER BY rowid DESC LIMIT 1",
                             -1, &row, NULL));
  assert(sqlite3_step(row) == SQLITE_ROW && sqlite3_column_type(row, 0) == SQLITE_BLOB);
  assert(sqlite3_column_bytes(row, 0) == n && !memcmp(sqlite3_column_blob(row, 0), expected, n));
  assert(trial_compact_read(row, 0, result) && !strcmp(source, result));
  assert(!sqlite3_finalize(row));
}

int main(void) {
  preview_frames();
  sqlite3 *db = NULL;
  sqlite3_stmt *ins = NULL, *row = NULL;
  assert(!sqlite3_open(":memory:", &db));
  assert(!sqlite3_exec(db, "CREATE TABLE ordinary_events(cmdline TEXT NOT NULL)", NULL, NULL, NULL));
  assert(!sqlite3_prepare_v2(db, "INSERT INTO ordinary_events VALUES(?1)", -1, &ins, NULL));
  round_trip(db, ins, 28);
  round_trip(db, ins, 29);
  round_trip(db, ins, 636);
  round_trip(db, ins, 2076);
  const char *valid = "enc:v1:00112233445566778899aabb:ff:00112233445566778899aabbccddeeff";
  char bad[4164];
  const unsigned positions[] = {4, 8, 31, 32, 34, 66};
  for (size_t i = 0; i < sizeof(positions) / sizeof(positions[0]); ++i) {
    strcpy(bad, valid);
    bad[positions[i]] = i == 1 ? 'A' : 'g';
    assert(!trial_compact_bind(ins, 1, bad));
  }
  assert(!trial_compact_bind(ins, 1, NULL) && !trial_compact_bind(ins, 1, ""));
  assert(!trial_compact_bind(ins, 1, "enc:v1:00112233445566778899aabb:00112233445566778899aabbccddeeff"));
  snprintf(bad, sizeof(bad), "%sa", valid);
  assert(!trial_compact_bind(ins, 1, bad));
  snprintf(bad, sizeof(bad), "enc:v1:00112233445566778899aabb:%04098d:00112233445566778899aabbccddeeff", 0);
  assert(!trial_compact_bind(ins, 1, bad));
  assert(!sqlite3_finalize(ins));
  assert(!sqlite3_prepare_v2(db, "SELECT NULL,123,printf('%029d',0),zeroblob(27),zeroblob(2077)",
                             -1, &row, NULL));
  assert(sqlite3_step(row) == SQLITE_ROW);
  for (int col = 0; col < sqlite3_column_count(row); ++col)
    assert(!trial_compact_read(row, col, bad) && !bad[0]);
  assert(!sqlite3_finalize(row) && !sqlite3_close(db));
  puts("Compact field trial: 28/29/636/2076 bytes exact, invalid envelopes and SQLite types rejected");
  return 0;
}
