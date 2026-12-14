/* Storage-only codec for the offline SQLCipher trial. The owner still
 * encrypts and authenticates each field using its original sequence/AAD. */
#ifndef EDR_ORDINARY_HISTORY_COMPACT_TRIAL_H
#define EDR_ORDINARY_HISTORY_COMPACT_TRIAL_H
#ifndef EDR_LOCAL_EVIDENCE_CACHE_TESTING
#error "Compact envelopes are only supported by isolated cache tests"
#endif

#include <sqlite3.h>
#include <stdint.h>
#include <string.h>

enum {
  HC_IV = 12, HC_TAG = 16, HC_MIN = HC_IV + HC_TAG,
  HC_MAX = HC_IV + 2048 + HC_TAG, HC_TEXT = 9 + HC_MAX * 2
};
static const char hc_digits[] = "0123456789abcdef";

/* The two ':' delimiters separate nonce, ciphertext, and tag. Accept only
 * canonical lowercase text so rebuilding it cannot change a single byte. */
static int trial_compact_bind(sqlite3_stmt *ins, int col, const char *text) {
  if (!text) return 0;
  size_t len = strlen(text);
  if (len < 9 + 2 * HC_MIN || len > HC_TEXT || !(len & 1) || memcmp(text, "enc:v1:", 7) ||
      text[7 + 2 * HC_IV] != ':' || text[len - 1 - 2 * HC_TAG] != ':') return 0;
  uint8_t bytes[HC_MAX];
  size_t n = (len - 9) / 2;
  const char *p = text + 7;
  for (size_t i = 0; i < n; ++i) {
    if (i == HC_IV) ++p;
    if (i == n - HC_TAG) ++p;
    const char *hi = memchr(hc_digits, *p++, 16);
    const char *lo = memchr(hc_digits, *p++, 16);
    if (!hi || !lo) return 0;
    bytes[i] = (uint8_t)((hi - hc_digits) * 16 + (lo - hc_digits));
  }
  return sqlite3_bind_blob(ins, col, bytes, (int)n, SQLITE_TRANSIENT) == SQLITE_OK;
}

static int trial_compact_column(sqlite3_stmt *row, int col) {
  if (sqlite3_column_type(row, col) != SQLITE_BLOB) return 0;
  int n = sqlite3_column_bytes(row, col);
  return n >= HC_MIN && n <= HC_MAX;
}

static int trial_compact_read(sqlite3_stmt *row, int col, char text[HC_TEXT + 1]) {
  text[0] = 0;
  if (!trial_compact_column(row, col)) return 0;
  const uint8_t *bytes = sqlite3_column_blob(row, col);
  if (!bytes) return 0;
  int n = sqlite3_column_bytes(row, col);
  memcpy(text, "enc:v1:", 7);
  char *p = text + 7;
  for (int i = 0; i < n; ++i) {
    if (i == HC_IV) *p++ = ':';
    if (i == n - HC_TAG) *p++ = ':';
    *p++ = hc_digits[bytes[i] >> 4];
    *p++ = hc_digits[bytes[i] & 15];
  }
  *p = 0;
  return 1;
}
#endif
