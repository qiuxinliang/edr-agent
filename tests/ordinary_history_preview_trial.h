/* Private D05 trial. Never share keys or authenticated field names with
 * readers which interpret all recovered bytes as NUL-terminated text. */
#ifndef EDR_ORDINARY_HISTORY_PREVIEW_TRIAL_H
#define EDR_ORDINARY_HISTORY_PREVIEW_TRIAL_H
#if !defined(EDR_TEST_HISTORY_SEGMENTS) || !defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING) || defined(_WIN32)
#error "Only isolated POSIX history tests may enable the preview codec"
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <zstd.h>

enum { HP_LIMIT = 2048, HP_HEADER = 3 };

static struct {
  int level;
  int damage_next;
  uint64_t rows, plain, encoded, packed, reads, expanded;
} s_preview;

void edr_test_preview_stats(uint64_t *rows, uint64_t *plain, uint64_t *encoded,
                            uint64_t *packed, uint64_t *reads, uint64_t *expanded) {
  *rows = s_preview.rows;
  *plain = s_preview.plain;
  *encoded = s_preview.encoded;
  *packed = s_preview.packed;
  *reads = s_preview.reads;
  *expanded = s_preview.expanded;
}

/* A malformed inner frame must fail even if both GCM tags are authentic. */
void edr_test_preview_damage_next(void) {
  s_preview.damage_next = 1;
}

static int trial_preview_level(void) {
  const char *level = getenv("EDR_TEST_HISTORY_ZSTD");
  if (!level || !*level || !strcmp(level, "0")) return 0;
  if (level[1] || (*level != '1' && *level != '3' && *level != '5')) return -1;
  return *level - '0';
}

/* The input is the owner's already clipped C string. A leading NUL can
 * never occur in a nonempty raw preview. Keep empty and incompressible
 * fields byte for byte. Authenticate this marker and the original length
 * inside the field, without any plaintext column in the index. */
static int trial_preview_encode(const char **text, size_t *n, uint8_t *buf) {
  if (*n > HP_LIMIT || s_preview.level < 0) return 0;
  size_t plain = *n;
  if (s_preview.level && plain > HP_HEADER) {
    size_t z = ZSTD_compress(buf + HP_HEADER, ZSTD_COMPRESSBOUND(HP_LIMIT),
                             *text, plain, s_preview.level);
    if (ZSTD_isError(z)) return 0;
    if (z + HP_HEADER < plain) {
      buf[0] = 0;
      buf[1] = (uint8_t)(plain >> 8);
      buf[2] = (uint8_t)plain;
      *text = (const char *)buf;
      *n = z + HP_HEADER;
      if (s_preview.damage_next) {
        s_preview.damage_next = 0;
        --*n;
      }
      ++s_preview.packed;
    }
  }
  ++s_preview.rows;
  s_preview.plain += plain;
  s_preview.encoded += *n;
  return 1;
}

/* Called only after successful GCM authentication. Reject malformed
 * frames, including trailing data, even outside the returned page. */
static int trial_preview_decode(const uint8_t *pt, size_t n, char *out, size_t cap) {
  if (n > HP_LIMIT || !cap) return 0;
  if (!n || pt[0]) {
    if (n >= cap || memchr(pt, 0, n)) return 0;
    memcpy(out, pt, n);
  } else {
    if (s_preview.level <= 0 || n <= HP_HEADER) return 0;
    size_t expected = ((size_t)pt[1] << 8) | pt[2];
    const uint8_t *frame = pt + HP_HEADER;
    size_t size = n - HP_HEADER;
    if (expected <= n || expected > HP_LIMIT || expected >= cap ||
        ZSTD_getFrameContentSize(frame, size) != expected ||
        ZSTD_getDictID_fromFrame(frame, size) ||
        ZSTD_findFrameCompressedSize(frame, size) != size ||
        ZSTD_decompress(out, expected, frame, size) != expected ||
        memchr(out, 0, expected)) return 0;
    n = expected;
    s_preview.expanded += n;
  }
  out[n] = 0;
  ++s_preview.reads;
  return 1;
}
#endif
