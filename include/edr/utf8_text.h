#ifndef EDR_UTF8_TEXT_H
#define EDR_UTF8_TEXT_H

#include <stddef.h>

/* NUL-free, RFC 3629 UTF-8 for length-delimited evidence text. */
static inline int edr_utf8_text_valid(const char *text, size_t length) {
  const unsigned char *p = (const unsigned char *)text;
  const unsigned char *end;
  if (!text) return length == 0u;
  end = p + length;
  while (p < end) {
    unsigned char c = *p++;
    if (c == 0u) return 0;
    if (c <= 0x7fu) continue;
    if (c >= 0xc2u && c <= 0xdfu) {
      if ((size_t)(end - p) < 1u || (p[0] & 0xc0u) != 0x80u) return 0;
      p += 1;
    } else if (c >= 0xe0u && c <= 0xefu) {
      if ((size_t)(end - p) < 2u || (p[0] & 0xc0u) != 0x80u ||
          (p[1] & 0xc0u) != 0x80u ||
          (c == 0xe0u && p[0] < 0xa0u) || (c == 0xedu && p[0] > 0x9fu)) return 0;
      p += 2;
    } else if (c >= 0xf0u && c <= 0xf4u) {
      if ((size_t)(end - p) < 3u || (p[0] & 0xc0u) != 0x80u ||
          (p[1] & 0xc0u) != 0x80u ||
          (p[2] & 0xc0u) != 0x80u || (c == 0xf0u && p[0] < 0x90u) ||
          (c == 0xf4u && p[0] > 0x8fu)) return 0;
      p += 3;
    } else {
      return 0;
    }
  }
  return 1;
}

#endif
