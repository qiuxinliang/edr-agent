#ifndef EDR_SCRIPT_PREVIEW_H
#define EDR_SCRIPT_PREVIEW_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_SCRIPT_TRUNC_MARKER " ...[TRUNCATED]... "

typedef struct {
  size_t raw_len;
  size_t ws_bytes;
  size_t collapsed_len;
  unsigned ws_pct;
  int ws_padding_suspected;
} EdrScriptPreviewStats;

typedef struct {
  size_t raw_len;
  size_t collapsed_len;
  size_t out_len;
  unsigned ws_pct;
  int ws_padding_suspected;
  int ws_collapsed;
  int truncated;
} EdrScriptPreviewResult;

static inline int edr_script_is_ws(unsigned char c) {
  return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f';
}

static inline size_t edr_script_utf8_floor(const char *s, size_t max_len) {
  if (!s || max_len == 0u) return 0u;
  size_t cut = max_len - 1u;
  size_t walked = 0u;
  while (cut > 0u && walked < 3u && (((unsigned char)s[cut] & 0xc0u) == 0x80u)) {
    --cut;
    ++walked;
  }
  unsigned char lead = (unsigned char)s[cut];
  if ((lead & 0xc0u) == 0x80u) return cut;
  size_t width = lead < 0x80u ? 1u : (lead & 0xe0u) == 0xc0u ? 2u :
                 (lead & 0xf0u) == 0xe0u ? 3u : (lead & 0xf8u) == 0xf0u ? 4u : 1u;
  return (max_len - cut < width) ? cut : max_len;
}

static inline size_t edr_script_utf8_ceil(const char *s, size_t len, size_t offset) {
  if (!s) return 0u;
  if (offset > len) return len;
  while (offset < len && (((unsigned char)s[offset] & 0xc0u) == 0x80u)) {
    ++offset;
  }
  return offset;
}

static inline void edr_script_preview_analyze(const char *src, size_t len,
                                            EdrScriptPreviewStats *out) {
  EdrScriptPreviewStats st = {0};
  st.raw_len = len;
  if (src && len > 0u) {
    int prev_ws = 0;
    for (size_t i = 0u; i < len; ++i) {
      unsigned char c = (unsigned char)src[i];
      if (edr_script_is_ws(c)) {
        st.ws_bytes++;
        if (!prev_ws) {
          st.collapsed_len++;
          prev_ws = 1;
        }
      } else if (c >= 0x20u && c != 0x7fu) {
        st.collapsed_len++;
        prev_ws = 0;
      }
    }
    st.ws_pct = (unsigned)((st.ws_bytes * 100u) / len);
    st.ws_padding_suspected = (len >= 512u && st.ws_pct >= 50u) ? 1 : 0;
  }
  if (out) *out = st;
}

static inline size_t edr_script_emit_collapsed(const char *src, size_t start, size_t end,
                                               char *dst, size_t dst_cap, int json_safe,
                                               int strip_leading_ws) {
  if (!dst || dst_cap == 0u) return 0u;
  if (!src || start >= end) {
    dst[0] = '\0';
    return 0u;
  }
  size_t pos = 0u;
  int prev_ws = strip_leading_ws ? 1 : 0;
  for (size_t i = start; i < end && pos + 1u < dst_cap; ++i) {
    unsigned char c = (unsigned char)src[i];
    if (edr_script_is_ws(c)) {
      if (!prev_ws) {
        dst[pos++] = ' ';
        prev_ws = 1;
      }
    } else if (c >= 0x20u && c != 0x7fu) {
      if (json_safe && (c == '"' || c == '\\')) c = '\'';
      dst[pos++] = (char)c;
      prev_ws = 0;
    }
  }
  pos = edr_script_utf8_floor(dst, pos);
  dst[pos] = '\0';
  return pos;
}

static inline size_t edr_script_preview_format_ex(const char *src, size_t len, char *dst,
                                                  size_t dst_cap, int json_safe,
                                                  EdrScriptPreviewResult *out) {
  EdrScriptPreviewResult res = {0};
  if (!dst || dst_cap == 0u) {
    if (out) *out = res;
    return 0u;
  }
  dst[0] = '\0';
  if (!src) len = 0u;
  EdrScriptPreviewStats stats;
  edr_script_preview_analyze(src, len, &stats);
  res.raw_len = stats.raw_len;
  res.collapsed_len = stats.collapsed_len;
  res.ws_pct = stats.ws_pct;
  res.ws_padding_suspected = stats.ws_padding_suspected;
  res.ws_collapsed = (stats.collapsed_len < len) ? 1 : 0;

  if (stats.collapsed_len + 1u <= dst_cap) {
    res.out_len = edr_script_emit_collapsed(src, 0u, len, dst, dst_cap, json_safe, 0);
    if (out) *out = res;
    return res.out_len;
  }

  const size_t mark_len = sizeof(EDR_SCRIPT_TRUNC_MARKER) - 1u;
  res.truncated = 1;
  if (dst_cap <= mark_len + 8u) {
    res.out_len = edr_script_emit_collapsed(src, 0u, len, dst, dst_cap, json_safe, 0);
    if (out) *out = res;
    return res.out_len;
  }

  size_t avail = dst_cap - 1u - mark_len;
  size_t head_budget = (avail * 3u) / 4u;
  size_t tail_budget = avail - head_budget;

  size_t head_len = edr_script_emit_collapsed(src, 0u, len, dst, head_budget + 1u, json_safe, 0);
  memcpy(dst + head_len, EDR_SCRIPT_TRUNC_MARKER, mark_len);
  size_t offset = head_len + mark_len;

  /* Walk backward to locate the earliest byte offset whose collapsed tail fits tail_budget. */
  size_t tail_start = len;
  size_t tail_count = 0u;
  int prev_ws = 0;
  for (size_t i = len; i > 0u; --i) {
    unsigned char c = (unsigned char)src[i - 1u];
    if (edr_script_is_ws(c)) {
      if (!prev_ws) {
        if (tail_count + 1u > tail_budget) break;
        tail_count++;
        prev_ws = 1;
      }
    } else if (c >= 0x20u && c != 0x7fu) {
      if (tail_count + 1u > tail_budget) break;
      tail_count++;
      prev_ws = 0;
    }
    tail_start = i - 1u;
  }
  tail_start = edr_script_utf8_ceil(src, len, tail_start);
  size_t rem_cap = dst_cap - offset;
  size_t tail_len = edr_script_emit_collapsed(src, tail_start, len, dst + offset,
                                              rem_cap, json_safe, 0);
  res.out_len = offset + tail_len;
  dst[res.out_len] = '\0';
  if (out) *out = res;
  return res.out_len;
}

static inline size_t edr_script_preview_format(const char *src, size_t len, char *dst,
                                               size_t dst_cap, EdrScriptPreviewResult *out) {
  return edr_script_preview_format_ex(src, len, dst, dst_cap, 0, out);
}

static inline size_t edr_script_tail_format(const char *src, size_t len, char *dst,
                                            size_t dst_cap) {
  if (!dst || dst_cap == 0u) return 0u;
  dst[0] = '\0';
  if (!src || len == 0u || dst_cap < 2u) return 0u;
  size_t budget = dst_cap - 1u;
  size_t start = len;
  size_t count = 0u;
  int prev_ws = 0;
  for (size_t i = len; i > 0u; --i) {
    unsigned char c = (unsigned char)src[i - 1u];
    if (edr_script_is_ws(c)) {
      if (!prev_ws) {
        if (count + 1u > budget) break;
        count++;
        prev_ws = 1;
      }
    } else if (c >= 0x20u && c != 0x7fu) {
      if (count + 1u > budget) break;
      count++;
      prev_ws = 0;
    }
    start = i - 1u;
  }
  start = edr_script_utf8_ceil(src, len, start);
  size_t n = edr_script_emit_collapsed(src, start, len, dst, dst_cap, 0, 1);
  if (n == 0u && len > 0u) {
    /* All-whitespace tail still records a single collapsed space if requested. */
    n = edr_script_emit_collapsed(src, start, len, dst, dst_cap, 0, 0);
  }
  return n;
}

static inline void edr_amsi_put_utf8(uint32_t cp, char *out, size_t out_cap, size_t *pos) {
  size_t p = *pos;
  if (cp <= 0x7fu) {
    if (p + 1u < out_cap) out[p++] = (char)cp;
  } else if (cp <= 0x7ffu) {
    if (p + 2u < out_cap) {
      out[p++] = (char)(0xc0u | (cp >> 6));
      out[p++] = (char)(0x80u | (cp & 0x3fu));
    }
  } else if (cp <= 0xffffu) {
    if (p + 3u < out_cap) {
      out[p++] = (char)(0xe0u | (cp >> 12));
      out[p++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
      out[p++] = (char)(0x80u | (cp & 0x3fu));
    }
  } else if (cp <= 0x10ffffu) {
    if (p + 4u < out_cap) {
      out[p++] = (char)(0xf0u | (cp >> 18));
      out[p++] = (char)(0x80u | ((cp >> 12) & 0x3fu));
      out[p++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
      out[p++] = (char)(0x80u | (cp & 0x3fu));
    }
  }
  *pos = p;
}

static inline size_t edr_amsi_decode_raw_to_utf8(const uint8_t *raw, size_t raw_len,
                                                 char *out, size_t out_cap,
                                                 size_t *out_len) {
  if (!out || out_cap == 0u) {
    if (out_len) *out_len = 0u;
    return 0u;
  }
  out[0] = '\0';
  if (!raw || raw_len == 0u) {
    if (out_len) *out_len = 0u;
    return 0u;
  }

  size_t start = 0u;
  int is_utf16le = 0;
  if (raw_len >= 2u && raw[0] == 0xffu && raw[1] == 0xfeu) {
    is_utf16le = 1;
    start = 2u;
  } else if (raw_len >= 4u && (raw_len & 1u) == 0u) {
    size_t sample_bytes = raw_len;
    if (sample_bytes >= 2u && raw[sample_bytes - 2u] == 0u && raw[sample_bytes - 1u] == 0u) {
      sample_bytes -= 2u;
    }
    if (sample_bytes > 256u) sample_bytes = 256u;
    size_t pairs = sample_bytes / 2u;
    size_t odd_zeros = 0u, even_zeros = 0u;
    for (size_t i = 0u; i < pairs; ++i) {
      if (raw[i * 2u] == 0u) even_zeros++;
      if (raw[i * 2u + 1u] == 0u) odd_zeros++;
    }
    if (pairs > 0u && odd_zeros > 0u && odd_zeros * 2u >= pairs && even_zeros == 0u) {
      is_utf16le = 1;
    }
  }

  size_t pos = 0u;
  if (is_utf16le) {
    for (size_t i = start; i + 1u < raw_len && pos + 1u < out_cap; i += 2u) {
      uint32_t u = (uint32_t)raw[i] | ((uint32_t)raw[i + 1u] << 8);
      if (u == 0u) continue;
      if (u >= 0xd800u && u <= 0xdbffu) {
        if (i + 3u < raw_len) {
          uint32_t lo = (uint32_t)raw[i + 2u] | ((uint32_t)raw[i + 3u] << 8);
          if (lo >= 0xdc00u && lo <= 0xdfffu) {
            uint32_t cp = 0x10000u + (((u - 0xd800u) << 10) | (lo - 0xdc00u));
            if (pos + 4u >= out_cap) break;
            edr_amsi_put_utf8(cp, out, out_cap, &pos);
            i += 2u;
            continue;
          }
        }
        if (pos + 3u >= out_cap) break;
        edr_amsi_put_utf8(0xfffdu, out, out_cap, &pos);
      } else if (u >= 0xdc00u && u <= 0xdfffu) {
        if (pos + 3u >= out_cap) break;
        edr_amsi_put_utf8(0xfffdu, out, out_cap, &pos);
      } else {
        size_t need = (u <= 0x7fu) ? 1u : (u <= 0x7ffu) ? 2u : 3u;
        if (pos + need >= out_cap) break;
        edr_amsi_put_utf8(u, out, out_cap, &pos);
      }
    }
  } else {
    size_t i = 0u;
    while (i < raw_len && pos + 1u < out_cap) {
      uint8_t b = raw[i];
      if (b == 0u) {
        ++i;
        continue;
      }
      if (b < 0x80u) {
        out[pos++] = (char)b;
        ++i;
      } else if ((b & 0xe0u) == 0xc0u && b >= 0xc2u && i + 1u < raw_len &&
                 (raw[i + 1u] & 0xc0u) == 0x80u) {
        if (pos + 2u >= out_cap) break;
        out[pos++] = (char)b;
        out[pos++] = (char)raw[i + 1u];
        i += 2u;
      } else if ((b & 0xf0u) == 0xe0u && i + 2u < raw_len &&
                 (raw[i + 1u] & 0xc0u) == 0x80u && (raw[i + 2u] & 0xc0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(b & 0x0fu) << 12) | ((uint32_t)(raw[i + 1u] & 0x3fu) << 6) |
                      (uint32_t)(raw[i + 2u] & 0x3fu);
        if (cp >= 0x0800u && (cp < 0xd800u || cp > 0xdfffu)) {
          if (pos + 3u >= out_cap) break;
          out[pos++] = (char)b;
          out[pos++] = (char)raw[i + 1u];
          out[pos++] = (char)raw[i + 2u];
        } else {
          if (pos + 3u >= out_cap) break;
          edr_amsi_put_utf8(0xfffdu, out, out_cap, &pos);
        }
        i += 3u;
      } else if ((b & 0xf8u) == 0xf0u && b <= 0xf4u && i + 3u < raw_len &&
                 (raw[i + 1u] & 0xc0u) == 0x80u && (raw[i + 2u] & 0xc0u) == 0x80u &&
                 (raw[i + 3u] & 0xc0u) == 0x80u) {
        uint32_t cp = ((uint32_t)(b & 0x07u) << 18) | ((uint32_t)(raw[i + 1u] & 0x3fu) << 12) |
                      ((uint32_t)(raw[i + 2u] & 0x3fu) << 6) | (uint32_t)(raw[i + 3u] & 0x3fu);
        if (cp >= 0x10000u && cp <= 0x10ffffu) {
          if (pos + 4u >= out_cap) break;
          out[pos++] = (char)b;
          out[pos++] = (char)raw[i + 1u];
          out[pos++] = (char)raw[i + 2u];
          out[pos++] = (char)raw[i + 3u];
        } else {
          if (pos + 3u >= out_cap) break;
          edr_amsi_put_utf8(0xfffdu, out, out_cap, &pos);
        }
        i += 4u;
      } else {
        if (pos + 3u >= out_cap) break;
        edr_amsi_put_utf8(0xfffdu, out, out_cap, &pos);
        ++i;
      }
    }
  }

  out[pos] = '\0';
  if (out_len) *out_len = pos;
  return pos;
}

#ifdef __cplusplus
}
#endif

#endif
