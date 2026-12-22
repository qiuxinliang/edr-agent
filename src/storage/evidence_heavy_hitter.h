#ifndef EDR_STORAGE_EVIDENCE_HEAVY_HITTER_H
#define EDR_STORAGE_EVIDENCE_HEAVY_HITTER_H

/* Bounded in-memory Space-Saving heavy-hitter tracker for local evidence cache
 * ingestion attribution (process_name, normalized_path_template, event_type,
 * value_class). Strictly header-only and static-allocated (~36 KiB).
 *
 * Privacy & attribution rules:
 * - Callers MUST record each newly inserted p0_candidates or context_facts row
 *   exactly once (never multiply shared context_facts by reference fan-out).
 * - Path templates strip ADS/query tails, collapse user homes and ephemeral
 *   GUID/hex/numeric runs, and remove control bytes so outputs pass
 *   command_result_typed.inc typed_text_valid().
 * - Cleared on cache open/close (window_scope = "process_session").
 */

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define EDR_HH_SLOTS 128u
#define EDR_HH_PROC_CAP 96u
#define EDR_HH_PATH_CAP 160u
#define EDR_HH_MAX_TOP_K 20u
#define EDR_HH_MAX_ETA_HOURS 87600u
#define EDR_HH_MIN_RATE_MS 60000ULL

typedef struct {
  uint8_t used;
  uint8_t event_type;
  uint8_t value_class;
  char process_name[EDR_HH_PROC_CAP];
  char path_template[EDR_HH_PATH_CAP];
  uint64_t bytes;
  uint64_t rows;
} EdrHeavyHitterSlot;

typedef struct {
  EdrHeavyHitterSlot slots[EDR_HH_SLOTS];
  uint32_t used_count;
  uint64_t total_bytes;
  uint64_t total_rows;
  uint64_t session_start_mono_ms;
} EdrHeavyHitterTable;

typedef struct {
  uint32_t tracked_slots;
  uint64_t session_bytes;
  uint64_t session_active_ms;
  uint64_t ingest_bytes_per_active_hour;
  uint32_t fill_eta_hours;
  uint32_t top1_share_bps;
  uint32_t top5_share_bps;
} EdrHeavyHitterSummary;

static inline int edr_hh_is_sep(char c) {
  return c == '\\' || c == '/';
}

static inline int edr_hh_is_hex(char c) {
  return isxdigit((unsigned char)c) != 0;
}

static inline int edr_hh_ascii_ieq_n(const char *a, const char *b, size_t n) {
  for (size_t i = 0; i < n; ++i) {
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
  }
  return 1;
}

static inline int edr_hh_match_guid(const char *s, size_t len, size_t *out_consumed) {
  /* 8-4-4-4-12 with optional surrounding braces */
  size_t off = 0u;
  int braced = 0;
  if (len >= 38u && s[0] == '{' && s[37] == '}') {
    off = 1u;
    braced = 1;
  } else if (len < 36u) {
    return 0;
  }
  const char *p = s + off;
  static const uint8_t groups[5] = {8u, 4u, 4u, 4u, 12u};
  size_t pos = 0u;
  for (size_t g = 0u; g < 5u; ++g) {
    for (uint8_t k = 0u; k < groups[g]; ++k) {
      if (!edr_hh_is_hex(p[pos++])) return 0;
    }
    if (g < 4u && p[pos++] != '-') return 0;
  }
  *out_consumed = braced ? 38u : 36u;
  return 1;
}

static inline void edr_hh_append_str(char *out, size_t cap, size_t *pos, const char *s) {
  while (*s && *pos + 1u < cap) {
    out[(*pos)++] = *s++;
  }
}

static inline void edr_hh_append_ch(char *out, size_t cap, size_t *pos, char c) {
  if (*pos + 1u < cap) out[(*pos)++] = c;
}

static inline void edr_hh_normalize_proc(const char *raw, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!raw || !raw[0]) {
    edr_hh_append_str(out, cap, &(size_t){0}, "unknown");
    return;
  }
  const char *base = raw;
  for (const char *p = raw; *p; ++p) {
    if (*p == '\\' || *p == '/') base = p + 1;
  }
  size_t o = 0u;
  for (const unsigned char *p = (const unsigned char *)base; *p && o + 1u < cap; ++p) {
    if (*p < 0x20u || *p == 0x7fu) continue;
    out[o++] = (char)(*p);
  }
  out[o] = '\0';
  if (o == 0u) {
    size_t z = 0u;
    edr_hh_append_str(out, cap, &z, "unknown");
    out[z] = '\0';
  }
}

static inline void edr_hh_normalize_path(const char *raw, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!raw || !raw[0]) return;

  /* Strip query tail ('?') and NTFS ADS stream (':' after drive letter). */
  size_t raw_len = 0u;
  for (size_t i = 0u; raw[i]; ++i) {
    char c = raw[i];
    if (c == '?') break;
    if (c == ':' && i >= 2u) break;
    if (c == ':' && i == 1u && !isalpha((unsigned char)raw[0])) break;
    raw_len = i + 1u;
  }

  size_t i = 0u;
  size_t o = 0u;
  while (i < raw_len && o + 1u < cap) {
    char c = raw[i];
    if ((unsigned char)c < 0x20u || (unsigned char)c == 0x7fu) {
      ++i;
      continue;
    }

    /* Collapse user home segments: \Users\<name>\, /Users/<name>/, /home/<name>/ */
    if (edr_hh_is_sep(c)) {
      const char *rest = raw + i + 1u;
      size_t rem = raw_len - (i + 1u);
      size_t prefix_len = 0u;
      if (rem > 6u && edr_hh_ascii_ieq_n(rest, "users", 5u) && edr_hh_is_sep(rest[5])) {
        prefix_len = 5u;
      } else if (rem > 5u && edr_hh_ascii_ieq_n(rest, "home", 4u) && rest[4] == '/') {
        prefix_len = 4u;
      }
      if (prefix_len > 0u) {
        edr_hh_append_ch(out, cap, &o, c);
        for (size_t k = 0u; k < prefix_len; ++k) edr_hh_append_ch(out, cap, &o, rest[k]);
        edr_hh_append_ch(out, cap, &o, rest[prefix_len]);
        size_t j = i + 1u + prefix_len + 1u;
        while (j < raw_len && !edr_hh_is_sep(raw[j])) ++j;
        edr_hh_append_str(out, cap, &o, "<user>");
        i = j;
        continue;
      }
    }

    /* Collapse Edge unpacker and Chromium scoped temp directory names. */
    if (i == 0u || edr_hh_is_sep(raw[i - 1u])) {
      size_t rem = raw_len - i;
      if (rem >= 23u && edr_hh_ascii_ieq_n(raw + i, "msedge_chrome_Unpacker_", 23u)) {
        edr_hh_append_str(out, cap, &o, "msedge_chrome_Unpacker_*");
        while (i < raw_len && !edr_hh_is_sep(raw[i])) ++i;
        continue;
      }
      if (rem >= 10u && edr_hh_ascii_ieq_n(raw + i, "scoped_dir", 10u)) {
        edr_hh_append_str(out, cap, &o, "scoped_dir*");
        while (i < raw_len && !edr_hh_is_sep(raw[i])) ++i;
        continue;
      }
    }

    /* Collapse GUIDs */
    size_t consumed = 0u;
    if (edr_hh_match_guid(raw + i, raw_len - i, &consumed)) {
      edr_hh_append_str(out, cap, &o, "<guid>");
      i += consumed;
      continue;
    }

    /* Collapse long hex runs (>=8 with at least one digit, or >=12 hex chars) */
    if (edr_hh_is_hex(c)) {
      size_t j = i;
      int has_digit = 0;
      while (j < raw_len && edr_hh_is_hex(raw[j])) {
        if (isdigit((unsigned char)raw[j])) has_digit = 1;
        ++j;
      }
      size_t run = j - i;
      int bound_left = (i == 0u || !isalnum((unsigned char)raw[i - 1u]));
      int bound_right = (j == raw_len || !isalnum((unsigned char)raw[j]));
      if (bound_left && bound_right && ((run >= 8u && has_digit) || run >= 12u)) {
        edr_hh_append_str(out, cap, &o, "<hex>");
        i = j;
        continue;
      }
      /* Collapse digit-only runs of length >= 4 */
      if (isdigit((unsigned char)c)) {
        size_t d = i;
        while (d < raw_len && isdigit((unsigned char)raw[d])) ++d;
        if (d - i >= 4u && d == j) {
          edr_hh_append_str(out, cap, &o, "<num>");
          i = d;
          continue;
        }
      }
    }

    edr_hh_append_ch(out, cap, &o, c);
    ++i;
  }
  out[o] = '\0';
}

static inline void edr_hh_reset(EdrHeavyHitterTable *t, uint64_t now_mono_ms) {
  if (!t) return;
  memset(t, 0, sizeof(*t));
  t->session_start_mono_ms = now_mono_ms;
}

static inline void edr_hh_record(EdrHeavyHitterTable *t, const char *proc,
                                 const char *path, uint32_t event_type,
                                 uint32_t value_class, uint64_t bytes) {
  if (!t) return;
  char pnorm[EDR_HH_PROC_CAP];
  char tnorm[EDR_HH_PATH_CAP];
  edr_hh_normalize_proc(proc, pnorm, sizeof(pnorm));
  edr_hh_normalize_path(path, tnorm, sizeof(tnorm));
  uint8_t et = event_type > 255u ? 255u : (uint8_t)event_type;
  uint8_t vc = value_class > 255u ? 255u : (uint8_t)value_class;

  t->total_bytes += bytes;
  t->total_rows += 1u;

  for (uint32_t i = 0u; i < t->used_count; ++i) {
    EdrHeavyHitterSlot *s = &t->slots[i];
    if (s->used && s->event_type == et && s->value_class == vc &&
        strcmp(s->process_name, pnorm) == 0 &&
        strcmp(s->path_template, tnorm) == 0) {
      s->bytes += bytes;
      s->rows += 1u;
      return;
    }
  }

  if (t->used_count < EDR_HH_SLOTS) {
    EdrHeavyHitterSlot *s = &t->slots[t->used_count++];
    memset(s, 0, sizeof(*s));
    s->used = 1u;
    s->event_type = et;
    s->value_class = vc;
    strncpy(s->process_name, pnorm, sizeof(s->process_name) - 1u);
    strncpy(s->path_template, tnorm, sizeof(s->path_template) - 1u);
    s->bytes = bytes;
    s->rows = 1u;
    return;
  }

  /* Space-Saving eviction: replace slot with minimum bytes. */
  uint32_t min_idx = 0u;
  uint64_t min_bytes = t->slots[0].bytes;
  for (uint32_t i = 1u; i < EDR_HH_SLOTS; ++i) {
    if (t->slots[i].bytes < min_bytes) {
      min_bytes = t->slots[i].bytes;
      min_idx = i;
    }
  }
  EdrHeavyHitterSlot *victim = &t->slots[min_idx];
  uint64_t prev_bytes = victim->bytes;
  uint64_t prev_rows = victim->rows;
  memset(victim, 0, sizeof(*victim));
  victim->used = 1u;
  victim->event_type = et;
  victim->value_class = vc;
  strncpy(victim->process_name, pnorm, sizeof(victim->process_name) - 1u);
  strncpy(victim->path_template, tnorm, sizeof(victim->path_template) - 1u);
  victim->bytes = prev_bytes + bytes;
  victim->rows = prev_rows + 1u;
}

static inline int edr_hh_slot_better(const EdrHeavyHitterSlot *a, const EdrHeavyHitterSlot *b) {
  if (a->bytes != b->bytes) return a->bytes > b->bytes;
  if (a->rows != b->rows) return a->rows > b->rows;
  return strcmp(a->process_name, b->process_name) < 0;
}

static inline size_t edr_hh_top_k(const EdrHeavyHitterTable *t, EdrHeavyHitterSlot *out, size_t max_k) {
  if (!t || !out || max_k == 0u) return 0u;
  size_t k = 0u;
  for (uint32_t i = 0u; i < t->used_count; ++i) {
    const EdrHeavyHitterSlot *cur = &t->slots[i];
    if (!cur->used) continue;
    size_t pos = k;
    if (k < max_k) {
      out[k++] = *cur;
      pos = k - 1u;
    } else if (edr_hh_slot_better(cur, &out[max_k - 1u])) {
      out[max_k - 1u] = *cur;
      pos = max_k - 1u;
    } else {
      continue;
    }
    while (pos > 0u && edr_hh_slot_better(&out[pos], &out[pos - 1u])) {
      EdrHeavyHitterSlot tmp = out[pos - 1u];
      out[pos - 1u] = out[pos];
      out[pos] = tmp;
      --pos;
    }
  }
  return k;
}

static inline uint32_t edr_hh_share_bps(uint64_t part, uint64_t total) {
  if (total == 0u || part == 0u) return 0u;
  if (part >= total) return 10000u;
  /* Avoid 64-bit overflow for large byte totals. */
  if (part <= UINT64_MAX / 10000ULL) {
    uint64_t bps = (part * 10000ULL) / total;
    return bps > 10000ULL ? 10000u : (uint32_t)bps;
  }
  uint64_t scaled_total = total / 10000ULL;
  if (scaled_total == 0u) return 10000u;
  uint64_t bps = part / scaled_total;
  return bps > 10000ULL ? 10000u : (uint32_t)bps;
}

static inline void edr_hh_summarize(const EdrHeavyHitterTable *t, uint64_t now_mono_ms,
                                    uint64_t physical_bytes, uint64_t max_bytes,
                                    EdrHeavyHitterSummary *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  if (!t) return;
  out->tracked_slots = t->used_count;
  out->session_bytes = t->total_bytes;
  out->session_active_ms = (now_mono_ms > t->session_start_mono_ms)
      ? (now_mono_ms - t->session_start_mono_ms) : 0u;

  if (out->session_active_ms >= EDR_HH_MIN_RATE_MS && t->total_bytes > 0u) {
    /* Overflow-safe bytes * 3600000 / session_active_ms */
    uint64_t q = t->total_bytes / out->session_active_ms;
    uint64_t r = t->total_bytes % out->session_active_ms;
    uint64_t rate = q * 3600000ULL + (r * 3600000ULL) / out->session_active_ms;
    out->ingest_bytes_per_active_hour = rate;
  } else {
    out->ingest_bytes_per_active_hour = 0u;
  }

  if (out->ingest_bytes_per_active_hour == 0u || max_bytes == 0u || physical_bytes >= max_bytes) {
    out->fill_eta_hours = 0u;
  } else {
    uint64_t remaining = max_bytes - physical_bytes;
    uint64_t eta = remaining / out->ingest_bytes_per_active_hour;
    out->fill_eta_hours = eta > (uint64_t)EDR_HH_MAX_ETA_HOURS ? EDR_HH_MAX_ETA_HOURS : (uint32_t)eta;
  }

  EdrHeavyHitterSlot top[5];
  size_t n = edr_hh_top_k(t, top, 5u);
  if (n >= 1u) {
    out->top1_share_bps = edr_hh_share_bps(top[0].bytes, t->total_bytes);
    uint64_t sum5 = 0u;
    for (size_t i = 0u; i < n; ++i) sum5 += top[i].bytes;
    out->top5_share_bps = edr_hh_share_bps(sum5, t->total_bytes);
  }
}

#endif
