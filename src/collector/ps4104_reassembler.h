#ifndef EDR_PS4104_REASSEMBLER_H
#define EDR_PS4104_REASSEMBLER_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#include "edr/script_preview.h"
#include "edr/sha256.h"
#include "edr/types.h"
#include "edr/utf8_text.h"
#include "security_event_xml.h"

#define EDR_PS4104_MAX_SLOTS 16u
#define EDR_PS4104_MAX_BYTES EDR_PS4104_ORIGINAL_MAX
#define EDR_PS4104_MAX_FRAGS_PER_SLOT 128u
#define EDR_PS4104_TTL_NS (UINT64_C(60) * UINT64_C(1000000000))

typedef struct {
  char channel[96];
  uint32_t pid;
  uint64_t start_key;
  uint64_t creation_time;
} EdrPs4104Source;

typedef struct {
  uint8_t received;
  uint8_t has_digest;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  size_t original_len;
} EdrPs4104Frag;

/* Compare decoded paths without retaining a pathname for every window.
 * A missing path is not a vote for the path in a different fragment. */
typedef struct {
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  uint16_t bytes;
  uint8_t ambiguous;
} EdrPs4104PathProof;

typedef struct {
  uint8_t active;
  uint8_t conflicted;
  EdrPs4104Source source;
  char script_block_id[96];
  uint32_t message_total;
  uint32_t received_count;
  uint64_t last_seen_ns;
  uint64_t first_event_ns, last_event_ns;
  size_t original_len;
  size_t buffered_len;
  size_t total_ws_bytes;
  char *prefix;
  EdrPs4104Frag *frags;
  EdrPs4104PathProof path;
  char penult_tail[512];
  size_t penult_tail_len;
  char final_tail[512];
  size_t final_tail_len;
} EdrPs4104Slot;

typedef struct {
#if defined(_WIN32)
  SRWLOCK lock;
#else
  pthread_mutex_t lock;
#endif
  int initialized;
  void (*resolve_generation)(EdrPs4104Source *, uint64_t);
  void (*prove_single)(EdrPs4104Source *, uint64_t);
  uint32_t (*stage_original)(uint32_t, uint64_t, uint64_t, uint64_t, uint64_t,
                             const char *, size_t);
  EdrPs4104Slot *slots;
  uint64_t ttl_evictions;
  uint64_t capacity_evictions;
  uint64_t fragment_conflicts;
} EdrPs4104Reassembler;

typedef struct {
  char *heap_text;
  const char *text;
  EdrPs4104Source source;
  uint64_t first_event_ns, last_event_ns;
  size_t retained_len;
  size_t original_len;
  size_t total_ws_bytes;
  uint8_t capped_64k;
  uint8_t has_sha256;
  uint16_t omitted_path_bytes;
  char sha256[65];
  char tail[512];
  size_t tail_len;
} EdrPs4104Assembled;

static inline void edr_ps4104_lock(EdrPs4104Reassembler *r) {
#if defined(_WIN32)
  AcquireSRWLockExclusive(&r->lock);
#else
  (void)pthread_mutex_lock(&r->lock);
#endif
}

static inline void edr_ps4104_unlock(EdrPs4104Reassembler *r) {
#if defined(_WIN32)
  ReleaseSRWLockExclusive(&r->lock);
#else
  (void)pthread_mutex_unlock(&r->lock);
#endif
}

static inline void edr_ps4104_reassembler_init(EdrPs4104Reassembler *r) {
  if (!r) return;
  memset(r, 0, sizeof(*r));
#if defined(_WIN32)
  SRWLOCK init_lock = SRWLOCK_INIT;
  r->lock = init_lock;
#else
  (void)pthread_mutex_init(&r->lock, NULL);
#endif
  r->initialized = 1;
}

static inline void edr_ps4104_slot_free_contents(EdrPs4104Slot *s) {
  if (!s) return;
  free(s->frags);
  free(s->prefix);
  memset(s, 0, sizeof(*s));
}

static inline void edr_ps4104_reassembler_shutdown(EdrPs4104Reassembler *r) {
  if (!r || !r->initialized) return;
  edr_ps4104_lock(r);
  if (r->slots) {
    for (size_t i = 0u; i < EDR_PS4104_MAX_SLOTS; ++i) {
      edr_ps4104_slot_free_contents(&r->slots[i]);
    }
    free(r->slots);
    r->slots = NULL;
  }
  edr_ps4104_unlock(r);
#if !defined(_WIN32)
  (void)pthread_mutex_destroy(&r->lock);
#endif
  r->initialized = 0;
}

static inline void edr_ps4104_assembled_free(EdrPs4104Assembled *a) {
  if (!a) return;
  free(a->heap_text);
  memset(a, 0, sizeof(*a));
}

static inline size_t edr_ps4104_utf8_floor(const char *s, size_t max_len) {
  if (!s || max_len == 0u) return 0u;
  /* The next byte may have already been discarded when the cap was hit. */
  size_t cut = max_len - 1u;
  while (cut > 0u && (((unsigned char)s[cut] & 0xc0u) == 0x80u)) {
    --cut;
  }
  unsigned char lead = (unsigned char)s[cut];
  size_t width = lead < 0x80u ? 1u : lead < 0xe0u ? 2u : lead < 0xf0u ? 3u : 4u;
  return max_len - cut < width ? cut : max_len;
}

static inline int edr_ps4104_same_block(const EdrPs4104Slot *slot,
                                        const EdrPs4104Source *source,
                                        const char *id) {
  return slot->source.pid == source->pid &&
         strcmp(slot->source.channel, source->channel) == 0 &&
         strcmp(slot->script_block_id, id) == 0;
}

static inline int edr_ps4104_same_generation(const EdrPs4104Slot *slot,
                                             const EdrPs4104Source *source) {
  return slot->source.start_key == source->start_key &&
         slot->source.creation_time == source->creation_time;
}

/* Singles never allocate a fragment slot. Resolve their lifetime before
 * taking this lock, even when there is no pending multipart block. */
static inline int edr_ps4104_single_conflicts(
    EdrPs4104Reassembler *r, const EdrPs4104Source *source, const char *id,
    uint64_t now_ns) {
  if (!r || !r->initialized || !*id || !source->pid) return 0;
  edr_ps4104_lock(r);
  for (size_t i = 0u; r->slots && i < EDR_PS4104_MAX_SLOTS; ++i) {
    EdrPs4104Slot *s = &r->slots[i];
    if (!s->active || !edr_ps4104_same_block(s, source, id) ||
        (now_ns >= s->last_seen_ns && now_ns - s->last_seen_ns >= EDR_PS4104_TTL_NS) ||
        !edr_ps4104_same_generation(s, source)) continue;
    if (!s->conflicted) r->fragment_conflicts++;
    s->conflicted = 1u;
    edr_ps4104_unlock(r);
    return 1;
  }
  edr_ps4104_unlock(r);
  return 0;
}

static inline void edr_ps4104_digest(const char *bytes, size_t n,
                                    uint8_t digest[EDR_SHA256_DIGEST_LEN]) {
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  edr_sha256_update(&ctx, (const uint8_t *)bytes, n);
  edr_sha256_final(&ctx, digest);
}

static inline size_t edr_ps4104_count_ws(const char *s, size_t n) {
  size_t ws = 0u;
  if (!s) return 0u;
  for (size_t i = 0u; i < n; ++i) {
    if (edr_script_is_ws((unsigned char)s[i])) ws++;
  }
  return ws;
}

static inline void edr_ps4104_extract_tail(const char *s, size_t n,
                                           char *tail_out, size_t tail_cap,
                                           size_t *tail_len) {
  if (!tail_out || tail_cap == 0u) {
    if (tail_len) *tail_len = 0u;
    return;
  }
  tail_out[0] = '\0';
  if (!s || n == 0u || tail_cap < 2u) {
    if (tail_len) *tail_len = 0u;
    return;
  }
  size_t copy = n < (tail_cap - 1u) ? n : (tail_cap - 1u);
  size_t start = n - copy;
  start = edr_script_utf8_ceil(s, n, start);
  copy = n - start;
  if (copy > 0u) memcpy(tail_out, s + start, copy);
  tail_out[copy] = '\0';
  if (tail_len) *tail_len = copy;
}

static inline void edr_ps4104_combine_tails(const char *first, size_t first_len,
                                            const char *second, size_t second_len,
                                            char *tail_out, size_t tail_cap,
                                            size_t *tail_len) {
  if (second_len >= tail_cap - 1u || first_len == 0u) {
    edr_ps4104_extract_tail(second, second_len, tail_out, tail_cap, tail_len);
    return;
  }
  char combined[1024];
  size_t total = first_len + second_len;
  if (total > sizeof(combined)) {
    size_t trim = total - sizeof(combined);
    first += trim;
    first_len -= trim;
    total = sizeof(combined);
  }
  if (first_len > 0u) memcpy(combined, first, first_len);
  if (second_len > 0u) memcpy(combined + first_len, second, second_len);
  edr_ps4104_extract_tail(combined, total, tail_out, tail_cap, tail_len);
}

static inline void edr_ps4104_xml_scan_ws_and_tail(const char *p, const char *end,
                                                   size_t *out_ws_bytes,
                                                   char *tail_out, size_t tail_cap,
                                                   size_t *tail_len) {
  size_t ws = 0u;
  char ring[512];
  const size_t ring_cap = sizeof(ring);
  size_t ring_pos = 0u, ring_total = 0u;
  while (p < end) {
    char c = *p++;
    size_t rem = (size_t)(end - p);
    if (c == '&') {
      if (rem >= 4u && memcmp(p, "amp;", 4u) == 0) { c = '&'; p += 4u; }
      else if (rem >= 3u && memcmp(p, "lt;", 3u) == 0) { c = '<'; p += 3u; }
      else if (rem >= 3u && memcmp(p, "gt;", 3u) == 0) { c = '>'; p += 3u; }
      else if (rem >= 5u && memcmp(p, "quot;", 5u) == 0) { c = '"'; p += 5u; }
      else if (rem >= 5u && memcmp(p, "apos;", 5u) == 0) { c = '\''; p += 5u; }
    }
    if (edr_script_is_ws((unsigned char)c)) ws++;
    ring[ring_pos] = c;
    ring_pos = (ring_pos + 1u) % ring_cap;
    ring_total++;
  }
  if (out_ws_bytes) *out_ws_bytes = ws;
  if (tail_out && tail_cap > 0u) {
    size_t avail = ring_total < ring_cap ? ring_total : ring_cap;
    size_t copy = avail < (tail_cap - 1u) ? avail : (tail_cap - 1u);
    size_t start = (ring_pos + ring_cap - copy) % ring_cap;
    for (size_t i = 0u; i < copy; ++i) {
      tail_out[i] = ring[(start + i) % ring_cap];
    }
    size_t aligned = edr_script_utf8_ceil(tail_out, copy, 0u);
    if (aligned > 0u && aligned < copy) {
      memmove(tail_out, tail_out + aligned, copy - aligned);
      copy -= aligned;
    } else if (aligned >= copy) {
      copy = 0u;
    }
    tail_out[copy] = '\0';
    if (tail_len) *tail_len = copy;
  } else if (tail_len) {
    *tail_len = 0u;
  }
}

static inline int edr_ps4104_ingest_with_evidence_ext(
    EdrPs4104Reassembler *r, const EdrPs4104Source *source,
    const char *script_block_id, uint32_t msg_num,
    uint32_t msg_total, const char *frag_text, size_t frag_len,
    size_t frag_original_len, uint64_t now_ns, const EdrPs4104PathProof *path,
    const uint8_t *full_digest, uint64_t event_ns, size_t frag_ws_bytes,
    const char *frag_tail, size_t frag_tail_len, EdrPs4104Assembled *out) {
  if (!out || !path) return -1;
  memset(out, 0, sizeof(*out));
  if (!frag_text && frag_len) return -1;
  if (!frag_text) frag_text = "";
  if (frag_original_len < frag_len) frag_original_len = frag_len;

  if (msg_total <= 1u) {
    out->heap_text = NULL;
    out->text = frag_text;
    out->retained_len = frag_len <= EDR_PS4104_MAX_BYTES
                            ? frag_len
                            : edr_ps4104_utf8_floor(frag_text, EDR_PS4104_MAX_BYTES);
    out->original_len = frag_original_len;
    out->total_ws_bytes = (frag_ws_bytes != SIZE_MAX)
                              ? frag_ws_bytes
                              : edr_ps4104_count_ws(frag_text, frag_len);
    if (frag_tail && frag_tail_len > 0u) {
      edr_ps4104_extract_tail(frag_tail, frag_tail_len, out->tail,
                              sizeof(out->tail), &out->tail_len);
    } else {
      edr_ps4104_extract_tail(frag_text, frag_len, out->tail,
                              sizeof(out->tail), &out->tail_len);
    }
    out->capped_64k = (frag_original_len > EDR_PS4104_MAX_BYTES) ? 1u : 0u;
    if (path->ambiguous) out->omitted_path_bytes = path->bytes;
    return 1;
  }

  if (!r || !r->initialized || !source || !script_block_id || !script_block_id[0] ||
      strlen(script_block_id) >= sizeof(r->slots[0].script_block_id) ||
      (frag_len < frag_original_len && frag_len < EDR_PS4104_MAX_BYTES) ||
      msg_num == 0u || msg_num > msg_total ||
      msg_total > EDR_PS4104_MAX_FRAGS_PER_SLOT) {
    return -1;
  }

  uint8_t digest[EDR_SHA256_DIGEST_LEN];
lookup:
  edr_ps4104_lock(r);
  size_t free_idx = EDR_PS4104_MAX_SLOTS;
  size_t match_idx = EDR_PS4104_MAX_SLOTS;
  size_t oldest_idx = 0u;
  uint64_t oldest_ns = UINT64_MAX;
  uint8_t expired[EDR_PS4104_MAX_SLOTS];
  size_t expired_count = 0u;

  for (size_t i = 0u; r->slots && i < EDR_PS4104_MAX_SLOTS; ++i) {
    EdrPs4104Slot *s = &r->slots[i];
    if (!s->active || (now_ns > s->last_seen_ns &&
                       now_ns - s->last_seen_ns >= EDR_PS4104_TTL_NS)) {
      if (s->active) expired[expired_count++] = (uint8_t)i;
      if (free_idx == EDR_PS4104_MAX_SLOTS) free_idx = i;
      continue;
    }
    if (edr_ps4104_same_block(s, source, script_block_id) &&
        edr_ps4104_same_generation(s, source)) {
      match_idx = i;
    }
    if (s->last_seen_ns < oldest_ns) {
      oldest_ns = s->last_seen_ns;
      oldest_idx = i;
    }
  }

  EdrPs4104Slot *slot = match_idx < EDR_PS4104_MAX_SLOTS ? &r->slots[match_idx] : NULL;
  int invalid = slot && (slot->conflicted || slot->message_total != msg_total);

  /* Fully retained bytes at a fixed offset already prove replay equality.
   * A missing earlier fragment may still push this one out of the prefix.
   * In that case hash once outside the lock and recheck the whole lookup. */
  size_t pos = 0u;
  int fixed = slot || msg_num == 1u;
  for (uint32_t i = 0u; slot && !invalid && i < msg_num - 1u; ++i) {
    if (!slot->frags[i].received) fixed = 0;
    size_t len = slot->frags[i].original_len;
    size_t remaining = EDR_PS4104_MAX_BYTES - pos;
    pos += len < remaining ? len : remaining;
  }
  size_t room = EDR_PS4104_MAX_BYTES - pos;
  size_t keep = frag_len < room ? frag_len : room;
  int completing = slot && !invalid && slot->received_count + 1u == msg_total &&
                   !slot->frags[msg_num - 1u].received;
  if (!invalid && !completing && (!fixed || keep < frag_original_len) &&
      !full_digest && frag_len == frag_original_len) {
    edr_ps4104_unlock(r);
    edr_ps4104_digest(frag_text, frag_len, digest);
    full_digest = digest;
    goto lookup;
  }
  /* Only this final, locked pass may mutate slots or account evictions. */
  for (size_t i = 0u; i < expired_count; ++i)
    edr_ps4104_slot_free_contents(&r->slots[expired[i]]);
  r->ttl_evictions += expired_count;
  if (invalid) goto conflict;
  if (!r->slots) {
    r->slots = (EdrPs4104Slot *)calloc(EDR_PS4104_MAX_SLOTS, sizeof(EdrPs4104Slot));
    if (!r->slots) {
      edr_ps4104_unlock(r);
      return -1;
    }
  }
  if (!slot) {
    EdrPs4104Frag *frags = (EdrPs4104Frag *)calloc(msg_total, sizeof(*frags));
    if (!frags) {
      edr_ps4104_unlock(r);
      return -1;
    }
    size_t pick = (free_idx < EDR_PS4104_MAX_SLOTS) ? free_idx : oldest_idx;
    slot = &r->slots[pick];
    if (slot->active) {
      edr_ps4104_slot_free_contents(slot);
      r->capacity_evictions++;
    }
    slot->active = 1u;
    slot->source = *source;
    slot->frags = frags;
    (void)snprintf(slot->script_block_id, sizeof(slot->script_block_id), "%s",
                   script_block_id);
    slot->message_total = msg_total;
    slot->last_seen_ns = now_ns;
  }

  /* Event times, including identical replays, bound the whole block.
   * A missing clock or ambiguous field disqualifies the original only. */
  if (!slot->received_count || event_ns < slot->first_event_ns)
    slot->first_event_ns = event_ns;
  if (event_ns > slot->last_event_ns) slot->last_event_ns = event_ns;

  /* Path disagreements, including replays, suppress only the path. Keep
   * the largest prior path budget so omission cannot promote a preview. */
  if (!slot->received_count) {
    slot->path = *path;
  } else if (path->ambiguous || path->bytes != slot->path.bytes ||
             (path->bytes && memcmp(path->digest, slot->path.digest, sizeof(path->digest)))) {
    slot->path.ambiguous = 1u;
    if (path->bytes > slot->path.bytes) slot->path.bytes = path->bytes;
  }
  EdrPs4104Frag *frag = &slot->frags[msg_num - 1u];
  if (frag->received) {
    /* Prefix-only callers cannot attest an identical retransmission.
     * A replay neither fills another fragment nor renews the deadline. */
    if (frag->original_len != frag_original_len ||
        (keep < frag_original_len && (!frag->has_digest || !full_digest ||
            memcmp(frag->digest, full_digest, sizeof(frag->digest)) != 0)) ||
        (keep && memcmp(slot->prefix + pos, frag_text, keep) != 0)) goto conflict;
    edr_ps4104_unlock(r);
    return 0;
  }
  if (frag_original_len > SIZE_MAX - slot->original_len) goto conflict;
  size_t actual_ws = (frag_ws_bytes != SIZE_MAX)
                         ? frag_ws_bytes
                         : edr_ps4104_count_ws(frag_text, frag_len);
  size_t tail = slot->buffered_len - pos;
  if (tail > room - keep) tail = room - keep;
  size_t size = pos + keep + tail;
  if (!slot->prefix || size > slot->buffered_len) {
    char *buf = (char *)realloc(slot->prefix, size + 1u);
    if (!buf) {
      edr_ps4104_unlock(r);
      return -1;
    }
    slot->prefix = buf;
  }
  if (tail) memmove(slot->prefix + pos + keep, slot->prefix + pos, tail);
  if (keep) memcpy(slot->prefix + pos, frag_text, keep);
  slot->prefix[size] = '\0';
  slot->buffered_len = size;
  slot->original_len += frag_original_len;
  slot->total_ws_bytes += actual_ws;
  if (msg_num == slot->message_total) {
    if (frag_tail && frag_tail_len > 0u) {
      edr_ps4104_extract_tail(frag_tail, frag_tail_len, slot->final_tail,
                              sizeof(slot->final_tail), &slot->final_tail_len);
    } else {
      edr_ps4104_extract_tail(frag_text, frag_len, slot->final_tail,
                              sizeof(slot->final_tail), &slot->final_tail_len);
    }
  } else if (slot->message_total > 1u && msg_num == slot->message_total - 1u) {
    if (frag_tail && frag_tail_len > 0u) {
      edr_ps4104_extract_tail(frag_tail, frag_tail_len, slot->penult_tail,
                              sizeof(slot->penult_tail), &slot->penult_tail_len);
    } else {
      edr_ps4104_extract_tail(frag_text, frag_len, slot->penult_tail,
                              sizeof(slot->penult_tail), &slot->penult_tail_len);
    }
  }
  frag->original_len = frag_original_len;
  if (full_digest) {
    memcpy(frag->digest, full_digest, sizeof(frag->digest));
    frag->has_digest = 1u;
  }
  frag->received = 1u;
  if (now_ns > slot->last_seen_ns) slot->last_seen_ns = now_ns;
  if (++slot->received_count < slot->message_total) {
    edr_ps4104_unlock(r);
    return 0;
  }

  out->capped_64k = slot->original_len > size;
  if (out->capped_64k) size = edr_ps4104_utf8_floor(slot->prefix, size);
  slot->prefix[size] = '\0';
  out->heap_text = slot->prefix;
  out->text = slot->prefix;
  out->source = slot->source;
  out->first_event_ns = slot->first_event_ns;
  out->last_event_ns = slot->last_event_ns;
  out->retained_len = size;
  out->original_len = slot->original_len;
  out->total_ws_bytes = slot->total_ws_bytes;
  if (!out->capped_64k) {
    edr_ps4104_extract_tail(slot->prefix, size, out->tail,
                            sizeof(out->tail), &out->tail_len);
  } else {
    edr_ps4104_combine_tails(slot->penult_tail, slot->penult_tail_len,
                             slot->final_tail, slot->final_tail_len,
                             out->tail, sizeof(out->tail), &out->tail_len);
  }
  if (slot->path.ambiguous) out->omitted_path_bytes = slot->path.bytes;
  slot->prefix = NULL;
  edr_ps4104_slot_free_contents(slot);
  edr_ps4104_unlock(r);
  return 1;

conflict:
  /* Quarantine this incomplete block until the original deadline/eviction.
   * Never publish a full digest assembled from contradictory fragments. */
  if (!slot->conflicted) r->fragment_conflicts++;
  slot->conflicted = 1u;
  edr_ps4104_unlock(r);
  return -2;
}

static inline int edr_ps4104_ingest_with_evidence(
    EdrPs4104Reassembler *r, const EdrPs4104Source *source,
    const char *script_block_id, uint32_t msg_num,
    uint32_t msg_total, const char *frag_text, size_t frag_len,
    size_t frag_original_len, uint64_t now_ns, const EdrPs4104PathProof *path,
    const uint8_t *full_digest, uint64_t event_ns, EdrPs4104Assembled *out) {
  return edr_ps4104_ingest_with_evidence_ext(
      r, source, script_block_id, msg_num, msg_total, frag_text, frag_len,
      frag_original_len, now_ns, path, full_digest, event_ns, SIZE_MAX,
      NULL, 0u, out);
}

static inline int edr_ps4104_reassembler_ingest(
    EdrPs4104Reassembler *r, const EdrPs4104Source *source,
    const char *script_block_id, uint32_t msg_num,
    uint32_t msg_total, const char *frag_text, size_t frag_len,
    size_t frag_original_len, uint64_t now_ns, EdrPs4104Assembled *out) {
  const EdrPs4104PathProof no_path = {0};
  return edr_ps4104_ingest_with_evidence(r, source, script_block_id, msg_num,
      msg_total, frag_text, frag_len, frag_original_len, now_ns, &no_path, NULL, 0u, out);
}

static inline int edr_ps4104_find_data_span(const char *xml, const char *name,
                                            const char **out_start,
                                            const char **out_end, int *unique) {
  char needle_single[96], needle_double[96];
  if (!xml || !name || !out_start || !out_end) return -1;
  *out_start = NULL;
  *out_end = NULL;
  (void)snprintf(needle_single, sizeof(needle_single), "<Data Name='%s'", name);
  (void)snprintf(needle_double, sizeof(needle_double), "<Data Name=\"%s\"", name);
  const char *p = strstr(xml, needle_single);
  size_t prefix = strlen(needle_single);
  if (!p) {
    p = strstr(xml, needle_double);
    prefix = strlen(needle_double);
  }
  if (!p) return 0;
  *unique = !strstr(p + prefix, needle_single) && !strstr(p + prefix, needle_double) &&
            (strncmp(p, needle_single, prefix) || !strstr(xml, needle_double));
  p += prefix;
  p += strspn(p, " \t\r\n");
  if (p[0] == '/' && p[1] == '>') {
    *out_start = p;
    *out_end = p;
    return 1;
  }
  if (*p != '>') return -1;
  ++p;
  const char *end = strstr(p, "</Data>");
  if (!end || end < p) return -1;
  *out_start = p;
  *out_end = end;
  return 1;
}

static inline void edr_ps4104_xml_digest(const char *p, const char *end,
                                        uint8_t digest[EDR_SHA256_DIGEST_LEN]) {
  EdrSha256Ctx ctx;
  uint8_t chunk[256];
  size_t n = 0u;
  edr_sha256_init(&ctx);
  while (p < end) {
    char c = *p++;
    size_t rem = (size_t)(end - p);
    if (c == '&') {
      if (rem >= 4u && memcmp(p, "amp;", 4u) == 0) { c = '&'; p += 4u; }
      else if (rem >= 3u && memcmp(p, "lt;", 3u) == 0) { c = '<'; p += 3u; }
      else if (rem >= 3u && memcmp(p, "gt;", 3u) == 0) { c = '>'; p += 3u; }
      else if (rem >= 5u && memcmp(p, "quot;", 5u) == 0) { c = '"'; p += 5u; }
      else if (rem >= 5u && memcmp(p, "apos;", 5u) == 0) { c = '\''; p += 5u; }
    }
    chunk[n++] = (uint8_t)c;
    if (n == sizeof(chunk)) {
      edr_sha256_update(&ctx, chunk, n);
      n = 0u;
    }
  }
  if (n > 0u) edr_sha256_update(&ctx, chunk, n);
  edr_sha256_final(&ctx, digest);
}

static inline void edr_ps4104_sha256_xml_span(const char *p, const char *end,
                                              char out65[65]) {
  static const char hex[] = "0123456789abcdef";
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  edr_ps4104_xml_digest(p, end, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out65[i * 2u] = hex[digest[i] >> 4u];
    out65[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out65[64] = '\0';
}

static inline int edr_ps4104_build_slot(
    const char *script_block_id, const char *path, uint32_t pid,
    uint64_t timestamp_ns, const EdrPs4104Assembled *assembled,
    EdrEventSlot *slot) {
  if (!slot || !assembled || !assembled->text) return -1;
  memset(slot, 0, sizeof(*slot));
  slot->timestamp_ns = timestamp_ns;
  slot->type = EDR_EVENT_SCRIPT_POWERSHELL;
  slot->priority = 1u;
  if (pid != 0u) {
    (void)snprintf((char *)slot->data, sizeof(slot->data),
                   "ETW1\nprov=ps\neid=4104\nop=0\npid=%lu\n",
                   (unsigned long)pid);
  } else {
    (void)snprintf((char *)slot->data, sizeof(slot->data),
                   "ETW1\nprov=ps\neid=4104\nop=0\n");
  }
  slot->size = (uint32_t)strlen((const char *)slot->data) + 1u;
  (void)edr_collector_slot_append_kv(slot, "source", "eventlog_ps_4104");
  if (assembled->source.pid) {
    if (assembled->source.start_key && assembled->source.creation_time) {
      char key[24], birth[24];
      snprintf(key, sizeof(key), "%llu", (unsigned long long)assembled->source.start_key);
      snprintf(birth, sizeof(birth), "%llu", (unsigned long long)assembled->source.creation_time);
      (void)edr_collector_slot_append_kv(slot, "process_start_key", key);
      (void)edr_collector_slot_append_kv(slot, "process_creation_filetime_100ns", birth);
      (void)edr_collector_slot_append_kv(slot, "process_generation_source", "process_tree_cache_verified");
    } else {
      /* Preserve legacy block telemetry without claiming a verified owner. */
      (void)edr_collector_slot_append_kv(slot, "process_generation_source", "ps4104_unverified");
    }
  }
  if (script_block_id && script_block_id[0]) {
    (void)edr_collector_slot_append_kv(slot, "scriptblock_id", script_block_id);
  }
  {
    char len_buf[32];
    (void)snprintf(len_buf, sizeof(len_buf), "%zu", assembled->original_len);
    (void)edr_collector_slot_append_kv(slot, "original_length", len_buf);
  }
  if (!assembled->omitted_path_bytes && path && path[0]) {
    (void)edr_collector_slot_append_kv(slot, "path", path);
  }

  size_t reserved = assembled->omitted_path_bytes
                        ? assembled->omitted_path_bytes + sizeof("path=\n") - 1u : 0u;
  size_t used = strnlen((const char *)slot->data, sizeof(slot->data)) + reserved;
  size_t avail_no_trunc = (used + 16u < sizeof(slot->data))
                              ? (sizeof(slot->data) - used - 16u)
                              : 0u;
  int truncated = assembled->capped_64k ||
                  assembled->original_len > assembled->retained_len ||
                  assembled->retained_len > avail_no_trunc;
  if (truncated) {
    char sha[65];
    if (assembled->has_sha256 && assembled->sha256[0]) {
      (void)snprintf(sha, sizeof(sha), "%s", assembled->sha256);
    } else {
      edr_sha256_hex((const uint8_t *)assembled->text, assembled->retained_len,
                     sha);
    }
    /* The digest belongs to script text, never to the interpreter. A capped
     * multi-part assembly can attest only to the retained portion. */
    (void)edr_collector_slot_append_kv(slot, "script_hash", sha);
    (void)edr_collector_slot_append_kv(slot, "script_hash_scope",
        assembled->has_sha256 || assembled->retained_len == assembled->original_len
            ? "full" : "retained");
    (void)edr_collector_slot_append_kv(slot, "source_truncated", "1");
    if (assembled->original_len >= 512u && assembled->original_len > 0u) {
      unsigned ws_pct = (unsigned)((assembled->total_ws_bytes * 100u) / assembled->original_len);
      if (ws_pct >= 50u) {
        char pct_buf[16];
        (void)snprintf(pct_buf, sizeof(pct_buf), "%u", ws_pct);
        (void)edr_collector_slot_append_kv(slot, "script_ws_padding", "1");
        (void)edr_collector_slot_append_kv(slot, "script_ws_pct", pct_buf);
      }
    }
    used = strnlen((const char *)slot->data, sizeof(slot->data)) + reserved;
    size_t tail_avail = (used + 32u < sizeof(slot->data))
                            ? (sizeof(slot->data) - used - 32u)
                            : 0u;
    size_t tail_budget = tail_avail / 3u;
    if (tail_budget > 384u) tail_budget = 384u;
    if (assembled->tail_len > 0u && tail_budget >= 32u) {
      char tail_fmt[385];
      if (edr_script_tail_format(assembled->tail, assembled->tail_len,
                                 tail_fmt, tail_budget + 1u) > 0u &&
          tail_fmt[0]) {
        (void)edr_collector_slot_append_kv(slot, "script_tail", tail_fmt);
        used = strnlen((const char *)slot->data, sizeof(slot->data)) + reserved;
      }
    }
  }

  size_t avail = (used + 16u < sizeof(slot->data))
                     ? (sizeof(slot->data) - used - 16u)
                     : 0u;
  size_t copy_len = assembled->retained_len <= avail
                        ? assembled->retained_len
                        : edr_ps4104_utf8_floor(assembled->text, avail);
  if (copy_len > 0u) {
    char preview[EDR_MAX_EVENT_PAYLOAD];
    if (copy_len >= sizeof(preview)) copy_len = sizeof(preview) - 1u;
    memcpy(preview, assembled->text, copy_len);
    preview[copy_len] = '\0';
    (void)edr_collector_slot_append_kv(slot, "script", preview);
  }
  return 0;
}

/* Returns 1 if a complete slot was produced into *out_slot, 0 if buffered awaiting
 * more fragments, -1 on invalid XML/error, -2 on conflicting fragments. */
static inline int edr_ps4104_process_xml(EdrPs4104Reassembler *r,
                                         const char *xml, uint64_t timestamp_ns,
                                         uint64_t now_ns,
                                         EdrEventSlot *out_slot) {
  if (!xml || !out_slot) return -1;
  char pid_buf[32] = "";
  char msg_num_buf[16] = "";
  char msg_tot_buf[16] = "";
  char sb_id[96] = "";
  char path[1024] = "";

  EdrSecurityXmlTextStatus pid_status = edr_security_xml_read_attr(
      xml, "Execution", "ProcessID", pid_buf, sizeof(pid_buf));
  uint64_t raw_pid = edr_registry_transition_decimal(pid_buf, strlen(pid_buf));
  uint32_t pid = pid_status == EDR_SECURITY_XML_TEXT_COMPLETE && raw_pid <= UINT32_MAX
                     ? (uint32_t)raw_pid : 0u;
  EdrSecurityXmlTextStatus num_status = edr_security_xml_read_data(
      xml, "MessageNumber", msg_num_buf, sizeof(msg_num_buf), NULL, NULL, 1);
  EdrSecurityXmlTextStatus total_status = edr_security_xml_read_data(
      xml, "MessageTotal", msg_tot_buf, sizeof(msg_tot_buf), NULL, NULL, 1);
  uint32_t msg_num = 1u, msg_tot = 1u;
  if (num_status != EDR_SECURITY_XML_TEXT_MISSING ||
      total_status != EDR_SECURITY_XML_TEXT_MISSING) {
    uint64_t num = edr_registry_transition_decimal(msg_num_buf, strlen(msg_num_buf));
    uint64_t total = edr_registry_transition_decimal(msg_tot_buf, strlen(msg_tot_buf));
    if (num_status != EDR_SECURITY_XML_TEXT_COMPLETE ||
        total_status != EDR_SECURITY_XML_TEXT_COMPLETE || !num || num > total ||
        total > EDR_PS4104_MAX_FRAGS_PER_SLOT) return -1;
    msg_num = (uint32_t)num;
    msg_tot = (uint32_t)total;
  }
  EdrSecurityXmlTextStatus id_status = edr_security_xml_read_data(
      xml, "ScriptBlockId", sb_id, sizeof(sb_id), NULL, NULL, 1);
  if (id_status != EDR_SECURITY_XML_TEXT_COMPLETE) sb_id[0] = '\0';
  EdrPs4104Source source = {0};
  EdrSecurityXmlTextStatus channel = edr_security_xml_read_tag(
      xml, "Channel", source.channel, sizeof(source.channel), 0);
  source.pid = pid;
  int unresolved = 0;
  EdrSecurityXmlTextStatus path_status = edr_security_xml_read_data(
      xml, "Path", path, sizeof(path), NULL, &unresolved, 1);
  /* For duplicate fields measure the legacy first value only for its
   * slot budget. Never emit this value or a sanitized/truncated alias. */
  if (path_status == EDR_SECURITY_XML_TEXT_INVALID)
    (void)edr_security_xml_read_data(xml, "Path", path, sizeof(path), NULL, NULL, 0);
  EdrPs4104PathProof path_proof = {0};
  path_proof.bytes = (uint16_t)strlen(path);
  path_proof.ambiguous = path_status == EDR_SECURITY_XML_TEXT_INVALID ||
                         path_status == EDR_SECURITY_XML_TEXT_TRUNCATED ||
                         unresolved || strpbrk(path, "\r\n") != NULL ||
                         !edr_utf8_text_valid(path, path_proof.bytes);
  if (msg_tot > 1u && path[0] && !path_proof.ambiguous)
    edr_ps4104_digest(path, path_proof.bytes, path_proof.digest);

  const char *raw_start = NULL, *raw_end = NULL;
  int unique = 0, unsupported = 0;
  int span_rc = edr_ps4104_find_data_span(xml, "ScriptBlockText", &raw_start, &raw_end, &unique);
  if (span_rc <= 0) return -1;

  char stack_text[4096];
  size_t decoded_len = 0u;
  (void)edr_security_xml_decode_span(raw_start, raw_end, stack_text,
                                     sizeof(stack_text), &decoded_len, &unsupported);
  uint64_t event_ns = unique && !unsupported && decoded_len && sb_id[0] &&
      num_status == EDR_SECURITY_XML_TEXT_COMPLETE && total_status == EDR_SECURITY_XML_TEXT_COMPLETE &&
      !memchr(raw_start, '<', (size_t)(raw_end - raw_start)) ? timestamp_ns : 0u;
  EdrPs4104Assembled assembled;
  if (msg_tot <= 1u) {
    if (pid && timestamp_ns && r && r->initialized && r->resolve_generation)
      r->resolve_generation(&source, timestamp_ns);
    if (edr_ps4104_single_conflicts(r, &source, sb_id, now_ns))
      return -2;
    /* A one-record proof must neither split a multipart group nor bypass
     * a pending block with the same ID under either identity. */
    if (pid && timestamp_ns && r && r->initialized && r->prove_single &&
        !source.start_key && !source.creation_time) {
      r->prove_single(&source, timestamp_ns);
      if (source.start_key && edr_ps4104_single_conflicts(r, &source, sb_id, now_ns))
        return -2;
    }
    size_t avail_in_stack = strlen(stack_text);
    size_t single_ws = SIZE_MAX, single_tail_len = 0u;
    char single_tail[512];
    const char *single_tail_ptr = NULL;
    if (decoded_len >= sizeof(stack_text)) {
      avail_in_stack = edr_ps4104_utf8_floor(stack_text, avail_in_stack);
      edr_ps4104_xml_scan_ws_and_tail(raw_start, raw_end, &single_ws,
                                      single_tail, sizeof(single_tail),
                                      &single_tail_len);
      single_tail_ptr = single_tail;
    }
    int rc = edr_ps4104_ingest_with_evidence_ext(r, &source, sb_id, msg_num, msg_tot,
        stack_text, avail_in_stack, decoded_len, now_ns, &path_proof, NULL, event_ns,
        single_ws, single_tail_ptr, single_tail_len, &assembled);
    if (rc != 1) return rc;
    if (decoded_len >= sizeof(stack_text)) {
      edr_ps4104_sha256_xml_span(raw_start, raw_end, assembled.sha256);
      assembled.has_sha256 = 1u;
    }
    (void)edr_ps4104_build_slot(sb_id, path, pid, timestamp_ns, &assembled,
                                out_slot);
    /* Keep the old single-part text byte-for-byte. The private tuple
     * travels with the event through admission and the in-process bus. */
    out_slot->ps4104_single.pid = pid;
    out_slot->ps4104_single.timestamp_ns = timestamp_ns;
    out_slot->ps4104_single.start_key = source.start_key;
    out_slot->ps4104_single.creation_filetime_100ns = source.creation_time;
    if (event_ns && source.start_key && source.creation_time && r && r->stage_original &&
        decoded_len <= EDR_PS4104_MAX_BYTES) {
      char *full = NULL;
      const char *original = stack_text;
      if (decoded_len >= sizeof(stack_text)) {
        full = (char *)malloc(decoded_len + 1u);
        if (full) edr_security_xml_decode_span(raw_start, raw_end, full, decoded_len + 1u, NULL, NULL);
        original = full;
      }
      if (original) out_slot->ps4104_single.original_ticket = r->stage_original(
          pid, source.start_key, source.creation_time, event_ns, event_ns, original, decoded_len);
      free(full);
    }
    edr_ps4104_assembled_free(&assembled);
    return 1;
  }

  if (!pid || !sb_id[0] || (channel != EDR_SECURITY_XML_TEXT_MISSING &&
                            channel != EDR_SECURITY_XML_TEXT_COMPLETE)) return -1;
  if (r && r->resolve_generation && timestamp_ns)
    r->resolve_generation(&source, timestamp_ns);
  char *heap_frag = NULL;
  const char *frag_ptr = stack_text;
  size_t frag_len = decoded_len;
  if (decoded_len >= sizeof(stack_text)) {
    size_t cap = decoded_len <= EDR_PS4104_MAX_BYTES ? decoded_len
                                                     : EDR_PS4104_MAX_BYTES;
    heap_frag = (char *)malloc(cap + 1u);
    if (!heap_frag) return -1;
    (void)edr_security_xml_decode_span(raw_start, raw_end, heap_frag, cap + 1u,
                                       &decoded_len, NULL);
    frag_ptr = heap_frag;
    frag_len = cap;
  }
  uint8_t full_digest[EDR_SHA256_DIGEST_LEN];
  size_t frag_ws = SIZE_MAX, frag_tail_len = 0u;
  char frag_tail[512];
  const char *frag_tail_ptr = NULL;
  if (frag_len < decoded_len) {
    edr_ps4104_xml_digest(raw_start, raw_end, full_digest);
    edr_ps4104_xml_scan_ws_and_tail(raw_start, raw_end, &frag_ws,
                                    frag_tail, sizeof(frag_tail), &frag_tail_len);
    frag_tail_ptr = frag_tail;
  }
  int rc = edr_ps4104_ingest_with_evidence_ext(r, &source, sb_id, msg_num, msg_tot,
      frag_ptr, frag_len, decoded_len, now_ns, &path_proof,
      frag_len < decoded_len ? full_digest : NULL, event_ns,
      frag_ws, frag_tail_ptr, frag_tail_len, &assembled);
  free(heap_frag);
  if (rc == 1) {
    int complete = assembled.first_event_ns && assembled.last_event_ns == timestamp_ns &&
                   assembled.retained_len == assembled.original_len && r->stage_original;
    /* A start observation alone cannot prove a later 4104. For a complete
     * unbound block, independently prove both bounds against the same exact
     * lifetime. Never repair a partial tuple, extend a tree lifetime, combine
     * different source groups or borrow a prior single-event proof. */
    if (complete && !source.start_key && !source.creation_time && r->prove_single) {
      EdrPs4104Source head = source, tail = source;
      r->prove_single(&head, assembled.first_event_ns);
      if (assembled.first_event_ns == timestamp_ns) tail = head;
      else r->prove_single(&tail, timestamp_ns);
      if (head.pid == pid && tail.pid == pid && head.start_key && head.creation_time &&
          head.start_key == tail.start_key && head.creation_time == tail.creation_time) {
        if (edr_ps4104_single_conflicts(r, &head, sb_id, now_ns)) {
          edr_ps4104_assembled_free(&assembled);
          return -2;
        }
        assembled.source = source = head;
      }
    }
    (void)edr_ps4104_build_slot(sb_id, path, pid, timestamp_ns, &assembled, out_slot);
    if (complete && source.start_key && source.creation_time) {
      out_slot->ps4104_single.pid = pid;
      out_slot->ps4104_single.timestamp_ns = timestamp_ns;
      out_slot->ps4104_single.start_key = source.start_key;
      out_slot->ps4104_single.creation_filetime_100ns = source.creation_time;
      out_slot->ps4104_single.original_ticket = r->stage_original(
          pid, source.start_key, source.creation_time, assembled.first_event_ns, timestamp_ns,
          assembled.text, assembled.retained_len);
    }
    edr_ps4104_assembled_free(&assembled);
  }
  return rc;
}

#endif
