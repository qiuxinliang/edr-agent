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

#include "edr/sha256.h"
#include "edr/types.h"
#include "security_event_xml.h"

#define EDR_PS4104_MAX_SLOTS 16u
#define EDR_PS4104_MAX_BYTES 65536u
#define EDR_PS4104_MAX_FRAGS_PER_SLOT 128u
#define EDR_PS4104_TTL_NS (UINT64_C(60) * UINT64_C(1000000000))

typedef struct {
  uint32_t msg_no;
  size_t len;
  char *data;
} EdrPs4104Frag;

typedef struct {
  uint8_t active;
  uint8_t capped_64k;
  char script_block_id[96];
  uint32_t message_total;
  uint32_t received_count;
  uint64_t last_seen_ns;
  size_t original_len;
  size_t buffered_len;
  EdrPs4104Frag *frags;
  uint32_t frag_count;
  uint32_t frag_cap;
} EdrPs4104Slot;

typedef struct {
#if defined(_WIN32)
  SRWLOCK lock;
#else
  pthread_mutex_t lock;
#endif
  int initialized;
  EdrPs4104Slot *slots;
  uint64_t ttl_evictions;
  uint64_t capacity_evictions;
} EdrPs4104Reassembler;

typedef struct {
  char *heap_text;
  const char *text;
  size_t retained_len;
  size_t original_len;
  uint8_t capped_64k;
  uint8_t has_sha256;
  char sha256[65];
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
  if (s->frags) {
    for (uint32_t i = 0u; i < s->frag_count; ++i) {
      free(s->frags[i].data);
    }
    free(s->frags);
  }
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
  size_t cut = max_len;
  while (cut > 0u && (((unsigned char)s[cut] & 0xc0u) == 0x80u)) {
    --cut;
  }
  return cut;
}

static inline int edr_ps4104_reassembler_ingest(
    EdrPs4104Reassembler *r, const char *script_block_id, uint32_t msg_num,
    uint32_t msg_total, const char *frag_text, size_t frag_len,
    size_t frag_original_len, uint64_t now_ns, EdrPs4104Assembled *out) {
  if (!out) return -1;
  memset(out, 0, sizeof(*out));
  if (!frag_text) frag_text = "";
  if (frag_original_len < frag_len) frag_original_len = frag_len;

  /* Fast-path single fragment: zero mutex, zero slot array, zero heap alloc. */
  if (msg_total <= 1u) {
    out->heap_text = NULL;
    out->text = frag_text;
    out->retained_len = frag_len <= EDR_PS4104_MAX_BYTES
                            ? frag_len
                            : edr_ps4104_utf8_floor(frag_text, EDR_PS4104_MAX_BYTES);
    out->original_len = frag_original_len;
    out->capped_64k = (frag_original_len > EDR_PS4104_MAX_BYTES) ? 1u : 0u;
    return 1;
  }

  if (!r || !r->initialized || !script_block_id || !script_block_id[0] ||
      msg_num == 0u || msg_num > msg_total ||
      msg_total > EDR_PS4104_MAX_FRAGS_PER_SLOT) {
    return -1;
  }

  edr_ps4104_lock(r);
  if (!r->slots) {
    r->slots = (EdrPs4104Slot *)calloc(EDR_PS4104_MAX_SLOTS, sizeof(EdrPs4104Slot));
    if (!r->slots) {
      edr_ps4104_unlock(r);
      return -1;
    }
  }

  size_t free_idx = EDR_PS4104_MAX_SLOTS;
  size_t match_idx = EDR_PS4104_MAX_SLOTS;
  size_t oldest_idx = 0u;
  uint64_t oldest_ns = UINT64_MAX;

  for (size_t i = 0u; i < EDR_PS4104_MAX_SLOTS; ++i) {
    EdrPs4104Slot *s = &r->slots[i];
    if (s->active && now_ns > s->last_seen_ns &&
        (now_ns - s->last_seen_ns) >= EDR_PS4104_TTL_NS) {
      edr_ps4104_slot_free_contents(s);
      r->ttl_evictions++;
    }
    if (!s->active) {
      if (free_idx == EDR_PS4104_MAX_SLOTS) free_idx = i;
      continue;
    }
    if (strncmp(s->script_block_id, script_block_id,
                sizeof(s->script_block_id)) == 0) {
      match_idx = i;
    }
    if (s->last_seen_ns < oldest_ns) {
      oldest_ns = s->last_seen_ns;
      oldest_idx = i;
    }
  }

  EdrPs4104Slot *slot = NULL;
  if (match_idx < EDR_PS4104_MAX_SLOTS) {
    slot = &r->slots[match_idx];
  } else {
    size_t pick = (free_idx < EDR_PS4104_MAX_SLOTS) ? free_idx : oldest_idx;
    slot = &r->slots[pick];
    if (slot->active) {
      edr_ps4104_slot_free_contents(slot);
      r->capacity_evictions++;
    }
    slot->active = 1u;
    (void)snprintf(slot->script_block_id, sizeof(slot->script_block_id), "%s",
                   script_block_id);
    slot->message_total = msg_total;
    slot->last_seen_ns = now_ns;
  }

  if (slot->message_total != msg_total && msg_total > slot->message_total &&
      msg_total <= EDR_PS4104_MAX_FRAGS_PER_SLOT) {
    slot->message_total = msg_total;
  }

  for (uint32_t i = 0u; i < slot->frag_count; ++i) {
    if (slot->frags[i].msg_no == msg_num) {
      slot->last_seen_ns = now_ns;
      edr_ps4104_unlock(r);
      return 0;
    }
  }

  if (slot->frag_count >= slot->frag_cap) {
    uint32_t new_cap = slot->frag_cap ? slot->frag_cap * 2u : 4u;
    if (new_cap > EDR_PS4104_MAX_FRAGS_PER_SLOT) {
      new_cap = EDR_PS4104_MAX_FRAGS_PER_SLOT;
    }
    if (new_cap <= slot->frag_count) {
      edr_ps4104_unlock(r);
      return -1;
    }
    EdrPs4104Frag *nf = (EdrPs4104Frag *)realloc(
        slot->frags, (size_t)new_cap * sizeof(EdrPs4104Frag));
    if (!nf) {
      edr_ps4104_unlock(r);
      return -1;
    }
    slot->frags = nf;
    slot->frag_cap = new_cap;
  }

  size_t room = slot->buffered_len < EDR_PS4104_MAX_BYTES
                    ? (EDR_PS4104_MAX_BYTES - slot->buffered_len)
                    : 0u;
  size_t keep_len = frag_len <= room ? frag_len : room;
  if (keep_len < frag_len || frag_original_len > frag_len) {
    slot->capped_64k = 1u;
  }
  char *copy = (char *)malloc(keep_len + 1u);
  if (!copy) {
    edr_ps4104_unlock(r);
    return -1;
  }
  if (keep_len > 0u) memcpy(copy, frag_text, keep_len);
  copy[keep_len] = '\0';

  if (slot->original_len <= SIZE_MAX - frag_original_len) {
    slot->original_len += frag_original_len;
  } else {
    slot->original_len = SIZE_MAX;
  }
  slot->buffered_len += keep_len;
  slot->received_count++;
  slot->last_seen_ns = now_ns;

  uint32_t pos = slot->frag_count;
  while (pos > 0u && slot->frags[pos - 1u].msg_no > msg_num) {
    slot->frags[pos] = slot->frags[pos - 1u];
    --pos;
  }
  slot->frags[pos].msg_no = msg_num;
  slot->frags[pos].len = keep_len;
  slot->frags[pos].data = copy;
  slot->frag_count++;

  if (slot->received_count < slot->message_total) {
    edr_ps4104_unlock(r);
    return 0;
  }

  char *assembled = (char *)malloc(slot->buffered_len + 1u);
  if (!assembled) {
    edr_ps4104_slot_free_contents(slot);
    edr_ps4104_unlock(r);
    return -1;
  }
  size_t off = 0u;
  for (uint32_t i = 0u; i < slot->frag_count; ++i) {
    if (slot->frags[i].len > 0u && slot->frags[i].data) {
      memcpy(assembled + off, slot->frags[i].data, slot->frags[i].len);
      off += slot->frags[i].len;
    }
  }
  assembled[off] = '\0';
  if (slot->capped_64k) {
    size_t clean_len = edr_ps4104_utf8_floor(assembled, off);
    assembled[clean_len] = '\0';
    off = clean_len;
  }
  out->heap_text = assembled;
  out->text = assembled;
  out->retained_len = off;
  out->original_len = slot->original_len;
  out->capped_64k = slot->capped_64k;

  edr_ps4104_slot_free_contents(slot);
  edr_ps4104_unlock(r);
  return 1;
}

static inline int edr_ps4104_find_data_span(const char *xml, const char *name,
                                            const char **out_start,
                                            const char **out_end) {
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

static inline void edr_ps4104_sha256_xml_span(const char *p, const char *end,
                                              char out65[65]) {
  static const char hex[] = "0123456789abcdef";
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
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
  if (script_block_id && script_block_id[0]) {
    (void)edr_collector_slot_append_kv(slot, "scriptblock_id", script_block_id);
  }
  {
    char len_buf[32];
    (void)snprintf(len_buf, sizeof(len_buf), "%zu", assembled->original_len);
    (void)edr_collector_slot_append_kv(slot, "original_length", len_buf);
  }
  if (path && path[0]) {
    (void)edr_collector_slot_append_kv(slot, "path", path);
  }

  size_t used = strnlen((const char *)slot->data, sizeof(slot->data));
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
    used = strnlen((const char *)slot->data, sizeof(slot->data));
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
 * more fragments, -1 on invalid XML/error. */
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

  (void)edr_security_xml_read_attr(xml, "Execution", "ProcessID", pid_buf,
                                   sizeof(pid_buf));
  uint32_t pid = pid_buf[0] ? (uint32_t)strtoul(pid_buf, NULL, 10) : 0u;
  (void)edr_security_xml_read_data(xml, "MessageNumber", msg_num_buf,
                                   sizeof(msg_num_buf), NULL, NULL, 0);
  (void)edr_security_xml_read_data(xml, "MessageTotal", msg_tot_buf,
                                   sizeof(msg_tot_buf), NULL, NULL, 0);
  uint32_t msg_num =
      msg_num_buf[0] ? (uint32_t)strtoul(msg_num_buf, NULL, 10) : 1u;
  uint32_t msg_tot =
      msg_tot_buf[0] ? (uint32_t)strtoul(msg_tot_buf, NULL, 10) : 1u;
  (void)edr_security_xml_read_data(xml, "ScriptBlockId", sb_id, sizeof(sb_id),
                                   NULL, NULL, 0);
  (void)edr_security_xml_read_data(xml, "Path", path, sizeof(path), NULL, NULL,
                                   0);

  const char *raw_start = NULL, *raw_end = NULL;
  int span_rc =
      edr_ps4104_find_data_span(xml, "ScriptBlockText", &raw_start, &raw_end);
  if (span_rc <= 0) return -1;

  char stack_text[4096];
  size_t decoded_len = 0u;
  (void)edr_security_xml_decode_span(raw_start, raw_end, stack_text,
                                     sizeof(stack_text), &decoded_len, NULL);
  EdrPs4104Assembled assembled;
  if (msg_tot <= 1u) {
    size_t avail_in_stack = strlen(stack_text);
    if (decoded_len >= sizeof(stack_text)) {
      avail_in_stack = edr_ps4104_utf8_floor(stack_text, avail_in_stack);
    }
    int rc = edr_ps4104_reassembler_ingest(r, sb_id, msg_num, msg_tot,
                                           stack_text, avail_in_stack,
                                           decoded_len, now_ns, &assembled);
    if (rc != 1) return rc;
    if (decoded_len >= sizeof(stack_text)) {
      edr_ps4104_sha256_xml_span(raw_start, raw_end, assembled.sha256);
      assembled.has_sha256 = 1u;
    }
    (void)edr_ps4104_build_slot(sb_id, path, pid, timestamp_ns, &assembled,
                                out_slot);
    edr_ps4104_assembled_free(&assembled);
    return 1;
  }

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
  int rc = edr_ps4104_reassembler_ingest(r, sb_id, msg_num, msg_tot, frag_ptr,
                                         frag_len, decoded_len, now_ns,
                                         &assembled);
  free(heap_frag);
  if (rc == 1) {
    (void)edr_ps4104_build_slot(sb_id, path, pid, timestamp_ns, &assembled,
                                out_slot);
    edr_ps4104_assembled_free(&assembled);
  }
  return rc;
}

#endif
