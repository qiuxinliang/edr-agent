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
  char channel[96];
  uint32_t pid;
  uint64_t start_key;
  uint64_t creation_time;
} EdrPs4104Source;

typedef struct {
  uint8_t received;
  size_t original_len;
} EdrPs4104Frag;

typedef struct {
  uint8_t active;
  uint8_t conflicted;
  EdrPs4104Source source;
  char script_block_id[96];
  uint32_t message_total;
  uint32_t received_count;
  uint64_t last_seen_ns;
  size_t original_len;
  size_t buffered_len;
  char *prefix;
  EdrPs4104Frag *frags;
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
  EdrPs4104Slot *slots;
  uint64_t ttl_evictions;
  uint64_t capacity_evictions;
  uint64_t fragment_conflicts;
} EdrPs4104Reassembler;

typedef struct {
  char *heap_text;
  const char *text;
  EdrPs4104Source source;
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

static inline int edr_ps4104_reassembler_ingest(
    EdrPs4104Reassembler *r, const EdrPs4104Source *source,
    const char *script_block_id, uint32_t msg_num,
    uint32_t msg_total, const char *frag_text, size_t frag_len,
    size_t frag_original_len, uint64_t now_ns, EdrPs4104Assembled *out) {
  if (!out) return -1;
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
    out->capped_64k = (frag_original_len > EDR_PS4104_MAX_BYTES) ? 1u : 0u;
    return 1;
  }

  if (!r || !r->initialized || !source || !script_block_id || !script_block_id[0] ||
      strlen(script_block_id) >= sizeof(r->slots[0].script_block_id) ||
      (frag_len < frag_original_len && frag_len < EDR_PS4104_MAX_BYTES) ||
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
    if (edr_ps4104_same_block(s, source, script_block_id) &&
        edr_ps4104_same_generation(s, source)) {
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

  /* Keep a single bounded prefix in logical order. Inserting a missing
   * earlier fragment can only push retained bytes to the right, so discarded
   * bytes will never be needed to reconstruct the prefix. */
  if (slot->conflicted || slot->message_total != msg_total) goto conflict;
  size_t pos = 0u;
  for (uint32_t i = 0u; i < msg_num - 1u; ++i) {
    size_t len = slot->frags[i].original_len;
    size_t remaining = EDR_PS4104_MAX_BYTES - pos;
    pos += len < remaining ? len : remaining;
  }
  EdrPs4104Frag *frag = &slot->frags[msg_num - 1u];
  size_t room = EDR_PS4104_MAX_BYTES - pos;
  size_t keep = frag_len < room ? frag_len : room;
  if (frag->received) {
    /* Only retained bytes can differ in a retained-scope digest. A replay
     * neither fills another fragment nor renews the idle deadline. */
    if (frag->original_len != frag_original_len ||
        (keep && memcmp(slot->prefix + pos, frag_text, keep) != 0)) goto conflict;
    edr_ps4104_unlock(r);
    return 0;
  }
  if (frag_original_len > SIZE_MAX - slot->original_len) goto conflict;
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
  frag->original_len = frag_original_len;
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
  out->retained_len = size;
  out->original_len = slot->original_len;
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
    if (decoded_len >= sizeof(stack_text)) {
      avail_in_stack = edr_ps4104_utf8_floor(stack_text, avail_in_stack);
    }
    int rc = edr_ps4104_reassembler_ingest(r, &source, sb_id, msg_num, msg_tot,
                                           stack_text, avail_in_stack,
                                           decoded_len, now_ns, &assembled);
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
  int rc = edr_ps4104_reassembler_ingest(r, &source, sb_id, msg_num, msg_tot, frag_ptr,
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
