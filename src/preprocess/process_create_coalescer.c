#include "edr/process_create_coalescer.h"

#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <windows.h>
static SRWLOCK s_coalescer_lock = SRWLOCK_INIT;
static void coalescer_lock(void) { AcquireSRWLockExclusive(&s_coalescer_lock); }
static void coalescer_unlock(void) { ReleaseSRWLockExclusive(&s_coalescer_lock); }
#else
#include <pthread.h>
static pthread_mutex_t s_coalescer_lock = PTHREAD_MUTEX_INITIALIZER;
static void coalescer_lock(void) { (void)pthread_mutex_lock(&s_coalescer_lock); }
static void coalescer_unlock(void) { (void)pthread_mutex_unlock(&s_coalescer_lock); }
#endif

#define EDR_PROCESS_COALESCE_SLOTS 128u
#define EDR_PROCESS_COALESCE_DEADLINE_NS (3000ULL * 1000000ULL)

/* A kernel record has a target ProcessStartKey; a 4688 record deliberately
 * does not. Keep a pair pending through the entire three-second window so a same-PID,
 * same-path reuse with a different raw key makes the association ambiguous
 * before any token lookup or action can use the 4688 identity. */
typedef struct {
  EdrBehaviorRecord kernel;
  EdrBehaviorRecord security;
  uint64_t deadline_ns;
  uint8_t occupied;
  uint8_t have_kernel;
  uint8_t have_security;
  uint8_t ambiguous;
  /* After a kernel candidate is emitted, keep its raw StartKey/path/event
   * identity for one further correlation window.  A delayed 4688 that also
   * matches a newly reused PID/path is then ambiguous rather than assigned to
   * the newer process generation. */
  uint8_t tombstone;
} EdrProcessCoalesceSlot;

static EdrProcessCoalesceSlot s_slots[EDR_PROCESS_COALESCE_SLOTS];
static EdrProcessCoalescerMetrics s_metrics;

static char fold(char c) { return c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c; }

static int same_ci(const char *a, const char *b) {
  if (!a || !b || !a[0] || !b[0]) return 0;
  while (*a && *b && fold(*a) == fold(*b)) { ++a; ++b; }
  return *a == '\0' && *b == '\0';
}

static const char *record_path(const EdrBehaviorRecord *record) {
  if (!record) return "";
  return record->image_path_canonical[0] ? record->image_path_canonical : record->exe_path;
}

static int same_correlation_window(const EdrBehaviorRecord *a,
                                   const EdrBehaviorRecord *b) {
  uint64_t at, bt, delta;
  if (!a || !b || !a->pid || a->pid != b->pid ||
      !a->ppid || !b->ppid || a->ppid != b->ppid ||
      !record_path(a)[0] || !record_path(b)[0] ||
      !same_ci(record_path(a), record_path(b))) {
    return 0;
  }
  at = a->event_time_ns > 0 ? (uint64_t)a->event_time_ns : 0u;
  bt = b->event_time_ns > 0 ? (uint64_t)b->event_time_ns : 0u;
  if (!at || !bt) return 0;
  delta = at >= bt ? at - bt : bt - at;
  return delta <= EDR_PROCESS_COALESCE_DEADLINE_NS;
}

/* A Security 4688 record is an audit of an already-created process.  Both
 * sources use the collector's UTC system-time event clock, so accepting a
 * 4688 recorded before a candidate kernel ProcessStart would let an older A
 * record attach to a PID-reused B.  Treat that ordering as ambiguous rather
 * than guessing from callback delivery order. */
static int security_follows_kernel(const EdrBehaviorRecord *kernel,
                                   const EdrBehaviorRecord *security) {
  uint64_t kernel_time;
  uint64_t security_time;
  if (!same_correlation_window(kernel, security)) return 0;
  kernel_time = kernel->event_time_ns > 0 ? (uint64_t)kernel->event_time_ns : 0u;
  security_time = security->event_time_ns > 0 ? (uint64_t)security->event_time_ns : 0u;
  return security_time >= kernel_time &&
         security_time - kernel_time <= EDR_PROCESS_COALESCE_DEADLINE_NS;
}

static int record_has_correlation_fields(const EdrBehaviorRecord *record) {
  return record && record->pid && record->ppid && record_path(record)[0] &&
         record->event_time_ns > 0;
}

static int source_list_has(const char *list, const char *item, size_t item_len) {
  const char *start = list;
  while (start && *start) {
    const char *end = strchr(start, ',');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (len == item_len && memcmp(start, item, len) == 0) return 1;
    start = end ? end + 1u : NULL;
  }
  return 0;
}

static int append_source_list_item(char *dst, size_t cap, const char *item,
                                   size_t item_len) {
  size_t used;
  if (!dst || cap == 0u || !item || item_len == 0u ||
      source_list_has(dst, item, item_len)) return 1;
  used = strlen(dst);
  if (used + (used ? 1u : 0u) + item_len >= cap) return 0;
  if (used) dst[used++] = ',';
  memcpy(dst + used, item, item_len);
  dst[used + item_len] = '\0';
  return 1;
}

static void merge_source_lists(char *dst, size_t cap, const char *src) {
  static const char overflow[] = "source.list_overflow";
  const char *start = src;
  if (!dst || cap == 0u || !src || !src[0]) return;
  while (*start) {
    const char *end = strchr(start, ',');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (!append_source_list_item(dst, cap, start, len)) {
      if (!append_source_list_item(dst, cap, overflow, sizeof(overflow) - 1u)) {
        snprintf(dst, cap, "%s", overflow);
      }
      return;
    }
    if (!end) return;
    start = end + 1u;
  }
}

static int source_field_truncated(const char *list, const char *field) {
  static const char overflow[] = "source.list_overflow";
  return list && field &&
         (source_list_has(list, field, strlen(field)) ||
          source_list_has(list, overflow, sizeof(overflow) - 1u));
}

static void remove_source_list_item(char *list, size_t cap, const char *item) {
  char filtered[EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN];
  const char *start;
  size_t item_len;
  if (!list || cap == 0u || !item || !item[0]) return;
  filtered[0] = '\0';
  item_len = strlen(item);
  start = list;
  while (*start) {
    const char *end = strchr(start, ',');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (!(len == item_len && memcmp(start, item, len) == 0) &&
        !append_source_list_item(filtered, sizeof(filtered), start, len)) {
      snprintf(filtered, sizeof(filtered), "%s", "source.list_overflow");
      break;
    }
    if (!end) break;
    start = end + 1u;
  }
  snprintf(list, cap, "%s", filtered);
}

/* Truncation provenance follows the value selected for a field. An overflow
 * token means the source could no longer name every omitted field, so it must
 * remain conservative whenever any value from that source is adopted. */
static void merge_adopted_field_truncation(char *dst, size_t cap,
                                           const char *src,
                                           const char *field) {
  static const char overflow[] = "source.list_overflow";
  if (!dst || cap == 0u || !src || !field) return;
  if (source_list_has(src, field, strlen(field))) {
    merge_source_lists(dst, cap, field);
  }
  if (source_list_has(src, overflow, sizeof(overflow) - 1u)) {
    merge_source_lists(dst, cap, overflow);
  }
}

/* A negatively-skewed or multiply-matching 4688 is never safe enrichment.
 * It also must not revoke a Kernel-Process record that already obtained every
 * 4688-owned mandatory field from the exact StartKey/FILETIME-bound process
 * and its cached parent generation. */
static int kernel_independent_of_4688(const EdrBehaviorRecord *record) {
  return record && !record->is_security_4688 && record->pid && record->ppid &&
         record->process_start_key && record->process_creation_filetime_100ns &&
         record->process_name[0] && record_path(record)[0] && record->cmdline[0] &&
         strcmp(record->command_line_origin, "live_same_generation") == 0 &&
         record->parent_path[0] && record->parent_creation_time[0] &&
         (record->username[0] || record->user_sid[0]) &&
         strcmp(record->identity_quality, "token_sid") == 0;
}

static void merge_4688(EdrBehaviorRecord *kernel, const EdrBehaviorRecord *security) {
  int kernel_cmd_incomplete;
  int security_cmd_truncated;
  int kernel_parent_bound;
  if (!kernel || !security) return;
  kernel_parent_bound = edr_behavior_parent_context_bound(kernel);
  kernel_cmd_incomplete =
      source_list_has(kernel->source_truncated_fields, "source.cmdline",
                      sizeof("source.cmdline") - 1u) ||
      source_list_has(kernel->source_truncated_fields, "source.cmdline_quality_unknown",
                      sizeof("source.cmdline_quality_unknown") - 1u);
  security_cmd_truncated = source_field_truncated(security->source_truncated_fields,
                                                  "source.cmdline") ||
      source_field_truncated(security->source_truncated_fields, "source.cmdline_quality_unknown");
  if (security->cmdline[0] &&
      (!kernel->cmdline[0] ||
       (kernel_cmd_incomplete && !security_cmd_truncated))) {
    memcpy(kernel->cmdline, security->cmdline, sizeof(kernel->cmdline));
    memcpy(kernel->command_line_origin, security->command_line_origin,
           sizeof(kernel->command_line_origin));
    if (!security_cmd_truncated) {
      remove_source_list_item(kernel->source_truncated_fields,
                              sizeof(kernel->source_truncated_fields),
                              "source.cmdline");
      remove_source_list_item(kernel->source_truncated_fields,
                              sizeof(kernel->source_truncated_fields),
                              "source.cmdline_quality_unknown");
    }
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.cmdline");
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.cmdline_quality_unknown");
  }
  /* A captured parent lifetime owns its incomplete text too. An advisory
   * 4688 observation has no proof for that parent generation; only the exact
   * cache/live owner may complete this snapshot on the next enrichment. */
  if (!kernel_parent_bound && !kernel->parent_name[0] && security->parent_name[0]) {
    memcpy(kernel->parent_name, security->parent_name, sizeof(kernel->parent_name));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.parent_name");
  }
  if (!kernel_parent_bound && !kernel->parent_path[0] && security->parent_path[0]) {
    memcpy(kernel->parent_path, security->parent_path, sizeof(kernel->parent_path));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.parent_path");
  }
  if (!kernel->integrity_level[0] && security->integrity_level[0]) {
    memcpy(kernel->integrity_level, security->integrity_level,
           sizeof(kernel->integrity_level));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.integrity_level");
  }
  if (kernel->token_elevation == 0u && security->token_elevation != 0u) {
    kernel->token_elevation = security->token_elevation;
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.token_elevation");
  }
  if (!kernel->creator_username[0] && security->creator_username[0]) {
    memcpy(kernel->creator_username, security->creator_username,
           sizeof(kernel->creator_username));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.creator_username");
  }
  if (!kernel->creator_domain[0] && security->creator_domain[0]) {
    memcpy(kernel->creator_domain, security->creator_domain,
           sizeof(kernel->creator_domain));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.creator_domain");
  }
  if (!kernel->creator_sid[0] && security->creator_sid[0]) {
    memcpy(kernel->creator_sid, security->creator_sid, sizeof(kernel->creator_sid));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.creator_sid");
  }
  if (!kernel->creator_logon_id[0] && security->creator_logon_id[0]) {
    memcpy(kernel->creator_logon_id, security->creator_logon_id,
           sizeof(kernel->creator_logon_id));
    merge_adopted_field_truncation(kernel->source_truncated_fields,
                                   sizeof(kernel->source_truncated_fields),
                                   security->source_truncated_fields,
                                   "source.creator_logon_id");
  }
  /* Creator identity is provenance only. Only Target Subject may become the
   * created process identity. */
  if (strcmp(security->identity_quality, "target_4688") == 0 &&
      strcmp(kernel->identity_quality, "token_sid") != 0) {
    if (!kernel->username[0] && security->username[0]) {
      memcpy(kernel->username, security->username, sizeof(kernel->username));
      merge_adopted_field_truncation(kernel->source_truncated_fields,
                                     sizeof(kernel->source_truncated_fields),
                                     security->source_truncated_fields,
                                     "source.username");
    }
    if (!kernel->domain[0] && security->domain[0]) {
      memcpy(kernel->domain, security->domain, sizeof(kernel->domain));
      merge_adopted_field_truncation(kernel->source_truncated_fields,
                                     sizeof(kernel->source_truncated_fields),
                                     security->source_truncated_fields,
                                     "source.domain");
    }
    if (!kernel->user_sid[0] && security->user_sid[0]) {
      memcpy(kernel->user_sid, security->user_sid, sizeof(kernel->user_sid));
      merge_adopted_field_truncation(kernel->source_truncated_fields,
                                     sizeof(kernel->source_truncated_fields),
                                     security->source_truncated_fields,
                                     "source.user_sid");
    }
    if (!kernel->logon_id[0] && security->logon_id[0]) {
      memcpy(kernel->logon_id, security->logon_id, sizeof(kernel->logon_id));
      merge_adopted_field_truncation(kernel->source_truncated_fields,
                                     sizeof(kernel->source_truncated_fields),
                                     security->source_truncated_fields,
                                     "source.logon_id");
    }
    snprintf(kernel->identity_source, sizeof(kernel->identity_source), "%s", "target_4688");
    snprintf(kernel->identity_quality, sizeof(kernel->identity_quality), "%s", "target_4688");
  } else if (!kernel->identity_quality[0] && security->identity_quality[0]) {
    snprintf(kernel->identity_source, sizeof(kernel->identity_source), "%s", "creator_fallback");
    snprintf(kernel->identity_quality, sizeof(kernel->identity_quality), "%s", "creator_fallback");
  }
  snprintf(kernel->source_completeness, sizeof(kernel->source_completeness), "%s", "COALESCED");
  kernel->evidence_revision++;
}

static EdrProcessCoalesceSlot *reserve_slot(void) {
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    if (!s_slots[i].occupied) return &s_slots[i];
  }
  return NULL;
}

static void mark_kernel_ambiguity(EdrProcessCoalesceSlot *slot) {
  if (slot && slot->have_kernel) slot->ambiguous = 1u;
}

void edr_process_coalescer_reset(void) {
  coalescer_lock();
  memset(s_slots, 0, sizeof(s_slots));
  memset(&s_metrics, 0, sizeof(s_metrics));
  coalescer_unlock();
}

void edr_process_coalescer_get_metrics(EdrProcessCoalescerMetrics *out) {
  if (!out) return;
  coalescer_lock();
  *out = s_metrics;
  out->capacity = EDR_PROCESS_COALESCE_SLOTS;
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    if (s_slots[i].occupied) out->slots_used++;
  }
  coalescer_unlock();
}

static EdrProcessCoalesceResult submit_kernel(const EdrBehaviorRecord *record,
                                               int p0_candidate, uint64_t now,
                                               EdrBehaviorRecord *out) {
  EdrProcessCoalesceSlot *security_match = NULL;
  EdrProcessCoalesceSlot *same_key = NULL;
  EdrProcessCoalesceSlot *free_slot;
  uint32_t security_matches = 0u;
  int conflict = 0;
  int rejected_enrichment = 0;
  int stale = 0;
  int duplicate_tombstone = 0;

  if (!record->process_start_key || !record_has_correlation_fields(record)) {
    *out = *record;
    snprintf(out->source_completeness, sizeof(out->source_completeness), "%s", "NOT_EVALUABLE");
    coalescer_lock();
    s_metrics.ambiguous_rejects++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_READY;
  }
  if (!p0_candidate) return EDR_PROCESS_COALESCE_PASS;

  coalescer_lock();
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    EdrProcessCoalesceSlot *slot = &s_slots[i];
    if (!slot->occupied) continue;
    if (slot->tombstone && now >= slot->deadline_ns) {
      memset(slot, 0, sizeof(*slot));
      continue;
    }
    if (now >= slot->deadline_ns) {
      stale = 1;
      continue;
    }
    if (slot->have_kernel && same_correlation_window(&slot->kernel, record)) {
      if (slot->kernel.process_start_key == record->process_start_key) {
        if (slot->tombstone) {
          /* This raw generation has already emitted.  A duplicate kernel
           * record must not reopen it as a new candidate. */
          duplicate_tombstone = 1;
        } else {
          same_key = slot;
        }
      } else {
        /* A tombstone is still a raw generation in the correlation window.
         * Mark the incoming B as permanently ambiguous now, before A's
         * delayed 4688 can arrive after the tombstone deadline. */
        if (!slot->tombstone && !kernel_independent_of_4688(&slot->kernel)) {
          mark_kernel_ambiguity(slot);
        }
        if (!kernel_independent_of_4688(record)) conflict = 1;
      }
    }
    if (!slot->have_kernel && slot->have_security &&
        same_correlation_window(&slot->security, record)) {
      if (security_follows_kernel(record, &slot->security)) {
        security_match = slot;
        security_matches++;
      } else {
        /* Security may arrive before kernel delivery, but its recorded event
         * time may not predate the raw ProcessStart it enriches.  Preserve it
         * as source-only. Exact live command/token/parent evidence remains
         * independently evaluable and is not downgraded by this advisory
         * record. */
        s_metrics.audit_before_kernel++;
        if (kernel_independent_of_4688(record)) rejected_enrichment = 1;
        else conflict = 1;
      }
    }
  }
  if (same_key) {
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_HOLD;
  }
  if (duplicate_tombstone) {
    s_metrics.stale_rejects++;
    coalescer_unlock();
    /* HOLD also means consumed: the raw generation already emitted and the
     * tombstone proves this is not a new process observation.  PASS would
     * send the duplicate through process_one_record and create a second
     * endpoint event for the same generation. */
    return EDR_PROCESS_COALESCE_HOLD;
  }
  if (security_matches > 1u) {
    if (kernel_independent_of_4688(record)) rejected_enrichment = 1;
    else conflict = 1;
  }
  if (conflict) s_metrics.ambiguous_rejects++;
  else if (rejected_enrichment) s_metrics.ambiguous_rejects++;
  if (stale) s_metrics.stale_rejects++;
  free_slot = security_matches == 1u && !conflict ? security_match : reserve_slot();
  if (!free_slot) {
    *out = *record;
    snprintf(out->source_completeness, sizeof(out->source_completeness), "%s", "COALESCE_BACKPRESSURE");
    s_metrics.kernel_backpressure++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_READY;
  }
  if (free_slot != security_match) {
    memset(free_slot, 0, sizeof(*free_slot));
    free_slot->occupied = 1u;
    free_slot->deadline_ns = now + EDR_PROCESS_COALESCE_DEADLINE_NS;
  }
  free_slot->kernel = *record;
  free_slot->have_kernel = 1u;
  if (conflict) free_slot->ambiguous = 1u;
  coalescer_unlock();
  return EDR_PROCESS_COALESCE_HOLD;
}

static EdrProcessCoalesceResult submit_security(const EdrBehaviorRecord *record,
                                                 uint64_t now) {
  EdrProcessCoalesceSlot *kernel_match = NULL;
  EdrProcessCoalesceSlot *same_security = NULL;
  EdrProcessCoalesceSlot *free_slot;
  uint32_t kernel_matches = 0u;
  int stale = 0;
  int direction_conflict = 0;

  coalescer_lock();
  s_metrics.audit_seen++;
  if (!record_has_correlation_fields(record)) {
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_PASS;
  }
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    EdrProcessCoalesceSlot *slot = &s_slots[i];
    if (!slot->occupied) continue;
    if (slot->tombstone && now >= slot->deadline_ns) {
      memset(slot, 0, sizeof(*slot));
      continue;
    }
    if (now >= slot->deadline_ns) {
      stale = 1;
      continue;
    }
    if (slot->have_kernel && same_correlation_window(&slot->kernel, record)) {
      if (security_follows_kernel(&slot->kernel, record)) {
        kernel_match = slot;
        kernel_matches++;
      } else if (!slot->tombstone) {
        /* The apparent 4688 predates this raw StartKey.  It could be a
         * delayed prior PID generation. Reject the advisory record without
         * revoking exact same-generation command/token/parent evidence. */
        s_metrics.audit_before_kernel++;
        if (!kernel_independent_of_4688(&slot->kernel)) mark_kernel_ambiguity(slot);
        direction_conflict = 1;
      }
    }
    if (!slot->have_kernel && slot->have_security &&
        same_correlation_window(&slot->security, record)) {
      same_security = slot;
    }
  }
  if (stale) s_metrics.stale_rejects++;
  if (direction_conflict) {
    s_metrics.ambiguous_rejects++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_PASS;
  }
  if (kernel_matches == 1u && kernel_match->tombstone) {
    /* The only matching generation has already emitted.  Never turn this
     * late 4688 into a fresh process observation. */
    s_metrics.stale_rejects++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_HOLD;
  }
  if (kernel_matches == 1u && !kernel_match->ambiguous) {
    kernel_match->security = *record;
    kernel_match->have_security = 1u;
    s_metrics.security_stored++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_HOLD;
  }
  if (kernel_matches > 1u) {
    for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
      EdrProcessCoalesceSlot *slot = &s_slots[i];
      if (slot->occupied && !slot->tombstone && slot->have_kernel &&
          same_correlation_window(&slot->kernel, record) &&
          !kernel_independent_of_4688(&slot->kernel)) mark_kernel_ambiguity(slot);
    }
    s_metrics.ambiguous_rejects++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_PASS;
  }
  if (same_security) {
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_HOLD;
  }
  free_slot = reserve_slot();
  if (!free_slot) {
    s_metrics.security_backpressure++;
    coalescer_unlock();
    return EDR_PROCESS_COALESCE_PASS;
  }
  memset(free_slot, 0, sizeof(*free_slot));
  free_slot->occupied = 1u;
  free_slot->have_security = 1u;
  free_slot->security = *record;
  free_slot->deadline_ns = now + EDR_PROCESS_COALESCE_DEADLINE_NS;
  s_metrics.security_stored++;
  coalescer_unlock();
  return EDR_PROCESS_COALESCE_HOLD;
}

EdrProcessCoalesceResult edr_process_coalescer_submit(const EdrBehaviorRecord *record,
                                                       int p0_candidate,
                                                       uint64_t monotonic_ns,
                                                       EdrBehaviorRecord *out_ready) {
  if (!record || !out_ready || record->type != EDR_EVENT_PROCESS_CREATE) {
    return EDR_PROCESS_COALESCE_PASS;
  }
  if (record->is_security_4688) return submit_security(record, monotonic_ns);
  return submit_kernel(record, p0_candidate, monotonic_ns, out_ready);
}

static int coalescer_take_ready(uint64_t monotonic_ns, int stopping,
                                EdrBehaviorRecord *out_ready) {
  if (!out_ready) return 0;
  coalescer_lock();
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    EdrProcessCoalesceSlot *slot = &s_slots[i];
    if (!slot->occupied) continue;
    if (slot->tombstone) {
      if (stopping || monotonic_ns >= slot->deadline_ns) {
        memset(slot, 0, sizeof(*slot));
      }
      continue;
    }
    if (!stopping && monotonic_ns < slot->deadline_ns) continue;
    if (!slot->have_kernel) {
      /* Lifecycle-authoritative kernel records always drain first. */
      continue;
    }
    *out_ready = slot->kernel;
    if (slot->have_security && !slot->ambiguous) {
      merge_4688(out_ready, &slot->security);
      s_metrics.audit_merged++;
    } else if (!slot->have_security && !slot->ambiguous) {
      s_metrics.audit_missing++;
      /* Absence of 4688 is a missing optional correlation, not proof that
       * the kernel process instance is unusable.  The downstream token query
       * may still establish target identity after StartKey/FILETIME/path and
       * file identity have all been validated. */
      snprintf(out_ready->source_completeness, sizeof(out_ready->source_completeness), "%s",
               "CORRELATION_MISSING");
    } else {
      snprintf(out_ready->source_completeness, sizeof(out_ready->source_completeness), "%s",
               "NOT_EVALUABLE");
    }
    if (stopping) {
      /* No producer may submit after the preprocess worker enters its final
       * drain. Remove the emitted generation instead of manufacturing a
       * deadline or retaining a tombstone that reset would later hide. */
      memset(slot, 0, sizeof(*slot));
      s_metrics.shutdown_drained++;
    } else {
      /* Do not free this raw generation immediately.  The tombstone prevents a
       * delayed A 4688 from being bound to a same-PID/path B that starts just
       * after A's deadline. */
      slot->have_security = 0u;
      slot->security = (EdrBehaviorRecord){0};
      slot->ambiguous = 0u;
      slot->tombstone = 1u;
      slot->deadline_ns = monotonic_ns + EDR_PROCESS_COALESCE_DEADLINE_NS;
      s_metrics.timed_out++;
    }
    coalescer_unlock();
    return 1;
  }
  for (uint32_t i = 0u; i < EDR_PROCESS_COALESCE_SLOTS; ++i) {
    EdrProcessCoalesceSlot *slot = &s_slots[i];
    if (!slot->occupied || slot->tombstone || slot->have_kernel ||
        (!stopping && monotonic_ns < slot->deadline_ns)) {
      continue;
    }
    /* Security 4688 is not lifecycle authority, but silently deleting the
     * only observation makes short-lived processes disappear completely.
     * Preserve it as enrichment-only evidence; direct P0 evaluation still
     * rejects this source until a raw generation is available. */
    *out_ready = slot->security;
    snprintf(out_ready->source_completeness, sizeof(out_ready->source_completeness), "%s",
             "ENRICHMENT_ONLY");
    memset(slot, 0, sizeof(*slot));
    if (stopping) s_metrics.shutdown_drained++;
    else s_metrics.timed_out++;
    coalescer_unlock();
    return 1;
  }
  coalescer_unlock();
  return 0;
}

int edr_process_coalescer_poll(uint64_t monotonic_ns,
                               EdrBehaviorRecord *out_ready) {
  return coalescer_take_ready(monotonic_ns, 0, out_ready);
}

int edr_process_coalescer_drain_stopping(EdrBehaviorRecord *out_ready) {
  return coalescer_take_ready(0u, 1, out_ready);
}
