#include "edr/validation_trace.h"
#include "edr/preprocess.h"

#include "edr/resource.h"
#include "edr/adaptive_collection.h"
#include "edr/attack_surface_report.h"
#include "edr/config.h"
#include "edr/collector.h"
#include "edr/behavior_from_slot.h"
#include "edr/behavior_alert_emit.h"
#include "edr/behavior_proto.h"
#include "edr/behavior_proto_c.h"
#include "edr/behavior_wire.h"
#include "edr/command.h"
#include "edr/dedup.h"
#include "edr/detection_decision.h"
#include "edr/egress_batch_policy.h"
#include "edr/emit_rules.h"
#include "edr/event_batch.h"
#include "edr/event_bus.h"
#include "edr/heartbeat.h"
#include "edr/linux_security_observation.h"
#include "edr/net_fanout_detector.h"
#include "edr/ave_cross_engine_feed.h"
#include "edr/ave_sdk.h"
#include "edr/local_evidence_cache.h"
#include "edr/local_baseline_sidecar.h"
#include "edr/pid_history_pmfe.h"
#include "edr/correlation_engine.h"
#include "edr/p0_rule_direct_emit.h"
#include "edr/p0_rule_ir.h"
#include "edr/p0_source_only_contract.h"
#include "edr/pmfe.h"
#include "pmfe_recovery_poll.h"
#include "edr/process_tree_cache.h"
#include "edr/storage_queue.h"
#include "edr/time_util.h"
#include "edr/transport_sink.h"
#include "edr/types.h"
#include "edr/windows_event_policy.h"
#include "edr/process_create_coalescer.h"
#include "edr/process_evidence_worker.h"
#include "edr/process_evidence_pending.h"
#include "edr/process_generation.h"
#include "edr/windows_file_identity.h"
#include "parent_context_snapshot.h"
#include "local_baseline_entities.h"
#include "local_baseline_alert.h"
#include "cJSON.h"

#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <time.h>
#include <stdatomic.h>

#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
static HANDLE s_thread;
#else
#include <pthread.h>
#include <unistd.h>
static pthread_t s_thread;
#endif

static int s_preprocess_active;
static atomic_int s_stop_preprocess;
static atomic_int s_preprocess_exited = 1;
static atomic_int s_stop_source_unconfirmed;
static int s_preprocess_joined;

/* Diagnostic owner only: independent relaxed loads describe a coarse frontier,
 * never an atomic stack snapshot or a successful shutdown. No per-event clock. */
typedef enum {
  PREPROCESS_PHASE_NOT_STARTED = 0,
  PREPROCESS_PHASE_PENDING_EVIDENCE = 1,
  /* Covers PMFE recovery, pending process expiry, and taking the next slot.
   * The empty-bus stop flush also runs before the next phase is stored. */
  PREPROCESS_PHASE_PRE_DEQUEUE = 2,
  PREPROCESS_PHASE_SLOT = 3,
  PREPROCESS_PHASE_PENDING_CREATE = 4,
  PREPROCESS_PHASE_P0_RETRY = 5,
  PREPROCESS_PHASE_BATCH = 6,
  PREPROCESS_PHASE_CACHE = 7,
  PREPROCESS_PHASE_CORRELATION = 8,
  PREPROCESS_PHASE_SUMMARY = 9,
  PREPROCESS_PHASE_EVENT_WAIT = 10,
  PREPROCESS_PHASE_STOP_DRAIN = 11,
  PREPROCESS_PHASE_WORKER_EXIT = 12
} PreprocessWorkerPhase;
static atomic_uint s_worker_phase;
static atomic_uint_fast64_t s_worker_completed_loops;
static atomic_uint_fast64_t s_worker_completed_slots;

static EdrEventBus *s_bus;
#ifdef _WIN32
/* Publish a bus only while the worker owns it. Never wait for a query on
 * the collector or the cache lock; shutdown only joins a short snapshot. */
static SRWLOCK s_progress_lock = SRWLOCK_INIT;
static EdrEventBus *s_progress_bus;
static uint64_t s_progress_run;

int edr_preprocess_file_progress(EdrFileQueryProgress *out) {
  if (!out || !TryAcquireSRWLockShared(&s_progress_lock)) return 0;
  EdrEventBusSnapshot bus;
  int active = s_progress_bus && !atomic_load(&s_preprocess_exited);
  int ok = active && edr_event_bus_try_snapshot(s_progress_bus, &bus);
  if (ok) {
    out->run = s_progress_run;
    out->pushed = bus.pushed;
    out->completed = atomic_load_explicit(&s_worker_completed_slots, memory_order_acquire);
  }
  ReleaseSRWLockShared(&s_progress_lock);
  return ok ? 1 : active ? 0 : -1;
}
#endif
static unsigned s_telemetry_sampling_pct = 100u;
static uint64_t s_sampling_dropped;
static uint64_t s_sampling_kept;

#ifdef _WIN32
#define EDR_P0_TOKEN_IDENTITY_CACHE 128u
#include "process_token_permissions_win.h"
#include "process_sid_account_win.h"
#include "process_cached_generation.h"
typedef struct {
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  char canonical_path[EDR_BR_STR_LONG];
  char username[EDR_BR_STR_SHORT];
  char domain[EDR_BR_STR_SHORT];
  char user_sid[EDR_BR_STR_SHORT];
  char logon_id[64];
  char integrity_level[32];
  uint32_t token_elevation;
  uint8_t valid;
} EdrP0TokenIdentityCacheEntry;
static EdrP0TokenIdentityCacheEntry s_p0_token_identity_cache[EDR_P0_TOKEN_IDENTITY_CACHE];
static uint32_t s_p0_token_identity_next;
#endif

/** 与 [agent] 对齐，写入每条 BehaviorRecord（线格式 / nanopb 与 endpoint_id 一致） */
static char s_cfg_endpoint_id[128];
static char s_cfg_tenant_id[128];

static void copy_trunc(char *dst, size_t cap, const char *src) {
  size_t i = 0;
  if (!dst || cap == 0u) {
    return;
  }
  if (!src) {
    dst[0] = '\0';
    return;
  }
  for (; i + 1u < cap && src[i]; i++) {
    dst[i] = src[i];
  }
  dst[i] = '\0';
}

#ifdef _WIN32
static void copy_command_preview(char *out, size_t cap, const char *full) {
  size_t n = strlen(full);
  if (n >= cap) {
    n = cap - 1u;
    while (n && ((unsigned char)full[n] & 0xc0u) == 0x80u) --n;
  }
  memcpy(out, full, n);
  out[n] = 0;
}
#endif

static void sync_agent_ids_from_cfg(const EdrConfig *cfg) {
  if (!cfg) {
    return;
  }
  copy_trunc(s_cfg_endpoint_id, sizeof(s_cfg_endpoint_id), cfg->agent.endpoint_id);
  copy_trunc(s_cfg_tenant_id, sizeof(s_cfg_tenant_id), cfg->agent.tenant_id);
}

static void apply_agent_ids_to_record(EdrBehaviorRecord *br) {
  if (!br) {
    return;
  }
  if (s_cfg_tenant_id[0]) {
    copy_trunc(br->tenant_id, sizeof(br->tenant_id), s_cfg_tenant_id);
  }
  if (s_cfg_endpoint_id[0] && strcmp(s_cfg_endpoint_id, "auto") != 0) {
    copy_trunc(br->endpoint_id, sizeof(br->endpoint_id), s_cfg_endpoint_id);
  }
}

static void sync_sampling_from_cfg(const EdrConfig *cfg) {
  unsigned pct = 100u;
  if (cfg) {
    pct = cfg->platform.telemetry_sampling_pct;
  }
  if (pct > 100u) {
    pct = 100u;
  }
  s_telemetry_sampling_pct = pct;
}

static uint32_t sampling_hash_bytes(uint32_t h, const void *data, size_t len) {
  const unsigned char *p = (const unsigned char *)data;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint32_t)p[i];
    h *= 16777619u;
  }
  return h;
}

static uint32_t sampling_hash_cstr(uint32_t h, const char *s) {
  return s && s[0] ? sampling_hash_bytes(h, s, strlen(s)) : h;
}

static uint32_t edr_preprocess_sampling_hash_record(const EdrBehaviorRecord *br) {
  uint32_t h = 2166136261u;
  if (!br) {
    return h;
  }
  h = sampling_hash_bytes(h, &br->type, sizeof(br->type));
  h = sampling_hash_bytes(h, &br->pid, sizeof(br->pid));
  h = sampling_hash_bytes(h, &br->event_time_ns, sizeof(br->event_time_ns));
  h = sampling_hash_cstr(h, br->endpoint_id);
  h = sampling_hash_cstr(h, br->process_name);
  h = sampling_hash_cstr(h, br->cmdline);
  h = sampling_hash_cstr(h, br->exe_path);
  h = sampling_hash_cstr(h, br->file_path);
  h = sampling_hash_cstr(h, br->dns_query);
  h = sampling_hash_cstr(h, br->net_dst);
  h = sampling_hash_bytes(h, &br->net_dport, sizeof(br->net_dport));
  return h;
}

static int edr_preprocess_sampling_exempt(const EdrBehaviorRecord *br) {
  if (!br) {
    return 0;
  }
  if (br->priority == 0u) {
    return 1;
  }
  switch (br->type) {
  case EDR_EVENT_PROCESS_INJECT:
  case EDR_EVENT_THREAD_CREATE_REMOTE:
  case EDR_EVENT_PROTOCOL_SHELLCODE:
  case EDR_EVENT_WEBSHELL_DETECTED:
  case EDR_EVENT_PMFE_SCAN_RESULT:
  case EDR_EVENT_BEHAVIOR_ONNX_ALERT:
    return 1;
  default:
    return 0;
  }
}

static int edr_preprocess_sampling_allow(const EdrBehaviorRecord *br) {
  unsigned pct = s_telemetry_sampling_pct;
  if (!br) {
    return 0;
  }
  if (pct >= 100u || edr_preprocess_sampling_exempt(br)) {
    s_sampling_kept++;
    return 1;
  }
  if (pct == 0u) {
    s_sampling_dropped++;
    return 0;
  }
  if ((edr_preprocess_sampling_hash_record(br) % 100u) < pct) {
    s_sampling_kept++;
    return 1;
  }
  s_sampling_dropped++;
  return 0;
}

void edr_preprocess_apply_sampling_pct(uint32_t pct) {
  if (pct > 100u) {
    pct = 100u;
  }
  s_telemetry_sampling_pct = pct;
}

uint64_t edr_preprocess_sampling_dropped_count(void) { return s_sampling_dropped; }
uint64_t edr_preprocess_sampling_kept_count(void) { return s_sampling_kept; }
uint32_t edr_preprocess_sampling_pct(void) { return s_telemetry_sampling_pct; }

static int p0_direct_emit_enabled(void) {
  const char *v = getenv("EDR_P0_DIRECT_EMIT");
  if (!v || !v[0]) {
    return 1;
  }
  if ((v[0] == '0' || v[0] == 'n' || v[0] == 'N' || v[0] == 'o' || v[0] == 'O') &&
      (v[1] == '\0' || v[1] == ' ' || v[1] == '\t' || v[1] == '\r' || v[1] == '\n')) {
    return 0;
  }
  return 1;
}

static uint64_t filetime_100ns_to_unix_ns(uint64_t filetime_100ns) {
  const uint64_t unix_epoch_100ns = 116444736000000000ULL;
  if (filetime_100ns <= unix_epoch_100ns ||
      filetime_100ns - unix_epoch_100ns > UINT64_MAX / 100u) return 0u;
  return (filetime_100ns - unix_epoch_100ns) * 100u;
}

#ifdef _WIN32
static int evidence_json_escape(const char *in, char *out, size_t cap) {
  static const char hex[] = "0123456789abcdef";
  size_t used = 0u;
  if (!out || cap == 0u) return 0;
  if (!in) in = "";
  for (const unsigned char *p = (const unsigned char *)in; *p; ++p) {
    size_t need = 1u;
    if (*p == '"' || *p == '\\') need = 2u;
    else if (*p < 0x20u) need = 6u;
    if (used + need >= cap) {
      out[0] = '\0';
      return 0;
    }
    if (*p == '"' || *p == '\\') {
      out[used++] = '\\';
      out[used++] = (char)*p;
    } else if (*p < 0x20u) {
      out[used++] = '\\'; out[used++] = 'u'; out[used++] = '0'; out[used++] = '0';
      out[used++] = hex[*p >> 4u]; out[used++] = hex[*p & 0x0fu];
    } else {
      out[used++] = (char)*p;
    }
  }
  out[used] = '\0';
  return 1;
}
#endif

#ifdef _WIN32
static int p0_token_identity_cache_same_generation(const EdrP0TokenIdentityCacheEntry *entry,
                                                    const EdrBehaviorRecord *br) {
  const char *path;
  EdrWindowsUtf8PathCompareResult path_compare;
  if (!entry || !entry->valid || !br || entry->pid != br->pid ||
      !br->process_start_key || !br->process_creation_filetime_100ns ||
      entry->process_start_key != br->process_start_key ||
      entry->process_creation_filetime_100ns != br->process_creation_filetime_100ns) {
    return 0;
  }
  path = br->image_path_canonical[0] ? br->image_path_canonical : br->exe_path;
  if (!path[0] || !entry->canonical_path[0]) {
    return 0;
  }
  path_compare = edr_windows_utf8_path_compare_ci(entry->canonical_path, path);
  if (path_compare != EDR_WINDOWS_UTF8_PATH_COMPARE_MATCH) {
    return 0;
  }
  return 1;
}

static void p0_mark_file_read_collector_evidence(EdrBehaviorRecord *br, const char *reason) {
  const EdrP0SourceOnlyReason *contract;
  if (!br || br->type != EDR_EVENT_FILE_READ || !reason || !reason[0]) return;
  /* A missing file path cannot support a truthful target-path assertion.  The
   * one registered nullable-path reason retains the source identity without
   * fabricating a filename. */
  if (!br->file_path[0]) reason = EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
  contract = edr_p0_source_only_reason_find(reason);
  if (!contract || contract->stage != EDR_P0_SOURCE_ONLY_STAGE_COLLECTOR_EVIDENCE_GATE ||
      strcmp(contract->gate_id, EDR_P0_FILE_READ_METADATA_GATE) != 0) {
    return;
  }
  snprintf(br->source_completeness, sizeof(br->source_completeness), "%s",
           "NOT_EVALUABLE");
  snprintf(br->collector_evidence_gate, sizeof(br->collector_evidence_gate), "%s",
           EDR_P0_FILE_READ_METADATA_GATE);
  snprintf(br->collector_evidence_reason, sizeof(br->collector_evidence_reason), "%s",
           reason);
}

static const char *p0_file_read_live_generation_reason(const char *live_reason) {
  if (!live_reason || !live_reason[0] ||
      strcmp(live_reason, "etw_process_start_key_unavailable") == 0) {
    return EDR_P0_FILE_READ_REASON_START_KEY_MISSING;
  }
  if (strcmp(live_reason, "process_start_key_mismatch") == 0 ||
      strcmp(live_reason, "telemetry_pid_mismatch") == 0 ||
      strcmp(live_reason, "live_creation_filetime_mismatch") == 0) {
    return EDR_P0_FILE_READ_REASON_GENERATION_MISMATCH;
  }
  return EDR_P0_FILE_READ_REASON_LIVE_GENERATION_UNAVAILABLE;
}

/* A live target query validates the target PID generation.  Kernel-Process
 * Start supplies the target key in its payload; EVENT_HEADER extended data is
 * intentionally not used here because it identifies the logging process.
 * Kernel-File actor events use that key when the provider exposes it; the
 * ARM64 schema may omit it. EventHeader.TimeStamp remains event time and is
 * never a creation surrogate. */
static const char *p0_process_path_basename(const char *path);

/* The child handle and event lifetime have already been validated. Keep the
 * numeric edge independent of optional parent image/command enrichment: a
 * missed ProcessStart event must not leave a live, proven actor UNKNOWN. */
static void p0_enrich_bound_parent_pid(EdrBehaviorRecord *br, HANDLE process,
                                       const EdrLiveProcessGeneration *live) {
  ProcessTreeEntry cached;
  uint64_t event_ns = (uint64_t)br->event_time_ns;
  const char *cause = "source_parent_preserved";
  char reason[64];
  uint32_t parent_pid = 0u;
  uint8_t parent_state = EDR_PARENT_PID_UNKNOWN;
  if (edr_pt_cache_snapshot_generation_at(br->pid, live->process_start_key,
      event_ns, &cached) == 0 &&
      cached.creation_filetime_100ns == live->creation_filetime_100ns) {
    edr_parent_pid_merge(&br->ppid, &br->parent_pid_state,
                         cached.ppid, cached.parent_pid_state);
    switch (edr_parent_pid_effective_state(cached.ppid, cached.parent_pid_state)) {
      case EDR_PARENT_PID_KNOWN: cause = "cache_parent_known"; break;
      case EDR_PARENT_PID_EXPLICIT_ZERO: cause = "cache_parent_explicit_zero"; break;
      case EDR_PARENT_PID_INVALID: cause = "cache_parent_invalid"; break;
      case EDR_PARENT_PID_CONFLICT: cause = "cache_parent_conflict"; break;
      default: break;
    }
  }
  if (edr_parent_pid_effective_state(br->ppid, br->parent_pid_state) ==
      EDR_PARENT_PID_UNKNOWN) {
    (void)edr_process_parent_pid_query_live(process, live, &parent_pid,
                                           &parent_state, reason, sizeof(reason));
    edr_parent_pid_merge(&br->ppid, &br->parent_pid_state, parent_pid, parent_state);
    cause = reason;
  }
  if (edr_parent_pid_effective_state(br->ppid, br->parent_pid_state) !=
      EDR_PARENT_PID_UNKNOWN) {
    /* Retain only this proven child's numeric fact. Existing owner merge
     * makes disagreements sticky; it never changes birth or resurrects exit.
     * This path reads no parent process or optional sensitive context. */
    if (edr_pt_cache_put_generation_with_parent_state(br->pid, br->ppid,
        br->process_name, NULL, br->exe_path, NULL, event_ns,
        live->process_start_key, live->creation_filetime_100ns,
        edr_behavior_source_field_truncated(br, "source.exe_path") ||
        edr_behavior_source_field_truncated(br, "source.image_path_canonical")
            ? EDR_PTC_SOURCE_TRUNC_EXE_PATH : 0u, br->parent_pid_state) != 0) {
      cause = "live_parent_cache_unavailable";
    } else if (edr_pt_cache_snapshot_generation_at(br->pid, live->process_start_key,
        event_ns, &cached) == 0 &&
        cached.creation_filetime_100ns == live->creation_filetime_100ns) {
      edr_parent_pid_merge(&br->ppid, &br->parent_pid_state,
                           cached.ppid, cached.parent_pid_state);
    }
  }
  if (br->parent_pid_state == EDR_PARENT_PID_CONFLICT ||
      br->parent_pid_state == EDR_PARENT_PID_INVALID)
    edr_behavior_clear_parent_context(br);
  edr_validation_trace_event(br, "parent_query", cause);
}

static int p0_bind_process_generation(EdrBehaviorRecord *br) {
  apply_agent_ids_to_record(br);
  HANDLE process = NULL;
  FILETIME created, exited, kernel, user;
  ULARGE_INTEGER observed;
  EdrLiveProcessGeneration live;
  uint64_t source_start_key;
  uint64_t source_creation;
  uint64_t event_unix_ns;
  uint64_t creation_unix_ns;
  char reason[64];
  if (!edr_behavior_has_process_actor(br) ||
      (br->type == EDR_EVENT_PROCESS_CREATE &&
       !edr_process_create_is_lifecycle_authoritative(br))) {
    return 0;
  }
  source_start_key = br->process_start_key;
  source_creation = br->process_creation_filetime_100ns;
  if (!br->pid) {
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             "live_process_pid_unavailable");
    p0_mark_file_read_collector_evidence(
        br, EDR_P0_FILE_READ_REASON_LIVE_GENERATION_UNAVAILABLE);
    return 0;
  }
  process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, br->pid);
  if (!process) {
    if (p0_bind_file_read_cached_generation(br, source_start_key,
                                            source_creation)) {
      return 1;
    }
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             "live_process_open_failed");
    p0_mark_file_read_collector_evidence(br,
                                         EDR_P0_FILE_READ_REASON_LIVE_GENERATION_UNAVAILABLE);
    return 0;
  }
  reason[0] = '\0';
  memset(&live, 0, sizeof(live));
  if (!edr_process_generation_query_live(process, &live, reason, sizeof(reason)) ||
      live.pid != br->pid ||
      (source_start_key != 0u && live.process_start_key != source_start_key) ||
      !GetProcessTimes(process, &created, &exited, &kernel, &user)) {
    const char *failure_reason =
        live.pid != 0u && live.pid != br->pid ? "telemetry_pid_mismatch" :
        (source_start_key != 0u && live.process_start_key != 0u &&
         live.process_start_key != source_start_key ? "process_start_key_mismatch" :
         (reason[0] ? reason : "live_generation_query_failed"));
    CloseHandle(process);
    if (p0_bind_file_read_cached_generation(br, source_start_key,
                                            source_creation)) {
      return 1;
    }
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             failure_reason);
    p0_mark_file_read_collector_evidence(
        br, p0_file_read_live_generation_reason(failure_reason));
    return 0;
  }
  observed.LowPart = created.dwLowDateTime;
  observed.HighPart = created.dwHighDateTime;
  if (!live.creation_filetime_100ns || observed.QuadPart != live.creation_filetime_100ns ||
      (source_creation != 0u && source_creation != live.creation_filetime_100ns)) {
    CloseHandle(process);
    if (p0_bind_file_read_cached_generation(br, source_start_key,
                                            source_creation)) {
      return 1;
    }
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             "live_creation_filetime_mismatch");
    p0_mark_file_read_collector_evidence(br,
                                         EDR_P0_FILE_READ_REASON_GENERATION_MISMATCH);
    return 0;
  }
  creation_unix_ns = filetime_100ns_to_unix_ns(live.creation_filetime_100ns);
  event_unix_ns = br->event_time_ns > 0 ? (uint64_t)br->event_time_ns : 0u;
  /* A process-start event may be delivered late, but its recorded timestamp
   * must stay close to and never materially predate the queried creation. A
   * five-second bound covers observed Security/Kernel delivery skew without
   * accepting an arbitrary current occupant of a reused PID. */
  if (br->type == EDR_EVENT_PROCESS_CREATE &&
      (!event_unix_ns || !creation_unix_ns ||
       event_unix_ns + 100000000ULL < creation_unix_ns ||
       event_unix_ns > creation_unix_ns + 5000000000ULL)) {
    CloseHandle(process);
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             "live_generation_event_time_mismatch");
    return 0;
  }
  /* Kernel-File Read does not carry ProcessStartKey on every supported
   * provider architecture. A live query is still generation-safe when the
   * ETW event timestamp proves the current PID lifetime already existed at
   * the time of the Read. A reused PID necessarily has a later creation
   * FILETIME and is rejected here. */
  if (br->type != EDR_EVENT_PROCESS_CREATE &&
      !edr_process_generation_contains_event(live.creation_filetime_100ns, event_unix_ns)) {
    CloseHandle(process);
    if (p0_bind_file_read_cached_generation(br, source_start_key,
                                            source_creation)) {
      return 1;
    }
    snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
             br->kernel_file_activity ? "file_activity_live_generation_event_time_mismatch"
             : br->type == EDR_EVENT_FILE_READ ? "file_read_live_generation_event_time_mismatch"
                                               : "network_live_generation_event_time_mismatch");
    p0_mark_file_read_collector_evidence(
        br, EDR_P0_FILE_READ_REASON_GENERATION_MISMATCH);
    return 0;
  }
  if (p0_command_line_is_cached_preview(br)) {
    /* A live actor may still have a truncated collector command. Consume the
     * already captured fact first; do not force an extra OS query for it. */
    (void)p0_bind_file_read_cached_generation(br, live.process_start_key,
                                               live.creation_filetime_100ns);
  }
  if (!br->cmdline[0] || edr_behavior_source_field_truncated(br, "source.cmdline")) {
    reason[0] = '\0';
    char *command_line = edr_process_command_line_query_alloc(process, reason, sizeof(reason));
    if (command_line) {
      if (strlen(command_line) < sizeof(br->cmdline)) {
        (void)p0_adopt_generation_command_fact(br, command_line, 0, "live_same_generation");
      } else if (!br->cmdline[0] || strncmp(command_line, br->cmdline, strlen(br->cmdline)) == 0) {
        br->process_start_key = live.process_start_key;
        br->process_creation_filetime_100ns = live.creation_filetime_100ns;
        int stored = edr_local_evidence_cache_save_command_fact(br, command_line) == 0;
        copy_command_preview(br->cmdline, sizeof(br->cmdline), command_line);
        /* Preview is never evaluable as the entire command. The uploader
         * resolves the generation-bound fact, not this bounded field. */
        edr_behavior_mark_source_truncated(br, "source.cmdline");
        snprintf(br->command_line_origin, sizeof(br->command_line_origin), "%s",
                 stored ? "live_same_generation_fact_preview" : "live_command_fact_store_failed");
      }
      free(command_line);
    } else if (!br->cmdline[0]) {
      /* The process may exit between ETW delivery and this bounded query.
       * Keep the raw source, but never borrow a PID-only command line from a
       * new process occupant or present an incomplete string as evaluable. */
      snprintf(br->command_line_origin, sizeof(br->command_line_origin), "%s",
               "live_same_generation_unavailable");
    }
  }
  if (br->type != EDR_EVENT_PROCESS_CREATE) {
    char actor_path[EDR_BR_STR_LONG];
    /* The same handle already proved PID, StartKey, FILETIME and event-time
     * order. A collector-cache miss must not leave a valid actor unnamed,
     * nor may the target file path be substituted for its executable. */
    if (!edr_windows_process_image_path_utf8(process, actor_path, sizeof(actor_path)) ||
        !actor_path[0]) {
      CloseHandle(process);
      if (p0_bind_file_read_cached_generation(br, source_start_key,
                                              source_creation)) {
        return 1;
      }
      snprintf(br->process_generation_source, sizeof(br->process_generation_source),
               "%s", "actor_image_unresolved");
      p0_mark_file_read_collector_evidence(br, EDR_P0_FILE_READ_REASON_ACTOR_IMAGE_UNRESOLVED);
      return 0;
    }
    copy_trunc(br->exe_path, sizeof(br->exe_path), actor_path);
    copy_trunc(br->image_path_raw, sizeof(br->image_path_raw), actor_path);
    copy_trunc(br->image_path_canonical, sizeof(br->image_path_canonical), actor_path);
    copy_trunc(br->image_path_namespace, sizeof(br->image_path_namespace),
               edr_windows_image_path_namespace(actor_path));
    copy_trunc(br->process_name, sizeof(br->process_name), p0_process_path_basename(actor_path));
    copy_trunc(br->image_path_resolution_status, sizeof(br->image_path_resolution_status), "RESOLVED");
    copy_trunc(br->image_path_resolution_source, sizeof(br->image_path_resolution_source), "live_same_generation");
  }
  br->process_start_key = live.process_start_key;
  br->process_creation_filetime_100ns = live.creation_filetime_100ns;
  p0_enrich_bound_parent_pid(br, process, &live);
  CloseHandle(process);
  snprintf(br->process_generation_source, sizeof(br->process_generation_source), "%s",
           br->type == EDR_EVENT_PROCESS_CREATE
               ? (source_start_key != 0u ? "kernel_payload_live_telemetry"
                                         : "target_live_telemetry")
               : (source_start_key != 0u
                      ? "etw_start_key_live_telemetry"
                      : (br->kernel_file_activity ? "file_activity_pid_event_time_live_telemetry"
                         : br->type == EDR_EVENT_FILE_READ ? "file_read_pid_event_time_live_telemetry"
                                                        : "network_pid_event_time_live_telemetry")));
  if (br->type == EDR_EVENT_FILE_READ || br->kernel_file_activity) {
    br->file_actor_generation_validated = 1u;
  }
  return 1;
}

static const char *p0_process_path_basename(const char *path) {
  const char *base = path;
  if (!path) return "";
  for (const char *cursor = path; *cursor; ++cursor) {
    if (*cursor == '\\' || *cursor == '/') base = cursor + 1;
  }
  return base;
}

/* A parent which predates Agent startup has only a Toolhelp PID/name warmup
 * entry.  Recover its generation from one live process handle, never from the
 * PID alone: telemetry StartKey, telemetry/CreateProcess FILETIME and the
 * queried image path all belong to that handle.  A replacement which reused
 * the PID after the child was created is rejected by the creation-time order. */
static int p0_resolve_live_parent_generation(EdrBehaviorRecord *child,
                                             ProcessTreeEntry *out_parent) {
  HANDLE process = NULL;
  FILETIME created, exited, kernel, user;
  ULARGE_INTEGER observed;
  EdrLiveProcessGeneration live;
  char path[EDR_BR_STR_LONG];
  char *cmdline = NULL;
  char reason[64];
  uint64_t parent_creation_ns;
  uint64_t child_event_ns;
  uint64_t child_birth_ns;
  uint64_t parent_exit_ns;
  uint64_t verified_at_ns;
  FILETIME verified_at;
  if (out_parent) memset(out_parent, 0, sizeof(*out_parent));
  if (!child || !out_parent || child->type != EDR_EVENT_PROCESS_CREATE ||
      child->ppid == 0u || child->process_creation_filetime_100ns == 0u) {
    return 0;
  }
  process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, child->ppid);
  if (!process) return 0;
  GetSystemTimeAsFileTime(&verified_at);
  memset(&live, 0, sizeof(live));
  reason[0] = '\0';
  if (!edr_process_generation_query_live(process, &live, reason, sizeof(reason)) ||
      live.pid != child->ppid || live.process_start_key == 0u ||
      live.creation_filetime_100ns == 0u ||
      !GetProcessTimes(process, &created, &exited, &kernel, &user)) {
    CloseHandle(process);
    return 0;
  }
  observed.LowPart = created.dwLowDateTime;
  observed.HighPart = created.dwHighDateTime;
  if (observed.QuadPart != live.creation_filetime_100ns ||
      live.creation_filetime_100ns > child->process_creation_filetime_100ns ||
      !edr_windows_process_image_path_utf8(process, path, sizeof(path)) || !path[0]) {
    CloseHandle(process);
    return 0;
  }
  parent_creation_ns = filetime_100ns_to_unix_ns(live.creation_filetime_100ns);
  child_birth_ns = filetime_100ns_to_unix_ns(child->process_creation_filetime_100ns);
  parent_exit_ns = filetime_100ns_to_unix_ns(
      ((uint64_t)exited.dwHighDateTime << 32u) | exited.dwLowDateTime);
  verified_at_ns = filetime_100ns_to_unix_ns(
      ((uint64_t)verified_at.dwHighDateTime << 32u) | verified_at.dwLowDateTime);
  child_event_ns = child->event_time_ns > 0 ? (uint64_t)child->event_time_ns : 0u;
  if (parent_creation_ns == 0u || child_event_ns == 0u || child_birth_ns == 0u ||
      (parent_exit_ns && parent_exit_ns < child_birth_ns) ||
      parent_creation_ns > child_event_ns + 100000000ULL) {
    CloseHandle(process);
    return 0;
  }
  if (!parent_exit_ns && verified_at_ns < child_birth_ns) {
    /* A clock-discontinuous future birth cannot acquire a fabricated alive
     * witness. Preserve PPID and leave parent text explicitly unproved. */
    edr_validation_trace_event(child, "parent_context", "parent_clock_order_unproven");
    CloseHandle(process);
    return 0;
  }
  reason[0] = '\0';
  cmdline = edr_process_command_line_query_alloc(process, reason, sizeof(reason));
  CloseHandle(process);
  memset(out_parent, 0, sizeof(*out_parent));
  out_parent->pid = child->ppid;
  out_parent->process_start_key = live.process_start_key;
  out_parent->creation_filetime_100ns = live.creation_filetime_100ns;
  out_parent->start_time_ns = parent_creation_ns;
  out_parent->last_seen_ns = child_event_ns;
  out_parent->exit_time_ns = parent_exit_ns;
  out_parent->exit_time_observed = parent_exit_ns != 0u;
  out_parent->verified_alive_until_ns = parent_exit_ns ? 0u : verified_at_ns;
  snprintf(out_parent->process_name, sizeof(out_parent->process_name), "%s",
           p0_process_path_basename(path));
  copy_command_preview(out_parent->cmdline, sizeof(out_parent->cmdline), cmdline ? cmdline : "");
  if (cmdline && strlen(cmdline) >= sizeof(out_parent->cmdline)) {
    EdrBehaviorRecord *identity = (EdrBehaviorRecord *)calloc(1u, sizeof(*identity));
    int stored = 0;
    out_parent->source_truncation_mask |= EDR_PTC_SOURCE_TRUNC_CMDLINE;
    if (identity) {
      copy_trunc(identity->endpoint_id, sizeof(identity->endpoint_id), child->endpoint_id);
      copy_trunc(identity->tenant_id, sizeof(identity->tenant_id), child->tenant_id);
      identity->pid = child->ppid;
      identity->process_start_key = live.process_start_key;
      identity->process_creation_filetime_100ns = live.creation_filetime_100ns;
      stored = edr_local_evidence_cache_save_command_fact(identity, cmdline) == 0;
      free(identity);
    }
    /* A failed conflict write must not resolve this observation to an older
     * full tail merely because both command previews match. */
    if (!stored) edr_behavior_mark_source_truncated(child, "source.parent_command_fact");
  }
  snprintf(out_parent->exe_path, sizeof(out_parent->exe_path), "%s", path);
  (void)edr_pt_cache_put_generation(
      child->ppid, 0u, p0_process_path_basename(path), cmdline, path, NULL,
      parent_creation_ns, live.process_start_key, live.creation_filetime_100ns);
  if (parent_exit_ns)
    (void)edr_pt_cache_mark_exit_generation(child->ppid, live.process_start_key,
                                            parent_exit_ns);
  else
    (void)edr_pt_cache_mark_alive_generation(child->ppid, live.process_start_key,
        live.creation_filetime_100ns, out_parent->verified_alive_until_ns);
  {
    ProcessTreeEntry retained;
    if (edr_pt_cache_snapshot_generation_at(child->ppid, live.process_start_key,
            parent_creation_ns, &retained) == 0 && retained.generation_conflict)
      out_parent->generation_conflict = 1u;
  }
  free(cmdline);
  /* The current record is already bound by the validated live handle. Cache
   * pressure or an older same-generation timestamp must not erase that fact;
   * insertion is best-effort only for later descendants. */
  return 1;
}

static int enrich_process_token_identity(EdrBehaviorRecord *br) {
  HANDLE process = NULL;
  HANDLE token = NULL;
  TOKEN_USER *token_user = NULL;
  DWORD required = 0u;
  TOKEN_STATISTICS statistics;
  DWORD statistics_size = 0u;
  LPSTR sid = NULL;
  char account[EDR_BR_STR_SHORT];
  char domain[EDR_BR_STR_SHORT];
  DWORD account_cap = (DWORD)sizeof(account);
  DWORD domain_cap = (DWORD)sizeof(domain);
  SID_NAME_USE sid_use;
  int resolved = 0;
  uint64_t actual_creation_filetime = 0u;
  char live_path[EDR_BR_STR_LONG];
  char correlated_target_sid[EDR_BR_STR_SHORT];
  char correlated_target_logon[64];
  DWORD open_error = ERROR_SUCCESS;
  int validate_4688_target = 0;
  int target_4688_mismatch = 0;
  int path_invalid_utf8 = 0;
  int preserve_identity;

  if (!edr_behavior_has_process_actor(br) || br->pid == 0u) {
    return 0;
  }
  preserve_identity = strcmp(br->identity_quality, "target_4688") != 0 &&
                      (br->username[0] || br->user_sid[0]);
  memset(correlated_target_sid, 0, sizeof(correlated_target_sid));
  memset(correlated_target_logon, 0, sizeof(correlated_target_logon));
  validate_4688_target = strcmp(br->identity_quality, "target_4688") == 0;
  if (validate_4688_target) {
    /* A 4688 has no raw ProcessStartKey.  It is only advisory until the live
     * token of the already StartKey/FILETIME/path-bound process agrees
     * with both Target Subject values.  This prevents delayed A/then-PID-reuse
     * B 4688 records from lending B an A identity. */
    snprintf(correlated_target_sid, sizeof(correlated_target_sid), "%s", br->user_sid);
    snprintf(correlated_target_logon, sizeof(correlated_target_logon), "%s", br->logon_id);
    /* Do not let raw Security data survive a failed live validation.  The
     * fields below are repopulated only from the exact-bound process token. */
    br->username[0] = '\0';
    br->domain[0] = '\0';
    br->user_sid[0] = '\0';
    br->logon_id[0] = '\0';
    if (!correlated_target_sid[0] || !correlated_target_logon[0]) {
      snprintf(br->identity_source, sizeof(br->identity_source), "%s",
               "target_4688_incomplete");
      snprintf(br->identity_quality, sizeof(br->identity_quality), "%s", "unavailable");
      snprintf(br->source_completeness, sizeof(br->source_completeness), "%s",
               "NOT_EVALUABLE");
      return 0;
    }
  }
  if (br->image_path_canonical[0] &&
      edr_windows_utf8_path_compare_ci(br->image_path_canonical,
                                        br->image_path_canonical) ==
          EDR_WINDOWS_UTF8_PATH_COMPARE_INVALID_UTF8) {
    path_invalid_utf8 = 1;
    goto done;
  }
  if (preserve_identity) {
    DWORD account_error = ERROR_SUCCESS;
    if (edr_process_snapshot_account_name(br, &account_error) < 0) {
      /* Retain SID/LUID and provenance on name-service failure. */
      static uint64_t account_name_failures;
      uint64_t count = ++account_name_failures;
      if (count <= 4u || (count & (count - 1u)) == 0u) {
        fprintf(stderr, "[preprocess] startup account name unavailable event=%s error=%lu count=%llu\n",
                br->event_id, (unsigned long)account_error, (unsigned long long)count);
      }
    }
  }
  if (preserve_identity && br->integrity_level[0] && br->token_elevation != 0u) {
    return 0;
  }
  if (!br->process_start_key || !br->process_creation_filetime_100ns ||
      !br->image_path_canonical[0]) {
    open_error = ERROR_INVALID_PARAMETER;
    goto done;
  }
  process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, br->pid);
  if (!process) {
    open_error = GetLastError();
    goto done;
  }
  {
    FILETIME created, exited, kernel, user;
    ULARGE_INTEGER created_value;
    uint64_t telemetry_creation = 0u;
    char generation_reason[64];
    generation_reason[0] = '\0';
    if (!edr_process_generation_validate_live(process, br->pid, br->process_start_key,
                                              &telemetry_creation, generation_reason,
                                              sizeof(generation_reason)) ||
        !GetProcessTimes(process, &created, &exited, &kernel, &user)) {
      open_error = GetLastError();
      goto done;
    }
    created_value.LowPart = created.dwLowDateTime;
    created_value.HighPart = created.dwHighDateTime;
    actual_creation_filetime = created_value.QuadPart;
    if (!actual_creation_filetime || actual_creation_filetime != telemetry_creation ||
        actual_creation_filetime != br->process_creation_filetime_100ns) {
      open_error = ERROR_INVALID_PARAMETER;
      goto done;
    }
    if (!edr_windows_process_image_path_utf8(process, live_path, sizeof(live_path))) {
      open_error = GetLastError();
      path_invalid_utf8 = open_error == ERROR_NO_UNICODE_TRANSLATION;
      goto done;
    }
    {
      EdrWindowsUtf8PathCompareResult path_compare =
          edr_windows_utf8_path_compare_ci(live_path, br->image_path_canonical);
      if (path_compare != EDR_WINDOWS_UTF8_PATH_COMPARE_MATCH) {
        path_invalid_utf8 = path_compare == EDR_WINDOWS_UTF8_PATH_COMPARE_INVALID_UTF8;
        open_error = path_invalid_utf8 ? ERROR_NO_UNICODE_TRANSLATION : ERROR_INVALID_PARAMETER;
        goto done;
      }
    }
  }
  for (uint32_t i = 0u; i < EDR_P0_TOKEN_IDENTITY_CACHE; i++) {
    /* Permissions can change during a lifetime. Reuse this startup snapshot
     * only for the corresponding ProcessCreate enrichment, not later I/O. */
    if (br->type != EDR_EVENT_PROCESS_CREATE || preserve_identity) break;
    EdrP0TokenIdentityCacheEntry *entry = &s_p0_token_identity_cache[i];
    if (!p0_token_identity_cache_same_generation(entry, br)) {
      continue;
    }
    if (validate_4688_target &&
        (strcmp(entry->user_sid, correlated_target_sid) != 0 ||
         strcmp(entry->logon_id, correlated_target_logon) != 0)) {
      target_4688_mismatch = 1;
      open_error = ERROR_INVALID_DATA;
      goto done;
    }
    snprintf(br->username, sizeof(br->username), "%s", entry->username);
    snprintf(br->domain, sizeof(br->domain), "%s", entry->domain);
    snprintf(br->user_sid, sizeof(br->user_sid), "%s", entry->user_sid);
    snprintf(br->logon_id, sizeof(br->logon_id), "%s", entry->logon_id);
    snprintf(br->integrity_level, sizeof(br->integrity_level), "%s", entry->integrity_level);
    br->token_elevation = entry->token_elevation;
    snprintf(br->identity_source, sizeof(br->identity_source), "%s",
             validate_4688_target ? "token_cache_4688_validated" : "token_cache");
    snprintf(br->identity_quality, sizeof(br->identity_quality), "%s", "token_sid");
    resolved = 1;
    goto done;
  }
  if (!OpenProcessToken(process, TOKEN_QUERY, &token)) {
    open_error = GetLastError();
    goto done;
  }
  if (preserve_identity) {
    char level[sizeof(br->integrity_level)];
    uint32_t elevation;
    /* An existing account field must not suppress independently available
     * permissions, nor may enrichment replace source identity on failure. */
    if (edr_token_permissions_query(token, level, sizeof(level), &elevation)) {
      if (!br->integrity_level[0])
        snprintf(br->integrity_level, sizeof(br->integrity_level), "%s", level);
      if (!br->token_elevation) br->token_elevation = elevation;
      resolved = 1;
    }
    goto done;
  }
  (void)GetTokenInformation(token, TokenUser, NULL, 0u, &required);
  if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || required == 0u) {
    goto done;
  }
  token_user = (TOKEN_USER *)malloc(required);
  if (!token_user || !GetTokenInformation(token, TokenUser, token_user, required, &required) ||
      !ConvertSidToStringSidA(token_user->User.Sid, &sid) || !sid || !sid[0]) {
    goto done;
  }
  snprintf(br->user_sid, sizeof(br->user_sid), "%s", sid);
  if (LookupAccountSidA(NULL, token_user->User.Sid, account, &account_cap, domain, &domain_cap,
                        &sid_use)) {
    snprintf(br->domain, sizeof(br->domain), "%s", domain);
    if (domain[0]) {
      snprintf(br->username, sizeof(br->username), "%s\\%s", domain, account);
    } else {
      snprintf(br->username, sizeof(br->username), "%s", account);
    }
  }
  if (GetTokenInformation(token, TokenStatistics, &statistics, sizeof(statistics), &statistics_size)) {
    snprintf(br->logon_id, sizeof(br->logon_id), "0x%08lx%08lx",
             (unsigned long)statistics.AuthenticationId.HighPart,
             (unsigned long)statistics.AuthenticationId.LowPart);
  }
  /* Capture permissions from the same validated token while the actor is
   * alive. A later 4688 join is enrichment, not a prerequisite for these
   * independently available facts. */
  {
    char level[sizeof(br->integrity_level)];
    uint32_t elevation;
    if (edr_token_permissions_query(token, level, sizeof(level), &elevation)) {
      snprintf(br->integrity_level, sizeof(br->integrity_level), "%s", level);
      br->token_elevation = elevation;
    }
  }
  if (validate_4688_target &&
      (strcmp(br->user_sid, correlated_target_sid) != 0 ||
       strcmp(br->logon_id, correlated_target_logon) != 0)) {
    target_4688_mismatch = 1;
    open_error = ERROR_INVALID_DATA;
    goto done;
  }
  snprintf(br->identity_source, sizeof(br->identity_source), "%s",
           validate_4688_target ? "token_query_4688_validated" : "token_query");
  snprintf(br->identity_quality, sizeof(br->identity_quality), "%s", "token_sid");
  resolved = 1;
done:
  if (sid) {
    LocalFree(sid);
  }
  free(token_user);
  if (token) {
    CloseHandle(token);
  }
  if (process) {
    CloseHandle(process);
  }
  if (resolved && !preserve_identity) {
    EdrP0TokenIdentityCacheEntry *entry =
        &s_p0_token_identity_cache[s_p0_token_identity_next++ % EDR_P0_TOKEN_IDENTITY_CACHE];
    memset(entry, 0, sizeof(*entry));
    entry->pid = br->pid;
    entry->process_start_key = br->process_start_key;
    entry->process_creation_filetime_100ns = actual_creation_filetime;
    snprintf(entry->canonical_path, sizeof(entry->canonical_path), "%s", br->image_path_canonical);
    snprintf(entry->username, sizeof(entry->username), "%s", br->username);
    snprintf(entry->domain, sizeof(entry->domain), "%s", br->domain);
    snprintf(entry->user_sid, sizeof(entry->user_sid), "%s", br->user_sid);
    snprintf(entry->logon_id, sizeof(entry->logon_id), "%s", br->logon_id);
    snprintf(entry->integrity_level, sizeof(entry->integrity_level), "%s", br->integrity_level);
    entry->token_elevation = br->token_elevation;
    entry->valid = 1u;
  } else if (!preserve_identity) {
    if (path_invalid_utf8) {
      br->username[0] = '\0';
      br->domain[0] = '\0';
      br->user_sid[0] = '\0';
      br->logon_id[0] = '\0';
      snprintf(br->identity_source, sizeof(br->identity_source), "%s",
               validate_4688_target ? "target_4688_live_path_invalid_utf8" :
                                      "token_path_invalid_utf8");
      snprintf(br->identity_quality, sizeof(br->identity_quality), "%s", "unavailable");
      snprintf(br->image_path_resolution_source, sizeof(br->image_path_resolution_source),
               "%s", "invalid_utf8");
      snprintf(br->image_path_resolution_status, sizeof(br->image_path_resolution_status),
               "%s", "NOT_EVALUABLE");
      snprintf(br->source_completeness, sizeof(br->source_completeness), "%s",
               "NOT_EVALUABLE");
    } else if (validate_4688_target) {
      br->username[0] = '\0';
      br->domain[0] = '\0';
      br->user_sid[0] = '\0';
      br->logon_id[0] = '\0';
      snprintf(br->identity_source, sizeof(br->identity_source), "%s",
               target_4688_mismatch ? "target_4688_live_mismatch" :
                                       "target_4688_live_unavailable");
      snprintf(br->identity_quality, sizeof(br->identity_quality), "%s", "unavailable");
      snprintf(br->source_completeness, sizeof(br->source_completeness), "%s",
               "NOT_EVALUABLE");
    } else {
      snprintf(br->identity_source, sizeof(br->identity_source), "%s",
               open_error == ERROR_ACCESS_DENIED ? "token_access_denied" : "token_query");
      snprintf(br->identity_quality, sizeof(br->identity_quality), "%s",
               open_error == ERROR_ACCESS_DENIED ? "access_denied" : "unavailable");
    }
  }
  return resolved;
}
#endif

static const char *p0_process_create_not_evaluable_reason(const EdrBehaviorRecord *br) {
#ifdef _WIN32
  if (!br || br->type != EDR_EVENT_PROCESS_CREATE) {
    return NULL;
  }
  if (br->is_security_4688) {
    return "security_4688_enrichment";
  }
  /* The current authenticated IR has no artifact hash/signature/file-id
   * predicates.  A background pathname-snapshot timeout therefore cannot
   * suppress an otherwise complete chain/cmd/user detection.  Terminal block
   * authority is separately rejected in the direct emitter and policy layer. */
  if (strcmp(br->identity_source, "target_4688_live_mismatch") == 0) {
    return "target_4688_live_identity_mismatch";
  }
  if (strcmp(br->identity_source, "target_4688_incomplete") == 0) {
    return "target_4688_identity_incomplete";
  }
  if (strcmp(br->identity_source, "target_4688_live_unavailable") == 0) {
    return "target_4688_live_identity_unavailable";
  }
  if (strcmp(br->identity_source, "target_4688_live_path_invalid_utf8") == 0) {
    return "target_4688_live_identity_unavailable";
  }
  if (strcmp(br->identity_source, "token_path_invalid_utf8") == 0) {
    return "image_path_not_resolved";
  }
  /* A parser or record-boundary omission is named in source_truncated_fields.
   * It remains authoritative even if a later coalescer stage records a
   * correlation status in source_completeness. */
  if (strcmp(br->source_completeness, "TRUNCATED") == 0 ||
      br->source_truncated_fields[0] != '\0') {
    return "source_fields_truncated";
  }
  if (strcmp(br->source_completeness, "NOT_EVALUABLE") == 0) {
    return "process_generation_or_correlation_unavailable";
  }
  if (strcmp(br->source_completeness, "COALESCE_BACKPRESSURE") == 0) {
    return "coalescer_backpressure";
  }
  if (!br->process_creation_filetime_100ns) {
    return "missing_process_generation";
  }
  if ((br->image_path_raw[0] && strcmp(br->image_path_resolution_status, "RESOLVED") != 0) ||
      strcmp(br->image_path_resolution_status, "NOT_EVALUABLE") == 0) {
    return "image_path_not_resolved";
  }
  if (!br->process_name[0] || !br->exe_path[0]) {
    return "missing_process_identity";
  }
  if (!br->cmdline[0]) {
    return "missing_cmdline";
  }
  if (br->ppid == 0u || strcmp(br->parent_resolution_status, "RESOLVED") != 0 ||
      !br->parent_path[0] || !br->parent_creation_time[0]) {
    return "missing_parent_generation";
  }
  if (strcmp(br->identity_quality, "target_4688") != 0 &&
      strcmp(br->identity_quality, "token_sid") != 0) {
    return strcmp(br->identity_quality, "creator_fallback") == 0
        ? "creator_only_identity" : "missing_target_identity";
  }
  if (!br->username[0] && !br->user_sid[0]) {
    return "missing_target_identity";
  }
#else
  (void)br;
#endif
  return NULL;
}

static void p0_mark_not_evaluable(EdrBehaviorRecord *br, const char *reason) {
  EdrBehaviorRecord built;
  if (!br || !reason) return;
  if (!edr_p0_source_only_build_pre_evaluation_record(br, reason, &built)) {
    fprintf(stderr, "[P0] unregistered or malformed pre-evaluation reason rejected: %s\n",
            reason);
    return;
  }
  *br = built;
}

static void enrich_process_integrity_context(EdrBehaviorRecord *br) {
  if (!edr_behavior_has_process_actor(br) || br->pid == 0u) {
    return;
  }
#ifdef _WIN32
  if (!br->process_start_key || !br->process_creation_filetime_100ns) {
    (void)p0_enrich_parent_context(br, NULL);
    return;
  }
#else
  if (br->type != EDR_EVENT_PROCESS_CREATE) return;
#endif
  uint64_t child_birth_ns = filetime_100ns_to_unix_ns(br->process_creation_filetime_100ns);
  uint64_t parent_selector_ns = child_birth_ns != 0u ? child_birth_ns
      : (uint64_t)(br->event_time_ns > 0 ? br->event_time_ns : 0);
#ifdef _WIN32
  int parent_verified = p0_enrich_parent_context(br, p0_resolve_live_parent_generation);
#else
  int parent_verified = p0_enrich_parent_context(br, NULL);
#endif
  if (edr_process_create_is_lifecycle_authoritative(br) && br->process_start_key != 0u &&
      br->process_creation_filetime_100ns != 0u) {
    uint8_t provenance = (edr_behavior_source_field_truncated(br, "source.cmdline")
                              ? EDR_PTC_SOURCE_TRUNC_CMDLINE : 0u) |
                         ((edr_behavior_source_field_truncated(br, "source.exe_path") ||
                           edr_behavior_source_field_truncated(br, "source.image_path_canonical"))
                              ? EDR_PTC_SOURCE_TRUNC_EXE_PATH : 0u);
    (void)edr_pt_cache_put_generation_with_parent_state(
        br->pid, br->ppid, br->process_name, br->cmdline, br->exe_path, br->parent_name,
        (uint64_t)(br->event_time_ns > 0 ? br->event_time_ns : 0), br->process_start_key,
        br->process_creation_filetime_100ns, provenance, br->parent_pid_state);
    ProcessTreeEntry own;
    if (edr_pt_cache_snapshot_generation_at(br->pid, br->process_start_key,
        (uint64_t)(br->event_time_ns > 0 ? br->event_time_ns : 0), &own) == 0 &&
        own.creation_filetime_100ns == br->process_creation_filetime_100ns) {
      edr_parent_pid_merge(&br->ppid, &br->parent_pid_state, own.ppid, own.parent_pid_state);
      if (br->parent_pid_state == EDR_PARENT_PID_CONFLICT ||
          br->parent_pid_state == EDR_PARENT_PID_INVALID)
        edr_behavior_clear_parent_context(br);
    }
  }
  if (parent_verified && edr_behavior_parent_pid_usable(br)) {
    /* Raw ETW parent PIDs cannot safely propagate a boost. The binding
     * here has also survived the process-cache parent conflict check. */
    edr_adaptive_collection_observe_parent(br);
    uint32_t chain_depth = 0u;
    uint8_t provenance = 0u;
    edr_pt_cache_fill_record_at_with_provenance(
        br->pid, parent_selector_ns,
        br->grandparent_name, sizeof(br->grandparent_name), br->grandparent_path,
        sizeof(br->grandparent_path), &br->grandparent_pid, NULL,
        0u, &chain_depth, &provenance);
    if (provenance & EDR_PTC_RECORD_TRUNC_GRANDPARENT_PATH)
      edr_behavior_mark_source_truncated(br, "source.grandparent_path");
    if (chain_depth > 0u
#ifdef __linux__
        && !br->process_chain_depth_observed
#endif
       ) {
      br->process_chain_depth = chain_depth;
    }
  }
  if (!br->process_creation_time[0]) {
    edr_behavior_format_time_ns((int64_t)(br->process_creation_filetime_100ns
                                        ? filetime_100ns_to_unix_ns(
                                              br->process_creation_filetime_100ns)
                                        : (uint64_t)(br->event_time_ns > 0 ?
                                                         br->event_time_ns : 0)),
                          br->process_creation_time, sizeof(br->process_creation_time));
  }
  /* Hashing and Authenticode verification run in process_evidence_worker.
   * This worker is also used by the coalescer deadline, never by an ETW
   * callback or this hot preprocess path. */
#ifdef _WIN32
  (void)enrich_process_token_identity(br);
#endif
}

static void log_p0_runtime_state(void) {
  EdrP0RuleIrBinding binding;
  edr_p0_rule_ir_lazy_init();
  edr_p0_rule_register_projection_authority();
  const char *ir_source = "";
  const char *ir_sha256 = "";
  size_t ir_plain_size = 0u;
  (void)edr_p0_rule_ir_get_bundle_info(&ir_source, &ir_plain_size, &ir_sha256);
  memset(&binding, 0, sizeof(binding));
  (void)edr_p0_rule_ir_get_binding(&binding);
  fprintf(stderr, "[P0] direct_emit=%s ir_ready=%d rules=%d bundle=%s ir_plain_size=%zu ir_sha256=%s ir_source=%s\n",
          p0_direct_emit_enabled() ? "on" : "off",
          edr_p0_rule_ir_is_ready(),
          edr_p0_rule_ir_rule_count(),
          binding.rules_bundle_version[0] ? binding.rules_bundle_version : "unknown",
          ir_plain_size,
          (ir_sha256 && ir_sha256[0]) ? ir_sha256 : "unknown",
          (ir_source && ir_source[0]) ? ir_source : "unknown");
}

static uint8_t *pmfe_result_wire(const uint8_t *frame,size_t length,char batch_id[128]) {
  if (!frame || !length || length>EDR_EGRESS_FRAME_MAX) return NULL;
  uint8_t *wire=malloc(length+16u);
  if (!wire) return NULL;
  uint32_t words[4]={EDR_TRANSPORT_BATCH_MAGIC_RAW,1u,(uint32_t)length+4u,(uint32_t)length};
  for (size_t i=0;i<4u;++i) for (size_t j=0;j<4u;++j) wire[4u*i+j]=(uint8_t)(words[i]>>(8u*j));
  memcpy(wire+16u,frame,length);
  if (!edr_behavior_durable_wire_batch_id("pmfe-result-v1",wire,length+16u,batch_id,128u)) {
    free(wire); return NULL;
  }
  return wire;
}
static int pmfe_enqueue_result_frame(const uint8_t *frame,size_t length) {
  char batch_id[128]; uint8_t *wire=pmfe_result_wire(frame,length,batch_id);
  int ok=wire &&
      edr_storage_queue_enqueue(batch_id,wire,length+16u,0,1)==EDR_OK;
  free(wire); return ok;
}

static void poll_pmfe_followup_recovery(uint64_t *idle_ns, uint64_t now_ns) {
  EdrPmfeFollowupTask task;
  /* One bounded scan lease and one result handoff per preprocess turn. No
   * evidence-owner mutex is held while entering the PMFE or queue owners. */
  int taken = edr_local_evidence_cache_pmfe_take_task(&task);
  if (taken && edr_pmfe_submit_associated_scan(&task)<0)
    edr_local_evidence_cache_pmfe_note_submit_failure(&task);
  uint8_t *frame=NULL; size_t length=0;
  int recovery=edr_local_evidence_cache_pmfe_replay_result(&frame,&length);
  if (recovery==1) {
    char reason[96];
    if (edr_egress_frame_validate(frame,length,reason,sizeof(reason)) &&
        !pmfe_enqueue_result_frame(frame,length))
      fprintf(stderr,"[pmfe] durable result handoff failed; exact local wire retained\n");
  } else if (recovery==2) {
    char batch_id[128]; uint8_t *wire=pmfe_result_wire(frame,length,batch_id);
    if (wire && edr_storage_queue_batch_presence(batch_id,wire,length+16u)==0)
      (void)edr_local_evidence_cache_pmfe_queue_removed(frame,length);
    free(wire);
  }
  free(frame);
  *idle_ns = (taken || recovery) ? 0u : now_ns;
}

static void emit_behavior_record(const EdrBehaviorRecord *br) {
  if (!br) {
    return;
  }
  uint8_t *buf = (uint8_t *)malloc(EDR_EVENT_BATCH_CAP);
  if (!buf) {
    fprintf(stderr, "[preprocess] event encoding allocation failed event=%s\n", br->event_id);
    return;
  }
  size_t n = 0;
  const char *enc = getenv("EDR_BEHAVIOR_ENCODING");
  if (!enc || enc[0] == '\0' || strcmp(enc, "protobuf") == 0) {
#ifdef EDR_HAVE_NANOPB
    n = edr_behavior_record_encode_frame(br, NULL, buf, EDR_EVENT_BATCH_CAP);
#endif
  } else if (enc && strcmp(enc, "protobuf_c") == 0) {
    n = edr_behavior_record_encode_frame(br, NULL, buf, EDR_EVENT_BATCH_CAP);
  } else {
    n = edr_behavior_wire_encode(br, buf, EDR_EVENT_BATCH_CAP);
  }
  if (n > 0) {
    if (edr_local_evidence_cache_pmfe_result_pending(br)) {
      int bound=edr_local_evidence_cache_pmfe_bind_result(br,buf,n)==0;
      /* Even a binding fault retains the complete frame with the immutable
       * queue owner; the send guard holds it and cannot infer an ACK. */
      if (!pmfe_enqueue_result_frame(buf,n))
        fprintf(stderr,"[pmfe] result queue handoff failed; durable association recovery pending\n");
      else if (!bound)
        fprintf(stderr,"[pmfe] result association commit failed; complete queued wire held locally\n");
      free(buf); return;
    }
    char reason[96];
    if (!edr_egress_frame_validate(buf, n, reason, sizeof(reason))) {
      /* Detectors, generation-bound cache, AVE and local forensic consumers
       * ran above. Only actual source+alert frames enter the sending batch;
       * plain heuristic candidates stay with their existing local owner. */
      edr_p0_rule_observe_validation_stage(br, "telemetry_disposition", reason);
    } else if (edr_event_batch_push(buf, n) != 0) {
      fprintf(stderr, "[preprocess] batch admission failed event=%s; local evidence retained where eligible\n",
              br->event_id);
    }
  }
  if (!n) fprintf(stderr, "[preprocess] event encoding failed event=%s; no lossy fallback\n", br->event_id);
  free(buf);
}

#ifdef __linux__
static void emit_linux_observation(const EdrBehaviorRecord *source, const char *context) {
  /* Reserve a separate, bounded allowance for incoming session records. A
   * noisy connect source must not consume the authentication allowance. */
  static struct { uint64_t minute; unsigned sent; } allowance[2];
  const unsigned lane = source->type != EDR_EVENT_NET_CONNECT;
  uint64_t minute = edr_monotonic_ns() / UINT64_C(60000000000);
  if (edr_emit_rules_evaluate(source) == 0) return;
  if (allowance[lane].minute != minute) {
    allowance[lane].minute = minute;
    allowance[lane].sent = 0;
  }
  if (allowance[lane].sent >= 64u) {
    if (allowance[lane].sent == 64u) {
      allowance[lane].sent++;
      fprintf(stderr, "[preprocess] Linux %s observation rate exceeded (64/minute)\n",
              lane ? "SSH session" : "connect");
    }
    edr_p0_rule_observe_validation_stage(source, "telemetry_disposition", "linux_observation_rate_limited");
    return;
  }
  allowance[lane].sent++;
  EdrBehaviorRecord event = {0};
  event.type = source->type;
  event.pid = source->pid;
  event.priority = 1;
  event.event_time_ns = source->event_time_ns;
  snprintf(event.event_id, sizeof(event.event_id), "%s", source->event_id);
  snprintf(event.endpoint_id, sizeof(event.endpoint_id), "%s", source->endpoint_id);
  snprintf(event.tenant_id, sizeof(event.tenant_id), "%s", source->tenant_id);
  snprintf(event.detection_context, sizeof(event.detection_context), "%s", context);
  emit_behavior_record(&event);
}

static void emit_linux_connect_observation(const EdrBehaviorRecord *source,
                                            const EdrP0NetworkObservation *match) {
  const int ssh = source->net_dport == 22 &&
      (!strcmp(source->exe_path, "/usr/bin/ssh") || !strcmp(source->exe_path, "/bin/ssh"));
  const int in_progress = source->syscall_result == -115;
  if ((!ssh && !match->rule_id[0]) || !source->pid ||
      strcmp(source->syscall_sensor, "auditd") || strcmp(source->syscall_name, "connect") ||
      !source->syscall_result_known || source->source_truncated_fields[0] ||
      (!in_progress && (source->syscall_result != 0 || !source->syscall_success_known ||
                        !source->syscall_success))) return;
  char peer[INET6_ADDRSTRLEN];
  if (!edr_linux_observation_peer(source->net_dst, peer)) return;
  char context[EDR_LINUX_OBSERVATION_CAP];
  int n = snprintf(context, sizeof(context),
      "{\"schema\":\"" EDR_LINUX_OBSERVATION_SCHEMA "\",\"kind\":\"%s\","
      "\"sensor\":\"auditd\",\"peer\":\"%s\",\"port\":%u,\"outcome\":\"%s\","
      "\"signal\":\"%s\",\"bundle\":\"%s\",\"sha256\":\"%s\"}",
      ssh ? "ssh_connect" : "remote_port", peer, (unsigned)source->net_dport,
      in_progress ? "in_progress" : "completed", match->rule_id,
      match->rule_id[0] ? match->binding.rules_bundle_version : "",
      match->rule_id[0] ? match->binding.artifact_sha256 : "");
  if (n > 0 && (size_t)n < sizeof(context)) emit_linux_observation(source, context);
}
#endif

/* 节流的行为簇摘要 flush：最多每 ~30s 扫描一次已关闭窗口的聚合槽。 */
static void poll_summary_flush(void) {
  static uint64_t s_last_flush_mono_ns;
  uint64_t mono = edr_monotonic_ns();
  if (s_last_flush_mono_ns != 0u && mono - s_last_flush_mono_ns < 30000000000ULL) {
    return;
  }
  s_last_flush_mono_ns = mono;
  int64_t now_ns = (int64_t)time(NULL) * 1000000000LL;
  edr_local_evidence_cache_flush_summaries(now_ns, NULL);
}

static int p0_process_evidence_candidate(const EdrBehaviorRecord *br) {
#ifdef _WIN32
  if (!br || br->type != EDR_EVENT_PROCESS_CREATE) return 0;
  /* Keep optional hash/signature work on its existing interest surface.
   * Waiting for an incomplete command must not itself start a file scan. */
  int matched = edr_p0_rule_ir_br_matches_any(br);
  if (edr_validation_trace_enabled())
    edr_validation_trace_event(br, "p0_process_precheck", matched ? "matched" : "no_match");
  if (matched) return 1;
  return edr_p0_rule_ir_is_interesting_process_name(br->process_name) ||
         edr_p0_rule_ir_is_interesting_process_name(br->exe_path) ||
         edr_p0_rule_ir_is_interesting_process_name(br->image_path_canonical);
#else
  (void)br;
  return 0;
#endif
}

static int p0_process_create_candidate(const EdrBehaviorRecord *br) {
#ifdef _WIN32
  return edr_p0_rule_ir_process_create_command_pending(br) ||
         p0_process_evidence_candidate(br);
#else
  (void)br;
  return 0;
#endif
}

#ifdef _WIN32
static void apply_process_evidence_result(EdrBehaviorRecord *br, const EdrProcessEvidence *result) {
  EdrProcessEvidence evidence = *result;
  int identity_evaluable;
  const char *artifact_quality, *artifact_reason;
  char file_identity[EDR_WINDOWS_FILE_IDENTITY_V1_CAP * 2u];
  char hash_value[96], hash_quality[64], hash_reason[160], signature_status[64], signature_source[96];
  char signer[1024], thumbprint[192], revocation[64], signature_quality[64], signature_reason[160];
  int n;
  /* The worker owns one handle for this pathname snapshot, but that handle is
   * first opened after the ProcessCreate event.  Do not promote its hash into
   * the process image field: A may already be running while path P now names
   * B.  Keep the snapshot only in explicitly non-authoritative evidence. */
  identity_evaluable = edr_windows_file_identity_valid(evidence.file_identity);
  if (!evidence.file_identity[0]) {
    artifact_quality = "NOT_EVALUABLE";
    artifact_reason = "file_identity_unavailable";
  } else if (!identity_evaluable) {
    /* Retain an old XOR-shaped value only as telemetry. It cannot become
     * image/action authority or an evaluable artifact identity. */
    artifact_quality = "NOT_EVALUABLE";
    artifact_reason = "legacy_file_identity_non_authoritative";
  } else {
    artifact_quality = "non_authoritative";
    artifact_reason = "process_image_section_unavailable";
  }
  if (!evidence_json_escape(evidence.file_identity, file_identity, sizeof(file_identity)) ||
      !evidence_json_escape(evidence.sha256, hash_value, sizeof(hash_value)) ||
      !evidence_json_escape(evidence.hash_quality, hash_quality, sizeof(hash_quality)) ||
      !evidence_json_escape(evidence.hash_reason, hash_reason, sizeof(hash_reason)) ||
      !evidence_json_escape(evidence.signature_status, signature_status, sizeof(signature_status)) ||
      !evidence_json_escape(evidence.signature_source, signature_source, sizeof(signature_source)) ||
      !evidence_json_escape(evidence.signer, signer, sizeof(signer)) ||
      !evidence_json_escape(evidence.thumbprint, thumbprint, sizeof(thumbprint)) ||
      !evidence_json_escape(evidence.revocation, revocation, sizeof(revocation)) ||
      !evidence_json_escape(evidence.signature_quality, signature_quality, sizeof(signature_quality)) ||
      !evidence_json_escape(evidence.signature_reason, signature_reason, sizeof(signature_reason))) {
    snprintf(br->detection_context, sizeof(br->detection_context),
             "%s", "{\"evidence\":{\"omitted\":true,\"reason\":\"evidence_json_escape_overflow\"}}");
    return;
  }
  n = snprintf(br->detection_context, sizeof(br->detection_context),
               "{\"evidence\":{\"artifact\":{\"source\":\"post_event_path_snapshot\",\"quality\":\"%s\",\"reason\":\"%s\"},\"file_identity\":\"%s\",\"hash\":{\"value\":\"%s\",\"source\":\"background_file_hash\",\"quality\":\"%s\",\"reason\":\"%s\"},"
               "\"signature\":{\"status\":\"%s\",\"source\":\"%s\",\"signer\":\"%s\",\"thumbprint\":\"%s\",\"revocation\":\"%s\",\"quality\":\"%s\",\"reason\":\"%s\"}}}",
               artifact_quality, artifact_reason, file_identity, hash_value, hash_quality,
               hash_reason, signature_status,
               signature_source, signer, thumbprint, revocation, signature_quality, signature_reason);
  if (n < 0 || (size_t)n >= sizeof(br->detection_context)) {
    snprintf(br->detection_context, sizeof(br->detection_context),
             "%s", "{\"evidence\":{\"omitted\":true,\"reason\":\"evidence_json_capacity\"}}");
  }
}
#endif

static int apply_process_evidence(EdrBehaviorRecord *br, const EdrEventSlot *slot) {
#ifdef _WIN32
  EdrProcessEvidence evidence;
  if (!edr_behavior_has_process_actor(br)) return 1;
  if ((br->type == EDR_EVENT_PROCESS_CREATE && !p0_process_evidence_candidate(br)) ||
      (br->type != EDR_EVENT_PROCESS_CREATE && !edr_p0_rule_ir_br_matches_any(br))) return 1;
  uint64_t now = edr_monotonic_ns();
  int ready = edr_process_evidence_request(
      br->image_path_canonical[0] ? br->image_path_canonical : br->exe_path,
      br->process_start_key, now, &evidence);
  if (!ready && (strcmp(evidence.hash_reason, "queued") == 0 ||
                 strcmp(evidence.hash_reason, "identity_revalidation_pending") == 0)) {
    if (!atomic_load(&s_stop_preprocess) &&
        edr_process_evidence_pending_add(br, slot, &evidence, now)) return 0;
    const char *reason = atomic_load(&s_stop_preprocess)
        ? "shutdown_cancelled" : "preprocess_evidence_backpressure";
    snprintf(evidence.hash_reason, sizeof(evidence.hash_reason), "%s", reason);
    snprintf(evidence.signature_reason, sizeof(evidence.signature_reason), "%s", reason);
    fprintf(stderr, "[preprocess] optional evidence unavailable reason=%s event=%s\n", reason, br->event_id);
  }
  apply_process_evidence_result(br, &evidence);
#else
  (void)br; (void)slot;
#endif
  return 1;
}

/* Resource pressure may shed ordinary telemetry, but it is never authority to
 * discard a potential P0 input.  A drop is safe only after the active,
 * verified IR has evaluated the actual record and proved it matches no rule.
 * If the IR is unavailable, preserving the record is the fail-closed choice:
 * a legacy/process fallback or a later ruleset-not-evaluable disposition must
 * still be able to observe it. */
static int p0_resource_throttle_proven_miss(const EdrBehaviorRecord *br) {
  if (!br) {
    return 0;
  }
  edr_p0_rule_ir_lazy_init();
  edr_p0_rule_register_projection_authority();
  if (!edr_p0_rule_ir_is_ready()) {
    return 0;
  }
  /* A bounded command preview can miss a predicate in the retained tail.
   * This is an unknown result, never a proven miss for pressure shedding. */
  if (edr_behavior_source_field_truncated(br, "source.cmdline") ||
      edr_behavior_source_field_truncated(br, "source.cmdline_quality_unknown")) return 0;
  if (edr_p0_rule_ir_process_create_command_pending(br)) return 0;
  return edr_p0_rule_ir_br_matches_any(br) ? 0 : 1;
}

/* Collector evidence gates are an authority boundary, not ordinary telemetry:
 * once marked, they bypass rule matching, generic admission and enforcement.
 * The return value is intentionally ignored here because the common durable
 * source-only owner latches unhealthy/retry state on failure. */
static int p0_process_collector_evidence_gate(EdrBehaviorRecord *br) {
  int outcome;
  if (!br || !br->collector_evidence_gate[0]) return 0;
  outcome = edr_p0_rule_emit_collector_evidence_gate(br);
#ifdef _WIN32
  edr_collector_file_read_metadata_gate_delivery_result(br->event_id, outcome);
#else
  (void)outcome;
#endif
  return 1;
}

#ifdef _WIN32
static const char *p0_file_read_unavailable_reason(const EdrBehaviorRecord *br) {
  if (!br || br->type != EDR_EVENT_FILE_READ || br->collector_evidence_gate[0]) return NULL;
  if (!br->file_path[0]) {
    return EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
  }
  if (!br->image_path_canonical[0] || strcmp(br->image_path_resolution_status, "RESOLVED") != 0)
    return EDR_P0_FILE_READ_REASON_ACTOR_IMAGE_UNRESOLVED;
  if (!br->process_start_key) return EDR_P0_FILE_READ_REASON_START_KEY_MISSING;
  if (!br->process_creation_filetime_100ns ||
      (strcmp(br->process_generation_source, "etw_start_key_live_telemetry") != 0 &&
       strcmp(br->process_generation_source,
              "file_read_pid_event_time_live_telemetry") != 0 &&
       strcmp(br->process_generation_source,
              "file_read_process_tree_cache_generation") != 0)) {
    return p0_file_read_live_generation_reason(br->process_generation_source);
  }
  return NULL;
}

static int p0_file_read_evaluation_ready(void) {
  return edr_collector_file_read_p0_capability_healthy() &&
         edr_p0_rule_source_only_capability_healthy_for_event(EDR_EVENT_FILE_READ, NULL, 0u);
}

#endif

static void process_ready_record(EdrBehaviorRecord br, const EdrEventSlot *slot,
                                 const EdrCommandFacts *facts);
static void process_enriched_record(EdrBehaviorRecord br, const EdrEventSlot *slot);

static void process_one_record(EdrBehaviorRecord br, const EdrEventSlot *slot) {
  if (slot && slot->attack_surface_hint) {
    edr_attack_surface_etw_signal();
  }
#if defined(__linux__) && !defined(_WIN32)
  /* Windows 在 ETW 回调中调用；Linux 行为事件（含未来 audit/eBPF 注入）在此对齐 */
  if (slot && (slot->type == EDR_EVENT_PROCESS_CREATE || slot->type == EDR_EVENT_PROCESS_TERMINATE)) {
    edr_pmfe_on_process_lifecycle_hint();
  }
#endif
  apply_agent_ids_to_record(&br);
#ifdef __linux__
  if ((br.type == EDR_EVENT_AUTH_LOGIN || br.type == EDR_EVENT_AUTH_LOGOUT ||
       br.type == EDR_EVENT_AUTH_FAILED) && br.detection_context[0] &&
      !strcmp(br.syscall_sensor, "auditd")) {
    if (linux_observations_enabled()) emit_linux_observation(&br, br.detection_context);
    return;
  }
#endif
  (void)edr_local_evidence_cache_pmfe_apply_scope(&br);
  if (p0_process_collector_evidence_gate(&br)) {
    /* A collector capability assertion is intentionally source-only.  It may
     * not flow through matching, alert admission, correlation, or action. */
    return;
  }
  /* Token identity is bound to the same live ProcessStartKey/FILETIME handle,
   * not to a pathname artifact reopened after ProcessCreate. */
  uint32_t previous_ppid = br.ppid;
  uint8_t previous_parent_state = br.parent_pid_state;
  enrich_process_integrity_context(&br);
  edr_validation_trace_parent_change(&br, previous_ppid, previous_parent_state,
                                     "identity_enriched");
  edr_local_evidence_cache_observe_process(&br);
  if (!apply_process_evidence(&br, slot)) return;
  process_enriched_record(br, slot);
}

static int baseline_path_is_system_trusted(const char *path) {
  if (!path || !path[0]) {
    return 0;
  }
  char lower[256];
  size_t i = 0u;
  for (; i + 1u < sizeof(lower) && path[i]; ++i) {
    unsigned char c = (unsigned char)path[i];
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c + ('a' - 'A'));
    }
    lower[i] = (char)c;
  }
  lower[i] = '\0';
  return strstr(lower, "\\windows\\system32\\") != NULL ||
         strstr(lower, "\\windows\\syswow64\\") != NULL ||
         strstr(lower, "\\windows\\microsoft.net\\") != NULL ||
         strstr(lower, "\\windows\\uus\\") != NULL ||
         strstr(lower, "\\windows\\servicing\\") != NULL ||
         strstr(lower, "\\program files\\") != NULL ||
         strstr(lower, "\\program files (x86)\\") != NULL ||
         strncmp(lower, "/usr/bin/", 9u) == 0 ||
         strncmp(lower, "/usr/sbin/", 10u) == 0;
}

static int baseline_path_is_system_task_path(const char *path) {
  if (!path || !path[0]) return 0;
  char lower[256];
  size_t i = 0u;
  for (; i + 1u < sizeof(lower) && path[i]; ++i) {
    unsigned char c = (unsigned char)path[i];
    if (c >= 'A' && c <= 'Z') c = (unsigned char)(c + ('a' - 'A'));
    lower[i] = (char)c;
  }
  lower[i] = '\0';
  return strstr(lower, "\\microsoft\\windows\\") != NULL;
}

static int baseline_resolve_signer_trusted(const EdrBehaviorRecord *br,
                                           const char *actor_or_child_path,
                                           char *signer_out,
                                           size_t signer_cap,
                                           uint8_t *untrusted_reason_out) {
  if (signer_out && signer_cap > 0u) signer_out[0] = '\0';
  if (untrusted_reason_out) *untrusted_reason_out = EDR_BASELINE_UNTRUSTED_UNKNOWN;
  if (!br || br->cert_revoked_ancestor != 0u) {
    if (untrusted_reason_out) *untrusted_reason_out = EDR_BASELINE_UNTRUSTED_CERT_REVOKED;
    return 0;
  }
#ifdef _WIN32
  if (actor_or_child_path && actor_or_child_path[0] && br->process_start_key != 0u) {
    EdrProcessEvidence ev;
    memset(&ev, 0, sizeof(ev));
    if (edr_process_evidence_poll(actor_or_child_path, br->process_start_key, edr_monotonic_ns(), &ev) == 1) {
      if (signer_out && signer_cap > 0u && ev.signer[0]) {
        snprintf(signer_out, signer_cap, "%s", ev.signer);
      }
      if (strcmp(ev.revocation, "revoked") == 0) {
        if (untrusted_reason_out) *untrusted_reason_out = EDR_BASELINE_UNTRUSTED_CERT_REVOKED;
        return 0;
      }
      if (strcmp(ev.signature_status, "verified") == 0 ||
          strcmp(ev.signature_status, "valid") == 0 ||
          strcmp(ev.signature_status, "trusted") == 0 ||
          strcmp(ev.signature_status, "ok") == 0) {
        return 1;
      }
      if (strcmp(ev.signature_status, "unsigned") == 0 ||
          strcmp(ev.signature_status, "invalid") == 0) {
        if (untrusted_reason_out) *untrusted_reason_out = EDR_BASELINE_UNTRUSTED_EXPLICIT_UNSIGNED;
        return 0;
      }
      if (ev.signer[0] && edr_local_baseline_runtime_match_trusted_publisher(ev.signer)) {
        return 1;
      }
    }
  }
#endif
  if (edr_local_baseline_runtime_match_trusted_publisher(actor_or_child_path)) {
    if (signer_out && signer_cap > 0u) snprintf(signer_out, signer_cap, "%s", "Trusted Publisher");
    return 1;
  }
  if (baseline_path_is_system_trusted(actor_or_child_path)) {
    if (signer_out && signer_cap > 0u) snprintf(signer_out, signer_cap, "%s", "Microsoft Windows System");
    return 1;
  }
  if (br->type == EDR_EVENT_SCHEDULED_TASK_CREATE &&
      br->encoded_command_type[0] == '\0' &&
      baseline_path_is_system_task_path(br->scheduled_task_path)) {
    if (signer_out && signer_cap > 0u) snprintf(signer_out, signer_cap, "%s", "Windows Built-in Task");
    return 1;
  }
  if (untrusted_reason_out) {
    *untrusted_reason_out = (!actor_or_child_path || !actor_or_child_path[0])
                                ? EDR_BASELINE_UNTRUSTED_MISSING_PATH
                                : EDR_BASELINE_UNTRUSTED_PENDING_OR_PATH;
  }
  return 0;
}

static int baseline_ci_contains(const char *hay, const char *needle) {
  if (!hay || !hay[0] || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (size_t i = 0u; hay[i]; ++i) {
    size_t j = 0u;
    while (j < nlen && hay[i + j]) {
      unsigned char a = (unsigned char)hay[i + j];
      unsigned char b = (unsigned char)needle[j];
      if (a >= 'A' && a <= 'Z') a = (unsigned char)(a + ('a' - 'A'));
      if (b >= 'A' && b <= 'Z') b = (unsigned char)(b + ('a' - 'A'));
      if (a != b) break;
      ++j;
    }
    if (j == nlen) return 1;
  }
  return 0;
}

static int baseline_is_signed_installer_name(const char *name) {
  static const char *const kInstallers[] = {
      "msiexec.exe", "tiworker.exe", "trustedinstaller.exe",
      "wuauclt.exe", "usoclient.exe", "dism.exe",
  };
  if (!name || !name[0]) return 0;
  for (size_t i = 0u; i < sizeof(kInstallers) / sizeof(kInstallers[0]); ++i) {
    if (baseline_ci_contains(name, kInstallers[i])) return 1;
  }
  return 0;
}

static float baseline_immutable_hard_prior_score(const EdrBehaviorRecord *br, int signer_trusted) {
  if (!br) return 0.0f;
  if (br->type == EDR_EVENT_LOG_CLEARED ||
      br->type == EDR_EVENT_DEFENDER_ALERT ||
      br->type == EDR_EVENT_PROCESS_INJECT ||
      br->type == EDR_EVENT_THREAD_CREATE_REMOTE) {
    return 0.95f;
  }
  if (br->type == EDR_EVENT_FIREWALL_RULE_CHANGE &&
      (baseline_ci_contains(br->script_snippet, "source=eventlog_wfp_5447") ||
       baseline_ci_contains(br->script_snippet, "event_id=5447"))) {
    return 0.95f;
  }
  if (baseline_ci_contains(br->script_snippet, "script_ws_padding=1")) {
    return 0.95f;
  }
  if (!signer_trusted) {
    static const char *const kHighRiskTokens[] = {
        "lsass", "sekurlsa", "comsvcs.dll", "minidump", "ntds.dit",
        "amsiinitfailed", "amsiscanbuffer",
        "vssadmin delete shadows", "wbadmin delete catalog", "wevtutil cl",
    };
    for (size_t i = 0u; i < sizeof(kHighRiskTokens) / sizeof(kHighRiskTokens[0]); ++i) {
      if (baseline_ci_contains(br->cmdline, kHighRiskTokens[i]) ||
          baseline_ci_contains(br->script_snippet, kHighRiskTokens[i]) ||
          baseline_ci_contains(br->file_path, kHighRiskTokens[i])) {
        return 0.95f;
      }
    }
  }
  return 0.0f;
}

static void baseline_maybe_emit_active_alert(const EdrBehaviorRecord *br,
                                             const EdrBaselineObservation *obs,
                                             const EdrBaselineVerdict *verdict,
                                             const char *child_id) {
  /* Opt-in observational baseline alert (default off until multi-day FPR gate passes). */
  const char *env = getenv("EDR_LOCAL_BASELINE_ACTIVE_ALERT");
  if (!env || env[0] != '1') {
    return;
  }
  if (!br || !obs || !verdict || obs->signer_trusted ||
      verdict->total_score < 0.70f || verdict->markov_score < 0.45f || verdict->cms_score < 0.90f) {
    return;
  }
  EdrLocalBaselineRuntimeStats rt_st;
  if (edr_local_baseline_runtime_get_stats(&rt_st) != 0 || !rt_st.warmup_ready) {
    return;
  }
  /* Rate-limit active alerts per (parent, child) to at most 1 per 600s. */
  static uint64_t s_rl_keys[16];
  static int64_t s_rl_ts[16];
  static uint32_t s_rl_head = 0u;
  uint64_t pair_key = obs->parent_family_hash ^ (obs->child_family_hash * 0x9e3779b97f4a7c15ULL);
  int64_t now_sec = (int64_t)time(NULL);
  for (uint32_t i = 0u; i < 16u; ++i) {
    if (s_rl_keys[i] == pair_key && (now_sec - s_rl_ts[i]) < 600) {
      return;
    }
  }
  s_rl_keys[s_rl_head & 15u] = pair_key;
  s_rl_ts[s_rl_head & 15u] = now_sec;
  s_rl_head++;

  AVEBehaviorAlert a;
  memset(&a, 0, sizeof(a));
  a.pid = br->pid;
  a.ppid = br->ppid;
  snprintf(a.process_name, sizeof(a.process_name), "%s",
           br->process_name[0] ? br->process_name : "unknown");
  snprintf(a.process_path, sizeof(a.process_path), "%s", child_id ? child_id : "");
  a.anomaly_score = verdict->total_score;
  snprintf(a.triggered_tactics, sizeof(a.triggered_tactics),
           "local_baseline_anomaly(hst=%.2f,mkv=%.2f,cms=%.2f)",
           (double)verdict->hst_score, (double)verdict->markov_score, (double)verdict->cms_score);
  a.needs_l2_review = true;
  a.timestamp_ns = obs->event_ns;
  snprintf(a.cmdline, sizeof(a.cmdline), "%s", br->cmdline);
  edr_behavior_alert_emit_to_batch(&a);
}

static void edr_preprocess_feed_local_baseline(const EdrBehaviorRecord *br, int p0_emitted) {
  if (!br || br->collector_evidence_gate[0]) {
    return;
  }
  /* Feed representative normal host telemetry families into the independent
   * local_baseline sidecar (zero lock sharing with local_evidence_cache.db). */
  switch (br->type) {
  case EDR_EVENT_PROCESS_CREATE:
  case EDR_EVENT_DLL_LOAD:
  case EDR_EVENT_FILE_WRITE:
  case EDR_EVENT_NET_CONNECT:
  case EDR_EVENT_NET_DNS_QUERY:
  case EDR_EVENT_REG_CREATE_KEY:
  case EDR_EVENT_REG_SET_VALUE:
  case EDR_EVENT_SERVICE_CREATE:
  case EDR_EVENT_SCHEDULED_TASK_CREATE:
  case EDR_EVENT_PROCESS_INJECT:
  case EDR_EVENT_THREAD_CREATE_REMOTE:
  case EDR_EVENT_FIREWALL_RULE_CHANGE:
  case EDR_EVENT_LOG_CLEARED:
  case EDR_EVENT_DEFENDER_ALERT:
  case EDR_EVENT_SCRIPT_POWERSHELL:
    break;
  default:
    return;
  }

  EdrBaselineObservation obs;
  EdrBaselineVerdict verdict;
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = br->event_time_ns > 0 ? br->event_time_ns : (int64_t)time(NULL) * 1000000000LL;

  const char *child_id, *parent_id;
  baseline_map_entities(br, edr_process_create_is_lifecycle_authoritative(br),
                        &obs, &child_id, &parent_id);

  size_t cmd_len = strlen(br->cmdline);
  size_t non_alnum = 0u;
  size_t scan_len = cmd_len < 512u ? cmd_len : 512u;
  for (size_t i = 0u; i < scan_len; ++i) {
    unsigned char c = (unsigned char)br->cmdline[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
          (c >= '0' && c <= '9') || c == ' ')) {
      non_alnum++;
    }
  }
  obs.features[0] = (float)((unsigned)br->type < 80u ? (unsigned)br->type : 80u) / 80.0f;
  obs.features[1] = (float)(cmd_len < 1024u ? cmd_len : 1024u) / 1024.0f;
  obs.features[2] = scan_len > 0u ? (float)non_alnum / (float)scan_len : 0.0f;
  obs.features[3] = (float)(br->process_chain_depth < 16u ? br->process_chain_depth : 16u) / 16.0f;
  obs.features[4] = br->token_elevation ? 1.0f : 0.0f;
  obs.features[5] = br->session_id > 0u ? 1.0f : 0.0f;
  obs.features[6] = br->file_target_has_motw ? 1.0f : 0.0f;
  obs.features[7] = br->ransom_content_sampled
                        ? (br->ransom_content_entropy > 8.0f ? 1.0f : br->ransom_content_entropy / 8.0f)
                        : 0.0f;
  obs.features[8] = br->net_dport > 0u
                        ? (float)(br->net_dport < 65535u ? br->net_dport : 65535u) / 65535.0f
                        : 0.0f;
  obs.features[9] = br->encoded_command_type[0] ? 1.0f : 0.0f;
  obs.features[10] = br->powershell_script_block[0] ? 1.0f : 0.0f;
  obs.features[11] = br->reg_key_path[0] ? 1.0f : 0.0f;
  obs.features[12] = br->scheduled_task_path[0] ? 1.0f : 0.0f;
  obs.features[13] = br->wmi_filter[0] ? 1.0f : 0.0f;
  obs.features[14] = br->cert_revoked_ancestor ? 1.0f : 0.0f;
  obs.features[15] = br->dns_query[0]
                         ? (float)(strlen(br->dns_query) < 128u ? strlen(br->dns_query) : 128u) / 128.0f
                         : 0.0f;

  const char *signer_probe_path = child_id;
  if (br->type == EDR_EVENT_REG_CREATE_KEY || br->type == EDR_EVENT_REG_SET_VALUE ||
      br->type == EDR_EVENT_SERVICE_CREATE || br->type == EDR_EVENT_SCHEDULED_TASK_CREATE) {
    if (br->image_path_canonical[0]) signer_probe_path = br->image_path_canonical;
    else if (br->exe_path[0]) signer_probe_path = br->exe_path;
    else if (br->parent_path[0]) signer_probe_path = br->parent_path;
  }
  char actor_signer[64];
  uint8_t untrusted_reason = EDR_BASELINE_UNTRUSTED_UNKNOWN;
  obs.signer_trusted = (uint8_t)baseline_resolve_signer_trusted(
      br, signer_probe_path, actor_signer, sizeof(actor_signer), &untrusted_reason);
  obs.untrusted_reason = obs.signer_trusted ? EDR_BASELINE_UNTRUSTED_UNKNOWN : untrusted_reason;

  float hard = p0_emitted > 0 ? 0.90f : 0.0f;
  float imm = baseline_immutable_hard_prior_score(br, obs.signer_trusted);
  obs.hard_ioa_score = imm > hard ? imm : hard;
  /* Events without any resolved actor path (e.g. unenriched PowerShell 4104
   * script-block telemetry) cannot be trusted for learning, nor should they be
   * conflated with unsigned/revoked binaries to starve frozen recovery. */
  if (!obs.signer_trusted &&
      obs.untrusted_reason == EDR_BASELINE_UNTRUSTED_MISSING_PATH &&
      obs.hard_ioa_score == 0.0f &&
      p0_emitted <= 0) {
    return;
  }
  float heur = 0.03f;
  if (br->encoded_command_type[0]) heur += 0.30f;
  if (br->file_target_has_motw) heur += 0.25f;
  if (br->ransom_content_sampled && br->ransom_content_entropy >= 7.2f) heur += 0.25f;
  if (cmd_len >= 180u && obs.features[2] >= 0.22f) heur += obs.signer_trusted ? 0.15f : 0.20f;
  if (br->process_chain_depth >= 5u) heur += 0.15f;
  if (br->net_dport >= 10000u) heur += 0.15f;
  if (br->type == EDR_EVENT_DLL_LOAD && br->file_path[0] && !baseline_path_is_system_trusted(br->file_path)) {
    heur += 0.25f;
  }
  if (heur > 1.0f) heur = 1.0f;
  obs.static_heur_score = heur;
  const char *detail_text = NULL;
  if (br->scheduled_task_path[0]) detail_text = br->scheduled_task_path;
  else if (br->reg_key_path[0]) detail_text = br->reg_key_path;
  else if (br->file_path[0]) detail_text = br->file_path;
  else if (br->dns_query[0]) detail_text = br->dns_query;
  else if (br->net_dst[0]) detail_text = br->net_dst;
  else if (br->cmdline[0]) detail_text = br->cmdline;
  int64_t now_unix_ms = (int64_t)time(NULL) * 1000LL;
  if (br->type == EDR_EVENT_PROCESS_CREATE && obs.signer_trusted && obs.hard_ioa_score == 0.0f &&
      (baseline_is_signed_installer_name(br->process_name) ||
       (actor_signer[0] && edr_local_baseline_runtime_match_trusted_publisher(actor_signer)))) {
    edr_local_baseline_runtime_record_signed_change(
        now_unix_ms, br->process_name[0] ? br->process_name : actor_signer);
  }
  obs.maintenance_or_signed_update =
      (uint8_t)(edr_local_baseline_runtime_drift_authorized(now_unix_ms) ? 1u : 0u);
  uint8_t ref[EDR_SHA256_DIGEST_LEN];
  int bound = p0_emitted > 0 && baseline_alert_ref_digest(br, ref);
  if (edr_local_baseline_runtime_evaluate_detail_with_ref(
          &obs, (uint32_t)br->type, parent_id, child_id, detail_text, actor_signer,
          bound ? ref : NULL, &verdict) == 0) {
    if (!p0_emitted && verdict.request_collection) {
      edr_adaptive_collection_observe_baseline(br);
      edr_local_evidence_cache_elevate_generation(
          br->pid, br->process_start_key, br->process_creation_filetime_100ns, obs.event_ns);
      if (br->pid > 0u) {
        (void)edr_pmfe_submit_etw_scan_ex("local_baseline_gray_zone", br->pid, EDR_PMFE_BAND_P1, 0u);
      }
    }
    baseline_maybe_emit_active_alert(br, &obs, &verdict, child_id);
  }
}

/* Continue from the original captured actor, not a fresh PID/path lookup. */
static void process_enriched_record(EdrBehaviorRecord br, const EdrEventSlot *slot) {
  EdrCommandFacts command_facts = {0};
  int command_facts_resolved = 0;
  uint32_t previous_ppid = br.ppid;
  uint8_t previous_parent_state = br.parent_pid_state;
  edr_local_evidence_cache_enrich_behavior(&br);
  edr_behavior_enrich_file_activity(&br);
  edr_windows_event_policy_apply(&br);
  /* The history owner validates the exact generation for every event family. */
  edr_pid_history_pmfe_fill_record(&br);
  edr_validation_trace_parent_change(&br, previous_ppid, previous_parent_state, "enriched");
#ifdef _WIN32
  {
    const char *file_read_reason = p0_file_read_unavailable_reason(&br);
    if (file_read_reason) p0_mark_file_read_collector_evidence(&br, file_read_reason);
  }
#endif
  if (p0_process_collector_evidence_gate(&br)) {
    goto facts_cleanup;
  }
  {
    const char *not_evaluable_reason = p0_process_create_not_evaluable_reason(&br);
    edr_p0_rule_observe_validation_stage(
        &br, "process_evidence",
        not_evaluable_reason ? not_evaluable_reason : "complete");
    /* A rule whose complete predicate already matched the authenticated IR
     * does not become unevaluable merely because unrelated enrichment (for
     * example user, parent, or asynchronous artifact evidence) was lost when
     * a short-lived process exited.  Preserve the missing-field provenance on
     * the combined source+alert frame.  Records which only look interesting,
     * but do not yet satisfy a rule, still take the durable source-only gate.
     * Block/action authority remains independently fail-closed on an exact
     * generation and action-authoritative file identity. */
    if (not_evaluable_reason && p0_process_create_candidate(&br)) {
      int source_only = edr_p0_rule_process_create_hard_reject(&br);
      if (!source_only) {
        EdrP0RuleIrEvaluation evaluation;
        edr_local_evidence_cache_resolve_commands(
            &br, &command_facts.subject, &command_facts.parent);
        command_facts_resolved = 1;
        if (edr_validation_trace_enabled())
          edr_validation_trace_event(&br, "p0_full_evaluation", "evidence_gate");
        if (!edr_p0_rule_ir_evaluate_record(&br, &command_facts, &evaluation)) {
          /* Failure is not a predicate miss or evidence invalidity. Preserve
           * the source and report the first failure without evaluating again. */
          edr_local_evidence_cache_record_behavior(&br);
          (void)edr_p0_rule_emit_ruleset_evaluation_gate(
              &br, edr_p0_rule_ir_is_ready() ? "p0_ir_evaluation_unavailable"
                                           : "p0_ir_not_ready");
          goto facts_cleanup;
        }
        source_only = evaluation.match_count == 0u;
        edr_p0_rule_ir_evaluation_free(&evaluation);
      }
      if (source_only) {
        p0_mark_not_evaluable(&br, not_evaluable_reason);
        edr_local_evidence_cache_record_behavior(&br);
        /* Required Windows P0 evidence is absent: retain a source-only,
         * high-priority record through the one bounded retry handoff rather
         * than matching a partial record or silently dropping a SQLite fault. */
        (void)edr_p0_rule_emit_pre_evaluation_gate(&br, not_evaluable_reason);
        goto facts_cleanup;
      }
    }
  }
#ifdef _WIN32
  if (br.type == EDR_EVENT_FILE_READ && !p0_file_read_evaluation_ready()) {
    /* Own metadata/actor validation above is still mandatory. Matching is
     * side-effect-free: the P0 owner retains exact matches in its existing
     * durable queue while either collector or ACK authority is unavailable.
     * Never substitute a short RAM wait for restart-safe ownership. */
    if (!edr_p0_rule_ir_file_read_path_may_match(br.file_path, NULL)) {
      edr_local_evidence_cache_record_behavior(&br);
      goto facts_cleanup;
    }
    (void)edr_p0_rule_try_emit(&br);
    edr_local_evidence_cache_record_behavior(&br);
    goto facts_cleanup;
  }
#endif
  process_ready_record(br, slot, command_facts_resolved ? &command_facts : NULL);
facts_cleanup:
  free(command_facts.subject); free(command_facts.parent);
}

/* Records reach this path only with their original validated actor/path tuple. */
static void process_ready_record(EdrBehaviorRecord br, const EdrEventSlot *slot,
                                 const EdrCommandFacts *facts) {
  /* AGT-010: low-priority records can be shed only after all fields on which
   * P0 matching depends have been enriched and the active IR has proved a
   * miss.  Inotify intentionally uses priority=1; doing this before parent
   * or chain enrichment would silently erase valid file/process P0 inputs. */
  if (edr_resource_preprocess_throttle_active() && slot && slot->priority != 0u &&
      slot->attack_surface_hint == 0u && p0_resource_throttle_proven_miss(&br)) {
    edr_local_evidence_cache_record_behavior(&br);
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "resource_throttle_proven_miss");
    return;
  }
  /* P0 owns its hard-invalid, registry-attribution, and
   * policy guards. Evaluate before generic admission so a local-only source
   * can still be represented by one combined source+alert frame. */
  int p0_proven_miss = 0;
#ifdef __linux__
  const int linux_connect = br.type == EDR_EVENT_NET_CONNECT && linux_observations_enabled();
  EdrP0NetworkObservation observation;
  int p0_emitted;
  if (linux_connect)
    p0_emitted = edr_p0_rule_try_emit_network_observation(&br, facts, &p0_proven_miss, &observation);
  else p0_emitted = facts ? edr_p0_rule_try_emit_with_command_facts_status(
                               &br, facts, &p0_proven_miss)
                         : edr_p0_rule_try_emit_status(&br, &p0_proven_miss);
#else
  int p0_emitted = facts ? edr_p0_rule_try_emit_with_command_facts_status(
                               &br, facts, &p0_proven_miss)
                         : edr_p0_rule_try_emit_status(&br, &p0_proven_miss);
#endif
  edr_validation_trace_event(&br, "p0_evaluation", p0_emitted > 0 ? "emitted" :
      p0_proven_miss ? "proven_miss" : "not_proven_miss");
  edr_preprocess_feed_local_baseline(&br, p0_emitted);
  /* Even event families outside the scoring feature set can produce a P0.
   * Preserve the event-time cutoff without accepting a future clock. */
  if (p0_emitted > 0) {
    int64_t now = (int64_t)time(NULL) * 1000000000LL;
    edr_local_baseline_runtime_on_alert(br.event_time_ns > 0 && br.event_time_ns < now ? br.event_time_ns : now);
  }
  edr_correlation_evaluate(&br); /* 集成点 B：序列/合流关联（总开关默认关时为 no-op） */
  edr_net_fanout_on_event(&br);
  EdrDetectionDecision dd;
  edr_detection_decision_evaluate_after_p0(&br, &dd, p0_proven_miss);
  int pmfe_associated=edr_local_evidence_cache_pmfe_result_pending(&br);
  const int admit = edr_preprocess_admit_telemetry(&br, &dd);
  const int high_signal_net_ctx =
      !admit && !dd.drop && !dd.suppress &&
      strcmp(dd.selection_action, "local_only") == 0 &&
      edr_preprocess_high_signal_network_context_match(&br, &dd) &&
      edr_preprocess_should_emit(&br);
#ifdef __linux__
  if (linux_connect && !dd.drop && p0_emitted == 0)
    emit_linux_connect_observation(&br, &observation);
#endif
  if (!admit && !pmfe_associated && !high_signal_net_ctx) {
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition",
          dd.drop ? "decision_drop" : strcmp(dd.selection_action, "local_only") == 0
              ? "local_only" : "emit_filter_rejected");
    return;
  }
  edr_pmfe_on_preprocess_slot(slot, &br);
  /* P2 T9: keep local AVE and forensic consumers before the upload filter. */
  edr_ave_cross_engine_feed_from_record(&br);
  int local_forensics_dispatched = edr_command_dispatch_recommended_forensics(&br);
  edr_validation_trace_event(&br, "local_consumers", "dispatched");
  if (!edr_local_evidence_cache_is_candidate(&br) && !pmfe_associated &&
      !edr_behavior_linux_syscall_reportable(&br) && !high_signal_net_ctx &&
      !edr_preprocess_high_signal_network_context_match(&br, &dd)) {
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "not_retention_candidate");
    return;
  }
  if (!edr_preprocess_sampling_allow(&br) && !pmfe_associated) {
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "sampling_rejected");
    return;
  }
  if (p0_emitted > 0) {
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "p0_already_emitted");
    return;
  }
  if (!edr_preprocess_upload_admit(&br, &dd, p0_proven_miss,
                                   local_forensics_dispatched)) {
    edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "baseline_upload_suppressed");
    return;
  }
  edr_p0_rule_observe_validation_stage(&br, "telemetry_disposition", "ordinary_emit_requested");
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
  edr_preprocess_project_registry_pilot_egress(&br);
#endif
  emit_behavior_record(&br);
}

static void poll_pending_process_evidence(void) {
  if(edr_p0_rule_source_only_stop_group_failed()) return;
#ifdef _WIN32
  EdrBehaviorRecord record;
  EdrEventSlot slot;
  EdrProcessEvidence evidence;
  int has_slot;
  while (edr_process_evidence_pending_take(edr_monotonic_ns(),
      atomic_load(&s_stop_preprocess), &record, &slot, &has_slot, &evidence)) {
    apply_process_evidence_result(&record, &evidence);
    process_enriched_record(record, has_slot ? &slot : NULL);
    if(edr_p0_rule_source_only_stop_group_failed()) return;
  }
#endif
}

static void process_pending_process_creates(void) {
  if(edr_p0_rule_source_only_stop_group_failed()) return;
#ifdef _WIN32
  EdrBehaviorRecord ready;
  while (edr_process_coalescer_poll(edr_monotonic_ns(), &ready)) {
    /* Deadline represents one candidate generation; this is the sole
     * NOT_EVALUABLE path when Security 4688 never arrives. */
    process_one_record(ready, NULL);
    if(edr_p0_rule_source_only_stop_group_failed()) return;
  }
#endif
}

static void drain_stopping_process_creates(void) {
  if(edr_p0_rule_source_only_stop_group_failed()) return;
#ifdef _WIN32
  EdrBehaviorRecord ready;
  while (edr_process_coalescer_drain_stopping(&ready)) {
    process_one_record(ready, NULL);
    if(edr_p0_rule_source_only_stop_group_failed()) return;
  }
#endif
}

static void poll_p0_source_only_durable_retry(void) {
  if(edr_p0_rule_source_only_stop_group_failed()) return;
  EdrBehaviorRecord committed;
  /* Startup may see the queue before the authenticated IR becomes ready; run
   * the idempotent lifecycle recovery on each preprocess turn so it can emit
   * the required loss audit later without reopening a P0 action window. */
  (void)edr_p0_rule_source_only_recover_after_queue_open();
  /* The retry lane is bounded to eight records; draining all immediately
   * avoids a recovered SQLite queue unnecessarily holding FileRead P0 paused.
   * Each attempt still occurs outside collector/A4.4 locks. */
  while (edr_p0_rule_poll_source_only_durable_retry(&committed)) {
#ifdef _WIN32
    if (strcmp(committed.collector_evidence_gate,
               EDR_P0_FILE_READ_METADATA_GATE) == 0) {
      edr_collector_file_read_metadata_gate_delivery_result(committed.event_id, 1);
    }
#endif
  }
#ifdef _WIN32
  /* Staged FileKey-capacity records use the existing event bus and arrive
   * back here for the one SQLite durable write above. */
  edr_collector_file_read_metadata_gate_retry();
#endif
  /* A retry may have just committed the restart-loss audit (or the final
   * retained source assertion). Re-evaluate the latch only after that commit. */
  (void)edr_p0_rule_source_only_recover_after_queue_open();
  (void)edr_p0_rule_poll_deferred_match();
}

static void process_slot_contents(const EdrEventSlot *slot) {
  EdrBehaviorRecord br;
  edr_behavior_from_slot(slot, &br);
#ifdef __linux__
  if (br.linux_audit_fork_creator[0]) {
    /* The original observation already traversed the ordinary pipeline.
     * Follow up only the signed creator-aware rule using the same event ID. */
    apply_agent_ids_to_record(&br);
    (void)edr_p0_rule_try_emit(&br);
    return;
  }
#endif
  edr_validation_trace_event(&br, "normalized", "decoded");
  if (br.collector_evidence_gate[0]) {
    process_one_record(br, slot);
    return;
  }
#ifdef _WIN32
  if (br.type == EDR_EVENT_PROCESS_CREATE) {
    EdrBehaviorRecord ready;
    if (!br.is_security_4688) {
      /* Revision one identifies the initial kernel observation, including
       * partial evidence. A later 4688 join increments it independently. */
      if (br.evidence_revision == 0u) br.evidence_revision = 1u;
      (void)p0_bind_process_generation(&br);
      edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
      /* Capture the target token while the newly-created process is most
       * likely still alive.  Waiting for the bounded 4688 correlation window
       * made short-lived processes lose user identity even when their target
       * generation was valid.  The later enrichment call is idempotent. */
      if (br.process_start_key != 0u &&
          br.process_creation_filetime_100ns != 0u) {
        (void)enrich_process_token_identity(&br);
      }
      /* Publish already verified lightweight context before the correlation
       * wait. File/network events need not wait for this process's alert. */
      apply_agent_ids_to_record(&br);
      uint32_t previous_ppid = br.ppid;
      uint8_t previous_parent_state = br.parent_pid_state;
      enrich_process_integrity_context(&br);
      edr_validation_trace_parent_change(&br, previous_ppid, previous_parent_state,
                                         "identity_enriched");
      edr_local_evidence_cache_observe_process(&br);
    }
    int evidence_candidate = p0_process_evidence_candidate(&br);
    int candidate = evidence_candidate ||
        edr_p0_rule_ir_process_create_command_pending(&br);
    /* Start bounded evidence work before waiting for an out-of-order 4688. */
    if (evidence_candidate && !br.is_security_4688) {
      EdrProcessEvidence ignored;
      (void)edr_process_evidence_request(br.image_path_canonical[0] ? br.image_path_canonical : br.exe_path,
                                         br.process_start_key,
                                         edr_monotonic_ns(), &ignored);
    }
    switch (edr_process_coalescer_submit(&br, candidate, edr_monotonic_ns(), &ready)) {
      case EDR_PROCESS_COALESCE_HOLD: return;
      case EDR_PROCESS_COALESCE_READY: process_one_record(ready, slot); return;
      default: break;
    }
  } else if (br.type == EDR_EVENT_NET_CONNECT || br.type == EDR_EVENT_NET_LISTEN) {
    /* Use the decoded actor PID and the original event time, never the
     * Kernel-Network callback/logger identity. Failure preserves the source
     * observation but cannot authorize cross-process context borrowing. */
    if (!p0_bind_process_generation(&br)) {
      edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
      /* Keep a network rule's independent endpoint facts; don't add a new
       * suppression gate merely because process attribution failed. Make
       * the missing context explicit, and prohibit stale tuple enrichment. */
      br.process_start_key = 0u;
      br.process_creation_filetime_100ns = 0u;
      snprintf(br.source_completeness, sizeof(br.source_completeness), "%s", "NOT_EVALUABLE");
      edr_p0_rule_observe_validation_stage(&br, "network_actor", br.process_generation_source);
    } else {
      edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
    }
  } else if (br.type == EDR_EVENT_FILE_READ) {
    /* Use the authenticated path projection before opening the actor: an
     * exited reader of a proven unrelated file must not create a P0 source
     * failure or pause the family. Unknown paths/unavailable IR stay in the
     * existing fail-closed path; collector assertions were handled above. */
    if (br.file_path[0] &&
        !edr_p0_rule_ir_file_read_path_may_match(br.file_path, NULL)) {
      /* Detection interest is not a retention-identity requirement. Reuse
       * an already captured historical actor when available, without a live
       * query or a new P0 gate for an unrelated/expired reader. */
      uint32_t previous_ppid = br.ppid;
      uint8_t previous_parent_state = br.parent_pid_state;
      (void)p0_bind_file_read_cached_generation(
          &br, br.process_start_key, br.process_creation_filetime_100ns);
      edr_validation_trace_parent_change(&br, previous_ppid, previous_parent_state, "enriched");
      apply_agent_ids_to_record(&br);
      edr_p0_rule_observe_validation_stage(&br, "file_read_interest", "verified_path_miss");
      edr_local_evidence_cache_record_behavior(&br);
      return;
    }
    /* File reads are tied to the actor only after a live StartKey/creation
     * tuple agrees with an available ETW StartKey, the event timestamp proves
     * that the queried live PID generation already existed, or the same event
     * time selects an exact retained StartKey/FILETIME generation. */
    (void)p0_bind_process_generation(&br);
    edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
  } else if (br.kernel_file_activity) {
    const char *actor_stage = br.kernel_file_write ? "file_write_actor" : "file_activity_actor";
    if (!p0_bind_process_generation(&br)) {
      edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
      /* Preserve the real writer PID/path and failure reason locally, but
       * never evaluate or act using a different occupant of that PID. */
      snprintf(br.source_completeness, sizeof(br.source_completeness), "%s", "NOT_EVALUABLE");
      static uint64_t actor_unavailable;
      uint64_t count = ++actor_unavailable;
      if (count <= 3u || (count & (count - 1u)) == 0u) {
        fprintf(stderr, "[preprocess] file actor unavailable pid=%u type=%u count=%llu reason=%s\n",
                br.pid, (unsigned)br.type, (unsigned long long)count, br.process_generation_source);
      }
      apply_agent_ids_to_record(&br);
      edr_p0_rule_observe_validation_stage(&br, actor_stage, br.process_generation_source);
      edr_local_evidence_cache_record_behavior(&br);
      return;
    }
    edr_validation_trace_event(&br, "actor_binding", br.process_generation_source);
    edr_behavior_format_time_ns((int64_t)filetime_100ns_to_unix_ns(br.process_creation_filetime_100ns),
                         br.process_creation_time, sizeof(br.process_creation_time));
    (void)enrich_process_token_identity(&br);
    edr_p0_rule_observe_validation_stage(&br, actor_stage, "complete");
  }
#endif
  process_one_record(br, slot);
}

static void process_one_slot(const EdrEventSlot *slot) {
  process_slot_contents(slot);
  if (slot->type == EDR_EVENT_SCRIPT_POWERSHELL)
    edr_behavior_release_ps4104(slot->ps4104_single.original_ticket);
}

#ifdef _WIN32
static DWORD WINAPI preprocess_main(void *arg) {
#else
static void *preprocess_main(void *arg) {
#endif
  uint64_t pmfe_idle_ns = 0u;
  (void)arg;
  for (;;) {
    if(atomic_load(&s_stop_preprocess)) {
      /* The busy try_pop/continue path is also the shutdown drain. Do not
       * defer ownership on healthy-IR evaluation or change action semantics. */
      if(edr_p0_rule_ir_is_ready()) {
        if(!edr_p0_rule_source_only_flush_stop_group()) goto source_unconfirmed;
        edr_p0_rule_source_only_set_stop_group(0);
      } else edr_p0_rule_source_only_set_stop_group(1);
    }
    edr_health_beat(EDR_HEALTH_PREPROCESS);
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_PENDING_EVIDENCE, memory_order_relaxed);
    poll_pending_process_evidence();
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_PRE_DEQUEUE, memory_order_relaxed);
    uint64_t now_ns = edr_monotonic_ns();
    if (pmfe_recovery_due(pmfe_idle_ns, now_ns, atomic_load(&s_stop_preprocess)))
      poll_pmfe_followup_recovery(&pmfe_idle_ns, now_ns);
    if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
    /* Expire old process generations before taking the arriving bus owner.
     * If expiry cannot commit, that next slot must remain on the bus. */
    process_pending_process_creates();
    if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
    EdrEventSlot slot;
    if (edr_event_bus_try_pop(s_bus, &slot)) {
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_SLOT, memory_order_relaxed);
      process_one_slot(&slot);
      if (pmfe_recovery_input(slot.type)) pmfe_idle_ns = 0u;
      atomic_fetch_add_explicit(&s_worker_completed_slots, 1u, memory_order_release);
      if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_PENDING_CREATE, memory_order_relaxed);
      process_pending_process_creates();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_P0_RETRY, memory_order_relaxed);
      poll_p0_source_only_durable_retry();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_BATCH, memory_order_relaxed);
      edr_event_batch_poll_timeout();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CACHE, memory_order_relaxed);
      edr_local_evidence_cache_poll_maintenance();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CORRELATION, memory_order_relaxed);
      edr_correlation_poll_maintenance(0); /* 内部节流；同预处理线程，满足契约 */
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_SUMMARY, memory_order_relaxed);
      poll_summary_flush();
      if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
      atomic_fetch_add_explicit(&s_worker_completed_loops, 1u, memory_order_relaxed);
      continue;
    }
    /* A partial tail has no next slot that could fill its group. */
    if(atomic_load(&s_stop_preprocess) &&
        !edr_p0_rule_source_only_flush_stop_group()) goto source_unconfirmed;
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_BATCH, memory_order_relaxed);
    edr_event_batch_poll_timeout();
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_PENDING_CREATE, memory_order_relaxed);
    process_pending_process_creates();
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_P0_RETRY, memory_order_relaxed);
    poll_p0_source_only_durable_retry();
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CACHE, memory_order_relaxed);
    edr_local_evidence_cache_poll_maintenance();
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
    if (!atomic_load(&s_stop_preprocess)) edr_local_evidence_cache_poll_file_write_history_pilot();
#endif
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
    if (!atomic_load(&s_stop_preprocess)) edr_local_evidence_cache_poll_registry_content_pilot();
#endif
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CORRELATION, memory_order_relaxed);
    edr_correlation_poll_maintenance(0); /* 空闲期兜底排空注入 + 定期清扫 */
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_SUMMARY, memory_order_relaxed);
    poll_summary_flush();
    atomic_fetch_add_explicit(&s_worker_completed_loops, 1u, memory_order_relaxed);
#ifdef _WIN32
    if (s_stop_preprocess) {
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_STOP_DRAIN, memory_order_relaxed);
      for (;;) {
        process_pending_process_creates();
        if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
        if(!edr_event_bus_try_pop(s_bus,&slot)) break;
        process_one_slot(&slot);
        atomic_fetch_add_explicit(&s_worker_completed_slots, 1u, memory_order_relaxed);
        if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
      }
      if(!edr_p0_rule_source_only_flush_stop_group()) goto source_unconfirmed;
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_P0_RETRY, memory_order_relaxed);
      poll_p0_source_only_durable_retry();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CACHE, memory_order_relaxed);
      edr_local_evidence_cache_poll_maintenance();
      break;
    }
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_EVENT_WAIT, memory_order_relaxed);
    (void)edr_event_bus_wait(s_bus, 25u);
#else
    if (s_stop_preprocess) {
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_STOP_DRAIN, memory_order_relaxed);
      for (;;) {
        process_pending_process_creates();
        if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
        if(!edr_event_bus_try_pop(s_bus,&slot)) break;
        process_one_slot(&slot);
        atomic_fetch_add_explicit(&s_worker_completed_slots, 1u, memory_order_relaxed);
        if(edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
      }
      if(!edr_p0_rule_source_only_flush_stop_group()) goto source_unconfirmed;
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_P0_RETRY, memory_order_relaxed);
      poll_p0_source_only_durable_retry();
      atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_CACHE, memory_order_relaxed);
      edr_local_evidence_cache_poll_maintenance();
      break;
    }
    atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_EVENT_WAIT, memory_order_relaxed);
    (void)edr_event_bus_wait(s_bus, 10u);
#endif
  }
  /* Stop may have arrived after this iteration's first completion poll. */
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_STOP_DRAIN, memory_order_relaxed);
  drain_stopping_process_creates();
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_PENDING_EVIDENCE, memory_order_relaxed);
  poll_pending_process_evidence();
  if(!edr_p0_rule_source_only_flush_stop_group()) goto source_unconfirmed;
  edr_p0_rule_source_only_set_stop_group(0);
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_P0_RETRY, memory_order_relaxed);
  poll_p0_source_only_durable_retry();
#ifdef __linux__
  edr_p0_rule_source_only_drain_before_exit();
#endif
  EdrP0EmitMetrics source_state={0};
  edr_p0_rule_get_emit_metrics(&source_state);
  if(source_state.source_only_retry_pending || edr_event_bus_used_approx(s_bus) ||
      edr_p0_rule_source_only_stop_group_failed()) goto source_unconfirmed;
#ifdef _WIN32
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_WORKER_EXIT, memory_order_relaxed);
  atomic_store(&s_preprocess_exited, 1);
  return 0;
#else
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_WORKER_EXIT, memory_order_relaxed);
  atomic_store(&s_preprocess_exited, 1);
  return NULL;
#endif
source_unconfirmed:
  atomic_store(&s_stop_source_unconfirmed,1);
  {
    EdrP0EmitMetrics failed_state={0};
    edr_p0_rule_get_emit_metrics(&failed_state);
    fprintf(stderr,"[preprocess] shutdown failed: local source commit unconfirmed; retaining worker dependencies; reason=%s pending=%llu failed=%llu exhausted=%llu loss=%d stop_group_failed=%d bus_used=%llu\n",
        failed_state.source_only_terminal_reason,
        (unsigned long long)failed_state.source_only_retry_pending,
        (unsigned long long)failed_state.source_only_backpressure_failed,
        (unsigned long long)failed_state.source_only_retry_capacity_exhausted,
        failed_state.source_only_loss_detected,
        edr_p0_rule_source_only_stop_group_failed(),
        (unsigned long long)edr_event_bus_used_approx(s_bus));
#ifdef __linux__
    if (failed_state.source_only_retry_pending) {
      /* Preserve the failed shutdown above. A final bounded pass can still
       * save frozen originals after a transient group or commit failure. */
      edr_p0_rule_source_only_set_stop_group(0);
      struct timespec delay = {0, 250000000L};
      nanosleep(&delay, NULL);
      edr_p0_rule_source_only_drain_before_exit();
      EdrP0EmitMetrics final_state={0};
      edr_p0_rule_get_emit_metrics(&final_state);
      fprintf(stderr,"[preprocess] shutdown evidence retry: pending=%llu committed=%llu\n",
          (unsigned long long)final_state.source_only_retry_pending,
          (unsigned long long)(final_state.source_only_retry_committed-failed_state.source_only_retry_committed));
    }
#endif
  }
  atomic_store_explicit(&s_worker_phase,PREPROCESS_PHASE_WORKER_EXIT,memory_order_relaxed);
  atomic_store(&s_preprocess_exited,1);
#ifdef _WIN32
  return 1;
#else
  return NULL;
#endif
}

static void emit_generation_flood_alert(
    const char *subject_type, const char *owner, const char *metric_key,
    uint64_t metric_val, uint64_t dropped_count, const char *tactics, float score,
    uint32_t pid, uint64_t start_key_u64, uint64_t birth_u64, int64_t timestamp_ns,
    const char *source_event_id, const char *process_name, const char *process_path) {
  if (!subject_type || !owner || !metric_key || !tactics || !pid || timestamp_ns <= 0 ||
      !start_key_u64 || !birth_u64 || !source_event_id || !source_event_id[0] ||
      !metric_val || !dropped_count) {
    return;
  }
  AVEBehaviorAlert a;
  memset(&a, 0, sizeof(a));
  a.pid = pid;
  snprintf(a.process_name, sizeof(a.process_name), "%s",
           (process_name && process_name[0]) ? process_name : "unknown");
  snprintf(a.process_path, sizeof(a.process_path), "%s", process_path ? process_path : "");
  const int is_telemetry_flood = (strcmp(subject_type, "telemetry_flood") == 0);
  a.anomaly_score = score;
  a.skip_ai_analysis = is_telemetry_flood ? true : false;
  a.needs_l2_review = is_telemetry_flood ? false : true;
  a.timestamp_ns = timestamp_ns;
  snprintf(a.triggered_tactics, sizeof(a.triggered_tactics), "%s", tactics);

  char timestamp[32], start_key[32], birth[32];
  snprintf(timestamp, sizeof(timestamp), "%lld", (long long)timestamp_ns);
  snprintf(start_key, sizeof(start_key), "%llu", (unsigned long long)start_key_u64);
  snprintf(birth, sizeof(birth), "%llu", (unsigned long long)birth_u64);

  cJSON *subject = cJSON_CreateObject();
  cJSON *basis = subject ? cJSON_AddObjectToObject(subject, "evaluation_basis") : NULL;
  int basis_ready = basis &&
      cJSON_AddStringToObject(subject, "subject_type", subject_type) &&
      cJSON_AddStringToObject(basis, "schema", "agent_detection_basis_v1") &&
      cJSON_AddStringToObject(basis, "owner", owner) &&
      cJSON_AddBoolToObject(basis, "tactic_probs_computed", 0) &&
      cJSON_AddBoolToObject(basis, "predicate_matched", 1) &&
      cJSON_AddNumberToObject(basis, "pid", a.pid) &&
      cJSON_AddStringToObject(basis, "timestamp_ns", timestamp) &&
      cJSON_AddNumberToObject(basis, metric_key, (double)metric_val) &&
      cJSON_AddNumberToObject(basis, "dropped_count", (double)dropped_count) &&
      cJSON_AddStringToObject(basis, "process_start_key", start_key) &&
      cJSON_AddStringToObject(basis, "process_creation_filetime_100ns", birth) &&
      cJSON_AddStringToObject(basis, "source_event_id", source_event_id) &&
      cJSON_PrintPreallocated(subject, a.user_subject_json, (int)sizeof(a.user_subject_json), 0);
  cJSON_Delete(subject);
  if (!basis_ready) {
    fprintf(stderr, "[%s] alert serialization failed pid=%u source_event=%s\n",
            subject_type, pid, source_event_id);
    return;
  }
  edr_behavior_alert_emit_to_batch(&a);
  fprintf(stderr, "[%s] threshold exceeded pid=%u %s=%llu source_event=%s\n",
          subject_type, pid, metric_key, (unsigned long long)metric_val, source_event_id);
}

static void on_p0_script_flood(const EdrP0ScriptFloodAlert *flood, void *user) {
  (void)user;
  if (!flood) return;
  emit_generation_flood_alert(
      "p0_script_flood", "p0_script_budget_guard", "budget_bytes",
      flood->budget_bytes, flood->dropped_count, "TA0112,T1059.001", 0.85f,
      flood->pid, flood->process_start_key, flood->process_creation_filetime_100ns,
      flood->timestamp_ns, flood->source_event_id, flood->process_name, flood->process_path);
}

static void on_process_telemetry_flood(const EdrTelemetryFloodAlert *flood, void *user) {
  (void)user;
  if (!flood) return;
  /* Cap telemetry_flood alert noise to at most 1 alert per (pid, generation) per 300s;
   * local_evidence_cache coverage_gaps still records every dropped event. */
  static atomic_flag s_tf_lock = ATOMIC_FLAG_INIT;
  static uint64_t s_tf_keys[32];
  static int64_t s_tf_ts[32];
  static uint32_t s_tf_head = 0u;
  uint64_t gen_key = ((uint64_t)flood->pid * 0x9e3779b97f4a7c15ULL) ^ flood->process_start_key;
  int64_t now_sec = flood->timestamp_ns > 0 ? (flood->timestamp_ns / 1000000000LL) : (int64_t)time(NULL);
  int suppress = 0;
  while (atomic_flag_test_and_set_explicit(&s_tf_lock, memory_order_acquire)) {}
  for (uint32_t i = 0u; i < 32u; ++i) {
    if (s_tf_keys[i] == gen_key && gen_key != 0u && now_sec >= s_tf_ts[i] && (now_sec - s_tf_ts[i]) < 300) {
      suppress = 1;
      break;
    }
  }
  if (!suppress && gen_key != 0u) {
    s_tf_keys[s_tf_head & 31u] = gen_key;
    s_tf_ts[s_tf_head & 31u] = now_sec;
    s_tf_head++;
  }
  atomic_flag_clear_explicit(&s_tf_lock, memory_order_release);
  if (suppress) return;

  emit_generation_flood_alert(
      "telemetry_flood", "process_flood_limiter", "threshold_per_min",
      flood->threshold_per_min, flood->dropped_count, "TELEMETRY_FLOOD", 0.35f,
      flood->pid, flood->process_start_key, flood->process_creation_filetime_100ns,
      flood->timestamp_ns, flood->source_event_id, flood->process_name, flood->process_path);
}

static int match_conditional_suppression_for_cache(const EdrBehaviorRecord *r) {
  return edr_detection_decision_matches_conditional_suppression(r, NULL, 0u, NULL);
}

EdrError edr_preprocess_start(EdrEventBus *bus, const EdrConfig *cfg) {
  EdrConfig defaults;
  if (!bus) {
    return EDR_ERR_INVALID_ARG;
  }
  if (s_preprocess_active) {
    return atomic_load(&s_stop_preprocess) ? EDR_ERR_INTERNAL : EDR_OK;
  }
  if (!cfg) {
    edr_config_apply_defaults(&defaults);
    cfg = &defaults;
  }
  {
    size_t max_bytes = (size_t)cfg->upload.batch_max_size_mb * 1024u * 1024u;
    if (max_bytes == 0) {
      max_bytes = EDR_EVENT_BATCH_CAP;
    }
    EdrError be = edr_event_batch_init(max_bytes, cfg->upload.batch_max_events,
                                       cfg->upload.batch_timeout_s);
    if (be != EDR_OK) {
      return be;
    }
  }
  edr_dedup_configure(cfg->preprocessing.dedup_window_s,
                      cfg->preprocessing.high_freq_threshold);
  edr_emit_rules_configure(cfg);
  sync_sampling_from_cfg(cfg);
  log_p0_runtime_state();
  edr_dedup_init();
  edr_pt_cache_init();
  (void)edr_pt_cache_warmup();
  edr_process_coalescer_reset();
  if (!edr_process_evidence_worker_start()) {
    edr_pt_cache_shutdown();
    edr_event_batch_shutdown();
    return EDR_ERR_INTERNAL;
  }
  sync_agent_ids_from_cfg(cfg);
  edr_local_evidence_cache_set_script_flood_callback(on_p0_script_flood, NULL);
  edr_local_evidence_cache_set_process_flood_callback(on_process_telemetry_flood, NULL);
  edr_local_evidence_cache_set_conditional_suppression_matcher(
      match_conditional_suppression_for_cache);
  s_bus = bus;
  s_preprocess_joined = 0;
  atomic_store_explicit(&s_worker_phase, PREPROCESS_PHASE_NOT_STARTED, memory_order_relaxed);
  atomic_store_explicit(&s_worker_completed_loops, 0u, memory_order_relaxed);
  atomic_store_explicit(&s_worker_completed_slots, 0u, memory_order_relaxed);
  atomic_store(&s_preprocess_exited, 0);
  atomic_store(&s_stop_source_unconfirmed, 0);
#ifdef _WIN32
  s_stop_preprocess = 0;
  s_thread = CreateThread(NULL, 0, preprocess_main, NULL, 0, NULL);
  if (!s_thread) {
    s_bus = NULL;
    edr_process_evidence_worker_stop();
    edr_event_batch_shutdown();
    return EDR_ERR_INTERNAL;
  }
#else
  s_stop_preprocess = 0;
  if (pthread_create(&s_thread, NULL, preprocess_main, NULL) != 0) {
    s_bus = NULL;
    edr_process_evidence_worker_stop();
    edr_event_batch_shutdown();
    return EDR_ERR_INTERNAL;
  }
#endif
#ifdef _WIN32
  AcquireSRWLockExclusive(&s_progress_lock);
  ++s_progress_run;
  s_progress_bus = bus;
  ReleaseSRWLockExclusive(&s_progress_lock);
#endif
  s_preprocess_active = 1;
  return EDR_OK;
}

void edr_preprocess_apply_config(const EdrConfig *cfg) {
  if (!s_preprocess_active || !cfg) {
    return;
  }
  edr_dedup_configure(cfg->preprocessing.dedup_window_s, cfg->preprocessing.high_freq_threshold);
  edr_emit_rules_configure(cfg);
  sync_sampling_from_cfg(cfg);
  sync_agent_ids_from_cfg(cfg);
}

void edr_preprocess_copy_agent_ids(char *endpoint_id, size_t endpoint_cap, char *tenant_id, size_t tenant_cap) {
  if (endpoint_id && endpoint_cap > 0) {
    snprintf(endpoint_id, endpoint_cap, "%s", s_cfg_endpoint_id);
  }
  if (tenant_id && tenant_cap > 0) {
    snprintf(tenant_id, tenant_cap, "%s", s_cfg_tenant_id);
  }
}

int edr_preprocess_stop(void) {
  if (!s_preprocess_active) {
    return 1;
  }
  edr_local_evidence_cache_set_script_flood_callback(NULL, NULL);
  edr_local_evidence_cache_set_process_flood_callback(NULL, NULL);
  edr_local_evidence_cache_set_conditional_suppression_matcher(NULL);
#ifdef _WIN32
  AcquireSRWLockExclusive(&s_progress_lock);
  s_progress_bus = NULL;
  ReleaseSRWLockExclusive(&s_progress_lock);
  const unsigned phase_before = atomic_load_explicit(&s_worker_phase, memory_order_relaxed);
  const uint64_t loops_before = atomic_load_explicit(&s_worker_completed_loops, memory_order_relaxed);
  const uint64_t slots_before = atomic_load_explicit(&s_worker_completed_slots, memory_order_relaxed);
  EdrEventBusSnapshot bus_before = {0};
  const int bus_before_known = edr_event_bus_try_snapshot(s_bus, &bus_before);
  const int pmfe_running_before = edr_pmfe_is_running();
  unsigned long pmfe_submitted_before, pmfe_completed_before, pmfe_dropped_before;
  EdrPmfeRuntimeStats pmfe_before;
  edr_pmfe_get_stats(&pmfe_submitted_before, &pmfe_completed_before, &pmfe_dropped_before);
  edr_pmfe_get_runtime_stats(&pmfe_before);

#endif
  atomic_store(&s_stop_preprocess, 1);
  edr_event_bus_wake(s_bus);
  if (!s_preprocess_joined) {
#ifdef _WIN32
    const DWORD wait_result = WaitForSingleObject(s_thread, 60000);
    if (wait_result != WAIT_OBJECT_0) {
      const DWORD wait_error = wait_result == WAIT_FAILED ? GetLastError() : 0u;
      EdrEventBusSnapshot bus_after = {0};
      const int bus_after_known = edr_event_bus_try_snapshot(s_bus, &bus_after);
      const int pmfe_running_after = edr_pmfe_is_running();
      unsigned long pmfe_submitted_after, pmfe_completed_after, pmfe_dropped_after;
      EdrPmfeRuntimeStats pmfe_after;
      edr_pmfe_get_stats(&pmfe_submitted_after, &pmfe_completed_after, &pmfe_dropped_after);
      edr_pmfe_get_runtime_stats(&pmfe_after);

      fprintf(stderr, "[preprocess] shutdown timed out; retaining worker dependencies\n");
      /* Independent atomic reads, not an atomic all-stack snapshot. */
      fprintf(stderr, "[preprocess] worker join diagnostic wait_rc=%lu error=%lu phase_before=%u phase_after=%u loops_before=%llu loops_after=%llu slots_before=%llu slots_after=%llu stop=%u exited=%u\n",
              (unsigned long)wait_result, (unsigned long)wait_error,
              phase_before, atomic_load_explicit(&s_worker_phase, memory_order_relaxed),
              (unsigned long long)loops_before,
              (unsigned long long)atomic_load_explicit(&s_worker_completed_loops, memory_order_relaxed),
              (unsigned long long)slots_before,
              (unsigned long long)atomic_load_explicit(&s_worker_completed_slots, memory_order_relaxed),
              (unsigned)atomic_load(&s_stop_preprocess), (unsigned)atomic_load(&s_preprocess_exited));
      /* Diagnostic reads only: busy bus snapshots are unknown, PMFE queue
       * depth is deliberately omitted because its getter waits on a lock. */
      fprintf(stderr, "[preprocess] stop queue diagnostic bus_before_known=%u bus_after_known=%u bus_before_used=%u bus_after_used=%u bus_before_pushed=%llu bus_after_pushed=%llu bus_before_dropped=%llu bus_after_dropped=%llu pmfe_before_running=%u pmfe_after_running=%u pmfe_before_active=%lu pmfe_after_active=%lu pmfe_before_submitted=%lu pmfe_after_submitted=%lu pmfe_before_completed=%lu pmfe_after_completed=%lu pmfe_before_dropped=%lu pmfe_after_dropped=%lu\n",
              (unsigned)bus_before_known, (unsigned)bus_after_known,
              bus_before.used, bus_after.used,
              (unsigned long long)bus_before.pushed, (unsigned long long)bus_after.pushed,
              (unsigned long long)bus_before.dropped, (unsigned long long)bus_after.dropped,
              (unsigned)pmfe_running_before, (unsigned)pmfe_running_after,
              pmfe_before.active, pmfe_after.active,
              pmfe_submitted_before, pmfe_submitted_after,
              pmfe_completed_before, pmfe_completed_after,
              pmfe_dropped_before, pmfe_dropped_after);

      return 0;
    }
    CloseHandle(s_thread);
    s_thread = NULL;
#else
    uint64_t deadline = edr_monotonic_ns() + 60000000000ULL;
    while (!atomic_load(&s_preprocess_exited) && edr_monotonic_ns() < deadline) {
      struct timespec delay = {0, 1000000L};
      nanosleep(&delay, NULL);
    }
    if (!atomic_load(&s_preprocess_exited) || pthread_join(s_thread, NULL) != 0) {
      fprintf(stderr, "[preprocess] shutdown timed out; retaining worker dependencies\n");
      return 0;
    }
#endif
    s_preprocess_joined = 1;
  }
  if(atomic_load(&s_stop_source_unconfirmed)) return 0;
  if (AVE_DrainBehaviorMonitor(30000u) != AVE_OK) {
    fprintf(stderr, "[preprocess] shutdown timed out: AVE still owns the batch sink\n");
    return 0;
  }
  if (edr_event_batch_shutdown() != 0) {
    fprintf(stderr, "[preprocess] shutdown failed: pending batch has no durable owner\n");
    return 0;
  }
  s_bus = NULL;
  edr_process_evidence_worker_stop();
  edr_process_coalescer_reset();
  s_preprocess_active = 0;
  edr_pt_cache_shutdown();
  edr_emit_rules_configure(NULL);
  edr_dedup_reset();
  return 1;
}
