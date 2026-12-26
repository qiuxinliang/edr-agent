#include "edr/validation_trace.h"
/**
 * Windows ETW 实时采集（§3.1）
 * 需具备足够权限（通常需管理员；Security-Auditing 还需审计策略开启）。
 */

#if !defined(_WIN32)
#error collector_win.c is Windows-only
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <evntcons.h>
#include <evntrace.h>
#include <tdh.h>
#include <winevt.h>

#include "edr/collector.h"
#include "edr/adaptive_collection.h"
#include "edr/behavior_from_slot.h"
#include "edr/config.h"
#include "edr/etw_guids_win.h"
#include "edr/etw_observability_win.h"
#include "edr/network_admission_trace_win.h"
#include "edr/etw_tdh_win.h"
#include "edr/edr_a44_split_path_win.h"
#include "edr/event_bus.h"
#include "edr/file_key_lifetime.h"
#include "edr/file_object_binding.h"
#include "edr/kernel_file_semantics.h"
#include "edr/p0_rule_ir.h"
#include "edr/p0_source_only_contract.h"
#include "edr/pmfe.h"
#include "edr/process_generation.h"
#include "edr/windows_file_identity.h"
#include "edr/process_tree_cache.h"
#include "edr/sensor_interest.h"
#include "edr/sha256.h"
#include "edr/time_util.h"
#include "edr/ave_sdk.h"
#include "edr/types.h"
#include "edr/windows_event_policy.h"

#include "ave_etw_feed_win.h"
#include "security_event_xml.h"
#include "ps4104_generation_win.h"
#include "security_event_time_win.h"
#include "security_subscription_win.h"
#include "security_registry_slot.h"
#include "process_command_preview.h"
#include "registry_name_observation.h"
#include "collector_self_identity.h"

#ifdef EDR_COLLECTOR_FILE_IO_TESTING
#include "collector_file_io_test.h"
#endif

#include <string.h>
#include <stdatomic.h>
#include <stdio.h>
#include <time.h>
#ifdef EDR_COLLECTOR_NETWORK_TESTING
#include "collector_network_test.h"
/* Only external process I/O is replaced; binding, filtering and encoding
 * below are the production implementation. */
#define OpenProcess edr_network_test_open_process
#define CloseHandle edr_network_test_close_handle
#define GetProcessTimes edr_network_test_process_times
#define WaitForSingleObject edr_network_test_wait_process
#define edr_process_generation_query_live edr_network_test_query_generation
#define edr_windows_process_image_path_utf8 edr_network_test_image_path
#endif
#include <stdlib.h>
#include <wchar.h>
#include "process_start_token_win.h"

/* Older SDKs (including the MinGW SDK used by CI) predate these documented
 * evntcons.h names.  The values and structure are from the public ETW API,
 * not a private provider payload. */
#ifndef EVENT_ENABLE_PROPERTY_PROCESS_START_KEY
#define EVENT_ENABLE_PROPERTY_PROCESS_START_KEY 0x00000080u
#endif
#ifndef EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY
#define EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY 0x000Du
#endif

/* WNODE_HEADER::ClientContext value 2 is the documented System Time clock.
 * Some SDKs expose no symbolic clock constants, so keep the documented value
 * named locally instead of silently selecting QPC or callback wall time. */
#define EDR_ETW_CLIENT_CONTEXT_SYSTEM_TIME 2u

typedef struct {
  ULONGLONG ProcessStartKey;
} EdrEventExtendedItemProcessStartKey;

static WCHAR g_session_name[] = L"EDR_Agent_RT_001";
static WCHAR g_proc_session_name[] = L"EDR_Agent_Proc_001";
static WCHAR g_registry_session_name[] = L"EDR_Agent_KReg_001";

static EdrEventBus *s_bus;
static EdrLiveProcessGeneration s_agent_self_identity;
static TRACEHANDLE s_session_handle = INVALID_PROCESSTRACE_HANDLE;
static HANDLE s_consumer_thread;
static HANDLE s_consumer_ready_event;
static DWORD s_consumer_thread_id;
static TRACEHANDLE s_proc_session_handle = INVALID_PROCESSTRACE_HANDLE;
static HANDLE s_proc_consumer_thread;
static HANDLE s_proc_consumer_ready_event;
static DWORD s_proc_consumer_thread_id;
static volatile LONG s_proc_consumer_open_ok;
static volatile LONG s_proc_consumer_running;
static SRWLOCK s_sensor_interest_cb_lock = SRWLOCK_INIT;
static HANDLE s_registry_watch_thread;
static HANDLE s_registry_watch_stop_event;
static DWORD s_registry_watch_thread_id;
static EVT_HANDLE s_security_sub;
static EdrSecuritySubscription s_security_delivery;
static EVT_HANDLE s_security_persistence_sub;
static EVT_HANDLE s_system_service_sub;
static EVT_HANDLE s_task_sched_sub;
static EVT_HANDLE s_wmi_activity_sub;
static EVT_HANDLE s_defender_sub;
static EVT_HANDLE s_ps_4104_sub;
static EdrPs4104Reassembler s_ps4104_reassembler;
static volatile LONG s_started;
/* A failed join leaves the previous ETW consumer/A4.4 ownership live.  Keep
 * this distinct from `s_started`: only a full join may clear the latter. */
static volatile LONG s_stopping;
static volatile LONG s_consumer_open_ok;
static volatile LONG s_consumer_running;
static volatile LONG s_network_first_callback_observed;
static EdrCollectorHealth s_health;
static volatile LONG64 s_etw_generation;
static _Atomic uint64_t s_etw_cost_until_ms;
static volatile LONG64 s_etw_read_sequence;

static void edr_collector_note_drop(EdrCollectorDropReason reason) {
  InterlockedIncrement64((volatile LONG64 *)&s_health.collector_drop_reasons[reason]);
}

static void edr_collector_disposition_snapshot(EdrCollectorHealth *out) {
  uint64_t no_lifetime = 0u;
  out->disposition_accounting_available = 1;
  out->collector_dropped = 0u;
  out->file_write_path_unresolved = 0u;
  for (size_t i = 0u; i < EDR_COLLECTOR_DROP_REASON_COUNT; ++i) {
    out->collector_drop_reasons[i] = (uint64_t)InterlockedCompareExchange64(
        (volatile LONG64 *)&s_health.collector_drop_reasons[i], 0, 0);
    out->collector_dropped += out->collector_drop_reasons[i];
  }
  for (size_t i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i) {
    out->file_write_no_lifetime_reasons[i] = (uint64_t)InterlockedCompareExchange64(
        (volatile LONG64 *)&s_health.file_write_no_lifetime_reasons[i], 0, 0);
    no_lifetime += out->file_write_no_lifetime_reasons[i];
  }
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i) {
    out->file_write_unresolved_reasons[i] = i == EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME
        ? no_lifetime : (uint64_t)InterlockedCompareExchange64(
            (volatile LONG64 *)&s_health.file_write_unresolved_reasons[i], 0, 0);
    out->file_write_path_unresolved += out->file_write_unresolved_reasons[i];
  }
}

static const EdrConfig *s_collector_cfg;

#define EDR_COLLECTOR_PID_CACHE 512u
#define EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE 256u
#define EDR_COLLECTOR_FILE_KEY_ORDINARY_CACHE 2048u
#define EDR_COLLECTOR_FILE_KEY_CACHE \
  (EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE + EDR_COLLECTOR_FILE_KEY_ORDINARY_CACHE)
#define EDR_COLLECTOR_FILE_KEY_BUCKETS 4096u
#define EDR_COLLECTOR_FILE_KEY_PURGE_INTERVAL_NS 1000000000ULL
#define EDR_COLLECTOR_FILE_OBJECT_CACHE 8192u
#define EDR_COLLECTOR_FILE_OBJECT_BUCKETS 16384u
/* Keep P0-interest NameCreate bindings out of the best-effort ordinary
 * namespace.  Ordinary held handles may churn their own partition but can
 * never evict a live protected binding. */
#define EDR_COLLECTOR_FILE_KEY_TTL_NS (5ULL * 60ULL * 1000000000ULL)
#define EDR_COLLECTOR_FILETIME_UNIX_EPOCH_100NS 116444736000000000ULL
#define EDR_COLLECTOR_DEVICE_MAP 26u
#define EDR_POLICY_CANARY_PID_CACHE 32u
#define EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE 32u
#define EDR_FILE_READ_METADATA_COALESCE_SLOTS 256u
#define EDR_FILE_READ_METADATA_MAX_CONSECUTIVE_RESTARTS 3u
#define EDR_FILE_READ_METADATA_MARKER_LEN 96u
#define EDR_FILE_READ_METADATA_RECOVERY_TIMEOUT_NS (60ULL * 1000000000ULL)

/* Microsoft-Windows-Kernel-File manifest constants.  Read is event/task 15
 * with FILEIO|READ; NameCreate carries the FileKey→FileName binding used to
 * resolve the read payload, which itself intentionally has no filename. */
#define EDR_KERNEL_FILE_EVENT_NAME_CREATE 10u
#define EDR_KERNEL_FILE_EVENT_NAME_DELETE 11u
#define EDR_KERNEL_FILE_EVENT_CREATE 12u
#define EDR_KERNEL_FILE_EVENT_CLEANUP 13u
#define EDR_KERNEL_FILE_EVENT_CLOSE 14u
#define EDR_KERNEL_FILE_EVENT_READ 15u
#define EDR_KERNEL_FILE_EVENT_WRITE 16u
#define EDR_KERNEL_FILE_KEYWORD_FILENAME 0x00000010ULL
#define EDR_KERNEL_FILE_KEYWORD_FILEIO 0x00000020ULL
#define EDR_KERNEL_FILE_KEYWORD_CREATE 0x00000080ULL
#define EDR_KERNEL_FILE_KEYWORD_READ 0x00000100ULL
#define EDR_KERNEL_FILE_KEYWORD_WRITE 0x00000200ULL
#define EDR_KERNEL_FILE_KEYWORD_DELETE_PATH 0x00000400ULL
#define EDR_KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH 0x00000800ULL
#define EDR_KERNEL_FILE_KEYWORD_CREATE_NEW_FILE 0x00001000ULL
#define EDR_KERNEL_FILE_READ_REQUIRED_KEYWORDS \
  (EDR_KERNEL_FILE_KEYWORD_FILEIO | EDR_KERNEL_FILE_KEYWORD_READ)
/* Keep the pre-existing P0 create/write/delete/rename source set while
 * avoiding an unbounded 0xffffffffffffffff provider subscription. */
#define EDR_KERNEL_FILE_PROVIDER_KEYWORDS \
  (EDR_KERNEL_FILE_KEYWORD_FILENAME | EDR_KERNEL_FILE_KEYWORD_FILEIO | \
   EDR_KERNEL_FILE_KEYWORD_CREATE | EDR_KERNEL_FILE_KEYWORD_READ | \
   EDR_KERNEL_FILE_KEYWORD_WRITE | EDR_KERNEL_FILE_KEYWORD_DELETE_PATH | \
   EDR_KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH | EDR_KERNEL_FILE_KEYWORD_CREATE_NEW_FILE)
/* Microsoft-Windows-Kernel-Process manifest keywords. The mapper consumes
 * only process lifecycle and image-load classes, so thread/priority/job
 * production must not be enabled in the kernel. */
#define EDR_KERNEL_PROCESS_KEYWORD_PROCESS 0x00000010ULL
#define EDR_KERNEL_PROCESS_KEYWORD_IMAGE 0x00000040ULL
#define EDR_KERNEL_PROCESS_PROVIDER_KEYWORDS \
  (EDR_KERNEL_PROCESS_KEYWORD_PROCESS | EDR_KERNEL_PROCESS_KEYWORD_IMAGE)

/* Microsoft-Windows-Kernel-Network manifest constants. Connection event
 * descriptors and keyword masks are stable across localized installations;
 * TDH display names are not and must remain only a compatibility fallback. */
#define EDR_KERNEL_NETWORK_TASK_TCPIP 10u
#define EDR_KERNEL_NETWORK_EVENT_CONNECT_IPV4 12u
#define EDR_KERNEL_NETWORK_EVENT_RECONNECT_IPV4 16u
#define EDR_KERNEL_NETWORK_EVENT_CONNECT_IPV6 28u
#define EDR_KERNEL_NETWORK_EVENT_RECONNECT_IPV6 32u
#define EDR_KERNEL_NETWORK_OPCODE_CONNECT 12u
#define EDR_KERNEL_NETWORK_OPCODE_RECONNECT 16u
#define EDR_KERNEL_NETWORK_EVENT_ACCEPT_IPV4 15u
#define EDR_KERNEL_NETWORK_EVENT_ACCEPT_IPV6 31u
#define EDR_KERNEL_NETWORK_OPCODE_ACCEPT 15u
#define EDR_KERNEL_NETWORK_KEYWORD_IPV4 0x00000010ULL
#define EDR_KERNEL_NETWORK_KEYWORD_IPV6 0x00000020ULL
#define EDR_KERNEL_NETWORK_PROVIDER_KEYWORDS \
  (EDR_KERNEL_NETWORK_KEYWORD_IPV4 | EDR_KERNEL_NETWORK_KEYWORD_IPV6)

/* Microsoft-Windows-Kernel-Registry manifest keywords. The mapper consumes
 * only mutating create/set/delete operations; open/query/enum/close volume
 * must not fill real-time ETW buffers or starve ProcessStart. */
#define EDR_KERNEL_REGISTRY_KEYWORD_SET_VALUE    0x00000100ULL
#define EDR_KERNEL_REGISTRY_KEYWORD_DELETE_VALUE 0x00000200ULL
#define EDR_KERNEL_REGISTRY_KEYWORD_CREATE_KEY   0x00001000ULL
#define EDR_KERNEL_REGISTRY_KEYWORD_DELETE_KEY   0x00004000ULL
#define EDR_KERNEL_REGISTRY_PROVIDER_KEYWORDS \
  (EDR_KERNEL_REGISTRY_KEYWORD_SET_VALUE | \
   EDR_KERNEL_REGISTRY_KEYWORD_DELETE_VALUE | \
   EDR_KERNEL_REGISTRY_KEYWORD_CREATE_KEY | \
   EDR_KERNEL_REGISTRY_KEYWORD_DELETE_KEY)

typedef struct {
  uint32_t pid;
  /* ETW extended ProcessStartKey, unique within the boot.  It is never a
   * callback or EventHeader timestamp. */
  uint64_t process_start_key;
  uint64_t last_seen_ns;
  uint8_t security_observation;
  char process_name[256];
  char exe_path[512];
  EdrProcessCommandPreview command_preview;
  char username[256];
  char domain[256];
  char user_sid[256];
  char logon_id[64];
  char identity_source[32];
  char identity_quality[32];
} EdrCollectorPidCacheEntry;

typedef struct {
  char device_prefix[128];
  char drive[3];
} EdrCollectorDeviceMap;

typedef struct {
  uint64_t file_key;
  uint64_t name_event_ns;
  /* NameDelete is retained as an event-time upper bound rather than
   * erasing the binding immediately.  A4.4 can decode an older Read after
   * the callback has already observed NameDelete and a reused FileKey. */
  uint64_t name_end_event_ns;
  /* FileKey names are provider-session local facts.  They deliberately do
   * not carry an IR epoch: the Read is evaluated under the current immutable
   * rules snapshot, while this binding remains valid until its ETW interval
   * closes or the provider session is reset. */
  uint64_t session_epoch;
  uint8_t critical;
  char path[EDR_BR_STR_LONG];
} EdrCollectorFileKeyCacheEntry;

typedef enum EdrFileReadMetadataGateState {
  EDR_FILE_READ_METADATA_GATE_HEALTHY = 0,
  EDR_FILE_READ_METADATA_GATE_PENDING = 1,
  EDR_FILE_READ_METADATA_GATE_QUEUED = 2,
  EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY = 3,
  /* A clean post-fuse provider epoch has no retained old FileKeys.  Fully
   * bound new handles may be evaluated, while every unbound Read is still a
   * source-only capability disposition rather than a matcher candidate. */
  EDR_FILE_READ_METADATA_GATE_DEGRADED = 4,
} EdrFileReadMetadataGateState;

/* One non-overwrite in-memory bridge is sufficient: the first protected
 * NameCreate allocation failure pauses FileRead P0 admission.  The bridge is
 * only a handoff to the existing event bus/SQLite durable path, never a
 * second outbox or persistence state machine. */
typedef struct {
  EdrEventSlot slot;
  char event_id[EDR_BR_ID_LEN];
  uint64_t next_retry_ns;
  uint8_t slot_valid;
  /* A local event-bus rejection is transient: keep the exact staged source
   * and retry it while FileRead P0 remains paused.  A source-only lane
   * overflow/identity failure is not safe to retry by inventing another
   * source, so it latches unhealthy instead. */
  uint8_t retryable;
  /* Only a consumer lifecycle failure may request a provider-session reset.
   * Per-binding ambiguity/capacity faults remain local source-only facts. */
  uint8_t requires_session_reset;
  /* Stop/join has cleared all session-scoped FileKeys, but this alone is not
   * recovery: only a subsequently successful collector start may re-enable
   * FileRead P0. */
  uint8_t session_reset_observed;
  /* A source-only record observed after a clean provider restart must return
   * to DEGRADED after commit, not incorrectly prove that all old handles are
   * now known. */
  uint8_t resume_degraded;
  /* A complete NameCreate->Read binding observed while the source-only
   * record is still pending.  It is evidence for recovery, not permission to
   * bypass the pending durable gate. */
  uint8_t post_reset_binding_observed;
  /* Protected-cache exhaustion is a local capacity degradation, not a
   * corrupt provider epoch. After its source-only record is durable, keep
   * DEGRADED until a later exact binding proves capacity is available. */
  uint8_t capacity_recovery_pending;
  /* A stop/join timeout is not a retryable provider fault.  It retains old
   * decoder state, so automatic restart must remain disabled until an
   * explicit lifecycle owner has observed a clean stop. */
  uint8_t restart_blocked;
  uint32_t consecutive_restart_attempts;
  EdrFileReadMetadataGateState state;
  char reason[96];
  char post_reset_recovery_reason[96];
  /* Recovery observation retains only the exact affected generation and a
   * bounded validation marker.  Never retain or log the full command line. */
  char recovery_event_id[EDR_BR_ID_LEN];
  char recovery_trigger_reason[96];
  uint64_t recovery_deadline_ns;
  uint32_t recovery_pid;
  char recovery_marker[EDR_FILE_READ_METADATA_MARKER_LEN];
} EdrFileReadMetadataGate;

typedef struct {
  char key_sha256[65];
  uint8_t valid;
} EdrFileReadMetadataCoalesceEntry;

static EdrCollectorPidCacheEntry s_pid_cache[EDR_COLLECTOR_PID_CACHE];
static uint32_t s_pid_cache_next;
/* Security EventLog delivery and ETW decode can run on different threads.
 * PID-generation cache mutation is serialized; readers see one whole entry. */
static SRWLOCK s_pid_cache_lock = SRWLOCK_INIT;
static EdrCollectorFileKeyCacheEntry s_file_key_cache[EDR_COLLECTOR_FILE_KEY_CACHE];
static uint32_t s_file_key_buckets[EDR_COLLECTOR_FILE_KEY_BUCKETS];
static uint32_t s_file_key_hash_next[EDR_COLLECTOR_FILE_KEY_CACHE];
static int s_file_key_hash_inited;
static uint64_t s_file_key_last_purge_ns;
static uint32_t s_file_key_crit_used;
static uint32_t s_file_key_ord_used;
static uint32_t s_file_key_cache_next;
static uint64_t s_file_key_session_epoch;
static SRWLOCK s_file_key_cache_lock = SRWLOCK_INIT;
/* Uses the same lock and joined-session reset as the FileKey cache. */
static EdrFileObjectBinding s_file_object_cache[EDR_COLLECTOR_FILE_OBJECT_CACHE];
static uint32_t s_file_object_buckets[EDR_COLLECTOR_FILE_OBJECT_BUCKETS];
static uint32_t s_file_object_hash_next[EDR_COLLECTOR_FILE_OBJECT_CACHE];
static uint32_t s_file_object_heap_slot[EDR_COLLECTOR_FILE_OBJECT_CACHE];
static uint64_t s_file_object_heap_at[EDR_COLLECTOR_FILE_OBJECT_CACHE];
static int32_t s_file_object_heap_pos[EDR_COLLECTOR_FILE_OBJECT_CACHE];
static EdrFileObjectIndex s_file_object_index = {
    s_file_object_buckets,
    EDR_COLLECTOR_FILE_OBJECT_BUCKETS - 1u,
    s_file_object_hash_next,
    s_file_object_heap_slot,
    s_file_object_heap_at,
    s_file_object_heap_pos,
    EDR_COLLECTOR_FILE_OBJECT_CACHE,
    0u,
    0u,
};
static int s_file_object_index_inited;
static EdrFileObjectHistory s_file_object_history;
typedef struct {
  uint64_t session_epoch;
  uint64_t file_key;
  uint64_t file_object;
  uint8_t has_start_key;
} EdrCollectorSelfUnresolvedWriteEntry;

/* Protected by s_file_key_cache_lock; logarithmically sampled local diagnostics. */
static uint64_t s_file_io_binding_failures;
static uint64_t s_file_io_binding_missing_no_eviction;
static uint64_t s_file_io_binding_missing_after_eviction;
static EdrCollectorSelfUnresolvedWriteEntry
    s_self_unresolved_write_cache[EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE];
static uint32_t s_self_unresolved_write_next;
static EdrFileReadMetadataGate s_file_read_metadata_gate;
static EdrFileReadMetadataCoalesceEntry
    s_file_read_metadata_coalesce[EDR_FILE_READ_METADATA_COALESCE_SLOTS];
static uint32_t s_file_read_metadata_coalesce_next;
static SRWLOCK s_file_read_metadata_gate_lock = SRWLOCK_INIT;
static EdrCollectorDeviceMap s_device_map[EDR_COLLECTOR_DEVICE_MAP];
static uint32_t s_device_map_count;
static uint32_t s_policy_canary_pid_cache[EDR_POLICY_CANARY_PID_CACHE];
static uint64_t s_policy_canary_seen_ns[EDR_POLICY_CANARY_PID_CACHE];
static uint32_t s_policy_canary_pid_next;
static SRWLOCK s_policy_canary_lock = SRWLOCK_INIT;
#ifdef EDR_COLLECTOR_FILE_IO_TESTING
static uint64_t s_policy_canary_test_now_ns;
#endif

static void edr_collector_file_object_history_snapshot(EdrCollectorHealth *out) {
  out->file_object_history_available = 1;
  out->file_object_history_capacity = EDR_COLLECTOR_FILE_OBJECT_CACHE;
  out->file_object_history_open_paths = 0u;
  out->file_object_history_open_unusable = 0u;
  out->file_object_history_closed_lifetimes = 0u;
  out->file_object_history_close_boundaries = 0u;
  AcquireSRWLockShared(&s_file_key_cache_lock);
  out->file_object_history_evictions = s_file_object_history.evictions;
  const size_t scan_limit =
      s_file_object_index_inited ? s_file_object_index.used_high_water
                                 : 0u;
  for (size_t i = 0u; i < scan_limit; ++i) {
    const EdrFileObjectBinding *entry = &s_file_object_cache[i];
    if (!entry->object) continue;
    if (!entry->opened_at) out->file_object_history_close_boundaries++;
    else if (entry->closed_at) out->file_object_history_closed_lifetimes++;
    else if (entry->status == EDR_FILE_OBJECT_RESOLVED && entry->path[0])
      out->file_object_history_open_paths++;
    else out->file_object_history_open_unusable++;
  }
  ReleaseSRWLockShared(&s_file_key_cache_lock);
}
#define EDR_ETW_SEMANTIC_CACHE_SIZE 256u

typedef struct {
  uint8_t valid;
  uint8_t provider_kind;
  uint8_t version;
  uint8_t opcode;
  uint16_t event_id;
  uint16_t task;
  uint64_t keywords;
  EdrEventType event_type;
} EdrEtwSemanticCacheEntry;

static EdrEtwSemanticCacheEntry s_etw_semantic_cache[EDR_ETW_SEMANTIC_CACHE_SIZE];

static int edr_collector_should_admit_slot(EdrEventSlot *slot,
                                          EdrSensorInterestEvent *network_interest,
                                          EdrNetworkAdmissionTrace *trace, int *important_write);
static int edr_collector_file_event_type(EdrEventType t);
static int edr_collector_registry_event_type(EdrEventType t);
static void edr_collector_decode_mapped_event(PEVENT_RECORD event_record, EdrEventType ty,
                                              const char *tag, uint64_t timestamp_ns);
static void edr_collector_append_image_path_metadata(EdrEventSlot *slot);
static void edr_collector_init_device_map(void);
static int edr_collector_starts_with_ci(const char *s, const char *prefix);
static int edr_collector_equal_ci(const char *a, const char *b);
static int edr_collector_event_process_start_key(const EVENT_RECORD *record,
                                                 uint64_t *out_start_key);
static void edr_collector_file_read_metadata_gate_session_starting(void);
static void edr_collector_file_read_metadata_gate_session_reset(void);
static void edr_collector_file_read_metadata_gate_start_succeeded(void);
static void edr_collector_file_read_metadata_recovery_observe_locked(
    const char *phase, const char *result);
static void edr_collector_file_read_metadata_recovery_clear_subject_locked(void);
static int edr_collector_self_unresolved_write_actor_matches(
    const EVENT_RECORD *record, uint64_t event_ns, uint8_t *out_has_start_key);

/* The realtime session explicitly requests the WNODE System Time clock and
 * OpenTrace deliberately omits PROCESS_TRACE_MODE_RAW_TIMESTAMP.  Therefore
 * ProcessTrace converts EVENT_HEADER::TimeStamp to UTC FILETIME before this
 * callback runs.  Never substitute callback wall-clock time: delivery may be
 * arbitrarily delayed and would make a reused PID look like an old process. */
static uint64_t edr_collector_event_timestamp_filetime_100ns(const EVENT_RECORD *record) {
  uint64_t value;
  if (!record) return 0u;
  value = (uint64_t)record->EventHeader.TimeStamp.QuadPart;
  return value > EDR_COLLECTOR_FILETIME_UNIX_EPOCH_100NS ? value : 0u;
}

static uint64_t edr_collector_event_unix_ns(const EVENT_RECORD *record) {
  uint64_t filetime = edr_collector_event_timestamp_filetime_100ns(record);
  return filetime ? (filetime - EDR_COLLECTOR_FILETIME_UNIX_EPOCH_100NS) * 100ULL : 0u;
}

static const char *edr_provider_tag(const GUID *g) {
  if (!g) return "unk";
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) return "kproc";
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) return "kfile";
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0) return "knet";
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0 ||
      memcmp(g, &EDR_ETW_GUID_SYSTEM_REGISTRY, sizeof(GUID)) == 0 ||
      memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0) return "kreg";
  if (memcmp(g, &EDR_ETW_GUID_DNS_CLIENT, sizeof(GUID)) == 0) return "dns";
  if (memcmp(g, &EDR_ETW_GUID_POWERSHELL, sizeof(GUID)) == 0) return "ps";
  if (memcmp(g, &EDR_ETW_GUID_SECURITY_AUDIT, sizeof(GUID)) == 0) return "sec";
  if (memcmp(g, &EDR_ETW_GUID_WMI_ACTIVITY, sizeof(GUID)) == 0) return "wmi";
  if (memcmp(g, &EDR_ETW_GUID_MICROSOFT_TCPIP, sizeof(GUID)) == 0) return "tcpip";
  if (memcmp(g, &EDR_ETW_GUID_WINFIREWALL_WFAS, sizeof(GUID)) == 0) return "wf";
  return "other";
}

static void edr_note_provider_callback(const GUID *g) {
  InterlockedIncrement64((volatile LONG64 *)&s_health.etw_callbacks_total);
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
    InterlockedIncrement64((volatile LONG64 *)&s_health.etw_callbacks_process);
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) {
    InterlockedIncrement64((volatile LONG64 *)&s_health.etw_callbacks_file);
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0) {
    InterlockedIncrement64((volatile LONG64 *)&s_health.etw_callbacks_network);
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_SYSTEM_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0) {
    InterlockedIncrement64((volatile LONG64 *)&s_health.etw_callbacks_registry);
  }
}

static uint64_t edr_unix_ns(void) {
  FILETIME ft;
  GetSystemTimePreciseAsFileTime(&ft);
  ULARGE_INTEGER u;
  u.LowPart = ft.dwLowDateTime;
  u.HighPart = ft.dwHighDateTime;
  const uint64_t epoch_100ns = 116444736000000000ULL;
  uint64_t t = u.QuadPart;
  if (t < epoch_100ns) {
    return 0;
  }
  return (t - epoch_100ns) * 100ULL;
}

/* Only the lifecycle/health polling owner reads the mutable configuration.
 * No clock or increment on the ordinary FileRead path. */
static int edr_collector_refresh_diagnostic_lease(void) {
  uint64_t until = 0u;
  if (s_collector_cfg && s_collector_cfg->health_monitor.enabled &&
      strcmp(s_collector_cfg->health_monitor.profile, "diagnostic") == 0) {
    until = s_collector_cfg->health_monitor.expires_at_unix_ms;
    if (!until) until = UINT64_MAX;
    else if (edr_unix_ns() / 1000000u >= until) until = 0u;
  }
  atomic_store_explicit(&s_etw_cost_until_ms, until, memory_order_relaxed);
  return until != 0u;
}

static int edr_collector_sample_read(void) {
  uint64_t until = atomic_load_explicit(&s_etw_cost_until_ms, memory_order_relaxed);
  if (!until || (InterlockedIncrement64(&s_etw_read_sequence) & 127) != 1) return 0;
  return until == UINT64_MAX || edr_unix_ns() / 1000000u < until;
}

static void edr_collector_measure(uint64_t start, uint64_t *samples, uint64_t *ns) {
  uint64_t end = edr_monotonic_ns();
  if (!start || end < start) return;
  InterlockedAdd64((volatile LONG64 *)ns, (LONG64)(end - start));
  InterlockedIncrement64((volatile LONG64 *)samples);
}

static WCHAR edr_wide_fold_ascii(WCHAR c) {
  if (c >= L'A' && c <= L'Z') {
    return (WCHAR)(c - L'A' + L'a');
  }
  return c;
}

static int edr_tdh_field_contains(const TRACE_EVENT_INFO *info, ULONG info_size,
                                  ULONG offset, const WCHAR *needle) {
  if (!info || !needle || !needle[0] || offset == 0u || offset >= info_size) {
    return 0;
  }
  const WCHAR *text = (const WCHAR *)((const uint8_t *)info + offset);
  size_t text_cap = (size_t)(info_size - offset) / sizeof(WCHAR);
  size_t needle_len = wcslen(needle);
  if (needle_len == 0u || text_cap < needle_len) {
    return 0;
  }
  for (size_t i = 0u; i + needle_len <= text_cap && text[i] != L'\0'; i++) {
    size_t j = 0u;
    while (j < needle_len && i + j < text_cap && text[i + j] != L'\0' &&
           edr_wide_fold_ascii(text[i + j]) == edr_wide_fold_ascii(needle[j])) {
      j++;
    }
    if (j == needle_len) {
      return 1;
    }
  }
  return 0;
}

static void edr_collector_note_write_no_lifetime(const EVENT_RECORD *record,
                                                uint64_t event_ns,
                                                uint64_t file_object) {
  uint64_t start_key = 0u;
  EdrFileWriteNoLifetimeReason reason = EDR_FILE_WRITE_NO_LIFETIME_OTHER_OBJECT;
  if (s_agent_self_identity.pid && record->EventHeader.ProcessId == s_agent_self_identity.pid) {
    (void)edr_collector_event_process_start_key(record, &start_key);
    reason = edr_collector_self_identity_matches(&s_agent_self_identity,
                                                 record->EventHeader.ProcessId, start_key) &&
             edr_process_generation_contains_event(s_agent_self_identity.creation_filetime_100ns,
                                                    event_ns)
        ? EDR_FILE_WRITE_NO_LIFETIME_SELF_OBJECT : EDR_FILE_WRITE_NO_LIFETIME_SELF_PID_OBJECT;
  }
  if (!file_object) reason = (EdrFileWriteNoLifetimeReason)(reason + 1);
  InterlockedIncrement64((volatile LONG64 *)&s_health.file_write_no_lifetime_reasons[reason]);
}

static int edr_tdh_info_contains(const TRACE_EVENT_INFO *info, ULONG info_size,
                                 const WCHAR *needle) {
  return edr_tdh_field_contains(info, info_size, info->TaskNameOffset, needle) ||
         edr_tdh_field_contains(info, info_size, info->OpcodeNameOffset, needle) ||
         edr_tdh_field_contains(info, info_size, info->EventMessageOffset, needle);
}

static int edr_kernel_file_descriptor_matches(const EVENT_DESCRIPTOR *descriptor,
                                              USHORT event_id, USHORT task,
                                              ULONGLONG required_keywords) {
  if (!descriptor || descriptor->Id != event_id || descriptor->Task != task ||
      descriptor->Opcode != 0u || descriptor->Version > 1u) {
    return 0;
  }
  return (descriptor->Keyword & required_keywords) == required_keywords;
}

static int edr_kernel_file_name_create_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_NAME_CREATE,
                                            EDR_KERNEL_FILE_EVENT_NAME_CREATE,
                                            EDR_KERNEL_FILE_KEYWORD_FILENAME);
}

static int edr_kernel_file_read_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_READ,
                                            EDR_KERNEL_FILE_EVENT_READ,
                                            EDR_KERNEL_FILE_READ_REQUIRED_KEYWORDS);
}

static int edr_kernel_file_write_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_WRITE,
                                            EDR_KERNEL_FILE_EVENT_WRITE,
                                            EDR_KERNEL_FILE_KEYWORD_FILEIO |
                                                EDR_KERNEL_FILE_KEYWORD_WRITE);
}

static int edr_kernel_file_name_delete_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_NAME_DELETE,
                                            EDR_KERNEL_FILE_EVENT_NAME_DELETE,
                                            EDR_KERNEL_FILE_KEYWORD_FILENAME);
}

static int edr_kernel_file_mutation_path_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, 26u, 26u,
                                             EDR_KERNEL_FILE_KEYWORD_DELETE_PATH) ||
         edr_kernel_file_descriptor_matches(descriptor, 27u, 27u,
                                             EDR_KERNEL_FILE_KEYWORD_RENAME_SETLINK_PATH);
}

static int edr_kernel_file_create_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_CREATE,
                                            EDR_KERNEL_FILE_EVENT_CREATE,
                                            EDR_KERNEL_FILE_KEYWORD_FILEIO |
                                                EDR_KERNEL_FILE_KEYWORD_CREATE);
}

static int edr_kernel_file_create_new_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  /* Overwrite completion carries the same typed name, but is not a second
   * FileObject open boundary. Only Create(12) updates lifetime history. */
  return descriptor && edr_kernel_file_descriptor_is_create_new(
                           descriptor->Id, descriptor->Task,
                           descriptor->Opcode, descriptor->Version,
                           descriptor->Keyword);
}

static int edr_kernel_file_close_descriptor(const EVENT_DESCRIPTOR *descriptor) {
  return edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_CLEANUP,
                                            EDR_KERNEL_FILE_EVENT_CLEANUP,
                                            EDR_KERNEL_FILE_KEYWORD_FILEIO) ||
         edr_kernel_file_descriptor_matches(descriptor, EDR_KERNEL_FILE_EVENT_CLOSE,
                                            EDR_KERNEL_FILE_EVENT_CLOSE,
                                            EDR_KERNEL_FILE_KEYWORD_FILEIO);
}

static int edr_kernel_network_connection_descriptor(
    const EVENT_DESCRIPTOR *descriptor) {
  unsigned id;
  unsigned opcode;
  if (!descriptor || descriptor->Task != EDR_KERNEL_NETWORK_TASK_TCPIP) {
    return 0;
  }
  id = (unsigned)descriptor->Id;
  opcode = (unsigned)descriptor->Opcode;
  return id == EDR_KERNEL_NETWORK_EVENT_CONNECT_IPV4 ||
         id == EDR_KERNEL_NETWORK_EVENT_RECONNECT_IPV4 ||
         id == EDR_KERNEL_NETWORK_EVENT_CONNECT_IPV6 ||
         id == EDR_KERNEL_NETWORK_EVENT_RECONNECT_IPV6 ||
         opcode == EDR_KERNEL_NETWORK_OPCODE_CONNECT ||
         opcode == EDR_KERNEL_NETWORK_OPCODE_RECONNECT;
}

static int edr_kernel_network_inbound_accept_descriptor(
    const EVENT_DESCRIPTOR *descriptor) {
  if (!descriptor || descriptor->Task != EDR_KERNEL_NETWORK_TASK_TCPIP) {
    return 0;
  }
  return descriptor->Id == EDR_KERNEL_NETWORK_EVENT_ACCEPT_IPV4 ||
         descriptor->Id == EDR_KERNEL_NETWORK_EVENT_ACCEPT_IPV6 ||
         descriptor->Opcode == EDR_KERNEL_NETWORK_OPCODE_ACCEPT;
}

static int edr_classify_manifest_semantics(PEVENT_RECORD rec, uint8_t provider_kind,
                                           EdrEventType *out_type) {
  const EVENT_DESCRIPTOR *descriptor = &rec->EventHeader.EventDescriptor;
  uint32_t cache_key = (uint32_t)provider_kind * 16777619u;
  cache_key ^= (uint32_t)descriptor->Id * 2166136261u;
  cache_key ^= (uint32_t)descriptor->Task * 2246822519u;
  cache_key ^= ((uint32_t)descriptor->Version << 8u) | descriptor->Opcode;
  EdrEtwSemanticCacheEntry *entry =
      &s_etw_semantic_cache[cache_key % EDR_ETW_SEMANTIC_CACHE_SIZE];
  if (entry->valid && entry->provider_kind == provider_kind &&
      entry->event_id == descriptor->Id && entry->version == descriptor->Version &&
      entry->opcode == descriptor->Opcode && entry->task == descriptor->Task &&
      entry->keywords == descriptor->Keyword) {
    if (entry->event_type == 0) {
      return 0;
    }
    *out_type = entry->event_type;
    return 1;
  }

  EdrEventType event_type = 0;
  /* Kernel File has a stable, manifest-defined Read descriptor.  Do not
   * infer a read from a localized Task/EventMessage containing "open" or
   * "create": only Id=Task=15, Opcode=0, FILEIO|READ is a read candidate.
   * The decode path additionally requires its typed FileKey schema. */
  if (provider_kind == 2u &&
      edr_kernel_network_connection_descriptor(descriptor)) {
    event_type = EDR_EVENT_NET_CONNECT;
  } else if (provider_kind == 2u &&
             edr_kernel_network_inbound_accept_descriptor(descriptor)) {
    /* Connectionaccepted is inbound. Until the record contract carries a
     * direction field, do not mislabel it as an outbound connect and do not
     * let localized TDH text route it through the compatibility fallback. */
    event_type = 0;
  } else if (provider_kind == 1u && edr_kernel_file_read_descriptor(descriptor)) {
    event_type = EDR_EVENT_FILE_READ;
  } else if (provider_kind == 1u && edr_kernel_file_write_descriptor(descriptor)) {
    event_type = EDR_EVENT_FILE_WRITE;
  } else if (provider_kind == 1u &&
             edr_kernel_file_create_new_descriptor(descriptor)) {
    /* Kernel File/Create (Id 12) is the open/create request boundary and is
     * required for FileObject lifetime tracking, but it can also mean opening
     * an existing file.  Only the typed CreateNewFile notification is exposed
     * as FILE_CREATE; data mutation remains authoritative on FileWrite. */
    event_type = EDR_EVENT_FILE_CREATE;
  } else if (provider_kind == 1u && edr_kernel_file_mutation_path_descriptor(descriptor)) {
    event_type = descriptor->Id == 27u ? EDR_EVENT_FILE_RENAME : EDR_EVENT_FILE_DELETE;
  } else if (!(provider_kind == 1u &&
               (edr_kernel_file_name_create_descriptor(descriptor) ||
                edr_kernel_file_name_delete_descriptor(descriptor) ||
                edr_kernel_file_create_descriptor(descriptor) ||
                descriptor->Id == 18u || descriptor->Id == 19u))) {
    ULONG info_size = 0u;
    ULONG status = TdhGetEventInformation(rec, 0u, NULL, NULL, &info_size);
    if (status == ERROR_INSUFFICIENT_BUFFER && info_size >= sizeof(TRACE_EVENT_INFO) &&
        info_size <= (256u * 1024u)) {
      TRACE_EVENT_INFO *info = (TRACE_EVENT_INFO *)malloc(info_size);
      if (info) {
        status = TdhGetEventInformation(rec, 0u, NULL, info, &info_size);
        if (status == ERROR_SUCCESS) {
          if (provider_kind == 1u) {
            if (edr_tdh_info_contains(info, info_size, L"delete")) {
              event_type = EDR_EVENT_FILE_DELETE;
            } else if (edr_tdh_info_contains(info, info_size, L"create")) {
              event_type = EDR_EVENT_FILE_CREATE;
            }
          } else if (provider_kind == 2u) {
            int disconnect = edr_tdh_info_contains(info, info_size, L"disconnect");
            int connect = edr_tdh_info_contains(info, info_size, L"connect") ||
                          edr_tdh_info_contains(info, info_size, L"connection");
            if (connect && !disconnect) {
              event_type = EDR_EVENT_NET_CONNECT;
            }
          }
        }
        free(info);
      }
    }
  }

  entry->valid = 1u;
  entry->provider_kind = provider_kind;
  entry->event_id = descriptor->Id;
  entry->version = descriptor->Version;
  entry->opcode = descriptor->Opcode;
  entry->task = descriptor->Task;
  entry->keywords = descriptor->Keyword;
  entry->event_type = event_type;
  if (event_type == 0) {
    return 0;
  }
  *out_type = event_type;
  return 1;
}

static int edr_map_type_and_tag(PEVENT_RECORD rec, EdrEventType *out_type,
                                const char **out_tag) {
  const GUID *g = &rec->EventHeader.ProviderId;
  USHORT ev_id = rec->EventHeader.EventDescriptor.Id;
  UCHAR op = rec->EventHeader.EventDescriptor.Opcode;

  if (memcmp(g, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
    *out_tag = "kproc";
    if (op == 1) {
      *out_type = EDR_EVENT_PROCESS_CREATE;
      return 1;
    }
    if (op == 2) {
      *out_type = EDR_EVENT_PROCESS_TERMINATE;
      return 1;
    }
    if (op == 3 || op == 4 || op == 5) {
      *out_type = EDR_EVENT_DLL_LOAD;
      return 1;
    }
    (void)ev_id;
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) {
    *out_tag = "kfile";
    if (edr_classify_manifest_semantics(rec, 1u, out_type)) {
      return 1;
    }
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0) {
    *out_tag = "knet";
    if (edr_classify_manifest_semantics(rec, 2u, out_type)) {
      return 1;
    }
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0) {
    *out_tag = "kreg";
    /* Keep only mutating registry operations. Open/read-style events are too noisy
     * and previously caused sensitive-policy false positives. */
    if (op == 1u) {
      /* These v0 win:Start descriptors describe hive maintenance. Reject
       * them before either inline decoding or asynchronous queue admission. */
      if (rec->EventHeader.EventDescriptor.Version == 0u) {
        switch (ev_id) {
          case 16u: case 20u: case 22u:         /* mount, unload, flush */
          case 32u: case 33u:                   /* shutdown */
          case 37u: case 39u: case 41u:         /* load, restore, save */
            return 0;
        }
      }
      *out_type = EDR_EVENT_REG_CREATE_KEY;
      return 1;
    }
    if (op == 3u || op == 7u) {
      *out_type = EDR_EVENT_REG_DELETE_KEY;
      return 1;
    }
    if (op == 6u) {
      *out_type = EDR_EVENT_REG_SET_VALUE;
      return 1;
    }
    (void)ev_id;
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_SYSTEM_REGISTRY, sizeof(GUID)) == 0 ||
      memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0) {
    s_health.registry_provider_events++;
    *out_tag = "kreg";
    /* System/legacy registry providers normally expose the operation in Opcode;
     * some builds preserve it in EventDescriptor.Id instead. */
    unsigned operation = op != 0u ? (unsigned)op : (unsigned)ev_id;
    if (operation == 1u || operation == 10u) {
      *out_type = EDR_EVENT_REG_CREATE_KEY;
      return 1;
    }
    if (operation == 3u || operation == 7u || operation == 12u || operation == 15u) {
      *out_type = EDR_EVENT_REG_DELETE_KEY;
      return 1;
    }
    if (operation == 6u || operation == 14u) {
      *out_type = EDR_EVENT_REG_SET_VALUE;
      return 1;
    }
    s_health.registry_provider_unmapped++;
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_DNS_CLIENT, sizeof(GUID)) == 0) {
    if (ev_id != 0u && ev_id != 3006u && ev_id != 3008u && ev_id != 3020u) {
      return 0;
    }
    *out_tag = "dns";
    *out_type = EDR_EVENT_NET_DNS_QUERY;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_POWERSHELL, sizeof(GUID)) == 0) {
    s_health.powershell_visible = 1;
    *out_tag = "ps";
    *out_type = EDR_EVENT_SCRIPT_POWERSHELL;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_AMSI, sizeof(GUID)) == 0) {
    s_health.amsi_visible = 1;
    *out_tag = "amsi";
    *out_type = EDR_EVENT_SCRIPT_POWERSHELL;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_SCHANNEL, sizeof(GUID)) == 0) {
    *out_tag = "schannel";
    *out_type = EDR_EVENT_NET_TLS_HANDSHAKE;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_SECURITY_AUDIT, sizeof(GUID)) == 0) {
    s_health.security_audit_visible = 1;
    *out_tag = "sec";
    if (ev_id == 4624) {
      *out_type = EDR_EVENT_AUTH_LOGIN;
      return 1;
    }
    if (ev_id == 4688) {
      *out_type = EDR_EVENT_PROCESS_CREATE;
      return 1;
    }
    return 0;
  }
  if (memcmp(g, &EDR_ETW_GUID_WMI_ACTIVITY, sizeof(GUID)) == 0) {
    *out_tag = "wmi";
    *out_type = EDR_EVENT_SCRIPT_WMI;
    (void)op;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_MICROSOFT_TCPIP, sizeof(GUID)) == 0) {
    *out_tag = "tcpip";
    /* Native manifest: 1002 requests a connection; 1123 activates a listener.
     * The TDH owner validates version, status, sockaddr and payload PID. */
    if (ev_id == 1123u) {
      *out_type = EDR_EVENT_NET_LISTEN;
    } else {
      *out_type = EDR_EVENT_NET_CONNECT;
    }
    (void)op;
    return 1;
  }
  if (memcmp(g, &EDR_ETW_GUID_WINFIREWALL_WFAS, sizeof(GUID)) == 0) {
    *out_tag = "wf";
    *out_type = EDR_EVENT_FIREWALL_RULE_CHANGE;
    (void)op;
    (void)ev_id;
    return 1;
  }

  return 0;
}

static uint8_t edr_priority_from_utf8_payload(const uint8_t *data, uint32_t len) {
  if (!data || len == 0) {
    return 1;
  }
  char tmp[4096];
  if (len >= sizeof(tmp)) {
    len = (uint32_t)(sizeof(tmp) - 1u);
  }
  memcpy(tmp, data, len);
  tmp[len] = '\0';
  /* §4 高危特征初筛：EncodedCommand（T1059.001 等） */
  if (strstr(tmp, "EncodedCommand") != NULL || strstr(tmp, "-Enc") != NULL) {
    return 0;
  }
  return 1;
}

static int edr_env_bool_default(const char *name, int fallback) {
  const char *v = getenv(name);
  if (!v || !v[0]) {
    return fallback;
  }
  if ((v[0] == '0' || v[0] == 'n' || v[0] == 'N' || v[0] == 'o' || v[0] == 'O') &&
      (v[1] == '\0' || v[1] == ' ' || v[1] == '\t' || v[1] == '\r' || v[1] == '\n')) {
    return 0;
  }
  return 1;
}

static char edr_fold_ascii_path_char(char c) {
  if (c == '/') {
    c = '\\';
  }
  if (c >= 'A' && c <= 'Z') {
    c = (char)(c - 'A' + 'a');
  }
  return c;
}

static int edr_contains_ci_path(const char *hay, const char *needle) {
  if (!needle || !needle[0]) {
    return 1;
  }
  if (!hay || !hay[0]) {
    return 0;
  }
  for (; *hay; hay++) {
    const char *a = hay;
    const char *b = needle;
    while (*a && *b && edr_fold_ascii_path_char(*a) == edr_fold_ascii_path_char(*b)) {
      a++;
      b++;
    }
    if (!*b) {
      return 1;
    }
  }
  return 0;
}

static void edr_copy_trunc(char *dst, size_t cap, const char *src) {
  if (!dst || cap == 0u) {
    return;
  }
  if (!src) {
    dst[0] = '\0';
    return;
  }
  size_t len = 0u;
  while (len + 1u < cap && src[len] != '\0') {
    len++;
  }
  memcpy(dst, src, len);
  dst[len] = '\0';
}

static int edr_collector_keep_agent_self_events(void) {
  return edr_env_bool_default("EDR_COLLECTOR_KEEP_AGENT_SELF", 0);
}

static uint64_t edr_env_u64_clamped(const char *name, uint64_t defv, uint64_t minv, uint64_t maxv) {
  const char *e = getenv(name);
  uint64_t v = defv;
  if (e && e[0]) {
    char *end = NULL;
    unsigned long long parsed = strtoull(e, &end, 10);
    if (end && *end == '\0') {
      v = (uint64_t)parsed;
    }
  }
  if (v < minv) {
    v = minv;
  }
  if (v > maxv) {
    v = maxv;
  }
  return v;
}

/* Capture one immutable self identity from the running process, never from
 * event text or ancestry. Failure leaves collection open to normal matching. */
static void edr_agent_self_capture_identity(void) {
  EdrLiveProcessGeneration live;
  FILETIME created, exited, kernel, user;
  char reason[96] = "process_generation_unavailable";
  memset(&s_agent_self_identity, 0, sizeof(s_agent_self_identity));
  memset(&live, 0, sizeof(live));
  if (!edr_process_generation_query_live(GetCurrentProcess(), &live, reason, sizeof(reason)))
    goto unavailable;
  if (live.pid != GetCurrentProcessId() || live.process_start_key == 0u ||
      live.creation_filetime_100ns == 0u) {
    snprintf(reason, sizeof(reason), "%s", "self_process_generation_invalid");
    goto unavailable;
  }
  if (!GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user)) {
    snprintf(reason, sizeof(reason), "self_process_times_error_%lu", (unsigned long)GetLastError());
    goto unavailable;
  }
  if (live.creation_filetime_100ns !=
      (((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime)) {
    snprintf(reason, sizeof(reason), "%s", "self_process_creation_time_mismatch");
    goto unavailable;
  }
  s_agent_self_identity = live;
  return;
unavailable:
  fprintf(stderr, "[collector_win] exact self-noise filtering unavailable: %s; retaining events\n", reason);
}

typedef enum {
  EDR_AGENT_SELF_DROP_DIRECT_PID = 1,
  EDR_AGENT_SELF_DROP_RECORD = 3,
  EDR_AGENT_SELF_DROP_INTEREST = 4,
} EdrAgentSelfDropSource;

static void edr_agent_self_count_drop_source(EdrAgentSelfDropSource source) {
  /* These counters describe intentional, exact-self filtering, not loss.
   * Child processes and job markers never seed a suppression cache. */
  s_health.agent_self_suppressed++;
  if (source == EDR_AGENT_SELF_DROP_RECORD)
    s_health.agent_self_record_suppressed++;
  else if (source == EDR_AGENT_SELF_DROP_INTEREST)
    s_health.agent_self_interest_suppressed++;
  else if (source == EDR_AGENT_SELF_DROP_DIRECT_PID)
    s_health.agent_self_direct_pid_suppressed++;
}

static int edr_policy_canary_marker(const char *s) {
  return s && s[0] && edr_contains_ci_path(s, "EDR_POLICY_CANARY_");
}

static uint64_t edr_policy_canary_ttl_ns(void) {
  return edr_env_u64_clamped("EDR_POLICY_CANARY_TTL_S", 120ULL, 30ULL, 600ULL) *
         1000000000ULL;
}

/* Canary retention is a processing-time lease. Source event time remains
 * authoritative for actor lifetimes, but must never expire this lease. */
static uint64_t edr_policy_canary_now_ns(void) {
#ifdef EDR_COLLECTOR_FILE_IO_TESTING
  if (s_policy_canary_test_now_ns) return s_policy_canary_test_now_ns;
#endif
  return edr_monotonic_ns();
}

static void edr_policy_canary_reset(void) {
  AcquireSRWLockExclusive(&s_policy_canary_lock);
  memset(s_policy_canary_pid_cache, 0, sizeof(s_policy_canary_pid_cache));
  memset(s_policy_canary_seen_ns, 0, sizeof(s_policy_canary_seen_ns));
  s_policy_canary_pid_next = 0u;
  ReleaseSRWLockExclusive(&s_policy_canary_lock);
}

static void edr_policy_canary_mark_pid(uint32_t pid, uint64_t now_ns) {
  if (pid == 0u || now_ns == 0u) {
    return;
  }
  AcquireSRWLockExclusive(&s_policy_canary_lock);
  for (uint32_t i = 0; i < EDR_POLICY_CANARY_PID_CACHE; i++) {
    if (s_policy_canary_pid_cache[i] == pid) {
      if (now_ns > s_policy_canary_seen_ns[i]) s_policy_canary_seen_ns[i] = now_ns;
      ReleaseSRWLockExclusive(&s_policy_canary_lock);
      return;
    }
  }
  uint32_t idx = s_policy_canary_pid_next++ % EDR_POLICY_CANARY_PID_CACHE;
  s_policy_canary_pid_cache[idx] = pid;
  s_policy_canary_seen_ns[idx] = now_ns;
  ReleaseSRWLockExclusive(&s_policy_canary_lock);
}

static int edr_policy_canary_pid_seen(uint32_t pid, uint64_t now_ns) {
  const uint64_t ttl_ns = edr_policy_canary_ttl_ns();
  if (pid == 0u || now_ns == 0u) {
    return 0;
  }
  AcquireSRWLockExclusive(&s_policy_canary_lock);
  for (uint32_t i = 0; i < EDR_POLICY_CANARY_PID_CACHE; i++) {
    if (s_policy_canary_pid_cache[i] != pid) {
      continue;
    }
    /* Another worker can refresh the entry after this caller captures now.
     * That newer registration is active; do not clear it as a time reversal. */
    if (now_ns <= s_policy_canary_seen_ns[i] || now_ns - s_policy_canary_seen_ns[i] <= ttl_ns) {
      ReleaseSRWLockExclusive(&s_policy_canary_lock);
      return 1;
    }
    s_policy_canary_pid_cache[i] = 0u;
    s_policy_canary_seen_ns[i] = 0u;
    ReleaseSRWLockExclusive(&s_policy_canary_lock);
    return 0;
  }
  ReleaseSRWLockExclusive(&s_policy_canary_lock);
  return 0;
}

void edr_collector_register_policy_canary_process(uint32_t pid, const char *command) {
  if (pid == 0u || !edr_policy_canary_marker(command)) {
    return;
  }
  edr_policy_canary_mark_pid(pid, edr_policy_canary_now_ns());
}

static int edr_collector_canonicalize_file_path(const char *raw, char *out, size_t out_cap);

static int edr_agent_self_suppress_interest(const EdrSensorInterestEvent *ev,
                                            const EVENT_RECORD *source, uint64_t event_ns) {
  uint64_t now;
  if (!ev || edr_collector_keep_agent_self_events()) return 0;
  now = edr_policy_canary_now_ns();
  if (edr_policy_canary_marker(ev->path) || edr_policy_canary_marker(ev->registry_path) ||
      edr_policy_canary_pid_seen(ev->pid, now) ||
      edr_policy_canary_pid_seen(ev->parent_pid, now)) {
    edr_policy_canary_mark_pid(ev->pid, now);
    return 0;
  }
  const int exact_self = edr_collector_self_identity_matches(
      &s_agent_self_identity, ev->pid, ev->process_start_key);
  int typed_mutation = 0;
  /* The canonical path and its canary decision above precede this missing
   * optional StartKey extension. Only these typed actors own the header PID. */
  if (source && event_ns && ev->path[0] &&
      ev->pid == source->EventHeader.ProcessId &&
      memcmp(&source->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE,
             sizeof(GUID)) == 0) {
    const EVENT_DESCRIPTOR *descriptor = &source->EventHeader.EventDescriptor;
    typed_mutation =
        (ev->type == EDR_EVENT_FILE_WRITE && edr_kernel_file_write_descriptor(descriptor)) ||
        (ev->type == EDR_EVENT_FILE_CREATE && edr_kernel_file_create_new_descriptor(descriptor)) ||
        (ev->type == EDR_EVENT_FILE_RENAME && descriptor->Id == 27u &&
         edr_kernel_file_mutation_path_descriptor(descriptor));
  }
  const int lifetime_self = typed_mutation && !ev->process_start_key &&
      edr_collector_self_identity_matches_file_actor(
          &s_agent_self_identity, ev->pid, event_ns, 0u);
  if (!exact_self && !lifetime_self) return 0;
  if (typed_mutation && ev->type == EDR_EVENT_FILE_RENAME) {
    char target[EDR_BR_STR_LONG], canonical_target[EDR_BR_STR_LONG];
    /* A bound old path can hide a new canary target. Inspect the same typed
     * target owner used below, only for an otherwise suppressible Agent actor.
     * CreateNew already resolved its target before entering this decision. */
    if (!edr_tdh_kernel_file_extract_mutation_path((PEVENT_RECORD)source,
                                                   target, sizeof(target)) ||
        !edr_collector_canonicalize_file_path(target, canonical_target,
                                               sizeof(canonical_target))) return 0;
    if (edr_policy_canary_marker(canonical_target)) {
      edr_policy_canary_mark_pid(ev->pid, now);
      return 0;
    }
  }
  return 1;
}

static int edr_agent_self_suppress_record(const EdrBehaviorRecord *br) {
  uint64_t now;
  if (!br || edr_collector_keep_agent_self_events()) return 0;
  now = edr_policy_canary_now_ns();
  if (edr_policy_canary_marker(br->cmdline) || edr_policy_canary_pid_seen(br->pid, now) ||
      edr_policy_canary_pid_seen(br->ppid, now)) {
    edr_policy_canary_mark_pid(br->pid, now);
    return 0;
  }
  return edr_collector_self_identity_matches(&s_agent_self_identity,
                                              br->pid, br->process_start_key);
}

static int edr_ends_with_ci(const char *s, const char *suffix) {
  if (!s || !suffix) {
    return 0;
  }
  size_t n = strlen(s);
  size_t m = strlen(suffix);
  if (m == 0u || n < m) {
    return 0;
  }
  s += n - m;
  for (size_t i = 0; i < m; i++) {
    char a = s[i];
    char b = suffix[i];
    if (a >= 'A' && a <= 'Z') {
      a = (char)(a - 'A' + 'a');
    }
    if (b >= 'A' && b <= 'Z') {
      b = (char)(b - 'A' + 'a');
    }
    if (a != b) {
      return 0;
    }
  }
  return 1;
}

static int edr_collector_valid_process_create_record(const EdrBehaviorRecord *br) {
  const char *name;
  if (!br || br->type != EDR_EVENT_PROCESS_CREATE) {
    return 1;
  }
  if (br->pid == 0u) {
    return 0;
  }
  if (!br->process_name[0] && !br->exe_path[0] && !br->cmdline[0]) {
    return 0;
  }
  name = br->process_name[0] ? br->process_name : br->exe_path;
  if (edr_ends_with_ci(name, ".dll") || edr_ends_with_ci(name, ".sys")) {
    return 0;
  }
  return 1;
}

static int edr_collector_debug_tdh_enabled(void) {
  static int cached = -1;
  if (cached < 0) {
    const char *e = getenv("EDR_TDH_DEBUG");
    cached = (e && e[0] && strcmp(e, "0") != 0) ? 1 : 0;
  }
  return cached;
}

static int edr_collector_debug_tdh_tag_allowed(const char *tag) {
  const char *filter = getenv("EDR_TDH_DEBUG_TAG");
  if (!filter || !filter[0] || strcmp(filter, "*") == 0) {
    return 1;
  }
  return tag && strstr(filter, tag) != NULL;
}

static uint64_t edr_collector_debug_tdh_limit(void) {
  static uint64_t cached;
  static int inited;
  if (!inited) {
    const char *e = getenv("EDR_TDH_DEBUG_LIMIT");
    cached = (e && e[0]) ? strtoull(e, NULL, 10) : 80ull;
    inited = 1;
  }
  return cached;
}

static void edr_collector_debug_tdh_payload(const EdrEventSlot *slot, const char *tag) {
  static uint64_t printed;
  uint64_t limit;
  if (!edr_collector_debug_tdh_enabled() || !slot || slot->size == 0u) {
    return;
  }
  if (!edr_collector_debug_tdh_tag_allowed(tag)) {
    return;
  }
  if (slot->type != EDR_EVENT_PROCESS_CREATE && slot->type != EDR_EVENT_SCRIPT_POWERSHELL &&
      slot->type != EDR_EVENT_SCRIPT_WMI) {
    return;
  }
  limit = edr_collector_debug_tdh_limit();
  if (limit != 0u && printed >= limit) {
    if (printed == limit) {
      fprintf(stderr, "[TDH DEBUG] limit reached (%llu); suppressing further TDH debug\n",
              (unsigned long long)limit);
    }
    printed++;
    return;
  }
  printed++;
  fprintf(stderr, "[TDH DEBUG] tag=%s type=%d payload:\n%.*s\n",
          tag ? tag : "unknown", (int)slot->type, (int)slot->size, (const char *)slot->data);
}

static int edr_xml_get_data_utf8(const char *xml, const char *name, char *out, size_t cap) {
  EdrSecurityXmlTextStatus status =
      edr_security_xml_get_data_utf8(xml, name, out, cap, NULL);
  return status > EDR_SECURITY_XML_TEXT_MISSING && out[0] != '\0';
}

static int edr_evt_render_xml_utf8(EVT_HANDLE event, char **out_xml) {
  DWORD used = 0;
  DWORD props = 0;
  if (!out_xml) {
    return 0;
  }
  *out_xml = NULL;
  (void)EvtRender(NULL, event, EvtRenderEventXml, 0, NULL, &used, &props);
  if (used == 0u || used > 262144u) {
    return 0;
  }
  WCHAR *wxml = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (SIZE_T)used + sizeof(WCHAR));
  if (!wxml) {
    return 0;
  }
  if (!EvtRender(NULL, event, EvtRenderEventXml, used, wxml, &used, &props)) {
    HeapFree(GetProcessHeap(), 0, wxml);
    return 0;
  }
  int need = WideCharToMultiByte(CP_UTF8, 0, wxml, -1, NULL, 0, NULL, NULL);
  if (need <= 1) {
    HeapFree(GetProcessHeap(), 0, wxml);
    return 0;
  }
  char *utf8 = (char *)malloc((size_t)need);
  if (!utf8) {
    HeapFree(GetProcessHeap(), 0, wxml);
    return 0;
  }
  WideCharToMultiByte(CP_UTF8, 0, wxml, -1, utf8, need, NULL, NULL);
  HeapFree(GetProcessHeap(), 0, wxml);
  *out_xml = utf8;
  return 1;
}

static int edr_push_slot_after_policy(EdrEventSlot *slot, const char *debug_tag) {
  if (!slot) {
    return 0;
  }
  edr_collector_debug_tdh_payload(slot, debug_tag);
  if (!(slot->type == EDR_EVENT_LOG_CLEARED ||
        slot->type == EDR_EVENT_DEFENDER_ALERT ||
        (slot->type == EDR_EVENT_SCRIPT_WMI && slot->priority == 0u && slot->p0_critical))) {
    slot->priority = edr_priority_from_utf8_payload(slot->data, slot->size);
  }
  if (!edr_collector_should_admit_slot(slot, NULL, NULL, NULL)) {
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SLOT_ADMISSION);
    return 0;
  }
  if (!edr_event_bus_try_push(s_bus, slot)) {
    s_health.queue_dropped++;
    return 0;
  }
  return 1;
}

#define EDR_REGISTRY_WATCH_MAX 32u
#define EDR_REGISTRY_WATCH_VALUE_MAX 128u
#define EDR_REGISTRY_VALUE_NAME_MAX 512u
#define EDR_REGISTRY_VALUE_DATA_MAX 1024u

typedef struct {
  char *name;
  char *data;
  DWORD type;
  uint64_t hash;
} EdrRegistryValueSnapshot;

typedef struct {
  HKEY key;
  HANDLE event;
  char path[1024];
  EdrRegistryValueSnapshot *values;
  DWORD value_count;
  int snapshot_available;
} EdrRegistryWatch;

static void edr_registry_value_data_text(DWORD type, const BYTE *data, DWORD size,
                                         char *out, size_t out_cap) {
  if (!out || out_cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!data || size == 0u) {
    return;
  }
  if (type == REG_SZ || type == REG_EXPAND_SZ) {
    char raw[EDR_REGISTRY_VALUE_DATA_MAX];
    size_t copy = size < sizeof(raw) - 1u ? (size_t)size : sizeof(raw) - 1u;
    memcpy(raw, data, copy);
    raw[copy] = '\0';
    edr_etw1_sanitize_value(out, out_cap, raw);
    return;
  }
  if (type == REG_MULTI_SZ) {
    size_t off = 0u;
    for (DWORD i = 0u; i < size && off + 1u < out_cap; ++i) {
      unsigned char c = data[i];
      if (c == '\0') {
        if (i + 1u >= size || data[i + 1u] == '\0') {
          break;
        }
        c = ';';
      }
      out[off++] = (c == '\r' || c == '\n') ? ' ' : (char)c;
    }
    out[off] = '\0';
    return;
  }
  if (type == REG_DWORD && size >= sizeof(DWORD)) {
    DWORD value = 0u;
    memcpy(&value, data, sizeof(value));
    snprintf(out, out_cap, "%lu (0x%08lX)", (unsigned long)value, (unsigned long)value);
    return;
  }
  if (type == REG_QWORD && size >= sizeof(ULONGLONG)) {
    ULONGLONG value = 0u;
    memcpy(&value, data, sizeof(value));
    snprintf(out, out_cap, "%llu (0x%016llX)",
             (unsigned long long)value, (unsigned long long)value);
    return;
  }
  {
    size_t off = 0u;
    DWORD limit = size < 128u ? size : 128u;
    for (DWORD i = 0u; i < limit && off + 3u < out_cap; ++i) {
      int n = snprintf(out + off, out_cap - off, "%02X", (unsigned)data[i]);
      if (n <= 0) {
        break;
      }
      off += (size_t)n;
    }
    if (limit < size && off + 4u < out_cap) {
      snprintf(out + off, out_cap - off, "...");
    }
  }
}

static uint64_t edr_registry_snapshot_hash(const char *name, DWORD type,
                                           const char *data) {
  uint64_t hash = 1469598103934665603ULL;
  const unsigned char *p;
  for (p = (const unsigned char *)(name ? name : ""); *p; ++p) {
    hash = (hash ^ *p) * 1099511628211ULL;
  }
  for (size_t i = 0u; i < sizeof(type); ++i) {
    hash = (hash ^ (unsigned char)((type >> (i * 8u)) & 0xffu)) *
           1099511628211ULL;
  }
  for (p = (const unsigned char *)(data ? data : ""); *p; ++p) {
    hash = (hash ^ *p) * 1099511628211ULL;
  }
  return hash;
}

static void edr_registry_snapshot_free(EdrRegistryValueSnapshot *values,
                                       DWORD count) {
  if (!values) {
    return;
  }
  for (DWORD i = 0u; i < count; ++i) {
    free(values[i].name);
    free(values[i].data);
  }
  free(values);
}

static int edr_registry_snapshot_capture(HKEY key,
                                         EdrRegistryValueSnapshot **out_values,
                                         DWORD *out_count) {
  DWORD value_total = 0u;
  DWORD max_name = 0u;
  DWORD max_data = 0u;
  DWORD cap = 0u;
  EdrRegistryValueSnapshot *values = NULL;
  char *name = NULL;
  BYTE *data = NULL;
  DWORD captured = 0u;
  if (!key || !out_values || !out_count) {
    return 0;
  }
  *out_values = NULL;
  *out_count = 0u;
  if (RegQueryInfoKeyA(key, NULL, NULL, NULL, NULL, NULL, NULL, &value_total,
                       &max_name, &max_data, NULL, NULL) != ERROR_SUCCESS) {
    return 0;
  }
  cap = value_total < EDR_REGISTRY_WATCH_VALUE_MAX
            ? value_total
            : EDR_REGISTRY_WATCH_VALUE_MAX;
  if (cap == 0u) {
    return 1;
  }
  values = (EdrRegistryValueSnapshot *)calloc(cap, sizeof(*values));
  if (!values) {
    return 0;
  }
  max_name = max_name < 1u ? 1u : max_name + 1u;
  max_data = max_data < 1u ? 1u : max_data + 1u;
  if (max_name > 4096u) max_name = 4096u;
  if (max_data > 65536u) max_data = 65536u;
  name = (char *)malloc((size_t)max_name + 1u);
  data = (BYTE *)malloc((size_t)max_data + 1u);
  if (!name || !data) {
    free(name);
    free(data);
    free(values);
    return 0;
  }
  for (DWORD i = 0u; i < value_total && captured < cap; ++i) {
    DWORD name_len = max_name;
    DWORD data_len = max_data;
    DWORD type = REG_NONE;
    memset(name, 0, (size_t)max_name + 1u);
    memset(data, 0, (size_t)max_data + 1u);
    if (RegEnumValueA(key, i, name, &name_len, NULL, &type, data, &data_len) != ERROR_SUCCESS) {
      continue;
    }
    char rendered[EDR_REGISTRY_VALUE_DATA_MAX];
    edr_registry_value_data_text(type, data, data_len, rendered,
                                 sizeof(rendered));
    values[captured].name = _strdup(name);
    values[captured].data = _strdup(rendered);
    if (!values[captured].name || !values[captured].data) {
      free(name);
      free(data);
      edr_registry_snapshot_free(values, captured + 1u);
      return 0;
    }
    values[captured].type = type;
    values[captured].hash = edr_registry_snapshot_hash(
        values[captured].name, type, values[captured].data);
    captured++;
  }
  free(name);
  free(data);
  *out_values = values;
  *out_count = captured;
  return 1;
}

static int edr_registry_snapshot_find(const EdrRegistryValueSnapshot *values,
                                      DWORD count, const char *name) {
  if (!values || !name) {
    return -1;
  }
  for (DWORD i = 0u; i < count; ++i) {
    if (_stricmp(values[i].name, name) == 0) {
      return (int)i;
    }
  }
  return -1;
}

static int edr_registry_watch_add(EdrRegistryWatch *watches, DWORD *count,
                                  HKEY root, const char *subkey,
                                  const char *display_path, REGSAM view) {
  HKEY key = NULL;
  HANDLE event = NULL;
  if (!watches || !count || *count >= EDR_REGISTRY_WATCH_MAX ||
      !subkey || !display_path) {
    return 0;
  }
  if (RegOpenKeyExA(root, subkey, 0, KEY_NOTIFY | KEY_QUERY_VALUE | view, &key) != ERROR_SUCCESS) {
    if (RegOpenKeyExA(root, subkey, 0, KEY_NOTIFY | view, &key) != ERROR_SUCCESS) {
      return 0;
    }
  }
  event = CreateEventW(NULL, FALSE, FALSE, NULL);
  if (!event || RegNotifyChangeKeyValue(key, FALSE,
                                        REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                        event, TRUE) != ERROR_SUCCESS) {
    if (event) CloseHandle(event);
    RegCloseKey(key);
    return 0;
  }
  watches[*count].key = key;
  watches[*count].event = event;
  snprintf(watches[*count].path, sizeof(watches[*count].path), "%s", display_path);
  watches[*count].snapshot_available = edr_registry_snapshot_capture(
      key, &watches[*count].values, &watches[*count].value_count);
  (*count)++;
  return 1;
}

static void edr_registry_watch_emit(const char *path, const char *value_name,
                                    const char *value_data, const char *operation,
                                    const char *detail_status) {
  EdrSensorInterestEvent interest;
  EdrEventSlot slot;
  char safe_name[EDR_REGISTRY_VALUE_NAME_MAX];
  char safe_data[EDR_REGISTRY_VALUE_DATA_MAX];
  int n;
  if (!path || !path[0] || !s_bus) {
    return;
  }
  s_health.registry_provider_events++;
  s_health.registry_unattributed_events++;
  memset(&interest, 0, sizeof(interest));
  interest.type = EDR_EVENT_REG_SET_VALUE;
  snprintf(interest.provider, sizeof(interest.provider), "%s", "regnotify");
  snprintf(interest.path, sizeof(interest.path), "%s", path);
  snprintf(interest.registry_path, sizeof(interest.registry_path), "%s", path);
  if (!edr_sensor_interest_should_admit(&interest)) {
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SENSOR_INTEREST);
    return;
  }

  memset(&slot, 0, sizeof(slot));
  edr_etw1_sanitize_value(safe_name, sizeof(safe_name), value_name);
  edr_etw1_sanitize_value(safe_data, sizeof(safe_data), value_data);
  slot.timestamp_ns = edr_unix_ns();
  slot.type = operation && strcmp(operation, "delete_value") == 0
                  ? EDR_EVENT_REG_DELETE_KEY
                  : EDR_EVENT_REG_SET_VALUE;
  slot.priority = 0u;
  /* Only a successful enum-derived SetValue snapshot proves a value name.
   * Baseline/unavailable notifications carry no observation. */
  slot.registry_name_observation = edr_registry_captured_name_observation(
      value_name, safe_name, operation && !strcmp(operation, "set_value") &&
      detail_status && !strcmp(detail_status, "captured"));
  n = snprintf((char *)slot.data, sizeof(slot.data),
               "ETW1\nprov=regnotify_snapshot\npid=0\nregkey=%s\nregname=%s\n"
               "regdata=%s\nregop=%s\nregistry_source=regnotify_snapshot\n"
               "registry_attribution=unavailable\nregistry_detail_status=%s\n",
               path, safe_name, safe_data,
               operation && operation[0] ? operation : "change_notify",
               detail_status && detail_status[0] ? detail_status : "captured");
  if (n <= 0 || (size_t)n >= sizeof(slot.data)) {
    s_health.registry_payload_missing++;
    return;
  }
  slot.size = (uint32_t)n + 1u;
  if (edr_push_slot_after_policy(&slot, "regnotify")) {
    s_health.registry_events_admitted++;
  }
}

static void edr_registry_watch_process(EdrRegistryWatch *watch) {
  EdrRegistryValueSnapshot *next = NULL;
  DWORD next_count = 0u;
  if (!watch) {
    return;
  }
  if (!edr_registry_snapshot_capture(watch->key, &next, &next_count)) {
    edr_registry_snapshot_free(next, next_count);
    edr_registry_watch_emit(watch->path, "", "", "change_notify", "snapshot_unavailable");
    return;
  }
  if (!watch->snapshot_available) {
    edr_registry_snapshot_free(watch->values, watch->value_count);
    watch->values = next;
    watch->value_count = next_count;
    watch->snapshot_available = 1;
    edr_registry_watch_emit(watch->path, "", "", "change_notify", "baseline_initialized");
    return;
  }
  for (DWORD i = 0u; i < next_count; ++i) {
    int old_idx = edr_registry_snapshot_find(watch->values, watch->value_count, next[i].name);
    if (old_idx < 0 || watch->values[old_idx].hash != next[i].hash ||
        watch->values[old_idx].type != next[i].type ||
        strcmp(watch->values[old_idx].data, next[i].data) != 0) {
      edr_registry_watch_emit(watch->path, next[i].name, next[i].data,
                              "set_value", "captured");
    }
  }
  for (DWORD i = 0u; i < watch->value_count; ++i) {
    if (edr_registry_snapshot_find(next, next_count, watch->values[i].name) < 0) {
      edr_registry_watch_emit(watch->path, watch->values[i].name,
                              watch->values[i].data, "delete_value", "captured");
    }
  }
  edr_registry_snapshot_free(watch->values, watch->value_count);
  watch->values = next;
  watch->value_count = next_count;
}

static DWORD WINAPI edr_registry_watch_thread_main(void *arg) {
  EdrRegistryWatch watches[EDR_REGISTRY_WATCH_MAX];
  HANDLE wait_handles[EDR_REGISTRY_WATCH_MAX + 1u];
  DWORD count = 0u;
  DWORD wait_count;
  (void)arg;
  memset(watches, 0, sizeof(watches));
  memset(wait_handles, 0, sizeof(wait_handles));

  (void)edr_registry_watch_add(watches, &count, HKEY_LOCAL_MACHINE,
      "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY);
  (void)edr_registry_watch_add(watches, &count, HKEY_LOCAL_MACHINE,
      "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
      "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", KEY_WOW64_64KEY);
  (void)edr_registry_watch_add(watches, &count, HKEY_LOCAL_MACHINE,
      "Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run",
      "HKLM\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", KEY_WOW64_64KEY);
  (void)edr_registry_watch_add(watches, &count, HKEY_LOCAL_MACHINE,
      "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
      "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run", KEY_WOW64_64KEY);

  HKEY users = NULL;
  if (RegOpenKeyExA(HKEY_USERS, "", 0, KEY_ENUMERATE_SUB_KEYS, &users) == ERROR_SUCCESS) {
    for (DWORD i = 0u; count + 2u < EDR_REGISTRY_WATCH_MAX; ++i) {
      char sid[256];
      DWORD sid_len = (DWORD)sizeof(sid);
      if (RegEnumKeyExA(users, i, sid, &sid_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) {
        break;
      }
      if ((strcmp(sid, ".DEFAULT") != 0 && strncmp(sid, "S-1-5-", 6u) != 0) || strstr(sid, "_Classes") != NULL) {
        continue;
      }
      char subkey[768];
      char display[1024];
      snprintf(subkey, sizeof(subkey), "%s\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", sid);
      snprintf(display, sizeof(display), "HKU\\%s\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", sid);
      (void)edr_registry_watch_add(watches, &count, HKEY_USERS, subkey, display, 0);
      snprintf(subkey, sizeof(subkey), "%s\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", sid);
      snprintf(display, sizeof(display), "HKU\\%s\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", sid);
      (void)edr_registry_watch_add(watches, &count, HKEY_USERS, subkey, display, 0);
    }
    RegCloseKey(users);
  }

  wait_handles[0] = s_registry_watch_stop_event;
  for (DWORD i = 0u; i < count; ++i) {
    wait_handles[i + 1u] = watches[i].event;
  }
  wait_count = count + 1u;
  while (s_registry_watch_stop_event && wait_count > 1u) {
    DWORD wr = WaitForMultipleObjects(wait_count, wait_handles, FALSE, INFINITE);
    if (wr == WAIT_OBJECT_0) {
      break;
    }
    if (wr >= WAIT_OBJECT_0 + 1u && wr < WAIT_OBJECT_0 + wait_count) {
      DWORD idx = wr - WAIT_OBJECT_0 - 1u;
      if (RegNotifyChangeKeyValue(watches[idx].key, FALSE,
                                  REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                  watches[idx].event, TRUE) != ERROR_SUCCESS) {
        break;
      }
      edr_registry_watch_process(&watches[idx]);
      continue;
    }
    break;
  }
  for (DWORD i = 0u; i < count; ++i) {
    if (watches[i].event) CloseHandle(watches[i].event);
    if (watches[i].key) RegCloseKey(watches[i].key);
    edr_registry_snapshot_free(watches[i].values, watches[i].value_count);
  }
  return 0u;
}

static int edr_start_registry_watch(void) {
  s_registry_watch_stop_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!s_registry_watch_stop_event) {
    return 0;
  }
  s_registry_watch_thread = CreateThread(NULL, 0, edr_registry_watch_thread_main,
                                          NULL, 0, &s_registry_watch_thread_id);
  if (!s_registry_watch_thread) {
    CloseHandle(s_registry_watch_stop_event);
    s_registry_watch_stop_event = NULL;
    return 0;
  }
  return 1;
}

static unsigned edr_xml_event_id(const char *xml) {
  const char *p;
  if (!xml) {
    return 0u;
  }
  p = strstr(xml, "<EventID");
  if (!p) {
    return 0u;
  }
  p = strchr(p, '>');
  if (!p) {
    return 0u;
  }
  return (unsigned)strtoul(p + 1, NULL, 10);
}

static void edr_security_emit_registry_4657(const char *xml, uint64_t event_time_ns) {
  EdrEventSlot slot;
  int has_process_id;
  s_health.security_4657_received++;
  if (!event_time_ns) {
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SECURITY_RENDER);
    return;
  }
  EdrSecurity4657SlotResult result =
      edr_security_build_registry_4657(xml, event_time_ns, &slot, &has_process_id);
  if (result == EDR_SECURITY_4657_UNSUPPORTED) {
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SECURITY_UNSUPPORTED);
    return;
  }
  if (result == EDR_SECURITY_4657_PAYLOAD_MISSING) {
    s_health.registry_payload_missing++;
    return;
  }
  s_health.registry_provider_events++;
  if (has_process_id) {
    s_health.registry_attributed_events++;
  } else {
    s_health.registry_unattributed_events++;
  }
  s_health.security_audit_visible = 1;
  if (edr_push_slot_after_policy(&slot, "security_4657")) {
    s_health.registry_events_admitted++;
  }
}

static int edr_security_identity_value_present(const char *value) {
  const char *end;
  if (!value) return 0;
  while (*value == ' ' || *value == '\t' || *value == '\r' || *value == '\n') value++;
  end = value + strlen(value);
  while (end > value && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\r' || end[-1] == '\n')) end--;
  return end > value && !(end == value + 1 && value[0] == '-');
}

static int edr_security_target_sid_present(const char *value) {
  return edr_security_identity_value_present(value) &&
         _stricmp(value, "S-1-0-0") != 0;
}

static int edr_security_target_logon_present(const char *value) {
  return edr_security_identity_value_present(value) &&
         _stricmp(value, "0x0") != 0 && strcmp(value, "0") != 0;
}

static int edr_4624_machine_noise_should_coalesce(const EdrSecurity4624Event *ev,
                                                  uint64_t event_time_ns) {
  /* Per THR-001/010/014/018/020/022/032: keep LogonType 2/10 and remote
   * LogonType 3 with distinct TargetLogonId; coalesce only machine-account
   * ($-suffix) or loopback LogonType 3 noise within 60s. */
  if (!ev || ev->logon_type != 3u) return 0;
  size_t ulen = strlen(ev->target_username);
  int is_machine = (ulen > 0u && ev->target_username[ulen - 1u] == '$');
  int is_loopback = (!ev->ip_address[0] || strcmp(ev->ip_address, "-") == 0 ||
                     strcmp(ev->ip_address, "127.0.0.1") == 0 ||
                     strcmp(ev->ip_address, "::1") == 0);
  if (!is_machine && !is_loopback) return 0;
  typedef struct {
    char sid[128];
    char ip[64];
    uint64_t last_ns;
  } LogonNoiseSlot;
  static LogonNoiseSlot s_noise[64];
  static SRWLOCK s_noise_lock = SRWLOCK_INIT;
  uint64_t now = event_time_ns ? event_time_ns : edr_monotonic_ns();
  AcquireSRWLockExclusive(&s_noise_lock);
  size_t oldest = 0u;
  uint64_t oldest_ns = UINT64_MAX;
  for (size_t i = 0u; i < 64u; ++i) {
    if (s_noise[i].last_ns < oldest_ns) {
      oldest_ns = s_noise[i].last_ns;
      oldest = i;
    }
    if (s_noise[i].last_ns && now >= s_noise[i].last_ns &&
        now - s_noise[i].last_ns < 60000000000ULL &&
        strcmp(s_noise[i].sid, ev->target_user_sid) == 0 &&
        strcmp(s_noise[i].ip, ev->ip_address) == 0) {
      ReleaseSRWLockExclusive(&s_noise_lock);
      return 1;
    }
  }
  snprintf(s_noise[oldest].sid, sizeof(s_noise[oldest].sid), "%s", ev->target_user_sid);
  snprintf(s_noise[oldest].ip, sizeof(s_noise[oldest].ip), "%s", ev->ip_address);
  s_noise[oldest].last_ns = now;
  ReleaseSRWLockExclusive(&s_noise_lock);
  return 0;
}

static void edr_persistence_emit_4624(const char *xml, uint64_t event_time_ns,
                                      uint32_t event_id) {
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = (event_id == 4624u) ? EDR_EVENT_AUTH_LOGIN : EDR_EVENT_AUTH_LOGOUT;
  slot.priority = 1u;
  slot.p0_critical = 1u;
  if (event_id == 4624u) {
    EdrSecurity4624Event ev;
    if (edr_security_parse_4624(xml, &ev) != 0) return;
    if (edr_4624_machine_noise_should_coalesce(&ev, slot.timestamp_ns)) return;
    memcpy(slot.data, "ETW1\nprov=sec\neid=4624\nop=0\n",
           sizeof("ETW1\nprov=sec\neid=4624\nop=0\n"));
    slot.size = (uint32_t)strlen((const char *)slot.data);
    char lt[16];
    snprintf(lt, sizeof(lt), "%u", ev.logon_type);
    (void)edr_collector_slot_append_kv(&slot, "logon_type", lt);
    if (ev.target_logon_id[0]) (void)edr_collector_slot_append_kv(&slot, "target_logon_id", ev.target_logon_id);
    if (ev.target_user_sid[0]) (void)edr_collector_slot_append_kv(&slot, "target_user_sid", ev.target_user_sid);
    if (ev.target_username[0]) (void)edr_collector_slot_append_kv(&slot, "user", ev.target_username);
    if (ev.target_domain[0]) (void)edr_collector_slot_append_kv(&slot, "user_domain", ev.target_domain);
    if (ev.ip_address[0] && strcmp(ev.ip_address, "-") != 0)
      (void)edr_collector_slot_append_kv(&slot, "src", ev.ip_address);
    if (ev.subject_logon_id[0])
      (void)edr_collector_slot_append_kv(&slot, "creator_logon_id", ev.subject_logon_id);
    if (ev.truncated) (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
    s_health.security_4624_received++;
  } else {
    char lid[64] = "";
    (void)edr_security_xml_get_data_utf8(xml, "TargetLogonId", lid, sizeof(lid), NULL);
    snprintf((char *)slot.data, sizeof(slot.data), "ETW1\nprov=sec\neid=%u\nop=0\n", event_id);
    slot.size = (uint32_t)strlen((const char *)slot.data);
    if (lid[0]) (void)edr_collector_slot_append_kv(&slot, "target_logon_id", lid);
  }
  (void)edr_push_slot_after_policy(&slot, "security_auth");
}

static void edr_persistence_emit_4625(const char *xml, uint64_t event_time_ns) {
  EdrSecurity4625Event ev;
  if (edr_security_parse_4625(xml, &ev) != 0) return;
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = EDR_EVENT_AUTH_FAILED;
  slot.priority = 0u;
  slot.p0_critical = 1u;
  memcpy(slot.data, "ETW1\nprov=sec\neid=4625\nop=0\n",
         sizeof("ETW1\nprov=sec\neid=4625\nop=0\n"));
  slot.size = (uint32_t)strlen((const char *)slot.data);
  char lt[16];
  snprintf(lt, sizeof(lt), "%u", ev.logon_type);
  (void)edr_collector_slot_append_kv(&slot, "logon_type", lt);
  if (ev.target_username[0]) (void)edr_collector_slot_append_kv(&slot, "user", ev.target_username);
  if (ev.target_domain[0]) (void)edr_collector_slot_append_kv(&slot, "user_domain", ev.target_domain);
  if (ev.ip_address[0] && strcmp(ev.ip_address, "-") != 0)
    (void)edr_collector_slot_append_kv(&slot, "src", ev.ip_address);
  if (ev.status[0]) (void)edr_collector_slot_append_kv(&slot, "status", ev.status);
  if (ev.sub_status[0]) (void)edr_collector_slot_append_kv(&slot, "sub_status", ev.sub_status);
  if (ev.subject_logon_id[0])
    (void)edr_collector_slot_append_kv(&slot, "creator_logon_id", ev.subject_logon_id);
  if (ev.truncated) (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
  s_health.security_4625_received++;
  (void)edr_push_slot_after_policy(&slot, "security_4625");
}

static void edr_persistence_emit_4648(const char *xml, uint64_t event_time_ns) {
  EdrSecurity4648Event ev;
  if (edr_security_parse_4648(xml, &ev) != 0) return;
  if (ev.target_server_name[0] &&
      (_stricmp(ev.target_server_name, "localhost") == 0 || strcmp(ev.target_server_name, "127.0.0.1") == 0)) {
    return;
  }
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = EDR_EVENT_AUTH_LOGIN;
  slot.priority = 0u;
  slot.p0_critical = 1u;
  memcpy(slot.data, "ETW1\nprov=sec\neid=4648\nop=0\n",
         sizeof("ETW1\nprov=sec\neid=4648\nop=0\n"));
  slot.size = (uint32_t)strlen((const char *)slot.data);
  (void)edr_collector_slot_append_kv(&slot, "explicit_cred", "1");
  if (ev.target_username[0]) (void)edr_collector_slot_append_kv(&slot, "user", ev.target_username);
  if (ev.target_domain[0]) (void)edr_collector_slot_append_kv(&slot, "user_domain", ev.target_domain);
  if (ev.target_server_name[0]) (void)edr_collector_slot_append_kv(&slot, "target_server", ev.target_server_name);
  if (ev.ip_address[0] && strcmp(ev.ip_address, "-") != 0)
    (void)edr_collector_slot_append_kv(&slot, "src", ev.ip_address);
  if (ev.subject_logon_id[0]) (void)edr_collector_slot_append_kv(&slot, "creator_logon_id", ev.subject_logon_id);
  if (ev.process_name[0]) (void)edr_collector_slot_append_kv(&slot, "img", ev.process_name);
  if (ev.truncated) (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
  s_health.security_4648_received++;
  (void)edr_push_slot_after_policy(&slot, "security_4648");
}

static void edr_persistence_emit_4672(const char *xml, uint64_t event_time_ns) {
  EdrSecurity4672Event ev;
  if (edr_security_parse_4672(xml, &ev) != 0) return;
  if (!strcmp(ev.subject_user_sid, "S-1-5-18") || !strcmp(ev.subject_user_sid, "S-1-5-19") ||
      !strcmp(ev.subject_user_sid, "S-1-5-20")) {
    return;
  }
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = EDR_EVENT_AUTH_PRIVILEGE_ESC;
  slot.priority = 1u;
  slot.p0_critical = 1u;
  memcpy(slot.data, "ETW1\nprov=sec\neid=4672\nop=0\n",
         sizeof("ETW1\nprov=sec\neid=4672\nop=0\n"));
  slot.size = (uint32_t)strlen((const char *)slot.data);
  if (ev.subject_username[0]) (void)edr_collector_slot_append_kv(&slot, "user", ev.subject_username);
  if (ev.subject_domain[0]) (void)edr_collector_slot_append_kv(&slot, "user_domain", ev.subject_domain);
  if (ev.subject_user_sid[0]) (void)edr_collector_slot_append_kv(&slot, "user_sid", ev.subject_user_sid);
  if (ev.subject_logon_id[0]) (void)edr_collector_slot_append_kv(&slot, "logon_id", ev.subject_logon_id);
  if (ev.privilege_list[0]) (void)edr_collector_slot_append_kv(&slot, "privileges", ev.privilege_list);
  if (ev.truncated) (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
  s_health.security_4672_received++;
  (void)edr_push_slot_after_policy(&slot, "security_4672");
}

static void edr_persistence_emit_service(const char *xml, uint64_t event_time_ns,
                                         int is_7045) {
  EdrSecurityServiceInstallEvent ev;
  if (edr_security_parse_service_install(xml, is_7045, &ev) != 0) return;
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = EDR_EVENT_SERVICE_CREATE;
  slot.priority = 0u;
  slot.p0_critical = 1u;
  snprintf((char *)slot.data, sizeof(slot.data), "ETW1\nprov=%s\neid=%u\nop=0\n",
           is_7045 ? "sys" : "sec", is_7045 ? 7045u : 4697u);
  slot.size = (uint32_t)strlen((const char *)slot.data);
  (void)edr_collector_slot_append_kv(&slot, "service_name", ev.service_name);
  if (ev.image_path[0]) (void)edr_collector_slot_append_kv(&slot, "service_image", ev.image_path);
  if (ev.service_type[0]) (void)edr_collector_slot_append_kv(&slot, "service_type", ev.service_type);
  if (ev.start_type[0]) (void)edr_collector_slot_append_kv(&slot, "start_type", ev.start_type);
  if (ev.account_name[0]) (void)edr_collector_slot_append_kv(&slot, "user", ev.account_name);
  if (ev.subject_logon_id[0]) (void)edr_collector_slot_append_kv(&slot, "logon_id", ev.subject_logon_id);
  if (ev.subject_user_sid[0]) (void)edr_collector_slot_append_kv(&slot, "user_sid", ev.subject_user_sid);
  if (ev.truncated) (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
  if (is_7045) s_health.system_7045_received++;
  else s_health.security_4697_received++;
  (void)edr_push_slot_after_policy(&slot, is_7045 ? "system_7045" : "security_4697");
}

static void edr_persistence_emit_task(const char *xml, uint64_t event_time_ns,
                                      uint32_t event_id, const char *prov) {
  EdrSecurityTaskEvent ev;
  if (edr_security_parse_task_event(xml, event_id, &ev) != 0) return;
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_time_ns ? event_time_ns : edr_monotonic_ns();
  slot.type = EDR_EVENT_SCHEDULED_TASK_CREATE;
  slot.priority = 0u;
  slot.p0_critical = 1u;
  snprintf((char *)slot.data, sizeof(slot.data), "ETW1\nprov=%s\neid=%u\nop=0\n",
           prov, event_id);
  slot.size = (uint32_t)strlen((const char *)slot.data);
  (void)edr_collector_slot_append_kv(&slot, "task_name", ev.task_name);
  (void)edr_collector_slot_append_kv(&slot, "task_op", ev.op);
  if (ev.task_instance_id[0])
    (void)edr_collector_slot_append_kv(&slot, "task_instance_id", ev.task_instance_id);
  if (ev.action_command[0])
    (void)edr_collector_slot_append_kv(&slot, "task_action", ev.action_command);
  if (ev.task_content_sha256[0])
    (void)edr_collector_slot_append_kv(&slot, "task_content_sha256", ev.task_content_sha256);
  if (ev.subject_logon_id[0])
    (void)edr_collector_slot_append_kv(&slot, "logon_id", ev.subject_logon_id);
  if (ev.subject_user_sid[0])
    (void)edr_collector_slot_append_kv(&slot, "user_sid", ev.subject_user_sid);
  if (ev.truncated)
    (void)edr_collector_slot_append_kv(&slot, "source_truncated", "1");
  if (strcmp(prov, "sec") == 0) s_health.security_4698_received++;
  else s_health.task_sched_received++;
  (void)edr_push_slot_after_policy(&slot, prov);
}

static void edr_persistence_emit_log_cleared(const char *xml, uint64_t event_time_ns,
                                             uint32_t event_id, const char *default_channel) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_log_cleared_slot(xml, event_id, default_channel, ts, &slot) != 0)
    return;
  s_health.log_cleared_received++;
  (void)edr_push_slot_after_policy(&slot, event_id == 1102u ? "sec_1102" : "sys_104");
}

static void edr_persistence_emit_wmi_5861(const char *xml, uint64_t event_time_ns) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_wmi_5861_slot(xml, ts, &slot) != 0) return;
  s_health.wmi_5861_received++;
  (void)edr_push_slot_after_policy(&slot, "wmi_5861");
}

static void edr_persistence_emit_defender(const char *xml, uint64_t event_time_ns,
                                          uint32_t event_id) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_defender_slot(xml, event_id, ts, &slot) != 0) return;
  s_health.defender_received++;
  (void)edr_push_slot_after_policy(&slot, "defender");
}

static void edr_persistence_emit_wfp_5447(const char *xml, uint64_t event_time_ns) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_wfp_5447_slot(xml, ts, &slot) != 0) return;
  (void)edr_push_slot_after_policy(&slot, "sec_5447");
}

static void edr_persistence_emit_wfp_5157(const char *xml, uint64_t event_time_ns) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_wfp_5157_slot(xml, ts, &slot) != 0) return;
  (void)edr_push_slot_after_policy(&slot, "sec_5157");
}

static void edr_persistence_emit_smb_share(const char *xml, uint64_t event_time_ns,
                                           uint32_t event_id) {
  EdrEventSlot slot;
  uint64_t ts = event_time_ns ? event_time_ns : edr_monotonic_ns();
  if (edr_security_build_smb_share_slot(xml, event_id, ts, &slot) != 0) return;
  (void)edr_push_slot_after_policy(&slot, event_id == 5140u ? "sec_5140" : "sec_5145");
}

static DWORD WINAPI edr_security_persistence_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                                      PVOID user_context,
                                                      EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  unsigned eid = edr_xml_event_id(xml);
  if (eid == 4624u || eid == 4634u || eid == 4647u) {
    edr_persistence_emit_4624(xml, ts, eid);
  } else if (eid == 4625u) {
    edr_persistence_emit_4625(xml, ts);
  } else if (eid == 4648u) {
    edr_persistence_emit_4648(xml, ts);
  } else if (eid == 4672u) {
    edr_persistence_emit_4672(xml, ts);
  } else if (eid == 4697u) {
    edr_persistence_emit_service(xml, ts, 0);
  } else if (eid == 4698u || eid == 4702u || eid == 4699u) {
    edr_persistence_emit_task(xml, ts, eid, "sec");
  } else if (eid == 1102u) {
    edr_persistence_emit_log_cleared(xml, ts, eid, "Security");
  } else if (eid == 5447u) {
    edr_persistence_emit_wfp_5447(xml, ts);
  } else if (eid == 5157u) {
    edr_persistence_emit_wfp_5157(xml, ts);
  } else if (eid == 5140u || eid == 5145u) {
    edr_persistence_emit_smb_share(xml, ts, eid);
  }
  free(xml);
  return ERROR_SUCCESS;
}

static DWORD WINAPI edr_system_service_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                                PVOID user_context,
                                                EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  unsigned eid = edr_xml_event_id(xml);
  if (eid == 7045u) {
    edr_persistence_emit_service(xml, ts, 1);
  } else if (eid == 104u) {
    edr_persistence_emit_log_cleared(xml, ts, eid, NULL);
  }
  free(xml);
  return ERROR_SUCCESS;
}

static DWORD WINAPI edr_task_sched_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                            PVOID user_context,
                                            EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  unsigned eid = edr_xml_event_id(xml);
  if (eid == 100u || eid == 106u || eid == 140u || eid == 141u ||
      eid == 200u || eid == 201u) {
    edr_persistence_emit_task(xml, ts, eid, "tasksched");
  }
  free(xml);
  return ERROR_SUCCESS;
}

static DWORD WINAPI edr_wmi_activity_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                              PVOID user_context,
                                              EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  if (edr_xml_event_id(xml) == 5861u) {
    edr_persistence_emit_wmi_5861(xml, ts);
  }
  free(xml);
  return ERROR_SUCCESS;
}

static DWORD WINAPI edr_defender_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                          PVOID user_context,
                                          EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  unsigned eid = edr_xml_event_id(xml);
  if (eid == 1116u || eid == 1117u || eid == 5001u ||
      eid == 5007u || eid == 5010u || eid == 5012u) {
    edr_persistence_emit_defender(xml, ts, eid);
  }
  free(xml);
  return ERROR_SUCCESS;
}

static void edr_ps_4104_init(void) {
  edr_ps4104_reassembler_init(&s_ps4104_reassembler);
  edr_ps4104_bind_windows(&s_ps4104_reassembler);
}

static DWORD WINAPI edr_ps_4104_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                          PVOID user_context,
                                          EVT_HANDLE event) {
  (void)user_context;
  if (action != EvtSubscribeActionDeliver || !s_bus || !event) return ERROR_SUCCESS;
  DWORD time_err = ERROR_SUCCESS;
  uint64_t ts = edr_security_event_time_ns(event, &time_err);
  uint64_t now_ns = edr_monotonic_ns();
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) return ERROR_SUCCESS;
  if (edr_xml_event_id(xml) == 4104u) {
    EdrEventSlot slot;
    int result = edr_ps4104_process_xml(&s_ps4104_reassembler, xml, ts, now_ns, &slot);
    if (result == 1) {
      if (!ts) slot.timestamp_ns = now_ns;
      s_health.ps_4104_received++;
      if (!edr_push_slot_after_policy(&slot, "ps_4104"))
        edr_behavior_release_ps4104(slot.ps4104_single.original_ticket);
    } else if (result < 0) {
      static volatile LONG failures;
      DWORD count = (DWORD)InterlockedIncrement(&failures);
      if (count <= 3u || (count & (count - 1u)) == 0u) {
        fprintf(stderr, "[collector] ps_4104_reassembly_rejected result=%d count=%lu\n",
                result, (unsigned long)count);
      }
    }
  }
  free(xml);
  return ERROR_SUCCESS;
}

static DWORD WINAPI edr_security_eventlog_callback(EVT_SUBSCRIBE_NOTIFY_ACTION action,
                                                   PVOID user_context,
                                                   EVT_HANDLE event) {
  (void)user_context;
  if (!s_bus || !edr_security_subscription_deliver(&s_security_delivery, action, event)) {
    return ERROR_SUCCESS;
  }
  DWORD time_error = ERROR_SUCCESS;
  uint64_t security_event_time_ns = edr_security_event_time_ns(event, &time_error);
  if (!security_event_time_ns) {
    static volatile LONG failures;
    DWORD count = (DWORD)InterlockedIncrement(&failures);
    if (count <= 3u || (count & (count - 1u)) == 0u) {
      fprintf(stderr, "[collector] security_event_time_unavailable error=%lu count=%lu; correlation withheld\n",
              (unsigned long)time_error, (unsigned long)count);
    }
  }
  char *xml = NULL;
  if (!edr_evt_render_xml_utf8(event, &xml)) {
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SECURITY_RENDER);
    return ERROR_SUCCESS;
  }
  {
    unsigned event_id = edr_xml_event_id(xml);
    if (event_id == 4657u) {
      edr_security_emit_registry_4657(xml, security_event_time_ns);
      free(xml);
      return ERROR_SUCCESS;
    }
    if (event_id != 4688u) {
      free(xml);
      edr_collector_note_drop(EDR_COLLECTOR_DROP_SECURITY_UNSUPPORTED);
      return ERROR_SUCCESS;
    }
    s_health.security_4688_received++;
  }
  char img[1024];
  char cmd[EDR_BR_STR_LONG];
  char epid[64];
  char ppid[64];
  char user[256];
  char domain[256];
  char user_sid[256];
  char logon_id[64];
  char creator_user[256];
  char creator_domain[256];
  char creator_sid[256];
  char creator_logon_id[64];
  char parent_img[1024];
  char integrity[256];
  char token_elev[64];
  size_t cmd_source_length = 0u;
  EdrSecurityXmlTextStatus cmd_status;
  (void)edr_xml_get_data_utf8(xml, "NewProcessName", img, sizeof(img));
  cmd_status = edr_security_xml_get_data_utf8(xml, "CommandLine", cmd, sizeof(cmd),
                                               &cmd_source_length);
  (void)edr_xml_get_data_utf8(xml, "NewProcessId", epid, sizeof(epid));
  (void)edr_xml_get_data_utf8(xml, "ProcessId", ppid, sizeof(ppid));
  (void)edr_xml_get_data_utf8(xml, "SubjectUserName", creator_user, sizeof(creator_user));
  (void)edr_xml_get_data_utf8(xml, "SubjectDomainName", creator_domain, sizeof(creator_domain));
  (void)edr_xml_get_data_utf8(xml, "SubjectUserSid", creator_sid, sizeof(creator_sid));
  (void)edr_xml_get_data_utf8(xml, "SubjectLogonId", creator_logon_id, sizeof(creator_logon_id));
  (void)edr_xml_get_data_utf8(xml, "TargetUserName", user, sizeof(user));
  (void)edr_xml_get_data_utf8(xml, "TargetDomainName", domain, sizeof(domain));
  (void)edr_xml_get_data_utf8(xml, "TargetUserSid", user_sid, sizeof(user_sid));
  (void)edr_xml_get_data_utf8(xml, "TargetLogonId", logon_id, sizeof(logon_id));
  (void)edr_xml_get_data_utf8(xml, "ParentProcessName", parent_img, sizeof(parent_img));
  (void)edr_xml_get_data_utf8(xml, "MandatoryLabel", integrity, sizeof(integrity));
  (void)edr_xml_get_data_utf8(xml, "TokenElevationType", token_elev, sizeof(token_elev));
  free(xml);
  /* Security 4688 has no ProcessStartKey. It cannot establish self ownership
   * from a PID, parent, name or command; retain it for kernel correlation. */

  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  /* Security 4688's recorded timestamp, not delivery time, participates in
   * a bounded kernel correlation.  Missing timestamp is source-only. */
  slot.timestamp_ns = security_event_time_ns;
  slot.type = EDR_EVENT_PROCESS_CREATE;
  slot.consumed = false;
  memcpy(slot.data, "ETW1\nprov=sec\neid=4688\nop=0\n", sizeof("ETW1\nprov=sec\neid=4688\nop=0\n"));
  slot.size = (uint32_t)strlen((const char *)slot.data) + 1u;
  EdrSlotKvResult rp = edr_collector_slot_append_kv(&slot, "pid", epid[0] ? epid : "0");
  EdrSlotKvResult re = edr_collector_slot_append_kv(&slot, "epid", epid);
  EdrSlotKvResult rpp = edr_collector_slot_append_kv(&slot, "ppid", ppid);
  EdrSlotKvResult identity[] = {
    edr_collector_slot_append_kv(&slot, "user_sid", user_sid), edr_collector_slot_append_kv(&slot, "user", user),
    edr_collector_slot_append_kv(&slot, "user_domain", domain), edr_collector_slot_append_kv(&slot, "logon_id", logon_id),
    edr_collector_slot_append_kv(&slot, "creator_sid", creator_sid), edr_collector_slot_append_kv(&slot, "creator_user", creator_user),
    edr_collector_slot_append_kv(&slot, "creator_domain", creator_domain), edr_collector_slot_append_kv(&slot, "creator_logon_id", creator_logon_id)};
  EdrSlotKvResult ri = edr_collector_slot_append_kv(&slot, "img", img);
  EdrSlotKvResult optional[] = {
    edr_collector_slot_append_kv(&slot, "parent_img", parent_img), edr_collector_slot_append_kv(&slot, "integrity", integrity),
    edr_collector_slot_append_kv(&slot, "token_elevation", token_elev)};
  int cmd_source_truncated =
      cmd_status == EDR_SECURITY_XML_TEXT_TRUNCATED || cmd_source_length >= sizeof(cmd);
  EdrSlotKvResult source_status = edr_collector_slot_append_kv(
      &slot, "source_completeness", cmd_source_truncated ? "TRUNCATED" : "ENRICHMENT_ONLY");
  EdrSlotKvResult source_fields = cmd_source_truncated
      ? edr_collector_slot_append_kv(&slot, "source_truncated_fields", "source.cmdline")
      : EDR_SLOT_KV_EMPTY;
  EdrSlotKvResult rc = edr_collector_slot_append_kv(&slot, "cmd", cmd);
  if (cmd[0] && rc != EDR_SLOT_KV_APPENDED && !cmd_source_truncated) {
    source_fields = edr_collector_slot_append_kv(
        &slot, "source_truncated_fields", "source.cmdline");
    source_status = edr_collector_slot_append_kv(&slot, "source_completeness", "TRUNCATED");
    cmd_source_truncated = 1;
  }
  if (rp != EDR_SLOT_KV_APPENDED || re != EDR_SLOT_KV_APPENDED || rpp != EDR_SLOT_KV_APPENDED ||
      source_status != EDR_SLOT_KV_APPENDED ||
      (cmd_source_truncated && source_fields != EDR_SLOT_KV_APPENDED) ||
      (ri != EDR_SLOT_KV_APPENDED && rc != EDR_SLOT_KV_APPENDED)) {
    s_health.security_4688_required_overflow_dropped++; edr_collector_note_drop(EDR_COLLECTOR_DROP_SECURITY_OVERFLOW); return ERROR_SUCCESS;
  }
  int degraded = cmd_source_truncated;
  for (size_t oi = 0; oi < sizeof(identity)/sizeof(identity[0]); oi++) if (identity[oi] == EDR_SLOT_KV_NO_SPACE || identity[oi] == EDR_SLOT_KV_VALUE_TOO_LONG) { degraded = 1; s_health.security_4688_identity_capacity_omitted_fields++; }
  for (size_t oi = 0; oi < sizeof(optional)/sizeof(optional[0]); oi++) if (optional[oi] == EDR_SLOT_KV_NO_SPACE || optional[oi] == EDR_SLOT_KV_VALUE_TOO_LONG) degraded = 1;
  if (cmd_source_truncated || ri == EDR_SLOT_KV_VALUE_TOO_LONG || rc == EDR_SLOT_KV_VALUE_TOO_LONG) s_health.security_4688_values_rejected++;
  if (edr_security_target_sid_present(user_sid) && edr_security_target_logon_present(logon_id)) s_health.security_4688_effective_identity_present_events++;
  if (edr_security_identity_value_present(creator_sid) || edr_security_identity_value_present(creator_user) || edr_security_identity_value_present(creator_domain) || edr_security_identity_value_present(creator_logon_id)) s_health.security_4688_creator_identity_present_events++;
  if (!(edr_security_target_sid_present(user_sid) && edr_security_target_logon_present(logon_id)) &&
      !(edr_security_identity_value_present(creator_sid) || edr_security_identity_value_present(creator_user) || edr_security_identity_value_present(creator_domain) || edr_security_identity_value_present(creator_logon_id))) s_health.security_4688_identity_none_events++;
  if (degraded) s_health.security_4688_payload_degraded++; else s_health.security_4688_payload_full++;
  s_health.security_audit_visible = 1;
  if (!security_event_time_ns) {
    (void)edr_collector_slot_append_kv(&slot, "process_generation_source",
                                       "security_event_time_unavailable");
  }
  (void)edr_collector_slot_append_kv(&slot, "evidence_revision", "1");
  edr_collector_append_image_path_metadata(&slot);
  (void)edr_push_slot_after_policy(&slot, "sec");
  return ERROR_SUCCESS;
}

static int edr_collector_pid_cache_same_generation(const EdrCollectorPidCacheEntry *slot,
                                                   const EdrBehaviorRecord *br) {
  const char *path;
  if (!slot || !br || slot->pid != br->pid ||
      slot->process_start_key == 0u || br->process_start_key == 0u ||
      slot->process_start_key != br->process_start_key) {
    return 0;
  }
  /* A Security 4688 record has no Kernel ProcessStart generation.  It must
   * remain enrichment-only instead of being joined by PID/time proximity. */
  if (br->is_security_4688) return 0;
  /* Kernel-File Read has no image field.  Its ETW extended ProcessStartKey is
   * already an exact, boot-unique generation key, so a PID-only fallback is
   * neither needed nor permitted.  Process-create records retain the stricter
   * same-path check below. */
  if (br->type != EDR_EVENT_PROCESS_CREATE) return 1;
  path = br->image_path_canonical[0] ? br->image_path_canonical : br->exe_path;
  return slot->exe_path[0] && path[0] && edr_collector_equal_ci(slot->exe_path, path);
}

static void edr_collector_pid_cache_copy_identity(EdrCollectorPidCacheEntry *slot,
                                                  const EdrBehaviorRecord *br) {
  if (!slot || !br || !br->identity_quality[0]) return;
  if (strcmp(br->identity_quality, "target_4688") != 0 && slot->identity_quality[0]) return;
  edr_copy_trunc(slot->username, sizeof(slot->username), br->username);
  edr_copy_trunc(slot->domain, sizeof(slot->domain), br->domain);
  edr_copy_trunc(slot->user_sid, sizeof(slot->user_sid), br->user_sid);
  edr_copy_trunc(slot->logon_id, sizeof(slot->logon_id), br->logon_id);
  edr_copy_trunc(slot->identity_source, sizeof(slot->identity_source), br->identity_source);
  edr_copy_trunc(slot->identity_quality, sizeof(slot->identity_quality), br->identity_quality);
}

static void edr_collector_pid_cache_update(const EdrBehaviorRecord *br) {
  if (!br || br->pid == 0u) {
    return;
  }
  if (!edr_collector_valid_process_create_record(br) || br->is_security_4688 ||
      br->process_start_key == 0u) {
    return;
  }
  if (!br->process_name[0] && !br->exe_path[0] && !br->cmdline[0]) {
    return;
  }
  AcquireSRWLockExclusive(&s_pid_cache_lock);
  EdrCollectorPidCacheEntry *slot = NULL;
  for (size_t i = 0; i < EDR_COLLECTOR_PID_CACHE; i++) {
    if (edr_collector_pid_cache_same_generation(&s_pid_cache[i], br)) {
      slot = &s_pid_cache[i];
      break;
    }
  }
  if (!slot) {
    slot = &s_pid_cache[s_pid_cache_next++ % EDR_COLLECTOR_PID_CACHE];
    memset(slot, 0, sizeof(*slot));
    slot->pid = br->pid;
    slot->process_start_key = br->process_start_key;
  }
  slot->last_seen_ns = br->event_time_ns > 0 ? (uint64_t)br->event_time_ns : 0u;
  if (br->is_security_4688) slot->security_observation = 1u;
  if (br->process_name[0]) {
    edr_copy_trunc(slot->process_name, sizeof(slot->process_name), br->process_name);
  }
  if (br->image_path_canonical[0] || br->exe_path[0]) {
    edr_copy_trunc(slot->exe_path, sizeof(slot->exe_path),
                   br->image_path_canonical[0] ? br->image_path_canonical : br->exe_path);
  }
  if (br->cmdline[0]) {
    edr_process_command_preview_store(&slot->command_preview, br);
  }
  edr_collector_pid_cache_copy_identity(slot, br);
  ReleaseSRWLockExclusive(&s_pid_cache_lock);
}

static void edr_collector_pid_cache_enrich(EdrBehaviorRecord *br) {
  if (!br || br->pid == 0u) {
    return;
  }
  AcquireSRWLockShared(&s_pid_cache_lock);
  for (size_t i = 0; i < EDR_COLLECTOR_PID_CACHE; i++) {
    EdrCollectorPidCacheEntry *slot = &s_pid_cache[i];
    if (!edr_collector_pid_cache_same_generation(slot, br)) {
      continue;
    }
    InterlockedIncrement64((volatile LONG64 *)&s_health.process_identity_cache_hits);
    if (!br->process_name[0] && slot->process_name[0]) {
      edr_copy_trunc(br->process_name, sizeof(br->process_name), slot->process_name);
    }
    if (!br->exe_path[0] && slot->exe_path[0]) {
      edr_copy_trunc(br->exe_path, sizeof(br->exe_path), slot->exe_path);
    }
    edr_process_command_preview_fill(&slot->command_preview, br);
    if (!br->identity_quality[0] && slot->identity_quality[0]) {
      edr_copy_trunc(br->username, sizeof(br->username), slot->username);
      edr_copy_trunc(br->domain, sizeof(br->domain), slot->domain);
      edr_copy_trunc(br->user_sid, sizeof(br->user_sid), slot->user_sid);
      edr_copy_trunc(br->logon_id, sizeof(br->logon_id), slot->logon_id);
      edr_copy_trunc(br->identity_source, sizeof(br->identity_source), slot->identity_source);
      edr_copy_trunc(br->identity_quality, sizeof(br->identity_quality), slot->identity_quality);
    }
    ReleaseSRWLockShared(&s_pid_cache_lock);
    return;
  }
  ReleaseSRWLockShared(&s_pid_cache_lock);
  s_health.process_identity_cache_misses++;
}

static void edr_collector_file_read_metadata_extract_marker(const char *cmdline,
                                                            char *out,
                                                            size_t out_cap) {
  static const char *prefixes[] = {"-Marker", "--edr-p0-case"};
  const char *value = NULL;
  size_t used = 0u;
  if (!out || out_cap == 0u) return;
  out[0] = '\0';
  if (!cmdline) return;
  for (size_t i = 0u; i < sizeof(prefixes) / sizeof(prefixes[0]); ++i) {
    value = strstr(cmdline, prefixes[i]);
    if (value) {
      value += strlen(prefixes[i]);
      break;
    }
  }
  if (!value) return;
  while (*value == ' ' || *value == '\t' || *value == '=') value++;
  if (*value == '\"' || *value == '\'') value++;
  while (*value && used + 1u < out_cap) {
    char c = *value++;
    int allowed = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_' ||
                  c == '.' || c == ':';
    if (!allowed) break;
    out[used++] = c;
  }
  out[used] = '\0';
}

/* The validation marker is joined only by the boot-unique process generation.
 * A PID-only match would make the diagnostic itself lie after PID reuse. */
static void edr_collector_file_read_metadata_capture_subject(
    const EVENT_RECORD *record, uint64_t process_start_key, char *out_marker,
    size_t out_marker_cap) {
  uint32_t pid;
  if (!out_marker || out_marker_cap == 0u) return;
  out_marker[0] = '\0';
  if (!record || process_start_key == 0u ||
      (pid = (uint32_t)record->EventHeader.ProcessId) == 0u) {
    return;
  }
  AcquireSRWLockShared(&s_pid_cache_lock);
  for (size_t i = 0u; i < EDR_COLLECTOR_PID_CACHE; ++i) {
    const EdrCollectorPidCacheEntry *entry = &s_pid_cache[i];
    if (entry->pid == pid && entry->process_start_key == process_start_key) {
      edr_collector_file_read_metadata_extract_marker(entry->command_preview.text, out_marker,
                                                      out_marker_cap);
      break;
    }
  }
  ReleaseSRWLockShared(&s_pid_cache_lock);
}

static uint32_t edr_collector_file_key_bucket(uint64_t file_key) {
  uint64_t h = file_key;
  h ^= h >> 33u;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33u;
  h *= 0xc4ceb9fe1a85ec53ULL;
  h ^= h >> 33u;
  return (uint32_t)(h & (uint64_t)(EDR_COLLECTOR_FILE_KEY_BUCKETS - 1u));
}

/* Caller holds s_file_key_cache_lock exclusively. */
static void edr_collector_file_key_index_reset_locked(void) {
  for (size_t i = 0u; i < EDR_COLLECTOR_FILE_KEY_BUCKETS; ++i) {
    s_file_key_buckets[i] = UINT32_MAX;
  }
  for (size_t i = 0u; i < EDR_COLLECTOR_FILE_KEY_CACHE; ++i) {
    s_file_key_hash_next[i] = UINT32_MAX;
  }
  s_file_key_crit_used = 0u;
  s_file_key_ord_used = 0u;
  s_file_key_last_purge_ns = 0u;
  s_file_key_hash_inited = 1;
}

static void edr_collector_file_key_index_ensure_locked(void) {
  if (!s_file_key_hash_inited) {
    edr_collector_file_key_index_reset_locked();
  }
}

static void edr_collector_file_object_index_ensure_locked(void) {
  if (!s_file_object_index_inited) {
    edr_file_object_index_reset(&s_file_object_index);
    s_file_object_index_inited = 1;
  }
}

static void edr_collector_file_key_hash_insert_locked(uint32_t idx, uint64_t file_key) {
  uint32_t b = edr_collector_file_key_bucket(file_key);
  s_file_key_hash_next[idx] = s_file_key_buckets[b];
  s_file_key_buckets[b] = idx;
  if (idx < EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE) s_file_key_crit_used++;
  else s_file_key_ord_used++;
}

static void edr_collector_file_key_clear_slot_locked(uint32_t idx) {
  uint64_t key = s_file_key_cache[idx].file_key;
  if (key != 0u) {
    uint32_t b = edr_collector_file_key_bucket(key);
    uint32_t *link = &s_file_key_buckets[b];
    while (*link != UINT32_MAX) {
      if (*link == idx) {
        *link = s_file_key_hash_next[idx];
        s_file_key_hash_next[idx] = UINT32_MAX;
        break;
      }
      link = &s_file_key_hash_next[*link];
    }
    if (idx < EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE) {
      if (s_file_key_crit_used > 0u) s_file_key_crit_used--;
    } else if (s_file_key_ord_used > 0u) {
      s_file_key_ord_used--;
    }
  }
  memset(&s_file_key_cache[idx], 0, sizeof(s_file_key_cache[idx]));
}

static void edr_collector_file_key_cache_purge_locked(uint64_t event_ns, int force) {
  if (event_ns == 0u) return;
  edr_collector_file_key_index_ensure_locked();
  if (!force && s_file_key_last_purge_ns != 0u &&
      event_ns >= s_file_key_last_purge_ns &&
      event_ns - s_file_key_last_purge_ns < EDR_COLLECTOR_FILE_KEY_PURGE_INTERVAL_NS) {
    return;
  }
  s_file_key_last_purge_ns = event_ns;
  for (uint32_t i = 0u; i < EDR_COLLECTOR_FILE_KEY_CACHE; ++i) {
    EdrCollectorFileKeyCacheEntry *entry = &s_file_key_cache[i];
    if (entry->file_key == 0u || entry->name_event_ns == 0u) {
      continue;
    }
    if (!edr_file_key_lifetime_expired(entry->name_end_event_ns, event_ns,
                                      EDR_COLLECTOR_FILE_KEY_TTL_NS)) {
      continue;
    }
    edr_collector_file_key_clear_slot_locked(i);
  }
}

/* Caller holds s_file_key_cache_lock exclusively. */
static void edr_collector_self_unresolved_write_clear_locked(void) {
  memset(s_self_unresolved_write_cache, 0, sizeof(s_self_unresolved_write_cache));
  s_self_unresolved_write_next = 0u;
}

/* Caller holds s_file_key_cache_lock exclusively. */
static void edr_collector_self_unresolved_write_invalidate_locked(
    uint64_t file_key, uint64_t file_object) {
  for (size_t i = 0u; i < EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE; ++i) {
    EdrCollectorSelfUnresolvedWriteEntry *e = &s_self_unresolved_write_cache[i];
    if ((file_key && e->file_key == file_key) ||
        (file_object && e->file_object == file_object)) {
      memset(e, 0, sizeof(*e));
    }
  }
}

/* The FileKey namespace is provider-session-local.  Clear only when the
 * A4.4 decoder pool has been joined (stop), or before it is started (start),
 * so a stale NameCreate can never cross an ETW session boundary. */
static void edr_collector_file_key_cache_reset(void) {
  AcquireSRWLockExclusive(&s_file_key_cache_lock);
  memset(s_file_object_cache, 0, sizeof(s_file_object_cache));
  edr_file_object_index_reset(&s_file_object_index);
  s_file_object_index_inited = 1;
  memset(&s_file_object_history, 0, sizeof(s_file_object_history));
  s_file_io_binding_failures = 0u;
  s_file_io_binding_missing_no_eviction = 0u;
  s_file_io_binding_missing_after_eviction = 0u;
  memset(s_file_key_cache, 0, sizeof(s_file_key_cache));
  edr_collector_file_key_index_reset_locked();
  s_file_key_cache_next = 0u;
  edr_collector_self_unresolved_write_clear_locked();
  s_file_key_session_epoch++;
  if (s_file_key_session_epoch == 0u) s_file_key_session_epoch = 1u;
  ReleaseSRWLockExclusive(&s_file_key_cache_lock);
}

/* Caller holds s_file_key_cache_lock exclusively. */
static void edr_collector_file_key_cache_invalidate_locked(uint64_t file_key) {
  edr_collector_file_key_index_ensure_locked();
  if (file_key == 0u) {
    memset(s_file_key_cache, 0, sizeof(s_file_key_cache));
    edr_collector_file_key_index_reset_locked();
    s_file_key_cache_next = 0u;
    edr_collector_self_unresolved_write_clear_locked();
    s_file_key_session_epoch++;
    if (s_file_key_session_epoch == 0u) s_file_key_session_epoch = 1u;
  } else {
    uint32_t b = edr_collector_file_key_bucket(file_key);
    uint32_t s = s_file_key_buckets[b];
    edr_collector_self_unresolved_write_invalidate_locked(file_key, 0u);
    while (s != UINT32_MAX) {
      uint32_t next = s_file_key_hash_next[s];
      if (s_file_key_cache[s].file_key == file_key) {
        edr_collector_file_key_clear_slot_locked(s);
      }
      s = next;
    }
  }
}

/* A metadata event which cannot establish its FileKey must never leave an old
 * binding available for a later reuse. Invalidate the known key, or the whole
 * logical cache epoch when the key itself is unavailable. This preserves
 * fail-closed attribution without turning metadata-only noise into a global
 * FileRead capability outage. */
static void edr_collector_file_key_cache_invalidate(uint64_t file_key) {
  AcquireSRWLockExclusive(&s_file_key_cache_lock);
  edr_collector_file_key_cache_invalidate_locked(file_key);
  ReleaseSRWLockExclusive(&s_file_key_cache_lock);
}

static uint64_t edr_collector_file_key_session_epoch(void) {
  uint64_t epoch;
  AcquireSRWLockShared(&s_file_key_cache_lock);
  epoch = s_file_key_session_epoch;
  ReleaseSRWLockShared(&s_file_key_cache_lock);
  return epoch;
}

/* FileRead metadata is usable only while the ETW consumer has completed its
 * OpenTrace handshake and remains inside ProcessTrace.  The metadata gate's
 * zero-initialized state is HEALTHY, so it cannot by itself distinguish an
 * uninitialized, disabled, starting, stopping, or failed collector. */
static int edr_collector_file_read_consumer_ready(void) {
  return InterlockedCompareExchange(&s_started, 0, 0) == 1 &&
         InterlockedCompareExchange(&s_stopping, 0, 0) == 0 &&
         InterlockedCompareExchange(&s_consumer_open_ok, 0, 0) == 1 &&
         InterlockedCompareExchange(&s_consumer_running, 0, 0) == 1;
}

static void edr_collector_file_read_metadata_gate_copy_health(EdrCollectorHealth *out) {
  if (!out) return;
  AcquireSRWLockShared(&s_file_read_metadata_gate_lock);
  out->file_read_p0_capability_healthy =
      s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_HEALTHY &&
      edr_collector_file_read_consumer_ready() ? 1 : 0;
  out->file_read_metadata_gate_staged = s_health.file_read_metadata_gate_staged;
  out->file_read_metadata_gate_coalesced =
      s_health.file_read_metadata_gate_coalesced;
  out->file_read_metadata_gate_enqueue_attempts =
      s_health.file_read_metadata_gate_enqueue_attempts;
  out->file_read_metadata_gate_queue_rejected =
      s_health.file_read_metadata_gate_queue_rejected;
  out->file_read_metadata_gate_durable_successes =
      s_health.file_read_metadata_gate_durable_successes;
  out->file_read_metadata_gate_durable_failures =
      s_health.file_read_metadata_gate_durable_failures;
  out->file_read_metadata_gate_retry_attempts =
      s_health.file_read_metadata_gate_retry_attempts;
  out->file_read_metadata_gate_paused_events =
      s_health.file_read_metadata_gate_paused_events;
  out->file_read_metadata_gate_epoch_restart_attempts =
      s_health.file_read_metadata_gate_epoch_restart_attempts;
  out->file_read_metadata_gate_epoch_restart_successes =
      s_health.file_read_metadata_gate_epoch_restart_successes;
  out->file_read_metadata_gate_epoch_restart_failures =
      s_health.file_read_metadata_gate_epoch_restart_failures;
  out->file_read_metadata_gate_recovery_episodes =
      s_health.file_read_metadata_gate_recovery_episodes;
  out->file_read_metadata_gate_post_reset_recovery_bindings =
      s_health.file_read_metadata_gate_post_reset_recovery_bindings;
  out->file_read_metadata_gate_post_reset_recovery_failures =
      s_health.file_read_metadata_gate_post_reset_recovery_failures;
  snprintf(out->file_read_metadata_gate_post_reset_recovery_reason,
           sizeof(out->file_read_metadata_gate_post_reset_recovery_reason), "%s",
           s_file_read_metadata_gate.post_reset_recovery_reason);
  snprintf(out->file_read_p0_capability_reason,
           sizeof(out->file_read_p0_capability_reason), "%s",
           s_file_read_metadata_gate.reason);
  ReleaseSRWLockShared(&s_file_read_metadata_gate_lock);
}

int edr_collector_file_read_p0_capability_healthy(void) {
  int healthy;
  if (!edr_collector_file_read_consumer_ready()) {
    return 0;
  }
  AcquireSRWLockShared(&s_file_read_metadata_gate_lock);
  /* DEGRADED admits only FileReads which resolve a complete new-session
   * FileKey binding.  Its health bit remains false, but it must not globally
   * suppress those exact facts merely because an old handle is unknown. */
  healthy = s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_HEALTHY ||
            s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_DEGRADED;
  ReleaseSRWLockShared(&s_file_read_metadata_gate_lock);
  /* Close a stop/failure race which began while the gate lock was held. */
  return healthy && edr_collector_file_read_consumer_ready();
}

/* Every provider epoch starts without names for handles opened before that
 * epoch.  DEGRADED is therefore the truthful initial state as well as the
 * post-restart state: exact new-session NameCreate->Read bindings may pass,
 * while an unresolved old handle is retained through the source-only gate.
 * If a previous failed epoch already requires reset, the freshly cleared
 * FileKey map is the observed reset; only a ready OpenTrace consumer may
 * advance that terminal state in start_succeeded(). */
static void edr_collector_file_read_metadata_gate_session_starting(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  memset(s_file_read_metadata_coalesce, 0, sizeof(s_file_read_metadata_coalesce));
  s_file_read_metadata_coalesce_next = 0u;
  if (s_file_read_metadata_gate.slot_valid) {
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset) {
    s_file_read_metadata_gate.session_reset_observed = 1u;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_DEGRADED;
  s_file_read_metadata_gate.requires_session_reset = 0u;
  s_file_read_metadata_gate.session_reset_observed = 0u;
  s_file_read_metadata_gate.resume_degraded = 0u;
  s_file_read_metadata_gate.restart_blocked = 0u;
  s_file_read_metadata_gate.consecutive_restart_attempts = 0u;
  snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
           "file_read_metadata_new_session_degraded");
  s_health.file_read_p0_capability_healthy = 0;
  snprintf(s_health.file_read_p0_capability_reason,
           sizeof(s_health.file_read_p0_capability_reason), "%s",
           s_file_read_metadata_gate.reason);
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

/* One unresolved handle/generation/reason is one capability fact for a
 * provider epoch. Preserve its first durable source and count subsequent
 * reads instead of manufacturing an unbounded stream of critical records. */
static int edr_collector_file_read_metadata_gate_coalesce_locked(
    const char *key_sha256) {
  if (!key_sha256 || !key_sha256[0]) return 0;
  for (uint32_t i = 0u; i < EDR_FILE_READ_METADATA_COALESCE_SLOTS; ++i) {
    if (s_file_read_metadata_coalesce[i].valid &&
        strcmp(s_file_read_metadata_coalesce[i].key_sha256, key_sha256) == 0) {
      s_health.file_read_metadata_gate_coalesced++;
      return 1;
    }
  }
  return 0;
}

static void edr_collector_file_read_metadata_gate_remember_locked(
    const char *key_sha256) {
  EdrFileReadMetadataCoalesceEntry *entry;
  if (!key_sha256 || !key_sha256[0]) return;
  entry = &s_file_read_metadata_coalesce[
      s_file_read_metadata_coalesce_next++ % EDR_FILE_READ_METADATA_COALESCE_SLOTS];
  memset(entry, 0, sizeof(*entry));
  snprintf(entry->key_sha256, sizeof(entry->key_sha256), "%s", key_sha256);
  entry->valid = 1u;
}

/* After an epoch reset the cache starts in DEGRADED because pre-existing
 * handles have no NameCreate in the new session. One exact new-session
 * NameCreate->Read binding proves the collector path is operational again;
 * unresolved old handles remain source-only if they are observed later. */
static void edr_collector_file_read_metadata_gate_note_resolved(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_DEGRADED &&
      !s_file_read_metadata_gate.slot_valid &&
      !s_file_read_metadata_gate.capacity_recovery_pending) {
    int post_reset_recovery =
        s_file_read_metadata_gate.recovery_deadline_ns != 0u &&
        s_file_read_metadata_gate.recovery_trigger_reason[0] != '\0';
    s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_HEALTHY;
    s_file_read_metadata_gate.reason[0] = '\0';
    s_file_read_metadata_gate.post_reset_recovery_reason[0] = '\0';
    s_file_read_metadata_gate.consecutive_restart_attempts = 0u;
    s_health.file_read_p0_capability_healthy = 1;
    s_health.file_read_p0_capability_reason[0] = '\0';
    if (post_reset_recovery) {
      s_health.file_read_metadata_gate_post_reset_recovery_bindings++;
      edr_collector_file_read_metadata_recovery_observe_locked("result", "healthy");
      edr_collector_file_read_metadata_recovery_clear_subject_locked();
    }
  } else if ((s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_PENDING ||
              s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_QUEUED) &&
             s_file_read_metadata_gate.resume_degraded &&
             !s_file_read_metadata_gate.post_reset_binding_observed) {
    /* Do not revive FileRead yet: the unresolved source-only assertion must
     * still cross the durable boundary.  Retain this exact new-session proof
     * so delivery_result() can recover without waiting for another read. */
    s_file_read_metadata_gate.post_reset_binding_observed = 1u;
    s_health.file_read_metadata_gate_post_reset_recovery_bindings++;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

static void edr_collector_file_read_metadata_gate_note_capacity_recovered(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.capacity_recovery_pending) {
    s_file_read_metadata_gate.capacity_recovery_pending = 0u;
    if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_DEGRADED &&
        !s_file_read_metadata_gate.slot_valid) {
      s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_HEALTHY;
      s_file_read_metadata_gate.reason[0] = '\0';
      s_health.file_read_p0_capability_healthy = 1;
      s_health.file_read_p0_capability_reason[0] = '\0';
    }
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

/* Kernel-File names are normally already DOS paths.  If the provider gives a
 * device namespace path, reuse the startup-only device map rather than doing
 * a callback-time QueryDosDevice. An unresolved path cannot be claimed as a
 * canonical FileRead gate subject. */
static int edr_collector_canonicalize_file_path(const char *raw, char *out, size_t out_cap) {
  int n;
  if (!raw || !raw[0] || !out || out_cap == 0u) return 0;
  if (edr_collector_starts_with_ci(raw, "\\Device\\HarddiskVolume")) {
    const EdrCollectorDeviceMap *best = NULL;
    size_t best_len = 0u;
    for (uint32_t i = 0u; i < s_device_map_count; ++i) {
      const EdrCollectorDeviceMap *map = &s_device_map[i];
      size_t prefix_len = strlen(map->device_prefix);
      if (!map->device_prefix[0] || !edr_collector_starts_with_ci(raw, map->device_prefix) ||
          (raw[prefix_len] != '\0' && raw[prefix_len] != '\\') || prefix_len <= best_len) {
        continue;
      }
      best = map;
      best_len = prefix_len;
    }
    if (!best) return 0;
    n = snprintf(out, out_cap, "%s%s", best->drive, raw + best_len);
    return n > 0 && (size_t)n < out_cap;
  }
  if (edr_collector_starts_with_ci(raw, "\\??\\")) raw += 4u;
  else if (edr_collector_starts_with_ci(raw, "\\Global??\\")) raw += 10u;
  n = snprintf(out, out_cap, "%s", raw);
  return n > 0 && (size_t)n < out_cap;
}

static void edr_collector_file_read_metadata_gate_mark_unhealthy_locked(const char *reason) {
  s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY;
  if (reason && reason[0]) {
    snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason),
             "%s", reason);
  }
  s_health.file_read_p0_capability_healthy = 0;
  snprintf(s_health.file_read_p0_capability_reason,
           sizeof(s_health.file_read_p0_capability_reason), "%s",
           s_file_read_metadata_gate.reason);
}

static const char *edr_collector_file_read_metadata_gate_state_name(
    EdrFileReadMetadataGateState state) {
  switch (state) {
    case EDR_FILE_READ_METADATA_GATE_HEALTHY: return "healthy";
    case EDR_FILE_READ_METADATA_GATE_PENDING: return "pending";
    case EDR_FILE_READ_METADATA_GATE_QUEUED: return "queued";
    case EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY: return "terminal_unhealthy";
    case EDR_FILE_READ_METADATA_GATE_DEGRADED: return "degraded";
    default: return "unknown";
  }
}

/* One stable line schema covers the complete recovery lifecycle.  `event_id`
 * is the source-record commitment; `marker` is a test-only token and is never
 * populated from an inexact PID match. Caller holds the gate lock. */
static void edr_collector_file_read_metadata_recovery_observe_locked(
    const char *phase, const char *result) {
  fprintf(stderr,
          "[file_read_metadata_recovery] phase=%s trigger_reason=%s "
          "recovery_result=%s gate_state=%s breaker_state=%s pid=%lu "
          "marker=%s event_id=%s attempt=%u/%u\n",
          phase && phase[0] ? phase : "unknown",
          s_file_read_metadata_gate.recovery_trigger_reason[0]
              ? s_file_read_metadata_gate.recovery_trigger_reason : "unknown",
          result && result[0] ? result : "unknown",
          edr_collector_file_read_metadata_gate_state_name(s_file_read_metadata_gate.state),
          s_file_read_metadata_gate.restart_blocked ? "open" : "closed",
          (unsigned long)s_file_read_metadata_gate.recovery_pid,
          s_file_read_metadata_gate.recovery_marker[0]
              ? s_file_read_metadata_gate.recovery_marker : "none",
          s_file_read_metadata_gate.recovery_event_id[0]
              ? s_file_read_metadata_gate.recovery_event_id : "none",
          (unsigned)s_file_read_metadata_gate.consecutive_restart_attempts,
          (unsigned)EDR_FILE_READ_METADATA_MAX_CONSECUTIVE_RESTARTS);
}

static void edr_collector_file_read_metadata_recovery_clear_subject_locked(void) {
  s_file_read_metadata_gate.recovery_event_id[0] = '\0';
  s_file_read_metadata_gate.recovery_trigger_reason[0] = '\0';
  s_file_read_metadata_gate.recovery_deadline_ns = 0u;
  s_file_read_metadata_gate.recovery_pid = 0u;
  s_file_read_metadata_gate.recovery_marker[0] = '\0';
}

/* A consumer that never reached OpenTrace, or that returned from ProcessTrace
 * unexpectedly, cannot establish a fresh FileKey epoch.  Preserve any
 * already-staged source record, but require a full joined restart before
 * FileRead can be evaluated again. */
static void edr_collector_file_read_metadata_gate_consumer_unavailable(const char *reason) {
  InterlockedExchange(&s_consumer_open_ok, 0);
  InterlockedExchange(&s_consumer_running, 0);
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  int new_recovery = !s_file_read_metadata_gate.requires_session_reset;
  s_file_read_metadata_gate.requires_session_reset = 1u;
  s_file_read_metadata_gate.session_reset_observed = 0u;
  s_file_read_metadata_gate.resume_degraded = 0u;
  if (new_recovery) {
    s_health.file_read_metadata_gate_recovery_episodes++;
    if (!s_file_read_metadata_gate.slot_valid) {
      edr_collector_file_read_metadata_recovery_clear_subject_locked();
    } else {
      snprintf(s_file_read_metadata_gate.recovery_event_id,
               sizeof(s_file_read_metadata_gate.recovery_event_id), "%s",
               s_file_read_metadata_gate.event_id);
    }
    snprintf(s_file_read_metadata_gate.recovery_trigger_reason,
             sizeof(s_file_read_metadata_gate.recovery_trigger_reason), "%s",
             reason && reason[0] ? reason : "file_read_metadata_consumer_unavailable");
  }
  edr_collector_file_read_metadata_gate_mark_unhealthy_locked(reason);
  if (new_recovery) {
    edr_collector_file_read_metadata_recovery_observe_locked("trigger", "required");
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

static int edr_collector_file_read_metadata_gate_reason_valid(const char *reason) {
  const EdrP0SourceOnlyReason *contract = edr_p0_source_only_reason_find(reason);
  return contract && contract->stage == EDR_P0_SOURCE_ONLY_STAGE_COLLECTOR_EVIDENCE_GATE &&
         strcmp(contract->gate_id, EDR_P0_FILE_READ_METADATA_GATE) == 0;
}

/* Stage the first FileKey metadata assertion that cannot remain authoritative.
 * This runs only after the FileKey lock has been released, and does no
 * event-bus or SQLite work while either collector/A4.4 lock is held.  A path
 * may be absent only for the registered canonical-path-unresolved reason; its
 * source identity still commits the real provider session/event/FileKey. */
static void edr_collector_file_read_metadata_gate_stage(const EVENT_RECORD *record,
                                                        uint64_t event_ns, uint64_t file_key,
                                                        const char *raw_path,
                                                        const char *reason) {
  EdrEventSlot slot;
  char canonical_path[EDR_BR_STR_LONG];
  char event_id[EDR_BR_ID_LEN];
  char file_key_text[32];
  char pid_text[16];
  char start_key_text[32];
  char path_sha256[65];
  char commitment[256];
  char commitment_sha256[65];
  char coalesce_commitment[256];
  char coalesce_sha256[65];
  char recovery_marker[EDR_FILE_READ_METADATA_MARKER_LEN];
  uint64_t session_epoch;
  uint64_t start_key = 0u;
  int have_canonical_path = 0;
  int slot_complete = 1;
  canonical_path[0] = '\0';
  path_sha256[0] = '\0';
  coalesce_sha256[0] = '\0';
  recovery_marker[0] = '\0';
  if (!record) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_subject_unavailable");
    s_health.file_read_metadata_gate_durable_failures++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (!edr_collector_file_read_metadata_gate_reason_valid(reason)) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_reason_unavailable");
    s_health.file_read_metadata_gate_durable_failures++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (raw_path && raw_path[0] &&
      edr_collector_canonicalize_file_path(raw_path, canonical_path, sizeof(canonical_path))) {
    have_canonical_path = 1;
  } else if (strcmp(reason, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED) != 0 &&
             strcmp(reason, EDR_P0_FILE_READ_REASON_PAYLOAD_UNAVAILABLE) != 0 &&
             strcmp(reason, EDR_P0_FILE_READ_REASON_EVENT_TIME_UNAVAILABLE) != 0) {
    reason = EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
  }
  if (have_canonical_path &&
      edr_sha256_hex((const uint8_t *)canonical_path, strlen(canonical_path), path_sha256) != 0) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_path_commitment_unavailable");
    s_health.file_read_metadata_gate_durable_failures++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (!have_canonical_path) {
    snprintf(path_sha256, sizeof(path_sha256), "%s", "no_canonical_path");
  }
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event_ns;
  slot.type = EDR_EVENT_FILE_READ;
  slot.priority = 0u;
  slot.p0_critical = 1u;
  /* Synthetic collector records must obey the same ETW1 wire contract as
   * TDH-built slots.  Without the header, behavior_from_slot treats every
   * collector_evidence_* member as absent, generates a different event_id,
   * and the metadata gate can never receive its matching durable result. */
  memcpy(slot.data, "ETW1\n", sizeof("ETW1\n") - 1u);
  slot.size = (uint32_t)(sizeof("ETW1\n") - 1u);
  session_epoch = edr_collector_file_key_session_epoch();
  (void)edr_collector_event_process_start_key(record, &start_key);
  edr_collector_file_read_metadata_capture_subject(record, start_key,
                                                   recovery_marker,
                                                   sizeof(recovery_marker));
  {
    int commitment_len = snprintf(
        commitment, sizeof(commitment),
        "file-read-metadata-gate-v2|%016llx|%016llx|%016llx|%08lx|%016llx|%s|%s",
        (unsigned long long)session_epoch, (unsigned long long)event_ns,
        (unsigned long long)file_key, (unsigned long)record->EventHeader.ProcessId,
        (unsigned long long)start_key, reason, path_sha256);
    if (commitment_len < 0 || (size_t)commitment_len >= sizeof(commitment) ||
        edr_sha256_hex((const uint8_t *)commitment, (size_t)commitment_len,
                       commitment_sha256) != 0) {
      AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
      edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
          "file_read_metadata_event_identity_unavailable");
      s_health.file_read_metadata_gate_durable_failures++;
      ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
      return;
    }
  }
  {
    int coalesce_len = snprintf(
        coalesce_commitment, sizeof(coalesce_commitment),
        "file-read-metadata-coalesce-v1|%016llx|%016llx|%08lx|%016llx|%s|%s",
        (unsigned long long)session_epoch, (unsigned long long)file_key,
        (unsigned long)record->EventHeader.ProcessId,
        (unsigned long long)start_key, reason, path_sha256);
    if (coalesce_len < 0 || (size_t)coalesce_len >= sizeof(coalesce_commitment) ||
        edr_sha256_hex((const uint8_t *)coalesce_commitment,
                       (size_t)coalesce_len, coalesce_sha256) != 0) {
      AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
      edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
          "file_read_metadata_event_identity_unavailable");
      s_health.file_read_metadata_gate_durable_failures++;
      ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
      return;
    }
  }
  /* `event_id` is intentionally a fixed-length SHA-256 commitment rather
   * than a low timestamp fragment: PID/FileKey reuse after 4.29 seconds must
   * never alias an old source-only gate.  152 bits fit EDR_BR_ID_LEN. */
  snprintf(event_id, sizeof(event_id), "filemeta-%.38s", commitment_sha256);
  if (file_key != 0u) {
    snprintf(file_key_text, sizeof(file_key_text), "0x%016llx", (unsigned long long)file_key);
  }
  if (record->EventHeader.ProcessId != 0u) {
    snprintf(pid_text, sizeof(pid_text), "%lu", (unsigned long)record->EventHeader.ProcessId);
  }
  if (start_key != 0u) {
    snprintf(start_key_text, sizeof(start_key_text), "%llu", (unsigned long long)start_key);
  }
  slot_complete =
      edr_collector_slot_append_kv(&slot, "collector_event_id", event_id) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(&slot, "collector_evidence_gate",
                                   EDR_P0_FILE_READ_METADATA_GATE) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(&slot, "collector_evidence_reason",
                                   reason) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(&slot, "source_completeness", "NOT_EVALUABLE") ==
          EDR_SLOT_KV_APPENDED;
  if (slot_complete && have_canonical_path) {
    slot_complete = edr_collector_slot_append_kv(&slot, "file", canonical_path) ==
                    EDR_SLOT_KV_APPENDED;
  }
  if (slot_complete && file_key != 0u) {
    slot_complete = edr_collector_slot_append_kv(&slot, "file_key", file_key_text) ==
                    EDR_SLOT_KV_APPENDED;
  }
  if (slot_complete && record->EventHeader.ProcessId != 0u) {
    slot_complete = edr_collector_slot_append_kv(&slot, "pid", pid_text) == EDR_SLOT_KV_APPENDED;
  }
  if (slot_complete && start_key != 0u) {
    slot_complete = edr_collector_slot_append_kv(&slot, "process_start_key", start_key_text) ==
                    EDR_SLOT_KV_APPENDED;
  }
  if (!slot_complete) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_slot_capacity");
    s_health.file_read_metadata_gate_durable_failures++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }

  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  /* Check the epoch-scoped subject before applying the single-slot gate.
   * Otherwise an identical unresolved read arriving while its first source is
   * PENDING/QUEUED is miscounted as a distinct paused event and the coalescing
   * contract is never exercised during the only interval where it matters. */
  if (edr_collector_file_read_metadata_gate_coalesce_locked(coalesce_sha256)) {
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (s_file_read_metadata_gate.state != EDR_FILE_READ_METADATA_GATE_HEALTHY &&
      s_file_read_metadata_gate.state != EDR_FILE_READ_METADATA_GATE_DEGRADED) {
    s_health.file_read_metadata_gate_paused_events++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  /* Only a subject which is actually accepted by the one-slot bridge may be
   * remembered. A distinct subject seen while the slot is occupied must be
   * observable as paused and remain eligible after the durable transition. */
  edr_collector_file_read_metadata_gate_remember_locked(coalesce_sha256);
  {
    uint32_t consecutive_restart_attempts =
        s_file_read_metadata_gate.consecutive_restart_attempts;
    uint8_t resume_degraded =
        s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_DEGRADED &&
        s_file_read_metadata_gate.recovery_deadline_ns != 0u &&
        s_file_read_metadata_gate.recovery_trigger_reason[0] != '\0';
    uint8_t capacity_recovery_pending =
        s_file_read_metadata_gate.capacity_recovery_pending ||
        strcmp(reason, EDR_P0_FILE_READ_REASON_CRITICAL_BINDING_CAPACITY) == 0;
    char active_recovery_event_id[EDR_BR_ID_LEN];
    char active_recovery_reason[96];
    char active_recovery_marker[EDR_FILE_READ_METADATA_MARKER_LEN];
    uint32_t active_recovery_pid = s_file_read_metadata_gate.recovery_pid;
    uint64_t active_recovery_deadline_ns =
        s_file_read_metadata_gate.recovery_deadline_ns;
    snprintf(active_recovery_event_id, sizeof(active_recovery_event_id), "%s",
             s_file_read_metadata_gate.recovery_event_id);
    snprintf(active_recovery_reason, sizeof(active_recovery_reason), "%s",
             s_file_read_metadata_gate.recovery_trigger_reason);
    snprintf(active_recovery_marker, sizeof(active_recovery_marker), "%s",
             s_file_read_metadata_gate.recovery_marker);
    memset(&s_file_read_metadata_gate, 0, sizeof(s_file_read_metadata_gate));
    s_file_read_metadata_gate.consecutive_restart_attempts =
        consecutive_restart_attempts;
    s_file_read_metadata_gate.resume_degraded = resume_degraded;
    s_file_read_metadata_gate.capacity_recovery_pending =
        capacity_recovery_pending;
    snprintf(s_file_read_metadata_gate.recovery_event_id,
             sizeof(s_file_read_metadata_gate.recovery_event_id), "%s",
             active_recovery_event_id);
    snprintf(s_file_read_metadata_gate.recovery_trigger_reason,
             sizeof(s_file_read_metadata_gate.recovery_trigger_reason), "%s",
             active_recovery_reason);
    s_file_read_metadata_gate.recovery_pid = active_recovery_pid;
    s_file_read_metadata_gate.recovery_deadline_ns =
        active_recovery_deadline_ns;
    snprintf(s_file_read_metadata_gate.recovery_marker,
             sizeof(s_file_read_metadata_gate.recovery_marker), "%s",
             active_recovery_marker);
  }
  s_file_read_metadata_gate.slot = slot;
  snprintf(s_file_read_metadata_gate.event_id, sizeof(s_file_read_metadata_gate.event_id),
           "%s", event_id);
  s_file_read_metadata_gate.slot_valid = 1u;
  s_file_read_metadata_gate.retryable = 1u;
  /* A per-binding disposition cannot prove provider corruption. Only the
   * consumer lifecycle owner may request a joined provider-session reset. */
  s_file_read_metadata_gate.requires_session_reset = 0u;
  s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_PENDING;
  s_file_read_metadata_gate.next_retry_ns = 0u;
  snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
           reason);
  if (s_file_read_metadata_gate.requires_session_reset &&
      !s_file_read_metadata_gate.recovery_trigger_reason[0]) {
    snprintf(s_file_read_metadata_gate.recovery_event_id,
             sizeof(s_file_read_metadata_gate.recovery_event_id), "%s", event_id);
    snprintf(s_file_read_metadata_gate.recovery_trigger_reason,
             sizeof(s_file_read_metadata_gate.recovery_trigger_reason), "%s", reason);
    s_file_read_metadata_gate.recovery_pid =
        (uint32_t)record->EventHeader.ProcessId;
    snprintf(s_file_read_metadata_gate.recovery_marker,
             sizeof(s_file_read_metadata_gate.recovery_marker), "%s", recovery_marker);
  }
  s_health.file_read_p0_capability_healthy = 0;
  snprintf(s_health.file_read_p0_capability_reason,
           sizeof(s_health.file_read_p0_capability_reason), "%s",
           reason);
  s_health.file_read_metadata_gate_staged++;
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

void edr_collector_file_read_metadata_gate_retry(void) {
  EdrEventSlot slot;
  char event_id[EDR_BR_ID_LEN];
  uint64_t now_ns = edr_unix_ns();
  uint64_t now_monotonic_ns = edr_monotonic_ns();
  int should_push = 0;
  if (!s_bus) return;
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_DEGRADED &&
      !s_file_read_metadata_gate.slot_valid &&
      s_file_read_metadata_gate.recovery_deadline_ns != 0u &&
      now_monotonic_ns != 0u &&
      now_monotonic_ns >= s_file_read_metadata_gate.recovery_deadline_ns) {
    s_file_read_metadata_gate.state =
        EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY;
    s_file_read_metadata_gate.restart_blocked = 1u;
    s_file_read_metadata_gate.recovery_deadline_ns = 0u;
    snprintf(s_file_read_metadata_gate.reason,
             sizeof(s_file_read_metadata_gate.reason), "%s",
             "file_read_metadata_post_reset_exact_binding_timeout");
    snprintf(s_file_read_metadata_gate.post_reset_recovery_reason,
             sizeof(s_file_read_metadata_gate.post_reset_recovery_reason), "%s",
             s_file_read_metadata_gate.reason);
    s_health.file_read_metadata_gate_post_reset_recovery_failures++;
    s_health.file_read_p0_capability_healthy = 0;
    snprintf(s_health.file_read_p0_capability_reason,
             sizeof(s_health.file_read_p0_capability_reason), "%s",
             s_file_read_metadata_gate.reason);
    edr_collector_file_read_metadata_recovery_observe_locked("result", "timeout");
  }
  if (s_file_read_metadata_gate.slot_valid && s_file_read_metadata_gate.retryable &&
      (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_PENDING ||
       s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY) &&
      (s_file_read_metadata_gate.next_retry_ns == 0u || now_ns == 0u ||
       now_ns >= s_file_read_metadata_gate.next_retry_ns)) {
    slot = s_file_read_metadata_gate.slot;
    snprintf(event_id, sizeof(event_id), "%s", s_file_read_metadata_gate.event_id);
    s_health.file_read_metadata_gate_enqueue_attempts++;
    s_health.file_read_metadata_gate_retry_attempts++;
    should_push = 1;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (!should_push) return;
  if (!edr_event_bus_try_push(s_bus, &slot)) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    if (s_file_read_metadata_gate.slot_valid && s_file_read_metadata_gate.retryable &&
        strcmp(s_file_read_metadata_gate.event_id, event_id) == 0) {
      s_health.file_read_metadata_gate_queue_rejected++;
      edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
          "file_read_metadata_event_bus_unavailable");
      s_file_read_metadata_gate.retryable = 1u;
      s_file_read_metadata_gate.next_retry_ns =
          now_ns == 0u ? 0u : now_ns + 250000000ULL;
    }
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.slot_valid && s_file_read_metadata_gate.retryable &&
      strcmp(s_file_read_metadata_gate.event_id, event_id) == 0) {
    s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_QUEUED;
    s_file_read_metadata_gate.retryable = 0u;
    s_file_read_metadata_gate.next_retry_ns = 0u;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

void edr_collector_file_read_metadata_gate_delivery_result(const char *event_id, int outcome) {
  if (!event_id || !event_id[0]) return;
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (!s_file_read_metadata_gate.slot_valid ||
      strcmp(s_file_read_metadata_gate.event_id, event_id) != 0) {
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
    return;
  }
  if (outcome == 1) {
    s_health.file_read_metadata_gate_durable_successes++;
    if (s_file_read_metadata_gate.requires_session_reset) {
      /* X is durable, but NameCreate Y may have arrived while X occupied the
       * one gate.  Keep FileRead P0 fused until the next provider epoch clears
       * all FileKey bindings; do not treat a single source as proof of every
       * lost handle. */
      memset(&s_file_read_metadata_gate.slot, 0, sizeof(s_file_read_metadata_gate.slot));
      s_file_read_metadata_gate.slot_valid = 0u;
      s_file_read_metadata_gate.retryable = 0u;
      s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY;
      snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
               "file_read_metadata_session_reset_required");
      s_health.file_read_p0_capability_healthy = 0;
      snprintf(s_health.file_read_p0_capability_reason,
               sizeof(s_health.file_read_p0_capability_reason), "%s",
               s_file_read_metadata_gate.reason);
      edr_collector_file_read_metadata_recovery_observe_locked("trigger", "required");
    } else if (s_file_read_metadata_gate.resume_degraded) {
      int recovered = s_file_read_metadata_gate.post_reset_binding_observed != 0u;
      memset(&s_file_read_metadata_gate.slot, 0, sizeof(s_file_read_metadata_gate.slot));
      s_file_read_metadata_gate.slot_valid = 0u;
      s_file_read_metadata_gate.retryable = 0u;
      s_file_read_metadata_gate.resume_degraded = 0u;
      s_file_read_metadata_gate.post_reset_binding_observed = 0u;
      if (recovered) {
        s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_HEALTHY;
        s_file_read_metadata_gate.reason[0] = '\0';
        s_file_read_metadata_gate.post_reset_recovery_reason[0] = '\0';
        s_file_read_metadata_gate.consecutive_restart_attempts = 0u;
        s_health.file_read_p0_capability_healthy = 1;
        s_health.file_read_p0_capability_reason[0] = '\0';
        edr_collector_file_read_metadata_recovery_observe_locked("result", "healthy");
        edr_collector_file_read_metadata_recovery_clear_subject_locked();
      } else {
        s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_DEGRADED;
        snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
                 "file_read_metadata_post_reset_degraded");
        snprintf(s_file_read_metadata_gate.post_reset_recovery_reason,
                 sizeof(s_file_read_metadata_gate.post_reset_recovery_reason), "%s",
                 "file_read_metadata_post_reset_exact_binding_pending");
        s_health.file_read_p0_capability_healthy = 0;
        snprintf(s_health.file_read_p0_capability_reason,
                 sizeof(s_health.file_read_p0_capability_reason), "%s",
                 s_file_read_metadata_gate.reason);
      }
    } else if (s_file_read_metadata_gate.capacity_recovery_pending) {
      memset(&s_file_read_metadata_gate.slot, 0, sizeof(s_file_read_metadata_gate.slot));
      s_file_read_metadata_gate.slot_valid = 0u;
      s_file_read_metadata_gate.retryable = 0u;
      s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_DEGRADED;
      snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
               "file_read_critical_binding_capacity_recovery_pending");
      s_health.file_read_p0_capability_healthy = 0;
      snprintf(s_health.file_read_p0_capability_reason,
               sizeof(s_health.file_read_p0_capability_reason), "%s",
               s_file_read_metadata_gate.reason);
    } else {
      memset(&s_file_read_metadata_gate, 0, sizeof(s_file_read_metadata_gate));
      s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_HEALTHY;
      s_health.file_read_p0_capability_healthy = 1;
      s_health.file_read_p0_capability_reason[0] = '\0';
    }
  } else if (outcome == 2) {
    s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_QUEUED;
    s_file_read_metadata_gate.retryable = 0u;
    snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
             "file_read_metadata_durable_pending");
    snprintf(s_health.file_read_p0_capability_reason,
             sizeof(s_health.file_read_p0_capability_reason), "%s",
             s_file_read_metadata_gate.reason);
  } else {
    s_health.file_read_metadata_gate_durable_failures++;
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_durable_unavailable");
    /* The p0 source-only owner could no longer retain this exact record.
     * Keep the gate subject for diagnostics, but do not overwrite or retry it
     * as if a later event were equivalent. */
    s_file_read_metadata_gate.retryable = 0u;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

int edr_collector_file_read_metadata_gate_restart_required(void) {
  int required = 0;
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  required = s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
             s_file_read_metadata_gate.requires_session_reset &&
             !s_file_read_metadata_gate.slot_valid &&
             !s_file_read_metadata_gate.restart_blocked;
  if (required && s_file_read_metadata_gate.consecutive_restart_attempts >=
                      EDR_FILE_READ_METADATA_MAX_CONSECUTIVE_RESTARTS) {
    s_file_read_metadata_gate.restart_blocked = 1u;
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_epoch_restart_limit_reached");
    edr_collector_file_read_metadata_recovery_observe_locked("result", "blocked");
    required = 0;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
  return required;
}

void edr_collector_file_read_metadata_gate_restart_attempted(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset &&
      !s_file_read_metadata_gate.slot_valid) {
    s_health.file_read_metadata_gate_epoch_restart_attempts++;
    s_file_read_metadata_gate.consecutive_restart_attempts++;
    edr_collector_file_read_metadata_recovery_observe_locked("start", "in_progress");
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

void edr_collector_file_read_metadata_gate_restart_failed(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset &&
      !s_file_read_metadata_gate.slot_valid) {
    s_health.file_read_metadata_gate_epoch_restart_failures++;
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_epoch_restart_failed");
    edr_collector_file_read_metadata_recovery_observe_locked("result", "start_failed");
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

void edr_collector_file_read_metadata_gate_restart_timeout(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset &&
      !s_file_read_metadata_gate.slot_valid) {
    s_health.file_read_metadata_gate_epoch_restart_failures++;
    s_file_read_metadata_gate.restart_blocked = 1u;
    edr_collector_file_read_metadata_gate_mark_unhealthy_locked(
        "file_read_metadata_epoch_restart_join_timeout");
    edr_collector_file_read_metadata_recovery_observe_locked(
        "result", "stop_join_timeout");
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

/* Called only after collector stop has joined A4.4/ETW decoding and cleared
 * the FileKey map.  It deliberately does not clear the fuse: a failed next
 * StartTrace/OpenTrace must leave FileRead P0 unavailable rather than creating
 * a window in which stale handles are treated as new-session facts. */
static void edr_collector_file_read_metadata_gate_session_reset(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset &&
      !s_file_read_metadata_gate.slot_valid) {
    s_file_read_metadata_gate.session_reset_observed = 1u;
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

/* The only successful recovery edge: the new ETW session is live, the old
 * FileKey map has been reset, and A4.4 is running.  Keep restart counters
 * across epochs so health makes a flap observable. */
static void edr_collector_file_read_metadata_gate_start_succeeded(void) {
  AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
  if (s_file_read_metadata_gate.state == EDR_FILE_READ_METADATA_GATE_TERMINAL_UNHEALTHY &&
      s_file_read_metadata_gate.requires_session_reset &&
      s_file_read_metadata_gate.session_reset_observed &&
      !s_file_read_metadata_gate.slot_valid) {
    memset(&s_file_read_metadata_gate.slot, 0, sizeof(s_file_read_metadata_gate.slot));
    s_file_read_metadata_gate.next_retry_ns = 0u;
    s_file_read_metadata_gate.slot_valid = 0u;
    s_file_read_metadata_gate.retryable = 0u;
    s_file_read_metadata_gate.requires_session_reset = 0u;
    s_file_read_metadata_gate.session_reset_observed = 0u;
    s_file_read_metadata_gate.resume_degraded = 0u;
    s_file_read_metadata_gate.restart_blocked = 0u;
    s_file_read_metadata_gate.state = EDR_FILE_READ_METADATA_GATE_DEGRADED;
    snprintf(s_file_read_metadata_gate.reason, sizeof(s_file_read_metadata_gate.reason), "%s",
             "file_read_metadata_post_reset_degraded");
    s_health.file_read_metadata_gate_epoch_restart_successes++;
    {
      uint64_t now_ns = edr_monotonic_ns();
      s_file_read_metadata_gate.recovery_deadline_ns =
          now_ns == 0u ? 0u
                       : now_ns + EDR_FILE_READ_METADATA_RECOVERY_TIMEOUT_NS;
    }
    s_health.file_read_p0_capability_healthy = 0;
    snprintf(s_health.file_read_p0_capability_reason,
             sizeof(s_health.file_read_p0_capability_reason), "%s",
             s_file_read_metadata_gate.reason);
    edr_collector_file_read_metadata_recovery_observe_locked(
        "result", "provider_epoch_started");
  }
  ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
}

/* Caller holds s_file_key_cache_lock exclusively.  Critical bindings use a
 * dedicated range.  A full critical range is explicit fail-closed pressure;
 * no closed binding is reused before its event-time TTL, because A4.4 may
 * still hold a Read that precedes NameDelete. */
static EdrCollectorFileKeyCacheEntry *edr_collector_file_key_cache_alloc_locked(
    int critical, uint64_t event_ns) {
  const uint32_t first = critical ? 0u : EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE;
  const uint32_t count = critical ? EDR_COLLECTOR_FILE_KEY_CRITICAL_CACHE
                                  : EDR_COLLECTOR_FILE_KEY_ORDINARY_CACHE;
  uint32_t used = critical ? s_file_key_crit_used : s_file_key_ord_used;
  if (used >= count) {
    edr_collector_file_key_cache_purge_locked(event_ns, 1);
    used = critical ? s_file_key_crit_used : s_file_key_ord_used;
  }
  if (used < count) {
    for (uint32_t i = 0u; i < count; ++i) {
      EdrCollectorFileKeyCacheEntry *entry = &s_file_key_cache[first + i];
      if (entry->file_key == 0u) return entry;
    }
  }
  if (critical) {
    s_health.file_read_critical_binding_capacity_exhausted++;
    return NULL;
  }
  /* Recycling only an ordinary live binding can produce a later ordinary
   * cache miss.  A path reaches this range only after the exact immutable IR
   * path projection proved every current file_read P0 rule cannot match it. */
  uint32_t idx = first + (s_file_key_cache_next++ % count);
  edr_collector_file_key_clear_slot_locked(idx);
  return &s_file_key_cache[idx];
}

/* ETW can report a duplicate NameCreate delivery.  Treat it as idempotent
 * only when every available binding fact agrees.  A reused FileKey at the
 * same event timestamp is otherwise ambiguous; overwriting the old path
 * would let a later Read inherit another handle's identity. */
static int edr_collector_file_key_binding_exact(const EdrCollectorFileKeyCacheEntry *entry,
                                                uint64_t file_key, uint64_t event_ns,
                                                uint64_t session_epoch,
                                                const char *canonical_path) {
  return entry && entry->file_key == file_key && entry->name_event_ns == event_ns &&
         entry->session_epoch == session_epoch && entry->name_end_event_ns == 0u &&
         canonical_path && canonical_path[0] && entry->path[0] &&
         edr_collector_equal_ci(entry->path, canonical_path);
}

/* NameCreate has the typed FileName for a later Read. Preserve a
 * short FileKey history with a NameDelete upper bound: delayed A4.4 decode
 * can still resolve an old Read, while a reused FileKey never escapes its
 * original [NameCreate, NameDelete) event-time interval. Individual
 * FileObject Cleanup/Close events do not end the shared FileKey name. */
static int edr_collector_kernel_file_track_metadata(const EVENT_RECORD *record,
                                                    uint64_t event_ns) {
  const EVENT_DESCRIPTOR *descriptor;
  uint64_t file_key = 0u;
  if (!record ||
      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) != 0 ||
      event_ns == 0u) {
    return 0;
  }
  descriptor = &record->EventHeader.EventDescriptor;
  if (edr_kernel_file_create_descriptor(descriptor) ||
      edr_kernel_file_close_descriptor(descriptor)) {
    uint64_t file_object = 0u;
    char path[EDR_BR_STR_LONG];
    char canonical_path[EDR_BR_STR_LONG];
    int is_create = edr_kernel_file_create_descriptor(descriptor);
    int named = is_create &&
        edr_tdh_kernel_file_extract_create_binding((PEVENT_RECORD)record, &file_object,
                                                     path, sizeof(path)) &&
        edr_collector_canonicalize_file_path(path, canonical_path, sizeof(canonical_path));
    if (!is_create) {
      (void)edr_tdh_kernel_file_extract_file_object((PEVENT_RECORD)record, &file_object);
    }
    AcquireSRWLockExclusive(&s_file_key_cache_lock);
    edr_collector_file_object_index_ensure_locked();
    if (!file_object) {
      /* An unidentifiable boundary makes older object lifetimes unsafe.
       * Retain the watermark so delayed metadata cannot resurrect them. */
      edr_collector_self_unresolved_write_clear_locked();
      edr_file_object_index_unknown_boundary(
          s_file_object_cache, &s_file_object_index,
          &s_file_object_history, event_ns);
    } else if (is_create) {
      edr_collector_self_unresolved_write_invalidate_locked(0u, file_object);
      edr_file_object_index_open(s_file_object_cache, &s_file_object_index,
                                 &s_file_object_history, file_object, event_ns,
                                 named ? canonical_path : NULL);
    } else {
      edr_collector_self_unresolved_write_invalidate_locked(0u, file_object);
      edr_file_object_index_close(s_file_object_cache, &s_file_object_index,
                                  &s_file_object_history, file_object, event_ns);
    }
    ReleaseSRWLockExclusive(&s_file_key_cache_lock);
    /* Opening is metadata, not evidence of access or mutation. A real Read
     * or Write may use this independently timed FileObject association. */
    return is_create ? 0 : 1;
  }
  if (edr_kernel_file_name_create_descriptor(descriptor)) {
    char path[EDR_BR_STR_LONG];
    char canonical_path[EDR_BR_STR_LONG];
    uint64_t session_epoch;
    int critical;
    int existing = 0;
    int ambiguous = 0;
    int allocated = 0;
    if (!edr_tdh_kernel_file_extract_name_binding((PEVENT_RECORD)record, &file_key, path,
                                                  sizeof(path))) {
      s_health.file_read_name_cache_misses++;
      /* This is a metadata-only NameCreate, not an attributed Read. A later
       * Read for this FileKey retains its own source-only assertion; globally
       * fusing here made ordinary provider schema noise permanent. */
      edr_collector_file_key_cache_invalidate(file_key);
      return 1;
    }
    if (!edr_collector_canonicalize_file_path(path, canonical_path, sizeof(canonical_path))) {
      s_health.file_read_name_cache_misses++;
      edr_collector_file_key_cache_invalidate(file_key);
      return 1;
    }
    /* `full_admission_event_types` intentionally retains all FileRead events
     * for later IR evaluation; it must not turn every ordinary NameCreate
     * into a protected cache resident.  Reuse the active compiled PCRE2
     * snapshot's path-only projection instead.  Process/user predicates are
     * deliberately ignored here, so this can only over-retain metadata. */
    critical = edr_p0_rule_ir_file_read_path_may_match(canonical_path, NULL);
    /* NameCreate owns only the FileKey -> path fact.  Its EventHeader actor
     * is not the eventual reader: handles can be inherited or duplicated,
     * and some provider builds omit ProcessStartKey on this metadata event.
     * Bind the actual actor from the Read event below, then validate that
     * generation live in preprocess. */
    AcquireSRWLockExclusive(&s_file_key_cache_lock);
    edr_collector_file_key_index_ensure_locked();
    edr_collector_self_unresolved_write_invalidate_locked(file_key, 0u);
    session_epoch = s_file_key_session_epoch;
    edr_collector_file_key_cache_purge_locked(event_ns, 0);
    EdrCollectorFileKeyCacheEntry *entry = NULL;
    uint32_t fk_bucket = edr_collector_file_key_bucket(file_key);
    for (uint32_t s = s_file_key_buckets[fk_bucket]; s != UINT32_MAX;
         s = s_file_key_hash_next[s]) {
      if (s_file_key_cache[s].file_key == file_key &&
          s_file_key_cache[s].name_event_ns == event_ns) {
        if (edr_collector_file_key_binding_exact(&s_file_key_cache[s], file_key, event_ns,
                                                 session_epoch,
                                                 canonical_path)) {
          entry = &s_file_key_cache[s];
          existing = 1;
        } else {
          ambiguous = 1;
        }
        break;
      }
    }
    if (!entry && !ambiguous) {
      entry = edr_collector_file_key_cache_alloc_locked(critical, event_ns);
      allocated = entry != NULL;
    }
    if (ambiguous) {
      /* Quarantine the conflicting key before another A4.4 decoder can read
       * the previously cached path. Reporting ambiguity while leaving the old
       * binding visible would turn a fail-closed disposition into false
       * attribution. */
      edr_collector_file_key_cache_invalidate_locked(file_key);
    }
    if (!entry) {
      ReleaseSRWLockExclusive(&s_file_key_cache_lock);
      /* Keep the two causes distinct. A same-time FileKey reuse quarantines
       * only that key; protected-capacity exhaustion leaves the collector
       * degraded until a later exact binding proves capacity recovered.
       * Neither condition discards the otherwise healthy provider epoch. */
      if (ambiguous) {
        s_health.file_read_file_key_ambiguities++;
      }
      edr_collector_file_read_metadata_gate_stage(
          record, event_ns, file_key, canonical_path,
          ambiguous ? EDR_P0_FILE_READ_REASON_FILE_KEY_AMBIGUOUS
                    : EDR_P0_FILE_READ_REASON_CRITICAL_BINDING_CAPACITY);
      return 1;
    }
    if (!existing) {
      uint32_t entry_idx = (uint32_t)(entry - s_file_key_cache);
      memset(entry, 0, sizeof(*entry));
      entry->file_key = file_key;
      entry->name_event_ns = event_ns;
      entry->session_epoch = session_epoch;
      entry->critical = critical ? 1u : 0u;
      snprintf(entry->path, sizeof(entry->path), "%s", canonical_path);
      /* Bound both directions because callbacks can arrive out of order.
       * Retain the earlier path for delayed Reads, never for a newer lifetime. */
      for (uint32_t s = s_file_key_buckets[fk_bucket]; s != UINT32_MAX;
           s = s_file_key_hash_next[s]) {
        EdrCollectorFileKeyCacheEntry *other = &s_file_key_cache[s];
        if (other == entry || other->file_key != file_key ||
            other->session_epoch != session_epoch) continue;
        other->name_end_event_ns = edr_file_key_lifetime_end(
            other->name_event_ns, other->name_end_event_ns, entry->name_event_ns);
        entry->name_end_event_ns = edr_file_key_lifetime_end(
            entry->name_event_ns, entry->name_end_event_ns, other->name_event_ns);
      }
      edr_collector_file_key_hash_insert_locked(entry_idx, file_key);
    }
    ReleaseSRWLockExclusive(&s_file_key_cache_lock);
    if (critical && allocated) {
      /* A successful new protected allocation, not an unrelated cached Read,
       * is the proof that the protected partition recovered capacity. */
      edr_collector_file_read_metadata_gate_note_capacity_recovered();
    }
    s_health.file_read_name_bindings++;
    return 1;
  }
  if (edr_kernel_file_name_delete_descriptor(descriptor)) {
    if (edr_tdh_kernel_file_extract_file_key((PEVENT_RECORD)record, &file_key) && file_key) {
      EdrCollectorFileKeyCacheEntry *latest = NULL;
      AcquireSRWLockExclusive(&s_file_key_cache_lock);
      edr_collector_file_key_index_ensure_locked();
      edr_collector_self_unresolved_write_invalidate_locked(file_key, 0u);
      uint32_t fk_bucket = edr_collector_file_key_bucket(file_key);
      for (uint32_t s = s_file_key_buckets[fk_bucket]; s != UINT32_MAX;
           s = s_file_key_hash_next[s]) {
        EdrCollectorFileKeyCacheEntry *entry = &s_file_key_cache[s];
        if (entry->file_key != file_key || entry->session_epoch != s_file_key_session_epoch ||
            !entry->path[0] ||
            entry->name_event_ns > event_ns ||
            (entry->name_end_event_ns != 0u && event_ns >= entry->name_end_event_ns)) {
          continue;
        }
        if (!latest || entry->name_event_ns > latest->name_event_ns) {
          latest = entry;
        }
      }
      if (latest) latest->name_end_event_ns = event_ns;
      ReleaseSRWLockExclusive(&s_file_key_cache_lock);
    } else {
      s_health.file_read_name_cache_misses++;
      edr_collector_file_key_cache_invalidate(0u);
    }
    return 1;
  }
  return 0;
}

static EdrFileWriteUnresolvedReason edr_collector_file_write_failure_reason(
    uint32_t actor_pid, const char *problem, EdrFileObjectResolutionStatus status) {
  if (problem) {
    if (strcmp(problem, EDR_P0_FILE_READ_REASON_FILE_KEY_AMBIGUOUS) == 0)
      return EDR_FILE_WRITE_UNRESOLVED_KEY_AMBIGUOUS;
    if (strcmp(problem, "file_write_binding_conflict") == 0)
      return EDR_FILE_WRITE_UNRESOLVED_BINDING_CONFLICT;
    if (strcmp(problem, "file_object_history_expired") == 0)
      return EDR_FILE_WRITE_UNRESOLVED_HISTORY_DISCARDED;
    if (strcmp(problem, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED) == 0)
      return EDR_FILE_WRITE_UNRESOLVED_PATH_UNAVAILABLE;
  }
  if (!actor_pid) return EDR_FILE_WRITE_UNRESOLVED_ACTOR;
  switch (status) {
    case EDR_FILE_OBJECT_CLOSED: return EDR_FILE_WRITE_UNRESOLVED_LIFETIME_ENDED;
    case EDR_FILE_OBJECT_PATH_UNAVAILABLE: return EDR_FILE_WRITE_UNRESOLVED_PATH_UNAVAILABLE;
    case EDR_FILE_OBJECT_CONFLICT: return EDR_FILE_WRITE_UNRESOLVED_OBJECT_CONFLICT;
    case EDR_FILE_OBJECT_HISTORY_DISCARDED: return EDR_FILE_WRITE_UNRESOLVED_HISTORY_DISCARDED;
    case EDR_FILE_OBJECT_UNKNOWN_BOUNDARY: return EDR_FILE_WRITE_UNRESOLVED_UNKNOWN_BOUNDARY;
    /* A resolved object can still exceed the caller's destination capacity. */
    case EDR_FILE_OBJECT_RESOLVED: return EDR_FILE_WRITE_UNRESOLVED_PATH_UNAVAILABLE;
    default: return EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME;
  }
}

static int edr_collector_kernel_file_io_resolve(const EVENT_RECORD *record,
                                                  uint64_t event_ns, uint64_t *out_file_key,
                                                  char *path_out, size_t path_cap,
                                                  const char **out_gate_reason,
                                                  uint64_t *out_file_object,
                                                  const char **out_binding_quality,
                                                  EdrFileWriteUnresolvedReason *out_failure_reason) {
  const EVENT_DESCRIPTOR *descriptor;
  uint64_t file_key = 0u;
  uint64_t file_object = 0u;
  uint64_t best_name_event_ns = 0u;
  uint64_t session_epoch;
  uint32_t read_pid;
  int is_read;
  int resolved = 0;
  int have_problem = 0;
  int key_expired = 0;
  EdrFileObjectResolution object_resolution = {0};
  EdrFileObjectHistory object_history = {0};
  uint64_t diagnostic_ordinal = 0u;
  char problem_path[EDR_BR_STR_LONG];
  const char *problem_reason = NULL;
  if (out_failure_reason) *out_failure_reason = EDR_FILE_WRITE_UNRESOLVED_INVALID_EVENT;
  if (out_file_key) *out_file_key = 0u;
  if (out_file_object) *out_file_object = 0u;
  if (out_binding_quality) *out_binding_quality = "etw_filekey_namecreate";
  if (out_gate_reason) *out_gate_reason = NULL;
  problem_path[0] = '\0';
  if (!record || !out_file_key || !path_out || path_cap == 0u || event_ns == 0u ||
      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) != 0) {
    return 0;
  }
  path_out[0] = '\0';
  descriptor = &record->EventHeader.EventDescriptor;
  is_read = edr_kernel_file_read_descriptor(descriptor);
  if (edr_kernel_file_create_descriptor(descriptor) ||
      edr_kernel_file_create_new_descriptor(descriptor)) {
    char reported_path[EDR_BR_STR_LONG];
    if (record->EventHeader.ProcessId &&
        edr_tdh_kernel_file_extract_create_binding((PEVENT_RECORD)record, &file_object,
                                                     reported_path, sizeof(reported_path)) &&
        edr_collector_canonicalize_file_path(reported_path, path_out, path_cap)) {
      if (out_file_object) *out_file_object = file_object;
      if (out_binding_quality)
        *out_binding_quality = edr_kernel_file_create_new_descriptor(descriptor)
                                   ? "etw_create_new_path" : "etw_fileobject_create";
      return 1;
    }
    if (out_gate_reason) *out_gate_reason = "file_create_path_unresolved";
    return 0;
  }
  if ((!is_read && !edr_kernel_file_write_descriptor(descriptor) &&
       !edr_kernel_file_mutation_path_descriptor(descriptor)) ||
      !edr_tdh_kernel_file_extract_file_key((PEVENT_RECORD)record, &file_key) || !file_key) {
    if (out_failure_reason) *out_failure_reason = EDR_FILE_WRITE_UNRESOLVED_MISSING_KEY;
    if (out_gate_reason) *out_gate_reason = EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
    return 0;
  }
  *out_file_key = file_key;
  read_pid = (uint32_t)record->EventHeader.ProcessId;
  if (descriptor->Id == 26u && read_pid) {
    char reported_path[EDR_BR_STR_LONG];
    /* DeletePath carries its own target name. A NameDelete/Close callback
     * must not invalidate that independent event field through cache order. */
    if (edr_tdh_kernel_file_extract_mutation_path((PEVENT_RECORD)record,
                                                   reported_path, sizeof(reported_path)) &&
        edr_collector_canonicalize_file_path(reported_path, path_out, path_cap)) {
      if (out_binding_quality) *out_binding_quality = "etw_mutation_path";
      return 1;
    }
    if (out_gate_reason) *out_gate_reason = "file_delete_path_unresolved";
    return 0;
  }
  /* Both Read and Write carry FileObject independently from FileKey. An
   * existing file may have Create/Read but no NameCreate in this session. */
  (void)edr_tdh_kernel_file_extract_file_object((PEVENT_RECORD)record, &file_object);
  if (out_file_object) *out_file_object = file_object;
  AcquireSRWLockExclusive(&s_file_key_cache_lock);
  edr_collector_file_key_index_ensure_locked();
  edr_collector_file_object_index_ensure_locked();
  session_epoch = s_file_key_session_epoch;
  edr_collector_file_key_cache_purge_locked(event_ns, 0);
  uint32_t fk_bucket = edr_collector_file_key_bucket(file_key);
  for (uint32_t s = s_file_key_buckets[fk_bucket]; s != UINT32_MAX;
       s = s_file_key_hash_next[s]) {
    const EdrCollectorFileKeyCacheEntry *entry = &s_file_key_cache[s];
    if (entry->file_key != file_key || !entry->path[0] ||
        entry->session_epoch != session_epoch ||
        !edr_file_key_lifetime_is_newer(entry->name_event_ns, event_ns,
                                       best_name_event_ns)) {
      continue;
    }
    best_name_event_ns = entry->name_event_ns;
    resolved = 0;
    have_problem = 0;
    key_expired = 0;
    /* Equal timestamps have no documented ordering across callbacks, so they
     * cannot resolve a Read against a closed/reused handle.  Preserve the
     * known path only to make the resulting source-only gate attributable. */
    if (!edr_file_key_lifetime_contains(entry->name_event_ns,
                                        entry->name_end_event_ns, event_ns)) {
      snprintf(problem_path, sizeof(problem_path), "%s", entry->path);
      have_problem = 1;
      problem_reason = EDR_P0_FILE_READ_REASON_FILE_KEY_AMBIGUOUS;
      key_expired = entry->name_end_event_ns != 0u &&
                    event_ns > entry->name_end_event_ns;
      continue;
    }
    /* NameCreate binds the file object, not the process that will eventually
     * read it. Some supported Kernel-File schemas omit the actor StartKey on
     * Read, including the observed Windows ARM64 provider. Retain the exact
     * FileKey/name/epoch fact when PID is present; preprocess binds that PID
     * to a live StartKey + creation FILETIME and proves the event timestamp
     * is not from an older PID lifetime before P0 matching. */
    if (!read_pid) {
      snprintf(problem_path, sizeof(problem_path), "%s", entry->path);
      have_problem = 1;
      problem_reason = EDR_P0_FILE_READ_REASON_LIVE_GENERATION_UNAVAILABLE;
      continue;
    }
    if (strlen(entry->path) >= path_cap) {
      have_problem = 1;
      problem_reason = EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
      continue;
    }
    memcpy(path_out, entry->path, strlen(entry->path) + 1u);
    resolved = 1;
  }
  if (read_pid && file_object) {
    const char *object_path = edr_file_object_index_resolve_detail(
        s_file_object_cache, &s_file_object_index, &s_file_object_history,
        file_object, event_ns, &object_resolution);
    int conflict = 0;
    const char *selected = edr_file_mutation_binding_select(
        resolved ? path_out : NULL, object_path, have_problem, key_expired, &conflict);
    if (conflict) {
      resolved = 0;
      have_problem = 1;
      problem_reason = is_read ? EDR_P0_FILE_READ_REASON_FILE_KEY_AMBIGUOUS
                               : "file_write_binding_conflict";
    } else if (!resolved && selected && strlen(selected) < path_cap) {
      /* Use the actual I/O event's FileObject, not a guessed FileKey or the
       * opener PID. Preprocess still validates the actual reader/writer's
       * generation. The object history rejects closed, ambiguous or evicted
       * lifetimes, including delayed decode after Close and pointer reuse. */
      memcpy(path_out, selected, strlen(selected) + 1u);
      have_problem = 0;
      problem_reason = NULL;
      if (out_binding_quality) *out_binding_quality = "etw_fileobject_create";
      resolved = 1;
    } else if (!resolved && !have_problem &&
               event_ns <= s_file_object_history.discarded_through) {
      have_problem = 1;
      problem_reason = is_read ? EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED
                               : "file_object_history_expired";
    }
  }
  if (!resolved) {
    object_history = s_file_object_history;
  }
  ReleaseSRWLockExclusive(&s_file_key_cache_lock);
  if (!resolved && read_pid &&
      edr_kernel_file_mutation_path_descriptor(descriptor)) {
    char reported_path[EDR_BR_STR_LONG];
    if (edr_tdh_kernel_file_extract_mutation_path((PEVENT_RECORD)record,
                                                   reported_path, sizeof(reported_path)) &&
        edr_collector_canonicalize_file_path(reported_path, path_out, path_cap)) {
      resolved = 1;
      /* No cache-derived source path is retained in this fallback. */
      if (out_binding_quality) *out_binding_quality = "etw_mutation_path";
    }
  }
  if (!resolved) {
    uint8_t cache_has_start_key = 0u;
    int cache_self_unresolved =
        edr_kernel_file_write_descriptor(descriptor) && !have_problem &&
        best_name_event_ns == 0u && file_key != 0u && file_object != 0u &&
        object_resolution.status == EDR_FILE_OBJECT_MISSING &&
        edr_collector_self_unresolved_write_actor_matches(record, event_ns,
                                                          &cache_has_start_key);
    /* Count final failures only; successful mutation-path fallback must not
     * consume the first/power-of-two diagnostic samples. */
    AcquireSRWLockExclusive(&s_file_key_cache_lock);
    diagnostic_ordinal = ++s_file_io_binding_failures;
    uint64_t missing_no_eviction = s_file_io_binding_missing_no_eviction;
    uint64_t missing_after_eviction = s_file_io_binding_missing_after_eviction;
    if (!have_problem && best_name_event_ns == 0u &&
        object_resolution.status == EDR_FILE_OBJECT_MISSING) {
      if (object_history.evictions == 0u) {
        missing_no_eviction = ++s_file_io_binding_missing_no_eviction;
      } else {
        missing_after_eviction = ++s_file_io_binding_missing_after_eviction;
      }
    }
    if (cache_self_unresolved && session_epoch == s_file_key_session_epoch) {
      int already_cached = 0;
      for (size_t i = 0u; i < EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE; ++i) {
        const EdrCollectorSelfUnresolvedWriteEntry *e =
            &s_self_unresolved_write_cache[i];
        if (e->session_epoch == session_epoch && e->file_key == file_key &&
            e->file_object == file_object &&
            e->has_start_key == cache_has_start_key) {
          already_cached = 1;
          break;
        }
      }
      if (!already_cached) {
        EdrCollectorSelfUnresolvedWriteEntry *slot_e =
            &s_self_unresolved_write_cache[s_self_unresolved_write_next++ %
                                           EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE];
        slot_e->session_epoch = session_epoch;
        slot_e->file_key = file_key;
        slot_e->file_object = file_object;
        slot_e->has_start_key = cache_has_start_key;
      }
    }
    ReleaseSRWLockExclusive(&s_file_key_cache_lock);
    /* Keep diagnostic subreasons local: the durable source-only contract is
     * unchanged. Snapshot under the cache lock above, print outside it. The
     * last eviction is context, NOT proof it caused this event's rejection. */
    if (diagnostic_ordinal <= 3u ||
        (diagnostic_ordinal & (diagnostic_ordinal - 1u)) == 0u) {
      fprintf(stderr,
          "[collector] file_binding_unresolved count=%llu event_id=%u pid=%lu "
          "event_ns=%llu session_epoch=%llu file_key=0x%llx file_object=0x%llx "
          "key_name_ns=%llu key_rejected=%d object_status=%s opened_at=%llu closed_at=%llu "
          "admission_watermark=%llu evictions=%llu no_eviction_missing=%llu "
          "after_eviction_missing=%llu last_evicted_object=0x%llx last_evicted_at=%llu\n",
          (unsigned long long)diagnostic_ordinal, (unsigned)descriptor->Id,
          (unsigned long)read_pid, (unsigned long long)event_ns,
          (unsigned long long)session_epoch, (unsigned long long)file_key,
          (unsigned long long)file_object, (unsigned long long)best_name_event_ns,
          have_problem, edr_file_object_resolution_name(object_resolution.status),
          (unsigned long long)object_resolution.opened_at,
          (unsigned long long)object_resolution.closed_at,
          (unsigned long long)object_history.discarded_through,
          (unsigned long long)object_history.evictions,
          (unsigned long long)missing_no_eviction,
          (unsigned long long)missing_after_eviction,
          (unsigned long long)object_history.last_evicted_object,
          (unsigned long long)object_history.last_evicted_at);
    }
    if (have_problem) {
      snprintf(path_out, path_cap, "%s", problem_path);
      if (out_gate_reason) *out_gate_reason = problem_reason;
      if (is_read && problem_reason &&
          strcmp(problem_reason, EDR_P0_FILE_READ_REASON_FILE_KEY_AMBIGUOUS) == 0) {
        s_health.file_read_file_key_ambiguities++;
      }
    } else if (out_gate_reason) {
      *out_gate_reason = EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED;
    }
    if (out_failure_reason)
      *out_failure_reason = edr_collector_file_write_failure_reason(
          read_pid, have_problem ? problem_reason : NULL, object_resolution.status);
    if (is_read) s_health.file_read_name_cache_misses++;
    return 0;
  }
  *out_file_key = file_key;
  if (is_read) edr_collector_file_read_metadata_gate_note_resolved();
  return 1;
}

static int edr_collector_append_file_io_binding(EdrEventSlot *slot, uint64_t file_key,
                                                  const char *path, uint64_t file_object,
                                                  const char *binding_quality) {
  char key_text[32];
  if (!slot || (slot->type != EDR_EVENT_FILE_READ && slot->type != EDR_EVENT_FILE_WRITE &&
                slot->type != EDR_EVENT_FILE_RENAME && slot->type != EDR_EVENT_FILE_DELETE &&
                slot->type != EDR_EVENT_FILE_CREATE) ||
      (!file_key && slot->type != EDR_EVENT_FILE_CREATE) || !path || !path[0]) {
    return 0;
  }
  if ((slot->type == EDR_EVENT_FILE_READ || slot->type == EDR_EVENT_FILE_WRITE) && file_object) {
    snprintf(key_text, sizeof(key_text), "0x%llx", (unsigned long long)file_object);
    if (edr_collector_slot_append_kv(slot, slot->type == EDR_EVENT_FILE_READ
                                              ? "file_read_file_object"
                                              : "file_write_file_object", key_text) != EDR_SLOT_KV_APPENDED)
      return 0;
  }
  snprintf(key_text, sizeof(key_text), "0x%llx", (unsigned long long)file_key);
  return edr_collector_slot_append_kv(slot, "file", path) == EDR_SLOT_KV_APPENDED &&
         edr_collector_slot_append_kv(slot, "file_key", key_text) == EDR_SLOT_KV_APPENDED &&
         edr_collector_slot_append_kv(slot, slot->type == EDR_EVENT_FILE_READ
                                              ? "file_read_binding_quality"
                                              : "file_write_binding_quality",
                                      binding_quality) == EDR_SLOT_KV_APPENDED;
}

/* File I/O authority comes from typed, event-time-bounded name bindings,
 * not from arbitrary provider properties.  A compact base payload reserves
 * enough room for the canonical path and generation tuple under ETW load. */
static size_t edr_collector_build_file_io_slot_payload(const EVENT_RECORD *record,
                                                         const char *tag,
                                                         uint8_t *out,
                                                         size_t cap) {
  if (!record || !tag || !out || cap == 0u) return 0u;
  int n = snprintf((char *)out, cap, "ETW1\nprov=%s\npid=%lu\neid=%u\nop=%u\n",
                   tag, (unsigned long)record->EventHeader.ProcessId,
                   (unsigned)record->EventHeader.EventDescriptor.Id,
                   (unsigned)record->EventHeader.EventDescriptor.Opcode);
  if (n < 0 || (size_t)n >= cap) return 0u;
  return (size_t)n + 1u;
}

static int edr_collector_starts_with_ci(const char *s, const char *prefix) {
  if (!s || !prefix) return 0;
  while (*prefix) {
    char a = *s++;
    char b = *prefix++;
    if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
    if (b >= 'A' && b <= 'Z') b = (char)(b - 'A' + 'a');
    if (a != b) return 0;
  }
  return 1;
}

static int edr_collector_equal_ci(const char *a, const char *b) {
  return edr_collector_starts_with_ci(a, b) && edr_collector_starts_with_ci(b, a);
}

/* Build a bounded, read-only device map at collector startup. ETW callbacks
 * only consult this cache; QueryDosDevice is never called on callback paths. */
static void edr_collector_init_device_map(void) {
  s_device_map_count = 0u;
  for (char drive = 'A'; drive <= 'Z' && s_device_map_count < EDR_COLLECTOR_DEVICE_MAP; drive++) {
    char name[3] = {drive, ':', '\0'};
    char target[128];
    DWORD n = QueryDosDeviceA(name, target, (DWORD)sizeof(target));
    if (n == 0u || !target[0]) continue;
    EdrCollectorDeviceMap *m = &s_device_map[s_device_map_count++];
    snprintf(m->device_prefix, sizeof(m->device_prefix), "%s", target);
    snprintf(m->drive, sizeof(m->drive), "%s", name);
  }
}

static void edr_collector_append_image_path_metadata(EdrEventSlot *slot) {
  EdrBehaviorRecord br;
  if (!slot || slot->type != EDR_EVENT_PROCESS_CREATE) return;
  edr_behavior_from_slot(slot, &br);
  if (!br.exe_path[0]) return;
  const char *raw = br.exe_path;
  const char *canonical = raw;
  const char *name_space = "win32";
  const char *status = "RESOLVED";
  const char *source = "event";
  char mapped[EDR_BR_STR_LONG];
  mapped[0] = '\0';
  if (edr_collector_starts_with_ci(raw, "\\Device\\HarddiskVolume")) {
    name_space = "nt_device";
    status = "NOT_EVALUABLE";
    source = "device_map_miss";
    for (uint32_t i = 0; i < s_device_map_count; i++) {
      const EdrCollectorDeviceMap *m = &s_device_map[i];
      if (!edr_collector_starts_with_ci(raw, m->device_prefix)) continue;
      snprintf(mapped, sizeof(mapped), "%s%s", m->drive, raw + strlen(m->device_prefix));
      canonical = mapped;
      status = "RESOLVED";
      source = "querydosdevice_cache";
      break;
    }
  } else if (edr_collector_starts_with_ci(raw, "\\??\\") ||
             edr_collector_starts_with_ci(raw, "\\Global??\\")) {
    name_space = "nt_dos";
    canonical = raw + (raw[1] == '?' ? 4u : 10u);
    source = "nt_dos_prefix";
  }
  (void)edr_collector_slot_append_kv(slot, "img_raw", raw);
  (void)edr_collector_slot_append_kv(slot, "img_canonical", canonical);
  (void)edr_collector_slot_append_kv(slot, "img_namespace", name_space);
  (void)edr_collector_slot_append_kv(slot, "img_resolution_status", status);
  (void)edr_collector_slot_append_kv(slot, "img_resolution_source", source);
  if (strcmp(status, "RESOLVED") == 0) {
    (void)edr_collector_slot_append_kv(slot, "img", canonical);
  }
}

static int edr_collector_event_process_start_key(const EVENT_RECORD *record,
                                                 uint64_t *out_start_key) {
  if (out_start_key) *out_start_key = 0u;
  if (!record || !out_start_key || !record->ExtendedData) return 0;
  for (USHORT i = 0u; i < record->ExtendedDataCount; ++i) {
    const EVENT_HEADER_EXTENDED_DATA_ITEM *item = &record->ExtendedData[i];
    EdrEventExtendedItemProcessStartKey key_item;
    if (item->ExtType != EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY ||
        item->DataSize < sizeof(key_item) || item->DataPtr == 0u) {
      continue;
    }
    memcpy(&key_item, (const void *)(ULONG_PTR)item->DataPtr, sizeof(key_item));
    if (key_item.ProcessStartKey != 0u) {
      *out_start_key = (uint64_t)key_item.ProcessStartKey;
      return 1;
    }
  }
  return 0;
}

/* Filter only a typed Read from this live Agent generation. Keep provider
 * metadata: a handle opened here can later be read by another process.
 * Unknown time, another StartKey, canary-marked PIDs and diagnostic self collection
 * retain the normal path and its source-only failure contract. */
static int edr_agent_self_suppress_file_read_source(const EVENT_RECORD *record,
                                                    uint64_t event_ns) {
  uint64_t start_key = 0u;
  uint32_t pid;
  if (!record || !event_ns || edr_collector_keep_agent_self_events() ||
      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE,
             sizeof(GUID)) != 0 ||
      !edr_kernel_file_read_descriptor(&record->EventHeader.EventDescriptor)) {
    return 0;
  }
  pid = record->EventHeader.ProcessId;
  if (edr_policy_canary_pid_seen(pid, edr_policy_canary_now_ns())) return 0;
  (void)edr_collector_event_process_start_key(record, &start_key);
  if (!edr_collector_self_identity_matches_file_actor(
          &s_agent_self_identity, pid, event_ns, start_key)) return 0;
  edr_agent_self_count_drop_source(EDR_AGENT_SELF_DROP_DIRECT_PID);
  return 1;
}

static int edr_collector_self_unresolved_write_actor_matches(
    const EVENT_RECORD *record, uint64_t event_ns, uint8_t *out_has_start_key) {
  uint64_t start_key = 0u;
  uint32_t pid;
  if (out_has_start_key) *out_has_start_key = 0u;
  if (!record || !event_ns || edr_collector_keep_agent_self_events() ||
      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE,
             sizeof(GUID)) != 0 ||
      !edr_kernel_file_write_descriptor(&record->EventHeader.EventDescriptor)) {
    return 0;
  }
  pid = record->EventHeader.ProcessId;
  if (!s_agent_self_identity.pid || pid != s_agent_self_identity.pid) return 0;
  if (edr_policy_canary_pid_seen(pid, edr_policy_canary_now_ns())) return 0;
  (void)edr_collector_event_process_start_key(record, &start_key);
  if (!edr_collector_self_identity_matches_file_actor(
          &s_agent_self_identity, pid, event_ns, start_key)) {
    return 0;
  }
  if (out_has_start_key) *out_has_start_key = start_key != 0u ? 1u : 0u;
  return 1;
}

static int edr_agent_self_suppress_cached_unresolved_file_write(
    const EVENT_RECORD *record, uint64_t event_ns) {
  uint8_t has_start_key = 0u;
  uint64_t file_key = 0u;
  uint64_t file_object = 0u;
  int matched = 0;
  if (!record || !s_agent_self_identity.pid ||
      record->EventHeader.ProcessId != s_agent_self_identity.pid) {
    return 0;
  }
  if (!edr_collector_self_unresolved_write_actor_matches(record, event_ns,
                                                        &has_start_key)) {
    return 0;
  }
  if (!edr_tdh_kernel_file_extract_file_key((PEVENT_RECORD)record, &file_key) ||
      !file_key ||
      !edr_tdh_kernel_file_extract_file_object((PEVENT_RECORD)record,
                                               &file_object) ||
      !file_object) {
    return 0;
  }
  AcquireSRWLockShared(&s_file_key_cache_lock);
  for (size_t i = 0u; i < EDR_COLLECTOR_SELF_UNRESOLVED_WRITE_CACHE; ++i) {
    const EdrCollectorSelfUnresolvedWriteEntry *e =
        &s_self_unresolved_write_cache[i];
    if (e->session_epoch == s_file_key_session_epoch &&
        e->file_key == file_key && e->file_object == file_object &&
        e->has_start_key == has_start_key) {
      matched = 1;
      break;
    }
  }
  ReleaseSRWLockShared(&s_file_key_cache_lock);
  if (!matched) return 0;
  edr_agent_self_count_drop_source(EDR_AGENT_SELF_DROP_DIRECT_PID);
  return 1;
}

/* EventHeader.TimeStamp is retained strictly as source event time.  For a
 * Kernel-Process Start, target generation comes from the TDH event payload
 * and is validated against a handle for that target PID.  The extended
 * ProcessStartKey belongs to the process logging the event, so it is used
 * only for actor events such as Kernel-File Read. */
static void edr_collector_append_event_process_generation_with_handle(
    EdrEventSlot *slot, const EVENT_RECORD *record,
    HANDLE *preopened_process_inout, uint32_t preopened_pid) {
  char value[32];
  uint64_t event_filetime;
  uint64_t start_key = 0u;
  int is_kernel_process;
  int is_kernel_file_read;
  HANDLE preopened_process = NULL;
  if (preopened_process_inout && *preopened_process_inout) {
    preopened_process = *preopened_process_inout;
    *preopened_process_inout = NULL;
  }
  if (!slot || !record) {
    if (preopened_process) CloseHandle(preopened_process);
    return;
  }
  is_kernel_process = slot->type == EDR_EVENT_PROCESS_CREATE &&
                      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_PROCESS,
                             sizeof(GUID)) == 0 &&
                      record->EventHeader.EventDescriptor.Opcode == 1u;
  is_kernel_file_read = slot->type == EDR_EVENT_FILE_READ &&
                        memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE,
                               sizeof(GUID)) == 0 &&
                        edr_kernel_file_read_descriptor(&record->EventHeader.EventDescriptor);
  int is_kernel_file_write = slot->type == EDR_EVENT_FILE_WRITE &&
                            memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE,
                                   sizeof(GUID)) == 0 &&
                            edr_kernel_file_write_descriptor(&record->EventHeader.EventDescriptor);
  int is_kernel_file_context =
      (slot->type == EDR_EVENT_FILE_CREATE || slot->type == EDR_EVENT_FILE_RENAME ||
       slot->type == EDR_EVENT_FILE_DELETE) &&
      memcmp(&record->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0;
  if (!is_kernel_process && !is_kernel_file_read && !is_kernel_file_write &&
      !is_kernel_file_context) {
    if (preopened_process) CloseHandle(preopened_process);
    return;
  }
  event_filetime = edr_collector_event_timestamp_filetime_100ns(record);
  if (event_filetime) {
    snprintf(value, sizeof(value), "%llu", (unsigned long long)event_filetime);
    (void)edr_collector_slot_append_kv(slot, "event_time_filetime_100ns", value);
  }
  if (is_kernel_process) {
    EdrBehaviorRecord process_start;
    EdrLiveProcessGeneration live;
    char reason[96];
    HANDLE process = NULL;
    DWORD live_err = ERROR_SUCCESS;
    int query_ok = 0;
    /* The documented Kernel-Process manifest carries target PID/CreateTime,
     * but no target ProcessStartKey. EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY
     * identifies the process logging the event (normally System here).
     * Never overwrite it with the event header key or relabel it as the
     * target generation. Query the target while
     * handling ProcessStart, then require both PID and the provider's exact
     * creation FILETIME before publishing the returned native StartKey. */
    edr_behavior_from_slot(slot, &process_start);
    if (process_start.process_start_key != 0u &&
        process_start.process_creation_filetime_100ns != 0u) {
      if (preopened_process) CloseHandle(preopened_process);
      return;
    }
    memset(&live, 0, sizeof(live));
    reason[0] = '\0';
    if (process_start.pid != 0u &&
        process_start.process_creation_filetime_100ns != 0u) {
      if (preopened_process && preopened_pid == process_start.pid) {
        process = preopened_process;
        preopened_process = NULL;
      } else {
        if (preopened_process) {
          CloseHandle(preopened_process);
          preopened_process = NULL;
        }
        process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                              (DWORD)process_start.pid);
        if (!process) live_err = GetLastError();
      }
    } else if (preopened_process) {
      CloseHandle(preopened_process);
      preopened_process = NULL;
    }
    if (process) {
      query_ok = edr_process_generation_query_live(process, &live, reason,
                                                   sizeof(reason));
      if (!query_ok) live_err = GetLastError();
    }
    if (process && query_ok &&
        live.pid == process_start.pid &&
        live.creation_filetime_100ns ==
            process_start.process_creation_filetime_100ns &&
        live.process_start_key != 0u) {
      snprintf(value, sizeof(value), "%llu",
               (unsigned long long)live.process_start_key);
      (void)edr_collector_slot_append_kv(slot, "process_start_key", value);
      (void)edr_collector_slot_append_kv(slot, "process_generation_source",
                                         "kernel_process_live_verified");
      if (!process_start.cmdline[0]) {
        char command_line[EDR_BR_STR_CMDLINE];
        if (edr_process_command_line_query_live(process, command_line,
                                                sizeof(command_line), reason,
                                                sizeof(reason))) {
          EdrSlotKvResult command_result = edr_collector_slot_append_kv(
              slot, "cmd", command_line);
          EdrSlotKvResult origin_result = EDR_SLOT_KV_EMPTY;
          if (command_result == EDR_SLOT_KV_APPENDED) {
            origin_result = edr_collector_slot_append_kv(
                slot, "command_line_origin", "live_same_generation");
          }
          if (command_result != EDR_SLOT_KV_APPENDED ||
              origin_result != EDR_SLOT_KV_APPENDED) {
            /* The live query is authoritative only when both the value and
             * its provenance fit. Preserve an explicit loss marker when the
             * envelope rejects either append; never publish an unlabelled
             * missing enrichment. */
            InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
            if (edr_collector_slot_append_kv(
                    slot, "source_completeness", "TRUNCATED") !=
                EDR_SLOT_KV_APPENDED) {
              InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
            }
            if (edr_collector_slot_append_kv(
                    slot, "source_truncated_fields", "source.cmdline") !=
                EDR_SLOT_KV_APPENDED) {
              InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
            }
          }
        }
      }
      if (edr_process_start_token_capture(process, &live, &process_start, slot) < 0) {
        InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
      }
      CloseHandle(process);
      return;
    }
    const char *diag_reason = "kernel_process_live_generation_unavailable";
    if (process_start.process_creation_filetime_100ns == 0u) {
      diag_reason = "kernel_process_create_time_unavailable";
    } else if (process_start.pid == 0u) {
      diag_reason = "kernel_process_target_pid_unavailable";
    } else if (!process) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.process_start_live_open_failed);
      diag_reason = "process_start_live_open_failed";
    } else if (!query_ok) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.process_start_live_query_failed);
      diag_reason = reason[0] ? reason : "process_start_live_query_failed";
    } else {
      InterlockedIncrement64((volatile LONG64 *)&s_health.process_start_live_birth_mismatch);
      diag_reason = "process_start_live_birth_mismatch";
    }
    if (process) {
      CloseHandle(process);
    }
    uint64_t miss_count = (uint64_t)InterlockedIncrement64(
        (volatile LONG64 *)&s_health.process_start_key_missing_events);
    if (miss_count <= 3u || (miss_count & (miss_count - 1u)) == 0u) {
      fprintf(stderr,
              "[collector] process_start generation unavailable pid=%u birth=%llu winerr=%lu count=%llu reason=%s\n",
              process_start.pid,
              (unsigned long long)process_start.process_creation_filetime_100ns,
              (unsigned long)live_err,
              (unsigned long long)miss_count,
              diag_reason);
    }
    (void)edr_collector_slot_append_kv(
        slot, "process_generation_source",
        process_start.process_creation_filetime_100ns == 0u
            ? "kernel_process_create_time_unavailable"
            : (process_start.pid == 0u
                   ? "kernel_process_target_pid_unavailable"
                   : "kernel_process_live_generation_unavailable"));
    return;
  }
  if (preopened_process) {
    CloseHandle(preopened_process);
    preopened_process = NULL;
  }
  if (edr_collector_event_process_start_key(record, &start_key)) {
    snprintf(value, sizeof(value), "%llu", (unsigned long long)start_key);
    (void)edr_collector_slot_append_kv(slot, "process_start_key", value);
    (void)edr_collector_slot_append_kv(slot, "process_generation_source",
                                       "etw_actor_process_start_key");
    if (is_kernel_file_read) {
      (void)edr_collector_slot_append_kv(slot, "file_read_generation_quality",
                                         "etw_process_start_key");
    }
  } else {
    InterlockedIncrement64((volatile LONG64 *)&s_health.process_start_key_missing_events);
    (void)edr_collector_slot_append_kv(slot, "process_generation_source",
                                       "etw_process_start_key_unavailable");
    if (is_kernel_file_read) {
      s_health.file_read_generation_unavailable++;
      /* Preprocess still has the documented live PID/event-time binding
       * path. Absence of an optional ETW item is not a terminal disposition. */
      (void)edr_collector_slot_append_kv(slot, "file_read_generation_quality",
                                         "process_start_key_unavailable");
    }
  }
}

static void edr_collector_append_event_process_generation(EdrEventSlot *slot,
                                                           const EVENT_RECORD *record) {
  edr_collector_append_event_process_generation_with_handle(slot, record, NULL, 0u);
}

static void edr_collector_registry_writeback_identity(EdrEventSlot *slot,
                                                      const EdrBehaviorRecord *br) {
  const char *raw;
  if (!slot || !br || br->pid == 0u ||
      !edr_collector_registry_event_type(slot->type)) {
    return;
  }
  raw = (const char *)slot->data;
  if (!strstr(raw, "\nimg=")) {
    edr_collector_slot_append_kv(slot, "img",
                                 br->exe_path[0] ? br->exe_path : br->process_name);
  }
  raw = (const char *)slot->data;
  if (!strstr(raw, "\ncmd=")) {
    (void)edr_collector_slot_append_command(slot, br);
  }
}

static void edr_collector_file_read_writeback_actor(EdrEventSlot *slot,
                                                     const EdrBehaviorRecord *br) {
  const char *raw;
  if (!slot || !br || slot->type != EDR_EVENT_FILE_READ) return;
  if (!br->process_start_key || !br->process_name[0] || !br->exe_path[0]) {
    s_health.file_read_actor_generation_unavailable++;
    /* This cache miss is provisional. Preprocess must query the already
     * validated live actor handle or emit a precise source-only failure. */
    (void)edr_collector_slot_append_kv(slot, "file_read_actor_quality",
                                       "actor_generation_unavailable");
    return;
  }
  /* Kernel-File does not name the actor image.  Write the exact-generation
   * cache value as the final image field, together with its already-resolved
   * canonical representation, so a later parser cannot prefer a stray raw
   * provider field over the bound actor. */
  (void)edr_collector_slot_append_kv(slot, "img", br->exe_path);
  (void)edr_collector_slot_append_kv(slot, "img_raw", br->exe_path);
  (void)edr_collector_slot_append_kv(slot, "img_canonical", br->exe_path);
  (void)edr_collector_slot_append_kv(slot, "img_namespace",
                                     edr_windows_image_path_namespace(br->exe_path));
  (void)edr_collector_slot_append_kv(slot, "img_resolution_status", "RESOLVED");
  (void)edr_collector_slot_append_kv(slot, "img_resolution_source",
                                     "exact_process_start_key_cache");
  raw = (const char *)slot->data;
  if (!strstr(raw, "\ncmd=") && br->cmdline[0]) {
    (void)edr_collector_slot_append_command(slot, br);
  }
  (void)edr_collector_slot_append_kv(slot, "file_read_actor_quality",
                                     "exact_process_start_key_cache");
}

static void edr_collector_process_create_writeback_identity(EdrEventSlot *slot,
                                                            const EdrBehaviorRecord *br) {
  if (!slot || !br || slot->type != EDR_EVENT_PROCESS_CREATE || br->is_security_4688 ||
      strcmp(br->identity_quality, "target_4688") != 0) {
    return;
  }
  /* Copy only a preceding same-generation Security target identity back into
   * the kernel source slot. The preprocess worker then evaluates one
   * coalesced process generation rather than a PID-only pair of events. */
  (void)edr_collector_slot_append_kv(slot, "user", br->username);
  (void)edr_collector_slot_append_kv(slot, "user_domain", br->domain);
  (void)edr_collector_slot_append_kv(slot, "user_sid", br->user_sid);
  (void)edr_collector_slot_append_kv(slot, "logon_id", br->logon_id);
  (void)edr_collector_slot_append_kv(slot, "identity_source", "target_4688");
  (void)edr_collector_slot_append_kv(slot, "identity_quality", "target_4688");
  (void)edr_collector_slot_append_kv(slot, "source_completeness", "COALESCED");
  (void)edr_collector_slot_append_kv(slot, "evidence_revision", "1");
}

static int edr_is_p0_network_port(uint32_t port) {
  static const uint16_t ports[] = {
      22, 88, 135, 139, 389, 445, 464, 593, 636, 1080, 1433, 3128, 3306,
      3389, 5432, 5938, 5985, 5986, 6379, 7070, 8080, 8118, 8443, 9001,
      9050, 9200, 9300, 11211, 27017, 47001,
  };
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
    if (port == ports[i]) {
      return 1;
    }
  }
  return 0;
}

static int edr_collector_process_is_suspicious(const EdrBehaviorRecord *br) {
  static const char *const names[] = {
      "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
      "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "msiexec.exe",
      "wmic.exe", "odbcconf.exe", "msbuild.exe", "installutil.exe", "regasm.exe",
      "regsvcs.exe", "psexec.exe", "psexesvc.exe", "paexec.exe", "anydesk.exe",
      "teamviewer.exe", "screenconnect", "connectwise", "ngrok.exe", "frpc.exe",
      "chisel.exe", "plink.exe", "rclone.exe", "curl.exe", "wget.exe",
  };
  const char *pn = br ? br->process_name : "";
  const char *xp = br ? br->exe_path : "";
  const char *cmd = br ? br->cmdline : "";
  if (!br) {
    return 0;
  }
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (edr_contains_ci_path(pn, names[i]) || edr_contains_ci_path(xp, names[i]) ||
        edr_contains_ci_path(cmd, names[i])) {
      return 1;
    }
  }
  if (edr_p0_rule_ir_is_interesting_process_name(pn) ||
      edr_p0_rule_ir_is_interesting_process_name(xp)) {
    return 1;
  }
  return 0;
}

static int edr_network_dest_is_lateral_or_remote_admin(const EdrBehaviorRecord *br) {
  if (!br || br->net_dport == 0u || !br->net_dst[0]) {
    return 0;
  }
  if (br->net_dport == 445u || br->net_dport == 135u || br->net_dport == 139u ||
      br->net_dport == 3389u || br->net_dport == 5985u || br->net_dport == 5986u ||
      br->net_dport == 47001u) {
    return 1;
  }
  return 0;
}

static int edr_collector_file_event_type(EdrEventType t) {
  return t == EDR_EVENT_FILE_CREATE || t == EDR_EVENT_FILE_WRITE ||
         t == EDR_EVENT_FILE_DELETE || t == EDR_EVENT_FILE_RENAME ||
         t == EDR_EVENT_FILE_PERMISSION_CHANGE || t == EDR_EVENT_FILE_READ;
}

static int edr_collector_registry_event_type(EdrEventType t) {
  return t == EDR_EVENT_REG_CREATE_KEY || t == EDR_EVENT_REG_SET_VALUE ||
         t == EDR_EVENT_REG_DELETE_KEY;
}

static int edr_collector_known_low_value_file_record(const EdrBehaviorRecord *br) {
  if (!br) {
    return 0;
  }
  if (!edr_collector_file_event_type(br->type)) {
    return 0;
  }
  const char *path = br->file_path[0] ? br->file_path : br->exe_path;
  if (!path || !path[0]) {
    return 0;
  }
  if (edr_contains_ci_path(path, "__PSScriptPolicyTest_")) {
    return 1;
  }
  if (edr_contains_ci_path(path,
                           "\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Caches\\")) {
    return 1;
  }
  if (edr_contains_ci_path(path,
                           "\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\InstallService\\") &&
      edr_contains_ci_path(path, ".catalogItem")) {
    return 1;
  }
  if (edr_contains_ci_path(path,
                           "\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\MetaData\\") ||
      edr_contains_ci_path(path,
                           "\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow\\Microsoft\\CryptnetUrlCache\\Content\\")) {
    return 1;
  }
  if (edr_contains_ci_path(path,
                           "\\Windows\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\WindowsApps")) {
    return 1;
  }
  if (edr_contains_ci_path(br->process_name, "svchost.exe") &&
      edr_contains_ci_path(path, "\\Program Files\\WindowsApps\\MicrosoftWindows.Client.WebExperience_") &&
      edr_contains_ci_path(path, "\\Dashboard\\WebContent\\wwwroot\\")) {
    return 1;
  }
  if (edr_contains_ci_path(br->process_name, "MicrosoftEdgeUpdate.exe") &&
      (edr_contains_ci_path(path, "\\Program Files (x86)\\Microsoft\\Temp\\EUF") ||
       edr_contains_ci_path(br->exe_path, "\\Program Files (x86)\\Microsoft\\Temp\\EUF") ||
       edr_contains_ci_path(br->cmdline, "\\Program Files (x86)\\Microsoft\\Temp\\EUF"))) {
    return 1;
  }
  if (edr_contains_ci_path(br->process_name, "MoUsoCoreWorker.exe") &&
      edr_contains_ci_path(path, "\\Windows\\System32\\drivers\\UMDF\\") &&
      edr_contains_ci_path(path, ".dll.mui")) {
    return 1;
  }
  if (edr_contains_ci_path(br->process_name, "backgroundTaskHost.exe") &&
      edr_contains_ci_path(path, "\\Windows\\System32\\Tasks\\Microsoft\\Windows\\InstallService\\SmartRetry")) {
    return 1;
  }
  return 0;
}

/* Kernel-Network names the socket owner in its payload. The header's
 * ProcessStartKey belongs to the logging process, not necessarily that owner.
 * Resolve the payload PID using one process handle and the source event time,
 * before any predicate which requires a process name. Never query a name by
 * PID separately, or turn a delayed event into the current PID generation. */
static int edr_collector_network_bind_actor(EdrBehaviorRecord *br, DWORD *native_error) {
  HANDLE process = NULL;
  EdrLiveProcessGeneration live;
  FILETIME created, exited, kernel, user;
  uint64_t created_at, exited_at;
  DWORD process_state;
  char reason[64] = "network_actor_pid_unavailable";
  char path[EDR_BR_STR_LONG];
  const char *base;
  int ok = 0;
  if (native_error) *native_error = ERROR_SUCCESS;
  if (!br) return 0;
  memset(&live, 0, sizeof(live));
  if (!br->pid) goto done;
  process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, br->pid);
  if (!process) {
    if (native_error) *native_error = GetLastError();
    snprintf(reason, sizeof(reason), "network_actor_open_failed");
    goto done;
  }
  if (!edr_process_generation_query_live(process, &live, reason, sizeof(reason))) goto done;
  if (live.pid != br->pid || !live.process_start_key ||
      (br->process_start_key && br->process_start_key != live.process_start_key)) {
    snprintf(reason, sizeof(reason), "network_actor_generation_mismatch");
    goto done;
  }
  /* ExitTime is undefined for a running process. Observe the same handle
   * before querying times, so a signaled process has a defined exit bound.
   * Do not use GetExitCodeProcess: a terminated process can return 259 too.
   * Zero timeout never blocks the ETW consumer. If it exits after WAIT_TIMEOUT,
   * identity still belongs to this handle; do not consume the undefined bound. */
  process_state = WaitForSingleObject(process, 0u);
  if (process_state != WAIT_OBJECT_0 && process_state != WAIT_TIMEOUT) {
    if (native_error && process_state == WAIT_FAILED) *native_error = GetLastError();
    snprintf(reason, sizeof(reason), "network_actor_state_unavailable");
    goto done;
  }
  if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
    if (native_error) *native_error = GetLastError();
    snprintf(reason, sizeof(reason), "network_actor_times_unavailable");
    goto done;
  }
  created_at = ((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime;
  exited_at = process_state == WAIT_OBJECT_0
      ? ((uint64_t)exited.dwHighDateTime << 32u) | exited.dwLowDateTime : 0u;
  if (process_state == WAIT_OBJECT_0 && (!exited_at || exited_at < created_at)) {
    snprintf(reason, sizeof(reason), "network_actor_times_unavailable");
    goto done;
  }
  if (created_at != live.creation_filetime_100ns ||
      (br->process_creation_filetime_100ns &&
       br->process_creation_filetime_100ns != created_at) ||
      br->event_time_ns <= 0 ||
      !edr_process_generation_contains_event(created_at, (uint64_t)br->event_time_ns) ||
      (exited_at && edr_process_generation_contains_event(exited_at,
                                                         (uint64_t)br->event_time_ns))) {
    snprintf(reason, sizeof(reason), "network_actor_event_time_mismatch");
    goto done;
  }
  if (!edr_windows_process_image_path_utf8(process, path, sizeof(path)) || !path[0]) {
    snprintf(reason, sizeof(reason), "network_actor_image_unavailable");
    goto done;
  }
  base = path;
  for (const char *c = path; *c; ++c) if (*c == '\\' || *c == '/') base = c + 1;
  if (!base[0] || strlen(base) >= sizeof(br->process_name)) {
    snprintf(reason, sizeof(reason), "network_actor_name_unavailable");
    goto done;
  }
  br->process_start_key = live.process_start_key;
  br->process_creation_filetime_100ns = live.creation_filetime_100ns;
  edr_copy_trunc(br->exe_path, sizeof(br->exe_path), path);
  edr_copy_trunc(br->process_name, sizeof(br->process_name), base);
  snprintf(reason, sizeof(reason), "network_pid_event_time_live_telemetry");
  ok = 1;
done:
  if (process) CloseHandle(process);
  edr_copy_trunc(br->process_generation_source, sizeof(br->process_generation_source), reason);
  return ok;
}

static int edr_collector_network_writeback_actor(EdrEventSlot *slot,
                                                  const EdrBehaviorRecord *br,
                                                  int bound) {
  char key[32], birth[32];
  if (edr_collector_slot_append_kv(slot, "process_generation_source",
                                   br->process_generation_source) != EDR_SLOT_KV_APPENDED) return 0;
  if (!bound) return 1; /* Keep port facts without inventing an actor identity. */
  snprintf(key, sizeof(key), "%llu", (unsigned long long)br->process_start_key);
  snprintf(birth, sizeof(birth), "%llu", (unsigned long long)br->process_creation_filetime_100ns);
  return edr_collector_slot_append_kv(slot, "process_start_key", key) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(slot, "process_creation_filetime_100ns", birth) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(slot, "img", br->exe_path) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(slot, "img_canonical", br->exe_path) == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(slot, "img_resolution_status", "RESOLVED") == EDR_SLOT_KV_APPENDED &&
      edr_collector_slot_append_kv(slot, "img_resolution_source", "live_same_generation") == EDR_SLOT_KV_APPENDED;
}

static int edr_collector_should_admit_slot(EdrEventSlot *slot,
                                          EdrSensorInterestEvent *network_interest,
                                          EdrNetworkAdmissionTrace *trace, int *important_write) {
  EdrBehaviorRecord br;
  int network_actor_bound = 0;
  if (!slot) {
    return 0;
  }
  if (edr_env_bool_default("EDR_COLLECTOR_ADMIT_ALL", 0)) {
    return edr_network_trace_admission(trace, 1, "admit_all_override");
  }
  edr_behavior_from_slot(slot, &br);
  edr_network_trace_begin(trace, &br);
  if (network_interest) {
    /* An absent Kernel-Network payload PID cannot be replaced by the logger. */
    if (!network_interest->pid || br.pid != network_interest->pid) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
      return edr_network_trace_admission(trace, 0, "payload_pid_unavailable_or_mismatch");
    }
    DWORD actor_error = ERROR_SUCCESS;
    network_actor_bound = edr_collector_network_bind_actor(&br, &actor_error);
    edr_network_trace_actor(trace, &br, network_actor_bound, actor_error);
  }
  if (slot->type == EDR_EVENT_PROCESS_CREATE) {
    /* A preceding Security 4688 observation may already hold target identity
     * for this PID generation. Merge it before admission/matching; PID alone
     * is never a valid identity key. */
    edr_collector_pid_cache_enrich(&br);
    edr_collector_process_create_writeback_identity(slot, &br);
  } else {
    edr_collector_pid_cache_enrich(&br);
    if (slot->type == EDR_EVENT_FILE_READ) {
      edr_collector_file_read_writeback_actor(slot, &br);
    } else {
      edr_collector_registry_writeback_identity(slot, &br);
    }
  }
  edr_validation_trace_event(&br, "collector_decoded", "identity_enriched");
  if ((slot->type == EDR_EVENT_NET_CONNECT || slot->type == EDR_EVENT_NET_LISTEN) &&
      br.exe_path[0] && !br.network_aux_path[0]) {
    edr_copy_trunc(br.network_aux_path, sizeof(br.network_aux_path), br.exe_path);
  }
  if (network_interest) {
    edr_network_trace_identity(trace, &br);
    network_interest->process_start_key = br.process_start_key;
    network_interest->process_creation_filetime_100ns = br.process_creation_filetime_100ns;
    edr_copy_trunc(network_interest->process_name, sizeof(network_interest->process_name), br.process_name);
    if (!network_interest->remote_ip[0] && br.net_dst[0])
      edr_copy_trunc(network_interest->remote_ip, sizeof(network_interest->remote_ip), br.net_dst);
    if (!network_interest->path[0] && br.cmdline[0])
      edr_copy_trunc(network_interest->path, sizeof(network_interest->path), br.cmdline);
    AcquireSRWLockExclusive(&s_sensor_interest_cb_lock);
    int interest_admitted = edr_sensor_interest_should_admit(network_interest);
    ReleaseSRWLockExclusive(&s_sensor_interest_cb_lock);
    edr_validation_trace_event(&br, "sensor_interest", interest_admitted ? "admitted" : "rejected");
    if (trace) trace->interest = interest_admitted;
    if (!interest_admitted) {
      if (!network_actor_bound) {
        uint64_t count = (uint64_t)InterlockedIncrement64(
            (volatile LONG64 *)&s_health.process_start_key_missing_events);
        if (count <= 3u || (count & (count - 1u)) == 0u)
          fprintf(stderr, "[collector] network interest unresolved pid=%u at=%lld port=%u count=%llu reason=%s\n",
                  br.pid, (long long)br.event_time_ns, br.net_dport,
                  (unsigned long long)count, br.process_generation_source);
      }
      return edr_network_trace_admission(trace, 0, "sensor_interest_rejected");
    }
    if (!edr_collector_network_writeback_actor(slot, &br, network_actor_bound) ||
        (br.cmdline[0] && edr_collector_slot_append_command(slot, &br) != EDR_SLOT_KV_APPENDED)) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
      if (trace) trace->writeback = 0;
      /* A partial identity is never published or used downstream. */
      return edr_network_trace_admission(trace, 0, "identity_writeback_incomplete");
    }
    if (trace) trace->writeback = 1;
  }
  if (slot->type == EDR_EVENT_PROCESS_CREATE && edr_collector_valid_process_create_record(&br)) {
    edr_collector_pid_cache_update(&br);
  }
  if (edr_agent_self_suppress_record(&br)) {
    edr_agent_self_count_drop_source(EDR_AGENT_SELF_DROP_RECORD);
    return edr_network_trace_admission(trace, 0, "agent_self_identity");
  }
  if (slot->type == EDR_EVENT_FILE_READ) {
    /* Windows noise policy is intentionally downstream of the verified IR
     * path projection.  Chrome/Edge User Data is normally noisy, but paths
     * such as Login Data/Cookies remain P0 candidates until preprocess has
     * completed its generation and evidence checks.  An unavailable snapshot
     * is conservative here by contract and therefore cannot cause a drop. */
    if (strcmp(br.source_completeness, "NOT_EVALUABLE") == 0) {
      slot->priority = 0u;
      slot->p0_critical = 1u;
      return 1;
    }
    if (edr_p0_rule_ir_file_read_path_may_match(
            br.file_path[0] ? br.file_path : br.exe_path, NULL)) {
      if (slot->priority != 0u && !br.collector_evidence_gate[0]) {
        slot->p0_admission_promoted = 1u;
      }
      slot->priority = 0u;
      slot->p0_critical = 1u;
      return 1;
    }
  }
  if (edr_collector_file_event_type(slot->type) ||
      edr_collector_registry_event_type(slot->type)) {
    /* Classify the decoded write before early admission returns. Queue
     * pressure can change before publication; only the FIFO checks space. */
    if (important_write && slot->type == EDR_EVENT_FILE_WRITE && br.file_path[0]) {
      EdrWindowsEventPolicy policy;
      edr_windows_event_policy_evaluate(&br, &policy);
      *important_write = policy.applies && (policy.high_value || policy.suspicious);
    }
    /* Admission observation is bounded and cannot emit a detection or action.
     * The authoritative counter remains preprocess-owned after exact actor
     * validation; the internal sample crosses only the in-process queue. */
    int file_priority = edr_behavior_file_activity_priority(&br);
    if (file_priority >= 0) {
      slot->ransom_sample_process_start_key = br.ransom_sample_process_start_key;
      slot->ransom_content = br.ransom_content;
      slot->ransom_content_sampled = br.ransom_content_sampled;
      slot->ransom_admission_promoted = br.ransom_admission_promoted;
      slot->priority = (uint32_t)file_priority;
      slot->p0_critical = file_priority == 0 ? 1u : 0u;
      return 1;
    }
    /* A diagnostic internal marker may affect ordinary telemetry labeling,
     * never admission of a P0 match or an unavailable authoritative ruleset. */
    if (!edr_p0_rule_ir_is_ready()) {
      if (slot->priority != 0u && !br.collector_evidence_gate[0]) {
        slot->p0_admission_promoted = 1u;
      }
      slot->priority = 0u;
      slot->p0_critical = 1u;
      return 1;
    }
    if (edr_p0_rule_ir_br_matches_any(&br)) {
      slot->priority = 0u;
      slot->p0_critical = 1u;
      return 1;
    }
    edr_windows_event_policy_apply(&br);
    slot->priority = br.priority;
    if (!edr_windows_event_policy_should_emit(&br)) {
      if (edr_collector_registry_event_type(slot->type)) {
        s_health.ordinary_registry_dropped++;
      } else {
        s_health.ordinary_file_dropped++;
      }
      return 0;
    }
    return 1;
  }
  if (edr_collector_known_low_value_file_record(&br)) {
    s_health.ordinary_file_dropped++;
    return 0;
  }
  if (slot->type == EDR_EVENT_PROCESS_TERMINATE || slot->type == EDR_EVENT_DLL_LOAD) {
    if (edr_adaptive_collection_should_admit_record(&br)) {
      slot->priority = br.priority ? br.priority : 1u;
      return 1;
    }
    int keep = edr_env_bool_default("EDR_COLLECTOR_KEEP_LIFECYCLE", 0);
    if (!keep && slot->type == EDR_EVENT_DLL_LOAD &&
        (getenv("EDR_ORDINARY_HISTORY") && getenv("EDR_ORDINARY_HISTORY")[0]
             ? edr_env_bool_default("EDR_ORDINARY_HISTORY", 0)
             : (s_collector_cfg && s_collector_cfg->offline.storage.ordinary_history_configured
                    ? (s_collector_cfg->offline.storage.ordinary_history ? 1 : 0)
                    : 0))) {
      const char *dll_path = br.file_path[0] ? br.file_path : br.exe_path;
      if (br.priority == 0u || br.cert_revoked_ancestor != 0u ||
          (dll_path[0] && !edr_path_is_os_system_dll(dll_path))) {
        slot->priority = br.priority ? br.priority : 1u;
        return 1;
      }
    }
    if (!keep) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.lifecycle_dropped);
    }
    return keep;
  }
  if (slot->type == EDR_EVENT_AUTH_LOGIN || slot->type == EDR_EVENT_AUTH_LOGOUT) {
    if (edr_adaptive_collection_should_admit_record(&br)) {
      slot->priority = br.priority ? br.priority : 1u;
      return 1;
    }
    int keep = edr_env_bool_default("EDR_COLLECTOR_KEEP_AUTH", 0) ||
               (getenv("EDR_ORDINARY_HISTORY") && getenv("EDR_ORDINARY_HISTORY")[0]
                    ? edr_env_bool_default("EDR_ORDINARY_HISTORY", 0)
                    : (s_collector_cfg && s_collector_cfg->offline.storage.ordinary_history_configured
                           ? (s_collector_cfg->offline.storage.ordinary_history ? 1 : 0)
                           : 0));
    if (!keep) {
      s_health.auth_dropped++;
    }
    return keep;
  }
  /* An exact rule match may still be unavailable until command/path
   * enrichment completes.  Reserve the bounded P0 lane for manifest-backed
   * process interest so short-lived candidates cannot be displaced by
   * ordinary telemetry before preprocess performs generation validation. */
  if (slot->type == EDR_EVENT_PROCESS_CREATE &&
      edr_collector_valid_process_create_record(&br) &&
      edr_collector_process_is_suspicious(&br)) {
    slot->priority = 0u;
    slot->p0_critical = 1u;
    return 1;
  }
  if (br.priority == 0u) {
    slot->priority = 0u;
    return edr_network_trace_admission(trace, 1, "priority_zero");
  }
  if (edr_p0_rule_ir_br_matches_any(&br)) {
    slot->priority = 0u;
    slot->p0_critical = 1u;
    return edr_network_trace_admission(trace, 1, "p0_rule_match");
  }
  if (edr_adaptive_collection_should_admit_record(&br)) {
    slot->priority = br.priority ? br.priority : 1u;
    return edr_network_trace_admission(trace, 1, "adaptive_collection");
  }
  if (slot->type == EDR_EVENT_PROCESS_CREATE) {
    if (!edr_collector_valid_process_create_record(&br)) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.invalid_process_dropped);
      if (br.pid != 0u && !br.process_name[0] && !br.exe_path[0] && !br.cmdline[0]) {
        InterlockedIncrement64((volatile LONG64 *)&s_health.process_create_missing_identity);
      }
      return 0;
    }
    return (br.process_name[0] || br.cmdline[0]) ? 1 : 0;
  }
  if (slot->type == EDR_EVENT_FILE_CREATE || slot->type == EDR_EVENT_FILE_WRITE ||
      slot->type == EDR_EVENT_FILE_DELETE || slot->type == EDR_EVENT_FILE_RENAME ||
      slot->type == EDR_EVENT_FILE_PERMISSION_CHANGE || slot->type == EDR_EVENT_FILE_READ ||
      slot->type == EDR_EVENT_REG_CREATE_KEY || slot->type == EDR_EVENT_REG_SET_VALUE ||
      slot->type == EDR_EVENT_REG_DELETE_KEY) {
    edr_windows_event_policy_apply(&br);
    slot->priority = br.priority;
    if (!edr_windows_event_policy_should_emit(&br)) {
      if (slot->type == EDR_EVENT_REG_CREATE_KEY || slot->type == EDR_EVENT_REG_SET_VALUE ||
          slot->type == EDR_EVENT_REG_DELETE_KEY) {
        s_health.ordinary_registry_dropped++;
      } else {
        s_health.ordinary_file_dropped++;
      }
      return 0;
    }
    return 1;
  }
  if (slot->type == EDR_EVENT_NET_CONNECT || slot->type == EDR_EVENT_NET_LISTEN) {
    /* A listener has a local endpoint, never a remote destination. Preserve
     * context for a verified suspicious actor after sensor-interest admission
     * without inventing a peer or treating a local port as remote evidence. */
    if (slot->type == EDR_EVENT_NET_LISTEN && br.net_sport != 0u &&
        network_actor_bound && edr_collector_process_is_suspicious(&br)) {
      return edr_network_trace_admission(trace, 1, "listener_actor_interest");
    }
    if (br.net_dport != 0u &&
        (edr_p0_rule_ir_is_interesting_remote_port(br.net_dport) ||
         edr_is_p0_network_port(br.net_dport) ||
         edr_collector_process_is_suspicious(&br) ||
         edr_network_dest_is_lateral_or_remote_admin(&br))) {
      return edr_network_trace_admission(trace, 1, "network_interest");
    }
    int keep = edr_env_bool_default("EDR_COLLECTOR_KEEP_ALL_NET", 0);
    if (!keep) {
      s_health.ordinary_network_dropped++;
    }
    return edr_network_trace_admission(trace, keep,
        keep ? "keep_all_net_override" : "ordinary_network_filtered");
  }
  if (slot->type == EDR_EVENT_NET_DNS_QUERY) {
    return br.dns_query[0] ? 1 : 0;
  }
  if (slot->type == EDR_EVENT_SCRIPT_POWERSHELL || slot->type == EDR_EVENT_SCRIPT_WMI ||
      slot->type == EDR_EVENT_NET_TLS_HANDSHAKE ||
      slot->type == EDR_EVENT_FIREWALL_RULE_CHANGE || slot->type == EDR_EVENT_SERVICE_CREATE ||
      slot->type == EDR_EVENT_SCHEDULED_TASK_CREATE || slot->type == EDR_EVENT_PROTOCOL_SHELLCODE ||
      slot->type == EDR_EVENT_WEBSHELL_DETECTED || slot->type == EDR_EVENT_PMFE_SCAN_RESULT ||
      slot->type == EDR_EVENT_BEHAVIOR_ONNX_ALERT || slot->type == EDR_EVENT_LOG_CLEARED ||
      slot->type == EDR_EVENT_DEFENDER_ALERT) {
    return 1;
  }
  {
    int keep = edr_env_bool_default("EDR_COLLECTOR_KEEP_METADATA", 0);
    if (!keep) {
      InterlockedIncrement64((volatile LONG64 *)&s_health.metadata_dropped);
    }
    return keep;
  }
}

static void edr_collector_file_context_failure(EdrEventType type, const char *reason) {
  uint64_t count = (uint64_t)InterlockedIncrement64(
      (volatile LONG64 *)&s_health.metadata_dropped);
  if (count <= 3u || (count & (count - 1u)) == 0u)
    fprintf(stderr, "[collector] file context unavailable type=%u count=%llu reason=%s\n",
            (unsigned)type, (unsigned long long)count, reason ? reason : "binding_unavailable");
}

static int edr_collector_observe_process_stop(PEVENT_RECORD record) {
  EdrKernelProcessStop stop;
  EdrSensorInterestEvent observation;
  const char *reason = NULL;
  int result = -4;
  unsigned disposition = 0u;
  /* Bounded per-disposition counters, independent of optional raw tracing.
   * Logging is sampled; no process text or environment is recorded. */
  static volatile LONG64 counts[6];
  if (edr_tdh_kernel_process_stop(record, &stop, &reason)) {
    /* ProcessStop v0/v1/v2 has no native target StartKey. An ETW extended key
     * belongs to the logger, including when a different process records Stop.
     * PID+CreateTime is only a target declaration: the PTC owner must bind it
     * to a unique native Start tuple before granting any lifetime proof. */
    result = edr_pt_cache_observe_exit_generation(
        stop.pid, 0u, stop.creation_filetime_100ns, stop.exit_time_ns);
    switch (result) {
      case EDR_PTC_EXIT_APPLIED: disposition = 1u; reason = "stop_applied_or_duplicate"; break;
      case EDR_PTC_EXIT_PENDING: disposition = 2u; reason = "stop_pending_native_start"; break;
      case EDR_PTC_EXIT_CONFLICT: disposition = 3u; reason = "stop_generation_conflict"; break;
      case EDR_PTC_EXIT_CAPACITY: disposition = 4u; reason = "stop_pending_capacity"; break;
      default: disposition = 5u; reason = "stop_owner_unavailable_or_invalid"; break;
    }
  }
  memset(&observation, 0, sizeof(observation));
  observation.type = EDR_EVENT_PROCESS_TERMINATE;
  observation.pid = stop.pid;
  observation.process_creation_filetime_100ns = stop.creation_filetime_100ns;
  edr_validation_trace_interest(&observation, (int64_t)stop.exit_time_ns,
                                "process_exit_binding", reason);
  uint64_t count = (uint64_t)InterlockedIncrement64(&counts[disposition]);
  if (count <= 3u || (count & (count - 1u)) == 0u)
    fprintf(stderr, "[collector] process_stop target_pid=%u logger_pid=%lu birth=%llu exit_ns=%llu result=%d count=%llu reason=%s\n",
            stop.pid, record ? (unsigned long)record->EventHeader.ProcessId : 0ul,
            (unsigned long long)stop.creation_filetime_100ns,
            (unsigned long long)stop.exit_time_ns, result,
            (unsigned long long)count, reason);
  return result;
}

static int edr_collector_requires_live_process_snapshot(
    const EVENT_RECORD *event_record, EdrEventType type) {
  return event_record && type == EDR_EVENT_PROCESS_CREATE &&
         memcmp(&event_record->EventHeader.ProviderId,
                &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0 &&
         event_record->EventHeader.EventDescriptor.Opcode == 1u;
}

static void edr_collector_decode_mapped_event(PEVENT_RECORD event_record, EdrEventType ty,
                                              const char *tag, uint64_t timestamp_ns) {
  EdrSensorInterestEvent interest_event;
  HANDLE preopened_process = NULL;
  uint32_t preopened_pid = 0u;
  const int is_network = ty == EDR_EVENT_NET_CONNECT || ty == EDR_EVENT_NET_LISTEN;
  int have_network_interest = 0;
  int have_interest = 0;
  char file_read_path[EDR_BR_STR_LONG];
  const char *file_read_gate_reason = NULL;
  uint64_t file_read_key = 0u;
  uint64_t file_write_object = 0u;
  const char *file_io_binding_quality = NULL;
  EdrFileWriteUnresolvedReason file_write_failure = EDR_FILE_WRITE_UNRESOLVED_INVALID_EVENT;
  const int is_file_io = ty == EDR_EVENT_FILE_READ || ty == EDR_EVENT_FILE_WRITE ||
                        ty == EDR_EVENT_FILE_RENAME || ty == EDR_EVENT_FILE_DELETE ||
                        (ty == EDR_EVENT_FILE_CREATE && event_record &&
                         (edr_kernel_file_create_descriptor(&event_record->EventHeader.EventDescriptor) ||
                          edr_kernel_file_create_new_descriptor(&event_record->EventHeader.EventDescriptor)));
  if (!s_bus || !event_record || !tag) {
    return;
  }
  /* The callback handles this before A4.4 enqueue. Keep the same boundary
   * for synchronous fallback and test feeds that enter this decoder directly. */
  if (ty == EDR_EVENT_FILE_READ &&
      edr_agent_self_suppress_file_read_source(event_record, timestamp_ns)) return;
  if (ty == EDR_EVENT_FILE_WRITE &&
      edr_agent_self_suppress_cached_unresolved_file_write(event_record,
                                                           timestamp_ns)) {
    return;
  }
  if (is_network && !timestamp_ns) {
    /* The callback clock cannot authorize a PID generation for an event
     * whose provider timestamp is missing. */
    s_health.metadata_dropped++;
    return;
  }
  file_read_path[0] = '\0';
  const int measure = ty == EDR_EVENT_FILE_READ && edr_collector_sample_read();
  uint64_t stage_start = measure ? edr_monotonic_ns() : 0u;
  int unresolved = is_file_io &&
      !edr_collector_kernel_file_io_resolve(event_record, timestamp_ns, &file_read_key,
                                              file_read_path, sizeof(file_read_path),
                                              &file_read_gate_reason, &file_write_object,
                                              &file_io_binding_quality,
                                              ty == EDR_EVENT_FILE_WRITE ? &file_write_failure : NULL);
  if (measure) edr_collector_measure(stage_start, &s_health.etw_read_resolve_samples,
                                     &s_health.etw_read_resolve_ns);
  if (unresolved) {
    if (ty == EDR_EVENT_FILE_WRITE) {
      /* A kernel pointer is not a path. Missing/ambiguous name lifetimes
       * cannot create a ransomware mutation or borrow the NameCreate actor. */
      if (file_write_failure == EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME)
        edr_collector_note_write_no_lifetime(event_record, timestamp_ns, file_write_object);
      else
        InterlockedIncrement64((volatile LONG64 *)&s_health.file_write_unresolved_reasons[file_write_failure]);
      uint64_t count = (uint64_t)InterlockedIncrement64(
          (volatile LONG64 *)&s_health.file_write_path_unresolved);
      if (count <= 3u || (count & (count - 1u)) == 0u) {
        fprintf(stderr, "[collector] FileWrite path unavailable pid=%lu file_key=0x%llx file_object=0x%llx count=%llu reason=%s\n",
                (unsigned long)event_record->EventHeader.ProcessId,
                (unsigned long long)file_read_key, (unsigned long long)file_write_object,
                (unsigned long long)count,
                file_read_gate_reason ? file_read_gate_reason : "binding_unavailable");
      }
      return;
    }
    if (ty != EDR_EVENT_FILE_READ) {
      if (ty == EDR_EVENT_FILE_CREATE) {
        InterlockedIncrement64((volatile LONG64 *)&s_health.file_create_path_unresolved);
      }
      edr_collector_file_context_failure(ty, file_read_gate_reason);
      return;
    }
    /* Neither typed FileKey nor FileObject lifetime could establish a path.
     * Stage the real provider subject; do not guess a filename or silently
     * classify missing evidence as an ordinary telemetry drop. */
    edr_collector_file_read_metadata_gate_stage(
        event_record, timestamp_ns, file_read_key,
        file_read_path[0] ? file_read_path : NULL,
        file_read_gate_reason ? file_read_gate_reason
                              : EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
    return;
  }
  /* Preserve a resolved Read through admission and live actor capture even
   * when an older assertion is pending. Preprocess retains matched snapshots
   * durably; no alert/action may pass until BOTH ACK and collector gates clear. */
  if (ty == EDR_EVENT_FILE_READ && !edr_collector_file_read_p0_capability_healthy()) {
    AcquireSRWLockExclusive(&s_file_read_metadata_gate_lock);
    s_health.file_read_metadata_gate_paused_events++;
    ReleaseSRWLockExclusive(&s_file_read_metadata_gate_lock);
  }
  if (ty == EDR_EVENT_PROCESS_CREATE || ty == EDR_EVENT_PROCESS_TERMINATE) {
    edr_pmfe_on_process_lifecycle_hint();
  }
  {
    if (measure) stage_start = edr_monotonic_ns();
    int decoded = edr_tdh_build_sensor_interest_event(event_record, ty, tag, &interest_event);
    if (measure) edr_collector_measure(stage_start, &s_health.etw_read_interest_samples,
                                      &s_health.etw_read_interest_ns);
    if (decoded) {
      if (edr_collector_requires_live_process_snapshot(event_record, ty) &&
          interest_event.pid != 0u) {
        /* Pin the target kernel process handle immediately so a short-lived
         * child exiting during admission/TDH formatting still yields its
         * ProcessStartKey, command line, and token identity below. */
        preopened_process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                                        (DWORD)interest_event.pid);
        preopened_pid = interest_event.pid;
      }
      have_network_interest = is_network;
      have_interest = 1;
      if (!is_network && ty != EDR_EVENT_PROCESS_CREATE && ty != EDR_EVENT_PROCESS_TERMINATE) {
        (void)edr_collector_event_process_start_key(event_record,
                                                    &interest_event.process_start_key);
      }
      if (ty == EDR_EVENT_PROCESS_TERMINATE) {
        (void)edr_collector_observe_process_stop(event_record);
        if (interest_event.pid != 0u) {
          AVE_NotifyProcessExit(interest_event.pid);
          edr_validation_trace_interest(&interest_event, (int64_t)timestamp_ns, "process_exit", "ave_notified");
        }
      }
      if ((ty == EDR_EVENT_REG_CREATE_KEY || ty == EDR_EVENT_REG_SET_VALUE ||
           ty == EDR_EVENT_REG_DELETE_KEY) && !interest_event.registry_path[0]) {
        s_health.registry_payload_missing++;
      }
      if (is_file_io) {
        size_t file_read_path_len = strnlen(file_read_path, sizeof(file_read_path));
        /* Interest matching is authority-sensitive.  A truncated long path
         * could turn a different file into an apparent P0 match, so retain
         * no FileRead whose canonical FileKey binding will not fit intact. */
        if (file_read_path_len == 0u || file_read_path_len >= sizeof(interest_event.path)) {
          if (ty != EDR_EVENT_FILE_READ && ty != EDR_EVENT_FILE_WRITE) {
            edr_collector_file_context_failure(ty, "canonical_path_does_not_fit");
            return;
          }
          if (ty == EDR_EVENT_FILE_WRITE) {
            s_health.file_write_payload_incomplete++;
            return;
          }
          edr_collector_file_read_metadata_gate_stage(
              event_record, timestamp_ns, file_read_key,
              file_read_path_len ? file_read_path : NULL,
              EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
          return;
        }
        memcpy(interest_event.path, file_read_path, file_read_path_len + 1u);
      }
      if (!is_network && edr_agent_self_suppress_interest(&interest_event, event_record, timestamp_ns)) {
        if (preopened_process) CloseHandle(preopened_process);
        edr_agent_self_count_drop_source(EDR_AGENT_SELF_DROP_INTEREST);
        return;
      }
      if (!is_network && ty != EDR_EVENT_NET_DNS_QUERY) {
        AcquireSRWLockExclusive(&s_sensor_interest_cb_lock);
        int admitted = edr_sensor_interest_should_admit(&interest_event);
        ReleaseSRWLockExclusive(&s_sensor_interest_cb_lock);
        edr_validation_trace_interest(&interest_event, (int64_t)timestamp_ns,
                                      "sensor_interest", admitted ? "admitted" : "rejected");
        if (!admitted) {
          if (preopened_process) CloseHandle(preopened_process);
          edr_collector_note_drop(EDR_COLLECTOR_DROP_SENSOR_INTEREST);
          return;
        }
      }
    }
  }

  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = timestamp_ns ? timestamp_ns : edr_unix_ns();
  slot.type = ty;
  slot.consumed = false;

  size_t plen = is_file_io
                    ? edr_collector_build_file_io_slot_payload(
                          event_record, tag, slot.data, EDR_MAX_EVENT_PAYLOAD)
                    : edr_tdh_build_slot_payload_observed(event_record, tag, slot.data,
                        EDR_MAX_EVENT_PAYLOAD, ty, &slot.registry_name_observation);
  if (plen == 0) {
    edr_etw_observability_on_slot_payload_empty();
    if (is_file_io && ty != EDR_EVENT_FILE_READ && ty != EDR_EVENT_FILE_WRITE)
      edr_collector_file_context_failure(ty, "payload_unavailable");
    if (ty == EDR_EVENT_FILE_WRITE) s_health.file_write_payload_incomplete++;
    if (ty == EDR_EVENT_FILE_READ) {
      /* FileKey/actor/path were already resolved from the provider record.
       * Losing the generic TDH payload must therefore become an explicit
       * collector capability disposition, never a normal sampling drop. */
      edr_collector_file_read_metadata_gate_stage(
          event_record, timestamp_ns, file_read_key,
          file_read_path[0] ? file_read_path : NULL,
          EDR_P0_FILE_READ_REASON_PAYLOAD_UNAVAILABLE);
    }
    if (preopened_process) CloseHandle(preopened_process);
    return;
  }
  if (plen > EDR_MAX_EVENT_PAYLOAD) {
    plen = EDR_MAX_EVENT_PAYLOAD;
  }
  slot.size = (uint32_t)plen;
  /* Canonicalize img_canonical before generation/token capture so NT device
   * paths already match the live queried path in edr_process_start_token_capture. */
  edr_collector_append_image_path_metadata(&slot);
  edr_collector_append_event_process_generation_with_handle(
      &slot, event_record, &preopened_process, preopened_pid);
  if (preopened_process) {
    CloseHandle(preopened_process);
    preopened_process = NULL;
  }
#ifdef EDR_COLLECTOR_FILE_IO_TESTING
  edr_collector_file_io_test_before_binding(&slot);
#endif
  if (ty == EDR_EVENT_FILE_READ &&
      edr_collector_slot_append_kv(&slot, "evidence_revision", "1") !=
          EDR_SLOT_KV_APPENDED) {
    /* Revision one belongs to this original Kernel-File observation, not to
     * the actor's ProcessCreate revision or a later backend default. If its
     * source envelope cannot carry it, retain the existing explicit failure
     * rather than publishing a fabricated complete observation. */
    s_health.metadata_dropped++;
    edr_collector_file_read_metadata_gate_stage(
        event_record, timestamp_ns, file_read_key,
        file_read_path[0] ? file_read_path : NULL,
        EDR_P0_FILE_READ_REASON_PAYLOAD_UNAVAILABLE);
    return;
  }
  if (is_file_io &&
      !edr_collector_append_file_io_binding(&slot, file_read_key, file_read_path,
                                             file_write_object, file_io_binding_quality)) {
    if (ty != EDR_EVENT_FILE_READ && ty != EDR_EVENT_FILE_WRITE) {
      edr_collector_file_context_failure(ty, "binding_payload_does_not_fit");
      return;
    }
    if (ty == EDR_EVENT_FILE_WRITE) {
      s_health.file_write_payload_incomplete++;
      return;
    }
    edr_collector_file_read_metadata_gate_stage(
        event_record, timestamp_ns, file_read_key,
        file_read_path[0] ? file_read_path : NULL,
        EDR_P0_FILE_READ_REASON_PAYLOAD_UNAVAILABLE);
    return;
  }
  if (ty == EDR_EVENT_FILE_RENAME) {
    char reported_path[EDR_BR_STR_LONG], canonical_path[EDR_BR_STR_LONG];
    /* Keep both the event's path and the preceding object-bound name. Do not
     * invent a source name when only RenamePath itself supplied the binding. */
    if (!edr_tdh_kernel_file_extract_mutation_path(event_record, reported_path, sizeof(reported_path)) ||
        !edr_collector_canonicalize_file_path(reported_path, canonical_path, sizeof(canonical_path)) ||
        (strcmp(file_io_binding_quality, "etw_mutation_path") != 0 &&
         edr_collector_slot_append_kv(&slot, "old_file", file_read_path) != EDR_SLOT_KV_APPENDED) ||
        edr_collector_slot_append_kv(&slot, "file", canonical_path) != EDR_SLOT_KV_APPENDED) {
      edr_collector_file_context_failure(ty, "rename_path_pair_unavailable");
      return;
    }
  }
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
  if (ty == EDR_EVENT_FILE_WRITE) {
    const char *root = getenv(EDR_FILE_WRITE_HISTORY_ROOT_ENV);
    if (edr_file_write_path_in_scope(file_read_path, root, edr_file_write_scope_length(root)))
      (void)edr_tdh_kernel_file_extract_write_request(event_record, &slot.file_write_request);
  }
#endif
  edr_collector_debug_tdh_payload(&slot, tag);
  if (ty == EDR_EVENT_FILE_WRITE) s_health.file_write_path_resolved++;
  slot.priority = edr_priority_from_utf8_payload(slot.data, slot.size);
  {
    const GUID *g = &event_record->EventHeader.ProviderId;
    if (memcmp(g, &EDR_ETW_GUID_MICROSOFT_TCPIP, sizeof(GUID)) == 0) {
      USHORT eid = event_record->EventHeader.EventDescriptor.Id;
      slot.priority = (eid == 1123u) ? 1u : 2u;
      slot.attack_surface_hint = 1u;
    } else if (memcmp(g, &EDR_ETW_GUID_WINFIREWALL_WFAS, sizeof(GUID)) == 0) {
      slot.priority = 0u;
      slot.attack_surface_hint = 1u;
    }
  }

  EdrNetworkAdmissionTrace network_trace;
  if (is_network) edr_network_trace_prepare(&network_trace, event_record, &slot,
                                          have_network_interest ? &interest_event : NULL);
  int important_write = 0;
  if (!edr_collector_should_admit_slot(&slot, have_network_interest ? &interest_event : NULL,
                                       is_network ? &network_trace : NULL, &important_write)) {
    if (is_network) edr_network_trace_finish(&network_trace);
    edr_collector_note_drop(EDR_COLLECTOR_DROP_SLOT_ADMISSION);
    return;
  }

  {
    char ave_ip[46];
    char ave_dom[256];
    edr_tdh_extract_ave_net_fields(event_record, ty, ave_ip, sizeof(ave_ip), ave_dom, sizeof(ave_dom));
    edr_ave_etw_feed_from_event(event_record, ty, slot.timestamp_ns, ave_ip[0] ? ave_ip : NULL,
                                ave_dom[0] ? ave_dom : NULL);
  }

  if (measure) stage_start = edr_monotonic_ns();
  bool spill = false;
  int published = important_write && !slot.p0_critical
      ? edr_event_bus_publish_file(s_bus, &slot, &spill) : edr_event_bus_try_push(s_bus, &slot);
  if (measure) edr_collector_measure(stage_start, &s_health.etw_read_publish_samples,
                                    &s_health.etw_read_publish_ns);
  if (have_interest) edr_validation_trace_interest(&interest_event, (int64_t)timestamp_ns,
      "event_bus", spill ? "published_file_spill" : published ? "published" : "rejected");
  if (!published) {
    uint64_t bus_drop_count = (uint64_t)InterlockedIncrement64(
        (volatile LONG64 *)&s_health.queue_dropped);
    if (bus_drop_count <= 3u || (bus_drop_count & (bus_drop_count - 1u)) == 0u) {
      fprintf(stderr, "[collector] event_bus full dropped type=%u p0=%u count=%llu\n",
              (unsigned)ty, (unsigned)slot.p0_critical,
              (unsigned long long)bus_drop_count);
    }
    if (ty == EDR_EVENT_FILE_READ && slot.p0_critical) {
      /* The bus reserve protected this slot from ordinary flood.  If the P0
       * class itself is exhausted, retain this already parsed subject through
       * the existing source-only gate and fuse FileRead until recovery. */
      edr_collector_file_read_metadata_gate_stage(
          event_record, timestamp_ns, file_read_key,
          file_read_path[0] ? file_read_path : NULL,
          EDR_P0_FILE_READ_REASON_EVENT_BUS_UNAVAILABLE);
    }
  } else if (ty == EDR_EVENT_REG_CREATE_KEY || ty == EDR_EVENT_REG_SET_VALUE ||
             ty == EDR_EVENT_REG_DELETE_KEY) {
    s_health.registry_events_admitted++;
  }
  if (is_network) {
    network_trace.published = published;
    edr_network_trace_finish(&network_trace);
  }
}

#ifdef EDR_COLLECTOR_FILE_IO_TESTING
/* Single-threaded fixture only: no ETW session or A4.4 workers are started.
 * Exercise the production cache reset, metadata tracking and complete Read
 * decoder, including its source-only gate and event-bus publication. */
void edr_collector_file_io_test_reset(EdrEventBus *bus) {
  s_bus = bus;
  s_etw_read_sequence = 0;
  atomic_store_explicit(&s_etw_cost_until_ms, 0u, memory_order_relaxed);
  edr_agent_self_capture_identity();
  memset(&s_health, 0, sizeof(s_health));
  memset(s_pid_cache, 0, sizeof(s_pid_cache));
  memset(&s_file_read_metadata_gate, 0, sizeof(s_file_read_metadata_gate));
  memset(s_file_read_metadata_coalesce, 0, sizeof(s_file_read_metadata_coalesce));
  s_file_read_metadata_coalesce_next = 0u;
  edr_collector_file_key_cache_reset();
  edr_policy_canary_reset();
  s_policy_canary_test_now_ns = 0u;
}

void edr_collector_file_io_test_monitor(const EdrConfig *cfg) {
  s_collector_cfg = cfg;
  (void)edr_collector_refresh_diagnostic_lease();
  s_collector_cfg = NULL;
}

void edr_collector_file_io_test_canary_clock(uint64_t processing_ns) {
  s_policy_canary_test_now_ns = processing_ns;
}

void edr_collector_file_io_test_observe_process(const EdrBehaviorRecord *record) {
  edr_collector_pid_cache_update(record);
}

int edr_collector_process_stop_test_observe(EVENT_RECORD *record) {
  return edr_collector_observe_process_stop(record);
}

uint64_t edr_collector_file_io_test_new_epoch(void) {
  edr_collector_file_key_cache_reset();
  return edr_collector_file_key_session_epoch();
}

void edr_collector_file_io_test_feed(EVENT_RECORD *record, uint64_t event_ns) {
  EdrEventType type;
  const char *tag;
  if (edr_collector_kernel_file_track_metadata(record, event_ns)) return;
  if (edr_map_type_and_tag(record, &type, &tag))
    edr_collector_decode_mapped_event(record, type, tag, event_ns);
}

int edr_collector_file_io_test_pending(EdrEventSlot *slot) {
  if (!s_file_read_metadata_gate.slot_valid) return 0;
  *slot = s_file_read_metadata_gate.slot;
  return 1;
}

void edr_collector_file_io_test_health(EdrCollectorHealth *health) {
  *health = s_health;
  edr_collector_disposition_snapshot(health);
  edr_collector_file_object_history_snapshot(health);
  edr_collector_file_read_metadata_gate_copy_health(health);
}

void edr_collector_file_io_test_self_identity(const EdrLiveProcessGeneration *identity) {
  AcquireSRWLockExclusive(&s_file_key_cache_lock);
  edr_collector_self_unresolved_write_clear_locked();
  ReleaseSRWLockExclusive(&s_file_key_cache_lock);
  memset(&s_agent_self_identity, 0, sizeof(s_agent_self_identity));
  if (identity) s_agent_self_identity = *identity;
}
#endif

#ifdef EDR_COLLECTOR_NETWORK_TESTING
void edr_collector_network_test_reset(EdrEventBus *bus) {
  s_bus = bus;
  edr_agent_self_capture_identity();
  memset(&s_health, 0, sizeof(s_health));
  memset(s_pid_cache, 0, sizeof(s_pid_cache));
  s_pid_cache_next = 0u;
}

void edr_collector_network_test_feed(EVENT_RECORD *record, uint64_t event_ns) {
  EdrEventType type; const char *tag = NULL;
  if (edr_map_type_and_tag(record, &type, &tag))
    edr_collector_decode_mapped_event(record, type, tag, event_ns);
}
int edr_collector_network_test_type(EVENT_RECORD *record) {
  EdrEventType type; const char *tag = NULL;
  return edr_map_type_and_tag(record, &type, &tag) ? (int)type : 0;
}

void edr_collector_network_test_health(EdrCollectorHealth *out) {
  *out = s_health;
  edr_collector_disposition_snapshot(out);
}
int edr_collector_network_test_bind_actor(EdrBehaviorRecord *record) {
  return edr_collector_network_bind_actor(record, NULL);
}
void edr_collector_network_test_self_identity(const EdrLiveProcessGeneration *identity) {
  memset(&s_agent_self_identity, 0, sizeof(s_agent_self_identity));
  if (identity) s_agent_self_identity = *identity;
}
int edr_collector_network_test_self_record(const EdrBehaviorRecord *record) {
  return edr_agent_self_suppress_record(record);
}
int edr_collector_network_test_self_interest(const EdrSensorInterestEvent *event) {
  return edr_agent_self_suppress_interest(event, NULL, 0u);
}
#endif

/*
 * A4.4 decoder threads use an owned copy of EVENT_RECORD::UserData.  They
 * deliberately enter below the callback-only self-event filter and type map:
 * those decisions are made before the copy is queued, while all TDH parsing,
 * policy admission, AVE feed and event-bus publication remain identical.
 */
void edr_collector_decode_from_a44_item(const EdrA44QueueItem *item) {
  EVENT_RECORD event_record;
  if (!item || !s_bus) {
    return;
  }
  edr_a44_item_to_event_record(item, &event_record);
  edr_collector_decode_mapped_event(&event_record, item->ty, item->tag, item->ts_ns);
}

static VOID WINAPI edr_event_record_callback(PEVENT_RECORD event_record) {
  if (!s_bus || !event_record) {
    return;
  }
  if (InterlockedCompareExchange(&s_stopping, 0, 0) != 0) {
    InterlockedIncrement64((volatile LONG64 *)&s_health.etw_stop_drain_events);
  }
  const GUID *provider = &event_record->EventHeader.ProviderId;
  const char *provider_tag = edr_provider_tag(provider);
  uint64_t event_ns = edr_collector_event_unix_ns(event_record);
  edr_note_provider_callback(provider);
  edr_etw_observability_on_callback(provider_tag);
  if (memcmp(provider, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0 &&
      InterlockedCompareExchange(&s_network_first_callback_observed, 1, 0) == 0) {
    fprintf(stderr,
            "[collector_win] Kernel-Network callback observed event_id=%u task=%u opcode=%u keywords=0x%llx\n",
            (unsigned)event_record->EventHeader.EventDescriptor.Id,
            (unsigned)event_record->EventHeader.EventDescriptor.Task,
            (unsigned)event_record->EventHeader.EventDescriptor.Opcode,
            (unsigned long long)event_record->EventHeader.EventDescriptor.Keyword);
  }

  /* Name metadata belongs to the provider-wide FileKey namespace, not the
   * logging process. An Agent-opened file can later be read by another
   * process. Filtering its NameCreate/NameDelete as self telemetry loses the
   * shared binding (or retains a stale one after reuse). Metadata never
   * becomes a behavioral event and still requires a valid event timestamp. */
  if (memcmp(provider, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0 &&
      edr_collector_kernel_file_track_metadata(event_record, event_ns)) {
    return;
  }
  /* The callback header may identify a logger rather than the payload actor.
   * Self filtering runs after typed decoding with an exact actor StartKey. */
  /* A record without the session's converted UTC timestamp has no safe
   * event-time generation.  For FileRead this is still a P0 capability
   * failure: retain a source-only gate with the truthful zero timestamp and
   * fuse FileRead, rather than replacing it with callback wall-clock or
   * silently dropping the only evidence of the broken provider contract. */
  if (event_ns == 0u) {
    EdrEventType zero_time_type;
    const char *zero_time_tag = NULL;
    if (memcmp(provider, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0 &&
        edr_map_type_and_tag(event_record, &zero_time_type, &zero_time_tag) &&
        zero_time_type == EDR_EVENT_FILE_READ) {
      uint64_t file_key = 0u;
      (void)edr_tdh_kernel_file_extract_file_key(event_record, &file_key);
      edr_collector_file_read_metadata_gate_stage(
          event_record, 0u, file_key, NULL,
          EDR_P0_FILE_READ_REASON_EVENT_TIME_UNAVAILABLE);
    }
    if (!event_record->UserContext) {
      s_health.etw_prefilter_dropped++;
    }
    return;
  }
  EdrEventType ty;
  const char *tag;
  if (!edr_map_type_and_tag(event_record, &ty, &tag)) {
    if (!event_record->UserContext) {
      s_health.etw_prefilter_dropped++;
    }
    /* Unmapped provider events are an intentional ETW prefilter decision,
     * not a failed collection attempt. */
    return;
  }

  if (ty == EDR_EVENT_FILE_READ &&
      edr_agent_self_suppress_file_read_source(event_record, event_ns)) return;
  if (ty == EDR_EVENT_FILE_WRITE &&
      edr_agent_self_suppress_cached_unresolved_file_write(event_record,
                                                           event_ns)) {
    return;
  }

  /* The shared decode path resolves exact new-session bindings before it
   * enforces a pending gate, allowing only recovery evidence through here. */
  if (edr_a44_split_path_enabled() &&
      !edr_collector_requires_live_process_snapshot(event_record, ty)) {
    EdrA44QueueItem item;
    int reason_sync = 0;
    int packed = edr_a44_item_pack(event_record, event_ns, ty, tag, &item, &reason_sync);
    if (packed == 0 && edr_a44_try_push(&item)) {
      return;
    }
    /*
     * The queue is intentionally lossless: records which cannot safely be
     * copied (ExtendedData/oversized payload) and transient full-queue cases
     * stay on the ETW consumer thread and take the exact same decode path.
     */
    (void)reason_sync;
    edr_a44_note_sync_fallback();
  }
  /* Kernel ProcessStart is intentionally decoded on the callback thread.
   * Its target handle may disappear before an A4.4 worker runs, and neither
   * a later Security 4688 nor a reused PID can recover that exact generation. */
  edr_collector_decode_mapped_event(event_record, ty, tag, event_ns);
}

static DWORD WINAPI edr_etw_consumer_thread(void *arg) {
  (void)arg;
  EVENT_TRACE_LOGFILEW logfile;
  memset(&logfile, 0, sizeof(logfile));
  logfile.LoggerName = g_session_name;
  logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME |
                             PROCESS_TRACE_MODE_EVENT_RECORD;
  logfile.EventRecordCallback = edr_event_record_callback;
  logfile.Context = (PVOID)(uintptr_t)1u;

  TRACEHANDLE th = OpenTraceW(&logfile);
  if (th == INVALID_PROCESSTRACE_HANDLE) {
    InterlockedExchange(&s_consumer_open_ok, 0);
    InterlockedExchange(&s_consumer_running, 0);
    if (s_consumer_ready_event) {
      SetEvent(s_consumer_ready_event);
    }
    if (InterlockedCompareExchange(&s_stopping, 0, 0) == 0) {
      edr_collector_file_read_metadata_gate_consumer_unavailable(
          "file_read_metadata_consumer_open_trace_failed");
    }
    return 1u;
  }

  InterlockedExchange(&s_consumer_running, 1);
  InterlockedExchange(&s_consumer_open_ok, 1);
  if (s_consumer_ready_event) {
    SetEvent(s_consumer_ready_event);
  }
  (void)ProcessTrace(&th, 1, NULL, NULL);

  CloseTrace(th);
  InterlockedExchange(&s_consumer_running, 0);
  if (InterlockedCompareExchange(&s_stopping, 0, 0) == 0) {
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_consumer_terminated");
  }
  return 0;
}

static void edr_stop_named_trace_session(const WCHAR *session_name) {
  ULONG name_bytes;
  ULONG buffer_size;
  EVENT_TRACE_PROPERTIES *prop;
  ULONG status;
  if (!session_name || !session_name[0]) {
    return;
  }
  name_bytes = (ULONG)((wcslen(session_name) + 1u) * sizeof(WCHAR));
  buffer_size = (ULONG)sizeof(EVENT_TRACE_PROPERTIES) + name_bytes;
  prop =
      (EVENT_TRACE_PROPERTIES *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, buffer_size);
  if (!prop) {
    return;
  }
  prop->Wnode.BufferSize = buffer_size;
  prop->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
  memcpy((BYTE *)prop + prop->LoggerNameOffset, session_name, name_bytes);
  status = ControlTraceW((TRACEHANDLE)0, session_name, prop, EVENT_TRACE_CONTROL_STOP);
  if (status != ERROR_SUCCESS && status != ERROR_WMI_INSTANCE_NOT_FOUND) {
    fprintf(stderr, "[collector_win] orphan ETW cleanup failed status=%lu\n", (unsigned long)status);
  }
  HeapFree(GetProcessHeap(), 0, prop);
}

void edr_collector_stop_orphan_etw_session(void) {
  edr_stop_named_trace_session(g_session_name);
  edr_stop_named_trace_session(g_proc_session_name);
  edr_stop_named_trace_session(g_registry_session_name);
}

static UCHAR edr_trace_provider_level(const GUID *guid) {
  if (edr_env_bool_default("EDR_ETW_KERNEL_VERBOSE", 0)) {
    return TRACE_LEVEL_VERBOSE;
  }
  if (memcmp(guid, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0 ||
      memcmp(guid, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0 ||
      memcmp(guid, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0 ||
      memcmp(guid, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0) {
    return TRACE_LEVEL_INFORMATION;
  }
  return TRACE_LEVEL_VERBOSE;
}

static ULONGLONG edr_trace_provider_keywords(const GUID *guid) {
  if (guid && memcmp(guid, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
    return EDR_KERNEL_PROCESS_PROVIDER_KEYWORDS;
  }
  if (guid && memcmp(guid, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) {
    return EDR_KERNEL_FILE_PROVIDER_KEYWORDS;
  }
  if (guid && memcmp(guid, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0) {
    return EDR_KERNEL_NETWORK_PROVIDER_KEYWORDS;
  }
  if (guid && memcmp(guid, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0) {
    return EDR_KERNEL_REGISTRY_PROVIDER_KEYWORDS;
  }
  return 0xFFFFFFFFFFFFFFFFULL;
}

static ULONG edr_enable_trace_provider(TRACEHANDLE session, const GUID *guid) {
  ENABLE_TRACE_PARAMETERS params;
  ULONG status;
  int is_kernel_process = guid &&
                          memcmp(guid, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0;
  int is_kernel_file = guid &&
                       memcmp(guid, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0;
  int is_kernel_network = guid &&
                          memcmp(guid, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0;
  ULONGLONG keywords = edr_trace_provider_keywords(guid);
  if (is_kernel_process || is_kernel_file) {
    memset(&params, 0, sizeof(params));
    params.Version = ENABLE_TRACE_PARAMETERS_VERSION;
    /* EVENT_ENABLE_PROPERTY_PROCESS_START_KEY is documented by evntcons.h.
     * Kernel-File Read needs the same exact actor-generation item; a failed
     * request is never reinterpreted as callback/PID identity. */
    params.EnableProperty = EVENT_ENABLE_PROPERTY_PROCESS_START_KEY;
    if (is_kernel_process) s_health.process_start_key_requested = 1;
    if (is_kernel_file) s_health.kernel_file_start_key_requested = 1;
    status = EnableTraceEx2(session, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                            edr_trace_provider_level(guid),
                            keywords, 0, 0, &params);
    if (status == ERROR_SUCCESS) {
      if (is_kernel_process) {
        s_health.process_start_key_enabled = 1;
        snprintf(s_health.process_start_key_reason, sizeof(s_health.process_start_key_reason),
                 "%s", "enabled");
      }
      if (is_kernel_file) {
        s_health.kernel_file_start_key_enabled = 1;
        snprintf(s_health.kernel_file_start_key_reason,
                 sizeof(s_health.kernel_file_start_key_reason), "%s", "enabled");
      }
      return status;
    }
    if (is_kernel_process) {
      s_health.process_start_key_enable_failures++;
      snprintf(s_health.process_start_key_reason, sizeof(s_health.process_start_key_reason),
               "enable_failed_%lu", (unsigned long)status);
    }
    if (is_kernel_file) {
      s_health.kernel_file_start_key_enable_failures++;
      snprintf(s_health.kernel_file_start_key_reason,
               sizeof(s_health.kernel_file_start_key_reason), "enable_failed_%lu",
               (unsigned long)status);
    }
    /* Continue collection as source-only on older ETW stacks. */
    return EnableTraceEx2(session, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          edr_trace_provider_level(guid),
                          keywords, 0, 0, NULL);
  }
  status = EnableTraceEx2(session, guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                          edr_trace_provider_level(guid), keywords, 0, 0, NULL);
  if (is_kernel_network) {
    fprintf(stderr,
            "[collector_win] Kernel-Network provider enable status=%lu level=%u keywords=0x%llx\n",
            (unsigned long)status, (unsigned)edr_trace_provider_level(guid),
            (unsigned long long)keywords);
  }
  return status;
}

static void edr_collector_reset_session_health(void) {
  memset(&s_health, 0, sizeof(s_health));
  s_health.etw_session_generation = (uint64_t)InterlockedIncrement64(&s_etw_generation);
  s_health.etw_session_start_ns = edr_unix_ns();
  s_etw_read_sequence = 0;
  (void)edr_collector_refresh_diagnostic_lease();
  /* The FileKey gate intentionally outlives ETW-session restart.  Rehydrate
   * its latched capability view after resetting per-session counters; a new
   * session must not make a previously unsafe FileRead path look healthy. */
  edr_collector_file_read_metadata_gate_copy_health(&s_health);
  s_health.etw_or_inotify_enabled = 1;
}

static DWORD WINAPI edr_etw_proc_consumer_thread(void *arg) {
  (void)arg;
  EVENT_TRACE_LOGFILEW logfile;
  memset(&logfile, 0, sizeof(logfile));
  logfile.LoggerName = g_proc_session_name;
  logfile.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME |
                             PROCESS_TRACE_MODE_EVENT_RECORD;
  logfile.EventRecordCallback = edr_event_record_callback;
  logfile.Context = (PVOID)(uintptr_t)1u;

  TRACEHANDLE th = OpenTraceW(&logfile);
  if (th == INVALID_PROCESSTRACE_HANDLE) {
    InterlockedExchange(&s_proc_consumer_open_ok, 0);
    InterlockedExchange(&s_proc_consumer_running, 0);
    if (s_proc_consumer_ready_event) {
      SetEvent(s_proc_consumer_ready_event);
    }
    return 1u;
  }

  (void)SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
  InterlockedExchange(&s_proc_consumer_running, 1);
  InterlockedExchange(&s_proc_consumer_open_ok, 1);
  if (s_proc_consumer_ready_event) {
    SetEvent(s_proc_consumer_ready_event);
  }
  (void)ProcessTrace(&th, 1, NULL, NULL);

  CloseTrace(th);
  InterlockedExchange(&s_proc_consumer_running, 0);
  return 0;
}

static void edr_collector_proc_session_stop_control(void) {
  if (s_proc_session_handle != INVALID_PROCESSTRACE_HANDLE) {
    EVENT_TRACE_PROPERTIES stop = {0};
    stop.Wnode.BufferSize = sizeof(stop);
    ControlTraceW(s_proc_session_handle, g_proc_session_name, &stop,
                  EVENT_TRACE_CONTROL_STOP);
    s_proc_session_handle = INVALID_PROCESSTRACE_HANDLE;
  }
}

static int edr_collector_proc_session_join(void) {
  if (s_proc_consumer_thread) {
    DWORD wait_status = WaitForSingleObject(s_proc_consumer_thread, 30000);
    if (wait_status != WAIT_OBJECT_0) {
      fprintf(stderr,
              "[collector_win] dedicated Kernel-Process ETW consumer join incomplete status=%lu; retaining resources\n",
              (unsigned long)wait_status);
      return 0;
    }
  }
  return 1;
}

static void edr_collector_proc_session_cleanup(void) {
  if (s_proc_consumer_thread) {
    CloseHandle(s_proc_consumer_thread);
    s_proc_consumer_thread = NULL;
  }
  if (s_proc_consumer_ready_event) {
    CloseHandle(s_proc_consumer_ready_event);
    s_proc_consumer_ready_event = NULL;
  }
  s_proc_consumer_thread_id = 0u;
  InterlockedExchange(&s_proc_consumer_open_ok, 0);
  InterlockedExchange(&s_proc_consumer_running, 0);
}

static int edr_collector_proc_session_start(void) {
  ULONG name_bytes =
      (ULONG)((wcslen(g_proc_session_name) + 1u) * sizeof(WCHAR));
  ULONG buffer_size = (ULONG)sizeof(EVENT_TRACE_PROPERTIES) + name_bytes;
  EVENT_TRACE_PROPERTIES *prop =
      (EVENT_TRACE_PROPERTIES *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, buffer_size);
  if (!prop) {
    goto fallback;
  }
  InterlockedExchange(&s_proc_consumer_open_ok, 0);
  InterlockedExchange(&s_proc_consumer_running, 0);

  prop->Wnode.BufferSize = buffer_size;
  prop->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  prop->Wnode.ClientContext = EDR_ETW_CLIENT_CONTEXT_SYSTEM_TIME;
  prop->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
  memcpy((BYTE *)prop + prop->LoggerNameOffset, g_proc_session_name, name_bytes);
  /* 4 KB page-sized buffers keep low-rate ProcessStart delivery near-immediate
   * instead of lingering up to FlushTimer seconds behind bulk file telemetry. */
  prop->BufferSize = 4;
  prop->MinimumBuffers = 32;
  prop->MaximumBuffers = 128;
  prop->FlushTimer = 1;
  prop->LogFileMode =
      EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;

  ULONG status = StartTraceW(&s_proc_session_handle, g_proc_session_name, prop);
  if (status == ERROR_ALREADY_EXISTS) {
    edr_stop_named_trace_session(g_proc_session_name);
    status = StartTraceW(&s_proc_session_handle, g_proc_session_name, prop);
  }
  HeapFree(GetProcessHeap(), 0, prop);
  prop = NULL;
  if (status != ERROR_SUCCESS) {
    s_proc_session_handle = INVALID_PROCESSTRACE_HANDLE;
    goto fallback;
  }

  status = edr_enable_trace_provider(s_proc_session_handle, &EDR_ETW_GUID_KERNEL_PROCESS);
  if (status != ERROR_SUCCESS) {
    goto fallback_stop;
  }

  s_proc_consumer_ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!s_proc_consumer_ready_event) {
    goto fallback_stop;
  }
  s_proc_consumer_thread = CreateThread(NULL, 0, edr_etw_proc_consumer_thread,
                                        NULL, 0, &s_proc_consumer_thread_id);
  if (!s_proc_consumer_thread) {
    goto fallback_stop;
  }

  {
    DWORD ready_status = WaitForSingleObject(s_proc_consumer_ready_event, 10000);
    if (ready_status != WAIT_OBJECT_0 ||
        InterlockedCompareExchange(&s_proc_consumer_open_ok, 0, 0) == 0 ||
        InterlockedCompareExchange(&s_proc_consumer_running, 0, 0) == 0) {
      goto fallback_stop;
    }
  }

  s_health.proc_etw_dedicated_session = 1;
  return 1;

fallback_stop:
  edr_collector_proc_session_stop_control();
  if (edr_collector_proc_session_join()) {
    edr_collector_proc_session_cleanup();
  }
fallback:
  s_health.proc_etw_dedicated_session = 0;
  s_health.process_start_key_requested = 0;
  s_health.process_start_key_enabled = 0;
  s_health.process_start_key_reason[0] = '\0';
  fprintf(stderr,
          "[collector_win] dedicated Kernel-Process ETW session unavailable; falling back to shared session\n");
  return 0;
}

static ULONG edr_enable_providers(TRACEHANDLE session, const EdrConfig *cfg,
                                  int skip_kernel_process) {
  const GUID *mandatory[] = {
      &EDR_ETW_GUID_KERNEL_PROCESS,
      &EDR_ETW_GUID_KERNEL_FILE,
      &EDR_ETW_GUID_KERNEL_NETWORK,
      &EDR_ETW_GUID_KERNEL_REGISTRY,
  };
  for (size_t i = 0; i < sizeof(mandatory) / sizeof(mandatory[0]); i++) {
    if (skip_kernel_process &&
        memcmp(mandatory[i], &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
      continue;
    }
    ULONG err = edr_enable_trace_provider(session, mandatory[i]);
    if (err != ERROR_SUCCESS) {
      return err;
    }
  }

  typedef struct {
    const GUID *guid;
    int want;
	  } OptProv;
	  OptProv optional[] = {
	      {&EDR_ETW_GUID_DNS_CLIENT, cfg && cfg->collection.etw_dns_client_provider},
	      {&EDR_ETW_GUID_POWERSHELL, cfg && cfg->collection.etw_powershell_provider},
	      {&EDR_ETW_GUID_AMSI, cfg && cfg->collection.etw_amsi_provider},
	      {&EDR_ETW_GUID_SCHANNEL, cfg && cfg->collection.etw_schannel_provider},
	      {&EDR_ETW_GUID_SECURITY_AUDIT, cfg && cfg->collection.etw_security_audit_provider},
	      {&EDR_ETW_GUID_WMI_ACTIVITY, cfg && cfg->collection.etw_wmi_provider},
	      {&EDR_ETW_GUID_MICROSOFT_TCPIP, cfg && cfg->collection.etw_tcpip_provider},
	      {&EDR_ETW_GUID_WINFIREWALL_WFAS, cfg && cfg->collection.etw_firewall_provider},
	  };
  for (size_t i = 0; i < sizeof(optional) / sizeof(optional[0]); i++) {
    if (!optional[i].want) {
      continue;
    }
    ULONG err = edr_enable_trace_provider(session, optional[i].guid);
    if (err != ERROR_SUCCESS) {
      fprintf(stderr, "[collector_win] optional ETW provider enable skip guid=%p err=%lu\n",
              (void *)optional[i].guid, (unsigned long)err);
    } else if (memcmp(optional[i].guid, &EDR_ETW_GUID_POWERSHELL, sizeof(GUID)) == 0) {
      s_health.powershell_visible = 1;
    } else if (memcmp(optional[i].guid, &EDR_ETW_GUID_AMSI, sizeof(GUID)) == 0) {
      s_health.amsi_visible = 1;
    } else if (memcmp(optional[i].guid, &EDR_ETW_GUID_SECURITY_AUDIT, sizeof(GUID)) == 0) {
      s_health.security_audit_visible = 1;
    }
  }
  return ERROR_SUCCESS;
}

static void edr_start_security_eventlog_subscription(void) {
  if (s_security_sub) {
    return;
  }
  /* An error callback can precede the return from EvtSubscribe. */
  InterlockedExchange(&s_security_delivery.pending, 0);
  s_security_sub = EvtSubscribe(NULL, NULL, L"Security",
                                L"*[System[(EventID=4688 or EventID=4657)]]",
                                NULL, NULL, edr_security_eventlog_callback,
                                EvtSubscribeToFutureEvents);
  if (!s_security_sub) {
    DWORD err = GetLastError();
    s_health.security_sub_error = (uint32_t)err;
    fprintf(stderr,
            "[collector_win] Security 4688/4657 eventlog subscription disabled err=%lu "
            "(run elevated and enable Audit Process Creation / Audit Registry)\n",
            (unsigned long)err);
  } else {
    s_health.security_subscription_ready = 1;
    s_health.security_audit_visible = 1;
  }
}

static void edr_start_persistence_eventlog_subscriptions(void) {
  if (!s_security_persistence_sub) {
    s_security_persistence_sub = EvtSubscribe(
        NULL, NULL, L"Security",
        L"*[System[(EventID=4624 or EventID=4625 or EventID=4634 or EventID=4647 or EventID=4648 or EventID=4672 or EventID=4697 or EventID=4698 or EventID=4699 or EventID=4702 or EventID=1102 or EventID=5447 or EventID=5157 or EventID=5140 or EventID=5145)]]",
        NULL, NULL, edr_security_persistence_callback, EvtSubscribeToFutureEvents);
    if (!s_security_persistence_sub) {
      s_health.security_persistence_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.security_persistence_sub_ready = 1;
    }
  }
  if (!s_system_service_sub) {
    s_system_service_sub = EvtSubscribe(
        NULL, NULL, L"System", L"*[System[(EventID=7045 or EventID=104)]]",
        NULL, NULL, edr_system_service_callback, EvtSubscribeToFutureEvents);
    if (!s_system_service_sub) {
      s_health.system_service_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.system_service_sub_ready = 1;
    }
  }
  if (!s_task_sched_sub) {
    s_task_sched_sub = EvtSubscribe(
        NULL, NULL, L"Microsoft-Windows-TaskScheduler/Operational",
        L"*[System[(EventID=100 or EventID=106 or EventID=140 or EventID=141 or EventID=200 or EventID=201)]]",
        NULL, NULL, edr_task_sched_callback, EvtSubscribeToFutureEvents);
    if (!s_task_sched_sub) {
      s_health.task_sched_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.task_sched_sub_ready = 1;
    }
  }
  if (!s_wmi_activity_sub) {
    s_wmi_activity_sub = EvtSubscribe(
        NULL, NULL, L"Microsoft-Windows-WMI-Activity/Operational",
        L"*[System[(EventID=5861)]]",
        NULL, NULL, edr_wmi_activity_callback, EvtSubscribeToFutureEvents);
    if (!s_wmi_activity_sub) {
      s_health.wmi_activity_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.wmi_activity_sub_ready = 1;
    }
  }
  if (!s_defender_sub) {
    s_defender_sub = EvtSubscribe(
        NULL, NULL, L"Microsoft-Windows-Windows Defender/Operational",
        L"*[System[(EventID=1116 or EventID=1117 or EventID=5001 or EventID=5007 or EventID=5010 or EventID=5012)]]",
        NULL, NULL, edr_defender_callback, EvtSubscribeToFutureEvents);
    if (!s_defender_sub) {
      s_health.defender_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.defender_sub_ready = 1;
    }
  }
  if (!s_ps_4104_sub) {
    s_ps_4104_sub = EvtSubscribe(
        NULL, NULL, L"Microsoft-Windows-PowerShell/Operational",
        L"*[System[(EventID=4104)]]",
        NULL, NULL, edr_ps_4104_callback, EvtSubscribeToFutureEvents);
    if (!s_ps_4104_sub) {
      s_health.ps_4104_sub_error = (uint32_t)GetLastError();
    } else {
      s_health.ps_4104_sub_ready = 1;
    }
  }
}

EdrError edr_collector_start(EdrEventBus *bus, const EdrConfig *cfg) {
  if (!bus) {
    return EDR_ERR_INVALID_ARG;
  }
  if (!cfg || !cfg->collection.etw_enabled) {
    return EDR_OK;
  }
  if (InterlockedCompareExchange(&s_started, 1, 0) != 0) {
    /* A previous stop that timed out deliberately keeps `s_started` asserted
     * while its consumer still owns ETW/A4.4 memory.  Calling that a
     * successful start would overlap provider epochs. */
    return s_consumer_thread ? EDR_OK : EDR_ERR_INTERNAL;
  }

  InterlockedExchange(&s_stopping, 0);
  InterlockedExchange(&s_consumer_open_ok, 0);
  InterlockedExchange(&s_consumer_running, 0);
  InterlockedExchange(&s_network_first_callback_observed, 0);

  s_bus = bus;
  s_collector_cfg = cfg;
  edr_ps_4104_init();
  edr_agent_self_capture_identity();
  memset(s_pid_cache, 0, sizeof(s_pid_cache));
  s_pid_cache_next = 0u;
  edr_collector_file_key_cache_reset();
  edr_collector_file_read_metadata_gate_session_starting();
  memset(s_device_map, 0, sizeof(s_device_map));
  edr_collector_init_device_map();
  edr_policy_canary_reset();
  edr_sensor_interest_set_ordinary_history(
      cfg->offline.storage.ordinary_history_configured
          ? (cfg->offline.storage.ordinary_history ? 1 : 0)
          : -1);
  edr_sensor_interest_lazy_init();

  ULONG name_bytes =
      (ULONG)((wcslen(g_session_name) + 1u) * sizeof(WCHAR));
  ULONG buffer_size = (ULONG)sizeof(EVENT_TRACE_PROPERTIES) + name_bytes;
  EVENT_TRACE_PROPERTIES *prop =
      (EVENT_TRACE_PROPERTIES *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, buffer_size);
  if (!prop) {
    /* Keep a failed start from retaining a previous provider-session namespace. */
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_session_allocation_failed");
    edr_collector_file_key_cache_reset();
    InterlockedExchange(&s_started, 0);
    return EDR_ERR_INTERNAL;
  }

  prop->Wnode.BufferSize = buffer_size;
  prop->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
  /* EventHeader.TimeStamp must arrive as UTC FILETIME; the callback and A4.4
   * queue retain it only as source event time. */
  prop->Wnode.ClientContext = EDR_ETW_CLIENT_CONTEXT_SYSTEM_TIME;
  prop->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
  memcpy((BYTE *)prop + prop->LoggerNameOffset, g_session_name, name_bytes);
  prop->BufferSize = 32;
  prop->MinimumBuffers = 64;
  prop->MaximumBuffers = 512;
  prop->FlushTimer = 1;
  prop->LogFileMode =
      EVENT_TRACE_REAL_TIME_MODE | EVENT_TRACE_NO_PER_PROCESSOR_BUFFERING;

  ULONG status = StartTraceW(&s_session_handle, g_session_name, prop);
  if (status == ERROR_ALREADY_EXISTS) {
    fprintf(stderr, "[collector_win] ETW session already exists; stopping stale session and retrying\n");
    edr_collector_stop_orphan_etw_session();
    status = StartTraceW(&s_session_handle, g_session_name, prop);
  }
  HeapFree(GetProcessHeap(), 0, prop);

  if (status != ERROR_SUCCESS) {
    fprintf(stderr, "[collector_win] StartTraceW failed session=EDR_Agent_RT_001 status=%lu\n",
            (unsigned long)status);
    s_session_handle = INVALID_PROCESSTRACE_HANDLE;
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_start_trace_failed");
    edr_collector_file_key_cache_reset();
    InterlockedExchange(&s_started, 0);
    return EDR_ERR_ETW_SESSION_CREATE;
  }

  edr_collector_reset_session_health();
  int dedicated_proc = edr_collector_proc_session_start();
  status = edr_enable_providers(s_session_handle, cfg, dedicated_proc);
  if (status != ERROR_SUCCESS) {
    fprintf(stderr, "[collector_win] EnableTraceEx2 failed session=EDR_Agent_RT_001 status=%lu\n",
            (unsigned long)status);
    if (dedicated_proc) {
      edr_collector_proc_session_stop_control();
      if (edr_collector_proc_session_join()) {
        edr_collector_proc_session_cleanup();
      }
    }
    EVENT_TRACE_PROPERTIES stop = {0};
    stop.Wnode.BufferSize = sizeof(stop);
    ControlTraceW(s_session_handle, g_session_name, &stop, EVENT_TRACE_CONTROL_STOP);
    s_session_handle = INVALID_PROCESSTRACE_HANDLE;
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_provider_enable_failed");
    edr_collector_file_key_cache_reset();
    InterlockedExchange(&s_started, 0);
    return EDR_ERR_ETW_PROVIDER_ENABLE;
  }

  /* Remove a stale full-kernel registry session from older Agent builds. */
  edr_stop_named_trace_session(g_registry_session_name);
  if (!edr_start_registry_watch()) {
    fprintf(stderr, "[collector_win] high-value registry watch unavailable err=%lu\n",
            (unsigned long)GetLastError());
  }

  edr_start_security_eventlog_subscription();
  edr_start_persistence_eventlog_subscriptions();

  if (edr_a44_split_path_enabled()) {
    EdrError a44_err = edr_a44_split_path_start(s_bus);
    if (a44_err != EDR_OK) {
      /* A4.4 is an optional latency optimization; synchronous ETW decode remains safe. */
      fprintf(stderr, "[collector_win] A4.4 split-path unavailable err=%d; using synchronous decode\n",
              (int)a44_err);
    }
  }

  s_consumer_ready_event = CreateEventW(NULL, TRUE, FALSE, NULL);
  if (!s_consumer_ready_event) {
    fprintf(stderr, "[collector_win] consumer ready event create failed err=%lu\n",
            (unsigned long)GetLastError());
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_consumer_ready_event_failed");
    (void)edr_collector_stop(NULL);
    return EDR_ERR_INTERNAL;
  }
  edr_network_trace_start_from_env();
  s_consumer_thread =
      CreateThread(NULL, 0, edr_etw_consumer_thread, NULL, 0, &s_consumer_thread_id);
  if (!s_consumer_thread) {
    /* Use the same join-safe stop path as recovery.  A registry/A4.4 timeout
     * must retain its resources; resetting the FileKey epoch here would make
     * a later surviving decoder dereference freed/repurposed state. */
    edr_collector_file_read_metadata_gate_consumer_unavailable(
        "file_read_metadata_consumer_thread_failed");
    (void)edr_collector_stop(NULL);
    return EDR_ERR_INTERNAL;
  }

  {
    DWORD ready_status = WaitForSingleObject(s_consumer_ready_event, 30000);
    if (ready_status != WAIT_OBJECT_0 ||
        InterlockedCompareExchange(&s_consumer_open_ok, 0, 0) == 0 ||
        InterlockedCompareExchange(&s_consumer_running, 0, 0) == 0) {
      fprintf(stderr,
              "[collector_win] ETW consumer failed readiness handshake status=%lu open=%ld running=%ld\n",
              (unsigned long)ready_status,
              (long)InterlockedCompareExchange(&s_consumer_open_ok, 0, 0),
              (long)InterlockedCompareExchange(&s_consumer_running, 0, 0));
      edr_collector_file_read_metadata_gate_consumer_unavailable(
          "file_read_metadata_consumer_not_ready");
      (void)edr_collector_stop(NULL);
      return EDR_ERR_INTERNAL;
    }
  }

  /* A FileRead gate is cleared only after OpenTrace has succeeded in the
   * consumer and it is still running.  CreateThread alone is not proof that
   * the new provider epoch can observe a single record. */
  edr_collector_file_read_metadata_gate_start_succeeded();
  return EDR_OK;
}

int edr_collector_stop(const EdrShutdownObserver *shutdown_observer) {
  DWORD wait_status;
  if (InterlockedCompareExchange(&s_started, 1, 1) != 1) {
    return 1;
  }

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_COLLECTOR_ENTERED);
  InterlockedExchange(&s_stopping, 1);

  if (s_session_handle != INVALID_PROCESSTRACE_HANDLE) {
    EVENT_TRACE_PROPERTIES stop = {0};
    stop.Wnode.BufferSize = sizeof(stop);
    ControlTraceW(s_session_handle, g_session_name, &stop, EVENT_TRACE_CONTROL_STOP);
    s_session_handle = INVALID_PROCESSTRACE_HANDLE;
  }
  edr_collector_proc_session_stop_control();

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_ETW_CONTROL_RETURNED);

  if (s_registry_watch_stop_event) {
    SetEvent(s_registry_watch_stop_event);
  }

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_REGISTRY_STOP_SIGNAL_RETURNED);

  if (s_security_sub) {
    EvtClose(s_security_sub);
    s_security_sub = NULL;
    s_health.security_subscription_ready = 0;
  }
  if (s_security_persistence_sub) {
    EvtClose(s_security_persistence_sub);
    s_security_persistence_sub = NULL;
  }
  if (s_system_service_sub) {
    EvtClose(s_system_service_sub);
    s_system_service_sub = NULL;
  }
  if (s_task_sched_sub) {
    EvtClose(s_task_sched_sub);
    s_task_sched_sub = NULL;
  }
  if (s_wmi_activity_sub) {
    EvtClose(s_wmi_activity_sub);
    s_wmi_activity_sub = NULL;
  }
  if (s_defender_sub) {
    EvtClose(s_defender_sub);
    s_defender_sub = NULL;
  }
  if (s_ps_4104_sub) {
    EvtClose(s_ps_4104_sub);
    s_ps_4104_sub = NULL;
  }
  edr_ps4104_reassembler_shutdown(&s_ps4104_reassembler);

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_SECURITY_CLOSE_RETURNED);

  if (s_consumer_thread) {
    wait_status = WaitForSingleObject(s_consumer_thread, 30000);
    if (wait_status != WAIT_OBJECT_0) {
      fprintf(stderr,
              "[collector_win] ETW consumer join incomplete status=%lu; retaining resources\n",
              (unsigned long)wait_status);
      return 0;
    }
  }
  if (!edr_collector_proc_session_join()) {
    return 0;
  }

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_ETW_JOIN_PHASE_DONE);

  if (s_registry_watch_thread) {
    wait_status = WaitForSingleObject(s_registry_watch_thread, 30000);
    if (wait_status != WAIT_OBJECT_0) {
      fprintf(stderr,
              "[collector_win] registry watcher join incomplete status=%lu; retaining resources\n",
              (unsigned long)wait_status);
      return 0;
    }
  }

  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_REGISTRY_JOIN_PHASE_DONE);

  /* No decoder can retain ETW-owned UserData: it only owns queue copies.
   * Do not reset the FileKey provider epoch until every A4.4 worker joined. */
  if (!edr_a44_split_path_stop()) {
    return 0;
  }
  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_A44_JOIN_PHASE_DONE);
  edr_network_trace_stop();
  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_NETWORK_TRACE_STOP_RETURNED);

  if (s_consumer_thread) {
    CloseHandle(s_consumer_thread);
    s_consumer_thread = NULL;
  }
  if (s_consumer_ready_event) {
    CloseHandle(s_consumer_ready_event);
    s_consumer_ready_event = NULL;
  }
  if (s_registry_watch_thread) {
    CloseHandle(s_registry_watch_thread);
    s_registry_watch_thread = NULL;
  }
  if (s_registry_watch_stop_event) {
    CloseHandle(s_registry_watch_stop_event);
    s_registry_watch_stop_event = NULL;
  }

  edr_collector_proc_session_cleanup();
  edr_collector_file_key_cache_reset();
  edr_collector_file_read_metadata_gate_session_reset();

  s_consumer_thread_id = 0u;
  InterlockedExchange(&s_consumer_open_ok, 0);
  InterlockedExchange(&s_consumer_running, 0);
  s_registry_watch_thread_id = 0u;
  s_bus = NULL;
  s_collector_cfg = NULL;
  InterlockedExchange(&s_stopping, 0);
  InterlockedExchange(&s_started, 0);
  edr_shutdown_progress(shutdown_observer, EDR_SHUTDOWN_COLLECTOR_CLEANUP_DONE);
  return 1;
}

int edr_collector_get_health(EdrCollectorHealth *out_health) {
  EdrSensorInterestStatus si;
  EdrAdaptiveCollectionStatus adaptive;
  if (!out_health) {
    return -1;
  }
  edr_network_trace_flush();
  *out_health = s_health;
  out_health->etw_callbacks_total = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_callbacks_total, 0, 0);
  out_health->etw_callbacks_process = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_callbacks_process, 0, 0);
  out_health->etw_callbacks_file = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_callbacks_file, 0, 0);
  out_health->etw_callbacks_network = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_callbacks_network, 0, 0);
  out_health->etw_callbacks_registry = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_callbacks_registry, 0, 0);
  out_health->etw_stop_drain_events = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.etw_stop_drain_events, 0, 0);
  out_health->process_start_key_missing_events = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_start_key_missing_events, 0, 0);
  out_health->process_start_live_open_failed = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_start_live_open_failed, 0, 0);
  out_health->process_start_live_query_failed = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_start_live_query_failed, 0, 0);
  out_health->process_start_live_birth_mismatch = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_start_live_birth_mismatch, 0, 0);
  out_health->file_create_path_unresolved = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.file_create_path_unresolved, 0, 0);
  out_health->process_identity_cache_hits = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_identity_cache_hits, 0, 0);
  out_health->metadata_dropped = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.metadata_dropped, 0, 0);
  out_health->lifecycle_dropped = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.lifecycle_dropped, 0, 0);
  out_health->invalid_process_dropped = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.invalid_process_dropped, 0, 0);
  out_health->process_create_missing_identity = (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)&s_health.process_create_missing_identity, 0, 0);
  out_health->security_subscription_ready = edr_security_subscription_ready(
      &s_security_delivery, out_health->security_subscription_ready);
  edr_collector_disposition_snapshot(out_health);
  if (edr_collector_refresh_diagnostic_lease()) {
    edr_collector_file_object_history_snapshot(out_health);
    EdrA44Stats stats;
    if (edr_a44_get_stats(&stats) == 0 && stats.active_threads) {
      out_health->etw_decode_capacity = stats.queue_capacity;
      out_health->etw_decode_depth = stats.current_depth;
      out_health->etw_decode_peak = stats.queue_depth_max;
      out_health->etw_decode_queue_rejections = stats.dropped_total;
      out_health->etw_decode_sync_fallbacks = stats.backoff_sync_total;
    }
  }
  edr_collector_file_read_metadata_gate_copy_health(out_health);
  /* Historical self-fuse fields stay zero for health-wire compatibility;
   * event-derived descendant suppression and its fuse no longer exist. */
  out_health->etw_or_inotify_enabled = InterlockedCompareExchange(&s_started, 0, 0) ? 1 : out_health->etw_or_inotify_enabled;
  out_health->collector_thread_id = (uint32_t)s_consumer_thread_id;
  if (s_bus) {
    out_health->queue_dropped = edr_event_bus_dropped_total(s_bus);
  }
  if (s_session_handle != INVALID_PROCESSTRACE_HANDLE) {
    uint8_t prop_buf[sizeof(EVENT_TRACE_PROPERTIES) + sizeof(g_session_name) + 64u];
    EVENT_TRACE_PROPERTIES *qprop = (EVENT_TRACE_PROPERTIES *)prop_buf;
    memset(prop_buf, 0, sizeof(prop_buf));
    qprop->Wnode.BufferSize = (ULONG)sizeof(prop_buf);
    qprop->LoggerNameOffset = (ULONG)sizeof(EVENT_TRACE_PROPERTIES);
    out_health->etw_query_error = (uint32_t)ControlTraceW(
        s_session_handle, g_session_name, qprop, EVENT_TRACE_CONTROL_QUERY);
    if (out_health->etw_query_error == ERROR_SUCCESS) {
      out_health->etw_loss_available = 1;
      out_health->etw_events_lost = (uint64_t)qprop->EventsLost;
      out_health->etw_buffers_lost = (uint64_t)qprop->RealTimeBuffersLost;
    }
  } else if (out_health->etw_session_generation) {
    out_health->etw_query_error = ERROR_INVALID_HANDLE;
  }
  if (s_proc_session_handle != INVALID_PROCESSTRACE_HANDLE) {
    uint8_t pbuf[sizeof(EVENT_TRACE_PROPERTIES) + sizeof(g_proc_session_name) + 64u];
    EVENT_TRACE_PROPERTIES *pqprop = (EVENT_TRACE_PROPERTIES *)pbuf;
    memset(pbuf, 0, sizeof(pbuf));
    pqprop->Wnode.BufferSize = (ULONG)sizeof(pbuf);
    pqprop->LoggerNameOffset = (ULONG)sizeof(EVENT_TRACE_PROPERTIES);
    ULONG pq_err = ControlTraceW(
        s_proc_session_handle, g_proc_session_name, pqprop, EVENT_TRACE_CONTROL_QUERY);
    if (pq_err == ERROR_SUCCESS) {
      out_health->proc_etw_events_lost = (uint64_t)pqprop->EventsLost;
      out_health->proc_etw_buffers_lost = (uint64_t)pqprop->RealTimeBuffersLost;
      out_health->etw_events_lost += out_health->proc_etw_events_lost;
      out_health->etw_buffers_lost += out_health->proc_etw_buffers_lost;
    } else if (out_health->etw_query_error == ERROR_SUCCESS) {
      out_health->etw_query_error = (uint32_t)pq_err;
    }
  }
  memset(&si, 0, sizeof(si));
  edr_sensor_interest_get_status(&si);
  out_health->sensor_interest_enabled = si.enabled;
  out_health->sensor_interest_loaded = si.loaded;
  out_health->sensor_interest_file_read_full_admission = si.file_read_full_admission;
  out_health->sensor_interest_file_write_full_admission = si.file_write_full_admission;
  out_health->sensor_interest_registry_set_full_admission = si.registry_set_full_admission;
  out_health->sensor_interest_full_admission_contract_valid = si.full_admission_contract_valid;
  out_health->sensor_interest_p0_binding_valid = si.p0_binding_valid;
  snprintf(out_health->sensor_interest_version, sizeof(out_health->sensor_interest_version), "%s", si.version);
  snprintf(out_health->sensor_interest_rules_version, sizeof(out_health->sensor_interest_rules_version), "%s", si.rules_version);
  snprintf(out_health->sensor_interest_p0_artifact_sha256,
           sizeof(out_health->sensor_interest_p0_artifact_sha256), "%s", si.p0_artifact_sha256);
  snprintf(out_health->sensor_interest_p0_rule_coverage_sha256,
           sizeof(out_health->sensor_interest_p0_rule_coverage_sha256), "%s", si.p0_rule_coverage_sha256);
  snprintf(out_health->sensor_interest_manifest_sha256,
           sizeof(out_health->sensor_interest_manifest_sha256), "%s", si.sensor_interest_manifest_sha256);
  snprintf(out_health->sensor_interest_manifest_hash_mode,
           sizeof(out_health->sensor_interest_manifest_hash_mode), "%s", si.sensor_interest_manifest_hash_mode);
  out_health->sensor_interest_p0_artifact_rule_count = si.p0_artifact_rule_count;
  out_health->sensor_interest_snapshot_epoch = si.snapshot_epoch;
  out_health->sensor_interest_process_names = si.process_name_count;
  out_health->sensor_interest_process_prefixes = si.process_prefix_count;
  out_health->sensor_interest_ports = si.port_count;
  out_health->sensor_interest_file_prefixes = si.file_prefix_count;
  out_health->sensor_interest_file_contains = si.file_contains_count;
  out_health->sensor_interest_registry_prefixes = si.registry_prefix_count;
  out_health->sensor_interest_registry_contains = si.registry_contains_count;
  out_health->sensor_interest_cmd_tokens = si.cmd_token_count;
  out_health->sensor_interest_parent_child_pairs = si.parent_child_pair_count;
  out_health->sensor_interest_required_fields = si.attack_stage_required_field_count;
  out_health->sensor_interest_checked = si.checked;
  out_health->sensor_interest_matched = si.matched;
  out_health->sensor_interest_dropped = si.dropped;
  out_health->sensor_interest_provider_hits = si.provider_hits;
  out_health->sensor_interest_adaptive_hits = si.adaptive_hits;
  out_health->sensor_interest_process_hits = si.process_hits;
  out_health->sensor_interest_port_hits = si.port_hits;
  out_health->sensor_interest_path_hits = si.path_hits;
  out_health->sensor_interest_registry_hits = si.registry_hits;
  out_health->sensor_interest_parent_child_hits = si.parent_child_hits;
  memset(&adaptive, 0, sizeof(adaptive));
  edr_adaptive_collection_get_status(&adaptive);
  out_health->adaptive_collection_enabled = adaptive.enabled;
  out_health->adaptive_collection_active = adaptive.active;
  out_health->adaptive_collection_ttl_s = adaptive.ttl_s;
  out_health->adaptive_collection_remaining_s = adaptive.remaining_s;
  out_health->adaptive_collection_min_severity = adaptive.min_severity;
  out_health->adaptive_collection_level = adaptive.level;
  out_health->adaptive_collection_boosts = adaptive.boosts;
  out_health->adaptive_collection_last_boost_unix_ms = adaptive.last_boost_unix_ms;
  snprintf(out_health->adaptive_collection_last_rule_id,
           sizeof(out_health->adaptive_collection_last_rule_id), "%s", adaptive.last_rule_id);
  return 0;
}
