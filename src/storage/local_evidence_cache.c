#include "edr/utf8_text.h"
#include "edr/egress_request_policy.h"
#include "edr/validation_trace.h"
#include "edr/local_evidence_cache.h"
#include "edr/alert_window_page.h"
#include "edr/alert_window_gap.h"
#include "edr/command.h"
#include "edr/storage_physical_guard.h"
#include "edr/evidence_recall_manifest.h"
#include "edr/storage_queue.h"
#include "edr/transport_sink.h"
#ifdef EDR_HAVE_LZ4
#include "lz4.h"
#endif

#include "edr/p0_rule_ir.h"
#include "edr/p0_rule_match.h"
#include "edr/process_tree_cache.h"
#include "edr/process_generation.h"
#include "edr/resource.h"
#include "edr/sha256.h"
#include "edr/egress_batch_policy.h"
#include "edr/time_util.h"
#include "edr/windows_event_policy.h"
#include "edr/windows_file_identity.h"
#include "../preprocess/baseline_context.h"

#include "cJSON.h"
#include "adaptive_retention.h"
#include "evidence_heavy_hitter.h"
#include "registry_transition_json.h"

static EdrHeavyHitterTable s_heavy_hitters;
static EdrAdaptiveRetentionConfig s_ar_cfg;
static EdrAdaptiveRetentionState s_adaptive_retention;

static const char *hh_best_path(const EdrBehaviorRecord *r) {
  if (!r) return "";
  if (r->file_path[0]) return r->file_path;
  if (r->reg_key_path[0]) return r->reg_key_path;
  if (r->exe_path[0]) return r->exe_path;
  if (r->dns_query[0]) return r->dns_query;
  if (r->net_dst[0]) return r->net_dst;
  return "";
}

static uint64_t hh_candidate_est_bytes(const EdrBehaviorRecord *r,
                                       const char *normalized_command,
                                       const char *script_path) {
  uint64_t est = 128u;
  if (r) {
    est += (uint64_t)strlen(r->process_name) + (uint64_t)strlen(r->exe_path) +
           (uint64_t)strlen(r->cmdline) + (uint64_t)strlen(r->file_path) +
           (uint64_t)strlen(r->dns_query) + (uint64_t)strlen(r->net_dst) +
           (uint64_t)strlen(r->reg_key_path) + (uint64_t)strlen(r->reg_value_name) +
           (uint64_t)strlen(r->detection_context);
  }
  if (normalized_command) est += (uint64_t)strlen(normalized_command);
  if (script_path) est += (uint64_t)strlen(script_path);
  return est;
}

#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#include <windows.h>
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#include <wincrypt.h>
#endif
#else
#include <pthread.h>
#include <unistd.h>
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#include <fcntl.h>
#endif
#endif

#if defined(EDR_HAVE_SQLITE)
#include <sqlite3.h>
#ifdef EDR_HAVE_ZSTD
#include <zstd.h>
#include <zstd_errors.h>
#endif
#include "edr/v1/event.pb.h"
#include <pb_decode.h>
#include "evidence_context_store.h"
#include "evidence_metrics_retention.h"
#include <sys/stat.h>
#endif

#define EDR_EVIDENCE_PROC_SLOTS 1024u
#define EDR_EVIDENCE_RING_SLOTS 1024u
#define EDR_EVIDENCE_CONTEXT_RING_SLOTS 256u
#define EDR_EVIDENCE_CONTEXT_WINDOWS 256u
#define EDR_EVIDENCE_METRIC_SLOTS 180u
#define EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS 512u
#define EDR_EVIDENCE_AGG_SLOTS 512u
/* Context has at most 32 RingSlot records. Escape expansion is at most six
 * bytes/source byte. One item has <=2597 bytes of variable text
 * (47 endpoint + 63 self source + 63 parent source + 31 source status +
 * 383 source omissions + 127 name + 255 path + 63 network + 1023 registry key + 511 registry value +
 * 31 registry operation), and <=520 bytes
 * of fixed keys, quotes, commas, and decimal fields. Thus
 * 32 * 6 * 3117 < 585 KiB. Each optional registry transition is <320 bytes
 * of already bounded JSON. The pre root is <6 KiB before escaping (<36 KiB),
 * so a maximum pre manifest remains <631 KiB. The post root (4095 path +
 * 511 DNS + 1023 registry key + 511 registry value + source omissions and
 * all remaining fields) is <8 KiB before escaping, or <48 KiB. Retain a
 * fixed 1 MiB envelope (well below the 4 MiB cap) for cJSON allocation and
 * structural headroom; never use a 4096-B truncation path. */
#define EDR_EVIDENCE_MANIFEST_MAX_BYTES (1024u * 1024u)

/* A PID is only a routing hint.  Every cross-record association in this
 * module uses this exact ProcessStartKey + creation FILETIME tuple; the
 * event-time selector is retained only to decide whether an incoming ProcSlot
 * update is newer than the one already stored. */
typedef struct {
  uint64_t process_start_key;
  uint64_t creation_filetime_100ns;
  uint64_t start_time_ns;
} EvidenceProcessGeneration;

typedef struct {
  uint32_t pid;
  uint32_t ppid;
  uint8_t parent_pid_state;
  EvidenceProcessGeneration generation;
  EvidenceProcessGeneration parent_generation;
  char process_generation_source[64];
  char parent_process_generation_source[64];
  int64_t last_seen_ns;
  char endpoint_id[48];
  char tenant_id[64];
  char name[256];
  char path[EDR_BR_STR_LONG];
  char cmdline[EDR_BR_STR_CMDLINE];
  char parent_name[256];
  char parent_path[512];
  char parent_cmdline[EDR_BR_STR_CMDLINE];
  /* Only provenance for fields retained by this cache is stored.  Keeping
   * each origin list separate lets a later complete update replace one fact
   * without erasing or inheriting another field's omission. */
  char path_truncated_fields[160];
  char cmdline_truncated_fields[64];
  char parent_path_truncated_fields[64];
  char parent_cmdline_truncated_fields[64];
  uint32_t grandparent_pid;
  char grandparent_name[EDR_BR_STR_SHORT];
  char grandparent_path[EDR_BR_STR_MID];
  char grandparent_path_truncated_fields[64];
  char username[256];
  char domain[256];
  char user_sid[256];
  char logon_id[64];
  char creator_username[256];
  char creator_domain[256];
  char creator_sid[256];
  char creator_logon_id[64];
  char identity_source[32];
  char identity_quality[32];
  char integrity_level[32];
  uint32_t token_elevation;
  char exe_hash[65];
  char current_directory[1024];
  char process_creation_time[64];
} ProcSlot;

typedef struct {
  uint8_t used;
  uint8_t registry_name_observation;
  uint8_t runtime_write; /* Only used by the optional pre-context buffer. */
  uint8_t inotify_write; /* Object-only hot-ring entry, never a writer identity. */
  uint32_t capture_seq; /* In-memory only. Promotions copy the original slot. */
  int64_t event_time_ns;
  uint32_t type;
  uint32_t pid;
  uint32_t ppid;
  uint8_t parent_pid_state;
  EvidenceProcessGeneration generation;
  EvidenceProcessGeneration parent_generation;
  char endpoint_id[48];
  char tenant_id[64];
  char process_generation_source[64];
  char parent_process_generation_source[64];
  char source_completeness[32];
  char source_truncated_fields[EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN];
  char process_name[128];
  char file_path[256];
  char net_dst[64];
  uint32_t net_dport;
} RingSlot;
_Static_assert(sizeof(RingSlot) == 1192u, "ring memory budget unchanged");
_Static_assert(offsetof(RingSlot, registry_name_observation) == 1u,
               "registry observation occupies ring padding");
_Static_assert(offsetof(RingSlot, event_time_ns) == 8u, "ring ABI unchanged");

/* Resolve the trigger's two tuples once for an existing bounded ring pass.
 * Repeating process-tree lookup for every slot adds no identity evidence. */
typedef struct {
  EvidenceProcessGeneration subject, parent;
  int initialized, subject_known, parent_known;
} ContextRingRelation;

typedef struct {
  uint32_t pid;
  int64_t from_ns;
  int64_t until_ns;
  uint64_t created_mono_ns;
  EvidenceProcessGeneration generation;
  char endpoint_id[48];
  char tenant_id[64];
  char candidate_id[160];
  uint8_t is_routine;
  uint8_t is_high_signal;
  uint8_t is_alert_owner;
  uint8_t script_owner_kind; /* 0=none, 1=qualified powershell type=1 alert, 2=qualified type=40 alert */
  uint32_t post_refs_written;
} ContextWindowSlot;

#if defined(EDR_HAVE_SQLITE)
/* The owner mutex protects this two-slot activation plan. Victim termination
 * and the new obligation commit together; RAM is published only after commit. */
typedef struct {
  ContextWindowSlot slots[2];
  size_t indexes[2];
  char victims[2][160];
  uint8_t victim_expired[2];
  char promote_high_signal_id[160];
  uint8_t promote_alert_owner;
  uint8_t promote_script_owner_kind;
  uint32_t promote_pid;
  EvidenceProcessGeneration promote_generation;
  int64_t promote_until_ns;
  uint8_t first_capped_alert;
  unsigned count, victim_count;
} ContextWindowPlan;
static int sqlite_prepare_context_window(const EdrBehaviorRecord *, const char *,
    int, int, int, ContextWindowPlan *, uint64_t, uint64_t);
static void publish_context_window_plan(const ContextWindowPlan *);
static int sqlite_recover_context_windows(void);
#endif

#define METRIC_ORDINARY_BASE 4u
#define METRIC_CANDIDATE_BASE (METRIC_ORDINARY_BASE + EDR_EVIDENCE_ORDINARY_REASON_COUNT)
#define METRIC_CONTEXT_BASE (METRIC_CANDIDATE_BASE + EDR_EVIDENCE_FAILURE_REASON_COUNT)
#define METRIC_CANDIDATE_CAPACITY_BASE (METRIC_CONTEXT_BASE + EDR_EVIDENCE_FAILURE_REASON_COUNT)
#define METRIC_CONTEXT_CAPACITY_BASE (METRIC_CANDIDATE_CAPACITY_BASE + EDR_EVIDENCE_CAPACITY_CAUSE_COUNT)
#define METRIC_COUNT (METRIC_CONTEXT_CAPACITY_BASE + EDR_EVIDENCE_CAPACITY_CAUSE_COUNT)
#define CAPACITY_METRIC_NAMES(prefix) \
  prefix "unknown", prefix "db_wal_limit", prefix "wal_busy", prefix "wal_error", \
  prefix "physical_guard", prefix "maintenance_deferred", prefix "maintenance_failed", \
  prefix "postwrite_page_limit"
static const char *const capacity_cause_names[EDR_EVIDENCE_CAPACITY_CAUSE_COUNT] = {
  CAPACITY_METRIC_NAMES("")
};
static const char *const metric_names[METRIC_COUNT] = {
  "file_drops", "registry_drops", "network_drops", "other_drops",
  "ordinary_policy_filtered", "ordinary_pressure_skipped", "ordinary_coalesced", "ordinary_hot_ring_only",
  "candidate_no_database", "candidate_capacity_refused", "candidate_write_budget_refused",
  "candidate_resource_failed", "candidate_invalid", "candidate_storage_failed", "candidate_unclassified_failure",
  "context_no_database", "context_capacity_refused", "context_write_budget_refused",
  "context_resource_failed", "context_invalid", "context_storage_failed", "context_unclassified_failure",
  CAPACITY_METRIC_NAMES("candidate_capacity_"), CAPACITY_METRIC_NAMES("context_capacity_")
};
#undef CAPACITY_METRIC_NAMES
/* Protected by the cache owner mutex; reset for each persistence operation. */
static EdrEvidenceFailureReason s_persistence_failure = EDR_EVIDENCE_FAILURE_UNCLASSIFIED;
/* The cold Windows Agent sampler publishes the machine status and its UTC
 * timestamp atomically. Positive is Success enabled, negative is disabled. */
static _Atomic int64_t s_registry_system_audit;
static EdrEvidenceCapacityCause s_capacity_cause = EDR_EVIDENCE_CAPACITY_UNKNOWN;
static int s_capacity_sqlite_rc;

#if defined(EDR_HAVE_SQLITE)
static void set_capacity_cause(EdrEvidenceCapacityCause cause, int sqlite_rc) {
  s_capacity_cause = cause;
  s_capacity_sqlite_rc = sqlite_rc;
}
#endif
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static unsigned s_test_manifest_allocation_failures;
static int s_test_registry_transition_allocation_failure;
static int s_test_legacy_context_writes;
/* -1 uses the real platform boundary. 0/1 simulate changed/same live tuple. */
static int s_test_window_recovery_identity = -1;
static void (*s_test_alert_prepare_hook)(void *);
static void *s_test_alert_prepare_context;
static EdrEvidenceCacheQueryCost s_test_pmfe_query_cost[2];
#endif

typedef struct {
  int64_t minute_unix;
  char endpoint_id[48];
  uint64_t file_drops;
  uint64_t registry_drops;
  uint64_t network_drops;
  uint64_t other_drops;
  uint64_t reasons[METRIC_COUNT - METRIC_ORDINARY_BASE];
  uint64_t committed[METRIC_COUNT];
} MetricSlot;

typedef struct {
  uint8_t used;
  uint8_t anonymous_history; /* Fits the alignment gap before last_ns. */
  int64_t last_ns;
  uint32_t pid;
  uint32_t type;
  char endpoint_id[48];
  /* Raw source-record tuple presence is distinct from a generation resolved
   * through the event-time process-tree snapshot. Cross-provider enrichment
   * uses these shape bits; PID-reuse safety continues to use `generation`. */
  uint8_t source_generation_shapes;
  uint8_t generation_known;
  EvidenceProcessGeneration generation;
  char candidate_id[160];
  /* Exact source-event or atomic-behavior commitment.  It is a local
   * evidence reuse key, not an alert-suppression or cross-restart cache key. */
  char signal[65];
  /* Different providers may emit the same atomic process observation with
   * different event ids while only one source carries a raw generation. Keep a
   * second, enrichment-insensitive commitment for that narrow two-second
   * bridge; the source commitment above remains authoritative for exact
   * replay, and two known generations are never bridged. */
  char semantic_signal[65];
  char source_event_id[EDR_BR_ID_LEN];
  /* The bridge is deliberately limited to one cross-provider pair. Retaining
   * the second id lets either source replay reuse the pair without allowing a
   * third distinct atomic event to collapse into it. */
  char bridged_source_event_id[EDR_BR_ID_LEN];
  char bridged_signal[65];
} CandidateDedupeSlot;

enum {
  CANDIDATE_DEDUPE_REJECT_GENERATION_CONFLICT = 1u << 0,
  CANDIDATE_DEDUPE_REJECT_SOURCE_SHAPE = 1u << 1,
  CANDIDATE_DEDUPE_REJECT_SEMANTIC_MISMATCH = 1u << 2,
  CANDIDATE_DEDUPE_REJECT_SKEW = 1u << 3
};

enum {
  CANDIDATE_SOURCE_GENERATION_MISSING = 1u << 0,
  CANDIDATE_SOURCE_GENERATION_BOUND = 1u << 1
};

typedef struct {
  uint8_t used;
  int64_t minute_unix;
  uint32_t pid;
  uint32_t kind;
  char endpoint_id[48];
  char prefix[160];
  char semantic_digest[65];
  uint64_t count;
  /* behavior_summary 上报所需的聚合上下文。 */
  int64_t first_seen_ns;
  int64_t last_seen_ns;
  uint32_t event_type;
  char tenant_id[64];
  char process_name[256];
  char suppression_reason[96];
} OrdinaryAggregateSlot;

static ProcSlot s_proc[EDR_EVIDENCE_PROC_SLOTS];
/* candidate/context ring: RTQ-visible, bounded, and fed only by P0/P1 candidates. */
static RingSlot s_ring[EDR_EVIDENCE_RING_SLOTS];
/* Same lifetime, index and lock as s_ring. Never serialized. Keep the
 * original event ID for scoped file projection matching only. */
static char s_ring_file_source[EDR_EVIDENCE_RING_SLOTS][EDR_BR_ID_LEN];
/* hot ring: never persisted as raw rows; used to build P0 context packages. */
static RingSlot s_context_ring[EDR_EVIDENCE_CONTEXT_RING_SLOTS];
/* Retain identity only for one manifest's worth of recent evictions.
 * Each eviction replaces a witness, even when identity is unavailable.
 * Missing witnesses never establish a complete pre-window. */
#define EDR_EVIDENCE_EVICTION_SLOTS 32u
typedef struct {
  int64_t event_time_ns;
  uint64_t start_key, creation;
  uint32_t pid;
  char endpoint_id[sizeof(((RingSlot *)0)->endpoint_id)];
  char tenant_id[sizeof(((RingSlot *)0)->tenant_id)];
} ContextEviction;
static ContextEviction s_context_evictions[EDR_EVIDENCE_EVICTION_SLOTS];
/* Bound to the same physical hot-ring index; never promoted to the RTQ ring.
 * The event type selects exactly one detail. A target PID is an observed
 * syscall argument, never authority to look up its current occupant. */
typedef struct {
  uint64_t bytes;
  uint32_t target_pid;
  uint8_t write, ebpf;
} LinuxMemoryTransfer;

typedef struct {
  char reg_key_path[sizeof(((EdrBehaviorRecord *)0)->reg_key_path)];
  char reg_value_name[sizeof(((EdrBehaviorRecord *)0)->reg_value_name)];
  char reg_op[sizeof(((EdrBehaviorRecord *)0)->reg_op)];
  EdrRegistryTransition transition;
} RegistryContextSlot;
typedef struct {
  char fact_id[65], source_identity[65];
} NetworkContextLink;
typedef union {
  NetworkContextLink network;
  RegistryContextSlot registry;
  LinuxMemoryTransfer transfer;
  /* File writes do not use the other projections. This is RAM-only. */
  struct {
    uint8_t digest[EDR_SHA256_DIGEST_LEN];
    char source[EDR_BR_ID_LEN];
    char op[sizeof(((EdrBehaviorRecord *)0)->file_op)];
  } runtime;
} ContextDetailSlot;
static ContextDetailSlot s_context_details[EDR_EVIDENCE_CONTEXT_RING_SLOTS];
_Static_assert(sizeof(s_context_details) == 409600u, "context detail budget");
/* Extra detail must never advance the primary FIFO, take a normal summary
 * slot, or displace an entry in the 32-row frozen alert projection. */
#define EDR_PRE_CONTEXT_LIMIT 32u
typedef struct {
  RingSlot records[EDR_PRE_CONTEXT_LIMIT];
  ContextDetailSlot details[EDR_PRE_CONTEXT_LIMIT];
  ContextEviction last_eviction;
  uint32_t pos;
  uint8_t last_runtime_valid;
} OptionalPreContext;
_Static_assert(sizeof(OptionalPreContext) <= 90u * 1024u, "optional pre-context memory budget");
static OptionalPreContext *s_optional_pre;
static void optional_pre_clear(void) {
  free(s_optional_pre);
  s_optional_pre = NULL;
}
static ContextWindowSlot s_context_windows[EDR_EVIDENCE_CONTEXT_WINDOWS];
static MetricSlot s_metrics[EDR_EVIDENCE_METRIC_SLOTS];
static uint64_t s_metric_retry_after_ns;
static CandidateDedupeSlot s_candidate_dedupe[EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS];
#define EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS 64u
typedef struct {
  uint8_t used;
  uint32_t event_type;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  uint64_t file_key;
  int64_t first_ns;
  int64_t last_ns;
  uint32_t folded_count;
  char endpoint_id[48];
  char tenant_id[48];
  char path_sha256[65];
  char policy_reason[64];
  char candidate_id[160];
} FileWriteCandidateFoldSlot;
static FileWriteCandidateFoldSlot s_file_write_fold[EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS];
static uint32_t s_file_write_fold_next = 0u;
#define EDR_EVIDENCE_SCRIPT_FOLD_SLOTS 32u
typedef struct {
  uint8_t used;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t first_ns;
  int64_t last_ns;
  uint32_t folded_count;
  char endpoint_id[48];
  char tenant_id[48];
  char content_sha256[65];
  char context_sha256[65];
  char candidate_id[160];
} ScriptCandidateFoldSlot;
static ScriptCandidateFoldSlot s_script_fold[EDR_EVIDENCE_SCRIPT_FOLD_SLOTS];
static uint32_t s_script_fold_next = 0u;
static OrdinaryAggregateSlot s_ordinary_agg[EDR_EVIDENCE_AGG_SLOTS];
static EdrEvidenceCachePolicy s_cache_policy = EDR_EVIDENCE_CACHE_POLICY_DEFAULT;
static EdrOfflineStorageOptions s_storage_opts = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;

static int cache_opt_bool(const char *env_name, bool cfg_val, bool cfg_set, int fallback) {
  const char *v = env_name ? getenv(env_name) : NULL;
  if (v && v[0]) return strcmp(v, "1") == 0;
  if (cfg_set) return cfg_val ? 1 : 0;
  return fallback;
}

static const char *cache_opt_history_engine(void) {
  const char *v = getenv("EDR_ORDINARY_HISTORY_ENGINE");
  if (v && v[0]) return v;
  if (s_storage_opts.ordinary_history_engine_configured &&
      s_storage_opts.ordinary_history_engine[0]) {
    return s_storage_opts.ordinary_history_engine;
  }
  return NULL;
}
#define EDR_DNS_RESOLUTION_SLOTS 2048u
#define EDR_DNS_RESOLUTION_TTL_NS (600LL * 1000000000LL)
typedef struct {
  uint8_t used;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t creation_filetime_100ns;
  int64_t query_time_ns;
  int64_t expires_ns;
  char tenant_id[64];
  char endpoint_id[48];
  char ip[64];
  char domain[256];
  char query_event_id[EDR_BR_ID_LEN];
} DnsResolutionSlot;
static DnsResolutionSlot s_dns_resolutions[EDR_DNS_RESOLUTION_SLOTS];
static uint32_t s_dns_resolution_next;
static uint32_t s_ring_pos;
static uint32_t s_context_ring_pos;
static uint32_t s_context_window_next;
static EdrEvidenceCacheStatus s_status;
/* Independent of s_status: reopening resets counters, never their identity.
 * Saturation leaves future generations unknown rather than reusing an ID. */
static uint64_t s_accounting_generation;
static uint64_t evidence_cache_next_accounting_generation(uint64_t *counter) {
  return *counter < UINT64_MAX ? ++*counter : 0u;
}
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
uint64_t edr_local_evidence_cache_test_next_accounting_generation(uint64_t *counter) {
  return evidence_cache_next_accounting_generation(counter);
}
#endif
static atomic_uint_fast64_t s_query_pin_exhausted;
static uint64_t s_last_maintenance_ns;
static uint64_t s_last_capacity_failure_ns;
static int64_t s_write_budget_minute;
static uint32_t s_write_budget_count;
static uint32_t s_write_budget_ordinary_context_count;

typedef enum {
  EVIDENCE_WRITE_CRITICAL_CONTEXT = 0,
  EVIDENCE_WRITE_ORDINARY_CONTEXT = 1,
} EvidenceWriteClass;

#define EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS 64u

typedef struct {
  uint64_t samples;
  uint64_t wait_total_ns;
  uint64_t wait_max_ns;
  uint64_t hold_total_ns;
  uint64_t hold_max_ns;
  uint64_t wait_histogram[EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS];
  uint64_t hold_histogram[EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS];
} EvidenceCacheLockTiming;

typedef struct {
  uint64_t acquired_ns;
  uint64_t wait_ns;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  uint8_t suppress_sample;
#endif
} EvidenceCacheLockTls;

static EvidenceCacheLockTiming s_evidence_cache_lock_timing;
#ifdef _MSC_VER
static __declspec(thread) EvidenceCacheLockTls s_evidence_cache_lock_tls;
#else
static _Thread_local EvidenceCacheLockTls s_evidence_cache_lock_tls;
#endif

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static atomic_int s_test_use_owner_clock;

void edr_local_evidence_cache_test_use_owner_clock(int enabled) {
  atomic_store(&s_test_use_owner_clock, enabled != 0);
}
#endif

static uint64_t evidence_cache_clock_ns(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (atomic_load(&s_test_use_owner_clock)) return edr_monotonic_ns();
#endif
#if defined(_WIN32)
  LARGE_INTEGER frequency;
  LARGE_INTEGER counter;
  if (!QueryPerformanceFrequency(&frequency) || !QueryPerformanceCounter(&counter) ||
      frequency.QuadPart <= 0 || counter.QuadPart < 0) {
    return 0u;
  }
  return (uint64_t)(((long double)counter.QuadPart * 1000000000.0L) /
                    (long double)frequency.QuadPart);
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0u;
  }
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
#endif
}

static uint64_t evidence_cache_elapsed_ns(uint64_t start_ns, uint64_t end_ns) {
  return end_ns >= start_ns ? end_ns - start_ns : 0u;
}

static void evidence_cache_add_saturating(uint64_t *value, uint64_t addend) {
  if (!value || UINT64_MAX - *value < addend) {
    if (value) *value = UINT64_MAX;
    return;
  }
  *value += addend;
}

static unsigned evidence_cache_log2_bucket(uint64_t value) {
  unsigned bucket = 0u;
  while (value > 1u && bucket + 1u < EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS) {
    value >>= 1u;
    bucket++;
  }
  return bucket;
}

static uint64_t evidence_cache_histogram_percentile(const uint64_t *histogram,
                                                     uint64_t samples,
                                                     unsigned percentile) {
  uint64_t base;
  uint64_t extra;
  uint64_t rank;
  uint64_t cumulative = 0u;
  if (!histogram || samples == 0u || percentile == 0u) {
    return 0u;
  }
  if (percentile > 100u) percentile = 100u;
  base = (samples / 100u) * (uint64_t)percentile;
  extra = ((samples % 100u) * (uint64_t)percentile + 99u) / 100u;
  rank = UINT64_MAX - base < extra ? UINT64_MAX : base + extra;
  if (rank == 0u) rank = 1u;
  for (unsigned i = 0u; i < EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS; ++i) {
    if (UINT64_MAX - cumulative < histogram[i]) {
      cumulative = UINT64_MAX;
    } else {
      cumulative += histogram[i];
    }
    if (cumulative >= rank) {
      return i + 1u >= EDR_EVIDENCE_CACHE_LOCK_HIST_BUCKETS
                 ? UINT64_MAX
                 : (UINT64_C(1) << (i + 1u)) - 1u;
    }
  }
  return UINT64_MAX;
}

/* Called while the owner mutex is held. Keeping fixed buckets avoids a
 * second allocator, worker, configuration surface, or persistent metric. */
static void evidence_cache_record_lock_timing_locked(uint64_t wait_ns, uint64_t hold_ns) {
  EvidenceCacheLockTiming *timing = &s_evidence_cache_lock_timing;
  evidence_cache_add_saturating(&timing->samples, 1u);
  evidence_cache_add_saturating(&timing->wait_total_ns, wait_ns);
  evidence_cache_add_saturating(&timing->hold_total_ns, hold_ns);
  if (wait_ns > timing->wait_max_ns) timing->wait_max_ns = wait_ns;
  if (hold_ns > timing->hold_max_ns) timing->hold_max_ns = hold_ns;
  evidence_cache_add_saturating(
      &timing->wait_histogram[evidence_cache_log2_bucket(wait_ns)], 1u);
  evidence_cache_add_saturating(
      &timing->hold_histogram[evidence_cache_log2_bucket(hold_ns)], 1u);
}

/* This is the sole owner lock for the cache's bounded memory state and its
 * single SQLite connection. Collectors never call this module directly: the
 * public writers run from preprocess/worker paths, while health and RTQ read
 * through the same lock. No external callback or transport runs while held.
 * Lock timing is recorded on release, so a status snapshot reports only
 * completed samples and retains a genuine zero-sample state at startup. */
#if defined(_WIN32)
static SRWLOCK s_evidence_cache_lock = SRWLOCK_INIT;
static void evidence_cache_lock(void) {
  uint64_t started_ns = evidence_cache_clock_ns();
  AcquireSRWLockExclusive(&s_evidence_cache_lock);
  uint64_t acquired_ns = evidence_cache_clock_ns();
  s_evidence_cache_lock_tls.wait_ns = evidence_cache_elapsed_ns(started_ns, acquired_ns);
  s_evidence_cache_lock_tls.acquired_ns = acquired_ns;
}
static void evidence_cache_unlock(void) {
  uint64_t released_ns = evidence_cache_clock_ns();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_evidence_cache_lock_tls.suppress_sample) {
    s_evidence_cache_lock_tls.suppress_sample = 0u;
  } else
#endif
  {
    evidence_cache_record_lock_timing_locked(
        s_evidence_cache_lock_tls.wait_ns,
        evidence_cache_elapsed_ns(s_evidence_cache_lock_tls.acquired_ns, released_ns));
  }
  s_evidence_cache_lock_tls.acquired_ns = 0u;
  s_evidence_cache_lock_tls.wait_ns = 0u;
  ReleaseSRWLockExclusive(&s_evidence_cache_lock);
}
#else
static pthread_mutex_t s_evidence_cache_lock = PTHREAD_MUTEX_INITIALIZER;
static void evidence_cache_lock(void) {
  uint64_t started_ns = evidence_cache_clock_ns();
  (void)pthread_mutex_lock(&s_evidence_cache_lock);
  uint64_t acquired_ns = evidence_cache_clock_ns();
  s_evidence_cache_lock_tls.wait_ns = evidence_cache_elapsed_ns(started_ns, acquired_ns);
  s_evidence_cache_lock_tls.acquired_ns = acquired_ns;
}
static void evidence_cache_unlock(void) {
  uint64_t released_ns = evidence_cache_clock_ns();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_evidence_cache_lock_tls.suppress_sample) {
    s_evidence_cache_lock_tls.suppress_sample = 0u;
  } else
#endif
  {
    evidence_cache_record_lock_timing_locked(
        s_evidence_cache_lock_tls.wait_ns,
        evidence_cache_elapsed_ns(s_evidence_cache_lock_tls.acquired_ns, released_ns));
  }
  s_evidence_cache_lock_tls.acquired_ns = 0u;
  s_evidence_cache_lock_tls.wait_ns = 0u;
  (void)pthread_mutex_unlock(&s_evidence_cache_lock);
}
#endif

#if defined(_WIN32)
static SRWLOCK s_self_storage_dir_lock = SRWLOCK_INIT;
#else
static pthread_mutex_t s_self_storage_dir_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
static char s_self_storage_parent_dir[512];

#if defined(EDR_HAVE_SQLITE)
static sqlite3 *s_db;
static EdrContextStore s_context_store;
/* Access and recovery require the evidence-cache lock. A detached connection
 * is unavailable to readers and writers until rollback or close is confirmed. */
static struct {
  sqlite3 *db;
  int64_t budget_minute;
  uint32_t reserved_units;
  int closing;
} s_context_rollback;
static struct {
  sqlite3_stmt *live_size;
  sqlite3_stmt *candidate_exists;
  sqlite3_stmt *upsert_candidate;
  sqlite3_stmt *proc_identity;
  sqlite3_stmt *upsert_process;
  sqlite3_stmt *upsert_file;
  sqlite3_stmt *upsert_network;
  sqlite3_stmt *upsert_registry;
  sqlite3_stmt *prior_bundle;
  sqlite3_stmt *prior_decoded_fields;
  sqlite3_stmt *insert_artifact;
  sqlite3_stmt *context_fact_lookup;
  sqlite3_stmt *context_fact_snapshot;
  sqlite3_stmt *context_fact_insert;
  sqlite3_stmt *cmd_ref_lookup;
  sqlite3_stmt *cmd_fact_read;
  sqlite3_stmt *cmd_fact_conflict;
  sqlite3_stmt *cmd_fact_insert;
  sqlite3_stmt *alert_floor_update;
  sqlite3_stmt *window_state_read;
  sqlite3_stmt *window_activate;
  sqlite3_stmt *window_meta_update;
  sqlite3_stmt *clock_read;
  sqlite3_stmt *clock_update;
  sqlite3_stmt *data_version;
  sqlite3_stmt *update_candidate_cmd_facts;
  sqlite3_stmt *context_owner_check[8];
} s_cached_stmts;

typedef struct {
  uint8_t valid;
  uint8_t alert_parent_frozen;
  char candidate_id[160];
  char record_sha256[65];
  char subject_cmd_sha256[65];
  char parent_cmd_sha256[65];
} RecentCommitSlot;

/* Files-only proof for new, committed, in-process pre-context. Never a
 * substitute for a retained bundle, and never serialized. Keep sparse
 * entries because one owner can have between zero and 32 file actions. */
typedef struct {
  char event_id[EDR_BR_ID_LEN];
  uint32_t capture_seq;
  uint8_t ordinal;
} PreFileSource;
typedef struct {
  char candidate[160];
  uint8_t digest[32];
  uint32_t first, count;
} PreFileOwner;
#define PRE_FILE_OWNERS 32u
#define PRE_FILE_SOURCES 128u
#define PRE_FILE_PROOF_BYTES 65536u
static struct {
  PreFileOwner owners[PRE_FILE_OWNERS];
  PreFileSource sources[PRE_FILE_SOURCES];
  uint32_t owner_next, next;
} s_pre_files;

static RecentCommitSlot s_recent_commits[64];
static uint32_t s_recent_commits_pos;
static sqlite3_int64 s_recent_commits_data_version;
static sqlite3_int64 s_anonymous_alias_data_version;

#define EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS 512u
#define EDR_EVIDENCE_POST_NET_DEDUP_SLOTS 512u
#define EDR_EVIDENCE_POST_FILE_DEDUP_WINDOW_NS (10LL * 1000000000LL)
#define EDR_EVIDENCE_WINDOW_POST_CAP_ROUTINE 512u
#define EDR_EVIDENCE_WINDOW_POST_CAP_HIGH_SIGNAL 2048u

typedef struct {
  uint8_t used;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t creation_filetime_100ns;
  uint32_t event_type;
  uint64_t file_key;
  uint64_t path_hash;
  uint64_t candidate_id_hash;
  int64_t first_seen_ns;
} PostFileDedupSlot;

typedef struct {
  uint8_t used;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t creation_filetime_100ns;
  uint32_t event_type;
  uint32_t net_dport;
  uint64_t endpoint_hash;
  uint64_t candidate_id_hash;
  int64_t first_seen_ns;
} PostNetDedupSlot;

static PostFileDedupSlot s_post_file_dedup[EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS];
static uint32_t s_post_file_dedup_next;
static PostNetDedupSlot s_post_net_dedup[EDR_EVIDENCE_POST_NET_DEDUP_SLOTS];
static uint32_t s_post_net_dedup_next;

static void post_file_dedup_clear_all(void) {
  memset(s_post_file_dedup, 0, sizeof(s_post_file_dedup));
  s_post_file_dedup_next = 0u;
}

static void post_net_dedup_clear_all(void) {
  memset(s_post_net_dedup, 0, sizeof(s_post_net_dedup));
  s_post_net_dedup_next = 0u;
}

static sqlite3_stmt *cache_stmt_get(sqlite3_stmt **slot, const char *sql) {
  if (!*slot && sqlite3_prepare_v2(s_db, sql, -1, slot, NULL) != SQLITE_OK) {
    return NULL;
  }
  return *slot;
}

static void cache_stmt_release(sqlite3_stmt *st) {
  if (st) {
    (void)sqlite3_reset(st);
    (void)sqlite3_clear_bindings(st);
  }
}

static void cache_stmts_finalize_all(void) {
  sqlite3_stmt **slots[] = {
      &s_cached_stmts.live_size,
      &s_cached_stmts.candidate_exists,
      &s_cached_stmts.upsert_candidate,
      &s_cached_stmts.proc_identity,
      &s_cached_stmts.upsert_process,
      &s_cached_stmts.upsert_file,
      &s_cached_stmts.upsert_network,
      &s_cached_stmts.upsert_registry,
      &s_cached_stmts.prior_bundle,
      &s_cached_stmts.prior_decoded_fields,
      &s_cached_stmts.insert_artifact,
      &s_cached_stmts.context_fact_lookup,
      &s_cached_stmts.context_fact_snapshot,
      &s_cached_stmts.context_fact_insert,
      &s_cached_stmts.cmd_ref_lookup,
      &s_cached_stmts.cmd_fact_read,
      &s_cached_stmts.cmd_fact_conflict,
      &s_cached_stmts.cmd_fact_insert,
      &s_cached_stmts.alert_floor_update,
      &s_cached_stmts.window_state_read,
      &s_cached_stmts.window_activate,
      &s_cached_stmts.window_meta_update,
      &s_cached_stmts.clock_read,
      &s_cached_stmts.clock_update,
      &s_cached_stmts.data_version,
      &s_cached_stmts.update_candidate_cmd_facts,
  };
  for (size_t i = 0u; i < sizeof(slots) / sizeof(slots[0]); ++i) {
    if (*slots[i]) {
      sqlite3_finalize(*slots[i]);
      *slots[i] = NULL;
    }
  }
  for (size_t i = 0u; i < sizeof(s_cached_stmts.context_owner_check) /
                          sizeof(s_cached_stmts.context_owner_check[0]); ++i) {
    if (s_cached_stmts.context_owner_check[i]) {
      sqlite3_finalize(s_cached_stmts.context_owner_check[i]);
      s_cached_stmts.context_owner_check[i] = NULL;
    }
  }
}
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static int s_test_last_close_sqlite_rc = SQLITE_OK;
static unsigned s_test_commit_failures;
static unsigned s_test_live_size_query_failures;
static unsigned s_test_capacity_rollback_failures;
static int s_test_commit_active;
static int s_test_force_original_memory_trim;

static int evidence_cache_test_deny_query(void *opaque, int action,
                                         const char *arg1, const char *arg2,
                                         const char *database, const char *trigger) {
  (void)opaque; (void)action; (void)arg1; (void)arg2;
  (void)database; (void)trigger;
  return SQLITE_DENY;
}

static int evidence_cache_test_deny_rollback(void *opaque, int action,
    const char *arg1, const char *arg2, const char *database, const char *trigger) {
  (void)opaque; (void)arg2; (void)database; (void)trigger;
  return action == SQLITE_TRANSACTION && arg1 && !strcmp(arg1,"ROLLBACK")
      ? SQLITE_DENY : SQLITE_OK;
}

/* SQLite calls this synchronously from COMMIT. Returning non-zero aborts the
 * actual commit, so tests exercise the same accounting boundary as a durable
 * storage failure rather than a synthetic post-commit error. */
static int evidence_cache_test_commit_hook(void *opaque) {
  (void)opaque;
  if (s_test_commit_active && s_test_commit_failures > 0u) {
    s_test_commit_failures--;
    return 1;
  }
  return 0;
}
#endif
#endif

static void json_escape(char *dst, size_t cap, const char *s);
static void appendf(char *out, size_t cap, size_t *off, const char *fmt, ...);
static uint32_t evidence_context_window_s(void);
static int ring_related_to_record(const RingSlot *, const EdrBehaviorRecord *, ContextRingRelation *);
static int same_ci(const char *a, const char *b);

int edr_local_evidence_cache_context_ref_write_sources_json_from_status(
    const EdrEvidenceCacheStatus *st, char *out, size_t cap) {
  size_t off = 0u;
  int first = 1;
  if (!st || !out || cap == 0u) {
    return -1;
  }
  appendf(out, cap, &off, "{");
  for (uint32_t type = 0u; type < EDR_LOCAL_EVIDENCE_EVENT_TYPE_BUCKETS; ++type) {
    uint64_t writes = st->context_ref_writes_by_event_type[type];
    if (writes == 0u) {
      continue;
    }
    appendf(out, cap, &off, "%s\"%u\":%llu", first ? "" : ",", type,
            (unsigned long long)writes);
    first = 0;
  }
  appendf(out, cap, &off, "}");
  if (off >= cap - 1u) {
    out[0] = '\0';
    return -1;
  }
  return (int)off;
}

static void set_error(const char *msg) {
#if defined(EDR_HAVE_SQLITE)
  if (s_context_rollback.db) return; /* Preserve the first failure while detached. */
  if (s_db && sqlite3_errcode(s_db) == SQLITE_NOMEM)
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
#endif
  snprintf(s_status.last_error, sizeof(s_status.last_error), "%s", msg ? msg : "");
}

static const char *base_name(const char *path) {
  const char *b = path && path[0] ? path : "";
  for (const char *p = b; *p; p++) {
    if (*p == '/' || *p == '\\') {
      b = p + 1;
    }
  }
  return b;
}

static int copy_s(char *dst, size_t cap, const char *src) {
  const char *value = src ? src : "";
  size_t source_len;
  size_t copied;
  if (!dst || cap == 0u) {
    return 0;
  }
  source_len = strlen(value);
  copied = source_len < cap ? source_len : cap - 1u;
  if (copied > 0u) {
    memmove(dst, value, copied);
  }
  dst[copied] = '\0';
  if (copied != source_len) {
    s_status.bounded_string_truncations++;
    return 0;
  }
  return 1;
}

static int evidence_normalize_abs_path(const char *src, int extract_parent,
                                       char *out, size_t cap) {
  if (!src || !src[0] || !out || cap < 4u) return -1;
  if (src[0] == ':' || strcmp(src, ":memory:") == 0) return -1;
  size_t n = strlen(src);
  int is_unc = ((src[0] == '\\' && src[1] == '\\') || (src[0] == '/' && src[1] == '/'));
  int is_drive = !is_unc && isalpha((unsigned char)src[0]) && src[1] == ':' &&
                 (src[2] == '\\' || src[2] == '/');
  int is_unix = !is_unc && !is_drive && src[0] == '/';
  if (!is_unc && !is_drive && !is_unix) return -1;
  if (src[n - 1u] == '/' || src[n - 1u] == '\\') return -1;
  size_t o = 0u, i = 0u;
  if (is_unc) {
    out[o++] = '/';
    out[o++] = '/';
    i = 2u;
  } else if (is_drive) {
    out[o++] = src[0];
    out[o++] = ':';
    out[o++] = '/';
    i = 3u;
  } else {
    out[o++] = '/';
    i = 1u;
  }
  size_t seg_count = 0u, last_sep_pos = 0u;
  while (i < n) {
    while (i < n && (src[i] == '/' || src[i] == '\\')) ++i;
    if (i >= n) break;
    size_t seg_start = i;
    while (i < n && src[i] != '/' && src[i] != '\\') ++i;
    size_t seg_len = i - seg_start;
    if (seg_len == 2u && src[seg_start] == '.' && src[seg_start + 1u] == '.') {
      return -1;
    }
    if (seg_len == 1u && src[seg_start] == '.') {
      continue;
    }
    if (o > 0u && out[o - 1u] != '/') {
      if (o + 1u >= cap) return -1;
      last_sep_pos = o;
      out[o++] = '/';
    }
    if (o + seg_len >= cap) return -1;
    memcpy(out + o, src + seg_start, seg_len);
    o += seg_len;
    ++seg_count;
  }
  out[o] = '\0';
  if (seg_count < (is_unc ? 3u : 2u)) return -1;
  if (extract_parent) {
    if (last_sep_pos == 0u) return -1;
    out[last_sep_pos] = '\0';
  }
  return 0;
}

static void self_storage_dir_set(const char *path) {
  char parent[sizeof(s_self_storage_parent_dir)];
  if (evidence_normalize_abs_path(path, 1, parent, sizeof(parent)) != 0) {
    parent[0] = '\0';
  }
#if defined(_WIN32)
  AcquireSRWLockExclusive(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_lock(&s_self_storage_dir_lock);
#endif
  size_t len = strlen(parent);
  if (len >= sizeof(s_self_storage_parent_dir)) len = 0u;
  if (len > 0u) memcpy(s_self_storage_parent_dir, parent, len);
  s_self_storage_parent_dir[len] = '\0';
#if defined(_WIN32)
  ReleaseSRWLockExclusive(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_unlock(&s_self_storage_dir_lock);
#endif
}

static void self_storage_dir_clear(void) {
#if defined(_WIN32)
  AcquireSRWLockExclusive(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_lock(&s_self_storage_dir_lock);
#endif
  s_self_storage_parent_dir[0] = '\0';
#if defined(_WIN32)
  ReleaseSRWLockExclusive(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_unlock(&s_self_storage_dir_lock);
#endif
}

static void self_storage_dir_snapshot(char *out, size_t cap) {
  if (!out || cap == 0u) return;
#if defined(_WIN32)
  AcquireSRWLockShared(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_lock(&s_self_storage_dir_lock);
#endif
  size_t len = strlen(s_self_storage_parent_dir);
  if (len >= cap) len = cap - 1u;
  if (len > 0u) memcpy(out, s_self_storage_parent_dir, len);
  out[len] = '\0';
#if defined(_WIN32)
  ReleaseSRWLockShared(&s_self_storage_dir_lock);
#else
  (void)pthread_mutex_unlock(&s_self_storage_dir_lock);
#endif
}

static int source_field_list_has(const char *list, const char *field) {
  const size_t field_len = field ? strlen(field) : 0u;
  const char *cursor = list;
  if (!cursor || !field_len) return 0;
  while (*cursor) {
    const char *end = strchr(cursor, ',');
    const size_t item_len = end ? (size_t)(end - cursor) : strlen(cursor);
    if (item_len == field_len && memcmp(cursor, field, field_len) == 0) return 1;
    if (!end) break;
    cursor = end + 1u;
  }
  return 0;
}

static int source_field_list_append(char *list, size_t cap, const char *field) {
  size_t used;
  size_t field_len;
  if (!list || cap == 0u || !field || !field[0]) return 0;
  if (source_field_list_has(list, field)) return 1;
  used = strlen(list);
  field_len = strlen(field);
  if (used + (used ? 1u : 0u) + field_len >= cap) {
    return 0;
  }
  if (used) list[used++] = ',';
  memcpy(list + used, field, field_len + 1u);
  return 1;
}

/* Preserve as many upstream omissions as fit with the new path omission.
 * When any fields are displaced, keep the existing overflow signal. */
static void mark_cached_file_path_omission(char fields[EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN]) {
  const size_t cap = EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN;
  if (source_field_list_append(fields, cap, "source.file_path")) return;
  size_t end = cap - sizeof(",source.list_overflow,source.file_path");
  while (end && fields[end] != ',') --end;
  fields[end] = '\0';
  source_field_list_append(fields, cap, "source.list_overflow");
  source_field_list_append(fields, cap, "source.file_path");
}

static void capture_field_provenance(char *out, size_t cap,
                                     const EdrBehaviorRecord *record,
                                     const char *const *fields,
                                     size_t field_count,
                                     const char *cache_field,
                                     int copied_exactly) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (record) {
    for (size_t i = 0u; i < field_count; ++i) {
      if (source_field_list_has(record->source_truncated_fields, fields[i])) {
        source_field_list_append(out, cap, fields[i]);
      }
    }
    if (source_field_list_has(record->source_truncated_fields,
                              "source.list_overflow")) {
      source_field_list_append(out, cap, "source.list_overflow");
    }
  }
  if (!copied_exactly) source_field_list_append(out, cap, cache_field);
}

static void apply_cached_field_provenance(EdrBehaviorRecord *record,
                                          const char *fields) {
  const char *cursor = fields;
  if (!record || !cursor || !cursor[0]) return;
  while (*cursor) {
    const char *end = strchr(cursor, ',');
    const size_t item_len = end ? (size_t)(end - cursor) : strlen(cursor);
    char item[96];
    if (item_len > 0u && item_len < sizeof(item)) {
      memcpy(item, cursor, item_len);
      item[item_len] = '\0';
      source_field_list_append(record->source_truncated_fields,
                               sizeof(record->source_truncated_fields), item);
    }
    if (!end) break;
    cursor = end + 1u;
  }
  if (strcmp(record->source_completeness, "NOT_EVALUABLE") != 0) {
    copy_s(record->source_completeness,
           sizeof(record->source_completeness), "TRUNCATED");
  }
}

/* Compare command facts only after the caller admits the same lifetime.
 * Empty means no update; a known preview cannot replace a complete fact.
 * Between previews, only a compatible extension adds information. Complete
 * observations may legitimately change, including becoming shorter. NULL
 * provenance is legacy/unknown, never proof that the old command was complete. */
static int command_fact_should_replace(const char *current, const char *current_fields,
                                       const char *incoming, const char *incoming_fields) {
  size_t old_len, new_len;
  if (!incoming || !incoming[0]) return 0;
  if (!current || !current[0]) return 1;
  if (incoming_fields && !incoming_fields[0]) return 1;
  if (current_fields && !current_fields[0]) return 0;
  old_len = strlen(current);
  new_len = strlen(incoming);
  return new_len >= old_len && memcmp(current, incoming, old_len) == 0;
}

static void command_record_provenance(const EdrBehaviorRecord *r, char out[64]) {
  static const char *const fields[] = {"source.cmdline"};
  capture_field_provenance(out, 64u, r, fields, 1u, "source.cmdline", 1);
}

/* Private marker for NULL legacy provenance. It may be displayed as unknown
 * by RTQ, but must not be exported as a source truncation or complete fact. */
static int command_quality_known(const ProcSlot *p) {
  return p && !source_field_list_has(p->cmdline_truncated_fields,
                                     "source.cmdline_quality_unknown");
}

#if defined(EDR_HAVE_SQLITE)
static void hydrate_process_command(ProcSlot *p);
#endif

static int identity_quality_rank(const char *q) {
  if (!q) return 0;
  if (strcmp(q, "target_4688") == 0) return 4;
  if (strcmp(q, "token_sid") == 0) return 3;
  if (strcmp(q, "cache") == 0) return 2;
  if (strcmp(q, "creator_fallback") == 0) return 1;
  return 0;
}

static EdrP0ScriptFloodCallback s_script_flood_cb = NULL;
static void *s_script_flood_user = NULL;

void edr_local_evidence_cache_set_script_flood_callback(EdrP0ScriptFloodCallback cb, void *user) {
  evidence_cache_lock();
  s_script_flood_cb = cb;
  s_script_flood_user = cb ? user : NULL;
  evidence_cache_unlock();
}

#define EDR_ELEVATED_GENERATIONS_CAP 32u
typedef struct {
  int used;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t until_ns;
} ElevatedGenerationSlot;

static ElevatedGenerationSlot s_elevated_generations[EDR_ELEVATED_GENERATIONS_CAP];
static uint32_t s_elevated_generations_next;

void edr_local_evidence_cache_elevate_generation(uint32_t pid, uint64_t process_start_key,
                                                 uint64_t process_creation_filetime_100ns,
                                                 int64_t now_ns) {
  if (!pid || !process_start_key || !process_creation_filetime_100ns) return;
  if (now_ns <= 0) now_ns = (int64_t)time(NULL) * 1000000000LL;
  const int64_t window_ns = 180LL * 1000000000LL;
  int64_t until_ns = now_ns <= INT64_MAX - window_ns ? now_ns + window_ns : INT64_MAX;
  evidence_cache_lock();
  ElevatedGenerationSlot *free_slot = NULL;
  for (size_t i = 0u; i < EDR_ELEVATED_GENERATIONS_CAP; ++i) {
    ElevatedGenerationSlot *slot = &s_elevated_generations[i];
    if (slot->used && slot->pid == pid &&
        slot->process_start_key == process_start_key &&
        slot->process_creation_filetime_100ns == process_creation_filetime_100ns) {
      if (until_ns > slot->until_ns) slot->until_ns = until_ns;
      evidence_cache_unlock();
      return;
    }
    if (!free_slot && (!slot->used || slot->until_ns < now_ns)) {
      free_slot = slot;
    }
  }
  ElevatedGenerationSlot *dst = free_slot ? free_slot
      : &s_elevated_generations[s_elevated_generations_next++ % EDR_ELEVATED_GENERATIONS_CAP];
  dst->used = 1;
  dst->pid = pid;
  dst->process_start_key = process_start_key;
  dst->process_creation_filetime_100ns = process_creation_filetime_100ns;
  dst->until_ns = until_ns;
  evidence_cache_unlock();
}

static int evidence_generation_is_elevated_locked(const EdrBehaviorRecord *r, int64_t ts) {
  if (!r || !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns || ts <= 0) {
    return 0;
  }
  for (size_t i = 0u; i < EDR_ELEVATED_GENERATIONS_CAP; ++i) {
    ElevatedGenerationSlot *slot = &s_elevated_generations[i];
    if (slot->used && slot->pid == r->pid &&
        slot->process_start_key == r->process_start_key &&
        slot->process_creation_filetime_100ns == r->process_creation_filetime_100ns) {
      if (ts <= slot->until_ns) return 1;
      slot->used = 0;
      return 0;
    }
  }
  return 0;
}

#define EDR_PROCESS_FLOOD_BUCKETS 64u
#define EDR_PROCESS_FLOOD_PENDING_CAP 8u
typedef struct {
  int used;
  int64_t minute;
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  char tenant_id[64];
  char endpoint_id[64];
  uint32_t count;
  uint32_t threshold_per_min;
  uint64_t dropped_in_minute;
  int64_t last_drop_ns;
  char last_event_id[64];
  char process_name[128];
  char process_path[260];
  int alerted;
} ProcessFloodBucket;

static ProcessFloodBucket s_process_flood_buckets[EDR_PROCESS_FLOOD_BUCKETS];
static uint32_t s_process_flood_next;
static EdrTelemetryFloodAlert s_process_flood_pending[EDR_PROCESS_FLOOD_PENDING_CAP];
static uint32_t s_process_flood_pending_head;
static uint32_t s_process_flood_pending_count;
static EdrTelemetryFloodCallback s_process_flood_cb = NULL;
static void *s_process_flood_user = NULL;
static _Atomic uint32_t s_cfg_process_flood_per_min = 2000u;

void edr_local_evidence_cache_set_process_flood_callback(EdrTelemetryFloodCallback cb, void *user) {
  evidence_cache_lock();
  s_process_flood_cb = cb;
  s_process_flood_user = cb ? user : NULL;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_set_process_flood_limit(uint32_t threshold_per_min) {
  if (threshold_per_min > 100000u) threshold_per_min = 100000u;
  atomic_store_explicit(&s_cfg_process_flood_per_min, threshold_per_min, memory_order_release);
}

static _Atomic(EdrConditionalSuppressionMatcherFn) s_conditional_suppression_matcher = NULL;

void edr_local_evidence_cache_set_conditional_suppression_matcher(
    EdrConditionalSuppressionMatcherFn fn) {
  atomic_store_explicit(&s_conditional_suppression_matcher, fn,
                        memory_order_release);
}

static void process_flood_reset_locked(void) {
  memset(s_elevated_generations, 0, sizeof(s_elevated_generations));
  s_elevated_generations_next = 0u;
  memset(s_process_flood_buckets, 0, sizeof(s_process_flood_buckets));
  s_process_flood_next = 0u;
  memset(s_process_flood_pending, 0, sizeof(s_process_flood_pending));
  s_process_flood_pending_head = 0u;
  s_process_flood_pending_count = 0u;
}

static void process_flood_enqueue_locked(const EdrTelemetryFloodAlert *alert) {
  if (!alert || s_process_flood_pending_count >= EDR_PROCESS_FLOOD_PENDING_CAP) return;
  uint32_t slot = (s_process_flood_pending_head + s_process_flood_pending_count) %
      EDR_PROCESS_FLOOD_PENDING_CAP;
  s_process_flood_pending[slot] = *alert;
  s_process_flood_pending_count++;
}

static void process_flood_flush_bucket_summary_locked(ProcessFloodBucket *b) {
  if (!b || !b->used || b->dropped_in_minute <= 1u || !b->last_event_id[0] ||
      !b->pid || !b->process_start_key || !b->process_creation_filetime_100ns ||
      b->last_drop_ns <= 0) {
    return;
  }
  EdrTelemetryFloodAlert summary;
  memset(&summary, 0, sizeof(summary));
  copy_s(summary.tenant_id, sizeof(summary.tenant_id), b->tenant_id);
  copy_s(summary.endpoint_id, sizeof(summary.endpoint_id), b->endpoint_id);
  copy_s(summary.source_event_id, sizeof(summary.source_event_id), b->last_event_id);
  copy_s(summary.process_name, sizeof(summary.process_name), b->process_name);
  copy_s(summary.process_path, sizeof(summary.process_path), b->process_path);
  summary.pid = b->pid;
  summary.process_start_key = b->process_start_key;
  summary.process_creation_filetime_100ns = b->process_creation_filetime_100ns;
  summary.timestamp_ns = b->last_drop_ns;
  summary.threshold_per_min = b->threshold_per_min;
  summary.dropped_count = b->dropped_in_minute;
  process_flood_enqueue_locked(&summary);
  b->dropped_in_minute = 0u;
  b->alerted = 0;
}

static int process_flood_take_locked(EdrTelemetryFloodAlert *out) {
  if (!out || s_process_flood_pending_count == 0u) return 0;
  *out = s_process_flood_pending[s_process_flood_pending_head];
  memset(&s_process_flood_pending[s_process_flood_pending_head], 0,
         sizeof(s_process_flood_pending[s_process_flood_pending_head]));
  s_process_flood_pending_head = (s_process_flood_pending_head + 1u) %
      EDR_PROCESS_FLOOD_PENDING_CAP;
  s_process_flood_pending_count--;
  return 1;
}

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static int64_t s_test_now_unix_ns;
static int64_t s_test_retention_monotonic_ms = -1;
static int64_t s_test_retention_after_commit_ms = -1;
static int64_t s_test_ar_session_active_ms = -1;

void edr_local_evidence_cache_test_set_legacy_context_writes(int enabled) {
  evidence_cache_lock();
  s_test_legacy_context_writes = enabled != 0;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_set_now_unix_ns(int64_t now_ns) {
  evidence_cache_lock();
  s_test_now_unix_ns = now_ns;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_set_retention_monotonic_ms(int64_t now_ms) {
  evidence_cache_lock();
  s_test_retention_monotonic_ms = now_ms;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_set_retention_after_commit_monotonic_ms(int64_t now_ms) {
  evidence_cache_lock();
  s_test_retention_after_commit_ms = now_ms;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_set_ar_session_active_ms(int64_t active_ms) {
  evidence_cache_lock();
  s_test_ar_session_active_ms = active_ms;
  evidence_cache_unlock();
}
#endif

static int64_t now_unix_ns(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_now_unix_ns > 0) return s_test_now_unix_ns;
#endif
  time_t t = time(NULL);
  return (int64_t)t * 1000000000LL;
}

/* Signed query authorization carries millisecond expiry. Cache retention uses
 * a separate wall clock sampled in whole seconds. */
static int64_t alert_window_now_ms(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_now_unix_ns > 0) return s_test_now_unix_ns / 1000000LL;
#endif
  struct timespec wall;
  if (timespec_get(&wall, TIME_UTC) != TIME_UTC) return INT64_MAX;
  return (int64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
}

static int64_t record_time_ns(const EdrBehaviorRecord *r) {
  if (r && r->event_time_ns > 0) {
    return r->event_time_ns;
  }
  return now_unix_ns();
}

static int generation_bound(const EvidenceProcessGeneration *generation) {
  return generation && generation->process_start_key != 0u &&
         generation->creation_filetime_100ns != 0u;
}

static int generation_equal(const EvidenceProcessGeneration *a,
                            const EvidenceProcessGeneration *b) {
  return generation_bound(a) && generation_bound(b) &&
         a->process_start_key == b->process_start_key &&
         a->creation_filetime_100ns == b->creation_filetime_100ns;
}

static int generation_birth_unix_ns(uint64_t creation_filetime_100ns,
                                    uint64_t *out) {
  const uint64_t epoch = UINT64_C(116444736000000000);
  if (!out || creation_filetime_100ns <= epoch ||
      creation_filetime_100ns - epoch > UINT64_MAX / 100u) {
    return 0;
  }
  *out = (creation_filetime_100ns - epoch) * 100u;
  return *out != 0u;
}

static uint8_t record_source_generation_shape(const EdrBehaviorRecord *r) {
  if (r && r->process_start_key != 0u &&
      r->process_creation_filetime_100ns != 0u) {
    return CANDIDATE_SOURCE_GENERATION_BOUND;
  }
  return CANDIDATE_SOURCE_GENERATION_MISSING;
}

static int generation_from_snapshot(uint32_t pid, int64_t event_time_ns,
                                    EvidenceProcessGeneration *out) {
  ProcessTreeEntry entry;
  if (!out || pid == 0u || event_time_ns <= 0 ||
      edr_pt_cache_snapshot_at(pid, (uint64_t)event_time_ns, &entry) != 0 ||
      entry.process_start_key == 0u || entry.creation_filetime_100ns == 0u) {
    return 0;
  }
  out->process_start_key = entry.process_start_key;
  out->creation_filetime_100ns = entry.creation_filetime_100ns;
  out->start_time_ns = entry.start_time_ns;
  return 1;
}

/* A timestamp can select a stale, still-open process-tree generation when an
 * exit notification was lost. A source record without its own generation may
 * use that snapshot only when it independently names the same actor image.
 * This prevents a reused PID's new display fields from being persisted with
 * the old process StartKey/creation FILETIME. */
static int generation_from_matching_record_snapshot(
    const EdrBehaviorRecord *r, EvidenceProcessGeneration *out) {
  ProcessTreeEntry entry;
  const char *record_path;
  if (!r || !out || r->pid == 0u || r->event_time_ns <= 0 ||
      edr_pt_cache_snapshot_at(r->pid, (uint64_t)r->event_time_ns, &entry) != 0 ||
      entry.process_start_key == 0u || entry.creation_filetime_100ns == 0u) {
    return 0;
  }
  record_path = r->image_path_canonical[0] ? r->image_path_canonical : r->exe_path;
  if (record_path[0] && entry.exe_path[0]) {
    if (!same_ci(record_path, entry.exe_path)) return 0;
  }
  if (r->process_name[0] && entry.process_name[0]) {
    if (!same_ci(r->process_name, entry.process_name)) return 0;
  }
  /* Metadata-only observations cannot overwrite image display fields and
   * retain the existing event-time fallback contract. Any independently
   * reported image field, however, must agree with the selected generation. */
  out->process_start_key = entry.process_start_key;
  out->creation_filetime_100ns = entry.creation_filetime_100ns;
  out->start_time_ns = entry.start_time_ns;
  return 1;
}

/* NET_CONNECT/NET_LISTEN bind the actor generation before entering this
 * cache.  If that bind failed, the pipeline deliberately clears the tuple.
 * Treating the cleared tuple as permission to use this cache's historical
 * PID/time fallback would undo that security decision and could attach a
 * stale open interval after PID reuse. */
static int network_actor_generation_unbound(const EdrBehaviorRecord *r) {
  return r &&
         (r->type == EDR_EVENT_NET_CONNECT ||
          r->type == EDR_EVENT_NET_LISTEN) &&
         (r->process_start_key == 0u ||
          r->process_creation_filetime_100ns == 0u);
}

/* Source-record generation wins when present; the historical process-tree
 * snapshot is an event-time fallback, never a current-PID lookup.  A partial
 * source tuple is deliberately not upgraded from another source. */
static int record_process_generation(const EdrBehaviorRecord *r,
                                     EvidenceProcessGeneration *out) {
  if (!r || !out || r->pid == 0u) {
    return 0;
  }
  memset(out, 0, sizeof(*out));
  if (network_actor_generation_unbound(r)) {
    return 0;
  }
  if (r->process_start_key != 0u || r->process_creation_filetime_100ns != 0u) {
    if (r->process_start_key == 0u || r->process_creation_filetime_100ns == 0u) {
      return 0;
    }
    out->process_start_key = r->process_start_key;
    out->creation_filetime_100ns = r->process_creation_filetime_100ns;
    /* Keep an event-time interval only when it independently proves the same
     * source tuple; it is not allowed to replace source generation facts. */
    {
      EvidenceProcessGeneration historical;
      if (generation_from_snapshot(r->pid, r->event_time_ns, &historical) &&
          generation_equal(out, &historical)) {
        out->start_time_ns = historical.start_time_ns;
      }
    }
    return 1;
  }
  /* The 4104 collector could not attest this actor. A still-open PID
   * interval after a missed exit cannot supply the missing generation. */
  if (r->type == EDR_EVENT_SCRIPT_POWERSHELL &&
      !strcmp(r->process_generation_source, "ps4104_unverified")) return 0;
  return generation_from_matching_record_snapshot(r, out);
}

/* Parent ownership is a property of the child lifetime.  Later file/network
 * events can happen after the parent exits and its PID is reused, so their
 * own event timestamps are not allowed to move an already bound edge. */
static int record_parent_context_proven(const EdrBehaviorRecord *r);
static int parent_tuple_conflicted(uint32_t pid, uint64_t key, uint64_t creation) {
  uint64_t birth_ns;
  ProcessTreeEntry retained;
  return pid && key && generation_birth_unix_ns(creation, &birth_ns) &&
      edr_pt_cache_snapshot_generation_at(pid, key, birth_ns, &retained) == 0 &&
      retained.generation_conflict;
}

static int record_parent_snapshot(const EdrBehaviorRecord *r,
                                  ProcessTreeEntry *snapshot) {
  uint64_t child_birth_ns = 0u;
  uint64_t selector_ns;
  if (!edr_behavior_parent_pid_usable(r) || !snapshot ||
      network_actor_generation_unbound(r) ||
      strcmp(r->parent_resolution_source, "parent_generation_conflict") == 0 ||
      strcmp(r->parent_resolution_status, "CONFLICT") == 0) {
    return 0;
  }
  if (!generation_birth_unix_ns(r->process_creation_filetime_100ns, &child_birth_ns))
    return 0;
  selector_ns = child_birth_ns;
  memset(snapshot, 0, sizeof(*snapshot));
  if (record_parent_context_proven(r)) {
    if (parent_tuple_conflicted(r->ppid, r->parent_process_start_key,
                                r->parent_process_creation_filetime_100ns))
      return 0;
    /* An already captured exact edge survives cache eviction. This copies
     * retained facts, not a new alive observation or a PID-only inference. */
    snapshot->pid = r->ppid;
    snapshot->process_start_key = r->parent_process_start_key;
    snapshot->creation_filetime_100ns = r->parent_process_creation_filetime_100ns;
    if (!generation_birth_unix_ns(snapshot->creation_filetime_100ns,
                                  &snapshot->start_time_ns))
      return 0;
    copy_s(snapshot->process_name, sizeof(snapshot->process_name), r->parent_name);
    copy_s(snapshot->exe_path, sizeof(snapshot->exe_path), r->parent_path);
    copy_s(snapshot->cmdline, sizeof(snapshot->cmdline), r->parent_cmdline);
    if (edr_behavior_source_field_truncated(r, "source.parent_path"))
      snapshot->source_truncation_mask |= EDR_PTC_SOURCE_TRUNC_EXE_PATH;
    if (edr_behavior_source_field_truncated(r, "source.parent_cmdline"))
      snapshot->source_truncation_mask |= EDR_PTC_SOURCE_TRUNC_CMDLINE;
    return 1;
  }
  if (selector_ns == 0u ||
      edr_pt_cache_snapshot_parent_at(r->ppid, selector_ns, snapshot) != 0 ||
      snapshot->process_start_key == 0u ||
      snapshot->creation_filetime_100ns == 0u) {
    return 0;
  }
  if (r->process_creation_filetime_100ns != 0u &&
      snapshot->creation_filetime_100ns >
          r->process_creation_filetime_100ns) {
    memset(snapshot, 0, sizeof(*snapshot));
    return 0;
  }
  return 1;
}

static int record_parent_context_proven(const EdrBehaviorRecord *r) {
  return edr_behavior_parent_context_bound(r);
}

static int cached_parent_source_proven(const char *source) {
  return source &&
      (strcmp(source, "verified_child_birth_parent_snapshot") == 0 ||
       strcmp(source, "verified_late_child_birth_parent_snapshot") == 0);
}

static void apply_proven_parent_reference(EdrBehaviorRecord *r,
                                          const EvidenceProcessGeneration *parent) {
  uint64_t birth_ns;
  if (!edr_behavior_parent_pid_usable(r) || !parent ||
      !generation_bound(parent) ||
      parent->creation_filetime_100ns > r->process_creation_filetime_100ns ||
      !generation_birth_unix_ns(parent->creation_filetime_100ns, &birth_ns))
    return;
  r->parent_process_start_key = parent->process_start_key;
  r->parent_process_creation_filetime_100ns = parent->creation_filetime_100ns;
  edr_behavior_format_time_ns((int64_t)birth_ns,
      r->parent_creation_time, sizeof(r->parent_creation_time));
  if (strcmp(r->parent_resolution_source, "live_parent_generation") != 0)
    copy_s(r->parent_resolution_source, sizeof(r->parent_resolution_source),
           "process_tree_cache_verified");
  edr_behavior_bind_parent_context(r);
}

static int record_parent_generation(const EdrBehaviorRecord *r,
                                    EvidenceProcessGeneration *out) {
  ProcessTreeEntry snapshot;
  if (r && strcmp(r->parent_resolution_source, "parent_generation_conflict") == 0)
    return 0;
  if (!out || !record_parent_snapshot(r, &snapshot)) return 0;
  memset(out, 0, sizeof(*out));
  out->process_start_key = snapshot.process_start_key;
  out->creation_filetime_100ns = snapshot.creation_filetime_100ns;
  out->start_time_ns = snapshot.start_time_ns;
  return 1;
}

/* The source label is evidence metadata too: do not turn an event-time
 * process-tree lookup into a claim that the collector supplied a live ETW
 * start key.  A raw tuple without a label remains explicitly identifiable. */
static const char *record_process_generation_source(const EdrBehaviorRecord *r) {
  EvidenceProcessGeneration generation;
  if (!r) return "";
  if (r->process_start_key != 0u && r->process_creation_filetime_100ns != 0u) {
    return r->process_generation_source[0] ? r->process_generation_source : "source_record_tuple";
  }
  return record_process_generation(r, &generation)
             ? "process_tree_snapshot"
             : "";
}

static const char *record_parent_generation_source(const EdrBehaviorRecord *r) {
  ProcessTreeEntry snapshot;
  if (!record_parent_snapshot(r, &snapshot)) return "";
  return r->process_creation_filetime_100ns != 0u
             ? "verified_child_birth_parent_snapshot"
             : "";
}

static int proc_generation_matches_record(const ProcSlot *p,
                                          const EdrBehaviorRecord *r,
                                          const char **diagnostic_reason) {
  EvidenceProcessGeneration generation;
  if (!p || !record_process_generation(r, &generation)) {
    if (diagnostic_reason) *diagnostic_reason = p ? "cache_record_generation_unproven" : "cache_miss";
    return 0;
  }
  if (!generation_bound(&p->generation)) {
    if (diagnostic_reason) *diagnostic_reason = "cache_generation_incomplete";
    return 0;
  }
  if (!generation_equal(&p->generation, &generation)) {
    if (diagnostic_reason) *diagnostic_reason = "cache_generation_mismatch";
    return 0;
  }
  return 1;
}

static int proc_parent_generation_matches_record(const ProcSlot *p,
                                                 const EdrBehaviorRecord *r) {
  /* Once an exact child lifetime owns a parent edge, a later actor event does
   * not need the parent generation to remain in the short-lived process-tree
   * history.  Requiring another snapshot here made a valid edge disappear
   * after the parent exit grace, or change when that PID was reused. */
  /* A PID/image/time cache hit can enrich actor display fields. Copying
   * parent predicates also requires the source child's exact lifetime. */
  return p && edr_behavior_parent_pid_usable(r) && r->process_start_key &&
         r->process_creation_filetime_100ns && p->parent_pid_state == EDR_PARENT_PID_KNOWN &&
         strcmp(r->parent_resolution_source, "parent_generation_conflict") != 0 &&
         proc_generation_matches_record(p, r, NULL) &&
         generation_bound(&p->parent_generation) &&
         cached_parent_source_proven(p->parent_process_generation_source) &&
         !parent_tuple_conflicted(p->ppid, p->parent_generation.process_start_key,
                                  p->parent_generation.creation_filetime_100ns) &&
         p->ppid == r->ppid &&
         (!r->parent_process_start_key ||
          (r->parent_process_start_key == p->parent_generation.process_start_key &&
           r->parent_process_creation_filetime_100ns ==
               p->parent_generation.creation_filetime_100ns));
}

static int same_endpoint(const ProcSlot *p, const EdrBehaviorRecord *r) {
  if (!p || !r) {
    return 0;
  }
  if (p->endpoint_id[0] && r->endpoint_id[0] && strcmp(p->endpoint_id, r->endpoint_id) != 0) {
    return 0;
  }
  return 1;
}

static ProcSlot *find_proc(uint32_t pid, const char *endpoint_id) {
  if (pid == 0u) {
    return NULL;
  }
  for (size_t i = 0; i < EDR_EVIDENCE_PROC_SLOTS; i++) {
    ProcSlot *p = &s_proc[i];
    if (p->pid != pid) {
      continue;
    }
    if (endpoint_id && endpoint_id[0] && p->endpoint_id[0] && strcmp(p->endpoint_id, endpoint_id) != 0) {
      continue;
    }
    return p;
  }
  return NULL;
}

static ProcSlot *alloc_proc(uint32_t pid, const EdrBehaviorRecord *r) {
  ProcSlot *empty = NULL;
  ProcSlot *oldest = &s_proc[0];
  for (size_t i = 0; i < EDR_EVIDENCE_PROC_SLOTS; i++) {
    ProcSlot *p = &s_proc[i];
    if (p->pid == pid && same_endpoint(p, r)) {
      return p;
    }
    if (p->pid == 0u && empty == NULL) {
      empty = p;
    }
    if (p->last_seen_ns < oldest->last_seen_ns) {
      oldest = p;
    }
  }
  ProcSlot *p = empty ? empty : oldest;
  if (!empty && p->pid != 0u) s_status.process_cache_evictions++;
  memset(p, 0, sizeof(*p));
  p->pid = pid;
  return p;
}

static int should_update_process_cache(const EdrBehaviorRecord *r) {
  if (!r || r->pid == 0u || network_actor_generation_unbound(r)) {
    return 0;
  }
  if (r->type == EDR_EVENT_PROCESS_CREATE) {
    return 1;
  }
  /* PPID and parent fields describe another process and cannot establish an
   * actor cache entry on their own.  Require metadata about this PID. */
  return r->process_name[0] || r->exe_path[0] || r->cmdline[0] ||
         r->username[0] || r->user_sid[0] || r->creator_username[0] ||
         r->creator_sid[0] || r->identity_quality[0] || r->domain[0] ||
         r->integrity_level[0] ||
         r->token_elevation != 0u || edr_behavior_image_hash(r)[0] || r->current_directory[0] ||
         r->process_creation_time[0];
}

static void proc_slot_bind_parent_snapshot(ProcSlot *child,
                                           const ProcessTreeEntry *parent,
                                           const char *source) {
  EvidenceProcessGeneration generation;
  int changed;
  if (!child || !parent || parent->process_start_key == 0u ||
      parent->creation_filetime_100ns == 0u) {
    return;
  }
  memset(&generation, 0, sizeof(generation));
  generation.process_start_key = parent->process_start_key;
  generation.creation_filetime_100ns = parent->creation_filetime_100ns;
  generation.start_time_ns = parent->start_time_ns;
  changed = generation_bound(&child->parent_generation) &&
            !generation_equal(&child->parent_generation, &generation);
  if (changed) {
    child->parent_name[0] = '\0';
    child->parent_path[0] = '\0';
    child->parent_cmdline[0] = '\0';
    child->parent_path_truncated_fields[0] = '\0';
    child->parent_cmdline_truncated_fields[0] = '\0';
    child->grandparent_pid = 0u;
    child->grandparent_name[0] = '\0';
    child->grandparent_path[0] = '\0';
    child->grandparent_path_truncated_fields[0] = '\0';
  }
  child->parent_generation = generation;
  copy_s(child->parent_process_generation_source,
         sizeof(child->parent_process_generation_source), source);
  if (parent->process_name[0])
    copy_s(child->parent_name, sizeof(child->parent_name),
           parent->process_name);
  if (parent->exe_path[0]) {
    const int exact = copy_s(child->parent_path, sizeof(child->parent_path),
                             parent->exe_path);
    child->parent_path_truncated_fields[0] = '\0';
    if (!exact || (parent->source_truncation_mask &
                   EDR_PTC_SOURCE_TRUNC_EXE_PATH) != 0u) {
      source_field_list_append(child->parent_path_truncated_fields,
                               sizeof(child->parent_path_truncated_fields),
                               "source.parent_path");
    }
  }
  if (parent->cmdline[0]) {
    const int exact = copy_s(child->parent_cmdline,
                             sizeof(child->parent_cmdline), parent->cmdline);
    child->parent_cmdline_truncated_fields[0] = '\0';
    if (!exact || (parent->source_truncation_mask &
                   EDR_PTC_SOURCE_TRUNC_CMDLINE) != 0u) {
      source_field_list_append(child->parent_cmdline_truncated_fields,
                               sizeof(child->parent_cmdline_truncated_fields),
                               "source.parent_cmdline");
    }
  }
}

/* A real parent ProcessStart can be delivered after its child.  Repair only
 * children for which an event-time snapshot at the immutable child birth now
 * selects this exact parent generation.  Creation ordering prevents a later
 * PID reuse from being rewritten as the historical parent. */
static void repair_child_parent_edges(const EdrBehaviorRecord *parent,
                                      const EvidenceProcessGeneration *generation) {
  if (!parent || !generation_bound(generation) || parent->pid == 0u ||
      parent->type != EDR_EVENT_PROCESS_CREATE ||
      !edr_process_create_is_lifecycle_authoritative(parent)) {
    return;
  }
  for (size_t i = 0u; i < EDR_EVIDENCE_PROC_SLOTS; ++i) {
    ProcSlot *child = &s_proc[i];
    ProcessTreeEntry selected;
    uint64_t child_birth_ns;
    if (child->pid == 0u || child->pid == parent->pid ||
        strcmp(child->parent_process_generation_source, "parent_generation_conflict") == 0 ||
        child->ppid != parent->pid || child->parent_pid_state != EDR_PARENT_PID_KNOWN ||
        !generation_bound(&child->generation) ||
        generation->creation_filetime_100ns >
            child->generation.creation_filetime_100ns ||
        (child->endpoint_id[0] && parent->endpoint_id[0] &&
         strcmp(child->endpoint_id, parent->endpoint_id) != 0) ||
        !generation_birth_unix_ns(
            child->generation.creation_filetime_100ns, &child_birth_ns) ||
        edr_pt_cache_snapshot_parent_at(parent->pid, child_birth_ns, &selected) != 0 ||
        selected.process_start_key != generation->process_start_key ||
        selected.creation_filetime_100ns !=
            generation->creation_filetime_100ns) {
      continue;
    }
    if (generation_bound(&child->parent_generation) &&
        !generation_equal(&child->parent_generation, generation) &&
        generation->creation_filetime_100ns <=
            child->parent_generation.creation_filetime_100ns) {
      continue;
    }
    proc_slot_bind_parent_snapshot(child, &selected,
                                   "verified_late_child_birth_parent_snapshot");
  }
}

/* Linux task birth survives exec; self-image facts belong to the observed exec. */
static int linux_exec_observation(const EdrBehaviorRecord *r) {
  return r->type == EDR_EVENT_PROCESS_CREATE &&
         (!strcmp(r->syscall_sensor, "ebpf") || !strcmp(r->syscall_sensor, "auditd"));
}

static void process_cache_update(const EdrBehaviorRecord *r) {
  if (!should_update_process_cache(r)) {
    return;
  }
  int has_identity = r->username[0] || r->domain[0] || r->user_sid[0] || r->logon_id[0] ||
                     r->creator_username[0] || r->creator_domain[0] || r->creator_sid[0] || r->creator_logon_id[0];
  EvidenceProcessGeneration incoming_generation;
  EvidenceProcessGeneration incoming_parent_generation;
  ProcessTreeEntry incoming_parent_snapshot;
  int incoming_generation_known = record_process_generation(r, &incoming_generation);
  int incoming_parent_generation_known =
      record_parent_snapshot(r, &incoming_parent_snapshot);
  memset(&incoming_parent_generation, 0, sizeof(incoming_parent_generation));
  if (incoming_parent_generation_known) {
    incoming_parent_generation.process_start_key =
        incoming_parent_snapshot.process_start_key;
    incoming_parent_generation.creation_filetime_100ns =
        incoming_parent_snapshot.creation_filetime_100ns;
    incoming_parent_generation.start_time_ns =
        incoming_parent_snapshot.start_time_ns;
  }
  int64_t incoming_time_ns = r->event_time_ns;
  if (strcmp(r->identity_quality, "target_4688") == 0) s_status.identity_target_4688++;
  else if (strcmp(r->identity_quality, "creator_fallback") == 0) s_status.identity_creator_fallback++;
  else if (strcmp(r->identity_quality, "token_sid") == 0) s_status.identity_token_sid++;
  else if (!r->identity_quality[0]) s_status.identity_none++;
  ProcSlot *p = find_proc(r->pid, r->endpoint_id);
  const int command_cache_cold = !p || !generation_bound(&p->generation) ||
      (incoming_generation_known && !generation_equal(&p->generation, &incoming_generation));
  if (!p && has_identity && !incoming_generation_known) {
    /* Do not create a generation-zero identity slot that a later PID reuse can inherit. */
    s_status.generation_unknown_update_rejects++;
    return;
  }
  if (!p) p = alloc_proc(r->pid, r);
  if (!p) return;
  if (generation_bound(&p->generation) && !incoming_generation_known) {
    s_status.generation_unknown_update_rejects++;
    return;
  }
  if (generation_bound(&p->generation) && incoming_generation_known &&
      !generation_equal(&p->generation, &incoming_generation)) {
    /* A source tuple differs.  Only a strictly later event may replace this
     * bounded slot; a delayed A event must never overwrite PID-reused B. */
    if (incoming_time_ns <= 0 || p->last_seen_ns <= 0 ||
        incoming_time_ns <= p->last_seen_ns ||
        (incoming_generation.start_time_ns != 0u && p->generation.start_time_ns != 0u &&
         incoming_generation.start_time_ns < p->generation.start_time_ns)) {
      s_status.generation_mismatch_update_rejects++;
      s_status.late_generation_rejects++;
      return;
    }
    memset(p, 0, sizeof(*p));
    p->pid = r->pid;
    p->generation = incoming_generation;
    s_status.generation_resets++;
  } else if (!generation_bound(&p->generation) && incoming_generation_known) {
    /* An unknown lifetime may contain only provisional display metadata.  A
     * first authoritative tuple starts a clean slot, never upgrades it. */
    int had_provisional_state = p->last_seen_ns != 0 || p->name[0] || p->path[0] ||
                                p->cmdline[0] || p->ppid != 0u || p->username[0] ||
                                p->user_sid[0] || p->creator_username[0] ||
                                p->creator_sid[0] || p->exe_hash[0];
    memset(p, 0, sizeof(*p));
    p->pid = r->pid;
    p->generation = incoming_generation;
    if (had_provisional_state) s_status.generation_resets++;
  } else if (incoming_generation_known) {
    p->generation = incoming_generation;
  }
  /* exec changes the image without changing Linux task birth identity. */
  const int linux_exec = linux_exec_observation(r) &&
      edr_process_create_is_lifecycle_authoritative(r);
  if ((!strcmp(r->syscall_sensor, "ebpf") || !strcmp(r->syscall_sensor, "auditd")) && p->last_seen_ns > 0 &&
      (incoming_time_ns <= 0 || incoming_time_ns < p->last_seen_ns)) return;
  p->pid = r->pid;
  edr_parent_pid_merge(&p->ppid, &p->parent_pid_state, r->ppid, r->parent_pid_state);
  if (p->parent_pid_state == EDR_PARENT_PID_CONFLICT ||
      p->parent_pid_state == EDR_PARENT_PID_INVALID) {
    p->parent_name[0] = p->parent_path[0] = p->parent_cmdline[0] = '\0';
    p->parent_path_truncated_fields[0] = p->parent_cmdline_truncated_fields[0] = '\0';
    p->grandparent_pid = 0u;
    p->grandparent_name[0] = p->grandparent_path[0] = p->grandparent_path_truncated_fields[0] = '\0';
    memset(&p->parent_generation, 0, sizeof(p->parent_generation));
    p->parent_process_generation_source[0] = '\0';
    incoming_parent_generation_known = 0;
  }
  int64_t observed_time_ns = record_time_ns(r);
  if (observed_time_ns > p->last_seen_ns) p->last_seen_ns = observed_time_ns;
  if (strcmp(r->parent_resolution_source, "parent_generation_conflict") == 0) {
    copy_s(p->parent_process_generation_source,
           sizeof(p->parent_process_generation_source), "parent_generation_conflict");
  }
  if (incoming_parent_generation_known &&
      strcmp(p->parent_process_generation_source, "parent_generation_conflict") != 0 &&
      incoming_parent_generation.creation_filetime_100ns <=
          p->generation.creation_filetime_100ns &&
      (!generation_bound(&p->parent_generation) ||
       generation_equal(&p->parent_generation, &incoming_parent_generation) ||
       incoming_parent_generation.creation_filetime_100ns >
           p->parent_generation.creation_filetime_100ns)) {
    proc_slot_bind_parent_snapshot(p, &incoming_parent_snapshot,
                                   record_parent_generation_source(r));
  }
  if (incoming_generation_known) {
    copy_s(p->process_generation_source, sizeof(p->process_generation_source),
           record_process_generation_source(r));
  }
  if (r->endpoint_id[0]) {
    copy_s(p->endpoint_id, sizeof(p->endpoint_id), r->endpoint_id);
  }
  if (r->tenant_id[0]) {
    if (p->tenant_id[0] && strcmp(p->tenant_id, r->tenant_id) != 0) {
      p->cmdline[0] = '\0';
      p->cmdline_truncated_fields[0] = '\0';
    }
    copy_s(p->tenant_id, sizeof(p->tenant_id), r->tenant_id);
  }
  if (linux_exec) {
    p->name[0] = p->path[0] = p->cmdline[0] = p->exe_hash[0] = 0;
    p->path_truncated_fields[0] = p->cmdline_truncated_fields[0] = 0;
  }
  if (r->process_name[0]) {
    copy_s(p->name, sizeof(p->name), r->process_name);
  } else if (r->exe_path[0] && !p->name[0]) {
    copy_s(p->name, sizeof(p->name), base_name(r->exe_path));
  }
  if (r->exe_path[0]) {
    static const char *const path_fields[] = {
        "source.exe_path", "source.image_path_raw",
        "source.image_path_canonical"};
    const int exact = copy_s(p->path, sizeof(p->path), r->exe_path);
    capture_field_provenance(p->path_truncated_fields,
                             sizeof(p->path_truncated_fields), r,
                             path_fields,
                             sizeof(path_fields) / sizeof(path_fields[0]),
                             "source.exe_path", exact);
  }
#if defined(EDR_HAVE_SQLITE)
  /* Hydrate once per cold lifetime, including an empty first command, not on
   * every ordinary event/cache miss. Sparse metadata must not mask SQL facts. */
  if (command_cache_cold && !linux_exec && !p->cmdline[0]) hydrate_process_command(p);
#else
  (void)command_cache_cold;
#endif
  if (r->cmdline[0]) {
    char fields[64];
    command_record_provenance(r, fields);
    if (command_fact_should_replace(p->cmdline, p->cmdline_truncated_fields,
                                    r->cmdline, fields)) {
      const int exact = copy_s(p->cmdline, sizeof(p->cmdline), r->cmdline);
      copy_s(p->cmdline_truncated_fields, sizeof(p->cmdline_truncated_fields), fields);
      if (!exact) source_field_list_append(p->cmdline_truncated_fields,
          sizeof(p->cmdline_truncated_fields), "source.cmdline");
    }
  }
  /* Grandparent display is retained only with the child lifecycle and the
   * exact parent edge selected at that child's birth.  It is never rebuilt
   * from a current numeric PID during later file/network enrichment. */
  if (incoming_generation_known && incoming_parent_generation_known &&
      r->type == EDR_EVENT_PROCESS_CREATE &&
      edr_process_create_is_lifecycle_authoritative(r) &&
      (r->grandparent_pid != 0u || r->grandparent_name[0] ||
       r->grandparent_path[0])) {
    static const char *const grandparent_path_fields[] = {
        "source.grandparent_path"};
    p->grandparent_pid = r->grandparent_pid;
    copy_s(p->grandparent_name, sizeof(p->grandparent_name),
           r->grandparent_name);
    {
      const int exact = copy_s(p->grandparent_path,
                               sizeof(p->grandparent_path),
                               r->grandparent_path);
      capture_field_provenance(
          p->grandparent_path_truncated_fields,
          sizeof(p->grandparent_path_truncated_fields), r,
          grandparent_path_fields, 1u, "source.grandparent_path", exact);
    }
  }
  if (r->username[0] || r->user_sid[0]) {
    int incoming = identity_quality_rank(r->identity_quality);
    int current = identity_quality_rank(p->identity_quality);
    if ((!p->username[0] && !p->user_sid[0]) || incoming > current || incoming == current) {
      if (p->identity_quality[0] && incoming > current) s_status.identity_upgrades++;
      if ((!p->username[0] && !p->user_sid[0]) || incoming > current) copy_s(p->username, sizeof(p->username), r->username);
      if (incoming > current || !p->identity_quality[0]) {
        copy_s(p->domain, sizeof(p->domain), r->domain);
        copy_s(p->user_sid, sizeof(p->user_sid), r->user_sid);
        copy_s(p->logon_id, sizeof(p->logon_id), r->logon_id);
        copy_s(p->identity_source, sizeof(p->identity_source), r->identity_source);
        copy_s(p->identity_quality, sizeof(p->identity_quality), r->identity_quality);
      } else if (incoming == current) {
        if (!p->domain[0]) copy_s(p->domain, sizeof(p->domain), r->domain);
        if (!p->user_sid[0]) copy_s(p->user_sid, sizeof(p->user_sid), r->user_sid);
        if (!p->logon_id[0]) copy_s(p->logon_id, sizeof(p->logon_id), r->logon_id);
      }
    }
  }
  if (r->creator_username[0]) copy_s(p->creator_username, sizeof(p->creator_username), r->creator_username);
  if (r->creator_domain[0]) copy_s(p->creator_domain, sizeof(p->creator_domain), r->creator_domain);
  if (r->creator_sid[0]) copy_s(p->creator_sid, sizeof(p->creator_sid), r->creator_sid);
  if (r->creator_logon_id[0]) copy_s(p->creator_logon_id, sizeof(p->creator_logon_id), r->creator_logon_id);
  if (r->integrity_level[0]) {
    copy_s(p->integrity_level, sizeof(p->integrity_level), r->integrity_level);
  }
  if (r->token_elevation != 0u) {
    p->token_elevation = r->token_elevation;
  }
  const char *image_hash = edr_behavior_image_hash(r);
  if (image_hash[0]) {
    copy_s(p->exe_hash, sizeof(p->exe_hash), image_hash);
  }
  if (r->current_directory[0]) {
    copy_s(p->current_directory, sizeof(p->current_directory), r->current_directory);
  }
  if (r->process_creation_time[0]) {
    copy_s(p->process_creation_time, sizeof(p->process_creation_time), r->process_creation_time);
  }
  repair_child_parent_edges(r, &incoming_generation);
}

#if defined(EDR_HAVE_SQLITE)
static int repair_child_parent_edges_sqlite(const EdrBehaviorRecord *parent,
                                           const EvidenceProcessGeneration *generation);
#endif

void edr_local_evidence_cache_observe_process(const EdrBehaviorRecord *r) {
  if (!r || network_actor_generation_unbound(r)) return;
  evidence_cache_lock();
  s_status.identity_observations_total++;
  process_cache_update(r);
#if defined(EDR_HAVE_SQLITE)
  if (r->type == EDR_EVENT_PROCESS_CREATE &&
      edr_process_create_is_lifecycle_authoritative(r)) {
    EvidenceProcessGeneration generation;
    if (record_process_generation(r,&generation))
      (void)repair_child_parent_edges_sqlite(r,&generation);
  }
#endif
  evidence_cache_unlock();
}

void edr_local_evidence_cache_enrich_behavior(EdrBehaviorRecord *r) {
  if (!r || network_actor_generation_unbound(r)) {
    if (r) edr_validation_trace_event(r, "parent_cache", "cache_actor_unbound");
    return;
  }
  const int use_cached_image = !linux_exec_observation(r);
  const char *cache_reason = "cache_miss";
  evidence_cache_lock();
  if (strcmp(r->parent_resolution_status, "CONFLICT") == 0 ||
      (record_parent_context_proven(r) &&
       parent_tuple_conflicted(r->ppid, r->parent_process_start_key,
                                r->parent_process_creation_filetime_100ns))) {
    edr_behavior_clear_parent_context(r);
    copy_s(r->parent_resolution_source, sizeof(r->parent_resolution_source),
           "parent_generation_conflict");
    copy_s(r->parent_resolution_status, sizeof(r->parent_resolution_status), "NOT_EVALUABLE");
    cache_reason = "cache_parent_generation_conflict";
  }
  if (edr_behavior_parent_pid_usable(r) && !record_parent_context_proven(r) &&
      (r->parent_name[0] || r->parent_path[0] || r->parent_cmdline[0] ||
       r->parent_process_start_key || r->parent_process_creation_filetime_100ns)) {
    edr_behavior_clear_parent_context(r);
    copy_s(r->parent_resolution_source, sizeof(r->parent_resolution_source),
           "parent_generation_unproven");
    copy_s(r->parent_resolution_status, sizeof(r->parent_resolution_status), "NOT_EVALUABLE");
  }
  EvidenceProcessGeneration parent_ref;
  if (record_parent_generation(r, &parent_ref)) {
    apply_proven_parent_reference(r, &parent_ref);
  }
  s_status.identity_enrich_attempts++;
  ProcSlot *p = find_proc(r->pid, r->endpoint_id);
  if (p) {
    s_status.process_cache_hits++;
    int process_safe = proc_generation_matches_record(p, r, &cache_reason);
    if (!process_safe) {
      if (!generation_bound(&p->generation)) s_status.identity_generation_unknown_rejects++;
      else s_status.identity_generation_mismatch_rejects++;
      if (p->username[0] || p->user_sid[0]) {
        s_status.identity_stale_rejects++;
        if (!r->username[0] && !r->user_sid[0]) s_status.identity_cache_misses++;
      }
    } else {
      switch (edr_parent_pid_effective_state(p->ppid, p->parent_pid_state)) {
        case EDR_PARENT_PID_KNOWN: cache_reason = "cache_parent_known"; break;
        case EDR_PARENT_PID_EXPLICIT_ZERO: cache_reason = "cache_parent_explicit_zero"; break;
        case EDR_PARENT_PID_INVALID: cache_reason = "cache_parent_invalid"; break;
        case EDR_PARENT_PID_CONFLICT: cache_reason = "cache_parent_conflict"; break;
        default: cache_reason = "cache_parent_unknown"; break;
      }
      edr_parent_pid_merge(&r->ppid, &r->parent_pid_state, p->ppid, p->parent_pid_state);
      if (r->parent_pid_state == EDR_PARENT_PID_CONFLICT ||
          r->parent_pid_state == EDR_PARENT_PID_INVALID)
        edr_behavior_clear_parent_context(r);
      if (use_cached_image && !r->process_name[0] && p->name[0]) {
        copy_s(r->process_name, sizeof(r->process_name), p->name);
      }
      if (use_cached_image && !r->exe_path[0] && p->path[0]) {
        const int exact = copy_s(r->exe_path, sizeof(r->exe_path), p->path);
        apply_cached_field_provenance(r, p->path_truncated_fields);
        if (!exact) apply_cached_field_provenance(r, "source.exe_path");
      }
      if (use_cached_image && !r->cmdline[0] && p->cmdline[0] && command_quality_known(p)) {
        const int exact = copy_s(r->cmdline, sizeof(r->cmdline), p->cmdline);
        apply_cached_field_provenance(r, p->cmdline_truncated_fields);
        if (!exact) apply_cached_field_provenance(r, "source.cmdline");
      }
      /* Parent display fields are a separate identity.  A self-generation
       * match is not permission to copy a PID-only parent observation. */
      if ((cached_parent_source_proven(p->parent_process_generation_source) &&
           generation_bound(&p->parent_generation) &&
           (parent_tuple_conflicted(p->ppid, p->parent_generation.process_start_key,
                                     p->parent_generation.creation_filetime_100ns) ||
            (record_parent_context_proven(r) &&
             (r->parent_process_start_key != p->parent_generation.process_start_key ||
              r->parent_process_creation_filetime_100ns !=
                  p->parent_generation.creation_filetime_100ns)))) ||
          strcmp(p->parent_process_generation_source, "parent_generation_conflict") == 0) {
        /* Keep the child and numeric PPID. A retained contradictory parent
         * tuple must not re-authorize text after the short PTC is evicted. */
        copy_s(p->parent_process_generation_source,
               sizeof(p->parent_process_generation_source), "parent_generation_conflict");
        edr_behavior_clear_parent_context(r);
        copy_s(r->parent_resolution_source, sizeof(r->parent_resolution_source),
               "parent_generation_conflict");
        copy_s(r->parent_resolution_status, sizeof(r->parent_resolution_status), "NOT_EVALUABLE");
        cache_reason = "cache_parent_generation_conflict";
      }
      if (proc_parent_generation_matches_record(p, r)) {
        apply_proven_parent_reference(r, &p->parent_generation);
        if (!r->parent_name[0] && p->parent_name[0]) {
          copy_s(r->parent_name, sizeof(r->parent_name), p->parent_name);
        }
        if (!r->parent_path[0] && p->parent_path[0]) {
          copy_s(r->parent_path, sizeof(r->parent_path), p->parent_path);
          apply_cached_field_provenance(r,
                                        p->parent_path_truncated_fields);
        }
        if (!r->parent_cmdline[0] && p->parent_cmdline[0]) {
          copy_s(r->parent_cmdline, sizeof(r->parent_cmdline), p->parent_cmdline);
          apply_cached_field_provenance(r,
                                        p->parent_cmdline_truncated_fields);
        }
        if (r->grandparent_pid == 0u) r->grandparent_pid = p->grandparent_pid;
        if (!r->grandparent_name[0] && p->grandparent_name[0])
          copy_s(r->grandparent_name, sizeof(r->grandparent_name),
                 p->grandparent_name);
        if (!r->grandparent_path[0] && p->grandparent_path[0]) {
          copy_s(r->grandparent_path, sizeof(r->grandparent_path),
                 p->grandparent_path);
          apply_cached_field_provenance(
              r, p->grandparent_path_truncated_fields);
        }
      }
      if (!r->username[0] && !r->user_sid[0] && (p->username[0] || p->user_sid[0])) {
        copy_s(r->username, sizeof(r->username), p->username);
        copy_s(r->domain, sizeof(r->domain), p->domain);
        copy_s(r->user_sid, sizeof(r->user_sid), p->user_sid);
        copy_s(r->logon_id, sizeof(r->logon_id), p->logon_id);
        /* Cache describes transport provenance, not evidence quality. */
        copy_s(r->identity_source, sizeof(r->identity_source), "cache");
        copy_s(r->identity_quality, sizeof(r->identity_quality), p->identity_quality);
        s_status.identity_cache_hits++;
      }
      if (!r->creator_username[0]) copy_s(r->creator_username, sizeof(r->creator_username), p->creator_username);
      if (!r->creator_domain[0]) copy_s(r->creator_domain, sizeof(r->creator_domain), p->creator_domain);
      if (!r->creator_sid[0]) copy_s(r->creator_sid, sizeof(r->creator_sid), p->creator_sid);
      if (!r->creator_logon_id[0]) copy_s(r->creator_logon_id, sizeof(r->creator_logon_id), p->creator_logon_id);
      if (!r->integrity_level[0] && p->integrity_level[0]) {
        copy_s(r->integrity_level, sizeof(r->integrity_level), p->integrity_level);
      }
      if (r->token_elevation == 0u && p->token_elevation != 0u) {
        r->token_elevation = p->token_elevation;
      }
      if (use_cached_image && !r->exe_hash[0] && p->exe_hash[0]) {
        copy_s(r->exe_hash, sizeof(r->exe_hash), p->exe_hash);
      }
      if (!r->current_directory[0] && p->current_directory[0]) {
        copy_s(r->current_directory, sizeof(r->current_directory), p->current_directory);
      }
      if (!r->process_creation_time[0] && p->process_creation_time[0]) {
        copy_s(r->process_creation_time, sizeof(r->process_creation_time), p->process_creation_time);
      }
    }
  } else { s_status.process_cache_misses++; s_status.identity_cache_misses++; }
  if ((!r->parent_name[0] || !r->parent_path[0] || !r->parent_cmdline[0]) && edr_behavior_parent_pid_usable(r)) {
    ProcSlot *pp = find_proc(r->ppid, r->endpoint_id);
    EvidenceProcessGeneration parent_generation;
    if (pp && record_parent_generation(r, &parent_generation) &&
        generation_equal(&pp->generation, &parent_generation)) {
      if (pp->name[0]) {
        if (!r->parent_name[0]) copy_s(r->parent_name, sizeof(r->parent_name), pp->name);
      }
      if (pp->path[0]) {
        if (!r->parent_path[0]) {
          copy_s(r->parent_path, sizeof(r->parent_path), pp->path);
          if (pp->path_truncated_fields[0])
            apply_cached_field_provenance(r, "source.parent_path");
        }
      }
      if (pp->cmdline[0] && !r->parent_cmdline[0] && command_quality_known(pp)) {
        copy_s(r->parent_cmdline, sizeof(r->parent_cmdline), pp->cmdline);
        if (pp->cmdline_truncated_fields[0])
          apply_cached_field_provenance(r, "source.parent_cmdline");
      }
    }
  }
  if (!r->process_name[0] && r->exe_path[0]) {
    copy_s(r->process_name, sizeof(r->process_name), base_name(r->exe_path));
  }
  if (record_parent_context_proven(r))
    copy_s(r->parent_resolution_status, sizeof(r->parent_resolution_status),
           r->parent_name[0] && r->parent_path[0] &&
           !edr_behavior_source_field_truncated(r, "source.parent_path")
               ? "RESOLVED" : "NOT_EVALUABLE");
  evidence_cache_unlock();
  /* Only a closed owner result, after unlocking; no PID-only lookup or new
   * authority is introduced by this bounded local diagnostic. */
  edr_validation_trace_event(r, "parent_cache", cache_reason);
}

static int ring_record_to(RingSlot *ring, uint32_t slots, uint32_t *pos,
                          const EdrBehaviorRecord *r) {
  if (!ring || slots == 0u || !pos || !r) {
    return 0;
  }
  RingSlot *s = &ring[(*pos)++ % slots];
  int evicted = s->used ? 1 : 0;
  memset(s, 0, sizeof(*s));
  s->used = 1u;
  /* ring_record immediately follows context_ring_capture under the same
   * cache lock. Neither an event ID nor a PID is inferred from this tag. */
  if (ring == s_context_ring || ring == s_ring) s->capture_seq = s_context_ring_pos;
  s->registry_name_observation = r->registry_name_observation;
  s->event_time_ns = record_time_ns(r);
  s->type = (uint32_t)r->type;
  s->pid = r->pid;
  s->ppid = r->ppid;
  s->parent_pid_state = edr_parent_pid_effective_state(r->ppid, r->parent_pid_state);
  (void)record_process_generation(r, &s->generation);
  (void)record_parent_generation(r, &s->parent_generation);
  s->net_dport = r->net_dport;
  copy_s(s->endpoint_id, sizeof(s->endpoint_id), r->endpoint_id);
  copy_s(s->tenant_id, sizeof(s->tenant_id), r->tenant_id);
  copy_s(s->process_generation_source, sizeof(s->process_generation_source),
         record_process_generation_source(r));
  copy_s(s->parent_process_generation_source,
         sizeof(s->parent_process_generation_source),
         record_parent_generation_source(r));
  copy_s(s->source_completeness, sizeof(s->source_completeness), edr_behavior_event_quality(r));
  copy_s(s->source_truncated_fields, sizeof(s->source_truncated_fields),
         r->source_truncated_fields);
  copy_s(s->process_name, sizeof(s->process_name), r->process_name);
  int path_exact = copy_s(s->file_path, sizeof(s->file_path), r->file_path);
  if (!path_exact && r->type == EDR_EVENT_FILE_WRITE) {
    size_t end = sizeof(s->file_path) - 1u;
    /* The first omitted byte may continue the last copied code point. */
    while (end && ((unsigned char)r->file_path[end] & 0xc0u) == 0x80u) --end;
    s->file_path[end] = '\0';
    mark_cached_file_path_omission(s->source_truncated_fields);
    if (!strcmp(s->source_completeness, "COMPLETE"))
      copy_s(s->source_completeness, sizeof(s->source_completeness), "TRUNCATED");
  }
  copy_s(s->net_dst, sizeof(s->net_dst), r->net_dst);
  return evicted;
}

static int ring_copy_to(RingSlot *ring, uint32_t slots, uint32_t *pos,
                        const RingSlot *src) {
  if (!ring || slots == 0u || !pos || !src || !src->used) {
    return 0;
  }
  RingSlot *dst = &ring[(*pos)++ % slots];
  int evicted = dst->used ? 1 : 0;
  *dst = *src;
  return evicted;
}

static void ring_record(const EdrBehaviorRecord *r) {
  char *source = s_ring_file_source[s_ring_pos % EDR_EVIDENCE_RING_SLOTS];
  if (r->type == EDR_EVENT_FILE_WRITE) copy_s(source, EDR_BR_ID_LEN, r->event_id);
  else source[0] = 0;
  if (ring_record_to(s_ring, EDR_EVIDENCE_RING_SLOTS, &s_ring_pos, r)) {
    s_status.ring_evictions++;
  }
}

static int is_registry_event_type(uint32_t type);

static int registry_transition_type(uint32_t type, const char *op) {
  return (type == EDR_EVENT_REG_SET_VALUE && !strcmp(op, "set_value")) ||
         (type == EDR_EVENT_REG_DELETE_KEY && !strcmp(op, "delete_value"));
}

static int registry_transition_observed(const EdrBehaviorRecord *r) {
  return r->registry_transition.before.status && r->registry_transition.after.status &&
      !strcmp(r->reg_source, "security_4657") && registry_transition_type((uint32_t)r->type, r->reg_op);
}

static LinuxMemoryTransfer linux_memory_transfer(const EdrBehaviorRecord *r) {
  if (r->type != EDR_EVENT_PROCESS_INJECT || r->pid > INT32_MAX ||
      r->syscall_target_pid > INT32_MAX || !edr_behavior_linux_syscall_reportable(r) ||
      (strcmp(r->syscall_name, "process_vm_readv") && strcmp(r->syscall_name, "process_vm_writev")))
    return (LinuxMemoryTransfer){0};
  return (LinuxMemoryTransfer){(uint64_t)r->syscall_result, r->syscall_target_pid,
                              !strcmp(r->syscall_name, "process_vm_writev"),
                              !strcmp(r->syscall_sensor, "ebpf")};
}

static void context_detail_capture(ContextDetailSlot *detail, const EdrBehaviorRecord *r) {
  if (r->type == EDR_EVENT_NET_CONNECT) detail->network.fact_id[0] = 0;
  if (is_registry_event_type((uint32_t)r->type)) {
    RegistryContextSlot *registry = &detail->registry;
    copy_s(registry->reg_key_path, sizeof(registry->reg_key_path), r->reg_key_path);
    copy_s(registry->reg_value_name, sizeof(registry->reg_value_name), r->reg_value_name);
    copy_s(registry->reg_op, sizeof(registry->reg_op), r->reg_op);
    registry->transition = registry_transition_observed(r)
        ? r->registry_transition : (EdrRegistryTransition){0};
  } else if (r->type == EDR_EVENT_PROCESS_INJECT) {
    /* An incomplete observation must also overwrite a previous valid one. */
    detail->transfer = linux_memory_transfer(r);
  }
}

static void context_eviction_capture(ContextEviction *w, const RingSlot *old) {
  w->event_time_ns = old->event_time_ns;
  w->pid = old->pid;
  w->start_key = old->generation.process_start_key;
  w->creation = old->generation.creation_filetime_100ns;
  memcpy(w->endpoint_id, old->endpoint_id, sizeof(w->endpoint_id));
  memcpy(w->tenant_id, old->tenant_id, sizeof(w->tenant_id));
}

#if defined(EDR_HAVE_SQLITE)
static void optional_write_digest_locked(const EdrBehaviorRecord *r, uint8_t *out);
#endif

/* Only an exact immediate retransmission may reuse the most recent optional
 * slot. An older identical projection may hide distinct sources or actions.
 * Return 1 for a retry, 0 for a newly stored detail and -1 on failure. */
static int optional_pre_capture(const EdrBehaviorRecord *r, int runtime_write,
                                int previous_runtime, int64_t ts) {
  if (!s_optional_pre) {
    s_optional_pre = calloc(1u, sizeof(*s_optional_pre));
    if (!s_optional_pre) {
      set_error("optional pre-context allocation failed");
      return -1;
    }
  }
  uint32_t slot = s_optional_pre->pos % EDR_PRE_CONTEXT_LIMIT;
#if defined(EDR_HAVE_SQLITE)
  if (runtime_write && r->type == EDR_EVENT_FILE_WRITE && r->event_id[0] &&
      memchr(r->event_id, 0, sizeof(r->event_id)) &&
      r->event_time_ns > 0 && r->tenant_id[0] && r->endpoint_id[0] && r->pid &&
      r->process_start_key && r->process_creation_filetime_100ns &&
      r->process_generation_source[0] && r->file_actor_generation_validated == 1 &&
      r->process_name[0] && r->exe_path[0] && r->cmdline[0] &&
      r->file_key && !r->file_old_path[0] && !r->file_target_has_motw &&
      !r->operation_evidence[0] && !r->script_snippet[0] && !r->powershell_script_block[0] &&
      !r->net_dst[0] && !r->net_dport && !r->dns_query[0] && !r->reg_key_path[0] &&
      !r->reg_op[0] && !r->scheduled_task_path[0] &&
      !r->source_truncated_fields[0] && !strcmp(r->source_completeness, "COMPLETE")) {
    uint8_t digest[EDR_SHA256_DIGEST_LEN];
    optional_write_digest_locked(r, digest);
    s_optional_pre->last_runtime_valid = 1;
    uint32_t prior = (slot + EDR_PRE_CONTEXT_LIMIT - 1u) % EDR_PRE_CONTEXT_LIMIT;
    const ContextDetailSlot *last = &s_optional_pre->details[prior];
    const RingSlot *position = &s_optional_pre->records[prior];
    if (previous_runtime && position->event_time_ns == ts &&
        !strcmp(last->runtime.source, r->event_id) && !strcmp(last->runtime.op, r->file_op) &&
        !memcmp(last->runtime.digest, digest, sizeof(digest))) {
      EvidenceProcessGeneration parent = {0};
      (void)record_parent_generation(r, &parent);
      if (!memcmp(&position->parent_generation, &parent, sizeof(parent)) &&
          !strcmp(position->parent_process_generation_source, record_parent_generation_source(r))) return 1;
    }
    ContextDetailSlot *detail = &s_optional_pre->details[slot];
    memcpy(detail->runtime.digest, digest, sizeof(digest));
    copy_s(detail->runtime.source, sizeof(detail->runtime.source), r->event_id);
    copy_s(detail->runtime.op, sizeof(detail->runtime.op), r->file_op);
  }
#endif
  if (s_optional_pre->records[slot].used)
    context_eviction_capture(&s_optional_pre->last_eviction, &s_optional_pre->records[slot]);
  context_detail_capture(&s_optional_pre->details[slot], r);
  if (ring_record_to(s_optional_pre->records, EDR_PRE_CONTEXT_LIMIT, &s_optional_pre->pos, r))
    s_status.hot_ring_evictions++;
  s_optional_pre->records[slot].runtime_write = runtime_write != 0;
  return 0;
}

/* Always consider the original ring first, including when a late alert
 * refers to a past generation. Only the unused projection slots are extra. */
static uint32_t pre_context_slots(void) {
  return EDR_EVIDENCE_CONTEXT_RING_SLOTS + (s_optional_pre ? EDR_PRE_CONTEXT_LIMIT : 0u);
}

static const RingSlot *pre_context_at(uint32_t i, const ContextDetailSlot **detail) {
  if (i < EDR_EVIDENCE_CONTEXT_RING_SLOTS) {
    uint32_t slot = (s_context_ring_pos - 1u - i) % EDR_EVIDENCE_CONTEXT_RING_SLOTS;
    if (detail) *detail = &s_context_details[slot];
    return &s_context_ring[slot];
  }
  uint32_t slot = (s_optional_pre->pos - 1u - (i - EDR_EVIDENCE_CONTEXT_RING_SLOTS)) % EDR_PRE_CONTEXT_LIMIT;
  if (detail) *detail = &s_optional_pre->details[slot];
  return &s_optional_pre->records[slot];
}

static void context_ring_capture(const EdrBehaviorRecord *r) {
  uint32_t slot = s_context_ring_pos % EDR_EVIDENCE_CONTEXT_RING_SLOTS;
  const RingSlot *old = &s_context_ring[slot];
  if (old->used) {
    ContextEviction *w = &s_context_evictions[s_context_ring_pos % EDR_EVIDENCE_EVICTION_SLOTS];
    context_eviction_capture(w, old);
  }
  context_detail_capture(&s_context_details[slot], r);
  if (r->type == EDR_EVENT_FILE_WRITE)
    copy_s(s_context_details[slot].runtime.source, EDR_BR_ID_LEN, r->event_id);
  if (ring_record_to(s_context_ring, EDR_EVIDENCE_CONTEXT_RING_SLOTS, &s_context_ring_pos, r)) {
    s_status.hot_ring_evictions++;
  }
}

static const char *engine_from_context(const char *ctx) {
  const char *p = ctx ? strstr(ctx, "\"engine\":\"") : NULL;
  static char e[32];
  e[0] = '\0';
  if (!p) {
    return "";
  }
  p += 10;
  size_t n = 0;
  while (p[n] && p[n] != '"' && n + 1u < sizeof(e)) {
    e[n] = p[n];
    n++;
  }
  e[n] = '\0';
  return e;
}

static int is_file_event_type(uint32_t type) {
  return type == (uint32_t)EDR_EVENT_FILE_READ ||
         type == (uint32_t)EDR_EVENT_FILE_CREATE ||
         type == (uint32_t)EDR_EVENT_FILE_WRITE ||
         type == (uint32_t)EDR_EVENT_FILE_DELETE ||
         type == (uint32_t)EDR_EVENT_FILE_RENAME ||
         type == (uint32_t)EDR_EVENT_FILE_PERMISSION_CHANGE;
}

static int is_registry_event_type(uint32_t type) {
  return type == (uint32_t)EDR_EVENT_REG_CREATE_KEY ||
         type == (uint32_t)EDR_EVENT_REG_SET_VALUE ||
         type == (uint32_t)EDR_EVENT_REG_DELETE_KEY;
}

static int is_network_event_type(uint32_t type) {
  return type == (uint32_t)EDR_EVENT_NET_CONNECT ||
         type == (uint32_t)EDR_EVENT_NET_LISTEN ||
         type == (uint32_t)EDR_EVENT_NET_DNS_QUERY ||
         type == (uint32_t)EDR_EVENT_NET_TLS_HANDSHAKE;
}

static uint64_t metric_slot_value(const MetricSlot *m, size_t index) {
  switch (index) {
  case 0: return m->file_drops;
  case 1: return m->registry_drops;
  case 2: return m->network_drops;
  case 3: return m->other_drops;
  default: return m->reasons[index - METRIC_ORDINARY_BASE];
  }
}

static int metric_slot_pending(const MetricSlot *m) {
  if (m->minute_unix == 0) return 0;
  for (size_t i = 0; i < METRIC_COUNT; ++i)
    if (metric_slot_value(m, i) != m->committed[i]) return 1;
  return 0;
}

#if defined(EDR_HAVE_SQLITE)
static int sqlite_flush_metrics(int final_attempt);
#endif

static MetricSlot *metric_slot_for(const EdrBehaviorRecord *r, int64_t event_time_ns) {
  int64_t minute = (event_time_ns / 1000000000LL) / 60LL;
  int64_t cutoff = (now_unix_ns() / 1000000000LL -
                    (int64_t)s_status.retention_hours * 3600LL) / 60LL;
  if (minute < cutoff) return NULL;
  const char *endpoint_id = (r && r->endpoint_id[0]) ? r->endpoint_id : "";
  MetricSlot *empty = NULL;
  MetricSlot *clean = NULL;
  MetricSlot *oldest = &s_metrics[0];
  for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; i++) {
    MetricSlot *m = &s_metrics[i];
    if (m->minute_unix == minute &&
        ((!m->endpoint_id[0] && !endpoint_id[0]) ||
         strcmp(m->endpoint_id, endpoint_id) == 0)) {
      return m;
    }
    if (m->minute_unix == 0 && !empty) {
      empty = m;
    }
    if (m->minute_unix < oldest->minute_unix) {
      oldest = m;
    }
    if (m->minute_unix != 0 && !metric_slot_pending(m) &&
        (!clean || m->minute_unix < clean->minute_unix)) {
      clean = m;
    }
  }
  /* Reuse committed slots before flushing. Otherwise a series of distinct
   * late minutes can make the newest dirty slot the next oldest victim and
   * force a database transaction for every event. */
  MetricSlot *m = empty ? empty : (clean ? clean : oldest);
#if defined(EDR_HAVE_SQLITE)
  if (!empty && metric_slot_pending(m) && (sqlite_flush_metrics(0) != 0 || metric_slot_pending(m))) {
    /* Existing slots can keep accumulating. Do not erase their pending counts
     * merely to accept another key while storage is unavailable. */
    s_status.metric_unrecorded++;
    return NULL;
  }
#endif
  if (!empty && m->minute_unix != 0) {
    s_status.metric_slot_evictions++;
  }
  memset(m, 0, sizeof(*m));
  m->minute_unix = minute;
  copy_s(m->endpoint_id, sizeof(m->endpoint_id), endpoint_id);
  return m;
}

static void record_metric_drop(const EdrBehaviorRecord *r, int64_t event_time_ns,
                               EdrEvidenceOrdinaryReason reason) {
  MetricSlot *m = metric_slot_for(r, event_time_ns);
  if (m) m->reasons[reason]++;
  s_status.ordinary_reasons[reason]++;
  edr_validation_trace_event(r, "local_retention", metric_names[METRIC_ORDINARY_BASE + reason]);
  uint32_t type = r ? (uint32_t)r->type : 0u;
  if (is_file_event_type(type)) {
    if (m) m->file_drops++;
    s_status.metric_file_drops++;
  } else if (is_registry_event_type(type)) {
    if (m) m->registry_drops++;
    s_status.metric_registry_drops++;
  } else if (is_network_event_type(type)) {
    if (m) m->network_drops++;
    s_status.metric_network_drops++;
  } else {
    if (m) m->other_drops++;
    s_status.metric_other_drops++;
  }
}

#if defined(EDR_HAVE_SQLITE)
static int coverage_gaps_record_locked(
    const char *source, const char *reason, const char *tenant_id,
    const char *endpoint_id, uint32_t pid, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, int64_t first_ns, int64_t last_ns,
    uint64_t count, int count_exact, const char *policy_version);
static void record_first_db_wal_refusal(int candidate);
#endif

static void record_persistence_failure(const EdrBehaviorRecord *r, int64_t ts,
                                        int candidate, EdrEvidenceFailureReason reason) {
  /* Slot replacement may flush metrics and run physical preflight. Capture
   * the failed operation's cause before that independent diagnostic write. */
  EdrEvidenceCapacityCause cause = s_capacity_cause;
  int sqlite_rc = s_capacity_sqlite_rc;
#if defined(EDR_HAVE_SQLITE)
  if (reason == EDR_EVIDENCE_FAILURE_CAPACITY &&
      cause == EDR_EVIDENCE_CAPACITY_DB_WAL_LIMIT && !s_status.first_db_wal_refusal.owner) {
    record_first_db_wal_refusal(candidate);
  }
#endif
  MetricSlot *m = metric_slot_for(r, ts);
  size_t index = (candidate ? METRIC_CANDIDATE_BASE : METRIC_CONTEXT_BASE) + (size_t)reason;
  if (m) m->reasons[index - METRIC_ORDINARY_BASE]++;
  edr_validation_trace_event(r, "local_retention", metric_names[index]);
  if (candidate) s_status.candidate_failure_reasons[reason]++;
  else s_status.context_failure_reasons[reason]++;
  if (reason == EDR_EVIDENCE_FAILURE_CAPACITY) {
    size_t detail = (candidate ? METRIC_CANDIDATE_CAPACITY_BASE : METRIC_CONTEXT_CAPACITY_BASE) + cause;
    if (m) m->reasons[detail - METRIC_ORDINARY_BASE]++;
    if (candidate) s_status.candidate_capacity_causes[cause]++;
    else s_status.context_capacity_causes[cause]++;
    s_status.capacity_last_cause = (uint32_t)cause;
    s_status.capacity_last_sqlite_rc = (uint32_t)sqlite_rc;
    s_status.capacity_last_owner = candidate ? 1u : 2u;
  }
#if defined(EDR_HAVE_SQLITE)
  if ((reason == EDR_EVIDENCE_FAILURE_CAPACITY || reason == EDR_EVIDENCE_FAILURE_WRITE_BUDGET) &&
      r && r->tenant_id[0] && r->endpoint_id[0] && ts > 0) {
    (void)coverage_gaps_record_locked(
        "cache_capacity",
        reason == EDR_EVIDENCE_FAILURE_CAPACITY ? "disk_pressure_evicted" : "policy_write_budget",
        r->tenant_id, r->endpoint_id, r->pid, r->process_start_key,
        r->process_creation_filetime_100ns, ts, ts, 1u, 1, "");
  }
#endif
}

static uint32_t metric_slots_used(void) {
  uint32_t n = 0;
  for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; i++) {
    if (s_metrics[i].minute_unix != 0) {
      n++;
    }
  }
  return n;
}

static void candidate_signal_for(const EdrBehaviorRecord *r, char *out, size_t cap);
static void candidate_semantic_signal_for(const EdrBehaviorRecord *r, char *out,
                                          size_t cap);
static uint32_t env_u32_clamped(const char *name, uint32_t fallback, uint32_t min_v,
                                uint32_t max_v);

static uint32_t candidate_dedupe_window_s(void) {
  return env_u32_clamped("EDR_EVIDENCE_CACHE_CANDIDATE_DEDUP_WINDOW_S",
                         60u, 1u, 600u);
}

#define EDR_EVIDENCE_CANDIDATE_ENRICHMENT_SKEW_NS 2000000000LL

static void candidate_digest_text(EdrSha256Ctx *ctx, const char *value) {
  uint32_t length = value ? (uint32_t)strlen(value) : 0u;
  uint8_t length_le[4];
  length_le[0] = (uint8_t)(length & 0xffu);
  length_le[1] = (uint8_t)((length >> 8u) & 0xffu);
  length_le[2] = (uint8_t)((length >> 16u) & 0xffu);
  length_le[3] = (uint8_t)((length >> 24u) & 0xffu);
  edr_sha256_update(ctx, length_le, sizeof(length_le));
  if (length) edr_sha256_update(ctx, (const uint8_t *)value, length);
}

static void candidate_digest_u64(EdrSha256Ctx *ctx, uint64_t value) {
  uint8_t bytes[8];
  for (size_t i = 0u; i < sizeof(bytes); ++i) {
    bytes[i] = (uint8_t)(value >> (i * 8u));
  }
  edr_sha256_update(ctx, bytes, sizeof(bytes));
}

static void candidate_digest_transfer(EdrSha256Ctx *ctx, const EdrBehaviorRecord *r) {
  LinuxMemoryTransfer transfer = linux_memory_transfer(r);
  if (!transfer.bytes) return;
  candidate_digest_text(ctx, r->syscall_name);
  candidate_digest_text(ctx, r->syscall_sensor);
  candidate_digest_u64(ctx, transfer.target_pid);
  candidate_digest_u64(ctx, transfer.bytes);
}

static int recent_commit_bypass(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_commit_failures > 0u || s_test_live_size_query_failures > 0u ||
      s_test_capacity_rollback_failures > 0u ||
      s_test_manifest_allocation_failures > 0u ||
      s_test_registry_transition_allocation_failure) {
    return 1;
  }
#endif
  return 0;
}

static void recent_commit_clear_all(void) {
  memset(s_recent_commits, 0, sizeof(s_recent_commits));
  s_recent_commits_pos = 0u;
  s_recent_commits_data_version = 0;
}

static int sqlite_read_data_version(sqlite3_int64 *out) {
  if (!s_db || !out) return -1;
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.data_version, "PRAGMA data_version;");
  if (!st) return -1;
  int rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) {
    *out = sqlite3_column_int64(st, 0);
    cache_stmt_release(st);
    return 0;
  }
  cache_stmt_release(st);
  return -1;
}

static void candidate_sha256_hex_or_empty(const char *s, char out[65]) {
  const uint8_t *p = (const uint8_t *)(s ? s : "");
  size_t n = s ? strlen(s) : 0u;
  (void)edr_sha256_hex(p, n, out);
}

static void candidate_record_digest_locked(const EdrBehaviorRecord *r, int64_t ts,
                                         char out[65]) {
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  EvidenceProcessGeneration generation = {0};
  ProcessTreeEntry parent_snapshot = {0};
  int generation_known = 0, parent_known = 0;
  const char *gen_source = "", *parent_gen_source = "";
  if (!out) return;
  out[0] = '\0';
  if (!r) return;
  generation_known = record_process_generation(r, &generation);
  gen_source = generation_known ? record_process_generation_source(r) : "";
  parent_known = record_parent_snapshot(r, &parent_snapshot);
  parent_gen_source = parent_known ? record_parent_generation_source(r) : "";
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, "edr-recent-commit-v1");
  candidate_digest_text(&ctx, r->event_id);
  candidate_digest_text(&ctx, r->tenant_id);
  candidate_digest_text(&ctx, r->endpoint_id);
  candidate_digest_u64(&ctx, (uint64_t)r->type);
  candidate_digest_u64(&ctx, (uint64_t)r->priority);
  candidate_digest_u64(&ctx, (uint64_t)r->pid);
  candidate_digest_u64(&ctx, (uint64_t)r->ppid);
  candidate_digest_u64(&ctx, (uint64_t)r->parent_pid_state);
  candidate_digest_u64(&ctx, (uint64_t)edr_parent_pid_effective_state(r->ppid, r->parent_pid_state));
  candidate_digest_u64(&ctx, (uint64_t)r->event_time_ns);
  candidate_digest_u64(&ctx, (uint64_t)ts);
  candidate_digest_u64(&ctx, r->process_start_key);
  candidate_digest_u64(&ctx, r->process_creation_filetime_100ns);
  candidate_digest_text(&ctx, r->process_generation_source);
  candidate_digest_u64(&ctx, (uint64_t)r->is_security_4688);
  candidate_digest_u64(&ctx, (uint64_t)r->is_linux_inotify_object);
  candidate_digest_text(&ctx, r->syscall_sensor);
  candidate_digest_transfer(&ctx, r);
  candidate_digest_u64(&ctx, (uint64_t)generation_known);
  candidate_digest_u64(&ctx, generation.process_start_key);
  candidate_digest_u64(&ctx, generation.creation_filetime_100ns);
  candidate_digest_text(&ctx, gen_source);
  candidate_digest_u64(&ctx, r->parent_process_start_key);
  candidate_digest_u64(&ctx, r->parent_process_creation_filetime_100ns);
  candidate_digest_text(&ctx, r->parent_resolution_source);
  candidate_digest_text(&ctx, r->parent_resolution_status);
  candidate_digest_text(&ctx, r->parent_name);
  candidate_digest_text(&ctx, r->parent_path);
  candidate_digest_text(&ctx, r->parent_cmdline);
  candidate_digest_u64(&ctx, (uint64_t)r->parent_context_binding.child_pid);
  candidate_digest_u64(&ctx, (uint64_t)r->parent_context_binding.parent_pid);
  candidate_digest_u64(&ctx, r->parent_context_binding.child_start_key);
  candidate_digest_u64(&ctx, r->parent_context_binding.child_creation_filetime_100ns);
  candidate_digest_u64(&ctx, r->parent_context_binding.parent_start_key);
  candidate_digest_u64(&ctx, r->parent_context_binding.parent_creation_filetime_100ns);
  candidate_digest_u64(&ctx, (uint64_t)parent_tuple_conflicted(
      r->ppid, r->parent_process_start_key, r->parent_process_creation_filetime_100ns));
  candidate_digest_u64(&ctx, (uint64_t)parent_known);
  candidate_digest_u64(&ctx, (uint64_t)parent_snapshot.pid);
  candidate_digest_u64(&ctx, parent_snapshot.process_start_key);
  candidate_digest_u64(&ctx, parent_snapshot.creation_filetime_100ns);
  candidate_digest_text(&ctx, parent_gen_source);
  candidate_digest_text(&ctx, parent_snapshot.process_name);
  candidate_digest_text(&ctx, parent_snapshot.exe_path);
  candidate_digest_text(&ctx, parent_snapshot.cmdline);
  candidate_digest_u64(&ctx, (uint64_t)parent_snapshot.source_truncation_mask);
  candidate_digest_text(&ctx, r->process_name);
  candidate_digest_text(&ctx, r->exe_path);
  candidate_digest_text(&ctx, r->cmdline);
  candidate_digest_text(&ctx, r->image_path_raw);
  candidate_digest_text(&ctx, r->image_path_canonical);
  candidate_digest_text(&ctx, r->file_op);
  candidate_digest_text(&ctx, r->file_path);
  candidate_digest_text(&ctx, r->file_old_path);
  candidate_digest_u64(&ctx, r->file_key);
  candidate_digest_u64(&ctx, (uint64_t)r->file_target_has_motw);
  candidate_digest_text(&ctx, r->dns_query);
  candidate_digest_text(&ctx, r->net_src);
  candidate_digest_text(&ctx, r->net_dst);
  candidate_digest_u64(&ctx, (uint64_t)r->net_sport);
  candidate_digest_u64(&ctx, (uint64_t)r->net_dport);
  candidate_digest_text(&ctx, r->net_proto);
  candidate_digest_text(&ctx, r->network_aux_path);
  candidate_digest_text(&ctx, r->reg_key_path);
  candidate_digest_text(&ctx, r->reg_value_name);
  candidate_digest_text(&ctx, r->reg_value_data);
  candidate_digest_text(&ctx, r->reg_old_value_data);
  candidate_digest_text(&ctx, r->reg_op);
  candidate_digest_text(&ctx, r->reg_source);
  candidate_digest_text(&ctx, r->reg_attribution);
  candidate_digest_text(&ctx, r->reg_detail_status);
  candidate_digest_u64(&ctx, (uint64_t)r->registry_name_observation);
  candidate_digest_text(&ctx, r->detection_context);
  candidate_digest_text(&ctx, r->source_completeness);
  candidate_digest_text(&ctx, r->source_truncated_fields);
  candidate_digest_text(&ctx, r->collector_evidence_gate);
  candidate_digest_text(&ctx, r->collector_evidence_reason);
  candidate_digest_text(&ctx, r->exe_hash);
  candidate_digest_text(&ctx, r->process_path_hash);
  candidate_digest_text(&ctx, r->username);
  candidate_digest_text(&ctx, r->user_sid);
  candidate_digest_text(&ctx, r->domain);
  candidate_digest_text(&ctx, r->logon_id);
  candidate_digest_text(&ctx, r->creator_username);
  candidate_digest_text(&ctx, r->creator_domain);
  candidate_digest_text(&ctx, r->creator_sid);
  candidate_digest_text(&ctx, r->creator_logon_id);
  candidate_digest_text(&ctx, r->identity_source);
  candidate_digest_text(&ctx, r->identity_quality);
  candidate_digest_text(&ctx, r->operation_evidence);
  candidate_digest_text(&ctx, r->script_snippet);
  candidate_digest_text(&ctx, r->powershell_script_block);
  candidate_digest_text(&ctx, r->wmi_filter);
  candidate_digest_text(&ctx, r->scheduled_task_path);
  if (registry_transition_observed(r)) {
    candidate_digest_u64(&ctx, 1u);
    candidate_digest_u64(&ctx, r->registry_transition.record_id);
    candidate_digest_u64(&ctx, r->registry_transition.before.source_text_bytes);
    candidate_digest_u64(&ctx, r->registry_transition.before.captured_text_bytes);
    candidate_digest_u64(&ctx, r->registry_transition.before.type_index);
    candidate_digest_u64(&ctx, r->registry_transition.before.status);
    candidate_digest_u64(&ctx, r->registry_transition.after.source_text_bytes);
    candidate_digest_u64(&ctx, r->registry_transition.after.captured_text_bytes);
    candidate_digest_u64(&ctx, r->registry_transition.after.type_index);
    candidate_digest_u64(&ctx, r->registry_transition.after.status);
    candidate_digest_u64(&ctx, r->registry_transition.comparison);
    candidate_digest_u64(&ctx, r->registry_transition.default_name_observed);
    candidate_digest_u64(&ctx, r->registry_transition.content_identity_observed);
    candidate_digest_u64(&ctx, r->registry_transition.content_actor_pid);
  } else {
    candidate_digest_u64(&ctx, 0u);
  }
  candidate_digest_u64(&ctx, (uint64_t)s_status.selected_retention_hours);
  candidate_digest_u64(&ctx, (uint64_t)evidence_context_window_s());
  edr_sha256_final(&ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = '\0';
}

static const RecentCommitSlot *recent_commit_lookup_locked(const char *candidate_id) {
  if (!s_db || !candidate_id || !candidate_id[0] || recent_commit_bypass()) {
    return NULL;
  }
  const RecentCommitSlot *found = NULL;
  for (size_t i = 0u; i < sizeof(s_recent_commits) / sizeof(s_recent_commits[0]); ++i) {
    if (s_recent_commits[i].valid &&
        strcmp(s_recent_commits[i].candidate_id, candidate_id) == 0) {
      found = &s_recent_commits[i];
      break;
    }
  }
  if (!found) return NULL;
  sqlite3_int64 dv = 0;
  if (sqlite_read_data_version(&dv) != 0 || dv != s_recent_commits_data_version) {
    recent_commit_clear_all();
    return NULL;
  }
  return found;
}

static void recent_commit_record_locked(const char *candidate_id,
                                      const char *record_sha256,
                                      int alert_parent_frozen,
                                      const char *subject_cmd_sha256,
                                      const char *parent_cmd_sha256) {
  if (!s_db || !candidate_id || !candidate_id[0] || !record_sha256 || !record_sha256[0]) {
    return;
  }
  sqlite3_int64 dv = 0;
  if (sqlite_read_data_version(&dv) != 0) return;
  if (s_recent_commits_data_version == 0 || dv != s_recent_commits_data_version) {
    recent_commit_clear_all();
    s_recent_commits_data_version = dv;
  }
  RecentCommitSlot *slot = NULL;
  for (size_t i = 0u; i < sizeof(s_recent_commits) / sizeof(s_recent_commits[0]); ++i) {
    if (s_recent_commits[i].valid &&
        strcmp(s_recent_commits[i].candidate_id, candidate_id) == 0) {
      slot = &s_recent_commits[i];
      break;
    }
  }
  if (!slot) {
    slot = &s_recent_commits[s_recent_commits_pos];
    s_recent_commits_pos =
        (s_recent_commits_pos + 1u) %
        (uint32_t)(sizeof(s_recent_commits) / sizeof(s_recent_commits[0]));
  }
  memset(slot, 0, sizeof(*slot));
  slot->valid = 1u;
  slot->alert_parent_frozen = alert_parent_frozen ? 1u : 0u;
  copy_s(slot->candidate_id, sizeof(slot->candidate_id), candidate_id);
  copy_s(slot->record_sha256, sizeof(slot->record_sha256), record_sha256);
  if (subject_cmd_sha256 && subject_cmd_sha256[0]) {
    copy_s(slot->subject_cmd_sha256, sizeof(slot->subject_cmd_sha256), subject_cmd_sha256);
  }
  if (parent_cmd_sha256 && parent_cmd_sha256[0]) {
    copy_s(slot->parent_cmd_sha256, sizeof(slot->parent_cmd_sha256), parent_cmd_sha256);
  }
}

/* A source event id is sufficient when carried through enrichment.  Without
 * it, fallback reuse is strictly local, PID-scoped, and generation-checked. */
static int candidate_identity_bound(const EdrBehaviorRecord *r) {
  return r && r->pid != 0u;
}

/* Return whether the generated key represents an unresolved lifetime. */
static int candidate_id_for(const EdrBehaviorRecord *r, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return 0;
  }
  char signal[65];
  EvidenceProcessGeneration generation;
  candidate_signal_for(r, signal, sizeof(signal));
  const char *endpoint = (r && r->endpoint_id[0]) ? r->endpoint_id : "unknown";
  if (r && r->event_id[0]) {
    snprintf(out, cap, "p0-%s-e-%s", endpoint, signal[0] ? signal : "invalid");
  } else if (record_process_generation(r, &generation)) {
    snprintf(out, cap, "p0-%s-g-%016llx-%016llx-%s", endpoint,
             (unsigned long long)generation.process_start_key,
             (unsigned long long)generation.creation_filetime_100ns,
             signal[0] ? signal : "invalid");
  } else {
    /* Unknown lifetimes must not durably collide.  A later known tuple can
     * reuse this id only through the short, in-memory skew bridge below. */
    snprintf(out, cap, "p0-%s-u-%lld-%s", endpoint, (long long)record_time_ns(r),
             signal[0] ? signal : "invalid");
    return 1;
  }
  return 0;
}

static uint32_t env_u32_clamped(const char *name, uint32_t fallback, uint32_t min_v,
                                uint32_t max_v) {
  const char *e = getenv(name);
  uint32_t v = fallback;
  if (e && e[0]) {
    char *end = NULL;
    unsigned long n = strtoul(e, &end, 10);
    if (end != e) {
      v = (n > 0xffffffffUL) ? 0xffffffffu : (uint32_t)n;
    }
  }
  if (v < min_v) {
    v = min_v;
  }
  if (v > max_v) {
    v = max_v;
  }
  return v;
}

static int extract_json_string_field(const char *s, const char *key, char *out, size_t cap) {
  if (!s || !key || !out || cap == 0u) {
    return 0;
  }
  out[0] = '\0';
  const char *p = strstr(s, key);
  if (!p) {
    return 0;
  }
  p += strlen(key);
  size_t n = 0;
  while (p[n] && p[n] != '"' && n + 1u < cap) {
    out[n] = p[n];
    n++;
  }
  out[n] = '\0';
  return n > 0u;
}

static void candidate_signal_begin(EdrSha256Ctx *ctx, const char *endpoint, const char *tenant,
                                   const char *event_id) {
  edr_sha256_init(ctx);
  candidate_digest_text(ctx, "edr-local-evidence-candidate-v3");
  candidate_digest_text(ctx, endpoint);
  candidate_digest_text(ctx, tenant);
  if (event_id[0]) {
    candidate_digest_text(ctx, "source-event");
    candidate_digest_text(ctx, event_id);
  }
}

static void candidate_signal_end(EdrSha256Ctx *ctx, char out[65]) {
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  edr_sha256_final(ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = 0;
}

static void candidate_signal_for(const EdrBehaviorRecord *r, char *out, size_t cap) {
  EdrSha256Ctx ctx;
  const char *canonical_image;
  const char *path_hash;
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!r || cap < 65u) {
    return;
  }
  canonical_image = r->image_path_canonical[0] ? r->image_path_canonical : r->exe_path;
  path_hash = r->process_path_hash[0] ? r->process_path_hash : r->exe_hash;
  /* A source event id is the preferred stable identity.  Its surrounding
   * enrichment (timestamps, revisions, source labels and completeness) must
   * not manufacture another P0 candidate for the same source event. */
  candidate_signal_begin(&ctx, r->endpoint_id, r->tenant_id, r->event_id);
  if (r->event_id[0]) goto finish;
  /* A source without an event id may only reuse within a proven process
   * lifetime.  Retain the immutable atomic behavior semantics so two distinct
   * commands, file, network, or registry events in that lifetime remain
   * distinct candidates. */
  candidate_digest_text(&ctx, "atomic-semantic-source");
#define CANDIDATE_TEXT(field) candidate_digest_text(&ctx, r->field)
#define CANDIDATE_U64(field) candidate_digest_u64(&ctx, (uint64_t)r->field)
  CANDIDATE_U64(pid); CANDIDATE_U64(ppid); CANDIDATE_U64(type);
  CANDIDATE_TEXT(process_name);
  candidate_digest_text(&ctx, canonical_image); candidate_digest_text(&ctx, path_hash);
  CANDIDATE_TEXT(exe_hash); CANDIDATE_TEXT(image_path_raw); CANDIDATE_TEXT(cmdline);
  CANDIDATE_TEXT(file_op); CANDIDATE_TEXT(file_path); CANDIDATE_U64(file_key);
  CANDIDATE_U64(file_target_has_motw); CANDIDATE_TEXT(dns_query);
  CANDIDATE_TEXT(net_src); CANDIDATE_TEXT(net_dst); CANDIDATE_U64(net_sport);
  CANDIDATE_U64(net_dport); CANDIDATE_TEXT(net_proto); CANDIDATE_TEXT(network_aux_path);
  CANDIDATE_TEXT(reg_key_path); CANDIDATE_TEXT(reg_value_name); CANDIDATE_TEXT(reg_value_data);
  CANDIDATE_TEXT(reg_old_value_data); CANDIDATE_TEXT(reg_op); CANDIDATE_TEXT(reg_source);
  CANDIDATE_TEXT(reg_attribution); CANDIDATE_TEXT(reg_detail_status);
  CANDIDATE_TEXT(script_snippet); CANDIDATE_TEXT(powershell_script_block);
  CANDIDATE_TEXT(wmi_filter); CANDIDATE_TEXT(scheduled_task_path);
  candidate_digest_transfer(&ctx, r);
#undef CANDIDATE_TEXT
#undef CANDIDATE_U64
finish:
  candidate_signal_end(&ctx,out);
}

/* Stable behavior identity used only to join a generation-bearing source to
 * its generation-missing enrichment copy.  Mutable enrichment (hashes,
 * resolution provenance, completeness and evidence revision) is excluded;
 * event-specific file/network/registry facts remain included so two real
 * actions by one process cannot collapse into one candidate. */
static void candidate_semantic_signal_for(const EdrBehaviorRecord *r, char *out,
                                          size_t cap) {
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  const char *canonical_image;
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!r || cap < 65u) return;
  canonical_image = r->image_path_canonical[0] ? r->image_path_canonical : r->exe_path;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, "edr-local-evidence-enrichment-bridge-v1");
  candidate_digest_text(&ctx, r->tenant_id);
  candidate_digest_u64(&ctx, (uint64_t)r->type);
  candidate_digest_u64(&ctx, (uint64_t)r->ppid);
  candidate_digest_text(&ctx, r->process_name);
  candidate_digest_text(&ctx, canonical_image);
  candidate_digest_text(&ctx, r->cmdline);
  candidate_digest_text(&ctx, r->file_op);
  candidate_digest_text(&ctx, r->file_path);
  candidate_digest_u64(&ctx, r->file_key);
  candidate_digest_u64(&ctx, r->file_target_has_motw);
  candidate_digest_text(&ctx, r->dns_query);
  candidate_digest_text(&ctx, r->net_src);
  candidate_digest_text(&ctx, r->net_dst);
  candidate_digest_u64(&ctx, r->net_sport);
  candidate_digest_u64(&ctx, r->net_dport);
  candidate_digest_text(&ctx, r->net_proto);
  candidate_digest_text(&ctx, r->network_aux_path);
  candidate_digest_text(&ctx, r->reg_key_path);
  candidate_digest_text(&ctx, r->reg_value_name);
  candidate_digest_text(&ctx, r->reg_value_data);
  candidate_digest_text(&ctx, r->reg_old_value_data);
  candidate_digest_text(&ctx, r->reg_op);
  /* Provider provenance is expected to differ between copies of the same
   * atomic event (for example sec vs kproc); it is evidence metadata, not
   * behavior identity. */
  candidate_digest_text(&ctx, r->reg_attribution);
  candidate_digest_text(&ctx, r->reg_detail_status);
  candidate_digest_transfer(&ctx, r);
  edr_sha256_final(&ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = '\0';
}

static int ordinary_aggregate_kind(const EdrBehaviorRecord *r, uint32_t *kind_out) {
  if (!r || !kind_out) {
    return 0;
  }
  switch (r->type) {
  case EDR_EVENT_FILE_READ:
  case EDR_EVENT_FILE_CREATE:
  case EDR_EVENT_FILE_WRITE:
  case EDR_EVENT_FILE_DELETE:
  case EDR_EVENT_FILE_RENAME:
  case EDR_EVENT_FILE_PERMISSION_CHANGE:
    *kind_out = 1u;
    return 1;
  case EDR_EVENT_REG_CREATE_KEY:
  case EDR_EVENT_REG_SET_VALUE:
  case EDR_EVENT_REG_DELETE_KEY:
    *kind_out = 2u;
    return 1;
  case EDR_EVENT_NET_CONNECT:
  case EDR_EVENT_NET_LISTEN:
  case EDR_EVENT_NET_DNS_QUERY:
    *kind_out = 3u;
    return 1;
  default:
    return 0;
  }
}

static void normalize_prefix_copy(char *out, size_t cap, const char *s) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!s || !s[0]) {
    return;
  }
  size_t n = 0u;
  for (; s[n] && n + 1u < cap; n++) {
    unsigned char c = (unsigned char)s[n];
    out[n] = (char)tolower(c);
  }
  out[n] = '\0';
}

static void path_parent_prefix(char *out, size_t cap, const char *path) {
  if (!out || cap == 0u) {
    return;
  }
  char tmp[320];
  normalize_prefix_copy(tmp, sizeof(tmp), path);
  char *last = NULL;
  for (char *p = tmp; *p; p++) {
    if (*p == '/' || *p == '\\') {
      last = p;
    }
  }
  if (last && (size_t)(last - tmp) + 1u < sizeof(tmp)) {
    last[1] = '\0';
  }
  copy_s(out, cap, tmp);
}

static int ordinary_aggregate_prefix(const EdrBehaviorRecord *r, uint32_t kind,
                                     char *out, size_t cap) {
  if (!out || cap == 0u) {
    return 0;
  }
  out[0] = '\0';
  if (!r) {
    return 0;
  }
  if (kind == 1u) {
    path_parent_prefix(out, cap, edr_behavior_event_path(r));
  } else if (kind == 2u) {
    normalize_prefix_copy(out, cap, r->reg_key_path);
  } else if (kind == 3u) {
    char tmp[220];
    char port[16];
    size_t net_len = strlen(r->net_dst);
    size_t dns_len = strlen(r->dns_query);
    int port_len = snprintf(port, sizeof(port), "%u", r->net_dport);
    if (port_len < 0 || (size_t)port_len >= sizeof(port) ||
        net_len > sizeof(tmp) - 1u ||
        (size_t)port_len > sizeof(tmp) - net_len - 1u ||
        dns_len > sizeof(tmp) - net_len - 1u - (size_t)port_len - 1u) {
      s_status.bounded_string_truncations++;
      return 0;
    }
    memcpy(tmp, r->net_dst, net_len);
    tmp[net_len] = ':';
    memcpy(tmp + net_len + 1u, port, (size_t)port_len);
    tmp[net_len + 1u + (size_t)port_len] = ':';
    memcpy(tmp + net_len + 2u + (size_t)port_len, r->dns_query, dns_len);
    tmp[net_len + 2u + (size_t)port_len + dns_len] = '\0';
    normalize_prefix_copy(out, cap, tmp);
  }
  if (!out[0]) {
    int n = snprintf(out, cap, "kind=%u;type=%u", kind, (uint32_t)r->type);
    if (n < 0 || (size_t)n >= cap) {
      s_status.bounded_string_truncations++;
      out[0] = '\0';
      return 0;
    }
  }
  return 1;
}

/* This is bounded sampling of repeated ordinary behavior, not source-event
 * deduplication. Different source IDs can describe the same action/object, but
 * PID reuse, distinct operations and changes to captured object facts must
 * retain separate representatives. The human-readable summary prefix is not
 * an identity: it may be shortened, and a directory contains many objects. */
static int ordinary_aggregate_digest(const EdrBehaviorRecord *r, uint32_t kind,
                                     int64_t minute, char out[65]) {
  EvidenceProcessGeneration generation;
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  if (!r || r->event_time_ns <= 0 ||
      !record_process_generation(r, &generation) ||
      r->source_truncated_fields[0] ||
      strcmp(r->source_completeness, "TRUNCATED") == 0 ||
      strcmp(r->source_completeness, "NOT_EVALUABLE") == 0) {
    return 0;
  }
  if ((kind == 1u && (!r->file_path[0] ||
                      (r->type == EDR_EVENT_FILE_RENAME && !r->file_old_path[0]))) ||
      (kind == 2u && !r->reg_key_path[0]) ||
      (kind == 3u && r->type == EDR_EVENT_NET_DNS_QUERY && !r->dns_query[0]) ||
      (kind == 3u && r->type != EDR_EVENT_NET_DNS_QUERY &&
       (!r->net_proto[0] ||
        ((!r->net_dst[0] || !r->net_dport) &&
         (r->type != EDR_EVENT_NET_LISTEN || !r->net_src[0] || !r->net_sport))))) {
    return 0;
  }
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, "edr-ordinary-behavior-v1");
  candidate_digest_text(&ctx, r->tenant_id);
  candidate_digest_text(&ctx, r->endpoint_id);
  candidate_digest_u64(&ctx, r->pid);
  candidate_digest_u64(&ctx, generation.process_start_key);
  candidate_digest_u64(&ctx, generation.creation_filetime_100ns);
  candidate_digest_u64(&ctx, (uint64_t)minute);
  candidate_digest_u64(&ctx, (uint64_t)r->type);
  candidate_digest_text(&ctx, r->source_completeness);
  if (kind == 1u) {
    candidate_digest_text(&ctx, r->file_op);
    candidate_digest_text(&ctx, r->file_path);
    candidate_digest_text(&ctx, r->file_old_path);
    candidate_digest_u64(&ctx, r->file_key);
    candidate_digest_u64(&ctx, r->file_target_has_motw);
  } else if (kind == 2u) {
    /* Local representatives cannot merge observed default and unavailable
     * names. This does not change upload admission or shared wire fields. */
    if (r->type == EDR_EVENT_REG_SET_VALUE)
      candidate_digest_u64(&ctx, r->registry_name_observation <= EDR_REG_NAME_LOSS
          ? r->registry_name_observation : EDR_REG_NAME_UNKNOWN);
    candidate_digest_text(&ctx, r->reg_op);
    candidate_digest_text(&ctx, r->reg_key_path);
    candidate_digest_text(&ctx, r->reg_value_name);
    candidate_digest_text(&ctx, r->reg_value_data);
    candidate_digest_text(&ctx, r->reg_old_value_data);
    candidate_digest_text(&ctx, r->reg_attribution);
    candidate_digest_text(&ctx, r->reg_detail_status);
  } else {
    candidate_digest_text(&ctx, r->net_src);
    candidate_digest_text(&ctx, r->net_dst);
    candidate_digest_u64(&ctx, r->net_sport);
    candidate_digest_u64(&ctx, r->net_dport);
    candidate_digest_text(&ctx, r->net_proto);
    candidate_digest_text(&ctx, r->dns_query);
    candidate_digest_text(&ctx, r->network_aux_path);
  }
  edr_sha256_final(&ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = '\0';
  return 1;
}

static int ordinary_aggregate_should_coalesce(const EdrBehaviorRecord *r, int64_t ts, int *extra) {
  uint32_t kind = 0u;
  if (!ordinary_aggregate_kind(r, &kind)) {
    return 0;
  }
  char semantic_digest[65];
  int64_t minute = (ts / 1000000000LL) / 60LL;
  if (!ordinary_aggregate_digest(r, kind, minute, semantic_digest)) {
    return 0;
  }
  size_t replace_i = 0u;
  size_t empty_i = EDR_EVIDENCE_AGG_SLOTS;
  int64_t oldest = INT64_MAX;
  for (size_t i = 0; i < EDR_EVIDENCE_AGG_SLOTS; i++) {
    OrdinaryAggregateSlot *s = &s_ordinary_agg[i];
    if (!s->used) {
      if (empty_i == EDR_EVIDENCE_AGG_SLOTS) empty_i = i;
      continue;
    }
    if (s->minute_unix < oldest) {
      oldest = s->minute_unix;
      replace_i = i;
    }
    if (strcmp(s->semantic_digest, semantic_digest) == 0) {
      s->count++;
      if (ts > s->last_seen_ns) {
        s->last_seen_ns = ts;
      }
      if (s->process_name[0] == '\0' && r->process_name[0]) {
        copy_s(s->process_name, sizeof(s->process_name), r->process_name);
      }
      if (s->suppression_reason[0] == '\0' && r->detection_context[0]) {
        extract_json_string_field(r->detection_context, "\"reason\":\"", s->suppression_reason,
                                  sizeof(s->suppression_reason));
      }
      /* The original representative is always retained in the primary
       * ring. Keep its accounting intact across a filter toggle. */
      if (!s_cache_policy.ordinary_dedup) {
        *extra = 1;
        return 0;
      }
      s_status.ordinary_coalesced++;
      if (kind == 1u) {
        s_status.file_coalesced++;
      } else if (kind == 2u) {
        s_status.registry_coalesced++;
      } else if (kind == 3u) {
        s_status.network_coalesced++;
      }
      return 1;
    }
  }
  if (empty_i != EDR_EVIDENCE_AGG_SLOTS) replace_i = empty_i;
  OrdinaryAggregateSlot *slot = &s_ordinary_agg[replace_i];
  if (slot->used) {
    s_status.aggregate_slot_evictions++;
  }
  memset(slot, 0, sizeof(*slot));
  slot->used = 1u;
  slot->minute_unix = minute;
  slot->pid = r ? r->pid : 0u;
  slot->kind = kind;
  slot->count = 1u;
  slot->first_seen_ns = ts;
  slot->last_seen_ns = ts;
  slot->event_type = r ? (uint32_t)r->type : 0u;
  copy_s(slot->endpoint_id, sizeof(slot->endpoint_id), r ? r->endpoint_id : "");
  copy_s(slot->tenant_id, sizeof(slot->tenant_id), r ? r->tenant_id : "");
  copy_s(slot->process_name, sizeof(slot->process_name), r ? r->process_name : "");
  (void)ordinary_aggregate_prefix(r, kind, slot->prefix, sizeof(slot->prefix));
  copy_s(slot->semantic_digest, sizeof(slot->semantic_digest), semantic_digest);
  if (r && r->detection_context[0]) {
    extract_json_string_field(r->detection_context, "\"reason\":\"", slot->suppression_reason,
                              sizeof(slot->suppression_reason));
  }
  return 0;
}

static int evidence_cache_pressure_active(void) {
  return edr_resource_preprocess_throttle_active() ? 1 : 0;
}

static unsigned summary_flush_min_count(void) {
  const char *v = getenv("EDR_SUMMARY_MIN_COUNT");
  if (v && v[0]) {
    long n = strtol(v, NULL, 10);
    if (n >= 1 && n <= 100000) {
      return (unsigned)n;
    }
  }
  return 5u;
}

static void summary_escape_text(char *out, size_t cap, char *text) {
  size_t len = strlen(text);
  /* The aggregate's byte-bounded preview may end inside a UTF-8 scalar. */
  for (unsigned trim = 0; trim < 4u; ++trim) {
    if (edr_utf8_text_valid(text, len)) {
      text[len] = '\0';
      json_escape(out, cap, text);
      return;
    }
    --len;
  }
  text[0] = '\0';
  json_escape(out, cap, text);
}

#if defined(EDR_HAVE_SQLITE)
static void ordinary_history_maybe_flush_tx_locked(void);
#endif

void edr_local_evidence_cache_flush_summaries(int64_t now_ns,
                                              void (*emit)(const EdrBehaviorRecord *)) {
  int64_t cur_minute = (now_ns / 1000000000LL) / 60LL;
  unsigned threshold = summary_flush_min_count();
  for (size_t i = 0; i < EDR_EVIDENCE_AGG_SLOTS; i++) {
    evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
    if (i == 0u) ordinary_history_maybe_flush_tx_locked();
#endif
    OrdinaryAggregateSlot *s = &s_ordinary_agg[i];
    if (!s->used) {
      evidence_cache_unlock();
      continue;
    }
    /* 仅 flush 已关闭的窗口（早于当前分钟），避免截断仍在累积的聚合。 */
    if (s->minute_unix >= cur_minute) {
      evidence_cache_unlock();
      continue;
    }
    if (s->count < (uint64_t)threshold) {
      /* 计数不足以成一条摘要：直接释放槽位，明细此前已被 coalesce 丢弃。 */
      memset(s, 0, sizeof(*s));
      evidence_cache_unlock();
      continue;
    }
    /* Production retains local coalescing counters but has no consumer for
     * these summaries. Drain closed slots without creating network frames. */
    if (!emit) {
      memset(s, 0, sizeof(*s));
      evidence_cache_unlock();
      continue;
    }
    OrdinaryAggregateSlot summary = *s;
    s_status.summaries_emitted++;
    memset(s, 0, sizeof(*s));
    evidence_cache_unlock();

    /* json_escape emits the surrounding quotes. Its largest output is two
     * bytes per input byte plus the quotes and terminator. */
    char prefix_esc[2u * sizeof(summary.prefix) + 1u];
    char reason_esc[2u * sizeof(summary.suppression_reason) + 1u];
    char proc_esc[2u * sizeof(summary.process_name) + 1u];
    summary_escape_text(prefix_esc, sizeof(prefix_esc), summary.prefix);
    summary_escape_text(reason_esc, sizeof(reason_esc), summary.suppression_reason);
    summary_escape_text(proc_esc, sizeof(proc_esc), summary.process_name);

    EdrBehaviorRecord rec = {0};
    rec.type = EDR_EVENT_BEHAVIOR_SUMMARY;
    rec.priority = 2u; /* 低优先级，不进告警链路 */
    rec.pid = summary.pid;
    rec.event_time_ns = summary.last_seen_ns > 0 ? summary.last_seen_ns : now_ns;
    memcpy(rec.endpoint_id, summary.endpoint_id, sizeof(summary.endpoint_id));
    memcpy(rec.tenant_id, summary.tenant_id, sizeof(summary.tenant_id));
    memcpy(rec.process_name, summary.process_name, sizeof(summary.process_name));
    snprintf(rec.cmdline, sizeof(rec.cmdline),
             "behavior_summary kind=%u count=%llu key=%s", (unsigned)summary.kind,
             (unsigned long long)summary.count, summary.prefix);
    snprintf(rec.detection_context, sizeof(rec.detection_context),
             "{\"type\":\"behavior_summary\",\"kind\":%u,\"event_type\":%u,\"pid\":%u,"
             "\"count\":%llu,\"first_seen_ns\":%lld,\"last_seen_ns\":%lld,"
             "\"process_name\":%s,\"aggregate_key\":%s,\"suppression_reason\":%s}",
             (unsigned)summary.kind, (unsigned)summary.event_type, (unsigned)summary.pid,
             (unsigned long long)summary.count, (long long)summary.first_seen_ns,
             (long long)summary.last_seen_ns, proc_esc, prefix_esc, reason_esc);
    /* The caller may encode/enqueue or otherwise re-enter cache APIs. The
     * aggregate slot was copied and released above, so no module lock spans
     * this external callback. */
    emit(&rec);
  }
}

/* Only already-committed candidates may satisfy a reuse.  A failed write must
 * not populate this in-memory index, otherwise the next copy of the alert
 * could be hidden for the whole dedupe window. */
/* Returns 1 for a match, 0 for an unrelated slot, and -1 for a comparable
 * slot rejected by one or more guards. `reject_reasons` is a bitset and may
 * contain multiple failures from the same comparison. */
static int candidate_dedupe_slot_evaluate(
    const CandidateDedupeSlot *slot, const EdrBehaviorRecord *r, int64_t ts,
    const EvidenceProcessGeneration *generation, int generation_known,
    uint8_t source_generation_shape,
    const char *signal, const char *semantic_signal, uint32_t *reject_reasons) {
  const char *expected_source_signal = NULL;
  uint32_t reasons = 0u;
  if (reject_reasons) {
    *reject_reasons = 0u;
  }
  if (!slot || !slot->used || !r || slot->pid != r->pid ||
      slot->type != (uint32_t)r->type ||
      strncmp(slot->endpoint_id, r->endpoint_id, sizeof(slot->endpoint_id)) != 0) {
    return 0;
  }
  /* A source replay may enrich fields, but it may never rewrite a source id
   * onto another known process lifetime. */
  if (generation_known && slot->generation_known &&
      !generation_equal(&slot->generation, generation)) {
    reasons |= CANDIDATE_DEDUPE_REJECT_GENERATION_CONFLICT;
  }
  if (r->event_id[0] && slot->source_event_id[0] &&
      strncmp(slot->source_event_id, r->event_id,
              sizeof(slot->source_event_id)) == 0) {
    expected_source_signal = slot->signal;
  } else if (r->event_id[0] && slot->bridged_source_event_id[0] &&
             strncmp(slot->bridged_source_event_id, r->event_id,
                     sizeof(slot->bridged_source_event_id)) == 0) {
    expected_source_signal = slot->bridged_signal;
  }
  if (expected_source_signal) {
    if (!signal || !signal[0] ||
        strncmp(expected_source_signal, signal, sizeof(slot->signal)) != 0) {
      reasons |= CANDIDATE_DEDUPE_REJECT_SEMANTIC_MISMATCH;
    }
    if (reject_reasons) *reject_reasons = reasons;
    return reasons ? -1 : 1;
  }
  if (!r->event_id[0] && !slot->source_event_id[0] &&
      generation_known && slot->generation_known) {
    if (!signal || !signal[0] ||
        strncmp(slot->signal, signal, sizeof(slot->signal)) != 0) {
      reasons |= CANDIDATE_DEDUPE_REJECT_SEMANTIC_MISMATCH;
    }
    if (reject_reasons) *reject_reasons = reasons;
    return reasons ? -1 : 1;
  }
  /* Distinct source events bridge only the observed provider-enrichment
   * shape: exactly one source record carries the raw generation tuple, the
   * atomic semantics are identical, and delivery skew is tightly bounded.
   * Snapshot resolution may prove PID lifetime equality, but must not rewrite
   * this source-shape fact. */
  if (slot->source_generation_shapes ==
          (CANDIDATE_SOURCE_GENERATION_MISSING |
           CANDIDATE_SOURCE_GENERATION_BOUND) ||
      (slot->source_generation_shapes &
       (source_generation_shape == CANDIDATE_SOURCE_GENERATION_BOUND
            ? CANDIDATE_SOURCE_GENERATION_MISSING
            : CANDIDATE_SOURCE_GENERATION_BOUND)) == 0u) {
    reasons |= CANDIDATE_DEDUPE_REJECT_SOURCE_SHAPE;
  }
  if (!semantic_signal || !semantic_signal[0] ||
      strncmp(slot->semantic_signal, semantic_signal,
              sizeof(slot->semantic_signal)) != 0) {
    reasons |= CANDIDATE_DEDUPE_REJECT_SEMANTIC_MISMATCH;
  }
  if (llabs(ts - slot->last_ns) > EDR_EVIDENCE_CANDIDATE_ENRICHMENT_SKEW_NS) {
    reasons |= CANDIDATE_DEDUPE_REJECT_SKEW;
  }
  if (reject_reasons) *reject_reasons = reasons;
  return reasons ? -1 : 1;
}

static void candidate_dedupe_observe_reject_reasons(uint32_t reasons) {
  if (reasons & CANDIDATE_DEDUPE_REJECT_GENERATION_CONFLICT) {
    s_status.candidate_dedup_generation_conflict_rejects++;
  }
  if (reasons & CANDIDATE_DEDUPE_REJECT_SOURCE_SHAPE) {
    s_status.candidate_dedup_source_shape_rejects++;
  }
  if (reasons & CANDIDATE_DEDUPE_REJECT_SEMANTIC_MISMATCH) {
    s_status.candidate_dedup_semantic_mismatch_rejects++;
  }
  if (reasons & CANDIDATE_DEDUPE_REJECT_SKEW) {
    s_status.candidate_dedup_skew_rejects++;
  }
}

enum {
  CANDIDATE_ALIAS_NONE,
  CANDIDATE_ALIAS_PROVIDER,
  CANDIDATE_ALIAS_ANONYMOUS_TO_BOUND,
  CANDIDATE_ALIAS_BOUND_TO_ANONYMOUS,
  CANDIDATE_ALIAS_REPLAY_OF_REVERSE
};

enum {
  CANDIDATE_ANONYMOUS_NONE,
  CANDIDATE_ANONYMOUS_FRESH,
  CANDIDATE_ANONYMOUS_REVERSE_BOUND
};

static int candidate_dedupe_reuse(const EdrBehaviorRecord *r, int64_t ts,
                                  char *candidate_id, size_t candidate_id_cap,
                                  int unresolved) {
  EvidenceProcessGeneration generation;
  int generation_known;
  uint8_t source_generation_shape;
  if (!candidate_identity_bound(r)) {
    return CANDIDATE_ALIAS_NONE;
  }
  uint32_t win_s = candidate_dedupe_window_s();
  if (win_s == 0u) {
    return CANDIDATE_ALIAS_NONE;
  }
  char signal[65];
  char semantic_signal[65];
  generation_known = record_process_generation(r, &generation);
  source_generation_shape = record_source_generation_shape(r);
  candidate_signal_for(r, signal, sizeof(signal));
  candidate_semantic_signal_for(r, semantic_signal, sizeof(semantic_signal));
  int64_t cutoff = ts - (int64_t)win_s * 1000000000LL;
  int anonymous = !r->event_id[0];
  for (size_t i = 0; i < EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS; i++) {
    CandidateDedupeSlot *s = &s_candidate_dedupe[i];
    int reverse = anonymous && generation_known && !s->source_event_id[0] && !s->generation_known;
    if ((unresolved || reverse) && s->anonymous_history != CANDIDATE_ANONYMOUS_FRESH) continue;
    uint32_t reject_reasons = 0u;
    int evaluation = s->last_ns >= cutoff
                         ? candidate_dedupe_slot_evaluate(
                               s, r, ts, &generation, generation_known,
                               source_generation_shape, signal, semantic_signal,
                               &reject_reasons)
                         : 0;
    if (evaluation > 0) {
      /* Resolve only. The writer publishes aliases, generation and counters
       * after commit; a refused write must not influence the next owner. */
      if (candidate_id && candidate_id_cap > 0u && s->candidate_id[0]) {
        copy_s(candidate_id, candidate_id_cap, s->candidate_id);
      }
      if (unresolved) return CANDIDATE_ALIAS_ANONYMOUS_TO_BOUND;
      if (reverse) return CANDIDATE_ALIAS_BOUND_TO_ANONYMOUS;
      /* A committed reverse bridge keeps its original owner key. A later
       * same-generation refresh still has to verify the retained owner. */
      if (anonymous && generation_known && s->anonymous_history == CANDIDATE_ANONYMOUS_REVERSE_BOUND)
        return CANDIDATE_ALIAS_REPLAY_OF_REVERSE;
      return CANDIDATE_ALIAS_PROVIDER;
    }
    if (evaluation < 0) {
      candidate_dedupe_observe_reject_reasons(reject_reasons);
    }
  }
  return CANDIDATE_ALIAS_NONE;
}

static void candidate_dedupe_admit(const EdrBehaviorRecord *r, int64_t ts,
                                   const char *candidate_id, int exact_unbound,
                                   int newly_admitted, uint8_t anonymous_history) {
  EvidenceProcessGeneration generation;
  int generation_known;
  uint8_t source_generation_shape;
  if (!candidate_identity_bound(r) || candidate_dedupe_window_s() == 0u) {
    return;
  }
  char signal[65];
  char semantic_signal[65];
  generation_known = record_process_generation(r, &generation);
  source_generation_shape = record_source_generation_shape(r);
  candidate_signal_for(r, signal, sizeof(signal));
  candidate_semantic_signal_for(r, semantic_signal, sizeof(semantic_signal));
  size_t replace_i = 0u;
  int64_t oldest = INT64_MAX;
  for (size_t i = 0; i < EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS; i++) {
    CandidateDedupeSlot *s = &s_candidate_dedupe[i];
    /* A durable exact-source owner must not steal another candidate's
     * in-memory aliases. Distinct stored owners retain distinct slots. */
    int same_owner = s->used && strcmp(s->candidate_id, candidate_id) == 0;
    if (same_owner && (exact_unbound || candidate_dedupe_slot_evaluate(
            s, r, ts, &generation, generation_known, source_generation_shape,
            signal, semantic_signal, NULL) > 0)) {
      s->last_ns = ts;
      if (exact_unbound && (!r->event_time_ns || r->process_start_key ||
                            r->process_creation_filetime_100ns)) {
        s->anonymous_history = CANDIDATE_ANONYMOUS_NONE;
      }
      if (anonymous_history == CANDIDATE_ANONYMOUS_REVERSE_BOUND)
        s->anonymous_history = anonymous_history;
      if (generation_known && !s->generation_known) {
        s->generation = generation;
        s->generation_known = 1u;
      }
      s->source_generation_shapes |= source_generation_shape;
      if (r->event_id[0] && s->source_event_id[0] &&
          strncmp(s->source_event_id, r->event_id,
                  sizeof(s->source_event_id)) != 0 &&
          !s->bridged_source_event_id[0]) {
        copy_s(s->bridged_source_event_id,
               sizeof(s->bridged_source_event_id), r->event_id);
        copy_s(s->bridged_signal, sizeof(s->bridged_signal), signal);
      }
      if (candidate_id && candidate_id[0]) {
        copy_s(s->candidate_id, sizeof(s->candidate_id), candidate_id);
      }
      return;
    }
    if (same_owner) s->anonymous_history = CANDIDATE_ANONYMOUS_NONE;
    if (!s->used) {
      if (oldest != INT64_MIN) {
        replace_i = i;
        oldest = INT64_MIN;
      }
      if (newly_admitted || r->event_id[0]) break;
      continue;
    }
    if (s->last_ns < oldest) {
      oldest = s->last_ns;
      replace_i = i;
    }
  }
  CandidateDedupeSlot *slot = &s_candidate_dedupe[replace_i];
  if (slot->used) {
    s_status.candidate_dedup_evictions++;
  }
  memset(slot, 0, sizeof(*slot));
  slot->used = 1u;
  if (!generation_known || source_generation_shape == CANDIDATE_SOURCE_GENERATION_BOUND)
    slot->anonymous_history = anonymous_history;
  slot->last_ns = ts;
  slot->pid = r->pid;
  slot->type = (uint32_t)r->type;
  slot->source_generation_shapes = source_generation_shape;
  slot->generation_known = generation_known ? 1u : 0u;
  if (generation_known) {
    slot->generation = generation;
  }
  copy_s(slot->endpoint_id, sizeof(slot->endpoint_id), r->endpoint_id);
  copy_s(slot->candidate_id, sizeof(slot->candidate_id), candidate_id);
  copy_s(slot->signal, sizeof(slot->signal), signal);
  copy_s(slot->semantic_signal, sizeof(slot->semantic_signal), semantic_signal);
  copy_s(slot->source_event_id, sizeof(slot->source_event_id), r->event_id);
}

#if defined(EDR_HAVE_SQLITE)
/* Bounded reclamation intent survives a poll, never a SQLite statement or
 * uncommitted deletion. Admission/startup can take over at any time. */
static unsigned s_maintenance_reclaim_pages;
/* Once pressure starts, finish recovering the WAL working target even if one
 * partial slice brings the file just below the hard admission limit. */
static int s_maintenance_pressure_pending;
/* Pressure is an intent, not permission to retry failed work or repeatedly
 * scan a fully protected cache. Only a successful unfinished pass is runnable
 * on the next owner turn. Exhausted intervals/activations and failures retain
 * the minute poll gate. */
enum { MAINTENANCE_IDLE, MAINTENANCE_RUNNABLE, MAINTENANCE_PARKED, MAINTENANCE_BACKOFF };
static unsigned s_maintenance_work_state;
/* One activation permits at most one existing TTL-stage revolution of
 * successful owner turns. The cursor survives this pause: changing/inserting
 * keys or repeatedly yielding before selection cannot create a hot full-cache
 * scan. This is a scheduling bound, not a retirement latency guarantee. */
enum { MAINTENANCE_STAGE_COUNT = 9, MAINTENANCE_FILE_STAGE = 2, MAINTENANCE_EXPIRY_BATCH = 128 };
static unsigned s_maintenance_pressure_turns;
/* A completed pressure scan may leave later TTL stages without a turn.
 * Resume just that tail from s_maintenance_stage, not another owner scan. */
static unsigned s_maintenance_pressure_tail;
/* One full, committed file expiry batch may leave the cache over its hard
 * limit even after the owner scan and all other stages have completed. */
static int s_maintenance_file_pending;
static int s_retirement_continuation;
/* Committed phase-2 work survives unrelated TTL turns. This is a scheduling
 * hint only; the indexed selector and owner revalidate it before every use. */
static int s_retirement_drain_pending;
static int s_retirement_drain_cursor_valid;
static int s_retirement_drain_defer_priority;
static sqlite3_int64 s_retirement_drain_cursor;
/* Two bounded keyset cursors prevent protected old groups from starving newer
 * eligible groups. Losing a cursor on restart only repeats safe validation. */
static struct { int value_class; sqlite3_int64 time; char id[160]; } s_retirement_cursor[2];
/* Only the last committed pressure key may resume its compact proof. After
 * three revisits the ordinary keyset must advance, even if proof progressed. */
enum { RETIREMENT_COMPACT_PROOF_REVISITS = 3 };
static unsigned s_retirement_pressure_proof_revisits;
static struct { sqlite3_int64 time; char id[80]; } s_command_retirement_cursor;
static int sqlite_maintenance(int defer_reclaim);
typedef struct { uint64_t deadline_ns, bytes_left; unsigned rows_left; } EvidenceMaintenanceSlice;
static unsigned s_maintenance_stage;
static int sqlite_retire_command_facts(sqlite3_int64 cutoff, EvidenceMaintenanceSlice *slice);
static int sqlite_maintenance_yield(const EvidenceMaintenanceSlice *slice);
static int sqlite_maintenance_charge(EvidenceMaintenanceSlice *slice,unsigned rows,uint64_t bytes);

static void sqlite_maintenance_park(unsigned state) {
  s_maintenance_file_pending = 0;
  s_maintenance_pressure_tail = 0u;
  s_maintenance_work_state = state;
  s_last_maintenance_ns = edr_monotonic_ns();
}

enum { MAINTENANCE_POLL, MAINTENANCE_RECLAIM, MAINTENANCE_ADMISSION };
static int sqlite_maintenance_can_run(unsigned kind) {
  uint64_t now = edr_monotonic_ns();
  if ((s_maintenance_work_state == MAINTENANCE_BACKOFF ||
       (s_maintenance_work_state == MAINTENANCE_PARKED && kind == MAINTENANCE_POLL)) &&
      (now < s_last_maintenance_ns || now - s_last_maintenance_ns < 60000000000ULL)) {
    if (s_maintenance_work_state == MAINTENANCE_PARKED)
      set_error("maintenance deferred after bounded pressure inspection");
    if (kind == MAINTENANCE_ADMISSION)
      set_capacity_cause(EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED, 0);
    return 0;
  }
  if (evidence_cache_pressure_active()) {
    sqlite_maintenance_park(MAINTENANCE_BACKOFF);
    set_error("maintenance deferred by resource pressure");
    if (kind == MAINTENANCE_ADMISSION)
      set_capacity_cause(EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED, 0);
    (void)sqlite3_db_release_memory(s_db);
    (void)sqlite3_release_memory(0);
    return 0;
  }
  if (!sqlite3_get_autocommit(s_db)) {
    sqlite_maintenance_park(MAINTENANCE_BACKOFF);
    set_error("maintenance deferred by an unfinished database transaction");
    if (kind == MAINTENANCE_ADMISSION)
      set_capacity_cause(EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED, 0);
    return 0;
  }
  if (s_maintenance_work_state == MAINTENANCE_BACKOFF ||
      (s_maintenance_work_state == MAINTENANCE_PARKED && kind != MAINTENANCE_RECLAIM)) {
    s_maintenance_work_state = (s_maintenance_pressure_pending || s_retirement_drain_pending)
        ? MAINTENANCE_RUNNABLE : MAINTENANCE_IDLE;
    s_maintenance_pressure_turns = 0u;
  }
  return 1;
}

static void sqlite_schedule_capacity_pressure(void) {
  /* Never turn another refusal into a new scan of a protected-full cache, or
   * override an existing error/resource cooldown. No write is retried here. */
  if (!s_maintenance_pressure_pending) {
    s_maintenance_pressure_pending = 1;
    if (s_maintenance_work_state == MAINTENANCE_IDLE) {
      s_maintenance_work_state = MAINTENANCE_RUNNABLE;
      s_maintenance_pressure_turns = 0u;
    }
  }
}

static int exec_sql(const char *sql) {
  char *err = NULL;
  if (!s_db) {
    return -1;
  }
  int rc = sqlite3_exec(s_db, sql, NULL, NULL, &err);
  if (rc != SQLITE_OK) {
    set_error(err ? err : "sqlite exec failed");
    sqlite3_free(err);
    return -1;
  }
  return 0;
}

#define RETENTION_ACTIVE_CLOCK_KEY "local_retention_v1_active_ms"
#define RETENTION_ACTIVE_CLOCK_ROW \
  "minute_unix=0 AND endpoint_id='' AND metric_name='" RETENTION_ACTIVE_CLOCK_KEY "'"
#define RETENTION_FLOOR_ELAPSED \
  "EXISTS(SELECT 1 FROM metrics WHERE " RETENTION_ACTIVE_CLOCK_ROW \
  " AND typeof(value)='integer' AND value>=OLD.alert_context_protect_until_active_ms)"

/* This clock has one durable INTEGER row, not one timer per event. Only
 * successfully committed owner transactions advance its base. Reopening does
 * not credit offline time, and a crash can only extend the minimum residence. */
static struct {
  uint64_t base_ms, anchor_ms, pending_ms, pending_mono_ms;
  int valid, pending;
} s_retention_clock;

static uint64_t retention_monotonic_ms(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_retention_monotonic_ms >= 0)
    return (uint64_t)s_test_retention_monotonic_ms;
  /* Fixtures already own this injected clock for window age and maintenance.
   * Advance both duration clocks together unless a clock-failure test explicitly
   * overrides the durable clock. Production keeps the same real clock below. */
  return edr_monotonic_ns() / 1000000u;
#else
  return evidence_cache_clock_ns() / 1000000u;
#endif
}

static int retention_clock_error(unsigned cause, const char *message) {
  s_retention_clock.valid = s_retention_clock.pending = 0;
  s_status.retention_clock_valid = 0u;
  s_status.retention_clock_cause_code = cause;
  ++s_status.retention_clock_failures;
  set_error(message);
  return -1;
}

static void sqlite_retention_clock_committed(void) {
  if (!s_retention_clock.pending) return;
  uint64_t now = retention_monotonic_ms();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_retention_after_commit_ms >= 0) {
    now = (uint64_t)s_test_retention_after_commit_ms;
    s_test_retention_after_commit_ms = -1;
  }
#endif
  s_retention_clock.base_ms = s_retention_clock.pending_ms;
  s_status.retention_active_ms = s_retention_clock.base_ms;
  s_retention_clock.pending = 0;
  /* Exclude the commit interval itself, so a slow fsync cannot shorten a
   * protection interval measured from the successful admission boundary. */
  if (!now || now < s_retention_clock.pending_mono_ms) {
    (void)retention_clock_error(3u, "retention monotonic clock unavailable after committed owner transaction");
    return;
  }
  s_retention_clock.anchor_ms = now;
}

static int sqlite_retention_clock_stage(void) {
  sqlite3_stmt *st = NULL;
  uint64_t now = retention_monotonic_ms();
  if (!s_retention_clock.valid) {
    set_error("retention clock remains unavailable; original clock cause preserved");
    return -1;
  }
  if (sqlite3_get_autocommit(s_db))
    return retention_clock_error(5u, "retention clock requires a valid owner transaction");
  if (!now || now < s_retention_clock.anchor_ms)
    return retention_clock_error(3u, "retention monotonic clock unavailable or regressed; parent evidence preserved");
  uint64_t elapsed = now - s_retention_clock.anchor_ms;
  if (elapsed > (uint64_t)INT64_MAX || s_retention_clock.base_ms > (uint64_t)INT64_MAX - elapsed)
    return retention_clock_error(4u, "retention active clock overflow; parent evidence preserved");
  uint64_t tick = s_retention_clock.base_ms + elapsed;
  int cause = 5;
  st = cache_stmt_get(&s_cached_stmts.clock_read,
                      "SELECT value FROM metrics WHERE " RETENTION_ACTIVE_CLOCK_ROW ";");
  if (!st) goto failed;
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) { cause = 1; goto failed; }
  if (step != SQLITE_ROW) goto failed;
  if (sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_int64(st, 0) < 0 ||
      (uint64_t)sqlite3_column_int64(st, 0) != s_retention_clock.base_ms) { cause = 2; goto failed; }
  cache_stmt_release(st); st = NULL;
  st = cache_stmt_get(&s_cached_stmts.clock_update,
                      "UPDATE metrics SET value=?1 WHERE " RETENTION_ACTIVE_CLOCK_ROW ";");
  if (!st || sqlite3_bind_int64(st, 1, (sqlite3_int64)tick) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s_db) != 1) goto failed;
  cache_stmt_release(st);
  s_retention_clock.pending_ms = tick;
  s_retention_clock.pending_mono_ms = now;
  s_retention_clock.pending = 1;
  return 0;
failed:
  cache_stmt_release(st);
  return retention_clock_error((unsigned)cause, "retention active clock missing, invalid or unavailable; parent evidence preserved");
}

/* Stable names are intentional: supported older owners replace their own v1
 * policy triggers at open, but cannot discard these minimum-residence guards.
 * Old maintenance may fail explicitly; it must not delete newer protected
 * evidence or reset the seventh permanent metrics row. */
static int sqlite_parent_floor_guards(void) {
  static const char *const guards[] = {
    "CREATE TRIGGER IF NOT EXISTS retention_active_clock_v1_insert BEFORE INSERT ON metrics "
      "WHEN NEW.minute_unix=0 AND NEW.endpoint_id='' AND NEW.metric_name='" RETENTION_ACTIVE_CLOCK_KEY "' "
      "AND (typeof(NEW.value)!='integer' OR NEW.value<0) "
      "BEGIN SELECT RAISE(ABORT,'invalid retention active clock'); END;",
    "CREATE TRIGGER IF NOT EXISTS retention_active_clock_v1_update BEFORE UPDATE ON metrics "
      "WHEN OLD.minute_unix=0 AND OLD.endpoint_id='' AND OLD.metric_name='" RETENTION_ACTIVE_CLOCK_KEY "' "
      "AND (NEW.minute_unix IS NOT OLD.minute_unix OR NEW.endpoint_id IS NOT OLD.endpoint_id "
      "OR NEW.metric_name IS NOT OLD.metric_name OR typeof(OLD.value)!='integer' OR OLD.value<0 "
      "OR typeof(NEW.value)!='integer' OR NEW.value<OLD.value) "
      "BEGIN SELECT RAISE(ABORT,'retention active clock cannot move backwards'); END;",
    "CREATE TRIGGER IF NOT EXISTS retention_active_clock_v1_delete BEFORE DELETE ON metrics "
      "WHEN OLD.minute_unix=0 AND OLD.endpoint_id='' AND OLD.metric_name='" RETENTION_ACTIVE_CLOCK_KEY "' "
      "BEGIN SELECT RAISE(ABORT,'retention active clock owner required'); END;",
    "CREATE TRIGGER IF NOT EXISTS context_window_floor_v1_insert BEFORE INSERT ON p0_candidates "
      "WHEN typeof(NEW.context_window_protect_until_active_ms)!='integer' OR NEW.context_window_protect_until_active_ms!=0 "
      "BEGIN SELECT RAISE(ABORT,'window floor requires a newly frozen obligation'); END;",
    "CREATE TRIGGER IF NOT EXISTS context_window_floor_v1_update BEFORE UPDATE OF context_window_protect_until_active_ms ON p0_candidates "
      "WHEN typeof(OLD.context_window_protect_until_active_ms)!='integer' OR OLD.context_window_protect_until_active_ms<0 "
      "OR typeof(NEW.context_window_protect_until_active_ms)!='integer' OR NEW.context_window_protect_until_active_ms<0 "
      "OR (OLD.context_window_protect_until_active_ms!=0 AND NEW.context_window_protect_until_active_ms IS NOT OLD.context_window_protect_until_active_ms) "
      "OR (OLD.context_window_protect_until_active_ms=0 AND NEW.context_window_protect_until_active_ms>0 "
      "AND NOT EXISTS(SELECT 1 FROM metrics WHERE " RETENTION_ACTIVE_CLOCK_ROW " AND typeof(value)='integer' "
      "AND value>=0 AND value<NEW.context_window_protect_until_active_ms)) "
      "BEGIN SELECT RAISE(ABORT,'frozen window floor cannot be renewed or reset'); END;",
    "CREATE TRIGGER IF NOT EXISTS context_window_floor_v1_eligible BEFORE UPDATE OF local_retention_state ON p0_candidates "
      "WHEN NEW.local_retention_state='retirement_eligible' AND ("
      "typeof(OLD.context_window_protect_until_active_ms)!='integer' OR OLD.context_window_protect_until_active_ms<0 "
      "OR (OLD.context_window_protect_until_active_ms>0 AND NOT EXISTS(SELECT 1 FROM metrics WHERE "
      RETENTION_ACTIVE_CLOCK_ROW " AND typeof(value)='integer' AND value>=OLD.context_window_protect_until_active_ms))) "
      "BEGIN SELECT RAISE(ABORT,'window active residence protects this group'); END;",
    "CREATE TRIGGER IF NOT EXISTS context_window_floor_v1_delete BEFORE DELETE ON p0_candidates "
      "WHEN typeof(OLD.context_window_protect_until_active_ms)!='integer' OR OLD.context_window_protect_until_active_ms<0 "
      "OR (OLD.context_window_protect_until_active_ms>0 AND NOT EXISTS(SELECT 1 FROM metrics WHERE "
      RETENTION_ACTIVE_CLOCK_ROW " AND typeof(value)='integer' AND value>=OLD.context_window_protect_until_active_ms)) "
      "BEGIN SELECT RAISE(ABORT,'window active residence protects this group'); END;",
    "CREATE TRIGGER IF NOT EXISTS alert_context_floor_v1_insert BEFORE INSERT ON p0_candidates "
      "WHEN typeof(NEW.alert_context_protect_until_active_ms)!='integer' OR NEW.alert_context_protect_until_active_ms!=0 "
      "BEGIN SELECT RAISE(ABORT,'parent floor requires a newly frozen context reference'); END;",
    "CREATE TRIGGER IF NOT EXISTS alert_context_floor_v1_update BEFORE UPDATE ON p0_candidates "
      "WHEN typeof(OLD.alert_context_protect_until_active_ms)!='integer' OR OLD.alert_context_protect_until_active_ms<0 "
      "OR typeof(NEW.alert_context_protect_until_active_ms)!='integer' OR NEW.alert_context_protect_until_active_ms<0 "
      "OR (OLD.alert_context_protect_until_active_ms!=0 AND ("
      "NEW.alert_context_protect_until_active_ms IS NOT OLD.alert_context_protect_until_active_ms "
      "OR NEW.candidate_id IS NOT OLD.candidate_id OR NEW.endpoint_id IS NOT OLD.endpoint_id "
      "OR NEW.tenant_id IS NOT OLD.tenant_id OR NEW.pid IS NOT OLD.pid OR NEW.ppid IS NOT OLD.ppid "
      "OR NEW.event_time_ns IS NOT OLD.event_time_ns OR NEW.process_start_key IS NOT OLD.process_start_key "
      "OR NEW.process_creation_filetime_100ns IS NOT OLD.process_creation_filetime_100ns "
      "OR NEW.subject_command_fact_id IS NOT OLD.subject_command_fact_id "
      "OR NEW.parent_command_fact_id IS NOT OLD.parent_command_fact_id)) "
      "OR (OLD.alert_context_protect_until_active_ms=0 AND NEW.alert_context_protect_until_active_ms>0 "
      "AND NOT EXISTS(SELECT 1 FROM metrics WHERE " RETENTION_ACTIVE_CLOCK_ROW " AND typeof(value)='integer' "
      "AND value>=0 AND value<NEW.alert_context_protect_until_active_ms)) "
      "BEGIN SELECT RAISE(ABORT,'frozen parent floor or query identity changed'); END;",
    "CREATE TRIGGER IF NOT EXISTS alert_context_floor_v1_eligible BEFORE UPDATE OF local_retention_state ON p0_candidates "
      "WHEN NEW.local_retention_state='retirement_eligible' AND ("
      "typeof(OLD.alert_context_protect_until_active_ms)!='integer' OR OLD.alert_context_protect_until_active_ms<0 "
      "OR (OLD.alert_context_protect_until_active_ms>0 AND NOT " RETENTION_FLOOR_ELAPSED ")) "
      "BEGIN SELECT RAISE(ABORT,'parent context minimum residence protects this group'); END;",
    "CREATE TRIGGER IF NOT EXISTS alert_context_floor_v1_delete BEFORE DELETE ON p0_candidates "
      "WHEN typeof(OLD.alert_context_protect_until_active_ms)!='integer' OR OLD.alert_context_protect_until_active_ms<0 "
      "OR (OLD.alert_context_protect_until_active_ms>0 AND NOT " RETENTION_FLOOR_ELAPSED ") "
      "BEGIN SELECT RAISE(ABORT,'parent context minimum residence protects this group'); END;"
  };
  for (unsigned i = 0; i < sizeof(guards) / sizeof(guards[0]); ++i)
    if (exec_sql(guards[i]) != 0) return -1;
  return 0;
}

static int sqlite_retention_clock_open(void) {
  sqlite3_stmt *st = NULL;
  const char *phase = "read";
  uint64_t now = retention_monotonic_ms();
  int cause = 5;
  if (!now) return retention_clock_error(3u, "retention monotonic clock unavailable at cache open");
  if (sqlite3_prepare_v2(s_db, "SELECT value FROM metrics WHERE " RETENTION_ACTIVE_CLOCK_ROW ";",
      -1, &st, NULL) != SQLITE_OK) goto failed;
  int step = sqlite3_step(st);
  uint64_t base = 0u;
  if (step == SQLITE_ROW) {
    if (sqlite3_column_type(st, 0) != SQLITE_INTEGER || sqlite3_column_int64(st, 0) < 0) { cause = 2; goto failed; }
    base = (uint64_t)sqlite3_column_int64(st, 0);
  } else if (step == SQLITE_DONE) {
    sqlite3_finalize(st); st = NULL;
    phase = "existing floors";
    if (sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_candidates WHERE "
        "typeof(alert_context_protect_until_active_ms)!='integer' OR alert_context_protect_until_active_ms!=0 LIMIT 1;",
        -1, &st, NULL) != SQLITE_OK) goto failed;
    step = sqlite3_step(st);
    if (step == SQLITE_ROW) { cause = 1; goto failed; }
    if (step != SQLITE_DONE) goto failed;
    sqlite3_finalize(st); st = NULL;
    phase = "initialize";
    if (exec_sql("INSERT INTO metrics(minute_unix,endpoint_id,metric_name,value) VALUES(0,'','" RETENTION_ACTIVE_CLOCK_KEY "',0);") != 0)
      goto failed;
  } else goto failed;
  sqlite3_finalize(st); st = NULL;
  phase = "guards";
  if (sqlite_parent_floor_guards() != 0) goto failed;
  s_retention_clock.base_ms = base;
  s_retention_clock.anchor_ms = now;
  s_retention_clock.pending_ms = base;
  s_retention_clock.pending_mono_ms = now;
  s_retention_clock.pending = s_retention_clock.valid = 1;
  s_status.retention_clock_valid = 1u;
  s_status.retention_clock_cause_code = 0u;
  return 0;
failed:
  {
    char message[sizeof(s_status.last_error)];
    if (cause == 5)
      snprintf(message,sizeof(message),"retention clock %s sqlite=%d: %.80s; evidence preserved",
               phase,sqlite3_extended_errcode(s_db),sqlite3_errmsg(s_db));
    else
      snprintf(message,sizeof(message),"retention clock invalid (cause=%d); evidence preserved",cause);
    sqlite3_finalize(st);
    return retention_clock_error((unsigned)cause,message);
  }
}

static int sqlite_live_size_over_limit(uint64_t limit);

/* Old on-disk caches predate durable process-generation proof and explicit
 * source omission provenance. Use PRAGMA discovery before each deterministic
 * ALTER so reopening an existing cache is restart-safe and never drops
 * candidate evidence. */
static int sqlite_p0_candidates_has_column(const char *column) {
  sqlite3_stmt *st = NULL;
  int found = 0;
  if (!s_db || !column ||
      sqlite3_prepare_v2(s_db, "PRAGMA table_info(p0_candidates);", -1, &st, NULL) != SQLITE_OK) {
    return -1;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const char *name = (const char *)sqlite3_column_text(st, 1);
    if (name && strcmp(name, column) == 0) {
      found = 1;
      break;
    }
  }
  sqlite3_finalize(st);
  return found;
}

static int sqlite_ensure_p0_candidate_columns(void) {
  static const struct {
    const char *name;
    const char *alter;
  } columns[] = {
      {"process_start_key", "ALTER TABLE p0_candidates ADD COLUMN process_start_key TEXT;"},
      {"process_creation_filetime_100ns",
       "ALTER TABLE p0_candidates ADD COLUMN process_creation_filetime_100ns TEXT;"},
      {"process_generation_source",
       "ALTER TABLE p0_candidates ADD COLUMN process_generation_source TEXT;"},
      {"source_completeness",
       "ALTER TABLE p0_candidates ADD COLUMN source_completeness TEXT;"},
      {"source_truncated_fields",
       "ALTER TABLE p0_candidates ADD COLUMN source_truncated_fields TEXT;"},
      {"normalized_command",
       "ALTER TABLE p0_candidates ADD COLUMN normalized_command TEXT;"},
      {"normalized_command_truncated",
       "ALTER TABLE p0_candidates ADD COLUMN normalized_command_truncated INTEGER NOT NULL DEFAULT 0;"},
      {"script_path", "ALTER TABLE p0_candidates ADD COLUMN script_path TEXT;"},
      {"exe_hash", "ALTER TABLE p0_candidates ADD COLUMN exe_hash TEXT;"},
      {"username", "ALTER TABLE p0_candidates ADD COLUMN username TEXT;"},
      {"user_sid", "ALTER TABLE p0_candidates ADD COLUMN user_sid TEXT;"},
      {"identity_source",
       "ALTER TABLE p0_candidates ADD COLUMN identity_source TEXT;"},
      {"identity_quality",
       "ALTER TABLE p0_candidates ADD COLUMN identity_quality TEXT;"},
      {"context_window_protect_until_active_ms", "ALTER TABLE p0_candidates ADD COLUMN context_window_protect_until_active_ms INTEGER NOT NULL DEFAULT 0;"},
      {"context_window_state", "ALTER TABLE p0_candidates ADD COLUMN context_window_state TEXT NOT NULL DEFAULT 'unknown';"},
      {"context_window_spec", "ALTER TABLE p0_candidates ADD COLUMN context_window_spec TEXT NOT NULL DEFAULT '';"},
      {"context_window_gap_reason", "ALTER TABLE p0_candidates ADD COLUMN context_window_gap_reason TEXT NOT NULL DEFAULT '';"},
      {"retention_policy_version",
       "ALTER TABLE p0_candidates ADD COLUMN retention_policy_version INTEGER NOT NULL DEFAULT 0;"},
      {"local_retention_state",
       "ALTER TABLE p0_candidates ADD COLUMN local_retention_state TEXT NOT NULL DEFAULT 'retained';"},
      {"retention_value_class",
       "ALTER TABLE p0_candidates ADD COLUMN retention_value_class INTEGER NOT NULL DEFAULT 0;"},
      {"retention_value_reason",
       "ALTER TABLE p0_candidates ADD COLUMN retention_value_reason TEXT NOT NULL DEFAULT 'unclassified';"},
      {"subject_command_fact_id",
       "ALTER TABLE p0_candidates ADD COLUMN subject_command_fact_id TEXT NOT NULL DEFAULT '';"},
      {"parent_command_fact_id",
       "ALTER TABLE p0_candidates ADD COLUMN parent_command_fact_id TEXT NOT NULL DEFAULT '';"},
      {"alert_context_protect_until_active_ms",
       "ALTER TABLE p0_candidates ADD COLUMN alert_context_protect_until_active_ms INTEGER NOT NULL DEFAULT 0;"},
  };
  for (size_t i = 0u; i < sizeof(columns) / sizeof(columns[0]); ++i) {
    int has_column = sqlite_p0_candidates_has_column(columns[i].name);
    if (has_column < 0 || (has_column == 0 && exec_sql(columns[i].alter) != 0)) {
      return -1;
    }
  }
  return 0;
}

static int sqlite_ensure_command_fact_ownership(void) {
  static const struct { const char *name, *sql; } fields[] = {
    {"command_retention_policy", "ALTER TABLE artifacts ADD COLUMN command_retention_policy INTEGER NOT NULL DEFAULT 0;"},
    {"command_owner_pid", "ALTER TABLE artifacts ADD COLUMN command_owner_pid INTEGER NOT NULL DEFAULT 0;"},
    {"command_owner_start_key", "ALTER TABLE artifacts ADD COLUMN command_owner_start_key TEXT NOT NULL DEFAULT '';"},
    {"command_owner_creation", "ALTER TABLE artifacts ADD COLUMN command_owner_creation TEXT NOT NULL DEFAULT '';"}
  };
  for (unsigned i = 0; i < sizeof(fields)/sizeof(fields[0]); ++i) {
    sqlite3_stmt *st = NULL; int found = 0, rc;
    if (sqlite3_prepare_v2(s_db, "PRAGMA table_info(artifacts);", -1, &st, NULL) != SQLITE_OK) return -1;
    while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
      const char *name = (const char *)sqlite3_column_text(st, 1);
      if (name && !strcmp(name, fields[i].name)) found = 1;
    }
    sqlite3_finalize(st);
    if (rc != SQLITE_DONE || (!found && exec_sql(fields[i].sql))) return -1;
  }
  return exec_sql("CREATE INDEX IF NOT EXISTS idx_command_fact_retirement ON artifacts(created_ns,artifact_id) WHERE artifact_type='process_command_line' AND command_retention_policy=1;");
}

/* Additive ownership only. A replay/enrichment of an old candidate does not
 * promote it to a policy whose dependencies were never registered. */
static int sqlite_retention_metadata_open(void) {
  sqlite3_stmt *st = NULL;
  if (sqlite_ensure_command_fact_ownership() != 0) return -1;
  if (exec_sql("BEGIN IMMEDIATE;") != 0) return -1;
  if (edr_context_store_install_retention_guards(&s_context_store)!=0) { set_error(s_context_store.error); goto failed; }
  if (sqlite3_prepare_v2(s_db,
      "SELECT COUNT(*) FROM p0_candidates WHERE typeof(retention_policy_version)!='integer' "
      "OR retention_policy_version NOT IN (0,1) OR local_retention_state IS NULL "
      "OR (local_retention_state!='retained' AND NOT(retention_policy_version=1 AND local_retention_state='retirement_eligible' "
      "AND EXISTS(SELECT 1 FROM context_retirement_progress r WHERE r.candidate_id=p0_candidates.candidate_id AND r.phase=2))) "
      "OR (local_retention_state='retained' AND EXISTS(SELECT 1 FROM context_retirement_progress r "
      "WHERE r.candidate_id=p0_candidates.candidate_id AND r.phase=2));", -1, &st, NULL) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_ROW) goto query_failed;
  if (sqlite3_column_int64(st, 0) != 0) {
    set_error("unsupported candidate retention metadata; evidence preserved");
    goto failed;
  }
  sqlite3_finalize(st); st = NULL;
  if (edr_context_store_sync_retirement_fence(&s_context_store)!=0) {
    set_error(s_context_store.error); goto failed;
  }
  if (exec_sql(
      "CREATE INDEX IF NOT EXISTS idx_candidates_window_recovery ON p0_candidates(candidate_id) WHERE context_window_state='active';"
      "CREATE INDEX IF NOT EXISTS idx_candidates_retention ON p0_candidates(retention_policy_version,event_time_ns,candidate_id);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_query_scope_time ON p0_candidates(endpoint_id,tenant_id,event_time_ns);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_retention_value ON p0_candidates(retention_policy_version,retention_value_class,event_time_ns,candidate_id);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_subject_command ON p0_candidates(subject_command_fact_id);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_parent_command ON p0_candidates(parent_command_fact_id);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_retention_generation ON p0_candidates(endpoint_id,tenant_id,pid,process_start_key,process_creation_filetime_100ns,candidate_id);"
      "CREATE INDEX IF NOT EXISTS idx_artifacts_candidate_owner ON artifacts(candidate_id,artifact_type,upload_status);"
      "CREATE INDEX IF NOT EXISTS idx_candidates_retention_unknown_generation ON p0_candidates(endpoint_id,tenant_id,pid) "
      "WHERE process_start_key IS NULL OR process_start_key IN ('','0') "
      "OR process_creation_filetime_100ns IS NULL OR process_creation_filetime_100ns IN ('','0');"
      "CREATE INDEX IF NOT EXISTS idx_artifacts_pmfe_retention ON artifacts(upload_status,created_ns,artifact_id) "
      "WHERE artifact_type='pmfe_followup_local_v1' AND "
      "(upload_status IS NULL OR upload_status NOT IN ('completed','expired','conflict'));"
      ) != 0) goto failed;
  if (edr_context_store_ensure_schema_object(&s_context_store,"trigger","candidate_retention_v1_insert",
      "CREATE TRIGGER candidate_retention_v1_insert BEFORE INSERT ON p0_candidates "
      "WHEN typeof(NEW.retention_policy_version)!='integer' OR NEW.retention_policy_version NOT IN(0,1) "
      "OR NEW.local_retention_state IS NOT 'retained' BEGIN SELECT RAISE(ABORT,'unsupported candidate retention policy'); END;"
) != 0 ||
      edr_context_store_ensure_schema_object(&s_context_store,"trigger","candidate_retention_v1_update",
      "CREATE TRIGGER candidate_retention_v1_update BEFORE UPDATE OF retention_policy_version,local_retention_state ON p0_candidates "
      "WHEN NEW.retention_policy_version IS NOT OLD.retention_policy_version OR "
      "NEW.local_retention_state IS NULL OR NEW.local_retention_state NOT IN('retained','retirement_eligible') "
      "OR (NEW.local_retention_state='retirement_eligible' AND NEW.retention_policy_version!=1) "
      "BEGIN SELECT RAISE(ABORT,'unsupported candidate retention transition'); END;") != 0) { set_error(s_context_store.error); goto failed; }
  if (sqlite3_prepare_v2(s_db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_policy_version=0 OR retention_value_class=0;",
      -1, &st, NULL) != SQLITE_OK || sqlite3_step(st) != SQLITE_ROW) goto query_failed;
  uint64_t legacy = (uint64_t)sqlite3_column_int64(st, 0);
  sqlite3_finalize(st); st = NULL;
  if (sqlite_retention_clock_open() != 0) goto failed;
  if (exec_sql("COMMIT;") != 0) goto failed;
  sqlite_retention_clock_committed();
  s_status.retention_legacy_candidates = legacy;
  return 0;
query_failed:
  {
    char message[sizeof(s_status.last_error)];
    snprintf(message,sizeof(message),"candidate metadata read sqlite=%d: %.90s",
             sqlite3_extended_errcode(s_db),sqlite3_errmsg(s_db));
    set_error(message);
  }
failed:
  {
    char cause[sizeof(s_status.last_error)];
    copy_s(cause,sizeof(cause),s_status.last_error);
    sqlite3_finalize(st);
    /* SQLITE_FULL may already have rolled back. Cleanup must not replace the
     * original capacity/clock/metadata failure with a second rollback error. */
    if (!sqlite3_get_autocommit(s_db)) (void)exec_sql("ROLLBACK;");
    s_retention_clock.pending = 0;
    set_error(cause);
  }
  return -1;
}

/* `process_cache` keeps only the most recent known generation for a PID, but
 * it must never silently reinterpret that row as a PID-only identity after a
 * restart.  These append-only ALTERs are safe for every previously shipped
 * schema and leave historical rows explicitly generation-unknown. */
static int sqlite_process_cache_has_column(const char *column) {
  sqlite3_stmt *st = NULL;
  int found = 0;
  if (!s_db || !column ||
      sqlite3_prepare_v2(s_db, "PRAGMA table_info(process_cache);", -1, &st, NULL) != SQLITE_OK) {
    return -1;
  }
  while (sqlite3_step(st) == SQLITE_ROW) {
    const char *name = (const char *)sqlite3_column_text(st, 1);
    if (name && strcmp(name, column) == 0) {
      found = 1;
      break;
    }
  }
  sqlite3_finalize(st);
  return found;
}

static int sqlite_ensure_process_cache_generation_columns(void) {
  static const struct {
    const char *name;
    const char *alter;
  } columns[] = {
      {"parent_pid_state", "ALTER TABLE process_cache ADD COLUMN parent_pid_state INTEGER NOT NULL DEFAULT 0;"},
      {"process_start_key", "ALTER TABLE process_cache ADD COLUMN process_start_key TEXT;"},
      {"process_creation_filetime_100ns",
       "ALTER TABLE process_cache ADD COLUMN process_creation_filetime_100ns TEXT;"},
      {"process_generation_source",
       "ALTER TABLE process_cache ADD COLUMN process_generation_source TEXT;"},
      {"parent_process_start_key",
       "ALTER TABLE process_cache ADD COLUMN parent_process_start_key TEXT;"},
      {"parent_process_creation_filetime_100ns",
       "ALTER TABLE process_cache ADD COLUMN parent_process_creation_filetime_100ns TEXT;"},
      {"parent_process_generation_source",
       "ALTER TABLE process_cache ADD COLUMN parent_process_generation_source TEXT;"},
      {"username", "ALTER TABLE process_cache ADD COLUMN username TEXT;"},
      {"domain", "ALTER TABLE process_cache ADD COLUMN domain TEXT;"},
      {"user_sid", "ALTER TABLE process_cache ADD COLUMN user_sid TEXT;"},
      {"logon_id", "ALTER TABLE process_cache ADD COLUMN logon_id TEXT;"},
      {"identity_source",
       "ALTER TABLE process_cache ADD COLUMN identity_source TEXT;"},
      {"identity_quality",
       "ALTER TABLE process_cache ADD COLUMN identity_quality TEXT;"},
      {"exe_hash", "ALTER TABLE process_cache ADD COLUMN exe_hash TEXT;"},
      {"cmdline_truncated_fields",
       "ALTER TABLE process_cache ADD COLUMN cmdline_truncated_fields TEXT;"},
  };
  for (size_t i = 0u; i < sizeof(columns) / sizeof(columns[0]); ++i) {
    int has_column = sqlite_process_cache_has_column(columns[i].name);
    if (has_column < 0 || (has_column == 0 && exec_sql(columns[i].alter) != 0)) {
      return -1;
    }
  }
  return 0;
}

static void sqlite_u64_decimal(uint64_t value, char out[32]) {
  if (out) (void)snprintf(out, 32u, "%llu", (unsigned long long)value);
}

static int sqlite_decimal_u64(const char *text, uint64_t *out) {
  uint64_t value = 0u;
  if (!text || !text[0] || !out) return 0;
  for (const unsigned char *p = (const unsigned char *)text; *p; ++p) {
    if (*p < (unsigned char)'0' || *p > (unsigned char)'9' ||
        value > (UINT64_MAX - (uint64_t)(*p - (unsigned char)'0')) / 10u) {
      return 0;
    }
    value = value * 10u + (uint64_t)(*p - (unsigned char)'0');
  }
  *out = value;
  return value != 0u;
}

/* All process-cache readers use this one projection.  A pre-migration row
 * with NULL/empty tuple is intentionally invisible to authoritative tree
 * joins instead of being treated as a PID-only parent. */
static int sqlite_read_process_cache_row(sqlite3_stmt *st, ProcSlot *out) {
  const char *start_key;
  const char *creation;
  const char *parent_start_key;
  const char *parent_creation;
  if (!st || !out) return 0;
  memset(out, 0, sizeof(*out));
  copy_s(out->endpoint_id, sizeof(out->endpoint_id),
         (const char *)sqlite3_column_text(st, 0));
  copy_s(out->tenant_id, sizeof(out->tenant_id),
         (const char *)sqlite3_column_text(st, 1));
  out->pid = (uint32_t)sqlite3_column_int64(st, 2);
  out->ppid = (uint32_t)sqlite3_column_int64(st, 3);
  out->parent_pid_state = edr_parent_pid_effective_state(out->ppid, (uint8_t)sqlite3_column_int(st, 24));
  copy_s(out->name, sizeof(out->name), (const char *)sqlite3_column_text(st, 4));
  copy_s(out->path, sizeof(out->path), (const char *)sqlite3_column_text(st, 5));
  {
    const char *fields = (const char *)sqlite3_column_text(st, 23);
    const int exact = copy_s(out->cmdline, sizeof(out->cmdline),
                             (const char *)sqlite3_column_text(st, 6));
    copy_s(out->cmdline_truncated_fields, sizeof(out->cmdline_truncated_fields),
           fields ? fields : "source.cmdline_quality_unknown");
    if (!exact) source_field_list_append(out->cmdline_truncated_fields,
        sizeof(out->cmdline_truncated_fields), "source.cmdline");
  }
  copy_s(out->parent_name, sizeof(out->parent_name),
         (const char *)sqlite3_column_text(st, 7));
  copy_s(out->parent_path, sizeof(out->parent_path),
         (const char *)sqlite3_column_text(st, 8));
  out->last_seen_ns = sqlite3_column_int64(st, 9);
  start_key = (const char *)sqlite3_column_text(st, 10);
  creation = (const char *)sqlite3_column_text(st, 11);
  if (!sqlite_decimal_u64(start_key, &out->generation.process_start_key) ||
      !sqlite_decimal_u64(creation, &out->generation.creation_filetime_100ns) ||
      !generation_bound(&out->generation)) {
    return 0;
  }
  copy_s(out->process_generation_source, sizeof(out->process_generation_source),
         (const char *)sqlite3_column_text(st, 12));
  parent_start_key = (const char *)sqlite3_column_text(st, 13);
  parent_creation = (const char *)sqlite3_column_text(st, 14);
  if (out->parent_pid_state == EDR_PARENT_PID_KNOWN &&
      sqlite_decimal_u64(parent_start_key, &out->parent_generation.process_start_key) &&
      sqlite_decimal_u64(parent_creation,
                         &out->parent_generation.creation_filetime_100ns) &&
      generation_bound(&out->parent_generation)) {
    copy_s(out->parent_process_generation_source,
           sizeof(out->parent_process_generation_source),
           (const char *)sqlite3_column_text(st, 15));
  } else {
    memset(&out->parent_generation, 0, sizeof(out->parent_generation));
  }
  copy_s(out->username, sizeof(out->username),
         (const char *)sqlite3_column_text(st, 16));
  copy_s(out->domain, sizeof(out->domain),
         (const char *)sqlite3_column_text(st, 17));
  copy_s(out->user_sid, sizeof(out->user_sid),
         (const char *)sqlite3_column_text(st, 18));
  copy_s(out->logon_id, sizeof(out->logon_id),
         (const char *)sqlite3_column_text(st, 19));
  copy_s(out->identity_source, sizeof(out->identity_source),
         (const char *)sqlite3_column_text(st, 20));
  copy_s(out->identity_quality, sizeof(out->identity_quality),
         (const char *)sqlite3_column_text(st, 21));
  copy_s(out->exe_hash, sizeof(out->exe_hash),
         (const char *)sqlite3_column_text(st, 22));
  return 1;
}

static uint64_t path_size_bytes(const char *path) {
  return edr_storage_file_size(path);
}

static void refresh_db_size_status(void) {
  s_status.db_bytes = path_size_bytes(s_status.path);
  if (!s_status.path[0]) {
    s_status.wal_bytes = 0u;
    s_status.shm_bytes = 0u;
    s_status.physical_bytes = s_status.db_bytes;
    s_status.physical_accounting_available = 0u;
    return;
  }
  char wal_path[640];
  snprintf(wal_path, sizeof(wal_path), "%s-wal", s_status.path);
  s_status.wal_bytes = path_size_bytes(wal_path);
  snprintf(wal_path, sizeof(wal_path), "%s-shm", s_status.path);
  s_status.shm_bytes = path_size_bytes(wal_path);
  s_status.physical_bytes = edr_storage_add_bytes(
      edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), s_status.shm_bytes);
  s_status.physical_accounting_available = s_status.physical_bytes != UINT64_MAX;
  if (!s_status.physical_accounting_available) {
    set_error("db_wal_shm_size_unavailable");
    s_status.physical_cause_code = 2u;
  }
}

static void refresh_candidate_inventory_status(EdrEvidenceCacheStatus *st) {
  sqlite3_stmt *stmt = NULL;
  if (!st || !s_db ||
      sqlite3_prepare_v2(s_db,
                         "SELECT COUNT(*),COALESCE(MIN(event_time_ns),0) FROM p0_candidates;",
                         -1, &stmt, NULL) != SQLITE_OK) {
    return;
  }
  if (sqlite3_step(stmt) == SQLITE_ROW) {
    sqlite3_int64 rows = sqlite3_column_int64(stmt, 0);
    sqlite3_int64 oldest = sqlite3_column_int64(stmt, 1);
    st->p0_candidate_rows = rows > 0 ? (uint64_t)rows : 0u;
    st->oldest_p0_candidate_event_time_ns = oldest > 0 ? (int64_t)oldest : 0;
  }
  sqlite3_finalize(stmt);
}

static int db_size_over_limit(void) {
  if (!s_status.path[0] || s_status.max_db_mb == 0u) {
    return 0;
  }
  refresh_db_size_status();
  if (!s_status.physical_accounting_available) return -1;
  uint64_t limit = (uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL;
  uint64_t total = edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes);
  return limit > 0u && total > limit;
}

/* This snapshot runs once per cache open, before independent diagnostic
 * writes can change the DB/WAL sizes. Page allocation includes SQLite
 * metadata and indexes. It says nothing about evidence retention status. */
static void record_first_db_wal_refusal(int candidate) {
  sqlite3_stmt *st = NULL;
  s_status.first_db_wal_refusal.owner = candidate ? 1u : 2u;
  s_status.first_db_wal_refusal.observed_unix_ms = now_unix_ns() / 1000000LL;
  s_status.first_db_wal_refusal.db_bytes = s_status.db_bytes;
  s_status.first_db_wal_refusal.wal_bytes = s_status.wal_bytes;
  if (s_db && sqlite3_prepare_v2(s_db,
      "SELECT page_count,freelist_count,page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;",
      -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW) {
    sqlite3_int64 pages = sqlite3_column_int64(st, 0);
    sqlite3_int64 free_pages = sqlite3_column_int64(st, 1);
    sqlite3_int64 page_size = sqlite3_column_int64(st, 2);
    if (free_pages >= 0 && pages >= free_pages && page_size > 0 &&
        (uint64_t)pages <= UINT64_MAX / (uint64_t)page_size) {
      s_status.first_db_wal_refusal.page_accounting_available = 1u;
      s_status.first_db_wal_refusal.allocated_nonfreelist_bytes =
          (uint64_t)(pages - free_pages) * (uint64_t)page_size;
      s_status.first_db_wal_refusal.freelist_bytes =
          (uint64_t)free_pages * (uint64_t)page_size;
    }
  }
  sqlite3_finalize(st);
}

static uint64_t sqlite_capacity_live_target(void) {
  uint64_t limit = (uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL;
  uint64_t headroom = limit / 16u;
  if (headroom > 8u * 1024u * 1024u) headroom = 8u * 1024u * 1024u;
  return limit - headroom;
}

static int sqlite_physical_write_allow(uint64_t payload_bytes) {
  EdrStoragePhysicalSnapshot snapshot={0};
  int overflow=payload_bytes>(UINT64_MAX-8u*1024u*1024u)/3u;
  int rc=overflow ? -2 : edr_storage_physical_admit(s_status.path,payload_bytes*3u+8u*1024u*1024u,0,&snapshot);
  if(rc) {
    set_capacity_cause(EDR_EVIDENCE_CAPACITY_PHYSICAL_GUARD, 0);
    set_error(overflow ? "physical_size_overflow" : snapshot.cause);
    ++s_status.db_budget_dropped;
    if(rc==-1) ++s_status.physical_refusals; else ++s_status.physical_guard_failures;
    s_status.physical_cause_code=overflow ? 3u : rc==-1 ? 1u : 2u;
    return 0;
  }
  return 1;
}


/* SQLite page accounting includes logical pages still present only in WAL.
 * A delete can dirty any existing index/overflow page, and a checkpoint can
 * extend the DB while its WAL must remain. Use a whole existing-page copy
 * plus the bounded slice envelope, then the common WAL/temp multiplier.
 * This deliberately may hold maintenance near the physical floor. */
static int sqlite_database_page_bytes(uint64_t *bytes, uint64_t *page_size) {
  sqlite3_stmt *st=NULL;
  int ok=sqlite3_prepare_v2(s_db,"SELECT page_count,page_size FROM pragma_page_count,pragma_page_size;",-1,&st,NULL)==SQLITE_OK &&
      sqlite3_step(st)==SQLITE_ROW;
  sqlite3_int64 pages=ok ? sqlite3_column_int64(st,0) : -1;
  sqlite3_int64 size=ok ? sqlite3_column_int64(st,1) : -1;
  sqlite3_finalize(st);
  if(pages<0 || size<=0 || (uint64_t)pages>UINT64_MAX/(uint64_t)size) {
    set_error("physical maintenance page accounting unavailable");
    ++s_status.physical_guard_failures; s_status.physical_cause_code=2u;
    return 0;
  }
  *bytes=(uint64_t)pages*(uint64_t)size;
  if(page_size) *page_size=(uint64_t)size;
  return 1;
}

static void sqlite_rollback_silent(void);

/* A requested page size on an already created database can be applied by a
 * later VACUUM. Finalize the size only inside a transaction whose SQLite
 * snapshot is still empty, before startup can reach any VACUUM. */
static int sqlite_initialize_page_size(uint64_t *logical, uint64_t *page_size, unsigned requested) {
  const char *pragma = requested == 2048u ? "PRAGMA main.page_size=2048;" : "PRAGMA main.page_size=4096;";
  if (exec_sql(pragma) != 0 || exec_sql("BEGIN;") != 0) return -1;
  if (!sqlite_database_page_bytes(logical, page_size)) goto failed;
  if (*logical || *page_size != requested) {
    set_error("evidence cache changed while selecting new SQLite page size");
    goto failed;
  }
  /* Persist only SQLite's existing default header value. A competing writer
   * that wins after the empty read can prevent the upgrade to a write lock. */
  if (exec_sql("PRAGMA main.user_version=0;") != 0 ||
      !sqlite_database_page_bytes(logical, page_size)) goto failed;
  if (*logical != requested || *page_size != requested) {
    set_error("new evidence cache could not establish requested SQLite page size");
    goto failed;
  }
  if (exec_sql("COMMIT;") == 0) return 0;
failed:
  sqlite_rollback_silent();
  return -1;
}

static int sqlite_database_write_allow(uint64_t work_bytes) {
  uint64_t current=0;
  if(!sqlite_database_page_bytes(&current,NULL)) return 0;
  return sqlite_physical_write_allow(current>UINT64_MAX-work_bytes ? UINT64_MAX : current+work_bytes);
}

/* A connection-local ceiling covers startup DDL/metadata before runtime
 * admission exists. It does not resize an already oversized database, count
 * physical WAL copies as logical pages, or replace the runtime budget owner.
 * Additive startup statements retain their existing transaction boundaries. */
static uint64_t sqlite_startup_page_ceiling(uint64_t budget_bytes,
    uint64_t current_pages, uint64_t page_size) {
  const uint64_t sqlite_max_pages = UINT64_C(0xfffffffe);
  if (page_size < 512u || page_size > 65536u || (page_size & (page_size - 1u)) ||
      current_pages > sqlite_max_pages) return 0u;
  uint64_t pages = budget_bytes / page_size;
  if (pages > sqlite_max_pages) pages = sqlite_max_pages;
  if (pages < current_pages) pages = current_pages;
  return pages;
}

static int sqlite_startup_max_pages(uint64_t requested, uint64_t *actual) {
  char sql[96]; sqlite3_stmt *st = NULL; int result = -1;
  snprintf(sql, sizeof(sql), "PRAGMA main.max_page_count=%llu;",
      (unsigned long long)requested);
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
      sqlite3_column_int64(st, 0) > 0) {
    *actual = (uint64_t)sqlite3_column_int64(st, 0);
    if (sqlite3_step(st) == SQLITE_DONE) result = 0;
  }
  sqlite3_finalize(st);
  if (result) set_error("evidence cache startup page-growth limit unavailable");
  return result;
}

static int sqlite_startup_page_limit(uint64_t logical_bytes, uint64_t page_size,
    uint64_t *previous) {
  uint64_t budget = (uint64_t)s_status.max_db_mb * UINT64_C(1048576), actual = 0u;
  if (!page_size || logical_bytes % page_size ||
      sqlite_startup_max_pages(0u, previous)) return -1;
  uint64_t ceiling = sqlite_startup_page_ceiling(budget, logical_bytes / page_size, page_size);
  if (ceiling > *previous) ceiling = *previous; /* Never raise an existing stricter ceiling. */
  if (!ceiling || sqlite_startup_max_pages(ceiling, &actual) || actual != ceiling) {
    set_error("evidence cache startup page-growth limit could not be installed");
    return -1;
  }
  return 0;
}

static uint64_t s_evidence_wal_page_size;
static int ordinary_history_dual_reclaim(void);
/* Guard the entire WAL even when a long reader pins more than the trigger
 * threshold. The threshold is neither a size limit nor a space reservation;
 * a fixed per-event allowance cannot authorize copying that entire backlog.
 * This callback runs after commit: refusal must never report a false failed
 * commit, and the already committed WAL remains the durable owner. */
static int sqlite_guarded_autocheckpoint(void *unused, sqlite3 *db, const char *name, int pages) {
  (void)unused;
#if defined(_WIN32)
  /* Bound usual 4 KiB checkpoint bursts to about 3 MiB of frames before
   * commit overshoot. Smaller bursts cost more syncs. Keep other page
   * sizes on the installed cadence. */
  if (pages < (s_evidence_wal_page_size == 4096u ? 768 : 1000)) return SQLITE_OK;
#else
  if (pages < 1000) return SQLITE_OK;
#endif
  uint64_t frame=s_evidence_wal_page_size+24u;
  if (!frame || (uint64_t)pages>(UINT64_MAX-32u)/frame ||
      !sqlite_physical_write_allow((uint64_t)pages*frame+32u)) return SQLITE_OK;
  int rc=sqlite3_wal_checkpoint_v2(db,name,SQLITE_CHECKPOINT_PASSIVE,NULL,NULL);
  if(rc!=SQLITE_OK) set_error("automatic evidence checkpoint deferred; committed WAL retained");
  return SQLITE_OK;
}

/* Cost manifest for the actual CREATE INDEX declarations in this owner and
 * evidence_context_store.c. The source contract test compares both sets.
 * Kind 0 always applies, 1 is the legacy context layout, 2 is compact. */
static const struct { const char *name, *table; unsigned layout; } startup_index_cost_manifest[] = {
    {"idx_command_fact_retirement", "artifacts", 0},
    {"idx_candidates_retention", "p0_candidates", 0},
    {"idx_candidates_window_recovery", "p0_candidates", 0},
    {"idx_candidates_query_scope_time", "p0_candidates", 0},
    {"idx_candidates_retention_value", "p0_candidates", 0},
    {"idx_candidates_subject_command", "p0_candidates", 0},
    {"idx_candidates_parent_command", "p0_candidates", 0},
    {"idx_candidates_retention_generation", "p0_candidates", 0},
    {"idx_artifacts_candidate_owner", "artifacts", 0},
    {"idx_candidates_retention_unknown_generation", "p0_candidates", 0},
    {"idx_artifacts_pmfe_retention", "artifacts", 0},
    {"idx_process_cache_parent", "process_cache", 0},
    {"idx_event_cache_ep_time", "event_cache", 0},
    {"idx_event_cache_pid_time", "event_cache", 0},
    {"idx_p0_candidates_ep_time", "p0_candidates", 0},
    {"idx_p0_candidates_pid_time", "p0_candidates", 0},
    {"idx_artifacts_ep_time", "artifacts", 0},
    {"idx_artifacts_pmfe_state_created", "artifacts", 0},
    {"idx_file_evidence_sha", "file_evidence", 0},
    {"idx_process_cache_retention", "process_cache", 0},
    {"idx_file_evidence_retention", "file_evidence", 0},
    {"idx_network_ioc_retention", "network_ioc", 0},
    {"idx_registry_evidence_retention", "registry_evidence", 0},
    {"idx_command_results_retention", "command_results", 0},
    {"idx_artifacts_pmfe_terminal_retention", "artifacts", 0},
    {"idx_context_retirement_phase", "context_retirement_progress", 0},
    {"idx_context_facts_ep_time", "context_facts", 1},
    {"idx_candidate_context_refs_candidate", "candidate_context_refs", 1},
    {"idx_candidate_context_refs_fact", "candidate_context_refs", 1},
    {"idx_compact_context_candidate_time", "compact_context_refs", 2},
    {"idx_compact_context_fact", "compact_context_refs", 2},
    {"idx_compact_context_time", "compact_context_refs", 2},
    {"idx_owner_ranges_owner", "compact_context_owner_ranges", 3},
    {"idx_owner_ranges_fact", "compact_context_owner_ranges", 3},
    {"idx_owner_ranges_time", "compact_context_owner_ranges", 3},
};

static int sqlite_startup_probe_cancel(void *deadline) {
  return evidence_cache_clock_ns() >= *(const uint64_t *)deadline;
}

static int sqlite_startup_schema_write_allow(void) {
  sqlite3_stmt *st=NULL; uint64_t current=0,growth=0;
  uint64_t inventory[sizeof(startup_index_cost_manifest)/sizeof(startup_index_cost_manifest[0])]={0};
  unsigned char measured[sizeof(startup_index_cost_manifest)/sizeof(startup_index_cost_manifest[0])]={0};
  if(!sqlite_database_page_bytes(&current,NULL)) return 0;
  growth=current;
  uint64_t deadline=evidence_cache_clock_ns()+10000000000ULL;
  sqlite3_progress_handler(s_db,10000,sqlite_startup_probe_cancel,&deadline);
  for(unsigned i=0;i<sizeof(startup_index_cost_manifest)/sizeof(startup_index_cost_manifest[0]);++i) {
    unsigned layout=startup_index_cost_manifest[i].layout;
    if((layout==1u && s_context_store.format) ||
       (layout==2u && !s_context_store.format) ||
       (layout==3u && s_context_store.format<3)) continue;
    if(sqlite3_prepare_v2(s_db,"SELECT 1 FROM sqlite_master WHERE type='index' AND name=?1;",-1,&st,NULL)!=SQLITE_OK ||
        sqlite3_bind_text(st,1,startup_index_cost_manifest[i].name,-1,SQLITE_STATIC)!=SQLITE_OK) goto failed;
    int rc=sqlite3_step(st);
    sqlite3_finalize(st);st=NULL;
    if(rc==SQLITE_ROW) continue;
    if(rc!=SQLITE_DONE) goto failed;
    unsigned owner=i;
    for(unsigned j=0;j<i;++j) if(measured[j] && !strcmp(startup_index_cost_manifest[j].table,startup_index_cost_manifest[i].table)) {owner=j;break;}
    if(!measured[owner]) {
      if(!edr_context_store_index_inventory(s_db,startup_index_cost_manifest[i].table,&inventory[owner])) goto failed;
      measured[owner]=1;
    }
    /* Twice the entire source row inventory, including 128 bytes/row and
     * 16/column serialization allowance, covers a sparse B-tree index whose
     * keys are a subset of those rows. Do not charge unrelated blob tables. */
    if(inventory[owner]>(UINT64_MAX-growth)/2u) goto overflow;
    growth+=inventory[owner]*2u;
  }
  sqlite3_progress_handler(s_db,0,NULL,NULL);
  if(growth>UINT64_MAX-EDR_EVIDENCE_MANIFEST_MAX_BYTES) return sqlite_physical_write_allow(UINT64_MAX);
  return sqlite_physical_write_allow(growth+EDR_EVIDENCE_MANIFEST_MAX_BYTES);
overflow:
  sqlite3_progress_handler(s_db,0,NULL,NULL);
  return sqlite_physical_write_allow(UINT64_MAX);
failed:
  sqlite3_finalize(st);sqlite3_progress_handler(s_db,0,NULL,NULL);
  set_error("physical startup index accounting failed or exceeded 10s; existing cache preserved");
  ++s_status.physical_guard_failures; s_status.physical_cause_code=2u; return 0;
}

static int sqlite_maintenance_checkpoint(int mode);

static int sqlite_candidate_exists(const char *candidate_id);

static int sqlite_size_budget_allow_candidate(int allow_retirement, const char *candidate_id) {
  set_capacity_cause(EDR_EVIDENCE_CAPACITY_UNKNOWN, 0);
  if (!sqlite_physical_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return 0;
  int size_state = db_size_over_limit();
  if (size_state < 0) return 0; /* Uncertainty is not pressure/permission to GC. */
  if (!size_state) {
    s_last_capacity_failure_ns = 0u;
    return 1;
  }
  /* Automatic checkpoint can leave a large, reusable WAL allocation behind.
   * The cleanup target is not an admission cap: normal database growth past
   * that target must still allow WAL reset while the database fits the hard
   * cap. An active reader can prevent reset; physical admission still wins. */
  uint64_t limit = (uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL;
  if (s_status.db_bytes < limit) {
    if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return 0;
    int rc = sqlite3_wal_checkpoint_v2(s_db, NULL, SQLITE_CHECKPOINT_TRUNCATE,
                                      NULL, NULL);
    if (rc != SQLITE_OK) {
      set_capacity_cause((rc & 0xff) == SQLITE_BUSY || (rc & 0xff) == SQLITE_LOCKED
          ? EDR_EVIDENCE_CAPACITY_WAL_BUSY : EDR_EVIDENCE_CAPACITY_WAL_ERROR, rc);
      char error[128];
      snprintf(error, sizeof(error), "evidence cache WAL reset blocked or failed: sqlite rc=%d", rc);
      set_error(error);
      s_status.db_budget_dropped++;
      return 0;
    }
    size_state = db_size_over_limit();
    if (size_state < 0) return 0;
    if (!size_state) {
      s_last_capacity_failure_ns = 0u;
      return 1;
    }
  }
  uint64_t now = edr_monotonic_ns();
  /* Damp repeated failures, not successful reclamation. A fast writer can
   * refill the recovered space within ten seconds; rejecting it merely because
   * the previous cleanup succeeded recently turns throughput gains into loss. */
  /* An existing candidate update must not retire its own owner or dependencies
   * to make room, then recreate them through the upsert. It can reset a reusable
   * WAL above, but otherwise refuses until normal maintenance frees space. */
  if (allow_retirement && (s_last_capacity_failure_ns == 0u ||
      now - s_last_capacity_failure_ns >= 10000000000ULL)) {
    if (candidate_id) {
      int exact = sqlite_candidate_exists(candidate_id);
      if (exact < 0) return 0;
      if (exact) goto full;
    }
    set_capacity_cause(EDR_EVIDENCE_CAPACITY_MAINTENANCE_FAILED, 0);
    int maintenance_result = sqlite_maintenance(0);
    size_state = db_size_over_limit();
    if (size_state < 0) return 0;
    if (!size_state) {
      s_maintenance_reclaim_pages = 0u;
      s_last_capacity_failure_ns = 0u;
      return 1;
    }
    s_last_capacity_failure_ns = edr_monotonic_ns();
    if (maintenance_result != 0) {
      /* Keep the actionable maintenance cause instead of replacing it with
       * a generic full-cache message. Physical admission remains binding. */
      s_status.db_budget_dropped++;
      return 0;
    }
  }
full:
  s_status.db_budget_dropped++;
  set_capacity_cause(EDR_EVIDENCE_CAPACITY_DB_WAL_LIMIT, 0);
  set_error("evidence cache size budget exceeded");
  return 0;
}

static int sqlite_size_budget_allow_mode(int allow_retirement) {
  return sqlite_size_budget_allow_candidate(allow_retirement, NULL);
}

static int sqlite_size_budget_allow(void) {
  return sqlite_size_budget_allow_mode(1);
}

typedef struct {
  uint32_t base;
  uint32_t ordinary_context;
} EvidenceWriteBudgetLimits;

static EvidenceWriteBudgetLimits sqlite_write_budget_limits(void) {
  EvidenceWriteBudgetLimits limits;
  memset(&limits, 0, sizeof(limits));
  limits.base = env_u32_clamped("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN",
                                80u, 0u, 100000u);
  if (limits.base == 0u) {
    return limits;
  }
  /* Count changed source transactions, not their candidate fanout or physical
   * SQLite statements. Generic FILE_READ context remains best effort and gets
   * half the compatible base budget. Action/ancestry context is not rejected
   * solely by a fixed per-minute count; it remains bounded by context windows,
   * database capacity/retention, and atomic SQLite transaction outcomes. */
  limits.ordinary_context = env_u32_clamped(
      "EDR_EVIDENCE_CACHE_ORDINARY_CONTEXT_WRITE_BUDGET_PER_MIN",
      limits.base / 2u ? limits.base / 2u : 1u, 1u, 100000u);
  return limits;
}

static int sqlite_write_budget_allow(uint32_t units, EvidenceWriteClass write_class,
                                     uint32_t *reservation) {
  /* This budget protects work performed now.  Event time is attacker- and
   * transport-influenced and may arrive late or out of order; using it here
   * allowed an older event to reset the live write budget backwards. */
  if (reservation) *reservation = 0u;
  int64_t minute = (now_unix_ns() / 1000000000LL) / 60LL;
  if (minute != s_write_budget_minute) {
    s_write_budget_minute = minute;
    s_write_budget_count = 0u;
    s_write_budget_ordinary_context_count = 0u;
  }
  if (write_class == EVIDENCE_WRITE_CRITICAL_CONTEXT) {
    return 1;
  }
  EvidenceWriteBudgetLimits limits = sqlite_write_budget_limits();
  if (limits.base == 0u) {
    return 1;
  }
  if (units == 0u) {
    units = 1u;
  }
  if (write_class != EVIDENCE_WRITE_ORDINARY_CONTEXT ||
      s_write_budget_ordinary_context_count >= limits.ordinary_context ||
      units > limits.ordinary_context - s_write_budget_ordinary_context_count) {
    s_status.write_budget_dropped++;
    s_status.write_budget_context_dropped++;
    if (write_class == EVIDENCE_WRITE_ORDINARY_CONTEXT) {
      s_status.write_budget_ordinary_context_dropped++;
      set_error("evidence cache ordinary context write budget exceeded");
    } else {
      set_error("evidence cache invalid context write class");
    }
    return 0;
  }
  s_write_budget_count += units;
  s_write_budget_ordinary_context_count += units;
  if (reservation) *reservation = units;
  return 1;
}

/* Release only a reservation actually made in this bucket. */
static void sqlite_write_budget_release(uint32_t units, int64_t minute) {
  if (minute == s_write_budget_minute && s_write_budget_count >= units &&
      s_write_budget_ordinary_context_count >= units) {
    s_write_budget_count -= units;
    s_write_budget_ordinary_context_count -= units;
  }
}

static void sqlite_context_rollback_settled(void) {
  sqlite_write_budget_release(s_context_rollback.reserved_units,
                              s_context_rollback.budget_minute);
  memset(&s_context_rollback, 0, sizeof(s_context_rollback));
}

static int sqlite_recover_context_rollback(void) {
  sqlite3 *db = s_context_rollback.db;
  if (!sqlite3_get_autocommit(db)) (void)sqlite3_exec(db, "ROLLBACK;", NULL, NULL, NULL);
  if (!sqlite3_get_autocommit(db)) return -1;
  sqlite_context_rollback_settled();
  s_context_store.db = s_db = db;
  s_status.db_open = 1;
  return 0;
}

static void bind_text(sqlite3_stmt *st, int idx, const char *s) {
  sqlite3_bind_text(st, idx, s ? s : "", -1, SQLITE_TRANSIENT);
}

static void hydrate_process_command(ProcSlot *p) {
  sqlite3_stmt *st = NULL;
  char start[32], birth[32];
  if (!s_db || !p || !generation_bound(&p->generation)) return;
  sqlite_u64_decimal(p->generation.process_start_key, start);
  sqlite_u64_decimal(p->generation.creation_filetime_100ns, birth);
  if (sqlite3_prepare_v2(s_db,
      "SELECT cmdline,cmdline_truncated_fields FROM process_cache WHERE "
      "endpoint_id=? AND tenant_id=? AND pid=? AND process_start_key=? "
      "AND process_creation_filetime_100ns=?;", -1, &st, NULL) != SQLITE_OK) {
    set_error("prepare durable command hydration failed");
    return;
  }
  bind_text(st, 1, p->endpoint_id); bind_text(st, 2, p->tenant_id);
  sqlite3_bind_int64(st, 3, p->pid);
  bind_text(st, 4, start); bind_text(st, 5, birth);
  int rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) {
    const char *fields = (const char *)sqlite3_column_text(st, 1);
    const int exact = copy_s(p->cmdline, sizeof(p->cmdline),
                             (const char *)sqlite3_column_text(st, 0));
    copy_s(p->cmdline_truncated_fields, sizeof(p->cmdline_truncated_fields),
           fields ? fields : "source.cmdline_quality_unknown");
    if (!exact) source_field_list_append(p->cmdline_truncated_fields,
        sizeof(p->cmdline_truncated_fields), "source.cmdline");
  } else if (rc != SQLITE_DONE) {
    set_error("read durable command hydration failed");
  }
  sqlite3_finalize(st);
}

/* Persist the same conservative late-parent repair used by the hot cache.
 * Every child row is revalidated against the process-tree interval at that
 * child's immutable creation time; PPID alone is never authority.  Parent
 * tuple and display fields are updated by one statement in one observation
 * transaction, so a restart cannot expose a mixed old/new edge. */
static int repair_child_parent_edges_sqlite(
    const EdrBehaviorRecord *parent,
    const EvidenceProcessGeneration *parent_generation) {
  static const char *select_sql =
      "SELECT pid,process_start_key,process_creation_filetime_100ns,"
      "parent_process_start_key,parent_process_creation_filetime_100ns "
      "FROM process_cache WHERE endpoint_id=? AND ppid=? AND pid<>? AND parent_pid_state IN (0,1) "
      "AND COALESCE(parent_process_generation_source,'')<>'parent_generation_conflict';";
  static const char *update_sql =
      "UPDATE process_cache SET parent_process_start_key=?,"
      "parent_process_creation_filetime_100ns=?,"
      "parent_process_generation_source=?,parent_name=?,parent_path=? "
      "WHERE endpoint_id=? AND pid=? AND ppid=? AND process_start_key=? "
      "AND process_creation_filetime_100ns=? AND parent_pid_state IN (0,1);";
  sqlite3_stmt *select_st = NULL;
  sqlite3_stmt *update_st = NULL;
  char parent_start_key[32];
  char parent_creation[32];
  int step_rc;
  int result = -1;
  int transaction_started = 0;

  if (!s_db || !parent || !generation_bound(parent_generation) ||
      parent->pid == 0u || parent->type != EDR_EVENT_PROCESS_CREATE ||
      !edr_process_create_is_lifecycle_authoritative(parent)) {
    return 0;
  }
  /* Identity observations need not be detection candidates. Repair existing
   * durable child rows on the observation path without persisting every
   * ordinary parent as a new candidate or fabricating high-priority context. */
  if (exec_sql("BEGIN IMMEDIATE;") != 0) return -1;
  transaction_started = 1;
  if (sqlite3_prepare_v2(s_db, select_sql, -1, &select_st, NULL) !=
      SQLITE_OK) {
    set_error("prepare durable child parent repair scan failed");
    goto done;
  }
  if (sqlite3_prepare_v2(s_db, update_sql, -1, &update_st, NULL) !=
      SQLITE_OK) {
    set_error("prepare durable child parent repair update failed");
    goto done;
  }
  bind_text(select_st, 1, parent->endpoint_id);
  sqlite3_bind_int64(select_st, 2, (sqlite3_int64)parent->pid);
  sqlite3_bind_int64(select_st, 3, (sqlite3_int64)parent->pid);
  sqlite_u64_decimal(parent_generation->process_start_key, parent_start_key);
  sqlite_u64_decimal(parent_generation->creation_filetime_100ns,
                     parent_creation);

  while ((step_rc = sqlite3_step(select_st)) == SQLITE_ROW) {
    const uint32_t child_pid = (uint32_t)sqlite3_column_int64(select_st, 0);
    const char *child_start_text =
        (const char *)sqlite3_column_text(select_st, 1);
    const char *child_creation_text =
        (const char *)sqlite3_column_text(select_st, 2);
    const char *old_parent_start_text =
        (const char *)sqlite3_column_text(select_st, 3);
    const char *old_parent_creation_text =
        (const char *)sqlite3_column_text(select_st, 4);
    uint64_t child_start_key = 0u;
    uint64_t child_creation = 0u;
    uint64_t old_parent_start_key = 0u;
    uint64_t old_parent_creation = 0u;
    uint64_t child_birth_ns = 0u;
    ProcessTreeEntry selected;
    const int old_parent_bound =
        sqlite_decimal_u64(old_parent_start_text, &old_parent_start_key) &&
        sqlite_decimal_u64(old_parent_creation_text, &old_parent_creation);

    if (!sqlite_decimal_u64(child_start_text, &child_start_key) ||
        !sqlite_decimal_u64(child_creation_text, &child_creation) ||
        parent_generation->creation_filetime_100ns > child_creation ||
        !generation_birth_unix_ns(child_creation, &child_birth_ns) ||
        edr_pt_cache_snapshot_parent_at(parent->pid, child_birth_ns, &selected) != 0 ||
        selected.process_start_key != parent_generation->process_start_key ||
        selected.creation_filetime_100ns !=
            parent_generation->creation_filetime_100ns) {
      continue;
    }
    if (old_parent_bound &&
        (old_parent_start_key != parent_generation->process_start_key ||
         old_parent_creation !=
             parent_generation->creation_filetime_100ns) &&
        parent_generation->creation_filetime_100ns <= old_parent_creation) {
      continue;
    }

    sqlite3_reset(update_st);
    sqlite3_clear_bindings(update_st);
    bind_text(update_st, 1, parent_start_key);
    bind_text(update_st, 2, parent_creation);
    bind_text(update_st, 3, "verified_late_child_birth_parent_snapshot");
    bind_text(update_st, 4, selected.process_name);
    bind_text(update_st, 5, selected.exe_path);
    bind_text(update_st, 6, parent->endpoint_id);
    sqlite3_bind_int64(update_st, 7, (sqlite3_int64)child_pid);
    sqlite3_bind_int64(update_st, 8, (sqlite3_int64)parent->pid);
    bind_text(update_st, 9, child_start_text);
    bind_text(update_st, 10, child_creation_text);
    if (sqlite3_step(update_st) != SQLITE_DONE) {
      set_error("durable child parent repair update failed");
      goto done;
    }
  }
  if (step_rc != SQLITE_DONE) {
    set_error("durable child parent repair scan failed");
    goto done;
  }
  if (exec_sql("COMMIT;") != 0) goto done;
  transaction_started = 0;
  result = 0;

done:
  sqlite3_finalize(update_st);
  sqlite3_finalize(select_st);
  if (transaction_started) {
    char *error = NULL;
    (void)sqlite3_exec(s_db,"ROLLBACK;",NULL,NULL,&error);
    sqlite3_free(error);
  }
  return result;
}

static int upsert_process_sqlite(const EdrBehaviorRecord *r) {
  EvidenceProcessGeneration generation;
  EvidenceProcessGeneration parent_generation;
  ProcessTreeEntry parent_snapshot;
  char start_key[32], creation[32], parent_start_key[32], parent_creation[32];
  int parent_known;
  int preserve_stronger_identity = 0;
  int replace_command = 1;
  uint32_t durable_ppid = r->ppid;
  uint8_t durable_parent_state = edr_parent_pid_effective_state(r->ppid, r->parent_pid_state);
  char command_fields[64];
  if (!s_db || !should_update_process_cache(r) ||
      !record_process_generation(r, &generation)) {
    /* Unknown PID-only metadata is never durable authority. It may remain in
     * the bounded in-memory display cache, but must not overwrite a known
     * restarted lifetime in SQLite. */
    return 0;
  }
  const int linux_exec = linux_exec_observation(r) && edr_process_create_is_lifecycle_authoritative(r);
  if (!sqlite_physical_write_allow(sizeof(*r))) return -1;
  parent_known = record_parent_snapshot(r, &parent_snapshot);
  command_record_provenance(r, command_fields);
  memset(&parent_generation, 0, sizeof(parent_generation));
  if (parent_known) {
    parent_generation.process_start_key = parent_snapshot.process_start_key;
    parent_generation.creation_filetime_100ns =
        parent_snapshot.creation_filetime_100ns;
    parent_generation.start_time_ns = parent_snapshot.start_time_ns;
  }
  sqlite_u64_decimal(generation.process_start_key, start_key);
  sqlite_u64_decimal(generation.creation_filetime_100ns, creation);
  if (parent_known) {
    sqlite_u64_decimal(parent_generation.process_start_key, parent_start_key);
    sqlite_u64_decimal(parent_generation.creation_filetime_100ns, parent_creation);
  } else {
    parent_start_key[0] = '\0';
    parent_creation[0] = '\0';
  }
  {
    const char *identity_sql =
        "SELECT identity_quality,cmdline,cmdline_truncated_fields,ppid,parent_pid_state,last_seen_ns FROM process_cache WHERE endpoint_id=? AND pid=? "
        "AND process_start_key=? AND process_creation_filetime_100ns=? AND tenant_id=? LIMIT 1;";
    sqlite3_stmt *identity_st = cache_stmt_get(&s_cached_stmts.proc_identity, identity_sql);
    if (!identity_st) {
      set_error("prepare process_cache identity quality failed");
      return -1;
    }
    bind_text(identity_st, 1, r->endpoint_id);
    sqlite3_bind_int64(identity_st, 2, (sqlite3_int64)r->pid);
    bind_text(identity_st, 3, start_key);
    bind_text(identity_st, 4, creation);
    bind_text(identity_st, 5, r->tenant_id);
    int read_rc = sqlite3_step(identity_st);
    if (read_rc == SQLITE_ROW) {
      if ((!strcmp(r->syscall_sensor, "ebpf") || !strcmp(r->syscall_sensor, "auditd")) && (r->event_time_ns <= 0 || r->event_time_ns < sqlite3_column_int64(identity_st, 5))) {
        cache_stmt_release(identity_st);
        return 0;
      }
      uint32_t previous_ppid = (uint32_t)sqlite3_column_int64(identity_st, 3);
      uint8_t previous_state = (uint8_t)sqlite3_column_int(identity_st, 4);
      edr_parent_pid_merge(&previous_ppid, &previous_state, durable_ppid, durable_parent_state);
      durable_ppid = previous_ppid;
      durable_parent_state = previous_state;
      const char *current_quality =
          (const char *)sqlite3_column_text(identity_st, 0);
      preserve_stronger_identity =
          identity_quality_rank(current_quality) >
          identity_quality_rank(r->identity_quality);
      replace_command = linux_exec || command_fact_should_replace(
          (const char *)sqlite3_column_text(identity_st, 1),
          (const char *)sqlite3_column_text(identity_st, 2), r->cmdline, command_fields);
    } else if (read_rc != SQLITE_DONE) {
      set_error("read process_cache field quality failed");
      cache_stmt_release(identity_st);
      return -1;
    }
    cache_stmt_release(identity_st);
  }
  const char *sql =
      "INSERT INTO process_cache(endpoint_id,tenant_id,pid,ppid,name,path,cmdline,parent_name,parent_path,"
      "first_seen_ns,last_seen_ns,process_start_key,process_creation_filetime_100ns,"
      "process_generation_source,parent_process_start_key,parent_process_creation_filetime_100ns,"
      "parent_process_generation_source,username,domain,user_sid,logon_id,identity_source,"
      "identity_quality,exe_hash,cmdline_truncated_fields,parent_pid_state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?27) "
      "ON CONFLICT(endpoint_id,pid) DO UPDATE SET parent_pid_state=excluded.parent_pid_state,"
      "tenant_id=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.tenant_id WHEN excluded.tenant_id<>'' THEN excluded.tenant_id ELSE process_cache.tenant_id END,"
      "ppid=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.ppid WHEN excluded.ppid<>0 THEN excluded.ppid ELSE process_cache.ppid END,"
      "name=CASE WHEN ?28 OR process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.name WHEN excluded.name<>'' THEN excluded.name ELSE process_cache.name END,"
      "path=CASE WHEN ?28 OR process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.path WHEN excluded.path<>'' THEN excluded.path ELSE process_cache.path END,"
      "cmdline=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.cmdline WHEN ?26 THEN excluded.cmdline ELSE process_cache.cmdline END,"
      "cmdline_truncated_fields=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.cmdline_truncated_fields WHEN ?26 THEN excluded.cmdline_truncated_fields "
      "ELSE process_cache.cmdline_truncated_fields END,"
      "parent_name=CASE WHEN excluded.parent_pid_state IN (3,4) OR excluded.parent_process_generation_source='parent_generation_conflict' THEN '' WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns OR "
      "(excluded.ppid<>0 AND process_cache.ppid IS NOT excluded.ppid) OR "
      "(excluded.parent_process_start_key<>'' AND (process_cache.ppid IS NOT excluded.ppid OR "
      "process_cache.parent_process_start_key IS NOT excluded.parent_process_start_key OR "
      "process_cache.parent_process_creation_filetime_100ns IS NOT excluded.parent_process_creation_filetime_100ns)) "
      "THEN excluded.parent_name WHEN excluded.parent_name<>'' THEN excluded.parent_name ELSE process_cache.parent_name END,"
      "parent_path=CASE WHEN excluded.parent_pid_state IN (3,4) OR excluded.parent_process_generation_source='parent_generation_conflict' THEN '' WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns OR "
      "(excluded.ppid<>0 AND process_cache.ppid IS NOT excluded.ppid) OR "
      "(excluded.parent_process_start_key<>'' AND (process_cache.ppid IS NOT excluded.ppid OR "
      "process_cache.parent_process_start_key IS NOT excluded.parent_process_start_key OR "
      "process_cache.parent_process_creation_filetime_100ns IS NOT excluded.parent_process_creation_filetime_100ns)) "
      "THEN excluded.parent_path WHEN excluded.parent_path<>'' THEN excluded.parent_path ELSE process_cache.parent_path END,"
      "first_seen_ns=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.first_seen_ns ELSE MIN(process_cache.first_seen_ns,excluded.first_seen_ns) END,"
      "last_seen_ns=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns "
      "THEN excluded.last_seen_ns ELSE MAX(process_cache.last_seen_ns,excluded.last_seen_ns) END,"
      "process_start_key=excluded.process_start_key,"
      "process_creation_filetime_100ns=excluded.process_creation_filetime_100ns,"
      "process_generation_source=CASE WHEN excluded.process_generation_source<>'' THEN "
      "excluded.process_generation_source ELSE process_cache.process_generation_source END,"
      "parent_process_start_key=CASE WHEN excluded.parent_pid_state IN (3,4) THEN '' WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns OR "
      "(excluded.ppid<>0 AND process_cache.ppid IS NOT excluded.ppid) OR "
      "excluded.parent_process_start_key<>'' THEN excluded.parent_process_start_key ELSE process_cache.parent_process_start_key END,"
      "parent_process_creation_filetime_100ns=CASE WHEN excluded.parent_pid_state IN (3,4) THEN '' WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns OR "
      "(excluded.ppid<>0 AND process_cache.ppid IS NOT excluded.ppid) OR "
      "excluded.parent_process_start_key<>'' THEN excluded.parent_process_creation_filetime_100ns ELSE process_cache.parent_process_creation_filetime_100ns END,"
      "parent_process_generation_source=CASE WHEN excluded.parent_pid_state IN (3,4) THEN '' WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR "
      "process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns OR "
      "(excluded.ppid<>0 AND process_cache.ppid IS NOT excluded.ppid) OR "
      "excluded.parent_process_start_key<>'' OR excluded.parent_process_generation_source='parent_generation_conflict' THEN excluded.parent_process_generation_source ELSE process_cache.parent_process_generation_source END,"
      "username=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.username WHEN excluded.username<>'' THEN excluded.username ELSE process_cache.username END,"
      "domain=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.domain WHEN excluded.domain<>'' THEN excluded.domain ELSE process_cache.domain END,"
      "user_sid=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.user_sid WHEN excluded.user_sid<>'' THEN excluded.user_sid ELSE process_cache.user_sid END,"
      "logon_id=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.logon_id WHEN excluded.logon_id<>'' THEN excluded.logon_id ELSE process_cache.logon_id END,"
      "identity_source=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.identity_source WHEN excluded.identity_source<>'' THEN excluded.identity_source ELSE process_cache.identity_source END,"
      "identity_quality=CASE WHEN process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.identity_quality WHEN excluded.identity_quality<>'' THEN excluded.identity_quality ELSE process_cache.identity_quality END,"
      "exe_hash=CASE WHEN ?28 OR process_cache.process_start_key IS NOT excluded.process_start_key OR process_cache.process_creation_filetime_100ns IS NOT excluded.process_creation_filetime_100ns THEN excluded.exe_hash WHEN excluded.exe_hash<>'' THEN excluded.exe_hash ELSE process_cache.exe_hash END "
      "WHERE process_cache.process_start_key IS NULL OR process_cache.process_start_key='' OR "
      "process_cache.process_creation_filetime_100ns IS NULL OR "
      "process_cache.process_creation_filetime_100ns='' OR "
      "(process_cache.process_start_key=excluded.process_start_key AND "
      "process_cache.process_creation_filetime_100ns=excluded.process_creation_filetime_100ns) OR "
      "excluded.last_seen_ns>process_cache.last_seen_ns;";
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.upsert_process, sql);
  if (!st) {
    set_error("prepare process_cache failed");
    return -1;
  }
  int64_t ts = record_time_ns(r);
  bind_text(st, 1, r->endpoint_id);
  bind_text(st, 2, r->tenant_id);
  sqlite3_bind_int64(st, 3, (sqlite3_int64)r->pid);
  sqlite3_bind_int64(st, 4, (sqlite3_int64)durable_ppid);
  bind_text(st, 5, r->process_name);
  bind_text(st, 6, r->exe_path);
  bind_text(st, 7, r->cmdline);
  if (durable_parent_state == EDR_PARENT_PID_CONFLICT || durable_parent_state == EDR_PARENT_PID_INVALID) {
    parent_known = 0;
    parent_start_key[0] = parent_creation[0] = '\0';
  }
  /* Parent display and generation must come from one child-birth snapshot.
   * Never persist a newly recomputed tuple beside stale fields carried by an
   * earlier record revision. */
  bind_text(st, 8, durable_parent_state != EDR_PARENT_PID_CONFLICT && durable_parent_state != EDR_PARENT_PID_INVALID ? (parent_known ? parent_snapshot.process_name : r->parent_name) : "");
  bind_text(st, 9, durable_parent_state != EDR_PARENT_PID_CONFLICT && durable_parent_state != EDR_PARENT_PID_INVALID ? (parent_known ? parent_snapshot.exe_path : r->parent_path) : "");
  sqlite3_bind_int64(st, 10, (sqlite3_int64)ts);
  sqlite3_bind_int64(st, 11, (sqlite3_int64)ts);
  bind_text(st, 12, start_key);
  bind_text(st, 13, creation);
  bind_text(st, 14, record_process_generation_source(r));
  bind_text(st, 15, parent_start_key);
  bind_text(st, 16, parent_creation);
  bind_text(st, 17, strcmp(r->parent_resolution_source, "parent_generation_conflict") == 0
                        ? "parent_generation_conflict"
                        : parent_known ? record_parent_generation_source(r) : "");
  bind_text(st, 18, preserve_stronger_identity ? "" : r->username);
  bind_text(st, 19, preserve_stronger_identity ? "" : r->domain);
  bind_text(st, 20, preserve_stronger_identity ? "" : r->user_sid);
  bind_text(st, 21, preserve_stronger_identity ? "" : r->logon_id);
  bind_text(st, 22, preserve_stronger_identity ? "" : r->identity_source);
  bind_text(st, 23, preserve_stronger_identity ? "" : r->identity_quality);
  bind_text(st, 24, edr_behavior_image_hash(r));
  bind_text(st, 25, command_fields);
  sqlite3_bind_int(st, 26, replace_command);
  sqlite3_bind_int(st, 27, durable_parent_state);
  sqlite3_bind_int(st, 28, linux_exec);
  int rc = sqlite3_step(st);
  if (rc != SQLITE_DONE) {
    set_error("upsert process_cache failed");
  }
  cache_stmt_release(st);
  return rc == SQLITE_DONE ? 0 : -1;
}

static int upsert_file_sqlite(const EdrBehaviorRecord *r) {
  if (!s_db || !r) return 0;
  const char *path = edr_behavior_event_path(r);
  if (!path[0]) return 0;
  /* A script observation supplies no file digest for this legacy index.
   * Even an empty upsert would erase an existing digest at the same path. */
  if (r->type == EDR_EVENT_SCRIPT_POWERSHELL) return 0;
  const char *sql =
      "INSERT INTO file_evidence(endpoint_id,path,sha256,pid,last_seen_ns) VALUES(?,?,?,?,?) "
      "ON CONFLICT(endpoint_id,path) DO UPDATE SET sha256=excluded.sha256,pid=excluded.pid,"
      "last_seen_ns=excluded.last_seen_ns;";
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.upsert_file, sql);
  if (!st) {
    set_error("prepare file_evidence failed");
    return -1;
  }
  bind_text(st, 1, r->endpoint_id);
  bind_text(st, 2, path);
  bind_text(st, 3, r->exe_hash);
  sqlite3_bind_int64(st, 4, (sqlite3_int64)r->pid);
  sqlite3_bind_int64(st, 5, (sqlite3_int64)record_time_ns(r));
  int rc = sqlite3_step(st);
  if (rc != SQLITE_DONE) {
    set_error("upsert file_evidence failed");
  }
  cache_stmt_release(st);
  return rc == SQLITE_DONE ? 0 : -1;
}

static int upsert_network_sqlite(const EdrBehaviorRecord *r) {
  if (!s_db || !r || (!r->net_dst[0] && !r->dns_query[0])) {
    return 0;
  }
  const char *sql =
      "INSERT INTO network_ioc(endpoint_id,remote_ip,remote_url,dst_port,pid,last_seen_ns) "
      "VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(endpoint_id,remote_ip,remote_url,dst_port,pid) DO UPDATE SET "
      "last_seen_ns=excluded.last_seen_ns;";
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.upsert_network, sql);
  if (!st) {
    set_error("prepare network_ioc failed");
    return -1;
  }
  bind_text(st, 1, r->endpoint_id);
  bind_text(st, 2, r->net_dst);
  bind_text(st, 3, r->dns_query);
  sqlite3_bind_int64(st, 4, (sqlite3_int64)r->net_dport);
  sqlite3_bind_int64(st, 5, (sqlite3_int64)r->pid);
  sqlite3_bind_int64(st, 6, (sqlite3_int64)record_time_ns(r));
  int rc = sqlite3_step(st);
  if (rc != SQLITE_DONE) {
    set_error("upsert network_ioc failed");
  }
  cache_stmt_release(st);
  return rc == SQLITE_DONE ? 0 : -1;
}

static int upsert_registry_sqlite(const EdrBehaviorRecord *r) {
  if (!s_db || !r || !r->reg_key_path[0]) {
    return 0;
  }
  const char *sql =
      "INSERT INTO registry_evidence(endpoint_id,key_path,value_name,op,pid,last_seen_ns) "
      "VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(endpoint_id,key_path,value_name,op,pid) DO UPDATE SET last_seen_ns=excluded.last_seen_ns;";
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.upsert_registry, sql);
  if (!st) {
    set_error("prepare registry_evidence failed");
    return -1;
  }
  bind_text(st, 1, r->endpoint_id);
  bind_text(st, 2, r->reg_key_path);
  bind_text(st, 3, r->reg_value_name);
  bind_text(st, 4, r->reg_op);
  sqlite3_bind_int64(st, 5, (sqlite3_int64)r->pid);
  sqlite3_bind_int64(st, 6, (sqlite3_int64)record_time_ns(r));
  int rc = sqlite3_step(st);
  if (rc != SQLITE_DONE) {
    set_error("upsert registry_evidence failed");
  }
  cache_stmt_release(st);
  return rc == SQLITE_DONE ? 0 : -1;
}


static int manifest_utf8_valid(const char *text) {
  const char *value = text ? text : "";
  return edr_utf8_text_valid(value, strlen(value));
}

static cJSON *manifest_create_object(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_manifest_allocation_failures) {
    s_test_manifest_allocation_failures--;
    return NULL;
  }
#endif
  return cJSON_CreateObject();
}

static void manifest_rejected(const char *reason) {
  s_status.manifest_rejections++;
  set_error(reason ? reason : "context manifest rejected");
}

static int manifest_add_text(cJSON *object, const char *name, const char *value) {
  if (!object || !name || !manifest_utf8_valid(value)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
    return 0;
  }
  if (!cJSON_AddStringToObject(object, name, value ? value : "")) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    return 0;
  }
  return 1;
}

/* Empty SetValue names require an observation made before queueing. Older
 * empty records and missing TDH properties remain unknown, including on reopen. */
static int manifest_registry_value(cJSON *object, EdrEventType type,
                                   const char *value, uint8_t observation) {
  if (type != EDR_EVENT_REG_SET_VALUE || (value && value[0]))
    return manifest_add_text(object, "registry_value", value);
  if (observation == EDR_REG_NAME_DEFAULT)
    return manifest_add_text(object, "registry_value", "") &&
           cJSON_AddBoolToObject(object, "default_observed", 1) != NULL;
  return manifest_add_text(object, "registry_name_observation",
      observation == EDR_REG_NAME_CONFLICT ? "conflict" :
      observation == EDR_REG_NAME_LOSS ? "loss" : "unavailable");
}

/* The source metadata is optional. A failed allocation here cannot change
 * the selection or durability of the already-built legacy context fields. */
static void manifest_registry_transition(cJSON *object, const EdrRegistryTransition *source) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_registry_transition_allocation_failure)
    s_test_registry_transition_allocation_failure = 0;
  else
#endif
  if (edr_registry_transition_write(object, source)) return;
  set_error("registry transition metadata unavailable; legacy context retained");
}

/* cJSON's number representation is a double.  Preserve source event times
 * and FILETIME-derived values exactly by attaching trusted decimal digits as
 * a cJSON raw number, while cJSON still owns all JSON structure/escaping. */
static int manifest_add_i64(cJSON *object, const char *name, int64_t value) {
  char decimal[32];
  int written;
  cJSON *number;
  if (!object || !name) return 0;
  written = snprintf(decimal, sizeof(decimal), "%lld", (long long)value);
  if (written < 0 || (size_t)written >= sizeof(decimal)) return 0;
  number = cJSON_CreateRaw(decimal);
  if (!number || !cJSON_AddItemToObject(object, name, number)) {
    cJSON_Delete(number);
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    return 0;
  }
  return 1;
}

static int manifest_add_u64(cJSON *object, const char *name, uint64_t value) {
  char decimal[32];
  int written;
  cJSON *number;
  if (!object || !name) return 0;
  written = snprintf(decimal, sizeof(decimal), "%llu", (unsigned long long)value);
  if (written < 0 || (size_t)written >= sizeof(decimal)) return 0;
  number = cJSON_CreateRaw(decimal);
  if (!number || !cJSON_AddItemToObject(object, name, number)) {
    cJSON_Delete(number);
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    return 0;
  }
  return 1;
}

/* Process generation is an exact identifier, not a JavaScript number.  Emit
 * it as canonical decimal text so every consumer preserves all 64 bits. */
static int manifest_add_u64_text(cJSON *object, const char *name, uint64_t value) {
  char decimal[32];
  int written = snprintf(decimal, sizeof(decimal), "%llu", (unsigned long long)value);
  return written >= 0 && (size_t)written < sizeof(decimal) &&
         manifest_add_text(object, name, decimal);
}

/* Keep the existing syscall vocabulary. Only the observed operation states
 * the direction of transfer. Successful access does not establish injection. */
static int manifest_linux_transfer(cJSON *event, LinuxMemoryTransfer transfer) {
  if (!transfer.bytes) return 1;
  cJSON *detail = cJSON_AddObjectToObject(event, "linux_syscall");
  if (!detail || !cJSON_AddNumberToObject(detail, "target_pid", transfer.target_pid)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    return 0;
  }
  return manifest_add_text(detail, "name", transfer.write ? "process_vm_writev" : "process_vm_readv") &&
         manifest_add_text(detail, "sensor", transfer.ebpf ? "ebpf" : "auditd") &&
         manifest_add_u64_text(detail, "result", transfer.bytes);
}

void edr_local_evidence_cache_observe_registry_system_audit(
    EdrRegistrySystemAuditState state, int64_t observed_at_ns) {
  int64_t sample = 0;
  if (observed_at_ns > 0) {
    if (state == EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_ENABLED) sample = observed_at_ns;
    if (state == EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED) sample = -observed_at_ns;
  }
  atomic_store_explicit(&s_registry_system_audit, sample, memory_order_relaxed);
}

static int manifest_add_registry_system_audit(cJSON *parent, int64_t sample) {
  const char *state = sample > 0 ? "success_enabled" : sample < 0 ? "success_disabled" : "unknown";
  const uint64_t observed = (uint64_t)(sample < 0 ? -sample : sample);
  char stamp[21];
  snprintf(stamp, sizeof(stamp), "%llu", (unsigned long long)observed);
  cJSON *object = cJSON_CreateObject();
  if (object && cJSON_AddStringToObject(object, "state", state) &&
      (!sample || cJSON_AddStringToObject(object, "observed_at_ns", stamp)) &&
      cJSON_AddItemToObjectCS(parent, EDR_REGISTRY_SYSTEM_AUDIT_FIELD, object))
    return 1;
  cJSON_Delete(object);
  return 0;
}

static int manifest_finish(cJSON *root, char **out) {
  char *printed;
  if (!root || !out) {
    manifest_rejected("context manifest missing output");
    return -1;
  }
  *out = NULL;
  printed = cJSON_PrintUnformatted(root);
  if (!printed || strlen(printed) > EDR_EVIDENCE_MANIFEST_MAX_BYTES) {
    s_persistence_failure = printed ? EDR_EVIDENCE_FAILURE_INVALID : EDR_EVIDENCE_FAILURE_RESOURCE;
    if (printed) cJSON_free(printed);
    manifest_rejected("context manifest allocation or bounded-size failure");
    return -1;
  }
  *out = printed;
  return 0;
}

static int manifest_add_candidate_evidence(cJSON *root,
                                           const EdrBehaviorRecord *r) {
  cJSON *command = NULL;
  cJSON *identity = NULL;
  cJSON *artifact = NULL;
  cJSON *context = NULL;
  cJSON *evidence = NULL;
  cJSON *file = NULL;
  cJSON *signature = NULL;
  cJSON *signature_copy = NULL;
  char normalized[EDR_BR_STR_LONG];
  char script_path[EDR_BR_STR_LONG];
  int normalized_truncated;
  int ok;
  if (!root || !r) return 0;
  normalized_truncated = edr_p0_normalize_command_for_evidence(
      r->cmdline, normalized, sizeof(normalized));
  (void)edr_p0_extract_script_path(r->cmdline, script_path,
                                   sizeof(script_path));
  command = cJSON_CreateObject();
  identity = cJSON_CreateObject();
  artifact = cJSON_CreateObject();
  if (!command || !identity || !artifact) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    goto fail;
  }
  /* The normalized command is retained in p0_candidates. Omit only an
   * exact duplicate in a complete command's local bundle. */
  int duplicate = r->cmdline[0] && !normalized_truncated && !r->source_truncated_fields[0] &&
      !strcmp(r->source_completeness, "COMPLETE") && !strcmp(r->cmdline, normalized);
  ok = manifest_add_text(command, "raw", r->cmdline) &&
       (duplicate || manifest_add_text(command, "normalized", normalized)) &&
       cJSON_AddBoolToObject(command, "normalized_truncated",
                             normalized_truncated) != NULL &&
       manifest_add_text(command, "script_path", script_path) &&
       manifest_add_text(identity, "username", r->username) &&
       manifest_add_text(identity, "domain", r->domain) &&
       manifest_add_text(identity, "user_sid", r->user_sid) &&
       manifest_add_text(identity, "logon_id", r->logon_id) &&
       manifest_add_text(identity, "source", r->identity_source) &&
       manifest_add_text(identity, "quality", r->identity_quality) &&
       manifest_add_text(artifact, "path", r->exe_path) &&
       manifest_add_text(artifact, "sha256", edr_behavior_image_hash(r));
  if (!ok) goto fail;
  if (r->detection_context[0]) {
    context = cJSON_Parse(r->detection_context);
    evidence = context ? cJSON_GetObjectItemCaseSensitive(context, "evidence") : NULL;
    signature = cJSON_IsObject(evidence)
                    ? cJSON_GetObjectItemCaseSensitive(evidence, "signature")
                    : NULL;
    if (!cJSON_IsObject(signature)) {
      file = context ? cJSON_GetObjectItemCaseSensitive(context, "file") : NULL;
      signature = cJSON_IsObject(file)
                      ? cJSON_GetObjectItemCaseSensitive(file,
                                                         "signature_trust")
                      : NULL;
    }
    if (!cJSON_IsObject(signature)) {
      signature = context ? cJSON_GetObjectItemCaseSensitive(
                                context, "signature_trust")
                          : NULL;
    }
  }
  if (cJSON_IsObject(signature)) {
    signature_copy = cJSON_Duplicate(signature, 1);
    if (!signature_copy ||
        !cJSON_AddItemToObject(artifact, "signature", signature_copy)) {
      cJSON_Delete(signature_copy);
      goto fail;
    }
    signature_copy = NULL;
  } else if (!cJSON_AddNullToObject(artifact, "signature")) {
    goto fail;
  }
  if (!cJSON_AddItemToObject(root, "command", command)) goto fail;
  command = NULL;
  if (!cJSON_AddItemToObject(root, "identity", identity)) goto fail;
  identity = NULL;
  if (!cJSON_AddItemToObject(root, "artifact", artifact)) goto fail;
  artifact = NULL;
  cJSON_Delete(context);
  return 1;

fail:
  cJSON_Delete(command);
  cJSON_Delete(identity);
  cJSON_Delete(artifact);
  cJSON_Delete(context);
  return 0;
}

#if defined(EDR_HAVE_SQLITE)
#define EDR_EVIDENCE_SOURCE_EVENT_ALIASES_MAX 16u

static int manifest_array_add_unique_source(cJSON *array, const char *value,
                                            uint32_t *count) {
  cJSON *item;
  if (!array || !count || !value || !value[0]) return 1;
  if (!manifest_utf8_valid(value)) { s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID; return 0; }
  cJSON_ArrayForEach(item, array) {
    if (cJSON_IsString(item) && item->valuestring &&
        strcmp(item->valuestring, value) == 0) {
      return 1;
    }
  }
  if (*count >= EDR_EVIDENCE_SOURCE_EVENT_ALIASES_MAX) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID; return 0;
  }
  item = cJSON_CreateString(value);
  if (!item || !cJSON_AddItemToArray(array, item)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    cJSON_Delete(item);
    return 0;
  }
  (*count)++;
  return 1;
}

/* The candidate bundle is mutable, so retain every bounded provider source
 * id before replacing its latest enrichment view. This reuses the existing
 * artifact row and transaction rather than creating another persistence
 * path or charging extra cache writes. */
static int manifest_add_source_event_aliases(cJSON *root, const cJSON *previous, const char *current_event_id) {
  cJSON *aliases = cJSON_CreateArray();
  if (!aliases) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    return 0;
  }
  uint32_t count = 0;
  const cJSON *old = cJSON_GetObjectItemCaseSensitive(previous, "source_event_ids");
  if (cJSON_IsArray(old)) {
    const cJSON *item;
    cJSON_ArrayForEach(item, old) {
      if (!cJSON_IsString(item) || !item->valuestring ||
          !manifest_array_add_unique_source(aliases, item->valuestring, &count))
        goto failed;
    }
  } else {
    const cJSON *item = cJSON_GetObjectItemCaseSensitive(previous, "source_event_id");
    if (cJSON_IsString(item) && !manifest_array_add_unique_source(aliases, item->valuestring, &count)) goto failed;
  }
  if (manifest_array_add_unique_source(aliases, current_event_id, &count) &&
      cJSON_AddItemToObject(root, "source_event_ids", aliases))
    return 1;
failed:
  cJSON_Delete(aliases);
  return 0;
}

static const char *const frozen_context_fields[] = {"context",
                                                    "pre_window_s",
                                                    "post_window_s",
                                                    "pre_context_count",
                                                    "post_until_ns",
                                                    "serialized_context_count",
                                                    "omitted_context_count",
                                                    "context_truncated"};

static int authorized_context_timestamp(sqlite3_stmt *st, int column, int64_t *out);

#ifdef EDR_HAVE_ZSTD
static ZSTD_CCtx *s_owner_zstd_cctx;
static ZSTD_DCtx *s_owner_zstd_dctx;

static void owner_zstd_free_ctxs_locked(void) {
  if (s_owner_zstd_cctx) {
    ZSTD_freeCCtx(s_owner_zstd_cctx);
    s_owner_zstd_cctx = NULL;
  }
  if (s_owner_zstd_dctx) {
    ZSTD_freeDCtx(s_owner_zstd_dctx);
    s_owner_zstd_dctx = NULL;
  }
}

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static int s_test_owner_frames;
void edr_local_evidence_cache_test_set_owner_frames(int enabled) {
  s_test_owner_frames = enabled != 0;
}
#endif

static int owner_manifest_compression_enabled_locked(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_owner_frames) return 1;
#endif
  const char *env = getenv("EDR_EVIDENCE_COMPRESS_OWNER_MANIFESTS");
  if (env && env[0]) return strcmp(env, "1") == 0;
  return s_storage_opts.compress_owner_manifests ? 1 : 0;
}

/* The writer has at most 32 event objects, each with fewer than 64 fields.
 * The one variable-shaped subtree is copied from detection_context. A JSON
 * member needs at least five bytes including its separator. Bound work before
 * the strict parser compares every pair of keys in each object. String bytes
 * do not count as structure. The strict parser still validates all grammar. */
static int owner_frame_structure_bounded(const char *raw, size_t len) {
  enum { signature_bytes = sizeof(((EdrBehaviorRecord *)0)->detection_context),
         signature_keys = 1 + signature_bytes / 5,
         fixed_objects = 32 + 8, fields = 64,
         max_pairs = signature_keys * (signature_keys - 1) / 2 +
                     fixed_objects * fields * (fields - 1) / 2,
         max_separators = signature_bytes + fixed_objects * (2 * fields + 2),
         /* Generated field names are shorter than 64 bytes. All keys in the
          * copied signature, including terminators, fit in its source record. */
         max_key_work = signature_keys * signature_bytes +
                        fixed_objects * fields * (fields - 1) / 2 * 64 };
  uint32_t key_bytes[CJSON_NESTING_LIMIT];
  uint16_t keys[CJSON_NESTING_LIMIT];
  size_t depth = 0, string_start = 0, last_key_bytes = 0;
  unsigned pairs = 0, key_work = 0, separators = 0;
  int quoted = 0;
  for (size_t i = 0; i < len; ++i) {
    char c = raw[i];
    if (quoted) {
      if (c == '\\') ++i;
      else if (c == '"') { quoted = 0; last_key_bytes = i - string_start; }
    } else if (c == '"') {
      quoted = 1;
      string_start = i;
    } else if (c == '{' || c == '[') {
      if (depth == CJSON_NESTING_LIMIT) return 0;
      key_bytes[depth] = 0;
      keys[depth++] = 0;
    } else if (c == '}' || c == ']') {
      if (!depth) return 0;
      --depth;
    } else if (c == ':' || c == ',') {
      if (!depth || ++separators > max_separators) return 0;
      if (c == ':') {
        pairs += keys[depth - 1]++;
        /* strcmp with each preceding key reads at most that key and its NUL.
         * Raw JSON token bytes conservatively include escape spelling. */
        key_work += key_bytes[depth - 1];
        if (pairs > max_pairs || key_work > max_key_work) return 0;
        key_bytes[depth - 1] += (uint32_t)last_key_bytes;
        last_key_bytes = 0;
      }
    }
  }
  return !quoted && !depth;
}
#endif

/* The caller owns scratch until it has finished using raw. TEXT stays borrowed
 * from SQLite. BLOB is accepted only for complete, checksummed owner frames. */
static int read_owner_manifest(sqlite3_stmt *st, int column, const char **raw,
                               int *length, char **scratch) {
  int type = sqlite3_column_type(st, column);
  *raw = NULL;
  *scratch = NULL;
  *length = sqlite3_column_bytes(st, column);
  if (*length <= 0 || (unsigned)*length > EDR_EVIDENCE_MANIFEST_MAX_BYTES)
    return SQLITE_MISMATCH;
  if (type == SQLITE_TEXT) {
    *raw = (const char *)sqlite3_column_text(st, column);
    return *raw ? SQLITE_OK : SQLITE_NOMEM;
  }
#ifdef EDR_HAVE_ZSTD
  if (type == SQLITE_BLOB && *length >= 10) {
    const unsigned char *frame = sqlite3_column_blob(st, column);
    if (!frame) return SQLITE_NOMEM;
    size_t size = (size_t)*length;
    /* Standard magic, checksum present, no dictionary/reserved header bits,
     * exactly one frame. The writer only keeps a frame smaller than its TEXT. */
    if (memcmp(frame, "\x28\xb5\x2f\xfd", 4) || (frame[4] & 0x1fu) != 0x04u ||
        ZSTD_findFrameCompressedSize(frame, size) != size) return SQLITE_MISMATCH;
    unsigned long long plain = ZSTD_getFrameContentSize(frame, size);
    if (plain <= size || plain > EDR_EVIDENCE_MANIFEST_MAX_BYTES) return SQLITE_MISMATCH;
    char *decoded = sqlite3_malloc64(plain + 1u);
    if (!decoded) return SQLITE_NOMEM;
    size_t result;
    if (!s_owner_zstd_dctx) s_owner_zstd_dctx = ZSTD_createDCtx();
    if (s_owner_zstd_dctx) {
      (void)ZSTD_DCtx_reset(s_owner_zstd_dctx, ZSTD_reset_session_only);
      result = ZSTD_decompressDCtx(s_owner_zstd_dctx, decoded, (size_t)plain, frame, size);
    } else {
      result = ZSTD_decompress(decoded, (size_t)plain, frame, size);
    }
    if (result != plain || !edr_utf8_text_valid(decoded, (size_t)plain) ||
        !owner_frame_structure_bounded(decoded, (size_t)plain)) {
      sqlite3_free(decoded);
      return ZSTD_getErrorCode(result) == ZSTD_error_memory_allocation ? SQLITE_NOMEM : SQLITE_MISMATCH;
    }
    decoded[plain] = 0;
    *raw = *scratch = decoded;
    *length = (int)plain;
    return SQLITE_OK;
  }
#endif
  return SQLITE_MISMATCH;
}

/* Two paths preserve the original numeric token on older SQLite as well.
 * Only extract numeric values. authorized_context_timestamp bounds the token
 * before parsing it, and the admitted frame already bounds the document. */
#define FRAME_TIME_JSON(value, path) \
  "CASE WHEN json_type(" value ",'" path "') IN ('integer','real') " \
  "THEN json_extract(" value ",'" path "','" path "') END"

/* Read aliases and the previously frozen window in one statement in the
 * candidate's transaction. Extract the array before cJSON can round its
 * integer tokens. Older partial bundles still overlay each field they have. */
static int prior_context_bundle(const char *candidate, const char *endpoint,
                                cJSON **previous, int *complete, char **prior_raw,
                                int64_t *transfer_ns) {
  sqlite3_stmt *st = NULL, *decoded_fields = NULL;
  char *scratch = NULL;
  *previous = NULL;
  *complete = 0;
  *transfer_ns = 0;
  if (prior_raw) *prior_raw = NULL;
  if (!s_db) return 1;
  int ok = 0;
  EdrEvidenceFailureReason failure = EDR_EVIDENCE_FAILURE_STORAGE;
  st = cache_stmt_get(&s_cached_stmts.prior_bundle,
                      "SELECT manifest_json, CASE WHEN typeof(manifest_json)='text' "
                      "THEN json_extract(manifest_json,'$.context') END, "
                      "CASE WHEN typeof(manifest_json)='text' THEN "
                      "json_extract(manifest_json,'$.post_until_ns','$.post_until_ns') END, "
                      "artifact_id, upload_status FROM artifacts "
                      "WHERE candidate_id=?1 AND artifact_type='p0_context_bundle' LIMIT 1;");
  if (!st || sqlite3_bind_text(st, 1, candidate, -1, SQLITE_STATIC) != SQLITE_OK)
    goto done;
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) {
    ok = 1;
    goto done;
  }
  if (step != SQLITE_ROW) goto done;
  const char *raw;
  int bytes;
  int read_rc = read_owner_manifest(st, 0, &raw, &bytes, &scratch);
  if (read_rc != SQLITE_OK) {
    failure = read_rc == SQLITE_NOMEM ? EDR_EVIDENCE_FAILURE_RESOURCE : EDR_EVIDENCE_FAILURE_INVALID;
    goto done;
  }
  if (!(*previous = scratch ? edr_egress_parse_purpose_object(raw, (size_t)bytes) : cJSON_Parse(raw))) {
    failure = EDR_EVIDENCE_FAILURE_INVALID;
    goto done;
  }
  int want_compressed = 0;
#ifdef EDR_HAVE_ZSTD
  want_compressed = owner_manifest_compression_enabled_locked();
#endif
  if (prior_raw && ((scratch != NULL) == (want_compressed != 0)) && raw && bytes > 0 &&
      memchr(raw, '\0', (size_t)bytes) == NULL &&
      sqlite3_column_type(st, 3) == SQLITE_TEXT &&
      sqlite3_column_type(st, 4) == SQLITE_TEXT) {
    const char *art_id = (const char *)sqlite3_column_text(st, 3);
    const char *up_status = (const char *)sqlite3_column_text(st, 4);
    size_t cand_len = strlen(candidate);
    static const char suffix[] = ":p0_context_bundle:candidate";
    if (art_id && up_status &&
        strlen(art_id) == cand_len + sizeof(suffix) - 1u &&
        memcmp(art_id, candidate, cand_len) == 0 &&
        memcmp(art_id + cand_len, suffix, sizeof(suffix) - 1u) == 0 &&
        strcmp(up_status, "local_manifest") == 0) {
      char *copy = (char *)malloc((size_t)bytes + 1u);
      if (copy) {
        memcpy(copy, raw, (size_t)bytes);
        copy[bytes] = '\0';
        *prior_raw = copy;
      }
    }
  }
  /* Compare the observed instant without rounding integer nanoseconds
   * through cJSON's double representation. */
  int transfer = cJSON_GetObjectItemCaseSensitive(*previous, "linux_syscall") != NULL;
  if (scratch || transfer) {
    const char *fields = "SELECT json_extract(?1,'$.context'),"
                         FRAME_TIME_JSON("?1", "$.post_until_ns") ","
                         FRAME_TIME_JSON("?1", "$.event_time_ns");
    if (!(decoded_fields = cache_stmt_get(&s_cached_stmts.prior_decoded_fields, fields)) ||
        sqlite3_bind_text(decoded_fields, 1, raw, bytes, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_step(decoded_fields) != SQLITE_ROW) goto done;
    if (transfer && !authorized_context_timestamp(decoded_fields, 2, transfer_ns)) {
      failure = EDR_EVIDENCE_FAILURE_INVALID;
      goto done;
    }
  }
  failure = EDR_EVIDENCE_FAILURE_RESOURCE;
  cJSON *prior = *previous;
  const cJSON *array = cJSON_GetObjectItemCaseSensitive(prior, "context");
  int slots = cJSON_GetArraySize(array);
  int array_ok = cJSON_IsArray(array) && slots <= 32;
  if (array_ok) {
    const char *exact = (const char *)sqlite3_column_text(decoded_fields ? decoded_fields : st,
                                                        decoded_fields ? 0 : 1);
    cJSON *replacement = exact ? cJSON_CreateRaw(exact) : NULL;
    if (!replacement || !cJSON_ReplaceItemInObjectCaseSensitive(prior, "context", replacement)) {
      cJSON_Delete(replacement);
      goto done;
    }
  }
  int64_t until = 0;
  if (authorized_context_timestamp(decoded_fields ? decoded_fields : st, decoded_fields ? 1 : 2, &until)) {
    char digits[32];
    sqlite_u64_decimal((uint64_t)until, digits);
    cJSON *replacement = cJSON_CreateRaw(digits);
    if (!replacement || !cJSON_ReplaceItemInObjectCaseSensitive(prior, "post_until_ns", replacement)) {
      cJSON_Delete(replacement);
      goto done;
    }
  }
  const cJSON *schema = cJSON_GetObjectItemCaseSensitive(prior, "schema");
  const cJSON *owner = cJSON_GetObjectItemCaseSensitive(prior, "candidate_id");
  const cJSON *ep = cJSON_GetObjectItemCaseSensitive(prior, "endpoint_id");
  const cJSON *pre = cJSON_GetObjectItemCaseSensitive(prior, "pre_window_s");
  const cJSON *post = cJSON_GetObjectItemCaseSensitive(prior, "post_window_s");
  const cJSON *count = cJSON_GetObjectItemCaseSensitive(prior, "pre_context_count");
  const cJSON *serialized = cJSON_GetObjectItemCaseSensitive(prior, "serialized_context_count");
  const cJSON *omitted = cJSON_GetObjectItemCaseSensitive(prior, "omitted_context_count");
  const cJSON *truncated = cJSON_GetObjectItemCaseSensitive(prior, "context_truncated");
  *complete = array_ok && until > 0 && cJSON_IsString(schema) &&
              !strcmp(schema->valuestring, "p0_context_bundle.v1") && cJSON_IsString(owner) &&
              !strcmp(owner->valuestring, candidate) && cJSON_IsString(ep) && !strcmp(ep->valuestring, endpoint) &&
              cJSON_IsNumber(pre) && pre->valuedouble == pre->valueint && pre->valueint >= 30 &&
              pre->valueint <= 120 && cJSON_IsNumber(post) && post->valuedouble == post->valueint &&
              post->valueint >= 30 && post->valueint <= 120 && cJSON_IsNumber(count) &&
              count->valuedouble == count->valueint && count->valueint >= slots && cJSON_IsNumber(serialized) &&
              serialized->valuedouble == slots && cJSON_IsNumber(omitted) &&
              omitted->valuedouble == count->valuedouble - slots && cJSON_IsBool(truncated) &&
              cJSON_IsTrue(truncated) == (omitted->valuedouble > 0);
  /* Legacy TEXT can be partially populated. A frame is produced only from a
   * complete owner; never copy another owner's frozen fields on replay. */
  if (scratch && !*complete) {
    failure = EDR_EVIDENCE_FAILURE_INVALID;
    goto done;
  }
  ok = 1;
done:
  if (!ok) {
    s_persistence_failure = sqlite3_errcode(s_db) == SQLITE_NOMEM ? EDR_EVIDENCE_FAILURE_RESOURCE : failure;
    if (prior_raw) { free(*prior_raw); *prior_raw = NULL; }
  }
  cache_stmt_release(decoded_fields);
  sqlite3_free(scratch);
  cache_stmt_release(st);
  return ok;
}

/* The signed reader projects only the subject. An evicted parent, child,
 * unscoped event or PID without both generation keys cannot prove loss. */
static int pre_subject_evicted(const EdrBehaviorRecord *r, const EvidenceProcessGeneration *subject,
                               int64_t cutoff, int64_t until) {
  if (!r->tenant_id[0] || !r->endpoint_id[0] || !generation_bound(subject)) return 0;
  uint32_t count = EDR_EVIDENCE_EVICTION_SLOTS + (s_optional_pre != NULL);
  for (uint32_t i = 0; i < count; ++i) {
    const ContextEviction *w = i == EDR_EVIDENCE_EVICTION_SLOTS
        ? &s_optional_pre->last_eviction : &s_context_evictions[i];
    if (w->event_time_ns < cutoff || w->event_time_ns > until || w->pid != r->pid) continue;
    const EvidenceProcessGeneration prior = {w->start_key, w->creation, 0};
    if (generation_equal(&prior, subject) && !strcmp(w->tenant_id, r->tenant_id) &&
        !strcmp(w->endpoint_id, r->endpoint_id)) return 1;
  }
  return 0;
}
#endif

typedef struct {
  uint32_t captures[EDR_PRE_CONTEXT_LIMIT];
  uint8_t digest[32];
  int eligible;
} PreFileDraft;

static int build_context_manifest_with_origins(const EdrBehaviorRecord *r, const char *candidate_id,
                                       uint32_t pre_count, int64_t post_until_ns,
                                       char **out, int *unchanged, PreFileDraft *draft) {
  cJSON *root = NULL;
  cJSON *context = NULL;
  EvidenceProcessGeneration generation;
  ProcessTreeEntry parent_snapshot;
  int generation_known, parent_known;
  const char *generation_source;
  int ok;
  int rc = -1;
  if (unchanged) *unchanged = 0;
  if (!r || !out) {
    manifest_rejected("context manifest missing source record");
    return -1;
  }
  generation_known = record_process_generation(r, &generation);
  generation_source = generation_known ? record_process_generation_source(r) : "";
  parent_known = record_parent_snapshot(r, &parent_snapshot);
  s_persistence_failure = EDR_EVIDENCE_FAILURE_UNCLASSIFIED;
  root = manifest_create_object();
  if (!root) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    manifest_rejected("context manifest allocation failed");
    return -1;
  }
  int frozen_complete = 0;
#if defined(EDR_HAVE_SQLITE)
  cJSON *previous = NULL;
  char *prior_raw = NULL;
  int64_t transfer_ns = 0;
  if (!prior_context_bundle(candidate_id, r->endpoint_id, &previous, &frozen_complete,
                            &prior_raw, &transfer_ns)) {
    cJSON_Delete(previous); cJSON_Delete(root);
    manifest_rejected("previous context manifest unreadable");
    return -1;
  }
#endif
  context = cJSON_AddArrayToObject(root, "context");
  ok = root && context &&
#if defined(EDR_HAVE_SQLITE)
       manifest_add_source_event_aliases(root, previous, r->event_id) &&
#endif
       manifest_add_text(root, "schema", "p0_context_bundle.v1") &&
       manifest_add_text(root, "candidate_id", candidate_id) &&
       manifest_add_text(root, "source_event_id", r->event_id) &&
       manifest_add_candidate_evidence(root, r) &&
       manifest_add_text(root, "endpoint_id", r->endpoint_id) &&
       manifest_add_i64(root, "event_time_ns", record_time_ns(r)) &&
       manifest_add_u64(root, "pid", r->pid) &&
       manifest_add_u64(root, "ppid", r->ppid) &&
       manifest_add_u64(root, "parent_pid_state", edr_parent_pid_effective_state(r->ppid, r->parent_pid_state)) &&
       manifest_add_u64_text(root, "parent_process_start_key", parent_known ? parent_snapshot.process_start_key : 0u) &&
       manifest_add_u64_text(root, "parent_creation_filetime_100ns", parent_known ? parent_snapshot.creation_filetime_100ns : 0u) &&
       manifest_add_text(root, "parent_process_generation_source", parent_known ? record_parent_generation_source(r) : "") &&
       manifest_add_text(root, "parent_process_name", parent_known ? parent_snapshot.process_name : "") &&
       manifest_add_text(root, "parent_exe_path", parent_known ? parent_snapshot.exe_path : "") &&
       manifest_add_u64_text(root, "process_start_key",
                             generation_known ? generation.process_start_key : 0u) &&
       manifest_add_u64_text(root, "process_creation_filetime_100ns",
                             generation_known ? generation.creation_filetime_100ns : 0u) &&
       manifest_add_text(root, "process_generation_source", generation_source) &&
       manifest_add_text(root, "source_completeness", edr_behavior_event_quality(r)) &&
       manifest_add_text(root, "source_truncated_fields", r->source_truncated_fields) &&
       manifest_add_u64(root, "type", (uint32_t)r->type) &&
       manifest_add_text(root, "process_name", r->process_name) &&
       manifest_add_text(root, "path", edr_behavior_event_path(r)) &&
       manifest_linux_transfer(root, linux_memory_transfer(r)) &&
       manifest_add_text(root, "remote_ip", r->net_dst) &&
       manifest_add_u64(root, "remote_port", r->net_dport) &&
       manifest_add_u64(root, "pre_window_s", evidence_context_window_s()) &&
       manifest_add_u64(root, "post_window_s", evidence_context_window_s()) &&
       manifest_add_u64(root, "pre_context_count", pre_count) &&
       manifest_add_i64(root, "post_until_ns", post_until_ns);
  int64_t cutoff = record_time_ns(r) - (int64_t)evidence_context_window_s() * 1000000000LL;
  uint32_t added = 0u;
  ContextRingRelation relation = {0};
  for (uint32_t i = 0u; ok && !frozen_complete && i < pre_context_slots() && added < EDR_PRE_CONTEXT_LIMIT; ++i) {
    const ContextDetailSlot *detail;
    const RingSlot *s = pre_context_at(i, &detail);
    cJSON *item;
    if (!s->used || s->event_time_ns < cutoff ||
        s->event_time_ns > record_time_ns(r) || !ring_related_to_record(s, r, &relation)) {
      continue;
    }
    const RegistryContextSlot *registry = &detail->registry;
    /* Signed recall defaults absent optional fields to empty. Preserve
     * explicit unknowns for the action itself, and every nonempty value.
     * Already frozen arrays are copied verbatim by prior_context_bundle. */
    int parent_tuple = s->parent_generation.process_start_key ||
        s->parent_generation.creation_filetime_100ns || s->parent_process_generation_source[0];
    int network = is_network_event_type(s->type) || s->net_dst[0] || s->net_dport;
    item = cJSON_CreateObject();
    ok = item &&
         (i < EDR_EVIDENCE_CONTEXT_RING_SLOTS || cJSON_AddTrueToObject(item, "optional_pre")) &&
         (s->type != EDR_EVENT_PROCESS_INJECT || manifest_linux_transfer(item, detail->transfer)) &&
         (!is_registry_event_type(s->type) ||
          (manifest_add_text(item, "registry_key", registry->reg_key_path) &&
           manifest_registry_value(item, (EdrEventType)s->type, registry->reg_value_name,
                                   s->registry_name_observation) &&
           manifest_add_text(item, "registry_op", registry->reg_op))) &&
         manifest_add_i64(item, "event_time_ns", s->event_time_ns) &&
         manifest_add_u64(item, "type", s->type) &&
         manifest_add_u64(item, "pid", s->pid) &&
         manifest_add_u64(item, "ppid", s->ppid) &&
         manifest_add_u64(item, "parent_pid_state", s->parent_pid_state) &&
         manifest_add_u64_text(item, "process_start_key", s->generation.process_start_key) &&
         manifest_add_u64_text(item, "process_creation_filetime_100ns",
                               s->generation.creation_filetime_100ns) &&
         manifest_add_text(item, "process_generation_source",
                           s->process_generation_source) &&
         manifest_add_text(item, "source_completeness", s->source_completeness) &&
         manifest_add_text(item, "source_truncated_fields", s->source_truncated_fields) &&
         (!parent_tuple ||
          (manifest_add_u64_text(item, "parent_process_start_key",
                                 s->parent_generation.process_start_key) &&
           manifest_add_u64_text(item, "parent_creation_filetime_100ns",
                                 s->parent_generation.creation_filetime_100ns) &&
           manifest_add_text(item, "parent_process_generation_source",
                             s->parent_process_generation_source))) &&
         manifest_add_text(item, "endpoint_id", s->endpoint_id) &&
         manifest_add_text(item, "process_name", s->process_name) &&
         ((!is_file_event_type(s->type) && !s->file_path[0]) ||
          manifest_add_text(item, "file_path", s->file_path)) &&
         (!network || (manifest_add_text(item, "remote_ip", s->net_dst) &&
                       manifest_add_u64(item, "remote_port", s->net_dport))) &&
         cJSON_AddItemToArray(context, item);
    if (!ok) {
      cJSON_Delete(item);
      break;
    }
    if (is_registry_event_type(s->type) && registry->transition.before.status)
      manifest_registry_transition(item, &registry->transition);
    if (draft && !previous && i < EDR_EVIDENCE_CONTEXT_RING_SLOTS &&
        s->type == EDR_EVENT_FILE_WRITE && s->capture_seq && detail->runtime.source[0] &&
        s->pid && generation_bound(&s->generation) && s->file_path[0] &&
        !s->source_truncated_fields[0]) {
      draft->captures[added] = s->capture_seq;
      draft->eligible = 1;
    }
    added++;
  }
  if (ok) {
    uint32_t omitted = pre_count > added ? pre_count - added : 0u;
    ok = manifest_add_u64(root, "serialized_context_count", added) &&
         manifest_add_u64(root, "omitted_context_count", omitted) &&
         cJSON_AddBoolToObject(root, "context_truncated", omitted != 0u);
  }
#if defined(EDR_HAVE_SQLITE)
  if (ok && previous) {
    const cJSON *observed = cJSON_GetObjectItemCaseSensitive(previous, "linux_syscall");
    if (observed) {
      const cJSON *current = cJSON_GetObjectItemCaseSensitive(root, "linux_syscall");
      /* A later owner update cannot transfer an observed target to a
       * different actor or overwrite a successful access with a conflict. */
      int same_observation = r->type == EDR_EVENT_PROCESS_INJECT &&
          r->event_time_ns == transfer_ns &&
          cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(previous, "pid")) == r->pid &&
          cJSON_Compare(cJSON_GetObjectItemCaseSensitive(previous, "process_start_key"),
                        cJSON_GetObjectItemCaseSensitive(root, "process_start_key"), 1) &&
          cJSON_Compare(cJSON_GetObjectItemCaseSensitive(previous, "process_creation_filetime_100ns"),
                        cJSON_GetObjectItemCaseSensitive(root, "process_creation_filetime_100ns"), 1);
      if (same_observation && generation_known && !current && !r->syscall_name[0] &&
          !r->syscall_target_pid && !r->syscall_success_known && !r->syscall_result_known &&
          cJSON_Compare(cJSON_GetObjectItemCaseSensitive(previous, "source_event_id"),
                        cJSON_GetObjectItemCaseSensitive(root, "source_event_id"), 1)) {
        cJSON *keep = cJSON_DetachItemFromObjectCaseSensitive(previous, "linux_syscall");
        if (!cJSON_AddItemToObjectCS(root, "linux_syscall", keep)) {
          cJSON_Delete(keep);
          s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
          ok = 0;
        }
      } else if (!same_observation || !cJSON_Compare(observed, current, 1)) {
        cJSON_Delete(previous); cJSON_Delete(root); free(prior_raw);
        s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
        manifest_rejected("candidate replay conflicts with observed Linux memory transfer");
        return -1;
      }
    }
    for (unsigned i = 0; ok && i < sizeof(frozen_context_fields)/sizeof(frozen_context_fields[0]); ++i) {
      const char *key = frozen_context_fields[i];
      cJSON *existing = cJSON_DetachItemFromObjectCaseSensitive(previous,key);
      if (existing && !cJSON_ReplaceItemInObjectCaseSensitive(root,key,existing)) {
        cJSON_Delete(existing); ok = 0;
      }
    }
  }
  /* Existing flags are part of the frozen paging snapshot, including older
   * owners with both flags. New owners need no second signal for a gap
   * already disclosed by the serialization limit. */
  if (ok && (previous ? cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(previous, "pre_subject_evicted"))
                      : pre_count == added && generation_known &&
                        pre_subject_evicted(r, &generation, cutoff, record_time_ns(r))))
    ok = cJSON_AddTrueToObject(root, "pre_subject_evicted") != NULL;
  /* An enrichment or replay cannot substitute today's system setting into
   * another owner. Preserve its optional point along with the frozen pre-window. */
  if (ok && previous) {
    cJSON *sample = cJSON_DetachItemFromObjectCaseSensitive(previous, EDR_REGISTRY_SYSTEM_AUDIT_FIELD);
    if (sample && !cJSON_AddItemToObjectCS(root, EDR_REGISTRY_SYSTEM_AUDIT_FIELD, sample))
      cJSON_Delete(sample);
  } else if (ok && generation_known) {
    const int64_t sample = atomic_load_explicit(&s_registry_system_audit, memory_order_relaxed);
    const int64_t observed = sample < 0 ? -sample : sample;
    if (observed > 0 && observed >= cutoff && observed <= record_time_ns(r) &&
        !evidence_cache_pressure_active())
      (void)manifest_add_registry_system_audit(root, sample);
  }
  cJSON_Delete(previous);
#endif
  if (!ok) {
    manifest_rejected("context manifest allocation or UTF-8 validation failed");
  } else {
    rc = manifest_finish(root, out);
#if defined(EDR_HAVE_SQLITE)
    if (rc == 0 && unchanged && prior_raw && *out && strcmp(*out, prior_raw) == 0) {
      *unchanged = 1;
    }
#endif
  }
#if defined(EDR_HAVE_SQLITE)
  free(prior_raw);
#endif
  cJSON_Delete(root);
  return rc;
}

static int build_post_context_manifest_template_json(const EdrBehaviorRecord *r,
                                                     char **out) {
  cJSON *root = NULL;
  EvidenceProcessGeneration generation;
  ProcessTreeEntry parent_snapshot;
  int generation_known;
  int parent_generation_known;
  const char *generation_source;
  int ok;
  int rc = -1;
  if (!r || !out) {
    manifest_rejected("post-context manifest missing source record");
    return -1;
  }
  const char *path = edr_behavior_event_path(r);
  const char *quality = edr_behavior_event_quality(r);
  generation_known = record_process_generation(r, &generation);
  parent_generation_known = record_parent_snapshot(r, &parent_snapshot);
  generation_source = generation_known ? record_process_generation_source(r) : "";
  int include_network = is_network_event_type((uint32_t)r->type) ||
                        r->net_dst[0] || r->net_dport != 0u;
  int include_registry = is_registry_event_type((uint32_t)r->type) ||
                         r->reg_key_path[0] || r->reg_value_name[0] || r->reg_op[0];
  int script_event = r->type == EDR_EVENT_SCRIPT_POWERSHELL;
  s_persistence_failure = EDR_EVIDENCE_FAILURE_UNCLASSIFIED;
  root = manifest_create_object();
  if (!root) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    manifest_rejected("context manifest allocation failed");
    return -1;
  }
  /* Omit inapplicable empty/zero optional fields (matching pre-context items)
   * while preserving strict reader contracts on >= 3.2.788: always keep
   * schema, candidate_id:null, identity/generation keys, ppid/parent_pid_state,
   * script quality fields on type=40, remote_ip/port on network events, and
   * registry fields (incl. default-name observation) on registry events. */
  ok = root &&
       manifest_add_text(root, "schema", "p0_post_context_event.v1") &&
       manifest_linux_transfer(root, linux_memory_transfer(r)) &&
       cJSON_AddNullToObject(root, "candidate_id") &&
       manifest_add_text(root, "source_event_id", r->event_id) &&
       manifest_add_i64(root, "event_time_ns", record_time_ns(r)) &&
       manifest_add_u64(root, "type", (uint32_t)r->type) &&
       manifest_add_u64(root, "pid", r->pid) &&
       manifest_add_u64(root, "ppid", r->ppid) &&
       manifest_add_u64(root, "parent_pid_state", edr_parent_pid_effective_state(r->ppid,r->parent_pid_state)) &&
       manifest_add_u64_text(root, "process_start_key",
                             generation_known ? generation.process_start_key : 0u) &&
       manifest_add_u64_text(root, "process_creation_filetime_100ns",
                             generation_known ? generation.creation_filetime_100ns : 0u) &&
       (!generation_source[0] ||
        manifest_add_text(root, "process_generation_source", generation_source)) &&
       (!parent_generation_known ||
        (manifest_add_u64_text(root, "parent_process_start_key",
                               parent_snapshot.process_start_key) &&
         manifest_add_u64_text(root, "parent_creation_filetime_100ns",
                               parent_snapshot.creation_filetime_100ns) &&
         manifest_add_text(root, "parent_process_generation_source",
                           record_parent_generation_source(r)) &&
         manifest_add_text(root, "parent_process_name", parent_snapshot.process_name) &&
         manifest_add_text(root, "parent_exe_path", parent_snapshot.exe_path))) &&
       ((!script_event && !quality[0]) ||
        manifest_add_text(root, "source_completeness", quality)) &&
       ((!script_event && !r->source_truncated_fields[0]) ||
        manifest_add_text(root, "source_truncated_fields", r->source_truncated_fields)) &&
       manifest_add_text(root, "process_name", r->process_name) &&
       manifest_add_text(root, "path", path) &&
       (!r->dns_query[0] || manifest_add_text(root, "dns_query", r->dns_query)) &&
       (!include_network ||
        (manifest_add_text(root, "remote_ip", r->net_dst) &&
         manifest_add_u64(root, "remote_port", r->net_dport))) &&
       (!include_registry ||
        (manifest_add_text(root, "registry_key", r->reg_key_path) &&
         manifest_registry_value(root, r->type, r->reg_value_name, r->registry_name_observation) &&
         manifest_add_text(root, "registry_op", r->reg_op)));
  if (!ok) {
    manifest_rejected("post-context manifest allocation or UTF-8 validation failed");
  } else {
    if (registry_transition_observed(r)) manifest_registry_transition(root, &r->registry_transition);
    if (r->type == EDR_EVENT_FILE_RENAME || r->file_old_path[0] || r->file_key != 0u) {
      int f_ok = 1;
      if (r->file_old_path[0]) f_ok = manifest_add_text(root, "old_path", r->file_old_path);
      if (f_ok && r->file_key != 0u) f_ok = manifest_add_u64_text(root, "file_key", r->file_key);
      if (f_ok) {
        f_ok = manifest_add_text(root, "file_identity_quality",
                                 r->file_key != 0u ? "session_key_only" : "unavailable");
      }
      if (!f_ok) {
        manifest_rejected("post-context file rename/identity field failed");
        cJSON_Delete(root);
        return -1;
      }
    }
    rc = manifest_finish(root, out);
  }
  cJSON_Delete(root);
  return rc;
}

static void artifact_source_identity_for(const EdrBehaviorRecord *r, char *out, size_t cap) {
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!r || cap < 65u) return;
  if (!r->event_id[0]) {
    /* candidate_signal_for is already the module's length-delimited semantic
     * commitment.  Reuse it rather than adding a second normalizer. */
    candidate_signal_for(r, out, cap);
    return;
  }
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, "edr-local-evidence-artifact-source-id-v1");
  candidate_digest_text(&ctx, r->event_id);
  edr_sha256_final(&ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = '\0';
}

static int context_fact_id_for_identity(const char *endpoint_id,
                                        const char *tenant_id,
                                        const char *source_identity,
                                        const char *manifest_template,
                                        char out[65]) {
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[] = "0123456789abcdef";
  if (!source_identity || !source_identity[0] || !manifest_template || !out) return -1;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, "edr-local-evidence-context-fact-v1");
  candidate_digest_text(&ctx, endpoint_id ? endpoint_id : "");
  candidate_digest_text(&ctx, tenant_id ? tenant_id : "");
  candidate_digest_text(&ctx, source_identity);
  candidate_digest_text(&ctx, manifest_template);
  edr_sha256_final(&ctx, digest);
  for (size_t i = 0u; i < sizeof(digest); ++i) {
    out[i * 2u] = hex[digest[i] >> 4u];
    out[i * 2u + 1u] = hex[digest[i] & 0x0fu];
  }
  out[64] = '\0';
  return 0;
}

static int context_fact_id_for(const EdrBehaviorRecord *r,
                               const char *manifest_template, char out[65]) {
  char source_identity[65];
  if (!r || !out) return -1;
  artifact_source_identity_for(r, source_identity, sizeof(source_identity));
  return context_fact_id_for_identity(r->endpoint_id, r->tenant_id, source_identity,
                                      manifest_template, out);
}

static char *context_candidate_id_json(const char *candidate_id) {
  cJSON *value;
  char *json;
  if (!candidate_id || !candidate_id[0] || !manifest_utf8_valid(candidate_id)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
    return NULL;
  }
  value = cJSON_CreateString(candidate_id);
  if (!value) { s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE; return NULL; }
  json = cJSON_PrintUnformatted(value);
  if (!json) s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
  cJSON_Delete(value);
  return json;
}

static int artifact_id_with_source(const EdrBehaviorRecord *r, const char *candidate_id,
                                   const char *artifact_type, const char *event_source,
                                   char *out, size_t out_cap) {
  char source_identity[65];
  const char *type_name = artifact_type && artifact_type[0] ? artifact_type : "artifact";
  int written;
  if (!candidate_id || !candidate_id[0] || !out || out_cap == 0u) {
    return -1;
  }
  /* The candidate bundle is a mutable representation of one candidate, not
   * another source event.  Give its UPSERT a candidate-stable artifact id so
   * enrichment replaces the manifest instead of accumulating sibling bundles. */
  if (strcmp(type_name, "p0_context_bundle") == 0) {
    event_source = "candidate";
  } else if (!event_source) {
    artifact_source_identity_for(r, source_identity, sizeof(source_identity));
    event_source = source_identity;
  }
  written = snprintf(out, out_cap, "%s:%s:%s", candidate_id, type_name, event_source);
  if (!event_source[0] || written < 0 || (size_t)written >= out_cap) {
    set_error("artifact source identity unavailable");
    return -1;
  }
  return 0;
}

static int artifact_id_for(const EdrBehaviorRecord *r, const char *candidate_id,
                           const char *artifact_type, char *out, size_t out_cap) {
  return artifact_id_with_source(r, candidate_id, artifact_type, NULL, out, out_cap);
}

#ifdef EDR_HAVE_ZSTD
/* Compress a single checksummed p0_context_bundle frame at level 1 using the
 * reusable CCtx under s_mutex. Returns 1 iff a strictly smaller valid frame
 * was produced; returns 0 so callers fall back cleanly to SQLITE_TEXT. */
static int try_compress_owner_frame_locked(const char *json, size_t n,
                                           void **out_frame, size_t *out_len) {
  *out_frame = NULL;
  *out_len = 0u;
  if (!json || n < 512u || n > EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
      !owner_frame_structure_bounded(json, n)) {
    return 0;
  }
  if (!s_owner_zstd_cctx) s_owner_zstd_cctx = ZSTD_createCCtx();
  if (!s_owner_zstd_cctx) return 0;
  size_t cap = ZSTD_compressBound(n);
  void *frame = malloc(cap);
  if (!frame) return 0;
  int ok = 0;
  if (!ZSTD_isError(ZSTD_CCtx_reset(s_owner_zstd_cctx, ZSTD_reset_session_only)) &&
      !ZSTD_isError(ZSTD_CCtx_setParameter(s_owner_zstd_cctx, ZSTD_c_compressionLevel, 1)) &&
      !ZSTD_isError(ZSTD_CCtx_setParameter(s_owner_zstd_cctx, ZSTD_c_checksumFlag, 1)) &&
      !ZSTD_isError(ZSTD_CCtx_setPledgedSrcSize(s_owner_zstd_cctx, n))) {
    size_t bytes = ZSTD_compress2(s_owner_zstd_cctx, frame, cap, json, n);
    if (!ZSTD_isError(bytes) && bytes >= 10u && bytes < n) {
      *out_frame = frame;
      *out_len = bytes;
      ok = 1;
    }
  }
  if (!ok) free(frame);
  return ok;
}
#endif

static int insert_artifact_sqlite(const EdrBehaviorRecord *r, const char *candidate_id,
                                  const char *artifact_type, const char *path,
                                  const char *sha256, const char *manifest_json,
                                  const char *upload_status) {
  if (!s_db || !candidate_id || !candidate_id[0]) {
    return -1;
  }
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
  size_t plain_len = manifest_json ? strlen(manifest_json) : 0u;
  void *compressed_frame = NULL;
  size_t compressed_len = 0u;
#ifdef EDR_HAVE_ZSTD
  if (artifact_type && !strcmp(artifact_type, "p0_context_bundle") &&
      owner_manifest_compression_enabled_locked()) {
    (void)try_compress_owner_frame_locked(manifest_json, plain_len,
                                          &compressed_frame, &compressed_len);
  }
#endif
  if (!sqlite_physical_write_allow(compressed_frame ? compressed_len : plain_len)) {
    free(compressed_frame);
    return -1;
  }
  char artifact_id[384];
  if (artifact_id_for(r, candidate_id, artifact_type, artifact_id,
                      sizeof(artifact_id)) != 0) {
    free(compressed_frame);
    return -1;
  }
  const char *sql =
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,"
      "sha256,manifest_json,created_ns,upload_status,minio_key) VALUES(?,?,?,?,?,?,?,?,?,?,?) "
      "ON CONFLICT(artifact_id) DO UPDATE SET upload_status=excluded.upload_status,"
      "manifest_json=excluded.manifest_json,created_ns=excluded.created_ns;";
  sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.insert_artifact, sql);
  if (!st) {
    free(compressed_frame);
    set_error("prepare artifacts failed");
    return -1;
  }
  bind_text(st, 1, artifact_id);
  bind_text(st, 2, r ? r->endpoint_id : "");
  bind_text(st, 3, r ? r->tenant_id : "");
  bind_text(st, 4, candidate_id);
  bind_text(st, 5, artifact_type);
  bind_text(st, 6, path);
  bind_text(st, 7, sha256);
  if (compressed_frame) {
    if (sqlite3_bind_blob(st, 8, compressed_frame, (int)compressed_len, SQLITE_TRANSIENT) != SQLITE_OK) {
      free(compressed_frame);
      set_error("bind compressed owner manifest failed");
      cache_stmt_release(st);
      return -1;
    }
    free(compressed_frame);
    compressed_frame = NULL;
  } else {
    bind_text(st, 8, manifest_json);
  }
  sqlite3_bind_int64(st, 9, (sqlite3_int64)now_unix_ns());
  bind_text(st, 10, upload_status ? upload_status : "local");
  bind_text(st, 11, "");
  int rc = sqlite3_step(st);
  if (rc != SQLITE_DONE) {
    char error[sizeof(s_status.last_error)];
    snprintf(error, sizeof(error), "insert artifacts failed: sqlite=%d (%s)",
             rc, sqlite3_errstr(rc));
    set_error(error);
  }
  cache_stmt_release(st);
  return rc == SQLITE_DONE ? 0 : -1;
}

typedef struct {
  uint32_t candidate_index;
  char artifact_id[384];
  char *candidate_id_json;
  char *prior_fact;
} PreparedContextRef;

typedef struct {
  char fact_id[65];
  char source_identity[65];
  char *manifest_template;
  PreparedContextRef *refs;
  uint32_t ref_count;
  uint32_t fact_insert;
} PreparedContextArtifacts;

static int p0_script_available_locked(void);
static int p0_script_qualified(const cJSON *event);
static void p0_script_capture_locked(const EdrBehaviorRecord *r, const char *trigger,
    unsigned first, char candidates[][160], uint32_t count, const PreparedContextArtifacts *post);
static void p0_script_delay_clear_locked(void);
static void p0_script_delay_stage_locked(const EdrBehaviorRecord *r);
static void p0_script_delay_drain_locked(const EdrBehaviorRecord *owner_rec,
    const char *candidate_id, int64_t post_until_ns);
static void p0_script_flood_reset_locked(void);
static int p0_script_flood_take_locked(EdrP0ScriptFloodAlert *out);
static int p0_script_delay_override_active(void);

static void sqlite_free_prepared_context_refs(PreparedContextArtifacts *prepared) {
  if (!prepared) return;
  for (uint32_t i = 0u; i < prepared->ref_count; ++i) {
    cJSON_free(prepared->refs[i].candidate_id_json);
    sqlite3_free(prepared->refs[i].prior_fact);
  }
  free(prepared->refs);
  prepared->refs = NULL;
  prepared->ref_count = 0u;
}

static void sqlite_free_prepared_context_artifacts(PreparedContextArtifacts *prepared) {
  if (!prepared) return;
  sqlite_free_prepared_context_refs(prepared);
  cJSON_free(prepared->manifest_template);
  memset(prepared, 0, sizeof(*prepared));
}

static int sqlite_prepare_context_fact(const EdrBehaviorRecord *r,
                                       PreparedContextArtifacts *prepared,
                                       sqlite3_stmt **snapshot) {
  /* Keep a row active even for a missing fact so all owner probes for one
   * event share the same implicit SQLite read snapshot. A hit with a NULL
   * manifest is invalid, not a missing fact. */
  static const char snapshot_sql[] =
      "SELECT f.manifest_template_json,f.fact_id FROM (SELECT ? AS id) x "
      "LEFT JOIN context_facts f ON f.fact_id=x.id;";
  static const char sql[] =
      "SELECT manifest_template_json FROM context_facts WHERE fact_id=?;";
  sqlite3_stmt *st = NULL;
  int step;
  if (!s_db || !r || !prepared) return -1;
  /* Reuse this invocation's captured source/parent snapshot after admission
   * maintenance. Keep its bytes/hash; re-read all mutable database state. */
  if (!prepared->manifest_template) {
    if (build_post_context_manifest_template_json(r, &prepared->manifest_template) != 0) {
      return -1;
    }
    /* One source digest belongs to this captured record, independent of
     * candidate fanout. Keep it with the frozen template across maintenance. */
    artifact_source_identity_for(r, prepared->source_identity, sizeof(prepared->source_identity));
    if (context_fact_id_for_identity(r->endpoint_id, r->tenant_id, prepared->source_identity,
                                     prepared->manifest_template, prepared->fact_id) != 0) {
      return -1;
    }
  }
  prepared->fact_insert = 0u;
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
  st = snapshot ? cache_stmt_get(&s_cached_stmts.context_fact_snapshot, snapshot_sql) :
                  cache_stmt_get(&s_cached_stmts.context_fact_lookup, sql);
  if (!st) {
    set_error("prepare context fact replay lookup failed");
    return -1;
  }
  if (sqlite3_bind_text(st, 1, prepared->fact_id, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    set_error("bind context fact replay lookup failed");
    cache_stmt_release(st);
    return -1;
  }
  step = sqlite3_step(st);
  if ((snapshot && step == SQLITE_ROW && sqlite3_column_type(st, 1) == SQLITE_NULL) ||
      (!snapshot && step == SQLITE_DONE)) {
    prepared->fact_insert = 1u;
  } else if (step == SQLITE_ROW) {
    const char *existing = (const char *)sqlite3_column_text(st, 0);
    if (!existing || strcmp(existing, prepared->manifest_template) != 0) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
      set_error("context fact hash collision");
      cache_stmt_release(st);
      return -1;
    }
  } else {
    set_error("read context fact replay manifest failed");
    cache_stmt_release(st);
    return -1;
  }
  if (snapshot) *snapshot = st;
  else cache_stmt_release(st);
  return 0;
}

/* Only a changed replay needs this check. Multiple owners normally share
 * one previous fact. Never replace an observed access with an incompatible
 * replay or attribute it to a new process occupying the same PID. */
static int context_transfer_replay_allowed(const char *fact, const char *next) {
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_prepare_v2(s_db,
      "SELECT json_type(manifest_template_json,'$.linux_syscall') IS NULL OR ("
      "json_extract(manifest_template_json,'$.linux_syscall','$.pid','$.process_start_key',"
      "'$.process_creation_filetime_100ns','$.event_time_ns')=json_extract(?2,'$.linux_syscall','$.pid',"
      "'$.process_start_key','$.process_creation_filetime_100ns','$.event_time_ns')) "
      "FROM context_facts WHERE fact_id=?1", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_bind_text(st, 1, fact, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_text(st, 2, next, -1, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 1;
  sqlite3_finalize(st);
  return ok;
}

static int sqlite_prepare_context_artifacts(const EdrBehaviorRecord *r,
                                            char candidate_ids[][160],
                                            uint32_t candidate_count,
                                            PreparedContextArtifacts *prepared) {
  sqlite3_stmt *st = NULL, *snapshot = NULL;
  if (!s_db || !r || !candidate_ids || candidate_count == 0u || !prepared) {
    return -1;
  }
  sqlite_free_prepared_context_refs(prepared);
  int share_snapshot = candidate_count > 1u && sqlite3_get_autocommit(s_db);
  if (sqlite_prepare_context_fact(r, prepared, share_snapshot ? &snapshot : NULL) != 0) goto fail;
  prepared->refs = (PreparedContextRef *)calloc(
      candidate_count, sizeof(PreparedContextRef));
  if (!prepared->refs) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    set_error("allocate post-context replay plan failed");
    goto fail;
  }
  st = edr_context_store_acquire_lookup(&s_context_store);
  if (!st) {
    set_error("prepare context reference replay lookup failed");
    goto fail;
  }
  const char *checked_fact = NULL;
  int fresh = 0;
  for (uint32_t i = 0u; i < candidate_count; ++i) {
    PreparedContextRef *ref = &prepared->refs[prepared->ref_count++];
    int step;
    if (!candidate_ids[i][0] ||
        artifact_id_with_source(r, candidate_ids[i], "post_context", prepared->source_identity,
                                ref->artifact_id, sizeof(ref->artifact_id)) != 0) goto fail;
    /* On wide fanout one indexed absence proof replaces N read probes.
     * The writer still rechecks every owner after maintenance/lock changes. */
    if (!i && snapshot && prepared->fact_insert && candidate_count >= 8u) {
      fresh = edr_context_store_fresh_source(&s_context_store, ref->artifact_id);
      if (fresh < 0) {
        set_error(s_context_store.error);
        goto fail;
      }
    }
    if (!fresh && edr_context_store_bind_lookup(&s_context_store, st, ref->artifact_id) != 0) {
      set_error(s_context_store.error);
      goto fail;
    }
    step = fresh ? SQLITE_DONE : sqlite3_step(st);
    if (step == SQLITE_ROW) {
      const char *existing_candidate = (const char *)sqlite3_column_text(st, 0);
      const char *existing_fact = (const char *)sqlite3_column_text(st, 1);
      int candidate_matches = existing_candidate &&
                              strcmp(existing_candidate, candidate_ids[i]) == 0;
      int exact = candidate_matches && existing_fact &&
                  strcmp(existing_fact, prepared->fact_id) == 0;
      if (!exact && candidate_matches) {
        if (!existing_fact || !*existing_fact ||
            ((!checked_fact || strcmp(checked_fact, existing_fact)) &&
             !context_transfer_replay_allowed(existing_fact, prepared->manifest_template))) {
          set_error("post-context replay cannot verify prior Linux memory transfer");
          goto fail;
        }
        /* Carry the exact validated identity across snapshot release. */
        ref->prior_fact = sqlite3_mprintf("%s", existing_fact);
        if (!ref->prior_fact) {
          s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
          set_error("allocate context replay fact identity failed");
          goto fail;
        }
        checked_fact = ref->prior_fact;
      }
      if (sqlite3_step(st) != SQLITE_DONE) {
        set_error("ambiguous context reference replay identity");
        goto fail;
      }
      (void)sqlite3_reset(st);
      (void)sqlite3_clear_bindings(st);
      if (exact) { --prepared->ref_count; continue; }
      if (!candidate_matches) {
        s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
        set_error("context reference candidate conflict");
        goto fail;
      }
    } else if (step != SQLITE_DONE) {
      set_error("read context reference replay state failed");
      goto fail;
    }
    ref->candidate_id_json = context_candidate_id_json(candidate_ids[i]);
    if (!ref->candidate_id_json) {
      set_error("encode context reference candidate id failed");
      goto fail;
    }
    ref->candidate_index = i;
  }
  /* End the read before admission can run maintenance or start a writer. */
  if (snapshot && sqlite3_step(snapshot) != SQLITE_DONE) {
    set_error("finish context fact replay snapshot failed");
    goto fail;
  }
  edr_context_store_release_lookup(&s_context_store, st);
  cache_stmt_release(snapshot);
  return 0;
fail:
  edr_context_store_release_lookup(&s_context_store, st);
  cache_stmt_release(snapshot);
  sqlite_free_prepared_context_artifacts(prepared);
  return -1;
}

/* Preserve all-or-none post-context attribution when one event belongs to
 * multiple live candidate windows.  A failed row cannot leave an arbitrary
 * prefix of candidates looking complete. */
static int sqlite_commit_candidate_transaction(void);

static void sqlite_fence_failed_rollback(const char *operation) {
  if (sqlite3_get_autocommit(s_db)) return;
  sqlite_rollback_silent();
  if (sqlite3_get_autocommit(s_db)) return;
  char cause[sizeof(s_status.last_error)];
  snprintf(cause, sizeof(cause), "%s rollback failed after: %.120s", operation, s_status.last_error);
  set_error(cause);
  s_context_rollback.db = s_db;
  s_context_store.db = s_db = NULL;
  s_status.db_open = 0;
  sqlite_maintenance_park(MAINTENANCE_BACKOFF);
}

static int sqlite_record_context_artifacts(const EdrBehaviorRecord *r,
                                           char candidate_ids[][160],
                                           const PreparedContextArtifacts *prepared, int tx_owned) {
  sqlite3_int64 written_ns;
  if (!r || !candidate_ids || !prepared ||
      (!prepared->fact_insert && prepared->ref_count == 0u) ||
      (tx_owned ? sqlite3_get_autocommit(s_db) : exec_sql("BEGIN IMMEDIATE;") != 0)) {
    return -1;
  }
  /* Admission can run maintenance after the fanout was prepared. A retired
   * candidate may therefore still be named by this call's saved RAM IDs even
   * though maintenance cleared its window. Recheck every changed target in
   * the write transaction before inserting either a shared fact or any ref.
   * An old retained candidate is still a valid owner; this does not promote
   * its retention policy. Reject the complete fanout if any owner is missing. */
  sqlite3_stmt *owner = NULL;
  int owner_cached = 0;
  char owner_sql[256u + EDR_EVIDENCE_CONTEXT_WINDOWS * 7u];
  size_t owner_sql_used = 0u;
  /* Each changed edge must name a distinct retained owner. Validate the
   * bounded set in one indexed query, inside this write transaction, instead
   * of stepping the same owner lookup once per edge. COUNT also rejects a
   * duplicate ID in the prepared set; it can never hide a missing owner. */
  if (prepared->ref_count > EDR_EVIDENCE_CONTEXT_WINDOWS) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
    set_error("context retained-owner set exceeds window bound; fanout rejected");
    goto rollback;
  }
  /* Restrict the search to the requested candidate keys. Keeping the
   * scope and retention checks in COUNT avoids scanning unrelated rows
   * with the same endpoint and tenant for every source event. */
  int owner_sql_bytes = snprintf(owner_sql, sizeof(owner_sql),
      "SELECT COUNT(CASE WHEN local_retention_state='retained' AND endpoint_id=?1 AND tenant_id=?2 "
      "THEN 1 END) FROM p0_candidates WHERE candidate_id IN (");
  if (owner_sql_bytes < 0 || (size_t)owner_sql_bytes >= sizeof(owner_sql)) goto owner_prepare_failed;
  owner_sql_used = (size_t)owner_sql_bytes;
  for (uint32_t i = 0u; i < prepared->ref_count; ++i) {
    const PreparedContextRef *ref = &prepared->refs[i];
    if (ref->candidate_index >= EDR_EVIDENCE_CONTEXT_WINDOWS ||
        !candidate_ids[ref->candidate_index][0]) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
      set_error("context retained-owner identity unavailable; fanout rejected");
      goto rollback;
    }
    owner_sql_bytes = snprintf(owner_sql + owner_sql_used, sizeof(owner_sql) - owner_sql_used,
        "%s?%u", i ? "," : "", i + 3u);
    if (owner_sql_bytes < 0 || (size_t)owner_sql_bytes >= sizeof(owner_sql) - owner_sql_used)
      goto owner_prepare_failed;
    owner_sql_used += (size_t)owner_sql_bytes;
  }
  if (owner_sql_used + 3u > sizeof(owner_sql)) goto owner_prepare_failed;
  memcpy(owner_sql + owner_sql_used, ");", 3u);
  if (prepared->ref_count) {
    if (prepared->ref_count <= sizeof(s_cached_stmts.context_owner_check) /
                                  sizeof(s_cached_stmts.context_owner_check[0])) {
      owner = cache_stmt_get(&s_cached_stmts.context_owner_check[prepared->ref_count - 1u], owner_sql);
      owner_cached = 1;
    } else if (sqlite3_prepare_v2(s_db, owner_sql, -1, &owner, NULL) != SQLITE_OK) {
      owner = NULL;
    }
    if (!owner ||
        sqlite3_bind_text(owner, 1, r->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(owner, 2, r->tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK)
      goto owner_prepare_failed;
  }
  for (uint32_t i = 0u; i < prepared->ref_count; ++i)
    if (sqlite3_bind_text(owner, (int)i + 3, candidate_ids[prepared->refs[i].candidate_index],
        -1, SQLITE_TRANSIENT) != SQLITE_OK) goto owner_prepare_failed;
  if (prepared->ref_count) {
    int rc = sqlite3_step(owner);
    if (rc != SQLITE_ROW) {
      set_error("read context retained-owner validation failed");
      if (owner_cached) cache_stmt_release(owner); else sqlite3_finalize(owner);
      goto rollback;
    }
    if (sqlite3_column_int64(owner, 0) != (sqlite3_int64)prepared->ref_count) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
      set_error("context candidate missing, retired, duplicated or scope changed; fanout rejected");
      if (owner_cached) cache_stmt_release(owner); else sqlite3_finalize(owner);
      goto rollback;
    }
    if (sqlite3_step(owner) != SQLITE_DONE) goto owner_prepare_failed;
  }
  if (owner_cached) cache_stmt_release(owner); else sqlite3_finalize(owner);
  owner = NULL;
  written_ns = (sqlite3_int64)now_unix_ns();
  if (prepared->fact_insert) {
    static const char fact_sql[] =
        "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,"
        "created_ns,updated_ns) VALUES(?,?,?,?,?,?);";
    sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.context_fact_insert, fact_sql);
    if (!st) {
      set_error("prepare context fact upsert failed");
      goto rollback;
    }
    bind_text(st, 1, prepared->fact_id);
    bind_text(st, 2, r->endpoint_id);
    bind_text(st, 3, r->tenant_id);
    bind_text(st, 4, prepared->manifest_template);
    sqlite3_bind_int64(st, 5, written_ns);
    sqlite3_bind_int64(st, 6, written_ns);
    int fact_rc = sqlite3_step(st);
    if (fact_rc != SQLITE_DONE) {
      char error[sizeof(s_status.last_error)];
      snprintf(error, sizeof(error), "upsert context fact failed: sqlite=%d (%s)",
               fact_rc, sqlite3_errstr(fact_rc));
      set_error(error);
      cache_stmt_release(st);
      goto rollback;
    }
    cache_stmt_release(st);
    edr_hh_record(&s_heavy_hitters, r->process_name, hh_best_path(r), r->type, 0u,
                  (uint64_t)strlen(prepared->manifest_template) + 64u);
  }
  EdrContextWriter writer;
  if (edr_context_writer_open(&s_context_store, &writer, 0) != 0) {
    set_error(s_context_store.error);
    goto rollback;
  }
  for (uint32_t i = 0u; i < prepared->ref_count; ++i) {
    const PreparedContextRef *ref = &prepared->refs[i];
    writer.expected_fact = ref->prior_fact ? ref->prior_fact : "";
    if (edr_context_writer_put(&writer, ref->artifact_id,
          candidate_ids[ref->candidate_index], prepared->fact_id,
          ref->candidate_id_json, written_ns, 0, "local_manifest", "") != 0) {
      set_error(s_context_store.error);
      edr_context_writer_close(&writer);
      goto rollback;
    }
  }
  if (edr_context_writer_flush(&writer) != 0) {
    set_error(s_context_store.error);
    edr_context_writer_close(&writer);
    goto rollback;
  }
  edr_context_writer_close(&writer);
  if (!tx_owned && sqlite_commit_candidate_transaction() != 0) {
    goto rollback;
  }
  return 0;
owner_prepare_failed:
  set_error("prepare context retained-owner validation failed");
  if (owner_cached) cache_stmt_release(owner); else sqlite3_finalize(owner);
rollback:
  sqlite_fence_failed_rollback("context");
  return -1;
}

/* The hot ring carries only identities of committed network facts. Link a
 * still-available fact, never reconstruct a source from the partial ring. */
static int existing_network_fact(const EdrBehaviorRecord *r, const NetworkContextLink *link,
                                 PreparedContextArtifacts *a) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(s_db,
      "SELECT manifest_template_json FROM context_facts WHERE fact_id=? AND tenant_id=? AND endpoint_id=?;",
      -1, &st, NULL);
  if (rc == SQLITE_OK) {
    bind_text(st, 1, link->fact_id);
    bind_text(st, 2, r->tenant_id);
    bind_text(st, 3, r->endpoint_id);
    rc = sqlite3_step(st);
  }
  if (rc == SQLITE_ROW) {
    const char *json = (const char *)sqlite3_column_text(st, 0);
    int n = sqlite3_column_bytes(st, 0);
    if (json && n > 0 && (size_t)n <= EDR_EVIDENCE_MANIFEST_MAX_BYTES && !memchr(json, 0, n) &&
        !context_fact_id_for_identity(r->endpoint_id, r->tenant_id, link->source_identity, json, a->fact_id) &&
        !strcmp(link->fact_id, a->fact_id)) {
      copy_s(a->source_identity, sizeof(a->source_identity), link->source_identity);
      a->manifest_template = cJSON_malloc((size_t)n + 1u);
      if (a->manifest_template) memcpy(a->manifest_template, json, (size_t)n + 1u);
    }
  }
  sqlite3_finalize(st);
  if (!a->manifest_template) {
    set_error("promoted network context missing or invalid");
    return -1;
  }
  return 0;
}

static int sqlite_record_budgeted_context_artifacts(const EdrBehaviorRecord *r,
                                                    char candidate_ids[][160],
                                                    uint32_t candidate_count,
                                                    EvidenceWriteClass write_class,
                                                    uint32_t *written, const NetworkContextLink *link) {
  const unsigned type = link ? (unsigned)EDR_EVENT_NET_CONNECT : (unsigned)r->type;
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
  PreparedContextArtifacts prepared = {0};
  uint32_t budget_units;
  uint32_t materialized_changes;
  uint64_t maintenance_runs;
  if (written) *written = 0u;
  if (link && existing_network_fact(r, link, &prepared)) return -1;
  if (sqlite_prepare_context_artifacts(r, candidate_ids, candidate_count,
                                       &prepared) != 0) {
    return -1;
  }
  budget_units = (prepared.fact_insert || prepared.ref_count) ? 1u : 0u;
  materialized_changes = prepared.ref_count;
  if (budget_units == 0u) {
    if (type == EDR_EVENT_SCRIPT_POWERSHELL)
      p0_script_capture_locked(r, NULL, 0, candidate_ids, candidate_count, &prepared);
    sqlite_free_prepared_context_artifacts(&prepared);
    return 0;
  }
  maintenance_runs = s_status.maintenance_runs;
  if (!sqlite_size_budget_allow()) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_CAPACITY;
    sqlite_free_prepared_context_artifacts(&prepared);
    return -1;
  }
  if (s_status.maintenance_runs != maintenance_runs) {
    /* Capacity maintenance may remove the last old ref and its fact after
     * preparation. Recheck before writing a ref to that fact. */
    if (sqlite_prepare_context_artifacts(r, candidate_ids, candidate_count,
                                         &prepared) != 0) return -1;
    budget_units = (prepared.fact_insert || prepared.ref_count) ? 1u : 0u;
    materialized_changes = prepared.ref_count;
    if (budget_units == 0u) {
      sqlite_free_prepared_context_artifacts(&prepared);
      return 0;
    }
  }
  if (link && prepared.fact_insert) {
    sqlite_free_prepared_context_artifacts(&prepared);
    set_error("promoted network fact retired during admission");
    return -1;
  }
  uint32_t reservation;
  if (!sqlite_write_budget_allow(budget_units, write_class, &reservation)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_WRITE_BUDGET;
    sqlite_free_prepared_context_artifacts(&prepared);
    return -1;
  }
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
  if (sqlite_record_context_artifacts(r, candidate_ids, &prepared, 0) != 0) {
    if (s_context_rollback.db) {
      s_context_rollback.reserved_units = reservation;
      s_context_rollback.budget_minute = s_write_budget_minute;
    } else {
      sqlite_write_budget_release(reservation, s_write_budget_minute);
    }
    sqlite_free_prepared_context_artifacts(&prepared);
    return -1;
  }
  s_status.context_facts_written += prepared.fact_insert;
  s_status.context_refs_written += prepared.ref_count;
  if (type < EDR_LOCAL_EVIDENCE_EVENT_TYPE_BUCKETS) {
    s_status.context_ref_writes_by_event_type[type] +=
        prepared.ref_count;
  }
  for (uint32_t i = 0u; i < prepared.ref_count; ++i) {
    const char *cid = candidate_ids[prepared.refs[i].candidate_index];
    for (size_t j = 0u; j < EDR_EVIDENCE_CONTEXT_WINDOWS; ++j) {
      ContextWindowSlot *w = &s_context_windows[j];
      if (w->pid && !strcmp(w->candidate_id, cid) &&
          w->post_refs_written < UINT32_MAX) {
        w->post_refs_written++;
      }
    }
  }
  if (!link && type == EDR_EVENT_NET_CONNECT && r->event_id[0]) {
    uint32_t slot = (s_context_ring_pos - 1u) % EDR_EVIDENCE_CONTEXT_RING_SLOTS;
    NetworkContextLink *committed = &s_context_details[slot].network;
    copy_s(committed->source_identity, sizeof(committed->source_identity), prepared.source_identity);
    copy_s(committed->fact_id, sizeof(committed->fact_id), prepared.fact_id);
  }
  if (written) *written = materialized_changes;
  if (type == EDR_EVENT_SCRIPT_POWERSHELL)
    p0_script_capture_locked(r, NULL, 0, candidate_ids, candidate_count, &prepared);
  sqlite_free_prepared_context_artifacts(&prepared);
  return 0;
}

static void sqlite_rollback_silent(void) {
  char *err = NULL;
  if (s_db) {
    (void)sqlite3_exec(s_db, "ROLLBACK;", NULL, NULL, &err);
  }
  sqlite3_free(err);
  s_retention_clock.pending = 0;
}

static int sqlite_commit_candidate_transaction(void) {
  int rc;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  s_test_commit_active = 1;
#endif
  rc = exec_sql("COMMIT;");
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  s_test_commit_active = 0;
#endif
  if (rc != 0) {
    sqlite_rollback_silent();
    return -1;
  }
  sqlite_retention_clock_committed();
  return 0;
}

static const char *legacy_context_source_identity(const char *artifact_id) {
  static const char marker[] = ":post_context:";
  const char *found = NULL;
  const char *cursor = artifact_id;
  if (!artifact_id) return NULL;
  while ((cursor = strstr(cursor, marker)) != NULL) {
    found = cursor + sizeof(marker) - 1u;
    cursor = found;
  }
  if (!found || strlen(found) != 64u) return NULL;
  for (const unsigned char *p = (const unsigned char *)found; *p; ++p) {
    if (!isxdigit(*p)) return NULL;
  }
  return found;
}

/* Previously shipped databases stored one complete post-context JSON payload
 * per candidate. Normalize those rows only after every fact and edge has been
 * rebuilt in the same transaction. Reopening is therefore idempotent after a
 * success and retries the untouched legacy rows after any failure. */
static int sqlite_migrate_legacy_context_artifacts(void) {
  static const char select_sql[] =
      "SELECT a.artifact_id,a.endpoint_id,a.tenant_id,a.candidate_id,a.manifest_json,"
      "a.created_ns,a.upload_status,a.minio_key FROM artifacts a "
      "LEFT JOIN context_reference_projection r ON r.artifact_id=a.artifact_id "
      "WHERE a.artifact_type='post_context' AND "
      "(r.artifact_id IS NULL OR a.created_ns>r.created_ns) "
      "ORDER BY a.created_ns,a.artifact_id;";
  static const char fact_sql[] =
      "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,"
      "created_ns,updated_ns) VALUES(?,?,?,?,?,?) "
      "ON CONFLICT(fact_id) DO NOTHING;";
  static const char normalize_sql[] =
      "SELECT "
      "CASE WHEN json_valid(?1) THEN json_type(?1,'$') END,"
      "CASE WHEN json_valid(?1) THEN json_type(?1,'$.candidate_id') END,"
      "CASE WHEN json_valid(?1) THEN json_extract(?1,'$.candidate_id') END,"
      "CASE WHEN json_valid(?1) THEN "
      "json_set(?1,'$.candidate_id',json('null')) END;";
  static const char fact_lookup_sql[] =
      "SELECT endpoint_id,tenant_id,manifest_template_json "
      "FROM context_facts WHERE fact_id=?;";
  sqlite3_stmt *select_st = NULL;
  sqlite3_stmt *normalize_st = NULL;
  sqlite3_stmt *fact_st = NULL;
  sqlite3_stmt *fact_lookup_st = NULL;
  EdrContextWriter writer;
  memset(&writer, 0, sizeof(writer));
  int result = -1;
  if (!s_db || exec_sql("BEGIN IMMEDIATE;") != 0) return -1;
  if (sqlite3_prepare_v2(s_db, select_sql, -1, &select_st, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db, normalize_sql, -1, &normalize_st, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db, fact_sql, -1, &fact_st, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db, fact_lookup_sql, -1, &fact_lookup_st, NULL) != SQLITE_OK ||
      edr_context_writer_open(&s_context_store, &writer, 0) != 0) {
    set_error("prepare legacy context normalization failed");
    goto done;
  }
  for (;;) {
    int step = sqlite3_step(select_st);
    if (step == SQLITE_DONE) break;
    if (step != SQLITE_ROW) {
      set_error("read legacy context artifact failed");
      goto done;
    }
    const char *artifact_id = (const char *)sqlite3_column_text(select_st, 0);
    const char *endpoint_id = (const char *)sqlite3_column_text(select_st, 1);
    const char *tenant_id = (const char *)sqlite3_column_text(select_st, 2);
    const char *candidate_id = (const char *)sqlite3_column_text(select_st, 3);
    const char *manifest_json = (const char *)sqlite3_column_text(select_st, 4);
    int manifest_bytes = sqlite3_column_bytes(select_st, 4);
    sqlite3_int64 created_ns = sqlite3_column_int64(select_st, 5);
    const char *upload_status = (const char *)sqlite3_column_text(select_st, 6);
    const char *minio_key = (const char *)sqlite3_column_text(select_st, 7);
    const char *source_identity = legacy_context_source_identity(artifact_id);
    const char *manifest_template = NULL;
    char fact_id[65];
    char *candidate_json = NULL;
    if (!artifact_id || !candidate_id || !candidate_id[0] || !source_identity) {
      set_error("legacy context artifact identity invalid");
      goto row_done;
    }
    if (sqlite3_column_type(select_st, 4) != SQLITE_TEXT || !manifest_json ||
        manifest_bytes <= 0 ||
        (size_t)manifest_bytes > EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
        !edr_utf8_text_valid(manifest_json, (size_t)manifest_bytes)) {
      set_error("legacy context manifest invalid");
      goto row_done;
    }
    sqlite3_reset(normalize_st);
    sqlite3_clear_bindings(normalize_st);
    if (sqlite3_bind_text(normalize_st, 1, manifest_json, manifest_bytes,
                          SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(normalize_st) != SQLITE_ROW) {
      set_error("normalize legacy context manifest failed");
      goto row_done;
    }
    {
      const char *root_type = (const char *)sqlite3_column_text(normalize_st, 0);
      const char *candidate_type = (const char *)sqlite3_column_text(normalize_st, 1);
      const char *manifest_candidate =
          (const char *)sqlite3_column_text(normalize_st, 2);
      manifest_template = (const char *)sqlite3_column_text(normalize_st, 3);
      if (!root_type || strcmp(root_type, "object") != 0 || !candidate_type ||
          strcmp(candidate_type, "text") != 0 || !manifest_candidate ||
          strcmp(manifest_candidate, candidate_id) != 0 || !manifest_template ||
          sqlite3_column_bytes(normalize_st, 3) <= 0 ||
          (size_t)sqlite3_column_bytes(normalize_st, 3) >
              EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
          strstr(manifest_template, "\"candidate_id\":null") == NULL) {
        set_error("legacy context manifest invalid");
        goto row_done;
      }
    }
    candidate_json = context_candidate_id_json(candidate_id);
    if (!candidate_json ||
        context_fact_id_for_identity(endpoint_id, tenant_id, source_identity,
                                     manifest_template, fact_id) != 0) {
      set_error("normalize legacy context manifest failed");
      goto row_done;
    }
    sqlite3_reset(fact_st);
    sqlite3_clear_bindings(fact_st);
    bind_text(fact_st, 1, fact_id);
    bind_text(fact_st, 2, endpoint_id ? endpoint_id : "");
    bind_text(fact_st, 3, tenant_id ? tenant_id : "");
    bind_text(fact_st, 4, manifest_template);
    sqlite3_bind_int64(fact_st, 5, created_ns);
    sqlite3_bind_int64(fact_st, 6, created_ns);
    if (sqlite3_step(fact_st) != SQLITE_DONE) {
      set_error("migrate legacy context fact failed");
      goto row_done;
    }
    sqlite3_reset(fact_lookup_st);
    sqlite3_clear_bindings(fact_lookup_st);
    bind_text(fact_lookup_st, 1, fact_id);
    if (sqlite3_step(fact_lookup_st) != SQLITE_ROW) {
      set_error("verify migrated legacy context fact failed");
      goto row_done;
    }
    {
      const char *stored_endpoint =
          (const char *)sqlite3_column_text(fact_lookup_st, 0);
      const char *stored_tenant =
          (const char *)sqlite3_column_text(fact_lookup_st, 1);
      const char *stored_manifest =
          (const char *)sqlite3_column_text(fact_lookup_st, 2);
      if (!stored_endpoint || strcmp(stored_endpoint, endpoint_id ? endpoint_id : "") != 0 ||
          !stored_tenant || strcmp(stored_tenant, tenant_id ? tenant_id : "") != 0 ||
          !stored_manifest || strcmp(stored_manifest, manifest_template) != 0) {
        set_error("legacy context fact hash collision");
        goto row_done;
      }
    }
    if (edr_context_writer_put(&writer, artifact_id, candidate_id, fact_id,
          candidate_json, created_ns, 0, upload_status ? upload_status : "local_manifest",
          minio_key ? minio_key : "") != 0) {
      set_error(s_context_store.error);
      goto row_done;
    }
    cJSON_free(candidate_json);
    continue;

row_done:
    cJSON_free(candidate_json);
    goto done;
  }
  if (edr_context_writer_flush(&writer) != 0) {
    set_error(s_context_store.error);
    goto done;
  }
  edr_context_writer_close(&writer);
  if (exec_sql("COMMIT;") != 0) {
    goto done;
  }
  result = 0;

done:
  edr_context_writer_close(&writer);
  sqlite3_finalize(fact_lookup_st);
  sqlite3_finalize(fact_st);
  sqlite3_finalize(normalize_st);
  sqlite3_finalize(select_st);
  if (result != 0) sqlite_rollback_silent();
  return result;
}

/* A durable candidate is updated even after the small in-memory reuse window
 * expires (or after a restart).  This avoids treating an enrichment replay as
 * a fresh admission and charging it against the bounded new-candidate budget. */
static int sqlite_candidate_exists(const char *candidate_id) {
  sqlite3_stmt *st = NULL;
  int exists = -1;
  if (!s_db || !candidate_id || !candidate_id[0]) {
    return 0;
  }
  st = cache_stmt_get(&s_cached_stmts.candidate_exists,
                      "SELECT 1 FROM p0_candidates WHERE candidate_id=? LIMIT 1;");
  if (!st) {
    set_error("prepare p0_candidates lookup failed");
    return -1;
  }
  if (sqlite3_bind_text(st, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK) {
    int rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) exists = 1;
    else if (rc == SQLITE_DONE) exists = 0;
  }
  if (exists < 0) set_error("p0_candidates lookup failed; existing owner state unknown");
  cache_stmt_release(st);
  return exists;
}

/* The warm slot proposes an owner. The durable scope can veto a guess, but
 * cannot reconstruct a legacy cross-provider bridge or prove it was unused.
 * Read a bounded prefix of the existing index inside the candidate write
 * transaction. An owner with a possible generation can compete in either
 * direction. For a bound record selecting an unbound owner, every other
 * same-type unbound row can also compete. The stored time can be frozen at the
 * first event, and older owners may lack their original source semantics. */
static int sqlite_anonymous_alias_scope(const EdrBehaviorRecord *r, const char *owner,
                                        int owner_bound,
                                        const EvidenceProcessGeneration *expected_generation) {
  /* A competing writer can erase earlier bridge history and leave the same
   * rows. Before linking a different key, require this connection's original
   * data version. The transaction pins the result through commit. */
  if (s_anonymous_alias_data_version <= 0) return 0;
  if (owner) {
    sqlite3_int64 version;
    if (sqlite_read_data_version(&version) != 0 || version <= 0) {
      set_error("candidate alias data version lookup failed");
      return -1;
    }
    if (version != s_anonymous_alias_data_version) {
      s_anonymous_alias_data_version = 0;
      return 0;
    }
  }
  enum { candidate_scope_limit = 32 };
  const char *sql =
      "SELECT candidate_id,type,process_start_key,process_creation_filetime_100ns,local_retention_state "
      "FROM p0_candidates INDEXED BY idx_candidates_retention_generation "
      "WHERE endpoint_id=?1 AND tenant_id=?2 AND pid=?3 LIMIT ?4;";
  sqlite3_stmt *st = NULL;
  int result = -1, chosen_retained = owner == NULL;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, r->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, r->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int64(st, 3, r->pid) != SQLITE_OK ||
      sqlite3_bind_int(st, 4, candidate_scope_limit + 1) != SQLITE_OK) goto done;
  int step;
  unsigned count = 0;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (++count > candidate_scope_limit || sqlite3_column_type(st, 1) != SQLITE_INTEGER) {
      result = 0;
      goto done;
    }
    if (sqlite3_column_int64(st, 1) != (sqlite3_int64)r->type) continue;
    const char *id = (const char *)sqlite3_column_text(st, 0);
    const char *key = (const char *)sqlite3_column_text(st, 2);
    const char *birth = (const char *)sqlite3_column_text(st, 3);
    const char *state = (const char *)sqlite3_column_text(st, 4);
    if (sqlite3_column_type(st, 0) == SQLITE_NULL ||
        sqlite3_column_type(st, 4) == SQLITE_NULL) {
      result = 0;
      goto done;
    }
    if (!id || !state ||
        (!key && sqlite3_column_type(st, 2) != SQLITE_NULL) ||
        (!birth && sqlite3_column_type(st, 3) != SQLITE_NULL)) goto done;
    int tuple_missing = key && (!*key || strcmp(key, "0") == 0) &&
                        birth && (!*birth || strcmp(birth, "0") == 0);
    if (owner && strcmp(id, owner) == 0) {
      uint64_t start_key = 0u, creation = 0u;
      chosen_retained = strcmp(state, "retained") == 0 &&
          (owner_bound ? sqlite_decimal_u64(key, &start_key) &&
                         sqlite_decimal_u64(birth, &creation) : tuple_missing);
      if (chosen_retained && expected_generation &&
          (start_key != expected_generation->process_start_key ||
           creation != expected_generation->creation_filetime_100ns)) chosen_retained = 0;
    } else if ((owner && !owner_bound) || !tuple_missing) {
      result = 0;
      goto done;
    }
  }
  if (step == SQLITE_DONE) result = chosen_retained;
done:
  if (result < 0) set_error("candidate alias scope lookup failed");
  sqlite3_finalize(st);
  return result;
}

typedef struct {
  const char *alias;
  int alias_kind;
  int new_unbound_bridge;
  int existing;
  int used_alias;
} CandidateAnonymousOwner;

static int command_fact_key(const EdrBehaviorRecord *r, char key[80]);

typedef struct {
  ProcessTreeEntry parent;
  int parent_known, parent_generation_conflict;
  int subject_command_unavailable, parent_command_unavailable;
  int command_dependency_missing;
} RetainedAlertParentContext;

/* This is a local fact, referenced by the existing candidate retirement group.
 * The command body is shared through the existing generation-bound artifact;
 * it is never copied into a pending upload or a per-alert manifest. */
static int sqlite_record_alert_parent_context(const EdrBehaviorRecord *r,
    const char *candidate_id, const RetainedAlertParentContext *context,
    const char *parent_command_ref, unsigned *facts_written,
    unsigned *refs_written) {
  cJSON *root = manifest_create_object(), *child = NULL, *parent = NULL;
  char *json = NULL, *candidate_json = NULL;
  char fact_id[65], artifact_id[256];
  sqlite3_stmt *lookup_st = NULL, *fact_st = NULL;
  int result = -1, reference_exists = 0;
  *facts_written = *refs_written = 0u;
  if (!root) goto done;
  uint8_t parent_state = edr_parent_pid_effective_state(r->ppid, r->parent_pid_state);
  if (parent_state > EDR_PARENT_PID_CONFLICT ||
      (parent_state == EDR_PARENT_PID_KNOWN && (!r->ppid || r->ppid == r->pid)) ||
      (parent_state == EDR_PARENT_PID_EXPLICIT_ZERO && r->ppid)) parent_state = EDR_PARENT_PID_INVALID;
  child = cJSON_AddObjectToObject(root, "child");
  int ok = child &&
      manifest_add_text(root, "schema", "edr.local-alert-parent-context.v1") &&
      cJSON_AddNullToObject(root, "candidate_id") &&
      manifest_add_text(root, "source_event_id", r->event_id) &&
      manifest_add_u64_text(root, "event_time_ns", (uint64_t)record_time_ns(r)) &&
      manifest_add_u64(child, "pid", r->pid) &&
      manifest_add_u64_text(child, "process_start_key", r->process_start_key) &&
      manifest_add_u64_text(child, "process_creation_filetime_100ns", r->process_creation_filetime_100ns) &&
      manifest_add_u64(root, "parent_pid", r->ppid) &&
      manifest_add_u64(root, "parent_pid_state", parent_state) &&
      cJSON_AddBoolToObject(root, "parent_generation_conflict", context->parent_generation_conflict);
  if (ok && context->parent_known) {
    const ProcessTreeEntry *p = &context->parent;
    parent = cJSON_AddObjectToObject(root, "parent");
    const char *path_quality = !p->exe_path[0] ? "missing" :
        (p->source_truncation_mask & EDR_PTC_SOURCE_TRUNC_EXE_PATH) ? "truncated" : "complete";
    const char *command_quality = parent_command_ref[0] ? "complete" :
        (p->source_truncation_mask & EDR_PTC_SOURCE_TRUNC_CMDLINE) ? "truncated" :
        p->cmdline[0] ? "unknown" : "missing";
    ok = parent && manifest_add_u64(parent, "pid", p->pid) &&
        manifest_add_u64(parent, "parent_pid_state", EDR_PARENT_PID_KNOWN) &&
        manifest_add_u64_text(parent, "process_start_key", p->process_start_key) &&
        manifest_add_u64_text(parent, "process_creation_filetime_100ns", p->creation_filetime_100ns) &&
        manifest_add_text(parent, "name", p->process_name) &&
        manifest_add_text(parent, "path", p->exe_path) &&
        manifest_add_text(parent, "path_quality", path_quality) &&
        manifest_add_text(parent, "command_fact_ref", parent_command_ref) &&
        manifest_add_text(parent, "cmdline_quality", command_quality);
  } else if (ok) ok = cJSON_AddNullToObject(root, "parent") != NULL;
  if (!ok || manifest_finish(root, &json) != 0 ||
      context_fact_id_for(r, json, fact_id) != 0) goto done;
  int n = snprintf(artifact_id, sizeof(artifact_id), "%s:alert_parent_context", candidate_id);
  if (n <= 0 || (size_t)n >= sizeof(artifact_id)) goto done;
  lookup_st = edr_context_store_acquire_lookup(&s_context_store);
  if (!lookup_st || edr_context_store_bind_lookup(&s_context_store, lookup_st, artifact_id) != 0) goto done;
  int step = sqlite3_step(lookup_st);
  if (step == SQLITE_ROW) {
    const char *owner = (const char *)sqlite3_column_text(lookup_st, 0);
    const char *prior = (const char *)sqlite3_column_text(lookup_st, 1);
    int same = owner && prior && !strcmp(owner, candidate_id) && !strcmp(prior, fact_id);
    if (!same || sqlite3_step(lookup_st) != SQLITE_DONE) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
      set_error("alert parent context differs from its frozen source snapshot");
      goto done;
    }
    reference_exists = 1;
  }
  else if (step != SQLITE_DONE) goto done;
  edr_context_store_release_lookup(&s_context_store, lookup_st); lookup_st = NULL;
  fact_st = cache_stmt_get(&s_cached_stmts.context_fact_lookup,
                           "SELECT manifest_template_json FROM context_facts WHERE fact_id=?;");
  if (!fact_st) goto done;
  bind_text(fact_st, 1, fact_id);
  step = sqlite3_step(fact_st);
  if (step == SQLITE_ROW) {
    const char *prior = (const char *)sqlite3_column_text(fact_st, 0);
    if (!prior || strcmp(prior, json)) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
      set_error("alert parent context fact hash collision"); goto done;
    }
  } else if (step == SQLITE_DONE && !reference_exists) *facts_written = 1u;
  else goto done;
  cache_stmt_release(fact_st); fact_st = NULL;
  if (reference_exists) { result = 0; goto done; }
  sqlite3_int64 written = (sqlite3_int64)now_unix_ns();
  if (*facts_written) {
    fact_st = cache_stmt_get(&s_cached_stmts.context_fact_insert,
        "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) VALUES(?,?,?,?,?,?);");
    if (!fact_st) goto done;
    bind_text(fact_st, 1, fact_id); bind_text(fact_st, 2, r->endpoint_id); bind_text(fact_st, 3, r->tenant_id); bind_text(fact_st, 4, json);
    sqlite3_bind_int64(fact_st, 5, written); sqlite3_bind_int64(fact_st, 6, written);
    if (sqlite3_step(fact_st) != SQLITE_DONE) goto done;
    cache_stmt_release(fact_st); fact_st = NULL;
    edr_hh_record(&s_heavy_hitters, r->process_name, hh_best_path(r), r->type, 0u,
                  (uint64_t)strlen(json) + 64u);
  }
  candidate_json = context_candidate_id_json(candidate_id);
  EdrContextWriter writer;
  if (!candidate_json || edr_context_writer_open(&s_context_store, &writer, 0) != 0) goto done;
  result = edr_context_writer_put(&writer, artifact_id, candidate_id, fact_id,
      candidate_json, written, 0, "local_manifest", "");
  if (result == 0) result = edr_context_writer_flush(&writer);
  edr_context_writer_close(&writer);
  if (result == 0) *refs_written = 1u;
done:
  edr_context_store_release_lookup(&s_context_store, lookup_st);
  cache_stmt_release(fact_st);
  cJSON_Delete(root); cJSON_free(json); cJSON_free(candidate_json);
  if (result != 0 && s_persistence_failure != EDR_EVIDENCE_FAILURE_INVALID)
    set_error("local alert parent context transaction unavailable");
  return result;
}

/* This is a bounded investigation preference, never an irreversible pin.
 * Ordinary low-severity ancestors/context remain in the selected group. */
static int candidate_value_class(const EdrBehaviorRecord *r, uint32_t pre_count,
                                 int generation_known, const char **reason) {
  if (r->type == EDR_EVENT_PROTOCOL_SHELLCODE || r->type == EDR_EVENT_WEBSHELL_DETECTED ||
      r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->type == EDR_EVENT_BEHAVIOR_ONNX_ALERT) {
    *reason = "detector_evidence"; return 2;
  }
  if (generation_known && pre_count) { *reason = "causal_context"; return 2; }
  *reason = "recent_detail"; return 1;
}

static int candidate_command_reference(const EdrBehaviorRecord *r, char key[80]) {
  sqlite3_stmt *st = NULL;
  key[0] = 0;
  if (!command_fact_key(r, key)) return 0;
  st = cache_stmt_get(&s_cached_stmts.cmd_ref_lookup,
      "SELECT 1 FROM artifacts WHERE artifact_id=? AND "
      "endpoint_id=? AND tenant_id=? AND artifact_type='process_command_line' "
      "AND upload_status='embedded';");
  if (!st) return -1;
  bind_text(st, 1, key); bind_text(st, 2, r->endpoint_id); bind_text(st, 3, r->tenant_id);
  int step = sqlite3_step(st);
  cache_stmt_release(st);
  if (step == SQLITE_DONE) key[0] = 0;
  return step == SQLITE_ROW || step == SQLITE_DONE ? 0 : -1;
}

enum { CANDIDATE_STATE_LOOKUP_REJECTED = -2, CANDIDATE_FULL_REJECTED = -3 };

static void record_candidate_write_failure(const EdrBehaviorRecord *r, int64_t ts, int result) {
  char first_error[sizeof(s_status.last_error)];
  if (result == CANDIDATE_STATE_LOOKUP_REJECTED || result == CANDIDATE_FULL_REJECTED)
    memcpy(first_error, s_status.last_error, sizeof(first_error));
  record_persistence_failure(r, ts, 1, s_persistence_failure);
  /* A second error while recording a metric must not hide the first failure. */
  if (result == CANDIDATE_STATE_LOOKUP_REJECTED || result == CANDIDATE_FULL_REJECTED)
    memcpy(s_status.last_error, first_error, sizeof(first_error));
}

typedef struct {
  int loaded;
  uint64_t agent_epoch;
  uint64_t committed_seq;
  char chain_sha256[65];
} EvidenceAnchor;

/* A sidecar batch may commit before its main-DB chain write. Keep an
 * unpublished head for retries, separate from the durable health snapshot. */
static EvidenceAnchor s_evidence_anchor, s_unpublished_anchor;
static uint64_t s_coverage_agent_epoch;
static int evidence_anchor_stage_locked(sqlite3 *db, uint64_t epoch,
                                        const char *event_id, EvidenceAnchor *next);

typedef struct {
  uint64_t floor_ms, parent_ms, mono_ns;
  const char *manifest;
  cJSON *packet;
} PendingOwnerRestore;

#if defined(EDR_HAVE_ZSTD) && (defined(EDR_HAVE_OPENSSL_FL) || defined(EDR_HAVE_OPENSSL_HTTP))
#define EDR_PENDING_OWNER 1
static unsigned s_pending_owner_count;
static int pending_owner_replay(const char *id);
static void pending_owner_freeze(const EdrBehaviorRecord *, const char *, const char *, int64_t,
                                 uint32_t, int, const RetainedAlertParentContext *);
static void pending_owner_observe(const EdrBehaviorRecord *, EvidenceWriteClass);
static int pending_owner_recover(void);
static int pending_owner_posts(const EdrBehaviorRecord *, const char *, int64_t, cJSON *);
#endif

/* A bounded best effort after the primary commit. A missing or evicted
 * observation keeps the activation gap, and cannot roll back the alert. */
static void link_promoted_network_context(const EdrBehaviorRecord *r, const ContextWindowSlot *window) {
  char ids[1][160];
  copy_s(ids[0], sizeof(ids[0]), window->candidate_id);
  /* An enriched replay supersedes its prior value even across a wrap.
   * Scope-check the newest committed version, never fall back to an older one. */
  uint32_t seen[EDR_EVIDENCE_CONTEXT_RING_SLOTS], count = 0;
  for (uint32_t n = 0; n < EDR_EVIDENCE_CONTEXT_RING_SLOTS; ++n) {
    uint32_t i = (s_context_ring_pos - 1u - n) % EDR_EVIDENCE_CONTEXT_RING_SLOTS;
    const RingSlot *slot = &s_context_ring[i];
    if (!slot->used || slot->type != EDR_EVENT_NET_CONNECT ||
        strcmp(slot->endpoint_id, r->endpoint_id) || strcmp(slot->tenant_id, r->tenant_id)) continue;
    const NetworkContextLink *link = &s_context_details[i].network;
    if (!link->fact_id[0]) continue;
    uint32_t j = 0;
    while (j < count && strcmp(s_context_details[seen[j]].network.source_identity, link->source_identity)) ++j;
    if (j < count) continue;
    seen[count++] = i;
    if (slot->pid != r->pid || !generation_equal(&slot->generation, &window->generation) ||
        slot->event_time_ns <= window->from_ns || slot->event_time_ns > window->until_ns) continue;
    uint32_t written = 0;
    if (sqlite_record_budgeted_context_artifacts(r, ids, 1, EVIDENCE_WRITE_ORDINARY_CONTEXT,
                                                 &written, link) != 0) {
      record_persistence_failure(r, slot->event_time_ns, 0, s_persistence_failure);
      break;
    }
    s_status.artifacts_written += written;
  }
}

static void pre_file_digest(const char *tenant, const char *raw, uint8_t digest[32]) {
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, tenant);
  /* Includes candidate ID, endpoint and the exact ordered pre-array. */
  candidate_digest_text(&ctx, raw);
  edr_sha256_final(&ctx, digest);
}

static void publish_pre_files(const char *candidate, const PreFileDraft *draft) {
  /* A retired owner ID can be reused. Never attach a previous incarnation
   * to a restored, unsupported or empty replacement. */
  for (unsigned i=0; i<PRE_FILE_OWNERS; ++i)
    if (!strcmp(s_pre_files.owners[i].candidate,candidate)) s_pre_files.owners[i].count=0;
  if (!draft->eligible) return;
  if (s_pre_files.next > UINT32_MAX-EDR_PRE_CONTEXT_LIMIT) memset(&s_pre_files,0,sizeof(s_pre_files));
  PreFileOwner *owner = &s_pre_files.owners[s_pre_files.owner_next++ % PRE_FILE_OWNERS];
  owner->first = s_pre_files.next;
  owner->count = 0;
  if (!copy_s(owner->candidate,sizeof(owner->candidate),candidate)) return;
  memcpy(owner->digest,draft->digest,sizeof(owner->digest));
  for (unsigned i=0; i<EDR_PRE_CONTEXT_LIMIT; ++i) {
    uint32_t seq = draft->captures[i];
    if (!seq) continue;
    unsigned index = (seq-1u) % EDR_EVIDENCE_CONTEXT_RING_SLOTS;
    if (s_context_ring[index].capture_seq != seq) continue;
    PreFileSource *entry = &s_pre_files.sources[s_pre_files.next++ % PRE_FILE_SOURCES];
    copy_s(entry->event_id,sizeof(entry->event_id),s_context_details[index].runtime.source);
    entry->capture_seq = seq;
    entry->ordinal = (uint8_t)i;
    ++owner->count;
  }
}

static const PreFileOwner *pre_file_owner(const char *candidate, const char *tenant,
                                          const char *raw, int bytes) {
  if (bytes > (int)PRE_FILE_PROOF_BYTES) return NULL;
  for (unsigned i=0; i<PRE_FILE_OWNERS; ++i) {
    const PreFileOwner *owner = &s_pre_files.owners[i];
    if (!owner->count || s_pre_files.next-owner->first > PRE_FILE_SOURCES ||
        strcmp(candidate,owner->candidate)) continue;
    uint8_t digest[32];
    pre_file_digest(tenant,raw,digest);
    return !memcmp(digest,owner->digest,sizeof(digest)) ? owner : NULL;
  }
  return NULL;
}

static int sqlite_record_candidate(const EdrBehaviorRecord *r, const char *candidate_id,
                                   uint32_t pre_count, int64_t post_until_ns, int activation_gap,
                                   RetainedAlertParentContext *alert_parent, int tx_owned,
                                   int skip_base_upserts, CandidateAnonymousOwner *anonymous,
                                   const PendingOwnerRestore *restore) {
  EvidenceProcessGeneration generation;
  int generation_known;
  const char *generation_source, *value_reason;
  char subject_command[80] = "", parent_command[80] = "";
  char normalized_command[EDR_BR_STR_LONG];
  char script_path[EDR_BR_STR_LONG];
  int normalized_command_truncated = 0;
  if (!s_db || !r) {
    set_error("evidence cache database unavailable");
    return -1;
  }
  generation_known = record_process_generation(r, &generation);
  generation_source = generation_known ? record_process_generation_source(r) : "";
  int value_class = candidate_value_class(r, pre_count, generation_known, &value_reason);
  if (!skip_base_upserts) {
    normalized_command_truncated = edr_p0_normalize_command_for_evidence(
        r->cmdline, normalized_command, sizeof(normalized_command));
    (void)edr_p0_extract_script_path(r->cmdline, script_path,
                                     sizeof(script_path));
  } else {
    normalized_command[0] = '\0';
    script_path[0] = '\0';
  }
  char computed_candidate_id[160];
  if (!candidate_id || !candidate_id[0]) {
    candidate_id_for(r, computed_candidate_id, sizeof(computed_candidate_id));
    candidate_id = computed_candidate_id;
  }
#ifdef EDR_PENDING_OWNER
  if (!restore && s_pending_owner_count && pending_owner_replay(candidate_id)) {
    if (tx_owned) sqlite_rollback_silent();
    return CANDIDATE_FULL_REJECTED;
  }
#endif
  if (!tx_owned && exec_sql("BEGIN IMMEDIATE;") != 0) {
    return -1;
  }
  if (anonymous && anonymous->alias) {
    int exact = sqlite_candidate_exists(candidate_id);
    if (exact < 0) goto alias_lookup_failed;
    if (!exact) {
      int replay = anonymous->alias_kind == CANDIDATE_ALIAS_REPLAY_OF_REVERSE;
      int allowed = replay && !generation_known ? 0 :
          sqlite_anonymous_alias_scope(r, anonymous->alias,
              anonymous->alias_kind != CANDIDATE_ALIAS_BOUND_TO_ANONYMOUS,
              replay ? &generation : NULL);
      if (allowed < 0) goto alias_lookup_failed;
      if (allowed) {
        candidate_id = anonymous->alias;
        anonymous->used_alias = 1;
      }
    }
  }
  sqlite3_stmt *prior = NULL;
  const char *prior_stage = "prepare";
  int prior_rc = sqlite3_prepare_v2(s_db,
      "SELECT context_post_until_ns,local_retention_state FROM p0_candidates WHERE candidate_id=?;",
      -1, &prior, NULL);
  if (prior_rc == SQLITE_OK) {
    prior_stage = "bind";
    prior_rc = sqlite3_bind_text(prior, 1, candidate_id, -1, SQLITE_TRANSIENT);
  }
  if (prior_rc == SQLITE_OK) {
    prior_stage = "step";
    prior_rc = sqlite3_step(prior);
  }
  const int candidate_existing = prior_rc == SQLITE_ROW;
  int prior_retained = 0;
  if (candidate_existing) {
    const char *state = (const char *)sqlite3_column_text(prior, 1);
    prior_retained = state && !strcmp(state, "retained");
  }
  if (!prior_retained && prior_rc != SQLITE_DONE) {
    if (candidate_existing) {
      set_error("candidate already retiring; replay cannot reactivate context");
    } else {
      char error[sizeof(s_status.last_error)];
      snprintf(error, sizeof(error), "candidate state lookup %s failed: sqlite=%d (%s)",
               prior_stage, prior_rc, sqlite3_errstr(prior_rc));
      set_error(error);
      if ((prior_rc & 0xff) == SQLITE_NOMEM) s_persistence_failure = EDR_EVIDENCE_FAILURE_RESOURCE;
    }
    sqlite3_finalize(prior);
    sqlite_rollback_silent();
    if (!sqlite3_get_autocommit(s_db)) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      sqlite_maintenance_park(MAINTENANCE_BACKOFF);
      size_t used = strlen(s_status.last_error);
      snprintf(s_status.last_error + used, sizeof(s_status.last_error) - used,
               "; rollback did not finish");
    }
    return CANDIDATE_STATE_LOOKUP_REJECTED;
  }
  if (candidate_existing) post_until_ns = sqlite3_column_int64(prior, 0);
  sqlite3_finalize(prior);
  int capped = 0;
  /* Match the original owner before enrichment can change its tuple. */
  if (alert_parent && !restore && candidate_existing && r->event_id[0] &&
      r->pid && r->process_start_key && r->process_creation_filetime_100ns) {
    sqlite3_stmt *check = NULL;
    char key[24], birth[24];
    snprintf(key, sizeof(key), "%llu", (unsigned long long)r->process_start_key);
    snprintf(birth, sizeof(birth), "%llu", (unsigned long long)r->process_creation_filetime_100ns);
    int rc = sqlite3_prepare_v2(s_db,
        "SELECT 1 FROM p0_candidates WHERE candidate_id=? AND context_window_state='interrupted' "
        "AND context_window_gap_reason IN ('window_capacity_replaced','activation_gap+window_capacity_replaced') "
        "AND context_window_spec='' AND context_window_protect_until_active_ms=0 "
        "AND alert_context_protect_until_active_ms=0 AND endpoint_id=? AND tenant_id=? "
        "AND event_time_ns=? AND pid=? AND process_start_key=? AND process_creation_filetime_100ns=? AND type=?;",
        -1, &check, NULL);
    if (rc == SQLITE_OK) {
      bind_text(check, 1, candidate_id);
      bind_text(check, 2, r->endpoint_id);
      bind_text(check, 3, r->tenant_id);
      sqlite3_bind_int64(check, 4, r->event_time_ns);
      sqlite3_bind_int64(check, 5, r->pid);
      bind_text(check, 6, key);
      bind_text(check, 7, birth);
      sqlite3_bind_int(check, 8, r->type);
      rc = sqlite3_step(check);
    }
    sqlite3_finalize(check);
    if (rc != SQLITE_ROW && rc != SQLITE_DONE) {
      set_error("cannot verify original capped candidate");
      sqlite_rollback_silent();
      return -1;
    }
    capped = rc == SQLITE_ROW;
  }
  if (anonymous) {
    int possible_update = anonymous->existing;
    anonymous->existing = candidate_existing;
    if (!candidate_existing && anonymous->new_unbound_bridge && !anonymous->alias) {
      int eligible = sqlite_anonymous_alias_scope(r, NULL, 0, NULL);
      if (eligible < 0) goto alias_lookup_failed;
      anonymous->new_unbound_bridge = eligible;
    } else {
      anonymous->new_unbound_bridge = 0;
    }
    if (!candidate_existing && possible_update) {
      /* An alias veto can turn a reuse into a new write. Check limits inside
       * the transaction without reclaiming a live owner to make it fit. */
      int size_state = db_size_over_limit();
      if (size_state != 0 || !sqlite_physical_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) {
        if (size_state > 0) {
          ++s_status.db_budget_dropped;
          set_capacity_cause(EDR_EVIDENCE_CAPACITY_DB_WAL_LIMIT, 0);
          set_error("evidence cache size budget exceeded during candidate admission");
        }
        s_persistence_failure = EDR_EVIDENCE_FAILURE_CAPACITY;
        goto alias_lookup_failed;
      }
    }
  }
  if (skip_base_upserts && !candidate_existing) {
    skip_base_upserts = 0;
    normalized_command_truncated = edr_p0_normalize_command_for_evidence(
        r->cmdline, normalized_command, sizeof(normalized_command));
    (void)edr_p0_extract_script_path(r->cmdline, script_path,
                                     sizeof(script_path));
  }
  ContextWindowPlan window_plan = {0};
  PreFileDraft draft = {0};
  if (sqlite_retention_clock_stage() != 0) {
    sqlite_rollback_silent();
    return -1;
  }
  if (!skip_base_upserts && upsert_process_sqlite(r) != 0) goto candidate_write_failed;
  EdrBehaviorRecord *parent_identity = (EdrBehaviorRecord *)calloc(1, sizeof(*parent_identity));
  if (!parent_identity) { sqlite_rollback_silent(); set_error("command dependency allocation failed"); return -1; }
  copy_s(parent_identity->tenant_id, sizeof(parent_identity->tenant_id), r->tenant_id);
  copy_s(parent_identity->endpoint_id, sizeof(parent_identity->endpoint_id), r->endpoint_id);
  parent_identity->pid = r->ppid;
  parent_identity->process_start_key = r->parent_process_start_key;
  parent_identity->process_creation_filetime_100ns = r->parent_process_creation_filetime_100ns;
  int dependency_rc = alert_parent && alert_parent->subject_command_unavailable ? 0 :
      candidate_command_reference(r, subject_command);
  if (!dependency_rc && record_parent_context_proven(r) &&
      (!alert_parent || (alert_parent->parent_known && !alert_parent->parent_command_unavailable)))
    dependency_rc = candidate_command_reference(parent_identity, parent_command);
  if (alert_parent && ((!alert_parent->subject_command_unavailable && !subject_command[0]) ||
      (alert_parent->parent_known && !alert_parent->parent_command_unavailable && !parent_command[0])))
    alert_parent->command_dependency_missing = 1;
  free(parent_identity);
  if (dependency_rc) { sqlite_rollback_silent(); set_error("command dependency lookup failed"); return -1; }
  int artifact_rc = 0;
  unsigned bundle_written = 0u;
  if (skip_base_upserts) {
    if (subject_command[0] || parent_command[0]) {
      sqlite3_stmt *cmd_st = cache_stmt_get(&s_cached_stmts.update_candidate_cmd_facts,
          "UPDATE p0_candidates SET "
          "subject_command_fact_id=CASE WHEN ?1<>'' THEN ?1 ELSE subject_command_fact_id END,"
          "parent_command_fact_id=CASE WHEN ?2<>'' THEN ?2 ELSE parent_command_fact_id END "
          "WHERE candidate_id=?3;");
      if (!cmd_st) {
        set_error("prepare p0_candidates failed");
        sqlite_rollback_silent();
        return -1;
      }
      bind_text(cmd_st, 1, subject_command);
      bind_text(cmd_st, 2, parent_command);
      bind_text(cmd_st, 3, candidate_id);
      if (sqlite3_step(cmd_st) != SQLITE_DONE || sqlite3_changes(s_db) != 1) {
        if (sqlite3_extended_errcode(s_db) == SQLITE_CONSTRAINT_TRIGGER &&
            strcmp(sqlite3_errmsg(s_db), "frozen parent floor or query identity changed") == 0) {
          s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
          set_error("candidate enrichment conflicts with frozen alert identity");
        } else {
          set_error("insert p0_candidates failed");
        }
        cache_stmt_release(cmd_st);
        sqlite_rollback_silent();
        return -1;
      }
      cache_stmt_release(cmd_st);
    }
  } else {
    const char *sql =
        "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,type,pid,ppid,"
        "process_name,exe_path,cmdline,file_path,dns_query,net_dst,net_dport,reg_key_path,"
        "reg_value_name,reg_op,detection_context,context_pre_count,context_post_until_ns,created_ns,"
        "process_start_key,process_creation_filetime_100ns,process_generation_source,"
        "source_completeness,source_truncated_fields,normalized_command,normalized_command_truncated,script_path,exe_hash,"
        "username,user_sid,identity_source,identity_quality,retention_policy_version,retention_value_class,retention_value_reason,subject_command_fact_id,parent_command_fact_id) "
        "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,1,?,?,?,?) "
        "ON CONFLICT(candidate_id) DO UPDATE SET "
        "tenant_id=CASE WHEN excluded.tenant_id<>'' THEN excluded.tenant_id ELSE p0_candidates.tenant_id END,"
        /* A frozen alert's time is part of its source query identity. Older
         * provider enrichment still belongs in the mutable bundle/aliases; it
         * cannot move the immutable snapshot or renew its residence floor. */
        "event_time_ns=CASE WHEN p0_candidates.alert_context_protect_until_active_ms>0 THEN p0_candidates.event_time_ns "
        "WHEN p0_candidates.event_time_ns=0 THEN excluded.event_time_ns "
        "WHEN excluded.event_time_ns=0 THEN p0_candidates.event_time_ns "
        "ELSE MIN(p0_candidates.event_time_ns,excluded.event_time_ns) END,"
        "type=CASE WHEN excluded.type<>0 THEN excluded.type ELSE p0_candidates.type END,"
        "pid=CASE WHEN excluded.pid<>0 THEN excluded.pid ELSE p0_candidates.pid END,"
        "ppid=CASE WHEN excluded.ppid<>0 THEN excluded.ppid ELSE p0_candidates.ppid END,"
        "process_name=CASE WHEN excluded.process_name<>'' THEN excluded.process_name ELSE p0_candidates.process_name END,"
        "exe_path=CASE WHEN excluded.exe_path<>'' THEN excluded.exe_path ELSE p0_candidates.exe_path END,"
        "cmdline=CASE WHEN excluded.cmdline<>'' THEN excluded.cmdline ELSE p0_candidates.cmdline END,"
        "file_path=CASE WHEN excluded.file_path<>'' THEN excluded.file_path ELSE p0_candidates.file_path END,"
        "dns_query=CASE WHEN excluded.dns_query<>'' THEN excluded.dns_query ELSE p0_candidates.dns_query END,"
        "net_dst=CASE WHEN excluded.net_dst<>'' THEN excluded.net_dst ELSE p0_candidates.net_dst END,"
        "net_dport=CASE WHEN excluded.net_dport<>0 THEN excluded.net_dport ELSE p0_candidates.net_dport END,"
        "reg_key_path=CASE WHEN excluded.reg_key_path<>'' THEN excluded.reg_key_path ELSE p0_candidates.reg_key_path END,"
        "reg_value_name=CASE WHEN excluded.reg_value_name<>'' THEN excluded.reg_value_name ELSE p0_candidates.reg_value_name END,"
        "reg_op=CASE WHEN excluded.reg_op<>'' THEN excluded.reg_op ELSE p0_candidates.reg_op END,"
        "detection_context=CASE WHEN excluded.detection_context<>'' THEN excluded.detection_context ELSE p0_candidates.detection_context END,"
        "context_pre_count=p0_candidates.context_pre_count,"
        "context_post_until_ns=p0_candidates.context_post_until_ns,"
        "created_ns=p0_candidates.created_ns,"
        "process_start_key=CASE WHEN excluded.process_start_key<>'' AND excluded.process_start_key<>'0' THEN excluded.process_start_key ELSE p0_candidates.process_start_key END,"
        "process_creation_filetime_100ns=CASE WHEN excluded.process_creation_filetime_100ns<>'' AND excluded.process_creation_filetime_100ns<>'0' THEN excluded.process_creation_filetime_100ns ELSE p0_candidates.process_creation_filetime_100ns END,"
        "process_generation_source=CASE WHEN excluded.process_generation_source<>'' THEN excluded.process_generation_source ELSE p0_candidates.process_generation_source END,"
        "source_completeness=CASE WHEN p0_candidates.source_completeness='' THEN excluded.source_completeness "
        "WHEN (CASE excluded.source_completeness WHEN 'COMPLETE' THEN 7 WHEN 'COALESCED' THEN 6 "
        "WHEN 'CORRELATION_MISSING' THEN 5 WHEN 'ENRICHMENT_ONLY' THEN 4 WHEN 'TRUNCATED' THEN 3 "
        "WHEN 'NOT_EVALUABLE' THEN 2 WHEN 'COALESCE_BACKPRESSURE' THEN 1 ELSE 0 END) > "
        "(CASE p0_candidates.source_completeness WHEN 'COMPLETE' THEN 7 WHEN 'COALESCED' THEN 6 "
        "WHEN 'CORRELATION_MISSING' THEN 5 WHEN 'ENRICHMENT_ONLY' THEN 4 WHEN 'TRUNCATED' THEN 3 "
        "WHEN 'NOT_EVALUABLE' THEN 2 WHEN 'COALESCE_BACKPRESSURE' THEN 1 ELSE 0 END) "
        "THEN excluded.source_completeness ELSE p0_candidates.source_completeness END,"
        "source_truncated_fields=CASE WHEN p0_candidates.source_completeness='' THEN excluded.source_truncated_fields "
        "WHEN (CASE excluded.source_completeness WHEN 'COMPLETE' THEN 7 WHEN 'COALESCED' THEN 6 "
        "WHEN 'CORRELATION_MISSING' THEN 5 WHEN 'ENRICHMENT_ONLY' THEN 4 WHEN 'TRUNCATED' THEN 3 "
        "WHEN 'NOT_EVALUABLE' THEN 2 WHEN 'COALESCE_BACKPRESSURE' THEN 1 ELSE 0 END) > "
        "(CASE p0_candidates.source_completeness WHEN 'COMPLETE' THEN 7 WHEN 'COALESCED' THEN 6 "
        "WHEN 'CORRELATION_MISSING' THEN 5 WHEN 'ENRICHMENT_ONLY' THEN 4 WHEN 'TRUNCATED' THEN 3 "
        "WHEN 'NOT_EVALUABLE' THEN 2 WHEN 'COALESCE_BACKPRESSURE' THEN 1 ELSE 0 END) "
        "THEN excluded.source_truncated_fields ELSE p0_candidates.source_truncated_fields END,"
        "normalized_command=CASE WHEN excluded.normalized_command<>'' THEN excluded.normalized_command ELSE p0_candidates.normalized_command END,"
        "normalized_command_truncated=CASE WHEN excluded.normalized_command<>'' THEN excluded.normalized_command_truncated ELSE p0_candidates.normalized_command_truncated END,"
        "script_path=CASE WHEN excluded.script_path<>'' THEN excluded.script_path ELSE p0_candidates.script_path END,"
        "exe_hash=CASE WHEN excluded.exe_hash<>'' THEN excluded.exe_hash ELSE p0_candidates.exe_hash END,"
        "username=CASE WHEN excluded.username<>'' THEN excluded.username ELSE p0_candidates.username END,"
        "user_sid=CASE WHEN excluded.user_sid<>'' THEN excluded.user_sid ELSE p0_candidates.user_sid END,"
        "identity_source=CASE WHEN excluded.identity_source<>'' THEN excluded.identity_source ELSE p0_candidates.identity_source END,"
        "identity_quality=CASE WHEN excluded.identity_quality<>'' THEN excluded.identity_quality ELSE p0_candidates.identity_quality END,"
        "retention_value_reason=CASE WHEN p0_candidates.retention_policy_version=1 AND p0_candidates.retention_value_class=1 AND excluded.retention_value_class=2 THEN excluded.retention_value_reason ELSE p0_candidates.retention_value_reason END,"
        "retention_value_class=CASE WHEN p0_candidates.retention_policy_version=1 AND p0_candidates.retention_value_class=1 THEN MAX(p0_candidates.retention_value_class,excluded.retention_value_class) ELSE p0_candidates.retention_value_class END,"
        "subject_command_fact_id=CASE WHEN excluded.subject_command_fact_id<>'' THEN excluded.subject_command_fact_id ELSE p0_candidates.subject_command_fact_id END,"
        "parent_command_fact_id=CASE WHEN excluded.parent_command_fact_id<>'' THEN excluded.parent_command_fact_id ELSE p0_candidates.parent_command_fact_id END;";
    sqlite3_stmt *st = cache_stmt_get(&s_cached_stmts.upsert_candidate, sql);
    if (!st) {
      set_error("prepare p0_candidates failed");
      sqlite_rollback_silent();
      return -1;
    }
    bind_text(st, 1, candidate_id);
    bind_text(st, 2, r ? r->endpoint_id : "");
    bind_text(st, 3, r ? r->tenant_id : "");
    sqlite3_bind_int64(st, 4, (sqlite3_int64)record_time_ns(r));
    sqlite3_bind_int64(st, 5, (sqlite3_int64)(r ? r->type : 0));
    sqlite3_bind_int64(st, 6, (sqlite3_int64)(r ? r->pid : 0u));
    sqlite3_bind_int64(st, 7, (sqlite3_int64)(r ? r->ppid : 0u));
    bind_text(st, 8, r ? r->process_name : "");
    bind_text(st, 9, r ? r->exe_path : "");
    bind_text(st, 10, r ? r->cmdline : "");
    bind_text(st, 11, r ? r->file_path : "");
    bind_text(st, 12, r ? r->dns_query : "");
    bind_text(st, 13, r ? r->net_dst : "");
    sqlite3_bind_int64(st, 14, (sqlite3_int64)(r ? r->net_dport : 0u));
    bind_text(st, 15, r ? r->reg_key_path : "");
    bind_text(st, 16, r ? r->reg_value_name : "");
    bind_text(st, 17, r ? r->reg_op : "");
    bind_text(st, 18, r ? r->detection_context : "");
    sqlite3_bind_int64(st, 19, (sqlite3_int64)pre_count);
    sqlite3_bind_int64(st, 20, (sqlite3_int64)post_until_ns);
    sqlite3_bind_int64(st, 21, (sqlite3_int64)now_unix_ns());
    char start_key_text[32];
    char creation_text[32];
    sqlite_u64_decimal(generation_known ? generation.process_start_key : 0u, start_key_text);
    sqlite_u64_decimal(generation_known ? generation.creation_filetime_100ns : 0u,
                       creation_text);
    bind_text(st, 22, start_key_text);
    bind_text(st, 23, creation_text);
    bind_text(st, 24, generation_source);
    bind_text(st, 25, edr_behavior_event_quality(r));
    bind_text(st, 26, r->source_truncated_fields);
    bind_text(st, 27, normalized_command);
    sqlite3_bind_int(st, 28, normalized_command_truncated);
    bind_text(st, 29, script_path);
    bind_text(st, 30, edr_behavior_image_hash(r));
    bind_text(st, 31, r->username);
    bind_text(st, 32, r->user_sid);
    bind_text(st, 33, r->identity_source);
    bind_text(st, 34, r->identity_quality);
    sqlite3_bind_int(st, 35, value_class);
    bind_text(st, 36, value_reason);
    bind_text(st, 37, subject_command);
    bind_text(st, 38, parent_command);
    if (sqlite3_step(st) != SQLITE_DONE) {
      if (sqlite3_extended_errcode(s_db) == SQLITE_CONSTRAINT_TRIGGER &&
          strcmp(sqlite3_errmsg(s_db), "frozen parent floor or query identity changed") == 0) {
        s_persistence_failure = EDR_EVIDENCE_FAILURE_INVALID;
        set_error("candidate enrichment conflicts with frozen alert identity");
      } else {
        set_error("insert p0_candidates failed");
      }
      cache_stmt_release(st);
      goto candidate_write_failed;
    }
    cache_stmt_release(st);
    if (!candidate_existing) {
      edr_hh_record(&s_heavy_hitters, r ? r->process_name : "", hh_best_path(r),
                    r ? r->type : 0u, (uint32_t)(value_class > 0 ? value_class : 0),
                    hh_candidate_est_bytes(r, normalized_command, script_path));
    }
    if (upsert_file_sqlite(r) != 0 || upsert_network_sqlite(r) != 0 ||
        upsert_registry_sqlite(r) != 0) goto candidate_write_failed;
    char *manifest = NULL;
    int manifest_unchanged = 0;
    if (restore) {
      manifest = (char *)restore->manifest;
    } else if (build_context_manifest_with_origins(r, candidate_id, pre_count, post_until_ns,
        &manifest, &manifest_unchanged, candidate_existing ? NULL : &draft) != 0) {
      sqlite_rollback_silent();
      return -1;
    }
    if (!manifest_unchanged) {
      artifact_rc = insert_artifact_sqlite(r, candidate_id, "p0_context_bundle", "", "", manifest,
                                           "local_manifest");
      if (artifact_rc == 0) bundle_written = 1u;
#ifdef EDR_PENDING_OWNER
      else if (!candidate_existing && !restore && sqlite3_errcode(s_db) == SQLITE_FULL) {
        sqlite_rollback_silent();
        pending_owner_freeze(r, candidate_id, manifest, post_until_ns, pre_count, activation_gap, alert_parent);
        cJSON_free(manifest);
        return CANDIDATE_FULL_REJECTED;
      }
#endif
    }
    if (draft.eligible) {
      if (bundle_written && strlen(manifest)<=PRE_FILE_PROOF_BYTES)
        pre_file_digest(r->tenant_id,manifest,draft.digest);
      else draft.eligible=0;
    }
    if (!restore) cJSON_free(manifest);
  }
  unsigned parent_facts = 0u, parent_refs = 0u;
  if (artifact_rc != 0 || (alert_parent && sqlite_record_alert_parent_context(r,
          candidate_id, alert_parent, parent_command, &parent_facts, &parent_refs) != 0)) {
    goto candidate_write_failed;
  }
  /* Grant a minimum residence only when this transaction first freezes the
   * exact source's parent ref. Replays, ordinary upserts and queries never
   * renew a protection, and historical zero rows are not backfilled. */
  sqlite3_stmt *st = NULL;
  uint64_t floor_ms = restore ? restore->floor_ms : s_retention_clock.pending_ms;
  if (parent_refs) {
    uint64_t duration = restore ? restore->parent_ms : (uint64_t)s_status.selected_retention_hours * 3600000u;
    if (!duration || floor_ms > (uint64_t)INT64_MAX - duration) {
      (void)retention_clock_error(4u, "parent context minimum residence overflow");
      sqlite_rollback_silent(); return -1;
    }
    st = cache_stmt_get(&s_cached_stmts.alert_floor_update,
        "UPDATE p0_candidates SET alert_context_protect_until_active_ms=?1 "
        "WHERE candidate_id=?2 AND alert_context_protect_until_active_ms=0;");
    if (!st ||
        sqlite3_bind_int64(st, 1, (sqlite3_int64)(floor_ms + duration)) != SQLITE_OK ||
        sqlite3_bind_text(st, 2, candidate_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s_db) != 1) {
      cache_stmt_release(st);
      set_error("parent context minimum residence could not be committed"); goto candidate_write_failed;
    }
    cache_stmt_release(st); st = NULL;
  }
  window_plan.first_capped_alert = capped && parent_refs;
  if (sqlite_prepare_context_window(r, candidate_id, candidate_existing, activation_gap, alert_parent != NULL,
                                    &window_plan, floor_ms, restore ? restore->mono_ns : 0u) != 0) {
    goto candidate_write_failed;
  }
  /* A first owner and its chain step are one durable admission. An existing
   * owner can be enriched but never earns another step. */
  EvidenceAnchor next_anchor;
  if (!candidate_existing && evidence_anchor_stage_locked(s_db, s_coverage_agent_epoch,
                                                          candidate_id, &next_anchor) != 0) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
    goto candidate_write_failed;
  }
#ifdef EDR_PENDING_OWNER
  if (restore && pending_owner_posts(r, candidate_id, post_until_ns, restore->packet) != 0) {
    sqlite_rollback_silent(); return -1;
  }
#endif
  int live_size_over = sqlite_live_size_over_limit(
      (uint64_t)s_status.max_db_mb * 1024u * 1024u);
  if (live_size_over < 0) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
    sqlite_rollback_silent(); return -1;
  }
  if (live_size_over > 0) {
    set_capacity_cause(EDR_EVIDENCE_CAPACITY_POSTWRITE_PAGE_LIMIT, 0);
    s_persistence_failure = EDR_EVIDENCE_FAILURE_CAPACITY;
    ++s_status.db_budget_dropped;
    set_error("candidate context page budget exceeded; protected evidence preserved");
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    int deny_rollback = s_test_capacity_rollback_failures > 0u;
    if (deny_rollback) {
      --s_test_capacity_rollback_failures;
      (void)sqlite3_set_authorizer(s_db,evidence_cache_test_deny_rollback,NULL);
    }
#endif
    sqlite_rollback_silent();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    if (deny_rollback) (void)sqlite3_set_authorizer(s_db,NULL,NULL);
#endif
    if (!sqlite3_get_autocommit(s_db)) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      set_error("candidate capacity rollback did not finish; maintenance deferred");
      sqlite_maintenance_park(MAINTENANCE_BACKOFF);
      return -1;
    }
    sqlite_schedule_capacity_pressure();
    return -1;
  }
  if (sqlite_commit_candidate_transaction() != 0) {
    sqlite_rollback_silent(); return -1;
  }
  if (!candidate_existing) {
    publish_pre_files(candidate_id,&draft);
    s_evidence_anchor = next_anchor;
    s_unpublished_anchor.loaded = 0;
  }
  if (!restore) publish_context_window_plan(&window_plan);
  if (window_plan.first_capped_alert && window_plan.count && window_plan.slots[0].pid == r->pid)
    link_promoted_network_context(r, &window_plan.slots[0]);
  /* These counters describe durable candidate commits, never a statement
   * that was later rolled back. */
  s_status.records_written++;
  s_status.p0_candidates_written++;
  s_status.artifacts_written += bundle_written;
  s_status.artifacts_written += parent_refs;
  s_status.context_facts_written += parent_facts;
  s_status.context_refs_written += parent_refs;
  s_status.retention_parent_protections += parent_refs;
  if (alert_parent && r->type == EDR_EVENT_SCRIPT_POWERSHELL)
    p0_script_capture_locked(r, candidate_id, parent_refs, NULL, 0, NULL);
  if (!restore && alert_parent && r->type == EDR_EVENT_PROCESS_CREATE &&
      ((window_plan.count && window_plan.slots[0].pid == r->pid) ||
       window_plan.promote_script_owner_kind == 1u)) {
    int64_t drain_until = window_plan.count ? window_plan.slots[0].until_ns
                                            : window_plan.promote_until_ns;
    p0_script_delay_drain_locked(r, candidate_id, drain_until);
  }
  if ((unsigned)r->type < EDR_LOCAL_EVIDENCE_EVENT_TYPE_BUCKETS)
    s_status.context_ref_writes_by_event_type[(unsigned)r->type] += parent_refs;
  return 0;
candidate_write_failed:
#ifdef EDR_PENDING_OWNER
  if (!candidate_existing && !restore && sqlite3_errcode(s_db) == SQLITE_FULL) {
    if (!strstr(s_status.last_error, "sqlite=13")) {
      char reason[sizeof(s_status.last_error)];
      snprintf(reason, sizeof(reason), "candidate write sqlite=13: %.96s", s_status.last_error);
      set_error(reason);
    }
    sqlite_rollback_silent();
    pending_owner_freeze(r, candidate_id, NULL, post_until_ns, pre_count, activation_gap, alert_parent);
    return CANDIDATE_FULL_REJECTED;
  }
#endif
  sqlite_rollback_silent();
  return -1;
alias_lookup_failed:
  sqlite_fence_failed_rollback("candidate alias");
  return CANDIDATE_STATE_LOOKUP_REJECTED;
}

/* The cache mutex serializes producers with this bounded batch. Watermarks
 * describe only successfully committed counts from this process, so reopening
 * in the same minute adds new observations without replacing earlier totals. */
static int sqlite_flush_metrics_slice(int final_attempt, EvidenceMaintenanceSlice *slice) {
  unsigned char written[EDR_EVIDENCE_METRIC_SLOTS][METRIC_COUNT]={{0}};
  unsigned written_rows=0;
  int pending = 0, began = 0, rc;
  sqlite3_stmt *st = NULL;
  uint64_t now = edr_monotonic_ns();
  int64_t cutoff = (now_unix_ns() / 1000000000LL -
                    (int64_t)s_status.retention_hours * 3600LL) / 60LL;
  for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; ++i) {
    MetricSlot *m = &s_metrics[i];
    if (m->minute_unix != 0 && m->minute_unix < cutoff) {
      /* Retirement follows the same minute boundary as DELETE in maintenance.
       * It must also apply during slot replacement and final close. */
      memset(m, 0, sizeof(*m));
    }
    if (metric_slot_pending(m)) pending = 1;
  }
  if (!pending) return 0;
  if (!sqlite_physical_write_allow(sizeof(s_metrics))) goto failed;
  if (!final_attempt && now < s_metric_retry_after_ns) return -1;
  if (!s_db) { set_error("metrics flush has no database"); goto failed; }
  if (!sqlite3_get_autocommit(s_db)) {
    set_error("metrics flush refused inside an existing transaction");
    goto failed;
  }
  const char *sql =
      "INSERT INTO metrics(minute_unix,endpoint_id,metric_name,value) VALUES(?,?,?,?) "
      "ON CONFLICT(minute_unix,endpoint_id,metric_name) DO UPDATE "
      "SET value=metrics.value+excluded.value "
      "WHERE metrics.value>=0 AND metrics.value<=9223372036854775807-excluded.value;";
  rc = sqlite3_exec(s_db, "BEGIN IMMEDIATE;", NULL, NULL, NULL);
  if (rc != SQLITE_OK) { set_error("metrics transaction begin failed"); goto failed; }
  began = 1;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK) {
    set_error("metrics statement prepare failed"); goto failed;
  }
  for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; ++i) {
    MetricSlot *m = &s_metrics[i];
    for (size_t j = 0; m->minute_unix != 0 && j < METRIC_COUNT; ++j) {
      uint64_t delta = metric_slot_value(m, j) - m->committed[j];
      if (!delta) continue;
      if (slice && (written_rows>=128u || !sqlite_maintenance_charge(slice,1,
              strlen(m->endpoint_id)+strlen(metric_names[j])+32u))) goto commit_metrics;
      if (delta > (uint64_t)INT64_MAX ||
          sqlite3_bind_int64(st, 1, m->minute_unix) != SQLITE_OK ||
          sqlite3_bind_text(st, 2, m->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
          sqlite3_bind_text(st, 3, metric_names[j], -1, SQLITE_STATIC) != SQLITE_OK ||
          sqlite3_bind_int64(st, 4, (sqlite3_int64)delta) != SQLITE_OK) {
        set_error("metrics delta overflow or bind failed"); goto failed;
      }
      if (sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s_db) != 1) {
        set_error("metrics write failed or cumulative value overflowed"); goto failed;
      }
      if (sqlite3_reset(st) != SQLITE_OK || sqlite3_clear_bindings(st) != SQLITE_OK) {
        set_error("metrics statement reset failed"); goto failed;
      }
      written[i][j]=1; ++written_rows;
    }
  }
commit_metrics:
  sqlite3_finalize(st);
  st = NULL;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  s_test_commit_active = 1;
#endif
  rc = sqlite3_exec(s_db, "COMMIT;", NULL, NULL, NULL);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  s_test_commit_active = 0;
#endif
  if (rc != SQLITE_OK) {
    set_error("metrics transaction commit failed"); goto failed;
  }
  for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; ++i) {
    MetricSlot *m = &s_metrics[i];
    for (size_t j = 0; j < METRIC_COUNT; ++j) if(written[i][j]) m->committed[j] = metric_slot_value(m, j);
  }
  s_metric_retry_after_ns = 0u;
  return 0;
failed:
  if (st) sqlite3_finalize(st);
  if (began && sqlite3_exec(s_db, "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK &&
      !sqlite3_get_autocommit(s_db))
    set_error("metrics rollback failed; database transaction remains active");
  s_status.metric_write_failures++;
  /* A full metrics ring must not turn a storage error into per-event SQL I/O.
   * Retry on the existing maintenance cadence; close gets one final attempt. */
  s_metric_retry_after_ns = now > UINT64_MAX - 60000000000ULL
                               ? UINT64_MAX : now + 60000000000ULL;
  return -1;
}

static int sqlite_flush_metrics(int final_attempt) {
  EvidenceMaintenanceSlice slice={evidence_cache_clock_ns()+20000000ULL,
      4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES,4096u};
  return sqlite_flush_metrics_slice(final_attempt,final_attempt ? NULL : &slice);
}

/* DELETE changes live pages, not the allocated file length. Use live pages
 * only to decide whether more evidence must be evicted; admission still uses
 * the physical database + WAL budget after reclamation. On inspection failure
 * do not delete evidence speculatively. */
static int sqlite_live_size_over_limit(uint64_t limit) {
  sqlite3_stmt *st = NULL;
  int over = -1;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  int deny_query = s_test_live_size_query_failures > 0u;
  if (deny_query) {
    --s_test_live_size_query_failures;
    if (s_cached_stmts.live_size) {
      sqlite3_finalize(s_cached_stmts.live_size);
      s_cached_stmts.live_size = NULL;
    }
    (void)sqlite3_set_authorizer(s_db, evidence_cache_test_deny_query, NULL);
  }
#endif
  st = cache_stmt_get(&s_cached_stmts.live_size,
      "SELECT (page_count-freelist_count)*page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;");
  if (st && sqlite3_step(st) == SQLITE_ROW) {
    sqlite3_int64 bytes = sqlite3_column_int64(st, 0);
    if (bytes >= 0) {
      over = (uint64_t)bytes > limit;
    }
  }
  cache_stmt_release(st);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (deny_query) (void)sqlite3_set_authorizer(s_db, NULL, NULL);
#endif
  if (over < 0) set_error("evidence cache live-page size query failed");
  return over;
}

static int sqlite_maintenance_error(const char *stage, int rc) {
  set_capacity_cause(EDR_EVIDENCE_CAPACITY_MAINTENANCE_FAILED, rc);
  char error[sizeof(s_status.last_error)];
  snprintf(error, sizeof(error), "maintenance %s: sqlite=%d/%d %s", stage,
           rc, sqlite3_extended_errcode(s_db), sqlite3_errmsg(s_db));
  set_error(error);
  return -1;
}

/* One maintenance turn shares time, row and literal-byte work budgets across
 * all tables. These are cooperative work bounds, not a hard SQLite I/O limit. */
static int sqlite_maintenance_yield(const EvidenceMaintenanceSlice *slice) {
  return !slice->rows_left || !slice->bytes_left || evidence_cache_clock_ns() >= slice->deadline_ns;
}
static int sqlite_maintenance_charge(EvidenceMaintenanceSlice *slice, unsigned rows, uint64_t bytes) {
  if (sqlite_maintenance_yield(slice) || rows > slice->rows_left || bytes > slice->bytes_left) {
    slice->rows_left = 0; slice->bytes_left = 0; return 0;
  }
  slice->rows_left -= rows; slice->bytes_left -= bytes; return 1;
}

/* Reconstructible indexes and optional query copies have no delivery owner.
 * Only fixed internal identifiers enter this SQL; values remain bound. Read
 * lengths, not large payloads, then delete a bounded transaction of rowids. */
static int sqlite_maintenance_delete(const char *table, const char *clock_column,
    const char *condition, const char *byte_expression, sqlite3_int64 cutoff,
    EvidenceMaintenanceSlice *slice, int preclock_metrics) {
  sqlite3_stmt *st=NULL, *del=NULL;
  sqlite3_int64 ids[MAINTENANCE_EXPIRY_BATCH]; unsigned count=0, removed=0;
  char sql[2048]; int step=SQLITE_DONE, began=0, failure_rc=0;
  if (sqlite_maintenance_yield(slice)) return 0;
  if (!sqlite_database_write_allow(slice->bytes_left)) return -1;
  if (exec_sql("BEGIN IMMEDIATE;") != 0) goto failed;
  began=1;
  if (preclock_metrics) {
    int eligible=evidence_metrics_bootstrap_eligible(s_db,cutoff);
    if (eligible<0) { failure_rc=-eligible; goto failed; }
    if (!eligible) { sqlite_rollback_silent(); return 0; }
  }
  int length=snprintf(sql,sizeof(sql),"SELECT rowid,64+(%s) FROM %s WHERE %s<?1 AND (%s) ORDER BY %s,rowid LIMIT %u;",
      byte_expression,table,clock_column,condition,clock_column,(unsigned)MAINTENANCE_EXPIRY_BATCH);
  if(length<0 || (size_t)length>=sizeof(sql)) { set_error("maintenance statement exceeds fixed buffer"); goto failed; }
  if (sqlite3_prepare_v2(s_db,sql,-1,&st,NULL)!=SQLITE_OK || sqlite3_bind_int64(st,1,cutoff)!=SQLITE_OK) goto failed;
  while (!sqlite_maintenance_yield(slice) && (step=sqlite3_step(st))==SQLITE_ROW) {
    sqlite3_int64 bytes=sqlite3_column_int64(st,1);
    if (bytes<0) goto failed;
    /* Account selection plus deletion before accepting a row. An oversized
     * legacy copy stays present and exhausts this slice, never half-deletes. */
    if (!sqlite_maintenance_charge(slice,2,(uint64_t)bytes)) break;
    ids[count++]=sqlite3_column_int64(st,0);
  }
  if (step!=SQLITE_DONE && step!=SQLITE_ROW) goto failed;
  sqlite3_finalize(st); st=NULL;
  snprintf(sql,sizeof(sql),"DELETE FROM %s WHERE rowid=?1 AND %s<?2 AND (%s);",table,clock_column,condition);
  if (sqlite3_prepare_v2(s_db,sql,-1,&del,NULL)!=SQLITE_OK) goto failed;
  for (unsigned i=0;i<count && evidence_cache_clock_ns()<slice->deadline_ns;++i) {
    if (sqlite3_bind_int64(del,1,ids[i])!=SQLITE_OK || sqlite3_bind_int64(del,2,cutoff)!=SQLITE_OK ||
        sqlite3_step(del)!=SQLITE_DONE) goto failed;
    removed+=(unsigned)sqlite3_changes(s_db);
    if (sqlite3_reset(del)!=SQLITE_OK) goto failed;
  }
  sqlite3_finalize(del); del=NULL;
  if (exec_sql("COMMIT;")!=0) goto failed;
  s_status.db_retention_evicted+=removed;
  return 0;
failed:
  sqlite_maintenance_error(table,failure_rc ? failure_rc : sqlite3_errcode(s_db));
  sqlite3_finalize(st); sqlite3_finalize(del);
  if(began) sqlite_rollback_silent();
  return -1;
}

/* A full pre-clock store cannot reach normal maintenance. Reuse its ordinary
 * metrics expiry policy before installing clock guards, with the same single
 * cooperative slice. Never retire evidence, command owners or summaries here.
 * Partial expiry is safe across restart; insufficient space still fails with
 * the original schema error. No extra pages, VACUUM or automatic retry. */
static int sqlite_startup_expire_metrics(void) {
  EvidenceMaintenanceSlice slice={evidence_cache_clock_ns()+20000000ULL,
      4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES,4096u};
  sqlite3_int64 cutoff=now_unix_ns()/60000000000LL-(sqlite3_int64)s_status.retention_hours*60;
  uint64_t initial=s_status.db_retention_evicted, previous;
  int result=0;
  do {
    previous=s_status.db_retention_evicted;
    if (sqlite_maintenance_delete("metrics","minute_unix",EDR_METRICS_EXPIRY_CONDITION,
        EDR_METRICS_EXPIRY_BYTES,cutoff,&slice,1)!=0) { result=-1; break; }
  } while (s_status.db_retention_evicted!=previous && !sqlite_maintenance_yield(&slice));
  if (s_status.db_retention_evicted!=initial)
    fprintf(stderr,"[evidence_cache] startup ordinary metrics expired=%llu retention_hours=%u\n",
        (unsigned long long)(s_status.db_retention_evicted-initial),s_status.retention_hours);
  return result;
}

static int sqlite_maintenance_checkpoint(int mode) {
  if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return -1;
  int rc = sqlite3_wal_checkpoint_v2(s_db, NULL, mode, NULL, NULL);
  return rc == SQLITE_OK ? 0 : sqlite_maintenance_error("checkpoint", rc);
}

static int sqlite_maintenance_reclaim(unsigned pages) {
  char sql[64];
  uint64_t bytes=0, page_size=0;
  if (!sqlite_database_page_bytes(&bytes,&page_size) ||
      !sqlite_database_write_allow((uint64_t)pages*page_size)) return -1;
  snprintf(sql, sizeof(sql), "PRAGMA incremental_vacuum(%u);", pages);
  if (exec_sql(sql) != 0)
    return sqlite_maintenance_error("incremental vacuum", sqlite3_errcode(s_db));
  return sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_TRUNCATE);
}

static int sqlite_retention_protect_pmfe_locked(EvidenceMaintenanceSlice *slice);
static int context_window_nominally_ended(const ContextWindowSlot *w,
                                         int64_t event_time_ns, uint64_t mono_ns);

/* These six fixed aggregate rows are disposition evidence, not ACK receipts
 * or per-record tombstones. Their size is bounded independently of traffic and
 * they share the existing metrics table's physical budget. */
static int sqlite_retention_record_locked(int pressure, uint64_t groups,
                                          uint64_t rows, uint64_t bytes) {
  static const char *const names[2][3] = {
    {"local_retention_v1_expired_groups", "local_retention_v1_expired_rows", "local_retention_v1_expired_work_bytes"},
    {"local_retention_v1_capacity_groups", "local_retention_v1_capacity_rows", "local_retention_v1_capacity_work_bytes"}
  };
  uint64_t values[] = {groups, rows, bytes};
  sqlite3_stmt *st = NULL;
  if (!groups && !rows) return 0;
  if (sqlite3_prepare_v2(s_db,
      "INSERT INTO metrics(minute_unix,endpoint_id,metric_name,value) VALUES(0,'',?,?) "
      "ON CONFLICT(minute_unix,endpoint_id,metric_name) DO UPDATE SET value=metrics.value+excluded.value "
      "WHERE typeof(metrics.value)='integer' AND metrics.value>=0 "
      "AND metrics.value<=9223372036854775807-excluded.value;", -1, &st, NULL) != SQLITE_OK) goto failed;
  for (unsigned i = 0; i < 3u; ++i) {
    if (values[i] > INT64_MAX || sqlite3_bind_text(st, 1, names[pressure != 0][i], -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int64(st, 2, (sqlite3_int64)values[i]) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s_db) != 1 ||
        sqlite3_reset(st) != SQLITE_OK || sqlite3_clear_bindings(st) != SQLITE_OK) goto failed;
  }
  sqlite3_finalize(st); return 0;
failed:
  sqlite3_finalize(st);
  set_error("local retirement disposition write failed or counter overflowed; group preserved");
  return -1;
}

/* Cooperative wall-time bound. SQLite I/O and one edge/fact unit may
 * overrun; the next boundary yields with durable progress. */
static int sqlite_retirement_yield(void *deadline) {
  return evidence_cache_clock_ns() >= *(const uint64_t *)deadline;
}

/* A whole candidate remains the logical retirement unit. Its proof and
 * physical drainage can span bounded transactions; unknown owners stay held. */
static int sqlite_retire_candidate_groups(int pressure, sqlite3_int64 cutoff,
                                          unsigned *retired, EvidenceMaintenanceSlice *slice,
                                          int *range_exhausted, int prefer_drain,
                                          int *proof_queued) {
  enum { MAX_CANDIDATES = 1000, MAX_WORK_ROWS = 4096 };
  char (*ids)[160] = NULL;
  sqlite3_int64 times[MAX_CANDIDATES];
  int classes[MAX_CANDIDATES];
  unsigned char held_ids[MAX_CANDIDATES] = {0};
  unsigned char eligible[MAX_CANDIDATES] = {0};
  unsigned char floor_protected[MAX_CANDIDATES] = {0};
  sqlite3_stmt *st = NULL;
  sqlite3_stmt *select_st = NULL;
  sqlite3_stmt *drain_st = NULL;
  sqlite3_int64 drain_cursor=s_retirement_drain_cursor;
  int drain_cursor_valid=s_retirement_drain_cursor_valid;
  int drain_pending=0, committed_progress=0, ordinary_processed=0, drain_attempted=0, drain_progress=0;
  unsigned ordinary_last=0, proof_revisits=0;
  unsigned resume_proof=pressure && proof_queued ? s_retirement_pressure_proof_revisits : 0u;
  char drain_id[160]={0};
  unsigned count = 0u, processed = 0u, groups = 0u, held = 0u, floor_held = 0u, work_rows = 0u;
  uint64_t reason_groups[2]={0}, reason_rows[2]={0}, reason_bytes[2]={0};
  uint64_t work_bytes = 0u, byte_limit = 0u;
  int rc = -1, began = 0, step;
  int64_t now = now_unix_ns(); uint64_t mono = edr_monotonic_ns();
  uint64_t deadline = slice->deadline_ns;
  *retired = 0u;
  *range_exhausted = 0;
  if (sqlite_maintenance_yield(slice)) return 0;
  if (!sqlite_database_write_allow(slice->bytes_left)) return -1;
  ids = calloc(MAX_CANDIDATES, sizeof(*ids));
  if (!ids) { set_error("local retirement selector allocation failed"); goto done; }
  if (exec_sql("BEGIN IMMEDIATE;") != 0) {
    sqlite_maintenance_error("candidate retirement begin", sqlite3_errcode(s_db));
    goto done;
  }
  began = 1;
  if (sqlite_retention_clock_stage() != 0) goto done;
  if (sqlite3_prepare_v2(s_db,
      "SELECT page_size FROM pragma_page_size;", -1, &st, NULL) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_ROW || sqlite3_column_int64(st, 0) <= 0) goto storage_failed;
  uint64_t page_size = (uint64_t)sqlite3_column_int64(st, 0);
  sqlite3_finalize(st); st = NULL;
  if (sqlite3_prepare_v2(s_db, "PRAGMA wal_autocheckpoint;", -1, &st, NULL) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_ROW) goto storage_failed;
  sqlite3_int64 pages = sqlite3_column_int64(st, 0);
  /* SQLite's default checkpoint is 1000 pages. A disabled checkpoint does not
   * grant an unbounded reclamation transaction. The existing 1 MiB manifest
   * envelope gives a second upper bound of four such envelopes per slice. */
  uint64_t checkpoint_pages = pages > 0 && pages < 1000 ? (uint64_t)pages : 1000u;
  byte_limit = page_size * checkpoint_pages;
  if (byte_limit > 4u * EDR_EVIDENCE_MANIFEST_MAX_BYTES) byte_limit = 4u * EDR_EVIDENCE_MANIFEST_MAX_BYTES;
  if (byte_limit > slice->bytes_left) byte_limit = slice->bytes_left;
  sqlite3_finalize(st); st = NULL;
  if (exec_sql("CREATE TEMP TABLE IF NOT EXISTS evidence_retention_protected(candidate_id TEXT PRIMARY KEY);"
               "DELETE FROM evidence_retention_protected;") != 0) goto done;
  if (sqlite3_prepare_v2(s_db,
      "INSERT OR IGNORE INTO evidence_retention_protected(candidate_id) VALUES(?);", -1, &st, NULL) != SQLITE_OK) goto storage_failed;
  for (unsigned i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
    const ContextWindowSlot *w = &s_context_windows[i];
    if (!w->pid || context_window_nominally_ended(w, now, mono)) continue;
    if (!sqlite_maintenance_charge(slice,1,strlen(w->candidate_id)+32u)) { rc=0; goto done; }
    if (sqlite3_bind_text(st, 1, w->candidate_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_reset(st) != SQLITE_OK) goto storage_failed;
  }
  sqlite3_finalize(st); st = NULL;
  int protection = sqlite_retention_protect_pmfe_locked(slice);
  if (protection != 0) { if (protection > 0) rc=0; goto done; }
  if (sqlite_maintenance_yield(slice)) { rc=0; goto done; }
  if (byte_limit > slice->bytes_left) byte_limit=slice->bytes_left;
  const char *selection_columns =
      "SELECT candidate_id,event_time_ns,local_retention_state IN('retained','retirement_eligible') AND created_ns>0 "
      "AND (local_retention_state='retirement_eligible' OR (context_post_until_ns>0 AND context_post_until_ns<?1 "
      "AND (?2=1 OR (event_time_ns<CASE WHEN retention_value_class=2 THEN ?7 ELSE ?3 END "
      "AND created_ns<CASE WHEN retention_value_class=2 THEN ?7 ELSE ?3 END)))) "
      "AND typeof(alert_context_protect_until_active_ms)='integer' "
      "AND alert_context_protect_until_active_ms>=0 AND alert_context_protect_until_active_ms<=?8 "
      "AND typeof(context_window_protect_until_active_ms)='integer' "
      "AND context_window_protect_until_active_ms>=0 AND context_window_protect_until_active_ms<=?8 "
      "AND retention_value_class IN(1,2) "
      "AND NOT EXISTS(SELECT 1 FROM evidence_retention_protected x WHERE x.candidate_id=p.candidate_id),retention_value_class,"
      "typeof(alert_context_protect_until_active_ms)!='integer' OR alert_context_protect_until_active_ms<0 "
      "OR alert_context_protect_until_active_ms>?8 "
      "OR typeof(context_window_protect_until_active_ms)!='integer' OR context_window_protect_until_active_ms<0 "
      "OR context_window_protect_until_active_ms>?8 ";
  char selection_sql[3072];
  /* Keep the indexed keyset lower bound. The one equal key is admitted only
   * with still-valid phase-1 progress; normal TTL always uses a strict seek. */
  int selection_size=snprintf(selection_sql,sizeof(selection_sql),"%s%s%s%s",selection_columns,
      "FROM p0_candidates p WHERE retention_policy_version=1 AND event_time_ns>0 ",
      resume_proof ? "AND (retention_value_class,event_time_ns,candidate_id)>=(?6,?4,?5) "
        "AND ((retention_value_class,event_time_ns,candidate_id)>(?6,?4,?5) "
        "OR (?9=1 AND EXISTS(SELECT 1 FROM context_retirement_progress q WHERE q.candidate_id=p.candidate_id AND q.phase=1))) "
        : "AND (retention_value_class,event_time_ns,candidate_id)>(?6,?4,?5) ",
      "ORDER BY retention_value_class,event_time_ns,candidate_id LIMIT 1;");
  if(selection_size<0 || (size_t)selection_size>=sizeof(selection_sql)) goto storage_failed;
  if (sqlite3_prepare_v2(s_db,selection_sql, -1, &select_st, NULL) != SQLITE_OK ||
      sqlite3_bind_int64(select_st, 1, now) != SQLITE_OK || sqlite3_bind_int(select_st, 2, pressure != 0) != SQLITE_OK ||
      sqlite3_bind_int64(select_st, 3, cutoff) != SQLITE_OK ||
      sqlite3_bind_int64(select_st, 4, s_retirement_cursor[pressure != 0].time) != SQLITE_OK ||
      sqlite3_bind_text(select_st, 5, s_retirement_cursor[pressure != 0].id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int(select_st, 6, s_retirement_cursor[pressure != 0].value_class) != SQLITE_OK ||
      sqlite3_bind_int64(select_st, 7, now - (sqlite3_int64)s_status.selected_retention_hours * 3600LL * 1000000000LL) != SQLITE_OK ||
      sqlite3_bind_int64(select_st, 8, (sqlite3_int64)s_retention_clock.pending_ms) != SQLITE_OK ||
      (resume_proof && sqlite3_bind_int(select_st, 9, 1) != SQLITE_OK)) goto storage_failed;
  /* The existing phase index orders equal phases by the ordinary table's
   * implicit rowid. Use a disposable cursor, never as deletion identity.
   * One priority attempt per candidate turn cannot scan a held backlog before
   * ordinary candidates get the remainder of the SAME slice/transaction. */
  if(prefer_drain && !s_retirement_drain_defer_priority) {
    for(unsigned attempt=0;attempt<2u;++attempt) {
      const char *query=drain_cursor_valid
          ? "SELECT rowid,candidate_id FROM context_retirement_progress WHERE phase=2 AND rowid>?1 ORDER BY rowid LIMIT 1;"
          : "SELECT rowid,candidate_id FROM context_retirement_progress WHERE phase=2 ORDER BY rowid LIMIT 1;";
      if(sqlite3_prepare_v2(s_db,query,-1,&st,NULL)!=SQLITE_OK ||
          (drain_cursor_valid && sqlite3_bind_int64(st,1,drain_cursor)!=SQLITE_OK)) goto storage_failed;
      step=sqlite3_step(st);
      if(step==SQLITE_ROW) {
        const char *id=(const char *)sqlite3_column_text(st,1);
        int n=sqlite3_column_bytes(st,1);
        if(!id || n<=0 || n>=(int)sizeof(drain_id) || strlen(id)!=(size_t)n) goto storage_failed;
        memcpy(drain_id,id,(size_t)n+1u);drain_cursor=sqlite3_column_int64(st,0);drain_cursor_valid=1;
        sqlite3_finalize(st);st=NULL;break;
      }
      if(step!=SQLITE_DONE) goto storage_failed;
      sqlite3_finalize(st);st=NULL;
      if(!drain_cursor_valid) break;
      drain_cursor_valid=0; /* One empty-tail wrap, including negative rowids. */
    }
    if(drain_id[0]) {
      selection_size=snprintf(selection_sql,sizeof(selection_sql),"%s%s",selection_columns,
          "FROM p0_candidates p WHERE retention_policy_version=1 AND event_time_ns>0 AND candidate_id=?9;");
      if(selection_size<0 || (size_t)selection_size>=sizeof(selection_sql) ||
          sqlite3_prepare_v2(s_db,selection_sql,-1,&drain_st,NULL)!=SQLITE_OK ||
          sqlite3_bind_int64(drain_st,1,now)!=SQLITE_OK || sqlite3_bind_int(drain_st,2,pressure!=0)!=SQLITE_OK ||
          sqlite3_bind_int64(drain_st,3,cutoff)!=SQLITE_OK ||
          sqlite3_bind_int64(drain_st,7,now-(sqlite3_int64)s_status.selected_retention_hours*3600LL*1000000000LL)!=SQLITE_OK ||
          sqlite3_bind_int64(drain_st,8,(sqlite3_int64)s_retention_clock.pending_ms)!=SQLITE_OK ||
          sqlite3_bind_text(drain_st,9,drain_id,-1,SQLITE_TRANSIENT)!=SQLITE_OK) goto storage_failed;
    }
  }
  /* An empty indexed seek may wrap once without increasing the 1000-row
   * inspection budget. Late imports and a refilled cache can sort before the
   * previous cursor; they must not require a minute-long poll to be visible.
   * Process each selected group before selecting another: eager collection
   * can consume the whole cooperative deadline without advancing any owner.
   * Reset the SELECT before mutations, rather than changing its active scan. */
  unsigned wrapped = 0u;
  while (count < MAX_CANDIDATES && work_rows < MAX_WORK_ROWS && work_bytes < byte_limit) {
    if (sqlite_maintenance_yield(slice)) break;
    int priority=drain_st!=NULL;
    sqlite3_stmt *selected=priority ? drain_st : select_st;
    step = sqlite3_step(selected);
    if (step == SQLITE_DONE) {
      if(priority) { drain_attempted=1;sqlite3_finalize(drain_st);drain_st=NULL;continue; }
      /* EOF exhausts this indexed interval, not a snapshot of the whole
       * cache. An empty tail still needs its one wrap; a deadline before that
       * wrap leaves unfinished work and must preserve the committed cursor. */
      if (ordinary_processed || wrapped || !s_retirement_cursor[pressure != 0].time) {
        *range_exhausted = 1; break;
      }
      if (sqlite_maintenance_yield(slice)) break;
      if (sqlite3_reset(select_st) != SQLITE_OK || sqlite3_bind_int64(select_st, 4, 0) != SQLITE_OK ||
          sqlite3_bind_text(select_st, 5, "", -1, SQLITE_STATIC) != SQLITE_OK ||
          sqlite3_bind_int(select_st, 6, 0) != SQLITE_OK) goto storage_failed;
      wrapped = 1u;
      continue;
    }
    if (step != SQLITE_ROW) goto storage_failed;
    const char *id = (const char *)sqlite3_column_text(selected, 0);
    int n = sqlite3_column_bytes(selected, 0);
    if (!id || n <= 0 || n >= (int)sizeof(ids[0]) || strlen(id) != (size_t)n) {
      set_error("local retirement candidate identity unavailable; group preserved"); goto done;
    }
    unsigned i = count;
    times[i] = sqlite3_column_int64(selected, 1);
    eligible[i] = sqlite3_column_int(selected, 2) == 1;
    classes[i] = sqlite3_column_int(selected, 3);
    floor_protected[i] = sqlite3_column_int(selected, 4) != 0;
    memcpy(ids[i], id, (size_t)n + 1u);
    if (sqlite3_reset(selected) != SQLITE_OK) goto storage_failed;
    if(priority) { sqlite3_finalize(drain_st);drain_st=NULL; }
    if (!sqlite_maintenance_charge(slice,1,(uint64_t)n+32u)) break;
    ++count;
    if (sqlite_maintenance_yield(slice)) break;
    EdrContextRetirement disposition;
    processed = i + 1u;
    if(priority) drain_attempted=1;
    if(!priority) { ordinary_processed=1;ordinary_last=i; }
    if (!eligible[i] || work_rows == MAX_WORK_ROWS) {
      held_ids[i] = 1; ++held;
      if (floor_protected[i]) ++floor_held;
      goto next_candidate;
    }
    int decision = edr_context_store_retire_candidate(&s_context_store, ids[i], pressure,
        slice->rows_left < MAX_WORK_ROWS-work_rows ? slice->rows_left : MAX_WORK_ROWS-work_rows,
        slice->bytes_left < byte_limit-work_bytes ? slice->bytes_left : byte_limit-work_bytes,
        sqlite_retirement_yield, &deadline, &disposition);
    if (decision < 0) { set_error(s_context_store.error); goto done; }
    if(priority && disposition.progressed) drain_progress=1;
    work_rows += disposition.work_rows;
    work_bytes += disposition.payload_bytes;
    slice->rows_left -= disposition.work_rows;
    slice->bytes_left -= disposition.payload_bytes;
    if (decision == 1) { ++held; held_ids[i]=1; goto next_candidate; }
    if (decision == 2) {
      held_ids[i]=1; /* Complete proof is still queryable; never clear it early. */
      if (disposition.progressed) committed_progress=1;
      else ++held; /* An indivisible oversized row remains visibly held. */
    }
    reason_groups[disposition.pressure] += disposition.candidates;
    reason_rows[disposition.pressure] += disposition.candidates + disposition.references + disposition.artifacts + disposition.facts;
    reason_bytes[disposition.pressure] += disposition.payload_bytes;
    groups += disposition.candidates;
    if (!priority && pressure && proof_queued && disposition.compact_proof_pending) {
      unsigned revisits = times[i]==s_retirement_cursor[1].time && classes[i]==s_retirement_cursor[1].value_class &&
          !strcmp(ids[i],s_retirement_cursor[1].id) ? resume_proof : 0u;
      if (revisits < RETIREMENT_COMPACT_PROOF_REVISITS) {
        /* Spend the next slice finishing this owner, not starting proof on
         * another owner with only the leftover budget. Publish after commit. */
        proof_revisits=revisits+1u;
        break;
      }
    }
next_candidate:
    if(priority) continue;
    if (sqlite3_bind_int64(select_st, 4, times[i]) != SQLITE_OK ||
        sqlite3_bind_text(select_st, 5, ids[i], -1, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int(select_st, 6, classes[i]) != SQLITE_OK ||
        (resume_proof && sqlite3_bind_int(select_st, 9, 0) != SQLITE_OK)) goto storage_failed;
  }
  sqlite3_finalize(select_st); select_st = NULL;
  sqlite3_finalize(drain_st); drain_st=NULL;
  if(sqlite3_prepare_v2(s_db,"SELECT 1 FROM context_retirement_progress WHERE phase=2 LIMIT 1;",-1,&st,NULL)!=SQLITE_OK) goto storage_failed;
  step=sqlite3_step(st);
  if(step!=SQLITE_ROW && step!=SQLITE_DONE) goto storage_failed;
  drain_pending=step==SQLITE_ROW;
  sqlite3_finalize(st);st=NULL;
  if (sqlite_retention_record_locked(0, reason_groups[0], reason_rows[0], reason_bytes[0]) != 0 ||
      sqlite_retention_record_locked(1, reason_groups[1], reason_rows[1], reason_bytes[1]) != 0 ||
      sqlite_commit_candidate_transaction() != 0) goto done;
  began = 0;
  s_retirement_drain_pending=drain_pending;
  /* A held/oversized priority owner may exhaust the entire indivisible byte
   * envelope. Give ordinary candidates the next candidate turn even then. */
  if(prefer_drain) s_retirement_drain_defer_priority=drain_attempted && !drain_progress;
  if(prefer_drain && (drain_attempted || !drain_id[0])) {
    s_retirement_drain_cursor=drain_cursor;s_retirement_drain_cursor_valid=drain_cursor_valid && drain_pending;
  }
  if(committed_progress || (groups && drain_pending)) s_retirement_continuation=1;
  if (ordinary_processed) {
    s_retirement_cursor[pressure != 0].value_class = classes[ordinary_last];
    s_retirement_cursor[pressure != 0].time = times[ordinary_last];
    snprintf(s_retirement_cursor[pressure != 0].id, sizeof(s_retirement_cursor[0].id), "%s", ids[ordinary_last]);
    if (pressure) {
      s_retirement_pressure_proof_revisits=proof_revisits;
      if (proof_queued) *proof_queued=proof_revisits!=0u;
    }
  } else if (!ordinary_processed && *range_exhausted) {
    memset(&s_retirement_cursor[pressure != 0], 0, sizeof(s_retirement_cursor[0]));
    if (pressure) s_retirement_pressure_proof_revisits=0u;
  }
  /* Retired groups must not be resurrected by late events in a nominally ended
   * RAM window. Clear only committed IDs, never an attempted/rolled-back group. */
  for (unsigned i = 0; i < processed; ++i) {
    if (held_ids[i]) continue;
    for (unsigned j = 0; j < EDR_EVIDENCE_CONTEXT_WINDOWS; ++j)
      if (!strcmp(s_context_windows[j].candidate_id, ids[i])) memset(&s_context_windows[j], 0, sizeof(s_context_windows[j]));
    for (unsigned j = 0; j < EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS; ++j)
      if (!strcmp(s_candidate_dedupe[j].candidate_id, ids[i])) memset(&s_candidate_dedupe[j], 0, sizeof(s_candidate_dedupe[j]));
    for (unsigned j = 0; j < EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS; ++j)
      if (!strcmp(s_file_write_fold[j].candidate_id, ids[i])) memset(&s_file_write_fold[j], 0, sizeof(s_file_write_fold[j]));
    for (unsigned j = 0; j < EDR_EVIDENCE_SCRIPT_FOLD_SLOTS; ++j)
      if (!strcmp(s_script_fold[j].candidate_id, ids[i])) memset(&s_script_fold[j], 0, sizeof(s_script_fold[j]));
  }
  s_status.retention_groups_retired += groups;
  s_status.retention_groups_held += held;
  s_status.retention_floor_held += floor_held;
  s_status.db_capacity_evicted += reason_rows[1];
  s_status.db_retention_evicted += reason_rows[0];
  *retired = groups;
  rc = 0;
  goto done;
storage_failed:
  sqlite_maintenance_error("candidate group retirement", sqlite3_errcode(s_db));
done:
  sqlite3_finalize(st);
  sqlite3_finalize(select_st);
  sqlite3_finalize(drain_st);
  if (began) sqlite_rollback_silent();
  if (rc != 0) s_status.retention_failures++;
  free(ids);
  return rc;
}

/* A deferred vacuum can finish after the pressure scan has parked.
 * A confirmed physical total below target also bounds the live pages.
 * Never clear backoff or pending retirement/physical work here. */
static void sqlite_maintenance_refresh_size(void) {
  refresh_db_size_status();
  if (s_maintenance_work_state == MAINTENANCE_PARKED && s_maintenance_pressure_pending &&
      !s_retirement_drain_pending && !s_maintenance_reclaim_pages && s_status.physical_accounting_available &&
      edr_storage_add_bytes(s_status.db_bytes,s_status.wal_bytes) <= sqlite_capacity_live_target()) {
    s_maintenance_pressure_pending = 0;
    s_maintenance_work_state = MAINTENANCE_IDLE;
    s_maintenance_pressure_turns = 0u;
    s_last_capacity_failure_ns = 0u;
  }
}

/* Called under the owner lock, once per preprocess turn. The caller releases
 * the lock and returns to event processing before any subsequent slice. */
static int sqlite_maintenance_reclaim_poll(void) {
  sqlite3_stmt *st = NULL;
  int result = 0, trim_memory;
  if (!sqlite_maintenance_can_run(MAINTENANCE_RECLAIM)) return -1;
  unsigned pages = s_maintenance_reclaim_pages < 256u
                       ? s_maintenance_reclaim_pages : 256u;
  int rc = sqlite3_prepare_v2(s_db, "PRAGMA freelist_count;", -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  if (rc != SQLITE_ROW) {
    sqlite_maintenance_error("freelist query", rc);
    sqlite3_finalize(st);
    goto failed;
  }
  sqlite3_int64 free_pages = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  if (free_pages < 0) {
    set_error("maintenance freelist query returned negative pages");
    goto failed;
  }
  if ((sqlite3_uint64)free_pages < pages) pages = (unsigned)free_pages;
  if (pages == 0u) {
    s_maintenance_reclaim_pages = 0u;
  } else {
    if (sqlite_maintenance_reclaim(pages) != 0) goto failed;
    s_maintenance_reclaim_pages -= pages;
    if (free_pages == pages) s_maintenance_reclaim_pages = 0u;
  }
  goto finish;
failed:
  result = -1;
  /* Restart from a fresh maintenance cycle after the existing minute backoff.
   * A delayed slice must not turn failure into a per-event retry loop. */
  s_maintenance_reclaim_pages = 0u;
  sqlite_maintenance_park(MAINTENANCE_BACKOFF);
finish:
  if (!s_maintenance_reclaim_pages)
    s_last_maintenance_ns=edr_monotonic_ns();
  /* Preserve the bounded 8 MiB SQLite page cache across normal reclaim turns
   * unless reclamation failed or the endpoint is under memory pressure. */
  trim_memory = result != 0 || evidence_cache_pressure_active();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_force_original_memory_trim) trim_memory = 1;
#endif
  if (trim_memory) {
    (void)sqlite3_db_release_memory(s_db);
    (void)sqlite3_release_memory(0);
  }
  sqlite_maintenance_refresh_size();
  return result;
}

static int sqlite_probe_reclaimable_class1_bytes(sqlite3_int64 next_cutoff_ns,
                                                 int64_t now_ns, uint64_t mono_ns,
                                                 uint64_t active_ms,
                                                 uint64_t floor_bytes,
                                                 uint64_t *out_bytes, int *out_timed_out) {
  if (out_bytes) *out_bytes = 0ULL;
  if (out_timed_out) *out_timed_out = 0;
  if (!s_db || !out_bytes || !out_timed_out) return -1;
  uint64_t deadline = edr_monotonic_ns() + EDR_AR_PROBE_DEADLINE_NS;
  sqlite3_stmt *st = NULL;
  sqlite3_stmt *art_st = NULL;
  const char *sql =
      "SELECT candidate_id,"
      "COALESCE(length(CAST(candidate_id AS BLOB)),0)+"
      "COALESCE(length(CAST(endpoint_id AS BLOB)),0)+"
      "COALESCE(length(CAST(process_name AS BLOB)),0)+"
      "COALESCE(length(CAST(exe_path AS BLOB)),0)+"
      "COALESCE(length(CAST(cmdline AS BLOB)),0)+"
      "COALESCE(length(CAST(file_path AS BLOB)),0)+"
      "COALESCE(length(CAST(dns_query AS BLOB)),0)+"
      "COALESCE(length(CAST(net_dst AS BLOB)),0)+"
      "COALESCE(length(CAST(reg_key_path AS BLOB)),0)+"
      "COALESCE(length(CAST(reg_value_name AS BLOB)),0)+"
      "COALESCE(length(CAST(detection_context AS BLOB)),0)+"
      "COALESCE(length(CAST(normalized_command AS BLOB)),0)+"
      "COALESCE(length(CAST(script_path AS BLOB)),0)+256 "
      "FROM p0_candidates "
      "WHERE retention_policy_version=1 AND retention_value_class=1 "
      "AND event_time_ns>0 AND event_time_ns<?1 AND created_ns>0 AND created_ns<?1 "
      "AND local_retention_state IN('retained','retirement_eligible') "
      "AND (local_retention_state='retirement_eligible' OR (context_post_until_ns>0 AND context_post_until_ns<?2)) "
      "AND typeof(alert_context_protect_until_active_ms)='integer' "
      "AND alert_context_protect_until_active_ms>=0 AND alert_context_protect_until_active_ms<=?3 "
      "AND typeof(context_window_protect_until_active_ms)='integer' "
      "AND context_window_protect_until_active_ms>=0 AND context_window_protect_until_active_ms<=?3 "
      "ORDER BY event_time_ns,candidate_id LIMIT ?4;";
  /* Exclusive p0_context_bundle artifact lookup via idx_artifacts_candidate_owner.
   * Shared context_facts and process_command_line rows are deliberately excluded. */
  const char *art_sql =
      "SELECT COALESCE(SUM("
      "COALESCE(length(CAST(artifact_id AS BLOB)),0)+"
      "COALESCE(length(CAST(path AS BLOB)),0)+"
      "COALESCE(length(CAST(manifest_json AS BLOB)),0)+64),0) "
      "FROM artifacts WHERE candidate_id=?1 AND artifact_type='p0_context_bundle';";
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_int64(st, 1, next_cutoff_ns) != SQLITE_OK ||
      sqlite3_bind_int64(st, 2, now_ns) != SQLITE_OK ||
      sqlite3_bind_int64(st, 3, (sqlite3_int64)active_ms) != SQLITE_OK ||
      sqlite3_bind_int(st, 4, (int)EDR_AR_PROBE_MAX_CANDIDATES) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db, art_sql, -1, &art_st, NULL) != SQLITE_OK) {
    sqlite3_finalize(art_st);
    sqlite3_finalize(st);
    *out_timed_out = 1;
    return -1;
  }
  uint64_t total = 0ULL;
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (edr_monotonic_ns() >= deadline) {
      *out_timed_out = 1;
      sqlite3_finalize(art_st);
      sqlite3_finalize(st);
      *out_bytes = total;
      return 0;
    }
    const char *cid = (const char *)sqlite3_column_text(st, 0);
    int protected_win = 0;
    if (cid && cid[0]) {
      for (unsigned i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
        const ContextWindowSlot *w = &s_context_windows[i];
        if (!w->pid || context_window_nominally_ended(w, now_ns, mono_ns)) continue;
        if (strcmp(w->candidate_id, cid) == 0) {
          protected_win = 1;
          break;
        }
      }
    }
    if (protected_win) continue;
    sqlite3_int64 row_bytes = sqlite3_column_int64(st, 1);
    if (row_bytes > 0) {
      uint64_t add = (uint64_t)row_bytes;
      total = (UINT64_MAX - total < add) ? UINT64_MAX : total + add;
    }
    if (cid && cid[0]) {
      int a_step = SQLITE_ERROR;
      if (sqlite3_bind_text(art_st, 1, cid, -1, SQLITE_STATIC) == SQLITE_OK &&
          (a_step = sqlite3_step(art_st)) == SQLITE_ROW) {
        sqlite3_int64 art_bytes = sqlite3_column_int64(art_st, 0);
        if (art_bytes > 0) {
          uint64_t add = (uint64_t)art_bytes;
          total = (UINT64_MAX - total < add) ? UINT64_MAX : total + add;
        }
      }
      sqlite3_reset(art_st);
      sqlite3_clear_bindings(art_st);
      if (a_step != SQLITE_ROW && a_step != SQLITE_DONE) {
        *out_timed_out = 1;
        sqlite3_finalize(art_st);
        sqlite3_finalize(st);
        *out_bytes = total;
        return -1;
      }
      if (edr_monotonic_ns() >= deadline) {
        *out_timed_out = 1;
        sqlite3_finalize(art_st);
        sqlite3_finalize(st);
        *out_bytes = total;
        return 0;
      }
    }
    if (floor_bytes > 0ULL && total >= floor_bytes) {
      sqlite3_finalize(art_st);
      sqlite3_finalize(st);
      *out_bytes = total;
      return 0;
    }
  }
  sqlite3_finalize(art_st);
  sqlite3_finalize(st);
  if (step != SQLITE_DONE) {
    *out_timed_out = 1;
    return -1;
  }
  *out_bytes = total;
  return 0;
}

static int sqlite_net_live_bytes_locked(uint64_t *out_net_live, uint64_t *out_freelist) {
  if (!s_db || !out_net_live || !out_freelist) return -1;
  sqlite3_stmt *st = NULL;
  if (sqlite3_prepare_v2(s_db,
      "SELECT page_count,freelist_count,page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;",
      -1, &st, NULL) != SQLITE_OK || sqlite3_step(st) != SQLITE_ROW) {
    sqlite3_finalize(st);
    return -1;
  }
  sqlite3_int64 pages = sqlite3_column_int64(st, 0);
  sqlite3_int64 free_pages = sqlite3_column_int64(st, 1);
  sqlite3_int64 page_size = sqlite3_column_int64(st, 2);
  sqlite3_finalize(st);
  if (pages < 0 || free_pages < 0 || pages < free_pages || page_size <= 0 ||
      (uint64_t)pages > UINT64_MAX / (uint64_t)page_size) {
    return -1;
  }
  *out_net_live = (uint64_t)(pages - free_pages) * (uint64_t)page_size;
  *out_freelist = (uint64_t)free_pages * (uint64_t)page_size;
  return 0;
}

static int sqlite_maintenance(int defer_reclaim) {
  if (!s_db) { set_error("maintenance database unavailable"); return -1; }
  /* Admission keeps its existing ten-second failure gate; a completed scan
   * must not turn that contract into a minute. Errors/resources still wait a
   * minute, and ordinary polls do not restart a protected-full scan. */
  if (!sqlite_maintenance_can_run(defer_reclaim ? MAINTENANCE_POLL : MAINTENANCE_ADMISSION)) return -1;
  s_last_maintenance_ns = edr_monotonic_ns();
  unsigned pending_reclaim_pages = s_maintenance_reclaim_pages;
  s_maintenance_reclaim_pages = 0u;
  EvidenceMaintenanceSlice slice={evidence_cache_clock_ns()+20000000ULL,
      4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES,4096u};
  s_status.maintenance_runs++;
  uint64_t prev_evicted = s_status.db_retention_evicted + s_status.db_capacity_evicted;
  s_retirement_continuation=0;
  const uint64_t hard_limit = (uint64_t)s_status.max_db_mb * 1024u * 1024u;
  int file_only = s_maintenance_file_pending && !s_retirement_drain_pending;
  int full_file_batch = 0, schedule_file = 0;
  int result = 0, trim_memory, pressure_range_exhausted = s_maintenance_pressure_tail != 0u || file_only;
  unsigned stages_left = pressure_range_exhausted ? s_maintenance_pressure_tail : MAINTENANCE_STAGE_COUNT;
  /* Only a background poll may focus on an unfinished compact proof.
   * Startup and synchronous admission continue with the ordinary keyset. */
  int proof_queued = 0;
  int *proof_next_poll = defer_reclaim ? &proof_queued : NULL;
  int size_state = db_size_over_limit();
  if (size_state < 0) goto failed;
  if (!sqlite_database_write_allow(slice.bytes_left)) goto failed;
  /* Admission may take over an already scheduled reclaim slice. Consume at
   * most that one existing 256-page operation before optional TTL/clock writes
   * and their checkpoint can exhaust this turn's cooperative deadline. The
   * reclaim helper performs its own guarded checkpoint; never start a second
   * slice here. Free-page reclamation does not retire an evidence owner. */
  if (!defer_reclaim && pending_reclaim_pages != 0u) {
    s_maintenance_reclaim_pages = pending_reclaim_pages;
    if (sqlite_maintenance_yield(&slice)) goto finish;
    return sqlite_maintenance_reclaim_poll();
  }
  result = sqlite_flush_metrics_slice(0,&slice);
  if (result != 0) goto failed;
  int64_t maint_now_ns = now_unix_ns();
  uint64_t maint_mono_ns = edr_monotonic_ns();
  sqlite3_int64 cutoff = maint_now_ns - (int64_t)s_status.retention_hours * 3600LL * 1000000000LL;
  sqlite3_int64 candidate_cutoff = cutoff;
  sqlite3_int64 cutoff_minute = (cutoff / 1000000000LL) / 60LL;
  if (s_adaptive_retention.cfg.enabled) {
    uint64_t maint_mono_ms = maint_mono_ns / 1000000ULL;
    uint64_t session_active_ms = (maint_mono_ms >= s_heavy_hitters.session_start_mono_ms)
        ? (maint_mono_ms - s_heavy_hitters.session_start_mono_ms) : 0ULL;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    if (s_test_ar_session_active_ms >= 0) {
      session_active_ms = (uint64_t)s_test_ar_session_active_ms;
    }
#endif
    /* Update EWMA from session heavy-hitter bytes on 15 active-minute buckets. */
    edr_ar_update_ewma(&s_adaptive_retention, session_active_ms, s_heavy_hitters.total_bytes);
    /* Non-blocking passive checkpoint before reading page accounting.
     * Note: pragma_page_count ALREADY includes uncheckpointed WAL logical pages;
     * do NOT add wal_bytes on top of net_live_bytes. */
    if (s_status.wal_bytes > 0ULL && !sqlite_maintenance_yield(&slice)) {
      (void)sqlite3_wal_checkpoint_v2(s_db, NULL, SQLITE_CHECKPOINT_PASSIVE, NULL, NULL);
    }
    uint64_t net_live = 0ULL, freelist = 0ULL;
    if (sqlite_net_live_bytes_locked(&net_live, &freelist) == 0) {
      int probe_ran = 0, probe_timed_out = 0;
      uint64_t reclaimable = 0ULL;
      if (edr_ar_needs_reclaim_probe(&s_adaptive_retention, session_active_ms, net_live, hard_limit)) {
        probe_ran = 1;
        if (!s_retention_clock.valid) {
          probe_timed_out = 1;
        } else {
          uint64_t ret_mono = retention_monotonic_ms();
          uint64_t elapsed = (ret_mono && ret_mono >= s_retention_clock.anchor_ms)
              ? (ret_mono - s_retention_clock.anchor_ms) : 0ULL;
          uint64_t retention_clock_now_ms = (elapsed <= UINT64_MAX - s_retention_clock.base_ms)
              ? (s_retention_clock.base_ms + elapsed) : UINT64_MAX;
          uint32_t step = s_adaptive_retention.effective_recent_hours / EDR_AR_MAX_STEP_DIV;
          if (step == 0u) step = 1u;
          uint32_t probe_h = s_adaptive_retention.effective_recent_hours > step
              ? s_adaptive_retention.effective_recent_hours - step
              : s_adaptive_retention.min_hours;
          if (probe_h < s_adaptive_retention.min_hours) probe_h = s_adaptive_retention.min_hours;
          sqlite3_int64 probe_cutoff = maint_now_ns - (int64_t)probe_h * 3600LL * 1000000000LL;
          uint64_t floor_bytes = edr_ar_bps_of_budget(hard_limit, EDR_AR_MIN_YIELD_BPS);
          (void)sqlite_probe_reclaimable_class1_bytes(
              probe_cutoff, maint_now_ns, maint_mono_ns, retention_clock_now_ms,
              floor_bytes, &reclaimable, &probe_timed_out);
        }
      }
      int reset_cursor = 0;
      uint32_t eff_h = edr_ar_evaluate(&s_adaptive_retention, session_active_ms, net_live, freelist,
                                       hard_limit, probe_ran, probe_timed_out,
                                       reclaimable, &reset_cursor);
      if (reset_cursor) {
        /* Reset non-pressure cursor so newly eligible class=1 rows aren't skipped. */
        memset(&s_retirement_cursor[0], 0, sizeof(s_retirement_cursor[0]));
      }
      candidate_cutoff = maint_now_ns - (int64_t)eff_h * 3600LL * 1000000000LL;
    }
  }
  unsigned retired = 0u;
  /* Rotate the starting stage after every slice so a large candidate backlog
   * cannot starve reconstructible copies or shared-command reclamation. */
  static const struct { const char *table,*clock,*condition,*bytes; } ttl[] = {
    {"process_cache","last_seen_ns","1","COALESCE(length(CAST(endpoint_id AS BLOB)),0)+COALESCE(length(CAST(tenant_id AS BLOB)),0)+COALESCE(length(CAST(name AS BLOB)),0)+COALESCE(length(CAST(path AS BLOB)),0)+COALESCE(length(CAST(cmdline AS BLOB)),0)+COALESCE(length(CAST(parent_name AS BLOB)),0)+COALESCE(length(CAST(parent_path AS BLOB)),0)+COALESCE(length(CAST(username AS BLOB)),0)+COALESCE(length(CAST(domain AS BLOB)),0)+COALESCE(length(CAST(user_sid AS BLOB)),0)+COALESCE(length(CAST(logon_id AS BLOB)),0)+COALESCE(length(CAST(identity_source AS BLOB)),0)+COALESCE(length(CAST(identity_quality AS BLOB)),0)+COALESCE(length(CAST(exe_hash AS BLOB)),0)+COALESCE(length(CAST(cmdline_truncated_fields AS BLOB)),0)+COALESCE(length(CAST(process_start_key AS BLOB)),0)+COALESCE(length(CAST(process_creation_filetime_100ns AS BLOB)),0)+COALESCE(length(CAST(process_generation_source AS BLOB)),0)+COALESCE(length(CAST(parent_process_start_key AS BLOB)),0)+COALESCE(length(CAST(parent_process_creation_filetime_100ns AS BLOB)),0)+COALESCE(length(CAST(parent_process_generation_source AS BLOB)),0)+64"},
    {"file_evidence","last_seen_ns","1","COALESCE(length(CAST(endpoint_id AS BLOB)),0)+COALESCE(length(CAST(path AS BLOB)),0)+COALESCE(length(CAST(sha256 AS BLOB)),0)"},
    {"network_ioc","last_seen_ns","1","COALESCE(length(CAST(endpoint_id AS BLOB)),0)+COALESCE(length(CAST(remote_ip AS BLOB)),0)+COALESCE(length(CAST(remote_url AS BLOB)),0)"},
    {"registry_evidence","last_seen_ns","1","COALESCE(length(CAST(endpoint_id AS BLOB)),0)+COALESCE(length(CAST(key_path AS BLOB)),0)+COALESCE(length(CAST(value_name AS BLOB)),0)+COALESCE(length(CAST(op AS BLOB)),0)"},
    {"command_results","updated_ns","1","COALESCE(length(CAST(command_id AS BLOB)),0)+COALESCE(length(CAST(command_type AS BLOB)),0)+COALESCE(length(CAST(status AS BLOB)),0)+COALESCE(length(CAST(detail AS BLOB)),0)+COALESCE(length(CAST(artifacts AS BLOB)),0)"},
    {"artifacts","created_ns","artifact_type='pmfe_followup_local_v1' AND upload_status IN('completed','expired','conflict')","COALESCE(length(CAST(artifact_id AS BLOB)),0)+COALESCE(length(CAST(endpoint_id AS BLOB)),0)+COALESCE(length(CAST(tenant_id AS BLOB)),0)+COALESCE(length(CAST(candidate_id AS BLOB)),0)+COALESCE(length(CAST(path AS BLOB)),0)+COALESCE(length(CAST(sha256 AS BLOB)),0)+COALESCE(length(CAST(manifest_json AS BLOB)),0)+COALESCE(length(CAST(minio_key AS BLOB)),0)+64"},
    {"metrics","minute_unix",EDR_METRICS_EXPIRY_CONDITION,EDR_METRICS_EXPIRY_BYTES}
  };
  if (size_state) s_maintenance_pressure_pending=1;
  /* Revalidate after intervening reclaim or writes. The extra stage never
   * advances the rotation cursor or schedules another file-only turn. */
  if (file_only && size_state && !sqlite_maintenance_yield(&slice)) {
    int over = sqlite_live_size_over_limit(hard_limit);
    if (over < 0) goto failed;
    stages_left = (unsigned)over;
  }
  for (; stages_left && !sqlite_maintenance_yield(&slice); --stages_left) {
    unsigned stage = file_only ? MAINTENANCE_FILE_STAGE : s_maintenance_stage;
    if (!file_only) s_maintenance_stage=(stage+1u)%MAINTENANCE_STAGE_COUNT;
    if (stage==0) {
      int pressure = 0;
      /* Share the existing candidate turn with live pressure. A dense set of
       * unexpired rows can otherwise spend every turn's deadline in normal
       * inspection before the later pressure loop gets a chance to run. */
      if (s_maintenance_pressure_pending) {
        pressure = sqlite_live_size_over_limit(sqlite_capacity_live_target());
        if (pressure < 0) goto failed;
        if (!pressure) s_maintenance_pressure_pending=0;
      }
      int complete = 0;
      if (sqlite_retire_candidate_groups(pressure,candidate_cutoff,&retired,&slice,&complete,1,proof_next_poll)!=0) goto failed;
      if (pressure) pressure_range_exhausted = complete;
    } else if(stage==6) {
      if (sqlite_retire_command_facts(cutoff,&slice)!=0) goto failed;
    } else {
      unsigned i=stage<6 ? stage-1 : stage-2;
      uint64_t before = s_status.db_retention_evicted;
      if(sqlite_maintenance_delete(ttl[i].table,ttl[i].clock,ttl[i].condition,ttl[i].bytes,
           i==6 ? cutoff_minute : cutoff,&slice,0)!=0) goto failed;
      if (stage == MAINTENANCE_FILE_STAGE && !file_only)
        full_file_batch = s_status.db_retention_evicted - before == MAINTENANCE_EXPIRY_BATCH;
    }
  }
  size_state = db_size_over_limit();
  if (size_state < 0) goto failed;
  if (size_state) s_maintenance_pressure_pending=1;
  if (s_maintenance_pressure_pending) {
    uint64_t target = sqlite_capacity_live_target();
    /* Decide from live pages before checkpointing. A slow checkpoint can use
     * the entire cooperative time slice on every turn and otherwise starve
     * pressure retirement forever. Free pages do not justify eviction; the
     * live-page check below still protects that case. Checkpoint after work. */
    /* Do not burn a proof revisit on the tail of this slice. Other TTL
     * stages and the guarded checkpoint may still use the remaining budget. */
    for (unsigned pass=0;pass<4u && !pressure_range_exhausted && !proof_queued && !sqlite_maintenance_yield(&slice);++pass) {
      int over=sqlite_live_size_over_limit(target);
      if(over<0) goto failed;
      if(!over) { s_maintenance_pressure_pending=0; break; }
      if(sqlite_retire_candidate_groups(1,candidate_cutoff,&retired,&slice,&pressure_range_exhausted,0,proof_next_poll)!=0) goto failed;
      if(!retired && !s_retirement_cursor[1].time) break;
    }
    if (!sqlite_maintenance_yield(&slice) && sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_TRUNCATE)!=0) goto failed;
    refresh_db_size_status();
    if (!s_status.physical_accounting_available) goto failed;
    if (edr_storage_add_bytes(s_status.db_bytes,s_status.wal_bytes)>target) {
      /* An opted-in 2 KiB main store gets the same 16 MiB cycle, in
       * more independently scheduled polls. Never enlarge a 256-page
       * statement, the time slice, or the budget of a legacy profile. */
      s_maintenance_reclaim_pages = s_evidence_wal_page_size == 2048u &&
          ordinary_history_dual_reclaim() ? 8192u : 4096u;
      /* One current 256-page reclamation statement, then later owner polls.
       * Startup/admission obey the same bound and may reject until it drains. */
      if(!defer_reclaim && !sqlite_maintenance_yield(&slice) &&
          sqlite_maintenance_reclaim_poll()!=0) goto failed;
    }
  } else if(!sqlite_maintenance_yield(&slice) && sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_PASSIVE)!=0) goto failed;
  if (full_file_batch && !stages_left && pressure_range_exhausted && size_state &&
      s_maintenance_pressure_pending && !s_retirement_drain_pending && !s_retirement_continuation &&
      s_maintenance_pressure_turns + 1u < MAINTENANCE_STAGE_COUNT && !sqlite_maintenance_yield(&slice)) {
    schedule_file = sqlite_live_size_over_limit(hard_limit);
    if (schedule_file < 0) goto failed;
  }
  goto finish;
failed:
  s_maintenance_reclaim_pages=0u; result=-1;
finish:
  s_maintenance_pressure_tail = 0u;
  s_maintenance_file_pending = 0;
  if (file_only) stages_left = 0u;
  if (result != 0 || evidence_cache_pressure_active())
    sqlite_maintenance_park(MAINTENANCE_BACKOFF);
  else if (s_retirement_continuation) {
    s_maintenance_work_state=MAINTENANCE_RUNNABLE;
    s_maintenance_pressure_turns=0;
  } else if (!s_maintenance_pressure_pending && !s_retirement_drain_pending) {
    s_maintenance_work_state = MAINTENANCE_IDLE;
    s_maintenance_pressure_turns = 0u;
  } else if ((pressure_range_exhausted && !s_retirement_drain_pending && !stages_left && !schedule_file) ||
             ++s_maintenance_pressure_turns >= MAINTENANCE_STAGE_COUNT) {
    sqlite_maintenance_park(MAINTENANCE_PARKED);
    s_last_capacity_failure_ns = s_last_maintenance_ns;
  } else {
    if (pressure_range_exhausted && !s_retirement_drain_pending)
      s_maintenance_pressure_tail = stages_left;
    s_maintenance_file_pending = schedule_file;
    s_maintenance_work_state = MAINTENANCE_RUNNABLE;
  }
  if (result != 0 || s_retirement_continuation != 0 ||
      (s_status.db_retention_evicted + s_status.db_capacity_evicted) != prev_evicted) {
    recent_commit_clear_all();
  }
  /* Preserve the bounded 8 MiB SQLite page cache across normal maintenance
   * turns unless maintenance failed or the endpoint is under memory pressure. */
  trim_memory = result != 0 || evidence_cache_pressure_active();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_force_original_memory_trim) trim_memory = 1;
#endif
  if (trim_memory) {
    (void)sqlite3_db_release_memory(s_db);
    (void)sqlite3_release_memory(0);
  }
  sqlite_maintenance_refresh_size();
  return result;
}

#endif

/* Admission reads SQLite's own page accounting rather than scanning payload
 * tables. The transaction includes the old-row lookup, growth check, write and
 * final page check; both in-process writers and other SQLite writers serialize.
 * No pressure cleanup is performed for this optional detailed copy. */
#if defined(EDR_HAVE_SQLITE)
static int sqlite_command_result_budget(uint64_t incoming, const char *command_id) {
  sqlite3_stmt *st = NULL;
  uint64_t live = 0u, prior = 0u;
  if (sqlite3_prepare_v2(s_db,
      "SELECT (page_count-freelist_count)*page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;",
      -1, &st, NULL) != SQLITE_OK || sqlite3_step(st) != SQLITE_ROW ||
      sqlite3_column_int64(st, 0) < 0) {
    sqlite3_finalize(st);
    set_error("command result page accounting failed");
    return -1;
  }
  live = (uint64_t)sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  st = NULL;
  if (sqlite3_prepare_v2(s_db,
      "SELECT length(CAST(command_id AS BLOB))+"
      "COALESCE(length(CAST(command_type AS BLOB)),0)+"
      "COALESCE(length(CAST(status AS BLOB)),0)+"
      "COALESCE(length(CAST(detail AS BLOB)),0)+"
      "COALESCE(length(CAST(artifacts AS BLOB)),0) "
      "FROM command_results WHERE command_id=?;", -1, &st, NULL) != SQLITE_OK) {
    sqlite3_finalize(st);
    set_error("command result prior size lookup failed");
    return -1;
  }
  if (sqlite3_bind_text(st, 1, command_id, -1, SQLITE_TRANSIENT) != SQLITE_OK) {
    sqlite3_finalize(st);
    set_error("command result prior identity binding failed");
    return -1;
  }
  int rc = sqlite3_step(st);
  if (rc == SQLITE_ROW && sqlite3_column_int64(st, 0) >= 0)
    prior = (uint64_t)sqlite3_column_int64(st, 0);
  else if (rc != SQLITE_DONE) {
    sqlite3_finalize(st);
    set_error("command result prior size lookup failed");
    return -1;
  }
  sqlite3_finalize(st);
  uint64_t limit = (uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL;
  uint64_t growth = incoming > prior ? incoming - prior : 0u;
  /* Reject a huge first write/update before SQLite can spill it to WAL.
   * The post-write live-page check also charges record/index/page overhead. */
  return live <= limit && growth <= limit - live;
}
#endif

int edr_local_evidence_cache_record_command_result(
    const char *command_id, const char *command_type, const char *status,
    int execution_status, int exit_code, const char *detail, const char *artifacts) {
  int outcome = EDR_EVIDENCE_COMMAND_RESULT_UNAVAILABLE;
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  sqlite3_stmt *st = NULL;
  int began = 0;
  if (!command_id || !command_id[0]) {
    outcome = EDR_EVIDENCE_COMMAND_RESULT_INVALID;
    set_error("command result identity missing");
    goto finish;
  }
  if (!s_db) {
    set_error("command result database unavailable");
    goto finish;
  }
  /* This is the existing DB+WAL admission scope, not an Agent-directory or
   * SHM/log hard cap. Reclamation remains on the existing maintenance path. */
  const char *fields[] = {command_id, command_type, status, detail, artifacts};
  uint64_t incoming = 0u;
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    size_t bytes = fields[i] ? strlen(fields[i]) : 0u;
    if (bytes > UINT64_MAX - incoming) goto capacity;
    incoming += bytes;
  }
  outcome = EDR_EVIDENCE_COMMAND_RESULT_STORAGE;
  if (!sqlite_physical_write_allow(incoming)) { outcome = EDR_EVIDENCE_COMMAND_RESULT_CAPACITY; ++s_status.command_results_capacity_rejected; goto finish; }
  if (exec_sql("BEGIN IMMEDIATE;") != 0) goto finish;
  began = 1;
  int physical_state = db_size_over_limit();
  if (physical_state < 0) goto finish;
  if (physical_state) goto capacity;
  int admitted = sqlite_command_result_budget(incoming, command_id);
  if (admitted < 0) goto finish;
  if (!admitted) goto capacity;
  const char *sql =
      "INSERT INTO command_results(command_id,command_type,status,execution_status,exit_code,"
      "detail,artifacts,updated_ns) VALUES(?,?,?,?,?,?,?,?) "
      "ON CONFLICT(command_id) DO UPDATE SET command_type=excluded.command_type,"
      "status=excluded.status,execution_status=excluded.execution_status,"
      "exit_code=excluded.exit_code,detail=excluded.detail,artifacts=excluded.artifacts,"
      "updated_ns=excluded.updated_ns;";
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK) {
    set_error("prepare command_results failed");
    goto finish;
  }
  const int parameters[] = {1, 2, 3, 6, 7};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    if (sqlite3_bind_text(st, parameters[i], fields[i] ? fields[i] : "", -1,
                         SQLITE_TRANSIENT) != SQLITE_OK) {
      set_error("command result text binding failed");
      goto finish;
    }
  }
  if (sqlite3_bind_int64(st, 4, (sqlite3_int64)execution_status) != SQLITE_OK ||
      sqlite3_bind_int64(st, 5, (sqlite3_int64)exit_code) != SQLITE_OK ||
      sqlite3_bind_int64(st, 8, (sqlite3_int64)now_unix_ns()) != SQLITE_OK) {
    set_error("command result metadata binding failed");
    goto finish;
  }
  int rc = sqlite3_step(st);
  sqlite3_finalize(st);
  st = NULL;
  if (rc != SQLITE_DONE) {
    set_error("upsert command_results failed");
    goto finish;
  }
  int over = sqlite_live_size_over_limit((uint64_t)s_status.max_db_mb * 1024ULL * 1024ULL);
  if (over < 0) goto finish;
  if (over) goto capacity;
  if (exec_sql("COMMIT;") != 0) goto finish;
  began = 0;
  outcome = EDR_EVIDENCE_COMMAND_RESULT_STORED;
  s_status.command_results_written++;
  goto finish;
capacity:
  outcome = EDR_EVIDENCE_COMMAND_RESULT_CAPACITY;
  s_status.command_results_capacity_rejected++;
  s_status.db_budget_dropped++;
  set_error("command result copy size budget exceeded");
finish:
  sqlite3_finalize(st);
  if (began && sqlite3_exec(s_db, "ROLLBACK;", NULL, NULL, NULL) != SQLITE_OK &&
      !sqlite3_get_autocommit(s_db)) {
    set_error("command result rollback failed; database transaction remains active");
    outcome = EDR_EVIDENCE_COMMAND_RESULT_STORAGE;
  }
#else
  (void)command_id;
  (void)command_type;
  (void)status;
  (void)execution_status;
  (void)exit_code;
  (void)detail;
  (void)artifacts;
#endif
  if (outcome != EDR_EVIDENCE_COMMAND_RESULT_STORED &&
      outcome != EDR_EVIDENCE_COMMAND_RESULT_CAPACITY)
    s_status.command_results_failed++;
  evidence_cache_unlock();
  return outcome;
}

/* A command fact is immutable for one exact process generation. The existing
 * artifact retention/capacity owner also governs these rows; they are embedded
 * in the event before queue admission, not a new file-upload work queue. */
#if defined(EDR_HAVE_SQLITE)
static int command_fact_key(const EdrBehaviorRecord *r, char key[80]) {
  EdrSha256Ctx ctx;
  uint8_t digest[32];
  if (!r || !r->tenant_id[0] || !r->endpoint_id[0] || !r->pid ||
      !r->process_start_key || !r->process_creation_filetime_100ns ||
      !memchr(r->tenant_id, 0, sizeof(r->tenant_id)) ||
      !memchr(r->endpoint_id, 0, sizeof(r->endpoint_id))) return 0;
  edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, r->tenant_id);
  candidate_digest_text(&ctx, r->endpoint_id);
  candidate_digest_u64(&ctx, r->pid);
  candidate_digest_u64(&ctx, r->process_start_key);
  candidate_digest_u64(&ctx, r->process_creation_filetime_100ns);
  edr_sha256_final(&ctx, digest);
  memcpy(key, "command:", 8u);
  for (size_t i = 0; i < 32u; ++i) snprintf(key + 8u + 2u*i, 3u, "%02x", digest[i]);
  return 1;
}

/* Full commands are shared by exact generation. Candidate references and both
 * subject/parent process-cache tuples own them; frozen queue wire is inline.
 * Unknown older artifacts are deliberately outside this retirement authority. */
static int sqlite_retire_command_facts(sqlite3_int64 cutoff, EvidenceMaintenanceSlice *slice) {
  if (sqlite_maintenance_yield(slice)) return 0;
  if (!sqlite_database_write_allow(slice->bytes_left)) return -1;
  sqlite3_int64 cursor_time = s_command_retirement_cursor.time;
  const char *cursor_id = s_command_retirement_cursor.id;
  sqlite3_stmt *st = NULL, *del = NULL;
  char ids[128][80]; unsigned count = 0, inspected = 0;
  uint64_t work_bytes = 0;
  sqlite3_int64 last_time = cursor_time; char last_id[80];
  copy_s(last_id, sizeof(last_id), cursor_id);
  if (exec_sql("BEGIN IMMEDIATE;") != 0) return -1;
  if (sqlite3_prepare_v2(s_db,
      "SELECT artifact_id,created_ns,endpoint_id,tenant_id,command_owner_pid,command_owner_start_key,command_owner_creation,"
      "length(CAST(manifest_json AS BLOB)) FROM artifacts a WHERE artifact_type='process_command_line' "
      "AND command_retention_policy=1 AND created_ns>0 AND created_ns<?1 AND (created_ns,artifact_id)>(?2,?3) "
      "AND upload_status IN('embedded','conflict') AND candidate_id='' AND COALESCE(minio_key,'')='' "
      "ORDER BY created_ns,artifact_id LIMIT 128;", -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_int64(st, 1, cutoff) != SQLITE_OK || sqlite3_bind_int64(st, 2, cursor_time) != SQLITE_OK ||
      sqlite3_bind_text(st, 3, cursor_id, -1, SQLITE_STATIC) != SQLITE_OK) goto failed;
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (sqlite_maintenance_yield(slice)) break;
    const char *id = (const char *)sqlite3_column_text(st, 0), *ep = (const char *)sqlite3_column_text(st, 2);
    const char *tenant = (const char *)sqlite3_column_text(st, 3);
    uint32_t pid = (uint32_t)sqlite3_column_int64(st, 4);
    uint64_t start = 0, creation = 0;
    const char *start_text = (const char *)sqlite3_column_text(st, 5), *creation_text = (const char *)sqlite3_column_text(st, 6);
    ++inspected;
    sqlite3_int64 bytes = sqlite3_column_int64(st, 7);
    if (bytes < 0 || !sqlite_maintenance_charge(slice,2,(uint64_t)bytes+128u)) break;
    if (id && sqlite3_column_bytes(st,0)==72 && strlen(id)==72u) {
      last_time=sqlite3_column_int64(st,1); copy_s(last_id,sizeof(last_id),id);
    }
    if (!id || strlen(id) != 72u || sqlite3_column_bytes(st, 0) != 72 || !ep || !ep[0] || !tenant || !tenant[0] || !pid ||
        !sqlite_decimal_u64(start_text, &start) || !sqlite_decimal_u64(creation_text, &creation) || !start || !creation) continue;
    last_time = sqlite3_column_int64(st, 1); copy_s(last_id, sizeof(last_id), id);
    if ((uint64_t)bytes > 4u * EDR_EVIDENCE_MANIFEST_MAX_BYTES - work_bytes) break;
    work_bytes += (uint64_t)bytes;
    int ram_owner = 0;
    for (unsigned i = 0; i < EDR_EVIDENCE_PROC_SLOTS && !ram_owner; ++i) {
      const ProcSlot *p = &s_proc[i];
      if (!strcmp(p->endpoint_id, ep) && !strcmp(p->tenant_id, tenant) &&
          ((p->pid == pid && p->generation.process_start_key == start && p->generation.creation_filetime_100ns == creation) ||
           (p->ppid == pid && p->parent_generation.process_start_key == start && p->parent_generation.creation_filetime_100ns == creation))) ram_owner = 1;
    }
    if (!ram_owner) copy_s(ids[count++], sizeof(ids[0]), id);
  }
  if (step != SQLITE_DONE && step != SQLITE_ROW) goto failed;
  sqlite3_finalize(st); st = NULL;
  if (sqlite3_prepare_v2(s_db,
      "DELETE FROM artifacts WHERE artifact_id=?1 AND artifact_type='process_command_line' AND command_retention_policy=1 "
      "AND NOT EXISTS(SELECT 1 FROM p0_candidates WHERE subject_command_fact_id=?1 OR parent_command_fact_id=?1) "
      "AND NOT EXISTS(SELECT 1 FROM process_cache p WHERE p.endpoint_id=artifacts.endpoint_id AND p.tenant_id=artifacts.tenant_id "
      "AND ((p.pid=artifacts.command_owner_pid AND p.process_start_key=artifacts.command_owner_start_key AND p.process_creation_filetime_100ns=artifacts.command_owner_creation) "
      "OR (p.ppid=artifacts.command_owner_pid AND p.parent_process_start_key=artifacts.command_owner_start_key AND p.parent_process_creation_filetime_100ns=artifacts.command_owner_creation)));",
      -1, &del, NULL) != SQLITE_OK) goto failed;
  uint64_t removed = 0;
  for (unsigned i = 0; i < count; ++i) {
    if (evidence_cache_clock_ns() >= slice->deadline_ns) break;
    if (sqlite3_bind_text(del, 1, ids[i], -1, SQLITE_TRANSIENT) != SQLITE_OK || sqlite3_step(del) != SQLITE_DONE) goto failed;
    removed += (unsigned)sqlite3_changes(s_db);
    if (sqlite3_reset(del) != SQLITE_OK) goto failed;
  }
  sqlite3_finalize(del); del = NULL;
  if (exec_sql("COMMIT;") != 0) goto failed;
  if (inspected) { s_command_retirement_cursor.time = last_time; copy_s(s_command_retirement_cursor.id, sizeof(s_command_retirement_cursor.id), last_id); }
  else memset(&s_command_retirement_cursor, 0, sizeof(s_command_retirement_cursor));
  s_status.db_retention_evicted += removed;
  return 0;
failed:
  sqlite3_finalize(st); sqlite3_finalize(del); sqlite_rollback_silent();
  set_error("command fact retirement failed; uncommitted facts preserved"); return -1;
}

static char *read_command_fact_locked(const EdrBehaviorRecord *r) {
  char key[80], hash[65];
  char *result = NULL;
  sqlite3_stmt *st = NULL;
  if (!s_db || !command_fact_key(r, key)) return NULL;
  st = cache_stmt_get(&s_cached_stmts.cmd_fact_read,
      "SELECT manifest_json,sha256 FROM artifacts WHERE artifact_id=? AND tenant_id=? "
      "AND endpoint_id=? AND artifact_type='process_command_line' AND upload_status='embedded'");
  if (!st) return NULL;
  bind_text(st, 1, key); bind_text(st, 2, r->tenant_id); bind_text(st, 3, r->endpoint_id);
  if (sqlite3_step(st) == SQLITE_ROW) {
    const char *json = (const char *)sqlite3_column_text(st, 0);
    const char *expected = (const char *)sqlite3_column_text(st, 1);
    int bytes = sqlite3_column_bytes(st, 0);
    cJSON *root = json && bytes > 0 && (size_t)bytes < EDR_PROCESS_COMMAND_FACT_CAP * 6u + 200u
        ? cJSON_Parse(json) : NULL;
    const cJSON *command = cJSON_GetObjectItemCaseSensitive(root, "command_line");
    const cJSON *reference = cJSON_GetObjectItemCaseSensitive(root, "reference");
    if (cJSON_IsString(command) && command->valuestring[0]) {
      size_t n = strlen(command->valuestring);
      if (n < EDR_PROCESS_COMMAND_FACT_CAP && manifest_utf8_valid(command->valuestring) &&
          edr_sha256_hex((const uint8_t *)command->valuestring, n, hash) == 0 &&
          expected && strcmp(expected, hash) == 0 && cJSON_IsString(reference) &&
          strcmp(reference->valuestring, key) == 0) {
        result = (char *)malloc(n + 1u);
        if (result) memcpy(result, command->valuestring, n + 1u);
      } else set_error("command fact hash/encoding/size invalid");
    }
    cJSON_Delete(root);
  }
  cache_stmt_release(st);
  return result;
}

static int save_command_fact_locked(const EdrBehaviorRecord *r, const char *command,
                                    int tx_owned, unsigned *written) {
  int rc = -1;
  char key[80], hash[65];
  sqlite3_stmt *st = NULL;
  cJSON *root = NULL;
  char *json = NULL;
  char *existing = NULL;
  int began = 0, sp_active = 0;
  size_t n = command ? strlen(command) : 0u;
  if (written) *written = 0u;
  if (!s_db || !command_fact_key(r, key) || !n || n >= EDR_PROCESS_COMMAND_FACT_CAP ||
      !manifest_utf8_valid(command) || edr_sha256_hex((const uint8_t *)command, n, hash)) {
    set_error("complete command fact unavailable: invalid identity, encoding, or storage");
    goto done;
  }
  /* Exact verified reuse performs no write. The cache lock protects this
   * read just like the public command-fact load; the candidate transaction
   * independently rechecks its dependency before committing a reference. */
  existing = read_command_fact_locked(r);
  if (existing && !strcmp(existing, command)) {
    free(existing);
    existing = NULL;
    rc = 0;
    goto done;
  }
  char *prior = NULL;
  if (!tx_owned) {
    /* Pressure work precedes the owner transaction. All subsequent reads and
     * admission serialize with other SQLite writers, including process writes. */
    free(existing);
    existing = NULL;
    if (!sqlite_size_budget_allow() || exec_sql("BEGIN IMMEDIATE;")) goto done;
    began = 1;
    prior = read_command_fact_locked(r);
  } else {
    prior = existing;
    existing = NULL;
  }
  if (prior) {
    int equal = !strcmp(prior, command);
    free(prior);
    if (!equal) {
      st = cache_stmt_get(&s_cached_stmts.cmd_fact_conflict,
                          "UPDATE artifacts SET upload_status='conflict' WHERE artifact_id=?");
      if (!st || sqlite3_bind_text(st, 1, key, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
          sqlite3_step(st) != SQLITE_DONE) {
        set_error("command fact conflict could not be persisted");
        goto done;
      }
      cache_stmt_release(st); st = NULL;
    }
    if (!tx_owned) {
      if (exec_sql("COMMIT;")) goto done;
      began = 0;
    }
    rc = equal ? 0 : -1;
    if (!equal) set_error("same-generation command fact conflict; reference invalidated");
    goto done;
  }
  root = cJSON_CreateObject();
  if (!manifest_add_text(root, "command_line", command) || !manifest_add_text(root, "reference", key) ||
      !(json = cJSON_PrintUnformatted(root))) { set_error("command fact serialization failed"); goto done; }
  if (tx_owned) {
    if (exec_sql("SAVEPOINT edr_cmd_fact_sp;")) goto done;
    sp_active = 1;
  }
  st = cache_stmt_get(&s_cached_stmts.live_size,
      "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;");
  if (!st || sqlite3_step(st) != SQLITE_ROW || sqlite3_column_int64(st, 0) < 0) {
    set_error("command fact page accounting failed"); goto done;
  }
  uint64_t live = (uint64_t)sqlite3_column_int64(st, 0), limit = (uint64_t)s_status.max_db_mb * 1024u * 1024u;
  cache_stmt_release(st); st = NULL;
  if (live > limit || strlen(json) + strlen(key) + strlen(r->tenant_id) + strlen(r->endpoint_id) + sizeof(hash) > limit - live) {
    set_error("command fact capacity exhausted"); ++s_status.db_budget_dropped; goto done;
  }
  st = cache_stmt_get(&s_cached_stmts.cmd_fact_insert,
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,sha256,manifest_json,created_ns,upload_status,minio_key,"
      "command_retention_policy,command_owner_pid,command_owner_start_key,command_owner_creation) "
      "VALUES(?,?,?,'','process_command_line',?,?,?,'embedded','',1,?,?,?) ON CONFLICT(artifact_id) DO NOTHING;");
  if (!st) {
    set_error("complete command fact unavailable: invalid identity, encoding, or storage");
    goto done;
  }
  bind_text(st, 1, key); bind_text(st, 2, r->endpoint_id); bind_text(st, 3, r->tenant_id);
  bind_text(st, 4, hash); bind_text(st, 5, json);
  sqlite3_bind_int64(st, 6, (sqlite3_int64)now_unix_ns()); sqlite3_bind_int64(st, 7, r->pid);
  char start[32], creation[32];
  sqlite_u64_decimal(r->process_start_key, start); sqlite_u64_decimal(r->process_creation_filetime_100ns, creation);
  bind_text(st, 8, start); bind_text(st, 9, creation);
  if (sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s_db) != 1) {
    set_error("command fact commit failed or existing fact invalid"); goto done;
  }
  cache_stmt_release(st); st = NULL;
  if (sqlite_live_size_over_limit(limit) != 0) { set_error("command fact page budget exceeded"); ++s_status.db_budget_dropped; goto done; }
  if (tx_owned) {
    if (exec_sql("RELEASE edr_cmd_fact_sp;")) goto done;
    sp_active = 0;
  } else {
    if (exec_sql("COMMIT;")) goto done;
    began = 0;
  }
  if (written) *written = 1u;
  rc = 0;
done:
  free(existing);
  cache_stmt_release(st);
  if (sp_active && s_db && !sqlite3_get_autocommit(s_db)) {
    char *sp_err = NULL;
    (void)sqlite3_exec(s_db, "ROLLBACK TO edr_cmd_fact_sp; RELEASE edr_cmd_fact_sp;", NULL, NULL, &sp_err);
    sqlite3_free(sp_err);
  }
  if (began) sqlite_rollback_silent();
  cJSON_free(json); cJSON_Delete(root);
  return rc;
}
#endif

int edr_local_evidence_cache_save_command_fact(const EdrBehaviorRecord *r, const char *command) {
  int rc = -1;
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  unsigned written = 0u;
  rc = save_command_fact_locked(r, command, 0, &written);
  if (!rc) s_status.artifacts_written += written;
#else
  (void)r; (void)command;
#endif
  if (!rc) set_error("");
  evidence_cache_unlock();
  return rc;
}

/* PMFE follow-ups use the existing artifacts owner. The original frame is
 * immutable, generation-bound and hash-verified; a result is authorized only
 * after its exact final wire is committed, independently of delivery ACK. */
#define PMFE_ASSOC_TYPE "pmfe_followup_local_v1"
#define PMFE_ASSOC_CAP 64u
#define PMFE_ASSOC_TTL_NS (3600LL * 1000000000LL)
#define PMFE_ASSOC_LEASE_NS (300LL * 1000000000LL)

#if defined(EDR_HAVE_SQLITE)
static void pmfe_error(unsigned cause,const char *detail) {
  if (s_status.pmfe_failures!=UINT64_MAX) ++s_status.pmfe_failures;
  s_status.pmfe_cause_code=cause;
  set_error(detail);
}
static void pmfe_refresh_inventory(EdrEvidenceCacheStatus *status) {
  sqlite3_stmt *st=NULL;
  if (!s_db || sqlite3_prepare_v2(s_db,
      "SELECT upload_status,COUNT(*) FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' GROUP BY upload_status",
      -1,&st,NULL)!=SQLITE_OK) return;
  while (sqlite3_step(st)==SQLITE_ROW) {
    const char *state=(const char *)sqlite3_column_text(st,0);
    unsigned n=(unsigned)sqlite3_column_int(st,1);
    if (!state) continue;
    if (!strcmp(state,"scheduled")) status->pmfe_scheduled=n;
    else if (!strcmp(state,"running")) status->pmfe_running=n;
    else if (!strcmp(state,"result_bound")) status->pmfe_result_bound=n;
    else if (!strcmp(state,"result_acked")) status->pmfe_result_acked=n;
    else if (!strcmp(state,"expired")) status->pmfe_expired=n;
    if (strcmp(state,"completed") && strcmp(state,"expired") && strcmp(state,"conflict")) status->pmfe_active+=n;
  }
  sqlite3_finalize(st);
}
static const char *pmfe_text(const cJSON *root, const char *name) {
  const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, name);
  return cJSON_IsString(v) && v->valuestring ? v->valuestring : "";
}
static uint64_t pmfe_u64(const cJSON *root, const char *name) {
  const char *s = pmfe_text(root, name); char *end = NULL;
  if (!s[0]) return 0u;
  for (const char *p = s; *p; ++p) if (*p < '0' || *p > '9') return 0u;
  errno = 0; unsigned long long value = strtoull(s, &end, 10);
  return errno || !end || *end ? 0u : (uint64_t)value;
}
static int pmfe_put_u64(cJSON *root, const char *name, uint64_t value) {
  char s[32]; snprintf(s, sizeof(s), "%llu", (unsigned long long)value);
  cJSON_DeleteItemFromObjectCaseSensitive(root, name);
  return manifest_add_text(root, name, s);
}
static char *pmfe_hex(const uint8_t *frame, size_t len) {
  if (!frame || !len || len > EDR_EGRESS_FRAME_MAX) return NULL;
  char *s = malloc(2u * len + 1u);
  if (s) for (size_t i = 0; i < len; ++i) snprintf(s + 2u*i, 3u, "%02x", frame[i]);
  return s;
}
static uint8_t *pmfe_unhex(const char *s, size_t *len) {
  size_t n = strlen(s); *len = 0u;
  if (!n || n % 2u || n / 2u > EDR_EGRESS_FRAME_MAX) return NULL;
  uint8_t *out = malloc(n / 2u); if (!out) return NULL;
  for (size_t i = 0; i < n; i += 2u) {
    unsigned byte = 0u;
    for (size_t j = 0; j < 2u; ++j) {
      char c = s[i+j]; unsigned v;
      if (c >= '0' && c <= '9') v = (unsigned)(c-'0');
      else if (c >= 'a' && c <= 'f') v = (unsigned)(c-'a')+10u;
      else { free(out); return NULL; }
      byte = byte * 16u + v;
    }
    out[i/2u] = (uint8_t)byte;
  }
  *len = n / 2u; return out;
}
static int pmfe_key(const char *alert, const char *endpoint, const char *tenant, char key[80]) {
  if (!alert || !alert[0] || strlen(alert) >= 64u || !endpoint || !endpoint[0] ||
      strlen(endpoint) >= 48u || !tenant || !tenant[0] || strlen(tenant) >= 64u) return 0;
  EdrSha256Ctx ctx; uint8_t digest[32]; edr_sha256_init(&ctx);
  candidate_digest_text(&ctx, tenant); candidate_digest_text(&ctx, endpoint);
  candidate_digest_text(&ctx, alert); edr_sha256_final(&ctx, digest);
  memcpy(key, "pmfe:", 5u);
  for (size_t i = 0; i < 32u; ++i) snprintf(key+5u+2u*i, 3u, "%02x", digest[i]);
  return 1;
}
static int pmfe_original_scope_verified(const cJSON *root,const uint8_t *wire,size_t len) {
  edr_v1_BehaviorEvent *event=calloc(1,sizeof(*event)); if (!event) return 0;
  const cJSON *pid=cJSON_GetObjectItemCaseSensitive(root,"pid");
  pb_istream_t stream=pb_istream_from_buffer(wire,len);
  int valid=pb_decode(&stream,edr_v1_BehaviorEvent_fields,event) &&
      event->type==EDR_EVENT_PROTOCOL_SHELLCODE && cJSON_IsNumber(pid) && pid->valuedouble==event->pid &&
      event->process_start_key==pmfe_u64(root,"process_start_key") &&
      event->process_creation_filetime_100ns==pmfe_u64(root,"process_creation_filetime_100ns") &&
      event->event_time_ns>0 && (uint64_t)event->event_time_ns==pmfe_u64(root,"source_event_time_ns") &&
      !strcmp(event->endpoint_id,pmfe_text(root,"endpoint_id")) &&
      !strcmp(event->tenant_id,pmfe_text(root,"tenant_id")) &&
      !strcmp(event->event_id,pmfe_text(root,"original_event_id"));
  cJSON *ctx=valid ? cJSON_ParseWithOpts(event->ave_result_json,NULL,1) : NULL;
  const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  valid=valid && !strcmp(pmfe_text(engine,"alert_id"),pmfe_text(root,"source_alert_id"));
  cJSON_Delete(ctx); free(event); return valid;
}
static int pmfe_result_scope_verified(const cJSON *root,const uint8_t *wire,size_t len) {
  edr_v1_BehaviorEvent *event=calloc(1,sizeof(*event)); if (!event) return 0;
  const cJSON *pid=cJSON_GetObjectItemCaseSensitive(root,"pid");
  pb_istream_t stream=pb_istream_from_buffer(wire,len);
  int valid=pb_decode(&stream,edr_v1_BehaviorEvent_fields,event) &&
      event->type==EDR_EVENT_PMFE_SCAN_RESULT && cJSON_IsNumber(pid) && pid->valuedouble==event->pid &&
      event->process_start_key==pmfe_u64(root,"process_start_key") &&
      event->process_creation_filetime_100ns==pmfe_u64(root,"process_creation_filetime_100ns") &&
      event->event_time_ns>0 && (uint64_t)event->event_time_ns==pmfe_u64(root,"result_event_time_ns") &&
      !strcmp(event->endpoint_id,pmfe_text(root,"endpoint_id")) &&
      !strcmp(event->tenant_id,pmfe_text(root,"tenant_id")) &&
      !strcmp(event->event_id,pmfe_text(root,"result_event_id"));
  cJSON *ctx=valid ? cJSON_ParseWithOpts(event->ave_result_json,NULL,1) : NULL;
  const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  valid=valid && !strcmp(pmfe_text(engine,"schema"),"pmfe_result_v1") &&
      !strcmp(pmfe_text(engine,"detector"),"pmfe") &&
      cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(engine,"followup_only")) &&
      !strcmp(pmfe_text(engine,"source_alert_id"),pmfe_text(root,"source_alert_id")) &&
      !strcmp(pmfe_text(engine,"status"),pmfe_text(root,"result_status")) &&
      !strcmp(pmfe_text(engine,"verdict"),pmfe_text(root,"result_verdict"));
  cJSON_Delete(ctx); free(event); return valid;
}
static cJSON *pmfe_read_locked(const char *key, char state[32]) {
  sqlite3_stmt *st = NULL; cJSON *root = NULL; state[0] = 0;
  if (s_db && sqlite3_prepare_v2(s_db,
      "SELECT manifest_json,sha256,upload_status FROM artifacts WHERE artifact_id=? AND artifact_type='" PMFE_ASSOC_TYPE "'",
      -1, &st, NULL) == SQLITE_OK) {
    bind_text(st, 1, key);
    if (sqlite3_step(st) == SQLITE_ROW) {
      const char *json = (const char *)sqlite3_column_text(st, 0);
      int n = sqlite3_column_bytes(st, 0);
      root = json && n > 0 && (unsigned)n <= EDR_EVIDENCE_MANIFEST_MAX_BYTES
          ? cJSON_ParseWithOpts(json, NULL, 1) : NULL;
      const char *column_hash = (const char *)sqlite3_column_text(st, 1);
      size_t bytes = 0; char hash[65];
      uint8_t *wire = pmfe_unhex(pmfe_text(root, "original_wire_hex"), &bytes);
      if (!cJSON_IsObject(root) || strcmp(pmfe_text(root,"schema"),PMFE_ASSOC_TYPE) ||
          !wire || edr_sha256_hex(wire, bytes, hash) || !column_hash ||
          strcmp(hash,column_hash) || strcmp(hash,pmfe_text(root,"original_sha256")) ||
          !pmfe_original_scope_verified(root,wire,bytes)) {
        cJSON_Delete(root); root = NULL; pmfe_error(2u,"pmfe association original hash invalid");
      } else {
        copy_s(state,32u,(const char *)sqlite3_column_text(st,2));
        if (!strcmp(state,"result_bound") || !strcmp(state,"result_acked") || !strcmp(state,"completed")) {
          size_t result_len=0; uint8_t *result=pmfe_unhex(pmfe_text(root,"result_wire_hex"),&result_len);
          if (!result || edr_sha256_hex(result,result_len,hash) ||
              strcmp(hash,pmfe_text(root,"result_sha256")) || !pmfe_result_scope_verified(root,result,result_len)) {
            cJSON_Delete(root); root=NULL; pmfe_error(2u,"pmfe association result hash or binding invalid");
          }
          free(result);
        }
      }
      free(wire);
    }
  }
  sqlite3_finalize(st); return root;
}
static int pmfe_write_locked(const char *key, cJSON *root, const char *state) {
  const char *failure="pmfe association FULL commit failed";
  unsigned cause=1u;
  char *json = cJSON_PrintUnformatted(root); sqlite3_stmt *st = NULL; int rc = -1;
  if (!json || strlen(json) > EDR_EVIDENCE_MANIFEST_MAX_BYTES || !sqlite_physical_write_allow(json ? strlen(json) : 0u) ||
      exec_sql("PRAGMA synchronous=FULL;") || exec_sql("BEGIN IMMEDIATE;")) goto done;
  char start[32], creation[32];
  sqlite_u64_decimal(pmfe_u64(root,"process_start_key"),start);
  sqlite_u64_decimal(pmfe_u64(root,"process_creation_filetime_100ns"),creation);
  const cJSON *pid=cJSON_GetObjectItemCaseSensitive(root,"pid");
  if (sqlite3_prepare_v2(s_db,"SELECT 1 FROM p0_candidates WHERE endpoint_id=?1 AND tenant_id=?2 "
      "AND pid=?3 AND ((process_start_key=?4 AND process_creation_filetime_100ns=?5) "
      "OR process_start_key IS NULL OR process_start_key IN('','0') "
      "OR process_creation_filetime_100ns IS NULL OR process_creation_filetime_100ns IN('','0')) "
      "AND local_retention_state='retirement_eligible' LIMIT 1;",-1,&st,NULL)!=SQLITE_OK) {
    sqlite_rollback_silent(); goto done;
  }
  bind_text(st,1,pmfe_text(root,"endpoint_id")); bind_text(st,2,pmfe_text(root,"tenant_id"));
  sqlite3_bind_int64(st,3,cJSON_IsNumber(pid) ? (sqlite3_int64)pid->valuedouble : 0);
  bind_text(st,4,start); bind_text(st,5,creation);
  int retiring=sqlite3_step(st);
  sqlite3_finalize(st); st=NULL;
  if (retiring!=SQLITE_DONE) {
    failure=retiring==SQLITE_ROW ? "pmfe evidence unavailable: candidate retirement in progress" : "pmfe retirement ownership read failed";
    if (retiring==SQLITE_ROW) cause=3u;
    sqlite_rollback_silent(); goto done;
  }
  if (sqlite3_prepare_v2(s_db,
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,sha256,manifest_json,created_ns,upload_status)"
      " VALUES(?,?,?,?,'" PMFE_ASSOC_TYPE "',?,?,?,?) ON CONFLICT(artifact_id) DO UPDATE SET manifest_json=excluded.manifest_json,upload_status=excluded.upload_status",
      -1,&st,NULL) == SQLITE_OK) {
    bind_text(st,1,key); bind_text(st,2,pmfe_text(root,"endpoint_id"));
    bind_text(st,3,pmfe_text(root,"tenant_id")); bind_text(st,4,pmfe_text(root,"original_event_id"));
    bind_text(st,5,pmfe_text(root,"original_sha256")); bind_text(st,6,json);
    sqlite3_bind_int64(st,7,(sqlite3_int64)pmfe_u64(root,"created_ns")); bind_text(st,8,state);
    if (sqlite3_step(st)==SQLITE_DONE && sqlite_commit_candidate_transaction()==0) rc=0;
    else sqlite_rollback_silent();
  } else sqlite_rollback_silent();
done:
  sqlite3_finalize(st); cJSON_free(json);
  (void)exec_sql("PRAGMA synchronous=NORMAL;");
  if (rc) pmfe_error(cause,failure);
  return rc;
}
static int pmfe_task_from_root(const cJSON *root, EdrPmfeFollowupTask *t) {
  memset(t,0,sizeof(*t));
  const cJSON *pid=cJSON_GetObjectItemCaseSensitive(root,"pid");
  const cJSON *band=cJSON_GetObjectItemCaseSensitive(root,"band");
  if (!cJSON_IsNumber(pid) || pid->valuedouble<1 || pid->valuedouble>UINT32_MAX ||
      (double)(uint32_t)pid->valuedouble!=pid->valuedouble || !cJSON_IsNumber(band) ||
      band->valuedouble<0 || band->valuedouble>2 ||
      band->valuedouble!=(double)(uint32_t)band->valuedouble) return 0;
  t->pid=(uint32_t)pid->valuedouble; t->band=(uint32_t)band->valuedouble;
  t->process_start_key=pmfe_u64(root,"process_start_key");
  t->process_creation_filetime_100ns=pmfe_u64(root,"process_creation_filetime_100ns");
  t->source_event_time_ns=(int64_t)pmfe_u64(root,"source_event_time_ns");
  t->vad_hint_va=pmfe_u64(root,"vad_hint_va");
  copy_s(t->source_alert_id,sizeof(t->source_alert_id),pmfe_text(root,"source_alert_id"));
  copy_s(t->endpoint_id,sizeof(t->endpoint_id),pmfe_text(root,"endpoint_id"));
  copy_s(t->tenant_id,sizeof(t->tenant_id),pmfe_text(root,"tenant_id"));
  return t->process_start_key && t->process_creation_filetime_100ns &&
      t->source_event_time_ns>0 && pmfe_key(t->source_alert_id,t->endpoint_id,t->tenant_id,t->association_id);
}
/* The caller owns the cache mutex and an IMMEDIATE transaction, and has
 * cleared temp.evidence_retention_protected. PMFE's immutable wire proves the
 * owner scope; its artifacts.candidate_id is a source event id, not a P0 id.
 * Provider enrichment may reuse another source's candidate id. Protect the
 * whole proven process generation as well as the canonical source id rather
 * than scan every bundle's bounded source_event_ids array. An unbound older
 * candidate in that PID scope cannot safely be classified as a non-alias.
 * The existing 4096-reference maintenance batch bound also bounds this
 * temporary selector. Exhaustion stops reclamation, never weakens the pin. */
static int sqlite_retention_protect_pmfe_locked(EvidenceMaintenanceSlice *slice) {
  enum { PROTECTED_LIMIT = 4096 };
  sqlite3_stmt *owners = NULL, *insert = NULL, *generation = NULL, *unknown = NULL;
  sqlite3_stmt *count_stmt = NULL;
  EdrBehaviorRecord *identity = NULL;
  cJSON *root = NULL;
  const char *failure = "retention PMFE protection storage failure";
  unsigned owner_count = 0u, protected_count = 0u, generation_rows = 0u;
  int rc = -1, step;
  if (!s_db || sqlite3_get_autocommit(s_db)) {
    set_error("retention PMFE protection requires a transaction");
    return -1;
  }
  if (sqlite3_prepare_v2(s_db,
      "SELECT COUNT(*) FROM temp.evidence_retention_protected;",
      -1, &count_stmt, NULL) != SQLITE_OK ||
      sqlite3_step(count_stmt) != SQLITE_ROW ||
      sqlite3_column_type(count_stmt, 0) != SQLITE_INTEGER ||
      sqlite3_column_int64(count_stmt, 0) < 0 ||
      sqlite3_column_int64(count_stmt, 0) > PROTECTED_LIMIT) goto done;
  protected_count = (unsigned)sqlite3_column_int64(count_stmt, 0);
  sqlite3_finalize(count_stmt); count_stmt = NULL;
  if (sqlite3_prepare_v2(s_db,
      "SELECT artifact_id,upload_status,endpoint_id,tenant_id,candidate_id,length(CAST(manifest_json AS BLOB)) FROM artifacts "
      "WHERE artifact_type='" PMFE_ASSOC_TYPE "' "
      "AND (upload_status IS NULL OR upload_status NOT IN ('completed','expired','conflict')) "
      "ORDER BY upload_status,created_ns,artifact_id LIMIT 65;",
      -1, &owners, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db,
      "INSERT OR IGNORE INTO temp.evidence_retention_protected(candidate_id) VALUES(?);",
      -1, &insert, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db,
      "SELECT candidate_id FROM p0_candidates WHERE endpoint_id=? AND tenant_id=? AND pid=? "
      "AND process_start_key=? AND process_creation_filetime_100ns=? "
      "ORDER BY candidate_id LIMIT 4097;",
      -1, &generation, NULL) != SQLITE_OK ||
      sqlite3_prepare_v2(s_db,
      "SELECT 1 FROM p0_candidates INDEXED BY idx_candidates_retention_unknown_generation "
      "WHERE endpoint_id=? AND tenant_id=? AND pid=? "
      "AND (process_start_key IS NULL OR process_start_key IN ('','0') "
      "OR process_creation_filetime_100ns IS NULL OR process_creation_filetime_100ns IN ('','0')) LIMIT 1;",
      -1, &unknown, NULL) != SQLITE_OK) goto done;
  while ((step = sqlite3_step(owners)) == SQLITE_ROW) {
    sqlite3_int64 bytes=sqlite3_column_int64(owners,5);
    if (bytes<0) goto done;
    if (!sqlite_maintenance_charge(slice,1,(uint64_t)bytes+128u)) { rc=1; goto done; }
    if (++owner_count > PMFE_ASSOC_CAP) {
      failure = "retention PMFE protection owner limit exceeded";
      goto done;
    }
    const char *key = (const char *)sqlite3_column_text(owners, 0);
    const char *state = (const char *)sqlite3_column_text(owners, 1);
    if (!key || strlen(key) != 69u || sqlite3_column_bytes(owners, 0) != 69 ||
        !state || sqlite3_column_bytes(owners, 1) != (int)strlen(state) ||
        (strcmp(state, "scheduled") && strcmp(state, "running") &&
         strcmp(state, "result_bound") && strcmp(state, "result_acked"))) {
      failure = "retention PMFE protection owner state invalid";
      goto done;
    }
    char verified_state[32]; EdrPmfeFollowupTask task;
    root = pmfe_read_locked(key, verified_state);
    if (!root || strcmp(state, verified_state) || !pmfe_task_from_root(root, &task) ||
        strcmp(key, task.association_id)) {
      failure = "retention PMFE protection owner validation failed";
      goto done;
    }
    const char *source = pmfe_text(root, "original_event_id");
    const char *scope[] = {task.endpoint_id, task.tenant_id, source};
    for (unsigned column = 2u; column <= 4u; ++column) {
      const char *stored = (const char *)sqlite3_column_text(owners, (int)column);
      if (!stored || sqlite3_column_bytes(owners, (int)column) != (int)strlen(stored) ||
          strcmp(stored, scope[column - 2u])) {
        failure = "retention PMFE protection owner scope invalid";
        goto done;
      }
    }
    if (!source[0] || strlen(source) >= sizeof(identity->event_id)) {
      failure = "retention PMFE protection source identity invalid";
      goto done;
    }
    if (!identity && !(identity = calloc(1u, sizeof(*identity)))) {
      failure = "retention PMFE protection allocation failed";
      goto done;
    }
    copy_s(identity->event_id, sizeof(identity->event_id), source);
    copy_s(identity->endpoint_id, sizeof(identity->endpoint_id), task.endpoint_id);
    copy_s(identity->tenant_id, sizeof(identity->tenant_id), task.tenant_id);
    char canonical[160], start[32], creation[32];
    candidate_id_for(identity, canonical, sizeof(canonical));
    sqlite_u64_decimal(task.process_start_key, start);
    sqlite_u64_decimal(task.process_creation_filetime_100ns, creation);
    sqlite3_reset(insert);
    if (!canonical[0] || sqlite3_bind_text(insert, 1, canonical, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_step(insert) != SQLITE_DONE) goto done;
    protected_count += (unsigned)sqlite3_changes(s_db);
    if (protected_count > PROTECTED_LIMIT) {
      failure = "retention PMFE protection candidate limit exceeded";
      goto done;
    }
    sqlite3_reset(unknown);
    if (sqlite3_bind_text(unknown, 1, task.endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(unknown, 2, task.tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(unknown, 3, task.pid) != SQLITE_OK) goto done;
    step = sqlite3_step(unknown);
    if (step != SQLITE_DONE) {
      if (step == SQLITE_ROW) failure = "retention PMFE protection candidate generation unavailable";
      goto done;
    }
    sqlite3_reset(generation);
    if (sqlite3_bind_text(generation, 1, task.endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(generation, 2, task.tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int64(generation, 3, task.pid) != SQLITE_OK ||
        sqlite3_bind_text(generation, 4, start, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_text(generation, 5, creation, -1, SQLITE_TRANSIENT) != SQLITE_OK) goto done;
    while ((step = sqlite3_step(generation)) == SQLITE_ROW) {
      if (!sqlite_maintenance_charge(slice,1,160u)) { rc=1; goto done; }
      if (++generation_rows > PROTECTED_LIMIT) {
        failure = "retention PMFE protection generation scan limit exceeded";
        goto done;
      }
      const char *candidate = (const char *)sqlite3_column_text(generation, 0);
      if (!candidate || !candidate[0] || strlen(candidate) >= sizeof(canonical) ||
          sqlite3_column_bytes(generation, 0) != (int)strlen(candidate)) {
        failure = "retention PMFE protection candidate identity invalid";
        goto done;
      }
      sqlite3_reset(insert);
      if (sqlite3_bind_text(insert, 1, candidate, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
          sqlite3_step(insert) != SQLITE_DONE) goto done;
      protected_count += (unsigned)sqlite3_changes(s_db);
      if (protected_count > PROTECTED_LIMIT) {
        failure = "retention PMFE protection candidate limit exceeded";
        goto done;
      }
    }
    if (step != SQLITE_DONE) goto done;
    cJSON_Delete(root); root = NULL;
  }
  if (step != SQLITE_DONE) goto done;
  rc = 0;
done:
  sqlite3_finalize(count_stmt); sqlite3_finalize(owners); sqlite3_finalize(insert);
  sqlite3_finalize(generation); sqlite3_finalize(unknown);
  cJSON_Delete(root); free(identity);
  if (rc<0) set_error(failure);
  return rc;
}
static cJSON *pmfe_result_root_locked(const EdrBehaviorRecord *r, char key[80], char state[32]) {
  if (!r || r->type!=EDR_EVENT_PMFE_SCAN_RESULT || !r->process_start_key ||
      !r->process_creation_filetime_100ns || r->event_time_ns<=0) return NULL;
  cJSON *ctx=cJSON_ParseWithOpts(r->detection_context,NULL,1);
  const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  const char *status=pmfe_text(engine,"status"), *verdict=pmfe_text(engine,"verdict");
  int valid=!strcmp(pmfe_text(engine,"schema"),"pmfe_result_v1") &&
      !strcmp(pmfe_text(engine,"detector"),"pmfe") &&
      cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(engine,"followup_only")) &&
      ((!strcmp(status,"completed_clean") && !strcmp(verdict,"clean")) ||
       ((!strcmp(status,"failed") || !strcmp(status,"partial")) && !strcmp(verdict,"inconclusive")) ||
       ((!strcmp(status,"completed_suspicious") || !strcmp(status,"partial")) && !strcmp(verdict,"suspicious")));
  cJSON *root=valid && pmfe_key(pmfe_text(engine,"source_alert_id"),r->endpoint_id,r->tenant_id,key)
      ? pmfe_read_locked(key,state) : NULL;
  cJSON_Delete(ctx); EdrPmfeFollowupTask task;
  if (root && (!pmfe_task_from_root(root,&task) || task.pid!=r->pid ||
      task.process_start_key!=r->process_start_key || task.process_creation_filetime_100ns!=r->process_creation_filetime_100ns ||
      r->event_time_ns<task.source_event_time_ns ||
      (uint64_t)r->event_time_ns>pmfe_u64(root,"expires_ns"))) {
    cJSON_Delete(root); root=NULL; pmfe_error(4u,"pmfe followup scope/generation/time mismatch");
  }
  return root;
}
static int pmfe_association_validate(const char *alert, const char *endpoint, const char *tenant,
    const char *event_id, uint32_t pid, uint64_t start, uint64_t birth, int64_t time_ns,
    const char *status, const char *verdict, const uint8_t *frame, size_t len, void *user) {
  (void)user; char key[80],state[32],hash[65]; int valid=0; cJSON *root=NULL;
  uint8_t *original=NULL; size_t original_len=0;
  if (!pmfe_key(alert,endpoint,tenant,key) || edr_sha256_hex(frame,len,hash)) return 0;
  evidence_cache_lock(); root=pmfe_read_locked(key,state); EdrPmfeFollowupTask task;
  if (root && pmfe_task_from_root(root,&task) && pid==task.pid && start==task.process_start_key &&
      birth==task.process_creation_filetime_100ns && time_ns>0 &&
      (uint64_t)time_ns==pmfe_u64(root,"result_event_time_ns") &&
      !strcmp(event_id,pmfe_text(root,"result_event_id")) &&
      !strcmp(status,pmfe_text(root,"result_status")) && !strcmp(verdict,pmfe_text(root,"result_verdict")) &&
      !strcmp(hash,pmfe_text(root,"result_sha256")) &&
      (!strcmp(state,"result_bound") || !strcmp(state,"result_acked") || !strcmp(state,"completed"))) {
    original=pmfe_unhex(pmfe_text(root,"original_wire_hex"),&original_len);
    valid=original!=NULL;
  }
  cJSON_Delete(root); evidence_cache_unlock();
  /* Never recurse into egress while holding the evidence owner mutex. The
   * original is a positive shellcode detector frame, not another follow-up. */
  if (valid) valid=edr_egress_frame_validate(original,original_len,NULL,0u);
  free(original); return valid;
}
static int pmfe_frame_matches(const EdrBehaviorRecord *r,const char *alert,const uint8_t *frame,size_t len,int original) {
  edr_v1_BehaviorEvent *event=calloc(1,sizeof(*event)); if (!event) return 0;
  pb_istream_t stream=pb_istream_from_buffer(frame,len);
  int valid=pb_decode(&stream,edr_v1_BehaviorEvent_fields,event) &&
      event->type==(int32_t)r->type && event->pid==r->pid &&
      event->process_start_key==r->process_start_key &&
      event->process_creation_filetime_100ns==r->process_creation_filetime_100ns &&
      event->event_time_ns==r->event_time_ns && !strcmp(event->event_id,r->event_id) &&
      !strcmp(event->endpoint_id,r->endpoint_id) && !strcmp(event->tenant_id,r->tenant_id);
  cJSON *ctx=valid ? cJSON_ParseWithOpts(event->ave_result_json,NULL,1) : NULL;
  const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  valid=valid && alert && !strcmp(pmfe_text(engine,original ? "alert_id" : "source_alert_id"),alert);
  if (!original && valid) {
    cJSON *record_context=cJSON_ParseWithOpts(r->detection_context,NULL,1);
    const cJSON *record_engine=cJSON_GetObjectItemCaseSensitive(record_context,"engine_evidence");
    valid=!strcmp(pmfe_text(engine,"schema"),"pmfe_result_v1") &&
        !strcmp(pmfe_text(engine,"detector"),"pmfe") &&
        cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(engine,"followup_only")) &&
        !strcmp(pmfe_text(engine,"status"),pmfe_text(record_engine,"status")) &&
        !strcmp(pmfe_text(engine,"verdict"),pmfe_text(record_engine,"verdict"));
    cJSON_Delete(record_context);
  }
  cJSON_Delete(ctx); free(event); return valid;
}
#endif

int edr_local_evidence_cache_pmfe_prepare(const EdrBehaviorRecord *r,
    const char *alert, const uint8_t *frame, size_t len, uint32_t band, uint64_t hint,
    EdrPmfeFollowupTask *out) {
  if (!r || !out || r->type!=EDR_EVENT_PROTOCOL_SHELLCODE || !r->event_id[0] ||
      !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns ||
      r->event_time_ns<=0 || band>2u || !frame || !len || len>EDR_EGRESS_FRAME_MAX ||
      !edr_egress_frame_validate(frame,len,NULL,0u)) return -1;
  int rc=-1; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char key[80],state[32],hash[65]; cJSON *root=NULL; char *hex=NULL;
  cJSON *ctx=cJSON_ParseWithOpts(r->detection_context,NULL,1);
  const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  if (!s_db || !pmfe_frame_matches(r,alert,frame,len,1) || strcmp(pmfe_text(engine,"alert_id"),alert ? alert : "") ||
      !pmfe_key(alert,r->endpoint_id,r->tenant_id,key) || edr_sha256_hex(frame,len,hash)) goto prepare_done;
  root=pmfe_read_locked(key,state);
  if (root) {
    EdrPmfeFollowupTask existing;
    if (pmfe_task_from_root(root,&existing) && existing.pid==r->pid &&
        existing.process_start_key==r->process_start_key && existing.process_creation_filetime_100ns==r->process_creation_filetime_100ns &&
        !strcmp(hash,pmfe_text(root,"original_sha256")) &&
        (!strcmp(state,"scheduled") || !strcmp(state,"running") || !strcmp(state,"result_bound") ||
         !strcmp(state,"result_acked") || !strcmp(state,"completed"))) {
      *out=existing; rc=(!strcmp(state,"scheduled") || !strcmp(state,"running")) ? 0 : 1;
    }
    else { (void)pmfe_write_locked(key,root,"conflict"); pmfe_error(6u,"pmfe original association conflict"); }
    goto prepare_done;
  }
  sqlite3_stmt *st=NULL; unsigned count=PMFE_ASSOC_CAP;
  /* A corrupt or wrong-type row is still existing evidence. Never replace its
   * immutable bytes by treating a failed verification as a cache miss. */
  if (sqlite3_prepare_v2(s_db,"SELECT 1 FROM artifacts WHERE artifact_id=?",-1,&st,NULL)!=SQLITE_OK) {
    pmfe_error(1u,"pmfe association existence query failed"); goto prepare_done;
  }
  bind_text(st,1,key); int exists=sqlite3_step(st);
  sqlite3_finalize(st); st=NULL;
  if (exists!=SQLITE_DONE) {
    pmfe_error(exists==SQLITE_ROW ? 2u : 1u,
        exists==SQLITE_ROW ? "pmfe existing association is corrupt or has wrong owner" : "pmfe association existence read failed");
    goto prepare_done;
  }
  if (sqlite3_prepare_v2(s_db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' AND COALESCE(upload_status,'') NOT IN ('completed','expired','conflict')",-1,&st,NULL)==SQLITE_OK && sqlite3_step(st)==SQLITE_ROW)
    count=(unsigned)sqlite3_column_int(st,0);
  sqlite3_finalize(st);
  if (count>=PMFE_ASSOC_CAP || !sqlite_size_budget_allow()) { pmfe_error(3u,"pmfe association capacity exhausted"); goto prepare_done; }
  root=cJSON_CreateObject(); hex=pmfe_hex(frame,len); uint64_t now=(uint64_t)now_unix_ns();
  if (!root || !hex || !manifest_add_text(root,"schema",PMFE_ASSOC_TYPE) ||
      !manifest_add_text(root,"source_alert_id",alert) || !manifest_add_text(root,"original_event_id",r->event_id) ||
      !manifest_add_text(root,"endpoint_id",r->endpoint_id) || !manifest_add_text(root,"tenant_id",r->tenant_id) ||
      !manifest_add_text(root,"original_sha256",hash) || !manifest_add_text(root,"original_wire_hex",hex) ||
      !cJSON_AddNumberToObject(root,"pid",r->pid) || !cJSON_AddNumberToObject(root,"band",band) ||
      !pmfe_put_u64(root,"process_start_key",r->process_start_key) ||
      !pmfe_put_u64(root,"process_creation_filetime_100ns",r->process_creation_filetime_100ns) ||
      !pmfe_put_u64(root,"source_event_time_ns",(uint64_t)r->event_time_ns) ||
      !pmfe_put_u64(root,"vad_hint_va",hint) || !pmfe_put_u64(root,"created_ns",now) ||
      !pmfe_put_u64(root,"expires_ns",now+PMFE_ASSOC_TTL_NS) || !pmfe_put_u64(root,"attempts",0u) ||
      !pmfe_put_u64(root,"retry_after_ns",0u)) goto prepare_done;
  if (pmfe_write_locked(key,root,"scheduled")==0 && pmfe_task_from_root(root,out)) rc=0;
prepare_done:
  cJSON_Delete(root); cJSON_Delete(ctx); free(hex);
#else
  (void)alert; (void)hint;
#endif
  evidence_cache_unlock(); return rc;
}

int edr_local_evidence_cache_pmfe_apply_scope(EdrBehaviorRecord *r) {
  if (!r || r->type!=EDR_EVENT_PMFE_SCAN_RESULT) return 0;
  int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  /* association_id is only a lookup hint from the worker's typed task. It
   * supplies no egress authority; final-wire binding remains mandatory. */
  const char *p=strstr(r->script_snippet,"pmfe_association_id=");
  char key[80],state[32]; size_t n=0;
  if (p) {
    p+=strlen("pmfe_association_id=");
    while (p[n] && p[n]!=' ' && p[n]!='\n' && n+1u<sizeof(key)) { key[n]=p[n]; ++n; }
    key[n]=0;
    cJSON *root=pmfe_read_locked(key,state); EdrPmfeFollowupTask task;
    if (root && pmfe_task_from_root(root,&task) && !strcmp(task.association_id,key) &&
        task.pid==r->pid && task.process_start_key==r->process_start_key &&
        task.process_creation_filetime_100ns==r->process_creation_filetime_100ns) {
      copy_s(r->endpoint_id,sizeof(r->endpoint_id),task.endpoint_id);
      copy_s(r->tenant_id,sizeof(r->tenant_id),task.tenant_id); rc=1;
    }
    cJSON_Delete(root);
  }
#endif
  evidence_cache_unlock(); return rc;
}

int edr_local_evidence_cache_pmfe_result_pending(const EdrBehaviorRecord *r) {
  if (!r || r->type != EDR_EVENT_PMFE_SCAN_RESULT) return 0;
  int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char key[80],state[32]; cJSON *root=pmfe_result_root_locked(r,key,state);
  rc=root && (!strcmp(state,"scheduled") || !strcmp(state,"running") || !strcmp(state,"result_bound"));
  cJSON_Delete(root);
#else
  (void)r;
#endif
  evidence_cache_unlock(); return rc;
}

int edr_local_evidence_cache_pmfe_bind_result(const EdrBehaviorRecord *r, const uint8_t *frame, size_t len) {
  if (!frame || !len || len>EDR_EGRESS_FRAME_MAX) return -1;
  int rc=-1; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char key[80],state[32],hash[65]; cJSON *root=pmfe_result_root_locked(r,key,state); char *hex=NULL;
  if (root && pmfe_frame_matches(r,pmfe_text(root,"source_alert_id"),frame,len,0) && !edr_sha256_hex(frame,len,hash)) {
    if (!strcmp(state,"result_bound") || !strcmp(state,"result_acked") || !strcmp(state,"completed")) {
      rc=!strcmp(hash,pmfe_text(root,"result_sha256")) ? 0 : -1;
      if (rc) pmfe_error(6u,"pmfe conflicting result rejected; original immutable result retained");
    } else if ((!strcmp(state,"scheduled") || !strcmp(state,"running")) &&
               (uint64_t)now_unix_ns()<=pmfe_u64(root,"expires_ns") && sqlite_size_budget_allow()) {
      cJSON *ctx=cJSON_Parse(r->detection_context);
      const cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence"); hex=pmfe_hex(frame,len);
      if (hex && manifest_add_text(root,"result_event_id",r->event_id) &&
          manifest_add_text(root,"result_sha256",hash) && manifest_add_text(root,"result_wire_hex",hex) &&
          manifest_add_text(root,"result_status",pmfe_text(engine,"status")) &&
          manifest_add_text(root,"result_verdict",pmfe_text(engine,"verdict")) &&
          pmfe_put_u64(root,"result_event_time_ns",(uint64_t)r->event_time_ns) &&
          pmfe_put_u64(root,"retry_after_ns",0u)) rc=pmfe_write_locked(key,root,"result_bound");
      cJSON_Delete(ctx);
    }
  }
  free(hex); cJSON_Delete(root);
#else
  (void)r;
#endif
  evidence_cache_unlock(); return rc;
}

#if defined(EDR_HAVE_SQLITE) && defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING)
static void pmfe_capture_query_cost_locked(sqlite3_stmt *statement, unsigned index) {
  if (!statement) return;
  EdrEvidenceCacheQueryCost *cost = &s_test_pmfe_query_cost[index];
  cost->queries++;
  cost->vm_steps += (uint64_t)sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_VM_STEP, 0);
  cost->fullscan_steps += (uint64_t)sqlite3_stmt_status(statement, SQLITE_STMTSTATUS_FULLSCAN_STEP, 0);
}
#endif

int edr_local_evidence_cache_pmfe_take_task(EdrPmfeFollowupTask *out) {
  if (!out) return 0; int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  sqlite3_stmt *st=NULL; char key[80]="";
  if (s_db && sqlite3_prepare_v2(s_db,"SELECT artifact_id FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' AND upload_status IN ('scheduled','running') ORDER BY created_ns LIMIT 64",-1,&st,NULL)==SQLITE_OK) {
    while (sqlite3_step(st)==SQLITE_ROW) {
      char state[32]; copy_s(key,sizeof(key),(const char *)sqlite3_column_text(st,0));
      cJSON *root=pmfe_read_locked(key,state); uint64_t now=(uint64_t)now_unix_ns();
      if (root && (now>pmfe_u64(root,"expires_ns") ||
          (pmfe_u64(root,"attempts")>=3u && (!strcmp(state,"scheduled") || now>=pmfe_u64(root,"retry_after_ns"))))) {
        if (pmfe_write_locked(key,root,"expired")==0) pmfe_error(5u,"pmfe followup scan expired or retry budget exhausted");
      } else if (root && pmfe_u64(root,"attempts")<3u && (!strcmp(state,"scheduled") || now>=pmfe_u64(root,"retry_after_ns")) && pmfe_task_from_root(root,out) &&
          pmfe_put_u64(root,"attempts",pmfe_u64(root,"attempts")+1u) &&
          pmfe_put_u64(root,"retry_after_ns",now+PMFE_ASSOC_LEASE_NS) && pmfe_write_locked(key,root,"running")==0) rc=1;
      cJSON_Delete(root); if (rc) break;
    }
  }
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  pmfe_capture_query_cost_locked(st, 0u);
#endif
  sqlite3_finalize(st);
#endif
  evidence_cache_unlock(); return rc;
}

int edr_local_evidence_cache_pmfe_replay_result(uint8_t **frame,size_t *length) {
  if (!frame || !length) return 0; *frame=NULL; *length=0; int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  sqlite3_stmt *st=NULL;
  if (s_db && sqlite3_prepare_v2(s_db,"SELECT artifact_id FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' AND upload_status IN ('result_bound','result_acked') ORDER BY created_ns LIMIT 64",-1,&st,NULL)==SQLITE_OK) {
    while (sqlite3_step(st)==SQLITE_ROW) {
      char key[80],state[32],hash[65]; copy_s(key,sizeof(key),(const char *)sqlite3_column_text(st,0));
      cJSON *root=pmfe_read_locked(key,state); uint64_t now=(uint64_t)now_unix_ns();
      if (root && now>=pmfe_u64(root,"retry_after_ns")) {
        *frame=pmfe_unhex(pmfe_text(root,"result_wire_hex"),length);
        if (*frame && !edr_sha256_hex(*frame,*length,hash) && !strcmp(hash,pmfe_text(root,"result_sha256")) &&
            pmfe_put_u64(root,"retry_after_ns",now+30000000000ULL) && pmfe_write_locked(key,root,state)==0) rc=!strcmp(state,"result_acked") ? 2 : 1;
        if (!rc) { free(*frame); *frame=NULL; *length=0; }
      }
      cJSON_Delete(root); if (rc) break;
    }
  }
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  pmfe_capture_query_cost_locked(st, 1u);
#endif
  sqlite3_finalize(st);
#endif
  evidence_cache_unlock(); return rc;
}

void edr_local_evidence_cache_pmfe_note_submit_failure(const EdrPmfeFollowupTask *task) {
  if (!task) return;
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char state[32]; cJSON *root=pmfe_read_locked(task->association_id,state);
  EdrPmfeFollowupTask retained;
  if (root && !strcmp(state,"running") && pmfe_task_from_root(root,&retained) &&
      retained.pid==task->pid && retained.process_start_key==task->process_start_key &&
      retained.process_creation_filetime_100ns==task->process_creation_filetime_100ns)
    pmfe_error(7u,"pmfe worker admission unavailable; bounded scan lease retained");
  cJSON_Delete(root);
#endif
  evidence_cache_unlock();
}

int edr_local_evidence_cache_pmfe_ack_frame(const uint8_t *frame,size_t len) {
  if (!frame || !len || len>EDR_EGRESS_FRAME_MAX) return -1;
  int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char hash[65]; sqlite3_stmt *st=NULL;
  if (edr_sha256_hex(frame,len,hash)) rc=-1;
  else if (s_db && sqlite3_prepare_v2(s_db,"SELECT artifact_id FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' AND upload_status IN ('result_bound','result_acked','completed')",-1,&st,NULL)==SQLITE_OK) {
    while (sqlite3_step(st)==SQLITE_ROW) {
      char key[80],state[32]; copy_s(key,sizeof(key),(const char *)sqlite3_column_text(st,0));
      cJSON *root=pmfe_read_locked(key,state);
      if (root && !strcmp(hash,pmfe_text(root,"result_sha256"))) {
        rc=(!strcmp(state,"result_acked") || !strcmp(state,"completed")) ? 1 :
            (pmfe_write_locked(key,root,"result_acked")==0 ? 1 : -1);
        cJSON_Delete(root); break;
      }
      cJSON_Delete(root);
    }
  } else if (s_db) rc=-1;
  sqlite3_finalize(st);
#endif
  evidence_cache_unlock(); return rc;
}

int edr_local_evidence_cache_pmfe_queue_removed(const uint8_t *frame,size_t len) {
  int rc=0; evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  char hash[65]; sqlite3_stmt *st=NULL;
  if (!frame || !len || len>EDR_EGRESS_FRAME_MAX || edr_sha256_hex(frame,len,hash)) rc=-1;
  else if (s_db && sqlite3_prepare_v2(s_db,"SELECT artifact_id FROM artifacts WHERE artifact_type='" PMFE_ASSOC_TYPE "' AND upload_status IN ('result_bound','result_acked','completed')",-1,&st,NULL)==SQLITE_OK) {
    while (sqlite3_step(st)==SQLITE_ROW) {
      char key[80],state[32]; copy_s(key,sizeof(key),(const char *)sqlite3_column_text(st,0));
      cJSON *root=pmfe_read_locked(key,state);
      if (root && !strcmp(hash,pmfe_text(root,"result_sha256"))) {
        rc=!strcmp(state,"completed") ? 1 : !strcmp(state,"result_acked")
            ? (pmfe_write_locked(key,root,"completed")==0 ? 1 : -1) : -1;
        cJSON_Delete(root); break;
      }
      cJSON_Delete(root);
    }
  } else if (s_db) rc=-1;
  sqlite3_finalize(st);
#else
  (void)frame; (void)len;
#endif
  evidence_cache_unlock(); return rc;
}

#if defined(EDR_HAVE_SQLITE)
static int pmfe_receipt_handler(const char *alert,const char *endpoint,const char *tenant,
    const char *event_id,uint32_t pid,uint64_t start,uint64_t birth,int64_t event_ns,
    const char *status,const char *verdict,const uint8_t *frame,size_t len,void *user) {
  (void)alert; (void)endpoint; (void)tenant; (void)event_id; (void)pid; (void)start;
  (void)birth; (void)event_ns; (void)status; (void)verdict; (void)user;
  return edr_local_evidence_cache_pmfe_ack_frame(frame,len);
}
static int pmfe_queue_removed_handler(const char *alert,const char *endpoint,const char *tenant,
    const char *event_id,uint32_t pid,uint64_t start,uint64_t birth,int64_t event_ns,
    const char *status,const char *verdict,const uint8_t *frame,size_t len,void *user) {
  (void)alert; (void)endpoint; (void)tenant; (void)event_id; (void)pid; (void)start;
  (void)birth; (void)event_ns; (void)status; (void)verdict; (void)user;
  return edr_local_evidence_cache_pmfe_queue_removed(frame,len);
}
#endif

char *edr_local_evidence_cache_read_command_fact(const EdrBehaviorRecord *r) {
  char *result = NULL;
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  result = read_command_fact_locked(r);
#else
  (void)r;
#endif
  evidence_cache_unlock();
  return result;
}

void edr_local_evidence_cache_resolve_commands(const EdrBehaviorRecord *r,
                                               char **subject, char **parent) {
  if (!subject || !parent) return;
  *subject = NULL; *parent = NULL;
  if (!r || !memchr(r->cmdline, 0, sizeof(r->cmdline)) ||
      !memchr(r->parent_cmdline, 0, sizeof(r->parent_cmdline))) return;
  if ((!r->cmdline[0] || edr_behavior_source_field_truncated(r, "source.cmdline") ||
       edr_behavior_source_field_truncated(r, "source.cmdline_quality_unknown")) &&
      strcmp(r->command_line_origin, "live_command_fact_store_failed") != 0)
    *subject = edr_local_evidence_cache_read_command_fact(r);
  if ((!r->parent_cmdline[0] || edr_behavior_source_field_truncated(r, "source.parent_cmdline")) &&
      !edr_behavior_source_field_truncated(r, "source.parent_command_fact") &&
      record_parent_context_proven(r)) {
    EdrBehaviorRecord *identity = (EdrBehaviorRecord *)calloc(1u, sizeof(*identity));
    if (identity) {
      copy_s(identity->tenant_id, sizeof(identity->tenant_id), r->tenant_id);
      copy_s(identity->endpoint_id, sizeof(identity->endpoint_id), r->endpoint_id);
      identity->pid = r->ppid;
      identity->process_start_key = r->parent_process_start_key;
      identity->process_creation_filetime_100ns = r->parent_process_creation_filetime_100ns;
      *parent = edr_local_evidence_cache_read_command_fact(identity);
      free(identity);
    }
  }
  /* An explicit source value may conflict; a reference is not permission to
   * overwrite it with another observation, even within the same lifetime. */
  if (*subject && r->cmdline[0] && strncmp(*subject, r->cmdline, strlen(r->cmdline)) != 0) {
    free(*subject); *subject = NULL;
  }
  if (*parent && r->parent_cmdline[0] && strncmp(*parent, r->parent_cmdline, strlen(r->parent_cmdline)) != 0) {
    free(*parent); *parent = NULL;
  }
}

#if defined(EDR_HAVE_SQLITE) && (defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT) || defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT))
#ifdef EDR_REGISTRY_CONTENT_HOST_TEST_ONLY
static uint64_t s_test_pilot_available_bytes = UINT64_MAX;
void edr_local_evidence_cache_test_set_pilot_available_bytes(uint64_t bytes) {
  s_test_pilot_available_bytes = bytes;
}
#endif

static int optional_pilot_physical_admit(const char *path, uint64_t growth) {
#ifdef EDR_REGISTRY_CONTENT_HOST_TEST_ONLY
  if (s_test_pilot_available_bytes != UINT64_MAX)
    return edr_storage_physical_evaluate(s_test_pilot_available_bytes, growth, 0, 0, NULL);
#endif
  return edr_storage_physical_admit(path, growth, 0, NULL);
}
#endif

#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
#include "file_write_history_pilot.inc"
#endif
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
#include "registry_content_pilot.inc"
#endif

#if defined(EDR_HAVE_SQLITE)
static int s_coverage_table_checked;
static int s_coverage_table_ready;
static char s_coverage_boot_id[64];
static void ordinary_history_close_locked(void);
static void ordinary_history_probe_locked(void);
static int ordinary_history_new_dual_pair(void);
static int ordinary_history_commit_tx_locked(void);
static int ordinary_history_enabled(void);
static int ordinary_history_scope_supported(const EdrBehaviorRecord *r);
static void ordinary_history_record_locked(const EdrBehaviorRecord *r, int64_t ts,
                                           uint64_t resolved_file_key, int protected_event);
static void evidence_crypto_anchor_close_locked(void);
#endif

#if defined(__linux__) && defined(EDR_HAVE_SQLITE)
#include "local_resolver_log.h"
static LocalResolverScope s_resolver;

void edr_local_evidence_bind_resolver(const char *tenant, const char *endpoint) {
  const char *path = getenv("EDR_RTR_DNSMASQ_LOG");
  evidence_cache_lock();
  memset(&s_resolver, 0, sizeof(s_resolver));
  int policy = resolver_log_policy(path);
  if (!policy) { evidence_cache_unlock(); return; }
  if (policy < 0 || !tenant || !*tenant || !endpoint || !*endpoint ||
      !strcasecmp(tenant, "auto") || !strcasecmp(endpoint, "auto") ||
      strlen(tenant) >= sizeof(s_resolver.tenant) || strlen(endpoint) >= sizeof(s_resolver.endpoint)) {
    evidence_cache_unlock();
    fprintf(stderr, "[rtr] local resolver scope or log location invalid\n");
    return;
  }
  struct stat info;
  int fd = resolver_log_open(&info);
  /* Absence at startup is ordinary on hosts without dnsmasq. Do not
   * advertise a partial scan or start reading a later unrelated file. */
  if (fd < 0 && !path) { evidence_cache_unlock(); return; }
  s_resolver.enabled = 1;
  copy_s(s_resolver.tenant, sizeof(s_resolver.tenant), tenant);
  copy_s(s_resolver.endpoint, sizeof(s_resolver.endpoint), endpoint);
  if (fd >= 0) {
    resolver_start_at_end(&s_resolver, &info);
    close(fd);
  } else if (path) {
    fprintf(stderr, "[rtr] dedicated resolver log not available or untrusted\n");
  }
  evidence_cache_unlock();
}
#endif

static int evidence_cache_close_locked(void) {
#if defined(__linux__) && defined(EDR_HAVE_SQLITE)
  memset(&s_resolver, 0, sizeof(s_resolver));
#endif
  optional_pre_clear();
  process_flood_reset_locked();
  edr_hh_reset(&s_heavy_hitters, edr_monotonic_ns() / 1000000u);
  edr_ar_reset(&s_adaptive_retention, &s_ar_cfg, s_status.retention_hours, s_status.selected_retention_hours);
#ifdef EDR_PENDING_OWNER
  s_pending_owner_count = 0;
#endif
#if defined(EDR_HAVE_SQLITE)
  p0_script_delay_clear_locked();
  p0_script_flood_reset_locked();
  int rolled_back_on_close = 0;
  char rollback_cause[sizeof(s_status.last_error)] = "";
  if (s_context_rollback.db && !s_context_rollback.closing)
    copy_s(rollback_cause, sizeof(rollback_cause), s_status.last_error);
  if (s_context_rollback.db &&
      (s_context_rollback.closing || sqlite_recover_context_rollback() != 0)) {
    sqlite3 *db = s_context_rollback.db;
    s_context_rollback.closing = 1;
    /* Release all statements owned by this cache before attempting close.
     * A BUSY result leaves the handle valid until the statement is released. */
    cache_stmts_finalize_all();
    edr_context_store_close(&s_context_store);
    rolled_back_on_close = !sqlite3_get_autocommit(db);
    int close_rc = sqlite3_close(db);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    s_test_last_close_sqlite_rc = close_rc;
#endif
    if (close_rc != SQLITE_OK) {
      sqlite_maintenance_park(MAINTENANCE_BACKOFF);
      return -1;
    }
    sqlite_context_rollback_settled();
  }
#if defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  file_write_history_pilot_close();
#endif
#if defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
  registry_content_pilot_close();
#endif
  ordinary_history_close_locked();
  {
    const char *clog = getenv("EDR_EVIDENCE_CLOSE_LOG");
    if (clog && strcmp(clog, "1") == 0) {
      const EvidenceCacheLockTiming *lt = &s_evidence_cache_lock_timing;
      uint64_t wp95 = evidence_cache_histogram_percentile(lt->wait_histogram, lt->samples, 95u);
      uint64_t hp95 = evidence_cache_histogram_percentile(lt->hold_histogram, lt->samples, 95u);
      uint64_t hp99 = evidence_cache_histogram_percentile(lt->hold_histogram, lt->samples, 99u);
      fprintf(stderr,
              "[evidence_cache] close_observability samples=%llu wait_p95_ns=%llu wait_max_ns=%llu "
              "hold_p95_ns=%llu hold_p99_ns=%llu hold_max_ns=%llu\n",
              (unsigned long long)lt->samples, (unsigned long long)wp95,
              (unsigned long long)lt->wait_max_ns, (unsigned long long)hp95,
              (unsigned long long)hp99, (unsigned long long)lt->hold_max_ns);
    }
  }
  evidence_crypto_anchor_close_locked();
  s_coverage_agent_epoch = 0u;
  s_coverage_table_checked = 0;
  s_coverage_table_ready = 0;
  s_coverage_boot_id[0] = '\0';
  /* Completed slices are SQLite commits; remaining free pages are discovered
   * by normal startup maintenance, with no durable scheduler state to replay. */
  s_maintenance_reclaim_pages = 0u;
  s_maintenance_pressure_pending=0;
  s_retirement_drain_pending=0;
  s_retirement_drain_cursor_valid=0;
  s_retirement_drain_defer_priority=0;
  s_retirement_drain_cursor=0;
  s_maintenance_work_state=MAINTENANCE_IDLE;
  s_maintenance_pressure_turns=0u;
  s_maintenance_stage=0;
  s_maintenance_pressure_tail=0;
  s_maintenance_file_pending=0;
  memset(s_retirement_cursor, 0, sizeof(s_retirement_cursor));
  s_retirement_pressure_proof_revisits=0u;
  memset(&s_command_retirement_cursor, 0, sizeof(s_command_retirement_cursor));
  if (s_db || rolled_back_on_close) {
    if (rolled_back_on_close || sqlite_flush_metrics(1) != 0) {
      uint64_t lost = 0u;
      for (size_t i = 0; i < EDR_EVIDENCE_METRIC_SLOTS; ++i) {
        MetricSlot *m = &s_metrics[i];
        for (size_t j = 0; j < METRIC_COUNT; ++j) {
          /* Type/reason and capacity/subcause label the same observation.
           * Preserve the existing operation-count loss unit. */
          if ((j >= METRIC_ORDINARY_BASE && j < METRIC_CANDIDATE_BASE) ||
              j >= METRIC_CANDIDATE_CAPACITY_BASE) continue;
          evidence_cache_add_saturating(&lost, metric_slot_value(m, j) - m->committed[j]);
        }
      }
      evidence_cache_add_saturating(&s_status.metric_unrecorded, lost);
      /* A closed volatile metrics ring cannot retry after reopen. Keep this
       * terminal loss visible even when startup resets the health counters. */
      if (lost) fprintf(stderr, "[evidence-cache] closing with %llu uncommitted diagnostic counts: %s\n",
                        (unsigned long long)lost, s_status.last_error);
    }
  }
  if (s_db) {
    (void)sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_TRUNCATE);
    cache_stmts_finalize_all();
    edr_context_store_close(&s_context_store);
    int close_rc = sqlite3_close(s_db);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    s_test_last_close_sqlite_rc = close_rc;
#endif
    if (close_rc != SQLITE_OK) {
      set_error(rollback_cause[0] ? rollback_cause : "evidence cache close deferred: connection still in use");
      s_context_rollback.db = s_db;
      s_context_rollback.closing = 1;
      s_db = NULL;
      s_status.db_open = 0;
      sqlite_maintenance_park(MAINTENANCE_BACKOFF);
      return -1;
    }
    s_db = NULL;
  }
  recent_commit_clear_all();
  post_file_dedup_clear_all();
  post_net_dedup_clear_all();
#ifdef EDR_HAVE_ZSTD
  owner_zstd_free_ctxs_locked();
#endif
#endif
  memset(s_file_write_fold, 0, sizeof(s_file_write_fold));
  s_file_write_fold_next = 0u;
  memset(s_script_fold, 0, sizeof(s_script_fold));
  s_script_fold_next = 0u;
  self_storage_dir_clear();
  s_status.db_open = 0;
  return 0;
}

#if defined(EDR_HAVE_SQLITE)
static int sqlite_auto_vacuum_mode(void) {
  sqlite3_stmt *st = NULL;
  int mode = -1;
  if (sqlite3_prepare_v2(s_db, "PRAGMA auto_vacuum;", -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW) mode = sqlite3_column_int(st, 0);
  sqlite3_finalize(st);
  return mode;
}

/* Existing caches need one SQLite-atomic rebuild to add the pointer map.
 * Do this before exposing the cache to collectors. A failed migration leaves
 * opening failed and can be retried; never accept a silent no-op pragma. */
static int sqlite_ensure_incremental_vacuum(void) {
  int mode = sqlite_auto_vacuum_mode();
  if (mode == 2) return 0;
  if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return -1;
  if (mode < 0 || exec_sql("PRAGMA auto_vacuum=INCREMENTAL;") != 0) {
    set_error("evidence cache incremental vacuum setup failed");
    return -1;
  }
  if (sqlite_auto_vacuum_mode() != 2) {
    if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return -1;
    if (exec_sql("VACUUM;") != 0) {
      set_error("evidence cache incremental vacuum migration failed");
      return -1;
    }
  }
  if (sqlite_auto_vacuum_mode() != 2) {
    set_error("evidence cache incremental vacuum unavailable");
    return -1;
  }
  if (sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_TRUNCATE) != 0) return -1;
  return 0;
}

static int sqlite_compact_namespace_empty(void) {
  sqlite3_stmt *st = NULL;
  int empty = -1;
  if (sqlite3_prepare_v2(s_db,
      "SELECT COUNT(*) FROM sqlite_master WHERE name COLLATE NOCASE IN ("
      "'context_fact_keys','context_candidates','compact_context_refs','compact_context_owner_ranges',"
      "'idx_compact_context_candidate_time','idx_compact_context_fact','idx_compact_context_time',"
      "'idx_owner_ranges_owner','idx_owner_ranges_fact','idx_owner_ranges_time',"
      "'context_compact_ref_retention_delete','context_owner_range_retention_delete',"
      "'context_owner_range_retention_update','context_fact_key_retention_delete',"
      "'context_candidate_key_retention_delete','context_candidate_key_range_update');",
      -1, &st, NULL) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW &&
      sqlite3_column_type(st, 0) == SQLITE_INTEGER) {
    empty = sqlite3_column_int64(st, 0) == 0;
    if (sqlite3_step(st) != SQLITE_DONE) empty = -1;
  }
  sqlite3_finalize(st);
  return empty;
}

static int sqlite_legacy_context_refs_empty(void) {
  sqlite3_stmt *st = NULL;
  int empty = -1;
  if (sqlite3_prepare_v2(s_db, "SELECT 1 FROM candidate_context_refs LIMIT 1;", -1, &st, NULL) == SQLITE_OK) {
    int rc = sqlite3_step(st);
    if (rc == SQLITE_DONE) empty = 1;
    else if (rc == SQLITE_ROW) empty = 0;
  }
  if (sqlite3_finalize(st) != SQLITE_OK) empty = -1;
  return empty;
}

/* A typed FULL can defer only after the original transaction is gone and
 * actual header, namespace and bounded legacy reads prove the old path. */
static int sqlite_compact_capacity_rollback_valid(void) {
  EdrContextStore legacy;
  static const char *const queries[] = {
    "SELECT fact_id FROM context_facts LIMIT 1;",
    "SELECT artifact_id,candidate_id,fact_id FROM candidate_context_refs LIMIT 1;",
    "SELECT artifact_id,candidate_id,fact_id FROM context_reference_projection LIMIT 1;",
    "SELECT artifact_id,candidate_id FROM materialized_artifacts LIMIT 1;"
  };
  if (!sqlite3_get_autocommit(s_db) ||
      edr_context_store_check_format(&legacy, s_db) != 0 || legacy.format != 0 ||
      sqlite_compact_namespace_empty() != 1) return 0;
  for (unsigned i = 0u; i < sizeof(queries) / sizeof(queries[0]); ++i) {
    sqlite3_stmt *st = NULL;
    int rc = sqlite3_prepare_v2(s_db, queries[i], -1, &st, NULL);
    if (rc == SQLITE_OK) rc = sqlite3_step(st);
    const int read_ok = rc == SQLITE_ROW || rc == SQLITE_DONE;
    const int close_ok = sqlite3_finalize(st) == SQLITE_OK;
    if (!read_ok || !close_ok) return 0;
  }
  return sqlite3_get_autocommit(s_db) != 0;
}

/* Add only the mixed-layout schema. Historical rows are not migrated here;
 * normal writers keep existing legacy identities in their original layout. */
static int sqlite_enable_compact_context_writes(int new_dual_pair) {
  sqlite3_stmt *st = NULL;
  uint64_t logical = 0u, page_size = 0u, ceiling = 0u;
  const uint64_t limit = (uint64_t)s_status.max_db_mb * UINT64_C(1048576);
  if (s_context_store.format != 0) return 0;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_legacy_context_writes) return 0;
#endif
  if (!sqlite3_get_autocommit(s_db)) {
    set_error("compact context startup requires a completed owner transaction"); return -1;
  }
  /* Never hide an ambiguous format-0 namespace under capacity deferral. */
  if (sqlite_compact_namespace_empty() != 1) {
    set_error("compact context startup namespace unavailable or inconsistent"); return -1;
  }
  const char *owner_ranges_env = getenv("EDR_EVIDENCE_OWNER_RANGES");
  int want_owner_ranges = 0;
  if (owner_ranges_env && owner_ranges_env[0]) {
    want_owner_ranges = !strcmp(owner_ranges_env, "1");
  } else if (s_storage_opts.evidence_owner_ranges_configured) {
    want_owner_ranges = s_storage_opts.evidence_owner_ranges ? 1 : 0;
  } else {
    want_owner_ranges = new_dual_pair;
  }
  if (want_owner_ranges) {
    int legacy_empty = sqlite_legacy_context_refs_empty();
    if (legacy_empty < 0) {
      set_error("compact context legacy probe failed"); return -1;
    }
    if (!legacy_empty) want_owner_ranges = 0;
  }
  if (!sqlite_database_page_bytes(&logical, &page_size) ||
      sqlite_startup_max_pages(0u, &ceiling) != 0) return -1;
  refresh_db_size_status();
  if (!s_status.physical_accounting_available) return -1;
  if (logical >= limit || logical / page_size >= ceiling ||
      s_status.wal_bytes > limit || s_status.db_bytes > limit - s_status.wal_bytes) {
    s_status.compact_startup_deferred = 1u;
    set_error("compact context startup deferred at existing capacity limit");
    fprintf(stderr, "[evidence-cache] compact startup deferred cause=1 format=0\n");
    return 0;
  }
  const uint64_t refusals = s_status.physical_refusals;
  const uint64_t failures = s_status.physical_guard_failures;
  if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) {
    if (s_status.physical_refusals > refusals && s_status.physical_guard_failures == failures) {
      s_status.compact_startup_deferred = 1u;
      fprintf(stderr, "[evidence-cache] compact startup deferred cause=2 format=0\n");
      return 0;
    }
    return -1;
  }
  int upgrade_rc = want_owner_ranges
      ? edr_context_store_begin_owner_ranges(&s_context_store)
      : edr_context_store_begin_upgrade(&s_context_store);
  if (upgrade_rc != 0) {
    const int original_code = s_context_store.sqlite_error_code;
    if ((original_code & 0xff) == SQLITE_FULL) {
      if (!sqlite_compact_capacity_rollback_valid()) {
        set_error("compact context startup capacity rollback validation failed"); return -1;
      }
      s_status.compact_startup_deferred = 1u;
      s_context_store.format = 0;
      s_status.storage_format = 0u;
      set_error("compact context startup deferred after verified capacity rollback");
      fprintf(stderr, "[evidence-cache] compact startup deferred cause=3 format=0\n");
      return 0;
    }
    set_error(s_context_store.error); return -1;
  }
  int expected_format = want_owner_ranges ? 3 : 1;
  if (!sqlite3_get_autocommit(s_db) ||
      edr_context_store_open(&s_context_store, s_db) != 0 ||
      s_context_store.format != expected_format || !sqlite3_get_autocommit(s_db)) {
    set_error("compact context startup committed format validation failed"); return -1;
  }
  st = NULL;
  const char *trigger_sql = expected_format >= 3
      ? "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN ("
        "'context_compact_ref_retention_delete','context_owner_range_retention_delete',"
        "'context_owner_range_retention_update','context_fact_key_retention_delete',"
        "'context_candidate_key_retention_delete','context_candidate_key_range_update');"
      : "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name IN ("
        "'context_compact_ref_retention_delete','context_fact_key_retention_delete','context_candidate_key_retention_delete');";
  sqlite3_int64 expected_triggers = expected_format >= 3 ? 6 : 3;
  if (sqlite3_prepare_v2(s_db, trigger_sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_ROW ||
      sqlite3_column_int64(st, 0) != expected_triggers ||
      sqlite3_step(st) != SQLITE_DONE) {
    sqlite3_finalize(st);
    set_error("compact context startup retention guards unavailable"); return -1;
  }
  sqlite3_finalize(st);
  s_status.storage_format = (uint32_t)s_context_store.format;
  return 0;
}
#endif

int edr_local_evidence_cache_open(const char *path, uint32_t max_db_mb,
                                  uint32_t retention_hours) {
  return edr_local_evidence_cache_open_with_policy(path, max_db_mb,
                                                   retention_hours, retention_hours);
}

int edr_local_evidence_cache_open_with_policy(const char *path, uint32_t max_db_mb,
                                              uint32_t retention_hours,
                                              uint32_t selected_hours) {
  if (retention_hours > (uint32_t)(INT64_MAX/3600000000000LL) ||
      selected_hours > (uint32_t)(INT64_MAX/3600000000000LL)) return -1;
  evidence_cache_lock();
  if (evidence_cache_close_locked() != 0) {
    evidence_cache_unlock();
    return -1;
  }
  atomic_store_explicit(&s_registry_system_audit, 0, memory_order_relaxed);
  memset(&s_status, 0, sizeof(s_status));
  s_status.accounting_generation = evidence_cache_next_accounting_generation(&s_accounting_generation);
#if defined(EDR_HAVE_SQLITE)
  memset(&s_retention_clock, 0, sizeof(s_retention_clock));
#endif
  memset(s_proc, 0, sizeof(s_proc));
  memset(s_ring, 0, sizeof(s_ring));
  memset(s_ring_file_source, 0, sizeof(s_ring_file_source));
#if defined(EDR_HAVE_SQLITE)
  memset(&s_pre_files, 0, sizeof(s_pre_files));
#endif
  memset(s_context_ring, 0, sizeof(s_context_ring));
  memset(s_context_evictions, 0, sizeof(s_context_evictions));
  memset(s_context_details, 0, sizeof(s_context_details));
  memset(s_context_windows, 0, sizeof(s_context_windows));
#if defined(EDR_HAVE_SQLITE)
  post_file_dedup_clear_all();
  post_net_dedup_clear_all();
#endif
  memset(s_metrics, 0, sizeof(s_metrics));
  s_metric_retry_after_ns = 0u;
  memset(s_candidate_dedupe, 0, sizeof(s_candidate_dedupe));
  memset(s_file_write_fold, 0, sizeof(s_file_write_fold));
  s_file_write_fold_next = 0u;
  memset(s_script_fold, 0, sizeof(s_script_fold));
  s_script_fold_next = 0u;
  memset(s_ordinary_agg, 0, sizeof(s_ordinary_agg));
  edr_hh_reset(&s_heavy_hitters, edr_monotonic_ns() / 1000000u);
  memset(s_dns_resolutions, 0, sizeof(s_dns_resolutions));
  s_dns_resolution_next = 0u;
  s_ring_pos = 0;
  s_context_ring_pos = 0;
  s_context_window_next = 0;
  s_last_maintenance_ns = 0u;
  s_last_capacity_failure_ns = 0u;
  s_write_budget_minute = 0;
  s_write_budget_count = 0u;
  s_write_budget_ordinary_context_count = 0u;
  s_status.max_db_mb = max_db_mb ? max_db_mb : 128u;
  s_status.max_db_mb_defaulted = max_db_mb == 0u ? 1u : 0u;
  s_status.retention_hours = retention_hours ? retention_hours : 24u;
  s_status.selected_retention_hours = selected_hours >= s_status.retention_hours
      ? selected_hours : s_status.retention_hours;
  edr_ar_reset(&s_adaptive_retention, &s_ar_cfg, s_status.retention_hours, s_status.selected_retention_hours);
  copy_s(s_status.path, sizeof(s_status.path), (path && path[0]) ? path : "local_evidence_cache.db");

#if defined(EDR_HAVE_SQLITE)
  char startup_wal[sizeof(s_status.path)+5u];
  snprintf(startup_wal,sizeof(startup_wal),"%s-wal",s_status.path);
  uint64_t startup_bytes=path_size_bytes(s_status.path), startup_wal_bytes=path_size_bytes(startup_wal);
  if (startup_bytes == UINT64_MAX || startup_wal_bytes == UINT64_MAX) {
    set_error("db_wal_size_unavailable");
    ++s_status.physical_guard_failures; s_status.physical_cause_code=2u;
    evidence_cache_unlock(); return -1;
  }
  uint64_t startup_work = startup_wal_bytes>UINT64_MAX-EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
      startup_bytes>UINT64_MAX-startup_wal_bytes-EDR_EVIDENCE_MANIFEST_MAX_BYTES
      ? UINT64_MAX : startup_bytes+startup_wal_bytes+EDR_EVIDENCE_MANIFEST_MAX_BYTES;
  if (!sqlite_physical_write_allow(startup_work)) {
    evidence_cache_unlock(); return -1;
  }
  /* Sample before sqlite3_open can create an empty file. Unknown or
   * previously provisioned state never opts an installation into small pages. */
  const int new_dual_pair = !startup_bytes && !startup_wal_bytes &&
      ordinary_history_new_dual_pair();
  unsigned requested_page_size = new_dual_pair ? 2048u : 4096u;
  if (sqlite3_open(s_status.path, &s_db) != SQLITE_OK || !s_db) {
    char err[160];
    snprintf(err, sizeof(err), "sqlite open failed: %s",
             s_db ? sqlite3_errmsg(s_db) : "no sqlite handle");
    if (s_db) {
      sqlite3_close(s_db);
    }
    s_db = NULL;
    set_error(err);
    evidence_cache_unlock();
    return -1;
  }
  /* Never let last-close perform an unchecked checkpoint. The explicit
   * guarded checkpoint above may defer, leaving committed WAL bytes intact. */
  if (sqlite3_db_config(s_db,SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE,1,NULL)!=SQLITE_OK) {
    set_error("cannot disable unguarded evidence close checkpoint");
    sqlite3_close(s_db); s_db=NULL; evidence_cache_unlock(); return -1;
  }
  if (edr_context_store_check_format(&s_context_store, s_db) != 0) {
    set_error(s_context_store.error);
    /* This cache was never admitted. Normal shutdown flushes metrics and
     * checkpoints another format's committed WAL. */
    sqlite3_close(s_db);
    s_db = NULL;
    evidence_cache_unlock();
    return -1;
  }
  s_status.db_open = 1;
  s_status.storage_format = (uint32_t)s_context_store.format;
  if (!sqlite_startup_schema_write_allow()) {
    sqlite3_close(s_db); s_db=NULL; s_status.db_open=0;
    evidence_cache_unlock(); return -1;
  }
  uint64_t startup_logical=0,startup_page_size=0;
  if (!sqlite_database_page_bytes(&startup_logical,&startup_page_size)) {
    sqlite3_close(s_db); s_db=NULL; s_status.db_open=0;
    evidence_cache_unlock(); return -1;
  }
  /* Check the opened connection as well as the earlier file samples: another
   * connection may already have initialized the file or committed to WAL. */
  if (!startup_bytes && !startup_wal_bytes && !startup_logical && startup_page_size != requested_page_size &&
      sqlite_initialize_page_size(&startup_logical, &startup_page_size, requested_page_size) != 0) {
    sqlite3_close(s_db); s_db=NULL; s_status.db_open=0;
    evidence_cache_unlock(); return -1;
  }
  uint64_t startup_previous_max_pages=0;
  if (sqlite_startup_page_limit(startup_logical,startup_page_size,&startup_previous_max_pages)!=0) {
    sqlite3_close(s_db); s_db=NULL; s_status.db_open=0;
    evidence_cache_unlock(); return -1;
  }
  s_evidence_wal_page_size=startup_page_size;
  (void)sqlite3_wal_hook(s_db,sqlite_guarded_autocheckpoint,NULL);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  s_test_commit_failures = 0u;
  s_test_live_size_query_failures = 0u;
  s_test_capacity_rollback_failures = 0u;
  s_test_manifest_allocation_failures = 0u;
  s_test_registry_transition_allocation_failure = 0;
  s_test_commit_active = 0;
  (void)sqlite3_commit_hook(s_db, evidence_cache_test_commit_hook, NULL);
#endif
  (void)exec_sql("PRAGMA journal_mode=WAL;");
  (void)exec_sql("PRAGMA synchronous=NORMAL;");
  (void)exec_sql("PRAGMA cache_size=-8192;");
  (void)exec_sql("PRAGMA mmap_size=0;");
  if (sqlite_ensure_incremental_vacuum() != 0) {
    goto startup_failed;
  }
  const char *schema =
      "CREATE TABLE IF NOT EXISTS process_cache ("
      "endpoint_id TEXT NOT NULL,tenant_id TEXT,pid INTEGER NOT NULL,ppid INTEGER,"
      "name TEXT,path TEXT,cmdline TEXT,parent_name TEXT,parent_path TEXT,"
      "first_seen_ns INTEGER,last_seen_ns INTEGER,process_start_key TEXT,"
      "process_creation_filetime_100ns TEXT,process_generation_source TEXT,"
      "parent_process_start_key TEXT,parent_process_creation_filetime_100ns TEXT,"
      "parent_process_generation_source TEXT,username TEXT,domain TEXT,user_sid TEXT,"
      "logon_id TEXT,identity_source TEXT,identity_quality TEXT,exe_hash TEXT,cmdline_truncated_fields TEXT,"
      "parent_pid_state INTEGER NOT NULL DEFAULT 0,"
      "PRIMARY KEY(endpoint_id,pid));"
      "CREATE INDEX IF NOT EXISTS idx_process_cache_parent ON process_cache(endpoint_id,ppid);"
      "CREATE TABLE IF NOT EXISTS event_cache ("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,event_id TEXT,endpoint_id TEXT,tenant_id TEXT,"
      "event_time_ns INTEGER,type INTEGER,pid INTEGER,ppid INTEGER,process_name TEXT,exe_path TEXT,"
      "cmdline TEXT,file_path TEXT,dns_query TEXT,net_src TEXT,net_dst TEXT,net_sport INTEGER,"
      "net_dport INTEGER,reg_key_path TEXT,reg_value_name TEXT,reg_op TEXT,detection_context TEXT);"
      "CREATE INDEX IF NOT EXISTS idx_event_cache_ep_time ON event_cache(endpoint_id,event_time_ns);"
      "CREATE INDEX IF NOT EXISTS idx_event_cache_pid_time ON event_cache(endpoint_id,pid,event_time_ns);"
      "CREATE TABLE IF NOT EXISTS p0_candidates ("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,candidate_id TEXT UNIQUE,endpoint_id TEXT,tenant_id TEXT,"
      "event_time_ns INTEGER,type INTEGER,pid INTEGER,ppid INTEGER,process_name TEXT,exe_path TEXT,"
      "cmdline TEXT,file_path TEXT,dns_query TEXT,net_dst TEXT,net_dport INTEGER,reg_key_path TEXT,"
      "reg_value_name TEXT,reg_op TEXT,detection_context TEXT,context_pre_count INTEGER,"
      "context_post_until_ns INTEGER,created_ns INTEGER,process_start_key TEXT,"
      "process_creation_filetime_100ns TEXT,process_generation_source TEXT,"
      "source_completeness TEXT,source_truncated_fields TEXT,normalized_command TEXT,"
      "normalized_command_truncated INTEGER NOT NULL DEFAULT 0,"
      "script_path TEXT,exe_hash TEXT,username TEXT,user_sid TEXT,identity_source TEXT,"
      "identity_quality TEXT);"
      "CREATE INDEX IF NOT EXISTS idx_p0_candidates_ep_time ON p0_candidates(endpoint_id,event_time_ns);"
      "CREATE INDEX IF NOT EXISTS idx_p0_candidates_pid_time ON p0_candidates(endpoint_id,pid,event_time_ns);"
      "CREATE TABLE IF NOT EXISTS artifacts ("
      "artifact_id TEXT PRIMARY KEY,endpoint_id TEXT,tenant_id TEXT,candidate_id TEXT,"
      "artifact_type TEXT,path TEXT,sha256 TEXT,manifest_json TEXT,created_ns INTEGER,"
      "upload_status TEXT,minio_key TEXT);"
      "CREATE INDEX IF NOT EXISTS idx_artifacts_ep_time ON artifacts(endpoint_id,created_ns);"
      "CREATE INDEX IF NOT EXISTS idx_artifacts_pmfe_state_created "
      "ON artifacts(upload_status,created_ns,artifact_id) "
      "WHERE artifact_type='" PMFE_ASSOC_TYPE "';"
      "CREATE TABLE IF NOT EXISTS command_results ("
      "command_id TEXT PRIMARY KEY,command_type TEXT,status TEXT,execution_status INTEGER,"
      "exit_code INTEGER,detail TEXT,artifacts TEXT,updated_ns INTEGER);"
      "CREATE TABLE IF NOT EXISTS metrics ("
      "minute_unix INTEGER,endpoint_id TEXT,metric_name TEXT,value INTEGER,"
      "PRIMARY KEY(minute_unix,endpoint_id,metric_name));"
      "CREATE TABLE IF NOT EXISTS file_evidence ("
      "endpoint_id TEXT NOT NULL,path TEXT NOT NULL,sha256 TEXT,pid INTEGER,last_seen_ns INTEGER,"
      "PRIMARY KEY(endpoint_id,path));"
      "CREATE INDEX IF NOT EXISTS idx_file_evidence_sha ON file_evidence(sha256 COLLATE NOCASE);"
      "CREATE TABLE IF NOT EXISTS network_ioc ("
      "endpoint_id TEXT NOT NULL,remote_ip TEXT NOT NULL,remote_url TEXT NOT NULL,dst_port INTEGER NOT NULL,"
      "pid INTEGER NOT NULL,last_seen_ns INTEGER,"
      "PRIMARY KEY(endpoint_id,remote_ip,remote_url,dst_port,pid));"
      "CREATE TABLE IF NOT EXISTS registry_evidence ("
      "endpoint_id TEXT NOT NULL,key_path TEXT NOT NULL,value_name TEXT NOT NULL,op TEXT NOT NULL,"
      "pid INTEGER NOT NULL,last_seen_ns INTEGER,"
      "PRIMARY KEY(endpoint_id,key_path,value_name,op,pid));"
      "CREATE INDEX IF NOT EXISTS idx_process_cache_retention ON process_cache(last_seen_ns);"
      "CREATE INDEX IF NOT EXISTS idx_file_evidence_retention ON file_evidence(last_seen_ns);"
      "CREATE INDEX IF NOT EXISTS idx_network_ioc_retention ON network_ioc(last_seen_ns);"
      "CREATE INDEX IF NOT EXISTS idx_registry_evidence_retention ON registry_evidence(last_seen_ns);"
      "CREATE INDEX IF NOT EXISTS idx_command_results_retention ON command_results(updated_ns);"
      "CREATE INDEX IF NOT EXISTS idx_artifacts_pmfe_terminal_retention ON artifacts(created_ns) "
      "WHERE artifact_type='pmfe_followup_local_v1' AND upload_status IN('completed','expired','conflict');"
      /* On new databases the task key alone can own this tree. Reserve its
       * former duplicate index page for the anchor before admitting evidence.
       * Never rebuild an existing table or rewrite legacy task IDs. */
      "CREATE TABLE IF NOT EXISTS forensic_jobs ("
      "task_id TEXT PRIMARY KEY,status TEXT,evidence_refs TEXT,upload_refs TEXT,error TEXT,"
      "retryable INTEGER,updated_ns INTEGER) WITHOUT ROWID;";
  if (exec_sql(schema) != 0) goto startup_failed;
  /* Old writers created the anchor lazily. A full legacy cache may have
   * neither the table nor a free page. Keep that database readable, never
   * admit an unanchored owner, and retry provisioning on the next open. */
  int anchor_rc = sqlite3_exec(s_db,
      "CREATE TABLE IF NOT EXISTS evidence_anchor ("
      "id INTEGER PRIMARY KEY CHECK (id=1),agent_epoch INTEGER NOT NULL,"
      "committed_seq INTEGER NOT NULL,chain_sha256 TEXT NOT NULL);", NULL, NULL, NULL);
  if (anchor_rc != SQLITE_OK) {
    if ((anchor_rc & 0xff) != SQLITE_FULL || !startup_logical || !sqlite3_get_autocommit(s_db)) {
      char error[128];
      snprintf(error, sizeof(error), "evidence anchor initialization failed: sqlite=%d", anchor_rc);
      set_error(error);
      goto startup_failed;
    }
    set_error("evidence anchor unavailable: full legacy database, retry on reopen");
  }
  if (edr_context_store_open(&s_context_store, s_db) != 0) {
    set_error(s_context_store.error);
    goto startup_failed;
  }
  if (sqlite_startup_expire_metrics() != 0 ||
      sqlite_ensure_process_cache_generation_columns() != 0 ||
      sqlite_ensure_p0_candidate_columns() != 0 ||
      sqlite_retention_metadata_open() != 0 ||
      sqlite_migrate_legacy_context_artifacts() != 0) {
    goto startup_failed;
  }
  const int was_legacy_context = s_context_store.format == 0;
  if (sqlite_enable_compact_context_writes(new_dual_pair) != 0) goto startup_failed;
  edr_context_store_enable_stmt_cache(&s_context_store);
  const int enabled_compact_context = was_legacy_context && s_context_store.format != 0;
  const int enabled_owner_ranges = was_legacy_context && s_context_store.format >= 3;
  if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES) ||
      exec_sql("UPDATE artifacts SET upload_status='scheduled' WHERE artifact_type='pmfe_followup_local_v1' AND upload_status='running';") != 0) {
    goto startup_failed;
  }
  /* Recover before restoring the pager ceiling so these bounded metadata
   * writes share startup's logical and physical admission guard. */
#ifdef EDR_PENDING_OWNER
  if (pending_owner_recover() != 0) goto startup_failed;
#endif
  if (sqlite_recover_context_windows() != 0) goto startup_failed;
  {
    uint64_t restored=0;
    if (sqlite_startup_max_pages(startup_previous_max_pages,&restored)!=0 ||
        restored!=startup_previous_max_pages) {
      set_error("evidence cache startup page-growth limit could not be restored");
      goto startup_failed;
    }
  }
  /* Read-only profile selection must precede the first reclaim decision.
   * An idle store can require a full cycle without another history write. */
  ordinary_history_probe_locked();
  /* Ordinary retirement may grow a row transiently before freeing its group.
   * Finish all bounded startup metadata first, then let the existing runtime
   * maintenance owner run with its normal pager limit and physical guard. */
  sqlite_maintenance(0);
  /* Resource pressure may intentionally skip the first maintenance snapshot.
   * Startup already checked DB/WAL sizes above; absence of a later snapshot
   * is not an observed stat failure. A measured unknown remains fail-closed. */
  if (s_status.physical_bytes == UINT64_MAX) goto startup_failed;
  /* Maintenance can copy the new schema into the DB while retaining WAL
   * allocation. Finish this activation after all startup writes, through the
   * existing physical guard; normal format-1/2 opens and cadence are unchanged. */
  if (enabled_owner_ranges || (enabled_compact_context && db_size_over_limit())) {
    if (sqlite_maintenance_checkpoint(SQLITE_CHECKPOINT_TRUNCATE) != 0) goto startup_failed;
    if (db_size_over_limit()) {
      set_error("compact context startup remains above DB/WAL budget"); goto startup_failed;
    }
  }
  self_storage_dir_set(s_status.path);
#if defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  file_write_history_pilot_open();
#endif
#if defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
  registry_content_pilot_open();
#endif
  s_anonymous_alias_data_version = 0;
  (void)sqlite_read_data_version(&s_anonymous_alias_data_version);
  evidence_cache_unlock();
  edr_egress_set_pmfe_association_validator(pmfe_association_validate,NULL);
  edr_egress_set_pmfe_receipt_handler(pmfe_receipt_handler,NULL);
  edr_egress_set_pmfe_queue_removed_handler(pmfe_queue_removed_handler,NULL);
  return 0;
startup_failed:
  {
    char cause[sizeof(s_status.last_error)];
    copy_s(cause,sizeof(cause),s_status.last_error);
    evidence_cache_close_locked();
    /* Closing/checkpoint diagnostics must not hide why schema startup failed.
     * Earlier additive statements or normal maintenance may be committed; this
     * is not a whole-open rollback. A later open can resume additive startup. */
    char message[sizeof(s_status.last_error)];
    snprintf(message,sizeof(message),"evidence cache startup unavailable: %.124s",cause);
    set_error(message);
  }
  evidence_cache_unlock();
  return -1;
#else
  (void)path;
  set_error("sqlite disabled");
  evidence_cache_unlock();
  return -1;
#endif
}

void edr_local_evidence_cache_close(void) {
  edr_egress_set_pmfe_association_validator(NULL,NULL);
  edr_egress_set_pmfe_receipt_handler(NULL,NULL);
  edr_egress_set_pmfe_queue_removed_handler(NULL,NULL);
  evidence_cache_lock();
  evidence_cache_close_locked();
  evidence_cache_unlock();
}

#if defined(EDR_HAVE_SQLITE) && defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING)
size_t edr_local_evidence_cache_test_optional_pre_bytes(void) {
  return s_optional_pre ? sizeof(*s_optional_pre) : 0u;
}

sqlite3 *edr_local_evidence_cache_test_sqlite_connection(void) {
  return s_db;
}

int edr_local_evidence_cache_test_last_close_sqlite_rc(void) {
  return s_test_last_close_sqlite_rc;
}

void edr_local_evidence_cache_test_set_window_recovery_identity(int matches) {
  evidence_cache_lock(); s_test_window_recovery_identity = matches; evidence_cache_unlock();
}

void edr_local_evidence_cache_test_set_alert_prepare_hook(void (*hook)(void *),
                                                         void *context) {
  s_test_alert_prepare_hook = hook;
  s_test_alert_prepare_context = context;
}

void edr_local_evidence_cache_test_pmfe_query_cost(int result_query,
                                                  EdrEvidenceCacheQueryCost *out,
                                                  int reset) {
  evidence_cache_lock();
  unsigned index = result_query ? 1u : 0u;
  if (out) *out = s_test_pmfe_query_cost[index];
  if (reset) memset(&s_test_pmfe_query_cost[index], 0, sizeof(s_test_pmfe_query_cost[index]));
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_fail_next_manifest_allocations(unsigned count) {
  evidence_cache_lock();
  s_test_manifest_allocation_failures = count;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_fail_next_registry_transition_allocation(void) {
  evidence_cache_lock();
  s_test_registry_transition_allocation_failure = 1;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_fail_next_commits(unsigned count) {
  evidence_cache_lock();
  s_test_commit_failures = count;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_fail_next_live_size_queries(unsigned count) {
  evidence_cache_lock();
  s_test_live_size_query_failures = count;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_fail_next_capacity_rollbacks(unsigned count) {
  evidence_cache_lock();
  s_test_capacity_rollback_failures = count;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_force_original_memory_trim(int enabled) {
  evidence_cache_lock();
  s_test_force_original_memory_trim = enabled != 0;
  evidence_cache_unlock();
}
#endif

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
void edr_local_evidence_cache_test_reset_mutex_timing(void) {
  evidence_cache_lock();
  memset(&s_evidence_cache_lock_timing, 0, sizeof(s_evidence_cache_lock_timing));
  /* Reset must leave a true zero-sample snapshot for the next status call. */
  s_evidence_cache_lock_tls.suppress_sample = 1u;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_record_mutex_timing(uint64_t wait_ns,
                                                        uint64_t hold_ns) {
  evidence_cache_lock();
  evidence_cache_record_lock_timing_locked(wait_ns, hold_ns);
  /* Do not add this helper's implementation overhead as a second sample. */
  s_evidence_cache_lock_tls.suppress_sample = 1u;
  evidence_cache_unlock();
}

static void (*s_test_alert_window_step)(int after_read, void *context);
static void *s_test_alert_window_context;

void edr_local_evidence_cache_test_alert_window_steps(
    void (*step)(int after_read, void *context), void *context) {
  s_test_alert_window_step = step;
  s_test_alert_window_context = context;
}

void edr_local_evidence_cache_test_hold_mutex_notify(uint32_t hold_ms,
    void (*locked)(void *), void *ctx) {
  evidence_cache_lock();
  if (locked) locked(ctx);
  if (hold_ms) {
#if defined(_WIN32)
    Sleep((DWORD)hold_ms);
#else
    struct timespec delay;
    delay.tv_sec = (time_t)(hold_ms / 1000u);
    delay.tv_nsec = (long)(hold_ms % 1000u) * 1000000L;
    (void)nanosleep(&delay, NULL);
#endif
  }
  evidence_cache_unlock();
}

void edr_local_evidence_cache_test_hold_mutex(uint32_t hold_ms) {
  edr_local_evidence_cache_test_hold_mutex_notify(hold_ms, NULL, NULL);
}
#endif

static uint32_t evidence_context_window_s(void) {
  const char *v = getenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  char *end = NULL;
  unsigned long n = v && v[0] ? strtoul(v, &end, 10) : 60UL;
  if (end == v || n == 0UL) {
    n = 60UL;
  }
  if (n < 30UL) {
    n = 30UL;
  }
  if (n > 120UL) {
    n = 120UL;
  }
  return (uint32_t)n;
}

static int evidence_contains_ci(const char *haystack, const char *needle) {
  if (!needle || !needle[0]) {
    return 1;
  }
  if (!haystack || !haystack[0]) {
    return 0;
  }
  size_t nn = strlen(needle);
  for (const char *h = haystack; *h; h++) {
    size_t i = 0;
    while (i < nn && h[i] &&
           tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nn) {
      return 1;
    }
  }
  return 0;
}

/* Facts belong to one immutable record during one cache call. Retain no
 * JSON tree or information about a previous process or record. */
typedef struct {
  int parsed;
  int priority;
  int positive;
} EvidenceContextFacts;

static int evidence_text_has_high_signal(const EdrBehaviorRecord *r, EvidenceContextFacts *facts);
static int evidence_string_has_high_signal(const char *text);
static int evidence_has_priority_or_high_confidence_context(const EdrBehaviorRecord *r,
                                                             EvidenceContextFacts *facts);

/* Strict fail-closed classifier for r->pmfe_snapshot. Only an exact 13-key
 * pid_history_pmfe JSON object with zero positive findings returns 0; clean
 * metadata keys (private_exec, read_failures) alone remain non-positive, while
 * any positive value, malformed/non-JSON string, negative/NaN number, missing
 * key, duplicate key, or unknown future key fails closed as positive (1). */
static int evidence_pmfe_snapshot_is_positive(const char *snapshot) {
  static const char *const positive_num_keys[] = {
      "stomp", "dns", "mz", "elf", "memfd_exec",
      "deleted_exec", "image_hits", "ave", "dns_best"};
  static const char *const metadata_num_keys[] = {"private_exec", "read_failures"};
  static const char *const text_keys[] = {"sample", "owner"};
  if (!snapshot || !snapshot[0]) {
    return 0;
  }
  cJSON *root = cJSON_ParseWithOpts(snapshot, NULL, 1);
  if (!cJSON_IsObject(root)) {
    cJSON_Delete(root);
    return 1;
  }
  uint32_t seen_mask = 0u;
  int positive = 0;
  for (const cJSON *item = root->child; item; item = item->next) {
    const char *key = item->string;
    if (!key) {
      positive = 1;
      break;
    }
    int matched = 0;
    uint32_t key_idx = 0u;
    for (size_t i = 0u; i < sizeof(positive_num_keys) / sizeof(positive_num_keys[0]); ++i) {
      if (strcmp(key, positive_num_keys[i]) == 0) {
        uint32_t bit = 1u << key_idx;
        if ((seen_mask & bit) != 0u || !cJSON_IsNumber(item) ||
            !isfinite(item->valuedouble) || item->valuedouble < 0.0 ||
            item->valuedouble > 0.0) {
          positive = 1;
        } else {
          seen_mask |= bit;
        }
        matched = 1;
        break;
      }
      key_idx++;
    }
    if (positive) break;
    if (matched) continue;
    for (size_t i = 0u; i < sizeof(metadata_num_keys) / sizeof(metadata_num_keys[0]); ++i) {
      if (strcmp(key, metadata_num_keys[i]) == 0) {
        uint32_t bit = 1u << key_idx;
        if ((seen_mask & bit) != 0u || !cJSON_IsNumber(item) ||
            !isfinite(item->valuedouble) || item->valuedouble < 0.0) {
          positive = 1;
        } else {
          seen_mask |= bit;
        }
        matched = 1;
        break;
      }
      key_idx++;
    }
    if (positive) break;
    if (matched) continue;
    for (size_t i = 0u; i < sizeof(text_keys) / sizeof(text_keys[0]); ++i) {
      if (strcmp(key, text_keys[i]) == 0) {
        uint32_t bit = 1u << key_idx;
        if ((seen_mask & bit) != 0u || !cJSON_IsString(item) ||
            (item->valuestring[0] != '\0' && strcmp(item->valuestring, "-") != 0)) {
          positive = 1;
        } else {
          seen_mask |= bit;
        }
        matched = 1;
        break;
      }
      key_idx++;
    }
    if (positive) break;
    if (!matched) {
      positive = 1;
      break;
    }
  }
  if (!positive && seen_mask != ((1u << 13u) - 1u)) {
    positive = 1;
  }
  cJSON_Delete(root);
  return positive;
}

static int evidence_is_powershell_startup_profile_path(const char *path) {
  static const char kSysProfileObj[] =
      "\\windows\\system32\\config\\systemprofile\\appdata\\local\\microsoft"
      "\\windows\\powershell\\startupprofiledata-noninteractive";
  static const char kUsersPrefix[] = "\\users\\";
  static const char kUserSuffix[] =
      "\\appdata\\local\\microsoft\\windows\\powershell\\startupprofiledata-noninteractive";
  if (!path || !isalpha((unsigned char)path[0]) || path[1] != ':' ||
      (path[2] != '\\' && path[2] != '/')) {
    return 0;
  }
  const char *rest = path + 2;
  if (edr_win_path_eq_ci(rest, kSysProfileObj)) {
    return 1;
  }
  size_t prefix_len = sizeof(kUsersPrefix) - 1u;
  for (size_t i = 0u; i < prefix_len; ++i) {
    if (!rest[i] || edr_win_fold_path_ch(rest[i]) != kUsersPrefix[i]) {
      return 0;
    }
  }
  const char *user = rest + prefix_len;
  const char *sep = user;
  while (*sep && *sep != '\\' && *sep != '/') {
    if (*sep == ':') {
      return 0;
    }
    ++sep;
  }
  size_t user_len = (size_t)(sep - user);
  if (user_len == 0u || (!*sep) ||
      (user_len == 1u && user[0] == '.') ||
      (user_len == 2u && user[0] == '.' && user[1] == '.')) {
    return 0;
  }
  return edr_win_path_eq_ci(sep, kUserSuffix);
}

static int evidence_is_trusted_powershell_exe_path(const char *exe) {
  static const char *const kSys32 =
      "\\windows\\system32\\windowspowershell\\v1.0\\powershell.exe";
  static const char *const kWow64 =
      "\\windows\\syswow64\\windowspowershell\\v1.0\\powershell.exe";
  static const char *const kDevPrefix = "\\device\\harddiskvolume";
  if (!exe || !exe[0]) {
    return 0;
  }
  if (isalpha((unsigned char)exe[0]) && exe[1] == ':') {
    return edr_win_path_eq_ci(exe + 2, kSys32) || edr_win_path_eq_ci(exe + 2, kWow64);
  }
  if (edr_win_path_eq_ci(exe, kSys32) || edr_win_path_eq_ci(exe, kWow64)) {
    return 1;
  }
  const char *p = exe;
  const char *q = kDevPrefix;
  while (*p && *q && edr_win_fold_path_ch(*p) == *q) {
    ++p;
    ++q;
  }
  if (!*q && isdigit((unsigned char)*p)) {
    while (isdigit((unsigned char)*p)) {
      ++p;
    }
    return edr_win_path_eq_ci(p, kSys32) || edr_win_path_eq_ci(p, kWow64);
  }
  return 0;
}

/* StartupProfileData-NonInteractive writes happen inside a baseline suppressed
 * powershell.exe context whose process history may have carried a prior
 * remote indicator (ransom_chain_score = 20 + 15 = 35 while still baseline).
 * Keep baseline_context.h strict for upload admission and allow only 20 or 35
 * locally for this exact file-cache noise predicate. */
static int startup_cache_context_is_baseline_lolbin(const cJSON *root) {
  static const char *const positive_signals[] = {
      "remote", "ransom_note", "tls_anomaly", "ransom_canary",
      "script_sensor", "process_context", "ransom_behavior",
      "rmm_policy_match", "extension_changed", "ransom_note_burst",
      "suspicious_parent", "webshell_semantic", "persistence_change",
      "high_content_entropy", "cert_revoked_ancestor",
      "security_product_kill", "ransom_recovery_tamper",
      "silverfox_attack_chain"};
  if (!cJSON_IsObject(root)) return 0;
  const cJSON *signals = cJSON_GetObjectItemCaseSensitive(root, "signals");
  const cJSON *control = cJSON_GetObjectItemCaseSensitive(root, "ransom_control");
  const cJSON *quality = cJSON_GetObjectItemCaseSensitive(root, "event_quality");
  const cJSON *phase = cJSON_GetObjectItemCaseSensitive(control, "phase");
  const cJSON *kind = cJSON_GetObjectItemCaseSensitive(control, "kind");
  const cJSON *rate = cJSON_GetObjectItemCaseSensitive(control, "file_rate_per_min");
  const cJSON *chain = cJSON_GetObjectItemCaseSensitive(signals, "ransom_chain_score");
  const cJSON *reasons = cJSON_GetObjectItemCaseSensitive(quality, "signal_reasons");
  const cJSON *reason0 = cJSON_IsArray(reasons) ? cJSON_GetArrayItem(reasons, 0) : NULL;
  if (!cJSON_IsObject(signals) || !cJSON_IsObject(control) ||
      !cJSON_IsObject(quality) || !cJSON_IsString(phase) ||
      strcmp(phase->valuestring, "baseline") != 0 ||
      !cJSON_IsString(kind) || kind->valuestring[0] ||
      !cJSON_IsNumber(rate) || rate->valuedouble < 0.0 ||
      rate->valuedouble >= 80.0 ||
      !cJSON_IsNumber(chain) ||
      (chain->valuedouble != 20.0 && chain->valuedouble != 35.0) ||
      !cJSON_IsArray(reasons) || cJSON_GetArraySize(reasons) != 1 ||
      !cJSON_IsString(reason0) || strcmp(reason0->valuestring, "lolbin") != 0 ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(control, "canary")) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(control, "extension_changed")) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(control, "tracking_saturated")) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(control, "state_transition")) ||
      !cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(control, "periodic_summary"))) {
    return 0;
  }
  for (size_t i = 0u; i < sizeof(positive_signals) / sizeof(positive_signals[0]); ++i) {
    if (!cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(signals, positive_signals[i]))) {
      return 0;
    }
  }
  return 1;
}

/* This runtime-generated cache adds no command or target evidence. Limit the
 * exclusion to the observed ordinary writer, exact system-profile object and
 * non-destructive operations; never turn the surrounding directory into an
 * evidence allowlist. P0 evaluation and upload policy are independent. */
static int evidence_is_powershell_startup_cache_noise(const EdrBehaviorRecord *r,
                                                       EvidenceContextFacts *facts) {
  if (!r ||
      (r->type != EDR_EVENT_FILE_WRITE && r->type != EDR_EVENT_FILE_CREATE &&
       r->type != EDR_EVENT_FILE_READ) ||
      r->priority == 0u || evidence_has_priority_or_high_confidence_context(r, facts) ||
      evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) || r->cert_revoked_ancestor ||
      r->collector_evidence_gate[0] || r->source_truncated_fields[0] ||
      evidence_string_has_high_signal(r->cmdline) ||
      evidence_string_has_high_signal(r->script_snippet) ||
      strlen(r->process_name) != strlen("powershell.exe") ||
      !evidence_contains_ci(r->process_name, "powershell.exe") ||
      (r->exe_path[0] && !evidence_is_trusted_powershell_exe_path(r->exe_path))) {
    return 0;
  }
  if (!evidence_is_powershell_startup_profile_path(r->file_path)) {
    return 0;
  }
  if (!edr_windows_event_policy_powershell_startup_cache_noise_enabled() ||
      edr_windows_event_policy_is_noise_excluded(r)) {
    return 0;
  }
  if (r->detection_context[0]) {
    /* Decision metadata contains negative keys such as pmfe_scan:false.
     * Consume their values through the baseline contract, not text tokens.
     * Unknown contexts and any requested investigation keep the fact. */
    cJSON *root = cJSON_Parse(r->detection_context);
    const cJSON *quality = cJSON_GetObjectItemCaseSensitive(root, "event_quality");
    const cJSON *score = cJSON_GetObjectItemCaseSensitive(quality, "score");
    const cJSON *action = cJSON_GetObjectItemCaseSensitive(quality, "selection_action");
    const cJSON *trigger = cJSON_GetObjectItemCaseSensitive(root, "detection_trigger");
    const cJSON *suppressed = cJSON_GetObjectItemCaseSensitive(root, "suppressed");
    int baseline_score =
        ((startup_cache_context_is_baseline_lolbin(root) &&
          cJSON_IsTrue(suppressed) && cJSON_IsNumber(score) && score->valuedouble == 32.0) ||
         (baseline_context_has_no_server_signal(root, 0, 0) &&
          cJSON_IsFalse(suppressed) && cJSON_IsNumber(score) && score->valuedouble == 20.0));
    int baseline = baseline_score &&
        cJSON_IsString(action) &&
        (strcmp(action->valuestring, "emit_context") == 0 ||
         strcmp(action->valuestring, "local_only") == 0) &&
        cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(trigger, "pmfe_scan")) &&
        cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(trigger, "single_process_minidump")) &&
        cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(trigger, "targeted_files")) &&
        cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(trigger, "ioc_lookup"));
    cJSON_Delete(root);
    if (!baseline) return 0;
  }
  return 1;
}

static uint32_t current_process_pid(void) {
#if defined(_WIN32)
  return (uint32_t)GetCurrentProcessId();
#else
  pid_t p = getpid();
  return p > 0 ? (uint32_t)p : 0u;
#endif
}

static int evidence_path_prefix_equal(const char *a, const char *b, size_t len) {
  for (size_t i = 0u; i < len; ++i) {
#if defined(_WIN32)
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return 0;
#else
    if (a[i] != b[i]) return 0;
#endif
  }
  return 1;
}

/* PowerShell emits transient empty __PSScriptPolicyTest_<8>.<3>.ps1/.psm1
 * files under Temp when probing ExecutionPolicy/CLM. Restrict suppression to
 * the verified system powershell.exe image, exact Temp parent directory and
 * exact random-probe basename, with no PMFE/cert/gate/script signal. This
 * prevents spoofing by attackers naming payloads __PSScriptPolicyTest_*. */
static int evidence_is_alnum_ascii(char c) {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
         (c >= '0' && c <= '9');
}

static int evidence_is_powershell_policy_test_probe(const EdrBehaviorRecord *r) {
  static const char *const kPrefix = "__psscriptpolicytest_";
  if (!r ||
      (r->type != EDR_EVENT_FILE_CREATE && r->type != EDR_EVENT_FILE_WRITE &&
       r->type != EDR_EVENT_FILE_DELETE)) {
    return 0;
  }
  if (!r->file_path[0] || !r->exe_path[0]) {
    return 0;
  }
  if (strlen(r->process_name) != strlen("powershell.exe") ||
      !evidence_contains_ci(r->process_name, "powershell.exe") ||
      !evidence_is_trusted_powershell_exe_path(r->exe_path)) {
    return 0;
  }
  if (evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0] ||
      r->source_truncated_fields[0] ||
      evidence_string_has_high_signal(r->script_snippet)) {
    return 0;
  }
  if (!edr_windows_event_policy_builtin_windows_noise_enabled() ||
      edr_windows_event_policy_is_noise_excluded(r)) {
    return 0;
  }
  for (const char *q = r->file_path; *q;) {
    const char *seg = q;
    while (*q && *q != '/' && *q != '\\') ++q;
    if ((size_t)(q - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
      return 0;
    }
    if (*q) ++q;
  }
  char norm[sizeof(r->file_path)];
  size_t len = 0u;
  while (r->file_path[len] && len + 1u < sizeof(norm)) {
    char c = (char)tolower((unsigned char)r->file_path[len]);
    norm[len++] = (c == '\\') ? '/' : c;
  }
  if (r->file_path[len] != '\0') {
    return 0;
  }
  norm[len] = '\0';
  const char *slash = strrchr(norm, '/');
  if (!slash || slash == norm) {
    return 0;
  }
  const char *base = slash + 1;
  size_t base_len = len - (size_t)(base - norm);
  size_t pfx_len = strlen(kPrefix);
  /* Exact pattern: __psscriptpolicytest_<8 alnum>.<3 alnum>.ps1|.psm1 */
  if ((base_len != pfx_len + 8u + 1u + 3u + 4u &&
       base_len != pfx_len + 8u + 1u + 3u + 5u) ||
      strncmp(base, kPrefix, pfx_len) != 0) {
    return 0;
  }
  const char *rand_part = base + pfx_len;
  for (size_t i = 0u; i < 8u; ++i) {
    if (!evidence_is_alnum_ascii(rand_part[i])) return 0;
  }
  if (rand_part[8] != '.') return 0;
  for (size_t i = 9u; i < 12u; ++i) {
    if (!evidence_is_alnum_ascii(rand_part[i])) return 0;
  }
  const char *ext = rand_part + 12;
  if (strcmp(ext, ".ps1") != 0 && strcmp(ext, ".psm1") != 0) {
    return 0;
  }
  /* Require exact Temp parent directory (no nested subdirs, no ADS). */
  size_t dir_len = (size_t)(slash - norm);
  const char *dir = norm;
  if (dir_len >= 2u && isalpha((unsigned char)dir[0]) && dir[1] == ':') {
    dir += 2;
    dir_len -= 2;
  } else {
    return 0;
  }
  if ((dir_len == strlen("/windows/systemtemp") &&
       strncmp(dir, "/windows/systemtemp", dir_len) == 0) ||
      (dir_len == strlen("/windows/temp") &&
       strncmp(dir, "/windows/temp", dir_len) == 0)) {
    return 1;
  }
  static const char *const kUsers = "/users/";
  static const char *const kTail = "/appdata/local/temp";
  size_t users_len = strlen(kUsers);
  size_t tail_len = strlen(kTail);
  if (dir_len > users_len + tail_len &&
      strncmp(dir, kUsers, users_len) == 0 &&
      strncmp(dir + dir_len - tail_len, kTail, tail_len) == 0) {
    const char *user_start = dir + users_len;
    const char *user_end = dir + dir_len - tail_len;
    if (user_end <= user_start) return 0;
    for (const char *p = user_start; p < user_end; ++p) {
      if (*p == '/') return 0;
    }
    return 1;
  }
  return 0;
}

static int evidence_is_agent_self_storage_write(const EdrBehaviorRecord *r,
                                                 EvidenceContextFacts *facts) {
  if (!r || !r->pid || !r->file_path[0]) {
    return 0;
  }
  if (r->type != EDR_EVENT_FILE_CREATE && r->type != EDR_EVENT_FILE_WRITE) {
    return 0;
  }
  uint32_t self_pid = current_process_pid();
  if (!self_pid || r->pid != self_pid) {
    return 0;
  }
  if (r->priority == 0u || evidence_has_priority_or_high_confidence_context(r, facts) ||
      evidence_text_has_high_signal(r, facts) || r->pmfe_snapshot[0] ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0]) {
    return 0;
  }
  char parent_dir[sizeof(s_status.path)];
  self_storage_dir_snapshot(parent_dir, sizeof(parent_dir));
  if (!parent_dir[0]) {
    return 0;
  }
  char norm_file[sizeof(r->file_path)];
  if (evidence_normalize_abs_path(r->file_path, 0, norm_file, sizeof(norm_file)) != 0) {
    return 0;
  }
  size_t plen = strlen(parent_dir);
  size_t flen = strlen(norm_file);
  if (flen <= plen + 1u) {
    return 0;
  }
  if (!evidence_path_prefix_equal(norm_file, parent_dir, plen)) {
    return 0;
  }
  return norm_file[plen] == '/' && norm_file[plen + 1u] != '\0';
}

static int evidence_strcasecmp_ascii(const char *a, const char *b) {
  if (!a || !b) return -1;
  while (*a && *b) {
    unsigned char ca = (unsigned char)tolower((unsigned char)*a);
    unsigned char cb = (unsigned char)tolower((unsigned char)*b);
    if (ca != cb) return (int)ca - (int)cb;
    ++a;
    ++b;
  }
  return (int)(unsigned char)tolower((unsigned char)*a) -
         (int)(unsigned char)tolower((unsigned char)*b);
}

static int evidence_ends_with_lower(const char *s, size_t len, const char *suffix) {
  size_t slen = strlen(suffix);
  return len >= slen && memcmp(s + len - slen, suffix, slen) == 0;
}

static int evidence_is_onedrive_internal_state_noise(const EdrBehaviorRecord *r,
                                                      EvidenceContextFacts *facts) {
  if (!r || (r->type != EDR_EVENT_FILE_CREATE && r->type != EDR_EVENT_FILE_WRITE)) {
    return 0;
  }
  if (!r->file_path[0]) {
    return 0;
  }
  if (r->priority == 0u ||
      evidence_has_priority_or_high_confidence_context(r, facts) ||
      evidence_text_has_high_signal(r, facts) ||
      evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor ||
      r->collector_evidence_gate[0]) {
    return 0;
  }
  const char *proc = r->process_name[0] ? r->process_name : r->exe_path;
  if (!proc || !proc[0]) {
    return 0;
  }
  const char *base = proc;
  for (const char *p = proc; *p; ++p) {
    if (*p == '/' || *p == '\\') {
      base = p + 1;
    }
  }
  if (evidence_strcasecmp_ascii(base, "OneDrive.exe") != 0 &&
      evidence_strcasecmp_ascii(base, "OneDrive.Sync.Service.exe") != 0) {
    return 0;
  }

  /* Reject any ".." traversal component across the entire path before normalizing. */
  for (const char *q = r->file_path; *q;) {
    const char *seg = q;
    while (*q && *q != '/' && *q != '\\') ++q;
    if ((size_t)(q - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
      return 0;
    }
    if (*q) ++q;
  }

  char norm[sizeof(r->file_path)];
  size_t len = 0u;
  while (r->file_path[len] && len + 1u < sizeof(norm)) {
    char c = (char)tolower((unsigned char)r->file_path[len]);
    if (c == '\\') c = '/';
    norm[len] = c;
    ++len;
  }
  if (r->file_path[len] != '\0') {
    return 0;
  }
  norm[len] = '\0';

  const char *od = strstr(norm, "/appdata/local/microsoft/onedrive/");
  if (!od) {
    return 0;
  }

  static const char *const kForbiddenExts[] = {
    ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".msi", ".scr", ".hta"
  };
  for (size_t i = 0u; i < sizeof(kForbiddenExts) / sizeof(kForbiddenExts[0]); ++i) {
    if (evidence_ends_with_lower(norm, len, kForbiddenExts[i])) {
      return 0;
    }
  }

  if (strstr(od, "/logs/") != NULL) {
    return evidence_ends_with_lower(norm, len, ".aodl") ||
           evidence_ends_with_lower(norm, len, ".otc-wal") ||
           evidence_ends_with_lower(norm, len, ".otc") ||
           evidence_ends_with_lower(norm, len, ".log");
  }
  if (strstr(od, "/settings/") != NULL) {
    return evidence_ends_with_lower(norm, len, ".db-wal") ||
           evidence_ends_with_lower(norm, len, ".db-shm") ||
           evidence_ends_with_lower(norm, len, ".temp.ini") ||
           evidence_ends_with_lower(norm, len, ".dat-wal") ||
           evidence_ends_with_lower(norm, len, ".dat-shm");
  }
  return 0;
}

static int evidence_is_low_value_file_noise(const EdrBehaviorRecord *r,
                                             EvidenceContextFacts *facts,
                                             int include_runtime_writes) {
  if (!r || !is_file_event_type((uint32_t)r->type)) {
    return 0;
  }
  if (evidence_is_agent_self_storage_write(r, facts) ||
      evidence_is_powershell_policy_test_probe(r)) {
    return 1;
  }
  const char *path = edr_behavior_event_path(r);
  if (!path || !path[0]) {
    return 0;
  }
  int pmfe_positive = evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot);
  EdrWindowsCacheFileFlags wf;
  edr_windows_event_policy_inspect_cache_file_ex(r, pmfe_positive, &wf);
  if (wf.noise_excluded) {
    return 0;
  }
  if (!include_runtime_writes &&
      ((wf.powershell_startup_cache_noise &&
        evidence_is_powershell_startup_cache_noise(r, facts)) ||
       (wf.builtin_windows_noise &&
        (evidence_is_onedrive_internal_state_noise(r, facts) ||
         edr_windows_is_dllhost_settingbackup_noise_ex(r, path, pmfe_positive))))) {
    return 1;
  }
  if (wf.builtin_windows_noise && evidence_contains_ci(path, ":WofCompressedData")) {
    return 1;
  }
  if (wf.builtin_system_file_noise) {
    return 1;
  }
  if (!evidence_has_priority_or_high_confidence_context(r, facts) &&
      !evidence_text_has_high_signal(r, facts) &&
      wf.configured_noise_dir) {
    return 1;
  }
  return 0;
}

static int evidence_string_has_high_signal(const char *text) {
  static const char *const tokens[] = {
      "encodedcommand", "-enc", "frombase64string", "invoke-expression", "iex ",
      "downloadstring", "downloadfile", "sekurlsa", "mimikatz", "ntdsutil",
      "vssadmin delete", "wbadmin delete", "bcdedit /set", "wevtutil cl",
      "sc create", "binpath=", "psexec", "admin$", "wmic process call create",
      "regsvr32", "mshta", "certutil -urlcache", "bitsadmin /transfer",
      "add-mppreference", "set-mppreference", "disableantispyware",
      "ransom_counter=1", "webshell_candidate", "shellcode",
  };
  if (!text || !text[0]) {
    return 0;
  }
  for (size_t i = 0; i < sizeof(tokens) / sizeof(tokens[0]); i++) {
    if (evidence_contains_ci(text, tokens[i])) {
      return 1;
    }
  }
  return 0;
}

static int evidence_json_string_is(const cJSON *object, const char *name,
                                   const char *expected) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, name);
  return cJSON_IsString(value) && strcmp(value->valuestring, expected) == 0;
}

static int evidence_context_has_positive_signal(const cJSON *root) {
  if (!evidence_json_string_is(root, "schema", "agent_decision_v1")) return 0;
  int positive = 0;
  const cJSON *engine = cJSON_GetObjectItemCaseSensitive(root, "engine_evidence");
  const cJSON *signals = cJSON_GetObjectItemCaseSensitive(engine, "signals");
  if (evidence_json_string_is(engine, "schema", "pmfe_result_v1") &&
      evidence_json_string_is(engine, "verdict", "suspicious")) {
    /* A recommendation, field name, snapshot text or empty scan is not a
     * positive finding. Retention uses typed observed findings; outbound alert
     * identity is checked separately against its authoritative producer. */
    static const char *const counts[] = {
        "stomp_suspicious", "private_exec_image_hits", "private_exec_thread_starts",
        "memfd_exec", "deleted_exec", "thread_start_matches"};
    for (size_t i = 0; i < sizeof(counts) / sizeof(counts[0]); ++i) {
      const cJSON *value = cJSON_GetObjectItemCaseSensitive(signals, counts[i]);
      if (cJSON_IsNumber(value) && value->valuedouble > 0.0 &&
          value->valuedouble <= UINT32_MAX &&
          value->valuedouble == (double)(uint32_t)value->valuedouble) positive = 1;
    }
    if (cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(signals, "injection_observed")))
      positive = 1;
  } else if (evidence_json_string_is(engine, "schema", "shellcode_result_v1") ||
             evidence_json_string_is(engine, "schema", "webshell_result_v1")) {
    const cJSON *detection = cJSON_GetObjectItemCaseSensitive(engine, "detection");
    const cJSON *detector = cJSON_GetObjectItemCaseSensitive(detection, "detector");
    const cJSON *rule = cJSON_GetObjectItemCaseSensitive(detection, "rule");
    const cJSON *score = cJSON_GetObjectItemCaseSensitive(detection, "score");
    positive = cJSON_IsString(detector) && detector->valuestring[0] &&
        cJSON_IsString(rule) && rule->valuestring[0] &&
        cJSON_IsNumber(score) && score->valuedouble >= 0.7 && score->valuedouble <= 1.0;
  }
  return positive;
}

static int evidence_is_high_risk_port(uint32_t port) {
  static const uint16_t ports[] = {
      22, 88, 135, 139, 389, 445, 464, 593, 636, 1080, 1433, 3128, 3306,
      3389, 5432, 5938, 5985, 5986, 6379, 7070, 8080, 8118, 8443, 9001,
      9050, 9200, 9300, 11211, 27017, 47001,
  };
  if (port == 0u) {
    return 0;
  }
  if (edr_p0_rule_ir_is_interesting_remote_port(port)) {
    return 1;
  }
  for (size_t i = 0; i < sizeof(ports) / sizeof(ports[0]); i++) {
    if (port == ports[i]) {
      return 1;
    }
  }
  return 0;
}

static int evidence_context_has_priority(const cJSON *root) {
  /* This is only a local-cache reservation. Severity and confidence do not
   * establish an alert or authorize transmission. Read exact typed fields so
   * quoted/unrelated JSON text cannot change the retention class. */
  const cJSON *confidence = cJSON_GetObjectItemCaseSensitive(root, "confidence");
  return evidence_json_string_is(root, "severity", "P0") ||
      evidence_json_string_is(root, "severity", "P1") ||
      evidence_json_string_is(root, "priority", "P0") ||
      evidence_json_string_is(root, "priority", "P1") ||
      (cJSON_IsNumber(confidence) && confidence->valuedouble >= 0.8 &&
       confidence->valuedouble <= 1.0);
}

static int evidence_context_json_has_priority(const char *context) {
  if (!context || !context[0]) return 0;
  cJSON *root = cJSON_ParseWithOpts(context, NULL, 1);
  int retain = evidence_context_has_priority(root);
  cJSON_Delete(root);
  return retain;
}

static void evidence_read_context_facts(const char *context, EvidenceContextFacts *facts) {
  if (facts->parsed) return;
  if (!context || !context[0]) {
    facts->parsed = 1;
    return;
  }
  cJSON *root = cJSON_ParseWithOpts(context, NULL, 1);
  /* Preserve retries if allocation fails. The parser also reports malformed
   * input via NULL, which must never supply trusted facts. */
  if (!root) return;
  facts->priority = evidence_context_has_priority(root);
  facts->positive = evidence_context_has_positive_signal(root);
  facts->parsed = 1;
  cJSON_Delete(root);
}

static int evidence_fields_have_high_signal(const char *cmdline,
                                            const char *script_snippet,
                                            const char *context,
                                            EvidenceContextFacts *facts) {
  if (evidence_string_has_high_signal(cmdline) ||
      evidence_string_has_high_signal(script_snippet)) return 1;
  if (facts) {
    evidence_read_context_facts(context, facts);
    return facts->positive;
  }
  if (!context || !context[0]) return 0;
  cJSON *root = cJSON_ParseWithOpts(context, NULL, 1);
  int positive = evidence_context_has_positive_signal(root);
  cJSON_Delete(root);
  return positive;
}

static int evidence_text_has_high_signal(const EdrBehaviorRecord *r, EvidenceContextFacts *facts) {
  return r && evidence_fields_have_high_signal(r->cmdline, r->script_snippet,
                                                r->detection_context, facts);
}

static int evidence_has_priority_or_high_confidence_context(const EdrBehaviorRecord *r,
                                                             EvidenceContextFacts *facts) {
  if (!r) return 0;
  if (!facts) return evidence_context_json_has_priority(r->detection_context);
  evidence_read_context_facts(r->detection_context, facts);
  return facts->priority;
}

/* Generic reads can dominate a live context window without adding process
 * ancestry or action evidence.  They retain a bounded best-effort pool while
 * process, registry, network, file mutation, and explicitly high-confidence
 * records consume a separate alert-context reservation. */
static EvidenceWriteClass evidence_context_write_class(const EdrBehaviorRecord *r,
                                                        EvidenceContextFacts *facts) {
  if (r && r->type == EDR_EVENT_FILE_READ &&
      !evidence_has_priority_or_high_confidence_context(r, facts) &&
      !evidence_text_has_high_signal(r, facts)) {
    return EVIDENCE_WRITE_ORDINARY_CONTEXT;
  }
  return EVIDENCE_WRITE_CRITICAL_CONTEXT;
}

#if defined(EDR_HAVE_SQLITE)
static int evidence_is_non_routine_candidate_type(EdrEventType t) {
  switch (t) {
  case EDR_EVENT_PROCESS_CREATE:
  case EDR_EVENT_NET_CONNECT:
  case EDR_EVENT_NET_LISTEN:
  case EDR_EVENT_SERVICE_CREATE:
  case EDR_EVENT_SCHEDULED_TASK_CREATE:
  case EDR_EVENT_PROTOCOL_SHELLCODE:
  case EDR_EVENT_WEBSHELL_DETECTED:
  case EDR_EVENT_FIREWALL_RULE_CHANGE:
  case EDR_EVENT_PMFE_SCAN_RESULT:
  case EDR_EVENT_BEHAVIOR_ONNX_ALERT:
  case EDR_EVENT_SCRIPT_WMI:
  case EDR_EVENT_LOG_CLEARED:
  case EDR_EVENT_DEFENDER_ALERT:
    return 1;
  default:
    return 0;
  }
}

static int evidence_is_high_signal_record(const EdrBehaviorRecord *r,
                                          int is_alert_context) {
  if (is_alert_context) return 1;
  if (!r) return 0;
  return r->priority == 0u ||
         evidence_has_priority_or_high_confidence_context(r, NULL) ||
         evidence_text_has_high_signal(r, NULL) ||
         evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
         r->cert_revoked_ancestor != 0u ||
         r->collector_evidence_gate[0] != '\0' ||
         r->type == EDR_EVENT_PROTOCOL_SHELLCODE ||
         r->type == EDR_EVENT_WEBSHELL_DETECTED ||
         r->type == EDR_EVENT_PMFE_SCAN_RESULT ||
         r->type == EDR_EVENT_BEHAVIOR_ONNX_ALERT ||
         r->type == EDR_EVENT_LOG_CLEARED ||
         r->type == EDR_EVENT_DEFENDER_ALERT;
}

static int evidence_is_routine_non_alert_candidate(const EdrBehaviorRecord *r,
                                                   int is_alert_context) {
  if (!r || is_alert_context) return 0;
  if (r->priority == 0u ||
      evidence_has_priority_or_high_confidence_context(r, NULL) ||
      evidence_text_has_high_signal(r, NULL) ||
      evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor != 0u ||
      r->collector_evidence_gate[0] != '\0') {
    return 0;
  }
  return !evidence_is_non_routine_candidate_type(r->type);
}

static int evidence_post_context_is_budget_exempt(const EdrBehaviorRecord *r) {
  if (!r) return 1;
  if (evidence_is_high_signal_record(r, 0)) return 1;
  switch (r->type) {
  case EDR_EVENT_FILE_READ:
  case EDR_EVENT_FILE_CREATE:
  case EDR_EVENT_FILE_WRITE:
  case EDR_EVENT_FILE_PERMISSION_CHANGE:
  case EDR_EVENT_REG_CREATE_KEY:
  case EDR_EVENT_REG_SET_VALUE:
  case EDR_EVENT_REG_DELETE_KEY:
    return 0;
  default:
    return 1;
  }
}
#endif

static int evidence_is_file_event(EdrEventType t) {
  return t == EDR_EVENT_FILE_READ || t == EDR_EVENT_FILE_CREATE || t == EDR_EVENT_FILE_WRITE ||
         t == EDR_EVENT_FILE_DELETE || t == EDR_EVENT_FILE_RENAME ||
         t == EDR_EVENT_FILE_PERMISSION_CHANGE;
}

static int evidence_file_path_usable(const char *path) {
  if (!path || !path[0]) {
    return 0;
  }
  if ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) {
    if (path[1] == ':' && (path[2] == '\\' || path[2] == '/')) {
      return 1;
    }
  }
  if ((path[0] == '\\' && path[1] == '\\') || (path[0] == '/' && path[1]) ||
      evidence_contains_ci(path, "\\device\\") || evidence_contains_ci(path, "\\??\\") ||
      evidence_contains_ci(path, "\\global??\\")) {
    return 1;
  }
  return strchr(path, '\\') != NULL || strchr(path, '/') != NULL;
}

static int evidence_file_event_has_weak_fields(const EdrBehaviorRecord *r) {
  if (!r || !evidence_is_file_event(r->type)) {
    return 0;
  }
  int no_process_identity = !r->process_name[0] && !r->exe_path[0] && !r->cmdline[0];
  if (no_process_identity) {
    return 1;
  }
  if (r->pid == 0u && no_process_identity) {
    return 1;
  }
  if (!evidence_file_path_usable(r->file_path)) {
    return 1;
  }
  return 0;
}

static int evidence_process_or_path_contains(const EdrBehaviorRecord *r, const char *needle) {
  if (!r || !needle || !needle[0]) {
    return 0;
  }
  return evidence_contains_ci(r->process_name, needle) || evidence_contains_ci(r->exe_path, needle) ||
         evidence_contains_ci(r->cmdline, needle) || evidence_contains_ci(r->parent_name, needle) ||
         evidence_contains_ci(r->parent_path, needle) || evidence_contains_ci(r->detection_context, needle);
}

static int evidence_checknetisolation_standard_path(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  if (r->exe_path[0]) {
    return evidence_contains_ci(r->exe_path, "\\Windows\\System32\\CheckNetIsolation.exe") ||
           evidence_contains_ci(r->exe_path, "\\Windows\\SysWOW64\\CheckNetIsolation.exe") ||
           evidence_contains_ci(r->exe_path, "/Windows/System32/CheckNetIsolation.exe") ||
           evidence_contains_ci(r->exe_path, "/Windows/SysWOW64/CheckNetIsolation.exe");
  }
  return evidence_contains_ci(r->cmdline, "\\Windows\\System32\\CheckNetIsolation.exe") ||
         evidence_contains_ci(r->cmdline, "\\Windows\\SysWOW64\\CheckNetIsolation.exe") ||
         evidence_contains_ci(r->cmdline, "/Windows/System32/CheckNetIsolation.exe") ||
         evidence_contains_ci(r->cmdline, "/Windows/SysWOW64/CheckNetIsolation.exe");
}

static int evidence_is_checknetisolation_standard_noise(const EdrBehaviorRecord *r,
                                                         EvidenceContextFacts *facts) {
  if (!r) {
    return 0;
  }
  if (r->type != EDR_EVENT_NET_CONNECT && r->type != EDR_EVENT_NET_LISTEN &&
      r->type != EDR_EVENT_NET_DNS_QUERY && r->type != EDR_EVENT_PROCESS_CREATE) {
    return 0;
  }
  if (!evidence_process_or_path_contains(r, "CheckNetIsolation.exe")) {
    return 0;
  }
  if (!evidence_checknetisolation_standard_path(r)) {
    return 0;
  }
  if (evidence_text_has_high_signal(r, facts) || evidence_is_high_risk_port(r->net_dport)) {
    return 0;
  }
  return 1;
}

static int evidence_net_has_observable_endpoint_or_actor(const EdrBehaviorRecord *r) {
  if (!r) return 0;
  if (r->pid != 0u || r->process_name[0] != '\0' || r->exe_path[0] != '\0' ||
      r->dns_query[0] != '\0') {
    return 1;
  }
  return r->net_dst[0] != '\0' && strcmp(r->net_dst, "0.0.0.0") != 0 &&
         strcmp(r->net_dst, "::") != 0;
}

static int evidence_should_store_record(const EdrBehaviorRecord *r,
                                         EvidenceContextFacts *facts) {
  if (!r) {
    return 0;
  }
  if (evidence_is_powershell_policy_test_probe(r)) {
    return 0;
  }
  if (evidence_has_priority_or_high_confidence_context(r, facts)) {
    return 1;
  }
  if (evidence_is_low_value_file_noise(r, facts, 0)) {
    return 0;
  }
  if (evidence_is_checknetisolation_standard_noise(r, facts)) {
    return 0;
  }
  if (evidence_file_event_has_weak_fields(r) && !evidence_text_has_high_signal(r, facts)) {
    return 0;
  }
  switch (r->type) {
  case EDR_EVENT_FILE_READ:
  case EDR_EVENT_FILE_CREATE:
  case EDR_EVENT_FILE_WRITE:
  case EDR_EVENT_FILE_DELETE:
  case EDR_EVENT_FILE_RENAME:
  case EDR_EVENT_FILE_PERMISSION_CHANGE:
  case EDR_EVENT_REG_CREATE_KEY:
  case EDR_EVENT_REG_SET_VALUE:
  case EDR_EVENT_REG_DELETE_KEY: {
    if (r->priority != 0u &&
        !evidence_text_has_high_signal(r, facts) &&
        !evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) &&
        !r->cert_revoked_ancestor &&
        !r->collector_evidence_gate[0]) {
      EdrConditionalSuppressionMatcherFn matcher = atomic_load_explicit(
          &s_conditional_suppression_matcher, memory_order_acquire);
      if (matcher && matcher(r)) {
        return 0;
      }
    }
    return edr_windows_event_policy_should_persist(r);
  }
  case EDR_EVENT_NET_CONNECT:
  case EDR_EVENT_NET_LISTEN:
    return (evidence_is_high_risk_port(r->net_dport) &&
            evidence_net_has_observable_endpoint_or_actor(r)) ||
           evidence_text_has_high_signal(r, facts);
  case EDR_EVENT_SCRIPT_POWERSHELL:
    return 0;
  case EDR_EVENT_SCRIPT_WMI:
    return r->priority == 0u;
  case EDR_EVENT_PROTOCOL_SHELLCODE:
  case EDR_EVENT_WEBSHELL_DETECTED:
  case EDR_EVENT_FIREWALL_RULE_CHANGE:
  case EDR_EVENT_PMFE_SCAN_RESULT:
  case EDR_EVENT_BEHAVIOR_ONNX_ALERT:
  case EDR_EVENT_SERVICE_CREATE:
  case EDR_EVENT_SCHEDULED_TASK_CREATE:
  case EDR_EVENT_LOG_CLEARED:
  case EDR_EVENT_DEFENDER_ALERT:
    return 1;
  case EDR_EVENT_AUTH_LOGIN:
    return r->logon_id[0] != '\0' || r->user_sid[0] != '\0';
  case EDR_EVENT_PROCESS_CREATE:
    return evidence_text_has_high_signal(r, facts);
  default:
    return 0;
  }
}

int edr_local_evidence_cache_is_candidate(const EdrBehaviorRecord *r) {
  EvidenceContextFacts facts = {0};
  return evidence_should_store_record(r, &facts);
}

#if defined(EDR_HAVE_SQLITE)
static uint32_t script_candidate_fold_window_s(void) {
  return env_u32_clamped("EDR_EVIDENCE_SCRIPT_CANDIDATE_FOLD_SEC", 5u, 0u, 60u);
}

static void script_candidate_fold_digests(const EdrBehaviorRecord *r,
                                          char content_sha[65],
                                          char context_sha[65]) {
  char snip_sha[65] = "";
  char block_sha[65] = "";
  char path_sha[65] = "";
  char norm_path[sizeof(r->file_path)];
  size_t path_len = 0u;
  const char *sp = r->file_path;
  for (; sp[path_len] && path_len + 1u < sizeof(norm_path); ++path_len) {
    norm_path[path_len] = edr_win_fold_path_ch(sp[path_len]);
  }
  norm_path[path_len] = '\0';
  (void)edr_sha256_hex((const uint8_t *)r->script_snippet, strlen(r->script_snippet), snip_sha);
  (void)edr_sha256_hex((const uint8_t *)r->powershell_script_block,
                       strlen(r->powershell_script_block), block_sha);
  (void)edr_sha256_hex((const uint8_t *)norm_path, path_len, path_sha);
  char combined[448];
  int n = snprintf(combined, sizeof(combined), "%s|%s|%s|%s|%s",
                   snip_sha, block_sha, path_sha,
                   r->source_completeness, r->source_truncated_fields);
  size_t clen = (n > 0 && (size_t)n < sizeof(combined)) ? (size_t)n : strlen(combined);
  (void)edr_sha256_hex((const uint8_t *)combined, clen, content_sha);
  (void)edr_sha256_hex((const uint8_t *)r->detection_context, strlen(r->detection_context),
                       context_sha);
}

static int script_candidate_fold_eligible(const EdrBehaviorRecord *r) {
  if (!r || r->type != EDR_EVENT_SCRIPT_POWERSHELL) return 0;
  if (r->pid == 0u || r->process_start_key == 0u ||
      r->process_creation_filetime_100ns == 0u ||
      !r->endpoint_id[0] || !r->tenant_id[0]) {
    return 0;
  }
  if (evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0]) {
    return 0;
  }
  return 1;
}

static int script_candidate_fold_match_locked(const EdrBehaviorRecord *r,
                                              int64_t ts,
                                              const char *content_sha,
                                              const char *context_sha,
                                              const char *candidate_id) {
  uint32_t win_s = script_candidate_fold_window_s();
  if (win_s == 0u || !r || !content_sha || !context_sha) return 0;
  int64_t win_ns = (int64_t)win_s * 1000000000LL;
  for (size_t i = 0u; i < EDR_EVIDENCE_SCRIPT_FOLD_SLOTS; ++i) {
    ScriptCandidateFoldSlot *s = &s_script_fold[i];
    if (!s->used) continue;
    if (candidate_id && candidate_id[0] &&
        strcmp(s->candidate_id, candidate_id) == 0) {
      return 0;
    }
    if (s->pid != r->pid ||
        s->process_start_key != r->process_start_key ||
        s->process_creation_filetime_100ns != r->process_creation_filetime_100ns ||
        strcmp(s->endpoint_id, r->endpoint_id) != 0 ||
        strcmp(s->tenant_id, r->tenant_id) != 0 ||
        strcmp(s->content_sha256, content_sha) != 0 ||
        strcmp(s->context_sha256, context_sha) != 0) {
      continue;
    }
    if (ts >= s->first_ns && (ts - s->first_ns) <= win_ns) {
      s->last_ns = ts;
      s->folded_count++;
      return 1;
    }
  }
  return 0;
}

static void script_candidate_fold_admit_locked(const EdrBehaviorRecord *r,
                                               int64_t ts,
                                               const char *content_sha,
                                               const char *context_sha,
                                               const char *candidate_id) {
  if (script_candidate_fold_window_s() == 0u || !r ||
      !content_sha || !context_sha || !candidate_id || !candidate_id[0]) {
    return;
  }
  ScriptCandidateFoldSlot *target = NULL;
  for (size_t i = 0u; i < EDR_EVIDENCE_SCRIPT_FOLD_SLOTS; ++i) {
    ScriptCandidateFoldSlot *s = &s_script_fold[i];
    if (!s->used && !target) {
      target = s;
      continue;
    }
    if (s->used &&
        s->pid == r->pid &&
        s->process_start_key == r->process_start_key &&
        s->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
        strcmp(s->endpoint_id, r->endpoint_id) == 0 &&
        strcmp(s->tenant_id, r->tenant_id) == 0 &&
        strcmp(s->content_sha256, content_sha) == 0 &&
        strcmp(s->context_sha256, context_sha) == 0) {
      target = s;
      break;
    }
  }
  if (!target) {
    target = &s_script_fold[s_script_fold_next++ % EDR_EVIDENCE_SCRIPT_FOLD_SLOTS];
  }
  memset(target, 0, sizeof(*target));
  target->used = 1u;
  target->pid = r->pid;
  target->process_start_key = r->process_start_key;
  target->process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  target->first_ns = ts;
  target->last_ns = ts;
  target->folded_count = 0u;
  copy_s(target->endpoint_id, sizeof(target->endpoint_id), r->endpoint_id);
  copy_s(target->tenant_id, sizeof(target->tenant_id), r->tenant_id);
  copy_s(target->content_sha256, sizeof(target->content_sha256), content_sha);
  copy_s(target->context_sha256, sizeof(target->context_sha256), context_sha);
  copy_s(target->candidate_id, sizeof(target->candidate_id), candidate_id);
}

static uint32_t file_write_candidate_fold_window_s(void) {
  return env_u32_clamped("EDR_EVIDENCE_FILE_WRITE_CANDIDATE_FOLD_SEC", 60u, 0u, 300u);
}

static void file_write_candidate_fold_path_sha256(const char *path, char out[65]) {
  char norm[1024];
  size_t len = 0u;
  out[0] = '\0';
  if (path) {
    for (; path[len] && len + 1u < sizeof(norm); ++len) {
      norm[len] = edr_win_fold_path_ch(path[len]);
    }
  }
  norm[len] = '\0';
  (void)edr_sha256_hex((const uint8_t *)norm, len, out);
}

static int file_write_candidate_fold_eligible(const EdrBehaviorRecord *r,
                                              EvidenceContextFacts *facts,
                                              char *reason_out, size_t reason_cap) {
  if (reason_out && reason_cap > 0u) reason_out[0] = '\0';
  if (!r || (r->type != EDR_EVENT_FILE_WRITE && r->type != EDR_EVENT_FILE_READ)) return 0;
  if (r->pid == 0u || r->process_start_key == 0u ||
      r->process_creation_filetime_100ns == 0u ||
      !r->endpoint_id[0] || !r->tenant_id[0]) {
    return 0;
  }
  const char *path = edr_behavior_event_path(r);
  if (!path || !path[0]) return 0;
  if (evidence_has_priority_or_high_confidence_context(r, facts)) return 0;
  if (evidence_text_has_high_signal(r, facts)) return 0;
  if (evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0]) return 0;
  if (strstr(r->script_snippet, "ransom_counter=1") ||
      strstr(r->script_snippet, "ransom_note_burst=1") ||
      strstr(r->script_snippet, "canary")) {
    return 0;
  }
  EdrWindowsEventPolicy pol;
  memset(&pol, 0, sizeof(pol));
  edr_windows_event_policy_evaluate(r, &pol);
  if (!pol.should_persist) return 0;
  if (reason_out && reason_cap > 0u) {
    copy_s(reason_out, reason_cap, pol.reason[0] ? pol.reason : "policy_file_write");
  }
  return 1;
}

static int file_write_candidate_fold_match_locked(const EdrBehaviorRecord *r,
                                                  int64_t ts, uint64_t file_key,
                                                  const char *policy_reason,
                                                  const char *candidate_id) {
  uint32_t win_s = file_write_candidate_fold_window_s();
  if (win_s == 0u || !r || !policy_reason || !policy_reason[0]) return 0;
  char path_sha[65];
  file_write_candidate_fold_path_sha256(edr_behavior_event_path(r), path_sha);
  int64_t win_ns = (int64_t)win_s * 1000000000LL;
  for (size_t i = 0u; i < EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS; ++i) {
    FileWriteCandidateFoldSlot *s = &s_file_write_fold[i];
    if (!s->used) continue;
    if (candidate_id && candidate_id[0] &&
        strcmp(s->candidate_id, candidate_id) == 0) {
      return 0;
    }
    if (s->event_type != (uint32_t)r->type ||
        s->pid != r->pid ||
        s->process_start_key != r->process_start_key ||
        s->process_creation_filetime_100ns != r->process_creation_filetime_100ns ||
        s->file_key != file_key ||
        strcmp(s->endpoint_id, r->endpoint_id) != 0 ||
        strcmp(s->tenant_id, r->tenant_id) != 0 ||
        strcmp(s->policy_reason, policy_reason) != 0 ||
        strcmp(s->path_sha256, path_sha) != 0) {
      continue;
    }
    if (ts >= s->first_ns && (ts - s->first_ns) <= win_ns) {
      s->last_ns = ts;
      s->folded_count++;
      return 1;
    }
  }
  return 0;
}

static void file_write_candidate_fold_admit_locked(const EdrBehaviorRecord *r,
                                                   int64_t ts, uint64_t file_key,
                                                   const char *policy_reason,
                                                   const char *candidate_id) {
  if (file_write_candidate_fold_window_s() == 0u || !r ||
      !policy_reason || !policy_reason[0] || !candidate_id || !candidate_id[0]) {
    return;
  }
  char path_sha[65];
  file_write_candidate_fold_path_sha256(edr_behavior_event_path(r), path_sha);
  FileWriteCandidateFoldSlot *target = NULL;
  for (size_t i = 0u; i < EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS; ++i) {
    FileWriteCandidateFoldSlot *s = &s_file_write_fold[i];
    if (!s->used && !target) {
      target = s;
      continue;
    }
    if (s->used &&
        s->event_type == (uint32_t)r->type &&
        s->pid == r->pid &&
        s->process_start_key == r->process_start_key &&
        s->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
        s->file_key == file_key &&
        strcmp(s->endpoint_id, r->endpoint_id) == 0 &&
        strcmp(s->tenant_id, r->tenant_id) == 0 &&
        strcmp(s->policy_reason, policy_reason) == 0 &&
        strcmp(s->path_sha256, path_sha) == 0) {
      target = s;
      break;
    }
  }
  if (!target) {
    target = &s_file_write_fold[s_file_write_fold_next++ % EDR_EVIDENCE_FILE_WRITE_FOLD_SLOTS];
  }
  memset(target, 0, sizeof(*target));
  target->used = 1u;
  target->event_type = (uint32_t)r->type;
  target->pid = r->pid;
  target->process_start_key = r->process_start_key;
  target->process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  target->file_key = file_key;
  target->first_ns = ts;
  target->last_ns = ts;
  target->folded_count = 0u;
  copy_s(target->endpoint_id, sizeof(target->endpoint_id), r->endpoint_id);
  copy_s(target->tenant_id, sizeof(target->tenant_id), r->tenant_id);
  copy_s(target->path_sha256, sizeof(target->path_sha256), path_sha);
  copy_s(target->policy_reason, sizeof(target->policy_reason), policy_reason);
  copy_s(target->candidate_id, sizeof(target->candidate_id), candidate_id);
}
#endif

static int same_context_scope(const ContextWindowSlot *w,
                              const EdrBehaviorRecord *r) {
  if (!w || !r) {
    return 0;
  }
  if (w->endpoint_id[0] && r->endpoint_id[0] && strcmp(w->endpoint_id, r->endpoint_id) != 0) {
    return 0;
  }
  return strcmp(w->tenant_id, r->tenant_id) == 0;
}

/* A nominally ended window is preferred only when capacity requires replacing
 * an entry. Event time owns matching; monotonic age prevents a future source
 * timestamp from immediately aging out a newly admitted candidate. Keeping
 * entries until replacement still allows late events to match them. This is
 * not a claim that all late events have arrived or that replacement is lossless. */
static int context_window_nominally_ended(const ContextWindowSlot *w,
                                         int64_t event_time_ns, uint64_t mono_ns) {
  return w->pid != 0u && w->until_ns < event_time_ns &&
         w->until_ns >= w->from_ns && mono_ns >= w->created_mono_ns &&
         mono_ns - w->created_mono_ns >=
             (uint64_t)w->until_ns - (uint64_t)w->from_ns;
}

static int64_t context_window_until(int64_t now_ns) {
  uint32_t win_s = evidence_context_window_s();
  return now_ns > INT64_MAX - (int64_t)win_s * 1000000000LL ? INT64_MAX :
      now_ns + (int64_t)win_s * 1000000000LL;
}

#if defined(EDR_HAVE_SQLITE)
/* Keep the stored gap expression authoritative for both ordinary recovery and
 * its capacity-only record-size calculation. */
#define WINDOW_METADATA_GAP_SQL \
    "CASE WHEN ?3='' THEN context_window_gap_reason " \
    "WHEN ?3='activation_gap' OR substr(?3,1,15)='activation_gap+' THEN ?3 " \
    "WHEN context_window_gap_reason='activation_gap' OR substr(context_window_gap_reason,1,15)='activation_gap+' " \
    "THEN 'activation_gap+'||?3 ELSE ?3 END"

/* Queryable owner metadata is bounded by one candidate and two exact process
 * tuples. No payload copy, extra queue, or automatic upload is introduced. */
static int window_metadata_update(const char *id, const char *state,
                                  const char *spec, const char *gap, sqlite3_int64 floor_ms) {
#define WINDOW_METADATA_SET_SQL \
    "UPDATE p0_candidates SET context_window_state=?1," \
    "context_window_spec=CASE WHEN ?2 IS NULL THEN context_window_spec ELSE ?2 END," \
    "context_window_gap_reason=" WINDOW_METADATA_GAP_SQL
  /* Freeze the floor and activate the same owner in a single row change.
   * Recovery and interruption must never set or renew a frozen floor. */
  sqlite3_stmt *st = floor_ms ?
      cache_stmt_get(&s_cached_stmts.window_activate, WINDOW_METADATA_SET_SQL
          ",context_window_protect_until_active_ms=?5 "
          "WHERE candidate_id=?4 AND context_window_protect_until_active_ms=0;") :
      cache_stmt_get(&s_cached_stmts.window_meta_update, WINDOW_METADATA_SET_SQL
          " WHERE candidate_id=?4;");
#undef WINDOW_METADATA_SET_SQL
  const char *stage = "prepare";
  int rc = st ? SQLITE_OK : sqlite3_errcode(s_db);
  if (st) {
    stage = "bind";
    rc = sqlite3_bind_text(st, 1, state ? state : "", -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 2, spec, -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 3, gap ? gap : "", -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 4, id ? id : "", -1, SQLITE_TRANSIENT);
    if (rc == SQLITE_OK && floor_ms) rc = sqlite3_bind_int64(st, 5, floor_ms);
    if (rc == SQLITE_OK) {
      stage = "update";
      rc = sqlite3_step(st);
    }
  }
  int ok = rc == SQLITE_DONE && sqlite3_changes(s_db) == 1;
  if (!ok) {
    if (rc == SQLITE_DONE) {
      rc = SQLITE_NOTFOUND;
      set_error("window metadata update matched no owner");
    } else {
      /* Reset/rollback may overwrite the connection's error. Return the
       * typed cause as well as preserving it for startup diagnostics. */
      int extended = sqlite3_extended_errcode(s_db);
      char error[160];
      snprintf(error, sizeof(error), "window metadata %s failed (sqlite=%d): %.95s",
          stage, extended, sqlite3_errmsg(s_db));
      set_error(error);
      rc = extended;
    }
  }
  cache_stmt_release(st);
  return ok ? 0 : rc;
}

static int window_metadata_set(const char *id, const char *state,
                               const char *spec, const char *gap) {
  return window_metadata_update(id, state, spec, gap, 0);
}

/* A shorter SQLite record is not necessarily cheaper: crossing from overflow
 * storage back to local payload can require a new b-tree page. After both
 * existing FULL attempts, consume only a verified terminal execution plan as
 * JSON null plus whitespace. Preserve each TEXT serial-type varint width and
 * the combined data length, hence the existing record payload/header sizes.
 * No new state/format is introduced: terminal plans were already consumable.
 * This is not a guarantee of space (old appended defaults, indexes or triggers
 * can still allocate); the normal pager limit, commit and rollback remain final. */
static unsigned window_metadata_text_header(unsigned bytes) {
  unsigned serial = 13u + 2u * bytes, width = 1u;
  while (serial >= 128u) { serial >>= 7u; ++width; }
  return width;
}

static int window_metadata_set_same_size(const char *id, const char *state,
                                        const char *verified_spec, const char *gap) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(s_db, "PRAGMA encoding;", -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  if (rc != SQLITE_ROW) goto query_failed;
  const char *encoding = (const char *)sqlite3_column_text(st, 0);
  if (!encoding) { rc = sqlite3_errcode(s_db); goto query_failed; }
  int utf8 = !strcmp(encoding, "UTF-8");
  sqlite3_finalize(st); st = NULL;
  if (!utf8) {
    set_error("window size-preserving recovery requires UTF-8");
    /* This optional representation is inapplicable; keep the original FULL
     * eligible for the existing terminal-peer recovery path. */
    return SQLITE_FULL;
  }
  rc = sqlite3_prepare_v2(s_db, "SELECT context_window_state,context_window_spec,"
      "context_window_gap_reason," WINDOW_METADATA_GAP_SQL
      " FROM p0_candidates WHERE candidate_id=?4;", -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 3, gap, -1, SQLITE_TRANSIENT);
  if (rc == SQLITE_OK) rc = sqlite3_bind_text(st, 4, id, -1, SQLITE_TRANSIENT);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  if (rc != SQLITE_ROW && rc != SQLITE_DONE) goto query_failed;
  unsigned bytes[4] = {0}; int valid = rc == SQLITE_ROW;
  for (unsigned i = 0; valid && i < 4u; ++i) {
    if (sqlite3_column_type(st, (int)i) != SQLITE_TEXT) { valid = 0; break; }
    const char *text = (const char *)sqlite3_column_text(st, (int)i);
    if (!text) { rc = sqlite3_errcode(s_db); goto query_failed; }
    int size = sqlite3_column_bytes(st, (int)i);
    valid = size >= 0 && size <= 1024 && strlen(text) == (size_t)size;
    if (valid) bytes[i] = (unsigned)size;
  }
  if (valid) valid = !strcmp((const char *)sqlite3_column_text(st, 0), "active") &&
      !strcmp((const char *)sqlite3_column_text(st, 1), verified_spec) &&
      (!strcmp(state, "interrupted") || !strcmp(state, "expired"));
  sqlite3_finalize(st);
  if (!valid) {
    set_error("window size-preserving recovery owner unavailable or changed");
    return rc == SQLITE_ROW || rc == SQLITE_DONE ? SQLITE_MISMATCH : rc;
  }
  unsigned state_bytes = (unsigned)strlen(state);
  int size = (int)(bytes[0] + bytes[1] + bytes[2]) - (int)(state_bytes + bytes[3]);
  if (size < 4 || size > 1024 ||
      window_metadata_text_header(bytes[0]) != window_metadata_text_header(state_bytes) ||
      window_metadata_text_header(bytes[1]) != window_metadata_text_header((unsigned)size) ||
      window_metadata_text_header(bytes[2]) != window_metadata_text_header(bytes[3])) {
    set_error("window size-preserving recovery has no equal-size terminal plan");
    return SQLITE_FULL;
  }
  char consumed[1025];
  memcpy(consumed, "null", 4u); memset(consumed + 4u, ' ', (size_t)size - 4u); consumed[size] = '\0';
  return window_metadata_set(id, state, consumed, gap);
query_failed:
  {
    char error[160];
    if (rc == SQLITE_OK) rc = SQLITE_NOMEM;
    snprintf(error, sizeof(error), "window size-preserving recovery read sqlite=%d: %.90s", rc, sqlite3_errmsg(s_db));
    sqlite3_finalize(st); set_error(error); return rc;
  }
}

#undef WINDOW_METADATA_GAP_SQL

static unsigned window_plan_victim(const ContextWindowPlan *plan, const char *id) {
  for (unsigned i = 0; i < plan->victim_count; ++i)
    if (!strcmp(plan->victims[i], id)) return i;
  return plan->victim_count;
}

static int plan_context_window_slots(ContextWindowPlan *plan) {
  /* A future source time cannot prove that the inclusive observation interval
   * has ended locally. A delayed source cannot advance the interval either. */
  int64_t now_ns = now_unix_ns();
  if (plan->slots[0].from_ns < now_ns) now_ns = plan->slots[0].from_ns;
  uint64_t mono_now = edr_monotonic_ns();
  size_t start = s_context_window_next % EDR_EVIDENCE_CONTEXT_WINDOWS;
  for (unsigned n = 0; n < plan->count; ++n) {
    size_t empty = EDR_EVIDENCE_CONTEXT_WINDOWS;
    size_t ended = EDR_EVIDENCE_CONTEXT_WINDOWS;
    size_t non_alert = EDR_EVIDENCE_CONTEXT_WINDOWS;
    size_t alert = EDR_EVIDENCE_CONTEXT_WINDOWS;
    for (size_t i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
      if (n && i == plan->indexes[0]) continue;
      const ContextWindowSlot *w = &s_context_windows[i];
      if ((!w->pid || window_plan_victim(plan, w->candidate_id) < plan->victim_count) &&
          empty == EDR_EVIDENCE_CONTEXT_WINDOWS) empty = i;
      if (w->pid && context_window_nominally_ended(w, now_ns, mono_now) &&
          (ended == EDR_EVIDENCE_CONTEXT_WINDOWS || w->until_ns < s_context_windows[ended].until_ns)) ended = i;
    }
    if (empty == EDR_EVIDENCE_CONTEXT_WINDOWS && ended == EDR_EVIDENCE_CONTEXT_WINDOWS) {
      for (size_t offset = 0; offset < EDR_EVIDENCE_CONTEXT_WINDOWS; ++offset) {
        size_t i = (start + offset) % EDR_EVIDENCE_CONTEXT_WINDOWS;
        if (n && i == plan->indexes[0]) continue;
        const ContextWindowSlot *w = &s_context_windows[i];
        if (!w->is_alert_owner) {
          if (non_alert == EDR_EVIDENCE_CONTEXT_WINDOWS) non_alert = i;
        } else if (alert == EDR_EVIDENCE_CONTEXT_WINDOWS) {
          alert = i;
        }
      }
    }
    size_t index = empty != EDR_EVIDENCE_CONTEXT_WINDOWS ? empty :
        ended != EDR_EVIDENCE_CONTEXT_WINDOWS ? ended :
        non_alert != EDR_EVIDENCE_CONTEXT_WINDOWS ? non_alert : alert;
    const ContextWindowSlot *victim = &s_context_windows[index];
    if (victim->pid && window_plan_victim(plan, victim->candidate_id) == plan->victim_count) {
      /* Both roles share the durable bounds and activation clock. On expiry
       * preserve previous gaps and never claim absence of late events. */
      int expired = index == ended;
      plan->victim_expired[plan->victim_count] = (uint8_t)expired;
      copy_s(plan->victims[plan->victim_count++], sizeof(plan->victims[0]), victim->candidate_id);
      if (window_metadata_set(victim->candidate_id, expired ? "expired" : "interrupted",
              NULL, expired ? "" : "window_capacity_replaced") != 0) return -1;
    }
    plan->indexes[n] = index;
  }
  return 0;
}

static void publish_context_window_plan(const ContextWindowPlan *plan) {
  if (plan->promote_high_signal_id[0]) {
    for (unsigned i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
      ContextWindowSlot *w = &s_context_windows[i];
      if (w->pid && !strcmp(w->candidate_id, plan->promote_high_signal_id)) {
        w->is_routine = 0u;
        w->is_high_signal = 1u;
        if (plan->promote_alert_owner) {
          w->is_alert_owner = 1u;
          if (plan->promote_script_owner_kind &&
              w->pid == plan->promote_pid &&
              generation_equal(&w->generation, &plan->promote_generation)) {
            w->script_owner_kind = plan->promote_script_owner_kind;
          }
        }
      }
    }
  }
  for (unsigned i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
    ContextWindowSlot *w = &s_context_windows[i];
    if (!w->pid) continue;
    unsigned victim = window_plan_victim(plan, w->candidate_id);
    if (victim == plan->victim_count) continue;
    ++s_status.context_window_evictions;
    if (plan->victim_expired[victim])
      ++s_status.context_window_nominal_ended_replacements;
    else ++s_status.context_window_protected_replacements;
    memset(w, 0, sizeof(*w));
  }
  for (unsigned n = 0; n < plan->count; ++n) {
    s_context_windows[plan->indexes[n]] = plan->slots[n];
    s_context_window_next = (uint32_t)((plan->indexes[n] + 1u) % EDR_EVIDENCE_CONTEXT_WINDOWS);
  }
}

static unsigned count_active_routine_context_windows(
    const EdrBehaviorRecord *r, uint32_t pid,
    const EvidenceProcessGeneration *gen, int64_t event_time_ns,
    uint64_t mono_ns) {
  unsigned active = 0u;
  if (!r || !pid || !gen || !generation_bound(gen)) return 0u;
  for (size_t i = 0u; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
    const ContextWindowSlot *w = &s_context_windows[i];
    if (!w->pid || !w->is_routine) continue;
    if (w->pid != pid || !generation_equal(&w->generation, gen)) continue;
    if (strcmp(w->endpoint_id, r->endpoint_id) != 0 ||
        strcmp(w->tenant_id, r->tenant_id) != 0) {
      continue;
    }
    if (context_window_nominally_ended(w, event_time_ns, mono_ns)) continue;
    ++active;
  }
  return active;
}

static int window_json_u64(const cJSON *root, const char *key, uint64_t *out) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(root, key);
  if (!cJSON_IsString(value) || !value->valuestring || !value->valuestring[0]) return 0;
  const char *p = value->valuestring; uint64_t result = 0;
  for (; *p; ++p) {
    if (*p < '0' || *p > '9' || result > (UINT64_MAX - (unsigned)(*p - '0')) / 10u) return 0;
    result = result * 10u + (unsigned)(*p - '0');
  }
  *out = result; return 1;
}

static int window_spec_decode(const char *spec, const char *id, const char *endpoint,
                              const char *tenant, ContextWindowPlan *plan) {
  cJSON *root = cJSON_Parse(spec); uint64_t from = 0, until = 0, mono = 0;
  cJSON *roles = root ? cJSON_GetObjectItemCaseSensitive(root, "roles") : NULL;
  int ok = root && window_json_u64(root, "from_ns", &from) && from <= INT64_MAX && from > 0 &&
      window_json_u64(root, "until_ns", &until) && until <= INT64_MAX && until >= from &&
      window_json_u64(root, "created_mono_ns", &mono) &&
      cJSON_IsArray(roles) && cJSON_GetArraySize(roles) > 0 && cJSON_GetArraySize(roles) <= 2;
  for (int i = 0; ok && i < cJSON_GetArraySize(roles); ++i) {
    cJSON *role = cJSON_GetArrayItem(roles, i); uint64_t pid, key, creation;
    ok = window_json_u64(role, "pid", &pid) && pid > 0 && pid <= UINT32_MAX &&
        window_json_u64(role, "start_key", &key) && key > 0 &&
        window_json_u64(role, "creation", &creation) && creation > 0;
    if (!ok) break;
    ContextWindowSlot *w = &plan->slots[plan->count++];
    memset(w, 0, sizeof(*w)); w->pid = (uint32_t)pid;
    w->generation.process_start_key = key; w->generation.creation_filetime_100ns = creation;
    w->from_ns = (int64_t)from; w->until_ns = (int64_t)until; w->created_mono_ns = mono;
    copy_s(w->candidate_id, sizeof(w->candidate_id), id);
    copy_s(w->endpoint_id, sizeof(w->endpoint_id), endpoint); copy_s(w->tenant_id, sizeof(w->tenant_id), tenant);
  }
  cJSON_Delete(root); return ok ? 0 : -1;
}

static uint8_t script_owner_kind_from_fields(EdrEventType type,
                                               const char *process_name,
                                               const char *gen_source,
                                               const char *completeness,
                                               const char *truncated) {
  if (truncated && truncated[0]) {
    return 0u;
  }
  if (type == EDR_EVENT_PROCESS_CREATE) {
    if (!process_name ||
        (sqlite3_stricmp(process_name, "powershell.exe") != 0 &&
         sqlite3_stricmp(process_name, "pwsh.exe") != 0)) {
      return 0u;
    }
    if (!gen_source ||
        (strcmp(gen_source, "kernel_payload_live_telemetry") != 0 &&
         strcmp(gen_source, "target_live_telemetry") != 0)) {
      return 0u;
    }
    if (!completeness ||
        (strcmp(completeness, "COMPLETE") != 0 &&
         strcmp(completeness, "COALESCED") != 0)) {
      return 0u;
    }
    return 1u;
  }
  if (type == EDR_EVENT_SCRIPT_POWERSHELL) {
    if (!gen_source || strcmp(gen_source, "process_tree_cache_verified") != 0) {
      return 0u;
    }
    if (completeness && completeness[0] && strcmp(completeness, "COMPLETE") != 0) {
      return 0u;
    }
    return 2u;
  }
  return 0u;
}

static int sqlite_prepare_context_window(const EdrBehaviorRecord *r, const char *id,
                                         int existing, int activation_gap,
                                         int is_alert_context, ContextWindowPlan *plan,
                                         uint64_t base_ms, uint64_t created_mono_ns) {
  sqlite3_stmt *st = NULL; char state[32]; int64_t from, until;
  const int high_signal = evidence_is_high_signal_record(r, is_alert_context);
  const int routine = evidence_is_routine_non_alert_candidate(r, is_alert_context);
  st = cache_stmt_get(&s_cached_stmts.window_state_read,
      "SELECT context_window_state,event_time_ns,context_post_until_ns,"
      "context_window_protect_until_active_ms=0 "
      "FROM p0_candidates WHERE candidate_id=? AND local_retention_state='retained';");
  if (!st) return -1;
  bind_text(st, 1, id);
  if (sqlite3_step(st) != SQLITE_ROW) { cache_stmt_release(st); return -1; }
  copy_s(state, sizeof(state), (const char *)sqlite3_column_text(st, 0));
  from = sqlite3_column_int64(st, 1); until = sqlite3_column_int64(st, 2);
  int freeze_floor = sqlite3_column_int(st, 3);
  cache_stmt_release(st);
  /* An actual first alert can claim the remaining original interval when
   * the routine cap never admitted a window. Never restart a prior obligation. */
  if (plan->first_capped_alert) {
    int64_t now = now_unix_ns();
    if (!freeze_floor || strcmp(state, "interrupted") || from <= 0 || now < from || now >= until)
      return 0;
    uint64_t elapsed = (uint64_t)(now - from);
    uint64_t mono = edr_monotonic_ns();
    if (mono <= elapsed) return 0;
    created_mono_ns = mono - elapsed;
    activation_gap = 1;
  } else if (strcmp(state, "unknown") && strcmp(state, "identity_unresolved")) {
    if (!strcmp(state, "active") && high_signal) {
      copy_s(plan->promote_high_signal_id, sizeof(plan->promote_high_signal_id), id);
      if (is_alert_context) {
        plan->promote_alert_owner = 1u;
        plan->promote_pid = r->pid;
        (void)record_process_generation(r, &plan->promote_generation);
        plan->promote_script_owner_kind = script_owner_kind_from_fields(
            r->type, r->process_name, record_process_generation_source(r),
            r->source_completeness, r->source_truncated_fields);
        plan->promote_until_ns = until;
      }
    }
    return 0;
  }
  if (from <= 0 || until < from) return window_metadata_set(id, "interrupted", NULL, "invalid_window_bounds");
  if (existing && until < now_unix_ns()) return window_metadata_set(id, "expired", NULL, "legacy_window_expired");
  if (routine && r->pid) {
    EvidenceProcessGeneration subj_gen;
    if (record_process_generation(r, &subj_gen)) {
      uint64_t mono_now = edr_monotonic_ns();
      if (count_active_routine_context_windows(r, r->pid, &subj_gen, from, mono_now) >= 2u) {
        const char *cap_gap = activation_gap
            ? "activation_gap+window_capacity_replaced"
            : "window_capacity_replaced";
        return window_metadata_set(id, "interrupted", NULL, cap_gap);
      }
    }
  }
  cJSON *root = cJSON_CreateObject(), *roles = root ? cJSON_AddArrayToObject(root, "roles") : NULL;
  if (!created_mono_ns) created_mono_ns = edr_monotonic_ns();
  int ok = roles && manifest_add_u64_text(root, "from_ns", (uint64_t)from) &&
      manifest_add_u64_text(root, "until_ns", (uint64_t)until) &&
      manifest_add_u64_text(root, "created_mono_ns", created_mono_ns);
  const char *identity_gap = "";
  for (unsigned role = 0; ok && role < 2u; ++role) {
    EvidenceProcessGeneration gen; uint32_t pid = role ? r->ppid : r->pid;
    if (!(role ? record_parent_generation(r, &gen) : record_process_generation(r, &gen)) || !pid) {
      if (!role) identity_gap = "process_generation_unresolved";
      else if (!identity_gap[0] && edr_behavior_parent_pid_usable(r)) identity_gap = "parent_generation_unresolved";
      continue;
    }
    if (role && plan->count && pid == plan->slots[0].pid && generation_equal(&gen, &plan->slots[0].generation)) continue;
    cJSON *entry = cJSON_CreateObject();
    ok = entry && manifest_add_u64_text(entry, "pid", pid) &&
        manifest_add_u64_text(entry, "start_key", gen.process_start_key) &&
        manifest_add_u64_text(entry, "creation", gen.creation_filetime_100ns) && cJSON_AddItemToArray(roles, entry);
    if (!ok) { cJSON_Delete(entry); break; }
    ContextWindowSlot *w = &plan->slots[plan->count++]; memset(w, 0, sizeof(*w));
    w->pid = pid; w->generation = gen; w->from_ns = from; w->until_ns = until; w->created_mono_ns = created_mono_ns;
    w->is_routine = routine ? 1u : 0u;
    w->is_high_signal = high_signal ? 1u : 0u;
    w->is_alert_owner = is_alert_context ? 1u : 0u;
    w->script_owner_kind = (role == 0u && is_alert_context)
        ? script_owner_kind_from_fields(
              r->type, r->process_name, record_process_generation_source(r),
              r->source_completeness, r->source_truncated_fields)
        : 0u;
    copy_s(w->candidate_id, sizeof(w->candidate_id), id); copy_s(w->endpoint_id, sizeof(w->endpoint_id), r->endpoint_id);
    copy_s(w->tenant_id, sizeof(w->tenant_id), r->tenant_id);
  }
  if (!ok) { cJSON_Delete(root); set_error("window obligation allocation failed"); return -1; }
  if (!plan->count) { cJSON_Delete(root); return window_metadata_set(id, "identity_unresolved", NULL, "process_generation_unresolved"); }
  char *spec = cJSON_PrintUnformatted(root); cJSON_Delete(root);
  /* First activation grants one full active-time residence even on delayed
   * promotion. The immutable event-time cutoff still controls attribution.
   * Clock jumps must never shorten the minimum residence. */
  uint64_t duration_ms = ((uint64_t)until - (uint64_t)from) / 1000000u;
  if (!duration_ms || base_ms > (uint64_t)INT64_MAX - duration_ms) {
    cJSON_free(spec); return -1;
  }
  sqlite3_int64 floor_ms = freeze_floor ?
      (sqlite3_int64)(base_ms + duration_ms) : 0;
  const char *gap = identity_gap[0] ? identity_gap : plan->first_capped_alert ?
      "window_capacity_replaced" : existing ? "legacy_activation_gap" : "";
  char combined_gap[80];
  if (activation_gap) {
    snprintf(combined_gap, sizeof(combined_gap), "activation_gap%s%s", gap[0] ? "+" : "", gap);
    gap = combined_gap;
  }
  int rc = spec && strlen(spec) <= 1024u ?
      window_metadata_update(id, "active", spec, gap, floor_ms) : -1;
  cJSON_free(spec);
  return rc ? rc : plan_context_window_slots(plan);
}

/* A fresh verified handle to the exact generation is stronger than a boot
 * timestamp guess. A restarted OS or reused PID cannot satisfy this tuple.
 * Unsupported platforms preserve evidence and explicitly interrupt recovery. */
static int window_live_generation_matches(const ContextWindowSlot *w) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_window_recovery_identity >= 0) return s_test_window_recovery_identity;
#endif
#if defined(_WIN32)
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, w->pid);
  if (!process) return 0;
  EdrLiveProcessGeneration live;
  FILETIME created, exited, kernel, user;
  int ok = edr_process_generation_query_live(process, &live, NULL, 0) && live.pid == w->pid &&
      live.process_start_key == w->generation.process_start_key &&
      live.creation_filetime_100ns == w->generation.creation_filetime_100ns &&
      GetProcessTimes(process, &created, &exited, &kernel, &user) &&
      /* A retained handle keeps an exited process's exact tuple queryable. */
      !exited.dwHighDateTime && !exited.dwLowDateTime &&
      ((((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime) == live.creation_filetime_100ns);
  CloseHandle(process); return ok;
#else
  (void)w; return 0;
#endif
}

static int sqlite_window_recovery_checkpoint(void) {
  if (!sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES)) return -1;
  int rc = sqlite3_wal_checkpoint_v2(s_db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL);
  if (rc == SQLITE_BUSY) {
    /* Recovery metadata is already committed. A pinned reader may keep its
     * WAL, but must not make protected committed evidence unreadable. Runtime
     * admission continues to account that WAL and can refuse optional writes. */
    set_error("window recovery checkpoint deferred by active reader; committed evidence remains readable");
    return 0;
  }
  return rc == SQLITE_OK ? 0 : sqlite_maintenance_error("window recovery checkpoint", rc);
}

enum { WINDOW_RECOVERY_TERMINAL_FULL = 1, WINDOW_RECOVERY_STOP_AT_LIVE = 2 };

/* A double FULL may be deferred only for an independently verified terminal
 * owner, after the existing retry and a confirmed rollback. */
static int sqlite_recover_one_window(const char *id, const char *endpoint,
    const char *tenant, const char *spec, int bounded, int terminal_only,
    const char *prior_error, int is_routine, int is_high_signal,
    int is_alert_owner, uint8_t cand_script_kind, uint32_t cand_pid,
    uint64_t cand_start_key, uint64_t cand_birth) {
  ContextWindowPlan plan = {0}; const char *state = "active", *gap = "service_restart_gap";
  int decoded = bounded && window_spec_decode(spec, id, endpoint, tenant, &plan) == 0;
  if (!decoded) {
    state = "interrupted"; gap = "invalid_window_metadata";
  } else {
    for (unsigned i = 0; i < plan.count; ++i) {
      plan.slots[i].is_routine = is_routine ? 1u : 0u;
      plan.slots[i].is_high_signal = is_high_signal ? 1u : 0u;
      plan.slots[i].is_alert_owner = is_alert_owner ? 1u : 0u;
      plan.slots[i].script_owner_kind =
          (is_alert_owner && cand_script_kind &&
           plan.slots[i].pid == cand_pid &&
           plan.slots[i].generation.process_start_key == cand_start_key &&
           plan.slots[i].generation.creation_filetime_100ns == cand_birth)
              ? cand_script_kind
              : 0u;
      plan.slots[i].post_refs_written = 0u;
      if (edr_monotonic_ns() < plan.slots[i].created_mono_ns) { state = "interrupted"; gap = "monotonic_clock_reset"; break; }
      if (context_window_nominally_ended(&plan.slots[i], now_unix_ns(), edr_monotonic_ns())) { state = "expired"; gap = "restart_after_window"; break; }
      if (!window_live_generation_matches(&plan.slots[i])) { state = "interrupted"; gap = "live_generation_unverified"; break; }
    }
  }
  const int terminal = decoded && strcmp(state, "active") != 0;
  if (terminal_only && !terminal) return WINDOW_RECOVERY_STOP_AT_LIVE;
  int retry_rc = SQLITE_OK, sized_retry = 0;
  if (!sqlite_database_write_allow(16384u) || exec_sql("BEGIN IMMEDIATE;") != 0) {
    set_error("window recovery metadata capacity unavailable; owner preserved"); return -1;
  }
  int metadata_rc = window_metadata_set(id, state, NULL, gap);
  if (metadata_rc != 0) {
    sqlite_rollback_silent();
    /* A full compatible store can have no page for a longer state/gap.
     * Only a verified, now-terminal execution plan may be consumed. The
     * frozen time bounds/floor and every evidence payload/ref remain intact.
     * A live plan that cannot persist its restart gap is explicitly refused,
     * just as bounded slot replacement interrupts a window; never publish
     * it as recovered. Invalid plans remain available for diagnosis.
     * This is one retry on startup FULL, not normal ingestion work. */
    if ((metadata_rc & 0xff) != SQLITE_FULL || !decoded) return -1;
    if (!sqlite3_get_autocommit(s_db)) {
      set_error("window recovery SQLITE_FULL rollback unconfirmed; owner preserved");
      return -1;
    }
    if (!strcmp(state, "active")) {
      state = "interrupted";
      gap = "window_capacity_replaced";
    }
    if (!sqlite_database_write_allow(16384u) || exec_sql("BEGIN IMMEDIATE;") != 0)
      goto recovery_failed;
    retry_rc = window_metadata_set(id, state, "", gap);
    if (retry_rc != 0) {
      if ((retry_rc & 0xff) != SQLITE_FULL) goto recovery_failed;
      sqlite_rollback_silent();
      if (!sqlite3_get_autocommit(s_db)) {
        set_error("window recovery second SQLITE_FULL rollback unconfirmed; owner preserved");
        goto recovery_failed;
      }
      sized_retry = 1;
      if (!sqlite_database_write_allow(16384u) || exec_sql("BEGIN IMMEDIATE;") != 0 ||
          (retry_rc = window_metadata_set_same_size(id, state, spec, gap)) != 0)
        goto recovery_failed;
    }
  }
  if ((!strcmp(state, "active") && plan_context_window_slots(&plan) != 0) ||
      exec_sql("COMMIT;") != 0) goto recovery_failed;
  if (metadata_rc != 0) set_error(prior_error);
  if (!strcmp(state, "active")) publish_context_window_plan(&plan);
  return 0;
recovery_failed:
  {
    char retry_error[sizeof(s_status.last_error)];
    copy_s(retry_error, sizeof(retry_error), s_status.last_error);
    sqlite_rollback_silent();
    if ((metadata_rc & 0xff) == SQLITE_FULL) {
      char error[160];
      snprintf(error, sizeof(error), "window recovery first sqlite=%d FULL; %s: %.80s",
          metadata_rc, sized_retry ? "retry sqlite=13; sized retry" : "retry", retry_error);
      set_error(error);
    }
    if (terminal && (retry_rc & 0xff) == SQLITE_FULL && sqlite3_get_autocommit(s_db))
      return WINDOW_RECOVERY_TERMINAL_FULL;
    return -1;
  }
}

static uint64_t sqlite_col_u64_text(sqlite3_stmt *st, int col) {
  const char *s = (const char *)sqlite3_column_text(st, col);
  if (!s || !s[0]) return 0u;
  uint64_t v = 0u;
  for (; *s; ++s) {
    if (*s < '0' || *s > '9' || v > (UINT64_MAX - (unsigned)(*s - '0')) / 10u) return 0u;
    v = v * 10u + (unsigned)(*s - '0');
  }
  return v;
}

static int sqlite_recover_context_windows(void) {
  /* The active partial index is bounded by the existing 256-slot allocation.
   * Load one row per short transaction; never hold a reader during live I/O. */
  char cursor[160] = "";
  char resume[sizeof(cursor)] = "", first_error[sizeof(s_status.last_error)] = "";
  char prior_error[sizeof(s_status.last_error)];
  copy_s(prior_error, sizeof(prior_error), s_status.last_error);
  int changed = 0, advanced = 0, retrying = 0;
  for (unsigned n = 0; n < EDR_EVIDENCE_CONTEXT_WINDOWS; ++n) {
    sqlite3_stmt *st = NULL; char id[160], endpoint[48], tenant[64], spec[1025];
    if (sqlite3_prepare_v2(s_db,
        "SELECT candidate_id,endpoint_id,tenant_id,context_window_spec,"
        "type,cmdline,detection_context,alert_context_protect_until_active_ms,"
        "process_name,process_generation_source,source_completeness,"
        "source_truncated_fields,pid,process_start_key,process_creation_filetime_100ns "
        "FROM p0_candidates WHERE context_window_state='active' AND candidate_id>? "
        "AND local_retention_state='retained' ORDER BY candidate_id LIMIT 1;", -1, &st, NULL) != SQLITE_OK) {
      set_error(first_error[0] ? first_error : sqlite3_errmsg(s_db));
      return -1;
    }
    bind_text(st, 1, cursor); int step = sqlite3_step(st);
    if (step == SQLITE_DONE) {
      sqlite3_finalize(st);
      if (first_error[0] && !retrying) {
        if (!advanced) { set_error(first_error); return -1; }
        copy_s(cursor, sizeof(cursor), resume);
        retrying = 1;
        continue;
      }
      /* Do not let recovery-only WAL allocation falsely turn an otherwise
       * full, compatible store into a new capacity retirement request. */
      return changed ? sqlite_window_recovery_checkpoint() : 0;
    }
    if (step != SQLITE_ROW) {
      set_error(first_error[0] ? first_error : sqlite3_errmsg(s_db));
      sqlite3_finalize(st);
      return -1;
    }
    copy_s(id, sizeof(id), (const char *)sqlite3_column_text(st, 0));
    copy_s(endpoint, sizeof(endpoint), (const char *)sqlite3_column_text(st, 1));
    copy_s(tenant, sizeof(tenant), (const char *)sqlite3_column_text(st, 2));
    const char *raw = (const char *)sqlite3_column_text(st, 3);
    int bounded = raw && strlen(raw) <= 1024u;
    copy_s(spec, sizeof(spec), bounded ? raw : "");
    EdrEventType cand_type = (EdrEventType)sqlite3_column_int(st, 4);
    const char *cmdline = (const char *)sqlite3_column_text(st, 5);
    const char *det_ctx = (const char *)sqlite3_column_text(st, 6);
    sqlite3_int64 alert_protect = sqlite3_column_int64(st, 7);
    int rec_high_signal = alert_protect > 0 ||
        evidence_context_json_has_priority(det_ctx) ||
        evidence_fields_have_high_signal(cmdline, "", det_ctx, NULL) ||
        cand_type == EDR_EVENT_PROTOCOL_SHELLCODE ||
        cand_type == EDR_EVENT_WEBSHELL_DETECTED ||
        cand_type == EDR_EVENT_PMFE_SCAN_RESULT ||
        cand_type == EDR_EVENT_BEHAVIOR_ONNX_ALERT ||
        cand_type == EDR_EVENT_LOG_CLEARED ||
        cand_type == EDR_EVENT_DEFENDER_ALERT;
    int rec_routine = alert_protect <= 0 &&
        !evidence_context_json_has_priority(det_ctx) &&
        !evidence_fields_have_high_signal(cmdline, "", det_ctx, NULL) &&
        !evidence_is_non_routine_candidate_type(cand_type);
    const char *rec_proc = (const char *)sqlite3_column_text(st, 8);
    const char *rec_gen_src = (const char *)sqlite3_column_text(st, 9);
    const char *rec_comp = (const char *)sqlite3_column_text(st, 10);
    const char *rec_trunc = (const char *)sqlite3_column_text(st, 11);
    uint32_t rec_pid = (uint32_t)sqlite3_column_int64(st, 12);
    uint64_t rec_start_key = sqlite_col_u64_text(st, 13);
    uint64_t rec_birth = sqlite_col_u64_text(st, 14);
    uint8_t rec_script_kind = (alert_protect > 0)
        ? script_owner_kind_from_fields(cand_type, rec_proc, rec_gen_src, rec_comp, rec_trunc)
        : 0u;
    sqlite3_finalize(st);
    int terminal_only = first_error[0] && !retrying;
    int rc = sqlite_recover_one_window(id, endpoint, tenant, spec, bounded,
        terminal_only, prior_error, rec_routine, rec_high_signal,
        alert_protect > 0, rec_script_kind, rec_pid, rec_start_key, rec_birth);
    if (rc == WINDOW_RECOVERY_TERMINAL_FULL && !retrying) {
      /* Keep the predecessor, so the blocked owner is included on retry.
       * Only terminal peers may advance here. Committed peers leave the
       * active index; live plans are never published twice or out of order. */
      if (!first_error[0]) {
        copy_s(resume, sizeof(resume), cursor);
        copy_s(first_error, sizeof(first_error), s_status.last_error);
      }
      set_error(prior_error);
    } else if (rc == 0) {
      changed = 1;
      if (terminal_only) advanced = 1;
    } else {
      if (rc == WINDOW_RECOVERY_STOP_AT_LIVE || rc == WINDOW_RECOVERY_TERMINAL_FULL) {
        set_error(first_error);
      } else if (first_error[0]) {
        char error[sizeof(s_status.last_error)];
        snprintf(error, sizeof(error), "window recovery first sqlite=%d FULL; later: %.80s",
                 SQLITE_FULL, s_status.last_error);
        set_error(error);
      }
      return -1;
    }
    copy_s(cursor, sizeof(cursor), id);
  }
  /* Every inspection and the single revisit spend the original slot budget. */
  if (first_error[0] && !retrying) { set_error(first_error); return -1; }
  sqlite3_stmt *remaining = NULL;
  int ok = sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_candidates WHERE context_window_state='active' "
      "AND candidate_id>? LIMIT 1;", -1, &remaining, NULL) == SQLITE_OK;
  if (ok) { bind_text(remaining, 1, cursor); ok = sqlite3_step(remaining) == SQLITE_DONE; }
  sqlite3_finalize(remaining);
  if (!ok) set_error("window recovery exceeded bounded owner set; evidence preserved");
  return ok ? (changed ? sqlite_window_recovery_checkpoint() : 0) : -1;
}
#endif

/* One post-context record can belong to several distinct committed candidates.
 * The fixed 256-slot table is intentionally multi-keyed by candidate+process
 * generation. Replacement counters distinguish nominally ended entries from
 * entries still protected by event time or monotonic age. Neither category
 * proves the number of missing events; late-event completeness is bounded. */
static uint32_t context_window_matches(const EdrBehaviorRecord *r, int64_t now_ns,
                                       char candidate_ids[][160], uint32_t cap) {
  EvidenceProcessGeneration generation;
  EvidenceProcessGeneration parent_generation;
  int have_generation = record_process_generation(r, &generation);
  int have_parent_generation = record_parent_generation(r, &parent_generation);
  uint32_t count = 0u;
  if (!r || !candidate_ids || cap == 0u || (!have_generation && !have_parent_generation)) {
    return 0u;
  }
  const int is_ps_script = (r->type == EDR_EVENT_SCRIPT_POWERSHELL);
  if (is_ps_script &&
      (!have_generation || !r->pid || !generation.process_start_key ||
       !generation.creation_filetime_100ns ||
       strcmp(r->process_generation_source, "process_tree_cache_verified") != 0)) {
    return 0u;
  }
  for (size_t i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; i++) {
    ContextWindowSlot *w = &s_context_windows[i];
    if (w->pid == 0u || w->from_ns > now_ns || w->until_ns < now_ns ||
        !same_context_scope(w, r)) {
      continue;
    }
    if (is_ps_script) {
      if (w->pid != r->pid || !generation_equal(&w->generation, &generation)) {
        continue;
      }
      int ok = 0;
      if (w->is_alert_owner && w->script_owner_kind == 1u) {
        ok = (r->ps4104_ticket != 0u || p0_script_delay_override_active());
      } else if (w->is_alert_owner && w->script_owner_kind == 2u) {
        ok = r->script_snippet[0] != '\0';
      } else if (!w->is_alert_owner || w->script_owner_kind == 0u) {
        ok = w->is_high_signal && !r->source_truncated_fields[0] &&
             (!r->source_completeness[0] || !strcmp(r->source_completeness, "COMPLETE")) &&
             r->script_snippet[0] != '\0' &&
             (evidence_has_priority_or_high_confidence_context(r, NULL) ||
              evidence_text_has_high_signal(r, NULL));
      }
      if (!ok) {
        continue;
      }
    } else if (!((have_generation && w->pid == r->pid && generation_equal(&w->generation, &generation)) ||
                 (have_parent_generation && w->pid == r->ppid &&
                  generation_equal(&w->generation, &parent_generation)))) {
      continue;
    }
    if (!w->candidate_id[0]) {
      continue;
    }
    int duplicate = 0;
    for (uint32_t n = 0u; n < count; ++n) {
      if (strncmp(candidate_ids[n], w->candidate_id, sizeof(w->candidate_id)) == 0) {
        duplicate = 1;
        break;
      }
    }
    if (!duplicate && count < cap) {
      copy_s(candidate_ids[count], sizeof(candidate_ids[count]), w->candidate_id);
      count++;
    }
  }
  return count;
}

static int ring_related_to_record(const RingSlot *s, const EdrBehaviorRecord *r,
                                  ContextRingRelation *relation) {
  if (!s || !s->used || !r) {
    return 0;
  }
  if (s->endpoint_id[0] && r->endpoint_id[0] && strcmp(s->endpoint_id, r->endpoint_id) != 0) {
    return 0;
  }
  if (strcmp(s->tenant_id, r->tenant_id) != 0) {
    return 0;
  }
  if (!relation->initialized) {
    relation->subject_known = record_process_generation(r, &relation->subject);
    relation->parent_known = record_parent_generation(r, &relation->parent);
    relation->initialized = 1;
  }
  if (relation->subject_known && s->pid == r->pid && generation_equal(&s->generation, &relation->subject)) {
    return 1;
  }
  if (relation->subject_known && s->ppid == r->pid &&
      generation_equal(&s->parent_generation, &relation->subject)) {
    return 1;
  }
  if (relation->parent_known && s->pid == r->ppid &&
      generation_equal(&s->generation, &relation->parent)) {
    return 1;
  }
  if (relation->parent_known && s->ppid == r->ppid &&
      generation_equal(&s->parent_generation, &relation->parent)) {
    return 1;
  }
  return 0;
}

static uint32_t context_before_count(const EdrBehaviorRecord *r, int64_t now_ns,
                                     int64_t until_ns, int *activation_gap) {
  uint32_t win_s = evidence_context_window_s();
  int64_t cutoff = now_ns - (int64_t)win_s * 1000000000LL;
  uint32_t count = 0;
  ContextRingRelation relation = {0};
  *activation_gap = 0;
  for (uint32_t i = 0; i < pre_context_slots(); i++) {
    const RingSlot *s = pre_context_at(i, NULL);
    if (!s->used) {
      continue;
    }
    if (s->event_time_ns < cutoff || s->event_time_ns > until_ns) {
      continue;
    }
    if (ring_related_to_record(s, r, &relation)) {
      if (s->event_time_ns <= now_ns) count++;
      /* The compact hot ring lacks a source event id. These already observed
       * post-time records cannot be safely manufactured into durable facts.
       * Report the gap in this same pass; an empty gap does not prove coverage
       * of records already evicted or filtered before activation. */
      else *activation_gap = 1;
    }
  }
  return count;
}

static void promote_context_before_window(const EdrBehaviorRecord *r, int64_t now_ns) {
  uint32_t win_s = evidence_context_window_s();
  int64_t cutoff = now_ns - (int64_t)win_s * 1000000000LL;
  uint32_t pos = s_context_ring_pos;
  ContextRingRelation relation = {0};
  for (uint32_t i = 0; i < EDR_EVIDENCE_CONTEXT_RING_SLOTS; i++) {
    const RingSlot *s = &s_context_ring[(pos + EDR_EVIDENCE_CONTEXT_RING_SLOTS - 1u - i) %
                                        EDR_EVIDENCE_CONTEXT_RING_SLOTS];
    if (!s->used) {
      continue;
    }
    if (s->event_time_ns < cutoff || s->event_time_ns > now_ns) {
      continue;
    }
    if (!ring_related_to_record(s, r, &relation)) continue;
    char *source = s_ring_file_source[s_ring_pos % EDR_EVIDENCE_RING_SLOTS];
    if (s->type == EDR_EVENT_FILE_WRITE)
      copy_s(source, EDR_BR_ID_LEN, s_context_details[s - s_context_ring].runtime.source);
    else source[0] = 0;
    if (ring_copy_to(s_ring, EDR_EVIDENCE_RING_SLOTS, &s_ring_pos, s)) s_status.ring_evictions++;
  }
}

/* The trigger already owns its bundle; it is not its own post-context.
 * Filter by the resolved owner, which can differ from the incoming source key. */
static uint32_t context_exclude_trigger_owner(char ids[][160], uint32_t count,
                                               const char *owner) {
  uint32_t kept = 0;
  for (uint32_t i = 0; i < count; ++i) {
    if (!strcmp(ids[i], owner)) continue;
    if (kept != i) copy_s(ids[kept], sizeof(ids[kept]), ids[i]);
    ++kept;
  }
  return kept;
}

static void dns_resolution_observe_locked(const EdrBehaviorRecord *r, int64_t ts) {
  if (!r || r->type != EDR_EVENT_NET_DNS_QUERY || !r->dns_query[0] ||
      !r->event_id[0] || !r->pid || !r->process_start_key ||
      !r->process_creation_filetime_100ns || ts <= 0) {
    return;
  }
  const char *ans = strstr(r->operation_evidence, "dns_answers=");
  if (!ans) return;
  ans += sizeof("dns_answers=") - 1u;
  const char *end = strchr(ans, ' ');
  size_t len = end ? (size_t)(end - ans) : strlen(ans);
  char buf[384];
  if (len >= sizeof(buf)) len = sizeof(buf) - 1u;
  memcpy(buf, ans, len);
  buf[len] = '\0';
  const char *p = buf;
  while (*p) {
    while (*p == ',') ++p;
    if (!*p) break;
    const char *sep = strchr(p, ',');
    size_t ip_len = sep ? (size_t)(sep - p) : strlen(p);
    if (ip_len > 0u && ip_len < 64u) {
      DnsResolutionSlot *s = &s_dns_resolutions[s_dns_resolution_next++ % EDR_DNS_RESOLUTION_SLOTS];
      memset(s, 0, sizeof(*s));
      s->used = 1u;
      s->pid = r->pid;
      s->process_start_key = r->process_start_key;
      s->creation_filetime_100ns = r->process_creation_filetime_100ns;
      s->query_time_ns = ts;
      s->expires_ns = ts <= INT64_MAX - EDR_DNS_RESOLUTION_TTL_NS ? ts + EDR_DNS_RESOLUTION_TTL_NS : INT64_MAX;
      copy_s(s->tenant_id, sizeof(s->tenant_id), r->tenant_id);
      copy_s(s->endpoint_id, sizeof(s->endpoint_id), r->endpoint_id);
      memcpy(s->ip, p, ip_len);
      s->ip[ip_len] = '\0';
      copy_s(s->domain, sizeof(s->domain), r->dns_query);
      copy_s(s->query_event_id, sizeof(s->query_event_id), r->event_id);
    }
    if (!sep) break;
    p = sep + 1;
  }
}

#if defined(EDR_HAVE_SQLITE)
static uint64_t evidence_fnv1a64_bytes(uint64_t h, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  for (size_t i = 0u; i < len; ++i) {
    h ^= (uint64_t)p[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

static uint64_t evidence_fnv1a64_str(uint64_t h, const char *s) {
  if (!s) s = "";
  size_t len = strlen(s);
  h = evidence_fnv1a64_bytes(h, &len, sizeof(len));
  return len ? evidence_fnv1a64_bytes(h, s, len) : h;
}

static int64_t post_file_dedup_window_ns(void) {
  uint32_t sec = env_u32_clamped("EDR_EVIDENCE_POST_FILE_DEDUP_SEC", 10u, 0u, 300u);
  return (int64_t)sec * 1000000000LL;
}

static uint64_t post_file_dedup_candidate_hash(const char *tenant_id,
                                               const char *endpoint_id,
                                               const char *candidate_id) {
  uint64_t h = UINT64_C(14695981039346656037);
  h = evidence_fnv1a64_str(h, tenant_id);
  h = evidence_fnv1a64_str(h, endpoint_id);
  h = evidence_fnv1a64_str(h, candidate_id);
  return h;
}

static int post_file_dedup_build_base_key(const EdrBehaviorRecord *r,
                                          uint64_t effective_file_key,
                                          PostFileDedupSlot *out) {
  if (!r || !out) {
    return 0;
  }
  if (r->type != EDR_EVENT_FILE_WRITE) {
    return 0;
  }
  if (effective_file_key == 0u || !r->pid || !r->file_path[0]) {
    return 0;
  }
  if (evidence_has_priority_or_high_confidence_context(r, NULL) ||
      evidence_text_has_high_signal(r, NULL) ||
      evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor != 0u ||
      r->collector_evidence_gate[0] != '\0' ||
      r->ransom_content_sampled != 0u ||
      strstr(r->script_snippet, "ransom_counter=1") != NULL ||
      strstr(r->script_snippet, "ransom_note_burst=1") != NULL ||
      strstr(r->script_snippet, "canary") != NULL) {
    return 0;
  }
  char norm_path[sizeof(r->file_path)];
  if (evidence_normalize_abs_path(r->file_path, 0, norm_path, sizeof(norm_path)) != 0) {
    return 0;
  }
  uint64_t ph = evidence_fnv1a64_str(UINT64_C(14695981039346656037), norm_path);
  memset(out, 0, sizeof(*out));
  out->used = 1u;
  out->pid = r->pid;
  out->process_start_key = r->process_start_key;
  out->creation_filetime_100ns = r->process_creation_filetime_100ns;
  out->event_type = (uint32_t)r->type;
  out->file_key = effective_file_key;
  out->path_hash = ph;
  return 1;
}

static int post_file_dedup_key_equal(const PostFileDedupSlot *a,
                                     const PostFileDedupSlot *b) {
  return a->used && b->used &&
         a->pid == b->pid &&
         a->process_start_key == b->process_start_key &&
         a->creation_filetime_100ns == b->creation_filetime_100ns &&
         a->event_type == b->event_type &&
         a->file_key == b->file_key &&
         a->path_hash == b->path_hash &&
         a->candidate_id_hash == b->candidate_id_hash;
}

static int post_file_dedup_hit_locked(const PostFileDedupSlot *key, int64_t ts) {
  int64_t win_ns = post_file_dedup_window_ns();
  if (!key || !key->used || ts <= 0 || win_ns <= 0) {
    return 0;
  }
  for (size_t i = 0u; i < EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS; ++i) {
    const PostFileDedupSlot *s = &s_post_file_dedup[i];
    if (!post_file_dedup_key_equal(s, key)) {
      continue;
    }
    return ts >= s->first_seen_ns &&
           (uint64_t)(ts - s->first_seen_ns) <= (uint64_t)win_ns;
  }
  return 0;
}

static void post_file_dedup_record_locked(const PostFileDedupSlot *key, int64_t ts) {
  int64_t win_ns = post_file_dedup_window_ns();
  if (!key || !key->used || ts <= 0 || win_ns <= 0) {
    return;
  }
  size_t empty_idx = EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS;
  size_t expired_idx = EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS;
  for (size_t i = 0u; i < EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS; ++i) {
    PostFileDedupSlot *s = &s_post_file_dedup[i];
    if (!s->used) {
      if (empty_idx == EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS) empty_idx = i;
      continue;
    }
    if (post_file_dedup_key_equal(s, key)) {
      if (ts > s->first_seen_ns) {
        s->first_seen_ns = ts;
      }
      return;
    }
    if (expired_idx == EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS &&
        ts >= s->first_seen_ns &&
        (uint64_t)(ts - s->first_seen_ns) > (uint64_t)win_ns) {
      expired_idx = i;
    }
  }
  size_t idx = empty_idx != EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS ? empty_idx :
      expired_idx != EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS ? expired_idx :
      (s_post_file_dedup_next++ % EDR_EVIDENCE_POST_FILE_DEDUP_SLOTS);
  s_post_file_dedup[idx] = *key;
  s_post_file_dedup[idx].first_seen_ns = ts;
}

static int64_t post_net_dedup_window_ns(void) {
  uint32_t sec = env_u32_clamped("EDR_EVIDENCE_POST_NET_DEDUP_SEC", 10u, 0u, 300u);
  return (int64_t)sec * 1000000000LL;
}

static uint64_t evidence_fnv1a64_lower_str(uint64_t h, const char *s) {
  if (!s) s = "";
  size_t len = strlen(s);
  h = evidence_fnv1a64_bytes(h, &len, sizeof(len));
  for (size_t i = 0u; i < len; ++i) {
    uint8_t c = (uint8_t)tolower((unsigned char)s[i]);
    h = evidence_fnv1a64_bytes(h, &c, 1u);
  }
  return h;
}

static uint64_t post_net_dedup_endpoint_hash(const EdrBehaviorRecord *r) {
  static const uint8_t sep = 0x1fu;
  uint64_t h = UINT64_C(14695981039346656037);
  h = evidence_fnv1a64_lower_str(h, r->net_dst);
  h = evidence_fnv1a64_bytes(h, &sep, 1u);
  h = evidence_fnv1a64_lower_str(h, r->dns_query);
  h = evidence_fnv1a64_bytes(h, &sep, 1u);
  h = evidence_fnv1a64_lower_str(h, r->net_proto);
  return h;
}

static int post_net_dedup_build_base_key(const EdrBehaviorRecord *r,
                                         PostNetDedupSlot *out) {
  if (!r || !out) {
    return 0;
  }
  if (r->type != EDR_EVENT_NET_CONNECT || !r->pid || !r->net_dst[0] || !r->net_dport) {
    return 0;
  }
  if (r->priority == 0u ||
      evidence_has_priority_or_high_confidence_context(r, NULL) ||
      evidence_text_has_high_signal(r, NULL) ||
      evidence_pmfe_snapshot_is_positive(r->pmfe_snapshot) ||
      r->cert_revoked_ancestor != 0u ||
      r->collector_evidence_gate[0] != '\0' ||
      evidence_is_high_risk_port(r->net_dport)) {
    return 0;
  }
  memset(out, 0, sizeof(*out));
  out->used = 1u;
  out->pid = r->pid;
  out->process_start_key = r->process_start_key;
  out->creation_filetime_100ns = r->process_creation_filetime_100ns;
  out->event_type = (uint32_t)r->type;
  out->net_dport = r->net_dport;
  out->endpoint_hash = post_net_dedup_endpoint_hash(r);
  return 1;
}

static int post_net_dedup_key_equal(const PostNetDedupSlot *a,
                                    const PostNetDedupSlot *b) {
  return a->used && b->used &&
         a->pid == b->pid &&
         a->process_start_key == b->process_start_key &&
         a->creation_filetime_100ns == b->creation_filetime_100ns &&
         a->event_type == b->event_type &&
         a->net_dport == b->net_dport &&
         a->endpoint_hash == b->endpoint_hash &&
         a->candidate_id_hash == b->candidate_id_hash;
}

static int post_net_dedup_hit_locked(const PostNetDedupSlot *key, int64_t ts) {
  int64_t win_ns = post_net_dedup_window_ns();
  if (!key || !key->used || ts <= 0 || win_ns <= 0) {
    return 0;
  }
  for (size_t i = 0u; i < EDR_EVIDENCE_POST_NET_DEDUP_SLOTS; ++i) {
    const PostNetDedupSlot *s = &s_post_net_dedup[i];
    if (!post_net_dedup_key_equal(s, key)) {
      continue;
    }
    return ts >= s->first_seen_ns &&
           (uint64_t)(ts - s->first_seen_ns) <= (uint64_t)win_ns;
  }
  return 0;
}

static void post_net_dedup_record_locked(const PostNetDedupSlot *key, int64_t ts) {
  int64_t win_ns = post_net_dedup_window_ns();
  if (!key || !key->used || ts <= 0 || win_ns <= 0) {
    return;
  }
  size_t empty_idx = EDR_EVIDENCE_POST_NET_DEDUP_SLOTS;
  size_t expired_idx = EDR_EVIDENCE_POST_NET_DEDUP_SLOTS;
  for (size_t i = 0u; i < EDR_EVIDENCE_POST_NET_DEDUP_SLOTS; ++i) {
    PostNetDedupSlot *s = &s_post_net_dedup[i];
    if (!s->used) {
      if (empty_idx == EDR_EVIDENCE_POST_NET_DEDUP_SLOTS) empty_idx = i;
      continue;
    }
    if (post_net_dedup_key_equal(s, key)) {
      if (ts > s->first_seen_ns) {
        s->first_seen_ns = ts;
      }
      return;
    }
    if (expired_idx == EDR_EVIDENCE_POST_NET_DEDUP_SLOTS &&
        ts >= s->first_seen_ns &&
        (uint64_t)(ts - s->first_seen_ns) > (uint64_t)win_ns) {
      expired_idx = i;
    }
  }
  size_t idx = empty_idx != EDR_EVIDENCE_POST_NET_DEDUP_SLOTS ? empty_idx :
      expired_idx != EDR_EVIDENCE_POST_NET_DEDUP_SLOTS ? expired_idx :
      (s_post_net_dedup_next++ % EDR_EVIDENCE_POST_NET_DEDUP_SLOTS);
  s_post_net_dedup[idx] = *key;
  s_post_net_dedup[idx].first_seen_ns = ts;
}

typedef struct {
  uint32_t pid;
  EvidenceProcessGeneration generation;
} PostBudgetGapTarget;

static void post_budget_gap_target_add(PostBudgetGapTarget *targets,
                                         uint32_t *count, uint32_t cap,
                                         uint32_t pid,
                                         const EvidenceProcessGeneration *gen) {
  if (!targets || !count || !gen) return;
  for (uint32_t i = 0u; i < *count; ++i) {
    if (targets[i].pid == pid &&
        generation_equal(&targets[i].generation, gen)) {
      return;
    }
  }
  if (*count < cap) {
    targets[*count].pid = pid;
    targets[*count].generation = *gen;
    (*count)++;
  }
}

static int post_budget_target_matches_record(const PostBudgetGapTarget *target,
                                             const EdrBehaviorRecord *r) {
  return target && r &&
         target->pid == r->pid &&
         target->generation.process_start_key == r->process_start_key &&
         target->generation.creation_filetime_100ns == r->process_creation_filetime_100ns;
}

static int context_window_candidate_capped_locked(
    const EdrBehaviorRecord *r, const char *candidate_id,
    const EvidenceProcessGeneration *source_generation,
    uint32_t *out_pid, EvidenceProcessGeneration *out_gen) {
  EvidenceProcessGeneration fallback = {0};
  const EvidenceProcessGeneration *sub_gen = source_generation;
  if (!sub_gen && r && record_process_generation(r, &fallback)) sub_gen = &fallback;
  uint32_t cap = EDR_EVIDENCE_WINDOW_POST_CAP_ROUTINE;
  uint32_t max_written = 0u;
  int found = 0;
  uint32_t chosen_pid = 0u;
  EvidenceProcessGeneration chosen_gen = {0};
  int chosen_is_sub = 0;
  for (size_t i = 0u; i < EDR_EVIDENCE_CONTEXT_WINDOWS; ++i) {
    const ContextWindowSlot *w = &s_context_windows[i];
    if (!w->pid || strcmp(w->candidate_id, candidate_id) != 0) continue;
    found = 1;
    if (w->is_high_signal) cap = EDR_EVIDENCE_WINDOW_POST_CAP_HIGH_SIGNAL;
    if (w->post_refs_written > max_written) max_written = w->post_refs_written;
    int matches_sub = sub_gen && r && w->pid == r->pid &&
                      generation_equal(&w->generation, sub_gen);
    if (!chosen_pid || (!chosen_is_sub && matches_sub)) {
      chosen_pid = w->pid;
      chosen_gen = w->generation;
      chosen_is_sub = matches_sub;
    }
  }
  if (found && max_written >= cap) {
    if (out_pid) *out_pid = chosen_pid;
    if (out_gen) *out_gen = chosen_gen;
    return 1;
  }
  return 0;
}

static void record_post_context_for_windows_locked(
    const EdrBehaviorRecord *r, char candidate_ids[][160],
    uint32_t candidate_count, int64_t ts, EvidenceWriteClass write_class,
    int non_candidate_path, uint64_t resolved_file_key) {
  if (!r || !candidate_ids || candidate_count == 0u || !s_db) {
    return;
  }
  uint64_t effective_file_key = resolved_file_key ? resolved_file_key : r->file_key;
  PostFileDedupSlot dedup_base;
  int have_dedup_base = non_candidate_path &&
      post_file_dedup_window_ns() > 0 &&
      post_file_dedup_build_base_key(r, effective_file_key, &dedup_base);
  if (have_dedup_base) {
    uint32_t dedup_kept = 0u;
    for (uint32_t i = 0u; i < candidate_count; ++i) {
      PostFileDedupSlot probe = dedup_base;
      probe.candidate_id_hash = post_file_dedup_candidate_hash(
          r->tenant_id, r->endpoint_id, candidate_ids[i]);
      if (!post_file_dedup_hit_locked(&probe, ts)) {
        if (dedup_kept != i) {
          copy_s(candidate_ids[dedup_kept], sizeof(candidate_ids[dedup_kept]),
                 candidate_ids[i]);
        }
        dedup_kept++;
      }
    }
    if (dedup_kept == 0u) {
      s_status.records_skipped++;
      s_status.file_coalesced++;
      return;
    }
    candidate_count = dedup_kept;
  }
  PostNetDedupSlot net_dedup_base;
  int have_net_dedup_base = non_candidate_path &&
      post_net_dedup_window_ns() > 0 &&
      post_net_dedup_build_base_key(r, &net_dedup_base);
  if (have_net_dedup_base) {
    uint32_t dedup_kept = 0u;
    for (uint32_t i = 0u; i < candidate_count; ++i) {
      PostNetDedupSlot probe = net_dedup_base;
      probe.candidate_id_hash = post_file_dedup_candidate_hash(
          r->tenant_id, r->endpoint_id, candidate_ids[i]);
      if (!post_net_dedup_hit_locked(&probe, ts)) {
        if (dedup_kept != i) {
          copy_s(candidate_ids[dedup_kept], sizeof(candidate_ids[dedup_kept]),
                 candidate_ids[i]);
        }
        dedup_kept++;
      }
    }
    if (dedup_kept == 0u) {
      s_status.records_skipped++;
      s_status.network_coalesced++;
      return;
    }
    candidate_count = dedup_kept;
  }
  PostBudgetGapTarget gap_targets[2];
  uint32_t gap_target_count = 0u;
  uint32_t kept_count = 0u;
  if (evidence_post_context_is_budget_exempt(r)) {
    kept_count = candidate_count;
  } else {
    EvidenceProcessGeneration captured_generation = {0};
    const EvidenceProcessGeneration *source_generation = NULL;
    /* Reuse the source's immutable tuple for gap attribution across owners.
     * Records without a proven source tuple keep the existing per-owner
     * historical fallback and its checks. */
    if (r->process_start_key && r->process_creation_filetime_100ns &&
        record_process_generation(r, &captured_generation)) {
      source_generation = &captured_generation;
    }
    for (uint32_t i = 0u; i < candidate_count; ++i) {
      uint32_t gap_pid = 0u;
      EvidenceProcessGeneration gap_gen = {0};
      if (context_window_candidate_capped_locked(r, candidate_ids[i],
                                                 source_generation,
                                                 &gap_pid, &gap_gen)) {
        post_budget_gap_target_add(gap_targets, &gap_target_count, 2u,
                                   gap_pid, &gap_gen);
      } else {
        if (kept_count != i) {
          copy_s(candidate_ids[kept_count],
                 sizeof(candidate_ids[kept_count]), candidate_ids[i]);
        }
        kept_count++;
      }
    }
  }
  if (kept_count == 0u) {
    if (sqlite3_get_autocommit(s_db)) {
      record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_WRITE_BUDGET);
      for (uint32_t g = 0u; g < gap_target_count; ++g) {
        if (post_budget_target_matches_record(&gap_targets[g], r)) continue;
        (void)coverage_gaps_record_locked(
            "cache_capacity", "policy_write_budget", r->tenant_id,
            r->endpoint_id, gap_targets[g].pid,
            gap_targets[g].generation.process_start_key,
            gap_targets[g].generation.creation_filetime_100ns, ts, ts, 1u, 1,
            "");
      }
    }
    s_status.records_dropped++;
    return;
  }
  if (non_candidate_path) {
    context_ring_capture(r);
    s_status.hot_ring_ingested++;
    ring_record(r);
  }
  uint32_t context_artifacts_written = 0u;
  if (sqlite_record_budgeted_context_artifacts(
          r, candidate_ids, kept_count, write_class,
          &context_artifacts_written, NULL) != 0) {
    EdrEvidenceFailureReason reason = s_persistence_failure;
    record_persistence_failure(r, ts, 0, reason);
    s_status.records_dropped++;
    if (gap_target_count > 0u && s_db && sqlite3_get_autocommit(s_db)) {
      int record_gap_emitted = reason == EDR_EVIDENCE_FAILURE_CAPACITY ||
          reason == EDR_EVIDENCE_FAILURE_WRITE_BUDGET;
      for (uint32_t g = 0u; g < gap_target_count; ++g) {
        if (record_gap_emitted &&
            post_budget_target_matches_record(&gap_targets[g], r)) {
          continue;
        }
        (void)coverage_gaps_record_locked(
            "cache_capacity", "policy_write_budget", r->tenant_id,
            r->endpoint_id, gap_targets[g].pid,
            gap_targets[g].generation.process_start_key,
            gap_targets[g].generation.creation_filetime_100ns, ts, ts, 1u, 1,
            "");
      }
    }
    return;
  }
  s_status.artifacts_written += context_artifacts_written;
  edr_validation_trace_event(r, "local_retention", "context_committed");
  if (have_dedup_base && context_artifacts_written > 0u) {
    for (uint32_t i = 0u; i < kept_count; ++i) {
      PostFileDedupSlot probe = dedup_base;
      probe.candidate_id_hash = post_file_dedup_candidate_hash(
          r->tenant_id, r->endpoint_id, candidate_ids[i]);
      post_file_dedup_record_locked(&probe, ts);
    }
  }
  if (have_net_dedup_base && context_artifacts_written > 0u) {
    for (uint32_t i = 0u; i < kept_count; ++i) {
      PostNetDedupSlot probe = net_dedup_base;
      probe.candidate_id_hash = post_file_dedup_candidate_hash(
          r->tenant_id, r->endpoint_id, candidate_ids[i]);
      post_net_dedup_record_locked(&probe, ts);
    }
  }
  if (gap_target_count > 0u && sqlite3_get_autocommit(s_db)) {
    for (uint32_t g = 0u; g < gap_target_count; ++g) {
      (void)coverage_gaps_record_locked(
          "cache_capacity", "policy_write_budget", r->tenant_id, r->endpoint_id,
          gap_targets[g].pid, gap_targets[g].generation.process_start_key,
          gap_targets[g].generation.creation_filetime_100ns, ts, ts, 1u, 1,
          "");
    }
  }
}
#endif

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
static int (*s_test_file_key_resolver)(const char *path, uint64_t *out_file_key);

void edr_local_evidence_cache_test_set_file_key_resolver(
    int (*resolver)(const char *path, uint64_t *out_file_key)) {
  s_test_file_key_resolver = resolver;
}
#endif

#ifdef EDR_HAVE_SQLITE
static int evidence_file_has_executable_or_script_ext(const char *path) {
  if (!path || !path[0]) return 0;
  const char *base = path;
  for (const char *p = path; *p; ++p) {
    if (*p == '\\' || *p == '/') base = p + 1;
  }
  const char *dot = strrchr(base, '.');
  if (!dot || dot[1] == '\0') return 0;
  static const char *const kExts[] = {
    "exe", "dll", "sys", "ps1", "bat", "cmd",
    "vbs", "js", "hta", "msi", "scr", "com"
  };
  const char *ext = dot + 1;
  for (size_t i = 0u; i < sizeof(kExts) / sizeof(kExts[0]); ++i) {
    const char *a = ext;
    const char *b = kExts[i];
    while (*a && *b && tolower((unsigned char)*a) == *b) {
      ++a;
      ++b;
    }
    if (*a == '\0' && *b == '\0') return 1;
  }
  return 0;
}

static int evidence_is_local_windows_drive_path(const char *path) {
  if (!path || !path[0]) return 0;
  if (path[0] == '\\' || path[0] == '/') return 0;
  return isalpha((unsigned char)path[0]) && path[1] == ':' &&
         (path[2] == '\\' || path[2] == '/');
}

/* Pre-lock DS-8 check: runs BEFORE evidence_cache_lock(). Calls only leaf
 * s_self_storage_dir_lock via evidence_is_agent_self_storage_write(). */
static int evidence_should_bind_file_id_prelock(const EdrBehaviorRecord *r,
                                                 EvidenceContextFacts *facts) {
  if (!r || r->file_key != 0u || !r->file_path[0]) return 0;
  if (!ordinary_history_enabled()) return 0;
  if (r->type != EDR_EVENT_FILE_RENAME &&
      !(r->type == EDR_EVENT_FILE_CREATE &&
        evidence_file_has_executable_or_script_ext(r->file_path))) {
    return 0;
  }
  /* Only the ordinary writer consumes this key. A file lookup cannot supply
   * a missing endpoint or generation. Continue normal candidate processing. */
  if (!ordinary_history_scope_supported(r) || !evidence_is_local_windows_drive_path(r->file_path)) return 0;
  if (evidence_is_agent_self_storage_write(r, facts)) return 0;
  return 1;
}
#endif

void edr_local_evidence_cache_record_behavior(const EdrBehaviorRecord *r) {
  if (!r) {
    return;
  }
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
  /* A selected audit event may need a read-only native actor query. Do it
   * before taking the main evidence mutex, without changing the record. */
  const EvidenceProcessGeneration registry_actor = registry_content_eligible(r) ?
      registry_content_prepare_actor(r) : (EvidenceProcessGeneration){0};
#endif
  EvidenceContextFacts context_facts = {0};
  uint64_t resolved_file_key = 0u;
#if defined(EDR_HAVE_SQLITE)
  if (evidence_should_bind_file_id_prelock(r, &context_facts)) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    if (s_test_file_key_resolver) {
      (void)s_test_file_key_resolver(r->file_path, &resolved_file_key);
    } else
#endif
    {
      (void)edr_windows_file_key_from_path(r->file_path, &resolved_file_key);
    }
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  EdrP0ScriptFloodAlert flood_alert;
  int has_flood = 0;
  EdrP0ScriptFloodCallback flood_cb = NULL;
  void *flood_user = NULL;
  EdrTelemetryFloodAlert proc_flood_alerts[EDR_PROCESS_FLOOD_PENDING_CAP];
  uint32_t proc_flood_count = 0u;
  EdrTelemetryFloodCallback proc_flood_cb = NULL;
  void *proc_flood_user = NULL;
#endif
  evidence_cache_lock();
  /* Even a rejected or protected observation breaks adjacency. */
  int previous_runtime = s_optional_pre && s_optional_pre->last_runtime_valid;
  if (s_optional_pre) s_optional_pre->last_runtime_valid = 0;
  int64_t ts = record_time_ns(r);
  dns_resolution_observe_locked(r, ts);
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
  if (generation_bound(&registry_actor)) registry_content_capture(r, &registry_actor);
#endif
  int store_candidate = evidence_should_store_record(r, &context_facts);
  int low_value_file_noise = evidence_is_low_value_file_noise(r, &context_facts, 0);
  int always_low_value_cache_noise =
      evidence_is_agent_self_storage_write(r, &context_facts) ||
      evidence_is_powershell_startup_cache_noise(r, &context_facts) ||
      evidence_is_powershell_policy_test_probe(r);
  int gen_elevated = evidence_generation_is_elevated_locked(r, ts);
  if (gen_elevated) {
    low_value_file_noise = always_low_value_cache_noise;
  }
  char candidate_id[160] = "";
  int unresolved = 0;
  if (store_candidate) {
    s_status.candidate_requests++;
    unresolved = candidate_id_for(r, candidate_id, sizeof(candidate_id));
  }
  char context_candidate_ids[EDR_EVIDENCE_CONTEXT_WINDOWS][160];
  /* context_window_matches initializes every returned entry. Consumers use
   * only that prefix, so ordinary events need not clear the entire 40 KiB. */
  uint32_t context_candidate_count = low_value_file_noise
      ? 0u
      : context_window_matches(r, ts, context_candidate_ids,
                               EDR_EVIDENCE_CONTEXT_WINDOWS);
#if defined(EDR_HAVE_SQLITE)
#ifdef EDR_PENDING_OWNER
  if (s_db && s_pending_owner_count && !low_value_file_noise)
    pending_owner_observe(r, evidence_context_write_class(r, &context_facts));
#endif
  int protected_event = store_candidate || context_candidate_count != 0u;
  if (!protected_event && low_value_file_noise && r->type == EDR_EVENT_FILE_WRITE &&
      ordinary_history_enabled())
    protected_event = context_window_matches(r, ts, context_candidate_ids, 1u) != 0u;
  int runtime_write_preview = !store_candidate && low_value_file_noise &&
      s_cache_policy.include_runtime_writes &&
      !evidence_is_low_value_file_noise(r, &context_facts, 1);
  if (!store_candidate && context_candidate_count == 0u && !gen_elevated &&
      !evidence_is_high_signal_record(r, 0) &&
      (!low_value_file_noise || runtime_write_preview)) {
    uint32_t flood_limit = env_u32_clamped("EDR_EVIDENCE_PROCESS_FLOOD_PER_MIN",
                                           atomic_load_explicit(&s_cfg_process_flood_per_min, memory_order_acquire),
                                           0u, 100000u);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
    flood_limit = env_u32_clamped("EDR_TEST_PROCESS_FLOOD_PER_MIN", flood_limit, 0u, 100000u);
#endif
    if (flood_limit > 0u && r->pid && r->process_start_key && r->process_creation_filetime_100ns &&
        r->tenant_id[0] && r->endpoint_id[0] && ts > 0) {
      int64_t minute = (ts / 1000000000LL) / 60LL;
      ProcessFloodBucket *bucket = NULL;
      ProcessFloodBucket *free_bucket = NULL;
      for (size_t i = 0u; i < EDR_PROCESS_FLOOD_BUCKETS; ++i) {
        ProcessFloodBucket *b = &s_process_flood_buckets[i];
        if (b->used && b->pid == r->pid &&
            b->process_start_key == r->process_start_key &&
            b->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
            !strcmp(b->tenant_id, r->tenant_id) && !strcmp(b->endpoint_id, r->endpoint_id)) {
          bucket = b;
          break;
        }
        if (!free_bucket && (!b->used || b->minute != minute)) {
          free_bucket = b;
        }
      }
      if (!bucket) {
        bucket = free_bucket ? free_bucket
            : &s_process_flood_buckets[s_process_flood_next++ % EDR_PROCESS_FLOOD_BUCKETS];
        process_flood_flush_bucket_summary_locked(bucket);
        memset(bucket, 0, sizeof(*bucket));
        bucket->used = 1;
        bucket->minute = minute;
        bucket->pid = r->pid;
        bucket->process_start_key = r->process_start_key;
        bucket->process_creation_filetime_100ns = r->process_creation_filetime_100ns;
        copy_s(bucket->tenant_id, sizeof(bucket->tenant_id), r->tenant_id);
        copy_s(bucket->endpoint_id, sizeof(bucket->endpoint_id), r->endpoint_id);
      } else if (bucket->minute != minute) {
        process_flood_flush_bucket_summary_locked(bucket);
        bucket->minute = minute;
        bucket->count = 0u;
        bucket->dropped_in_minute = 0u;
        bucket->last_drop_ns = 0;
        bucket->last_event_id[0] = '\0';
        bucket->alerted = 0;
      }
      if (bucket->count < flood_limit) {
        bucket->count++;
      } else {
        s_status.process_flood_dropped++;
        s_status.records_skipped++;
        bucket->dropped_in_minute++;
        bucket->last_drop_ns = ts;
        bucket->threshold_per_min = flood_limit;
        if (r->event_id[0]) {
          copy_s(bucket->last_event_id, sizeof(bucket->last_event_id), r->event_id);
        }
        copy_s(bucket->process_name, sizeof(bucket->process_name), r->process_name);
        copy_s(bucket->process_path, sizeof(bucket->process_path), r->exe_path);
        if (s_db && sqlite3_get_autocommit(s_db)) {
          (void)coverage_gaps_record_locked(
              "cache_capacity", "policy_write_budget",
              r->tenant_id, r->endpoint_id,
              r->pid, r->process_start_key, r->process_creation_filetime_100ns,
              ts, ts, 1u, 1, "process_flood_limiter_v1");
        }
        if (!bucket->alerted && r->event_id[0]) {
          bucket->alerted = 1;
          EdrTelemetryFloodAlert immediate;
          memset(&immediate, 0, sizeof(immediate));
          copy_s(immediate.tenant_id, sizeof(immediate.tenant_id), r->tenant_id);
          copy_s(immediate.endpoint_id, sizeof(immediate.endpoint_id), r->endpoint_id);
          copy_s(immediate.source_event_id, sizeof(immediate.source_event_id), r->event_id);
          copy_s(immediate.process_name, sizeof(immediate.process_name), r->process_name);
          copy_s(immediate.process_path, sizeof(immediate.process_path), r->exe_path);
          immediate.pid = r->pid;
          immediate.process_start_key = r->process_start_key;
          immediate.process_creation_filetime_100ns = r->process_creation_filetime_100ns;
          immediate.timestamp_ns = ts;
          immediate.threshold_per_min = flood_limit;
          immediate.dropped_count = 1u;
          process_flood_enqueue_locked(&immediate);
        }
        goto done;
      }
    }
  }
  if (!evidence_is_agent_self_storage_write(r, &context_facts)) {
    ordinary_history_record_locked(r, ts, resolved_file_key, protected_event);
  }
#endif
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  /* The ordinary replay below excludes its own matched alert window. It
   * remains an anchored source for the pilot even when no join is required. */
  int pilot_unanchored = !store_candidate && context_candidate_count == 0u;
#endif
  /* Noncandidate replay still excludes its exact alert owner. Candidate
   * enrichment waits until durable/alias ownership has been resolved below. */
  if (!store_candidate && context_candidate_count) {
    candidate_id_for(r, candidate_id, sizeof(candidate_id));
    context_candidate_count = context_exclude_trigger_owner(
        context_candidate_ids, context_candidate_count, candidate_id);
  }
  int store_context = context_candidate_count != 0u;
  EvidenceWriteClass context_write_class = evidence_context_write_class(r, &context_facts);
  if (gen_elevated) {
    context_write_class = EVIDENCE_WRITE_CRITICAL_CONTEXT;
  }
  uint32_t pre_count = 0;
  int activation_gap = 0;
  int64_t post_until_ns = 0;
  if (store_candidate) {
    /* Both are pure at this point. The ring promotion and post window only
     * become visible after the candidate transaction commits. */
    post_until_ns = context_window_until(ts);
    pre_count = context_before_count(r, ts, post_until_ns, &activation_gap);
  }
  /* Opt-in runtime writes may fill spare pre-context only. Never spend an
   * active owner's post-window limit, summary slots or upload budget on them. */
  int runtime_write = !store_candidate && low_value_file_noise && s_cache_policy.include_runtime_writes &&
      !evidence_is_low_value_file_noise(r, &context_facts, 1) &&
      context_window_matches(r, ts, context_candidate_ids, 1u) == 0u;
  int extra = runtime_write;
  if (!store_candidate && !store_context && low_value_file_noise && !extra) {
    record_metric_drop(r, ts, EDR_EVIDENCE_POLICY_FILTERED);
    s_status.records_skipped++;
    goto done;
  }
  if (!store_candidate && !store_context && evidence_cache_pressure_active()) {
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
    if (!extra && pilot_unanchored) file_write_history_pilot_capture(r, 1, 1);
#endif
    record_metric_drop(r, ts, EDR_EVIDENCE_PRESSURE_SKIPPED);
    s_status.pressure_dropped++;
    s_status.records_skipped++;
    goto done;
  }
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  if (!extra && r->type == EDR_EVENT_FILE_WRITE)
    file_write_history_pilot_capture(r, !pilot_unanchored && evidence_cache_pressure_active(), pilot_unanchored);
#endif
  if (!store_candidate && !store_context && !extra && !gen_elevated &&
      ordinary_aggregate_should_coalesce(r, ts, &extra)) {
    record_metric_drop(r, ts, EDR_EVIDENCE_COALESCED);
    s_status.records_skipped++;
    goto done;
  }
  if (!store_candidate && !store_context) {
    if (!extra) {
      context_ring_capture(r);
#if defined(__linux__)
      /* Inotify cannot name a writer. Only the existing hot-only slot may
       * supplement a scoped files query, never a durable candidate or an
       * optional pre-context observation. Do not accept a clipped scope. */
      if (r->is_linux_inotify_object && r->type == EDR_EVENT_FILE_WRITE &&
          r->event_time_ns > 0 && !r->pid && !r->ppid && !r->process_name[0] &&
          !r->exe_path[0] && !r->cmdline[0] && !r->process_start_key &&
          !r->process_creation_filetime_100ns && r->file_path[0] == '/') {
        RingSlot *slot = &s_context_ring[(s_context_ring_pos - 1u) % EDR_EVIDENCE_CONTEXT_RING_SLOTS];
        slot->inotify_write = !strcmp(r->tenant_id, slot->tenant_id) &&
                              !strcmp(r->endpoint_id, slot->endpoint_id);
      }
#endif
#if defined(EDR_HAVE_SQLITE)
      p0_script_delay_stage_locked(r);
#endif
    } else {
      int capture = optional_pre_capture(r, runtime_write, previous_runtime, ts);
      if (capture != 0) {
        if (capture > 0) {
          record_metric_drop(r, ts, EDR_EVIDENCE_COALESCED);
          s_status.ordinary_coalesced++;
          s_status.file_coalesced++;
        } else {
          record_metric_drop(r, ts, EDR_EVIDENCE_PRESSURE_SKIPPED);
          s_status.pressure_dropped++;
        }
        s_status.records_skipped++;
        goto done;
      }
    }
    s_status.hot_ring_ingested++;
    record_metric_drop(r, ts, EDR_EVIDENCE_HOT_RING_ONLY);
    s_status.records_skipped++;
    goto done;
  }
  const char *eng = engine_from_context(r->detection_context);
  if (eng[0]) {
    copy_s(s_status.last_engine, sizeof(s_status.last_engine), eng);
  }
  s_status.last_event_time_ns = ts;
#if defined(EDR_HAVE_SQLITE)
  if (store_candidate) {
    int candidate_existing = 0;
    int candidate_reused = 0;
    if (!s_db) {
      record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_NO_DATABASE);
      s_status.candidate_rejected++;
      s_status.records_dropped++;
      context_ring_capture(r);
      s_status.hot_ring_ingested++;
      goto done;
    }
    char fw_fold_reason[64] = "";
    int fw_fold_eligible = file_write_candidate_fold_window_s() > 0u &&
        file_write_candidate_fold_eligible(r, &context_facts, fw_fold_reason,
                                           sizeof(fw_fold_reason));
    if (fw_fold_eligible &&
        file_write_candidate_fold_match_locked(r, ts, resolved_file_key,
                                               fw_fold_reason, candidate_id)) {
      s_status.candidate_deduped++;
      s_status.candidate_reused++;
      s_status.file_coalesced++;
      s_status.ordinary_coalesced++;
      s_status.records_skipped++;
      record_metric_drop(r, ts, EDR_EVIDENCE_COALESCED);
      goto done;
    }
    char ps_content_sha[65] = "";
    char ps_context_sha[65] = "";
    int ps_fold_eligible = script_candidate_fold_window_s() > 0u &&
        script_candidate_fold_eligible(r);
    if (ps_fold_eligible) {
      script_candidate_fold_digests(r, ps_content_sha, ps_context_sha);
      if (script_candidate_fold_match_locked(r, ts, ps_content_sha, ps_context_sha,
                                             candidate_id)) {
        s_status.candidate_deduped++;
        s_status.candidate_reused++;
        s_status.ordinary_coalesced++;
        s_status.records_skipped++;
        record_metric_drop(r, ts, EDR_EVIDENCE_COALESCED);
        goto done;
      }
    }
    const RecentCommitSlot *recent = recent_commit_lookup_locked(candidate_id);
    if (recent && recent->alert_parent_frozen) {
      char record_sha256[65] = "";
      candidate_record_digest_locked(r, ts, record_sha256);
      if (strcmp(recent->record_sha256, record_sha256) == 0) {
        candidate_existing = 1;
        candidate_reused = 1;
        context_candidate_count = context_exclude_trigger_owner(
            context_candidate_ids, context_candidate_count, candidate_id);
        edr_validation_trace_event(r, "local_retention", "candidate_committed");
        if (fw_fold_eligible) {
          file_write_candidate_fold_admit_locked(
              r, ts, resolved_file_key, fw_fold_reason, candidate_id);
        }
        if (ps_fold_eligible) {
          script_candidate_fold_admit_locked(
              r, ts, ps_content_sha, ps_context_sha, candidate_id);
        }
        candidate_dedupe_admit(r, ts, candidate_id, unresolved, 0, CANDIDATE_ANONYMOUS_NONE);
        s_status.candidate_deduped++;
        s_status.candidate_reused++;
        context_ring_capture(r);
        s_status.hot_ring_ingested++;
        ring_record(r);
        if (context_candidate_count > 0u) {
          record_post_context_for_windows_locked(
              r, context_candidate_ids, context_candidate_count, ts,
              context_write_class, 0, resolved_file_key);
        }
        goto done;
      }
    }
    /* Exact source ownership wins over a provider alias. The alert writer
     * and the parent reader both address this durable key, including after
     * reopen. Never route its later ordinary copy to a different candidate. */
    int consider_anonymous = !r->event_id[0] && r->pid && r->event_time_ns > 0;
    if (r->event_id[0] || unresolved || consider_anonymous) {
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      int exists = sqlite_candidate_exists(candidate_id);
      if (exists < 0) {
        record_persistence_failure(r, ts, 1, s_persistence_failure);
        s_status.candidate_rejected++;
        s_status.candidate_transaction_failures++;
        s_status.records_dropped++;
        context_ring_capture(r);
        s_status.hot_ring_ingested++;
        goto done;
      }
      candidate_existing = exists;
    }
    CandidateAnonymousOwner anonymous = {0};
    char alias[sizeof(candidate_id)];
    candidate_reused = candidate_existing;
    if (!candidate_existing) {
      if (r->event_id[0]) {
        candidate_reused = candidate_dedupe_reuse(r, ts, candidate_id, sizeof(candidate_id), 0)
            != CANDIDATE_ALIAS_NONE;
      } else if (consider_anonymous) {
        anonymous.new_unbound_bridge = unresolved && !r->process_start_key &&
                                        !r->process_creation_filetime_100ns;
        if (!unresolved || anonymous.new_unbound_bridge) {
          anonymous.alias_kind = candidate_dedupe_reuse(r, ts, alias, sizeof(alias), unresolved);
          if (anonymous.alias_kind == CANDIDATE_ALIAS_PROVIDER && !strcmp(alias, candidate_id)) {
            candidate_reused = 1;
          } else if (anonymous.alias_kind == CANDIDATE_ALIAS_ANONYMOUS_TO_BOUND ||
                     anonymous.alias_kind == CANDIDATE_ALIAS_BOUND_TO_ANONYMOUS ||
                     anonymous.alias_kind == CANDIDATE_ALIAS_REPLAY_OF_REVERSE) {
            anonymous.alias = alias;
            candidate_reused = 1;
          }
        }
      }
      candidate_existing = candidate_reused;
    }
    anonymous.existing = candidate_existing;
    if (!candidate_existing) {
      s_status.candidate_admission_attempts++;
    }
    /* P0/P1 candidates are outside the telemetry-rate budget, but both new
     * admissions and existing-owner updates obey the same storage budget.
     * Repeated updates can otherwise grow a reader-pinned WAL indefinitely. */
    if (!sqlite_size_budget_allow_candidate(!candidate_existing,
        consider_anonymous ? candidate_id : NULL)) {
      record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_CAPACITY);
      s_status.candidate_rejected++;
      s_status.records_dropped++;
      context_ring_capture(r);
      s_status.hot_ring_ingested++;
      goto done;
    }
    s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
    /* Publish any older sidecar batch before staging this candidate's step. */
    ordinary_history_commit_tx_locked();
    int candidate_result = sqlite_record_candidate(r, candidate_id, pre_count, post_until_ns,
        activation_gap, NULL, 0, 0, consider_anonymous ? &anonymous : NULL, NULL);
    if (consider_anonymous) {
      if (candidate_existing && !anonymous.existing) s_status.candidate_admission_attempts++;
      candidate_reused = candidate_existing = anonymous.existing;
    }
    if (candidate_result != 0) {
      record_candidate_write_failure(r, ts, candidate_result);
      s_status.candidate_rejected++;
      s_status.candidate_transaction_failures++;
      s_status.records_dropped++;
      context_ring_capture(r);
      s_status.hot_ring_ingested++;
      goto done;
    }
    if (anonymous.used_alias) copy_s(candidate_id, sizeof(candidate_id), alias);
    context_candidate_count = context_exclude_trigger_owner(
        context_candidate_ids, context_candidate_count, candidate_id);
    if (!recent_commit_bypass()) {
      char record_sha256[65] = "";
      candidate_record_digest_locked(r, ts, record_sha256);
      recent_commit_record_locked(candidate_id, record_sha256, 0, "", "");
    }
    edr_validation_trace_event(r, "local_retention", "candidate_committed");
    if (fw_fold_eligible) {
      file_write_candidate_fold_admit_locked(r, ts, resolved_file_key, fw_fold_reason, candidate_id);
    }
    if (ps_fold_eligible) {
      script_candidate_fold_admit_locked(r, ts, ps_content_sha, ps_context_sha, candidate_id);
    }
    if (!candidate_existing) {
      s_status.candidate_admitted++;
      promote_context_before_window(r, ts);
      if (r->type == EDR_EVENT_LOG_CLEARED && sqlite3_get_autocommit(s_db)) {
        (void)coverage_gaps_record_locked(
            "audit_policy", "audit_policy_disabled", r->tenant_id, r->endpoint_id,
            r->pid, r->process_start_key, r->process_creation_filetime_100ns,
            ts, ts, 1u, 1, "");
      }
    }
    uint8_t anonymous_history = CANDIDATE_ANONYMOUS_NONE;
    if (anonymous.used_alias && anonymous.alias_kind == CANDIDATE_ALIAS_BOUND_TO_ANONYMOUS) {
      anonymous_history = CANDIDATE_ANONYMOUS_REVERSE_BOUND;
    } else if (consider_anonymous && !candidate_existing && (!unresolved || anonymous.new_unbound_bridge)) {
      anonymous_history = CANDIDATE_ANONYMOUS_FRESH;
    }
    candidate_dedupe_admit(r, ts, candidate_id,
        unresolved && candidate_existing && !anonymous.used_alias, !candidate_existing,
        anonymous_history);
    if (candidate_reused) {
      s_status.candidate_deduped++;
      s_status.candidate_reused++;
    }
    context_ring_capture(r);
    s_status.hot_ring_ingested++;
    ring_record(r);
    /* A high-priority event can itself be post-context evidence for every
     * earlier live candidate.  The candidate commit remains durable even if a
     * separately budgeted context bundle cannot be admitted. */
    if (context_candidate_count > 0u) {
      record_post_context_for_windows_locked(
          r, context_candidate_ids, context_candidate_count, ts,
          context_write_class, 0, resolved_file_key);
    }
  } else if (s_db && store_context) {
    record_post_context_for_windows_locked(
        r, context_candidate_ids, context_candidate_count, ts,
        context_write_class, 1, resolved_file_key);
  } else if (store_context) {
    record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_NO_DATABASE);
    s_status.records_dropped++;
    /* SQLite being unavailable never pretends that a context artifact was
     * admitted; retain only the bounded in-memory view. */
    context_ring_capture(r);
    s_status.hot_ring_ingested++;
    ring_record(r);
  }
#else
  (void)candidate_id;
  (void)unresolved;
  (void)context_candidate_ids;
  (void)context_candidate_count;
  (void)context_write_class;
  (void)pre_count;
  (void)post_until_ns;
  (void)activation_gap;
  if (store_candidate) {
    s_status.candidate_admission_attempts++;
    record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_NO_DATABASE);
    s_status.candidate_rejected++;
    s_status.records_dropped++;
    context_ring_capture(r);
    s_status.hot_ring_ingested++;
  } else if (store_context) {
    record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_NO_DATABASE);
    s_status.records_dropped++;
    context_ring_capture(r);
    s_status.hot_ring_ingested++;
    ring_record(r);
  }
#endif
done:
#if defined(EDR_HAVE_SQLITE)
  has_flood = p0_script_flood_take_locked(&flood_alert);
  flood_cb = s_script_flood_cb;
  flood_user = s_script_flood_user;
  while (proc_flood_count < EDR_PROCESS_FLOOD_PENDING_CAP &&
         process_flood_take_locked(&proc_flood_alerts[proc_flood_count])) {
    proc_flood_count++;
  }
  proc_flood_cb = s_process_flood_cb;
  proc_flood_user = s_process_flood_user;
#endif
  evidence_cache_unlock();
#if defined(EDR_HAVE_SQLITE)
  if (has_flood && flood_cb) {
    flood_cb(&flood_alert, flood_user);
  }
  for (uint32_t i = 0u; i < proc_flood_count && proc_flood_cb; ++i) {
    proc_flood_cb(&proc_flood_alerts[i], proc_flood_user);
  }
#endif
}

int edr_local_evidence_cache_record_alert_context(const EdrBehaviorRecord *r,
                                                  const EdrCommandFacts *facts) {
  if (!r || !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns ||
      !r->event_id[0] || !memchr(r->event_id, 0, sizeof(r->event_id)) ||
      !r->endpoint_id[0] || !memchr(r->endpoint_id, 0, sizeof(r->endpoint_id)) ||
      !r->tenant_id[0] || !memchr(r->tenant_id, 0, sizeof(r->tenant_id)) ||
      record_time_ns(r) <= 0) return -1;
  uint64_t child_birth_ns;
  if (!generation_birth_unix_ns(r->process_creation_filetime_100ns, &child_birth_ns)) return -1;
  EdrCommandFacts resolved = {0};
  edr_local_evidence_cache_resolve_commands(r, &resolved.subject, &resolved.parent);
  EdrCommandFacts complete_facts = {
      facts && facts->subject ? facts->subject : resolved.subject,
      facts && facts->parent ? facts->parent : resolved.parent};
  facts = &complete_facts;
  int command_failed = 0, result = -1;
#if defined(EDR_HAVE_SQLITE)
  RetainedAlertParentContext *context = calloc(1u, sizeof(*context));
  if (!context) { free(resolved.subject); free(resolved.parent); return -1; }
  EdrP0ScriptFloodAlert flood_alert;
  int has_flood = 0;
  EdrP0ScriptFloodCallback flood_cb = NULL;
  void *flood_user = NULL;
  context->parent_known = record_parent_context_proven(r) &&
      record_parent_snapshot(r, &context->parent);
  context->parent_generation_conflict = !strcmp(r->parent_resolution_source, "parent_generation_conflict") ||
      !strcmp(r->parent_resolution_status, "CONFLICT");
  if (context->parent_known) {
    ProcessTreeEntry complete;
    uint64_t birth_ns = 0u;
    ProcessTreeEntry *p = &context->parent;
    if (generation_birth_unix_ns(p->creation_filetime_100ns, &birth_ns) &&
        edr_pt_cache_snapshot_generation_at(p->pid, p->process_start_key, birth_ns, &complete) == 0 &&
        !complete.generation_conflict && complete.creation_filetime_100ns == p->creation_filetime_100ns) {
      if ((!p->exe_path[0] || (p->source_truncation_mask & EDR_PTC_SOURCE_TRUNC_EXE_PATH)) &&
          complete.exe_path[0] && !(complete.source_truncation_mask & EDR_PTC_SOURCE_TRUNC_EXE_PATH) &&
          (!p->exe_path[0] || !strncmp(complete.exe_path, p->exe_path, strlen(p->exe_path)))) {
        copy_s(p->exe_path, sizeof(p->exe_path), complete.exe_path);
        p->source_truncation_mask &= (uint8_t)~EDR_PTC_SOURCE_TRUNC_EXE_PATH;
      }
      if ((!p->cmdline[0] || (p->source_truncation_mask & EDR_PTC_SOURCE_TRUNC_CMDLINE)) &&
          complete.cmdline[0] && !(complete.source_truncation_mask & EDR_PTC_SOURCE_TRUNC_CMDLINE) &&
          (!p->cmdline[0] || !strncmp(complete.cmdline, p->cmdline, strlen(p->cmdline)))) {
        copy_s(p->cmdline, sizeof(p->cmdline), complete.cmdline);
        p->source_truncation_mask &= (uint8_t)~EDR_PTC_SOURCE_TRUNC_CMDLINE;
      }
    }
  }
  /* Even short commands are shared once by exact process generation. A
   * clipped preview never acquires the authority of a complete command. */
  const char *subject_command = facts->subject ? facts->subject :
      (!edr_behavior_source_field_truncated(r, "source.cmdline") &&
       !edr_behavior_source_field_truncated(r, "source.cmdline_quality_unknown") ? r->cmdline : NULL);
  context->subject_command_unavailable = !subject_command || !subject_command[0];
  if (subject_command && subject_command[0] &&
      r->cmdline[0] && strncmp(subject_command, r->cmdline, strlen(r->cmdline)) != 0) {
    command_failed = 1; context->subject_command_unavailable = 1; subject_command = NULL;
  }
  const char *parent_command = NULL;
  EdrBehaviorRecord *parent_identity = NULL;
  if (context->parent_known) {
    parent_command = facts->parent ? facts->parent :
        !(context->parent.source_truncation_mask & EDR_PTC_SOURCE_TRUNC_CMDLINE) ? context->parent.cmdline : NULL;
    context->parent_command_unavailable = !parent_command || !parent_command[0];
    if (parent_command && parent_command[0]) {
      if (r->parent_cmdline[0] && strncmp(parent_command, r->parent_cmdline, strlen(r->parent_cmdline))) {
        command_failed = 1; context->parent_command_unavailable = 1; parent_command = NULL;
      } else {
        parent_identity = calloc(1u, sizeof(*parent_identity));
        if (!parent_identity) {
          command_failed = 1; context->parent_command_unavailable = 1; parent_command = NULL;
        } else {
          copy_s(parent_identity->tenant_id, sizeof(parent_identity->tenant_id), r->tenant_id);
          copy_s(parent_identity->endpoint_id, sizeof(parent_identity->endpoint_id), r->endpoint_id);
          parent_identity->pid = context->parent.pid;
          parent_identity->process_start_key = context->parent.process_start_key;
          parent_identity->process_creation_filetime_100ns = context->parent.creation_filetime_100ns;
        }
      }
    }
  }
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_alert_prepare_hook) s_test_alert_prepare_hook(s_test_alert_prepare_context);
#endif
  evidence_cache_lock();
  if (s_optional_pre) s_optional_pre->last_runtime_valid = 0;
  /* A direct alert and ordinary history advance the same evidence chain.
   * Publish the older batch before this alert can advance the anchor. */
  ordinary_history_commit_tx_locked();
  if (parent_tuple_conflicted(r->ppid, r->parent_process_start_key,
        r->parent_process_creation_filetime_100ns)) {
    context->parent_known = 0;
    context->parent_generation_conflict = 1;
  }
  int64_t ts = record_time_ns(r);
  char candidate[160]; candidate_id_for(r, candidate, sizeof(candidate));
  s_status.candidate_requests++;
  int candidate_result = -1;
  char record_sha256[65] = "", subj_cmd_sha256[65] = "", par_cmd_sha256[65] = "";
  candidate_record_digest_locked(r, ts, record_sha256);
  candidate_sha256_hex_or_empty(subject_command && subject_command[0] ? subject_command : "",
                                subj_cmd_sha256);
  candidate_sha256_hex_or_empty(
      (context->parent_known && parent_command && parent_command[0]) ? parent_command : "",
      par_cmd_sha256);
  const RecentCommitSlot *recent = recent_commit_lookup_locked(candidate);
  if (!command_failed && s_db && recent && recent->alert_parent_frozen &&
      strcmp(recent->record_sha256, record_sha256) == 0 &&
      strcmp(recent->subject_cmd_sha256, subj_cmd_sha256) == 0 &&
      strcmp(recent->parent_cmd_sha256, par_cmd_sha256) == 0) {
    edr_validation_trace_event(r, "local_retention", "alert_parent_context_committed");
    result = 0;
    goto finished;
  }
  int exists = s_db ? sqlite_candidate_exists(candidate) : -1;
  s_persistence_failure = !s_db ? EDR_EVIDENCE_FAILURE_NO_DATABASE : EDR_EVIDENCE_FAILURE_STORAGE;
  if (!s_db || exists < 0) goto rejected;
  if (!exists) s_status.candidate_admission_attempts++;
  if (!sqlite_size_budget_allow_mode(!exists)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_CAPACITY; goto rejected;
  }
  if (!sqlite_write_budget_allow(1u, EVIDENCE_WRITE_CRITICAL_CONTEXT, NULL)) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_WRITE_BUDGET; goto rejected;
  }
  int skip_base_upserts = (exists && recent && !recent->alert_parent_frozen &&
                           strcmp(recent->record_sha256, record_sha256) == 0);
  int activation_gap = 0;
  int64_t post_until_ns = context_window_until(ts);
  uint32_t pre_count = context_before_count(r, ts, post_until_ns, &activation_gap);
  if (exec_sql("BEGIN IMMEDIATE;") != 0) {
    s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
    goto rejected;
  }
  unsigned cmd_artifacts = 0u;
  if (subject_command && subject_command[0]) {
    unsigned written = 0u;
    if (save_command_fact_locked(r, subject_command, 1, &written) != 0) {
      command_failed = 1; context->subject_command_unavailable = 1;
    } else {
      cmd_artifacts += written;
    }
    if (sqlite3_get_autocommit(s_db)) {
      s_retention_clock.pending = 0;
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      goto rejected;
    }
  }
  if (context->parent_known && parent_command && parent_command[0] && parent_identity) {
    unsigned written = 0u;
    if (save_command_fact_locked(parent_identity, parent_command, 1, &written) != 0) {
      command_failed = 1; context->parent_command_unavailable = 1;
    } else {
      cmd_artifacts += written;
    }
    if (sqlite3_get_autocommit(s_db)) {
      s_retention_clock.pending = 0;
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      goto rejected;
    }
  }
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
  candidate_result = sqlite_record_candidate(r, candidate, pre_count, post_until_ns,
      activation_gap, context, 1, skip_base_upserts, NULL, NULL);
  if (candidate_result != 0) {
    s_status.candidate_transaction_failures++; goto rejected;
  }
  s_status.artifacts_written += cmd_artifacts;
  command_failed |= context->command_dependency_missing;
  if (!exists) {
    s_status.candidate_admitted++;
    promote_context_before_window(r, ts);
  }
  recent_commit_record_locked(candidate, record_sha256, command_failed == 0,
                              subj_cmd_sha256, par_cmd_sha256);
  if (command_failed) {
    record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_STORAGE);
    set_error("alert snapshot retained but a complete command fact was refused");
  }
  edr_validation_trace_event(r, "local_retention", "alert_parent_context_committed");
  result = command_failed ? 1 : 0;
  goto finished;
rejected:
  record_candidate_write_failure(r, ts, candidate_result);
  s_status.candidate_rejected++;
  s_status.records_dropped++;
finished:
  has_flood = p0_script_flood_take_locked(&flood_alert);
  flood_cb = s_script_flood_cb;
  flood_user = s_script_flood_user;
  evidence_cache_unlock();
  if (has_flood && flood_cb) {
    flood_cb(&flood_alert, flood_user);
  }
  free(parent_identity);
  free(context);
#else
  evidence_cache_lock();
  s_status.candidate_requests++;
  s_status.candidate_rejected++;
  s_status.records_dropped++;
  record_persistence_failure(r, record_time_ns(r), 1, EDR_EVIDENCE_FAILURE_NO_DATABASE);
  evidence_cache_unlock();
  (void)facts; (void)command_failed;
#endif
  free(resolved.subject); free(resolved.parent);
  return result;
}

void edr_local_evidence_cache_poll_maintenance(void) {
  uint64_t now = edr_monotonic_ns();
  int runnable = 0;
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  if (s_context_rollback.db) {
    if (now >= s_last_maintenance_ns && now - s_last_maintenance_ns >= 60000000000ULL) {
      if (s_context_rollback.closing) {
        (void)evidence_cache_close_locked();
      } else if (sqlite_recover_context_rollback() != 0) {
        sqlite_maintenance_park(MAINTENANCE_BACKOFF);
      }
    }
    evidence_cache_unlock();
    return;
  }
  if (s_db && s_maintenance_reclaim_pages != 0u) {
    (void)sqlite_maintenance_reclaim_poll();
    evidence_cache_unlock();
    return;
  }
  /* Repeated polls at one owner timestamp only drain the existing physical
   * slices. A retirement continuation belongs to a later owner turn. */
  runnable = s_maintenance_work_state == MAINTENANCE_RUNNABLE && now > s_last_maintenance_ns;
#endif
  if (!runnable && now - s_last_maintenance_ns < 60000000000ULL) {
    evidence_cache_unlock();
    return;
  }
#if defined(EDR_HAVE_SQLITE)
  sqlite_maintenance(1);
#else
  s_last_maintenance_ns = now;
#endif
  evidence_cache_unlock();
}

static uint32_t utilization_bps(uint64_t used, uint64_t capacity) {
  if (capacity == 0u) {
    return 0u;
  }
  /* Avoid overflowing `used * 10000`, while retaining an observable value
   * for a legacy/on-disk cache that is already over its configured limit. */
  uint64_t whole = used / capacity;
  uint64_t remainder = used % capacity;
  uint64_t bps = whole >= UINT32_MAX / 10000u ? UINT32_MAX : whole * 10000u;
  uint64_t fractional = remainder >= UINT64_MAX / 10000u ? UINT32_MAX :
      (remainder * 10000u) / capacity;
  if (UINT32_MAX - bps < fractional) {
    return UINT32_MAX;
  }
  bps += fractional;
  return bps > UINT32_MAX ? UINT32_MAX : (uint32_t)bps;
}

void edr_local_evidence_cache_get_status(EdrEvidenceCacheStatus *out) {
  if (!out) {
    return;
  }
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  ordinary_history_maybe_flush_tx_locked();
#endif
  EdrEvidenceCacheStatus st = s_status;
  int capacity_pressure = 0;
  st.query_pin_exhausted=atomic_load_explicit(&s_query_pin_exhausted,memory_order_relaxed);
  st.write_budget_used = s_write_budget_count;
#if defined(EDR_HAVE_SQLITE)
  st.p0_script_available = p0_script_available_locked();
  EvidenceWriteBudgetLimits write_limits = sqlite_write_budget_limits();
  st.maintenance_state = s_maintenance_work_state;
  st.maintenance_pending = s_context_rollback.db || s_maintenance_pressure_pending || s_retirement_drain_pending || s_maintenance_reclaim_pages != 0u;
  st.write_budget_base_limit = write_limits.base;
  st.write_budget_limit = write_limits.ordinary_context;
  st.write_budget_critical_context_used = 0u;
  st.write_budget_critical_context_limit = 0u;
  st.write_budget_ordinary_context_used = s_write_budget_ordinary_context_count;
  st.write_budget_ordinary_context_limit = write_limits.ordinary_context;
#else
  st.write_budget_base_limit = env_u32_clamped(
      "EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", 80u, 0u, 100000u);
#endif
  const EvidenceCacheLockTiming *lock_timing = &s_evidence_cache_lock_timing;
  st.mutex_lock_samples = lock_timing->samples;
  st.mutex_wait_total_ns = lock_timing->wait_total_ns;
  st.mutex_wait_max_ns = lock_timing->wait_max_ns;
  st.mutex_wait_p95_ns = evidence_cache_histogram_percentile(
      lock_timing->wait_histogram, lock_timing->samples, 95u);
  st.mutex_wait_p99_ns = evidence_cache_histogram_percentile(
      lock_timing->wait_histogram, lock_timing->samples, 99u);
  st.mutex_hold_total_ns = lock_timing->hold_total_ns;
  st.mutex_hold_max_ns = lock_timing->hold_max_ns;
  st.mutex_hold_p95_ns = evidence_cache_histogram_percentile(
      lock_timing->hold_histogram, lock_timing->samples, 95u);
  st.mutex_hold_p99_ns = evidence_cache_histogram_percentile(
      lock_timing->hold_histogram, lock_timing->samples, 99u);
  uint32_t proc_n = 0;
  uint32_t ring_n = 0;
  uint32_t hot_n = 0;
  uint32_t agg_n = 0;
  uint32_t window_n = 0;
  uint32_t dedupe_n = 0;
  int64_t oldest_proc = 0;
  int64_t oldest_ring = 0;
  int64_t oldest_hot = 0;
  int64_t oldest_dedupe = 0;
  int64_t now = now_unix_ns();
  int64_t dedupe_cutoff = now - (int64_t)candidate_dedupe_window_s() * 1000000000LL;
  for (size_t i = 0; i < EDR_EVIDENCE_PROC_SLOTS; i++) {
    if (s_proc[i].pid != 0u) {
      proc_n++;
      if (s_proc[i].last_seen_ns > 0 &&
          (oldest_proc == 0 || s_proc[i].last_seen_ns < oldest_proc)) {
        oldest_proc = s_proc[i].last_seen_ns;
      }
    }
  }
  for (size_t i = 0; i < EDR_EVIDENCE_RING_SLOTS; i++) {
    if (s_ring[i].used) {
      ring_n++;
      if (s_ring[i].event_time_ns > 0 &&
          (oldest_ring == 0 || s_ring[i].event_time_ns < oldest_ring)) {
        oldest_ring = s_ring[i].event_time_ns;
      }
    }
  }
  for (size_t i = 0; i < EDR_EVIDENCE_CONTEXT_RING_SLOTS; i++) {
    if (s_context_ring[i].used) {
      hot_n++;
      if (s_context_ring[i].event_time_ns > 0 &&
          (oldest_hot == 0 || s_context_ring[i].event_time_ns < oldest_hot)) {
        oldest_hot = s_context_ring[i].event_time_ns;
      }
    }
  }
  for (size_t i = 0; i < EDR_EVIDENCE_AGG_SLOTS; i++) {
    if (s_ordinary_agg[i].used) {
      agg_n++;
    }
  }
  for (size_t i = 0; i < EDR_EVIDENCE_CONTEXT_WINDOWS; i++) {
    if (s_context_windows[i].pid != 0u && s_context_windows[i].until_ns >= now) {
      window_n++;
    }
  }
  for (size_t i = 0; i < EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS; i++) {
    if (s_candidate_dedupe[i].used && s_candidate_dedupe[i].last_ns >= dedupe_cutoff) {
      dedupe_n++;
      if (s_candidate_dedupe[i].last_ns > 0 &&
          (oldest_dedupe == 0 || s_candidate_dedupe[i].last_ns < oldest_dedupe)) {
        oldest_dedupe = s_candidate_dedupe[i].last_ns;
      }
    }
  }
  st.process_slots_used = proc_n;
  st.process_slots_capacity = EDR_EVIDENCE_PROC_SLOTS;
  st.ring_events = ring_n;
  st.ring_capacity = EDR_EVIDENCE_RING_SLOTS;
  st.hot_ring_events = hot_n;
  st.hot_ring_capacity = EDR_EVIDENCE_CONTEXT_RING_SLOTS;
  st.metrics_minutes = metric_slots_used();
  st.metrics_capacity = EDR_EVIDENCE_METRIC_SLOTS;
  st.aggregate_slots_used = agg_n;
  st.aggregate_slots_capacity = EDR_EVIDENCE_AGG_SLOTS;
  st.context_windows_used = window_n;
  st.context_windows_capacity = EDR_EVIDENCE_CONTEXT_WINDOWS;
  st.candidate_dedup_slots_used = dedupe_n;
  st.candidate_dedup_capacity = EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS;
  st.process_slots_utilization_bps = utilization_bps(proc_n, EDR_EVIDENCE_PROC_SLOTS);
  st.ring_utilization_bps = utilization_bps(ring_n, EDR_EVIDENCE_RING_SLOTS);
  st.hot_ring_utilization_bps = utilization_bps(hot_n, EDR_EVIDENCE_CONTEXT_RING_SLOTS);
  st.metrics_utilization_bps = utilization_bps(st.metrics_minutes, EDR_EVIDENCE_METRIC_SLOTS);
  st.aggregate_utilization_bps = utilization_bps(agg_n, EDR_EVIDENCE_AGG_SLOTS);
  st.context_windows_utilization_bps = utilization_bps(window_n, EDR_EVIDENCE_CONTEXT_WINDOWS);
  st.candidate_dedup_utilization_bps =
      utilization_bps(dedupe_n, EDR_EVIDENCE_CANDIDATE_DEDUP_SLOTS);
  st.oldest_process_last_seen_ns = oldest_proc;
  st.oldest_ring_event_time_ns = oldest_ring;
  st.oldest_hot_ring_event_time_ns = oldest_hot;
  st.oldest_candidate_dedup_ns = oldest_dedupe;
  st.static_bytes = (uint64_t)sizeof(s_proc) + (uint64_t)sizeof(s_ring) +
                    (uint64_t)sizeof(s_ring_file_source) +
                    (uint64_t)sizeof(s_context_ring) + (uint64_t)sizeof(s_context_evictions) +
                    (uint64_t)sizeof(s_context_windows) +
                    (uint64_t)sizeof(s_metrics) + (uint64_t)sizeof(s_candidate_dedupe) +
                    (uint64_t)sizeof(s_ordinary_agg);
#if defined(EDR_HAVE_SQLITE)
  st.static_bytes += sizeof(s_pre_files);
  refresh_db_size_status();
  st.db_bytes = s_status.db_bytes;
  st.wal_bytes = s_status.wal_bytes;
  st.shm_bytes = s_status.shm_bytes;
  st.physical_bytes = s_status.physical_bytes;
  st.physical_accounting_available = s_status.physical_accounting_available;
  uint64_t capacity = (uint64_t)st.max_db_mb * 1024ULL * 1024ULL;
  capacity_pressure = st.db_open && capacity > 0u &&
      (st.db_bytes > capacity || st.wal_bytes > capacity - st.db_bytes);
  if (capacity_pressure && !st.last_error[0]) {
    /* Snapshot only: do not overwrite an operational failure, count a write
     * refusal, or persist a stale capacity error after space is recovered. */
    copy_s(st.last_error, sizeof(st.last_error),
           "evidence cache DB/WAL over configured capacity; retained data remains readable");
  }
  st.db_utilization_bps = utilization_bps(st.db_bytes + st.wal_bytes,
                                          (uint64_t)st.max_db_mb * 1024ULL * 1024ULL);
  refresh_candidate_inventory_status(&st);
  pmfe_refresh_inventory(&st);
#endif
  /* This is health degradation, not the ingestion throttle predicate. An
   * opened protected legacy store can remain readable while over capacity. */
  st.capacity_pressure = capacity_pressure ? 1u : 0u;
  st.pressure_active = (!st.db_open || evidence_cache_pressure_active() ||
                        capacity_pressure) ? 1u : 0u;
  {
    EdrHeavyHitterSummary hh_sum;
    uint64_t max_bytes = (uint64_t)st.max_db_mb * 1024ULL * 1024ULL;
    edr_hh_summarize(&s_heavy_hitters, edr_monotonic_ns() / 1000000u,
                     st.physical_bytes, max_bytes, &hh_sum);
    st.hh_tracked_slots = hh_sum.tracked_slots;
    st.hh_session_bytes = hh_sum.session_bytes;
    st.hh_session_active_ms = hh_sum.session_active_ms;
    st.hh_ingest_bytes_per_active_hour = hh_sum.ingest_bytes_per_active_hour;
    st.hh_fill_eta_hours = hh_sum.fill_eta_hours;
    st.hh_top1_share_bps = hh_sum.top1_share_bps;
    st.hh_top5_share_bps = hh_sum.top5_share_bps;
  }
  st.ar_enabled = s_adaptive_retention.cfg.enabled ? 1u : 0u;
  st.ar_effective_recent_hours = s_adaptive_retention.effective_recent_hours
      ? s_adaptive_retention.effective_recent_hours : st.retention_hours;
  st.ar_min_hours = s_adaptive_retention.min_hours;
  st.ar_max_hours = s_adaptive_retention.max_hours;
  st.ar_net_live_bytes = s_adaptive_retention.last_net_live_bytes;
  st.ar_freelist_bytes = s_adaptive_retention.last_freelist_bytes;
  st.ar_reclaimable_bytes = s_adaptive_retention.last_reclaimable_bytes;
  st.ar_ewma_ingest_bph = s_adaptive_retention.ewma_ingest_bph;
  copy_s(st.ar_last_action, sizeof(st.ar_last_action),
         edr_ar_action_str((uint32_t)s_adaptive_retention.last_action));
  copy_s(st.ar_last_reason, sizeof(st.ar_last_reason),
         edr_ar_reason_str((uint32_t)s_adaptive_retention.last_reason));
  *out = st;
  evidence_cache_unlock();
}

static void json_escape(char *dst, size_t cap, const char *s) {
  if (!dst || cap == 0u) {
    return;
  }
  size_t o = 0;
  dst[o++] = '"';
  if (!s) {
    s = "";
  }
  for (; *s && o + 2u < cap; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      dst[o++] = '\\';
      dst[o++] = (char)c;
    } else if (c < 0x20u) {
      dst[o++] = ' ';
    } else {
      dst[o++] = (char)c;
    }
  }
  if (o + 1u < cap) {
    dst[o++] = '"';
  }
  dst[o < cap ? o : cap - 1u] = '\0';
}

typedef struct {
  int has_type;
  uint32_t type;
  uint32_t pid;
  int has_process_start_key;
  uint64_t process_start_key;
  int has_process_creation_filetime_100ns;
  uint64_t process_creation_filetime_100ns;
  uint32_t limit;
  uint32_t time_window_s;
  int64_t from_ns, until_ns;
  char endpoint_id[48];
  char process_name_contains[513];
  char process_path_contains[4097];
  char cmdline_contains[4097];
  char file_path_contains[4097];
  char file_sha256[65];
  char file_ext[32];
  char remote_ip[129];
  uint32_t remote_port;
  char registry_key_contains[256];
} RtqFilter;

static int contains_ci(const char *haystack, const char *needle) {
  if (!needle || !needle[0]) {
    return 1;
  }
  if (!haystack || !haystack[0]) {
    return 0;
  }
  size_t nn = strlen(needle);
  for (const char *h = haystack; *h; h++) {
    size_t i = 0;
    while (i < nn && h[i] &&
           tolower((unsigned char)h[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nn) {
      return 1;
    }
  }
  return 0;
}

static int same_ci(const char *a, const char *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int path_ext_matches(const char *path, const char *ext) {
  if (!ext || !ext[0]) {
    return 1;
  }
  if (!path || !path[0]) {
    return 0;
  }
  const char *dot = strrchr(path, '.');
  if (!dot || !dot[0]) {
    return 0;
  }
  if (ext[0] == '.') {
    return same_ci(dot, ext);
  }
  return same_ci(dot + 1, ext);
}

static int json_get_string(const char *json, const char *key, char *out, size_t cap) {
  if (!json || !key || !out || cap == 0u) {
    return -1;
  }
  out[0] = '\0';
  char pat[80];
  snprintf(pat, sizeof(pat), "\"%s\"", key);
  const char *p = strstr(json, pat);
  if (!p) {
    return -1;
  }
  const char *colon = strchr(p + strlen(pat), ':');
  if (!colon) {
    return -1;
  }
  const char *q = strchr(colon + 1, '"');
  if (!q) {
    return -1;
  }
  q++;
  size_t o = 0;
  while (*q && *q != '"' && o + 1u < cap) {
    if (*q == '\\' && q[1]) {
      q++;
      if (*q == 'n' || *q == 'r' || *q == 't') {
        out[o++] = ' ';
      } else {
        out[o++] = *q;
      }
      q++;
      continue;
    }
    out[o++] = *q++;
  }
  out[o] = '\0';
  return out[0] ? 0 : -1;
}

static int json_get_u64(const char *json, const char *key, uint64_t *out) {
  char text[64];
  char pattern[80];
  const char *p;
  char *end = NULL;
  unsigned long long value;
  if (!json || !key || !out) {
    return -1;
  }
  if (json_get_string(json, key, text, sizeof(text)) == 0) {
    if (text[0] < '0' || text[0] > '9') {
      return -1;
    }
    errno = 0;
    value = strtoull(text, &end, 10);
    if (errno != ERANGE && end != text && *end == '\0') {
      *out = (uint64_t)value;
      return 0;
    }
    return -1;
  }
  snprintf(pattern, sizeof(pattern), "\"%s\"", key);
  p = strstr(json, pattern);
  if (!p) {
    return -1;
  }
  p = strchr(p + strlen(pattern), ':');
  if (!p) {
    return -1;
  }
  do {
    p++;
  } while (*p && isspace((unsigned char)*p));
  if (*p < '0' || *p > '9') {
    return -1;
  }
  errno = 0;
  value = strtoull(p, &end, 10);
  if (errno == ERANGE || end == p ||
      (*end != ',' && *end != '}' && !isspace((unsigned char)*end))) {
    return -1;
  }
  *out = (uint64_t)value;
  return 0;
}

static uint32_t event_type_from_name(const char *s, int *ok) {
  if (ok) {
    *ok = 1;
  }
  if (!s || !s[0]) {
    if (ok) {
      *ok = 0;
    }
    return 0u;
  }
  if (strcmp(s, "process") == 0 || strcmp(s, "process_create") == 0) {
    return (uint32_t)EDR_EVENT_PROCESS_CREATE;
  }
  if (strcmp(s, "network") == 0 || strcmp(s, "net") == 0 || strcmp(s, "connect") == 0) {
    return (uint32_t)EDR_EVENT_NET_CONNECT;
  }
  if (strcmp(s, "dns") == 0) {
    return (uint32_t)EDR_EVENT_NET_DNS_QUERY;
  }
  if (strcmp(s, "tls") == 0) {
    return (uint32_t)EDR_EVENT_NET_TLS_HANDSHAKE;
  }
  if (strcmp(s, "file") == 0 || strcmp(s, "file_write") == 0) {
    return (uint32_t)EDR_EVENT_FILE_WRITE;
  }
  if (strcmp(s, "registry") == 0 || strcmp(s, "reg") == 0) {
    return (uint32_t)EDR_EVENT_REG_SET_VALUE;
  }
  if (strcmp(s, "script") == 0 || strcmp(s, "powershell") == 0) {
    return (uint32_t)EDR_EVENT_SCRIPT_POWERSHELL;
  }
  if (strcmp(s, "webshell") == 0) {
    return (uint32_t)EDR_EVENT_WEBSHELL_DETECTED;
  }
  if (strcmp(s, "shellcode") == 0) {
    return (uint32_t)EDR_EVENT_PROTOCOL_SHELLCODE;
  }
  if (strcmp(s, "pmfe") == 0) {
    return (uint32_t)EDR_EVENT_PMFE_SCAN_RESULT;
  }
  char *end = NULL;
  unsigned long v = strtoul(s, &end, 10);
  if (end != s && *end == '\0' && v <= 0xffffffffUL) {
    return (uint32_t)v;
  }
  if (ok) {
    *ok = 0;
  }
  return 0u;
}

static int rtq_filter_text(const cJSON *root,const char *canonical,const char *alias,
                            char *out,size_t cap) {
  const cJSON *v=cJSON_GetObjectItemCaseSensitive(root,canonical);
  const cJSON *old=alias?cJSON_GetObjectItemCaseSensitive(root,alias):NULL;
  if(v && old && (!cJSON_IsString(v)||!cJSON_IsString(old)||strcmp(v->valuestring,old->valuestring)))return 0;
  if(!v)v=old;if(!v)return 1;
  if(!cJSON_IsString(v)||!v->valuestring||strlen(v->valuestring)>=cap)return 0;
  memcpy(out,v->valuestring,strlen(v->valuestring)+1);return 1;
}
static int rtq_filter_u32(const cJSON *root,const char *key,uint32_t *out,uint32_t min,uint32_t max) {
  const cJSON *v=cJSON_GetObjectItemCaseSensitive(root,key);if(!v)return 1;
  if(!cJSON_IsNumber(v)||v->valuedouble<min||v->valuedouble>max||v->valuedouble!=(double)(uint32_t)v->valuedouble)return 0;
  *out=(uint32_t)v->valuedouble;return 1;
}
static int parse_rtq_filter(const char *json, RtqFilter *f) {
  memset(f,0,sizeof(*f));f->limit=50u;f->time_window_s=600u;
  if(!json)return 0;
  cJSON *root=edr_egress_parse_purpose_object(json,strlen(json));if(!root)return -1;
  int ok=rtq_filter_text(root,"endpoint_id",NULL,f->endpoint_id,sizeof(f->endpoint_id)) &&
      rtq_filter_text(root,"process_name","process_name_contains",f->process_name_contains,sizeof(f->process_name_contains)) &&
      rtq_filter_text(root,"process_path",NULL,f->process_path_contains,sizeof(f->process_path_contains)) &&
      rtq_filter_text(root,"process_cmdline","cmdline_contains",f->cmdline_contains,sizeof(f->cmdline_contains)) &&
      rtq_filter_text(root,"file_path","file_path_contains",f->file_path_contains,sizeof(f->file_path_contains)) &&
      rtq_filter_text(root,"file_sha256","sha256",f->file_sha256,sizeof(f->file_sha256)) &&
      rtq_filter_text(root,"file_ext",NULL,f->file_ext,sizeof(f->file_ext)) &&
      rtq_filter_text(root,"remote_ip",NULL,f->remote_ip,sizeof(f->remote_ip)) &&
      rtq_filter_text(root,"registry_key_contains",NULL,f->registry_key_contains,sizeof(f->registry_key_contains)) &&
      rtq_filter_u32(root,"remote_port",&f->remote_port,1u,65535u) &&
      rtq_filter_u32(root,"pid",&f->pid,1u,UINT32_MAX) &&
      rtq_filter_u32(root,"limit",&f->limit,1u,1000u) &&
      rtq_filter_u32(root,"time_window_s",&f->time_window_s,1u,604800u);
  if(json_get_u64(json,"process_start_key",&f->process_start_key)==0)f->has_process_start_key=f->process_start_key!=0u;
  if(json_get_u64(json,"process_creation_filetime_100ns",&f->process_creation_filetime_100ns)==0)f->has_process_creation_filetime_100ns=f->process_creation_filetime_100ns!=0u;
  char et[65]={0};ok=ok&&rtq_filter_text(root,"event_type","type",et,sizeof(et));
  if(ok && et[0]){int known=0;f->type=event_type_from_name(et,&known);f->has_type=known;ok=known;}
  cJSON_Delete(root);return ok?0:-1;
}

static int rtq_match_common(const RtqFilter *f, uint32_t type, uint32_t pid,
                            int64_t event_time_ns, const char *endpoint_id,
                            const char *process_name, const char *cmdline, const char *process_path,
                            const char *file_path, const char *remote_ip, uint32_t remote_port,
                            const char *registry_key, uint64_t process_start_key,
                            uint64_t process_creation_filetime_100ns) {
  int64_t cutoff = f->from_ns ? f->from_ns : now_unix_ns() - (int64_t)f->time_window_s * 1000000000LL;
  if (f->until_ns && (event_time_ns <= 0 || event_time_ns > f->until_ns)) return 0;
  if (event_time_ns > 0 && event_time_ns < cutoff) {
    return 0;
  }
  if (f->has_type && f->type != type) {
    return 0;
  }
  if (f->pid != 0u && f->pid != pid) {
    return 0;
  }
  if (f->has_process_start_key && f->process_start_key != process_start_key) {
    return 0;
  }
  if (f->has_process_creation_filetime_100ns &&
      f->process_creation_filetime_100ns != process_creation_filetime_100ns) {
    return 0;
  }
  if (f->endpoint_id[0] && endpoint_id && endpoint_id[0] &&
      strcmp(f->endpoint_id, endpoint_id) != 0) {
    return 0;
  }
  if (!contains_ci(process_name, f->process_name_contains)) {
    return 0;
  }
  if (!contains_ci(process_path, f->process_path_contains) ||
      (f->remote_port && f->remote_port != remote_port)) return 0;
  if (!contains_ci(cmdline, f->cmdline_contains)) {
    return 0;
  }
  if (!contains_ci(file_path, f->file_path_contains)) {
    return 0;
  }
  if (f->remote_ip[0] && (!remote_ip || strcmp(f->remote_ip, remote_ip) != 0)) {
    return 0;
  }
  if (!contains_ci(registry_key, f->registry_key_contains)) {
    return 0;
  }
  return 1;
}

static void appendf(char *out, size_t cap, size_t *off, const char *fmt, ...) {
  if (!out || !off || *off >= cap) {
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(out + *off, cap - *off, fmt, ap);
  va_end(ap);
  if (n < 0) {
    return;
  }
  size_t nn = (size_t)n;
  if (nn >= cap - *off) {
    *off = cap - 1u;
  } else {
    *off += nn;
  }
}

static int append_event_json(char *out, size_t cap, size_t *off, int *first,
                              const char *source, int64_t event_time_ns,
                              uint32_t type, uint32_t pid, uint32_t ppid,
                              const char *endpoint_id, const char *process_name,
                              const char *exe_path, const char *cmdline,
                              const char *file_path, const char *dns_query,
                              const char *remote_ip, uint32_t dst_port,
                              const char *registry_key, const char *registry_value,
                              const char *registry_op,
                              const char *process_start_key,
                              const char *process_creation_filetime_100ns,
                              const char *process_generation_source,
                              const char *source_completeness,
                              const char *source_truncated_fields) {
  char ep[120], pn[320], xp[1200], cl[1200], fp[1200], dns[640], rip[120], rk[1200], rv[640], ro[80];
  char start_key[48], creation[48], generation_source[160], source_state[80];
  char source_fields[EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN * 2u + 3u];
  json_escape(ep, sizeof(ep), endpoint_id);
  json_escape(pn, sizeof(pn), process_name);
  json_escape(xp, sizeof(xp), exe_path);
  json_escape(cl, sizeof(cl), cmdline);
  json_escape(fp, sizeof(fp), file_path);
  json_escape(dns, sizeof(dns), dns_query);
  json_escape(rip, sizeof(rip), remote_ip);
  json_escape(rk, sizeof(rk), registry_key);
  json_escape(rv, sizeof(rv), registry_value);
  json_escape(ro, sizeof(ro), registry_op);
  json_escape(start_key, sizeof(start_key), process_start_key);
  json_escape(creation, sizeof(creation), process_creation_filetime_100ns);
  json_escape(generation_source, sizeof(generation_source), process_generation_source);
  json_escape(source_state, sizeof(source_state), source_completeness);
  json_escape(source_fields, sizeof(source_fields), source_truncated_fields);
  /* Commit a row and its leading comma together. Leave space for two
   * uint32 counters and the closing JSON delimiters even on a full page. */
  const size_t footer = sizeof("],\"rows_scanned\":4294967295,\"rows_returned\":4294967295}") - 1u;
  if (*off >= cap || cap - *off <= footer) return 0;
  size_t available = cap - *off - footer;
  int written = snprintf(out + *off, available, "%s{\"source\":\"%s\",\"event_time_ns\":%lld,\"type\":%u,"
                          "\"pid\":%u,\"ppid\":%u,\"endpoint_id\":%s,\"process_name\":%s,"
                          "\"exe_path\":%s,\"cmdline\":%s,\"file_path\":%s,\"dns_query\":%s,"
                          "\"remote_ip\":%s,\"dst_port\":%u,\"registry_key\":%s,"
                          "\"registry_value\":%s,\"registry_op\":%s,\"process_start_key\":%s,"
                          "\"process_creation_filetime_100ns\":%s,\"process_generation_source\":%s,"
                          "\"source_completeness\":%s,\"source_truncated_fields\":%s}",
          *first ? "" : ",", source ? source : "", (long long)event_time_ns, type, pid, ppid,
          ep, pn, xp, cl, fp, dns, rip, dst_port, rk, rv, ro, start_key, creation,
          generation_source, source_state, source_fields);
  if (written < 0 || (size_t)written >= available) {
    out[*off] = '\0';
    return 0;
  }
  *off += (size_t)written;
  *first = 0;
  return 1;
}

static int evidence_cache_query_file_hash_json_locked(const char *file_sha256,
                                                       const char *file_path_contains,
                                                       const char *file_ext,
                                                       uint32_t limit,
                                                       char *out, size_t cap,
                                                       uint32_t *returned,
                                                       uint32_t *scanned,
                                                       int *truncated) {
  if (!out || cap == 0u) {
    return -1;
  }
  out[0] = '\0';
#if defined(EDR_HAVE_SQLITE)
  if (s_context_rollback.db) {
    if (returned) *returned = 0u;
    if (scanned) *scanned = 0u;
    if (truncated) *truncated = 0;
    return -1;
  }
#endif
  uint32_t ret = 0;
  uint32_t scan = 0;
  int partial = 0;
  uint32_t lim = limit;
  if (lim == 0u || lim > 500u) {
    lim = 50u;
  }

  size_t off = 0;
  int first = 1;
  appendf(out, cap, &off, "[");
  if (file_sha256 && file_sha256[0]) {
#if defined(EDR_HAVE_SQLITE)
    if (s_db) {
      const char *sql =
          "SELECT endpoint_id,path,sha256,pid,last_seen_ns "
          "FROM file_evidence WHERE sha256 = ? COLLATE NOCASE "
          "ORDER BY last_seen_ns DESC LIMIT ?;";
      sqlite3_stmt *st = NULL;
      if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK) {
        bind_text(st, 1, file_sha256);
        sqlite3_bind_int64(st, 2, (sqlite3_int64)(lim * 20u + 100u));
        while (sqlite3_step(st) == SQLITE_ROW && ret < lim) {
          const char *ep = (const char *)sqlite3_column_text(st, 0);
          const char *path = (const char *)sqlite3_column_text(st, 1);
          const char *sha = (const char *)sqlite3_column_text(st, 2);
          uint32_t pid = (uint32_t)sqlite3_column_int64(st, 3);
          int64_t last_seen = sqlite3_column_int64(st, 4);
          scan++;
          if (!contains_ci(path, file_path_contains)) {
            continue;
          }
          if (!path_ext_matches(path, file_ext)) {
            continue;
          }
          char epj[120], pathj[1200], shaj[160];
          json_escape(epj, sizeof(epj), ep);
          json_escape(pathj, sizeof(pathj), path);
          json_escape(shaj, sizeof(shaj), sha);
          size_t row_start = off;
          appendf(out, cap, &off,
                  "%s{\"type\":\"file\",\"source\":\"file_evidence\",\"cache_hit\":true,"
                  "\"endpoint_id\":%s,\"path\":%s,\"sha256\":%s,\"pid\":%u,"
                  "\"last_seen_ns\":%lld}",
                  first ? "" : ",", epj, pathj, shaj, pid, (long long)last_seen);
          if (off >= cap - 1u) {
            off = row_start;
            out[off] = '\0';
            partial = 1;
            break;
          }
          first = 0;
          ret++;
        }
        sqlite3_finalize(st);
      }
    }
#endif
  }
  appendf(out, cap, &off, "]");
  out[cap - 1u] = '\0';
  if (returned) {
    *returned = ret;
  }
  if (scanned) {
    *scanned = scan;
  }
  if (truncated) {
    *truncated = partial;
  }
  return 0;
}

int edr_local_evidence_cache_query_file_hash_json(const char *file_sha256,
                                                  const char *file_path_contains,
                                                  const char *file_ext,
                                                  uint32_t limit,
                                                  char *out, size_t cap,
                                                  uint32_t *returned,
                                                  uint32_t *scanned,
                                                  int *truncated) {
  int rc;
  if (!out || cap == 0u) return -1;
  evidence_cache_lock();
  rc = evidence_cache_query_file_hash_json_locked(file_sha256, file_path_contains, file_ext,
                                                   limit, out, cap, returned, scanned, truncated);
  evidence_cache_unlock();
  return rc;
}

static void append_json_array_items(char *out, size_t cap, size_t *off, int *first,
                                    const char *array_json) {
  if (!out || !off || !first || !array_json) {
    return;
  }
  const char *b = strchr(array_json, '[');
  const char *e = strrchr(array_json, ']');
  if (!b || !e || e <= b + 1) {
    return;
  }
  b++;
  while (b < e && isspace((unsigned char)*b)) {
    b++;
  }
  while (e > b && isspace((unsigned char)e[-1])) {
    e--;
  }
  if (e <= b) {
    return;
  }
  if (!*first) {
    appendf(out, cap, off, ",");
  }
  size_t n = (size_t)(e - b);
  if (n > 0u) {
    if (n > (size_t)2147483647) {
      n = (size_t)2147483647;
    }
    appendf(out, cap, off, "%.*s", (int)n, b);
    *first = 0;
  }
}

/* A synchronous request owns at most one cache snapshot and the existing
 * signed result envelope (<=16383 bytes). Try-lock failure is a visible finite
 * pin-capacity refusal; no investigation can leave a permanent cache pin. */
static int evidence_cache_try_query_lock(void) {
#if defined(_WIN32)
  if (!TryAcquireSRWLockExclusive(&s_evidence_cache_lock)) return 0;
#else
  if (pthread_mutex_trylock(&s_evidence_cache_lock) != 0) return 0;
#endif
  s_evidence_cache_lock_tls.wait_ns = 0;
  s_evidence_cache_lock_tls.acquired_ns = evidence_cache_clock_ns();
  return 1;
}

static int authorized_query_number(const cJSON *root, const char *name,
                                  int64_t min, int64_t max, int64_t *out) {
  const cJSON *v = cJSON_GetObjectItemCaseSensitive(root, name);
  if (!cJSON_IsNumber(v) || v->valuedouble < (double)min || v->valuedouble > (double)max ||
      v->valuedouble != (double)(int64_t)v->valuedouble) return 0;
  *out = (int64_t)v->valuedouble; return 1;
}

static cJSON *authorized_query_row(const RtqFilter *f, const char *source,
    int64_t ts, uint32_t type, uint32_t pid, uint32_t ppid, const char *const fields[16]) {
  static const char *const names[16] = {"endpoint_id", "process_name", "exe_path", "cmdline",
    "file_path", "dns_query", "remote_ip", "registry_key", "registry_value", "registry_op",
    "process_start_key", "process_creation_filetime_100ns", "process_generation_source",
    "source_completeness", "source_truncated_fields", "dst_port"};
  cJSON *row = cJSON_CreateObject();
  if (!row || !cJSON_AddStringToObject(row, "source", source) ||
      !cJSON_AddNumberToObject(row, "event_time_ns", (double)ts) ||
      !cJSON_AddNumberToObject(row, "type", type) || !cJSON_AddNumberToObject(row, "pid", pid) ||
      !cJSON_AddNumberToObject(row, "ppid", ppid)) goto failed;
  for (unsigned i = 0; i < 15; ++i) {
    if (i == 3 && !f->cmdline_contains[0]) continue;
    if (i == 4 && !f->file_path_contains[0] && (!f->has_type || f->type != EDR_EVENT_FILE_WRITE)) continue;
    if (i == 5 && (!f->has_type || f->type != EDR_EVENT_NET_DNS_QUERY)) continue;
    if (i == 6 && !f->remote_ip[0] && !f->remote_port && (!f->has_type || f->type != EDR_EVENT_NET_CONNECT)) continue;
    if (i >= 7 && i <= 9 && !f->registry_key_contains[0] && (!f->has_type || f->type != EDR_EVENT_REG_SET_VALUE)) continue;
    if (i == 8 && !fields[i]) continue; /* Unobserved registry name is not a default. */
    const char *value = fields[i] ? fields[i] : "";
    if (strlen(value) > 8192u || !manifest_utf8_valid(value) || !cJSON_AddStringToObject(row, names[i], value)) goto failed;
  }
  if (f->remote_ip[0] || f->remote_port || (f->has_type && f->type == EDR_EVENT_NET_CONNECT)) {
    if (!cJSON_AddNumberToObject(row, "dst_port", fields[15] ? strtoul(fields[15], NULL, 10) : 0)) goto failed;
  }
  return row;
failed:
  cJSON_Delete(row); return NULL;
}

#if defined(EDR_HAVE_SQLITE)
typedef struct { int64_t expires_ms; uint64_t until_mono_ns; } EvidenceQueryDeadline;
static int evidence_query_acquire_lock(uint64_t started_mono_ns, const EvidenceQueryDeadline *deadline, int live_preset);
static int authorized_query_interrupted(void *arg) {
  const EvidenceQueryDeadline *deadline = (const EvidenceQueryDeadline *)arg;
  return alert_window_now_ms() >= deadline->expires_ms ||
         edr_monotonic_ns() >= deadline->until_mono_ns;
}

/* File writes arrive in a different order from their event timestamps:
 * a window can promote prior observations into the ring after a newer write.
 * Keep exact integer sort keys until selection, within the existing row and
 * serialized-byte caps. Pre-context digests identify repeated bundle items. */
typedef struct {
  int64_t ts;
  size_t bytes;
  cJSON *row;
  unsigned char pre_digest[32];
  char source_key[65];
  const RingSlot *slot;
  int pre;
  unsigned sources;
} RecentFileRow;

/* Candidate SQL is newest first. Keep a bounded copy before time-based
 * eviction. Only a truncated, unfiltered workbench result can use it. */
#define FILE_QUERY_RESERVE 3u
typedef struct {
  EdrBehaviorRecord *subject;
  RecentFileRow rows[FILE_QUERY_RESERVE];
  unsigned count;
  size_t bytes;
} FileQueryReserve;

/* A retained candidate may be routine background traffic. Use the existing
 * Windows policy on the already-authorized file and writer fields only. */
static int important_file_projection(FileQueryReserve *reserve, const cJSON *row) {
  EdrBehaviorRecord *subject = reserve->subject;
  subject->type = EDR_EVENT_FILE_WRITE;
  subject->priority = 2u;
  if (!copy_s(subject->file_path,sizeof(subject->file_path),cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"file_path"))) ||
      !copy_s(subject->process_name,sizeof(subject->process_name),cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"process_name"))) ||
      !copy_s(subject->exe_path,sizeof(subject->exe_path),cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"exe_path")))) return 0;
  EdrWindowsEventPolicy policy;
  edr_windows_event_policy_evaluate(subject,&policy);
  return policy.applies && (policy.high_value || policy.suspicious);
}

static int unfiltered_file_preset(const RtqFilter *f) {
  return f->limit == 50 && f->time_window_s == 600 && !f->pid &&
      !f->has_process_start_key && !f->has_process_creation_filetime_100ns &&
      !f->process_name_contains[0] && !f->process_path_contains[0] &&
      !f->cmdline_contains[0] && !f->file_path_contains[0] && !f->remote_ip[0] &&
      !f->remote_port && !f->registry_key_contains[0];
}

typedef struct {
  const RtqFilter *filter;
  EvidenceQueryDeadline *deadline;
  cJSON *rows;
  size_t envelope, *encoded_bytes;
  unsigned *returned;
  int *matched,*partial;
  const char *error;
  RecentFileRow *recent;
  int64_t omitted_at;
  FileQueryReserve *reserve;
} EvidenceQueueQuery;

/* Only these sources have a verifiable candidate signal. Each bit may
 * participate at most once. A pre-context digest is not an event ID. */
enum { FILE_PRE = 1, FILE_RING = 2, FILE_POST = 4, FILE_CANDIDATE = 8 };

static int file_projection_matches(const cJSON *base, const cJSON *rich) {
  const cJSON *field;
  cJSON_ArrayForEach(field, base) {
    if (!strcmp(field->string,"source") || !strcmp(field->string,"event_time_ns")) continue;
    if (!strcmp(field->string,"exe_path") && cJSON_IsString(field) && !*field->valuestring) continue;
    if (!cJSON_Compare(field,cJSON_GetObjectItemCaseSensitive(rich,field->string),1)) return 0;
  }
  return 1;
}

static unsigned file_projection_key(const cJSON *row, const char *tenant, const char *source_id,
                                    unsigned source, char key[65]) {
  if (!source_id || !*source_id || !source) return 0;
  const char *endpoint=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"endpoint_id"));
  const char *path=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"file_path"));
  const char *quality=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"source_completeness"));
  const char *omitted=cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"source_truncated_fields"));
  uint64_t number;
  int64_t pid;
  if (!endpoint || !*endpoint || !path || !*path || !quality ||
      (*quality && strcmp(quality,"COMPLETE")) || !omitted || *omitted ||
      !authorized_query_number(row,"pid",1,UINT32_MAX,&pid) ||
      !sqlite_decimal_u64(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"process_start_key")),&number) ||
      !sqlite_decimal_u64(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row,"process_creation_filetime_100ns")),&number)) return 0;
  if (source == FILE_CANDIDATE) {
    char prefix[EDR_BR_ID_LEN+8];
    int n = snprintf(prefix,sizeof(prefix),"p0-%s-e-",endpoint);
    if (n<=0 || (size_t)n>=sizeof(prefix) || strncmp(source_id,prefix,(size_t)n) ||
        strlen(source_id+n)!=64 || strspn(source_id+n,"0123456789abcdef")!=64) return 0;
    memcpy(key,source_id+n,65);
  } else {
    if (strlen(source_id)>=EDR_BR_ID_LEN) return 0;
    EdrSha256Ctx ctx;
    candidate_signal_begin(&ctx,endpoint,tenant,source_id);
    candidate_signal_end(&ctx,key);
  }
  return source;
}

/* Find the longest newest prefix that still fits the reserved candidates.
 * Never evict the newest event. A candidate already represented in the
 * prefix costs no additional bytes or row. */
static void include_file_candidates(EvidenceQueueQuery *q) {
  FileQueryReserve *reserve = q->reserve;
  if (!reserve || !reserve->count || !*q->partial || !*q->returned) return;
  unsigned n = *q->returned;
  unsigned at[FILE_QUERY_RESERVE];
  for (unsigned j=0; j<reserve->count; ++j) {
    const RecentFileRow *saved = &reserve->rows[j];
    at[j] = n;
    for (unsigned i=0; i<n; ++i) {
      const RecentFileRow *r = &q->recent[i];
      if (r->ts == saved->ts && r->sources && !strcmp(saved->source_key, r->source_key) &&
          file_projection_matches(r->row, saved->row)) {
        at[j] = i;
        break;
      }
    }
  }
  size_t prefix_bytes = *q->encoded_bytes;
  for (unsigned keep=n; keep; --keep) {
    unsigned count = keep;
    size_t bytes = prefix_bytes;
    for (unsigned j=0; j<reserve->count; ++j) {
      if (at[j] < keep) continue;
      ++count;
      bytes += reserve->rows[j].bytes;
    }
    if (count <= q->filter->limit && bytes <= q->envelope) {
      for (unsigned i=keep; i<n; ++i) cJSON_Delete(q->recent[i].row);
      n = keep;
      for (unsigned j=0; j<reserve->count; ++j) {
        if (at[j] < keep) continue;
        RecentFileRow *saved = &reserve->rows[j];
        unsigned pos = n;
        while (pos && q->recent[pos-1].ts < saved->ts) --pos;
        memmove(q->recent+pos+1, q->recent+pos, (n-pos)*sizeof(*q->recent));
        q->recent[pos] = *saved;
        saved->row = NULL;
        ++n;
      }
      *q->returned = n;
      *q->encoded_bytes = bytes;
      return;
    }
    prefix_bytes -= q->recent[keep-1].bytes;
  }
}
/* Merge the already-authorized projections from all bounded stores. Once
 * any row is omitted, older rows cannot fill its place and make the result
 * look continuous. Equal times keep source order, never merge by PID/path.
 * Takes ownership of row, including on failure. */
static int select_recent_file(EvidenceQueueQuery *q, cJSON *row,
                              int64_t ts, const unsigned char *pre_digest, const RingSlot *slot,
                              const char *tenant, const char *source_id, unsigned source) {
  if (!row) goto failed;
  *q->matched = 1;
  unsigned n = *q->returned;
  /* One hot slot can be promoted to the result ring by many alerts.
   * Never collapse different captures or independent durable sources. */
  if (slot && slot->capture_seq) {
    for (unsigned i=0; i<n; ++i) {
      const RingSlot *other = q->recent[i].slot;
      if (other && other->capture_seq == slot->capture_seq && !memcmp(other,slot,sizeof(*slot))) {
        cJSON_Delete(row);
        return 1;
      }
    }
  }
  char key[65];
  unsigned member=file_projection_key(row,tenant,source_id,source,key);
  unsigned replace=n;
  if (member) {
    for (unsigned i=0;i<n;++i) {
      RecentFileRow *old=&q->recent[i];
      if (old->ts!=ts || !old->sources || (old->sources & member) ||
          strcmp(old->source_key,key)) continue;
      if (member < old->sources) {
        if (!file_projection_matches(row,old->row)) continue;
        old->sources |= member;
        if (pre_digest) {
          old->pre=1;
          memcpy(old->pre_digest,pre_digest,32);
        }
        cJSON_Delete(row);
        return 1;
      }
      if (!file_projection_matches(old->row,row)) continue;
      replace=i;
      break;
    }
  }
  int omitted = replace == n && (ts <= q->omitted_at ||
      (n == q->filter->limit && ts <= q->recent[n-1].ts));
  int reserve = q->reserve && member == FILE_CANDIDATE &&
      q->reserve->count < FILE_QUERY_RESERVE && important_file_projection(q->reserve,row);
  if (omitted && !reserve) {
    *q->partial = 1;
    cJSON_Delete(row);
    return 1;
  }
  char *encoded = cJSON_PrintUnformatted(row);
  if (!encoded) goto failed;
  /* The terminal stores JSON as a quoted raw_detail string before
   * projection. Include the extra escaping of Windows paths and keys.
   * Unformatted JSON cannot contain unescaped control bytes. */
  size_t bytes = 1u;
  for (const char *p = encoded; *p; ++p)
    bytes += (*p == '"' || *p == '\\') ? 2u : 1u;
  cJSON_free(encoded);
  /* Bound the entire reserve to one fifth of the signed result slot. */
  if (reserve && bytes + q->reserve->bytes <= q->envelope / 5u) {
    RecentFileRow *saved = &q->reserve->rows[q->reserve->count];
    saved->row = cJSON_Duplicate(row, 1);
    if (!saved->row) goto failed;
    saved->bytes = bytes;
    saved->ts = ts;
    memcpy(saved->source_key, key, sizeof(key));
    q->reserve->bytes += bytes;
    ++q->reserve->count;
  }
  if (omitted) {
    *q->partial = 1;
    cJSON_Delete(row);
    return 1;
  }
  if (replace<n) {
    RecentFileRow *old=&q->recent[replace];
    size_t used=*q->encoded_bytes-old->bytes;
    unsigned keep=n;
    while (keep>replace+1 && bytes>q->envelope-used)
      used-=q->recent[--keep].bytes;
    if (bytes>q->envelope-used) {
      *q->partial=1;
      cJSON_Delete(row);
      return 1;
    }
    while (n>keep) {
      RecentFileRow *evicted=&q->recent[--n];
      q->omitted_at=evicted->ts;
      cJSON_Delete(evicted->row);
      *q->partial=1;
    }
    *q->returned=n;
    *q->encoded_bytes=used+bytes;
    old->sources|=member;
    cJSON_Delete(old->row);
    old->row=row;
    old->bytes=bytes;
    return 1;
  }
  unsigned pos = n;
  while (pos && q->recent[pos-1].ts < ts) --pos;
  while (n > pos && (n >= q->filter->limit || *q->encoded_bytes > q->envelope ||
                     bytes > q->envelope - *q->encoded_bytes)) {
    RecentFileRow *old = &q->recent[--n];
    *q->encoded_bytes -= old->bytes;
    q->omitted_at = old->ts;
    cJSON_Delete(old->row);
    *q->partial = 1;
  }
  *q->returned = n;
  if (*q->encoded_bytes > q->envelope || bytes > q->envelope - *q->encoded_bytes) {
    q->omitted_at = ts;
    *q->partial = 1;
    cJSON_Delete(row);
    return 1;
  }
  memmove(q->recent+pos+1, q->recent+pos, (n-pos)*sizeof(*q->recent));
  q->recent[pos] = (RecentFileRow){.ts=ts, .bytes=bytes, .row=row, .slot=slot, .pre=pre_digest!=NULL};
  q->recent[pos].sources=member;
  if (member) memcpy(q->recent[pos].source_key,key,65);
  if (pre_digest) memcpy(q->recent[pos].pre_digest,pre_digest,32);
  *q->encoded_bytes += bytes;
  *q->returned = n+1u;
  return 1;
failed:
  cJSON_Delete(row);
  q->error = "evidence query file projection allocation failed";
  return -1;
}

static int authorized_queue_cancel(void *opaque) {
  EvidenceQueueQuery *q=opaque;
  return authorized_query_interrupted(q->deadline);
}
static uint32_t evidence_wire_u32(const uint8_t *p) {
  return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
/* The frozen terminal protocol contains a numeric uint64 birth timestamp.
 * Bind its decimal lexeme before cJSON can round it through double. Ambiguous
 * duplicate members are rejected; this does not rewrite the frozen payload. */
static const cJSON *evidence_unique_member(const cJSON *object,const char *name) {
  const cJSON *found=NULL,*item=NULL;
  if(!cJSON_IsObject(object)) return NULL;
  cJSON_ArrayForEach(item,object) if(item->string && !strcmp(item->string,name)) {
    if(found) return NULL;
    found=item;
  }
  return found;
}
static int evidence_member_equals(const cJSON *object,const char *name,const char *expected) {
  const cJSON *item=evidence_unique_member(object,name);
  return cJSON_IsString(item) && !strcmp(item->valuestring,expected);
}
static int evidence_terminal_source_valid(const edr_v1_BehaviorEvent *event) {
  if(event->has_behavior_alert || !event->process_start_key || !event->process_creation_filetime_100ns) return 0;
  cJSON *ctx=cJSON_ParseWithOpts(event->ave_result_json,NULL,1);
  const cJSON *terminal=evidence_unique_member(ctx,"enforcement_terminal");
  const cJSON *process=evidence_unique_member(terminal,"process");
  const cJSON *pid=evidence_unique_member(terminal,"process_pid");
  const cJSON *birth=evidence_unique_member(process,"creation_filetime_100ns");
  char generation[32];
  snprintf(generation,sizeof(generation),"startkey-%016llx",(unsigned long long)event->process_start_key);
  int valid=evidence_member_equals(terminal,"phase","result") &&
      evidence_member_equals(terminal,"source_event_key",event->event_id) &&
      evidence_member_equals(terminal,"source_event_id",event->event_id) &&
      cJSON_IsNumber(pid) && pid->valuedouble==(double)event->pid &&
      evidence_member_equals(process,"generation_key",generation) && cJSON_IsNumber(birth);
  static const char key[]="\"creation_filetime_100ns\"";
  const char *p=event->ave_result_json; unsigned found=0;
  while(valid && (p=strstr(p,key))) {
    p+=sizeof(key)-1u; while(isspace((unsigned char)*p)) ++p;
    if(*p++!=':') { valid=0; break; }
    while(isspace((unsigned char)*p)) ++p;
    uint64_t value=0; unsigned digits=0;
    if(*p<'1' || *p>'9') { valid=0; break; }
    while(*p>='0' && *p<='9') {
      if(value>(UINT64_MAX-(uint64_t)(*p-'0'))/10u) { valid=0; break; }
      value=value*10u+(uint64_t)(*p++-'0'); ++digits;
    }
    while(isspace((unsigned char)*p)) ++p;
    if(!valid || digits>20 || value!=event->process_creation_filetime_100ns ||
        (*p!=',' && *p!='}') || found++) { valid=0; break; }
  }
  cJSON_Delete(ctx); return valid && found==1u;
}
/* Existing BAT1/BLZ4 framing and nanopb messages, projected through the same
 * signed-purpose field selector as candidate rows. No raw wire enters JSON. */
static int authorized_queue_visit(const char *event_id,const EdrStorageQueueLocalEvidenceOwner *owner,
    const uint8_t *wire,size_t size,void *opaque) {
  EvidenceQueueQuery *q=opaque;
  const RtqFilter *f=q->filter;
  uint8_t *decoded=NULL;
  edr_v1_BehaviorEvent *event=NULL;
  cJSON *row=NULL; char *encoded=NULL;
  int result=-1;
  if(authorized_queue_cancel(q)) { q->error="evidence query deadline reached"; return -1; }
  if(!wire || size<=16 || size>4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES || evidence_wire_u32(wire+4)!=1u) goto malformed;
  uint32_t magic=evidence_wire_u32(wire),raw=evidence_wire_u32(wire+8);
  if(raw<5 || raw>4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES) goto malformed;
  const uint8_t *body=wire+12;
  if(magic==EDR_TRANSPORT_BATCH_MAGIC_RAW) { if(raw!=size-12) goto malformed; }
  else if(magic==EDR_TRANSPORT_BATCH_MAGIC_LZ4) {
#ifdef EDR_HAVE_LZ4
    decoded=malloc(raw); if(!decoded) goto allocation_failed;
    if(LZ4_decompress_safe((const char*)body,(char*)decoded,(int)(size-12),(int)raw)!=(int)raw) goto malformed;
    body=decoded;
#else
    q->error="evidence query compressed decoder unavailable"; goto done;
#endif
  } else goto malformed;
  if(evidence_wire_u32(body)!=raw-4u) goto malformed;
  event=calloc(1,sizeof(*event)); if(!event) goto allocation_failed;
  pb_istream_t stream=pb_istream_from_buffer(body+4,raw-4);
  if(!pb_decode(&stream,edr_v1_BehaviorEvent_fields,event) || stream.bytes_left ||
      strcmp(event->event_id,event_id) || strcmp(event->tenant_id,owner->tenant_id) ||
      strcmp(event->endpoint_id,owner->endpoint_id) || event->event_time_ns!=owner->event_time_ns ||
      event->type!=(int32_t)owner->event_type || event->pid!=owner->pid || event->ppid!=owner->parent_pid ||
      event->process_start_key!=owner->process_start_key ||
      event->process_creation_filetime_100ns!=owner->process_creation_filetime_100ns) goto malformed;
  if(!strcmp(owner->diagnostic_reason,"enforcement_terminal_result") && !evidence_terminal_source_valid(event)) goto malformed;
  const char *file=event->which_detail==edr_v1_BehaviorEvent_file_tag ? event->detail.file.target_path : "";
  const char *ip=event->which_detail==edr_v1_BehaviorEvent_network_tag ? event->detail.network.dst_ip : "";
  const char *dns=event->which_detail==edr_v1_BehaviorEvent_dns_tag ? event->detail.dns.query_name : "";
  const char *reg=event->which_detail==edr_v1_BehaviorEvent_registry_tag ? event->detail.registry.key_path : "";
  const char *value=event->which_detail==edr_v1_BehaviorEvent_registry_tag ? event->detail.registry.value_name : "";
  const char *op=event->which_detail==edr_v1_BehaviorEvent_registry_tag ? event->detail.registry.operation : "";
  uint32_t port=event->which_detail==edr_v1_BehaviorEvent_network_tag ? event->detail.network.dst_port : 0u;
  if(!rtq_match_common(f,(uint32_t)event->type,event->pid,event->event_time_ns,event->endpoint_id,event->process_name,
      event->cmdline,event->exe_path,file,ip,port,reg,event->process_start_key,event->process_creation_filetime_100ns)) {
    result=1; goto done;
  }
  if(f->cmdline_contains[0] && strlen(event->cmdline)>8192u) { q->error="requested command exceeds the authorized field byte budget"; goto done; }
  char start[32],creation[32],port_text[16];
  sqlite_u64_decimal(event->process_start_key,start); sqlite_u64_decimal(event->process_creation_filetime_100ns,creation);
  snprintf(port_text,sizeof(port_text),"%u",port);
  const char *fields[16]={event->endpoint_id,event->process_name,event->exe_path,event->cmdline,file,dns,ip,reg,value,op,
      start,creation,event->process_generation_source,event->source_completeness,event->truncated_fields,port_text};
  row=authorized_query_row(f,"event_queue",event->event_time_ns,(uint32_t)event->type,event->pid,event->ppid,fields);
  if(q->recent) {
    result=select_recent_file(q,row,event->event_time_ns,NULL,NULL,NULL,NULL,0);
    row=NULL;goto done;
  }
  if(!row || !(encoded=cJSON_PrintUnformatted(row))) goto allocation_failed;
  *q->matched=1;
  size_t bytes=strlen(encoded)+1u;
  if(*q->returned>=f->limit || *q->encoded_bytes>q->envelope || bytes>q->envelope-*q->encoded_bytes) {
    *q->partial=1; result=0; goto done;
  }
  if(!cJSON_AddItemToArray(q->rows,row)) goto allocation_failed;
  row=NULL; *q->encoded_bytes+=bytes; ++*q->returned;
  result=*q->returned<f->limit ? 1 : 0;
  if(!result) *q->partial=1;
  goto done;
malformed:
  q->error="evidence query local wire identity or encoding invalid"; goto done;
allocation_failed:
  q->error="evidence query local projection allocation failed";
done:
  cJSON_free(encoded); cJSON_Delete(row); free(event); free(decoded); return result;
}

/* The existing signed cached query is the only consumer. Reading retained
 * context adds no producer work, new upload purpose, index, or background scan.
 * A request shares its result/deadline limits across candidates and context. */
static const char *authorized_context_text(const cJSON *object, const char *name) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, name);
  return !value ? "" : cJSON_IsString(value) ? value->valuestring : NULL;
}

/* Two-path json_extract returns JSON text and preserves the original number
 * token. Older bundle rewrites used scientific notation; a single-path REAL
 * extraction would round nearby nanoseconds before authorization filtering.
 * Accept only a positive, exactly integral int64, including decimal exponents. */
static int authorized_context_timestamp(sqlite3_stmt *st, int column, int64_t *out) {
  const char *raw = (const char *)sqlite3_column_text(st, column);
  if (!raw || raw[0] != '[') return 0;
  const char *end = strchr(raw + 1, ',');
  if (!end || end == raw + 1 || end - raw > 64) return 0;
  const char *p = raw + 1;
  char digits[64]; unsigned count = 0, fraction = 0;
  int point = 0, exponent = 0, sign = 1;
  while (p < end && *p != 'e' && *p != 'E') {
    if (*p == '.' && !point && count) { point = 1; ++p; continue; }
    if (*p < '0' || *p > '9') return 0;
    digits[count++] = *p++; if (point) ++fraction;
  }
  if (!count || (point && !fraction)) return 0;
  if (p < end) {
    ++p;
    if (p < end && (*p == '+' || *p == '-')) { if (*p == '-') sign = -1; ++p; }
    if (p == end) return 0;
    while (p < end) {
      if (*p < '0' || *p > '9' || exponent > 1000) return 0;
      exponent = exponent * 10 + (*p++ - '0');
    }
  }
  int scale = exponent * sign - (int)fraction;
  unsigned first = 0;
  while (first < count && digits[first] == '0') ++first;
  if (first == count) return 0;
  while (scale < 0 && count > first && digits[count - 1] == '0') { --count; ++scale; }
  if (scale < 0 || scale > 19 || count - first + (unsigned)scale > 19u) return 0;
  uint64_t value = 0;
  for (unsigned i = first; i < count + (unsigned)scale; ++i) {
    unsigned digit = i < count ? (unsigned)(digits[i] - '0') : 0u;
    if (value > ((uint64_t)INT64_MAX - digit) / 10u) return 0;
    value = value * 10u + digit;
  }
  *out = (int64_t)value; return 1;
}

static int authorized_context_row(EvidenceQueueQuery *q, const cJSON *event,
    const char *endpoint, const unsigned char *pre_digest, int64_t ts, const char *tenant,
    const PreFileSource *origin) {
  int pre = pre_digest != NULL;
  const RtqFilter *f = q->filter;
  int64_t type, pid, ppid, port = 0;
  uint64_t start = 0, birth = 0;
  if (ts <= 0 || !authorized_query_number(event, "type", 1, UINT32_MAX, &type) ||
      !authorized_query_number(event, "pid", 0, UINT32_MAX, &pid) ||
      !authorized_query_number(event, "ppid", 0, UINT32_MAX, &ppid)) goto invalid;
  const cJSON *port_value = cJSON_GetObjectItemCaseSensitive(event, "remote_port");
  if (port_value && !authorized_query_number(event, "remote_port", 0, 65535, &port)) goto invalid;
  const char *start_text = authorized_context_text(event, "process_start_key");
  const char *birth_text = authorized_context_text(event, "process_creation_filetime_100ns");
  if (!start_text || !birth_text) goto invalid;
  /* A child can be related through a verified parent while its own generation
   * remains unknown. Preserve that explicit zero tuple without inventing an
   * actor identity; signed generation filters still cannot match it. */
  if (strcmp(start_text, "0") || strcmp(birth_text, "0")) {
    if (!sqlite_decimal_u64(start_text, &start) ||
        !sqlite_decimal_u64(birth_text, &birth)) goto invalid;
  }
  const char *path = authorized_context_text(event, pre ? "file_path" : "path");
  char port_text[16]; snprintf(port_text, sizeof(port_text), "%u", (unsigned)port);
  const char *fields[16] = {endpoint, authorized_context_text(event, "process_name"),
      !pre && !evidence_is_file_event((EdrEventType)type) ? path : "", "",
      pre || evidence_is_file_event((EdrEventType)type) ? path : "",
      authorized_context_text(event, "dns_query"), authorized_context_text(event, "remote_ip"),
      authorized_context_text(event, "registry_key"), authorized_context_text(event, "registry_value"),
      authorized_context_text(event, "registry_op"), start_text, birth_text,
      authorized_context_text(event, "process_generation_source"),
      authorized_context_text(event, "source_completeness"),
      authorized_context_text(event, "source_truncated_fields"), port_text};
  /* Older retained writers used an empty string for both default and unknown.
   * Do not upgrade that ambiguity into an observed default in signed recall. */
  const cJSON *registry_value = cJSON_GetObjectItemCaseSensitive(event, "registry_value");
  if (!registry_value || (cJSON_IsString(registry_value) &&
      registry_value->valuestring && !registry_value->valuestring[0] &&
      !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(event, "default_observed"))))
    fields[8] = NULL;
  for (unsigned i = 0; i < 16; ++i) {
    if (i == 8 && !fields[i] && !registry_value) continue;
    if (i == 8 && !fields[i] && cJSON_IsString(registry_value)) continue;
    if (!fields[i] || strlen(fields[i]) > 8192u || !manifest_utf8_valid(fields[i])) goto invalid;
  }
  if (pre) {
    const char *captured_endpoint = authorized_context_text(event, "endpoint_id");
    if (!captured_endpoint || strcmp(captured_endpoint, endpoint)) goto invalid;
  }
  if (!rtq_match_common(f, (uint32_t)type, (uint32_t)pid, ts, endpoint, fields[1],
        fields[3], fields[2], fields[4], fields[6], (uint32_t)port, fields[7], start, birth)) return 1;
  cJSON *row = authorized_query_row(f, pre ? "context_pre" : "context_post", ts,
      (uint32_t)type, (uint32_t)pid, (uint32_t)ppid, fields);
  if (row && fields[8] && !fields[8][0] &&
      cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(event, "default_observed")) &&
      !cJSON_AddBoolToObject(row, "default_observed", 1)) {
    cJSON_Delete(row); row = NULL;
  }
  if (row) {
    cJSON_DeleteItemFromObjectCaseSensitive(row, "event_time_ns");
    if (!manifest_add_i64(row, "event_time_ns", ts)) { cJSON_Delete(row); row=NULL; }
  }
  if (q->recent) return select_recent_file(q,row,ts,pre_digest,NULL,tenant,
      pre ? (origin ? origin->event_id : NULL) : authorized_context_text(event,"source_event_id"),
      pre ? FILE_PRE : FILE_POST);
  char *encoded = row ? cJSON_PrintUnformatted(row) : NULL;
  if (!encoded) { cJSON_Delete(row); q->error = "evidence query context allocation failed"; return -1; }
  size_t bytes = strlen(encoded)+1u; cJSON_free(encoded); *q->matched = 1;
  if (*q->returned >= f->limit || *q->encoded_bytes > q->envelope || bytes > q->envelope-*q->encoded_bytes) {
    cJSON_Delete(row); *q->partial = 1; return 0;
  }
  if (!cJSON_AddItemToArray(q->rows, row)) {
    cJSON_Delete(row); q->error = "evidence query context allocation failed"; return -1;
  }
  *q->encoded_bytes += bytes; ++*q->returned;
  if (*q->returned == f->limit) { *q->partial = 1; return 0; }
  return 1;
invalid:
  q->error = "evidence query retained context identity or fields invalid"; return -1;
}

static int authorized_retained_context(EvidenceQueueQuery *q,
    const EdrCommandResultAuthorization *authorization, unsigned *scanned) {
  char *owner_scratch = NULL;
  sqlite3_stmt *st = NULL;
  sqlite3_stmt *ref_st[3] = {NULL, NULL, NULL};
  unsigned char (*seen)[32] = NULL;
  unsigned examined = 0, scan_limit = q->filter->limit*20u+100u;
  int rc = -1, step = SQLITE_DONE;
  /* Query context_facts alone and probe each backing reference table via
   * explicit CROSS JOIN lookups so SQLite uses indexes instead of scanning
   * the 3-way UNION ALL view context_reference_projection per fact row. */
  const char *post_sql =
      "SELECT f.fact_id,f.manifest_template_json,"
      "CASE WHEN json_valid(f.manifest_template_json) THEN json_extract(f.manifest_template_json,'$.event_time_ns','$.event_time_ns') END "
      "FROM context_facts f WHERE f.endpoint_id=?1 AND f.tenant_id=?2 "
      "ORDER BY f.updated_ns DESC LIMIT ?3;";
  static const char *const ref_sqls[3] = {
      "SELECT r.artifact_id FROM candidate_context_refs r "
      "CROSS JOIN p0_candidates p ON p.candidate_id=r.candidate_id "
      "WHERE r.fact_id=?1 AND p.endpoint_id=?2 AND p.tenant_id=?3 "
      "AND p.local_retention_state='retained' AND r.upload_status='local_manifest' "
      "AND instr(r.artifact_id,':post_context:')>0 LIMIT 1;",
      "SELECT COALESCE(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity))) "
      "FROM context_fact_keys fk "
      "CROSS JOIN compact_context_refs r ON r.fact_key=fk.id "
      "CROSS JOIN context_candidates c ON c.id=r.candidate_key "
      "CROSS JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
      "WHERE fk.fact_id=?1 AND p.endpoint_id=?2 AND p.tenant_id=?3 "
      "AND p.local_retention_state='retained' AND r.upload_status='local_manifest' "
      "AND instr(COALESCE(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity))),':post_context:')>0 LIMIT 1;",
      "SELECT c.candidate_id||':post_context:'||lower(hex(g.source_identity)) "
      "FROM context_fact_keys fk "
      "CROSS JOIN compact_context_owner_ranges g ON g.fact_key=fk.id "
      "CROSS JOIN context_candidates c ON c.id>=g.first_candidate_key AND c.id<=g.last_candidate_key "
      "CROSS JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
      "WHERE fk.fact_id=?1 AND p.endpoint_id=?2 AND p.tenant_id=?3 "
      "AND p.local_retention_state='retained' "
      "AND g.first_candidate_key BETWEEN c.id-255 AND c.id LIMIT 1;"
  };
  int ref_count = s_context_store.format >= 3 ? 3 : s_context_store.format >= 1 ? 2 : 1;
  for (int i = 0; i < ref_count; ++i) {
    if (sqlite3_prepare_v2(s_db, ref_sqls[i], -1, &ref_st[i], NULL) != SQLITE_OK) goto storage;
  }
  if (sqlite3_prepare_v2(s_db, post_sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, authorization->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, authorization->tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int(st, 3, (int)scan_limit) != SQLITE_OK) goto storage;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    ++examined; ++*scanned;
    if (authorized_query_interrupted(q->deadline)) goto deadline;
    const char *id = (const char *)sqlite3_column_text(st, 0);
    int id_bytes = sqlite3_column_bytes(st, 0);
    const char *artifact = NULL;
    int artifact_bytes = 0, hit_ref = -1;
    if (id && id_bytes > 0) {
      for (int i = 0; i < ref_count; ++i) {
        sqlite3_reset(ref_st[i]);
        sqlite3_clear_bindings(ref_st[i]);
        if (sqlite3_bind_text(ref_st[i], 1, id, id_bytes, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(ref_st[i], 2, authorization->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
            sqlite3_bind_text(ref_st[i], 3, authorization->tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK) goto storage;
        int rstep = sqlite3_step(ref_st[i]);
        if (rstep == SQLITE_ROW) {
          artifact = (const char *)sqlite3_column_text(ref_st[i], 0);
          artifact_bytes = sqlite3_column_bytes(ref_st[i], 0);
          hit_ref = i;
          break;
        }
        if (rstep != SQLITE_DONE) goto storage;
      }
    }
    if (hit_ref < 0 || !artifact) continue; /* Orphan/retired/pre/parent facts are not post events. */
    if (artifact_bytes <= 0 || memchr(artifact, 0, (size_t)artifact_bytes)) goto integrity;
    const char *identity = legacy_context_source_identity(artifact);
    const char *raw = (const char *)sqlite3_column_text(st, 1);
    int bytes = sqlite3_column_bytes(st, 1); char expected[65];
    cJSON *event = NULL;
    int bad = !identity || !id || id_bytes != 64 || !raw || bytes <= 0 ||
        bytes > (int)EDR_EVIDENCE_MANIFEST_MAX_BYTES || memchr(raw, 0, (size_t)bytes) ||
        context_fact_id_for_identity(authorization->endpoint_id, authorization->tenant_id,
          identity, raw, expected) || strcmp(id, expected) ||
        !(event = edr_egress_parse_purpose_object(raw, (size_t)bytes));
    sqlite3_reset(ref_st[hit_ref]);
    if (bad) goto integrity;
    const char *schema = authorized_context_text(event, "schema");
    if (!schema || strcmp(schema, "p0_post_context_event.v1")) { cJSON_Delete(event); goto integrity; }
    int64_t ts;
    if (!authorized_context_timestamp(st, 2, &ts)) { cJSON_Delete(event); goto integrity; }
    rc = authorized_context_row(q, event, authorization->endpoint_id, NULL, ts, authorization->tenant_id, NULL); cJSON_Delete(event);
    if (rc <= 0) goto done;
  }
  if (step != SQLITE_DONE) goto storage;
  sqlite3_finalize(st); st = NULL;
  for (int i = 0; i < 3; ++i) { sqlite3_finalize(ref_st[i]); ref_st[i] = NULL; }
  if (examined == scan_limit) { *q->partial = 1; return 0; }
  const char *pre_sql =
      "SELECT a.candidate_id,a.manifest_json FROM p0_candidates p "
      "JOIN artifacts a ON a.candidate_id=p.candidate_id AND a.artifact_type='p0_context_bundle' "
      "WHERE p.endpoint_id=?1 AND p.tenant_id=?2 AND p.local_retention_state='retained' "
      "AND a.endpoint_id=?1 AND a.tenant_id=?2 AND a.upload_status='local_manifest' "
      "AND p.event_time_ns>=?3 AND p.event_time_ns<=?4 ORDER BY p.event_time_ns DESC LIMIT ?5;";
  if (sqlite3_prepare_v2(s_db, pre_sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, authorization->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, authorization->tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int64(st, 3, q->filter->from_ns) != SQLITE_OK ||
      sqlite3_bind_int64(st, 4, q->filter->until_ns > INT64_MAX-INT64_C(120000000000) ?
        INT64_MAX : q->filter->until_ns+INT64_C(120000000000)) != SQLITE_OK ||
      sqlite3_bind_int(st, 5, (int)(scan_limit-examined)) != SQLITE_OK) goto storage;
  /* At most the signed output row limit of returned pre-event identities.
   * Whole retained objects are deduplicated; independent post occurrences are
   * never collapsed merely because their projected fields look alike. */
  unsigned seen_count = 0;
  if (!q->recent) {
    seen = calloc(q->filter->limit, 32u);
    if (!seen) { q->error = "evidence query context allocation failed"; goto done; }
  }
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (examined++ >= scan_limit) { *q->partial = 1; rc = 0; break; }
    ++*scanned;
    if (authorized_query_interrupted(q->deadline)) { q->error = "evidence query deadline reached"; rc = -1; break; }
    const char *candidate = (const char *)sqlite3_column_text(st, 0);
    const char *raw;
    int bytes;
    sqlite3_free(owner_scratch);
    int read_rc = read_owner_manifest(st, 1, &raw, &bytes, &owner_scratch);
    if (read_rc == SQLITE_NOMEM) goto storage;
    cJSON *bundle = NULL;
    if (!candidate || !raw || bytes <= 0 || bytes > (int)EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
        memchr(raw, 0, (size_t)bytes) ||
        !(bundle = edr_egress_parse_purpose_object(raw, (size_t)bytes))) {
      q->error = "evidence query pre-context integrity failed"; rc = -1; break;
    }
    const char *schema = authorized_context_text(bundle, "schema");
    const char *owner = authorized_context_text(bundle, "candidate_id");
    const char *endpoint = authorized_context_text(bundle, "endpoint_id");
    const cJSON *events = cJSON_GetObjectItemCaseSensitive(bundle, "context");
    if (!schema || strcmp(schema, "p0_context_bundle.v1") || !owner || strcmp(owner, candidate) ||
        !endpoint || strcmp(endpoint, authorization->endpoint_id) || !cJSON_IsArray(events) || cJSON_GetArraySize(events)>32) {
      cJSON_Delete(bundle); q->error = "evidence query pre-context identity invalid"; rc = -1; break;
    }
    rc = 1;
    sqlite3_stmt *items = NULL;
    const char *items_sql = owner_scratch
        ? "SELECT value," FRAME_TIME_JSON("value", "$.event_time_ns") ",key FROM json_each(?1,'$.context');"
        : "SELECT value,json_extract(value,'$.event_time_ns','$.event_time_ns'),key FROM json_each(?1,'$.context');";
    if (sqlite3_prepare_v2(s_db, items_sql, -1, &items, NULL) != SQLITE_OK ||
        sqlite3_bind_text(items,1,raw,-1,SQLITE_TRANSIENT) != SQLITE_OK) {
      sqlite3_finalize(items); cJSON_Delete(bundle); goto storage;
    }
    const PreFileOwner *proof = q->recent ?
        pre_file_owner(candidate,authorization->tenant_id,raw,bytes) : NULL;
    int item_step = SQLITE_DONE;
    while ((item_step=sqlite3_step(items))==SQLITE_ROW) {
      if (examined++ >= scan_limit) { *q->partial = 1; rc = 0; break; }
      ++*scanned;
      if (authorized_query_interrupted(q->deadline)) { q->error = "evidence query deadline reached"; rc = -1; break; }
      /* SQLite's integer JSON token keeps nanoseconds exact. Parsing/printing
       * a cJSON double first would collapse distinct nearby occurrences. */
      const char *item_raw=(const char *)sqlite3_column_text(items,0);
      int item_bytes=sqlite3_column_bytes(items,0); unsigned char digest[32]; int64_t ts;
      cJSON *item = NULL;
      if (!item_raw || item_bytes<=0 || item_bytes>(int)EDR_EVIDENCE_MANIFEST_MAX_BYTES ||
          memchr(item_raw,0,(size_t)item_bytes) || !authorized_context_timestamp(items,1,&ts) ||
          !(item=edr_egress_parse_purpose_object(item_raw,(size_t)item_bytes))) {
        q->error="evidence query pre-context event invalid"; rc=-1; break;
      }
      const PreFileSource *origin = NULL;
      if (proof && sqlite3_column_type(items,2)==SQLITE_INTEGER) {
        int ordinal = sqlite3_column_int(items,2);
        for (unsigned k=0; k<proof->count; ++k) {
          const PreFileSource *entry=&s_pre_files.sources[(proof->first+k)%PRE_FILE_SOURCES];
          if (entry->ordinal==ordinal) { origin=entry; break; }
        }
      }
      EdrSha256Ctx hash; edr_sha256_init(&hash);
      if (origin) {
        /* One capture can be frozen into many owners. Distinct captures
         * can have precisely the same visible bytes and timestamp. */
        candidate_digest_text(&hash,origin->event_id);
        candidate_digest_u64(&hash,origin->capture_seq);
      }
      edr_sha256_update(&hash,(const uint8_t *)item_raw,(size_t)item_bytes);
      edr_sha256_final(&hash,digest);
      int duplicate = 0;
      if (q->recent) {
        for (unsigned i=0; i<*q->returned; ++i)
          if (q->recent[i].pre && !memcmp(digest,q->recent[i].pre_digest,32u)) { duplicate=1; break; }
      } else {
        for (unsigned i=0; i<seen_count; ++i) if (!memcmp(digest,seen[i],32u)) { duplicate=1; break; }
      }
      if (duplicate) { cJSON_Delete(item); continue; }
      unsigned before = *q->returned;
      rc = authorized_context_row(q, item, authorization->endpoint_id, digest, ts, authorization->tenant_id, origin);
      cJSON_Delete(item);
      if (seen && *q->returned > before && seen_count<q->filter->limit) memcpy(seen[seen_count++],digest,32u);
      if (rc<=0) break;
    }
    sqlite3_finalize(items);
    if (item_step!=SQLITE_DONE && item_step!=SQLITE_ROW) {
      cJSON_Delete(bundle); goto storage;
    }
    cJSON_Delete(bundle);
    if (rc<=0) break;
  }
  if (step != SQLITE_DONE && step != SQLITE_ROW) goto storage;
  if (examined>=scan_limit) *q->partial=1;
  if (rc>0 || (step==SQLITE_DONE && !q->error)) rc=0;
  goto done;
integrity:
  q->error = "evidence query post-context hash or identity invalid"; goto done;
deadline:
  q->error = "evidence query deadline reached"; goto done;
storage:
  q->error = authorized_query_interrupted(q->deadline) ? "evidence query deadline reached" :
      "evidence query retained context storage failure";
done:
  sqlite3_free(owner_scratch);
  free(seen);
  sqlite3_finalize(st);
  for (int i = 0; i < 3; ++i) sqlite3_finalize(ref_st[i]);
  return q->error ? -1 : rc;
}

#endif

#if defined(__linux__) && defined(EDR_HAVE_SQLITE)
/* Both supplementary sources describe objects, not process actors.
 * Charge the actual projected JSON, within the existing signed budget. */
static int append_object_row(const RtqFilter *filter, const char *source, int64_t ts,
                             const char *path, const char *domain, cJSON *rows,
                             size_t envelope, size_t *bytes) {
  const char *fields[16] = {filter->endpoint_id, "", "", "", path, domain, "", "", "", "",
                            "", "", "", "NOT_EVALUABLE", "", ""};
  cJSON *row = authorized_query_row(filter, source, ts, filter->type, 0, 0, fields);
  if (!row) return -1;
  cJSON_DeleteItemFromObjectCaseSensitive(row, "pid");
  cJSON_DeleteItemFromObjectCaseSensitive(row, "ppid");
  char *encoded = cJSON_PrintUnformatted(row);
  if (!encoded) { cJSON_Delete(row); return -1; }
  size_t len = strlen(encoded) + 1;
  cJSON_free(encoded);
  if (*bytes > envelope || len > envelope - *bytes) { cJSON_Delete(row); return 0; }
  if (!cJSON_AddItemToArray(rows, row)) { cJSON_Delete(row); return -1; }
  *bytes += len;
  return 1;
}

/* Bounded supplement for an explicit DNS query. Only complete records from
 * this registration are eligible. Do not mix with a native DNS result. */
static int resolver_query_rows(const EdrCommandResultAuthorization *a, const RtqFilter *f,
                               EvidenceQueryDeadline *deadline, cJSON *rows, size_t envelope,
                               size_t *bytes, unsigned *scanned, unsigned *returned, int *partial) {
  if (!s_resolver.enabled || strcmp(s_resolver.tenant, a->tenant_id) ||
      strcmp(s_resolver.endpoint, a->endpoint_id)) return 0;
  struct stat st;
  int fd = resolver_log_open(&st);
  if (fd < 0) { *partial = 1; return 0; }
  if (!s_resolver.since || s_resolver.inode != st.st_ino || s_resolver.device != st.st_dev || st.st_size < s_resolver.start) {
    resolver_start_at_end(&s_resolver, &st);
    close(fd); *partial = 1; return 0;
  }
  enum { MAX_TAIL = 65536 };
  off_t start = s_resolver.start;
  if (st.st_size - start > MAX_TAIL) { start = st.st_size - MAX_TAIL; *partial = 1; }
  size_t n = (size_t)(st.st_size-start);
  if (!n) { close(fd); return 0; }
  char *buf = malloc(n+1);
  if (!buf) { close(fd); return -1; }
  /* An EOF saved at bind time and a bounded tail can both split a line. */
  char previous = 0;
  int boundary = start == 0 || (pread(fd, &previous, 1, start-1) == 1 && previous == '\n');
  ssize_t got = pread(fd, buf, n, start);
  close(fd);
  if (got != (ssize_t)n) { free(buf); *partial = 1; return 0; }
  int rc = 0;
  time_t now = time(NULL);
  if (buf[n-1] != '\n') *partial = 1;
  while (n && buf[n-1] != '\n') --n;
  while (n) {
    if (authorized_query_interrupted(deadline)) { rc = -2; break; }
    size_t end = --n;
    buf[end] = '\0';
    while (n && buf[n-1] != '\n') --n;
    if (!n && !boundary) { *partial = 1; break; }
    ++*scanned;
    if (end-n > 512 || memchr(buf+n, 0, end-n)) { *partial = 1; continue; }
    int64_t ts;
    char domain[254];
    if (!resolver_query_line(buf+n, now, domain, &ts) ||
        ts/INT64_C(1000000000) < s_resolver.since || ts < f->from_ns || ts > f->until_ns) continue;
    if (*returned >= f->limit) { *partial = 1; break; }
    int added = append_object_row(f, "dnsmasq", ts, "", domain, rows, envelope, bytes);
    if (added < 0) { rc = -1; break; }
    if (!added) { *partial = 1; rc = 1; break; }
    ++*returned;
  }
  free(buf);
  return rc;
}
#endif

int edr_local_evidence_cache_query_authorized_json(const char *command_id,
    const EdrSoarCommandMeta *meta, char *out, size_t cap) {
  return edr_local_evidence_cache_query_live_json(command_id, meta, out, cap, NULL);
}

int edr_local_evidence_cache_query_live_json(const char *command_id,
    const EdrSoarCommandMeta *meta, char *out, size_t cap, EdrFileQueryWait wait) {
  if (!out || cap < 256u) return -1;
  copy_s(out, cap, "evidence query authorization invalid");
  if (!command_id || !meta) return -1;
  const EdrCommandResultAuthorization *a = &meta->result_authorization;
  if (!memchr(a->command_id, 0, sizeof(a->command_id)) ||
      !memchr(a->command_type, 0, sizeof(a->command_type)) ||
      !memchr(a->tenant_id, 0, sizeof(a->tenant_id)) || !a->tenant_id[0] ||
      !memchr(a->endpoint_id, 0, sizeof(a->endpoint_id)) || !a->endpoint_id[0] ||
      !memchr(a->content_contract, 0, sizeof(a->content_contract)) ||
      strcmp(a->command_id, command_id) || strcmp(a->command_type, "rtq_query")) return -1;
  int64_t now_ms = alert_window_now_ms();
  if (meta->issued_at_unix_ms <= 0 || !meta->deadline_ms ||
      meta->issued_at_unix_ms > INT64_MAX-(int64_t)meta->deadline_ms ||
      now_ms < meta->issued_at_unix_ms || now_ms >= meta->issued_at_unix_ms+meta->deadline_ms ||
      now_ms >= a->expires_unix_ms) { copy_s(out, cap, "evidence query authorization expired"); return -1; }
  cJSON *contract = edr_egress_parse_purpose_object(a->content_contract, strlen(a->content_contract));
  const cJSON *kind = cJSON_GetObjectItemCaseSensitive(contract, "kind");
  const cJSON *schema = cJSON_GetObjectItemCaseSensitive(contract, "schema");
  const cJSON *request = cJSON_GetObjectItemCaseSensitive(contract, "request");
  int64_t max_bytes, max_rows, window, issued;
  char *request_json = NULL;
  RtqFilter filter;
  if (!cJSON_IsString(kind) || strcmp(kind->valuestring, "cached_rtq") ||
      !cJSON_IsString(schema) || strcmp(schema->valuestring, "edr.command.result-purpose.v1") ||
      !cJSON_IsObject(request) || !authorized_query_number(contract, "max_bytes", 256, 16383, &max_bytes) ||
      !authorized_query_number(contract, "max_rows", 1, 1000, &max_rows) ||
      !authorized_query_number(contract, "window_s", 1, 604800, &window) ||
      !authorized_query_number(contract, "issued_unix_ms", 1, INT64_MAX/1000000LL-300000, &issued) ||
      issued != meta->issued_at_unix_ms || !(request_json = cJSON_PrintUnformatted(request)) ||
      parse_rtq_filter(request_json, &filter) || filter.limit != (uint32_t)max_rows ||
      filter.time_window_s != (uint32_t)window ||
      (filter.endpoint_id[0] && strcmp(filter.endpoint_id, a->endpoint_id)) ||
      strlen(a->endpoint_id) >= sizeof(filter.endpoint_id)) {
    cJSON_free(request_json); cJSON_Delete(contract); return -1;
  }
  int64_t live_type;
  int live_files = wait && !strncmp(command_id, "cmd_wbr_", 8) &&
      filter.has_type && filter.type == EDR_EVENT_FILE_WRITE && !filter.file_sha256[0] &&
      !filter.file_ext[0] && authorized_query_number(contract, "event_type",
        EDR_EVENT_FILE_WRITE, EDR_EVENT_FILE_WRITE, &live_type);
#if defined(__linux__) && defined(EDR_HAVE_SQLITE)
  int64_t event_type;
  int include_dns = filter.has_type && filter.type == EDR_EVENT_NET_DNS_QUERY &&
      !filter.pid && !filter.has_process_start_key && !filter.has_process_creation_filetime_100ns &&
      !filter.process_name_contains[0] && !filter.process_path_contains[0] && !filter.cmdline_contains[0] &&
      !filter.file_path_contains[0] && !filter.file_sha256[0] && !filter.file_ext[0] &&
      !filter.remote_ip[0] && !filter.remote_port && !filter.registry_key_contains[0] &&
      authorized_query_number(contract, "event_type", EDR_EVENT_NET_DNS_QUERY, EDR_EVENT_NET_DNS_QUERY, &event_type);
  int include_inotify = filter.has_type && filter.type == EDR_EVENT_FILE_WRITE &&
      !filter.file_sha256[0] &&
      authorized_query_number(contract, "event_type", EDR_EVENT_FILE_WRITE, EDR_EVENT_FILE_WRITE, &event_type);
#endif
  cJSON_free(request_json); cJSON_Delete(contract);
  if (filter.file_sha256[0] && (filter.pid || filter.has_process_start_key || filter.has_process_creation_filetime_100ns ||
      filter.process_name_contains[0] || filter.process_path_contains[0] || filter.cmdline_contains[0] ||
      filter.remote_ip[0] || filter.remote_port || filter.registry_key_contains[0] ||
      (filter.has_type && filter.type != EDR_EVENT_FILE_WRITE))) {
    copy_s(out, cap, "evidence hash query does not support the requested combined scope"); return -1;
  }
  copy_s(filter.endpoint_id, sizeof(filter.endpoint_id), a->endpoint_id);
  int64_t from_ns = (issued-window*1000LL)*1000000LL;
  int64_t until_ns = (issued+300000LL)*1000000LL;
  /* Match the frozen request's clock, not a later execution wall clock. */
  filter.from_ns = from_ns; filter.until_ns = until_ns;
  size_t envelope = cap-1u < (size_t)max_bytes ? cap-1u : (size_t)max_bytes;
  int acquired, behind = 0;
#if defined(EDR_HAVE_SQLITE)
  EvidenceQueryDeadline deadline = {meta->issued_at_unix_ms+meta->deadline_ms, 0};
  if (deadline.expires_ms > a->expires_unix_ms) deadline.expires_ms = a->expires_unix_ms;
  uint64_t mono = edr_monotonic_ns(), remaining = (uint64_t)(deadline.expires_ms-now_ms)*1000000ULL;
  deadline.until_mono_ns = UINT64_MAX-mono < remaining ? UINT64_MAX : mono+remaining;
  if (live_files) {
    /* Preserve the signed clock-skew ceiling but exclude new traffic
     * generated while this request waits for earlier writes to be indexed. */
    if (now_ms < until_ns / 1000000LL) until_ns = filter.until_ns = (now_ms + 1) * 1000000LL - 1;
    behind = wait(command_id, now_ms, deadline.expires_ms);
    if (behind < 0 || alert_window_now_ms() < issued || authorized_query_interrupted(&deadline)) {
      copy_s(out, cap, behind < 0 ? "evidence query cancelled" : "evidence query authorization expired");
      return -1;
    }
    mono = edr_monotonic_ns();
  }
#if defined(_WIN32) || defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING)
  /* A Windows file burst or background writer can briefly hold the cache mutex.
   * Reuse the bounded retry (500ms for live files, 20ms for other rtq_query)
   * before opening a snapshot, within the original signed lease. */
  {
    int file_preset = filter.has_type && filter.type == EDR_EVENT_FILE_WRITE &&
        !filter.file_sha256[0] && !filter.file_ext[0]
#ifndef _WIN32
        && s_test_alert_window_step
#endif
        ;
    if (!mono || mono > UINT64_MAX - 500000000ULL) {
      copy_s(out, cap, "evidence query deadline reached"); return -1;
    }
    int rc = evidence_query_acquire_lock(mono, &deadline, file_preset && live_files && unfiltered_file_preset(&filter));
    acquired = rc == 0;
    if (rc == EDR_PARENT_CONTEXT_ERROR_EXPIRED ||
        (acquired && (alert_window_now_ms() < issued || authorized_query_interrupted(&deadline)))) {
      if (acquired) evidence_cache_unlock();
      copy_s(out, cap, "evidence query authorization expired"); return -1;
    }
  }
#else
  {
    acquired = evidence_cache_try_query_lock();
  }
#endif
#else
  {
    acquired = evidence_cache_try_query_lock();
  }
#endif
  if (!acquired) {
    atomic_fetch_add_explicit(&s_query_pin_exhausted,1u,memory_order_relaxed);
    copy_s(out, cap, "evidence query pin capacity exhausted"); return -2;
  }
  int rc = -1, partial = behind != 0, matched = 0, missing_dns = 0;
  unsigned scanned = 0, returned = 0;
  size_t encoded_bytes = 1536u; /* bounded recall manifest, metadata and separators */
  cJSON *result = cJSON_CreateObject(), *rows = result ? cJSON_AddArrayToObject(result, "rows") : NULL;
#if defined(EDR_HAVE_SQLITE)
  sqlite3_stmt *st = NULL;
  EdrBehaviorRecord *command_identity = NULL;
  int transaction = 0;
  FileQueryReserve reserve = {0};
  EvidenceQueueQuery context = {&filter,&deadline,rows,envelope,&encoded_bytes,&returned,&matched,&partial,NULL,NULL,0,NULL};
  if (live_files && unfiltered_file_preset(&filter)) {
    reserve.subject = calloc(1,sizeof(*reserve.subject));
    if (!reserve.subject) goto allocation_failed;
    context.reserve = &reserve;
  }
  if (!s_db || !rows) { copy_s(out, cap, "evidence query storage unavailable"); goto finish; }
  if (filter.has_type && filter.type == EDR_EVENT_FILE_WRITE &&
      !filter.file_sha256[0] && !filter.file_ext[0]) {
    context.recent = calloc(filter.limit,sizeof(*context.recent));
    if (!context.recent) goto allocation_failed;
  }
  if (filter.cmdline_contains[0]) {
    command_identity = calloc(1, sizeof(*command_identity));
    if (!command_identity) goto allocation_failed;
    copy_s(command_identity->tenant_id, sizeof(command_identity->tenant_id), a->tenant_id);
    copy_s(command_identity->endpoint_id, sizeof(command_identity->endpoint_id), a->endpoint_id);
  }
  sqlite3_progress_handler(s_db, 1000, authorized_query_interrupted, &deadline);
  if (exec_sql("BEGIN;") != 0) { copy_s(out, cap, "evidence query snapshot busy"); goto finish; }
  transaction = 1;
  if (!filter.file_sha256[0]) {
    for (unsigned i = 0; i < EDR_EVIDENCE_RING_SLOTS && (context.recent || returned < filter.limit); ++i) {
      const RingSlot *r = &s_ring[(s_ring_pos+EDR_EVIDENCE_RING_SLOTS-1u-i)%EDR_EVIDENCE_RING_SLOTS];
      if (!r->used || strcmp(r->tenant_id, a->tenant_id) || strcmp(r->endpoint_id, a->endpoint_id)) continue;
      ++scanned;
      if (!rtq_match_common(&filter, r->type, r->pid, r->event_time_ns, r->endpoint_id, r->process_name, "", "", r->file_path,
          r->net_dst, r->net_dport, "", r->generation.process_start_key, r->generation.creation_filetime_100ns)) continue;
      /* Compact ring slots do not carry a DNS name. Leave the row budget
       * for the sources that retain it. */
      if (filter.has_type && filter.type == EDR_EVENT_NET_DNS_QUERY) { missing_dns = 1; continue; }
      char start[32], creation[32], port[16];
      sqlite_u64_decimal(r->generation.process_start_key, start); sqlite_u64_decimal(r->generation.creation_filetime_100ns, creation);
      snprintf(port, sizeof(port), "%u", r->net_dport);
      const char *fields[16] = {r->endpoint_id, r->process_name, "", "", r->file_path, "", r->net_dst, "", "", "",
          start, creation, r->process_generation_source, r->source_completeness, r->source_truncated_fields, port};
      cJSON *row = authorized_query_row(&filter, "ring", r->event_time_ns, r->type, r->pid, r->ppid, fields);
      if (!row) goto allocation_failed;
      if (context.recent) {
        if (select_recent_file(&context,row,r->event_time_ns,NULL,r,a->tenant_id,
            s_ring_file_source[r-s_ring],FILE_RING)<0) goto allocation_failed;
        continue;
      }
      matched = 1;
      char *encoded = cJSON_PrintUnformatted(row);
      if (!encoded) { cJSON_Delete(row); goto allocation_failed; }
      size_t row_bytes = strlen(encoded)+1u; cJSON_free(encoded);
      if (encoded_bytes > envelope || row_bytes > envelope-encoded_bytes) { cJSON_Delete(row); partial=1; break; }
      if (!cJSON_AddItemToArray(rows, row)) { cJSON_Delete(row); goto allocation_failed; }
      encoded_bytes += row_bytes; ++returned;
    }
  }
  const char *sql = filter.file_sha256[0] ?
      "SELECT f.path,f.sha256,f.pid,f.last_seen_ns FROM file_evidence f "
      "WHERE f.endpoint_id=?1 AND f.last_seen_ns>=?3 AND f.last_seen_ns<=?4 AND f.sha256=?6 COLLATE NOCASE "
      "AND EXISTS(SELECT 1 FROM p0_candidates p WHERE p.endpoint_id=f.endpoint_id AND p.tenant_id=?2 AND p.file_path=f.path "
      "AND p.event_time_ns=f.last_seen_ns AND p.local_retention_state='retained' AND (?7=0 OR p.type=?7)) ORDER BY f.last_seen_ns DESC LIMIT ?5;" :
      "SELECT event_time_ns,type,pid,ppid,endpoint_id,process_name,exe_path,cmdline,file_path,dns_query,net_dst,net_dport,"
      "reg_key_path,reg_value_name,reg_op,process_start_key,process_creation_filetime_100ns,process_generation_source,"
      "source_completeness,source_truncated_fields,subject_command_fact_id,context_window_state,context_window_gap_reason,candidate_id FROM p0_candidates "
      "WHERE endpoint_id=?1 AND tenant_id=?2 AND event_time_ns>=?3 AND event_time_ns<=?4 AND local_retention_state='retained' "
      "ORDER BY event_time_ns DESC LIMIT ?5;";
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, a->endpoint_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, a->tenant_id, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int64(st, 3, from_ns) != SQLITE_OK || sqlite3_bind_int64(st, 4, until_ns) != SQLITE_OK ||
      sqlite3_bind_int(st, 5, (int)(filter.limit*20u+100u)) != SQLITE_OK ||
      (filter.file_sha256[0] && (sqlite3_bind_text(st, 6, filter.file_sha256, -1, SQLITE_TRANSIENT) != SQLITE_OK ||
       sqlite3_bind_int64(st, 7, filter.has_type ? filter.type : 0u) != SQLITE_OK))) {
    copy_s(out, cap, "evidence query snapshot prepare failed"); goto finish;
  }
  int step = SQLITE_DONE;
  while ((context.recent || returned < filter.limit) && (step = sqlite3_step(st)) == SQLITE_ROW) {
    ++scanned;
    cJSON *row = NULL;
    if (filter.file_sha256[0]) {
      const char *path = (const char *)sqlite3_column_text(st, 0), *sha = (const char *)sqlite3_column_text(st, 1);
      if (!contains_ci(path, filter.file_path_contains) || !path_ext_matches(path, filter.file_ext)) continue;
      row = cJSON_CreateObject();
      if (!row || !cJSON_AddStringToObject(row, "type", "file") || !cJSON_AddStringToObject(row, "source", "file_evidence") ||
          !cJSON_AddStringToObject(row, "path", path ? path : "") || !cJSON_AddStringToObject(row, "sha256", sha ? sha : "") ||
          !cJSON_AddBoolToObject(row, "cache_hit", 1)) { cJSON_Delete(row); goto allocation_failed; }
    } else {
      int64_t ts = sqlite3_column_int64(st, 0);
      uint32_t type = (uint32_t)sqlite3_column_int64(st, 1), pid = (uint32_t)sqlite3_column_int64(st, 2), ppid = (uint32_t)sqlite3_column_int64(st, 3);
      const int columns[] = {4,5,6,7,8,9,10,12,13,14,15,16,17,18,19,11};
      const char *fields[16];
      for (unsigned i = 0; i < 16; ++i) fields[i] = (const char *)sqlite3_column_text(st, columns[i]);
      uint64_t start = 0, creation = 0;
      (void)sqlite_decimal_u64(fields[10], &start); (void)sqlite_decimal_u64(fields[11], &creation);
      char *complete_command = NULL;
      const char *command_ref = (const char *)sqlite3_column_text(st, 20);
      if (command_identity && command_ref && command_ref[0]) {
        command_identity->pid = pid; command_identity->process_start_key = start;
        command_identity->process_creation_filetime_100ns = creation;
        char expected_ref[80];
        if (!command_fact_key(command_identity, expected_ref) || strcmp(expected_ref, command_ref) ||
            !(complete_command = read_command_fact_locked(command_identity))) {
          copy_s(out, cap, "evidence query command fact unavailable or conflicted"); goto finish;
        }
        fields[3] = complete_command;
      }
      if (!rtq_match_common(&filter, type, pid, ts, fields[0], fields[1], fields[3], fields[2], fields[4], fields[6],
          (uint32_t)sqlite3_column_int64(st, 11), fields[7], start, creation)) { free(complete_command); continue; }
      if (complete_command && strlen(complete_command) > 8192u) {
        free(complete_command); copy_s(out, cap, "requested command exceeds the authorized field byte budget"); goto finish;
      }
      row = authorized_query_row(&filter, "p0_candidates", ts, type, pid, ppid, fields);
      free(complete_command);
      if (!row) goto allocation_failed;
      const char *window_state = (const char *)sqlite3_column_text(st, 21);
      const char *window_gap = (const char *)sqlite3_column_text(st, 22);
      if (!edr_evidence_window_metadata_valid(window_state, window_gap) ||
          !cJSON_AddStringToObject(row, "context_window_state", window_state) ||
          !cJSON_AddStringToObject(row, "context_window_gap_reason", window_gap)) {
        cJSON_Delete(row); copy_s(out, cap, "evidence query window metadata invalid"); goto finish;
      }
      if (context.recent) {
        if (select_recent_file(&context,row,ts,NULL,NULL,a->tenant_id,
            (const char *)sqlite3_column_text(st,23),FILE_CANDIDATE)<0) goto allocation_failed;
        continue;
      }
    }
    matched = 1;
    char *encoded = cJSON_PrintUnformatted(row);
    if (!encoded) { cJSON_Delete(row); goto allocation_failed; }
    size_t row_bytes = strlen(encoded)+1u; cJSON_free(encoded);
    if (encoded_bytes > envelope || row_bytes > envelope-encoded_bytes || returned == filter.limit) {
      cJSON_Delete(row); partial = 1; break;
    }
    if (!cJSON_AddItemToArray(rows, row)) { cJSON_Delete(row); goto allocation_failed; }
    encoded_bytes += row_bytes; ++returned;
  }
  if (step != SQLITE_DONE && step != SQLITE_ROW) { copy_s(out, cap, "evidence query snapshot failed or deadline reached"); goto finish; }
  if (returned == filter.limit || scanned >= filter.limit*20u+100u) partial = 1;
  sqlite3_finalize(st); st = NULL;
  if (!filter.file_sha256[0] && (context.recent || (returned < filter.limit && !partial))) {
    if (authorized_retained_context(&context, a, &scanned) < 0) {
      copy_s(out, cap, context.error ? context.error : "evidence query retained context failed"); goto finish;
    }
  }
  if (authorized_query_interrupted(&deadline)) { copy_s(out, cap, "evidence query deadline reached"); goto finish; }
  if (exec_sql("COMMIT;") != 0) { copy_s(out, cap, "evidence query snapshot close failed"); goto finish; }
  transaction = 0;
  if(!filter.file_sha256[0] && (context.recent || returned<filter.limit)) {
    EdrStorageQueueLocalQuery query={0};
    query.tenant_id=a->tenant_id; query.endpoint_id=a->endpoint_id;
    query.from_ns=from_ns; query.until_ns=until_ns; query.has_type=filter.has_type;
    query.event_type=filter.type; query.pid=filter.pid;
    query.has_process_start_key=filter.has_process_start_key;
    query.has_process_creation_filetime_100ns=filter.has_process_creation_filetime_100ns;
    query.process_start_key=filter.process_start_key; query.process_creation_filetime_100ns=filter.process_creation_filetime_100ns;
    query.max_rows=1000; query.max_scan=filter.limit*20u+100u;
    query.max_payload_bytes=4u*EDR_EVIDENCE_MANIFEST_MAX_BYTES; query.until_mono_ns=deadline.until_mono_ns;
    EdrStorageQueueLocalQueryStats query_stats={0};
    int queue_result=edr_storage_queue_query_local_snapshot(&query,authorized_queue_visit,authorized_queue_cancel,&context,&query_stats);
    scanned+=query_stats.scanned;
    if(queue_result<0) {
      if(queue_result==-2) atomic_fetch_add_explicit(&s_query_pin_exhausted,1u,memory_order_relaxed);
      copy_s(out,cap,context.error ? context.error : queue_result==-2 ? "evidence query queue pin unavailable or exhausted" :
          queue_result==-4 ? "evidence query local wire exceeds snapshot byte budget" :
          queue_result==-5 ? "evidence query deadline reached" : "evidence query queue integrity or storage failure");
      goto finish;
    }
    if(queue_result>0) partial=1;
  }
  if (context.recent) {
    include_file_candidates(&context);
    for (unsigned i=0; i<returned; ++i) {
      if (!cJSON_AddItemToArray(rows,context.recent[i].row)) goto allocation_failed;
      context.recent[i].row=NULL;
    }
    free(context.recent);
    context.recent=NULL;
  }
#ifdef __linux__
  if (include_dns && !matched) {
    int result_code = resolver_query_rows(a, &filter, &deadline, rows, envelope, &encoded_bytes, &scanned, &returned, &partial);
    if (result_code == -2) { copy_s(out, cap, "evidence query deadline reached"); goto finish; }
    if (result_code < 0) goto allocation_failed;
    if (returned || result_code == 1) matched = 1;
  }
  if (include_inotify) {
    for (uint32_t i = 0; i < EDR_EVIDENCE_CONTEXT_RING_SLOTS; ++i) {
      const RingSlot *r = &s_context_ring[(s_context_ring_pos - 1u - i) % EDR_EVIDENCE_CONTEXT_RING_SLOTS];
      if (!r->used || !r->inotify_write || strcmp(r->tenant_id, a->tenant_id) ||
          strcmp(r->endpoint_id, a->endpoint_id)) continue;
      ++scanned;
      if (authorized_query_interrupted(&deadline)) { copy_s(out, cap, "evidence query deadline reached"); goto finish; }
      if (!rtq_match_common(&filter, r->type, 0, r->event_time_ns, r->endpoint_id, "", "", "",
                            r->file_path, "", 0, "", 0, 0) || !path_ext_matches(r->file_path, filter.file_ext)) continue;
      if (source_field_list_has(r->source_truncated_fields, "source.file_path") ||
          source_field_list_has(r->source_truncated_fields, "file_path")) { partial = 1; continue; }
      if (returned >= filter.limit) { partial = 1; break; }
      matched = 1;
      int added = append_object_row(&filter, "ring", r->event_time_ns, r->file_path, "",
                                    rows, envelope, &encoded_bytes);
      if (added < 0) goto allocation_failed;
      if (!added) { partial = 1; break; }
      ++returned;
    }
  }
#endif
#else
  (void)from_ns; (void)until_ns; (void)scanned; (void)encoded_bytes;
  copy_s(out, cap, "evidence query storage unavailable"); goto finish;
#endif
  if (missing_dns) partial = 1;
  if (matched && !returned) { copy_s(out, cap, "evidence query result byte budget exhausted"); goto finish; }
  const char *reason = matched ? "available" :
      until_ns < now_unix_ns()-(int64_t)s_status.selected_retention_hours*3600LL*1000000000LL ?
      "outside_retention_window" : "not_collected_or_expired";
  if (!cJSON_AddStringToObject(result, "source", "mixed") || !cJSON_AddBoolToObject(result, "partial", partial) ||
      !cJSON_AddStringToObject(result, "availability_reason", reason) || !cJSON_AddBoolToObject(result, "absence_is_evidence", 0) ||
      !cJSON_AddNumberToObject(result, "rows_scanned", scanned) || !cJSON_AddNumberToObject(result, "rows_returned", returned)) goto allocation_failed;
  cJSON *manifest = edr_evidence_recall_manifest(rows, issued, window, partial);
  if (!manifest || !cJSON_AddItemToObject(result, "manifest", manifest)) {
    cJSON_Delete(manifest); goto allocation_failed;
  }
  char *encoded = cJSON_PrintUnformatted(result);
  if (!encoded) goto allocation_failed;
  if (strlen(encoded) <= envelope) { copy_s(out, cap, encoded); rc = 0; }
  else copy_s(out, cap, "evidence query result byte budget exhausted");
  cJSON_free(encoded); goto finish;
allocation_failed:
  copy_s(out, cap, "evidence query result allocation or field validation failed");
finish:
#if defined(EDR_HAVE_SQLITE)
  sqlite3_finalize(st);
  if (s_db) sqlite3_progress_handler(s_db, 0, NULL, NULL);
  if (transaction) sqlite_rollback_silent();
  free(command_identity);
  free(reserve.subject);
  for (unsigned i=0; i<reserve.count; ++i) cJSON_Delete(reserve.rows[i].row);
  if (context.recent) {
    for (unsigned i=0; i<returned; ++i) cJSON_Delete(context.recent[i].row);
    free(context.recent);
  }
#endif
  cJSON_Delete(result);
  evidence_cache_unlock();
  return rc;
}

static int parent_context_scope_text(const char *value, size_t cap) {
  if (!value || !value[0]) return 0;
  for (size_t i = 0; i < cap; ++i) {
    unsigned char ch = (unsigned char)value[i];
    if (!ch) return 1;
    if (!((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') ||
          (ch >= '0' && ch <= '9') || strchr("_.:-", ch))) return 0;
  }
  return 0;
}

#if defined(EDR_HAVE_SQLITE)
static const char *parent_context_text(const cJSON *object, const char *key) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, key);
  return cJSON_IsString(value) && value->valuestring ? value->valuestring : NULL;
}
static int parent_context_u64(const cJSON *object, const char *key, uint64_t *number) {
  const char *value = parent_context_text(object, key);
  return value && sqlite_decimal_u64(value, number);
}
static int parent_context_number(const cJSON *object, const char *key, uint32_t *number) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(object, key);
  if (!cJSON_IsNumber(value) || value->valuedouble < 0 || value->valuedouble > UINT32_MAX ||
      value->valuedouble != (double)(uint32_t)value->valuedouble) return 0;
  *number = (uint32_t)value->valuedouble; return 1;
}
static int parent_context_quality(const char *value) {
  return value && (!strcmp(value, "complete") || !strcmp(value, "truncated") ||
      !strcmp(value, "missing") || !strcmp(value, "unknown"));
}
#endif

#if defined(EDR_HAVE_SQLITE)
typedef struct {
  const EdrAlertWindowQuery *query;
  const char *registry_content_key;
  EvidenceQueryDeadline deadline;
  uint64_t started_mono_ns;
  char owner[160], start[32], birth[32];
  char snapshot[65];
  int64_t first_ns, last_ns;
  int64_t registry_audit_sample;
  const char *gap_detail;
  cJSON *rows;
  cJSON *coverage_gaps;
  cJSON *optional_pre[EDR_PRE_CONTEXT_LIMIT];
  unsigned optional_count;
  struct P0ScriptSelection *scripts;
  unsigned examined;
  int pre_truncated, pre_subject_evicted, interrupted, activation_gap, registry_missing, scan_limited, output_truncated;
} AlertWindowRead;

#include "coverage_gaps.inc"
#include "evidence_field_crypto.inc"
static int p0_script_rows_locked(const EdrOrdinaryHistoryPageQuery *page, AlertWindowRead *read,
                                 EdrSha256Ctx *hash, int (*emit)(void *, cJSON *), void *context);
#include "ordinary_history.inc"

/* The writer invalidates previous.rowid on every observation and commit.
 * Reuse this observation's complete write projection only in its transaction. */
static void optional_write_digest_locked(const EdrBehaviorRecord *r, uint8_t *out) {
  const OrdinaryWriteInterval *last = &s_ordinary_history.previous;
  if (s_ordinary_history.in_tx && last->rowid && last->last_ns == r->event_time_ns &&
      !strcmp(last->last_event_id, r->event_id)) {
    memcpy(out, last->digest, sizeof(last->digest));
  } else {
    ordinary_write_digest(r, r->file_key, out);
  }
}

static const char *window_column(sqlite3_stmt *st, int n, size_t max) {
  const char *s = (const char *)sqlite3_column_text(st, n);
  int size = sqlite3_column_bytes(st, n);
  return s && size >= 0 && (size_t)size <= max && !memchr(s, 0, (size_t)size) ? s : NULL;
}

static int window_matches(const cJSON *object, const char *key, const char *value) {
  const char *s = parent_context_text(object, key);
  return s && !strcmp(s, value);
}

static int window_scope_json(const EdrAlertWindowQuery *q, cJSON *root) {
  cJSON *scope = cJSON_AddObjectToObject(root, "scope");
  int ok = scope && manifest_add_text(scope, "tenant_id", q->tenant_id) &&
         manifest_add_text(scope, "endpoint_id", q->endpoint_id) &&
         manifest_add_text(scope, "alert_id", q->alert_id) &&
         manifest_add_text(scope, "source_event_id", q->source_event_id) &&
         manifest_add_u64(scope, "pid", q->pid) &&
         manifest_add_u64_text(scope, "process_start_key", q->process_start_key) &&
         manifest_add_u64_text(scope, "process_creation_filetime_100ns", q->process_creation_filetime_100ns) &&
         manifest_add_u64_text(scope, "source_time_ns", (uint64_t)q->source_time_ns) &&
         manifest_add_text(scope, "kind", q->kind) &&
         manifest_add_u64_text(scope, "from_ns", (uint64_t)q->from_ns) &&
         manifest_add_u64_text(scope, "until_ns", (uint64_t)q->until_ns) &&
         manifest_add_u64(scope, "limit", q->limit) && manifest_add_u64(scope, "max_bytes", q->max_bytes);
  if (ok && !strcmp(q->kind, "network_port")) ok = manifest_add_u64(scope, "remote_port", q->remote_port);
  if (ok && q->include_gap_detail) ok = cJSON_AddTrueToObject(scope, "include_gap_detail") != NULL;
  if (!ok || !q->pre_snapshot_sha256) return ok;
  cJSON *page = cJSON_AddObjectToObject(scope, "pre_page");
  return page && manifest_add_u64(page, "start_slot", q->pre_start_slot) &&
         manifest_add_text(page, "snapshot_sha256", q->pre_snapshot_sha256) &&
         manifest_add_text(page, "previous_task_id", q->previous_task_id) &&
         manifest_add_text(page, "previous_result_sha256", q->previous_result_sha256);
}

/* Both current decoder names and legacy unqualified omissions can be present in
 * a frozen manifest. Never turn a clipped key or a missing value name into
 * an exact registry finding (the empty string is itself a valid value name). */
static int window_registry_incomplete(const char *quality, const char *omissions) {
  static const char *const missing[] = {
      "source.reg_key_path", "source.reg_value_name", "source.reg_op",
      "source.list_overflow", "source.source_completeness",
      "reg_key_path", "reg_value_name", "reg_op"};
  if ((!strcmp(quality, "TRUNCATED") && !*omissions) ||
      (!strcmp(quality, "NOT_EVALUABLE") && *omissions))
    return 1;
  for (size_t i = 0; *omissions && i < sizeof(missing) / sizeof(missing[0]); ++i)
    if (source_field_list_has(omissions, missing[i])) return 1;
  return 0;
}

/* The legacy view keeps its original slot/ref order. The opt-in view
 * collects a bounded chronological prefix of the verified rows it saw. */
static int window_insert_transition(AlertWindowRead *read, cJSON *row) {
  int index = 0;
  for (const cJSON *prior = read->rows->child;
       prior && edr_registry_transition_row_compare(prior, row) < 0; prior = prior->next)
    ++index;
  if (index < (int)read->query->limit) {
    if (!cJSON_InsertItemInArray(read->rows, index, row)) return 0;
  } else {
    cJSON_Delete(row);
  }
  const int count = cJSON_GetArraySize(read->rows);
  if (count > (int)read->query->limit)
    cJSON_DeleteItemFromArray(read->rows, count - 1);
  if (index >= (int)read->query->limit || count > (int)read->query->limit)
    read->output_truncated = 1;
  return 1;
}

/* A related child/parent in the same retained window is not the signed subject. */
static int window_project_event(AlertWindowRead *r, const cJSON *event, int64_t ts, const char *fact_id,
                                unsigned slot) {
  const EdrAlertWindowQuery *q = r->query;
  uint32_t type, pid;
  if (!parent_context_number(event, "type", &type) || !parent_context_number(event, "pid", &pid))
    return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (ts < q->from_ns || ts > q->until_ns || ts < r->first_ns || ts > r->last_ns ||
      (fact_id ? ts < q->source_time_ns : ts > q->source_time_ns) || pid != q->pid ||
      !window_matches(event, "process_start_key", r->start) ||
      !window_matches(event, "process_creation_filetime_100ns", r->birth))
    return 0;
  int net = !strcmp(q->kind, "network") || !strcmp(q->kind, "network_port");
  int file = !strcmp(q->kind, "file_write");
  int transition_query = edr_registry_transition_window(q->kind);
  if (net && type != EDR_EVENT_NET_CONNECT) return 0;
  if (file && type != EDR_EVENT_FILE_WRITE) return 0;
  if (!net && !file && !is_registry_event_type(type)) return 0;
  uint32_t port = 0;
  const char *ip = parent_context_text(event, "remote_ip");
  const char *key = parent_context_text(event, "registry_key");
  const char *value = parent_context_text(event, "registry_value");
  const char *op = parent_context_text(event, "registry_op");
  const char *path = NULL, *path_quality = NULL;
  const char *trunc = authorized_context_text(event, "source_truncated_fields");
  if (!trunc) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (net) {
    if (!ip || !parent_context_number(event, "remote_port", &port) || port > 65535)
      return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    /* The collector leaves both destination fields empty when neither is
     * decoded. Do not emit a connection. Coverage stays unknown. */
    if (!*ip && !port) return 0;
    if (!*ip || !port || strlen(ip) >= sizeof(((EdrBehaviorRecord *)0)->net_dst) || !manifest_utf8_valid(ip))
      return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (q->remote_port && port != q->remote_port) return 0;
  } else if (file) {
    path = authorized_context_text(event, fact_id ? "path" : "file_path");
    const char *quality = authorized_context_text(event, "source_completeness");
    size_t cap = fact_id ? sizeof(((EdrBehaviorRecord *)0)->file_path) : sizeof(((RingSlot *)0)->file_path);
    if (!path || !quality || strlen(path) >= cap || !manifest_utf8_valid(path))
      return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (!*path)
      path_quality = "missing";
    else if (source_field_list_has(trunc, "source.file_path") || source_field_list_has(trunc, "file_path"))
      path_quality = "truncated";
    /* Old post manifests could store the writer image. Old ring slots could
     * silently clip at the byte limit. Existing rows also lack a format tag
     * that would let the reader prove the target of those writes. */
    else if (fact_id || strlen(path) == cap - 1u || strcmp(quality, "COMPLETE") ||
             source_field_list_has(trunc, "source.list_overflow") ||
             source_field_list_has(trunc, "source.source_completeness"))
      path_quality = "unconfirmed";
    else
      path_quality = "observed";
  } else {
    const char *quality = authorized_context_text(event, "source_completeness");
    if (!quality) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (!key || !*key || !value || !op ||
        (strcmp(op, "set_value") && strcmp(op, "create_key") && strcmp(op, "delete_key") &&
         strcmp(op, "delete_value")) ||
        (!strcmp(op, "set_value") && !value[0] &&
         !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(event, "default_observed"))) ||
        window_registry_incomplete(quality, trunc)) {
      r->registry_missing = 1;
      return 0;
    }
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
    if (r->registry_content_key && !edr_registry_content_key_equal(r->registry_content_key, key)) return 0;
#endif
    if (strlen(key) >= sizeof(((EdrBehaviorRecord *)0)->reg_key_path) ||
        strlen(value) >= sizeof(((EdrBehaviorRecord *)0)->reg_value_name) || !manifest_utf8_valid(key) ||
        !manifest_utf8_valid(value))
      return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  }
  if (q->pre_snapshot_sha256 && slot < q->pre_start_slot) return 0;
  if (!transition_query && (unsigned)cJSON_GetArraySize(r->rows) >= q->limit) {
    r->output_truncated = 1;
    return 0;
  }
  cJSON *row = cJSON_CreateObject();
  if (!row || !manifest_add_text(row, "phase", fact_id ? "post" : "pre") ||
      !manifest_add_u64_text(row, "event_time_ns", (uint64_t)ts) || !manifest_add_u64(row, "pid", pid) ||
      !manifest_add_text(row, "process_start_key", r->start) ||
      !manifest_add_text(row, "process_creation_filetime_100ns", r->birth) ||
      !(fact_id ? manifest_add_text(row, "fact_id", fact_id)
                : transition_query ? cJSON_AddNumberToObject(row, "slot", slot) != NULL
                                   : manifest_add_u64(row, "slot", slot)) ||
      !(net ? manifest_add_text(row, "remote_ip", ip) && manifest_add_u64(row, "remote_port", port)
            : file ? manifest_add_text(row, "file_path", path) &&
                     manifest_add_text(row, "file_path_quality", path_quality)
                   : manifest_add_text(row, "registry_key", key) &&
                     manifest_add_text(row, "registry_value", value) && manifest_add_text(row, "registry_op", op))) {
    cJSON_Delete(row);
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  if (transition_query) {
    const cJSON *metadata = cJSON_GetObjectItemCaseSensitive(event, EDR_REGISTRY_TRANSITION_KIND);
    const int default_name = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(metadata, "default_name_observed"));
    if (metadata && (!edr_registry_transition_valid(metadata, op, 0) ||
        !registry_transition_type(type, op) || (default_name && *value))) {
      cJSON_Delete(row);
      return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    }
    if (!*value && ((metadata && !default_name) || (!metadata && !strcmp(op, "delete_value")))) {
      cJSON_Delete(row);
      r->registry_missing = 1;
      return 0;
    }
    if (metadata) {
      cJSON *copy = cJSON_Duplicate(metadata, 1);
      if (!copy || !cJSON_AddItemToObject(row, EDR_REGISTRY_TRANSITION_KIND, copy)) {
        cJSON_Delete(copy);
        cJSON_Delete(row);
        return EDR_PARENT_CONTEXT_ERROR_STORAGE;
      }
    } else if (!edr_registry_transition_write(row, NULL)) {
      cJSON_Delete(row);
      return EDR_PARENT_CONTEXT_ERROR_STORAGE;
    }
  }
  /* Mixed recall spends its budget on the original pre/post facts first.
   * Pre-only pages keep the signed slot order and snapshot hash unchanged. */
  if (!fact_id && !q->pre_snapshot_sha256 && !r->registry_content_key &&
      cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(event, "optional_pre"))) {
    if (r->optional_count < EDR_PRE_CONTEXT_LIMIT) {
      r->optional_pre[r->optional_count++] = row;
      return 0;
    }
  } else if (transition_query ? window_insert_transition(r, row) : cJSON_AddItemToArray(r->rows, row)) {
    return 0;
  }
  cJSON_Delete(row);
  return EDR_PARENT_CONTEXT_ERROR_STORAGE;
}

static void window_snapshot_begin(EdrSha256Ctx *hash, const AlertWindowRead *r) {
  const EdrAlertWindowQuery *q = r->query;
  edr_sha256_init(hash);
  const char *strings[] = {EDR_WINDOW_PRE_PAGE_SCHEMA, q->tenant_id, q->endpoint_id, q->alert_id,
                           q->source_event_id, q->kind, r->owner};
  const uint64_t numbers[] = {q->pid, q->process_start_key, q->process_creation_filetime_100ns,
                              q->source_time_ns, q->from_ns, q->until_ns, q->limit, q->max_bytes,
                              r->first_ns, r->last_ns, (uint64_t)r->pre_truncated | ((uint64_t)r->pre_subject_evicted << 1)};
  for (size_t i = 0; i < sizeof(strings)/sizeof(strings[0]); ++i) candidate_digest_text(hash, strings[i]);
  for (size_t i = 0; i < sizeof(numbers)/sizeof(numbers[0]); ++i) candidate_digest_u64(hash, numbers[i]);
}

static int window_read_pre(AlertWindowRead *r, const char *raw, const cJSON *bundle, int framed) {
  const cJSON *events = cJSON_GetObjectItemCaseSensitive(bundle, "context");
  int count = cJSON_GetArraySize(events);
  if (!cJSON_IsArray(events) || count > 32) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  sqlite3_stmt *st = NULL;
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  EdrSha256Ctx hash;
  const int paged = r->query->pre_snapshot_sha256 != NULL;
  const char *sql = paged ? "SELECT json_extract(value,'$.event_time_ns','$.event_time_ns'),value "
                            "FROM json_each(?1,'$.context') ORDER BY key;"
                          : "SELECT json_extract(value,'$.event_time_ns','$.event_time_ns') "
                            "FROM json_each(?1,'$.context') ORDER BY key;";
  if (framed) {
    sql = paged ? "SELECT " FRAME_TIME_JSON("value", "$.event_time_ns") ",value FROM json_each(?1,'$.context') ORDER BY key;"
                : "SELECT " FRAME_TIME_JSON("value", "$.event_time_ns") " FROM json_each(?1,'$.context') ORDER BY key;";
  }
  if (paged) window_snapshot_begin(&hash, r);
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, raw, -1, SQLITE_STATIC) != SQLITE_OK)
    goto done;
  unsigned slot = 0;
  int step;
  const cJSON *item = events->child;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    int64_t ts;
    if (!item || !authorized_context_timestamp(st, 0, &ts) ||
        !window_matches(item, "endpoint_id", r->query->endpoint_id)) {
      rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
      goto done;
    }
    if (paged) {
      const char *frozen = window_column(st, 1, EDR_EVIDENCE_MANIFEST_MAX_BYTES);
      if (!frozen) { rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
      candidate_digest_text(&hash, frozen);
    }
    rc = window_project_event(r, item, ts, NULL, slot++);
    if (rc) goto done;
    ++r->examined;
    item = item->next;
  }
  rc = step != SQLITE_DONE ? EDR_PARENT_CONTEXT_ERROR_STORAGE : item ? EDR_PARENT_CONTEXT_ERROR_INTEGRITY : 0;
  if (!rc && paged) {
    uint8_t digest[EDR_SHA256_DIGEST_LEN];
    const char digits[] = "0123456789abcdef";
    edr_sha256_final(&hash, digest);
    for (size_t i = 0; i < sizeof(digest); ++i) {
      r->snapshot[2*i] = digits[digest[i] >> 4];
      r->snapshot[2*i+1] = digits[digest[i] & 15];
    }
    r->snapshot[64] = 0;
    if (r->query->pre_start_slot && strcmp(r->snapshot, r->query->pre_snapshot_sha256))
      rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  }
done:
  sqlite3_finalize(st);
  return rc;
}

static int p0_script_owner_qualified(AlertWindowRead *r, sqlite3_stmt *st, const cJSON *bundle);

static int window_read_owner(AlertWindowRead *r) {
  const EdrAlertWindowQuery *q = r->query;
  EdrBehaviorRecord *source = calloc(1, sizeof(*source));
  if (!source) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  copy_s(source->endpoint_id, sizeof(source->endpoint_id), q->endpoint_id);
  copy_s(source->tenant_id, sizeof(source->tenant_id), q->tenant_id);
  copy_s(source->event_id, sizeof(source->event_id), q->source_event_id);
  char canonical[160];
  candidate_id_for(source, canonical, sizeof(canonical));
  free(source);
  /* Select by the source-derived primary key. A copied alias or the same PID,
   * timestamp and generation in a neighbouring window cannot authorize it. */
  const char *sql =
      "SELECT p.context_post_until_ns,p.context_window_state,p.context_window_gap_reason,"
      "a.manifest_json,a.endpoint_id,a.tenant_id,a.upload_status,a.artifact_id,p.type,p.alert_context_protect_until_active_ms,"
      "p.process_name,p.process_generation_source,p.source_completeness,p.source_truncated_fields "
      "FROM p0_candidates p LEFT JOIN artifacts a ON a.candidate_id=p.candidate_id "
      "AND a.artifact_type='p0_context_bundle' WHERE p.candidate_id=?1 AND p.tenant_id=?2 "
      "AND p.endpoint_id=?3 AND p.event_time_ns=?4 AND p.pid=?5 AND p.process_start_key=?6 "
      "AND p.process_creation_filetime_100ns=?7 AND p.local_retention_state='retained';";
  sqlite3_stmt *st = NULL;
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *bundle = NULL;
  char *scratch = NULL;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, canonical, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, q->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 3, q->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int64(st, 4, q->source_time_ns) != SQLITE_OK ||
      sqlite3_bind_int64(st, 5, q->pid) != SQLITE_OK ||
      sqlite3_bind_text(st, 6, r->start, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 7, r->birth, -1, SQLITE_STATIC) != SQLITE_OK)
    goto done;
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) {
    rc = 0;
    goto done;
  }
  if (step != SQLITE_ROW) goto done;
  rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  const char *raw;
  int bytes;
  int read_rc = read_owner_manifest(st, 3, &raw, &bytes, &scratch);
  if (read_rc != SQLITE_OK) {
    if (read_rc == SQLITE_NOMEM) rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
    goto done;
  }
  const char *ep = window_column(st, 4, 128), *tenant = window_column(st, 5, 64);
  const char *status = window_column(st, 6, 64), *artifact = window_column(st, 7, 255);
  if (!raw || !ep || strcmp(ep, q->endpoint_id) || !tenant || strcmp(tenant, q->tenant_id) || !status ||
      strcmp(status, "local_manifest") || !artifact || strncmp(artifact, canonical, strlen(canonical)) ||
      strcmp(artifact + strlen(canonical), ":p0_context_bundle:candidate") ||
      memchr(raw, 0, (size_t)bytes) ||
      !(bundle = edr_egress_parse_purpose_object(raw, (size_t)bytes)) ||
      !window_matches(bundle, "schema", "p0_context_bundle.v1") ||
      !window_matches(bundle, "candidate_id", canonical) || !window_matches(bundle, "endpoint_id", q->endpoint_id))
    goto done;
  int matches = window_matches(bundle, "source_event_id", q->source_event_id);
  const cJSON *aliases = cJSON_GetObjectItemCaseSensitive(bundle, "source_event_ids"), *alias = NULL;
  if (aliases && !cJSON_IsArray(aliases)) goto done;
  cJSON_ArrayForEach(alias, aliases) {
    if (!cJSON_IsString(alias) || !alias->valuestring) goto done;
    matches |= !strcmp(alias->valuestring, q->source_event_id);
  }
  const char *state = window_column(st, 1, 64), *gap = window_column(st, 2, 128);
  uint32_t pre, pid;
  if (!matches || !parent_context_number(bundle, "pid", &pid) || pid != q->pid ||
      !window_matches(bundle, "process_start_key", r->start) ||
      !window_matches(bundle, "process_creation_filetime_100ns", r->birth) ||
      !edr_evidence_window_metadata_valid(state, gap) || !parent_context_number(bundle, "pre_window_s", &pre) ||
      pre < 30 || pre > 120)
    goto done;
  r->first_ns = q->source_time_ns - (int64_t)pre * 1000000000LL;
  r->last_ns = sqlite3_column_int64(st, 0);
  if (r->first_ns <= 0 || r->last_ns <= q->source_time_ns || r->last_ns - q->source_time_ns > 120000000000LL)
    goto done;
  copy_s(r->owner, sizeof(r->owner), canonical);
  r->activation_gap = !strcmp(q->kind, "file_write") &&
      (!strcmp(gap, "activation_gap") || !strncmp(gap, "activation_gap+", sizeof("activation_gap+") - 1u));
  r->interrupted = !strcmp(state, "interrupted") || (*gap && (!r->activation_gap || strcmp(gap, "activation_gap")));
  if (q->include_gap_detail && r->interrupted) {
    const char prefix[] = "activation_gap+";
    r->gap_detail = edr_window_gap_detail(!strncmp(gap, prefix, sizeof(prefix) - 1u)
        ? gap + sizeof(prefix) - 1u : gap);
  }
  r->pre_truncated = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(bundle, "context_truncated"));
  r->pre_subject_evicted = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(bundle, "pre_subject_evicted"));
  if (edr_registry_audit_window(q->kind)) {
    if (q->from_ns > r->first_ns) r->first_ns = q->from_ns;
    if (q->until_ns < r->last_ns) r->last_ns = q->until_ns;
    /* An absent, malformed or out-of-window optional point stays unknown and
     * cannot discard independently validated retained facts. */
    (void)edr_registry_audit_json(cJSON_GetObjectItemCaseSensitive(bundle, EDR_REGISTRY_SYSTEM_AUDIT_FIELD),
                                r->first_ns, q->source_time_ns, &r->registry_audit_sample);
  }
  if (r->scripts) {
    if (!p0_script_owner_qualified(r, st, bundle)) goto done;
    rc = 0; /* Script grants have no pre-window. */
  } else rc = window_read_pre(r, raw, bundle, scratch != NULL);
  if (!rc) {
    step = sqlite3_step(st);
    if (step != SQLITE_DONE)
      rc = step == SQLITE_ROW ? EDR_PARENT_CONTEXT_ERROR_INTEGRITY : EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
done:
  sqlite3_free(scratch);
  cJSON_Delete(bundle);
  sqlite3_finalize(st);
  return rc;
}

/* The compatibility view joins two dictionaries. Check owner-addressable
 * physical edges that would otherwise disappear from that view, and legacy
 * payloads without a proved edge. Never label an incomplete projection as a
 * successful zero-hit read. All probes share the reader transaction/deadline. */
static int window_check_projection(const AlertWindowRead *r) {
  const char *unmapped_legacy =
      "SELECT 1 FROM artifacts a WHERE a.candidate_id=?1 AND a.artifact_type='post_context' "
      "AND NOT EXISTS(SELECT 1 FROM context_reference_projection p "
      "WHERE p.candidate_id=a.candidate_id AND p.artifact_id=a.artifact_id) LIMIT 1;";
  const char *dangling_compact =
      "SELECT 1 FROM compact_context_refs r JOIN context_candidates c ON r.candidate_key=c.id "
      "LEFT JOIN context_fact_keys f ON f.id=r.fact_key WHERE c.candidate_id=?1 AND f.id IS NULL LIMIT 1;";
  const char *dangling_range =
      "SELECT 1 FROM context_candidates c JOIN compact_context_owner_ranges g "
      "ON g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id "
      "LEFT JOIN context_fact_keys f ON f.id=g.fact_key WHERE c.candidate_id=?1 AND f.id IS NULL LIMIT 1;";
  const char *duplicate_range =
      "SELECT 1 FROM context_candidates c JOIN compact_context_owner_ranges g "
      "ON g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id "
      "WHERE c.candidate_id=?1 AND (EXISTS(SELECT 1 FROM compact_context_refs r "
      "WHERE r.candidate_key=c.id AND (r.source_identity=g.source_identity OR r.fact_key=g.fact_key)) OR EXISTS("
      "SELECT 1 FROM compact_context_owner_ranges g2 WHERE g2.id!=g.id "
      "AND g2.first_candidate_key BETWEEN c.id-255 AND c.id AND g2.last_candidate_key>=c.id "
      "AND (g2.source_identity=g.source_identity OR g2.fact_key=g.fact_key))) LIMIT 1;";
  const char *queries[] = {unmapped_legacy, dangling_compact, dangling_range, duplicate_range};
  int count = s_context_store.format >= 3 ? 4 : (s_context_store.format ? 2 : 1);
  for (int i = 0; i < count; ++i) {
    sqlite3_stmt *st = NULL;
    int step = sqlite3_prepare_v2(s_db, queries[i], -1, &st, NULL);
    if (step == SQLITE_OK) step = sqlite3_bind_text(st, 1, r->owner, -1, SQLITE_STATIC);
    if (step == SQLITE_OK) step = sqlite3_step(st);
    sqlite3_finalize(st);
    if (step == SQLITE_ROW) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (step != SQLITE_DONE) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  return 0;
}

static int window_read_post(AlertWindowRead *r);
#include "p0_script_evidence.inc"
#ifdef EDR_PENDING_OWNER
/* Frozen recovery packets cannot supply live pre-context identities. */
static int build_context_manifest_json(const EdrBehaviorRecord *r, const char *id, uint32_t count,
                                       int64_t until, char **out, int *unchanged) {
  return build_context_manifest_with_origins(r,id,count,until,out,unchanged,NULL);
}
#include "p0_owner_recovery.inc"
#endif

static int window_read_post(AlertWindowRead *r) {
  sqlite3_stmt *st = NULL;
  const char *sql =
      "SELECT r.artifact_id,r.fact_id,f.manifest_template_json,"
      "CASE WHEN json_valid(f.manifest_template_json) THEN "
      "json_extract(f.manifest_template_json,'$.event_time_ns','$.event_time_ns') END,"
      "CASE WHEN json_valid(r.candidate_id_json) THEN json_extract(r.candidate_id_json,'$') END,r.upload_status "
      "FROM context_reference_projection r LEFT JOIN context_facts f ON f.fact_id=r.fact_id "
      "AND f.endpoint_id=?2 AND f.tenant_id=?3 WHERE r.candidate_id=?1 "
      "ORDER BY r.artifact_id LIMIT ?4;";
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  unsigned scan_limit = r->query->limit * 20u + 100u;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, r->owner, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, r->query->endpoint_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 3, r->query->tenant_id, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int(st, 4, (int)(scan_limit - r->examined + 1u)) != SQLITE_OK)
    goto done;
  int step;
  char previous[256] = "";
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    if (r->examined++ == scan_limit) {
      r->scan_limited = 1;
      rc = 0;
      goto done;
    }
    const char *artifact = window_column(st, 0, 255), *fid = window_column(st, 1, 64);
    const char *raw = window_column(st, 2, EDR_EVIDENCE_MANIFEST_MAX_BYTES), *owner = window_column(st, 4, 159);
    const char *status = window_column(st, 5, 64);
    rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    if (!artifact || !owner || strcmp(owner, r->owner) || strncmp(artifact, r->owner, strlen(r->owner)) ||
        !strcmp(previous, artifact) || !status)
      goto done;
    copy_s(previous, sizeof(previous), artifact);
    const char *suffix = artifact + strlen(r->owner);
    if (!strcmp(suffix, ":alert_parent_context")) {
      if (r->scripts && (!fid || !raw || strcmp(status, "local_manifest") ||
                         p0_script_trigger_ref(r, fid, raw))) goto done;
      continue;
    }
    const char *origin = legacy_context_source_identity(artifact);
    char expected[65];
    int64_t ts;
    if (strncmp(suffix, ":post_context:", 14) || !origin || origin != suffix + 14 ||
        strcmp(status, "local_manifest") || !fid || !raw ||
        context_fact_id_for_identity(r->query->endpoint_id, r->query->tenant_id, origin, raw, expected) ||
        strcmp(expected, fid) || !authorized_context_timestamp(st, 3, &ts))
      goto done;
    cJSON *event = edr_egress_parse_purpose_object(raw, strlen(raw));
    if (!event || !window_matches(event, "schema", "p0_post_context_event.v1") ||
        !cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(event, "candidate_id"))) {
      cJSON_Delete(event);
      goto done;
    }
    rc = r->scripts ? p0_script_post_ref(r, event, ts, fid) : window_project_event(r, event, ts, fid, 0);
    cJSON_Delete(event);
    if (rc) goto done;
  }
  rc = step == SQLITE_DONE ? 0 : EDR_PARENT_CONTEXT_ERROR_STORAGE;
done:
  sqlite3_finalize(st);
  return rc;
}

static int window_gap(cJSON *list, const char *value) {
  cJSON *entry = cJSON_CreateString(value);
  if (entry && cJSON_AddItemToArray(list, entry)) return 1;
  cJSON_Delete(entry);
  return 0;
}

#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#include "registry_content_window.inc"
#endif

static int window_encode(AlertWindowRead *r, cJSON *root, char *out, size_t cap) {
  int found = r->owner[0] != 0;
  int paged = r->query->pre_snapshot_sha256 != NULL;
  cJSON *gaps = cJSON_AddArrayToObject(root, "gap_reasons");
  if (!gaps || !manifest_add_text(root, "schema", paged ? EDR_WINDOW_PRE_PAGE_SCHEMA : "edr.alert-window.v1") ||
      !window_scope_json(r->query, root) || (found && paged && !manifest_add_text(root, "snapshot_sha256", r->snapshot)) ||
      !manifest_add_text(root, "coverage", found ? "retained_window" : "owner_unavailable") ||
      (found && (!manifest_add_u64_text(root, "window_from_ns", (uint64_t)r->first_ns) ||
                 !manifest_add_u64_text(root, "window_until_ns", (uint64_t)r->last_ns))) ||
      (r->activation_gap && !window_gap(gaps, "activation_gap")) ||
      (r->interrupted && !window_gap(gaps, "window_interrupted")) ||
      (found && r->gap_detail && !manifest_add_text(root, "window_gap_detail", r->gap_detail)) ||
      (r->pre_truncated && !window_gap(gaps, "pre_window_truncated")) ||
      (r->registry_missing && !window_gap(gaps, "registry_fields_missing")) ||
      !window_gap(gaps, found ? "unknown" : "owner_unavailable") ||
      !manifest_add_text(root, "gap_reason", gaps->child->valuestring) ||
      !cJSON_AddBoolToObject(root, "scan_limited", r->scan_limited))
    return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *truncated = cJSON_AddBoolToObject(root, "output_truncated", r->output_truncated);
  if (!truncated) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *byte_limited = NULL;
  if (edr_registry_audit_window(r->query->kind)) {
    cJSON *limits = cJSON_AddObjectToObject(root, "output_limits");
    if (!limits || !cJSON_AddBoolToObject(limits, "row_limit_hit", r->output_truncated) ||
        !(byte_limited = cJSON_AddFalseToObject(limits, "byte_limit_hit")) ||
        !cJSON_AddFalseToObject(root, "absence_is_evidence") ||
        (found && !manifest_add_registry_system_audit(root, r->registry_audit_sample)))
      return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
  else if (r->registry_content_key) {
    int result = registry_content_window(r, root);
    if (result) return result;
  }
#endif
  char *json = cJSON_PrintUnformatted(root);
  if (!json) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  size_t bytes = strlen(json);
  if (bytes > r->query->max_bytes) {
    cJSON_free(json);
    /* Drop coverage_gaps tail first so gaps can never starve rows or set
     * row-level output_truncated / byte_limit_hit when rows are untouched. */
    while (bytes > r->query->max_bytes && r->coverage_gaps && r->coverage_gaps->child) {
      cJSON *gfirst = r->coverage_gaps->child;
      cJSON *glast = gfirst->prev;
      char *gstr = cJSON_PrintUnformatted(glast);
      if (!gstr) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
      bytes -= strlen(gstr) + (glast != gfirst);
      cJSON_free(gstr);
      cJSON_Delete(cJSON_DetachItemViaPointer(r->coverage_gaps, glast));
      if (!r->coverage_gaps->child) {
        cJSON_Delete(cJSON_DetachItemFromObjectCaseSensitive(root, "coverage_gaps"));
        r->coverage_gaps = NULL;
        if (bytes > sizeof(",\"coverage_gaps\":[]") - 1u) {
          bytes -= sizeof(",\"coverage_gaps\":[]") - 1u;
        }
      }
    }
    if (bytes > r->query->max_bytes) {
      /* Drop a suffix. Measure each discarded row once and account for the
       * comma and the one-byte difference between false and true. */
      if (cJSON_IsFalse(truncated)) --bytes;
      cJSON_SetBoolValue(truncated, 1);
      if (byte_limited) {
        --bytes;
        cJSON_SetBoolValue(byte_limited, 1);
      }
      /* For the explicit budget observations, byte_limit_hit represents a
       * discarded row. Flipping a JSON boolean alone must not imply loss. */
      int row_discarded = 0;
      while (bytes > r->query->max_bytes || (byte_limited && !row_discarded)) {
        cJSON *first = r->rows->child;
        if (!first) return EDR_PARENT_CONTEXT_ERROR_BUDGET;
        cJSON *last = first->prev;
        char *row = cJSON_PrintUnformatted(last);
        if (!row) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
        bytes -= strlen(row) + (last != first);
        cJSON_free(row);
        cJSON_Delete(cJSON_DetachItemViaPointer(r->rows, last));
        row_discarded = 1;
      }
    }
    json = cJSON_PrintUnformatted(root);
    if (!json) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  }
  int rc = EDR_PARENT_CONTEXT_ERROR_BUDGET;
  size_t final_bytes = strlen(json);
  /* Preserve the original row, gap and paging budgets. A witnessed eviction
   * can supplement unknown only in the space left by this exact result. */
  if (r->pre_subject_evicted && !r->pre_truncated &&
      final_bytes + sizeof(",\"pre_window_truncated\"") - 1u <= r->query->max_bytes) {
    cJSON_free(json);
    if (!window_gap(gaps, "pre_window_truncated") || !(json = cJSON_PrintUnformatted(root)))
      return EDR_PARENT_CONTEXT_ERROR_STORAGE;
    final_bytes = strlen(json);
  }
  if (r->optional_count && cJSON_IsFalse(truncated)) {
    unsigned count = (unsigned)cJSON_GetArraySize(r->rows);
    cJSON_free(json);
    for (unsigned i = 0; i < r->optional_count; ++i) {
      cJSON *row = r->optional_pre[i];
      char *item = cJSON_PrintUnformatted(row);
      if (!item) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
      size_t growth = strlen(item) + (count != 0);
      cJSON_free(item);
      if (count >= r->query->limit || final_bytes + growth > r->query->max_bytes) {
        cJSON_SetBoolValue(truncated, 1);
        if (byte_limited) {
          cJSON *limits = cJSON_GetObjectItemCaseSensitive(root, "output_limits");
          cJSON *hit = count >= r->query->limit ?
              cJSON_GetObjectItemCaseSensitive(limits, "row_limit_hit") : byte_limited;
          cJSON_SetBoolValue(hit, 1);
        }
        break;
      }
      if (!(edr_registry_transition_window(r->query->kind) ?
            window_insert_transition(r, row) : cJSON_AddItemToArray(r->rows, row)))
        return EDR_PARENT_CONTEXT_ERROR_STORAGE;
      r->optional_pre[i] = NULL;
      ++count;
      final_bytes += growth;
    }
    json = cJSON_PrintUnformatted(root);
    if (!json) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
    final_bytes = strlen(json);
  }
  if (paged && cJSON_IsTrue(truncated) && !r->rows->child) {
    cJSON_free(json);
    return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  }
  if (final_bytes <= r->query->max_bytes && final_bytes < cap) {
    memcpy(out, json, final_bytes + 1);
    rc = 0;
  }
  cJSON_free(json);
  return rc;
}

static uint64_t alert_window_clock_ns(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_alert_window_step) return edr_monotonic_ns();
#endif
  return evidence_cache_clock_ns();
}

static int alert_window_deadline_error(const AlertWindowRead *read) {
  if (alert_window_now_ms() >= read->deadline.expires_ms) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
  uint64_t mono = alert_window_clock_ns();
  return mono < read->started_mono_ns || mono >= read->deadline.until_mono_ns
      ? EDR_PARENT_CONTEXT_ERROR_BUDGET : 0;
}

static int alert_window_interrupted(void *arg) {
  return alert_window_deadline_error(arg) != 0;
}

static void alert_window_retry_pause(void) {
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_alert_window_step) {
    s_test_alert_window_step(0, s_test_alert_window_context);
    return;
  }
#endif
#if defined(_WIN32)
  Sleep(5);
#else
  struct timespec delay = {0, 5000000};
  (void)nanosleep(&delay, NULL);
#endif
}

static int evidence_query_acquire_lock(uint64_t started_mono_ns, const EvidenceQueryDeadline *deadline, int live_preset) {
  if (evidence_cache_try_query_lock()) return 0;
  /* The live files worker can catch a busy writer just as the FIFO
   * catches up. Keep the short limit for other callers. Neither path
   * holds a lock while waiting or renews the signed deadline. */
  const uint64_t retry_until = started_mono_ns + (live_preset ? 500000000ULL : 20000000ULL);
  const uint64_t wait_started = evidence_cache_clock_ns();
  const unsigned attempts = live_preset ? 100u : 2u;
  for (unsigned retry = 0; retry < attempts; ++retry) {
    uint64_t now = alert_window_clock_ns();
    if (alert_window_now_ms() >= deadline->expires_ms) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
    if (now < started_mono_ns ||
        now >= deadline->until_mono_ns || deadline->until_mono_ns - now < 5000000ULL ||
        now >= retry_until || retry_until - now < 5000000ULL)
      return EDR_PARENT_CONTEXT_ERROR_BUSY;
    alert_window_retry_pause();
    now = alert_window_clock_ns();
    if (alert_window_now_ms() >= deadline->expires_ms) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
    if (now < started_mono_ns || now >= deadline->until_mono_ns || now >= retry_until)
      return EDR_PARENT_CONTEXT_ERROR_BUSY;
    if (evidence_cache_try_query_lock()) {
      s_evidence_cache_lock_tls.wait_ns =
          evidence_cache_elapsed_ns(wait_started, s_evidence_cache_lock_tls.acquired_ns);
      /* The scheduler may pause this thread between the check and try. */
      now = alert_window_clock_ns();
      if (now < started_mono_ns || now >= retry_until) {
        evidence_cache_unlock();
        return alert_window_now_ms() >= deadline->expires_ms
            ? EDR_PARENT_CONTEXT_ERROR_EXPIRED : EDR_PARENT_CONTEXT_ERROR_BUSY;
      }
      return 0;
    }
  }
  return EDR_PARENT_CONTEXT_ERROR_BUSY;
}

static int alert_window_acquire_lock(const AlertWindowRead *read) {
  return evidence_query_acquire_lock(read->started_mono_ns, &read->deadline, 0);
}
#endif

static int query_alert_window_json(const EdrAlertWindowQuery *q, const char *registry_content_key,
                                   char *out, size_t cap) {
  if (!out || !cap) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  *out = 0;
  if (!q || !edr_window_page_valid(q) || !parent_context_scope_text(q->tenant_id, sizeof(((EdrBehaviorRecord *)0)->tenant_id)) ||
      !parent_context_scope_text(q->endpoint_id, sizeof(((EdrBehaviorRecord *)0)->endpoint_id)) ||
      !parent_context_scope_text(q->source_event_id, sizeof(((EdrBehaviorRecord *)0)->event_id)) ||
      !parent_context_scope_text(q->alert_id, 128) || !q->kind ||
      (strcmp(q->kind, "network") && strcmp(q->kind, "registry") && !edr_registry_transition_window(q->kind) &&
       strcmp(q->kind, "network_port") && strcmp(q->kind, "file_write")) ||
      (!strcmp(q->kind, "network_port") ? !q->remote_port || q->remote_port > 65535 : q->remote_port != 0) || !q->pid || !q->process_start_key ||
      !q->process_creation_filetime_100ns || q->from_ns <= 0 || q->from_ns > q->source_time_ns ||
      q->source_time_ns > q->until_ns || q->until_ns - q->from_ns > 600000000000LL || !q->limit || q->limit > 50 ||
      q->max_bytes < 512 || q->max_bytes > 8192 || cap <= (size_t)q->max_bytes)
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
#if defined(EDR_HAVE_SQLITE)
  int64_t now = alert_window_now_ms();
  if (q->expires_unix_ms <= now) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
  int64_t ms = q->expires_unix_ms - now;
  AlertWindowRead read = {0};
  read.query = q;
  read.registry_content_key = registry_content_key;
  read.deadline.expires_ms = q->expires_unix_ms;
  read.started_mono_ns = alert_window_clock_ns();
  if (!read.started_mono_ns || read.started_mono_ns > UINT64_MAX - 2000000000ULL)
    return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  read.deadline.until_mono_ns = read.started_mono_ns + (uint64_t)(ms < 2000 ? ms : 2000) * 1000000ULL;
  int deadline_error = alert_window_acquire_lock(&read);
  if (deadline_error) return deadline_error;
  deadline_error = alert_window_deadline_error(&read);
  if (deadline_error) {
    evidence_cache_unlock();
    return deadline_error;
  }
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
  if (registry_content_key &&
      (!s_registry_content.key[0] || !edr_registry_content_key_equal(s_registry_content.key, registry_content_key))) {
    evidence_cache_unlock();
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
  }
#endif
  sqlite_u64_decimal(q->process_start_key, read.start);
  sqlite_u64_decimal(q->process_creation_filetime_100ns, read.birth);
  cJSON *root = cJSON_CreateObject();
  int transaction = 0, rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  if (!s_db || !root || !(read.rows = cJSON_AddArrayToObject(root, "rows"))) goto done;
  sqlite3_progress_handler(s_db, 1000, alert_window_interrupted, &read);
  if (exec_sql("BEGIN;") != 0) goto done;
  transaction = 1;
  rc = window_read_owner(&read);
  if (!rc && read.owner[0]) rc = window_check_projection(&read);
  if (!rc && read.owner[0] && !q->pre_snapshot_sha256) rc = window_read_post(&read);
  if (!rc && q->include_coverage_gaps && !q->pre_snapshot_sha256) {
    rc = window_read_coverage_gaps(&read, root);
  }
  if (!rc) rc = window_encode(&read, root, out, cap);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (s_test_alert_window_step) s_test_alert_window_step(1, s_test_alert_window_context);
#endif
  if (!rc && exec_sql("COMMIT;") == 0)
    transaction = 0;
  else if (!rc)
    rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
done:
  if (s_db) sqlite3_progress_handler(s_db, 0, NULL, NULL);
  if (transaction) sqlite_rollback_silent();
  deadline_error = alert_window_deadline_error(&read);
  if (deadline_error) rc = deadline_error;
  if (rc) *out = 0;
  for (unsigned i = 0; i < read.optional_count; ++i) cJSON_Delete(read.optional_pre[i]);
  cJSON_Delete(root);
  evidence_cache_unlock();
  return rc;
#else
  (void)registry_content_key;
  return EDR_PARENT_CONTEXT_ERROR_STORAGE;
#endif
}

int edr_local_evidence_cache_lookup_dns_resolution(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    const char *remote_ip, int64_t connect_time_ns, char *domain_out,
    size_t domain_cap, char *query_event_id_out, size_t query_event_id_cap) {
  if (domain_out && domain_cap) domain_out[0] = '\0';
  if (query_event_id_out && query_event_id_cap) query_event_id_out[0] = '\0';
  if (!tenant_id || !tenant_id[0] || !endpoint_id || !endpoint_id[0] ||
      !pid || !process_start_key || !process_creation_filetime_100ns ||
      !remote_ip || !remote_ip[0] || connect_time_ns <= 0) {
    return 0;
  }
  evidence_cache_lock();
  const DnsResolutionSlot *matched = NULL;
  int ambiguous = 0;
  for (size_t i = 0u; i < EDR_DNS_RESOLUTION_SLOTS; ++i) {
    const DnsResolutionSlot *s = &s_dns_resolutions[i];
    if (!s->used || s->pid != pid || s->process_start_key != process_start_key ||
        s->creation_filetime_100ns != process_creation_filetime_100ns ||
        s->query_time_ns > connect_time_ns || s->expires_ns < connect_time_ns ||
        strcmp(s->tenant_id, tenant_id) != 0 ||
        strcmp(s->endpoint_id, endpoint_id) != 0 ||
        strcmp(s->ip, remote_ip) != 0) {
      continue;
    }
    if (!matched) {
      matched = s;
    } else if (strcmp(matched->domain, s->domain) != 0 ||
               strcmp(matched->query_event_id, s->query_event_id) != 0) {
      ambiguous = 1;
      break;
    }
  }
  int ok = 0;
  if (matched && !ambiguous) {
    if (domain_out && domain_cap) copy_s(domain_out, domain_cap, matched->domain);
    if (query_event_id_out && query_event_id_cap) {
      copy_s(query_event_id_out, query_event_id_cap, matched->query_event_id);
    }
    ok = 1;
  }
  evidence_cache_unlock();
  return ok;
}

int edr_local_evidence_cache_query_alert_window_json(const EdrAlertWindowQuery *q, char *out, size_t cap) {
  return query_alert_window_json(q, NULL, out, cap);
}

int edr_local_evidence_cache_record_coverage_gap(
    const char *source, const char *reason, const char *tenant_id,
    const char *endpoint_id, uint32_t pid, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, int64_t first_ns, int64_t last_ns,
    uint64_t count, int count_exact, const char *policy_version) {
#if defined(EDR_HAVE_SQLITE)
  evidence_cache_lock();
  int rc = coverage_gaps_record_locked(
      source, reason, tenant_id, endpoint_id, pid, process_start_key,
      process_creation_filetime_100ns, first_ns, last_ns, count, count_exact,
      policy_version);
  evidence_cache_unlock();
  return rc;
#else
  (void)source; (void)reason; (void)tenant_id; (void)endpoint_id;
  (void)pid; (void)process_start_key; (void)process_creation_filetime_100ns;
  (void)first_ns; (void)last_ns; (void)count; (void)count_exact;
  (void)policy_version;
  return 1;
#endif
}

#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
int edr_local_evidence_cache_query_registry_content_json(
    const EdrAlertWindowQuery *q, const char *key, char *out, size_t cap) {
  if (!q || !q->kind || strcmp(q->kind, EDR_REGISTRY_TRANSITION_KIND) ||
      q->pre_snapshot_sha256 || !edr_registry_content_key_valid(key)) return EDR_PARENT_CONTEXT_ERROR_INVALID;
  return query_alert_window_json(q, key, out, cap);
}
#endif

int edr_local_evidence_cache_query_parent_context_json(
    const EdrParentContextQuery *q, char *out, size_t cap) {
  if (!out || cap < 256u || cap > 16384u) return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  out[0] = 0;
  if (!q || !parent_context_scope_text(q->tenant_id, sizeof(((EdrBehaviorRecord *)0)->tenant_id)) ||
      !parent_context_scope_text(q->endpoint_id, sizeof(((EdrBehaviorRecord *)0)->endpoint_id)) ||
      !parent_context_scope_text(q->source_event_id, sizeof(((EdrBehaviorRecord *)0)->event_id)) ||
      !q->child_pid || !q->child_process_start_key || !q->child_creation_filetime_100ns ||
      q->from_ns <= 0 || q->until_ns < q->from_ns || q->until_ns - q->from_ns > 600000000000LL ||
      (q->fields & ~(EDR_PARENT_CONTEXT_FIELD_NAME | EDR_PARENT_CONTEXT_FIELD_PATH | EDR_PARENT_CONTEXT_FIELD_CMDLINE)))
    return EDR_PARENT_CONTEXT_ERROR_INVALID;
  int64_t now_ms = alert_window_now_ms();
  if (q->expires_unix_ms <= now_ms) return EDR_PARENT_CONTEXT_ERROR_EXPIRED;
  if (!evidence_cache_try_query_lock()) {
    atomic_fetch_add_explicit(&s_query_pin_exhausted, 1u, memory_order_relaxed);
    return EDR_PARENT_CONTEXT_ERROR_BUSY;
  }
  int result = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  cJSON *root = cJSON_CreateObject(), *child = NULL, *fact = NULL, *parent_out = NULL;
  EdrBehaviorRecord *identity = calloc(1u, sizeof(*identity));
  char *encoded = NULL, *command = NULL;
#if defined(EDR_HAVE_SQLITE)
  sqlite3_stmt *st = NULL;
  int transaction = 0;
  int64_t remaining = q->expires_unix_ms - now_ms;
  uint64_t mono = edr_monotonic_ns();
  EvidenceQueryDeadline deadline = {q->expires_unix_ms,
      mono + (uint64_t)(remaining < 2000 ? remaining : 2000) * 1000000ULL};
  if (!s_db || !root || !identity) goto done;
  sqlite3_progress_handler(s_db, 1000, authorized_query_interrupted, &deadline);
  if (exec_sql("BEGIN;") != 0) goto done;
  transaction = 1;
  copy_s(identity->tenant_id, sizeof(identity->tenant_id), q->tenant_id);
  copy_s(identity->endpoint_id, sizeof(identity->endpoint_id), q->endpoint_id);
  copy_s(identity->event_id, sizeof(identity->event_id), q->source_event_id);
  identity->pid = q->child_pid;
  identity->process_start_key = q->child_process_start_key;
  identity->process_creation_filetime_100ns = q->child_creation_filetime_100ns;
  char candidate[160], artifact[256], start[32], birth[32];
  candidate_id_for(identity, candidate, sizeof(candidate));
  sqlite_u64_decimal(q->child_process_start_key, start);
  sqlite_u64_decimal(q->child_creation_filetime_100ns, birth);
  int64_t event_time_ns = 0;
  uint32_t parent_pid = 0u, parent_state = EDR_PARENT_PID_UNKNOWN;
  const char *availability = "unavailable_or_expired";
  if (sqlite3_prepare_v2(s_db,
      "SELECT event_time_ns FROM p0_candidates WHERE candidate_id=?1 AND endpoint_id=?2 AND tenant_id=?3 "
      "AND pid=?4 AND process_start_key=?5 AND process_creation_filetime_100ns=?6 "
      "AND local_retention_state='retained' AND event_time_ns>=?7 AND event_time_ns<=?8;",
      -1, &st, NULL) != SQLITE_OK) goto done;
  bind_text(st, 1, candidate); bind_text(st, 2, q->endpoint_id); bind_text(st, 3, q->tenant_id);
  sqlite3_bind_int64(st, 4, q->child_pid); bind_text(st, 5, start); bind_text(st, 6, birth);
  sqlite3_bind_int64(st, 7, q->from_ns); sqlite3_bind_int64(st, 8, q->until_ns);
  int step = sqlite3_step(st);
  if (step != SQLITE_ROW && step != SQLITE_DONE) goto done;
  int candidate_found = step == SQLITE_ROW;
  if (candidate_found) event_time_ns = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st); st = NULL;
  if (candidate_found) {
    snprintf(artifact, sizeof(artifact), "%s:alert_parent_context", candidate);
    st = edr_context_store_prepare_lookup(&s_context_store);
    if (!st || edr_context_store_bind_lookup(&s_context_store, st, artifact) != 0) goto done;
    step = sqlite3_step(st);
    if (step != SQLITE_ROW && step != SQLITE_DONE) goto done;
    char fact_id[65] = "";
    if (step == SQLITE_ROW) {
      const char *owner = (const char *)sqlite3_column_text(st, 0);
      const char *id = (const char *)sqlite3_column_text(st, 1);
      if (!owner || strcmp(owner, candidate) || !id || sqlite3_column_bytes(st, 1) != 64 ||
          strlen(id) != 64u || !copy_s(fact_id, sizeof(fact_id), id) || sqlite3_step(st) != SQLITE_DONE) {
        result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done;
      }
    }
    sqlite3_finalize(st); st = NULL;
    if (fact_id[0]) {
      if (sqlite3_prepare_v2(s_db,
          "SELECT manifest_template_json FROM context_facts WHERE fact_id=? AND endpoint_id=? AND tenant_id=?;",
          -1, &st, NULL) != SQLITE_OK) goto done;
      bind_text(st, 1, fact_id); bind_text(st, 2, q->endpoint_id); bind_text(st, 3, q->tenant_id);
      if (sqlite3_step(st) != SQLITE_ROW) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
      const char *json = (const char *)sqlite3_column_text(st, 0);
      int bytes = sqlite3_column_bytes(st, 0);
      char expected[65];
      if (!json || bytes <= 0 || bytes > 65536 || memchr(json, 0, (size_t)bytes) ||
          !(fact = edr_egress_parse_purpose_object(json, (size_t)bytes)) ||
          context_fact_id_for(identity, json, expected) != 0 || strcmp(expected, fact_id)) {
        result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done;
      }
      sqlite3_finalize(st); st = NULL;
      uint64_t recorded_start = 0u, recorded_birth = 0u, recorded_time = 0u;
      uint32_t recorded_pid = 0u;
      const cJSON *captured_child = cJSON_GetObjectItemCaseSensitive(fact, "child");
      const char *schema = parent_context_text(fact, "schema");
      const char *source = parent_context_text(fact, "source_event_id");
      if (!schema || strcmp(schema, "edr.local-alert-parent-context.v1") || !source || strcmp(source, q->source_event_id) ||
          !parent_context_number(captured_child, "pid", &recorded_pid) || recorded_pid != q->child_pid ||
          !parent_context_u64(captured_child, "process_start_key", &recorded_start) || recorded_start != q->child_process_start_key ||
          !parent_context_u64(captured_child, "process_creation_filetime_100ns", &recorded_birth) || recorded_birth != q->child_creation_filetime_100ns ||
          !parent_context_u64(fact, "event_time_ns", &recorded_time) || recorded_time != (uint64_t)event_time_ns ||
          !parent_context_number(fact, "parent_pid", &parent_pid) ||
          !parent_context_number(fact, "parent_pid_state", &parent_state) || parent_state > EDR_PARENT_PID_CONFLICT) {
        result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done;
      }
      const cJSON *captured_parent = cJSON_GetObjectItemCaseSensitive(fact, "parent");
      const cJSON *generation_conflict = cJSON_GetObjectItemCaseSensitive(fact, "parent_generation_conflict");
      if (!cJSON_IsBool(generation_conflict)) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
      availability = parent_state == EDR_PARENT_PID_CONFLICT || cJSON_IsTrue(generation_conflict) ? "parent_conflict" : "parent_unresolved";
      if (cJSON_IsObject(captured_parent)) {
        uint32_t pid = 0u, state = 0u;
        uint64_t key = 0u, creation = 0u;
        const char *name = parent_context_text(captured_parent, "name");
        if (cJSON_IsTrue(generation_conflict) || parent_state != EDR_PARENT_PID_KNOWN || !parent_pid || parent_pid == q->child_pid ||
            !parent_context_number(captured_parent, "pid", &pid) || pid != parent_pid ||
            !parent_context_number(captured_parent, "parent_pid_state", &state) || state != EDR_PARENT_PID_KNOWN ||
            !parent_context_u64(captured_parent, "process_start_key", &key) || !key ||
            !parent_context_u64(captured_parent, "process_creation_filetime_100ns", &creation) || !creation ||
            creation > q->child_creation_filetime_100ns || !name) {
          result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done;
        }
        parent_out = cJSON_CreateObject();
        if (!parent_out || !manifest_add_u64(parent_out, "pid", pid) ||
            !manifest_add_u64(parent_out, "parent_pid_state", state) ||
            !manifest_add_u64_text(parent_out, "process_start_key", key) ||
            !manifest_add_u64_text(parent_out, "process_creation_filetime_100ns", creation) ||
            !manifest_add_text(parent_out, "name", name)) goto done;
        if (q->fields & EDR_PARENT_CONTEXT_FIELD_PATH) {
          const char *path = parent_context_text(captured_parent, "path");
          const char *quality = parent_context_text(captured_parent, "path_quality");
          if (!path || !parent_context_quality(quality)) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
          if (!manifest_add_text(parent_out, "path", path) || !manifest_add_text(parent_out, "path_quality", quality)) goto done;
        }
        if (q->fields & EDR_PARENT_CONTEXT_FIELD_CMDLINE) {
          const char *reference = parent_context_text(captured_parent, "command_fact_ref");
          const char *quality = parent_context_text(captured_parent, "cmdline_quality");
          if (!reference || !parent_context_quality(quality)) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
          if (reference[0]) {
            identity->pid = pid; identity->process_start_key = key; identity->process_creation_filetime_100ns = creation;
            char expected_ref[80];
            if (!command_fact_key(identity, expected_ref) || strcmp(expected_ref, reference) ||
                !(command = read_command_fact_locked(identity))) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
            if (strlen(command) >= cap) { result = EDR_PARENT_CONTEXT_ERROR_BUDGET; goto done; }
          }
          if (!manifest_add_text(parent_out, "cmdline", command ? command : "") ||
              !manifest_add_text(parent_out, "cmdline_quality", quality)) goto done;
        }
        availability = "available";
      } else if (!cJSON_IsNull(captured_parent)) { result = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
    } else event_time_ns = 0;
  }
  child = cJSON_AddObjectToObject(root, "child");
  if (!child || !manifest_add_text(root, "schema", "edr.parent-context.v1") ||
      !manifest_add_text(root, "source_event_id", q->source_event_id) ||
      !manifest_add_u64_text(root, "event_time_ns", (uint64_t)event_time_ns) ||
      !manifest_add_text(root, "availability_reason", availability) ||
      !cJSON_AddBoolToObject(root, "absence_is_evidence", 0) ||
      !manifest_add_u64(child, "pid", q->child_pid) ||
      !manifest_add_u64_text(child, "process_start_key", q->child_process_start_key) ||
      !manifest_add_u64_text(child, "process_creation_filetime_100ns", q->child_creation_filetime_100ns) ||
      !manifest_add_u64(root, "parent_pid", parent_pid) || !manifest_add_u64(root, "parent_pid_state", parent_state)) goto done;
  if (parent_out) {
    if (!cJSON_AddItemToObject(root, "parent", parent_out)) goto done;
    parent_out = NULL;
  } else if (!cJSON_AddNullToObject(root, "parent")) goto done;
  if (authorized_query_interrupted(&deadline)) {
    result = now_unix_ns() / 1000000LL >= q->expires_unix_ms ?
        EDR_PARENT_CONTEXT_ERROR_EXPIRED : EDR_PARENT_CONTEXT_ERROR_BUDGET;
    goto done;
  }
  encoded = cJSON_PrintUnformatted(root);
  if (!encoded) goto done;
  if (strlen(encoded) >= cap) { result = EDR_PARENT_CONTEXT_ERROR_BUDGET; goto done; }
  if (exec_sql("COMMIT;") != 0) goto done;
  transaction = 0;
  copy_s(out, cap, encoded); result = 0;
done:
  sqlite3_finalize(st);
  if (s_db) sqlite3_progress_handler(s_db, 0, NULL, NULL);
  if (transaction) sqlite_rollback_silent();
  if (result == EDR_PARENT_CONTEXT_ERROR_STORAGE && authorized_query_interrupted(&deadline))
    result = now_unix_ns() / 1000000LL >= q->expires_unix_ms ?
        EDR_PARENT_CONTEXT_ERROR_EXPIRED : EDR_PARENT_CONTEXT_ERROR_BUDGET;
#else
  (void)child;
#endif
  cJSON_Delete(root); cJSON_Delete(fact); cJSON_Delete(parent_out);
  cJSON_free(encoded); free(command); free(identity);
  evidence_cache_unlock();
  return result;
}

int edr_local_evidence_cache_query_json(const char *payload_json, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return -1;
  }
  RtqFilter f;
  if (parse_rtq_filter(payload_json, &f) != 0) { out[0]=0; return -1; }
  evidence_cache_lock();
#if defined(EDR_HAVE_SQLITE)
  if (s_context_rollback.db) {
    out[0] = '\0';
    evidence_cache_unlock();
    return -1;
  }
#endif
  size_t off = 0;
  int first = 1;
  uint32_t returned = 0;
  uint32_t scanned = 0;
  appendf(out, cap, &off, "{\"source\":\"mixed\",\"partial\":false,\"rows\":[");
  int partial = 0;
  int hash_query = f.file_sha256[0] != '\0';
  if (!hash_query) {
    uint32_t ring_pos = s_ring_pos;
    for (uint32_t i = 0; i < EDR_EVIDENCE_RING_SLOTS && returned < f.limit; i++) {
      const RingSlot *r = &s_ring[(ring_pos + EDR_EVIDENCE_RING_SLOTS - 1u - i) % EDR_EVIDENCE_RING_SLOTS];
      if (!r->used) {
        continue;
      }
      scanned++;
      if (!rtq_match_common(&f, r->type, r->pid, r->event_time_ns, r->endpoint_id,
                            r->process_name, "", "", r->file_path, r->net_dst, r->net_dport, "",
                            r->generation.process_start_key,
                            r->generation.creation_filetime_100ns)) {
        continue;
      }
      char start_key[32];
      char creation[32];
      (void)snprintf(start_key, sizeof(start_key), "%llu",
                     (unsigned long long)r->generation.process_start_key);
      (void)snprintf(creation, sizeof(creation), "%llu",
                     (unsigned long long)r->generation.creation_filetime_100ns);
      if (!append_event_json(out, cap, &off, &first, "ring", r->event_time_ns, r->type, r->pid,
                        r->ppid, r->endpoint_id, r->process_name, "", "", r->file_path,
                        "", r->net_dst, r->net_dport, "", "", "", start_key, creation,
                        r->process_generation_source, r->source_completeness,
                        r->source_truncated_fields)) {
        partial = 1;
        break;
      }
      returned++;
    }
  }
#if defined(EDR_HAVE_SQLITE)
  if (s_db && hash_query && returned < f.limit) {
    size_t rows_cap = cap > 4096u ? cap - 1024u : 4096u;
    char *rows = (char *)malloc(rows_cap);
    uint32_t cache_returned = 0;
    uint32_t cache_scanned = 0;
    int cache_truncated = 0;
    if (rows &&
        evidence_cache_query_file_hash_json_locked(f.file_sha256, f.file_path_contains,
                                                    f.file_ext, f.limit - returned,
                                                    rows, rows_cap,
                                                    &cache_returned, &cache_scanned,
                                                    &cache_truncated) == 0) {
      append_json_array_items(out, cap, &off, &first, rows);
      returned += cache_returned;
      scanned += cache_scanned;
      partial = cache_truncated;
    }
    free(rows);
  }
  if (s_db && !hash_query && !partial && returned < f.limit) {
    const char *sql =
        "SELECT event_time_ns,type,pid,ppid,endpoint_id,process_name,exe_path,cmdline,"
        "file_path,dns_query,net_dst,net_dport,reg_key_path,reg_value_name,reg_op,"
        "process_start_key,process_creation_filetime_100ns,process_generation_source,"
        "source_completeness,source_truncated_fields "
        "FROM p0_candidates WHERE event_time_ns>=? AND local_retention_state='retained' ORDER BY event_time_ns DESC LIMIT ?;";
    sqlite3_stmt *st = NULL;
    int step = sqlite3_prepare_v2(s_db, sql, -1, &st, NULL);
    if (step == SQLITE_OK) {
      int64_t cutoff = now_unix_ns() - (int64_t)f.time_window_s * 1000000000LL;
      sqlite3_bind_int64(st, 1, (sqlite3_int64)cutoff);
      const uint32_t candidate_scan_limit = f.limit * 20u + 100u;
      uint32_t candidates_scanned = 0;
      sqlite3_bind_int64(st, 2, (sqlite3_int64)candidate_scan_limit);
      step = SQLITE_DONE;
      while (returned < f.limit && candidates_scanned < candidate_scan_limit &&
             (step = sqlite3_step(st)) == SQLITE_ROW) {
        candidates_scanned++;
        int64_t ts = sqlite3_column_int64(st, 0);
        uint32_t ty = (uint32_t)sqlite3_column_int64(st, 1);
        uint32_t pid = (uint32_t)sqlite3_column_int64(st, 2);
        uint32_t ppid = (uint32_t)sqlite3_column_int64(st, 3);
        const char *ep = (const char *)sqlite3_column_text(st, 4);
        const char *pn = (const char *)sqlite3_column_text(st, 5);
        const char *xp = (const char *)sqlite3_column_text(st, 6);
        const char *cl = (const char *)sqlite3_column_text(st, 7);
        const char *fp = (const char *)sqlite3_column_text(st, 8);
        const char *dns = (const char *)sqlite3_column_text(st, 9);
        const char *rip = (const char *)sqlite3_column_text(st, 10);
        uint32_t dport = (uint32_t)sqlite3_column_int64(st, 11);
        const char *rk = (const char *)sqlite3_column_text(st, 12);
        const char *rv = (const char *)sqlite3_column_text(st, 13);
        const char *ro = (const char *)sqlite3_column_text(st, 14);
        const char *start_key = (const char *)sqlite3_column_text(st, 15);
        const char *creation = (const char *)sqlite3_column_text(st, 16);
        const char *generation_source = (const char *)sqlite3_column_text(st, 17);
        const char *source_completeness = (const char *)sqlite3_column_text(st, 18);
        const char *source_truncated_fields = (const char *)sqlite3_column_text(st, 19);
        uint64_t start_key_value = 0u;
        uint64_t creation_value = 0u;
        (void)sqlite_decimal_u64(start_key, &start_key_value);
        (void)sqlite_decimal_u64(creation, &creation_value);
        if (!rtq_match_common(&f, ty, pid, ts, ep, pn, cl, xp, fp, rip, dport, rk,
                              start_key_value, creation_value)) {
          continue;
        }
        if (!append_event_json(out, cap, &off, &first, "p0_candidates", ts, ty, pid, ppid, ep, pn,
                          xp, cl, fp, dns, rip, dport, rk, rv, ro, start_key, creation,
                          generation_source, source_completeness, source_truncated_fields)) {
          partial = 1;
          break;
        }
        returned++;
      }
      scanned += candidates_scanned;
      /* At the scan limit the available budget cannot establish coverage.
       * The count alone does not establish that more candidates exist. */
      partial = partial || candidates_scanned == candidate_scan_limit;
      sqlite3_finalize(st);
    }
    if (step != SQLITE_ROW && step != SQLITE_DONE) {
      out[0] = '\0';
      evidence_cache_unlock();
      return -1;
    }
  }
#endif
  if (partial || (!hash_query && returned == f.limit)) {
    char *partial_flag = strstr(out, "\"partial\":false");
    if (partial_flag) {
      memcpy(partial_flag + 10, "true ", 5u);
    }
  }
  int footer = snprintf(out + off, cap - off, "],\"rows_scanned\":%u,\"rows_returned\":%u}", scanned, returned);
  evidence_cache_unlock();
  if (footer < 0 || (size_t)footer >= cap - off) {
    out[0] = '\0';
    return -1;
  }
  return 0;
}

static int append_proc_json(char *out, size_t cap, size_t *off, int *first,
                             const char *source, const ProcSlot *p) {
  char ep[120], tn[160], nm[320], path[1200], pn[320], pp[640], command_fields[192];
  char *complete = NULL;
  char reference[80] = "", sha[65] = "";
#if defined(EDR_HAVE_SQLITE)
  if (p && (!p->cmdline[0] || p->cmdline_truncated_fields[0])) {
    EdrBehaviorRecord *identity = (EdrBehaviorRecord *)calloc(1u, sizeof(*identity));
    if (identity) {
      copy_s(identity->tenant_id, sizeof(identity->tenant_id), p->tenant_id);
      copy_s(identity->endpoint_id, sizeof(identity->endpoint_id), p->endpoint_id);
      identity->pid = p->pid;
      identity->process_start_key = p->generation.process_start_key;
      identity->process_creation_filetime_100ns = p->generation.creation_filetime_100ns;
      complete = read_command_fact_locked(identity);
      if (complete && (!p->cmdline[0] || strncmp(complete, p->cmdline, strlen(p->cmdline)) == 0)) {
        (void)command_fact_key(identity, reference);
        (void)edr_sha256_hex((const uint8_t *)complete, strlen(complete), sha);
      } else { free(complete); complete = NULL; }
      free(identity);
    }
  }
#endif
  /* RTQ has its own caller-supplied envelope. It may show the preview with
   * an exact fact reference, but must not pretend it is the complete string. */
  size_t full_bytes = complete ? strlen(complete) : 0u;
  int full_fits = complete && cap > *off && full_bytes * 6u + 8192u < cap - *off;
  cJSON *command = cJSON_CreateString(full_fits ? complete : p ? p->cmdline : "");
  char *cmd = command ? cJSON_PrintUnformatted(command) : NULL;
  cJSON_Delete(command);
  free(complete);
  if (!cmd) return 0;
  const char *quality = full_fits ? "complete" : full_bytes ? "preview_full_fact_retained" : !p || !p->cmdline[0] ? "missing" :
      !command_quality_known(p) ?
      "unknown" : p->cmdline_truncated_fields[0] ? "truncated" : "complete";
  char username[640], domain[640], user_sid[640], logon_id[160];
  char identity_source[96], identity_quality[96], exe_hash[160];
  char generation_start[32], generation_creation[32], generation_source[160];
  char parent_generation_start[32], parent_generation_creation[32], parent_generation_source[160];
  json_escape(ep, sizeof(ep), p ? p->endpoint_id : "");
  json_escape(tn, sizeof(tn), p ? p->tenant_id : "");
  json_escape(nm, sizeof(nm), p ? p->name : "");
  json_escape(path, sizeof(path), p ? p->path : "");
  json_escape(command_fields, sizeof(command_fields), full_fits ? "" : command_quality_known(p) ? p->cmdline_truncated_fields : "");
  json_escape(pn, sizeof(pn), p ? p->parent_name : "");
  json_escape(pp, sizeof(pp), p ? p->parent_path : "");
  json_escape(username, sizeof(username), p ? p->username : "");
  json_escape(domain, sizeof(domain), p ? p->domain : "");
  json_escape(user_sid, sizeof(user_sid), p ? p->user_sid : "");
  json_escape(logon_id, sizeof(logon_id), p ? p->logon_id : "");
  json_escape(identity_source, sizeof(identity_source),
              p ? p->identity_source : "");
  json_escape(identity_quality, sizeof(identity_quality),
              p ? p->identity_quality : "");
  json_escape(exe_hash, sizeof(exe_hash), p ? p->exe_hash : "");
  (void)snprintf(generation_start, sizeof(generation_start), "%llu",
                 (unsigned long long)(p ? p->generation.process_start_key : 0u));
  (void)snprintf(generation_creation, sizeof(generation_creation), "%llu",
                 (unsigned long long)(p ? p->generation.creation_filetime_100ns : 0u));
  (void)snprintf(parent_generation_start, sizeof(parent_generation_start), "%llu",
                 (unsigned long long)(p ? p->parent_generation.process_start_key : 0u));
  (void)snprintf(parent_generation_creation, sizeof(parent_generation_creation), "%llu",
                 (unsigned long long)(p ? p->parent_generation.creation_filetime_100ns : 0u));
  json_escape(generation_source, sizeof(generation_source),
              p ? p->process_generation_source : "");
  json_escape(parent_generation_source, sizeof(parent_generation_source),
              p ? p->parent_process_generation_source : "");
  appendf(out, cap, off, "%s{\"source\":\"%s\",\"endpoint_id\":%s,\"tenant_id\":%s,"
                          "\"pid\":%u,\"ppid\":%u,\"parent_pid_state\":%u,\"name\":%s,\"path\":%s,\"cmdline\":%s,"
                          "\"cmdline_quality\":\"%s\",\"cmdline_truncated_fields\":%s,"
                          "\"cmdline_fact_ref\":\"%s\",\"cmdline_fact_sha256\":\"%s\",\"cmdline_fact_bytes\":%zu,"
                          "\"parent_name\":%s,\"parent_path\":%s,\"process_start_key\":\"%s\","
                          "\"process_creation_filetime_100ns\":\"%s\",\"process_generation_source\":%s,"
                          "\"parent_process_start_key\":\"%s\",\"parent_process_creation_filetime_100ns\":\"%s\","
                          "\"parent_process_generation_source\":%s,\"username\":%s,\"domain\":%s,"
                          "\"user_sid\":%s,\"logon_id\":%s,\"identity_source\":%s,"
                          "\"identity_quality\":%s,\"exe_hash\":%s,\"last_seen_ns\":%lld}",
          *first ? "" : ",", source ? source : "", ep, tn, p ? p->pid : 0u,
          p ? p->ppid : 0u, p ? p->parent_pid_state : 0u, nm, path, cmd, quality, command_fields, reference, sha, full_bytes, pn, pp, generation_start, generation_creation,
          generation_source, parent_generation_start, parent_generation_creation,
          parent_generation_source, username, domain, user_sid, logon_id,
          identity_source, identity_quality, exe_hash,
          p ? (long long)p->last_seen_ns : 0LL);
  *first = 0;
  cJSON_free(cmd);
  return *off < cap - 1u;
}

int edr_local_evidence_cache_process_tree_generation_json(
    uint32_t pid, const char *endpoint_id, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, char *out, size_t cap) {
  if (!out || cap == 0u || pid == 0u) {
    return -1;
  }
  if ((process_start_key == 0u) != (process_creation_filetime_100ns == 0u)) {
    return -1;
  }
  const int generation_lookup = process_start_key != 0u;
  evidence_cache_lock();
  ProcSlot *memory_root = find_proc(pid, endpoint_id);
  const ProcSlot *root = memory_root;
  const char *root_source = "memory";
  if (generation_lookup &&
      (!root || !generation_bound(&root->generation) ||
       root->generation.process_start_key != process_start_key ||
       root->generation.creation_filetime_100ns != process_creation_filetime_100ns)) {
    root = NULL;
  }
#if defined(EDR_HAVE_SQLITE)
  ProcSlot durable_root;
  if (s_db && (!root || !generation_bound(&root->generation)) && endpoint_id && endpoint_id[0]) {
    const char *root_sql = generation_lookup
        ? "SELECT endpoint_id,tenant_id,pid,ppid,name,path,cmdline,parent_name,parent_path,last_seen_ns,"
          "process_start_key,process_creation_filetime_100ns,process_generation_source,"
          "parent_process_start_key,parent_process_creation_filetime_100ns,parent_process_generation_source,"
          "username,domain,user_sid,logon_id,identity_source,identity_quality,exe_hash,cmdline_truncated_fields,parent_pid_state "
          "FROM process_cache WHERE endpoint_id=? AND pid=? AND process_start_key=? "
          "AND process_creation_filetime_100ns=? LIMIT 1;"
        : "SELECT endpoint_id,tenant_id,pid,ppid,name,path,cmdline,parent_name,parent_path,last_seen_ns,"
          "process_start_key,process_creation_filetime_100ns,process_generation_source,"
          "parent_process_start_key,parent_process_creation_filetime_100ns,parent_process_generation_source,"
          "username,domain,user_sid,logon_id,identity_source,identity_quality,exe_hash,cmdline_truncated_fields,parent_pid_state "
          "FROM process_cache WHERE endpoint_id=? AND pid=? LIMIT 1;";
    sqlite3_stmt *root_st = NULL;
    if (sqlite3_prepare_v2(s_db, root_sql, -1, &root_st, NULL) == SQLITE_OK) {
      sqlite3_bind_text(root_st, 1, endpoint_id, -1, SQLITE_TRANSIENT);
      sqlite3_bind_int64(root_st, 2, (sqlite3_int64)pid);
      if (generation_lookup) {
        char start_text[32];
        char creation_text[32];
        sqlite_u64_decimal(process_start_key, start_text);
        sqlite_u64_decimal(process_creation_filetime_100ns, creation_text);
        sqlite3_bind_text(root_st, 3, start_text, -1, SQLITE_TRANSIENT);
        sqlite3_bind_text(root_st, 4, creation_text, -1, SQLITE_TRANSIENT);
      }
      if (sqlite3_step(root_st) == SQLITE_ROW && sqlite_read_process_cache_row(root_st, &durable_root)) {
        root = &durable_root;
        root_source = "sqlite";
      }
      sqlite3_finalize(root_st);
    }
  }
#endif
  /* A legacy PID-only row is not a process-tree identity.  Withhold it from
   * this RTQ view rather than presenting it as a restart-safe root. */
  if (root && !generation_bound(&root->generation)) {
    root = NULL;
  }
  size_t off = 0;
  int first = 1;
  uint32_t children = 0;
  int serialized = 1;
  appendf(out, cap, &off, "{\"pid\":%u,\"root\":", pid);
  if (root) {
    int only = 1;
    serialized = append_proc_json(out, cap, &off, &only, root_source, root);
  } else {
    appendf(out, cap, &off, "null");
  }
  appendf(out, cap, &off, ",\"children\":[");
  for (size_t i = 0; serialized && i < EDR_EVIDENCE_PROC_SLOTS && children < 64u; i++) {
    ProcSlot *p = &s_proc[i];
    if (!root || !generation_bound(&root->generation) || p->pid == 0u || p->ppid != pid || p->parent_pid_state != EDR_PARENT_PID_KNOWN ||
        !cached_parent_source_proven(p->parent_process_generation_source) ||
        !generation_equal(&p->parent_generation, &root->generation)) {
      continue;
    }
    if (endpoint_id && endpoint_id[0] && p->endpoint_id[0] && strcmp(endpoint_id, p->endpoint_id) != 0) {
      continue;
    }
    serialized = append_proc_json(out, cap, &off, &first, "memory", p);
    children++;
  }
#if defined(EDR_HAVE_SQLITE)
  if (serialized && s_db && root && generation_bound(&root->generation) && root->endpoint_id[0] && children < 64u) {
    const char *sql =
        "SELECT endpoint_id,tenant_id,pid,ppid,name,path,cmdline,parent_name,parent_path,last_seen_ns,"
        "process_start_key,process_creation_filetime_100ns,process_generation_source,"
        "parent_process_start_key,parent_process_creation_filetime_100ns,parent_process_generation_source,"
        "username,domain,user_sid,logon_id,identity_source,identity_quality,exe_hash,cmdline_truncated_fields,parent_pid_state "
        "FROM process_cache WHERE parent_pid_state IN (0,1) AND endpoint_id=? AND ppid=? AND parent_process_start_key=? "
        "AND parent_process_creation_filetime_100ns=? ORDER BY last_seen_ns DESC LIMIT 64;";
    sqlite3_stmt *st = NULL;
    if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK) {
      char parent_start[32];
      char parent_creation[32];
      sqlite_u64_decimal(root->generation.process_start_key, parent_start);
      sqlite_u64_decimal(root->generation.creation_filetime_100ns, parent_creation);
      sqlite3_bind_text(st, 1, root->endpoint_id, -1, SQLITE_TRANSIENT);
      sqlite3_bind_int64(st, 2, (sqlite3_int64)pid);
      sqlite3_bind_text(st, 3, parent_start, -1, SQLITE_TRANSIENT);
      sqlite3_bind_text(st, 4, parent_creation, -1, SQLITE_TRANSIENT);
      while (serialized && sqlite3_step(st) == SQLITE_ROW && children < 64u) {
        ProcSlot tmp;
        if (!sqlite_read_process_cache_row(st, &tmp) ||
            !cached_parent_source_proven(tmp.parent_process_generation_source) ||
            !generation_equal(&tmp.parent_generation, &root->generation)) {
          continue;
        }
        serialized = append_proc_json(out, cap, &off, &first, "sqlite", &tmp);
        children++;
      }
      sqlite3_finalize(st);
    }
  }
#endif
  appendf(out, cap, &off, "],\"child_count\":%u}", children);
  out[cap - 1u] = '\0';
  int found = root || children;
  if (!serialized || off >= cap - 1u) {
    out[0] = '\0';
    set_error("process tree JSON allocation or output budget exhausted");
    evidence_cache_unlock();
    return -3;
  }
  evidence_cache_unlock();
  return found ? 0 : -2;
}

int edr_local_evidence_cache_process_tree_json(uint32_t pid, const char *endpoint_id,
                                               char *out, size_t cap) {
  return edr_local_evidence_cache_process_tree_generation_json(
      pid, endpoint_id, 0u, 0u, out, cap);
}

static void metric_reason_json(char *out, size_t cap, const char *const *names,
                                const uint64_t *counts, size_t count) {
  size_t off = 0u;
  appendf(out, cap, &off, "{");
  for (size_t i = 0u; i < count; ++i)
    appendf(out, cap, &off, "%s\"%s\":%llu", i ? "," : "", names[i],
            (unsigned long long)counts[i]);
  appendf(out, cap, &off, "}");
}

int edr_local_evidence_cache_accounting_json(const EdrEvidenceCacheStatus *st, char *out, size_t cap) {
  if (!st || !out || !cap) return -1;
  char ordinary_reasons[512], candidate_failures[1024], context_failures[1024];
  char candidate_capacity[512], context_capacity[512];
  metric_reason_json(candidate_capacity, sizeof(candidate_capacity), capacity_cause_names,
                    st->candidate_capacity_causes, EDR_EVIDENCE_CAPACITY_CAUSE_COUNT);
  metric_reason_json(context_capacity, sizeof(context_capacity), capacity_cause_names,
                    st->context_capacity_causes, EDR_EVIDENCE_CAPACITY_CAUSE_COUNT);
  metric_reason_json(ordinary_reasons, sizeof(ordinary_reasons), metric_names + METRIC_ORDINARY_BASE,
                    st->ordinary_reasons, EDR_EVIDENCE_ORDINARY_REASON_COUNT);
  metric_reason_json(candidate_failures, sizeof(candidate_failures), metric_names + METRIC_CANDIDATE_BASE,
                    st->candidate_failure_reasons, EDR_EVIDENCE_FAILURE_REASON_COUNT);
  metric_reason_json(context_failures, sizeof(context_failures), metric_names + METRIC_CONTEXT_BASE,
                    st->context_failure_reasons, EDR_EVIDENCE_FAILURE_REASON_COUNT);
  int written = snprintf(out, cap,
      "{\"scope\":\"current_process\",\"accounting_generation\":%llu,\"ordinary_unit\":\"record_behavior_call\",\"ordinary_reasons\":%s,"
      "\"failure_unit\":\"persistence_operation\",\"candidate_failures\":%s,\"context_failures\":%s,"
      "\"capacity_failures\":{\"candidate\":%s,\"context\":%s,\"last_cause\":%u,\"last_sqlite_rc\":%u,\"last_owner\":%u,"
      "\"first_db_wal_refusal\":{\"owner\":%u,\"observed_unix_ms\":%lld,\"db_bytes\":%llu,\"wal_bytes\":%llu,"
      "\"page_accounting_available\":%s,\"allocated_nonfreelist_bytes\":%llu,\"freelist_bytes\":%llu}},"
      "\"pmfe_followup\":{\"scheduled\":%u,\"running\":%u,\"result_bound\":%u,\"result_acked_await_queue\":%u,"
      "\"active\":%u,\"expired\":%u,\"capacity\":64,\"failures\":%llu,\"cause_code\":%u},"
      "\"budget_protection\":{\"physical_refusals\":%llu,\"physical_guard_failures\":%llu,\"query_pin_exhausted\":%llu,\"cause_code\":%u},"
      "\"local_retention\":{\"policy_version\":1,\"groups_retired\":%llu,\"held_decisions\":%llu,"
      "\"failures\":%llu,\"legacy_candidates_at_open\":%llu,\"recent_hours\":%u,\"selected_hours\":%u,"
      "\"active_ms\":%llu,\"clock_valid\":%u,\"clock_failures\":%llu,\"clock_cause_code\":%u,"
      "\"parent_protections\":%llu,\"floor_held\":%llu}}",
      (unsigned long long)st->accounting_generation, ordinary_reasons, candidate_failures, context_failures,
      candidate_capacity, context_capacity, st->capacity_last_cause,
      st->capacity_last_sqlite_rc, st->capacity_last_owner,
      st->first_db_wal_refusal.owner, (long long)st->first_db_wal_refusal.observed_unix_ms,
      (unsigned long long)st->first_db_wal_refusal.db_bytes,
      (unsigned long long)st->first_db_wal_refusal.wal_bytes,
      st->first_db_wal_refusal.page_accounting_available ? "true" : "false",
      (unsigned long long)st->first_db_wal_refusal.allocated_nonfreelist_bytes,
      (unsigned long long)st->first_db_wal_refusal.freelist_bytes,
      st->pmfe_scheduled,st->pmfe_running,st->pmfe_result_bound,st->pmfe_result_acked,
      st->pmfe_active,st->pmfe_expired,(unsigned long long)st->pmfe_failures,st->pmfe_cause_code,
      (unsigned long long)st->physical_refusals,(unsigned long long)st->physical_guard_failures,
      (unsigned long long)st->query_pin_exhausted,st->physical_cause_code,
      (unsigned long long)st->retention_groups_retired,(unsigned long long)st->retention_groups_held,
      (unsigned long long)st->retention_failures,(unsigned long long)st->retention_legacy_candidates,st->retention_hours,st->selected_retention_hours,
      (unsigned long long)st->retention_active_ms,st->retention_clock_valid,
      (unsigned long long)st->retention_clock_failures,st->retention_clock_cause_code,
      (unsigned long long)st->retention_parent_protections,(unsigned long long)st->retention_floor_held);
  if (written < 0 || (size_t)written >= cap) { out[0] = '\0'; return -1; }
  return 0;
}

void edr_local_evidence_cache_configure_adaptive_retention(int enabled, uint32_t min_hours,
                                                           uint32_t max_hours,
                                                           uint32_t target_utilization_bps) {
  evidence_cache_lock();
  EdrAdaptiveRetentionConfig next = {0};
  next.enabled = enabled ? 1u : 0u;
  next.min_hours = min_hours;
  next.max_hours = max_hours;
  next.target_utilization_bps = target_utilization_bps;
  if (memcmp(&s_ar_cfg, &next, sizeof(next)) != 0) {
    s_ar_cfg = next;
    edr_ar_reset(&s_adaptive_retention, &s_ar_cfg,
                 s_status.retention_hours ? s_status.retention_hours : 24u,
                 s_status.selected_retention_hours ? s_status.selected_retention_hours
                     : (s_status.retention_hours ? s_status.retention_hours : 24u));
  }
  evidence_cache_unlock();
}

void edr_local_evidence_cache_apply_policy(const EdrEvidenceCachePolicy *policy) {
  static const EdrEvidenceCachePolicy defaults = EDR_EVIDENCE_CACHE_POLICY_DEFAULT;
  if (!policy || !policy->configured) policy = &defaults;
  evidence_cache_lock();
  if (s_optional_pre) s_optional_pre->last_runtime_valid = 0;
  if (s_optional_pre && ((s_cache_policy.include_runtime_writes && !policy->include_runtime_writes) ||
                         (!s_cache_policy.ordinary_dedup && policy->ordinary_dedup))) {
    int retained = 0;
    memset(&s_optional_pre->last_eviction, 0, sizeof(s_optional_pre->last_eviction));
    for (uint32_t i = 0; i < EDR_PRE_CONTEXT_LIMIT; ++i) {
      RingSlot *row = &s_optional_pre->records[i];
      if (!row->used) continue;
      if (row->runtime_write ? policy->include_runtime_writes : !policy->ordinary_dedup) {
        retained = 1;
      } else {
        memset(row, 0, sizeof(*row));
        memset(&s_optional_pre->details[i], 0, sizeof(s_optional_pre->details[i]));
      }
    }
    if (!retained) optional_pre_clear();
  }
#if defined(EDR_HAVE_SQLITE)
  if (s_cache_policy.file_write_coalesce_ms != policy->file_write_coalesce_ms ||
      s_cache_policy.include_runtime_writes != policy->include_runtime_writes ||
      s_cache_policy.include_system_dll != policy->include_system_dll) {
    /* Keep the identity of an exact immediate replay only. */
    s_ordinary_history.previous.first_ns = 0;
  }
#endif
  s_cache_policy = *policy;
  evidence_cache_unlock();
}

void edr_local_evidence_cache_apply_storage_options(const EdrOfflineStorageOptions *opts) {
  static const EdrOfflineStorageOptions defaults = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
  evidence_cache_lock();
  s_storage_opts = opts ? *opts : defaults;
  s_storage_opts.ordinary_history_engine[sizeof(s_storage_opts.ordinary_history_engine) - 1u] = '\0';
  evidence_cache_unlock();
}

EdrEvidenceCachePolicyReceipt edr_local_evidence_cache_policy_receipt(void) {
  EdrEvidenceCachePolicyReceipt receipt;
  evidence_cache_lock();
  receipt.policy = s_cache_policy;
  receipt.ordinary_history = "unavailable";
#if defined(EDR_HAVE_SQLITE)
  if (!ordinary_history_enabled()) receipt.ordinary_history = "disabled";
  else if (s_status.ordinary_history_open) receipt.ordinary_history = "open";
  else if (s_status.ordinary_history_idle) receipt.ordinary_history = "idle";
#endif
  evidence_cache_unlock();
  return receipt;
}

void edr_local_evidence_cache_status_json(char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  char path[640];
  char err[220];
  char eng[80];
  char context_ref_sources[8192];
  char accounting[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES];
  uint64_t anchor_epoch = 0u, anchor_seq = 0u, crypto_failures = 0u, crypto_truncations = 0u;
  int anchor_pending = 0, anchor_available = 0;
  char anchor_hash[65] = {0};
  memset(anchor_hash, '0', 64u);
#if defined(EDR_HAVE_SQLITE)
  evidence_cache_lock();
  int history_rc = ordinary_history_commit_tx_locked();
  if (s_db && !history_rc) (void)evidence_anchor_flush_locked(s_db);
  anchor_available = s_db && evidence_anchor_ensure_loaded_locked(s_db) == 0;
  anchor_pending = s_unpublished_anchor.loaded;
  anchor_epoch = s_evidence_anchor.agent_epoch;
  anchor_seq = s_evidence_anchor.committed_seq;
  if (s_evidence_anchor.chain_sha256[0]) {
    memcpy(anchor_hash, s_evidence_anchor.chain_sha256, sizeof(anchor_hash));
  }
  crypto_failures = s_field_crypto.integrity_failures;
  crypto_truncations = s_field_crypto.encrypt_truncations;
  evidence_cache_unlock();
#endif
  if (edr_local_evidence_cache_accounting_json(&st, accounting, sizeof(accounting)) != 0)
    snprintf(accounting, sizeof(accounting), "{\"status\":\"unavailable\"}");
  json_escape(path, sizeof(path), st.path);
  json_escape(err, sizeof(err), st.last_error);
  json_escape(eng, sizeof(eng), st.last_engine);
  if (edr_local_evidence_cache_context_ref_write_sources_json_from_status(
          &st, context_ref_sources, sizeof(context_ref_sources)) < 0) {
    snprintf(context_ref_sources, sizeof(context_ref_sources), "{}");
  }
  int written = snprintf(out, cap,
           "\"evidence_cache\":{\"db_open\":%s,\"storage_format\":%u,\"compact_startup_deferred\":%u,\"path\":%s,\"max_db_mb\":%u,\"max_db_mb_source\":\"%s\","
           "\"retention_hours\":%u,\"db_bytes\":%llu,\"wal_bytes\":%llu,"
           "\"records_written\":%llu,\"records_dropped\":%llu,"
           "\"records_skipped\":%llu,\"hot_ring_ingested\":%llu,"
           "\"candidate_deduped\":%llu,\"candidate_dedup_reject_reasons\":{\"scope\":\"comparable_slot_checks\",\"overlapping\":true,\"generation_conflict\":%llu,\"source_shape\":%llu,\"semantic_mismatch\":%llu,\"skew\":%llu},\"candidate_admission\":{\"reuse_scope\":\"local_in_process_evidence\",\"requests\":%llu,\"reused\":%llu,\"attempts\":%llu,\"admitted\":%llu,\"rejected\":%llu,\"transaction_failures\":%llu},\"bounded_string_truncations\":%llu,\"manifest_rejections\":%llu,\"write_budget_dropped\":%llu,\"write_budget\":{\"scope\":\"context_only\",\"used\":%u,\"limit\":%u,\"base_limit\":%u,\"dropped\":%llu,\"candidate\":{\"mode\":\"exempt\",\"dropped\":%llu},\"critical_context\":{\"mode\":\"capacity_bound\",\"used\":%u,\"limit\":%u,\"dropped\":%llu},\"ordinary_context\":{\"used\":%u,\"limit\":%u,\"dropped\":%llu},\"context_dropped\":%llu},"
           "\"process_cache\":{\"hits\":%llu,\"misses\":%llu,\"evictions\":%llu,\"used\":%u,\"capacity\":%u},"
           "\"identity\":{\"observations_total\":%llu,\"none\":%llu,\"hits\":%llu,\"misses\":%llu,\"enrich_attempts\":%llu,\"upgrades\":%llu,\"stale_rejects\":%llu,\"generation_unknown_rejects\":%llu,\"generation_mismatch_rejects\":%llu,\"generation_unknown_update_rejects\":%llu,\"generation_mismatch_update_rejects\":%llu,\"generation_resets\":%llu,\"late_generation_rejects\":%llu,\"target_4688\":%llu,\"creator_fallback\":%llu,\"token_sid\":%llu},"
           "\"db_budget_dropped\":%llu,\"p0_script_budget_dropped\":%llu,\"process_flood_dropped\":%llu,\"pressure_dropped\":%llu,"
           "\"pressure_active\":%s,\"capacity_pressure\":%s,\"lock_observability\":{\"histogram\":\"log2_ns_64\",\"samples\":%llu,\"wait_total_ns\":%llu,\"wait_max_ns\":%llu,\"wait_p95_ns\":%llu,\"wait_p99_ns\":%llu,\"hold_total_ns\":%llu,\"hold_max_ns\":%llu,\"hold_p95_ns\":%llu,\"hold_p99_ns\":%llu},\"ordinary_coalesced\":%llu,"
           "\"aggregate_slots_used\":%u,\"static_bytes\":%llu,"
           "\"capacity\":{\"process_slots\":%u,\"ring_events\":%u,"
           "\"hot_ring_events\":%u,\"context_windows\":%u,\"metrics\":%u,"
           "\"candidate_dedup\":%u,\"aggregate_slots\":%u},"
           "\"utilization_bps\":{\"db\":%u,\"process_slots\":%u,\"ring\":%u,\"hot_ring\":%u,\"metrics\":%u,\"aggregate\":%u,\"context_windows\":%u,\"candidate_dedup\":%u},"
           "\"evictions\":{\"ring\":%llu,\"hot_ring\":%llu,\"context_windows\":%llu,\"context_window_nominal_ended_replacements\":%llu,\"context_window_protected_replacements\":%llu,\"metrics\":%llu,\"metric_write_failures\":%llu,\"metric_unrecorded\":%llu,\"candidate_dedup\":%llu,\"aggregate\":%llu,\"db_retention_rows\":%llu,\"db_capacity_rows\":%llu},"
           "\"oldest\":{\"process_last_seen_ns\":%lld,\"ring_event_time_ns\":%lld,\"hot_ring_event_time_ns\":%lld,\"candidate_dedup_ns\":%lld,\"p0_candidate_event_time_ns\":%lld},"
           "\"accounting_generation\":%llu,\"maintenance\":{\"state\":%u,\"pending\":%s},"
           "\"maintenance_runs\":%llu,\"process_slots_used\":%u,\"ring_events\":%u,"
           "\"last_engine\":%s,\"last_event_time_ns\":%lld,\"last_error\":%s,"
           "\"partitions\":{\"hot_ring\":{\"events\":%u},"
           "\"p0_candidates\":{\"written\":%llu,\"rows\":%llu},"
           "\"artifacts\":{\"written\":%llu,\"context_facts_written\":%llu,"
           "\"context_refs_written\":%llu,\"context_ref_write_sources\":%s},"
           "\"command_results\":{\"written\":%llu,\"capacity_rejected\":%llu,\"failed\":%llu},\"metrics\":{\"minutes\":%u}},"
           "\"coalesced\":{\"file\":%llu,\"registry\":%llu,\"network\":%llu},"
           "\"drop_counters\":{\"file\":%llu,\"registry\":%llu,\"network\":%llu,\"other\":%llu},"
           "\"accounting\":%s,"
           "\"evidence_anchor\":{\"agent_epoch\":%llu,\"committed_seq\":%llu,\"chain_sha256\":\"%s\",\"field_encrypt_integrity_failures\":%llu,\"field_encrypt_truncations\":%llu,\"persistence_pending\":%s,\"storage_available\":%s},"
           "\"shm_bytes\":%llu,\"physical_bytes\":%llu}",
           st.db_open ? "true" : "false", st.storage_format, st.compact_startup_deferred, path, st.max_db_mb,
           st.max_db_mb_defaulted ? "default" : "configured", st.retention_hours,
           (unsigned long long)st.db_bytes, (unsigned long long)st.wal_bytes,
           (unsigned long long)st.records_written, (unsigned long long)st.records_dropped,
           (unsigned long long)st.records_skipped, (unsigned long long)st.hot_ring_ingested,
           (unsigned long long)st.candidate_deduped,
           (unsigned long long)st.candidate_dedup_generation_conflict_rejects,
           (unsigned long long)st.candidate_dedup_source_shape_rejects,
           (unsigned long long)st.candidate_dedup_semantic_mismatch_rejects,
           (unsigned long long)st.candidate_dedup_skew_rejects,
           (unsigned long long)st.candidate_requests,
           (unsigned long long)st.candidate_reused,
           (unsigned long long)st.candidate_admission_attempts,
           (unsigned long long)st.candidate_admitted,
           (unsigned long long)st.candidate_rejected,
           (unsigned long long)st.candidate_transaction_failures,
           (unsigned long long)st.bounded_string_truncations,
           (unsigned long long)st.manifest_rejections,
           (unsigned long long)st.write_budget_dropped,
           st.write_budget_used, st.write_budget_limit, st.write_budget_base_limit,
           (unsigned long long)st.write_budget_dropped,
           (unsigned long long)st.write_budget_candidate_dropped,
           st.write_budget_critical_context_used,
           st.write_budget_critical_context_limit,
           (unsigned long long)st.write_budget_critical_context_dropped,
           st.write_budget_ordinary_context_used,
           st.write_budget_ordinary_context_limit,
           (unsigned long long)st.write_budget_ordinary_context_dropped,
           (unsigned long long)st.write_budget_context_dropped,
           (unsigned long long)st.process_cache_hits, (unsigned long long)st.process_cache_misses,
           (unsigned long long)st.process_cache_evictions, st.process_slots_used, st.process_slots_capacity,
           (unsigned long long)st.identity_observations_total, (unsigned long long)st.identity_none,
           (unsigned long long)st.identity_cache_hits, (unsigned long long)st.identity_cache_misses,
           (unsigned long long)st.identity_enrich_attempts, (unsigned long long)st.identity_upgrades,
           (unsigned long long)st.identity_stale_rejects, (unsigned long long)st.identity_generation_unknown_rejects,
           (unsigned long long)st.identity_generation_mismatch_rejects, (unsigned long long)st.generation_unknown_update_rejects,
           (unsigned long long)st.generation_mismatch_update_rejects, (unsigned long long)st.generation_resets,
           (unsigned long long)st.late_generation_rejects, (unsigned long long)st.identity_target_4688,
           (unsigned long long)st.identity_creator_fallback, (unsigned long long)st.identity_token_sid,
           (unsigned long long)st.db_budget_dropped,
           (unsigned long long)st.p0_script_budget_dropped,
           (unsigned long long)st.process_flood_dropped,
           (unsigned long long)st.pressure_dropped,
           st.pressure_active ? "true" : "false",
           st.capacity_pressure ? "true" : "false",
           (unsigned long long)st.mutex_lock_samples,
           (unsigned long long)st.mutex_wait_total_ns,
           (unsigned long long)st.mutex_wait_max_ns,
           (unsigned long long)st.mutex_wait_p95_ns,
           (unsigned long long)st.mutex_wait_p99_ns,
           (unsigned long long)st.mutex_hold_total_ns,
           (unsigned long long)st.mutex_hold_max_ns,
           (unsigned long long)st.mutex_hold_p95_ns,
           (unsigned long long)st.mutex_hold_p99_ns,
           (unsigned long long)st.ordinary_coalesced, st.aggregate_slots_used,
           (unsigned long long)st.static_bytes,
           st.process_slots_capacity, st.ring_capacity, st.hot_ring_capacity,
           st.context_windows_capacity, st.metrics_capacity, st.candidate_dedup_capacity,
           st.aggregate_slots_capacity,
           st.db_utilization_bps, st.process_slots_utilization_bps,
           st.ring_utilization_bps, st.hot_ring_utilization_bps,
           st.metrics_utilization_bps, st.aggregate_utilization_bps,
           st.context_windows_utilization_bps, st.candidate_dedup_utilization_bps,
           (unsigned long long)st.ring_evictions,
           (unsigned long long)st.hot_ring_evictions,
           (unsigned long long)st.context_window_evictions,
           (unsigned long long)st.context_window_nominal_ended_replacements,
           (unsigned long long)st.context_window_protected_replacements,
           (unsigned long long)st.metric_slot_evictions,
           (unsigned long long)st.metric_write_failures,
           (unsigned long long)st.metric_unrecorded,
           (unsigned long long)st.candidate_dedup_evictions,
           (unsigned long long)st.aggregate_slot_evictions,
           (unsigned long long)st.db_retention_evicted,
           (unsigned long long)st.db_capacity_evicted,
           (long long)st.oldest_process_last_seen_ns,
           (long long)st.oldest_ring_event_time_ns,
           (long long)st.oldest_hot_ring_event_time_ns,
           (long long)st.oldest_candidate_dedup_ns,
           (long long)st.oldest_p0_candidate_event_time_ns,
           (unsigned long long)st.accounting_generation, st.maintenance_state, st.maintenance_pending ? "true" : "false",
           (unsigned long long)st.maintenance_runs, st.process_slots_used, st.ring_events,
           eng, (long long)st.last_event_time_ns, err, st.hot_ring_events,
           (unsigned long long)st.p0_candidates_written,
           (unsigned long long)st.p0_candidate_rows,
           (unsigned long long)st.artifacts_written,
           (unsigned long long)st.context_facts_written,
           (unsigned long long)st.context_refs_written, context_ref_sources,
           (unsigned long long)st.command_results_written,
           (unsigned long long)st.command_results_capacity_rejected,
           (unsigned long long)st.command_results_failed, st.metrics_minutes,
           (unsigned long long)st.file_coalesced,
           (unsigned long long)st.registry_coalesced,
           (unsigned long long)st.network_coalesced,
           (unsigned long long)st.metric_file_drops,
           (unsigned long long)st.metric_registry_drops,
           (unsigned long long)st.metric_network_drops,
           (unsigned long long)st.metric_other_drops, accounting,
           (unsigned long long)anchor_epoch, (unsigned long long)anchor_seq,
           anchor_hash, (unsigned long long)crypto_failures,
           (unsigned long long)crypto_truncations, anchor_pending ? "true" : "false",
           anchor_available ? "true" : "false",
           (unsigned long long)st.shm_bytes, (unsigned long long)st.physical_bytes);
  if (written < 0 || (size_t)written >= cap) {
    /* This function supplies a JSON member, not a complete document.  Keep
     * that member syntactically valid for older callers with a small buffer
     * instead of handing the enclosing health document a cut-off fragment. */
    (void)snprintf(out, cap, "\"evidence_cache\":{\"db_open\":%s,\"pressure_active\":%s,\"status\":\"truncated\"}",
                   st.db_open ? "true" : "false", st.pressure_active ? "true" : "false");
  }
}

int edr_local_evidence_cache_context_ref_write_sources_json(char *out, size_t cap) {
  EdrEvidenceCacheStatus st;
  if (!out || cap == 0u) {
    return -1;
  }
  edr_local_evidence_cache_get_status(&st);
  return edr_local_evidence_cache_context_ref_write_sources_json_from_status(&st, out, cap);
}

int edr_local_evidence_cache_profile_json(uint64_t fp_evidence, uint64_t fp_queue,
                                          uint64_t fp_logs, uint64_t fp_progdata_other,
                                          uint64_t fp_total, int fp_truncated,
                                          char *out, size_t cap) {
  if (!out || cap == 0u) return -1;
  out[0] = '\0';

  EdrEvidenceCacheStatus st;
  EdrHeavyHitterSlot top[EDR_HH_MAX_TOP_K];
  EdrHeavyHitterSummary hh_sum;
  size_t top_n = 0u;
  uint64_t total_session_bytes = 0u;

  evidence_cache_lock();
  st = s_status;
#if defined(EDR_HAVE_SQLITE)
  refresh_db_size_status();
  st.db_bytes = s_status.db_bytes;
  st.wal_bytes = s_status.wal_bytes;
  st.shm_bytes = s_status.shm_bytes;
  st.physical_bytes = s_status.physical_bytes;
  st.db_utilization_bps = utilization_bps(st.db_bytes + st.wal_bytes,
                                          (uint64_t)st.max_db_mb * 1024ULL * 1024ULL);
  refresh_candidate_inventory_status(&st);
#endif
  uint64_t max_bytes = (uint64_t)st.max_db_mb * 1024ULL * 1024ULL;
  edr_hh_summarize(&s_heavy_hitters, edr_monotonic_ns() / 1000000u,
                   st.physical_bytes, max_bytes, &hh_sum);
  top_n = edr_hh_top_k(&s_heavy_hitters, top, EDR_HH_MAX_TOP_K);
  total_session_bytes = s_heavy_hitters.total_bytes;
  evidence_cache_unlock();

  /* Format strictly outside the cache lock with integer-only counters. */
  cJSON *root = cJSON_CreateObject();
  cJSON *fp_obj = cJSON_CreateObject();
  cJSON *arr = cJSON_CreateArray();
  if (!root || !fp_obj || !arr) {
    cJSON_Delete(root);
    cJSON_Delete(fp_obj);
    cJSON_Delete(arr);
    return -1;
  }

  int ok = cJSON_AddStringToObject(root, "schema", "edr.evidence_cache.profile.v1") != NULL &&
           cJSON_AddStringToObject(root, "status", st.db_open ? "ok" : "closed") != NULL &&
           cJSON_AddStringToObject(root, "window_scope", "process_session") != NULL &&
           cJSON_AddNumberToObject(root, "session_active_ms", (double)hh_sum.session_active_ms) != NULL &&
           cJSON_AddNumberToObject(root, "session_bytes", (double)hh_sum.session_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "tracked_slots", (double)hh_sum.tracked_slots) != NULL &&
           cJSON_AddNumberToObject(root, "ingest_bytes_per_active_hour", (double)hh_sum.ingest_bytes_per_active_hour) != NULL &&
           cJSON_AddNumberToObject(root, "fill_eta_hours", (double)hh_sum.fill_eta_hours) != NULL &&
           cJSON_AddNumberToObject(root, "top1_share_bps", (double)hh_sum.top1_share_bps) != NULL &&
           cJSON_AddNumberToObject(root, "top5_share_bps", (double)hh_sum.top5_share_bps) != NULL &&
           cJSON_AddNumberToObject(root, "db_bytes", (double)st.db_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "wal_bytes", (double)st.wal_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "shm_bytes", (double)st.shm_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "physical_bytes", (double)st.physical_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "max_db_mb", (double)st.max_db_mb) != NULL &&
           cJSON_AddNumberToObject(root, "utilization_bps", (double)st.db_utilization_bps) != NULL &&
           cJSON_AddNumberToObject(root, "p0_candidate_rows", (double)st.p0_candidate_rows) != NULL &&
           cJSON_AddNumberToObject(root, "context_facts_written", (double)st.context_facts_written) != NULL &&
           cJSON_AddNumberToObject(root, "ordinary_history_reserved_bytes", (double)st.ordinary_history_segment_bytes) != NULL &&
           cJSON_AddNumberToObject(root, "ordinary_history_committed_bytes", (double)st.ordinary_history_segment_used) != NULL;

  ok = ok &&
       cJSON_AddNumberToObject(fp_obj, "evidence_bytes", (double)fp_evidence) != NULL &&
       cJSON_AddNumberToObject(fp_obj, "queue_bytes", (double)fp_queue) != NULL &&
       cJSON_AddNumberToObject(fp_obj, "logs_bytes", (double)fp_logs) != NULL &&
       cJSON_AddNumberToObject(fp_obj, "program_data_other_bytes", (double)fp_progdata_other) != NULL &&
       cJSON_AddNumberToObject(fp_obj, "total_bytes", (double)fp_total) != NULL &&
       cJSON_AddBoolToObject(fp_obj, "truncated", fp_truncated != 0) != NULL &&
       cJSON_AddItemToObject(root, "storage_footprint", fp_obj) != NULL;
  if (!ok) {
    cJSON_Delete(root);
    cJSON_Delete(fp_obj);
    cJSON_Delete(arr);
    return -1;
  }
  fp_obj = NULL;

  for (size_t i = 0u; i < top_n && ok; ++i) {
    cJSON *item = cJSON_CreateObject();
    if (!item) { ok = 0; break; }
    uint32_t share = edr_hh_share_bps(top[i].bytes, total_session_bytes);
    ok = cJSON_AddStringToObject(item, "process_name", top[i].process_name) != NULL &&
         cJSON_AddStringToObject(item, "path_template", top[i].path_template) != NULL &&
         cJSON_AddNumberToObject(item, "event_type", (double)top[i].event_type) != NULL &&
         cJSON_AddNumberToObject(item, "value_class", (double)top[i].value_class) != NULL &&
         cJSON_AddNumberToObject(item, "bytes", (double)top[i].bytes) != NULL &&
         cJSON_AddNumberToObject(item, "rows", (double)top[i].rows) != NULL &&
         cJSON_AddNumberToObject(item, "share_bps", (double)share) != NULL &&
         cJSON_AddItemToArray(arr, item) != NULL;
    if (!ok) cJSON_Delete(item);
  }
  if (!ok || !cJSON_AddItemToObject(root, "heavy_hitters", arr)) {
    cJSON_Delete(root);
    cJSON_Delete(arr);
    return -1;
  }
  arr = NULL;

  char *printed = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (!printed) return -1;
  size_t len = strlen(printed);
  int rc = -1;
  if (len < cap && len <= 16383u) {
    memcpy(out, printed, len + 1u);
    rc = 0;
  }
  cJSON_free(printed);
  return rc;
}
