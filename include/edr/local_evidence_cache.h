/**
 * 端侧轻量证据缓存。
 *
 * 目标：维护 hot ring、P0/P1 候选、取证产物、命令结果和聚合指标分区。
 * 普通 ETW 只进入内存 hot ring 与滑动 drop counters，不写 SQLite，不读取文件内容。
 */
#ifndef EDR_LOCAL_EVIDENCE_CACHE_H
#define EDR_LOCAL_EVIDENCE_CACHE_H

#include "edr/behavior_record.h"
#include "edr/evidence_cache_policy.h"
#include "edr/pmfe.h"

#include <stddef.h>
#include <stdint.h>

/* Fixed-width counters keep health payloads deterministic while covering all
 * wire event values currently assigned by types.h and future values. */
#define EDR_LOCAL_EVIDENCE_EVENT_TYPE_BUCKETS 256u
/* Feature discovery for the existing baseline/current comparison harness. */
#define EDR_PARENT_CONTEXT_ACTIVE_RETENTION_V1 1

/* Bound at startup and only after successful acceptance of a policy. */
void edr_local_evidence_cache_apply_policy(const EdrEvidenceCachePolicy *policy);
void edr_local_evidence_cache_apply_storage_options(const EdrOfflineStorageOptions *opts);
void edr_local_evidence_cache_configure_adaptive_retention(int enabled, uint32_t min_hours,
                                                           uint32_t max_hours,
                                                           uint32_t target_utilization_bps);
EdrEvidenceCachePolicyReceipt edr_local_evidence_cache_policy_receipt(void);

/* Disjoint decisions for ordinary inputs that did not request durable storage. */
typedef enum {
  EDR_EVIDENCE_POLICY_FILTERED, EDR_EVIDENCE_PRESSURE_SKIPPED,
  EDR_EVIDENCE_COALESCED, EDR_EVIDENCE_HOT_RING_ONLY,
  EDR_EVIDENCE_ORDINARY_REASON_COUNT
} EdrEvidenceOrdinaryReason;

/* One reason per failed candidate or context persistence operation. */
typedef enum {
  EDR_EVIDENCE_FAILURE_NO_DATABASE, EDR_EVIDENCE_FAILURE_CAPACITY,
  EDR_EVIDENCE_FAILURE_WRITE_BUDGET, EDR_EVIDENCE_FAILURE_RESOURCE,
  EDR_EVIDENCE_FAILURE_INVALID, EDR_EVIDENCE_FAILURE_STORAGE,
  EDR_EVIDENCE_FAILURE_UNCLASSIFIED, EDR_EVIDENCE_FAILURE_REASON_COUNT
} EdrEvidenceFailureReason;

/* Subdivide CAPACITY persistence failures, not unique events or lost alerts.
 * DB_WAL_LIMIT does not assert that every remaining owner is protected.
 * Codes are stable diagnostics; no admission or retirement authority. */
typedef enum {
  EDR_EVIDENCE_CAPACITY_UNKNOWN,
  EDR_EVIDENCE_CAPACITY_DB_WAL_LIMIT,
  EDR_EVIDENCE_CAPACITY_WAL_BUSY,
  EDR_EVIDENCE_CAPACITY_WAL_ERROR,
  EDR_EVIDENCE_CAPACITY_PHYSICAL_GUARD,
  EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED,
  EDR_EVIDENCE_CAPACITY_MAINTENANCE_FAILED,
  EDR_EVIDENCE_CAPACITY_POSTWRITE_PAGE_LIMIT,
  EDR_EVIDENCE_CAPACITY_CAUSE_COUNT
} EdrEvidenceCapacityCause;

#define EDR_EVIDENCE_ACCOUNTING_JSON_BYTES 4096u

typedef struct {
  int db_open;
  /* Process-local counter epoch. Zero means unknown, including exhaustion;
   * compare counters only with the same process identity and nonzero epoch. */
  uint64_t accounting_generation;
  uint32_t storage_format; /* 0 legacy, 1 mixed compact writes, 2 fully compact */
  uint32_t compact_startup_deferred; /* 0/1: this open retained legacy for capacity. */
  uint64_t records_written;
  uint64_t records_dropped;
  uint64_t records_skipped;
  uint64_t hot_ring_ingested;
  uint64_t p0_candidates_written;
  uint64_t artifacts_written;
  /* Physical normalized local-context writes. `artifacts_written` remains the
   * count of candidate-visible materialized artifacts changed. */
  uint64_t context_facts_written;
  uint64_t context_refs_written;
  /* Number of committed candidate-context reference write operations grouped
   * by the source behavior event type. This is attribution telemetry only; it
   * does not change admission, retention, or upload behavior. */
  uint64_t context_ref_writes_by_event_type[EDR_LOCAL_EVIDENCE_EVENT_TYPE_BUCKETS];
  uint64_t command_results_written;
  uint64_t command_results_capacity_rejected;
  uint64_t command_results_failed;
  /* Durable PMFE ownership counts contain no event identifiers or evidence.
   * The ACK count remains active until its original queue row is removed. */
  uint32_t pmfe_scheduled;
  uint32_t pmfe_running;
  uint32_t pmfe_result_bound;
  uint32_t pmfe_result_acked;
  uint32_t pmfe_active;
  uint32_t pmfe_expired;
  uint64_t pmfe_failures; /* Current-process operation failures. */
  uint32_t pmfe_cause_code; /* 0 none, 1 storage, 2 integrity, 3 capacity,
                            * 4 binding mismatch, 5 retry/expiry, 6 conflict,
                            * 7 worker admission unavailable. */
  /* Candidate operations: requests = records_written + candidate_rejected.
   * records_written counts successful insert/update transactions, not unique
   * evidence. Reuse and first-admission counters overlap failure outcomes;
   * database replay/enrichment can bypass first-admission accounting. */
  uint64_t candidate_requests;
  /* Current-process, short-window local evidence reuse only. It is neither
   * alert suppression nor a persistent/cross-restart cache-hit metric. */
  uint64_t candidate_reused;
  uint64_t candidate_admission_attempts;
  uint64_t candidate_admitted;
  uint64_t candidate_rejected;
  uint64_t candidate_transaction_failures;
  /* A fixed in-memory field received a longer source value. The retained
   * prefix is explicitly counted so evidence degradation is observable. */
  uint64_t bounded_string_truncations;
  /* A bounded pre/post context manifest was rejected before any artifact row
   * committed (invalid UTF-8, allocation failure, or insufficient buffer). */
  uint64_t manifest_rejections;
  uint64_t candidate_deduped;
  /* Rejection reasons count comparable dedupe-slot checks, not candidate
   * requests. A single rejected check may increment more than one reason so
   * compound guard failures remain observable without per-event logging. */
  uint64_t candidate_dedup_generation_conflict_rejects;
  uint64_t candidate_dedup_source_shape_rejects;
  uint64_t candidate_dedup_semantic_mismatch_rejects;
  uint64_t candidate_dedup_skew_rejects;
  uint64_t write_budget_dropped;
  uint64_t write_budget_candidate_dropped;
  uint64_t write_budget_context_dropped;
  /* Critical action/ancestry context is capacity-bound rather than governed by
   * a fixed per-minute counter: used/limit/dropped stay zero. Database size,
   * retention, bounded context windows, generation/tenant scope, and transaction
   * failures remain authoritative. The aggregate used/limit fields describe
   * ordinary context. */
  uint64_t write_budget_critical_context_dropped;
  uint64_t write_budget_ordinary_context_dropped;
  uint32_t write_budget_used;
  uint32_t write_budget_limit;
  uint32_t write_budget_base_limit;
  uint32_t write_budget_critical_context_used;
  uint32_t write_budget_critical_context_limit;
  uint32_t write_budget_ordinary_context_used;
  uint32_t write_budget_ordinary_context_limit;
  uint64_t db_budget_dropped;
  uint64_t p0_script_budget_dropped;
  uint64_t process_flood_dropped;
  uint64_t physical_refusals, physical_guard_failures, query_pin_exhausted;
  /* 0 none, 1 volume floor, 2 guard/config query failure, 3 size overflow. */
  uint32_t physical_cause_code;
  uint64_t pressure_dropped;
  uint64_t ordinary_coalesced;
  uint64_t file_coalesced;
  uint64_t registry_coalesced;
  uint64_t network_coalesced;
  uint64_t summaries_emitted;
  uint64_t metric_file_drops;
  uint64_t metric_registry_drops;
  uint64_t metric_network_drops;
  uint64_t metric_other_drops;
  uint64_t ordinary_reasons[EDR_EVIDENCE_ORDINARY_REASON_COUNT];
  uint64_t candidate_failure_reasons[EDR_EVIDENCE_FAILURE_REASON_COUNT];
  uint64_t context_failure_reasons[EDR_EVIDENCE_FAILURE_REASON_COUNT];
  /* Each CAPACITY failure increments exactly one cause for the same owner.
   * Current-open counters; minute metrics use the existing bounded TTL store. */
  uint64_t candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_CAUSE_COUNT];
  uint64_t context_capacity_causes[EDR_EVIDENCE_CAPACITY_CAUSE_COUNT];
  uint32_t capacity_last_cause;
  uint32_t capacity_last_sqlite_rc; /* 0 when no SQLite result was captured. */
  uint32_t capacity_last_owner; /* 0 none, 1 candidate, 2 context. */
  struct {
    uint32_t owner; /* 0 none, 1 candidate, 2 context. */
    uint32_t page_accounting_available;
    int64_t observed_unix_ms;
    uint64_t db_bytes;
    uint64_t wal_bytes;
    uint64_t allocated_nonfreelist_bytes;
    uint64_t freelist_bytes;
  } first_db_wal_refusal;
  uint64_t maintenance_runs;
  uint32_t maintenance_state; /* 0 idle, 1 runnable, 2 parked, 3 backoff. */
  uint32_t maintenance_pending; /* RAM work intent, not a database row count. */
  uint64_t identity_observations_total;
  uint64_t identity_none;
  uint64_t process_cache_hits;
  uint64_t process_cache_misses;
  uint64_t identity_cache_hits;
  uint64_t identity_cache_misses;
  uint64_t identity_upgrades;
  uint64_t identity_stale_rejects;
  uint64_t process_cache_evictions;
  uint64_t ring_evictions;
  uint64_t hot_ring_evictions;
  uint64_t context_window_evictions;
  /* The total above remains compatible. These disjoint replacement classes
   * describe capacity decisions, not proven lost-event counts. A nominally
   * ended window can still have late events; protected includes young windows
   * whose event-time end has passed but monotonic residence has not. */
  uint64_t context_window_nominal_ended_replacements;
  uint64_t context_window_protected_replacements;
  uint64_t metric_slot_evictions;
  uint64_t metric_write_failures;
  uint64_t metric_unrecorded;
  uint64_t candidate_dedup_evictions;
  uint64_t aggregate_slot_evictions;
  uint64_t db_retention_evicted;
  uint64_t db_capacity_evicted;
  /* Current-process group decisions. Held counts are decisions, not distinct
   * groups. Retirement never acknowledges a delivery or an action. */
  uint64_t retention_groups_retired;
  uint64_t retention_groups_held;
  uint64_t retention_failures;
  /* Startup inventory of legacy candidates that this policy cannot retire. */
  uint64_t retention_legacy_candidates;
  /* Minimum parent-snapshot residence uses committed, cache-open monotonic
   * elapsed time. Offline time is not credited; this is not an investigation
   * command lease or a guarantee that every new snapshot can be admitted. */
  uint64_t retention_active_ms;
  uint64_t retention_parent_protections;
  uint64_t retention_floor_held;
  uint64_t retention_clock_failures;
  uint32_t retention_clock_valid;
  /* 0 none, 1 missing, 2 invalid, 3 monotonic unavailable/regressed,
   * 4 overflow, 5 storage/commit state unavailable. */
  uint32_t retention_clock_cause_code;
  uint64_t identity_target_4688;
  uint64_t identity_creator_fallback;
  uint64_t identity_cache;
  uint64_t identity_token_sid;
  uint64_t identity_enrich_attempts;
  uint64_t identity_generation_unknown_rejects;
  uint64_t identity_generation_mismatch_rejects;
  uint64_t generation_resets;
  uint64_t late_generation_rejects;
  uint64_t generation_unknown_update_rejects;
  uint64_t generation_mismatch_update_rejects;
  uint32_t process_slots_used;
  uint32_t process_slots_capacity;
  uint32_t ring_events;
  uint32_t ring_capacity;
  uint32_t hot_ring_events;
  uint32_t hot_ring_capacity;
  uint32_t metrics_minutes;
  uint32_t metrics_capacity;
  uint32_t aggregate_slots_used;
  uint32_t aggregate_slots_capacity;
  uint32_t context_windows_used;
  uint32_t context_windows_capacity;
  uint32_t candidate_dedup_slots_used;
  uint32_t candidate_dedup_capacity;
  uint32_t process_slots_utilization_bps;
  uint32_t ring_utilization_bps;
  uint32_t hot_ring_utilization_bps;
  uint32_t metrics_utilization_bps;
  uint32_t aggregate_utilization_bps;
  uint32_t context_windows_utilization_bps;
  uint32_t candidate_dedup_utilization_bps;
  uint32_t db_utilization_bps;
  /* Health-only snapshot: durable store unavailable or resource throttle active.
   * Ingestion admission uses its own predicate, not this field. */
  uint32_t pressure_active;
  uint32_t capacity_pressure;
  /* Completed module-mutex samples for this process. Wait/hold percentiles
   * are conservative upper bounds from a fixed 64-bucket log2(ns)
   * histogram; every percentile is 0 when there are no completed samples. */
  uint64_t mutex_lock_samples;
  uint64_t mutex_wait_total_ns;
  uint64_t mutex_wait_max_ns;
  uint64_t mutex_wait_p95_ns;
  uint64_t mutex_wait_p99_ns;
  uint64_t mutex_hold_total_ns;
  uint64_t mutex_hold_max_ns;
  uint64_t mutex_hold_p95_ns;
  uint64_t mutex_hold_p99_ns;
  uint64_t static_bytes;
  uint32_t max_db_mb;
  uint32_t max_db_mb_defaulted;
  uint32_t retention_hours;
  uint32_t selected_retention_hours;
  uint64_t db_bytes;
  uint64_t wal_bytes;
  uint64_t shm_bytes;
  uint64_t physical_bytes;
  uint32_t physical_accounting_available; /* DB/WAL/SHM lengths only. */
  uint64_t p0_candidate_rows;
  int64_t oldest_process_last_seen_ns;
  int64_t oldest_ring_event_time_ns;
  int64_t oldest_hot_ring_event_time_ns;
  int64_t oldest_candidate_dedup_ns;
  int64_t oldest_p0_candidate_event_time_ns;
  char path[512];
  char last_engine[32];
  int64_t last_event_time_ns;
  char last_error[160];
  int ordinary_history_open; /* Open and initialized, not merely configured. */
  int ordinary_history_idle; /* Existing sidecar passed the read-only startup probe. */
  int p0_script_available; /* Encrypted script evidence available to the signed owner reader. */
  /* Local diagnostics. Segment bytes include reserved space. Used bytes count
   * the authenticated blocks referenced by committed ordinary history only. */
  char ordinary_history_engine[16];
  char ordinary_history_engine_error[64];
  uint32_t ordinary_history_segments;
  uint64_t ordinary_history_segment_bytes;
  uint64_t ordinary_history_segment_used;
  uint64_t ordinary_history_unbound_generation_skipped;
  /* Bounded Space-Saving heavy-hitter summary (process session scope). */
  uint32_t hh_tracked_slots;
  uint64_t hh_session_bytes;
  uint64_t hh_session_active_ms;
  uint64_t hh_ingest_bytes_per_active_hour;
  uint32_t hh_fill_eta_hours;
  uint32_t hh_top1_share_bps;
  uint32_t hh_top5_share_bps;
  /* Budget-driven adaptive retention telemetry (closed-enum strings). */
  uint32_t ar_enabled;
  uint32_t ar_effective_recent_hours;
  uint32_t ar_min_hours;
  uint32_t ar_max_hours;
  uint64_t ar_net_live_bytes;
  uint64_t ar_freelist_bytes;
  uint64_t ar_reclaimable_bytes;
  uint64_t ar_ewma_ingest_bph;
  char ar_last_action[32];
  char ar_last_reason[32];
} EdrEvidenceCacheStatus;

/* SQLite readers must use this view for artifact delivery. It preserves the
 * historical artifacts projection while materializing normalized post-context
 * facts with their candidate attribution. */
#define EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW "materialized_artifacts"

typedef struct {
  uint64_t moved_refs;
  uint64_t batches;
  uint64_t peak_physical_bytes;
  uint64_t elapsed_ms;
  uint32_t format;
  uint32_t complete;
  char error[192];
} EdrEvidenceMigrationResult;

/* Read-only, bounded installer check for the known full pre-clock schema.
 * Returns 1 when missing clock/guards have no free or budgeted growth pages,
 * -1 when inspection fails, 0 otherwise (not a guarantee of full migration).
 * Missing/empty stores are fresh installs. No cleanup or capacity change. */
int edr_local_evidence_cache_startup_preflight(const char *path, uint32_t max_db_mb);

/* Read-only snapshot. Only 0 permits rollback. A CAS-aware target can
 * consume pooled trigger bodies but still cannot read process originals. */
int edr_local_evidence_cache_script_rollback_preflight(const char *path, int target_reads_cas);
int edr_local_evidence_cache_script_rollback_preflight_with_options(
    const char *path, int target_reads_cas, const EdrOfflineStorageOptions *opts);

/* Read-only snapshot. Returns 0 iff rollback to < 3.2.788 is safe (compression
 * disabled and no compressed p0_context_bundle BLOB rows exist), 1 if blocked
 * (compatible >= 3.2.788 reader required), -1 if verification failed. */
int edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(
    const char *path, const EdrOfflineStorageOptions *opts);

/* Finite, exclusive maintenance operation for the installed updater/operator.
 * The Agent must be stopped and the selected rollback binary must support
 * formats 1 and 2. No collection, retention cleanup, or whole-file replacement
 * runs here. On cancellation/failure, committed batches remain readable and
 * the next invocation resumes from remaining legacy references. */
int edr_local_evidence_cache_migrate(const char *path, uint32_t max_db_mb,
                                    uint32_t timeout_ms,
                                    int (*cancelled)(void *), void *cancel_context,
                                    EdrEvidenceMigrationResult *result);
#ifdef _WIN32
int edr_local_evidence_cache_maintenance_main(int argc, char **argv);
#endif

int edr_local_evidence_cache_open(const char *path, uint32_t max_db_mb,
                                  uint32_t retention_hours);
/* Policy is installed before startup maintenance. Legacy/unclassified groups
 * are protected; selected applies only to explicitly classified new groups. */
int edr_local_evidence_cache_open_with_policy(const char *path, uint32_t max_db_mb,
                                              uint32_t recent_hours,
                                              uint32_t selected_hours);
void edr_local_evidence_cache_close(void);
#if defined(__linux__) && defined(EDR_HAVE_SQLITE)
void edr_local_evidence_bind_resolver(const char *tenant, const char *endpoint);
#endif

/* Existing bounded artifacts partition owns immutable original/result wire,
 * exact endpoint/tenant/process-generation and the scan lifecycle. All saves
 * commit FULL before granting authority; no operation implies server ACK. */
int edr_local_evidence_cache_pmfe_prepare(const EdrBehaviorRecord *original,
    const char *source_alert_id, const uint8_t *original_frame, size_t frame_len,
    uint32_t band, uint64_t vad_hint_va, EdrPmfeFollowupTask *out);
int edr_local_evidence_cache_pmfe_result_pending(const EdrBehaviorRecord *result);
/* Restore only the original durable job scope after applying current agent
 * IDs; policy/tenant changes cannot rename an in-flight scan result. */
int edr_local_evidence_cache_pmfe_apply_scope(EdrBehaviorRecord *result);
int edr_local_evidence_cache_pmfe_bind_result(const EdrBehaviorRecord *result,
    const uint8_t *frame, size_t frame_len);
/* One lease/retry per invocation; at most three attempts and one hour from
 * original scheduling. Restart resets RAM ownership, never durable identity. */
int edr_local_evidence_cache_pmfe_take_task(EdrPmfeFollowupTask *out);
/* Record an actual worker admission failure for a currently leased job. Its
 * existing lease/backoff/attempt cap remains authoritative. */
void edr_local_evidence_cache_pmfe_note_submit_failure(const EdrPmfeFollowupTask *task);
/* 1=result needs queue handoff; 2=ACKed tombstone needs queue-absence check. */
int edr_local_evidence_cache_pmfe_replay_result(uint8_t **frame, size_t *length);
int edr_local_evidence_cache_pmfe_ack_frame(const uint8_t *frame, size_t length);
/* Only after the queue's own FULL removal commit; ACK tombstones stay pinned
 * across the two-database crash window until this transition succeeds. */
int edr_local_evidence_cache_pmfe_queue_removed(const uint8_t *frame,size_t length);

/* Long commands live once in the existing bounded artifacts store, keyed by
 * tenant/endpoint/PID/StartKey/birth. Never infer ownership from PID alone.
 * Save returns zero only for committed, hash-verified, non-conflicting facts.
 * Read returns owned memory (free), or NULL when unavailable/invalid. */
int edr_local_evidence_cache_save_command_fact(const EdrBehaviorRecord *identity,
                                               const char *command);
char *edr_local_evidence_cache_read_command_fact(const EdrBehaviorRecord *identity);
void edr_local_evidence_cache_resolve_commands(const EdrBehaviorRecord *record,
                                               char **subject, char **parent);

/** 用已缓存的进程元数据补全 pid/ppid/name/path/cmdline/parent。 */
void edr_local_evidence_cache_enrich_behavior(EdrBehaviorRecord *r);

/** Observe process metadata before rule/P0 evaluation. Never persists evidence. */
void edr_local_evidence_cache_observe_process(const EdrBehaviorRecord *r);

/** 记录一条行为元数据；函数内部会维护内存环与 SQLite。 */
void edr_local_evidence_cache_record_behavior(const EdrBehaviorRecord *r);

/* Matched normal alerts retain their original local context before outbound
 * projection. Admission is best effort, never delivery or action authority:
 * a refusal must not prevent the alert queue handoff. A newly frozen context
 * ref receives selected_retention_hours of minimum committed active-clock
 * residence. Replays/queries do not renew it; offline time is not credited.
 * Returns 0 on commit, 1 when the snapshot committed but a command fact was
 * refused, and negative when the snapshot could not be retained. */
int edr_local_evidence_cache_record_alert_context(const EdrBehaviorRecord *record,
                                                  const EdrCommandFacts *facts);

enum {
  EDR_PARENT_CONTEXT_FIELD_NAME = 1u,
  EDR_PARENT_CONTEXT_FIELD_PATH = 2u,
  EDR_PARENT_CONTEXT_FIELD_CMDLINE = 4u
};
enum {
  EDR_PARENT_CONTEXT_ERROR_INVALID = -1,
  EDR_PARENT_CONTEXT_ERROR_STORAGE = -2,
  EDR_PARENT_CONTEXT_ERROR_BUDGET = -3,
  EDR_PARENT_CONTEXT_ERROR_EXPIRED = -4,
  EDR_PARENT_CONTEXT_ERROR_INTEGRITY = -5,
  EDR_PARENT_CONTEXT_ERROR_BUSY = -6
};

typedef struct {
  const char *tenant_id;
  const char *endpoint_id;
  const char *source_event_id;
  uint32_t child_pid;
  uint64_t child_process_start_key;
  uint64_t child_creation_filetime_100ns;
  int64_t from_ns, until_ns;
  int64_t expires_unix_ms;
  uint32_t fields;
} EdrParentContextQuery;

/* Existing signed parent-context request consumer only. Exact source and
 * child lifetime select a retained immutable fact, never a current PID or a
 * live process. fields uses the enum above; identity is always included.
 * Returns 0 for a bounded edr.parent-context.v1 result (including explicit
 * unavailable_or_expired); negative for invalid scope, expiry, storage or
 * output-budget failure. Caller owns the signed-purpose/authorization check. */
int edr_local_evidence_cache_query_parent_context_json(
    const EdrParentContextQuery *query, char *out, size_t cap);

/* The command layer supplies the authenticated, frozen alert scope. This
 * on-demand reader never searches the endpoint ring, queue or another owner. */
typedef struct {
  const char *tenant_id, *endpoint_id, *alert_id, *source_event_id, *kind;
  uint32_t pid, limit, max_bytes;
  uint64_t process_start_key, process_creation_filetime_100ns;
  int64_t source_time_ns, from_ns, until_ns, expires_unix_ms;
  uint32_t pre_start_slot;
  /* NULL selects the original mixed window. An empty digest starts a frozen registry page. */
  const char *pre_snapshot_sha256, *previous_task_id, *previous_result_sha256;
  /* Exact remote port only for network_port; zero for the original kinds. */
  uint32_t remote_port;
  /* Opt-in in the signed scope; old requests keep the original receipt. */
  int include_gap_detail;
  int include_coverage_gaps;
} EdrAlertWindowQuery;
int edr_local_evidence_cache_query_alert_window_json(
    const EdrAlertWindowQuery *query, char *out, size_t cap);

/* A signed ordinary-history page has its own authorization and lifetime.
 * scope.expires_unix_ms bounds this page, expires_unix_ms bounds the chain.
 * consumed counts rows within the cumulative signed limit, never an offset
 * supplied independently of the snapshot and exact ordering key. */
typedef struct {
  EdrAlertWindowQuery scope;
  int64_t expires_unix_ms;
  uint32_t consumed;
  int64_t after_first_ns;
  uint64_t after_host_seq;
  const char *snapshot_sha256, *previous_task_id, *previous_result_sha256;
  /* Opt-in, signed pre-window selection. Zero preserves the original prefix. */
  int edges_v1;
  /* Select only protected trigger and linked post scripts. Never use the ordinary table. */
  int p0_script_v1;
  /* Signed process-create anchor. Only strictly later scripts may be returned. */
  int p0_script_post_v1;
} EdrOrdinaryHistoryPageQuery;

static inline int edr_ordinary_page_is_script(const EdrOrdinaryHistoryPageQuery *page) {
  return page->p0_script_v1 || page->p0_script_post_v1;
}

int edr_local_evidence_cache_query_ordinary_history_page_json(
    const EdrOrdinaryHistoryPageQuery *query, char *out, size_t cap);

/* Record a bounded, interval-coalesced coverage gap. Yields immediately without
 * competing with p0_candidates when the database is near capacity. Returns 0
 * when stored/coalesced, 1 when yielded under pressure, -1 on invalid args. */
int edr_local_evidence_cache_record_coverage_gap(
    const char *source, const char *reason, const char *tenant_id,
    const char *endpoint_id, uint32_t pid, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, int64_t first_ns, int64_t last_ns,
    uint64_t count, int count_exact, const char *policy_version);

/* Lookup a unique, unexpired DNS resolution for (pid, start_key, birth, ip)
 * prior to `connect_time_ns`. Returns 1 when unique match found, 0 when
 * absent, expired, or ambiguous (multiple distinct queries). */
int edr_local_evidence_cache_lookup_dns_resolution(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    const char *remote_ip, int64_t connect_time_ns, char *domain_out,
    size_t domain_cap, char *query_event_id_out, size_t query_event_id_cap);

/* WP8+WP9: Opt-in (EDR_ORDINARY_HISTORY=1) generation-bound ordinary history
 * query with 250ms interval coalescing. Returns 0 on success. */
int edr_local_evidence_cache_query_ordinary_history_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap);

/* Only for an authorized ordinary_history_v1 grant. Reject integrity failures
 * and fit a nonempty prefix of whole rows on byte overflow. cap includes NUL. */
int edr_local_evidence_cache_query_ordinary_history_receipt_json(
    const char *tenant_id, const char *endpoint_id, uint32_t pid,
    uint64_t process_start_key, uint64_t process_creation_filetime_100ns,
    int64_t from_ns, int64_t until_ns, uint32_t limit, char *out, size_t cap);

typedef enum {
  EDR_REGISTRY_SYSTEM_AUDIT_UNKNOWN = 0,
  EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_DISABLED,
  EDR_REGISTRY_SYSTEM_AUDIT_SUCCESS_ENABLED,
} EdrRegistrySystemAuditState;

/* Windows Agent runtime observation. Capture time is UTC Unix nanoseconds.
 * A failed sample invalidates the unpublished point. Retained owners keep
 * the point frozen when they were first written. */
void edr_local_evidence_cache_observe_registry_system_audit(
    EdrRegistrySystemAuditState state, int64_t observed_at_ns);

#if defined(EDR_ENABLE_REGISTRY_CONTENT_PILOT)
/* Private receipt only. Caller authenticates the exact object and alert scope
 * in the separate local signed grant. */
int edr_local_evidence_cache_query_registry_content_json(const EdrAlertWindowQuery *query,
    const char *registry_key, char *out, size_t cap);
void edr_local_evidence_cache_poll_registry_content_pilot(void);
#ifdef EDR_REGISTRY_CONTENT_HOST_TEST_ONLY
/* Available bytes after the common volume floor and other owners. */
void edr_local_evidence_cache_test_set_pilot_available_bytes(uint64_t bytes);
#endif
#endif

#if defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
typedef struct {
  char tenant_id[64];
  char endpoint_id[48];
  uint32_t pid, limit, max_bytes;
  uint64_t process_start_key, process_creation_filetime_100ns;
  int64_t from_ns, until_ns, expires_unix_ms;
  uint8_t include_request; /* Only the separate file_write_source_v1 grant sets this. */
} EdrFileWriteHistoryQuery;

/* The isolated consumer verifies the signed purpose and its local endpoint
 * binding before passing this exact scope. Success reads committed rows only. */
int edr_local_evidence_cache_query_file_write_history_json(
    const EdrFileWriteHistoryQuery *query, char *out, size_t cap);
/* Process a bounded pilot batch after the preprocessing bus is observed idle. */
void edr_local_evidence_cache_poll_file_write_history_pilot(void);
#endif

/** 是否属于可落库/可上传的告警候选。普通 ETW 只进入 hot ring 与滑动指标。 */
int edr_local_evidence_cache_is_candidate(const EdrBehaviorRecord *r);

/* This detailed local copy is not the command delivery/idempotency owner.
 * It may contain evidence absent from the projected owner, so rejection is
 * explicit. A caller that already persisted the terminal owner must not retry
 * execution merely because this copy failed. */
typedef enum {
  EDR_EVIDENCE_COMMAND_RESULT_STORED = 0,
  EDR_EVIDENCE_COMMAND_RESULT_UNAVAILABLE = 1,
  EDR_EVIDENCE_COMMAND_RESULT_CAPACITY = 2,
  EDR_EVIDENCE_COMMAND_RESULT_STORAGE = 3,
  EDR_EVIDENCE_COMMAND_RESULT_INVALID = 4
} EdrEvidenceCommandResultOutcome;
int edr_local_evidence_cache_record_command_result(
    const char *command_id, const char *command_type, const char *status,
    int execution_status, int exit_code, const char *detail, const char *artifacts);

/** 周期性 TTL 清理、大小水位清理和 WAL checkpoint。 */
void edr_local_evidence_cache_poll_maintenance(void);

/**
 * Flush 已关闭窗口（早于当前分钟）且计数达到阈值（EDR_SUMMARY_MIN_COUNT，默认 5）的
 * 普通事件聚合槽。emit 为 NULL 时只清空过期槽位，保留本地聚合计数而不上报；
 * 非 NULL 时为测试或显式消费者构造 EDR_EVENT_BEHAVIOR_SUMMARY 记录。
 */
void edr_local_evidence_cache_flush_summaries(int64_t now_ns,
                                              void (*emit)(const EdrBehaviorRecord *));

void edr_local_evidence_cache_get_status(EdrEvidenceCacheStatus *out);
/* Shared by basic and diagnostic health; returns -1 on insufficient output. */
int edr_local_evidence_cache_accounting_json(const EdrEvidenceCacheStatus *status,
                                            char *out, size_t cap);

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
#if defined(EDR_HAVE_SQLITE)
/* A single-threaded fixture may install SQLite callbacks before submitting records. */
struct sqlite3;
struct sqlite3 *edr_local_evidence_cache_test_sqlite_connection(void);
size_t edr_local_evidence_cache_test_optional_pre_bytes(void);
struct sqlite3 *edr_local_evidence_cache_test_ordinary_connection(void);
int edr_local_evidence_cache_test_last_close_sqlite_rc(void);
/* Offline synthetic copy only. Never starts the Agent or creates a key. */
int edr_local_evidence_cache_test_p0_restore(const char *path, uint32_t max_db_mb,
                                             uint32_t timeout_ms, char *error, size_t error_cap);
#ifdef EDR_HAVE_ZSTD
/* Only for the isolated owner-frame trial, before opening the cache. */
void edr_local_evidence_cache_test_set_owner_frames(int enabled);
#endif
#endif
/* Exercise the saturating epoch transition without changing the live epoch. */
uint64_t edr_local_evidence_cache_test_next_accounting_generation(uint64_t *counter);
/* Explicit legacy-layout fixtures only; default zero exercises normal startup. */
void edr_local_evidence_cache_test_set_legacy_context_writes(int enabled);
/* Test-only wall clock for historical replay and retention checks. Survives
 * cache close/open; pass zero to restore the real clock after the scenario. */
void edr_local_evidence_cache_test_set_now_unix_ns(int64_t now_ns);
/* -1 restores the real clock; 0 simulates an unavailable monotonic clock. */
void edr_local_evidence_cache_test_set_retention_monotonic_ms(int64_t now_ms);
/* One-shot sample override after a successful owner commit; -1 disables it. */
void edr_local_evidence_cache_test_set_retention_after_commit_monotonic_ms(int64_t now_ms);
/* Test-only adaptive-retention session active clock override; -1 restores monotonic. */
void edr_local_evidence_cache_test_set_ar_session_active_ms(int64_t active_ms);
/* Isolate a scheduler fixture from host I/O latency using its owner clock. */
void edr_local_evidence_cache_test_use_owner_clock(int enabled);
/* Aborts the next candidate-cache transaction commits from SQLite's commit
 * hook. This is test-only evidence that counters and dedupe state move only
 * after the durable boundary succeeds. */
void edr_local_evidence_cache_test_fail_next_commits(unsigned count);
void edr_local_evidence_cache_test_fail_next_manifest_allocations(unsigned count);
void edr_local_evidence_cache_test_fail_next_registry_transition_allocation(void);
/* Denies the next live-page SELECT through SQLite's authorizer. */
void edr_local_evidence_cache_test_fail_next_live_size_queries(unsigned count);
/* Denies an actual post-capacity ROLLBACK through SQLite's authorizer. */
void edr_local_evidence_cache_test_fail_next_capacity_rollbacks(unsigned count);
/* Historical counterfactual only; persists across close/open until disabled. */
void edr_local_evidence_cache_test_force_original_memory_trim(int enabled);
typedef struct {
  uint64_t queries;
  uint64_t vm_steps;
  uint64_t fullscan_steps;
} EdrEvidenceCacheQueryCost;
/* Real PMFE selector statements only: result_query=0 leases, 1 result replay.
 * Test builds observe SQLite instruction counts before statement finalization. */
/* Test-only live-generation boundary; -1 restores native verification. */
void edr_local_evidence_cache_test_set_window_recovery_identity(int matches);
/* Set before starting/joining test workers. Pauses only the unlocked alert
 * preparation boundary; production builds contain no callback. */
void edr_local_evidence_cache_test_set_alert_prepare_hook(void (*hook)(void *),
                                                         void *context);
void edr_local_evidence_cache_test_pmfe_query_cost(int result_query,
                                                  EdrEvidenceCacheQueryCost *out,
                                                  int reset);
/* Test-only mutex timing controls. They never exist in production builds. */
void edr_local_evidence_cache_test_reset_mutex_timing(void);
void edr_local_evidence_cache_test_record_mutex_timing(uint64_t wait_ns,
                                                        uint64_t hold_ns);
void edr_local_evidence_cache_test_hold_mutex(uint32_t hold_ms);
void edr_local_evidence_cache_test_alert_window_steps(
    void (*step)(int after_read, void *context), void *context);
void edr_local_evidence_cache_test_hold_mutex_notify(uint32_t hold_ms,
    void (*locked)(void *), void *ctx);
/* Test-only seam for pre-lock DS-8 Volume+FileId resolution on POSIX builds. */
void edr_local_evidence_cache_test_set_file_key_resolver(
    int (*resolver)(const char *path, uint64_t *out_file_key));
#endif

/** 追加 engine_health JSON 片段，形如 `"evidence_cache":{...}`。 */
void edr_local_evidence_cache_status_json(char *out, size_t cap);

/** Read-only compact JSON map of context-reference writes keyed by event type. */
int edr_local_evidence_cache_context_ref_write_sources_json(char *out, size_t cap);

/** Format the context-reference map from an existing status snapshot. Returns
 * the bytes written or -1 if the supplied buffer is insufficient. */
int edr_local_evidence_cache_context_ref_write_sources_json_from_status(
    const EdrEvidenceCacheStatus *status, char *out, size_t cap);

/** Serialize schema edr.evidence_cache.profile.v1 (Top-20 heavy hitters +
 * storage footprint + DB/ordinary-history breakdown). All numeric fields are
 * non-negative integers. Returns 0 on success, -1 on buffer overflow/error. */
int edr_local_evidence_cache_profile_json(uint64_t fp_evidence, uint64_t fp_queue,
                                          uint64_t fp_logs, uint64_t fp_progdata_other,
                                          uint64_t fp_total, int fp_truncated,
                                          char *out, size_t cap);

/**
 * RTQ/RTR 轻量查询：payload_json 支持 event_type/type、pid、endpoint_id、
 * process_name_contains、cmdline_contains、file_path/file_path_contains、
 * file_sha256、file_ext、remote_ip、registry_key_contains、pid、
 * process_start_key、process_creation_filetime_100ns、limit、time_window_s。
 * 优先返回内存 ring，SQLite 可用时补历史。file_sha256 只查缓存，不触发文件系统扫描。
 */
int edr_local_evidence_cache_query_json(const char *payload_json, char *out, size_t cap);
struct EdrSoarCommandMeta;
/* Only the live workbench supplies a wait function. It runs once, after
 * scope verification and before locking. Positive means incomplete. */
typedef int (*EdrFileQueryWait)(const char *command_id, int64_t cutoff_ms, int64_t expires_ms);
int edr_local_evidence_cache_query_live_json(const char *command_id,
    const struct EdrSoarCommandMeta *meta, char *out, size_t cap, EdrFileQueryWait wait);

/* Existing signed rtq_query consumer only. Reads its frozen result purpose,
 * checks execution expiry and exact scope, and never accepts a caller-supplied
 * replacement request. The bounded synchronous export holds the cache owner. */
int edr_local_evidence_cache_query_authorized_json(const char *command_id,
    const struct EdrSoarCommandMeta *meta, char *out, size_t cap);

/**
 * RTQ file hash cache lookup. Returns a JSON array of file rows from local
 * evidence cache; it never scans the filesystem. file_path_contains/file_ext are
 * optional narrowing filters. returned/scanned may be NULL.
 */
int edr_local_evidence_cache_query_file_hash_json(const char *file_sha256,
                                                  const char *file_path_contains,
                                                  const char *file_ext,
                                                  uint32_t limit,
                                                  char *out, size_t cap,
                                                  uint32_t *returned,
                                                  uint32_t *scanned,
                                                  int *truncated);

/** 用进程缓存返回 pid 的父进程和直接子进程，供 RTR 进程树查看。
 * Returns -2 when absent; -3 with empty output on serialization/budget failure.
 * A successful result preserves the selected command and its field quality.
 */
int edr_local_evidence_cache_process_tree_json(uint32_t pid, const char *endpoint_id,
                                               char *out, size_t cap);

/** Generation-bound process tree lookup.  PID is only a routing hint; both
 * generation values must match the cached process row and its parent edge.
 * Returns -2 when the exact process generation is absent and -3 when the
 * response cannot be serialized within the supplied budget. */
int edr_local_evidence_cache_process_tree_generation_json(
    uint32_t pid, const char *endpoint_id, uint64_t process_start_key,
    uint64_t process_creation_filetime_100ns, char *out, size_t cap);

typedef struct {
  char tenant_id[64];
  char endpoint_id[64];
  char source_event_id[64];
  char process_name[128];
  char process_path[260];
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t timestamp_ns;
  uint64_t budget_bytes;
  uint64_t dropped_count;
} EdrP0ScriptFloodAlert;

typedef void (*EdrP0ScriptFloodCallback)(const EdrP0ScriptFloodAlert *alert, void *user);

void edr_local_evidence_cache_set_script_flood_callback(EdrP0ScriptFloodCallback cb, void *user);

typedef struct {
  char tenant_id[64];
  char endpoint_id[64];
  char source_event_id[64];
  char process_name[128];
  char process_path[260];
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t timestamp_ns;
  uint32_t threshold_per_min;
  uint64_t dropped_count;
} EdrTelemetryFloodAlert;

typedef void (*EdrTelemetryFloodCallback)(const EdrTelemetryFloodAlert *alert, void *user);
typedef int (*EdrConditionalSuppressionMatcherFn)(const EdrBehaviorRecord *r);

void edr_local_evidence_cache_set_process_flood_callback(EdrTelemetryFloodCallback cb, void *user);
void edr_local_evidence_cache_set_process_flood_limit(uint32_t threshold_per_min);
/** Register or clear a read-only Tier-2 conditional suppression matcher used to
 * demote suppressed routine file/registry candidates out of p0_candidates. */
void edr_local_evidence_cache_set_conditional_suppression_matcher(
    EdrConditionalSuppressionMatcherFn fn);
void edr_local_evidence_cache_elevate_generation(uint32_t pid, uint64_t process_start_key,
                                                 uint64_t process_creation_filetime_100ns,
                                                 int64_t now_ns);

#endif
