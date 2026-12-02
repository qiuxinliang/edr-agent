/**
 * §10 离线队列 — SQLite（可选编译）；用于批次落盘与后续补传。
 */
#ifndef EDR_STORAGE_QUEUE_H
#define EDR_STORAGE_QUEUE_H

#include <stddef.h>
#include <stdint.h>

#include "edr/error.h"

/** 打开/创建队列库；path 为 NULL 时使用 ./edr_queue.db */
EdrError edr_storage_queue_open(const char *path);
void edr_storage_queue_close(void);

/** 打开前设置容量和 TTL；容量 0 使用有限的 512 MiB 默认，TTL 0 沿用默认。 */
void edr_storage_queue_configure(uint32_t max_db_mb, uint32_t retention_hours);

/** 是否已成功打开 SQLite 队列（用于 on_fail 策略仅在库可用时入队） */
int edr_storage_queue_is_open(void);
/* Exact immutable identity lookup for durable consumer handoff recovery:
 * 1 present, 0 absent on the current open database, -1 unavailable/conflict. */
int edr_storage_queue_batch_presence(const char *batch_id,const uint8_t *wire,size_t wire_len);

/* A P0 source-only admission fault means the endpoint could not preserve the
 * only fail-closed disposition for a collector/ruleset capability.  The
 * latch is one fixed row in the queue database (queue_meta), not a second
 * queue, outbox, sidecar, or worker.  Its CSPRNG queue nonce and signed
 * counter identify a capability-loss audit across database recreation and
 * restarts; the normal event_queue owns the actual source record. */
#define EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_OWNER_REMOTE_V2 2u
#define EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_OWNER_LOCAL_V3 3u
#define EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_NONCE_BYTES 16u
#define EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_EVENT_ID_MAX 96u
#define EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_BATCH_ID_MAX 128u

typedef struct {
  uint8_t queue_nonce[EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_NONCE_BYTES];
  uint64_t latch_counter;
  uint64_t latch_epoch;
  char recovery_event_id[EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_EVENT_ID_MAX];
  char recovery_batch_id[EDR_STORAGE_QUEUE_P0_SOURCE_ONLY_BATCH_ID_MAX];
  int latched;
  int recovery_required;
  unsigned owner_version;
} EdrStorageQueueP0SourceOnlyLatch;

/* Persists a latch before a severity-2 record is attempted.  If another
 * latch is already awaiting its central ACK, this conservatively converts it
 * to recovery-required before accepting another source assertion. */
EdrError edr_storage_queue_p0_source_only_latch_prepare(
    EdrStorageQueueP0SourceOnlyLatch *out);
int edr_storage_queue_p0_source_only_latch_is_set(void);
EdrError edr_storage_queue_p0_source_only_latch_get(
    EdrStorageQueueP0SourceOnlyLatch *out);
/* Inserts/replays one severity-2 event and binds it to a prepared latch in
 * the same FULL transaction.  The matching latch is cleared only later by
 * the central 2xx ACK's event_queue DELETE transaction. */
EdrError edr_storage_queue_p0_source_only_enqueue_bound(
    const EdrStorageQueueP0SourceOnlyLatch *expected, const char *event_id,
    const char *batch_id, const uint8_t *payload, size_t payload_len,
    int compressed, int recovery_audit);
/* Proves one FULL queue transaction without modifying a latch.  A historic
 * latch is never cleared by this probe; recovery waits for its central ACK. */
EdrError edr_storage_queue_p0_source_only_recovery_probe(void);

/* Version 3 owns NEW diagnostic evidence locally. Legacy version-2 latches
 * cannot be converted or cleared by these calls. Local FULL commit proves
 * durable endpoint retention only; it is never a server ACK. */
EdrError edr_storage_queue_p0_source_only_latch_prepare_local(
    EdrStorageQueueP0SourceOnlyLatch *out);
EdrError edr_storage_queue_p0_source_only_commit_local(
    const EdrStorageQueueP0SourceOnlyLatch *expected, const char *event_id,
    const char *batch_id, const uint8_t *payload, size_t payload_len,
    int compressed, int recovery_audit);
/* The validated P0 producer may declare a self-contained diagnostic gate.
 * Only registered non-direct source-only reasons qualify; matched-rule,
 * legacy and unclassified records keep the retain-only API above. Policy 2
 * permits expiry after the configured recent-evidence window, subject to
 * transactional owner/dependency checks. This never authorizes delivery/ACK.
 * The producer must validate the record and bind this reason to the exact
 * frozen wire before calling; replay never upgrades an older row's policy. */
typedef struct {
  uint32_t version; /* 1 */
  const char *diagnostic_reason;
  const char *endpoint_id;
  const char *tenant_id;
  int64_t event_time_ns;
  uint32_t event_type;
  uint32_t pid;
  uint32_t parent_pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  uint64_t parent_process_start_key;
  uint64_t parent_process_creation_filetime_100ns;
} EdrStorageQueueLocalEvidenceOwner;
EdrError edr_storage_queue_p0_source_only_commit_local_typed(
    const EdrStorageQueueP0SourceOnlyLatch *expected, const char *event_id,
    const char *batch_id, const uint8_t *payload, size_t payload_len,
    int compressed, int recovery_audit, const EdrStorageQueueLocalEvidenceOwner *owner);

/* Non-NULL successor requests an atomic clear -> fresh prepared handoff for
 * another in-memory owner. Output is zero on failure, exposed only after FULL
 * commit. A NULL owner preserves the supported untyped local retain-only path;
 * only a canonical typed recovery audit may use the bounded recovery lane. */
EdrError edr_storage_queue_p0_source_only_commit_local_typed_handoff(
    const EdrStorageQueueP0SourceOnlyLatch *expected, const char *event_id,
    const char *batch_id, const uint8_t *payload, size_t payload_len,
    int compressed, int recovery_audit, const EdrStorageQueueLocalEvidenceOwner *owner,
    EdrStorageQueueP0SourceOnlyLatch *successor);

/* Stop-drain consumer only: at most the existing eight RAM retry owners.
 * All entries must be typed, non-recovery local diagnostics. One FULL
 * transaction checks every frozen owner and ordinary-lane charge, then clears
 * the exact prepared latch (or hands off to actual remaining RAM owners).
 * Failure acknowledges none of the entries; the caller retains them. */
#define EDR_STORAGE_QUEUE_LOCAL_GROUP_MAX 8u
typedef struct {
  const char *event_id, *batch_id;
  const uint8_t *payload;
  size_t payload_len;
  EdrStorageQueueLocalEvidenceOwner owner;
} EdrStorageQueueLocalEntry;
EdrError edr_storage_queue_p0_source_only_commit_local_group(
    const EdrStorageQueueP0SourceOnlyLatch *expected,
    const EdrStorageQueueLocalEntry *entries, unsigned count,
    EdrStorageQueueP0SourceOnlyLatch *successor);

/* Internal storage reader for the existing authorized cached-RTQ consumer.
 * It grants no authority and never returns raw wire to the remote caller.
 * The consumer must verify decoded scope/identity and project only fields
 * required by its signed request. Only typed diagnostic policy-2 and terminal-source policy-3 records are indexed.
 * A single finite query slot owns copied bytes, not a durable retention pin;
 * retirement may proceed while visit runs on the independent snapshot. */
typedef struct {
  const char *tenant_id, *endpoint_id;
  int64_t from_ns, until_ns;
  int has_type, has_process_start_key, has_process_creation_filetime_100ns;
  uint32_t event_type, pid;
  uint64_t process_start_key, process_creation_filetime_100ns;
  unsigned max_rows, max_scan; /* snapshot rows <=1000; inspected rows <=20100 */
  size_t max_payload_bytes; /* nonzero, <=4 MiB across all copied wires */
  uint64_t until_mono_ns; /* caller's finite authorization/execution deadline */
} EdrStorageQueueLocalQuery;
typedef struct {
  unsigned scanned, copied;
  size_t payload_bytes;
} EdrStorageQueueLocalQueryStats;
/* Called after releasing the queue mutex. Arguments last only for this
 * callback; return 1 to continue, 0 to stop, -1 to fail the entire query. */
typedef int (*EdrStorageQueueLocalQueryVisit)(const char *event_id,
    const EdrStorageQueueLocalEvidenceOwner *owner,
    const uint8_t *wire, size_t wire_len, void *user);
/* Must be nonblocking and must not reenter storage. Nonzero cancels. */
typedef int (*EdrStorageQueueLocalQueryCancel)(void *user);
/* 0 complete, 1 partial (row/scan/aggregate-byte or visit stop);
 * -1 invalid, -2 busy/unavailable, -3 integrity, -4 indivisible wire exceeds
 * byte budget, -5 cancelled/deadline, -6 consumer decode/projection failure.
 * Negative results must not be rendered as an empty successful investigation. */
int edr_storage_queue_query_local_snapshot(const EdrStorageQueueLocalQuery *query,
    EdrStorageQueueLocalQueryVisit visit, EdrStorageQueueLocalQueryCancel cancel,
    void *user, EdrStorageQueueLocalQueryStats *stats);

/* Explicit, offline operator recovery. Check opens existing SQLite READONLY;
 * apply requires a matching immutable inventory and owner tuple, owns the
 * existing exclusive queue lock, and never sends or asserts a server ACK. */
#define EDR_STORAGE_QUEUE_RECOVERY_VERSION 1u
#define EDR_STORAGE_QUEUE_RECOVERY_MAX_BATCHES 32u
typedef struct {
  unsigned version;
  unsigned target_owner_version;
  unsigned max_batches;
  uint64_t after_row_id;
  int apply;
  const char *tenant_id;
  const char *endpoint_id;
  EdrStorageQueueP0SourceOnlyLatch expected_owner;
  char expected_inventory_sha256[65];
} EdrStorageQueueRecoveryRequest;
typedef struct {
  unsigned version;
  int applied;
  EdrStorageQueueP0SourceOnlyLatch current_owner;
  char inventory_sha256[65];
  uint64_t selected_batches;
  uint64_t selected_bytes;
  uint64_t projected_batches;
  uint64_t retained_unresolved;
  uint64_t legacy_owner_unacknowledged;
  uint64_t resumed_terminal_frames;
  uint64_t resumed_projections;
  uint64_t last_event_row_id;
  char reason[96];
} EdrStorageQueueRecoveryReport;
EdrError edr_storage_queue_recover_v1(const char *absolute_path,
    const EdrStorageQueueRecoveryRequest *request,
    EdrStorageQueueRecoveryReport *report);

/* A matched P0 rule that cannot proceed while its owning event family is
 * unhealthy is retained in the queue database before the live record is
 * released.  The snapshot is opaque, versioned JSON owned by the P0 codec;
 * this layer verifies only durable identity, size and SHA-256 integrity.
 *
 * Keys are exactly the 64-character SHA-256 of payload_json. Family masks
 * may contain only the four currently defined family bits (0x01..0x08).
 * Retaining the same key/family/payload is idempotent in pending, failed and
 * completed states; reusing a key for different content is rejected.
 * Pending and failed snapshots share the retained-payload owner limit below;
 * fail preserves its existing slot and never needs another admission. Neither
 * state expires. Completed tombstones release the payload slot but still
 * count toward logical bytes until the configured retention TTL removes them.
 * Deferred admission shares terminal priority/reserve, excluding the dedicated
 * P0 source-only reserve. */
#define EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_HEX_LEN 64u
#define EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE 65u
#define EDR_STORAGE_QUEUE_P0_DEFERRED_MAX_RETAINED 1024u
#define EDR_STORAGE_QUEUE_P0_DEFERRED_MAX_PAYLOAD_BYTES (512u * 1024u)
EdrError edr_storage_queue_p0_deferred_retain(
    const char key_hex[EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE],
    uint32_t family_mask, const uint8_t *payload_json, size_t payload_len);
/* Durable ownership survives event_queue ACK deletion and covers every
 * deferred state. Returns 0 absent, 1 owned, or -1 on error. */
int edr_storage_queue_p0_deferred_contains(const char *key_hex);
/* Returns 1 with malloc-owned payload, 0 when no due healthy-family row is
 * available, and -1 on error.  Corrupt durable rows are moved to failed while
 * preserving their payload, then selection continues so poison cannot starve
 * later snapshots. */
int edr_storage_queue_p0_deferred_peek(
    uint32_t healthy_family_mask,
    char key_out[EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE],
    uint8_t **payload_out, size_t *payload_len_out, uint32_t *family_out);
/* Atomically hands a replay result to severity-1 event_queue storage and
 * replaces the large snapshot with a completed dedup tombstone.  batch_id and
 * wire must either both be supplied or both be NULL.  A no-wire completion
 * requires a non-empty reason such as policy_denied/governor_suppressed. */
EdrError edr_storage_queue_p0_deferred_complete(
    const char key_hex[EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE],
    const char *batch_id, const uint8_t *wire, size_t wire_len,
    const char *reason);
/* Explicitly terminally isolates a snapshot that cannot be safely replayed.
 * The original payload and digest remain durable for operator diagnosis. */
EdrError edr_storage_queue_p0_deferred_fail(
    const char key_hex[EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE],
    const char *reason);
/* Schedules another replay using durable exponential backoff capped at 60s. */
EdrError edr_storage_queue_p0_deferred_retry(
    const char key_hex[EDR_STORAGE_QUEUE_P0_DEFERRED_KEY_BUFSIZE],
    const char *reason);

/**
 * 持久化一批：payload 为 §6.2 完整 wire（12 字节头 + 体），与 ReportEvents 一致，便于出队补传。
 * compressed: 与传输层一致，仅作记录。
 * severity: ordinary traffic is 0; terminal ownership is 1; P0 source-only
 * capability evidence is 2.  Values 1 and 2 are both sent as high priority,
 * but capacity admission keeps a small lane for value 2 so terminal replay
 * cannot consume the only durable space for a collector/ruleset fail-closed
 * disposition.
 */
#define EDR_STORAGE_QUEUE_SEVERITY_ORDINARY 0
#define EDR_STORAGE_QUEUE_SEVERITY_TERMINAL 1
#define EDR_STORAGE_QUEUE_SEVERITY_P0_SOURCE_ONLY 2
EdrError edr_storage_queue_enqueue(const char *batch_id, const uint8_t *payload,
                                   size_t payload_len, int compressed, int severity);

/* A block-policy action has two terminal audit frames: the source/result and
 * its combined alert.  The intent is committed before execution; an exact
 * replay returns EXISTING and must not perform the action again. */
typedef enum {
  EDR_ENFORCEMENT_TERMINAL_PRECREATE_ERROR = 0,
  EDR_ENFORCEMENT_TERMINAL_PRECREATE_CREATED = 1,
  EDR_ENFORCEMENT_TERMINAL_PRECREATE_EXISTING = 2,
  EDR_ENFORCEMENT_TERMINAL_PRECREATE_CONFLICT = -1,
} EdrEnforcementTerminalPrecreate;

typedef struct {
  uint64_t pending;
  uint64_t backpressure;
  uint64_t failed;
  /* Valid calls while the queue is open. Every durable precreate resolution
   * has one outcome: attempts = created + existing + conflicts + rejected +
   * transaction_failures. `commit_failures` is a subset of the latter.
   * `existing` is an exact terminal replay; callers must not execute again. */
  uint64_t precreate_requests;
  uint64_t precreate_attempts;
  uint64_t precreate_created;
  uint64_t precreate_existing;
  uint64_t precreate_conflicts;
  uint64_t precreate_rejected;
  uint64_t precreate_transaction_failures;
  uint64_t precreate_commit_failures;
  /* A corrupt durable idempotency key matched the persisted owner digest.
   * The row is quarantined and this call resolves
   * as CONFLICT, never CREATED, so the action cannot execute again. */
  uint64_t precreate_metadata_corruption_failures;
  /* Legacy owner metadata was already corrupt before an immutable digest
   * existed. The durable latch blocks precreate rather than treating that
   * unknown owner as absent; zero is healthy and one is fail-closed. */
  uint64_t owner_metadata_unresolved;
  uint64_t outcome_unknown;
  /* Per-frame local holds never imply a remote receipt or action completion. */
  uint64_t policy_held_frames;
  /* Known final outcome and real combined receipt, source retained locally
   * without ACK. Excluded from pending action slots; full bytes remain capped. */
  uint64_t local_retained;
  /* A selected durable frame could not be copied or read for replay because
   * local resources/SQLite were transiently unavailable. The row remains in
   * its pending/ready state and its frame retry counter records the retry. */
  uint64_t replay_selection_transient_failures;
  /* A durable row selected for replay had impossible required metadata
   * (empty idempotency or batch id). It is quarantined by immutable row id so
   * one poison row cannot starve later terminal evidence. */
  uint64_t replay_metadata_corruption_failures;
} EdrEnforcementTerminalJournalMetrics;

/* Logical live bytes are the admission authority. Database, WAL, and SHM
 * sidecars remain diagnostics because SQLite physical files are high-water
 * allocations and cannot safely decide whether an empty queue may accept new
 * evidence. Ordinary events stop before the reserved P0 lane; high-priority
 * evidence may use that lane but never deletes pending ordinary evidence. */
typedef struct {
  uint64_t db_bytes;
  uint64_t wal_bytes;
  uint64_t shm_bytes;
  uint64_t physical_bytes;
  /* Logical retained allocation (all statuses) is the admission authority; physical SQLite
   * files are high-water diagnostics and do not strand an empty queue. */
  uint64_t used_bytes;
  uint64_t retained_nonpending_bytes;
  /* Independent local retention creation classes, not delivery/ACK states.
   * Legacy and unclassified rows remain protected. Version 1 permits only
   * retained records; these counters never authorize expiry or deletion. */
  uint64_t retention_legacy_rows;
  uint64_t retention_legacy_bytes;
  uint64_t retention_local_rows;
  uint64_t retention_local_bytes;
  uint64_t retention_delivery_rows;
  uint64_t retention_delivery_bytes;
  /* Newly created recovery projections. Recovered originals retain their
   * original creation class, including legacy/unclassified protection. */
  uint64_t retention_recovery_rows;
  uint64_t retention_recovery_bytes;
  uint64_t terminal_journal_bytes;
  uint64_t deferred_bytes;
  uint64_t projection_relation_bytes;
  uint64_t recovery_metadata_bytes;
  /* Policy 2 expiry is local disposal, never an ACK. Fixed durable aggregates
   * have constant metadata cost; no per-event tombstones accumulate. */
  uint64_t local_retired_rows;
  uint64_t local_retired_bytes;
  uint64_t local_retention_protected_slices;
  uint64_t local_retention_integrity_failures;
  uint64_t local_retention_typed_rows;
  uint64_t local_retention_unclassified_rows;
  uint32_t local_retention_policy_version;
  uint64_t physical_admission_failures;
  uint64_t physical_available_bytes;
  uint64_t physical_required_bytes;
  uint64_t physical_min_free_bytes;
  uint32_t physical_failure_kind; /* 0=none, 1=low space, 2=observation/configuration error */
  /* Zero means the bounded transactional ledger could not be read. */
  uint32_t ledger_version;
  /* Durable local diagnostics and policy holds retain their original wires. */
  uint64_t local_evidence_rows;
  uint64_t policy_held_rows;
  uint64_t legacy_owner_unacknowledged;
  uint64_t retained_unresolved_rows;
  uint64_t projection_pending_rows;
  uint64_t projection_acked_rows;
  uint64_t max_bytes;
  /* The effective finite limit used the default configuration or ignored an
   * invalid/zero environment override; the diagnostic log names the cause. */
  uint32_t capacity_limit_defaulted;
  uint64_t ordinary_limit_bytes;
  /* `critical_reserve_bytes` is the total excluded from ordinary admission.
   * The two component fields make terminal versus P0 source-only ownership
   * observable to health and capacity tests. */
  uint64_t critical_reserve_bytes;
  uint64_t terminal_reserve_bytes;
  uint64_t p0_source_only_reserve_bytes;
  uint64_t ordinary_rejected;
  uint64_t high_priority_rejected;
  uint64_t p0_source_only_rejected;
  /* Direct edr_storage_queue_enqueue calls only. Exact matching rows are
   * current durable replays, not new admissions:
   * requests = reused + conflicts + admission_attempts;
   * admission_attempts = admitted + capacity_rejected + transaction_failures.
   * A commit failure is a transaction-failure subset. */
  uint64_t enqueue_requests;
  uint64_t enqueue_reused;
  uint64_t enqueue_conflicts;
  uint64_t enqueue_admission_attempts;
  uint64_t enqueue_admitted;
  uint64_t enqueue_capacity_rejected;
  uint64_t enqueue_transaction_failures;
  uint64_t enqueue_commit_failures;
  /* Replay lifecycle counters make every durable handoff stage observable:
   * selected rows either remain pending, are ACK-deleted, or receive an
   * explicit terminal disposition. `sent` counts actual transport calls. */
  uint64_t delivery_selected;
  uint64_t delivery_sent;
  uint64_t delivery_acked;
  uint64_t delivery_receipt_failures;
  uint64_t delivery_requeued;
  uint64_t delivery_failed;
  uint64_t delivery_resource_deferred;
  /* Durable event_queue batch metadata that cannot safely cross SQLite TEXT
   * to the C-string transport boundary is terminally isolated by row id.
   * This is a process-lifetime counter; the row's status/reason is durable. */
  uint64_t event_queue_metadata_corruption_failures;
  /* Retention removes only completed payload-free dedup tombstones and
   * already-confirmed terminal records. Ordinary evidence is retained with a
   * terminal reason; capacity never evicts pending/local/held evidence. */
  uint64_t retention_evicted_rows;
  /* Process-lifetime counts: oversized indivisible owners remain retained;
   * a failed maintenance transaction leaves its owners and cursor unchanged. */
  uint64_t terminal_local_retired_rows;
  uint64_t terminal_local_retired_bytes;
  uint64_t maintenance_oversize_holds;
  uint64_t maintenance_failures;
  uint64_t pending_rows;
  /* Matched P0 snapshots awaiting replay or retained after an explicit unsafe
   * replay decision. Their payload bytes and the metadata-only completed
   * tombstones contribute to used_bytes; only completed tombstones follow the
   * configured retention TTL (72h by default). */
  uint64_t p0_deferred_pending_rows;
  uint64_t p0_deferred_failed_rows;
  uint64_t oldest_pending_created_unix_s;
  uint64_t oldest_pending_age_s;
  /* 10,000 = 100%. Open queues always have a finite nonzero limit; a zero
   * max_bytes before opening does not represent unbounded admission. */
  uint32_t utilization_bps;
  uint32_t accounting_available;
} EdrStorageQueueCapacityMetrics;

EdrEnforcementTerminalPrecreate edr_storage_queue_enforcement_terminal_precreate(
    const char *idempotency_key, const char *source_event_key, const char *rule_id,
    const char *process_generation_key, const char *intent_batch_id, const uint8_t *intent_wire,
    size_t intent_wire_len);
/* Stores both final one-frame BAT1 wires atomically.  It does not enqueue
 * them; callers may use the normal queue for prompt delivery and this journal
 * replays only frames that remain unacknowledged. */
/* Current P0 producer measures a complete local intent before execution.
 * Only the minimized intent bytes are stored; this size reserves both final
 * frame bounds plus local owner metadata without transmitting full commands.
 * The same immutable record/command-facts snapshot must supply final freeze. */
EdrEnforcementTerminalPrecreate edr_storage_queue_enforcement_terminal_precreate_local_source_bound(
    const char *idempotency_key,const char *source_event_key,const char *rule_id,
    const char *process_generation_key,const char *intent_batch_id,const uint8_t *intent_wire,
    size_t intent_wire_len,size_t full_local_intent_len);

EdrError edr_storage_queue_enforcement_terminal_update(
    const char *idempotency_key, const char *source_batch_id, const uint8_t *source_wire,
    size_t source_wire_len, const char *combined_batch_id, const uint8_t *combined_wire,
    size_t combined_wire_len);
/* New P0 terminal owner: source is explicitly local evidence from freeze,
 * never a pending delivery or synthetic ACK. The pre-action reservation must
 * include its bounded metadata. Legacy update/replay never gains this policy. */
EdrError edr_storage_queue_enforcement_terminal_update_local_source(
    const char *idempotency_key, const char *source_batch_id, const uint8_t *source_wire,
    size_t source_wire_len, const char *combined_batch_id, const uint8_t *combined_wire,
    size_t combined_wire_len, const char *source_event_id,
    const EdrStorageQueueLocalEvidenceOwner *owner);
void edr_storage_queue_enforcement_terminal_get_metrics(
    EdrEnforcementTerminalJournalMetrics *out);
void edr_storage_queue_get_capacity_metrics(EdrStorageQueueCapacityMetrics *out);
#ifdef EDR_STORAGE_QUEUE_TESTING
/* Focused SQLite commit-hook injection for tests: aborts the next durable
 * journal COMMIT attempts from inside SQLite itself. */
void edr_storage_queue_test_fail_next_terminal_commits(unsigned count);
/* Aborts the next explicit high-priority queue enqueue COMMIT attempts. */
void edr_storage_queue_test_fail_next_enqueue_commits(unsigned count);
/* Aborts the next queue_meta FULL commits, exercising the same SQLite
 * durable-failure boundary used by P0 source-only recovery. */
void edr_storage_queue_test_fail_next_p0_latch_commits(unsigned count);
/* A successful group FULL commit whose result is lost to the caller. */
void edr_storage_queue_test_fail_next_local_group_results(unsigned count);
/* Aborts the next deferred-match FULL commits, including atomic handoff. */
void edr_storage_queue_test_fail_next_p0_deferred_commits(unsigned count);
void edr_storage_queue_test_fail_next_local_retention_commits(unsigned count);
void edr_storage_queue_test_fail_next_capacity_calibration_commits(unsigned count);
/* One-shot external-SQLite-only test barrier. Must not reenter queue APIs. */
void edr_storage_queue_test_before_source_replay_transaction(void (*callback)(void *), void *user);
void edr_storage_queue_test_set_local_retention_elapsed(uint64_t seconds);
/* Freeze the deferred retry/peek wall clock in Unix seconds; a negative value
 * restores real time. The override is test-only and survives database reopen. */
void edr_storage_queue_test_set_p0_deferred_time(int64_t unix_seconds);
void edr_storage_queue_test_set_delivery_time(int64_t unix_seconds);
/* kind: 0=batch ID copy, 1=payload copy. */
void edr_storage_queue_test_fail_event_alloc(unsigned kind, unsigned failures);
/* Simulates a checked journal ACK statement failure while the normal-row
 * delete is still in the enclosing terminal FULL transaction. */
void edr_storage_queue_test_fail_next_terminal_ack_steps(unsigned count);
/* Fails the next selected terminal-frame copy allocation at each named
 * boundary. It exercises replay selection only; no durable journal content
 * is modified by the injector. */
void edr_storage_queue_test_fail_next_terminal_select_allocations(
    unsigned key_count, unsigned batch_id_count, unsigned wire_count);
/* Forces retention cleanup in a focused SQLite test without waiting for its
 * production one-minute cadence. */
void edr_storage_queue_test_run_cleanup(void);
#endif

uint64_t edr_storage_queue_pending_count(void);
/** Terminal high-priority rows retained for audit rather than deleted. */
uint64_t edr_storage_queue_dead_letter_count(void);

/**
 * 从 SQLite 取 pending 批次，经 HTTP ingest 补传（与 flush 时 ReportEvents 载荷一致）。
 * 在预处理循环中周期性调用；内部节流，失败行保留并增加 retry_count。
 */
void edr_storage_queue_poll_drain(void);

#endif
