#ifndef EDR_COMMAND_STATE_H
#define EDR_COMMAND_STATE_H

#include "edr/command.h"
#include "edr/egress_request_policy.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_COMMAND_STATE_DETAIL_CAP 16384u
/* Includes escaping, authorization and additive owner-capacity metadata. */
#define EDR_COMMAND_STATE_SERIALIZED_RECORD_CAP (EDR_COMMAND_STATE_DETAIL_CAP * 2u + 2u + 16384u + 16384u + 192u)
#define EDR_COMMAND_STATE_DEFAULT_OWNER_BUDGET_BYTES (300ULL * 2ULL * EDR_COMMAND_STATE_SERIALIZED_RECORD_CAP)

/* Called after verified remote admission or the bounded local response grant. */
int edr_command_result_bind_contract(EdrCommandResultAuthorization *authority,
    const uint8_t *payload, size_t payload_len, int64_t issued_unix_ms);
/* Trusted in-process ransomware admission only. Never call for transport input.
 * Grants only the matching typed response, not queries, files or diagnostics. */
int edr_command_result_bind_local_ransom(EdrSoarCommandMeta *meta,
    const char *command_id, const char *command_type,
    const uint8_t *payload, size_t payload_len,
    const char *tenant_id, const char *endpoint_id);
/* Producer and final guard share this projection; no durable bytes are edited. */
int edr_command_result_project_detail(const EdrCommandResultAuthorization *authority,
    const char *command_type, int execution_status, int exit_code,
    const char *detail, char *out, size_t out_cap);

typedef struct EdrCommandStateRecord {
  char command_id[128];
  char command_type[64];
  char idempotency_key[512];
  char response_status[32];
  int execution_status;
  int exit_code;
  int retry_count;
  int final_record;
  int report_pending;
  int report_policy_held;
  char report_policy_version[64];
  uint32_t report_attempts;
  int64_t report_last_failure_unix_ms;
  int64_t report_next_retry_unix_ms;
  char report_last_error[128];
  int64_t updated_unix_ms;
  int64_t result_finished_unix_ms;
  char agent_boot_id[64];
  int process_id;
  char soar_correlation_id[128];
  char playbook_run_id[128];
  char playbook_step_id[128];
  char artifacts[1024];
  char detail[EDR_COMMAND_STATE_DETAIL_CAP];
  EdrCommandResultAuthorization result_authorization;
} EdrCommandStateRecord;

typedef struct EdrCommandInboxRecord {
  char command_id[128];
  char command_type[64];
  EdrSoarCommandMeta meta;
  uint8_t *payload;
  size_t payload_len;
  int64_t received_unix_ms;
} EdrCommandInboxRecord;

typedef int (*EdrCommandInboxFilter)(const char *command_type, void *user);

/* Durable receipt ACK retry record. An ACK is delivery bookkeeping only: a
 * failed ACK must never undo a locally persisted command or its execution. */
typedef struct EdrControlAckRecord {
  char command_id[128];
  char transport[96];
  int64_t last_seq;
  uint32_t attempts;
  int64_t first_failure_unix_ms;
  int64_t last_failure_unix_ms;
  int64_t next_retry_unix_ms;
} EdrControlAckRecord;

typedef struct EdrControlAckScanStats {
  size_t scanned_entry_count;
  size_t selected_due_count;
  size_t pending_record_count_observed;
  int traversal_complete;
  int traversal_error;
  int64_t earliest_retry_unix_ms_observed;
} EdrControlAckScanStats;

typedef struct EdrCommandStateQuarantineStats {
  uint64_t inbox_record_count;
  uint64_t ack_record_count;
  uint64_t move_failure_count;
  int64_t last_quarantine_unix_ms;
  char last_record_kind[32];
  char last_reason[96];
} EdrCommandStateQuarantineStats;

/* Independent JSONL owner admission budget; legacy bytes are protected and
 * reported separately. This does not change the soft compaction target. */
typedef struct EdrCommandStateCapacityStats {
  uint64_t budget_bytes, new_record_bytes, legacy_bytes, reserved_bytes, protected_floor_bytes;
  uint64_t reserved_owner_count, update_headroom_bytes, admission_rejected, persistence_failed, calibrations;
  uint64_t record_count, reserved_record_slots;
  uint64_t artifact_reserved_bytes;
  char last_error[96];
} EdrCommandStateCapacityStats;
int edr_command_state_get_capacity_stats(EdrCommandStateCapacityStats *out);
/* Installer preflight: validate existing owner/parent ACLs; never repair them,
 * create parent directories or rewrite/compact the owner. Only the normal lock
 * metadata may be created/secured. Windows queues one lock request within a
 * 1000 ms monotonic admission budget. A timed-out request is cancelled and
 * completion confirmed; a late grant is released without reading the owner.
 * Unlock completion is checked before success. The explicit preflight CLI has
 * a separate 15 s operation watchdog for acquisition, cleanup and accounting;
 * this is not a hard real-time guarantee about kernel I/O or scheduling.
 * On failure, out->last_error is a fixed local reason. Granted-expired means
 * the final admission check found an acquired lock too late; it does not
 * identify when the kernel granted the lock. */
enum {
  EDR_COMMAND_STATE_INVENTORY_LOCK_TIMEOUT = -2,
  EDR_COMMAND_STATE_INVENTORY_LOCK_GRANTED_EXPIRED = -3,
  EDR_COMMAND_STATE_INVENTORY_DEADLINE_BEFORE_REQUEST = -4
};
int edr_command_state_read_capacity_inventory(EdrCommandStateCapacityStats *out);

/* One bounded artifact per existing command owner. Unknown historical files
 * are never adopted. Publishing is frozen only after the writer closes and
 * hashes its staging file; collecting after a crash remains protected. */
typedef struct EdrCommandArtifactStage {
  char command_id[128], command_type[64];
  char artifact[1024], staging[1032], workspace[1024], sha256[65];
  char directory_identity[65];
  EdrSoarCommandMeta meta;
  uint64_t peak_bytes;
  int phase; /* 1 collecting, 2 publishing; 0 no active reservation */
  int interrupted; /* different service instance; writer termination unknown */
} EdrCommandArtifactStage;
int edr_command_state_artifact_begin(const EdrCommandArtifactStage *stage);
int edr_command_state_artifact_ready(const char *command_id,const char *sha256);
int edr_command_state_artifact_ready_at(const char *command_id,const char *sha256,const char *directory_identity);
/* Only the original live producer, after its writer has stopped. No deletion. */
int edr_command_state_artifact_abandon(const char *command_id);
/* Existing outbox poll budget only; no new directory walk. cursor is reset by
 * caller after 0. Returns 1 publishing or interrupted collecting owner,
 * 0 end, -1 unavailable. */
int edr_command_state_artifact_next(size_t *cursor,EdrCommandArtifactStage *out);
int edr_command_state_artifact_meta(const char *command_id,const char *command_type,EdrSoarCommandMeta *out);
/* Handoff runs only for the exact frozen phase2 owner while its existing file
 * lock protects credit through durable publication and phase3. The callback
 * must not reenter command-state APIs; failure retains phase2 and its credit. */
int edr_command_state_artifact_handoff(const EdrCommandArtifactStage *stage,
    int (*publish)(const EdrCommandArtifactStage *frozen, uint64_t credit));
int edr_command_state_artifact_mark_interrupted(const char *command_id);

enum {
  EDR_COMMAND_STATE_BEGIN_ERROR = -1,
  EDR_COMMAND_STATE_BEGIN_READY = 0,
  EDR_COMMAND_STATE_BEGIN_DUP_FINAL = 1,
  EDR_COMMAND_STATE_BEGIN_DUP_RUNNING = 2,
  EDR_COMMAND_STATE_BEGIN_REPLAY_BLOCKED = 3,
};

enum {
  EDR_COMMAND_STATE_CANCEL_ERROR = -1,
  EDR_COMMAND_STATE_CANCEL_NOT_FOUND = 0,
  EDR_COMMAND_STATE_CANCEL_REQUESTED = 1,
  EDR_COMMAND_STATE_CANCEL_ALREADY_FINAL = 2,
};

/* Read-only duplicate check before any terminal-producing admission failure.
 * 1=existing terminal, 0=absent, -1=unreadable protected state. */
int edr_command_state_has_final(const char *command_id,const EdrSoarCommandMeta *meta);
int edr_command_state_begin(const char *command_id, const char *command_type,
                            const EdrSoarCommandMeta *meta, int *out_retry_count,
                            EdrCommandStateRecord *out_duplicate);

int edr_command_state_replay_begin(const char *command_id, const char *command_type,
                                   const EdrSoarCommandMeta *meta, int *out_retry_count,
                                   EdrCommandStateRecord *out_duplicate);
int edr_command_state_replay_begin_policy(const char *command_id, const char *command_type,
                                          const EdrSoarCommandMeta *meta,
                                          int allow_replay_after_start,
                                          int *out_retry_count,
                                          EdrCommandStateRecord *out_duplicate);

int edr_command_state_finish(const char *command_id, const char *command_type,
                             const EdrSoarCommandMeta *meta, const char *response_status,
                             int execution_status, int exit_code, const char *detail,
                             const char *artifacts, int report_pending);

/* For queued forensic handoff: 0=new terminal commit, 1=identical durable final,
 * -1=I/O failure, -2=conflicting final. Duplicates preserve ACK/retry state. */
int edr_command_state_finish_once(const char *command_id, const char *command_type,
    const EdrSoarCommandMeta *meta, const char *response_status, int execution_status,
    int exit_code, const char *detail, const char *artifacts, int report_pending);

int edr_command_state_store_inbox(const char *command_id, const char *command_type,
                                  const uint8_t *payload, size_t payload_len,
                                  const EdrSoarCommandMeta *meta);
int edr_command_state_collect_inbox(EdrCommandInboxRecord *out, size_t cap);
int edr_command_state_collect_inbox_filtered(EdrCommandInboxRecord *out, size_t cap,
                                             EdrCommandInboxFilter filter, void *user);
size_t edr_command_state_count_inbox(void);
void edr_command_state_delete_inbox(const char *command_id);
void edr_command_state_free_inbox_record(EdrCommandInboxRecord *record);

int edr_command_state_request_cancel(const char *command_id,
                                     EdrCommandStateRecord *out_target);

int edr_command_state_upsert_pending_ack(const EdrControlAckRecord *record);
int edr_command_state_collect_pending_acks(EdrControlAckRecord *out, size_t cap);
/* Advances a process-lifetime fair directory cursor by at most scan_budget
 * entries and returns only due records, capped independently by out_cap.
 * pending_record_count_observed is the cumulative valid-record count for the
 * current traversal. When traversal_complete is true it describes one fully
 * observed pass, not an atomic snapshot across concurrent record mutations.
 * I/O/read uncertainty sets traversal_error and never publishes a completed
 * zero-count pass. */
int edr_command_state_collect_due_pending_acks(
    EdrControlAckRecord *out, size_t out_cap, int64_t now_unix_ms,
    size_t scan_budget, EdrControlAckScanStats *out_stats);
void edr_command_state_delete_pending_ack(const char *command_id);
void edr_command_state_get_quarantine_stats(EdrCommandStateQuarantineStats *out_stats);

int edr_command_state_collect_pending(EdrCommandStateRecord *out, size_t cap);
typedef int (*EdrCommandResultSelector)(const EdrCommandStateRecord *record);
int edr_command_state_collect_pending_filtered(EdrCommandStateRecord *out, size_t cap,
                                               EdrCommandResultSelector selector);
/* Final egress guard: 1 exact durable terminal and task scope, 0 denied,
 * EDR_EGRESS_AUTHORIZATION_EXPIRED or EDR_EGRESS_LOCAL_STATE_FAILURE. */
int edr_command_state_result_authorized(const char *tenant_id, const char *endpoint_id,
                                        const void *body, size_t len);
int edr_command_state_mark_report_retry(const EdrCommandStateRecord *record,
                                        const char *error,
                                        int64_t next_retry_unix_ms);
int edr_command_state_mark_reported(const EdrCommandStateRecord *record);
/* A permanent HTTP/API rejection is retained locally for audit but no longer
 * retried, preventing a malformed terminal result from amplifying traffic. */
/* Verified external renewal command only; does not change execution or result
 * bytes. 0=durable update, DENIED=scope/hash/replay mismatch, -5=local I/O. */
int edr_command_state_renew_delivery(const char *renewal_id, const uint8_t *payload,
    size_t payload_len, const EdrSoarCommandMeta *verified_meta);
int edr_command_state_task_scope(const char *command_id, EdrEgressTaskScope *out);
int edr_command_state_mark_report_held(const EdrCommandStateRecord *record, const char *error);
int edr_command_state_mark_report_rejected(const EdrCommandStateRecord *record,
                                           const char *error);
void edr_command_state_compact_if_needed(void);

#ifdef __cplusplus
}
#endif

#endif
