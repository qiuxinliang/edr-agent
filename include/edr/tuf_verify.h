#ifndef EDR_TUF_VERIFY_H
#define EDR_TUF_VERIFY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_TUF_MAX_DELTA_BYTES (2u * 1024u * 1024u) /* 2 MiB hard endless-data cap */
#define EDR_TUF_ROLLBACK_WINDOW_SEC 60ULL

typedef enum {
  EDR_TUF_OK = 0,
  EDR_TUF_ERR_INVALID_ARG = -1,
  EDR_TUF_ERR_FREEZE_EXPIRED = -2,
  EDR_TUF_ERR_ROLLBACK_VERSION = -3,
  EDR_TUF_ERR_MIX_AND_MATCH = -4,
  EDR_TUF_ERR_ENDLESS_DATA = -5,
  EDR_TUF_ERR_ARTIFACT_DIGEST = -6
} EdrTufStatus;

typedef struct {
  uint64_t version;
  uint64_t expires_unix_sec;
  char snapshot_sha256[65];
} EdrTufTimestampMeta;

typedef struct {
  uint64_t version;
  uint64_t expires_unix_sec;
  char targets_sha256[65];
} EdrTufSnapshotMeta;

typedef struct {
  uint64_t version;
  uint64_t expires_unix_sec;
  size_t expected_length;
  char expected_sha256[65];
} EdrTufTargetMeta;

/* Verifies timestamp -> snapshot -> targets -> artifact chain against
 * freeze, rollback, mix-and-match, endless-data, and tamper attacks. */
EdrTufStatus edr_tuf_verify_bundle(
    uint64_t now_unix_sec,
    uint64_t last_accepted_ts_version,
    const EdrTufTimestampMeta *ts,
    const EdrTufSnapshotMeta *snap,
    const uint8_t *snap_raw, size_t snap_raw_len,
    const EdrTufTargetMeta *tgt,
    const uint8_t *tgt_raw, size_t tgt_raw_len,
    const uint8_t *artifact, size_t artifact_len);

/* 60-second safe rollback probation guard for rule / cohort-prior delta updates. */
typedef struct {
  uint64_t active_version;
  char active_sha256[65];
  uint64_t previous_version;
  char previous_sha256[65];
  uint64_t probation_started_sec;
  bool in_probation;
  uint32_t rollback_count;
} EdrTufRollbackGuard;

void edr_tuf_rollback_init(EdrTufRollbackGuard *g, uint64_t initial_version, const char *initial_sha256);
void edr_tuf_rollback_stage_new(EdrTufRollbackGuard *g, uint64_t new_version, const char *new_sha256, uint64_t now_sec);
bool edr_tuf_rollback_on_health_tick(EdrTufRollbackGuard *g, uint64_t now_sec, bool healthy);

#ifdef __cplusplus
}
#endif

#endif /* EDR_TUF_VERIFY_H */
