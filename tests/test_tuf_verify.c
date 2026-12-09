#include "edr/tuf_verify.h"
#include "edr/sha256.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  const uint8_t snap_raw[] = "{\"targets\":\"v2\"}";
  const uint8_t tgt_raw[] = "{\"rule_delta\":\"p0_v2\"}";
  const uint8_t artifact[] = "DELTA_RULE_PAYLOAD_BYTES_250KB_SIM";

  EdrTufTimestampMeta ts = { 5ULL, 2000ULL, {0} };
  EdrTufSnapshotMeta snap = { 5ULL, 2000ULL, {0} };
  EdrTufTargetMeta tgt = { 5ULL, 2000ULL, sizeof(artifact) - 1u, {0} };

  assert(edr_sha256_hex(snap_raw, sizeof(snap_raw) - 1u, ts.snapshot_sha256) == 0);
  assert(edr_sha256_hex(tgt_raw, sizeof(tgt_raw) - 1u, snap.targets_sha256) == 0);
  assert(edr_sha256_hex(artifact, sizeof(artifact) - 1u, tgt.expected_sha256) == 0);

  /* 1. Valid bundle passes */
  assert(edr_tuf_verify_bundle(1000ULL, 4ULL, &ts, &snap, snap_raw, sizeof(snap_raw) - 1u,
                               &tgt, tgt_raw, sizeof(tgt_raw) - 1u,
                               artifact, sizeof(artifact) - 1u) == EDR_TUF_OK);

  /* 2. Rollback attack rejected */
  assert(edr_tuf_verify_bundle(1000ULL, 5ULL, &ts, &snap, snap_raw, sizeof(snap_raw) - 1u,
                               &tgt, tgt_raw, sizeof(tgt_raw) - 1u,
                               artifact, sizeof(artifact) - 1u) == EDR_TUF_ERR_ROLLBACK_VERSION);

  /* 3. Indefinite-freeze (expired) rejected */
  assert(edr_tuf_verify_bundle(2500ULL, 4ULL, &ts, &snap, snap_raw, sizeof(snap_raw) - 1u,
                               &tgt, tgt_raw, sizeof(tgt_raw) - 1u,
                               artifact, sizeof(artifact) - 1u) == EDR_TUF_ERR_FREEZE_EXPIRED);

  /* 4. Mix-and-match rejected */
  const uint8_t bad_tgt[] = "{\"rule_delta\":\"forged\"}";
  assert(edr_tuf_verify_bundle(1000ULL, 4ULL, &ts, &snap, snap_raw, sizeof(snap_raw) - 1u,
                               &tgt, bad_tgt, sizeof(bad_tgt) - 1u,
                               artifact, sizeof(artifact) - 1u) == EDR_TUF_ERR_MIX_AND_MATCH);

  /* 5. Endless-data rejected */
  assert(edr_tuf_verify_bundle(1000ULL, 4ULL, &ts, &snap, snap_raw, sizeof(snap_raw) - 1u,
                               &tgt, tgt_raw, sizeof(tgt_raw) - 1u,
                               artifact, sizeof(artifact)) == EDR_TUF_ERR_ENDLESS_DATA);

  /* 6. 60-second rollback probation guard */
  EdrTufRollbackGuard guard;
  edr_tuf_rollback_init(&guard, 4ULL, "aaaa");
  edr_tuf_rollback_stage_new(&guard, 5ULL, tgt.expected_sha256, 1000ULL);
  assert(guard.in_probation && guard.active_version == 5ULL);
  /* Unhealthy at +15s triggers immediate rollback to v4 */
  assert(edr_tuf_rollback_on_health_tick(&guard, 1015ULL, false) == true);
  assert(!guard.in_probation && guard.active_version == 4ULL && guard.rollback_count == 1u);

  /* Healthy for 60s commits v6 */
  edr_tuf_rollback_stage_new(&guard, 6ULL, tgt.expected_sha256, 2000ULL);
  assert(edr_tuf_rollback_on_health_tick(&guard, 2060ULL, true) == false);
  assert(!guard.in_probation && guard.active_version == 6ULL);

  printf("PASS: test_tuf_verify\n");
  return 0;
}
