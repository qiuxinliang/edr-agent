#include "edr/tuf_verify.h"
#include "edr/sha256.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static bool hex_equal_ci(const char *a, const char *b) {
  if (!a || !b) return false;
  for (size_t i = 0; i < 64u; i++) {
    if (a[i] == '\0' || b[i] == '\0') return false;
    if (tolower((unsigned char)a[i]) != tolower((unsigned char)b[i])) return false;
  }
  return a[64] == '\0' && b[64] == '\0';
}

EdrTufStatus edr_tuf_verify_bundle(
    uint64_t now_unix_sec,
    uint64_t last_accepted_ts_version,
    const EdrTufTimestampMeta *ts,
    const EdrTufSnapshotMeta *snap,
    const uint8_t *snap_raw, size_t snap_raw_len,
    const EdrTufTargetMeta *tgt,
    const uint8_t *tgt_raw, size_t tgt_raw_len,
    const uint8_t *artifact, size_t artifact_len) {
  if (!ts || !snap || !snap_raw || !tgt || !tgt_raw || (!artifact && artifact_len > 0u)) {
    return EDR_TUF_ERR_INVALID_ARG;
  }
  /* 1. Indefinite-freeze defense */
  if (now_unix_sec >= ts->expires_unix_sec ||
      now_unix_sec >= snap->expires_unix_sec ||
      now_unix_sec >= tgt->expires_unix_sec) {
    return EDR_TUF_ERR_FREEZE_EXPIRED;
  }
  /* 2. Rollback defense (strictly monotonic timestamp version) */
  if (ts->version <= last_accepted_ts_version) {
    return EDR_TUF_ERR_ROLLBACK_VERSION;
  }
  /* 3. Mix-and-match defense: timestamp -> snapshot -> targets */
  char snap_hex[65];
  if (edr_sha256_hex(snap_raw, snap_raw_len, snap_hex) != 0 ||
      !hex_equal_ci(snap_hex, ts->snapshot_sha256)) {
    return EDR_TUF_ERR_MIX_AND_MATCH;
  }
  char tgt_hex[65];
  if (edr_sha256_hex(tgt_raw, tgt_raw_len, tgt_hex) != 0 ||
      !hex_equal_ci(tgt_hex, snap->targets_sha256)) {
    return EDR_TUF_ERR_MIX_AND_MATCH;
  }
  /* 4. Endless-data defense: exact length and hard cap */
  if (artifact_len > EDR_TUF_MAX_DELTA_BYTES || artifact_len != tgt->expected_length) {
    return EDR_TUF_ERR_ENDLESS_DATA;
  }
  /* 5. Artifact integrity defense */
  char art_hex[65];
  if (edr_sha256_hex(artifact ? artifact : (const uint8_t *)"", artifact_len, art_hex) != 0 ||
      !hex_equal_ci(art_hex, tgt->expected_sha256)) {
    return EDR_TUF_ERR_ARTIFACT_DIGEST;
  }
  return EDR_TUF_OK;
}

void edr_tuf_rollback_init(EdrTufRollbackGuard *g, uint64_t initial_version, const char *initial_sha256) {
  if (!g) return;
  memset(g, 0, sizeof(*g));
  g->active_version = initial_version;
  snprintf(g->active_sha256, sizeof(g->active_sha256), "%s", initial_sha256 ? initial_sha256 : "");
}

void edr_tuf_rollback_stage_new(EdrTufRollbackGuard *g, uint64_t new_version, const char *new_sha256, uint64_t now_sec) {
  if (!g) return;
  g->previous_version = g->active_version;
  memcpy(g->previous_sha256, g->active_sha256, sizeof(g->previous_sha256));
  g->active_version = new_version;
  snprintf(g->active_sha256, sizeof(g->active_sha256), "%s", new_sha256 ? new_sha256 : "");
  g->probation_started_sec = now_sec;
  g->in_probation = true;
}

bool edr_tuf_rollback_on_health_tick(EdrTufRollbackGuard *g, uint64_t now_sec, bool healthy) {
  if (!g || !g->in_probation) return false;
  if (!healthy) {
    /* Immediate safe rollback to previous known-good bundle within 60s window */
    g->active_version = g->previous_version;
    memcpy(g->active_sha256, g->previous_sha256, sizeof(g->active_sha256));
    g->in_probation = false;
    g->rollback_count++;
    return true;
  }
  if (now_sec >= g->probation_started_sec &&
      (now_sec - g->probation_started_sec) >= EDR_TUF_ROLLBACK_WINDOW_SEC) {
    g->in_probation = false; /* Committed after 60s healthy probation */
  }
  return false;
}
