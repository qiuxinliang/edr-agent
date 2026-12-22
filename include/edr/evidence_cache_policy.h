#ifndef EDR_EVIDENCE_CACHE_POLICY_H
#define EDR_EVIDENCE_CACHE_POLICY_H

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

/* Optional signed policy. Defaults reproduce the existing cache decisions.
 * Coalescing can be narrowed or disabled, never extended across transactions. */
#define EDR_ORDINARY_WRITE_MAX_MS 250u
typedef struct {
  bool configured;
  bool include_runtime_writes;
  bool include_system_dll;
  bool ordinary_dedup;
  uint32_t file_write_coalesce_ms;
} EdrEvidenceCachePolicy;

#define EDR_EVIDENCE_CACHE_POLICY_DEFAULT {false, false, false, true, EDR_ORDINARY_WRITE_MAX_MS}

typedef struct {
  bool ordinary_history;
  bool ordinary_history_configured;
  char ordinary_history_engine[16];
  bool ordinary_history_engine_configured;
  bool evidence_owner_ranges;
  bool evidence_owner_ranges_configured;
  bool evidence_field_encrypt;
  bool evidence_field_encrypt_configured;
  bool p0_post_script_cas;
  bool p0_post_script_cas_configured;
  bool baseline_sidecar_encrypt;
  bool baseline_sidecar_encrypt_configured;
  bool compress_owner_manifests;
  bool compress_owner_manifests_configured;
} EdrOfflineStorageOptions;

#define EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT \
  {false, false, "", false, false, false, false, false, false, false, false, false, false, false}

typedef struct {
  EdrEvidenceCachePolicy policy;
  const char *ordinary_history; /* Fixed local state name, never a filename. */
} EdrEvidenceCachePolicyReceipt;

static inline int edr_evidence_cache_history_valid(const char *state) {
  return state && (!strcmp(state, "disabled") || !strcmp(state, "open") ||
                   !strcmp(state, "idle") || !strcmp(state, "unavailable"));
}

#endif
