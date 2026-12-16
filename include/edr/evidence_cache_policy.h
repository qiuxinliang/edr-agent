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
  EdrEvidenceCachePolicy policy;
  const char *ordinary_history; /* Fixed local state name, never a filename. */
} EdrEvidenceCachePolicyReceipt;

static inline int edr_evidence_cache_history_valid(const char *state) {
  return state && (!strcmp(state, "disabled") || !strcmp(state, "open") ||
                   !strcmp(state, "idle") || !strcmp(state, "unavailable"));
}

#endif
