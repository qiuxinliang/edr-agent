#ifndef EDR_MANAGED_RANSOM_BAIT_H
#define EDR_MANAGED_RANSOM_BAIT_H

#include <stdint.h>
#include <stddef.h>

#define EDR_BAIT_LOCATIONS_MAX 16u
#define EDR_BAIT_LOCAL_MAPPINGS_MAX 32u
#define EDR_BAIT_LOCATION_ID_MAX 32u
#define EDR_BAIT_LOCATIONS_CAP (EDR_BAIT_LOCATIONS_MAX * (EDR_BAIT_LOCATION_ID_MAX + 1u))
#define EDR_BAIT_INTERVAL_MIN_S 5u
#define EDR_BAIT_INTERVAL_MAX_S 60u
#define EDR_BAIT_INTERVAL_DEFAULT_S 10u

static inline uint32_t edr_bait_check_interval_s(uint32_t configured) {
  return configured >= EDR_BAIT_INTERVAL_MIN_S && configured <= EDR_BAIT_INTERVAL_MAX_S
      ? configured : EDR_BAIT_INTERVAL_DEFAULT_S;
}

static inline int edr_bait_check_due(uint64_t now_ns, uint64_t last_ns, uint32_t configured) {
  return !last_ns || now_ns - last_ns >= (uint64_t)edr_bait_check_interval_s(configured) * 1000000000ULL;
}

static inline int edr_bait_location_id_valid(const char *id, size_t len) {
  if (!id || !len || len > EDR_BAIT_LOCATION_ID_MAX || id[0] < 'a' || id[0] > 'z') return 0;
  for (size_t i = 1; i < len; ++i) {
    char c = id[i];
    if ((c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-') return 0;
  }
  return 1;
}

typedef struct {
  const char *status;
  const char *last_mutation;
  char bait_id[65];
  uint64_t checked_at_ms;
  uint64_t last_trigger_ms;
} EdrManagedRansomBait;

typedef struct {
  char id[EDR_BAIT_LOCATION_ID_MAX + 1u];
  char resolved_path[1024];
  EdrManagedRansomBait bait;
} EdrManagedBaitLocation;

/* Build deterministic local auto-placement mapping (e.g. !00_Finance_Summary.xlsx)
 * for existing writable desktop/docs/projects/public directories when the local
 * administrator has not overridden EDR_MANAGED_RANSOM_BAIT_LOCATIONS. */
int edr_managed_bait_auto_discover_mapping(char *out, size_t out_cap);

/* Thread-safe runtime registry exposing deployed managed bait paths to the
 * real-time Canary detector in behavior_from_slot.c. */
void edr_managed_bait_register_canary_paths(const char *const *paths, size_t count);
int edr_managed_bait_is_active_canary_path(const char *path);

/* Build the deterministic expected template bytes for a target path extension:
 * valid >=64KB .docx / .xlsx / .pdf templates, or legacy plain-text otherwise.
 * Caller frees *out_buf. Returns 0 on success. */
int edr_managed_bait_build_template(const char *path, uint8_t **out_buf, size_t *out_len);

/* The path is an endpoint administrator's local setting. The signed policy
 * can enable the check, but never supplies a filesystem path or file contents. */
void edr_managed_ransom_bait_check(EdrManagedRansomBait *result, const char *path,
                                 const char *state_path, const char *tenant_id,
                                 const char *endpoint_id, uint64_t now_ms);

/* The signed selection contains only opaque IDs. The path mapping comes from
 * the local service environment (or safe auto-discovery) and receipts use the
 * private state directory. */
size_t edr_managed_bait_locations_check(EdrManagedBaitLocation results[EDR_BAIT_LOCATIONS_MAX],
                                       const char *selection, const char *local_mapping,
                                       const char *state_prefix,
                                       const char *tenant_id, const char *endpoint_id, uint64_t now_ms);

/* Safely remove intact self-owned bait files and their .v2 state receipts
 * when ransomware_managed_bait is disabled. Modified/replaced files are
 * never deleted (preserving forensic evidence and user files). */
size_t edr_managed_bait_cleanup_locations(const EdrManagedBaitLocation *locations,
                                          size_t count,
                                          const char *state_prefix,
                                          const char *tenant_id,
                                          const char *endpoint_id);

#endif
