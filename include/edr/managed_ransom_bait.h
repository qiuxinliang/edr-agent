#ifndef EDR_MANAGED_RANSOM_BAIT_H
#define EDR_MANAGED_RANSOM_BAIT_H

#include <stdint.h>
#include <stddef.h>

#define EDR_BAIT_LOCATIONS_MAX 4u
#define EDR_BAIT_LOCAL_MAPPINGS_MAX 16u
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
  EdrManagedRansomBait bait;
} EdrManagedBaitLocation;

/* The path is an endpoint administrator's local setting. The signed policy
 * can enable the check, but never supplies a filesystem path or file contents. */
void edr_managed_ransom_bait_check(EdrManagedRansomBait *result, const char *path,
                                 const char *state_path, const char *tenant_id,
                                 const char *endpoint_id, uint64_t now_ms);

/* The signed selection contains only opaque IDs. The path mapping comes from
 * the local service environment and receipts use the private state directory. */
size_t edr_managed_bait_locations_check(EdrManagedBaitLocation results[EDR_BAIT_LOCATIONS_MAX],
                                       const char *selection, const char *local_mapping,
                                       const char *state_prefix,
                                       const char *tenant_id, const char *endpoint_id, uint64_t now_ms);

#endif
