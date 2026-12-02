#ifndef EDR_MANAGED_RANSOM_BAIT_H
#define EDR_MANAGED_RANSOM_BAIT_H

#include <stdint.h>

typedef struct {
  const char *status;
  const char *last_mutation;
  char bait_id[65];
  uint64_t checked_at_ms;
  uint64_t last_trigger_ms;
} EdrManagedRansomBait;

/* The path is an endpoint administrator's local setting. The signed policy
 * can enable the check, but never supplies a filesystem path or file contents. */
void edr_managed_ransom_bait_check(EdrManagedRansomBait *result, const char *path,
                                 const char *state_path, const char *tenant_id,
                                 const char *endpoint_id, uint64_t now_ms);

#endif
