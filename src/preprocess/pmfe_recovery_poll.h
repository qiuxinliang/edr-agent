#ifndef EDR_PMFE_RECOVERY_POLL_H
#define EDR_PMFE_RECOVERY_POLL_H

#include "edr/types.h"

/* One preprocess worker owns the timestamp. Only coalesce empty turns,
 * for at most the shorter existing bus idle wait. Never throttle a lease,
 * handoff, startup, stop or a clock discontinuity. */
static inline int pmfe_recovery_due(uint64_t idle_ns, uint64_t now_ns, int stopping) {
  return stopping || !idle_ns || now_ns < idle_ns ||
         now_ns - idle_ns >= UINT64_C(10000000);
}

/* The associated scan and result producers run on this same worker. */
static inline int pmfe_recovery_input(EdrEventType type) {
  return type == EDR_EVENT_PROTOCOL_SHELLCODE || type == EDR_EVENT_PMFE_SCAN_RESULT;
}

#endif
