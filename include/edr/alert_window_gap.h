#ifndef EDR_ALERT_WINDOW_GAP_H
#define EDR_ALERT_WINDOW_GAP_H

#include <string.h>

/* Only well-known persisted window reasons may cross the receipt boundary.
 * Return a constant (never the database text or a pointer borrowed from it). */
static inline const char *edr_window_gap_detail(const char *value) {
  static const char *const reasons[] = {
      "activation_gap", "invalid_window_bounds", "invalid_window_metadata",
      "legacy_activation_gap", "legacy_window_expired", "live_generation_unverified",
      "monotonic_clock_reset", "parent_generation_unresolved", "process_generation_unresolved",
      "restart_after_window", "service_restart_gap", "window_capacity_replaced",
  };
  if (!value) return NULL;
  for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i)
    if (!strcmp(value, reasons[i])) return reasons[i];
  return NULL;
}

#endif
