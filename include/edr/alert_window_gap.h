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

#define EDR_COVERAGE_GAPS_MAX_ROWS 4096u
#define EDR_COVERAGE_GAPS_COMPACT_ROWS 64u
#define EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS 8u
#define EDR_COVERAGE_GAPS_MAX_REPLY_BYTES 1024u

static inline const char *edr_coverage_gap_source(const char *value) {
  static const char *const sources[] = {
      "etw_session", "event_bus", "cache_capacity", "audit_policy", "service_restart",
  };
  if (!value) return NULL;
  for (size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); ++i)
    if (!strcmp(value, sources[i])) return sources[i];
  return NULL;
}

static inline const char *edr_coverage_gap_reason(const char *value) {
  static const char *const reasons[] = {
      "etw_buffer_loss", "consumer_backlog", "disk_pressure_evicted",
      "policy_write_budget", "audit_policy_disabled", "access_denied",
      "agent_restart", "retention_evicted",
  };
  if (!value) return NULL;
  for (size_t i = 0; i < sizeof(reasons) / sizeof(reasons[0]); ++i)
    if (!strcmp(value, reasons[i])) return reasons[i];
  return NULL;
}

static inline const char *edr_coverage_gap_scope_kind(const char *value) {
  static const char *const scopes[] = {"endpoint", "process_generation"};
  if (!value) return NULL;
  for (size_t i = 0; i < sizeof(scopes) / sizeof(scopes[0]); ++i)
    if (!strcmp(value, scopes[i])) return scopes[i];
  return NULL;
}

#endif
