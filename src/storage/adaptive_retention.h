#ifndef EDR_STORAGE_ADAPTIVE_RETENTION_H
#define EDR_STORAGE_ADAPTIVE_RETENTION_H

/* Budget-driven adaptive retention control law for local evidence cache.
 *
 * Pure RAM state (zero DB schema / user_version changes). Restart cleanly
 * reverts to the configured ceiling (H_max) with a 60 active-minute cold-start.
 *
 * Guardrails:
 * - Operates ONLY on net_live_bytes = (page_count - freelist_count) * page_size
 *   (never physical file size, never adding wal_bytes on top of page_count).
 * - Hard floor H_min >= 24h, hard ceiling H_max <= min(selected_hours, 720h).
 * - Hysteresis band: tighten >= 80% B, relax <= 50% B, target default 60% B.
 * - Requires bounded reclaimable class=1 net-byte probe >= 5% B before tighten;
 *   probe timeout fails closed (no shrink).
 * - Cold-start 60 active minutes; cooldown 30 active minutes between changes;
 *   max step +/-25% per cooldown.
 */

#include <stdint.h>
#include <string.h>

#define EDR_AR_HARD_MIN_HOURS        24u
#define EDR_AR_HARD_MAX_HOURS        720u
#define EDR_AR_DEFAULT_TARGET_BPS    6000u
#define EDR_AR_MIN_TARGET_BPS        4000u
#define EDR_AR_MAX_TARGET_BPS        7500u
#define EDR_AR_TIGHTEN_BPS           8000u
#define EDR_AR_RELAX_BPS             5000u
#define EDR_AR_MIN_YIELD_BPS         500u
#define EDR_AR_COLD_START_ACTIVE_MS  3600000ULL
#define EDR_AR_COOLDOWN_ACTIVE_MS    1800000ULL
#define EDR_AR_EWMA_BUCKET_MS        900000ULL
#define EDR_AR_EWMA_ALPHA_PCT        15ULL
#define EDR_AR_MAX_STEP_DIV          4u /* 25% */
#define EDR_AR_PROBE_MAX_CANDIDATES  2048u
#define EDR_AR_PROBE_DEADLINE_NS     10000000ULL /* 10 ms */

typedef enum {
  EDR_AR_ACTION_NONE = 0,
  EDR_AR_ACTION_TIGHTEN = 1,
  EDR_AR_ACTION_RELAX = 2,
  EDR_AR_ACTION_SKIPPED_LOW_YIELD = 3,
  EDR_AR_ACTION_SKIPPED_COOLDOWN = 4,
  EDR_AR_ACTION_SKIPPED_PROBE_TIMEOUT = 5,
  EDR_AR_ACTION_SKIPPED_COLD_START = 6
} EdrAdaptiveRetentionAction;

typedef enum {
  EDR_AR_REASON_DISABLED = 0,
  EDR_AR_REASON_COLD_START = 1,
  EDR_AR_REASON_WITHIN_HYSTERESIS_BAND = 2,
  EDR_AR_REASON_HIGH_UTILIZATION_TIGHTEN = 3,
  EDR_AR_REASON_LOW_UTILIZATION_RELAX = 4,
  EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR = 5,
  EDR_AR_REASON_COOLDOWN_ACTIVE = 6,
  EDR_AR_REASON_PROBE_TIMEOUT = 7,
  EDR_AR_REASON_AT_MIN_FLOOR = 8,
  EDR_AR_REASON_AT_MAX_CEILING = 9
} EdrAdaptiveRetentionReason;

typedef struct {
  uint8_t enabled;
  uint32_t min_hours;
  uint32_t max_hours;              /* 0 derives from configured retention_hours */
  uint32_t target_utilization_bps; /* 0 defaults to 6000 bps (60%) */
} EdrAdaptiveRetentionConfig;

typedef struct {
  EdrAdaptiveRetentionConfig cfg;
  uint32_t min_hours;
  uint32_t max_hours;
  uint32_t effective_recent_hours;
  uint64_t ewma_ingest_bph;
  uint64_t last_bucket_active_ms;
  uint64_t last_bucket_session_bytes;
  uint64_t last_change_active_ms;
  uint8_t has_changed_once;
  uint64_t last_net_live_bytes;
  uint64_t last_freelist_bytes;
  uint64_t last_reclaimable_bytes;
  uint64_t last_budget_bytes;
  EdrAdaptiveRetentionAction last_action;
  EdrAdaptiveRetentionReason last_reason;
} EdrAdaptiveRetentionState;

static inline const char *edr_ar_action_str(uint32_t action) {
  switch ((EdrAdaptiveRetentionAction)action) {
    case EDR_AR_ACTION_TIGHTEN:               return "tighten";
    case EDR_AR_ACTION_RELAX:                 return "relax";
    case EDR_AR_ACTION_SKIPPED_LOW_YIELD:     return "skipped_low_yield";
    case EDR_AR_ACTION_SKIPPED_COOLDOWN:      return "skipped_cooldown";
    case EDR_AR_ACTION_SKIPPED_PROBE_TIMEOUT: return "skipped_probe_timeout";
    case EDR_AR_ACTION_SKIPPED_COLD_START:    return "skipped_cold_start";
    case EDR_AR_ACTION_NONE:
    default:                                  return "none";
  }
}

static inline const char *edr_ar_reason_str(uint32_t reason) {
  switch ((EdrAdaptiveRetentionReason)reason) {
    case EDR_AR_REASON_COLD_START:               return "cold_start";
    case EDR_AR_REASON_WITHIN_HYSTERESIS_BAND:   return "within_hysteresis_band";
    case EDR_AR_REASON_HIGH_UTILIZATION_TIGHTEN: return "high_utilization_tighten";
    case EDR_AR_REASON_LOW_UTILIZATION_RELAX:    return "low_utilization_relax";
    case EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR:  return "reclaimable_below_floor";
    case EDR_AR_REASON_COOLDOWN_ACTIVE:          return "cooldown_active";
    case EDR_AR_REASON_PROBE_TIMEOUT:            return "probe_timeout";
    case EDR_AR_REASON_AT_MIN_FLOOR:             return "at_min_floor";
    case EDR_AR_REASON_AT_MAX_CEILING:           return "at_max_ceiling";
    case EDR_AR_REASON_DISABLED:
    default:                                     return "disabled";
  }
}

static inline uint32_t edr_ar_utilization_bps(uint64_t live_bytes, uint64_t budget_bytes) {
  if (budget_bytes == 0ULL) return 0u;
  if (live_bytes >= budget_bytes) {
    uint64_t whole = live_bytes / budget_bytes;
    if (whole >= 100ULL) return 1000000u;
    uint64_t rem = live_bytes % budget_bytes;
    uint64_t bps = whole * 10000ULL + (rem <= UINT64_MAX / 10000ULL
        ? (rem * 10000ULL) / budget_bytes
        : (rem / (budget_bytes / 10000ULL ? budget_bytes / 10000ULL : 1ULL)));
    return bps > 1000000ULL ? 1000000u : (uint32_t)bps;
  }
  uint64_t bps = live_bytes <= UINT64_MAX / 10000ULL
      ? (live_bytes * 10000ULL) / budget_bytes
      : (live_bytes / (budget_bytes / 10000ULL ? budget_bytes / 10000ULL : 1ULL));
  return bps > 1000000ULL ? 1000000u : (uint32_t)bps;
}

static inline uint64_t edr_ar_bps_of_budget(uint64_t budget_bytes, uint32_t bps) {
  return (budget_bytes / 10000ULL) * (uint64_t)bps +
         ((budget_bytes % 10000ULL) * (uint64_t)bps) / 10000ULL;
}

static inline void edr_ar_resolve_bounds(const EdrAdaptiveRetentionConfig *cfg,
                                         uint32_t configured_recent_hours,
                                         uint32_t selected_hours,
                                         uint32_t *out_min,
                                         uint32_t *out_max,
                                         uint32_t *out_target_bps) {
  uint32_t ceiling = selected_hours ? selected_hours : configured_recent_hours;
  if (ceiling > EDR_AR_HARD_MAX_HOURS) ceiling = EDR_AR_HARD_MAX_HOURS;
  if (ceiling == 0u) ceiling = EDR_AR_HARD_MIN_HOURS;

  uint32_t max_h = (cfg && cfg->max_hours) ? cfg->max_hours : configured_recent_hours;
  if (max_h > ceiling) max_h = ceiling;
  if (max_h == 0u) max_h = ceiling;

  uint32_t min_h = (cfg && cfg->min_hours) ? cfg->min_hours : EDR_AR_HARD_MIN_HOURS;
  if (min_h < EDR_AR_HARD_MIN_HOURS) min_h = EDR_AR_HARD_MIN_HOURS;
  if (min_h > max_h) min_h = max_h;

  uint32_t target = (cfg && cfg->target_utilization_bps)
      ? cfg->target_utilization_bps : EDR_AR_DEFAULT_TARGET_BPS;
  if (target < EDR_AR_MIN_TARGET_BPS) target = EDR_AR_MIN_TARGET_BPS;
  if (target > EDR_AR_MAX_TARGET_BPS) target = EDR_AR_MAX_TARGET_BPS;

  if (out_min) *out_min = min_h;
  if (out_max) *out_max = max_h;
  if (out_target_bps) *out_target_bps = target;
}

static inline void edr_ar_reset(EdrAdaptiveRetentionState *st,
                                const EdrAdaptiveRetentionConfig *cfg,
                                uint32_t configured_recent_hours,
                                uint32_t selected_hours) {
  if (!st) return;
  memset(st, 0, sizeof(*st));
  if (cfg) st->cfg = *cfg;
  uint32_t min_h = 0u, max_h = 0u, target = EDR_AR_DEFAULT_TARGET_BPS;
  edr_ar_resolve_bounds(&st->cfg, configured_recent_hours, selected_hours,
                        &min_h, &max_h, &target);
  st->cfg.target_utilization_bps = target;
  st->min_hours = min_h;
  st->max_hours = max_h;
  if (st->cfg.enabled) {
    st->effective_recent_hours = max_h;
    st->last_action = EDR_AR_ACTION_NONE;
    st->last_reason = EDR_AR_REASON_COLD_START;
  } else {
    st->effective_recent_hours = configured_recent_hours ? configured_recent_hours : EDR_AR_HARD_MIN_HOURS;
    st->last_action = EDR_AR_ACTION_NONE;
    st->last_reason = EDR_AR_REASON_DISABLED;
  }
}

static inline void edr_ar_update_ewma(EdrAdaptiveRetentionState *st,
                                      uint64_t active_ms,
                                      uint64_t session_bytes) {
  if (!st || !st->cfg.enabled) return;
  if (active_ms < st->last_bucket_active_ms || session_bytes < st->last_bucket_session_bytes) {
    st->last_bucket_active_ms = active_ms;
    st->last_bucket_session_bytes = session_bytes;
    return;
  }
  uint64_t d_ms = active_ms - st->last_bucket_active_ms;
  if (d_ms < EDR_AR_EWMA_BUCKET_MS) return;

  uint64_t d_bytes = session_bytes - st->last_bucket_session_bytes;
  uint64_t bucket_bph = 0ULL;
  if (d_bytes <= UINT64_MAX / 3600000ULL) {
    bucket_bph = (d_bytes * 3600000ULL) / d_ms;
  } else {
    uint64_t d_sec = d_ms / 1000ULL;
    if (d_sec == 0ULL) d_sec = 1ULL;
    bucket_bph = (d_bytes / d_sec) * 3600ULL;
  }
  if (st->ewma_ingest_bph == 0ULL) {
    st->ewma_ingest_bph = bucket_bph;
  } else {
    st->ewma_ingest_bph = (bucket_bph * EDR_AR_EWMA_ALPHA_PCT +
                           st->ewma_ingest_bph * (100ULL - EDR_AR_EWMA_ALPHA_PCT)) / 100ULL;
  }
  st->last_bucket_active_ms = active_ms;
  st->last_bucket_session_bytes = session_bytes;
}

static inline int edr_ar_cooldown_active(const EdrAdaptiveRetentionState *st, uint64_t active_ms) {
  if (!st || !st->has_changed_once) return 0;
  if (active_ms < st->last_change_active_ms) return 1;
  return (active_ms - st->last_change_active_ms) < EDR_AR_COOLDOWN_ACTIVE_MS;
}

static inline int edr_ar_needs_reclaim_probe(const EdrAdaptiveRetentionState *st,
                                             uint64_t active_ms,
                                             uint64_t net_live_bytes,
                                             uint64_t budget_bytes) {
  if (!st || !st->cfg.enabled || budget_bytes == 0ULL) return 0;
  if (active_ms < EDR_AR_COLD_START_ACTIVE_MS) return 0;
  if (st->effective_recent_hours <= st->min_hours) return 0;
  if (edr_ar_cooldown_active(st, active_ms)) return 0;
  return edr_ar_utilization_bps(net_live_bytes, budget_bytes) >= EDR_AR_TIGHTEN_BPS;
}

static inline uint32_t edr_ar_evaluate(EdrAdaptiveRetentionState *st,
                                       uint64_t active_ms,
                                       uint64_t net_live_bytes,
                                       uint64_t freelist_bytes,
                                       uint64_t budget_bytes,
                                       int probe_ran,
                                       int probe_timed_out,
                                       uint64_t reclaimable_bytes,
                                       int *out_reset_cursor) {
  if (out_reset_cursor) *out_reset_cursor = 0;
  if (!st) return EDR_AR_HARD_MIN_HOURS;
  st->last_net_live_bytes = net_live_bytes;
  st->last_freelist_bytes = freelist_bytes;
  st->last_budget_bytes = budget_bytes;
  if (probe_ran) st->last_reclaimable_bytes = reclaimable_bytes;

  if (!st->cfg.enabled) {
    st->last_action = EDR_AR_ACTION_NONE;
    st->last_reason = EDR_AR_REASON_DISABLED;
    return st->effective_recent_hours;
  }
  if (active_ms < EDR_AR_COLD_START_ACTIVE_MS) {
    st->last_action = EDR_AR_ACTION_SKIPPED_COLD_START;
    st->last_reason = EDR_AR_REASON_COLD_START;
    return st->effective_recent_hours;
  }
  if (budget_bytes == 0ULL) {
    st->last_action = EDR_AR_ACTION_NONE;
    st->last_reason = EDR_AR_REASON_WITHIN_HYSTERESIS_BAND;
    return st->effective_recent_hours;
  }

  uint32_t util_bps = edr_ar_utilization_bps(net_live_bytes, budget_bytes);
  if (util_bps >= EDR_AR_TIGHTEN_BPS) {
    if (st->effective_recent_hours <= st->min_hours) {
      st->last_action = EDR_AR_ACTION_NONE;
      st->last_reason = EDR_AR_REASON_AT_MIN_FLOOR;
      return st->effective_recent_hours;
    }
    if (edr_ar_cooldown_active(st, active_ms)) {
      st->last_action = EDR_AR_ACTION_SKIPPED_COOLDOWN;
      st->last_reason = EDR_AR_REASON_COOLDOWN_ACTIVE;
      return st->effective_recent_hours;
    }
    if (probe_ran && probe_timed_out) {
      st->last_action = EDR_AR_ACTION_SKIPPED_PROBE_TIMEOUT;
      st->last_reason = EDR_AR_REASON_PROBE_TIMEOUT;
      return st->effective_recent_hours;
    }
    if (!probe_ran) {
      st->last_action = EDR_AR_ACTION_SKIPPED_LOW_YIELD;
      st->last_reason = EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR;
      return st->effective_recent_hours;
    }
    uint64_t yield_floor = edr_ar_bps_of_budget(budget_bytes, EDR_AR_MIN_YIELD_BPS);
    if (reclaimable_bytes < yield_floor) {
      st->last_action = EDR_AR_ACTION_SKIPPED_LOW_YIELD;
      st->last_reason = EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR;
      return st->effective_recent_hours;
    }
    uint32_t step = st->effective_recent_hours / EDR_AR_MAX_STEP_DIV;
    if (step == 0u) step = 1u;
    uint32_t next_h = st->effective_recent_hours > step
        ? st->effective_recent_hours - step : st->min_hours;
    if (next_h < st->min_hours) next_h = st->min_hours;
    if (next_h >= st->effective_recent_hours) {
      st->last_action = EDR_AR_ACTION_NONE;
      st->last_reason = EDR_AR_REASON_AT_MIN_FLOOR;
      return st->effective_recent_hours;
    }
    st->effective_recent_hours = next_h;
    st->last_change_active_ms = active_ms;
    st->has_changed_once = 1u;
    st->last_action = EDR_AR_ACTION_TIGHTEN;
    st->last_reason = EDR_AR_REASON_HIGH_UTILIZATION_TIGHTEN;
    if (out_reset_cursor) *out_reset_cursor = 1;
    return st->effective_recent_hours;
  }

  if (util_bps <= EDR_AR_RELAX_BPS) {
    if (st->effective_recent_hours >= st->max_hours) {
      st->last_action = EDR_AR_ACTION_NONE;
      st->last_reason = EDR_AR_REASON_AT_MAX_CEILING;
      return st->effective_recent_hours;
    }
    if (edr_ar_cooldown_active(st, active_ms)) {
      st->last_action = EDR_AR_ACTION_SKIPPED_COOLDOWN;
      st->last_reason = EDR_AR_REASON_COOLDOWN_ACTIVE;
      return st->effective_recent_hours;
    }
    uint32_t step = st->effective_recent_hours / EDR_AR_MAX_STEP_DIV;
    if (step == 0u) step = 1u;
    uint32_t next_h = st->effective_recent_hours + step;
    if (next_h > st->max_hours || next_h < st->effective_recent_hours) {
      next_h = st->max_hours;
    }
    st->effective_recent_hours = next_h;
    st->last_change_active_ms = active_ms;
    st->has_changed_once = 1u;
    st->last_action = EDR_AR_ACTION_RELAX;
    st->last_reason = EDR_AR_REASON_LOW_UTILIZATION_RELAX;
    return st->effective_recent_hours;
  }

  st->last_action = EDR_AR_ACTION_NONE;
  st->last_reason = EDR_AR_REASON_WITHIN_HYSTERESIS_BAND;
  return st->effective_recent_hours;
}

#endif
