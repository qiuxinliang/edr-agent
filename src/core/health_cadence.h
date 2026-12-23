#ifndef EDR_CORE_HEALTH_CADENCE_H
#define EDR_CORE_HEALTH_CADENCE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint64_t last_sig;
  uint32_t stable_streak;
  int initialized;
  int last_post_failed;
} EdrHealthCadenceState;

static inline uint64_t edr_health_cadence_fnv1a_init(void) {
  return UINT64_C(14695981039346656037);
}

static inline uint64_t edr_health_cadence_fnv1a_bytes(uint64_t h, const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  if (!p || len == 0u) {
    return h;
  }
  for (size_t i = 0u; i < len; ++i) {
    h ^= (uint64_t)p[i];
    h *= UINT64_C(1099511628211);
  }
  return h;
}

static inline uint64_t edr_health_cadence_fnv1a_str(uint64_t h, const char *s) {
  if (!s) {
    const uint8_t sep = 0xffu;
    return edr_health_cadence_fnv1a_bytes(h, &sep, 1u);
  }
  size_t len = 0u;
  while (s[len] != '\0') {
    ++len;
  }
  h = edr_health_cadence_fnv1a_bytes(h, s, len);
  const uint8_t sep = 0x00u;
  return edr_health_cadence_fnv1a_bytes(h, &sep, 1u);
}

static inline uint64_t edr_health_cadence_fnv1a_u64(uint64_t h, uint64_t v) {
  return edr_health_cadence_fnv1a_bytes(h, &v, sizeof(v));
}

static inline uint32_t edr_health_cadence_effective_interval_s(
    const EdrHealthCadenceState *st,
    uint32_t base_interval_s,
    int monitor_lease_active,
    int env_override,
    int degraded_or_pressure,
    int backoff_enabled) {
  if (!backoff_enabled || monitor_lease_active || env_override || degraded_or_pressure ||
      !st || !st->initialized || st->last_post_failed || st->stable_streak < 2u) {
    return base_interval_s;
  }
  if (base_interval_s >= 180u) {
    return base_interval_s;
  }
  uint32_t backed_off = base_interval_s > (UINT32_MAX / 3u) ? 180u : (base_interval_s * 3u);
  if (backed_off > 180u) {
    backed_off = 180u;
  }
  return backed_off < base_interval_s ? base_interval_s : backed_off;
}

/* Deterministic per-endpoint randomized steady-state interval in [300s, 1800s] (5-30 min)
 * so fleet-wide health/redundant-heartbeat traffic spreads smoothly without thundering herds. */
static inline uint32_t edr_health_cadence_jittered_steady_s(uint64_t endpoint_seed) {
  return 300u + (uint32_t)(endpoint_seed % 1501u);
}

static inline uint32_t edr_health_cadence_effective_interval_jittered_s(
    const EdrHealthCadenceState *st,
    uint32_t base_interval_s,
    int monitor_lease_active,
    int env_override,
    int degraded_or_pressure,
    int backoff_enabled,
    uint64_t endpoint_seed) {
  if (!backoff_enabled || monitor_lease_active || env_override || degraded_or_pressure ||
      !st || !st->initialized || st->last_post_failed || st->stable_streak < 2u) {
    return base_interval_s;
  }
  uint32_t target = edr_health_cadence_jittered_steady_s(endpoint_seed);
  return target < base_interval_s ? base_interval_s : target;
}

static inline void edr_health_cadence_reset(EdrHealthCadenceState *st) {
  if (!st) {
    return;
  }
  st->stable_streak = 0u;
  st->last_post_failed = 0;
}

static inline void edr_health_cadence_observe(
    EdrHealthCadenceState *st,
    uint64_t state_sig,
    int post_ok,
    int degraded_or_pressure) {
  if (!st) {
    return;
  }
  st->last_post_failed = post_ok ? 0 : 1;
  if (!post_ok || degraded_or_pressure) {
    st->last_sig = state_sig;
    st->stable_streak = 0u;
    st->initialized = 1;
    return;
  }
  if (st->initialized && st->last_sig == state_sig) {
    if (st->stable_streak < 1000u) {
      st->stable_streak += 1u;
    }
  } else {
    st->last_sig = state_sig;
    st->stable_streak = 1u;
    st->initialized = 1;
  }
}

#endif
