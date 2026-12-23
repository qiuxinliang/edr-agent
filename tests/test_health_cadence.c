#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "../src/core/health_cadence.h"

static uint64_t make_sig(const char *policy, const char *rules, int h2, int queue_nonempty) {
  uint64_t h = edr_health_cadence_fnv1a_init();
  h = edr_health_cadence_fnv1a_str(h, policy);
  h = edr_health_cadence_fnv1a_str(h, rules);
  h = edr_health_cadence_fnv1a_u64(h, (uint64_t)(h2 != 0));
  h = edr_health_cadence_fnv1a_u64(h, (uint64_t)(queue_nonempty != 0));
  return h;
}

int main(void) {
  EdrHealthCadenceState st;
  memset(&st, 0, sizeof(st));

  const uint64_t sig_a = make_sig("p-v1", "r-v1", 1, 0);
  const uint64_t sig_b = make_sig("p-v2", "r-v1", 1, 0);

  /* Cold start stays at base interval (60s). */
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);

  /* First clean post establishes baseline; streak=1 stays at 60s. */
  edr_health_cadence_observe(&st, sig_a, 1, 0);
  assert(st.stable_streak == 1u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);

  /* Second consecutive identical clean post backs off to 180s. */
  edr_health_cadence_observe(&st, sig_a, 1, 0);
  assert(st.stable_streak == 2u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 180u);

  /* Base interval 30s backs off to 90s; base 120s caps at 180s; base 300s stays 300s. */
  assert(edr_health_cadence_effective_interval_s(&st, 30u, 0, 0, 0, 1) == 90u);
  assert(edr_health_cadence_effective_interval_s(&st, 120u, 0, 0, 0, 1) == 180u);
  assert(edr_health_cadence_effective_interval_s(&st, 300u, 0, 0, 0, 1) == 300u);

  /* Lease, env override, pressure/degraded, and opt-out immediately snap back to base. */
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 1, 0, 0, 1) == 60u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 1, 0, 1) == 60u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 1, 1) == 60u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 0) == 60u);

  /* State change resets streak to 1 (snaps back to 60s until 2nd unchanged post). */
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  assert(st.stable_streak == 1u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 180u);

  /* Post failure immediately resets streak and flags last_post_failed. */
  edr_health_cadence_observe(&st, sig_b, 0, 0);
  assert(st.stable_streak == 0u);
  assert(st.last_post_failed == 1);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);

  /* Pressure during an otherwise OK post also resets streak. */
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 180u);
  edr_health_cadence_observe(&st, sig_b, 1, 1);
  assert(st.stable_streak == 0u);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);

  /* Explicit reset clears streak (e.g., entering diagnostic lease). */
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 180u);
  edr_health_cadence_reset(&st);
  assert(edr_health_cadence_effective_interval_s(&st, 60u, 0, 0, 0, 1) == 60u);

  /* Jittered steady-state backoff stays within [300s, 1800s] (5-30 min) and spreads by seed. */
  uint32_t j0 = edr_health_cadence_jittered_steady_s(0u);
  uint32_t j1 = edr_health_cadence_jittered_steady_s(777u);
  uint32_t j2 = edr_health_cadence_jittered_steady_s(1500u);
  assert(j0 == 300u && j2 == 1800u && j1 >= 300u && j1 <= 1800u && j1 != j0);
  assert(edr_health_cadence_effective_interval_jittered_s(&st, 60u, 0, 0, 0, 1, 777u) == 60u);
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  edr_health_cadence_observe(&st, sig_b, 1, 0);
  assert(edr_health_cadence_effective_interval_jittered_s(&st, 60u, 0, 0, 0, 1, 777u) == j1);
  assert(edr_health_cadence_effective_interval_jittered_s(&st, 60u, 1, 0, 0, 1, 777u) == 60u);
  assert(edr_health_cadence_effective_interval_jittered_s(&st, 60u, 0, 0, 1, 1, 777u) == 60u);

  printf("test_health_cadence PASS\n");
  return 0;
}
