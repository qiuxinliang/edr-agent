#include "../src/storage/adaptive_retention.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static const uint64_t BUDGET = 100ULL * 1024ULL * 1024ULL; /* 100 MiB */

static void test_disabled_keeps_configured_hours(void) {
  EdrAdaptiveRetentionConfig cfg = {0};
  EdrAdaptiveRetentionState st;
  edr_ar_reset(&st, &cfg, 72u, 168u);
  int reset = 0;
  uint32_t h = edr_ar_evaluate(&st, EDR_AR_COLD_START_ACTIVE_MS + 1000ULL,
                               (BUDGET * 95ULL) / 100ULL, 0ULL, BUDGET,
                               1, 0, BUDGET / 5ULL, &reset);
  assert(h == 72u);
  assert(reset == 0);
  assert(st.last_action == EDR_AR_ACTION_NONE);
  assert(st.last_reason == EDR_AR_REASON_DISABLED);
}

static void test_freelist_illusion_never_tightens(void) {
  EdrAdaptiveRetentionConfig cfg = {1u, 24u, 72u, 6000u};
  EdrAdaptiveRetentionState st;
  edr_ar_reset(&st, &cfg, 72u, 168u);
  /* Physical file is 90% of budget, but 50% is freelist -> net_live is 40%. */
  uint64_t freelist = (BUDGET * 50ULL) / 100ULL;
  uint64_t net_live = (BUDGET * 40ULL) / 100ULL;
  uint64_t active = EDR_AR_COLD_START_ACTIVE_MS + 60000ULL;
  assert(edr_ar_needs_reclaim_probe(&st, active, net_live, BUDGET) == 0);
  int reset = 0;
  uint32_t h = edr_ar_evaluate(&st, active, net_live, freelist, BUDGET,
                               0, 0, 0ULL, &reset);
  assert(h == 72u);
  assert(reset == 0);
  assert(st.last_action == EDR_AR_ACTION_NONE);
  assert(st.last_reason == EDR_AR_REASON_AT_MAX_CEILING);
  assert(st.last_net_live_bytes == net_live);
  assert(st.last_freelist_bytes == freelist);
}

static void test_cold_start_low_yield_and_probe_timeout(void) {
  EdrAdaptiveRetentionConfig cfg = {1u, 24u, 72u, 6000u};
  EdrAdaptiveRetentionState st;
  edr_ar_reset(&st, &cfg, 72u, 168u);
  uint64_t high_live = (BUDGET * 85ULL) / 100ULL;
  int reset = 0;

  /* Cold-start guard (< 60 active minutes) */
  assert(edr_ar_needs_reclaim_probe(&st, EDR_AR_COLD_START_ACTIVE_MS - 1ULL,
                                    high_live, BUDGET) == 0);
  uint32_t h = edr_ar_evaluate(&st, EDR_AR_COLD_START_ACTIVE_MS - 1ULL,
                               high_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  assert(h == 72u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_SKIPPED_COLD_START);
  assert(st.last_reason == EDR_AR_REASON_COLD_START);

  /* Past cold-start, low yield (< 5% B) -> skip without shrinking or resetting cursor */
  uint64_t active = EDR_AR_COLD_START_ACTIVE_MS;
  assert(edr_ar_needs_reclaim_probe(&st, active, high_live, BUDGET) == 1);
  h = edr_ar_evaluate(&st, active, high_live, 0ULL, BUDGET,
                      1, 0, (BUDGET * 4ULL) / 100ULL, &reset);
  assert(h == 72u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_SKIPPED_LOW_YIELD);
  assert(st.last_reason == EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR);

  /* Probe timeout -> fail-closed skip */
  h = edr_ar_evaluate(&st, active + 1000ULL, high_live, 0ULL, BUDGET,
                      1, 1, BUDGET / 2ULL, &reset);
  assert(h == 72u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_SKIPPED_PROBE_TIMEOUT);
  assert(st.last_reason == EDR_AR_REASON_PROBE_TIMEOUT);
}

static void test_tighten_cooldown_floor_relax_ceiling(void) {
  EdrAdaptiveRetentionConfig cfg = {1u, 24u, 72u, 6000u};
  EdrAdaptiveRetentionState st;
  edr_ar_reset(&st, &cfg, 72u, 168u);
  uint64_t high_live = (BUDGET * 85ULL) / 100ULL;
  uint64_t good_yield = (BUDGET * 8ULL) / 100ULL;
  uint64_t low_live = (BUDGET * 45ULL) / 100ULL;
  uint64_t mid_live = (BUDGET * 65ULL) / 100ULL;
  uint64_t t = EDR_AR_COLD_START_ACTIVE_MS;
  int reset = 0;

  /* 72 -> 54 (-25%), resets cursor */
  uint32_t h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 1, 0, good_yield, &reset);
  assert(h == 54u && reset == 1);
  assert(st.last_action == EDR_AR_ACTION_TIGHTEN);
  assert(st.last_reason == EDR_AR_REASON_HIGH_UTILIZATION_TIGHTEN);

  /* Within cooldown -> skipped_cooldown */
  t += EDR_AR_COOLDOWN_ACTIVE_MS - 1000ULL;
  assert(edr_ar_needs_reclaim_probe(&st, t, high_live, BUDGET) == 0);
  h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  assert(h == 54u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_SKIPPED_COOLDOWN);
  assert(st.last_reason == EDR_AR_REASON_COOLDOWN_ACTIVE);

  /* Hysteresis band (50% < 65% < 80%) -> none */
  t += 2000ULL;
  h = edr_ar_evaluate(&st, t, mid_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  assert(h == 54u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_NONE);
  assert(st.last_reason == EDR_AR_REASON_WITHIN_HYSTERESIS_BAND);

  /* Shrink down to min floor 24h: 54 -> 41 -> 31 -> 24 */
  h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 1, 0, good_yield, &reset);
  assert(h == 41u && reset == 1);
  t += EDR_AR_COOLDOWN_ACTIVE_MS;
  h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 1, 0, good_yield, &reset);
  assert(h == 31u && reset == 1);
  t += EDR_AR_COOLDOWN_ACTIVE_MS;
  h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 1, 0, good_yield, &reset);
  assert(h == 24u && reset == 1);

  /* At floor 24h -> no further shrink */
  t += EDR_AR_COOLDOWN_ACTIVE_MS;
  assert(edr_ar_needs_reclaim_probe(&st, t, high_live, BUDGET) == 0);
  h = edr_ar_evaluate(&st, t, high_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  assert(h == 24u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_NONE);
  assert(st.last_reason == EDR_AR_REASON_AT_MIN_FLOOR);

  /* Low utilization (45%) -> relax: 24 -> 30 -> 37 -> 46 -> 57 -> 71 -> 72 */
  h = edr_ar_evaluate(&st, t, low_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  assert(h == 30u && reset == 0);
  assert(st.last_action == EDR_AR_ACTION_RELAX);
  assert(st.last_reason == EDR_AR_REASON_LOW_UTILIZATION_RELAX);
  for (int i = 0; i < 6; ++i) {
    t += EDR_AR_COOLDOWN_ACTIVE_MS;
    h = edr_ar_evaluate(&st, t, low_live, 0ULL, BUDGET, 0, 0, 0ULL, &reset);
  }
  assert(h == 72u);
  assert(st.last_reason == EDR_AR_REASON_AT_MAX_CEILING);
}

static void test_ewma_and_enum_strings(void) {
  EdrAdaptiveRetentionConfig cfg = {1u, 24u, 72u, 6000u};
  EdrAdaptiveRetentionState st;
  edr_ar_reset(&st, &cfg, 72u, 168u);

  /* Too short (< 15 min) -> ignored */
  edr_ar_update_ewma(&st, 300000ULL, 1024ULL * 1024ULL);
  assert(st.ewma_ingest_bph == 0ULL);

  /* First 15 min bucket: 1 MiB / 0.25 h = 4 MiB/h */
  edr_ar_update_ewma(&st, EDR_AR_EWMA_BUCKET_MS, 1024ULL * 1024ULL);
  assert(st.ewma_ingest_bph == 4ULL * 1024ULL * 1024ULL);

  /* Second 15 min bucket: 3 MiB / 0.25 h = 12 MiB/h -> 0.15*12 + 0.85*4 = 5.2 MiB/h */
  edr_ar_update_ewma(&st, EDR_AR_EWMA_BUCKET_MS * 2ULL, 4ULL * 1024ULL * 1024ULL);
  uint64_t expected = (12ULL * 1024ULL * 1024ULL * 15ULL + 4ULL * 1024ULL * 1024ULL * 85ULL) / 100ULL;
  assert(st.ewma_ingest_bph == expected);

  /* Session byte regression re-anchors without bogus jump */
  edr_ar_update_ewma(&st, EDR_AR_EWMA_BUCKET_MS * 3ULL, 100ULL);
  assert(st.ewma_ingest_bph == expected);

  /* Closed enum strings are non-empty tokens */
  assert(strcmp(edr_ar_action_str(EDR_AR_ACTION_TIGHTEN), "tighten") == 0);
  assert(strcmp(edr_ar_action_str(EDR_AR_ACTION_SKIPPED_PROBE_TIMEOUT), "skipped_probe_timeout") == 0);
  assert(strcmp(edr_ar_reason_str(EDR_AR_REASON_RECLAIMABLE_BELOW_FLOOR), "reclaimable_below_floor") == 0);
  assert(strcmp(edr_ar_reason_str(EDR_AR_REASON_DISABLED), "disabled") == 0);
}

int main(void) {
  test_disabled_keeps_configured_hours();
  test_freelist_illusion_never_tightens();
  test_cold_start_low_yield_and_probe_timeout();
  test_tighten_cooldown_floor_relax_ceiling();
  test_ewma_and_enum_strings();
  puts("adaptive_retention ok");
  return 0;
}
