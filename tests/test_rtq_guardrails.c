#include "edr/rtq_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(cond) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s\n", __LINE__, #cond); \
        return 1; \
    } \
} while (0)

int main(void) {
    /* Core-aware CPU cap: min(5% * cores, 1 core) / cores */
    CHECK(edr_rtq_core_aware_cpu_cap_pct(1, 0) == 5);
    CHECK(edr_rtq_core_aware_cpu_cap_pct(4, 0) == 5);
    CHECK(edr_rtq_core_aware_cpu_cap_pct(16, 0) == 5);
    CHECK(edr_rtq_core_aware_cpu_cap_pct(32, 0) == 3); /* 100 / 32 = 3% (< 5%) */
    CHECK(edr_rtq_core_aware_cpu_cap_pct(64, 0) == 1); /* 100 / 64 = 1% */
    CHECK(edr_rtq_core_aware_cpu_cap_pct(0, 0) == 5);

    /* Strict Tier-0 profile: min(3% * cores, 0.5 core) / cores */
    CHECK(edr_rtq_core_aware_cpu_cap_pct(1, 1) == 3);
    CHECK(edr_rtq_core_aware_cpu_cap_pct(32, 1) == 1); /* 50 / 32 = 1% */

    /* Guardrail state evaluation */
    CHECK(edr_rtq_eval_guardrail(60, 5, 0) == EDR_RTQ_GUARD_OK);
    CHECK(strcmp(edr_rtq_guardrail_state_name(EDR_RTQ_GUARD_OK), "ok") == 0);
    CHECK(edr_rtq_eval_guardrail(165, 5, 0) == EDR_RTQ_GUARD_THROTTLED);
    CHECK(strcmp(edr_rtq_guardrail_state_name(EDR_RTQ_GUARD_THROTTLED), "throttled_completed") == 0);
    CHECK(edr_rtq_eval_guardrail(205, 5, 0) == EDR_RTQ_GUARD_WATCHDOG_KILLED);
    CHECK(edr_rtq_eval_guardrail(40, 61, 0) == EDR_RTQ_GUARD_WATCHDOG_KILLED);
    CHECK(strcmp(edr_rtq_guardrail_state_name(EDR_RTQ_GUARD_WATCHDOG_KILLED), "watchdog_killed") == 0);

    /* Strict Tier-0 thresholds */
    CHECK(edr_rtq_eval_guardrail(85, 5, 1) == EDR_RTQ_GUARD_THROTTLED);
    CHECK(edr_rtq_eval_guardrail(105, 5, 1) == EDR_RTQ_GUARD_WATCHDOG_KILLED);
    CHECK(edr_rtq_eval_guardrail(10, 31, 1) == EDR_RTQ_GUARD_WATCHDOG_KILLED);

    /* Existing contract helpers stay intact */
    const uint8_t ok_text[] = "process_name";
    const uint8_t nul_esc[] = "\\u0000";
    CHECK(rtq_payload_text_valid(ok_text, sizeof(ok_text) - 1) == 1);
    CHECK(rtq_payload_text_valid(nul_esc, sizeof(nul_esc) - 1) == 0);
    CHECK(edr_rtq_network_state_supported("ESTAB") == 1);
    CHECK(edr_rtq_network_state_supported("BOGUS") == 0);

    printf("rtq_guardrails OK\n");
    return 0;
}
