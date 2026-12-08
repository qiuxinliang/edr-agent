#include "edr/http_backoff.h"

#include <assert.h>
#include <stdio.h>

static void test_retry_after_parsing(void) {
    assert(edr_parse_retry_after_sec("12") == 12u);
    assert(edr_parse_retry_after_sec("  45  ") == 45u);
    assert(edr_parse_retry_after_sec("999999") == EDR_BACKOFF_RETRY_AFTER_CAP_SEC);
    assert(edr_parse_retry_after_sec("-5") == 0u);
    assert(edr_parse_retry_after_sec("abc") == 0u);
    assert(edr_parse_retry_after_sec("12abc") == 0u);
    assert(edr_parse_retry_after_sec(NULL) == 0u);
}

static void test_full_jitter_bounds(void) {
    /* Retry-After=10, attempt=0 -> [10s, 15s + 2s] = [10000, 17000] */
    uint64_t min_d = edr_compute_full_jitter_ms(10, 0, 0.0, 0.0);
    uint64_t max_d = edr_compute_full_jitter_ms(10, 0, 1.0, 1.0);
    assert(min_d == 10000ULL);
    assert(max_d == 17000ULL);

    /* attempt=10 clamped to 5 -> exp_cap = min(45, 2*32) = 45s */
    uint64_t cap_d = edr_compute_full_jitter_ms(0, 10, 0.0, 1.0);
    assert(cap_d == 45000ULL);
}

static void test_isolation_fast_retry_cap(void) {
    edr_backoff_state_t st;
    edr_backoff_init(&st, 42ULL);
    uint64_t t = 100000ULL;
    edr_backoff_enter_isolation_fast_retry(&st, t);

    /* First 5 attempts within 60s must stay in [1000, 1500] ms */
    for (int i = 0; i < 5; i++) {
        uint64_t d = edr_backoff_next_delay_ms(&st, 0, t + (uint64_t)i * 2000ULL);
        assert(d >= 1000ULL && d <= 1500ULL);
    }
    assert(st.isolation_fast_attempts_used == 5u);

    /* 6th attempt must revert to standard Full Jitter and deactivate fast window */
    (void)edr_backoff_next_delay_ms(&st, 10, t + 12000ULL);
    assert(!st.isolation_fast_window_active);
    assert(st.consecutive_failures == 1u);

    /* Server Retry-After must always be honored even inside fast-retry window */
    edr_backoff_enter_isolation_fast_retry(&st, t + 20000ULL);
    uint64_t d_server = edr_backoff_next_delay_ms(&st, 20, t + 21000ULL);
    assert(d_server >= 20000ULL);
}

static void test_control_stream_probe_fallback_and_reprobe(void) {
    edr_ctrl_stream_probe_t probe;
    uint64_t t0 = 5000ULL;
    edr_ctrl_probe_init(&probe, t0);
    assert(probe.mode == EDR_CTRL_MODE_PROBING);
    assert(edr_ctrl_probe_recommended_timeout_ms(&probe) == 3000ULL);

    /* Before 3s: still probing */
    assert(edr_ctrl_probe_tick(&probe, t0 + 2500ULL) == EDR_CTRL_MODE_PROBING);

    /* At 3s without first frame (proxy buffering): auto-downgrade to 45s long-poll */
    assert(edr_ctrl_probe_tick(&probe, t0 + 3000ULL) == EDR_CTRL_MODE_LONG_POLL);
    assert(probe.proxy_buffer_downgrade_count == 1u);
    assert(edr_ctrl_probe_recommended_timeout_ms(&probe) == 45000ULL);

    /* After 6 hours: re-probe streaming */
    uint64_t t6h = t0 + 3000ULL + EDR_CTRL_REPROBE_INTERVAL_MS;
    assert(edr_ctrl_probe_tick(&probe, t6h) == EDR_CTRL_MODE_PROBING);

    /* First frame arrives within 500ms -> stays in stream mode */
    edr_ctrl_probe_on_first_frame(&probe);
    assert(probe.mode == EDR_CTRL_MODE_STREAM);
    assert(edr_ctrl_probe_recommended_timeout_ms(&probe) == 0ULL);
}

int main(void) {
    test_retry_after_parsing();
    test_full_jitter_bounds();
    test_isolation_fast_retry_cap();
    test_control_stream_probe_fallback_and_reprobe();
    printf("PASS: test_http_backoff\n");
    return 0;
}
