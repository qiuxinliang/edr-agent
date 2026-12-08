#include "edr/http_backoff.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>

static uint64_t xorshift64star(uint64_t *state) {
    uint64_t x = *state;
    if (x == 0) {
        x = 0x9E3779B97F4A7C15ULL;
    }
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    *state = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static double next_unit_double(uint64_t *state) {
    /* 53 bits of precision in [0.0, 1.0) */
    uint64_t r = xorshift64star(state) >> 11;
    return (double)r * (1.0 / 9007199254740992.0);
}

void edr_backoff_init(edr_backoff_state_t *st, uint64_t seed) {
    if (!st) {
        return;
    }
    st->rng_state = seed != 0 ? seed : 0xA5A55A5AF0F00F0FULL;
    st->consecutive_failures = 0;
    st->isolation_fast_window_active = false;
    st->isolation_window_start_ms = 0;
    st->isolation_fast_attempts_used = 0;
}

void edr_backoff_on_success(edr_backoff_state_t *st) {
    if (!st) {
        return;
    }
    st->consecutive_failures = 0;
    st->isolation_fast_window_active = false;
    st->isolation_fast_attempts_used = 0;
}

void edr_backoff_enter_isolation_fast_retry(edr_backoff_state_t *st, uint64_t now_ms) {
    if (!st) {
        return;
    }
    st->isolation_fast_window_active = true;
    st->isolation_window_start_ms = now_ms;
    st->isolation_fast_attempts_used = 0;
}

uint32_t edr_parse_retry_after_sec(const char *header_val) {
    if (!header_val) {
        return 0;
    }
    while (*header_val && isspace((unsigned char)*header_val)) {
        header_val++;
    }
    if (!isdigit((unsigned char)*header_val)) {
        return 0;
    }
    char *end = NULL;
    unsigned long val = strtoul(header_val, &end, 10);
    if (end == header_val) {
        return 0;
    }
    while (end && *end && isspace((unsigned char)*end)) {
        end++;
    }
    if (end && *end != '\0') {
        return 0;
    }
    if (val > EDR_BACKOFF_RETRY_AFTER_CAP_SEC) {
        return EDR_BACKOFF_RETRY_AFTER_CAP_SEC;
    }
    return (uint32_t)val;
}

uint64_t edr_compute_full_jitter_ms(
    uint32_t retry_after_sec,
    uint32_t attempt,
    double u1_unit,
    double u2_unit) {
    if (u1_unit < 0.0) u1_unit = 0.0;
    if (u1_unit > 1.0) u1_unit = 1.0;
    if (u2_unit < 0.0) u2_unit = 0.0;
    if (u2_unit > 1.0) u2_unit = 1.0;

    uint32_t exp_k = attempt > EDR_BACKOFF_MAX_EXP ? EDR_BACKOFF_MAX_EXP : attempt;
    double exp_cap = EDR_BACKOFF_BASE_SEC * (double)(1u << exp_k);
    if (exp_cap > EDR_BACKOFF_MAX_SEC) {
        exp_cap = EDR_BACKOFF_MAX_SEC;
    }
    double retry_term = (double)retry_after_sec * (1.0 + 0.5 * u1_unit);
    double jitter_term = u2_unit * exp_cap;
    double total_ms = (retry_term + jitter_term) * 1000.0;
    if (total_ms < 0.0) {
        return 0;
    }
    return (uint64_t)llround(total_ms);
}

uint64_t edr_backoff_next_delay_ms(
    edr_backoff_state_t *st,
    uint32_t retry_after_sec,
    uint64_t now_ms) {
    if (!st) {
        return 1000ULL;
    }

    /* Fast-retry window after host isolation: capped at 5 attempts and 60s total,
     * and never overrides an explicit server Retry-After backpressure directive. */
    if (st->isolation_fast_window_active) {
        bool within_window = now_ms >= st->isolation_window_start_ms &&
                             (now_ms - st->isolation_window_start_ms) < EDR_ISOLATION_FAST_RETRY_WINDOW_MS;
        if (!within_window || st->isolation_fast_attempts_used >= EDR_ISOLATION_FAST_RETRY_MAX_ATTEMPTS ||
            retry_after_sec > 0) {
            st->isolation_fast_window_active = false;
        } else {
            st->isolation_fast_attempts_used++;
            uint64_t jitter = (uint64_t)(next_unit_double(&st->rng_state) * (double)EDR_ISOLATION_FAST_RETRY_JITTER_MS);
            return EDR_ISOLATION_FAST_RETRY_BASE_MS + jitter;
        }
    }

    uint32_t attempt = st->consecutive_failures;
    if (st->consecutive_failures < 1000u) {
        st->consecutive_failures++;
    }
    double u1 = next_unit_double(&st->rng_state);
    double u2 = next_unit_double(&st->rng_state);
    return edr_compute_full_jitter_ms(retry_after_sec, attempt, u1, u2);
}

void edr_ctrl_probe_init(edr_ctrl_stream_probe_t *probe, uint64_t now_ms) {
    if (!probe) {
        return;
    }
    probe->mode = EDR_CTRL_MODE_PROBING;
    probe->probe_started_ms = now_ms;
    probe->fallback_entered_ms = 0;
    probe->proxy_buffer_downgrade_count = 0;
}

void edr_ctrl_probe_on_first_frame(edr_ctrl_stream_probe_t *probe) {
    if (!probe) {
        return;
    }
    probe->mode = EDR_CTRL_MODE_STREAM;
}

edr_ctrl_transport_mode_t edr_ctrl_probe_tick(edr_ctrl_stream_probe_t *probe, uint64_t now_ms) {
    if (!probe) {
        return EDR_CTRL_MODE_LONG_POLL;
    }
    if (probe->mode == EDR_CTRL_MODE_PROBING) {
        if (now_ms >= probe->probe_started_ms &&
            (now_ms - probe->probe_started_ms) >= EDR_CTRL_FALLBACK_TIMEOUT_MS) {
            probe->mode = EDR_CTRL_MODE_LONG_POLL;
            probe->fallback_entered_ms = now_ms;
            probe->proxy_buffer_downgrade_count++;
        }
    } else if (probe->mode == EDR_CTRL_MODE_LONG_POLL) {
        if (now_ms >= probe->fallback_entered_ms &&
            (now_ms - probe->fallback_entered_ms) >= EDR_CTRL_REPROBE_INTERVAL_MS) {
            probe->mode = EDR_CTRL_MODE_PROBING;
            probe->probe_started_ms = now_ms;
        }
    }
    return probe->mode;
}

uint64_t edr_ctrl_probe_recommended_timeout_ms(const edr_ctrl_stream_probe_t *probe) {
    if (!probe) {
        return EDR_CTRL_LONG_POLL_TIMEOUT_MS;
    }
    switch (probe->mode) {
    case EDR_CTRL_MODE_PROBING:
        return EDR_CTRL_FALLBACK_TIMEOUT_MS;
    case EDR_CTRL_MODE_LONG_POLL:
        return EDR_CTRL_LONG_POLL_TIMEOUT_MS;
    case EDR_CTRL_MODE_STREAM:
    default:
        return 0; /* streaming persistent connection */
    }
}
