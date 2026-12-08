#ifndef EDR_HTTP_BACKOFF_H
#define EDR_HTTP_BACKOFF_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_BACKOFF_BASE_SEC 2.0
#define EDR_BACKOFF_MAX_SEC 45.0
#define EDR_BACKOFF_MAX_EXP 5u
#define EDR_BACKOFF_RETRY_AFTER_CAP_SEC 3600u

/* Bounded post-isolation fast-retry window to prevent fleet thundering herd */
#define EDR_ISOLATION_FAST_RETRY_MAX_ATTEMPTS 5u
#define EDR_ISOLATION_FAST_RETRY_WINDOW_MS 60000ULL
#define EDR_ISOLATION_FAST_RETRY_BASE_MS 1000ULL
#define EDR_ISOLATION_FAST_RETRY_JITTER_MS 500ULL

/* Control-stream proxy-buffering detection & long-poll fallback */
#define EDR_CTRL_FIRST_FRAME_SOFT_MS 500ULL
#define EDR_CTRL_FALLBACK_TIMEOUT_MS 3000ULL
#define EDR_CTRL_LONG_POLL_TIMEOUT_MS 45000ULL
#define EDR_CTRL_REPROBE_INTERVAL_MS (6ULL * 3600ULL * 1000ULL)

typedef struct {
    uint64_t rng_state;
    uint32_t consecutive_failures;
    bool isolation_fast_window_active;
    uint64_t isolation_window_start_ms;
    uint32_t isolation_fast_attempts_used;
} edr_backoff_state_t;

typedef enum {
    EDR_CTRL_MODE_PROBING = 0,
    EDR_CTRL_MODE_STREAM = 1,
    EDR_CTRL_MODE_LONG_POLL = 2
} edr_ctrl_transport_mode_t;

typedef struct {
    edr_ctrl_transport_mode_t mode;
    uint64_t probe_started_ms;
    uint64_t fallback_entered_ms;
    uint32_t proxy_buffer_downgrade_count;
} edr_ctrl_stream_probe_t;

void edr_backoff_init(edr_backoff_state_t *st, uint64_t seed);
void edr_backoff_on_success(edr_backoff_state_t *st);
void edr_backoff_enter_isolation_fast_retry(edr_backoff_state_t *st, uint64_t now_ms);

/* Parses HTTP Retry-After delta-seconds header; returns 0 if invalid/absent. */
uint32_t edr_parse_retry_after_sec(const char *header_val);

/* Deterministic AWS Full Jitter + Retry-After floor calculation in milliseconds.
 * u1_unit and u2_unit must be in [0.0, 1.0]. */
uint64_t edr_compute_full_jitter_ms(
    uint32_t retry_after_sec,
    uint32_t attempt,
    double u1_unit,
    double u2_unit);

/* Advances failure state and returns the next wait delay in milliseconds. */
uint64_t edr_backoff_next_delay_ms(
    edr_backoff_state_t *st,
    uint32_t retry_after_sec,
    uint64_t now_ms);

/* Control-stream probe state machine (500ms soft target / 3s auto-fallback to 45s long-poll / 6h re-probe). */
void edr_ctrl_probe_init(edr_ctrl_stream_probe_t *probe, uint64_t now_ms);
void edr_ctrl_probe_on_first_frame(edr_ctrl_stream_probe_t *probe);
edr_ctrl_transport_mode_t edr_ctrl_probe_tick(edr_ctrl_stream_probe_t *probe, uint64_t now_ms);
uint64_t edr_ctrl_probe_recommended_timeout_ms(const edr_ctrl_stream_probe_t *probe);

#ifdef __cplusplus
}
#endif

#endif /* EDR_HTTP_BACKOFF_H */
