#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdint.h>
#include <time.h>

static time_t test_wall_seconds;
static int64_t test_mono_ms;
static uint32_t applied_sampling;

static time_t test_time(time_t *out) {
  if (out) *out = test_wall_seconds;
  return test_wall_seconds;
}

/* Exercise the transport's real admission and readiness paths. Replace the
 * two clocks and the downstream sampling callback. No sockets are opened. */
#define time test_time
#include "../src/transport/ingest_http.c"
#undef time

uint64_t edr_monotonic_ns(void) {
  return (uint64_t)test_mono_ms * 1000000ULL;
}

void edr_preprocess_apply_sampling_pct(uint32_t pct) {
  applied_sampling = pct;
}

static void set_clock(int64_t monotonic_ms, time_t wall_seconds) {
  test_mono_ms = monotonic_ms;
  test_wall_seconds = wall_seconds;
}

static void test_boot_clock_correction(void) {
  const time_t corrected = (time_t)1796009301; /* 2026-11-30 03:28:21 UTC */
  assert(setenv("EDR_HTTP_REQUEST_BUDGET_PER_MIN", "600", 1) == 0);
  assert(setenv("EDR_HTTP_BYTE_BUDGET_MB_PER_MIN", "64", 1) == 0);
  assert(setenv("EDR_HTTP_TLS_HANDSHAKE_BUDGET_PER_MIN", "120", 1) == 0);
  set_clock(14961, corrected + 8 * 3600 - 30);
  assert(comm_budget_try(512, 1, 1, 0));
  /* Replay the observed clock correction with synthetic requests over the
   * following 36 minutes. The original clock retained all 120 handshakes. */
  for (int i = 0; i < 120; ++i) {
    set_clock(43780 + i * 18000, corrected + i * 18);
    assert(comm_circuit_allows());
    assert(comm_budget_try(512, 1, 1, 0));
  }
  EdrIngestHttpRuntime runtime;
  edr_ingest_http_get_runtime(&runtime);
  assert(runtime.budget_drop_count == 0);
  assert(!runtime.circuit_open);
}

static void test_reserve_and_circuit_recovery(void) {
  const int64_t window_ms = 2400000;
  const time_t corrected = (time_t)1796011600;
  const time_t future = corrected + 86400;
  assert(setenv("EDR_HTTP_TLS_HANDSHAKE_BUDGET_PER_MIN", "5", 1) == 0);
  assert(setenv("EDR_HTTP_CIRCUIT_OPEN_S", "10", 1) == 0);
  assert(setenv("EDR_BACKPRESSURE_SAMPLING_CAP", "25", 1) == 0);
  s_control_sampling_pct = 100;
  s_control_backpressure_enabled = 1;
  set_clock(window_ms + 1000, corrected);
  for (int i = 0; i < 4; ++i) assert(comm_budget_try(512, 1, 1, 1));
  assert(!comm_budget_try(512, 1, 1, 1));
  assert(edr_ingest_http_telemetry_deferred());
  assert(comm_circuit_allows());

  set_clock(window_ms + 1000, future);
  assert(edr_ingest_http_telemetry_deferred());
  assert(comm_budget_try(512, 1, 1, 0));
  assert(!comm_budget_try(512, 1, 1, 0));
  assert(applied_sampling == 25);

  set_clock(window_ms + 2000, corrected);
  EdrIngestHttpRuntime runtime;
  edr_ingest_http_get_runtime(&runtime);
  assert(runtime.circuit_open);
  assert(runtime.circuit_until_unix_ms == (int64_t)corrected * 1000 + 9000);
  set_clock(window_ms + 10999, future);
  assert(!comm_circuit_allows());
  set_clock(window_ms + 11000, corrected);
  edr_ingest_http_get_runtime(&runtime);
  assert(!runtime.circuit_open && runtime.circuit_until_unix_ms == 0);
  assert(applied_sampling == 100);
  assert(edr_ingest_http_telemetry_deferred());

  set_clock(window_ms + 60000, corrected);
  assert(!edr_ingest_http_telemetry_deferred());
  assert(comm_circuit_allows());
  assert(comm_budget_try(512, 1, 1, 0));
}

static void test_delivery_readiness(void) {
  const int64_t activity_ms = 2500000;
  const time_t corrected = (time_t)1796011760;
  assert(setenv("EDR_CONTROL_STREAM_LEASE_MS", "10000", 1) == 0);
  set_clock(activity_ms, corrected + 8 * 3600);
  runtime_stream_state_set(1, 1);
  note_control_stream_activity();
  note_long_poll_success();

  EdrIngestHttpRuntime runtime;
  set_clock(activity_ms + 5000, corrected);
  edr_ingest_http_get_runtime(&runtime);
  assert(runtime.control_stream_ready && runtime.long_poll_ready);
  assert(runtime.control_stream_lease_deadline_unix_ms == (int64_t)corrected * 1000 + 5000);
  set_clock(activity_ms + 10001, corrected);
  edr_ingest_http_get_runtime(&runtime);
  assert(!runtime.control_stream_ready && runtime.long_poll_ready);
  set_clock(activity_ms + 120001, corrected);
  edr_ingest_http_get_runtime(&runtime);
  assert(!runtime.long_poll_ready);
  note_long_poll_success();
  note_long_poll_failure();
  edr_ingest_http_get_runtime(&runtime);
  assert(!runtime.long_poll_ready);
}

static void test_failure_log_throttle(void) {
  const int64_t failure_ms = 2700000;
  const time_t corrected = (time_t)1796011900;
  assert(setenv("EDR_HTTP_FAILURE_LOG_INTERVAL_MS", "1000", 1) == 0);
  set_clock(failure_ms, corrected);
  log_native_post_failure("heartbeat", -1);
  set_clock(failure_ms + 999, corrected + 86400);
  log_native_post_failure("heartbeat", -1);
  assert(s_native_post_fail_log_suppressed == 1);
  set_clock(failure_ms + 1000, corrected - 86400);
  log_native_post_failure("heartbeat", -1);
  assert(s_native_post_fail_log_suppressed == 0);
}

int main(void) {
  test_boot_clock_correction();
  test_reserve_and_circuit_recovery();
  test_delivery_readiness();
  test_failure_log_throttle();
  puts("HTTP recovery uses elapsed time across system clock corrections");
  return 0;
}
