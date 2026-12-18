#include "edr/correlation_engine.h"
#include "edr/ave_sdk.h"
#include "cJSON.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

uint64_t edr_monotonic_ns(void) { return UINT64_C(20000000000); }
static unsigned emitted;
static const char *expected_rule_id = "R-CORR-INJECT-C2-001";
static const char *expected_kind = "sequence";
static double expected_threshold = 2.0;
static int expected_chain_len = 2;
static unsigned adaptive_raises;
static char last_raised_rule[64];
static int expect_captured_process;
static uint32_t expected_captured_ppid;
static const char *expected_captured_start_key;
static const char *expected_captured_birth;

static uint64_t last_raised_start_key;

static void record_adaptive_raise(int severity, const char *rule_id,
                                  const EdrLiveProcessGeneration *gen) {
  assert(severity >= 3);
  assert(gen && gen->pid > 0 && gen->process_start_key > 0);
  adaptive_raises++;
  snprintf(last_raised_rule, sizeof(last_raised_rule), "%s", rule_id ? rule_id : "");
  last_raised_start_key = gen->process_start_key;
}

void edr_behavior_alert_emit_to_batch(const AVEBehaviorAlert *alert) {
  assert(strstr(alert->user_subject_json, expected_rule_id) != NULL);
  cJSON *subject = cJSON_ParseWithOpts(alert->user_subject_json, NULL, 1);
  const cJSON *basis = cJSON_GetObjectItemCaseSensitive(subject, "evaluation_basis");
  const cJSON *owner = cJSON_GetObjectItemCaseSensitive(basis, "owner");
  const cJSON *kind = cJSON_GetObjectItemCaseSensitive(basis, "kind");
  const cJSON *threshold = cJSON_GetObjectItemCaseSensitive(basis, "threshold");
  const cJSON *matched = cJSON_GetObjectItemCaseSensitive(basis, "matched_count");
  const cJSON *pid = cJSON_GetObjectItemCaseSensitive(basis, "pid");
  const cJSON *timestamp = cJSON_GetObjectItemCaseSensitive(basis, "timestamp_ns");
  const cJSON *chain = cJSON_GetObjectItemCaseSensitive(subject, "evidence_chain");
  char expected_time[32];
  snprintf(expected_time, sizeof(expected_time), "%lld", (long long)alert->timestamp_ns);
  assert(cJSON_IsString(owner) && strcmp(owner->valuestring, "correlation_engine") == 0);
  assert(cJSON_IsString(kind) && strcmp(kind->valuestring, expected_kind) == 0);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(basis, "predicate_matched")));
  assert(cJSON_IsNumber(threshold) && threshold->valuedouble == expected_threshold);
  assert(cJSON_IsNumber(matched) && matched->valuedouble == expected_threshold);
  assert(cJSON_IsNumber(pid) && pid->valuedouble == alert->pid);
  assert(alert->timestamp_ns >= 1577836800000000000LL);
  assert(cJSON_IsString(timestamp) && strcmp(timestamp->valuestring, expected_time) == 0);
  assert(cJSON_IsArray(chain) && cJSON_GetArraySize(chain) == expected_chain_len);
  const cJSON *ev_ts = cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(chain, 0), "event_time_ns");
  assert(cJSON_IsString(ev_ts) && strtoll(ev_ts->valuestring, NULL, 10) >= 1577836800000000000LL);
  if (expect_captured_process) {
    const cJSON *captured = cJSON_GetObjectItemCaseSensitive(subject, "captured_process");
    char expected_source_id[64];
    snprintf(expected_source_id, sizeof(expected_source_id), "bahv_%s_%u",
             expected_time, (unsigned)alert->pid);
    assert(cJSON_IsObject(captured) && cJSON_GetArraySize(captured) == 6);
    assert((uint32_t)cJSON_GetObjectItemCaseSensitive(captured, "pid")->valuedouble == alert->pid);
    assert((uint32_t)cJSON_GetObjectItemCaseSensitive(captured, "parent_pid")->valuedouble == expected_captured_ppid);
    assert(alert->ppid == expected_captured_ppid);
    assert((uint32_t)cJSON_GetObjectItemCaseSensitive(captured, "parent_pid_state")->valuedouble ==
           (expected_captured_ppid ? 1u : 0u));
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(captured, "process_start_key")->valuestring,
                  expected_captured_start_key) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(captured, "process_creation_filetime_100ns")->valuestring,
                  expected_captured_birth) == 0);
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(captured, "source_event_id")->valuestring,
                  expected_source_id) == 0);
  }
  cJSON_Delete(subject);
  emitted++;
}

static void verify_single_event_threshold_match(void) {
  char path[512];
#ifdef _WIN32
  char temporary[MAX_PATH];
  assert(GetTempPathA(sizeof(temporary), temporary));
  assert(GetTempFileNameA(temporary, "cor", 0, path));
  assert(_putenv_s("EDR_CORRELATION_RULES_PATH", path) == 0);
#else
  snprintf(path, sizeof(path), "/tmp/edr-correlation-basis-XXXXXX");
  int fd = mkstemp(path);
  assert(fd >= 0);
  close(fd);
  assert(setenv("EDR_CORRELATION_RULES_PATH", path, 1) == 0);
#endif
  FILE *file = fopen(path, "wb");
  assert(file);
  const char rules[] = "{\"version\":\"test-threshold-one\",\"rules\":[{"
      "\"id\":\"R-CORR-THRESHOLD-ONE\",\"kind\":\"threshold\",\"key\":\"pid\","
      "\"window_ms\":10000,\"th_event_type\":20,\"th_distinct\":false,\"th_threshold\":1}]}";
  assert(fwrite(rules, 1, sizeof(rules) - 1u, file) == sizeof(rules) - 1u);
  assert(fclose(file) == 0);
  expected_rule_id = "R-CORR-THRESHOLD-ONE";
  expected_kind = "threshold";
  expected_threshold = 1.0;
  expected_chain_len = 1;
  edr_correlation_reload();
  EdrSensorInterestEvent interest = {0};
  interest.type = EDR_EVENT_NET_CONNECT;
  interest.pid = 6100u;
  interest.remote_port = 443u;
  unsigned before = emitted;
  edr_correlation_observe_interest(&interest);
  assert(emitted == before + 1u);
  expected_rule_id = "R-CORR-INJECT-C2-001";
  expected_kind = "sequence";
  expected_threshold = 2.0;
  expected_chain_len = 2;
#ifdef _WIN32
  assert(_putenv_s("EDR_CORRELATION_RULES_PATH", "") == 0);
#else
  assert(unsetenv("EDR_CORRELATION_RULES_PATH") == 0);
#endif
  assert(remove(path) == 0);
}

static void verify_script_portscan_and_beacon_rules(void) {
  edr_correlation_configure(1, 1);
  edr_correlation_set_adaptive_raise_fn(record_adaptive_raise);
  edr_correlation_reload();
  unsigned before_emit = emitted;
  unsigned before_raise = adaptive_raises;

  /* Benign chrome.exe probing 6 ports must NOT trigger R-CORR-SCAN-SCRIPT-001. */
  EdrSensorInterestEvent benign = {0};
  benign.type = EDR_EVENT_NET_CONNECT;
  benign.pid = 7101u;
  benign.process_start_key = 9001u;
  benign.process_creation_filetime_100ns = UINT64_C(134348800000000000);
  snprintf(benign.process_name, sizeof(benign.process_name), "%s", "chrome.exe");
  snprintf(benign.remote_ip, sizeof(benign.remote_ip), "%s", "93.184.216.34");
  for (uint32_t p = 8000u; p < 8006u; p++) {
    benign.remote_port = p;
    edr_correlation_observe_interest(&benign);
  }
  assert(emitted == before_emit);

  /* powershell.exe connecting to 6 distinct ports fires R-CORR-SCAN-SCRIPT-001 (T1046)
   * and raises generation-bound adaptive collection. Port-0 probes must be ignored. */
  expected_rule_id = "R-CORR-SCAN-SCRIPT-001";
  expected_kind = "threshold";
  expected_threshold = 6.0;
  expected_chain_len = 6;
  EdrSensorInterestEvent scan = benign;
  scan.pid = 7102u;
  scan.parent_pid = 4100u;
  scan.process_start_key = 9002u;
  snprintf(scan.process_name, sizeof(scan.process_name), "%s", "powershell.exe");
  scan.remote_port = 0u;
  for (int i = 0; i < 6; i++) {
    edr_correlation_observe_interest(&scan);
  }
  assert(emitted == before_emit);

  expect_captured_process = 1;
  expected_captured_ppid = 4100u;
  expected_captured_start_key = "9002";
  expected_captured_birth = "134348800000000000";
  for (uint32_t p = 9001u; p <= 9006u; p++) {
    scan.remote_port = p;
    edr_correlation_observe_interest(&scan);
  }
  assert(emitted == before_emit + 1u);
  assert(adaptive_raises == before_raise + 1u);
  assert(strcmp(last_raised_rule, "R-CORR-SCAN-SCRIPT-001") == 0);
  assert(last_raised_start_key == 9002u);

  /* powershell.exe connecting 4 times to the same (remote_ip, remote_port) fires
   * R-CORR-BEACON-001 (T1071.001). */
  expected_rule_id = "R-CORR-BEACON-001";
  expected_kind = "threshold";
  expected_threshold = 4.0;
  expected_chain_len = 4;
  EdrSensorInterestEvent beacon = benign;
  beacon.pid = 7103u;
  beacon.parent_pid = 4100u;
  beacon.process_start_key = 9003u;
  expected_captured_start_key = "9003";
  snprintf(beacon.process_name, sizeof(beacon.process_name), "%s", "pwsh.exe");
  snprintf(beacon.remote_ip, sizeof(beacon.remote_ip), "%s", "203.0.113.55");
  beacon.remote_port = 8443u;
  for (int i = 0; i < 4; i++) {
    edr_correlation_observe_interest(&beacon);
  }
  assert(emitted == before_emit + 2u);
  assert(adaptive_raises == before_raise + 2u);
  assert(strcmp(last_raised_rule, "R-CORR-BEACON-001") == 0);
  assert(last_raised_start_key == 9003u);

  expect_captured_process = 0;
  edr_correlation_set_adaptive_raise_fn(NULL);
  expected_rule_id = "R-CORR-INJECT-C2-001";
  expected_kind = "sequence";
  expected_threshold = 2.0;
  expected_chain_len = 2;
}

static void verify_syscall_outcomes_do_not_seed_injection_sequences(void) {
  const char *names[] = {"process_vm_writev", "process_vm_writev", "memfd_create",
                        "process_vm_writev", "ptrace", "process_vm_writev", ""};
  const int64_t results[] = {-1, 32, 3, 0, 0, 32, 0};
  edr_correlation_configure(1, 1);
  edr_correlation_reload();
  for (unsigned i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    EdrBehaviorRecord record;
    memset(&record, 0, sizeof(record));
    record.type = EDR_EVENT_PROCESS_INJECT;
    record.pid = 6000u + i;
    record.event_time_ns = INT64_C(20000000000) + (int64_t)i * INT64_C(2000000000);
    snprintf(record.process_name, sizeof(record.process_name), "%s", "test.exe");
    if (names[i][0]) {
      snprintf(record.syscall_sensor, sizeof(record.syscall_sensor), "%s", "auditd");
      snprintf(record.syscall_name, sizeof(record.syscall_name), "%s", names[i]);
      record.syscall_result = results[i];
      record.syscall_result_known = i == 1u ? 0u : 1u;
      record.syscall_success_known = record.syscall_result_known;
      record.syscall_success = results[i] >= 0;
    }
    edr_correlation_evaluate(&record);
    record.type = EDR_EVENT_NET_CONNECT;
    record.event_time_ns += INT64_C(1000000000);
    snprintf(record.net_dst, sizeof(record.net_dst), "%s", "203.0.113.7");
    record.net_dport = 443u;
    edr_correlation_evaluate(&record);
    assert(emitted == (i < 5u ? 0u : i - 4u));
  }
}

int main(void) {
  const uint64_t epoch = UINT64_C(116444736000000000);
  EdrLiveProcessGeneration a = {4242u, 1001u, epoch + UINT64_C(100000000)};
  EdrLiveProcessGeneration b = {4242u, 1002u, epoch + UINT64_C(120000000)};
  EdrCorrelationInjectionObservation observation;
  const int64_t second = INT64_C(1000000000);
  edr_correlation_configure(0, 1);
  edr_correlation_note_injection_for_generation(a.pid, &a, "a.exe", 11 * second, "hollowing");
  assert(edr_correlation_latest_injection(&a, 13 * second, 2 * second, &observation));
  assert(observation.process_start_key == a.process_start_key);
  assert(!edr_correlation_latest_injection(&b, 13 * second, 2 * second, &observation));
  assert(!edr_correlation_latest_injection(&a, 13 * second, second, &observation));
  assert(!edr_correlation_latest_injection(&a, 10 * second, 2 * second, &observation));
  /* Even a caller-provided generation cannot bind an event before its birth. */
  edr_correlation_note_injection_for_generation(b.pid, &b, "b.exe", 11 * second, "invalid");
  assert(!edr_correlation_latest_injection(&b, 13 * second, 2 * second, &observation));
  edr_correlation_note_injection_for_generation(b.pid, &b, "b.exe", 13 * second, "current");
  edr_correlation_note_injection_for_generation(a.pid, &a, "a.exe", 11 * second, "late_old");
  assert(edr_correlation_latest_injection(&b, 14 * second, 2 * second, &observation));
  assert(strcmp(observation.technique, "current") == 0);
  /* Arrival order must not hide the newest event time of the same generation. */
  edr_correlation_note_injection_for_generation(b.pid, &b, "b.exe", 12 * second, "out_of_order");
  assert(edr_correlation_latest_injection(&b, 14 * second, 2 * second, &observation));
  assert(strcmp(observation.technique, "current") == 0);
  EdrLiveProcessGeneration unknown = b;
  unknown.process_start_key = 0;
  assert(!edr_correlation_latest_injection(&unknown, 14 * second, 2 * second, &observation));
  unknown = b; unknown.creation_filetime_100ns++;
  assert(!edr_correlation_latest_injection(&unknown, 14 * second, 2 * second, &observation));
  assert(!edr_correlation_latest_injection(NULL, 14 * second, 2 * second, &observation));
  verify_syscall_outcomes_do_not_seed_injection_sequences();
  verify_single_event_threshold_match();
  verify_script_portscan_and_beacon_rules();
  return 0;
}
