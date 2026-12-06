#include "edr/behavior_record.h"
#include "edr/behavior_from_slot.h"
#include "edr/detection_decision.h"
#include "edr/local_evidence_cache.h"
#include "edr/command.h"
#include "edr/storage_queue.h"
#include "edr/transport_sink.h"
#include "edr/behavior_proto.h"
#include "edr/v1/event.pb.h"
#include <pb_decode.h>
#include "edr/egress_batch_policy.h"
#include "edr/egress_request_policy.h"
#include "edr/p0_rule_match.h"
#include "edr/process_tree_cache.h"
#include "edr/sha256.h"
#include "edr/process_generation.h"
#include "../src/preprocess/process_cached_generation.h"
#include "../src/preprocess/parent_context_snapshot.h"
#include "../src/collector/process_command_preview.h"
#include "cJSON.h"

#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <stdatomic.h>

#if defined(_WIN32)
#include <windows.h>
static void test_setenv(const char *name, const char *value) {
  assert(_putenv_s(name, value) == 0);
}
static void test_unsetenv(const char *name) { assert(_putenv_s(name, "") == 0); }
#else
#include <pthread.h>
#include <spawn.h>
#include <sys/wait.h>
#include <signal.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/resource.h>
extern char **environ;
static const char *s_test_executable;
static void test_setenv(const char *name, const char *value) {
  assert(setenv(name, value, 1) == 0);
}
static void test_unsetenv(const char *name) { assert(unsetenv(name) == 0); }
#endif

#if defined(EDR_HAVE_SQLITE)
#include <sqlite3.h>
#include "../src/storage/evidence_context_store.h"
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
#define RETENTION_SYNC_PROBE_IMPLEMENTATION
#include "retention_sync_probe.h"
static void retention_sync_phase_begin(unsigned round);
static void retention_sync_phase_end(const EdrEvidenceCacheStatus *before,
                                     const EdrEvidenceCacheStatus *after);
#endif

/* Explicit old-layout fixtures keep exercising the supported legacy writer.
 * The seam is restored immediately; all other opens use production defaults. */
static int test_open_legacy_context(const char *path, uint32_t mb, uint32_t hours) {
  edr_local_evidence_cache_test_set_legacy_context_writes(1);
  int rc = edr_local_evidence_cache_open(path, mb, hours);
  edr_local_evidence_cache_test_set_legacy_context_writes(0);
  return rc;
}
#endif

static bool s_test_pressure;
bool edr_resource_preprocess_throttle_active(void) { return s_test_pressure; }
static uint64_t s_test_monotonic_ns = 1000000000ull;
static int s_test_real_monotonic;
static uint64_t soak_monotonic_ns(void) {
#if defined(_WIN32)
  LARGE_INTEGER ticks, frequency;
  assert(QueryPerformanceCounter(&ticks) && QueryPerformanceFrequency(&frequency));
  assert(ticks.QuadPart >= 0 && frequency.QuadPart > 0 &&
      (uint64_t)frequency.QuadPart <= UINT64_MAX / UINT64_C(1000000000));
  return (uint64_t)(ticks.QuadPart / frequency.QuadPart) * UINT64_C(1000000000) +
      (uint64_t)(ticks.QuadPart % frequency.QuadPart) * UINT64_C(1000000000) / (uint64_t)frequency.QuadPart;
#else
  struct timespec now; assert(clock_gettime(CLOCK_MONOTONIC, &now) == 0);
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
#endif
}
uint64_t edr_monotonic_ns(void) {
  return s_test_real_monotonic ? soak_monotonic_ns() : s_test_monotonic_ns;
}
/* The parser's unrelated enforcement side effect is outside this fixture. */
void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { (void)record; }

/* Storage/query/codec/final gates are real. This fixture permits no network
 * delivery; any attempted transport call is a regression, not mocked success. */
int edr_ingest_http_configured(void) { return 0; }
int edr_ingest_http_circuit_open(void) { return 0; }
int edr_ingest_http_telemetry_deferred(void) { return 0; }
int edr_transport_v2_report_events(const char *id,const uint8_t *header,size_t h,
    const uint8_t *body,size_t n) {
  (void)id; (void)header; (void)h; (void)body; (void)n;
  assert(!"unexpected event upload from local evidence test"); return -1;
}

static int make_test_sqlite_path(char *out, size_t cap) {
#if defined(_WIN32)
  char temp[MAX_PATH];
  char file[MAX_PATH];
  DWORD temp_len = GetTempPathA((DWORD)sizeof(temp), temp);
  if (!out || cap == 0u || !temp_len || temp_len >= sizeof(temp) ||
      !GetTempFileNameA(temp, "edr", 0u, file)) {
    return -1;
  }
  if ((size_t)snprintf(out, cap, "%s", file) >= cap) {
    (void)remove(file);
    return -1;
  }
  return 0;
#else
  char pattern[] = "/tmp/edr-local-evidence-XXXXXX";
  int fd;
  if (!out || cap == 0u || (fd = mkstemp(pattern)) < 0) return -1;
  close(fd);
  if ((size_t)snprintf(out, cap, "%s", pattern) >= cap) {
    (void)remove(pattern);
    return -1;
  }
  return 0;
#endif
}

static void cleanup_test_sqlite_path(const char *db) {
  char sidecar[640];
  int n;
  if (!db || !db[0]) return;
  (void)remove(db);
  n = snprintf(sidecar, sizeof(sidecar), "%s-wal", db);
  if (n > 0 && (size_t)n < sizeof(sidecar)) (void)remove(sidecar);
  n = snprintf(sidecar, sizeof(sidecar), "%s-shm", db);
  if (n > 0 && (size_t)n < sizeof(sidecar)) (void)remove(sidecar);
}

static void init_record(EdrBehaviorRecord *r, EdrEventType t) {
  edr_behavior_record_init(r);
  r->type = t;
  r->priority = 1u;
  r->pid = 4242u;
}

/* Local-cache enrichment requires the same authoritative tuple as production
 * P0 records.  Legacy PID-only process-tree entries are deliberately unknown
 * and must not make these tests accidentally prove a cross-generation copy. */
static int put_generation(uint32_t pid, uint32_t ppid, const char *name,
                          const char *cmdline, const char *path,
                          const char *parent_name, uint64_t start_time_ns,
                          uint64_t start_key) {
  return edr_pt_cache_put_generation(
      pid, ppid, name, cmdline, path, parent_name, start_time_ns, start_key,
      133700000000000000ULL + start_key);
}

static void set_record_generation(EdrBehaviorRecord *r, uint64_t start_key) {
  assert(r != NULL);
  r->process_start_key = start_key;
  r->process_creation_filetime_100ns = 133700000000000000ULL + start_key;
}

static uint64_t test_filetime_unix_ns(uint64_t creation_filetime_100ns) {
  const uint64_t epoch = UINT64_C(116444736000000000);
  assert(creation_filetime_100ns > epoch);
  assert(creation_filetime_100ns - epoch <= UINT64_MAX / 100u);
  return (creation_filetime_100ns - epoch) * 100u;
}

static uint64_t test_unix_ns_to_filetime(uint64_t unix_ns) {
  return UINT64_C(116444736000000000) + unix_ns / 100u;
}

static void fill_text(char *out, size_t cap, size_t length, char seed) {
  assert(out != NULL && length < cap);
  for (size_t i = 0u; i < length; ++i) {
    out[i] = (char)(seed + (char)(i % 17u));
  }
  out[length] = '\0';
}

static void test_checknetisolation_standard_low_risk_is_not_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_NET_CONNECT);
  snprintf(r.process_name, sizeof(r.process_name), "CheckNetIsolation.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\CheckNetIsolation.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "CheckNetIsolation.exe LoopbackExempt -a -n=Microsoft.Test");
  snprintf(r.net_dst, sizeof(r.net_dst), "127.0.0.1");
  r.net_dport = 80u;
  assert(edr_local_evidence_cache_is_candidate(&r) == 0);
}

static void test_checknetisolation_high_risk_port_is_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_NET_CONNECT);
  snprintf(r.process_name, sizeof(r.process_name), "CheckNetIsolation.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\CheckNetIsolation.exe");
  snprintf(r.net_dst, sizeof(r.net_dst), "10.0.0.5");
  r.net_dport = 445u;
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static void test_checknetisolation_p1_context_is_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_NET_CONNECT);
  snprintf(r.process_name, sizeof(r.process_name), "CheckNetIsolation.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\CheckNetIsolation.exe");
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"severity\":\"P1\"}");
  r.net_dport = 80u;
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static void test_weak_file_event_is_not_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.pid = 0u;
  snprintf(r.file_path, sizeof(r.file_path), "badname");
  assert(edr_local_evidence_cache_is_candidate(&r) == 0);
}

static void test_weak_file_event_p1_context_is_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.pid = 0u;
  snprintf(r.file_path, sizeof(r.file_path), "badname");
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"priority\":\"P1\"}");
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static void test_high_signal_process_is_candidate(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_PROCESS_CREATE);
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "powershell.exe -NoProfile -EncodedCommand SQBFAFgA");
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static void test_pmfe_names_and_negative_values_are_not_signals(void) {
  static const char *const negative[] = {
      "{\"schema\":\"agent_decision_v1\",\"detection_trigger\":{\"pmfe_scan\":false}}",
      "{\"schema\":\"agent_decision_v1\",\"engine_evidence\":{\"pmfe_snapshot\":\"\"}}",
      "{\"schema\":\"agent_decision_v1\",\"notes\":\"documentation mentions pmfe\"}",
      "{\"schema\":\"agent_decision_v1\",\"detection_trigger\":{\"pmfe_scan\":\"true\"}}",
      "{\"schema\":\"agent_decision_v1\",\"engine_evidence\":{\"schema\":\"pmfe_result_v1\",\"verdict\":\"clean\",\"signals\":{\"stomp_suspicious\":0}}}",
      "{\"schema\":\"agent_decision_v1\",\"engine_evidence\":{\"schema\":\"pmfe_result_v1\",\"verdict\":\"suspicious\",\"signals\":{\"stomp_suspicious\":0},\"evidence\":{\"pmfe_snapshot\":\"\"}}}",
      "{\"schema\":\"agent_decision_v1\",\"engine_evidence\":{\"schema\":\"pmfe_result_v1\",\"verdict\":\"suspicious\",\"signals\":{\"stomp_suspicious\":\"1\"}}}",
  };
  EdrBehaviorRecord r;
  for (size_t i = 0; i < sizeof(negative) / sizeof(negative[0]); ++i) {
    init_record(&r, EDR_EVENT_NET_CONNECT);
    snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
    snprintf(r.net_dst, sizeof(r.net_dst), "127.0.0.1");
    r.net_dport = 443u;
    snprintf(r.detection_context, sizeof(r.detection_context), "%s", negative[i]);
    assert(edr_local_evidence_cache_is_candidate(&r) == 0);
  }
  init_record(&r, EDR_EVENT_PROCESS_CREATE);
  snprintf(r.cmdline, sizeof(r.cmdline), "example.exe pmfe-user-notes.txt");
  assert(edr_local_evidence_cache_is_candidate(&r) == 0);
  snprintf(r.detection_context, sizeof(r.detection_context),
           "{\"schema\":\"agent_decision_v1\",\"engine_evidence\":{\"schema\":\"pmfe_result_v1\",\"status\":\"completed\",\"verdict\":\"suspicious\",\"signals\":{\"stomp_suspicious\":1}}}");
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static void test_command_evidence_normalization_and_script_path(void) {
  char normalized[1024];
  char script_path[1024];
  char long_command[EDR_BR_STR_CMDLINE];
  char long_normalized[EDR_BR_STR_LONG];
  const char *command =
      "\"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\"  "
      "-NoProfile -File \"C:\\Ops\\Maintenance Script.ps1\"";
  assert(edr_p0_normalize_command_for_evidence(command, normalized,
                                               sizeof(normalized)) == 0);
  assert(strcmp(normalized,
                "c:/windows/system32/windowspowershell/v1.0/powershell.exe "
                "-noprofile -file c:/ops/maintenance script.ps1") == 0);
  assert(edr_p0_extract_script_path(command, script_path,
                                    sizeof(script_path)) == 1);
  assert(strcmp(script_path, "C:\\Ops\\Maintenance Script.ps1") == 0);
  assert(edr_p0_extract_script_path("powershell.exe -Command Get-Process",
                                    script_path, sizeof(script_path)) == 0);

  memset(long_command, 'A', sizeof(long_command) - 1u);
  long_command[sizeof(long_command) - 1u] = '\0';
  assert(edr_p0_normalize_command_for_evidence(
             long_command, long_normalized, sizeof(long_normalized)) == 1);
  assert(strlen(long_normalized) == sizeof(long_normalized) - 1u);
  /* Whitespace removed by normalization does not count as lost command data. */
  memset(long_command, 'A', sizeof(long_normalized) - 1u);
  memset(long_command + sizeof(long_normalized) - 1u, ' ',
         sizeof(long_command) - sizeof(long_normalized));
  long_command[sizeof(long_command) - 1u] = '\0';
  assert(edr_p0_normalize_command_for_evidence(
             long_command, long_normalized, sizeof(long_normalized)) == 0);
}

static void test_nonstandard_checknetisolation_path_not_suppressed_by_p1_noise(void) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_NET_CONNECT);
  snprintf(r.process_name, sizeof(r.process_name), "CheckNetIsolation.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Users\\Public\\CheckNetIsolation.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "CheckNetIsolation.exe LoopbackExempt");
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"confidence\":0.9}");
  r.net_dport = 80u;
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
}

static int g_summary_count;
static EdrBehaviorRecord g_summary_last;

static void summary_capture(const EdrBehaviorRecord *r) {
  /* The aggregate is copied before this callback. Re-entering the cache
   * proves flush does not retain the cache mutex across caller code. */
  char status[512];
  edr_local_evidence_cache_status_json(status, sizeof(status));
  assert(status[0] != '\0');
  g_summary_count++;
  if (r) {
    g_summary_last = *r;
  }
}

static void test_behavior_summary_flush_coalesced_events(void) {
  g_summary_count = 0;
  memset(&g_summary_last, 0, sizeof(g_summary_last));
  const int64_t base_ns = 1779338600000000017LL;
  char process_name[256], aggregate_key[160] = "93.184.216.34:80:";
  const size_t network_prefix = strlen(aggregate_key);
  /* Quotes and backslashes require twice the space in the wire. The
   * aggregation key also ends just before a partially copied UTF-8 scalar. */
  for (size_t i = 0; i < sizeof(process_name) - 4u; ++i)
    process_name[i] = i % 2u ? '\\' : '"';
  memcpy(process_name + sizeof(process_name) - 4u, "\xe6\xb5\x8b", 4u);
  for (size_t i = network_prefix; i < sizeof(aggregate_key) - 2u; ++i)
    aggregate_key[i] = i % 2u ? '\\' : '"';
  for (int i = 0; i < 6; i++) {
    EdrBehaviorRecord r;
    init_record(&r, EDR_EVENT_NET_CONNECT);
    r.pid = 7777u;
    set_record_generation(&r, 7777u);
    r.event_time_ns = base_ns + (int64_t)i * 1000000LL; /* 同一分钟内 */
    snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-sum-1");
    strcpy(r.process_name, process_name);
    snprintf(r.net_dst, sizeof(r.net_dst), "93.184.216.34");
    r.net_dport = 80u; /* 非高危端口 -> 普通事件 -> 进入聚合 */
    snprintf(r.net_proto, sizeof(r.net_proto), "tcp");
    snprintf(r.dns_query, sizeof(r.dns_query), "%s\xe6\xb5\x8b",
             aggregate_key + network_prefix);
    edr_local_evidence_cache_record_behavior(&r);
  }
  /* 窗口未关闭：当前分钟内 flush 不应产出。 */
  edr_local_evidence_cache_flush_summaries(base_ns + 1000000000LL, summary_capture);
  assert(g_summary_count == 0);
  /* 推进到下一分钟，窗口关闭：应产出一条摘要，count>=5。 */
  edr_local_evidence_cache_flush_summaries(base_ns + 60000000000LL, summary_capture);
  assert(g_summary_count == 1);
  assert(g_summary_last.type == EDR_EVENT_BEHAVIOR_SUMMARY);
  assert(g_summary_last.priority == 2u);
  assert(g_summary_last.pid == 7777u);
  cJSON *summary = cJSON_Parse(g_summary_last.detection_context);
  assert(summary);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(summary, "type")),
                 "behavior_summary"));
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(summary, "count")) == 6);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(summary, "process_name")),
                 process_name));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(summary, "aggregate_key")),
                 aggregate_key));
  assert(strstr(g_summary_last.detection_context, "\"first_seen_ns\":1779338600000000017,"));
  assert(strstr(g_summary_last.detection_context, "\"last_seen_ns\":1779338600005000017,"));
  cJSON_Delete(summary);
  /* 再次 flush，槽位已清空，不应重复产出。 */
  edr_local_evidence_cache_flush_summaries(base_ns + 120000000000LL, summary_capture);
  assert(g_summary_count == 1);
}

static void test_behavior_summary_below_threshold_no_emit(void) {
  g_summary_count = 0;
  const int64_t base_ns = 1779341600000000000LL;
  for (int i = 0; i < 3; i++) { /* 低于默认阈值 5 */
    EdrBehaviorRecord r;
    init_record(&r, EDR_EVENT_NET_CONNECT);
    r.pid = 8888u;
    set_record_generation(&r, 8888u);
    r.event_time_ns = base_ns + (int64_t)i * 1000000LL;
    snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-sum-2");
    snprintf(r.process_name, sizeof(r.process_name), "telemetry.exe");
    snprintf(r.net_dst, sizeof(r.net_dst), "93.184.216.34");
    r.net_dport = 80u;
    snprintf(r.net_proto, sizeof(r.net_proto), "tcp");
    edr_local_evidence_cache_record_behavior(&r);
  }
  edr_local_evidence_cache_flush_summaries(base_ns + 60000000000LL, summary_capture);
  assert(g_summary_count == 0);
}

static void test_behavior_summary_local_only_flush(void) {
  const int64_t base_ns = 1779345200000000000LL;
  EdrEvidenceCacheStatus before, after;
  g_summary_count = 0;
  for (int i = 0; i < 6; i++) {
    EdrBehaviorRecord r;
    init_record(&r, EDR_EVENT_NET_CONNECT);
    r.pid = 9999u;
    set_record_generation(&r, 9999u);
    r.event_time_ns = base_ns + (int64_t)i * 1000000LL;
    snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-local-summary");
    snprintf(r.process_name, sizeof(r.process_name), "telemetry.exe");
    snprintf(r.net_dst, sizeof(r.net_dst), "93.184.216.34");
    r.net_dport = 80u;
    snprintf(r.net_proto, sizeof(r.net_proto), "tcp");
    edr_local_evidence_cache_record_behavior(&r);
  }
  edr_local_evidence_cache_get_status(&before);
  assert(before.aggregate_slots_used > 0u);
  edr_local_evidence_cache_flush_summaries(base_ns + 60000000000LL, NULL);
  edr_local_evidence_cache_get_status(&after);
  assert(after.aggregate_slots_used < before.aggregate_slots_used);
  assert(after.summaries_emitted == before.summaries_emitted);
  assert(g_summary_count == 0);
}

static void test_identity_status_counter_basics(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  const int64_t generation_start = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec - 1000LL;
  edr_pt_cache_init();
  assert(put_generation(91002u, 1u, "identity.exe", "", "", "",
                        (uint64_t)generation_start, 0x91002u) == 0);
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.identity_observations_total == 0u && st.process_slots_used <= st.process_slots_capacity);
  EdrBehaviorRecord miss;
  init_record(&miss, EDR_EVENT_PROCESS_CREATE);
  miss.pid = 91001u;
  edr_local_evidence_cache_enrich_behavior(&miss);
  edr_local_evidence_cache_get_status(&st);
  assert(st.process_cache_misses == 1u && st.identity_enrich_attempts == 1u && st.identity_cache_misses == 1u);
  EdrBehaviorRecord observed;
  init_record(&observed, EDR_EVENT_PROCESS_CREATE);
  observed.pid = 91002u;
  observed.event_time_ns = generation_start + 1000000LL;
  snprintf(observed.process_name, sizeof(observed.process_name), "identity.exe");
  snprintf(observed.username, sizeof(observed.username), "SYSTEM");
  snprintf(observed.identity_quality, sizeof(observed.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&observed);
  EdrBehaviorRecord hit;
  init_record(&hit, EDR_EVENT_PROCESS_CREATE);
  hit.pid = 91002u;
  hit.event_time_ns = generation_start + 2000000LL;
  snprintf(hit.process_name, sizeof(hit.process_name), "identity.exe");
  edr_local_evidence_cache_enrich_behavior(&hit);
  edr_local_evidence_cache_get_status(&st);
  assert(st.identity_observations_total == 1u && st.identity_target_4688 == 1u);
  assert(st.process_cache_hits == 1u && st.identity_cache_hits == 1u && st.identity_cache_misses == 1u);
  char json[16384]; /* Match the production heartbeat buffer. */
  edr_local_evidence_cache_status_json(json, sizeof(json));
  assert(strstr(json, "\"observations_total\":1") != NULL);
  assert(strstr(json, "\"generation_unknown_rejects\"") != NULL);
  edr_local_evidence_cache_close();
}

#if defined(EDR_HAVE_SQLITE)
static void assert_cache_health_pressure(int db_open, int pressure) {
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_open == db_open);
  assert(status.pressure_active == (uint32_t)pressure);
  const size_t capacities[] = {16384u, 1600u};
  for (size_t i = 0u; i < sizeof(capacities) / sizeof(capacities[0]); ++i) {
    char fragment[16384], document[16400];
    edr_local_evidence_cache_status_json(fragment, capacities[i]);
    int written = snprintf(document, sizeof(document), "{%s}", fragment);
    assert(written > 0 && (size_t)written < sizeof(document));
    cJSON *root = cJSON_Parse(document); assert(root);
    cJSON *cache = cJSON_GetObjectItemCaseSensitive(root, "evidence_cache");
    cJSON *open_value = cJSON_GetObjectItemCaseSensitive(cache, "db_open");
    cJSON *pressure_value = cJSON_GetObjectItemCaseSensitive(cache, "pressure_active");
    assert(cJSON_IsBool(open_value) && cJSON_IsTrue(open_value) == db_open);
    assert(cJSON_IsBool(pressure_value) && cJSON_IsTrue(pressure_value) == pressure);
    if (i == 1u) {
      cJSON *truncated = cJSON_GetObjectItemCaseSensitive(cache, "status");
      assert(cJSON_IsString(truncated) && strcmp(truncated->valuestring, "truncated") == 0);
    }
    cJSON_Delete(root);
  }
}

static void test_unavailable_cache_health_is_degraded(void) {
  char parent_file[512], invalid_child[544];
  assert(make_test_sqlite_path(parent_file, sizeof(parent_file)) == 0);
  int written = snprintf(invalid_child, sizeof(invalid_child), "%s/child.db", parent_file);
  assert(written > 0 && (size_t)written < sizeof(invalid_child));
  s_test_pressure = false;
  edr_local_evidence_cache_close();
  assert_cache_health_pressure(0, 1);
  /* A regular file cannot be the database's parent directory. The real open
   * fails without resource throttling and must remain visibly degraded. */
  assert(edr_local_evidence_cache_open(invalid_child, 8u, 24u) != 0);
  assert_cache_health_pressure(0, 1);
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  assert_cache_health_pressure(1, 0);
  s_test_pressure = true;
  assert_cache_health_pressure(1, 1);
  s_test_pressure = false;
  assert_cache_health_pressure(1, 0);
  edr_local_evidence_cache_close();
  assert_cache_health_pressure(0, 1);
  cleanup_test_sqlite_path(parent_file);
}

static uint64_t sqlite_table_count(const char *path, const char *table) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  char sql[96];
  uint64_t count = 0u;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(snprintf(sql, sizeof(sql), "SELECT COUNT(*) FROM %s;", table) > 0);
  assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  count = (uint64_t)sqlite3_column_int64(stmt, 0);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  return count;
}

static int64_t sqlite_scalar_integer(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  int64_t result = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  assert(sqlite3_close(db) == SQLITE_OK);
  return result;
}

/* Only the explicit capacity contract uses these observations. File sizes are
 * the public status sample; live pages come from a later readonly connection.
 * Neither is the writer's exact COMMIT boundary or its uncommitted snapshot. */
static int s_capacity_admission_observe;
static unsigned s_capacity_admission_observations;
static void capacity_admission_observe(const char *path, const char *scenario,
    const char *phase, const EdrEvidenceCacheStatus *sample, int read_live) {
  if (!s_capacity_admission_observe) return;
  EdrEvidenceCacheStatus current;
  if (!sample) { edr_local_evidence_cache_get_status(&current); sample = &current; }
  int64_t live = read_live ? sqlite_scalar_integer(path,
      "SELECT (page_count-freelist_count)*page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;") : -1;
  assert(!read_live || live >= 0);
  assert(++s_capacity_admission_observations <= 64u);
  printf("capacity_admission_observation scenario=%s phase=%s limit_bytes=%llu "
      "db_bytes=%llu wal_bytes=%llu shm_bytes=%llu physical_available=%u "
      "live_observed=%d live_bytes=%lld live_scope=%s "
      "atomic_size_live_snapshot=0 exact_commit=0 admitted=%llu rejected=%llu "
      "candidate_writes=%llu transaction_failures=%llu capacity_cause=%u sqlite_rc=%u\n",
      scenario, phase, (unsigned long long)sample->max_db_mb * UINT64_C(1048576),
      (unsigned long long)sample->db_bytes, (unsigned long long)sample->wal_bytes,
      (unsigned long long)sample->shm_bytes, (unsigned)sample->physical_accounting_available,
      read_live, (long long)live, read_live ? "committed_readonly_snapshot" : "unobserved",
      (unsigned long long)sample->candidate_admitted,
      (unsigned long long)sample->candidate_rejected,
      (unsigned long long)sample->p0_candidates_written,
      (unsigned long long)sample->candidate_transaction_failures,
      (unsigned)sample->capacity_last_cause, (unsigned)sample->capacity_last_sqlite_rc);
  assert(fflush(stdout) == 0);
}

static int sqlite_table_has_column(const char *path, const char *table, const char *column) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  char sql[128];
  int found = 0;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(snprintf(sql, sizeof(sql), "PRAGMA table_info(%s);", table) > 0);
  assert(sqlite3_prepare_v2(db, sql, -1, &stmt, NULL) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *name = (const char *)sqlite3_column_text(stmt, 1);
    if (name && strcmp(name, column) == 0) {
      found = 1;
      break;
    }
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  return found;
}

static void sqlite_assert_process_parent_edge(
    const char *path, const char *endpoint_id, uint32_t pid,
    const char *parent_start_key, const char *parent_creation,
    const char *parent_source, const char *parent_name,
    const char *parent_path) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(
             db,
             "SELECT parent_process_start_key,"
             "parent_process_creation_filetime_100ns,"
             "parent_process_generation_source,parent_name,parent_path "
             "FROM process_cache WHERE endpoint_id=? AND pid=?;",
             -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, endpoint_id, -1, SQLITE_TRANSIENT) ==
         SQLITE_OK);
  assert(sqlite3_bind_int64(stmt, 2, (sqlite3_int64)pid) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 0),
                parent_start_key) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 1),
                parent_creation) == 0);
  if (strcmp((const char *)sqlite3_column_text(stmt, 2),parent_source) != 0)
    fprintf(stderr,"parent edge source: pid=%u expected=%s actual=%s\n",pid,parent_source,
            (const char *)sqlite3_column_text(stmt,2));
  assert(strcmp((const char *)sqlite3_column_text(stmt, 2), parent_source) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 3), parent_name) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 4), parent_path) == 0);
  assert(sqlite3_step(stmt) == SQLITE_DONE);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_exec_create_legacy_cache(const char *path) {
  sqlite3 *db = NULL;
  char *error = NULL;
  const char *sql =
      "CREATE TABLE process_cache ("
      "endpoint_id TEXT NOT NULL,tenant_id TEXT,pid INTEGER NOT NULL,ppid INTEGER,"
      "name TEXT,path TEXT,cmdline TEXT,parent_name TEXT,parent_path TEXT,"
      "first_seen_ns INTEGER,last_seen_ns INTEGER,PRIMARY KEY(endpoint_id,pid));"
      "CREATE TABLE p0_candidates ("
      "id INTEGER PRIMARY KEY AUTOINCREMENT,candidate_id TEXT UNIQUE,endpoint_id TEXT,tenant_id TEXT,"
      "event_time_ns INTEGER,type INTEGER,pid INTEGER,ppid INTEGER,process_name TEXT,exe_path TEXT,"
      "cmdline TEXT,file_path TEXT,dns_query TEXT,net_dst TEXT,net_dport INTEGER,reg_key_path TEXT,"
      "reg_value_name TEXT,reg_op TEXT,detection_context TEXT,context_pre_count INTEGER,"
      "context_post_until_ns INTEGER,created_ns INTEGER);";
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_exec(db, sql, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_exec_create_legacy_context_artifacts(const char *path,
                                                        int include_invalid) {
  sqlite3 *db = NULL;
  char *error = NULL;
  const char *schema =
      "CREATE TABLE artifacts ("
      "artifact_id TEXT PRIMARY KEY,endpoint_id TEXT,tenant_id TEXT,candidate_id TEXT,"
      "artifact_type TEXT,path TEXT,sha256 TEXT,manifest_json TEXT,created_ns INTEGER,"
      "upload_status TEXT,minio_key TEXT);";
  const char *rows =
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES("
      "'legacy-a:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',"
      "'ep-legacy-context','tenant','legacy-a','post_context','','',"
      "'{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-a\","
      "\"event_time_ns\":9007199254740993,"
      "\"source_event_id\":\"legacy-source\",\"source_completeness\":\"COMPLETE\"}',"
      "9000000000000000100,'local_manifest','');"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES("
      "'legacy-b:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',"
      "'ep-legacy-context','tenant','legacy-b','post_context','','',"
      "'{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-b\","
      "\"source_event_id\":\"legacy-source\","
      "\"source_completeness\":\"CORRELATION_MISSING\"}',"
      "9000000000000000101,'local_manifest','');"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES("
      "'legacy-c:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',"
      "'ep-legacy-context','tenant','legacy-c','post_context','','',"
      "'{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-c\","
      "\"event_time_ns\":9007199254740993,"
      "\"source_event_id\":\"legacy-source\",\"source_completeness\":\"COMPLETE\"}',"
      "9000000000000000102,'local_manifest','');";
  const char *invalid_row =
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES("
      "'legacy-invalid:post_context:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',"
      "'ep-legacy-context','tenant','legacy-invalid','post_context','','',"
      "'{\"schema\":\"p0_post_context_event.v1\",\"source_event_id\":\"bad\"}',"
      "9000000000000000103,'local_manifest','');";
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_exec(db, schema, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  error = NULL;
  assert(sqlite3_exec(db, rows, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  error = NULL;
  if (include_invalid) {
    assert(sqlite3_exec(db, invalid_row, NULL, NULL, &error) == SQLITE_OK);
    sqlite3_free(error);
  }
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_set_legacy_context_manifest(const char *path,
                                               const char *candidate_id,
                                               const char *manifest,
                                               size_t manifest_len) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_prepare_v2(
             db, "UPDATE artifacts SET manifest_json=? WHERE candidate_id=?;",
             -1, &stmt, NULL) == SQLITE_OK);
  assert(manifest_len <= (size_t)INT32_MAX);
  assert(sqlite3_bind_text(stmt, 1, manifest, (int)manifest_len,
                           SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 2, candidate_id, -1, SQLITE_TRANSIENT) ==
         SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_DONE);
  assert(sqlite3_changes(db) == 1);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_candidate_id_for_source_event(const char *path, const char *source_event_id,
                                                 char *out, size_t out_cap) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  unsigned matches = 0u;
  assert(out && out_cap > 0u);
  out[0] = '\0';
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT candidate_id,manifest_json FROM artifacts WHERE artifact_type='p0_context_bundle';",
      -1, &stmt, NULL) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *candidate_id = (const char *)sqlite3_column_text(stmt, 0);
    const char *manifest = (const char *)sqlite3_column_text(stmt, 1);
    cJSON *json = cJSON_Parse(manifest ? manifest : "");
    cJSON *source = json ? cJSON_GetObjectItemCaseSensitive(json, "source_event_id") : NULL;
    if (cJSON_IsString(source) && source->valuestring &&
        strcmp(source->valuestring, source_event_id) == 0) {
      assert(candidate_id != NULL);
      snprintf(out, out_cap, "%s", candidate_id);
      matches++;
    }
    cJSON_Delete(json);
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(matches == 1u && out[0] != '\0');
}

static void sqlite_assert_candidate_enrichment(const char *path, const char *candidate_id,
                                                const char *exe_path, const char *start_key,
                                                const char *generation_source,
                                                const char *completeness) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT exe_path,process_start_key,process_generation_source,source_completeness "
      "FROM p0_candidates WHERE candidate_id=?;", -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 0), exe_path) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 1), start_key) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 2), generation_source) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 3), completeness) == 0);
  assert(sqlite3_step(stmt) == SQLITE_DONE);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_assert_candidate_completeness(const char *path, const char *candidate_id,
                                                 const char *completeness,
                                                 const char *truncated_fields) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT source_completeness,source_truncated_fields FROM p0_candidates WHERE candidate_id=?;",
      -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 0), completeness) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 1), truncated_fields) == 0);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static uint64_t sqlite_post_artifact_count(const char *path, const char *candidate_id,
                                           const char *source_event_id) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  uint64_t count = 0u;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT manifest_json FROM " EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW " "
      "WHERE artifact_type='post_context' AND candidate_id=?;",
      -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *manifest = (const char *)sqlite3_column_text(stmt, 0);
    cJSON *json = cJSON_Parse(manifest ? manifest : "");
    cJSON *source = json ? cJSON_GetObjectItemCaseSensitive(json, "source_event_id") : NULL;
    assert(json != NULL);
    if (cJSON_IsString(source) && source->valuestring &&
        strcmp(source->valuestring, source_event_id) == 0) {
      count++;
    }
    cJSON_Delete(json);
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  return count;
}

static void sqlite_assert_post_artifact_completeness(const char *path,
                                                      const char *candidate_id,
                                                      const char *source_event_id,
                                                      const char *expected) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  unsigned matches = 0u;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT manifest_json FROM " EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW " "
      "WHERE artifact_type='post_context' AND candidate_id=?;",
      -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *manifest = (const char *)sqlite3_column_text(stmt, 0);
    cJSON *json = cJSON_Parse(manifest ? manifest : "");
    cJSON *source = json ? cJSON_GetObjectItemCaseSensitive(json, "source_event_id") : NULL;
    cJSON *completeness = json
        ? cJSON_GetObjectItemCaseSensitive(json, "source_completeness") : NULL;
    assert(json != NULL);
    if (cJSON_IsString(source) && source->valuestring &&
        strcmp(source->valuestring, source_event_id) == 0) {
      assert(cJSON_IsString(completeness) && completeness->valuestring);
      assert(strcmp(completeness->valuestring, expected) == 0);
      matches++;
    }
    cJSON_Delete(json);
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(matches == 1u);
}

static void sqlite_assert_materialized_manifest_contains(const char *path,
                                                         const char *candidate_id,
                                                         const char *expected) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  const char *manifest;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(
             db,
             "SELECT manifest_json FROM "
             EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW
             " WHERE artifact_type='post_context' AND candidate_id=?;",
             -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) ==
         SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  manifest = (const char *)sqlite3_column_text(stmt, 0);
  assert(manifest && strstr(manifest, expected) != NULL);
  assert(sqlite3_step(stmt) == SQLITE_DONE);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static uint64_t sqlite_post_artifact_total(const char *path, const char *candidate_id) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  uint64_t count = 0u;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT COUNT(*) FROM " EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW " "
      "WHERE artifact_type='post_context' AND candidate_id=?;",
      -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  count = (uint64_t)sqlite3_column_int64(stmt, 0);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  return count;
}

static void sqlite_assert_all_artifact_manifests_parse(const char *path) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT manifest_json FROM "
                                EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW ";",
                            -1, &stmt, NULL) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *manifest = (const char *)sqlite3_column_text(stmt, 0);
    cJSON *json = cJSON_Parse(manifest ? manifest : "");
    assert(json != NULL);
    cJSON_Delete(json);
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
}

static void sqlite_bundle_manifest_for_source_event(const char *path, const char *source_event_id,
                                                    char *out, size_t out_cap) {
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  unsigned matches = 0u;
  assert(out && out_cap > 0u);
  out[0] = '\0';
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db,
      "SELECT manifest_json FROM artifacts WHERE artifact_type='p0_context_bundle';",
      -1, &stmt, NULL) == SQLITE_OK);
  while (sqlite3_step(stmt) == SQLITE_ROW) {
    const char *manifest = (const char *)sqlite3_column_text(stmt, 0);
    cJSON *json = cJSON_Parse(manifest ? manifest : "");
    cJSON *source = json ? cJSON_GetObjectItemCaseSensitive(json, "source_event_id") : NULL;
    if (cJSON_IsString(source) && source->valuestring &&
        strcmp(source->valuestring, source_event_id) == 0) {
      snprintf(out, out_cap, "%s", manifest ? manifest : "");
      matches++;
    }
    cJSON_Delete(json);
  }
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(matches == 1u && out[0] != '\0');
}

static void assert_manifest_generation(const char *manifest, const char *start_key,
                                       const char *creation, const char *source) {
  cJSON *root = cJSON_Parse(manifest ? manifest : "");
  cJSON *actual_start;
  cJSON *actual_creation;
  cJSON *actual_source;
  assert(root != NULL);
  actual_start = cJSON_GetObjectItemCaseSensitive(root, "process_start_key");
  actual_creation = cJSON_GetObjectItemCaseSensitive(
      root, "process_creation_filetime_100ns");
  actual_source = cJSON_GetObjectItemCaseSensitive(root, "process_generation_source");
  assert(cJSON_IsString(actual_start) && actual_start->valuestring &&
         strcmp(actual_start->valuestring, start_key) == 0);
  assert(cJSON_IsString(actual_creation) && actual_creation->valuestring &&
         strcmp(actual_creation->valuestring, creation) == 0);
  assert(cJSON_IsString(actual_source) && actual_source->valuestring &&
         strcmp(actual_source->valuestring, source) == 0);
  cJSON_Delete(root);
}

static void assert_manifest_source_truncation(const char *manifest,
                                              const char *source_completeness,
                                              const char *source_fields) {
  cJSON *root = cJSON_Parse(manifest ? manifest : "");
  cJSON *actual_completeness;
  cJSON *actual_fields;
  assert(root != NULL);
  actual_completeness = cJSON_GetObjectItemCaseSensitive(root, "source_completeness");
  actual_fields = cJSON_GetObjectItemCaseSensitive(root, "source_truncated_fields");
  assert(cJSON_IsString(actual_completeness) && actual_completeness->valuestring &&
         strcmp(actual_completeness->valuestring, source_completeness) == 0);
  assert(cJSON_IsString(actual_fields) && actual_fields->valuestring &&
         strcmp(actual_fields->valuestring, source_fields) == 0);
  cJSON_Delete(root);
}

static void test_candidate_commit_failure_leaves_no_dedupe_or_context_state(void) {
  const char *db = "local_evidence_cache_commit_failure.sqlite";
  (void)remove(db);
  (void)remove("local_evidence_cache_commit_failure.sqlite-wal");
  (void)remove("local_evidence_cache_commit_failure.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  EdrBehaviorRecord candidate;
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 73101u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-commit-boundary");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "commit-boundary-event");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.0.0.55");
  candidate.net_dport = 445u;
  candidate.process_start_key = 0x73101u;
  candidate.process_creation_filetime_100ns = 133700000000000001ULL;

  capacity_admission_observe(db,"commit_failure","pre_record",NULL,1);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  edr_local_evidence_cache_record_behavior(&candidate);
  EdrEvidenceCacheStatus failed;
  edr_local_evidence_cache_get_status(&failed);
  capacity_admission_observe(db,"commit_failure","failed_public_record_end",&failed,1);
  assert(failed.candidate_requests == 1u);
  assert(failed.candidate_reused == 0u);
  assert(failed.candidate_admission_attempts == 1u);
  assert(failed.candidate_admitted == 0u);
  assert(failed.candidate_rejected == 1u);
  assert(failed.candidate_transaction_failures == 1u);
  assert(failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] == 1u);
  assert(failed.records_written == 0u && failed.p0_candidates_written == 0u);
  assert(failed.artifacts_written == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 0u);
  assert(sqlite_table_count(db, "artifacts") == 0u);

  /* A failed candidate must not leave a post-context window that upgrades a
   * following ordinary event into a persisted artifact. */
  EdrBehaviorRecord ordinary = candidate;
  ordinary.priority = 1u;
  ordinary.event_time_ns += 1000000LL;
  snprintf(ordinary.process_name, sizeof(ordinary.process_name), "telemetry.exe");
  ordinary.net_dport = 80u;
  edr_local_evidence_cache_record_behavior(&ordinary);
  EdrEvidenceCacheStatus after_ordinary;
  edr_local_evidence_cache_get_status(&after_ordinary);
  assert(after_ordinary.artifacts_written == 0u);
  assert(sqlite_table_count(db, "artifacts") == 0u);

  /* The identical candidate is an admission retry, not a reuse, because the
   * failed transaction was never allowed to populate the short-window index. */
  edr_local_evidence_cache_record_behavior(&candidate);
  EdrEvidenceCacheStatus committed;
  edr_local_evidence_cache_get_status(&committed);
  capacity_admission_observe(db,"commit_failure","retry_public_record_end",&committed,1);
  assert(committed.candidate_requests == 2u);
  assert(committed.candidate_reused == 0u);
  assert(committed.candidate_admission_attempts == 2u);
  assert(committed.candidate_admitted == 1u);
  assert(committed.candidate_rejected == 1u);
  assert(committed.candidate_transaction_failures == 1u);
  assert(committed.records_written == 1u && committed.p0_candidates_written == 1u);
  assert(committed.artifacts_written == 1u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  assert(sqlite_table_count(db, "artifacts") == 1u);

  /* This is deliberately only current-process, in-memory short-window reuse.
   * It makes no claim that a reopened database produces a cache hit. */
  edr_local_evidence_cache_record_behavior(&candidate);
  EdrEvidenceCacheStatus reused;
  edr_local_evidence_cache_get_status(&reused);
  assert(reused.candidate_requests == 3u);
  assert(reused.candidate_reused == 1u);
  assert(reused.candidate_admission_attempts == 2u);
  assert(reused.candidate_admitted == 1u);
  assert(reused.candidate_rejected == 1u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);

  char full_json[16384];
  edr_local_evidence_cache_status_json(full_json, sizeof(full_json));
  assert(strstr(full_json, "\"candidate_admission\"") != NULL);
  assert(strstr(full_json, "\"reuse_scope\":\"local_in_process_evidence\"") != NULL);
  assert(strstr(full_json, "\"utilization_bps\"") != NULL);
  assert(strstr(full_json, "\"oldest\"") != NULL);
  char full_document[16400];
  assert(snprintf(full_document, sizeof(full_document), "{%s}", full_json) > 0);
  cJSON *full_root = cJSON_Parse(full_document);
  assert(full_root != NULL);
  cJSON *full_cache = cJSON_GetObjectItemCaseSensitive(full_root, "evidence_cache");
  assert(cJSON_IsObject(full_cache));
  assert(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(full_cache, "candidate_admission")));
  assert(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(full_cache, "utilization_bps")));
  cJSON_Delete(full_root);
  char small_json[1600];
  edr_local_evidence_cache_status_json(small_json, sizeof(small_json));
  assert(small_json[0] != '\0');
  assert(small_json[strlen(small_json) - 1u] == '}');
  char small_document[1700];
  assert(snprintf(small_document, sizeof(small_document), "{%s}", small_json) > 0);
  cJSON *small_root = cJSON_Parse(small_document);
  assert(small_root != NULL);
  cJSON *small_cache = cJSON_GetObjectItemCaseSensitive(small_root, "evidence_cache");
  cJSON *small_status = cJSON_GetObjectItemCaseSensitive(small_cache, "status");
  assert(cJSON_IsObject(small_cache));
  assert(cJSON_IsString(small_status) && strcmp(small_status->valuestring, "truncated") == 0);
  cJSON_Delete(small_root);

  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_commit_failure.sqlite-wal");
  (void)remove("local_evidence_cache_commit_failure.sqlite-shm");
}

static void test_legacy_post_context_normalizes_without_losing_variants(void) {
  const char *db = "local_evidence_cache_legacy_context.sqlite";
  (void)remove(db);
  (void)remove("local_evidence_cache_legacy_context.sqlite-wal");
  (void)remove("local_evidence_cache_legacy_context.sqlite-shm");
  sqlite_exec_create_legacy_context_artifacts(db, 0);

  assert(test_open_legacy_context(db, 8u, 24u) == 0);
  /* Legacy rows remain available to an older binary; the materialized view
   * suppresses their normalized duplicates. */
  assert(sqlite_table_count(db, "artifacts") == 3u);
  assert(sqlite_table_count(db, "context_facts") == 2u);
  assert(sqlite_table_count(db, "candidate_context_refs") == 3u);
  assert(sqlite_table_count(db,
                            EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW) == 3u);
  sqlite_assert_post_artifact_completeness(db, "legacy-a", "legacy-source",
                                           "COMPLETE");
  sqlite_assert_post_artifact_completeness(db, "legacy-b", "legacy-source",
                                           "CORRELATION_MISSING");
  sqlite_assert_post_artifact_completeness(db, "legacy-c", "legacy-source",
                                           "COMPLETE");
  sqlite_assert_materialized_manifest_contains(
      db, "legacy-a", "\"event_time_ns\":9007199254740993");
  sqlite_assert_materialized_manifest_contains(
      db, "legacy-a", "\"candidate_id\":\"legacy-a\"");
  edr_local_evidence_cache_close();

  /* Simulate a newer normalized enrichment, then an older binary adding one
   * legacy row while downgraded. Reopen must not let the retained older B row
   * overwrite its newer ref, but must import the genuinely new D row. */
  {
    sqlite3 *raw = NULL;
    char *error = NULL;
    const char *sql =
        "UPDATE candidate_context_refs SET "
        "fact_id=(SELECT fact_id FROM candidate_context_refs WHERE candidate_id='legacy-a'),"
        "created_ns=9000000000000000200 WHERE candidate_id='legacy-b';"
        "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES("
        "'legacy-d:post_context:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',"
        "'ep-legacy-context','tenant','legacy-d','post_context','','',"
        "'{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-d\","
        "\"source_event_id\":\"legacy-downgrade-source\","
        "\"source_completeness\":\"COMPLETE\"}',"
        "9000000000000000104,'local_manifest','');";
    assert(sqlite3_open(db, &raw) == SQLITE_OK);
    assert(sqlite3_exec(raw, sql, NULL, NULL, &error) == SQLITE_OK);
    sqlite3_free(error);
    assert(sqlite3_close(raw) == SQLITE_OK);
  }

  /* Reopen is idempotent for prior rows and imports the downgrade row.
   * The superseded legacy fact has no current retirement owner and survives. */
  assert(test_open_legacy_context(db, 8u, 24u) == 0);
  assert(sqlite_table_count(db, "context_facts") == 3u);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM context_facts f WHERE NOT EXISTS(SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=f.fact_id);")==1);
  assert(sqlite_table_count(db, "candidate_context_refs") == 4u);
  assert(sqlite_table_count(db,
                            EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW) == 4u);
  sqlite_assert_post_artifact_completeness(db, "legacy-d",
                                           "legacy-downgrade-source", "COMPLETE");
  sqlite_assert_post_artifact_completeness(db, "legacy-b", "legacy-source",
                                           "COMPLETE");
  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_legacy_context.sqlite-wal");
  (void)remove("local_evidence_cache_legacy_context.sqlite-shm");
}

static void test_legacy_context_corrupt_fact_blocks_reference(void) {
  const char *db = "local_evidence_cache_corrupt_context_fact.sqlite";
  sqlite3 *raw = NULL;
  char *error = NULL;
  const char *corrupt_sql =
      "UPDATE context_facts SET manifest_template_json="
      "'{\"candidate_id\":null,\"corrupt\":true}' WHERE fact_id=("
      "SELECT fact_id FROM candidate_context_refs WHERE candidate_id='legacy-b');"
      "DELETE FROM candidate_context_refs WHERE candidate_id='legacy-b';";
  cleanup_test_sqlite_path(db);
  sqlite_exec_create_legacy_context_artifacts(db, 0);
  assert(test_open_legacy_context(db, 8u, 24u) == 0);
  edr_local_evidence_cache_close();

  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, corrupt_sql, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(raw) == SQLITE_OK);

  assert(test_open_legacy_context(db, 8u, 24u) == -1);
  assert(sqlite_table_count(db, "context_facts") == 2u);
  assert(sqlite_table_count(db, "candidate_context_refs") == 2u);
  cleanup_test_sqlite_path(db);
}

static void test_malformed_legacy_context_manifests_are_rejected(void) {
  static const char syntax_error[] =
      "{\"candidate_id\":\"legacy-b\",}";
  static const char trailing_data[] =
      "{\"candidate_id\":\"legacy-b\"} trailing";
  static const char invalid_utf8[] =
      "{\"candidate_id\":\"legacy-b\",\"path\":\"\xc3(" "\"}";
  static const struct {
    const char *path;
    const char *manifest;
    size_t length;
  } cases[] = {
      {"local_evidence_cache_legacy_syntax.sqlite", syntax_error,
       sizeof(syntax_error) - 1u},
      {"local_evidence_cache_legacy_trailing.sqlite", trailing_data,
       sizeof(trailing_data) - 1u},
      {"local_evidence_cache_legacy_utf8.sqlite", invalid_utf8,
       sizeof(invalid_utf8) - 1u},
  };
  for (size_t i = 0u; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    cleanup_test_sqlite_path(cases[i].path);
    sqlite_exec_create_legacy_context_artifacts(cases[i].path, 0);
    sqlite_set_legacy_context_manifest(cases[i].path, "legacy-b",
                                       cases[i].manifest, cases[i].length);
    assert(test_open_legacy_context(cases[i].path, 8u, 24u) == -1);
    assert(sqlite_table_count(cases[i].path, "context_facts") == 0u);
    assert(sqlite_table_count(cases[i].path, "candidate_context_refs") == 0u);
    cleanup_test_sqlite_path(cases[i].path);
  }
}

static void test_invalid_legacy_post_context_rolls_back_normalization(void) {
  const char *db = "local_evidence_cache_invalid_legacy_context.sqlite";
  (void)remove(db);
  (void)remove("local_evidence_cache_invalid_legacy_context.sqlite-wal");
  (void)remove("local_evidence_cache_invalid_legacy_context.sqlite-shm");
  sqlite_exec_create_legacy_context_artifacts(db, 1);

  assert(test_open_legacy_context(db, 8u, 24u) == -1);
  /* Schema creation is additive, but all data movement rolls back together:
   * valid rows processed before the malformed row remain in legacy storage. */
  assert(sqlite_table_count(db, "artifacts") == 4u);
  assert(sqlite_table_count(db, "context_facts") == 0u);
  assert(sqlite_table_count(db, "candidate_context_refs") == 0u);
  (void)remove(db);
  (void)remove("local_evidence_cache_invalid_legacy_context.sqlite-wal");
  (void)remove("local_evidence_cache_invalid_legacy_context.sqlite-shm");
}

static void test_context_write_budget_cannot_starve_later_candidate(void) {
  const char *db = "local_evidence_cache_write_budget.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord context;
  EdrBehaviorRecord critical_context;
  EdrEvidenceCacheStatus status;
  int64_t base;

  (void)remove(db);
  (void)remove("local_evidence_cache_write_budget.sqlite-wal");
  (void)remove("local_evidence_cache_write_budget.sqlite-shm");
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "8");
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74101u;
  /* Keep this candidate window open across two event-time minutes so a late
   * record can prove that resource admission uses processing time. */
  candidate.event_time_ns = base - 90LL * 1000000000LL;
  candidate.process_start_key = UINT64_C(0x74101);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074101);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-budget-reserve");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "budget-candidate-a");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.0.0.74");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);

  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_FILE_READ;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.process_name, sizeof(context.process_name), "telemetry.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "telemetry.exe --context");
  snprintf(context.file_path, sizeof(context.file_path), "C:\\Data\\ordinary.txt");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  for (unsigned i = 0u; i < 6u; ++i) {
    context.event_time_ns = base + (int64_t)(i + 1u) * 1000000LL;
    snprintf(context.event_id, sizeof(context.event_id), "budget-context-%u", i);
    edr_local_evidence_cache_record_behavior(&context);
  }
  {
    EdrEvidenceCacheStatus before_late, after_late;
    edr_local_evidence_cache_get_status(&before_late);
    context.event_time_ns = base - 60LL * 1000000000LL;
    snprintf(context.event_id, sizeof(context.event_id), "budget-context-late");
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_get_status(&after_late);
    assert(after_late.write_budget_ordinary_context_used ==
           before_late.write_budget_ordinary_context_used);
    assert(after_late.write_budget_ordinary_context_dropped >
           before_late.write_budget_ordinary_context_dropped);
  }

  critical_context = candidate;
  critical_context.priority = 1u;
  critical_context.type = EDR_EVENT_PROCESS_CREATE;
  critical_context.net_dst[0] = '\0';
  critical_context.net_dport = 0u;
  snprintf(critical_context.process_name, sizeof(critical_context.process_name),
           "parent-helper.exe");
  snprintf(critical_context.cmdline, sizeof(critical_context.cmdline),
           "parent-helper.exe --benign");
  assert(edr_local_evidence_cache_is_candidate(&critical_context) == 0);
  for (unsigned i = 0u; i < 18u; ++i) {
    critical_context.event_time_ns = base + 8000000LL + (int64_t)i * 100000LL;
    snprintf(critical_context.event_id, sizeof(critical_context.event_id),
             "budget-critical-context-%u", i);
    edr_local_evidence_cache_record_behavior(&critical_context);
  }

  candidate.pid = 74102u;
  candidate.event_time_ns = base + 10000000LL;
  candidate.process_start_key = UINT64_C(0x74102);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074102);
  snprintf(candidate.event_id, sizeof(candidate.event_id), "budget-candidate-b");
  edr_local_evidence_cache_record_behavior(&candidate);
  for (unsigned i = 0u; i < 15u; ++i) {
    candidate.pid = 74103u + i;
    candidate.event_time_ns = base + 11000000LL + (int64_t)i * 1000000LL;
    candidate.process_start_key = UINT64_C(0x74103) + i;
    candidate.process_creation_filetime_100ns = UINT64_C(133700000000074103) + i;
    snprintf(candidate.event_id, sizeof(candidate.event_id), "budget-candidate-extra-%u", i);
    edr_local_evidence_cache_record_behavior(&candidate);
  }

  edr_local_evidence_cache_get_status(&status);
  assert(status.physical_bytes == status.db_bytes + status.wal_bytes + status.shm_bytes);
  assert(status.write_budget_base_limit == 8u);
  assert(status.write_budget_limit == 4u);
  assert(status.write_budget_used == 4u);
  assert(status.write_budget_critical_context_used == 0u);
  assert(status.write_budget_critical_context_limit == 0u);
  assert(status.write_budget_ordinary_context_used == 4u);
  assert(status.write_budget_ordinary_context_limit == 4u);
  assert(status.write_budget_context_dropped >= 2u);
  assert(status.context_failure_reasons[EDR_EVIDENCE_FAILURE_WRITE_BUDGET] == status.write_budget_context_dropped);
  assert(status.write_budget_ordinary_context_dropped >= 2u);
  assert(status.write_budget_critical_context_dropped == 0u);
  assert(status.write_budget_candidate_dropped == 0u);
  assert(status.candidate_admitted == 17u);
  assert(status.candidate_rejected == 0u);
  assert(status.artifacts_written == 39u);

  char health_json[8192];
  edr_local_evidence_cache_status_json(health_json, sizeof(health_json));
  assert(strstr(health_json, "\"scope\":\"context_only\"") != NULL);
  assert(strstr(health_json, "\"candidate\":{\"mode\":\"exempt\",\"dropped\":0}") != NULL);
  assert(strstr(health_json,
                "\"critical_context\":{\"mode\":\"capacity_bound\",\"used\":0,\"limit\":0") != NULL);
  assert(strstr(health_json, "\"ordinary_context\":{\"used\":4,\"limit\":4") != NULL);

  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  (void)remove(db);
  (void)remove("local_evidence_cache_write_budget.sqlite-wal");
  (void)remove("local_evidence_cache_write_budget.sqlite-shm");
}

static void test_post_context_exact_replay_charges_only_durable_changes(void) {
  const char *db = "local_evidence_cache_post_context_replay.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate_a;
  EdrBehaviorRecord candidate_b;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus before_context;
  EdrEvidenceCacheStatus before_replay;
  EdrEvidenceCacheStatus after_replay;
  EdrEvidenceCacheStatus after_update;
  EdrEvidenceCacheStatus after_exhaustion;
  char candidate_a_id[160];
  char candidate_b_id[160];
  int64_t base;

  (void)remove(db);
  (void)remove("local_evidence_cache_post_context_replay.sqlite-wal");
  (void)remove("local_evidence_cache_post_context_replay.sqlite-shm");
  /* Candidate setup remains outside the context budget. Enabling the small
   * budget afterwards isolates exactly the post-context change accounting. */
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "0");
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  init_record(&candidate_a, EDR_EVENT_NET_CONNECT);
  candidate_a.priority = 3u;
  candidate_a.pid = 74201u;
  candidate_a.event_time_ns = base;
  candidate_a.process_start_key = UINT64_C(0x74201);
  candidate_a.process_creation_filetime_100ns = UINT64_C(133700000000074201);
  snprintf(candidate_a.endpoint_id, sizeof(candidate_a.endpoint_id), "ep-context-replay");
  snprintf(candidate_a.event_id, sizeof(candidate_a.event_id), "replay-candidate-a");
  snprintf(candidate_a.process_name, sizeof(candidate_a.process_name), "powershell.exe");
  snprintf(candidate_a.net_dst, sizeof(candidate_a.net_dst), "10.0.0.201");
  candidate_a.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate_a);

  candidate_b = candidate_a;
  candidate_b.event_time_ns = base + 1000000LL;
  snprintf(candidate_b.event_id, sizeof(candidate_b.event_id), "replay-candidate-b");
  snprintf(candidate_b.net_dst, sizeof(candidate_b.net_dst), "10.0.0.202");
  edr_local_evidence_cache_record_behavior(&candidate_b);
  sqlite_candidate_id_for_source_event(db, "replay-candidate-a", candidate_a_id,
                                       sizeof(candidate_a_id));
  sqlite_candidate_id_for_source_event(db, "replay-candidate-b", candidate_b_id,
                                       sizeof(candidate_b_id));
  edr_local_evidence_cache_get_status(&before_context);

  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "4");
  context = candidate_a;
  context.priority = 1u;
  context.type = EDR_EVENT_FILE_READ;
  context.event_time_ns = base + 2000000LL;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.event_id, sizeof(context.event_id), "post-context-replay");
  snprintf(context.process_name, sizeof(context.process_name), "parent-helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "parent-helper.exe --benign");
  snprintf(context.file_path, sizeof(context.file_path), "C:\\Data\\replay-context.txt");
  snprintf(context.source_completeness, sizeof(context.source_completeness),
           "CORRELATION_MISSING");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);

  /* One immutable fact plus two bounded candidate edges is one atomic
   * normalized payload admission, not two duplicated payload writes. */
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&before_replay);
  assert(before_replay.candidate_admitted == 2u);
  assert(before_replay.candidate_rejected == 0u);
  assert(before_replay.write_budget_ordinary_context_used == 1u);
  assert(before_replay.context_facts_written ==
         before_context.context_facts_written + 1u);
  assert(before_replay.context_refs_written ==
         before_context.context_refs_written + 2u);
  assert(sqlite_post_artifact_count(db, candidate_a_id, "post-context-replay") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b_id, "post-context-replay") == 1u);

  for (unsigned i = 0u; i < 100u; ++i) {
    edr_local_evidence_cache_record_behavior(&context);
  }
  edr_local_evidence_cache_get_status(&after_replay);
  assert(after_replay.write_budget_ordinary_context_used ==
         before_replay.write_budget_ordinary_context_used);
  assert(after_replay.artifacts_written == before_replay.artifacts_written);
  assert(after_replay.write_budget_ordinary_context_dropped ==
         before_replay.write_budget_ordinary_context_dropped);
  assert(sqlite_post_artifact_count(db, candidate_a_id, "post-context-replay") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b_id, "post-context-replay") == 1u);

  /* The identity is unchanged but the manifest is richer. Store an immutable
   * new fact version and repoint both edges atomically for one payload unit. */
  snprintf(context.source_completeness, sizeof(context.source_completeness), "COMPLETE");
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_update);
  assert(after_update.write_budget_ordinary_context_used == 2u);
  assert(after_update.context_facts_written ==
         before_context.context_facts_written + 2u);
  assert(after_update.context_refs_written ==
         before_context.context_refs_written + 4u);
  assert(after_update.artifacts_written == after_replay.artifacts_written + 2u);
  sqlite_assert_post_artifact_completeness(db, candidate_a_id, "post-context-replay",
                                           "COMPLETE");
  sqlite_assert_post_artifact_completeness(db, candidate_b_id, "post-context-replay",
                                           "COMPLETE");

  /* Ordinary limit is base/2 == 2. A new normalized fact cannot fit;
   * budget rejection must leave neither candidate with a partial row. */
  context.event_time_ns++;
  snprintf(context.event_id, sizeof(context.event_id), "post-context-over-budget");
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_exhaustion);
  assert(after_exhaustion.write_budget_ordinary_context_used == 2u);
  assert(after_exhaustion.write_budget_ordinary_context_dropped ==
         after_update.write_budget_ordinary_context_dropped + 1u);
  assert(after_exhaustion.artifacts_written == after_update.artifacts_written);
  assert(after_exhaustion.candidate_rejected == 0u);
  assert(sqlite_post_artifact_count(db, candidate_a_id, "post-context-over-budget") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_b_id, "post-context-over-budget") == 0u);

  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  (void)remove(db);
  (void)remove("local_evidence_cache_post_context_replay.sqlite-wal");
  (void)remove("local_evidence_cache_post_context_replay.sqlite-shm");
}

static void test_context_fanout_owner_set_is_atomic(void) {
  const char *db = "local_evidence_cache_owner_set.sqlite";
  for (unsigned fault = 0; fault < 5u; ++fault) {
    EdrBehaviorRecord candidate, context;
    EdrEvidenceCacheStatus before, after;
    char ids[2][160];
    struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
    int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
    (void)remove(db); (void)remove("local_evidence_cache_owner_set.sqlite-wal");
    (void)remove("local_evidence_cache_owner_set.sqlite-shm");
    assert(edr_local_evidence_cache_open(db, 16u, 24u) == 0);
    init_record(&candidate, EDR_EVENT_NET_CONNECT);
    candidate.pid = 74501u; candidate.ppid = 74500u;
    candidate.process_start_key = 74501u;
    candidate.process_creation_filetime_100ns = UINT64_C(133700000000074501);
    candidate.parent_process_start_key = 74500u;
    candidate.parent_process_creation_filetime_100ns = UINT64_C(133700000000074500);
    candidate.parent_pid_state = EDR_PARENT_PID_KNOWN;
    strcpy(candidate.parent_resolution_source, "live_parent_generation");
    strcpy(candidate.parent_name, "owner-parent.exe");
    strcpy(candidate.endpoint_id, "ep-owner-set"); strcpy(candidate.tenant_id, "owner-tenant");
    strcpy(candidate.process_name, "owner-child.exe");
    candidate.net_dport = 445u;
    for (unsigned i = 0; i < 2u; ++i) {
      candidate.event_time_ns = now + (int64_t)i;
      snprintf(candidate.event_id, sizeof(candidate.event_id), "owner-candidate-%u", i);
      snprintf(candidate.net_dst, sizeof(candidate.net_dst), "192.0.2.%u", i + 1u);
      edr_behavior_bind_parent_context(&candidate);
      edr_local_evidence_cache_record_behavior(&candidate);
      sqlite_candidate_id_for_source_event(db, candidate.event_id, ids[i], sizeof(ids[i]));
    }
    edr_local_evidence_cache_get_status(&before);
    /* Both the child and parent roles match each candidate. The public
     * producer must de-duplicate those IDs before validating the owner set. */
    assert(before.context_windows_used == 4u);
    sqlite3 *raw = NULL; assert(sqlite3_open(db, &raw) == SQLITE_OK);
    /* Corrupt only this disposable fixture after the RAM windows were
     * published, to exercise the transaction's independent owner check. The
     * normal floor/identity guards otherwise reject these mutations first. */
    if (fault > 0u && fault < 4u)
      assert(sqlite3_exec(raw, "DROP TRIGGER alert_context_floor_v1_update;", NULL, NULL, NULL) == SQLITE_OK);
    if (fault == 4u)
      assert(sqlite3_exec(raw, "DROP TRIGGER context_window_floor_v1_eligible;"
          "DROP TRIGGER alert_context_floor_v1_eligible;", NULL, NULL, NULL) == SQLITE_OK);
    char *sql = NULL;
    if (fault == 1u) sql = sqlite3_mprintf("UPDATE p0_candidates SET endpoint_id='other-endpoint' WHERE candidate_id=%Q", ids[1]);
    else if (fault == 2u) sql = sqlite3_mprintf("UPDATE p0_candidates SET tenant_id='other-tenant' WHERE candidate_id=%Q", ids[1]);
    else if (fault == 3u) sql = sqlite3_mprintf("UPDATE p0_candidates SET candidate_id='missing-owner-fixture' WHERE candidate_id=%Q", ids[1]);
    else if (fault == 4u) sql = sqlite3_mprintf("INSERT INTO context_retirement_progress(candidate_id,phase,reason) VALUES(%Q,2,1);"
        "UPDATE p0_candidates SET local_retention_state='retirement_eligible' WHERE candidate_id=%Q", ids[1], ids[1]);
    if (sql) { assert(sqlite3_exec(raw, sql, NULL, NULL, NULL) == SQLITE_OK); sqlite3_free(sql); }
    uint64_t facts = sqlite_table_count(db, "context_facts");
    uint64_t refs = sqlite_table_count(db, "context_reference_projection");
    context = candidate; context.type = EDR_EVENT_PROCESS_CREATE;
    context.event_time_ns = now + 1000; context.net_dst[0] = '\0'; context.net_dport = 0;
    strcpy(context.event_id, "owner-context"); strcpy(context.cmdline, "owner-child.exe --ordinary");
    edr_behavior_bind_parent_context(&context);
    assert(!edr_local_evidence_cache_is_candidate(&context));
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_get_status(&after);
    assert(sqlite_table_count(db, "context_facts") == facts + (fault ? 0u : 1u));
    assert(sqlite_table_count(db, "context_reference_projection") == refs + (fault ? 0u : 2u));
    for (unsigned i = 0; i < 2u; ++i)
      assert(sqlite_post_artifact_count(db, ids[i], "owner-context") == (fault ? 0u : 1u));
    if (fault) {
      assert(after.context_failure_reasons[EDR_EVIDENCE_FAILURE_INVALID] ==
          before.context_failure_reasons[EDR_EVIDENCE_FAILURE_INVALID] + 1u);
      assert(after.context_refs_written == before.context_refs_written);
    }
    assert(sqlite3_close(raw) == SQLITE_OK); edr_local_evidence_cache_close();
    (void)remove(db); (void)remove("local_evidence_cache_owner_set.sqlite-wal");
    (void)remove("local_evidence_cache_owner_set.sqlite-shm");
  }
  puts("context_owner_set roles_deduplicated=1 missing_owner=1 endpoint_scope=1 tenant_scope=1 retired_owner=1 atomic=1");
}

/* Explicit diagnostic mode only; ordinary contracts keep their original I/O. */
static int s_retention_cost_diagnostic;
static void retention_cost_mark(const char *stage, unsigned step);

static void test_context_fanout_owner_set_maximum(void) {
  const char *db = "local_evidence_cache_owner_maximum.sqlite";
  EdrBehaviorRecord r; struct timespec ts;
  (void)remove(db); (void)remove("local_evidence_cache_owner_maximum.sqlite-wal");
  (void)remove("local_evidence_cache_owner_maximum.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 64u, 24u) == 0);
  retention_cost_mark("fanout_opened",0);
  init_record(&r, EDR_EVENT_NET_CONNECT); r.pid=74601u; r.ppid=0;
  r.parent_pid_state=EDR_PARENT_PID_EXPLICIT_ZERO;
  r.process_start_key=74601u; r.process_creation_filetime_100ns=UINT64_C(133700000000074601);
  strcpy(r.endpoint_id,"ep-owner-maximum"); strcpy(r.tenant_id,"owner-tenant");
  strcpy(r.process_name,"owner-maximum.exe"); strcpy(r.net_dst,"192.0.2.1"); r.net_dport=445u;
  for(unsigned i=0;i<256u;++i) {
    r.event_time_ns=now+(int64_t)i;
    snprintf(r.event_id,sizeof(r.event_id),"maximum-owner-%u",i);
    edr_local_evidence_cache_record_behavior(&r);
    if ((i+1u)%64u==0u) retention_cost_mark("fanout_seeded",i+1u);
  }
  EdrEvidenceCacheStatus before,after; edr_local_evidence_cache_get_status(&before);
  assert(before.candidate_admitted==256u && before.context_windows_used==256u);
  uint64_t refs=sqlite_table_count(db,"context_reference_projection"),facts=sqlite_table_count(db,"context_facts");
  r.type=EDR_EVENT_PROCESS_CREATE; r.net_dst[0]='\0'; r.net_dport=0; r.event_time_ns=now+1000;
  strcpy(r.event_id,"maximum-owner-context"); strcpy(r.cmdline,"owner-maximum.exe --ordinary");
  assert(!edr_local_evidence_cache_is_candidate(&r));
  retention_cost_mark("fanout_ready",256u);
  edr_local_evidence_cache_record_behavior(&r);
  retention_cost_mark("fanout_written",256u);
  edr_local_evidence_cache_get_status(&after);
  assert(after.context_refs_written==before.context_refs_written+256u);
  assert(sqlite_table_count(db,"context_reference_projection")==refs+256u);
  assert(sqlite_table_count(db,"context_facts")==facts+1u);
  retention_cost_mark("fanout_verified",256u);
  edr_local_evidence_cache_close();
  retention_cost_mark("fanout_closed",256u);
  (void)remove(db); (void)remove("local_evidence_cache_owner_maximum.sqlite-wal");
  (void)remove("local_evidence_cache_owner_maximum.sqlite-shm");
  puts("context_owner_set maximum_owners=256 complete_fanout=1");
}

static void test_critical_context_high_fanout_is_atomically_bounded(void) {
  const char *db = "local_evidence_cache_shared_context_fanout.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus baseline;
  EdrEvidenceCacheStatus after_quota;
  EdrEvidenceCacheStatus after_drop;
  EdrEvidenceCacheStatus before_failure;
  EdrEvidenceCacheStatus after_failure;
  EdrEvidenceCacheStatus after_retry;
  char candidate_ids[20][160];
  uint64_t baseline_facts;
  uint64_t baseline_refs;
  uint64_t baseline_materialized;
  int64_t base;

  (void)remove(db);
  (void)remove("local_evidence_cache_shared_context_fanout.sqlite-wal");
  (void)remove("local_evidence_cache_shared_context_fanout.sqlite-shm");
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "0");
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 16u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74301u;
  candidate.event_time_ns = base;
  candidate.process_start_key = UINT64_C(0x74301);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074301);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-shared-fanout");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  candidate.net_dport = 445u;
  for (unsigned i = 0u; i < 20u; ++i) {
    candidate.event_time_ns = base + (int64_t)i * 1000LL;
    snprintf(candidate.event_id, sizeof(candidate.event_id), "fanout-candidate-%u", i);
    snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.3.%u", i + 1u);
    edr_local_evidence_cache_record_behavior(&candidate);
    sqlite_candidate_id_for_source_event(db, candidate.event_id, candidate_ids[i],
                                         sizeof(candidate_ids[i]));
  }
  edr_local_evidence_cache_get_status(&baseline);
  baseline_facts = sqlite_table_count(db, "context_facts");
  baseline_refs = sqlite_table_count(db, "context_reference_projection");
  baseline_materialized = sqlite_table_count(
      db, EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW);

  /* Twenty associations per source remain bounded by the context-window table
   * and consume one immutable fact transaction per source event. */
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "80");
  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.process_name, sizeof(context.process_name), "parent-helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "parent-helper.exe --benign");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  for (unsigned i = 0u; i < 4u; ++i) {
    context.event_time_ns = base + 1000000LL + (int64_t)i;
    snprintf(context.event_id, sizeof(context.event_id), "fanout-context-%u", i);
    edr_local_evidence_cache_record_behavior(&context);
  }
  edr_local_evidence_cache_get_status(&after_quota);
  assert(after_quota.write_budget_limit == 40u);
  assert(after_quota.write_budget_used == 0u);
  assert(after_quota.write_budget_critical_context_used == 0u);
  assert(after_quota.write_budget_critical_context_limit == 0u);
  assert(after_quota.write_budget_critical_context_dropped == 0u);
  assert(after_quota.context_facts_written == baseline.context_facts_written + 4u);
  assert(after_quota.context_refs_written == baseline.context_refs_written + 80u);
  assert(after_quota.context_ref_writes_by_event_type[EDR_EVENT_PROCESS_CREATE] == 80u);
  char ref_sources_json[256];
  assert(edr_local_evidence_cache_context_ref_write_sources_json(
             ref_sources_json, sizeof(ref_sources_json)) > 0);
  assert(strstr(ref_sources_json, "\"1\":80") != NULL);
  assert(after_quota.artifacts_written == baseline.artifacts_written + 80u);
  assert(sqlite_table_count(db, "context_facts") == baseline_facts + 4u);
  assert(sqlite_table_count(db, "context_reference_projection") == baseline_refs + 80u);
  assert(sqlite_table_count(db,
                            EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW) ==
         baseline_materialized + 80u);
  for (unsigned i = 0u; i < 20u; ++i) {
    assert(sqlite_post_artifact_count(db, candidate_ids[i], "fanout-context-3") == 1u);
  }

  /* Exact replay remains free because neither the immutable fact nor any edge
   * changes. */
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_drop);
  assert(after_drop.write_budget_critical_context_used == 0u);
  assert(after_drop.write_budget_critical_context_dropped == 0u);
  assert(after_drop.context_facts_written == after_quota.context_facts_written);
  assert(after_drop.context_refs_written == after_quota.context_refs_written);

  /* The fact and all twenty refs share the commit boundary. */
  context.event_time_ns++;
  snprintf(context.event_id, sizeof(context.event_id), "fanout-context-commit-failure");
  edr_local_evidence_cache_get_status(&before_failure);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_failure);
  assert(after_failure.records_dropped == before_failure.records_dropped + 1u);
  assert(after_failure.context_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] ==
         before_failure.context_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] + 1u);
  assert(after_failure.last_error[0] != '\0');
  assert(after_failure.context_facts_written == before_failure.context_facts_written);
  assert(after_failure.context_refs_written == before_failure.context_refs_written);
  assert(sqlite_table_count(db, "context_facts") == baseline_facts + 4u);
  assert(sqlite_table_count(db, "context_reference_projection") == baseline_refs + 80u);
  for (unsigned i = 0u; i < 20u; ++i) {
    assert(sqlite_post_artifact_count(db, candidate_ids[i],
                                      "fanout-context-commit-failure") == 0u);
  }
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_retry);
  assert(after_retry.context_facts_written == before_failure.context_facts_written + 1u);
  assert(after_retry.context_refs_written == before_failure.context_refs_written + 20u);
  for (unsigned i = 0u; i < 20u; ++i) {
    assert(sqlite_post_artifact_count(db, candidate_ids[i],
                                      "fanout-context-commit-failure") == 1u);
  }

  /* Abort the second ref after the first has stepped successfully. Reusing
   * a statement must not leave a partial fact/ref transaction or a stale bind. */
  sqlite3 *raw = NULL;
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  uint64_t refs_before = sqlite_table_count(db, "context_reference_projection");
  uint64_t facts_before = sqlite_table_count(db, "context_facts");
  const char *ref_table = sqlite_scalar_integer(db, "PRAGMA user_version")
      ? "compact_context_refs" : "candidate_context_refs";
  char *fault = sqlite3_mprintf(
      "CREATE TRIGGER fail_second_ref BEFORE INSERT ON %s "
      "WHEN (SELECT COUNT(*) FROM %s) > %lld "
      "BEGIN SELECT RAISE(ABORT,'second reference fault'); END;",
      ref_table, ref_table, (sqlite3_int64)refs_before);
  assert(fault != NULL);
  assert(sqlite3_exec(raw, fault, NULL, NULL, NULL) == SQLITE_OK);
  sqlite3_free(fault);
  context.event_time_ns++;
  snprintf(context.event_id, sizeof(context.event_id), "fanout-context-step-failure");
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_table_count(db, "context_facts") == facts_before);
  assert(sqlite_table_count(db, "context_reference_projection") == refs_before);
  assert(sqlite3_exec(raw, "DROP TRIGGER fail_second_ref;", NULL, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_table_count(db, "context_facts") == facts_before + 1u);
  assert(sqlite_table_count(db, "context_reference_projection") == refs_before + 20u);
  edr_local_evidence_cache_close();
  assert(sqlite3_exec(raw, "PRAGMA auto_vacuum=NONE; VACUUM;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(sqlite_scalar_integer(db, "PRAGMA auto_vacuum;") == 0);
  for (int reopen = 0; reopen < 2; ++reopen) {
    assert(edr_local_evidence_cache_open(db, 16u, 24u) == 0);
    assert(sqlite_scalar_integer(db, "PRAGMA auto_vacuum;") == 2);
    assert(sqlite_table_count(db, "p0_candidates") == 20u);
    assert(sqlite_table_count(db, "context_facts") == facts_before + 1u);
    assert(sqlite_table_count(db, "context_reference_projection") == refs_before + 20u);
    for (unsigned i = 0; i < 20u; ++i) {
      assert(sqlite_post_artifact_count(db, candidate_ids[i],
                                        "fanout-context-step-failure") == 1u);
      assert(sqlite_post_artifact_count(db, candidate_ids[i],
                                        "fanout-context-commit-failure") == 1u);
    }
    sqlite_assert_all_artifact_manifests_parse(db);
    edr_local_evidence_cache_close();
  }
  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  (void)remove(db);
  (void)remove("local_evidence_cache_shared_context_fanout.sqlite-wal");
  (void)remove("local_evidence_cache_shared_context_fanout.sqlite-shm");
}

/* Both a writer and a pinned WAL reader can block conversion. Opening must
 * fail visibly, preserve committed evidence, and recover after the blocker is
 * released. Reopen must not repeat the full database rebuild. */
static void test_incremental_cache_migration_recovers_from_blockers(void) {
  for (int pinned_reader = 0; pinned_reader < 2; ++pinned_reader) {
    char db[512];
    sqlite3 *raw = NULL;
    EdrEvidenceCacheStatus status;
    assert(make_test_sqlite_path(db, sizeof(db)) == 0);
    assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
    assert(sqlite_scalar_integer(db, "PRAGMA auto_vacuum;") == 2);
    edr_local_evidence_cache_record_command_result(
        "migration-command", "test", "complete", 0, 0, "retained fact", "[]");
    edr_local_evidence_cache_close();
    assert(sqlite3_open(db, &raw) == SQLITE_OK);
    assert(sqlite3_exec(raw, "PRAGMA auto_vacuum=NONE; VACUUM;"
        "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite_scalar_integer(db, "PRAGMA auto_vacuum;") == 0);
    assert(sqlite3_exec(raw, pinned_reader
        ? "BEGIN; SELECT * FROM command_results;"
        : "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK);
    assert(edr_local_evidence_cache_open(db, 8u, 24u) == -1);
    edr_local_evidence_cache_get_status(&status);
    assert(status.db_open == 0);
    assert(status.last_error[0] != '\0');
    assert(sqlite3_exec(raw, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite3_close(raw) == SQLITE_OK);
    for (int reopen = 0; reopen < 2; ++reopen) {
      assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
      assert(sqlite_scalar_integer(db, "PRAGMA auto_vacuum;") == 2);
      assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM command_results "
          "WHERE command_id='migration-command' AND detail='retained fact' "
          "AND status='complete' AND artifacts='[]';") == 1);
      assert(sqlite_scalar_integer(db,
          "SELECT COUNT(*) FROM pragma_quick_check WHERE quick_check='ok';") == 1);
      edr_local_evidence_cache_close();
    }
    cleanup_test_sqlite_path(db);
  }
}

/* Real UTM failure: ordinary PowerShell startup-cache writes were attached
 * to every active candidate despite adding no execution or target evidence. */
static void test_startup_cache_context_filter_preserves_risk_and_boundaries(void) {
  char db[512], candidate_id[160];
  struct timespec ts;
  EdrBehaviorRecord candidate, context;
  EdrEvidenceCacheStatus before, after;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, 74121u);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-startup-context");
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "tenant-startup-context");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "startup-context-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.1.21");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_candidate_id_for_source_event(db, candidate.event_id, candidate_id, sizeof(candidate_id));
  edr_local_evidence_cache_get_status(&before);
  context = candidate;
  context.type = EDR_EVENT_FILE_WRITE;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.file_path, sizeof(context.file_path),
      "C:\\WINDOWS\\system32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\PowerShell\\StartupProfileData-NonInteractive");
  for (unsigned i = 0; i < 32; ++i) {
    context.event_time_ns++;
    snprintf(context.event_id, sizeof(context.event_id), "startup-noise-%u", i);
    edr_local_evidence_cache_record_behavior(&context);
  }
  edr_local_evidence_cache_get_status(&after);
  assert(after.context_facts_written == before.context_facts_written);
  assert(after.context_refs_written == before.context_refs_written);
  assert(after.records_skipped == before.records_skipped + 32u);
  assert(sqlite_post_artifact_count(db, candidate_id, "startup-noise-0") == 0u);

  /* The production decision adds negative metadata such as pmfe_scan=false.
   * Its field names are not observed PMFE evidence. Exercise that real owner,
   * not only an empty detection_context as in the first candidate test. */
  snprintf(context.exe_path, sizeof(context.exe_path),
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(context.cmdline, sizeof(context.cmdline),
      "powershell.exe -NoProfile -NonInteractive -Command Write-Output EDR_CACHE_CONTROL");
  for (unsigned i = 0; i < 32; ++i) {
    EdrDetectionDecision decision;
    context.event_time_ns++;
    snprintf(context.event_id, sizeof(context.event_id), "startup-decided-noise-%u", i);
    edr_detection_decision_evaluate(&context, &decision);
    assert(decision.suppress && decision.event_quality_score == 32u);
    edr_local_evidence_cache_record_behavior(&context);
  }
  edr_local_evidence_cache_get_status(&after);
  assert(after.context_facts_written == before.context_facts_written);
  assert(after.context_refs_written == before.context_refs_written);
  assert(after.records_skipped == before.records_skipped + 64u);

  /* Neither a matching basename nor an ordinary name establishes a blanket
   * exclusion. Risk, another actor, another object and destructive operations
   * must remain retrievable through the production materialized view. */
  for (unsigned i = 0; i < 21; ++i) {
    EdrBehaviorRecord keep = context;
    keep.event_time_ns += 100u + i;
    snprintf(keep.event_id, sizeof(keep.event_id), "startup-keep-%u", i);
    switch (i) {
      case 0: keep.priority = 0u; break;
      case 1: snprintf(keep.detection_context, sizeof(keep.detection_context), "{\"severity\":\"P0\"}"); break;
      case 2: snprintf(keep.cmdline, sizeof(keep.cmdline), "powershell.exe -EncodedCommand test"); break;
      case 3: snprintf(keep.process_name, sizeof(keep.process_name), "other.exe"); break;
      case 4: strcat(keep.file_path, ":payload"); break;
      case 5: strcat(keep.file_path, ".ps1"); break;
      case 6: keep.type = EDR_EVENT_FILE_DELETE; break;
      case 7: snprintf(keep.file_path, sizeof(keep.file_path), "C:\\Other\\StartupProfileData-NonInteractive"); break;
      case 8: snprintf(keep.pmfe_snapshot, sizeof(keep.pmfe_snapshot), "observed memory evidence"); break;
      case 9: snprintf(keep.script_snippet, sizeof(keep.script_snippet), "ransom_counter=1"); break;
      case 10: keep.cert_revoked_ancestor = 1; break;
      case 11: snprintf(keep.detection_context, sizeof(keep.detection_context), "{\"signals\":"); break;
      case 12: snprintf(keep.detection_context, sizeof(keep.detection_context), "{}"); break;
      case 13: case 14: case 15: case 16: case 17: case 18: {
        cJSON *root = cJSON_Parse(keep.detection_context);
        assert(root);
        if (i == 13) cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "signals"), "ransom_behavior", cJSON_CreateTrue());
        if (i == 14) cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "detection_trigger"), "pmfe_scan", cJSON_CreateTrue());
        if (i == 15) cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "ransom_control"), "tracking_saturated", cJSON_CreateTrue());
        if (i == 16) cJSON_DeleteItemFromObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "signals"), "ransom_behavior");
        if (i == 17) cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "event_quality"), "score", cJSON_CreateNumber(80));
        if (i == 18) cJSON_ReplaceItemInObjectCaseSensitive(
            cJSON_GetObjectItemCaseSensitive(root, "ransom_control"), "phase", cJSON_CreateString("candidate"));
        char *json = cJSON_PrintUnformatted(root);
        assert(json && strlen(json) < sizeof(keep.detection_context));
        snprintf(keep.detection_context, sizeof(keep.detection_context), "%s", json);
        cJSON_free(json);
        cJSON_Delete(root);
        break;
      }
      case 19: snprintf(keep.source_truncated_fields, sizeof(keep.source_truncated_fields), "script_snippet"); break;
      case 20: snprintf(keep.collector_evidence_gate, sizeof(keep.collector_evidence_gate), "pending"); break;
    }
    edr_local_evidence_cache_record_behavior(&keep);
    assert(sqlite_post_artifact_count(db, candidate_id, keep.event_id) == 1u);
  }
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  for (unsigned i = 0; i < 21; ++i) {
    char source[64];
    snprintf(source, sizeof(source), "startup-keep-%u", i);
    assert(sqlite_post_artifact_count(db, candidate_id, source) == 1u);
  }
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

static void test_critical_context_distinct_events_exceed_legacy_fixed_limit(void) {
  char db[512];
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus baseline;
  EdrEvidenceCacheStatus after_distinct;
  EdrEvidenceCacheStatus after_replay;
  char candidate_id[160];
  uint64_t baseline_facts;
  uint64_t baseline_refs;
  int64_t base;

  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "80");
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 16u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74311u;
  candidate.event_time_ns = base;
  candidate.process_start_key = UINT64_C(0x74311);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074311);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-distinct-critical");
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "tenant-distinct");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "distinct-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.3.11");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_candidate_id_for_source_event(db, candidate.event_id, candidate_id,
                                       sizeof(candidate_id));
  edr_local_evidence_cache_get_status(&baseline);
  baseline_facts = sqlite_table_count(db, "context_facts");
  baseline_refs = sqlite_table_count(db, "context_reference_projection");

  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.process_name, sizeof(context.process_name), "parent-helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "parent-helper.exe --benign");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  for (unsigned i = 0u; i < 161u; ++i) {
    context.event_time_ns = base + 1000000LL + (int64_t)i;
    snprintf(context.event_id, sizeof(context.event_id), "distinct-critical-%u", i);
    edr_local_evidence_cache_record_behavior(&context);
  }
  edr_local_evidence_cache_get_status(&after_distinct);
  assert(after_distinct.write_budget_limit == 40u);
  assert(after_distinct.write_budget_used == 0u);
  assert(after_distinct.write_budget_critical_context_used == 0u);
  assert(after_distinct.write_budget_critical_context_limit == 0u);
  assert(after_distinct.write_budget_critical_context_dropped == 0u);
  assert(after_distinct.context_facts_written == baseline.context_facts_written + 161u);
  assert(after_distinct.context_refs_written == baseline.context_refs_written + 161u);
  assert(after_distinct.artifacts_written == baseline.artifacts_written + 161u);
  assert(sqlite_table_count(db, "context_facts") == baseline_facts + 161u);
  assert(sqlite_table_count(db, "context_reference_projection") == baseline_refs + 161u);
  assert(sqlite_post_artifact_count(db, candidate_id, "distinct-critical-0") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_id, "distinct-critical-159") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_id, "distinct-critical-160") == 1u);

  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after_replay);
  assert(after_replay.context_facts_written == after_distinct.context_facts_written);
  assert(after_replay.context_refs_written == after_distinct.context_refs_written);
  assert(after_replay.artifacts_written == after_distinct.artifacts_written);

  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  cleanup_test_sqlite_path(db);
}

static void test_critical_context_still_honors_database_capacity(void) {
  char db[512];
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus before;
  EdrEvidenceCacheStatus after;
  uint64_t baseline_facts;
  uint64_t baseline_refs;
  int64_t base;

  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74321u;
  candidate.event_time_ns = base;
  candidate.process_start_key = UINT64_C(0x74321);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074321);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-capacity-bound");
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "tenant-capacity");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "capacity-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.3.21");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  baseline_facts = sqlite_table_count(db, "context_facts");
  baseline_refs = sqlite_table_count(db, "context_reference_projection");

  /* Model a legacy over-budget database directly. The production command
   * entry point now rejects this oversize copy before it can create pressure. */
  sqlite3 *legacy = NULL;
  assert(sqlite3_open(db, &legacy) == SQLITE_OK);
  assert(sqlite3_exec(legacy, "INSERT INTO command_results(command_id,detail,updated_ns) "
      "VALUES('capacity-filler',zeroblob(2097152),9223372036854775807);",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(legacy) == SQLITE_OK);

  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.event_time_ns++;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.event_id, sizeof(context.event_id), "capacity-critical-context");
  snprintf(context.process_name, sizeof(context.process_name), "parent-helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "parent-helper.exe --benign");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after);

  assert(after.db_budget_dropped == before.db_budget_dropped + 1u);
  assert(after.records_dropped == before.records_dropped + 1u);
  assert(after.context_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] ==
         before.context_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] + 1u);
  assert(after.write_budget_critical_context_used == 0u);
  assert(after.write_budget_critical_context_dropped == 0u);
  assert(strstr(after.last_error, "evidence cache size budget exceeded") != NULL);
  assert(sqlite_table_count(db, "context_facts") == baseline_facts);
  assert(sqlite_table_count(db, "context_reference_projection") == baseline_refs);

  /* A cleanup that cannot recover admission is damped; continuous arrivals
   * must not repeatedly scan the same full cache. */
  before = after;
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.db_budget_dropped == before.db_budget_dropped + 1u);
  s_test_monotonic_ns += 11000000000ull;
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs + 1u);
  assert(after.db_budget_dropped == before.db_budget_dropped + 2u);
  assert(sqlite_table_count(db, "context_facts") == baseline_facts);
  assert(sqlite_table_count(db, "context_reference_projection") == baseline_refs);
  s_test_monotonic_ns = 1000000000ull;

  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* Actual cache entry point: no maintenance or synthetic ACK admits copies.
 * A rejected update must preserve both its existing detail and every other row. */
typedef struct CommandCopyWriter {
  unsigned worker;
  unsigned stored;
  unsigned rejected;
} CommandCopyWriter;
#ifdef _WIN32
static DWORD WINAPI command_copy_writer(void *opaque) {
#else
static void *command_copy_writer(void *opaque) {
#endif
  CommandCopyWriter *writer = (CommandCopyWriter *)opaque;
  char detail[2049];
  memset(detail, 'w', sizeof(detail) - 1u);
  detail[sizeof(detail) - 1u] = '\0';
  for (unsigned i = 0; i < 250u; ++i) {
    char id[80];
    snprintf(id, sizeof(id), "concurrent-copy-%u-%u", writer->worker, i);
    int rc = edr_local_evidence_cache_record_command_result(id, "test", "ok", 1, 0, detail, "");
    assert(rc == EDR_EVIDENCE_COMMAND_RESULT_STORED || rc == EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
    if (rc == EDR_EVIDENCE_COMMAND_RESULT_STORED) ++writer->stored;
    else ++writer->rejected;
  }
#ifdef _WIN32
  return 0;
#else
  return NULL;
#endif
}

static void test_command_result_copy_budget(void) {
  char db[512], detail[2049];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus before, after;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  int first_result = edr_local_evidence_cache_record_command_result("keep", "test", "ok", 1, 0,
      "original UTF-8 \xe8\xaf\x81\xe6\x8d\xae", "[]");
  if (first_result != EDR_EVIDENCE_COMMAND_RESULT_STORED) {
    EdrEvidenceCacheStatus failed; edr_local_evidence_cache_get_status(&failed);
    fprintf(stderr, "command_copy_first rc=%d format=%u db=%llu wal=%llu physical=%llu capacity_rejected=%llu storage_failed=%llu\n",
        first_result, failed.storage_format, (unsigned long long)failed.db_bytes,
        (unsigned long long)failed.wal_bytes, (unsigned long long)failed.physical_bytes,
        (unsigned long long)failed.command_results_capacity_rejected,
        (unsigned long long)failed.command_results_failed); fflush(stderr);
  }
  assert(first_result == EDR_EVIDENCE_COMMAND_RESULT_STORED);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK);
  assert(edr_local_evidence_cache_record_command_result("busy", "test", "ok", 1, 0,
      "blocked", "") == EDR_EVIDENCE_COMMAND_RESULT_STORAGE);
  assert(sqlite3_exec(raw, "ROLLBACK;", NULL, NULL, NULL) == SQLITE_OK);
  /* A deferred foreign-key failure happens at COMMIT, after the upsert. */
  assert(sqlite3_exec(raw,
      "CREATE TABLE copy_guard_parent(id INTEGER PRIMARY KEY);"
      "CREATE TABLE copy_guard_child(id INTEGER REFERENCES copy_guard_parent(id) DEFERRABLE INITIALLY DEFERRED);"
      "CREATE TRIGGER copy_commit_fault AFTER UPDATE ON command_results "
      "BEGIN INSERT INTO copy_guard_child VALUES(1); END;", NULL, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);
  assert(edr_local_evidence_cache_record_command_result("keep", "test", "failed", 3, 1,
      "should roll back", "") == EDR_EVIDENCE_COMMAND_RESULT_STORAGE);
  edr_local_evidence_cache_get_status(&after);
  assert(after.command_results_written == before.command_results_written);
  assert(after.command_results_failed == before.command_results_failed + 1u);
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM command_results WHERE command_id='keep' AND status='ok' AND artifacts='[]';") == 1);
  assert(sqlite3_exec(raw, "DROP TRIGGER copy_commit_fault; DROP TABLE copy_guard_child; DROP TABLE copy_guard_parent;",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  char *huge = (char *)malloc(2u * 1024u * 1024u + 1u);
  assert(huge != NULL);
  memset(huge, 'x', 2u * 1024u * 1024u);
  huge[2u * 1024u * 1024u] = '\0';
  edr_local_evidence_cache_get_status(&before);
  for (unsigned i = 0; i < 8u; ++i) {
    assert(edr_local_evidence_cache_record_command_result(i % 2u ? "keep" : "huge-new", "test", "ok", 1, 0,
        huge, "") == EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
  }
  free(huge);
  edr_local_evidence_cache_get_status(&after);
  assert(after.command_results_capacity_rejected == before.command_results_capacity_rejected + 8u);
  assert(after.command_results_written == before.command_results_written);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.physical_bytes == before.physical_bytes);
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM command_results;") == 1);
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM command_results WHERE command_id='keep' "
      "AND hex(detail)='6F726967696E616C205554462D3820E8AF81E68DAE';") == 1);
  memset(detail, 'd', sizeof(detail) - 1u);
  detail[sizeof(detail) - 1u] = '\0';
  unsigned stored = 0u, rejected = 0u;
  for (unsigned i = 0; i < 1000u; ++i) {
    char id[80];
    snprintf(id, sizeof(id), "serial-copy-%u", i);
    int rc = edr_local_evidence_cache_record_command_result(id, "test", "ok", 1, 0, detail, "");
    assert(rc == EDR_EVIDENCE_COMMAND_RESULT_STORED || rc == EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
    if (rc == EDR_EVIDENCE_COMMAND_RESULT_STORED) ++stored;
    else ++rejected;
  }
  assert(stored > 0u && rejected > 0u && stored + rejected == 1000u);
  assert(sqlite_table_count(db, "command_results") == stored + 1u);
  assert(sqlite_scalar_integer(db, "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;") <= 1024 * 1024);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  assert(sqlite_table_count(db, "command_results") == stored + 1u);
  edr_local_evidence_cache_get_status(&before);
  CommandCopyWriter writers[4] = {{0, 0, 0}, {1, 0, 0}, {2, 0, 0}, {3, 0, 0}};
#ifdef _WIN32
  HANDLE threads[4];
  for (unsigned i = 0; i < 4u; ++i) {
    threads[i] = CreateThread(NULL, 0, command_copy_writer, &writers[i], 0, NULL);
    assert(threads[i] != NULL);
  }
  assert(WaitForMultipleObjects(4, threads, TRUE, 30000) == WAIT_OBJECT_0);
  for (unsigned i = 0; i < 4u; ++i) CloseHandle(threads[i]);
#else
  pthread_t threads[4];
  for (unsigned i = 0; i < 4u; ++i) assert(pthread_create(&threads[i], NULL, command_copy_writer, &writers[i]) == 0);
  for (unsigned i = 0; i < 4u; ++i) assert(pthread_join(threads[i], NULL) == 0);
#endif
  unsigned concurrent_stored = 0u, concurrent_rejected = 0u;
  for (unsigned i = 0; i < 4u; ++i) {
    concurrent_stored += writers[i].stored;
    concurrent_rejected += writers[i].rejected;
  }
  assert(concurrent_stored > 0u && concurrent_stored + concurrent_rejected == 1000u && concurrent_rejected > 0u);
  edr_local_evidence_cache_get_status(&after);
  assert(after.command_results_written == before.command_results_written + concurrent_stored);
  assert(after.command_results_capacity_rejected == before.command_results_capacity_rejected + concurrent_rejected);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(sqlite_table_count(db, "command_results") == stored + concurrent_stored + 1u);
  assert(sqlite_scalar_integer(db, "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;") <= 1024 * 1024);
  char health[32768];
  edr_local_evidence_cache_status_json(health, sizeof(health));
  assert(strstr(health, "\"capacity_rejected\":") != NULL);
  assert(strstr(health, "original UTF-8") == NULL);
  printf("command copy budget: serial stored=%u rejected=%u concurrent stored=%u rejected=%u db=%llu wal=%llu\n",
      stored, rejected, concurrent_stored, concurrent_rejected,
      (unsigned long long)after.db_bytes, (unsigned long long)after.wal_bytes);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);

  /* A sub-limit update still cannot consume space owned by other evidence.
   * Make a retained legacy fixture near the cap with WAL fully checkpointed,
   * so rejection exercises incoming growth rather than the physical guard. */
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  char *medium = (char *)malloc(131073u);
  assert(medium != NULL);
  memset(medium, 'm', 131072u);
  medium[65536u] = '\0';
  assert(edr_local_evidence_cache_record_command_result("grow", "test", "ok", 1, 0,
      medium, "") == EDR_EVIDENCE_COMMAND_RESULT_STORED);
  int64_t live = sqlite_scalar_integer(db,
      "SELECT (page_count-freelist_count)*page_size FROM pragma_page_count,pragma_freelist_count,pragma_page_size;");
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  sqlite3_stmt *fixture = NULL;
  assert(sqlite3_prepare_v2(raw, "INSERT INTO command_results(command_id,detail,updated_ns) "
      "VALUES('legacy-preserved',zeroblob(?),9223372036854775807);", -1, &fixture, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(fixture, 1, 1024 * 1024 - live - 16384) == SQLITE_OK);
  assert(sqlite3_step(fixture) == SQLITE_DONE);
  sqlite3_finalize(fixture);
  assert(sqlite3_wal_checkpoint_v2(raw, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes + before.wal_bytes <= 1024u * 1024u);
  assert(before.db_bytes > 1024u * 1024u - 65536u);
  medium[65536u] = 'm';
  medium[131072u] = '\0';
  assert(edr_local_evidence_cache_record_command_result("grow", "test", "changed", 1, 0,
      medium, "") == EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
  assert(sqlite_scalar_integer(db, "SELECT length(detail) FROM command_results WHERE command_id='grow';") == 65536);
  assert(sqlite_table_count(db, "command_results") == 2u);
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.physical_bytes == before.physical_bytes);
  assert(edr_local_evidence_cache_record_command_result("grow", "test", "ok", 1, 0,
      "smaller", "") == EDR_EVIDENCE_COMMAND_RESULT_STORED);
  free(medium);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* A large freelist is reclaimed in bounded page batches without evicting
 * retained evidence just because its physical file is still over the cap. */
static unsigned incremental_reclaim_startup_slow_boundary(int enabled);
static void test_incremental_reclaim_is_bounded_and_preserves_evidence(void) {
  char db[512];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus status;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 64u, 24u) == 0);
  edr_local_evidence_cache_record_command_result(
      "bounded-reclaim", "test", "complete", 0, 0, "retained fact", "[]");
  edr_local_evidence_cache_close();
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, "CREATE TABLE free_page_fixture(payload BLOB);"
      "INSERT INTO free_page_fixture VALUES(zeroblob(33554432));"
      "DROP TABLE free_page_fixture;PRAGMA wal_checkpoint(TRUNCATE);",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  int64_t free_before = sqlite_scalar_integer(db, "PRAGMA freelist_count;");
  assert(free_before > 8192);
  unsigned slow_startup = incremental_reclaim_startup_slow_boundary(1);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  (void)incremental_reclaim_startup_slow_boundary(0);
  int64_t free_after = sqlite_scalar_integer(db, "PRAGMA freelist_count;");
  fprintf(stderr, "bounded reclaim startup: before=%lld after=%lld reclaimed=%lld\n",
      (long long)free_before, (long long)free_after, (long long)(free_before-free_after));
  assert(free_before - free_after >= 0 && free_before - free_after <= 256);
  if (slow_startup) assert(free_before == free_after);
  if (free_before == free_after) {
    /* The startup checkpoint may exhaust the cooperative time slice. Its
     * already scheduled reclaim must progress on the next owner poll, without
     * advancing the clock or running retirement again. */
    edr_local_evidence_cache_get_status(&status);
    uint64_t runs = status.maintenance_runs;
    edr_local_evidence_cache_poll_maintenance();
    int64_t resumed_free = sqlite_scalar_integer(db, "PRAGMA freelist_count;");
    assert(free_after - resumed_free == 256);
    edr_local_evidence_cache_get_status(&status);
    assert(status.maintenance_runs == runs);
  }
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_capacity_evicted == 0u);
  for (unsigned pass = 0; pass < 2u; ++pass) {
    s_test_monotonic_ns += 61000000000ull;
    edr_local_evidence_cache_poll_maintenance();
    int64_t remaining = sqlite_scalar_integer(db, "PRAGMA freelist_count;");
    int64_t cycle_free = remaining;
    uint64_t runs;
    edr_local_evidence_cache_get_status(&status);
    runs = status.maintenance_runs;
    for (unsigned slice = 0; slice < 16u; ++slice) {
      edr_local_evidence_cache_poll_maintenance();
      int64_t next = sqlite_scalar_integer(db, "PRAGMA freelist_count;");
      assert(remaining - next >= 0 && remaining - next <= 256);
      remaining = next;
    }
    edr_local_evidence_cache_get_status(&status);
    assert(status.maintenance_runs == runs);
    assert(cycle_free - remaining <= 4096);
    for (unsigned extra = 0; extra < 20u; ++extra)
      edr_local_evidence_cache_poll_maintenance();
    assert(sqlite_scalar_integer(db, "PRAGMA freelist_count;") == remaining);
  }
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_bytes + status.wal_bytes <= 1024u * 1024u);
  assert(status.db_capacity_evicted == 0u);
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM command_results "
      "WHERE command_id='bounded-reclaim' AND detail='retained fact';") == 1);
  edr_local_evidence_cache_close();
  s_test_monotonic_ns = 1000000000ull;
  cleanup_test_sqlite_path(db);
}

/* Synthetic pressure fixtures that deliberately have a current local owner.
 * Real imported/orphan rows never receive this classification implicitly. */
static void classify_pressure_fixture_groups(sqlite3 *db, const char *prefix) {
  char *sql=sqlite3_mprintf(
      "UPDATE context_facts SET endpoint_id=COALESCE(endpoint_id,'pressure-endpoint'),tenant_id=COALESCE(tenant_id,'pressure-tenant') "
      "WHERE fact_id IN(SELECT fact_id FROM candidate_context_refs WHERE candidate_id LIKE %Q);"
      "UPDATE candidate_context_refs SET upload_status='local_manifest',minio_key='',"
      "candidate_id_json='\"'||candidate_id||'\"'||printf('%%*s',MAX(0,length(candidate_id_json)-length(candidate_id)-2),'') "
      "WHERE candidate_id LIKE %Q;"
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,context_post_until_ns,retention_policy_version,retention_value_class,retention_value_reason) "
      "SELECT r.candidate_id,f.endpoint_id,f.tenant_id,MIN(r.created_ns),MIN(r.created_ns),1,1,1,'recent_detail' FROM candidate_context_refs r "
      "JOIN context_facts f ON f.fact_id=r.fact_id WHERE r.candidate_id LIKE %Q GROUP BY r.candidate_id;"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
      "SELECT candidate_id||':p0_context_bundle:candidate',endpoint_id,tenant_id,candidate_id,'p0_context_bundle','{}',created_ns,'local_manifest','' "
      "FROM p0_candidates WHERE candidate_id LIKE %Q;",prefix,prefix,prefix,prefix);
  assert(sql); assert(sqlite3_exec(db,sql,NULL,NULL,NULL)==SQLITE_OK); sqlite3_free(sql);
}

typedef struct {
  uint64_t wall_us, runs, retired, held, failures, active_ms, db_bytes, wal_bytes;
  unsigned clock_valid, clock_cause;
} CapacityReclaimTurn;

static sqlite3_int64 sliced_diagnostic_scalar(sqlite3 *db, const char *sql);
static void capacity_reclaim_slow_boundary(int enabled);

static CapacityReclaimTurn capacity_reclaim_turn(const EdrEvidenceCacheStatus *status,
                                                uint64_t wall_us) {
  CapacityReclaimTurn turn = {wall_us,status->maintenance_runs,status->retention_groups_retired,
      status->retention_groups_held,status->retention_failures,status->retention_active_ms,
      status->db_bytes,status->wal_bytes,status->retention_clock_valid,status->retention_clock_cause_code};
  return turn;
}

/* Diagnostic-only SQL never substitutes a value or failure for the original
 * contract assertions. Print a bounded numeric trace only after nonconvergence. */
static void capacity_reclaim_failure(const char *path, unsigned phase, unsigned turns,
    uint64_t started, const EdrEvidenceCacheStatus *status, const CapacityReclaimTurn *trace) {
  sqlite3 *db = NULL;
  sqlite3_int64 pages=-1, free_pages=-1, page_size=-1, rows=-1, bulk=-1, command_bytes=-1;
  if (sqlite3_open_v2(path,&db,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK) {
    pages=sliced_diagnostic_scalar(db,"PRAGMA page_count");
    free_pages=sliced_diagnostic_scalar(db,"PRAGMA freelist_count");
    page_size=sliced_diagnostic_scalar(db,"PRAGMA page_size");
    rows=sliced_diagnostic_scalar(db,"SELECT COUNT(*) FROM p0_candidates");
    bulk=sliced_diagnostic_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id LIKE 'bulk-%'");
    command_bytes=sliced_diagnostic_scalar(db,"SELECT COALESCE(SUM(length(CAST(cmdline AS BLOB))),0) FROM p0_candidates WHERE candidate_id LIKE 'bulk-%'");
  }
  if (db) sqlite3_close(db);
  uint64_t max_wall=0, total_wall=0;
  for (unsigned i=1;i<=turns;++i) {
    if (trace[i].wall_us>max_wall) max_wall=trace[i].wall_us;
    total_wall+=trace[i].wall_us;
  }
  fprintf(stderr,"capacity_reclaim_failure phase=%u turns=%u real_wall_us=%llu poll_total_wall_us=%llu poll_max_wall_us=%llu sqlite_version=%s page_size=%lld pages=%lld free_pages=%lld live_bytes=%lld candidate_rows=%lld bulk_rows=%lld bulk_command_bytes=%lld cursor_observable=0",
      phase,turns,(unsigned long long)((soak_monotonic_ns()-started)/1000u),
      (unsigned long long)total_wall,(unsigned long long)max_wall,sqlite3_libversion(),
      (long long)page_size,(long long)pages,(long long)free_pages,
      (long long)(pages>=free_pages && free_pages>=0 && page_size>0 ? (pages-free_pages)*page_size : -1),
      (long long)rows,(long long)bulk,(long long)command_bytes);
#define CAPACITY_STATUS(field) fprintf(stderr," " #field "=%llu",(unsigned long long)status->field)
  CAPACITY_STATUS(db_bytes); CAPACITY_STATUS(wal_bytes); CAPACITY_STATUS(shm_bytes);
  CAPACITY_STATUS(db_capacity_evicted); CAPACITY_STATUS(maintenance_runs);
  CAPACITY_STATUS(retention_groups_retired); CAPACITY_STATUS(retention_groups_held);
  CAPACITY_STATUS(retention_failures); CAPACITY_STATUS(retention_clock_valid);
  CAPACITY_STATUS(retention_clock_cause_code); CAPACITY_STATUS(retention_clock_failures);
  CAPACITY_STATUS(retention_active_ms); CAPACITY_STATUS(physical_refusals);
  CAPACITY_STATUS(physical_guard_failures); CAPACITY_STATUS(physical_cause_code);
#undef CAPACITY_STATUS
  fprintf(stderr," cause=%.159s\n",status->last_error);
  for (unsigned i=0;i<=turns;++i) {
    if (i>=4u && i%16u && i+8u<=turns) continue;
    const CapacityReclaimTurn *t=&trace[i];
    fprintf(stderr,"capacity_reclaim_turn phase=%u turn=%u wall_us=%llu runs=%llu retired=%llu held=%llu failures=%llu active_ms=%llu clock_valid=%u clock_cause=%u db_bytes=%llu wal_bytes=%llu\n",
        phase,i,(unsigned long long)t->wall_us,(unsigned long long)t->runs,
        (unsigned long long)t->retired,(unsigned long long)t->held,(unsigned long long)t->failures,
        (unsigned long long)t->active_ms,t->clock_valid,t->clock_cause,
        (unsigned long long)t->db_bytes,(unsigned long long)t->wal_bytes);
  }
  fflush(stderr);
}

/* Freed pages are reclaimable space, not live evidence to evict. Exercise
 * reopen maintenance using a real SQLite file, without touching a live cache. */
static void test_capacity_reclaims_free_pages_before_evicting_candidates(void) {
  char db[512];
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrEvidenceCacheStatus status;
  sqlite3 *raw = NULL;
  char *error = NULL;
  CapacityReclaimTurn trace[129];
  unsigned turns; uint64_t phase_started;

  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74325u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  candidate.process_start_key = UINT64_C(0x74325);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074325);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-reclaim");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "reclaim-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.3.25");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();

  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw,
      "CREATE TABLE reclaim_fixture(payload BLOB);"
      "INSERT INTO reclaim_fixture VALUES(zeroblob(2097152));"
      "DROP TABLE reclaim_fixture;", NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(raw) == SQLITE_OK);

  phase_started=soak_monotonic_ns();
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); trace[0]=capacity_reclaim_turn(&status,0);
  for(turns=0;turns<128 && status.db_bytes+status.wal_bytes>1048576;++turns) {
    s_test_monotonic_ns+=60000000000ULL;
    uint64_t poll_started=soak_monotonic_ns();
    edr_local_evidence_cache_poll_maintenance();edr_local_evidence_cache_get_status(&status);
    trace[turns+1u]=capacity_reclaim_turn(&status,(soak_monotonic_ns()-poll_started)/1000u);
  }
  if (status.db_bytes+status.wal_bytes>1048576u)
    capacity_reclaim_failure(db,1u,turns,phase_started,&status,trace);
  assert(status.db_capacity_evicted == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  assert(status.db_bytes + status.wal_bytes <= 1024u * 1024u);
  edr_local_evidence_cache_close();

  /* A genuinely over-budget classified live set converges across bounded
   * owner turns. Allocated pages remain large until page reclamation. */
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw,
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1100) "
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,cmdline,created_ns,context_post_until_ns,retention_policy_version,retention_value_class,retention_value_reason) "
      "SELECT 'bulk-' || x,'pressure-endpoint','pressure-tenant',(SELECT MAX(event_time_ns) FROM p0_candidates),"
      "printf('%02500d',x),CAST(strftime('%s','now') AS INTEGER)*1000000000,1,1,1,'recent_detail' FROM n;"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
      "SELECT candidate_id||':p0_context_bundle:candidate',endpoint_id,tenant_id,candidate_id,'p0_context_bundle','{}',created_ns,'local_manifest','' "
      "FROM p0_candidates WHERE candidate_id LIKE 'bulk-%';", NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(sqlite_table_count(db, "p0_candidates") == 1101u);
  phase_started=soak_monotonic_ns();
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); trace[0]=capacity_reclaim_turn(&status,0);
  capacity_reclaim_slow_boundary(1);
  for(turns=0;turns<128 && status.db_bytes+status.wal_bytes>1048576;++turns) {
    s_test_monotonic_ns+=60000000000ULL;
    uint64_t poll_started=soak_monotonic_ns();
    edr_local_evidence_cache_poll_maintenance();edr_local_evidence_cache_get_status(&status);
    trace[turns+1u]=capacity_reclaim_turn(&status,(soak_monotonic_ns()-poll_started)/1000u);
  }
  capacity_reclaim_slow_boundary(0);
  if (status.db_bytes+status.wal_bytes>1048576u)
    capacity_reclaim_failure(db,2u,turns,phase_started,&status,trace);
  assert(status.db_capacity_evicted > 0u);
  assert(sqlite_table_count(db, "p0_candidates") < 1101u);
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM artifacts a WHERE a.candidate_id LIKE 'bulk-%' "
      "AND NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=a.candidate_id);") == 0);
  assert(status.db_bytes + status.wal_bytes <= 1024u * 1024u);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* Reproduce a cache dominated by refs whose candidates have already gone.
 * The shared fact and the surviving candidate remain readable after pressure
 * cleanup; a later no-pressure reopen preserves independent refs. */
static void assert_capacity_diagnostics(const EdrEvidenceCacheStatus *status);

static void test_capacity_preserves_unclassified_refs_and_reports_refusal(void) {
  char db[512];
  char command[32769];
  struct timespec ts;
  EdrBehaviorRecord identity;
  EdrEvidenceCacheStatus status;
  sqlite3 *raw = NULL;
  sqlite3_stmt *st = NULL;
  char *error = NULL;
  char *readback;
  uint64_t remaining_refs;
  const char *fixture =
      "INSERT INTO p0_candidates(candidate_id,event_time_ns) "
      "VALUES('live-pressure',CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns) "
      "VALUES('shared','ep-pressure','tenant-pressure','{\"candidate_id\":null,\"value\":1}',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000),"
      "('unowned','ep-pressure','tenant-pressure','{\"candidate_id\":null,\"value\":2}',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status) "
      "VALUES('live-ref','live-pressure','shared','\"live-pressure\"',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000,'local_manifest');"
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4600) "
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status) "
      "SELECT 'orphan-'||x,'missing-'||x,CASE WHEN x<=4096 THEN 'unowned' ELSE 'shared' END,"
      "'\"'||printf('%01000d',x)||'\"',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000+x,'local_manifest' FROM n;";

  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, fixture, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(sqlite_table_count(db, "context_reference_projection") == 4601u);

  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_capacity_evicted == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  assert(sqlite_table_count(db, "context_reference_projection") == 4601u);
  assert(sqlite_table_count(db, "context_facts") == 2u);
  assert(sqlite_table_count(db, EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW) ==
         sqlite_table_count(db, "context_reference_projection"));
  assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw,
      "SELECT manifest_json FROM materialized_artifacts WHERE artifact_id='live-ref';",
      -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(st, 0),
                "{\"candidate_id\":\"live-pressure\",\"value\":1}") == 0);
  sqlite3_finalize(st);
  assert(sqlite3_prepare_v2(raw,
      "SELECT manifest_template_json FROM context_facts WHERE fact_id='shared';",
      -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(st, 0),
                "{\"candidate_id\":null,\"value\":1}") == 0);
  sqlite3_finalize(st);
  assert(sqlite3_close(raw) == SQLITE_OK);
  raw = NULL;
  assert(status.db_bytes + status.wal_bytes > 1024u * 1024u);

  init_record(&identity, EDR_EVENT_PROCESS_CREATE);
  identity.pid = 74401u;
  identity.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&identity, UINT64_C(0x74401));
  snprintf(identity.endpoint_id, sizeof(identity.endpoint_id), "ep-pressure");
  snprintf(identity.tenant_id, sizeof(identity.tenant_id), "tenant-pressure");
  fill_text(command, sizeof(command), 32768u, 'A');
  assert(edr_local_evidence_cache_save_command_fact(&identity, command) != 0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.last_error[0] != '\0');
  assert(sqlite_table_count(db, "context_reference_projection") == 4601u);
  identity.type=EDR_EVENT_NET_CONNECT; identity.priority=3u;
  strcpy(identity.event_id,"unclassified-full-candidate");
  strcpy(identity.net_dst,"192.0.2.11"); identity.net_dport=445u;
  edr_local_evidence_cache_record_behavior(&identity);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_DB_WAL_LIMIT]==1u);
  assert(status.capacity_last_sqlite_rc==0u);
  assert_capacity_diagnostics(&status);
  assert(sqlite_table_count(db,"context_reference_projection")==4601u);
  assert(sqlite_table_count(db,"p0_candidates")==1u);
  edr_local_evidence_cache_close();
  /* A deliberately larger synthetic budget is only for testing retained
   * command readback; maintenance did not clear unknown evidence to fit it. */
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(edr_local_evidence_cache_save_command_fact(&identity, command) == 0);
  readback = edr_local_evidence_cache_read_command_fact(&identity);
  assert(readback && strlen(readback) == 32768u && memcmp(readback, command, 32769u) == 0);
  free(readback);
  edr_local_evidence_cache_close();

  /* Normal capacity retains standalone refs and the full command artifact. */
  remaining_refs = sqlite_table_count(db, "context_reference_projection");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(sqlite_table_count(db, "context_reference_projection") == remaining_refs);
  readback = edr_local_evidence_cache_read_command_fact(&identity);
  assert(readback && strlen(readback) == 32768u && memcmp(readback, command, 32769u) == 0);
  free(readback);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* A full live set just below the cap still needs room for the next WAL
 * transaction. Reclaim complete classified groups under physical pressure. */
/* Productive cleanup must allow another full-cache transaction even when
 * the recovered space is filled again before the failure retry interval. */
static void test_capacity_success_does_not_throttle_next_reclaim(void) {
  char db[512];
  sqlite3 *raw = NULL;
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrEvidenceCacheStatus before, after;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74335u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, UINT64_C(0x74335));
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-rapid-reclaim");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  candidate.net_dport = 445u;
  s_test_monotonic_ns = 12000000000ull;
  for (unsigned round = 0; round < 2; ++round) {
    char *fixture=sqlite3_mprintf(
        "INSERT OR IGNORE INTO context_facts(fact_id,manifest_template_json,created_ns) "
        "VALUES('orphan-fixture','{\"candidate_id\":null}',"
        "CAST(strftime('%%s','now') AS INTEGER)*1000000000);"
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<800) "
        "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns) "
        "SELECT 'orphan-%u-'||x,'missing-%u-'||x,'orphan-fixture','\"'||printf('%%02000d',x)||'\"',"
        "CAST(strftime('%%s','now') AS INTEGER)*1000000000+x FROM n;"
        "PRAGMA wal_checkpoint(TRUNCATE);",round,round);
    assert(fixture); assert(sqlite3_exec(raw,fixture,NULL,NULL,NULL)==SQLITE_OK); sqlite3_free(fixture);
    char prefix[64]; snprintf(prefix,sizeof(prefix),"missing-%u-%%",round);
    retention_cost_mark("capacity_seeded",round);
    classify_pressure_fixture_groups(raw,prefix);
    retention_cost_mark("capacity_classified",round);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
    retention_sync_phase_begin(round);
#endif
    int64_t before_refs=sqlite_scalar_integer(db,"SELECT COUNT(*) FROM candidate_context_refs WHERE fact_id='orphan-fixture';");
    candidate.event_time_ns++;
    snprintf(candidate.event_id, sizeof(candidate.event_id), "rapid-reclaim-%u", round);
    snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.33.%u", round + 1u);
    edr_local_evidence_cache_get_status(&before);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
    rs_entry_begin(RS_ENTRY_INITIAL);
#endif
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&after);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
    rs_entry_end();
#endif
    /* An admission may yield after its work budget. Existing bounded failure
     * backoff and later maintenance must still converge, without fake ACKs.
     * Allow one turn per fixture group plus the bounded reclamation drain;
     * a fixed 32 turns incorrectly assumes equal throughput on all disks.
     * Still fail early if 32 turns make no durable reclamation progress. */
    unsigned stalled=0, retry_limit=(unsigned)before_refs+16u;
    uint64_t best_bytes=after.db_bytes+after.wal_bytes;
    uint64_t retired_seen=after.retention_groups_retired;
    for (unsigned retry=0; after.candidate_admitted==before.candidate_admitted &&
         retry<retry_limit && stalled<32u; ++retry) {
      s_test_monotonic_ns+=60000000000ULL;
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
      rs_entry_begin(RS_ENTRY_POLL);
#endif
      edr_local_evidence_cache_poll_maintenance();
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
      rs_entry_end(); rs_entry_begin(RS_ENTRY_RETRY);
#endif
      edr_local_evidence_cache_record_behavior(&candidate);
      edr_local_evidence_cache_get_status(&after);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
      rs_entry_end();
#endif
      uint64_t bytes=after.db_bytes+after.wal_bytes;
      if(after.retention_groups_retired>retired_seen || bytes<best_bytes) stalled=0;
      else ++stalled;
      if(bytes<best_bytes) best_bytes=bytes;
      retired_seen=after.retention_groups_retired;
    }
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
    retention_sync_phase_end(&before,&after);
#endif
    retention_cost_mark("capacity_reclaimed",round);
    if (after.candidate_admitted != before.candidate_admitted + 1u) {
      fprintf(stderr,"capacity convergence failed: round=%u retired=%llu held=%llu "
          "maintenance=%llu db=%llu wal=%llu retention_failures=%llu cause=%s\n",round,
          (unsigned long long)(after.retention_groups_retired-before.retention_groups_retired),
          (unsigned long long)(after.retention_groups_held-before.retention_groups_held),
          (unsigned long long)(after.maintenance_runs-before.maintenance_runs),
          (unsigned long long)after.db_bytes,(unsigned long long)after.wal_bytes,
          (unsigned long long)(after.retention_failures-before.retention_failures),after.last_error);
    }
    assert(after.candidate_admitted == before.candidate_admitted + 1u);
    assert(after.maintenance_runs >= before.maintenance_runs + 1u);
    /* The bounded slice reclaims enough for admission, without requiring all
     * 800 groups to be deleted in one turn. Every survivor remains decodable. */
    assert(sqlite_scalar_integer(db,
        "SELECT COUNT(*) FROM candidate_context_refs WHERE fact_id='orphan-fixture';") < before_refs);
    assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM candidate_context_refs r LEFT JOIN p0_candidates p ON p.candidate_id=r.candidate_id WHERE p.candidate_id IS NULL;")==0);
  }
  s_test_monotonic_ns = 1000000000ull;
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* Reach the inclusive target independently of how many groups one real
 * maintenance slice retires. Padding is explicitly synthetic allocation,
 * not evidence or a change to any retained payload, owner or reference. */
static void sqlite_fill_exact_capacity_target(const char *db, uint64_t target) {
  sqlite3 *raw = NULL;
  sqlite3_stmt *st = NULL;
  sqlite3_int64 pages, free_pages, page_size;
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw,
      "SELECT page_count,freelist_count,page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;",
      -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  pages = sqlite3_column_int64(st, 0);
  free_pages = sqlite3_column_int64(st, 1);
  page_size = sqlite3_column_int64(st, 2);
  assert(page_size == 4096 && target % (uint64_t)page_size == 0u);
  sqlite3_int64 target_pages = (sqlite3_int64)(target / (uint64_t)page_size);
  assert(pages <= target_pages && free_pages >= 0 && free_pages <= pages);
  assert(sqlite3_reset(st) == SQLITE_OK);
  if (pages - free_pages < target_pages) {
    assert(sqlite3_exec(raw,
        "CREATE TABLE capacity_boundary_fixture(payload BLOB);",
        NULL, NULL, NULL) == SQLITE_OK);
  }
  /* A row is no larger than an original 2500-byte fixture reference. The
   * page-count bound includes the initial table page and its first row. */
  for (sqlite3_int64 row = 0; row < target_pages; ++row) {
    assert(sqlite3_step(st) == SQLITE_ROW);
    pages = sqlite3_column_int64(st, 0);
    free_pages = sqlite3_column_int64(st, 1);
    assert(sqlite3_reset(st) == SQLITE_OK);
    if (pages - free_pages == target_pages) break;
    assert(pages - free_pages < target_pages);
    assert(sqlite3_exec(raw,
        "BEGIN;INSERT INTO capacity_boundary_fixture VALUES(zeroblob(2500));",
        NULL, NULL, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    sqlite3_int64 live_pages = sqlite3_column_int64(st, 0) - sqlite3_column_int64(st, 1);
    assert(sqlite3_reset(st) == SQLITE_OK);
    if (live_pages > target_pages) {
      /* A B-tree split can allocate two pages. Roll it back and allocate
       * just the last synthetic page instead of crossing the target. */
      assert(sqlite3_exec(raw,
          "ROLLBACK;CREATE TABLE capacity_boundary_edge(payload BLOB);",
          NULL, NULL, NULL) == SQLITE_OK);
    } else {
      assert(sqlite3_exec(raw, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
    }
  }
  sqlite3_finalize(st);
  assert(sqlite3_exec(raw, "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(sqlite_scalar_integer(db, "SELECT page_count FROM pragma_page_count;") == target_pages);
  assert(sqlite_scalar_integer(db, "SELECT freelist_count FROM pragma_freelist_count;") == 0);
}

/* Existing owners still consume capacity when enrichment/replay rewrites WAL.
 * A real reader prevents reset; refusal must preserve the owner and its
 * evidence, then recover after the reader releases its snapshot. */
static void assert_capacity_diagnostics(const EdrEvidenceCacheStatus *status) {
  uint64_t candidate = 0u, context = 0u;
  for (unsigned i = 0; i < EDR_EVIDENCE_CAPACITY_CAUSE_COUNT; ++i) {
    candidate += status->candidate_capacity_causes[i];
    context += status->context_capacity_causes[i];
  }
  assert(candidate == status->candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
  assert(context == status->context_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
  char accounting[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES], body[8192], reason[128];
  assert(edr_local_evidence_cache_accounting_json(status, accounting, sizeof(accounting)) == 0);
  snprintf(body, sizeof(body), "{\"endpoint_id\":\"ep\",\"agent_version\":\"test\",\"policy_version\":\"p\","
      "\"engine_health\":{\"p0_acceptance\":{\"evidence_cache\":{\"accounting\":%s}}}}", accounting);
  char *wire = edr_egress_health_project(body, reason, sizeof(reason)); assert(wire);
  assert(edr_egress_request_validate("POST", "ingest/engine-health", "application/json",
      wire, strlen(wire), reason, sizeof(reason)) == 0);
  cJSON *raw = cJSON_Parse(accounting), *projected = cJSON_Parse(wire); assert(raw && projected);
  cJSON *a = cJSON_GetObjectItemCaseSensitive(projected, "engine_health");
  a = cJSON_GetObjectItemCaseSensitive(a, "p0_acceptance");
  a = cJSON_GetObjectItemCaseSensitive(a, "evidence_cache");
  a = cJSON_GetObjectItemCaseSensitive(a, "accounting");
  assert(cJSON_Compare(cJSON_GetObjectItemCaseSensitive(raw, "capacity_failures"),
                      cJSON_GetObjectItemCaseSensitive(a, "capacity_failures"), 1));
  assert(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(a, "candidate_failures"),
      "candidate_capacity_refused")->valuedouble == (double)candidate);
  assert(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(a, "context_failures"),
      "context_capacity_refused")->valuedouble == (double)context);
  cJSON_Delete(raw); cJSON_Delete(projected); free(wire);
}

static void test_existing_candidate_update_honors_capacity(void) {
  char db[512], candidate_id[160];
  sqlite3 *raw = NULL, *reader = NULL;
  sqlite3_stmt *pin = NULL, *st = NULL;
  EdrBehaviorRecord candidate, context;
  EdrEvidenceCacheStatus initial, before, after, crossing_pre;
  struct timespec ts;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74406u;
  candidate.ppid = 74400u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, UINT64_C(0x74406));
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "synthetic-tenant");
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "existing-capacity");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "existing-capacity-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.cmdline, sizeof(candidate.cmdline), "powershell.exe -File synthetic.ps1");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.4.6");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_candidate_id_for_source_event(db, candidate.event_id, candidate_id, sizeof(candidate_id));
  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.event_time_ns += 3000000LL;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.event_id, sizeof(context.event_id), "existing-capacity-context");
  snprintf(context.process_name, sizeof(context.process_name), "helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "helper.exe --synthetic-context");
  assert(!edr_local_evidence_cache_is_candidate(&context));
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_post_artifact_count(db, candidate_id, context.event_id) == 1u);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  /* An unrelated imported owner must also survive pressure unchanged. The
   * existing legacy-writer test covers enrichment of that owner's own ID. */
  assert(sqlite3_exec(raw,
      "INSERT INTO p0_candidates(candidate_id,event_time_ns) VALUES('legacy-preserve',1);"
      "PRAGMA wal_checkpoint(TRUNCATE);", NULL, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&initial);
  assert(initial.candidate_admitted == 1u);
  assert(initial.db_bytes + initial.wal_bytes < 1024u * 1024u);
  assert(sqlite3_open_v2(db, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_exec(reader, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(reader, "SELECT candidate_id FROM p0_candidates WHERE retention_policy_version=1;", -1, &pin, NULL) == SQLITE_OK);
  assert(sqlite3_step(pin) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(pin, 0), candidate_id) == 0);
  before = initial;
  if (s_capacity_admission_observe) crossing_pre = before;
  capacity_admission_observe(db,"pinned_reader","replay_series_pre",&before,1);
  for (unsigned replay = 0; replay < 200u &&
       before.db_bytes + before.wal_bytes <= 1024u * 1024u; ++replay) {
    if (s_capacity_admission_observe) crossing_pre = before;
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&before);
  }
  if (s_capacity_admission_observe) {
    assert(crossing_pre.db_bytes + crossing_pre.wal_bytes <= 1024u * 1024u);
    /* Retain the actual preceding status sample without introducing a query
     * into every replay. Its corresponding live-page value was not sampled. */
    capacity_admission_observe(db,"pinned_reader","pre_crossing_public_record",&crossing_pre,0);
  }
  capacity_admission_observe(db,"pinned_reader","crossed_public_record_end",&before,1);
  assert(before.db_bytes + before.wal_bytes > 1024u * 1024u);
  assert(before.p0_candidates_written > initial.p0_candidates_written);
  assert(before.candidate_rejected == initial.candidate_rejected);
  assert(sqlite3_exec(raw,
      "CREATE TEMP TABLE before_owner AS SELECT * FROM p0_candidates;"
      "CREATE TEMP TABLE before_facts AS SELECT * FROM context_facts;"
      "CREATE TEMP TABLE before_refs AS SELECT * FROM candidate_context_refs;"
      "CREATE TEMP TABLE before_materialized AS SELECT * FROM " EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW ";",
      NULL, NULL, NULL) == SQLITE_OK);
  for (unsigned refusal = 0; refusal < 2u; ++refusal) {
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&after);
    capacity_admission_observe(db,"pinned_reader",refusal ?
        "second_refused_public_record_end" : "next_refused_public_record_end",&after,1);
    assert(after.candidate_rejected == before.candidate_rejected + 1u);
    assert(after.db_budget_dropped == before.db_budget_dropped + 1u);
    assert(after.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] ==
           before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] + 1u);
    assert(after.records_written == before.records_written);
    assert(after.p0_candidates_written == before.p0_candidates_written);
    assert(after.candidate_admitted == initial.candidate_admitted);
    assert(after.candidate_admission_attempts == initial.candidate_admission_attempts);
    assert(after.maintenance_runs == initial.maintenance_runs);
    assert(after.retention_groups_retired == initial.retention_groups_retired);
    assert(after.db_bytes == before.db_bytes && after.wal_bytes == before.wal_bytes);
    assert(strstr(after.last_error, "WAL reset blocked") != NULL);
    assert(after.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_WAL_BUSY] == refusal + 1u);
    assert(after.capacity_last_cause == EDR_EVIDENCE_CAPACITY_WAL_BUSY);
    assert(after.capacity_last_sqlite_rc == SQLITE_BUSY && after.capacity_last_owner == 1u);
    assert_capacity_diagnostics(&after);
    before = after;
  }
  EdrBehaviorRecord blocked_context = context;
  strcpy(blocked_context.event_id, "blocked-context-different-source");
  edr_local_evidence_cache_record_behavior(&blocked_context);
  edr_local_evidence_cache_get_status(&after);
  capacity_admission_observe(db,"pinned_reader","context_refused_public_record_end",&after,1);
  assert(after.context_capacity_causes[EDR_EVIDENCE_CAPACITY_WAL_BUSY] == 1u);
  assert(after.capacity_last_sqlite_rc == SQLITE_BUSY && after.capacity_last_owner == 2u);
  assert_capacity_diagnostics(&after);
  before = after;
  const char *unchanged[] = {
      "SELECT * FROM before_owner EXCEPT SELECT * FROM p0_candidates;",
      "SELECT * FROM before_facts EXCEPT SELECT * FROM context_facts;",
      "SELECT * FROM before_refs EXCEPT SELECT * FROM candidate_context_refs;",
      "SELECT * FROM before_materialized EXCEPT SELECT * FROM " EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW ";"};
  for (size_t i = 0; i < sizeof(unchanged) / sizeof(unchanged[0]); ++i) {
    assert(sqlite3_prepare_v2(raw, unchanged[i], -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st); st = NULL;
  }
  sqlite3_finalize(pin);
  assert(sqlite3_exec(reader, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(reader) == SQLITE_OK);
  snprintf(candidate.cmdline, sizeof(candidate.cmdline), "powershell.exe -File recovered.ps1");
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  capacity_admission_observe(db,"pinned_reader","reader_released_public_record_end",&after,1);
  assert(after.records_written == before.records_written + 1u);
  assert(after.p0_candidates_written == before.p0_candidates_written + 1u);
  assert(after.candidate_rejected == before.candidate_rejected);
  assert(after.db_budget_dropped == before.db_budget_dropped);
  assert(after.candidate_admitted == initial.candidate_admitted);
  assert(after.candidate_admission_attempts == initial.candidate_admission_attempts);
  assert(after.maintenance_runs == initial.maintenance_runs);
  assert(after.retention_groups_retired == initial.retention_groups_retired);
  assert(sqlite3_close(raw) == SQLITE_OK);
  for (unsigned reopen = 0; reopen < 2u; ++reopen) {
    assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_policy_version=1 AND local_retention_state='retained' AND cmdline='powershell.exe -File recovered.ps1';") == 1);
    assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='legacy-preserve' AND retention_policy_version=0 AND local_retention_state='retained' AND event_time_ns=1;") == 1);
    assert(sqlite_table_count(db, "p0_candidates") == 2u);
    assert(sqlite_post_artifact_count(db, candidate_id, context.event_id) == 1u);
    assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM candidate_context_refs r LEFT JOIN p0_candidates p ON p.candidate_id=r.candidate_id LEFT JOIN context_facts f ON f.fact_id=r.fact_id WHERE p.candidate_id IS NULL OR f.fact_id IS NULL;") == 0);
    edr_local_evidence_cache_close();
    assert(sqlite_scalar_integer(db, "SELECT SUM(value) FROM metrics WHERE metric_name='candidate_capacity_wal_busy';") == 2);
    assert(sqlite_scalar_integer(db, "SELECT SUM(value) FROM metrics WHERE metric_name='context_capacity_wal_busy';") == 1);
    if (!reopen) {
      assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
      edr_local_evidence_cache_get_status(&after);
      capacity_admission_observe(db,"pinned_reader","same_cap_reopened",&after,1);
      assert(after.capacity_last_owner == 0u);
      assert(after.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_WAL_BUSY] == 0u);
      assert(after.context_capacity_causes[EDR_EVIDENCE_CAPACITY_WAL_BUSY] == 0u);
    }
  }
  cleanup_test_sqlite_path(db);
}

static void test_capacity_reserves_wal_room_below_live_limit(void) {
  char db[512], sql[1024];
  sqlite3 *raw = NULL;
  sqlite3_stmt *st = NULL;
  EdrEvidenceCacheStatus before, after;
  EdrBehaviorRecord candidate;
  struct timespec ts;
  int pages = 0, rows = 0;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw,
      "PRAGMA wal_autocheckpoint=0;"
      "INSERT INTO p0_candidates(candidate_id,event_time_ns) VALUES('keep',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "INSERT INTO context_facts(fact_id,manifest_template_json,created_ns) "
      "VALUES('shared','{\"candidate_id\":null,\"proof\":1}',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns) "
      "VALUES('keep-ref','keep','shared','\"keep\"',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);",
      NULL, NULL, NULL) == SQLITE_OK);
  while (pages < 248) {
    snprintf(sql, sizeof(sql),
        "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns) "
        "VALUES('orphan-%d','gone-%d','shared',printf('%%02500d',%d),"
        "CAST(strftime('%%s','now') AS INTEGER)*1000000000);",rows,rows,rows);
    assert(sqlite3_exec(raw, sql, NULL, NULL, NULL) == SQLITE_OK);
    ++rows;
    assert(rows < 1000);
    assert(sqlite3_prepare_v2(raw, "PRAGMA page_count", -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    pages = sqlite3_column_int(st, 0);
    sqlite3_finalize(st);
  }
  assert(pages < 256);
  assert(sqlite3_exec(raw,
      "PRAGMA wal_checkpoint(TRUNCATE);"
      "UPDATE candidate_context_refs SET upload_status='local_manifest' "
      "WHERE candidate_id<>'keep';", NULL, NULL, NULL) == SQLITE_OK);
  classify_pressure_fixture_groups(raw,"gone-%");
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes + before.wal_bytes > 1024u * 1024u);
  assert(sqlite_scalar_integer(db,
      "SELECT (page_count-freelist_count)*page_size "
      "FROM pragma_page_count,pragma_freelist_count,pragma_page_size;") > 960u * 1024u);
  after=before;
  for(unsigned cycle=0; after.db_bytes+after.wal_bytes>960u*1024u &&
      cycle<(unsigned)rows+1u; ++cycle) {
    s_test_monotonic_ns+=60000000000ULL;
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    /* Drain only the bounded physical reclaim slices at the same clock time.
     * Further retirement needs another maintenance turn, not a larger lock
     * holding period on slower machines. */
    uint64_t runs=after.maintenance_runs;
    for(unsigned slice=0;slice<16u;++slice)
      edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs==runs);
  }
  assert(after.db_capacity_evicted > before.db_capacity_evicted);
  if(after.db_bytes+after.wal_bytes>960u*1024u)
    fprintf(stderr,"WAL reserve convergence failed: db=%llu wal=%llu retired=%llu cause=%s\n",
        (unsigned long long)after.db_bytes,(unsigned long long)after.wal_bytes,
        (unsigned long long)after.retention_groups_retired,after.last_error);
  assert(after.db_bytes + after.wal_bytes <= 960u * 1024u);
  /* Crossing the physical target may leave a logically retired group between
   * reference drainage and final owner removal. It must already be hidden,
   * while every retained group stays complete. Let the normal owner finish
   * that work after pressure subsides before asserting the settled WAL floor. */
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM materialized_artifacts a JOIN p0_candidates p "
      "ON p.candidate_id=a.candidate_id WHERE p.local_retention_state='retirement_eligible';")==0);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM p0_candidates p WHERE local_retention_state='retained' "
      "AND NOT EXISTS(SELECT 1 FROM context_reference_projection r WHERE r.candidate_id=p.candidate_id);")==0);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM context_reference_projection r "
      "LEFT JOIN p0_candidates p ON p.candidate_id=r.candidate_id LEFT JOIN context_facts f ON f.fact_id=r.fact_id "
      "WHERE p.candidate_id IS NULL OR f.fact_id IS NULL;")==0);
  int64_t pending=sqlite_scalar_integer(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2;");
  const uint64_t drain_started=soak_monotonic_ns();
  unsigned drain_turns=0;
  while(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2;") &&
        soak_monotonic_ns()-drain_started<UINT64_C(30000000000)) {
    s_test_monotonic_ns+=UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance(); ++drain_turns;
  }
  printf("capacity_retirement_settled pending_before=%lld turns=%u remaining=%lld\n",
      (long long)pending,drain_turns,(long long)sqlite_scalar_integer(db,
      "SELECT COUNT(*) FROM p0_candidates WHERE local_retention_state='retirement_eligible';"));
  assert(!fflush(stdout));
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2;")==0);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM p0_candidates WHERE local_retention_state='retirement_eligible';")==0);
  /* Production stops retiring at live <= target. Force that exact boundary
   * after proving real above-target reclamation, then exercise admission and
   * reopen below. This is a pre-write admission budget, not a hard bound
   * on the WAL allocation during an individual SQLite transaction. */
  sqlite_fill_exact_capacity_target(db, 960u * 1024u);
  edr_local_evidence_cache_get_status(&after);
  assert(after.db_bytes == 960u * 1024u && after.wal_bytes == 0u);
  uint64_t retained_groups=sqlite_table_count(db,"p0_candidates");
  assert(retained_groups>=1u && retained_groups<(uint64_t)rows+1u);
  assert(sqlite_table_count(db,"context_reference_projection")==retained_groups);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='keep';")==1);
  assert(sqlite_table_count(db, "context_facts") == 1u);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74403u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, UINT64_C(0x74403));
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-wal-room");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "wal-room-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.4.3");
  candidate.net_dport = 445u;
  before = after;
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_admitted == before.candidate_admitted + 1u);
  assert(after.db_budget_dropped == before.db_budget_dropped);
  assert(after.maintenance_runs == before.maintenance_runs);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='keep' OR endpoint_id='ep-wal-room';")==2);
  assert(sqlite_scalar_integer(db,"SELECT COUNT(*) FROM candidate_context_refs r LEFT JOIN p0_candidates p ON p.candidate_id=r.candidate_id WHERE p.candidate_id IS NULL;")==0);
  assert(sqlite_table_count(db, "context_facts") == 1u);
  edr_local_evidence_cache_close();
  s_test_monotonic_ns = 1000000000ull;
  cleanup_test_sqlite_path(db);
}

/* The production window retained a WAL larger than one 4 MiB checkpoint
 * batch. Exercise a multi-page context transaction at a large-cache boundary,
 * then require a candidate to enter without waiting for another maintenance. */
static void test_capacity_allows_wal_transaction_after_reclaim(void) {
  char db[512];
  sqlite3 *raw = NULL;
  sqlite3_stmt *insert = NULL, *pages = NULL;
  EdrEvidenceCacheStatus before, after;
  EdrBehaviorRecord candidate;
  struct timespec ts;
  int count = 0;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 128u, 24u) == 0);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw,
      "PRAGMA wal_autocheckpoint=0;BEGIN;"
      "INSERT INTO p0_candidates(candidate_id,event_time_ns) VALUES('keep',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "INSERT INTO context_facts(fact_id,manifest_template_json,created_ns) "
      "VALUES('shared','{\"candidate_id\":null}',CAST(strftime('%s','now') AS INTEGER)*1000000000);"
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4000) "
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns) "
      "SELECT 'orphan-'||x,'gone-'||x,'shared',printf('%02500d',x),"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000 FROM n;",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw,
      "INSERT INTO artifacts(artifact_id,manifest_json,created_ns) VALUES(?,zeroblob(32768),"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);", -1, &insert, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw, "PRAGMA page_count", -1, &pages, NULL) == SQLITE_OK);
  for (;;) {
    assert(sqlite3_step(pages) == SQLITE_ROW);
    int page_count = sqlite3_column_int(pages, 0);
    assert(sqlite3_reset(pages) == SQLITE_OK);
    if (page_count * 4096LL >= 123LL * 1024 * 1024) {
      assert(page_count * 4096LL < 124LL * 1024 * 1024);
      break;
    }
    assert(++count < 5000);
    assert(sqlite3_bind_int(insert, 1, count) == SQLITE_OK);
    assert(sqlite3_step(insert) == SQLITE_DONE);
    assert(sqlite3_reset(insert) == SQLITE_OK);
  }
  sqlite3_finalize(pages);
  sqlite3_finalize(insert);
  assert(sqlite3_exec(raw,
      "COMMIT;PRAGMA wal_checkpoint(TRUNCATE);"
      "UPDATE artifacts SET manifest_json=printf('%032768d',1) "
      "WHERE rowid IN (SELECT rowid FROM artifacts LIMIT 200);",
      NULL, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes + before.wal_bytes > 128ULL * 1024 * 1024);
  s_test_monotonic_ns = 61000000000ull;
  edr_local_evidence_cache_poll_maintenance();
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  assert(sqlite_table_count(db, "artifacts") == (uint64_t)count);
  assert(sqlite3_exec(raw,
      "UPDATE artifacts SET manifest_json=replace(printf('%032768d',2),'0','x') "
      "WHERE rowid IN (SELECT rowid FROM artifacts LIMIT 200);",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74404u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, UINT64_C(0x74404));
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-wal-transaction");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "wal-transaction-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.4.4");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_get_status(&before);
  assert(before.wal_bytes > 5ULL * 1024 * 1024);
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_admitted == before.candidate_admitted + 1u);
  assert(after.db_budget_dropped == before.db_budget_dropped);
  assert(after.maintenance_runs == before.maintenance_runs);
  edr_local_evidence_cache_close();
  s_test_monotonic_ns = 1000000000ull;
  cleanup_test_sqlite_path(db);
}

/* A committed large transaction can leave an allocated WAL larger than the
 * working reserve even after automatic checkpoint. Admission must reclaim that
 * tail without another full maintenance, and must not bypass a pinned reader. */
static void test_capacity_reclaims_wal_tail_without_evicting_evidence(unsigned fill_mib) {
  char db[512];
  sqlite3 *raw = NULL, *reader = NULL;
  sqlite3_stmt *insert = NULL, *pages = NULL, *pinned = NULL;
  EdrEvidenceCacheStatus before, after, blocked;
  EdrBehaviorRecord candidate;
  struct timespec ts;
  int count = 0;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 128u, 24u) == 0);
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw,
      "INSERT INTO artifacts(artifact_id,manifest_json,created_ns) VALUES(?,zeroblob(32768),"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000);", -1, &insert, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw, "PRAGMA page_count", -1, &pages, NULL) == SQLITE_OK);
  for (;;) {
    assert(sqlite3_step(pages) == SQLITE_ROW);
    int page_count = sqlite3_column_int(pages, 0);
    assert(sqlite3_reset(pages) == SQLITE_OK);
    if ((uint64_t)page_count * 4096u >= (uint64_t)fill_mib * 1024 * 1024) {
      assert((uint64_t)page_count * 4096u < (uint64_t)(fill_mib + 1u) * 1024 * 1024);
      break;
    }
    assert(++count < 5000);
    assert(sqlite3_bind_int(insert, 1, count) == SQLITE_OK);
    assert(sqlite3_step(insert) == SQLITE_DONE);
    assert(sqlite3_reset(insert) == SQLITE_OK);
  }
  sqlite3_finalize(pages);
  sqlite3_finalize(insert);
  assert(sqlite3_exec(raw, "COMMIT;PRAGMA wal_checkpoint(TRUNCATE);",
                      NULL, NULL, NULL) == SQLITE_OK);
  s_test_monotonic_ns = 61000000000ull;
  edr_local_evidence_cache_poll_maintenance();
  assert(sqlite3_exec(raw,
      "UPDATE artifacts SET manifest_json=replace(printf('%032768d',1),'0','x') "
      "WHERE rowid IN (SELECT rowid FROM artifacts LIMIT 400);",
      NULL, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);
  assert(before.wal_bytes > 12ULL * 1024 * 1024);
  assert(before.db_bytes + before.wal_bytes > 128ULL * 1024 * 1024);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74405u;
  candidate.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&candidate, UINT64_C(0x74405));
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-wal-tail");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "wal-tail-candidate");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.4.5");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_admitted == before.candidate_admitted + 1u);
  assert(after.db_budget_dropped == before.db_budget_dropped);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.db_capacity_evicted == before.db_capacity_evicted);
  assert(sqlite_table_count(db, "artifacts") == (uint64_t)count + 1u);

  assert(sqlite3_open_v2(db, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_exec(reader, "BEGIN;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(reader,
                          "SELECT substr(manifest_json,1,1) FROM artifacts WHERE artifact_id='1';", -1,
                          &pinned, NULL) == SQLITE_OK);
  assert(sqlite3_step(pinned) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(pinned, 0), "x") == 0);
  assert(sqlite3_exec(raw,
      "UPDATE artifacts SET manifest_json=replace(printf('%032768d',2),'0','y') "
      "WHERE rowid IN (SELECT rowid FROM artifacts LIMIT 400);",
      NULL, NULL, NULL) == SQLITE_OK);
  snprintf(candidate.event_id, sizeof(candidate.event_id), "wal-tail-pinned-reader");
  candidate.event_time_ns += 1000000LL;
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&blocked);
  assert(blocked.candidate_admitted == after.candidate_admitted);
  assert(blocked.db_budget_dropped == after.db_budget_dropped + 1u);
  assert(blocked.maintenance_runs == after.maintenance_runs);
  sqlite3_finalize(pinned);
  assert(sqlite3_exec(reader, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(reader) == SQLITE_OK);
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_admitted == blocked.candidate_admitted + 1u);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.db_capacity_evicted == before.db_capacity_evicted);
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 128u, 24u) == 0);
  assert(sqlite_table_count(db, "p0_candidates") == 2u);
  assert(sqlite_table_count(db, "artifacts") == (uint64_t)count + 2u);
  assert(sqlite3_open_v2(db, &reader, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(reader,
                          "SELECT substr(manifest_json,1,1) FROM artifacts WHERE artifact_id='1';", -1,
                          &pinned, NULL) == SQLITE_OK);
  assert(sqlite3_step(pinned) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(pinned, 0), "y") == 0);
  sqlite3_finalize(pinned);
  assert(sqlite3_close(reader) == SQLITE_OK);
  edr_local_evidence_cache_close();
  s_test_monotonic_ns = 1000000000ull;
  cleanup_test_sqlite_path(db);
}

static void test_runtime_pressure_preserves_unclassified_shared_context(void) {
  char db[512], first_id[160], second_id[160];
  struct timespec ts;
  EdrBehaviorRecord first, second, context;
  EdrEvidenceCacheStatus before, after;
  sqlite3 *raw = NULL;
  sqlite3_stmt *st = NULL;
  char *error = NULL;
  const char *pressure_sql =
      "UPDATE candidate_context_refs SET created_ns="
      "CAST(strftime('%s','now') AS INTEGER)*1000000000;"
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<998) "
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status) "
      "SELECT 'stale-'||x,'gone-'||x,(SELECT fact_id FROM context_facts "
      "WHERE manifest_template_json LIKE '%runtime-context%' LIMIT 1),"
      "'\"'||printf('%01500d',x)||'\"',"
      "CAST(strftime('%s','now') AS INTEGER)*1000000000+x,'local_manifest' FROM n;";
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(edr_local_evidence_cache_open(db, 1u, 24u) == 0);
  init_record(&first, EDR_EVENT_NET_CONNECT);
  first.priority = 3u;
  first.pid = 74402u;
  first.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&first, UINT64_C(0x74402));
  snprintf(first.endpoint_id, sizeof(first.endpoint_id), "ep-runtime-reclaim");
  snprintf(first.event_id, sizeof(first.event_id), "runtime-first");
  snprintf(first.process_name, sizeof(first.process_name), "powershell.exe");
  snprintf(first.net_dst, sizeof(first.net_dst), "10.74.4.2");
  first.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&first);
  sqlite_candidate_id_for_source_event(db, first.event_id, first_id, sizeof(first_id));
  context = first;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.event_time_ns += 3000000LL;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.event_id, sizeof(context.event_id), "runtime-context");
  snprintf(context.process_name, sizeof(context.process_name), "helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "helper.exe --context");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_table_count(db, "context_facts") == 1u);
  assert(sqlite_post_artifact_count(db, first_id, context.event_id) == 1u);

  second = first;
  second.event_time_ns += 2000000LL;
  snprintf(second.event_id, sizeof(second.event_id), "runtime-second");
  snprintf(second.net_dst, sizeof(second.net_dst), "10.74.4.3");
  edr_local_evidence_cache_record_behavior(&second);
  sqlite_candidate_id_for_source_event(db, second.event_id, second_id, sizeof(second_id));
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, pressure_sql, NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  error = NULL;
  assert(sqlite3_prepare_v2(raw, "DELETE FROM p0_candidates WHERE candidate_id=?;",
                            -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, first_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_CONSTRAINT); /* retained owner cannot be orphaned */
  sqlite3_finalize(st);
  assert(sqlite3_exec(raw,
      "CREATE TEMP TABLE expected_facts AS SELECT * FROM context_facts;"
      "CREATE TEMP TABLE expected_refs AS SELECT * FROM candidate_context_refs;",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite_table_count(db, "context_facts") == 2u);
  assert(sqlite_table_count(db, "context_reference_projection") == 1000u);

  edr_local_evidence_cache_get_status(&before);
  assert(sqlite_post_artifact_count(db, second_id, context.event_id) == 0u);
  s_test_monotonic_ns = 12000000000ull;
  edr_local_evidence_cache_record_behavior(&context);
  s_test_monotonic_ns = 1000000000ull;
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs > before.maintenance_runs);
  assert(after.context_facts_written == before.context_facts_written);
  assert(after.db_budget_dropped > before.db_budget_dropped);
  assert(sqlite3_prepare_v2(raw,
      "SELECT (SELECT COUNT(*) FROM (SELECT * FROM expected_facts EXCEPT SELECT * FROM context_facts))"
      "+(SELECT COUNT(*) FROM (SELECT * FROM context_facts EXCEPT SELECT * FROM expected_facts))"
      "+(SELECT COUNT(*) FROM (SELECT * FROM expected_refs EXCEPT SELECT * FROM candidate_context_refs))"
      "+(SELECT COUNT(*) FROM (SELECT * FROM candidate_context_refs EXCEPT SELECT * FROM expected_refs));",
      -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  assert(sqlite3_column_int64(st, 0) == 0);
  sqlite3_finalize(st);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(sqlite_post_artifact_count(db, second_id, context.event_id) == 0u);
  assert(sqlite_table_count(db, "context_reference_projection") == 1000u);
  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  cleanup_test_sqlite_path(db);
}

static void test_critical_context_still_honors_retention(void) {
  char db[512];
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus status;
  sqlite3 *raw = NULL;
  char *error = NULL;
  int64_t base;

  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 1u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74331u;
  candidate.event_time_ns = base;
  candidate.process_start_key = UINT64_C(0x74331);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074331);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-retention-bound");
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "tenant-retention");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "retention-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.74.3.31");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);

  context = candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_PROCESS_CREATE;
  context.event_time_ns++;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.event_id, sizeof(context.event_id), "retention-critical-context");
  snprintf(context.process_name, sizeof(context.process_name), "parent-helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "parent-helper.exe --benign");
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_table_count(db, "context_facts") == 1u);
  assert(sqlite_table_count(db, "context_reference_projection") == 1u);
  edr_local_evidence_cache_close();

  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw, "UPDATE candidate_context_refs SET created_ns=1;",
                      NULL, NULL, &error) == SQLITE_OK);
  sqlite3_free(error);
  assert(sqlite3_close(raw) == SQLITE_OK);

  assert(edr_local_evidence_cache_open(db, 8u, 1u) == 0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_retention_evicted == 0u);
  assert(sqlite_table_count(db, "context_reference_projection") == 1u);
  assert(sqlite_table_count(db, "context_facts") == 1u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  /* The low-severity context has the candidate's lifecycle, not its own TTL. */
  edr_local_evidence_cache_test_set_now_unix_ns(base + INT64_C(7200000000000));
  s_test_monotonic_ns += UINT64_C(121000000000);
  edr_local_evidence_cache_poll_maintenance();
  assert(sqlite_table_count(db, "p0_candidates") == 0u);
  assert(sqlite_table_count(db, "context_reference_projection") == 0u);
  assert(sqlite_table_count(db, "context_facts") == 0u);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* A generation-less enrichment record and its later live-generation copy are
 * one source event only when their PID/type/atomic behavior matches inside the
 * short local reuse window.  The later copy must upgrade the durable row even
 * after context traffic has consumed its reserved half of the write budget. */
static void test_candidate_enrichment_reuses_stable_fallback_under_context_pressure(void) {
  const char *db = "local_evidence_cache_stable_enrichment.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord pressure_candidate;
  EdrBehaviorRecord context;
  EdrEvidenceCacheStatus status;
  char candidate_id[160];
  int64_t base;

  (void)remove(db);
  (void)remove("local_evidence_cache_stable_enrichment.sqlite-wal");
  (void)remove("local_evidence_cache_stable_enrichment.sqlite-shm");
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "6");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  base = ((int64_t)ts.tv_sec / 60LL) * 60LL * 1000000000LL + 10000000000LL;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74103u;
  candidate.event_time_ns = base;
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-stable-enrichment");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "regsvr32.exe");
  snprintf(candidate.cmdline, sizeof(candidate.cmdline),
           "regsvr32.exe /s /n /u /i:https://example.invalid/p.sct scrobj.dll");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "198.51.100.103");
  candidate.net_dport = 443u;
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness),
           "ENRICHMENT_ONLY");
  edr_local_evidence_cache_record_behavior(&candidate);

  candidate.event_time_ns = base + 800000000LL;
  candidate.evidence_revision = 2u;
  candidate.process_start_key = UINT64_C(0x74103);
  candidate.process_creation_filetime_100ns = UINT64_C(133700000000074103);
  snprintf(candidate.process_generation_source, sizeof(candidate.process_generation_source),
           "target_live_telemetry");
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness),
           "CORRELATION_MISSING");
  edr_local_evidence_cache_record_behavior(&candidate);

  pressure_candidate = candidate;
  pressure_candidate.pid = 74104u;
  pressure_candidate.event_time_ns = base + 900000000LL;
  pressure_candidate.process_start_key = UINT64_C(0x74104);
  pressure_candidate.process_creation_filetime_100ns = UINT64_C(133700000000074104);
  snprintf(pressure_candidate.event_id, sizeof(pressure_candidate.event_id),
           "stable-enrichment-pressure");
  snprintf(pressure_candidate.process_name, sizeof(pressure_candidate.process_name),
           "powershell.exe");
  snprintf(pressure_candidate.cmdline, sizeof(pressure_candidate.cmdline),
           "powershell.exe -EncodedCommand QQ==");
  edr_local_evidence_cache_record_behavior(&pressure_candidate);

  context = pressure_candidate;
  context.priority = 1u;
  context.type = EDR_EVENT_FILE_READ;
  context.net_dst[0] = '\0';
  context.net_dport = 0u;
  snprintf(context.process_name, sizeof(context.process_name), "telemetry.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "telemetry.exe --context");
  snprintf(context.file_path, sizeof(context.file_path), "C:\\Data\\stable-context.txt");
  assert(edr_local_evidence_cache_is_candidate(&context) == 0);
  for (unsigned i = 0u; i < 4u; ++i) {
    context.event_time_ns = base + 1000000000LL + (int64_t)(i + 1u) * 1000000LL;
    snprintf(context.event_id, sizeof(context.event_id), "stable-context-%u", i);
    edr_local_evidence_cache_record_behavior(&context);
  }

  candidate.event_time_ns = base + 1200000000LL;
  candidate.evidence_revision = 3u;
  snprintf(candidate.process_generation_source, sizeof(candidate.process_generation_source),
           "target_live_telemetry_refresh");
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness), "COMPLETE");
  edr_local_evidence_cache_record_behavior(&candidate);

  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 4u && status.candidate_reused == 2u);
  assert(status.candidate_admission_attempts == 2u && status.candidate_admitted == 2u);
  assert(status.write_budget_used == 3u);
  assert(status.write_budget_ordinary_context_used == 3u);
  assert(status.write_budget_context_dropped >= 1u);
  assert(status.write_budget_ordinary_context_dropped >= 1u);
  assert(status.write_budget_candidate_dropped == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 2u);
  assert(sqlite_table_count(db, "artifacts") == 2u);
  assert(sqlite_table_count(db,
                            EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW) == 5u);

  edr_local_evidence_cache_close();
  sqlite_candidate_id_for_source_event(db, "", candidate_id, sizeof(candidate_id));
  sqlite_assert_candidate_enrichment(db, candidate_id, "", "475395",
                                      "target_live_telemetry_refresh", "COMPLETE");
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  (void)remove(db);
  (void)remove("local_evidence_cache_stable_enrichment.sqlite-wal");
  (void)remove("local_evidence_cache_stable_enrichment.sqlite-shm");
}

/* The no-event-id fallback is intentionally narrower than ordinary dedupe:
 * path is atomic evidence, unknown lifetimes do not merge, and an unknown to
 * known bridge expires after the observed enrichment skew. */
static void test_candidate_fallback_preserves_path_and_generation_boundaries(void) {
  const char *db = "local_evidence_cache_fallback_boundaries.sqlite";
  struct timespec ts;
  EdrBehaviorRecord base;
  EdrBehaviorRecord different_path;
  EdrBehaviorRecord unknown;
  EdrBehaviorRecord unknown_again;
  EdrBehaviorRecord late_known;
  EdrEvidenceCacheStatus status;
  int64_t now;

  (void)remove(db);
  (void)remove("local_evidence_cache_fallback_boundaries.sqlite-wal");
  (void)remove("local_evidence_cache_fallback_boundaries.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  init_record(&base, EDR_EVENT_NET_CONNECT);
  base.priority = 3u;
  base.pid = 74105u;
  base.event_time_ns = now;
  base.process_start_key = UINT64_C(0x74105);
  base.process_creation_filetime_100ns = UINT64_C(133700000000074105);
  snprintf(base.endpoint_id, sizeof(base.endpoint_id), "ep-fallback-boundaries");
  snprintf(base.process_name, sizeof(base.process_name), "regsvr32.exe");
  snprintf(base.exe_path, sizeof(base.exe_path), "C:\\Temp\\a.exe");
  snprintf(base.cmdline, sizeof(base.cmdline), "regsvr32.exe /i:https://example.invalid/a.sct");
  snprintf(base.net_dst, sizeof(base.net_dst), "198.51.100.105");
  base.net_dport = 443u;
  edr_local_evidence_cache_record_behavior(&base);

  different_path = base;
  different_path.event_time_ns = now + 1000000LL;
  snprintf(different_path.exe_path, sizeof(different_path.exe_path), "C:\\Temp\\b.exe");
  edr_local_evidence_cache_record_behavior(&different_path);

  unknown = base;
  unknown.event_time_ns = now + 10000000000LL;
  unknown.process_start_key = 0u;
  unknown.process_creation_filetime_100ns = 0u;
  snprintf(unknown.exe_path, sizeof(unknown.exe_path), "C:\\Temp\\c.exe");
  edr_local_evidence_cache_record_behavior(&unknown);

  unknown_again = unknown;
  unknown_again.event_time_ns = now + 10001000000LL;
  edr_local_evidence_cache_record_behavior(&unknown_again);

  late_known = unknown;
  late_known.event_time_ns = now + 13000000000LL;
  late_known.process_start_key = UINT64_C(0x74106);
  late_known.process_creation_filetime_100ns = UINT64_C(133700000000074106);
  edr_local_evidence_cache_record_behavior(&late_known);

  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 5u && status.candidate_reused == 0u);
  assert(status.candidate_admitted == 5u && status.candidate_rejected == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 5u);
  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_fallback_boundaries.sqlite-wal");
  (void)remove("local_evidence_cache_fallback_boundaries.sqlite-shm");
}

static void test_candidate_known_to_unknown_keeps_generation_and_completeness(void) {
  const char *db = "local_evidence_cache_known_to_unknown.sqlite";
  struct timespec ts;
  EdrBehaviorRecord known;
  EdrBehaviorRecord unknown;
  EdrEvidenceCacheStatus status;
  char candidate_id[160];
  int64_t now;

  (void)remove(db);
  (void)remove("local_evidence_cache_known_to_unknown.sqlite-wal");
  (void)remove("local_evidence_cache_known_to_unknown.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_record(&known, EDR_EVENT_NET_CONNECT);
  known.priority = 3u;
  known.pid = 74107u;
  known.event_time_ns = now;
  set_record_generation(&known, UINT64_C(0x74107));
  snprintf(known.endpoint_id, sizeof(known.endpoint_id), "ep-known-to-unknown");
  snprintf(known.process_name, sizeof(known.process_name), "regsvr32.exe");
  snprintf(known.exe_path, sizeof(known.exe_path), "C:\\Temp\\known.exe");
  snprintf(known.cmdline, sizeof(known.cmdline), "regsvr32.exe /i:https://example.invalid/k.sct");
  snprintf(known.net_dst, sizeof(known.net_dst), "198.51.100.107");
  known.net_dport = 443u;
  snprintf(known.process_generation_source, sizeof(known.process_generation_source),
           "target_live_telemetry");
  snprintf(known.source_completeness, sizeof(known.source_completeness),
           "CORRELATION_MISSING");
  edr_local_evidence_cache_record_behavior(&known);

  unknown = known;
  unknown.event_time_ns = now + 500000000LL;
  unknown.process_start_key = 0u;
  unknown.process_creation_filetime_100ns = 0u;
  unknown.process_generation_source[0] = '\0';
  snprintf(unknown.source_completeness, sizeof(unknown.source_completeness),
           "ENRICHMENT_ONLY");
  edr_local_evidence_cache_record_behavior(&unknown);

  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 2u && status.candidate_reused == 1u);
  assert(status.candidate_admitted == 1u && sqlite_table_count(db, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();
  sqlite_candidate_id_for_source_event(db, "", candidate_id, sizeof(candidate_id));
  sqlite_assert_candidate_enrichment(db, candidate_id, "C:\\Temp\\known.exe", "475399",
                                      "target_live_telemetry", "CORRELATION_MISSING");
  (void)remove(db);
  (void)remove("local_evidence_cache_known_to_unknown.sqlite-wal");
  (void)remove("local_evidence_cache_known_to_unknown.sqlite-shm");
}

static void test_candidate_distinct_source_ids_bridge_only_known_to_unknown(void) {
  const char *db = "local_evidence_cache_cross_source_bridge.sqlite";
  struct timespec ts;
  EdrBehaviorRecord known;
  EdrBehaviorRecord unknown;
  EdrBehaviorRecord second_known;
  EdrBehaviorRecord unknown_first;
  EdrBehaviorRecord known_later;
  EdrEvidenceCacheStatus status;
  char candidate_id[160];
  char bundle[4096];
  int64_t now;

  (void)remove(db);
  (void)remove("local_evidence_cache_cross_source_bridge.sqlite-wal");
  (void)remove("local_evidence_cache_cross_source_bridge.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_record(&known, EDR_EVENT_PROCESS_CREATE);
  known.priority = 3u;
  known.pid = 74109u;
  known.ppid = 400u;
  known.event_time_ns = now;
  set_record_generation(&known, UINT64_C(0x74109));
  snprintf(known.event_id, sizeof(known.event_id), "kernel-provider-source");
  snprintf(known.endpoint_id, sizeof(known.endpoint_id), "ep-cross-source-bridge");
  snprintf(known.process_name, sizeof(known.process_name), "powershell.exe");
  snprintf(known.image_path_canonical, sizeof(known.image_path_canonical),
           "C:\\Tools\\powershell.exe");
  snprintf(known.exe_path, sizeof(known.exe_path), "C:\\Tools\\powershell.exe");
  snprintf(known.cmdline, sizeof(known.cmdline),
           "powershell.exe -File C:\\Ops\\maint.ps1");
  snprintf(known.process_generation_source, sizeof(known.process_generation_source),
           "target_live_telemetry");
  snprintf(known.source_completeness, sizeof(known.source_completeness),
           "CORRELATION_MISSING");
  snprintf(known.detection_context, sizeof(known.detection_context),
           "{\"priority\":\"P1\"}");
  edr_local_evidence_cache_record_behavior(&known);

  unknown = known;
  unknown.event_time_ns = now + 500000000LL;
  unknown.process_start_key = 0u;
  unknown.process_creation_filetime_100ns = 0u;
  unknown.process_generation_source[0] = '\0';
  snprintf(unknown.event_id, sizeof(unknown.event_id), "security-provider-source");
  snprintf(unknown.source_completeness, sizeof(unknown.source_completeness),
           "ENRICHMENT_ONLY");
  edr_local_evidence_cache_record_behavior(&unknown);

  /* A second fully bound event with the same command is a distinct atomic
   * observation, even when the PID and generation happen to be identical. */
  second_known = known;
  second_known.event_time_ns = now + 750000000LL;
  snprintf(second_known.event_id, sizeof(second_known.event_id),
           "second-kernel-source");
  edr_local_evidence_cache_record_behavior(&second_known);

  /* Provider arrival order is not stable.  The same narrow bridge must also
   * preserve an initially generation-missing candidate when the authoritative
   * process copy arrives second. */
  unknown_first = known;
  unknown_first.pid = 74110u;
  unknown_first.event_time_ns = now + 1000000000LL;
  unknown_first.process_start_key = 0u;
  unknown_first.process_creation_filetime_100ns = 0u;
  unknown_first.process_generation_source[0] = '\0';
  snprintf(unknown_first.event_id, sizeof(unknown_first.event_id),
           "security-provider-first");
  snprintf(unknown_first.source_completeness,
           sizeof(unknown_first.source_completeness), "ENRICHMENT_ONLY");
  edr_local_evidence_cache_record_behavior(&unknown_first);

  known_later = unknown_first;
  known_later.event_time_ns = now + 1500000000LL;
  set_record_generation(&known_later, UINT64_C(0x74110));
  snprintf(known_later.process_generation_source,
           sizeof(known_later.process_generation_source),
           "target_live_telemetry");
  snprintf(known_later.event_id, sizeof(known_later.event_id),
           "kernel-provider-later");
  snprintf(known_later.source_completeness,
           sizeof(known_later.source_completeness), "CORRELATION_MISSING");
  edr_local_evidence_cache_record_behavior(&known_later);

  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 5u && status.candidate_reused == 2u);
  assert(status.candidate_admitted == 3u && status.candidate_rejected == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 3u);
  edr_local_evidence_cache_close();
  sqlite_candidate_id_for_source_event(db, "security-provider-source",
                                       candidate_id, sizeof(candidate_id));
  sqlite_bundle_manifest_for_source_event(db, "security-provider-source",
                                          bundle, sizeof(bundle));
  assert(strstr(bundle,
                "\"source_event_ids\":[\"kernel-provider-source\","
                "\"security-provider-source\"]") != NULL);
  sqlite_assert_candidate_enrichment(db, candidate_id, "C:\\Tools\\powershell.exe",
                                      "475401", "target_live_telemetry",
                                      "CORRELATION_MISSING");
  sqlite_candidate_id_for_source_event(db, "kernel-provider-later",
                                       candidate_id, sizeof(candidate_id));
  sqlite_bundle_manifest_for_source_event(db, "kernel-provider-later",
                                          bundle, sizeof(bundle));
  assert(strstr(bundle,
                "\"source_event_ids\":[\"security-provider-first\","
                "\"kernel-provider-later\"]") != NULL);
  sqlite_assert_candidate_enrichment(db, candidate_id, "C:\\Tools\\powershell.exe",
                                      "475408", "target_live_telemetry",
                                      "CORRELATION_MISSING");
  (void)remove(db);
  (void)remove("local_evidence_cache_cross_source_bridge.sqlite-wal");
  (void)remove("local_evidence_cache_cross_source_bridge.sqlite-shm");
}

static void init_cross_provider_process_pair(EdrBehaviorRecord *kernel,
                                             EdrBehaviorRecord *security,
                                             uint32_t pid, uint32_t ppid,
                                             int64_t now, uint64_t start_key) {
  assert(kernel != NULL && security != NULL);
  init_record(kernel, EDR_EVENT_PROCESS_CREATE);
  kernel->priority = 3u;
  kernel->pid = pid;
  kernel->ppid = ppid;
  kernel->event_time_ns = now;
  set_record_generation(kernel, start_key);
  snprintf(kernel->event_id, sizeof(kernel->event_id), "kproc-provider-%u", pid);
  snprintf(kernel->endpoint_id, sizeof(kernel->endpoint_id),
           "ep-cross-provider-ablation");
  snprintf(kernel->process_name, sizeof(kernel->process_name), "powershell.exe");
  snprintf(kernel->image_path_canonical, sizeof(kernel->image_path_canonical),
           "C:\\Tools\\powershell.exe");
  snprintf(kernel->exe_path, sizeof(kernel->exe_path), "C:\\Tools\\powershell.exe");
  snprintf(kernel->cmdline, sizeof(kernel->cmdline),
           "powershell.exe -File C:\\Ops\\controlled.ps1");
  snprintf(kernel->reg_source, sizeof(kernel->reg_source), "kproc");
  snprintf(kernel->reg_attribution, sizeof(kernel->reg_attribution), "process_id");
  snprintf(kernel->detection_context, sizeof(kernel->detection_context),
           "{\"priority\":\"P1\"}");
  snprintf(kernel->process_generation_source,
           sizeof(kernel->process_generation_source), "target_live_telemetry");
  snprintf(kernel->source_completeness, sizeof(kernel->source_completeness),
           "CORRELATION_MISSING");

  *security = *kernel;
  security->event_time_ns = now + 500000000LL;
  security->process_start_key = 0u;
  security->process_creation_filetime_100ns = 0u;
  security->process_generation_source[0] = '\0';
  snprintf(security->event_id, sizeof(security->event_id), "sec-provider-%u", pid);
  snprintf(security->reg_source, sizeof(security->reg_source), "sec");
  snprintf(security->source_completeness, sizeof(security->source_completeness),
           "ENRICHMENT_ONLY");
}

/* Ablation A: provider semantics are held equal. The Security copy resolves
 * through the process-tree snapshot, but only the Kernel-Process source
 * carries the raw tuple. Source-shape matching must use that raw fact. */
static void test_candidate_source_generation_presence_ablation(void) {
  const char *db = "local_evidence_cache_source_generation_ablation.sqlite";
  const uint32_t pid = 74111u;
  const uint32_t ppid = 4868u;
  const uint64_t start_key = UINT64_C(0x74111);
  struct timespec ts;
  EdrBehaviorRecord kernel, security;
  EdrEvidenceCacheStatus status;
  int64_t now;

  cleanup_test_sqlite_path(db);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(pid, ppid, "powershell.exe",
                        "powershell.exe -File C:\\Ops\\controlled.ps1",
                        "C:\\Tools\\powershell.exe", "powershell.exe",
                        (uint64_t)(now - 2000000000LL), start_key) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_cross_provider_process_pair(&kernel, &security, pid, ppid, now, start_key);
  snprintf(security.reg_source, sizeof(security.reg_source), "kproc");
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 2u && status.candidate_reused == 1u);
  assert(status.candidate_admitted == 1u);
  assert(status.candidate_dedup_source_shape_rejects == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
}

/* Ablation B: no process-tree snapshot exists, so the old source-shape check
 * already sees known/unknown. Differing sec/kproc provenance must not alter
 * the enrichment semantic identity. */
static void test_candidate_provider_provenance_semantic_ablation(void) {
  const char *db = "local_evidence_cache_provider_provenance_ablation.sqlite";
  const uint32_t pid = 74112u;
  const uint32_t ppid = 4868u;
  const uint64_t start_key = UINT64_C(0x74112);
  struct timespec ts;
  EdrBehaviorRecord kernel, security;
  EdrEvidenceCacheStatus status;
  int64_t now;

  cleanup_test_sqlite_path(db);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_cross_provider_process_pair(&kernel, &security, pid, ppid, now, start_key);
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 2u && status.candidate_reused == 1u);
  assert(status.candidate_admitted == 1u);
  assert(status.candidate_dedup_semantic_mismatch_rejects == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
}

/* Combined real shape from ARM64 3.2.403: snapshot resolution and differing
 * provider provenance coexist. The two source ids must now converge on one
 * generation-bound candidate. */
static void test_candidate_cross_provider_snapshot_and_provenance_converge(void) {
  const char *db = "local_evidence_cache_cross_provider_combined.sqlite";
  const uint32_t pid = 74113u;
  const uint32_t ppid = 4868u;
  const uint64_t start_key = UINT64_C(0x74113);
  struct timespec ts;
  EdrBehaviorRecord kernel, security;
  EdrEvidenceCacheStatus status;
  char candidate_id[160];
  char bundle[4096];
  int64_t now;

  cleanup_test_sqlite_path(db);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(pid, ppid, "powershell.exe",
                        "powershell.exe -File C:\\Ops\\controlled.ps1",
                        "C:\\Tools\\powershell.exe", "powershell.exe",
                        (uint64_t)(now - 2000000000LL), start_key) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_cross_provider_process_pair(&kernel, &security, pid, ppid, now, start_key);
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);
  /* Replays from either provider must keep using the same aggregate slot after
   * that slot has observed both raw-generation shapes. */
  edr_local_evidence_cache_record_behavior(&security);
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 4u);
  assert(status.candidate_reused == 3u);
  assert(status.candidate_admitted == 1u && status.candidate_deduped == 3u);
  assert(status.candidate_dedup_generation_conflict_rejects == 0u);
  assert(status.candidate_dedup_source_shape_rejects == 0u);
  assert(status.candidate_dedup_semantic_mismatch_rejects == 0u);
  assert(status.candidate_dedup_skew_rejects == 0u);
  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  sqlite_candidate_id_for_source_event(db, "kproc-provider-74113",
                                       candidate_id, sizeof(candidate_id));
  sqlite_bundle_manifest_for_source_event(db, "kproc-provider-74113",
                                          bundle, sizeof(bundle));
  assert(strstr(bundle,
                "\"source_event_ids\":[\"kproc-provider-74113\","
                "\"sec-provider-74113\"]") != NULL);
  sqlite_assert_candidate_enrichment(db, candidate_id, "C:\\Tools\\powershell.exe",
                                      "475411", "target_live_telemetry",
                                      "CORRELATION_MISSING");
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
}

static void test_candidate_dedupe_rejection_reason_observability(void) {
  const char *db = "local_evidence_cache_dedupe_reject_reasons.sqlite";
  const uint32_t ppid = 4868u;
  struct timespec ts;
  EdrBehaviorRecord kernel, security;
  EdrEvidenceCacheStatus status;
  char status_json[16384];
  char status_document[16448];
  int64_t now;

  cleanup_test_sqlite_path(db);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  /* Both sources carry the same raw tuple: not an enrichment pair. */
  init_cross_provider_process_pair(&kernel, &security, 74120u, ppid, now,
                                   UINT64_C(0x74120));
  set_record_generation(&security, UINT64_C(0x74120));
  snprintf(security.process_generation_source,
           sizeof(security.process_generation_source), "target_live_telemetry");
  snprintf(security.reg_source, sizeof(security.reg_source), "kproc");
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);

  /* A true command difference remains a semantic boundary. */
  init_cross_provider_process_pair(&kernel, &security, 74121u, ppid,
                                   now + 1000000000LL, UINT64_C(0x74121));
  snprintf(security.cmdline, sizeof(security.cmdline),
           "powershell.exe -File C:\\Ops\\different.ps1");
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);

  /* Same enrichment pair outside the two-second bridge remains distinct. */
  init_cross_provider_process_pair(&kernel, &security, 74122u, ppid,
                                   now + 2000000000LL, UINT64_C(0x74122));
  security.event_time_ns = kernel.event_time_ns + 3000000000LL;
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);

  /* A conflicting bound lifetime is rejected independently of source shape. */
  init_cross_provider_process_pair(&kernel, &security, 74123u, ppid,
                                   now + 6000000000LL, UINT64_C(0x74123));
  set_record_generation(&security, UINT64_C(0x84123));
  snprintf(security.process_generation_source,
           sizeof(security.process_generation_source), "target_live_telemetry");
  snprintf(security.reg_source, sizeof(security.reg_source), "kproc");
  edr_local_evidence_cache_record_behavior(&kernel);
  edr_local_evidence_cache_record_behavior(&security);

  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_requests == 8u && status.candidate_reused == 0u);
  assert(status.candidate_admitted == 8u);
  assert(status.candidate_dedup_generation_conflict_rejects == 1u);
  assert(status.candidate_dedup_source_shape_rejects == 2u);
  assert(status.candidate_dedup_semantic_mismatch_rejects == 1u);
  assert(status.candidate_dedup_skew_rejects == 1u);
  assert(sqlite_table_count(db, "p0_candidates") == 8u);

  edr_local_evidence_cache_status_json(status_json, sizeof(status_json));
  assert((size_t)snprintf(status_document, sizeof(status_document), "{%s}", status_json) <
         sizeof(status_document));
  {
    cJSON *root = cJSON_Parse(status_document);
    cJSON *cache = root ? cJSON_GetObjectItemCaseSensitive(root, "evidence_cache") : NULL;
    cJSON *reasons = cache ? cJSON_GetObjectItemCaseSensitive(
                                 cache, "candidate_dedup_reject_reasons")
                           : NULL;
    cJSON *scope = reasons ? cJSON_GetObjectItemCaseSensitive(reasons, "scope") : NULL;
    cJSON *overlapping = reasons ? cJSON_GetObjectItemCaseSensitive(
                                       reasons, "overlapping")
                                 : NULL;
    cJSON *generation = reasons ? cJSON_GetObjectItemCaseSensitive(
                                      reasons, "generation_conflict")
                                : NULL;
    cJSON *source_shape = reasons ? cJSON_GetObjectItemCaseSensitive(
                                        reasons, "source_shape")
                                  : NULL;
    cJSON *semantic = reasons ? cJSON_GetObjectItemCaseSensitive(
                                    reasons, "semantic_mismatch")
                              : NULL;
    cJSON *skew = reasons ? cJSON_GetObjectItemCaseSensitive(reasons, "skew") : NULL;
    assert(root != NULL && cJSON_IsObject(cache) && cJSON_IsObject(reasons));
    assert(cJSON_IsString(scope) && scope->valuestring &&
           strcmp(scope->valuestring, "comparable_slot_checks") == 0);
    assert(cJSON_IsTrue(overlapping));
    assert(cJSON_IsNumber(generation) && generation->valuedouble == 1.0);
    assert(cJSON_IsNumber(source_shape) && source_shape->valuedouble == 2.0);
    assert(cJSON_IsNumber(semantic) && semantic->valuedouble == 1.0);
    assert(cJSON_IsNumber(skew) && skew->valuedouble == 1.0);
    cJSON_Delete(root);
  }

  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
}

static void test_candidate_completeness_monotonically_upgrades(void) {
  const char *db = "local_evidence_cache_completeness.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate;
  char candidate_id[160];
  int64_t now;

  (void)remove(db);
  (void)remove("local_evidence_cache_completeness.sqlite-wal");
  (void)remove("local_evidence_cache_completeness.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u;
  candidate.pid = 74108u;
  candidate.event_time_ns = now;
  snprintf(candidate.event_id, sizeof(candidate.event_id), "completeness-monotonic-source");
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-completeness");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "regsvr32.exe");
  snprintf(candidate.cmdline, sizeof(candidate.cmdline),
           "regsvr32.exe /i:https://example.invalid/completeness.sct");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "198.51.100.108");
  candidate.net_dport = 443u;
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness),
           "ENRICHMENT_ONLY");
  snprintf(candidate.source_truncated_fields, sizeof(candidate.source_truncated_fields),
           "source.initial");
  edr_local_evidence_cache_record_behavior(&candidate);

  candidate.event_time_ns += 500000000LL;
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness),
           "CORRELATION_MISSING");
  snprintf(candidate.source_truncated_fields, sizeof(candidate.source_truncated_fields),
           "source.correlation");
  edr_local_evidence_cache_record_behavior(&candidate);

  candidate.event_time_ns += 500000000LL;
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness),
           "ENRICHMENT_ONLY");
  snprintf(candidate.source_truncated_fields, sizeof(candidate.source_truncated_fields),
           "source.later_low_quality");
  edr_local_evidence_cache_record_behavior(&candidate);

  assert(sqlite_table_count(db, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();
  sqlite_candidate_id_for_source_event(db, "completeness-monotonic-source",
                                       candidate_id, sizeof(candidate_id));
  sqlite_assert_candidate_completeness(db, candidate_id, "CORRELATION_MISSING",
                                       "source.correlation");
  (void)remove(db);
  (void)remove("local_evidence_cache_completeness.sqlite-wal");
  (void)remove("local_evidence_cache_completeness.sqlite-shm");
}

/* A rule id is classification metadata, not sufficient candidate identity.
 * Distinct source events under the same rule/PID must all commit; only a
 * repeat of one source event may use the local reuse slot. */
static void test_candidate_reuse_requires_generation_and_full_semantics(void) {
  const char *db = "local_evidence_cache_semantic_reuse.sqlite";
  struct timespec ts;
  EdrBehaviorRecord base;
  EdrEvidenceCacheStatus st;
  (void)remove(db);
  (void)remove("local_evidence_cache_semantic_reuse.sqlite-wal");
  (void)remove("local_evidence_cache_semantic_reuse.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  init_record(&base, EDR_EVENT_NET_CONNECT);
  base.priority = 3u;
  base.pid = 81100u;
  base.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  base.process_start_key = 0x81100u;
  base.process_creation_filetime_100ns = 133700000000081100ULL;
  snprintf(base.event_id, sizeof(base.event_id), "semantic-source-event");
  snprintf(base.endpoint_id, sizeof(base.endpoint_id), "ep-semantic-reuse");
  snprintf(base.process_name, sizeof(base.process_name), "powershell.exe");
  snprintf(base.image_path_canonical, sizeof(base.image_path_canonical),
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(base.process_path_hash, sizeof(base.process_path_hash),
           "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
  snprintf(base.cmdline, sizeof(base.cmdline), "powershell.exe -EncodedCommand AAAAAA");
  snprintf(base.file_path, sizeof(base.file_path), "C:\\Temp\\candidate-a.ps1");
  snprintf(base.net_dst, sizeof(base.net_dst), "10.10.0.5");
  base.net_dport = 445u;
  snprintf(base.reg_key_path, sizeof(base.reg_key_path),
           "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
  snprintf(base.reg_value_name, sizeof(base.reg_value_name), "candidate-a");
  snprintf(base.reg_value_data, sizeof(base.reg_value_data), "powershell -enc AAAAAA");
  snprintf(base.script_snippet, sizeof(base.script_snippet), "Invoke-WebRequest A");
  snprintf(base.detection_context, sizeof(base.detection_context),
           "{\"rule_id\":\"R-SAME-RULE\",\"severity\":\"P0\"}");

  edr_local_evidence_cache_record_behavior(&base);
  EdrBehaviorRecord different_cmd = base;
  snprintf(different_cmd.event_id, sizeof(different_cmd.event_id), "semantic-source-command");
  snprintf(different_cmd.cmdline, sizeof(different_cmd.cmdline),
           "powershell.exe -EncodedCommand BBBBBB");
  edr_local_evidence_cache_record_behavior(&different_cmd);
  EdrBehaviorRecord different_path = base;
  snprintf(different_path.event_id, sizeof(different_path.event_id), "semantic-source-path");
  snprintf(different_path.file_path, sizeof(different_path.file_path), "C:\\Temp\\candidate-b.ps1");
  edr_local_evidence_cache_record_behavior(&different_path);
  EdrBehaviorRecord different_net = base;
  snprintf(different_net.event_id, sizeof(different_net.event_id), "semantic-source-network");
  snprintf(different_net.net_dst, sizeof(different_net.net_dst), "10.10.0.6");
  different_net.net_dport = 8443u;
  edr_local_evidence_cache_record_behavior(&different_net);
  EdrBehaviorRecord different_registry = base;
  snprintf(different_registry.event_id, sizeof(different_registry.event_id), "semantic-source-registry");
  snprintf(different_registry.reg_value_data, sizeof(different_registry.reg_value_data),
           "powershell -enc BBBBBB");
  edr_local_evidence_cache_record_behavior(&different_registry);
  EdrBehaviorRecord different_source_omission = base;
  snprintf(different_source_omission.event_id, sizeof(different_source_omission.event_id),
           "semantic-source-omission");
  snprintf(different_source_omission.source_completeness,
           sizeof(different_source_omission.source_completeness), "TRUNCATED");
  snprintf(different_source_omission.source_truncated_fields,
           sizeof(different_source_omission.source_truncated_fields),
           "source.process_name,source.exe_hash");
  edr_local_evidence_cache_record_behavior(&different_source_omission);
  EdrBehaviorRecord pid_reused = base;
  snprintf(pid_reused.event_id, sizeof(pid_reused.event_id), "semantic-source-pid-reused");
  pid_reused.process_start_key = 0x81101u;
  pid_reused.process_creation_filetime_100ns = 133700000000081101ULL;
  edr_local_evidence_cache_record_behavior(&pid_reused);

  edr_local_evidence_cache_get_status(&st);
  assert(st.candidate_requests == 7u && st.candidate_reused == 0u);
  assert(st.candidate_admission_attempts == 7u && st.candidate_admitted == 7u);
  assert(sqlite_table_count(db, "p0_candidates") == 7u);

  edr_local_evidence_cache_record_behavior(&base);
  edr_local_evidence_cache_get_status(&st);
  assert(st.candidate_requests == 8u && st.candidate_reused == 1u);
  assert(st.candidate_admission_attempts == 7u && st.candidate_admitted == 7u);
  assert(sqlite_table_count(db, "p0_candidates") == 7u);
  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_semantic_reuse.sqlite-wal");
  (void)remove("local_evidence_cache_semantic_reuse.sqlite-shm");
}

/* An upgrade preserves one current PID row, but its tuple is durable proof:
 * a newer PID lifetime replaces every old field, an unknown record cannot
 * overwrite it, and both RTQ candidate rows retain their own >2^63 tuples. */
static void test_process_cache_generation_migration_and_restart_safe_rtq(void) {
  char db[512];
  const uint32_t pid = 96700u;
  const uint64_t a_start = UINT64_C(18446744073709551500);
  const uint64_t a_creation = UINT64_C(18446744073709551501);
  const uint64_t b_start = UINT64_C(18446744073709551502);
  const uint64_t b_creation = UINT64_C(18446744073709551503);
  const char *a_start_text = "18446744073709551500";
  const char *a_creation_text = "18446744073709551501";
  const char *b_start_text = "18446744073709551502";
  const char *b_creation_text = "18446744073709551503";
  struct timespec ts;
  EdrBehaviorRecord a, b, unknown;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  cleanup_test_sqlite_path(db);
  sqlite_exec_create_legacy_cache(db);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(sqlite_table_has_column(db, "process_cache", "parent_pid_state"));
  assert(sqlite_table_has_column(db, "process_cache", "process_start_key"));
  assert(sqlite_table_has_column(db, "process_cache", "cmdline_truncated_fields"));
  assert(sqlite_table_has_column(db, "process_cache", "process_creation_filetime_100ns"));
  assert(sqlite_table_has_column(db, "process_cache", "process_generation_source"));
  assert(sqlite_table_has_column(db, "process_cache", "parent_process_start_key"));
  assert(sqlite_table_has_column(db, "p0_candidates", "process_start_key"));
  assert(sqlite_table_has_column(db, "p0_candidates", "process_creation_filetime_100ns"));
  assert(sqlite_table_has_column(db, "p0_candidates", "process_generation_source"));
  assert(sqlite_table_has_column(db, "p0_candidates", "source_completeness"));
  assert(sqlite_table_has_column(db, "p0_candidates", "source_truncated_fields"));
  assert(sqlite_table_has_column(db, "p0_candidates", "normalized_command"));
  assert(sqlite_table_has_column(db, "p0_candidates", "script_path"));
  assert(sqlite_table_has_column(db, "p0_candidates", "exe_hash"));
  assert(sqlite_table_has_column(db, "p0_candidates", "username"));
  assert(sqlite_table_has_column(db, "p0_candidates", "user_sid"));
  assert(sqlite_table_has_column(db, "process_cache", "identity_source"));
  assert(sqlite_table_has_column(db, "process_cache", "identity_quality"));
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;

  init_record(&a, EDR_EVENT_NET_CONNECT);
  a.priority = 3u; a.pid = pid; a.event_time_ns = base - 2000000000LL;
  a.process_start_key = a_start;
  a.process_creation_filetime_100ns = a_creation;
  snprintf(a.process_generation_source, sizeof(a.process_generation_source),
           "etw_start_key_live_telemetry");
  snprintf(a.source_completeness, sizeof(a.source_completeness), "TRUNCATED");
  snprintf(a.source_truncated_fields, sizeof(a.source_truncated_fields),
           "source.process_name,source.exe_hash");
  snprintf(a.endpoint_id, sizeof(a.endpoint_id), "ep-persistent-generation");
  snprintf(a.event_id, sizeof(a.event_id), "persistent-A");
  snprintf(a.process_name, sizeof(a.process_name), "a.exe");
  snprintf(a.exe_path, sizeof(a.exe_path), "C:\\A-path.exe");
  snprintf(a.cmdline, sizeof(a.cmdline), "a.exe --old");
  snprintf(a.parent_name, sizeof(a.parent_name), "A-parent");
  snprintf(a.parent_path, sizeof(a.parent_path), "C:\\A-parent.exe");
  snprintf(a.file_path, sizeof(a.file_path), "C:\\A-candidate.bin");
  snprintf(a.net_dst, sizeof(a.net_dst), "10.96.0.1");
  a.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&a);

  b = a;
  b.event_time_ns = base;
  b.process_start_key = b_start;
  b.process_creation_filetime_100ns = b_creation;
  snprintf(b.event_id, sizeof(b.event_id), "persistent-B");
  snprintf(b.process_name, sizeof(b.process_name), "b.exe");
  snprintf(b.exe_path, sizeof(b.exe_path), "C:\\B-path.exe");
  snprintf(b.cmdline, sizeof(b.cmdline), "b.exe --new");
  snprintf(b.parent_name, sizeof(b.parent_name), "B-parent");
  snprintf(b.parent_path, sizeof(b.parent_path), "C:\\B-parent.exe");
  snprintf(b.file_path, sizeof(b.file_path), "C:\\B-candidate.bin");
  snprintf(b.net_dst, sizeof(b.net_dst), "10.96.0.2");
  edr_local_evidence_cache_record_behavior(&b);

  /* This is deliberately a high-priority candidate so it reaches the SQLite
   * upsert boundary. Its missing tuple must not replace durable B metadata. */
  unknown = b;
  unknown.event_time_ns = base + 1000000LL;
  unknown.process_start_key = 0u;
  unknown.process_creation_filetime_100ns = 0u;
  unknown.process_generation_source[0] = '\0';
  snprintf(unknown.event_id, sizeof(unknown.event_id), "persistent-unknown");
  snprintf(unknown.file_path, sizeof(unknown.file_path), "C:\\unknown-candidate.bin");
  edr_local_evidence_cache_record_behavior(&unknown);
  edr_local_evidence_cache_close();

  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(
               raw, "SELECT process_start_key,process_creation_filetime_100ns,"
                    "process_generation_source,path,cmdline,parent_name FROM process_cache "
                    "WHERE endpoint_id=? AND pid=?;", -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_bind_text(st, 1, "ep-persistent-generation", -1, SQLITE_TRANSIENT) == SQLITE_OK);
    assert(sqlite3_bind_int64(st, 2, (sqlite3_int64)pid) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(strcmp((const char *)sqlite3_column_text(st, 0), b_start_text) == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 1), b_creation_text) == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 2), "etw_start_key_live_telemetry") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 3), "C:\\B-path.exe") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 4), "b.exe --new") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 5), "B-parent") == 0);
    sqlite3_finalize(st);
    assert(sqlite3_close(raw) == SQLITE_OK);
  }
  {
    char tree[8192];
    assert(edr_local_evidence_cache_process_tree_json(
               pid, "ep-persistent-generation", tree, sizeof(tree)) == 0);
    assert(strstr(tree, "B-path.exe") != NULL);
    assert(strstr(tree, "A-path.exe") == NULL);
    assert(strstr(tree, b_start_text) != NULL && strstr(tree, b_creation_text) != NULL);
    /* A PID-only lookup is useful for current operator inspection, but a
     * historical replay must bind both generation facts.  The old A lifetime
     * must never resolve to the current B row after PID reuse. */
    assert(edr_local_evidence_cache_process_tree_generation_json(
               pid, "ep-persistent-generation", b_start, b_creation,
               tree, sizeof(tree)) == 0);
    assert(strstr(tree, "B-path.exe") != NULL);
    assert(strstr(tree, "A-path.exe") == NULL);
    assert(edr_local_evidence_cache_process_tree_generation_json(
               pid, "ep-persistent-generation", a_start, a_creation,
               tree, sizeof(tree)) == -2);
  }
  {
    char output[16384];
    cJSON *document;
    cJSON *rows;
    int saw_a = 0;
    int saw_b = 0;
    assert(edr_local_evidence_cache_query_json("{\"limit\":10,\"time_window_s\":600}", output,
                                               sizeof(output)) == 0);
    document = cJSON_Parse(output);
    assert(document != NULL);
    rows = cJSON_GetObjectItemCaseSensitive(document, "rows");
    assert(cJSON_IsArray(rows));
    cJSON *row = NULL;
    cJSON_ArrayForEach(row, rows) {
      cJSON *path = cJSON_GetObjectItemCaseSensitive(row, "file_path");
      cJSON *start = cJSON_GetObjectItemCaseSensitive(row, "process_start_key");
      cJSON *creation = cJSON_GetObjectItemCaseSensitive(
          row, "process_creation_filetime_100ns");
      cJSON *source_completeness = cJSON_GetObjectItemCaseSensitive(
          row, "source_completeness");
      cJSON *source_fields = cJSON_GetObjectItemCaseSensitive(
          row, "source_truncated_fields");
      if (!cJSON_IsString(path) || !path->valuestring) continue;
      if (strcmp(path->valuestring, "C:\\A-candidate.bin") == 0) {
        assert(cJSON_IsString(start) && cJSON_IsString(creation));
        assert(strcmp(start->valuestring, a_start_text) == 0);
        assert(strcmp(creation->valuestring, a_creation_text) == 0);
        assert(cJSON_IsString(source_completeness) &&
               strcmp(source_completeness->valuestring, "TRUNCATED") == 0);
        assert(cJSON_IsString(source_fields) &&
               strcmp(source_fields->valuestring,
                      "source.process_name,source.exe_hash") == 0);
        saw_a = 1;
      } else if (strcmp(path->valuestring, "C:\\B-candidate.bin") == 0) {
        assert(cJSON_IsString(start) && cJSON_IsString(creation));
        assert(strcmp(start->valuestring, b_start_text) == 0);
        assert(strcmp(creation->valuestring, b_creation_text) == 0);
        assert(cJSON_IsString(source_completeness) &&
               strcmp(source_completeness->valuestring, "TRUNCATED") == 0);
        assert(cJSON_IsString(source_fields) &&
               strcmp(source_fields->valuestring,
                      "source.process_name,source.exe_hash") == 0);
        saw_b = 1;
      }
    }
    assert(saw_a && saw_b);
    cJSON_Delete(document);

    assert(edr_local_evidence_cache_query_json(
               "{\"pid\":96700,\"process_start_key\":\"18446744073709551500\","
               "\"process_creation_filetime_100ns\":\"18446744073709551501\","
               "\"limit\":10,\"time_window_s\":600}", output,
               sizeof(output)) == 0);
    assert(strstr(output, "A-candidate.bin") != NULL);
    assert(strstr(output, "B-candidate.bin") == NULL);
  }
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
}

/* A non-network source record without a raw tuple may be bound by the
 * event-time process tree snapshot.  Persist that resolved tuple rather than
 * serializing zeroes from the original record, so a reopened RTQ query and
 * both manifest forms prove exactly which process lifetime supplied it. */
static void test_snapshot_generation_persists_candidate_manifests_and_rtq(void) {
  const char *db = "local_evidence_cache_snapshot_generation.sqlite";
  const uint32_t pid = 97301u;
  const uint64_t start_key = UINT64_C(0x97301);
  const uint64_t creation = UINT64_C(133700000000062721);
  const char *start_key_text = "619265";
  const char *creation_text = "133700000000062721";
  struct timespec ts;
  EdrBehaviorRecord candidate;
  EdrBehaviorRecord post;
  char candidate_id[200];
  char bundle[16384];
  (void)remove(db);
  (void)remove("local_evidence_cache_snapshot_generation.sqlite-wal");
  (void)remove("local_evidence_cache_snapshot_generation.sqlite-shm");
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(
             pid, 1u, "snapshot.exe", "snapshot --p0", "C:\\snapshot.exe", "parent.exe",
             (uint64_t)(base - 2000000000LL), start_key, creation) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  init_record(&candidate, EDR_EVENT_FILE_WRITE);
  candidate.priority = 3u;
  candidate.pid = pid;
  candidate.event_time_ns = base;
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-snapshot-generation");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "snapshot-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "snapshot.exe");
  snprintf(candidate.exe_path, sizeof(candidate.exe_path), "C:\\snapshot.exe");
  snprintf(candidate.file_path, sizeof(candidate.file_path), "C:\\snapshot-candidate.bin");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.97.30.1");
  snprintf(candidate.detection_context, sizeof(candidate.detection_context),
           "{\"severity\":\"P0\"}");
  snprintf(candidate.source_completeness, sizeof(candidate.source_completeness), "TRUNCATED");
  snprintf(candidate.source_truncated_fields, sizeof(candidate.source_truncated_fields),
           "source.process_name,source.exe_hash,source.parent_path");
  candidate.net_dport = 445u;
  /* Deliberately no raw tuple/source: only the historical snapshot is
   * authoritative for this event-time association. */
  edr_local_evidence_cache_record_behavior(&candidate);

  post = candidate;
  post.priority = 1u;
  post.type = EDR_EVENT_FILE_WRITE;
  post.event_time_ns = base + 1000000LL;
  snprintf(post.event_id, sizeof(post.event_id), "snapshot-post");
  snprintf(post.file_path, sizeof(post.file_path), "C:\\snapshot-post.bin");
  post.net_dport = 0u;
  edr_local_evidence_cache_record_behavior(&post);
  edr_local_evidence_cache_close();

  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(
               raw, "SELECT process_start_key,process_creation_filetime_100ns,"
                    "process_generation_source,source_completeness,source_truncated_fields "
                    "FROM p0_candidates WHERE event_time_ns=?;",
               -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_bind_int64(st, 1, (sqlite3_int64)base) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(strcmp((const char *)sqlite3_column_text(st, 0), start_key_text) == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 1), creation_text) == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 2), "process_tree_snapshot") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 3), "TRUNCATED") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 4),
                  "source.process_name,source.exe_hash,source.parent_path") == 0);
    sqlite3_finalize(st);
    assert(sqlite3_close(raw) == SQLITE_OK);
  }
  sqlite_candidate_id_for_source_event(db, "snapshot-candidate", candidate_id,
                                       sizeof(candidate_id));
  sqlite_bundle_manifest_for_source_event(db, "snapshot-candidate", bundle, sizeof(bundle));
  assert_manifest_generation(bundle, start_key_text, creation_text, "process_tree_snapshot");
  assert_manifest_source_truncation(bundle, "TRUNCATED",
                                    "source.process_name,source.exe_hash,source.parent_path");
  assert(sqlite_post_artifact_count(db, candidate_id, "snapshot-post") == 1u);
  {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(
               raw, "SELECT manifest_json FROM "
                    EDR_LOCAL_EVIDENCE_MATERIALIZED_ARTIFACTS_VIEW " "
                    "WHERE artifact_type='post_context';",
               -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert_manifest_generation((const char *)sqlite3_column_text(st, 0), start_key_text,
                               creation_text, "process_tree_snapshot");
    assert_manifest_source_truncation((const char *)sqlite3_column_text(st, 0), "TRUNCATED",
                                      "source.process_name,source.exe_hash,source.parent_path");
    sqlite3_finalize(st);
    assert(sqlite3_close(raw) == SQLITE_OK);
  }
  {
    char output[8192];
    cJSON *document;
    cJSON *rows;
    int saw_candidate = 0;
    assert(edr_local_evidence_cache_query_json("{\"limit\":10,\"time_window_s\":600}",
                                               output, sizeof(output)) == 0);
    document = cJSON_Parse(output);
    assert(document != NULL);
    rows = cJSON_GetObjectItemCaseSensitive(document, "rows");
    assert(cJSON_IsArray(rows));
    cJSON *row = NULL;
    cJSON_ArrayForEach(row, rows) {
      cJSON *path = cJSON_GetObjectItemCaseSensitive(row, "file_path");
      cJSON *start = cJSON_GetObjectItemCaseSensitive(row, "process_start_key");
      cJSON *filetime = cJSON_GetObjectItemCaseSensitive(
          row, "process_creation_filetime_100ns");
      cJSON *source = cJSON_GetObjectItemCaseSensitive(row, "process_generation_source");
      cJSON *source_completeness = cJSON_GetObjectItemCaseSensitive(
          row, "source_completeness");
      cJSON *source_fields = cJSON_GetObjectItemCaseSensitive(
          row, "source_truncated_fields");
      if (!cJSON_IsString(path) || !path->valuestring ||
          strcmp(path->valuestring, "C:\\snapshot-candidate.bin") != 0) {
        continue;
      }
      assert(cJSON_IsString(start) && start->valuestring &&
             strcmp(start->valuestring, start_key_text) == 0);
      assert(cJSON_IsString(filetime) && filetime->valuestring &&
             strcmp(filetime->valuestring, creation_text) == 0);
      assert(cJSON_IsString(source) && source->valuestring &&
             strcmp(source->valuestring, "process_tree_snapshot") == 0);
      assert(cJSON_IsString(source_completeness) && source_completeness->valuestring &&
             strcmp(source_completeness->valuestring, "TRUNCATED") == 0);
      assert(cJSON_IsString(source_fields) && source_fields->valuestring &&
             strcmp(source_fields->valuestring,
                    "source.process_name,source.exe_hash,source.parent_path") == 0);
      saw_candidate = 1;
    }
    assert(saw_candidate);
    cJSON_Delete(document);
  }
  /* A lost ProcessStop leaves the historical snapshot open. A later occupant
   * of the same PID must not borrow that tuple merely because its timestamp is
   * after the old start. */
  {
    char process_tree[8192];
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    EdrBehaviorRecord reused = post;
    reused.event_time_ns = base + 2000000LL;
    snprintf(reused.event_id, sizeof(reused.event_id), "snapshot-pid-reused");
    snprintf(reused.process_name, sizeof(reused.process_name),
             "CheckNetIsolation.exe");
    snprintf(reused.exe_path, sizeof(reused.exe_path),
             "C:\\Windows\\System32\\CheckNetIsolation.exe");
    edr_local_evidence_cache_record_behavior(&reused);
    assert(edr_local_evidence_cache_process_tree_json(
               pid, candidate.endpoint_id, process_tree,
               sizeof(process_tree)) == 0);
    assert(strstr(process_tree, "snapshot.exe") != NULL);
    assert(strstr(process_tree, "CheckNetIsolation.exe") == NULL);
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(
               raw,
               "SELECT name,path,process_start_key FROM process_cache "
               "WHERE endpoint_id=? AND pid=?;",
               -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_bind_text(st, 1, candidate.endpoint_id, -1,
                            SQLITE_TRANSIENT) == SQLITE_OK);
    assert(sqlite3_bind_int64(st, 2, (sqlite3_int64)pid) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(strcmp((const char *)sqlite3_column_text(st, 0), "snapshot.exe") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 1),
                  "C:\\snapshot.exe") == 0);
    assert(strcmp((const char *)sqlite3_column_text(st, 2),
                  start_key_text) == 0);
    sqlite3_finalize(st);
    assert(sqlite3_close(raw) == SQLITE_OK);
  }
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  (void)remove(db);
  (void)remove("local_evidence_cache_snapshot_generation.sqlite-wal");
  (void)remove("local_evidence_cache_snapshot_generation.sqlite-shm");
}

/* PID reuse and tenant changes must never attach B evidence to A's live window.
 * The same test also proves two distinct B candidates retain separate
 * post-context windows, a semantic fallback artifact id does not collide at
 * same timestamp/type, and a late-old ring arrival cannot hide a recent
 * pre-context record. */
static void init_ordinary_aggregate_record(EdrBehaviorRecord *r, EdrEventType type,
                                          int64_t time_ns) {
  init_record(r, type);
  r->pid = 96601u;
  set_record_generation(r, 96601u);
  r->event_time_ns = time_ns;
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-ordinary-semantic");
  snprintf(r->tenant_id, sizeof(r->tenant_id), "tenant-ordinary");
  snprintf(r->process_name, sizeof(r->process_name), "ordinary.exe");
}

/* Exercise public admission and its observable retained/coalesced result. */
static void record_ordinary_expected(const EdrBehaviorRecord *r, int coalesced) {
  EdrEvidenceCacheStatus before, after;
  assert(edr_local_evidence_cache_is_candidate(r) == 0);
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(r);
  edr_local_evidence_cache_get_status(&after);
  assert(after.ordinary_coalesced == before.ordinary_coalesced + (coalesced ? 1u : 0u));
  assert(after.hot_ring_ingested == before.hot_ring_ingested + (coalesced ? 0u : 1u));
  assert(after.candidate_admitted == before.candidate_admitted);
  assert(after.artifacts_written == before.artifacts_written);
}

static int64_t ordinary_test_minute(void) {
  return ((int64_t)time(NULL) / 60LL) * 60000000000LL + 5000000000LL;
}

static void test_ordinary_aggregation_preserves_pre_context_actions(void) {
  char db[640], bundle[32768];
  EdrBehaviorRecord r, candidate;
  const int64_t base = ordinary_test_minute();
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  edr_pt_cache_init();
  init_ordinary_aggregate_record(&r, EDR_EVENT_FILE_READ, base);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\UserData\\ordinary\\a.bin");
  snprintf(r.event_id, sizeof(r.event_id), "ordinary-read-first");
  record_ordinary_expected(&r, 0);
  r.event_time_ns++;
  snprintf(r.event_id, sizeof(r.event_id), "ordinary-read-other-source");
  record_ordinary_expected(&r, 1);
  r.type = EDR_EVENT_FILE_WRITE;
  record_ordinary_expected(&r, 0);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\UserData\\ordinary\\b.bin");
  record_ordinary_expected(&r, 0);
  r.type = EDR_EVENT_FILE_DELETE;
  record_ordinary_expected(&r, 0);
  r.type = EDR_EVENT_FILE_RENAME;
  snprintf(r.file_old_path, sizeof(r.file_old_path), "C:\\UserData\\ordinary\\old-one.bin");
  record_ordinary_expected(&r, 0);
  snprintf(r.file_old_path, sizeof(r.file_old_path), "C:\\UserData\\ordinary\\old-two.bin");
  record_ordinary_expected(&r, 0);
  record_ordinary_expected(&r, 1);

  candidate = r;
  candidate.type = EDR_EVENT_NET_CONNECT;
  candidate.event_time_ns = base + 1000000000LL;
  candidate.net_dport = 445u;
  snprintf(candidate.event_id, sizeof(candidate.event_id), "ordinary-context-consumer");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "192.0.2.10");
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_bundle_manifest_for_source_event(db, candidate.event_id, bundle, sizeof(bundle));
  cJSON *root = cJSON_Parse(bundle);
  assert(root != NULL);
  cJSON *context = cJSON_GetObjectItemCaseSensitive(root, "context");
  assert(cJSON_IsArray(context) && cJSON_GetArraySize(context) == 6);
  unsigned reads = 0u, writes = 0u, deletes = 0u, renames = 0u;
  for (int i = 0; i < cJSON_GetArraySize(context); ++i) {
    cJSON *item = cJSON_GetArrayItem(context, i);
    cJSON *type = cJSON_GetObjectItemCaseSensitive(item, "type");
    cJSON *path = cJSON_GetObjectItemCaseSensitive(item, "file_path");
    assert(cJSON_IsNumber(type) && cJSON_IsString(path));
    assert(strcmp(path->valuestring, "C:\\UserData\\ordinary\\a.bin") == 0 ||
           strcmp(path->valuestring, "C:\\UserData\\ordinary\\b.bin") == 0);
    reads += type->valueint == EDR_EVENT_FILE_READ;
    writes += type->valueint == EDR_EVENT_FILE_WRITE;
    deletes += type->valueint == EDR_EVENT_FILE_DELETE;
    renames += type->valueint == EDR_EVENT_FILE_RENAME;
  }
  assert(reads == 1u && writes == 2u && deletes == 1u && renames == 2u);
  /* The existing projection has no old-path field; this test claims that the
   * two rename observations survive, not that the projection gained fields. */
  cJSON_Delete(root);
  edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
}

static void test_ordinary_aggregation_scope_objects_and_incomplete_keys(void) {
  EdrBehaviorRecord initial, r;
  const int64_t base = ordinary_test_minute();
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  edr_pt_cache_init();
  init_ordinary_aggregate_record(&initial, EDR_EVENT_NET_CONNECT, base);
  snprintf(initial.net_src, sizeof(initial.net_src), "192.0.2.1");
  snprintf(initial.net_dst, sizeof(initial.net_dst), "192.0.2.2");
  snprintf(initial.net_proto, sizeof(initial.net_proto), "tcp");
  initial.net_sport = 50000u; initial.net_dport = 80u;
  record_ordinary_expected(&initial, 0);
  r = initial; snprintf(r.event_id, sizeof(r.event_id), "distinct-observation");
  record_ordinary_expected(&r, 1);
  r = initial; set_record_generation(&r, 96602u);
  record_ordinary_expected(&r, 0);
  r = initial; snprintf(r.tenant_id, sizeof(r.tenant_id), "tenant-other");
  record_ordinary_expected(&r, 0);
  r = initial; snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-other");
  record_ordinary_expected(&r, 0);
  r = initial; r.type = EDR_EVENT_NET_LISTEN;
  record_ordinary_expected(&r, 0);
  r = initial; snprintf(r.net_proto, sizeof(r.net_proto), "udp");
  record_ordinary_expected(&r, 0);
  r = initial; r.net_sport++;
  record_ordinary_expected(&r, 0);
  r = initial; r.event_time_ns += 60000000000LL;
  record_ordinary_expected(&r, 0);
  r = initial; r.process_start_key = 0u; r.process_creation_filetime_100ns = 0u;
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 0);
  r = initial; r.process_creation_filetime_100ns = 0u;
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 0);
  r = initial; snprintf(r.source_truncated_fields, sizeof(r.source_truncated_fields), "source.net_dst");
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 0);
  r = initial; snprintf(r.source_completeness, sizeof(r.source_completeness), "NOT_EVALUABLE");
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 0);
  r = initial; r.net_proto[0] = '\0';
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 0);

  init_ordinary_aggregate_record(&r, EDR_EVENT_REG_SET_VALUE, base);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path), "HKCU\\Software\\OrdinaryFixture");
  snprintf(r.reg_value_name, sizeof(r.reg_value_name), "ValueA");
  snprintf(r.reg_value_data, sizeof(r.reg_value_data), "first");
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 1);
  snprintf(r.reg_value_name, sizeof(r.reg_value_name), "ValueB");
  record_ordinary_expected(&r, 0);
  snprintf(r.reg_value_data, sizeof(r.reg_value_data), "second");
  record_ordinary_expected(&r, 0);
  r.type = EDR_EVENT_REG_DELETE_KEY;
  record_ordinary_expected(&r, 0);

  init_ordinary_aggregate_record(&r, EDR_EVENT_FILE_WRITE, base);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\UserData\\");
  size_t prefix = strlen(r.file_path);
  memset(r.file_path + prefix, 'a', 200u);
  snprintf(r.file_path + prefix + 200u, sizeof(r.file_path) - prefix - 200u, "\\one.bin");
  record_ordinary_expected(&r, 0);
  snprintf(r.file_path + prefix + 200u, sizeof(r.file_path) - prefix - 200u, "\\two.bin");
  record_ordinary_expected(&r, 0); record_ordinary_expected(&r, 1);
  edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
}

static void test_ordinary_aggregation_closed_slot_holes_and_capacity(void) {
  EdrBehaviorRecord r;
  EdrEvidenceCacheStatus st;
  const int64_t base = ordinary_test_minute();
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  edr_pt_cache_init();
  init_ordinary_aggregate_record(&r, EDR_EVENT_NET_CONNECT, base - 60000000000LL);
  snprintf(r.net_proto, sizeof(r.net_proto), "tcp");
  snprintf(r.net_dst, sizeof(r.net_dst), "192.0.2.1"); r.net_dport = 80u;
  record_ordinary_expected(&r, 0);
  r.event_time_ns = base;
  record_ordinary_expected(&r, 0);
  edr_local_evidence_cache_flush_summaries(base, NULL);
  record_ordinary_expected(&r, 1);
  edr_local_evidence_cache_get_status(&st);
  assert(st.aggregate_slots_used == 1u);
  for (unsigned i = 1u; i < 513u; ++i) {
    snprintf(r.net_dst, sizeof(r.net_dst), "198.51.%u.%u", i / 250u, i % 250u + 1u);
    record_ordinary_expected(&r, 0);
  }
  edr_local_evidence_cache_get_status(&st);
  assert(st.aggregate_slots_used == 512u && st.aggregate_slots_capacity == 512u);
  assert(st.hot_ring_events == 256u && st.hot_ring_capacity == 256u);
  assert(st.aggregate_slot_evictions == 1u);
  assert(st.summaries_emitted == 0u && st.candidate_admitted == 0u);
  edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
}

static void init_window_replacement_candidate(EdrBehaviorRecord *r, unsigned index,
                                               int64_t event_time_ns) {
  init_record(r, EDR_EVENT_NET_CONNECT);
  r->pid = 97000u + index;
  set_record_generation(r, 97000u + index);
  r->event_time_ns = event_time_ns;
  r->net_dport = 445u;
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-window-replacement");
  snprintf(r->tenant_id, sizeof(r->tenant_id), "tenant-window");
  snprintf(r->process_name, sizeof(r->process_name), "window-owner.exe");
  snprintf(r->net_dst, sizeof(r->net_dst), "192.0.2.40");
  snprintf(r->event_id, sizeof(r->event_id), "window-candidate-%u", index);
}

static void probe_window_replacement(const char *db, unsigned index,
                                     int64_t event_time_ns, const char *source_id,
                                     uint64_t expected) {
  EdrBehaviorRecord r;
  char candidate_id[200];
  init_window_replacement_candidate(&r, index, event_time_ns);
  sqlite_candidate_id_for_source_event(db, r.event_id, candidate_id, sizeof(candidate_id));
  r.type = EDR_EVENT_FILE_WRITE;
  r.net_dport = 0u; r.net_dst[0] = '\0';
  snprintf(r.event_id, sizeof(r.event_id), "%s", source_id);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\UserData\\window-context.bin");
  assert(edr_local_evidence_cache_is_candidate(&r) == 0);
  edr_local_evidence_cache_record_behavior(&r);
  assert(sqlite_post_artifact_count(db, candidate_id, source_id) == expected);
}

static void assert_window_replacement_status(uint64_t ended, uint64_t protected) {
  EdrEvidenceCacheStatus st;
  char fragment[32768], document[32770];
  edr_local_evidence_cache_get_status(&st);
  assert(st.context_window_evictions == ended + protected);
  assert(st.context_window_nominal_ended_replacements == ended);
  assert(st.context_window_protected_replacements == protected);
  edr_local_evidence_cache_status_json(fragment, sizeof(fragment));
  assert(snprintf(document, sizeof(document), "{%s}", fragment) > 0);
  cJSON *root = cJSON_Parse(document);
  assert(root != NULL);
  cJSON *cache = cJSON_GetObjectItemCaseSensitive(root, "evidence_cache");
  cJSON *evictions = cJSON_GetObjectItemCaseSensitive(cache, "evictions");
  cJSON *total_json = cJSON_GetObjectItemCaseSensitive(evictions, "context_windows");
  cJSON *ended_json = cJSON_GetObjectItemCaseSensitive(evictions, "context_window_nominal_ended_replacements");
  cJSON *protected_json = cJSON_GetObjectItemCaseSensitive(evictions, "context_window_protected_replacements");
  assert(cJSON_IsNumber(total_json) && total_json->valuedouble == (double)(ended + protected));
  assert(cJSON_IsNumber(ended_json) && ended_json->valuedouble == (double)ended);
  assert(cJSON_IsNumber(protected_json) && protected_json->valuedouble == (double)protected);
  cJSON_Delete(root);
}

static void test_context_window_prefers_nominal_end_and_retains_late_events(void) {
  char db[640];
  EdrBehaviorRecord r;
  EdrEvidenceCacheStatus st;
  const int64_t base = ordinary_test_minute() - 180000000000LL;
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  edr_pt_cache_init();
  s_test_monotonic_ns = 1000000000ULL;
  /* Slot 0 is still active at the new candidate's event time. Slot 1 has an
   * earlier nominal end despite arriving after slot 0. Distinct owners keep
   * this a window-allocation test, not a quadratic context-fanout workload. */
  for (unsigned i = 0u; i < 256u; ++i) {
    init_window_replacement_candidate(&r, i, base + (i == 1u ? 0LL : 60000000000LL));
    edr_local_evidence_cache_record_behavior(&r);
  }
  edr_local_evidence_cache_get_status(&st);
  assert(st.candidate_admitted == 256u && st.context_windows_capacity == 256u);
  assert_window_replacement_status(0u, 0u);
  s_test_monotonic_ns += 61000000000ULL;
  init_window_replacement_candidate(&r, 256u, base + 61000000000LL);
  edr_local_evidence_cache_record_behavior(&r);
  assert_window_replacement_status(1u, 0u);
  probe_window_replacement(db, 0u, base + 62000000000LL, "active-slot-zero", 1u);
  probe_window_replacement(db, 1u, base + 30000000000LL, "replaced-ended-slot", 0u);
  /* No proactive expiry sweep: far-later arrival can still use a retained
   * event-time window. A new classification does not claim late completeness. */
  s_test_monotonic_ns += 600000000000ULL;
  probe_window_replacement(db, 2u, base + 70000000000LL, "late-retained-slot", 1u);
  init_window_replacement_candidate(&r, 1u, base);
  edr_local_evidence_cache_record_behavior(&r);
  assert_window_replacement_status(1u, 0u);
  probe_window_replacement(db, 1u, base + 30000000001LL, "replay-must-not-rearm", 0u);
  edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
  s_test_monotonic_ns = 1000000000ULL;
}

static void test_context_window_protection_requires_both_clocks(void) {
  const int64_t base = ordinary_test_minute() - 180000000000LL;
  /* This fixture corrupts only the window clock. Keep the independently
   * tested durable-retention clock valid so admission reaches replacement. */
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  for (unsigned scenario = 0u; scenario < 3u; ++scenario) {
    char db[640];
    EdrBehaviorRecord r;
    assert(make_test_sqlite_path(db, sizeof(db)) == 0);
    assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
    edr_pt_cache_init();
    s_test_monotonic_ns = 1000000000ULL;
    for (unsigned i = 0u; i < 256u; ++i) {
      init_window_replacement_candidate(&r, i, base);
      edr_local_evidence_cache_record_behavior(&r);
    }
    /* Event-time jump alone, monotonic age alone, and a non-advancing clock
     * must all remain classified as protected capacity replacements. */
    s_test_monotonic_ns = scenario == 1u ? 62000000000ULL : scenario == 2u ? 0u : 1000000001ULL;
    init_window_replacement_candidate(&r, 256u,
                                      base + (scenario == 1u ? 30000000000LL : 120000000000LL));
    edr_local_evidence_cache_record_behavior(&r);
    assert_window_replacement_status(0u, 1u);
    probe_window_replacement(db, 0u, base + 1000000000LL, "protected-victim", 0u);
    probe_window_replacement(db, 1u, base + 1000000000LL, "protected-survivor", 1u);
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
    cleanup_test_sqlite_path(db);
  }
  s_test_monotonic_ns = 1000000000ULL;
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static void test_context_generation_multicandidate_and_artifact_identity(void) {
  const char *db = "local_evidence_cache_generation_context.sqlite";
  const uint32_t pid = 96101u;
  const uint64_t generation_a = 0x96101u;
  const uint64_t generation_b = 0x96102u;
  struct timespec ts;
  EdrBehaviorRecord a, b, b2, event;
  char candidate_a[200], candidate_b[200], candidate_b2[200], bundle[4096];
  (void)remove(db);
  (void)remove("local_evidence_cache_generation_context.sqlite-wal");
  (void)remove("local_evidence_cache_generation_context.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(pid, 4u, "a.exe", "a", "C:\\A.exe", "parent-a",
                        (uint64_t)(base - 2000000000LL), generation_a) == 0);

  init_record(&a, EDR_EVENT_NET_CONNECT);
  a.priority = 3u; a.pid = pid; a.event_time_ns = base;
  set_record_generation(&a, generation_a);
  snprintf(a.endpoint_id, sizeof(a.endpoint_id), "ep-generation-context");
  snprintf(a.tenant_id, sizeof(a.tenant_id), "tenant-A");
  snprintf(a.event_id, sizeof(a.event_id), "candidate-A");
  snprintf(a.process_name, sizeof(a.process_name), "a.exe");
  snprintf(a.net_dst, sizeof(a.net_dst), "10.0.0.1");
  a.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&a);
  assert(edr_pt_cache_mark_exit_generation(pid, generation_a,
                                            (uint64_t)(base + 1000000000LL)) == 0);
  assert(put_generation(pid, 4u, "b.exe", "b", "C:\\B.exe", "parent-b",
                        (uint64_t)(base + 2000000000LL), generation_b) == 0);

  b = a;
  b.event_time_ns = base + 3000000000LL;
  set_record_generation(&b, generation_b);
  snprintf(b.event_id, sizeof(b.event_id), "candidate-B");
  snprintf(b.process_name, sizeof(b.process_name), "b.exe");
  snprintf(b.net_dst, sizeof(b.net_dst), "10.0.0.2");
  edr_local_evidence_cache_record_behavior(&b);
  b2 = b;
  b2.event_time_ns = base + 4000000000LL;
  snprintf(b2.event_id, sizeof(b2.event_id), "candidate-B2");
  snprintf(b2.net_dst, sizeof(b2.net_dst), "10.0.0.3");
  edr_local_evidence_cache_record_behavior(&b2);

  sqlite_candidate_id_for_source_event(db, "candidate-A", candidate_a, sizeof(candidate_a));
  sqlite_candidate_id_for_source_event(db, "candidate-B", candidate_b, sizeof(candidate_b));
  sqlite_candidate_id_for_source_event(db, "candidate-B2", candidate_b2, sizeof(candidate_b2));

  event = b;
  event.priority = 1u; event.event_time_ns = base + 5000000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "B-file");
  event.type = EDR_EVENT_FILE_WRITE;
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\B-file.dll");
  event.net_dport = 0u;
  edr_local_evidence_cache_record_behavior(&event);
  event.event_time_ns++;
  snprintf(event.event_id, sizeof(event.event_id), "B-net");
  event.type = EDR_EVENT_NET_CONNECT;
  event.file_path[0] = '\0';
  snprintf(event.net_dst, sizeof(event.net_dst), "198.51.100.10");
  event.net_dport = 80u;
  edr_local_evidence_cache_record_behavior(&event);
  event.event_time_ns++;
  snprintf(event.event_id, sizeof(event.event_id), "B-registry");
  event.type = EDR_EVENT_REG_SET_VALUE;
  snprintf(event.reg_key_path, sizeof(event.reg_key_path), "HKCU\\Software\\B");
  snprintf(event.reg_value_name, sizeof(event.reg_value_name), "ValueB");
  snprintf(event.reg_op, sizeof(event.reg_op), "set");
  event.net_dst[0] = '\0'; event.net_dport = 0u;
  edr_local_evidence_cache_record_behavior(&event);
  assert(sqlite_post_artifact_count(db, candidate_a, "B-file") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_a, "B-net") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_a, "B-registry") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_b, "B-file") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b2, "B-file") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b, "B-net") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b2, "B-registry") == 1u);

  /* Matching endpoint, PID, and generation are still insufficient across a
   * tenant boundary, for both post-context refs and a later pre-context bundle. */
  event = b;
  event.priority = 1u;
  event.event_time_ns = base + 5500000000LL;
  event.type = EDR_EVENT_PROCESS_CREATE;
  snprintf(event.tenant_id, sizeof(event.tenant_id), "tenant-B");
  snprintf(event.event_id, sizeof(event.event_id), "tenant-B-context");
  snprintf(event.process_name, sizeof(event.process_name), "tenant-helper.exe");
  snprintf(event.cmdline, sizeof(event.cmdline), "tenant-helper.exe --benign");
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\tenant-B.bin");
  event.net_dst[0] = '\0';
  event.net_dport = 0u;
  assert(edr_local_evidence_cache_is_candidate(&event) == 0);
  edr_local_evidence_cache_record_behavior(&event);
  assert(sqlite_post_artifact_count(db, candidate_b, "tenant-B-context") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_b2, "tenant-B-context") == 0u);

  /* No source id exercises the existing length-delimited semantic digest.
   * Same timestamp/type/PID but distinct paths must retain two rows. */
  event = b;
  event.priority = 1u; event.type = EDR_EVENT_FILE_WRITE;
  event.event_time_ns = base + 6000000000LL;
  event.event_id[0] = '\0'; event.net_dst[0] = '\0'; event.net_dport = 0u;
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\semantic-one.dll");
  edr_local_evidence_cache_record_behavior(&event);
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\semantic-two.dll");
  edr_local_evidence_cache_record_behavior(&event);
  assert(sqlite_post_artifact_total(db, candidate_b) == 6u);
  assert(sqlite_post_artifact_total(db, candidate_b2) == 5u);

  /* Arrival order X then late-old Y must not cause Y to stop a full bounded
   * pre-context scan before it reaches recent X. */
  event = b;
  event.priority = 1u; event.type = EDR_EVENT_FILE_WRITE;
  event.event_time_ns = base + 7000000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "recent-X");
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\recent-X.bin");
  edr_local_evidence_cache_record_behavior(&event);
  event.event_time_ns = base - 120000000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "late-old-Y");
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\late-old-Y.bin");
  edr_local_evidence_cache_record_behavior(&event);
  /* A delayed event from before B/B2's creation is not post-context merely
   * because it shares their generation and arrives late. */
  assert(sqlite_post_artifact_count(db, candidate_b, "late-old-Y") == 0u);
  assert(sqlite_post_artifact_count(db, candidate_b2, "late-old-Y") == 0u);
  /* Arrival before B3 with a future event timestamp must not make it pre
   * context for B3; it remains a valid post event for already-live B/B2. */
  event = b;
  event.priority = 1u; event.type = EDR_EVENT_FILE_WRITE;
  event.event_time_ns = base + 9000000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "future-Z");
  snprintf(event.file_path, sizeof(event.file_path), "C:\\Temp\\future-Z.bin");
  event.net_dst[0] = '\0'; event.net_dport = 0u;
  edr_local_evidence_cache_record_behavior(&event);
  assert(sqlite_post_artifact_count(db, candidate_b, "future-Z") == 1u);
  assert(sqlite_post_artifact_count(db, candidate_b2, "future-Z") == 1u);
  event = b;
  event.priority = 3u; event.event_time_ns = base + 8000000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "candidate-B3");
  snprintf(event.net_dst, sizeof(event.net_dst), "10.0.0.4");
  event.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&event);
  sqlite_bundle_manifest_for_source_event(db, "candidate-B3", bundle, sizeof(bundle));
  assert(strstr(bundle, "recent-X.bin") != NULL);
  assert(strstr(bundle, "tenant-B.bin") == NULL);
  assert(strstr(bundle, "late-old-Y.bin") == NULL);
  assert(strstr(bundle, "future-Z.bin") == NULL);
  sqlite_assert_all_artifact_manifests_parse(db);
  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_generation_context.sqlite-wal");
  (void)remove("local_evidence_cache_generation_context.sqlite-shm");
}

/* cJSON owns quoting/structure.  The fixed module bound covers the maximum
 * escaped record fields; only truly invalid UTF-8 is rejected pre-commit. */
static void test_context_manifest_utf8_backslash_and_invalid_rejection(void) {
  const char *db = "local_evidence_cache_manifest_contract.sqlite";
  struct timespec ts;
  EdrBehaviorRecord candidate, event;
  EdrEvidenceCacheStatus before, after;
  char candidate_id[200];
  (void)remove(db);
  (void)remove("local_evidence_cache_manifest_contract.sqlite-wal");
  (void)remove("local_evidence_cache_manifest_contract.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3u; candidate.pid = 96150u; candidate.event_time_ns = base;
  set_record_generation(&candidate, 0x96150u);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-manifest-contract");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "manifest-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "json.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.0.0.50");
  candidate.net_dport = 445u;
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_candidate_id_for_source_event(db, "manifest-candidate", candidate_id,
                                       sizeof(candidate_id));

  event = candidate;
  event.priority = 1u; event.type = EDR_EVENT_FILE_WRITE;
  event.event_time_ns = base + 1000000LL;
  snprintf(event.event_id, sizeof(event.event_id), "manifest-valid-utf8");
  event.net_dst[0] = '\0'; event.net_dport = 0u;
  size_t off = 0u;
  while (off + 4u < 1800u) {
    event.file_path[off++] = '\\';
    event.file_path[off++] = 'x';
  }
  snprintf(event.file_path + off, sizeof(event.file_path) - off,
           "-utf8-\xE6\xB5\x8B\xE8\xAF\x95");
  snprintf(event.dns_query, sizeof(event.dns_query), "example-\xE6\xB5\x8B\xE8\xAF\x95.invalid");
  snprintf(event.reg_key_path, sizeof(event.reg_key_path), "HKCU\\Software\\\\\\valid-utf8");
  edr_local_evidence_cache_record_behavior(&event);
  assert(sqlite_post_artifact_count(db, candidate_id, "manifest-valid-utf8") == 1u);
  sqlite_assert_all_artifact_manifests_parse(db);

  edr_local_evidence_cache_get_status(&before);
  event.event_time_ns++;
  snprintf(event.event_id, sizeof(event.event_id), "manifest-max-valid");
  memset(event.file_path, '\\', sizeof(event.file_path) - 1u);
  event.file_path[sizeof(event.file_path) - 1u] = '\0';
  memset(event.dns_query, '\\', sizeof(event.dns_query) - 1u);
  event.dns_query[sizeof(event.dns_query) - 1u] = '\0';
  memset(event.reg_key_path, '\\', sizeof(event.reg_key_path) - 1u);
  event.reg_key_path[sizeof(event.reg_key_path) - 1u] = '\0';
  memset(event.reg_value_name, '\\', sizeof(event.reg_value_name) - 1u);
  event.reg_value_name[sizeof(event.reg_value_name) - 1u] = '\0';
  edr_local_evidence_cache_record_behavior(&event);
  edr_local_evidence_cache_get_status(&after);
  assert(after.manifest_rejections == before.manifest_rejections);
  assert(sqlite_post_artifact_count(db, candidate_id, "manifest-max-valid") == 1u);
  sqlite_assert_all_artifact_manifests_parse(db);

  event.event_time_ns++;
  snprintf(event.event_id, sizeof(event.event_id), "manifest-invalid-utf8");
  snprintf(event.file_path, sizeof(event.file_path), "bad-\xC3\x28");
  event.dns_query[0] = '\0';
  event.reg_key_path[0] = '\0';
  event.reg_value_name[0] = '\0';
  edr_local_evidence_cache_record_behavior(&event);
  edr_local_evidence_cache_get_status(&after);
  assert(after.manifest_rejections == before.manifest_rejections + 1u);
  assert(after.context_failure_reasons[EDR_EVIDENCE_FAILURE_INVALID] ==
         before.context_failure_reasons[EDR_EVIDENCE_FAILURE_INVALID] + 1u);
  assert(after.records_dropped == before.records_dropped + 1u);
  assert(sqlite_post_artifact_count(db, candidate_id, "manifest-invalid-utf8") == 0u);
  sqlite_assert_all_artifact_manifests_parse(db);
  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("local_evidence_cache_manifest_contract.sqlite-wal");
  (void)remove("local_evidence_cache_manifest_contract.sqlite-shm");
}

static void fill_max_backslash_utf8(char *dst, size_t cap) {
  assert(dst != NULL && cap >= 5u);
  /* U+6D4B bytes, without an out-of-range conversion to MSVC's signed char. */
  memcpy(dst, "\xE6\xB5\x8B", 3u);
  memset(dst + 3u, '\\', cap - 4u);
  dst[cap - 1u] = '\0';
}

static void fill_max_backslash_utf8_tagged(char *dst, size_t cap, unsigned tag) {
  int prefix;
  assert(dst != NULL && cap >= 32u);
  prefix = snprintf(dst, cap, "\xE6\xB5\x8B\\context-%02u\\", tag);
  assert(prefix > 0 && (size_t)prefix + 1u < cap);
  memset(dst + (size_t)prefix, '\\', cap - (size_t)prefix - 1u);
  dst[cap - 1u] = '\0';
}

/* Forty eligible records make the 32-entry wire cap observable.  Every
 * serialized entry still carries maximum source text with heavy escaping and
 * UTF-8, while the envelope declares the eight omitted records explicitly. */
static void test_context_manifest_discloses_32_item_truncation(void) {
  const char *db = "local_evidence_cache_manifest_32.sqlite";
  struct timespec ts;
  EdrBehaviorRecord pre, candidate;
  char bundle[131072];
  size_t source_fields_len = 0u;
  (void)remove(db);
  (void)remove("local_evidence_cache_manifest_32.sqlite-wal");
  (void)remove("local_evidence_cache_manifest_32.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(96150u, 0u, "parent-32.exe", "", "", "",
                        (uint64_t)(base - 2000000000LL), 0x96150u) == 0);
  init_record(&pre, EDR_EVENT_FILE_WRITE);
  pre.priority = 1u; pre.pid = 96151u; pre.ppid = 96150u;
  set_record_generation(&pre, 0x96151u);
  fill_max_backslash_utf8(pre.endpoint_id, sizeof(pre.endpoint_id));
  fill_max_backslash_utf8(pre.process_name, sizeof(pre.process_name));
  fill_max_backslash_utf8(pre.process_generation_source,
                          sizeof(pre.process_generation_source));
  fill_max_backslash_utf8(pre.net_dst, sizeof(pre.net_dst));
  fill_max_backslash_utf8(pre.file_path, sizeof(pre.file_path));
  snprintf(pre.source_completeness, sizeof(pre.source_completeness), "TRUNCATED");
  for (unsigned i = 0u; i < 32u; ++i) {
    const int written = snprintf(pre.source_truncated_fields + source_fields_len,
                                 sizeof(pre.source_truncated_fields) - source_fields_len,
                                 "%ssource.x%03u", source_fields_len ? "," : "", i);
    assert(written > 0 &&
           (size_t)written < sizeof(pre.source_truncated_fields) - source_fields_len);
    source_fields_len += (size_t)written;
  }
  assert(source_fields_len == sizeof(pre.source_truncated_fields) - 1u);
  for (unsigned i = 0u; i < 40u; ++i) {
    pre.event_time_ns = base - (int64_t)(40u - i) * 1000000LL;
    snprintf(pre.event_id, sizeof(pre.event_id), "manifest-32-pre-%u", i);
    /* Vary the parent-prefix key so ordinary-event aggregation cannot hide
     * 31 input slots before the context-ring contract is exercised. */
    fill_max_backslash_utf8_tagged(pre.file_path, sizeof(pre.file_path), i);
    edr_local_evidence_cache_record_behavior(&pre);
  }
  candidate = pre;
  candidate.type = EDR_EVENT_NET_CONNECT;
  candidate.priority = 3u;
  candidate.event_time_ns = base;
  snprintf(candidate.event_id, sizeof(candidate.event_id), "manifest-32-candidate");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "10.96.15.1");
  candidate.net_dport = 445u;
  fill_max_backslash_utf8(candidate.file_path, sizeof(candidate.file_path));
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_bundle_manifest_for_source_event(db, "manifest-32-candidate", bundle, sizeof(bundle));
  assert(strlen(bundle) > 40000u);
  {
    cJSON *root = cJSON_Parse(bundle);
    cJSON *context;
    cJSON *pre_count_json;
    cJSON *serialized_count_json;
    cJSON *omitted_count_json;
    assert(root != NULL);
    context = cJSON_GetObjectItemCaseSensitive(root, "context");
    assert(cJSON_IsArray(context) && cJSON_GetArraySize(context) == 32);
    pre_count_json = cJSON_GetObjectItemCaseSensitive(root, "pre_context_count");
    serialized_count_json = cJSON_GetObjectItemCaseSensitive(root, "serialized_context_count");
    omitted_count_json = cJSON_GetObjectItemCaseSensitive(root, "omitted_context_count");
    assert(cJSON_IsNumber(pre_count_json) && pre_count_json->valuedouble == 40.0);
    assert(cJSON_IsNumber(serialized_count_json) && serialized_count_json->valuedouble == 32.0);
    assert(cJSON_IsNumber(omitted_count_json) && omitted_count_json->valuedouble == 8.0);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "context_truncated")));
    for (int i = 0; i < cJSON_GetArraySize(context); ++i) {
      cJSON *item = cJSON_GetArrayItem(context, i);
      cJSON *path = cJSON_GetObjectItemCaseSensitive(item, "file_path");
      cJSON *source_completeness = cJSON_GetObjectItemCaseSensitive(
          item, "source_completeness");
      cJSON *source_fields = cJSON_GetObjectItemCaseSensitive(
          item, "source_truncated_fields");
      assert(cJSON_IsString(path) && path->valuestring);
      assert(strstr(path->valuestring, "\xE6\xB5\x8B") != NULL);
      assert(strchr(path->valuestring, '\\') != NULL);
      assert(cJSON_IsString(source_completeness) && source_completeness->valuestring &&
             strcmp(source_completeness->valuestring, "TRUNCATED") == 0);
      assert(cJSON_IsString(source_fields) && source_fields->valuestring &&
             strstr(source_fields->valuestring, "source.file_path") &&
             strstr(source_fields->valuestring, "source.list_overflow"));
      const char *overflow = strstr(source_fields->valuestring, ",source.list_overflow");
      assert(overflow && overflow > source_fields->valuestring);
      assert(!memcmp(source_fields->valuestring, pre.source_truncated_fields,
                     (size_t)(overflow - source_fields->valuestring)));
    }
    cJSON_Delete(root);
  }
  sqlite_assert_all_artifact_manifests_parse(db);
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  (void)remove(db);
  (void)remove("local_evidence_cache_manifest_32.sqlite-wal");
  (void)remove("local_evidence_cache_manifest_32.sqlite-shm");
}

#if defined(_WIN32)
typedef HANDLE EvidenceCacheTestThread;
typedef DWORD (WINAPI *EvidenceCacheTestThreadMain)(void *);
#define EVIDENCE_CACHE_TEST_THREAD_MAIN DWORD WINAPI
static EvidenceCacheTestThread evidence_cache_test_start_thread(
    EvidenceCacheTestThreadMain entry, void *context) {
  HANDLE thread = CreateThread(NULL, 0, entry, context, 0, NULL);
  assert(thread != NULL);
  return thread;
}
static void evidence_cache_test_join_thread(EvidenceCacheTestThread thread) {
  assert(WaitForSingleObject(thread, 30000) == WAIT_OBJECT_0);
  assert(CloseHandle(thread));
}
#else
typedef pthread_t EvidenceCacheTestThread;
typedef void *(*EvidenceCacheTestThreadMain)(void *);
#define EVIDENCE_CACHE_TEST_THREAD_MAIN void *
static EvidenceCacheTestThread evidence_cache_test_start_thread(
    EvidenceCacheTestThreadMain entry, void *context) {
  pthread_t thread;
  assert(pthread_create(&thread, NULL, entry, context) == 0);
  return thread;
}
static void evidence_cache_test_join_thread(EvidenceCacheTestThread thread) {
  assert(pthread_join(thread, NULL) == 0);
}
#endif

typedef struct {
  const char *path;
} EvidenceCacheConcurrencyContext;

static EVIDENCE_CACHE_TEST_THREAD_MAIN evidence_cache_concurrent_writer(void *opaque) {
  EvidenceCacheConcurrencyContext *ctx = (EvidenceCacheConcurrencyContext *)opaque;
  (void)ctx;
  for (unsigned i = 0u; i < 80u; ++i) {
    EdrBehaviorRecord r;
    init_record(&r, EDR_EVENT_NET_CONNECT);
    r.priority = 3u;
    r.pid = 88000u + (i % 4u);
    r.event_time_ns = 1779340000000000000LL + (int64_t)i * 1000000LL;
    r.process_start_key = 0x88000u + (uint64_t)i;
    r.process_creation_filetime_100ns = 133700000000088000ULL + (uint64_t)i;
    snprintf(r.event_id, sizeof(r.event_id), "concurrent-event-%u", i);
    snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-concurrent");
    snprintf(r.process_name, sizeof(r.process_name), "concurrent.exe");
    snprintf(r.image_path_canonical, sizeof(r.image_path_canonical), "C:\\Temp\\concurrent.exe");
    snprintf(r.cmdline, sizeof(r.cmdline), "concurrent.exe --%u", i);
    snprintf(r.file_path, sizeof(r.file_path), "C:\\Temp\\concurrent-%u.bin", i);
    snprintf(r.exe_hash, sizeof(r.exe_hash),
             "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    snprintf(r.net_dst, sizeof(r.net_dst), "10.20.0.%u", i % 200u + 1u);
    r.net_dport = 445u;
    snprintf(r.detection_context, sizeof(r.detection_context),
             "{\"rule_id\":\"R-CONCURRENT\",\"sequence\":%u}", i);
    edr_local_evidence_cache_observe_process(&r);
    edr_local_evidence_cache_enrich_behavior(&r);
    edr_local_evidence_cache_record_behavior(&r);
    edr_local_evidence_cache_poll_maintenance();
  }
  return 0;
}

static EVIDENCE_CACHE_TEST_THREAD_MAIN evidence_cache_concurrent_reader(void *opaque) {
  EvidenceCacheConcurrencyContext *ctx = (EvidenceCacheConcurrencyContext *)opaque;
  (void)ctx;
  for (unsigned i = 0u; i < 80u; ++i) {
    char status[8192], query[8192], rows[4096], tree[4096];
    uint32_t returned = 0u, scanned = 0u;
    int truncated = 0;
    edr_local_evidence_cache_status_json(status, sizeof(status));
    assert(status[0] != '\0');
    assert(edr_local_evidence_cache_query_json("{\"limit\":10,\"time_window_s\":600}",
                                               query, sizeof(query)) == 0);
    assert(edr_local_evidence_cache_query_file_hash_json(
               "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
               "", ".bin", 10u, rows, sizeof(rows), &returned, &scanned, &truncated) == 0);
    (void)edr_local_evidence_cache_process_tree_json(88000u, "ep-concurrent", tree,
                                                      sizeof(tree));
  }
  return 0;
}

static EVIDENCE_CACHE_TEST_THREAD_MAIN evidence_cache_concurrent_lifecycle(void *opaque) {
  EvidenceCacheConcurrencyContext *ctx = (EvidenceCacheConcurrencyContext *)opaque;
  for (unsigned i = 0u; i < 20u; ++i) {
    edr_local_evidence_cache_close();
    assert(edr_local_evidence_cache_open(ctx->path, 8u, 24u) == 0);
  }
  return 0;
}

/* Preprocess writers, main-thread health/RTQ readers, and close/reopen must
 * serialize one bounded cache state and one SQLite handle. This is a real
 * lifecycle race test, not an external SQLite connection test. */
static void test_concurrent_cache_lifecycle_snapshot_and_queries(void) {
  const char *db = "local_evidence_cache_concurrent.sqlite";
  EvidenceCacheConcurrencyContext ctx = {db};
  EvidenceCacheTestThread writer, reader, lifecycle;
  (void)remove(db);
  (void)remove("local_evidence_cache_concurrent.sqlite-wal");
  (void)remove("local_evidence_cache_concurrent.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  edr_pt_cache_init();
  writer = evidence_cache_test_start_thread(evidence_cache_concurrent_writer, &ctx);
  reader = evidence_cache_test_start_thread(evidence_cache_concurrent_reader, &ctx);
  lifecycle = evidence_cache_test_start_thread(evidence_cache_concurrent_lifecycle, &ctx);
  evidence_cache_test_join_thread(writer);
  evidence_cache_test_join_thread(reader);
  evidence_cache_test_join_thread(lifecycle);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  (void)remove(db);
  (void)remove("local_evidence_cache_concurrent.sqlite-wal");
  (void)remove("local_evidence_cache_concurrent.sqlite-shm");
}

typedef struct {
#if defined(_WIN32)
  SRWLOCK mutex;
  CONDITION_VARIABLE cond;
#else
  pthread_mutex_t mutex;
  pthread_cond_t cond;
#endif
  unsigned ready;
  int go;
} EvidenceCacheMutexTimingContext;

static EVIDENCE_CACHE_TEST_THREAD_MAIN evidence_cache_mutex_timing_worker(void *opaque) {
  EvidenceCacheMutexTimingContext *ctx = (EvidenceCacheMutexTimingContext *)opaque;
#if defined(_WIN32)
  AcquireSRWLockExclusive(&ctx->mutex);
  ctx->ready++;
  WakeAllConditionVariable(&ctx->cond);
  while (!ctx->go) assert(SleepConditionVariableSRW(&ctx->cond, &ctx->mutex, 10000, 0));
  ReleaseSRWLockExclusive(&ctx->mutex);
#else
  pthread_mutex_lock(&ctx->mutex);
  ctx->ready++;
  pthread_cond_broadcast(&ctx->cond);
  while (!ctx->go) pthread_cond_wait(&ctx->cond, &ctx->mutex);
  pthread_mutex_unlock(&ctx->mutex);
#endif
  for (unsigned i = 0u; i < 8u; ++i) {
    edr_local_evidence_cache_test_hold_mutex(1u);
  }
  return 0;
}

/* Fixed log2 telemetry must distinguish a genuine zero-sample startup from
 * saturated high values, and concurrent writers must accumulate without a
 * second lock or a racy health read. */
static void test_mutex_lock_observability_contract(void) {
  EdrEvidenceCacheStatus st;
  char fragment[8192];
  char document[8300];
  cJSON *root;
  cJSON *cache;
  cJSON *lock;
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);

  edr_local_evidence_cache_test_reset_mutex_timing();
  edr_local_evidence_cache_status_json(fragment, sizeof(fragment));
  assert(snprintf(document, sizeof(document), "{%s}", fragment) > 0);
  root = cJSON_Parse(document);
  assert(root != NULL);
  cache = cJSON_GetObjectItemCaseSensitive(root, "evidence_cache");
  lock = cJSON_GetObjectItemCaseSensitive(cache, "lock_observability");
  assert(cJSON_IsObject(lock));
  assert(cJSON_GetObjectItemCaseSensitive(lock, "samples")->valuedouble == 0.0);
  assert(cJSON_GetObjectItemCaseSensitive(lock, "wait_p95_ns")->valuedouble == 0.0);
  assert(cJSON_GetObjectItemCaseSensitive(lock, "hold_p99_ns")->valuedouble == 0.0);
  cJSON_Delete(root);

  edr_local_evidence_cache_test_reset_mutex_timing();
  edr_local_evidence_cache_test_record_mutex_timing(UINT64_MAX, UINT64_MAX);
  edr_local_evidence_cache_get_status(&st);
  assert(st.mutex_lock_samples == 1u);
  assert(st.mutex_wait_total_ns == UINT64_MAX && st.mutex_hold_total_ns == UINT64_MAX);
  assert(st.mutex_wait_max_ns == UINT64_MAX && st.mutex_hold_max_ns == UINT64_MAX);
  assert(st.mutex_wait_p95_ns == UINT64_MAX && st.mutex_wait_p99_ns == UINT64_MAX);
  assert(st.mutex_hold_p95_ns == UINT64_MAX && st.mutex_hold_p99_ns == UINT64_MAX);
  edr_local_evidence_cache_status_json(fragment, sizeof(fragment));
  assert(strstr(fragment, "\"lock_observability\"") != NULL);
  assert(strstr(fragment, "\"wait_max_ns\":18446744073709551615") != NULL);

  edr_local_evidence_cache_test_reset_mutex_timing();
  EvidenceCacheMutexTimingContext ctx = {
#if defined(_WIN32)
      SRWLOCK_INIT, CONDITION_VARIABLE_INIT, 0u, 0};
#else
      PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0u, 0};
#endif
  EvidenceCacheTestThread workers[4];
  for (size_t i = 0u; i < sizeof(workers) / sizeof(workers[0]); ++i) {
    workers[i] = evidence_cache_test_start_thread(evidence_cache_mutex_timing_worker, &ctx);
  }
#if defined(_WIN32)
  AcquireSRWLockExclusive(&ctx.mutex);
  while (ctx.ready < sizeof(workers) / sizeof(workers[0])) {
    assert(SleepConditionVariableSRW(&ctx.cond, &ctx.mutex, 10000, 0));
  }
  ctx.go = 1;
  WakeAllConditionVariable(&ctx.cond);
  ReleaseSRWLockExclusive(&ctx.mutex);
#else
  pthread_mutex_lock(&ctx.mutex);
  while (ctx.ready < sizeof(workers) / sizeof(workers[0])) {
    pthread_cond_wait(&ctx.cond, &ctx.mutex);
  }
  ctx.go = 1;
  pthread_cond_broadcast(&ctx.cond);
  pthread_mutex_unlock(&ctx.mutex);
#endif
  for (size_t i = 0u; i < sizeof(workers) / sizeof(workers[0]); ++i) {
    evidence_cache_test_join_thread(workers[i]);
  }
#if !defined(_WIN32)
  assert(pthread_cond_destroy(&ctx.cond) == 0);
  assert(pthread_mutex_destroy(&ctx.mutex) == 0);
#endif
  edr_local_evidence_cache_get_status(&st);
  assert(st.mutex_lock_samples == 32u);
  assert(st.mutex_hold_total_ns > 0u && st.mutex_hold_max_ns > 0u);
  assert(st.mutex_wait_total_ns > 0u && st.mutex_wait_max_ns > 0u);
  edr_local_evidence_cache_close();
}
#undef EVIDENCE_CACHE_TEST_THREAD_MAIN
#endif

static void test_linux_same_generation_exec_image_reset(void) {
  char db[640];
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  EdrBehaviorRecord first, second, later;
  init_record(&first, EDR_EVENT_PROCESS_CREATE);
  first.priority = 3u;
  first.pid = 95401u;
  struct timespec now;
  assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  first.event_time_ns = (int64_t)now.tv_sec * 1000000000LL + now.tv_nsec;
  set_record_generation(&first, 95401u);
  snprintf(first.endpoint_id, sizeof(first.endpoint_id), "ep-linux-exec");
  snprintf(first.tenant_id, sizeof(first.tenant_id), "test");
  snprintf(first.detection_context, sizeof(first.detection_context), "{\"severity\":\"P0\"}");
  snprintf(first.syscall_sensor, sizeof(first.syscall_sensor), "ebpf");
  snprintf(first.event_id, sizeof(first.event_id), "bash-exec");
  snprintf(first.process_name, sizeof(first.process_name), "bash");
  snprintf(first.exe_path, sizeof(first.exe_path), "/usr/bin/bash");
  snprintf(first.cmdline, sizeof(first.cmdline), "bash old-command");
  memset(first.exe_hash, 'a', 64); first.exe_hash[64] = 0;
  edr_local_evidence_cache_observe_process(&first);
  edr_local_evidence_cache_record_behavior(&first);
#if defined(EDR_HAVE_SQLITE)
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM process_cache WHERE pid=95401 AND path='/usr/bin/bash'") == 1);
#endif
  second = first;
  second.event_time_ns += 1000000;
  snprintf(second.event_id, sizeof(second.event_id), "second-exec");
  snprintf(second.process_name, sizeof(second.process_name), "python3.10 helper");
  second.exe_path[0] = second.exe_hash[0] = second.cmdline[0] = 0;
  edr_local_evidence_cache_observe_process(&second);
  edr_local_evidence_cache_enrich_behavior(&second);
  assert(!second.exe_path[0] && !second.exe_hash[0] && !second.cmdline[0]);
  edr_local_evidence_cache_record_behavior(&second);

  /* Each delayed observation must independently preserve the newer image. */
  for (int file_write = 0; file_write < 2; ++file_write) {
    first.type = file_write ? EDR_EVENT_FILE_WRITE : EDR_EVENT_PROCESS_CREATE;
    snprintf(first.event_id, sizeof(first.event_id), "%s",
             file_write ? "delayed-bash-file-write" : "delayed-bash-exec");
    snprintf(first.syscall_sensor, sizeof(first.syscall_sensor), "auditd");
    snprintf(first.file_path, sizeof(first.file_path), "%s",
             file_write ? "/tmp/old-image-write" : "");
    edr_local_evidence_cache_observe_process(&first);
    edr_local_evidence_cache_record_behavior(&first);
    later = second;
    later.event_time_ns++;
    later.type = EDR_EVENT_NET_CONNECT;
    later.process_name[0] = 0;
    edr_local_evidence_cache_enrich_behavior(&later);
    assert(!later.exe_path[0] && !later.exe_hash[0] && !later.cmdline[0]);
    assert(!strcmp(later.process_name, "python3.10 helper"));
#if defined(EDR_HAVE_SQLITE)
    assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM process_cache WHERE pid=95401 AND "
        "name='python3.10 helper' AND path='' AND cmdline='' AND exe_hash=''") == 1);
#endif
  }
#if defined(EDR_HAVE_SQLITE)
  /* Rejecting a stale cache update must not discard the original write fact. */
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM p0_candidates WHERE pid=95401 AND "
      "process_name='bash' AND exe_path='/usr/bin/bash' AND cmdline='bash old-command' "
      "AND file_path='/tmp/old-image-write'") == 1);
#endif
  edr_local_evidence_cache_close();
#if defined(EDR_HAVE_SQLITE)
  assert(sqlite_scalar_integer(db, "SELECT COUNT(*) FROM process_cache WHERE pid=95401 AND "
      "name='python3.10 helper' AND path='' AND cmdline='' AND exe_hash=''") == 1);
#endif
  cleanup_test_sqlite_path(db);
}

static void test_identity_generation_match_delta(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(92001u, 1u, "x.exe", "x", "x", "p", now - 1000u,
                        0x92001u) == 0);
  EdrBehaviorRecord observed;
  init_record(&observed, EDR_EVENT_PROCESS_CREATE);
  observed.pid = 92001u; observed.event_time_ns = (int64_t)now;
  snprintf(observed.username, sizeof(observed.username), "ACME\\alice");
  snprintf(observed.identity_quality, sizeof(observed.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&observed);
  EdrBehaviorRecord hit;
  init_record(&hit, EDR_EVENT_NET_CONNECT);
  hit.pid = 92001u; hit.event_time_ns = (int64_t)now;
  set_record_generation(&hit, 0x92001u);
  edr_local_evidence_cache_enrich_behavior(&hit);
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(strcmp(hit.username, "ACME\\alice") == 0);
  assert(strcmp(hit.identity_source, "cache") == 0 && strcmp(hit.identity_quality, "target_4688") == 0);
  assert(st.identity_cache_hits == 1u && st.identity_cache_misses == 0u);
  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
}

static void test_unbound_network_actor_never_borrows_open_pid_interval(void) {
  const uint32_t parent_pid = 92490u;
  const uint32_t actor_pid = 92491u;
  const uint64_t parent_key = UINT64_C(0x92490);
  const uint64_t actor_key = UINT64_C(0x92491);
  struct timespec ts;
  EdrBehaviorRecord *actor =
      (EdrBehaviorRecord *)calloc(1u, sizeof(*actor));
  EdrBehaviorRecord *failed =
      (EdrBehaviorRecord *)calloc(1u, sizeof(*failed));
  EdrBehaviorRecord *bound =
      (EdrBehaviorRecord *)calloc(1u, sizeof(*bound));
  EdrEvidenceCacheStatus status;
  assert(actor != NULL && failed != NULL && bound != NULL);
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  const uint64_t now =
      (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(parent_pid, 4u, "parent.exe", "parent --open",
                        "C:\\Trusted\\parent.exe", "System",
                        now - UINT64_C(3000000000), parent_key) == 0);
  assert(put_generation(actor_pid, parent_pid, "actor.exe", "actor --open",
                        "C:\\Trusted\\actor.exe", "parent.exe",
                        now - UINT64_C(2000000000), actor_key) == 0);

  init_record(actor, EDR_EVENT_PROCESS_CREATE);
  actor->pid = actor_pid;
  actor->ppid = parent_pid;
  actor->event_time_ns = (int64_t)(now - UINT64_C(1000000000));
  set_record_generation(actor, actor_key);
  snprintf(actor->endpoint_id, sizeof(actor->endpoint_id),
           "ep-network-generation-guard");
  snprintf(actor->process_name, sizeof(actor->process_name), "actor.exe");
  snprintf(actor->exe_path, sizeof(actor->exe_path),
           "C:\\Trusted\\actor.exe");
  snprintf(actor->cmdline, sizeof(actor->cmdline), "actor --open");
  snprintf(actor->username, sizeof(actor->username), "ACME\\stale-user");
  snprintf(actor->user_sid, sizeof(actor->user_sid), "S-1-5-21-stale");
  snprintf(actor->identity_quality, sizeof(actor->identity_quality),
           "target_4688");
  snprintf(actor->integrity_level, sizeof(actor->integrity_level), "High");
  actor->token_elevation = 1u;
  memset(actor->exe_hash, 'a', 64u);
  actor->exe_hash[64] = '\0';
  edr_local_evidence_cache_observe_process(actor);

  init_record(failed, EDR_EVENT_NET_CONNECT);
  failed->pid = actor_pid;
  failed->ppid = parent_pid;
  failed->event_time_ns = (int64_t)now;
  snprintf(failed->endpoint_id, sizeof(failed->endpoint_id),
           "ep-network-generation-guard");
  snprintf(failed->event_id, sizeof(failed->event_id),
           "network-bind-failed-open-interval");
  snprintf(failed->net_src, sizeof(failed->net_src), "192.0.2.10");
  snprintf(failed->net_dst, sizeof(failed->net_dst), "198.51.100.20");
  snprintf(failed->net_proto, sizeof(failed->net_proto), "tcp");
  failed->net_sport = 50123u;
  failed->net_dport = 445u;
  /* Simulate p0_bind_process_generation rejecting the stale open interval:
   * both actor generation fields are intentionally clear. */
  edr_local_evidence_cache_observe_process(failed);
  edr_local_evidence_cache_enrich_behavior(failed);
  assert(failed->process_start_key == 0u &&
         failed->process_creation_filetime_100ns == 0u);
  assert(!failed->process_name[0] && !failed->exe_path[0] &&
         !failed->cmdline[0] && !failed->username[0] &&
         !failed->user_sid[0] && !failed->exe_hash[0] &&
         !failed->integrity_level[0] && failed->token_elevation == 0u);
  assert(!failed->parent_name[0] && !failed->parent_path[0] &&
         !failed->parent_cmdline[0] && failed->grandparent_pid == 0u);
  assert(strcmp(failed->net_src, "192.0.2.10") == 0 &&
         strcmp(failed->net_dst, "198.51.100.20") == 0 &&
         strcmp(failed->net_proto, "tcp") == 0 &&
         failed->net_sport == 50123u && failed->net_dport == 445u);
  assert(edr_local_evidence_cache_is_candidate(failed) == 1);
  edr_local_evidence_cache_record_behavior(failed);
  edr_local_evidence_cache_get_status(&status);
  assert(status.p0_candidates_written == 1u &&
         status.candidate_admitted == 1u);

  *bound = *failed;
  snprintf(bound->event_id, sizeof(bound->event_id),
           "network-bind-succeeded-open-interval");
  bound->event_time_ns++;
  set_record_generation(bound, actor_key);
  edr_local_evidence_cache_enrich_behavior(bound);
  assert(strcmp(bound->username, "ACME\\stale-user") == 0);
  assert(strcmp(bound->exe_path, "C:\\Trusted\\actor.exe") == 0);
  assert(strcmp(bound->cmdline, "actor --open") == 0);
  assert(strcmp(bound->integrity_level, "High") == 0);
  assert(bound->token_elevation == 1u);
  assert(strlen(bound->exe_hash) == 64u);
  assert(strcmp(bound->net_src, "192.0.2.10") == 0 &&
         strcmp(bound->net_dst, "198.51.100.20") == 0 &&
         bound->net_dport == 445u);

  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
  free(bound);
  free(failed);
  free(actor);
}

static void test_sid_only_identity_enriches_same_generation(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(92501u, 1u, "sid.exe", "sid", "sid", "p", now - 1000u,
                        0x92501u) == 0);
  EdrBehaviorRecord observed; init_record(&observed, EDR_EVENT_PROCESS_CREATE);
  observed.pid = 92501u; observed.event_time_ns = (int64_t)now;
  snprintf(observed.user_sid, sizeof(observed.user_sid), "S-1-5-18");
  snprintf(observed.identity_quality, sizeof(observed.identity_quality), "target_4688");
  snprintf(observed.identity_source, sizeof(observed.identity_source), "target_4688");
  edr_local_evidence_cache_observe_process(&observed);
  EdrBehaviorRecord hit; init_record(&hit, EDR_EVENT_FILE_WRITE); hit.pid = 92501u; hit.event_time_ns = (int64_t)now;
  edr_local_evidence_cache_enrich_behavior(&hit);
  assert(!hit.username[0] && strcmp(hit.user_sid, "S-1-5-18") == 0);
  assert(strcmp(hit.identity_quality, "target_4688") == 0 && strcmp(hit.identity_source, "cache") == 0);
  EdrEvidenceCacheStatus st; edr_local_evidence_cache_get_status(&st); assert(st.identity_cache_hits == 1u);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
}

static void test_unknown_generation_identity_never_survives_to_later_kernel_generation(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  edr_pt_cache_init();
  EdrBehaviorRecord security; init_record(&security, EDR_EVENT_PROCESS_CREATE);
  security.pid = 92502u; security.event_time_ns = (int64_t)now;
  snprintf(security.user_sid, sizeof(security.user_sid), "S-1-5-21-unknown");
  snprintf(security.identity_quality, sizeof(security.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&security);
  assert(put_generation(92502u, 1u, "kernel.exe", "", "", "", now + 1000u,
                        0x92502u) == 0);
  EdrBehaviorRecord later; init_record(&later, EDR_EVENT_NET_CONNECT);
  later.pid = 92502u; later.event_time_ns = (int64_t)(now + 2000u);
  edr_local_evidence_cache_enrich_behavior(&later);
  EdrEvidenceCacheStatus st; edr_local_evidence_cache_get_status(&st);
  assert(!later.user_sid[0]);
  /* The unbound network actor is rejected before cache lookup; it is not a
   * cache miss and cannot revive the earlier generation-zero identity. */
  assert(st.generation_unknown_update_rejects == 1u &&
         st.identity_cache_misses == 0u);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
}

static void test_security_4688_identity_none_is_not_lifecycle_authoritative(void) {
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t start = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec - 1000u;
  edr_pt_cache_init();
  assert(put_generation(92503u, 1u, "kernel.exe", "", "", "", start,
                        0x92503u) == 0);
  EdrBehaviorRecord security; init_record(&security, EDR_EVENT_PROCESS_CREATE);
  security.pid = 92503u; security.event_time_ns = (int64_t)(start + 10u); security.is_security_4688 = 1u;
  /* Target/Subject placeholders have already parsed to empty fields. */
  assert(!security.username[0] && !security.user_sid[0]);
  assert(!edr_process_create_is_lifecycle_authoritative(&security));
  ProcessTreeEntry before, after;
  assert(edr_pt_cache_snapshot_at(92503u, start + 10u, &before) == 0);
  assert(edr_pt_cache_snapshot_at(92503u, start + 10u, &after) == 0);
  assert(before.start_time_ns == after.start_time_ns);
  security.is_security_4688 = 0u;
  assert(edr_process_create_is_lifecycle_authoritative(&security));
  edr_pt_cache_shutdown();
}

static void test_known_generation_rejects_late_and_zero_time_identity_updates(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t start = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec - 1000000000ULL;
  edr_pt_cache_init(); assert(put_generation(94501u, 1u, "b.exe", "b", "B-path", "p", start,
                                              0x94501u) == 0);
  EdrBehaviorRecord b; init_record(&b, EDR_EVENT_PROCESS_CREATE); b.pid=94501u; b.event_time_ns=(int64_t)(start+1000u);
  snprintf(b.user_sid,sizeof(b.user_sid),"S-B"); snprintf(b.creator_sid,sizeof(b.creator_sid),"C-B"); snprintf(b.exe_path,sizeof(b.exe_path),"B-path"); snprintf(b.identity_quality,sizeof(b.identity_quality),"target_4688"); edr_local_evidence_cache_observe_process(&b);
  EdrEvidenceCacheStatus before; edr_local_evidence_cache_get_status(&before);
  EdrBehaviorRecord late=b; late.event_time_ns=(int64_t)(start-1000u); snprintf(late.user_sid,sizeof(late.user_sid),"S-A"); snprintf(late.creator_sid,sizeof(late.creator_sid),"C-A"); snprintf(late.exe_path,sizeof(late.exe_path),"A-path"); edr_local_evidence_cache_observe_process(&late);
  EdrEvidenceCacheStatus after; edr_local_evidence_cache_get_status(&after);
  /* A pre-lifecycle timestamp has no authoritative source tuple, so it is
   * withheld rather than treated as the cached process generation. */
  assert(after.generation_unknown_update_rejects ==
         before.generation_unknown_update_rejects + 1u);
  EdrBehaviorRecord hit; init_record(&hit, EDR_EVENT_NET_CONNECT); hit.pid=94501u; hit.event_time_ns=(int64_t)(start+2000u); set_record_generation(&hit, 0x94501u); edr_local_evidence_cache_enrich_behavior(&hit);
  assert(strcmp(hit.user_sid,"S-B")==0 && strcmp(hit.creator_sid,"C-B")==0 && strcmp(hit.exe_path,"B-path")==0);
  EdrBehaviorRecord zero=b; zero.event_time_ns=0; snprintf(zero.user_sid,sizeof(zero.user_sid),"S-zero"); edr_local_evidence_cache_observe_process(&zero);
  edr_local_evidence_cache_get_status(&after); assert(after.generation_unknown_update_rejects == before.generation_unknown_update_rejects + 2u);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
}

static void test_identity_generation_mismatch_and_quality_order(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(93001u, 1u, "a.exe", "a", "a", "p", now - 3000000000ULL,
                        0x93001u) == 0);
  EdrBehaviorRecord creator;
  init_record(&creator, EDR_EVENT_PROCESS_CREATE); creator.pid = 93001u; creator.event_time_ns = (int64_t)(now - 2000000000ULL);
  snprintf(creator.username, sizeof(creator.username), "ACME\\creator");
  snprintf(creator.user_sid, sizeof(creator.user_sid), "S-creator");
  snprintf(creator.identity_quality, sizeof(creator.identity_quality), "creator_fallback");
  edr_local_evidence_cache_observe_process(&creator);
  EdrBehaviorRecord target = creator;
  snprintf(target.username, sizeof(target.username), "ACME\\target");
  snprintf(target.user_sid, sizeof(target.user_sid), "S-target");
  snprintf(target.identity_quality, sizeof(target.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&target);
  EdrBehaviorRecord lower = creator;
  snprintf(lower.username, sizeof(lower.username), "ACME\\lower");
  snprintf(lower.identity_quality, sizeof(lower.identity_quality), "token_sid");
  edr_local_evidence_cache_observe_process(&lower);
  EdrBehaviorRecord same;
  init_record(&same, EDR_EVENT_NET_CONNECT); same.pid = 93001u; same.event_time_ns = (int64_t)(now - 500000000ULL);
  set_record_generation(&same, 0x93001u);
  edr_local_evidence_cache_enrich_behavior(&same);
  assert(strcmp(same.username, "ACME\\target") == 0 && strcmp(same.user_sid, "S-target") == 0);
  assert(strcmp(same.identity_quality, "target_4688") == 0);
  assert(edr_pt_cache_mark_exit(93001u, now - 1000000000ULL) == 0);
  assert(put_generation(93001u, 2u, "b.exe", "b", "b", "p", now,
                        0x93002u) == 0);
  EdrBehaviorRecord reused;
  init_record(&reused, EDR_EVENT_NET_CONNECT); reused.pid = 93001u; reused.event_time_ns = (int64_t)(now + 1000u);
  set_record_generation(&reused, 0x93002u);
  edr_local_evidence_cache_enrich_behavior(&reused);
  EdrEvidenceCacheStatus st; edr_local_evidence_cache_get_status(&st);
  assert(!reused.username[0]);
  assert(st.identity_generation_mismatch_rejects == 1u && st.identity_cache_misses == 1u);
  /* Slot retains target evidence despite later lower-quality observation. */
  /* Only creator->target is a quality upgrade; later token must not add one. */
  assert(st.identity_upgrades == 1u);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
}

static void test_kernel_generation_a_to_b_resets_cached_identity_once(void) {
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  uint64_t now = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
  const uint32_t pid = 93002u;
  edr_pt_cache_init();
  assert(put_generation(pid, 1u, "a.exe", "cmd-A", "A-path", "p",
                        now - 3000000000ULL, 0x93021u) == 0);
  EdrBehaviorRecord a; init_record(&a, EDR_EVENT_PROCESS_CREATE);
  a.pid = pid; a.event_time_ns = (int64_t)(now - 2000000000ULL);
  snprintf(a.username, sizeof(a.username), "A-user"); snprintf(a.user_sid, sizeof(a.user_sid), "S-A");
  snprintf(a.creator_sid, sizeof(a.creator_sid), "C-A"); snprintf(a.exe_path, sizeof(a.exe_path), "A-path");
  snprintf(a.cmdline, sizeof(a.cmdline), "cmd-A"); snprintf(a.identity_quality, sizeof(a.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&a);
  assert(edr_pt_cache_mark_exit(pid, now - 1000000000ULL) == 0);
  assert(put_generation(pid, 2u, "b.exe", "cmd-B", "B-path", "p", now,
                        0x93022u) == 0);
  EdrEvidenceCacheStatus before, after; edr_local_evidence_cache_get_status(&before);
  EdrBehaviorRecord b; init_record(&b, EDR_EVENT_PROCESS_CREATE);
  b.pid = pid; b.event_time_ns = (int64_t)(now + 1000u);
  snprintf(b.user_sid, sizeof(b.user_sid), "S-B"); snprintf(b.creator_sid, sizeof(b.creator_sid), "C-B");
  snprintf(b.exe_path, sizeof(b.exe_path), "B-path"); snprintf(b.cmdline, sizeof(b.cmdline), "cmd-B");
  snprintf(b.identity_quality, sizeof(b.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&b);
  EdrBehaviorRecord hit; init_record(&hit, EDR_EVENT_NET_CONNECT);
  hit.pid = pid; hit.event_time_ns = (int64_t)(now + 2000u);
  set_record_generation(&hit, 0x93022u);
  edr_local_evidence_cache_enrich_behavior(&hit);
  edr_local_evidence_cache_get_status(&after);
  assert(after.generation_resets == before.generation_resets + 1u);
  assert(after.process_slots_used == before.process_slots_used && after.process_cache_evictions == before.process_cache_evictions);
  assert(!hit.username[0] && strcmp(hit.user_sid, "S-B") == 0 && strcmp(hit.creator_sid, "C-B") == 0);
  assert(strcmp(hit.exe_path, "B-path") == 0 && strcmp(hit.cmdline, "cmd-B") == 0);
  assert(strstr(hit.user_sid, "S-A") == NULL && strstr(hit.creator_sid, "C-A") == NULL && strstr(hit.exe_path, "A-path") == NULL);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
}

/* A delayed A record must not borrow any B cache field after PID reuse.  The
 * before/after candidate check makes this an observable P0-classification
 * invariant, not merely a cosmetic enrichment assertion. */
static void test_delayed_generation_mismatch_withholds_all_process_enrichment(void) {
  const uint32_t pid = 96201u;
  const uint64_t generation_a = 0x96201u;
  const uint64_t generation_b = 0x96202u;
  struct timespec ts;
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  assert(put_generation(pid, 701u, "a.exe", "a", "C:\\A.exe", "parent-a",
                        (uint64_t)(base - 3000000000LL), generation_a) == 0);
  EdrBehaviorRecord a;
  init_record(&a, EDR_EVENT_PROCESS_CREATE);
  a.pid = pid; a.ppid = 701u; a.event_time_ns = base - 2000000000LL;
  set_record_generation(&a, generation_a);
  snprintf(a.endpoint_id, sizeof(a.endpoint_id), "ep-delayed-generation");
  snprintf(a.process_name, sizeof(a.process_name), "a.exe");
  snprintf(a.exe_path, sizeof(a.exe_path), "C:\\A.exe");
  snprintf(a.cmdline, sizeof(a.cmdline), "a.exe --old");
  snprintf(a.username, sizeof(a.username), "A-user");
  snprintf(a.user_sid, sizeof(a.user_sid), "S-A");
  snprintf(a.identity_quality, sizeof(a.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&a);
  assert(edr_pt_cache_mark_exit_generation(pid, generation_a,
                                            (uint64_t)(base - 1000000000LL)) == 0);
  assert(put_generation(pid, 702u, "b.exe", "powershell.exe -EncodedCommand B",
                        "C:\\B.exe", "parent-b", (uint64_t)base,
                        generation_b) == 0);
  EdrBehaviorRecord b;
  init_record(&b, EDR_EVENT_PROCESS_CREATE);
  b.pid = pid; b.ppid = 702u; b.event_time_ns = base + 1000000LL;
  set_record_generation(&b, generation_b);
  snprintf(b.endpoint_id, sizeof(b.endpoint_id), "ep-delayed-generation");
  snprintf(b.process_name, sizeof(b.process_name), "b.exe");
  snprintf(b.exe_path, sizeof(b.exe_path), "C:\\B.exe");
  snprintf(b.cmdline, sizeof(b.cmdline), "powershell.exe -EncodedCommand B");
  snprintf(b.parent_name, sizeof(b.parent_name), "parent-b");
  snprintf(b.parent_path, sizeof(b.parent_path), "C:\\Parent-B.exe");
  snprintf(b.username, sizeof(b.username), "B-user");
  snprintf(b.user_sid, sizeof(b.user_sid), "S-B");
  snprintf(b.identity_quality, sizeof(b.identity_quality), "target_4688");
  edr_local_evidence_cache_observe_process(&b);

  EdrBehaviorRecord delayed;
  init_record(&delayed, EDR_EVENT_NET_CONNECT);
  delayed.pid = pid; delayed.event_time_ns = base - 1500000000LL;
  set_record_generation(&delayed, generation_a);
  snprintf(delayed.endpoint_id, sizeof(delayed.endpoint_id), "ep-delayed-generation");
  snprintf(delayed.net_dst, sizeof(delayed.net_dst), "198.51.100.77");
  delayed.net_dport = 80u;
  assert(edr_local_evidence_cache_is_candidate(&delayed) == 0);
  edr_local_evidence_cache_enrich_behavior(&delayed);
  assert(delayed.ppid == 0u && !delayed.process_name[0] && !delayed.exe_path[0] &&
         !delayed.cmdline[0] && !delayed.parent_name[0] && !delayed.parent_path[0] &&
         !delayed.parent_cmdline[0] && !delayed.username[0] && !delayed.user_sid[0]);
  assert(edr_local_evidence_cache_is_candidate(&delayed) == 0);
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.identity_generation_mismatch_rejects >= 1u);
  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
}

/* A provisional unknown-generation slot can retain no metadata when its PID
 * first becomes bound.  Sparse B must be rebuilt only from B's own record. */
static void test_unknown_to_bound_generation_clears_provisional_metadata(void) {
  const uint32_t pid = 96202u;
  const uint64_t generation_b = 0x96212u;
  struct timespec ts;
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  edr_pt_cache_init();
  EdrBehaviorRecord unknown_a;
  init_record(&unknown_a, EDR_EVENT_PROCESS_CREATE);
  unknown_a.pid = pid; unknown_a.event_time_ns = base - 1000000LL;
  snprintf(unknown_a.endpoint_id, sizeof(unknown_a.endpoint_id), "ep-unknown-bound");
  snprintf(unknown_a.process_name, sizeof(unknown_a.process_name), "unknown-a.exe");
  snprintf(unknown_a.exe_path, sizeof(unknown_a.exe_path), "C:\\Unknown-A.exe");
  snprintf(unknown_a.cmdline, sizeof(unknown_a.cmdline), "unknown-a.exe --secret");
  snprintf(unknown_a.parent_name, sizeof(unknown_a.parent_name), "unknown-parent");
  edr_local_evidence_cache_observe_process(&unknown_a);
  assert(put_generation(pid, 0u, "b-sparse.exe", "", "", "", (uint64_t)base,
                        generation_b) == 0);
  EdrBehaviorRecord b;
  init_record(&b, EDR_EVENT_PROCESS_CREATE);
  b.pid = pid; b.event_time_ns = base + 1000000LL;
  set_record_generation(&b, generation_b);
  snprintf(b.endpoint_id, sizeof(b.endpoint_id), "ep-unknown-bound");
  snprintf(b.process_name, sizeof(b.process_name), "b-sparse.exe");
  edr_local_evidence_cache_observe_process(&b);
  EdrBehaviorRecord hit;
  init_record(&hit, EDR_EVENT_NET_CONNECT);
  hit.pid = pid; hit.event_time_ns = base + 2000000LL;
  set_record_generation(&hit, generation_b);
  snprintf(hit.endpoint_id, sizeof(hit.endpoint_id), "ep-unknown-bound");
  edr_local_evidence_cache_enrich_behavior(&hit);
  assert(strcmp(hit.process_name, "b-sparse.exe") == 0);
  assert(!hit.exe_path[0] && !hit.cmdline[0] && !hit.parent_name[0] &&
         !hit.parent_path[0] && !hit.username[0] && !hit.user_sid[0]);
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.generation_resets >= 1u);
  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
}

static void test_parent_only_nonprocess_record_does_not_create_process_slot(void) {
  EdrEvidenceCacheStatus before;
  EdrEvidenceCacheStatus after;
  EdrBehaviorRecord r;
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  init_record(&r, EDR_EVENT_FILE_DELETE);
  r.pid = 96203u;
  r.ppid = 4u;
  r.event_time_ns = 1779340000000000000LL;
  r.process_start_key = 0x96203u;
  r.process_creation_filetime_100ns = 133801632000096203ULL;
  snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-parent-only");
  snprintf(r.parent_name, sizeof(r.parent_name), "System");
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_observe_process(&r);
  edr_local_evidence_cache_get_status(&after);
  assert(after.process_slots_used == before.process_slots_used);
  edr_local_evidence_cache_close();
}

static void test_process_cache_preserves_full_facts_and_source_provenance(void) {
  EdrBehaviorRecord *observed = (EdrBehaviorRecord *)calloc(1u, sizeof(*observed));
  EdrBehaviorRecord *sparse = (EdrBehaviorRecord *)calloc(1u, sizeof(*sparse));
  assert(observed != NULL && sparse != NULL);
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);

  init_record(observed, EDR_EVENT_PROCESS_CREATE);
  observed->pid = 96300u;
  observed->event_time_ns = 1779340000000000000LL;
  set_record_generation(observed, UINT64_C(0x96300));
  snprintf(observed->endpoint_id, sizeof(observed->endpoint_id),
           "ep-full-process-facts");
  fill_text(observed->cmdline, sizeof(observed->cmdline), 1024u, 'a');
  fill_text(observed->exe_path, sizeof(observed->exe_path), 1024u, 'A');
  edr_local_evidence_cache_observe_process(observed);

  init_record(sparse, EDR_EVENT_NET_CONNECT);
  sparse->pid = observed->pid;
  sparse->event_time_ns = observed->event_time_ns + 1;
  set_record_generation(sparse, UINT64_C(0x96300));
  snprintf(sparse->endpoint_id, sizeof(sparse->endpoint_id),
           "ep-full-process-facts");
  edr_local_evidence_cache_enrich_behavior(sparse);
  assert(strlen(sparse->cmdline) == 1024u);
  assert(strlen(sparse->exe_path) == 1024u);
  assert(!sparse->source_truncated_fields[0]);

  fill_text(observed->cmdline, sizeof(observed->cmdline),
            sizeof(observed->cmdline) - 1u, 'b');
  fill_text(observed->exe_path, sizeof(observed->exe_path),
            sizeof(observed->exe_path) - 1u, 'B');
  snprintf(observed->source_completeness,
           sizeof(observed->source_completeness), "TRUNCATED");
  snprintf(observed->source_truncated_fields,
           sizeof(observed->source_truncated_fields),
           "source.cmdline,source.image_path_canonical");
  observed->event_time_ns++;
  edr_local_evidence_cache_observe_process(observed);

  edr_behavior_record_init(sparse);
  sparse->type = EDR_EVENT_NET_CONNECT;
  sparse->pid = observed->pid;
  sparse->event_time_ns = observed->event_time_ns + 1;
  set_record_generation(sparse, UINT64_C(0x96300));
  snprintf(sparse->endpoint_id, sizeof(sparse->endpoint_id),
           "ep-full-process-facts");
  edr_local_evidence_cache_enrich_behavior(sparse);
  /* A bigger preview is still weaker than the previous complete command.
   * The independently truncated image path keeps its own provenance. */
  assert(strlen(sparse->cmdline) == 1024u);
  assert(strlen(sparse->exe_path) == sizeof(sparse->exe_path) - 1u);
  assert(strcmp(sparse->source_completeness, "TRUNCATED") == 0);
  assert(strstr(sparse->source_truncated_fields, "source.cmdline") == NULL);
  assert(strstr(sparse->source_truncated_fields,
                "source.image_path_canonical") != NULL);

  edr_local_evidence_cache_close();
  free(sparse);
  free(observed);
}

static void test_preprocess_parent_proof_survives_reentry_and_local_eviction(void) {
  const uint64_t c = (uint64_t)time(NULL) * UINT64_C(1000000000);
  const uint64_t a = c - UINT64_C(1000000000);
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  EdrBehaviorRecord *other = calloc(1u, sizeof(*other)); assert(other);
  for (unsigned evict = 0u; evict < 2u; ++evict) {
    assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
    edr_pt_cache_shutdown(); edr_pt_cache_init();
    init_record(r, EDR_EVENT_PROCESS_CREATE);
    r->pid = 20u; r->ppid = 10u; r->parent_pid_state = EDR_PARENT_PID_KNOWN;
    r->event_time_ns = (int64_t)c; r->process_start_key = 20u;
    r->process_creation_filetime_100ns = test_unix_ns_to_filetime(c);
    strcpy(r->endpoint_id, "parent-reentry-test");
    strcpy(r->process_name, "child.exe");
    assert(edr_pt_cache_put_generation(10u, 0u, "parent.exe", "CAPTURED_PARENT_COMMAND",
        "C:/isolated/parent.exe", NULL, a, 10u, test_unix_ns_to_filetime(a)) == 0);
    assert(edr_pt_cache_mark_alive_generation(10u, 10u, test_unix_ns_to_filetime(a), c) == 0);
    /* The same production parent stage runs before coalescing and again on
     * release; local evidence is observed/enriched between those boundaries. */
    assert(p0_enrich_parent_context(r, NULL));
    edr_local_evidence_cache_observe_process(r);
    if (evict) {
      for (unsigned i = 0u; i < 1025u; ++i) {
        init_record(other, EDR_EVENT_PROCESS_CREATE);
        other->pid = 1000u + i; other->process_start_key = 1000u + i;
        other->process_creation_filetime_100ns = test_unix_ns_to_filetime(c + i + 1u);
        other->event_time_ns = (int64_t)(c + i + 1u);
        strcpy(other->endpoint_id, r->endpoint_id);
        edr_local_evidence_cache_observe_process(other);
      }
    }
    edr_pt_cache_shutdown(); edr_pt_cache_init();
    *other = *r; edr_behavior_clear_parent_context(other);
    edr_local_evidence_cache_enrich_behavior(other);
    assert((other->parent_process_start_key != 0u) == !evict);
    assert(p0_enrich_parent_context(r, NULL));
    edr_local_evidence_cache_observe_process(r);
    edr_local_evidence_cache_enrich_behavior(r);
    assert(edr_behavior_parent_context_bound(r));
    assert(r->parent_process_start_key == 10u);
    assert(!strcmp(r->parent_cmdline, "CAPTURED_PARENT_COMMAND"));
    assert(!strcmp(r->parent_resolution_status, "RESOLVED"));
    if (!evict) {
      uint8_t *bound_wire = malloc(EDR_EGRESS_FRAME_MAX);
      uint8_t *unbound_wire = malloc(EDR_EGRESS_FRAME_MAX);
      assert(bound_wire && unbound_wire);
      size_t bound_size = edr_behavior_record_encode_protobuf(r, bound_wire, EDR_EGRESS_FRAME_MAX);
      *other = *r; other->parent_context_binding = (EdrParentContextBinding){0};
      size_t unbound_size = edr_behavior_record_encode_protobuf(other, unbound_wire, EDR_EGRESS_FRAME_MAX);
      assert(bound_size && bound_size == unbound_size);
      assert(!memcmp(bound_wire, unbound_wire, bound_size));
      free(bound_wire); free(unbound_wire);
    }
    /* A replacement child lifetime cannot reuse the old proof after both
     * caches lose the original, even though its display fields say RESOLVED. */
    if (evict) {
      ++r->process_start_key;
      ++r->process_creation_filetime_100ns;
      assert(!p0_enrich_parent_context(r, NULL));
      edr_local_evidence_cache_observe_process(r);
      edr_local_evidence_cache_enrich_behavior(r);
      assert(!edr_behavior_parent_context_bound(r) && !r->parent_cmdline[0]);
    }
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
  }
  /* A partial first snapshot must not prevent a later same-tuple metadata
   * fill. The new parent text exists only in PTC, not a parent ProcSlot. */
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  edr_pt_cache_init();
  init_record(r, EDR_EVENT_PROCESS_CREATE);
  r->pid = 20u; r->ppid = 10u; r->parent_pid_state = EDR_PARENT_PID_KNOWN;
  r->process_start_key = 20u; r->process_creation_filetime_100ns = test_unix_ns_to_filetime(c);
  r->event_time_ns = (int64_t)c;
  strcpy(r->endpoint_id, "parent-reentry-test");
  assert(edr_pt_cache_put_generation(10u, 0u, NULL, NULL, NULL, NULL,
      a, 10u, test_unix_ns_to_filetime(a)) == 0);
  assert(edr_pt_cache_mark_alive_generation(10u, 10u, test_unix_ns_to_filetime(a), c) == 0);
  assert(p0_enrich_parent_context(r, NULL));
  assert(!strcmp(r->parent_resolution_status, "NOT_EVALUABLE"));
  edr_local_evidence_cache_observe_process(r);
  assert(edr_pt_cache_put_generation(10u, 0u, "completed-parent.exe", "COMPLETED_COMMAND",
      "C:/isolated/completed-parent.exe", NULL, a, 10u, test_unix_ns_to_filetime(a)) == 0);
  assert(p0_enrich_parent_context(r, NULL));
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(edr_behavior_parent_context_bound(r));
  assert(!strcmp(r->parent_name, "completed-parent.exe"));
  assert(!strcmp(r->parent_path, "C:/isolated/completed-parent.exe"));
  assert(!strcmp(r->parent_cmdline, "COMPLETED_COMMAND"));
  assert(!strcmp(r->parent_resolution_status, "RESOLVED"));
  edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
  free(other); free(r);
}

static void test_parent_text_requires_proved_lifetime_and_survives_cache_eviction(void) {
  const uint32_t parent_pid = 97001u, child_pid = 97002u;
  const uint64_t now = (uint64_t)time(NULL) * UINT64_C(1000000000);
  const uint64_t a = now - UINT64_C(8000000000);
  const uint64_t i = now - UINT64_C(6000000000);
  const uint64_t c = now - UINT64_C(5000000000);
  const uint64_t b = now - UINT64_C(4000000000);
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
#if defined(EDR_HAVE_SQLITE)
  char db[512];
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  cleanup_test_sqlite_path(db);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
#else
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
#endif
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(parent_pid, 4u, "parent-A.exe", "A_SYNTHETIC_TEXT",
      "C:/isolated/parent-A.exe", NULL, a, 100u, test_unix_ns_to_filetime(a)) == 0);
  assert(edr_pt_cache_put_generation(parent_pid, 4u, "parent-B.exe", "B_SYNTHETIC_TEXT",
      "C:/isolated/parent-B.exe", NULL, b, 300u, test_unix_ns_to_filetime(b)) == 0);
  init_record(r, EDR_EVENT_PROCESS_CREATE);
  r->pid = child_pid; r->ppid = parent_pid; r->parent_pid_state = EDR_PARENT_PID_KNOWN;
  r->event_time_ns = (int64_t)c; r->process_start_key = 200u;
  r->process_creation_filetime_100ns = test_unix_ns_to_filetime(c);
  strcpy(r->process_name, "synthetic-child.exe"); strcpy(r->exe_path, "C:/isolated/child.exe");
  strcpy(r->endpoint_id, "ep-synthetic-parent-binding");
  strcpy(r->tenant_id, "tenant-synthetic-parent-binding");
  strcpy(r->event_id, "synthetic-parent-binding-durable");
  r->priority = 3u;
  strcpy(r->detection_context, "{\"engine\":\"p0\",\"severity\":\"P0\"}");
  strcpy(r->parent_name, "parent-A.exe"); strcpy(r->parent_path, "C:/isolated/parent-A.exe");
  strcpy(r->parent_cmdline, "A_SYNTHETIC_TEXT"); strcpy(r->parent_resolution_source, "process_tree_cache");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(r->ppid == parent_pid && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  assert(!r->parent_name[0] && !r->parent_path[0] && !r->parent_cmdline[0]);
  assert(!r->parent_process_start_key);
  assert(!strcmp(r->parent_resolution_source, "parent_generation_unproven"));

  assert(edr_pt_cache_put_generation(parent_pid, 4u, "parent-I.exe", "I_SYNTHETIC_TEXT",
      "C:/isolated/parent-I.exe", NULL, i, 150u, test_unix_ns_to_filetime(i)) == 0);
  assert(edr_pt_cache_mark_alive_generation(parent_pid, 150u,
      test_unix_ns_to_filetime(i), c + 100u) == 0);
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(r->parent_process_start_key == 150u);
  assert(!strcmp(r->parent_name, "parent-I.exe") && !strcmp(r->parent_path, "C:/isolated/parent-I.exe"));
  assert(!strcmp(r->parent_cmdline, "I_SYNTHETIC_TEXT"));
  assert(!strcmp(r->parent_resolution_source, "process_tree_cache_verified"));
  assert(!strcmp(r->parent_resolution_status, "RESOLVED"));
  edr_local_evidence_cache_record_behavior(r);

  /* auditd can report the same image, PID and PPID as a managed eBPF exec
   * but lacks the kernel lifetime tuple. Its own arguments remain usable. */
  assert(edr_pt_cache_put_generation(child_pid, parent_pid, r->process_name, NULL,
      r->exe_path, NULL, c, 200u, test_unix_ns_to_filetime(c)) == 0);
  EdrBehaviorRecord *audit = malloc(sizeof(*audit)); assert(audit);
  *audit = *r;
  edr_behavior_clear_parent_context(audit);
  audit->process_start_key = audit->process_creation_filetime_100ns = 0;
  strcpy(audit->cmdline, "curl --version");
  edr_local_evidence_cache_enrich_behavior(audit);
  assert(!audit->parent_name[0] && !audit->parent_path[0] && !audit->parent_cmdline[0]);
  assert(!strcmp(audit->cmdline, "curl --version"));
  free(audit);

  /* A retained proved tuple can be observed after the short PTC is evicted;
   * neither its source nor the next sparse exact-child event lose the edge. */
  edr_pt_cache_shutdown(); edr_pt_cache_init();
  edr_local_evidence_cache_observe_process(r);
  edr_behavior_clear_parent_context(r); r->type = EDR_EVENT_FILE_WRITE;
  r->event_time_ns = (int64_t)(c + 1000u);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(r->parent_process_start_key == 150u && !strcmp(r->parent_cmdline, "I_SYNTHETIC_TEXT"));
  assert(!strcmp(r->parent_resolution_source, "process_tree_cache_verified"));

  /* A late contradictory StartKey for the exact same parent birth invalidates
   * the retained text proof. Cache disappearance must not clear this conflict. */
  assert(edr_pt_cache_put_generation(parent_pid, 4u, "parent-I.exe", "I_SYNTHETIC_TEXT",
      "C:/isolated/parent-I.exe", NULL, i, 150u, test_unix_ns_to_filetime(i)) == 0);
  assert(edr_pt_cache_mark_alive_generation(parent_pid, 150u,
      test_unix_ns_to_filetime(i), c + 100u) == 0);
  assert(edr_pt_cache_put_generation(parent_pid, 4u, "parent-X.exe", "X_SYNTHETIC_TEXT",
      "C:/isolated/parent-X.exe", NULL, i, 151u, test_unix_ns_to_filetime(i)) == 0);
  edr_behavior_clear_parent_context(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(r->ppid == parent_pid && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  assert(!r->parent_process_start_key && !r->parent_name[0] && !r->parent_path[0] && !r->parent_cmdline[0]);
  assert(!strcmp(r->parent_resolution_source, "parent_generation_conflict"));
  edr_pt_cache_shutdown(); edr_pt_cache_init();
  edr_behavior_clear_parent_context(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(!r->parent_name[0] && !r->parent_cmdline[0]);
  assert(!strcmp(r->parent_resolution_source, "parent_generation_conflict"));

  /* Two proved references for the same child disagree. Do not silently take
   * the cached name and the new record's command, and do not erase PPID. */
  r->parent_process_start_key = 100u;
  r->parent_process_creation_filetime_100ns = test_unix_ns_to_filetime(a);
  strcpy(r->parent_resolution_source, "live_parent_generation");
  edr_behavior_bind_parent_context(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(r->ppid == parent_pid && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  assert(!r->parent_process_start_key && !r->parent_name[0] && !r->parent_path[0] && !r->parent_cmdline[0]);
  assert(!strcmp(r->parent_resolution_source, "parent_generation_conflict"));
  edr_local_evidence_cache_enrich_behavior(r);
  assert(!r->parent_name[0] && !r->parent_cmdline[0]);
  assert(!strcmp(r->parent_resolution_source, "parent_generation_conflict"));
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
#if defined(EDR_HAVE_SQLITE)
  char birth_text[32], tree[8192];
  snprintf(birth_text, sizeof(birth_text), "%llu",
           (unsigned long long)test_unix_ns_to_filetime(i));
  sqlite_assert_process_parent_edge(db, r->endpoint_id, child_pid, "150", birth_text,
                                    "parent_generation_conflict", "", "");
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
  edr_pt_cache_init();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(edr_local_evidence_cache_process_tree_generation_json(
      child_pid, r->endpoint_id, r->process_start_key,
      r->process_creation_filetime_100ns, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "parent_generation_conflict") != NULL);
  assert(strstr(tree, "I_SYNTHETIC_TEXT") == NULL);
  edr_behavior_clear_parent_context(r);
  edr_local_evidence_cache_enrich_behavior(r);
  assert(!r->parent_name[0] && !r->parent_path[0] && !r->parent_cmdline[0]);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db);
#else
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
#endif
  free(r);
}

static void test_grandparent_cache_requires_verified_lifecycle_parent_edge(void) {
  const uint32_t grandparent_pid = 96310u;
  const uint32_t parent_pid = 96311u;
  const uint32_t child_pid = 96312u;
  const uint64_t grandparent_birth = UINT64_C(1779340100000000000);
  const uint64_t parent_birth = grandparent_birth + UINT64_C(100000000);
  const uint64_t child_birth = parent_birth + UINT64_C(100000000);
  EdrBehaviorRecord *child = (EdrBehaviorRecord *)calloc(1u, sizeof(*child));
  EdrBehaviorRecord *event = (EdrBehaviorRecord *)calloc(1u, sizeof(*event));
  assert(child != NULL && event != NULL);
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(
             grandparent_pid, 4u, "grandparent-a.exe", "grandparent-a",
             "C:\\Trusted\\grandparent-a.exe", "System", grandparent_birth,
             UINT64_C(0x96310), test_unix_ns_to_filetime(grandparent_birth)) == 0);
  assert(edr_pt_cache_put_generation(
             parent_pid, grandparent_pid, "parent-a.exe", "parent-a",
             "C:\\Trusted\\parent-a.exe", "grandparent-a.exe", parent_birth,
             UINT64_C(0x96311), test_unix_ns_to_filetime(parent_birth)) == 0);
  assert(edr_pt_cache_put_generation(
             child_pid, parent_pid, "child.exe", "child",
             "C:\\Trusted\\child.exe", "parent-a.exe", child_birth,
             UINT64_C(0x96312), test_unix_ns_to_filetime(child_birth)) == 0);
  /* The exact parent was checked alive after the immutable child birth. */
  assert(edr_pt_cache_mark_alive_generation(parent_pid, UINT64_C(0x96311),
      test_unix_ns_to_filetime(parent_birth), child_birth + 1u) == 0);

  init_record(child, EDR_EVENT_PROCESS_CREATE);
  child->pid = child_pid;
  child->ppid = parent_pid;
  child->event_time_ns = (int64_t)(child_birth + 1u);
  child->process_start_key = UINT64_C(0x96312);
  child->process_creation_filetime_100ns =
      test_unix_ns_to_filetime(child_birth);
  snprintf(child->endpoint_id, sizeof(child->endpoint_id), "ep-grandparent");
  snprintf(child->process_name, sizeof(child->process_name), "child.exe");
  snprintf(child->exe_path, sizeof(child->exe_path),
           "C:\\Trusted\\child.exe");
  child->grandparent_pid = grandparent_pid;
  snprintf(child->grandparent_name, sizeof(child->grandparent_name),
           "grandparent-a.exe");
  snprintf(child->grandparent_path, sizeof(child->grandparent_path),
           "C:\\Trusted\\grandparent-a.exe");
  edr_local_evidence_cache_observe_process(child);

  /* Reuse the numeric parent PID after the immutable child birth.  Enrichment
   * must retain the grandparent captured with parent generation A. */
  assert(edr_pt_cache_mark_exit_generation(
             parent_pid, UINT64_C(0x96311), child_birth + UINT64_C(100000000)) == 0);
  assert(edr_pt_cache_put_generation(
             parent_pid, 999u, "parent-b.exe", "parent-b",
             "C:\\Reused\\parent-b.exe", "other.exe",
             child_birth + UINT64_C(200000000), UINT64_C(0x96321),
             test_unix_ns_to_filetime(child_birth + UINT64_C(200000000))) == 0);

  init_record(event, EDR_EVENT_FILE_WRITE);
  event->pid = child_pid;
  event->ppid = parent_pid;
  event->event_time_ns = (int64_t)(child_birth + UINT64_C(300000000));
  event->process_start_key = UINT64_C(0x96312);
  event->process_creation_filetime_100ns =
      test_unix_ns_to_filetime(child_birth);
  snprintf(event->endpoint_id, sizeof(event->endpoint_id), "ep-grandparent");
  edr_local_evidence_cache_enrich_behavior(event);
  assert(event->grandparent_pid == grandparent_pid);
  assert(strcmp(event->grandparent_name, "grandparent-a.exe") == 0);
  assert(strcmp(event->grandparent_path,
                "C:\\Trusted\\grandparent-a.exe") == 0);
  assert(strstr(event->grandparent_path, "Reused") == NULL);

  edr_behavior_record_init(event);
  event->type = EDR_EVENT_FILE_WRITE;
  event->pid = child_pid;
  event->ppid = parent_pid;
  event->event_time_ns = (int64_t)(child_birth + UINT64_C(300000001));
  event->process_start_key = UINT64_C(0x96399);
  event->process_creation_filetime_100ns =
      test_unix_ns_to_filetime(child_birth + UINT64_C(1));
  snprintf(event->endpoint_id, sizeof(event->endpoint_id), "ep-grandparent");
  edr_local_evidence_cache_enrich_behavior(event);
  assert(event->grandparent_pid == 0u);
  assert(!event->grandparent_name[0] && !event->grandparent_path[0]);

  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
  free(event);
  free(child);
}

/* Exact field values captured from WIN-FAC3AC1PS5O.  The child was first
 * saw an older still-open generation of PID 3404; it stays unbound until the
 * real parent lifetime is verified. A later same-generation observation used
 * to move its birth beyond the child. Repair binds the whole edge, while
 * a subsequent PID reuse must not move it again. */
static void test_parent_edge_repairs_late_real_generation_at_child_birth(void) {
  const uint32_t parent_pid = 3404u;
  const uint32_t child_pid = 6316u;
  const uint64_t old_parent_key = UINT64_C(11540474045138450);
  const uint64_t old_parent_creation = UINT64_C(134337831008307727);
  const uint64_t real_parent_key = UINT64_C(11540474045138506);
  const uint64_t real_parent_creation = UINT64_C(134337835417985964);
  const uint64_t child_key = UINT64_C(11540474045138508);
  const uint64_t child_creation = UINT64_C(134337835418663457);
  const uint64_t reused_parent_key = UINT64_C(11540474045138606);
  const uint64_t reused_parent_creation = child_creation + UINT64_C(100000000);
  const uint64_t old_birth = test_filetime_unix_ns(old_parent_creation);
  const uint64_t real_birth = test_filetime_unix_ns(real_parent_creation);
  const uint64_t child_birth = test_filetime_unix_ns(child_creation);
  const uint64_t reused_birth = test_filetime_unix_ns(reused_parent_creation);
  EdrBehaviorRecord child;
  EdrBehaviorRecord real_parent;
  EdrBehaviorRecord reused_parent;
  EdrBehaviorRecord sparse;
  char tree[8192];
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  /* Preserve the captured FILETIME tuples and sub-millisecond birth ordering.
   * A historical replay must not age out merely because CI runs a day later. */
  edr_local_evidence_cache_test_set_now_unix_ns(
      (int64_t)(child_birth + UINT64_C(30000000000)));
#endif
#if defined(EDR_HAVE_SQLITE)
  char db[512];
  assert(make_test_sqlite_path(db, sizeof(db)) == 0);
  cleanup_test_sqlite_path(db);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
#else
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
#endif

  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(
             parent_pid, 3228u, "gspawn-win64-helper.exe", "old-generation",
             "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
             "qemu-ga.exe", old_birth, old_parent_key,
             old_parent_creation) == 0);

  init_record(&child, EDR_EVENT_PROCESS_CREATE);
  child.pid = child_pid;
  child.ppid = parent_pid;
  child.event_time_ns = (int64_t)(child_birth + 1000000u);
  child.process_start_key = child_key;
  child.process_creation_filetime_100ns = child_creation;
  snprintf(child.endpoint_id, sizeof(child.endpoint_id), "ep-parent-edge-repair");
  snprintf(child.process_name, sizeof(child.process_name), "powershell.exe");
  snprintf(child.exe_path, sizeof(child.exe_path),
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(child.parent_name, sizeof(child.parent_name),
           "gspawn-win64-helper.exe");
  snprintf(child.parent_path, sizeof(child.parent_path),
           "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  snprintf(child.parent_cmdline, sizeof(child.parent_cmdline), "old-generation");
  edr_local_evidence_cache_observe_process(&child);
  child.priority = 3u;
  snprintf(child.detection_context,sizeof(child.detection_context),
           "{\"engine\":\"p0\",\"severity\":\"P0\"}");
  assert(edr_local_evidence_cache_is_candidate(&child));
  snprintf(child.event_id, sizeof(child.event_id), "parent-edge-child");
  edr_local_evidence_cache_record_behavior(&child);
  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "11540474045138450") == NULL);
#if defined(EDR_HAVE_SQLITE)
  sqlite_assert_process_parent_edge(
      db, child.endpoint_id, child_pid, "",
      "", "",
      "gspawn-win64-helper.exe",
      "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  sparse=child;
  sparse.pid=child_pid+1u;
  sparse.process_start_key++;
  sparse.process_creation_filetime_100ns++;
  strcpy(sparse.event_id,"parent-edge-second-child");
  edr_local_evidence_cache_observe_process(&sparse);
  edr_local_evidence_cache_record_behavior(&sparse);
  /* Abort the second child's repair after the first UPDATE. The observation
   * transaction must roll both back and remain retryable on another exact
   * parent observation. This exercises SELECT/UPDATE on the real connection. */
  {
    sqlite3 *fault_db=NULL;
    assert(sqlite3_open(db,&fault_db)==SQLITE_OK);
    assert(sqlite3_exec(fault_db,
        "CREATE TRIGGER fail_parent_repair BEFORE UPDATE OF parent_process_start_key ON process_cache "
        "WHEN NEW.pid=6317 AND NEW.parent_process_start_key='11540474045138506' "
        "BEGIN SELECT RAISE(ABORT,'parent repair regression fault'); END;",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(fault_db)==SQLITE_OK);
  }
#endif

  /* The real parent birth predates the child by 67.7493 ms, but its delivery
   * and same-generation metadata update occur after the child. */
  assert(edr_pt_cache_put_generation(
             parent_pid, 3228u, "gspawn-win64-helper.exe", "real-generation",
             "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
             "qemu-ga.exe", real_birth, real_parent_key,
             real_parent_creation) == 0);
  assert(edr_pt_cache_put_generation(
             parent_pid, 3228u, "gspawn-win64-helper.exe", "real-late-metadata",
             "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe",
             "qemu-ga.exe", child_birth + 2000000000u, real_parent_key,
             real_parent_creation) == 0);
  assert(edr_pt_cache_mark_alive_generation(parent_pid, real_parent_key,
      real_parent_creation, child_birth + 2000000000u) == 0);
  init_record(&real_parent, EDR_EVENT_PROCESS_CREATE);
  real_parent.pid = parent_pid;
  real_parent.ppid = 3228u;
  real_parent.event_time_ns = (int64_t)(child_birth + 2000000000u);
  real_parent.process_start_key = real_parent_key;
  real_parent.process_creation_filetime_100ns = real_parent_creation;
  snprintf(real_parent.endpoint_id, sizeof(real_parent.endpoint_id),
           "ep-parent-edge-repair");
  snprintf(real_parent.process_name, sizeof(real_parent.process_name),
           "gspawn-win64-helper.exe");
  snprintf(real_parent.exe_path, sizeof(real_parent.exe_path),
           "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  snprintf(real_parent.cmdline, sizeof(real_parent.cmdline),
           "real-late-metadata");
  edr_local_evidence_cache_observe_process(&real_parent);
#if defined(EDR_HAVE_SQLITE)
  {
    EdrEvidenceCacheStatus status;
    sqlite3 *fault_db=NULL;
    edr_local_evidence_cache_get_status(&status);
    assert(strstr(status.last_error,"durable child parent repair update failed"));
    sqlite_assert_process_parent_edge(db,child.endpoint_id,child_pid,
        "","","",
        "gspawn-win64-helper.exe","C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
    assert(sqlite3_open(db,&fault_db)==SQLITE_OK);
    assert(sqlite3_exec(fault_db,"DROP TRIGGER fail_parent_repair;",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(fault_db)==SQLITE_OK);
    edr_local_evidence_cache_observe_process(&real_parent);
    sqlite_assert_process_parent_edge(db,child.endpoint_id,child_pid+1u,
        "11540474045138506","134337835417985964","verified_late_child_birth_parent_snapshot",
        "gspawn-win64-helper.exe","C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  }
#endif
  assert(!edr_local_evidence_cache_is_candidate(&real_parent));
  snprintf(real_parent.event_id, sizeof(real_parent.event_id),
           "parent-edge-real-parent");
  edr_local_evidence_cache_record_behavior(&real_parent);

  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "11540474045138506") != NULL);
  assert(strstr(tree, "11540474045138450") == NULL);
#if defined(EDR_HAVE_SQLITE)
  edr_local_evidence_cache_close();
  sqlite_assert_process_parent_edge(
      db, child.endpoint_id, child_pid, "11540474045138506",
      "134337835417985964", "verified_late_child_birth_parent_snapshot",
      "gspawn-win64-helper.exe",
      "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "11540474045138506") != NULL);
  assert(strstr(tree, "11540474045138450") == NULL);
#endif

  init_record(&sparse, EDR_EVENT_FILE_WRITE);
  sparse.pid = child_pid;
  sparse.ppid = parent_pid;
  sparse.event_time_ns = (int64_t)(child_birth + 3000000000u);
  sparse.process_start_key = child_key;
  sparse.process_creation_filetime_100ns = child_creation;
  snprintf(sparse.endpoint_id, sizeof(sparse.endpoint_id), "ep-parent-edge-repair");
  snprintf(sparse.process_name, sizeof(sparse.process_name), "powershell.exe");
  edr_local_evidence_cache_observe_process(&sparse);
  edr_local_evidence_cache_enrich_behavior(&sparse);
  assert(strcmp(sparse.parent_name, "gspawn-win64-helper.exe") == 0);
  assert(strcmp(sparse.parent_path,
                "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe") == 0);
  assert(strcmp(sparse.parent_cmdline, "real-late-metadata") == 0);

  /* A replacement born after the child cannot become that child's parent,
   * even when a much later file event observes the replacement PID. */
  assert(edr_pt_cache_put_generation(
             parent_pid, 3228u, "reused-parent.exe", "reused-generation",
             "C:\\Reused\\parent.exe", "other.exe", reused_birth,
             reused_parent_key, reused_parent_creation) == 0);
  init_record(&reused_parent, EDR_EVENT_PROCESS_CREATE);
  reused_parent.pid = parent_pid;
  reused_parent.ppid = 3228u;
  reused_parent.event_time_ns = (int64_t)(reused_birth + 1000000u);
  reused_parent.process_start_key = reused_parent_key;
  reused_parent.process_creation_filetime_100ns = reused_parent_creation;
  snprintf(reused_parent.endpoint_id, sizeof(reused_parent.endpoint_id),
           "ep-parent-edge-repair");
  snprintf(reused_parent.process_name, sizeof(reused_parent.process_name),
           "reused-parent.exe");
  snprintf(reused_parent.exe_path, sizeof(reused_parent.exe_path),
           "C:\\Reused\\parent.exe");
  snprintf(reused_parent.cmdline, sizeof(reused_parent.cmdline),
           "reused-generation");
  edr_local_evidence_cache_observe_process(&reused_parent);
  assert(!edr_local_evidence_cache_is_candidate(&reused_parent));
  snprintf(reused_parent.event_id, sizeof(reused_parent.event_id),
           "parent-edge-reused-parent");
  edr_local_evidence_cache_record_behavior(&reused_parent);

  memset(&sparse.parent_name, 0, sizeof(sparse.parent_name));
  memset(&sparse.parent_path, 0, sizeof(sparse.parent_path));
  memset(&sparse.parent_cmdline, 0, sizeof(sparse.parent_cmdline));
  sparse.event_time_ns = (int64_t)(reused_birth + 2000000u);
  edr_local_evidence_cache_observe_process(&sparse);
  edr_local_evidence_cache_enrich_behavior(&sparse);
  assert(strcmp(sparse.parent_name, "gspawn-win64-helper.exe") == 0);
  assert(strcmp(sparse.parent_path,
                "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe") == 0);
  assert(strcmp(sparse.parent_cmdline, "real-late-metadata") == 0);
  assert(strstr(sparse.parent_path, "Reused") == NULL);
  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "11540474045138506") != NULL);
  assert(strstr(tree, "11540474045138606") == NULL);

#if defined(EDR_HAVE_SQLITE)
  /* Evict short-lived process-tree history explicitly. The sparse update
   * must preserve the durable repaired edge and its provenance, not claim a
   * fresh snapshot or depend on wall-clock grace for the captured times. */
  edr_pt_cache_shutdown();
  edr_pt_cache_init();
  sparse.priority = 3u;
  snprintf(sparse.detection_context,sizeof(sparse.detection_context),
           "{\"engine\":\"p0\",\"severity\":\"P0\"}");
  assert(edr_local_evidence_cache_is_candidate(&sparse));
  snprintf(sparse.event_id, sizeof(sparse.event_id),
           "parent-edge-sparse-after-reuse");
  edr_local_evidence_cache_record_behavior(&sparse);
  edr_local_evidence_cache_close();
  sqlite_assert_process_parent_edge(
      db, child.endpoint_id, child_pid, "11540474045138506",
      "134337835417985964", "verified_child_birth_parent_snapshot",
      "gspawn-win64-helper.exe",
      "C:\\Program Files\\Qemu-ga\\gspawn-win64-helper.exe");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == 0);
  assert(strstr(tree, "11540474045138506") != NULL);
  /* The same durable data must really expire after 24 hours. Do not disable
   * maintenance or increase retention just to preserve this replay fixture. */
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(
      (int64_t)(child_birth + UINT64_C(25) * 3600u * UINT64_C(1000000000)));
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert(sqlite_table_count(db, "process_cache") == 0u);
  assert(edr_local_evidence_cache_process_tree_json(
             child_pid, child.endpoint_id, tree, sizeof(tree)) == -2);
#endif
#endif

  edr_pt_cache_shutdown();
  edr_local_evidence_cache_close();
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  edr_local_evidence_cache_test_set_now_unix_ns(0);
#endif
#if defined(EDR_HAVE_SQLITE)
  cleanup_test_sqlite_path(db);
#endif
}


static void test_rtq_signed_scope_and_legacy_aliases(void) {
#if defined(EDR_HAVE_SQLITE)
  char db[640],out[16384];assert(make_test_sqlite_path(db,sizeof(db))==0);
  assert(edr_local_evidence_cache_open(db,8u,24u)==0);
  EdrBehaviorRecord r;init_record(&r,EDR_EVENT_NET_CONNECT);
  struct timespec ts;assert(timespec_get(&ts,TIME_UTC)==TIME_UTC);
  r.event_time_ns=(int64_t)ts.tv_sec*INT64_C(1000000000)+ts.tv_nsec;
  r.pid=8171;r.priority=3;set_record_generation(&r,8171);
  snprintf(r.endpoint_id,sizeof(r.endpoint_id),"scope-endpoint");
  snprintf(r.event_id,sizeof(r.event_id),"scope-event");
  snprintf(r.process_name,sizeof(r.process_name),"scope-tool.exe");
  snprintf(r.exe_path,sizeof(r.exe_path),"C:/Scope/tool.exe");
  snprintf(r.cmdline,sizeof(r.cmdline),"scope-tool --bounded");
  snprintf(r.net_dst,sizeof(r.net_dst),"192.0.2.71");r.net_dport=445;
  edr_local_evidence_cache_record_behavior(&r);
  const char *queries[]={
    "{\"event_type\":\"network\",\"process_name\":\"scope-tool\",\"process_path\":\"C:/Scope/\",\"process_cmdline\":\"--bounded\",\"remote_port\":445,\"limit\":1000,\"time_window_s\":604800}",
    "{\"type\":\"network\",\"process_name_contains\":\"scope-tool\",\"cmdline_contains\":\"--bounded\",\"remote_port\":445}",
    "{\"event_type\":\"network\",\"type\":\"network\",\"process_name\":\"scope-tool\",\"process_name_contains\":\"scope-tool\"}"};
  for(size_t i=0;i<sizeof(queries)/sizeof(queries[0]);i++) {
    assert(edr_local_evidence_cache_query_json(queries[i],out,sizeof(out))==0);
    cJSON *root=cJSON_Parse(out);assert(root);const cJSON *rows=cJSON_GetObjectItemCaseSensitive(root,"rows");
    assert(cJSON_IsArray(rows)&&cJSON_GetArraySize(rows)>0);
    assert(strstr(out,"192.0.2.71")&&strstr(out,"445"));cJSON_Delete(root);
  }
  const char *miss[]={"{\"process_path\":\"C:/Other/\"}","{\"remote_port\":3389}","{\"event_type\":\"file\"}"};
  for(size_t i=0;i<sizeof(miss)/sizeof(miss[0]);i++) {
    assert(edr_local_evidence_cache_query_json(miss[i],out,sizeof(out))==0);
    cJSON *root=cJSON_Parse(out);assert(root);assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(root,"rows"))==0);cJSON_Delete(root);
  }
  const char *invalid[]={"{\"process_name\":\"a\",\"process_name_contains\":\"b\"}","{\"event_type\":\"network\",\"type\":\"file\"}","{\"limit\":1001}","{\"remote_port\":\"445\"}","{\"process_path\":\"x\",\"process_path\":\"y\"}"};
  for(size_t i=0;i<sizeof(invalid)/sizeof(invalid[0]);i++)assert(edr_local_evidence_cache_query_json(invalid[i],out,sizeof(out))!=0);
  edr_local_evidence_cache_close();cleanup_test_sqlite_path(db);
  puts("PASS: production cache applies canonical signed scope, aliases, path/port, retained limits, and rejects conflicts");
#endif
}

static void test_file_sha256_query_uses_file_evidence_cache(void) {
#if defined(EDR_HAVE_SQLITE)
  const char *db = "rtq_file_hash_cache_test.sqlite";
  const char *hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
  const char *miss = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  (void)remove(db);
  (void)remove("rtq_file_hash_cache_test.sqlite-wal");
  (void)remove("rtq_file_hash_cache_test.sqlite-shm");
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);

  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.pid = 5151u;
  r.priority = 3u;
  snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-hash-1");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Users\\Public\\dropper.exe");
  snprintf(r.exe_hash, sizeof(r.exe_hash), "%s", hash);
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"priority\":\"P1\"}");
  edr_local_evidence_cache_record_behavior(&r);

  char rows[4096];
  uint32_t returned = 0;
  uint32_t scanned = 0;
  int truncated = 0;
  assert(edr_local_evidence_cache_query_file_hash_json(hash, "", ".exe", 10u, rows,
                                                        sizeof(rows), &returned, &scanned,
                                                        &truncated) == 0);
  assert(truncated == 0);
  assert(returned == 1u);
  assert(scanned >= 1u);
  assert(strstr(rows, "\"source\":\"file_evidence\"") != NULL);
  assert(strstr(rows, "\"cache_hit\":true") != NULL);
  assert(strstr(rows, "dropper.exe") != NULL);
  assert(strstr(rows, hash) != NULL);

  char tiny_rows[96];
  returned = 99u;
  scanned = 0u;
  truncated = 0;
  assert(edr_local_evidence_cache_query_file_hash_json(hash, "", ".exe", 10u, tiny_rows,
                                                        sizeof(tiny_rows), &returned, &scanned,
                                                        &truncated) == 0);
  assert(truncated == 1);
  assert(returned == 0u);
  assert(strcmp(tiny_rows, "[]") == 0);

  returned = 99u;
  scanned = 99u;
  truncated = 0;
  assert(edr_local_evidence_cache_query_file_hash_json(miss, "", ".exe", 10u, rows,
                                                        sizeof(rows), &returned, &scanned,
                                                        &truncated) == 0);
  assert(returned == 0u);
  assert(strcmp(rows, "[]") == 0);

  char qout[8192];
  char payload[256];
  snprintf(payload, sizeof(payload), "{\"file_sha256\":\"%s\",\"file_ext\":\".exe\"}", hash);
  assert(edr_local_evidence_cache_query_json(payload, qout, sizeof(qout)) == 0);
  assert(strstr(qout, "\"rows_returned\":1") != NULL);
  assert(strstr(qout, "\"source\":\"file_evidence\"") != NULL);

  snprintf(payload, sizeof(payload), "{\"file_sha256\":\"%s\",\"file_ext\":\".dll\"}", hash);
  assert(edr_local_evidence_cache_query_json(payload, qout, sizeof(qout)) == 0);
  assert(strstr(qout, "\"rows_returned\":0") != NULL);

  edr_local_evidence_cache_close();
  (void)remove(db);
  (void)remove("rtq_file_hash_cache_test.sqlite-wal");
  (void)remove("rtq_file_hash_cache_test.sqlite-shm");
#endif
}

#if defined(EDR_HAVE_SQLITE)
static void test_candidate_structured_evidence_and_durable_identity(void) {
  const char *db_path = "local_evidence_cache_structured_evidence.sqlite";
  const char *hash =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  struct timespec ts;
  EdrBehaviorRecord r;
  EdrBehaviorRecord lower_identity;
  EdrBehaviorRecord reused_pid;
  sqlite3 *db = NULL;
  sqlite3_stmt *stmt = NULL;
  char candidate_id[160];
  char manifest_raw[16384];
  char process_tree[8192];
  cJSON *manifest = NULL;
  cJSON *command = NULL;
  cJSON *identity = NULL;
  cJSON *artifact = NULL;
  cJSON *signature = NULL;

  cleanup_test_sqlite_path(db_path);
  assert(edr_local_evidence_cache_open(db_path, 8u, 24u) == 0);
  init_record(&r, EDR_EVENT_PROCESS_CREATE);
  r.priority = 3u;
  r.pid = 75201u;
  r.ppid = 400u;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  r.event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(&r, UINT64_C(0x75201));
  snprintf(r.event_id, sizeof(r.event_id), "structured-evidence-source");
  snprintf(r.endpoint_id, sizeof(r.endpoint_id), "ep-structured-evidence");
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.exe_path, sizeof(r.exe_path),
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline),
           "powershell.exe -NoProfile -File \"C:\\Ops\\Maintenance Script.ps1\"");
  snprintf(r.exe_hash, sizeof(r.exe_hash), "%s", hash);
  snprintf(r.username, sizeof(r.username), "operator");
  snprintf(r.domain, sizeof(r.domain), "CONTOSO");
  snprintf(r.user_sid, sizeof(r.user_sid), "S-1-5-21-1000");
  snprintf(r.logon_id, sizeof(r.logon_id), "0x1234");
  snprintf(r.identity_source, sizeof(r.identity_source), "target_4688");
  snprintf(r.identity_quality, sizeof(r.identity_quality), "target_4688");
  snprintf(r.process_generation_source, sizeof(r.process_generation_source),
           "target_live_telemetry");
  snprintf(r.source_completeness, sizeof(r.source_completeness), "COMPLETE");
  snprintf(r.detection_context, sizeof(r.detection_context),
           "{\"priority\":\"P0\",\"evidence\":{\"signature\":{"
           "\"status\":\"verified\",\"signer\":\"Contoso Code Signing\","
           "\"thumbprint\":\"ABCD\"}}}");
  edr_local_evidence_cache_record_behavior(&r);
  lower_identity = r;
  lower_identity.event_time_ns++;
  snprintf(lower_identity.event_id, sizeof(lower_identity.event_id),
           "structured-evidence-lower-identity-source");
  snprintf(lower_identity.username, sizeof(lower_identity.username), "creator");
  snprintf(lower_identity.user_sid, sizeof(lower_identity.user_sid),
           "S-1-5-21-9999");
  snprintf(lower_identity.identity_source,
           sizeof(lower_identity.identity_source), "creator_fallback");
  snprintf(lower_identity.identity_quality,
           sizeof(lower_identity.identity_quality), "creator_fallback");
  edr_local_evidence_cache_record_behavior(&lower_identity);
  edr_local_evidence_cache_close();

  sqlite_candidate_id_for_source_event(db_path, r.event_id, candidate_id,
                                       sizeof(candidate_id));
  sqlite_bundle_manifest_for_source_event(db_path, r.event_id, manifest_raw,
                                          sizeof(manifest_raw));
  manifest = cJSON_Parse(manifest_raw);
  assert(manifest != NULL);
  command = cJSON_GetObjectItemCaseSensitive(manifest, "command");
  identity = cJSON_GetObjectItemCaseSensitive(manifest, "identity");
  artifact = cJSON_GetObjectItemCaseSensitive(manifest, "artifact");
  signature = cJSON_IsObject(artifact)
                  ? cJSON_GetObjectItemCaseSensitive(artifact, "signature")
                  : NULL;
  assert(cJSON_IsObject(command) && cJSON_IsObject(identity) &&
         cJSON_IsObject(artifact) && cJSON_IsObject(signature));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(
      command, "normalized_truncated")));
  assert(strcmp(cJSON_GetObjectItemCaseSensitive(command, "script_path")->valuestring,
                "C:\\Ops\\Maintenance Script.ps1") == 0);
  assert(strstr(cJSON_GetObjectItemCaseSensitive(command, "normalized")->valuestring,
                "-file c:/ops/maintenance script.ps1") != NULL);
  assert(strcmp(cJSON_GetObjectItemCaseSensitive(identity, "user_sid")->valuestring,
                "S-1-5-21-1000") == 0);
  assert(strcmp(cJSON_GetObjectItemCaseSensitive(artifact, "sha256")->valuestring,
                hash) == 0);
  assert(strcmp(cJSON_GetObjectItemCaseSensitive(signature, "status")->valuestring,
                "verified") == 0);
  cJSON_Delete(manifest);

  assert(sqlite3_open_v2(db_path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(
             db,
             "SELECT normalized_command,script_path,exe_hash,username,user_sid,"
             "identity_source,identity_quality,normalized_command_truncated "
             "FROM p0_candidates WHERE candidate_id=?;",
             -1, &stmt, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(stmt, 1, candidate_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_step(stmt) == SQLITE_ROW);
  assert(strstr((const char *)sqlite3_column_text(stmt, 0),
                "-file c:/ops/maintenance script.ps1") != NULL);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 1),
                "C:\\Ops\\Maintenance Script.ps1") == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 2), hash) == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 3), "operator") == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 4), "S-1-5-21-1000") == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 5), "target_4688") == 0);
  assert(strcmp((const char *)sqlite3_column_text(stmt, 6), "target_4688") == 0);
  assert(sqlite3_column_int(stmt, 7) == 0);
  sqlite3_finalize(stmt);
  assert(sqlite3_close(db) == SQLITE_OK);

  assert(edr_local_evidence_cache_open(db_path, 8u, 24u) == 0);
  assert(edr_local_evidence_cache_process_tree_json(
             r.pid, r.endpoint_id, process_tree, sizeof(process_tree)) == 0);
  assert(strstr(process_tree, "\"username\":\"operator\"") != NULL);
  assert(strstr(process_tree, "\"user_sid\":\"S-1-5-21-1000\"") != NULL);
  assert(strstr(process_tree, "\"identity_quality\":\"target_4688\"") != NULL);
  assert(strstr(process_tree, hash) != NULL);

  /* A durable identity belongs to one process generation, not the numeric
   * PID. A newer generation with no identity must clear the old subject. */
  reused_pid = r;
  reused_pid.event_time_ns += 2;
  set_record_generation(&reused_pid, UINT64_C(0x75202));
  snprintf(reused_pid.event_id, sizeof(reused_pid.event_id),
           "structured-evidence-reused-pid");
  reused_pid.username[0] = '\0';
  reused_pid.domain[0] = '\0';
  reused_pid.user_sid[0] = '\0';
  reused_pid.logon_id[0] = '\0';
  reused_pid.identity_source[0] = '\0';
  reused_pid.identity_quality[0] = '\0';
  reused_pid.exe_hash[0] = '\0';
  edr_local_evidence_cache_record_behavior(&reused_pid);
  assert(edr_local_evidence_cache_process_tree_json(
             reused_pid.pid, reused_pid.endpoint_id, process_tree,
             sizeof(process_tree)) == 0);
  assert(strstr(process_tree, "\"process_start_key\":\"479746\"") != NULL);
  assert(strstr(process_tree, "operator") == NULL);
  assert(strstr(process_tree, "S-1-5-21-1000") == NULL);
  assert(strstr(process_tree, hash) == NULL);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(db_path);
}
#endif

static void test_retained_file_read_cached_actor(void) {
  /* 3.2.499 UTM: a benign script read had a path but zero generation, while
   * its process/create/write facts already carried the exact lifetime.
   * A keyless PID/time replay cannot independently prove its actor. */
  const uint64_t creation = UINT64_C(134339443092584333);
  const uint64_t birth = (creation - UINT64_C(116444736000000000)) * 100u;
  const uint64_t key = UINT64_C(11821949021852890);
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r));
  char command[1309];
  assert(r != NULL);
  memset(command, 'x', sizeof(command) - 1u);
  command[sizeof(command) - 1u] = '\0';
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(5012u, 100u, "powershell.exe", command,
             "C:\\Windows\\powershell.exe", "parent.exe", birth, key, creation) == 0);
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5012u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  r->evidence_revision = 7u;
  snprintf(r->image_path_raw, sizeof(r->image_path_raw), "%s", "\\Device\\old_actor.exe");
  snprintf(r->image_path_namespace, sizeof(r->image_path_namespace), "%s", "nt_device");
  snprintf(r->file_path, sizeof(r->file_path), "%s", "C:\\Temp\\script-fact.ps1");
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(!r->process_start_key && !r->file_actor_generation_validated);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 1);
  assert(r->process_start_key == key && r->process_creation_filetime_100ns == creation);
  assert(r->file_actor_generation_validated && strcmp(r->cmdline, command) == 0);
  assert(strcmp(r->file_path, "C:\\Temp\\script-fact.ps1") == 0);
  assert(strcmp(r->process_generation_source, "file_read_process_tree_cache_generation") == 0);
  assert(strcmp(r->image_path_raw, "C:\\Windows\\powershell.exe") == 0);
  assert(strcmp(r->image_path_namespace, "win32") == 0 && r->evidence_revision == 7u);
  assert(!r->collector_evidence_gate[0] && !r->username[0]);
  /* The actual record encoder must preserve the selected image tuple and the
   * Read's own revision. It must not borrow the process observation revision. */
  uint8_t wire[32768];
  static edr_v1_BehaviorEvent decoded;
  size_t wire_len = edr_behavior_record_encode_protobuf(r, wire, sizeof(wire));
  assert(wire_len);
  memset(&decoded, 0, sizeof(decoded));
  pb_istream_t stream = pb_istream_from_buffer(wire, wire_len);
  assert(pb_decode(&stream, edr_v1_BehaviorEvent_fields, &decoded));
  assert(decoded.evidence_revision == 7u && strcmp(decoded.image_path_namespace, "win32") == 0);
  assert(strcmp(decoded.image_path_raw, r->image_path_raw) == 0);
  assert(strcmp(decoded.image_path_canonical, r->image_path_canonical) == 0);

  /* 3.2.501 UTM: upstream populated a nonempty 1023-byte preview before
   * retention. Empty-only enrichment (even with a large destination) loses
   * the 1308-byte historical fact. */
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5012u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  memcpy(r->cmdline, command, 1023u);
  r->cmdline[1023] = '\0';
  snprintf(r->command_line_origin, sizeof(r->command_line_origin), "%s",
           "collector_pid_cache_preview");
  edr_behavior_mark_source_truncated(r, "source.cmdline");
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 1);
  assert(strcmp(r->cmdline, command) == 0);
  assert(!edr_behavior_source_field_truncated(r, "source.cmdline"));

  /* A cache miss or conflict is best effort, not an assertion that pauses P0. */
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5012u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  assert(p0_bind_file_read_cached_generation(r, key + 1u, 0u) == 0);
  assert(p0_bind_file_read_cached_generation(r, key, creation + 1u) == 0);
  assert(!r->image_path_namespace[0] && !r->evidence_revision);
  r->event_time_ns = (int64_t)(birth - 1u);
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  r->pid = 5013u;
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(!r->process_start_key && !r->collector_evidence_gate[0]);

  /* A selected but unclassified pathname cannot inherit a previous actor's
   * namespace, and generation enrichment cannot invent a missing revision. */
  assert(edr_pt_cache_put_generation(5016u, 100u, "reader.exe", "reader",
             "reader.exe", "parent.exe", birth, key + 4u, creation) == 0);
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5016u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  snprintf(r->image_path_namespace, sizeof(r->image_path_namespace), "%s", "win32");
  assert(p0_bind_file_read_cached_generation(r, key + 4u, creation) == 1);
  assert(strcmp(r->image_path_raw, "reader.exe") == 0);
  assert(!r->image_path_namespace[0] && !r->evidence_revision);

  /* The existing stricter rule for unidentified network actors is unchanged. */
  init_record(r, EDR_EVENT_NET_CONNECT);
  r->pid = 5016u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(p0_bind_file_read_cached_generation(r, key + 4u, creation) == 1);
  /* Preserve explicit command truncation and reject a clipped image path. */
  assert(edr_pt_cache_put_generation_with_provenance(
      5014u, 100u, "powershell.exe", command, "C:\\Windows\\powershell.exe",
      "parent.exe", birth, key + 2u, creation, EDR_PTC_SOURCE_TRUNC_CMDLINE) == 0);
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5014u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  assert(p0_bind_file_read_cached_generation(r, key + 2u, creation) == 1);
  assert(strstr(r->source_truncated_fields, "source.cmdline") != NULL);
  assert(edr_pt_cache_put_generation_with_provenance(
      5015u, 100u, "powershell.exe", command, "C:\\Windows\\powershell.exe",
      "parent.exe", birth, key + 3u, creation, EDR_PTC_SOURCE_TRUNC_EXE_PATH) == 0);
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 5015u;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(!r->process_start_key && !r->file_actor_generation_validated);
  edr_pt_cache_shutdown();
  free(r);
}

static void test_cached_actor_recovery_preserves_captured_identity(void) {
  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  const uint64_t now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
  const uint64_t birth = now / 100u * 100u - UINT64_C(2000000000);
  const uint64_t creation = birth / 100u + UINT64_C(116444736000000000);
  const uint64_t event = birth + UINT64_C(1000000000), key = UINT64_C(0xa9100);
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)), *before = calloc(1u, sizeof(*before));
  ProcessTreeEntry snapshot;
  assert(r && before);
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(99100u, 299u, "actor-A.exe", "A --fact",
      "C:\\actor-A.exe", "parent-A.exe", birth, key, creation) == 0);
  /* A missing A exit / B start leaves an old open interval. File events may
   * have no ETW key or image, but that absence is not proof they belong to A. */
  const EdrEventType types[] = {EDR_EVENT_FILE_READ, EDR_EVENT_FILE_WRITE};
  for (unsigned i = 0u; i < sizeof(types) / sizeof(types[0]); ++i) {
    init_record(r, types[i]); r->pid = 99100u; r->event_time_ns = (int64_t)event;
    r->kernel_file_activity = i != 0u;
    *before = *r;
    assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
    assert(memcmp(r, before, sizeof(*r)) == 0);
    strcpy(r->process_name, "actor-A.exe"); strcpy(r->exe_path, "C:\\actor-A.exe");
    *before = *r; /* Even the same image does not prove the process lifetime. */
    assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
    assert(memcmp(r, before, sizeof(*r)) == 0);
  }
  init_record(r, EDR_EVENT_FILE_READ); r->pid = 99100u; r->event_time_ns = (int64_t)event;
  r->process_creation_filetime_100ns = creation; *before = *r;
  assert(p0_bind_file_read_cached_generation(r, 0u, creation) == 0);
  assert(memcmp(r, before, sizeof(*r)) == 0);
  /* Do not overwrite a conflicting actor before checking its captured tuple,
   * selected image or name, and do not poison A's parent state on rejection. */
  for (unsigned i = 0u; i < 4u; ++i) {
    init_record(r, EDR_EVENT_FILE_READ); r->pid = 99100u; r->event_time_ns = (int64_t)event;
    r->ppid = 777u; r->parent_pid_state = EDR_PARENT_PID_KNOWN;
    if (i == 0u) {
      r->process_start_key = key + 1u; r->process_creation_filetime_100ns = creation + 1u;
    } else if (i == 1u) strcpy(r->image_path_canonical, "C:\\actor-B.exe");
    else if (i == 2u) strcpy(r->exe_path, "C:\\actor-B.exe");
    else strcpy(r->process_name, "actor-B.exe");
    *before = *r;
    assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
    assert(memcmp(r, before, sizeof(*r)) == 0);
    assert(edr_pt_cache_snapshot_generation_at(99100u, key, event, &snapshot) == 0);
    assert(snapshot.ppid == 299u && snapshot.parent_pid_state == EDR_PARENT_PID_KNOWN);
  }
  /* A previously validated same-handle tuple remains authority even if the
   * caller's original raw source tuple was empty. No PID-only fallback occurs. */
  init_record(r, EDR_EVENT_FILE_READ); r->pid = 99100u; r->event_time_ns = (int64_t)event;
  r->process_start_key = key + 1u; r->process_creation_filetime_100ns = creation + 1u;
  *before = *r;
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(memcmp(r, before, sizeof(*r)) == 0);
  r->process_start_key = key; r->process_creation_filetime_100ns = creation;
#ifdef _WIN32
  strcpy(r->image_path_canonical, "C:\\ACTOR-A.EXE"); strcpy(r->process_name, "ACTOR-A.EXE");
#else
  strcpy(r->image_path_canonical, "C:\\actor-A.exe"); strcpy(r->process_name, "actor-A.exe");
#endif
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 1);
  assert(r->ppid == 299u && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  /* A closed interval alone still cannot rule out a missed intermediate
   * lifetime. Its own exact source key permits recovery within exit bounds. */
  const uint64_t exit = birth + UINT64_C(1500000000);
  assert(edr_pt_cache_mark_exit_generation(99100u, key, exit) == 0);
  init_record(r, EDR_EVENT_FILE_READ); r->pid = 99100u; r->event_time_ns = (int64_t)event;
  *before = *r;
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(memcmp(r, before, sizeof(*r)) == 0);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 1);
  assert(r->ppid == 299u && r->file_actor_generation_validated);
  const EdrEventType network_types[] = {EDR_EVENT_NET_CONNECT, EDR_EVENT_NET_LISTEN};
  for (unsigned i = 0u; i < sizeof(network_types) / sizeof(network_types[0]); ++i) {
    init_record(r, network_types[i]); r->pid = 99100u; r->event_time_ns = (int64_t)event;
    *before = *r;
    assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
    assert(memcmp(r, before, sizeof(*r)) == 0);
    assert(p0_bind_file_read_cached_generation(r, key, creation) == 1);
    assert(r->ppid == 299u && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  }
  init_record(r, EDR_EVENT_FILE_READ); r->pid = 99100u; r->event_time_ns = (int64_t)(exit + 1u);
  *before = *r;
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
  assert(memcmp(r, before, sizeof(*r)) == 0);
  /* A later observed B birth closes A's interval without an actual A Exit.
   * A missed C lifetime in that interval must not inherit A's parent. */
  assert(edr_pt_cache_put_generation(99101u, 299u, "actor-A.exe", "A --fact",
      "C:\\actor-A.exe", NULL, birth, key + 2u, creation) == 0);
  assert(edr_pt_cache_put_generation(99101u, 888u, "actor-B.exe", "B --fact",
      "C:\\actor-B.exe", NULL, birth + UINT64_C(1200000000), key + 3u,
      creation + UINT64_C(12000000)) == 0);
  assert(edr_pt_cache_snapshot_generation_at(99101u, key + 2u, event, &snapshot) == 0);
  assert(snapshot.exit_time_ns == birth + UINT64_C(1200000000));
  init_record(r, EDR_EVENT_FILE_READ); r->pid = 99101u; r->event_time_ns = (int64_t)event;
  *before = *r;
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  assert(memcmp(r, before, sizeof(*r)) == 0);
  for (unsigned i = 0u; i < sizeof(network_types) / sizeof(network_types[0]); ++i) {
    init_record(r, network_types[i]); r->pid = 99101u; r->event_time_ns = (int64_t)event;
    *before = *r;
    assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
    assert(memcmp(r, before, sizeof(*r)) == 0);
    assert(p0_bind_file_read_cached_generation(r, key + 2u, creation) == 1);
    assert(r->ppid == 299u && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
  }
  edr_pt_cache_shutdown(); free(before); free(r);
}

static void test_delayed_file_actor_with_exact_start_key(void) {
  /* 3.2.519's short-reader sample had its source StartKey but reached the
   * server about 34 seconds after the read. Reproduce the candidate cache
   * mechanism, not the unobserved historical in-memory state: an entry is
   * retained, yet PID/time lookup expires 30 seconds after exit. */
  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  const uint64_t now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
  const uint64_t birth = now / 100u * 100u - EDR_PTC_EXIT_GRACE_NS - UINT64_C(10000000000);
  const uint64_t creation = birth / 100u + UINT64_C(116444736000000000);
  const uint64_t key = UINT64_C(15481123719090486);
  const uint64_t read_time = birth + UINT64_C(6000000000);
  const uint64_t exit_time = read_time + UINT64_C(2000000000);
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r));
  ProcessTreeEntry snapshot;
  assert(r != NULL);
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(1104u, 6464u, "reader.exe", "reader --marker",
             "C:\\test\\reader.exe", "parent.exe", birth, key, creation) == 0);
  assert(edr_pt_cache_mark_exit_generation(1104u, key, exit_time) == 0);
  assert(edr_pt_cache_snapshot(1104u, &snapshot) == 0);
  assert(snapshot.creation_filetime_100ns == creation);
  assert(edr_pt_cache_snapshot_at(1104u, read_time, &snapshot) == -2);
  assert(edr_pt_cache_snapshot_generation_at(1104u, 0u, read_time, &snapshot) == -1);
  assert(snapshot.pid == 0u);
  assert(edr_pt_cache_snapshot_generation_at(1104u, key, 0u, &snapshot) == -1);
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 1104u;
  r->event_time_ns = (int64_t)read_time;
  assert(p0_bind_file_read_cached_generation(r, key, 0u) == 1);
  assert(r->process_creation_filetime_100ns == creation);
  assert(r->file_actor_generation_validated);
  assert(strcmp(r->cmdline, "reader --marker") == 0);

  /* A current occupant cannot replace the actor of the delayed read. */
  assert(edr_pt_cache_put_generation(1104u, 7000u, "replacement.exe", "replacement",
             "C:\\test\\replacement.exe", "other.exe", birth + UINT64_C(9000000000),
             key + 1u, creation + UINT64_C(90000000)) == 0);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 1);
  assert(r->ppid == 6464u && r->process_start_key == key);
  assert(p0_bind_file_read_cached_generation(r, key + 1u, 0u) == 0);
  assert(p0_bind_file_read_cached_generation(r, key, creation + 1u) == 0);
  /* A true PID/time-only replay has no tuple captured by a prior bind. */
  r->process_start_key = r->process_creation_filetime_100ns = 0u;
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  r->event_time_ns = (int64_t)(birth - 1u);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
  r->event_time_ns = (int64_t)(exit_time + 1u);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
  r->event_time_ns = 0;
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
  r->event_time_ns = (int64_t)read_time;
  assert(edr_pt_cache_remove(1104u) == 0);
  assert(p0_bind_file_read_cached_generation(r, key, creation) == 0);
  edr_pt_cache_shutdown();
  free(r);
}

static void command_preview_roundtrip(EdrBehaviorRecord *record, EdrBehaviorRecord *decoded,
                                      EdrEventSlot *slot, uint64_t key, uint64_t birth) {
  memset(slot, 0, sizeof(*slot));
  slot->type = EDR_EVENT_FILE_READ;
  slot->timestamp_ns = birth + UINT64_C(1000000000);
  int n = snprintf((char *)slot->data, sizeof(slot->data),
                   "ETW1\nprov=kfile\npid=5102\nprocess_start_key=%llu\n"
                   "img=C:\\Windows\\powershell.exe\n"
                   "file=C:\\Temp\\script-fact.ps1\n", (unsigned long long)key);
  assert(n > 0 && (size_t)n < sizeof(slot->data));
  slot->size = (uint32_t)n + 1u;
  assert(edr_collector_slot_append_command(slot, record) == EDR_SLOT_KV_APPENDED);
  edr_behavior_from_slot(slot, decoded);
}

static void test_command_preview_to_durable_fact(void) {
  struct timespec now;
  assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  const uint64_t birth = ((uint64_t)now.tv_sec - 2u) * UINT64_C(1000000000);
  const uint64_t creation = UINT64_C(116444736000000000) + birth / 100u;
  const uint64_t key = UINT64_C(11821949021855555);
  EdrBehaviorRecord *source = calloc(1u, sizeof(*source));
  EdrBehaviorRecord *record = calloc(1u, sizeof(*record));
  EdrBehaviorRecord *decoded = calloc(1u, sizeof(*decoded));
  EdrProcessCommandPreview preview = {{0}, 0};
  EdrEventSlot slot;
  assert(source && record && decoded);
  edr_pt_cache_init();
  const size_t lengths[] = {1022u, 1023u, 1024u, 1308u, 3072u};
  for (size_t i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
    memset(source->cmdline, 'x', lengths[i]);
    source->cmdline[lengths[i]] = '\0';
    assert(edr_pt_cache_put_generation(5102u, 100u, "powershell.exe", source->cmdline,
        "C:\\Windows\\powershell.exe", "parent.exe", birth, key, creation) == 0);
    edr_process_command_preview_store(&preview, source);
    init_record(record, EDR_EVENT_FILE_READ);
    edr_process_command_preview_fill(&preview, record);
    command_preview_roundtrip(record, decoded, &slot, key, birth);
    assert(strcmp(decoded->command_line_origin, record->command_line_origin) == 0);
    assert(edr_behavior_source_field_truncated(decoded, "source.cmdline") ==
           (lengths[i] >= sizeof(preview.text)));
    assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
    assert(strcmp(decoded->cmdline, source->cmdline) == 0);
    assert(!edr_behavior_source_field_truncated(decoded, "source.cmdline"));
    assert(!decoded->username[0]);
  }

  /* Mid-codepoint cutoff must remain valid UTF-8, not a broken JSON string. */
  memcpy(source->cmdline + 1022u, "\xe4\xb8\xad", 3u);
  source->cmdline[1308u] = '\0';
  assert(edr_pt_cache_put_generation(5102u, 100u, "powershell.exe", source->cmdline,
      "C:\\Windows\\powershell.exe", "parent.exe", birth, key, creation) == 0);
  edr_process_command_preview_store(&preview, source);
  assert(strlen(preview.text) == 1022u && preview.truncated);
  init_record(record, EDR_EVENT_FILE_READ);
  edr_process_command_preview_fill(&preview, record);
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strcmp(decoded->cmdline, source->cmdline) == 0);

#if defined(EDR_HAVE_SQLITE)
  /* Reopen the real database: success in the in-memory record is not enough. */
  {
    char db[640];
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    assert(make_test_sqlite_path(db, sizeof(db)) == 0);
    assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
    edr_local_evidence_cache_record_behavior(decoded);
    edr_local_evidence_cache_close();
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(raw, "SELECT cmdline,source_truncated_fields FROM p0_candidates "
                                 "WHERE pid=5102", -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(strcmp((const char *)sqlite3_column_text(st, 0), source->cmdline) == 0);
    if (sqlite3_column_bytes(st, 1) != 0)
      fprintf(stderr, "command roundtrip durable truncations: %s\n", sqlite3_column_text(st, 1));
    assert(strcmp((const char *)sqlite3_column_text(st, 1), "") == 0);
    assert(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st);
    sqlite3_close(raw);
    cleanup_test_sqlite_path(db);
  }
#endif

  /* Never overwrite a different command, a direct nonempty observation, or
   * a record from a mismatched/reused PID lifetime. */
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  decoded->cmdline[0] = 'z';
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(decoded->cmdline[0] == 'z' && strlen(decoded->cmdline) == 1022u);
  assert(edr_behavior_source_field_truncated(decoded, "source.cmdline"));
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  snprintf(decoded->command_line_origin, sizeof(decoded->command_line_origin), "%s", "live_same_generation");
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strlen(decoded->cmdline) == 1022u);
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  decoded->command_line_origin[0] = '\0';
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strlen(decoded->cmdline) == 1022u);
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  assert(p0_bind_file_read_cached_generation(decoded, key + 1u, creation) == 0);
  assert(strlen(decoded->cmdline) == 1022u);
  assert(p0_bind_file_read_cached_generation(decoded, key, creation + 1u) == 0);
  decoded->pid++;
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 0);

  const char *remaining[] = {"source.parent_path", "source.list_overflow"};
  for (size_t i = 0; i < sizeof(remaining) / sizeof(remaining[0]); ++i) {
    command_preview_roundtrip(record, decoded, &slot, key, birth);
    edr_behavior_mark_source_truncated(decoded, remaining[i]);
    assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
    assert(strcmp(decoded->cmdline, source->cmdline) == 0);
    assert(strcmp(decoded->source_truncated_fields, remaining[i]) == 0);
    assert(strcmp(decoded->source_completeness, "TRUNCATED") == 0);
  }
  snprintf(record->source_completeness, sizeof(record->source_completeness), "%s", "NOT_EVALUABLE");
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strcmp(decoded->source_completeness, "NOT_EVALUABLE") == 0);

  /* A shorter historical value cannot downgrade the preview. */
  source->cmdline[512u] = '\0';
  assert(edr_pt_cache_put_generation(5102u, 100u, "powershell.exe", source->cmdline,
      "C:\\Windows\\powershell.exe", "parent.exe", birth, key, creation) == 0);
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strlen(decoded->cmdline) == 1022u);
  assert(edr_behavior_source_field_truncated(decoded, "source.cmdline"));
  source->cmdline[512u] = 'x';

  assert(edr_pt_cache_put_generation_with_provenance(5102u, 100u, "powershell.exe", source->cmdline,
      "C:\\Windows\\powershell.exe", "parent.exe", birth, key, creation,
      EDR_PTC_SOURCE_TRUNC_CMDLINE) == 0);
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  assert(p0_bind_file_read_cached_generation(decoded, key, creation) == 1);
  assert(strcmp(decoded->cmdline, source->cmdline) == 0);
  assert(edr_behavior_source_field_truncated(decoded, "source.cmdline"));
  /* A later verified live fact can finish a still-truncated history fact.
   * A failed/empty or conflicting query must not erase the retained prefix. */
  assert(p0_command_line_is_cached_preview(decoded));
  assert(p0_adopt_generation_command_fact(decoded, "", 0, "live_same_generation") == 0);
  assert(strcmp(decoded->cmdline, source->cmdline) == 0);
  source->cmdline[0] = 'z';
  assert(p0_adopt_generation_command_fact(decoded, source->cmdline, 0, "live_same_generation") == 0);
  source->cmdline[0] = 'x';
  assert(p0_adopt_generation_command_fact(decoded, source->cmdline, 0, "live_same_generation") == 1);
  assert(!edr_behavior_source_field_truncated(decoded, "source.cmdline"));
  assert(strcmp(decoded->command_line_origin, "live_same_generation") == 0);

  /* Propagate source truncation even when the cache itself has spare space. */
  strcpy(source->cmdline, "short-but-incomplete");
  edr_behavior_mark_source_truncated(source, "source.cmdline");
  edr_process_command_preview_store(&preview, source);
  assert(preview.truncated);
  strcpy(record->cmdline, "existing-direct-fact");
  edr_process_command_preview_fill(&preview, record);
  assert(strcmp(record->cmdline, "existing-direct-fact") == 0);

  /* At every slot capacity, either metadata and command both survive or
   * the preview is absent. Never a nonempty unlabelled truncated value. */
  init_record(record, EDR_EVENT_FILE_READ);
  edr_process_command_preview_fill(&preview, record);
  for (size_t available = 0u; available < 300u; ++available) {
    memset(&slot, 0, sizeof(slot));
    size_t used = sizeof(slot.data) - 1u - available;
    memcpy(slot.data, "ETW1\npadding=", 13u);
    memset(slot.data + 13u, 'x', used - 14u);
    slot.data[used - 1u] = '\n';
    slot.size = (uint32_t)used + 1u;
    EdrSlotKvResult result = edr_collector_slot_append_command(&slot, record);
    const char *raw = (const char *)slot.data;
    assert(slot.size <= sizeof(slot.data));
    if (strstr(raw, "\ncmd=")) {
      assert(result == EDR_SLOT_KV_APPENDED);
      assert(strstr(raw, "\nsource_truncated_fields=source.cmdline\n"));
      assert(strstr(raw, "\ncommand_line_origin=collector_pid_cache_preview\n"));
    } else assert(result == EDR_SLOT_KV_NO_SPACE);
  }

  /* Shared ETW1 writer remains fail-before-write for oversized values and
   * sanitizes line breaks instead of accepting injected metadata lines. */
  memset(&slot, 0, sizeof(slot));
  assert(edr_collector_slot_append_kv(&slot, "cmd", "a\ncmd=other\rb") == EDR_SLOT_KV_APPENDED);
  assert(strcmp((const char *)slot.data, "cmd=a cmd=other b\n") == 0);
  memset(source->cmdline, 'x', 2048u);
  source->cmdline[2048u] = '\0';
  assert(edr_collector_slot_append_kv(&slot, "cmd", source->cmdline) == EDR_SLOT_KV_APPENDED);
  uint32_t saved_size = slot.size;
  /* Remaining envelope capacity, not a second 2048-byte ceiling, is binding. */
  assert(edr_collector_slot_append_kv(&slot, "cmd", source->cmdline) == EDR_SLOT_KV_NO_SPACE);
  assert(slot.size == saved_size);
  char oversized[EDR_MAX_EVENT_PAYLOAD + 1u];
  memset(oversized, 'x', sizeof(oversized) - 1u);
  oversized[sizeof(oversized) - 1u] = '\0';
  assert(edr_collector_slot_append_kv(&slot, "cmd", oversized) == EDR_SLOT_KV_VALUE_TOO_LONG);
  assert(slot.size == saved_size);

  /* Do not guess a clipped origin or erase unrelated loss when repairing. */
  command_preview_roundtrip(record, decoded, &slot, key, birth);
  char invalid_origin[80];
  memset(invalid_origin, 'x', sizeof(invalid_origin) - 1u);
  invalid_origin[sizeof(invalid_origin) - 1u] = '\0';
  assert(edr_collector_slot_append_kv(&slot, "command_line_origin", invalid_origin) == EDR_SLOT_KV_APPENDED);
  edr_behavior_from_slot(&slot, decoded);
  assert(!decoded->command_line_origin[0]);
  assert(edr_behavior_source_field_truncated(decoded, "source.command_line_origin"));
  assert(edr_behavior_source_field_truncated(decoded, "source.cmdline"));
  edr_pt_cache_shutdown();
  free(source);
  free(record);
  free(decoded);
}

#if defined(EDR_HAVE_SQLITE)
static void assert_cached_command(const char *db, const EdrBehaviorRecord *r,
                                  const char *expected, const char *quality) {
  sqlite3 *raw = NULL;
  sqlite3_stmt *st = NULL;
  char tree[12000]; /* Actual do_rtr_process_tree response budget. */
  cJSON *document, *root, *command, *state;
  assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(raw,
      "SELECT cmdline,cmdline_truncated_fields FROM process_cache WHERE endpoint_id=? AND pid=?;",
      -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, r->endpoint_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 2, r->pid) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  assert(strcmp((const char *)sqlite3_column_text(st, 0), expected) == 0);
  if (strcmp(quality, "unknown") == 0) {
    assert(sqlite3_column_type(st, 1) == SQLITE_NULL);
  } else {
    const char *fields = (const char *)sqlite3_column_text(st, 1);
    assert(fields != NULL);
    assert((strcmp(quality, "complete") == 0) == (fields[0] == '\0'));
  }
  sqlite3_finalize(st);
  assert(sqlite3_close(raw) == SQLITE_OK);
  assert(edr_local_evidence_cache_process_tree_json(
      r->pid, r->endpoint_id, tree, sizeof(tree)) == 0);
  document = cJSON_Parse(tree);
  assert(document != NULL);
  root = cJSON_GetObjectItemCaseSensitive(document, "root");
  command = cJSON_GetObjectItemCaseSensitive(root, "cmdline");
  state = cJSON_GetObjectItemCaseSensitive(root, "cmdline_quality");
  assert(cJSON_IsString(command) && strcmp(command->valuestring, expected) == 0);
  assert(cJSON_IsString(state) && strcmp(state->valuestring, quality) == 0);
  if (strcmp(quality, "unknown") == 0) {
    cJSON *fields = cJSON_GetObjectItemCaseSensitive(root, "cmdline_truncated_fields");
    assert(cJSON_IsString(fields) && fields->valuestring[0] == '\0');
  }
  cJSON_Delete(document);
}

/* Fixed properties of the native 3.2.503 failure: same birth and StartKey,
 * a complete 3288-byte command followed by a 2047-byte enrichment preview.
 * Use the production writer and reopened RTQ consumer, not copied SQL. */
static void test_process_command_quality_survives_update_and_reopen(void) {
  char db[512], complete[3289], undersized_tree[80];
  struct timespec ts;
  EdrBehaviorRecord *r = (EdrBehaviorRecord *)calloc(1u, sizeof(*r));
  EdrBehaviorRecord *sparse = (EdrBehaviorRecord *)calloc(1u, sizeof(*sparse));
  assert(r && sparse && make_test_sqlite_path(db, sizeof(db)) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  edr_pt_cache_init();
  init_record(r, EDR_EVENT_PROCESS_CREATE);
  r->pid = 10084u; r->priority = 0u;
  r->event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  set_record_generation(r, UINT64_C(12384898975274622));
  strcpy(r->endpoint_id, "ep-command-quality");
  strcpy(r->tenant_id, "tenant-command-quality");
  /* Exercise durable candidate admission, independently of live rule matches. */
  strcpy(r->detection_context, "{\"severity\":\"P1\"}");
  strcpy(r->process_name, "probe.exe");
  strcpy(r->exe_path, "C:\\Windows\\Temp\\probe.exe");
  fill_text(complete, sizeof(complete), 3288u, 'a');
  memcpy(complete + 1600u, "\xE4\xB8\xAD\\\"\n", 6u);
  strcpy(r->cmdline, complete);
  strcpy(r->event_id, "full-command");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  r->event_time_ns++;
  r->cmdline[2047] = '\0';
  strcpy(r->event_id, "truncated-enrichment");
  strcpy(r->source_completeness, "ENRICHMENT_ONLY");
  strcpy(r->source_truncated_fields, "source.cmdline");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, complete, "complete");
  *sparse = *r;
  sparse->cmdline[0] = '\0'; sparse->source_truncated_fields[0] = '\0';
  sparse->source_completeness[0] = '\0';
  edr_local_evidence_cache_enrich_behavior(sparse);
  assert(strcmp(sparse->cmdline, complete) == 0);
  assert(!edr_behavior_source_field_truncated(sparse, "source.cmdline"));
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert_cached_command(db, r, complete, "complete");
  *sparse = *r;
  sparse->cmdline[0] = '\0';
  edr_local_evidence_cache_observe_process(sparse);
  assert_cached_command(db, r, complete, "complete");
  /* Restart + late weak observation must not put a weaker hot slot above SQL. */
  r->event_time_ns++;
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, complete, "complete");
  assert(sqlite_table_count(db, "p0_candidates") == 2u);
  {
    sqlite3 *raw = NULL;
    sqlite3_stmt *st = NULL;
    assert(sqlite3_open_v2(db, &raw, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(raw,
        "SELECT length(CAST(cmdline AS BLOB)),source_truncated_fields FROM p0_candidates ORDER BY length(cmdline);",
        -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 2047);
    assert(strcmp((const char *)sqlite3_column_text(st, 1), "source.cmdline") == 0);
    assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int(st, 0) == 3288);
    assert(strcmp((const char *)sqlite3_column_text(st, 1), "") == 0);
    assert(sqlite3_step(st) == SQLITE_DONE);
    sqlite3_finalize(st); assert(sqlite3_close(raw) == SQLITE_OK);
  }
  /* The caller's budget is unchanged; insufficient output is not JSON success. */
  assert(edr_local_evidence_cache_process_tree_json(
      r->pid, r->endpoint_id, undersized_tree, sizeof(undersized_tree)) == -3);
  assert(undersized_tree[0] == '\0');

  /* Reuse must reset both value and quality; a longer old command is no authority. */
  set_record_generation(r, UINT64_C(12384898975274623));
  r->event_time_ns++;
  strcpy(r->event_id, "new-generation-preview");
  strcpy(r->cmdline, "short-preview");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short-preview", "truncated");
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert_cached_command(db, r, "short-preview", "truncated");
  /* A compatible longer preview can improve an incomplete observation. */
  r->event_time_ns++; strcpy(r->event_id, "longer-preview");
  strcpy(r->cmdline, "short-preview-more");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short-preview-more", "truncated");
  r->event_time_ns++; strcpy(r->event_id, "shorter-preview");
  strcpy(r->cmdline, "short");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short-preview-more", "truncated");
  r->event_time_ns++; strcpy(r->event_id, "conflicting-preview");
  strcpy(r->cmdline, "unrelated-preview-is-even-longer");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short-preview-more", "truncated");
  /* Complete, even shorter, is not equivalent to an arbitrary longer preview. */
  r->event_time_ns++; strcpy(r->event_id, "complete-short-command");
  strcpy(r->cmdline, "short"); r->source_truncated_fields[0] = '\0';
  r->source_completeness[0] = '\0';
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short", "complete");
  r->event_time_ns++; strcpy(r->event_id, "ambiguous-field-overflow");
  strcpy(r->cmdline, "short-plus-unknown");
  strcpy(r->source_truncated_fields, "source.list_overflow");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "short", "complete");
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  assert_cached_command(db, r, "short", "complete");
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(db, 8u, 24u) == 0);
  r->event_time_ns++; strcpy(r->event_id, "other-tenant-preview");
  strcpy(r->tenant_id, "tenant-other");
  strcpy(r->cmdline, "other-preview");
  strcpy(r->source_truncated_fields, "source.cmdline");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "other-preview", "truncated");
  edr_local_evidence_cache_close();
  edr_pt_cache_shutdown();
  cleanup_test_sqlite_path(db);
  free(sparse); free(r);
}

static void test_legacy_command_quality_is_unknown_until_observed(void) {
  char db[512];
  sqlite3 *raw = NULL;
  EdrBehaviorRecord *r = (EdrBehaviorRecord *)calloc(1u, sizeof(*r));
  struct timespec ts;
  assert(r && make_test_sqlite_path(db, sizeof(db)) == 0);
  /* A real pre-column schema, with a generation-bound row: migration must
   * not manufacture complete quality from a NULL legacy marker. */
  assert(sqlite3_open(db, &raw) == SQLITE_OK);
  assert(sqlite3_exec(raw,
      "CREATE TABLE process_cache(endpoint_id TEXT NOT NULL,tenant_id TEXT,pid INTEGER NOT NULL,"
      "ppid INTEGER,name TEXT,path TEXT,cmdline TEXT,parent_name TEXT,parent_path TEXT,"
      "first_seen_ns INTEGER,last_seen_ns INTEGER,process_start_key TEXT,"
      "process_creation_filetime_100ns TEXT,PRIMARY KEY(endpoint_id,pid));"
      "INSERT INTO process_cache(endpoint_id,tenant_id,pid,cmdline,process_start_key,process_creation_filetime_100ns) "
      "VALUES('ep-legacy-command','tenant-legacy',10084,'legacy-preview','12','133700000000000012');",
      NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(raw) == SQLITE_OK);
  init_record(r, EDR_EVENT_PROCESS_CREATE);
  r->pid = 10084u; set_record_generation(r, 12u);
  strcpy(r->endpoint_id, "ep-legacy-command"); strcpy(r->tenant_id, "tenant-legacy");
  for (unsigned i = 0u; i < 2u; i++) {
    assert(test_open_legacy_context(db, 8u, 24u) == 0);
    assert_cached_command(db, r, "legacy-preview", "unknown");
    edr_local_evidence_cache_close();
  }
  assert(test_open_legacy_context(db, 8u, 24u) == 0);
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  r->event_time_ns = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  strcpy(r->detection_context, "{\"severity\":\"P1\"}");
  strcpy(r->event_id, "unknown-cache-roundtrip");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_enrich_behavior(r);
  /* Unknown legacy text remains queryable, but cannot turn into a new source
   * fact or be falsely declared truncated merely by a cache roundtrip. */
  assert(r->cmdline[0] == '\0');
  assert(r->source_truncated_fields[0] == '\0');
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "legacy-preview", "unknown");
  strcpy(r->cmdline, "complete-replacement");
  r->source_truncated_fields[0] = '\0';
  strcpy(r->event_id, "complete-legacy-upgrade");
  strcpy(r->detection_context, "{\"severity\":\"P1\"}");
  edr_local_evidence_cache_observe_process(r);
  edr_local_evidence_cache_record_behavior(r);
  assert_cached_command(db, r, "complete-replacement", "complete");
  edr_local_evidence_cache_close();
  assert(test_open_legacy_context(db, 8u, 24u) == 0);
  assert_cached_command(db, r, "complete-replacement", "complete");
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(db); free(r);
}
#endif


#if defined(EDR_HAVE_SQLITE)
static void compact_exec(sqlite3 *db, const char *sql) {
  char *error = NULL;
  int rc = sqlite3_exec(db, sql, NULL, NULL, &error);
  if (rc != SQLITE_OK) fprintf(stderr, "compact fixture SQL failed: %s\n", error ? error : "unknown");
  sqlite3_free(error);
  assert(rc == SQLITE_OK);
}

static int check_rtq_candidate_scan(const char *payload, int scanned, int returned,
                                      int partial, const char *process_name) {
  char out[12000];
  assert(edr_local_evidence_cache_query_json(payload, out, sizeof(out)) == 0);
  cJSON *root = cJSON_Parse(out);
  assert(root);
  const cJSON *flag = cJSON_GetObjectItemCaseSensitive(root, "partial");
  assert(cJSON_GetObjectItemCaseSensitive(root, "rows_scanned")->valueint == scanned);
  assert(cJSON_GetObjectItemCaseSensitive(root, "rows_returned")->valueint == returned);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(root, "rows");
  assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) == returned);
  if (process_name) assert(strstr(out, process_name));
  printf("RTQ candidate coverage: scanned=%d returned=%d partial=%d (expected %d)\n",
         scanned, returned, cJSON_IsTrue(flag), partial);
  fflush(stdout);
  int flag_matches = partial ? cJSON_IsTrue(flag) : cJSON_IsFalse(flag);
  cJSON_Delete(root);
  return flag_matches;
}

static void test_rtq_candidate_scan_coverage(void) {
  const char *bounded = "{\"limit\":10,\"process_name\":\"scan-target.exe\"}";
  char path[640];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  struct timespec ts;
  assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t now = (int64_t)ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
  char *sql = sqlite3_mprintf(
      "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<320) "
      "INSERT INTO p0_candidates(candidate_id,event_time_ns,process_name) "
      "SELECT 'scan-'||x,%lld+x,'scan-noise.exe' FROM n WHERE x<300;", (long long)now);
  assert(sql);
  compact_exec(db, sql);
  sqlite3_free(sql);
  int coverage_ok = check_rtq_candidate_scan(bounded, 299, 0, 0, NULL);

  sql = sqlite3_mprintf(
      "INSERT INTO p0_candidates(candidate_id,event_time_ns,process_name) "
      "VALUES('scan-300',%lld+300,'scan-noise.exe');", (long long)now);
  assert(sql);
  compact_exec(db, sql);
  sqlite3_free(sql);
  coverage_ok &= check_rtq_candidate_scan(bounded, 300, 0, 1, NULL);

  sql = sqlite3_mprintf(
      "WITH RECURSIVE n(x) AS (VALUES(301) UNION ALL SELECT x+1 FROM n WHERE x<320) "
      "INSERT INTO p0_candidates(candidate_id,event_time_ns,process_name) "
      "SELECT 'scan-'||x,%lld+x,'scan-noise.exe' FROM n "
      "UNION ALL SELECT 'scan-target',%lld,'scan-target.exe';",
      (long long)now, (long long)now);
  assert(sql);
  compact_exec(db, sql);
  sqlite3_free(sql);
  coverage_ok &= check_rtq_candidate_scan(bounded, 300, 0, 1, NULL);
  coverage_ok &= check_rtq_candidate_scan("{\"limit\":12,\"process_name\":\"scan-target.exe\"}", 321, 1, 0, "scan-target.exe");

  coverage_ok &= check_rtq_candidate_scan(
      "{\"limit\":1,\"process_name\":\"scan-noise.exe\"}", 1, 1, 1, "scan-noise.exe");

  compact_exec(db, "UPDATE p0_candidates SET event_time_ns=0 WHERE id > 299;");
  EdrBehaviorRecord ring;
  init_record(&ring, EDR_EVENT_NET_CONNECT);
  ring.event_time_ns = now;
  ring.priority = 3u;
  ring.net_dport = 445;
  set_record_generation(&ring, 4242u);
  snprintf(ring.net_dst, sizeof(ring.net_dst), "192.0.2.71");
  snprintf(ring.detection_context, sizeof(ring.detection_context),
           "{\"engine\":\"p0\",\"severity\":\"P0\"}");
  snprintf(ring.endpoint_id, sizeof(ring.endpoint_id), "scan-endpoint");
  snprintf(ring.tenant_id, sizeof(ring.tenant_id), "scan-tenant");
  snprintf(ring.event_id, sizeof(ring.event_id), "scan-ring");
  snprintf(ring.process_name, sizeof(ring.process_name), "scan-ring.exe");
  edr_local_evidence_cache_record_behavior(&ring);
  compact_exec(db, "UPDATE p0_candidates SET event_time_ns=0 WHERE process_name='scan-ring.exe';");
  coverage_ok &= check_rtq_candidate_scan(bounded, 300, 0, 0, NULL);

  coverage_ok &= check_rtq_candidate_scan(
      "{\"limit\":1,\"process_name\":\"scan-ring.exe\"}", 1, 1, 1, "scan-ring.exe");
  compact_exec(db, "ALTER TABLE p0_candidates RENAME TO hidden_candidates;");
  char failed[12000];
  int query_rc = edr_local_evidence_cache_query_json(bounded, failed, sizeof(failed));
  printf("RTQ candidate scan with missing table: rc=%d (expected nonzero)\n", query_rc);
  fflush(stdout);
  coverage_ok &= query_rc != 0 && failed[0] == '\0';
  assert(coverage_ok);
  assert(sqlite3_close(db) == SQLITE_OK);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(path);
}

static int64_t compact_scalar(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  int step = sqlite3_step(st);
  if (step != SQLITE_ROW) fprintf(stderr, "compact scalar failed rc=%d SQL=%s\n", step, sql);
  assert(step == SQLITE_ROW);
  int64_t value = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st); return value;
}

/* Candidate retirement owns the whole investigation group. These fixtures
 * use the production maintenance entry point, and preserve full query output
 * for every surviving owner in both supported reference layouts. */
static void retention_poll(void) {
  s_test_monotonic_ns += UINT64_C(61000000000);
  edr_local_evidence_cache_poll_maintenance();
}

static void retention_group_fixture(sqlite3 *db, const char *id, int policy,
                                    int64_t event_ns, int64_t created_ns,
                                    int64_t post_until_ns) {
  char *sql = sqlite3_mprintf(
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,"
      "context_post_until_ns,pid,process_start_key,process_creation_filetime_100ns,"
      "retention_policy_version,local_retention_state,retention_value_class,retention_value_reason) VALUES(%Q,'retention-endpoint',"
      "'retention-tenant',%lld,%lld,%lld,42,'123','133444000000000000',%d,'retained',1,'recent_detail');"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,"
      "manifest_json,created_ns,upload_status,minio_key) VALUES(%Q||':p0_context_bundle:candidate','retention-endpoint',"
      "'retention-tenant',%Q,'p0_context_bundle','{\"preserve\":\"whole group\"}',%lld,'local_manifest','');",
      id, (long long)event_ns, (long long)created_ns, (long long)post_until_ns, policy,
      id, id, (long long)created_ns);
  assert(sql); compact_exec(db, sql); sqlite3_free(sql);
}

static void retention_ref_fixture(sqlite3 *db, const char *id, const char *fact,
                                  int64_t stamp) {
  char *sql = sqlite3_mprintf(
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,"
      "created_ns,upload_status,minio_key) VALUES(%Q||'-'||%Q,%Q,%Q,'\"'||%Q||'\"',%lld,'local_manifest','');",
      id, fact, id, fact, id, (long long)stamp);
  assert(sql); compact_exec(db, sql); sqlite3_free(sql);
}

static void retention_upgrade_refs(sqlite3 *db, int format) {
  EdrContextStore store; unsigned moved = 0; int complete = 0;
  assert(edr_context_store_open(&store, db) == 0);
  if (!format) return;
  assert(edr_context_store_begin_upgrade(&store) == 0);
  do { assert(edr_context_store_migrate_batch(&store, 1, &moved, &complete) == 0); }
  while (format == 2 && !complete);
  assert(store.format == format);
}

/* This fixed fixture permits at most nine normal due periods for cooperative
 * expiry work. Missing required facts fail immediately, before any due advance.
 * This is neither a hot error retry nor a universal retirement latency bound. */
static int selected_command_fact_owned(sqlite3 *db,const char *id,const EdrBehaviorRecord *r) {
  sqlite3_stmt *st=NULL;char start[32],birth[32];
  snprintf(start,sizeof(start),"%llu",(unsigned long long)r->process_start_key);
  snprintf(birth,sizeof(birth),"%llu",(unsigned long long)r->process_creation_filetime_100ns);
  assert(sqlite3_prepare_v2(db,"SELECT EXISTS(SELECT 1 FROM p0_candidates WHERE subject_command_fact_id=?1 OR parent_command_fact_id=?1) OR EXISTS(SELECT 1 FROM process_cache WHERE endpoint_id=?2 AND tenant_id=?3 AND ((pid=?4 AND process_start_key=?5 AND process_creation_filetime_100ns=?6) OR (ppid=?4 AND parent_process_start_key=?5 AND parent_process_creation_filetime_100ns=?6)))",-1,&st,NULL)==SQLITE_OK);
  assert(sqlite3_bind_text(st,1,id,-1,SQLITE_STATIC)==SQLITE_OK && sqlite3_bind_text(st,2,r->endpoint_id,-1,SQLITE_STATIC)==SQLITE_OK && sqlite3_bind_text(st,3,r->tenant_id,-1,SQLITE_STATIC)==SQLITE_OK && sqlite3_bind_int64(st,4,r->pid)==SQLITE_OK && sqlite3_bind_text(st,5,start,-1,SQLITE_STATIC)==SQLITE_OK && sqlite3_bind_text(st,6,birth,-1,SQLITE_STATIC)==SQLITE_OK);
  assert(sqlite3_step(st)==SQLITE_ROW);int owned=sqlite3_column_int(st,0);assert(sqlite3_finalize(st)==SQLITE_OK);return owned;
}
static void selected_assert_command_dependencies(sqlite3 *db,const EdrBehaviorRecord *r,const char *subject,const char *parent,int selected_required) {
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates p WHERE p.subject_command_fact_id<>'' AND NOT EXISTS(SELECT 1 FROM artifacts a WHERE a.artifact_id=p.subject_command_fact_id)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates p WHERE p.parent_command_fact_id<>'' AND NOT EXISTS(SELECT 1 FROM artifacts a WHERE a.artifact_id=p.parent_command_fact_id)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2")<=1);
  if(selected_required)assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='unclassified-old'")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_id='old-command'")==1);
  EdrBehaviorRecord *identity=malloc(sizeof(*identity));assert(identity);*identity=*r;
  for(unsigned which=0;which<2u;++which) {
    if(which){identity->pid=r->ppid;identity->process_start_key=r->parent_process_start_key;identity->process_creation_filetime_100ns=r->parent_process_creation_filetime_100ns;}
    const char *id=which?parent:subject;int owned=selected_command_fact_owned(db,id,identity);
    if(selected_required)assert(owned);
    if(owned){
      sqlite3_stmt *st=NULL;assert(sqlite3_prepare_v2(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_id=? AND artifact_type='process_command_line' AND command_retention_policy=1",-1,&st,NULL)==SQLITE_OK);
      assert(sqlite3_bind_text(st,1,id,-1,SQLITE_STATIC)==SQLITE_OK && sqlite3_step(st)==SQLITE_ROW && sqlite3_column_int(st,0)==1);assert(sqlite3_finalize(st)==SQLITE_OK);
      /* The production read owner verifies exact generation, SHA and manifest. */
      char *full=edr_local_evidence_cache_read_command_fact(identity);assert(full);
      assert(!strcmp(full,which?"ordinary-parent --full-tail":"selected --preview full-tail"));free(full);
    }
  }
  free(identity);
}
static int selected_finish_due_command_retirement(sqlite3 *db,const EdrBehaviorRecord *r,const char *subject,const char *parent,int selected_required) {
  enum { due_periods=9 };EdrEvidenceCacheStatus before,after;
  edr_local_evidence_cache_get_status(&before);after=before;
  uint64_t original_failures=before.retention_failures;
  for(unsigned turn=0;turn<=due_periods;++turn) {
    selected_assert_command_dependencies(db,r,subject,parent,selected_required);
    sqlite3_int64 facts=compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND command_retention_policy=1");
    sqlite3_int64 selected=compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2");
    sqlite3_int64 unrelated=compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND command_owner_pid=999");
    int valid=after.db_open && after.retention_clock_valid && !after.last_error[0] && after.retention_failures==original_failures;
    int done=valid && facts==(selected_required?2:0) && selected==(selected_required?1:0) && unrelated==0 && compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='recent-comparison'")==0;
    fprintf(stderr,"selected_command_due turn=%u bound=%u selected_required=%d facts=%lld selected=%lld unrelated=%lld runs=%llu valid=%d done=%d simulated_due_ns=%llu\n",turn,due_periods,selected_required,(long long)facts,(long long)selected,(long long)unrelated,(unsigned long long)after.maintenance_runs,valid,done,(unsigned long long)turn*UINT64_C(60000000000));fflush(stderr);
    if(done)return 1;
    if(!valid || turn==due_periods)return 0;
    s_test_monotonic_ns+=UINT64_C(60000000000); /* Existing normal due cadence only. */
    edr_local_evidence_cache_poll_maintenance();edr_local_evidence_cache_get_status(&after);
    if(after.maintenance_runs!=before.maintenance_runs+1u)return 0;
    before=after;
  }
  return 0;
}

static void test_selected_window_and_command_fact_dependencies(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512],subject_fact[80],parent_fact[80]; sqlite3 *db = NULL;
  EdrBehaviorRecord *r = calloc(1, sizeof(*r)); assert(r);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open_with_policy(path, 16, 1, 4) == 0);
  init_record(r, EDR_EVENT_PMFE_SCAN_RESULT); set_record_generation(r, 701);
  r->event_time_ns = now; r->pid=701; r->ppid=700;
  r->parent_process_start_key=700; r->parent_process_creation_filetime_100ns=133700000000000700ULL;
  snprintf(r->parent_resolution_source,sizeof(r->parent_resolution_source),"live_parent_generation");
  edr_behavior_bind_parent_context(r);
  snprintf(r->endpoint_id,sizeof(r->endpoint_id),"value-endpoint");
  snprintf(r->tenant_id,sizeof(r->tenant_id),"value-tenant");
  snprintf(r->event_id,sizeof(r->event_id),"selected-new");
  snprintf(r->cmdline,sizeof(r->cmdline),"selected --preview");
  assert(edr_local_evidence_cache_save_command_fact(r,"selected --preview full-tail") == 0);
  EdrBehaviorRecord *parent=calloc(1,sizeof(*parent)); assert(parent); *parent=*r;
  parent->pid=r->ppid; parent->process_start_key=r->parent_process_start_key;
  parent->process_creation_filetime_100ns=r->parent_process_creation_filetime_100ns;
  assert(edr_local_evidence_cache_save_command_fact(parent,"ordinary-parent --full-tail") == 0);
  /* A command from an unrelated generation has no local owner and can age. */
  parent->pid=999; parent->process_start_key=999; parent->process_creation_filetime_100ns++;
  assert(edr_local_evidence_cache_save_command_fact(parent,"unreferenced --full-tail") == 0);
  edr_local_evidence_cache_record_behavior(r);
  r->event_time_ns++; r->type=EDR_EVENT_NET_CONNECT; r->net_dport=80;
  snprintf(r->net_dst,sizeof(r->net_dst),"10.0.0.1");
  snprintf(r->event_id,sizeof(r->event_id),"selected-low-context");
  edr_local_evidence_cache_record_behavior(r);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  sqlite3_stmt *fact=NULL;
  assert(sqlite3_prepare_v2(db,"SELECT manifest_template_json FROM context_facts",-1,&fact,NULL)==SQLITE_OK);
  assert(sqlite3_step(fact)==SQLITE_ROW);
  cJSON *fact_json=cJSON_Parse((const char *)sqlite3_column_text(fact,0)); assert(fact_json);
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(fact_json,"parent_process_start_key")->valuestring,"700"));
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(fact_json,"parent_creation_filetime_100ns")->valuestring,"133700000000000700"));
  cJSON_Delete(fact_json); sqlite3_finalize(fact);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2 AND retention_value_reason='detector_evidence' AND subject_command_fact_id<>'' AND parent_command_fact_id<>''")==1);
  assert(sqlite3_prepare_v2(db,"SELECT subject_command_fact_id,parent_command_fact_id FROM p0_candidates WHERE retention_value_class=2",-1,&fact,NULL)==SQLITE_OK && sqlite3_step(fact)==SQLITE_ROW);
  assert(sqlite3_column_bytes(fact,0)==72 && sqlite3_column_bytes(fact,1)==72);
  snprintf(subject_fact,sizeof(subject_fact),"%s",sqlite3_column_text(fact,0));snprintf(parent_fact,sizeof(parent_fact),"%s",sqlite3_column_text(fact,1));
  assert(sqlite3_step(fact)==SQLITE_DONE && sqlite3_finalize(fact)==SQLITE_OK);fact=NULL;
  retention_group_fixture(db,"recent-comparison",1,now,now,now+1);
  retention_group_fixture(db,"unclassified-old",0,now,now,now+1);
  compact_exec(db,"INSERT INTO artifacts(artifact_id,artifact_type,manifest_json,created_ns,upload_status) VALUES('old-command','process_command_line','{\"old\":true}',1,'embedded');");
  sqlite3_close(db);
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(7200000000000));
  assert(edr_local_evidence_cache_open_with_policy(path,16,1,4)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(selected_finish_due_command_retirement(db,r,subject_fact,parent_fact,1));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='recent-comparison'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND command_retention_policy=1")==2);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_id='old-command'")==1);
  sqlite3_close(db);edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(18000000000000));
  assert(edr_local_evidence_cache_open_with_policy(path,16,1,4)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(selected_finish_due_command_retirement(db,r,subject_fact,parent_fact,0));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND command_retention_policy=1")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='unclassified-old'")==1);
  sqlite3_close(db);edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path); free(parent); free(r);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

#if defined(_WIN32)
static DWORD WINAPI authorized_query_pin_holder(LPVOID unused) {
#else
static void *authorized_query_pin_holder(void *unused) {
#endif
  (void)unused; edr_local_evidence_cache_test_hold_mutex(200u); return 0;
}

static void test_authorized_query_scope_and_absence(void) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512], queue_path[512], out[12000]; sqlite3 *db=NULL;
  EdrSoarCommandMeta meta; memset(&meta,0,sizeof(meta));
  meta.issued_at_unix_ms=now/1000000LL; meta.deadline_ms=60000;
  EdrCommandResultAuthorization *a=&meta.result_authorization;
  snprintf(a->command_id,sizeof(a->command_id),"query-task");
  snprintf(a->command_type,sizeof(a->command_type),"rtq_query");
  snprintf(a->tenant_id,sizeof(a->tenant_id),"retention-tenant");
  snprintf(a->endpoint_id,sizeof(a->endpoint_id),"retention-endpoint");
  a->expires_unix_ms=meta.issued_at_unix_ms+86400000LL;
  snprintf(a->content_contract,sizeof(a->content_contract),
      "{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"cached_rtq\",\"max_bytes\":16383,\"max_rows\":50,\"window_s\":600,\"issued_unix_ms\":%lld,\"request\":{}}",(long long)meta.issued_at_unix_ms);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(make_test_sqlite_path(queue_path,sizeof(queue_path))==0);
  edr_storage_queue_configure(16,1); assert(edr_storage_queue_open(queue_path)==EDR_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open_with_policy(path,16,1,4)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  retention_group_fixture(db,"query-right",1,now-1,now-1,now-1);
  retention_group_fixture(db,"query-other",1,now-1,now-1,now-1);
  /* This query now consumes retained context too. The generic retirement
   * fixture's opaque placeholder is not a valid production context bundle. */
  compact_exec(db,"UPDATE artifacts SET manifest_json=json_object('schema','p0_context_bundle.v1',"
      "'candidate_id',candidate_id,'endpoint_id',endpoint_id,'context',json('[]')) "
      "WHERE candidate_id IN ('query-right','query-other');");
  compact_exec(db,"UPDATE p0_candidates SET tenant_id='other-tenant',process_name='must-not-export' WHERE candidate_id='query-other';"
      "UPDATE p0_candidates SET cmdline='private-unnecessary-command',process_name='visible' WHERE candidate_id='query-right';");
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))==0);
  cJSON *root=cJSON_Parse(out); assert(root);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(root,"rows"))==1);
  assert(!strstr(out,"must-not-export") && !strstr(out,"private-unnecessary-command"));
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(root,"availability_reason")->valuestring,"available"));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root,"absence_is_evidence")));
  cJSON_Delete(root);
  /* A live cache owner exhausts this one-snapshot query lease rather than
   * making the caller wait indefinitely or racing retirement. */
#if defined(_WIN32)
  HANDLE holder=CreateThread(NULL,0,authorized_query_pin_holder,NULL,0,NULL); assert(holder);
#else
  pthread_t holder; assert(pthread_create(&holder,NULL,authorized_query_pin_holder,NULL)==0);
#endif
  int busy=0;
  for (unsigned attempt=0;attempt<100 && !busy;++attempt) {
    busy=edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))==-2;
#if defined(_WIN32)
    if (!busy) Sleep(1);
#else
    if (!busy) usleep(1000);
#endif
  }
  assert(busy && strstr(out,"pin capacity exhausted"));
  EdrEvidenceCacheStatus pin_status; edr_local_evidence_cache_get_status(&pin_status); assert(pin_status.query_pin_exhausted>0);
#if defined(_WIN32)
  assert(WaitForSingleObject(holder,2000)==WAIT_OBJECT_0); CloseHandle(holder);
#else
  assert(pthread_join(holder,NULL)==0);
#endif
  assert(edr_local_evidence_cache_query_authorized_json("wrong-task",&meta,out,sizeof(out))<0);
  snprintf(a->tenant_id,sizeof(a->tenant_id),"uncollected-tenant");
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))==0);
  root=cJSON_Parse(out); assert(root);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(root,"rows"))==0);
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(root,"availability_reason")->valuestring,"not_collected_or_expired")); cJSON_Delete(root);
  snprintf(a->tenant_id,sizeof(a->tenant_id),"retention-tenant");
  EdrBehaviorRecord *long_record=calloc(1,sizeof(*long_record)); assert(long_record);
  init_record(long_record,EDR_EVENT_PMFE_SCAN_RESULT); set_record_generation(long_record,1001);
  long_record->pid=1001; long_record->event_time_ns=now;
  snprintf(long_record->endpoint_id,sizeof(long_record->endpoint_id),"retention-endpoint");
  snprintf(long_record->tenant_id,sizeof(long_record->tenant_id),"retention-tenant");
  snprintf(long_record->event_id,sizeof(long_record->event_id),"long-command-query");
  char complete[6001]; memset(complete,'x',6000); complete[6000]=0;
  memcpy(complete,"powershell ",11); memcpy(complete+5989,"tail-needle",11);
  snprintf(long_record->cmdline,sizeof(long_record->cmdline),"powershell preview");
  edr_behavior_mark_source_truncated(long_record,"source.cmdline");
  assert(edr_local_evidence_cache_save_command_fact(long_record,complete)==0);
  edr_local_evidence_cache_record_behavior(long_record);
  snprintf(a->content_contract,sizeof(a->content_contract),
      "{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"cached_rtq\",\"max_bytes\":16383,\"max_rows\":50,\"window_s\":600,\"issued_unix_ms\":%lld,\"request\":{\"process_cmdline\":\"tail-needle\"}}",(long long)meta.issued_at_unix_ms);
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))==0);
  root=cJSON_Parse(out); assert(root);
  cJSON *long_rows=cJSON_GetObjectItemCaseSensitive(root,"rows"); assert(cJSON_GetArraySize(long_rows)==1);
  const char *roundtrip=cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(long_rows,0),"cmdline")->valuestring;
  assert(!strcmp(roundtrip,complete)); cJSON_Delete(root);
  char *resolved=edr_local_evidence_cache_read_command_fact(long_record);
  assert(resolved && !strcmp(resolved,complete)); free(resolved); free(long_record);
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,512)<0);
  assert(strstr(out,"byte budget"));
  snprintf(a->content_contract,sizeof(a->content_contract),
      "{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"cached_rtq\",\"max_bytes\":16383,\"max_rows\":50,\"window_s\":600,\"issued_unix_ms\":%lld,\"request\":{\"file_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"pid\":42}}",(long long)meta.issued_at_unix_ms);
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))<0);
  assert(strstr(out,"combined scope"));
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(61000000000));
  assert(edr_local_evidence_cache_query_authorized_json("query-task",&meta,out,sizeof(out))<0);
  assert(strstr(out,"expired"));
  sqlite3_close(db); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  edr_storage_queue_close(); cleanup_test_sqlite_path(queue_path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_physical_floor_rejects_evidence_copy(void) {
  char path[512]; EdrEvidenceCacheStatus before,after;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open(path,8,1)==0);
  edr_local_evidence_cache_get_status(&before);
  capacity_admission_observe(path,"physical_floor","pre_record",&before,1);
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  assert(edr_local_evidence_cache_record_command_result("blocked-copy","rtq_query","done",1,0,"detail","")==EDR_EVIDENCE_COMMAND_RESULT_CAPACITY);
  edr_local_evidence_cache_get_status(&after);
  assert(after.command_results_written==before.command_results_written);
  assert(after.command_results_capacity_rejected==before.command_results_capacity_rejected+1);
  assert(strstr(after.last_error,"volume_free_space_exhausted"));
  assert(after.physical_refusals==before.physical_refusals+1 && after.physical_cause_code==1);
  /* A command query copy is a different owner: it must not contaminate the
   * candidate/context cause counters. Exercise the real candidate gate too. */
  assert_capacity_diagnostics(&after);
  EdrBehaviorRecord candidate; init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority=3u; candidate.pid=74600u;
  candidate.event_time_ns=(int64_t)time(NULL)*INT64_C(1000000000);
  strcpy(candidate.event_id,"physical-candidate");
  strcpy(candidate.net_dst,"192.0.2.20"); candidate.net_dport=445u;
  assert(edr_local_evidence_cache_is_candidate(&candidate));
  edr_local_evidence_cache_record_behavior(&candidate);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_PHYSICAL_GUARD]==1u);
  capacity_admission_observe(path,"physical_floor","refused_public_record_end",&after,1);
  assert(after.capacity_last_sqlite_rc==0u);
  assert_capacity_diagnostics(&after);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
}

static void test_maintenance_query_copy_slices(void) {
  char path[512]; sqlite3 *db=NULL;
  const int64_t now=INT64_C(1700007200000000000);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open_with_policy(path,16,1,4)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"WITH RECURSIVE n(x) AS(SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000) "
      "INSERT INTO command_results(command_id,command_type,status,detail,updated_ns) SELECT 'expired-copy-'||x,'rtq_query','done',printf('%02048d',x),1 FROM n;");
  s_test_monotonic_ns+=60000000000ULL; edr_local_evidence_cache_poll_maintenance();
  int remaining=compact_scalar(db,"SELECT COUNT(*) FROM command_results");
  assert(remaining>=872 && remaining<1000);
  for(unsigned i=0;i<32 && remaining;++i) {
    s_test_monotonic_ns+=60000000000ULL; edr_local_evidence_cache_poll_maintenance();
    int next=compact_scalar(db,"SELECT COUNT(*) FROM command_results");
    assert(remaining-next>=0 && remaining-next<=128); remaining=next;
  }
  assert(remaining==0);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0); cleanup_test_sqlite_path(path);
}

/* Test-only VFS accounting measures SQLite's issued reads/writes, including
 * WAL and checkpoint copies. It is not a hardware disk-controller counter. */
typedef struct { sqlite3_file base; sqlite3_file *real; int main_database;
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  unsigned file_kind;
#endif
} RetentionBenchFile;
static sqlite3_vfs *retention_bench_vfs_parent;
static uint64_t retention_bench_reads, retention_bench_writes, retention_bench_syncs;
static int retention_raise_floor_on_write;
static unsigned retention_checkpoint_delay_ms;
static uint64_t retention_delayed_checkpoint_syncs;
static unsigned retention_main_read_delay_ms;
static unsigned incremental_startup_read_delay_ms;
static unsigned incremental_reclaim_startup_slow_boundary(int enabled) {
  retention_main_read_delay_ms = enabled ? incremental_startup_read_delay_ms : 0u;
  return incremental_startup_read_delay_ms;
}
static int retention_main_read_high_resolution;
static uint64_t retention_high_resolution_reads, retention_read_delay_min_ns, retention_read_delay_max_ns;
static unsigned capacity_checkpoint_delay_ms, capacity_main_read_delay_ms;

/* Only the single-threaded pressure fixture enables these diagnostics. Cache
 * QPC frequency once; two raw clock queries surround only each real delegate,
 * after any imposed delay. Do not subtract an assumed clock-call overhead. */
typedef struct { uint64_t calls, ticks, maximum; } RetentionDelegateTiming;
static RetentionDelegateTiming retention_delegate_timing[3];
static uint64_t retention_delegate_hz;
static int retention_delegate_enabled;
static void retention_delegate_diagnostic_failure(void) {
  fputs("[pressure_fixture] diagnostic_failure=delegate_timer_or_output\n",stderr);
  abort(); /* Never turn an unavailable/retrograde diagnostic timer into zero. */
}
static uint64_t retention_delegate_tick(void) {
#if defined(_WIN32)
  LARGE_INTEGER now;
  if (!QueryPerformanceCounter(&now) || now.QuadPart<0)
    retention_delegate_diagnostic_failure();
  return (uint64_t)now.QuadPart;
#else
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC,&now)!=0 || now.tv_sec<0 || now.tv_nsec<0 || now.tv_nsec>=1000000000L)
    retention_delegate_diagnostic_failure();
  return (uint64_t)now.tv_sec*UINT64_C(1000000000)+(uint64_t)now.tv_nsec;
#endif
}
static void retention_delegate_reset(int enabled) {
  retention_delegate_enabled=0; retention_delegate_hz=0;
  memset(retention_delegate_timing,0,sizeof(retention_delegate_timing));
  if (!enabled) return;
#if defined(_WIN32)
  LARGE_INTEGER frequency;
  if (!QueryPerformanceFrequency(&frequency) || frequency.QuadPart<=0)
    retention_delegate_diagnostic_failure();
  retention_delegate_hz=(uint64_t)frequency.QuadPart;
#else
  retention_delegate_hz=UINT64_C(1000000000);
#endif
  retention_delegate_enabled=1;
}
static void retention_delegate_record(unsigned index, uint64_t started) {
  uint64_t ended=retention_delegate_tick();
  RetentionDelegateTiming *value=&retention_delegate_timing[index];
  if (ended<started || value->calls==UINT64_MAX || UINT64_MAX-value->ticks<ended-started)
    retention_delegate_diagnostic_failure();
  uint64_t elapsed=ended-started;
  ++value->calls; value->ticks+=elapsed;
  if (elapsed>value->maximum) value->maximum=elapsed;
}

#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
static void retention_sync_phase_begin(unsigned round) {
  if (s_retention_cost_diagnostic)
    rs_round_begin(round,retention_bench_syncs,retention_delegate_timing[2].ticks,retention_bench_writes);
}
static void retention_sync_phase_end(const EdrEvidenceCacheStatus *before,
                                     const EdrEvidenceCacheStatus *after) {
  if (!s_retention_cost_diagnostic) return;
  if (after->maintenance_runs<before->maintenance_runs ||
      after->retention_groups_retired<before->retention_groups_retired ||
      after->retention_groups_held<before->retention_groups_held)
    retention_sync_probe.errors|=RS_ERROR_RECONCILE;
  rs_round_end(retention_bench_syncs,retention_delegate_timing[2].ticks,retention_bench_writes,
      after->maintenance_runs-before->maintenance_runs,
      after->retention_groups_retired-before->retention_groups_retired,
      after->retention_groups_held-before->retention_groups_held);
}
#endif


static void capacity_reclaim_slow_boundary(int enabled) {
  retention_checkpoint_delay_ms=enabled ? capacity_checkpoint_delay_ms : 0u;
  retention_main_read_delay_ms=enabled ? capacity_main_read_delay_ms : 0u;
}
#define BENCH_FILE(f) (((RetentionBenchFile *)(f))->real)
static int bench_close(sqlite3_file *f) { return BENCH_FILE(f)->pMethods->xClose(BENCH_FILE(f)); }
static int bench_read(sqlite3_file *f, void *b, int n, sqlite3_int64 o) {
  int measured=retention_main_read_delay_ms && retention_main_read_high_resolution &&
      ((RetentionBenchFile *)f)->main_database;
  uint64_t read_started=measured ? soak_monotonic_ns() : 0u;
  if (retention_main_read_delay_ms && ((RetentionBenchFile *)f)->main_database) {
    if (retention_main_read_high_resolution) {
      uint64_t started=soak_monotonic_ns(), elapsed;
      /* A real, test-only latency boundary, not a simulated deadline. Keep
       * Sleep(1) granularity out of the registered progress contract. CPU
       * preemption may still overrun: record actual bounds, not hard realtime. */
      do { elapsed=soak_monotonic_ns()-started; }
      while (elapsed<(uint64_t)retention_main_read_delay_ms*1000000u);
    } else {
#if defined(_WIN32)
      Sleep(retention_main_read_delay_ms);
#else
      struct timespec delay={0,(long)retention_main_read_delay_ms*1000000L};
      nanosleep(&delay,NULL);
#endif
    }
  }
  retention_bench_reads+=(unsigned)n;
  uint64_t delegate_started=retention_delegate_enabled ? retention_delegate_tick() : 0u;
  int result=BENCH_FILE(f)->pMethods->xRead(BENCH_FILE(f),b,n,o);
  if (retention_delegate_enabled) retention_delegate_record(0u,delegate_started);
  if (measured) {
    /* Include both the imposed wait and the actual underlying filesystem read. */
    uint64_t elapsed=soak_monotonic_ns()-read_started;
    if (!retention_high_resolution_reads || elapsed<retention_read_delay_min_ns)
      retention_read_delay_min_ns=elapsed;
    if (elapsed>retention_read_delay_max_ns) retention_read_delay_max_ns=elapsed;
    ++retention_high_resolution_reads;
  }
  return result;
}
static int bench_write(sqlite3_file *f,const void *b,int n,sqlite3_int64 o) {
  /* Explicit test boundary: policy changes after admission but before the
   * post-commit WAL hook. No free-space query or SQLite result is fabricated. */
  if(retention_raise_floor_on_write) {
    retention_raise_floor_on_write=0;
    test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  }
  retention_bench_writes+=(unsigned)n;
  uint64_t delegate_started=retention_delegate_enabled ? retention_delegate_tick() : 0u;
  int result=BENCH_FILE(f)->pMethods->xWrite(BENCH_FILE(f),b,n,o);
  if (retention_delegate_enabled) retention_delegate_record(1u,delegate_started);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  rs_write(((RetentionBenchFile *)f)->file_kind,(uint64_t)(unsigned)n,result);
#endif
  return result;
}
static int bench_truncate(sqlite3_file *f,sqlite3_int64 n) {
  int result=BENCH_FILE(f)->pMethods->xTruncate(BENCH_FILE(f),n);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  rr_truncate(((RetentionBenchFile *)f)->file_kind,n,result);
#endif
  return result;
}
static int bench_sync(sqlite3_file *f,int flags) {
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  uint64_t previous_ticks=retention_delegate_timing[2].ticks;
#endif
  ++retention_bench_syncs;
  /* Preserve the real filesystem result, but make checkpoint I/O slower than
   * one maintenance slice. This must not starve actual group retirement. */
  if (retention_checkpoint_delay_ms && ((RetentionBenchFile *)f)->main_database) {
    ++retention_delayed_checkpoint_syncs;
#if defined(_WIN32)
    Sleep(retention_checkpoint_delay_ms);
#else
    struct timespec delay={0,(long)retention_checkpoint_delay_ms*1000000L};
    nanosleep(&delay,NULL);
#endif
  }
  uint64_t delegate_started=retention_delegate_enabled ? retention_delegate_tick() : 0u;
  int result=BENCH_FILE(f)->pMethods->xSync(BENCH_FILE(f),flags);
  if (retention_delegate_enabled) retention_delegate_record(2u,delegate_started);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  rs_sync(((RetentionBenchFile *)f)->file_kind,retention_delegate_timing[2].ticks-previous_ticks,result);
#endif
  return result;
}
static int bench_size(sqlite3_file *f,sqlite3_int64 *n) { return BENCH_FILE(f)->pMethods->xFileSize(BENCH_FILE(f),n); }
static int bench_lock(sqlite3_file *f,int n) { return BENCH_FILE(f)->pMethods->xLock(BENCH_FILE(f),n); }
static int bench_unlock(sqlite3_file *f,int n) { return BENCH_FILE(f)->pMethods->xUnlock(BENCH_FILE(f),n); }
static int bench_reserved(sqlite3_file *f,int *n) { return BENCH_FILE(f)->pMethods->xCheckReservedLock(BENCH_FILE(f),n); }
static int bench_control(sqlite3_file *f,int n,void *p) { return BENCH_FILE(f)->pMethods->xFileControl(BENCH_FILE(f),n,p); }
static int bench_sector(sqlite3_file *f) { return BENCH_FILE(f)->pMethods->xSectorSize(BENCH_FILE(f)); }
static int bench_characteristics(sqlite3_file *f) { return BENCH_FILE(f)->pMethods->xDeviceCharacteristics(BENCH_FILE(f)); }
static int bench_map(sqlite3_file *f,int p,int n,int e,void volatile **o) { return BENCH_FILE(f)->pMethods->xShmMap(BENCH_FILE(f),p,n,e,o); }
static int bench_shm_lock(sqlite3_file *f,int o,int n,int flags) { return BENCH_FILE(f)->pMethods->xShmLock(BENCH_FILE(f),o,n,flags); }
static void bench_barrier(sqlite3_file *f) { BENCH_FILE(f)->pMethods->xShmBarrier(BENCH_FILE(f)); }
static int bench_unmap(sqlite3_file *f,int d) { return BENCH_FILE(f)->pMethods->xShmUnmap(BENCH_FILE(f),d); }
static int bench_fetch(sqlite3_file *f,sqlite3_int64 o,int n,void **p) {
  if (BENCH_FILE(f)->pMethods->iVersion<3 || !BENCH_FILE(f)->pMethods->xFetch) { *p=NULL; return SQLITE_OK; }
  return BENCH_FILE(f)->pMethods->xFetch(BENCH_FILE(f),o,n,p);
}
static int bench_unfetch(sqlite3_file *f,sqlite3_int64 o,void *p) {
  return BENCH_FILE(f)->pMethods->iVersion>=3 && BENCH_FILE(f)->pMethods->xUnfetch ? BENCH_FILE(f)->pMethods->xUnfetch(BENCH_FILE(f),o,p) : SQLITE_OK;
}
static const sqlite3_io_methods retention_bench_methods = {3,bench_close,bench_read,bench_write,bench_truncate,bench_sync,bench_size,
  bench_lock,bench_unlock,bench_reserved,bench_control,bench_sector,bench_characteristics,bench_map,bench_shm_lock,bench_barrier,bench_unmap,bench_fetch,bench_unfetch};
static int retention_bench_open(sqlite3_vfs *v,const char *name,sqlite3_file *file,int flags,int *out) {
  (void)v; RetentionBenchFile *f=(RetentionBenchFile *)file;
  f->main_database=(flags & SQLITE_OPEN_MAIN_DB)!=0;
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  f->file_kind=(flags & SQLITE_OPEN_MAIN_DB) ? RS_FILE_MAIN :
      (flags & SQLITE_OPEN_WAL) ? RS_FILE_WAL :
      (flags & (SQLITE_OPEN_MAIN_JOURNAL|SQLITE_OPEN_MASTER_JOURNAL)) ? RS_FILE_JOURNAL :
      (flags & (SQLITE_OPEN_TEMP_DB|SQLITE_OPEN_TRANSIENT_DB|SQLITE_OPEN_TEMP_JOURNAL|SQLITE_OPEN_SUBJOURNAL)) ?
      RS_FILE_TEMP : RS_FILE_UNKNOWN;
#endif
  f->real=(sqlite3_file *)(f+1); memset(f->real,0,(size_t)retention_bench_vfs_parent->szOsFile);
  int rc=retention_bench_vfs_parent->xOpen(retention_bench_vfs_parent,name,f->real,flags,out);
  if (f->real->pMethods) f->base.pMethods=&retention_bench_methods;
  return rc;
}
#undef BENCH_FILE

/* The existing VFS delegates remain authoritative. Timers wrap real calls,
 * never inject delays or replace results. Counters are cumulative per run. */
static void retention_cost_mark(const char *stage, unsigned step) {
  if (!s_retention_cost_diagnostic) return;
  double user=0.0,system=0.0;
  uint64_t process_reads=0,process_writes=0;
  int process_io=0;
#if defined(_WIN32)
  FILETIME created,exited,kernel,user_time; IO_COUNTERS io;
  assert(GetProcessTimes(GetCurrentProcess(),&created,&exited,&kernel,&user_time));
  assert(GetProcessIoCounters(GetCurrentProcess(),&io));
  user=((uint64_t)user_time.dwHighDateTime<<32 | user_time.dwLowDateTime)/1e7;
  system=((uint64_t)kernel.dwHighDateTime<<32 | kernel.dwLowDateTime)/1e7;
  process_reads=io.ReadTransferCount;process_writes=io.WriteTransferCount;process_io=1;
#else
  struct rusage usage;assert(getrusage(RUSAGE_SELF,&usage)==0);
  user=usage.ru_utime.tv_sec+usage.ru_utime.tv_usec/1e6;
  system=usage.ru_stime.tv_sec+usage.ru_stime.tv_usec/1e6;
#endif
  printf("retention_cost stage=%s step=%u monotonic_ns=%llu user_s=%.6f system_s=%.6f "
      "vfs_read_bytes=%llu vfs_write_bytes=%llu vfs_syncs=%llu process_io_available=%d "
      "process_read_bytes=%llu process_write_bytes=%llu",
      stage,step,(unsigned long long)soak_monotonic_ns(),user,system,
      (unsigned long long)retention_bench_reads,(unsigned long long)retention_bench_writes,
      (unsigned long long)retention_bench_syncs,process_io,
      (unsigned long long)process_reads,(unsigned long long)process_writes);
  assert(retention_delegate_hz);
  for (unsigned i=0;i<3u;++i) {
    const RetentionDelegateTiming *t=&retention_delegate_timing[i];
    printf(" delegate_%u_calls=%llu delegate_%u_us=%.3f delegate_%u_max_us=%.3f",i,
        (unsigned long long)t->calls,i,1e6*(double)t->ticks/(double)retention_delegate_hz,
        i,1e6*(double)t->maximum/(double)retention_delegate_hz);
  }
  puts("");assert(fflush(stdout)==0);
}

static void test_retention_cost_diagnostic(void) {
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;vfs.zName="retention-cost-diagnostic";vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  retention_delegate_reset(1);s_retention_cost_diagnostic=1;
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  rs_reset();
#endif
  retention_cost_mark("begin",0);
  test_context_fanout_owner_set_maximum();
  retention_cost_mark("capacity_begin",0);
  test_capacity_success_does_not_throttle_next_reclaim();
  retention_cost_mark("complete",0);
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  assert(rs_report(retention_delegate_hz)==0);
  retention_sync_probe.enabled=0;
#endif
  s_retention_cost_diagnostic=0;retention_delegate_reset(0);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
}

static void test_capacity_reclaim_with_slow_io(unsigned checkpoint_ms, unsigned read_ms) {
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="capacity-reclaim-slow-io"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  capacity_checkpoint_delay_ms=checkpoint_ms; capacity_main_read_delay_ms=read_ms;
  uint64_t syncs_before=retention_delayed_checkpoint_syncs;
  test_capacity_reclaims_free_pages_before_evicting_candidates();
  if (checkpoint_ms) assert(retention_delayed_checkpoint_syncs>syncs_before);
  printf("capacity_reclaim_slow_io checkpoint_ms=%u main_read_ms=%u delayed_checkpoint_syncs=%llu\n",
      checkpoint_ms,read_ms,(unsigned long long)(retention_delayed_checkpoint_syncs-syncs_before));
  capacity_checkpoint_delay_ms=capacity_main_read_delay_ms=0u;
  capacity_reclaim_slow_boundary(0);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
}

static void test_capacity_progress_with_slow_checkpoint(void) {
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="slow-checkpoint-retention"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  retention_checkpoint_delay_ms=30u;
  test_incremental_reclaim_is_bounded_and_preserves_evidence();
  test_capacity_success_does_not_throttle_next_reclaim();
  retention_checkpoint_delay_ms=0u;
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
}

/* Only the second startup is slowed. Require the deferred physical-reclaim
 * branch; keep the original fixed-clock/hot-poll/future-owner assertions. */
static void test_incremental_reclaim_with_slow_startup(void) {
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="incremental-reclaim-slow-startup"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  incremental_startup_read_delay_ms=3u;
  test_incremental_reclaim_is_bounded_and_preserves_evidence();
  incremental_startup_read_delay_ms=0u;
  assert(retention_main_read_delay_ms==0u);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
}

static void test_command_fact_reuse_under_pressure(void);

static void test_physical_floor_holds_maintenance_and_startup(void) {
  test_command_fact_reuse_under_pressure();
  char path[512]; sqlite3 *db=NULL,*reader=NULL;
  EdrEvidenceCacheStatus before,after;
  const int64_t now=INT64_C(1700007200000000000),old=now-INT64_C(7200000000000);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="physical-maintenance-contract";vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path,16,1)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK && sqlite3_open(path,&reader)==SQLITE_OK);
  retention_group_fixture(db,"floor-expired-candidate",1,old,old,old+1);
  compact_exec(db,"WITH RECURSIVE n(x) AS(SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000) "
      "INSERT INTO command_results(command_id,command_type,status,detail,updated_ns) SELECT 'floor-copy-'||x,'rtq_query','done',printf('%02048d',x),1 FROM n;");
  EdrBehaviorRecord record;init_record(&record,EDR_EVENT_PROCESS_CREATE);
  set_record_generation(&record,98761);record.pid=98761;
  strcpy(record.tenant_id,"floor-tenant");strcpy(record.endpoint_id,"floor-endpoint");
  edr_local_evidence_cache_test_set_now_unix_ns(old);
  assert(edr_local_evidence_cache_save_command_fact(&record,"unreferenced complete command")==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  compact_exec(reader,"BEGIN;SELECT COUNT(*) FROM command_results;");
  edr_local_evidence_cache_get_status(&before);
  uint64_t writes=retention_bench_writes;
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  for(unsigned i=0;i<12u;++i) retention_poll();
  edr_local_evidence_cache_get_status(&after);
  assert(after.physical_refusals>before.physical_refusals && after.physical_cause_code==1);
  assert(retention_bench_writes==writes && after.wal_bytes==before.wal_bytes && after.db_bytes==before.db_bytes);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM command_results")==1000);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line'")==1);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  compact_exec(reader,"ROLLBACK;");sqlite3_close(reader);reader=NULL;
  for(unsigned i=0;i<32u && (compact_scalar(db,"SELECT COUNT(*) FROM command_results") ||
      compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates") ||
      compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line'"));++i) retention_poll();
  assert(compact_scalar(db,"SELECT COUNT(*) FROM command_results")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line'")==0);
  /* A pinned reader builds >1000 real WAL frames. The ordinary result write
   * is admitted first; a test-only VFS boundary raises policy during xWrite.
   * Checkpoint refusal after COMMIT must preserve both the success result and
   * committed WAL, never pretend that an irreversible commit rolled back. */
  assert(sqlite3_open(path,&reader)==SQLITE_OK);
  compact_exec(reader,"BEGIN;SELECT COUNT(*) FROM command_results;");
  compact_exec(db,"CREATE TABLE auto_checkpoint_padding(payload BLOB);"
      "INSERT INTO auto_checkpoint_padding VALUES(zeroblob(6291456));");
  edr_local_evidence_cache_get_status(&before);assert(before.wal_bytes>4096u*1000u);
  retention_raise_floor_on_write=1;
  assert(edr_local_evidence_cache_record_command_result("post-commit-owner","rtq_query","done",1,0,"already durable","")==EDR_EVIDENCE_COMMAND_RESULT_STORED);
  assert(retention_raise_floor_on_write==0);
  edr_local_evidence_cache_get_status(&after);
  assert(after.physical_refusals>before.physical_refusals);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM command_results WHERE command_id='post-commit-owner' AND detail='already durable'")==1);
  puts("physical checkpoint: post-commit floor refusal retains STORED result and durable WAL owner");
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");compact_exec(reader,"ROLLBACK;");sqlite3_close(reader);reader=NULL;
  compact_exec(db,"DROP TABLE auto_checkpoint_padding;");
  sqlite3_close(db);db=NULL;edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);

  /* A reclaim continuation bypasses the regular maintenance entry point. */
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open(path,1,1)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK && sqlite3_open(path,&reader)==SQLITE_OK);
  compact_exec(db,"CREATE TABLE floor_padding(payload BLOB);INSERT INTO floor_padding VALUES(zeroblob(4194304));"
      "DROP TABLE floor_padding;PRAGMA wal_checkpoint(TRUNCATE);");
  sqlite3_int64 free_pages=compact_scalar(db,"PRAGMA freelist_count;");assert(free_pages>1024);
  retention_poll(); /* Schedule, but do not run, the 256-page continuation. */
  assert(compact_scalar(db,"PRAGMA freelist_count;")==free_pages);
  compact_exec(reader,"BEGIN;SELECT COUNT(*) FROM command_results;");
  edr_local_evidence_cache_get_status(&before);writes=retention_bench_writes;
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.physical_refusals>before.physical_refusals && retention_bench_writes==writes);
  assert(after.wal_bytes==before.wal_bytes && compact_scalar(db,"PRAGMA freelist_count;")==free_pages);
  before=after;
  for(unsigned i=0;i<100u;++i) edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.physical_refusals==before.physical_refusals && retention_bench_writes==writes);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");compact_exec(reader,"ROLLBACK;");sqlite3_close(reader);reader=NULL;
  retention_poll();edr_local_evidence_cache_poll_maintenance();
  sqlite3_int64 reclaimed=free_pages-compact_scalar(db,"PRAGMA freelist_count;");
  assert(reclaimed>0 && reclaimed<=256);
  sqlite3_close(db);db=NULL;edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);

  /* Neither startup nor last-close may checkpoint/rebuild below the floor. */
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open(path,8,1)==0);
  assert(edr_local_evidence_cache_record_command_result("preserved-startup","rtq_query","done",1,0,"immutable bytes","")==EDR_EVIDENCE_COMMAND_RESULT_STORED);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"DROP INDEX idx_command_results_retention;");sqlite3_close(db);db=NULL;
  writes=retention_bench_writes;
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  assert(edr_local_evidence_cache_open(path,8,1)!=0);
  edr_local_evidence_cache_get_status(&after);
  assert(!after.db_open && after.physical_refusals>0 && retention_bench_writes==writes);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM sqlite_master WHERE name='idx_command_results_retention'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM command_results WHERE detail='immutable bytes'")==1);
  sqlite3_close(db);db=NULL;
  assert(edr_local_evidence_cache_open(path,8,1)==0);
  assert(edr_local_evidence_cache_record_command_result("preserved-wal","rtq_query","done",1,0,"committed in WAL","")==EDR_EVIDENCE_COMMAND_RESULT_STORED);
  edr_local_evidence_cache_get_status(&before);assert(before.wal_bytes>0);writes=retention_bench_writes;
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  edr_local_evidence_cache_close();
  assert(retention_bench_writes==writes);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  assert(edr_local_evidence_cache_open(path,8,1)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM command_results WHERE detail IN('immutable bytes','committed in WAL')")==2);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM sqlite_master WHERE name='idx_command_results_retention'")==1);
  sqlite3_close(db);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  puts("physical maintenance: long-reader TTL/group/fact/reclaim held with zero VFS writes; close/startup preserve WAL; recovery passed");
}

static void test_retention_value_benchmark(void) {
  const int64_t base=INT64_C(1700000000000000000);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="retention-benchmark"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  for (unsigned selected=1;selected<=4;selected+=3) {
    char path[512]; sqlite3 *db=NULL; uint64_t physical_peak=0;
    EdrBehaviorRecord *r=calloc(1,sizeof(*r)); assert(r);
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    retention_bench_reads=retention_bench_writes=retention_bench_syncs=0;
    clock_t cpu_begin=clock();
    assert(edr_local_evidence_cache_open_with_policy(path,8,1,selected)==0);
    for (unsigned hour=0;hour<8;++hour) {
      int64_t stamp=base+(int64_t)hour*3600000000000LL;
      edr_local_evidence_cache_test_set_now_unix_ns(stamp);
      s_test_monotonic_ns+=60000000000ULL;
      edr_local_evidence_cache_poll_maintenance();
      for (unsigned item=0;item<24;++item) {
        init_record(r,EDR_EVENT_NET_CONNECT); r->priority=3; r->pid=5000u+hour*24u+item; set_record_generation(r,r->pid);
        r->event_time_ns=stamp+(int64_t)item*1000000000LL; r->ppid=4000u+hour*24u+item; r->net_dport=445;
        snprintf(r->endpoint_id,sizeof(r->endpoint_id),"bench-endpoint"); snprintf(r->tenant_id,sizeof(r->tenant_id),"bench-tenant");
        snprintf(r->event_id,sizeof(r->event_id),"bench-%u-%u",hour,item);
        snprintf(r->process_name,sizeof(r->process_name),"candidate.exe"); snprintf(r->net_dst,sizeof(r->net_dst),"10.2.3.4");
        r->parent_process_start_key=r->ppid; r->parent_process_creation_filetime_100ns=133700000000000000ULL+r->ppid;
        snprintf(r->parent_resolution_source,sizeof(r->parent_resolution_source),"live_parent_generation");
        snprintf(r->parent_name,sizeof(r->parent_name),"ordinary-parent.exe"); snprintf(r->parent_path,sizeof(r->parent_path),"C:\\ordinary-parent.exe");
        edr_behavior_bind_parent_context(r);
        if (!(item%4)) r->type=EDR_EVENT_PMFE_SCAN_RESULT;
        edr_local_evidence_cache_record_behavior(r);
        if (!(item%4)) {
          r->priority=1; r->type=EDR_EVENT_NET_CONNECT; r->net_dport=80; r->event_time_ns++;
          snprintf(r->event_id,sizeof(r->event_id),"bench-context-%u-%u",hour,item);
          edr_local_evidence_cache_record_behavior(r);
        }
        EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
        if (status.physical_bytes>physical_peak) physical_peak=status.physical_bytes;
      }
      for(unsigned minute=1;minute<60;++minute) {
        edr_local_evidence_cache_test_set_now_unix_ns(stamp+(int64_t)minute*60000000000LL);
        s_test_monotonic_ns+=60000000000ULL; edr_local_evidence_cache_poll_maintenance();
      }
    }
    EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
    edr_local_evidence_cache_close();
    double cpu_seconds=(double)(clock()-cpu_begin)/CLOCKS_PER_SEC;
    uint64_t reads=retention_bench_reads,writes=retention_bench_writes,syncs=retention_bench_syncs;
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    int recent=compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=1");
    int valuable=compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2");
    sqlite3_stmt *st=NULL;
    assert(sqlite3_prepare_v2(db,"SELECT MIN(event_time_ns),MAX(event_time_ns) FROM p0_candidates WHERE retention_value_class=2",-1,&st,NULL)==SQLITE_OK);
    assert(sqlite3_step(st)==SQLITE_ROW);
    int64_t earliest=sqlite3_column_int64(st,0),latest=sqlite3_column_int64(st,1); sqlite3_finalize(st);
    if(recent!=18 || valuable!=(int)selected*6) fprintf(stderr,"benchmark count mismatch selected_window=%u recent=%d selected=%d\n",selected,recent,valuable);
    assert(recent==18 && valuable==(int)selected*6);
    assert(sqlite3_prepare_v2(db,"SELECT manifest_json FROM materialized_artifacts WHERE artifact_type='post_context'",-1,&st,NULL)==SQLITE_OK);
    unsigned intact=0;
    while(sqlite3_step(st)==SQLITE_ROW) {
      cJSON *fact=cJSON_Parse((const char *)sqlite3_column_text(st,0)); assert(fact);
      const cJSON *parent=cJSON_GetObjectItemCaseSensitive(fact,"parent_process_start_key");
      const cJSON *name=cJSON_GetObjectItemCaseSensitive(fact,"parent_process_name");
      assert(cJSON_IsString(parent)&&strtoul(parent->valuestring,NULL,10)>=4000 && strtoul(parent->valuestring,NULL,10)<4192);
      assert(cJSON_IsString(name)&&!strcmp(name->valuestring,"ordinary-parent.exe"));
      ++intact; cJSON_Delete(fact);
    }
    sqlite3_finalize(st);
    assert(intact==(unsigned)valuable);
    printf("retention_value_benchmark selected_hours=%u input_candidates=192 low_context=48 recent=%d selected=%d selected_min_ns=%lld selected_max_ns=%lld complete_parent_chains=%u physical_peak_bytes=%llu final_db_wal_shm_bytes=%llu cpu_seconds=%.6f sqlite_vfs_read_bytes=%llu sqlite_vfs_write_bytes=%llu sqlite_vfs_syncs=%llu\n",
      selected,recent,valuable,(long long)earliest,(long long)latest,intact,(unsigned long long)physical_peak,
      (unsigned long long)status.physical_bytes,cpu_seconds,(unsigned long long)reads,(unsigned long long)writes,(unsigned long long)syncs);
    sqlite3_close(db); cleanup_test_sqlite_path(path); free(r);
  }
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_candidate_group_shared_facts_and_legacy_protection(void) {
  const int64_t now = INT64_C(1700007200000000000);
  const int64_t old = now - INT64_C(7200000000000);
  for (int format = 0; format <= 2; ++format) {
    char path[512]; sqlite3 *db = NULL;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(now);
    assert(test_open_legacy_context(path, 16, 1) == 0);
    edr_local_evidence_cache_close();
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    retention_group_fixture(db, "expired", 1, old, old, old + 1);
    retention_group_fixture(db, "young", 1, now - 1, now - 1, now - 1);
    retention_group_fixture(db, "legacy", 0, old, old, old + 1);
    retention_group_fixture(db, "unknown", 1, old, old, old + 1);
    retention_group_fixture(db, "recent-import", 1, old, now - 1, old + 1);
    retention_group_fixture(db, "future-window", 1, old, old, now + 1);
    retention_group_fixture(db, "pending-ref", 1, old, old, old + 1);
    compact_exec(db,
        "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
        "VALUES('low-severity-parent','retention-endpoint','retention-tenant',"
        "'{\"candidate_id\":null,\"priority\":0,\"parent\":\"benign but causal\"}',1,1),"
        "('exclusive','retention-endpoint','retention-tenant','{\"candidate_id\":null}',1,1);"
        "INSERT INTO artifacts(artifact_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status) "
        "VALUES('unknown-owner','unknown','unrecognized-owner-v99','{\"immutable\":true}',1,'pending');");
    retention_ref_fixture(db, "expired", "low-severity-parent", old);
    retention_ref_fixture(db, "expired", "exclusive", old);
    retention_ref_fixture(db, "young", "low-severity-parent", old);
    retention_ref_fixture(db, "legacy", "low-severity-parent", old);
    retention_ref_fixture(db, "pending-ref", "low-severity-parent", old);
    compact_exec(db,"UPDATE candidate_context_refs SET upload_status='pending' WHERE candidate_id='pending-ref';");
    retention_upgrade_refs(db, format);
    compact_exec(db, "CREATE TABLE retention_expected AS SELECT * FROM materialized_artifacts WHERE candidate_id<>'expired';"
                     "CREATE TABLE retention_expected_candidates AS SELECT * FROM p0_candidates WHERE candidate_id<>'expired';");
    assert(sqlite3_close(db) == SQLITE_OK);
    assert(test_open_legacy_context(path, 16, 1) == 0);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='expired'") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='expired'") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='exclusive'") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='low-severity-parent'") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM retention_expected EXCEPT SELECT * FROM materialized_artifacts)") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM materialized_artifacts EXCEPT SELECT * FROM retention_expected)") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM retention_expected_candidates EXCEPT SELECT * FROM p0_candidates)") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 6);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM metrics WHERE metric_name LIKE 'local_retention_v1_%' AND metric_name!='local_retention_v1_active_ms'") == 3);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms' AND typeof(value)='integer' AND value>=0") == 1);
    assert(compact_scalar(db, "SELECT value FROM metrics WHERE metric_name='local_retention_v1_expired_groups'") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
    assert(sqlite3_close(db) == SQLITE_OK);
    edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_candidate_group_delete_and_commit_rollback(void) {
  const int64_t now = INT64_C(1700007200000000000);
  const int64_t old = now - INT64_C(7200000000000);
  for (int format = 0; format <= 2; ++format) {
    for (int failure = 0; failure < 2; ++failure) {
      char path[512]; sqlite3 *db = NULL; EdrEvidenceCacheStatus before, after;
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      edr_local_evidence_cache_test_set_now_unix_ns(now);
      assert(test_open_legacy_context(path, 16, 1) == 0);
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      retention_group_fixture(db, "atomic", 1, old, old, old + 1);
      compact_exec(db, "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
                       "VALUES('atomic-fact','retention-endpoint','retention-tenant','{\"candidate_id\":null}',1,1),"
                       "('atomic-other','retention-endpoint','retention-tenant','{\"candidate_id\":null}',1,1);");
      retention_ref_fixture(db, "atomic", "atomic-fact", old);
      retention_ref_fixture(db, "atomic", "atomic-other", old);
      /* Close before layout migration so the cache reads its actual format. */
      edr_local_evidence_cache_close();
      retention_upgrade_refs(db, format);
      if (!failure) compact_exec(db, "CREATE TRIGGER retirement_fault BEFORE DELETE ON p0_candidates "
                                     "BEGIN SELECT RAISE(ABORT,'injected whole-group retirement failure'); END;");
      /* Start with the fixture younger than the cutoff, then age after open. */
      compact_exec(db, "UPDATE p0_candidates SET event_time_ns=9000000000000000000;");
      assert(test_open_legacy_context(path, 16, 1) == 0);
      retention_poll(); /* Finish the future-only scan before aging this fixture. */
      compact_exec(db, "UPDATE p0_candidates SET event_time_ns=1700000000000000000;"
                       "CREATE TABLE retention_expected AS SELECT * FROM materialized_artifacts;"
                       "CREATE TABLE retirement_metrics_before AS SELECT * FROM metrics;");
      edr_local_evidence_cache_get_status(&before);
      if (failure) edr_local_evidence_cache_test_fail_next_commits(1);
      retention_poll();
      edr_local_evidence_cache_get_status(&after);
      assert(after.db_retention_evicted == before.db_retention_evicted);
      assert(after.last_error[0] != '\0');
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='atomic'") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='atomic-fact'") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM retention_expected EXCEPT SELECT * FROM materialized_artifacts)") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM materialized_artifacts EXCEPT SELECT * FROM retention_expected)") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM metrics EXCEPT SELECT * FROM retirement_metrics_before)") == 0);
      if (!failure) compact_exec(db, "DROP TRIGGER retirement_fault;");
      retention_poll();
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='atomic'") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='atomic-fact'") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts WHERE candidate_id='atomic'") == 0);
      assert(sqlite3_close(db) == SQLITE_OK);
      edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
    }
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_candidate_group_oversize_and_active_window(void) {
  const int64_t now = INT64_C(1700007200000000000);
  const int64_t old = now - INT64_C(7200000000000);
  char path[512]; sqlite3 *db = NULL;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path, 32, 1) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  retention_group_fixture(db, "row-oversize", 1, old, old, old + 1);
  retention_group_fixture(db, "byte-oversize", 1, old, old, old + 1);
  retention_group_fixture(db, "small-after-large", 1, old, old, old + 1);
  compact_exec(db,
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<5000) "
      "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
      "SELECT 'large-fact-'||x,'retention-endpoint','retention-tenant','{\"candidate_id\":null}',1,1 FROM n;"
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key) "
      "SELECT fact_id,'row-oversize',fact_id,'\"row-oversize\"',1,'local_manifest','' FROM context_facts;"
      "UPDATE artifacts SET manifest_json=printf('%05000000d',1) WHERE candidate_id='byte-oversize';");
  /* Keep the real 20 ms maintenance deadline. A slice count cannot express
   * completion latency across filesystems: proof and drain both resume, and
   * the other maintenance stages also consume turns. Bound this fixture by
   * elapsed time, then still require complete drainage and protected bytes. */
  const uint64_t started=soak_monotonic_ns();
  unsigned slices=0;
  while (compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='row-oversize'") &&
         soak_monotonic_ns()-started<UINT64_C(30000000000)) {
    retention_poll(); ++slices;
  }
  printf("oversize_retirement slices=%u elapsed_ms=%llu remaining_refs=%lld phase=%lld\n",slices,
      (unsigned long long)((soak_monotonic_ns()-started)/1000000u),
      (long long)compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='row-oversize'"),
      (long long)compact_scalar(db,"SELECT COALESCE(MAX(phase),-1) FROM context_retirement_progress WHERE candidate_id='row-oversize'"));
  assert(!fflush(stdout));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id IN ('row-oversize','byte-oversize')")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='small-after-large'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='row-oversize'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_facts")==0);
  assert(compact_scalar(db,"SELECT length(manifest_json) FROM artifacts WHERE candidate_id='byte-oversize'")==5000000);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);

  assert(make_test_sqlite_path(path,sizeof(path))==0);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S","120");
  s_test_monotonic_ns=UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path,16,1)==0);
  EdrBehaviorRecord r, late;
  init_record(&r,EDR_EVENT_NET_CONNECT); r.priority=3; r.pid=74502; r.event_time_ns=now;
  set_record_generation(&r,UINT64_C(74502));
  strcpy(r.endpoint_id,"retention-window"); strcpy(r.tenant_id,"retention-tenant");
  strcpy(r.event_id,"retention-window-source"); strcpy(r.net_dst,"10.74.50.2"); r.net_dport=445;
  edr_local_evidence_cache_record_behavior(&r);
  assert(sqlite_table_count(path,"p0_candidates")==1);
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(7200000000000));
  retention_poll(); /* Wall-clock jump alone cannot close a live RAM window. */
  assert(sqlite_table_count(path,"p0_candidates")==1);
  s_test_monotonic_ns+=UINT64_C(121000000000);
  retention_poll(); retention_poll(); /* wrap the earlier protected cursor */
  assert(sqlite_table_count(path,"p0_candidates")==0);
  late=r; late.priority=1; late.type=EDR_EVENT_PROCESS_CREATE;
  late.event_time_ns=now+1; late.net_dst[0]='\0'; late.net_dport=0;
  strcpy(late.event_id,"late-context-after-retirement");
  strcpy(late.process_name,"benign-helper.exe"); strcpy(late.cmdline,"benign-helper.exe --local-context");
  assert(!edr_local_evidence_cache_is_candidate(&late));
  edr_local_evidence_cache_record_behavior(&late);
  assert(sqlite_table_count(path,"context_reference_projection")==0);
  assert(sqlite_table_count(path,"context_facts")==0);
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_now_unix_ns(0); s_test_monotonic_ns=UINT64_C(1000000000);
}

static void test_context_prepared_before_pressure_cannot_resurrect_retired_group(void) {
  const int64_t now=INT64_C(1700007200000000000);
  char path[512]; sqlite3 *db=NULL; EdrBehaviorRecord candidate,context;
  EdrEvidenceCacheStatus before,after;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  s_test_monotonic_ns=UINT64_C(1000000000);
  assert(edr_local_evidence_cache_open(path,1,1)==0);
  init_record(&candidate,EDR_EVENT_NET_CONNECT); candidate.priority=3; candidate.pid=74503; candidate.event_time_ns=now;
  set_record_generation(&candidate,UINT64_C(74503));
  strcpy(candidate.endpoint_id,"retirement-handoff"); strcpy(candidate.tenant_id,"retention-tenant");
  strcpy(candidate.event_id,"retirement-handoff-candidate"); strcpy(candidate.net_dst,"10.74.50.3"); candidate.net_dport=445;
  edr_local_evidence_cache_record_behavior(&candidate);
  assert(sqlite_table_count(path,"p0_candidates")==1);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"CREATE TABLE pressure_freelist(payload BLOB);"
                  "INSERT INTO pressure_freelist VALUES(zeroblob(2097152));"
                  "DROP TABLE pressure_freelist;PRAGMA wal_checkpoint(TRUNCATE);");
  assert(sqlite3_close(db)==SQLITE_OK);
  /* The late event matches the RAM event-time window. Its prepared candidate
   * list predates capacity admission, whose real maintenance retires the group. */
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(7200000000000));
  s_test_monotonic_ns+=UINT64_C(121000000000);
  context=candidate; context.priority=1; context.type=EDR_EVENT_PROCESS_CREATE;
  context.event_time_ns=now+1; context.net_dst[0]='\0'; context.net_dport=0;
  strcpy(context.event_id,"prepared-context-before-maintenance");
  strcpy(context.process_name,"benign-helper.exe"); strcpy(context.cmdline,"benign-helper.exe --late");
  assert(!edr_local_evidence_cache_is_candidate(&context));
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs>before.maintenance_runs);
  assert(sqlite_table_count(path,"p0_candidates")==0);
  assert(sqlite_table_count(path,"context_reference_projection")==0);
  assert(sqlite_table_count(path,"context_facts")==0);
  assert(after.context_refs_written==before.context_refs_written);
  assert(after.records_dropped>before.records_dropped);
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0); s_test_monotonic_ns=UINT64_C(1000000000);
}

static void test_retention_accounting_maximum_width_is_bounded(void) {
  EdrEvidenceCacheStatus status={0}; char json[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES];
  for(unsigned i=0;i<EDR_EVIDENCE_ORDINARY_REASON_COUNT;++i) status.ordinary_reasons[i]=UINT64_MAX;
  for(unsigned i=0;i<EDR_EVIDENCE_FAILURE_REASON_COUNT;++i)
    status.candidate_failure_reasons[i]=status.context_failure_reasons[i]=UINT64_MAX;
  for(unsigned i=0;i<EDR_EVIDENCE_CAPACITY_CAUSE_COUNT;++i)
    status.candidate_capacity_causes[i]=status.context_capacity_causes[i]=UINT64_MAX;
  status.capacity_last_cause=status.capacity_last_sqlite_rc=status.capacity_last_owner=UINT32_MAX;
  status.pmfe_scheduled=status.pmfe_running=status.pmfe_result_bound=status.pmfe_result_acked=UINT32_MAX;
  status.pmfe_active=status.pmfe_expired=status.pmfe_cause_code=UINT32_MAX; status.pmfe_failures=UINT64_MAX;
  status.retention_groups_retired=status.retention_groups_held=status.retention_failures=status.retention_legacy_candidates=UINT64_MAX;
  status.physical_refusals=status.physical_guard_failures=status.query_pin_exhausted=UINT64_MAX;
  status.physical_cause_code=status.retention_hours=status.selected_retention_hours=UINT32_MAX;
  status.retention_active_ms=status.retention_clock_failures=UINT64_MAX;
  status.retention_clock_valid=status.retention_clock_cause_code=UINT32_MAX;
  status.retention_parent_protections=status.retention_floor_held=UINT64_MAX;
  assert(edr_local_evidence_cache_accounting_json(&status,json,sizeof(json))==0);
  cJSON *root=cJSON_Parse(json); assert(root);
  assert(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(root,"local_retention")));
  cJSON *causes=cJSON_GetObjectItemCaseSensitive(root,"capacity_failures"); assert(causes);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(causes,"candidate"))==EDR_EVIDENCE_CAPACITY_CAUSE_COUNT);
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(causes,"context"))==EDR_EVIDENCE_CAPACITY_CAUSE_COUNT);
  printf("retention_accounting_maximum_bytes=%zu capacity=%zu\n",strlen(json),sizeof(json));
  cJSON_Delete(root);
}

static void test_candidate_retirement_cursor_skips_protected_prefix(void) {
  const int64_t now=INT64_C(1700007200000000000),old=INT64_C(1700000000000000000);
  char path[512]; sqlite3 *db=NULL;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path,32,1)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1000) "
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,context_post_until_ns,retention_policy_version) "
      "SELECT 'a-held-'||printf('%04d',x),'retention-endpoint','retention-tenant',1700000000000000000,1700000000000000000,1,1 FROM n;"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
      "SELECT candidate_id||':p0_context_bundle:candidate',endpoint_id,tenant_id,candidate_id,'p0_context_bundle','{}',created_ns,'local_manifest','' FROM p0_candidates;"
      "INSERT INTO artifacts(artifact_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status) "
      "SELECT candidate_id||'-unknown',candidate_id,'unknown-active-owner','{}',created_ns,'pending' FROM p0_candidates;");
  retention_group_fixture(db,"z-eligible",1,old,old,old+1);
  retention_poll();
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1001);
  retention_poll();
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='z-eligible'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id LIKE 'a-held-%'")==1000);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE candidate_id LIKE 'a-held-%'")==2000);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_candidate_retention_writer_does_not_promote_legacy(void) {
  const int64_t now = INT64_C(1700007200000000000);
  const int64_t until = now + INT64_C(60000000000);
  char path[512], candidate_id[160]; sqlite3 *db = NULL; sqlite3_stmt *st = NULL;
  EdrBehaviorRecord r;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path, 16, 1) == 0);
  init_record(&r, EDR_EVENT_NET_CONNECT); r.priority=3; r.pid=74501; r.event_time_ns=now;
  set_record_generation(&r, UINT64_C(74501));
  strcpy(r.endpoint_id, "retention-writer"); strcpy(r.tenant_id, "retention-tenant");
  strcpy(r.event_id, "retention-writer-source"); strcpy(r.net_dst, "10.74.50.1"); r.net_dport=445;
  edr_local_evidence_cache_record_behavior(&r);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_policy_version=1 AND local_retention_state='retained'") == 1);
  assert(sqlite3_prepare_v2(db, "SELECT candidate_id FROM p0_candidates;", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  snprintf(candidate_id, sizeof(candidate_id), "%s", sqlite3_column_text(st, 0)); sqlite3_finalize(st);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  sqlite_exec_create_legacy_cache(path);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  char *sql=sqlite3_mprintf("INSERT INTO p0_candidates(candidate_id,event_time_ns,created_ns,context_post_until_ns) VALUES(%Q,%lld,%lld,%lld);",
      candidate_id,(long long)now,(long long)now,(long long)until);
  assert(sql); compact_exec(db,sql); sqlite3_free(sql); assert(sqlite3_close(db)==SQLITE_OK);
  assert(edr_local_evidence_cache_open(path,16,1)==0);
  EdrEvidenceCacheStatus before, after;
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(&r);
  edr_local_evidence_cache_get_status(&after);
  if (after.p0_candidates_written != before.p0_candidates_written + 1)
    fprintf(stderr, "legacy retained candidate replay failed: %s\n", after.last_error);
  assert(after.p0_candidates_written == before.p0_candidates_written + 1);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_policy_version=0 AND local_retention_state='retained'")==1);
  assert(compact_scalar(db, "SELECT context_post_until_ns FROM p0_candidates") == until);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void compact_assert_projection(sqlite3 *db) {
  assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM migration_expected EXCEPT SELECT * FROM materialized_artifacts)") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM materialized_artifacts EXCEPT SELECT * FROM migration_expected)") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM migration_expected") == compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts"));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
}

static void migration_fixture(const char *path) {
  sqlite_exec_create_legacy_context_artifacts(path, 0);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts");
  assert(sqlite3_close(db) == SQLITE_OK);
}

static int migration_crash_commit(void *unused) {
  (void)unused;
#if defined(_WIN32)
  ExitProcess(86);
#else
  _exit(86);
#endif
  return 1;
}

static void migration_crash_child(const char *path, int phase) {
  sqlite3 *db = NULL; EdrContextStore store;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA cache_size=1;");
  assert(edr_context_store_open(&store, db) == 0);
  if (phase == 0) sqlite3_commit_hook(db, migration_crash_commit, NULL);
  assert(edr_context_store_begin_upgrade(&store) == 0);
  if (phase == 1 || phase == 3) sqlite3_commit_hook(db, migration_crash_commit, NULL);
  unsigned moved; int complete;
  assert(edr_context_store_migrate_batch(&store, phase == 3 ? 64 : 1, &moved, &complete) == 0);
  migration_crash_commit(NULL); /* phase 2: committed WAL, no checkpoint/close */
}

static void run_cache_crash_child(const char *path, const char *mode, int phase) {
#if defined(_WIN32)
  char executable[MAX_PATH], command[2048];
  DWORD n = GetModuleFileNameA(NULL, executable, sizeof(executable));
  assert(n && n < sizeof(executable));
  assert(snprintf(command, sizeof(command), "\"%s\" %s \"%s\" %d", executable, mode, path, phase) < (int)sizeof(command));
  STARTUPINFOA si; PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si)); memset(&pi, 0, sizeof(pi)); si.cb = sizeof(si);
  assert(CreateProcessA(executable, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi));
  DWORD wait = WaitForSingleObject(pi.hProcess, 10000), code = 0;
  if (wait != WAIT_OBJECT_0) { TerminateProcess(pi.hProcess, 87); WaitForSingleObject(pi.hProcess, 2000); }
  assert(GetExitCodeProcess(pi.hProcess, &code)); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
  assert(wait == WAIT_OBJECT_0 && code == 86);
#else
  /* Run the same CLI as Windows in a fresh process. Executing SQLite directly
   * after fork inherits system-library state from all preceding test cases. */
  char phase_arg[16];
  snprintf(phase_arg, sizeof(phase_arg), "%d", phase);
  char *child_args[] = {(char *)s_test_executable, (char *)mode,
                        (char *)path, phase_arg, NULL};
  pid_t child = 0;
  assert(posix_spawnp(&child, s_test_executable, NULL, NULL, child_args, environ) == 0);
  int status = 0; pid_t done = 0;
  for (unsigned i = 0; i < 1000 && done == 0; ++i) {
    done = waitpid(child, &status, WNOHANG); if (!done) usleep(10000);
  }
  if (done == 0) { kill(child, SIGKILL); waitpid(child, &status, 0); }
  if (done != child || !WIFEXITED(status) || WEXITSTATUS(status) != 86)
    fprintf(stderr, "migration crash child phase=%d wait=%ld status=%d exit=%d signal=%d\n",
            phase, (long)done, status, WIFEXITED(status) ? WEXITSTATUS(status) : -1,
            WIFSIGNALED(status) ? WTERMSIG(status) : 0);
  assert(done == child && WIFEXITED(status) && WEXITSTATUS(status) == 86);
#endif
}

/* Public synthetic fixtures exercise the real owner, schema guards and WAL.
 * The injected deadline advances one millisecond per boundary: deterministic
 * on both Windows architectures, independent of runner sleep granularity. */
static int retirement_test_deadline(void *context) {
  unsigned *elapsed=context;
  return ++*elapsed>=20u;
}
static int retirement_real_deadline(void *context) {
  return soak_monotonic_ns()>=*(uint64_t *)context;
}
static int retirement_slow_select(unsigned kind,void *context,void *statement,void *unused) {
  (void)context; (void)unused;
  const char *sql=sqlite3_sql(statement);
  if(kind==SQLITE_TRACE_STMT && sql && !strncmp(sql,"SELECT",6)) {
    uint64_t until=soak_monotonic_ns()+200000u;
    while(soak_monotonic_ns()<until) { /* deterministic 0.2ms I/O-cost model */ }
  }
  return 0;
}
static int retirement_test_step(EdrContextStore *store,unsigned rows,int timed,int pressure,
                                EdrContextRetirement *out) {
  unsigned elapsed=0;
  compact_exec(store->db,"BEGIN IMMEDIATE;");
  uint64_t deadline=soak_monotonic_ns()+20000000u;
  if(timed==2) sqlite3_trace_v2(store->db,SQLITE_TRACE_STMT,retirement_slow_select,NULL);
  int rc=edr_context_store_retire_candidate(store,"resume",pressure,rows,4u*1024u*1024u,
      timed==2 ? retirement_real_deadline : timed ? retirement_test_deadline : NULL,
      timed==2 ? (void *)&deadline : (void *)&elapsed,out);
  if(timed==2) sqlite3_trace_v2(store->db,0,NULL,NULL);
  if(rc<0) fprintf(stderr,"retirement step: %s\n",store->error);
  compact_exec(store->db,rc<0 ? "ROLLBACK;" : "COMMIT;");
  assert(out->work_rows<=rows && out->payload_bytes<=4u*1024u*1024u);
  return rc;
}
static void retirement_progress_crash_child(const char *path,int phase) {
  sqlite3 *db=NULL; EdrContextStore store; EdrContextRetirement out;
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA cache_size=1;");
  assert(edr_context_store_open(&store,db)==0);
  if(!phase) sqlite3_commit_hook(db,migration_crash_commit,NULL);
  assert(retirement_test_step(&store,64u,0,0,&out)==2);
  assert(out.references>0);
  migration_crash_commit(NULL);
}
static void test_candidate_retirement_resumable(void) {
  const int64_t now=INT64_C(1700007200000000000), old=INT64_C(1700000000000000000);
  for(int format=0;format<=2;++format) {
    for(int timed=0;timed<=2;++timed) {
      char path[512]; sqlite3 *db=NULL; EdrContextStore store; EdrContextRetirement out;
      unsigned refs=timed ? 123u : 3222u, turns=0, interrupted=0, removed=0;
      assert(make_test_sqlite_path(path,sizeof(path))==0);
      edr_local_evidence_cache_test_set_now_unix_ns(now);
      assert(test_open_legacy_context(path,32,1)==0); edr_local_evidence_cache_close();
      assert(sqlite3_open(path,&db)==SQLITE_OK);
      retention_group_fixture(db,"resume",1,old,old,old+1);
      retention_group_fixture(db,"unknown-keep",0,old,old,old+1);
      char *query=sqlite3_mprintf(
          "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<%u) "
          "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
          "SELECT printf('f%%06d',x),'retention-endpoint','retention-tenant',printf('%%01400d',x),1,1 FROM n;"
          "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key) "
          "SELECT fact_id,'resume',fact_id,'\"resume\"',1,'local_manifest','' FROM context_facts;",refs);
      assert(query); compact_exec(db,query); sqlite3_free(query);
      retention_ref_fixture(db,"unknown-keep","f000001",old);
      assert(edr_context_store_open(&store,db)==0);
      if(format) {
        unsigned moved=0;int complete=0;
        assert(edr_context_store_begin_upgrade(&store)==0);
        do { int mr=edr_context_store_migrate_batch(&store,64u,&moved,&complete); if(mr) fprintf(stderr,"progress fixture migration: %s\n",store.error); assert(mr==0); }
        while(format==2 && !complete);
      }
      assert(edr_context_store_install_retention_guards(&store)==0);
      assert(compact_scalar(db,"PRAGMA user_version")==format);
      if(!timed && format!=1) {
        compact_exec(db,"BEGIN IMMEDIATE;");
        if(!format) compact_exec(db,
            "INSERT INTO context_facts VALUES('','retention-endpoint','retention-tenant','{}',1,1);"
            "INSERT INTO candidate_context_refs VALUES('invalid-empty','resume','','\"resume\"',1,'local_manifest','');");
        else compact_exec(db,
            "INSERT INTO context_facts VALUES('negative','retention-endpoint','retention-tenant','{}',1,1);"
            "INSERT INTO context_fact_keys VALUES(-1,'negative');"
            "INSERT INTO compact_context_refs(candidate_key,fact_key,artifact_override,created_ns,upload_status,minio_key) "
            "SELECT id,-1,'invalid-negative',1,'local_manifest','' FROM context_candidates WHERE candidate_id='resume';");
        assert(edr_context_store_retire_candidate(&store,"resume",0,4096u,4096000u,NULL,NULL,&out)==-1);
        assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'")==refs+1u);
        assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='resume' AND local_retention_state='retained'")==1);
        compact_exec(db,"ROLLBACK;");
      }
      compact_exec(db,"CREATE TABLE progress_expected AS SELECT * FROM materialized_artifacts WHERE candidate_id='unknown-keep';");
      assert(retirement_test_step(&store,timed ? 4096u : 128u,timed,0,&out)==2);
      assert(out.progressed>0 && out.references==0);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'")==refs);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM materialized_artifacts WHERE candidate_id='resume'")==refs+1u);
      /* A new delivery relationship on an ALREADY checked edge invalidates
       * the cursor; the next proof must start again and preserve every byte. */
      compact_exec(db,"UPDATE candidate_context_refs SET upload_status='pending' WHERE candidate_id='resume' AND fact_id='f000001';");
      if(format) compact_exec(db,"UPDATE compact_context_refs SET upload_status='pending' WHERE candidate_key=(SELECT id FROM context_candidates WHERE candidate_id='resume') "
          "AND fact_key=(SELECT id FROM context_fact_keys WHERE fact_id='f000001');");
      assert(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress")==0);
      int rc=2;
      for(unsigned i=0;i<256 && rc==2;++i) rc=retirement_test_step(&store,4096u,0,0,&out);
      assert(rc==1 && compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'")==refs);
      compact_exec(db,"UPDATE candidate_context_refs SET upload_status='local_manifest' WHERE candidate_id='resume';");
      if(format) compact_exec(db,"UPDATE compact_context_refs SET upload_status='local_manifest' WHERE candidate_key=(SELECT id FROM context_candidates WHERE candidate_id='resume');");
      sqlite3 *reader=NULL;assert(sqlite3_open(path,&reader)==SQLITE_OK);
      compact_exec(reader,"BEGIN;");
      assert(compact_scalar(reader,"SELECT COUNT(*) FROM materialized_artifacts WHERE candidate_id='resume'")==refs+1u);
      while(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2")==0) {
        assert(++turns<256);
        rc=retirement_test_step(&store,timed ? 4096u : 128u,timed,1,&out);
        assert(rc==2 && out.progressed>0); removed+=out.references; ++interrupted;
      }
      assert(compact_scalar(db,"SELECT COUNT(*) FROM materialized_artifacts WHERE candidate_id='resume'")==0);
      assert(compact_scalar(db,"SELECT reason FROM context_retirement_progress WHERE candidate_id='resume'")==1);
      assert(compact_scalar(db,"PRAGMA user_version")==format+3);
      /* A pinned WAL snapshot keeps the original complete evidence. */
      assert(compact_scalar(reader,"SELECT COUNT(*) FROM materialized_artifacts WHERE candidate_id='resume'")==refs+1u);
      compact_exec(reader,"COMMIT;");assert(sqlite3_close(reader)==SQLITE_OK);
      assert(sqlite3_exec(db,"UPDATE p0_candidates SET local_retention_state='retained' WHERE candidate_id='resume';",NULL,NULL,NULL)!=SQLITE_OK);
      assert(sqlite3_exec(db,"UPDATE artifacts SET upload_status='pending' WHERE candidate_id='resume';",NULL,NULL,NULL)!=SQLITE_OK);
      assert(sqlite3_exec(db,"UPDATE candidate_context_refs SET upload_status='pending' WHERE candidate_id='resume';",NULL,NULL,NULL)!=SQLITE_OK ||
          compact_scalar(db,"SELECT COUNT(*) FROM candidate_context_refs WHERE candidate_id='resume'")==0);
      if(format) assert(sqlite3_exec(db,"UPDATE compact_context_refs SET upload_status='pending' WHERE candidate_key=(SELECT id FROM context_candidates WHERE candidate_id='resume');",NULL,NULL,NULL)!=SQLITE_OK ||
          compact_scalar(db,"SELECT COUNT(*) FROM compact_context_refs WHERE candidate_key=(SELECT id FROM context_candidates WHERE candidate_id='resume')")==0);
      /* One failed drain transaction cannot lose its already committed cursor. */
      int64_t before=compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'");
      compact_exec(db,"CREATE TRIGGER progress_fault BEFORE DELETE ON context_facts BEGIN SELECT RAISE(ABORT,'synthetic drain failure'); END;");
      assert(retirement_test_step(&store,128u,0,0,&out)==-1);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'")==before);
      compact_exec(db,"DROP TRIGGER progress_fault;");
      assert(sqlite3_close(db)==SQLITE_OK);
      if(!timed) {
        for(int crash=0;crash<=1;++crash) {
          run_cache_crash_child(path,"--crash-retirement-progress",crash);
          assert(sqlite3_open(path,&db)==SQLITE_OK);
          int64_t after=compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'");
          assert(crash ? after<before : after==before);
          removed+=(unsigned)(before-after);before=after;
          assert(sqlite3_close(db)==SQLITE_OK);
        }
      }
      /* Actual cache startup accepts the durable drain marker. Resource pressure
       * suppresses maintenance here so the persisted state can be inspected. */
      s_test_pressure=true;assert(test_open_legacy_context(path,32,1)==0);
      char output[2048];
      EdrParentContextQuery q={"retention-tenant","retention-endpoint","resume",42,123,
          UINT64_C(133444000000000000),old-1,old+1,now/1000000+60000,EDR_PARENT_CONTEXT_FIELD_NAME};
      assert(edr_local_evidence_cache_query_parent_context_json(&q,output,sizeof(output))==0);
      assert(strstr(output,"unavailable_or_expired") && strstr(output,"\"absence_is_evidence\":false"));
      edr_local_evidence_cache_close();s_test_pressure=false;
      assert(sqlite3_open(path,&db)==SQLITE_OK);assert(edr_context_store_open(&store,db)==0);
      do {
        assert(++turns<512);
        rc=retirement_test_step(&store,timed ? 4096u : 128u,timed,0,&out);
        assert(rc==0 || rc==2);assert(out.progressed>0);
        assert(out.pressure==1); /* pressure may subside during physical drain */
        removed+=out.references;if(rc==2)++interrupted;
      } while(rc==2);
      assert(removed==refs);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress")==0);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='resume'")==0);
      assert(compact_scalar(db,"PRAGMA user_version")==store.format);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM context_facts")==1);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT * FROM progress_expected EXCEPT SELECT * FROM materialized_artifacts)")==0);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT * FROM materialized_artifacts WHERE candidate_id='unknown-keep' EXCEPT SELECT * FROM progress_expected)")==0);
      printf("retirement_progress format=%d refs=%u deadline=%d turns=%u yields=%u resumed=1 shared_fact=1 pending_protected=1\n",format,refs,timed,turns,interrupted);
      assert(!fflush(stdout));
      assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    }
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_retirement_fence_atomic_and_last_owner(void) {
  for(int format=0;format<=2;++format) {
    char path[512];sqlite3 *db=NULL;EdrContextStore store;EdrContextRetirement out;
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    assert(test_open_legacy_context(path,32,1)==0);edr_local_evidence_cache_close();
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    retention_group_fixture(db,"first",1,1,1,2);retention_group_fixture(db,"second",1,1,1,2);
    compact_exec(db,"WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<32) "
        "INSERT INTO context_facts SELECT printf('f%d',x),'retention-endpoint','retention-tenant','{}',1,1 FROM n;"
        "INSERT INTO candidate_context_refs SELECT p.candidate_id||f.fact_id,p.candidate_id,f.fact_id,"
        "'\"'||p.candidate_id||'\"',1,'local_manifest','' FROM p0_candidates p CROSS JOIN context_facts f;");
    retention_upgrade_refs(db,format);assert(edr_context_store_open(&store,db)==0);
    const char *ids[]={"first","second"};
    for(unsigned i=0;i<2;++i) {
      int phase=0,rolled_back=0;unsigned turns=0;
      while(!phase) {
        assert(++turns<128);compact_exec(db,"BEGIN IMMEDIATE;");
        assert(edr_context_store_retire_candidate(&store,ids[i],1,16,4096000,NULL,NULL,&out)==2);
        phase=(int)compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='first' AND local_retention_state='retirement_eligible';");
        if(i)phase=(int)compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='second' AND local_retention_state='retirement_eligible';");
        if(phase && !i && !rolled_back) {
          assert(compact_scalar(db,"PRAGMA user_version")==format+3);
          compact_exec(db,"ROLLBACK;");rolled_back=1;phase=0;
          assert(compact_scalar(db,"PRAGMA user_version")==format);
          assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE local_retention_state='retirement_eligible'")==0);
        } else compact_exec(db,"COMMIT;");
      }
    }
    for(unsigned i=0;i<2;++i) {
      unsigned turns=0;int rc;
      do {
        assert(++turns<128);compact_exec(db,"BEGIN IMMEDIATE;");
        rc=edr_context_store_retire_candidate(&store,ids[i],0,16,4096000,NULL,NULL,&out);
        assert(rc==0 || rc==2);compact_exec(db,"COMMIT;");
      } while(rc==2);
      assert(compact_scalar(db,"PRAGMA user_version")==format+(i ? 0 : 3));
      if(!i) {assert(sqlite3_close(db)==SQLITE_OK);assert(sqlite3_open(path,&db)==SQLITE_OK);assert(edr_context_store_open(&store,db)==0);}
    }
    assert(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress")==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
    assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    printf("retirement_fence format=%d transaction_rollback=1 multiple_drains=1 last_owner_clears=1 reopen=1\n",format);
  }
}

static void compact_startup_rowset_hash(sqlite3 *db, const char *sql, char out[65]);

/* Compare observable rows and every work-budget result against the supported
 * full-read path. Encoding and storage class are real SQLite properties. */
static void retirement_contract_hash(EdrContextStore *store, char out[65]) {
  static const char *queries[] = {
    "SELECT * FROM p0_candidates ORDER BY candidate_id",
    "SELECT * FROM artifacts ORDER BY artifact_id",
    "SELECT * FROM context_facts ORDER BY fact_id",
    "SELECT * FROM candidate_context_refs ORDER BY artifact_id",
    "SELECT * FROM context_retirement_progress ORDER BY candidate_id",
    "SELECT * FROM context_reference_projection ORDER BY artifact_id",
    "SELECT * FROM materialized_artifacts ORDER BY artifact_id",
    "PRAGMA user_version",
    "SELECT * FROM context_candidates ORDER BY id",
    "SELECT * FROM context_fact_keys ORDER BY id",
    "SELECT * FROM compact_context_refs ORDER BY id"
  };
  EdrSha256Ctx digest; uint8_t raw[32]; char part[65];
  edr_sha256_init(&digest);
  unsigned count = store->format ? 11u : 8u;
  for (unsigned i = 0; i < count; ++i) {
    compact_startup_rowset_hash(store->db, queries[i], part);
    edr_sha256_update(&digest, (const uint8_t *)part, 64u);
  }
  edr_sha256_final(&digest, raw);
  for (unsigned i = 0; i < 32u; ++i) snprintf(out + 2u*i, 3u, "%02x", raw[i]);
}

static void retirement_contract_equal(const EdrContextRetirement *a,
                                      const EdrContextRetirement *b) {
  assert(a->candidates == b->candidates && a->references == b->references &&
      a->artifacts == b->artifacts && a->facts == b->facts &&
      a->progressed == b->progressed && a->pressure == b->pressure &&
      a->work_rows == b->work_rows && a->payload_bytes == b->payload_bytes);
}

static int retirement_contract_trial(EdrContextStore *store, int fast,
                                      unsigned rows, uint64_t bytes,
                                      EdrContextRetirement *out, char changed[65]) {
  char before[65], restored[65]; retirement_contract_hash(store, before);
  store->use_fact_octet_length = fast;
  compact_exec(store->db, "BEGIN IMMEDIATE;");
  int rc = edr_context_store_retire_candidate(store, "octet-retire", 1,
      rows, bytes, NULL, NULL, out);
  assert(out->work_rows <= rows && out->payload_bytes <= bytes);
  assert(sqlite3_next_stmt(store->db, NULL) == NULL);
  retirement_contract_hash(store, changed);
  compact_exec(store->db, "ROLLBACK;");
  retirement_contract_hash(store, restored); assert(!strcmp(before, restored));
  return rc;
}

static int retirement_contract_compare(EdrContextStore *store, int automatic,
                                        unsigned rows, uint64_t bytes,
                                        EdrContextRetirement *out, char changed[65]) {
  EdrContextRetirement reference; char other[65];
  int rc = retirement_contract_trial(store, automatic, rows, bytes, out, changed);
  int original = retirement_contract_trial(store, 0, rows, bytes, &reference, other);
  assert(rc == original); retirement_contract_equal(out, &reference);
  assert(!strcmp(changed, other)); store->use_fact_octet_length = automatic;
  return rc;
}

static void retirement_contract_fixture(const char *path, const char *encoding,
                                         int format, int extra, sqlite3 **database,
                                         EdrContextStore *store) {
  sqlite3 *db = NULL; sqlite3_stmt *st = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  char *sql = sqlite3_mprintf("PRAGMA encoding=%Q;CREATE TABLE encoding_fixture(value);", encoding);
  assert(sql); compact_exec(db, sql); sqlite3_free(sql);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(test_open_legacy_context(path, 16u, 72u) == 0);
  edr_local_evidence_cache_close(); assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "PRAGMA encoding", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW &&
      !strcmp((const char *)sqlite3_column_text(st, 0), encoding));
  assert(sqlite3_finalize(st) == SQLITE_OK);
  retention_group_fixture(db, "octet-retire", 1, 1, 1, 2);
  retention_group_fixture(db, "octet-keeper", 0, 1, 1, 2);
  static const unsigned char multibyte[] = {0xe6,0xbc,0xa2,0xf0,0x9f,0x9a,0x80};
  static const char nul_text[] = {'l','e','f','t',0,(char)0xe6,(char)0xbc,(char)0xa2,'r'};
  enum { text_size = 4097 * sizeof(multibyte), blob_size = 32769 };
  char *large = malloc(text_size), *blob = malloc(blob_size); assert(large && blob);
  for (unsigned i = 0; i < text_size; ++i) large[i] = (char)multibyte[i % sizeof(multibyte)];
  for (unsigned i = 0; i < blob_size; ++i) blob[i] = (char)(i % 251u);
  const char *ids[] = {"f0-shared", "f1-multibyte", "f2-nul", "f3-blob", "f4-empty", "f5-json"};
  const char *payloads[] = {"{\"candidate_id\":null,\"value\":\"keep-\xe6\xbc\xa2\"}",
      large, nul_text, blob, "", "{\"candidate_id\":null,\"value\":1}"};
  int sizes[] = {(int)strlen(payloads[0]), text_size, (int)sizeof(nul_text), blob_size, 0,
      (int)strlen(payloads[5])};
  assert(sqlite3_prepare_v2(db, "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,"
      "manifest_template_json,created_ns,updated_ns) VALUES(?1,'retention-endpoint',"
      "'retention-tenant',?2,1,1)", -1, &st, NULL) == SQLITE_OK);
  for (unsigned i = 0; i < 6u; ++i) {
    assert(sqlite3_bind_text(st, 1, ids[i], -1, SQLITE_STATIC) == SQLITE_OK);
    assert((i == 3u ? sqlite3_bind_blob(st, 2, payloads[i], sizes[i], SQLITE_STATIC)
                    : sqlite3_bind_text(st, 2, payloads[i], sizes[i], SQLITE_STATIC)) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_reset(st) == SQLITE_OK);
    assert(sqlite3_clear_bindings(st) == SQLITE_OK);
    retention_ref_fixture(db, "octet-retire", ids[i], 1);
    if (i == 0u || i == 3u) retention_ref_fixture(db, "octet-keeper", ids[i], 1);
  }
  assert(sqlite3_finalize(st) == SQLITE_OK); free(large); free(blob);
  retention_upgrade_refs(db, format);
  if (extra) {
    compact_exec(db, "ALTER TABLE context_facts ADD COLUMN extra_payload TEXT;");
    assert(sqlite3_prepare_v2(db, "UPDATE context_facts SET extra_payload=?", -1, &st, NULL) == SQLITE_OK);
    char *padding = malloc(32769u); assert(padding); memset(padding, 'x', 32769u);
    assert(sqlite3_bind_text(st, 1, padding, 32769, SQLITE_STATIC) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK); free(padding);
  }
  assert(edr_context_store_open(store, db) == 0);
  assert(edr_context_store_install_retention_guards(store) == 0);
  assert(store->use_fact_octet_length ==
      (sqlite3_libversion_number() >= 3043000 && !strcmp(encoding, "UTF-8") && !extra));
  assert(compact_scalar(db, "SELECT typeof(manifest_template_json)='blob' AND "
      "length(manifest_template_json)=32769 FROM context_facts WHERE fact_id='f3-blob'") == 1);
  *database = db;
}

static void retirement_contract_scope(EdrContextStore *store, int automatic) {
  static const char endpoint_nul[] = "retention-endpoint\0untrusted";
  static const char tenant_nul[] = "retention-tenant\0untrusted";
  const char *values[] = {endpoint_nul, tenant_nul, "other-endpoint", "other-tenant"};
  int sizes[] = {(int)sizeof(endpoint_nul)-1, (int)sizeof(tenant_nul)-1, 14, 12};
  for (unsigned kind = 0; kind < 4u; ++kind) {
    EdrContextRetirement outputs[2]; char original[65], after[65];
    retirement_contract_hash(store, original);
    for (unsigned path = 0; path < 2u; ++path) {
      store->use_fact_octet_length = path ? 0 : automatic;
      compact_exec(store->db, "BEGIN IMMEDIATE;"); sqlite3_stmt *st = NULL;
      const char *sql = kind % 2u ? "UPDATE context_facts SET tenant_id=? WHERE fact_id='f1-multibyte'"
                                  : "UPDATE context_facts SET endpoint_id=? WHERE fact_id='f1-multibyte'";
      assert(sqlite3_prepare_v2(store->db, sql, -1, &st, NULL) == SQLITE_OK);
      assert(sqlite3_bind_text(st, 1, values[kind], sizes[kind], SQLITE_STATIC) == SQLITE_OK);
      assert(sqlite3_step(st) == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
      char invalid[65]; retirement_contract_hash(store, invalid);
      assert(edr_context_store_retire_candidate(store, "octet-retire", 1, 4096u,
          UINT64_C(16)*1024u*1024u, NULL, NULL, &outputs[path]) == 1);
      assert(outputs[path].candidates == 0 && outputs[path].references == 0 &&
          outputs[path].facts == 0 && outputs[path].artifacts == 0 && outputs[path].progressed == 0);
      assert(sqlite3_next_stmt(store->db, NULL) == NULL);
      retirement_contract_hash(store, after); assert(!strcmp(invalid, after));
      compact_exec(store->db, "ROLLBACK;"); retirement_contract_hash(store, after);
      assert(!strcmp(original, after));
    }
    retirement_contract_equal(&outputs[0], &outputs[1]);
  }
  store->use_fact_octet_length = automatic;
}

typedef struct { int negative; unsigned calls; } RetirementInvalidLength;
static void retirement_invalid_octet_length(sqlite3_context *context, int argc,
                                            sqlite3_value **values) {
  (void)values; assert(argc == 1);
  RetirementInvalidLength *state = sqlite3_user_data(context); ++state->calls;
  if (state->negative) sqlite3_result_int64(context, -1);
  else sqlite3_result_null(context);
}

static void retirement_contract_bad_length(const char *path, sqlite3 **database,
                                            EdrContextStore *store) {
  if (!store->use_fact_octet_length) return;
  for (int negative = 0; negative < 2; ++negative) {
    sqlite3 *db = *database; RetirementInvalidLength state = {negative, 0};
    EdrContextRetirement out, zero = {0}; char before[65], after[65];
    retirement_contract_hash(store, before);
    assert(sqlite3_create_function(db, "octet_length", 1, SQLITE_UTF8, &state,
        retirement_invalid_octet_length, NULL, NULL) == SQLITE_OK);
    compact_exec(db, "BEGIN IMMEDIATE;");
    assert(edr_context_store_retire_candidate(store, "octet-retire", 1, 4096u,
        UINT64_C(16)*1024u*1024u, NULL, NULL, &out) == -1);
    assert(state.calls > 0); retirement_contract_equal(&out, &zero);
    assert(sqlite3_next_stmt(db, NULL) == NULL);
    retirement_contract_hash(store, after); assert(!strcmp(before, after));
    compact_exec(db, "ROLLBACK;");
    /* Discard the connection-local override, then verify the real auto path
     * again. No invented function substitutes for an older SQLite runtime. */
    assert(sqlite3_close(db) == SQLITE_OK); assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(store, db) == 0 && store->use_fact_octet_length);
    *database = db; retirement_contract_hash(store, after); assert(!strcmp(before, after));
  }
}

static void test_retirement_literal_byte_contract(void) {
  const char *encodings[] = {"UTF-8", "UTF-16le", "UTF-16be"};
  for (unsigned encoding = 0; encoding < 3u; ++encoding) {
    for (int variant = 0; variant < (encoding ? 3 : 4); ++variant) {
      int format = variant == 3 ? 2 : variant, extra = variant == 3;
      char path[512], changed[65]; sqlite3 *db = NULL; EdrContextStore store;
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      retirement_contract_fixture(path, encodings[encoding], format, extra, &db, &store);
      int automatic = store.use_fact_octet_length; EdrContextRetirement full, out;
      retirement_contract_scope(&store, automatic);
      retirement_contract_bad_length(path, &db, &store);
      assert(retirement_contract_compare(&store, automatic, 4096u,
          UINT64_C(16)*1024u*1024u, &full, changed) == 0);
      assert(full.references == 6u && full.facts == 4u && full.candidates == 1u && full.artifacts == 1u);
      assert(full.payload_bytes > 32769u && full.work_rows > 2u && full.work_rows < 4095u);
      if (extra) assert(full.payload_bytes > UINT64_C(6)*32769u);
      uint64_t byte_limits[] = {1u, full.payload_bytes-1u, full.payload_bytes, full.payload_bytes+1u};
      unsigned row_limits[] = {1u, full.work_rows-1u, full.work_rows, full.work_rows+1u};
      for (unsigned b = 0; b < 4u; ++b) {
        int rc = retirement_contract_compare(&store, automatic, 4096u, byte_limits[b], &out, changed);
        assert(rc == 0 || rc == 2); if (b < 2u) assert(rc == 2); if (b == 3u) assert(rc == 0);
        rc = retirement_contract_compare(&store, automatic, row_limits[b], UINT64_C(16)*1024u*1024u, &out, changed);
        assert(rc == 0 || rc == 2); if (b < 2u) assert(rc == 2); if (b == 3u) assert(rc == 0);
      }
      char keeper[65], facts[65], actual[65];
      compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts WHERE candidate_id='octet-keeper' ORDER BY artifact_id", keeper);
      compact_startup_rowset_hash(db, "SELECT * FROM context_facts WHERE fact_id IN('f0-shared','f3-blob') ORDER BY fact_id", facts);
      unsigned turns = 0, removed = 0; int rc;
      do {
        assert(++turns < 64u);
        unsigned rows = 7u + turns % 3u;
        rc = retirement_contract_compare(&store, automatic, rows, 128u*1024u, &out, changed);
        assert((rc == 0 || rc == 2) && out.progressed > 0);
        EdrContextRetirement committed; compact_exec(db, "BEGIN IMMEDIATE;");
        assert(edr_context_store_retire_candidate(&store, "octet-retire", 1, rows,
            128u*1024u, NULL, NULL, &committed) == rc);
        retirement_contract_equal(&out, &committed); compact_exec(db, "COMMIT;");
        retirement_contract_hash(&store, actual); assert(!strcmp(changed, actual));
        removed += committed.references;
        if (turns == 2u) {
          assert(sqlite3_close(db) == SQLITE_OK); assert(sqlite3_open(path, &db) == SQLITE_OK);
          assert(edr_context_store_open(&store, db) == 0 && store.use_fact_octet_length == automatic);
          retirement_contract_hash(&store, actual); assert(!strcmp(changed, actual));
        }
      } while (rc == 2);
      assert(removed == 6u && compact_scalar(db, "SELECT COUNT(*) FROM context_retirement_progress") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 2);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 2);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
      assert(sqlite3_close(db) == SQLITE_OK); assert(sqlite3_open(path, &db) == SQLITE_OK);
      assert(edr_context_store_open(&store, db) == 0 && store.use_fact_octet_length == automatic);
      compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts WHERE candidate_id='octet-keeper' ORDER BY artifact_id", actual);
      assert(!strcmp(keeper, actual));
      compact_startup_rowset_hash(db, "SELECT * FROM context_facts WHERE fact_id IN('f0-shared','f3-blob') ORDER BY fact_id", actual);
      assert(!strcmp(facts, actual));
      assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
      printf("retirement_literal_contract encoding=%s format=%d extra=%d auto=%d slices=%u budget_boundaries=1 rollback=1 scope_protected=1 keeper_reopen=1\n",
          encodings[encoding], format, extra, automatic, turns);
    }
  }
}

static void test_compact_process_crash_recovery(void) {
  for (int phase = 0; phase < 4; ++phase) {
    char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    migration_fixture(path);
    run_cache_crash_child(path, "--crash-cache-migration", phase);
    sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
    compact_assert_projection(db);
    assert(compact_scalar(db, "PRAGMA user_version") == (phase == 0 ? 0 : 1));
    if (phase) assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == (phase == 2 ? 1 : 0));
    assert(sqlite3_close(db) == SQLITE_OK);
    EdrEvidenceMigrationResult result;
    assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &result) == 0);
    assert(result.complete && result.format == 2);
    assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
    assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
  }
}

static void test_compact_full_busy_and_unknown_format(void) {
  char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  migration_fixture(path);
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "BEGIN IMMEDIATE");
  EdrEvidenceMigrationResult result;
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &result) == -1);
  assert(strstr(result.error, "busy"));
  compact_exec(db, "ROLLBACK"); compact_assert_projection(db);
  EdrContextStore store; assert(edr_context_store_open(&store, db) == 0);
  assert(edr_context_store_begin_upgrade(&store) == 0);
  compact_exec(db, "WITH c(v) AS (SELECT replace(hex(zeroblob(10000)),'0','a')) "
                   "INSERT INTO candidate_context_refs SELECT c.v||':post_context:'||replace(hex(zeroblob(32)),'0','a'),"
                   "c.v,f.fact_id,json_quote(c.v),9000000000000000200,'local','' FROM c,context_facts f LIMIT 1;"
                   "DROP TABLE migration_expected;CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;"
                   "CREATE TABLE space_fixture(payload BLOB);"
                   "INSERT INTO space_fixture SELECT zeroblob((freelist_count+1)*4096) FROM pragma_freelist_count;");
  char limit[96]; snprintf(limit, sizeof(limit), "PRAGMA max_page_count=%lld", (long long)compact_scalar(db, "PRAGMA page_count"));
  compact_exec(db, limit);
  unsigned moved = 0; int complete = 0;
  assert(edr_context_store_migrate_batch(&store, 64, &moved, &complete) == -1);
  if (!strstr(store.error, "full")) fprintf(stderr, "migration failure: %s\n", store.error);
  assert(strstr(store.error, "full"));
  assert(moved == 0 && !complete); compact_assert_projection(db);
  compact_exec(db, "PRAGMA max_page_count=100000;PRAGMA user_version=99");
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &result) == -1);
  assert(strstr(result.error, "unsupported"));
  assert(edr_local_evidence_cache_open(path, 16, 24) == -1);
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  assert(compact_scalar(db, "PRAGMA user_version") == 99);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
}

static long rejected_format_file_digest(const char *path, uint8_t digest[32]) {
  FILE *f = fopen(path, "rb");
  if (!f && errno == ENOENT) return -1;
  assert(f);
  EdrSha256Ctx sha;
  edr_sha256_init(&sha);
  uint8_t buf[4096];
  size_t n;
  while ((n = fread(buf, 1, sizeof(buf), f)) != 0)
    edr_sha256_update(&sha, buf, n);
  assert(!ferror(f));
  long size = ftell(f);
  assert(size >= 0 && fclose(f) == 0);
  edr_sha256_final(&sha, digest);
  return size;
}

static void test_reject_committed_wal_format(const char *entry) {
  char path[512], wal[520];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  snprintf(wal, sizeof(wal), "%s-wal", path);
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL) == SQLITE_OK);
  compact_exec(db, "PRAGMA journal_mode=WAL;PRAGMA wal_autocheckpoint=0;"
                   "CREATE TABLE retained(id INTEGER PRIMARY KEY);PRAGMA user_version=1;");
  assert(sqlite3_wal_checkpoint_v2(db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);
  uint8_t main_before[32], wal_before[32], after[32];
  long main_size = rejected_format_file_digest(path, main_before);
  compact_exec(db, "BEGIN;INSERT INTO retained VALUES(42);PRAGMA user_version=6;COMMIT;");
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(main_size > 0 && rejected_format_file_digest(path, after) == main_size);
  assert(!memcmp(main_before, after, sizeof(after)));
  long wal_size = rejected_format_file_digest(wal, wal_before);
  assert(wal_size > 32);

  if (!strcmp(entry, "preflight")) {
    assert(edr_local_evidence_cache_startup_preflight(path, 32) == -1);
  } else if (!strcmp(entry, "open")) {
    EdrEvidenceCacheStatus status;
    assert(edr_local_evidence_cache_open(path, 32, 24) == -1);
    edr_local_evidence_cache_get_status(&status);
    assert(!status.db_open && !strcmp(status.last_error, "unsupported evidence cache format 6"));
  } else {
    assert(!strcmp(entry, "migrate"));
    EdrEvidenceMigrationResult result;
    assert(edr_local_evidence_cache_migrate(path, 32, 2000, NULL, NULL, &result) == -1);
    assert(!result.complete && !result.moved_refs && result.format == 6 && strstr(result.error, "unsupported"));
  }
  long wal_after = rejected_format_file_digest(wal, after);
  int wal_equal = wal_after == wal_size && !memcmp(wal_before, after, sizeof(after));
  long main_after = rejected_format_file_digest(path, after);
  int main_equal = main_after == main_size && !memcmp(main_before, after, sizeof(after));
  printf("rejected_format entry=%s main_bytes=%ld wal_before=%ld wal_after=%ld main_equal=%d wal_equal=%d\n",
         entry, main_size, wal_size, wal_after, main_equal, wal_equal);
  fflush(stdout);
  assert(main_equal && wal_equal);
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(compact_scalar(db, "PRAGMA user_version") == 6 && compact_scalar(db, "SELECT id FROM retained") == 42);
  assert(sqlite3_close(db) == SQLITE_OK);
  cleanup_test_sqlite_path(path);
}

static void test_compact_migration_budget_and_storage_types(void) {
  char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  migration_fixture(path);
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "UPDATE candidate_context_refs SET created_ns='invalid' WHERE rowid=1;"
                   "DROP TABLE migration_expected;CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
  assert(sqlite3_close(db) == SQLITE_OK);
  EdrEvidenceMigrationResult result;
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &result) == -1);
  assert(strstr(result.error, "storage type"));
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  compact_exec(db, "UPDATE candidate_context_refs SET created_ns=9000000000000000200 WHERE rowid=1;"
                   "WITH c(v) AS (SELECT replace(hex(zeroblob(262144)),'0','a')) "
                   "INSERT INTO candidate_context_refs SELECT c.v||':post_context:'||replace(hex(zeroblob(32)),'0','a'),"
                   "c.v,f.fact_id,json_quote(c.v),9000000000000000200,'local','' FROM c,context_facts f LIMIT 1;"
                   "DROP TABLE migration_expected;CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
  uint32_t budget = (uint32_t)((compact_scalar(db, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size") + 1048575) / 1048576) + 2;
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_migrate(path, budget, 10000, NULL, NULL, &result) == -1);
  assert(strstr(result.error, "reserve") || strstr(result.error, "full"));
  assert(result.peak_physical_bytes <= (uint64_t)budget * 1048576);
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_migrate(path, budget + 16, 10000, NULL, NULL, &result) == 0);
  assert(result.complete && result.format == 2);
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
}

static int migration_cancel(void *context) { (void)context; return 1; }

static uint32_t near_full_migration_fixture(const char *path) {
  migration_fixture(path);
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db,
    "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096) "
    "INSERT INTO context_facts SELECT printf('pressure-%064x',(i*137)%4096),'ep','tenant',"
    "'{\"candidate_id\":null,\"type\":11}',9000000000000000200,9000000000000000200 FROM n;"
    "WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<4096),"
    "c(v,i) AS (SELECT printf('candidate-%04d-',i%32)||replace(hex(zeroblob(100)),'0','a'),i FROM n) "
    "INSERT INTO candidate_context_refs SELECT c.v||':post_context:'||printf('%064x',(i*137)%4096),"
    "c.v,printf('pressure-%064x',(i*137)%4096),json_quote(c.v),9000000000000000200,'local','' FROM c;"
    "DROP TABLE migration_expected;CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;"
    "CREATE TABLE migration_pressure_fixture(payload BLOB);");
  sqlite3_int64 bytes = compact_scalar(db, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size");
  uint32_t budget = (uint32_t)((bytes + 1048575) / 1048576) + 3;
  sqlite3_int64 padding = (sqlite3_int64)budget * 1048576 - 1572864 - bytes;
  char sql[128]; snprintf(sql, sizeof(sql), "INSERT INTO migration_pressure_fixture VALUES(zeroblob(%lld))", (long long)padding);
  compact_exec(db, sql); compact_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)");
  bytes = compact_scalar(db, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size");
  assert((sqlite3_int64)budget * 1048576 - bytes >= 1048576);
  assert((sqlite3_int64)budget * 1048576 - bytes < 1572864);
  assert(sqlite3_close(db) == SQLITE_OK);
  return budget;
}

static int near_full_migration_can_resume(int rc, const EdrEvidenceMigrationResult *result,
                                         unsigned attempts) {
  /* The API deadline bounds one invocation, not completion of an entire
   * cache. No cancellation callback is supplied by the caller below. */
  return rc == -1 && attempts < 3 && !result->complete && result->format == 1 &&
         result->moved_refs > 0 && result->elapsed_ms >= 60000 &&
         strcmp(result->error, "migration cancelled or deadline exceeded; resume from committed batches") == 0;
}

static void test_near_full_migration_resume_admission(void) {
  EdrEvidenceMigrationResult result = {0};
  result.format = 1; result.moved_refs = 64; result.elapsed_ms = 60000;
  strcpy(result.error, "migration cancelled or deadline exceeded; resume from committed batches");
  assert(near_full_migration_can_resume(-1, &result, 1));
  assert(near_full_migration_can_resume(-1, &result, 2));
  assert(!near_full_migration_can_resume(-1, &result, 3));
  assert(!near_full_migration_can_resume(0, &result, 1));
  result.moved_refs = 0;
  assert(!near_full_migration_can_resume(-1, &result, 1));
  result.moved_refs = 64; result.elapsed_ms = 59999;
  assert(!near_full_migration_can_resume(-1, &result, 1));
  result.elapsed_ms = 60000; result.complete = 1;
  assert(!near_full_migration_can_resume(-1, &result, 1));
  result.complete = 0; result.format = 2;
  assert(!near_full_migration_can_resume(-1, &result, 1));
  result.format = 1;
  strcpy(result.error, "migration reference batch exceeds physical reserve; committed batches remain resumable");
  assert(!near_full_migration_can_resume(-1, &result, 1));
  strcpy(result.error, "migration SQLite failure: database or disk is full");
  assert(!near_full_migration_can_resume(-1, &result, 1));
}

static void near_full_migrate_to_completion(const char *path, uint32_t budget,
                                           uint64_t committed) {
  EdrEvidenceMigrationResult result;
  /* Keep the original per-invocation deadline and storage budget. At most
   * three calls may finish already committed work; the CTest timeout still
   * applies to the whole test. An error or lack of progress is never retried. */
  for (unsigned attempt = 1; attempt <= 3; ++attempt) {
    int rc = edr_local_evidence_cache_migrate(path, budget, 60000, NULL, NULL, &result);
    fprintf(stderr, "near-full migration result: attempt=%u rc=%d elapsed_ms=%llu moved=%llu batches=%llu peak_bytes=%llu budget_bytes=%llu\n",
            attempt, rc, (unsigned long long)result.elapsed_ms, (unsigned long long)result.moved_refs,
            (unsigned long long)result.batches, (unsigned long long)result.peak_physical_bytes,
            (unsigned long long)budget * 1048576u);
    if (rc) fprintf(stderr, "near-full migration: %s (%llu moved)\n", result.error, (unsigned long long)result.moved_refs);
    assert(result.peak_physical_bytes <= (uint64_t)budget * 1048576);
    /* Reject every other failure before treating its result as committed
     * progress, including a zero-progress deadline and exhaustion of retries. */
    assert(rc == 0 || near_full_migration_can_resume(rc, &result, attempt));
    assert(committed <= 4099 && result.moved_refs <= 4099 - committed);
    committed += result.moved_refs;
    sqlite3 *db = NULL;
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    compact_assert_projection(db);
    assert(compact_scalar(db, "PRAGMA user_version") == result.format);
    assert((uint64_t)compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == committed);
    assert((uint64_t)compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 4099 - committed);
    assert(sqlite3_close(db) == SQLITE_OK);
    if (rc == 0) {
      assert(result.complete && result.format == 2 && committed == 4099);
      return;
    }
  }
  assert(0 && "near-full migration did not complete within three bounded invocations");
}

static void test_compact_near_full_migration_releases_clean_pages(void) {
  char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  uint32_t budget = near_full_migration_fixture(path);
  near_full_migrate_to_completion(path, budget, 0);
  cleanup_test_sqlite_path(path);
}

static int migration_cancel_after_progress(void *context) {
  unsigned *remaining = (unsigned *)context;
  if (*remaining) --*remaining;
  return *remaining == 0;
}

static void test_compact_near_full_cancel_resume(void) {
  char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  uint32_t budget = near_full_migration_fixture(path);
  unsigned callbacks = 200;
  EdrEvidenceMigrationResult result;
  assert(edr_local_evidence_cache_migrate(path, budget, 60000,
      migration_cancel_after_progress, &callbacks, &result) == -1);
  assert(!result.complete && result.format == 1 && strstr(result.error, "cancelled"));
  assert(result.moved_refs > 0 && result.moved_refs < 4099);
  assert(result.peak_physical_bytes <= (uint64_t)budget * 1048576);
  uint64_t committed = result.moved_refs;
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  assert(sqlite3_close(db) == SQLITE_OK);
  near_full_migrate_to_completion(path, budget, committed);
  cleanup_test_sqlite_path(path);
}

static void test_compact_near_full_existing_page_rewrites(void) {
  char path[512]; assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  migration_fixture(path);
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  /* Model a large in-place page rewrite independently of private evidence and
   * platform-specific B-tree layouts. The trigger changes only test padding;
   * every evidence row must keep its original projection. These dirty pages
   * need WAL space, but the enforced main-file cap limits file growth. */
  compact_exec(db,
    "CREATE TABLE migration_rewrite_fixture(payload BLOB);"
    "INSERT INTO migration_rewrite_fixture VALUES(zeroblob(720000));"
    "CREATE TRIGGER migration_rewrite_existing AFTER DELETE ON candidate_context_refs BEGIN "
    "UPDATE migration_rewrite_fixture SET payload=CAST(replace(hex(zeroblob(360000)),'0','x') AS BLOB); END;"
    "CREATE TABLE migration_pressure_fixture(payload BLOB);");
  sqlite3_int64 bytes = compact_scalar(db, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size");
  uint32_t budget = (uint32_t)((bytes + 1048575) / 1048576) + 4;
  sqlite3_int64 padding = (sqlite3_int64)budget * 1048576 - 1310720 - bytes;
  char sql[128]; snprintf(sql, sizeof(sql), "INSERT INTO migration_pressure_fixture VALUES(zeroblob(%lld))", (long long)padding);
  compact_exec(db, sql); compact_exec(db, "PRAGMA wal_checkpoint(TRUNCATE)");
  assert(sqlite3_close(db) == SQLITE_OK);
  EdrEvidenceMigrationResult result;
  int rc = edr_local_evidence_cache_migrate(path, budget, 10000, NULL, NULL, &result);
  if (rc) fprintf(stderr, "existing-page migration: %s\n", result.error);
  assert(rc == 0 && result.complete && result.format == 2 && result.moved_refs == 3);
  assert(result.peak_physical_bytes <= (uint64_t)budget * 1048576);
  assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
  assert(compact_scalar(db, "SELECT length(payload) FROM migration_rewrite_fixture") == 720000);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
}

static void test_compact_time_index_order_and_legacy_compatibility(void) {
  char path[512];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL; EdrContextStore store;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(edr_context_store_open(&store, db) == 0 && store.format == 0);
  assert(edr_context_store_begin_upgrade(&store) == 0 && store.format == 1);
  compact_exec(db,
      "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<32) "
      "INSERT INTO context_candidates(id,candidate_id,candidate_id_json) "
      "SELECT x,'time-owner-'||x,'\"time-owner-'||x||'\"' FROM n;"
      "WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<4096) "
      "INSERT INTO context_facts(fact_id,manifest_template_json) "
      "SELECT 'time-fact-'||x,'{\"candidate_id\":null,\"n\":'||x||'}' FROM n;"
      "INSERT INTO context_fact_keys(id,fact_id) "
      "SELECT CAST(substr(fact_id,11) AS INTEGER),fact_id FROM context_facts;"
      "INSERT INTO compact_context_refs(id,candidate_key,fact_key,artifact_override,created_ns) "
      "SELECT id,32-(id%32),id,'time-ref-'||id,CASE WHEN id<=16 THEN NULL ELSE 1000 END "
      "FROM context_fact_keys ORDER BY id DESC;"
      "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
  unsigned moved = 0; int complete = 0;
  assert(edr_context_store_migrate_batch(&store, 64, &moved, &complete) == 0);
  assert(complete && moved == 0 && store.format == 2);
  /* Equal timestamps deliberately interleave candidate keys. The oldest-id
   * consumer must return stable ties without sorting the entire reference
   * population; NULL timestamps retain the existing SQLite ordering. */
  const char *oldest = "SELECT id,created_ns FROM compact_context_refs ORDER BY created_ns,id LIMIT 512;";
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, oldest, -1, &st, NULL) == SQLITE_OK);
  for (unsigned id = 1; id <= 512; ++id) {
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(sqlite3_column_int64(st, 0) == (sqlite3_int64)id);
    assert(id <= 16 ? sqlite3_column_type(st, 1) == SQLITE_NULL :
        sqlite3_column_int64(st, 1) == 1000);
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  assert(sqlite3_stmt_status(st, SQLITE_STMTSTATUS_SORT, 0) == 0);
  sqlite3_finalize(st); st = NULL;
  compact_assert_projection(db);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  /* The original format-1/2 definition is still a supported physical layout.
   * Opening it must not trigger an unsolicited index rebuild or alter rows. */
  compact_exec(db, "DROP INDEX idx_compact_context_time;"
      "CREATE INDEX idx_compact_context_time ON compact_context_refs(created_ns,candidate_key);");
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_index_info('idx_compact_context_time')") == 2);
  assert(edr_context_store_open(&store, db) == 0 && store.format == 2);
  compact_assert_projection(db);
  assert(sqlite3_prepare_v2(db, oldest, -1, &st, NULL) == SQLITE_OK);
  for (unsigned id = 1; id <= 512; ++id) {
    assert(sqlite3_step(st) == SQLITE_ROW);
    assert(sqlite3_column_int64(st, 0) == (sqlite3_int64)id);
  }
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  assert(sqlite3_close(db) == SQLITE_OK);
  cleanup_test_sqlite_path(path);
}

static void test_compact_format_resume_and_projection(void) {
  char path[512];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  sqlite_exec_create_legacy_context_artifacts(path, 0);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db,
      "INSERT INTO candidate_context_refs SELECT 'historical-opaque-artifact','legacy-a',fact_id,"
      "'\"legacy-a\" ',NULL,NULL,NULL FROM candidate_context_refs WHERE candidate_id='legacy-b';"
      "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
  EdrContextStore store;
  assert(edr_context_store_open(&store, db) == 0 && store.format == 0);
  assert(edr_context_store_begin_upgrade(&store) == 0 && store.format == 1);
  compact_exec(db, "CREATE TRIGGER fail_compact_batch BEFORE INSERT ON compact_context_refs "
                   "WHEN (SELECT COUNT(*) FROM compact_context_refs)>0 BEGIN SELECT RAISE(ABORT,'injected batch failure'); END;");
  unsigned moved = 0; int complete = 0;
  assert(edr_context_store_migrate_batch(&store, 64, &moved, &complete) == -1);
  assert(moved == 0 && !complete);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 4);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 0);
  compact_assert_projection(db);
  compact_exec(db, "DROP TRIGGER fail_compact_batch;");
  assert(edr_context_store_migrate_batch(&store, 1, &moved, &complete) == 0);
  assert(moved == 1 && !complete);
  compact_assert_projection(db);
  assert(sqlite3_close(db) == SQLITE_OK);
  /* Normal runtime opens and preserves a partly migrated cache. */
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_assert_projection(db);
  assert(compact_scalar(db, "PRAGMA user_version") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 1);
  assert(sqlite3_close(db) == SQLITE_OK);
  EdrEvidenceMigrationResult result;
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, migration_cancel, NULL, &result) == -1);
  assert(result.moved_refs == 0 && !result.complete);
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &result) == 0);
  assert(result.complete && result.format == 2 && result.moved_refs == 3);
  assert(result.peak_physical_bytes <= UINT64_C(16) * 1024 * 1024);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_assert_projection(db);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs WHERE created_ns IS NULL AND upload_status IS NULL AND minio_key IS NULL") == 1);
  assert(edr_context_store_open(&store, db) == 0 && store.format == 2);
  unsigned removed = 0;
  assert(edr_context_store_collect_facts(&store, &removed) == 0 && removed == 0);
  compact_assert_projection(db);
  unsigned facts_removed = 0;
  assert(edr_context_store_evict(&store, 1, 2, &removed, &facts_removed) == 0 && removed == 2);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts WHERE artifact_type='post_context'") >= 2);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  assert(sqlite3_close(db) == SQLITE_OK);
  cleanup_test_sqlite_path(path);
}

static void reclaim_fixture(const char *path, int format) {
  assert(test_open_legacy_context(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL; EdrContextStore store;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(edr_context_store_open(&store, db) == 0);
  compact_exec(db,
      "INSERT INTO p0_candidates(candidate_id,event_time_ns) VALUES('live',9000000000000000000);"
      "INSERT INTO context_facts(fact_id,manifest_template_json,updated_ns) VALUES"
      "('shared','{\"candidate_id\":null,\"fact\":\"shared\"}',9000000000000000000),"
      "('last','{\"candidate_id\":null,\"fact\":\"last\"}',9000000000000000000),"
      "('keep','{\"candidate_id\":null,\"fact\":\"keep\"}',9000000000000000000);"
      "INSERT INTO candidate_context_refs VALUES"
      "('a','gone-a','shared','\"gone-a\"',NULL,NULL,NULL),"
      "('b','gone-b','shared','\"gone-b\"',9000000000000000001,'uploaded','object-b'),"
      "('c','gone-c','last','\"gone-c\"',9000000000000000002,'pending',NULL),"
      "('d','live','keep','\"live\"',9000000000000000003,NULL,NULL);");
  if (format) {
    unsigned moved; int complete;
    assert(edr_context_store_begin_upgrade(&store) == 0);
    do {
      assert(edr_context_store_migrate_batch(&store, format == 1 ? 1 : 64, &moved, &complete) == 0);
    } while (format == 2 && !complete);
    assert(store.format == format);
  }
  /* Unrelated old garbage remains the full collector's responsibility. */
  compact_exec(db,
      "INSERT INTO context_facts(fact_id,manifest_template_json) VALUES('unrelated','{}');"
      "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
  assert(sqlite3_close(db) == SQLITE_OK);
}

static int reclaim_abort_commit(void *unused) { (void)unused; return 1; }

static void reclaim_crash_child(const char *path, int phase) {
  sqlite3 *db = NULL; EdrContextStore store; unsigned refs, facts;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA cache_size=1;");
  assert(edr_context_store_open(&store, db) == 0);
  if (!phase) sqlite3_commit_hook(db, migration_crash_commit, NULL);
  assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == 0);
  assert(refs == 3 && facts == 2);
  migration_crash_commit(NULL);
}

static void test_context_batch_reclaim_recovery_and_scope(void) {
  for (int format = 0; format <= 2; ++format) {
    char path[512]; sqlite3 *db = NULL; EdrContextStore store;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    reclaim_fixture(path, format);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(&store, db) == 0);
    unsigned refs = 99, facts = 99;
    /* Fail after unlinking and at COMMIT: all references and facts survive. */
    const char *targets[] = {"candidate_context_refs", "context_facts",
                            "compact_context_refs", "context_fact_keys", "context_candidates"};
    for (unsigned i = 0; i < (format ? 5u : 2u); ++i) {
      if (format == 2 && i == 0) continue; /* no legacy rows in this fixture */
      char sql[384];
      snprintf(sql, sizeof(sql), "CREATE TRIGGER reclaim_deny BEFORE DELETE ON %s "
          "BEGIN SELECT RAISE(ABORT,'injected reclaim failure'); END;", targets[i]);
      compact_exec(db, sql);
      assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == -1);
      assert(refs == 0 && facts == 0 && sqlite3_get_autocommit(db));
      compact_assert_projection(db);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 4);
      compact_exec(db, "DROP TRIGGER reclaim_deny;");
    }
    sqlite3_commit_hook(db, reclaim_abort_commit, NULL);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == -1);
    assert(refs == 0 && facts == 0 && sqlite3_get_autocommit(db));
    sqlite3_commit_hook(db, NULL, NULL);
    compact_assert_projection(db);
    /* SQLite FULL during GC must roll back the earlier reference DELETEs. */
    compact_exec(db,
        "CREATE TABLE reclaim_growth(payload BLOB);"
        "CREATE TRIGGER reclaim_full BEFORE DELETE ON context_facts BEGIN "
        "INSERT INTO reclaim_growth VALUES(zeroblob(1048576)); END;");
    char page_limit[96];
    snprintf(page_limit, sizeof(page_limit), "PRAGMA max_page_count=%lld;",
             (long long)compact_scalar(db, "PRAGMA page_count"));
    compact_exec(db, page_limit);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == -1);
    assert(refs == 0 && facts == 0 && sqlite3_get_autocommit(db));
    assert(strstr(store.error, "sqlite=13"));
    compact_assert_projection(db);
    compact_exec(db, "DROP TRIGGER reclaim_full;DROP TABLE reclaim_growth;PRAGMA max_page_count=1073741823;");
    sqlite3 *busy = NULL;
    assert(sqlite3_open(path, &busy) == SQLITE_OK);
    compact_exec(busy, "BEGIN IMMEDIATE;");
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == -1);
    assert(refs == 0 && facts == 0 && strstr(store.error, "sqlite=5"));
    compact_exec(busy, "ROLLBACK;");
    assert(sqlite3_close(busy) == SQLITE_OK);
    compact_assert_projection(db);
    if (format) {
      compact_exec(db, "PRAGMA foreign_keys=OFF;");
      assert(sqlite3_exec(db,"DELETE FROM context_fact_keys WHERE id=1;",NULL,NULL,NULL)==SQLITE_CONSTRAINT);
      compact_exec(db, "PRAGMA foreign_keys=ON;");
      compact_assert_projection(db); /* persistent decoder guard also survives FK-off old writers */
    }
    assert(sqlite3_close(db) == SQLITE_OK);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(&store, db) == 0);
    assert(edr_context_store_evict(&store, 1, 1, &refs, &facts) == 0 && refs == 1 && facts == 0);
    compact_exec(db, "DELETE FROM migration_expected WHERE artifact_id='a';");
    compact_assert_projection(db); /* format 1: legacy ref protects a compact fact */
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 4);
    assert(edr_context_store_evict(&store, 1, 1, &refs, &facts) == 0 && refs == 1 && facts == 1);
    compact_exec(db, "DELETE FROM migration_expected WHERE artifact_id='b';");
    compact_assert_projection(db);
    if (format) {
      /* Reuse the freed integer identities for different facts/candidates.
       * A prior batch must never retain or later consume those identities. */
      compact_exec(db,
          "INSERT INTO context_facts(fact_id,manifest_template_json) VALUES('new-generation','{\"candidate_id\":null}');"
          "INSERT INTO context_fact_keys(id,fact_id) VALUES(1,'new-generation');"
          "INSERT INTO context_candidates(id,candidate_id,candidate_id_json) VALUES(1,'new-live','\"new-live\"');"
          "INSERT INTO p0_candidates(candidate_id,event_time_ns) VALUES('new-live',9000000000000000000);"
          "INSERT INTO compact_context_refs(candidate_key,fact_key,artifact_override,created_ns) VALUES(1,1,'new-ref',9000000000000000004);"
          "INSERT INTO migration_expected SELECT * FROM materialized_artifacts WHERE artifact_id='new-ref';");
    }
    assert(edr_context_store_evict(&store, 1, 1, &refs, &facts) == 0 && refs == 1 && facts == 1);
    compact_exec(db, "DELETE FROM migration_expected WHERE artifact_id='c';");
    compact_assert_projection(db);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == 0 && refs == 0 && facts == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='unrelated'") == 1);
    assert(edr_context_store_collect_facts(&store, &facts) == 0 && facts == 1);
    /* The durable cache owner now forbids this former raw API from clipping
     * a still-retained candidate. Orphan-only semantics above stay unchanged. */
    assert(edr_context_store_evict(&store, 0, 1, &refs, &facts) == -1 && refs == 0 && facts == 0);
    assert(strstr(store.error,"retained candidate"));
    compact_assert_projection(db);
    assert(sqlite3_close(db) == SQLITE_OK);
    assert(sqlite3_open(path, &db) == SQLITE_OK); compact_assert_projection(db);
    assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);

    for (int phase = 0; phase < 2; ++phase) {
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      reclaim_fixture(path, format);
      run_cache_crash_child(path, "--crash-cache-reclaim", phase);
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      if (phase) compact_exec(db, "DELETE FROM migration_expected WHERE artifact_id IN ('a','b','c');");
      compact_assert_projection(db);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == (phase ? 2 : 4));
      assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
    }
  }
}

static void test_context_batch_reclaim_limit(void) {
  for (int format = 0; format <= 2; ++format) {
    char path[512]; sqlite3 *db = NULL; EdrContextStore store;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    reclaim_fixture(path, format);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(&store, db) == 0);
    /* One shared fact spans more than two complete batches, including legacy
     * references on a versioned database. It must survive until the last ref. */
    compact_exec(db,
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<8193) "
        "INSERT INTO candidate_context_refs SELECT 'bulk-'||x,'bulk-'||x,'shared','\"bulk-'||x||'\"',"
        "9000000000000000005,NULL,NULL FROM n;");
    unsigned refs, facts;
    assert(edr_context_store_evict(&store, 1, 4097, &refs, &facts) == -1 && refs == 0 && facts == 0);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == 0 && refs == 4096 && facts == 1);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == 0 && refs == 4096 && facts == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts WHERE fact_id='shared'") == 1);
    assert(edr_context_store_evict(&store, 1, 4096, &refs, &facts) == 0 && refs == 4 && facts == 1);
    compact_exec(db, "DELETE FROM migration_expected WHERE artifact_id IN ('a','b','c');");
    compact_assert_projection(db);
    assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
  }
}

static void test_maintenance_failure_retains_cause_and_retry_interval(void) {
  char path[512]; sqlite3 *db = NULL;
  EdrEvidenceCacheStatus before, after;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  assert(edr_local_evidence_cache_open(path, 16, 24) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db,
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,context_post_until_ns,retention_policy_version,retention_value_class,retention_value_reason) VALUES('expired','failure-endpoint','failure-tenant',1,1,1,1,1,'recent_detail');"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) VALUES('expired:p0_context_bundle:candidate','failure-endpoint','failure-tenant','expired','p0_context_bundle','{}',1,'local_manifest','');"
      "CREATE TRIGGER retention_deny BEFORE DELETE ON artifacts "
      "BEGIN SELECT RAISE(ABORT,'injected retention failure'); END;");
  edr_local_evidence_cache_get_status(&before);
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs + 1);
  assert(after.db_retention_evicted == before.db_retention_evicted);
  assert(after.retention_failures == before.retention_failures + 1u);
  assert(strstr(after.last_error, "1811") && strstr(after.last_error, "injected retention failure"));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='expired'") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_id='expired:p0_context_bundle:candidate'") == 1);
  before = after;
  compact_exec(db, "DROP TRIGGER retention_deny;");
  for (unsigned i = 0; i < 100; ++i) edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.db_retention_evicted == before.db_retention_evicted + 2);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_id='expired:p0_context_bundle:candidate'") == 0);
  /* Prepare failures and BUSY are distinguishable from no expired rows. */
  compact_exec(db, "ALTER TABLE registry_evidence RENAME TO blocked_registry_evidence;");
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(strstr(after.last_error, "registry_evidence") && strstr(after.last_error, "sqlite=1/1"));
  compact_exec(db, "ALTER TABLE blocked_registry_evidence RENAME TO registry_evidence;BEGIN IMMEDIATE;");
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(strstr(after.last_error, "sqlite=5/5"));
  compact_exec(db, "ROLLBACK;");
  before = after;
  for (unsigned i = 0; i < 100; ++i) edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  assert(sqlite3_close(db) == SQLITE_OK);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path, 16, 24) == 0);
  edr_local_evidence_cache_close();
  s_test_monotonic_ns = UINT64_C(1000000000);
  cleanup_test_sqlite_path(path);
}

static void sliced_reclaim_padding(sqlite3 *db) {
  compact_exec(db,
      "CREATE TABLE slice_padding(payload BLOB);"
      "INSERT INTO slice_padding VALUES(zeroblob(4194304));"
      "DROP TABLE slice_padding;PRAGMA wal_checkpoint(TRUNCATE);");
  assert(compact_scalar(db, "PRAGMA freelist_count") > 1024);
}

#if defined(_WIN32)
static DWORD WINAPI sliced_cache_consumer(void *unused) {
#else
static void *sliced_cache_consumer(void *unused) {
#endif
  (void)unused;
  char query[4096];
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_open);
  assert(edr_local_evidence_cache_query_json("{\"limit\":1}", query, sizeof(query)) == 0);
  edr_local_evidence_cache_record_command_result(
      "between-slices", "test", "complete", 0, 0, "consumer entered owner", "[]");
  return 0;
}

static void run_sliced_cache_consumer(void) {
#if defined(_WIN32)
  HANDLE thread = CreateThread(NULL, 0, sliced_cache_consumer, NULL, 0, NULL);
  assert(thread != NULL);
  assert(WaitForSingleObject(thread, 5000) == WAIT_OBJECT_0);
  CloseHandle(thread);
#else
  pthread_t thread;
  assert(pthread_create(&thread, NULL, sliced_cache_consumer, NULL) == 0);
  assert(pthread_join(thread, NULL) == 0);
#endif
}

/* This fixed public fixture must finish within nine normal due cycles;
 * exhaustion fails. This is not general liveness: a prelude can consume a
 * whole cooperative 20ms turn before any TTL stage. Each cycle may interleave
 * one physical-reclaim tranche, bounded here by ceil(initial free/256)+one
 * terminal poll. Failed work never earns a simulated due advance. */
static int sliced_ttl_cycle_status_ok(const EdrEvidenceCacheStatus *status) {
  /* Fail closed on new owner diagnostics, especially real SQLITE_BUSY/error
   * backoff. These are the pre-existing non-error pressure/copy diagnostics
   * emitted by this fixed public fixture, not a production error classifier. */
  return status->db_open && (!status->last_error[0] ||
      !strcmp(status->last_error,"command result copy size budget exceeded") ||
      !strcmp(status->last_error,"evidence cache DB/WAL over configured capacity; retained data remains readable"));
}
static int sliced_finish_due_expiry_cycles(sqlite3 *db) {
  enum { slice_pages=256, ttl_stages=9 };
  sqlite3_int64 free_pages=compact_scalar(db,"PRAGMA freelist_count");
  assert(free_pages>0 && (uint64_t)free_pages<UINT32_MAX-2u*slice_pages);
  unsigned reclaim_polls=(unsigned)(((uint64_t)free_pages+slice_pages-1u)/slice_pages)+1u;
  unsigned polls=0,cycles=0,due_advances=0;sqlite3_int64 remaining=1,first_remaining=-1;
  EdrEvidenceCacheStatus before,after,first;edr_local_evidence_cache_get_status(&before);after=before;first=before;
  int valid=sliced_ttl_cycle_status_ok(&before);
  uint64_t cycle_base=s_test_monotonic_ns;
  for(unsigned cycle=0;valid && remaining && cycle<ttl_stages;cycle++) {
    /* Only successful incomplete normal work reaches another due minute.
     * A failed owner returns below before this advance: never jump BACKOFF. */
    if(cycle) {s_test_monotonic_ns+=UINT64_C(60000000000);++due_advances;}
    uint64_t prior_runs=after.maintenance_runs;
    edr_local_evidence_cache_poll_maintenance();++polls;
    edr_local_evidence_cache_get_status(&after);
    remaining=compact_scalar(db,"SELECT COUNT(*) FROM file_evidence WHERE path='next-cycle'");
    if(!cycle) {first=after;first_remaining=remaining;}
    valid=sliced_ttl_cycle_status_ok(&after) && after.maintenance_runs==prior_runs+1u;
    if(!valid) break;
    ++cycles;
    for(unsigned reclaim=0;reclaim<=reclaim_polls;reclaim++) {
      /* The original query plus optional command-copy attempt can enter
       * between turns (copy admission may refuse under pressure). A fixed
       * external writer really commits; generic projections remain exact. */
      run_sliced_cache_consumer();compact_assert_projection(db);
      compact_exec(db,"BEGIN IMMEDIATE;UPDATE command_results SET detail=detail WHERE command_id='between-slices';COMMIT;");
      assert(sqlite3_changes(db)==1);
      if(reclaim==reclaim_polls) break;
      sqlite3_int64 old_free=compact_scalar(db,"PRAGMA freelist_count");
      edr_local_evidence_cache_poll_maintenance();++polls;
      edr_local_evidence_cache_get_status(&after);
      sqlite3_int64 next_free=compact_scalar(db,"PRAGMA freelist_count");
      assert(old_free-next_free>=0 && old_free-next_free<=slice_pages);
      valid=sliced_ttl_cycle_status_ok(&after) && after.maintenance_runs==prior_runs+1u;
      if(!valid) break;
    }
  }
  assert(polls<=ttl_stages*(1u+reclaim_polls));
  int accepted=valid && !remaining && cycles>0;
  fprintf(stderr,"sliced_ttl_cycles first_turn_incomplete=%d first_cycle_started=%d cycles=%u stage_bound=%u polls=%u bound=%u reclaim_pages=%lld reclaim_polls_per_cycle=%u remaining=%lld simulated_due_advances=%u fake_ns_delta=%llu accepted=%d cause=%s\n",first_remaining!=0,first.maintenance_runs==before.maintenance_runs+1u,cycles,ttl_stages,polls,ttl_stages*(1u+reclaim_polls),(long long)free_pages,reclaim_polls,(long long)remaining,due_advances,(unsigned long long)(s_test_monotonic_ns-cycle_base),accepted,after.last_error);fflush(stderr);
  return accepted;
}

/* Failure-only diagnostics must not mask the original contract assertion if
 * this auxiliary SQLite reader is unavailable. -1 means not observed. */
static unsigned sliced_candidate_checkpoint_delay_ms;

static sqlite3_int64 sliced_diagnostic_scalar(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL; sqlite3_int64 value = -1;
  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER)
    value = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st); return value;
}

/* Real owner calls on both sides of each yield: full projections survive in
 * formats 0/1/2, another thread can read/write, and new expiry work waits for
 * the next cycle instead of being repeated by each page slice. */
static void test_sliced_reclaim_yields_preserves_projection_and_backoff(void) {
  for (int format = 0; format <= 2; ++format) {
    char path[512]; sqlite3 *db = NULL;
    EdrEvidenceCacheStatus before, after;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    reclaim_fixture(path, format);
    assert(test_open_legacy_context(path, 1, 24) == 0);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    sliced_reclaim_padding(db);
    sqlite3_int64 initial = compact_scalar(db, "PRAGMA freelist_count");
    s_test_monotonic_ns += UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    edr_local_evidence_cache_get_status(&before);
    compact_exec(db, "INSERT INTO file_evidence(endpoint_id,path,last_seen_ns) VALUES('slice','next-cycle',1);");
    for (unsigned slice = 0; slice < 16; ++slice) {
      sqlite3_int64 old = compact_scalar(db, "PRAGMA freelist_count");
      edr_local_evidence_cache_poll_maintenance();
      sqlite3_int64 next = compact_scalar(db, "PRAGMA freelist_count");
      assert(old - next >= 0 && old - next <= 256);
      run_sliced_cache_consumer();
      compact_assert_projection(db);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM file_evidence WHERE path='next-cycle'") == 1);
    }
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs == before.maintenance_runs);
    assert(after.db_capacity_evicted == before.db_capacity_evicted);
    assert(after.db_bytes + after.wal_bytes < 1048576);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM command_results WHERE command_id='between-slices' AND detail='consumer entered owner'") == 1);

    /* A writer makes the next slice BUSY. Abandon this cycle with its cause;
     * 100 immediate polls may not retry even when the blocker disappears. */
    sliced_reclaim_padding(db);
    s_test_monotonic_ns += UINT64_C(60000000000);
    assert(sliced_finish_due_expiry_cycles(db));
    /* TTL may have drained physical slices before completing. Give the
     * unchanged BUSY/reader assertions their own fresh reclaim fixture. */
    assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
    assert(make_test_sqlite_path(path,sizeof(path))==0);reclaim_fixture(path,format);
    assert(test_open_legacy_context(path,1,24)==0 && sqlite3_open(path,&db)==SQLITE_OK);
    sliced_reclaim_padding(db);
    s_test_monotonic_ns += UINT64_C(120000000000);
    edr_local_evidence_cache_poll_maintenance(); /* Schedule this fresh physical cycle. */
    compact_exec(db, "BEGIN IMMEDIATE;");
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&before);
    assert(strstr(before.last_error, "incremental vacuum") && strstr(before.last_error, "sqlite=5/5"));
    compact_exec(db, "ROLLBACK;");
    initial = compact_scalar(db, "PRAGMA freelist_count");
    for (unsigned i = 0; i < 100; ++i) edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs == before.maintenance_runs);
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    s_test_monotonic_ns += UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_poll_maintenance();
    assert(initial - compact_scalar(db, "PRAGMA freelist_count") == 256);

    /* A pinned reader allows the vacuum commit but prevents WAL truncation.
     * Preserve that progress and report checkpoint failure without hot retry. */
    compact_exec(db, "BEGIN;SELECT COUNT(*) FROM p0_candidates;");
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&before);
    assert(strstr(before.last_error, "checkpoint") && strstr(before.last_error, "sqlite=5/5"));
    compact_exec(db, "ROLLBACK;");
    compact_assert_projection(db);
    initial = compact_scalar(db, "PRAGMA freelist_count");
    for (unsigned i = 0; i < 100; ++i) edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs == before.maintenance_runs);
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    s_test_monotonic_ns += UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_poll_maintenance();

    /* The remaining DB is still over its hard cap. A required candidate write
     * must synchronously reclaim space, cancel the old continuation, and commit. */
    EdrBehaviorRecord candidate;
    struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
    init_record(&candidate, EDR_EVENT_NET_CONNECT);
    candidate.priority = 3; candidate.pid = 74501;
    candidate.event_time_ns = (int64_t)ts.tv_sec * INT64_C(1000000000) + ts.tv_nsec;
    set_record_generation(&candidate, 74501);
    snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "ep-slice");
    snprintf(candidate.event_id, sizeof(candidate.event_id), "slice-required-candidate");
    snprintf(candidate.net_dst, sizeof(candidate.net_dst), "192.0.2.11");
    candidate.net_dport = 445;
    sqlite3_int64 pages_before = sliced_diagnostic_scalar(db, "PRAGMA page_count");
    sqlite3_int64 free_before = sliced_diagnostic_scalar(db, "PRAGMA freelist_count");
    sqlite3_int64 page_size = sliced_diagnostic_scalar(db, "PRAGMA page_size");
    sqlite3_int64 count_before = sliced_diagnostic_scalar(db, "SELECT COUNT(*) FROM p0_candidates");
    edr_local_evidence_cache_get_status(&before);
    uint64_t delayed_syncs_before = retention_delayed_checkpoint_syncs;
    assert(retention_checkpoint_delay_ms == 0u);
    retention_checkpoint_delay_ms = sliced_candidate_checkpoint_delay_ms;
    uint64_t candidate_wall_started = soak_monotonic_ns();
    edr_local_evidence_cache_record_behavior(&candidate);
    uint64_t candidate_wall_finished = soak_monotonic_ns();
    retention_checkpoint_delay_ms = 0u;
    if (sliced_candidate_checkpoint_delay_ms)
      assert(retention_delayed_checkpoint_syncs > delayed_syncs_before);
    edr_local_evidence_cache_get_status(&after);
    if (after.candidate_admitted != before.candidate_admitted + 1) {
      sqlite3_int64 pages_after = sliced_diagnostic_scalar(db, "PRAGMA page_count");
      sqlite3_int64 free_after = sliced_diagnostic_scalar(db, "PRAGMA freelist_count");
      fprintf(stderr, "sliced_candidate_failure format=%d sqlite_version=%s requested_candidate=%d owner_call_wall_us=%llu page_size=%lld pages=%lld->%lld free_pages=%lld->%lld live_bytes=%lld->%lld candidate_rows=%lld->%lld target_rows=%lld",
          format, sqlite3_libversion(), edr_local_evidence_cache_is_candidate(&candidate),
          (unsigned long long)(candidate_wall_finished >= candidate_wall_started ?
              (candidate_wall_finished-candidate_wall_started)/1000u : 0u),
          (long long)page_size, (long long)pages_before, (long long)pages_after,
          (long long)free_before, (long long)free_after,
          (long long)(pages_before >= free_before && free_before >= 0 && page_size > 0 ? (pages_before-free_before)*page_size : -1),
          (long long)(pages_after >= free_after && free_after >= 0 && page_size > 0 ? (pages_after-free_after)*page_size : -1),
          (long long)count_before, (long long)sliced_diagnostic_scalar(db,"SELECT COUNT(*) FROM p0_candidates"),
          (long long)sliced_diagnostic_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE endpoint_id='ep-slice' AND pid=74501"));
#define SLICED_STATUS(field) fprintf(stderr, " " #field "=%llu->%llu", \
          (unsigned long long)before.field, (unsigned long long)after.field)
      SLICED_STATUS(db_open); SLICED_STATUS(candidate_requests);
      SLICED_STATUS(candidate_admission_attempts); SLICED_STATUS(candidate_admitted);
      SLICED_STATUS(candidate_reused); SLICED_STATUS(candidate_deduped);
      SLICED_STATUS(candidate_rejected); SLICED_STATUS(candidate_transaction_failures);
      SLICED_STATUS(write_budget_candidate_dropped); SLICED_STATUS(db_budget_dropped);
      SLICED_STATUS(max_db_mb); SLICED_STATUS(db_bytes); SLICED_STATUS(wal_bytes);
      SLICED_STATUS(shm_bytes); SLICED_STATUS(physical_bytes);
      SLICED_STATUS(maintenance_runs); SLICED_STATUS(retention_groups_retired);
      SLICED_STATUS(retention_groups_held); SLICED_STATUS(retention_failures);
      SLICED_STATUS(retention_clock_valid); SLICED_STATUS(retention_clock_cause_code);
      SLICED_STATUS(retention_clock_failures); SLICED_STATUS(retention_active_ms);
#undef SLICED_STATUS
      for (unsigned reason = 0; reason < EDR_EVIDENCE_FAILURE_REASON_COUNT; ++reason)
        fprintf(stderr," candidate_failure_%u=%llu->%llu", reason,
            (unsigned long long)before.candidate_failure_reasons[reason],
            (unsigned long long)after.candidate_failure_reasons[reason]);
      fprintf(stderr, " delayed_checkpoint_syncs=%llu cause=%.159s\n",
          (unsigned long long)(retention_delayed_checkpoint_syncs-delayed_syncs_before), after.last_error);
      fflush(stderr);
    }
    assert(after.maintenance_runs == before.maintenance_runs + 1);
    assert(after.candidate_admitted == before.candidate_admitted + 1);
    assert(after.candidate_rejected == before.candidate_rejected);
    assert(after.db_budget_dropped == before.db_budget_dropped);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM migration_expected EXCEPT SELECT * FROM materialized_artifacts)") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM materialized_artifacts EXCEPT SELECT * FROM migration_expected)") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts a JOIN p0_candidates c ON a.candidate_id=c.candidate_id WHERE c.endpoint_id='ep-slice' AND a.artifact_type='p0_context_bundle'") == 1);
    /* Refill free pages without another scheduled cycle: a stale continuation
     * would shrink this fixture despite synchronous admission having finished. */
    sliced_reclaim_padding(db);
    initial = compact_scalar(db, "PRAGMA freelist_count");
    edr_local_evidence_cache_poll_maintenance();
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    assert(sqlite3_close(db) == SQLITE_OK);
    edr_local_evidence_cache_close();
    assert(test_open_legacy_context(path, 1, 24) == 0);
    edr_local_evidence_cache_get_status(&after);
    for(unsigned i=0;i<64 && after.db_bytes+after.wal_bytes>1048576;++i) {
      edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&after);
    }
    assert(after.db_bytes + after.wal_bytes <= 1048576);
    assert(sqlite_table_count(path, "p0_candidates") == 2);
    edr_local_evidence_cache_close();
    s_test_monotonic_ns = UINT64_C(1000000000);
    cleanup_test_sqlite_path(path);
  }
}

static void sliced_reclaim_crash_child(const char *path, int phase) {
  sqlite3 *db = NULL;
  assert(edr_local_evidence_cache_open(path, 1, 24) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  sliced_reclaim_padding(db);
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance();
  if (phase) edr_local_evidence_cache_poll_maintenance();
  migration_crash_commit(NULL); /* Real process exit before/after a slice. */
}

static void test_sliced_reclaim_process_restart(void) {
  for (int format = 0; format <= 2; ++format) {
    for (int phase = 0; phase <= 1; ++phase) {
      char path[512]; sqlite3 *db = NULL;
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      reclaim_fixture(path, format);
      run_cache_crash_child(path, "--crash-cache-slice", phase);
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      compact_assert_projection(db);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
      assert(sqlite3_close(db) == SQLITE_OK);
      assert(test_open_legacy_context(path, 1, 24) == 0);
      EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
      for(unsigned i=0;i<64 && status.db_bytes+status.wal_bytes>1048576;++i) {
        edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&status);
      }
      assert(status.db_bytes + status.wal_bytes <= 1048576);
      edr_local_evidence_cache_close();
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      compact_assert_projection(db);
      assert(sqlite3_close(db) == SQLITE_OK);
      cleanup_test_sqlite_path(path);
    }
  }
}

static void test_context_fact_collection_preserves_references(void) {
  for (int format = 0; format <= 2; ++format) {
    char path[512];
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    assert(test_open_legacy_context(path, 16, 24) == 0);
    edr_local_evidence_cache_close();
    sqlite3 *db = NULL;
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    EdrContextStore store;
    assert(edr_context_store_open(&store, db) == 0);
    compact_exec(db,
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<512) "
        "INSERT INTO context_facts(fact_id,manifest_template_json,created_ns,updated_ns) "
        "SELECT printf('%064x',(x*73)%512),'{\"candidate_id\":null,\"padding\":\"'||"
        "printf('%03000d',x)||'\"}',1,1 FROM n;"
        "INSERT INTO candidate_context_refs "
        "SELECT 'candidate-'||(rowid%4)||':post_context:'||fact_id,'candidate-'||(rowid%4),"
        "fact_id,'\"candidate-'||(rowid%4)||'\"',1,NULL,NULL FROM context_facts;"
        "INSERT INTO candidate_context_refs SELECT artifact_id||'-shared','shared',fact_id,"
        "'\"shared\"',NULL,NULL,NULL FROM candidate_context_refs LIMIT 1;");
    if (format) {
      assert(edr_context_store_begin_upgrade(&store) == 0);
      unsigned moved = 0; int complete = 0;
      do {
        assert(edr_context_store_migrate_batch(&store, 64, &moved, &complete) == 0);
      } while (format == 2 && !complete);
      assert(store.format == format);
    }
    compact_exec(db, "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;");
    unsigned removed = 0;
    if (format == 2) {
      /* Compare pager reads on the same wide, fully referenced facts. This
       * guards maintenance I/O without a timing or query-text assertion. */
      int before = 0, after = 0, unused = 0;
      compact_exec(db, "PRAGMA wal_checkpoint(TRUNCATE);PRAGMA cache_size=-64;PRAGMA mmap_size=0;");
      assert(sqlite3_db_release_memory(db) == SQLITE_OK);
      assert(sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_MISS, &before, &unused, 1) == SQLITE_OK);
      compact_exec(db,
          "DELETE FROM context_facts WHERE NOT EXISTS(SELECT 1 FROM candidate_context_refs r "
          "WHERE r.fact_id=context_facts.fact_id) AND NOT EXISTS(SELECT 1 FROM context_fact_keys k "
          "WHERE k.fact_id=context_facts.fact_id);");
      assert(sqlite3_changes(db) == 0);
      assert(sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_MISS, &before, &unused, 1) == SQLITE_OK);
      assert(sqlite3_db_release_memory(db) == SQLITE_OK);
      assert(edr_context_store_collect_facts(&store, &removed) == 0 && removed == 0);
      assert(sqlite3_db_status(db, SQLITE_DBSTATUS_CACHE_MISS, &after, &unused, 0) == SQLITE_OK);
      assert(before > 0 && after * 2 < before);
    }
    compact_exec(db,
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<20) "
        "INSERT INTO context_facts(fact_id,manifest_template_json) SELECT 'unreferenced-'||x,'{}' FROM n;"
        "INSERT INTO context_facts(fact_id,manifest_template_json) VALUES(NULL,'{}');");
    if (format) {
      compact_exec(db,
          "INSERT INTO context_fact_keys(fact_id) SELECT fact_id FROM context_facts WHERE fact_id LIKE 'unreferenced-%';"
          "INSERT INTO context_candidates(candidate_id,candidate_id_json) VALUES('unused','\"unused\"');");
    }
    compact_exec(db,
        "CREATE TRIGGER fail_fact_collection BEFORE DELETE ON context_facts "
        "WHEN OLD.fact_id='unreferenced-1' BEGIN SELECT RAISE(ABORT,'injected fact collection failure'); END;");
    assert(edr_context_store_collect_facts(&store, &removed) == -1 && removed == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 533);
    compact_assert_projection(db);
    assert(sqlite3_close(db) == SQLITE_OK);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(&store, db) == 0 && store.format == format);
    compact_exec(db, "DROP TRIGGER fail_fact_collection;");
    assert(edr_context_store_collect_facts(&store, &removed) == 0 && removed == 21);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 512);
    compact_assert_projection(db);
    assert(edr_context_store_collect_facts(&store, &removed) == 0 && removed == 0);
    assert(sqlite3_close(db) == SQLITE_OK);
    cleanup_test_sqlite_path(path);
  }
}

/* Exercise the maintenance owner, including mixed-format references, with
 * real expired payloads and nanosecond/NULL retention boundaries. */
static void test_legacy_payload_retention_protection_and_projection(void) {
  const int64_t now = (int64_t)time(NULL) * 1000000000LL;
  const int64_t cutoff = now - 24LL * 3600 * 1000000000LL;
  for (int format = 0; format <= 2; ++format) {
    char path[512], sql[4096];
    sqlite3 *db = NULL;
    EdrContextStore store;
    EdrEvidenceCacheStatus before, after;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(now);
    assert(test_open_legacy_context(path, 128, 24) == 0);
    edr_local_evidence_cache_close();
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(edr_context_store_open(&store, db) == 0);
    int length = snprintf(sql, sizeof(sql),
        "BEGIN;"
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<4192) "
        "INSERT INTO p0_candidates(candidate_id,endpoint_id,pid,event_time_ns,cmdline) "
        "SELECT 'candidate-'||x,'ep-'||(x%%4),x%%3,CASE WHEN x<=4096 THEN %lld-1 "
        "WHEN x%%3=0 THEN %lld WHEN x%%3=1 THEN %lld+1 END,printf('%%01024d',x) FROM n;"
        "INSERT INTO artifacts(artifact_id,endpoint_id,candidate_id,artifact_type,"
        "manifest_json,created_ns,upload_status,minio_key) "
        "SELECT 'artifact-'||id,endpoint_id,candidate_id,'command',cmdline,event_time_ns,"
        "'pending','key-'||id FROM p0_candidates;"
        "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
        "VALUES('shared','ep-1','tenant','{\"candidate_id\":null,\"fact\":\"shared\"}',1,1),"
        "('unowned','ep-1','tenant','{\"candidate_id\":null,\"fact\":\"unowned\"}',1,1);"
        "INSERT INTO candidate_context_refs VALUES"
        "('expired-ref','candidate-1','shared','\"candidate-1\"',%lld-1,'pending','old'),"
        "('keep-ref','candidate-4098','shared','\"candidate-4098\"',%lld,'uploaded','keep'),"
        "('unowned-ref','candidate-2','unowned','\"candidate-2\"',%lld-1,NULL,NULL),"
        "('keep-orphan-ref','candidate-2','shared','\"candidate-2\"',%lld+1,NULL,NULL),"
        "('null-ref','candidate-4097','shared','\"candidate-4097\"',NULL,NULL,NULL);COMMIT;",
        (long long)cutoff, (long long)cutoff, (long long)cutoff,
        (long long)cutoff, (long long)cutoff, (long long)cutoff, (long long)cutoff);
    assert(length > 0 && (size_t)length < sizeof(sql));
    compact_exec(db, sql);
    if (format) {
      unsigned moved = 0; int complete = 0;
      assert(edr_context_store_begin_upgrade(&store) == 0);
      do {
        assert(edr_context_store_migrate_batch(&store, 1, &moved, &complete) == 0);
      } while (format == 2 && !complete);
      assert(store.format == format);
    }
    /* These imported records have no known retirement owner. Preserve all
     * bytes and both reference layouts even when timestamps are expired. */
    compact_exec(db,
        "CREATE TABLE migration_expected AS SELECT * FROM materialized_artifacts;"
        "CREATE TABLE expected_candidates AS SELECT * FROM p0_candidates;"
        "CREATE TABLE expected_facts AS SELECT * FROM context_facts;");
    assert(sqlite3_close(db) == SQLITE_OK);
    /* Open executes the same production maintenance owner as periodic poll. */
    assert(test_open_legacy_context(path, 128, 24) == 0);
    edr_local_evidence_cache_get_status(&before);
    assert(before.db_retention_evicted == 0u);
    assert(before.db_capacity_evicted == 0u && before.last_error[0] == '\0');
    for (int pass = 0; pass < 3; ++pass) {
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      compact_assert_projection(db);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts") == 4197);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 4192);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE created_ns IS NULL") == 32);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE event_time_ns IS NULL") == 32);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM expected_candidates EXCEPT SELECT * FROM p0_candidates)") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM p0_candidates EXCEPT SELECT * FROM expected_candidates)") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 2);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM expected_facts EXCEPT SELECT * FROM context_facts)") == 0);
      assert(sqlite3_close(db) == SQLITE_OK);
      if (pass == 0) {
        s_test_monotonic_ns += 61000000000ULL;
        edr_local_evidence_cache_poll_maintenance();
        edr_local_evidence_cache_get_status(&after);
        assert(after.maintenance_runs == before.maintenance_runs + 1u);
        assert(after.db_retention_evicted == before.db_retention_evicted);
      } else if (pass == 1) {
        edr_local_evidence_cache_close();
        assert(test_open_legacy_context(path, 128, 24) == 0);
        edr_local_evidence_cache_get_status(&after);
        assert(after.db_retention_evicted == 0u && after.last_error[0] == '\0');
      }
    }
    edr_local_evidence_cache_close();
    cleanup_test_sqlite_path(path);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = 1000000000ULL;
}

static void test_compact_runtime_replay_enrichment_and_failure(void) {
  char path[512];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  EdrBehaviorRecord candidate, context;
  struct timespec ts; assert(timespec_get(&ts, TIME_UTC) == TIME_UTC);
  int64_t base = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
  test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "0");
  assert(test_open_legacy_context(path, 16, 24) == 0);
  init_record(&candidate, EDR_EVENT_NET_CONNECT);
  candidate.priority = 3; candidate.pid = 74001; candidate.event_time_ns = base;
  set_record_generation(&candidate, 74001);
  snprintf(candidate.endpoint_id, sizeof(candidate.endpoint_id), "compact-ep");
  snprintf(candidate.tenant_id, sizeof(candidate.tenant_id), "compact-tenant");
  snprintf(candidate.event_id, sizeof(candidate.event_id), "compact-candidate");
  snprintf(candidate.process_name, sizeof(candidate.process_name), "powershell.exe");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "192.0.2.1"); candidate.net_dport = 445;
  edr_local_evidence_cache_record_behavior(&candidate);
  char id[160]; sqlite_candidate_id_for_source_event(path, candidate.event_id, id, sizeof(id));
  context = candidate; context.priority = 1; context.type = EDR_EVENT_PROCESS_CREATE;
  context.net_dst[0] = 0; context.net_dport = 0; context.event_time_ns = base + 1000;
  snprintf(context.process_name, sizeof(context.process_name), "helper.exe");
  snprintf(context.cmdline, sizeof(context.cmdline), "helper.exe --context");
  snprintf(context.event_id, sizeof(context.event_id), "compact-context");
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_post_artifact_count(path, id, context.event_id) == 1);
  edr_local_evidence_cache_close();
  EdrEvidenceMigrationResult migration;
  assert(edr_local_evidence_cache_migrate(path, 16, 10000, NULL, NULL, &migration) == 0);
  assert(test_open_legacy_context(path, 16, 24) == 0);
  /* Historical windows are deliberately not rearmed by a replay after restart.
   * A fresh candidate in the same generation opens a real new window, consumes
   * the retained fact, and then exercises exact replay/enrichment in format 2. */
  snprintf(candidate.event_id, sizeof(candidate.event_id), "compact-new-candidate");
  snprintf(candidate.net_dst, sizeof(candidate.net_dst), "192.0.2.2");
  candidate.event_time_ns = base + 500;
  edr_local_evidence_cache_record_behavior(&candidate);
  sqlite_candidate_id_for_source_event(path, candidate.event_id, id, sizeof(id));
  EdrEvidenceCacheStatus before, replay, failed;
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_post_artifact_count(path, id, context.event_id) == 1);
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&replay);
  assert(before.context_refs_written == replay.context_refs_written);
  assert(before.context_facts_written == replay.context_facts_written);
  snprintf(context.source_completeness, sizeof(context.source_completeness), "COMPLETE");
  edr_local_evidence_cache_record_behavior(&context);
  sqlite_assert_post_artifact_completeness(path, id, context.event_id, "COMPLETE");
  assert(sqlite_post_artifact_count(path, id, context.event_id) == 1);
  uint64_t facts = sqlite_table_count(path, "context_facts");
  uint64_t refs = sqlite_table_count(path, "compact_context_refs");
  snprintf(context.event_id, sizeof(context.event_id), "compact-commit-failure");
  edr_local_evidence_cache_test_fail_next_commits(1);
  edr_local_evidence_cache_record_behavior(&context);
  edr_local_evidence_cache_get_status(&failed);
  assert(failed.last_error[0]);
  assert(sqlite_table_count(path, "context_facts") == facts);
  assert(sqlite_table_count(path, "compact_context_refs") == refs);
  edr_local_evidence_cache_record_behavior(&context);
  assert(sqlite_post_artifact_count(path, id, context.event_id) == 1);
  edr_local_evidence_cache_close();
  assert(test_open_legacy_context(path, 16, 24) == 0);
  assert(sqlite_post_artifact_count(path, id, context.event_id) == 1);
  edr_local_evidence_cache_close();
  test_unsetenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN");
  cleanup_test_sqlite_path(path);
}
#endif

#if defined(EDR_HAVE_SQLITE)
static void metric_test_record(int64_t minute, const char *endpoint) {
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.event_time_ns = minute * 60000000000LL + 1000000000LL;
  r.pid = 79001u;
  set_record_generation(&r, 79001u);
  snprintf(r.endpoint_id, sizeof(r.endpoint_id), "%s", endpoint);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Metrics\\ordinary.txt");
  assert(edr_local_evidence_cache_is_candidate(&r) == 0);
  edr_local_evidence_cache_record_behavior(&r);
}

static void metric_test_poll(void) {
  s_test_monotonic_ns += 61000000000ULL;
  edr_local_evidence_cache_poll_maintenance();
}

static int64_t metric_test_named_value(const char *path, int64_t minute,
                                const char *endpoint, const char *name) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  int64_t result = 0;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT value FROM metrics WHERE minute_unix=? "
      "AND endpoint_id=? AND metric_name=?", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 1, minute) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 2, endpoint, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 3, name, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  int rc = sqlite3_step(st);
  assert(rc == SQLITE_ROW || rc == SQLITE_DONE);
  if (rc == SQLITE_ROW) result = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  assert(sqlite3_close(db) == SQLITE_OK);
  return result;
}

static int64_t metric_test_value(const char *path, int64_t minute, const char *endpoint) {
  return metric_test_named_value(path, minute, endpoint, "file_drops");
}

static void test_metric_dispositions_and_resource_failures(void) {
  char path[512], health[16384], document[16400];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus status;
  EdrBehaviorRecord r;
  const char *reason_names[] = {"ordinary_policy_filtered", "ordinary_pressure_skipped",
                                "ordinary_coalesced", "ordinary_hot_ring_only"};
  int64_t minute = (int64_t)time(NULL) / 60;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(minute * 60000000000LL + 1000000000LL);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.event_time_ns = minute * 60000000000LL + 1000000000LL;
  set_record_generation(&r, 4242u);
  snprintf(r.endpoint_id, sizeof(r.endpoint_id), "metric-reasons");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Noise\\__PSScriptPolicyTest_fixture.ps1");
  edr_local_evidence_cache_record_behavior(&r);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Data\\ordinary.txt");
  s_test_pressure = true;
  edr_local_evidence_cache_record_behavior(&r);
  s_test_pressure = false;
  edr_local_evidence_cache_record_behavior(&r);
  edr_local_evidence_cache_record_behavior(&r);
  edr_local_evidence_cache_get_status(&status);
  assert(status.metric_file_drops == 4u && status.records_skipped == 4u);
  assert(status.records_dropped == 0u && status.hot_ring_ingested == 1u);
  for (size_t i = 0; i < EDR_EVIDENCE_ORDINARY_REASON_COUNT; ++i) assert(status.ordinary_reasons[i] == 1u);
  assert(sqlite_table_count(path, "p0_candidates") == 0u);

  /* Fail after the legacy aggregate is written: both label sets must roll back. */
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER reasons_deny BEFORE INSERT ON metrics "
                    "WHEN NEW.metric_name LIKE 'ordinary_%' "
                    "BEGIN SELECT RAISE(ABORT,'reason metric failure'); END;");
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-reasons") == 0);
  for (size_t i = 0; i < 4; ++i) assert(metric_test_named_value(path, minute, "metric-reasons", reason_names[i]) == 0);
  compact_exec(raw, "DROP TRIGGER reasons_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  metric_test_poll();
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-reasons") == 4);
  for (size_t i = 0; i < 4; ++i) assert(metric_test_named_value(path, minute, "metric-reasons", reason_names[i]) == 1);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  edr_local_evidence_cache_record_behavior(&r);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-reasons") == 5);
  assert(metric_test_named_value(path, minute, "metric-reasons", "ordinary_hot_ring_only") == 2);

  /* Fail a real manifest allocation after the candidate transaction starts. */
  r.priority = 3u;
  r.type = EDR_EVENT_NET_CONNECT;
  r.file_path[0] = '\0';
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.net_dst, sizeof(r.net_dst), "10.0.0.55");
  r.net_dport = 445u;
  assert(edr_local_evidence_cache_is_candidate(&r) == 1);
  snprintf(r.event_id, sizeof(r.event_id), "resource-candidate");
  edr_local_evidence_cache_test_fail_next_manifest_allocations(1u);
  edr_local_evidence_cache_record_behavior(&r);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_rejected == 1u && status.records_dropped == 1u);
  assert(status.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_RESOURCE] == 1u);
  assert(status.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] == 0u);
  assert(sqlite_table_count(path, "p0_candidates") == 0u);
  edr_local_evidence_cache_record_behavior(&r);
  assert(sqlite_table_count(path, "p0_candidates") == 1u);
  metric_test_poll();
  assert(metric_test_named_value(path, minute, "metric-reasons", "candidate_resource_failed") == 1);
  assert(metric_test_value(path, minute, "metric-reasons") == 5);

  edr_local_evidence_cache_get_status(&status);
  edr_local_evidence_cache_status_json(health, sizeof(health));
  snprintf(document, sizeof(document), "{%s}", health);
  cJSON *root = cJSON_Parse(document);
  assert(root != NULL);
  cJSON *cache = cJSON_GetObjectItemCaseSensitive(root, "evidence_cache");
  cJSON *accounting = cJSON_GetObjectItemCaseSensitive(cache, "accounting");
  assert(cJSON_IsObject(accounting));
  cJSON *failures = cJSON_GetObjectItemCaseSensitive(accounting, "candidate_failures");
  assert(cJSON_GetObjectItemCaseSensitive(failures, "candidate_resource_failed")->valuedouble == 1.0);
  assert(cJSON_GetObjectItemCaseSensitive(cache, "physical_bytes") != NULL);
  cJSON *retention=cJSON_GetObjectItemCaseSensitive(accounting,"local_retention");
  assert(cJSON_IsObject(retention)&&cJSON_GetArraySize(retention)==13);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"recent_hours")->valuedouble==status.retention_hours);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"selected_hours")->valuedouble==status.selected_retention_hours);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"policy_version")->valueint==1);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"groups_retired")->valuedouble==(double)status.retention_groups_retired);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"held_decisions")->valuedouble==(double)status.retention_groups_held);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"failures")->valuedouble==(double)status.retention_failures);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"legacy_candidates_at_open")->valuedouble==(double)status.retention_legacy_candidates);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"active_ms")->valuedouble==(double)status.retention_active_ms);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"clock_valid")->valueint==(int)status.retention_clock_valid);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"clock_failures")->valuedouble==(double)status.retention_clock_failures);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"clock_cause_code")->valueint==(int)status.retention_clock_cause_code);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"parent_protections")->valuedouble==(double)status.retention_parent_protections);
  assert(cJSON_GetObjectItemCaseSensitive(retention,"floor_held")->valuedouble==(double)status.retention_floor_held);
  char *retention_json=cJSON_PrintUnformatted(retention); assert(retention_json);
  assert(!strstr(retention_json,"metric-reasons")&&!strstr(retention_json,"resource-candidate")&&!strstr(retention_json,"cmdline"));
  cJSON_free(retention_json);
  cJSON_Delete(root);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_record_behavior(&r);
  edr_local_evidence_cache_get_status(&status);
  assert(status.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_NO_DATABASE] == 1u);
  assert(status.candidate_requests == status.records_written + status.candidate_rejected);
  uint64_t candidate_failures = 0, context_failures = 0;
  for (size_t i = 0; i < EDR_EVIDENCE_FAILURE_REASON_COUNT; ++i) {
    candidate_failures += status.candidate_failure_reasons[i];
    context_failures += status.context_failure_reasons[i];
  }
  assert(status.candidate_rejected == candidate_failures);
  assert(status.records_dropped == candidate_failures + context_failures);
  assert(edr_local_evidence_cache_accounting_json(&status, health, 4u) == -1);
  assert(edr_local_evidence_cache_accounting_json(&status, health, sizeof(health)) == 0);
  root = cJSON_Parse(health);
  assert(root != NULL);
  failures = cJSON_GetObjectItemCaseSensitive(root, "candidate_failures");
  assert(cJSON_GetObjectItemCaseSensitive(failures, "candidate_no_database")->valuedouble == 1.0);
  cJSON_Delete(root);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = 1000000000ULL;
  cleanup_test_sqlite_path(path);
}

/* Exercise the production drop counter and maintenance owner. A trigger makes
 * unnecessary INSERT attempts fail, so stable-count verification does not
 * depend on timing, SQL text, or SQLite's physical no-op-write optimization. */
static void test_metrics_commit_watermark_restart_and_failure(void) {
  char path[512];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus before, after;
  int64_t minute = (int64_t)time(NULL) / 60;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(minute * 60000000000LL + 30000000000LL);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  for (unsigned i = 0; i < 11u; ++i) metric_test_record(minute, "metric-a");
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-a") == 11);
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "BEGIN SELECT RAISE(ABORT,'injected metrics failure'); END;");
  edr_local_evidence_cache_get_status(&before);
  metric_test_poll();
  edr_local_evidence_cache_get_status(&after);
  assert(after.metric_write_failures == before.metric_write_failures);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);

  /* A normal close must commit the last increment even before the next poll.
   * Reopen in the same minute must add to 12, not replace it with 1. */
  metric_test_record(minute, "metric-a");
  edr_local_evidence_cache_close();
  assert(metric_test_value(path, minute, "metric-a") == 12);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  metric_test_record(minute, "metric-a");
  metric_test_record(minute, "metric-b");
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "WHEN NEW.endpoint_id='metric-b' "
                    "BEGIN SELECT RAISE(ABORT,'injected second metric failure'); END;");
  metric_test_poll();
  edr_local_evidence_cache_get_status(&after);
  assert(after.metric_write_failures == 1u);
  assert(metric_test_value(path, minute, "metric-a") == 12);
  assert(metric_test_value(path, minute, "metric-b") == 0);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-a") == 13);
  assert(metric_test_value(path, minute, "metric-b") == 1);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-a") == 13);
  assert(metric_test_value(path, minute, "metric-b") == 1);

  /* Expired in-memory slots must not resurrect rows deleted by retention. */
  edr_local_evidence_cache_test_set_now_unix_ns((minute + 25 * 60) * 60000000000LL);
  /* Maintenance may yield its time slice before reaching metrics retention.
   * Drive a bounded number of due turns and still require complete expiry. */
  unsigned expiry_turns = 0u;
  int64_t expired_rows;
  do {
    metric_test_poll();
    ++expiry_turns;
    expired_rows = sqlite_scalar_integer(path, "SELECT COUNT(*) FROM metrics WHERE metric_name!='local_retention_v1_active_ms'");
  } while (expired_rows != 0 && expiry_turns < 12u);
  assert(expired_rows == 0);
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "BEGIN SELECT RAISE(ABORT,'expired metrics resurrected'); END;");
  edr_local_evidence_cache_get_status(&before);
  metric_test_record(minute, "metric-a");
  metric_test_poll();
  edr_local_evidence_cache_get_status(&after);
  assert(after.metric_write_failures == before.metric_write_failures);
  assert(sqlite_scalar_integer(path, "SELECT COUNT(*) FROM metrics WHERE metric_name!='local_retention_v1_active_ms'") == 0);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = 1000000000ULL;
  cleanup_test_sqlite_path(path);
}

static void test_metrics_slot_reuse_and_failed_handoff(void) {
  char path[512];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus status;
  int64_t minute = (int64_t)time(NULL) / 60;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(minute * 60000000000LL + 30000000000LL);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  for (unsigned i = 0; i < 180u; ++i) metric_test_record(minute - 180 + i, "metric-slots");
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "BEGIN SELECT RAISE(ABORT,'metric slot handoff failed'); END;");
  metric_test_record(minute, "metric-slots");
  edr_local_evidence_cache_get_status(&status);
  assert(status.metric_write_failures == 1u);
  assert(status.metric_unrecorded == 1u);
  assert(status.metric_file_drops == 181u);
  assert(status.metric_slot_evictions == 0u);
  for (unsigned i = 0; i < 8u; ++i) metric_test_record(minute, "metric-slots");
  edr_local_evidence_cache_get_status(&status);
  assert(status.metric_write_failures == 1u);
  assert(status.metric_unrecorded == 9u);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  s_test_monotonic_ns += 61000000000ULL;
  /* Successful reuse must first hand off the old dirty slot. */
  metric_test_record(minute, "metric-slots");
  assert(metric_test_value(path, minute - 180, "metric-slots") == 1);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-slots") == 1);
  /* A late record for a previously persisted/replaced minute adds once. */
  metric_test_record(minute - 180, "metric-slots");
  metric_test_poll();
  assert(metric_test_value(path, minute - 180, "metric-slots") == 2);
  metric_test_poll();
  assert(metric_test_value(path, minute - 180, "metric-slots") == 2);
  /* Consecutive late keys can use clean slots without per-event SQL. */
  metric_test_record(minute - 190, "metric-slots");
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "BEGIN SELECT RAISE(ABORT,'late metric caused hot-path SQL'); END;");
  metric_test_record(minute - 191, "metric-slots");
  edr_local_evidence_cache_get_status(&status);
  assert(status.metric_write_failures == 1u);
  assert(status.metric_unrecorded == 9u);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  metric_test_poll();
  assert(metric_test_value(path, minute - 190, "metric-slots") == 1);
  assert(metric_test_value(path, minute - 191, "metric-slots") == 1);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = 1000000000ULL;
  cleanup_test_sqlite_path(path);
}

static void test_metrics_commit_failure_close_and_retention_boundary(void) {
  char path[512];
  sqlite3 *raw = NULL;
  EdrEvidenceCacheStatus status;
  int64_t minute = (int64_t)time(NULL) / 60;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(minute * 60000000000LL + 30000000000LL);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  metric_test_record(minute, "metric-commit");
  edr_local_evidence_cache_test_fail_next_commits(1u);
  metric_test_poll();
  edr_local_evidence_cache_get_status(&status);
  assert(status.metric_write_failures == 1u);
  assert(metric_test_value(path, minute, "metric-commit") == 0);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-commit") == 1);
  metric_test_poll();
  assert(metric_test_value(path, minute, "metric-commit") == 1);

  /* Exactly the cutoff minute is retained; only strictly older minutes retire.
   * Close must obey that same boundary for pending, unflushed increments. */
  metric_test_record(minute - 24 * 60, "metric-boundary");
  metric_test_record(minute - 24 * 60 - 1, "metric-expired");
  edr_local_evidence_cache_close();
  assert(metric_test_value(path, minute - 24 * 60, "metric-boundary") == 1);
  assert(metric_test_value(path, minute - 24 * 60 - 1, "metric-expired") == 0);

  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  metric_test_record(minute, "metric-final-failure");
  assert(sqlite3_open(path, &raw) == SQLITE_OK);
  compact_exec(raw, "CREATE TRIGGER metrics_deny BEFORE INSERT ON metrics "
                    "BEGIN SELECT RAISE(ABORT,'final metrics commit failed'); END;");
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_open == 0);
  assert(status.metric_write_failures == 1u);
  assert(status.metric_unrecorded == 1u);
  assert(status.last_error[0] != '\0');
  assert(metric_test_value(path, minute, "metric-final-failure") == 0);
  compact_exec(raw, "DROP TRIGGER metrics_deny;");
  assert(sqlite3_close(raw) == SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = 1000000000ULL;
  cleanup_test_sqlite_path(path);
}

#endif

#if defined(EDR_HAVE_SQLITE)
#include "pmfe_association_fixture.h"
static void pmfe_fixture_original(EdrBehaviorRecord *r,unsigned number) {
  edr_test_pmfe_original(r,number,1700000000000000000LL);
}
static void pmfe_fixture_result(EdrBehaviorRecord *r,unsigned number,const char *status,const char *verdict) {
  edr_test_pmfe_result(r,number,1700000001000000000LL,status,verdict);
}
static int pmfe_artifact_count(const char *path,const char *state) {
  sqlite3 *db=NULL; sqlite3_stmt *st=NULL; int count=-1;
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(sqlite3_prepare_v2(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='pmfe_followup_local_v1' AND upload_status=?",-1,&st,NULL)==SQLITE_OK);
  assert(sqlite3_bind_text(st,1,state,-1,SQLITE_TRANSIENT)==SQLITE_OK);
  assert(sqlite3_step(st)==SQLITE_ROW);
  count=sqlite3_column_int(st,0);
  sqlite3_finalize(st); sqlite3_close(db); return count;
}
static void pmfe_assert_empty_recovery_query_cost(void) {
  edr_local_evidence_cache_test_pmfe_query_cost(0, NULL, 1);
  edr_local_evidence_cache_test_pmfe_query_cost(1, NULL, 1);
  for (unsigned i = 0; i < 16u; ++i) {
    EdrPmfeFollowupTask task;
    uint8_t *frame = NULL;
    size_t length = 0;
    assert(!edr_local_evidence_cache_pmfe_take_task(&task));
    assert(!edr_local_evidence_cache_pmfe_replay_result(&frame, &length));
    assert(!frame && length == 0u);
  }
  EdrEvidenceCacheQueryCost costs[2];
  for (int query = 0; query < 2; ++query) {
    edr_local_evidence_cache_test_pmfe_query_cost(query, &costs[query], 0);
    printf("pmfe_empty_recovery_query=%d calls=%llu fullscan_steps=%llu vm_steps=%llu\n",
           query, (unsigned long long)costs[query].queries,
           (unsigned long long)costs[query].fullscan_steps,
           (unsigned long long)costs[query].vm_steps);
    fflush(stdout);
  }
  for (int query = 0; query < 2; ++query) {
    assert(costs[query].queries == 16u);
    assert(costs[query].fullscan_steps == 0u);
    assert(costs[query].vm_steps <= 256u * costs[query].queries);
  }
}

static void test_pmfe_recovery_query_cost_and_index_upgrade(void) {
  char path[512];
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  const int64_t now = 1700000000000000000LL;
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path, 32u, 24u) == 0);
  sqlite3 *db = NULL;
  sqlite3_stmt *insert = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "BEGIN;");
  assert(sqlite3_prepare_v2(db, "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,"
                           "artifact_type,manifest_json,sha256,created_ns,upload_status) "
                           "VALUES(?,'synthetic-endpoint','synthetic-tenant','command_fact_full',"
                           "'{\"synthetic\":true}','synthetic-retained-hash',?,'local_only')",
                           -1, &insert, NULL) == SQLITE_OK);
  for (unsigned i = 0; i < 10000u; ++i) {
    char identity[64];
    snprintf(identity, sizeof(identity), "synthetic-query-cost-%u", i);
    sqlite3_bind_text(insert, 1, identity, -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(insert, 2, now + (int64_t)i);
    assert(sqlite3_step(insert) == SQLITE_DONE);
    sqlite3_reset(insert);
    sqlite3_clear_bindings(insert);
  }
  sqlite3_finalize(insert);
  /* Completed synthetic rows only exercise index selection, not association
   * authorization: they deliberately contain no claimed PMFE detection facts. */
  compact_exec(db, "WITH RECURSIVE n(i) AS (VALUES(0) UNION ALL SELECT i+1 FROM n WHERE i<1023) "
                   "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,artifact_type,manifest_json,"
                   "sha256,created_ns,upload_status) SELECT 'synthetic-completed-'||i,"
                   "'synthetic-endpoint','synthetic-tenant','pmfe_followup_local_v1',"
                   "'{\"synthetic\":true}','synthetic-completed-hash',1700000000000000000+i,'completed' FROM n;"
                   "COMMIT; CREATE TEMP TABLE expected_query_cost_ordinary AS SELECT * FROM artifacts "
                   "WHERE artifact_type='command_fact_full';"
                   "CREATE TEMP TABLE expected_query_cost_completed AS SELECT * FROM artifacts "
                   "WHERE upload_status='completed';");
  /* This invokes both real owner selectors. Zero tasks must not inspect the
   * 10,000 unrelated or 1,024 completed artifacts per turn; no elapsed-time oracle. */
  pmfe_assert_empty_recovery_query_cost();

  EdrBehaviorRecord *record = calloc(1, sizeof(*record));
  uint8_t *frame = malloc(EDR_EGRESS_FRAME_MAX);
  assert(record && frame);
  pmfe_fixture_original(record, 41u);
  size_t length = edr_behavior_record_encode_protobuf(record, frame, EDR_EGRESS_FRAME_MAX);
  EdrPmfeFollowupTask task;
  assert(length && edr_local_evidence_cache_pmfe_prepare(record, "sc-local-41", frame, length, 0u, 0u, &task) == 0);
  assert(edr_local_evidence_cache_pmfe_take_task(&task) == 1);
  assert(!edr_local_evidence_cache_pmfe_take_task(&task)); /* Existing scan lease is authoritative. */
  pmfe_fixture_result(record, 41u, "failed", "inconclusive");
  length = edr_behavior_record_encode_protobuf(record, frame, EDR_EGRESS_FRAME_MAX);
  assert(length && edr_local_evidence_cache_pmfe_bind_result(record, frame, length) == 0);
  uint8_t *replay = NULL;
  size_t replay_length = 0;
  assert(edr_local_evidence_cache_pmfe_replay_result(&replay, &replay_length) == 1);
  assert(replay_length == length && !memcmp(replay, frame, length));
  free(replay);
  compact_exec(db, "CREATE TEMP TABLE expected_query_cost_pmfe AS SELECT artifact_id,sha256,"
                   "json_extract(manifest_json,'$.original_wire_hex') AS original_wire,"
                   "json_extract(manifest_json,'$.result_wire_hex') AS result_wire "
                   "FROM artifacts WHERE artifact_type='pmfe_followup_local_v1' AND upload_status='result_bound';");
  edr_local_evidence_cache_close();
  compact_exec(db, "DROP INDEX IF EXISTS idx_artifacts_pmfe_state_created; BEGIN IMMEDIATE;");
  /* Normal owner initialization DDL must fail with an actionable cause while
   * another writer holds the database; it must preserve every retained row. */
  assert(edr_local_evidence_cache_open(path, 32u, 24u) < 0);
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(!status.db_open && status.last_error[0]);
  compact_exec(db, "ROLLBACK;");
  for (unsigned pass = 0; pass < 2u; ++pass) {
    assert(edr_local_evidence_cache_open(path, 32u, 24u) == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM sqlite_schema WHERE type='index' "
                             "AND name='idx_artifacts_pmfe_state_created'") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM expected_query_cost_ordinary "
                             "EXCEPT SELECT * FROM artifacts WHERE artifact_type='command_fact_full')") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='command_fact_full'") == 10000);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM (SELECT * FROM expected_query_cost_completed "
                             "EXCEPT SELECT * FROM artifacts WHERE upload_status='completed')") == 0);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE upload_status='completed'") == 1024);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts a JOIN expected_query_cost_pmfe e "
                             "ON a.artifact_id=e.artifact_id WHERE a.sha256=e.sha256 "
                             "AND json_extract(a.manifest_json,'$.original_wire_hex')=e.original_wire "
                             "AND json_extract(a.manifest_json,'$.result_wire_hex')=e.result_wire") == 1);
    edr_local_evidence_cache_test_set_now_unix_ns(now + (int64_t)(pass + 1u) * 31000000000LL);
    replay = NULL;
    assert(edr_local_evidence_cache_pmfe_replay_result(&replay, &replay_length) == 1);
    assert(replay_length == length && !memcmp(replay, frame, length));
    free(replay);
    assert(pmfe_artifact_count(path, "result_bound") == 1); /* No fabricated receipt. */
    edr_local_evidence_cache_close();
  }
  assert(sqlite3_close(db) == SQLITE_OK);
  cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  free(record);
  free(frame);
}

static void test_pmfe_durable_followup_binding_and_receipt_lifecycle(void) {
  char path[512],alert[64],reason[96]; assert(make_test_sqlite_path(path,sizeof(path))==0);
  EdrBehaviorRecord *original=calloc(1,sizeof(*original)),*result=calloc(1,sizeof(*result));
  uint8_t *source=malloc(EDR_EGRESS_FRAME_MAX),*frame=malloc(EDR_EGRESS_FRAME_MAX),*changed=malloc(EDR_EGRESS_FRAME_MAX);
  assert(original&&result&&source&&frame&&changed);
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
  assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  pmfe_fixture_original(original,1u); pmfe_fixture_result(result,1u,"completed_clean","clean");
  size_t n=edr_behavior_record_encode_protobuf(result,frame,EDR_EGRESS_FRAME_MAX); assert(n);
  /* This regression fails on the baseline: clean follow-up IDs cannot prove
   * association, even when the independent original detector frame is valid. */
  assert(!edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  size_t source_n=edr_behavior_record_encode_protobuf(original,source,EDR_EGRESS_FRAME_MAX); assert(source_n);
  assert(edr_egress_frame_validate(source,source_n,reason,sizeof(reason)));
  snprintf(alert,sizeof(alert),"sc-local-1"); EdrPmfeFollowupTask task;
  original->pid++;
  assert(edr_local_evidence_cache_pmfe_prepare(original,alert,source,source_n,0u,0u,&task)<0);
  original->pid--;
  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_pmfe_prepare(original,alert,source,source_n,0u,0u,&task)<0);
  assert(pmfe_artifact_count(path,"scheduled")==0);
  assert(edr_local_evidence_cache_pmfe_prepare(original,alert,source,source_n,0u,123u,&task)==0);
  assert(edr_local_evidence_cache_pmfe_take_task(&task)==1);
  assert(task.process_start_key==original->process_start_key && task.vad_hint_va==123u);
  edr_local_evidence_cache_pmfe_note_submit_failure(&task);
  assert(!edr_local_evidence_cache_pmfe_take_task(&task));
  assert(!edr_egress_frame_validate(frame,n,reason,sizeof(reason))); /* scheduled is not result evidence */
  result->process_start_key++;
  assert(!edr_local_evidence_cache_pmfe_result_pending(result));
  result->process_start_key--;
  strcpy(result->tenant_id,"foreign-tenant"); assert(!edr_local_evidence_cache_pmfe_result_pending(result));
  strcpy(result->tenant_id,original->tenant_id);
  assert(edr_local_evidence_cache_pmfe_result_pending(result));

  /* Keep unrelated events off the cache mutex, even with an active PMFE association. */
  EdrEvidenceCacheStatus health;
  edr_local_evidence_cache_test_reset_mutex_timing();
  result->type = EDR_EVENT_NET_CONNECT;
  assert(!edr_local_evidence_cache_pmfe_result_pending(result));
  result->type = EDR_EVENT_PROCESS_CREATE;
  assert(!edr_local_evidence_cache_pmfe_result_pending(result));
  assert(!edr_local_evidence_cache_pmfe_result_pending(NULL));
  result->type = EDR_EVENT_PMFE_SCAN_RESULT;
  edr_local_evidence_cache_get_status(&health);
  fprintf(stderr, "pmfe_result_pending_non_pmfe_lock_samples=%llu\n",
          (unsigned long long)health.mutex_lock_samples);
  assert(health.mutex_lock_samples == 0u);

  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_pmfe_bind_result(result,frame,n)<0);
  assert(!edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  assert(edr_local_evidence_cache_pmfe_bind_result(result,frame,n)==0);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  edr_local_evidence_cache_get_status(&health);
  assert(health.pmfe_active==1u && health.pmfe_result_bound==1u && health.pmfe_running==0u);
  result->event_time_ns++;
  size_t changed_n=edr_behavior_record_encode_protobuf(result,changed,EDR_EGRESS_FRAME_MAX); assert(changed_n);
  assert(!edr_egress_frame_validate(changed,changed_n,reason,sizeof(reason)));
  assert(edr_local_evidence_cache_pmfe_bind_result(result,changed,changed_n)<0);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason))); /* conflicting duplicate cannot revoke original result */
  result->event_time_ns--;
  assert(edr_local_evidence_cache_pmfe_ack_frame(source,source_n)==0); /* original ACK never finishes result */
  assert(edr_local_evidence_cache_pmfe_queue_removed(frame,n)<0); /* local saving is not ACK */
  edr_local_evidence_cache_close(); assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  uint8_t *replay=NULL; size_t replay_n=0;
  assert(edr_local_evidence_cache_pmfe_replay_result(&replay,&replay_n)==1 && replay_n==n && !memcmp(replay,frame,n)); free(replay);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_pmfe_ack_frame(frame,n)<0);
  assert(pmfe_artifact_count(path,"result_bound")==1);
  assert(edr_local_evidence_cache_pmfe_ack_frame(frame,n)==1);
  /* Unit-level receipt transition only. Real HTTP receipt testing owns the
   * distinct mTLS fixture; no fabricated production receipt occurs here. */
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL+25LL*3600LL*1000000000LL);
  assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  assert(pmfe_artifact_count(path,"result_acked")==1); /* pinned across ACK/delete crash window */
  edr_local_evidence_cache_get_status(&health);
  assert(health.pmfe_active==1u && health.pmfe_result_acked==1u);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  assert(edr_local_evidence_cache_pmfe_ack_frame(frame,n)==1);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_pmfe_queue_removed(frame,n)<0);
  assert(pmfe_artifact_count(path,"result_acked")==1 && edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  assert(edr_local_evidence_cache_pmfe_queue_removed(frame,n)==1);
  assert(edr_local_evidence_cache_pmfe_queue_removed(frame,n)==1); /* finalization replay is idempotent */
  edr_local_evidence_cache_close(); assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  /* A bounded maintenance turn may yield before the PMFE TTL stage. Keep the
   * wall-clock expiry fixed, advance only the normal due cadence, and require
   * eventual deletion within the same finite bound used for metrics expiry. */
  unsigned expiry_turns=0u;
  while (pmfe_artifact_count(path,"completed")!=0 && expiry_turns<12u) {
    edr_local_evidence_cache_get_status(&health);
    uint64_t previous_runs=health.maintenance_runs;
    s_test_monotonic_ns+=UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&health);
    assert(health.db_open && !health.last_error[0] &&
        health.maintenance_runs==previous_runs+1u);
    ++expiry_turns;
  }
  assert(pmfe_artifact_count(path,"completed")==0); /* queue completion restores normal bounded retention */
  assert(!edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  free(original); free(result); free(source); free(frame); free(changed);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}
static void test_pmfe_recovery_retry_capacity_and_inconclusive(void) {
  char path[512],alert[64],reason[96]; assert(make_test_sqlite_path(path,sizeof(path))==0);
  EdrBehaviorRecord *r=calloc(1,sizeof(*r)); uint8_t *frame=malloc(EDR_EGRESS_FRAME_MAX); assert(r&&frame);
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
  assert(edr_local_evidence_cache_open(path,32u,24u)==0); EdrPmfeFollowupTask task;
  for (unsigned i=0;i<64u;++i) {
    pmfe_fixture_original(r,i); size_t n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX); assert(n);
    snprintf(alert,sizeof(alert),"sc-local-%u",i);
    assert(edr_local_evidence_cache_pmfe_prepare(r,alert,frame,n,1u,0u,&task)==0);
  }
  pmfe_fixture_original(r,64u); size_t n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX); assert(n);
  assert(edr_local_evidence_cache_pmfe_prepare(r,"sc-local-64",frame,n,0u,0u,&task)<0);
  assert(pmfe_artifact_count(path,"scheduled")==64);
  EdrEvidenceCacheStatus health; char accounting[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES];
  edr_local_evidence_cache_get_status(&health);
  assert(health.pmfe_active==64u && health.pmfe_scheduled==64u && health.pmfe_cause_code==3u && health.pmfe_failures>0u);
  assert(!edr_local_evidence_cache_accounting_json(&health,accounting,sizeof(accounting)));
  cJSON *account=cJSON_Parse(accounting); assert(account);
  cJSON *pmfe=cJSON_GetObjectItemCaseSensitive(account,"pmfe_followup");
  assert(cJSON_GetObjectItemCaseSensitive(pmfe,"active")->valueint==64);
  assert(cJSON_GetObjectItemCaseSensitive(pmfe,"cause_code")->valueint==3);
  assert(!strstr(accounting,"sc-local") && !strstr(accounting,"synthetic-pmfe")); cJSON_Delete(account);
  /* Failed/unavailable scans close the original task without asserting that
   * a reused PID was scanned. Typed generation remains the scheduled target. */
  pmfe_fixture_result(r,0u,"failed","inconclusive"); n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX);
  assert(!edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  assert(edr_local_evidence_cache_pmfe_bind_result(r,frame,n)==0);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason)));
  for (unsigned attempt=0;attempt<3u;++attempt) {
    assert(edr_local_evidence_cache_pmfe_take_task(&task)==1);
    edr_local_evidence_cache_pmfe_note_submit_failure(&task);
    edr_local_evidence_cache_get_status(&health);
    assert(health.pmfe_cause_code==7u && health.pmfe_running==1u && health.pmfe_active==64u);
    /* Restart only reclaims RAM ownership, preserving the bounded attempt
     * counter. The same oldest outstanding task is selected again. */
    edr_local_evidence_cache_close(); assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL+3601LL*1000000000LL);
  assert(!edr_local_evidence_cache_pmfe_take_task(&task));
  assert(pmfe_artifact_count(path,"expired")==63);
  edr_local_evidence_cache_get_status(&health);
  assert(health.pmfe_active==1u && health.pmfe_expired==63u && health.pmfe_cause_code==5u);
  assert(edr_egress_frame_validate(frame,n,reason,sizeof(reason))); /* bound exact result replay survives scan expiry */
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path); free(r); free(frame);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}
static void test_pmfe_scope_restoration_and_corruption(void) {
  char path[512],reason[96]; assert(make_test_sqlite_path(path,sizeof(path))==0);
  EdrBehaviorRecord *r=calloc(1,sizeof(*r)); uint8_t *original=malloc(EDR_EGRESS_FRAME_MAX);
  uint8_t *result=malloc(EDR_EGRESS_FRAME_MAX); assert(r&&original&&result);
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
  assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  pmfe_fixture_original(r,5u); size_t original_n=edr_behavior_record_encode_protobuf(r,original,EDR_EGRESS_FRAME_MAX);
  EdrPmfeFollowupTask task; assert(edr_local_evidence_cache_pmfe_prepare(r,"sc-local-5",original,original_n,0,0,&task)==0);
  pmfe_fixture_result(r,5u,"failed","inconclusive");
  snprintf(r->script_snippet,sizeof(r->script_snippet),"pmfe_association_id=%s\n",task.association_id);
  strcpy(r->endpoint_id,"changed-endpoint"); strcpy(r->tenant_id,"changed-tenant");
  r->process_start_key++;
  assert(!edr_local_evidence_cache_pmfe_apply_scope(r));
  assert(!strcmp(r->tenant_id,"changed-tenant")); /* reused PID or wrong generation never rebinds */
  r->process_start_key--;
  assert(edr_local_evidence_cache_pmfe_apply_scope(r)==1);
  assert(!strcmp(r->tenant_id,task.tenant_id) && !strcmp(r->endpoint_id,task.endpoint_id));
  size_t result_n=edr_behavior_record_encode_protobuf(r,result,EDR_EGRESS_FRAME_MAX); assert(result_n);
  assert(!edr_egress_frame_validate(result,result_n,reason,sizeof(reason))); /* lookup hint grants no admission */
  assert(edr_local_evidence_cache_pmfe_bind_result(r,result,result_n)==0);
  assert(edr_egress_frame_validate(result,result_n,reason,sizeof(reason)));
  sqlite3 *db=NULL; assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"CREATE TEMP TABLE pmfe_saved AS SELECT * FROM artifacts WHERE artifact_type='pmfe_followup_local_v1';");
  compact_exec(db,"UPDATE artifacts SET sha256='corrupt-original-hash' WHERE artifact_type='pmfe_followup_local_v1';");
  assert(!edr_egress_frame_validate(result,result_n,reason,sizeof(reason)));
  pmfe_fixture_original(r,5u);
  assert(edr_local_evidence_cache_pmfe_prepare(r,"sc-local-5",original,original_n,0,0,&task)<0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts a JOIN pmfe_saved b ON a.artifact_id=b.artifact_id WHERE a.manifest_json=b.manifest_json AND a.sha256='corrupt-original-hash'")==1);
  compact_exec(db,"UPDATE artifacts SET sha256=(SELECT sha256 FROM pmfe_saved) WHERE artifact_type='pmfe_followup_local_v1';");
  assert(edr_egress_frame_validate(result,result_n,reason,sizeof(reason)));
  /* Hash-valid original plus damaged result bytes cannot authorize or replay.
   * The fixed cause is observable and the original bytes stay untouched. */
  compact_exec(db,"UPDATE artifacts SET manifest_json=json_set(manifest_json,'$.result_wire_hex','00') WHERE artifact_type='pmfe_followup_local_v1';");
  assert(!edr_egress_frame_validate(result,result_n,reason,sizeof(reason)));
  uint8_t *replay=NULL; size_t replay_n=0;
  assert(!edr_local_evidence_cache_pmfe_replay_result(&replay,&replay_n) && !replay);
  EdrEvidenceCacheStatus health; edr_local_evidence_cache_get_status(&health);
  assert(health.pmfe_cause_code==2u && health.pmfe_failures>0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts a JOIN pmfe_saved b ON a.artifact_id=b.artifact_id WHERE json_extract(a.manifest_json,'$.original_wire_hex')=json_extract(b.manifest_json,'$.original_wire_hex')")==1);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0); free(r); free(original); free(result);
}
static void test_candidate_retirement_respects_verified_pmfe_generation(void) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512]; sqlite3 *db=NULL;
  EdrBehaviorRecord *original=calloc(1,sizeof(*original)),*result=calloc(1,sizeof(*result));
  uint8_t *source=malloc(EDR_EGRESS_FRAME_MAX),*frame=malloc(EDR_EGRESS_FRAME_MAX);
  assert(original&&result&&source&&frame&&make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path,32,1)==0);
  pmfe_fixture_original(original,88); pmfe_fixture_result(result,88,"failed","inconclusive");
  edr_local_evidence_cache_record_behavior(original);
  assert(sqlite_table_count(path,"p0_candidates")==1);
  size_t source_n=edr_behavior_record_encode_protobuf(original,source,EDR_EGRESS_FRAME_MAX);
  size_t result_n=edr_behavior_record_encode_protobuf(result,frame,EDR_EGRESS_FRAME_MAX);
  assert(source_n&&result_n);
  EdrPmfeFollowupTask task;
  assert(edr_local_evidence_cache_pmfe_prepare(original,"sc-local-88",source,source_n,0,0,&task)==0);
  assert(edr_local_evidence_cache_pmfe_bind_result(result,frame,result_n)==0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"UPDATE p0_candidates SET context_post_until_ns=1;");
  retention_group_fixture(db,"reused-pid",1,now,now,now+1);
  compact_exec(db,"UPDATE p0_candidates SET endpoint_id='synthetic-pmfe-endpoint',"
                  "tenant_id='synthetic-pmfe-tenant',pid=4242,process_start_key='124' WHERE candidate_id='reused-pid';"
                  "UPDATE artifacts SET endpoint_id='synthetic-pmfe-endpoint',tenant_id='synthetic-pmfe-tenant' WHERE candidate_id='reused-pid';"
                  "CREATE TABLE pmfe_retention_expected AS SELECT artifact_id,sha256,manifest_json,upload_status "
                  "FROM artifacts WHERE artifact_type='pmfe_followup_local_v1';");
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(7200000000000));
  assert(edr_local_evidence_cache_open(path,32,1)==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='reused-pid'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT * FROM pmfe_retention_expected EXCEPT "
      "SELECT artifact_id,sha256,manifest_json,upload_status FROM artifacts WHERE artifact_type='pmfe_followup_local_v1')")==0);
  uint8_t *replay=NULL; size_t replay_n=0;
  assert(edr_local_evidence_cache_pmfe_replay_result(&replay,&replay_n)==1);
  assert(replay_n==result_n&&!memcmp(replay,frame,result_n)); free(replay);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  free(original); free(result); free(source); free(frame);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_retirement_rejects_new_pmfe_owner(void) {
  const int64_t now=INT64_C(1700007200000000000),old=INT64_C(1700000000000000000);
  char path[512];sqlite3 *db=NULL;EdrContextStore store;EdrContextRetirement out;
  EdrBehaviorRecord *original=calloc(1,sizeof(*original));uint8_t *wire=malloc(EDR_EGRESS_FRAME_MAX);
  assert(original && wire && make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  assert(edr_local_evidence_cache_open(path,32,1)==0);
  pmfe_fixture_original(original,89);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  retention_group_fixture(db,"resume",1,old,old,old+1);
  char *query=sqlite3_mprintf("UPDATE p0_candidates SET endpoint_id=%Q,tenant_id=%Q,pid=%u,process_start_key='%llu',"
      "process_creation_filetime_100ns='%llu' WHERE candidate_id='resume';"
      "UPDATE artifacts SET endpoint_id=%Q,tenant_id=%Q WHERE candidate_id='resume';"
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<123) "
      "INSERT INTO context_facts SELECT printf('f%%06d',x),%Q,%Q,'{}',1,1 FROM n;"
      "INSERT INTO candidate_context_refs SELECT fact_id,'resume',fact_id,'\"resume\"',1,'local_manifest','' FROM context_facts;",
      original->endpoint_id,original->tenant_id,original->pid,(unsigned long long)original->process_start_key,
      (unsigned long long)original->process_creation_filetime_100ns,original->endpoint_id,original->tenant_id,
      original->endpoint_id,original->tenant_id);
  assert(query);compact_exec(db,query);sqlite3_free(query);
  assert(edr_context_store_open(&store,db)==0);
  unsigned turns=0;
  while(!compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2")) {
    assert(++turns<64);assert(retirement_test_step(&store,128,0,0,&out)==2);
  }
  int64_t refs=compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'");
  size_t size=edr_behavior_record_encode_protobuf(original,wire,EDR_EGRESS_FRAME_MAX);assert(size>0);
  EdrPmfeFollowupTask task;
  assert(edr_local_evidence_cache_pmfe_prepare(original,"sc-local-89",wire,size,0,0,&task)<0);
  EdrEvidenceCacheStatus status;edr_local_evidence_cache_get_status(&status);
  assert(status.pmfe_cause_code==3u && strstr(status.last_error,"retirement in progress"));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='pmfe_followup_local_v1'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='resume'")==refs);
  assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);free(original);free(wire);
}

static void pmfe_crash_child(const char *path,int phase) {
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
  assert(edr_local_evidence_cache_open(path,32u,24u)==0);
  EdrBehaviorRecord *r=calloc(1,sizeof(*r)); uint8_t *frame=malloc(EDR_EGRESS_FRAME_MAX); assert(r&&frame);
  pmfe_fixture_original(r,8u); size_t n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX);
  EdrPmfeFollowupTask task; assert(edr_local_evidence_cache_pmfe_prepare(r,"sc-local-8",frame,n,0,0,&task)==0);
  if (phase>=1) assert(edr_local_evidence_cache_pmfe_take_task(&task)==1);
  if (phase>=2) {
    pmfe_fixture_result(r,8u,"failed","inconclusive"); n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX);
    assert(edr_local_evidence_cache_pmfe_bind_result(r,frame,n)==0);
    if (phase>=3) assert(edr_local_evidence_cache_pmfe_ack_frame(frame,n)==1);
  }
  migration_crash_commit(NULL); /* Abrupt process exit: no close/checkpoint cleanup. */
}
static void test_pmfe_abrupt_restart_durable_states(void) {
  for (int phase=0;phase<=3;++phase) {
    char path[512]; assert(make_test_sqlite_path(path,sizeof(path))==0);
    run_cache_crash_child(path,"--crash-cache-pmfe",phase);
    edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
    assert(edr_local_evidence_cache_open(path,32u,24u)==0);
    if (phase<2) {
      EdrPmfeFollowupTask task; assert(edr_local_evidence_cache_pmfe_take_task(&task)==1);
      assert(!strcmp(task.source_alert_id,"sc-local-8"));
    } else {
      uint8_t *wire=NULL; size_t n=0;
      assert(edr_local_evidence_cache_pmfe_replay_result(&wire,&n)==(phase==3 ? 2 : 1));
      assert(edr_egress_frame_validate(wire,n,NULL,0)); free(wire);
    }
    edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}
static void test_pmfe_weak_scan_verdict_requires_durable_original(void) {
  char path[512]; assert(make_test_sqlite_path(path,sizeof(path))==0);
  EdrBehaviorRecord *r=calloc(1,sizeof(*r)); uint8_t *frame=malloc(EDR_EGRESS_FRAME_MAX); assert(r&&frame);
  edr_local_evidence_cache_test_set_now_unix_ns(1700000000000000000LL);
  assert(edr_local_evidence_cache_open(path,8u,24u)==0);
  pmfe_fixture_original(r,9u); size_t n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX);
  EdrPmfeFollowupTask task; assert(edr_local_evidence_cache_pmfe_prepare(r,"sc-local-9",frame,n,0,0,&task)==0);
  pmfe_fixture_result(r,9u,"completed_suspicious","suspicious");
  cJSON *ctx=cJSON_Parse(r->detection_context); assert(ctx);
  cJSON *engine=cJSON_GetObjectItemCaseSensitive(ctx,"engine_evidence");
  cJSON *signals=cJSON_GetObjectItemCaseSensitive(engine,"signals");
  assert(cJSON_AddNumberToObject(signals,"mz_hits",1));
  assert(cJSON_PrintPreallocated(ctx,r->detection_context,sizeof(r->detection_context),0)); cJSON_Delete(ctx);
  n=edr_behavior_record_encode_protobuf(r,frame,EDR_EGRESS_FRAME_MAX); assert(n);
  /* The real worker can label signature-only regions suspicious. That label
   * does not establish a new alert; exact original association establishes
   * the purpose of this necessary scan context. */
  assert(!edr_egress_frame_validate(frame,n,NULL,0));
  assert(edr_local_evidence_cache_pmfe_bind_result(r,frame,n)==0);
  assert(edr_egress_frame_validate(frame,n,NULL,0));
  assert(edr_local_evidence_cache_pmfe_ack_frame(frame,n)==1);
  assert(edr_local_evidence_cache_pmfe_queue_removed(frame,n)==1);
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path); free(r); free(frame);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}
#endif


static void test_parent_cache_diagnostic_reasons(void) {
  char path[640], line[2048];
  const uint64_t creation = UINT64_C(134339443092584333);
  const uint64_t birth = test_filetime_unix_ns(creation), key = 980100u;
  EdrBehaviorRecord *observed = calloc(1u, sizeof(*observed));
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r));
  const uint8_t states[] = {EDR_PARENT_PID_UNKNOWN, EDR_PARENT_PID_KNOWN,
      EDR_PARENT_PID_EXPLICIT_ZERO, EDR_PARENT_PID_INVALID, EDR_PARENT_PID_CONFLICT};
  const char *reasons[] = {"cache_parent_unknown", "cache_parent_known",
      "cache_parent_explicit_zero", "cache_parent_invalid", "cache_parent_conflict"};
  unsigned seen_states[5] = {0}, cache_miss = 0, lookup_rejected = 0, mismatch = 0;
  unsigned unproven = 0, partial = 0;
  assert(observed && r && make_test_sqlite_path(path, sizeof(path)) == 0);
  assert(remove(path) == 0);
  assert(edr_validation_trace_start_parent(path, "cmd.exe", 300) == 0);
  assert(edr_local_evidence_cache_open(":memory:", 8u, 24u) == 0);
  edr_pt_cache_init();
  for (unsigned i = 0; i < 5u; i++) {
    init_record(observed, EDR_EVENT_PROCESS_CREATE);
    observed->pid = 98010u + i; observed->event_time_ns = (int64_t)birth;
    observed->process_start_key = key + i;
    observed->process_creation_filetime_100ns = creation;
    observed->ppid = i == 1u || i == 4u ? 299u : 0u;
    observed->parent_pid_state = states[i];
    strcpy(observed->process_name, "cmd.exe"); strcpy(observed->exe_path, "C:\\cmd.exe");
    assert(edr_pt_cache_put_generation_with_parent_state(observed->pid, observed->ppid,
        "cmd.exe", NULL, "C:\\cmd.exe", NULL, birth, key + i, creation, 0u, states[i]) == 0);
    edr_local_evidence_cache_observe_process(observed);
    *r = *observed; r->type = EDR_EVENT_FILE_READ;
    r->event_time_ns = (int64_t)(birth + 1000000000u);
    r->ppid = 0u; r->parent_pid_state = EDR_PARENT_PID_UNKNOWN;
    snprintf(r->event_id, sizeof(r->event_id), "parent-cache-state-%u", i);
    /* Both real owners report the selected parent fact, independently of the
     * resulting record state. UNKNOWN cannot overwrite a known source. */
    if (i == 0u) r->ppid = 299u;
    assert(p0_bind_file_read_cached_generation(r, key + i, creation) == 1);
    if (i == 0u) assert(r->ppid == 299u && r->parent_pid_state == EDR_PARENT_PID_KNOWN);
    edr_local_evidence_cache_enrich_behavior(r);
  }
  init_record(r, EDR_EVENT_FILE_READ);
  r->pid = 98999u; r->event_time_ns = (int64_t)(birth + 1000000000u);
  strcpy(r->process_name, "cmd.exe"); strcpy(r->event_id, "parent-cache-miss");
  assert(p0_bind_file_read_cached_generation(r, 0u, 0u) == 0);
  edr_local_evidence_cache_enrich_behavior(r);
  observed->pid = 98030u;
  assert(edr_pt_cache_put_generation_with_parent_state(observed->pid, observed->ppid,
      "cmd.exe", NULL, "C:\\cmd.exe", NULL, birth, key + 4u, creation, 0u,
      observed->parent_pid_state) == 0);
  edr_local_evidence_cache_observe_process(observed);
  *r = *observed; r->type = EDR_EVENT_FILE_READ;
  r->event_time_ns = (int64_t)(birth + 1000000000u);
  strcpy(r->event_id, "parent-cache-mismatch"); r->process_start_key++;
  assert(p0_bind_file_read_cached_generation(r, r->process_start_key, creation) == 0);
  edr_local_evidence_cache_enrich_behavior(r);
  r->process_start_key = key + 4u;
  r->process_creation_filetime_100ns = creation + 1u;
  strcpy(r->event_id, "parent-cache-birth-mismatch");
  assert(p0_bind_file_read_cached_generation(r, key + 4u, creation + 1u) == 0);
  r->process_creation_filetime_100ns = 0u;
  strcpy(r->event_id, "parent-cache-unproven");
  strcpy(r->exe_path, "C:\\different-instance.exe");
  edr_local_evidence_cache_enrich_behavior(r);
  observed->pid = 98020u; observed->process_start_key = 0u;
  observed->process_creation_filetime_100ns = 0u;
  edr_local_evidence_cache_observe_process(observed);
  *r = *observed; r->type = EDR_EVENT_FILE_READ;
  r->process_start_key = key + 20u; r->process_creation_filetime_100ns = creation;
  strcpy(r->event_id, "parent-cache-partial");
  edr_local_evidence_cache_enrich_behavior(r);
  edr_validation_trace_stop();
  FILE *f = fopen(path, "rb"); assert(f);
  while (fgets(line, sizeof(line), f)) {
    cJSON *row = cJSON_Parse(line); assert(row);
    cJSON *reason = cJSON_GetObjectItemCaseSensitive(row, "reason");
    if (cJSON_IsString(reason)) {
      for (unsigned i = 0; i < 5u; i++) if (!strcmp(reason->valuestring, reasons[i])) seen_states[i]++;
      if (!strcmp(reason->valuestring, "cache_miss")) cache_miss++;
      if (!strcmp(reason->valuestring, "cache_lookup_rejected")) lookup_rejected++;
      if (!strcmp(reason->valuestring, "cache_generation_mismatch")) mismatch++;
      if (!strcmp(reason->valuestring, "cache_record_generation_unproven")) unproven++;
      if (!strcmp(reason->valuestring, "cache_generation_incomplete")) partial++;
    }
    cJSON_Delete(row);
  }
  fclose(f);
  for (unsigned i = 0; i < 5u; i++) assert(seen_states[i] >= 2u);
  assert(cache_miss >= 2u && lookup_rejected && mismatch >= 2u && unproven && partial);
  edr_pt_cache_shutdown(); edr_local_evidence_cache_close();
  assert(remove(path) == 0); free(r); free(observed);
  puts("real parent-cache diagnostics: five states, miss, rejected lookup, tuple mismatch, unproven and incomplete distinguished");
}

static void test_parent_pid_states_and_cache_owner(void) {
  static const struct { const char *text; uint32_t pid; uint8_t state; } cases[] = {
    {"", 0u, EDR_PARENT_PID_UNKNOWN},
    {"ppid=0\n", 0u, EDR_PARENT_PID_EXPLICIT_ZERO},
    {"ppid=4242\n", 4242u, EDR_PARENT_PID_KNOWN},
    {"ppid=0x1092\n", 4242u, EDR_PARENT_PID_KNOWN},
    {"ppid=\n", 0u, EDR_PARENT_PID_INVALID},
    {"ppid=unknown\n", 0u, EDR_PARENT_PID_INVALID},
    {"ppid=4242bad\n", 0u, EDR_PARENT_PID_INVALID},
    {"ppid=-1\n", 0u, EDR_PARENT_PID_INVALID},
    {"ppid=4294967296\n", 0u, EDR_PARENT_PID_INVALID},
    {"ppid=4242\nppid=4242\n", 4242u, EDR_PARENT_PID_KNOWN},
    {"ppid=4242\nppid=0\n", 4242u, EDR_PARENT_PID_CONFLICT},
    {"ppid=0\nppid=4242\n", 0u, EDR_PARENT_PID_CONFLICT},
    {"ppid=4242\nppid=bad\n", 4242u, EDR_PARENT_PID_CONFLICT}
  };
  EdrBehaviorRecord *r = calloc(1u,sizeof(*r));
  EdrEventSlot slot;
  assert(r);
  for (size_t i=0u;i<sizeof(cases)/sizeof(cases[0]);++i) {
    memset(&slot,0,sizeof(slot)); slot.type=EDR_EVENT_PROCESS_CREATE;
    slot.timestamp_ns=1791454000000000000LL;
    snprintf((char *)slot.data,sizeof(slot.data),"ETW1\npid=9001\n%sparent_img=C:\\parent.exe\nparent_cmdline=parent --unrelated\n",cases[i].text);
    slot.size=(uint32_t)strlen((char *)slot.data);
    edr_behavior_from_slot(&slot,r);
    assert(r->ppid==cases[i].pid && r->parent_pid_state==cases[i].state);
    if (cases[i].state==EDR_PARENT_PID_INVALID || cases[i].state==EDR_PARENT_PID_CONFLICT)
      assert(!r->parent_name[0] && !r->parent_cmdline[0]);
  }
  const uint64_t creation=UINT64_C(134339443092584333);
  const uint64_t birth=test_filetime_unix_ns(creation), key=900100u;
  ProcessTreeEntry tree;
  edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(9001u,0u,"cmd.exe",NULL,"C:\\cmd.exe",NULL,birth,key,creation)==0);
  init_record(r,EDR_EVENT_FILE_READ); r->pid=9001u; r->ppid=299u;
  r->event_time_ns=(int64_t)(birth+1000000000u);
  assert(p0_bind_file_read_cached_generation(r,key,creation)==1);
  assert(r->ppid==299u && r->parent_pid_state==EDR_PARENT_PID_KNOWN);
  assert(edr_pt_cache_put_generation(9001u,777u,NULL,NULL,NULL,NULL,birth,key,creation)==0);
  snprintf(r->parent_name,sizeof(r->parent_name),"borrowed.exe");
  snprintf(r->parent_cmdline,sizeof(r->parent_cmdline),"unrelated-secret-context");
  r->parent_process_start_key=123u; r->parent_process_creation_filetime_100ns=creation-1u;
  assert(p0_bind_file_read_cached_generation(r,key,creation)==1);
  assert(r->ppid==299u && r->parent_pid_state==EDR_PARENT_PID_CONFLICT);
  assert(!r->parent_name[0] && !r->parent_cmdline[0] && !r->parent_process_start_key);
  assert(edr_pt_cache_snapshot_generation_at(9001u,key,birth+1000000000u,&tree)==0);
  assert(tree.ppid==777u && tree.parent_pid_state==EDR_PARENT_PID_CONFLICT);
  init_record(r,EDR_EVENT_FILE_READ); r->pid=9001u; r->event_time_ns=(int64_t)(birth+1000000000u);
  assert(p0_bind_file_read_cached_generation(r,key,creation)==1);
  assert(r->parent_pid_state==EDR_PARENT_PID_CONFLICT && !r->parent_name[0]);
  assert(edr_pt_cache_put_generation(9001u,777u,NULL,NULL,NULL,NULL,birth,key,creation)==0);
  assert(edr_pt_cache_snapshot_generation_at(9001u,key,birth+1000000000u,&tree)==0);
  assert(tree.parent_pid_state==EDR_PARENT_PID_CONFLICT);
  init_record(r,EDR_EVENT_FILE_READ); r->pid=9001u; r->ppid=299u;
  r->event_time_ns=(int64_t)(birth+1000000000u);
  assert(p0_bind_file_read_cached_generation(r,key+1u,creation)==0);
  assert(r->ppid==299u && r->parent_pid_state==EDR_PARENT_PID_UNKNOWN);
  assert(edr_pt_cache_put_generation(9002u,299u,"cmd.exe",NULL,"C:\\cmd.exe","parent.exe",birth,key+2u,creation)==0);
  assert(edr_pt_cache_put_generation(9002u,0u,NULL,NULL,NULL,NULL,birth,key+2u,creation)==0);
  assert(edr_pt_cache_snapshot_generation_at(9002u,key+2u,birth+1000000000u,&tree)==0);
  assert(tree.ppid==299u && tree.parent_pid_state==EDR_PARENT_PID_KNOWN);
  init_record(r,EDR_EVENT_FILE_READ); r->pid=9002u; r->event_time_ns=(int64_t)(birth+1000000000u);
  assert(p0_bind_file_read_cached_generation(r,key+2u,creation)==1);
  assert(r->ppid==299u && r->parent_pid_state==EDR_PARENT_PID_KNOWN);
  init_record(r,EDR_EVENT_FILE_READ); r->pid=9002u; r->event_time_ns=(int64_t)(birth+1000000000u);
  r->parent_pid_state=EDR_PARENT_PID_EXPLICIT_ZERO;
  assert(p0_bind_file_read_cached_generation(r,key+2u,creation)==1);
  assert(r->ppid==0u && r->parent_pid_state==EDR_PARENT_PID_CONFLICT && !r->parent_name[0]);
  assert(edr_pt_cache_snapshot_generation_at(9002u,key+2u,birth+1000000000u,&tree)==0);
  assert(tree.ppid==299u && tree.parent_pid_state==EDR_PARENT_PID_CONFLICT);
  edr_pt_cache_shutdown();
  free(r);
}

#if defined(EDR_HAVE_SQLITE)
static void test_parent_pid_state_persistence_and_migration(void) {
  for (int legacy=0;legacy<2;++legacy) {
    char db[512],tree[16384];
    assert(make_test_sqlite_path(db,sizeof(db))==0);
    cleanup_test_sqlite_path(db);
    if(legacy) sqlite_exec_create_legacy_cache(db);
    EdrBehaviorRecord *r=calloc(1u,sizeof(*r)); assert(r);
    assert(edr_local_evidence_cache_open(db,8u,24u)==0);
    assert(sqlite_table_has_column(db,"process_cache","parent_pid_state"));
    init_record(r,EDR_EVENT_PROCESS_CREATE); r->pid=98211u; r->ppid=299u;
    struct timespec now; assert(timespec_get(&now,TIME_UTC)==TIME_UTC);
    r->event_time_ns=(int64_t)now.tv_sec*1000000000LL+now.tv_nsec;
    snprintf(r->detection_context,sizeof(r->detection_context),"{\"severity\":\"P1\"}");
    r->process_start_key=98211u; r->process_creation_filetime_100ns=test_unix_ns_to_filetime((uint64_t)r->event_time_ns-1000000000u);
    snprintf(r->endpoint_id,sizeof(r->endpoint_id),"ep-parent-state");
    snprintf(r->tenant_id,sizeof(r->tenant_id),"tenant-parent-state");
    snprintf(r->process_name,sizeof(r->process_name),"cmd.exe");
    snprintf(r->exe_path,sizeof(r->exe_path),"C:\\Windows\\cmd.exe");
    snprintf(r->parent_name,sizeof(r->parent_name),"first.exe");
    edr_local_evidence_cache_observe_process(r);
    edr_local_evidence_cache_record_behavior(r);
    edr_local_evidence_cache_close();
    sqlite3 *raw=NULL; assert(sqlite3_open(db,&raw)==SQLITE_OK);
    assert(sqlite3_exec(raw,"UPDATE process_cache SET parent_pid_state=0 WHERE pid=98211;",NULL,NULL,NULL)==SQLITE_OK);
    assert(sqlite3_close(raw)==SQLITE_OK);
    assert(edr_local_evidence_cache_open(db,8u,24u)==0);
    assert(edr_local_evidence_cache_process_tree_json(r->pid,r->endpoint_id,tree,sizeof(tree))==0);
    assert(strstr(tree,"\"ppid\":299") && strstr(tree,"\"parent_pid_state\":1"));
    edr_local_evidence_cache_observe_process(r);
    r->ppid=777u; r->event_time_ns+=1000u;
    snprintf(r->parent_name,sizeof(r->parent_name),"conflicting.exe");
    edr_local_evidence_cache_observe_process(r);
    edr_local_evidence_cache_record_behavior(r);
    assert(edr_local_evidence_cache_process_tree_json(r->pid,r->endpoint_id,tree,sizeof(tree))==0);
    assert(strstr(tree,"\"ppid\":299") && strstr(tree,"\"parent_pid_state\":4"));
    assert(!strstr(tree,"conflicting.exe"));
    edr_local_evidence_cache_close();
    for(int reopen=0;reopen<2;++reopen) {
      assert(edr_local_evidence_cache_open(db,8u,24u)==0);
      assert(edr_local_evidence_cache_process_tree_json(r->pid,r->endpoint_id,tree,sizeof(tree))==0);
      assert(strstr(tree,"\"ppid\":299") && strstr(tree,"\"parent_pid_state\":4"));
      assert(!strstr(tree,"conflicting.exe"));
      edr_local_evidence_cache_close();
    }
    /* A later exact lifetime can establish its own parent; conflict does not
     * leak across PID reuse, and explicit zero persists independently. */
    r->event_time_ns+=2000000000LL; r->process_start_key+=1u;
    r->process_creation_filetime_100ns+=20000000u;
    r->ppid=0u; r->parent_pid_state=EDR_PARENT_PID_EXPLICIT_ZERO;
    r->parent_name[0]='\0';
    assert(edr_local_evidence_cache_open(db,8u,24u)==0);
    edr_local_evidence_cache_observe_process(r);
    edr_local_evidence_cache_record_behavior(r);
    edr_local_evidence_cache_close();
    assert(edr_local_evidence_cache_open(db,8u,24u)==0);
    assert(edr_local_evidence_cache_process_tree_json(r->pid,r->endpoint_id,tree,sizeof(tree))==0);
    assert(strstr(tree,"\"ppid\":0") && strstr(tree,"\"parent_pid_state\":2"));
    edr_local_evidence_cache_close(); cleanup_test_sqlite_path(db);free(r);
  }
}
#endif

/* Keep one case list for the full manual run and bounded CTest suites. Case
 * bodies and their order are unchanged; progress identifies the active case
 * if a native runner exhausts its finite suite deadline. Wall time below is
 * diagnostic only and never changes a fixture's simulated clock or policy. */
static uint64_t cache_case_wall_ms(void) {
  struct timespec now;
  assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  return (uint64_t)now.tv_sec * UINT64_C(1000) + (uint64_t)now.tv_nsec / UINT64_C(1000000);
}

#define RUN_CACHE_CASE(suite, expression) do { \
  if (strcmp(selected_suite, "all") == 0 || strcmp(selected_suite, suite) == 0) { \
    uint64_t case_started = cache_case_wall_ms(); \
    fprintf(stderr, "cache-case begin suite=%s case=%s\n", suite, #expression); \
    fflush(stderr); \
    expression; \
    uint64_t case_finished = cache_case_wall_ms(); \
    fprintf(stderr, "cache-case ok suite=%s case=%s elapsed_ms=%llu\n", \
            suite, #expression, (unsigned long long)(case_finished >= case_started ? \
            case_finished - case_started : 0)); \
    fflush(stderr); \
    completed_cases++; \
  } \
} while (0)

#if defined(EDR_HAVE_SQLITE)

/* The alert reader addresses the exact source key. Provider enrichment can
 * share an ordinary owner, but must not redirect that frozen source or move
 * its query time. Exercise production writers and reopen the durable reader. */
static void test_candidate_alert_source_ownership(int scenario) {
  for (int format = 0; format <= 2; format += 2) {
    char path[512], output[16384], frozen[16384];
    EdrBehaviorRecord kernel, weak, conflict;
    EdrEvidenceCacheStatus before, after;
    int64_t now = (int64_t)time(NULL) * INT64_C(1000000000);
    uint64_t parent_ns = (uint64_t)(now - INT64_C(8000000000));
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    cleanup_test_sqlite_path(path);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    assert(test_open_legacy_context(path, 512u, 72u) == 0);
    edr_local_evidence_cache_close();
    sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
    retention_upgrade_refs(db, format); sqlite3_close(db);
    assert(test_open_legacy_context(path, 512u, 72u) == 0);
    edr_pt_cache_init();
    assert(edr_pt_cache_put_generation(4868u, 4u, "parent.exe", "parent.exe --benign",
        "C:\\Tools\\parent.exe", NULL, parent_ns, 0x4868,
        test_unix_ns_to_filetime(parent_ns)) == 0);
    assert(edr_pt_cache_mark_alive_generation(4868u, 0x4868,
        test_unix_ns_to_filetime(parent_ns), (uint64_t)now + UINT64_C(2000000000)) == 0);
    init_cross_provider_process_pair(&kernel, &weak, 74113u, 4868u, now, 0x74113);
    kernel.process_creation_filetime_100ns = test_unix_ns_to_filetime((uint64_t)now);
    kernel.parent_pid_state = weak.parent_pid_state = EDR_PARENT_PID_KNOWN;
    kernel.parent_process_start_key = 0x4868;
    kernel.parent_process_creation_filetime_100ns = test_unix_ns_to_filetime(parent_ns);
    strcpy(kernel.parent_resolution_source, "live_parent_generation");
    strcpy(kernel.parent_resolution_status, "RESOLVED");
    strcpy(kernel.parent_name, "parent.exe");
    strcpy(kernel.parent_path, "C:\\Tools\\parent.exe");
    strcpy(kernel.parent_cmdline, "parent.exe --benign");
    assert(edr_pt_cache_put_generation(kernel.pid, kernel.ppid, kernel.process_name,
        kernel.cmdline, kernel.exe_path, "parent.exe", (uint64_t)now,
        kernel.process_start_key, kernel.process_creation_filetime_100ns) == 0);
    weak.event_time_ns = now + (scenario == 2 ? 3000 : -3000);
    edr_behavior_bind_parent_context(&kernel);
    assert(edr_behavior_parent_context_bound(&kernel));
    EdrCommandFacts facts = {kernel.cmdline, "parent.exe --benign"};
    if (scenario == 0 || scenario == 6 || scenario == 8) {
      if (scenario == 6) {
        weak.process_start_key = kernel.process_start_key;
        weak.process_creation_filetime_100ns = kernel.process_creation_filetime_100ns;
      }
      edr_local_evidence_cache_record_behavior(&weak);
      /* Historical bridge precedes a later alert for the same source. Its
       * alias is audit history, not permission to redirect the exact reader. */
      if (scenario == 8) edr_local_evidence_cache_record_behavior(&kernel);
    } else {
      edr_local_evidence_cache_record_behavior(&kernel);
    }
    assert(edr_local_evidence_cache_record_alert_context(&kernel, &facts) == 0);
    EdrParentContextQuery query = {kernel.tenant_id, kernel.endpoint_id, kernel.event_id,
        kernel.pid, kernel.process_start_key, kernel.process_creation_filetime_100ns,
        now - INT64_C(1000000000), now + INT64_C(1000000000),
        (int64_t)time(NULL) * 1000 + 60000, EDR_PARENT_CONTEXT_FIELD_NAME |
        EDR_PARENT_CONTEXT_FIELD_PATH | EDR_PARENT_CONTEXT_FIELD_CMDLINE};
    assert(edr_local_evidence_cache_query_parent_context_json(&query, frozen, sizeof(frozen)) == 0);
    assert(strstr(frozen, "\"availability_reason\":\"available\""));
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    int64_t floor = compact_scalar(db, "SELECT SUM(alert_context_protect_until_active_ms) FROM p0_candidates");
    assert(floor > 0); sqlite3_close(db);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(5000);
    edr_local_evidence_cache_get_status(&before);
    int failed_attempt = (scenario >= 3 && scenario <= 5) || scenario == 7;
    if (failed_attempt) {
      conflict = weak;
      if (scenario == 3) edr_local_evidence_cache_test_fail_next_commits(1u);
      if (scenario == 7) {
        assert(sqlite3_open(path, &db) == SQLITE_OK);
        compact_exec(db, "BEGIN IMMEDIATE;");
      }
      if (scenario == 4) { conflict = kernel; conflict.ppid++; }
      if (scenario == 5) { conflict = kernel; conflict.process_start_key++; }
      edr_local_evidence_cache_record_behavior(&conflict);
      if (scenario == 7) { compact_exec(db, "ROLLBACK;"); sqlite3_close(db); }
      edr_local_evidence_cache_get_status(&after);
      assert(after.candidate_rejected == before.candidate_rejected + 1u);
      assert(after.candidate_reused == before.candidate_reused);
      assert(after.candidate_deduped == before.candidate_deduped);
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND json_array_length(json_extract(manifest_json,'$.source_event_ids'))=2") == 0);
      sqlite3_close(db);
      /* A different source after the failed write can still consume the
       * narrow bridge. No rolled-back alias may poison the in-memory slot. */
      if (scenario == 3 || scenario == 7) strcpy(weak.event_id, "enrichment-after-failed-write");
    }
    edr_local_evidence_cache_record_behavior((scenario == 0 || scenario == 6 || scenario == 8) ? &kernel : &weak);
    edr_local_evidence_cache_get_status(&after);
    assert(after.candidate_rejected == before.candidate_rejected + failed_attempt);
    assert(after.candidate_reused == before.candidate_reused + 1u);
    assert(after.candidate_deduped == before.candidate_deduped + 1u);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == (scenario == 0 || scenario == 6 || scenario == 8 ? 2 : 1));
    assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND json_array_length(json_extract(manifest_json,'$.source_event_ids'))=2") == (scenario == 0 || scenario == 6 ? 0 : 1));
    assert(compact_scalar(db, "SELECT SUM(alert_context_protect_until_active_ms) FROM p0_candidates") == floor);
    assert(compact_scalar(db, "SELECT event_time_ns FROM p0_candidates WHERE alert_context_protect_until_active_ms>0") == now);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection WHERE artifact_id LIKE '%:alert_parent_context'") == 1);
    if (scenario != 0 && scenario != 6 && scenario != 8) {
      assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts WHERE artifact_type='post_context' AND artifact_id NOT LIKE '%:alert_parent_context'") == 0);
    }
    sqlite3_close(db);
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
    assert(test_open_legacy_context(path, 512u, 72u) == 0);
    assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
    /* This compares the consumer result, including its hash-checked parent
     * snapshot, not just a row count. No live parent cache remains. */
    assert(strcmp(output, frozen) == 0);
    query.source_event_id = weak.event_id;
    assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
    assert(strstr(output, "unavailable_or_expired"));
    /* Reopened ordinary delivery must continue to address the frozen owner. */
    edr_local_evidence_cache_record_behavior(&kernel);
    query.source_event_id = kernel.event_id;
    assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
    assert(strcmp(output, frozen) == 0);
    edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  }
}

static void test_normal_alert_parent_context_retention(void) {
  for (int format = 0; format <= 2; format += 2) {
    for (unsigned long_command = 0; long_command < 2u; ++long_command) {
      char path[512], output[16384], parent_path[1025];
      char *command = malloc(12001u);
      EdrBehaviorRecord *first = calloc(1u, sizeof(*first));
      EdrBehaviorRecord *second = calloc(1u, sizeof(*second));
      assert(command && first && second);
      if (long_command) fill_text(command, 12001u, 12000u, 'A');
      else strcpy(command, "parent.exe --retained-synthetic-argument");
      memset(parent_path, 'p', sizeof(parent_path) - 1u);
      memcpy(parent_path, "C:/retained/", 12u); parent_path[sizeof(parent_path) - 1u] = 0;
      int64_t now = (int64_t)time(NULL) * INT64_C(1000000000);
      uint64_t parent_time = (uint64_t)(now - INT64_C(8000000000));
      uint64_t child_time = (uint64_t)(now - INT64_C(6000000000));
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      cleanup_test_sqlite_path(path);
      edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
      assert(test_open_legacy_context(path, 16u, 24u) == 0);
      edr_local_evidence_cache_close();
      sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
      retention_upgrade_refs(db, format); sqlite3_close(db);
      assert(test_open_legacy_context(path, 16u, 24u) == 0);
      edr_pt_cache_init();
      assert(edr_pt_cache_put_generation(701u, 4u, "retained-parent.exe", command,
          parent_path, NULL, parent_time, UINT64_C(18446744073709551613),
          test_unix_ns_to_filetime(parent_time)) == 0);
      assert(edr_pt_cache_mark_alive_generation(701u, UINT64_C(18446744073709551613),
          test_unix_ns_to_filetime(parent_time), child_time + UINT64_C(2000000000)) == 0);
      init_record(first, EDR_EVENT_PROCESS_CREATE);
      strcpy(first->endpoint_id, "ep-retained-parent"); strcpy(first->tenant_id, "tenant-retained-parent");
      strcpy(first->event_id, "retained-parent-source-1");
      first->pid = 702u; first->ppid = 701u; first->parent_pid_state = EDR_PARENT_PID_KNOWN;
      first->process_start_key = UINT64_C(18446744073709551614);
      first->process_creation_filetime_100ns = test_unix_ns_to_filetime(child_time);
      first->event_time_ns = (int64_t)child_time;
      strcpy(first->process_name, "ordinary-child.exe"); strcpy(first->exe_path, "C:/retained/ordinary-child.exe");
      strcpy(first->cmdline, "ordinary-child.exe --safe");
      first->parent_process_start_key = UINT64_C(18446744073709551613);
      first->parent_process_creation_filetime_100ns = test_unix_ns_to_filetime(parent_time);
      strcpy(first->parent_resolution_source, "live_parent_generation");
      strcpy(first->parent_resolution_status, "RESOLVED");
      strcpy(first->parent_name, "retained-parent.exe");
      snprintf(first->parent_path, sizeof(first->parent_path), "%s", parent_path);
      edr_behavior_mark_source_truncated(first, "source.parent_path");
      snprintf(first->parent_cmdline, sizeof(first->parent_cmdline), "%s", command);
      if (long_command) edr_behavior_mark_source_truncated(first, "source.parent_cmdline");
      edr_behavior_bind_parent_context(first);
      assert(!edr_local_evidence_cache_is_candidate(first));
      EdrCommandFacts facts = {NULL, command};
      assert(edr_local_evidence_cache_record_alert_context(first, &facts) == 0);
      assert(edr_local_evidence_cache_record_alert_context(first, &facts) == 0);
      *second = *first;
      second->pid = 703u; second->process_start_key = UINT64_C(18446744073709551615);
      second->process_creation_filetime_100ns += UINT64_C(10000000);
      second->event_time_ns += INT64_C(1000000000);
      strcpy(second->event_id, "retained-parent-source-2"); edr_behavior_bind_parent_context(second);
      assert(edr_local_evidence_cache_record_alert_context(second, &facts) == 0);
      edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line'") == 3);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 2);
      assert(compact_scalar(db, "SELECT MAX(length(manifest_template_json)) FROM context_facts") < 4096);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM materialized_artifacts WHERE upload_status='pending' OR COALESCE(minio_key,'')<>''") == 0);
      /* Reconstructible PID slots are not the snapshot owner. */
      compact_exec(db, "DELETE FROM process_cache;"); sqlite3_close(db);
      edr_pt_cache_init();
      assert(edr_pt_cache_put_generation(701u, 0u, "replacement.exe", "replacement-only",
          "C:/replacement.exe", NULL, (uint64_t)now, 9u, test_unix_ns_to_filetime((uint64_t)now)) == 0);
      assert(test_open_legacy_context(path, 16u, 24u) == 0);
      EdrParentContextQuery query = {first->tenant_id, first->endpoint_id, first->event_id,
          first->pid, first->process_start_key, first->process_creation_filetime_100ns,
          first->event_time_ns - INT64_C(1000000000), first->event_time_ns + INT64_C(1000000000),
          (int64_t)time(NULL) * 1000LL + 60000LL, EDR_PARENT_CONTEXT_FIELD_NAME};
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, 2048u) == 0);
      cJSON *answer = cJSON_Parse(output), *parent = cJSON_GetObjectItemCaseSensitive(answer, "parent");
      assert(cJSON_IsObject(parent));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "name")->valuestring, "retained-parent.exe"));
      assert(!cJSON_HasObjectItem(parent, "path") && !cJSON_HasObjectItem(parent, "cmdline"));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "process_start_key")->valuestring, "18446744073709551613"));
      assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "absence_is_evidence")));
      cJSON_Delete(answer);
      query.fields |= EDR_PARENT_CONTEXT_FIELD_PATH | EDR_PARENT_CONTEXT_FIELD_CMDLINE;
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
      answer = cJSON_Parse(output); parent = cJSON_GetObjectItemCaseSensitive(answer, "parent");
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "path")->valuestring, parent_path));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "path_quality")->valuestring, "complete"));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "cmdline")->valuestring, command));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "cmdline_quality")->valuestring, "complete"));
      cJSON_Delete(answer);
      if (long_command) assert(edr_local_evidence_cache_query_parent_context_json(&query, output, 2048u) == EDR_PARENT_CONTEXT_ERROR_BUDGET);
      const char *original_source = query.source_event_id;
      query.source_event_id = "another-source-same-child";
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
      answer = cJSON_Parse(output);
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "availability_reason")->valuestring, "unavailable_or_expired"));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "source_event_id")->valuestring, query.source_event_id));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "event_time_ns")->valuestring, "0"));
      assert(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(answer, "parent"))); cJSON_Delete(answer);
      query.source_event_id = original_source; query.child_creation_filetime_100ns++;
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
      assert(strstr(output, "unavailable_or_expired")); query.child_creation_filetime_100ns--;
      query.expires_unix_ms = 1;
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == EDR_PARENT_CONTEXT_ERROR_EXPIRED);
      query.expires_unix_ms = (int64_t)time(NULL) * 1000LL + 60000LL;
      /* The following shared-command retirement checks are about an owner
       * whose selected floor has elapsed, never about bypassing a live floor. */
      edr_local_evidence_cache_test_set_retention_monotonic_ms(INT64_C(24)*3600000 + 2000);
      retention_poll();
      edr_local_evidence_cache_close(); edr_pt_cache_shutdown();
      /* Existing group retirement accepts these local-only references and
       * preserves a command shared with the other child's retained group. */
      assert(sqlite3_open(path, &db) == SQLITE_OK);
      EdrContextStore store; assert(edr_context_store_open(&store, db) == 0);
      sqlite3_stmt *st = NULL;
      assert(sqlite3_prepare_v2(db, "SELECT candidate_id FROM p0_candidates WHERE pid=702;", -1, &st, NULL) == SQLITE_OK);
      assert(sqlite3_step(st) == SQLITE_ROW);
      char candidate[160]; snprintf(candidate, sizeof(candidate), "%s", sqlite3_column_text(st, 0)); sqlite3_finalize(st);
      compact_exec(db, "BEGIN IMMEDIATE;");
      EdrContextRetirement retired;
      assert(edr_context_store_retire_candidate(&store, candidate, 0, 128u, 1024u * 1024u, NULL, NULL, &retired) == 0);
      compact_exec(db, "COMMIT;");
      assert(retired.candidates == 1u && retired.references == 1u && retired.facts == 1u);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line'") == 3);
      if (!format) retention_upgrade_refs(db, 2);
      sqlite3_close(db);
      assert(test_open_legacy_context(path, 16u, 24u) == 0);
      query.child_pid = second->pid; query.child_process_start_key = second->process_start_key;
      query.child_creation_filetime_100ns = second->process_creation_filetime_100ns;
      query.source_event_id = second->event_id; query.until_ns += INT64_C(1000000000);
      assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
      assert(strstr(output, "retained-parent.exe"));
      edr_local_evidence_cache_close();
      edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
      cleanup_test_sqlite_path(path); free(first); free(second); free(command);
    }
  }
}

static void parent_pressure_query(EdrParentContextQuery *query, const char *phase,
                                  int available) {
  char output[16384];
  const uint32_t fields[] = {EDR_PARENT_CONTEXT_FIELD_NAME,
      EDR_PARENT_CONTEXT_FIELD_NAME | EDR_PARENT_CONTEXT_FIELD_PATH | EDR_PARENT_CONTEXT_FIELD_CMDLINE};
  for (unsigned i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    query->fields = fields[i];
    assert(edr_local_evidence_cache_query_parent_context_json(query, output,
        i ? sizeof(output) : 2048u) == 0);
    cJSON *answer = cJSON_Parse(output); assert(answer);
    cJSON *parent = cJSON_GetObjectItemCaseSensitive(answer, "parent");
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "source_event_id")->valuestring,
        query->source_event_id));
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "absence_is_evidence")));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "availability_reason")->valuestring,
        available ? "available" : "unavailable_or_expired"));
    if (available) {
      assert(cJSON_IsObject(parent));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "name")->valuestring,
          "pressure-parent.exe"));
      assert(cJSON_HasObjectItem(parent, "path") == (i != 0));
      assert(cJSON_HasObjectItem(parent, "cmdline") == (i != 0));
      if (i) {
        assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "cmdline")->valuestring,
            "pressure-parent.exe --synthetic-retained"));
        assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "cmdline_quality")->valuestring, "complete"));
      }
    } else {
      assert(cJSON_IsNull(parent));
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "event_time_ns")->valuestring, "0"));
    }
    printf("parent_pressure_query phase=%s fields=%u available=%d bytes=%zu\n",
        phase, fields[i], available, strlen(output));
    cJSON_Delete(answer);
  }
}

static void init_floor_parent(EdrBehaviorRecord *r, int64_t event_ns) {
  init_record(r, EDR_EVENT_PROCESS_CREATE);
  strcpy(r->tenant_id, "synthetic-floor-tenant");
  strcpy(r->endpoint_id, "synthetic-floor-endpoint");
  strcpy(r->event_id, "synthetic-floor-source");
  r->pid = 99102u; r->ppid = 99101u;
  r->process_start_key = 99102u;
  r->process_creation_filetime_100ns = test_unix_ns_to_filetime((uint64_t)(event_ns - INT64_C(1000000000)));
  r->parent_process_start_key = 99101u;
  r->parent_process_creation_filetime_100ns = r->process_creation_filetime_100ns - UINT64_C(10000000);
  r->parent_pid_state = EDR_PARENT_PID_KNOWN;
  r->event_time_ns = event_ns;
  strcpy(r->process_name, "floor-child.exe");
  strcpy(r->exe_path, "C:/synthetic/floor-child.exe");
  strcpy(r->cmdline, "floor-child.exe --synthetic");
  strcpy(r->parent_name, "pressure-parent.exe");
  strcpy(r->parent_path, "C:/synthetic/pressure-parent.exe");
  strcpy(r->parent_cmdline, "pressure-parent.exe --synthetic-retained");
  strcpy(r->parent_resolution_source, "live_parent_generation");
  strcpy(r->parent_resolution_status, "RESOLVED");
  edr_behavior_bind_parent_context(r);
}

static int64_t floor_active_ms(sqlite3 *db) {
  assert(compact_scalar(db, "SELECT COUNT(*) FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms' AND typeof(value)='integer' AND value>=0") == 1);
  return compact_scalar(db, "SELECT value FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms'");
}

static EdrParentContextQuery floor_query(const EdrBehaviorRecord *r, int64_t now_ns) {
  EdrParentContextQuery query = {r->tenant_id, r->endpoint_id, r->event_id,
      r->pid, r->process_start_key, r->process_creation_filetime_100ns,
      r->event_time_ns - INT64_C(1000000000), r->event_time_ns + INT64_C(1000000000),
      now_ns / 1000000 + 30000, EDR_PARENT_CONTEXT_FIELD_NAME};
  return query;
}

static void parent_fixture_owner_hash(sqlite3 *db, uint32_t pid, char hash[65]) {
  sqlite3_stmt *st = NULL;
  const char *sql =
      "SELECT json_array(p.candidate_id,p.endpoint_id,p.tenant_id,p.pid,p.ppid,p.event_time_ns,"
      "p.process_start_key,p.process_creation_filetime_100ns,p.subject_command_fact_id,"
      "p.parent_command_fact_id,p.alert_context_protect_until_active_ms,r.artifact_id,"
      "r.fact_id,f.manifest_template_json,b.artifact_id,b.endpoint_id,b.tenant_id,"
      "b.candidate_id,b.artifact_type,b.path,b.sha256,b.manifest_json,b.created_ns,"
      "b.upload_status,b.minio_key) FROM p0_candidates p "
      "JOIN context_reference_projection r ON r.artifact_id=p.candidate_id||':alert_parent_context' "
      "JOIN context_facts f ON f.fact_id=r.fact_id "
      "JOIN artifacts b ON b.artifact_id=p.candidate_id||':p0_context_bundle:candidate' "
      "AND b.candidate_id=p.candidate_id AND b.endpoint_id=p.endpoint_id "
      "AND b.tenant_id=p.tenant_id AND b.artifact_type='p0_context_bundle' "
      "WHERE p.endpoint_id='synthetic-floor-endpoint' AND p.tenant_id='synthetic-floor-tenant' AND p.pid=?1";
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 1, pid) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  const uint8_t *value = sqlite3_column_text(st, 0);
  int bytes = sqlite3_column_bytes(st, 0); assert(value && bytes > 0);
  assert(edr_sha256_hex(value, (size_t)bytes, hash) == 0);
  assert(sqlite3_step(st) == SQLITE_DONE); sqlite3_finalize(st);
}


/* Reusing a verified command is a read, even while new storage is refused.
 * The fixed public floor and padding exercise the real guards; neither the
 * volume observation nor SQLite return codes are fabricated. */
static void test_command_fact_reuse_under_pressure(void) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512],before_hash[65],after_hash[65];sqlite3 *db=NULL;
  EdrBehaviorRecord *r=calloc(1u,sizeof(*r)),*other=calloc(1u,sizeof(*other));assert(r&&other);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;vfs.zName="command-fact-reuse-pressure";vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  s_test_monotonic_ns=UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path,16u,1u,1u)==0);
  init_floor_parent(r,now);strcpy(r->event_id,"command-reuse-protected");
  EdrCommandFacts facts={r->cmdline,r->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(r,&facts)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  parent_fixture_owner_hash(db,r->pid,before_hash);
  *other=*r;other->pid++;other->process_start_key++;other->process_creation_filetime_100ns++;
  EdrEvidenceCacheStatus before,after;edr_local_evidence_cache_get_status(&before);
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");
  uint64_t writes=retention_bench_writes;
  assert(edr_local_evidence_cache_save_command_fact(r,r->cmdline)==0);
  edr_local_evidence_cache_get_status(&after);
  assert(retention_bench_writes==writes && after.physical_refusals==before.physical_refusals);
  assert(edr_local_evidence_cache_save_command_fact(other,"new --synthetic")<0);
  assert(edr_local_evidence_cache_save_command_fact(r,"different --synthetic")<0);
  char *text=edr_local_evidence_cache_read_command_fact(r);assert(text&&!strcmp(text,r->cmdline));free(text);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND upload_status='embedded'")==2);
  assert(retention_bench_writes==writes);
  parent_fixture_owner_hash(db,r->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  puts("command_fact_reuse physical: exact existing reused without write; new/conflict remain guarded");
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  compact_exec(db,"CREATE TABLE command_reuse_public_padding(payload BLOB);INSERT INTO command_reuse_public_padding VALUES(zeroblob(3145728));");
  assert(sqlite3_close(db)==SQLITE_OK);db=NULL;edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open_with_policy(path,1u,1u,1u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  edr_local_evidence_cache_get_status(&before);assert(before.db_bytes+before.wal_bytes>UINT64_C(1048576));
  writes=retention_bench_writes;
  assert(edr_local_evidence_cache_save_command_fact(r,r->cmdline)==0);
  edr_local_evidence_cache_get_status(&after);
  assert(retention_bench_writes==writes && after.db_budget_dropped==before.db_budget_dropped);
  assert(after.maintenance_runs==before.maintenance_runs);
  assert(edr_local_evidence_cache_save_command_fact(other,"new --synthetic")<0);
  assert(edr_local_evidence_cache_save_command_fact(r,"different --synthetic")<0);
  text=edr_local_evidence_cache_read_command_fact(r);assert(text&&!strcmp(text,r->cmdline));free(text);
  parent_fixture_owner_hash(db,r->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  puts("command_fact_reuse capacity: exact existing reused without write/maintenance; new/conflict remain guarded");
  assert(sqlite3_close(db)==SQLITE_OK);db=NULL;edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open_with_policy(path,16u,1u,1u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  assert(edr_local_evidence_cache_save_command_fact(other,"new --synthetic")==0);
  /* Corrupt only a public unreferenced fixture fact. A malformed JSON body
   * must not be treated as verified reuse, and refusal must not repair it. */
  compact_exec(db,"CREATE TEMP TABLE command_reuse_saved AS SELECT artifact_id,manifest_json FROM artifacts WHERE artifact_type='process_command_line' AND command_owner_pid=99103;"
      "UPDATE artifacts SET manifest_json='{' WHERE artifact_type='process_command_line' AND command_owner_pid=99103;");
  assert(edr_local_evidence_cache_read_command_fact(other)==NULL);
  test_setenv("EDR_STORAGE_MIN_FREE_MB","1073741824");writes=retention_bench_writes;
  assert(edr_local_evidence_cache_save_command_fact(other,"new --synthetic")<0);
  assert(retention_bench_writes==writes);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  compact_exec(db,"UPDATE artifacts SET manifest_json=(SELECT s.manifest_json FROM command_reuse_saved s WHERE s.artifact_id=artifacts.artifact_id) "
      "WHERE artifact_id IN(SELECT artifact_id FROM command_reuse_saved);DROP TABLE command_reuse_saved;");
  assert(edr_local_evidence_cache_save_command_fact(other,"new --synthetic")==0);
  text=edr_local_evidence_cache_read_command_fact(other);assert(text&&!strcmp(text,"new --synthetic"));free(text);
  assert(edr_local_evidence_cache_save_command_fact(r,"different --synthetic")<0);
  assert(edr_local_evidence_cache_read_command_fact(r)==NULL);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND upload_status='conflict'")==1);
  other->pid++;other->process_start_key++;other->process_creation_filetime_100ns++;
  assert(edr_local_evidence_cache_save_command_fact(other,"after-pressure --synthetic")==0);
  text=edr_local_evidence_cache_read_command_fact(other);assert(text&&!strcmp(text,"after-pressure --synthetic"));free(text);
  puts("command_fact_reuse integrity: malformed fact refused; healthy conflict persists; subsequent normal fact stored");
  assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  s_test_monotonic_ns=UINT64_C(1000000000);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  free(r);free(other);
}

/* A finite progress contract under controlled 1ms reads, not a promise that
 * arbitrary I/O converges to the hard budget in a fixed number of turns. */
static void test_capacity_reclaim_bounded_progress_preserves_parent_floor(void) {
  char path[512], original_hash[65], current_hash[65]; sqlite3 *db=NULL;
  EdrBehaviorRecord *original=calloc(1u,sizeof(*original)); assert(original);
  struct timespec stamp; assert(timespec_get(&stamp,TIME_UTC)==TIME_UTC);
  int64_t now=(int64_t)stamp.tv_sec*INT64_C(1000000000)+stamp.tv_nsec;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  init_floor_parent(original,now);
  EdrCommandFacts facts={original->cmdline,original->parent_cmdline};
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,1u)==0);
  assert(edr_local_evidence_cache_record_alert_context(original,&facts)==0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<1100) "
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,cmdline,created_ns,context_post_until_ns,retention_policy_version,retention_value_class,retention_value_reason) "
      "SELECT 'bulk-' || x,'pressure-endpoint','pressure-tenant',(SELECT MAX(event_time_ns) FROM p0_candidates),"
      "printf('%02500d',x),CAST(strftime('%s','now') AS INTEGER)*1000000000,1,1,1,'recent_detail' FROM n;"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
      "SELECT candidate_id||':p0_context_bundle:candidate',endpoint_id,tenant_id,candidate_id,'p0_context_bundle','{}',created_ns,'local_manifest','' "
      "FROM p0_candidates WHERE candidate_id LIKE 'bulk-%';");
  assert(sqlite3_close(db)==SQLITE_OK);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="bounded-progress-high-resolution-read"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,1u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  parent_fixture_owner_hash(db,original->pid,original_hash);
  EdrParentContextQuery query=floor_query(original,now);
  parent_pressure_query(&query,"bounded_progress_before",1);
  EdrEvidenceCacheStatus before,after;
  edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes+before.wal_bytes>1048576u && before.retention_clock_valid);
  CapacityReclaimTurn trace[17]; trace[0]=capacity_reclaim_turn(&before,0);
  uint64_t started=soak_monotonic_ns();
  retention_high_resolution_reads=retention_read_delay_min_ns=retention_read_delay_max_ns=0;
  retention_main_read_high_resolution=1; retention_main_read_delay_ms=1u;
  for (unsigned turn=0;turn<16u;++turn) {
    s_test_monotonic_ns+=UINT64_C(60000000000);
    uint64_t poll_started=soak_monotonic_ns();
    edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&after);
    trace[turn+1u]=capacity_reclaim_turn(&after,(soak_monotonic_ns()-poll_started)/1000u);
  }
  retention_main_read_delay_ms=0; retention_main_read_high_resolution=0;
  if (after.retention_groups_retired<=before.retention_groups_retired) {
    fprintf(stderr,"capacity_reclaim_delayed_read_failure delayed_read_count=%llu delayed_read_min_ns=%llu delayed_read_max_ns=%llu hard_over=%d capacity_evicted=%llu held=%llu floor_held=%llu clock_valid=%u clock_cause=%u active_ms=%llu pressure_cursor_observable=0 not_hard_realtime=1\n",
        (unsigned long long)retention_high_resolution_reads,
        (unsigned long long)retention_read_delay_min_ns,
        (unsigned long long)retention_read_delay_max_ns,
        after.db_bytes+after.wal_bytes>1048576u,
        (unsigned long long)after.db_capacity_evicted,
        (unsigned long long)after.retention_groups_held,
        (unsigned long long)after.retention_floor_held,
        after.retention_clock_valid,after.retention_clock_cause_code,
        (unsigned long long)after.retention_active_ms);
    capacity_reclaim_failure(path,3u,16u,started,&after,trace);
  }
  assert(retention_high_resolution_reads>0u && retention_read_delay_min_ns>=1000000u);
  assert(after.retention_groups_retired>before.retention_groups_retired);
  assert(after.db_capacity_evicted>before.db_capacity_evicted);
  assert(after.retention_failures==before.retention_failures);
  assert(after.retention_clock_valid && after.retention_clock_cause_code==before.retention_clock_cause_code);
  assert(after.retention_clock_failures==before.retention_clock_failures && after.retention_active_ms>=before.retention_active_ms);
  assert(after.physical_refusals==before.physical_refusals && after.physical_guard_failures==before.physical_guard_failures);
  parent_fixture_owner_hash(db,original->pid,current_hash); assert(!strcmp(original_hash,current_hash));
  query.expires_unix_ms=(int64_t)time(NULL)*1000+30000;
  parent_pressure_query(&query,"bounded_progress_floor_retained",1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts a WHERE a.candidate_id LIKE 'bulk-%' AND NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=a.candidate_id)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection r WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=r.candidate_id)")==0);
  int blocked_full_admission=0;
  if (after.db_bytes+after.wal_bytes>1048576u) {
    /* Hold a real writer lock: an unlocked admission is allowed to recover
     * capacity and succeed, and this regression makes no contrary promise. */
    compact_exec(db,"BEGIN IMMEDIATE;");
    EdrBehaviorRecord *candidate=malloc(sizeof(*candidate)); assert(candidate); *candidate=*original;
    candidate->type=EDR_EVENT_NET_CONNECT; candidate->priority=3u;
    candidate->pid++; candidate->process_start_key++; candidate->process_creation_filetime_100ns++;
    strcpy(candidate->event_id,"bounded-progress-full-refusal"); candidate->net_dport=445;
    edr_behavior_bind_parent_context(candidate);
    EdrEvidenceCacheStatus failed; edr_local_evidence_cache_record_behavior(candidate);
    edr_local_evidence_cache_get_status(&failed);
    assert(failed.candidate_rejected==after.candidate_rejected+1u && failed.candidate_admitted==after.candidate_admitted);
    assert(failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]==after.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]+1u);
    assert(failed.candidate_transaction_failures==after.candidate_transaction_failures);
    compact_exec(db,"ROLLBACK;"); free(candidate); blocked_full_admission=1;
    parent_fixture_owner_hash(db,original->pid,current_hash); assert(!strcmp(original_hash,current_hash));
    query.expires_unix_ms=(int64_t)time(NULL)*1000+30000;
    parent_pressure_query(&query,"bounded_progress_after_refusal",1);
  }
  printf("capacity_reclaim_progress turns=16 retired_delta=%llu held_delta=%llu clock_valid=1 protected_owner_sha256=%s delayed_read_count=%llu delayed_read_min_ns=%llu delayed_read_max_ns=%llu not_hard_realtime=1 blocked_full_admission=%d\n",
      (unsigned long long)(after.retention_groups_retired-before.retention_groups_retired),
      (unsigned long long)(after.retention_groups_held-before.retention_groups_held),original_hash,
      (unsigned long long)retention_high_resolution_reads,(unsigned long long)retention_read_delay_min_ns,
      (unsigned long long)retention_read_delay_max_ns,blocked_full_admission);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close();
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  s_test_monotonic_ns=UINT64_C(1000000000); cleanup_test_sqlite_path(path); free(original);
}

static void test_candidate_live_size_query_failure_is_storage(void) {
  const int64_t now = INT64_C(1700000000000000000);
  for (unsigned alert_entry = 0; alert_entry < 2u; ++alert_entry) {
    char path[512], original_hash[65], after_hash[65]; sqlite3 *db = NULL;
    char query_before[16384], query_after[16384];
    EdrBehaviorRecord *original = calloc(1u, sizeof(*original));
    EdrBehaviorRecord *candidate = calloc(1u, sizeof(*candidate)); assert(original && candidate);
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(now);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) == 0);
    init_floor_parent(original, now);
    EdrCommandFacts facts = {original->cmdline, original->parent_cmdline};
    assert(edr_local_evidence_cache_record_alert_context(original, &facts) == 0);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    parent_fixture_owner_hash(db, original->pid, original_hash);
    EdrParentContextQuery query = floor_query(original, now); query.fields = 7u;
    assert(edr_local_evidence_cache_query_parent_context_json(&query, query_before, sizeof(query_before)) == 0);
    sqlite3_int64 candidates = compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates");
    sqlite3_int64 artifacts = compact_scalar(db, "SELECT COUNT(*) FROM artifacts");
    sqlite3_int64 refs = compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection");
    sqlite3_int64 fact_count = compact_scalar(db, "SELECT COUNT(*) FROM context_facts");
    *candidate = *original;
    candidate->pid++; candidate->process_start_key++; candidate->process_creation_filetime_100ns++;
    strcpy(candidate->event_id, alert_entry ? "live-query-alert-context" : "live-query-behavior");
    /* Empty command inputs avoid an earlier command-fact live-size query.
     * With ample capacity the one-shot denial reaches candidate post-write. */
    candidate->cmdline[0] = candidate->parent_cmdline[0] = 0;
    if (!alert_entry) {
      candidate->type = EDR_EVENT_NET_CONNECT; candidate->priority = 3u;
      strcpy(candidate->net_dst, "192.0.2.31"); candidate->net_dport = 445u;
      assert(edr_local_evidence_cache_is_candidate(candidate));
    }
    edr_behavior_bind_parent_context(candidate);
    EdrEvidenceCacheStatus before, failed, recovered;
    edr_local_evidence_cache_get_status(&before);
    capacity_admission_observe(path,alert_entry ? "live_query_alert" : "live_query_behavior",
        "pre_record",&before,1);
    edr_local_evidence_cache_test_fail_next_live_size_queries(1u);
    if (alert_entry) assert(edr_local_evidence_cache_record_alert_context(candidate, NULL) < 0);
    else edr_local_evidence_cache_record_behavior(candidate);
    edr_local_evidence_cache_get_status(&failed);
    capacity_admission_observe(path,alert_entry ? "live_query_alert" : "live_query_behavior",
        "failed_public_record_end",&failed,1);
    assert(failed.candidate_requests == before.candidate_requests + 1u);
    assert(failed.candidate_admission_attempts == before.candidate_admission_attempts + 1u);
    assert(failed.candidate_admitted == before.candidate_admitted);
    assert(failed.candidate_rejected == before.candidate_rejected + 1u);
    assert(failed.candidate_transaction_failures == before.candidate_transaction_failures + 1u);
    assert(failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] ==
        before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] + 1u);
    assert(failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] ==
        before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
    assert(failed.db_budget_dropped == before.db_budget_dropped);
    assert(strstr(failed.last_error, "live-page size query failed"));
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == candidates);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM artifacts") == artifacts);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == refs);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == fact_count);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE endpoint_id='synthetic-floor-endpoint' AND pid=99103") == 0);
    parent_fixture_owner_hash(db, original->pid, after_hash);
    assert(!strcmp(original_hash, after_hash));
    assert(edr_local_evidence_cache_query_parent_context_json(&query, query_after, sizeof(query_after)) == 0);
    assert(!strcmp(query_before, query_after));
    /* The real authorizer and transaction have recovered; an identical new
     * input can now commit, rather than becoming a false dedupe/reuse hit. */
    if (alert_entry) assert(edr_local_evidence_cache_record_alert_context(candidate, NULL) == 0);
    else edr_local_evidence_cache_record_behavior(candidate);
    edr_local_evidence_cache_get_status(&recovered);
    capacity_admission_observe(path,alert_entry ? "live_query_alert" : "live_query_behavior",
        "retry_public_record_end",&recovered,1);
    assert(recovered.candidate_admitted == before.candidate_admitted + 1u);
    assert(recovered.candidate_rejected == failed.candidate_rejected);
    assert(recovered.candidate_transaction_failures == failed.candidate_transaction_failures);
    assert(recovered.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] ==
        failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE]);
    assert(recovered.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] ==
        before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
    assert(recovered.db_budget_dropped == before.db_budget_dropped);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == candidates + 1);
    parent_fixture_owner_hash(db, original->pid, after_hash);
    assert(!strcmp(original_hash, after_hash));
    assert(edr_local_evidence_cache_query_parent_context_json(&query, query_after, sizeof(query_after)) == 0);
    assert(!strcmp(query_before, query_after));
    printf("live_size_query_failure entry=%s storage_delta=1 capacity_delta=0 transaction_failed=1 rolled_back=1 recovered=1 original_owner_sha256=%s\n",
        alert_entry ? "alert_context" : "record_behavior", original_hash);
    assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
    edr_local_evidence_cache_test_fail_next_live_size_queries(0u);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
    edr_local_evidence_cache_test_set_now_unix_ns(0);
    cleanup_test_sqlite_path(path); free(original); free(candidate);
  }
}

static void test_alert_parent_floor_clock_and_identity(void) {
  const int64_t now = INT64_C(1700000000000000000), hour_ms = INT64_C(3600000);
  char path[512]; sqlite3 *db = NULL;
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 2u) == 0);
  /* A very late event receives H from admission, never from old event time. */
  init_floor_parent(r, now - INT64_C(172800000000000));
  EdrCommandFacts facts = {r->cmdline, r->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  int64_t active = floor_active_ms(db);
  int64_t deadline = compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates");
  assert(deadline == active + 2 * hour_ms);
  EdrParentContextQuery query = floor_query(r, now);
  parent_pressure_query(&query, "late_event_floor", 1);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(2000);
  retention_poll();
  assert(floor_active_ms(db) == active + 1000);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  strcpy(r->detection_context, "{\"severity\":\"P0\"}");
  assert(edr_local_evidence_cache_is_candidate(r));
  edr_local_evidence_cache_record_behavior(r);
  parent_pressure_query(&query, "upsert_replay_query_no_renewal", 1);
  assert(compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates") == deadline);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 1);
  /* A protected source must keep the original query identity and command
   * dependencies. The rejected SQL executes against the real guard layer. */
  const char *mutations[] = {"candidate_id='wrong-source-owner'", "pid=pid+1", "ppid=ppid+1", "process_start_key='wrong-generation'",
      "process_creation_filetime_100ns='1'", "event_time_ns=event_time_ns+1",
      "endpoint_id='wrong-endpoint'", "tenant_id='wrong-tenant'",
      "subject_command_fact_id='wrong-command'", "parent_command_fact_id='wrong-parent-command'"};
  for (unsigned i = 0; i < sizeof(mutations)/sizeof(mutations[0]); ++i) {
    char *sql = sqlite3_mprintf("UPDATE p0_candidates SET %s", mutations[i]); assert(sql);
    assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    sqlite3_free(sql);
  }
  parent_pressure_query(&query, "identity_dependencies_frozen", 1);
  int64_t persisted = floor_active_ms(db);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  /* A new monotonic origin after reopen contributes zero offline time. Large
   * forward/backward wall jumps alone cannot consume the active floor. */
  edr_local_evidence_cache_test_set_retention_monotonic_ms(INT64_C(10000000));
  edr_local_evidence_cache_test_set_now_unix_ns(now + INT64_C(864000000000000));
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 2u) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(floor_active_ms(db) == persisted);
  query.expires_unix_ms = (now + INT64_C(864000000000000))/1000000 + 30000;
  parent_pressure_query(&query, "reopen_offline_not_elapsed", 1);
  edr_local_evidence_cache_test_set_now_unix_ns(now - INT64_C(864000000000000));
  query.expires_unix_ms = (now - INT64_C(864000000000000))/1000000 + 30000;
  edr_local_evidence_cache_test_set_retention_monotonic_ms(INT64_C(10001000));
  retention_poll();
  assert(floor_active_ms(db) == persisted + 1000);
  assert(compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates") == deadline);
  parent_pressure_query(&query, "wall_backward_still_retained", 1);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  /* Model an already-frozen historical ref from before the floor column.
   * Removing this one guard is fixture construction, never a runtime path. */
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "DROP TRIGGER alert_context_floor_v1_update;"
      "UPDATE p0_candidates SET alert_context_protect_until_active_ms=0;");
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 2u) == 0);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  parent_pressure_query(&query, "legacy_frozen_ref_not_backfilled", 1);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates") == 0);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  cleanup_test_sqlite_path(path); free(r);
}

static void test_alert_parent_floor_invalid_clock_and_legacy_guards(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512]; sqlite3 *db = NULL;
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) == 0);
  init_floor_parent(r, now);
  EdrCommandFacts facts = {r->cmdline, r->parent_cmdline};
  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) < 0);
  assert(sqlite_table_count(path, "p0_candidates") == 0u);
  assert(sqlite_table_count(path, "context_reference_projection") == 0u);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  int64_t deadline = compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates");
  assert(deadline > 0);
  EdrParentContextQuery query = floor_query(r, now);
  strcpy(r->event_id, "clock-fault-new-source");
  edr_local_evidence_cache_test_set_retention_monotonic_ms(0);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) < 0);
  for (unsigned pass = 0; pass < 2u; ++pass) retention_poll();
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 1);
  query.source_event_id = "synthetic-floor-source";
  parent_pressure_query(&query, "clock_fault_preserves_owner", 1);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) == 0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(999);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) < 0);
  edr_local_evidence_cache_close();
  /* Reinstall the legacy names exactly as the old open path does. Independent
   * floor/clock guards must survive; old TTL maintenance is refused, not
   * called a compatible rollback or silently accepted. */
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "DROP TRIGGER IF EXISTS candidate_retention_v1_insert;"
      "CREATE TRIGGER candidate_retention_v1_insert BEFORE INSERT ON p0_candidates "
      "WHEN typeof(NEW.retention_policy_version)!='integer' OR NEW.retention_policy_version NOT IN(0,1) "
      "OR NEW.local_retention_state IS NOT 'retained' BEGIN SELECT RAISE(ABORT,'unsupported candidate retention policy'); END;"
      "DROP TRIGGER IF EXISTS candidate_retention_v1_update;"
      "CREATE TRIGGER candidate_retention_v1_update BEFORE UPDATE OF retention_policy_version,local_retention_state ON p0_candidates "
      "WHEN NEW.retention_policy_version IS NOT OLD.retention_policy_version OR "
      "NEW.local_retention_state IS NULL OR NEW.local_retention_state NOT IN('retained','retirement_eligible') "
      "OR (NEW.local_retention_state='retirement_eligible' AND NEW.retention_policy_version!=1) "
      "BEGIN SELECT RAISE(ABORT,'unsupported candidate retention transition'); END;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name GLOB 'alert_context_floor_v1_*'") == 4);
  assert(sqlite3_exec(db, "UPDATE p0_candidates SET local_retention_state='retirement_eligible'", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
  assert(sqlite3_exec(db, "DELETE FROM metrics WHERE minute_unix<1700000000", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
  assert(sqlite3_exec(db, "UPDATE metrics SET value='bad' WHERE metric_name='local_retention_v1_active_ms'", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
  assert(compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates") == deadline);
  /* Missing clock with a committed positive floor is corruption, not an
   * empty legacy database. Construct it only after removing its own guards. */
  compact_exec(db, "DROP TRIGGER retention_active_clock_v1_insert;"
      "DROP TRIGGER retention_active_clock_v1_update;DROP TRIGGER retention_active_clock_v1_delete;"
      "DELETE FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms';");
  assert(sqlite3_close(db) == SQLITE_OK);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) < 0);
  assert(sqlite_table_count(path, "p0_candidates") == 1u);
  assert(sqlite_table_count(path, "context_reference_projection") == 1u);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "INSERT INTO metrics(minute_unix,endpoint_id,metric_name,value) VALUES(0,'','local_retention_v1_active_ms',9223372036854775807)");
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) == 0);
  /* A new deadline cannot overflow even when an otherwise valid clock row is
   * at INT64_MAX; neither the existing snapshot nor a partial owner is lost. */
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) < 0);
  assert(sqlite_table_count(path, "p0_candidates") == 1u);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  cleanup_test_sqlite_path(path); free(r);
}

static void test_alert_parent_floor_post_commit_clock_regression(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512]; EdrEvidenceCacheStatus before, after;
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 16u, 1u, 1u) == 0);
  init_floor_parent(r, now); EdrCommandFacts facts = {r->cmdline, r->parent_cmdline};
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(10000);
  /* 5000 exceeds the old anchor but precedes the staged 10000 sample. The
   * owner already committed: report success plus invalid clock, not rollback. */
  edr_local_evidence_cache_test_set_retention_after_commit_monotonic_ms(5000);
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  edr_local_evidence_cache_get_status(&after);
  assert(!after.retention_clock_valid && after.retention_clock_cause_code == 3u);
  assert(after.retention_clock_failures == before.retention_clock_failures + 1u);
  assert(after.candidate_rejected == before.candidate_rejected);
  assert(sqlite_table_count(path, "p0_candidates") == 1u);
  assert(sqlite_table_count(path, "context_reference_projection") == 1u);
  EdrParentContextQuery query = floor_query(r, now);
  parent_pressure_query(&query, "post_commit_clock_invalid_owner_durable", 1);
  strcpy(r->event_id, "post-commit-clock-new-owner-refused");
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) < 0);
  edr_local_evidence_cache_get_status(&after);
  assert(!after.retention_clock_valid && after.retention_clock_cause_code == 3u);
  assert(after.retention_clock_failures == before.retention_clock_failures + 1u);
  edr_local_evidence_cache_test_set_now_unix_ns(now + INT64_C(7200000000000));
  for (unsigned pass = 0; pass < 4u; ++pass) retention_poll();
  assert(sqlite_table_count(path, "p0_candidates") == 1u);
  query.source_event_id = "synthetic-floor-source";
  query.expires_unix_ms = (now + INT64_C(7200000000000))/1000000 + 30000;
  parent_pressure_query(&query, "post_commit_invalid_clock_blocks_retirement", 1);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_retention_after_commit_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  cleanup_test_sqlite_path(path); free(r);
}

static void sliced_live_owner_hash(sqlite3 *db, char hash[65]) {
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db,
      "SELECT json_array(p.candidate_id,p.event_time_ns,p.pid,p.ppid,p.process_start_key,"
      "p.process_creation_filetime_100ns,p.alert_context_protect_until_active_ms,"
      "a.artifact_id,a.manifest_json,a.upload_status,a.minio_key) "
      "FROM p0_candidates p JOIN materialized_artifacts a ON a.candidate_id=p.candidate_id "
      "WHERE p.candidate_id='live' AND a.artifact_id='d';", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_ROW);
  const uint8_t *value = sqlite3_column_text(st, 0);
  int bytes = sqlite3_column_bytes(st, 0); assert(value && bytes > 0);
  assert(edr_sha256_hex(value, (size_t)bytes, hash) == 0);
  assert(sqlite3_step(st) == SQLITE_DONE); sqlite3_finalize(st);
}

static void test_synchronous_reclaim_failure_preserves_owner_and_backoff(void) {
  for (unsigned reader = 0; reader < 2u; ++reader) {
    char path[512], original_hash[65], current_hash[65]; sqlite3 *db = NULL;
    EdrEvidenceCacheStatus before, failed, after;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    reclaim_fixture(path, 0);
    assert(edr_local_evidence_cache_open(path, 1, 24) == 0);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    sliced_reclaim_padding(db);
    sqlite3_int64 initial = compact_scalar(db, "PRAGMA freelist_count");
    s_test_monotonic_ns += UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    sliced_live_owner_hash(db, original_hash); compact_assert_projection(db);
    compact_exec(db, reader ? "BEGIN;SELECT COUNT(*) FROM p0_candidates;" : "BEGIN IMMEDIATE;");
    EdrBehaviorRecord candidate; struct timespec stamp;
    assert(timespec_get(&stamp, TIME_UTC) == TIME_UTC);
    init_record(&candidate, EDR_EVENT_NET_CONNECT);
    candidate.priority = 3; candidate.pid = 74502; set_record_generation(&candidate, 74502);
    candidate.event_time_ns = (int64_t)stamp.tv_sec * INT64_C(1000000000) + stamp.tv_nsec;
    strcpy(candidate.endpoint_id, "ep-slice-busy");
    strcpy(candidate.event_id, "slice-required-busy-candidate");
    strcpy(candidate.net_dst, "192.0.2.12"); candidate.net_dport = 445;
    edr_local_evidence_cache_get_status(&before);
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&failed);
    assert(failed.maintenance_runs == before.maintenance_runs + 1u);
    assert(failed.candidate_rejected == before.candidate_rejected + 1u);
    assert(failed.candidate_admitted == before.candidate_admitted);
    assert(failed.candidate_transaction_failures == before.candidate_transaction_failures);
    assert(failed.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] ==
        before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] + 1u);
    assert(failed.db_budget_dropped == before.db_budget_dropped + 1u);
    assert(strstr(failed.last_error, reader ? "maintenance checkpoint" : "maintenance incremental vacuum"));
    assert(strstr(failed.last_error, "sqlite=5/5"));
    assert(failed.capacity_last_cause == EDR_EVIDENCE_CAPACITY_MAINTENANCE_FAILED);
    assert(failed.capacity_last_sqlite_rc == SQLITE_BUSY);
    assert_capacity_diagnostics(&failed);
    compact_exec(db, "ROLLBACK;");
    compact_assert_projection(db); sliced_live_owner_hash(db, current_hash);
    assert(!strcmp(original_hash, current_hash));
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE endpoint_id='ep-slice-busy'") == 0);
    initial = compact_scalar(db, "PRAGMA freelist_count");
    for (unsigned i = 0; i < 100u; ++i) edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs == failed.maintenance_runs);
    assert(!strcmp(after.last_error, failed.last_error));
    assert(compact_scalar(db, "PRAGMA freelist_count") == initial);
    /* The admission retry window can open before maintenance's error backoff.
     * This is a new deferred refusal, not a stale SQLITE_BUSY result. */
    s_test_monotonic_ns += UINT64_C(11000000000);
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&after);
    assert(after.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED] ==
        failed.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_MAINTENANCE_DEFERRED] + 1u);
    assert(after.capacity_last_sqlite_rc == 0u);
    assert(after.maintenance_runs == failed.maintenance_runs);
    assert_capacity_diagnostics(&after);
    failed = after;
    s_test_monotonic_ns += UINT64_C(60000000000);
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs == failed.maintenance_runs + 1u);
    for (unsigned i = 0; i < 64u && after.db_bytes + after.wal_bytes > 1048576u; ++i) {
      edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&after);
    }
    assert(after.db_bytes + after.wal_bytes <= 1048576u);
    edr_local_evidence_cache_record_behavior(&candidate);
    edr_local_evidence_cache_get_status(&after);
    assert(after.candidate_admitted == failed.candidate_admitted + 1u);
    assert(after.candidate_rejected == failed.candidate_rejected);
    sliced_live_owner_hash(db, current_hash); assert(!strcmp(original_hash, current_hash));
    printf("synchronous_reclaim_failure blocker=%s transaction_failed=0 original_owner_sha256=%s hot_polls=100 recovered=1\n",
        reader ? "pinned_reader_checkpoint" : "writer_vacuum", original_hash);
    assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
    s_test_monotonic_ns = UINT64_C(1000000000); cleanup_test_sqlite_path(path);
  }
}

/* Delay only main-database syncs in the final admission call. SQLite still
 * executes every real write/checkpoint and returns its real filesystem result;
 * neither the 20ms slice nor any existing assertion is changed. */
static void test_sliced_reclaim_with_slow_checkpoint(void) {
  retention_bench_vfs_parent = sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs = *retention_bench_vfs_parent;
  vfs.zName = "sliced-admission-slow-checkpoint"; vfs.pNext = NULL;
  vfs.szOsFile += (int)sizeof(RetentionBenchFile); vfs.xOpen = retention_bench_open;
  assert(sqlite3_vfs_register(&vfs, 1) == SQLITE_OK);
  sliced_candidate_checkpoint_delay_ms = 30u;
  test_sliced_reclaim_yields_preserves_projection_and_backoff();
  sliced_candidate_checkpoint_delay_ms = 0u;
  assert(retention_checkpoint_delay_ms == 0u);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs) == SQLITE_OK);
}

typedef struct {
  EdrBehaviorRecord *record;
  unsigned kind;
  int64_t protect_until_active_ms;
} ParentSoakOwner;

typedef struct {
  double user, kernel;
  uint64_t read_bytes, write_bytes;
  unsigned native_machine, process_machine;
  int io_available;
} ParentSoakProcess;

static ParentSoakProcess parent_soak_process(void) {
  ParentSoakProcess value = {0};
#if defined(_WIN32)
  FILETIME created, exited, kernel, user; IO_COUNTERS io;
  USHORT process_machine = 0, native_machine = 0;
  assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
  assert(GetProcessIoCounters(GetCurrentProcess(), &io));
  assert(IsWow64Process2(GetCurrentProcess(), &process_machine, &native_machine));
  value.user = ((uint64_t)user.dwHighDateTime << 32 | user.dwLowDateTime) / 1e7;
  value.kernel = ((uint64_t)kernel.dwHighDateTime << 32 | kernel.dwLowDateTime) / 1e7;
  value.read_bytes = io.ReadTransferCount; value.write_bytes = io.WriteTransferCount;
  value.native_machine = native_machine; value.process_machine = process_machine;
  value.io_available = 1;
#else
  struct rusage usage; assert(getrusage(RUSAGE_SELF, &usage) == 0);
  value.user = usage.ru_utime.tv_sec + usage.ru_utime.tv_usec / 1e6;
  value.kernel = usage.ru_stime.tv_sec + usage.ru_stime.tv_usec / 1e6;
#endif
  return value;
}

static uint64_t parent_soak_file_bytes(const char *path) {
#if defined(_WIN32)
  WIN32_FILE_ATTRIBUTE_DATA data;
  if (!GetFileAttributesExA(path, GetFileExInfoStandard, &data)) {
    assert(GetLastError() == ERROR_FILE_NOT_FOUND); return 0;
  }
  assert(!(data.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT));
  return (uint64_t)data.nFileSizeHigh << 32 | data.nFileSizeLow;
#else
  struct stat data;
  if (lstat(path, &data) != 0) { assert(errno == ENOENT); return 0; }
  assert(S_ISREG(data.st_mode) && data.st_size >= 0); return (uint64_t)data.st_size;
#endif
}

static int64_t parent_soak_now_ns(void) {
  struct timespec now; assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  return (int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec;
}

static void parent_soak_check_owner(ParentSoakOwner *owner, int64_t active_ms,
                                  char *long_command, uint64_t *available,
                                  uint64_t *unavailable, uint64_t *unresolved) {
  EdrParentContextQuery query = floor_query(owner->record, parent_soak_now_ns());
  for (unsigned full = 0; full < 2u; ++full) {
    char output[16384]; query.fields = full ? 7u : 1u;
    assert(edr_local_evidence_cache_query_parent_context_json(&query, output,
        full ? sizeof(output) : 2048u) == 0);
    cJSON *root = cJSON_Parse(output); assert(root);
    const cJSON *parent = cJSON_GetObjectItemCaseSensitive(root, "parent");
    const cJSON *reason = cJSON_GetObjectItemCaseSensitive(root, "availability_reason");
    assert(cJSON_IsString(reason));
    assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "absence_is_evidence")));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(root, "source_event_id")->valuestring, owner->record->event_id));
    if (!strcmp(reason->valuestring, "unavailable_or_expired")) {
      assert(active_ms >= owner->protect_until_active_ms);
      assert(cJSON_IsNull(parent)); ++*unavailable;
    } else if (owner->kind == 5u) {
      assert(!strcmp(reason->valuestring, "parent_unresolved") && cJSON_IsNull(parent));
      assert(cJSON_GetObjectItemCaseSensitive(root, "parent_pid_state")->valueint == EDR_PARENT_PID_UNKNOWN);
      ++*unresolved;
      if (full) printf("parent_soak_owner source=%s kind=%u availability=parent_unresolved active_ms=%lld floor_ms=%lld\n",
          owner->record->event_id, owner->kind, (long long)active_ms, (long long)owner->protect_until_active_ms);
    } else {
      assert(!strcmp(reason->valuestring, "available") && cJSON_IsObject(parent));
      assert(cJSON_GetObjectItemCaseSensitive(parent, "pid")->valueint == (int)owner->record->ppid);
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "name")->valuestring, "pressure-parent.exe"));
      char identity[32]; snprintf(identity, sizeof(identity), "%llu", (unsigned long long)owner->record->parent_process_start_key);
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "process_start_key")->valuestring, identity));
      snprintf(identity, sizeof(identity), "%llu", (unsigned long long)owner->record->parent_process_creation_filetime_100ns);
      assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "process_creation_filetime_100ns")->valuestring, identity));
      assert(cJSON_HasObjectItem(parent, "path") == (full != 0));
      assert(cJSON_HasObjectItem(parent, "cmdline") == (full != 0));
      if (full) {
        const char *expected = owner->kind == 3u ? long_command : owner->kind == 4u ? "" : "pressure-parent.exe --synthetic-retained";
        const cJSON *command = cJSON_GetObjectItemCaseSensitive(parent, "cmdline");
        assert(cJSON_IsString(command) && !strcmp(command->valuestring, expected));
        assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent, "cmdline_quality")->valuestring,
            owner->kind == 4u ? "missing" : "complete"));
        char digest[65]; assert(edr_sha256_hex((const uint8_t *)expected, strlen(expected), digest) == 0);
        printf("parent_soak_owner source=%s kind=%u active_ms=%lld floor_ms=%lld command_length=%zu command_sha256=%s\n",
            owner->record->event_id, owner->kind, (long long)active_ms,
            (long long)owner->protect_until_active_ms, strlen(expected), digest);
      }
      ++*available;
    }
    cJSON_Delete(root);
  }
}

/* One real SQLite database, real wall/monotonic time, no live cache or event
 * producer. Duration is never converted into simulated cache age. The bounded
 * burst attempts to fill the synthetic 64MiB budget; protected-full refusal is
 * an observed outcome, not a reason to discard an old owner. */
static int run_alert_parent_soak(unsigned duration_s) {
  enum { OWNER_LIMIT = 12, BURST_LIMIT = 8192 };
#if !defined(_WIN32)
  if (duration_s >= 7380u) {
    fprintf(stderr, "two-window acceptance requires native Windows ARM64; use a short smoke on this host\n");
    return 2;
  }
#endif
  char directory[512], path[640], sidecar[672], long_command[12001];
  ParentSoakOwner owners[OWNER_LIMIT] = {{0}};
  EdrBehaviorRecord *record = calloc(1u, sizeof(*record));
  EdrBehaviorRecord *previous = calloc(1u, sizeof(*previous)); assert(record && previous);
  assert(make_test_sqlite_path(directory, sizeof(directory)) == 0);
  assert(remove(directory) == 0);
#if defined(_WIN32)
  assert(CreateDirectoryA(directory, NULL));
#else
  assert(mkdir(directory, 0700) == 0);
#endif
  assert(snprintf(path, sizeof(path), "%s/cache.db", directory) < (int)sizeof(path));
  fill_text(long_command, sizeof(long_command), 12000u, 'A');
  retention_bench_vfs_parent = sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs = *retention_bench_vfs_parent;
  vfs.zName = "alert-parent-real-soak"; vfs.pNext = NULL;
  vfs.szOsFile += (int)sizeof(RetentionBenchFile); vfs.xOpen = retention_bench_open;
  assert(sqlite3_vfs_register(&vfs, 1) == SQLITE_OK);
  retention_bench_reads = retention_bench_writes = retention_bench_syncs = 0;
  s_test_real_monotonic = 1;
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  assert(edr_local_evidence_cache_open_with_policy(path, 64u, 1u, 1u) == 0);
  ParentSoakProcess begin = parent_soak_process();
  if (duration_s >= 7380u) {
    assert(begin.native_machine == 0xAA64u && begin.process_machine == 0u && begin.io_available);
  }
  uint64_t started = soak_monotonic_ns(), next_tick = started, next_summary = started;
  uint64_t next_reopen = started + UINT64_C(3600000000000), next_anchor = next_reopen;
  uint64_t offered = 0, accepted = 0, refused = 0, partial = 0, repeated = 0;
  uint64_t burst = 0, query_available = 0, query_unavailable = 0, query_unresolved = 0, reopened = 0;
  uint64_t peak_db = 0, peak_wal = 0, peak_shm = 0, peak_total = 0, retired_before_reopen = 0;
  uint64_t admission_after_refusal = 0; unsigned owner_count = 0;
  int pressure_observed = 0;
  uint64_t first_pressure_active_ms = 0;
  printf("parent_soak_begin label=%s duration_s=%u budget_mb=64 recent_hours=1 selected_hours=1 tick_records=1 burst_limit=%u physical_peak_boundary=per_operation_and_100ms_samples directory=%s native_machine=%u process_machine=%u io_available=%d\n",
      duration_s >= 7380u ? "wall_clock_two_window" : "short_smoke", duration_s,
      BURST_LIMIT, directory, begin.native_machine, begin.process_machine, begin.io_available);
  fflush(stdout);
  for (;;) {
    uint64_t current = soak_monotonic_ns();
    assert(current >= started);
    if (current - started >= (uint64_t)duration_s * UINT64_C(1000000000)) break;
    if (current >= next_tick) {
      unsigned count = (current - started >= UINT64_C(60000000000) && !pressure_observed && burst < BURST_LIMIT) ? 33u : 1u;
      for (unsigned item = 0; item < count; ++item) {
        if (item) ++burst;
        unsigned kind = (unsigned)(offered % 6u); int replay = kind == 1u && offered != 0;
        if (replay) { *record = *previous; ++repeated; }
        else {
          init_floor_parent(record, parent_soak_now_ns());
          snprintf(record->event_id, sizeof(record->event_id), "parent-soak-%llu", (unsigned long long)offered);
          record->pid += (uint32_t)offered; record->ppid += (uint32_t)offered;
          record->process_start_key += offered; record->parent_process_start_key += offered;
          if (kind == 2u) { record->priority = 3u; strcpy(record->detection_context, "{\"severity\":\"P0\",\"rule_id\":\"SYNTHETIC-SOAK\"}"); }
          if (kind == 3u) {
            snprintf(record->parent_cmdline, sizeof(record->parent_cmdline), "%s", long_command);
            edr_behavior_mark_source_truncated(record, "source.parent_cmdline");
          } else if (kind == 4u) record->parent_cmdline[0] = 0;
          else if (kind == 5u) {
            record->ppid = 0; record->parent_pid_state = EDR_PARENT_PID_UNKNOWN;
            record->parent_process_start_key = record->parent_process_creation_filetime_100ns = 0;
            record->parent_name[0] = record->parent_path[0] = record->parent_cmdline[0] = 0;
            record->parent_resolution_source[0] = record->parent_resolution_status[0] = 0;
          }
          edr_behavior_bind_parent_context(record); *previous = *record;
        }
        EdrCommandFacts facts = {record->cmdline, kind == 3u ? long_command : record->parent_cmdline};
        EdrEvidenceCacheStatus before_write; edr_local_evidence_cache_get_status(&before_write);
        int rc = edr_local_evidence_cache_record_alert_context(record, &facts); ++offered;
        uint64_t observed_db = parent_soak_file_bytes(path);
        snprintf(sidecar, sizeof(sidecar), "%s-wal", path);
        uint64_t observed_wal = parent_soak_file_bytes(sidecar);
        snprintf(sidecar, sizeof(sidecar), "%s-shm", path);
        uint64_t observed_shm = parent_soak_file_bytes(sidecar);
        if (observed_db > peak_db) peak_db = observed_db;
        if (observed_wal > peak_wal) peak_wal = observed_wal;
        if (observed_shm > peak_shm) peak_shm = observed_shm;
        if (observed_db + observed_wal + observed_shm > peak_total)
          peak_total = observed_db + observed_wal + observed_shm;
        assert(peak_total <= UINT64_C(256)*1024*1024);
        if (rc < 0) {
          EdrEvidenceCacheStatus after_write; edr_local_evidence_cache_get_status(&after_write);
          assert(after_write.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] >
              before_write.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
          ++refused;
          if (!pressure_observed) first_pressure_active_ms = after_write.retention_active_ms;
          pressure_observed = 1;
        }
        else {
          ++accepted; if (rc > 0) ++partial;
          if (!replay && pressure_observed && owner_count &&
              before_write.retention_active_ms >= (uint64_t)owners[0].protect_until_active_ms)
            ++admission_after_refusal;
          if (!replay && rc == 0 && (owner_count < 6u || (current >= next_anchor && owner_count < OWNER_LIMIT))) {
            ParentSoakOwner *owner = &owners[owner_count++];
            owner->record = malloc(sizeof(*record)); assert(owner->record); *owner->record = *record;
            owner->kind = kind;
            sqlite3 *db = NULL; sqlite3_stmt *st = NULL;
            assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
            assert(sqlite3_prepare_v2(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates WHERE endpoint_id=?1 AND tenant_id=?2 AND pid=?3 AND process_start_key=?4 AND process_creation_filetime_100ns=?5", -1, &st, NULL) == SQLITE_OK);
            char start[32], birth[32];
            snprintf(start, sizeof(start), "%llu", (unsigned long long)record->process_start_key);
            snprintf(birth, sizeof(birth), "%llu", (unsigned long long)record->process_creation_filetime_100ns);
            assert(sqlite3_bind_text(st, 1, record->endpoint_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
            assert(sqlite3_bind_text(st, 2, record->tenant_id, -1, SQLITE_TRANSIENT) == SQLITE_OK);
            assert(sqlite3_bind_int64(st, 3, record->pid) == SQLITE_OK);
            assert(sqlite3_bind_text(st, 4, start, -1, SQLITE_TRANSIENT) == SQLITE_OK);
            assert(sqlite3_bind_text(st, 5, birth, -1, SQLITE_TRANSIENT) == SQLITE_OK);
            assert(sqlite3_step(st) == SQLITE_ROW); owner->protect_until_active_ms = sqlite3_column_int64(st, 0);
            assert(owner->protect_until_active_ms > 0 && sqlite3_step(st) == SQLITE_DONE);
            sqlite3_finalize(st); assert(sqlite3_close(db) == SQLITE_OK);
            if (current >= next_anchor) next_anchor += UINT64_C(3600000000000);
          }
        }
        if (pressure_observed) break;
      }
      edr_local_evidence_cache_poll_maintenance();
      next_tick = soak_monotonic_ns() + UINT64_C(1000000000);
    }
    EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
    uint64_t db_bytes = parent_soak_file_bytes(path);
    snprintf(sidecar, sizeof(sidecar), "%s-wal", path); uint64_t wal_bytes = parent_soak_file_bytes(sidecar);
    snprintf(sidecar, sizeof(sidecar), "%s-shm", path); uint64_t shm_bytes = parent_soak_file_bytes(sidecar);
    if (db_bytes > peak_db) peak_db = db_bytes;
    if (wal_bytes > peak_wal) peak_wal = wal_bytes;
    if (shm_bytes > peak_shm) peak_shm = shm_bytes;
    if (db_bytes + wal_bytes + shm_bytes > peak_total) peak_total = db_bytes + wal_bytes + shm_bytes;
    assert(peak_total <= UINT64_C(256)*1024*1024); /* synthetic safety stop, not a product budget */
    if (current >= next_summary) {
      for (unsigned i = 0; i < owner_count; ++i)
        parent_soak_check_owner(&owners[i], (int64_t)status.retention_active_ms, long_command, &query_available, &query_unavailable, &query_unresolved);
      sqlite3 *db = NULL;
      assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
      int64_t retained = compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE local_retention_state='retained'");
      int64_t chains = compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates p JOIN context_reference_projection r ON r.candidate_id=p.candidate_id AND r.artifact_id=p.candidate_id||':alert_parent_context' JOIN context_facts f ON f.fact_id=r.fact_id AND f.endpoint_id=p.endpoint_id AND f.tenant_id=p.tenant_id WHERE p.local_retention_state='retained'");
      assert(chains == retained);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates p WHERE (subject_command_fact_id<>'' AND NOT EXISTS(SELECT 1 FROM artifacts a WHERE a.artifact_id=p.subject_command_fact_id)) OR (parent_command_fact_id<>'' AND NOT EXISTS(SELECT 1 FROM artifacts a WHERE a.artifact_id=p.parent_command_fact_id))") == 0);
      int64_t oldest = compact_scalar(db, "SELECT COALESCE(MIN(event_time_ns),0) FROM p0_candidates"), latest = compact_scalar(db, "SELECT COALESCE(MAX(event_time_ns),0) FROM p0_candidates");
      assert(sqlite3_close(db) == SQLITE_OK);
      ParentSoakProcess measured = parent_soak_process();
      printf("parent_soak_sample elapsed_s=%.3f offered=%llu accepted=%llu refused=%llu partial=%llu replay=%llu burst=%llu retained=%lld complete_chains=%lld event_span_s=%.3f oldest_event_ns=%lld latest_event_ns=%lld active_ms=%llu retired=%llu floor_held=%llu query_parent_available=%llu query_unavailable=%llu query_parent_unresolved=%llu admission_after_refusal=%llu reopen=%llu db_bytes=%llu wal_bytes=%llu shm_bytes=%llu physical_peak_bytes=%llu sampled_peak_db_bytes=%llu sampled_peak_wal_bytes=%llu sampled_peak_shm_bytes=%llu cpu_user_s=%.6f cpu_kernel_s=%.6f process_read_bytes=%llu process_write_bytes=%llu io_available=%d vfs_read_bytes=%llu vfs_write_bytes=%llu vfs_syncs=%llu\n",
          (soak_monotonic_ns()-started)/1e9, (unsigned long long)offered, (unsigned long long)accepted,
          (unsigned long long)refused, (unsigned long long)partial, (unsigned long long)repeated, (unsigned long long)burst,
          (long long)retained, (long long)chains, (latest-oldest)/1e9, (long long)oldest, (long long)latest,
          (unsigned long long)status.retention_active_ms, (unsigned long long)(retired_before_reopen+status.retention_groups_retired),
          (unsigned long long)status.retention_floor_held, (unsigned long long)query_available, (unsigned long long)query_unavailable, (unsigned long long)query_unresolved,
          (unsigned long long)admission_after_refusal, (unsigned long long)reopened,
          (unsigned long long)db_bytes, (unsigned long long)wal_bytes, (unsigned long long)shm_bytes,
          (unsigned long long)peak_total, (unsigned long long)peak_db, (unsigned long long)peak_wal, (unsigned long long)peak_shm,
          measured.user-begin.user, measured.kernel-begin.kernel,
          (unsigned long long)(measured.read_bytes-begin.read_bytes), (unsigned long long)(measured.write_bytes-begin.write_bytes), measured.io_available,
          (unsigned long long)retention_bench_reads, (unsigned long long)retention_bench_writes, (unsigned long long)retention_bench_syncs);
      fflush(stdout); next_summary = soak_monotonic_ns() + UINT64_C(60000000000);
    }
    if (current >= next_reopen) {
      retired_before_reopen += status.retention_groups_retired;
      edr_local_evidence_cache_close();
      assert(edr_local_evidence_cache_open_with_policy(path, 64u, 1u, 1u) == 0);
      ++reopened; next_reopen += UINT64_C(3600000000000);
    }
#if defined(_WIN32)
    Sleep(100);
#else
    struct timespec delay = {0, 100000000}; assert(nanosleep(&delay, NULL) == 0);
#endif
  }
  EdrEvidenceCacheStatus final; edr_local_evidence_cache_get_status(&final);
  for (unsigned i = 0; i < owner_count; ++i) {
    parent_soak_check_owner(&owners[i], (int64_t)final.retention_active_ms, long_command, &query_available, &query_unavailable, &query_unresolved);
    free(owners[i].record);
  }
  if (duration_s >= 7380u) {
    assert(pressure_observed && refused > 0u && owner_count >= 6u);
    assert(first_pressure_active_ms < (uint64_t)owners[0].protect_until_active_ms);
    assert(retired_before_reopen + final.retention_groups_retired > 0u);
    assert(admission_after_refusal > 0u && reopened >= 2u);
  }
  edr_local_evidence_cache_close();
  printf("parent_soak_end label=%s wall_seconds=%.3f requested_seconds=%u offered=%llu accepted=%llu refused=%llu partial=%llu query_parent_available=%llu query_unavailable=%llu query_parent_unresolved=%llu retired=%llu admission_after_refusal=%llu physical_peak_bytes=%llu db_preserved=1 directory=%s\n",
      duration_s >= 7380u ? "wall_clock_two_window" : "short_smoke", (soak_monotonic_ns()-started)/1e9, duration_s,
      (unsigned long long)offered, (unsigned long long)accepted, (unsigned long long)refused, (unsigned long long)partial,
      (unsigned long long)query_available, (unsigned long long)query_unavailable, (unsigned long long)query_unresolved,
      (unsigned long long)(retired_before_reopen+final.retention_groups_retired), (unsigned long long)admission_after_refusal,
      (unsigned long long)peak_total, directory);
  fflush(stdout);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs) == SQLITE_OK);
  s_test_real_monotonic = 0; test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  free(record); free(previous); return 0;
}

/* Fill a synthetic database exactly to its configured page budget, without
 * leaving reclaimable pages. This isolates a post-write live-page refusal
 * from pre-admission allocated-size pressure. */
static void pressure_continuation_fill_exact(sqlite3 *db, sqlite3_int64 target) {
  sqlite3_int64 size = compact_scalar(db, "PRAGMA page_size");
  compact_exec(db, "CREATE TABLE pressure_continuation_padding(payload BLOB);");
  sqlite3_int64 pages = compact_scalar(db, "PRAGMA page_count");
  assert(target > pages + 8);
  sqlite3_stmt *st = NULL;
  assert(sqlite3_prepare_v2(db, "INSERT INTO pressure_continuation_padding VALUES(zeroblob(?))", -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 1, (target-pages-8)*size) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_DONE); sqlite3_finalize(st);
  for (unsigned n = 0; compact_scalar(db, "PRAGMA page_count") < target && n < 32u; ++n) {
    char sql[128]; snprintf(sql, sizeof(sql), "CREATE TABLE pressure_continuation_page_%u(x);", n);
    compact_exec(db, sql);
  }
  compact_exec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  assert(compact_scalar(db, "PRAGMA page_count") == target);
  assert(compact_scalar(db, "PRAGMA freelist_count") == 0);
}

static void test_pressure_continuation_postwrite_refusal(int fail_rollback) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], protected_hash[65], after_hash[65]; sqlite3 *db = NULL;
  EdrBehaviorRecord *old = calloc(1u,sizeof(*old)), *protected = calloc(1u,sizeof(*protected));
  EdrBehaviorRecord *incoming = calloc(1u,sizeof(*incoming)); assert(old && protected && incoming);
  assert(make_test_sqlite_path(path,sizeof(path)) == 0);
  s_test_monotonic_ns = UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,1u,1u) == 0);
  init_floor_parent(old,now);
  EdrCommandFacts facts = {old->cmdline,old->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(old,&facts) == 0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(3602000);
  retention_poll(); /* Advance only active time; the post-window is not ended. */
  *protected = *old; protected->pid++; protected->process_start_key++;
  protected->process_creation_filetime_100ns++;
  strcpy(protected->event_id,"pressure-continuation-protected");
  edr_behavior_bind_parent_context(protected);
  assert(edr_local_evidence_cache_record_alert_context(protected,&facts) == 0);
  assert(sqlite3_open(path,&db) == SQLITE_OK);
  parent_fixture_owner_hash(db,protected->pid,protected_hash);
  pressure_continuation_fill_exact(db,1048576/compact_scalar(db,"PRAGMA page_size"));
  edr_local_evidence_cache_test_set_now_unix_ns(now+INT64_C(7200000000000));
  edr_local_evidence_cache_test_set_retention_monotonic_ms(3603000);
  s_test_monotonic_ns += UINT64_C(1000000000);
  *incoming = *protected; incoming->pid++; incoming->process_start_key++;
  incoming->process_creation_filetime_100ns++;
  incoming->event_time_ns = now+INT64_C(7200000000000);
  strcpy(incoming->event_id,"pressure-continuation-postwrite-refused");
  fill_text(incoming->cmdline,sizeof(incoming->cmdline),sizeof(incoming->cmdline)-1u,'X');
  edr_behavior_bind_parent_context(incoming);
  EdrEvidenceCacheStatus before, refused, resumed;
  edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes == 1048576u && before.wal_bytes == 0u);
  capacity_admission_observe(path,fail_rollback ? "rollback_unconfirmed" : "postwrite_limit",
      "pre_record",&before,1);
  if (fail_rollback) edr_local_evidence_cache_test_fail_next_capacity_rollbacks(1u);
  assert(edr_local_evidence_cache_record_alert_context(incoming,&facts) < 0);
  edr_local_evidence_cache_get_status(&refused);
  capacity_admission_observe(path,fail_rollback ? "rollback_unconfirmed" : "postwrite_limit",
      "refused_public_record_end",&refused,1);
  assert(refused.candidate_transaction_failures == before.candidate_transaction_failures+1u);
  unsigned reason = fail_rollback ? EDR_EVIDENCE_FAILURE_STORAGE : EDR_EVIDENCE_FAILURE_CAPACITY;
  assert(refused.candidate_failure_reasons[reason] == before.candidate_failure_reasons[reason]+1u);
  assert(refused.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_POSTWRITE_PAGE_LIMIT] ==
      before.candidate_capacity_causes[EDR_EVIDENCE_CAPACITY_POSTWRITE_PAGE_LIMIT] + (fail_rollback ? 0u : 1u));
  assert_capacity_diagnostics(&refused);
  assert(refused.candidate_admitted == before.candidate_admitted);
  assert(refused.maintenance_runs == before.maintenance_runs);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates") == 2);
  if (fail_rollback) {
    assert(refused.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY] == before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_CAPACITY]);
    assert(strstr(refused.last_error,"rollback did not finish"));
    for (unsigned turn = 0; turn < 100u; ++turn) edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&resumed);
    capacity_admission_observe(path,"rollback_unconfirmed","maintenance_held",&resumed,1);
    assert(resumed.maintenance_runs == refused.maintenance_runs);
    parent_fixture_owner_hash(db,protected->pid,after_hash); assert(!strcmp(protected_hash,after_hash));
    edr_local_evidence_cache_close();
    assert(edr_local_evidence_cache_open_with_policy(path,16u,1u,1u) == 0);
    /* Preserve this older fixture's recovery budget and expose the change;
     * it does not establish same-capacity reopen after unconfirmed rollback. */
    capacity_admission_observe(path,"rollback_unconfirmed","reopened_fixture_cap_16mib",NULL,1);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE pid=99104") == 0);
    parent_fixture_owner_hash(db,protected->pid,after_hash); assert(!strcmp(protected_hash,after_hash));
    printf("pressure_continuation_rollback_failure storage=1 capacity=0 scheduled=0 original_owner_preserved=1\n");
    goto finished;
  }
  s_test_monotonic_ns += UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(3604000);
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&resumed);
  capacity_admission_observe(path,"postwrite_limit","same_cap_maintenance_resumed",&resumed,1);
  fprintf(stderr,"pressure_continuation_postwrite pre_runs=%llu refused_runs=%llu next_runs=%llu retired=%llu->%llu txfail=%llu->%llu\n",
      (unsigned long long)before.maintenance_runs,(unsigned long long)refused.maintenance_runs,
      (unsigned long long)resumed.maintenance_runs,(unsigned long long)refused.retention_groups_retired,
      (unsigned long long)resumed.retention_groups_retired,(unsigned long long)before.candidate_transaction_failures,
      (unsigned long long)refused.candidate_transaction_failures);
  assert(resumed.maintenance_runs == refused.maintenance_runs+1u);
  assert(resumed.retention_groups_retired > refused.retention_groups_retired);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE pid=99102") == 0);
  parent_fixture_owner_hash(db,protected->pid,after_hash); assert(!strcmp(protected_hash,after_hash));
  EdrParentContextQuery query = floor_query(protected,now+INT64_C(7200000000000));
  parent_pressure_query(&query,"pressure_continuation_protected_owner",1);
finished:
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  s_test_monotonic_ns = UINT64_C(1000000000);
  cleanup_test_sqlite_path(path); free(old); free(protected); free(incoming);
}

/* Fixture diagnostics only: real time and existing VFS request counters do
 * not drive test clocks, deadlines, budgets or acceptance. Flush each bounded
 * line so a native CTest timeout retains its last completed phase. rd/wr are
 * cumulative requested bytes and sync counts callbacks, not device I/O.
 * clock_valid describes this diagnostic timer, not the retention clock. */
static ParentSoakProcess pressure_continuation_process_begin;
static void pressure_continuation_phase(const char *phase, unsigned n, uint64_t started) {
  uint64_t now = soak_monotonic_ns();
  ParentSoakProcess process=parent_soak_process();
  if (!retention_delegate_enabled || !retention_delegate_hz ||
      process.user<pressure_continuation_process_begin.user || process.kernel<pressure_continuation_process_begin.kernel ||
      process.io_available!=pressure_continuation_process_begin.io_available ||
      process.read_bytes<pressure_continuation_process_begin.read_bytes || process.write_bytes<pressure_continuation_process_begin.write_bytes)
    retention_delegate_diagnostic_failure();
  double scale=1e6/(double)retention_delegate_hz;
  char line[1024];
  int length=snprintf(line,sizeof(line),
      "[pressure_fixture] phase=%s n=%u us=%llu rd=%llu wr=%llu sync=%llu clock_valid=%u "
      "vfs_r=%llu/%.3f/%.3f vfs_w=%llu/%.3f/%.3f vfs_s=%llu/%.3f/%.3f "
      "cpu_user_s=%.6f cpu_kernel_s=%.6f io_available=%d issued_rd=%llu issued_wr=%llu timer_hz=%llu\n",
      phase,n,(unsigned long long)(now>=started ? (now-started)/1000u : 0u),
      (unsigned long long)retention_bench_reads,(unsigned long long)retention_bench_writes,
      (unsigned long long)retention_bench_syncs,(unsigned)(started && now>=started),
      (unsigned long long)retention_delegate_timing[0].calls,retention_delegate_timing[0].ticks*scale,retention_delegate_timing[0].maximum*scale,
      (unsigned long long)retention_delegate_timing[1].calls,retention_delegate_timing[1].ticks*scale,retention_delegate_timing[1].maximum*scale,
      (unsigned long long)retention_delegate_timing[2].calls,retention_delegate_timing[2].ticks*scale,retention_delegate_timing[2].maximum*scale,
      process.user-pressure_continuation_process_begin.user,process.kernel-pressure_continuation_process_begin.kernel,
      process.io_available,(unsigned long long)(process.read_bytes-pressure_continuation_process_begin.read_bytes),
      (unsigned long long)(process.write_bytes-pressure_continuation_process_begin.write_bytes),(unsigned long long)retention_delegate_hz);
  if (length<0 || (size_t)length>=sizeof(line) || fputs(line,stderr)==EOF || fflush(stderr)!=0)
    retention_delegate_diagnostic_failure();
}

static void test_pressure_continuation_empty_reclaim_and_backoff(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], before_hash[65], after_hash[65]; sqlite3 *db = NULL;
  EdrBehaviorRecord *record = calloc(1u,sizeof(*record)), *anchor = calloc(1u,sizeof(*anchor));
  assert(record && anchor);
  retention_delegate_reset(1);
  pressure_continuation_process_begin=parent_soak_process();
  uint64_t phase_started=soak_monotonic_ns();
  pressure_continuation_phase("begin",0u,phase_started);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="pressure-continuation-bound"; vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile); vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  assert(make_test_sqlite_path(path,sizeof(path)) == 0);
  s_test_monotonic_ns = UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path,32u,1u,1u) == 0);
  pressure_continuation_phase("initial_open_done",0u,phase_started);
  init_floor_parent(record,now);
  uint32_t protected_pid = record->pid;
  uint64_t start_key = record->process_start_key, birth = record->process_creation_filetime_100ns;
  *anchor = *record; strcpy(anchor->event_id,"protected-pressure-0000");
  EdrCommandFacts facts = {record->cmdline,record->parent_cmdline};
  /* More than the shared 4096-row slice: the first full-protected scan is
   * necessarily unfinished, but a finite activation must subsequently park. */
  pressure_continuation_phase("seed_begin",0u,phase_started);
  /* Keep 4200 unique source snapshots with two complete child generations.
   * The anchor has its own tuple; independent-lifetime/process/command
   * inventory scale is a separate workload from this scheduler contract. */
  for (unsigned n = 0; n < 4200u; ++n) {
    snprintf(record->event_id,sizeof(record->event_id),"protected-pressure-%04u",n);
    record->pid = protected_pid+(n!=0u); record->process_start_key = start_key+(n!=0u);
    record->process_creation_filetime_100ns = birth+(n!=0u);
    edr_behavior_bind_parent_context(record);
    assert(edr_local_evidence_cache_record_alert_context(record,&facts) == 0);
    if ((n&255u)==255u) pressure_continuation_phase("seed_progress",n+1u,phase_started);
  }
  pressure_continuation_phase("seed_done",4200u,phase_started);
  edr_local_evidence_cache_close();
  pressure_continuation_phase("seed_close_done",4200u,phase_started);
  /* Settle the real restart transition before constructing the zero-free-page
   * scheduler fixture. Removing recovered active-window index entries can
   * release pages; that valid startup work is separate from empty reclaim.
   * Reuse the existing seed budget and compact only this synthetic database. */
  edr_local_evidence_cache_test_set_window_recovery_identity(0);
  assert(edr_local_evidence_cache_open_with_policy(path,32u,1u,1u) == 0);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  assert(sqlite3_open(path,&db) == SQLITE_OK);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active'") == 0);
  const char *fixture_queries[] = {
      "SELECT * FROM p0_candidates ORDER BY candidate_id",
      "SELECT * FROM context_facts ORDER BY fact_id",
      "SELECT * FROM context_reference_projection ORDER BY artifact_id"};
  char fixture_hashes[3][65];
  for (unsigned i=0;i<3u;++i) compact_startup_rowset_hash(db,fixture_queries[i],fixture_hashes[i]);
  compact_exec(db,"PRAGMA incremental_vacuum;PRAGMA wal_checkpoint(TRUNCATE);");
  assert(compact_scalar(db,"PRAGMA freelist_count") == 0);
  for (unsigned i=0;i<3u;++i) {
    compact_startup_rowset_hash(db,fixture_queries[i],after_hash);
    assert(!strcmp(fixture_hashes[i],after_hash));
  }
  assert(sqlite3_close(db) == SQLITE_OK); db=NULL;
  pressure_continuation_phase("empty_reclaim_fixture_ready",4200u,phase_started);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,1u,1u) == 0);
  pressure_continuation_phase("pressure_reopen_done",4200u,phase_started);
  assert(sqlite3_open(path,&db) == SQLITE_OK);
  assert(compact_scalar(db,"PRAGMA freelist_count") == 0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE alert_context_protect_until_active_ms>(SELECT value FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms')") == 4200);
  assert(compact_scalar(db,"SELECT COUNT(DISTINCT pid||':'||process_start_key||':'||process_creation_filetime_100ns) FROM p0_candidates") == 2);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='process_command_line' AND upload_status='embedded'") == 3);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates p JOIN context_reference_projection r ON r.candidate_id=p.candidate_id AND r.artifact_id=p.candidate_id||':alert_parent_context' JOIN context_facts f ON f.fact_id=r.fact_id") == 4200);
  assert(compact_scalar(db,"SELECT COUNT(DISTINCT json_extract(f.manifest_template_json,'$.source_event_id')) FROM p0_candidates p JOIN context_reference_projection r ON r.candidate_id=p.candidate_id AND r.artifact_id=p.candidate_id||':alert_parent_context' JOIN context_facts f ON f.fact_id=r.fact_id") == 4200);
  pressure_continuation_phase("owner_hash_begin",0u,phase_started);
  parent_fixture_owner_hash(db,protected_pid,before_hash);
  pressure_continuation_phase("owner_hash_done",0u,phase_started);
  EdrParentContextQuery protected_query = floor_query(anchor,now);
  pressure_continuation_phase("initial_query_begin",0u,phase_started);
  parent_pressure_query(&protected_query,"pressure_full_before",1);
  pressure_continuation_phase("initial_query_done",0u,phase_started);
  EdrEvidenceCacheStatus before, empty, after;
  pressure_continuation_phase("initial_status_begin",0u,phase_started);
  edr_local_evidence_cache_get_status(&before);
  pressure_continuation_phase("initial_status_done",0u,phase_started);
  s_test_monotonic_ns += UINT64_C(1000000000);
  pressure_continuation_phase("empty_poll_begin",0u,phase_started);
  edr_local_evidence_cache_poll_maintenance(); /* Zero free pages, no vacuum. */
  pressure_continuation_phase("empty_poll_done",0u,phase_started);
  pressure_continuation_phase("empty_status_begin",0u,phase_started);
  edr_local_evidence_cache_get_status(&empty);
  pressure_continuation_phase("empty_turn_done",0u,phase_started);
  assert(empty.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(1000000000);
  pressure_continuation_phase("continuation_poll_begin",0u,phase_started);
  edr_local_evidence_cache_poll_maintenance();
  pressure_continuation_phase("continuation_poll_done",0u,phase_started);
  pressure_continuation_phase("continuation_status_begin",0u,phase_started);
  edr_local_evidence_cache_get_status(&after);
  pressure_continuation_phase("continuation_status_done",0u,phase_started);
  fprintf(stderr,"pressure_continuation_empty runs=%llu->%llu->%llu retired=%llu held=%llu\n",
      (unsigned long long)before.maintenance_runs,(unsigned long long)empty.maintenance_runs,
      (unsigned long long)after.maintenance_runs,(unsigned long long)after.retention_groups_retired,
      (unsigned long long)after.retention_groups_held);
  assert(after.maintenance_runs == empty.maintenance_runs+1u);
  pressure_continuation_phase("continuation_done",0u,phase_started);
  for (unsigned turn = 0; turn < 16u; ++turn) {
    s_test_monotonic_ns += UINT64_C(1000000);
    edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&before);
  assert(before.maintenance_runs <= empty.maintenance_runs+9u);
  assert(before.retention_groups_retired == 0u && before.retention_clock_valid);
  pressure_continuation_phase("protected_park_done",0u,phase_started);
  /* Repeated full-cache refusals must not rearm a completed protected scan. */
  strcpy(record->event_id,"protected-pressure-refused");
  record->pid++; record->process_start_key++; record->process_creation_filetime_100ns++;
  edr_behavior_bind_parent_context(record);
  uint64_t hot_started = soak_monotonic_ns();
  for (unsigned turn = 0; turn < 100u; ++turn) {
    assert(edr_local_evidence_cache_record_alert_context(record,&facts) < 0);
    edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  assert(after.retention_groups_retired == 0u);
  pressure_continuation_phase("hot_refusals_done",0u,phase_started);
  parent_fixture_owner_hash(db,protected_pid,after_hash); assert(!strcmp(before_hash,after_hash));
  printf("pressure_protected_full owners=4200 hot_turns=100 extra_runs=0 retired=0 hot_wall_us=%llu\n",
      (unsigned long long)((soak_monotonic_ns()-hot_started)/1000u));
  for (unsigned turn = 0; turn < 9u; ++turn) {
    s_test_monotonic_ns += UINT64_C(1000000000);
    assert(edr_local_evidence_cache_record_alert_context(record,&facts) < 0);
    edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(1000000000);
  assert(edr_local_evidence_cache_record_alert_context(record,&facts) < 0);
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs+1u);
  printf("pressure_protected_full cadence_s=10 refused_1s_turns=10 maintenance_starts=1\n");
  pressure_continuation_phase("admission_10s_done",0u,phase_started);
  for (unsigned turn = 0; turn < 16u; ++turn) {
    s_test_monotonic_ns += UINT64_C(1000000);
    edr_local_evidence_cache_poll_maintenance();
  }
  /* BUSY and real SQL failure retain the minute error backoff even after the
   * writer releases, and another refused write cannot erase that backoff. */
  s_test_monotonic_ns += UINT64_C(61000000000);
  pressure_continuation_phase("busy_begin",0u,phase_started);
  compact_exec(db,"BEGIN IMMEDIATE;");
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&before);
  fprintf(stderr,"pressure_continuation_busy cause=%s\n",before.last_error);
  /* The existing metrics owner reports its begin stage, while the candidate
   * owner includes SQLite's numeric BUSY code. Both run under this real lock. */
  assert(strstr(before.last_error,"sqlite=5/5") || strstr(before.last_error,"database is locked") ||
      !strcmp(before.last_error,"metrics transaction begin failed"));
  compact_exec(db,"ROLLBACK;");
  for (unsigned turn = 0; turn < 100u; ++turn) {
    assert(edr_local_evidence_cache_record_alert_context(record,&facts) < 0);
    edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&after); assert(after.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(60000000000);
  pressure_continuation_phase("busy_backoff_done",0u,phase_started);
  pressure_continuation_phase("sql_failure_begin",0u,phase_started);
  compact_exec(db,"ALTER TABLE registry_evidence RENAME TO continuation_registry_blocked;");
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&before);
  fprintf(stderr,"pressure_continuation_failure cause=%s\n",before.last_error);
  assert(strstr(before.last_error,"registry_evidence") && strstr(before.last_error,"sqlite=1/1"));
  compact_exec(db,"ALTER TABLE continuation_registry_blocked RENAME TO registry_evidence;");
  for (unsigned turn = 0; turn < 100u; ++turn) edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after); assert(after.maintenance_runs == before.maintenance_runs);
  s_test_monotonic_ns += UINT64_C(60000000000);
  pressure_continuation_phase("sql_backoff_done",0u,phase_started);
  pressure_continuation_phase("resource_begin",0u,phase_started);
  s_test_pressure = true;
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&before);
  assert(strstr(before.last_error,"resource pressure")); s_test_pressure = false;
  for (unsigned turn = 0; turn < 100u; ++turn) edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&after); assert(after.maintenance_runs == before.maintenance_runs);
  pressure_continuation_phase("resource_backoff_done",0u,phase_started);
  s_test_monotonic_ns += UINT64_C(60000000000);
  edr_local_evidence_cache_poll_maintenance(); edr_local_evidence_cache_get_status(&after);
  assert(after.maintenance_runs == before.maintenance_runs+1u);
  assert(after.retention_groups_retired == 0u);
  assert(after.retention_clock_valid);
  pressure_continuation_phase("recovery_60s_done",0u,phase_started);
  parent_fixture_owner_hash(db,protected_pid,after_hash); assert(!strcmp(before_hash,after_hash));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates") == 4200);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection r WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=r.candidate_id)") == 0);
  parent_pressure_query(&protected_query,"pressure_full_after_backoff",1);
  printf("pressure_continuation_backoff busy=1 sql_failure=1 resource=1 hot_retry_runs=0 recovered_after_60s=1\n");
  assert(sqlite3_close(db) == SQLITE_OK); db=NULL; edr_local_evidence_cache_close();
  /* Force cold-pager real two-ms reads so the protected range cannot finish
   * within nine cooperative turns. Even continual deadline yields must park,
   * retain the cursor/owner, and resume only after the existing cooldown. */
  pressure_continuation_phase("slow_reopen_begin",0u,phase_started);
  edr_local_evidence_cache_test_force_original_memory_trim(1);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,1u,1u)==0);
  pressure_continuation_phase("slow_reopen_done",0u,phase_started);
  edr_local_evidence_cache_get_status(&before); assert(before.maintenance_runs==1u);
  for (unsigned turn=0;turn<16u;++turn) {
    s_test_monotonic_ns+=UINT64_C(1000000); edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&before);
  pressure_continuation_phase("slow_activation_begin",0u,phase_started);
  retention_main_read_delay_ms=2u; retention_main_read_high_resolution=1;
  retention_high_resolution_reads=retention_read_delay_max_ns=0u; retention_read_delay_min_ns=UINT64_MAX;
  s_test_monotonic_ns+=UINT64_C(60000000000);
  for (unsigned turn=0;turn<40u;++turn) {
    s_test_monotonic_ns+=UINT64_C(1000000); edr_local_evidence_cache_poll_maintenance();
    pressure_continuation_phase("slow_poll_done",turn+1u,phase_started);
  }
  pressure_continuation_phase("slow_status_begin",0u,phase_started);
  edr_local_evidence_cache_get_status(&after);
  pressure_continuation_phase("slow_status_done",0u,phase_started);
  assert(after.maintenance_runs==before.maintenance_runs+9u &&
      after.retention_groups_held-before.retention_groups_held<4200u);
  assert(after.retention_groups_retired==0u && after.retention_clock_valid);
  retention_main_read_delay_ms=0u;
  for (unsigned turn=0;turn<100u;++turn) {
    s_test_monotonic_ns+=UINT64_C(1000000);
    assert(edr_local_evidence_cache_record_alert_context(record,&facts)<0);
    edr_local_evidence_cache_poll_maintenance();
  }
  edr_local_evidence_cache_get_status(&before); assert(before.maintenance_runs==after.maintenance_runs);
  pressure_continuation_phase("slow_hot_refusals_done",0u,phase_started);
  retention_main_read_delay_ms=2u;
  s_test_monotonic_ns+=UINT64_C(60000000000);
  for (unsigned turn=0;turn<3u;++turn) {
    s_test_monotonic_ns+=UINT64_C(1000000); edr_local_evidence_cache_poll_maintenance();
  }
  pressure_continuation_phase("slow_resumed_status_begin",0u,phase_started);
  edr_local_evidence_cache_get_status(&before); assert(before.maintenance_runs>after.maintenance_runs);
  pressure_continuation_phase("slow_resumed_status_done",0u,phase_started);
  assert(before.retention_groups_retired==0u && before.retention_clock_valid);
  assert(retention_high_resolution_reads>0u && retention_read_delay_min_ns>=UINT64_C(2000000));
  printf("pressure_slow_reader activation_turns=9 unfinished_held=%llu hot_refusals=100 extra_runs=0 resumes_after_60s=1 reads=%llu min_ns=%llu max_ns=%llu\n",
      (unsigned long long)after.retention_groups_held,(unsigned long long)retention_high_resolution_reads,
      (unsigned long long)retention_read_delay_min_ns,(unsigned long long)retention_read_delay_max_ns);
  pressure_continuation_phase("slow_done",0u,phase_started);
  retention_main_read_delay_ms=0u; retention_main_read_high_resolution=0;
  edr_local_evidence_cache_test_force_original_memory_trim(0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  parent_fixture_owner_hash(db,protected_pid,after_hash); assert(!strcmp(before_hash,after_hash));
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==4200);
  parent_pressure_query(&protected_query,"pressure_full_after_slow_reader",1);
  assert(sqlite3_close(db)==SQLITE_OK); edr_local_evidence_cache_close();
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  s_test_monotonic_ns = UINT64_C(1000000000); cleanup_test_sqlite_path(path); free(record); free(anchor);
  pressure_continuation_phase("end",0u,phase_started);
  retention_delegate_reset(0);
  memset(&pressure_continuation_process_begin,0,sizeof(pressure_continuation_process_begin));
}

/* The pre-floor 121-second counterexample is preserved in the private baseline
 * artifact. This regression accepts only the new contract: pressure cannot
 * retire the exact owner until selected-hours of active cache time pass. */
static void test_alert_parent_context_pressure_counterfactual(int preserve) {
  const int64_t now = INT64_C(1700000000000000000);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  for (int pressure = 0; pressure <= 1; ++pressure) {
    char seed[512], path[512], candidate[160]; sqlite3 *db = NULL;
    EdrEvidenceCacheStatus before, protected, after;
    EdrBehaviorRecord *record = calloc(1u, sizeof(*record));
    EdrBehaviorRecord *prior = calloc(1u, sizeof(*prior)); assert(record && prior);
    assert(make_test_sqlite_path(seed, sizeof(seed)) == 0);
    int n = snprintf(path, sizeof(path), "%s-parent-%s.db", seed, pressure ? "pressure" : "control");
    assert(n > 0 && (size_t)n < sizeof(path) && rename(seed, path) == 0);
    s_test_monotonic_ns = UINT64_C(1000000000);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    edr_local_evidence_cache_test_set_now_unix_ns(now);
    assert(edr_local_evidence_cache_open_with_policy(path, pressure ? 1u : 16u, 72u, 72u) == 0);
    init_record(record, EDR_EVENT_PROCESS_CREATE);
    strcpy(record->endpoint_id, "synthetic-pressure-endpoint");
    strcpy(record->tenant_id, "synthetic-pressure-tenant");
    strcpy(record->event_id, "same-selected-parent-source");
    record->pid = 98102u; record->ppid = 98101u;
    record->parent_pid_state = EDR_PARENT_PID_KNOWN;
    record->process_start_key = 12002u;
    record->process_creation_filetime_100ns = test_unix_ns_to_filetime((uint64_t)(now - INT64_C(6000000000)));
    record->parent_process_start_key = 12001u;
    record->parent_process_creation_filetime_100ns = record->process_creation_filetime_100ns - UINT64_C(20000000);
    record->event_time_ns = now;
    strcpy(record->process_name, "ordinary-child.exe");
    strcpy(record->exe_path, "C:/synthetic/ordinary-child.exe");
    strcpy(record->cmdline, "ordinary-child.exe --synthetic-safe");
    strcpy(record->parent_name, "pressure-parent.exe");
    strcpy(record->parent_path, "C:/synthetic/pressure-parent.exe");
    strcpy(record->parent_cmdline, "pressure-parent.exe --synthetic-retained");
    strcpy(record->parent_resolution_source, "live_parent_generation");
    strcpy(record->parent_resolution_status, "RESOLVED");
    edr_behavior_bind_parent_context(record);
    *prior = *record; prior->event_time_ns -= INT64_C(1000000000);
    strcpy(prior->event_id, "same-selected-parent-prior-context");
    assert(!edr_local_evidence_cache_is_candidate(prior));
    edr_local_evidence_cache_record_behavior(prior);
    EdrCommandFacts facts = {record->cmdline, record->parent_cmdline};
    assert(edr_local_evidence_cache_record_alert_context(record, &facts) == 0);
    sqlite_candidate_id_for_source_event(path, record->event_id, candidate, sizeof(candidate));
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2 AND retention_value_reason='causal_context'") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 1);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 1);
    assert(compact_scalar(db, "SELECT alert_context_protect_until_active_ms FROM p0_candidates WHERE retention_value_class=2") ==
        compact_scalar(db, "SELECT value FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_active_ms'") + INT64_C(72)*3600000);
    EdrParentContextQuery query = {record->tenant_id, record->endpoint_id, record->event_id,
        record->pid, record->process_start_key, record->process_creation_filetime_100ns,
        now - INT64_C(1000000000), now + INT64_C(1000000000),
        now / 1000000LL + 30000LL, EDR_PARENT_CONTEXT_FIELD_NAME};
    parent_pressure_query(&query, pressure ? "pressure_before" : "control_before", 1);
    edr_local_evidence_cache_get_status(&before);
    retention_group_fixture(db, "protected-legacy-occupancy", 0, now, now, now + 1);
    compact_exec(db, "UPDATE artifacts SET manifest_json=printf('%02097152d',1) WHERE candidate_id='protected-legacy-occupancy';"
                     "PRAGMA wal_checkpoint(TRUNCATE);");
    assert(compact_scalar(db, "SELECT page_count*page_size FROM pragma_page_count,pragma_page_size") > 1048576);
    /* Both source time and post window remain unchanged while real pressure
     * maintenance runs. Merely querying does not consume a snapshot. */
    for (unsigned pass = 0; pass < 4u; ++pass) retention_poll();
    edr_local_evidence_cache_get_status(&protected);
    assert(protected.maintenance_runs > before.maintenance_runs);
    assert(protected.retention_groups_retired == before.retention_groups_retired);
    parent_pressure_query(&query, pressure ? "pressure_post_window_protected" : "control_post_window_protected", 1);
    edr_local_evidence_cache_test_set_now_unix_ns(now + INT64_C(121000000000));
    edr_local_evidence_cache_test_set_retention_monotonic_ms(122000);
    query.expires_unix_ms = (now + INT64_C(121000000000)) / 1000000LL + 30000LL;
    for (unsigned pass = 0; pass < 16u; ++pass) retention_poll();
    edr_local_evidence_cache_get_status(&after);
    assert(after.maintenance_runs > protected.maintenance_runs);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='protected-legacy-occupancy'") == 1);
    assert(compact_scalar(db, "SELECT COALESCE(SUM(value),0) FROM metrics WHERE metric_name='local_retention_v1_expired_groups'") == 0);
    assert(after.retention_groups_retired == before.retention_groups_retired);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 1);
    parent_pressure_query(&query, pressure ? "pressure_121s_floor_protected" : "control_121s_floor_protected", 1);
    if (pressure) {
      *prior = *record;
      strcpy(prior->event_id, "floor-full-new-context-refused");
      prior->pid++; prior->process_start_key++;
      prior->process_creation_filetime_100ns++;
      edr_behavior_bind_parent_context(prior);
      assert(edr_local_evidence_cache_record_alert_context(prior, &facts) < 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 1);
      parent_pressure_query(&query, "pressure_refusal_preserves_first_owner", 1);
    }
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000 + INT64_C(72)*3600000 - 1);
    for (unsigned pass = 0; pass < 2u; ++pass) retention_poll();
    parent_pressure_query(&query, pressure ? "pressure_H_minus_1ms" : "control_H_minus_1ms", 1);
    /* This is a controlled active clock, not a wall-clock soak. Keep event
     * age at 121s so only pressure, rather than ordinary expiry, can retire. */
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000 + INT64_C(72)*3600000 + 1000);
    for (unsigned pass = 0; pass < 16u; ++pass) retention_poll();
    edr_local_evidence_cache_get_status(&after);
    if (pressure) {
      assert(after.retention_groups_retired == before.retention_groups_retired + 1u);
      assert(after.db_capacity_evicted > before.db_capacity_evicted);
      assert(after.db_retention_evicted == before.db_retention_evicted);
      assert(compact_scalar(db, "SELECT value FROM metrics WHERE metric_name='local_retention_v1_capacity_groups'") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 1);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM context_facts") == 0);
      parent_pressure_query(&query, "pressure_after_retirement", 0);
    } else {
      assert(after.retention_groups_retired == before.retention_groups_retired);
      assert(after.db_capacity_evicted == before.db_capacity_evicted);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 2);
      parent_pressure_query(&query, "control_same_source_same_age", 1);
    }
    printf("parent_pressure_counterfactual pressure=%d budget_mb=%u protected_age_s=121 after_floor_s=259201 selected_hours=72 retired_groups=%llu capacity_rows=%llu db=%s candidate=%s preserved=%d\n",
        pressure, pressure ? 1u : 16u,
        (unsigned long long)(after.retention_groups_retired - before.retention_groups_retired),
        (unsigned long long)(after.db_capacity_evicted - before.db_capacity_evicted), path, candidate, preserve);
    assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
    if (!preserve) cleanup_test_sqlite_path(path);
    free(prior); free(record);
  }
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  s_test_monotonic_ns = UINT64_C(1000000000);
}

static void test_alert_parent_context_refusal_and_unresolved(void) {
  char path[512], output[2048];
  EdrBehaviorRecord *record = calloc(1u, sizeof(*record)); assert(record);
  int64_t now = (int64_t)time(NULL) * INT64_C(1000000000);
  init_record(record, EDR_EVENT_PROCESS_CREATE);
  strcpy(record->endpoint_id, "ep-parent-refusal"); strcpy(record->tenant_id, "tenant-parent-refusal");
  record->pid = 98001u; record->process_start_key = 123u;
  record->process_creation_filetime_100ns = test_unix_ns_to_filetime((uint64_t)now);
  record->event_time_ns = now;
  strcpy(record->process_name, "ordinary-child.exe");
  strcpy(record->cmdline, "ordinary-child.exe --safe");
  assert(make_test_sqlite_path(path, sizeof(path)) == 0); cleanup_test_sqlite_path(path);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  strcpy(record->event_id, "parent-commit-refusal");
  EdrEvidenceCacheStatus before, after;
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  assert(edr_local_evidence_cache_record_alert_context(record, NULL) < 0);
  edr_local_evidence_cache_get_status(&after);
  assert(after.candidate_rejected == before.candidate_rejected + 1u);
  assert(after.context_facts_written == before.context_facts_written);
  assert(sqlite_table_count(path, "context_facts") == 0u);
  assert(sqlite_table_count(path, "p0_candidates") == 0u);
  test_setenv("EDR_STORAGE_MIN_FREE_MB", "1073741824");
  strcpy(record->event_id, "parent-capacity-refusal");
  assert(edr_local_evidence_cache_record_alert_context(record, NULL) < 0);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  edr_local_evidence_cache_get_status(&before);
  assert(before.candidate_rejected == after.candidate_rejected + 1u);
  assert(sqlite_table_count(path, "p0_candidates") == 0u);
  const uint8_t states[] = {EDR_PARENT_PID_UNKNOWN, EDR_PARENT_PID_EXPLICIT_ZERO,
      EDR_PARENT_PID_INVALID, EDR_PARENT_PID_CONFLICT};
  for (unsigned i = 0; i < sizeof(states) / sizeof(states[0]); ++i) {
    snprintf(record->event_id, sizeof(record->event_id), "unresolved-parent-%u", i);
    record->parent_pid_state = states[i];
    record->ppid = states[i] == EDR_PARENT_PID_UNKNOWN || states[i] == EDR_PARENT_PID_EXPLICIT_ZERO ? 0u : 98000u;
    strcpy(record->parent_name, "UNPROVED-NAME-MUST-NOT-LEAK");
    strcpy(record->parent_path, "UNPROVED-PATH-MUST-NOT-LEAK");
    strcpy(record->parent_cmdline, "UNPROVED-COMMAND-MUST-NOT-LEAK");
    assert(edr_local_evidence_cache_record_alert_context(record, NULL) == 0);
    EdrParentContextQuery query = {record->tenant_id, record->endpoint_id, record->event_id,
        record->pid, record->process_start_key, record->process_creation_filetime_100ns,
        now - 1000000000LL, now + 1000000000LL, (int64_t)time(NULL) * 1000LL + 60000LL, 7u};
    assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == 0);
    cJSON *answer = cJSON_Parse(output);
    assert(cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(answer, "parent")));
    assert(cJSON_GetObjectItemCaseSensitive(answer, "parent_pid_state")->valuedouble == states[i]);
    assert(!strstr(output, "UNPROVED"));
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(answer, "availability_reason")->valuestring,
        states[i] == EDR_PARENT_PID_CONFLICT ? "parent_conflict" : "parent_unresolved"));
    cJSON_Delete(answer);
  }
  record->ppid = 98000u; record->parent_pid_state = EDR_PARENT_PID_KNOWN;
  record->parent_process_start_key = 122u;
  record->parent_process_creation_filetime_100ns = record->process_creation_filetime_100ns - 10000000u;
  strcpy(record->parent_resolution_source, "live_parent_generation");
  strcpy(record->parent_resolution_status, "RESOLVED");
  strcpy(record->parent_name, "retained-original.exe");
  strcpy(record->parent_path, "C:/retained-original.exe");
  record->parent_cmdline[0] = 0;
  strcpy(record->event_id, "parent-command-not-collected");
  edr_behavior_bind_parent_context(record);
  assert(edr_local_evidence_cache_record_alert_context(record, NULL) == 0);
  EdrParentContextQuery missing = {record->tenant_id, record->endpoint_id, record->event_id,
      record->pid, record->process_start_key, record->process_creation_filetime_100ns,
      now - 1000000000LL, now + 1000000000LL, (int64_t)time(NULL) * 1000LL + 60000LL, 7u};
  assert(edr_local_evidence_cache_query_parent_context_json(&missing, output, sizeof(output)) == 0);
  cJSON *missing_result = cJSON_Parse(output), *missing_parent = cJSON_GetObjectItemCaseSensitive(missing_result, "parent");
  assert(cJSON_IsObject(missing_parent));
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(missing_result, "availability_reason")->valuestring, "available"));
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(missing_parent, "cmdline_quality")->valuestring, "missing"));
  assert(!cJSON_GetObjectItemCaseSensitive(missing_parent, "cmdline")->valuestring[0]);
  cJSON_Delete(missing_result);
  strcpy(record->parent_cmdline, "retained-original.exe --original-tail");
  strcpy(record->event_id, "original-parent-command");
  edr_behavior_bind_parent_context(record);
  assert(edr_local_evidence_cache_record_alert_context(record, NULL) == 0);
  strcpy(record->event_id, "different-parent-command-prefix");
  strcpy(record->parent_cmdline, "DIFFERENT_PREFIX");
  edr_behavior_mark_source_truncated(record, "source.parent_cmdline");
  assert(edr_local_evidence_cache_record_alert_context(record, NULL) == 0);
  EdrParentContextQuery partial = {record->tenant_id, record->endpoint_id, record->event_id,
      record->pid, record->process_start_key, record->process_creation_filetime_100ns,
      now - 1000000000LL, now + 1000000000LL, (int64_t)time(NULL) * 1000LL + 60000LL, 7u};
  assert(edr_local_evidence_cache_query_parent_context_json(&partial, output, sizeof(output)) == 0);
  cJSON *partial_result = cJSON_Parse(output);
  cJSON *partial_parent = cJSON_GetObjectItemCaseSensitive(partial_result, "parent");
  assert(cJSON_IsObject(partial_parent));
  assert(!strcmp(cJSON_GetObjectItemCaseSensitive(partial_parent, "cmdline_quality")->valuestring, "truncated"));
  assert(!cJSON_GetObjectItemCaseSensitive(partial_parent, "cmdline")->valuestring[0]);
  assert(!strstr(output, "original-tail")); cJSON_Delete(partial_result);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "UPDATE context_facts SET manifest_template_json=replace(manifest_template_json,'edr.local-alert-parent-context.v1','edr.local-alert-parent-context.v9');");
  sqlite3_close(db);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  EdrParentContextQuery query = {record->tenant_id, record->endpoint_id, record->event_id,
      record->pid, record->process_start_key, record->process_creation_filetime_100ns,
      now - 1000000000LL, now + 1000000000LL, (int64_t)time(NULL) * 1000LL + 60000LL, 1u};
  assert(edr_local_evidence_cache_query_parent_context_json(&query, output, sizeof(output)) == EDR_PARENT_CONTEXT_ERROR_INTEGRITY);
  edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path); free(record);
}
/* Health is a read-only view of configured DB/WAL pressure, not a new
 * admission rule or proof that protected inventory can be reclaimed. */
static void test_capacity_health_snapshot_preserves_readable_owners(void) {
  const uint64_t limit = UINT64_C(128) * 1024u * 1024u;
  const char *capacity_error = "evidence cache DB/WAL over configured capacity; retained data remains readable";
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], before_hash[65], after_hash[65]; sqlite3 *db = NULL;
  EdrBehaviorRecord *record = calloc(1u, sizeof(*record)); assert(record);
  EdrEvidenceCacheStatus normal, exact, over, recovered, wal, original_error;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  fprintf(stderr, "capacity_health_fixture synthetic_db=%s limit_bytes=%llu\n", path, (unsigned long long)limit); fflush(stderr);
  s_test_pressure = false;
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path, 128u, 24u, 72u) == 0);
  edr_local_evidence_cache_get_status(&normal);
  assert(normal.db_open && !normal.pressure_active && !normal.last_error[0]);
  s_test_pressure = true;
  edr_local_evidence_cache_get_status(&normal); assert(normal.pressure_active);
  s_test_pressure = false;
  edr_local_evidence_cache_get_status(&normal); assert(!normal.pressure_active);
  init_floor_parent(record, now);
  EdrCommandFacts facts = {record->cmdline, record->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(record, &facts) == 0);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,pid,cmdline,created_ns,context_post_until_ns) "
      "VALUES('legacy-health-owner','legacy-health-endpoint','legacy-health-tenant',9000000000000000100,17,'public legacy owner',9000000000000000100,1);"
      "CREATE TABLE health_bulk(payload BLOB);INSERT INTO health_bulk VALUES(zeroblob(132120576));");
  parent_fixture_owner_hash(db, record->pid, before_hash);
  sqlite_fill_exact_capacity_target(path, limit);
  edr_local_evidence_cache_get_status(&exact);
  assert(exact.db_bytes == limit && exact.wal_bytes == 0u);
  assert(exact.db_utilization_bps == 10000u && !exact.pressure_active && !exact.last_error[0]);
  compact_exec(db, "CREATE TABLE health_extra_0(x);CREATE TABLE health_extra_1(x);PRAGMA wal_checkpoint(TRUNCATE);");
  edr_local_evidence_cache_get_status(&over);
  assert(over.db_bytes == limit + 8192u && over.wal_bytes == 0u);
  assert(over.db_utilization_bps == 10000u && over.pressure_active && over.db_open);
  assert(!strcmp(over.last_error, capacity_error));
  assert(over.db_budget_dropped == exact.db_budget_dropped);
  assert(over.records_dropped == exact.records_dropped);
  EdrParentContextQuery query = floor_query(record, now);
  parent_pressure_query(&query, "capacity_health_main_over", 1);
  parent_fixture_owner_hash(db, record->pid, after_hash); assert(!strcmp(before_hash, after_hash));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='legacy-health-owner' AND retention_policy_version=0 AND pid=17 AND cmdline='public legacy owner'") == 1);
  char health[32768]; edr_local_evidence_cache_status_json(health, sizeof(health));
  assert(strstr(health, "\"pressure_active\":true") && strstr(health, capacity_error));
  compact_exec(db, "DROP TABLE health_extra_0;DROP TABLE health_extra_1;PRAGMA incremental_vacuum;PRAGMA wal_checkpoint(TRUNCATE);");
  edr_local_evidence_cache_get_status(&recovered);
  assert(recovered.db_bytes == limit && recovered.wal_bytes == 0u);
  assert(!recovered.pressure_active && !recovered.last_error[0]);
  compact_exec(db, "UPDATE capacity_boundary_fixture SET payload=CAST(substr(payload,1,2499)||x'01' AS BLOB) WHERE rowid=1;");
  edr_local_evidence_cache_get_status(&wal);
  assert(wal.db_bytes == limit && wal.wal_bytes > 0u && wal.pressure_active);
  assert(!strcmp(wal.last_error, capacity_error));
  parent_pressure_query(&query, "capacity_health_wal_over", 1);
  compact_exec(db, "PRAGMA wal_checkpoint(TRUNCATE);");
  edr_local_evidence_cache_get_status(&recovered);
  assert(recovered.db_bytes == limit && recovered.wal_bytes == 0u);
  assert(!recovered.pressure_active && !recovered.last_error[0]);
  compact_exec(db, "CREATE TABLE health_extra_0(x);CREATE TABLE health_extra_1(x);PRAGMA wal_checkpoint(TRUNCATE);");
  EdrBehaviorRecord *incoming = malloc(sizeof(*incoming)); assert(incoming); *incoming = *record;
  incoming->pid++; incoming->process_start_key++; incoming->process_creation_filetime_100ns++;
  strcpy(incoming->event_id, "capacity-health-new-refused"); edr_behavior_bind_parent_context(incoming);
  assert(edr_local_evidence_cache_record_alert_context(incoming, &facts) < 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE pid=99103") == 0);
  assert(edr_local_evidence_cache_record_command_result("", "test", "failed", 0, 1, "", "") == EDR_EVIDENCE_COMMAND_RESULT_INVALID);
  edr_local_evidence_cache_get_status(&original_error);
  assert(original_error.pressure_active && original_error.db_open);
  assert(!strcmp(original_error.last_error, "command result identity missing"));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM command_results") == 0);
  compact_exec(db, "DROP TABLE health_extra_0;DROP TABLE health_extra_1;PRAGMA incremental_vacuum;PRAGMA wal_checkpoint(TRUNCATE);");
  edr_local_evidence_cache_get_status(&recovered);
  assert(recovered.db_bytes == limit && recovered.wal_bytes == 0u && !recovered.pressure_active);
  assert(!strcmp(recovered.last_error, original_error.last_error));
  parent_pressure_query(&query, "capacity_health_recovered", 1);
  parent_fixture_owner_hash(db, record->pid, after_hash); assert(!strcmp(before_hash, after_hash));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='legacy-health-owner' AND retention_policy_version=0 AND pid=17 AND cmdline='public legacy owner'") == 1);
  printf("capacity_health_snapshot exact_bytes=%llu over_bytes=%llu exact_bps=%u over_bps=%u wal_bytes=%llu old_owner_unchanged=1 query_readable=1 original_error_preserved=1 recovered=1\n",
      (unsigned long long)exact.db_bytes, (unsigned long long)over.db_bytes,
      exact.db_utilization_bps, over.db_utilization_bps, (unsigned long long)wal.wal_bytes);
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  cleanup_test_sqlite_path(path); free(record); free(incoming);
}


/* The same public legacy rows as the Windows near-size fixture, at a smaller
 * logical page budget. No real endpoint data or upload consumer is used. */
static const char startup_public_legacy_sql[] = "CREATE TABLE process_cache (endpoint_id TEXT NOT NULL,tenant_id TEXT,pid INTEGER NOT NULL,ppid INTEGER,name TEXT,path TEXT,cmdline TEXT,parent_name TEXT,parent_path TEXT,first_seen_ns INTEGER,last_seen_ns INTEGER,PRIMARY KEY(endpoint_id,pid));CREATE TABLE p0_candidates (id INTEGER PRIMARY KEY AUTOINCREMENT,candidate_id TEXT UNIQUE,endpoint_id TEXT,tenant_id TEXT,event_time_ns INTEGER,type INTEGER,pid INTEGER,ppid INTEGER,process_name TEXT,exe_path TEXT,cmdline TEXT,file_path TEXT,dns_query TEXT,net_dst TEXT,net_dport INTEGER,reg_key_path TEXT,reg_value_name TEXT,reg_op TEXT,detection_context TEXT,context_pre_count INTEGER,context_post_until_ns INTEGER,created_ns INTEGER);CREATE TABLE artifacts (artifact_id TEXT PRIMARY KEY,endpoint_id TEXT,tenant_id TEXT,candidate_id TEXT,artifact_type TEXT,path TEXT,sha256 TEXT,manifest_json TEXT,created_ns INTEGER,upload_status TEXT,minio_key TEXT);INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES('legacy-a:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','ep-legacy-context','tenant','legacy-a','post_context','','','{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-a\",\"event_time_ns\":9007199254740993,\"source_event_id\":\"legacy-source\",\"source_completeness\":\"COMPLETE\"}',9000000000000000100,'local_manifest','');INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES('legacy-b:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','ep-legacy-context','tenant','legacy-b','post_context','','','{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-b\",\"source_event_id\":\"legacy-source\",\"source_completeness\":\"CORRELATION_MISSING\"}',9000000000000000101,'local_manifest','');INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key) VALUES('legacy-c:post_context:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa','ep-legacy-context','tenant','legacy-c','post_context','','','{\"schema\":\"p0_post_context_event.v1\",\"candidate_id\":\"legacy-c\",\"event_time_ns\":9007199254740993,\"source_event_id\":\"legacy-source\",\"source_completeness\":\"COMPLETE\"}',9000000000000000102,'local_manifest','');INSERT INTO process_cache VALUES('ep-legacy-context','tenant',74501,74500,'synthetic-child.exe','C:/synthetic/child.exe','synthetic-child.exe --public','synthetic-parent.exe','C:/synthetic/parent.exe',9000000000000000100,9000000000000000100);INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,type,pid,ppid,process_name,exe_path,cmdline,context_post_until_ns,created_ns) VALUES('legacy-a','ep-legacy-context','tenant',9000000000000000100,1,74501,74500,'synthetic-child.exe','C:/synthetic/child.exe','synthetic-child.exe --public',9000000000000000100,9000000000000000100),('legacy-b','ep-legacy-context','tenant',9000000000000000100,1,74501,74500,'synthetic-child.exe','C:/synthetic/child.exe','synthetic-child.exe --public',9000000000000000100,9000000000000000100),('legacy-c','ep-legacy-context','tenant',9000000000000000100,1,74501,74500,'synthetic-child.exe','C:/synthetic/child.exe','synthetic-child.exe --public',9000000000000000100,9000000000000000100);UPDATE artifacts SET created_ns=9000000000000000100;";

static void startup_preserve_legacy(sqlite3 *db, int snapshot) {
  static const char process_cols[]="endpoint_id,tenant_id,pid,ppid,name,path,cmdline,parent_name,parent_path,first_seen_ns,last_seen_ns";
  static const char candidate_cols[]="id,candidate_id,endpoint_id,tenant_id,event_time_ns,type,pid,ppid,process_name,exe_path,cmdline,file_path,dns_query,net_dst,net_dport,reg_key_path,reg_value_name,reg_op,detection_context,context_pre_count,context_post_until_ns,created_ns";
  char sql[4096];
  if(snapshot) {
    snprintf(sql,sizeof(sql),"CREATE TEMP TABLE startup_expected_process AS SELECT %s FROM process_cache;CREATE TEMP TABLE startup_expected_candidate AS SELECT %s FROM p0_candidates;CREATE TEMP TABLE startup_expected_artifact AS SELECT * FROM artifacts;",process_cols,candidate_cols);
    compact_exec(db,sql); return;
  }
  snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM (SELECT * FROM startup_expected_process EXCEPT SELECT %s FROM process_cache)",process_cols);
  assert(compact_scalar(db,sql)==0 && compact_scalar(db,"SELECT COUNT(*) FROM process_cache")==1);
  snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM (SELECT * FROM startup_expected_candidate EXCEPT SELECT %s FROM p0_candidates)",candidate_cols);
  assert(compact_scalar(db,sql)==0 && compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==3);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT * FROM startup_expected_artifact EXCEPT SELECT artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,manifest_json,created_ns,upload_status,minio_key FROM artifacts)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_type='post_context'")==3);
}

static void startup_fill_pages(sqlite3 *db, sqlite3_int64 target) {
  sqlite3_int64 size=compact_scalar(db,"PRAGMA page_size");
  sqlite3_int64 free_pages=compact_scalar(db,"PRAGMA freelist_count");
  fprintf(stderr,"startup_padding target=%lld before_pages=%lld free_pages=%lld\n",
      (long long)target,(long long)compact_scalar(db,"PRAGMA page_count"),(long long)free_pages);
  /* A cooperative runtime slice need not shrink every freed fixture page.
   * Normalize only this synthetic padding setup before filling it again;
   * the resulting exact page ceiling and zero-freelist assertions stay intact. */
  if (free_pages) compact_exec(db,"PRAGMA incremental_vacuum;");
  compact_exec(db,"CREATE TABLE startup_padding(payload BLOB);");
  sqlite3_int64 pages=compact_scalar(db,"PRAGMA page_count"); assert(target>pages+8);
  if(target>4096) {
    /* Reuse the public Windows fixture's pointer-map-aware padding strategy.
     * An exact engine cap prevents the padding itself from overshooting. */
    sqlite3_int64 prior=compact_scalar(db,"PRAGMA max_page_count"),remain=target-pages;
    char cap[128];snprintf(cap,sizeof(cap),"PRAGMA max_page_count=%lld;",(long long)target);compact_exec(db,cap);
    sqlite3_stmt *bulk=NULL;assert(remain>128 && size==4096);
    assert(sqlite3_prepare_v2(db,"INSERT INTO startup_padding VALUES(zeroblob(?))",-1,&bulk,NULL)==SQLITE_OK);
    assert(sqlite3_bind_int64(bulk,1,(remain-remain/800-32)*4092)==SQLITE_OK);
    assert(sqlite3_step(bulk)==SQLITE_DONE);sqlite3_finalize(bulk);
    for(unsigned turn=0;compact_scalar(db,"PRAGMA page_count")<target && turn<256;turn++) {
      sqlite3_int64 before=compact_scalar(db,"PRAGMA page_count");int advanced=0;
      const int amounts[]={-1,512,2048,4092,8192};
      for(unsigned i=0;i<5;i++) {
        char statement[160];compact_exec(db,"BEGIN IMMEDIATE;");
        if(amounts[i]<0)snprintf(statement,sizeof(statement),"CREATE TABLE startup_padding_large_%u(x);",turn);
        else snprintf(statement,sizeof(statement),"INSERT INTO startup_padding VALUES(zeroblob(%d));",amounts[i]);
        int rc=sqlite3_exec(db,statement,NULL,NULL,NULL);
        if(rc==SQLITE_OK) {
          sqlite3_int64 after=compact_scalar(db,"PRAGMA page_count");
          if(before<after && after<=target){compact_exec(db,"COMMIT;");advanced=1;break;}
        } else assert(rc==SQLITE_FULL);
        if(!sqlite3_get_autocommit(db))compact_exec(db,"ROLLBACK;");
      }
      assert(advanced);
    }
    assert(compact_scalar(db,"PRAGMA page_count")==target && compact_scalar(db,"PRAGMA freelist_count")==0);
    snprintf(cap,sizeof(cap),"PRAGMA max_page_count=%lld;",(long long)prior);compact_exec(db,cap);
    return;
  }
  sqlite3_stmt *st=NULL;
  assert(sqlite3_prepare_v2(db,"INSERT INTO startup_padding VALUES(zeroblob(?))",-1,&st,NULL)==SQLITE_OK);
  assert(sqlite3_bind_int64(st,1,(target-pages-8)*size)==SQLITE_OK);
  assert(sqlite3_step(st)==SQLITE_DONE); sqlite3_finalize(st);
  for(unsigned i=0;compact_scalar(db,"PRAGMA page_count")<target && i<32u;i++) {
    char sql[128];snprintf(sql,sizeof(sql),"CREATE TABLE startup_padding_page_%u(x);",i);compact_exec(db,sql);
  }
  compact_exec(db,"PRAGMA wal_checkpoint(TRUNCATE);");
  assert(compact_scalar(db,"PRAGMA page_count")==target && compact_scalar(db,"PRAGMA freelist_count")==0);
}

static void startup_retirement_preserved(sqlite3 *db, const EdrBehaviorRecord *record,
                                         const char *expected_hash, const EdrParentContextQuery *query,
                                         const char *phase) {
  char actual[65];
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='unclassified-owner' AND retention_policy_version=0 AND local_retention_state='retained'")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE artifact_id='unclassified-payload' AND manifest_json='public frozen bytes' AND upload_status='pending'")==1);
  parent_fixture_owner_hash(db,record->pid,actual);assert(!strcmp(expected_hash,actual));
  parent_pressure_query(query,phase,1);
}

/* At a full compatible store the retained -> retirement_eligible update can
 * cross SQLite's local-payload boundary before the same transaction deletes
 * that group. Startup DDL's page ceiling must not become the runtime pager
 * ceiling for this temporary allocation. Physical reclamation may finish in
 * the next owner turn when checkpoint I/O consumes the cooperative slice. */
static void test_startup_retirement_transient_page(unsigned checkpoint_ms) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512],before[65],sql[128];sqlite3 *db=NULL;
  EdrEvidenceCacheStatus status;
  EdrBehaviorRecord *protected=calloc(1,sizeof(*protected));assert(protected);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,72u)==0);
  init_floor_parent(protected,now);
  EdrCommandFacts facts={protected->cmdline,protected->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(protected,&facts)==0);
  edr_local_evidence_cache_close();assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,
      "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,context_post_until_ns,retention_policy_version,retention_value_class,retention_value_reason,cmdline) "
      "VALUES('expired','failure-endpoint','failure-tenant',1,1,1,1,1,'recent_detail',printf('%03950d',1));"
      "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
      "VALUES('expired:p0_context_bundle:candidate','failure-endpoint','failure-tenant','expired','p0_context_bundle','{}',1,'local_manifest','');"
      "INSERT INTO p0_candidates(candidate_id,retention_policy_version) VALUES('unclassified-owner',0);"
      "INSERT INTO artifacts(artifact_id,artifact_type,manifest_json,upload_status) VALUES('unclassified-payload','unknown-v1','public frozen bytes','pending');");
  parent_fixture_owner_hash(db,protected->pid,before);
  startup_fill_pages(db,256);
  sqlite3_int64 prior=compact_scalar(db,"PRAGMA max_page_count");
  assert(compact_scalar(db,"PRAGMA max_page_count=256")==256);
  compact_exec(db,"BEGIN IMMEDIATE;");
  int full=sqlite3_exec(db,"UPDATE p0_candidates SET local_retention_state='retirement_eligible' WHERE candidate_id='expired';",NULL,NULL,NULL);
  assert(full==SQLITE_FULL);
  if(!sqlite3_get_autocommit(db))compact_exec(db,"ROLLBACK;");
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='expired' AND local_retention_state='retained'")==1);
  snprintf(sql,sizeof(sql),"PRAGMA max_page_count=%lld;",(long long)prior);compact_exec(db,sql);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;vfs.zName="startup-retirement-checkpoint";vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  uint64_t syncs_before=retention_delayed_checkpoint_syncs;
  assert(retention_checkpoint_delay_ms==0u);retention_checkpoint_delay_ms=checkpoint_ms;
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,72u)==0);
  retention_checkpoint_delay_ms=0u;
  edr_local_evidence_cache_get_status(&status);
  sqlite3_int64 open_pages=compact_scalar(db,"PRAGMA page_count"),open_free=compact_scalar(db,"PRAGMA freelist_count");
  uint64_t maintenance_runs=status.maintenance_runs;
  uint64_t open_physical_bytes=status.physical_bytes;
  fprintf(stderr,"startup_retirement_transient_page full_probe_rc=%d failures=%llu retired=%llu pages=%lld cause=%s\n",full,
      (unsigned long long)status.retention_failures,(unsigned long long)status.retention_groups_retired,
      (long long)open_pages,status.last_error);
  assert(status.db_open && status.retention_clock_valid && !status.retention_clock_failures);
  assert(status.retention_failures==0 && status.retention_groups_retired==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='expired'")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM artifacts WHERE candidate_id='expired'")==0);
  assert(compact_scalar(db,"SELECT value FROM metrics WHERE minute_unix=0 AND endpoint_id='' AND metric_name='local_retention_v1_expired_groups'")==1);
  /* The unchanged fixture can allocate one transient page. It must already
   * have enough free pages to recover the original budget without retiring
   * another owner. Slow checkpoints (or an earlier natural yield) must cover
   * this deferred branch, not silently exercise only immediate reclamation. */
  assert(open_free>=0 && open_pages<=257 && open_pages-open_free<=256);
  if(checkpoint_ms) assert(open_pages==257 && open_free>0);
  EdrParentContextQuery query=floor_query(protected,now);
  startup_retirement_preserved(db,protected,before,&query,"startup_transient_before_reclaim");
  /* Exactly one ordinary owner turn; no clock jump, retry loop, direct vacuum
   * or larger budget. This fixture has fewer than one 256-page reclaim slice. */
  assert(open_free<=256);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&status);
  assert(status.maintenance_runs==maintenance_runs && status.retention_groups_retired==1);
  assert(!status.retention_failures && !status.physical_refusals && !status.physical_guard_failures);
  assert(compact_scalar(db,"PRAGMA page_count")<=256);
  assert(status.db_bytes+status.wal_bytes<=1024u*1024u && !status.pressure_active);
  fprintf(stderr,"startup_retirement_reclaim checkpoint_ms=%u delayed_syncs=%llu open_pages=%lld open_free=%lld final_pages=%lld polls=1 maintenance_runs=%llu open_physical_bytes=%llu final_physical_bytes=%llu\n",
      checkpoint_ms,(unsigned long long)(retention_delayed_checkpoint_syncs-syncs_before),
      (long long)open_pages,(long long)open_free,(long long)compact_scalar(db,"PRAGMA page_count"),
      (unsigned long long)status.maintenance_runs,(unsigned long long)open_physical_bytes,
      (unsigned long long)status.physical_bytes);
  startup_retirement_preserved(db,protected,before,&query,"startup_transient_floor_preserved");
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,72u)==0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_open && status.retention_clock_valid && !status.retention_failures);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id='expired'")==0);
  assert(compact_scalar(db,"PRAGMA page_count")<=256);
  assert(status.db_bytes+status.wal_bytes<=1024u*1024u);
  startup_retirement_preserved(db,protected,before,&query,"startup_transient_reopen_preserved");
  edr_local_evidence_cache_close();assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);free(protected);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static void test_startup_logical_budget_legacy(int vacuum_mode, int already_over, uint32_t budget_mb) {
  char path[512];sqlite3 *db=NULL;EdrEvidenceCacheStatus status;
  assert(make_test_sqlite_path(path,sizeof(path))==0 && sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,vacuum_mode?"PRAGMA auto_vacuum=INCREMENTAL;":"PRAGMA auto_vacuum=NONE;");
  compact_exec(db,startup_public_legacy_sql);startup_preserve_legacy(db,1);
  sqlite3_int64 budget_pages=(sqlite3_int64)budget_mb*256;
  sqlite3_int64 target=already_over?budget_pages+2:(vacuum_mode?budget_pages-47:budget_pages);
  startup_fill_pages(db,target);
  sqlite3_int64 initial=compact_scalar(db,"PRAGMA page_count");
  fprintf(stderr,"startup_limit_fixture public_only=1 path=%s bytes=%lld\n",path,(long long)(initial*4096));fflush(stderr);
  int rc=edr_local_evidence_cache_open_with_policy(path,budget_mb,72u,72u);
  edr_local_evidence_cache_get_status(&status);
  sqlite3_int64 after=compact_scalar(db,"PRAGMA page_count");
  fprintf(stderr,"startup_limit_legacy mode=%d already_over=%d before_pages=%lld after_pages=%lld open_rc=%d db_open=%u error=%s\n",vacuum_mode,already_over,(long long)initial,(long long)after,rc,status.db_open,status.last_error);fflush(stderr);
  assert(rc<0 && !status.db_open && strstr(status.last_error,"startup unavailable"));
  assert(after<=(already_over?initial:budget_pages));startup_preserve_legacy(db,0);
  /* A failure is explicit and restart-safe, not a claim that the old schema
   * was queryable through this runtime or that all DDL rolled back. */
  assert(edr_local_evidence_cache_open_with_policy(path,budget_mb+1u,72u,72u)==0);
  edr_local_evidence_cache_get_status(&status);assert(status.db_open && status.retention_clock_valid);
  startup_preserve_legacy(db,0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT * FROM startup_expected_artifact EXCEPT SELECT * FROM materialized_artifacts)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE retention_policy_version=0 AND alert_context_protect_until_active_ms=0")==3);
  edr_local_evidence_cache_close();
  /* Fully compatible schemas must remain openable even when an old database
   * already exceeds the new budget. No startup growth, shrink or deletion. */
  sqlite3_int64 recovered=compact_scalar(db,"PRAGMA page_count");
  int reopened=edr_local_evidence_cache_open_with_policy(path,budget_mb,72u,72u);
  edr_local_evidence_cache_get_status(&status);
  fprintf(stderr,"startup_compatible_reopen path=%s recovered_pages=%lld after_pages=%lld rc=%d cause=%s\n",path,(long long)recovered,(long long)compact_scalar(db,"PRAGMA page_count"),reopened,status.last_error);fflush(stderr);
  assert(reopened==0);
  assert(compact_scalar(db,"PRAGMA page_count")<=recovered);
  startup_preserve_legacy(db,0);edr_local_evidence_cache_close();
  assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
}

static void test_startup_logical_budget_compatible_parent(void) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512],before[65],after[65];sqlite3 *db=NULL;
  EdrBehaviorRecord *record=calloc(1,sizeof(*record));assert(record);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,72u)==0);
  init_floor_parent(record,now);EdrCommandFacts facts={record->cmdline,record->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(record,&facts)==0);
  edr_local_evidence_cache_close();assert(sqlite3_open(path,&db)==SQLITE_OK);
  parent_fixture_owner_hash(db,record->pid,before);startup_fill_pages(db,258);
  sqlite3_int64 schema_before=compact_scalar(db,"PRAGMA schema_version");
  for(unsigned i=0;i<2;i++) {
    assert(edr_local_evidence_cache_open_with_policy(path,1u,24u,72u)==0);
    assert(compact_scalar(db,"PRAGMA schema_version")==schema_before);
    EdrEvidenceCacheStatus status;edr_local_evidence_cache_get_status(&status);
    assert(status.db_open && status.pressure_active && status.retention_clock_valid);
    assert(compact_scalar(db,"PRAGMA page_count")==258);
    parent_fixture_owner_hash(db,record->pid,after);assert(!strcmp(before,after));
    EdrParentContextQuery query=floor_query(record,now);parent_pressure_query(&query,"startup_compatible_over",1);
    edr_local_evidence_cache_close();
  }
  assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);free(record);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}


static char *startup_schema_definition(sqlite3 *db,const char *name) {
  sqlite3_stmt *st=NULL;char *copy=NULL;
  assert(sqlite3_prepare_v2(db,"SELECT sql FROM sqlite_schema WHERE name=?",-1,&st,NULL)==SQLITE_OK);
  assert(sqlite3_bind_text(st,1,name,-1,SQLITE_STATIC)==SQLITE_OK);
  assert(sqlite3_step(st)==SQLITE_ROW && sqlite3_column_type(st,0)==SQLITE_TEXT);
  copy=sqlite3_mprintf("%s",sqlite3_column_text(st,0));assert(copy && sqlite3_step(st)==SQLITE_DONE);
  sqlite3_finalize(st);return copy;
}
static int startup_deny_create(void *context,int action,const char *one,const char *two,const char *db,const char *source) {
  (void)context;(void)two;(void)db;(void)source;
  return action==SQLITE_CREATE_TRIGGER && one && !strcmp(one,"context_legacy_ref_retention_delete")?SQLITE_DENY:SQLITE_OK;
}
static void startup_fill_schema_until_full(sqlite3 *db) {
  unsigned serial=0,full=0;char payload[1025];memset(payload,'x',sizeof(payload)-1);payload[1024]=0;
  for(unsigned width=1024;width>=16;width/=4) {
    for(unsigned i=0;i<256;i++) {
      char statement[1280];snprintf(statement,sizeof(statement),"CREATE VIEW startup_full_%u AS SELECT '%.*s';",serial++,(int)width,payload);
      int rc=sqlite3_exec(db,statement,NULL,NULL,NULL);
      if(rc==SQLITE_FULL){full++;break;}
      assert(rc==SQLITE_OK);
      assert(i<255); /* The finite fixture must reach a real engine ceiling. */
    }
  }
  assert(full==4 && sqlite3_get_autocommit(db));
}

static void test_startup_schema_definition_and_rollback(void) {
  char path[512],before_hash[65],after_hash[65];sqlite3 *db=NULL;
  const int64_t now=INT64_C(1700000000000000000);
  EdrBehaviorRecord *record=calloc(1,sizeof(*record));assert(record);
  edr_local_evidence_cache_test_set_now_unix_ns(now);edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(make_test_sqlite_path(path,sizeof(path))==0 && edr_local_evidence_cache_open(path,2u,72u)==0);
  init_floor_parent(record,now);EdrCommandFacts facts={record->cmdline,record->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(record,&facts)==0);edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&db)==SQLITE_OK);parent_fixture_owner_hash(db,record->pid,before_hash);
  const char *names[]={"candidate_retention_v1_insert","candidate_retention_v1_update","context_legacy_ref_retention_delete","context_reference_projection","materialized_artifacts"};
  char *expected[5];for(unsigned i=0;i<5;i++)expected[i]=startup_schema_definition(db,names[i]);
  for(unsigned i=0;i<5;i++) {
    char *drop=sqlite3_mprintf("DROP %s \"%w\";",i<3?"TRIGGER":"VIEW",names[i]);assert(drop);compact_exec(db,drop);sqlite3_free(drop);
    assert(edr_local_evidence_cache_open(path,2u,72u)==0);edr_local_evidence_cache_close();
    char *restored=startup_schema_definition(db,names[i]);assert(!strcmp(expected[i],restored));sqlite3_free(restored);
  }
  /* Same-name old/tampered definitions are replaced, not accepted by presence.
   * Authorizer denial is a real SQLITE_AUTH path, not a successful mock write. */
  compact_exec(db,"DROP TRIGGER context_legacy_ref_retention_delete;CREATE TRIGGER context_legacy_ref_retention_delete BEFORE DELETE ON candidate_context_refs BEGIN SELECT 1;END;");
  char *old=startup_schema_definition(db,names[2]);EdrContextStore store;
  assert(edr_context_store_check_format(&store,db)==0 && sqlite3_set_authorizer(db,startup_deny_create,NULL)==SQLITE_OK);
  assert(edr_context_store_install_retention_guards(&store)<0);
  assert(sqlite3_get_autocommit(db));char *unchanged=startup_schema_definition(db,names[2]);assert(!strcmp(old,unchanged));sqlite3_free(unchanged);
  parent_fixture_owner_hash(db,record->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  assert(sqlite3_set_authorizer(db,NULL,NULL)==SQLITE_OK);
  compact_exec(db,"DROP TRIGGER candidate_retention_v1_insert;CREATE TRIGGER candidate_retention_v1_insert BEFORE INSERT ON p0_candidates BEGIN SELECT 1;END;");
  assert(edr_local_evidence_cache_open(path,2u,72u)==0);
  char *restored=startup_schema_definition(db,names[2]);assert(!strcmp(expected[2],restored));sqlite3_free(restored);sqlite3_free(old);
  assert(sqlite3_exec(db,"INSERT INTO p0_candidates(candidate_id,retention_policy_version)VALUES('invalid-policy',9);",NULL,NULL,NULL)==SQLITE_CONSTRAINT);
  assert(sqlite3_exec(db,"DELETE FROM p0_candidates WHERE alert_context_protect_until_active_ms>0;",NULL,NULL,NULL)==SQLITE_CONSTRAINT);
  EdrParentContextQuery query=floor_query(record,now);parent_pressure_query(&query,"startup_definition_repaired",1);
  parent_fixture_owner_hash(db,record->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  edr_local_evidence_cache_close();
  compact_exec(db,"DROP TRIGGER context_legacy_ref_retention_delete;CREATE TRIGGER context_legacy_ref_retention_delete BEFORE DELETE ON candidate_context_refs BEGIN SELECT 1;END;");
  old=startup_schema_definition(db,names[2]);
  sqlite3_int64 previous_limit=compact_scalar(db,"PRAGMA max_page_count"),pages=compact_scalar(db,"PRAGMA page_count");
  char cap_sql[128];snprintf(cap_sql,sizeof(cap_sql),"PRAGMA max_page_count=%lld;",(long long)pages);compact_exec(db,cap_sql);
  startup_fill_schema_until_full(db);
  assert(edr_context_store_install_retention_guards(&store)<0 && strstr(store.error,"sqlite=13"));
  assert(sqlite3_get_autocommit(db));unchanged=startup_schema_definition(db,names[2]);assert(!strcmp(old,unchanged));sqlite3_free(unchanged);sqlite3_free(old);
  parent_fixture_owner_hash(db,record->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  assert(compact_scalar(db,"PRAGMA page_count")==pages);
  snprintf(cap_sql,sizeof(cap_sql),"PRAGMA max_page_count=%lld;",(long long)previous_limit);compact_exec(db,cap_sql);
  assert(edr_local_evidence_cache_open(path,2u,72u)==0);edr_local_evidence_cache_close();
  restored=startup_schema_definition(db,names[2]);assert(!strcmp(expected[2],restored));sqlite3_free(restored);
  fprintf(stderr,"startup_definition_replacement SQLAUTH_and_SQLFULL_old_definition_preserved=1 owner_hash_unchanged=1 autocommit_restored=1\n");fflush(stderr);
  for(unsigned i=0;i<5;i++)sqlite3_free(expected[i]);
  assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);free(record);
  edr_local_evidence_cache_test_set_now_unix_ns(0);edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static void test_startup_logical_budget_wal_long_reader(void) {
  char path[512],before_hash[65],after_hash[65];sqlite3 *writer=NULL,*reader=NULL;
  const int64_t now=INT64_C(1700000000000000000);
  EdrBehaviorRecord *record=calloc(1,sizeof(*record));assert(record);
  edr_local_evidence_cache_test_set_now_unix_ns(now);edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(make_test_sqlite_path(path,sizeof(path))==0 && edr_local_evidence_cache_open(path,1u,72u)==0);
  init_floor_parent(record,now);EdrCommandFacts facts={record->cmdline,record->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(record,&facts)==0);edr_local_evidence_cache_close();
  assert(sqlite3_open(path,&writer)==SQLITE_OK);startup_fill_pages(writer,258);
  parent_fixture_owner_hash(writer,record->pid,before_hash);
  assert(sqlite3_open_v2(path,&reader,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK);
  compact_exec(reader,"BEGIN;");assert(compact_scalar(reader,"PRAGMA page_count")==258);
  compact_exec(writer,"PRAGMA wal_autocheckpoint=0;CREATE TABLE startup_wal_public(x);INSERT INTO startup_wal_public VALUES(1);");
  for(unsigned i=0;i<32;i++)compact_exec(writer,"UPDATE startup_wal_public SET x=x+1;");
  sqlite3_int64 logical=compact_scalar(writer,"PRAGMA page_count"),version=compact_scalar(writer,"PRAGMA schema_version");
  assert(logical==259 && compact_scalar(writer,"SELECT x FROM startup_wal_public")==33);
  assert(edr_local_evidence_cache_open(path,1u,72u)==0);
  EdrEvidenceCacheStatus status;edr_local_evidence_cache_get_status(&status);
  assert(status.db_open && status.pressure_active && status.wal_bytes>0);
  assert(compact_scalar(writer,"PRAGMA page_count")==logical && compact_scalar(writer,"PRAGMA schema_version")==version);
  assert(compact_scalar(reader,"PRAGMA page_count")==258); /* Original snapshot is intact. */
  EdrParentContextQuery query=floor_query(record,now);parent_pressure_query(&query,"startup_wal_long_reader",1);
  parent_fixture_owner_hash(writer,record->pid,after_hash);assert(!strcmp(before_hash,after_hash));
  edr_local_evidence_cache_close();assert(compact_scalar(writer,"SELECT x FROM startup_wal_public")==33);
  compact_exec(reader,"ROLLBACK;");assert(sqlite3_close(reader)==SQLITE_OK && sqlite3_close(writer)==SQLITE_OK);
  cleanup_test_sqlite_path(path);free(record);
  edr_local_evidence_cache_test_set_now_unix_ns(0);edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

/* 692 already has retention ownership but no active-clock row/guards/column.
 * Reproduce that additive boundary without importing endpoint evidence. */
static void test_startup_preclock_full(int over, int expired_metrics) {
  char path[512], columns[4096]="", sql[8192];
  sqlite3 *db=NULL;sqlite3_stmt *st=NULL;EdrEvidenceCacheStatus status;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open_with_policy(path,1,72,72)==0);
  edr_local_evidence_cache_close();assert(sqlite3_open(path,&db)==SQLITE_OK);
  compact_exec(db,"DROP TRIGGER retention_active_clock_v1_insert;DROP TRIGGER retention_active_clock_v1_update;"
    "DROP TRIGGER retention_active_clock_v1_delete;DROP TRIGGER alert_context_floor_v1_insert;"
    "DROP TRIGGER alert_context_floor_v1_update;DROP TRIGGER alert_context_floor_v1_eligible;"
    "DROP TRIGGER alert_context_floor_v1_delete;DELETE FROM metrics WHERE metric_name='local_retention_v1_active_ms';"
    "ALTER TABLE p0_candidates DROP COLUMN alert_context_protect_until_active_ms;"
    "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,pid,ppid,cmdline,"
    "process_start_key,retention_policy_version,retention_value_class,created_ns,context_post_until_ns) "
    "VALUES('preclock-public','test','test',9000000000000000100,42,21,'public command','instance-42',0,0,9000000000000000100,0);");
  assert(sqlite3_prepare_v2(db,"PRAGMA table_info(p0_candidates)",-1,&st,NULL)==SQLITE_OK);
  while(sqlite3_step(st)==SQLITE_ROW) {
    const char *name=(const char *)sqlite3_column_text(st,1);
    size_t used=strlen(columns);int n=snprintf(columns+used,sizeof(columns)-used,"%s%s",used?",":"",name);
    assert(n>0 && (size_t)n<sizeof(columns)-used);
  }
  sqlite3_finalize(st);
  if (expired_metrics) {
    compact_exec(db,"WITH RECURSIVE seq(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<512) "
      "INSERT INTO metrics SELECT 1,'public-bootstrap',printf('expired-%04d',n),1 FROM seq;");
    if (expired_metrics==4) compact_exec(db,"DELETE FROM metrics WHERE metric_name LIKE 'expired-%' AND metric_name!='expired-0001';");
    compact_exec(db,
      "INSERT INTO metrics VALUES(0,'','local_retention_v1_expired_rows',123);"
      "INSERT INTO metrics VALUES(0,'public-bootstrap','unknown-time',7);"
      "INSERT INTO metrics VALUES(-1,'public-bootstrap','negative-time',7);"
      "INSERT INTO metrics VALUES(1,'public-bootstrap','unknown-value','unclassified');"
      "INSERT INTO metrics VALUES(9000000000000,'public-bootstrap','recent',7);");
    if (expired_metrics==2) compact_exec(db,"CREATE TRIGGER public_unknown_metrics BEFORE DELETE ON metrics "
      "BEGIN SELECT RAISE(ABORT,'unknown metrics owner'); END;");
    if (expired_metrics==3) compact_exec(db,"CREATE TABLE public_metrics_dependent(minute_unix INTEGER,endpoint_id TEXT,metric_name TEXT,"
      "FOREIGN KEY(minute_unix,endpoint_id,metric_name) REFERENCES METRICS(minute_unix,endpoint_id,metric_name) ON DELETE CASCADE);"
      "INSERT INTO public_metrics_dependent VALUES(1,'public-bootstrap','expired-0001');");
  }
  snprintf(sql,sizeof(sql),"CREATE TEMP TABLE preclock_expected AS SELECT %s FROM p0_candidates",columns);
  compact_exec(db,sql);startup_fill_pages(db,over?291:256);
  sqlite3_int64 schema=compact_scalar(db,"PRAGMA schema_version");
  assert(edr_local_evidence_cache_startup_preflight(path,1)==1);
  assert(compact_scalar(db,"PRAGMA schema_version")==schema);
  assert(compact_scalar(db,"PRAGMA page_count")== (over?291:256));
  if (expired_metrics==1) {
    assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name LIKE 'expired-%'")==512);
    assert(edr_local_evidence_cache_open_with_policy(path,1,72,72)==0);
    edr_local_evidence_cache_get_status(&status);
    assert(status.db_open && status.retention_clock_valid);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name LIKE 'expired-%'")<512);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name IN ('unknown-time','negative-time','unknown-value','recent')")==4);
    assert(compact_scalar(db,"SELECT value FROM metrics WHERE metric_name='local_retention_v1_expired_rows'")==123);
    assert(compact_scalar(db,"PRAGMA page_count")<= (over?291:256));
    snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM (SELECT %s FROM p0_candidates EXCEPT SELECT * FROM preclock_expected)",columns);
    assert(compact_scalar(db,sql)==0 && compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
    edr_local_evidence_cache_close();assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    printf("startup_preclock_metrics over=%d same_budget_owner_open=1 frozen_unchanged=1 unknown_metrics_protected=1\n",over);
    return;
  }
  /* An operator bypassing the installer still gets the real, preserved cause. */
  assert(edr_local_evidence_cache_open_with_policy(path,1,72,72)<0);
  edr_local_evidence_cache_get_status(&status);
  assert(!status.db_open && strstr(status.last_error,"retention clock guards sqlite=13"));
  assert(!strstr(status.last_error,"unsupported") && !strstr(status.last_error,"rollback"));
  assert(compact_scalar(db,"PRAGMA page_count")== (over?291:256));
  snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM (SELECT %s FROM p0_candidates EXCEPT SELECT * FROM preclock_expected)",columns);
  assert(compact_scalar(db,sql)==0 && compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name='local_retention_v1_active_ms'")==0);
  assert(edr_local_evidence_cache_startup_preflight(path,1)==1); /* Partial additive DDL is still rejected. */
  if (expired_metrics>=2) {
    assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name LIKE 'expired-%'")==(expired_metrics==4 ? 0 : 512));
    if (expired_metrics==3) assert(compact_scalar(db,"SELECT COUNT(*) FROM public_metrics_dependent")==1);
    assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    puts(expired_metrics==4 ? "startup_preclock_sparse_metrics preflight_refuses=1 native_full=1 frozen_unchanged=1" :
      "startup_preclock_unknown_metrics_owner protected=1 explicit_refusal=1");return;
  }
  /* Only public padding is released: no old evidence is deleted or promoted. */
  for(unsigned i=0;i<32u;i++) {
    snprintf(sql,sizeof(sql),"DROP TABLE IF EXISTS startup_padding_page_%u",i);compact_exec(db,sql);
  }
  compact_exec(db,"DROP TABLE startup_padding;");
  assert(edr_local_evidence_cache_startup_preflight(path,1)==0);
  assert(edr_local_evidence_cache_open_with_policy(path,1,72,72)==0);
  edr_local_evidence_cache_get_status(&status);assert(status.db_open && status.retention_clock_valid);
  snprintf(sql,sizeof(sql),"SELECT COUNT(*) FROM (SELECT %s FROM p0_candidates EXCEPT SELECT * FROM preclock_expected)",columns);
  assert(compact_scalar(db,sql)==0 && compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates")==1);
  edr_local_evidence_cache_close();
  startup_fill_pages(db,over?291:256);
  assert(edr_local_evidence_cache_startup_preflight(path,1)==0); /* Current full schema is compatible. */
  assert(edr_local_evidence_cache_open_with_policy(path,1,72,72)==0);
  edr_local_evidence_cache_close();assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
  printf("startup_preclock over=%d first_cause_sqlite_full=1 preflight_readonly_refusal=1 old_evidence_unchanged=1 same_budget_recovery=1 compatible_full_allowed=1\n",over);
}

static void compact_startup_rowset_hash(sqlite3 *db, const char *sql, char out[65]);

/* Upgrade from the shipped progress schema with rows but without its phase
 * index. A root-page/DDL estimate must not admit an index that cannot fit. */
static void test_startup_retirement_populated_index(void) {
  static const char *queries[]={
    "SELECT * FROM p0_candidates ORDER BY candidate_id;",
    "SELECT * FROM artifacts ORDER BY artifact_id;",
    "SELECT * FROM context_retirement_progress ORDER BY candidate_id;",
    "SELECT type,name,tbl_name,rootpage,sql FROM sqlite_master ORDER BY name;"
  };
  for(int format=0;format<=2;++format) for(int populated=0;populated<=1;++populated) {
    char path[512],before[4][65],after[65];sqlite3 *db=NULL;EdrContextStore store;
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    assert(test_open_legacy_context(path,32,72)==0);edr_local_evidence_cache_close();
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    retention_group_fixture(db,"unknown-index-keep",0,1,1,2);
    compact_exec(db,"INSERT INTO context_facts VALUES('index-first','retention-endpoint','retention-tenant','{}',1,1),"
        "('index-second','retention-endpoint','retention-tenant','{}',1,1);");
    retention_ref_fixture(db,"unknown-index-keep","index-first",1);
    retention_ref_fixture(db,"unknown-index-keep","index-second",1);
    retention_upgrade_refs(db,format);
    assert(edr_context_store_check_format(&store,db)==0 && store.format==format);
    compact_exec(db,"DROP INDEX idx_context_retirement_phase;");
    if(populated) compact_exec(db,
        "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<20000) "
        "INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,event_time_ns,created_ns,"
        "retention_policy_version,local_retention_state,retention_value_class,retention_value_reason) "
        "SELECT printf('public-%08d',x),'retention-endpoint','retention-tenant',1,1,1,'retained',0,'recent' FROM n;"
        "INSERT INTO artifacts(artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,manifest_json,created_ns,upload_status,minio_key) "
        "SELECT candidate_id,endpoint_id,tenant_id,candidate_id,'summary','{}',1,'local_manifest','' "
        "FROM p0_candidates WHERE candidate_id LIKE 'public-%';"
        "INSERT INTO context_retirement_progress(candidate_id,phase,reason) "
        "SELECT candidate_id,0,0 FROM p0_candidates WHERE candidate_id LIKE 'public-%';");
    startup_fill_pages(db,8192-24);
    for(unsigned i=0;i<4;++i) compact_startup_rowset_hash(db,queries[i],before[i]);
    assert(edr_local_evidence_cache_startup_preflight(path,32)==populated);
    uint64_t required=0;
    assert(edr_context_store_retirement_schema_pages(&store,8192-24,4096,&required)==0);
    assert(populated ? required>24 : required<=24);
    for(unsigned i=0;i<4;++i) {
      compact_startup_rowset_hash(db,queries[i],after);assert(!strcmp(before[i],after));
    }
    compact_exec(db,"PRAGMA max_page_count=8192;");
    if(populated) {
      /* Same actual owner DDL fails under the same logical budget. */
      assert(edr_context_store_install_retention_guards(&store)<0 && store.sqlite_error_code==SQLITE_FULL);
      assert(compact_scalar(db,"SELECT COUNT(*) FROM sqlite_master WHERE name='idx_context_retirement_phase'")==0);
      for(unsigned i=0;i<4;++i) {
        compact_startup_rowset_hash(db,queries[i],after);assert(!strcmp(before[i],after));
      }
      uint64_t ignored=0;
      sqlite3_progress_handler(db,1000,migration_cancel,NULL);
      assert(!edr_context_store_index_inventory(db,"context_retirement_progress",&ignored));
      sqlite3_progress_handler(db,0,NULL,NULL);
      /* Release generated padding only, keeping the original budget and rows. */
      for(unsigned n=0;n<32;++n) {char q[96];snprintf(q,sizeof(q),"DROP TABLE IF EXISTS startup_padding_page_%u;",n);compact_exec(db,q);}
      compact_exec(db,"DROP TABLE startup_padding;");
      assert(edr_local_evidence_cache_startup_preflight(path,32)==0);
    }
    assert(edr_context_store_install_retention_guards(&store)==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM sqlite_master WHERE name='idx_context_retirement_phase'")==1);
    assert(edr_context_store_retirement_schema_pages(&store,8192,4096,&required)==0 && required==0);
    assert(edr_local_evidence_cache_startup_preflight(path,32)==0);
    for(unsigned i=0;i<3;++i) {
      compact_startup_rowset_hash(db,queries[i],after);assert(!strcmp(before[i],after));
    }
    assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_quick_check WHERE quick_check!='ok'")==0);
    assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    printf("retirement_index_admission format=%d rows=%d readonly=1 same_budget_ddl=1 inventory_cancellation=%d\n",
        format,populated?20000:0,populated);
  }
}

static void test_startup_retirement_schema_admission(void) {
  for(int format=0;format<=2;++format) for(int spare=0;spare<=1;++spare) {
    char path[512],before[65],after[65];sqlite3 *db=NULL;EdrContextStore store;
    assert(make_test_sqlite_path(path,sizeof(path))==0);
    assert(test_open_legacy_context(path,4,72)==0);edr_local_evidence_cache_close();
    assert(sqlite3_open(path,&db)==SQLITE_OK);
    retention_group_fixture(db,"unknown-startup",0,1,1,2);
    compact_exec(db,"INSERT INTO context_facts VALUES('first-fact','retention-endpoint','retention-tenant','{}',1,1),"
        "('second-fact','retention-endpoint','retention-tenant','{}',1,1);");
    retention_ref_fixture(db,"unknown-startup","first-fact",1);
    retention_ref_fixture(db,"unknown-startup","second-fact",1);
    retention_upgrade_refs(db,format);
    /* Remove only this new release's structures from a public fixture. All old
     * clock/ownership guards remain, reproducing the misleading old preflight. */
    sqlite3_stmt *st=NULL;
    assert(sqlite3_prepare_v2(db,"SELECT name FROM sqlite_master WHERE type='trigger' "
        "AND (name GLOB 'retirement_progress_*' OR name GLOB 'retirement_freeze_*');",-1,&st,NULL)==SQLITE_OK);
    char *drops=sqlite3_mprintf("");assert(drops);
    while(sqlite3_step(st)==SQLITE_ROW) {
      char *next=sqlite3_mprintf("%sDROP TRIGGER \"%w\";",drops,sqlite3_column_text(st,0));
      sqlite3_free(drops);drops=next;assert(drops);
    }
    sqlite3_finalize(st);compact_exec(db,drops);sqlite3_free(drops);
    compact_exec(db,"DROP TABLE context_retirement_progress;");
    /* Include the observed already-over-budget boundary, without endpoint data. */
    sqlite3_int64 target=format==2 ? 1024+230 : 1024-spare;
    startup_fill_pages(db,target);
    compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id;",before);
    sqlite3_int64 schema=compact_scalar(db,"PRAGMA schema_version");
    assert(edr_context_store_check_format(&store,db)==0);
    uint64_t required=0;
    assert(edr_context_store_retirement_schema_pages(&store,(uint64_t)target,4096,&required)==0 && required>1);
    assert(edr_local_evidence_cache_startup_preflight(path,4)==1);
    assert(compact_scalar(db,"PRAGMA schema_version")==schema && compact_scalar(db,"PRAGMA page_count")==target);
    compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id;",after);assert(!strcmp(before,after));
    assert(edr_local_evidence_cache_open_with_policy(path,4,72,72)<0);edr_local_evidence_cache_close();
    /* Same budget, release only generated padding, then use the normal owner. */
    for(unsigned n=0;n<32;++n) { char q[96];snprintf(q,sizeof(q),"DROP TABLE IF EXISTS startup_padding_page_%u;",n);compact_exec(db,q); }
    compact_exec(db,"DROP TABLE startup_padding;");
    assert(edr_local_evidence_cache_startup_preflight(path,4)==0);
    assert(edr_local_evidence_cache_open_with_policy(path,4,72,72)==0);edr_local_evidence_cache_close();
    compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id;",after);assert(!strcmp(before,after));
    assert(edr_context_store_check_format(&store,db)==0);
    assert(edr_context_store_retirement_schema_pages(&store,(uint64_t)target,4096,&required)==0 && required==0);
    startup_fill_pages(db,target);assert(edr_local_evidence_cache_startup_preflight(path,4)==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
    assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);
    printf("retirement_schema_admission format=%d spare=%d old_guard_false_allow_closed=1 readonly=1 same_budget_recovery=1\n",format,spare);
  }
}

/* Exercise the pre-clock full-store repair with actual frozen parent facts,
 * shared commands and two generations of one PID, not only a bare candidate.
 * Hash the old columns byte-for-byte; the newly added floor must remain zero. */
static void test_startup_preclock_owner_integrity(void) {
  const int64_t now=INT64_C(1700000000000000000);
  char path[512],columns[4096]="",sql[8192],before[7][65],after[65];
  sqlite3 *db=NULL;sqlite3_stmt *st=NULL;
  EdrBehaviorRecord *first=calloc(1,sizeof(*first)),*second=calloc(1,sizeof(*second));
  char command[4096];assert(first && second);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open_with_policy(path,1u,72u,72u)==0);
  init_floor_parent(first,now);
  memset(command,'x',sizeof(command)-1);command[sizeof(command)-1]=0;
  memcpy(command,first->cmdline,strlen(first->cmdline));
  EdrCommandFacts facts={command,first->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(first,&facts)==0);
  *second=*first;strcpy(second->event_id,"preclock-reused-pid");
  second->process_start_key++;second->process_creation_filetime_100ns+=UINT64_C(10000000);
  second->event_time_ns+=INT64_C(1000000000);edr_behavior_bind_parent_context(second);
  assert(edr_local_evidence_cache_record_alert_context(second,&facts)==0);
  assert(edr_local_evidence_cache_record_command_result("preclock-result","rtq_query","done",1,0,
      "public retained result","[]")==EDR_EVIDENCE_COMMAND_RESULT_STORED);
  edr_local_evidence_cache_close();assert(sqlite3_open(path,&db)==SQLITE_OK);
  /* Build the historical pre-clock shape, not a current window obligation
   * with its clock removed. New recovery metadata was absent in that version. */
  compact_exec(db,"DROP INDEX idx_candidates_window_recovery;"
      "DROP TRIGGER context_window_floor_v1_insert;DROP TRIGGER context_window_floor_v1_update;"
      "DROP TRIGGER context_window_floor_v1_eligible;DROP TRIGGER context_window_floor_v1_delete;"
      "ALTER TABLE p0_candidates DROP COLUMN context_window_protect_until_active_ms;"
      "ALTER TABLE p0_candidates DROP COLUMN context_window_state;"
      "ALTER TABLE p0_candidates DROP COLUMN context_window_spec;"
      "ALTER TABLE p0_candidates DROP COLUMN context_window_gap_reason;");
  compact_exec(db,"DROP TRIGGER retention_active_clock_v1_insert;DROP TRIGGER retention_active_clock_v1_update;"
      "DROP TRIGGER retention_active_clock_v1_delete;DROP TRIGGER alert_context_floor_v1_insert;"
      "DROP TRIGGER alert_context_floor_v1_update;DROP TRIGGER alert_context_floor_v1_eligible;"
      "DROP TRIGGER alert_context_floor_v1_delete;DELETE FROM metrics WHERE metric_name='local_retention_v1_active_ms';"
      "ALTER TABLE p0_candidates DROP COLUMN alert_context_protect_until_active_ms;"
      "INSERT INTO artifacts(artifact_id,artifact_type,manifest_json,sha256,upload_status) "
      "VALUES('public-unknown-owner','unknown-v1','{\"frozen\":\"public bytes\"}','public-hash','pending');"
      "INSERT INTO p0_candidates(candidate_id,retention_policy_version) VALUES('public-unclassified',0);"
      "WITH RECURSIVE n(x) AS(VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<512) "
      "INSERT INTO metrics SELECT 1,'public-bootstrap',printf('expired-%04d',x),1 FROM n;");
  assert(sqlite3_prepare_v2(db,"PRAGMA table_info(p0_candidates)",-1,&st,NULL)==SQLITE_OK);
  while(sqlite3_step(st)==SQLITE_ROW) {
    size_t used=strlen(columns);int n=snprintf(columns+used,sizeof(columns)-used,"%s%s",
        used?",":"",sqlite3_column_text(st,1));assert(n>0 && (size_t)n<sizeof(columns)-used);
  }
  sqlite3_finalize(st);
  snprintf(sql,sizeof(sql),"CREATE TEMP VIEW preclock_old_candidates AS SELECT %s FROM main.p0_candidates",columns);
  compact_exec(db,sql);
  const char *queries[]={
      "SELECT * FROM preclock_old_candidates ORDER BY candidate_id",
      "SELECT * FROM artifacts ORDER BY artifact_id",
      "SELECT * FROM context_facts ORDER BY fact_id",
      "SELECT * FROM context_reference_projection ORDER BY artifact_id",
      "SELECT * FROM materialized_artifacts ORDER BY artifact_id",
      "SELECT * FROM process_cache ORDER BY endpoint_id,pid",
      "SELECT * FROM command_results ORDER BY command_id"};
  for(unsigned i=0;i<7;i++)compact_startup_rowset_hash(db,queries[i],before[i]);
  startup_fill_pages(db,291); /* Same 35-page excess as the historical store. */
  for(unsigned turn=0;turn<2;turn++) {
    assert(edr_local_evidence_cache_open_with_policy(path,1u,72u,72u)==0);
    EdrEvidenceCacheStatus status;edr_local_evidence_cache_get_status(&status);
    assert(status.db_open && status.retention_clock_valid && !status.retention_groups_retired);
    for(unsigned i=0;i<7;i++) {
      compact_startup_rowset_hash(db,queries[i],after);assert(!strcmp(before[i],after));
    }
    assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE alert_context_protect_until_active_ms!=0")==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE context_window_protect_until_active_ms!=0 OR context_window_state!='unknown' OR context_window_spec!='' OR context_window_gap_reason!=''")==0);
    assert(compact_scalar(db,"SELECT COUNT(*) FROM metrics WHERE metric_name LIKE 'expired-%'")<512);
    assert(compact_scalar(db,"PRAGMA page_count")<=291);
    EdrParentContextQuery q=floor_query(first,now);
    parent_pressure_query(&q,"preclock_first_generation",1);
    q=floor_query(second,now);parent_pressure_query(&q,"preclock_reused_pid",1);
    q=floor_query(first,now);q.child_process_start_key=second->process_start_key;
    char output[4096];assert(edr_local_evidence_cache_query_parent_context_json(&q,output,sizeof(output))==0);
    cJSON *answer=cJSON_Parse(output);assert(answer && cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(answer,"parent")));
    cJSON_Delete(answer);
    char *loaded=edr_local_evidence_cache_read_command_fact(first);assert(loaded && !strcmp(loaded,command));free(loaded);
    loaded=edr_local_evidence_cache_read_command_fact(second);assert(loaded && !strcmp(loaded,command));free(loaded);
    edr_local_evidence_cache_close();
  }
  assert(sqlite3_close(db)==SQLITE_OK);cleanup_test_sqlite_path(path);free(first);free(second);
  edr_local_evidence_cache_test_set_now_unix_ns(0);edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  puts("startup_preclock_integrity frozen_rows_and_refs_unchanged=1 pending_owner_unchanged=1 full_commands=1 pid_reuse_isolated=1 reopen=1");
}

static void test_startup_logical_budget(void) {
  s_test_pressure=false;
  test_startup_retirement_transient_page(0u);
  test_startup_retirement_transient_page(30u);
  test_startup_preclock_full(0,0);
  test_startup_preclock_full(1,0);
  test_startup_preclock_full(0,1);
  test_startup_preclock_full(1,1);
  test_startup_preclock_full(0,2);
  test_startup_preclock_full(0,3);
  test_startup_preclock_full(0,4);
  test_startup_preclock_owner_integrity();
  test_startup_retirement_schema_admission();
  test_startup_retirement_populated_index();
  test_startup_logical_budget_legacy(1,0,1u);
  test_startup_logical_budget_legacy(1,1,1u);
  test_startup_logical_budget_legacy(0,0,1u);
  test_startup_logical_budget_compatible_parent();
  test_startup_logical_budget_wal_long_reader();
  test_startup_schema_definition_and_rollback();
  char path[512];assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open(path,UINT32_MAX,72u)==0);edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path,1u,72u)==0);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  puts("startup_logical_budget public_rows_preserved=1 schema_failure_explicit=1 recovery_with_headroom=1 compatible_over_queryable=1 startup_growth_bounded=1");
}

#endif

/* Test EXE only; no production API or arbitrary database path argument.
 * The caller owns a consistent backup, ACL, passed-tool/source provenance and
 * the 90-second owned-process watchdog. This entry does not replace that caller. */
#if defined(_WIN32) && defined(EDR_HAVE_SQLITE) && defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING)
#include "edr/storage_physical_guard.h"

#define WC_ROOT "C:\\EDR_RETENTION_SYNTHETIC_20261017"
#define WC_BYTES (UINT64_C(512) * 1024u * 1024u)
/* The preserved 707 snapshot already has 35 extra 4096-byte pages. This is
 * only the diagnostic input limit; the real owner's budget remains 512 MiB. */
#define WC_MAX_BASELINE_BYTES (WC_BYTES + UINT64_C(35) * 4096u)
#define WC_CAP 4096u

typedef struct {
  BY_HANDLE_FILE_INFORMATION id;
  FILE_BASIC_INFO basic;
} WcIdentity;

static int wc_hex(const char *s, size_t n) {
  if (!s || strlen(s) != n) return 0;
  for (size_t i=0; i<n; ++i)
    if (!((s[i]>='0' && s[i]<='9') || (s[i]>='a' && s[i]<='f'))) return 0;
  return 1;
}

static int wc_time(ULONGLONG started) {
  ULONGLONG now=GetTickCount64();
  return now>=started && now-started<=60000u;
}

static uint64_t wc_size(const WcIdentity *s) {
  return ((uint64_t)s->id.nFileSizeHigh<<32) | s->id.nFileSizeLow;
}

static int wc_identity(HANDLE h, int directory, WcIdentity *out) {
  memset(out,0,sizeof(*out));
  if (GetFileType(h)!=FILE_TYPE_DISK ||
      !GetFileInformationByHandle(h,&out->id) ||
      !GetFileInformationByHandleEx(h,FileBasicInfo,&out->basic,sizeof(out->basic)) ||
      (out->id.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
      !!(out->id.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)!=!!directory) return 0;
  return directory || out->id.nNumberOfLinks==1u;
}

static int wc_same_file(const WcIdentity *a, const WcIdentity *b) {
  return a->id.dwVolumeSerialNumber==b->id.dwVolumeSerialNumber &&
      a->id.nFileIndexHigh==b->id.nFileIndexHigh &&
      a->id.nFileIndexLow==b->id.nFileIndexLow;
}

static int wc_unchanged(const WcIdentity *a, const WcIdentity *b) {
  /* Same Win32 handle API on both sides. Last access is intentionally excluded:
   * this probe reads the file. Creation/change/write times are not interchangeable. */
  return wc_same_file(a,b) && wc_size(a)==wc_size(b) &&
      a->id.nNumberOfLinks==b->id.nNumberOfLinks &&
      a->basic.CreationTime.QuadPart==b->basic.CreationTime.QuadPart &&
      a->basic.LastWriteTime.QuadPart==b->basic.LastWriteTime.QuadPart &&
      a->basic.ChangeTime.QuadPart==b->basic.ChangeTime.QuadPart &&
      a->basic.FileAttributes==b->basic.FileAttributes;
}

static int wc_final_path(HANDLE h, const char *path) {
  char actual[512], expected[512];
  DWORD n=GetFinalPathNameByHandleA(h,actual,sizeof(actual),FILE_NAME_NORMALIZED|VOLUME_NAME_DOS);
  int m=snprintf(expected,sizeof(expected),"\\\\?\\%s",path);
  return n && n<sizeof(actual) && m>0 && (size_t)m<sizeof(expected) &&
      _stricmp(actual,expected)==0;
}

static HANDLE wc_open(const char *path, int directory, DWORD access, DWORD share) {
  HANDLE h=CreateFileA(path,access,share,NULL,OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT|(directory ? FILE_FLAG_BACKUP_SEMANTICS : 0),NULL);
  WcIdentity id;
  if (h!=INVALID_HANDLE_VALUE && (!wc_identity(h,directory,&id) || !wc_final_path(h,path))) {
    CloseHandle(h); h=INVALID_HANDLE_VALUE;
  }
  return h;
}

static int wc_absent(const char *path) {
  DWORD a=GetFileAttributesA(path);
  return a==INVALID_FILE_ATTRIBUTES && GetLastError()==ERROR_FILE_NOT_FOUND;
}

static int wc_no_sidecars(const char *baseline) {
  static const char *const suffix[]={"-wal","-shm","-journal"};
  char p[512];
  for (size_t i=0;i<3u;++i) {
    int n=snprintf(p,sizeof(p),"%s%s",baseline,suffix[i]);
    if (n<=0 || (size_t)n>=sizeof(p) || !wc_absent(p)) return 0;
  }
  return 1;
}

static int wc_case_entries(const char *path) {
  char glob[512]; WIN32_FIND_DATAA d;
  if (snprintf(glob,sizeof(glob),"%s\\*",path)<0) return 0;
  HANDLE search=FindFirstFileA(glob,&d);
  if (search==INVALID_HANDLE_VALUE) return 0;
  int good=1; unsigned found=0;
  do {
    if (!strcmp(d.cFileName,".") || !strcmp(d.cFileName,"..")) continue;
    if ((d.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
        (strcmp(d.cFileName,"manifest.json") && strcmp(d.cFileName,"baseline.db"))) {good=0;break;}
    ++found;
  } while (FindNextFileA(search,&d));
  if (good && GetLastError()!=ERROR_NO_MORE_FILES) good=0;
  FindClose(search); return good && found==2u;
}

static void wc_digest_hex(EdrSha256Ctx *ctx, char out[65]) {
  static const char hex[]="0123456789abcdef"; uint8_t digest[32];
  edr_sha256_final(ctx,digest);
  for (size_t i=0;i<32u;++i) {out[2u*i]=hex[digest[i]>>4];out[2u*i+1u]=hex[digest[i]&15u];}
  out[64]='\0';
}

/* Same locked source handle for hash/copy/hash. No SQLite open on baseline. */
static int wc_hash_copy(HANDLE in, HANDLE out, uint64_t bytes, ULONGLONG started, char hash[65]) {
  unsigned char block[65536]; EdrSha256Ctx ctx; LARGE_INTEGER zero; zero.QuadPart=0;
  if (!SetFilePointerEx(in,zero,NULL,FILE_BEGIN)) return 0;
  edr_sha256_init(&ctx);
  for (uint64_t done=0;done<bytes;) {
    DWORD n=0, want=(DWORD)((bytes-done)<sizeof(block) ? bytes-done : sizeof(block));
    if (!wc_time(started) || !ReadFile(in,block,want,&n,NULL) || n!=want) return 0;
    edr_sha256_update(&ctx,block,n);
    if (out!=INVALID_HANDLE_VALUE) {
      DWORD written=0;
      if (!WriteFile(out,block,n,&written,NULL) || written!=n) return 0;
    }
    done+=n;
  }
  DWORD extra=0;
  if (!ReadFile(in,block,1u,&extra,NULL) || extra || !wc_time(started)) return 0;
  wc_digest_hex(&ctx,hash); return 1;
}

static const cJSON *wc_item(const cJSON *root, const char *key) {
  return cJSON_GetObjectItemCaseSensitive(root,key);
}

static int wc_manifest(const char *raw, size_t bytes, const char *token, cJSON **result) {
  static const char *const keys[]={"schema","token","source_commit","exe_sha256",
      "baseline_sha256","baseline_bytes","budget_mb","recent_hours","selected_hours"};
  /* Closed ASCII schema needs no escapes. Reject embedded NUL/escaped NUL,
   * non-ASCII and ambiguous duplicate keys instead of accepting a prefix. */
  for (size_t i=0;i<bytes;++i)
    if (!raw[i] || (unsigned char)raw[i]>126u || raw[i]=='\\' ||
        ((unsigned char)raw[i]<32u && raw[i]!='\n' && raw[i]!='\r' && raw[i]!='\t')) return 0;
  cJSON *root=cJSON_ParseWithLengthOpts(raw,bytes+1u,NULL,1);
  if (!cJSON_IsObject(root)) {cJSON_Delete(root);return 0;}
  unsigned seen=0;
  for (const cJSON *p=root->child;p;p=p->next) {
    unsigned i=0; for (;i<9u;++i) if (p->string && !strcmp(p->string,keys[i])) break;
    if (i==9u || (seen&(1u<<i))) {cJSON_Delete(root);return 0;}
    seen|=1u<<i;
  }
  const cJSON *schema=wc_item(root,"schema"), *t=wc_item(root,"token"),
      *source=wc_item(root,"source_commit"), *exe=wc_item(root,"exe_sha256"),
      *baseline=wc_item(root,"baseline_sha256"), *n=wc_item(root,"baseline_bytes"),
      *budget=wc_item(root,"budget_mb"), *recent=wc_item(root,"recent_hours"),
      *selected=wc_item(root,"selected_hours");
  int good=seen==511u && cJSON_IsString(schema) &&
      !strcmp(schema->valuestring,"edr.test.normal-open-work-copy.v1") &&
      cJSON_IsString(t) && !strcmp(t->valuestring,token) &&
      cJSON_IsString(source) && wc_hex(source->valuestring,40u) &&
      cJSON_IsString(exe) && wc_hex(exe->valuestring,64u) &&
      cJSON_IsString(baseline) && wc_hex(baseline->valuestring,64u) &&
      cJSON_IsNumber(n) && n->valuedouble>=512.0 && n->valuedouble<=WC_MAX_BASELINE_BYTES &&
      n->valuedouble==(double)(uint64_t)n->valuedouble &&
      cJSON_IsNumber(budget) && budget->valuedouble==512.0 &&
      cJSON_IsNumber(recent) && recent->valuedouble==72.0 &&
      cJSON_IsNumber(selected) && selected->valuedouble==72.0;
  if (!good) {cJSON_Delete(root);return 0;}
  *result=root; return 1;
}

static int wc_work_bytes(const char *directory, const char *work, uint64_t *main_bytes, uint64_t *total) {
  static const char *const suffix[]={"","-wal","-shm","-journal"};
  char p[512]; WIN32_FIND_DATAA d; *main_bytes=*total=0;
  if (snprintf(p,sizeof(p),"%s\\*",directory)<0) return 0;
  HANDLE search=FindFirstFileA(p,&d);
  if (search==INVALID_HANDLE_VALUE) return 0;
  int good=1;
  do {
    if (!strcmp(d.cFileName,".") || !strcmp(d.cFileName,"..")) continue;
    if ((d.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT)) ||
        (strcmp(d.cFileName,"work.db") && strcmp(d.cFileName,"work.db-wal") &&
         strcmp(d.cFileName,"work.db-shm") && strcmp(d.cFileName,"work.db-journal"))) {good=0;break;}
  } while (FindNextFileA(search,&d));
  if (good && GetLastError()!=ERROR_NO_MORE_FILES) good=0;
  FindClose(search); if (!good) return 0;
  for (size_t i=0;i<4u;++i) {
    if (snprintf(p,sizeof(p),"%s%s",work,suffix[i])<0) return 0;
    if (wc_absent(p)) {if (!i) return 0;continue;}
    HANDLE h=wc_open(p,0,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE);
    WcIdentity id;
    if (h==INVALID_HANDLE_VALUE) return 0;
    int good=wc_identity(h,0,&id); CloseHandle(h);
    if (!good || *total>UINT64_MAX-wc_size(&id)) return 0;
    if (!i) *main_bytes=wc_size(&id);
    *total+=wc_size(&id);
  }
  return 1;
}

static int run_normal_open_work_copy(const char *token, const char *approved_manifest_sha) {
  char directory[256], manifest[320], baseline[320], workdir[320], work[352];
  char raw[WC_CAP+1u], manifest_hash[65]="", baseline_hash[65]="", copy_hash[65]="",
      after_hash[65]="", exe_hash[65]="", work_after_hash[65]="";
  wchar_t exe_path[32768];
  HANDLE root=INVALID_HANDLE_VALUE, dir=INVALID_HANDLE_VALUE, mh=INVALID_HANDLE_VALUE,
      src=INVALID_HANDLE_VALUE, dst=INVALID_HANDLE_VALUE, wh=INVALID_HANDLE_VALUE,
      wd=INVALID_HANDLE_VALUE, exe=INVALID_HANDLE_VALUE;
  WcIdentity mi, bi, after, wi; EdrEvidenceCacheStatus status; memset(&status,0,sizeof(status));
  cJSON *m=NULL; const char *cause="invalid_arguments"; DWORD error=0;
  ULONGLONG started=GetTickCount64(); int rc=2, owner_rc=-99, owner_called=0, baseline_verified=0;
  uint64_t main_bytes=0, physical=0, floor=0, available=0, bytes=0;
#define WC_NEED(condition, reason) do {SetLastError(ERROR_SUCCESS);if (!(condition)) {cause=reason;error=GetLastError();goto done;}} while(0)
  WC_NEED(wc_hex(token,32u) && wc_hex(approved_manifest_sha,64u),"invalid_arguments");
  WC_NEED(snprintf(directory,sizeof(directory),WC_ROOT "\\copy-rehearsal-%s",token)>0,"path_format");
  WC_NEED(snprintf(manifest,sizeof(manifest),"%s\\manifest.json",directory)>0 &&
      snprintf(baseline,sizeof(baseline),"%s\\baseline.db",directory)>0 &&
      snprintf(workdir,sizeof(workdir),"%s\\work",directory)>0 &&
      snprintf(work,sizeof(work),"%s\\work.db",workdir)>0,"path_format");
  root=wc_open(WC_ROOT,1,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE);
  dir=wc_open(directory,1,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE);
  WC_NEED(root!=INVALID_HANDLE_VALUE && dir!=INVALID_HANDLE_VALUE,"private_root_identity");
  WC_NEED(wc_case_entries(directory) && wc_no_sidecars(baseline),"input_layout_or_sidecar");
  mh=wc_open(manifest,0,GENERIC_READ,FILE_SHARE_READ);
  WC_NEED(mh!=INVALID_HANDLE_VALUE && wc_identity(mh,0,&mi) && wc_size(&mi)>0 &&
      wc_size(&mi)<=WC_CAP,"manifest_identity_or_size");
  WC_NEED(wc_hash_copy(mh,INVALID_HANDLE_VALUE,wc_size(&mi),started,manifest_hash) &&
      !strcmp(manifest_hash,approved_manifest_sha),"manifest_sha_not_approved");
  LARGE_INTEGER zero; zero.QuadPart=0; DWORD got=0;
  WC_NEED(SetFilePointerEx(mh,zero,NULL,FILE_BEGIN) && ReadFile(mh,raw,(DWORD)wc_size(&mi),&got,NULL) &&
      got==wc_size(&mi),"manifest_read"); raw[got]='\0';
  WC_NEED(wc_manifest(raw,got,token,&m),"manifest_schema");
  DWORD exe_chars=GetModuleFileNameW(NULL,exe_path,(DWORD)(sizeof(exe_path)/sizeof(exe_path[0])));
  WC_NEED(exe_chars && exe_chars<sizeof(exe_path)/sizeof(exe_path[0]),"tool_path");
  exe=CreateFileW(exe_path,GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  WC_NEED(exe!=INVALID_HANDLE_VALUE && wc_identity(exe,0,&after) && wc_size(&after)>0 &&
      wc_size(&after)<=UINT64_C(64)*1024u*1024u &&
      wc_hash_copy(exe,INVALID_HANDLE_VALUE,wc_size(&after),started,exe_hash) &&
      !strcmp(exe_hash,wc_item(m,"exe_sha256")->valuestring),"tool_sha_mismatch");
  src=wc_open(baseline,0,GENERIC_READ,FILE_SHARE_READ);
  bytes=(uint64_t)wc_item(m,"baseline_bytes")->valuedouble;
  WC_NEED(src!=INVALID_HANDLE_VALUE && wc_identity(src,0,&bi) && wc_size(&bi)==bytes &&
      wc_hash_copy(src,INVALID_HANDLE_VALUE,bytes,started,baseline_hash) &&
      !strcmp(baseline_hash,wc_item(m,"baseline_sha256")->valuestring),"baseline_identity_size_or_sha");
  WC_NEED(edr_storage_min_free_bytes(&floor)==0 &&
      edr_storage_volume_available(baseline,&available)==0 &&
      bytes<=UINT64_MAX-floor && available>=bytes+floor,"copy_free_space_floor");
  /* CREATE_NEW and a fresh work directory: never overwrite a prior experiment. */
  WC_NEED(CreateDirectoryA(workdir,NULL),"work_already_exists_or_create_failed");
  wd=wc_open(workdir,1,FILE_READ_ATTRIBUTES,FILE_SHARE_READ|FILE_SHARE_WRITE);
  WC_NEED(wd!=INVALID_HANDLE_VALUE,"work_directory_identity");
  dst=CreateFileA(work,GENERIC_WRITE,0,NULL,CREATE_NEW,FILE_FLAG_OPEN_REPARSE_POINT,NULL);
  WC_NEED(dst!=INVALID_HANDLE_VALUE && wc_hash_copy(src,dst,bytes,started,copy_hash) &&
      !strcmp(copy_hash,baseline_hash) && FlushFileBuffers(dst),"work_copy_or_flush");
  WC_NEED(CloseHandle(dst),"work_close"); dst=INVALID_HANDLE_VALUE;
  wh=wc_open(work,0,GENERIC_READ,FILE_SHARE_READ|FILE_SHARE_WRITE);
  WC_NEED(wh!=INVALID_HANDLE_VALUE && wc_identity(wh,0,&wi) &&
      !wc_same_file(&bi,&wi) && wc_size(&wi)==bytes &&
      wc_hash_copy(wh,INVALID_HANDLE_VALUE,bytes,started,copy_hash) &&
      !strcmp(copy_hash,baseline_hash),"work_identity_copy_hash_or_alias");
  WC_NEED(wc_identity(src,0,&after) && wc_unchanged(&bi,&after) && wc_no_sidecars(baseline),"baseline_changed_before_owner");
  WC_NEED(wc_time(started),"pre_owner_deadline");
  /* Existing real providers; no 2023 fixture time and no durable clock UPDATE.
   * The real owner still performs its normal DDL/startup maintenance. */
  s_test_real_monotonic=1;
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_retention_after_commit_monotonic_ms(-1);
  owner_called=1;
  owner_rc=edr_local_evidence_cache_open_with_policy(work,512u,72u,72u);
  edr_local_evidence_cache_get_status(&status);
  edr_local_evidence_cache_close();
  WC_NEED(wc_time(started),"owner_or_status_exceeded_internal_deadline");
  WC_NEED(wc_identity(src,0,&after) && wc_unchanged(&bi,&after) &&
      wc_hash_copy(src,INVALID_HANDLE_VALUE,bytes,started,after_hash) &&
      !strcmp(after_hash,baseline_hash) && wc_no_sidecars(baseline),"baseline_changed_after_owner");
  baseline_verified=1;
  WC_NEED(wc_identity(mh,0,&after) && wc_unchanged(&mi,&after),"manifest_changed");
  WC_NEED(wc_identity(wh,0,&after) && wc_same_file(&wi,&after) &&
      wc_hash_copy(wh,INVALID_HANDLE_VALUE,wc_size(&after),started,work_after_hash),"work_final_identity_or_hash");
  WC_NEED(wc_work_bytes(workdir,work,&main_bytes,&physical),"work_physical_metadata");
  rc=owner_rc==0 ? 0 : 1; cause=owner_rc==0 ? "owner_open_completed" : "owner_open_failed"; error=0;
done:
  if (owner_called) edr_local_evidence_cache_close();
  if (exe!=INVALID_HANDLE_VALUE) CloseHandle(exe);
  if (wh!=INVALID_HANDLE_VALUE) CloseHandle(wh);
  if (dst!=INVALID_HANDLE_VALUE) CloseHandle(dst);
  if (src!=INVALID_HANDLE_VALUE) CloseHandle(src);
  if (mh!=INVALID_HANDLE_VALUE) CloseHandle(mh);
  if (wd!=INVALID_HANDLE_VALUE) CloseHandle(wd);
  if (dir!=INVALID_HANDLE_VALUE) CloseHandle(dir);
  if (root!=INVALID_HANDLE_VALUE) CloseHandle(root);
  printf("{\"schema\":\"edr.test.normal-open-work-copy-result.v1\",\"cause\":\"%s\",\"win32_error\":%lu,\"exit_code\":%d,\"owner_called\":%s,\"owner_open_rc\":%d,\"manifest_sha256\":\"%s\",\"tool_sha256\":\"%s\",\"baseline_before_sha256\":\"%s\",\"baseline_after_sha256\":\"%s\",\"baseline_identity_unchanged\":%s,\"work_after_sha256\":\"%s\",\"baseline_bytes\":%llu,\"work_main_bytes_final\":%llu,\"work_physical_bytes_final\":%llu,\"work_main_over_budget\":%s,\"storage_floor_bytes\":%llu,\"volume_available_before_copy\":%llu,\"clock_valid\":%u,\"clock_cause\":%u,\"retention_active_ms\":%llu,\"legacy_candidates\":%llu,\"retired_groups\":%llu,\"real_clock_providers\":%s,\"physical_peak_measured\":false,\"owner_semantic_integrity_proven\":false,\"migration_accepted\":false}\n",
      cause,(unsigned long)error,rc,owner_called ? "true":"false",owner_rc,manifest_hash,exe_hash,
      baseline_hash,after_hash,baseline_verified ? "true":"false",work_after_hash,(unsigned long long)bytes,(unsigned long long)main_bytes,
      (unsigned long long)physical,main_bytes>WC_BYTES ? "true":"false",(unsigned long long)floor,
      (unsigned long long)available,status.retention_clock_valid,status.retention_clock_cause_code,
      (unsigned long long)status.retention_active_ms,(unsigned long long)status.retention_legacy_candidates,
      (unsigned long long)status.retention_groups_retired,owner_called ? "true":"false");
  fflush(stdout); cJSON_Delete(m); return rc;
#undef WC_NEED
}
#endif

/* Fixed public-data cache-helper workload. SQLite/context owners are real;
 * P0 IR and resource getters retain this fixture's documented test boundaries. */
#if defined(EDR_HAVE_SQLITE)
static void context6000_owner_hash(sqlite3 *db, char hash[65]) {
  sqlite3_stmt *st=NULL; EdrSha256Ctx digest; uint8_t raw[32]; unsigned rows=0u;
  static const char sql[]=
    "SELECT json_array(p.candidate_id,p.endpoint_id,p.tenant_id,p.pid,p.ppid,p.event_time_ns,"
    "p.process_start_key,p.process_creation_filetime_100ns,p.subject_command_fact_id,"
    "p.parent_command_fact_id,p.alert_context_protect_until_active_ms,p.context_post_until_ns,"
    "p.local_retention_state,r.artifact_id,r.fact_id,f.manifest_template_json,"
    "b.artifact_id,b.artifact_type,b.manifest_json,b.created_ns,b.upload_status,b.minio_key,"
    "sc.artifact_id,sc.sha256,sc.manifest_json,sc.upload_status,sc.command_retention_policy,"
    "sc.command_owner_pid,sc.command_owner_start_key,sc.command_owner_creation,"
    "pc.artifact_id,pc.sha256,pc.manifest_json,pc.upload_status,pc.command_retention_policy,"
    "pc.command_owner_pid,pc.command_owner_start_key,pc.command_owner_creation) "
    "FROM p0_candidates p JOIN context_reference_projection r "
    "ON r.artifact_id=p.candidate_id||':alert_parent_context' "
    "JOIN context_facts f ON f.fact_id=r.fact_id JOIN artifacts b "
    "ON b.artifact_id=p.candidate_id||':p0_context_bundle:candidate' "
    "JOIN artifacts sc ON sc.artifact_id=p.subject_command_fact_id "
    "JOIN artifacts pc ON pc.artifact_id=p.parent_command_fact_id "
    "WHERE p.endpoint_id='ctx6000' AND p.tenant_id='public-tenant' ORDER BY p.candidate_id";
  assert(sqlite3_prepare_v2(db,sql,-1,&st,NULL)==SQLITE_OK);edr_sha256_init(&digest);
  int rc;while((rc=sqlite3_step(st))==SQLITE_ROW){const uint8_t *v=sqlite3_column_text(st,0);int n=sqlite3_column_bytes(st,0);assert(v&&n>0);uint8_t len[8];uint64_t size=(uint64_t)n;for(unsigned i=0;i<8u;i++)len[7u-i]=(uint8_t)(size>>(8u*i));edr_sha256_update(&digest,len,sizeof(len));edr_sha256_update(&digest,v,(size_t)n);rows++;}
  assert(rc==SQLITE_DONE&&rows==20u);sqlite3_finalize(st);edr_sha256_final(&digest,raw);for(unsigned i=0;i<32u;i++)snprintf(hash+2u*i,3u,"%02x",raw[i]);
}
static uint64_t context6000_files(void) {
  return parent_soak_file_bytes("fixture.sqlite")+parent_soak_file_bytes("fixture.sqlite-wal")+parent_soak_file_bytes("fixture.sqlite-shm");
}
static int context6000_workload(int ordinary) {
  edr_local_evidence_cache_test_set_legacy_context_writes(0);
  enum { INPUTS=6000, FANOUT=20, BUDGET_MB=512 };
  const uint64_t file_cap=UINT64_C(512)*1024u*1024u;
  const int64_t now=INT64_C(1700000000000000000);
  const uint64_t parent_birth=(uint64_t)now-UINT64_C(10000000000),child_birth=(uint64_t)now-UINT64_C(5000000000);
  const uint64_t parent_key=UINT64_C(0x6000000001),child_key=UINT64_C(0x6000000002);
  char owner_before[65],owner_after[65],input_hash[65];uint8_t input_raw[32];EdrSha256Ctx offered;
  EdrBehaviorRecord *candidate=calloc(1,sizeof(*candidate)),*context=calloc(1,sizeof(*context)),*first=calloc(1,sizeof(*first));assert(candidate&&context&&first);
  assert(parent_soak_file_bytes("fixture.sqlite")==0u);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S","120");test_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN","80");test_unsetenv("EDR_EVIDENCE_CACHE_ORDINARY_CONTEXT_WRITE_BUDGET_PER_MIN");
  s_test_monotonic_ns=UINT64_C(1000000000);edr_local_evidence_cache_test_set_now_unix_ns(now);edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);sqlite3_vfs vfs=*retention_bench_vfs_parent;vfs.zName="public-context6000";vfs.pNext=NULL;vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  assert(edr_local_evidence_cache_open("fixture.sqlite",BUDGET_MB,24u)==0);edr_pt_cache_init();
  assert(edr_pt_cache_put_generation(96000u,4u,"public-parent.exe","public-parent.exe --synthetic","C:/Data/public-parent.exe",NULL,(uint64_t)now,parent_key,test_unix_ns_to_filetime(parent_birth))==0);
  assert(edr_pt_cache_mark_alive_generation(96000u,parent_key,test_unix_ns_to_filetime(parent_birth),(uint64_t)now+UINT64_C(1000000000))==0);
  assert(edr_pt_cache_put_generation(96001u,96000u,"public-child.exe","public-child.exe --synthetic","C:/Data/public-child.exe","public-parent.exe",(uint64_t)now,child_key,test_unix_ns_to_filetime(child_birth))==0);
  init_record(candidate,EDR_EVENT_NET_CONNECT);candidate->pid=96001u;candidate->ppid=96000u;candidate->parent_pid_state=EDR_PARENT_PID_KNOWN;candidate->process_start_key=child_key;candidate->process_creation_filetime_100ns=test_unix_ns_to_filetime(child_birth);candidate->parent_process_start_key=parent_key;candidate->parent_process_creation_filetime_100ns=test_unix_ns_to_filetime(parent_birth);candidate->net_dport=445u;
  strcpy(candidate->endpoint_id,"ctx6000");strcpy(candidate->tenant_id,"public-tenant");strcpy(candidate->process_name,"public-child.exe");strcpy(candidate->exe_path,"C:/Data/public-child.exe");strcpy(candidate->cmdline,"public-child.exe --synthetic");strcpy(candidate->parent_name,"public-parent.exe");strcpy(candidate->parent_path,"C:/Data/public-parent.exe");strcpy(candidate->parent_cmdline,"public-parent.exe --synthetic");strcpy(candidate->parent_resolution_source,"live_parent_generation");strcpy(candidate->parent_resolution_status,"RESOLVED");strcpy(candidate->source_completeness,"COMPLETE");edr_behavior_bind_parent_context(candidate);
  EdrCommandFacts facts={candidate->cmdline,candidate->parent_cmdline};
  for(unsigned i=0;i<FANOUT;i++){candidate->event_time_ns=now+(int64_t)i*1000;snprintf(candidate->event_id,sizeof(candidate->event_id),"ctx6000-candidate-%04u",i);snprintf(candidate->net_dst,sizeof(candidate->net_dst),"192.0.2.%u",i+1u);assert(edr_local_evidence_cache_is_candidate(candidate));edr_local_evidence_cache_record_behavior(candidate);assert(edr_local_evidence_cache_record_alert_context(candidate,&facts)==0);if(i==0u)*first=*candidate;}
  sqlite3 *db=NULL;assert(sqlite3_open("fixture.sqlite",&db)==SQLITE_OK);context6000_owner_hash(db,owner_before);
  assert(compact_scalar(db,"PRAGMA user_version")==1);assert(compact_scalar(db,"PRAGMA page_size")==4096);assert(compact_scalar(db,"SELECT MAX(length(manifest_template_json)) FROM context_facts")<=4096);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE local_retention_state='retained'")==20);assert(context6000_files()<8u*1024u*1024u);assert(sqlite3_close(db)==SQLITE_OK);
  EdrEvidenceCacheStatus before,after;edr_local_evidence_cache_get_status(&before);assert(before.storage_format==1u);assert(before.candidate_admitted==20u&&before.candidate_rejected==0u);assert(before.write_budget_base_limit==80u&&before.write_budget_ordinary_context_limit==40u);
  *context=*candidate;context->type=ordinary?EDR_EVENT_FILE_READ:EDR_EVENT_FILE_WRITE;context->priority=1u;context->net_dst[0]=0;context->net_dport=0;context->file_actor_generation_validated=1u;strcpy(context->file_path,"C:/Data/public-context.txt");assert(!edr_local_evidence_cache_is_candidate(context));
  const uint64_t reads0=retention_bench_reads,writes0=retention_bench_writes,syncs0=retention_bench_syncs;uint64_t peak=context6000_files();ParentSoakProcess cpu0=parent_soak_process();uint64_t started=soak_monotonic_ns();edr_sha256_init(&offered);
  for(unsigned i=0;i<INPUTS;i++){context->event_time_ns=now+INT64_C(1000000)+(int64_t)i;snprintf(context->event_id,sizeof(context->event_id),"ctx6000-context-%04u",i);edr_sha256_update(&offered,(const uint8_t*)context,sizeof(*context));edr_local_evidence_cache_record_behavior(context);if((i+1u)%1000u==0u){uint64_t bytes=context6000_files();if(bytes>peak)peak=bytes;assert(bytes<=file_cap&&soak_monotonic_ns()-started<UINT64_C(180000000000));printf("{\"kind\":\"context6000_progress\",\"ordinary\":%d,\"offered\":%u,\"file_bytes\":%llu}\n",ordinary,i+1u,(unsigned long long)bytes);assert(!fflush(stdout));}}
  uint64_t elapsed=soak_monotonic_ns()-started,reads=retention_bench_reads-reads0,writes=retention_bench_writes-writes0,syncs=retention_bench_syncs-syncs0;ParentSoakProcess cpu1=parent_soak_process();edr_sha256_final(&offered,input_raw);for(unsigned i=0;i<32u;i++)snprintf(input_hash+2u*i,3u,"%02x",input_raw[i]);edr_local_evidence_cache_get_status(&after);
  uint64_t accepted=ordinary?40u:6000u,refused=INPUTS-accepted;assert(after.candidate_admitted==before.candidate_admitted&&after.candidate_rejected==before.candidate_rejected);assert(after.context_facts_written-before.context_facts_written==accepted);assert(after.context_refs_written-before.context_refs_written==accepted*FANOUT);assert(after.context_failure_reasons[EDR_EVIDENCE_FAILURE_WRITE_BUDGET]-before.context_failure_reasons[EDR_EVIDENCE_FAILURE_WRITE_BUDGET]==refused);assert(after.write_budget_ordinary_context_dropped-before.write_budget_ordinary_context_dropped==refused);assert(after.write_budget_critical_context_dropped==0u&&after.write_budget_critical_context_used==0u);assert(after.write_budget_ordinary_context_used==(ordinary?40u:0u));assert(after.db_budget_dropped==before.db_budget_dropped&&after.retention_groups_retired==before.retention_groups_retired);assert(!after.last_error[0]||ordinary);
  assert(sqlite3_open("fixture.sqlite",&db)==SQLITE_OK);context6000_owner_hash(db,owner_after);assert(!strcmp(owner_before,owner_after));
  assert((uint64_t)compact_scalar(db,"SELECT COUNT(*) FROM context_facts WHERE json_extract(manifest_template_json,'$.source_event_id') LIKE 'ctx6000-context-%'")==accepted);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT f.fact_id,COUNT(r.artifact_id) n FROM context_facts f LEFT JOIN context_reference_projection r ON r.fact_id=f.fact_id WHERE json_extract(f.manifest_template_json,'$.source_event_id') LIKE 'ctx6000-context-%' GROUP BY f.fact_id HAVING n!=20)")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection r LEFT JOIN context_facts f ON f.fact_id=r.fact_id LEFT JOIN p0_candidates p ON p.candidate_id=r.candidate_id WHERE f.fact_id IS NULL OR p.candidate_id IS NULL OR f.endpoint_id!=p.endpoint_id OR f.tenant_id!=p.tenant_id")==0);
  assert(compact_scalar(db,"SELECT MAX(length(manifest_template_json)) FROM context_facts")<=4096);assert(compact_scalar(db,"SELECT COUNT(*) FROM (SELECT candidate_id,fact_id,COUNT(*) n FROM context_reference_projection GROUP BY candidate_id,fact_id HAVING n!=1)")==0);assert(sqlite3_close(db)==SQLITE_OK);
  char answer[2048];EdrParentContextQuery query={first->tenant_id,first->endpoint_id,first->event_id,first->pid,first->process_start_key,first->process_creation_filetime_100ns,first->event_time_ns-1,first->event_time_ns+1,now/1000000+60000,EDR_PARENT_CONTEXT_FIELD_NAME};assert(edr_local_evidence_cache_query_parent_context_json(&query,answer,sizeof(answer))==0);cJSON *a=cJSON_Parse(answer),*parent=cJSON_GetObjectItemCaseSensitive(a,"parent");assert(cJSON_IsObject(parent));assert(!strcmp(cJSON_GetObjectItemCaseSensitive(parent,"name")->valuestring,"public-parent.exe"));cJSON_Delete(a);
  edr_local_evidence_cache_close();edr_pt_cache_shutdown();assert(sqlite3_open_v2("fixture.sqlite",&db,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK);context6000_owner_hash(db,owner_after);assert(!strcmp(owner_before,owner_after));assert(sqlite3_close(db)==SQLITE_OK);uint64_t final_bytes=context6000_files();if(final_bytes>peak)peak=final_bytes;assert(peak<=file_cap);
  printf("{\"kind\":\"context6000_result\",\"ordinary\":%d,\"inputs\":6000,\"fanout\":20,\"accepted_sources\":%llu,\"quota_refused\":%llu,\"fact_delta\":%llu,\"ref_delta\":%llu,\"owner_count\":20,\"owner_unchanged\":true,\"parent_query_ok\":true,\"no_dangling_refs\":true,\"all_fanout_complete\":true,\"input_sha256\":\"%s\",\"owner_sha256\":\"%s\",\"elapsed_ns\":%llu,\"cpu_user_s\":%.6f,\"cpu_system_s\":%.6f,\"process_io_available\":%d,\"process_read_bytes\":%llu,\"process_write_bytes\":%llu,\"vfs_read_bytes\":%llu,\"vfs_write_bytes\":%llu,\"vfs_syncs\":%llu,\"sampled_file_peak_bytes\":%llu,\"final_file_bytes\":%llu,\"db_budget_mb\":512,\"window_s\":120,\"write_base\":80,\"ordinary_limit\":40,\"wall_fixed\":true,\"real_sqlite\":true,\"p0_ir_stub\":true,\"service_verified\":false}\n",ordinary,(unsigned long long)accepted,(unsigned long long)refused,(unsigned long long)(after.context_facts_written-before.context_facts_written),(unsigned long long)(after.context_refs_written-before.context_refs_written),input_hash,owner_before,(unsigned long long)elapsed,cpu1.user-cpu0.user,cpu1.kernel-cpu0.kernel,cpu1.io_available,(unsigned long long)(cpu1.read_bytes-cpu0.read_bytes),(unsigned long long)(cpu1.write_bytes-cpu0.write_bytes),(unsigned long long)reads,(unsigned long long)writes,(unsigned long long)syncs,(unsigned long long)peak,(unsigned long long)final_bytes);assert(!fflush(stdout));
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);free(candidate);free(context);free(first);return 0;
}
#endif

#if defined(EDR_HAVE_SQLITE)
static void compact_startup_rowset_hash(sqlite3 *db, const char *sql, char out[65]) {
  sqlite3_stmt *st = NULL; EdrSha256Ctx digest; uint8_t raw[32];
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  edr_sha256_init(&digest);
  int rc;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    unsigned columns = (unsigned)sqlite3_column_count(st);
    uint8_t count[4];
    for (unsigned i = 0; i < 4u; ++i) count[3u-i] = (uint8_t)(columns >> (8u*i));
    edr_sha256_update(&digest, count, sizeof(count));
    for (unsigned c = 0; c < columns; ++c) {
      uint8_t type = (uint8_t)sqlite3_column_type(st, (int)c), length[8];
      const uint8_t *v = sqlite3_column_blob(st, (int)c);
      uint64_t bytes = (uint64_t)sqlite3_column_bytes(st, (int)c);
      assert(v || !bytes);
      for (unsigned i = 0; i < 8u; ++i) length[7u-i] = (uint8_t)(bytes >> (8u*i));
      edr_sha256_update(&digest, &type, 1u);
      edr_sha256_update(&digest, length, sizeof(length));
      if (bytes) edr_sha256_update(&digest, v, (size_t)bytes);
    }
  }
  assert(rc == SQLITE_DONE && sqlite3_finalize(st) == SQLITE_OK);
  edr_sha256_final(&digest, raw);
  for (unsigned i = 0; i < 32u; ++i) snprintf(out + 2u*i, 3u, "%02x", raw[i]);
}

static void compact_startup_seed_legacy(const char *path, EdrBehaviorRecord *r, int64_t now) {
  assert(test_open_legacy_context(path, 16u, 24u) == 0);
  init_floor_parent(r, now);
  EdrCommandFacts facts = {r->cmdline, r->parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(r, &facts) == 0);
  edr_local_evidence_cache_close();
}

static void compact_startup_unchanged(sqlite3 *db, const char *refs, const char *projection) {
  char after[65];
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", after);
  assert(!strcmp(refs, after));
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", after);
  assert(!strcmp(projection, after));
}

static void test_compact_startup_near_cap(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], refs[65], projection[65]; sqlite3 *db = NULL;
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  edr_local_evidence_cache_test_set_legacy_context_writes(0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  compact_startup_seed_legacy(path, r, now);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  startup_fill_pages(db, 255);
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", refs);
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", projection);
  assert(compact_scalar(db, "PRAGMA freelist_count") == 0);
  int rc = edr_local_evidence_cache_open(path, 1u, 24u);
  EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
  compact_startup_unchanged(db, refs, projection);
  fprintf(stderr, "compact_near_cap before_pages=255 budget_pages=256 after_pages=%lld open_rc=%d db_open=%d format=%u deferred=%u legacy_columns_unchanged=1\n",
      (long long)compact_scalar(db, "PRAGMA page_count"), rc, status.db_open,
      status.storage_format, status.compact_startup_deferred); fflush(stderr);
  assert(rc == 0 && status.db_open && status.storage_format == 0u && status.compact_startup_deferred == 1u);
  assert(compact_scalar(db, "PRAGMA user_version") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name IN('context_fact_keys','context_candidates','compact_context_refs')") == 0);
  EdrParentContextQuery query = floor_query(r, now);
  parent_pressure_query(&query, "compact_near_cap_deferred", 1);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); assert(status.storage_format == 1u && !status.compact_startup_deferred);
  compact_startup_unchanged(db, refs, projection); edr_local_evidence_cache_close();
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path); free(r);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static void test_compact_startup_checkpoint_refusal(int physical) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], refs[65], projection[65]; sqlite3 *db = NULL, *reader = NULL;
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  compact_startup_seed_legacy(path, r, now);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  /* Fourteen remaining pages fit the empty schema, but its committed WAL
   * cannot also fit beside the existing main file under the same 1MiB cap. */
  startup_fill_pages(db, 242);
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", refs);
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", projection);
  retention_bench_vfs_parent = sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs = *retention_bench_vfs_parent;
  vfs.zName = "compact-startup-checkpoint-refusal"; vfs.pNext = NULL;
  vfs.szOsFile += (int)sizeof(RetentionBenchFile); vfs.xOpen = retention_bench_open;
  assert(sqlite3_vfs_register(&vfs, 1) == SQLITE_OK);
  if (physical) retention_raise_floor_on_write = 1;
  else {
    assert(sqlite3_open(path, &reader) == SQLITE_OK);
    compact_exec(reader, "BEGIN;SELECT COUNT(*) FROM context_facts;");
  }
  int rc = edr_local_evidence_cache_open(path, 1u, 24u);
  EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
  fprintf(stderr, "compact_checkpoint_refusal physical=%d rc=%d db_open=%d format=%u deferred=%u db=%llu wal=%llu physical_refusals=%llu\n",
      physical, rc, status.db_open, status.storage_format, status.compact_startup_deferred,
      (unsigned long long)status.db_bytes, (unsigned long long)status.wal_bytes,
      (unsigned long long)status.physical_refusals); fflush(stderr);
  assert(rc < 0 && !status.db_open && status.storage_format == 1u && !status.compact_startup_deferred);
  if (physical) {
    assert(retention_raise_floor_on_write == 0 && status.physical_refusals);
    test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  } else {
    assert(compact_scalar(reader, "PRAGMA user_version") == 0);
    compact_exec(reader, "ROLLBACK;"); assert(sqlite3_close(reader) == SQLITE_OK);
  }
  assert(compact_scalar(db, "PRAGMA user_version") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 0);
  compact_startup_unchanged(db, refs, projection);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs) == SQLITE_OK);
  assert(edr_local_evidence_cache_open(path, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); assert(status.db_open && status.storage_format == 1u);
  EdrParentContextQuery query = floor_query(r, now);
  parent_pressure_query(&query, "compact_checkpoint_refusal_reopen", 1);
  compact_startup_unchanged(db, refs, projection); edr_local_evidence_cache_close();
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path); free(r);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}

static int compact_startup_deny_create(void *unused, int action, const char *name,
                                       const char *two, const char *schema, const char *trigger) {
  (void)unused; (void)two; (void)schema; (void)trigger;
  return action == SQLITE_CREATE_TABLE && name && !strcmp(name, "context_fact_keys")
      ? SQLITE_DENY : SQLITE_OK;
}

static void test_compact_startup_contract(void) {
  const int64_t now = INT64_C(1700000000000000000);
  char path[512], refs[65], projection[65], owner[65], after[65];
  char candidates[65], artifacts[65];
  EdrBehaviorRecord *r = calloc(1u, sizeof(*r)); assert(r);
  EdrEvidenceCacheStatus status; sqlite3 *db = NULL, *peer = NULL;
  edr_local_evidence_cache_test_set_legacy_context_writes(0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  s_test_monotonic_ns = UINT64_C(1000000000);

  /* Even the supported minimum budget must admit a tiny result after startup
   * DDL: committed but resettable WAL cannot strand a fresh empty store. */
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  assert(edr_local_evidence_cache_open(path, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.storage_format == 1u && !status.compact_startup_deferred);
  assert(edr_local_evidence_cache_record_command_result("fresh-result", "test", "ok",
      1, 0, "small public result", "[]") == EDR_EVIDENCE_COMMAND_RESULT_STORED);
  edr_local_evidence_cache_get_status(&status);
  assert(status.db_bytes + status.wal_bytes <= UINT64_C(1048576));
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "PRAGMA user_version") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 0);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);

  /* An additive startup preserves every selected old ref/projected column. */
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  compact_startup_seed_legacy(path, r, now);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "PRAGMA user_version") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 1);
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", refs);
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", projection);
  parent_fixture_owner_hash(db, r->pid, owner);
  /* This is legacy context layout populated by the current writer, so its
   * active window must truthfully become interrupted when live identity cannot
   * be verified. Compare every candidate column against that exact transition;
   * all evidence, frozen window spec and protection floor remain byte-identical. */
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active'") == 1);
  compact_exec(db,"CREATE TEMP TABLE compact_expected_candidates AS SELECT * FROM p0_candidates;"
      "UPDATE compact_expected_candidates SET context_window_state='interrupted',"
      "context_window_gap_reason='live_generation_unverified' WHERE context_window_state='active';");
  compact_startup_rowset_hash(db, "SELECT * FROM compact_expected_candidates ORDER BY candidate_id", candidates);
  compact_startup_rowset_hash(db, "SELECT * FROM artifacts ORDER BY artifact_id", artifacts);
  edr_local_evidence_cache_test_set_window_recovery_identity(0);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_get_status(&status);
  assert(status.storage_format == 1u && !status.compact_startup_deferred);
  compact_startup_unchanged(db, refs, projection);
  parent_fixture_owner_hash(db, r->pid, after); assert(!strcmp(owner, after));
  compact_startup_rowset_hash(db, "SELECT * FROM p0_candidates ORDER BY candidate_id", after);
  assert(!strcmp(candidates, after));
  compact_startup_rowset_hash(db, "SELECT * FROM artifacts ORDER BY artifact_id", after);
  assert(!strcmp(artifacts, after));
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 0);
  EdrParentContextQuery query = floor_query(r, now);
  parent_pressure_query(&query, "compact_additive_startup", 1);
  edr_local_evidence_cache_close();

  /* Normal mixed-format enrichment keeps an existing legacy identity in place;
   * a new canonical identity uses compact. Explicit migration remains separate. */
  EdrContextStore store; EdrContextWriter writer;
  assert(edr_context_store_open(&store, db) == 0 && store.format == 1);
  sqlite3_stmt *row = NULL; char candidate[160], artifact[384], fact[65];
  assert(sqlite3_prepare_v2(db, "SELECT candidate_id,artifact_id,fact_id FROM candidate_context_refs", -1, &row, NULL) == SQLITE_OK);
  assert(sqlite3_step(row) == SQLITE_ROW);
  snprintf(candidate, sizeof(candidate), "%s", sqlite3_column_text(row, 0));
  snprintf(artifact, sizeof(artifact), "%s", sqlite3_column_text(row, 1));
  snprintf(fact, sizeof(fact), "%s", sqlite3_column_text(row, 2));
  assert(sqlite3_step(row) == SQLITE_DONE && sqlite3_finalize(row) == SQLITE_OK);
  char *candidate_json = sqlite3_mprintf("\"%q\"", candidate); assert(candidate_json);
  compact_exec(db, "BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  assert(edr_context_writer_put(&writer, artifact, candidate, fact, candidate_json,
      now, 0, "local_manifest", "") == 0);
  char new_artifact[384];
  snprintf(new_artifact, sizeof(new_artifact), "%s:post_context:%064x", candidate, 7);
  char new_fact[65]; memset(new_fact, '7', 64u); new_fact[64] = 0;
  char *new_fact_sql = sqlite3_mprintf(
      "INSERT INTO context_facts SELECT %Q,endpoint_id,tenant_id,"
      "json_set(manifest_template_json,'$.source_event_id','new-mixed-context'),created_ns,updated_ns "
      "FROM context_facts WHERE fact_id=%Q;", new_fact, fact);
  assert(new_fact_sql); compact_exec(db, new_fact_sql); sqlite3_free(new_fact_sql);
  assert(edr_context_writer_put(&writer, new_artifact, candidate, new_fact, candidate_json,
      now, 0, "local_manifest", "") == 0);
  edr_context_writer_close(&writer); compact_exec(db, "COMMIT;"); sqlite3_free(candidate_json);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 2);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0); edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == 1);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);

  /* A known over-budget legacy file stays queryable and explicitly deferred. */
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  compact_startup_seed_legacy(path, r, now);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "CREATE TABLE compact_startup_padding(x);INSERT INTO compact_startup_padding VALUES(zeroblob(2097152));PRAGMA wal_checkpoint(TRUNCATE);");
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", refs);
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", projection);
  assert(edr_local_evidence_cache_open(path, 1u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status);
  assert(status.storage_format == 0u && status.compact_startup_deferred == 1u);
  assert(status.last_error[0]); compact_startup_unchanged(db, refs, projection);
  parent_pressure_query(&query, "compact_startup_over_budget_deferred", 1);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); assert(status.storage_format == 1u && !status.compact_startup_deferred);
  compact_startup_unchanged(db, refs, projection); edr_local_evidence_cache_close();
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);

  /* Existing startup physical admission refuses before optional layout DDL. */
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  compact_startup_seed_legacy(path, r, now);
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_startup_rowset_hash(db, "SELECT * FROM candidate_context_refs ORDER BY artifact_id", refs);
  compact_startup_rowset_hash(db, "SELECT * FROM materialized_artifacts ORDER BY artifact_id", projection);
  test_setenv("EDR_STORAGE_MIN_FREE_MB", "1073741824");
  assert(edr_local_evidence_cache_open(path, 16u, 24u) < 0);
  edr_local_evidence_cache_get_status(&status);
  assert(!status.db_open && status.physical_refusals && status.last_error[0]);
  assert(compact_scalar(db, "PRAGMA user_version") == 0); compact_startup_unchanged(db, refs, projection);
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");

  /* Busy/schema errors remain failures, never a success-shaped deferred mode. */
  assert(sqlite3_open(path, &peer) == SQLITE_OK); compact_exec(peer, "BEGIN IMMEDIATE;");
  assert(edr_local_evidence_cache_open(path, 16u, 24u) < 0);
  edr_local_evidence_cache_get_status(&status); assert(!status.db_open && status.last_error[0]);
  assert(compact_scalar(db, "PRAGMA user_version") == 0); compact_startup_unchanged(db, refs, projection);
  compact_exec(peer, "ROLLBACK;"); assert(sqlite3_close(peer) == SQLITE_OK);
  assert(edr_context_store_open(&store, db) == 0 && store.format == 0);
  assert(sqlite3_set_authorizer(db, compact_startup_deny_create, NULL) == SQLITE_OK);
  assert(edr_context_store_begin_upgrade(&store) < 0);
  assert(sqlite3_get_autocommit(db) && compact_scalar(db, "PRAGMA user_version") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM sqlite_schema WHERE name='context_fact_keys'") == 0);
  assert(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
  compact_startup_unchanged(db, refs, projection);
  compact_exec(db, "CREATE TABLE context_fact_keys(invalid_schema);");
  assert(edr_local_evidence_cache_open(path, 16u, 24u) < 0);
  edr_local_evidence_cache_get_status(&status); assert(!status.db_open && !status.compact_startup_deferred && status.last_error[0]);
  assert(compact_scalar(db, "PRAGMA user_version") == 0); compact_startup_unchanged(db, refs, projection);
  compact_exec(db, "DROP TABLE context_fact_keys;");
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_get_status(&status); assert(status.storage_format == 1u);
  compact_startup_unchanged(db, refs, projection); edr_local_evidence_cache_close();
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1); free(r);
  puts("compact_startup_contract fresh_default=1 legacy_columns_preserved=1 no_startup_move=1 mixed_writer_preserves_old_identity=1 capacity_deferred=1 physical_refusal=1 busy_and_DDL_fail_closed=1 reopen_consistent=1");
}
#endif

#if defined(EDR_HAVE_SQLITE)
typedef struct { unsigned fact_lookups; } ContextWriterTrace;

static int context_writer_trace(unsigned event, void *context, void *statement,
                                void *detail) {
  (void)detail;
  if (event == SQLITE_TRACE_STMT) {
    const char *sql = sqlite3_sql((sqlite3_stmt *)statement);
    if (sql && !strcmp(sql, "SELECT id FROM context_fact_keys WHERE fact_id=?"))
      ++((ContextWriterTrace *)context)->fact_lookups;
  }
  return 0;
}

static int context_writer_deny_fact_insert(void *context, int operation,
    const char *table, const char *column, const char *database, const char *origin) {
  (void)context; (void)column; (void)database; (void)origin;
  return operation == SQLITE_INSERT && table && !strcmp(table, "context_fact_keys")
      ? SQLITE_DENY : SQLITE_OK;
}

static void context_writer_fact_fixture(sqlite3 *db, const char *fact) {
  char *sql = sqlite3_mprintf("INSERT INTO context_facts VALUES(%Q,'writer-endpoint',"
      "'writer-tenant','{\"candidate_id\":null,\"event_id\":\"writer-fixture\"}',1,1);", fact);
  assert(sql); compact_exec(db, sql); sqlite3_free(sql);
}

static int context_writer_fixture_put(EdrContextWriter *writer, unsigned candidate,
                                      unsigned source, const char *fact) {
  char id[64], json[80], artifact[192];
  snprintf(id, sizeof(id), "writer-%u", candidate);
  snprintf(json, sizeof(json), "\"%s\"", id);
  snprintf(artifact, sizeof(artifact), "%s:post_context:%064x", id, source);
  return edr_context_writer_put(writer, artifact, id, fact, json, 23, 0,
                                 "local_manifest", "");
}

static void test_context_writer_transaction_reuse(void) {
  enum { fanout = 128 };
  char path[512], fact[65], other[65], long_fact[97];
  memset(fact, 'a', sizeof(fact) - 1); fact[sizeof(fact) - 1] = 0;
  memset(other, 'b', sizeof(other) - 1); other[sizeof(other) - 1] = 0;
  memset(long_fact, 'x', sizeof(long_fact) - 1); long_fact[sizeof(long_fact) - 1] = 0;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_legacy_context_writes(0);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_close();
  sqlite3 *db = NULL; assert(sqlite3_open(path, &db) == SQLITE_OK);
  compact_exec(db, "PRAGMA foreign_keys=ON;");
  EdrContextStore store; EdrContextWriter writer;
  assert(edr_context_store_open(&store, db) == 0 && store.format == 1);
  context_writer_fact_fixture(db, fact); context_writer_fact_fixture(db, other);
  context_writer_fact_fixture(db, long_fact);
  ContextWriterTrace trace = {0};
  assert(sqlite3_trace_v2(db, SQLITE_TRACE_STMT, context_writer_trace, &trace) == SQLITE_OK);
  assert(edr_context_writer_open(&store, &writer, 0) < 0);
  edr_context_writer_close(&writer);
  compact_exec(db, "BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  for (unsigned i = 0; i < fanout; ++i)
    assert(context_writer_fixture_put(&writer, i, 1, fact) == 0);
  /* The SQL trace measures actual work; the projection below verifies that
   * reducing lookups still attaches the same fact to every candidate. */
  assert(trace.fact_lookups == 1);
  assert(context_writer_fixture_put(&writer, 0, 1, other) == 0);
  assert(context_writer_fixture_put(&writer, 1, 1, other) == 0);
  assert(trace.fact_lookups == 2);
  assert(context_writer_fixture_put(&writer, 2, 1, fact) == 0);
  assert(trace.fact_lookups == 3);
  assert(context_writer_fixture_put(&writer, 0, 2, long_fact) == 0);
  assert(context_writer_fixture_put(&writer, 1, 2, long_fact) == 0);
  assert(trace.fact_lookups == 5);
  edr_context_writer_close(&writer); compact_exec(db, "COMMIT;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == fanout + 2);
  char *sql = sqlite3_mprintf("SELECT COUNT(*) FROM context_reference_projection WHERE fact_id=%Q", fact);
  assert(sql && compact_scalar(db, sql) == fanout - 2); sqlite3_free(sql);
  sql = sqlite3_mprintf("SELECT COUNT(*) FROM context_reference_projection WHERE fact_id=%Q", other);
  assert(sql && compact_scalar(db, sql) == 2); sqlite3_free(sql);
  sql = sqlite3_mprintf("SELECT COUNT(*) FROM context_reference_projection WHERE fact_id=%Q", long_fact);
  assert(sql && compact_scalar(db, sql) == 2); sqlite3_free(sql);

  /* Lazy legacy SQL must preserve an existing mixed-format identity and every
   * nullable/overridden projection column. It must not convert the old row. */
  retention_ref_fixture(db, "writer-legacy", fact, 23);
  char legacy_artifact[192]; snprintf(legacy_artifact, sizeof(legacy_artifact), "writer-legacy-%s", fact);
  compact_exec(db, "BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  assert(edr_context_writer_put(&writer, legacy_artifact, "writer-legacy", other,
      "\"writer-legacy\" ", 0, 1, NULL, NULL) == 0);
  edr_context_writer_close(&writer); compact_exec(db, "COMMIT;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM candidate_context_refs WHERE candidate_id='writer-legacy' "
      "AND candidate_id_json='\"writer-legacy\" ' AND created_ns IS NULL AND upload_status IS NULL AND minio_key IS NULL") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == fanout + 2);
  assert(trace.fact_lookups == 5);

  /* A failed transaction may reuse dictionary rowids. A fresh writer must
   * resolve the fact again, never retain a key from the rolled-back writer. */
  context_writer_fact_fixture(db, "rollback-fact");
  context_writer_fact_fixture(db, "rowid-reuser");
  compact_exec(db, "BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  assert(context_writer_fixture_put(&writer, fanout, 1, "rollback-fact") == 0);
  assert(context_writer_fixture_put(&writer, fanout + 1, 1, "missing-fact") < 0);
  edr_context_writer_close(&writer); compact_exec(db, "ROLLBACK;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM compact_context_refs") == fanout + 2);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_fact_keys WHERE fact_id='rollback-fact'") == 0);
  compact_exec(db, "INSERT INTO context_fact_keys(fact_id) VALUES('rowid-reuser');BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  assert(context_writer_fixture_put(&writer, fanout, 1, "rollback-fact") == 0);
  edr_context_writer_close(&writer); compact_exec(db, "COMMIT;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection WHERE "
      "candidate_id='writer-128' AND fact_id='rollback-fact'") == 1);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection WHERE fact_id='rowid-reuser'") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  /* A statement first needed during put can fail to compile. Report the
   * storage error and let the caller roll back every partial dictionary row. */
  context_writer_fact_fixture(db, "prepare-denied-fact");
  compact_exec(db, "BEGIN IMMEDIATE;");
  assert(edr_context_writer_open(&store, &writer, 0) == 0);
  assert(sqlite3_set_authorizer(db, context_writer_deny_fact_insert, NULL) == SQLITE_OK);
  assert(context_writer_fixture_put(&writer, fanout + 1, 1, "prepare-denied-fact") < 0);
  assert(store.sqlite_error_code == SQLITE_AUTH && store.error[0]);
  edr_context_writer_close(&writer);
  assert(sqlite3_set_authorizer(db, NULL, NULL) == SQLITE_OK);
  compact_exec(db, "ROLLBACK;");
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_candidates WHERE candidate_id='writer-129'") == 0);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_fact_keys WHERE fact_id='prepare-denied-fact'") == 0);
  assert(sqlite3_trace_v2(db, 0, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(edr_local_evidence_cache_open(path, 16u, 24u) == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == fanout + 4);
  assert(compact_scalar(db, "SELECT COUNT(*) FROM pragma_foreign_key_check") == 0);
  assert(sqlite3_close(db) == SQLITE_OK); cleanup_test_sqlite_path(path);
  puts("context_writer_reuse fanout=128 fact_lookups=1 fact_switch=1 long_legacy_ids=1 mixed_identity_preserved=1 rollback_reopen=1 prepare_failure_rollback=1 projection_reopen=1");
}
#endif

#if defined(EDR_HAVE_SQLITE)
static void test_accounting_generation_reopen(void) {
  char path[512],json[EDR_EVIDENCE_ACCOUNTING_JSON_BYTES];
  EdrEvidenceCacheStatus first,second,third;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  assert(edr_local_evidence_cache_open(path,512u,72u)==0);
  edr_local_evidence_cache_get_status(&first);assert(first.accounting_generation>0);
  edr_local_evidence_cache_get_status(&second);assert(second.accounting_generation==first.accounting_generation);
  assert(edr_local_evidence_cache_open(path,512u,72u)==0);
  edr_local_evidence_cache_get_status(&second);assert(second.accounting_generation==first.accounting_generation+1u);
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open("/no-such-accounting-generation-directory/cache.db",512u,72u)<0);
  edr_local_evidence_cache_get_status(&third);assert(third.accounting_generation==second.accounting_generation+1u && !third.db_open);
  assert(edr_local_evidence_cache_accounting_json(&third,json,sizeof(json))==0);
  cJSON *root=cJSON_Parse(json);assert(root);
  assert((uint64_t)cJSON_GetObjectItemCaseSensitive(root,"accounting_generation")->valuedouble==third.accounting_generation);
  cJSON_Delete(root);
  uint64_t counter=UINT64_MAX-1u;
  assert(edr_local_evidence_cache_test_next_accounting_generation(&counter)==UINT64_MAX);
  assert(edr_local_evidence_cache_test_next_accounting_generation(&counter)==0u && counter==UINT64_MAX);
  assert(edr_local_evidence_cache_test_next_accounting_generation(&counter)==0u && counter==UINT64_MAX);
  edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  puts("accounting_generation reopen=1 failed_open=1 same_open_stable=1 saturated_unknown_not_reused=1");
}

#include "retirement_delete_atomicity_cases.h"

static void test_phase2_commit_fairness_and_backoff(void) {
  const int64_t now=INT64_C(1700000000000000000),old=now-INT64_C(360000000000000);
  char path[512],before_hash[65],after_hash[65];sqlite3 *db=NULL;
  EdrEvidenceCacheStatus before,failed,after;
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);s_test_monotonic_ns=UINT64_C(1000000000);
  assert(edr_local_evidence_cache_open(path,512u,72u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  retention_group_fixture(db,"drain-held",1,old,old,old+1);
  retention_group_fixture(db,"drain-a",1,old,old,old+1);
  retention_group_fixture(db,"drain-b",1,old,old,old+1);
  retention_group_fixture(db,"drain-ordinary",1,old,old,old+1);
  retention_group_fixture(db,"drain-unknown",0,old,old,old+1);
  compact_exec(db,"INSERT INTO context_facts VALUES('drain-shared','retention-endpoint','retention-tenant','{}',1,1);");
  retention_ref_fixture(db,"drain-held","drain-shared",old);
  retention_ref_fixture(db,"drain-unknown","drain-shared",old);
  /* Shared fact content remains mutable after logical retirement. A large
   * enrichment can hold its indivisible drain unit without changing scope. */
  compact_exec(db,"BEGIN IMMEDIATE;INSERT INTO context_retirement_progress(rowid,candidate_id,phase,reason) VALUES(-5,'drain-held',2,0),(1,'drain-a',2,1),(2,'drain-b',2,0);"
      "UPDATE p0_candidates SET local_retention_state='retirement_eligible' WHERE candidate_id IN('drain-held','drain-a','drain-b');COMMIT;"
      "UPDATE context_facts SET manifest_template_json=printf('%05000000d',1) WHERE fact_id='drain-shared';"
      "INSERT INTO file_evidence(endpoint_id,path,last_seen_ns) VALUES('phase2-fairness','expired-copy',1);");
  compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",before_hash);
  edr_local_evidence_cache_get_status(&before);assert(!before.maintenance_pending);
  edr_local_evidence_cache_test_fail_next_commits(1u);
  s_test_monotonic_ns+=UINT64_C(60000000000);edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&failed);
  assert(failed.maintenance_state==3u && !failed.maintenance_pending);
  compact_startup_rowset_hash(db,"SELECT * FROM p0_candidates ORDER BY candidate_id",after_hash);assert(!strcmp(before_hash,after_hash));
  assert(failed.retention_groups_retired==before.retention_groups_retired);
  for(unsigned i=0;i<100u;++i) {s_test_monotonic_ns+=UINT64_C(1000000);edr_local_evidence_cache_poll_maintenance();}
  edr_local_evidence_cache_get_status(&after);assert(after.maintenance_runs==failed.maintenance_runs);
  s_test_monotonic_ns+=UINT64_C(60000000000);
  uint64_t last_progress_runs=failed.maintenance_runs,retired_groups=failed.retention_groups_retired;
  for(unsigned i=0;i<24u;++i) {
    edr_local_evidence_cache_poll_maintenance();s_test_monotonic_ns+=UINT64_C(1000000);
    edr_local_evidence_cache_get_status(&after);
    if(after.retention_groups_retired!=retired_groups) {
      retired_groups=after.retention_groups_retired;last_progress_runs=after.maintenance_runs;
    }
  }
  edr_local_evidence_cache_get_status(&after);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id IN('drain-a','drain-b','drain-ordinary')")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM p0_candidates WHERE candidate_id IN('drain-held','drain-unknown')")==2);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM file_evidence WHERE endpoint_id='phase2-fairness'")==0);
  assert(after.maintenance_state==2u && after.maintenance_pending);
  assert(after.maintenance_runs<=last_progress_runs+9u);
  uint64_t parked_runs=after.maintenance_runs;
  for(unsigned i=0;i<100u;++i) {s_test_monotonic_ns+=UINT64_C(1000000);edr_local_evidence_cache_poll_maintenance();}
  edr_local_evidence_cache_get_status(&after);assert(after.maintenance_runs==parked_runs);
  assert(after.db_capacity_evicted>before.db_capacity_evicted && after.db_retention_evicted>before.db_retention_evicted);
  assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open(path,512u,72u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);assert(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE candidate_id='drain-held' AND phase=2")==1);
  assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);s_test_monotonic_ns=UINT64_C(1000000000);
  puts("phase2_scheduler commit_failure_unpublished=1 negative_rowid_wrap=1 held_preserved=1 ordinary_and_TTL_progress=1 bounded_park=1 reason_preserved=1 reopen=1");
}

/* An already retired owner must not lose its continuation merely because the
 * next rotating TTL stage consumes a slice. The oversized optional copy is
 * intentionally held by the existing byte budget, without delaying SQLite. */
/* Explicit diagnostic entry only: flushed boundaries survive a supervisor
 * timeout. Keep this out of both the normal suite and cost comparisons. */
static int s_phase2_diagnostic;
static void phase2_diagnostic_stage(const char *stage) {
  if (!s_phase2_diagnostic) return;
  printf("phase2_stage stage=%s monotonic_ns=%llu vfs_read_bytes=%llu vfs_write_bytes=%llu\n",
      stage, (unsigned long long)soak_monotonic_ns(),
      (unsigned long long)retention_bench_reads, (unsigned long long)retention_bench_writes);
  fflush(stdout);
}

static void test_phase2_continues_across_ttl(int benchmark) {
  const int64_t now=INT64_C(1700000000000000000), old=now-INT64_C(360000000000000);
  char path[512], before_hash[65], after_hash[65]; sqlite3 *db=NULL;
  EdrContextStore store; EdrContextRetirement disposition;
  retention_bench_vfs_parent=sqlite3_vfs_find(NULL);assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs=*retention_bench_vfs_parent;
  vfs.zName="phase2-scheduler-comparison";vfs.pNext=NULL;
  vfs.szOsFile+=(int)sizeof(RetentionBenchFile);vfs.xOpen=retention_bench_open;
  assert(sqlite3_vfs_register(&vfs,1)==SQLITE_OK);
  phase2_diagnostic_stage("prepare_begin");
  assert(make_test_sqlite_path(path,sizeof(path))==0);
  edr_local_evidence_cache_test_set_now_unix_ns(now);
  s_test_monotonic_ns=UINT64_C(1000000000);
  assert(edr_local_evidence_cache_open(path,512u,72u)==0);
  assert(sqlite3_open(path,&db)==SQLITE_OK);
  retention_group_fixture(db,"phase2-resume",1,old,old,old+1);
  retention_group_fixture(db,"phase2-keeper",0,old,old,old+1);
  compact_exec(db,
      "WITH RECURSIVE n(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM n WHERE x<8192) "
      "INSERT INTO context_facts(fact_id,endpoint_id,tenant_id,manifest_template_json,created_ns,updated_ns) "
      "SELECT printf('phase2-f%05d',x),'retention-endpoint','retention-tenant',printf('%0819d',x),1,1 FROM n;"
      "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key) "
      "SELECT fact_id,'phase2-resume',fact_id,'\"phase2-resume\"',1,'local_manifest','' FROM context_facts;"
      "INSERT INTO process_cache(endpoint_id,pid,name,last_seen_ns) VALUES('oversize-ttl',1,printf('%05000000d',1),1);");
  retention_ref_fixture(db,"phase2-keeper","phase2-f00001",old);
  assert(edr_context_store_open(&store,db)==0);
  phase2_diagnostic_stage("proof_begin");
  unsigned proof_turns=0;
  while(!compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2")) {
    compact_exec(db,"BEGIN IMMEDIATE;");
    assert(edr_context_store_retire_candidate(&store,"phase2-resume",0,128u,4096000u,NULL,NULL,&disposition)==2);
    compact_exec(db,"COMMIT;"); assert(++proof_turns<512u);
  }
  compact_startup_rowset_hash(db,"SELECT * FROM materialized_artifacts WHERE candidate_id='phase2-keeper' ORDER BY artifact_id",before_hash);
  sqlite3_int64 initial=compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='phase2-resume'");
  assert(initial>4096);
  EdrEvidenceCacheStatus before,after; edr_local_evidence_cache_get_status(&before);
  assert(before.db_bytes+before.wal_bytes<512u*1024u*1024u);
  unsigned turns=0, active_turns=0; uint64_t poll_wall=0,poll_cpu=0,poll_reads=0,poll_writes=0;
  s_test_monotonic_ns+=UINT64_C(60000000000);
  phase2_diagnostic_stage("maintenance_begin");
  while(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2") && turns<(benchmark ? 2000u : 80u)) {
    uint64_t started=soak_monotonic_ns();clock_t cpu=clock();
    uint64_t reads=retention_bench_reads,writes=retention_bench_writes;
    edr_local_evidence_cache_poll_maintenance(); ++turns;
    poll_wall+=soak_monotonic_ns()-started;poll_cpu+=(uint64_t)(clock()-cpu);
    poll_reads+=retention_bench_reads-reads;poll_writes+=retention_bench_writes-writes;
    edr_local_evidence_cache_get_status(&after);
    sqlite3_int64 refs=compact_scalar(db,"SELECT COUNT(*) FROM context_reference_projection WHERE candidate_id='phase2-resume'");
    if(after.maintenance_runs!=before.maintenance_runs) {
      ++active_turns;
      fprintf(stderr,"phase2_ttl turn=%u runs=%llu refs=%lld\n",turns,(unsigned long long)after.maintenance_runs,(long long)refs);
    }
    if(!benchmark) assert(after.maintenance_runs==before.maintenance_runs+1u);
    before=after; s_test_monotonic_ns+=benchmark ? UINT64_C(1000000000) : UINT64_C(1000000);
  }
  phase2_diagnostic_stage("verification_begin");
  assert(compact_scalar(db,"SELECT COUNT(*) FROM context_retirement_progress WHERE phase=2")==0);
  assert(compact_scalar(db,"SELECT COUNT(*) FROM process_cache WHERE endpoint_id='oversize-ttl'")==1);
  compact_startup_rowset_hash(db,"SELECT * FROM materialized_artifacts WHERE candidate_id='phase2-keeper' ORDER BY artifact_id",after_hash);
  assert(!strcmp(before_hash,after_hash));
  printf("phase2_ttl refs=%lld turns=%u active_turns=%u owner_interval_ms=%u poll_wall_us=%llu poll_cpu_us=%llu poll_read_bytes=%llu poll_write_bytes=%llu keeper=%s\n",(long long)initial,turns,active_turns,benchmark ? 1000u : 1u,
      (unsigned long long)(poll_wall/1000u),(unsigned long long)(poll_cpu*1000000u/CLOCKS_PER_SEC),
      (unsigned long long)poll_reads,(unsigned long long)poll_writes,after_hash);
  phase2_diagnostic_stage("close_begin");
  assert(sqlite3_close(db)==SQLITE_OK);edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
  edr_local_evidence_cache_test_set_now_unix_ns(0);s_test_monotonic_ns=UINT64_C(1000000000);
  assert(sqlite3_vfs_register(retention_bench_vfs_parent,1)==SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs)==SQLITE_OK);
  phase2_diagnostic_stage("complete");
}
#endif


#if defined(EDR_HAVE_SQLITE)
/* Recovery verifies a live tuple, never boot time arithmetic or PID alone.
 * The seam substitutes only that OS handle boundary; cache/SQLite/GC are real. */
typedef struct {
  EvidenceCacheMutexTimingContext gate;
  EdrBehaviorRecord *candidate;
  int result;
} ActivationGapContext;

static void activation_gap_pause(void *opaque) {
  ActivationGapContext *ctx = opaque;
#if defined(_WIN32)
  AcquireSRWLockExclusive(&ctx->gate.mutex);
  ctx->gate.ready = 1u; WakeAllConditionVariable(&ctx->gate.cond);
  while (!ctx->gate.go) assert(SleepConditionVariableSRW(&ctx->gate.cond, &ctx->gate.mutex, 10000, 0));
  ReleaseSRWLockExclusive(&ctx->gate.mutex);
#else
  assert(pthread_mutex_lock(&ctx->gate.mutex) == 0);
  ctx->gate.ready = 1u; assert(pthread_cond_broadcast(&ctx->gate.cond) == 0);
  struct timespec deadline; assert(clock_gettime(CLOCK_REALTIME, &deadline) == 0); deadline.tv_sec += 10;
  while (!ctx->gate.go) assert(pthread_cond_timedwait(&ctx->gate.cond, &ctx->gate.mutex, &deadline) == 0);
  assert(pthread_mutex_unlock(&ctx->gate.mutex) == 0);
#endif
}

#if defined(_WIN32)
static DWORD WINAPI activation_gap_alert_worker(void *opaque) {
#else
static void *activation_gap_alert_worker(void *opaque) {
#endif
  ActivationGapContext *ctx = opaque;
  EdrCommandFacts facts = {ctx->candidate->cmdline, NULL};
  ctx->result = edr_local_evidence_cache_record_alert_context(ctx->candidate, &facts);
  return 0;
}

static void activation_gap_query(const EdrBehaviorRecord *candidate, int64_t now,
                                 const char *expected_gap, int enforce) {
  EdrSoarCommandMeta meta = {0}; char out[16384];
  meta.issued_at_unix_ms = now / 1000000LL; meta.deadline_ms = 60000;
  EdrCommandResultAuthorization *a = &meta.result_authorization;
  snprintf(a->command_id, sizeof(a->command_id), "activation-query");
  snprintf(a->command_type, sizeof(a->command_type), "rtq_query");
  snprintf(a->tenant_id, sizeof(a->tenant_id), "%s", candidate->tenant_id);
  snprintf(a->endpoint_id, sizeof(a->endpoint_id), "%s", candidate->endpoint_id);
  a->expires_unix_ms = meta.issued_at_unix_ms + 60000;
  snprintf(a->content_contract, sizeof(a->content_contract),
      "{\"schema\":\"edr.command.result-purpose.v1\",\"kind\":\"cached_rtq\",\"max_bytes\":16383,\"max_rows\":50,\"window_s\":600,\"issued_unix_ms\":%lld,\"request\":{}}",
      (long long)meta.issued_at_unix_ms);
  int query_rc = edr_local_evidence_cache_query_authorized_json(a->command_id, &meta, out, sizeof(out));
  if (query_rc) fprintf(stderr, "activation query failed rc=%d cause=%s\n", query_rc, out);
  assert(query_rc == 0);
  cJSON *result = cJSON_Parse(out); assert(result);
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(result, "rows"), *row = NULL;
  const cJSON *gap = NULL; unsigned candidates = 0;
  cJSON_ArrayForEach(row, rows) {
    const cJSON *source = cJSON_GetObjectItemCaseSensitive(row, "source");
    if (cJSON_IsString(source) && !strcmp(source->valuestring, "p0_candidates")) {
      gap = cJSON_GetObjectItemCaseSensitive(row, "context_window_gap_reason"); ++candidates;
    }
  }
  assert(candidates == 1);
  assert(cJSON_IsString(gap));
  printf("activation_query gap=%s expected=%s absence_is_evidence=0\n", gap->valuestring, expected_gap);
  fflush(stdout);
  if (enforce) assert(!strcmp(gap->valuestring, expected_gap));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(result, "absence_is_evidence")));
  cJSON_Delete(result);
}

static void assert_file_scope_activation_gap(const EdrBehaviorRecord *candidate, int64_t base,
                                             int activation, int interrupted) {
  EdrAlertWindowQuery q = {
      .tenant_id = candidate->tenant_id, .endpoint_id = candidate->endpoint_id,
      .alert_id = "activation-file-alert", .source_event_id = candidate->event_id,
      .pid = candidate->pid, .process_start_key = candidate->process_start_key,
      .process_creation_filetime_100ns = candidate->process_creation_filetime_100ns,
      .source_time_ns = base, .from_ns = base - INT64_C(120000000000),
      .until_ns = base + INT64_C(120000000000),
      .expires_unix_ms = base / 1000000 + 30000, .kind = "file_write", .limit = 50, .max_bytes = 8192,
  };
  char result[8193];
  assert(edr_local_evidence_cache_query_alert_window_json(&q, result, sizeof(result)) == 0);
  cJSON *root = cJSON_Parse(result);
  assert(root && cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(root, "rows")) == 1);
  assert(!!strstr(result, "activation_gap") == activation);
  assert(!!strstr(result, "window_interrupted") == interrupted);
  printf("file_scope_gap rows=1 activation=%d interrupted=%d\n", activation, interrupted);
  cJSON_Delete(root);
}

/* Force the actual unlocked command-preparation boundary: the alert writer
 * waits while another thread finishes ordinary ingestion. No timing race or
 * fabricated post-context manifest is used by this counterfactual. */
static void test_window_activation_gap(int enforce) {
  const int64_t base = INT64_C(1793100000000000000);
  for (unsigned mode = 0; mode < 6u; ++mode) {
    char path[640], queue_path[640], id[200]; EdrBehaviorRecord candidate, event;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    assert(make_test_sqlite_path(queue_path, sizeof(queue_path)) == 0);
    edr_storage_queue_configure(8u, 24u); assert(edr_storage_queue_open(queue_path) == EDR_OK);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    s_test_monotonic_ns = UINT64_C(1000000000);
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    edr_pt_cache_init();
    init_window_replacement_candidate(&candidate, 0, base);
    snprintf(candidate.cmdline, sizeof(candidate.cmdline), "window-owner.exe --activation");
    event = candidate; event.type = EDR_EVENT_FILE_WRITE; event.net_dport = 0; event.net_dst[0] = 0;
    event.event_time_ns = base + INT64_C(1000000000);
    snprintf(event.event_id, sizeof(event.event_id), "activation-before-owner");
    snprintf(event.file_path, sizeof(event.file_path), "C:\\UserData\\activation.bin");
    if (mode == 2u) snprintf(event.tenant_id, sizeof(event.tenant_id), "different-tenant");
    if (mode == 3u) { event.process_start_key++; event.process_creation_filetime_100ns++; }
    if (mode == 4u) event.event_time_ns = base + INT64_C(61000000000);
    if (mode == 5u) snprintf(event.endpoint_id, sizeof(event.endpoint_id), "different-endpoint");
    assert(!edr_local_evidence_cache_is_candidate(&event));
    if (mode == 1u) {
      edr_local_evidence_cache_record_behavior(&event);
      edr_local_evidence_cache_test_fail_next_commits(1u);
      edr_local_evidence_cache_record_behavior(&candidate);
      assert(sqlite_table_count(path, "p0_candidates") == 0);
      EdrEvidenceCacheStatus failed; edr_local_evidence_cache_get_status(&failed);
      assert(failed.context_windows_used == 0u);
      edr_local_evidence_cache_record_behavior(&candidate);
    } else {
      ActivationGapContext ctx = {
#if defined(_WIN32)
        {SRWLOCK_INIT, CONDITION_VARIABLE_INIT, 0u, 0},
#else
        {PTHREAD_MUTEX_INITIALIZER, PTHREAD_COND_INITIALIZER, 0u, 0},
#endif
        &candidate, -99};
      edr_local_evidence_cache_test_set_alert_prepare_hook(activation_gap_pause, &ctx);
      EvidenceCacheTestThread worker = evidence_cache_test_start_thread(activation_gap_alert_worker, &ctx);
#if defined(_WIN32)
      AcquireSRWLockExclusive(&ctx.gate.mutex);
      while (!ctx.gate.ready) assert(SleepConditionVariableSRW(&ctx.gate.cond, &ctx.gate.mutex, 10000, 0));
#else
      assert(pthread_mutex_lock(&ctx.gate.mutex) == 0);
      struct timespec deadline; assert(clock_gettime(CLOCK_REALTIME, &deadline) == 0); deadline.tv_sec += 10;
      while (!ctx.gate.ready) assert(pthread_cond_timedwait(&ctx.gate.cond, &ctx.gate.mutex, &deadline) == 0);
#endif
      edr_local_evidence_cache_record_behavior(&event);
      assert(sqlite_table_count(path, "p0_candidates") == 0);
      ctx.gate.go = 1;
#if defined(_WIN32)
      WakeAllConditionVariable(&ctx.gate.cond); ReleaseSRWLockExclusive(&ctx.gate.mutex);
#else
      assert(pthread_cond_broadcast(&ctx.gate.cond) == 0);
      assert(pthread_mutex_unlock(&ctx.gate.mutex) == 0);
#endif
      evidence_cache_test_join_thread(worker); assert(ctx.result == 0);
      edr_local_evidence_cache_test_set_alert_prepare_hook(NULL, NULL);
#if !defined(_WIN32)
      assert(pthread_cond_destroy(&ctx.gate.cond) == 0); assert(pthread_mutex_destroy(&ctx.gate.mutex) == 0);
#endif
    }
    sqlite_candidate_id_for_source_event(path, candidate.event_id, id, sizeof(id));
    assert(sqlite_post_artifact_count(path, id, event.event_id) == 0);
    const char *expected = mode < 2u ? "activation_gap" : "";
    printf("activation_gap mode=%u preactivation_post_refs=0 ", mode);
    activation_gap_query(&candidate, base, expected, enforce);
    /* The missing source identity was not invented. Later ingestion uses the
     * real event id and the already active window exactly once. */
    event = candidate; event.type = EDR_EVENT_FILE_WRITE; event.net_dport = 0; event.net_dst[0] = 0;
    event.event_time_ns = base + INT64_C(2000000000);
    snprintf(event.event_id, sizeof(event.event_id), "activation-after-owner");
    snprintf(event.file_path, sizeof(event.file_path), "C:\\UserData\\after-activation.bin");
    edr_local_evidence_cache_record_behavior(&event);
    assert(sqlite_post_artifact_count(path, id, event.event_id) == 1);
    if (enforce) assert_file_scope_activation_gap(&candidate, base, mode < 2u, 0);
    edr_local_evidence_cache_close();
    edr_local_evidence_cache_test_set_window_recovery_identity(1);
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    activation_gap_query(&candidate, base, mode < 2u ? "activation_gap+service_restart_gap" : "service_restart_gap", enforce);
    if (enforce) assert_file_scope_activation_gap(&candidate, base, mode < 2u, 1);
    if (mode < 2u) {
      EdrCommandFacts facts = {candidate.cmdline, NULL};
      assert(edr_local_evidence_cache_record_alert_context(&candidate, &facts) == 0);
      edr_local_evidence_cache_close();
      edr_local_evidence_cache_test_set_window_recovery_identity(0);
      assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
      activation_gap_query(&candidate, base, "activation_gap+live_generation_unverified", enforce);
    }
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown(); cleanup_test_sqlite_path(path);
    edr_storage_queue_close(); cleanup_test_sqlite_path(queue_path);
  }
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

/* Existing VFS counts actual SQLite writes (WAL included), not estimated row
 * sizes. The workload has no extra worker and keeps the ring population fixed. */
static void test_window_activation_benchmark(void) {
  const int64_t base = INT64_C(1793100000000000000);
  retention_bench_vfs_parent = sqlite3_vfs_find(NULL); assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs = *retention_bench_vfs_parent;
  vfs.zName = "window-activation-benchmark"; vfs.pNext = NULL;
  vfs.szOsFile += (int)sizeof(RetentionBenchFile); vfs.xOpen = retention_bench_open;
  assert(sqlite3_vfs_register(&vfs, 1) == SQLITE_OK);
  for (unsigned mode = 0; mode < 4u; ++mode) {
    char path[640]; EdrBehaviorRecord candidate, event;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0); edr_pt_cache_init();
    init_window_replacement_candidate(&candidate, 0u, base);
    snprintf(candidate.cmdline, sizeof(candidate.cmdline), "window-owner.exe --benchmark");
    event = candidate; event.type = EDR_EVENT_FILE_WRITE; event.net_dport = 0; event.net_dst[0] = 0;
    if (mode == 1u || mode == 2u) {
      for (unsigned i = 0; i < 256u; ++i) {
        event.event_time_ns = base + (mode == 1u ? -INT64_C(1000000000) : INT64_C(1000000000)) + i;
        snprintf(event.event_id, sizeof(event.event_id), "activation-bench-fill-%u", i);
        snprintf(event.file_path, sizeof(event.file_path), "C:\\UserData\\fill-%u.bin", i);
        edr_local_evidence_cache_record_behavior(&event);
      }
      EdrEvidenceCacheStatus filled; edr_local_evidence_cache_get_status(&filled);
      assert(filled.hot_ring_events == 256u);
    }
    EdrCommandFacts facts = {candidate.cmdline, NULL};
    unsigned count = mode == 3u ? 50000u : 120u;
    retention_bench_reads = retention_bench_writes = retention_bench_syncs = 0;
    clock_t cpu = clock(); uint64_t wall = soak_monotonic_ns();
    for (unsigned i = 0; i < count; ++i) {
      if (mode == 3u) {
        event.event_time_ns = base + i;
        snprintf(event.event_id, sizeof(event.event_id), "activation-bench-ordinary-%u", i);
        snprintf(event.file_path, sizeof(event.file_path), "C:\\UserData\\ordinary-%u.bin", i);
        edr_local_evidence_cache_record_behavior(&event);
      } else assert(edr_local_evidence_cache_record_alert_context(&candidate, &facts) == 0);
    }
    uint64_t wall_us = (soak_monotonic_ns() - wall) / 1000u;
    uint64_t cpu_us = (uint64_t)(clock() - cpu) * 1000000u / CLOCKS_PER_SEC;
    uint64_t reads = retention_bench_reads, writes = retention_bench_writes, syncs = retention_bench_syncs;
    EdrEvidenceCacheStatus status; edr_local_evidence_cache_get_status(&status);
    printf("activation_benchmark mode=%u operations=%u wall_us=%llu cpu_us=%llu read_bytes=%llu write_bytes=%llu syncs=%llu db_bytes=%llu wal_bytes=%llu candidates=%llu\n",
        mode, count, (unsigned long long)wall_us, (unsigned long long)cpu_us,
        (unsigned long long)reads, (unsigned long long)writes, (unsigned long long)syncs,
        (unsigned long long)status.db_bytes, (unsigned long long)status.wal_bytes,
        (unsigned long long)sqlite_table_count(path, "p0_candidates"));
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown(); cleanup_test_sqlite_path(path);
  }
  assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs) == SQLITE_OK);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

#if defined(_WIN32)
/* These opt-in native checks only create a fresh synthetic database, or reopen
 * that exact one-row fixture. No installed Agent path or service is consulted. */
static int test_window_native_recovery(const char *path, int create, int hold_open) {
  sqlite3 *db = NULL; EdrLiveProcessGeneration live; char reason[128];
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  s_test_real_monotonic = 1;
  if (create) {
    const char *suffixes[] = {"", "-wal", "-shm"};
    for (unsigned i = 0; i < sizeof(suffixes)/sizeof(suffixes[0]); ++i) {
      char checked_path[700];
      int n = snprintf(checked_path, sizeof(checked_path), "%s%s", path, suffixes[i]);
      if (n < 0 || (size_t)n >= sizeof(checked_path) ||
          GetFileAttributesA(checked_path) != INVALID_FILE_ATTRIBUTES ||
          (GetLastError() != ERROR_FILE_NOT_FOUND && GetLastError() != ERROR_PATH_NOT_FOUND)) {
        fprintf(stderr, "native fixture requires a new accessible database and sidecar path\n"); return 2;
      }
    }
    if (!edr_process_generation_query_live(GetCurrentProcess(), &live, reason, sizeof(reason))) {
      fprintf(stderr, "native process generation unavailable: %s\n", reason); return 3;
    }
    FILETIME created, exited, kernel, user, wall;
    assert(GetProcessTimes(GetCurrentProcess(), &created, &exited, &kernel, &user));
    assert(live.creation_filetime_100ns == (((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime));
    GetSystemTimeAsFileTime(&wall);
    int64_t now = (int64_t)((((uint64_t)wall.dwHighDateTime << 32u) | wall.dwLowDateTime) - UINT64_C(116444736000000000)) * 100;
    EdrBehaviorRecord candidate, event; char candidate_id[200];
    init_window_replacement_candidate(&candidate, 0u, now);
    candidate.pid = live.pid; candidate.process_start_key = live.process_start_key;
    candidate.process_creation_filetime_100ns = live.creation_filetime_100ns;
    candidate.ppid = 0; candidate.parent_pid_state = EDR_PARENT_PID_UNKNOWN;
    snprintf(candidate.event_id, sizeof(candidate.event_id), "native-window-current-process");
    snprintf(candidate.cmdline, sizeof(candidate.cmdline), "synthetic-native-window-fixture");
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    EdrCommandFacts facts = {candidate.cmdline, NULL};
    assert(edr_local_evidence_cache_record_alert_context(&candidate, &facts) == 0);
    sqlite_candidate_id_for_source_event(path, candidate.event_id, candidate_id, sizeof(candidate_id));
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    int64_t floor = compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates");
    assert(sqlite3_close(db) == SQLITE_OK); db = NULL;
    edr_local_evidence_cache_close();
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active' AND context_window_gap_reason='service_restart_gap'") == 1);
    assert(compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == floor);
    event = candidate; event.type = EDR_EVENT_FILE_WRITE; event.net_dport = 0; event.net_dst[0] = 0;
    event.event_time_ns = now + 1000000;
    snprintf(event.event_id, sizeof(event.event_id), "native-window-after-reopen");
    snprintf(event.file_path, sizeof(event.file_path), "C:\\SyntheticFixture\\context.bin");
    edr_local_evidence_cache_record_behavior(&event);
    assert(sqlite_post_artifact_count(path, candidate_id, event.event_id) == 1);
    printf("native_window same_process_reopen=active real_tuple=1 pid=%u start_key=%llu creation=%llu post_refs=1 frozen_floor=1\n",
        live.pid, (unsigned long long)live.process_start_key, (unsigned long long)live.creation_filetime_100ns);
  } else {
    if (sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) != SQLITE_OK) return 2;
    if (compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") != 1 ||
        compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE endpoint_id='ep-window-replacement' AND tenant_id='tenant-window'") != 1) {
      fprintf(stderr, "not the dedicated native window fixture\n"); sqlite3_close(db); return 2;
    }
    char candidate_id[200];
    sqlite_candidate_id_for_source_event(path, "native-window-current-process", candidate_id, sizeof(candidate_id));
    int64_t old_pid = compact_scalar(db, "SELECT pid FROM p0_candidates");
    int64_t floor = compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates");
    assert(sqlite3_close(db) == SQLITE_OK); db = NULL;
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active'") == 0);
    assert(compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == floor);
    sqlite3_stmt *st = NULL;
    assert(sqlite3_prepare_v2(db, "SELECT context_window_state,context_window_gap_reason FROM p0_candidates", -1, &st, NULL) == SQLITE_OK);
    assert(sqlite3_step(st) == SQLITE_ROW);
    printf("native_window old_process_or_boot_reopen=%s reason=%s old_pid=%lld current_pid=%lu real_identity_boundary=1 frozen_floor=1\n",
        sqlite3_column_text(st, 0), sqlite3_column_text(st, 1), (long long)old_pid, GetCurrentProcessId());
    assert(sqlite3_finalize(st) == SQLITE_OK);
  }
  if (hold_open) {
    assert(create);
    printf("native_window committed_open_ready=1 bounded_hold_ms=90000\n");
    fflush(stdout);
    Sleep(90000);
  }
  assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close();
  s_test_real_monotonic = 0;
  return 0;
}

static int test_window_native_terminated_process(const char *path) {
  char self[2048], command[4096]; STARTUPINFOA startup; PROCESS_INFORMATION child;
  DWORD n = GetModuleFileNameA(NULL, self, sizeof(self));
  if (!n || n >= sizeof(self) || strchr(path, '"')) return 2;
  int length = snprintf(command, sizeof(command), "\"%s\" --window-native-create \"%s\"", self, path);
  if (length < 0 || (size_t)length >= sizeof(command)) return 2;
  memset(&startup, 0, sizeof(startup)); startup.cb = sizeof(startup);
  memset(&child, 0, sizeof(child));
  assert(CreateProcessA(self, command, NULL, NULL, FALSE, 0, NULL, NULL, &startup, &child));
  CloseHandle(child.hThread);
  DWORD waited = WaitForSingleObject(child.hProcess, 30000);
  if (waited != WAIT_OBJECT_0) {
    TerminateProcess(child.hProcess, 2); WaitForSingleObject(child.hProcess, 5000);
    CloseHandle(child.hProcess); return 2;
  }
  DWORD exit_code = 1; FILETIME created, exited, kernel, user;
  assert(GetExitCodeProcess(child.hProcess, &exit_code) && exit_code == 0);
  assert(GetProcessTimes(child.hProcess, &created, &exited, &kernel, &user));
  assert(exited.dwHighDateTime || exited.dwLowDateTime);
  /* Holding this handle deliberately keeps the terminated process object
   * queryable. Exact generation identity alone must not restore it as live. */
  printf("native_window terminated_process_handle_held=1 old_pid=%lu exit_time=%llu\n",
      child.dwProcessId, (unsigned long long)(((uint64_t)exited.dwHighDateTime << 32u) | exited.dwLowDateTime));
  fflush(stdout);
  int rc = test_window_native_recovery(path, 0, 0);
  CloseHandle(child.hProcess); return rc;
}
#endif

typedef enum {
  CANDIDATE_READ_OK,
  CANDIDATE_READ_PREPARE_DENIED,
  CANDIDATE_READ_BIND_TOO_BIG,
  CANDIDATE_READ_STEP_INTERRUPTED,
  CANDIDATE_READ_ROLLBACK_DENIED
} CandidateReadFault;

typedef struct {
  sqlite3 *owner;
  CandidateReadFault fault;
  unsigned before_transaction, in_transaction, after_write;
  int original_length_limit;
} CandidateReadTrace;

static int trace_candidate_read(unsigned event, void *opaque, void *statement, void *detail) {
  (void)detail;
  if (event != SQLITE_TRACE_STMT) return 0;
  CandidateReadTrace *trace = opaque;
  const char *sql = sqlite3_sql(statement);
  if (!sql) return 0;
  if (trace->fault == CANDIDATE_READ_BIND_TOO_BIG && !strcmp(sql, "BEGIN IMMEDIATE;")) {
    /* Apply the length limit after the caller's separate admission lookup. */
    trace->original_length_limit = sqlite3_limit(trace->owner, SQLITE_LIMIT_LENGTH, 32);
  }
  int state_read = !strcmp(sql,
      "SELECT context_post_until_ns,local_retention_state FROM p0_candidates WHERE candidate_id=?;");
  if (state_read || !strcmp(sql, "SELECT 1 FROM p0_candidates WHERE candidate_id=? LIMIT 1;")) {
    if (sqlite3_get_autocommit(trace->owner)) ++trace->before_transaction;
    else ++trace->in_transaction;
    if (state_read && trace->fault == CANDIDATE_READ_STEP_INTERRUPTED)
      sqlite3_interrupt(trace->owner);
  }
  if (!strcmp(sql, "SELECT context_window_state,event_time_ns,context_post_until_ns "
                   "FROM p0_candidates WHERE candidate_id=? AND local_retention_state='retained';"))
    ++trace->after_write;
  return 0;
}

static int authorize_candidate_read(void *opaque, int action, const char *table,
    const char *column, const char *database, const char *trigger) {
  (void)database; (void)trigger;
  CandidateReadTrace *trace = opaque;
  if (trace->fault != CANDIDATE_READ_PREPARE_DENIED && trace->fault != CANDIDATE_READ_ROLLBACK_DENIED)
    return SQLITE_OK;
  if (action == SQLITE_READ && table && column && !strcmp(table, "p0_candidates") &&
      !strcmp(column, "local_retention_state") && !sqlite3_get_autocommit(trace->owner))
    return SQLITE_DENY;
  if (trace->fault == CANDIDATE_READ_ROLLBACK_DENIED && action == SQLITE_TRANSACTION &&
      table && !strcmp(table, "ROLLBACK"))
    return SQLITE_DENY;
  return SQLITE_OK;
}

static void check_candidate_read_counts(CandidateReadTrace *trace, const char *operation) {
  printf("candidate_read operation=%s before_transaction=%u in_transaction=%u after_write=%u\n",
         operation, trace->before_transaction, trace->in_transaction, trace->after_write);
  fflush(stdout);
  assert(trace->before_transaction == 1 && trace->in_transaction == 1 && trace->after_write == 1);
  trace->before_transaction = trace->in_transaction = trace->after_write = 0;
}

static void test_candidate_state_read_once(void) {
  const int64_t base = INT64_C(1793100000000000000);
  char path[640], before_hash[65], after_hash[65];
  sqlite3 *reader = NULL;
  EdrBehaviorRecord record, other;
  EdrEvidenceCacheStatus before, after;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(base);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  CandidateReadTrace trace = {.owner = edr_local_evidence_cache_test_sqlite_connection()};
  assert(trace.owner && sqlite3_open(path, &reader) == SQLITE_OK);
  assert(sqlite3_trace_v2(trace.owner, SQLITE_TRACE_STMT, trace_candidate_read, &trace) == SQLITE_OK);
  assert(sqlite3_set_authorizer(trace.owner, authorize_candidate_read, &trace) == SQLITE_OK);

  init_window_replacement_candidate(&record, 0u, base);
  edr_local_evidence_cache_record_behavior(&record);
  check_candidate_read_counts(&trace, "new");
  assert(compact_scalar(reader, "SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='active'") == 1);
  int64_t until = compact_scalar(reader, "SELECT context_post_until_ns FROM p0_candidates");
  int64_t freeze = compact_scalar(reader, "SELECT context_window_protect_until_active_ms FROM p0_candidates");
  assert(until == base + INT64_C(60000000000) && freeze > 0);

  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
  edr_local_evidence_cache_test_set_now_unix_ns(base + INT64_C(1000000000));
  edr_local_evidence_cache_record_behavior(&record);
  check_candidate_read_counts(&trace, "same_source");
  assert(compact_scalar(reader, "SELECT COUNT(*) FROM p0_candidates") == 1);
  assert(compact_scalar(reader, "SELECT context_post_until_ns FROM p0_candidates") == until);
  assert(compact_scalar(reader, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == freeze);

  init_floor_parent(&other, base);
  EdrCommandFacts facts = {other.cmdline, other.parent_cmdline};
  assert(edr_local_evidence_cache_record_alert_context(&other, &facts) == 0);
  check_candidate_read_counts(&trace, "explicit_alert");
  int64_t alert_freeze = compact_scalar(reader,
      "SELECT MAX(alert_context_protect_until_active_ms) FROM p0_candidates");
  assert(alert_freeze > 0);

  init_window_replacement_candidate(&other, 1u, base);
  other.process_start_key = other.process_creation_filetime_100ns = 0;
  edr_local_evidence_cache_record_behavior(&other);
  check_candidate_read_counts(&trace, "no_generation");
  compact_exec(reader,
      "BEGIN IMMEDIATE;"
      "INSERT INTO context_retirement_progress(candidate_id,phase,reason) "
      "SELECT candidate_id,2,0 FROM p0_candidates WHERE pid=97001;"
      "UPDATE p0_candidates SET local_retention_state='retirement_eligible' WHERE pid=97001;"
      "COMMIT;");
  const char *owners = "SELECT * FROM p0_candidates ORDER BY candidate_id";
  compact_startup_rowset_hash(reader, owners, before_hash);
  edr_local_evidence_cache_get_status(&before);
  edr_local_evidence_cache_record_behavior(&other);
  edr_local_evidence_cache_get_status(&after);
  assert(trace.before_transaction == 1 && trace.in_transaction == 1 && trace.after_write == 0);
  assert(after.candidate_rejected == before.candidate_rejected + 1 &&
         after.context_windows_used == before.context_windows_used && strstr(after.last_error, "already retiring"));
  compact_startup_rowset_hash(reader, owners, after_hash);
  assert(!strcmp(before_hash, after_hash));

  static const struct { CandidateReadFault fault; const char *stage; int rc; } failures[] = {
    {CANDIDATE_READ_PREPARE_DENIED, "prepare", SQLITE_AUTH},
    {CANDIDATE_READ_BIND_TOO_BIG, "bind", SQLITE_TOOBIG},
    {CANDIDATE_READ_STEP_INTERRUPTED, "step", SQLITE_INTERRUPT},
    {CANDIDATE_READ_ROLLBACK_DENIED, "prepare", SQLITE_AUTH},
  };
  init_window_replacement_candidate(&other, 2u, base);
  for (unsigned i = 0; i < sizeof(failures) / sizeof(failures[0]); ++i) {
    int rollback_denied = failures[i].fault == CANDIDATE_READ_ROLLBACK_DENIED;
    if (rollback_denied) {
      /* Saturate the existing metric slots, then require a new key on rejection. */
      int64_t minute = base / INT64_C(60000000000);
      edr_local_evidence_cache_get_status(&before);
      for (unsigned slot = before.metrics_minutes; slot < before.metrics_capacity; ++slot)
        metric_test_record(minute - 180 + slot, "candidate-secondary-failure");
      strcpy(other.endpoint_id, "candidate-rollback-owner");
    }
    trace.before_transaction = trace.in_transaction = trace.after_write = 0;
    trace.original_length_limit = -1;
    trace.fault = failures[i].fault;
    edr_local_evidence_cache_get_status(&before);
    edr_local_evidence_cache_record_behavior(i == 0 ? &record : &other);
    trace.fault = CANDIDATE_READ_OK;
    if (trace.original_length_limit >= 0)
      (void)sqlite3_limit(trace.owner, SQLITE_LIMIT_LENGTH, trace.original_length_limit);
    edr_local_evidence_cache_get_status(&after);
    char failure[64];
    snprintf(failure, sizeof(failure), "%s failed: sqlite=%d", failures[i].stage, failures[i].rc);
    printf("candidate_read failure=%s autocommit=%d error=%s\n",
           failure, sqlite3_get_autocommit(trace.owner), after.last_error);
    fflush(stdout);
    assert(strstr(after.last_error, failure));
    assert((strstr(after.last_error, "rollback did not finish") != NULL) == rollback_denied);
    assert(sqlite3_get_autocommit(trace.owner) != rollback_denied);
    assert(trace.before_transaction == 1 && trace.after_write == 0);
    if (rollback_denied) {
      assert(before.metrics_minutes == before.metrics_capacity &&
             after.metric_write_failures == before.metric_write_failures + 1 &&
             after.metric_unrecorded == before.metric_unrecorded + 1);
      puts("candidate_read metric_handoff_failed=1 primary_lookup_error_preserved=1");
    }
    assert(after.candidate_transaction_failures == before.candidate_transaction_failures + 1 &&
           after.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] ==
               before.candidate_failure_reasons[EDR_EVIDENCE_FAILURE_STORAGE] + 1 &&
           after.p0_candidates_written == before.p0_candidates_written &&
           after.artifacts_written == before.artifacts_written &&
           after.context_windows_used == before.context_windows_used);
    compact_startup_rowset_hash(reader, owners, after_hash);
    assert(!strcmp(before_hash, after_hash));
  }
  edr_local_evidence_cache_record_behavior(&other);
  assert(!sqlite3_get_autocommit(trace.owner));
  assert(compact_scalar(reader, "SELECT COUNT(*) FROM p0_candidates WHERE pid=97002") == 0);
  assert(sqlite3_trace_v2(trace.owner, 0, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_set_authorizer(trace.owner, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_window_recovery_identity(1);
  assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
  edr_local_evidence_cache_record_behavior(&other);
  assert(compact_scalar(reader, "SELECT COUNT(*) FROM p0_candidates WHERE pid=97002 AND context_window_state='active'") == 1);
  assert(compact_scalar(reader, "SELECT context_post_until_ns FROM p0_candidates WHERE pid=97000") == until);
  assert(compact_scalar(reader, "SELECT context_window_protect_until_active_ms FROM p0_candidates WHERE pid=97000") == freeze);
  assert(compact_scalar(reader, "SELECT MAX(alert_context_protect_until_active_ms) FROM p0_candidates") == alert_freeze);
  printf("candidate_read retained_deadline=%lld window_freeze=%lld alert_freeze=%lld "
         "retiring_refused=1 next_candidate_after_reopen=1\n",
         (long long)until, (long long)freeze, (long long)alert_freeze);

  assert(sqlite3_close(reader) == SQLITE_OK);
  edr_local_evidence_cache_close();
  cleanup_test_sqlite_path(path);
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
}

static void test_window_recovery_failures_and_frozen_policy(void) {
  const int64_t base = INT64_C(1793100000000000000);
  for (unsigned mode = 0; mode < 5; ++mode) {
    char path[640], candidate_id[200]; sqlite3 *db = NULL;
    EdrBehaviorRecord candidate, context;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    s_test_monotonic_ns = UINT64_C(1000000000);
    test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
    assert(edr_local_evidence_cache_open(path, 8u, 1u) == 0);
    init_window_replacement_candidate(&candidate, 0u, base);
    context = candidate; context.type = EDR_EVENT_FILE_WRITE; context.net_dport = 0;
    context.net_dst[0] = '\0'; context.event_time_ns = base - INT64_C(1000000000);
    snprintf(context.event_id, sizeof(context.event_id), "frozen-pre-context");
    snprintf(context.file_path, sizeof(context.file_path), "C:\\UserData\\pre.bin");
    assert(!edr_local_evidence_cache_is_candidate(&context));
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_record_behavior(&candidate);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    int64_t created = compact_scalar(db, "SELECT created_ns FROM p0_candidates");
    int64_t until = compact_scalar(db, "SELECT context_post_until_ns FROM p0_candidates");
    int64_t floor = compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates");
    assert(until == base + INT64_C(60000000000));
    assert(floor == floor_active_ms(db) + 60000);
    assert(sqlite3_exec(db, "UPDATE p0_candidates SET context_window_protect_until_active_ms=0;", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    assert(sqlite3_exec(db, "UPDATE p0_candidates SET context_window_protect_until_active_ms=context_window_protect_until_active_ms+1;", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    assert(sqlite3_exec(db, "UPDATE p0_candidates SET local_retention_state='retirement_eligible';", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    assert(sqlite3_exec(db, "DELETE FROM p0_candidates;", NULL, NULL, NULL) == SQLITE_CONSTRAINT);
    test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "120");
    edr_local_evidence_cache_test_set_now_unix_ns(base + INT64_C(1000000000));
    edr_local_evidence_cache_record_behavior(&candidate);
    assert(compact_scalar(db, "SELECT created_ns FROM p0_candidates") == created);
    assert(compact_scalar(db, "SELECT context_post_until_ns FROM p0_candidates") == until);
    assert(compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == floor);
    assert(compact_scalar(db, "SELECT COUNT(*) FROM context_reference_projection") == 0);
    assert(compact_scalar(db, "SELECT context_pre_count FROM p0_candidates") == 1);
    char bundle[16384];
    sqlite_bundle_manifest_for_source_event(path, candidate.event_id, bundle, sizeof(bundle));
    cJSON *manifest = cJSON_Parse(bundle); assert(manifest);
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(manifest, "context")) == 1);
    cJSON *post_window = cJSON_GetObjectItemCaseSensitive(manifest, "post_window_s");
    assert(cJSON_IsNumber(post_window) && post_window->valuedouble == 60);
    cJSON_Delete(manifest);
    sqlite_candidate_id_for_source_event(path, candidate.event_id, candidate_id, sizeof(candidate_id));
    edr_local_evidence_cache_close();
    edr_local_evidence_cache_test_set_window_recovery_identity(mode == 1u || mode == 4u ? 0 : 1);
    s_test_monotonic_ns = mode == 2u ? 0u : mode == 3u ? UINT64_C(62000000000) : UINT64_C(2000000000);
    int64_t reopen_now = mode == 3u ? base + INT64_C(61000000000) :
        mode == 4u ? base + INT64_C(7200000000000) : base + INT64_C(2000000000);
    edr_local_evidence_cache_test_set_now_unix_ns(reopen_now);
    assert(edr_local_evidence_cache_open(path, 8u, 1u) == 0);
    const char *expected = mode == 0u ? "active" : mode == 3u ? "expired" : "interrupted";
    char query[256]; snprintf(query, sizeof(query), "SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='%s'", expected);
    assert(compact_scalar(db, query) == 1);
    assert(compact_scalar(db, "SELECT context_post_until_ns FROM p0_candidates") == until);
    assert(compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == floor);
    if (mode == 1u || mode == 3u) {
      EdrEvidenceCacheStatus before, after;
      edr_local_evidence_cache_get_status(&before);
      edr_local_evidence_cache_record_behavior(&candidate);
      edr_local_evidence_cache_get_status(&after);
      assert(after.p0_candidates_written == before.p0_candidates_written + 1 &&
             after.context_windows_used == before.context_windows_used);
      assert(compact_scalar(db, query) == 1);
      assert(compact_scalar(db, "SELECT context_post_until_ns FROM p0_candidates") == until);
      assert(compact_scalar(db, "SELECT context_window_protect_until_active_ms FROM p0_candidates") == floor);
    }
    context = candidate; context.type = EDR_EVENT_FILE_WRITE; context.net_dport = 0;
    context.net_dst[0] = '\0'; context.event_time_ns = base + INT64_C(3000000000);
    snprintf(context.event_id, sizeof(context.event_id), "recovery-post");
    snprintf(context.file_path, sizeof(context.file_path), "C:\\UserData\\recover.bin");
    edr_local_evidence_cache_record_behavior(&context);
    assert(sqlite_post_artifact_count(path, candidate_id, context.event_id) == (mode == 0u ? 1u : 0u));
    if (mode == 0u) {
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE context_window_gap_reason='service_restart_gap'") == 1);
      /* A later verification failure must not be hidden behind the first gap. */
      edr_local_evidence_cache_close();
      edr_local_evidence_cache_test_set_window_recovery_identity(0);
      assert(edr_local_evidence_cache_open(path, 8u, 1u) == 0);
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates WHERE context_window_state='interrupted' AND context_window_gap_reason='live_generation_unverified'") == 1);
    }
    if (mode == 4u) {
      /* Two-hour wall jump cannot consume the outstanding active-time floor. */
      edr_local_evidence_cache_test_set_retention_monotonic_ms(2000);
      s_test_monotonic_ns += UINT64_C(61000000000); retention_poll();
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 1);
      edr_local_evidence_cache_test_set_retention_monotonic_ms(62001);
      s_test_monotonic_ns += UINT64_C(61000000000); retention_poll();
      assert(compact_scalar(db, "SELECT COUNT(*) FROM p0_candidates") == 0);
    }
    printf("window_recovery mode=%u state=%s frozen_policy=1 frozen_active_floor=1 post_refs=%u\n",
        mode, expected, mode == 0u ? 1u : 0u);
    assert(sqlite3_close(db) == SQLITE_OK); edr_local_evidence_cache_close(); cleanup_test_sqlite_path(path);
  }
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = UINT64_C(1000000000);
}

/* Same production entry points and identities, four fixed invocation orders.
 * Probe mode records the old mechanism; contract mode requires the fix. */
static void test_window_entry_order_and_recovery(int enforce) {
  const int64_t base = INT64_C(1793100000000000000);
  for (unsigned mode = 0u; mode < 5u; ++mode) {
    char path[640], candidate_id[200];
    EdrBehaviorRecord candidate, context;
    EdrEvidenceCacheStatus status;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base);
    s_test_monotonic_ns = UINT64_C(1000000000);
    test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
    assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    edr_pt_cache_init();
    init_window_replacement_candidate(&candidate, 0u, base);
    snprintf(candidate.cmdline, sizeof(candidate.cmdline), "window-owner.exe --fixture");
    EdrCommandFacts commands = {candidate.cmdline, NULL};
    if (mode == 3u) { candidate.net_dport = 80u; assert(!edr_local_evidence_cache_is_candidate(&candidate)); }
    if (mode == 1u || mode == 4u) edr_local_evidence_cache_record_behavior(&candidate);
    if (mode != 4u) assert(edr_local_evidence_cache_record_alert_context(&candidate, &commands) == 0);
    if (mode == 0u || mode == 3u) edr_local_evidence_cache_record_behavior(&candidate);
    if (mode == 4u) {
      edr_local_evidence_cache_test_set_window_recovery_identity(1);
      edr_local_evidence_cache_close();
      edr_local_evidence_cache_test_set_now_unix_ns(base + INT64_C(1000000000));
      s_test_monotonic_ns += UINT64_C(1000000000);
      assert(edr_local_evidence_cache_open(path, 8u, 24u) == 0);
    }
    sqlite_candidate_id_for_source_event(path, candidate.event_id, candidate_id, sizeof(candidate_id));
    context = candidate; context.type = EDR_EVENT_FILE_WRITE;
    context.event_time_ns = base + INT64_C(2000000000);
    context.net_dport = 0; context.net_dst[0] = '\0';
    snprintf(context.event_id, sizeof(context.event_id), "window-post-fixture");
    snprintf(context.file_path, sizeof(context.file_path), "C:\\UserData\\window-fixture.bin");
    assert(!edr_local_evidence_cache_is_candidate(&context));
    edr_local_evidence_cache_record_behavior(&context);
    edr_local_evidence_cache_get_status(&status);
    uint64_t post = sqlite_post_artifact_count(path, candidate_id, context.event_id);
    printf("window_lifecycle mode=%u candidates=%llu windows=%u post_refs=%llu\n", mode,
        (unsigned long long)sqlite_table_count(path, "p0_candidates"), status.context_windows_used,
        (unsigned long long)post);
    fflush(stdout);
    if (enforce) assert(post == 1u);
    edr_local_evidence_cache_close(); edr_pt_cache_shutdown(); cleanup_test_sqlite_path(path);
    edr_local_evidence_cache_test_set_window_recovery_identity(-1);
  }
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns = UINT64_C(1000000000);
}
#endif

#include "retained_context_recall_cases.h"
#include "window_recovery_budget_cases.h"
#include "alert_window_recall_cases.h"
#include "alert_window_contention_cases.h"
#include "alert_window_live_contention_cases.h"
#include "alert_window_pre_page_cases.h"
#include "owner_manifest_frame_cases.h"

#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
#include "file_write_history_pilot_cases.h"
#endif

#if defined(EDR_HAVE_SQLITE)
#include "dense_owner_range_witness.h"
#endif

#if defined(EDR_HAVE_SQLITE)
/* Simulate an SQLite build whose fresh connection chooses 2 KiB. This runs
 * during sqlite3_open, before the cache owner or the fixture creates tables. */
static int s_test_page_size_initialize_during_open;
static const char *s_test_page_size_race_sql;
static int s_test_page_size_check_header;
static sqlite3 *s_test_page_size_race_reader;
static uint8_t s_test_page_size_race_db_digest[32];

static void finish_page_size_race(int commit) {
  if (!s_test_page_size_race_reader) return;
  compact_exec(s_test_page_size_race_reader, commit ? "COMMIT;" : "ROLLBACK;");
  assert(sqlite3_close(s_test_page_size_race_reader) == SQLITE_OK);
  s_test_page_size_race_reader = NULL;
}

static int test_page_size_race(unsigned event, void *arg, void *statement, void *details) {
  (void)details;
  assert(event == SQLITE_TRACE_STMT);
  sqlite3 *owner = arg;
  const char *sql = sqlite3_sql(statement);
  if (s_test_page_size_race_sql && sql && !strcmp(sql, s_test_page_size_race_sql)) {
    s_test_page_size_race_sql = NULL;
    const char *path = sqlite3_db_filename(owner, "main");
    assert(sqlite3_open_v2(path, &s_test_page_size_race_reader, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
    compact_exec(s_test_page_size_race_reader, "PRAGMA auto_vacuum=NONE;");
    const int lock_only = !strcmp(sql, "PRAGMA main.user_version=0;");
    if (lock_only) compact_exec(s_test_page_size_race_reader, "BEGIN IMMEDIATE;");
    compact_exec(s_test_page_size_race_reader, "CREATE TABLE page_size_probe(value INTEGER);"
        "INSERT INTO page_size_probe VALUES(42);");
    if (!lock_only) {
      compact_exec(s_test_page_size_race_reader, "BEGIN;SELECT value FROM page_size_probe;");
      assert(rejected_format_file_digest(path, s_test_page_size_race_db_digest) == 4096);
    }
  } else if (s_test_page_size_check_header && sql && !strcmp(sql, "PRAGMA journal_mode=WAL;")) {
    s_test_page_size_check_header = 0;
    const char *path = sqlite3_db_filename(owner, "main");
    uint8_t page[16 + 2], digest[32];
    assert(rejected_format_file_digest(path, digest) == 4096);
    FILE *file = fopen(path, "rb"); assert(file);
    assert(fread(page, 1, sizeof(page), file) == sizeof(page) && fclose(file) == 0);
    assert(!memcmp(page, "SQLite format 3", 16) && page[16] == 16 && page[17] == 0);
  }
  return 0;
}

static int test_nondefault_page_size(sqlite3 *db, char **error, const struct sqlite3_api_routines *api) {
  (void)api;
  int rc = sqlite3_exec(db, "PRAGMA main.page_size=2048;", NULL, NULL, error);
  if (rc == SQLITE_OK && (s_test_page_size_race_sql || s_test_page_size_check_header))
    rc = sqlite3_trace_v2(db, SQLITE_TRACE_STMT, test_page_size_race, db);
  if (rc == SQLITE_OK && s_test_page_size_initialize_during_open) {
    s_test_page_size_initialize_during_open = 0;
    sqlite3 *other = NULL;
    rc = sqlite3_open_v2(sqlite3_db_filename(db, "main"), &other, SQLITE_OPEN_READWRITE, NULL);
    if (rc == SQLITE_OK)
      rc = sqlite3_exec(other, "CREATE TABLE page_size_probe(value INTEGER);"
                              "INSERT INTO page_size_probe VALUES(42);", NULL, NULL, error);
    if (other) sqlite3_close(other);
  }
  return rc;
}

static void test_cache_page_size_contract(int emulate_default) {
  char path[512];
  sqlite3 *db = NULL;
  assert(make_test_sqlite_path(path, sizeof(path)) == 0);
  if (emulate_default) {
    assert(sqlite3_auto_extension((void (*)(void))test_nondefault_page_size) == SQLITE_OK);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(compact_scalar(db, "PRAGMA page_size") == 2048 && compact_scalar(db, "PRAGMA page_count") == 0);
    assert(sqlite3_close(db) == SQLITE_OK);
  }
  s_test_page_size_check_header = emulate_default;
  assert(edr_local_evidence_cache_open(path, 8, 24) == 0);
  assert(s_test_page_size_check_header == 0);
  edr_local_evidence_cache_close();
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  assert(compact_scalar(db, "PRAGMA page_size") == 4096);
  assert(sqlite3_close(db) == SQLITE_OK);
  cleanup_test_sqlite_path(path);

  if (emulate_default) {
    /* The file-length sample precedes this real competing connection's first
     * DDL. The owner must recognize the initialized 2 KiB database on open. */
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    s_test_page_size_initialize_during_open = 1;
    assert(edr_local_evidence_cache_open(path, 8, 24) == 0);
    assert(s_test_page_size_initialize_during_open == 0);
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(compact_scalar(db, "PRAGMA page_size") == 2048);
    assert(compact_scalar(db, "SELECT value FROM page_size_probe") == 42);
    assert(sqlite3_close(db) == SQLITE_OK);
    edr_local_evidence_cache_close();
    cleanup_test_sqlite_path(path);
    const char *const before[] = {"BEGIN;", "PRAGMA main.user_version=0;"};
    for (unsigned i = 0; i < sizeof(before) / sizeof(before[0]); ++i) {
      assert(make_test_sqlite_path(path, sizeof(path)) == 0);
      s_test_page_size_race_sql = before[i];
      int opened = edr_local_evidence_cache_open(path, 8, 24);
      assert(s_test_page_size_race_sql == NULL);
      assert(opened == -1);
      if (i) {
        EdrEvidenceCacheStatus status;
        edr_local_evidence_cache_get_status(&status);
        assert(!status.db_open && strstr(status.last_error, "locked"));
        uint8_t uncommitted[32];
        assert(rejected_format_file_digest(path, uncommitted) == 0);
      }
      finish_page_size_race(i != 0);
      uint8_t after[32];
      assert(rejected_format_file_digest(path, after) == 4096);
      if (!i) assert(!memcmp(s_test_page_size_race_db_digest, after, sizeof(after)));
      assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
      assert(compact_scalar(db, "PRAGMA page_size") == 2048);
      assert(compact_scalar(db, "SELECT value FROM page_size_probe") == 42);
      assert(sqlite3_close(db) == SQLITE_OK);
      printf("cache_page_size_race stage=%s winning_2k_value_preserved=1\n",
          i ? "write_lock_after_empty_snapshot" : "created_before_transaction");
      cleanup_test_sqlite_path(path);
    }
    assert(sqlite3_cancel_auto_extension((void (*)(void))test_nondefault_page_size) == 1);
  }

  for (int size = 2048; size <= 8192; size *= 4) {
    char sql[80], wal[528], before[65], after[65];
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    snprintf(sql, sizeof(sql), "PRAGMA page_size=%d;PRAGMA auto_vacuum=INCREMENTAL;PRAGMA journal_mode=WAL;", size);
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    compact_exec(db, sql);
    compact_exec(db, "CREATE TABLE page_size_probe(value INTEGER);");
    assert(sqlite3_close(db) == SQLITE_OK);
    const int64_t now = INT64_C(1750061200000000101);
    EdrBehaviorRecord *record = calloc(1, sizeof(*record)); assert(record);
    init_floor_parent(record, now);
    edr_local_evidence_cache_test_set_now_unix_ns(now);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    assert(edr_local_evidence_cache_open(path, 8, 24) == 0);
    EdrCommandFacts facts = {record->cmdline, record->parent_cmdline};
    assert(edr_local_evidence_cache_record_alert_context(record, &facts) == 0);
    edr_local_evidence_cache_close();
    assert(sqlite3_open(path, &db) == SQLITE_OK);
    assert(sqlite3_db_config(db, SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, 1, NULL) == SQLITE_OK);
    assert(sqlite3_wal_checkpoint_v2(db, NULL, SQLITE_CHECKPOINT_TRUNCATE, NULL, NULL) == SQLITE_OK);
    parent_fixture_owner_hash(db, record->pid, before);
    uint8_t main_before[32], main_after[32];
    long main_bytes = rejected_format_file_digest(path, main_before);
    compact_exec(db, "INSERT INTO page_size_probe VALUES(77);");
    assert(sqlite3_close(db) == SQLITE_OK);
    assert(rejected_format_file_digest(path, main_after) == main_bytes);
    assert(!memcmp(main_before, main_after, sizeof(main_before)));
    snprintf(wal, sizeof(wal), "%s-wal", path);
    assert(rejected_format_file_digest(wal, main_after) > 32);
    assert(edr_local_evidence_cache_open(path, 8, 24) == 0);
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    assert(compact_scalar(db, "PRAGMA page_size") == size);
    assert(compact_scalar(db, "SELECT value FROM page_size_probe") == 77);
    parent_fixture_owner_hash(db, record->pid, after);
    assert(!strcmp(before, after));
    EdrParentContextQuery q = floor_query(record, now);
    parent_pressure_query(&q, "preexisting_page_size", 1);
    assert(sqlite3_close(db) == SQLITE_OK);
    edr_local_evidence_cache_close();
    assert(rejected_format_file_digest(path, main_after) == main_bytes);
    printf("cache_page_size existing=%d main_eof=%ld wal_committed=1 historical_owner_preserved=1\n", size, main_bytes);
    cleanup_test_sqlite_path(path);
    free(record);
  }
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
}
#endif

int main(int argc, char **argv) {
#if defined(EDR_HAVE_SQLITE) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  if (argc == 2 && !strcmp(argv[1], "--file-write-history-pilot")) {
    test_file_write_history_pilot();
    return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc == 2 && strcmp(argv[1], "--startup-page-size-contract") == 0) {
    test_cache_page_size_contract(1); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--candidate-state-read-once")) {
    test_candidate_state_read_once(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--reclaim-nondefault-page-size") == 0) {
    assert(sqlite3_auto_extension((void (*)(void))test_nondefault_page_size) == SQLITE_OK);
    char path[512]; sqlite3 *db = NULL;
    assert(make_test_sqlite_path(path, sizeof(path)) == 0);
    assert(edr_local_evidence_cache_open(path, 8, 24) == 0);
    assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    fprintf(stderr, "reclaim_nondefault_owner_page_size=%lld\n", (long long)compact_scalar(db, "PRAGMA page_size"));
    assert(sqlite3_close(db) == SQLITE_OK);
    edr_local_evidence_cache_close();cleanup_test_sqlite_path(path);
    test_incremental_reclaim_is_bounded_and_preserves_evidence();
    assert(sqlite3_cancel_auto_extension((void (*)(void))test_nondefault_page_size) == 1);
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "--reject-committed-wal-format")) {
    test_reject_committed_wal_format(argv[2]);
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "--dense-owner-range")) {
    run_dense_owner_range_witness(argv[2]);
    return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE) && defined(EDR_HAVE_ZSTD)
  if (argc == 2 && !strcmp(argv[1], "--owner-manifest-frame")) {
    test_owner_manifest_frame(); return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc == 2 && !strcmp(argv[1], "--file-target-fidelity")) {
    test_file_target_fidelity(); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--rtq-candidate-scan-coverage")) {
    test_rtq_candidate_scan_coverage(); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--registry-pre-window-contract")) {
    test_alert_window_recall_contract(1);
    test_alert_window_invalid_network_fields();
    test_registry_sidecar_wrap();
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--alert-window-contention")) {
    test_alert_window_contention(); return 0;
  }
#if defined(_WIN32)
  if (argc == 2 && !strcmp(argv[1], "--alert-window-live-contention")) {
    test_alert_window_live_contention(); return 0;
  }
#endif
  if (argc == 2 && !strcmp(argv[1], "--alert-window-recall")) {
    test_window_metadata_commit_boundary();
    test_alert_window_recall();
    test_alert_window_pre_page();
    test_registry_source_fidelity(); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--registry-source-fidelity")) {
    test_registry_source_fidelity();
    test_registry_transition_optional_allocation();
    return 0;
  }
  if(argc==2 && (!strcmp(argv[1],"--window-recovery-budget") || !strcmp(argv[1],"--window-recovery-budget-probe"))) {
    test_window_recovery_budget(!strcmp(argv[1],"--window-recovery-budget")); return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  if(argc==2 && (!strcmp(argv[1],"--retained-context-recall") || !strcmp(argv[1],"--retained-context-probe"))) {
    int enforce=!strcmp(argv[1],"--retained-context-recall");
    test_retained_context_recall(enforce);
    if(enforce) {
      test_retained_context_unknown_actor(); test_retained_context_adjacent_ns(0); test_retained_context_adjacent_ns(1);
      test_retained_context_scientific_time();
    }
    return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc == 2 && !strcmp(argv[1], "--window-activation-benchmark")) { test_window_activation_benchmark(); return 0; }
#if defined(_WIN32)
  if (argc == 3 && !strcmp(argv[1], "--window-native-terminated-process")) {
    return test_window_native_terminated_process(argv[2]);
  }
  if (argc == 3 && (!strcmp(argv[1], "--window-native-create") || !strcmp(argv[1], "--window-native-check") ||
                   !strcmp(argv[1], "--window-native-create-hold"))) {
    return test_window_native_recovery(argv[2], strcmp(argv[1], "--window-native-check") != 0,
        !strcmp(argv[1], "--window-native-create-hold"));
  }
#endif
  if (argc == 2 && (!strcmp(argv[1], "--window-activation-probe") || !strcmp(argv[1], "--window-activation-contract"))) {
    test_window_activation_gap(!strcmp(argv[1], "--window-activation-contract")); return 0;
  }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc==2 && !strcmp(argv[1],"--preclock-window-compat")) { test_startup_preclock_owner_integrity(); return 0; }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc==2 && (!strcmp(argv[1],"--window-lifecycle-probe") || !strcmp(argv[1],"--window-lifecycle-contract"))) { test_window_entry_order_and_recovery(!strcmp(argv[1],"--window-lifecycle-contract")); if (!strcmp(argv[1],"--window-lifecycle-contract")) test_window_recovery_failures_and_frozen_policy(); return 0; }
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc==2 && !strcmp(argv[1],"--retirement-delete-atomicity")) {
    test_retirement_delete_failure_boundaries(); return 0;
  }
  if (argc==2 && !strcmp(argv[1],"--phase2-continuation")) {
    test_phase2_continues_across_ttl(0);test_phase2_commit_fairness_and_backoff();test_accounting_generation_reopen();return 0;
  }
  if (argc==2 && !strcmp(argv[1],"--retention-cost-diagnostic")) {
    test_retention_cost_diagnostic();return 0;
  }
#ifdef EDR_RETENTION_SYNC_ATTRIBUTION
  if (argc==2 && !strcmp(argv[1],"--sync-probe-contract")) return rs_contract()==0 ? 0 : 1;
#endif
  if (argc==2 && !strcmp(argv[1],"--phase2-diagnostic")) {
    s_phase2_diagnostic=1;test_phase2_continues_across_ttl(0);return 0;
  }
  if (argc==2 && !strcmp(argv[1],"--phase2-scheduling-benchmark")) {
    test_phase2_continues_across_ttl(1); return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--context-writer-reuse")) {
    test_context_writer_transaction_reuse();
    test_context_fanout_owner_set_is_atomic();
    test_context_fanout_owner_set_maximum();
    test_post_context_exact_replay_charges_only_durable_changes();
    test_critical_context_high_fanout_is_atomically_bounded();
    test_candidate_commit_failure_leaves_no_dedupe_or_context_state();
    return 0;
  }
  if (argc==2 && !strcmp(argv[1],"--startup-retirement-transient-page")) {
    test_startup_retirement_transient_page(0u);test_startup_retirement_transient_page(30u);return 0;
  }
  if (argc==2 && !strcmp(argv[1],"--startup-preclock")) {
    test_startup_preclock_full(0,0);test_startup_preclock_full(1,0);
    test_startup_preclock_full(0,1);test_startup_preclock_full(1,1);
    test_startup_preclock_full(0,2);test_startup_preclock_full(0,3);test_startup_preclock_full(0,4);return 0;
  }
#endif
  if (argc >= 2 && strcmp(argv[1], "--normal-open-work-copy") == 0) {
#if defined(_WIN32) && defined(EDR_HAVE_SQLITE) && defined(EDR_LOCAL_EVIDENCE_CACHE_TESTING)
    if (argc == 4) return run_normal_open_work_copy(argv[2], argv[3]);
#endif
    fprintf(stderr, "work-copy rehearsal requires native Windows SQLite test build, token and approved manifest SHA\n");
    return 2;
  }
#if defined(EDR_HAVE_SQLITE)
  if (argc == 2 && strcmp(argv[1], "--compact-startup-near-cap") == 0) {
    test_compact_startup_near_cap(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--compact-startup-contract") == 0) {
    test_compact_startup_contract();
    test_compact_startup_near_cap();
    test_compact_startup_checkpoint_refusal(0);
    test_compact_startup_checkpoint_refusal(1);
    test_post_context_exact_replay_charges_only_durable_changes();
    test_critical_context_high_fanout_is_atomically_bounded();
    test_candidate_commit_failure_leaves_no_dedupe_or_context_state();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--public-context6000-critical") == 0)
    return context6000_workload(0);
  if (argc == 2 && strcmp(argv[1], "--public-context6000-ordinary") == 0)
    return context6000_workload(1);
#endif
#if !defined(_WIN32)
  s_test_executable = argv[0];
#endif
#if defined(EDR_HAVE_SQLITE)
  if (argc == 2 && strcmp(argv[1], "--capacity-admission-contract") == 0) {
    s_capacity_admission_observe = 1;
    test_existing_candidate_update_honors_capacity();
    test_candidate_live_size_query_failure_is_storage();
    test_pressure_continuation_postwrite_refusal(0);
    test_pressure_continuation_postwrite_refusal(1);
    test_candidate_commit_failure_leaves_no_dedupe_or_context_state();
    test_physical_floor_rejects_evidence_copy();
    printf("capacity_admission_contract cases=7 observations=%u observation_limit=64 "
        "prewrite_db_wal_admission=1 candidate_precommit_live_limit=1 "
        "strict_post_db_wal_limit=0 exact_commit_observed=0 peak_bound_proven=0 "
        "rollback_unconfirmed_reopen_limit_mib=16 same_cap_rollback_reopen_proven=0\n",
        s_capacity_admission_observations);
    assert(fflush(stdout) == 0);
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--startup-logical-budget-public512") == 0) {
    test_startup_logical_budget_legacy(1,0,512u); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--startup-logical-budget") == 0) {
#ifdef _WIN32
    test_cache_page_size_contract(1);
#else
    test_cache_page_size_contract(0);
#endif
    test_startup_logical_budget(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-health-snapshot") == 0) {
    test_capacity_health_snapshot_preserves_readable_owners(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--pressure-continuation-empty") == 0) {
    test_pressure_continuation_empty_reclaim_and_backoff(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--pressure-continuation-postwrite") == 0) {
    test_pressure_continuation_postwrite_refusal(0); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--pressure-continuation-rollback-failure") == 0) {
    test_pressure_continuation_postwrite_refusal(1); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-reclaim-progress-trim-baseline") == 0) {
    edr_local_evidence_cache_test_force_original_memory_trim(1);
    test_capacity_reclaim_bounded_progress_preserves_parent_floor();
    edr_local_evidence_cache_test_force_original_memory_trim(0); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-reclaim-progress") == 0) {
    test_capacity_reclaim_bounded_progress_preserves_parent_floor(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-reclaim-contract") == 0) {
    test_capacity_reclaims_free_pages_before_evicting_candidates(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-reclaim-slow-checkpoint") == 0) {
    test_capacity_reclaim_with_slow_io(30u,0u); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--capacity-reclaim-slow-read") == 0) {
    test_capacity_reclaim_with_slow_io(0u,1u); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--live-size-query-failure") == 0) {
    test_candidate_live_size_query_failure_is_storage(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--sliced-reclaim-contract") == 0) {
    test_sliced_reclaim_yields_preserves_projection_and_backoff(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--synchronous-reclaim-failure") == 0) {
    test_synchronous_reclaim_failure_preserves_owner_and_backoff(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--sliced-reclaim-slow-checkpoint") == 0) {
    test_sliced_reclaim_with_slow_checkpoint(); return 0;
  }
  if (argc == 3 && strcmp(argv[1], "--alert-parent-soak") == 0) {
    char *end = NULL; errno = 0;
    unsigned long duration = strtoul(argv[2], &end, 10);
    if (errno || !argv[2][0] || !end || *end || duration < 1u || duration > 86400u) {
      fprintf(stderr, "alert parent soak duration must be 1..86400 real seconds\n"); return 2;
    }
    return run_alert_parent_soak((unsigned)duration);
  }
  if (argc == 2 && strcmp(argv[1], "--alert-parent-context") == 0) {
    test_normal_alert_parent_context_retention();
    test_alert_parent_context_refusal_and_unresolved(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--alert-parent-pressure") == 0) {
    test_alert_parent_context_pressure_counterfactual(1); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--alert-parent-floor") == 0) {
    test_alert_parent_context_pressure_counterfactual(0);
    test_alert_parent_floor_clock_and_identity();
    test_alert_parent_floor_invalid_clock_and_legacy_guards();
    test_alert_parent_floor_post_commit_clock_regression(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--command-result-budget") == 0) {
    test_command_result_copy_budget(); return 0;
  }
  if (argc == 2 && (strcmp(argv[1], "--candidate-retention-pressure") == 0 ||
                    strcmp(argv[1], "--candidate-retention-pressure-tail") == 0)) {
    if(strcmp(argv[1], "--candidate-retention-pressure") == 0)
      test_capacity_success_does_not_throttle_next_reclaim();
    test_capacity_reserves_wal_room_below_live_limit();
    test_capacity_allows_wal_transaction_after_reclaim();
    test_runtime_pressure_preserves_unclassified_shared_context();
    test_critical_context_still_honors_retention();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--slow-checkpoint-retention") == 0) {
    test_capacity_progress_with_slow_checkpoint(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--value-retention-benchmark") == 0) {
    test_retention_value_benchmark(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--value-retention") == 0) {
    test_selected_window_and_command_fact_dependencies();
    test_authorized_query_scope_and_absence();
    test_physical_floor_rejects_evidence_copy();
    test_maintenance_query_copy_slices();
    test_physical_floor_holds_maintenance_and_startup();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--physical-maintenance") == 0) {
    test_physical_floor_holds_maintenance_and_startup(); return 0;
  }
  if (argc == 3 && strcmp(argv[1], "--candidate-parent-ownership") == 0) {
    int scenario = atoi(argv[2]);
    assert(scenario >= 0 && scenario < 9);
    test_candidate_alert_source_ownership(scenario); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--candidate-retention") == 0) {
    test_candidate_group_shared_facts_and_legacy_protection();
    test_candidate_group_delete_and_commit_rollback();
    test_candidate_retention_writer_does_not_promote_legacy();
    test_candidate_group_oversize_and_active_window();
    test_retention_accounting_maximum_width_is_bounded();
    test_candidate_retirement_cursor_skips_protected_prefix();
    test_context_prepared_before_pressure_cannot_resurrect_retired_group();
    test_candidate_retirement_respects_verified_pmfe_generation();
    return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--pmfe-query-cost") == 0) {
    test_pmfe_recovery_query_cost_and_index_upgrade(); return 0;
  }
  if (argc == 2 && strcmp(argv[1], "--retirement-progress") == 0) {
    test_candidate_retirement_resumable(); test_retirement_fence_atomic_and_last_owner(); test_retirement_literal_byte_contract(); test_retirement_rejects_new_pmfe_owner(); return 0;
  }
  if (argc == 4 && strcmp(argv[1], "--crash-retirement-progress") == 0) {
    retirement_progress_crash_child(argv[2],atoi(argv[3])); return 1;
  }
  if (argc == 4 && strcmp(argv[1], "--crash-cache-migration") == 0) {
    migration_crash_child(argv[2], atoi(argv[3])); return 1;
  }
  if (argc == 4 && strcmp(argv[1], "--crash-cache-reclaim") == 0) {
    reclaim_crash_child(argv[2], atoi(argv[3])); return 1;
  }
  if (argc == 4 && strcmp(argv[1], "--crash-cache-slice") == 0) {
    sliced_reclaim_crash_child(argv[2], atoi(argv[3])); return 1;
  }
  if (argc == 4 && strcmp(argv[1], "--crash-cache-pmfe") == 0) {
    pmfe_crash_child(argv[2],atoi(argv[3])); return 1;
  }
#else
  (void)argc; (void)argv;
#endif
  if (argc == 2 && strcmp(argv[1], "--behavior-summary") == 0) {
    test_behavior_summary_flush_coalesced_events();
    test_behavior_summary_below_threshold_no_emit();
    test_behavior_summary_local_only_flush();
    return 0;
  }
  const char *selected_suite = "all";
  unsigned completed_cases = 0;
  if (argc == 3 && strcmp(argv[1], "--suite") == 0) {
    selected_suite = argv[2];
    if (strcmp(selected_suite, "context") != 0 &&
        strcmp(selected_suite, "migration") != 0 &&
        strcmp(selected_suite, "retention") != 0) {
      fprintf(stderr, "unknown cache suite: expected context, migration or retention\n");
      return 2;
    }
  } else if (argc != 1) {
    fprintf(stderr, "unknown cache test arguments\n");
    return 2;
  }
  RUN_CACHE_CASE("context", test_pmfe_names_and_negative_values_are_not_signals());
#if defined(EDR_HAVE_SQLITE)
  RUN_CACHE_CASE("context", test_context_writer_transaction_reuse());
  RUN_CACHE_CASE("context", test_accounting_generation_reopen());
  RUN_CACHE_CASE("context", test_window_entry_order_and_recovery(1));
  RUN_CACHE_CASE("context", test_candidate_state_read_once());
  RUN_CACHE_CASE("context", test_window_activation_gap(1));
  RUN_CACHE_CASE("context", test_window_recovery_failures_and_frozen_policy());
  RUN_CACHE_CASE("context", test_window_recovery_budget(1));
  RUN_CACHE_CASE("retention", test_phase2_continues_across_ttl(0));
  RUN_CACHE_CASE("retention", test_phase2_commit_fairness_and_backoff());
  RUN_CACHE_CASE("retention", test_retirement_delete_failure_boundaries());
  for (int scenario = 0; scenario < 9; ++scenario) {
    RUN_CACHE_CASE("context", test_candidate_alert_source_ownership(scenario));
  }
  RUN_CACHE_CASE("context", test_normal_alert_parent_context_retention());
  RUN_CACHE_CASE("context", test_alert_parent_context_refusal_and_unresolved());
  RUN_CACHE_CASE("context", test_alert_parent_context_pressure_counterfactual(0));
  RUN_CACHE_CASE("context", test_alert_parent_floor_clock_and_identity());
  RUN_CACHE_CASE("context", test_alert_parent_floor_invalid_clock_and_legacy_guards());
  RUN_CACHE_CASE("context", test_alert_parent_floor_post_commit_clock_regression());
  RUN_CACHE_CASE("context", test_candidate_live_size_query_failure_is_storage());
  RUN_CACHE_CASE("retention", test_pressure_continuation_postwrite_refusal(0));
  RUN_CACHE_CASE("retention", test_pressure_continuation_postwrite_refusal(1));
  /* This full-cost contract has its own 150-second CTest. Keep the default
   * all-cases order while not charging it to the retention aggregate. */
  if (strcmp(selected_suite, "all") == 0) {
    RUN_CACHE_CASE("retention", test_pressure_continuation_empty_reclaim_and_backoff());
  }
  RUN_CACHE_CASE("context", test_pmfe_recovery_query_cost_and_index_upgrade());
  RUN_CACHE_CASE("context", test_pmfe_durable_followup_binding_and_receipt_lifecycle());
  RUN_CACHE_CASE("context", test_pmfe_recovery_retry_capacity_and_inconclusive());
  RUN_CACHE_CASE("context", test_pmfe_scope_restoration_and_corruption());
  RUN_CACHE_CASE("context", test_pmfe_abrupt_restart_durable_states());
  RUN_CACHE_CASE("context", test_pmfe_weak_scan_verdict_requires_durable_original());
  RUN_CACHE_CASE("retention", test_candidate_retirement_respects_verified_pmfe_generation());
#endif
  RUN_CACHE_CASE("context", test_delayed_file_actor_with_exact_start_key());
#if defined(EDR_HAVE_SQLITE)
  RUN_CACHE_CASE("context", test_capacity_health_snapshot_preserves_readable_owners());
  RUN_CACHE_CASE("context", test_startup_logical_budget());
  RUN_CACHE_CASE("context", test_metric_dispositions_and_resource_failures());
  RUN_CACHE_CASE("context", test_metrics_commit_watermark_restart_and_failure());
  RUN_CACHE_CASE("context", test_metrics_slot_reuse_and_failed_handoff());
  RUN_CACHE_CASE("context", test_metrics_commit_failure_close_and_retention_boundary());
  RUN_CACHE_CASE("retention", test_selected_window_and_command_fact_dependencies());
  RUN_CACHE_CASE("retention", test_authorized_query_scope_and_absence());
  RUN_CACHE_CASE("retention", test_retained_context_recall(1));
  RUN_CACHE_CASE("context", test_file_target_fidelity());
  RUN_CACHE_CASE("retention", test_retained_context_unknown_actor());
  RUN_CACHE_CASE("retention", test_retained_context_adjacent_ns(0));
  RUN_CACHE_CASE("retention", test_retained_context_adjacent_ns(1));
  RUN_CACHE_CASE("retention", test_retained_context_scientific_time());
  RUN_CACHE_CASE("retention", test_physical_floor_rejects_evidence_copy());
  RUN_CACHE_CASE("retention", test_maintenance_query_copy_slices());
  RUN_CACHE_CASE("retention", test_physical_floor_holds_maintenance_and_startup());
  RUN_CACHE_CASE("migration", test_compact_process_crash_recovery());
  RUN_CACHE_CASE("migration", test_compact_full_busy_and_unknown_format());
  RUN_CACHE_CASE("migration", test_reject_committed_wal_format("preflight"));
  RUN_CACHE_CASE("migration", test_reject_committed_wal_format("open"));
  RUN_CACHE_CASE("migration", test_reject_committed_wal_format("migrate"));
  RUN_CACHE_CASE("migration", test_compact_migration_budget_and_storage_types());
  RUN_CACHE_CASE("migration", test_near_full_migration_resume_admission());
  RUN_CACHE_CASE("migration", test_compact_near_full_migration_releases_clean_pages());
  RUN_CACHE_CASE("migration", test_compact_near_full_cancel_resume());
  RUN_CACHE_CASE("migration", test_compact_near_full_existing_page_rewrites());
  RUN_CACHE_CASE("migration", test_compact_time_index_order_and_legacy_compatibility());
  RUN_CACHE_CASE("migration", test_compact_format_resume_and_projection());
  RUN_CACHE_CASE("retention", test_context_fact_collection_preserves_references());
  RUN_CACHE_CASE("retention", test_context_batch_reclaim_recovery_and_scope());
  RUN_CACHE_CASE("retention", test_context_batch_reclaim_limit());
  RUN_CACHE_CASE("retention", test_maintenance_failure_retains_cause_and_retry_interval());
  RUN_CACHE_CASE("retention", test_sliced_reclaim_yields_preserves_projection_and_backoff());
  RUN_CACHE_CASE("retention", test_sliced_reclaim_with_slow_checkpoint());
  RUN_CACHE_CASE("retention", test_synchronous_reclaim_failure_preserves_owner_and_backoff());
  RUN_CACHE_CASE("retention", test_sliced_reclaim_process_restart());
  RUN_CACHE_CASE("retention", test_candidate_group_shared_facts_and_legacy_protection());
  RUN_CACHE_CASE("retention", test_candidate_group_delete_and_commit_rollback());
  RUN_CACHE_CASE("retention", test_candidate_retention_writer_does_not_promote_legacy());
  RUN_CACHE_CASE("retention", test_candidate_group_oversize_and_active_window());
  RUN_CACHE_CASE("retention", test_candidate_retirement_resumable());
  RUN_CACHE_CASE("retention", test_retirement_fence_atomic_and_last_owner());
  RUN_CACHE_CASE("retention", test_retirement_literal_byte_contract());
  RUN_CACHE_CASE("retention", test_retirement_rejects_new_pmfe_owner());
  RUN_CACHE_CASE("retention", test_retention_accounting_maximum_width_is_bounded());
  RUN_CACHE_CASE("retention", test_candidate_retirement_cursor_skips_protected_prefix());
  RUN_CACHE_CASE("retention", test_context_prepared_before_pressure_cannot_resurrect_retired_group());
  RUN_CACHE_CASE("retention", test_legacy_payload_retention_protection_and_projection());
  RUN_CACHE_CASE("migration", test_compact_runtime_replay_enrichment_and_failure());
  RUN_CACHE_CASE("context", test_process_command_quality_survives_update_and_reopen());
  RUN_CACHE_CASE("context", test_legacy_command_quality_is_unknown_until_observed());
#endif
  RUN_CACHE_CASE("context", test_command_preview_to_durable_fact());
  RUN_CACHE_CASE("context", test_parent_pid_states_and_cache_owner());
  RUN_CACHE_CASE("context", test_parent_cache_diagnostic_reasons());
#if defined(EDR_HAVE_SQLITE)
  RUN_CACHE_CASE("context", test_parent_pid_state_persistence_and_migration());
#endif
  RUN_CACHE_CASE("context", test_retained_file_read_cached_actor());
  RUN_CACHE_CASE("context", test_cached_actor_recovery_preserves_captured_identity());
  RUN_CACHE_CASE("context", test_checknetisolation_standard_low_risk_is_not_candidate());
  RUN_CACHE_CASE("context", test_checknetisolation_high_risk_port_is_candidate());
  RUN_CACHE_CASE("context", test_checknetisolation_p1_context_is_candidate());
  RUN_CACHE_CASE("context", test_weak_file_event_is_not_candidate());
  RUN_CACHE_CASE("context", test_weak_file_event_p1_context_is_candidate());
  RUN_CACHE_CASE("context", test_high_signal_process_is_candidate());
  RUN_CACHE_CASE("context", test_command_evidence_normalization_and_script_path());
  RUN_CACHE_CASE("context", test_nonstandard_checknetisolation_path_not_suppressed_by_p1_noise());
  RUN_CACHE_CASE("context", test_behavior_summary_flush_coalesced_events());
  RUN_CACHE_CASE("context", test_behavior_summary_below_threshold_no_emit());
  RUN_CACHE_CASE("context", test_behavior_summary_local_only_flush());
  RUN_CACHE_CASE("context", test_identity_status_counter_basics());
#if defined(EDR_HAVE_SQLITE)
  RUN_CACHE_CASE("context", test_unavailable_cache_health_is_degraded());
  RUN_CACHE_CASE("context", test_ordinary_aggregation_preserves_pre_context_actions());
  RUN_CACHE_CASE("context", test_ordinary_aggregation_scope_objects_and_incomplete_keys());
  RUN_CACHE_CASE("context", test_ordinary_aggregation_closed_slot_holes_and_capacity());
  RUN_CACHE_CASE("context", test_context_window_prefers_nominal_end_and_retains_late_events());
  RUN_CACHE_CASE("context", test_context_window_protection_requires_both_clocks());
  RUN_CACHE_CASE("context", test_candidate_commit_failure_leaves_no_dedupe_or_context_state());
  RUN_CACHE_CASE("context", test_legacy_post_context_normalizes_without_losing_variants());
  RUN_CACHE_CASE("context", test_legacy_context_corrupt_fact_blocks_reference());
  RUN_CACHE_CASE("context", test_malformed_legacy_context_manifests_are_rejected());
  RUN_CACHE_CASE("context", test_invalid_legacy_post_context_rolls_back_normalization());
  RUN_CACHE_CASE("retention", test_context_write_budget_cannot_starve_later_candidate());
  RUN_CACHE_CASE("retention", test_post_context_exact_replay_charges_only_durable_changes());
  RUN_CACHE_CASE("retention", test_context_fanout_owner_set_is_atomic());
  RUN_CACHE_CASE("retention", test_context_fanout_owner_set_maximum());
  RUN_CACHE_CASE("retention", test_critical_context_high_fanout_is_atomically_bounded());
  RUN_CACHE_CASE("migration", test_incremental_cache_migration_recovers_from_blockers());
  RUN_CACHE_CASE("context", test_startup_cache_context_filter_preserves_risk_and_boundaries());
  RUN_CACHE_CASE("retention", test_critical_context_distinct_events_exceed_legacy_fixed_limit());
  RUN_CACHE_CASE("retention", test_command_result_copy_budget());
  RUN_CACHE_CASE("retention", test_critical_context_still_honors_database_capacity());
  RUN_CACHE_CASE("retention", test_incremental_reclaim_is_bounded_and_preserves_evidence());
  RUN_CACHE_CASE("retention", test_incremental_reclaim_with_slow_startup());
  RUN_CACHE_CASE("retention", test_capacity_reclaims_free_pages_before_evicting_candidates());
  RUN_CACHE_CASE("retention", test_capacity_reclaim_bounded_progress_preserves_parent_floor());
  RUN_CACHE_CASE("retention", test_capacity_preserves_unclassified_refs_and_reports_refusal());
  RUN_CACHE_CASE("retention", test_capacity_success_does_not_throttle_next_reclaim());
  RUN_CACHE_CASE("retention", test_capacity_progress_with_slow_checkpoint());
  RUN_CACHE_CASE("retention", test_capacity_reserves_wal_room_below_live_limit());
  RUN_CACHE_CASE("retention", test_existing_candidate_update_honors_capacity());
  RUN_CACHE_CASE("retention", test_capacity_allows_wal_transaction_after_reclaim());
  RUN_CACHE_CASE("retention", test_capacity_reclaims_wal_tail_without_evicting_evidence(119u));
  RUN_CACHE_CASE("retention", test_capacity_reclaims_wal_tail_without_evicting_evidence(121u));
  RUN_CACHE_CASE("retention", test_runtime_pressure_preserves_unclassified_shared_context());
  RUN_CACHE_CASE("retention", test_critical_context_still_honors_retention());
  RUN_CACHE_CASE("retention", test_candidate_enrichment_reuses_stable_fallback_under_context_pressure());
  RUN_CACHE_CASE("context", test_candidate_fallback_preserves_path_and_generation_boundaries());
  RUN_CACHE_CASE("context", test_candidate_known_to_unknown_keeps_generation_and_completeness());
  RUN_CACHE_CASE("context", test_candidate_distinct_source_ids_bridge_only_known_to_unknown());
  RUN_CACHE_CASE("context", test_candidate_source_generation_presence_ablation());
  RUN_CACHE_CASE("context", test_candidate_provider_provenance_semantic_ablation());
  RUN_CACHE_CASE("context", test_candidate_cross_provider_snapshot_and_provenance_converge());
  RUN_CACHE_CASE("context", test_candidate_dedupe_rejection_reason_observability());
  RUN_CACHE_CASE("context", test_candidate_completeness_monotonically_upgrades());
  RUN_CACHE_CASE("context", test_candidate_reuse_requires_generation_and_full_semantics());
  RUN_CACHE_CASE("context", test_process_cache_generation_migration_and_restart_safe_rtq());
  RUN_CACHE_CASE("context", test_snapshot_generation_persists_candidate_manifests_and_rtq());
  RUN_CACHE_CASE("context", test_context_generation_multicandidate_and_artifact_identity());
  RUN_CACHE_CASE("context", test_context_manifest_utf8_backslash_and_invalid_rejection());
  RUN_CACHE_CASE("context", test_context_manifest_discloses_32_item_truncation());
  RUN_CACHE_CASE("context", test_candidate_structured_evidence_and_durable_identity());
  RUN_CACHE_CASE("context", test_concurrent_cache_lifecycle_snapshot_and_queries());
  RUN_CACHE_CASE("context", test_mutex_lock_observability_contract());
#endif
  RUN_CACHE_CASE("context", test_linux_same_generation_exec_image_reset());
  RUN_CACHE_CASE("context", test_identity_generation_match_delta());
  RUN_CACHE_CASE("context", test_unbound_network_actor_never_borrows_open_pid_interval());
  RUN_CACHE_CASE("context", test_sid_only_identity_enriches_same_generation());
  RUN_CACHE_CASE("context", test_unknown_generation_identity_never_survives_to_later_kernel_generation());
  RUN_CACHE_CASE("context", test_security_4688_identity_none_is_not_lifecycle_authoritative());
  RUN_CACHE_CASE("context", test_known_generation_rejects_late_and_zero_time_identity_updates());
  RUN_CACHE_CASE("context", test_identity_generation_mismatch_and_quality_order());
  RUN_CACHE_CASE("context", test_kernel_generation_a_to_b_resets_cached_identity_once());
  RUN_CACHE_CASE("context", test_delayed_generation_mismatch_withholds_all_process_enrichment());
  RUN_CACHE_CASE("context", test_unknown_to_bound_generation_clears_provisional_metadata());
  RUN_CACHE_CASE("context", test_parent_only_nonprocess_record_does_not_create_process_slot());
  RUN_CACHE_CASE("context", test_process_cache_preserves_full_facts_and_source_provenance());
  RUN_CACHE_CASE("context", test_grandparent_cache_requires_verified_lifecycle_parent_edge());
  RUN_CACHE_CASE("context", test_preprocess_parent_proof_survives_reentry_and_local_eviction());
  RUN_CACHE_CASE("context", test_parent_text_requires_proved_lifetime_and_survives_cache_eviction());
  RUN_CACHE_CASE("context", test_parent_edge_repairs_late_real_generation_at_child_birth());
#if defined(EDR_HAVE_SQLITE)
  RUN_CACHE_CASE("context", test_rtq_candidate_scan_coverage());
#endif
  RUN_CACHE_CASE("context", test_rtq_signed_scope_and_legacy_aliases());
  RUN_CACHE_CASE("context", test_file_sha256_query_uses_file_evidence_cache());
  if (completed_cases == 0) {
    fprintf(stderr, "cache suite contained no enabled cases\n");
    return 2;
  }
  fprintf(stderr, "cache-suite ok suite=%s cases=%u\n", selected_suite, completed_cases);
  puts("test_local_evidence_cache_candidate: ok");
  return 0;
}
