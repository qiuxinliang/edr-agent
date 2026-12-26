#include "../src/core/collector_health_json.h"
#include "../src/core/etw_loss.h"
#include "cJSON.h"
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint64_t number(const cJSON *object, const char *key) {
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
  assert(cJSON_IsNumber(item) && item->valuedouble >= 0.0);
  uint64_t value = (uint64_t)item->valuedouble;
  assert((double)value == item->valuedouble);
  return value;
}

static void test_etw_loss(void) {
  EdrEtwLossCursor cursor = {0};
  EdrCollectorHealth h = {0};
  int exact;
  int64_t from;
  h.etw_session_generation = 1;
  h.etw_session_start_ns = 100;
  h.etw_loss_available = 1;
  h.etw_events_lost = 67290;
  h.etw_buffers_lost = 3;
  assert(edr_etw_loss_observe(&cursor, &h, 110, &from, &exact) == 67290 && from == 100 && !exact);
  assert(edr_etw_loss_observe(&cursor, &h, 120, &from, &exact) == 0);
  /* A failed query supplies no fresh counters and must not advance time. */
  h.etw_loss_available = 0;
  h.etw_events_lost = h.etw_buffers_lost = 0;
  assert(edr_etw_loss_observe(&cursor, &h, 130, &from, &exact) == 0);
  h.etw_loss_available = 1;
  h.etw_events_lost = 67295;
  h.etw_buffers_lost = 3;
  assert(edr_etw_loss_observe(&cursor, &h, 140, &from, &exact) == 5 && from == 120 && exact);
  h.etw_buffers_lost = 11;
  assert(edr_etw_loss_observe(&cursor, &h, 150, &from, &exact) == 1 && from == 140 && !exact);
  assert(edr_etw_loss_observe(&cursor, &h, 160, &from, &exact) == 0);
  h.etw_session_generation++;
  h.etw_session_start_ns = 165;
  h.etw_events_lost = 2;
  h.etw_buffers_lost = 0;
  assert(edr_etw_loss_observe(&cursor, &h, 170, &from, &exact) == 2 && from == 165 && exact);
  /* A counter moving backwards cannot underflow or mask the other unit. */
  h.etw_events_lost = 0;
  h.etw_buffers_lost = 2;
  assert(edr_etw_loss_observe(&cursor, &h, 180, &from, &exact) == 1 && !exact);
  h.etw_events_lost = 2;
  assert(edr_etw_loss_observe(&cursor, &h, 190, &from, &exact) == 2 && exact);
  /* A new session can already exceed the previous ordinal's totals. */
  h.etw_session_generation++;
  h.etw_session_start_ns = 195;
  h.etw_events_lost = 18;
  h.etw_buffers_lost = 0;
  assert(edr_etw_loss_observe(&cursor, &h, 200, &from, &exact) == 18 && from == 195 && exact);
  h.etw_events_lost = 19;
  assert(edr_etw_loss_observe(&cursor, &h, 199, &from, &exact) == 1 && from == 199);
}

static uint64_t reasons(const cJSON *accounting, int available, const char *unit,
                        const char *const *names, size_t count) {
  const cJSON *field = cJSON_GetObjectItemCaseSensitive(accounting, "available");
  assert(cJSON_IsBool(field) && cJSON_IsTrue(field) == available);
  field = cJSON_GetObjectItemCaseSensitive(accounting, "unit");
  assert(cJSON_IsString(field) && strcmp(field->valuestring, unit) == 0);
  const cJSON *values = cJSON_GetObjectItemCaseSensitive(accounting, "reasons");
  assert(cJSON_IsObject(values) && cJSON_GetArraySize(values) == (int)count);
  uint64_t total = 0u;
  for (size_t i = 0; i < count; ++i) total += number(values, names[i]);
  return total;
}

static void test_snapshot(int available, int diagnostic) {
  static const char *const drops[] = {
      "slot_admission_rejected", "sensor_interest_rejected", "security_render_failed",
      "security_event_unsupported", "security_required_overflow"};
  static const char *const failures[] = {
      "invalid_event", "missing_file_key_or_schema", "actor_unavailable",
      "file_key_ambiguous", "binding_conflict", "history_discarded", "lifetime_ended",
      "path_unavailable", "object_conflict", "unknown_boundary", "no_retained_lifetime"};
  static const char *const no_lifetime[] = {
      "verified_self_object_available", "verified_self_object_unavailable",
      "same_pid_unverified_object_available", "same_pid_unverified_object_unavailable",
      "other_pid_object_available", "other_pid_object_unavailable"};
  EdrCollectorHealth health = {0};
  health.etw_session_generation = 2u;
  health.etw_loss_available = available;
  health.etw_query_error = available ? 0u : 5u;
  health.etw_events_lost = 67290u;
  health.etw_buffers_lost = 3u;
  health.etw_read_resolve_samples = 4u;
  health.etw_read_resolve_ns = 23999u;
  health.etw_read_interest_samples = 3u;
  health.etw_read_publish_samples = 2u;
  health.etw_decode_capacity = 512u;
  health.etw_decode_peak = 12u;
  health.etw_decode_depth = 4u;
  health.proc_etw_dedicated_session = 1;
  health.proc_etw_events_lost = 2u;
  health.proc_etw_buffers_lost = 1u;
  health.etw_stop_drain_events = 9u;
  health.process_start_live_open_failed = 4u;
  health.process_start_live_query_failed = 3u;
  health.process_start_live_birth_mismatch = 1u;
  health.file_create_path_unresolved = 5u;
  health.disposition_accounting_available = available;
  health.queue_dropped = 7u;
#ifdef __linux__
  strcpy(health.file_writer.state, available ? "unsupported" : "degraded");
  strcpy(health.file_writer.cause, available ? "kernel_hook_unavailable" : "stats_unavailable");
  health.file_writer.dropped_unknown = !available;
  health.file_writer.scope_count = 1;
  health.linux_capabilities.probed = 1;
  strcpy(health.linux_capabilities.distro_family, "kylin");
  strcpy(health.linux_capabilities.lsm_mode, available ? "none" : "kysec_enforcing");
  strcpy(health.linux_capabilities.btf_source, available ? "vmlinux" : "custom_btf");
  strcpy(health.linux_capabilities.recommended_tier, available ? "ebpf_core" : "audit_fanotify");
  strcpy(health.linux_capabilities.ebpf_degrade_reason, available ? "none" : "bpf_blocked_by_lsm");
  health.linux_capabilities.btf_vmlinux_available = 1;
  health.linux_capabilities.bpf_syscall_allowed = available;
  health.linux_capabilities.bpf_ringbuf_supported = available;
  health.linux_capabilities.fanotify_supported = 1;
  health.linux_capabilities.auditd_available = 1;
  health.linux_capabilities.proc_connector_available = 1;
  health.linux_capabilities.inotify_available = 1;
  health.linux_capabilities.kallsyms_readable = 0;
  health.linux_capabilities.native_ebpf_probe_present = 1;
#endif
  health.file_write_path_resolved = 17u;
  health.file_write_payload_incomplete = 2u;
  for (size_t i = 0u; i < EDR_COLLECTOR_DROP_REASON_COUNT; ++i) {
    health.collector_drop_reasons[i] = available ? i + 1u : 0u;
    health.collector_dropped += health.collector_drop_reasons[i];
  }
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i) {
    health.file_write_unresolved_reasons[i] = available ? i + 11u : 0u;
    health.file_write_path_unresolved += health.file_write_unresolved_reasons[i];
  }
  for (size_t i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i)
    health.file_write_no_lifetime_reasons[i] = available ? i + 1u : 0u;
  health.file_object_history_available = available;
  health.file_object_history_capacity = 4096u;
  health.file_object_history_open_paths = 3u;
  health.file_object_history_open_unusable = 2u;
  health.file_object_history_closed_lifetimes = 5u;
  health.file_object_history_close_boundaries = 7u;
  health.file_object_history_evictions = 13u;
  /* Platforms without these reasons preserve their existing totals and
   * explicitly refuse the complete-reason-accounting interpretation. */
  if (!available) health.collector_dropped = 31u;
  char fragment[4096], document[4150];
  assert(edr_collector_health_json(&health, diagnostic, fragment, sizeof(fragment)) == 0);
  assert(snprintf(document, sizeof(document), "{%s\"end\":true}", fragment) > 0);
  cJSON *parsed = cJSON_Parse(document);
  assert(parsed && cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(parsed, "end")));
  assert(number(parsed, "collector_dropped") == health.collector_dropped);
  assert(number(parsed, "queue_dropped") == 7u);
  const cJSON *loss = cJSON_GetObjectItemCaseSensitive(parsed, "etw_loss");
  assert(number(loss, "session_generation") == 2u);
  assert(number(loss, "query_error") == health.etw_query_error);
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(loss, "available")) == available);
  if (available) {
    assert(number(loss, "events_lost") == 67290u && number(loss, "realtime_buffers_lost") == 3u);
  } else {
    assert(!cJSON_GetObjectItemCaseSensitive(loss, "events_lost"));
    assert(!cJSON_GetObjectItemCaseSensitive(loss, "realtime_buffers_lost"));
  }
  const cJSON *cost = cJSON_GetObjectItemCaseSensitive(parsed, "etw_file_read_cost");
  const cJSON *queue = cJSON_GetObjectItemCaseSensitive(parsed, "etw_decode_queue");
  const cJSON *proc_coll = cJSON_GetObjectItemCaseSensitive(parsed, "etw_process_collection");
  if (diagnostic) {
    assert(number(cost, "resolve_samples") == 4u && number(cost, "resolve_us") == 23u);
    assert(number(cost, "interest_samples") == 3u && number(cost, "publish_samples") == 2u);
    assert(number(queue, "capacity") == 512u && number(queue, "depth") == 4u && number(queue, "peak") == 12u);
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(proc_coll, "dedicated_session")));
    assert(number(proc_coll, "proc_events_lost") == 2u && number(proc_coll, "proc_buffers_lost") == 1u);
    assert(number(proc_coll, "stop_drain_events") == 9u && number(proc_coll, "start_open_failed") == 4u);
    assert(number(proc_coll, "start_query_failed") == 3u && number(proc_coll, "start_birth_mismatch") == 1u);
    assert(number(proc_coll, "file_create_path_unresolved") == 5u);
  } else assert(!cost && !queue && !proc_coll);
#ifdef __linux__
  const cJSON *writer = cJSON_GetObjectItemCaseSensitive(parsed, "linux_file_writer");
  assert(cJSON_GetArraySize(writer) == (available ? 5 : 4) && number(writer, "scope_count") == 1);
  assert((cJSON_GetObjectItemCaseSensitive(writer, "dropped") != NULL) == available);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(writer, "cause")),
                 available ? "kernel_hook_unavailable" : "stats_unavailable"));
  const cJSON *caps = cJSON_GetObjectItemCaseSensitive(parsed, "linux_host_capabilities");
  assert(cJSON_GetArraySize(caps) == 14);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(caps, "distro_family")), "kylin"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(caps, "btf_source")),
                 available ? "vmlinux" : "custom_btf"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(caps, "recommended_tier")),
                 available ? "ebpf_core" : "audit_fanotify"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(caps, "ebpf_degrade_reason")),
                 available ? "none" : "bpf_blocked_by_lsm"));
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(caps, "btf_available")));
  assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(caps, "bpf_allowed")) == available);
#endif
  uint64_t total = reasons(cJSON_GetObjectItemCaseSensitive(parsed, "collector_drop_accounting"),
      available, "collector_rejections", drops, sizeof(drops) / sizeof(drops[0]));
  assert(total == (available ? health.collector_dropped : 0u));
  const cJSON *writes = cJSON_GetObjectItemCaseSensitive(parsed, "file_write_collection");
  assert(number(writes, "path_resolved") == 17u);
  assert(number(writes, "payload_incomplete") == 2u);
  assert(number(writes, "path_unresolved") == health.file_write_path_unresolved);
  total = reasons(cJSON_GetObjectItemCaseSensitive(writes, "unresolved_accounting"),
      available, "file_write_callbacks", failures, sizeof(failures) / sizeof(failures[0]));
  assert(total == health.file_write_path_unresolved);
  const cJSON *detail = cJSON_GetObjectItemCaseSensitive(writes, "no_lifetime_diagnostics");
  const cJSON *history = cJSON_GetObjectItemCaseSensitive(writes, "object_history");
  if (diagnostic) {
    total = reasons(detail, available, "file_write_callbacks", no_lifetime,
                    sizeof(no_lifetime) / sizeof(no_lifetime[0]));
    assert(total == health.file_write_unresolved_reasons[EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME]);
    assert(cJSON_IsObject(history));
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(history, "available")) == available);
    assert(number(history, "capacity") == 4096u && number(history, "open_paths") == 3u);
    assert(number(history, "open_unusable") == 2u && number(history, "closed_lifetimes") == 5u);
    assert(number(history, "close_boundaries") == 7u && number(history, "evictions") == 13u);
  } else assert(!detail && !history);
  cJSON_Delete(parsed);
  char small[16];
  assert(edr_collector_health_json(&health, diagnostic, small, sizeof(small)) == -1 && !small[0]);
  /* Counter width cannot overflow the shared production fragment buffer. */
  for (size_t i = 0u; i < EDR_COLLECTOR_DROP_REASON_COUNT; ++i)
    health.collector_drop_reasons[i] = UINT64_MAX;
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i)
    health.file_write_unresolved_reasons[i] = UINT64_MAX;
  for (size_t i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i)
    health.file_write_no_lifetime_reasons[i] = UINT64_MAX;
  assert(edr_collector_health_json(&health, diagnostic, fragment, sizeof(fragment)) == 0);
}

int main(void) {
  test_etw_loss();
  test_snapshot(1, 0);
  test_snapshot(0, 0);
  test_snapshot(1, 1);
  test_snapshot(0, 1);
  puts("collector health disposition JSON contract passed");
  return 0;
}
