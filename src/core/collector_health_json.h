#ifndef EDR_COLLECTOR_HEALTH_JSON_H
#define EDR_COLLECTOR_HEALTH_JSON_H

#include "edr/collector.h"
#include <stddef.h>
#include <stdio.h>

/* Private fragment shared by basic/detailed health and its wire-contract test.
 * Both totals come from the collector snapshot, never from a cross-stage delta. */
static inline int edr_collector_health_json(const EdrCollectorHealth *health,
                                           int diagnostic, char *out, size_t capacity) {
  static const char *const drop_names[EDR_COLLECTOR_DROP_REASON_COUNT] = {
      "slot_admission_rejected", "sensor_interest_rejected", "security_render_failed",
      "security_event_unsupported", "security_required_overflow"};
  static const char *const unresolved_names[EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT] = {
      "invalid_event", "missing_file_key_or_schema", "actor_unavailable",
      "file_key_ambiguous", "binding_conflict", "history_discarded", "lifetime_ended",
      "path_unavailable", "object_conflict", "unknown_boundary", "no_retained_lifetime"};
  static const char *const no_lifetime_names[EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT] = {
      "verified_self_object_available", "verified_self_object_unavailable",
      "same_pid_unverified_object_available", "same_pid_unverified_object_unavailable",
      "other_pid_object_available", "other_pid_object_unavailable"};
  size_t used = 0u;
  int n;
  if (!health || !out || !capacity) return -1;
#define EDR_COLLECTOR_JSON_APPEND(...) do { \
    n = snprintf(out + used, capacity - used, __VA_ARGS__); \
    if (n < 0 || (size_t)n >= capacity - used) { out[0] = '\0'; return -1; } \
    used += (size_t)n; \
  } while (0)
#ifdef __linux__
  if (health->file_writer.state[0]) {
    const EdrLinuxFileWriterStatus *w = &health->file_writer;
    EDR_COLLECTOR_JSON_APPEND(
        "\"linux_file_writer\":{\"state\":\"%s\",\"cause\":\"%s\",\"scope_count\":%u,"
        "\"events\":%llu",
        w->state, w->cause, w->scope_count, (unsigned long long)w->events);
    if (!w->dropped_unknown)
      EDR_COLLECTOR_JSON_APPEND(",\"dropped\":%llu", (unsigned long long)w->dropped);
    EDR_COLLECTOR_JSON_APPEND("},");
  }
  if (health->linux_capabilities.probed) {
    const EdrLinuxHostCapabilities *c = &health->linux_capabilities;
    EDR_COLLECTOR_JSON_APPEND(
        "\"linux_host_capabilities\":{"
        "\"distro_family\":\"%s\",\"lsm_mode\":\"%s\","
        "\"btf_source\":\"%s\","
        "\"recommended_tier\":\"%s\",\"ebpf_degrade_reason\":\"%s\","
        "\"btf_available\":%s,\"bpf_allowed\":%s,"
        "\"bpf_ringbuf_supported\":%s,\"fanotify_supported\":%s,"
        "\"auditd_available\":%s,\"proc_connector_available\":%s,"
        "\"inotify_available\":%s,\"kallsyms_readable\":%s,"
        "\"native_ebpf_probe_present\":%s},",
        c->distro_family, c->lsm_mode,
        c->btf_source[0] ? c->btf_source : (c->btf_vmlinux_available ? "vmlinux" : "none"),
        c->recommended_tier, c->ebpf_degrade_reason,
        c->btf_vmlinux_available ? "true" : "false",
        c->bpf_syscall_allowed ? "true" : "false",
        c->bpf_ringbuf_supported ? "true" : "false",
        c->fanotify_supported ? "true" : "false",
        c->auditd_available ? "true" : "false",
        c->proc_connector_available ? "true" : "false",
        c->inotify_available ? "true" : "false",
        c->kallsyms_readable ? "true" : "false",
        c->native_ebpf_probe_present ? "true" : "false");
  }
#endif
  if (health->etw_session_generation) {
    EDR_COLLECTOR_JSON_APPEND(
        "\"etw_loss\":{\"session_generation\":%llu,\"available\":%s,\"query_error\":%u",
        (unsigned long long)health->etw_session_generation,
        health->etw_loss_available ? "true" : "false", health->etw_query_error);
    if (health->etw_loss_available)
      EDR_COLLECTOR_JSON_APPEND(",\"events_lost\":%llu,\"realtime_buffers_lost\":%llu",
          (unsigned long long)health->etw_events_lost,
          (unsigned long long)health->etw_buffers_lost);
    EDR_COLLECTOR_JSON_APPEND("},");
    if (diagnostic) {
      /* Cumulative, sampled durations, with a separate denominator per
       * stage since failed lookups and rejected admissions can return early. */
      EDR_COLLECTOR_JSON_APPEND(
          "\"etw_file_read_cost\":{\"resolve_samples\":%llu,\"resolve_us\":%llu,"
          "\"interest_samples\":%llu,\"interest_us\":%llu,"
          "\"publish_samples\":%llu,\"publish_us\":%llu},",
          (unsigned long long)health->etw_read_resolve_samples,
          (unsigned long long)(health->etw_read_resolve_ns / 1000u),
          (unsigned long long)health->etw_read_interest_samples,
          (unsigned long long)(health->etw_read_interest_ns / 1000u),
          (unsigned long long)health->etw_read_publish_samples,
          (unsigned long long)(health->etw_read_publish_ns / 1000u));
      if (health->etw_decode_capacity)
        EDR_COLLECTOR_JSON_APPEND(
            "\"etw_decode_queue\":{\"capacity\":%u,\"depth\":%u,\"peak\":%u,"
            "\"queue_rejections\":%llu,\"sync_fallbacks\":%llu},",
            health->etw_decode_capacity, health->etw_decode_depth, health->etw_decode_peak,
            (unsigned long long)health->etw_decode_queue_rejections,
            (unsigned long long)health->etw_decode_sync_fallbacks);
      EDR_COLLECTOR_JSON_APPEND(
          "\"etw_process_collection\":{\"dedicated_session\":%s,\"proc_events_lost\":%llu,"
          "\"proc_buffers_lost\":%llu,\"stop_drain_events\":%llu,\"start_open_failed\":%llu,"
          "\"start_query_failed\":%llu,\"start_birth_mismatch\":%llu,\"file_create_path_unresolved\":%llu},",
          health->proc_etw_dedicated_session ? "true" : "false",
          (unsigned long long)health->proc_etw_events_lost,
          (unsigned long long)health->proc_etw_buffers_lost,
          (unsigned long long)health->etw_stop_drain_events,
          (unsigned long long)health->process_start_live_open_failed,
          (unsigned long long)health->process_start_live_query_failed,
          (unsigned long long)health->process_start_live_birth_mismatch,
          (unsigned long long)health->file_create_path_unresolved);
    }
  }
  EDR_COLLECTOR_JSON_APPEND(
      "\"collector_dropped\":%llu,\"queue_dropped\":%llu,"
      "\"collector_drop_accounting\":{\"available\":%s,"
      "\"unit\":\"collector_rejections\",\"reasons\":{",
      (unsigned long long)health->collector_dropped,
      (unsigned long long)health->queue_dropped,
      health->disposition_accounting_available ? "true" : "false");
  for (size_t i = 0u; i < EDR_COLLECTOR_DROP_REASON_COUNT; ++i)
    EDR_COLLECTOR_JSON_APPEND("%s\"%s\":%llu", i ? "," : "", drop_names[i],
        (unsigned long long)health->collector_drop_reasons[i]);
  EDR_COLLECTOR_JSON_APPEND(
      "}},\"file_write_collection\":{\"path_resolved\":%llu,\"path_unresolved\":%llu,"
      "\"payload_incomplete\":%llu,\"unresolved_accounting\":{\"available\":%s,"
      "\"unit\":\"file_write_callbacks\",\"reasons\":{",
      (unsigned long long)health->file_write_path_resolved,
      (unsigned long long)health->file_write_path_unresolved,
      (unsigned long long)health->file_write_payload_incomplete,
      health->disposition_accounting_available ? "true" : "false");
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i)
    EDR_COLLECTOR_JSON_APPEND("%s\"%s\":%llu", i ? "," : "", unresolved_names[i],
        (unsigned long long)health->file_write_unresolved_reasons[i]);
  EDR_COLLECTOR_JSON_APPEND("}}");
  if (diagnostic) {
    EDR_COLLECTOR_JSON_APPEND(
        ",\"no_lifetime_diagnostics\":{\"available\":%s,\"unit\":\"file_write_callbacks\",\"reasons\":{",
        health->disposition_accounting_available ? "true" : "false");
    for (size_t i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i)
      EDR_COLLECTOR_JSON_APPEND("%s\"%s\":%llu", i ? "," : "", no_lifetime_names[i],
          (unsigned long long)health->file_write_no_lifetime_reasons[i]);
    EDR_COLLECTOR_JSON_APPEND(
        "}},\"object_history\":{\"available\":%s,\"capacity\":%llu,\"open_paths\":%llu,"
        "\"open_unusable\":%llu,\"closed_lifetimes\":%llu,\"close_boundaries\":%llu,\"evictions\":%llu}",
        health->file_object_history_available ? "true" : "false",
        (unsigned long long)health->file_object_history_capacity,
        (unsigned long long)health->file_object_history_open_paths,
        (unsigned long long)health->file_object_history_open_unusable,
        (unsigned long long)health->file_object_history_closed_lifetimes,
        (unsigned long long)health->file_object_history_close_boundaries,
        (unsigned long long)health->file_object_history_evictions);
  }
  EDR_COLLECTOR_JSON_APPEND("},");
#undef EDR_COLLECTOR_JSON_APPEND
  return 0;
}
#endif
