#include "case_original_scope.h"
#include "edr/rtq_contract.h"
#include "alert_window_scope.h"
#include "baseline_alert_scope.h"
#include "edr/command_contract.h"

#include "edr/command_registry.h"
#include "edr/agent_update_command.h"
#include "edr/command_state.h"
#include "cJSON.h"
#include "../attack_surface/attack_surface_groups.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

enum {
  FIELD_STRING = 1u << 0,
  FIELD_NUMBER = 1u << 1,
  FIELD_BOOL = 1u << 2,
  FIELD_ARRAY = 1u << 3,
  FIELD_OBJECT = 1u << 4,
};

typedef struct CommandFieldRule {
  const char *name;
  unsigned types;
  int required;
  double min_value;
  double max_value;
  size_t max_length;
  int max_items;
} CommandFieldRule;

#define RULE(name_value, types_value, required_value, min_value, max_value, max_length, max_items) \
  { name_value, types_value, required_value, min_value, max_value, max_length, max_items }
#define COUNT_OF(values) (sizeof(values) / sizeof((values)[0]))

static const CommandFieldRule k_common_rules[] = {
    RULE("initiated_by", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("reason", FIELD_STRING, 0, 0, 0, 1024, 0),
    RULE("manual", FIELD_BOOL, 0, 0, 0, 0, 0),
};

static const CommandFieldRule k_baseline_pull_rules[] = {
    RULE("alert_ref", FIELD_STRING, 1, 0, 0, 64, 0),
};

static const CommandFieldRule k_listener_summary_rules[] = {
    RULE("schema_version", FIELD_NUMBER, 1, 1, 1, 0, 0),
    RULE("scope", FIELD_STRING, 1, 0, 0, 32, 0),
};

static const CommandFieldRule k_attack_surface_rules[] = {
    RULE("schema_version", FIELD_NUMBER, 0, 1, 1, 0, 0),
    RULE("scope", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("collection_mask", FIELD_NUMBER, 0, 0, 511, 0, 0),
    RULE("collection_group", FIELD_STRING, 0, 0, 0, 32, 0),
};

static const CommandFieldRule k_echo_rules[] = {
    RULE("message", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("data", FIELD_STRING, 0, 0, 0, 4096, 0),
};

static const CommandFieldRule k_telemetry_rules[] = {
    RULE("dict_ver", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("schema_ver", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("profile_id", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("qos_dscp", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("threshold", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("batch_events", FIELD_NUMBER, 0, 1, 1000000, 0, 0),
    RULE("batch_max_events", FIELD_NUMBER, 0, 1, 1000000, 0, 0),
    RULE("flush_interval_s", FIELD_NUMBER, 0, 1, 86400, 0, 0),
    RULE("sampling_pct", FIELD_NUMBER, 0, 0, 100, 0, 0),
    RULE("h2", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("http2_enabled", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("h2_required", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("control_http2_enabled", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("control_http2_require", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("control_http1_fallback", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("zstd", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("control_stream_enabled", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("long_poll_fallback", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("report_events_v2_enabled", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("backpressure_enabled", FIELD_BOOL, 0, 0, 0, 0, 0),
};

static const CommandFieldRule k_pmfe_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("region_base", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("region_size", FIELD_NUMBER, 0, 1, 1048576, 0, 0),
    RULE("extract_region", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("run_yara", FIELD_BOOL, 0, 0, 0, 0, 0),
};

static const CommandFieldRule k_kill_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("process_creation_filetime_100ns", FIELD_STRING, 1, 0, 0, 20, 0),
};

static const CommandFieldRule k_kill_tree_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("process_creation_filetime_100ns", FIELD_STRING, 1, 0, 0, 20, 0),
    RULE("max_nodes", FIELD_NUMBER, 0, 1, 64, 0, 0),
    RULE("descendants", FIELD_ARRAY, 0, 0, 0, 0, 64),
};

static const CommandFieldRule k_block_hash_rules[] = {
    RULE("sha256", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("policy_version", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("rule_id", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("target_path", FIELD_STRING, 0, 0, 0, 512, 0),
    RULE("ttl_seconds", FIELD_NUMBER, 0, 1, 31536000, 0, 0),
};

static const CommandFieldRule k_unblock_hash_rules[] = {
    RULE("sha256", FIELD_STRING, 1, 0, 0, 64, 0),
};

static const CommandFieldRule k_process_inspect_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("process_creation_filetime_100ns", FIELD_STRING, 0, 0, 0, 20, 0),
};

static const CommandFieldRule k_memory_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("full", FIELD_BOOL | FIELD_NUMBER, 0, 0, 1, 0, 0),
    RULE("timeout_ms", FIELD_NUMBER, 0, 1, 3600000, 0, 0),
};

static const CommandFieldRule k_alert_file_metadata_rules[] = {
    RULE("schema", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("path", FIELD_STRING, 1, 0, 0, 1023, 0),
};

static const CommandFieldRule k_path_rules[] = {
    RULE("path", FIELD_STRING, 1, 0, 0, 4096, 0),
};

static const CommandFieldRule k_get_file_rules[] = {
    RULE("path", FIELD_STRING, 1, 0, 0, 4096, 0),
    RULE("max_size_bytes", FIELD_NUMBER, 0, 1, 1073741824.0, 0, 0),
    RULE("pe_only", FIELD_BOOL | FIELD_NUMBER, 0, 0, 1, 0, 0),
};

static const CommandFieldRule k_put_file_rules[] = {
    RULE("path", FIELD_STRING, 1, 0, 0, 4096, 0),
    RULE("data_b64", FIELD_STRING, 0, 0, 0, 16u * 1024u * 1024u, 0),
    RULE("offset", FIELD_NUMBER, 0, 0, 1073741824.0, 0, 0),
    RULE("sha256", FIELD_STRING, 0, 0, 0, 64, 0),
};

static const CommandFieldRule k_restore_file_rules[] = {
    RULE("quarantine_id", FIELD_STRING, 0, 0, 0, 256, 0),
    RULE("id", FIELD_STRING, 0, 0, 0, 256, 0),
    RULE("quarantine_path", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("dest", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("restore_path", FIELD_STRING, 0, 0, 0, 4096, 0),
};

static const CommandFieldRule k_forensic_rules[] = {
    RULE("scope", FIELD_STRING | FIELD_NUMBER, 0, 0, 3, 64, 0),
    RULE("collector_id", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("items", FIELD_ARRAY, 0, 0, 0, 0, 20),
    RULE("paths", FIELD_ARRAY, 0, 0, 0, 0, 64),
    RULE("timeout_ms", FIELD_NUMBER, 0, 1, 3600000, 0, 0),
};

static const CommandFieldRule k_yara_rules[] = {
    RULE("target_path", FIELD_STRING, 1, 0, 0, 4096, 0),
    RULE("target_type", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("rules", FIELD_STRING, 0, 0, 0, 1024u * 1024u, 0),
    RULE("rule_ids", FIELD_ARRAY, 0, 0, 0, 0, 256),
    RULE("recursive", FIELD_BOOL, 0, 0, 0, 0, 0),
    RULE("exclude_paths", FIELD_ARRAY, 0, 0, 0, 0, 64),
    RULE("result_detail", FIELD_STRING, 0, 0, 0, 32, 0),
    RULE("rule_source", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("max_files", FIELD_NUMBER, 0, 1, 100000, 0, 0),
    RULE("max_depth", FIELD_NUMBER, 0, 0, 64, 0, 0),
    RULE("max_file_mb", FIELD_NUMBER, 0, 1, 4096, 0, 0),
    RULE("timeout_ms", FIELD_NUMBER, 0, 1, 3600000, 0, 0),
};

static const CommandFieldRule k_cancel_rules[] = {
    RULE("target_cmd_id", FIELD_STRING, 0, 0, 0, 128, 0),
};

static const CommandFieldRule k_rtq_rules[] = {
    RULE("process_name", FIELD_STRING, 0, 0, 0, 259, 0),
    RULE("process_path", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("process_cmdline", FIELD_STRING, 0, 0, 0, 4095, 0),
    RULE("process_user", FIELD_STRING, 0, 0, 0, 127, 0),
    RULE("process_pid_min", FIELD_NUMBER, 0, 0, 2147483647.0, 0, 0),
    RULE("process_pid_max", FIELD_NUMBER, 0, 0, 2147483647.0, 0, 0),
    RULE("network_remote_ip", FIELD_STRING, 0, 0, 0, 63, 0),
    RULE("network_remote_port", FIELD_NUMBER, 0, 0, 65535, 0, 0),
    RULE("network_state", FIELD_STRING, 0, 0, 0, 31, 0),
    RULE("network_proto", FIELD_STRING, 0, 0, 0, 15, 0),
    RULE("file_path", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("file_sha256", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("file_ext", FIELD_STRING, 0, 0, 0, 15, 0),
    RULE("registry_path", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("registry_value", FIELD_STRING, 0, 0, 0, 259, 0),
    RULE("registry_mode", FIELD_STRING, 0, 0, 0, 15, 0),
    RULE("eventlog_channel", FIELD_STRING, 0, 0, 0, 127, 0),
    RULE("eventlog_query", FIELD_STRING, 0, 0, 0, 511, 0),
    RULE("script_content", FIELD_STRING, 0, 0, 0, 1023, 0),
    RULE("script_engine", FIELD_STRING, 0, 0, 0, 63, 0),
    RULE("guardrail_profile", FIELD_STRING, 0, 0, 0, 15, 0),
    RULE("persist_name", FIELD_STRING, 0, 0, 0, 259, 0),
    RULE("persist_path", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("persist_type", FIELD_STRING, 0, 0, 0, 63, 0),
    RULE("driver_name", FIELD_STRING, 0, 0, 0, 259, 0),
    RULE("driver_path", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("driver_sha256", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("artifact_source", FIELD_STRING, 0, 0, 0, 31, 0),
    RULE("artifact_value", FIELD_STRING, 0, 0, 0, 519, 0),
    RULE("memory_process", FIELD_STRING, 0, 0, 0, 259, 0),
    RULE("memory_protect", FIELD_STRING, 0, 0, 0, 31, 0),
    RULE("memory_pid", FIELD_NUMBER, 0, 0, 2147483647.0, 0, 0),
};

static const CommandFieldRule k_cached_query_rules[] = {
    RULE("event_type", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("type", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("limit", FIELD_NUMBER, 0, 1, 1000, 0, 0),
    RULE("time_window_s", FIELD_NUMBER, 0, 1, 604800, 0, 0),
    RULE("pid", FIELD_NUMBER, 0, 1, 4294967295.0, 0, 0),
    RULE("process_name", FIELD_STRING, 0, 0, 0, 512, 0),
    RULE("process_path", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("process_cmdline", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("remote_ip", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("remote_port", FIELD_NUMBER, 0, 1, 65535, 0, 0),
    RULE("file_path", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("file_sha256", FIELD_STRING, 0, 0, 0, 64, 0),
};

/* list_connections shares the cached filter rules, but does not consume this
 * cached-evidence identity scope. */
static const CommandFieldRule k_cached_query_identity_rules[] = {
    RULE("endpoint_id", FIELD_STRING, 0, 0, 0, 127, 0),
    RULE("process_start_key", FIELD_STRING, 0, 0, 0, 20, 0),
    RULE("process_creation_filetime_100ns", FIELD_STRING, 0, 0, 0, 20, 0),
};

static const CommandFieldRule k_process_tree_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("endpoint_id", FIELD_STRING, 1, 0, 0, 127, 0),
    RULE("source_event_id", FIELD_STRING, 1, 0, 0, 95, 0),
    RULE("process_start_key", FIELD_STRING, 1, 0, 0, 20, 0),
    RULE("process_creation_filetime_100ns", FIELD_STRING, 1, 0, 0, 20, 0),
    RULE("view", FIELD_STRING, 1, 0, 0, 32, 0),
    RULE("fields", FIELD_ARRAY, 1, 0, 0, 0, 3),
    RULE("max_bytes", FIELD_NUMBER, 1, 512, EDR_COMMAND_STATE_DETAIL_CAP - 1u, 0, 0),
    RULE("from_ns", FIELD_STRING, 1, 0, 0, 19, 0),
    RULE("until_ns", FIELD_STRING, 1, 0, 0, 19, 0),
};

static const CommandFieldRule k_modules_rules[] = {
    RULE("pid", FIELD_NUMBER, 1, 1, 4294967295.0, 0, 0),
    RULE("max_modules", FIELD_NUMBER, 0, 1, 1000, 0, 0),
};

static const CommandFieldRule k_snapshot_rules[] = {
    RULE("max_processes", FIELD_NUMBER, 0, 1, 5000, 0, 0),
    RULE("max_procs", FIELD_NUMBER, 0, 1, 5000, 0, 0),
};

static const CommandFieldRule k_autoruns_rules[] = {
    RULE("max_rows", FIELD_NUMBER, 0, 1, 5000, 0, 0),
};

static const CommandFieldRule k_velo_rules[] = {
    RULE("scope", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("pid", FIELD_NUMBER, 0, 0, 4294967295.0, 0, 0),
    RULE("limit", FIELD_NUMBER, 0, 1, 100000, 0, 0),
    RULE("backend", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("provider_requested", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("fallback_reason", FIELD_STRING, 0, 0, 0, 1024, 0),
    RULE("inline_max_bytes", FIELD_NUMBER, 0, 1024, 16777216, 0, 0),
    RULE("download", FIELD_BOOL, 0, 0, 0, 0, 0),
};

static const CommandFieldRule k_eventlog_rules[] = {
    RULE("channel", FIELD_STRING, 0, 0, 0, 256, 0),
    RULE("max_events", FIELD_NUMBER, 0, 1, 10000, 0, 0),
};

static const CommandFieldRule k_registry_rules[] = {
    RULE("key", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("path", FIELD_STRING, 0, 0, 0, 4096, 0),
    RULE("max_values", FIELD_NUMBER, 0, 1, 1000, 0, 0),
    RULE("recursive", FIELD_BOOL | FIELD_NUMBER, 0, 0, 1, 0, 0),
};

static const CommandFieldRule k_shell_open_rules[] = {
    RULE("shell_type", FIELD_STRING, 0, 0, 0, 64, 0),
};

static const CommandFieldRule k_shell_input_rules[] = {
    RULE("session_id", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("input", FIELD_STRING, 1, 0, 0, 4096, 0),
};

static const CommandFieldRule k_shell_close_rules[] = {
    RULE("session_id", FIELD_STRING, 1, 0, 0, 128, 0),
};

static const CommandFieldRule k_rtr_shell_rules[] = {
    RULE("command", FIELD_STRING, 0, 0, 0, 2048, 0),
    RULE("cmd", FIELD_STRING, 0, 0, 0, 2048, 0),
    RULE("timeout_sec", FIELD_NUMBER, 0, 1, 3600, 0, 0),
    RULE("timeout_s", FIELD_NUMBER, 0, 1, 3600, 0, 0),
};

static const CommandFieldRule k_update_server_rules[] = {
    RULE("server_address", FIELD_STRING, 0, 0, 0, 512, 0),
    RULE("server_addr", FIELD_STRING, 0, 0, 0, 512, 0),
    RULE("address", FIELD_STRING, 0, 0, 0, 512, 0),
};

static const CommandFieldRule k_delivery_renewal_rules[] = {
    RULE("schema", FIELD_STRING, 1, 0, 0, 63, 0),
    RULE("tenant_id", FIELD_STRING, 1, 0, 0, 127, 0),
    RULE("endpoint_id", FIELD_STRING, 1, 0, 0, 127, 0),
    RULE("target_command_id", FIELD_STRING, 1, 0, 0, 127, 0),
    RULE("target_command_type", FIELD_STRING, 1, 0, 0, 63, 0),
    RULE("target_kind", FIELD_STRING, 1, 0, 0, 31, 0),
    RULE("target_sha256", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("expires_unix_ms", FIELD_NUMBER, 1, 1, 9007199254740991.0, 0, 0),
    RULE("initiated_by", FIELD_STRING, 1, 0, 0, 31, 0),
};

static const CommandFieldRule k_agent_update_rules[] = {
    RULE("schema", FIELD_STRING, 1, 0, 0, 31, 0),
    RULE("task_id", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("campaign_id", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("operation", FIELD_STRING, 1, 0, 0, 15, 0),
    RULE("initiated_by", FIELD_STRING, 1, 0, 0, 31, 0),
    RULE("artifact_id", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("artifact_url", FIELD_STRING, 1, 0, 0, 2048, 0),
    RULE("hash", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("version", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("arch", FIELD_STRING, 1, 0, 0, 15, 0),
    RULE("internal_name", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("publisher_thumbprint", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("publisher_subject", FIELD_STRING, 1, 0, 0, EDR_AGENT_UPDATE_PUBLISHER_SUBJECT_MAX_BYTES, 0),
    RULE("publisher_subject_der_sha256", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("min_current_version", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("max_current_version", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("runtime_manifest_url", FIELD_STRING, 0, 0, 0, 2048, 0),
    RULE("runtime_manifest_sha256", FIELD_STRING, 0, 0, 0, 64, 0),
    RULE("upgrade_class", FIELD_STRING, 0, 0, 0, 31, 0),
    RULE("deployment_mode", FIELD_STRING, 0, 0, 0, 23, 0),
    RULE("scheduled_task_name", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("scheduled_task_path", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("service_name", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("min_free_bytes", FIELD_NUMBER, 0, 0, 1099511627776.0, 0, 0),
    RULE("issued_at_unix_ms", FIELD_NUMBER, 1, 1, 9007199254740991.0, 0, 0),
    RULE("deadline_unix_ms", FIELD_NUMBER, 1, 1, 9007199254740991.0, 0, 0),
    RULE("health_observe_ms", FIELD_NUMBER, 1, 1, 86400000.0, 0, 0),
};

static const CommandFieldRule k_endpoint_lifecycle_rules[] = {
    RULE("schema", FIELD_STRING, 1, 0, 0, 31, 0),
    RULE("task_id", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("action", FIELD_STRING, 1, 0, 0, 15, 0),
    RULE("tenant_id", FIELD_STRING, 1, 0, 0, 64, 0),
    RULE("endpoint_id", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("reason", FIELD_STRING, 1, 0, 0, 512, 0),
    RULE("requested_by", FIELD_STRING, 1, 0, 0, 128, 0),
    RULE("initiated_by", FIELD_STRING, 1, 0, 0, 31, 0),
    RULE("expected_policy_version", FIELD_STRING, 0, 0, 0, 128, 0),
    RULE("keep_data", FIELD_BOOL, 1, 0, 0, 0, 0),
    RULE("not_before_unix_ms", FIELD_NUMBER, 0, 0, 9007199254740991.0, 0, 0),
    // Uninstall attestation is optional for restart/offboard but mandatory for
    // agent_uninstall. Semantic validation below keeps that action-specific
    // requirement while allowing the shared lifecycle payload schema.
    RULE("attestation_url", FIELD_STRING, 0, 0, 0, 1024, 0),
    RULE("attestation_token", FIELD_STRING, 0, 0, 0, 256, 0),
    RULE("attestation_expires_unix_ms", FIELD_NUMBER, 0, 1, 9007199254740991.0, 0, 0),
};

static int contract_fail(char *reason, size_t cap, const char *message) {
  if (reason && cap > 0u) {
    snprintf(reason, cap, "%s", message ? message : "invalid command payload");
  }
  return 0;
}

static const CommandFieldRule *find_rule(const CommandFieldRule *rules, size_t count,
                                         const char *name) {
  for (size_t i = 0; i < count; i++) {
    if (strcmp(rules[i].name, name) == 0) {
      return &rules[i];
    }
  }
  return NULL;
}

static int json_type_matches(const cJSON *value, unsigned types) {
  return ((types & FIELD_STRING) && cJSON_IsString(value)) ||
         ((types & FIELD_NUMBER) && cJSON_IsNumber(value)) ||
         ((types & FIELD_BOOL) && cJSON_IsBool(value)) ||
         ((types & FIELD_ARRAY) && cJSON_IsArray(value)) ||
         ((types & FIELD_OBJECT) && cJSON_IsObject(value));
}

static int validate_rule_value(const cJSON *value, const CommandFieldRule *rule,
                               char *reason, size_t reason_cap) {
  if (!json_type_matches(value, rule->types)) {
    char message[192];
    snprintf(message, sizeof(message), "invalid type for payload field: %s", rule->name);
    return contract_fail(reason, reason_cap, message);
  }
  if (cJSON_IsString(value)) {
    size_t length = value->valuestring ? strlen(value->valuestring) : 0u;
    if ((rule->required && length == 0u) ||
        (rule->max_length > 0u && length > rule->max_length)) {
      char message[192];
      snprintf(message, sizeof(message), "invalid length for payload field: %s", rule->name);
      return contract_fail(reason, reason_cap, message);
    }
  }
  if (cJSON_IsNumber(value)) {
    double number = value->valuedouble;
    if (!isfinite(number) || number < (double)INT64_MIN || number > (double)INT64_MAX ||
        number != (double)(int64_t)number || number < rule->min_value ||
        (rule->max_value > rule->min_value && number > rule->max_value)) {
      char message[192];
      snprintf(message, sizeof(message), "numeric payload field out of range: %s", rule->name);
      return contract_fail(reason, reason_cap, message);
    }
  }
  if (cJSON_IsArray(value) && rule->max_items > 0 &&
      cJSON_GetArraySize(value) > rule->max_items) {
    char message[192];
    snprintf(message, sizeof(message), "payload array too large: %s", rule->name);
    return contract_fail(reason, reason_cap, message);
  }
  return 1;
}

static void command_rules(EdrCommandKind kind, const CommandFieldRule **rules,
                          size_t *count) {
  *rules = NULL;
  *count = 0u;
  switch (kind) {
    case EDR_COMMAND_KIND_PULL_ALERT_BASELINE:
      *rules = k_baseline_pull_rules; *count = COUNT_OF(k_baseline_pull_rules); break;
    case EDR_COMMAND_KIND_LISTENER_SUMMARY_V1:
      *rules = k_listener_summary_rules; *count = COUNT_OF(k_listener_summary_rules); break;
    case EDR_COMMAND_KIND_ATTACK_SURFACE:
      *rules = k_attack_surface_rules; *count = COUNT_OF(k_attack_surface_rules); break;
    case EDR_COMMAND_KIND_ECHO:
      *rules = k_echo_rules; *count = COUNT_OF(k_echo_rules); break;
    case EDR_COMMAND_KIND_TELEMETRY_PROFILE_UPDATE:
      *rules = k_telemetry_rules; *count = COUNT_OF(k_telemetry_rules); break;
    case EDR_COMMAND_KIND_KILL_PROCESS:
      *rules = k_kill_rules; *count = COUNT_OF(k_kill_rules); break;
    case EDR_COMMAND_KIND_KILL_PROCESS_TREE:
      *rules = k_kill_tree_rules; *count = COUNT_OF(k_kill_tree_rules); break;
    case EDR_COMMAND_KIND_BLOCK_HASH:
      *rules = k_block_hash_rules; *count = COUNT_OF(k_block_hash_rules); break;
    case EDR_COMMAND_KIND_UNBLOCK_HASH:
      *rules = k_unblock_hash_rules; *count = COUNT_OF(k_unblock_hash_rules); break;
    case EDR_COMMAND_KIND_PROCESS_INSPECT:
      *rules = k_process_inspect_rules; *count = COUNT_OF(k_process_inspect_rules); break;
    case EDR_COMMAND_KIND_PMFE_SCAN:
      *rules = k_pmfe_rules; *count = COUNT_OF(k_pmfe_rules); break;
    case EDR_COMMAND_KIND_MEMORY_DUMP:
      *rules = k_memory_rules; *count = COUNT_OF(k_memory_rules); break;
    case EDR_COMMAND_KIND_ALERT_FILE_METADATA_V1:
      *rules = k_alert_file_metadata_rules; *count = COUNT_OF(k_alert_file_metadata_rules); break;
    case EDR_COMMAND_KIND_FILE_STAT:
    case EDR_COMMAND_KIND_REMOVE_FILE:
    case EDR_COMMAND_KIND_QUARANTINE_FILE:
    case EDR_COMMAND_KIND_AVE_FINGERPRINT:
    case EDR_COMMAND_KIND_AVE_INFER:
      *rules = k_path_rules; *count = COUNT_OF(k_path_rules); break;
    case EDR_COMMAND_KIND_GET_FILE:
      *rules = k_get_file_rules; *count = COUNT_OF(k_get_file_rules); break;
    case EDR_COMMAND_KIND_PUT_FILE:
      *rules = k_put_file_rules; *count = COUNT_OF(k_put_file_rules); break;
    case EDR_COMMAND_KIND_RESTORE_FILE:
      *rules = k_restore_file_rules; *count = COUNT_OF(k_restore_file_rules); break;
    case EDR_COMMAND_KIND_COLLECT_FORENSIC:
    case EDR_COMMAND_KIND_FORENSIC:
    case EDR_COMMAND_KIND_DEEP_FORENSIC:
      *rules = k_forensic_rules; *count = COUNT_OF(k_forensic_rules); break;
    case EDR_COMMAND_KIND_TARGETED_FORENSIC:
      *rules = k_forensic_rules; *count = COUNT_OF(k_forensic_rules); break;
    case EDR_COMMAND_KIND_YARA_SCAN:
      *rules = k_yara_rules; *count = COUNT_OF(k_yara_rules); break;
    case EDR_COMMAND_KIND_FORENSIC_CANCEL:
      *rules = k_cancel_rules; *count = COUNT_OF(k_cancel_rules); break;
    case EDR_COMMAND_KIND_RTQ_EXECUTE:
      *rules = k_rtq_rules; *count = COUNT_OF(k_rtq_rules); break;
    case EDR_COMMAND_KIND_RTQ_QUERY:
    case EDR_COMMAND_KIND_LIST_CONNECTIONS:
      *rules = k_cached_query_rules; *count = COUNT_OF(k_cached_query_rules); break;
    case EDR_COMMAND_KIND_PROCESS_TREE:
      *rules = k_process_tree_rules; *count = COUNT_OF(k_process_tree_rules); break;
    case EDR_COMMAND_KIND_LIST_MODULES:
      *rules = k_modules_rules; *count = COUNT_OF(k_modules_rules); break;
    case EDR_COMMAND_KIND_PROCESS_SNAPSHOT:
      *rules = k_snapshot_rules; *count = COUNT_OF(k_snapshot_rules); break;
    case EDR_COMMAND_KIND_LIST_AUTORUNS:
      *rules = k_autoruns_rules; *count = COUNT_OF(k_autoruns_rules); break;
    case EDR_COMMAND_KIND_VELO_QUERY:
      *rules = k_velo_rules; *count = COUNT_OF(k_velo_rules); break;
    case EDR_COMMAND_KIND_EVENTLOG_VIEW:
      *rules = k_eventlog_rules; *count = COUNT_OF(k_eventlog_rules); break;
    case EDR_COMMAND_KIND_REGISTRY_QUERY:
      *rules = k_registry_rules; *count = COUNT_OF(k_registry_rules); break;
    case EDR_COMMAND_KIND_SHELL_OPEN:
      *rules = k_shell_open_rules; *count = COUNT_OF(k_shell_open_rules); break;
    case EDR_COMMAND_KIND_SHELL_INPUT:
      *rules = k_shell_input_rules; *count = COUNT_OF(k_shell_input_rules); break;
    case EDR_COMMAND_KIND_SHELL_CLOSE:
      *rules = k_shell_close_rules; *count = COUNT_OF(k_shell_close_rules); break;
    case EDR_COMMAND_KIND_RTR_SHELL:
      *rules = k_rtr_shell_rules; *count = COUNT_OF(k_rtr_shell_rules); break;
    case EDR_COMMAND_KIND_UPDATE_SERVER_ADDRESS:
      *rules = k_update_server_rules; *count = COUNT_OF(k_update_server_rules); break;
    case EDR_COMMAND_KIND_RESULT_DELIVERY_RENEWAL:
      *rules = k_delivery_renewal_rules; *count = COUNT_OF(k_delivery_renewal_rules); break;
    case EDR_COMMAND_KIND_AGENT_UPDATE:
      *rules = k_agent_update_rules; *count = COUNT_OF(k_agent_update_rules); break;
    case EDR_COMMAND_KIND_AGENT_RESTART_SERVICE:
    case EDR_COMMAND_KIND_AGENT_OFFBOARD:
    case EDR_COMMAND_KIND_AGENT_UNINSTALL:
      *rules = k_endpoint_lifecycle_rules; *count = COUNT_OF(k_endpoint_lifecycle_rules); break;
    default:
      break;
  }
}

static int has_nonempty_string(const cJSON *root, const char *name) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(root, name);
  return cJSON_IsString(value) && value->valuestring && value->valuestring[0];
}

static const char *contract_string(const cJSON *root, const char *name) {
  const cJSON *value = cJSON_GetObjectItemCaseSensitive(root, name);
  return cJSON_IsString(value) && value->valuestring ? value->valuestring : "";
}

static int contract_equals_icase(const char *left, const char *right) {
  while (*left && *right) {
    if (tolower((unsigned char)*left++) != tolower((unsigned char)*right++)) return 0;
  }
  return *left == *right;
}

static int rtq_registry_path_valid(const char *path) {
  static const char *const hives[] = {
    "HKLM", "HKCU", "HKCR", "HKU", "HKEY_LOCAL_MACHINE", "HKEY_CURRENT_USER",
    "HKEY_CLASSES_ROOT", "HKEY_USERS"
  };
  const char *slash = strchr(path, '\\');
  size_t length = slash ? (size_t)(slash - path) : strlen(path);
  char hive[32];
  if (length >= sizeof(hive)) return 0;
  memcpy(hive, path, length);
  hive[length] = '\0';
  for (size_t i = 0; i < COUNT_OF(hives); i++) {
    if (contract_equals_icase(hive, hives[i])) return 1;
  }
  return 0;
}

static int validate_rtq_semantics(const cJSON *root, char *reason, size_t reason_cap) {
  int collector = 0;
  for (const cJSON *item = root->child; item; item = item->next) {
    if (!find_rule(k_rtq_rules, COUNT_OF(k_rtq_rules), item->string)) continue;
    if (!strcmp(item->string, "guardrail_profile")) {
      const char *gp = cJSON_IsString(item) && item->valuestring ? item->valuestring : "";
      if (*gp && !contract_equals_icase(gp, "STANDARD") && !contract_equals_icase(gp, "STRICT")) {
        return contract_fail(reason, reason_cap, "guardrail_profile must be STANDARD or STRICT");
      }
      continue;
    }
    int active = 0;
    if (cJSON_IsString(item) && item->valuestring && item->valuestring[0]) {
      const char *p = item->valuestring;
      while (*p && isspace((unsigned char)*p)) p++;
      if (!*p) return contract_fail(reason, reason_cap, "RTQ text filters must not contain only whitespace");
      active = 1;
    } else if (cJSON_IsNumber(item) && item->valuedouble > 0) {
      active = 1;
    }
    if (!active) continue;
    int source = !strncmp(item->string, "process_", 8u) || !strncmp(item->string, "script_", 7u) ? 1 :
                 !strncmp(item->string, "network_", 8u) ? 2 :
                 !strncmp(item->string, "file_", 5u) ? 3 :
                 !strncmp(item->string, "registry_", 9u) ? 4 :
                 !strncmp(item->string, "eventlog_", 9u) ? 5 :
                 !strncmp(item->string, "persist_", 8u) ? 6 :
                 !strncmp(item->string, "driver_", 7u) ? 7 :
                 !strncmp(item->string, "memory_", 7u) ? 9 : 8;
    if (collector && collector != source) {
      return contract_fail(reason, reason_cap, "mixed RTQ collectors cannot be combined with AND; run separate queries");
    }
    collector = source;
  }
  if (!collector) return contract_fail(reason, reason_cap, "rtq_execute requires at least one effective query field");
  const cJSON *pid_min = cJSON_GetObjectItemCaseSensitive(root, "process_pid_min");
  const cJSON *pid_max = cJSON_GetObjectItemCaseSensitive(root, "process_pid_max");
  if (pid_min && pid_max && pid_max->valuedouble > 0 && pid_min->valuedouble > pid_max->valuedouble) {
    return contract_fail(reason, reason_cap, "process_pid_min must not exceed process_pid_max");
  }
  const char *proto = contract_string(root, "network_proto");
  const char *state = contract_string(root, "network_state");
  if (*proto && !contract_equals_icase(proto, "TCP") && !contract_equals_icase(proto, "UDP")) {
    return contract_fail(reason, reason_cap, "network_proto must be TCP or UDP");
  }
  if (*state && !edr_rtq_network_state_supported(state)) {
    return contract_fail(reason, reason_cap, "network_state must be a complete supported connection state");
  }
  if (contract_equals_icase(proto, "UDP") && *state &&
      !contract_equals_icase(state, "UNCONN") && !contract_equals_icase(state, "UNKNOWN")) {
    return contract_fail(reason, reason_cap, "UDP does not expose TCP connection states");
  }
  const char *registry_mode = contract_string(root, "registry_mode");
  const char *registry_path = contract_string(root, "registry_path");
  if (*registry_mode && !contract_equals_icase(registry_mode, "exact") &&
      !contract_equals_icase(registry_mode, "subtree")) {
    return contract_fail(reason, reason_cap, "registry_mode must be exact or subtree");
  }
  if ((*registry_mode || has_nonempty_string(root, "registry_value")) && !*registry_path) {
    return contract_fail(reason, reason_cap, "registry_path is required with registry_value or registry_mode");
  }
  if (*registry_path && !rtq_registry_path_valid(registry_path)) {
    return contract_fail(reason, reason_cap, "registry_path must start with a supported Windows hive");
  }
  const char *sha = contract_string(root, "file_sha256");
  if (*sha && (strlen(sha) != 64u || strspn(sha, "0123456789abcdefABCDEF") != 64u)) {
    return contract_fail(reason, reason_cap, "file_sha256 must contain 64 hex characters");
  }
  const char *drv_sha = contract_string(root, "driver_sha256");
  if (*drv_sha && (strlen(drv_sha) != 64u || strspn(drv_sha, "0123456789abcdefABCDEF") != 64u)) {
    return contract_fail(reason, reason_cap, "driver_sha256 must contain 64 hex characters");
  }
  const char *art_src = contract_string(root, "artifact_source");
  if (*art_src && !contract_equals_icase(art_src, "runmru") && !contract_equals_icase(art_src, "typedpaths") && !contract_equals_icase(art_src, "all")) {
    return contract_fail(reason, reason_cap, "artifact_source must be runmru, typedpaths, or all");
  }
  const char *mem_prot = contract_string(root, "memory_protect");
  if (*mem_prot && !contract_equals_icase(mem_prot, "RWX") && !contract_equals_icase(mem_prot, "RX") && !contract_equals_icase(mem_prot, "ANY_EXEC")) {
    return contract_fail(reason, reason_cap, "memory_protect must be RWX, RX, or ANY_EXEC");
  }
  const char *content = contract_string(root, "script_content");
  const char *cmdline = contract_string(root, "process_cmdline");
  if (*content && *cmdline && strcmp(content, cmdline)) {
    return contract_fail(reason, reason_cap, "script_content and process_cmdline cannot carry different predicates");
  }
  return 1;
}

static int parent_context_decimal(const cJSON *root, const char *key, uint64_t max,
                                  uint64_t *out) {
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(root, key);
  const char *s = cJSON_IsString(item) ? item->valuestring : "";
  if (!s || !*s || *s == '0' || strlen(s) > 20u || strspn(s, "0123456789") != strlen(s)) return 0;
  errno = 0;
  unsigned long long n = strtoull(s, NULL, 10);
  if (errno || n == 0 || n > max) return 0;
  *out = (uint64_t)n;
  return 1;
}

static int parent_context_request(const cJSON *root, EdrParentContextRequest *out,
                                   char *reason, size_t reason_cap) {
  EdrParentContextRequest q = {0};
  uint64_t from, until;
  const char *endpoint = contract_string(root, "endpoint_id");
  const char *source = contract_string(root, "source_event_id");
  if (strcmp(contract_string(root, "view"), "parent_context") || !*endpoint || strlen(endpoint) >= sizeof(q.endpoint_id) ||
      !*source || strlen(source) >= sizeof(q.source_event_id) || strspn(source, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-") != strlen(source) ||
      !parent_context_decimal(root, "process_start_key", UINT64_MAX, &q.child_process_start_key) ||
      !parent_context_decimal(root, "process_creation_filetime_100ns", UINT64_MAX, &q.child_creation_filetime_100ns) ||
      !parent_context_decimal(root, "from_ns", INT64_MAX, &from) ||
      !parent_context_decimal(root, "until_ns", INT64_MAX, &until) ||
      until < from || until - from > 600000000000ULL)
    return contract_fail(reason, reason_cap, "parent_context requires exact child generation and a window of at most 600 seconds");
  const cJSON *fields = cJSON_GetObjectItemCaseSensitive(root, "fields");
  if (!cJSON_IsArray(fields) || cJSON_GetArraySize(fields) < 1)
    return contract_fail(reason, reason_cap, "parent_context requires explicit fields");
  for (const cJSON *field = fields->child; field; field = field->next) {
    const char *s = cJSON_IsString(field) ? field->valuestring : "";
    uint32_t bit = !strcmp(s, "name") ? 1u : !strcmp(s, "path") ? 2u : !strcmp(s, "cmdline") ? 4u : 0u;
    if (!bit || (q.fields & bit)) return contract_fail(reason, reason_cap, "parent_context fields must be unique name/path/cmdline values");
    q.fields |= bit;
  }
  if (!(q.fields & 1u)) return contract_fail(reason, reason_cap, "parent_context requires the name identity field");
  q.child_pid = (uint32_t)cJSON_GetObjectItemCaseSensitive(root, "pid")->valuedouble;
  q.max_bytes = (uint32_t)cJSON_GetObjectItemCaseSensitive(root, "max_bytes")->valuedouble;
  q.from_ns = (int64_t)from; q.until_ns = (int64_t)until;
  memcpy(q.endpoint_id, endpoint, strlen(endpoint) + 1u);
  memcpy(q.source_event_id, source, strlen(source) + 1u);
  if (out) *out = q;
  return 1;
}

static int validate_semantics(EdrCommandKind kind, const cJSON *root,
                              char *reason, size_t reason_cap) {
  if (kind == EDR_COMMAND_KIND_PULL_ALERT_BASELINE &&
      !baseline_alert_ref(root))
    return contract_fail(reason, reason_cap, "invalid alert evaluation reference");
  if (kind == EDR_COMMAND_KIND_PROCESS_TREE) return parent_context_request(root, NULL, reason, reason_cap);
  if (kind == EDR_COMMAND_KIND_ATTACK_SURFACE) {
    const cJSON *group = cJSON_GetObjectItemCaseSensitive(root, "collection_group");
    if (group && !edr_asurf_periodic_group_mode(group->valuestring, NULL))
      return contract_fail(reason, reason_cap, "attack surface collection_group is invalid");
  }
  if (kind == EDR_COMMAND_KIND_RESULT_DELIVERY_RENEWAL) {
    const char *schema=cJSON_GetObjectItemCaseSensitive(root,"schema")->valuestring;
    const char *mode=cJSON_GetObjectItemCaseSensitive(root,"target_kind")->valuestring;
    const char *type=cJSON_GetObjectItemCaseSensitive(root,"target_command_type")->valuestring;
    const char *sha=cJSON_GetObjectItemCaseSensitive(root,"target_sha256")->valuestring;
    const char *by=cJSON_GetObjectItemCaseSensitive(root,"initiated_by")->valuestring;
    if (strcmp(schema,"edr.result_delivery_renewal.v1") || strcmp(by,"operator") ||
        (strcmp(mode,"result") && strcmp(mode,"upgrade_payload")) ||
        (!strcmp(mode,"upgrade_payload") && strcmp(type,"agent_update")) ||
        !edr_command_registry_lookup(type) || !strcmp(type,"result_delivery_renewal") ||
        strlen(sha)!=64u || strspn(sha,"0123456789abcdef")!=64u)
      return contract_fail(reason,reason_cap,"invalid scoped result delivery renewal");
  }
  if (kind == EDR_COMMAND_KIND_KILL_PROCESS) {
    const cJSON *creation = cJSON_GetObjectItemCaseSensitive(root, "process_creation_filetime_100ns");
    const char *value = cJSON_IsString(creation) ? creation->valuestring : "";
    if (!value[0] || value[0] == '0' || strspn(value, "0123456789") != strlen(value)) {
      return contract_fail(reason, reason_cap, "process creation time must be a positive decimal uint64 string");
    }
    errno = 0;
    unsigned long long n = strtoull(value, NULL, 10);
    if (errno || !n) return contract_fail(reason, reason_cap, "process creation time overflows uint64");
  }
  if (kind == EDR_COMMAND_KIND_RTQ_QUERY) {
    const cJSON *endpoint = cJSON_GetObjectItemCaseSensitive(root, "endpoint_id");
    if (endpoint && !endpoint->valuestring[0])
      return contract_fail(reason, reason_cap, "cached query endpoint_id must not be empty");
    const char *generation_fields[] = {"process_start_key", "process_creation_filetime_100ns"};
    for (size_t i = 0; i < COUNT_OF(generation_fields); ++i) {
      const cJSON *generation = cJSON_GetObjectItemCaseSensitive(root, generation_fields[i]);
      if (!generation) continue;
      const char *value = generation->valuestring;
      if (!value[0] || value[0] == '0' || strspn(value, "0123456789") != strlen(value))
        return contract_fail(reason, reason_cap, "cached query generation must be a positive decimal uint64 string");
      errno = 0;
      unsigned long long n = strtoull(value, NULL, 10);
      if (errno || !n) return contract_fail(reason, reason_cap, "cached query generation overflows uint64");
    }
  }
  if (kind == EDR_COMMAND_KIND_RTQ_EXECUTE) {
    return validate_rtq_semantics(root, reason, reason_cap);
  }
  if (kind == EDR_COMMAND_KIND_PUT_FILE) {
    const cJSON *data = cJSON_GetObjectItemCaseSensitive(root, "data_b64");
    if (!cJSON_IsString(data)) {
      return contract_fail(reason, reason_cap, "put_file requires data_b64 string");
    }
  }
  if (kind == EDR_COMMAND_KIND_TARGETED_FORENSIC) {
    const cJSON *items = cJSON_GetObjectItemCaseSensitive(root, "items");
    if (!cJSON_IsArray(items) || cJSON_GetArraySize(items) < 1) {
      return contract_fail(reason, reason_cap, "targeted_forensic requires items");
    }
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, items) {
      if (!cJSON_IsObject(item)) {
        return contract_fail(reason, reason_cap, "targeted forensic item must be an object");
      }
      for (const cJSON *field = item->child; field; field = field->next) {
        if (!field->string ||
            (strcmp(field->string, "type") != 0 && strcmp(field->string, "path") != 0 &&
             strcmp(field->string, "pid") != 0 && strcmp(field->string, "reg_key") != 0)) {
          return contract_fail(reason, reason_cap, "unknown targeted forensic item field");
        }
      }
      const cJSON *type = cJSON_GetObjectItemCaseSensitive(item, "type");
      if (!cJSON_IsString(type) || !type->valuestring || !type->valuestring[0]) {
        return contract_fail(reason, reason_cap, "targeted forensic item requires type");
      }
      if (strcmp(type->valuestring, "file") == 0 &&
          !has_nonempty_string(item, "path")) {
        return contract_fail(reason, reason_cap, "file forensic item requires path");
      }
      if (strcmp(type->valuestring, "registry") == 0 &&
          !has_nonempty_string(item, "reg_key")) {
        return contract_fail(reason, reason_cap, "registry forensic item requires reg_key");
      }
      if ((strcmp(type->valuestring, "process") == 0 ||
           strcmp(type->valuestring, "memory") == 0)) {
        const cJSON *pid = cJSON_GetObjectItemCaseSensitive(item, "pid");
        if (!cJSON_IsNumber(pid) || pid->valuedouble < 1 ||
            pid->valuedouble > 4294967295.0 ||
            pid->valuedouble != (double)(uint64_t)pid->valuedouble) {
          return contract_fail(reason, reason_cap, "process forensic item requires numeric pid");
        }
      }
    }
  }
  if (kind == EDR_COMMAND_KIND_YARA_SCAN) {
    const cJSON *ids = cJSON_GetObjectItemCaseSensitive(root, "rule_ids");
    const cJSON *id = NULL;
    cJSON_ArrayForEach(id, ids) {
      if (!cJSON_IsString(id) || !id->valuestring || !id->valuestring[0] ||
          strlen(id->valuestring) > 128u) {
        return contract_fail(reason, reason_cap, "yara rule_ids must contain non-empty strings");
      }
    }
  }
  if ((kind == EDR_COMMAND_KIND_BLOCK_HASH || kind == EDR_COMMAND_KIND_UNBLOCK_HASH)) {
    const char *sha = contract_string(root, "sha256");
    if (!sha[0] || strlen(sha) != 64u || strspn(sha, "0123456789abcdefABCDEF") != 64u) {
      return contract_fail(reason, reason_cap, "sha256 must contain 64 hex characters");
    }
  }
  if (kind == EDR_COMMAND_KIND_RESTORE_FILE) {
    int by_id = has_nonempty_string(root, "quarantine_id") || has_nonempty_string(root, "id");
    int by_path = has_nonempty_string(root, "quarantine_path") &&
                  (has_nonempty_string(root, "dest") || has_nonempty_string(root, "restore_path"));
    if (!by_id && !by_path) {
      return contract_fail(reason, reason_cap,
                           "restore payload requires quarantine_id or quarantine_path with destination");
    }
  }
  if (kind == EDR_COMMAND_KIND_REGISTRY_QUERY &&
      !has_nonempty_string(root, "key") && !has_nonempty_string(root, "path")) {
    return contract_fail(reason, reason_cap, "registry query requires key or path");
  }
  if (kind == EDR_COMMAND_KIND_RTR_SHELL &&
      !has_nonempty_string(root, "command") && !has_nonempty_string(root, "cmd")) {
    return contract_fail(reason, reason_cap, "rtr_shell requires command");
  }
  if (kind == EDR_COMMAND_KIND_UPDATE_SERVER_ADDRESS &&
      !has_nonempty_string(root, "server_address") &&
      !has_nonempty_string(root, "server_addr") && !has_nonempty_string(root, "address")) {
    return contract_fail(reason, reason_cap, "update_server_address requires server_address");
  }
  if (kind == EDR_COMMAND_KIND_AGENT_UPDATE) {
    const cJSON *schema = cJSON_GetObjectItemCaseSensitive(root, "schema");
    const cJSON *operation = cJSON_GetObjectItemCaseSensitive(root, "operation");
    const cJSON *initiated_by = cJSON_GetObjectItemCaseSensitive(root, "initiated_by");
    const cJSON *url = cJSON_GetObjectItemCaseSensitive(root, "artifact_url");
    const cJSON *sha = cJSON_GetObjectItemCaseSensitive(root, "hash");
    const cJSON *arch = cJSON_GetObjectItemCaseSensitive(root, "arch");
    const cJSON *mode = cJSON_GetObjectItemCaseSensitive(root, "deployment_mode");
    const cJSON *manifest_url = cJSON_GetObjectItemCaseSensitive(root, "runtime_manifest_url");
    const cJSON *manifest_sha = cJSON_GetObjectItemCaseSensitive(root, "runtime_manifest_sha256");
    const cJSON *upgrade_class = cJSON_GetObjectItemCaseSensitive(root, "upgrade_class");
    const cJSON *issued = cJSON_GetObjectItemCaseSensitive(root, "issued_at_unix_ms");
    const cJSON *deadline = cJSON_GetObjectItemCaseSensitive(root, "deadline_unix_ms");
    if (!schema->valuestring || strcmp(schema->valuestring, "edr.agent_update.v1") != 0) {
      return contract_fail(reason, reason_cap, "agent_update schema must be edr.agent_update.v1");
    }
    if (!operation->valuestring || (strcmp(operation->valuestring, "upgrade") != 0 &&
        strcmp(operation->valuestring, "rollback") != 0)) {
      return contract_fail(reason, reason_cap, "agent_update operation must be upgrade or rollback");
    }
    if (!initiated_by->valuestring || strcmp(initiated_by->valuestring, "operator") != 0) {
      return contract_fail(reason, reason_cap, "agent_update initiated_by must be operator");
    }
    if (!issued || !deadline || deadline->valuedouble <= issued->valuedouble) {
      return contract_fail(reason, reason_cap, "agent_update deadline must be after issued_at_unix_ms");
    }
    if (!url->valuestring || strncmp(url->valuestring, "https://", 8u) != 0) {
      return contract_fail(reason, reason_cap, "agent_update artifact_url must use https");
    }
    if (!sha->valuestring || strlen(sha->valuestring) != 64u) {
      return contract_fail(reason, reason_cap, "agent_update hash must contain 64 hex characters");
    }
    for (const char *p = sha->valuestring; *p; p++) {
      if (!isxdigit((unsigned char)*p)) return contract_fail(reason, reason_cap, "agent_update hash must contain 64 hex characters");
    }
    if (!arch->valuestring || (strcmp(arch->valuestring, "x64") && strcmp(arch->valuestring, "arm64"))) {
      return contract_fail(reason, reason_cap, "agent_update arch must be x64 or arm64");
    }
    if (mode && (!mode->valuestring || (strcmp(mode->valuestring, "auto") &&
        strcmp(mode->valuestring, "scheduled_task") && strcmp(mode->valuestring, "service")))) {
      return contract_fail(reason, reason_cap, "agent_update deployment_mode is invalid");
    }
    if (!!manifest_url != !!manifest_sha) {
      return contract_fail(reason, reason_cap, "runtime manifest URL and SHA256 must be supplied together");
    }
    if (manifest_url && (!manifest_url->valuestring || strncmp(manifest_url->valuestring, "https://", 8u) != 0 ||
        !manifest_sha->valuestring || strlen(manifest_sha->valuestring) != 64u)) {
      return contract_fail(reason, reason_cap, "runtime manifest contract is invalid");
    }
    if (upgrade_class && (!upgrade_class->valuestring ||
        (strcmp(upgrade_class->valuestring, "binary_hot") && strcmp(upgrade_class->valuestring, "runtime_bundle") &&
         strcmp(upgrade_class->valuestring, "installer_required")))) {
      return contract_fail(reason, reason_cap, "agent_update upgrade_class is invalid");
    }
    if (upgrade_class && strcmp(upgrade_class->valuestring, "binary_hot") && !manifest_url) {
      return contract_fail(reason, reason_cap, "selected upgrade_class requires a task-pinned package");
    }
  }
  if (kind == EDR_COMMAND_KIND_AGENT_RESTART_SERVICE ||
      kind == EDR_COMMAND_KIND_AGENT_OFFBOARD ||
      kind == EDR_COMMAND_KIND_AGENT_UNINSTALL) {
    const cJSON *schema = cJSON_GetObjectItemCaseSensitive(root, "schema");
    const cJSON *action = cJSON_GetObjectItemCaseSensitive(root, "action");
    const cJSON *initiated_by = cJSON_GetObjectItemCaseSensitive(root, "initiated_by");
    const char *expected = kind == EDR_COMMAND_KIND_AGENT_RESTART_SERVICE ? "restart" :
                           kind == EDR_COMMAND_KIND_AGENT_OFFBOARD ? "offboard" : "uninstall";
    if (!schema->valuestring || strcmp(schema->valuestring, "edr.endpoint.lifecycle.v1") != 0) {
      return contract_fail(reason, reason_cap,
                           "endpoint lifecycle schema must be edr.endpoint.lifecycle.v1");
    }
    if (!action->valuestring || strcmp(action->valuestring, expected) != 0) {
      return contract_fail(reason, reason_cap, "endpoint lifecycle action does not match command type");
    }
    if (!initiated_by->valuestring || strcmp(initiated_by->valuestring, "operator") != 0) {
      return contract_fail(reason, reason_cap, "endpoint lifecycle initiated_by must be operator");
    }
    if (kind == EDR_COMMAND_KIND_AGENT_UNINSTALL) {
      const cJSON *attestation_url = cJSON_GetObjectItemCaseSensitive(root, "attestation_url");
      const cJSON *attestation_token = cJSON_GetObjectItemCaseSensitive(root, "attestation_token");
      const cJSON *attestation_expires =
          cJSON_GetObjectItemCaseSensitive(root, "attestation_expires_unix_ms");
      if (!has_nonempty_string(root, "attestation_url") ||
          strncmp(attestation_url->valuestring, "https://", 8u) != 0) {
        return contract_fail(reason, reason_cap,
                             "agent_uninstall requires an https attestation_url");
      }
      if (!has_nonempty_string(root, "attestation_token")) {
        return contract_fail(reason, reason_cap,
                             "agent_uninstall requires an attestation_token");
      }
      for (const char *p = attestation_token->valuestring; *p; ++p) {
        if (!isalnum((unsigned char)*p) && *p != '-' && *p != '_' && *p != '.') {
          return contract_fail(reason, reason_cap,
                               "agent_uninstall attestation_token contains invalid characters");
        }
      }
      if (!attestation_expires || attestation_expires->valuedouble < 1 ||
          attestation_expires->valuedouble !=
              (double)(uint64_t)attestation_expires->valuedouble) {
        return contract_fail(reason, reason_cap,
                             "agent_uninstall requires attestation_expires_unix_ms");
      }
    }
  }
  return 1;
}

int edr_command_contract_signature_required(const char *command_id, const char *command_type) {
  (void)command_id;
  const EdrCommandDescriptor *listener_def = edr_command_registry_lookup(command_type);
  if ((listener_def && listener_def->kind == EDR_COMMAND_KIND_LISTENER_SUMMARY_V1) ||
      edr_is_private_window_command(command_type) ||
      !strcmp(command_type ? command_type : "", "pull_alert_baseline") ||
      !strcmp(command_type ? command_type : "", "containment_observation_v2") ||
      !strcmp(command_type ? command_type : "", "result_delivery_renewal") ||
      edr_command_registry_is_shell(command_type)) {
    return 1;
  }
  const char *require = getenv("EDR_COMMAND_REQUIRE_SIGNATURE");
  if (require && require[0] == '1') {
    return 1;
  }
  const char *allow_unsigned = getenv("EDR_COMMAND_ALLOW_UNSIGNED");
  if (!allow_unsigned || allow_unsigned[0] != '1') {
    return 1;
  }
  if (edr_command_registry_is_dangerous(command_type)) {
    const char *allow_dangerous = getenv("EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS");
    return !(allow_dangerous && allow_dangerous[0] == '1');
  }
  return 0;
}

int edr_command_contract_validate(const char *command_type, const uint8_t *payload,
                                  size_t payload_len, char *reason, size_t reason_cap) {
  if (reason && reason_cap > 0u) {
    reason[0] = '\0';
  }
  const EdrCommandDescriptor *descriptor = edr_command_registry_lookup(command_type);
  if (!descriptor) {
    return contract_fail(reason, reason_cap, "unknown command_type");
  }
  size_t max_payload = 16u * 1024u * 1024u;
  const char *limit_env = getenv("EDR_COMMAND_MAX_PAYLOAD_BYTES");
  if (limit_env && limit_env[0]) {
    unsigned long long parsed = strtoull(limit_env, NULL, 10);
    if (parsed >= 4096u && parsed <= 256u * 1024u * 1024u) {
      max_payload = (size_t)parsed;
    }
  }
  if (payload_len > max_payload) {
    return contract_fail(reason, reason_cap, "command payload exceeds configured size limit");
  }
  if (payload_len > 0u && !payload) {
    return contract_fail(reason, reason_cap, "command payload pointer is null");
  }
  if (edr_is_private_window_command(command_type) &&
      (payload_len > 4096u || !window_wire_valid(payload,payload_len)))
    return contract_fail(reason,reason_cap,"invalid alert window request size or encoding");
  if ((descriptor->kind == EDR_COMMAND_KIND_RTQ_EXECUTE || descriptor->kind == EDR_COMMAND_KIND_RTQ_QUERY ||
       descriptor->kind == EDR_COMMAND_KIND_PROCESS_TREE) && payload_len > 0u &&
      !rtq_payload_text_valid(payload, payload_len)) {
    return contract_fail(reason, reason_cap, "RTQ payload must contain valid UTF-8 text without NUL");
  }
  if (payload_len == 0u) {
    return descriptor->payload_schema == EDR_COMMAND_PAYLOAD_NONE_OR_OBJECT
               ? 1
               : contract_fail(reason, reason_cap, "command payload is required");
  }

  char *json = (char *)malloc(payload_len + 1u);
  if (!json) {
    return contract_fail(reason, reason_cap, "command payload validation allocation failed");
  }
  memcpy(json, payload, payload_len);
  json[payload_len] = '\0';
  const char *parse_end = NULL;
  cJSON *root = cJSON_ParseWithLengthOpts(json, payload_len + 1u, &parse_end, 1);
  while (parse_end && parse_end < json + payload_len && isspace((unsigned char)*parse_end)) {
    parse_end++;
  }
  if (!cJSON_IsObject(root) || parse_end != json + payload_len) {
    cJSON_Delete(root);
    free(json);
    return contract_fail(reason, reason_cap, "command payload must be a complete JSON object");
  }
  free(json);

  if (descriptor->kind == EDR_COMMAND_KIND_ORDINARY_HISTORY_QUERY) {
    EdrOrdinaryHistoryPageQuery query = {0};
    int valid = ordinary_page_scope(root, &query);
    cJSON_Delete(root);
    return valid || contract_fail(reason, reason_cap, "invalid ordinary history scope or budget");
  }
  if (descriptor->kind == EDR_COMMAND_KIND_ALERT_WINDOW_QUERY) {
    EdrAlertWindowQuery query = {0};
    int valid = window_scope(root,&query);
    cJSON_Delete(root);
    return valid || contract_fail(reason,reason_cap,"invalid alert window scope or budget");
  }

  if (descriptor->kind == EDR_COMMAND_KIND_CASE_ORIGINAL) {
    EdrCaseOriginal scope;
    int valid = payload_len <= 2048u && case_original_scope(root, &scope);
    cJSON_Delete(root);
    return valid || contract_fail(reason, reason_cap, "invalid exact case-original scope");
  }

  const CommandFieldRule *rules = NULL;
  size_t rule_count = 0u;
  command_rules(descriptor->kind, &rules, &rule_count);

  for (const cJSON *field = root->child; field; field = field->next) {
    if (!field->string) {
      cJSON_Delete(root);
      return contract_fail(reason, reason_cap, "payload field name is missing");
    }
    for (const cJSON *prior = root->child; prior != field; prior = prior->next) {
      if (prior->string && strcmp(prior->string, field->string) == 0) {
        char message[192];
        snprintf(message, sizeof(message), "duplicate payload field: %s", field->string);
        cJSON_Delete(root);
        return contract_fail(reason, reason_cap, message);
      }
    }
    const CommandFieldRule *rule = find_rule(rules, rule_count, field->string);
    if (!rule && descriptor->kind == EDR_COMMAND_KIND_RTQ_QUERY)
      rule = find_rule(k_cached_query_identity_rules, COUNT_OF(k_cached_query_identity_rules), field->string);
    if (!rule && descriptor->kind != EDR_COMMAND_KIND_AGENT_UPDATE) {
      rule = find_rule(k_common_rules, COUNT_OF(k_common_rules), field->string);
    }
    if (!rule) {
      char message[192];
      snprintf(message, sizeof(message), "unknown payload field: %s", field->string);
      cJSON_Delete(root);
      return contract_fail(reason, reason_cap, message);
    }
    if (!validate_rule_value(field, rule, reason, reason_cap)) {
      cJSON_Delete(root);
      return 0;
    }
  }

  for (size_t i = 0; i < rule_count; i++) {
    if (rules[i].required && !cJSON_GetObjectItemCaseSensitive(root, rules[i].name)) {
      char message[192];
      snprintf(message, sizeof(message), "required payload field missing: %s", rules[i].name);
      cJSON_Delete(root);
      return contract_fail(reason, reason_cap, message);
    }
  }
  int valid = validate_semantics(descriptor->kind, root, reason, reason_cap);
  cJSON_Delete(root);
  return valid;
}

int edr_command_parent_context_request_parse(const uint8_t *payload, size_t payload_len,
    EdrParentContextRequest *out, char *reason, size_t reason_cap) {
  if (!out || !edr_command_contract_validate("rtr_process_tree", payload, payload_len, reason, reason_cap)) return 0;
  cJSON *root = cJSON_ParseWithLength((const char *)payload, payload_len);
  int ok = root && parent_context_request(root, out, reason, reason_cap);
  cJSON_Delete(root);
  return ok;
}
