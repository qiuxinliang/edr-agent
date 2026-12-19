#include "edr/command_contract.h"
#include "edr/command_registry.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT_OF(values) (sizeof(values) / sizeof((values)[0]))

#ifdef _WIN32
static void test_setenv(const char *name, const char *value) { _putenv_s(name, value); }
#else
static void test_setenv(const char *name, const char *value) { setenv(name, value, 1); }
#endif

static void require_true(int ok, const char *message) {
  if (!ok) {
    fprintf(stderr, "FAIL: %s\n", message);
    exit(1);
  }
}

static int validate(const char *type, const char *payload, char *reason, size_t reason_cap) {
  return edr_command_contract_validate(type, (const uint8_t *)payload,
                                       payload ? strlen(payload) : 0u,
                                       reason, reason_cap);
}

static void test_alert_window_contract(void) {
  const char *payload = "{\"tenant_id\":\"tenant\",\"endpoint_id\":\"ep\",\"alert_id\":\"alert\","
      "\"source_event_id\":\"evt\",\"pid\":42,\"process_start_key\":\"18446744073709551615\","
      "\"process_creation_filetime_100ns\":\"133700000000000001\",\"source_time_ns\":\"1700000000000000001\","
      "\"kind\":\"registry\",\"from_ns\":\"1699999880000000001\",\"until_ns\":\"1700000120000000001\","
      "\"limit\":50,\"max_bytes\":8192}";
  char reason[192];
  require_true(validate("alert_window_query_v2",payload,reason,sizeof(reason)), "signed alert window scope accepted");
  const char *kind_at = strstr(payload, "\"kind\":\"registry\"");
  const char *kind_end = kind_at + strlen("\"kind\":\"registry\"");
  const char *ports[] = {"1", "65535", "0", "65536", "443.0", "443e0", "\"443\"", "true", "null", "-1"};
  for (size_t i=0;i<COUNT_OF(ports);i++) {
    char selected[1200];
    snprintf(selected,sizeof(selected),"%.*s\"kind\":\"network_port\",\"remote_port\":%s%s",(int)(kind_at-payload),payload,ports[i],kind_end);
    require_true(validate("alert_window_query_v2",selected,reason,sizeof(reason)) == (i<2), "port selector uses strict bounded integers");
  }
  char missing[1200];
  snprintf(missing,sizeof(missing),"%.*s\"kind\":\"network_port\"%s",(int)(kind_at-payload),payload,kind_end);
  require_true(!validate("alert_window_query_v2",missing,reason,sizeof(reason)), "port selector required");
  snprintf(missing,sizeof(missing),"%.*s\"kind\":\"network\",\"remote_port\":443%s",(int)(kind_at-payload),payload,kind_end);
  require_true(!validate("alert_window_query_v2",missing,reason,sizeof(reason)), "original network shape stays closed");
  const EdrCommandDescriptor *history = edr_command_registry_lookup("ordinary_history_v2");
  require_true(history && history->kind == EDR_COMMAND_KIND_ORDINARY_HISTORY_QUERY &&
      !strcmp(history->canonical_type, "ordinary_history_v2"), "ordinary history has a separate command domain");
  require_true(!edr_command_registry_lookup("ordinary_history_v1"), "local history grant is not a dispatch command");
  require_true(!validate("ordinary_history_v2",payload,reason,sizeof(reason)) && reason[0],
               "alert authorization cannot authorize ordinary history");
  test_setenv("EDR_COMMAND_REQUIRE_SIGNATURE","0");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED","1");
  require_true(edr_command_contract_signature_required("test","alert_window_query_v2"), "window reads always require a signature");
  require_true(edr_command_contract_signature_required("test","ordinary_history_v2"),
               "ordinary history reads always require a signature");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED","0");
  const char *changes[][2] = {
    {"18446744073709551615","18446744073709551616"}, {"133700000000000001","0133700000000000001"},
    {"1699999880000000001","1700000000000000002"}, {"1700000120000000001","1700000120000000002"},
    {"8192}","8193}"}, {"50,","51,"}, {"registry","process"}, {"evt","evt\\u0000other"},
    {"8192}","8192,\"fields\":[\"cmdline\"]}"}, {"8192}","8192,\"max_bytes\":8}"},
    {"42,","0,"}, {"42,","42.0000000000000000001,"}, {"42,","42e0,"}
  };
  for (size_t i=0;i<COUNT_OF(changes);i++) {
    char modified[1024]; const char *at=strstr(payload,changes[i][0]);
    snprintf(modified,sizeof(modified),"%.*s%s%s",(int)(at-payload),payload,changes[i][1],at+strlen(changes[i][0]));
    require_true(!validate("alert_window_query_v2",modified,reason,sizeof(reason)), "invalid window scope denied");
  }
}

static void test_cached_query_identity(void) {
  char reason[256], payload[512];
  require_true(validate("rtq_query", "{\"endpoint_id\":\"ep-1\",\"pid\":42,"
      "\"process_start_key\":\"18446744073709551615\","
      "\"process_creation_filetime_100ns\":\"133700000000000001\","
      "\"time_window_s\":600,\"limit\":1}", reason, sizeof(reason)),
      "cached query accepts exact endpoint and lossless generation scope");
  const char *fields[] = {"process_start_key", "process_creation_filetime_100ns"};
  const char *invalid_values[] = {"0", "1", "null", "true", "{}", "[]", "\"\"",
      "\"0\"", "\"01\"", "\"-1\"", "\"+1\"", "\" 1\"", "\"1 \"",
      "\"1e3\"", "\"1.0\"", "\"18446744073709551616\"",
      "\"184467440737095516150\"", "\"1\\u00002\""};
  for (size_t field = 0; field < COUNT_OF(fields); ++field) {
    snprintf(payload, sizeof(payload), "{\"%s\":\"1\"}", fields[field]);
    require_true(validate("RTQ_QUERY", payload, reason, sizeof(reason)),
        "cached query accepts optional positive generation identity");
    require_true(!validate("list_connections", payload, reason, sizeof(reason)),
        "cached generation scope does not expand another command contract");
    for (size_t value = 0; value < COUNT_OF(invalid_values); ++value) {
      snprintf(payload, sizeof(payload), "{\"%s\":%s}", fields[field], invalid_values[value]);
      require_true(!validate("rtq_query", payload, reason, sizeof(reason)) && reason[0],
          "cached query rejects unsafe generation identity with a cause");
    }
  }
  const char *invalid_queries[] = {"{\"endpoint_id\":\"\"}", "{\"endpoint_id\":1}",
      "{\"endpoint_id\":\"ep\\u0000other\"}", "{\"endpoint_id\":\"bad\xc0\xaf\"}",
      "{\"process_start_key\":\"1\",\"process_start_key\":\"2\"}",
      "{\"pid\":42,\"unknown_scope\":1}", "{\"fields\":[\"pid\"]}", "{\"max_bytes\":512}"};
  for (size_t i = 0; i < COUNT_OF(invalid_queries); ++i)
    require_true(!validate("rtq_query", invalid_queries[i], reason, sizeof(reason)) && reason[0],
        "cached query retains strict endpoint and unknown-field rejection");
  char endpoint[129]; memset(endpoint, 'e', sizeof(endpoint)); endpoint[127] = 0;
  snprintf(payload, sizeof(payload), "{\"endpoint_id\":\"%s\"}", endpoint);
  require_true(validate("rtq_query", payload, reason, sizeof(reason)), "cached endpoint fits exact scope buffer");
  endpoint[127] = 'e'; endpoint[128] = 0;
  snprintf(payload, sizeof(payload), "{\"endpoint_id\":\"%s\"}", endpoint);
  require_true(!validate("rtq_query", payload, reason, sizeof(reason)), "cached endpoint cannot be truncated");
}

static void test_parent_context_contract(void) {
  const char *payload = "{\"pid\":42,\"endpoint_id\":\"ep-1\",\"source_event_id\":\"source-1\","
      "\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"133700000000000001\","
      "\"view\":\"parent_context\",\"fields\":[\"name\"],\"max_bytes\":2048,\"from_ns\":\"100\",\"until_ns\":\"200\"}";
  char reason[256]; EdrParentContextRequest request;
  require_true(validate("rtr_process_tree", payload, reason, sizeof(reason)), "bounded generation-bound parent context accepted");
  require_true(edr_command_parent_context_request_parse((const uint8_t *)payload, strlen(payload), &request, reason, sizeof(reason)) &&
      request.child_pid == 42 && request.child_process_start_key == UINT64_MAX && request.fields == 1 && request.max_bytes == 2048 &&
      !strcmp(request.source_event_id, "source-1"), "executor receives exact parsed scope");
  const char *changes[][2] = {
      {"\"fields\":[\"name\"]", "\"fields\":[\"name\",\"cmdline\"]"},
      {"\"max_bytes\":2048", "\"max_bytes\":16383"},
  };
  for (size_t i=0;i<COUNT_OF(changes);i++) {
    char modified[1024]; const char *at=strstr(payload,changes[i][0]);
    snprintf(modified,sizeof(modified),"%.*s%s%s",(int)(at-payload),payload,changes[i][1],at+strlen(changes[i][0]));
    require_true(validate("rtr_process_tree",modified,reason,sizeof(reason)),"explicit fields and real detail cap supported");
  }
  const char *invalid[][2] = {
      {"\"source_event_id\":\"source-1\"", "\"source_event_id\":\"\""},
      {"\"process_start_key\":\"18446744073709551615\"", "\"process_start_key\":\"18446744073709551616\""},
      {"\"process_start_key\":\"18446744073709551615\"", "\"process_start_key\":18446744073709551615"},
      {"\"fields\":[\"name\"]", "\"fields\":[\"name\",\"name\"]"},
      {"\"fields\":[\"name\"]", "\"fields\":[\"name\",\"body\"]"},
      {"\"fields\":[\"name\"]", "\"fields\":[\"cmdline\"]"},
      {"\"max_bytes\":2048", "\"max_bytes\":16384"},
      {"\"until_ns\":\"200\"", "\"until_ns\":\"600000000101\""},
      {"\"view\":\"parent_context\"", "\"view\":\"tree\""},
  };
  for (size_t i=0;i<COUNT_OF(invalid);i++) {
    char modified[1024]; const char *at=strstr(payload,invalid[i][0]);
    snprintf(modified,sizeof(modified),"%.*s%s%s",(int)(at-payload),payload,invalid[i][1],at+strlen(invalid[i][0]));
    require_true(!validate("rtr_process_tree",modified,reason,sizeof(reason)) && reason[0],"parent context rejects scope widening with a cause");
  }
  require_true(!validate("rtr_process_tree","{\"pid\":42,\"endpoint_id\":\"ep-1\"}",reason,sizeof(reason)),"no PID-only fallback");
}

int main(void) {
  test_alert_window_contract();
  test_parent_context_contract();
  char reason[256];
  const EdrCommandDescriptor *descriptor = edr_command_registry_lookup("RTR_GET_FILE");
  require_true(descriptor != NULL, "registered alias lookup");
  require_true(strcmp(descriptor->canonical_type, "rtr_get_file") == 0,
               "alias canonicalization");
  require_true((descriptor->flags & EDR_COMMAND_FLAG_DANGEROUS) != 0u,
               "dangerous flag is registry-owned");
  require_true(edr_command_registry_lookup("rtr_get") != NULL,
               "backend file-get command is registered");
  require_true(edr_command_registry_lookup("rtr_put") != NULL,
               "backend file-put command is registered");
  require_true(edr_command_registry_lookup("rtr_rm") != NULL,
               "backend file-remove command is registered");
  require_true(edr_command_registry_lookup("forensic_deep") != NULL,
               "backend deep-forensic command is registered");
  require_true(edr_command_registry_lookup("file_get") != NULL,
               "task-chain file-get command is registered");
  require_true(edr_command_registry_is_shell("remote_shell"), "shell alias flag");
  require_true(edr_command_registry_execution_lane("isolate_host") == EDR_COMMAND_LANE_CRITICAL,
               "isolation is routed to critical execution lane");
  require_true(edr_command_registry_execution_lane("deep_forensic") == EDR_COMMAND_LANE_BULK,
               "deep forensic is routed to bulk execution lane");
  require_true(edr_command_registry_execution_lane("yara_scan") == EDR_COMMAND_LANE_SCAN,
               "YARA is isolated from long-running bulk collectors");
  require_true(edr_command_registry_execution_lane("pmfe_scan") == EDR_COMMAND_LANE_SCAN,
               "PMFE scanning shares the bounded scan lane");
  require_true(edr_command_registry_cancel_mode("rtr_shell") == EDR_COMMAND_CANCEL_HARD,
               "RTR shell declares hard cancellation");
  require_true(edr_command_registry_cancel_mode("rtq_execute") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "RTQ declares implemented cooperative cancellation");
  require_true(edr_command_registry_cancel_mode("yara_scan") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "YARA declares implemented cooperative cancellation");
  require_true(edr_command_registry_cancel_mode("process_snapshot") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "snapshot declares implemented cooperative cancellation");
  require_true(edr_command_registry_cancel_mode("list_modules") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "module listing declares implemented cooperative cancellation");
  require_true(edr_command_registry_cancel_mode("list_autoruns") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "autoruns declares implemented cooperative cancellation");
  require_true(edr_command_registry_execution_lane("eventlog_view") == EDR_COMMAND_LANE_BULK,
               "event log collection is routed to bulk execution lane");
  require_true(edr_command_registry_cancel_mode("eventlog_view") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "event log collection declares implemented cooperative cancellation");
  require_true(edr_command_registry_cancel_mode("agent_update") == EDR_COMMAND_CANCEL_COOPERATIVE,
               "Agent update supports cancellation before replacement starts");
  require_true(edr_command_registry_execution_lane("agent_restart_service") == EDR_COMMAND_LANE_CRITICAL,
               "Agent restart is routed to the critical execution lane");
  require_true(edr_command_registry_replay_policy("agent_restart_service") == EDR_COMMAND_REPLAY_FINAL_ONLY,
               "Agent restart cannot be launched twice after a process restart");
  require_true(edr_command_registry_default_timeout_s("agent_restart_service") == 1800u,
               "Agent restart has a bounded recovery timeout");
  test_setenv("EDR_COMMAND_REQUIRE_SIGNATURE", "0");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED", "0");

  const char *lifecycle =
      "{\"schema\":\"edr.endpoint.lifecycle.v1\",\"task_id\":\"task-1\","
      "\"action\":\"restart\",\"tenant_id\":\"tenant-1\",\"endpoint_id\":\"ep-1\","
      "\"reason\":\"policy activation\",\"requested_by\":\"operator-1\","
      "\"initiated_by\":\"operator\",\"keep_data\":true}";
  require_true(validate("agent_restart_service", lifecycle, reason, sizeof(reason)),
               "valid endpoint lifecycle restart contract");
  require_true(!validate("agent_uninstall", lifecycle, reason, sizeof(reason)),
               "lifecycle action must match its command type");
  const char *uninstall =
      "{\"schema\":\"edr.endpoint.lifecycle.v1\",\"task_id\":\"task-2\","
      "\"action\":\"uninstall\",\"tenant_id\":\"tenant-1\",\"endpoint_id\":\"ep-1\","
      "\"reason\":\"retire endpoint\",\"requested_by\":\"operator-1\","
      "\"initiated_by\":\"operator\",\"keep_data\":false,"
      "\"attestation_url\":\"https://edr.example/api/v1/agent/lifecycle/uninstall-attest\","
      "\"attestation_token\":\"signed-token_123\","
      "\"attestation_expires_unix_ms\":1786500000000}";
  require_true(validate("agent_uninstall", uninstall, reason, sizeof(reason)),
               "uninstall accepts the platform attestation payload");
  require_true(!validate("agent_uninstall",
                         "{\"schema\":\"edr.endpoint.lifecycle.v1\",\"task_id\":\"task-2\","
                         "\"action\":\"uninstall\",\"tenant_id\":\"tenant-1\",\"endpoint_id\":\"ep-1\","
                         "\"reason\":\"retire endpoint\",\"requested_by\":\"operator-1\","
                         "\"initiated_by\":\"operator\",\"keep_data\":false}",
                         reason, sizeof(reason)),
               "uninstall rejects a payload without attestation");
  require_true(!validate("agent_uninstall",
                         "{\"schema\":\"edr.endpoint.lifecycle.v1\",\"task_id\":\"task-2\","
                         "\"action\":\"uninstall\",\"tenant_id\":\"tenant-1\",\"endpoint_id\":\"ep-1\","
                         "\"reason\":\"retire endpoint\",\"requested_by\":\"operator-1\","
                         "\"initiated_by\":\"operator\",\"keep_data\":false,"
                         "\"attestation_url\":\"http://edr.example/attest\","
                         "\"attestation_token\":\"signed-token_123\","
                         "\"attestation_expires_unix_ms\":1786500000000}",
                         reason, sizeof(reason)),
               "uninstall requires an HTTPS attestation endpoint");
  require_true(!validate("agent_restart_service",
                         "{\"schema\":\"edr.endpoint.lifecycle.v1\",\"task_id\":\"task-1\","
                         "\"action\":\"restart\",\"tenant_id\":\"tenant-1\","
                         "\"endpoint_id\":\"ep-1\",\"reason\":\"x\","
                         "\"requested_by\":\"operator-1\",\"initiated_by\":\"automation\","
                         "\"keep_data\":true}", reason, sizeof(reason)),
               "lifecycle commands require explicit operator initiation");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS", "0");
  require_true(validate("pull_local_baseline", "{}", reason, sizeof(reason)), "legacy endpoint snapshot");
  require_true(!validate("pull_alert_baseline", "{}", reason, sizeof(reason)), "alert reference required");
  require_true(validate("pull_alert_baseline", "{\"alert_ref\":\"402e762a0305870c312b3a6c3dc08a462455d009aca4dcd856fda50dae3e0264\"}", reason, sizeof(reason)), "exact alert snapshot");
  require_true(!validate("pull_alert_baseline", "{\"alert_ref\":\"bad\"}", reason, sizeof(reason)), "invalid alert reference");
  require_true(!validate("pull_alert_baseline", "{\"alert_ref\":\"402e762a0305870c312b3a6c3dc08a462455d009aca4dcd856fda50dae3e0264\",\"alert_ref\":\"402e762a0305870c312b3a6c3dc08a462455d009aca4dcd856fda50dae3e0264\"}", reason, sizeof(reason)), "duplicate alert reference");
  require_true(edr_command_contract_signature_required("cmd-1", "ping"),
               "external read-only command requires signature by default");
  require_true(edr_command_contract_signature_required("auto-local-1", "pmfe_scan"),
               "transport cannot bypass signature by spoofing auto command id");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED", "1");
  require_true(edr_command_contract_signature_required("auto-local-1","pull_alert_baseline"), "alert pull always signed");
  require_true(edr_command_contract_signature_required("listener", "get_listener_summary_v1"), "listener cannot bypass signature in unsigned mode");
  require_true(edr_command_contract_signature_required("listener", "GET_LISTENER_SUMMARY_V1"), "listener alias cannot bypass signature");
#ifdef __linux__
  require_true(edr_command_contract_signature_required("observe", "containment_observation_v2"),
               "Linux containment observation requires a signature in unsigned compatibility mode");
  const char *probe = "{\"initiated_by\":\"system\",\"reason\":\"containment observation: {}\"}";
  char probe_reason[128];
  require_true(edr_command_contract_validate("containment_observation_v2", (const uint8_t *)probe,
                                            strlen(probe), probe_reason, sizeof(probe_reason)),
               "Linux observation accepts the signed scheduler's audit fields");
#endif
  require_true(!edr_command_contract_signature_required("cmd-2", "ping"),
               "explicit legacy escape allows unsigned read-only command");
  require_true(edr_command_contract_signature_required("cmd-3", "kill_process"),
               "dangerous command remains signed under read-only escape");
  require_true(edr_command_contract_signature_required("cmd-4", "rtr_shell"),
               "shell command can never be unsigned");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED", "0");

  require_true(validate("kill_process", "{\"pid\":42,\"process_creation_filetime_100ns\":\"134330000000000001\"}", reason, sizeof(reason)),
               "valid generation-pinned pid contract");
  const char *bad_identity[] = {
    "{\"pid\":42}",
    "{\"pid\":42,\"process_creation_filetime_100ns\":134330000000000001}",
    "{\"pid\":42,\"process_creation_filetime_100ns\":\"0\"}",
    "{\"pid\":42,\"process_creation_filetime_100ns\":\"01\"}",
    "{\"pid\":42,\"process_creation_filetime_100ns\":\"18446744073709551616\"}",
    "{\"pid\":42,\"process_creation_filetime_100ns\":\"1e17\"}"
  };
  for (size_t i = 0; i < sizeof(bad_identity)/sizeof(bad_identity[0]); ++i)
    require_true(!validate("kill_process", bad_identity[i], reason, sizeof(reason)), "reject missing or lossy generation identity");
  require_true(!validate("kill_process", "{\"pid\":0}", reason, sizeof(reason)),
               "reject non-positive pid");
  require_true(!validate("kill_process", "{\"pid\":\"42\"}", reason, sizeof(reason)),
               "reject string pid");
  require_true(!validate("kill_process", "{\"pid\":42.5}", reason, sizeof(reason)),
               "reject fractional pid");
  require_true(validate("pmfe_scan", "{\"pid\":42,\"region_base\":\"0x7ff60000\",\"region_size\":65536,\"extract_region\":true,\"run_yara\":true}", reason, sizeof(reason)),
               "accept targeted PMFE region extraction contract");
  require_true(!validate("pmfe_scan", "{\"pid\":42,\"region_size\":2097152}", reason, sizeof(reason)),
               "reject oversized PMFE region sample");
  require_true(validate("file_stat", "{\"path\":\"/tmp/a\"}", reason, sizeof(reason)),
               "valid path contract");
  require_true(!validate("file_stat", "{\"path\":\"/tmp/a\",\"typo\":1}", reason, sizeof(reason)),
               "reject unknown command-specific field");
  require_true(!validate("file_stat", "{}", reason, sizeof(reason)),
               "reject missing path");
  require_true(validate("reg_query", "{\"key\":\"HKLM\\\\Software\"}", reason, sizeof(reason)),
               "registry key contract");
  require_true(validate("shell_input", "{\"session_id\":\"s1\",\"input\":\"whoami\"}",
                        reason, sizeof(reason)),
               "valid shell input contract");
  require_true(!validate("shell_input", "{\"session_id\":\"s1\"}", reason, sizeof(reason)),
               "reject incomplete shell input");
  require_true(!validate("kill_process", "{\"pid\":42,\"pid\":43}", reason, sizeof(reason)),
               "reject duplicate JSON fields");
  require_true(validate("rtq_execute", "{\"process_name\":\"powershell.exe\"}", reason, sizeof(reason)),
               "valid strict RTQ contract");
  char rtq_max_path[520];
  memset(rtq_max_path, 'a', sizeof(rtq_max_path) - 1u);
  rtq_max_path[sizeof(rtq_max_path) - 1u] = '\0';
  char rtq_path_payload[600];
  snprintf(rtq_path_payload, sizeof(rtq_path_payload),
           "{\"file_path\":\"%s\"}", rtq_max_path);
  require_true(validate("rtq_execute", rtq_path_payload, reason, sizeof(reason)),
               "accept RTQ file path at Agent buffer contract");
  char rtq_overlong_path[521];
  memset(rtq_overlong_path, 'b', sizeof(rtq_overlong_path) - 1u);
  rtq_overlong_path[sizeof(rtq_overlong_path) - 1u] = '\0';
  snprintf(rtq_path_payload, sizeof(rtq_path_payload),
           "{\"file_path\":\"%s\"}", rtq_overlong_path);
  require_true(!validate("rtq_execute", rtq_path_payload, reason, sizeof(reason)),
               "reject RTQ file path beyond Agent buffer contract");
  require_true(!validate("rtq_execute", "{\"network_remote_port\":70000}", reason, sizeof(reason)),
               "reject out-of-range RTQ port");
  require_true(validate("rtq_execute",
                        "{\"registry_path\":\"HKLM\\\\Software\",\"registry_mode\":\"subtree\"}",
                        reason, sizeof(reason)),
               "accept bounded registry subtree mode");
  require_true(!validate("rtq_execute", "{\"registry_mode\":\"recursive\"}",
                         reason, sizeof(reason)),
               "reject unknown registry mode");
  require_true(!validate("rtq_execute", "{\"file_sha256\":\"abc\"}",
                         reason, sizeof(reason)),
               "reject malformed RTQ SHA256");
  const char *invalid_rtq[] = {
    "{\"process_name\":\"powershell\",\"network_remote_port\":443}",
    "{\"process_pid_min\":200,\"process_pid_max\":100}",
    "{\"process_pid_max\":2147483648}",
    "{\"process_pid_min\":4294967295}",
    "{\"process_pid_min\":-1}",
    "{\"process_pid_max\":1.5}",
    "{\"network_proto\":\"T\"}",
    "{\"network_state\":\"EST\"}",
    "{\"network_proto\":\"UDP\",\"network_state\":\"ESTABLISHED\"}",
    "{\"script_content\":\"download\",\"process_cmdline\":\"hidden\"}",
    "{\"registry_value\":\"Updater\"}",
    "{\"registry_path\":\"Software\"}",
    "{\"registry_path\":\" HKLM\\\\Software\"}",
    "{\"file_sha256\":\"gggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggggg\"}",
    "{\"process_name\":\"\"}",
    "{\"process_name\":\"   \"}",
    "{\"process_pid_min\":0}",
    "{\"network_remote_port\":0}",
    "{\"process_name\":\"power\\u0000shell\"}",
    "{\"process_name\":\"bad\xc0\xaf\"}"
  };
  for (size_t i = 0; i < COUNT_OF(invalid_rtq); i++) {
    if (validate("rtq_execute", invalid_rtq[i], reason, sizeof(reason))) {
      fprintf(stderr, "FAIL: semantically invalid RTQ sample %zu was accepted\n", i);
      return 1;
    }
    require_true(reason[0] != '\0', "invalid RTQ must report an actionable reason");
  }
  const char *valid_rtq[] = {
    "{\"process_pid_min\":10,\"process_pid_max\":20}",
    "{\"process_pid_min\":1,\"process_pid_max\":2147483647}",
    "{\"process_name\":\"powershell\",\"process_pid_min\":0,\"process_pid_max\":0}",
    "{\"script_content\":\"download\",\"process_cmdline\":\"download\",\"script_engine\":\"powershell\"}",
    "{\"script_engine\":\"powershell\",\"process_name\":\"pwsh\"}",
    "{\"network_proto\":\"tcp\",\"network_state\":\"SYN-RECV\",\"network_remote_port\":0}",
    "{\"network_proto\":\"udp\",\"network_state\":\"UNCONN\"}",
    "{\"registry_path\":\"HKLM\\\\Software\",\"registry_mode\":\"SUBTREE\"}",
    "{\"registry_path\":\"HKEY_CURRENT_USER\"}",
    "{\"file_sha256\":\"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789\"}",
    "{\"process_name\":\"powershell\",\"registry_path\":\"\",\"registry_mode\":\"\"}",
    "{\"process_cmdline\":\"literal \\\\u0000 text\"}",
    "{\"persist_name\":\"launch\",\"guardrail_profile\":\"STRICT\"}",
    "{\"driver_name\":\"vboxdrv.sys\",\"driver_sha256\":\"ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789\"}",
    "{\"artifact_source\":\"runmru\",\"artifact_value\":\"mshta\"}",
    "{\"memory_protect\":\"RWX\",\"memory_process\":\"powershell\"}"
  };
  for (size_t i = 0; i < COUNT_OF(valid_rtq); i++) {
    if (!validate("rtq_execute", valid_rtq[i], reason, sizeof(reason))) {
      fprintf(stderr, "FAIL: valid RTQ sample %zu: %s\n", i, reason);
      return 1;
    }
  }
  require_true(!validate("rtq_execute", "{\"persist_name\":\"x\",\"guardrail_profile\":\"TURBO\"}", reason, sizeof(reason)),
               "reject invalid guardrail_profile");
  require_true(!validate("rtq_execute", "{\"persist_name\":\"x\",\"driver_name\":\"y\"}", reason, sizeof(reason)),
               "reject mixed persistence and kernel_driver collectors");
  require_true(!validate("rtq_execute", "{\"driver_sha256\":\"nothex\"}", reason, sizeof(reason)),
               "reject invalid driver_sha256");
  require_true(!validate("rtq_execute", "{\"artifact_source\":\"prefetch\"}", reason, sizeof(reason)),
               "reject unsupported artifact_source");
  require_true(!validate("rtq_execute", "{\"memory_protect\":\"PAGE_NOACCESS\"}", reason, sizeof(reason)),
               "reject unsupported memory_protect");
  require_true(!validate("rtq_execute", "{\"memory_protect\":\"RWX\",\"driver_name\":\"x\"}", reason, sizeof(reason)),
               "reject mixed memory_region and kernel_driver collectors");
  test_cached_query_identity();
  require_true(validate("velo_query", "{\"scope\":\"inspect_process\",\"pid\":42,\"limit\":100,\"backend\":\"local_collector\",\"provider_requested\":\"auto\",\"fallback_reason\":\"\",\"initiated_by\":\"operator\"}", reason, sizeof(reason)),
               "current backend velo payload satisfies strict contract");
  require_true(validate("REFRESH_ATTACK_SURFACE", "{\"reason\":\"manual attack surface refresh\"}",
                        reason, sizeof(reason)),
               "current backend attack surface refresh payload satisfies strict contract");
  require_true(!validate("REFRESH_ATTACK_SURFACE", "{\"reason\":\"manual\",\"requested_at\":\"now\"}",
                         reason, sizeof(reason)),
               "reject the retired attack surface requested_at field");
  const char *asurf_aliases[] = {"GET_ATTACK_SURFACE", "get_attack_surface", "REFRESH_ATTACK_SURFACE"};
  const char *asurf_groups[] = {"full", "networkOnly", "inventoryOnly", "policyOnly"};
  const char *invalid_asurf[] = {
      "{\"collection_group\":\"listenersOnly\"}", "{\"collection_group\":\"networkonly\"}",
      "{\"collection_group\":\"\"}", "{\"collection_group\":null}",
      "{\"collection_group\":1}", "{\"collection_group\":true}",
      "{\"collection_group\":[]}", "{\"collection_group\":{}}",
      "{\"collection_group\":\"full\",\"collection_group\":\"policyOnly\"}",
      "{\"collection_group\":\"networkOnly\",\"unknown\":true}",
      "{\"collection_group\":\"networkOnly\"} trailing"
  };
  for (size_t alias = 0; alias < COUNT_OF(asurf_aliases); ++alias) {
    require_true(validate(asurf_aliases[alias], "{}", reason, sizeof(reason)),
                 "legacy attack surface object remains valid");
    for (size_t group = 0; group < COUNT_OF(asurf_groups); ++group) {
      char payload[160];
      snprintf(payload, sizeof(payload), "{\"reason\":\"periodic_attack_surface\",\"collection_group\":\"%s\"}", asurf_groups[group]);
      require_true(validate(asurf_aliases[alias], payload, reason, sizeof(reason)),
                   "attack surface periodic group satisfies strict admission");
    }
    for (size_t sample = 0; sample < COUNT_OF(invalid_asurf); ++sample)
      require_true(!validate(asurf_aliases[alias], invalid_asurf[sample], reason, sizeof(reason)),
                   "invalid attack surface selector remains rejected");
  }
  require_true(!validate("noop", "{\"collection_group\":\"networkOnly\"}", reason, sizeof(reason)),
               "collection_group is specific to attack surface commands");
  require_true(validate("forensic_deep", "{\"scope\":2,\"initiated_by\":\"operator\"}", reason, sizeof(reason)),
               "current deep-forensic payload satisfies strict contract");
  require_true(validate("forensic_targeted", "{\"scope\":\"targeted\",\"reason\":\"triage\",\"timeout_ms\":60000,\"items\":[{\"type\":\"file\",\"path\":\"C:\\\\Temp\\\\a.bin\"}],\"initiated_by\":\"operator\"}", reason, sizeof(reason)),
               "current targeted-forensic payload satisfies strict nested contract");
  require_true(validate("yara_scan", "{\"target_path\":\"C:\\\\Temp\",\"target_type\":\"directory\",\"recursive\":true,\"max_files\":500,\"max_depth\":8,\"max_file_mb\":50,\"exclude_paths\":[\"C:\\\\Temp\\\\skip\"],\"result_detail\":\"full\",\"rule_source\":\"inline\",\"rule_ids\":[\"rule-1\"],\"rules\":\"rule x { condition: true }\",\"timeout_ms\":60000,\"initiated_by\":\"operator\"}", reason, sizeof(reason)),
               "current YARA payload satisfies strict contract");
  require_true(validate("put_file", "{\"path\":\"C:\\\\Temp\\\\empty.bin\",\"data_b64\":\"\",\"offset\":0}", reason, sizeof(reason)),
               "empty file put remains supported by strict contract");
  require_true(!validate("forensic", "quick", reason, sizeof(reason)),
               "reject legacy raw non-JSON forensic payload");
  require_true(validate("ping", NULL, reason, sizeof(reason)), "empty ping payload");
  require_true(!validate("ping", "[]", reason, sizeof(reason)), "reject non-object ping payload");
  require_true(!validate("ping", "{} trailing", reason, sizeof(reason)),
               "reject trailing JSON data");
  require_true(!validate("not_registered", "{}", reason, sizeof(reason)),
               "reject unknown command type");
  const char *renew="{\"schema\":\"edr.result_delivery_renewal.v1\",\"tenant_id\":\"tenant\",\"endpoint_id\":\"ep\",\"target_command_id\":\"original\",\"target_command_type\":\"rtq_execute\",\"target_kind\":\"result\",\"target_sha256\":\"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\",\"expires_unix_ms\":2000000000000,\"initiated_by\":\"operator\"}";
  require_true(validate("result_delivery_renewal",renew,reason,sizeof(reason)),"strict scoped renewal contract");
  test_setenv("EDR_COMMAND_ALLOW_UNSIGNED","1");test_setenv("EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS","1");
  require_true(edr_command_contract_signature_required("renew","result_delivery_renewal"),"renewal never accepts unsigned compatibility input");
  require_true(!validate("result_delivery_renewal","{}",reason,sizeof(reason)),"renewal scope required");
  printf("ok\n");
  return 0;
}
