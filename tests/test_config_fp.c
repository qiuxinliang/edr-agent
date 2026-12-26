#include "edr/config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include "../src/config/config_atomic.h"

void edr_win_listen_apply_config(const EdrConfig *cfg) { (void)cfg; }

static void assert_config_acl(const char *path, DWORD admin_mask) {
  PSECURITY_DESCRIPTOR sd = NULL;
  PACL acl = NULL;
  SECURITY_DESCRIPTOR_CONTROL control;
  DWORD revision;
  PSID owner_rights = NULL;
  BOOL elevated = FALSE;
  int system = 0, admins = 0, owner = 0;
  assert(GetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                               NULL, NULL, &acl, NULL, &sd) == ERROR_SUCCESS);
  assert(GetSecurityDescriptorControl(sd, &control, &revision) && (control & SE_DACL_PROTECTED));
  assert(acl && IsValidAcl(acl));
  assert(ConvertStringSidToSidA("S-1-3-4", &owner_rights));
  for (DWORD i = 0; i < acl->AceCount; ++i) {
    ACCESS_ALLOWED_ACE *ace = NULL;
    assert(GetAce(acl, i, (void **)&ace));
    assert(ace->Header.AceType == ACCESS_ALLOWED_ACE_TYPE && !ace->Header.AceFlags);
    PSID sid = &ace->SidStart;
    assert(ace->Mask == (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ? admin_mask : FILE_ALL_ACCESS));
    if (IsWellKnownSid(sid, WinLocalSystemSid)) ++system;
    else if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) {
      assert(CheckTokenMembership(NULL, sid, &elevated));
      ++admins;
    } else {
      assert(EqualSid(sid, owner_rights));
      ++owner;
    }
  }
  assert(system == 1 && admins == 1 && owner == !elevated);
  LocalFree(owner_rights);
  LocalFree(sd);
}

static void test_stricter_backup_acl(const char *primary, const char *lkg) {
  BYTE admins[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof(admins);
  BOOL elevated;
  PSECURITY_DESCRIPTOR sd = NULL;
  char before[80], after[80];
  assert(CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &size));
  assert(CheckTokenMembership(NULL, admins, &elevated));
  if (!elevated) return;
  /* An explicit RX grant may exist without the protected flag. */
  assert(ConvertStringSecurityDescriptorToSecurityDescriptorA(
      "D:(A;;FA;;;SY)(A;;0x1200a9;;;BA)", SDDL_REVISION_1, &sd, NULL));
  assert(SetFileSecurityA(lkg, DACL_SECURITY_INFORMATION, sd));
  LocalFree(sd);
  for (int i = 0; i < 2; ++i) {
    assert(edr_config_atomic_copy(primary, lkg) == 0);
    assert_config_acl(lkg, FILE_GENERIC_READ | FILE_GENERIC_EXECUTE);
  }
  /* An unsupported deny list must not be replaced with broader defaults. */
  assert(ConvertStringSecurityDescriptorToSecurityDescriptorA(
      "D:P(D;;FW;;;AN)(A;;FA;;;SY)(A;;FA;;;BA)", SDDL_REVISION_1, &sd, NULL));
  assert(SetFileSecurityA(lkg, DACL_SECURITY_INFORMATION, sd));
  LocalFree(sd);
  edr_config_fingerprint(lkg, before, sizeof(before));
  assert(edr_config_atomic_copy(primary, lkg) != 0);
  edr_config_fingerprint(lkg, after, sizeof(after));
  assert(before[0] && !strcmp(before, after));
}
#endif

static void test_detection_policy_fp_feedback_maps_to_env(void) {
  const char *fn = "edr_test_cfg_detpol.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[detection_policy]\n"
          "source = \"server\"\n"
          "fp_policy_version = \"fp-pol-test-v9\"\n"
          "fp_feedback = \"FDSensorTaskLaunch.ps1,C:\\\\Program Files\\\\FDSecurity\\\\\"\n");
  fclose(f);

#ifdef _WIN32
  _putenv_s("EDR_DETECTION_FP_FEEDBACK", "");
  _putenv_s("EDR_DETECTION_FP_POLICY_VERSION", "");
#else
  unsetenv("EDR_DETECTION_FP_FEEDBACK");
  unsetenv("EDR_DETECTION_FP_POLICY_VERSION");
#endif

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(strstr(cfg.detection_policy.fp_feedback, "FDSensorTaskLaunch.ps1") != NULL);
  const char *env = getenv("EDR_DETECTION_FP_FEEDBACK");
  assert(env != NULL);
  assert(strstr(env, "FDSensorTaskLaunch.ps1") != NULL);
  const char *ver = getenv("EDR_DETECTION_FP_POLICY_VERSION");
  assert(ver != NULL && strcmp(ver, "fp-pol-test-v9") == 0);
}

static void test_command_forensic_yara_rules_dir(void) {
  const char *fn = "edr_test_cfg_yara_dir.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[command]\n"
          "forensic_yara_rules_dir = \"rules/forensic\"\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(strcmp(cfg.command.forensic_yara_rules_dir, "rules/forensic") == 0);
}

static void test_lifecycle_maintenance_policy_is_separate_from_dangerous_commands(void) {
  const char *fn = "edr_test_cfg_lifecycle.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[command]\n"
          "allow_dangerous = false\n"
          "allow_lifecycle_maintenance = false\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(!cfg.command.allow_dangerous);
  assert(!cfg.command.allow_lifecycle_maintenance);

  edr_config_apply_defaults(&cfg);
  assert(cfg.command.allow_lifecycle_maintenance);
}

static void test_remote_detection_modes_parse(void) {
  const char *fn = "edr_test_cfg_detection.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[detection]\n"
          "auto_profile = false\n"
          "shellcode_mode = 1\n"
          "webshell_mode = -1\n"
          "pmfe_mode = 2\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(!cfg.detection.auto_profile);
  assert(cfg.detection.shellcode_mode == 1);
  assert(cfg.detection.webshell_mode == -1);
  assert(cfg.detection.pmfe_mode == 2);
}

static void test_webshell_roots_parse(void) {
  const char *fn = "edr_test_cfg_webshell_roots.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[webshell_detector]\n"
          "roots = \"C:\\\\inetpub\\\\wwwroot;D:\\\\sites\\\\portal\"\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(strcmp(cfg.webshell_detector.roots,
                "C:\\inetpub\\wwwroot;D:\\sites\\portal") == 0);
}

static void test_correlation_policy_parse(void) {
  const char *fn = "edr_test_cfg_correlation.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[correlation]\n"
          "enabled = true\n"
          "inject_feedback_enabled = false\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(cfg.correlation.configured);
  assert(cfg.correlation.enabled);
  assert(!cfg.correlation.inject_feedback_enabled);
}

static void test_policy_v2_and_attack_surface_parse(void) {
  const char *fn = "edr_test_cfg_policy_v2.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[policy_v2]\n"
          "credential_mode = \"observe\"\n"
          "impact_mode = \"block\"\n"
          "ransomware_honey = false\n"
          "ransomware_forensic = false\n\n"
          "[attack_surface]\n"
          "listeners_enabled = false\n"
          "public_service_enabled = true\n"
          "browser_enabled = true\n"
          "software_enabled = true\n"
          "egress_enabled = false\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(cfg.policy_v2.credential_mode == 1);
  assert(cfg.policy_v2.impact_mode == 3);
  assert(!cfg.policy_v2.ransomware_honey);
  assert(!cfg.policy_v2.ransomware_forensic);
  assert(!cfg.attack_surface.listeners_enabled);
  assert(cfg.attack_surface.public_service_enabled);
  assert(cfg.attack_surface.browser_enabled);
  assert(cfg.attack_surface.software_enabled);
  assert(!cfg.attack_surface.egress_enabled);
}

static void test_control_http2_policy_parse_and_legacy_fallback(void) {
  const char *legacy_fn = "edr_test_cfg_http2_legacy.toml";
  FILE *f = fopen(legacy_fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[platform]\n"
          "http2_enabled = true\n"
          "http2_require = false\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(legacy_fn, &cfg);
  (void)remove(legacy_fn);
  assert(e == EDR_OK);
  assert(cfg.platform.control_http2_enabled);
  assert(!cfg.platform.control_http2_require);
  assert(cfg.platform.control_http1_fallback);

  const char *strict_fn = "edr_test_cfg_http2_strict.toml";
  f = fopen(strict_fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[platform]\n"
          "http2_enabled = false\n"
          "control_http2_enabled = false\n"
          "control_http2_require = true\n"
          "control_http1_fallback = true\n");
  fclose(f);
  memset(&cfg, 0, sizeof(cfg));
  e = edr_config_load(strict_fn, &cfg);
  (void)remove(strict_fn);
  assert(e == EDR_OK);
  assert(cfg.platform.control_http2_enabled);
  assert(cfg.platform.control_http2_require);
  assert(!cfg.platform.control_http1_fallback);
}

static void test_legacy_windows_path_escape_compatibility(void) {
  const char *fn = "edr_test_cfg_legacy_windows_paths.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  /* Deliberately emit single backslashes, as older headless packages did. */
  fprintf(f,
          "[server]\n"
          "ca_cert = \"C:\\Program Files\\FDSecurity\\certs\\ca.pem\"\n"
          "client_cert = \"C:\\Program Files\\FDSecurity\\certs\\client.pem\"\n"
          "\n[agent]\nendpoint_id = \"legacy\"\n"
          "\n[platform]\nrest_base_url = \"https://edr.example.test/api/v1\"\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(strcmp(cfg.server.ca_cert, "C:\\Program Files\\FDSecurity\\certs\\ca.pem") == 0);
  assert(strcmp(cfg.server.client_cert, "C:\\Program Files\\FDSecurity\\certs\\client.pem") == 0);
  assert(strcmp(cfg.agent.endpoint_id, "legacy") == 0);
  assert(strcmp(cfg.platform.rest_base_url, "https://edr.example.test/api/v1") == 0);
  edr_config_free_heap(&cfg);
}

static void test_detection_policy_conditional_suppression(void) {
  const char *fn = "edr_test_cfg_supp.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"t\"\n\n"
          "[detection_policy]\nsource = \"server\"\n\n"
          "[[detection_policy.suppression]]\n"
          "target_rule_id = \"R-LOLBIN-002\"\n"
          "process_name = \"rundll32.exe\"\n"
          "contains_all = [\"davclnt.dll,DavSetCookie\", \"localhost\"]\n"
          "contains_none = [\"remote.example\", \"credentials\"]\n"
          "action = \"downgrade\"\n"
          "reason = \"auto_fp_feedback\"\n");
  fclose(f);

#ifdef _WIN32
  _putenv_s("EDR_DETECTION_SUPPRESSION_RULES", "");
#else
  unsetenv("EDR_DETECTION_SUPPRESSION_RULES");
#endif

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError e = edr_config_load(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  const char *env = getenv("EDR_DETECTION_SUPPRESSION_RULES");
  assert(env != NULL);
  assert(strstr(env, "R-LOLBIN-002") != NULL);
  assert(strstr(env, "rundll32.exe") != NULL);
  assert(strstr(env, "davclnt.dll,DavSetCookie") != NULL);
  assert(strstr(env, "localhost") != NULL);
  assert(strstr(env, "downgrade") != NULL);
  assert(strcmp(env, "R-LOLBIN-002\037rundll32.exe\037downgrade\037auto_fp_feedback\037"
                     "davclnt.dll,DavSetCookie\035localhost\037remote.example\035credentials") == 0);
}

static void test_detection_policy_rejects_partial_counterexamples(void) {
  const char *fn = "edr_test_cfg_supp_invalid.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"t\"\n[detection_policy]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"valid.exe\"\n"
        "contains_all = [\"valid.ps1\"]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"oversized.exe\"\n"
        "contains_all = [\"benign.ps1\"]\ncontains_none = [\"", f);
  for (int i = 0; i < 300; i++) fputc('x', f);
  fputs("\"]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"invalid.exe\"\n"
        "contains_all = [\"benign.ps1\"]\ncontains_none = [\"forbidden\", 7]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"control.exe\"\n"
        "contains_none = [\"bad\\tvalue\"]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"buffer.exe\"\ncontains_all = [", f);
  for (int token = 0; token < 40; token++) {
    if (token) fputc(',', f);
    fputc('"', f);
    for (int i = 0; i < 240; i++) fputc('x', f);
    fputc('"', f);
  }
  fputs("]\ncontains_none = [\"forbidden\"]\n"
        "[[detection_policy.suppression]]\nprocess_name = \"last.exe\"\ncontains_all = [\"last.ps1\"]\n", f);
  fclose(f);
  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(fn, &cfg) == EDR_OK);
  remove(fn);
  assert(strcmp(cfg.detection_policy.suppression_rules,
                "\037valid.exe\037downgrade\037\037valid.ps1\036"
                "\037last.exe\037downgrade\037\037last.ps1") == 0);
  edr_config_free_heap(&cfg);
}

static void test_detection_policy_empty_server_rules_revoke_previous(void) {
  const char *fn = "edr_test_cfg_supp_revoke.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"t\"\n[detection_policy]\nsource = \"server\"\n", f);
  fclose(f);
  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  assert(getenv("EDR_DETECTION_SUPPRESSION_RULES") && getenv("EDR_DETECTION_SUPPRESSION_RULES")[0]);
#ifdef _WIN32
  _putenv_s("EDR_DETECTION_FP_FEEDBACK", "stale-flat-feedback.exe");
#else
  setenv("EDR_DETECTION_FP_FEEDBACK", "stale-flat-feedback.exe", 1);
#endif
  assert(edr_config_load(fn, &cfg) == EDR_OK);
  remove(fn);
  const char *rules = getenv("EDR_DETECTION_SUPPRESSION_RULES");
  assert(!rules || !rules[0]);
  const char *feedback = getenv("EDR_DETECTION_FP_FEEDBACK");
  assert(!feedback || !feedback[0]);
  edr_config_free_heap(&cfg);
}

static void test_detection_policy_local_manual_feedback_remains(void) {
  const char *fn = "edr_test_cfg_local_feedback.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"t\"\n", f);
  fclose(f);
#ifdef _WIN32
  _putenv_s("EDR_DETECTION_FP_FEEDBACK", "manual-local.exe");
#else
  setenv("EDR_DETECTION_FP_FEEDBACK", "manual-local.exe", 1);
#endif
  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(fn, &cfg) == EDR_OK);
  remove(fn);
  assert(strcmp(getenv("EDR_DETECTION_FP_FEEDBACK"), "manual-local.exe") == 0);
  edr_config_free_heap(&cfg);
#ifdef _WIN32
  _putenv_s("EDR_DETECTION_FP_FEEDBACK", "");
#else
  unsetenv("EDR_DETECTION_FP_FEEDBACK");
#endif
}

static void test_remote_preprocessing_rules_replace_only_rule_section(void) {
  const char *fn = "edr_test_remote_rules.toml";
  FILE *f = fopen(fn, "wb");
  assert(f != NULL);
  fprintf(f,
          "[preprocessing]\n"
          "dedup_window_s = 17\n"
          "high_freq_threshold = 29\n"
          "rules_version = \"rules-hot-v2\"\n\n"
          "[[preprocessing.rules]]\n"
          "name = \"drop-reg-delete\"\n"
          "action = \"drop\"\n"
          "event_type = \"REG_DELETE_KEY\"\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  edr_config_apply_defaults(&cfg);
  snprintf(cfg.agent.endpoint_id, sizeof(cfg.agent.endpoint_id), "%s", "ep-preserved");
  EdrError e = edr_config_load_preprocessing_rules(fn, &cfg);
  (void)remove(fn);
  assert(e == EDR_OK);
  assert(strcmp(cfg.agent.endpoint_id, "ep-preserved") == 0);
  assert(strcmp(cfg.preprocessing.rules_version, "rules-hot-v2") == 0);
  assert(cfg.preprocessing.dedup_window_s == 17u);
  assert(cfg.preprocessing.high_freq_threshold == 29u);
  assert(cfg.preprocessing.rules_count == 1u);
  assert(cfg.preprocessing.rules[0].event_type == EDR_EVENT_REG_DELETE_KEY);
  edr_config_free_heap(&cfg);
}


static void test_effective_policy_survives_restart_and_recovery(void) {
  const char *primary = "edr_test_policy_primary.toml";
  const char *lkg = "edr_test_policy_lkg.toml";
  EdrConfig live = {0}, loaded = {0};
  char before[80], after[80];
  FILE *f = fopen(primary, "wb");
  assert(f);
  fputs("[server]\nclient_key_provider = 'cert_store'\nclient_cert_store = 'LocalMachine/My'\n"
        "client_cert_thumbprint = 'test-thumbprint'\n"
        "[config_signing]\nsignature_required = true\nsigning_key_id = 'test-key'\n"
        "public_key_pem = 'test-public-key'\n"
        "[platform]\nrest_bearer_token = 'on-disk-test-token'\n"
        "[platform.request_signing]\nenabled = true\nkey_id = 'request-key'\nsecret = 'on-disk-test-secret'\n"
        "[offline]\nretention_hours = 37\nevidence_cache_retention_hours = 19\n"
        "[event_filter]\nenabled = true\nlow_value_file_process = false\n"
        "low_value_noise_dirs = '\\\\appdata\\\\local\\\\vendor\\\\cache\\\\'\n"
        "[command.rtr_shell]\nallowlist = ['old-command']\nmax_timeout_sec = 40\n"
        "[upload]\nbatch_max_events = 123\n"
        "[future_extension]\nvalue = { items = [1, 2], child = { active = true } }\n"
        "[[preprocessing.rules]]\nevent_type = 'PROCESS_CREATE'\naction = 'emit_always'\n", f);
  assert(fclose(f) == 0);
  assert(edr_config_load(primary, &live) == EDR_OK);
  live.upload.batch_max_events = 456;
  live.event_filter.low_value_file_process = true;
  snprintf(live.command.rtr_shell_allowlist, sizeof(live.command.rtr_shell_allowlist), "new-command");
  live.command.rtr_shell_max_timeout_sec = 55;
  /* An in-memory/env credential must never be introduced into the snapshot. */
  snprintf(live.platform.rest_bearer_token, sizeof(live.platform.rest_bearer_token), "runtime-only-token");
  snprintf(live.platform.request_signing.secret, sizeof(live.platform.request_signing.secret), "runtime-only-secret");
  snprintf(live.applied_remote_policy.version, sizeof(live.applied_remote_policy.version), "policy-42");
  snprintf(live.applied_remote_policy.hash, sizeof(live.applied_remote_policy.hash), "test-hash");
  live.applied_remote_policy.sequence = 42;
  assert(edr_config_save_effective_policy(primary, primary, &live) == 0);
  assert(edr_config_atomic_copy(primary, lkg) == 0);
#ifdef _WIN32
  assert_config_acl(primary, FILE_ALL_ACCESS);
  assert_config_acl(lkg, FILE_ALL_ACCESS);
#endif
  assert(edr_config_load(primary, &loaded) == EDR_OK);
  assert(loaded.upload.batch_max_events == 456);
  assert(loaded.event_filter.low_value_file_process);
  assert(strcmp(loaded.event_filter.low_value_noise_dirs, "\\\\appdata\\\\local\\\\vendor\\\\cache\\\\") == 0);
  EdrConfig default_cfg;
  edr_config_apply_defaults(&default_cfg);
  assert(default_cfg.event_filter.low_value_noise_dirs[0] == '\0');
  edr_config_free_heap(&default_cfg);
  assert(loaded.offline.retention_hours == 37);
  assert(loaded.offline.evidence_cache_retention_hours == 19);
  assert(loaded.config_signing.signature_required);
#ifdef _WIN32
  _putenv_s("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED", "0");
#else
  setenv("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED", "0", 1);
#endif
  assert(edr_config_signature_required(&loaded));
  loaded.config_signing.signature_required = false;
#ifdef _WIN32
  _putenv_s("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED", "1");
#else
  setenv("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED", "1", 1);
#endif
  assert(edr_config_signature_required(&loaded));
  loaded.config_signing.signature_required = true;
#ifdef _WIN32
  _putenv_s("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED", "");
#else
  unsetenv("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED");
#endif
  assert(!strcmp(loaded.config_signing.public_key_pem, "test-public-key"));
  assert(!strcmp(loaded.server.client_cert_store, "LocalMachine/My"));
  assert(!strcmp(loaded.server.client_cert_thumbprint, "test-thumbprint"));
  assert(loaded.platform.request_signing.enabled);
  assert(!strcmp(loaded.platform.request_signing.secret, "on-disk-test-secret"));
  assert(!strcmp(loaded.platform.rest_bearer_token, "on-disk-test-token"));
  assert(!strcmp(loaded.command.rtr_shell_allowlist, "new-command"));
  assert(loaded.command.rtr_shell_max_timeout_sec == 55);
  assert(loaded.preprocessing.rules_count == live.preprocessing.rules_count);
  assert(loaded.applied_remote_policy.sequence == 42);
  assert(!strcmp(loaded.applied_remote_policy.version, "policy-42"));
  /* Repeated saves and unknown nested values must remain parseable. */
  assert(edr_config_save_effective_policy(primary, primary, &loaded) == 0);
  edr_config_fingerprint(primary, before, sizeof(before));
#ifdef _WIN32
  assert(edr_config_atomic_copy(primary, lkg) == 0);
  assert_config_acl(primary, FILE_ALL_ACCESS);
  assert_config_acl(lkg, FILE_ALL_ACCESS);
  /* A failed replacement must not expose credentials or change the prior file. */
  char tmp[256];
  FILE *pending = edr_config_atomic_open(primary, tmp, sizeof(tmp));
  assert(pending);
  assert_config_acl(tmp, FILE_ALL_ACCESS);
  assert(fputs("incomplete", pending) >= 0);
  assert(edr_config_atomic_finish(pending, tmp, primary, 1) != 0);
  assert(GetFileAttributesA(tmp) == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND);
  HANDLE held = CreateFileA(primary, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
  assert(held != INVALID_HANDLE_VALUE);
  assert(edr_config_save_effective_policy(primary, primary, &loaded) != 0);
  CloseHandle(held);
  assert_config_acl(primary, FILE_ALL_ACCESS);
#endif
  assert(edr_config_save_effective_policy("missing-policy-source", primary, &loaded) != 0);
  edr_config_fingerprint(primary, after, sizeof(after));
  assert(!strcmp(before, after));
  f = fopen(primary, "wb"); assert(f); fputs("[broken", f); fclose(f);
  assert(edr_config_load(primary, &loaded) != EDR_OK);
  assert(edr_config_load(lkg, &loaded) == EDR_OK);
  assert(loaded.upload.batch_max_events == 456);
  assert(loaded.config_signing.signature_required);
  assert(loaded.platform.request_signing.enabled);
  assert(loaded.offline.retention_hours == 37);
  assert(loaded.applied_remote_policy.sequence == 42);
  /* Long, escaped strings must not be truncated by the old 2048-byte buffer. */
  memset(loaded.command.signing_public_key_pem, 'a', sizeof(loaded.command.signing_public_key_pem) - 1);
  loaded.command.signing_public_key_pem[3] = '\n';
  loaded.command.signing_public_key_pem[4] = '"';
  assert(edr_config_save_effective_policy(lkg, primary, &loaded) == 0);
#ifdef _WIN32
  assert_config_acl(primary, FILE_ALL_ACCESS);
  test_stricter_backup_acl(primary, lkg);
#endif
  assert(edr_config_load(primary, &live) == EDR_OK);
  assert(!strcmp(live.command.signing_public_key_pem, loaded.command.signing_public_key_pem));
  edr_config_free_heap(&live);
  edr_config_free_heap(&loaded);
  remove(primary); remove(lkg);
}

static void test_typed_suppression_persistence_and_revocation(void) {
  const char *primary = "edr_test_suppression_primary.toml";
  const char *lkg = "edr_test_suppression_lkg.toml";
  const char *typed = "R-LOLBIN-002\x1f" "\x1f" "downgrade\x1f" "approved\x1f"
                      "rundll32.exe\x1d" "davclnt.dll,davsetcookie\x1d" "localhost\x1f"
                      "\x1e" "R-ESCAPED\x1f" "actor.exe\x1f" "drop\x1f" "quote\"\\reason\x1f"
                      "C:\\fixture\x1d" "\"quoted\"\x1f" "trusted\\path\x1d" "counterexample"
                      "\x1e" "R-LEGACY\x1f" "legacy.exe\x1f" "downgrade\x1f" "legacy\x1f" "condition";
  EdrConfig live = {0}, loaded = {0};
  char before[80], after[80];
  FILE *f = fopen(primary, "wb");
  assert(f);
  fputs("[detection_policy]\nsource='local'\nfp_feedback='stale-flat.exe'\n"
        "[[detection_policy.suppression]]\ntarget_rule_id='STALE'\nprocess_name='stale.exe'\n"
        "action='drop'\ncontains_all=['old']\n", f);
  assert(fclose(f) == 0);
  assert(edr_config_load(primary, &live) == EDR_OK);
  snprintf(live.detection_policy.source, sizeof(live.detection_policy.source), "server");
  snprintf(live.detection_policy.audit_id, sizeof(live.detection_policy.audit_id), "audit-test");
  snprintf(live.detection_policy.fp_policy_version, sizeof(live.detection_policy.fp_policy_version), "fp-typed");
  live.detection_policy.fp_feedback[0] = 0;
  snprintf(live.detection_policy.suppression_rules, sizeof(live.detection_policy.suppression_rules), "%s", typed);
  assert(edr_config_save_effective_policy(primary, primary, &live) == 0);
  assert(edr_config_atomic_copy(primary, lkg) == 0);
  assert(edr_config_load(primary, &loaded) == EDR_OK);
  assert(!strcmp(loaded.detection_policy.source, "server"));
  assert(!strcmp(loaded.detection_policy.audit_id, "audit-test"));
  assert(!strcmp(loaded.detection_policy.fp_policy_version, "fp-typed"));
  assert(!loaded.detection_policy.fp_feedback[0]);
  assert(!strcmp(loaded.detection_policy.suppression_rules, typed));
  assert(!strcmp(getenv("EDR_DETECTION_SUPPRESSION_RULES"), typed));
  assert(!getenv("EDR_DETECTION_FP_FEEDBACK") || !getenv("EDR_DETECTION_FP_FEEDBACK")[0]);
  edr_config_free_heap(&loaded);
  f = fopen(primary, "wb"); assert(f); fputs("[broken", f); fclose(f);
  assert(edr_config_load(primary, &loaded) != EDR_OK);
  assert(edr_config_load(lkg, &loaded) == EDR_OK);
  assert(!strcmp(loaded.detection_policy.suppression_rules, typed));
  assert(edr_config_save_effective_policy(lkg, primary, &loaded) == 0);
  edr_config_free_heap(&loaded);

  /* Invalid compact input must not persist a valid prefix or broaden a rule. */
  const char *bad[] = {"missing-fields", "R\x1f" "\x1f" "unknown\x1f" "reason\x1f" "condition",
                       "R\x1f" "\x1f" "drop\x1f" "reason\x1f" "ok\x1f" "no\x1f" "extra",
                       "R\x1f" "\x1f" "drop\x1f" "bad\nreason\x1f" "condition"};
  edr_config_fingerprint(primary, before, sizeof(before));
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
    snprintf(live.detection_policy.suppression_rules, sizeof(live.detection_policy.suppression_rules),
             "%s\x1e%s", typed, bad[i]);
    assert(edr_config_save_effective_policy(primary, primary, &live) != 0);
    edr_config_fingerprint(primary, after, sizeof(after)); assert(!strcmp(before, after));
  }
  snprintf(live.detection_policy.suppression_rules, sizeof(live.detection_policy.suppression_rules),
           "R\x1f" "\x1f" "drop\x1f" "reason\x1f");
  size_t offset = strlen(live.detection_policy.suppression_rules);
  memset(live.detection_policy.suppression_rules + offset, 'x', 256);
  live.detection_policy.suppression_rules[offset + 256] = 0;
  assert(edr_config_save_effective_policy(primary, primary, &live) != 0);
  edr_config_fingerprint(primary, after, sizeof(after)); assert(!strcmp(before, after));
  memset(live.detection_policy.suppression_rules, 'x', sizeof(live.detection_policy.suppression_rules));
  assert(edr_config_save_effective_policy(primary, primary, &live) != 0);
  edr_config_fingerprint(primary, after, sizeof(after)); assert(!strcmp(before, after));

  /* Empty authoritative channels replace stale tables and survive cold load. */
  live.detection_policy.suppression_rules[0] = 0;
  assert(edr_config_save_effective_policy(primary, primary, &live) == 0);
  assert(edr_config_atomic_copy(primary, lkg) == 0);
  for (int i = 0; i < 2; ++i) {
#ifdef _WIN32
    _putenv_s("EDR_DETECTION_FP_FEEDBACK", "stale-flat.exe");
    _putenv_s("EDR_DETECTION_SUPPRESSION_RULES", typed);
#else
    setenv("EDR_DETECTION_FP_FEEDBACK", "stale-flat.exe", 1);
    setenv("EDR_DETECTION_SUPPRESSION_RULES", typed, 1);
#endif
    assert(edr_config_load(i ? lkg : primary, &loaded) == EDR_OK);
    assert(!strcmp(loaded.detection_policy.source, "server"));
    assert(!loaded.detection_policy.suppression_rules[0]);
    assert(!loaded.detection_policy.fp_feedback[0]);
    assert(!getenv("EDR_DETECTION_SUPPRESSION_RULES") || !getenv("EDR_DETECTION_SUPPRESSION_RULES")[0]);
    assert(!getenv("EDR_DETECTION_FP_FEEDBACK") || !getenv("EDR_DETECTION_FP_FEEDBACK")[0]);
    edr_config_free_heap(&loaded);
  }
  edr_config_free_heap(&live);
  remove(primary); remove(lkg);
}

static void test_evidence_storage_policy_config(void) {
  EdrConfig cfg = {0};
  edr_config_apply_defaults(&cfg);
  assert(cfg.offline.max_queue_size_mb == 512u);
  assert(cfg.offline.evidence_cache_retention_hours == 24u);
  assert(cfg.offline.evidence_cache_selected_retention_hours == 0u);
  assert(cfg.offline.command_state_owner_budget_mb == 0u);
  assert(cfg.offline.storage_min_free_mb == 0u);
  const char *cases[] = {
    "evidence_cache_retention_hours=24\nevidence_cache_selected_retention_hours=72\ncommand_state_owner_budget_mb=64\nstorage_min_free_mb=512\n",
    "evidence_cache_selected_retention_hours=12\n",
    "command_state_owner_budget_mb=-1\n",
    "storage_min_free_mb=1048577\n",
    "storage_min_free_mb=\"invalid\"\n",
    "evidence_cache_selected_retention_hours=87601\n"
  };
  for (size_t i=0; i<sizeof(cases)/sizeof(cases[0]); ++i) {
    FILE *f=fopen("edr_test_storage_policy.toml","wb"); assert(f);
    fputs("[offline]\n",f); fputs(cases[i],f); fclose(f);
    EdrError result=edr_config_load("edr_test_storage_policy.toml",&cfg);
    assert(result==(i==0 ? EDR_OK : EDR_ERR_CONFIG_PARSE));
    if (!i) {
      assert(cfg.offline.evidence_cache_selected_retention_hours==72u);
      assert(cfg.offline.command_state_owner_budget_mb==64u);
      assert(cfg.offline.storage_min_free_mb==512u);
    }
  }
  remove("edr_test_storage_policy.toml"); edr_config_free_heap(&cfg);
}

static void test_invalid_storage_reload_preserves_active_config(void) {
  const char *path = "edr_test_reload_storage_policy.toml";
  FILE *f = fopen(path, "wb"); assert(f);
  fputs("[agent]\nendpoint_id=\"active-endpoint\"\n"
        "[command]\nallow_dangerous=false\nallow_lifecycle_maintenance=false\n"
        "[attack_surface]\nhigh_risk_immediate_ports=[22,3389]\n"
        "[offline]\nstorage_min_free_mb=512\n", f);
  fclose(f);
  EdrConfig cfg = {0};
  assert(edr_config_load(path, &cfg) == EDR_OK);
  EdrConfig before = cfg;
  assert(before.attack_surface.high_risk_immediate_ports_count == 2);
  uint16_t *ports = cfg.attack_surface.high_risk_immediate_ports;
  f = fopen(path, "wb"); assert(f);
  fputs("[agent]\nendpoint_id=\"partial-replacement\"\n"
        "[offline]\nstorage_min_free_mb=-1\n", f);
  fclose(f);
  time_t cached = 0;
  int reloaded = 1;
  assert(edr_config_reload_if_modified(path, &cfg, &cached, &reloaded) == EDR_ERR_CONFIG_PARSE);
  assert(cached == 0 && reloaded == 0);
  assert(memcmp(&before, &cfg, sizeof(cfg)) == 0);
  assert(cfg.attack_surface.high_risk_immediate_ports == ports && ports[0] == 22 && ports[1] == 3389);
  f = fopen(path, "wb"); assert(f);
  fputs("[agent]\nendpoint_id=\"accepted-endpoint\"\n"
        "[offline]\nstorage_min_free_mb=1024\n", f);
  fclose(f);
  assert(edr_config_reload_if_modified(path, &cfg, &cached, &reloaded) == EDR_OK);
  assert(cached != 0 && reloaded == 1);
  assert(!strcmp(cfg.agent.endpoint_id, "accepted-endpoint") && cfg.offline.storage_min_free_mb == 1024);
  edr_config_free_heap(&cfg);
  remove(path);
}

static void test_offline_storage_options_config_and_validation(void) {
  const char *path = "edr_test_offline_storage_opts.toml";
  const char *out_path = "edr_test_offline_storage_opts_out.toml";
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"ep-opt\"\n"
        "[offline]\n"
        "ordinary_history = true\n"
        "ordinary_history_engine = \"dual\"\n"
        "evidence_owner_ranges = true\n"
        "evidence_field_encrypt = true\n"
        "p0_post_script_cas = true\n"
        "baseline_sidecar_encrypt = true\n", f);
  fclose(f);

  EdrConfig cfg = {0};
  assert(edr_config_load(path, &cfg) == EDR_OK);
  assert(cfg.offline.storage.ordinary_history_configured && cfg.offline.storage.ordinary_history);
  assert(cfg.offline.storage.ordinary_history_engine_configured &&
         strcmp(cfg.offline.storage.ordinary_history_engine, "dual") == 0);
  assert(cfg.offline.storage.evidence_owner_ranges_configured && cfg.offline.storage.evidence_owner_ranges);
  assert(cfg.offline.storage.evidence_field_encrypt_configured && cfg.offline.storage.evidence_field_encrypt);
  assert(cfg.offline.storage.p0_post_script_cas_configured && cfg.offline.storage.p0_post_script_cas);
  assert(cfg.offline.storage.baseline_sidecar_encrypt_configured && cfg.offline.storage.baseline_sidecar_encrypt);
  assert(edr_config_save_effective_policy(path, out_path, &cfg) == 0);
  EdrConfig saved = {0};
  assert(edr_config_load(out_path, &saved) == EDR_OK);
  assert(saved.offline.storage.ordinary_history && !strcmp(saved.offline.storage.ordinary_history_engine, "dual"));
  assert(saved.offline.storage.evidence_owner_ranges && saved.offline.storage.evidence_field_encrypt);
  assert(saved.offline.storage.p0_post_script_cas && saved.offline.storage.baseline_sidecar_encrypt);
  edr_config_free_heap(&saved);
  edr_config_free_heap(&cfg);
  remove(out_path);

  /* Defaults remain legacy off. */
  f = fopen(path, "wb"); assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"ep-default\"\n", f);
  fclose(f);
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(path, &cfg) == EDR_OK);
  assert(!cfg.offline.storage.ordinary_history && !cfg.offline.storage.ordinary_history_configured);
  assert(!cfg.offline.storage.evidence_owner_ranges && !cfg.offline.storage.p0_post_script_cas);
  assert(!cfg.offline.storage.baseline_sidecar_encrypt && cfg.offline.storage.ordinary_history_engine[0] == '\0');
  edr_config_free_heap(&cfg);

  /* Invalid engine value & invalid bool must reject cleanly. */
  f = fopen(path, "wb"); assert(f != NULL);
  fputs("[offline]\nordinary_history_engine = \"bogus\"\n", f);
  fclose(f);
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(path, &cfg) == EDR_ERR_CONFIG_PARSE);

  f = fopen(path, "wb"); assert(f != NULL);
  fputs("[offline]\nordinary_history = 123\n", f);
  fclose(f);
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(path, &cfg) == EDR_ERR_CONFIG_PARSE);
  remove(path);
}

static void test_remote_policy_table_merge_and_security_boundaries(void) {
  const char *local_path = "edr_test_merge_local.toml";
  const char *hot_path = "edr_test_merge_hot.toml";
  const char *restart_path = "edr_test_merge_restart.toml";
  const char *saved_path = "edr_test_merge_saved.toml";

  FILE *f = fopen(local_path, "wb");
  assert(f != NULL);
  fputs("[agent]\nendpoint_id = \"ep-merge\"\n"
        "[offline]\n"
        "queue_db_path = \"/safe/local/queue.db\"\n"
        "evidence_cache_path = \"/safe/local/evidence.db\"\n"
        "evidence_cache_max_size_mb = 512\n"
        "evidence_cache_retention_hours = 72\n"
        "[logging]\n"
        "log_dir = \"/safe/local/logs\"\n"
        "max_log_size_mb = 50\n"
        "max_log_files = 3\n", f);
  fclose(f);

  EdrConfig dst = {0};
  assert(edr_config_load(local_path, &dst) == EDR_OK);

  /* HOT-only remote policy including hostile local path overrides. */
  f = fopen(hot_path, "wb");
  assert(f != NULL);
  fputs("[offline]\n"
        "queue_db_path = \"/evil/queue.db\"\n"
        "evidence_cache_path = \"/evil/evidence.db\"\n"
        "evidence_cache_adaptive_retention_enabled = true\n"
        "evidence_cache_adaptive_retention_min_hours = 24\n"
        "evidence_cache_adaptive_retention_max_hours = 72\n"
        "evidence_cache_adaptive_target_utilization_bps = 6500\n"
        "process_flood_per_min = 5000\n"
        "[logging]\n"
        "log_dir = \"/evil/logs\"\n"
        "level = \"warn\"\n"
        "[net_fanout]\n"
        "enabled = true\n"
        "window_s = 90\n"
        "distinct_ip_threshold = 40\n"
        "ports = \"445,3389\"\n"
        "[health_monitor]\n"
        "steady_backoff_enabled = false\n"
        "heartbeat_interval_s = 120\n", f);
  fclose(f);

  EdrConfig hot = {0};
  assert(edr_config_load(hot_path, &hot) == EDR_OK);
  int restart_req = -1;
  unsigned mask = edr_config_merge_remote_fields(&dst, &hot, hot_path, &restart_req);
  assert(restart_req == 0);
  assert((mask & EDR_CONFIG_MERGE_OFFLINE_ADAPTIVE) != 0u);
  assert((mask & EDR_CONFIG_MERGE_OFFLINE_FLOOD) != 0u);
  assert((mask & EDR_CONFIG_MERGE_LOGGING) != 0u);
  assert((mask & EDR_CONFIG_MERGE_NET_FANOUT) != 0u);
  assert((mask & EDR_CONFIG_MERGE_HEALTH_MONITOR) != 0u);
  /* Hard security boundary: local paths MUST NOT be overwritten. */
  assert(strcmp(dst.offline.queue_db_path, "/safe/local/queue.db") == 0);
  assert(strcmp(dst.offline.evidence_cache_path, "/safe/local/evidence.db") == 0);
  assert(strcmp(dst.logging.log_dir, "/safe/local/logs") == 0);
  assert(dst.offline.evidence_cache_adaptive_retention_enabled == true);
  assert(dst.offline.evidence_cache_adaptive_target_utilization_bps == 6500u);
  assert(dst.offline.process_flood_per_min == 5000u);
  assert(strcmp(dst.logging.level, "warn") == 0);
  assert(dst.net_fanout.enabled == true && dst.net_fanout.window_s == 90u);
  assert(dst.net_fanout.distinct_ip_threshold == 40u && strcmp(dst.net_fanout.ports, "445,3389") == 0);
  assert(dst.health_monitor.steady_backoff_enabled == false);
  assert(dst.health_monitor.heartbeat_interval_s == 120u);

  /* Restart-required remote policy flips restart_req = 1. */
  f = fopen(restart_path, "wb");
  assert(f != NULL);
  fputs("[offline]\n"
        "evidence_cache_max_size_mb = 1024\n"
        "ordinary_history = true\n"
        "ordinary_history_engine = \"dual\"\n"
        "evidence_field_encrypt = true\n"
        "[logging]\n"
        "max_log_size_mb = 20\n"
        "max_log_files = 5\n", f);
  fclose(f);
  EdrConfig rst = {0};
  assert(edr_config_load(restart_path, &rst) == EDR_OK);
  restart_req = 0;
  edr_config_merge_remote_fields(&dst, &rst, restart_path, &restart_req);
  assert(restart_req == 1);
  assert(dst.offline.evidence_cache_max_size_mb == 1024u);
  assert(dst.offline.storage.ordinary_history_configured && dst.offline.storage.ordinary_history);
  assert(dst.offline.storage.ordinary_history_engine_configured &&
         strcmp(dst.offline.storage.ordinary_history_engine, "dual") == 0);
  assert(dst.offline.storage.evidence_field_encrypt_configured && dst.offline.storage.evidence_field_encrypt);
  assert(dst.logging.max_log_size_mb == 20u && dst.logging.max_log_files == 5u);

  /* Save & reload round-trip preserves all merged fields and original local paths. */
  assert(edr_config_save_effective_policy(local_path, saved_path, &dst) == 0);
  EdrConfig reloaded = {0};
  assert(edr_config_load(saved_path, &reloaded) == EDR_OK);
  assert(strcmp(reloaded.offline.queue_db_path, "/safe/local/queue.db") == 0);
  assert(strcmp(reloaded.logging.log_dir, "/safe/local/logs") == 0);
  assert(reloaded.offline.process_flood_per_min == 5000u);
  assert(reloaded.offline.evidence_cache_max_size_mb == 1024u);
  assert(reloaded.offline.storage.evidence_field_encrypt == true);
  assert(reloaded.logging.max_log_size_mb == 20u && reloaded.logging.max_log_files == 5u);
  assert(reloaded.net_fanout.enabled == true && strcmp(reloaded.net_fanout.ports, "445,3389") == 0);
  assert(reloaded.health_monitor.steady_backoff_enabled == false);
  assert(reloaded.health_monitor.heartbeat_interval_s == 120u);

  /* Omit default ransomware_auto_contain_mode = "off" when absent so pre-3.2.859
   * updaters keep byte-identical agent.toml hashes during online OTA upgrades. */
  {
    const char *compat_src = "/tmp/edr_cfg_compat_src.toml";
    const char *compat_off = "/tmp/edr_cfg_compat_off.toml";
    const char *compat_on = "/tmp/edr_cfg_compat_on.toml";
    FILE *cf = fopen(compat_src, "w");
    assert(cf != NULL);
    fputs("[policy_v2]\nransomware_behavior = true\n", cf);
    fclose(cf);
    EdrConfig ccfg = {0};
    assert(edr_config_load(compat_src, &ccfg) == EDR_OK);
    assert(edr_config_save_effective_policy(compat_src, compat_off, &ccfg) == 0);
    FILE *rf = fopen(compat_off, "r");
    assert(rf != NULL);
    char buf[4096];
    size_t got = fread(buf, 1, sizeof(buf) - 1, rf);
    fclose(rf);
    buf[got] = '\0';
    assert(strstr(buf, "ransomware_auto_contain_mode") == NULL);

    snprintf(ccfg.policy_v2.ransomware_auto_contain_mode,
             sizeof(ccfg.policy_v2.ransomware_auto_contain_mode), "%s", "kill_tree");
    assert(edr_config_save_effective_policy(compat_src, compat_on, &ccfg) == 0);
    rf = fopen(compat_on, "r");
    assert(rf != NULL);
    got = fread(buf, 1, sizeof(buf) - 1, rf);
    fclose(rf);
    buf[got] = '\0';
    assert(strstr(buf, "ransomware_auto_contain_mode = \"kill_tree\"") != NULL);
    edr_config_free_heap(&ccfg);
    remove(compat_src);
    remove(compat_off);
    remove(compat_on);
  }

  edr_config_free_heap(&reloaded);
  edr_config_free_heap(&rst);
  edr_config_free_heap(&hot);
  edr_config_free_heap(&dst);
  remove(saved_path);
  remove(restart_path);
  remove(hot_path);
  remove(local_path);
}

int main(void) {
  const char *fn = "edr_test_cfg_fp.toml";
  FILE *f = fopen(fn, "wb");
  if (!f) {
    return 1;
  }
  fprintf(f, "[agent]\nendpoint_id = \"t\"\n");
  fclose(f);
  char fp[80];
  edr_config_fingerprint(fn, fp, sizeof(fp));
  (void)remove(fn);
  if (!fp[0]) {
    return 1;
  }
  test_evidence_storage_policy_config();
  test_invalid_storage_reload_preserves_active_config();
  test_effective_policy_survives_restart_and_recovery();
  test_typed_suppression_persistence_and_revocation();
  test_detection_policy_fp_feedback_maps_to_env();
  test_detection_policy_conditional_suppression();
  test_detection_policy_rejects_partial_counterexamples();
  test_detection_policy_empty_server_rules_revoke_previous();
  test_detection_policy_local_manual_feedback_remains();
  test_command_forensic_yara_rules_dir();
  test_lifecycle_maintenance_policy_is_separate_from_dangerous_commands();
  test_remote_detection_modes_parse();
  test_webshell_roots_parse();
  test_correlation_policy_parse();
  test_policy_v2_and_attack_surface_parse();
  test_control_http2_policy_parse_and_legacy_fallback();
  test_legacy_windows_path_escape_compatibility();
  test_remote_preprocessing_rules_replace_only_rule_section();
  test_offline_storage_options_config_and_validation();
  test_remote_policy_table_merge_and_security_boundaries();
  puts("config_fp ok");
  return 0;
}
