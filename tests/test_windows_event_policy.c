#include "edr/behavior_record.h"
#include "edr/windows_event_policy.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

static void init_record(EdrBehaviorRecord *r, EdrEventType t) {
  edr_behavior_record_init(r);
  r->type = t;
  r->priority = 1u;
}

static void test_webshell_path_is_high_signal(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\inetpub\\wwwroot\\upload\\shell.aspx");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.high_value);
  assert(p.suspicious);
  assert(p.should_emit);
  assert(p.should_persist);
  assert(r.priority == 0u);
  assert(strstr(r.script_snippet, "webshell_candidate") != NULL);
}

static void test_browser_cache_stays_ring_only(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\f_000123");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(!p.high_value);
  assert(p.noisy);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
}

static void test_initial_access_artifact_is_suspicious(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_CREATE);
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Users\\alice\\AppData\\Local\\Temp\\invoice.js");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.suspicious);
  assert(p.should_emit);
  assert(p.should_persist);
  assert(r.priority == 0u);
  assert(strstr(r.script_snippet, "script_temp_staging") != NULL);
}

static void test_staging_file_read_is_not_a_drop(void) {
  static const char *const paths[] = {
      "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.exe",
      "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.ps1",
      "C:\\Users\\Public\\payload.exe",
      "C:\\Users\\Public\\payload.ps1",
  };
  static const char *const processes[] = {"MicrosoftEdgeUpdate.exe", "reader.exe"};
  for (size_t i = 0u; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    for (size_t j = 0u; j < sizeof(processes) / sizeof(processes[0]); ++j) {
      EdrBehaviorRecord r;
      EdrWindowsEventPolicy p;
      init_record(&r, EDR_EVENT_FILE_READ);
      snprintf(r.process_name, sizeof(r.process_name), "%s", processes[j]);
      snprintf(r.file_path, sizeof(r.file_path), "%s", paths[i]);
      edr_windows_event_policy_apply(&r);
      edr_windows_event_policy_evaluate(&r, &p);
      assert(!p.suspicious && !p.high_value);
      assert(!p.should_emit && !p.should_persist);
      assert(r.priority != 0u);
      assert(strstr(r.script_snippet, "staging") == NULL);
    }
  }
}

static void test_staging_mutations_remain_high_signal(void) {
  static const EdrEventType types[] = {
      EDR_EVENT_FILE_CREATE, EDR_EVENT_FILE_WRITE, EDR_EVENT_FILE_RENAME,
      EDR_EVENT_FILE_DELETE, EDR_EVENT_FILE_PERMISSION_CHANGE,
  };
  static const char *const paths[] = {
      "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.exe",
      "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.ps1",
      "C:\\Users\\Public\\payload.exe",
      "C:\\Users\\Public\\payload.ps1",
  };
  for (size_t i = 0u; i < sizeof(types) / sizeof(types[0]); ++i) {
    for (size_t j = 0u; j < sizeof(paths) / sizeof(paths[0]); ++j) {
      EdrBehaviorRecord r;
      EdrWindowsEventPolicy p;
      init_record(&r, types[i]);
      snprintf(r.process_name, sizeof(r.process_name), "MicrosoftEdgeUpdate.exe");
      snprintf(r.file_path, sizeof(r.file_path), "%s", paths[j]);
      edr_windows_event_policy_apply(&r);
      edr_windows_event_policy_evaluate(&r, &p);
      if (types[i] == EDR_EVENT_FILE_DELETE && j < 2u) {
        assert(!p.suspicious && !p.high_value);
        assert(r.priority != 0u);
        continue;
      }
      assert(p.suspicious && p.high_value);
      assert(p.should_emit && p.should_persist);
      assert(r.priority == 0u);
    }
  }
}

static void test_sensitive_file_reads_remain_high_signal(void) {
  static const char *const paths[] = {
      "C:\\Windows\\System32\\config\\SAM",
      "C:\\Windows\\System32\\config\\SYSTEM",
      "C:\\Windows\\NTDS\\ntds.dit",
      "C:\\Users\\alice\\AppData\\Local\\Temp\\lsass.dmp",
      "C:\\Users\\Public\\sam.save",
  };
  for (size_t i = 0u; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_READ);
    snprintf(r.process_name, sizeof(r.process_name), "MicrosoftEdgeUpdate.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", paths[i]);
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.suspicious && p.high_value);
    assert(p.should_emit && p.should_persist);
    assert(r.priority == 0u);
    assert(strstr(p.tags, "credential_access") != NULL);
  }
}

static void test_explicit_priority_file_read_is_preserved(void) {
  static const char *const paths[] = {
      "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.exe",
      "C:\\Users\\Public\\payload.ps1",
  };
  static const char *const processes[] = {"MicrosoftEdgeUpdate.exe", "reader.exe"};
  static const char *const confidence[] = {
      "", "{\"confidence\":0.7}", "{\"confidence\":0.8}",
      "{\"confidence\":0.9}", "{\"confidence\":1}",
  };
  for (size_t i = 0u; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    for (size_t j = 0u; j < sizeof(processes) / sizeof(processes[0]); ++j) {
      for (size_t k = 0u; k < sizeof(confidence) / sizeof(confidence[0]); ++k) {
        EdrBehaviorRecord r;
        EdrWindowsEventPolicy p;
        init_record(&r, EDR_EVENT_FILE_READ);
        snprintf(r.process_name, sizeof(r.process_name), "%s", processes[j]);
        snprintf(r.file_path, sizeof(r.file_path), "%s", paths[i]);
        snprintf(r.detection_context, sizeof(r.detection_context), "%s", confidence[k]);
        if (k == 0u) r.priority = 0u;
        edr_windows_event_policy_apply(&r);
        edr_windows_event_policy_evaluate(&r, &p);
        assert(p.should_emit && p.should_persist);
        assert(p.high_value && !p.suspicious && !p.noisy);
        assert(strstr(p.tags, "prioritized_file_read") != NULL);
        assert(strstr(r.script_snippet, "drop_in") == NULL);
        assert(strstr(r.script_snippet, "public_staging") == NULL);
        if (k == 0u) assert(r.priority == 0u);
      }
    }
  }
}

static void test_localservice_tfs_dav_cache_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "xtac64se.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Windows\\ServiceProfiles\\LocalService\\AppData\\Local\\Temp\\TfsStore\\Tfs_DAV\\{390D9B48-C3E2-401C-8CD6-0AAB3475278E}.ps1");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "service_temp_dav_cache") != NULL);
}

static void test_autorun_registry_is_high_signal(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_REG_SET_VALUE);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run");
  snprintf(r.reg_value_name, sizeof(r.reg_value_name), "Updater");
  snprintf(r.reg_value_data, sizeof(r.reg_value_data), "C:\\Users\\alice\\AppData\\Roaming\\updater.exe");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.suspicious);
  assert(p.should_emit);
  assert(p.should_persist);
  assert(r.priority == 0u);
  assert(strstr(r.script_snippet, "autorun_persistence") != NULL);
}

static void test_registry_noise_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_REG_SET_VALUE);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced");
  snprintf(r.reg_value_name, sizeof(r.reg_value_name), "Hidden");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
}

static void test_agent_forensic_marker_preserves_file_classification(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "tar.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\edr_forensic\\cmd_forensic_1\\bundle.tgz");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(!p.noisy);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "agent_internal_forensic") == NULL);
  assert(strcmp(p.reason, "ordinary_windows_metadata_only") == 0);
  assert(strstr(p.tags, "agent_internal_marker") != NULL);

  /* The same path label must not hide an executable/script artifact. */
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\edr_forensic\\cmd_forensic_1\\payload.ps1");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.suspicious && p.should_emit && p.should_persist);
  assert(strstr(p.tags, "agent_internal_marker") != NULL);

  /* A marker elsewhere in the event must not drop a known webshell path. */
  snprintf(r.file_path, sizeof(r.file_path), "C:\\inetpub\\wwwroot\\upload\\shell.aspx");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "cmd_forensic_1 source=agent_internal");
  snprintf(r.detection_context, sizeof(r.detection_context), "%s", "{\"edr_internal\":true}");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.suspicious && p.should_emit && p.should_persist);
}

static void test_cleanmgr_temp_xml_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "cleanmgr.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\xml_file_42.xml");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
}

static void test_system_driver_enumeration_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_READ);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\ndisuio.sys");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "known_windows_driver_enumeration") != NULL);
}

static void test_system_driver_write_remains_suspicious_byovd(void) {
  static const EdrEventType write_types[] = {
      EDR_EVENT_FILE_CREATE,
      EDR_EVENT_FILE_WRITE,
      EDR_EVENT_FILE_RENAME,
      EDR_EVENT_FILE_PERMISSION_CHANGE,
  };
  for (size_t i = 0u; i < sizeof(write_types) / sizeof(write_types[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, write_types[i]);
    snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
    snprintf(r.file_path, sizeof(r.file_path),
             "C:\\Windows\\System32\\drivers\\evil.sys");
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.applies);
    assert(!p.noisy);
    assert(p.suspicious);
    assert(p.high_value);
    assert(p.should_emit);
    assert(p.should_persist);
    assert(r.priority == 0u);
    assert(strstr(p.reason, "service_or_driver_path_modified") != NULL);
  }
}

static void test_powershell_policy_probe_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\__PSScriptPolicyTest_abcd.ps1");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "powershell_script_policy_probe") != NULL);
}

static void test_systemprofile_cache_db_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\systemprofile\\AppData\\Local"
           "\\Microsoft\\Windows\\Caches\\cversions.3.db");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "systemprofile_windows_cache_db") != NULL);
}

static void test_installservice_catalog_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\systemprofile\\AppData\\Local"
           "\\Microsoft\\InstallService\\{17A33966-CC08-4A93-B766-3FF4CF533B5D}.catalogItem"
           ":$DSC:$LOGGED_UTILITY_STREAM");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "systemprofile_installservice_catalog") != NULL);
}

static void test_installservice_plain_catalog_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\systemprofile\\AppData\\Local"
           "\\Microsoft\\InstallService\\{17A33966-CC08-4A93-B766-3FF4CF533B5D}.catalogItem");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "systemprofile_installservice_catalog") != NULL);
}

static void test_systemprofile_cryptnet_metadata_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow"
           "\\Microsoft\\CryptnetUrlCache\\MetaData\\7F9657FD5D75F23149C6D23124EB2E79");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "systemprofile_cryptnet_url_cache") != NULL);
}

static void test_systemprofile_cryptnet_content_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\systemprofile\\AppData\\LocalLow"
           "\\Microsoft\\CryptnetUrlCache\\Content\\B76BE66D46C355931939D8CF818D03FD");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "systemprofile_cryptnet_url_cache") != NULL);
}

static void test_windowsapps_webexperience_assets_are_not_webshell_signal(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Program Files\\WindowsApps"
           "\\MicrosoftWindows.Client.WebExperience_526.11701.50.0_arm64__cw5n1h2txyewy"
           "\\Dashboard\\WebContent\\wwwroot\\com-msn-weather\\images");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "windowsapps_webexperience_assets") != NULL);
}

static void test_edge_update_temp_staging_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "MicrosoftEdgeUpdate.exe");
  snprintf(r.exe_path, sizeof(r.exe_path),
           "C:\\Program Files (x86)\\Microsoft\\Temp\\EUF397.tmp\\MicrosoftEdgeUpdate.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Program Files (x86)\\Microsoft\\Temp\\EUF397.tmp\\msedgeupdate.dll");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "microsoft_edge_update_temp_staging") != NULL);
}

static void test_msedge_systemtemp_unpack_noise_keeps_executables(void) {
  static const char *const noisy_paths[] = {
      "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_BeginUnzipping8556_1490194627\\manifest.json",
      "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_BeginUnzipping8556_1490194627\\edge_hub_apps_maxima",
      "C:\\Windows\\SystemTemp\\scoped_dir620_341170478\\Default\\Storage\\ext\\ihmafllikibpmigkcoadcmckbfhib\\data.tmp",
  };
  for (size_t i = 0u; i < sizeof(noisy_paths) / sizeof(noisy_paths[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_WRITE);
    snprintf(r.process_name, sizeof(r.process_name), "msedge.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", noisy_paths[i]);
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.applies && p.noisy && !p.high_value && !p.should_emit && !p.should_persist);
    assert(r.priority == 2u);
    assert(strstr(p.reason, "msedge_systemtemp_unpack_noise") != NULL);
  }
  static const char *const kept_paths[] = {
      "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_BeginUnzipping8556_1490194627\\payload.exe",
      "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_BeginUnzipping8556_1490194627\\helper.dll",
      "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_BeginUnzipping8556_1490194627\\auto_open_controller.js",
      "C:\\Windows\\SystemTemp\\scoped_dir620_341170478\\stage.ps1",
  };
  for (size_t i = 0u; i < sizeof(kept_paths) / sizeof(kept_paths[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_WRITE);
    snprintf(r.process_name, sizeof(r.process_name), "msedge.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", kept_paths[i]);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.noisy || strstr(p.reason, "msedge_systemtemp_unpack_noise") == NULL);
  }
  EdrBehaviorRecord other;
  EdrWindowsEventPolicy op;
  init_record(&other, EDR_EVENT_FILE_WRITE);
  snprintf(other.process_name, sizeof(other.process_name), "powershell.exe");
  snprintf(other.file_path, sizeof(other.file_path),
           "C:\\Windows\\SystemTemp\\scoped_dir620_341170478\\data.json");
  edr_windows_event_policy_evaluate(&other, &op);
  assert(strstr(op.reason, "msedge_systemtemp_unpack_noise") == NULL);
}

static void test_windows_update_umdf_mui_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "MoUsoCoreWorker.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\UMDF\\zh-CN\\UsbccidDriver.dll.mui");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "windows_update_umdf_mui") != NULL);
}

static void test_windowsapps_language_pack_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Program Files\\WindowsApps"
           "\\Microsoft.LanguageExperiencePackzh-CN_22621.50.1.0_neutral__8wekyb3d8bbwe"
           "\\resources.pri");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "windowsapps_language_or_sourcemap_noise") != NULL ||
         strstr(p.reason, "known_windows_noise_path") != NULL);
}

static void test_driver_ads_enumeration_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\drivers\\ndisuio.sys:"
           "WofCompressedData");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "known_windows_driver_enumeration") != NULL);
}

static void test_installservice_smartretry_task_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "backgroundTaskHost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "\\Device\\HarddiskVolume3\\Windows\\System32\\Tasks\\Microsoft\\Windows\\InstallService\\SmartRetry");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "installservice_smartretry_task") != NULL);
}

static void test_empty_file_metadata_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  EdrWindowsEventFilterStatus st;
  edr_windows_event_policy_configure(NULL);
  init_record(&r, EDR_EVENT_FILE_WRITE);
  assert(edr_windows_event_policy_should_emit(&r) == 0);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "empty_file_metadata") != NULL);
  edr_windows_event_policy_get_status(&st);
  assert(st.metadata_only == 1u);
}

static void test_invalid_file_path_metadata_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "ECAgent.exe");
  snprintf(r.file_path, sizeof(r.file_path), "badname");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "invalid_file_path_metadata") != NULL);
}

static void test_ecagent_file_write_is_low_value_process(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "ECAgent.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\Sangfor\\SSL\\cache\\agent-state.dat");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.high_value);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "known_low_value_file_process") != NULL);
}

static void test_search_protocolhost_cmdline_file_noise_is_not_emitted(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.cmdline, sizeof(r.cmdline),
           "\"C:\\WINDOWS\\System32\\SearchProtocolHost.exe\" Global\\UsGthrFltPipe");
  assert(edr_windows_event_policy_should_emit(&r) == 0);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(p.noisy);
  assert(!p.should_emit);
  assert(!p.should_persist);
  assert(strstr(p.reason, "known_low_value_file_process") != NULL);
}

static void test_policy_can_be_disabled_by_runtime_config(void) {
  EdrWindowsEventFilterConfig cfg;
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  EdrWindowsEventFilterStatus st;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 0u;
  snprintf(cfg.version, sizeof(cfg.version), "%s", "agent-event-filter-test-off");
  edr_windows_event_policy_configure(&cfg);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\edr_forensic\\cmd_forensic_1\\bundle.tgz");
  assert(edr_windows_event_policy_should_emit(&r) == 1);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.applies);
  edr_windows_event_policy_get_status(&st);
  assert(st.enabled == 0u);
  assert(st.evaluated == 0u);

  edr_windows_event_policy_configure(NULL);
}

static void test_policy_status_counts_drop_reasons(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventFilterStatus st;
  edr_windows_event_policy_configure(NULL);
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "cleanmgr.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Temp\\xml_file_42.xml");
  assert(edr_windows_event_policy_should_emit(&r) == 0);
  edr_windows_event_policy_get_status(&st);
  assert(st.enabled == 1u);
  assert(st.evaluated == 1u);
  assert(st.dropped == 1u);
  assert(st.temp_xml == 1u);
  assert(st.metadata_only == 0u);
  assert(strstr(st.last_drop_reason, "temp_xml_low_value_file") != NULL);
  assert(strstr(st.last_drop_process, "cleanmgr.exe") != NULL);
  assert(strstr(st.last_drop_path, "xml_file_42.xml") != NULL);
}

static void test_policy_status_marks_overlong_drop_context(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventFilterStatus st;
  edr_windows_event_policy_configure(NULL);
  init_record(&r, EDR_EVENT_FILE_WRITE);
  memset(r.process_name, 'p', sizeof(r.process_name) - 1u);
  r.process_name[sizeof(r.process_name) - 1u] = '\0';
  memset(r.cmdline, 'c', sizeof(r.cmdline) - 1u);
  r.cmdline[sizeof(r.cmdline) - 1u] = '\0';
  memset(r.file_path, 'x', sizeof(r.file_path) - 1u);
  memcpy(r.file_path, "C:\\", 3u);
  memcpy(r.file_path + sizeof(r.file_path) - 5u, ".tmp", 5u);
  assert(edr_windows_event_policy_should_emit(&r) == 0);
  edr_windows_event_policy_get_status(&st);
  assert(strcmp(st.last_drop_process, "<overlong>") == 0);
  assert(strcmp(st.last_drop_path, "<overlong>") == 0);
  assert(strcmp(st.last_drop_cmdline, "<overlong>") == 0);
}

static void test_registry_hive_path_boundary(void) {
  static const char *const paths[] = {
      "C:\\WINDOWS\\system32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\PowerShell\\StartupProfileData-NonInteractive",
      "C:\\Windows\\System32\\config\\SYSTEM",
      "C:/Windows/System32/config/SYSTEM.LOG1",
      "\\Device\\HarddiskVolume3\\Windows\\System32\\config\\SAM",
      "C:\\Windows\\System32\\config\\SECURITY.sav",
      "C:\\Windows\\System32\\config\\SOFTWARE:stream",
      "C:\\Windows\\System32\\config\\SAMple\\data.txt",
  };
  for (size_t i=0; i<sizeof(paths)/sizeof(paths[0]); i++) {
    EdrBehaviorRecord r; EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_WRITE);
    snprintf(r.file_path,sizeof(r.file_path),"%s",paths[i]);
    edr_windows_event_policy_evaluate(&r,&p);
    if (i==0 || i==6) { assert(!p.high_value); assert(!p.suspicious); }
    else { assert(p.high_value); assert(p.suspicious); assert(p.should_persist); }
  }
}

static void test_winsxs_temp_and_delete_are_excluded_from_temp_drop(void) {
  static const struct {
    EdrEventType type;
    const char *proc;
    const char *path;
  } excluded_cases[] = {
      {EDR_EVENT_FILE_DELETE, "TiWorker.exe",
       "C:\\Windows\\WinSxS\\Temp\\InFlight\\amd64_pkg\\foo.dll"},
      {EDR_EVENT_FILE_CREATE, "TiWorker.exe",
       "C:\\Windows\\WinSxS\\Temp\\InFlight\\amd64_pkg\\foo.dll"},
      {EDR_EVENT_FILE_CREATE, "TiWorker.exe",
       "C:/Windows/WinSxS/Temp/InFlight/amd64_pkg/foo.dll"},
      {EDR_EVENT_FILE_DELETE, "MicrosoftEdgeUpdate.exe",
       "C:\\Users\\alice\\AppData\\Local\\Temp\\foo.dll"},
      {EDR_EVENT_FILE_DELETE, "MicrosoftEdgeUpdate.exe",
       "C:\\Users\\alice\\AppData\\Local\\Temp\\cleanup.ps1"},
  };
  for (size_t i = 0u; i < sizeof(excluded_cases) / sizeof(excluded_cases[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, excluded_cases[i].type);
    snprintf(r.process_name, sizeof(r.process_name), "%s", excluded_cases[i].proc);
    snprintf(r.file_path, sizeof(r.file_path), "%s", excluded_cases[i].path);
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.suspicious);
    assert(!p.high_value);
    assert(r.priority != 0u);
    assert(strstr(r.script_snippet, "executable_temp_staging") == NULL);
    assert(strstr(r.script_snippet, "script_temp_staging") == NULL);
  }

  /* P0 / ransomware / driver checks on WinSxS and FILE_DELETE remain preserved. */
  EdrBehaviorRecord ransom;
  EdrWindowsEventPolicy ransom_p;
  init_record(&ransom, EDR_EVENT_FILE_DELETE);
  snprintf(ransom.process_name, sizeof(ransom.process_name), "locker.exe");
  snprintf(ransom.file_path, sizeof(ransom.file_path),
           "C:\\Windows\\WinSxS\\Temp\\InFlight\\amd64_pkg\\foo.dll");
  snprintf(ransom.script_snippet, sizeof(ransom.script_snippet), "ransom_counter=1");
  edr_windows_event_policy_apply(&ransom);
  edr_windows_event_policy_evaluate(&ransom, &ransom_p);
  assert(ransom_p.suspicious && ransom_p.high_value);
  assert(ransom_p.should_emit && ransom_p.should_persist);
  assert(ransom.priority == 0u);
}

static void test_user_temp_payload_drops_remain_high_value(void) {
  static const EdrEventType drop_types[] = {
      EDR_EVENT_FILE_CREATE, EDR_EVENT_FILE_WRITE, EDR_EVENT_FILE_RENAME,
  };
  for (size_t i = 0u; i < sizeof(drop_types) / sizeof(drop_types[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, drop_types[i]);
    snprintf(r.process_name, sizeof(r.process_name), "MicrosoftEdgeUpdate.exe");
    snprintf(r.file_path, sizeof(r.file_path),
             "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.exe");
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.suspicious && p.high_value);
    assert(p.should_emit && p.should_persist);
    assert(r.priority == 0u);
    assert(strstr(r.script_snippet, "executable_temp_staging") != NULL);
  }
}

static void test_dllhost_settingbackup_noise_and_com_hijack_guards(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "dllhost.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\data.dat");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies && p.noisy && !p.high_value && !p.should_emit && !p.should_persist);
  assert(r.priority == 2u);
  assert(strstr(p.reason, "windows_settingbackup_noise") != NULL);

  /* Negative cases: FILE_RENAME, executable drop, empty exe_path, high confidence. */
  init_record(&r, EDR_EVENT_FILE_RENAME);
  snprintf(r.process_name, sizeof(r.process_name), "dllhost.exe");
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\doc.locked");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\drop.dll");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "dllhost.exe");
  r.exe_path[0] = '\0';
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\data.dat");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\data.dat");
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"confidence\":0.9}");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy && p.should_emit && p.should_persist);
}

static void test_startup_task_read_vs_mutation(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_READ);
  snprintf(r.process_name, sizeof(r.process_name), "MsMpEng.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Windows\\System32\\Tasks\\Microsoft\\Windows\\UpdateOrchestrator\\ScheduleScan");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.applies);
  assert(!p.suspicious && !p.high_value);
  assert(!p.should_emit && !p.should_persist);
  assert(r.priority != 0u);

  static const EdrEventType mutations[] = {
      EDR_EVENT_FILE_CREATE,
      EDR_EVENT_FILE_WRITE,
      EDR_EVENT_FILE_RENAME,
      EDR_EVENT_FILE_DELETE,
      EDR_EVENT_FILE_PERMISSION_CHANGE,
  };
  for (size_t i = 0u; i < sizeof(mutations) / sizeof(mutations[0]); ++i) {
    init_record(&r, mutations[i]);
    snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
    snprintf(r.file_path, sizeof(r.file_path),
             "C:\\Windows\\System32\\Tasks\\EvilPersistTask");
    edr_windows_event_policy_apply(&r);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.suspicious && p.high_value);
    assert(p.should_emit && p.should_persist);
    assert(r.priority == 0u);
  }

  init_record(&r, EDR_EVENT_FILE_READ);
  r.priority = 0u;
  snprintf(r.process_name, sizeof(r.process_name), "powershell.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Windows\\System32\\Tasks\\SensitiveTask.xml");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.high_value && p.should_emit && p.should_persist);
}

static void test_copilot_user_data_noise_and_credential_guard(void) {
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "copilotapp.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\load_statistics.db-wal");
  edr_windows_event_policy_apply(&r);
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy && !p.high_value && !p.should_emit && !p.should_persist);
  assert(strstr(p.reason, "known_windows_noise_path") != NULL);

  static const char *const protected_paths[] = {
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\Login Data",
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\Network\\Cookies",
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Local State",
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\Web Data",
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\evil.dll",
      "C:\\Users\\testpc\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\evil.ps1",
  };
  for (size_t i = 0u; i < sizeof(protected_paths) / sizeof(protected_paths[0]); ++i) {
    init_record(&r, (i < 4u) ? EDR_EVENT_FILE_READ : EDR_EVENT_FILE_WRITE);
    snprintf(r.process_name, sizeof(r.process_name), "copilotapp.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", protected_paths[i]);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.noisy);
  }
}

static void test_configured_low_value_noise_dirs_and_guardrails(void) {
  EdrWindowsEventFilterConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.agent_internal_forensic = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.version, sizeof(cfg.version), "agent-event-filter-v1");
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\, \\users\\, c:\\windows\\, \\appdata\\, *\\cache\\, \\appdata\\local\\vendor\\cache\\");
  edr_windows_event_policy_configure(&cfg);

  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "app.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Users\\alice\\Documents\\report.txt");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "vendor.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\state.db-wal");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy && !p.high_value && !p.should_persist);
  assert(strcmp(p.reason, "configured_low_value_noise_dir") == 0);

  static const char *const blocked_in_dir[] = {
      "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\evil.exe",
      "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\evil.ps1",
      "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\Login Data",
  };
  for (size_t i = 0u; i < sizeof(blocked_in_dir) / sizeof(blocked_in_dir[0]); ++i) {
    init_record(&r, EDR_EVENT_FILE_WRITE);
    snprintf(r.process_name, sizeof(r.process_name), "vendor.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", blocked_in_dir[i]);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.noisy);
  }
  edr_windows_event_policy_configure(NULL);
}

static void test_credential_store_anti_bypass_and_browser_self_read(void) {
  EdrWindowsEventFilterConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.agent_internal_forensic = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.version, sizeof(cfg.version), "agent-event-filter-v1");
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\google\\chrome\\user data\\, \\users\\alice\\.aws\\");
  edr_windows_event_policy_configure(&cfg);

  const char *chrome_login =
      "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data";
  const struct {
    const char *proc;
    const char *exe;
  } hostile_readers[] = {
      {"ordinary_worker.exe", "C:\\EdrEval\\ordinary_worker.exe"},
      {"chrome.exe", "C:\\Temp\\chrome.exe"},
      {"chrome.exe", ""},
      {"msedge.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe"},
  };
  for (size_t i = 0u; i < sizeof(hostile_readers) / sizeof(hostile_readers[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_READ);
    snprintf(r.process_name, sizeof(r.process_name), "%s", hostile_readers[i].proc);
    snprintf(r.exe_path, sizeof(r.exe_path), "%s", hostile_readers[i].exe);
    snprintf(r.file_path, sizeof(r.file_path), "%s", chrome_login);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.high_value && p.should_emit && p.should_persist && !p.noisy);
    assert(strstr(p.tags, "credential_access") != NULL);
  }

  /* Same-brand trusted browser self-reads and unrelated Web Data do not mark_high. */
  const struct {
    const char *proc;
    const char *exe;
    const char *path;
  } benign_reads[] = {
      {"msedge.exe", "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
       "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default\\Login Data"},
      {"chrome.exe", "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
       "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Network\\Cookies"},
      {"app.exe", "C:\\Program Files\\MyApp\\app.exe",
       "C:\\App\\Web Data\\x.json"},
  };
  for (size_t i = 0u; i < sizeof(benign_reads) / sizeof(benign_reads[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_READ);
    snprintf(r.process_name, sizeof(r.process_name), "%s", benign_reads[i].proc);
    snprintf(r.exe_path, sizeof(r.exe_path), "%s", benign_reads[i].exe);
    snprintf(r.file_path, sizeof(r.file_path), "%s", benign_reads[i].path);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.high_value && !p.suspicious);
  }

  /* Cloud/dev credentials always mark_high for any process and resist noise dirs. */
  static const char *const cloud_dev_creds[] = {
      "C:\\Users\\alice\\.aws\\credentials",
      "C:\\Users\\alice\\.ssh\\id_rsa",
      "C:\\Users\\alice\\.kube\\config",
      "C:\\Users\\alice\\.docker\\config.json",
      "C:\\Users\\alice\\.git-credentials",
      "C:\\Users\\alice\\.npmrc",
      "C:\\Users\\alice\\.pypirc",
  };
  for (size_t i = 0u; i < sizeof(cloud_dev_creds) / sizeof(cloud_dev_creds[0]); ++i) {
    EdrBehaviorRecord r;
    EdrWindowsEventPolicy p;
    init_record(&r, EDR_EVENT_FILE_READ);
    snprintf(r.process_name, sizeof(r.process_name), "chrome.exe");
    snprintf(r.exe_path, sizeof(r.exe_path),
             "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", cloud_dev_creds[i]);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(p.high_value && p.should_emit && p.should_persist && !p.noisy);
    assert(strstr(p.tags, "credential_access") != NULL);
  }
  EdrBehaviorRecord pub;
  EdrWindowsEventPolicy pub_p;
  init_record(&pub, EDR_EVENT_FILE_READ);
  snprintf(pub.process_name, sizeof(pub.process_name), "git.exe");
  snprintf(pub.file_path, sizeof(pub.file_path), "C:\\Users\\alice\\.ssh\\id_rsa.pub");
  edr_windows_event_policy_evaluate(&pub, &pub_p);
  assert(!pub_p.high_value);

  /* Verify Copilot User Data profile credentials mark_high for non-Copilot
   * readers even if low_value_noise_dirs lists the Copilot directory, while
   * load_statistics.db-wal remains noisy. */
  const char *copilot_login =
      "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\Login Data";
  EdrBehaviorRecord copilot_r;
  EdrWindowsEventPolicy copilot_p;
  init_record(&copilot_r, EDR_EVENT_FILE_READ);
  snprintf(copilot_r.process_name, sizeof(copilot_r.process_name), "ordinary_worker.exe");
  snprintf(copilot_r.exe_path, sizeof(copilot_r.exe_path), "C:\\EdrEval\\ordinary_worker.exe");
  snprintf(copilot_r.file_path, sizeof(copilot_r.file_path), "%s", copilot_login);
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\microsoft\\copilot\\user data\\");
  edr_windows_event_policy_configure(&cfg);
  edr_windows_event_policy_apply(&copilot_r);
  edr_windows_event_policy_evaluate(&copilot_r, &copilot_p);
  assert(copilot_p.high_value && copilot_p.should_emit && copilot_p.should_persist &&
         !copilot_p.noisy);
  assert(copilot_r.priority <= 1u);
  assert(strstr(copilot_p.tags, "credential_access") != NULL);
  assert(strstr(copilot_p.reason, "non_browser_credential_store_access") != NULL);

  init_record(&copilot_r, EDR_EVENT_FILE_WRITE);
  snprintf(copilot_r.process_name, sizeof(copilot_r.process_name), "copilotapp.exe");
  snprintf(copilot_r.file_path, sizeof(copilot_r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Copilot\\User Data\\Default\\load_statistics.db-wal");
  edr_windows_event_policy_evaluate(&copilot_r, &copilot_p);
  assert(copilot_p.noisy && !copilot_p.high_value && !copilot_p.should_persist);

  edr_windows_event_policy_configure(NULL);
}

#ifdef _WIN32
static DWORD WINAPI policy_race_writer(LPVOID arg) {
#else
static void *policy_race_writer(void *arg) {
#endif
  (void)arg;
  EdrWindowsEventFilterConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.agent_internal_forensic = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.version, sizeof(cfg.version), "race-v1");
  for (int i = 0; i < 2000; ++i) {
    if (i & 1) {
      snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
               "\\appdata\\local\\vendor\\cache\\");
    } else {
      snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
               "\\google\\chrome\\user data\\");
    }
    edr_windows_event_policy_configure(&cfg);
  }
  return 0;
}

static void test_configured_noise_dir_helper_and_concurrency(void) {
  EdrWindowsEventFilterConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.agent_internal_forensic = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.version, sizeof(cfg.version), "helper-v1");
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\google\\chrome\\user data\\, \\appdata\\local\\vendor\\cache\\");
  edr_windows_event_policy_configure(&cfg);

  /* Overlaps built-in noisy_dirs AND configured dir -> still returns 1. */
  EdrBehaviorRecord r;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "chrome.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Cache\\f_1");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 1);

  /* Protected files & signals must never match configured noise helper. */
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\payload.ps1");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\Login Data");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\data.db");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 1);
  r.priority = 0u;
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);
  r.priority = 1u;
  snprintf(r.pmfe_snapshot, sizeof(r.pmfe_snapshot), "pmfe");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);
  r.pmfe_snapshot[0] = '\0';
  snprintf(r.collector_evidence_gate, sizeof(r.collector_evidence_gate), "gate");
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);

  cfg.enabled = 0u;
  edr_windows_event_policy_configure(&cfg);
  r.collector_evidence_gate[0] = '\0';
  assert(edr_windows_event_policy_is_configured_noise_dir(&r) == 0);

  /* Concurrent configure + evaluate + is_configured_noise_dir race test. */
#ifdef _WIN32
  HANDLE th = CreateThread(NULL, 0, policy_race_writer, NULL, 0, NULL);
  assert(th != NULL);
#else
  pthread_t th;
  assert(pthread_create(&th, NULL, policy_race_writer, NULL) == 0);
#endif
  for (int i = 0; i < 2000; ++i) {
    EdrWindowsEventPolicy p;
    EdrWindowsEventFilterStatus st;
    edr_windows_event_policy_evaluate(&r, &p);
    (void)edr_windows_event_policy_should_emit(&r);
    (void)edr_windows_event_policy_is_configured_noise_dir(&r);
    edr_windows_event_policy_get_status(&st);
  }
#ifdef _WIN32
  WaitForSingleObject(th, INFINITE);
  CloseHandle(th);
#else
  pthread_join(th, NULL);
#endif
  /* High-signal event must keep evaluated counter working without locking. */
  {
    EdrWindowsEventFilterStatus st_before, st_after;
    EdrBehaviorRecord emit_rec;
    init_record(&emit_rec, EDR_EVENT_FILE_WRITE);
    snprintf(emit_rec.process_name, sizeof(emit_rec.process_name), "powershell.exe");
    snprintf(emit_rec.file_path, sizeof(emit_rec.file_path),
             "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.ps1");
    edr_windows_event_policy_configure(NULL);
    edr_windows_event_policy_get_status(&st_before);
    assert(edr_windows_event_policy_should_emit(&emit_rec) == 1);
    edr_windows_event_policy_get_status(&st_after);
    assert(st_after.evaluated == st_before.evaluated + 1u);
    assert(st_after.dropped == st_before.dropped);
  }
  edr_windows_event_policy_configure(NULL);
}

static void test_zero_init_cfg_preserves_builtin_filters(void) {
  EdrWindowsEventFilterConfig cfg;
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  edr_windows_event_policy_configure(&cfg);

  assert(edr_windows_event_policy_builtin_windows_noise_enabled() == 1);
  assert(edr_windows_event_policy_powershell_startup_cache_noise_enabled() == 1);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "app.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Windows\\Prefetch\\NOTEPAD.EXE-1234.pf");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u);

  init_record(&r, EDR_EVENT_REG_SET_VALUE);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u);

  edr_windows_event_policy_configure(NULL);
}

static void test_builtin_toggles_registry_keys_and_exclusions(void) {
  EdrWindowsEventFilterConfig cfg;
  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  cfg.disable_builtin_windows_noise = 1u;
  cfg.disable_builtin_registry_noise = 1u;
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\appdata\\local\\vendor\\cache\\");
  snprintf(cfg.low_value_registry_keys, sizeof(cfg.low_value_registry_keys),
           "\\software\\vendor\\app\\cache\\, \\software\\microsoft\\windows\\currentversion\\, "
           "\\system\\currentcontrolset\\control\\, \\software\\microsoft\\windows\\currentversion\\run, "
           "\\control\\lsa, *");
  edr_windows_event_policy_configure(&cfg);

  assert(edr_windows_event_policy_builtin_windows_noise_enabled() == 0);

  /* Built-in Windows noise dir no longer marked noisy, but configured dir still is. */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "app.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Windows\\Prefetch\\NOTEPAD.EXE-1234.pf");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u && p.suspicious == 0u);

  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\state.db");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u);

  /* Built-in registry noise no longer noisy when disabled. */
  init_record(&r, EDR_EVENT_REG_SET_VALUE);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u && p.suspicious == 0u);

  /* Custom concrete low_value_registry_keys works; broad parent prefixes / protected roots rejected fail-closed. */
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKLM\\Software\\Vendor\\App\\Cache\\Telemetry");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u && strcmp(p.reason, "configured_low_value_registry_key") == 0);

  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKLM\\Software\\Microsoft\\Windows\\CurrentVersion\\ShellServiceObjectDelayLoad");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u);

  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKLM\\System\\CurrentControlSet\\Control\\SecurityProviders\\WDigest");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u);

  /* noise_exclude_paths & noise_exclude_processes exempt from ALL noise filtering without escalating to suspicious. */
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.noise_exclude_paths, sizeof(cfg.noise_exclude_paths),
           "\\prefetch\\, \\software\\vendor\\watch\\, \\, C:\\");
  snprintf(cfg.noise_exclude_processes, sizeof(cfg.noise_exclude_processes),
           "svchost.exe, app*, a\\b");
  edr_windows_event_policy_configure(&cfg);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "app.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Windows\\Prefetch\\CUSTOM.EXE-1.pf");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u && p.suspicious == 0u);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Data\\ordinary.tmp");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u && p.suspicious == 0u);

  /* Wildcards / bare root tokens are ignored, so non-matching svchost vs other processes still filtered. */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "runtimebroker.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Data\\ordinary.tmp");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u);

  /* Hive-prefixed custom registry noise keys match both HKLM\... and kernel ETW \REGISTRY\MACHINE\... */
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.low_value_registry_keys, sizeof(cfg.low_value_registry_keys),
           "HKLM\\Software\\Vendor\\App\\Cache, HKEY_LOCAL_MACHINE\\x, HKLM\\Software\\Microsoft\\Windows\\CurrentVersion");
  snprintf(cfg.low_value_noise_dirs, sizeof(cfg.low_value_noise_dirs),
           "\\appdata\\local\\vendor\\cache\\");
  edr_windows_event_policy_configure(&cfg);

  init_record(&r, EDR_EVENT_REG_SET_VALUE);
  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "\\REGISTRY\\MACHINE\\Software\\Vendor\\App\\Cache\\Telemetry");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u && strcmp(p.reason, "configured_low_value_registry_key") == 0);

  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "HKLM\\Software\\Vendor\\App\\Cache\\Telemetry");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 1u && strcmp(p.reason, "configured_low_value_registry_key") == 0);

  snprintf(r.reg_key_path, sizeof(r.reg_key_path),
           "\\REGISTRY\\MACHINE\\x\\subkey");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy == 0u);

  /* Single-lock inspect_cache_file helper populates all 5 flags accurately. */
  EdrWindowsCacheFileFlags wf;
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "app.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Users\\alice\\AppData\\Local\\Vendor\\Cache\\f.db");
  edr_windows_event_policy_inspect_cache_file(&r, &wf);
  assert(wf.builtin_windows_noise == 1u);
  assert(wf.powershell_startup_cache_noise == 1u);
  assert(wf.noise_excluded == 0u);
  assert(wf.builtin_system_file_noise == 0u);
  assert(wf.configured_noise_dir == 1u);

  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\WINDOWS\\System32\\config\\systemprofile\\AppData\\Local\\Microsoft\\Windows\\Caches\\c.db");
  edr_windows_event_policy_inspect_cache_file(&r, &wf);
  assert(wf.builtin_system_file_noise == 1u);

  edr_windows_event_policy_configure(NULL);
}

static void test_configured_process_path_rules_guardrails(void) {
  EdrWindowsEventFilterConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.enabled = 1u;
  cfg.agent_internal_forensic = 1u;
  cfg.low_value_file_process = 1u;
  cfg.low_value_file_suffix = 1u;
  cfg.temp_xml = 1u;
  snprintf(cfg.version, sizeof(cfg.version), "agent-event-filter-v1");
  snprintf(cfg.low_value_process_path_rules, sizeof(cfg.low_value_process_path_rules),
           "qemu-ga.exe|\\programdata\\qemu-ga\\qga.state|4102444800000,"
           "vendor.exe|\\programdata\\vendor\\unpack_*|4102444800000,"
           "expired.exe|\\programdata\\expired\\state.dat|1000,"
           "svchost.exe|\\windows\\system32\\*,"
           "svchost.exe|\\users\\*,"
           "*|\\programdata\\foo\\bar.dat,"
           "short.exe|\\a\\b");
  snprintf(cfg.noise_exclude_processes, sizeof(cfg.noise_exclude_processes), "excluded.exe");
  edr_windows_event_policy_configure(&cfg);

  EdrBehaviorRecord r;
  EdrWindowsEventPolicy p;

  /* 1. Valid exact process+path rule with future TTL */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "qemu-ga.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\qemu-ga\\qga.state");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy && !p.high_value && !p.should_persist);
  assert(strcmp(p.reason, "configured_low_value_process_path") == 0);
  EdrWindowsCacheFileFlags flags;
  edr_windows_event_policy_inspect_cache_file_ex(&r, 0, &flags);
  assert(flags.configured_noise_dir == 1u);

  /* 2. Single-segment wildcard matches within segment, never crosses backslash */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "vendor.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\vendor\\unpack_12345");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(p.noisy && strcmp(p.reason, "configured_low_value_process_path") == 0);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "vendor.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\vendor\\unpack_12345\\nested.dat");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  /* 3. Protected extensions & credentials strictly preserved */
  static const char *const kept[] = {
      "C:\\ProgramData\\vendor\\unpack_evil.exe",
      "C:\\ProgramData\\vendor\\unpack_evil.dll",
      "C:\\ProgramData\\vendor\\unpack_evil.ps1",
      "C:\\ProgramData\\vendor\\unpack_evil.js",
  };
  for (size_t i = 0u; i < sizeof(kept) / sizeof(kept[0]); ++i) {
    init_record(&r, EDR_EVENT_FILE_WRITE);
    snprintf(r.process_name, sizeof(r.process_name), "vendor.exe");
    snprintf(r.file_path, sizeof(r.file_path), "%s", kept[i]);
    edr_windows_event_policy_evaluate(&r, &p);
    assert(!p.noisy);
  }

  /* 4. Broad roots, wildcard process, and short literal rejected */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "svchost.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\Windows\\System32\\config.dat");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(strcmp(p.reason, "configured_low_value_process_path") != 0);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "other.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\foo\\bar.dat");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "short.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\a\\b");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(strcmp(p.reason, "configured_low_value_process_path") != 0);

  /* 5. Expired TTL fails safe (retains evidence) */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "expired.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\expired\\state.dat");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  /* 6. Priority 0 and pmfe_positive override suppression */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  r.priority = 0u;
  snprintf(r.process_name, sizeof(r.process_name), "qemu-ga.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\qemu-ga\\qga.state");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);
  r.priority = 2u;
  edr_windows_event_policy_inspect_cache_file_ex(&r, 1, &flags);
  assert(flags.configured_noise_dir == 0u);

  /* Non-matching process unaffected */
  init_record(&r, EDR_EVENT_FILE_WRITE);
  snprintf(r.process_name, sizeof(r.process_name), "notepad.exe");
  snprintf(r.file_path, sizeof(r.file_path), "C:\\ProgramData\\qemu-ga\\qga.state");
  edr_windows_event_policy_evaluate(&r, &p);
  assert(!p.noisy);

  edr_windows_event_policy_configure(NULL);
}

int main(void) {
  edr_windows_event_policy_configure(NULL);
  test_registry_hive_path_boundary();
  test_webshell_path_is_high_signal();
  test_browser_cache_stays_ring_only();
  test_initial_access_artifact_is_suspicious();
  test_staging_file_read_is_not_a_drop();
  test_staging_mutations_remain_high_signal();
  test_sensitive_file_reads_remain_high_signal();
  test_explicit_priority_file_read_is_preserved();
  test_localservice_tfs_dav_cache_is_not_emitted();
  test_autorun_registry_is_high_signal();
  test_registry_noise_is_not_emitted();
  test_agent_forensic_marker_preserves_file_classification();
  test_cleanmgr_temp_xml_is_not_emitted();
  test_system_driver_enumeration_is_not_emitted();
  test_system_driver_write_remains_suspicious_byovd();
  test_powershell_policy_probe_is_not_emitted();
  test_systemprofile_cache_db_is_not_emitted();
  test_installservice_catalog_is_not_emitted();
  test_installservice_plain_catalog_is_not_emitted();
  test_systemprofile_cryptnet_metadata_is_not_emitted();
  test_systemprofile_cryptnet_content_is_not_emitted();
  test_windowsapps_webexperience_assets_are_not_webshell_signal();
  test_edge_update_temp_staging_is_not_emitted();
  test_msedge_systemtemp_unpack_noise_keeps_executables();
  test_windows_update_umdf_mui_is_not_emitted();
  test_windowsapps_language_pack_is_not_emitted();
  test_driver_ads_enumeration_is_not_emitted();
  test_installservice_smartretry_task_is_not_emitted();
  test_empty_file_metadata_is_not_emitted();
  test_invalid_file_path_metadata_is_not_emitted();
  test_ecagent_file_write_is_low_value_process();
  test_search_protocolhost_cmdline_file_noise_is_not_emitted();
  test_policy_can_be_disabled_by_runtime_config();
  test_policy_status_counts_drop_reasons();
  test_policy_status_marks_overlong_drop_context();
  test_winsxs_temp_and_delete_are_excluded_from_temp_drop();
  test_user_temp_payload_drops_remain_high_value();
  test_dllhost_settingbackup_noise_and_com_hijack_guards();
  test_startup_task_read_vs_mutation();
  test_copilot_user_data_noise_and_credential_guard();
  test_configured_low_value_noise_dirs_and_guardrails();
  test_credential_store_anti_bypass_and_browser_self_read();
  test_configured_noise_dir_helper_and_concurrency();
  test_zero_init_cfg_preserves_builtin_filters();
  test_builtin_toggles_registry_keys_and_exclusions();
  test_configured_process_path_rules_guardrails();
  puts("windows_event_policy ok");
  return 0;
}
