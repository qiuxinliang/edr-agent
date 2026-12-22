/**
 * Windows endpoint collection policy.
 *
 * The collector still receives coarse ETW streams, but this policy keeps the
 * high-value Windows attack surface explicit before events are emitted or
 * persisted. It is intentionally metadata-only: no file content, packet
 * content, or memory dump is read here.
 */
#ifndef EDR_WINDOWS_EVENT_POLICY_H
#define EDR_WINDOWS_EVENT_POLICY_H

#include "edr/behavior_record.h"

#include <ctype.h>
#include <stdint.h>
#include <string.h>

typedef struct {
  uint8_t applies;
  uint8_t high_value;
  uint8_t suspicious;
  uint8_t noisy;
  uint8_t should_emit;
  uint8_t should_persist;
  char reason[96];
  char tags[192];
} EdrWindowsEventPolicy;

typedef struct {
  uint8_t enabled;
  uint8_t agent_internal_forensic; /* Diagnostic marker tagging, never authority to drop. */
  uint8_t low_value_file_process;
  uint8_t low_value_file_suffix;
  uint8_t temp_xml;
  /* Zero-init-safe disable flags: callers zero-initializing this struct
   * preserve built-in Windows/registry/startup-cache noise filtering by default. */
  uint8_t disable_builtin_windows_noise;
  uint8_t disable_builtin_registry_noise;
  uint8_t disable_powershell_startup_cache_noise;
  char version[64];
  char low_value_process_names[1024];
  char low_value_suffixes[1024];
  char temp_xml_patterns[1024];
  char agent_internal_patterns[1024];
  char low_value_noise_dirs[1024];
  char low_value_process_path_rules[2048];
  char low_value_registry_keys[1024];
  char noise_exclude_paths[1024];
  char noise_exclude_processes[1024];
} EdrWindowsEventFilterConfig;

typedef struct {
  uint8_t enabled;
  char version[64];
  uint64_t evaluated;
  uint64_t dropped;
  uint64_t agent_internal_forensic;
  uint64_t low_value_file_process;
  uint64_t low_value_file_suffix;
  uint64_t temp_xml;
  uint64_t windows_noise_path;
  uint64_t metadata_only;
  char last_drop_reason[96];
  char last_drop_process[96];
  char last_drop_path[256];
  char last_drop_cmdline[256];
} EdrWindowsEventFilterStatus;

/** Configure the lightweight endpoint-side file/registry slimming policy. */
void edr_windows_event_policy_configure(const EdrWindowsEventFilterConfig *cfg);

/** Snapshot counters for health reporting. */
void edr_windows_event_policy_get_status(EdrWindowsEventFilterStatus *out);

void edr_windows_event_policy_evaluate(const EdrBehaviorRecord *r,
                                       EdrWindowsEventPolicy *out);

/** Add policy tags to the behavior record and adjust priority for high-value Windows events. */
void edr_windows_event_policy_apply(EdrBehaviorRecord *r);

/** Return 0 for ordinary Windows file/registry noise that should not be sent upstream. */
int edr_windows_event_policy_should_emit(const EdrBehaviorRecord *r);

/** Return 0 for ordinary Windows file/registry noise that should stay ring-only. */
int edr_windows_event_policy_should_persist(const EdrBehaviorRecord *r);

/** Return 1 when record r matches a valid configured [event_filter]
 * low_value_noise_dirs entry and is eligible as policy-filtered noise
 * without overriding high-value, suspicious, or priority signals. */
int edr_windows_event_policy_is_configured_noise_dir(const EdrBehaviorRecord *r);

/** Snapshot of policy flags and file-noise classification for local cache admission. */
typedef struct {
  uint8_t builtin_windows_noise;
  uint8_t powershell_startup_cache_noise;
  uint8_t noise_excluded;
  uint8_t builtin_system_file_noise;
  uint8_t configured_noise_dir;
} EdrWindowsCacheFileFlags;

/** Return 1 when [event_filter] built-in Windows file noise filtering is enabled. */
int edr_windows_event_policy_builtin_windows_noise_enabled(void);

/** Return 1 when [event_filter] PowerShell StartupProfileData noise suppression is enabled. */
int edr_windows_event_policy_powershell_startup_cache_noise_enabled(void);

/** Return 1 when record r matches [event_filter] noise_exclude_paths or noise_exclude_processes. */
int edr_windows_event_policy_is_noise_excluded(const EdrBehaviorRecord *r);

/** Return 1 when record r matches built-in Windows system cache/service noise
 * while [event_filter] builtin_windows_noise is enabled and r is not excluded. */
int edr_windows_event_policy_is_builtin_system_file_noise(const EdrBehaviorRecord *r);

/** Evaluate all cache file-noise flags under a single shared policy read lock,
 * allowing callers with a parsed PMFE finding check to pass pmfe_positive. */
void edr_windows_event_policy_inspect_cache_file_ex(const EdrBehaviorRecord *r,
                                                    int pmfe_positive,
                                                    EdrWindowsCacheFileFlags *out);

/** Evaluate all cache file-noise flags under a single shared policy read lock. */
void edr_windows_event_policy_inspect_cache_file(const EdrBehaviorRecord *r,
                                                 EdrWindowsCacheFileFlags *out);

static inline char edr_win_fold_path_ch(char c) {
  if (c == '/') c = '\\';
  return (char)tolower((unsigned char)c);
}

static inline int edr_win_path_eq_ci(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && *b) {
    if (edr_win_fold_path_ch(*a) != edr_win_fold_path_ch(*b)) return 0;
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static inline int edr_win_path_contains_ci(const char *hay, const char *needle) {
  if (!needle || !needle[0]) return 1;
  if (!hay || !hay[0]) return 0;
  for (; *hay; ++hay) {
    const char *a = hay;
    const char *b = needle;
    while (*a && *b && edr_win_fold_path_ch(*a) == edr_win_fold_path_ch(*b)) {
      ++a;
      ++b;
    }
    if (!*b) return 1;
  }
  return 0;
}

static inline int edr_win_path_ends_ci(const char *s, const char *suffix) {
  size_t a, b;
  if (!s || !suffix) return 0;
  a = strlen(s);
  b = strlen(suffix);
  if (b == 0u || a < b) return 0;
  return edr_win_path_eq_ci(s + (a - b), suffix);
}

static inline int edr_windows_is_trusted_dllhost_exe_path(const char *exe) {
  static const char *const kSys32 = "\\windows\\system32\\dllhost.exe";
  static const char *const kWow64 = "\\windows\\syswow64\\dllhost.exe";
  static const char *const kDevPrefix = "\\device\\harddiskvolume";
  if (!exe || !exe[0]) return 0;
  if (isalpha((unsigned char)exe[0]) && exe[1] == ':') {
    return edr_win_path_eq_ci(exe + 2, kSys32) || edr_win_path_eq_ci(exe + 2, kWow64);
  }
  if (edr_win_path_eq_ci(exe, kSys32) || edr_win_path_eq_ci(exe, kWow64)) return 1;
  const char *p = exe;
  const char *q = kDevPrefix;
  while (*p && *q && edr_win_fold_path_ch(*p) == *q) { ++p; ++q; }
  if (!*q && isdigit((unsigned char)*p)) {
    while (isdigit((unsigned char)*p)) ++p;
    return edr_win_path_eq_ci(p, kSys32) || edr_win_path_eq_ci(p, kWow64);
  }
  return 0;
}

static inline int edr_windows_is_settingbackup_risk_ext(const char *path) {
  static const char *const kRiskExts[] = {
    ".exe", ".dll", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe",
    ".js", ".jse", ".wsf", ".msi", ".scr", ".hta", ".sct", ".com", ".cpl", ".ocx", ".sys"
  };
  for (size_t i = 0; i < sizeof(kRiskExts) / sizeof(kRiskExts[0]); ++i) {
    if (edr_win_path_ends_ci(path, kRiskExts[i])) return 1;
  }
  return 0;
}

static inline int edr_windows_is_settingbackup_note_path(const char *path) {
  static const char *const kNoteExts[] = {".txt", ".hta", ".htm", ".html"};
  static const char *const kNoteTokens[] = {
    "readme", "read_me", "read___me", "decrypt", "encrypted", "recover",
    "restore", "restore-files", "restore_files", "get_your_files_back",
    "help_instruction", "help_to_save_files", "how_to_decrypt", "how_to_back",
    "how_to_restore", "howtobackyourfiles", "howtorestoreyourfiles",
    "return_files", "your_files_back", "use_to_repair", "ransom"
  };
  int ext_ok = 0;
  for (size_t i = 0; i < sizeof(kNoteExts) / sizeof(kNoteExts[0]); ++i) {
    if (edr_win_path_ends_ci(path, kNoteExts[i])) {
      ext_ok = 1;
      break;
    }
  }
  if (!ext_ok) return 0;
  for (size_t i = 0; i < sizeof(kNoteTokens) / sizeof(kNoteTokens[0]); ++i) {
    if (edr_win_path_contains_ci(path, kNoteTokens[i])) return 1;
  }
  return 0;
}

static inline int edr_windows_settingbackup_has_high_signal_ex(const EdrBehaviorRecord *r,
                                                              int pmfe_positive) {
  if (!r) return 0;
  if (r->priority == 0u && !r->ransom_admission_promoted && !r->p0_admission_promoted) return 1;
  if (pmfe_positive || r->cert_revoked_ancestor || r->collector_evidence_gate[0]) return 1;
  const char *ctx = r->detection_context;
  if (!ctx || !ctx[0]) return 0;
  return edr_win_path_contains_ci(ctx, "\"severity\":\"p0\"") ||
         edr_win_path_contains_ci(ctx, "\"severity\":\"p1\"") ||
         edr_win_path_contains_ci(ctx, "\"priority\":\"p0\"") ||
         edr_win_path_contains_ci(ctx, "\"priority\":\"p1\"") ||
         edr_win_path_contains_ci(ctx, "\"confidence\":0.7") ||
         edr_win_path_contains_ci(ctx, "\"confidence\":0.8") ||
         edr_win_path_contains_ci(ctx, "\"confidence\":0.9") ||
         edr_win_path_contains_ci(ctx, "\"confidence\":1");
}

static inline int edr_windows_settingbackup_has_high_signal(const EdrBehaviorRecord *r) {
  return edr_windows_settingbackup_has_high_signal_ex(
      r, (r && r->pmfe_snapshot[0] != '\0') ? 1 : 0);
}

/* Narrow, COM-hijack-resistant exclusion for OS SettingBackup writes by
 * legitimate System32/SysWOW64 dllhost.exe. Never exempts FILE_RENAME,
 * empty exe_path, executable/script drops, ransom notes, or high signals. */
static inline int edr_windows_is_dllhost_settingbackup_noise_ex(const EdrBehaviorRecord *r,
                                                                 const char *path,
                                                                 int pmfe_positive) {
  if (!r || !path || !path[0]) return 0;
  if (r->type != EDR_EVENT_FILE_CREATE && r->type != EDR_EVENT_FILE_WRITE &&
      r->type != EDR_EVENT_FILE_READ && r->type != EDR_EVENT_FILE_DELETE &&
      r->type != EDR_EVENT_FILE_PERMISSION_CHANGE) {
    return 0;
  }
  if (!edr_windows_is_trusted_dllhost_exe_path(r->exe_path)) return 0;
  if (!edr_win_path_contains_ci(path, "\\appdata\\local\\microsoft\\windows\\settingbackup\\")) {
    return 0;
  }
  if (edr_windows_is_settingbackup_risk_ext(path) ||
      edr_windows_is_settingbackup_note_path(path) ||
      edr_windows_settingbackup_has_high_signal_ex(r, pmfe_positive)) {
    return 0;
  }
  return 1;
}

static inline int edr_windows_is_dllhost_settingbackup_noise(const EdrBehaviorRecord *r,
                                                             const char *path) {
  return edr_windows_is_dllhost_settingbackup_noise_ex(
      r, path, (r && r->pmfe_snapshot[0] != '\0') ? 1 : 0);
}

#endif
