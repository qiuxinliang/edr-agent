/* §19 P2：攻击面 inventory 维度（服务/计划任务/自启动/账号组/共享）。
 * 约束：best-effort，只读采集；任一维度失败不得使整个快照失败。 */

#include "edr/attack_surface_inventory.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <string.h>

#ifdef _WIN32
/* windows.h 必须先于 lm.h / winsvc.h：后者依赖 DWORD/LPBYTE 等 Windows 类型，
 * 否则 MSVC 报 C2061/C2065 未声明类型（MinGW/Clang 头文件较宽松不暴露）。 */
#include "edr/attack_surface_win_util.h"
#include <lm.h>
#include <sddl.h>
#include <winsvc.h>
#include <wchar.h>
#else
#include <dirent.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define AS_INV_SERVICES_MAX 128
#define AS_INV_TASKS_MAX 128
#define AS_INV_STARTUP_MAX 128
#define AS_INV_ACCOUNTS_MAX 128
#define AS_INV_GROUPS_MAX 64
#define AS_INV_SHARES_MAX 64
#define AS_INV_BROWSER_MAX 128
#define AS_INV_SOFTWARE_MAX 256

#if defined(__GNUC__) || defined(__clang__)
#define AS_INV_UNUSED __attribute__((unused))
#else
#define AS_INV_UNUSED
#endif

static void inv_json_escape(FILE *f, const char *s) {
  fputc('"', f);
  for (; s && *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      fputc('\\', f);
      fputc((int)c, f);
    } else if (c < 32u) {
      fprintf(f, "\\u%04x", (unsigned)c);
    } else {
      fputc((int)c, f);
    }
  }
  fputc('"', f);
}

static AS_INV_UNUSED void trim_line(char *s) {
  size_t n;
  if (!s) return;
  while (*s && isspace((unsigned char)*s)) {
    memmove(s, s + 1, strlen(s));
  }
  n = strlen(s);
  while (n > 0 && isspace((unsigned char)s[n - 1])) {
    s[--n] = 0;
  }
}

static int contains_ci(const char *hay, const char *needle) {
  size_t nn;
  if (!hay || !needle || !needle[0]) return 0;
  nn = strlen(needle);
  for (const char *p = hay; *p; p++) {
    size_t i = 0;
    while (i < nn && p[i] && tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nn) return 1;
  }
  return 0;
}

static int path_risk_level(const char *p) {
  if (!p || !p[0]) return 0;
  if (contains_ci(p, "\\temp\\") || contains_ci(p, "/tmp/") || contains_ci(p, "/var/tmp/") ||
      contains_ci(p, "\\users\\") || contains_ci(p, "/home/") || contains_ci(p, "/users/")) {
    return 2;
  }
  if (contains_ci(p, "appdata\\local\\temp") || contains_ci(p, "downloads")) return 2;
  return 0;
}

static AS_INV_UNUSED const char *risk_reason_for_path(const char *p) {
  return path_risk_level(p) > 0 ? "Executable or persistence path is under a user-writable/temp location" : "";
}

#ifdef _WIN32
/* The attack-surface wire contract allows up to 4096 UTF-8 bytes per string. */
#define AS_INV_WIN_TEXT_CAP 4097u

static void finish_win_bucket(FILE *f, int ok, int truncated, int comma) {
  const char *status = !ok ? "unknown" : truncated ? "partial" : "collected";
  fprintf(f, "],\"truncated\":%s,\"collectionStatus\":\"%s\"}%s",
          truncated ? "true" : "false", status, comma ? "," : "");
}

static void inv_json_escape_wide(FILE *f, const wchar_t *value, int *truncated) {
  char text[AS_INV_WIN_TEXT_CAP];
  if (!edr_asurf_win_utf8_text(value, text, sizeof(text))) *truncated = 1;
  inv_json_escape(f, text);
}

static int win_join_path(wchar_t *out, size_t cap, const wchar_t *base, const wchar_t *tail) {
  int written = swprintf(out, cap, L"%ls\\%ls", base, tail);
  return written >= 0 && (size_t)written < cap;
}

static const char *svc_start_type_text(DWORD t) {
  switch (t) {
  case SERVICE_AUTO_START: return "auto";
  case SERVICE_BOOT_START: return "boot";
  case SERVICE_SYSTEM_START: return "system";
  case SERVICE_DEMAND_START: return "manual";
  case SERVICE_DISABLED: return "disabled";
  default: return "unknown";
  }
}

static const char *svc_state_text(DWORD s) {
  switch (s) {
  case SERVICE_RUNNING: return "running";
  case SERVICE_STOPPED: return "stopped";
  case SERVICE_PAUSED: return "paused";
  case SERVICE_START_PENDING: return "start_pending";
  case SERVICE_STOP_PENDING: return "stop_pending";
  case SERVICE_PAUSE_PENDING: return "pause_pending";
  case SERVICE_CONTINUE_PENDING: return "continue_pending";
  default: return "unknown";
  }
}

static QUERY_SERVICE_CONFIGW *read_service_config(SC_HANDLE scm, const wchar_t *name) {
  SC_HANDLE svc = OpenServiceW(scm, name, SERVICE_QUERY_CONFIG);
  if (!svc) return NULL;

  DWORD need = 0;
  (void)QueryServiceConfigW(svc, NULL, 0, &need);
  QUERY_SERVICE_CONFIGW *cfg = need ? (QUERY_SERVICE_CONFIGW *)malloc(need) : NULL;
  if (cfg && !QueryServiceConfigW(svc, cfg, need, &need)) {
    free(cfg);
    cfg = NULL;
  }
  CloseServiceHandle(svc);
  return cfg;
}

static void emit_windows_services(FILE *f, EdrAsurfInventorySummary *s) {
  SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
  DWORD need = 0, count = 0, resume = 0;
  int emitted = 0, truncated = 0, ok = 0;
  fprintf(f, "\"services\":{\"items\":[");
  if (scm) {
    (void)EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count,
                               &resume, NULL);
    ENUM_SERVICE_STATUS_PROCESSW *rows = need ? (ENUM_SERVICE_STATUS_PROCESSW *)malloc(need) : NULL;
    resume = 0;
    DWORD status = ERROR_SUCCESS;
    if (rows && !EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, (LPBYTE)rows,
                                      need, &need, &count, &resume, NULL)) status = GetLastError();
    if (status == ERROR_MORE_DATA) truncated = 1;
    if (rows && (status == ERROR_SUCCESS || status == ERROR_MORE_DATA)) {
      ok = 1;
      for (DWORD i = 0; i < count; i++) {
        if (emitted >= AS_INV_SERVICES_MAX) { truncated = 1; break; }
        QUERY_SERVICE_CONFIGW *cfg = read_service_config(scm, rows[i].lpServiceName);
        char path[768];
        if (!edr_asurf_win_utf8_text(cfg ? cfg->lpBinaryPathName : NULL, path, sizeof(path))) truncated = 1;
        DWORD st = cfg ? cfg->dwStartType : MAXDWORD;
        int risk = path_risk_level(path);
        if (st == SERVICE_AUTO_START) s->auto_start_service_count++;
        if (emitted) fputc(',', f);
        fprintf(f, "{\"id\":"); inv_json_escape_wide(f, rows[i].lpServiceName, &truncated);
        fprintf(f, ",\"name\":"); inv_json_escape_wide(f, rows[i].lpServiceName, &truncated);
        fprintf(f, ",\"displayName\":"); inv_json_escape_wide(f, rows[i].lpDisplayName, &truncated);
        fprintf(f, ",\"state\":"); inv_json_escape(f, svc_state_text(rows[i].ServiceStatusProcess.dwCurrentState));
        fprintf(f, ",\"startType\":"); inv_json_escape(f, svc_start_type_text(st));
        fprintf(f, ",\"account\":"); inv_json_escape_wide(f, cfg ? cfg->lpServiceStartName : NULL, &truncated);
        fprintf(f, ",\"binaryPath\":"); inv_json_escape(f, path);
        fprintf(f, ",\"pid\":%lu", (unsigned long)rows[i].ServiceStatusProcess.dwProcessId);
        fprintf(f, ",\"riskLevel\":%d,\"riskReason\":", risk); inv_json_escape(f, risk_reason_for_path(path));
        fprintf(f, "}");
        free(cfg);
        emitted++;
      }
    }
    free(rows);
    CloseServiceHandle(scm);
  }
  s->service_count = emitted;
  finish_win_bucket(f, ok, truncated, 1);
}

static void emit_windows_startup(FILE *f, EdrAsurfInventorySummary *s) {
  HKEY roots[2] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
  const wchar_t *root_names[2] = {L"HKLM", L"HKCU"};
  const wchar_t *subkeys[2] = {L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                              L"Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
  int emitted = 0, truncated = 0, ok = 0;
  fprintf(f, "\"startupItems\":{\"items\":[");
  for (int r = 0; r < 2; r++) {
    for (int k = 0; k < 2; k++) {
      HKEY h = NULL;
      if (RegOpenKeyExW(roots[r], subkeys[k], 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
      ok = 1;
      wchar_t source[128];
      if (!win_join_path(source, ARRAYSIZE(source), root_names[r], subkeys[k])) {
        truncated = 1;
        RegCloseKey(h);
        continue;
      }
      for (DWORD idx = 0;; idx++) {
        wchar_t name[256], value[1024];
        DWORD nchars = ARRAYSIZE(name), nbytes = sizeof(value) - sizeof(value[0]), type = 0;
        if (emitted >= AS_INV_STARTUP_MAX) { truncated = 1; break; }
        LONG rr = RegEnumValueW(h, idx, name, &nchars, NULL, &type, (LPBYTE)value, &nbytes);
        if (rr == ERROR_MORE_DATA) { truncated = 1; continue; }
        if (rr != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        if (nbytes % sizeof(value[0]) != 0) { truncated = 1; continue; }
        value[nbytes / sizeof(value[0])] = L'\0'; /* Registry data may omit the terminator. */
        char val[1024];
        if (!edr_asurf_win_utf8_text(value, val, sizeof(val))) truncated = 1;
        int risk = path_risk_level(val);
        if (risk > 0) s->persistence_finding_count++;
        if (emitted) fputc(',', f);
        fprintf(f, "{\"id\":"); inv_json_escape_wide(f, name, &truncated);
        fprintf(f, ",\"source\":"); inv_json_escape_wide(f, source, &truncated);
        fprintf(f, ",\"name\":"); inv_json_escape_wide(f, name, &truncated);
        fprintf(f, ",\"command\":"); inv_json_escape(f, val);
        fprintf(f, ",\"enabled\":true,\"riskLevel\":%d,\"riskReason\":", risk); inv_json_escape(f, risk_reason_for_path(val));
        fprintf(f, "}");
        emitted++;
      }
      RegCloseKey(h);
      if (emitted >= AS_INV_STARTUP_MAX) break;
    }
  }
  s->startup_item_count = emitted;
  finish_win_bucket(f, ok, truncated, 1);
}

static void emit_windows_tasks(FILE *f, EdrAsurfInventorySummary *s) {
  wchar_t dir[MAX_PATH], root[MAX_PATH], pattern[MAX_PATH];
  WIN32_FIND_DATAW fd;
  int emitted = 0, truncated = 0, ok = 0;

  DWORD length = GetEnvironmentVariableW(L"WINDIR", dir, ARRAYSIZE(dir));
  if (!length) length = GetWindowsDirectoryW(dir, ARRAYSIZE(dir));
  HANDLE h = INVALID_HANDLE_VALUE;
  if (length && length < ARRAYSIZE(dir) &&
      win_join_path(root, ARRAYSIZE(root), dir, L"System32\\Tasks") &&
      win_join_path(pattern, ARRAYSIZE(pattern), root, L"*")) {
    h = FindFirstFileW(pattern, &fd);
    ok = (h != INVALID_HANDLE_VALUE || GetLastError() == ERROR_FILE_NOT_FOUND);
  } else if (length) {
    truncated = 1;
  }
  fprintf(f, "\"scheduledTasks\":{\"items\":[");
  if (h != INVALID_HANDLE_VALUE) {
    do {
      if (fd.cFileName[0] == L'.') continue;
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      if (emitted >= AS_INV_TASKS_MAX) { truncated = 1; break; }
      wchar_t path[MAX_PATH];
      if (!win_join_path(path, ARRAYSIZE(path), root, fd.cFileName)) { truncated = 1; continue; }
      if (emitted) fputc(',', f);
      fprintf(f, "{\"id\":"); inv_json_escape_wide(f, fd.cFileName, &truncated);
      fprintf(f, ",\"path\":"); inv_json_escape_wide(f, path, &truncated);
      fprintf(f, ",\"name\":"); inv_json_escape_wide(f, fd.cFileName, &truncated);
      fprintf(f, ",\"enabled\":true,\"principal\":\"\",\"triggers\":[\"task-scheduler\"],\"actions\":[],\"riskLevel\":1,\"riskReason\":\"Scheduled task definition present\"}");
      emitted++;
    } while (FindNextFileW(h, &fd));
    FindClose(h);
  }
  s->scheduled_task_count = emitted;
  s->enabled_scheduled_task_count = emitted;
  finish_win_bucket(f, ok, truncated, 1);
}

static void win_lookup_account_sid(const wchar_t *name, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!name || !name[0]) return;
  BYTE sid_buf[128];
  DWORD sid_sz = sizeof(sid_buf);
  wchar_t dom[256];
  DWORD dom_sz = ARRAYSIZE(dom);
  SID_NAME_USE use = SidTypeUnknown;
  if (!LookupAccountNameW(NULL, name, (PSID)sid_buf, &sid_sz, dom, &dom_sz, &use)) return;
  LPSTR sid_str = NULL;
  if (ConvertSidToStringSidA((PSID)sid_buf, &sid_str) && sid_str) {
    snprintf(out, cap, "%s", sid_str);
    LocalFree(sid_str);
  }
}

static void emit_windows_accounts_groups(FILE *f, EdrAsurfInventorySummary *s) {
  DWORD level = 1, pref = MAX_PREFERRED_LENGTH, entries = 0, total = 0, user_resume = 0;
  LPUSER_INFO_1 users = NULL;
  int emitted = 0, trunc = 0, users_ok = 0;
  fprintf(f, "\"localAccounts\":{\"items\":[");
  if (NetUserEnum(NULL, level, FILTER_NORMAL_ACCOUNT, (LPBYTE *)&users, pref, &entries, &total,
                  &user_resume) == NERR_Success && users) {
    users_ok = 1;
    for (DWORD i = 0; i < entries; i++) {
      int disabled = (users[i].usri1_flags & UF_ACCOUNTDISABLE) != 0;
      int priv = users[i].usri1_priv == USER_PRIV_ADMIN;
      char sid_str[128] = "";
      win_lookup_account_sid(users[i].usri1_name, sid_str, sizeof(sid_str));
      if (emitted >= AS_INV_ACCOUNTS_MAX) { trunc = 1; break; }
      if (priv) s->privileged_account_count++;
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape_wide(f, users[i].usri1_name, &trunc);
      fprintf(f, ",\"sid\":"); inv_json_escape(f, sid_str);
      fprintf(f, ",\"enabled\":%s,\"privileged\":%s,\"groups\":[],\"riskLevel\":%d,\"riskReason\":", disabled ? "false" : "true", priv ? "true" : "false", priv ? 3 : 0);
      inv_json_escape(f, priv ? "Local administrator account" : "");
      fprintf(f, "}");
      emitted++;
    }
    NetApiBufferFree(users);
  }
  finish_win_bucket(f, users_ok, trunc, 1);

  LOCALGROUP_INFO_0 *groups = NULL;
  DWORD_PTR group_resume = 0;
  entries = total = 0;
  emitted = 0; trunc = 0;
  int groups_ok = 0;
  fprintf(f, "\"localGroups\":{\"items\":[");
  if (NetLocalGroupEnum(NULL, 0, (LPBYTE *)&groups, pref, &entries, &total,
                        &group_resume) == NERR_Success && groups) {
    groups_ok = 1;
    for (DWORD i = 0; i < entries; i++) {
      char name[AS_INV_WIN_TEXT_CAP];
      int priv;
      if (emitted >= AS_INV_GROUPS_MAX) { trunc = 1; break; }
      if (!edr_asurf_win_utf8_text(groups[i].lgrpi0_name, name, sizeof(name))) trunc = 1;
      priv = contains_ci(name, "Administrators") || contains_ci(name, "Remote Desktop") ||
             contains_ci(name, "Backup Operators") || contains_ci(name, "Remote Management Users") ||
             contains_ci(name, "Account Operators");
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape(f, name);
      fprintf(f, ",\"sid\":\"\",\"members\":[");
      int m_count = 0;
      if (priv) {
        PLOCALGROUP_MEMBERS_INFO_2 members = NULL;
        DWORD m_read = 0, m_total = 0;
        DWORD_PTR m_resume = 0;
        if (NetLocalGroupGetMembers(NULL, groups[i].lgrpi0_name, 2, (LPBYTE *)&members, pref,
                                    &m_read, &m_total, &m_resume) == NERR_Success && members) {
          for (DWORD mi = 0; mi < m_read && mi < 64; mi++) {
            if (!members[mi].lgrmi2_domainandname) continue;
            if (m_count) fputc(',', f);
            inv_json_escape_wide(f, members[mi].lgrmi2_domainandname, &trunc);
            m_count++;
            if (contains_ci(name, "Administrators")) s->admin_group_member_count++;
          }
          NetApiBufferFree(members);
        }
        if (m_count == 0) s->admin_group_member_count++;
      }
      fprintf(f, "],\"memberCount\":%d,\"privileged\":%s,\"riskLevel\":%d,\"riskReason\":", m_count, priv ? "true" : "false", priv ? 2 : 0);
      inv_json_escape(f, priv ? "Privileged local group" : "");
      fprintf(f, "}");
      emitted++;
    }
    NetApiBufferFree(groups);
  }
  finish_win_bucket(f, groups_ok, trunc, 1);
}

static void emit_windows_shares(FILE *f, EdrAsurfInventorySummary *s) {
  SHARE_INFO_1 *shares = NULL;
  DWORD entries = 0, total = 0, resume = 0, pref = MAX_PREFERRED_LENGTH;
  int emitted = 0, trunc = 0, ok = 0;
  fprintf(f, "\"shares\":{\"items\":[");
  if (NetShareEnum(NULL, 1, (LPBYTE *)&shares, pref, &entries, &total, &resume) == NERR_Success && shares) {
    ok = 1;
    for (DWORD i = 0; i < entries; i++) {
      if (emitted >= AS_INV_SHARES_MAX) { trunc = 1; break; }
      const wchar_t *name = shares[i].shi1_netname;
      int admin = name && name[0] && name[wcslen(name) - 1] == L'$';
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape_wide(f, name, &trunc);
      fprintf(f, ",\"path\":\"\",\"type\":\"smb\",\"remark\":"); inv_json_escape_wide(f, shares[i].shi1_remark, &trunc);
      fprintf(f, ",\"adminShare\":%s,\"riskLevel\":%d,\"riskReason\":", admin ? "true" : "false", admin ? 0 : 1);
      inv_json_escape(f, admin ? "" : "Non-admin SMB share present; review ACLs and write access");
      fprintf(f, "}");
      if (!admin) s->risky_share_count++;
      emitted++;
    }
    NetApiBufferFree(shares);
  }
  s->share_count = emitted;
  finish_win_bucket(f, ok, trunc, 1);
}

static void emit_windows_browser_extensions(FILE *f, EdrAsurfInventorySummary *s) {
  wchar_t local[MAX_PATH];
  DWORD length = GetEnvironmentVariableW(L"LOCALAPPDATA", local, ARRAYSIZE(local));
  const struct { const char *name; const wchar_t *path; } browsers[] = {
    {"chrome", L"Google\\Chrome\\User Data"}, {"edge", L"Microsoft\\Edge\\User Data"},
  };
  int emitted = 0, truncated = length >= ARRAYSIZE(local), capped = 0;
  int ok = (length > 0 && length < ARRAYSIZE(local));
  fprintf(f, "\"browserExtensions\":{\"items\":[");
  if (ok) {
    for (size_t bi = 0; bi < ARRAYSIZE(browsers) && !capped; ++bi) {
      wchar_t profiles[MAX_PATH], pattern[MAX_PATH];
      WIN32_FIND_DATAW profile_fd;
      if (!win_join_path(profiles, ARRAYSIZE(profiles), local, browsers[bi].path) ||
          !win_join_path(pattern, ARRAYSIZE(pattern), profiles, L"*")) {
        truncated = 1;
        continue;
      }
      HANDLE profiles_h = FindFirstFileW(pattern, &profile_fd);
      if (profiles_h == INVALID_HANDLE_VALUE) continue;
      do {
        if (!(profile_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || profile_fd.cFileName[0] == L'.') continue;
        wchar_t profile[MAX_PATH], ext_root[MAX_PATH];
        WIN32_FIND_DATAW ext_fd;
        if (!win_join_path(profile, ARRAYSIZE(profile), profiles, profile_fd.cFileName) ||
            !win_join_path(ext_root, ARRAYSIZE(ext_root), profile, L"Extensions") ||
            !win_join_path(pattern, ARRAYSIZE(pattern), ext_root, L"*")) {
          truncated = 1;
          continue;
        }
        HANDLE ext_h = FindFirstFileW(pattern, &ext_fd);
        if (ext_h == INVALID_HANDLE_VALUE) continue;
        do {
          if (!(ext_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || ext_fd.cFileName[0] == L'.') continue;
          if (emitted >= AS_INV_BROWSER_MAX) { capped = 1; break; }
          wchar_t path[MAX_PATH];
          if (!win_join_path(path, ARRAYSIZE(path), ext_root, ext_fd.cFileName)) { truncated = 1; continue; }
          if (emitted) fputc(',', f);
          fprintf(f, "{\"id\":"); inv_json_escape_wide(f, ext_fd.cFileName, &truncated);
          fprintf(f, ",\"browser\":"); inv_json_escape(f, browsers[bi].name);
          fprintf(f, ",\"profile\":"); inv_json_escape_wide(f, profile_fd.cFileName, &truncated);
          fprintf(f, ",\"path\":"); inv_json_escape_wide(f, path, &truncated);
          fprintf(f, ",\"enabled\":true}");
          emitted++;
        } while (FindNextFileW(ext_h, &ext_fd));
        FindClose(ext_h);
      } while (!capped && FindNextFileW(profiles_h, &profile_fd));
      FindClose(profiles_h);
    }
  }
  s->browser_extension_count = emitted;
  finish_win_bucket(f, ok, truncated || capped, 1);
}

static int win_reg_string(HKEY key, const wchar_t *name, wchar_t *out, DWORD bytes, int *truncated) {
  LONG rc = RegGetValueW(key, NULL, name, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND | RRF_ZEROONFAILURE,
                        NULL, out, &bytes);
  if (rc == ERROR_MORE_DATA) *truncated = 1;
  return rc == ERROR_SUCCESS && out[0] != L'\0';
}

static void emit_windows_software_key(FILE *f, HKEY root, const wchar_t *path, REGSAM view,
                                      int *emitted, int *truncated, int *opened) {
  HKEY uninstall = NULL;
  if (RegOpenKeyExW(root, path, 0, KEY_READ | view, &uninstall) != ERROR_SUCCESS) return;
  if (opened) *opened = 1;
  for (DWORD index = 0;; ++index) {
    wchar_t key_name[256];
    DWORD key_len = ARRAYSIZE(key_name);
    LONG rc = RegEnumKeyExW(uninstall, index, key_name, &key_len, NULL, NULL, NULL, NULL);
    if (rc == ERROR_MORE_DATA) { *truncated = 1; continue; }
    if (rc != ERROR_SUCCESS) break;
    HKEY app = NULL;
    if (RegOpenKeyExW(uninstall, key_name, 0, KEY_READ | view, &app) != ERROR_SUCCESS) continue;
    wchar_t name[512], version[256], publisher[256], location[768];
    if (!win_reg_string(app, L"DisplayName", name, sizeof(name), truncated)) { RegCloseKey(app); continue; }
    if (*emitted >= AS_INV_SOFTWARE_MAX) { *truncated = 1; RegCloseKey(app); break; }
    (void)win_reg_string(app, L"DisplayVersion", version, sizeof(version), truncated);
    (void)win_reg_string(app, L"Publisher", publisher, sizeof(publisher), truncated);
    (void)win_reg_string(app, L"InstallLocation", location, sizeof(location), truncated);
    if (*emitted) fputc(',', f);
    fprintf(f, "{\"id\":"); inv_json_escape_wide(f, key_name, truncated);
    fprintf(f, ",\"name\":"); inv_json_escape_wide(f, name, truncated);
    fprintf(f, ",\"version\":"); inv_json_escape_wide(f, version, truncated);
    fprintf(f, ",\"publisher\":"); inv_json_escape_wide(f, publisher, truncated);
    fprintf(f, ",\"installLocation\":"); inv_json_escape_wide(f, location, truncated);
    fprintf(f, "}");
    (*emitted)++;
    RegCloseKey(app);
  }
  RegCloseKey(uninstall);
}

static void emit_windows_installed_software(FILE *f, EdrAsurfInventorySummary *s) {
  const wchar_t *path = L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
  int emitted = 0, truncated = 0, opened = 0;
  fprintf(f, "\"installedSoftware\":{\"items\":[");
  emit_windows_software_key(f, HKEY_LOCAL_MACHINE, path, KEY_WOW64_64KEY, &emitted, &truncated, &opened);
  emit_windows_software_key(f, HKEY_LOCAL_MACHINE, path, KEY_WOW64_32KEY, &emitted, &truncated, &opened);
  emit_windows_software_key(f, HKEY_CURRENT_USER, path, 0, &emitted, &truncated, &opened);
  s->installed_software_count = emitted;
  finish_win_bucket(f, opened, truncated, 0);
}

#else
#include "attack_surface_inventory_linux_assets.inc"

#include "attack_surface_inventory_linux_system.inc"


#endif

void edr_asurf_inventory_write_json(FILE *f, const EdrConfig *cfg, int listeners_only, EdrAsurfInventorySummary *summary) {
  EdrAsurfInventorySummary zero;
  if (!summary) summary = &zero;
  memset(summary, 0, sizeof(*summary));
  if (listeners_only) {
    fprintf(f, "\"services\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"scheduledTasks\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"startupItems\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"localAccounts\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"localGroups\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"shares\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"browserExtensions\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
    fprintf(f, "\"installedSoftware\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"}");
    return;
  }
#ifdef _WIN32
  if (!cfg || cfg->attack_surface.services_enabled) { emit_windows_services(f, summary); emit_windows_tasks(f, summary); emit_windows_startup(f, summary); }
  else fprintf(f, "\"services\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"scheduledTasks\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"startupItems\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.local_admins_enabled) emit_windows_accounts_groups(f, summary);
  else fprintf(f, "\"localAccounts\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"localGroups\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.shares_enabled) emit_windows_shares(f, summary);
  else fprintf(f, "\"shares\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.browser_enabled) emit_windows_browser_extensions(f, summary);
  else fprintf(f, "\"browserExtensions\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.software_enabled) emit_windows_installed_software(f, summary);
  else fprintf(f, "\"installedSoftware\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"}");
#else
  if (!cfg || cfg->attack_surface.services_enabled) { emit_linux_services(f, summary); emit_linux_cron_tasks(f, summary); emit_linux_startup(f, summary); }
  else fprintf(f, "\"services\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"scheduledTasks\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"startupItems\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.local_admins_enabled) emit_linux_accounts_groups(f, summary);
  else fprintf(f, "\"localAccounts\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},\"localGroups\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (!cfg || cfg->attack_surface.shares_enabled) emit_linux_shares(f, summary);
  else fprintf(f, "\"shares\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  if (cfg && !cfg->attack_surface.browser_enabled)
    fprintf(f, "\"browserExtensions\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"},");
  else emit_linux_browser_extensions(f, summary);
  if (cfg && !cfg->attack_surface.software_enabled)
    fprintf(f, "\"installedSoftware\":{\"items\":[],\"truncated\":false,\"collectionStatus\":\"disabled\"}");
  else emit_linux_installed_software(f, summary);
#endif
}
