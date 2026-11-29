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
#include <windows.h>
#include <lm.h>
#include <winsvc.h>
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

static void trim_line(char *s) {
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
  default: return "unknown";
  }
}

static int win_service_path(SC_HANDLE scm, const char *name, char *path, size_t cap, char *acct, size_t acap,
                            DWORD *start_type) {
  SC_HANDLE svc;
  DWORD need = 0;
  QUERY_SERVICE_CONFIGA *cfg;
  path[0] = 0;
  acct[0] = 0;
  if (start_type) *start_type = 0;
  svc = OpenServiceA(scm, name, SERVICE_QUERY_CONFIG);
  if (!svc) return -1;
  (void)QueryServiceConfigA(svc, NULL, 0, &need);
  if (need == 0) {
    CloseServiceHandle(svc);
    return -1;
  }
  cfg = (QUERY_SERVICE_CONFIGA *)malloc(need);
  if (!cfg) {
    CloseServiceHandle(svc);
    return -1;
  }
  if (QueryServiceConfigA(svc, cfg, need, &need)) {
    snprintf(path, cap, "%s", cfg->lpBinaryPathName ? cfg->lpBinaryPathName : "");
    snprintf(acct, acap, "%s", cfg->lpServiceStartName ? cfg->lpServiceStartName : "");
    if (start_type) *start_type = cfg->dwStartType;
  }
  free(cfg);
  CloseServiceHandle(svc);
  return path[0] ? 0 : -1;
}

static void emit_windows_services(FILE *f, EdrAsurfInventorySummary *s) {
  SC_HANDLE scm = OpenSCManagerA(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
  DWORD need = 0, count = 0, resume = 0;
  ENUM_SERVICE_STATUS_PROCESSA *rows = NULL;
  int emitted = 0, truncated = 0;
  fprintf(f, "\"services\":{\"items\":[");
  if (scm) {
    (void)EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, NULL, 0, &need, &count,
                                &resume, NULL);
    rows = (ENUM_SERVICE_STATUS_PROCESSA *)malloc(need ? need : 1u);
    resume = 0;
    if (rows && EnumServicesStatusExA(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, (LPBYTE)rows,
                                      need, &need, &count, &resume, NULL)) {
      for (DWORD i = 0; i < count; i++) {
        char path[768], acct[256];
        DWORD st = 0;
        int risk = 0;
        if (emitted >= AS_INV_SERVICES_MAX) { truncated = 1; break; }
        (void)win_service_path(scm, rows[i].lpServiceName, path, sizeof(path), acct, sizeof(acct), &st);
        risk = path_risk_level(path);
        if (st == SERVICE_AUTO_START) s->auto_start_service_count++;
        if (emitted) fputc(',', f);
        fprintf(f, "{\"id\":"); inv_json_escape(f, rows[i].lpServiceName);
        fprintf(f, ",\"name\":"); inv_json_escape(f, rows[i].lpServiceName);
        fprintf(f, ",\"displayName\":"); inv_json_escape(f, rows[i].lpDisplayName ? rows[i].lpDisplayName : "");
        fprintf(f, ",\"state\":"); inv_json_escape(f, svc_state_text(rows[i].ServiceStatusProcess.dwCurrentState));
        fprintf(f, ",\"startType\":"); inv_json_escape(f, svc_start_type_text(st));
        fprintf(f, ",\"account\":"); inv_json_escape(f, acct);
        fprintf(f, ",\"binaryPath\":"); inv_json_escape(f, path);
        fprintf(f, ",\"pid\":%lu", (unsigned long)rows[i].ServiceStatusProcess.dwProcessId);
        fprintf(f, ",\"riskLevel\":%d,\"riskReason\":", risk); inv_json_escape(f, risk_reason_for_path(path));
        fprintf(f, "}");
        emitted++;
      }
    }
    free(rows);
    CloseServiceHandle(scm);
  }
  s->service_count = emitted;
  fprintf(f, "],\"truncated\":%s},", truncated ? "true" : "false");
}

static void emit_windows_startup(FILE *f, EdrAsurfInventorySummary *s) {
  HKEY roots[2] = {HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER};
  const char *root_names[2] = {"HKLM", "HKCU"};
  const char *subkeys[2] = {"Software\\Microsoft\\Windows\\CurrentVersion\\Run",
                            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"};
  int emitted = 0, truncated = 0;
  fprintf(f, "\"startupItems\":{\"items\":[");
  for (int r = 0; r < 2; r++) {
    for (int k = 0; k < 2; k++) {
      HKEY h = NULL;
      if (RegOpenKeyExA(roots[r], subkeys[k], 0, KEY_READ, &h) != ERROR_SUCCESS) continue;
      for (DWORD idx = 0;; idx++) {
        char name[256], val[1024];
        DWORD ncap = sizeof(name), vcap = sizeof(val), type = 0;
        LONG rr;
        if (emitted >= AS_INV_STARTUP_MAX) { truncated = 1; break; }
        rr = RegEnumValueA(h, idx, name, &ncap, NULL, &type, (LPBYTE)val, &vcap);
        if (rr != ERROR_SUCCESS) break;
        if (type != REG_SZ && type != REG_EXPAND_SZ) continue;
        val[sizeof(val) - 1] = 0;
        int risk = path_risk_level(val);
        if (risk > 0) s->persistence_finding_count++;
        if (emitted) fputc(',', f);
        fprintf(f, "{\"id\":"); inv_json_escape(f, name);
        fprintf(f, ",\"source\":");
        char src[256]; snprintf(src, sizeof(src), "%s\\%s", root_names[r], subkeys[k]); inv_json_escape(f, src);
        fprintf(f, ",\"name\":"); inv_json_escape(f, name);
        fprintf(f, ",\"command\":"); inv_json_escape(f, val);
        fprintf(f, ",\"enabled\":true,\"riskLevel\":%d,\"riskReason\":", risk); inv_json_escape(f, risk_reason_for_path(val));
        fprintf(f, "}");
        emitted++;
      }
      RegCloseKey(h);
      if (truncated) break;
    }
  }
  s->startup_item_count = emitted;
  fprintf(f, "],\"truncated\":%s},", truncated ? "true" : "false");
}

static void emit_windows_tasks(FILE *f, EdrAsurfInventorySummary *s) {
  char root[MAX_PATH];
  WIN32_FIND_DATAA fd;
  HANDLE h;
  int emitted = 0, truncated = 0;
  snprintf(root, sizeof(root), "%s\\System32\\Tasks\\*", getenv("WINDIR") ? getenv("WINDIR") : "C:\\Windows");
  fprintf(f, "\"scheduledTasks\":{\"items\":[");
  h = FindFirstFileA(root, &fd);
  if (h != INVALID_HANDLE_VALUE) {
    do {
      if (fd.cFileName[0] == '.') continue;
      if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
      if (emitted >= AS_INV_TASKS_MAX) { truncated = 1; break; }
      if (emitted) fputc(',', f);
      fprintf(f, "{\"id\":"); inv_json_escape(f, fd.cFileName);
      fprintf(f, ",\"path\":");
      char p[MAX_PATH]; snprintf(p, sizeof(p), "%s\\System32\\Tasks\\%s", getenv("WINDIR") ? getenv("WINDIR") : "C:\\Windows", fd.cFileName);
      inv_json_escape(f, p);
      fprintf(f, ",\"name\":"); inv_json_escape(f, fd.cFileName);
      fprintf(f, ",\"enabled\":true,\"principal\":\"\",\"triggers\":[\"task-scheduler\"],\"actions\":[],\"riskLevel\":1,\"riskReason\":\"Scheduled task definition present\"}");
      emitted++;
    } while (FindNextFileA(h, &fd));
    FindClose(h);
  }
  s->scheduled_task_count = emitted;
  s->enabled_scheduled_task_count = emitted;
  fprintf(f, "],\"truncated\":%s},", truncated ? "true" : "false");
}

static void wstr_to_utf8(const wchar_t *w, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = 0;
  if (!w) return;
  WideCharToMultiByte(CP_UTF8, 0, w, -1, out, (int)cap, NULL, NULL);
  out[cap - 1u] = 0;
}

static void emit_windows_accounts_groups(FILE *f, EdrAsurfInventorySummary *s) {
  DWORD level = 1, pref = MAX_PREFERRED_LENGTH, entries = 0, total = 0, user_resume = 0;
  LPUSER_INFO_1 users = NULL;
  int emitted = 0, trunc = 0;
  fprintf(f, "\"localAccounts\":{\"items\":[");
  if (NetUserEnum(NULL, level, FILTER_NORMAL_ACCOUNT, (LPBYTE *)&users, pref, &entries, &total,
                  &user_resume) == NERR_Success && users) {
    for (DWORD i = 0; i < entries; i++) {
      char name[256];
      int disabled = (users[i].usri1_flags & UF_ACCOUNTDISABLE) != 0;
      int priv = users[i].usri1_priv == USER_PRIV_ADMIN;
      if (emitted >= AS_INV_ACCOUNTS_MAX) { trunc = 1; break; }
      wstr_to_utf8(users[i].usri1_name, name, sizeof(name));
      if (priv) s->privileged_account_count++;
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape(f, name);
      fprintf(f, ",\"sid\":\"\",\"enabled\":%s,\"privileged\":%s,\"groups\":[],\"riskLevel\":%d,\"riskReason\":", disabled ? "false" : "true", priv ? "true" : "false", priv ? 3 : 0);
      inv_json_escape(f, priv ? "Local administrator account" : "");
      fprintf(f, "}");
      emitted++;
    }
    NetApiBufferFree(users);
  }
  fprintf(f, "],\"truncated\":%s},", trunc ? "true" : "false");

  LOCALGROUP_INFO_0 *groups = NULL;
  DWORD_PTR group_resume = 0;
  entries = total = 0;
  emitted = 0; trunc = 0;
  fprintf(f, "\"localGroups\":{\"items\":[");
  if (NetLocalGroupEnum(NULL, 0, (LPBYTE *)&groups, pref, &entries, &total,
                        &group_resume) == NERR_Success && groups) {
    for (DWORD i = 0; i < entries; i++) {
      char name[256];
      int priv;
      if (emitted >= AS_INV_GROUPS_MAX) { trunc = 1; break; }
      wstr_to_utf8(groups[i].lgrpi0_name, name, sizeof(name));
      priv = contains_ci(name, "Administrators") || contains_ci(name, "Remote Desktop") || contains_ci(name, "Backup Operators");
      if (priv) s->admin_group_member_count++;
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape(f, name);
      fprintf(f, ",\"sid\":\"\",\"memberCount\":0,\"members\":[],\"privileged\":%s,\"riskLevel\":%d,\"riskReason\":", priv ? "true" : "false", priv ? 2 : 0);
      inv_json_escape(f, priv ? "Privileged local group" : "");
      fprintf(f, "}");
      emitted++;
    }
    NetApiBufferFree(groups);
  }
  fprintf(f, "],\"truncated\":%s},", trunc ? "true" : "false");
}

static void emit_windows_shares(FILE *f, EdrAsurfInventorySummary *s) {
  SHARE_INFO_1 *shares = NULL;
  DWORD entries = 0, total = 0, resume = 0, pref = MAX_PREFERRED_LENGTH;
  int emitted = 0, trunc = 0;
  fprintf(f, "\"shares\":{\"items\":[");
  if (NetShareEnum(NULL, 1, (LPBYTE *)&shares, pref, &entries, &total, &resume) == NERR_Success && shares) {
    for (DWORD i = 0; i < entries; i++) {
      char name[256], remark[512];
      int admin;
      if (emitted >= AS_INV_SHARES_MAX) { trunc = 1; break; }
      wstr_to_utf8(shares[i].shi1_netname, name, sizeof(name));
      wstr_to_utf8(shares[i].shi1_remark, remark, sizeof(remark));
      admin = name[0] && name[strlen(name) - 1] == '$';
      if (emitted) fputc(',', f);
      fprintf(f, "{\"name\":"); inv_json_escape(f, name);
      fprintf(f, ",\"path\":\"\",\"type\":\"smb\",\"remark\":"); inv_json_escape(f, remark);
      fprintf(f, ",\"adminShare\":%s,\"riskLevel\":%d,\"riskReason\":", admin ? "true" : "false", admin ? 0 : 1);
      inv_json_escape(f, admin ? "" : "Non-admin SMB share present; review ACLs and write access");
      fprintf(f, "}");
      if (!admin) s->risky_share_count++;
      emitted++;
    }
    NetApiBufferFree(shares);
  }
  s->share_count = emitted;
  fprintf(f, "],\"truncated\":%s},", trunc ? "true" : "false");
}

static void emit_windows_browser_extensions(FILE *f, EdrAsurfInventorySummary *s) {
  const char *local = getenv("LOCALAPPDATA");
  const char *browsers[][2] = {{"chrome", "Google\\Chrome\\User Data"}, {"edge", "Microsoft\\Edge\\User Data"}};
  int emitted = 0, truncated = 0;
  fprintf(f, "\"browserExtensions\":{\"items\":[");
  if (local && local[0]) {
    for (size_t bi = 0; bi < sizeof(browsers) / sizeof(browsers[0]) && !truncated; ++bi) {
      char profiles[MAX_PATH], pattern[MAX_PATH];
      WIN32_FIND_DATAA profile_fd;
      snprintf(profiles, sizeof(profiles), "%s\\%s", local, browsers[bi][1]);
      snprintf(pattern, sizeof(pattern), "%s\\*", profiles);
      HANDLE profiles_h = FindFirstFileA(pattern, &profile_fd);
      if (profiles_h == INVALID_HANDLE_VALUE) continue;
      do {
        if (!(profile_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || profile_fd.cFileName[0] == '.') continue;
        char ext_root[MAX_PATH], ext_pattern[MAX_PATH];
        WIN32_FIND_DATAA ext_fd;
        snprintf(ext_root, sizeof(ext_root), "%s\\%s\\Extensions", profiles, profile_fd.cFileName);
        snprintf(ext_pattern, sizeof(ext_pattern), "%s\\*", ext_root);
        HANDLE ext_h = FindFirstFileA(ext_pattern, &ext_fd);
        if (ext_h == INVALID_HANDLE_VALUE) continue;
        do {
          if (!(ext_fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || ext_fd.cFileName[0] == '.') continue;
          if (emitted >= AS_INV_BROWSER_MAX) { truncated = 1; break; }
          if (emitted) fputc(',', f);
          char path[MAX_PATH];
          snprintf(path, sizeof(path), "%s\\%s", ext_root, ext_fd.cFileName);
          fprintf(f, "{\"id\":"); inv_json_escape(f, ext_fd.cFileName);
          fprintf(f, ",\"browser\":"); inv_json_escape(f, browsers[bi][0]);
          fprintf(f, ",\"profile\":"); inv_json_escape(f, profile_fd.cFileName);
          fprintf(f, ",\"path\":"); inv_json_escape(f, path);
          fprintf(f, ",\"enabled\":true}");
          emitted++;
        } while (FindNextFileA(ext_h, &ext_fd));
        FindClose(ext_h);
      } while (FindNextFileA(profiles_h, &profile_fd) && !truncated);
      FindClose(profiles_h);
    }
  }
  s->browser_extension_count = emitted;
  fprintf(f, "],\"truncated\":%s},", truncated ? "true" : "false");
}

static int win_reg_string(HKEY key, const char *name, char *out, size_t cap) {
  DWORD type = 0, bytes = (DWORD)cap;
  if (!out || cap == 0u) return 0;
  out[0] = 0;
  if (RegQueryValueExA(key, name, NULL, &type, (LPBYTE)out, &bytes) != ERROR_SUCCESS ||
      (type != REG_SZ && type != REG_EXPAND_SZ)) return 0;
  out[cap - 1u] = 0;
  return out[0] != 0;
}

static void emit_windows_software_key(FILE *f, HKEY root, const char *path, REGSAM view,
                                      int *emitted, int *truncated) {
  HKEY uninstall = NULL;
  if (RegOpenKeyExA(root, path, 0, KEY_READ | view, &uninstall) != ERROR_SUCCESS) return;
  for (DWORD index = 0; !*truncated; ++index) {
    char key_name[256];
    DWORD key_len = sizeof(key_name);
    if (RegEnumKeyExA(uninstall, index, key_name, &key_len, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
    HKEY app = NULL;
    if (RegOpenKeyExA(uninstall, key_name, 0, KEY_READ | view, &app) != ERROR_SUCCESS) continue;
    char name[512], version[256], publisher[256], location[768];
    if (!win_reg_string(app, "DisplayName", name, sizeof(name))) { RegCloseKey(app); continue; }
    (void)win_reg_string(app, "DisplayVersion", version, sizeof(version));
    (void)win_reg_string(app, "Publisher", publisher, sizeof(publisher));
    (void)win_reg_string(app, "InstallLocation", location, sizeof(location));
    if (*emitted >= AS_INV_SOFTWARE_MAX) { *truncated = 1; RegCloseKey(app); break; }
    if (*emitted) fputc(',', f);
    fprintf(f, "{\"id\":"); inv_json_escape(f, key_name);
    fprintf(f, ",\"name\":"); inv_json_escape(f, name);
    fprintf(f, ",\"version\":"); inv_json_escape(f, version);
    fprintf(f, ",\"publisher\":"); inv_json_escape(f, publisher);
    fprintf(f, ",\"installLocation\":"); inv_json_escape(f, location);
    fprintf(f, "}");
    (*emitted)++;
    RegCloseKey(app);
  }
  RegCloseKey(uninstall);
}

static void emit_windows_installed_software(FILE *f, EdrAsurfInventorySummary *s) {
  const char *path = "Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall";
  int emitted = 0, truncated = 0;
  fprintf(f, "\"installedSoftware\":{\"items\":[");
  emit_windows_software_key(f, HKEY_LOCAL_MACHINE, path, KEY_WOW64_64KEY, &emitted, &truncated);
  emit_windows_software_key(f, HKEY_LOCAL_MACHINE, path, KEY_WOW64_32KEY, &emitted, &truncated);
  emit_windows_software_key(f, HKEY_CURRENT_USER, path, 0, &emitted, &truncated);
  s->installed_software_count = emitted;
  fprintf(f, "],\"truncated\":%s}", truncated ? "true" : "false");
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
