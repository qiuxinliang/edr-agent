/* §19.3.3 P1：securityPolicy 采集（Windows：netsh/注册表/PowerShell；Linux：iptables/ufw/proc） */

#include "edr/security_policy_collect.h"

#include "edr/config.h"
#include "edr/windows_spawn_lock.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <winreg.h>
#else
#include <sys/wait.h>
#include <unistd.h>
#endif

static void json_escape_str_fp(FILE *f, const char *s) {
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

#if defined(_WIN32) || defined(__linux__)
static void trim_crlf(char *s) {
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == '\n' || s[n - 1] == '\r' || s[n - 1] == ' ' || s[n - 1] == '\t')) {
    s[--n] = 0;
  }
}
#endif

static void snap_clear(EdrSecurityPolicySnap *o) {
  memset(o, 0, sizeof(*o));
  snprintf(o->sp_default_inbound, sizeof(o->sp_default_inbound), "%s", "UNKNOWN");
  snprintf(o->sp_default_outbound, sizeof(o->sp_default_outbound), "%s", "UNKNOWN");
}

#ifdef _WIN32

static int reg_dword_wow64(HKEY root, const char *subkey, const char *name, DWORD *out) {
  HKEY h = NULL;
  if (RegOpenKeyExA(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &h) != ERROR_SUCCESS) {
    return -1;
  }
  DWORD type = 0;
  DWORD data = 0;
  DWORD sz = sizeof(data);
  LONG e = RegQueryValueExA(h, name, NULL, &type, (LPBYTE)&data, &sz);
  RegCloseKey(h);
  if (e != ERROR_SUCCESS || type != REG_DWORD) {
    return -1;
  }
  *out = data;
  return 0;
}

static void map_fw_policy_tokens(const char *pol, char *in_out, size_t in_cap, char *out_out, size_t out_cap) {
  snprintf(in_out, in_cap, "%s", "UNKNOWN");
  snprintf(out_out, out_cap, "%s", "UNKNOWN");
  if (!pol || !pol[0]) {
    return;
  }
  char buf[160];
  snprintf(buf, sizeof(buf), "%s", pol);
  trim_crlf(buf);
  char *inb = strstr(buf, "BlockInbound");
  char *ina = strstr(buf, "AllowInbound");
  char *outb = strstr(buf, "BlockOutbound");
  char *outa = strstr(buf, "AllowOutbound");
  if (inb) {
    snprintf(in_out, in_cap, "%s", "BLOCK");
  } else if (ina) {
    snprintf(in_out, in_cap, "%s", "ALLOW");
  }
  if (outb) {
    snprintf(out_out, out_cap, "%s", "BLOCK");
  } else if (outa) {
    snprintf(out_out, out_cap, "%s", "ALLOW");
  }
}

static int parse_netsh_state(const char *line, int *on_out) {
  const char *p = strstr(line, "State");
  if (!p) {
    return -1;
  }
  p += 5;
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  if (p[0] == 'O' && p[1] == 'N' && (p[2] == 0 || p[2] == '\r' || isspace((unsigned char)p[2]))) {
    *on_out = 1;
    return 0;
  }
  if (p[0] == 'O' && p[1] == 'F' && p[2] == 'F') {
    *on_out = 0;
    return 0;
  }
  return -1;
}

static int parse_netsh_fw_policy(const char *line, char *inb, size_t in_cap, char *outb, size_t out_cap) {
  const char *p = strstr(line, "Firewall Policy");
  if (!p) {
    return -1;
  }
  p += (int)strlen("Firewall Policy");
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  char val[128];
  snprintf(val, sizeof(val), "%s", p);
  trim_crlf(val);
  map_fw_policy_tokens(val, inb, in_cap, outb, out_cap);
  return 0;
}

static int run_command_capture_timeout(const char *cmdline, char *out, size_t cap,
                                       int first_line_only, DWORD timeout_ms) {
  if (!cmdline || !cmdline[0] || !out || cap < 2u || timeout_ms == 0u) return -1;
  out[0] = 0;
  SECURITY_ATTRIBUTES sa;
  memset(&sa, 0, sizeof(sa));
  sa.nLength = sizeof(sa);
  sa.bInheritHandle = TRUE;
  HANDLE rd = NULL, wr = NULL;
  EdrWindowsSpawnLock spawn_lock = { 0 };
  if (!edr_windows_spawn_lock_acquire(&spawn_lock) ||
      !CreatePipe(&rd, &wr, &sa, 0) ||
      !SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0)) {
    edr_windows_spawn_lock_release(&spawn_lock);
    if (wr) CloseHandle(wr);
    if (rd) CloseHandle(rd);
    return -1;
  }
  STARTUPINFOA si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof(si));
  memset(&pi, 0, sizeof(pi));
  si.cb = sizeof(si);
  si.dwFlags = STARTF_USESTDHANDLES;
  si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
  si.hStdOutput = wr;
  si.hStdError = wr;
  char cmd[8192];
  snprintf(cmd, sizeof(cmd), "%s", cmdline);
  HANDLE job = CreateJobObjectA(NULL, NULL);
  if (job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    memset(&limits, 0, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &limits, sizeof(limits))) {
      CloseHandle(job);
      job = NULL;
    }
  }
  BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE,
                           CREATE_NO_WINDOW | CREATE_SUSPENDED,
                           NULL, NULL, &si, &pi);
  if (ok && !SetHandleInformation(wr, HANDLE_FLAG_INHERIT, 0)) {
    TerminateProcess(pi.hProcess, ERROR_CANCELLED);
    ok = FALSE;
  }
  edr_windows_spawn_lock_release(&spawn_lock);
  CloseHandle(wr);
  if (!ok) {
    CloseHandle(rd);
    if (job) CloseHandle(job);
    return -1;
  }
  if (job && !AssignProcessToJobObject(job, pi.hProcess)) {
    CloseHandle(job);
    job = NULL;
  }
  ResumeThread(pi.hThread);

  ULONGLONG started = GetTickCount64();
  size_t off = 0u;
  int capture_done = 0;
  int timed_out = 0;
  for (;;) {
    DWORD available = 0u;
    BOOL peek_ok = PeekNamedPipe(rd, NULL, 0, NULL, &available, NULL);
    if (peek_ok && available > 0u) {
      char tmp[512];
      DWORD want = available < sizeof(tmp) ? available : (DWORD)sizeof(tmp);
      DWORD got = 0u;
      if (ReadFile(rd, tmp, want, &got, NULL) && got > 0u) {
        for (DWORD i = 0; i < got; i++) {
          if (!capture_done && off + 1u < cap) out[off++] = tmp[i];
          if (first_line_only && tmp[i] == '\n') capture_done = 1;
          if (off + 1u >= cap) capture_done = 1;
        }
      }
      continue;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 0u);
    if (wait == WAIT_OBJECT_0) {
      if (!peek_ok || available == 0u) break;
    } else if (wait == WAIT_FAILED) {
      break;
    }
    if (GetTickCount64() - started >= timeout_ms) {
      timed_out = 1;
      if (job) TerminateJobObject(job, 124u);
      else TerminateProcess(pi.hProcess, 124u);
      (void)WaitForSingleObject(pi.hProcess, 5000u);
      break;
    }
    Sleep(10u);
  }
  out[off] = 0;
  DWORD exit_code = 1u;
  (void)GetExitCodeProcess(pi.hProcess, &exit_code);
  CloseHandle(rd);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  if (job) CloseHandle(job);
  if (timed_out) return -2;
  return off > 0u && exit_code == 0u ? 0 : -1;
}

static int run_command_capture_all(const char *cmdline, char *out, size_t cap) {
  return run_command_capture_timeout(cmdline, out, cap, 0, 15000u);
}

static int configured_high_risk_port(const EdrConfig *cfg, int port) {
  static const uint16_t fallback[] = {23, 445, 3389, 6379, 27017, 1433, 3306};
  const uint16_t *ports = fallback;
  size_t count = sizeof(fallback) / sizeof(fallback[0]);
  if (cfg && cfg->attack_surface.high_risk_immediate_ports &&
      cfg->attack_surface.high_risk_immediate_ports_count > 0u) {
    ports = cfg->attack_surface.high_risk_immediate_ports;
    count = cfg->attack_surface.high_risk_immediate_ports_count;
  }
  for (size_t i = 0; i < count; i++) {
    if ((int)ports[i] == port) return 1;
  }
  return 0;
}

static void collect_win_firewall_rule_summary(const EdrConfig *cfg,
                                              EdrSecurityPolicySnap *o) {
  static const uint16_t fallback[] = {23, 445, 3389, 6379, 27017, 1433, 3306};
  const uint16_t *ports = fallback;
  size_t port_count = sizeof(fallback) / sizeof(fallback[0]);
  if (cfg && cfg->attack_surface.high_risk_immediate_ports &&
      cfg->attack_surface.high_risk_immediate_ports_count > 0u) {
    ports = cfg->attack_surface.high_risk_immediate_ports;
    port_count = cfg->attack_surface.high_risk_immediate_ports_count;
  }
  if (port_count > 16u) port_count = 16u;
  char port_list[192];
  size_t used = 0u;
  port_list[0] = '\0';
  for (size_t i = 0; i < port_count; i++) {
    int n = snprintf(port_list + used, sizeof(port_list) - used, "%s%u",
                     used ? "," : "", (unsigned)ports[i]);
    if (n <= 0 || (size_t)n >= sizeof(port_list) - used) break;
    used += (size_t)n;
  }

  char cmd[8192];
  snprintf(
      cmd, sizeof(cmd),
      "powershell.exe -NoProfile -NoLogo -NonInteractive -Command \""
      /* Stop recording this short-lived inventory helper's JIT profile before
       * loading modules. This reduces its cache writes without filtering events. */
      "$ErrorActionPreference='Stop';[System.Runtime.ProfileOptimization]::StartProfile($null);"
      "$wanted=@(%s);"
      "$all=@(Get-NetFirewallRule -PolicyStore ActiveStore -ErrorAction Stop);"
      "$enabled=@($all|Where-Object {$_.Enabled -eq $true});"
      "$ia=@($enabled|Where-Object {$_.Direction -eq 'Inbound' -and $_.Action -eq 'Allow'});"
      "$ib=@($enabled|Where-Object {$_.Direction -eq 'Inbound' -and $_.Action -eq 'Block'});"
      "$oa=@($enabled|Where-Object {$_.Direction -eq 'Outbound' -and $_.Action -eq 'Allow'});"
      "$ob=@($enabled|Where-Object {$_.Direction -eq 'Outbound' -and $_.Action -eq 'Block'});"
      "$hp=@($ia|ForEach-Object {Get-NetFirewallPortFilter -AssociatedNetFirewallRule $_ "
      "-ErrorAction SilentlyContinue}|"
      "ForEach-Object {$_.LocalPort}|Where-Object {$_ -match '^[0-9]+$' -and "
      "$wanted -contains [int]$_}|Sort-Object -Unique);"
      "Write-Output ('IA='+$ia.Count);Write-Output ('IB='+$ib.Count);"
      "Write-Output ('OA='+$oa.Count);Write-Output ('OB='+$ob.Count);"
      "Write-Output ('HP='+($hp -join ','));"
      "try {if (Confirm-SecureBootUEFI) {Write-Output 'SB=1'} "
      "else {Write-Output 'SB=0'}} catch {Write-Output 'SB=x'}\"",
      port_list);
  char output[4096];
  if (run_command_capture_timeout(cmd, output, sizeof(output), 0, 25000u) != 0) return;
  int ia = -1, ib = -1, oa = -1, ob = -1;
  char *context = NULL;
  for (char *line = strtok_s(output, "\r\n", &context); line;
       line = strtok_s(NULL, "\r\n", &context)) {
    trim_crlf(line);
    if (sscanf(line, "IA=%d", &ia) == 1) continue;
    if (sscanf(line, "IB=%d", &ib) == 1) continue;
    if (sscanf(line, "OA=%d", &oa) == 1) continue;
    if (sscanf(line, "OB=%d", &ob) == 1) continue;
    if (strncmp(line, "SB=", 3u) == 0 && (line[3] == '0' || line[3] == '1')) {
      o->os_secure_boot_known = 1;
      o->os_secure_boot = line[3] == '1';
      continue;
    }
    if (strncmp(line, "HP=", 3u) == 0) {
      char *port_context = NULL;
      for (char *item = strtok_s(line + 3, ",", &port_context); item;
           item = strtok_s(NULL, ",", &port_context)) {
        int port = (int)strtol(item, NULL, 10);
        if (!configured_high_risk_port(cfg, port) ||
            o->sp_hr_allow_ports_count >= 16) continue;
        snprintf(o->sp_hr_allow_ports[o->sp_hr_allow_ports_count],
                 sizeof(o->sp_hr_allow_ports[0]), "%d/tcp", port);
        o->sp_hr_allow_ports_count++;
      }
    }
  }
  if (ia >= 0) { o->sp_in_allow_known = 1; o->sp_in_allow = (uint32_t)ia; }
  if (ib >= 0) { o->sp_in_block_known = 1; o->sp_in_block = (uint32_t)ib; }
  if (oa >= 0) { o->sp_out_allow_known = 1; o->sp_out_allow = (uint32_t)oa; }
  if (ob >= 0) { o->sp_out_block_known = 1; o->sp_out_block = (uint32_t)ob; }
  if (ia >= 0 && ib >= 0 && oa >= 0 && ob >= 0) {
    o->top_rule_count_known = 1;
    o->top_rule_count = ia + ib + oa + ob;
  }
}

static void collect_win_firewall(const EdrConfig *cfg, EdrSecurityPolicySnap *o) {
  int d_on = 0, p_on = 0, u_on = 0;
  int d_ok = 0, p_ok = 0, u_ok = 0;
  char d_in[24], d_out[24], pr_in[24], pr_out[24], pub_in[24], pub_out[24];
  snprintf(d_in, sizeof(d_in), "%s", "UNKNOWN");
  snprintf(d_out, sizeof(d_out), "%s", "UNKNOWN");
  snprintf(pr_in, sizeof(pr_in), "%s", "UNKNOWN");
  snprintf(pr_out, sizeof(pr_out), "%s", "UNKNOWN");
  snprintf(pub_in, sizeof(pub_in), "%s", "UNKNOWN");
  snprintf(pub_out, sizeof(pub_out), "%s", "UNKNOWN");

  char dump[16384];
  if (run_command_capture_all("netsh advfirewall show allprofiles", dump, sizeof(dump)) != 0) {
    collect_win_firewall_rule_summary(cfg, o);
    return;
  }
  char *save = NULL;
  char *line = strtok_s(dump, "\n", &save);
  enum { SEC_NONE, SEC_DOMAIN, SEC_PRIVATE, SEC_PUBLIC } sec = SEC_NONE;
  while (line) {
    trim_crlf(line);
    if (strncmp(line, "Domain Profile", 14) == 0) {
      sec = SEC_DOMAIN;
      line = strtok_s(NULL, "\n", &save);
      continue;
    }
    if (strncmp(line, "Private Profile", 15) == 0) {
      sec = SEC_PRIVATE;
      line = strtok_s(NULL, "\n", &save);
      continue;
    }
    if (strncmp(line, "Public Profile", 14) == 0) {
      sec = SEC_PUBLIC;
      line = strtok_s(NULL, "\n", &save);
      continue;
    }
    if (strstr(line, "----")) {
      line = strtok_s(NULL, "\n", &save);
      continue;
    }
    int st = 0;
    if (parse_netsh_state(line, &st) == 0) {
      if (sec == SEC_DOMAIN) {
        d_on = st;
        d_ok = 1;
      } else if (sec == SEC_PRIVATE) {
        p_on = st;
        p_ok = 1;
      } else if (sec == SEC_PUBLIC) {
        u_on = st;
        u_ok = 1;
      }
      line = strtok_s(NULL, "\n", &save);
      continue;
    }
    if (strstr(line, "Firewall Policy")) {
      if (sec == SEC_DOMAIN) {
        parse_netsh_fw_policy(line, d_in, sizeof(d_in), d_out, sizeof(d_out));
      } else if (sec == SEC_PRIVATE) {
        parse_netsh_fw_policy(line, pr_in, sizeof(pr_in), pr_out, sizeof(pr_out));
      } else if (sec == SEC_PUBLIC) {
        parse_netsh_fw_policy(line, pub_in, sizeof(pub_in), pub_out, sizeof(pub_out));
      }
    }
    line = strtok_s(NULL, "\n", &save);
  }

  if (d_ok || p_ok || u_ok) {
    o->top_fw_enabled_known = 1;
    o->sp_fw_enabled_known = 1;
    o->top_fw_enabled = (d_ok && d_on) || (p_ok && p_on) || (u_ok && u_on);
    o->sp_fw_enabled = o->top_fw_enabled;
    snprintf(o->top_fw_profile, sizeof(o->top_fw_profile), "domain=%s,private=%s,public=%s",
             d_ok ? (d_on ? "ON" : "OFF") : "?",
             p_ok ? (p_on ? "ON" : "OFF") : "?",
             u_ok ? (u_on ? "ON" : "OFF") : "?");
    /* 工作站优先 Private 的默认策略作为细摘要 */
    snprintf(o->sp_default_inbound, sizeof(o->sp_default_inbound), "%s", pr_in);
    snprintf(o->sp_default_outbound, sizeof(o->sp_default_outbound), "%s", pr_out);
    if (strcmp(pr_in, "UNKNOWN") == 0 && d_ok) {
      snprintf(o->sp_default_inbound, sizeof(o->sp_default_inbound), "%s", d_in);
      snprintf(o->sp_default_outbound, sizeof(o->sp_default_outbound), "%s", d_out);
    }
  }

  collect_win_firewall_rule_summary(cfg, o);
}

static void collect_win_os(EdrSecurityPolicySnap *o) {
  DWORD v = 0;
  if (reg_dword_wow64(HKEY_LOCAL_MACHINE,
                      "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System", "EnableLUA",
                      &v) == 0) {
    o->os_uac_known = 1;
    o->os_uac = (int)(v != 0);
  }
  if (reg_dword_wow64(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters",
                      "RequireSecuritySignature", &v) == 0) {
    o->os_smb_sign_known = 1;
    o->os_smb_sign = (int)(v != 0);
  }
  if (reg_dword_wow64(HKEY_LOCAL_MACHINE, "SYSTEM\\CurrentControlSet\\Services\\mrxsmb10", "Start", &v) ==
      0) {
    o->os_smbv1_known = 1;
    /* Start 4 = disabled */
    o->os_smbv1 = (int)(v != 4);
  }
  if (reg_dword_wow64(HKEY_LOCAL_MACHINE,
                      "SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp",
                      "UserAuthentication", &v) == 0) {
    o->os_rdp_nla_known = 1;
    o->os_rdp_nla = (int)(v != 0);
  }
  /* Secure Boot 与防火墙规则在同一个受控 PowerShell 进程中采集。 */
  char bn[48] = "";
  char dv[64] = "";
  DWORD bnv = 0;
  DWORD ubrv = 0;
  int ubr_ok = reg_dword_wow64(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "UBR",
                               &ubrv) == 0;
  HKEY h = NULL;
  if (RegOpenKeyExA(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", 0,
                    KEY_READ | KEY_WOW64_64KEY, &h) == ERROR_SUCCESS) {
    DWORD type = 0;
    char disp[96];
    DWORD dsz = sizeof(disp);
    if (RegQueryValueExA(h, "DisplayVersion", NULL, &type, (LPBYTE)disp, &dsz) == ERROR_SUCCESS &&
        type == REG_SZ) {
      disp[sizeof(disp) - 1u] = 0;
      snprintf(dv, sizeof(dv), "%s", disp);
    }
    char cb[32];
    DWORD cbsz = sizeof(cb);
    if (RegQueryValueExA(h, "CurrentBuildNumber", NULL, &type, (LPBYTE)cb, &cbsz) == ERROR_SUCCESS &&
        type == REG_SZ) {
      cb[sizeof(cb) - 1u] = 0;
      snprintf(bn, sizeof(bn), "%s", cb);
    } else {
      cbsz = sizeof(cb);
      if (RegQueryValueExA(h, "CurrentBuild", NULL, &type, (LPBYTE)cb, &cbsz) == ERROR_SUCCESS &&
          type == REG_SZ) {
        cb[sizeof(cb) - 1u] = 0;
        snprintf(bn, sizeof(bn), "%s", cb);
      }
    }
    RegCloseKey(h);
  }
  if (!bn[0] && reg_dword_wow64(HKEY_LOCAL_MACHINE, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                                "CurrentBuild", &bnv) == 0) {
    snprintf(bn, sizeof(bn), "%lu", (unsigned long)bnv);
  }
  if (bn[0] && ubr_ok) {
    char full_bn[48];
    snprintf(full_bn, sizeof(full_bn), "%.31s.%lu", bn, (unsigned long)ubrv);
    snprintf(bn, sizeof(bn), "%s", full_bn);
  }
  if (bn[0] || dv[0]) {
    snprintf(o->os_patch, sizeof(o->os_patch), "%s%s%s", dv[0] ? dv : "", (dv[0] && bn[0]) ? " " : "",
             bn[0] ? bn : "");
  }
}

static void collect_impl(const EdrConfig *cfg, EdrSecurityPolicySnap *o) {
  collect_win_firewall(cfg, o);
  collect_win_os(o);
}

#elif defined(__linux__)
#include "attack_surface_linux.h"
#include "cJSON.h"
#include "edr/linux_host_capabilities.h"

static int read_small_file(const char *path, char *buf, size_t cap) {
  FILE *fp = fopen(path, "rb");
  if (!fp) {
    return -1;
  }
  size_t n = fread(buf, 1, cap - 1u, fp);
  fclose(fp);
  buf[n] = 0;
  trim_crlf(buf);
  return 0;
}

typedef struct {
  unsigned int rules;
  int filter_active;
  char inbound[24];
  char outbound[24];
} LinuxFirewallRead;

static void record_linux_firewall(EdrSecurityPolicySnap *out, const char *source,
                                  int enabled, int count_known, unsigned int rules) {
  out->sp_fw_enabled_known = out->top_fw_enabled_known = 1;
  out->sp_fw_enabled = out->top_fw_enabled = enabled;
  snprintf(out->top_fw_profile, sizeof(out->top_fw_profile), "%s", source);
  out->top_rule_count_known = count_known;
  if (count_known) out->top_rule_count = (int)rules;
}

static int read_nftables(char *buffer, size_t cap, LinuxFirewallRead *read) {
  const char *const argv[] = {"nft", "-j", "list", "ruleset", NULL};
  if (edr_surface_capture(argv, buffer, cap) != EDR_SURFACE_READ_OK) return 0;
  cJSON *json = cJSON_ParseWithLengthOpts(buffer, strlen(buffer) + 1, NULL, 1);
  const cJSON *items = cJSON_GetObjectItemCaseSensitive(json, "nftables");
  int valid = cJSON_IsArray(items);
  const cJSON *entry;
  cJSON_ArrayForEach(entry, items) {
    const cJSON *rule = cJSON_GetObjectItemCaseSensitive(entry, "rule");
    const cJSON *chain = cJSON_GetObjectItemCaseSensitive(entry, "chain");
    const char *hook = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(chain, "hook"));
    const char *type = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(chain, "type"));
    if (!cJSON_IsObject(entry) || (rule && !cJSON_IsObject(rule))) valid = 0;
    if (cJSON_IsObject(rule)) ++read->rules;
    if (hook && type && strcmp(type, "filter") == 0) read->filter_active = 1;
  }
  cJSON_Delete(json);
  return valid;
}

static const char *linux_chain_policy(const char *policy) {
  if (strcmp(policy, "ACCEPT") == 0) return "ALLOW";
  if (strcmp(policy, "DROP") == 0) return "BLOCK";
  return "UNKNOWN";
}

static int read_iptables(const char *program, char *buffer, size_t cap, LinuxFirewallRead *read) {
  const char *const argv[] = {program, NULL};
  if (edr_surface_capture(argv, buffer, cap) != EDR_SURFACE_READ_OK) return 0;
  int valid = 1, filter = 0;
  char *next = NULL;
  for (char *line = strtok_r(buffer, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
    if (*line == '*') filter = strcmp(line, "*filter") == 0;
    else if (strncmp(line, "-A ", 3) == 0) {
      ++read->rules;
      if (filter) read->filter_active = 1;
    } else if (filter && line[0] == ':') {
      char chain[64], policy[24];
      if (sscanf(line + 1, "%63s %23s", chain, policy) != 2) {
        valid = 0;
        continue;
      }
      const char *kind = linux_chain_policy(policy);
      if (strcmp(chain, "INPUT") == 0) snprintf(read->inbound, sizeof(read->inbound), "%s", kind);
      if (strcmp(chain, "OUTPUT") == 0) snprintf(read->outbound, sizeof(read->outbound), "%s", kind);
      if (strcmp(kind, "BLOCK") == 0) read->filter_active = 1;
    } else if (strcmp(line, "COMMIT") == 0) filter = 0;
    else if (*line && *line != '#' && *line != ':' && strncmp(line, "-P ", 3)) valid = 0;
  }
  return valid;
}

static void collect_linux_fw(EdrSecurityPolicySnap *out) {
  enum { FIREWALL_OUTPUT_MAX = 512 * 1024 };
  char *buffer = malloc(FIREWALL_OUTPUT_MAX);
  if (!buffer) return;
  LinuxFirewallRead nft = {0}, ipv4 = {0}, ipv6 = {0};
  int nft_known = read_nftables(buffer, FIREWALL_OUTPUT_MAX, &nft);
  if (nft_known && nft.filter_active) {
    record_linux_firewall(out, "nftables", 1, 1, nft.rules);
    free(buffer);
    return;
  }
  int v4_known = read_iptables("iptables-save", buffer, FIREWALL_OUTPUT_MAX, &ipv4);
  int v6_known = read_iptables("ip6tables-save", buffer, FIREWALL_OUTPUT_MAX, &ipv6);
  if (v4_known && ipv4.inbound[0] && (!v6_known || strcmp(ipv4.inbound, ipv6.inbound) == 0)) {
    snprintf(out->sp_default_inbound, sizeof(out->sp_default_inbound), "%s", ipv4.inbound);
  }
  if (v4_known && ipv4.outbound[0] && (!v6_known || strcmp(ipv4.outbound, ipv6.outbound) == 0)) {
    snprintf(out->sp_default_outbound, sizeof(out->sp_default_outbound), "%s", ipv4.outbound);
  }
  if ((v4_known && ipv4.filter_active) || (v6_known && ipv6.filter_active)) {
    record_linux_firewall(out, "iptables", 1, v4_known && v6_known, ipv4.rules + ipv6.rules);
    free(buffer);
    return;
  }
  const char *const firewalld[] = {"firewall-cmd", "--state", NULL};
  const char *const ufw[] = {"/usr/bin/env", "LC_ALL=C", "ufw", "status", NULL};
  if (edr_surface_capture(firewalld, buffer, FIREWALL_OUTPUT_MAX) == EDR_SURFACE_READ_OK &&
      strcmp(buffer, "running\n") == 0) {
    record_linux_firewall(out, "firewalld:running", 1, v4_known && v6_known, ipv4.rules + ipv6.rules);
  } else {
    EdrSurfaceRead status = edr_surface_capture(ufw, buffer, FIREWALL_OUTPUT_MAX);
    char *newline = strchr(buffer, '\n');
    if (newline) *newline = 0;
    if ((status == EDR_SURFACE_READ_OK || status == EDR_SURFACE_READ_PARTIAL) &&
        (!strcmp(buffer, "Status: active") || !strcmp(buffer, "Status: inactive"))) {
      int active = !strcmp(buffer, "Status: active");
      record_linux_firewall(out, active ? "ufw:active" : "ufw:inactive", active,
                            v4_known && v6_known, ipv4.rules + ipv6.rules);
    } else if (v4_known && v6_known && nft_known) {
      record_linux_firewall(out, "netfilter", 0, 1, ipv4.rules + ipv6.rules);
    } else if (nft_known) {
      snprintf(out->top_fw_profile, sizeof(out->top_fw_profile), "%s", "nftables read successfully");
      out->top_rule_count_known = 1;
      out->top_rule_count = (int)nft.rules;
    }
  }
  free(buffer);
}

static void collect_linux_os(EdrSecurityPolicySnap *o) {
  char b[32];
  if (read_small_file("/proc/sys/kernel/randomize_va_space", b, sizeof(b)) == 0 && b[0]) {
    int v = (int)strtol(b, NULL, 10);
    o->os_aslr_known = 1;
    o->os_aslr = v != 0;
  }
  char pretty[512];
  if (read_small_file("/etc/os-release", pretty, sizeof(pretty)) == 0) {
    const char *p = strstr(pretty, "PRETTY_NAME=");
    if (p) {
      p += (int)strlen("PRETTY_NAME=");
      while (*p == '"' || *p == '\'') {
        p++;
      }
      const char *end = p;
      while (*end && *end != '\n' && *end != '"') {
        end++;
      }
      size_t n = (size_t)(end - p);
      if (n >= sizeof(o->os_patch)) {
        n = sizeof(o->os_patch) - 1u;
      }
      memcpy(o->os_patch, p, n);
      o->os_patch[n] = 0;
      trim_crlf(o->os_patch);
    }
  }
  char un[96];
  const char *const kernel[] = {"uname", "-r", NULL};
  if (edr_surface_capture(kernel, un, sizeof(un)) == EDR_SURFACE_READ_OK && un[0]) {
    trim_crlf(un);
    size_t L = strlen(o->os_patch);
    if (L > 0 && L + strlen(un) + 12u < sizeof(o->os_patch)) {
      snprintf(o->os_patch + L, sizeof(o->os_patch) - L, " (kernel %s)", un);
    } else if (L == 0) {
      snprintf(o->os_patch, sizeof(o->os_patch), "kernel %s", un);
    }
  }
  char lsm_list[256] = {0}, tmp[64] = {0}, kysec[128] = {0};
  int selinux_enforce = -1, apparmor_enabled = 0;
  (void)read_small_file("/sys/kernel/security/lsm", lsm_list, sizeof(lsm_list));
  if (read_small_file("/sys/fs/selinux/enforce", tmp, sizeof(tmp)) == 0) {
    if (tmp[0] == '0') selinux_enforce = 0;
    else if (tmp[0] == '1') selinux_enforce = 1;
  }
  if (read_small_file("/sys/module/apparmor/parameters/enabled", tmp, sizeof(tmp)) == 0) {
    if (tmp[0] == 'Y' || tmp[0] == 'y' || tmp[0] == '1') apparmor_enabled = 1;
  }
  if (read_small_file("/sys/kernel/security/kysec/status", kysec, sizeof(kysec)) != 0) {
    char conf[512];
    if (read_small_file("/etc/kysec/kysec.conf", conf, sizeof(conf)) == 0) {
      char *save = NULL;
      for (char *ln = strtok_r(conf, "\n", &save); ln; ln = strtok_r(NULL, "\n", &save)) {
        while (*ln == ' ' || *ln == '\t') ln++;
        if (strncasecmp(ln, "mode=", 5) == 0 || strncasecmp(ln, "kysec=", 6) == 0) {
          const char *eq = strchr(ln, '=');
          if (eq && eq[1]) {
            snprintf(kysec, sizeof(kysec), "%s", eq + 1);
            trim_crlf(kysec);
            break;
          }
        }
      }
    }
  }
  edr_linux_capabilities_parse_lsm(lsm_list, selinux_enforce, apparmor_enabled,
                                   kysec, o->os_lsm_mode, sizeof(o->os_lsm_mode));
}

static void collect_impl(const EdrConfig *cfg, EdrSecurityPolicySnap *o) {
  (void)cfg;
  collect_linux_fw(o);
  collect_linux_os(o);
}

#else

static void collect_impl(const EdrConfig *cfg, EdrSecurityPolicySnap *o) {
  (void)cfg;
  (void)o;
}

#endif

void edr_security_policy_snap_collect(const EdrConfig *cfg, EdrSecurityPolicySnap *out) {
  snap_clear(out);
  if (!cfg || !out) {
    return;
  }
  collect_impl(cfg, out);
}

static void fp_bool(FILE *f, int known, int v) {
  if (!known) {
    fprintf(f, "null");
  } else {
    fprintf(f, "%s", v ? "true" : "false");
  }
}

void edr_security_policy_snap_write_policy_object(FILE *f, const struct EdrConfig *cfg,
                                                  const EdrSecurityPolicySnap *s) {
  if (!f || !s) {
    fprintf(f, "{}");
    return;
  }
  fprintf(f, "{");
  if (cfg) {
    fprintf(f, "\"edrPolicy\":{");
    fprintf(f, "\"aveSensitivity\":");
    json_escape_str_fp(f, (cfg->ave.sensitivity[0] != 0) ? cfg->ave.sensitivity : "MEDIUM");
    fprintf(f, ",\"webshellMonitorEnabled\":%s", cfg->webshell_detector.enabled ? "true" : "false");
    fprintf(f, ",\"shellcodeDetectEnabled\":%s", cfg->shellcode_detector.enabled ? "true" : "false");
    fprintf(f, ",\"whitelistRuleCount\":%u", (unsigned)cfg->preprocessing.rules_count);
    fprintf(f, "},");
  }
  fprintf(f, "\"firewall\":{");
  fprintf(f, "\"firewallEnabled\":");
  fp_bool(f, s->sp_fw_enabled_known, s->sp_fw_enabled);
  fprintf(f, ",\"defaultInbound\":");
  json_escape_str_fp(f, s->sp_default_inbound);
  fprintf(f, ",\"defaultOutbound\":");
  json_escape_str_fp(f, s->sp_default_outbound);
  fprintf(f, ",\"inboundAllowRules\":");
  if (s->sp_in_allow_known) {
    fprintf(f, "%u", (unsigned)s->sp_in_allow);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"inboundBlockRules\":");
  if (s->sp_in_block_known) {
    fprintf(f, "%u", (unsigned)s->sp_in_block);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"outboundAllowRules\":");
  if (s->sp_out_allow_known) {
    fprintf(f, "%u", (unsigned)s->sp_out_allow);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"outboundBlockRules\":");
  if (s->sp_out_block_known) {
    fprintf(f, "%u", (unsigned)s->sp_out_block);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"highRiskAllowPorts\":[");
  for (int i = 0; i < s->sp_hr_allow_ports_count; i++) {
    if (i) {
      fputc(',', f);
    }
    json_escape_str_fp(f, s->sp_hr_allow_ports[i]);
  }
  fprintf(f, "]");
  fprintf(f, "},\"osSecurity\":{");
  fprintf(f, "\"uacEnabled\":");
  fp_bool(f, s->os_uac_known, s->os_uac);
  fprintf(f, ",\"depEnabled\":");
  fp_bool(f, s->os_dep_known, s->os_dep);
  fprintf(f, ",\"aslrEnabled\":");
  fp_bool(f, s->os_aslr_known, s->os_aslr);
  fprintf(f, ",\"smbSigningEnabled\":");
  fp_bool(f, s->os_smb_sign_known, s->os_smb_sign);
  fprintf(f, ",\"smbv1Enabled\":");
  fp_bool(f, s->os_smbv1_known, s->os_smbv1);
  fprintf(f, ",\"rdpNlaEnabled\":");
  fp_bool(f, s->os_rdp_nla_known, s->os_rdp_nla);
  fprintf(f, ",\"powershellConstrained\":null");
  fprintf(f, ",\"secureBootEnabled\":");
  fp_bool(f, s->os_secure_boot_known, s->os_secure_boot);
  fprintf(f, ",\"osPatchLevel\":");
  if (s->os_patch[0]) {
    json_escape_str_fp(f, s->os_patch);
  } else {
    fprintf(f, "null");
  }
  if (s->os_lsm_mode[0]) {
    fprintf(f, ",\"lsmMode\":");
    json_escape_str_fp(f, s->os_lsm_mode);
  }
  fprintf(f, "}}");
}
