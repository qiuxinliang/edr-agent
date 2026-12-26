#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#include "edr/detection_decision.h"
#include "edr/detection_profile.h"
#include "edr/loldrivers_db.h"
#include "edr/policy_v2.h"
#include "cJSON.h"

#include <ctype.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EDR_RANSOM_CONTROL_VERSION "ransom-control-v3"
#define EDR_DETECTION_DECISION_RULE_ID "agent_decision_v1"

static int has_ci(const char *hay, const char *needle) {
  if (!needle || !needle[0]) {
    return 1;
  }
  if (!hay) {
    hay = "";
  }
  for (; *hay; hay++) {
    const char *a = hay;
    const char *b = needle;
    while (*a && *b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
      a++;
      b++;
    }
    if (!*b) {
      return 1;
    }
  }
  return 0;
}

static int detail_value(const char *text, const char *key, char *out, size_t cap);
static double detail_number(const char *text, const char *key, double fallback);
static int policy_token_match(const char *env_inline, const char *env_file, const char *fallback, const char *value);
static int token_list_has_exact_ci(const char *list, const char *value);

static const char *base_name(const char *path) {
  const char *b = path && path[0] ? path : "";
  for (const char *p = b; *p; p++) {
    if (*p == '/' || *p == '\\') {
      b = p + 1;
    }
  }
  return b;
}

static int decision_is_file_event(EdrEventType t) {
  return t == EDR_EVENT_FILE_CREATE || t == EDR_EVENT_FILE_WRITE ||
         t == EDR_EVENT_FILE_DELETE || t == EDR_EVENT_FILE_RENAME ||
         t == EDR_EVENT_FILE_PERMISSION_CHANGE || t == EDR_EVENT_FILE_READ;
}

static int decision_file_path_usable_for_ransom(const char *path) {
  if (!path || !path[0]) {
    return 0;
  }
  if (!(strchr(path, '\\') || strchr(path, '/') ||
        (isalpha((unsigned char)path[0]) && path[1] == ':') ||
        has_ci(path, "\\device\\") || has_ci(path, "\\??\\"))) {
    return 0;
  }
  const char *base = base_name(path);
  return base && strlen(base) >= 3u;
}

static int decision_low_value_ransom_process(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  const char *fallback =
      "taskmgr.exe,usoclient.exe,taskhostw.exe,ecagent.exe,checknetisolation.exe,conhost.exe,"
      "searchindexer.exe,searchprotocolhost.exe,searchfilterhost.exe";
  char first_cmd[EDR_BR_STR_LONG];
  first_cmd[0] = '\0';
  const char *cmd = r->cmdline;
  while (*cmd == ' ' || *cmd == '\t') {
    cmd++;
  }
  if (*cmd == '"' || *cmd == '\'') {
    char quote = *cmd++;
    size_t n = 0u;
    while (*cmd && *cmd != quote && n + 1u < sizeof(first_cmd)) {
      first_cmd[n++] = *cmd++;
    }
    first_cmd[n] = '\0';
  } else {
    size_t n = 0u;
    while (*cmd && *cmd != ' ' && *cmd != '\t' && n + 1u < sizeof(first_cmd)) {
      first_cmd[n++] = *cmd++;
    }
    first_cmd[n] = '\0';
  }
  const char *ids[] = {base_name(r->process_name), base_name(r->exe_path), base_name(first_cmd)};
  const char *lists[] = {getenv("EDR_RANSOM_LOW_VALUE_PROCESSES"),
                         getenv("EDR_RANSOM_LOW_VALUE_PROCESSES_FILE"), fallback,
                         getenv("EDR_RANSOM_BULK_SAFE_PROCESSES"),
                         getenv("EDR_RANSOM_BULK_SAFE_PROCESSES_FILE")};
  for (size_t i = 0; i < sizeof(lists) / sizeof(lists[0]); i++) {
    const char *list = lists[i];
    if (!list || !list[0]) {
      continue;
    }
    char buf[8192];
    const char *src = list;
    if (i == 1u || i == 4u) {
      FILE *f = fopen(list, "rb");
      if (!f) {
        continue;
      }
      size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);
      fclose(f);
      buf[n] = '\0';
      src = buf;
    }
    for (size_t j = 0; j < sizeof(ids) / sizeof(ids[0]); j++) {
      if (ids[j][0] && token_list_has_exact_ci(src, ids[j])) {
        return 1;
      }
    }
  }
  return 0;
}

static int decision_suppress_ransom_file_signal(const EdrBehaviorRecord *r) {
  return r && decision_is_file_event(r->type) &&
         (!decision_file_path_usable_for_ransom(r->file_path) ||
          decision_low_value_ransom_process(r));
}

static int token_list_has_ci(const char *list, const char *value) {
  if (!list || !list[0] || !value || !value[0]) {
    return 0;
  }
  const char *p = list;
  while (*p) {
    while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      p++;
    }
    char tok[256];
    size_t n = 0;
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r' && n + 1u < sizeof(tok)) {
      tok[n++] = *p++;
    }
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') {
      p++;
    }
    tok[n] = '\0';
    while (n > 0u && (tok[n - 1u] == ' ' || tok[n - 1u] == '\t' || tok[n - 1u] == '\n' || tok[n - 1u] == '\r')) {
      tok[--n] = '\0';
    }
    if (tok[0] && has_ci(value, tok)) {
      return 1;
    }
  }
  return 0;
}

static int token_list_has_exact_ci(const char *list, const char *value) {
  if (!list || !list[0] || !value || !value[0]) {
    return 0;
  }
  const char *p = list;
  while (*p) {
    while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      p++;
    }
    char tok[512];
    size_t n = 0u;
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r' && n + 1u < sizeof(tok)) {
      tok[n++] = *p++;
    }
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') {
      p++;
    }
    while (n > 0u && (tok[n - 1u] == ' ' || tok[n - 1u] == '\t')) {
      n--;
    }
    tok[n] = '\0';
    int same = tok[0] && strlen(tok) == strlen(value);
    for (size_t i = 0; same && tok[i]; i++) {
      if (tolower((unsigned char)tok[i]) != tolower((unsigned char)value[i])) {
        same = 0;
      }
    }
    if (same) {
      return 1;
    }
  }
  return 0;
}

static int file_token_list_has_ci(const char *path, const char *value) {
  if (!path || !path[0] || !value || !value[0]) {
    return 0;
  }
  FILE *f = fopen(path, "rb");
  if (!f) {
    return 0;
  }
  char buf[4096];
  size_t n = fread(buf, 1u, sizeof(buf) - 1u, f);
  fclose(f);
  buf[n] = '\0';
  return token_list_has_ci(buf, value);
}

static int policy_token_match(const char *env_inline, const char *env_file, const char *fallback, const char *value) {
  const char *list = getenv(env_inline);
  if (list && list[0] && token_list_has_ci(list, value)) {
    return 1;
  }
  const char *file = getenv(env_file);
  if (file && file[0] && file_token_list_has_ci(file, value)) {
    return 1;
  }
  return fallback && fallback[0] && token_list_has_ci(fallback, value);
}

static int env_int_clamped(const char *name, int fallback, int lo, int hi) {
  const char *v = getenv(name);
  long n = v && v[0] ? strtol(v, NULL, 10) : (long)fallback;
  if (n < (long)lo) {
    n = (long)lo;
  }
  if (n > (long)hi) {
    n = (long)hi;
  }
  return (int)n;
}

static int ransom_note_policy_min_files(void) {
  return env_int_clamped("EDR_RANSOM_NOTE_MIN_FILES", 2, 2, 10);
}

static int ransom_note_policy_window_s(void) {
  return env_int_clamped("EDR_RANSOM_NOTE_WINDOW_S", 300, 30, 3600);
}

static int ransom_chain_candidate_threshold(void) {
  return env_int_clamped("EDR_RANSOM_CHAIN_CANDIDATE_SCORE", 50, 30, 90);
}

static int ransom_chain_p0_threshold(void) {
  int candidate = ransom_chain_candidate_threshold();
  int p0 = env_int_clamped("EDR_RANSOM_CHAIN_P0_SCORE", 70, 50, 100);
  return p0 <= candidate ? candidate + 1 : p0;
}

/* Scope describes a parsed address, never the presence of a port. Private and
 * link-local peers are off-host candidates too: lateral attacks must retain
 * their remote signal. This does not drop or suppress any loopback event. */
static int parse_ip_address(int family, const char *host, void *address) {
#ifdef _WIN32
  return InetPtonA(family, host, address) == 1;
#else
  return inet_pton(family, host, address) == 1;
#endif
}

static const char *ipv4_scope(const unsigned char *ip) {
  if (ip[0] == 127u) return "loopback";
  if (ip[0] == 0u || ip[0] >= 224u) return "unknown";
  if (ip[0] == 10u || (ip[0] == 172u && ip[1] >= 16u && ip[1] <= 31u) ||
      (ip[0] == 192u && ip[1] == 168u) || (ip[0] == 169u && ip[1] == 254u) ||
      (ip[0] == 100u && ip[1] >= 64u && ip[1] <= 127u)) return "local_network";
  return "external";
}

static const char *address_scope(const char *destination, const char *origin) {
  unsigned char ip[16], source[16];
  char host[EDR_BR_STR_SHORT];
  if (!destination || !destination[0]) return "unknown";
  size_t n = strlen(destination);
  if (n >= sizeof(host)) return "unknown";
  memcpy(host, destination, n + 1u);
  if (host[0] == '[' && n > 2u && host[n - 1u] == ']') {
    memmove(host, host + 1, n - 2u);
    host[n - 2u] = '\0';
  }
  if (strlen(host) == 9u && has_ci(host, "localhost")) return "loopback";
  if (parse_ip_address(AF_INET, host, ip)) {
    const char *scope = ipv4_scope(ip);
    if (strcmp(scope, "loopback") != 0 &&
        origin && parse_ip_address(AF_INET, origin, source) && memcmp(ip, source, 4u) == 0)
      return "local_host";
    return scope;
  }
  if (!parse_ip_address(AF_INET6, host, ip)) return "unknown";
  static const unsigned char zero[16] = {0};
  static const unsigned char loopback[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
  if (memcmp(ip, loopback, sizeof(ip)) == 0) return "loopback";
  if (memcmp(ip, zero, sizeof(ip)) == 0 || ip[0] == 0xffu) return "unknown";
  if (memcmp(ip, zero, 10u) == 0 && ip[10] == 0xffu && ip[11] == 0xffu)
    return ipv4_scope(ip + 12u);
  if (origin && parse_ip_address(AF_INET6, origin, source) && memcmp(ip, source, sizeof(ip)) == 0)
    return "local_host";
  if ((ip[0] & 0xfeu) == 0xfcu || (ip[0] == 0xfeu && (ip[1] & 0xc0u) == 0x80u))
    return "local_network";
  return "external";
}

static const char *connection_scope(const EdrBehaviorRecord *r) {
  return r ? address_scope(r->net_dst, r->net_src) : "unknown";
}

static int remote_url_in_text(const char *text) {
  if (!text) return 0;
  size_t remaining = strlen(text);
  for (const char *p = text; *p; ++p, --remaining) {
    const char *start = NULL;
    if ((tolower((unsigned char)p[0]) == 'h' && remaining >= 7u &&
         tolower((unsigned char)p[1]) == 't' && tolower((unsigned char)p[2]) == 't' &&
         tolower((unsigned char)p[3]) == 'p')) {
      const char *scheme = p + 4;
      if (tolower((unsigned char)*scheme) == 's') ++scheme;
      if (strncmp(scheme, "://", 3u) == 0) start = scheme + 3;
    } else if (remaining >= 6u && tolower((unsigned char)p[0]) == 'f' &&
               tolower((unsigned char)p[1]) == 't' && tolower((unsigned char)p[2]) == 'p' &&
               strncmp(p + 3, "://", 3u) == 0) {
      start = p + 6;
    } else if (p[0] == '\\' && p[1] == '\\') {
      start = p + 2;
    }
    if (!start) continue;
    char target[EDR_BR_STR_SHORT];
    size_t n = 0u;
    int bracketed = start[0] == '[';
    const char *host = start + (bracketed ? 1 : 0);
    while (host[n] && n + 1u < sizeof(target) &&
           (bracketed ? host[n] != ']' :
            (isalnum((unsigned char)host[n]) || host[n] == '.' || host[n] == '-'))) ++n;
    if (!n || n + 1u >= sizeof(target) || (bracketed && host[n] != ']')) continue;
    memcpy(target, host, n);
    target[n] = '\0';
    const char *scope = address_scope(target, NULL);
    if (strcmp(scope, "local_network") == 0 || strcmp(scope, "external") == 0) return 1;
    /* A qualified URL host is explicit remote intent, not a resolved IP.
     * Bare utility names, words such as downloadstring, and localhost suffix
     * lookalikes do not stand in for an observed destination. */
    if (!bracketed && strcmp(scope, "unknown") == 0 &&
        isalpha((unsigned char)target[0]) && strchr(target, '.') &&
        !has_ci(target, "localhost")) return 1;
  }
  return 0;
}

static int has_remote_indicator(const EdrBehaviorRecord *r) {
  if (!r) return 0;
  const char *scope = connection_scope(r);
  if (strcmp(scope, "local_network") == 0 || strcmp(scope, "external") == 0) return 1;
  const char *fields[] = {r->cmdline, r->script_snippet, r->file_path};
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    const char *s = fields[i];
    if (!s || !s[0]) {
      continue;
    }
    if (remote_url_in_text(s)) {
      return 1;
    }
  }
  return 0;
}

static int has_remote_fetch_intent(const EdrBehaviorRecord *r) {
  return r && (has_ci(r->cmdline, "downloadstring") ||
      has_ci(r->cmdline, "invoke-webrequest") || has_ci(r->cmdline, "urlcache") ||
      has_ci(r->script_snippet, "downloadstring") ||
      has_ci(r->script_snippet, "invoke-webrequest") || has_ci(r->script_snippet, "urlcache"));
}

static int has_lolbin_script_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  return has_ci(s, ".sct") || has_ci(s, "scrobj.dll") || has_ci(s, "javascript:") || has_ci(s, "vbscript:") ||
         has_ci(s, "-enc") || has_ci(s, "-encodedcommand") || has_ci(s, "frombase64string") ||
         has_ci(s, "invoke-expression") || has_ci(s, " iex ") || has_ci(s, " iex(") ||
         has_ci(s, "amsiutils") || has_ci(s, "amsiinitfailed") || has_ci(s, "amsiscanbuffer") ||
         has_ci(s, "disable-amsi");
}

static int has_script_sensor_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  if (r->type == EDR_EVENT_SCRIPT_POWERSHELL || r->type == EDR_EVENT_SCRIPT_WMI ||
      r->type == EDR_EVENT_SCRIPT_BASH || r->type == EDR_EVENT_SCRIPT_PYTHON) {
    return 1;
  }
  return has_ci(s, "sensor=amsi") || has_ci(s, "sensor=scriptblock") || has_ci(s, "sensor=etw") ||
         has_ci(s, "provider=Microsoft-Antimalware-Scan-Interface") ||
         has_ci(s, "provider=Microsoft-Windows-PowerShell") || has_ci(s, "scriptblock_id=") ||
         has_ci(s, "amsi_content=") || has_ci(s, "amsi_result=") ||
         has_ci(s, "script_content=") || has_ci(s, "script_text=");
}

static int has_tls_anomaly_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->script_snippet;
  if (r->type != EDR_EVENT_NET_TLS_HANDSHAKE && !has_ci(s, "ja3=") && !has_ci(s, "ja3_hash=") &&
      !has_ci(s, "ja3_fingerprint=") && !has_ci(s, "sni=") && !has_ci(s, "tls_sni=")) {
    return r->cert_revoked_ancestor ? 1 : 0;
  }
  return r->cert_revoked_ancestor || has_ci(s, "ja3_rare=1") || has_ci(s, "ja3_unknown=1") ||
         has_ci(s, "sni_suspicious=1") || has_ci(s, "sni_mismatch=1") ||
         has_ci(s, "cert_self_signed=1") || has_ci(s, "cert_expired=1") ||
         has_ci(s, "cert_mismatch=1") || has_ci(s, "cert_revoked=1") ||
         has_ci(s, "cert_chain_anomaly=1") || has_ci(s, "cert_untrusted=1") ||
         has_ci(s, "tls_error=") || has_ci(s, "tls_alert=");
}

static int is_lolbin(const char *name) {
  const char *b = base_name(name);
  return has_ci(b, "regsvr32.exe") || has_ci(b, "mshta.exe") || has_ci(b, "rundll32.exe") ||
         has_ci(b, "powershell.exe") || has_ci(b, "pwsh.exe") || has_ci(b, "wscript.exe") ||
         has_ci(b, "cscript.exe") || has_ci(b, "bitsadmin.exe") || has_ci(b, "certutil.exe");
}

static int suspicious_parent_name(const EdrBehaviorRecord *r) {
  const char *p = r->parent_name[0] ? r->parent_name : r->parent_path;
  return has_ci(p, "winword") || has_ci(p, "excel") || has_ci(p, "powerpnt") || has_ci(p, "outlook") ||
         has_ci(p, "acrord") || has_ci(p, "chrome") || has_ci(p, "msedge") || has_ci(p, "iexplore");
}

static int suspicious_parent(const EdrBehaviorRecord *r) {
  const char *c = r->cmdline;
  return suspicious_parent_name(r) || has_ci(c, "\\appdata\\") ||
         has_ci(c, "/tmp/") || has_ci(c, "/var/tmp/");
}

static int is_management_tool(const EdrBehaviorRecord *r) {
  const char *name = r->process_name[0] ? r->process_name : base_name(r->exe_path);
  const char *defaults =
      "anydesk,teamviewer,rustdesk,screenconnect,connectwise,splashtop,meshcentral,atera,psexec,paexec";
  return policy_token_match("EDR_DETECTION_MGMT_TOOLS", "EDR_DETECTION_MGMT_TOOLS_FILE", defaults, name) ||
         policy_token_match("EDR_DETECTION_MGMT_TOOLS", "EDR_DETECTION_MGMT_TOOLS_FILE", defaults, r->cmdline);
}

static int allowlisted_path(const EdrBehaviorRecord *r) {
  const char *path = r->exe_path[0] ? r->exe_path : r->file_path;
  if (policy_token_match("EDR_DETECTION_ALLOW_PATHS", "EDR_DETECTION_ALLOW_PATHS_FILE", "", path)) {
    return 1;
  }
  if (policy_token_match("EDR_DETECTION_SCRIPT_DIRS", "EDR_DETECTION_SCRIPT_DIRS_FILE", "", r->cmdline)) {
    return 1;
  }
  if (has_ci(path, "\\program files\\") || has_ci(path, "\\program files (x86)\\") || has_ci(path, "/opt/") ||
      has_ci(path, "/usr/bin/") || has_ci(path, "/usr/sbin/")) {
    return 1;
  }
  return 0;
}

static int has_credential_dump_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  return has_ci(s, "lsass") || has_ci(s, "comsvcs.dll") || has_ci(s, "minidump") ||
         has_ci(s, "sekurlsa::logonpasswords") || has_ci(s, "invoke-mimikatz") ||
         has_ci(s, "nanodump") || has_ci(s, "procdump");
}

static int eq_ci_exact(const char *a, const char *b);

static int has_ransom_recovery_tamper_indicator(const EdrBehaviorRecord *r) {
  if (!edr_policy_v2_ransomware_enabled("vss")) {
    return 0;
  }
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  const char *n = r->process_name[0] ? r->process_name : base_name(r->exe_path);
  int vss_delete = has_ci(n, "vssadmin.exe") && has_ci(s, "delete") && has_ci(s, "shadows");
  int vss_resize = (has_ci(n, "vssadmin.exe") || has_ci(s, "vssadmin")) &&
                   has_ci(s, "resize") && has_ci(s, "shadowstorage");
  int wmic_shadow_delete = has_ci(s, "wmic") && has_ci(s, "shadowcopy") && has_ci(s, "delete");
  int wbadmin_delete = has_ci(n, "wbadmin.exe") && has_ci(s, "delete") &&
                       (has_ci(s, "catalog") || has_ci(s, "backup") || has_ci(s, "systemstatebackup"));
  int diskshadow_del = has_ci(n, "diskshadow.exe") &&
                       (has_ci(s, "delete") || has_ci(s, "/s") || has_ci(s, "-s"));
  int fsutil_usn_del = has_ci(n, "fsutil.exe") && has_ci(s, "usn") && has_ci(s, "deletejournal");
  int bcdedit_recovery = has_ci(n, "bcdedit.exe") &&
                         ((has_ci(s, "recoveryenabled") && has_ci(s, " no")) ||
                          (has_ci(s, "bootstatuspolicy") && has_ci(s, "ignoreallfailures")));
  int bcdedit_safeboot = (has_ci(n, "bcdedit.exe") && has_ci(s, "safeboot")) ||
                         has_ci(s, "safeboot minimal") || has_ci(s, "safeboot network");
  int wevtutil_clear = has_ci(n, "wevtutil.exe") &&
                       (has_ci(s, " cl ") || has_ci(s, " clear-log") || has_ci(s, "clearlog"));
  int esxcli_kill = (has_ci(n, "esxcli") || has_ci(s, "esxcli")) &&
                    has_ci(s, "vm") && has_ci(s, "kill");
  int vim_cmd_off = (has_ci(n, "vim-cmd") || has_ci(s, "vim-cmd")) &&
                    has_ci(s, "power.off");
  int virsh_kill = (has_ci(n, "virsh") || has_ci(s, "virsh")) &&
                   (has_ci(s, "destroy") || has_ci(s, "undefine") || has_ci(s, "snapshot-delete"));
  int qm_kill = (eq_ci_exact(n, "qm") || has_ci(s, "qm ")) &&
                (has_ci(s, "stop") || has_ci(s, "destroy"));
  int linux_backup_wipe =
      ((has_ci(n, "restic") || has_ci(s, "restic")) &&
       (has_ci(s, "forget") || has_ci(s, "prune"))) ||
      ((has_ci(n, "borg") || has_ci(s, "borg ")) && has_ci(s, "delete")) ||
      ((eq_ci_exact(n, "rm") || has_ci(s, "rm ")) &&
       (has_ci(s, "-rf") || has_ci(s, "-fr")) &&
       (has_ci(s, "/var/backups") || has_ci(s, "/backup") || has_ci(s, "vzdump")));
  return vss_delete || vss_resize || wmic_shadow_delete || wbadmin_delete || diskshadow_del ||
         fsutil_usn_del || bcdedit_recovery || bcdedit_safeboot || wevtutil_clear ||
         esxcli_kill || vim_cmd_off || virsh_kill || qm_kill || linux_backup_wipe ||
         has_ci(s, "shadowcopy delete") || has_ci(s, "delete shadows") || has_ci(s, "recoveryenabled no") ||
         has_ci(s, "delete catalog") || has_ci(s, "clear-log");
}

static int has_ransom_note_indicator(const EdrBehaviorRecord *r) {
  const char *path = base_name(r->file_path[0] ? r->file_path : r->exe_path);
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  if (decision_suppress_ransom_file_signal(r)) {
    return 0;
  }
  int note_name = has_ci(path, "readme") || has_ci(path, "decrypt") || has_ci(path, "recover") ||
                  has_ci(path, "restore-files") || has_ci(path, "how_to_decrypt") ||
                  has_ci(path, "how-to-decrypt") || has_ci(path, "ransom");
  const char *ext = strrchr(path, '.');
  int note_ext = ext && ((strlen(ext) == 4u &&
                          (has_ci(ext, ".txt") || has_ci(ext, ".hta") || has_ci(ext, ".htm"))) ||
                         (strlen(ext) == 5u && has_ci(ext, ".html")));
  return (note_name && note_ext) || has_ci(s, "ransom_note_burst=1");
}

static int has_ransom_note_burst_indicator(const EdrBehaviorRecord *r) {
  const char *s = r ? (r->script_snippet[0] ? r->script_snippet : r->cmdline) : "";
  return has_ci(s, "ransom_note_burst=1");
}

static int has_ransom_canary_indicator(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  /* Deterministic Canary 只接受 behavior_from_slot 生成的受信标记；
   * 不再根据普通文件路径中的 canary 字符串升级为 P0。 */
  return has_ci(s, "ransom_canary=1") || has_ci(s, "canary_counter_bypass=1") ||
         has_ci(s, "ransomware_kind=DETERMINISTIC_ENCRYPTION");
}

static int has_ransom_counter_allowlist_indicator(const EdrBehaviorRecord *r) {
  const char *s = r ? (r->script_snippet[0] ? r->script_snippet : r->cmdline) : "";
  return has_ci(s, "ransom_counter_allowlisted=1");
}

static int has_ransom_signer_allowlist_indicator(const EdrBehaviorRecord *r) {
  const char *s = r ? (r->script_snippet[0] ? r->script_snippet : r->cmdline) : "";
  return has_ci(s, "ransom_signer_allowlisted=1");
}

static int has_wfp_5447_tamper_indicator(const EdrBehaviorRecord *r) {
  if (!r || r->type != EDR_EVENT_FIREWALL_RULE_CHANGE) {
    return 0;
  }
  return has_ci(r->script_snippet, "source=eventlog_wfp_5447") ||
         has_ci(r->script_snippet, "event_id=5447") ||
         has_ci(r->script_snippet, "source=eventlog_wfp_5157") ||
         has_ci(r->script_snippet, "event_id=5157") ||
         has_ci(r->script_snippet, "wfp_self_block_detected=1");
}

static int token_list_match_count_ci(const char *list, const char *value) {
  if (!list || !list[0] || !value || !value[0]) {
    return 0;
  }
  int count = 0;
  const char *p = list;
  while (*p) {
    while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      p++;
    }
    char tok[256];
    size_t n = 0;
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r' && n + 1u < sizeof(tok)) {
      tok[n++] = *p++;
    }
    while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') {
      p++;
    }
    tok[n] = '\0';
    while (n > 0u && (tok[n - 1u] == ' ' || tok[n - 1u] == '\t' || tok[n - 1u] == '\n' || tok[n - 1u] == '\r')) {
      tok[--n] = '\0';
    }
    if (tok[0] && has_ci(value, tok)) {
      count++;
    }
  }
  return count;
}

static int has_security_termination_verb(const EdrBehaviorRecord *r) {
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  const char *n = r->process_name[0] ? r->process_name : base_name(r->exe_path);
  return has_ci(n, "taskkill.exe") || has_ci(n, "tskill.exe") || has_ci(n, "wmic.exe") ||
         has_ci(n, "powershell.exe") || has_ci(n, "pwsh.exe") || has_ci(s, "taskkill") ||
         has_ci(s, "tskill") || (has_ci(s, "wmic") && has_ci(s, "terminate")) ||
         has_ci(s, "stop-process") || has_ci(s, "kill -processname");
}

static int security_product_target_count(const EdrBehaviorRecord *r) {
  if (!r || !has_security_termination_verb(r)) {
    return 0;
  }
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  static const char *const defaults[] = {
      "msmpeng.exe", "windefend", "sense.exe", "senseir.exe", "securityhealthservice.exe",
      "csagent.exe", "falcon", "cybereason", "carbonblack", "cb.exe", "cbdefense",
      "sentinelagent.exe", "sentinelone", "sophos", "mcshield.exe", "mcafee", "avp.exe",
      "kaspersky", "ekrn.exe", "eset", "symantec", "sep.exe", "smc.exe", "ccsvchst.exe",
      "trend", "tmlisten.exe", "pccntmon.exe", "xagt.exe", "elastic-endpoint.exe",
      "cylancesvc.exe", "cylance", "bdservicehost.exe", "bitdefender", "avastsvc.exe",
      "avgsvc.exe", "360tray.exe", "360sd.exe", "hipsdaemon.exe",
  };
  int count = 0;
  for (size_t i = 0; i < sizeof(defaults) / sizeof(defaults[0]); i++) {
    if (has_ci(s, defaults[i])) {
      count++;
    }
  }
  const char *extra = getenv("EDR_RANSOM_SECURITY_PRODUCTS");
  if (extra && extra[0]) {
    count += token_list_match_count_ci(extra, s);
  }
  return count;
}

static int detail_value(const char *text, const char *key, char *out, size_t cap);

static int is_ident_char_ci(unsigned char c) {
  return isalnum(c) || c == '_' || c == '-';
}

static int contains_token_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) {
    return 0;
  }
  size_t nlen = strlen(needle);
  for (const char *p = hay; *p; p++) {
    if (p != hay && is_ident_char_ci((unsigned char)p[-1])) {
      continue;
    }
    size_t i = 0;
    while (i < nlen && p[i] &&
           tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nlen && (p[i] == '\0' || !is_ident_char_ci((unsigned char)p[i]))) {
      return 1;
    }
  }
  return 0;
}

static int targets_own_edr_agent(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  const char *n = r->process_name[0] ? r->process_name : base_name(r->exe_path);
  int verb = has_ci(n, "taskkill.exe") || has_ci(n, "tskill.exe") ||
             eq_ci_exact(n, "kill") || eq_ci_exact(n, "pkill") ||
             has_ci(s, "taskkill") || has_ci(s, "tskill") ||
             has_ci(s, "stop-process") || has_ci(s, "stop-service") ||
             has_ci(s, "kill -processname") ||
             contains_token_ci(s, "pkill") ||
             ((has_ci(n, "wmic.exe") || has_ci(s, "wmic")) && has_ci(s, "terminate")) ||
             ((has_ci(n, "sc.exe") || has_ci(s, "sc ") || has_ci(s, "sc.exe ")) &&
              (has_ci(s, "stop") || has_ci(s, "config") || has_ci(s, "delete"))) ||
             ((has_ci(n, "net.exe") || has_ci(n, "net1.exe") || has_ci(s, "net ") || has_ci(s, "net1 ")) &&
              has_ci(s, "stop")) ||
             ((has_ci(n, "systemctl") || has_ci(s, "systemctl")) &&
              (has_ci(s, "stop") || has_ci(s, "disable")));
  if (!verb) {
    return 0;
  }
  static const char *const self_targets[] = {
      "fdsecurityagent", "fdsensor.exe", "fdsensor", "edr_agent", "edr-agent",
  };
  for (size_t i = 0; i < sizeof(self_targets) / sizeof(self_targets[0]); i++) {
    if (contains_token_ci(s, self_targets[i])) {
      return 1;
    }
  }
  return 0;
}

static int has_security_product_kill_indicator(const EdrBehaviorRecord *r) {
  if (targets_own_edr_agent(r)) {
    return 1;
  }
  const char *env = getenv("EDR_RANSOM_SECURITY_KILL_MIN_TARGETS");
  long min_targets = env && env[0] ? strtol(env, NULL, 10) : 3L;
  if (min_targets < 1L) {
    min_targets = 1L;
  }
  if (min_targets > 10L) {
    min_targets = 10L;
  }
  return security_product_target_count(r) >= (int)min_targets;
}

static int has_byovd_service_driver_indicator(const EdrBehaviorRecord *r) {
  if (!r || (r->type != EDR_EVENT_SERVICE_CREATE && r->type != EDR_EVENT_DRIVER_LOAD)) {
    return 0;
  }
  char drv_sha256[80] = {0};
  char drv_signer[256] = {0};
  char match_basis[32] = {0};
  if (r->operation_evidence[0]) {
    (void)detail_value(r->operation_evidence, "sha256", drv_sha256, sizeof(drv_sha256));
    (void)detail_value(r->operation_evidence, "signer", drv_signer, sizeof(drv_signer));
  }
  if (!drv_sha256[0] && r->script_snippet[0]) {
    (void)detail_value(r->script_snippet, "sha256", drv_sha256, sizeof(drv_sha256));
  }
  if (!drv_signer[0] && r->script_snippet[0]) {
    (void)detail_value(r->script_snippet, "signer", drv_signer, sizeof(drv_signer));
  }
  if (edr_loldrivers_match_record(drv_sha256, r->file_path, drv_signer, match_basis, sizeof(match_basis))) {
    return 1;
  }
  const char *fields[] = {r->process_name, r->cmdline, r->script_snippet};
  for (size_t fi = 0; fi < sizeof(fields) / sizeof(fields[0]); fi++) {
    const char *s = fields[fi];
    if (!s || !s[0]) continue;
    if (edr_loldrivers_match_text(s, match_basis, sizeof(match_basis))) {
      return 1;
    }
    if (has_ci(s, "procexp15")) {
      return 1;
    }
  }
  int is_kernel_driver = (r->type == EDR_EVENT_DRIVER_LOAD);
  if (!is_kernel_driver && r->operation_evidence[0]) {
    char svc_type[64];
    if (detail_value(r->operation_evidence, "service_type", svc_type, sizeof(svc_type))) {
      is_kernel_driver = has_ci(svc_type, "kernel") || strcmp(svc_type, "1") == 0 ||
                         eq_ci_exact(svc_type, "0x1") || eq_ci_exact(svc_type, "0x00000001");
    }
  }
  if (is_kernel_driver && has_ci(r->file_path, ".sys")) {
    static const char *const staging_paths[] = {
        "\\users\\", "\\temp\\", "\\tmp\\", "\\appdata\\",
        "\\programdata\\", "\\public\\", "\\downloads\\", "\\perflogs\\",
    };
    for (size_t pi = 0; pi < sizeof(staging_paths) / sizeof(staging_paths[0]); pi++) {
      if (has_ci(r->file_path, staging_paths[pi])) {
        return 1;
      }
    }
  }
  return 0;
}

static int has_exfil_indicator(const EdrBehaviorRecord *r) {
  if (r && has_ci(r->script_snippet, "mass_outbound_exfil=1")) {
    return 1;
  }
  const char *s = r->cmdline[0] ? r->cmdline : r->script_snippet;
  const char *n = r->process_name[0] ? r->process_name : base_name(r->exe_path);
  return has_ci(s, "compress-archive") || has_ci(n, "rar.exe") || has_ci(n, "winrar.exe") ||
         has_ci(n, "7z.exe") || has_ci(n, "7za.exe") || has_ci(n, "rclone.exe") ||
         has_ci(s, "rclone copy") || has_ci(s, "rclone sync") || has_ci(s, "aws s3 cp") ||
         has_ci(s, "az storage blob upload") || has_ci(s, "curl -t") || has_ci(s, "scp ");
}

static int has_silverfox_indicator(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  const char *fields[] = {
      r->process_name,    r->exe_path,       r->cmdline,        r->file_path,
      r->reg_key_path,    r->reg_value_name, r->reg_value_data, r->script_snippet,
  };
  int setup64_seen = 0;
  int silverfox_path_seen = 0;
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    const char *s = fields[i] ? fields[i] : "";
    if (has_ci(s, "\\public\\501\\") || has_ci(s, "/public/501/") ||
        has_ci(s, "\\programdata\\golden\\") || has_ci(s, "/programdata/golden/")) {
      silverfox_path_seen = 1;
    }
    if (has_ci(s, "setup64.exe")) {
      setup64_seen = 1;
    }
    if (has_ci(s, "winos") || has_ci(s, "valleyrat") ||
        has_ci(s, "silverfox") || has_ci(s, "silver fox") ||
        has_ci(s, "wsftprm.sys") || has_ci(s, "amsdk.sys") || has_ci(s, "wamsdk.sys") ||
        has_ci(s, "zam.exe") || has_ci(s, "zemana") || has_ci(s, "watchdog")) {
      return 1;
    }
    if ((has_ci(s, ".ini") || has_ci(s, "nsis")) && (has_ci(s, "srdi") || has_ci(s, "shellcode"))) {
      return 1;
    }
  }
  if (setup64_seen && silverfox_path_seen) {
    return 1;
  }
  if (has_ci(r->process_name, "computerdefaults.exe") &&
      (has_ci(r->cmdline, "debugobject") || has_ci(r->cmdline, "appinfo") ||
       has_ci(r->cmdline, "\\public\\501\\") || has_ci(r->cmdline, "\\programdata\\golden\\"))) {
    return 1;
  }
  return 0;
}

static int eq_ci_prefix(const char *s, const char *prefix, size_t n) {
  for (size_t i = 0; i < n; i++) {
    if (!s[i] || tolower((unsigned char)s[i]) != tolower((unsigned char)prefix[i])) {
      return 0;
    }
  }
  return 1;
}

static int eq_ci_exact(const char *a, const char *b) {
  while (*a && *b && tolower((unsigned char)*a) == tolower((unsigned char)*b)) {
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int is_builtin_powershell_module_manifest(const EdrBehaviorRecord *r) {
  static const char *const sys32_prefix =
      "\\windows\\system32\\windowspowershell\\v1.0\\modules\\microsoft.powershell.";
  static const char *const syswow_prefix =
      "\\windows\\syswow64\\windowspowershell\\v1.0\\modules\\microsoft.powershell.";
  static const char *const danger[] = {
      "invoke-expression", "downloadstring", "frombase64string",
      "amsiinitfailed",    "amsiutils",      "-encodedcommand",
      "schtasks /create",  "sc create",      "new-object net.webclient",
  };
  if (!r || r->type != EDR_EVENT_SCRIPT_POWERSHELL || r->cmdline[0] != '\0') {
    return 0;
  }
  const char *fp = r->file_path;
  if (!isalpha((unsigned char)fp[0]) || fp[1] != ':' || strstr(fp, "..") != NULL) {
    return 0;
  }
  const char *tail = fp + 2;
  size_t s32_len = strlen(sys32_prefix);
  size_t swow_len = strlen(syswow_prefix);
  if (!eq_ci_prefix(tail, sys32_prefix, s32_len) &&
      !eq_ci_prefix(tail, syswow_prefix, swow_len)) {
    return 0;
  }
  size_t fp_len = strlen(fp);
  if (fp_len < 5u || !eq_ci_exact(fp + fp_len - 5u, ".psd1")) {
    return 0;
  }
  if (!has_ci(r->script_snippet, "sensor=amsi")) {
    return 0;
  }
  for (size_t i = 0; i < sizeof(danger) / sizeof(danger[0]); i++) {
    if (has_ci(r->script_snippet, danger[i])) {
      return 0;
    }
  }
  return 1;
}

static int has_persistence_change_indicator(const EdrBehaviorRecord *r) {
  const char *key = r->reg_key_path;
  const char *name = r->reg_value_name;
  const char *data = r->reg_value_data;
  const char *cmd = r->cmdline[0] ? r->cmdline : r->script_snippet;
  if (r->type == EDR_EVENT_SERVICE_CREATE || r->type == EDR_EVENT_SCHEDULED_TASK_CREATE ||
      r->type == EDR_EVENT_DRIVER_LOAD ||
      (r->type == EDR_EVENT_SCRIPT_WMI &&
       (has_ci(cmd, "source=eventlog_wmi_5861") || has_ci(cmd, "consumer=")))) {
    return 1;
  }
  if (r->type == EDR_EVENT_FILE_WRITE || r->type == EDR_EVENT_FILE_CREATE ||
      r->type == EDR_EVENT_FILE_RENAME) {
    if (has_ci(r->file_path, "\\sysvol\\") && has_ci(r->file_path, "\\policies\\")) {
      static const char *const gpo_artifacts[] = {
          "scheduledtasks.xml", "groups.xml", "scripts.ini", "psscripts.ini",
          "gpttmpl.inf", ".ps1", ".bat", ".cmd", ".vbs", ".exe", ".msi",
      };
      for (size_t i = 0; i < sizeof(gpo_artifacts) / sizeof(gpo_artifacts[0]); i++) {
        if (has_ci(r->file_path, gpo_artifacts[i])) {
          return 1;
        }
      }
    }
  }
  if (r->type == EDR_EVENT_REG_CREATE_KEY || r->type == EDR_EVENT_REG_SET_VALUE) {
    if (has_ci(key, "\\currentversion\\run") || has_ci(key, "\\currentversion\\runonce") ||
        has_ci(key, "\\policies\\explorer\\run") || has_ci(key, "\\windows\\run") ||
        has_ci(key, "\\services\\") || has_ci(key, "\\winlogon") ||
        has_ci(key, "\\image file execution options\\") || has_ci(key, "\\appinit_dlls") ||
        has_ci(key, "\\shellserviceobjectdelayload") || has_ci(key, "\\active setup\\installed components") ||
        has_ci(key, "\\wmi\\") || has_ci(key, "\\subscription") || has_ci(key, "\\eventconsumer")) {
      return 1;
    }
    if (has_ci(name, "shell") || has_ci(name, "userinit") || has_ci(name, "debugger") ||
        has_ci(name, "appinit_dlls") || has_ci(data, "powershell") || has_ci(data, "regsvr32") ||
        has_ci(data, "mshta") || has_ci(data, "rundll32") || has_ci(data, "wscript")) {
      return 1;
    }
  }
  if (is_builtin_powershell_module_manifest(r)) {
    return 0;
  }
  return has_ci(cmd, "schtasks /create") || has_ci(cmd, "sc create") || has_ci(cmd, "new-service") ||
         has_ci(cmd, "set-itemproperty") || has_ci(cmd, "\\currentversion\\run") ||
         (has_ci(cmd, "wmic") && has_ci(cmd, "eventconsumer"));
}

static int is_injection_event(const EdrBehaviorRecord *r) {
  return edr_behavior_is_injection_evidence(r);
}

static double detail_number(const char *text, const char *key, double fallback) {
  char tmp[64];
  if (!detail_value(text, key, tmp, sizeof(tmp))) {
    return fallback;
  }
  return strtod(tmp, NULL);
}

static int has_extension_change_indicator(const EdrBehaviorRecord *r) {
  const char *s = r ? (r->script_snippet[0] ? r->script_snippet : r->cmdline) : "";
  return has_ci(s, "ext_changed=1");
}

static int has_high_content_entropy_indicator(const EdrBehaviorRecord *r) {
  const char *s = r ? (r->script_snippet[0] ? r->script_snippet : r->cmdline) : "";
  double ent = detail_number(s, "content_entropy", -1.0);
  double sample = detail_number(s, "content_sample_bytes", 0.0);
  return ent >= 7.20 && sample >= 512.0;
}

static int has_remote_smb_ransom_indicator(const EdrBehaviorRecord *r) {
  if (!r || !edr_policy_v2_ransomware_enabled("spread")) {
    return 0;
  }
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  return has_ci(s, "remote_smb_ransom=1") ||
         has_ci(s, "ransomware_kind=REMOTE_SMB_ENCRYPTION");
}

static int has_ransom_burst_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  if (edr_policy_v2_ransomware_enabled("spread") && has_remote_smb_ransom_indicator(r)) {
    return 1;
  }
  if (edr_policy_v2_ransomware_enabled("honey") && has_ransom_canary_indicator(r)) {
    return 1;
  }
  if (decision_suppress_ransom_file_signal(r)) {
    return 0;
  }
  if (has_ransom_counter_allowlist_indicator(r)) {
    return 0;
  }
  double file_rate = detail_number(s, "file_rate", -1.0);
  double ext_burst = detail_number(s, "ext_burst", -1.0);
  double dir_burst = detail_number(s, "dir_burst", -1.0);
  double entropy_delta = detail_number(s, "entropy_delta", -1.0);
  int ext_changed = has_extension_change_indicator(r);
  int high_content_entropy = has_high_content_entropy_indicator(r);
  if (entropy_delta < 0.0) {
    entropy_delta = detail_number(s, "file_entropy_delta", -1.0);
  }
  int recovery = has_ransom_recovery_tamper_indicator(r);
  int behavior_enabled = edr_policy_v2_ransomware_enabled("behavior");
  int mass_write_enabled = edr_policy_v2_ransomware_enabled("mass_write");
  int mass = mass_write_enabled && (has_ci(s, "mass_rename=1") || has_ci(s, "rename_burst=1") || file_rate >= 120.0 ||
             (file_rate >= 80.0 && (ext_burst >= 8.0 || dir_burst >= 2.0)));
  int extension = (behavior_enabled || mass_write_enabled) && (has_ci(s, "extension_burst=1") || ext_burst >= 20.0 || ext_changed);
  int entropy = behavior_enabled && (high_content_entropy || entropy_delta >= 1.5);
  int spread = edr_policy_v2_ransomware_enabled("spread") && dir_burst >= 4.0;
  int counter = mass_write_enabled && has_ci(s, "ransom_counter=1");
  int shadow = edr_policy_v2_ransomware_enabled("vss") &&
               (has_ci(s, "shadow_delete=1") || has_ci(s, "shadowcopy_delete=1") || recovery);
  if (ext_changed && high_content_entropy) {
    return 1;
  }
  if (shadow && (file_rate >= 20.0 || ext_burst >= 8.0 || dir_burst >= 2.0)) {
    return 1;
  }
  return (mass && (extension || entropy || spread || shadow || counter)) ||
         (extension && entropy && (spread || file_rate >= 20.0 || counter)) ||
         (shadow && (mass || extension || entropy || spread || counter));
}

static int has_webshell_semantic_indicator(const EdrBehaviorRecord *r) {
  const char *s = r->script_snippet[0] ? r->script_snippet : r->cmdline;
  double ast = detail_number(s, "ast_score", -1.0);
  double tok = detail_number(s, "token_score", -1.0);
  double sem = detail_number(s, "semantic_score", -1.0);
  return r->type == EDR_EVENT_WEBSHELL_DETECTED || ast >= 0.70 || tok >= 0.70 ||
         has_ci(s, "ast=webshell") || has_ci(s, "token=webshell") || has_ci(s, "token_eval") ||
         has_ci(s, "base64_decode") || has_ci(s, "assert(") || has_ci(s, "preg_replace") ||
         has_ci(s, "shell_exec") || has_ci(s, "passthru(") || has_ci(s, "cmd=") ||
         has_ci(s, "ast_tokens=") || has_ci(s, "token_features=") || sem >= 0.70 ||
         has_ci(r->file_path, ".php") || has_ci(r->file_path, ".aspx") || has_ci(r->file_path, ".jsp");
}

static int rmm_enterprise_policy_match(const EdrBehaviorRecord *r) {
  const char *policy = getenv("EDR_DETECTION_RMM_ALLOWLIST");
  const char *legacy = getenv("EDR_DETECTION_MGMT_TOOLS");
  const char *list = policy && policy[0] ? policy : legacy;
  const char *file = getenv("EDR_DETECTION_RMM_ALLOWLIST_FILE");
  return (list && list[0] &&
          (token_list_has_ci(list, r->process_name) || token_list_has_ci(list, r->exe_path) ||
           token_list_has_ci(list, r->cmdline))) ||
         (file && file[0] &&
          (file_token_list_has_ci(file, r->process_name) || file_token_list_has_ci(file, r->exe_path) ||
           file_token_list_has_ci(file, r->cmdline)));
}

static int false_positive_feedback_match(const EdrBehaviorRecord *r) {
  return policy_token_match("EDR_DETECTION_FP_FEEDBACK", "EDR_DETECTION_FP_FEEDBACK_FILE", "", r->process_name) ||
         policy_token_match("EDR_DETECTION_FP_FEEDBACK", "EDR_DETECTION_FP_FEEDBACK_FILE", "", r->exe_path) ||
         policy_token_match("EDR_DETECTION_FP_FEEDBACK", "EDR_DETECTION_FP_FEEDBACK_FILE", "", r->cmdline) ||
         policy_token_match("EDR_DETECTION_FP_FEEDBACK", "EDR_DETECTION_FP_FEEDBACK_FILE", "", r->file_path) ||
         policy_token_match("EDR_DETECTION_FP_FEEDBACK", "EDR_DETECTION_FP_FEEDBACK_FILE", "", r->exe_hash);
}

/* 二期条件化 suppression：解析 EDR_DETECTION_SUPPRESSION_RULES（控制符分隔的紧凑串，由
 * config.c 从 [[detection_policy.suppression]] 生成），先匹配本引擎规则范围和真实进程名，
 * contains_all 全部出现且 contains_none 全部未出现才命中。输出 reason 和 action。
 * 相比 fp_feedback 平铺匹配，它保留同进程其它形态（如外链 / 非 localhost）的告警能力。 */
static int record_text_has_ci(const EdrBehaviorRecord *r, const char *needle) {
  if (!r || !needle || !needle[0]) {
    return 0;
  }
  return has_ci(r->cmdline, needle) || has_ci(r->exe_path, needle) ||
         has_ci(r->file_path, needle) || has_ci(r->script_snippet, needle) ||
         has_ci(r->net_dst, needle) || has_ci(r->dns_query, needle) ||
         has_ci(r->process_name, needle) || has_ci(r->reg_key_path, needle);
}

static int suppression_process_name_matches(const char *expected, const char *actual,
                                            EdrEventType event_type) {
  if (!expected[0]) return 1;
  while (*expected && *actual &&
         tolower((unsigned char)*expected) == tolower((unsigned char)*actual)) {
    expected++;
    actual++;
  }
  if (*expected != '\0') return 0;
  if (*actual == '\0') return 1;
  /* Windows AMSI providers append an OS/runtime build suffix to script host
   * names (e.g. powershell.exe_10.0.26100.9949). Accept only strict dotted digits. */
  if (event_type != EDR_EVENT_SCRIPT_POWERSHELL || *actual != '_') return 0;
  actual++;
  if (!isdigit((unsigned char)*actual)) return 0;
  while (*actual) {
    if (isdigit((unsigned char)*actual)) {
      actual++;
    } else if (*actual == '.' && isdigit((unsigned char)*(actual + 1))) {
      actual++;
    } else {
      return 0;
    }
  }
  return 1;
}

static int suppression_counterexample_text_complete(const EdrBehaviorRecord *r) {
  /* An absent counterexample authorizes an exemption only when all searched
   * source text is available. A clipped tail may contain that counterexample. */
  static const char *fields[] = {
    "source.cmdline", "source.cmdline_quality_unknown", "source.exe_path",
    "source.file_path", "source.script_snippet", "source.net_dst",
    "source.dns_query", "source.process_name", "source.reg_key_path",
    "source.parent_name", "source.parent_path", "source.parent_cmdline",
    "source.username", "source.file_old_path", "source.old_file_path",
    "source.network_aux_path", "source.reg_value_name", "source.reg_value_data"
  };
  if (edr_behavior_p0_source_quality_hard_reject(r) ||
      (strcmp(r->source_completeness, "COMPLETE") != 0 &&
       strcmp(r->source_completeness, "COALESCED") != 0 &&
       strcmp(r->source_completeness, "TRUNCATED") != 0)) return 0;
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
    if (edr_behavior_source_field_truncated(r, fields[i])) return 0;
  }
  return 1;
}

static int suppression_counterexample_present(const EdrBehaviorRecord *r, const char *token) {
  /* Extra source fields can only veto an exemption; they do not expand the
   * existing positive-token surface that authorizes suppression. */
  return record_text_has_ci(r, token) || has_ci(r->parent_name, token) ||
         has_ci(r->parent_path, token) || has_ci(r->parent_cmdline, token) ||
         has_ci(r->username, token) || has_ci(r->file_old_path, token) ||
         has_ci(r->network_aux_path, token) || has_ci(r->reg_value_name, token) ||
         has_ci(r->reg_value_data, token);
}

static int suppression_tokens_match(const EdrBehaviorRecord *r, const char *start,
                                    const char *end, int must_be_present,
                                    int *any_contains) {
  while (start < end) {
    char token[256];
    size_t len = 0u;
    while (start < end && *start != '\x1d') {
      if ((unsigned char)*start < 0x20u || len + 1u >= sizeof(token)) return 0;
      token[len++] = *start++;
    }
    token[len] = '\0';
    if (start < end) start++;
    if (len) {
      *any_contains = 1;
      if (must_be_present ? !record_text_has_ci(r, token)
                          : suppression_counterexample_present(r, token)) return 0;
    }
  }
  return 1;
}

static int conditional_suppression_match(const EdrBehaviorRecord *r, char *reason_out,
                                         size_t reason_cap, int *action_out) {
  if (reason_out && reason_cap) {
    reason_out[0] = '\0';
  }
  if (action_out) {
    *action_out = 0;
  }
  if (!r) {
    return 0;
  }
  const char *rules = getenv("EDR_DETECTION_SUPPRESSION_RULES");
  if (!rules || !rules[0]) {
    return 0;
  }
  const char *p = rules;
  while (*p) {
    /* 一条规则到下一个 0x1e。 */
    const char *rule_end = p;
    while (*rule_end && *rule_end != '\x1e') {
      rule_end++;
    }
    /* Optional sixth field contains_none preserves counterexamples. */
    char target[96] = "", process[128] = "", action[32] = "", reason[96] = "";
    char *fields[4] = {target, process, action, reason};
    size_t caps[4] = {sizeof(target), sizeof(process), sizeof(action), sizeof(reason)};
    const char *q = p;
    int ok = 1;
    for (int fi = 0; fi < 4; fi++) {
      size_t k = 0u;
      while (q < rule_end && *q != '\x1f') {
        if (k + 1u >= caps[fi] || (unsigned char)*q < 0x20u) {
          ok = 0;
          break;
        }
        fields[fi][k++] = *q++;
      }
      fields[fi][k] = '\0';
      if (!ok || q == rule_end) { ok = 0; break; }
      q++;
    }
    /* The generic decision owns this ID. P0 rule IDs and event-reported
     * context cannot grant a generic suppression exemption. */
    if (target[0] && strcmp(target, EDR_DETECTION_DECISION_RULE_ID) != 0) ok = 0;
    if (process[0] && (edr_behavior_p0_source_quality_hard_reject(r) ||
                      edr_behavior_source_field_truncated(r, "source.process_name"))) ok = 0;
    if (!suppression_process_name_matches(process, r->process_name, r->type)) ok = 0;
    if (action[0] && strcmp(action, "downgrade") && strcmp(action, "drop")) ok = 0;
    int any_contains = 0;
    const char *all_end = q;
    while (all_end < rule_end && *all_end != '\x1f') all_end++;
    if (ok) ok = suppression_tokens_match(r, q, all_end, 1, &any_contains);
    if (ok && all_end < rule_end) {
      int any_none = 0;
      ok = suppression_tokens_match(r, all_end + 1, rule_end, 0, &any_none);
      if (any_none && !suppression_counterexample_text_complete(r)) ok = 0;
    }
    /* 至少要有一个收窄条件（进程或 contains），避免空规则全匹配。 */
    if (ok && (process[0] || any_contains)) {
      if (reason_out && reason_cap) {
        snprintf(reason_out, reason_cap, "%s", reason[0] ? reason : "conditional_suppression");
      }
      if (action_out) {
        *action_out = (strcmp(action, "drop") == 0) ? 1 : 0;
      }
      return 1;
    }
    if (*rule_end == '\x1e') {
      rule_end++;
    }
    p = rule_end;
  }
  return 0;
}

#define EDR_PROCESS_CONTEXT_SLOTS 256u
#define EDR_SUPPRESSION_COUNTER_SLOTS 64u

typedef struct {
  uint32_t pid;
  uint32_t ppid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
  int64_t last_ns;
  uint32_t events;
  uint8_t remote;
  uint8_t script_sensor;
  uint8_t tls_anomaly;
  uint8_t ransom_behavior;
  uint8_t ransom_recovery;
  uint8_t ransom_note;
  uint8_t security_product_kill;
  uint8_t webshell_semantic;
  uint8_t credential;
  uint8_t injection;
  uint8_t persistence;
  uint8_t shellcode;
  uint8_t pmfe;
} EdrProcessContextSlot;

typedef struct {
  char reason[96];
  char policy_version[64];
  uint32_t count;
} EdrSuppressionCounterSlot;

static EdrProcessContextSlot g_process_context[EDR_PROCESS_CONTEXT_SLOTS];
static EdrSuppressionCounterSlot g_suppression_counters[EDR_SUPPRESSION_COUNTER_SLOTS];
static uint64_t g_process_context_seq;

typedef struct {
  int score;
  int recovery_tamper;
  int security_product_kill;
  int ransom_file_burst;
  int ransom_note;
  int ransom_note_burst;
  int lolbin_or_script;
  int exfil_or_remote;
  int context_correlated;
} EdrRansomChainSignal;

static int64_t process_context_window_ns(void) {
  const char *env = getenv("EDR_DETECTION_CONTEXT_WINDOW_S");
  long sec = env && env[0] ? strtol(env, NULL, 10) : 900L;
  if (sec <= 0L) {
    sec = 900L;
  }
  if (sec > 3600L) {
    sec = 3600L;
  }
  return (int64_t)sec * 1000000000LL;
}

static int64_t record_time_or_seq(const EdrBehaviorRecord *r) {
  if (r && r->event_time_ns > 0) {
    return r->event_time_ns;
  }
  return (int64_t)(++g_process_context_seq);
}

static int process_context_record_generation_known(const EdrBehaviorRecord *r) {
  return r && r->pid != 0u && r->process_start_key != 0u &&
         r->process_creation_filetime_100ns != 0u;
}

static const EdrProcessContextSlot *process_context_lookup(const EdrBehaviorRecord *r,
                                                           int64_t now_ns) {
  if (!process_context_record_generation_known(r)) {
    return NULL;
  }
  int64_t win = process_context_window_ns();
  for (size_t i = 0; i < EDR_PROCESS_CONTEXT_SLOTS; i++) {
    const EdrProcessContextSlot *s = &g_process_context[i];
    if (s->pid != r->pid || s->process_start_key != r->process_start_key ||
        s->process_creation_filetime_100ns != r->process_creation_filetime_100ns ||
        s->events == 0u) {
      continue;
    }
    if (s->last_ns <= 0 || now_ns <= 0 || now_ns - s->last_ns <= win) {
      return s;
    }
  }
  return NULL;
}

static uint32_t ransomware_tree_root_pid(const EdrBehaviorRecord *r, const EdrProcessContextSlot *parent_ctx) {
  if (!r) {
    return 0u;
  }
  if (r->ppid != 0u && parent_ctx && parent_ctx->events > 0u) {
    return r->ppid;
  }
  if (r->grandparent_pid != 0u) {
    return r->grandparent_pid;
  }
  if (r->ppid != 0u && !has_ci(r->parent_name, "services.exe") && !has_ci(r->parent_name, "svchost.exe")) {
    return r->ppid;
  }
  return r->pid;
}

static void process_context_update(const EdrBehaviorRecord *r, int64_t now_ns, int remote, int script_sensor,
                                   int tls_anomaly, int ransom_behavior, int ransom_recovery, int ransom_note,
                                   int security_product_kill, int webshell_semantic, int credential,
                                   int injection, int persistence) {
  if (!process_context_record_generation_known(r)) {
    return;
  }
  EdrProcessContextSlot *empty = NULL;
  EdrProcessContextSlot *oldest = &g_process_context[0];
  for (size_t i = 0; i < EDR_PROCESS_CONTEXT_SLOTS; i++) {
    EdrProcessContextSlot *s = &g_process_context[i];
    if (s->pid == r->pid && s->process_start_key == r->process_start_key &&
        s->process_creation_filetime_100ns == r->process_creation_filetime_100ns) {
      if (r->ppid != 0u) {
        s->ppid = r->ppid;
      }
      s->last_ns = now_ns;
      s->events++;
      s->remote |= remote ? 1u : 0u;
      s->script_sensor |= script_sensor ? 1u : 0u;
      s->tls_anomaly |= tls_anomaly ? 1u : 0u;
      s->ransom_behavior |= ransom_behavior ? 1u : 0u;
      s->ransom_recovery |= ransom_recovery ? 1u : 0u;
      s->ransom_note |= ransom_note ? 1u : 0u;
      s->security_product_kill |= security_product_kill ? 1u : 0u;
      s->webshell_semantic |= webshell_semantic ? 1u : 0u;
      s->credential |= credential ? 1u : 0u;
      s->injection |= injection ? 1u : 0u;
      s->persistence |= persistence ? 1u : 0u;
      s->shellcode |= (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) ? 1u : 0u;
      s->pmfe |= (r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0]) ? 1u : 0u;
      return;
    }
    if (s->events == 0u && empty == NULL) {
      empty = s;
    }
    if (s->last_ns < oldest->last_ns) {
      oldest = s;
    }
  }
  EdrProcessContextSlot *s = empty ? empty : oldest;
  memset(s, 0, sizeof(*s));
  s->pid = r->pid;
  s->ppid = r->ppid;
  s->process_start_key = r->process_start_key;
  s->process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  s->last_ns = now_ns;
  s->events = 1u;
  s->remote = remote ? 1u : 0u;
  s->script_sensor = script_sensor ? 1u : 0u;
  s->tls_anomaly = tls_anomaly ? 1u : 0u;
  s->ransom_behavior = ransom_behavior ? 1u : 0u;
  s->ransom_recovery = ransom_recovery ? 1u : 0u;
  s->ransom_note = ransom_note ? 1u : 0u;
  s->security_product_kill = security_product_kill ? 1u : 0u;
  s->webshell_semantic = webshell_semantic ? 1u : 0u;
  s->credential = credential ? 1u : 0u;
  s->injection = injection ? 1u : 0u;
  s->persistence = persistence ? 1u : 0u;
  s->shellcode = (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) ? 1u : 0u;
  s->pmfe = (r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0]) ? 1u : 0u;
}

static EdrRansomChainSignal ransom_chain_signal(const EdrBehaviorRecord *r,
                                                const EdrProcessContextSlot *ctx,
                                                const EdrProcessContextSlot *parent_ctx,
                                                int recovery, int burst, int note, int note_burst,
                                                int security_kill, int remote,
                                                int script, int script_sensor,
                                                int exfil) {
  EdrRansomChainSignal sig;
  memset(&sig, 0, sizeof(sig));
  sig.recovery_tamper = recovery || (ctx && ctx->ransom_recovery) || (parent_ctx && parent_ctx->ransom_recovery);
  sig.security_product_kill =
      security_kill || (ctx && ctx->security_product_kill) || (parent_ctx && parent_ctx->security_product_kill);
  sig.ransom_file_burst = burst || (ctx && ctx->ransom_behavior) || (parent_ctx && parent_ctx->ransom_behavior);
  sig.ransom_note = note || (ctx && ctx->ransom_note) || (parent_ctx && parent_ctx->ransom_note);
  sig.ransom_note_burst = note_burst;
  sig.lolbin_or_script = script || script_sensor || is_lolbin(r->process_name[0] ? r->process_name : r->exe_path) ||
                         (ctx && ctx->script_sensor) || (parent_ctx && parent_ctx->script_sensor);
  sig.exfil_or_remote = exfil || remote || (ctx && ctx->remote) || (parent_ctx && parent_ctx->remote);
  sig.context_correlated = ((ctx && ctx->events > 1u) || (parent_ctx && parent_ctx->events > 0u)) &&
                           ((sig.recovery_tamper && (sig.ransom_file_burst || sig.ransom_note)) ||
                            (sig.security_product_kill && (sig.ransom_file_burst || sig.exfil_or_remote)) ||
                            (sig.ransom_file_burst && sig.ransom_note));

  if (sig.recovery_tamper) {
    sig.score += 40;
  }
  if (sig.security_product_kill) {
    sig.score += 35;
  }
  if (sig.ransom_file_burst) {
    sig.score += 30;
  }
  if (sig.ransom_note_burst) {
    sig.score += 35;
  } else if (sig.ransom_note) {
    sig.score += 20;
  }
  if (sig.ransom_note_burst && sig.ransom_file_burst) {
    sig.score += 10;
  }
  if (sig.ransom_note && !sig.ransom_note_burst && !sig.ransom_file_burst &&
      !sig.recovery_tamper && !sig.security_product_kill) {
    sig.score -= 5;
  }
  if (sig.score < 0) {
    sig.score = 0;
  }
  if (sig.lolbin_or_script) {
    sig.score += 20;
  }
  if (sig.exfil_or_remote) {
    sig.score += 15;
  }
  if (sig.context_correlated) {
    sig.score += 10;
  }
  if (sig.score > 100) {
    sig.score = 100;
  }
  return sig;
}

static void add_reason(char *dst, size_t cap, const char *s) {
  if (!dst || cap == 0u || !s || !s[0]) {
    return;
  }
  size_t l = strlen(dst);
  if (l > 0u && l + 1u < cap) {
    dst[l++] = ',';
    dst[l] = '\0';
  }
  if (l + 1u < cap) {
    snprintf(dst + l, cap - l, "%s", s);
  }
}

/* Event Quality Score: 把 evaluate 累积的 reason 列表分流为 signal/noise，
 * 并归一化出 0~100 的上传价值分与 selection_action。降分（noise）token 取自
 * 各 suppression 分支写入 out->reason 的标签。 */
static int reason_token_is_noise(const char *tok) {
  static const char *kNoise[] = {
      "false_positive_feedback_policy", "management_tool_noise",
      "rmm_enterprise_allowlist_policy", "allowlisted_path",
      "lolbin_without_combo_condition", "conditional_suppression",
  };
  for (size_t i = 0; i < sizeof(kNoise) / sizeof(kNoise[0]); i++) {
    if (strcmp(tok, kNoise[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

static uint8_t reason_token_noise_weight(const char *tok) {
  if (strcmp(tok, "false_positive_feedback_policy") == 0) {
    return 40u;
  }
  if (strcmp(tok, "rmm_enterprise_allowlist_policy") == 0 ||
      strcmp(tok, "allowlisted_path") == 0) {
    return 30u;
  }
  if (strcmp(tok, "management_tool_noise") == 0 ||
      strcmp(tok, "lolbin_without_combo_condition") == 0) {
    return 20u;
  }
  if (strcmp(tok, "conditional_suppression") == 0) {
    return 40u;
  }
  return 0u;
}

static void compute_event_quality(const EdrBehaviorRecord *r, EdrDetectionDecision *out,
                                  int p0_proven_miss) {
  out->signal_reasons[0] = '\0';
  out->noise_reasons[0] = '\0';
  uint32_t supp = 0u;
  const char *p = out->reason;
  char tok[96];
  while (*p) {
    size_t n = 0u;
    while (*p && *p != ',' && n + 1u < sizeof(tok)) {
      tok[n++] = *p++;
    }
    tok[n] = '\0';
    while (*p && *p != ',') {
      p++; /* 丢弃超长 token 余部，保持 token 边界 */
    }
    if (*p == ',') {
      p++;
    }
    if (tok[0] == '\0' || strcmp(tok, "baseline") == 0) {
      continue;
    }
    if (reason_token_is_noise(tok)) {
      add_reason(out->noise_reasons, sizeof(out->noise_reasons), tok);
      supp += reason_token_noise_weight(tok);
    } else {
      add_reason(out->signal_reasons, sizeof(out->signal_reasons), tok);
    }
  }
  if (supp > 100u) {
    supp = 100u;
  }
  out->suppression_score = (uint8_t)supp;

  long sc = (long)(out->confidence * 100.0f + 0.5f);
  if (sc < 0) {
    sc = 0;
  }
  if (sc > 100) {
    sc = 100;
  }
  out->event_quality_score = (uint8_t)sc;

  const char *action;
  if (out->drop) {
    action = "drop";
  } else if (out->event_quality_score >= 80u) {
    action = "emit_alert";
  } else if (out->event_quality_score >= 50u) {
    action = "emit_context";
  } else if (out->event_quality_score >= 20u) {
    action = "local_only";
  } else {
    action = "drop";
  }
  /* A reserved transport lane is not a rule hit. Once the authenticated
   * matcher proves a miss on complete generation-bound facts, an ordinary
   * baseline or user-writable-path hint retains its original local-only
   * score. Office/browser ancestry, combined signals and unknown source
   * quality still keep their conservative admission. */
  int priority_only = p0_proven_miss && r && r->pid && r->process_start_key &&
      r->process_creation_filetime_100ns &&
      strcmp(r->source_completeness, "COMPLETE") == 0 &&
      !r->collector_evidence_gate[0] && !r->source_truncated_fields[0] &&
      !r->pmfe_snapshot[0] && !r->cert_revoked_ancestor &&
      !out->has_remote && !out->context_correlated && !out->persistence_change &&
      (strcmp(out->reason, "baseline") == 0 ||
       (strcmp(out->reason, "suspicious_parent_or_user_path") == 0 &&
        !suspicious_parent_name(r))) &&
      out->event_quality_score <= 32u;
  /* Transport priority reserves scheduling capacity; it never proves a
   * detector fired. Actual P0 rule alerts use the authenticated direct emitter.
   * This heuristic action remains score based for local detection consumers. */
  out->p0_miss_local_only = priority_only && r->priority == 0u &&
      strcmp(action, "local_only") == 0;
  if (out->suppress && strcmp(action, "emit_alert") == 0) {
    action = "emit_context";
  }
  /* PMFE 跟进结果必须回传以关闭/更新源告警；非可疑结果只发上下文，不产生新告警。 */
  if (r && r->type == EDR_EVENT_PMFE_SCAN_RESULT &&
      strstr(r->script_snippet, "followup_only=1") != NULL &&
      strstr(r->script_snippet, "pmfe_verdict=suspicious") == NULL) {
    action = "emit_context";
  }
  if (!out->drop && !out->suppress && edr_behavior_linux_syscall_reportable(r))
    action = "emit_context";
  snprintf(out->selection_action, sizeof(out->selection_action), "%s", action);
}

static uint32_t next_suppression_hit_count(const char *reason, const char *policy_version) {
  const char *r = reason ? reason : "";
  const char *p = policy_version ? policy_version : "";
  EdrSuppressionCounterSlot *empty = NULL;
  for (size_t i = 0; i < EDR_SUPPRESSION_COUNTER_SLOTS; i++) {
    EdrSuppressionCounterSlot *s = &g_suppression_counters[i];
    if (s->count == 0u) {
      if (!empty) {
        empty = s;
      }
      continue;
    }
    if (strcmp(s->reason, r) == 0 && strcmp(s->policy_version, p) == 0) {
      if (s->count < UINT32_MAX) {
        s->count++;
      }
      return s->count;
    }
  }
  EdrSuppressionCounterSlot *s = empty ? empty : &g_suppression_counters[0];
  memset(s, 0, sizeof(*s));
  snprintf(s->reason, sizeof(s->reason), "%s", r);
  snprintf(s->policy_version, sizeof(s->policy_version), "%s", p);
  s->count = 1u;
  return s->count;
}

static const char *suppression_rollback_env(const char *policy_env) {
  if (policy_env && strcmp(policy_env, "EDR_DETECTION_RMM_POLICY_VERSION") == 0) {
    const char *rmm = getenv("EDR_DETECTION_RMM_ROLLBACK_VERSION");
    if (rmm && rmm[0]) {
      return rmm;
    }
  }
  if (policy_env && strcmp(policy_env, "EDR_DETECTION_FP_POLICY_VERSION") == 0) {
    const char *fp = getenv("EDR_DETECTION_FP_ROLLBACK_VERSION");
    if (fp && fp[0]) {
      return fp;
    }
  }
  return getenv("EDR_DETECTION_ROLLBACK_VERSION");
}

static void set_suppression(EdrDetectionDecision *out, float score_before, const char *reason, const char *policy_env) {
  if (!out) {
    return;
  }
  out->suppress = 1u;
  if (out->suppression_reason[0] == '\0' && reason && reason[0]) {
    snprintf(out->suppression_reason, sizeof(out->suppression_reason), "%s", reason);
  }
  if (out->confidence_before_suppression <= 0.0f) {
    out->confidence_before_suppression = score_before;
  }
  if (out->suppression_policy_version[0] == '\0') {
    const char *version = policy_env && policy_env[0] ? getenv(policy_env) : NULL;
    if ((!version || !version[0]) && strcmp(policy_env ? policy_env : "", "EDR_DETECTION_RMM_POLICY_VERSION") != 0) {
      version = getenv("EDR_DETECTION_POLICY_VERSION");
    }
    if (version && version[0]) {
      snprintf(out->suppression_policy_version, sizeof(out->suppression_policy_version), "%s", version);
    }
  }
  if (out->suppression_rollback_version[0] == '\0') {
    const char *rollback = suppression_rollback_env(policy_env);
    if (rollback && rollback[0]) {
      snprintf(out->suppression_rollback_version, sizeof(out->suppression_rollback_version), "%s", rollback);
    }
  }
  if (out->suppression_hit_count == 0u) {
    out->suppression_hit_count =
        next_suppression_hit_count(out->suppression_reason, out->suppression_policy_version);
  }
}

/* One cursor per document. A full buffer stays NUL-terminated at cap-1,
 * so the caller still takes the whole-field projection path on overflow. */
typedef struct {
  char *data;
  size_t cap;
  size_t used;
} ContextWriter;

static void json_cat(ContextWriter *w, const char *fmt, ...) {
  size_t room = w->cap - w->used;
  if (room <= 1u) return;
  char *tail = w->data + w->used;
  if (!strchr(fmt, '%')) {
    size_t n = strlen(fmt);
    if (n >= room) n = room - 1u;
    memcpy(tail, fmt, n);
    tail[n] = '\0';
    w->used += n;
    return;
  }
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(tail, room, fmt, ap);
  va_end(ap);
  if (n < 0) {
    tail[room - 1u] = '\0';
    w->used += strlen(tail);
    return;
  }
  w->used += (size_t)n < room ? (size_t)n : room - 1u;
}

static void json_char(ContextWriter *w, char c) {
  if (w->used + 1u >= w->cap) return;
  w->data[w->used++] = c;
  w->data[w->used] = '\0';
}

static size_t json_utf8_sequence_length(const unsigned char *s) {
  if (s[0] < 0x80u) return 1u;
  if (s[0] >= 0xc2u && s[0] <= 0xdfu &&
      (s[1] & 0xc0u) == 0x80u) return 2u;
  if (s[0] == 0xe0u && s[1] >= 0xa0u && s[1] <= 0xbfu &&
      (s[2] & 0xc0u) == 0x80u) return 3u;
  if (((s[0] >= 0xe1u && s[0] <= 0xecu) ||
       (s[0] >= 0xeeu && s[0] <= 0xefu)) &&
      (s[1] & 0xc0u) == 0x80u && (s[2] & 0xc0u) == 0x80u) return 3u;
  if (s[0] == 0xedu && s[1] >= 0x80u && s[1] <= 0x9fu &&
      (s[2] & 0xc0u) == 0x80u) return 3u;
  if (s[0] == 0xf0u && s[1] >= 0x90u && s[1] <= 0xbfu &&
      (s[2] & 0xc0u) == 0x80u && (s[3] & 0xc0u) == 0x80u) return 4u;
  if (s[0] >= 0xf1u && s[0] <= 0xf3u &&
      (s[1] & 0xc0u) == 0x80u && (s[2] & 0xc0u) == 0x80u &&
      (s[3] & 0xc0u) == 0x80u) return 4u;
  if (s[0] == 0xf4u && s[1] >= 0x80u && s[1] <= 0x8fu &&
      (s[2] & 0xc0u) == 0x80u && (s[3] & 0xc0u) == 0x80u) return 4u;
  return 0u;
}

static int json_utf8_valid(const char *s) {
  const unsigned char *p = (const unsigned char *)(s ? s : "");
  while (*p) {
    size_t n = json_utf8_sequence_length(p);
    if (n == 0u) return 0;
    p += n;
  }
  return 1;
}

static void json_str(ContextWriter *w, const char *s, size_t max_chars) {
  json_char(w, '"');
  if (!s) {
    s = "";
  }
  size_t emitted = 0u;
  while (*s && emitted < max_chars && w->used + 1u < w->cap) {
    const unsigned char *u = (const unsigned char *)s;
    size_t sequence_length = json_utf8_sequence_length(u);
    if (sequence_length == 0u) {
      json_cat(w, "\\ufffd");
      s++;
      emitted++;
      continue;
    }
    if (emitted + sequence_length > max_chars) break;
    unsigned char c = *u;
    if (c == '"' || c == '\\') {
      json_char(w, '\\');
      json_char(w, (char)c);
    } else if (c < 0x20u) {
      static const char hex[] = "0123456789abcdef";
      json_cat(w, "\\u00%c%c", hex[c >> 4u], hex[c & 0x0fu]);
    } else {
      for (size_t i = 0u; i < sequence_length; i++) {
        json_char(w, s[i]);
      }
    }
    s += sequence_length;
    emitted += sequence_length;
  }
  json_char(w, '"');
}

static void json_record_str(ContextWriter *w, const char *s,
                            size_t placeholder_limit, int complete) {
  json_str(w, s, complete ? (size_t)-1 : placeholder_limit);
}

/* 把逗号分隔的 reason 串序列化为 JSON 字符串数组：a,b,c -> ["a","b","c"]。 */
static void json_reason_array(ContextWriter *w, const char *csv) {
  json_char(w, '[');
  const char *p = csv ? csv : "";
  char tok[96];
  int first = 1;
  while (*p) {
    size_t n = 0u;
    while (*p && *p != ',' && n + 1u < sizeof(tok)) {
      tok[n++] = *p++;
    }
    tok[n] = '\0';
    while (*p && *p != ',') {
      p++;
    }
    if (*p == ',') {
      p++;
    }
    if (tok[0] == '\0') {
      continue;
    }
    if (!first) {
      json_char(w, ',');
    }
    json_str(w, tok, sizeof(tok));
    first = 0;
  }
  json_char(w, ']');
}

static int detail_value(const char *text, const char *key, char *out, size_t cap) {
  if (!text || !key || !out || cap == 0u) {
    return 0;
  }
  out[0] = '\0';
  size_t kl = strlen(key);
  if (kl == 0u) {
    return 0;
  }
  for (const char *p = text; *p; p++) {
    if ((p == text || p[-1] == ' ' || p[-1] == '\n' || p[-1] == '|') && strncmp(p, key, kl) == 0 && p[kl] == '=') {
      const char *v = p + kl + 1u;
      size_t n = 0u;
      while (v[n] && v[n] != ' ' && v[n] != '\n' && v[n] != '\r' && v[n] != '|') {
        n++;
      }
      if (n >= cap) {
        n = cap - 1u;
      }
      memcpy(out, v, n);
      out[n] = '\0';
      return out[0] != '\0';
    }
  }
  return 0;
}

static int has_script_ws_padding_indicator(const EdrBehaviorRecord *r) {
  char val[16];
  if (!r || !has_script_sensor_indicator(r)) {
    return 0;
  }
  return detail_value(r->script_snippet, "script_ws_padding", val, sizeof(val)) &&
      strcmp(val, "1") == 0;
}

static const char *engine_name(const EdrBehaviorRecord *r) {
  if (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) {
    return "shellcode";
  }
  if (r->type == EDR_EVENT_WEBSHELL_DETECTED) {
    return "webshell";
  }
  if (r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0]) {
    return "pmfe";
  }
  return "p0_rule";
}

static void build_recommended_forensics(ContextWriter *w, const EdrBehaviorRecord *r, const EdrDetectionDecision *d,
                                        const EdrDetectionTrigger *t) {
  int first = 1;
#define ADD_ACTION(name)                          \
  do {                                            \
    json_cat(w, "%s\"%s\"", first ? "" : ",", name); \
    first = 0;                                    \
  } while (0)
  ADD_ACTION("process_tree");
  ADD_ACTION("timeline_window");
  if (r->file_path[0] || r->exe_path[0]) {
    ADD_ACTION("targeted_files");
  }
  if (r->type == EDR_EVENT_WEBSHELL_DETECTED) {
    ADD_ACTION("webshell_files");
  }
  if (d->has_remote || r->dns_query[0] || r->net_dst[0]) {
    ADD_ACTION("ioc_lookup");
  }
  if (t && t->pmfe_scan) {
    ADD_ACTION("pmfe_scan");
  }
  if (t && t->single_process_minidump) {
    ADD_ACTION("single_process_minidump_if_needed");
  }
  if (has_script_sensor_indicator(r)) {
    ADD_ACTION("script_content");
  }
  if (has_tls_anomaly_indicator(r)) {
    ADD_ACTION("tls_certificate");
  }
  if (has_ransom_burst_indicator(r)) {
    ADD_ACTION("ransom_activity");
  }
  if (has_remote_smb_ransom_indicator(r)) {
    ADD_ACTION("smb_session_review");
  }
  if (has_ransom_recovery_tamper_indicator(r)) {
    ADD_ACTION("recovery_tamper_evidence");
  }
  if (has_security_product_kill_indicator(r)) {
    ADD_ACTION("security_product_termination_evidence");
  }
  if (has_ransom_note_indicator(r)) {
    ADD_ACTION("ransom_note_artifacts");
  }
  if (has_webshell_semantic_indicator(r)) {
    ADD_ACTION("webshell_semantics");
  }
  if (d->persistence_change || has_persistence_change_indicator(r)) {
    ADD_ACTION("persistence_changes");
  }
  if (has_silverfox_indicator(r)) {
    ADD_ACTION("driver_inventory");
    ADD_ACTION("silverfox_artifact_review");
  } else if (has_byovd_service_driver_indicator(r)) {
    ADD_ACTION("driver_inventory");
  }
#undef ADD_ACTION
}

static void build_detection_context_full(EdrBehaviorRecord *r, const EdrDetectionDecision *d,
                                         const EdrDetectionTrigger *t, char *context,
                                         size_t context_capacity, int complete_record_text) {
  ContextWriter writer = {context, context_capacity, 0u};
  context[0] = '\0';
  int linux_canary_alert = r->linux_canary_mutation &&
      strcmp(d->selection_action, "emit_alert") == 0 &&
      edr_policy_v2_mode_for_category("impact") >= EDR_POLICY_MODE_ALERT;
  char evidence_detector[48];
  char evidence_rule[96];
  char evidence_score[32];
  char evidence_proto[48];
  char evidence_mitre[32];
  char evidence_forensic[32];
  char evidence_pcap_status[32];
  char evidence_pcap_object_key[512];
  char evidence_payload_sha256[96];
  char evidence_preview_hex[192];
  char evidence_stem[192];
  char evidence_frames[32];
  char attrib_schema[64];
  char attrib_cve[64];
  char attrib_family[96];
  char attrib_product[96];
  char attrib_vector[48];
  char attrib_confidence[24];
  char attrib_source[32];
  char attrib_basis[160];
  char evidence_service[128];
  char evidence_action[64];
  char evidence_url[256];
  char evidence_alert_id[96];
  char evidence_file_fp[96];
  char evidence_file_uploaded[24];
  char evidence_object_key[512];
  char evidence_local_path[512];
  char evidence_ast_score[32];
  char evidence_token_score[32];
  char evidence_pmfe_recommended[16];
  char evidence_pmfe_trigger[48];
  char evidence_pmfe_status[32];
  char pmfe_stomp[32];
  char pmfe_mz[32];
  char pmfe_elf[32];
  char pmfe_dns_ascii[32];
  char pmfe_dns_utf16[32];
  char pmfe_dns_wire[32];
  char pmfe_dns_best[32];
  char pmfe_dns_sample[128];
  char pmfe_dns_owner[128];
  char pmfe_ave[32];
  char pmfe_entropy[32];
  char pmfe_regions[32];
  char pmfe_private_exec[32];
  char pmfe_private_exec_image_hits[32];
  char pmfe_private_exec_thread_starts[32];
  char pmfe_cow_dirty_image_pages[32];
  char pmfe_hw_breakpoint_threads[32];
  char pmfe_sensitive_handle_hits[32];
  char pmfe_module_integrity_scope[32];
  char pmfe_injection_status[32];
  char pmfe_memfd_exec[32];
  char pmfe_deleted_exec[32];
  char pmfe_thread_start_matches[32];
  char pmfe_read_failures[32];
  char pmfe_injection_observed[8];
  char pmfe_module_consistency[64];
  char pmfe_source_alert_id[64];
  char pmfe_status[32];
  char pmfe_verdict[32];
  char pmfe_followup[8];
  int script_sensor = has_script_sensor_indicator(r);
  int tls_anomaly = has_tls_anomaly_indicator(r);
  int ransom_canary = has_ransom_canary_indicator(r);
  int ransom_counter_allowlisted = has_ransom_counter_allowlist_indicator(r);
  int ransom_signer_allowlisted = has_ransom_signer_allowlist_indicator(r);
  int ransom_burst = has_ransom_burst_indicator(r);
  int extension_changed = has_extension_change_indicator(r);
  int high_content_entropy = has_high_content_entropy_indicator(r);
  int ransom_recovery = has_ransom_recovery_tamper_indicator(r);
  int ransom_note = has_ransom_note_indicator(r);
  int ransom_note_burst = has_ransom_note_burst_indicator(r);
  int security_kill = has_security_product_kill_indicator(r);
  int wfp_5447_tamper = has_wfp_5447_tamper_indicator(r);
  int byovd_driver = has_byovd_service_driver_indicator(r);
  int tamper_kill = security_kill || wfp_5447_tamper || byovd_driver;
  int webshell_semantic = has_webshell_semantic_indicator(r);
  int persistence = has_persistence_change_indicator(r);
  int silverfox = has_silverfox_indicator(r);
  int64_t now_ns = r->event_time_ns > 0 ? r->event_time_ns : 0;
  const EdrProcessContextSlot *ctx = process_context_lookup(r, now_ns);
  /* BehaviorRecord does not carry the parent's immutable generation tuple.
   * A PID-only parent lookup can cross PID reuse, so parent correlation must
   * use only parent evidence already bound to this record by the process tree. */
  const EdrProcessContextSlot *parent_ctx = NULL;
  uint32_t tree_root_pid = ransomware_tree_root_pid(r, parent_ctx);
  int chain_candidate_score = ransom_chain_candidate_threshold();
  int chain_p0_score = ransom_chain_p0_threshold();
  EdrRansomChainSignal ransom_chain =
      ransom_chain_signal(r, ctx, parent_ctx, ransom_recovery, ransom_burst, ransom_note, ransom_note_burst, tamper_kill,
                          d->has_remote ? 1 : 0, has_lolbin_script_indicator(r), script_sensor,
                          has_exfil_indicator(r));
  char note_count_buf[32];
  char file_rate_buf[32];
  char ext_burst_buf[32];
  char dir_burst_buf[32];
  char entropy_delta_buf[32];
  char high_entropy_ratio_buf[32];
  char path_entropy_buf[32];
  char content_entropy_buf[32];
  char content_sample_bytes_buf[32];
  char content_sample_regions_buf[16];
  char content_sample_file_bytes_buf[32];
  char evidence_version_buf[16];
  char file_event_count_buf[32];
  char unique_file_count_buf[32];
  char sampled_file_count_buf[32];
  char content_changed_file_count_buf[32];
  char confirmation_basis_buf[32];
  char old_ext_buf[32];
  char new_ext_buf[32];
  char signer_buf[160];
  char signature_status_buf[96];
  char ransomware_kind_buf[64];
  char ransomware_severity_buf[16];
  evidence_detector[0] = '\0';
  evidence_rule[0] = '\0';
  evidence_score[0] = '\0';
  evidence_proto[0] = '\0';
  evidence_mitre[0] = '\0';
  evidence_forensic[0] = '\0';
  evidence_pcap_status[0] = '\0';
  evidence_pcap_object_key[0] = '\0';
  evidence_payload_sha256[0] = '\0';
  evidence_preview_hex[0] = '\0';
  evidence_stem[0] = '\0';
  evidence_frames[0] = '\0';
  attrib_schema[0] = '\0';
  attrib_cve[0] = '\0';
  attrib_family[0] = '\0';
  attrib_product[0] = '\0';
  attrib_vector[0] = '\0';
  attrib_confidence[0] = '\0';
  attrib_source[0] = '\0';
  attrib_basis[0] = '\0';
  evidence_service[0] = '\0';
  evidence_action[0] = '\0';
  evidence_url[0] = '\0';
  evidence_alert_id[0] = '\0';
  evidence_file_fp[0] = '\0';
  evidence_file_uploaded[0] = '\0';
  evidence_object_key[0] = '\0';
  evidence_local_path[0] = '\0';
  evidence_ast_score[0] = '\0';
  evidence_token_score[0] = '\0';
  evidence_pmfe_recommended[0] = '\0';
  evidence_pmfe_trigger[0] = '\0';
  evidence_pmfe_status[0] = '\0';
  pmfe_stomp[0] = '\0';
  pmfe_mz[0] = '\0';
  pmfe_elf[0] = '\0';
  pmfe_dns_ascii[0] = '\0';
  pmfe_dns_utf16[0] = '\0';
  pmfe_dns_wire[0] = '\0';
  pmfe_dns_best[0] = '\0';
  pmfe_dns_sample[0] = '\0';
  pmfe_dns_owner[0] = '\0';
  pmfe_ave[0] = '\0';
  pmfe_entropy[0] = '\0';
  pmfe_regions[0] = '\0';
  pmfe_private_exec[0] = '\0';
  pmfe_private_exec_image_hits[0] = '\0';
  pmfe_private_exec_thread_starts[0] = '\0';
  pmfe_cow_dirty_image_pages[0] = '\0';
  pmfe_hw_breakpoint_threads[0] = '\0';
  pmfe_sensitive_handle_hits[0] = '\0';
  pmfe_module_integrity_scope[0] = '\0';
  pmfe_injection_status[0] = '\0';
  pmfe_memfd_exec[0] = '\0';
  pmfe_deleted_exec[0] = '\0';
  pmfe_thread_start_matches[0] = '\0';
  pmfe_read_failures[0] = '\0';
  pmfe_injection_observed[0] = '\0';
  pmfe_module_consistency[0] = '\0';
  pmfe_source_alert_id[0] = '\0';
  pmfe_status[0] = '\0';
  pmfe_verdict[0] = '\0';
  pmfe_followup[0] = '\0';
  detail_value(r->script_snippet, "ransom_note_count", note_count_buf, sizeof(note_count_buf));
  detail_value(r->script_snippet, "file_rate", file_rate_buf, sizeof(file_rate_buf));
  detail_value(r->script_snippet, "ext_burst", ext_burst_buf, sizeof(ext_burst_buf));
  detail_value(r->script_snippet, "dir_burst", dir_burst_buf, sizeof(dir_burst_buf));
  detail_value(r->script_snippet, "entropy_delta", entropy_delta_buf, sizeof(entropy_delta_buf));
  detail_value(r->script_snippet, "high_entropy_ratio", high_entropy_ratio_buf, sizeof(high_entropy_ratio_buf));
  detail_value(r->script_snippet, "path_entropy", path_entropy_buf, sizeof(path_entropy_buf));
  detail_value(r->script_snippet, "content_entropy", content_entropy_buf, sizeof(content_entropy_buf));
  detail_value(r->script_snippet, "content_sample_bytes", content_sample_bytes_buf, sizeof(content_sample_bytes_buf));
  detail_value(r->script_snippet, "content_sample_regions", content_sample_regions_buf, sizeof(content_sample_regions_buf));
  detail_value(r->script_snippet, "content_sample_file_bytes", content_sample_file_bytes_buf, sizeof(content_sample_file_bytes_buf));
  detail_value(r->script_snippet, "ransom_evidence_version", evidence_version_buf, sizeof(evidence_version_buf));
  detail_value(r->script_snippet, "file_event_count", file_event_count_buf, sizeof(file_event_count_buf));
  detail_value(r->script_snippet, "unique_file_count", unique_file_count_buf, sizeof(unique_file_count_buf));
  detail_value(r->script_snippet, "sampled_file_count", sampled_file_count_buf, sizeof(sampled_file_count_buf));
  detail_value(r->script_snippet, "content_changed_file_count", content_changed_file_count_buf, sizeof(content_changed_file_count_buf));
  detail_value(r->script_snippet, "confirmation_basis", confirmation_basis_buf, sizeof(confirmation_basis_buf));
  detail_value(r->script_snippet, "old_ext", old_ext_buf, sizeof(old_ext_buf));
  detail_value(r->script_snippet, "new_ext", new_ext_buf, sizeof(new_ext_buf));
  detail_value(r->script_snippet, "signer", signer_buf, sizeof(signer_buf));
  detail_value(r->script_snippet, "signature_status", signature_status_buf, sizeof(signature_status_buf));
  detail_value(r->script_snippet, "ransomware_kind", ransomware_kind_buf, sizeof(ransomware_kind_buf));
  detail_value(r->script_snippet, "ransomware_severity", ransomware_severity_buf, sizeof(ransomware_severity_buf));
  int rmm_policy = rmm_enterprise_policy_match(r);
  int fp_feedback = false_positive_feedback_match(r);
  const char *rmm_policy_version = getenv("EDR_DETECTION_RMM_POLICY_VERSION");
  const char *fp_policy_version = getenv("EDR_DETECTION_FP_POLICY_VERSION");
  detail_value(r->script_snippet, "detector", evidence_detector, sizeof(evidence_detector));
  detail_value(r->script_snippet, "rule", evidence_rule, sizeof(evidence_rule));
  detail_value(r->script_snippet, "score", evidence_score, sizeof(evidence_score));
  detail_value(r->script_snippet, "proto", evidence_proto, sizeof(evidence_proto));
  detail_value(r->script_snippet, "mitre", evidence_mitre, sizeof(evidence_mitre));
  detail_value(r->script_snippet, "forensic", evidence_forensic, sizeof(evidence_forensic));
  detail_value(r->script_snippet, "stem", evidence_stem, sizeof(evidence_stem));
  detail_value(r->script_snippet, "frames", evidence_frames, sizeof(evidence_frames));
  detail_value(r->script_snippet, "pcap_status", evidence_pcap_status, sizeof(evidence_pcap_status));
  detail_value(r->script_snippet, "pcap_object_key", evidence_pcap_object_key, sizeof(evidence_pcap_object_key));
  detail_value(r->script_snippet, "payload_sha256", evidence_payload_sha256, sizeof(evidence_payload_sha256));
  detail_value(r->script_snippet, "preview_hex", evidence_preview_hex, sizeof(evidence_preview_hex));
  detail_value(r->script_snippet, "attrib_schema", attrib_schema, sizeof(attrib_schema));
  detail_value(r->script_snippet, "attrib_cve", attrib_cve, sizeof(attrib_cve));
  detail_value(r->script_snippet, "attrib_family", attrib_family, sizeof(attrib_family));
  detail_value(r->script_snippet, "attrib_product", attrib_product, sizeof(attrib_product));
  detail_value(r->script_snippet, "attrib_vector", attrib_vector, sizeof(attrib_vector));
  detail_value(r->script_snippet, "attrib_confidence", attrib_confidence, sizeof(attrib_confidence));
  detail_value(r->script_snippet, "attrib_source", attrib_source, sizeof(attrib_source));
  detail_value(r->script_snippet, "attrib_basis", attrib_basis, sizeof(attrib_basis));
  detail_value(r->script_snippet, "service", evidence_service, sizeof(evidence_service));
  detail_value(r->script_snippet, "action", evidence_action, sizeof(evidence_action));
  detail_value(r->script_snippet, "url", evidence_url, sizeof(evidence_url));
  detail_value(r->script_snippet, "alert_id", evidence_alert_id, sizeof(evidence_alert_id));
  detail_value(r->script_snippet, "file_fp", evidence_file_fp, sizeof(evidence_file_fp));
  detail_value(r->script_snippet, "file_uploaded", evidence_file_uploaded, sizeof(evidence_file_uploaded));
  detail_value(r->script_snippet, "object_key", evidence_object_key, sizeof(evidence_object_key));
  detail_value(r->script_snippet, "local_path", evidence_local_path, sizeof(evidence_local_path));
  detail_value(r->script_snippet, "ast_score", evidence_ast_score, sizeof(evidence_ast_score));
  detail_value(r->script_snippet, "token_score", evidence_token_score, sizeof(evidence_token_score));
  detail_value(r->script_snippet, "pmfe_recommended", evidence_pmfe_recommended, sizeof(evidence_pmfe_recommended));
  detail_value(r->script_snippet, "pmfe_trigger", evidence_pmfe_trigger, sizeof(evidence_pmfe_trigger));
  detail_value(r->script_snippet, "pmfe_status", evidence_pmfe_status, sizeof(evidence_pmfe_status));
  detail_value(r->script_snippet, "stomp_suspicious", pmfe_stomp, sizeof(pmfe_stomp));
  detail_value(r->script_snippet, "mz_hits", pmfe_mz, sizeof(pmfe_mz));
  if (!pmfe_stomp[0]) detail_value(r->cmdline, "stomp_suspicious", pmfe_stomp, sizeof(pmfe_stomp));
  if (!pmfe_mz[0]) detail_value(r->cmdline, "mz_hits", pmfe_mz, sizeof(pmfe_mz));
  detail_value(r->cmdline, "elf_hits", pmfe_elf, sizeof(pmfe_elf));
  detail_value(r->cmdline, "dns_ascii_hits", pmfe_dns_ascii, sizeof(pmfe_dns_ascii));
  detail_value(r->cmdline, "dns_utf16_hits", pmfe_dns_utf16, sizeof(pmfe_dns_utf16));
  detail_value(r->cmdline, "dns_wire_hits", pmfe_dns_wire, sizeof(pmfe_dns_wire));
  detail_value(r->cmdline, "dns_best", pmfe_dns_best, sizeof(pmfe_dns_best));
  detail_value(r->cmdline, "dns_sample", pmfe_dns_sample, sizeof(pmfe_dns_sample));
  detail_value(r->cmdline, "dns_owner", pmfe_dns_owner, sizeof(pmfe_dns_owner));
  detail_value(r->cmdline, "ave_max_score", pmfe_ave, sizeof(pmfe_ave));
  detail_value(r->cmdline, "ent_max", pmfe_entropy, sizeof(pmfe_entropy));
  detail_value(r->cmdline, "regions", pmfe_regions, sizeof(pmfe_regions));
  detail_value(r->script_snippet, "private_exec", pmfe_private_exec, sizeof(pmfe_private_exec));
  detail_value(r->script_snippet, "private_exec_image_hits", pmfe_private_exec_image_hits,
               sizeof(pmfe_private_exec_image_hits));
  detail_value(r->script_snippet, "private_exec_thread_starts", pmfe_private_exec_thread_starts,
               sizeof(pmfe_private_exec_thread_starts));
  detail_value(r->script_snippet, "cow_dirty_image_pages", pmfe_cow_dirty_image_pages,
               sizeof(pmfe_cow_dirty_image_pages));
  if (!pmfe_cow_dirty_image_pages[0]) {
    detail_value(r->cmdline, "cow_dirty_image_pages", pmfe_cow_dirty_image_pages,
                 sizeof(pmfe_cow_dirty_image_pages));
  }
  detail_value(r->script_snippet, "hw_breakpoint_threads", pmfe_hw_breakpoint_threads,
               sizeof(pmfe_hw_breakpoint_threads));
  if (!pmfe_hw_breakpoint_threads[0]) {
    detail_value(r->cmdline, "hw_breakpoint_threads", pmfe_hw_breakpoint_threads,
                 sizeof(pmfe_hw_breakpoint_threads));
  }
  detail_value(r->script_snippet, "sensitive_handle_hits", pmfe_sensitive_handle_hits,
               sizeof(pmfe_sensitive_handle_hits));
  if (!pmfe_sensitive_handle_hits[0]) {
    detail_value(r->cmdline, "sensitive_handle_hits", pmfe_sensitive_handle_hits,
                 sizeof(pmfe_sensitive_handle_hits));
  }
  detail_value(r->script_snippet, "module_integrity_scope", pmfe_module_integrity_scope,
               sizeof(pmfe_module_integrity_scope));
  detail_value(r->script_snippet, "injection_status", pmfe_injection_status,
               sizeof(pmfe_injection_status));
  if (!pmfe_private_exec[0]) detail_value(r->cmdline, "private_exec", pmfe_private_exec, sizeof(pmfe_private_exec));
  detail_value(r->script_snippet, "memfd_exec", pmfe_memfd_exec, sizeof(pmfe_memfd_exec));
  if (!pmfe_memfd_exec[0]) detail_value(r->cmdline, "memfd_exec", pmfe_memfd_exec, sizeof(pmfe_memfd_exec));
  detail_value(r->script_snippet, "deleted_exec", pmfe_deleted_exec, sizeof(pmfe_deleted_exec));
  if (!pmfe_deleted_exec[0]) detail_value(r->cmdline, "deleted_exec", pmfe_deleted_exec, sizeof(pmfe_deleted_exec));
  detail_value(r->script_snippet, "thread_start_matches", pmfe_thread_start_matches,
               sizeof(pmfe_thread_start_matches));
  detail_value(r->script_snippet, "read_failures", pmfe_read_failures, sizeof(pmfe_read_failures));
  detail_value(r->script_snippet, "injection_observed", pmfe_injection_observed,
               sizeof(pmfe_injection_observed));
  detail_value(r->cmdline, "module_path_consistency", pmfe_module_consistency, sizeof(pmfe_module_consistency));
  detail_value(r->script_snippet, "source_alert_id", pmfe_source_alert_id, sizeof(pmfe_source_alert_id));
  detail_value(r->script_snippet, "pmfe_status", pmfe_status, sizeof(pmfe_status));
  detail_value(r->script_snippet, "pmfe_verdict", pmfe_verdict, sizeof(pmfe_verdict));
  detail_value(r->script_snippet, "followup_only", pmfe_followup, sizeof(pmfe_followup));
  json_cat(&writer,
           "{\"engine\":");
  json_str(&writer, engine_name(r), 48u);
  if (r->type == EDR_EVENT_PROCESS_INJECT || r->type == EDR_EVENT_THREAD_CREATE_REMOTE) {
    json_cat(&writer, ",\"event_type\":");
    json_str(&writer,
             r->type == EDR_EVENT_PROCESS_INJECT ? "process_inject" : "remote_thread_create", 32u);
  } else if (r->type == EDR_EVENT_DRIVER_LOAD && r->syscall_sensor[0]) {
    json_cat(&writer, ",\"event_type\":\"driver_load\"");
  }
  json_cat(&writer,
           ",\"rule_id\":\"" EDR_DETECTION_DECISION_RULE_ID "\",\"confidence\":%.3f,\"suppressed\":%s,\"reason\":",
           d->confidence, d->suppress ? "true" : "false");
  json_str(&writer, d->reason, 220u);
  json_cat(&writer,
           ",\"event_quality\":{\"score\":%u,\"suppression_score\":%u,\"selection_action\":",
           (unsigned)d->event_quality_score, (unsigned)d->suppression_score);
  json_str(&writer, d->selection_action, 16u);
  json_cat(&writer, ",\"signal_reasons\":");
  json_reason_array(&writer, d->signal_reasons);
  json_cat(&writer, ",\"noise_reasons\":");
  json_reason_array(&writer, d->noise_reasons);
  json_cat(&writer, "}");
  json_cat(&writer,
           ",\"process\":{\"pid\":%u,\"name\":", r->pid);
  json_record_str(&writer, r->process_name, 96u, complete_record_text);
  json_cat(&writer, ",\"path\":");
  json_record_str(&writer, r->exe_path, 220u, complete_record_text);
  json_cat(&writer, ",\"cmdline\":");
  json_record_str(&writer, r->cmdline, 360u, complete_record_text);
  json_cat(&writer,
           ",\"parent_pid\":%u,\"parent_name\":", r->ppid);
  json_record_str(&writer, r->parent_name, 96u, complete_record_text);
  json_cat(&writer, "},\"file\":{\"path\":");
  json_record_str(&writer, r->linux_canary_old_path ? r->file_old_path : edr_behavior_event_path(r),
                  220u, complete_record_text);
  if (r->file_old_path[0]) {
    json_cat(&writer, ",\"old_path\":");
    json_record_str(&writer, r->file_old_path, 220u, complete_record_text);
  }
  json_cat(&writer, ",\"sha256\":");
  json_record_str(&writer, r->exe_hash, 80u, complete_record_text);
  json_cat(&writer,
           ",\"old_ext\":");
  json_str(&writer, old_ext_buf, 24u);
  json_cat(&writer, ",\"new_ext\":");
  json_str(&writer, new_ext_buf, 24u);
  json_cat(&writer,
           ",\"extension_changed\":%s,\"content_entropy\":%.2f,\"content_sample_bytes\":%ld,"
           "\"path_entropy\":%.2f,\"signed\":null,\"signature_trust\":{\"status\":",
           extension_changed ? "true" : "false",
           content_entropy_buf[0] ? strtod(content_entropy_buf, NULL) : 0.0,
           content_sample_bytes_buf[0] ? strtol(content_sample_bytes_buf, NULL, 10) : 0L,
           path_entropy_buf[0] ? strtod(path_entropy_buf, NULL) : 0.0);
  json_str(&writer,
           signature_status_buf[0] ? signature_status_buf : (r->cert_revoked_ancestor ? "revoked_ancestor" : "unknown"),
           80u);
  json_cat(&writer, ",\"signer\":");
  json_str(&writer, signer_buf, 150u);
  json_cat(&writer,
           ",\"signer_allowlisted\":%s,\"cert_revoked_ancestor\":%s}},\"network\":{\"remote_url\":",
           ransom_signer_allowlisted ? "true" : "false", r->cert_revoked_ancestor ? "true" : "false");
  json_record_str(&writer, r->dns_query, 180u, complete_record_text);
  json_cat(&writer, ",\"remote_ip\":");
  json_record_str(&writer, r->net_dst, 64u, complete_record_text);
  json_cat(&writer,
           ",\"dst_port\":%u},\"registry\":{\"key\":",
           r->net_dport);
  json_record_str(&writer, r->reg_key_path, 220u, complete_record_text);
  json_cat(&writer, ",\"value_name\":");
  json_record_str(&writer, r->reg_value_name, 120u, complete_record_text);
  json_cat(&writer, ",\"value_data\":");
  json_record_str(&writer, r->reg_value_data, 260u, complete_record_text);
  json_cat(&writer, ",\"old_value_data\":");
  json_record_str(&writer, r->reg_old_value_data, 260u, complete_record_text);
  json_cat(&writer, ",\"op\":");
  json_record_str(&writer, r->reg_op, 48u, complete_record_text);
  json_cat(&writer, ",\"source\":");
  json_record_str(&writer, r->reg_source, 48u, complete_record_text);
  json_cat(&writer, ",\"attribution\":");
  json_record_str(&writer, r->reg_attribution, 32u, complete_record_text);
  json_cat(&writer, ",\"detail_status\":");
  json_record_str(&writer, r->reg_detail_status, 48u, complete_record_text);
  json_cat(&writer,
           "},\"signals\":{\"remote\":%s,\"connection_scope\":\"%s\",\"suspicious_parent\":%s,\"allowlisted_path\":%s,"
           "\"cert_revoked_ancestor\":%s,\"script_sensor\":%s,\"tls_anomaly\":%s,"
           "\"ransom_behavior\":%s,\"ransom_canary\":%s,\"ransom_counter_allowlisted\":%s,"
           "\"ransom_signer_allowlisted\":%s,\"extension_changed\":%s,\"high_content_entropy\":%s,"
           "\"ransom_recovery_tamper\":%s,\"ransom_note\":%s,\"ransom_note_burst\":%s,"
           "\"security_product_kill\":%s,\"ransom_chain_score\":%d,"
           "\"webshell_semantic\":%s,\"persistence_change\":%s,"
           "\"silverfox_attack_chain\":%s,\"rmm_policy_match\":%s,\"false_positive_feedback\":%s,"
           "\"process_context\":%s},",
           d->has_remote ? "true" : "false", connection_scope(r), d->suspicious_parent ? "true" : "false",
           d->allowlisted_path ? "true" : "false", r->cert_revoked_ancestor ? "true" : "false",
           script_sensor ? "true" : "false", tls_anomaly ? "true" : "false",
           ransom_burst ? "true" : "false", ransom_canary ? "true" : "false",
           ransom_counter_allowlisted ? "true" : "false", ransom_signer_allowlisted ? "true" : "false",
           extension_changed ? "true" : "false", high_content_entropy ? "true" : "false",
           ransom_recovery ? "true" : "false",
           ransom_note ? "true" : "false", ransom_note_burst ? "true" : "false",
           security_kill ? "true" : "false",
           ransom_chain.score, webshell_semantic ? "true" : "false",
           persistence ? "true" : "false", silverfox ? "true" : "false", rmm_policy ? "true" : "false",
           fp_feedback ? "true" : "false",
           d->context_correlated ? "true" : "false");
  json_cat(&writer,
           "\"ransom_control\":{\"version\":");
  json_str(&writer, EDR_RANSOM_CONTROL_VERSION, 40u);
  json_cat(&writer,
           ",\"phase\":\"%s\",\"kind\":",
           ransom_canary ? "p0" : (ransom_chain.score >= chain_p0_score ? "p0" :
           (ransom_chain.score >= chain_candidate_score ? "candidate" :
            (ransom_note ? "single_note_observed" : "baseline"))));
  if (linux_canary_alert) {
    json_str(&writer, "CANARY_MUTATION", 64u);
  } else if (ransomware_kind_buf[0]) {
    json_str(&writer, ransomware_kind_buf, 64u);
  } else if (ransom_canary) {
    json_str(&writer, "DETERMINISTIC_ENCRYPTION", 64u);
  } else if (ransom_chain.score >= chain_p0_score) {
    /* A high-scoring precursor chain does not prove file encryption. */
    json_str(&writer, "ENCRYPTION_SUSPECTED", 64u);
  } else if (ransom_burst || ransom_chain.score >= chain_candidate_score) {
    json_str(&writer, "ENCRYPTION_SUSPECTED", 64u);
  } else {
    json_str(&writer, "", 64u);
  }
  json_cat(&writer,
           ",\"severity\":%ld,\"canary\":%s,\"allowlisted\":%s,\"counter_suppressed\":%s,"
           "\"file_rate_per_min\":%.0f,\"ext_count\":%ld,\"dir_count\":%ld,"
           "\"extension_changed\":%s,\"old_ext\":",
           linux_canary_alert ? 4L : ransomware_severity_buf[0] ? strtol(ransomware_severity_buf, NULL, 10) :
           (ransom_canary || ransom_chain.score >= chain_p0_score ? 4L :
            (ransom_burst || ransom_chain.score >= chain_candidate_score ? 3L : 0L)),
           ransom_canary ? "true" : "false",
           ransom_counter_allowlisted ? "true" : "false",
           ransom_counter_allowlisted ? "true" : "false",
           file_rate_buf[0] ? strtod(file_rate_buf, NULL) : 0.0,
           ext_burst_buf[0] ? strtol(ext_burst_buf, NULL, 10) : 0L,
           dir_burst_buf[0] ? strtol(dir_burst_buf, NULL, 10) : 0L,
           extension_changed ? "true" : "false");
  json_str(&writer, old_ext_buf, 24u);
  json_cat(&writer, ",\"new_ext\":");
  json_str(&writer, new_ext_buf, 24u);
  json_cat(&writer,
           ",\"evidence_version\":%ld,\"file_event_count\":%ld,\"unique_file_count\":%ld,"
           "\"sampled_file_count\":%ld,\"content_changed_file_count\":%ld,"
           "\"tracking_saturated\":%s,\"content_entropy_deferred\":%s,\"confirmation_basis\":",
           linux_canary_alert ? 3L : evidence_version_buf[0] ? strtol(evidence_version_buf, NULL, 10) : 0L,
           file_event_count_buf[0] ? strtol(file_event_count_buf, NULL, 10) : 0L,
           unique_file_count_buf[0] ? strtol(unique_file_count_buf, NULL, 10) : 0L,
           sampled_file_count_buf[0] ? strtol(sampled_file_count_buf, NULL, 10) : 0L,
           content_changed_file_count_buf[0] ? strtol(content_changed_file_count_buf, NULL, 10) : 0L,
           has_ci(r->script_snippet, "ransom_tracking_saturated=1") ? "true" : "false",
           has_ci(r->script_snippet, "content_entropy_deferred=1") ? "true" : "false");
  json_str(&writer, linux_canary_alert ? "canary_mutation" : confirmation_basis_buf, 32u);
  if (content_sample_regions_buf[0]) {
    json_cat(&writer, ",\"content_sample_regions\":%ld,\"content_sample_file_bytes\":",
             strtol(content_sample_regions_buf, NULL, 10));
    json_str(&writer, content_sample_file_bytes_buf, 32u);
  }
  json_cat(&writer,
           ",\"entropy_delta\":%.2f,\"high_entropy_ratio\":%.2f,"
           "\"content_entropy\":%.2f,\"content_sample_bytes\":%ld,\"path_entropy\":%.2f,"
           "\"signer_allowlisted\":%s,\"tree_root_pid\":%u,"
           "\"note_count\":%ld,\"note_min_files\":%d,"
           "\"note_window_s\":%d,\"candidate_score\":%d,\"p0_score\":%d,"
           "\"state_transition\":%s,\"periodic_summary\":%s,"
           "\"direct_emit_single_note\":false,\"attribution_key\":\"tree:%u\"},",
           entropy_delta_buf[0] ? strtod(entropy_delta_buf, NULL) : 0.0,
           high_entropy_ratio_buf[0] ? strtod(high_entropy_ratio_buf, NULL) : 0.0,
           content_entropy_buf[0] ? strtod(content_entropy_buf, NULL) : 0.0,
           content_sample_bytes_buf[0] ? strtol(content_sample_bytes_buf, NULL, 10) : 0L,
           path_entropy_buf[0] ? strtod(path_entropy_buf, NULL) : 0.0,
           ransom_signer_allowlisted ? "true" : "false",
           (unsigned)tree_root_pid,
           note_count_buf[0] ? strtol(note_count_buf, NULL, 10) : 0L,
           ransom_note_policy_min_files(), ransom_note_policy_window_s(),
           chain_candidate_score, chain_p0_score,
           has_ci(r->script_snippet, "ransom_counter_transition=1") ? "true" : "false",
           has_ci(r->script_snippet, "ransom_counter_summary=1") ? "true" : "false",
           (unsigned)tree_root_pid);
  if (d->suppress) {
    float before = d->confidence_before_suppression > 0.0f ? d->confidence_before_suppression : d->confidence;
    json_cat(&writer,
             "\"suppression\":{\"matched\":true,\"reason\":");
    json_str(&writer, d->suppression_reason, 96u);
    json_cat(&writer,
             ",\"confidence_before\":%.3f,\"confidence_after\":%.3f,\"policy_version\":",
             before, d->confidence);
    json_str(&writer, d->suppression_policy_version, 64u);
    json_cat(&writer, ",\"policy_source\":");
    json_str(&writer, getenv("EDR_DETECTION_POLICY_SOURCE"), 64u);
    json_cat(&writer, ",\"audit_id\":");
    json_str(&writer, getenv("EDR_DETECTION_POLICY_AUDIT_ID"), 96u);
    json_cat(&writer,
             ",\"hit_count\":%u,\"rollback_available\":%s,\"rollback_version\":",
             d->suppression_hit_count, d->suppression_rollback_version[0] ? "true" : "false");
    json_str(&writer, d->suppression_rollback_version, 64u);
    json_cat(&writer, "},");
  }
  json_cat(&writer, "\"detection_profile\":{\"name\":");
  json_str(&writer, t ? t->profile_name : "", 48u);
  json_cat(&writer, ",\"rmm_policy_version\":");
  json_str(&writer, rmm_policy_version ? rmm_policy_version : "", 64u);
  json_cat(&writer, ",\"false_positive_policy_version\":");
  json_str(&writer, fp_policy_version ? fp_policy_version : "", 64u);
  json_cat(&writer,
           "},\"detection_trigger\":{\"pmfe_scan\":%s,\"single_process_minidump\":%s,"
           "\"targeted_files\":%s,\"ioc_lookup\":%s,\"reason\":",
           (t && t->pmfe_scan) ? "true" : "false",
           (t && t->single_process_minidump) ? "true" : "false",
           (t && t->targeted_files) ? "true" : "false",
           (t && t->ioc_lookup) ? "true" : "false");
  json_str(&writer, t ? t->reason : "", 180u);
  json_cat(&writer, "},\"engine_evidence\":{");
  if (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) {
    json_cat(&writer, "\"schema\":\"shellcode_result_v1\",\"alert_id\":");
    json_str(&writer, evidence_alert_id, 64u);
    json_cat(&writer, ",\"flow\":{\"src\":");
    json_record_str(&writer, r->net_src, 64u, complete_record_text);
    json_cat(&writer, ",\"spt\":%u,\"dst\":", r->net_sport);
    json_record_str(&writer, r->net_dst, 64u, complete_record_text);
    json_cat(&writer, ",\"dpt\":%u,\"proto\":", r->net_dport);
    json_str(&writer, evidence_proto[0] ? evidence_proto : r->net_proto,
             (complete_record_text && !evidence_proto[0]) ? (size_t)-1 : 48u);
    json_cat(&writer, "},\"owner\":{\"pid\":%u},\"detection\":{\"detector\":", r->pid);
    json_str(&writer, evidence_detector, 48u);
    json_cat(&writer, ",\"rule\":");
    json_str(&writer, evidence_rule, 96u);
    json_cat(&writer, ",\"score\":%.6f,\"mitre\":", evidence_score[0] ? strtod(evidence_score, NULL) : 0.0);
    json_str(&writer, evidence_mitre[0] ? evidence_mitre : "T1210", 32u);
    json_cat(&writer, "},\"payload\":{\"sha256\":");
    json_str(&writer, evidence_payload_sha256[0] ? evidence_payload_sha256 : r->exe_hash,
             (complete_record_text && !evidence_payload_sha256[0]) ? (size_t)-1 : 80u);
    json_cat(&writer, ",\"preview_hex\":");
    json_str(&writer, evidence_preview_hex, 160u);
    json_cat(&writer, "},\"pmfe_followup\":{\"recommended\":%s,\"trigger\":",
             evidence_pmfe_recommended[0] && strcmp(evidence_pmfe_recommended, "0") != 0 ? "true" : "false");
    json_str(&writer, evidence_pmfe_trigger, 48u);
    json_cat(&writer, ",\"status\":");
    json_str(&writer, evidence_pmfe_status, 32u);
    json_cat(&writer, "},\"pcap\":{\"stem\":");
    json_str(&writer, evidence_stem, 180u);
    json_cat(&writer, ",\"object_key\":");
    json_str(&writer, evidence_pcap_object_key, 240u);
    json_cat(&writer, ",\"status\":");
    json_str(&writer, evidence_pcap_status[0] ? evidence_pcap_status : "disabled", 32u);
    json_cat(&writer, ",\"kind\":");
    json_str(&writer, evidence_forensic, 32u);
    json_cat(&writer, ",\"frames\":%ld},\"response\":{\"status\":\"unknown\"},", evidence_frames[0] ? strtol(evidence_frames, NULL, 10) : 0L);
    if (attrib_cve[0] || attrib_family[0] || attrib_vector[0]) {
      json_cat(&writer, "\"vulnerability_attribution\":{\"schema\":");
      json_str(&writer, attrib_schema[0] ? attrib_schema : "shellcode_vulnerability_attribution_v1", 64u);
      json_cat(&writer, ",\"candidate_cve\":");
      json_str(&writer, attrib_cve, 64u);
      json_cat(&writer, ",\"family\":");
      json_str(&writer, attrib_family, 96u);
      json_cat(&writer, ",\"product\":");
      json_str(&writer, attrib_product, 96u);
      json_cat(&writer, ",\"vector\":");
      json_str(&writer, attrib_vector, 48u);
      json_cat(&writer, ",\"confidence\":");
      json_str(&writer, attrib_confidence[0] ? attrib_confidence : "candidate", 24u);
      json_cat(&writer, ",\"source\":");
      json_str(&writer, attrib_source, 32u);
      json_cat(&writer, ",\"evidence_basis\":");
      json_reason_array(&writer, attrib_basis[0] ? attrib_basis : "known_rule_name,protocol_region,safe_signature_metadata");
      json_cat(&writer, "},");
    }
  } else if (r->type == EDR_EVENT_WEBSHELL_DETECTED) {
    json_cat(&writer, "\"schema\":\"webshell_result_v1\",\"file\":{\"path\":");
    json_record_str(&writer, r->file_path, 220u, complete_record_text);
    json_cat(&writer, ",\"sha256\":");
    json_str(&writer, r->exe_hash[0] ? r->exe_hash : evidence_file_fp,
             (complete_record_text && r->exe_hash[0]) ? (size_t)-1 : 80u);
    json_cat(&writer, "},\"sample\":{\"uploaded\":%s,\"object_key\":", (evidence_file_uploaded[0] && strcmp(evidence_file_uploaded, "0") != 0) ? "true" : "false");
    json_str(&writer, evidence_object_key, 240u);
    json_cat(&writer, ",\"local_path\":");
    json_str(&writer, evidence_local_path, 240u);
    json_cat(&writer, "},\"http\":{\"service\":");
    json_str(&writer, evidence_service, 96u);
    json_cat(&writer, ",\"url\":");
    json_str(&writer, evidence_url[0] ? evidence_url : r->dns_query,
             (complete_record_text && !evidence_url[0]) ? (size_t)-1 : 180u);
    json_cat(&writer, "},\"use\":{\"observed\":false},\"detection\":{\"detector\":");
    json_str(&writer, evidence_detector, 48u);
    json_cat(&writer, ",\"rule\":");
    json_str(&writer, evidence_rule, 96u);
    json_cat(&writer, ",\"score\":%.6f,\"ast_score\":%.6f,\"token_score\":%.6f},\"response\":{\"quarantine_status\":\"unknown\"},",
             evidence_score[0] ? strtod(evidence_score, NULL) : 0.0,
             evidence_ast_score[0] ? strtod(evidence_ast_score, NULL) : 0.0,
             evidence_token_score[0] ? strtod(evidence_token_score, NULL) : 0.0);
  } else if (r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0]) {
    long dns_hits = (pmfe_dns_ascii[0] ? strtol(pmfe_dns_ascii, NULL, 10) : 0L) +
                    (pmfe_dns_utf16[0] ? strtol(pmfe_dns_utf16, NULL, 10) : 0L) +
                    (pmfe_dns_wire[0] ? strtol(pmfe_dns_wire, NULL, 10) : 0L);
    json_cat(&writer, "\"schema\":\"pmfe_result_v1\",\"source_alert_id\":");
    json_str(&writer, pmfe_source_alert_id, 64u);
    json_cat(&writer, ",\"followup_only\":%s,\"status\":",
             pmfe_followup[0] && strcmp(pmfe_followup, "0") != 0 ? "true" : "false");
    json_str(&writer, pmfe_status, 32u);
    json_cat(&writer, ",\"verdict\":");
    json_str(&writer, pmfe_verdict, 32u);
    json_cat(&writer, ",\"signals\":{\"stomp_suspicious\":%ld,\"mz_hits\":%ld,\"elf_hits\":%ld,\"dns_hits\":%ld,\"dns_best\":%.6f,\"ave_max_score\":%.6f,\"entropy_max\":%.6f,\"regions_scanned\":%ld,\"private_exec\":%ld,\"memfd_exec\":%ld,\"deleted_exec\":%ld,\"thread_start_matches\":%ld,\"read_failures\":%ld,\"injection_observed\":%s,\"module_consistency\":",
             pmfe_stomp[0] ? strtol(pmfe_stomp, NULL, 10) : 0L,
             pmfe_mz[0] ? strtol(pmfe_mz, NULL, 10) : 0L,
             pmfe_elf[0] ? strtol(pmfe_elf, NULL, 10) : 0L,
             dns_hits,
             pmfe_dns_best[0] ? strtod(pmfe_dns_best, NULL) : 0.0,
             pmfe_ave[0] ? strtod(pmfe_ave, NULL) : 0.0,
             pmfe_entropy[0] ? strtod(pmfe_entropy, NULL) : 0.0,
             pmfe_regions[0] ? strtol(pmfe_regions, NULL, 10) : 0L,
             pmfe_private_exec[0] ? strtol(pmfe_private_exec, NULL, 10) : 0L,
             pmfe_memfd_exec[0] ? strtol(pmfe_memfd_exec, NULL, 10) : 0L,
             pmfe_deleted_exec[0] ? strtol(pmfe_deleted_exec, NULL, 10) : 0L,
             pmfe_thread_start_matches[0] ? strtol(pmfe_thread_start_matches, NULL, 10) : 0L,
             pmfe_read_failures[0] ? strtol(pmfe_read_failures, NULL, 10) : 0L,
             pmfe_injection_observed[0] && strcmp(pmfe_injection_observed, "0") != 0 ? "true" : "false");
    json_str(&writer, pmfe_module_consistency, 64u);
    long cow_dirty = pmfe_cow_dirty_image_pages[0] ? strtol(pmfe_cow_dirty_image_pages, NULL, 10) : 0L;
    long hw_bp = pmfe_hw_breakpoint_threads[0] ? strtol(pmfe_hw_breakpoint_threads, NULL, 10) : 0L;
    long sens_handles = pmfe_sensitive_handle_hits[0] ? strtol(pmfe_sensitive_handle_hits, NULL, 10) : 0L;
    json_cat(&writer,
             ",\"private_exec_image_hits\":%ld,\"private_exec_thread_starts\":%ld"
             ",\"module_integrity_scope\":",
             pmfe_private_exec_image_hits[0] ? strtol(pmfe_private_exec_image_hits, NULL, 10) : 0L,
             pmfe_private_exec_thread_starts[0] ? strtol(pmfe_private_exec_thread_starts, NULL, 10) : 0L);
    json_str(&writer, pmfe_module_integrity_scope, 32u);
    json_cat(&writer, ",\"injection_status\":");
    json_str(&writer, pmfe_injection_status, 32u);
    if (cow_dirty > 0L) json_cat(&writer, ",\"cow_dirty_image_pages\":%ld", cow_dirty);
    if (hw_bp > 0L) json_cat(&writer, ",\"hw_breakpoint_threads\":%ld", hw_bp);
    if (sens_handles > 0L) json_cat(&writer, ",\"sensitive_handle_hits\":%ld", sens_handles);
    json_cat(&writer, "},\"samples\":{\"dns_sample\":");
    json_str(&writer, pmfe_dns_sample, 96u);
    json_cat(&writer, ",\"dns_owner\":");
    json_str(&writer, pmfe_dns_owner, 96u);
    json_cat(&writer, "},\"evidence\":{\"pmfe_snapshot\":");
    json_record_str(&writer, r->pmfe_snapshot, 360u, complete_record_text);
    json_cat(&writer, "},");
  } else if (linux_canary_alert) {
    int display_parent = edr_behavior_parent_context_bound(r) && r->parent_name[0] &&
        strlen(r->parent_name) <= 128u && !strpbrk(r->parent_name, "/\r\n") &&
        json_utf8_valid(r->parent_name) &&
        !edr_behavior_source_field_truncated(r, "source.parent_name") &&
        !strcmp(r->parent_resolution_status, "RESOLVED") &&
        !strcmp(r->parent_resolution_source, "live_parent_generation") &&
        !strcmp(r->process_generation_source, "linux_procfs_start_ticks");
    json_cat(&writer,
             "\"schema\":\"linux_canary_mutation_v1\",\"source_time_ns\":\"%lld\",\"source_event_id\":",
             (long long)r->event_time_ns);
    json_str(&writer, r->event_id, sizeof(r->event_id) - 1u);
    json_cat(&writer, ",\"endpoint_id\":");
    json_str(&writer, r->endpoint_id, sizeof(r->endpoint_id) - 1u);
    json_cat(&writer, ",\"tenant_id\":");
    json_str(&writer, r->tenant_id, sizeof(r->tenant_id) - 1u);
    if (display_parent) {
      json_cat(&writer, ",\"parent\":{\"pid\":%u,\"start_key\":\"%llu\",\"name\":",
               r->ppid, (unsigned long long)r->parent_process_start_key);
      json_str(&writer, r->parent_name, 128u);
      json_cat(&writer, "}");
    }
    json_cat(&writer, ",");
  } else {
    json_cat(&writer, "\"schema\":\"generic_engine_evidence_v1\",");
  }
  if (r->syscall_name[0] && r->syscall_sensor[0]) {
    json_cat(&writer, "\"linux_syscall\":{\"name\":");
    json_str(&writer, r->syscall_name, sizeof(r->syscall_name) - 1u);
    json_cat(&writer, ",\"sensor\":");
    json_str(&writer, r->syscall_sensor, sizeof(r->syscall_sensor) - 1u);
    if (r->syscall_success_known) {
      json_cat(&writer, ",\"success\":%s", r->syscall_success ? "true" : "false");
    }
    if (r->syscall_result_known) {
      json_cat(&writer, ",\"result\":\"%lld\"", (long long)r->syscall_result);
    }
    if (r->syscall_target_pid) {
      json_cat(&writer, ",\"target_pid\":%u", r->syscall_target_pid);
    }
#ifdef __linux__
    if (r->linux_cgroup_id) {
      json_cat(&writer, ",\"cgroup_id\":%llu", (unsigned long long)r->linux_cgroup_id);
    }
    if (r->linux_mnt_ns) {
      json_cat(&writer, ",\"mnt_ns\":%u", r->linux_mnt_ns);
    }
    if (r->linux_pid_ns) {
      json_cat(&writer, ",\"pid_ns\":%u", r->linux_pid_ns);
    }
    if (r->linux_in_container) {
      json_cat(&writer, ",\"in_container\":true");
    }
#endif
    json_cat(&writer, "},");
  }
  json_cat(&writer, "\"pmfe_snapshot\":");
  json_record_str(&writer, r->pmfe_snapshot, 360u, complete_record_text);
  json_cat(&writer, ",\"detector\":");
  json_str(&writer, evidence_detector, 48u);
  json_cat(&writer, ",\"rule\":");
  json_str(&writer, evidence_rule, 96u);
  json_cat(&writer, ",\"score\":");
  json_str(&writer, evidence_score, 32u);
  json_cat(&writer, ",\"proto\":");
  json_str(&writer, evidence_proto, 48u);
  json_cat(&writer, ",\"mitre\":");
  json_str(&writer, evidence_mitre, 32u);
  json_cat(&writer, ",\"forensic\":");
  json_str(&writer, evidence_forensic, 32u);
  json_cat(&writer, ",\"detail\":");
  json_record_str(&writer, r->script_snippet, 420u, complete_record_text);
  json_cat(&writer, "},\"recommended_forensics\":[");
  build_recommended_forensics(&writer, r, d, t);
  json_cat(&writer, "]}");
}

static cJSON *context_object_at(cJSON *root, const char *path) {
  cJSON *current = root;
  const char *cursor = path ? path : "";
  while (*cursor) {
    const char *dot = strchr(cursor, '.');
    size_t length = dot ? (size_t)(dot - cursor) : strlen(cursor);
    char segment[64];
    if (length == 0u || length >= sizeof(segment)) return NULL;
    memcpy(segment, cursor, length);
    segment[length] = '\0';
    current = cJSON_GetObjectItemCaseSensitive(current, segment);
    if (!cJSON_IsObject(current)) return NULL;
    if (!dot) break;
    cursor = dot + 1u;
  }
  return current;
}

static int context_array_add_string(cJSON *array, const char *value) {
  cJSON *item = cJSON_CreateString(value ? value : "");
  if (!item) return 0;
  if (!cJSON_AddItemToArray(array, item)) {
    cJSON_Delete(item);
    return 0;
  }
  return 1;
}

static int context_add_omission(cJSON *root, const char *field,
                                const char *sources_csv, const char *reason) {
  cJSON *omitted = cJSON_GetObjectItemCaseSensitive(root, "omitted_fields");
  cJSON *source_map = cJSON_GetObjectItemCaseSensitive(root, "omission_sources");
  cJSON *complete = cJSON_GetObjectItemCaseSensitive(root, "evidence_complete");
  if (!omitted) omitted = cJSON_AddArrayToObject(root, "omitted_fields");
  if (!source_map) source_map = cJSON_AddObjectToObject(root, "omission_sources");
  if (!complete) complete = cJSON_AddBoolToObject(root, "evidence_complete", 0);
  if (!cJSON_IsArray(omitted) || !cJSON_IsObject(source_map) || !cJSON_IsBool(complete)) return 0;
  cJSON_SetBoolValue(complete, 0);
  if (!context_array_add_string(omitted, field)) return 0;

  cJSON *sources = cJSON_AddArrayToObject(source_map, field);
  if (!sources) return 0;
  const char *cursor = sources_csv ? sources_csv : "";
  while (*cursor) {
    const char *comma = strchr(cursor, ',');
    size_t length = comma ? (size_t)(comma - cursor) : strlen(cursor);
    char source[96];
    if (length == 0u || length >= sizeof(source)) {
      return 0;
    }
    memcpy(source, cursor, length);
    source[length] = '\0';
    if (!context_array_add_string(sources, source)) {
      return 0;
    }
    if (!comma) break;
    cursor = comma + 1u;
  }
  if (strcmp(reason, "invalid_utf8") == 0) {
    cJSON *invalid = cJSON_GetObjectItemCaseSensitive(root, "invalid_fields");
    if (!invalid) invalid = cJSON_AddArrayToObject(root, "invalid_fields");
    if (!cJSON_IsArray(invalid) || !context_array_add_string(invalid, field)) return 0;
  } else {
    cJSON *limited = cJSON_GetObjectItemCaseSensitive(root, "projection_limited");
    if (!limited) limited = cJSON_AddBoolToObject(root, "projection_limited", 1);
    if (!cJSON_IsBool(limited)) return 0;
    cJSON_SetBoolValue(limited, 1);
  }
  return 1;
}

static int context_project_string(cJSON *root, const char *parent_path,
                                  const char *key, const char *value,
                                  const char *field, const char *source) {
  cJSON *parent = context_object_at(root, parent_path);
  cJSON *existing = parent ? cJSON_GetObjectItemCaseSensitive(parent, key) : NULL;
  if (!existing) return 1;
  if (!json_utf8_valid(value)) {
    cJSON_DeleteItemFromObjectCaseSensitive(parent, key);
    return context_add_omission(root, field, source, "invalid_utf8");
  }
  cJSON *replacement = cJSON_CreateString(value ? value : "");
  if (!replacement) return 0;
  if (!cJSON_ReplaceItemInObjectCaseSensitive(parent, key, replacement)) {
    cJSON_Delete(replacement);
    return 0;
  }
  return 1;
}

static int context_remove_field(cJSON *root, const char *parent_path,
                                const char *key, const char *field,
                                const char *sources_csv, const char *reason) {
  cJSON *parent = context_object_at(root, parent_path);
  if (!parent || !cJSON_GetObjectItemCaseSensitive(parent, key)) return 1;
  cJSON_DeleteItemFromObjectCaseSensitive(parent, key);
  return context_add_omission(root, field, sources_csv, reason);
}

static int context_record_text_valid(const EdrBehaviorRecord *r) {
  const char *fields[] = {
    r->process_name, r->exe_path, r->cmdline, r->parent_name,
    r->file_path, r->file_old_path, r->exe_hash,
    r->dns_query, r->net_src, r->net_dst, r->net_proto,
    r->reg_key_path, r->reg_value_name, r->reg_value_data,
    r->reg_old_value_data, r->reg_op, r->reg_source,
    r->reg_attribution, r->reg_detail_status,
    r->pmfe_snapshot, r->script_snippet
  };
  for (size_t i = 0u; i < sizeof(fields) / sizeof(fields[0]); i++) {
    if (!json_utf8_valid(fields[i])) return 0;
  }
  return 1;
}

static void build_detection_context(EdrBehaviorRecord *r, const EdrDetectionDecision *d,
                                      const EdrDetectionTrigger *t) {
  /* The common path is allocation-free: emit complete record-backed values
   * directly and return only when the whole JSON document fits. */
  build_detection_context_full(r, d, t, r->detection_context,
                               sizeof(r->detection_context), 1);
  if (strlen(r->detection_context) < sizeof(r->detection_context) - 1u &&
      context_record_text_valid(r)) return;

  /* Overflow and invalid UTF-8 take the explicit projection path. A bounded,
   * valid template preserves the established shape while cJSON owns complete
   * values and whole-field omission metadata. */
  const size_t full_capacity = 32768u;
  char *full = (char *)malloc(full_capacity);
  cJSON *root = NULL;
  const char *failure = "allocation_failed";
  if (!full) goto failed;
  build_detection_context_full(r, d, t, full, full_capacity, 0);
  failure = "context_construction_failed";
  root = cJSON_ParseWithOpts(full, NULL, 1);
  if (!root) goto failed;
  failure = "allocation_failed";
#define PROJECT(parent, key, value, field, source) \
  do { if (!context_project_string(root, parent, key, value, field, source)) goto failed; } while (0)
  PROJECT("process", "name", r->process_name, "process.name", "source.process_name");
  PROJECT("process", "path", r->exe_path, "process.path", "source.exe_path");
  PROJECT("process", "cmdline", r->cmdline, "process.cmdline", "source.cmdline");
  PROJECT("process", "parent_name", r->parent_name, "process.parent_name", "source.parent_name");
  const char *target_path = r->linux_canary_old_path ? r->file_old_path : edr_behavior_event_path(r);
  const char *path_source = r->linux_canary_old_path ? "source.file_old_path" :
                            target_path == r->file_path ? "source.file_path" : "source.exe_path";
  PROJECT("file", "path", target_path, "file.path", path_source);
  PROJECT("file", "old_path", r->file_old_path, "file.old_path", "source.file_old_path");
  PROJECT("file", "sha256", r->exe_hash, "file.sha256", "source.exe_hash");
  PROJECT("network", "remote_url", r->dns_query, "network.remote_url", "source.dns_query");
  PROJECT("network", "remote_ip", r->net_dst, "network.remote_ip", "source.net_dst");
  PROJECT("registry", "key", r->reg_key_path, "registry.key", "source.reg_key_path");
  PROJECT("registry", "value_name", r->reg_value_name, "registry.value_name", "source.reg_value_name");
  PROJECT("registry", "value_data", r->reg_value_data, "registry.value_data", "source.reg_value_data");
  PROJECT("registry", "old_value_data", r->reg_old_value_data, "registry.old_value_data", "source.reg_old_value_data");
  PROJECT("registry", "op", r->reg_op, "registry.op", "source.reg_op");
  PROJECT("registry", "source", r->reg_source, "registry.source", "source.reg_source");
  PROJECT("registry", "attribution", r->reg_attribution, "registry.attribution", "source.reg_attribution");
  PROJECT("registry", "detail_status", r->reg_detail_status, "registry.detail_status", "source.reg_detail_status");
  PROJECT("engine_evidence", "pmfe_snapshot", r->pmfe_snapshot,
          "engine_evidence.pmfe_snapshot", "source.pmfe_snapshot");
  PROJECT("engine_evidence", "detail", r->script_snippet,
          "engine_evidence.detail", "source.script_snippet");
  if (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) {
    char projected_proto[48];
    char projected_payload_sha256[96];
    PROJECT("engine_evidence.flow", "src", r->net_src,
            "engine_evidence.flow.src", "source.net_src");
    PROJECT("engine_evidence.flow", "dst", r->net_dst,
            "engine_evidence.flow.dst", "source.net_dst");
    if (!detail_value(r->script_snippet, "proto", projected_proto,
                      sizeof(projected_proto))) {
      PROJECT("engine_evidence.flow", "proto", r->net_proto,
              "engine_evidence.flow.proto", "source.net_proto");
    }
    if (!detail_value(r->script_snippet, "payload_sha256", projected_payload_sha256,
                      sizeof(projected_payload_sha256))) {
      PROJECT("engine_evidence.payload", "sha256", r->exe_hash,
              "engine_evidence.payload.sha256", "source.exe_hash");
    }
  } else if (r->type == EDR_EVENT_WEBSHELL_DETECTED) {
    char projected_url[256];
    PROJECT("engine_evidence.file", "path", r->file_path,
            "engine_evidence.file.path", "source.file_path");
    if (r->exe_hash[0]) {
      PROJECT("engine_evidence.file", "sha256", r->exe_hash,
              "engine_evidence.file.sha256", "source.exe_hash");
    }
    if (!detail_value(r->script_snippet, "url", projected_url, sizeof(projected_url))) {
      PROJECT("engine_evidence.http", "url", r->dns_query,
              "engine_evidence.http.url", "source.dns_query");
    }
  } else if (r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0]) {
    PROJECT("engine_evidence.evidence", "pmfe_snapshot", r->pmfe_snapshot,
            "engine_evidence.evidence.pmfe_snapshot", "source.pmfe_snapshot");
  }
  if (!json_utf8_valid(r->script_snippet) || !json_utf8_valid(r->cmdline)) {
    const char *sources = !json_utf8_valid(r->script_snippet) && !json_utf8_valid(r->cmdline)
        ? "source.script_snippet,source.cmdline"
        : (!json_utf8_valid(r->script_snippet) ? "source.script_snippet" : "source.cmdline");
    if (!context_remove_field(root, NULL, "engine_evidence", "engine_evidence",
                              sources, "invalid_utf8")) goto failed;
  }
#undef PROJECT

  if (cJSON_PrintPreallocated(root, r->detection_context,
                              (int)sizeof(r->detection_context), 0)) {
    cJSON_Delete(root);
    free(full);
    return;
  }

  const char *engine_sources =
      r->type == EDR_EVENT_PROTOCOL_SHELLCODE
          ? "source.script_snippet,source.pmfe_snapshot,source.net_src,source.net_dst,source.net_proto,source.exe_hash"
          : (r->type == EDR_EVENT_WEBSHELL_DETECTED
                 ? "source.script_snippet,source.pmfe_snapshot,source.file_path,source.exe_hash,source.dns_query"
                 : ((r->type == EDR_EVENT_PMFE_SCAN_RESULT || r->pmfe_snapshot[0])
                        ? "source.script_snippet,source.pmfe_snapshot,source.cmdline"
                        : "source.script_snippet,source.pmfe_snapshot"));
  const struct {
    const char *parent;
    const char *key;
    const char *field;
    const char *sources;
  } optional[] = {
    {"engine_evidence", "detail", "engine_evidence.detail", "source.script_snippet"},
    {"engine_evidence", "pmfe_snapshot", "engine_evidence.pmfe_snapshot", "source.pmfe_snapshot"},
    {"engine_evidence.evidence", "pmfe_snapshot", "engine_evidence.evidence.pmfe_snapshot", "source.pmfe_snapshot"},
    {"process", "cmdline", "process.cmdline", "source.cmdline"},
    {"registry", "value_data", "registry.value_data", "source.reg_value_data"},
    {"registry", "old_value_data", "registry.old_value_data", "source.reg_old_value_data"},
    {"engine_evidence", "samples", "engine_evidence.samples", "source.cmdline"},
    {"engine_evidence", "evidence", "engine_evidence.evidence", "source.pmfe_snapshot"},
    {NULL, "engine_evidence", "engine_evidence", engine_sources},
    {"file", "signature_trust", "file.signature_trust", "source.script_snippet"},
    {NULL, "reason", "reason", "decision.reason"},
    {"file", "old_path", "file.old_path", "source.file_old_path"},
    {"file", "path", "file.path", path_source},
    {"process", "path", "process.path", "source.exe_path"},
    {NULL, "registry", "registry",
     "source.reg_key_path,source.reg_value_name,source.reg_op,source.reg_source,source.reg_attribution,source.reg_detail_status"},
    {NULL, "network", "network", "source.dns_query,source.net_dst"},
    {"file", "old_ext", "file.old_ext", "source.script_snippet"},
    {"file", "new_ext", "file.new_ext", "source.script_snippet"},
    {NULL, "detection_profile", "detection_profile", "decision.detection_profile"},
    {NULL, "detection_trigger", "detection_trigger", "decision.trigger"},
    {NULL, "recommended_forensics", "recommended_forensics", "decision.recommended_forensics"},
    {"process", "parent_name", "process.parent_name", "source.parent_name"},
    {"process", "name", "process.name", "source.process_name"}
  };
  for (size_t i = 0; i < sizeof(optional) / sizeof(optional[0]); ++i) {
    if (!context_remove_field(root, optional[i].parent, optional[i].key,
                              optional[i].field, optional[i].sources,
                              "context_limit")) goto failed;
    if (cJSON_PrintPreallocated(root, r->detection_context,
                                 (int)sizeof(r->detection_context), 0)) {
      cJSON_Delete(root);
      free(full);
      return;
    }
  }
  failure = "required_context_oversized";
failed:
  /* A serialization failure must never resemble a clean/empty verdict. */
  snprintf(r->detection_context, sizeof(r->detection_context),
           "{\"schema\":\"agent_decision_v1\",\"context_error\":\"%s\","
           "\"evidence_complete\":false,\"process\":{\"pid\":%u}}", failure, r->pid);
  fprintf(stderr, "[detection] context serialization failed pid=%u reason=%s\n", r->pid, failure);
  cJSON_Delete(root);
  free(full);
}

static EdrHashBlocklistLookupFn s_hash_blocklist_fn = NULL;

void edr_detection_register_hash_blocklist_fn(EdrHashBlocklistLookupFn fn) {
  s_hash_blocklist_fn = fn;
}

static int conditional_suppression_signals_clear(const EdrBehaviorRecord *r,
                                                 int script_ws_padding,
                                                 int wfp_5447_tamper, int cred,
                                                 int ransom, int ransom_canary,
                                                 int ransom_burst,
                                                 int ransom_note,
                                                 int security_kill, int exfil,
                                                 int inject, int persistence,
                                                 int silverfox, int byovd_driver) {
  return r && !script_ws_padding && !wfp_5447_tamper && !cred && !ransom &&
         !ransom_canary && !ransom_burst && !ransom_note && !security_kill &&
         !exfil && !inject && !persistence && !silverfox && !byovd_driver &&
         !r->cert_revoked_ancestor &&
         r->type != EDR_EVENT_PROTOCOL_SHELLCODE &&
         r->type != EDR_EVENT_WEBSHELL_DETECTED &&
         r->type != EDR_EVENT_PMFE_SCAN_RESULT &&
         r->type != EDR_EVENT_LOG_CLEARED &&
         r->type != EDR_EVENT_DEFENDER_ALERT;
}

void edr_detection_decision_evaluate_after_p0(EdrBehaviorRecord *r,
    EdrDetectionDecision *out, int p0_proven_miss) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  if (!r) {
    out->drop = 1u;
    return;
  }

  int remote = has_remote_indicator(r);
  int remote_fetch_intent = has_remote_fetch_intent(r);
  int script = has_lolbin_script_indicator(r);
  int lolbin = is_lolbin(r->process_name[0] ? r->process_name : r->exe_path);
  int parent = suspicious_parent(r);
  int mgmt = is_management_tool(r);
  int allow = allowlisted_path(r);
  int cred = has_credential_dump_indicator(r);
  int ransom = edr_policy_v2_ransomware_enabled("vss") && has_ransom_recovery_tamper_indicator(r);
  int exfil = has_exfil_indicator(r);
  int inject = is_injection_event(r);
  int script_sensor = has_script_sensor_indicator(r);
  int script_ws_padding = has_script_ws_padding_indicator(r);
  int tls_anomaly = has_tls_anomaly_indicator(r);
  int wfp_5447_tamper = has_wfp_5447_tamper_indicator(r);
  int ransom_canary = has_ransom_canary_indicator(r);
  int remote_smb_ransom = edr_policy_v2_ransomware_enabled("spread") && has_remote_smb_ransom_indicator(r);
  int ransom_burst = has_ransom_burst_indicator(r);
  int ransom_counter_allowlisted = has_ransom_counter_allowlist_indicator(r);
  int ransom_note = has_ransom_note_indicator(r);
  int ransom_note_burst = has_ransom_note_burst_indicator(r);
  int security_kill = has_security_product_kill_indicator(r);
  int webshell_semantic = has_webshell_semantic_indicator(r);
  int persistence = has_persistence_change_indicator(r);
  int silverfox = has_silverfox_indicator(r);
  int byovd_driver = has_byovd_service_driver_indicator(r);
  int rmm_policy = rmm_enterprise_policy_match(r);
  int fp_feedback = false_positive_feedback_match(r);
  int64_t now_ns = record_time_or_seq(r);
  const EdrProcessContextSlot *ctx = process_context_lookup(r, now_ns);
  /* Never infer a parent lifetime from PPID alone. */
  const EdrProcessContextSlot *parent_ctx = NULL;
  int chain_candidate_score = ransom_chain_candidate_threshold();
  int chain_p0_score = ransom_chain_p0_threshold();
  int tamper_kill = security_kill || wfp_5447_tamper || byovd_driver;
  EdrRansomChainSignal ransom_chain =
      ransom_chain_signal(r, ctx, parent_ctx, ransom, ransom_burst, ransom_note, ransom_note_burst, tamper_kill, remote,
                          script, script_sensor, exfil);
  int context_correlated = 0;
  if (decision_suppress_ransom_file_signal(r)) {
    ransom_burst = 0;
    ransom_note = 0;
    ransom_note_burst = 0;
    memset(&ransom_chain, 0, sizeof(ransom_chain));
  }

  int pmfe_followup = r->type == EDR_EVENT_PMFE_SCAN_RESULT &&
                      strstr(r->script_snippet, "followup_only=1") != NULL;
  int pmfe_clean_followup = pmfe_followup &&
                            strstr(r->script_snippet, "pmfe_verdict=clean") != NULL;
  int pmfe_inconclusive_followup = pmfe_followup &&
                                   strstr(r->script_snippet, "pmfe_verdict=suspicious") == NULL &&
                                   !pmfe_clean_followup;
  float score = 0.20f;
  if (r->type == EDR_EVENT_PROTOCOL_SHELLCODE) {
    score = 0.88f;
    add_reason(out->reason, sizeof(out->reason), "shellcode_signal");
  } else if (r->type == EDR_EVENT_WEBSHELL_DETECTED) {
    score = 0.82f;
    add_reason(out->reason, sizeof(out->reason), "webshell_signal");
  } else if (r->type == EDR_EVENT_PMFE_SCAN_RESULT) {
    if (pmfe_clean_followup) {
      score = 0.05f;
      add_reason(out->reason, sizeof(out->reason), "pmfe_followup_clean");
      set_suppression(out, score, "pmfe_followup_clean", "EDR_DETECTION_POLICY_VERSION");
    } else if (pmfe_inconclusive_followup) {
      score = 0.15f;
      add_reason(out->reason, sizeof(out->reason), "pmfe_followup_inconclusive");
      set_suppression(out, score, "pmfe_followup_inconclusive", "EDR_DETECTION_POLICY_VERSION");
    } else {
      score = 0.72f;
      add_reason(out->reason, sizeof(out->reason), "pmfe_memory_evidence");
    }
  } else if (r->type == EDR_EVENT_LOG_CLEARED) {
    score = 0.84f;
    add_reason(out->reason, sizeof(out->reason), "audit_log_cleared");
  } else if (r->type == EDR_EVENT_DEFENDER_ALERT) {
    score = 0.84f;
    add_reason(out->reason, sizeof(out->reason), "defender_alert_or_tamper");
  } else if (wfp_5447_tamper) {
    score = 0.84f;
    add_reason(out->reason, sizeof(out->reason), "wfp_filter_tamper_blinding");
  } else if (inject) {
    score = 0.74f;
    add_reason(out->reason, sizeof(out->reason), "process_injection_signal");
  } else if (lolbin) {
    score = 0.34f;
    add_reason(out->reason, sizeof(out->reason), "lolbin");
  }

  if (remote_smb_ransom) {
    if (score < 0.90f) {
      score = 0.90f;
    }
    add_reason(out->reason, sizeof(out->reason), "remote_smb_ransomware_encryption");
  }
  if (byovd_driver) {
    if (score < 0.86f) {
      score = 0.86f;
    }
    add_reason(out->reason, sizeof(out->reason), "byovd_vulnerable_driver_service");
  }
  if (remote) {
    score += 0.22f;
    add_reason(out->reason, sizeof(out->reason), "remote_indicator");
  } else if (remote_fetch_intent) {
    /* Preserve the existing malicious script detection contribution without
     * inventing an observed off-host endpoint from a fetch API name. */
    score += 0.22f;
    add_reason(out->reason, sizeof(out->reason), "remote_fetch_intent");
  }
  if (script) {
    score += 0.18f;
    add_reason(out->reason, sizeof(out->reason), "script_or_encoded_payload");
  }
  if (script_sensor && script) {
    score += 0.14f;
    add_reason(out->reason, sizeof(out->reason), "script_sensor_content");
  } else if (script_sensor) {
    score += 0.08f;
    add_reason(out->reason, sizeof(out->reason), "script_sensor_observed");
  }
  if (script_ws_padding) {
    score += (script || remote || remote_fetch_intent || lolbin) ? 0.28f : 0.24f;
    add_reason(out->reason, sizeof(out->reason), "script_whitespace_padding_evasion");
  }
  if (tls_anomaly) {
    score += remote ? 0.18f : 0.12f;
    add_reason(out->reason, sizeof(out->reason), "tls_ja3_sni_cert_anomaly");
  }
  if (parent) {
    score += 0.12f;
    add_reason(out->reason, sizeof(out->reason), "suspicious_parent_or_user_path");
  }
  if (r->cert_revoked_ancestor) {
    score += 0.12f;
    add_reason(out->reason, sizeof(out->reason), "revoked_certificate_chain");
  }
  if (cred) {
    score += 0.26f;
    add_reason(out->reason, sizeof(out->reason), "credential_dump_indicator");
  }
  if (ransom) {
    score += 0.24f;
    add_reason(out->reason, sizeof(out->reason), "ransom_recovery_tamper");
  }
  if (ransom_canary) {
    score = score < 0.95f ? 0.95f : score;
    context_correlated = 1;
    add_reason(out->reason, sizeof(out->reason), "ransom_canary_deterministic_encryption");
  }
  if (ransom_burst) {
    score += ransom ? 0.18f : 0.28f;
    add_reason(out->reason, sizeof(out->reason), "ransom_behavior_counter");
  }
  if (ransom_note) {
    score += ransom_note_burst ? 0.20f : (ransom_burst ? 0.08f : 0.10f);
    add_reason(out->reason, sizeof(out->reason),
               ransom_note_burst ? "ransom_note_burst" : "ransom_note_indicator");
  }
  if (security_kill) {
    score += 0.20f;
    add_reason(out->reason, sizeof(out->reason), "security_product_termination");
  }
  if (ransom_chain.score >= chain_p0_score) {
    if (score < 0.86f) {
      score = 0.86f;
    }
    context_correlated = 1;
    add_reason(out->reason, sizeof(out->reason), "ransom_kill_chain_p0");
  } else if (ransom_chain.score >= chain_candidate_score) {
    score += 0.18f;
    context_correlated = 1;
    add_reason(out->reason, sizeof(out->reason), "ransom_kill_chain_candidate");
  }
  if (exfil) {
    if (has_ci(r->script_snippet, "mass_outbound_exfil=1")) {
      if (score < 0.85f) score = 0.85f;
      add_reason(out->reason, sizeof(out->reason), "mass_outbound_exfil");
    } else {
      score += 0.16f;
      add_reason(out->reason, sizeof(out->reason), "exfil_staging_or_upload");
    }
  }
  if (silverfox) {
    score += 0.46f;
    add_reason(out->reason, sizeof(out->reason), "silverfox_attack_chain_indicator");
  }
  if (persistence) {
    score += (remote || script || script_sensor || parent) ? 0.30f : 0.22f;
    add_reason(out->reason, sizeof(out->reason), "persistence_change_indicator");
  }
  if (webshell_semantic && r->type != EDR_EVENT_WEBSHELL_DETECTED) {
    score += 0.38f;
    add_reason(out->reason, sizeof(out->reason), "webshell_ast_token_semantic");
  }
  if (ctx && ctx->events > 0u) {
    if ((ctx->remote && (script || script_sensor)) || (remote && ctx->script_sensor)) {
      score += 0.10f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_remote_script");
    }
    if ((ctx->tls_anomaly && remote) || (tls_anomaly && ctx->remote)) {
      score += 0.08f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_tls_remote");
    }
    if ((ctx->ransom_behavior && ransom) || (ransom_burst && ctx->remote)) {
      score += 0.10f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_ransom_chain");
    }
    if ((ctx->webshell_semantic && remote) || (webshell_semantic && ctx->remote)) {
      score += 0.10f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_webshell_network");
    }
    if ((ctx->credential && inject) || (cred && ctx->injection) || (ctx->pmfe && inject) || (ctx->shellcode && remote)) {
      score += 0.12f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_memory_chain");
    }
    if ((ctx->persistence && (remote || script || script_sensor)) ||
        (persistence && (ctx->remote || ctx->script_sensor))) {
      score += 0.10f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_window_persistence_chain");
    }
  }
  if (parent_ctx && parent_ctx->events > 0u) {
    if ((parent_ctx->remote || parent_ctx->script_sensor) && (lolbin || script || script_sensor || remote)) {
      score += lolbin ? 0.24f : 0.10f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_tree_parent_remote_script");
    }
    if ((parent_ctx->credential || parent_ctx->injection || parent_ctx->pmfe) && (inject || cred || r->type == EDR_EVENT_PMFE_SCAN_RESULT)) {
      score += 0.12f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_tree_parent_memory_chain");
    }
    if ((parent_ctx->webshell_semantic || parent_ctx->ransom_behavior) && (remote || script || tls_anomaly)) {
      score += 0.08f;
      context_correlated = 1;
      add_reason(out->reason, sizeof(out->reason), "process_tree_parent_semantic_chain");
    }
  }

  if (fp_feedback && !script_ws_padding && !wfp_5447_tamper && !cred && !ransom && !ransom_burst && !remote_smb_ransom && !ransom_note && !security_kill && !exfil && !inject && !persistence && !silverfox && !byovd_driver &&
      r->type != EDR_EVENT_PROTOCOL_SHELLCODE && r->type != EDR_EVENT_WEBSHELL_DETECTED &&
      r->type != EDR_EVENT_PMFE_SCAN_RESULT && r->type != EDR_EVENT_LOG_CLEARED &&
      r->type != EDR_EVENT_DEFENDER_ALERT) {
    set_suppression(out, score, "false_positive_feedback_policy", "EDR_DETECTION_FP_POLICY_VERSION");
    score -= remote ? 0.16f : 0.24f;
    add_reason(out->reason, sizeof(out->reason), "false_positive_feedback_policy");
  }
  if (mgmt && !remote && !script && !script_ws_padding && !wfp_5447_tamper && !byovd_driver && !remote_smb_ransom) {
    set_suppression(out, score, "management_tool_noise", "EDR_DETECTION_POLICY_VERSION");
    score -= 0.22f;
    add_reason(out->reason, sizeof(out->reason), "management_tool_noise");
  }
  if (mgmt && rmm_policy && !script && !script_ws_padding && !wfp_5447_tamper && !parent && !cred && !ransom && !ransom_burst && !ransom_note && !security_kill && !exfil && !inject &&
      !silverfox && !byovd_driver &&
      !r->cert_revoked_ancestor) {
    set_suppression(out, score, "rmm_enterprise_allowlist_policy", "EDR_DETECTION_RMM_POLICY_VERSION");
    score -= remote ? 0.18f : 0.28f;
    add_reason(out->reason, sizeof(out->reason), "rmm_enterprise_allowlist_policy");
  }
  if (allow && !remote && !script && !script_ws_padding && !wfp_5447_tamper && !parent && !silverfox && !byovd_driver && !ransom_canary && !ransom_burst &&
      !ransom_note && !security_kill && r->type != EDR_EVENT_PROTOCOL_SHELLCODE &&
      r->type != EDR_EVENT_WEBSHELL_DETECTED && r->type != EDR_EVENT_LOG_CLEARED &&
      r->type != EDR_EVENT_DEFENDER_ALERT) {
    set_suppression(out, score, "allowlisted_path", "EDR_DETECTION_POLICY_VERSION");
    score -= 0.18f;
    add_reason(out->reason, sizeof(out->reason), "allowlisted_path");
  }

  /* 二期条件化 suppression：仅在非高危信号时应用，保留同进程其它形态的告警能力。 */
  if (conditional_suppression_signals_clear(r, script_ws_padding,
                                            wfp_5447_tamper, cred, ransom,
                                            ransom_canary, ransom_burst,
                                            ransom_note, security_kill, exfil,
                                            inject, persistence, silverfox,
                                            byovd_driver)) {
    char cond_reason[96] = "";
    int cond_action = 0;
    if (conditional_suppression_match(r, cond_reason, sizeof(cond_reason), &cond_action)) {
      set_suppression(out, score, cond_reason[0] ? cond_reason : "conditional_suppression",
                      "EDR_DETECTION_FP_POLICY_VERSION");
      if (cond_action == 1) {
        score = 0.f;
        out->drop = 1u;
      } else {
        score -= remote ? 0.20f : 0.30f;
      }
      add_reason(out->reason, sizeof(out->reason), "conditional_suppression");
    }
  }

  if (lolbin && !context_correlated && !remote && !script && !script_sensor && !script_ws_padding && !tls_anomaly && !persistence && !silverfox && !cred && !ransom &&
      !ransom_burst && !ransom_note && !security_kill && !exfil && !inject) {
    set_suppression(out, score, "lolbin_without_combo_condition", "EDR_DETECTION_POLICY_VERSION");
    score = score > 0.32f ? 0.32f : score;
    add_reason(out->reason, sizeof(out->reason), "lolbin_without_combo_condition");
  }

  if (score < 0.f) {
    score = 0.f;
  }
  if (score > 1.f) {
    score = 1.f;
  }
  out->confidence = score;
  out->has_remote = remote ? 1u : 0u;
  out->suspicious_parent = parent ? 1u : 0u;
  out->allowlisted_path = allow ? 1u : 0u;
  out->context_correlated = context_correlated ? 1u : 0u;
  out->persistence_change = persistence ? 1u : 0u;
  if (ransom_canary && r->priority > 0u) {
    r->priority = 0u;
  } else if (ransom_chain.score >= chain_p0_score && r->priority > 0u) {
    r->priority = 0u;
  } else if (ransom_chain.score >= chain_candidate_score && r->priority > 1u) {
    r->priority = 1u;
  }
  if (s_hash_blocklist_fn && r->exe_hash[0]) {
    char hb_rule[64];
    if (s_hash_blocklist_fn(r->exe_hash, r->event_time_ns / 1000000LL, hb_rule, sizeof(hb_rule))) {
      r->priority = 0u;
      out->suppress = 0u;
      out->drop = 0u;
      if (score < 0.99f) {
        score = 0.99f;
        out->confidence = 0.99f;
      }
      add_reason(out->reason, sizeof(out->reason), "sha256_blocklist_hit");
    }
  }
  if (out->reason[0] == '\0') {
    snprintf(out->reason, sizeof(out->reason), "%s", "baseline");
  }
  if (out->suppress && score < 0.25f && r->priority != 0u && !ransom_counter_allowlisted &&
      !pmfe_followup) {
    out->drop = 1u;
  }

  compute_event_quality(r, out, p0_proven_miss);

  {
    EdrDetectionTrigger trigger;
    edr_detection_trigger_evaluate(r, out, &trigger);
    out->trigger_pmfe_scan = trigger.pmfe_scan;
    out->trigger_single_process_minidump = trigger.single_process_minidump;
    snprintf(out->detection_profile, sizeof(out->detection_profile), "%s", trigger.profile_name);
    snprintf(out->trigger_reason, sizeof(out->trigger_reason), "%s", trigger.reason);
    build_detection_context(r, out, &trigger);
  }
  if (out->suppress && r->priority > 0u) {
    r->priority = 2u;
  }
  process_context_update(r, now_ns, remote, script_sensor, tls_anomaly, ransom_burst, ransom, ransom_note,
                         tamper_kill, webshell_semantic, cred, inject, persistence);
}

void edr_detection_decision_evaluate(EdrBehaviorRecord *r, EdrDetectionDecision *out) {
  edr_detection_decision_evaluate_after_p0(r, out, 0);
}

int edr_detection_decision_matches_conditional_suppression(
    const EdrBehaviorRecord *r, char *reason_out, size_t reason_cap,
    int *drop_out) {
  if (reason_out && reason_cap) reason_out[0] = '\0';
  if (drop_out) *drop_out = 0;
  if (!r || r->priority == 0u) return 0;
  int ransom_burst = has_ransom_burst_indicator(r);
  int ransom_note = has_ransom_note_indicator(r);
  if (decision_suppress_ransom_file_signal(r)) {
    ransom_burst = 0;
    ransom_note = 0;
  }
  if (!conditional_suppression_signals_clear(
          r, has_script_ws_padding_indicator(r),
          has_wfp_5447_tamper_indicator(r), has_credential_dump_indicator(r),
          has_ransom_recovery_tamper_indicator(r),
          has_ransom_canary_indicator(r), ransom_burst, ransom_note,
          has_security_product_kill_indicator(r), has_exfil_indicator(r),
          is_injection_event(r), has_persistence_change_indicator(r),
          has_silverfox_indicator(r), has_byovd_service_driver_indicator(r))) {
    return 0;
  }
  return conditional_suppression_match(r, reason_out, reason_cap, drop_out);
}
