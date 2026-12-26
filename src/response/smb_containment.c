#include "edr/smb_containment.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#else
#include <arpa/inet.h>
#endif

static EdrSmbContainmentTestHook s_test_hook = NULL;

void edr_smb_containment_set_test_hook(EdrSmbContainmentTestHook hook) {
  s_test_hook = hook;
}

static int ip_matches_host(const char *ip, const char *host) {
  if (!ip || !host || !host[0]) return 0;
  /* Strip optional port suffix if caller passed host:port. */
  char clean[128];
  snprintf(clean, sizeof(clean), "%s", host);
  if (clean[0] != '[') {
    char *colon = strchr(clean, ':');
    if (colon && !strchr(colon + 1, ':')) *colon = '\0';
  }
  return strcmp(ip, clean) == 0;
}

int edr_smb_validate_remote_ip(const char *ip, const char *mgmt_host) {
  if (!ip || !ip[0] || strlen(ip) >= 64u) return 0;
  if (strcmp(ip, "multiple") == 0) return 0;
  for (const char *p = ip; *p; p++) {
    unsigned char ch = (unsigned char)*p;
    if (!isxdigit(ch) && ch != '.' && ch != ':') return 0;
  }
  if (ip_matches_host(ip, mgmt_host) ||
      ip_matches_host(ip, getenv("EDR_SERVER_HOST")) ||
      ip_matches_host(ip, getenv("EDR_PLATFORM_HOST"))) {
    return 0;
  }
  struct in_addr v4;
  if (inet_pton(AF_INET, ip, &v4) == 1) {
    const unsigned char *b = (const unsigned char *)&v4.s_addr;
    if (b[0] == 127u || (b[0] == 0u && b[1] == 0u && b[2] == 0u && b[3] == 0u)) {
      return 0;
    }
    return 1;
  }
  struct in6_addr v6;
  if (inet_pton(AF_INET6, ip, &v6) == 1) {
    static const unsigned char k_zero[16] = {0};
    static const unsigned char k_loop[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (memcmp(&v6, k_zero, 16) == 0 || memcmp(&v6, k_loop, 16) == 0) {
      return 0;
    }
    return 1;
  }
  return 0;
}

#ifdef _WIN32
typedef DWORD (WINAPI *FnNetSessionDel)(LPCWSTR, LPCWSTR, LPCWSTR);

static void sanitize_rule_suffix(const char *ip, char *out, size_t cap) {
  size_t j = 0u;
  for (size_t i = 0u; ip[i] && j + 1u < cap; i++) {
    char c = ip[i];
    out[j++] = (c == '.' || c == ':') ? '_' : c;
  }
  out[j] = '\0';
}
#endif

int edr_smb_contain_remote_ip(const char *remote_ip,
                              const char *event_id,
                              const char *mgmt_host,
                              EdrSmbContainmentResult *out) {
  EdrSmbContainmentResult res;
  memset(&res, 0, sizeof(res));
  if (!edr_smb_validate_remote_ip(remote_ip, mgmt_host)) {
    snprintf(res.reason, sizeof(res.reason), "invalid_or_protected_ip");
    if (out) *out = res;
    return -1;
  }
  snprintf(res.remote_ip, sizeof(res.remote_ip), "%s", remote_ip);
  res.attempted = 1;

  if (s_test_hook) {
    int rc = s_test_hook(remote_ip, event_id, &res);
    if (out) *out = res;
    return rc;
  }

#ifdef _WIN32
  /* 1. Disconnect active SMB session(s) from this remote IP via netapi32.dll. */
  HMODULE netapi = LoadLibraryW(L"netapi32.dll");
  if (netapi) {
    FnNetSessionDel pNetSessionDel = (FnNetSessionDel)GetProcAddress(netapi, "NetSessionDel");
    if (pNetSessionDel) {
      wchar_t client_unc[96];
      wchar_t wip[64];
      (void)MultiByteToWideChar(CP_UTF8, 0, remote_ip, -1, wip, 64);
      _snwprintf(client_unc, 96, L"\\\\%ls", wip);
      client_unc[95] = L'\0';
      DWORD drc = pNetSessionDel(NULL, client_unc, NULL);
      if (drc == 0u || drc == 2312u /* NERR_ClientNameNotFound */) {
        res.session_closed = 1;
      }
    }
    FreeLibrary(netapi);
  }

  /* 2. Block inbound TCP/445 from that exact validated IP via literal netsh.exe argv (no shell). */
  char suffix[64];
  sanitize_rule_suffix(remote_ip, suffix, sizeof(suffix));
  wchar_t cmdline[512];
  wchar_t wsuffix[64], wip[64];
  (void)MultiByteToWideChar(CP_UTF8, 0, suffix, -1, wsuffix, 64);
  (void)MultiByteToWideChar(CP_UTF8, 0, remote_ip, -1, wip, 64);
  _snwprintf(cmdline, 512,
             L"\"C:\\Windows\\System32\\netsh.exe\" advfirewall firewall add rule "
             L"name=\"EDR_SMB_Block_%ls\" dir=in action=block remoteip=%ls protocol=TCP localport=445",
             wsuffix, wip);
  cmdline[511] = L'\0';
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  ZeroMemory(&si, sizeof(si));
  si.cb = sizeof(si);
  ZeroMemory(&pi, sizeof(pi));
  if (CreateProcessW(L"C:\\Windows\\System32\\netsh.exe", cmdline, NULL, NULL, FALSE,
                     CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
    DWORD wait = WaitForSingleObject(pi.hProcess, 5000u);
    DWORD exit_code = 1u;
    if (wait == WAIT_OBJECT_0 && GetExitCodeProcess(pi.hProcess, &exit_code) && exit_code == 0u) {
      res.ip_blocked = 1;
    }
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
  }
  snprintf(res.reason, sizeof(res.reason), "%s",
           (res.session_closed && res.ip_blocked) ? "smb_session_and_ip_blocked"
           : res.ip_blocked ? "smb_ip_blocked"
           : res.session_closed ? "smb_session_closed"
           : "smb_containment_failed");
  if (out) *out = res;
  return (res.session_closed || res.ip_blocked) ? 0 : -1;
#else
  (void)event_id;
  snprintf(res.reason, sizeof(res.reason), "unsupported_platform");
  if (out) *out = res;
  return -1;
#endif
}
