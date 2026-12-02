/* Windows helpers for address, process and inventory collection. */

#ifdef _WIN32

#include "edr/attack_surface_win_util.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int s_wsa_ok;

void edr_asurf_win_ensure_wsa(void) {
  if (s_wsa_ok) {
    return;
  }
  WSADATA w;
  if (WSAStartup(MAKEWORD(2, 2), &w) == 0) {
    s_wsa_ok = 1;
  }
}

void edr_asurf_win_ipv4_to_string(DWORD addr, char *buf, size_t cap) {
  if (!buf || cap == 0) {
    return;
  }
  buf[0] = 0;
  struct in_addr ia;
  ia.S_un.S_addr = addr;
  if (!InetNtopA(AF_INET, &ia, buf, (DWORD)cap)) {
    snprintf(buf, cap, "0.0.0.0");
  }
}

void edr_asurf_win_bind_scope_v4(const char *bind, char *scope, size_t cap) {
  if (!scope || cap == 0) {
    return;
  }
  if (!bind || !bind[0]) {
    snprintf(scope, cap, "lan");
    return;
  }
  if (strcmp(bind, "127.0.0.1") == 0) {
    snprintf(scope, cap, "loopback");
    return;
  }
  if (strcmp(bind, "0.0.0.0") == 0) {
    snprintf(scope, cap, "public");
    return;
  }
  snprintf(scope, cap, "lan");
}

void edr_asurf_win_ipv6_to_string(const unsigned char addr[16], char *buf, size_t cap) {
  if (!buf || cap == 0) {
    return;
  }
  buf[0] = 0;
  if (!InetNtopA(AF_INET6, addr, buf, (DWORD)cap)) {
    snprintf(buf, cap, "::");
  }
}

void edr_asurf_win_bind_scope_v6(const char *bind, char *scope, size_t cap) {
  if (!scope || cap == 0) {
    return;
  }
  if (!bind || !bind[0]) {
    snprintf(scope, cap, "lan");
    return;
  }
  if (strcmp(bind, "::1") == 0) {
    snprintf(scope, cap, "loopback");
    return;
  }
  if (strcmp(bind, "::") == 0) {
    snprintf(scope, cap, "public");
    return;
  }
  /* fe80::/10 链路本地 */
  if (strncmp(bind, "fe80:", 5) == 0 || strncmp(bind, "FE80:", 5) == 0) {
    snprintf(scope, cap, "lan");
    return;
  }
  snprintf(scope, cap, "lan");
}

int edr_asurf_win_utf8_text(const wchar_t *text, char *out, size_t cap) {
  if (!out || cap == 0) return 0;
  out[0] = '\0';
  if (!text || !*text) return 1;
  int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, NULL, 0, NULL, NULL);
  if (required <= 0) return 0;
  if ((size_t)required <= cap) {
    if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, out, required, NULL, NULL)) return 1;
    out[0] = '\0';
    return 0;
  }

  char *encoded = (char *)malloc((size_t)required);
  if (!encoded) return 0;
  if (WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, text, -1, encoded, required, NULL, NULL)) {
    size_t length = cap - 1;
    while (((unsigned char)encoded[length] & 0xc0u) == 0x80u) --length;
    memcpy(out, encoded, length);
    out[length] = '\0';
  }
  free(encoded);
  return 0;
}

void edr_asurf_win_pid_exe_name(DWORD pid, char *out, size_t cap) {
  if (!out || cap == 0) {
    return;
  }
  out[0] = 0;
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) {
    h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  }
  if (!h) {
    return;
  }
  wchar_t path[1024];
  DWORD n = (DWORD)ARRAYSIZE(path);
  if (QueryFullProcessImageNameW(h, 0, path, &n)) {
    const wchar_t *base = wcsrchr(path, L'\\');
    (void)edr_asurf_win_utf8_text(base ? base + 1 : path, out, cap);
  }
  CloseHandle(h);
}

#endif
