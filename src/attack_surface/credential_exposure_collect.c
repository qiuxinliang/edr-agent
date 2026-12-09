/* §19.12 活跃凭据与高权会话暴露面只读元数据采集（绝不导出明文密码/哈希/私钥内容） */

#include "edr/credential_exposure_collect.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <ntsecapi.h>
#include <winreg.h>
#elif defined(__linux__)
#include <dirent.h>
#include <pwd.h>
#include <sys/stat.h>
#include <unistd.h>
#include <utmpx.h>
#endif

static void ce_json_escape(FILE *f, const char *s) {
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
static int ce_is_priv_name(const char *user) {
  if (!user || !user[0]) return 0;
  char lc[96];
  size_t i = 0u;
  for (; user[i] && i + 1u < sizeof(lc); i++) {
    lc[i] = (char)tolower((unsigned char)user[i]);
  }
  lc[i] = '\0';
  return strcmp(lc, "administrator") == 0 || strcmp(lc, "root") == 0 ||
         strstr(lc, "admin") != NULL || strstr(lc, "secops") != NULL ||
         strstr(lc, "svc_") != NULL || strstr(lc, "krbtgt") != NULL;
}
#endif

static int ce_contains_ci(const char *hay, size_t hay_len, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  if (hay_len < nlen) return 0;
  for (size_t i = 0u; i + nlen <= hay_len; i++) {
    size_t j = 0u;
    while (j < nlen &&
           tolower((unsigned char)hay[i + j]) == tolower((unsigned char)needle[j])) {
      j++;
    }
    if (j == nlen) return 1;
  }
  return 0;
}

/* Base64 decoder bounded for small OpenSSH header inspection only (checks ciphername=="none"). */
static int ce_b64_val(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return c - 'A';
  if (c >= 'a' && c <= 'z') return c - 'a' + 26;
  if (c >= '0' && c <= '9') return c - '0' + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  return -1;
}

static int ce_openssh_header_unencrypted(const char *buf, size_t len) {
  const char *marker = "-----BEGIN OPENSSH PRIVATE KEY-----";
  const char *p = strstr(buf, marker);
  if (!p) return 0;
  p += strlen(marker);
  const char *end = buf + len;
  uint8_t raw[64];
  size_t raw_len = 0u;
  uint32_t acc = 0u;
  int bits = 0;
  while (p < end && raw_len < sizeof(raw)) {
    unsigned char ch = (unsigned char)*p++;
    if (ch == '-') break;
    if (isspace(ch)) continue;
    if (ch == '=') break;
    int v = ce_b64_val(ch);
    if (v < 0) continue;
    acc = (acc << 6) | (uint32_t)v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      raw[raw_len++] = (uint8_t)((acc >> bits) & 0xffu);
    }
  }
  /* "openssh-key-v1\0" (15 bytes) followed by uint32 ciphername length + ciphername */
  if (raw_len < 23u || memcmp(raw, "openssh-key-v1", 14) != 0) return 0;
  uint32_t clen = ((uint32_t)raw[15] << 24) | ((uint32_t)raw[16] << 16) |
                  ((uint32_t)raw[17] << 8) | (uint32_t)raw[18];
  if (clen == 4u && 19u + 4u <= raw_len && memcmp(raw + 19, "none", 4) == 0) {
    return 1;
  }
  return 0;
}

int edr_cred_exposure_classify_ssh_key_header(const char *header_buf, size_t len) {
  if (!header_buf || len < 24u) return 0;
  size_t check_len = len > 512u ? 512u : len;
  char tmp[513];
  memcpy(tmp, header_buf, check_len);
  tmp[check_len] = '\0';

  if (strstr(tmp, "-----BEGIN OPENSSH PRIVATE KEY-----") != NULL) {
    return ce_openssh_header_unencrypted(tmp, check_len);
  }
  if (strstr(tmp, "-----BEGIN RSA PRIVATE KEY-----") != NULL ||
      strstr(tmp, "-----BEGIN EC PRIVATE KEY-----") != NULL ||
      strstr(tmp, "-----BEGIN DSA PRIVATE KEY-----") != NULL) {
    if (ce_contains_ci(tmp, check_len, "ENCRYPTED")) return 0;
    return 1;
  }
  if (strstr(tmp, "-----BEGIN PRIVATE KEY-----") != NULL) {
    /* PKCS#8 unencrypted header (encrypted PKCS#8 uses BEGIN ENCRYPTED PRIVATE KEY) */
    return 1;
  }
  return 0;
}

void edr_cred_exposure_eval_win_lsa_flags(
    uint32_t run_as_ppl, int ppl_ok,
    uint32_t lsa_cfg_flags, int cg_ok,
    uint32_t wdigest_use_logon, int wd_ok,
    int cached_logons, int cached_ok,
    EdrCredExposureSnap *out) {
  if (!out) return;
  if (ppl_ok) {
    out->lsass_ppl_known = 1;
    out->lsass_ppl_enabled = (run_as_ppl == 1u || run_as_ppl == 2u) ? 1 : 0;
  }
  if (cg_ok) {
    out->cred_guard_known = 1;
    out->cred_guard_enabled = (lsa_cfg_flags == 1u || lsa_cfg_flags == 2u) ? 1 : 0;
  }
  if (wd_ok) {
    out->wdigest_known = 1;
    out->wdigest_cleartext_enabled = (wdigest_use_logon == 1u) ? 1 : 0;
  }
  if (cached_ok) {
    out->cached_logons_known = 1;
    out->cached_logons_count = cached_logons >= 0 ? cached_logons : 0;
  }
}

#if defined(_WIN32) || defined(__linux__)
static void ce_add_session(
    EdrCredExposureSnap *out,
    const char *user, const char *domain,
    const char *logon_type, const char *auth_pkg,
    const char *source, int is_domain) {
  if (!out || !user || !user[0]) return;
  /* Deduplicate by (user, domain, logon_type) */
  for (size_t i = 0u; i < out->session_count; i++) {
    if (strcmp(out->sessions[i].user, user) == 0 &&
        strcmp(out->sessions[i].domain, domain ? domain : "") == 0 &&
        strcmp(out->sessions[i].logon_type, logon_type ? logon_type : "") == 0) {
      return;
    }
  }
  if (out->session_count >= EDR_CRED_MAX_SESSIONS) return;
  EdrCredActiveSession *s = &out->sessions[out->session_count++];
  memset(s, 0, sizeof(*s));
  snprintf(s->user, sizeof(s->user), "%s", user);
  snprintf(s->domain, sizeof(s->domain), "%s", domain ? domain : "");
  snprintf(s->logon_type, sizeof(s->logon_type), "%s", logon_type ? logon_type : "Unknown");
  snprintf(s->auth_package, sizeof(s->auth_package), "%s", auth_pkg ? auth_pkg : "Unknown");
  snprintf(s->source, sizeof(s->source), "%s", source ? source : "unknown");
  s->is_domain = is_domain ? 1 : 0;
  s->is_privileged = ce_is_priv_name(user);
}

static void ce_add_indicator(
    EdrCredExposureSnap *out,
    const char *kind, const char *path, const char *owner, const char *risk) {
  if (!out || !kind || !path || !path[0]) return;
  if (out->indicator_count >= EDR_CRED_MAX_INDICATORS) return;
  for (size_t i = 0u; i < out->indicator_count; i++) {
    if (strcmp(out->indicators[i].kind, kind) == 0 &&
        strcmp(out->indicators[i].path, path) == 0) {
      return;
    }
  }
  EdrCredExposureIndicator *ind = &out->indicators[out->indicator_count++];
  memset(ind, 0, sizeof(*ind));
  snprintf(ind->kind, sizeof(ind->kind), "%s", kind);
  snprintf(ind->path, sizeof(ind->path), "%s", path);
  snprintf(ind->owner, sizeof(ind->owner), "%s", owner ? owner : "");
  snprintf(ind->risk, sizeof(ind->risk), "%s", risk ? risk : "medium");
}
#endif

#ifdef _WIN32

static int ce_reg_dword(HKEY root, const wchar_t *subkey, const wchar_t *val, uint32_t *out) {
  HKEY hk = NULL;
  if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) {
    return 0;
  }
  DWORD dtype = 0u, dval = 0u, dsz = sizeof(dval);
  LONG rc = RegQueryValueExW(hk, val, NULL, &dtype, (LPBYTE)&dval, &dsz);
  RegCloseKey(hk);
  if (rc == ERROR_SUCCESS && dtype == REG_DWORD) {
    *out = (uint32_t)dval;
    return 1;
  }
  return 0;
}

static int ce_reg_sz_int(HKEY root, const wchar_t *subkey, const wchar_t *val, int *out) {
  HKEY hk = NULL;
  if (RegOpenKeyExW(root, subkey, 0, KEY_READ | KEY_WOW64_64KEY, &hk) != ERROR_SUCCESS) {
    return 0;
  }
  wchar_t buf[32] = L"";
  DWORD dtype = 0u, dsz = sizeof(buf);
  LONG rc = RegQueryValueExW(hk, val, NULL, &dtype, (LPBYTE)buf, &dsz);
  RegCloseKey(hk);
  if (rc == ERROR_SUCCESS && dtype == REG_SZ) {
    *out = (int)_wtoi(buf);
    return 1;
  }
  return 0;
}

static void ce_lsa_wstr_utf8(LSA_UNICODE_STRING s, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!s.Buffer || s.Length == 0u) return;
  int wlen = (int)(s.Length / sizeof(WCHAR));
  int n = WideCharToMultiByte(CP_UTF8, 0, s.Buffer, wlen, out, (int)(cap - 1u), NULL, NULL);
  if (n > 0) out[n] = '\0';
}

static const char *ce_win_logon_type_str(ULONG lt) {
  switch (lt) {
    case 2:  return "Interactive";
    case 3:  return "Network";
    case 4:  return "Batch";
    case 5:  return "Service";
    case 7:  return "Unlock";
    case 8:  return "NetworkCleartext";
    case 9:  return "NewCredentials";
    case 10: return "RemoteInteractive";
    case 11: return "CachedInteractive";
    default: return "Other";
  }
}

typedef NTSTATUS (NTAPI *PFN_LsaEnumerateLogonSessions)(PULONG, PLUID *);
typedef NTSTATUS (NTAPI *PFN_LsaGetLogonSessionData)(PLUID, PSECURITY_LOGON_SESSION_DATA *);
typedef NTSTATUS (NTAPI *PFN_LsaFreeReturnBuffer)(PVOID);

static void ce_collect_win(EdrCredExposureSnap *out) {
  uint32_t ppl = 0u, cg = 0u, wd = 0u;
  int cached = 0;
  int ppl_ok = ce_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"RunAsPPL", &ppl);
  int cg_ok = ce_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Lsa", L"LsaCfgFlags", &cg);
  int wd_ok = ce_reg_dword(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\WDigest", L"UseLogonCredential", &wd);
  int cached_ok = ce_reg_sz_int(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon", L"CachedLogonsCount", &cached);
  edr_cred_exposure_eval_win_lsa_flags(ppl, ppl_ok, cg, cg_ok, wd, wd_ok, cached, cached_ok, out);

  HMODULE sec = LoadLibraryW(L"secur32.dll");
  if (!sec) return;
  PFN_LsaEnumerateLogonSessions pEnum = (PFN_LsaEnumerateLogonSessions)GetProcAddress(sec, "LsaEnumerateLogonSessions");
  PFN_LsaGetLogonSessionData pData = (PFN_LsaGetLogonSessionData)GetProcAddress(sec, "LsaGetLogonSessionData");
  PFN_LsaFreeReturnBuffer pFree = (PFN_LsaFreeReturnBuffer)GetProcAddress(sec, "LsaFreeReturnBuffer");
  if (pEnum && pData && pFree) {
    ULONG count = 0u;
    PLUID luids = NULL;
    if (pEnum(&count, &luids) == 0 && luids) {
      char comp[96] = "";
      DWORD compSz = sizeof(comp);
      GetComputerNameA(comp, &compSz);
      for (ULONG i = 0u; i < count && out->session_count < EDR_CRED_MAX_SESSIONS; i++) {
        PSECURITY_LOGON_SESSION_DATA sd = NULL;
        if (pData(&luids[i], &sd) == 0 && sd) {
          /* Skip non-interactive System / Service noise except domain / interactive / remote */
          if (sd->LogonType == 2u || sd->LogonType == 3u || sd->LogonType == 8u ||
              sd->LogonType == 9u || sd->LogonType == 10u || sd->LogonType == 11u) {
            char user[96], dom[96], pkg[32];
            ce_lsa_wstr_utf8(sd->UserName, user, sizeof(user));
            ce_lsa_wstr_utf8(sd->LogonDomain, dom, sizeof(dom));
            ce_lsa_wstr_utf8(sd->AuthenticationPackage, pkg, sizeof(pkg));
            if (user[0] && user[strlen(user) - 1u] != '$' &&
                _stricmp(dom, "NT AUTHORITY") != 0 && _stricmp(dom, "Window Manager") != 0 &&
                _stricmp(dom, "Font Driver Host") != 0) {
              int is_dom = (dom[0] != '\0' && (!comp[0] || _stricmp(dom, comp) != 0));
              ce_add_session(out, user, dom, ce_win_logon_type_str(sd->LogonType), pkg, "lsa", is_dom);
            }
          }
          pFree(sd);
        }
      }
      pFree(luids);
    }
  }
  FreeLibrary(sec);
}

#elif defined(__linux__)

static void ce_scan_ssh_dir(EdrCredExposureSnap *out, const char *home, const char *owner) {
  if (!home || !home[0]) return;
  char ssh_dir[256];
  snprintf(ssh_dir, sizeof(ssh_dir), "%s/.ssh", home);
  DIR *d = opendir(ssh_dir);
  if (d) {
    struct dirent *ent;
    while ((ent = readdir(d)) != NULL) {
      if (ent->d_name[0] == '.') continue;
      size_t nlen = strlen(ent->d_name);
      if (nlen > 4u && strcmp(ent->d_name + nlen - 4u, ".pub") == 0) continue;
      if (strncmp(ent->d_name, "id_", 3) != 0 && strcmp(ent->d_name, "identity") != 0) continue;
      char full[256];
      int nw = snprintf(full, sizeof(full), "%s/%s", ssh_dir, ent->d_name);
      if (nw <= 0 || (size_t)nw >= sizeof(full)) continue;
      struct stat st;
      if (lstat(full, &st) == 0 && S_ISREG(st.st_mode)) {
        FILE *kf = fopen(full, "rb");
        if (kf) {
          char hdr[512];
          size_t nr = fread(hdr, 1u, sizeof(hdr), kf);
          fclose(kf);
          if (edr_cred_exposure_classify_ssh_key_header(hdr, nr)) {
            ce_add_indicator(out, "ssh_unencrypted_key", full, owner, "high");
          }
        }
      }
    }
    closedir(d);
  }
  const char *cloud_rel[2] = {"/.aws/credentials", "/.kube/config"};
  for (size_t i = 0u; i < 2u; i++) {
    char cpath[256];
    int nw = snprintf(cpath, sizeof(cpath), "%s%s", home, cloud_rel[i]);
    if (nw > 0 && (size_t)nw < sizeof(cpath) && access(cpath, F_OK) == 0) {
      ce_add_indicator(out, "cloud_cred_file", cpath, owner, "medium");
    }
  }
}

static void ce_collect_linux(EdrCredExposureSnap *out) {
  setutxent();
  struct utmpx *ut;
  while ((ut = getutxent()) != NULL) {
    if (ut->ut_type == USER_PROCESS && ut->ut_user[0]) {
      char user[64], host[96];
      snprintf(user, sizeof(user), "%.*s", (int)sizeof(ut->ut_user), ut->ut_user);
      snprintf(host, sizeof(host), "%.*s", (int)sizeof(ut->ut_host), ut->ut_host);
      const char *ltype = (strncmp(ut->ut_line, "pts/", 4) == 0 || host[0]) ? "SSH" : "Console";
      ce_add_session(out, user, "", ltype, "PAM", "utmp", 0);
    }
  }
  endutxent();

  ce_scan_ssh_dir(out, "/root", "root");
  DIR *hd = opendir("/home");
  if (hd) {
    struct dirent *ent;
    while ((ent = readdir(hd)) != NULL) {
      if (ent->d_name[0] == '.') continue;
      char uhome[224];
      snprintf(uhome, sizeof(uhome), "/home/%s", ent->d_name);
      struct stat st;
      if (stat(uhome, &st) == 0 && S_ISDIR(st.st_mode)) {
        ce_scan_ssh_dir(out, uhome, ent->d_name);
      }
    }
    closedir(hd);
  }

  DIR *td = opendir("/tmp");
  if (td) {
    struct dirent *ent;
    while ((ent = readdir(td)) != NULL) {
      if (strncmp(ent->d_name, "krb5cc_", 7) == 0) {
        char cpath[256];
        snprintf(cpath, sizeof(cpath), "/tmp/%s", ent->d_name);
        ce_add_indicator(out, "krb5_ccache", cpath, "", "high");
      } else if (strncmp(ent->d_name, "ssh-", 4) == 0) {
        char apath[256];
        snprintf(apath, sizeof(apath), "/tmp/%s", ent->d_name);
        struct stat st;
        if (stat(apath, &st) == 0 && S_ISDIR(st.st_mode)) {
          ce_add_indicator(out, "ssh_agent_socket", apath, "", "medium");
        }
      }
    }
    closedir(td);
  }
}

#endif

void edr_cred_exposure_snap_collect(EdrCredExposureSnap *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
#ifdef _WIN32
  ce_collect_win(out);
#elif defined(__linux__)
  ce_collect_linux(out);
#else
  /* Non-Win/Linux hosts keep metadata empty without probing private credentials. */
#endif
}

static void ce_write_opt_bool(FILE *f, int known, int val) {
  if (!known) fprintf(f, "null");
  else fprintf(f, "%s", val ? "true" : "false");
}

void edr_cred_exposure_write_json(FILE *f, const EdrCredExposureSnap *s) {
  if (!f || !s) {
    if (f) fprintf(f, "{}");
    return;
  }
  fprintf(f, "{\"posture\":{");
  fprintf(f, "\"lsassPplEnabled\":"); ce_write_opt_bool(f, s->lsass_ppl_known, s->lsass_ppl_enabled);
  fprintf(f, ",\"credentialGuardEnabled\":"); ce_write_opt_bool(f, s->cred_guard_known, s->cred_guard_enabled);
  fprintf(f, ",\"wdigestCleartextEnabled\":"); ce_write_opt_bool(f, s->wdigest_known, s->wdigest_cleartext_enabled);
  fprintf(f, ",\"cachedLogonsCount\":");
  if (s->cached_logons_known) fprintf(f, "%d", s->cached_logons_count);
  else fprintf(f, "null");

  fprintf(f, "},\"activeSessions\":[");
  for (size_t i = 0u; i < s->session_count; i++) {
    const EdrCredActiveSession *as = &s->sessions[i];
    if (i > 0u) fputc(',', f);
    fprintf(f, "{\"user\":"); ce_json_escape(f, as->user);
    fprintf(f, ",\"domain\":"); ce_json_escape(f, as->domain);
    fprintf(f, ",\"logonType\":"); ce_json_escape(f, as->logon_type);
    fprintf(f, ",\"authPackage\":"); ce_json_escape(f, as->auth_package);
    fprintf(f, ",\"source\":"); ce_json_escape(f, as->source);
    fprintf(f, ",\"isDomain\":%s", as->is_domain ? "true" : "false");
    fprintf(f, ",\"isPrivileged\":%s}", as->is_privileged ? "true" : "false");
  }

  fprintf(f, "],\"indicators\":[");
  for (size_t i = 0u; i < s->indicator_count; i++) {
    const EdrCredExposureIndicator *ind = &s->indicators[i];
    if (i > 0u) fputc(',', f);
    fprintf(f, "{\"kind\":"); ce_json_escape(f, ind->kind);
    fprintf(f, ",\"path\":"); ce_json_escape(f, ind->path);
    fprintf(f, ",\"owner\":"); ce_json_escape(f, ind->owner);
    fprintf(f, ",\"risk\":"); ce_json_escape(f, ind->risk);
    fputc('}', f);
  }
  fprintf(f, "]}");
}
