#include "edr/proxy_discovery.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <winhttp.h>
#endif

static bool is_safe_proxy_value(const char *s) {
  if (!s || s[0] == '\0') return false;
  size_t len = strlen(s);
  if (len >= 500u) return false;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)s[i];
    if (c < 0x21u || c == 0x7Fu) {
      return false; /* Reject spaces, CR, LF, and control chars */
    }
  }
  return true;
}

static void assign_proxy(EdrProxyResolution *out,
                         EdrProxyTier tier,
                         const char *proxy_url,
                         bool prefer_spnego) {
  out->tier = tier;
  out->use_direct = false;
  out->auth_scheme = prefer_spnego ? EDR_PROXY_AUTH_NEGOTIATE_SPNEGO : EDR_PROXY_AUTH_NTLMV2;
  snprintf(out->proxy_url, sizeof(out->proxy_url), "%s", proxy_url);
}

#ifdef _WIN32
static bool utf8_to_wide(const char *src, wchar_t *dst, int dst_chars) {
  if (!src || !dst || dst_chars <= 0) return false;
  return MultiByteToWideChar(CP_UTF8, 0, src, -1, dst, dst_chars) > 0;
}

static bool wide_to_utf8(const wchar_t *src, char *dst, int dst_bytes) {
  if (!src || !dst || dst_bytes <= 0) return false;
  return WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, dst_bytes, NULL, NULL) > 0;
}

static bool try_winhttp_pac_or_wpad(const char *target_url, const char *pac_url, bool use_wpad, char *out_proxy, size_t out_cap) {
  wchar_t w_target[512];
  if (!utf8_to_wide(target_url, w_target, 512)) return false;

  HINTERNET hSession = WinHttpOpen(L"FDSensor-ProxyDiscovery/1.0",
                                   WINHTTP_ACCESS_TYPE_NO_PROXY,
                                   WINHTTP_NO_PROXY_NAME,
                                   WINHTTP_NO_PROXY_BYPASS, 0);
  if (!hSession) return false;

  WINHTTP_AUTOPROXY_OPTIONS opts;
  memset(&opts, 0, sizeof(opts));
  wchar_t w_pac[512];
  if (pac_url && pac_url[0]) {
    if (!utf8_to_wide(pac_url, w_pac, 512)) {
      WinHttpCloseHandle(hSession);
      return false;
    }
    opts.dwFlags = WINHTTP_AUTOPROXY_CONFIG_URL;
    opts.lpszAutoConfigUrl = w_pac;
  } else if (use_wpad) {
    opts.dwFlags = WINHTTP_AUTOPROXY_AUTO_DETECT;
    opts.dwAutoDetectFlags = WINHTTP_AUTO_DETECT_TYPE_DHCP | WINHTTP_AUTO_DETECT_TYPE_DNS_A;
  } else {
    WinHttpCloseHandle(hSession);
    return false;
  }
  opts.fAutoLogonIfChallenged = TRUE; /* Machine account Kerberos/NTLMv2 */

  WINHTTP_PROXY_INFO info;
  memset(&info, 0, sizeof(info));
  BOOL ok = WinHttpGetProxyForUrl(hSession, w_target, &opts, &info);
  bool found = false;
  if (ok && info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && info.lpszProxy) {
    if (wide_to_utf8(info.lpszProxy, out_proxy, (int)out_cap)) {
      /* Take first proxy entry if semicolon-delimited */
      char *semi = strchr(out_proxy, ';');
      if (semi) *semi = '\0';
      found = is_safe_proxy_value(out_proxy);
    }
  }
  if (info.lpszProxy) GlobalFree(info.lpszProxy);
  if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
  WinHttpCloseHandle(hSession);
  return found;
}

static bool try_winhttp_default_proxy(char *out_proxy, size_t out_cap) {
  WINHTTP_PROXY_INFO info;
  memset(&info, 0, sizeof(info));
  if (!WinHttpGetDefaultProxyConfiguration(&info)) return false;
  bool found = false;
  if (info.dwAccessType == WINHTTP_ACCESS_TYPE_NAMED_PROXY && info.lpszProxy) {
    if (wide_to_utf8(info.lpszProxy, out_proxy, (int)out_cap)) {
      char *semi = strchr(out_proxy, ';');
      if (semi) *semi = '\0';
      found = is_safe_proxy_value(out_proxy);
    }
  }
  if (info.lpszProxy) GlobalFree(info.lpszProxy);
  if (info.lpszProxyBypass) GlobalFree(info.lpszProxyBypass);
  return found;
}
#endif

int edr_proxy_discover(const char *target_https_url,
                       const EdrProxyPolicy *policy,
                       EdrProxyResolution *out) {
  if (!target_https_url || !target_https_url[0] || !out) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  bool prefer_spnego = policy ? policy->prefer_kerberos_spnego : true;

  /* Tier 1: GPO/MDM managed static proxy */
  const char *gpo = (policy && policy->gpo_static_proxy) ? policy->gpo_static_proxy : getenv("EDR_MANAGED_PROXY_URL");
  if (gpo && gpo[0]) {
    if (!is_safe_proxy_value(gpo)) {
      return -2; /* Fail-closed on CRLF/malformed managed proxy */
    }
    assign_proxy(out, EDR_PROXY_TIER_GPO_STATIC, gpo, prefer_spnego);
    return 0;
  }

  /* Tier 2: Explicit PAC script URL */
  const char *pac = (policy && policy->explicit_pac_url) ? policy->explicit_pac_url : getenv("EDR_MANAGED_PAC_URL");
  if (pac && pac[0]) {
    if (!is_safe_proxy_value(pac)) {
      return -2;
    }
#ifdef _WIN32
    char pac_proxy[512] = {0};
    if (try_winhttp_pac_or_wpad(target_https_url, pac, false, pac_proxy, sizeof(pac_proxy))) {
      assign_proxy(out, EDR_PROXY_TIER_EXPLICIT_PAC, pac_proxy, prefer_spnego);
      return 0;
    }
#else
    assign_proxy(out, EDR_PROXY_TIER_EXPLICIT_PAC, pac, prefer_spnego);
    return 0;
#endif
  }

  /* Tier 3: WinHTTP default proxy (Windows) / HTTPS_PROXY env (POSIX) */
#ifdef _WIN32
  {
    char def_proxy[512] = {0};
    if (try_winhttp_default_proxy(def_proxy, sizeof(def_proxy))) {
      assign_proxy(out, EDR_PROXY_TIER_WINHTTP_DEFAULT, def_proxy, prefer_spnego);
      return 0;
    }
  }
#else
  {
    const char *env_p = (policy && policy->env_https_proxy) ? policy->env_https_proxy : getenv("HTTPS_PROXY");
    if (env_p && is_safe_proxy_value(env_p)) {
      assign_proxy(out, EDR_PROXY_TIER_WINHTTP_DEFAULT, env_p, prefer_spnego);
      return 0;
    }
  }
#endif

  /* Tier 4: Authorized WPAD auto-detect */
  if (policy && policy->allow_wpad) {
#ifdef _WIN32
    char wpad_proxy[512] = {0};
    if (try_winhttp_pac_or_wpad(target_https_url, NULL, true, wpad_proxy, sizeof(wpad_proxy))) {
      assign_proxy(out, EDR_PROXY_TIER_WPAD, wpad_proxy, prefer_spnego);
      return 0;
    }
#endif
  }

  /* Tier 5: Controlled direct connection */
  out->tier = EDR_PROXY_TIER_DIRECT;
  out->auth_scheme = EDR_PROXY_AUTH_NONE;
  out->use_direct = true;
  out->proxy_url[0] = '\0';
  return 0;
}

const char *edr_proxy_tier_name(EdrProxyTier tier) {
  switch (tier) {
  case EDR_PROXY_TIER_GPO_STATIC: return "gpo_static";
  case EDR_PROXY_TIER_EXPLICIT_PAC: return "explicit_pac";
  case EDR_PROXY_TIER_WINHTTP_DEFAULT: return "winhttp_default";
  case EDR_PROXY_TIER_WPAD: return "wpad";
  case EDR_PROXY_TIER_DIRECT: return "direct";
  default: return "none";
  }
}
