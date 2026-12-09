#ifndef EDR_PROXY_DISCOVERY_H
#define EDR_PROXY_DISCOVERY_H

#include <stdbool.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
  EDR_PROXY_TIER_NONE = 0,
  EDR_PROXY_TIER_GPO_STATIC = 1,
  EDR_PROXY_TIER_EXPLICIT_PAC = 2,
  EDR_PROXY_TIER_WINHTTP_DEFAULT = 3,
  EDR_PROXY_TIER_WPAD = 4,
  EDR_PROXY_TIER_DIRECT = 5
} EdrProxyTier;

typedef enum {
  EDR_PROXY_AUTH_NONE = 0,
  EDR_PROXY_AUTH_NEGOTIATE_SPNEGO = 1, /* Kerberos/SPNEGO with NTLMv2 machine-account fallback */
  EDR_PROXY_AUTH_NTLMV2 = 2
} EdrProxyAuthScheme;

typedef struct {
  const char *gpo_static_proxy;   /* Tier 1: managed static proxy URL */
  const char *explicit_pac_url;   /* Tier 2: explicit PAC script URL */
  const char *env_https_proxy;    /* Tier 3 POSIX fallback / override */
  bool allow_wpad;                /* Tier 4: only enabled when authorized by IT policy */
  bool prefer_kerberos_spnego;    /* Machine account Kerberos/SPNEGO + NTLMv2 fallback */
} EdrProxyPolicy;

typedef struct {
  EdrProxyTier tier;
  EdrProxyAuthScheme auth_scheme;
  char proxy_url[512];            /* Empty when tier == EDR_PROXY_TIER_DIRECT */
  bool use_direct;
} EdrProxyResolution;

/* Executes 5-tier ordered enterprise proxy discovery:
 * 1. GPO/MDM static -> 2. Explicit PAC -> 3. WinHTTP default -> 4. Authorized WPAD -> 5. Direct.
 * Rejects malformed/CRLF-injected proxy strings fail-closed. */
int edr_proxy_discover(const char *target_https_url,
                       const EdrProxyPolicy *policy,
                       EdrProxyResolution *out);

const char *edr_proxy_tier_name(EdrProxyTier tier);

#ifdef __cplusplus
}
#endif

#endif /* EDR_PROXY_DISCOVERY_H */
