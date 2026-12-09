#include "edr/proxy_discovery.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int main(void) {
  EdrProxyPolicy pol;
  EdrProxyResolution res;

  /* 1. Tier 1 GPO static proxy takes top priority with Kerberos/SPNEGO auth */
  memset(&pol, 0, sizeof(pol));
  pol.gpo_static_proxy = "http://proxy.corp.local:8080";
  pol.explicit_pac_url = "http://pac.corp.local/proxy.pac";
  pol.prefer_kerberos_spnego = true;
  assert(edr_proxy_discover("https://edr.corp.local:443", &pol, &res) == 0);
  assert(res.tier == EDR_PROXY_TIER_GPO_STATIC);
  assert(res.auth_scheme == EDR_PROXY_AUTH_NEGOTIATE_SPNEGO);
  assert(!res.use_direct && strcmp(res.proxy_url, "http://proxy.corp.local:8080") == 0);

  /* 2. CRLF injection in proxy config must be rejected fail-closed */
  pol.gpo_static_proxy = "http://evil:8080\r\nX-Injected: 1";
  assert(edr_proxy_discover("https://edr.corp.local:443", &pol, &res) == -2);

  /* 3. Tier 2 Explicit PAC fallback when Tier 1 absent */
  memset(&pol, 0, sizeof(pol));
  pol.explicit_pac_url = "http://pac.corp.local/proxy.pac";
  pol.prefer_kerberos_spnego = false;
  assert(edr_proxy_discover("https://edr.corp.local:443", &pol, &res) == 0);
  assert(res.tier == EDR_PROXY_TIER_EXPLICIT_PAC);
  assert(res.auth_scheme == EDR_PROXY_AUTH_NTLMV2);

  /* 4. Tier 3 Default proxy fallback */
  memset(&pol, 0, sizeof(pol));
  pol.env_https_proxy = "http://sysproxy.corp.local:3128";
  pol.prefer_kerberos_spnego = true;
  assert(edr_proxy_discover("https://edr.corp.local:443", &pol, &res) == 0);
  assert(res.tier == EDR_PROXY_TIER_WINHTTP_DEFAULT);

  /* 5. Tier 5 Controlled direct connection when no proxy configured */
  memset(&pol, 0, sizeof(pol));
  pol.env_https_proxy = "";
  assert(edr_proxy_discover("https://edr.corp.local:443", &pol, &res) == 0);
  assert(res.tier == EDR_PROXY_TIER_DIRECT && res.use_direct);
  assert(strcmp(edr_proxy_tier_name(res.tier), "direct") == 0);

  printf("PASS: test_proxy_discovery\n");
  return 0;
}
