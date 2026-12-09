#include "edr/pmfe_target_policy.h"

#include <ctype.h>
#include <string.h>

static int pmfe_strcasecmp_ascii(const char *a, const char *b) {
  if (!a || !b) return -1;
  while (*a && *b) {
    unsigned char ca = (unsigned char)tolower((unsigned char)*a);
    unsigned char cb = (unsigned char)tolower((unsigned char)*b);
    if (ca != cb) return (int)ca - (int)cb;
    a++;
    b++;
  }
  return (int)(unsigned char)tolower((unsigned char)*a) -
         (int)(unsigned char)tolower((unsigned char)*b);
}

static const char *pmfe_extract_basename(const char *path_or_name) {
  if (!path_or_name) return "";
  const char *base = path_or_name;
  for (const char *p = path_or_name; *p; ++p) {
    if (*p == '/' || *p == '\\') {
      base = p + 1;
    }
  }
  return base;
}

static int pmfe_in_list(const char *base, const char *const *items) {
  if (!base || !base[0]) return 0;
  for (size_t i = 0; items[i] != NULL; ++i) {
    if (pmfe_strcasecmp_ascii(base, items[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

static int pmfe_in_custom_csv(const char *base, const char *csv) {
  if (!base || !base[0] || !csv || !csv[0]) return 0;
  const char *p = csv;
  while (*p) {
    while (*p == ',' || *p == ';' || *p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') {
      p++;
    }
    if (!*p) break;
    const char *start = p;
    while (*p && *p != ',' && *p != ';' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') {
      p++;
    }
    size_t tok_len = (size_t)(p - start);
    if (tok_len > 0 && tok_len < 256) {
      char tok[256];
      memcpy(tok, start, tok_len);
      tok[tok_len] = '\0';
      const char *tok_base = pmfe_extract_basename(tok);
      if (pmfe_strcasecmp_ascii(base, tok_base) == 0) {
        return 1;
      }
    }
  }
  return 0;
}

int edr_pmfe_matches_target_profile(const EdrConfig *cfg,
                                    const char *image_name,
                                    int has_outbound_tcp,
                                    int has_unbacked_exec) {
  if (!cfg) return 0;

  /* Layer 1: dynamic anomaly signals */
  if (cfg->pmfe.target_outbound_hosts && has_outbound_tcp) {
    return 1;
  }
  if (cfg->pmfe.target_linux_unbacked_exec && has_unbacked_exec) {
    return 1;
  }

  const char *base = pmfe_extract_basename(image_name);
  if (!base[0]) return 0;

  /* Layer 2: APT profile groups */
  static const char *const kBrowsers[] = {
      "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe",
      "chrome", "chromium", "firefox", NULL
  };
  static const char *const kOffice[] = {
      "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe",
      "wps.exe", "et.exe", "wpp.exe", "acrord32.exe", "soffice.bin", NULL
  };
  static const char *const kLolbins[] = {
      "powershell.exe", "pwsh.exe", "rundll32.exe", "regsvr32.exe",
      "mshta.exe", "wscript.exe", "cscript.exe", "werfault.exe",
      "msiexec.exe", "dllhost.exe", "svchost.exe",
      "python", "python3", "perl", "php", "node", "bash", "sh", "curl", "wget", NULL
  };

  if (cfg->pmfe.target_profile_browsers && pmfe_in_list(base, kBrowsers)) {
    return 1;
  }
  if (cfg->pmfe.target_profile_office && pmfe_in_list(base, kOffice)) {
    return 1;
  }
  if (cfg->pmfe.target_profile_lolbins && pmfe_in_list(base, kLolbins)) {
    return 1;
  }

  /* Layer 3: tenant custom process list */
  if (pmfe_in_custom_csv(base, cfg->pmfe.target_custom_procs)) {
    return 1;
  }

  return 0;
}

int edr_pmfe_idle_should_skip_rss(const EdrConfig *cfg,
                                  uint64_t rss_mb,
                                  EdrPmfeTriggerBand band) {
  /* HARD INVARIANT: P0 injection/RWX immediate scans are never exempted. */
  if (band == EDR_PMFE_BAND_P0) {
    return 0;
  }
  if (!cfg || cfg->pmfe.skip_idle_above_rss_mb == 0u) {
    return 0;
  }
  return rss_mb > (uint64_t)cfg->pmfe.skip_idle_above_rss_mb ? 1 : 0;
}
