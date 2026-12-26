#include "edr/config.h"
#include "config_atomic.h"

#ifdef _WIN32
#include "edr/listen_table_win.h"
#endif

#include "edr/emit_rules.h"
#include "edr/types.h"

#include "toml.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <sys/stat.h>
#include <errno.h>
#include <fcntl.h>
#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#include <io.h>
#include <process.h>
#else
#include <unistd.h>
#endif

/** `high_risk_immediate_ports` TOML 数组最多解析条数（防 OOM） */
#define EDR_ATTACK_SURFACE_PORTS_MAX 256
#define EDR_PREPROCESS_RULES_VERSION_DEFAULT "uninitialized"

/*
 * Some older Windows bootstrap packages wrote paths such as
 * C:\\Program Files\\FDSecurity\\certs\\ca.pem directly inside a TOML
 * basic string.  TOML requires those backslashes to be escaped, so tomlc99
 * correctly rejects the file.  The client keeps this narrowly-scoped
 * compatibility path for legacy packages: only invalid escapes inside basic
 * strings are treated as literal backslashes; valid TOML escapes retain their
 * standard meaning.
 */
static int edr_toml_hex_digit(char c) {
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

static int edr_toml_valid_escape(const char *p, size_t remaining, size_t *width) {
  size_t i;
  size_t digits;
  if (!p || remaining < 2u || !width || p[0] != '\\') {
    return 0;
  }
  switch (p[1]) {
    case 'b':
    case 't':
    case 'n':
    case 'f':
    case 'r':
    case '"':
    case '\\':
      *width = 2u;
      return 1;
    case 'u':
      digits = 4u;
      break;
    case 'U':
      digits = 8u;
      break;
    default:
      return 0;
  }
  if (remaining < 2u + digits) {
    return 0;
  }
  for (i = 0u; i < digits; i++) {
    if (!edr_toml_hex_digit(p[2u + i])) {
      return 0;
    }
  }
  *width = 2u + digits;
  return 1;
}

static char *edr_toml_repair_legacy_windows_escapes(const char *input, size_t input_len,
                                                     size_t *output_len, int *changed) {
  enum {
    EDR_TOML_OUTSIDE,
    EDR_TOML_BASIC,
    EDR_TOML_LITERAL,
    EDR_TOML_BASIC_MULTI,
    EDR_TOML_LITERAL_MULTI,
    EDR_TOML_COMMENT
  } state = EDR_TOML_OUTSIDE;
  size_t i = 0u;
  size_t o = 0u;
  char *out;

  if (!input || !output_len || !changed || input_len > (SIZE_MAX - 1u) / 2u) {
    return NULL;
  }
  out = (char *)malloc(input_len * 2u + 1u);
  if (!out) {
    return NULL;
  }
  *changed = 0;
  while (i < input_len) {
    const char c = input[i];
    if (state == EDR_TOML_COMMENT) {
      out[o++] = c;
      i++;
      if (c == '\n') {
        state = EDR_TOML_OUTSIDE;
      }
      continue;
    }
    if (state == EDR_TOML_BASIC || state == EDR_TOML_BASIC_MULTI) {
      if (c == '\\') {
        size_t width = 0u;
        if (edr_toml_valid_escape(input + i, input_len - i, &width)) {
          memcpy(out + o, input + i, width);
          o += width;
          i += width;
        } else {
          out[o++] = '\\';
          out[o++] = '\\';
          i++;
          *changed = 1;
        }
        continue;
      }
      if (state == EDR_TOML_BASIC_MULTI && i + 2u < input_len &&
          input[i] == '"' && input[i + 1u] == '"' && input[i + 2u] == '"') {
        memcpy(out + o, input + i, 3u);
        o += 3u;
        i += 3u;
        state = EDR_TOML_OUTSIDE;
        continue;
      }
      if (state == EDR_TOML_BASIC && c == '"') {
        out[o++] = c;
        i++;
        state = EDR_TOML_OUTSIDE;
        continue;
      }
      out[o++] = c;
      i++;
      continue;
    }
    if (state == EDR_TOML_LITERAL || state == EDR_TOML_LITERAL_MULTI) {
      if (state == EDR_TOML_LITERAL_MULTI && i + 2u < input_len &&
          input[i] == '\'' && input[i + 1u] == '\'' && input[i + 2u] == '\'') {
        memcpy(out + o, input + i, 3u);
        o += 3u;
        i += 3u;
        state = EDR_TOML_OUTSIDE;
        continue;
      }
      if (state == EDR_TOML_LITERAL && c == '\'') {
        out[o++] = c;
        i++;
        state = EDR_TOML_OUTSIDE;
        continue;
      }
      out[o++] = c;
      i++;
      continue;
    }

    if (c == '#') {
      out[o++] = c;
      i++;
      state = EDR_TOML_COMMENT;
    } else if (c == '"' && i + 2u < input_len && input[i + 1u] == '"' &&
               input[i + 2u] == '"') {
      memcpy(out + o, input + i, 3u);
      o += 3u;
      i += 3u;
      state = EDR_TOML_BASIC_MULTI;
    } else if (c == '"') {
      out[o++] = c;
      i++;
      state = EDR_TOML_BASIC;
    } else if (c == '\'' && i + 2u < input_len && input[i + 1u] == '\'' &&
               input[i + 2u] == '\'') {
      memcpy(out + o, input + i, 3u);
      o += 3u;
      i += 3u;
      state = EDR_TOML_LITERAL_MULTI;
    } else if (c == '\'') {
      out[o++] = c;
      i++;
      state = EDR_TOML_LITERAL;
    } else {
      out[o++] = c;
      i++;
    }
  }
  out[o] = '\0';
  *output_len = o;
  return out;
}

static char *edr_config_read_text(const char *path, size_t *length) {
  FILE *fp;
  char *buf;
  size_t used = 0u;
  size_t cap = 4096u;

  if (!path || !path[0] || !length) {
    return NULL;
  }
  fp = fopen(path, "rb");
  if (!fp) {
    return NULL;
  }
  buf = (char *)malloc(cap);
  if (!buf) {
    fclose(fp);
    return NULL;
  }
  for (;;) {
    size_t n = fread(buf + used, 1u, cap - used - 1u, fp);
    used += n;
    if (ferror(fp)) {
      free(buf);
      fclose(fp);
      return NULL;
    }
    if (n == 0u) {
      break;
    }
    if (used + 1u == cap) {
      size_t next_cap = cap > SIZE_MAX / 2u ? 0u : cap * 2u;
      char *next;
      if (next_cap == 0u) {
        free(buf);
        fclose(fp);
        return NULL;
      }
      next = (char *)realloc(buf, next_cap);
      if (!next) {
        free(buf);
        fclose(fp);
        return NULL;
      }
      buf = next;
      cap = next_cap;
    }
  }
  fclose(fp);
  buf[used] = '\0';
  *length = used;
  return buf;
}

static toml_table_t *edr_config_parse_file_compat(const char *path, char *errbuf,
                                                   int errbufsz) {
  char *raw;
  char *strict;
  char *repaired;
  size_t length = 0u;
  size_t repaired_length = 0u;
  int changed = 0;
  const char *strict_input;
  const char *repaired_input;
  toml_table_t *root;

  raw = edr_config_read_text(path, &length);
  if (!raw) {
    return NULL;
  }
  strict = (char *)malloc(length + 1u);
  if (!strict) {
    free(raw);
    return NULL;
  }
  memcpy(strict, raw, length + 1u);
  strict_input = (length >= 3u && (unsigned char)strict[0] == 0xEFu &&
                  (unsigned char)strict[1] == 0xBBu && (unsigned char)strict[2] == 0xBFu)
                     ? strict + 3
                     : strict;
  root = toml_parse((char *)strict_input, errbuf, errbufsz);
  free(strict);
  if (root) {
    free(raw);
    return root;
  }

  repaired = edr_toml_repair_legacy_windows_escapes(raw, length, &repaired_length, &changed);
  free(raw);
  if (!repaired || !changed) {
    free(repaired);
    return NULL;
  }
  repaired_input = (repaired_length >= 3u && (unsigned char)repaired[0] == 0xEFu &&
                    (unsigned char)repaired[1] == 0xBBu &&
                    (unsigned char)repaired[2] == 0xBFu)
                       ? repaired + 3
                       : repaired;
  root = toml_parse((char *)repaired_input, errbuf, errbufsz);
  if (root) {
    fprintf(stderr,
            "[config] accepted legacy TOML backslash escapes; regenerate the installer package\n");
  }
  free(repaired);
  return root;
}

static const EdrEmitRule kBuiltinPreprocessRules[] = {
    {.name = "r-exec-001_1",
     .cmdline_contains = "EncodedCommand",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-exec-001_2",
     .cmdline_contains = "frombase64string",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-001_1",
     .cmdline_contains = "/i:http",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-002_1",
     .cmdline_contains = "javascript:",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-002_2",
     .cmdline_contains = "mshtml,runhtmlapplication",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-003_1",
     .cmdline_contains = "-urlcache",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-004_1",
     .cmdline_contains = "vbscript",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-005_1",
     .cmdline_contains = "process call create",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-persist-003_1",
     .cmdline_contains = "/create",
     .event_type = EDR_EVENT_SCHEDULED_TASK_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-cred-001_1",
     .cmdline_contains = "save hklm",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-cred-002_1",
     .cmdline_contains = "minidump",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-cred-002_2",
     .cmdline_contains = "sekurlsa::logonpasswords",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-cred-004_1",
     .file_path_contains = "ntds.dit",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-ransom-001_1",
     .cmdline_contains = "delete shadows",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-ransom-001_2",
     .cmdline_contains = "clear-log",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-ransom-002_1",
     .file_path_contains = "readme",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-ransom-002_2",
     .file_path_contains = "decrypt",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-webshell-001_1",
     .file_path_contains = ".php",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-webshell-001_2",
     .file_path_contains = ".aspx",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-rmm-001_1",
     .cmdline_contains = "anydesk",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-001_2",
     .cmdline_contains = "teamviewer",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-001_3",
     .cmdline_contains = "rustdesk",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-002_1",
     .cmdline_contains = "unattended",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-002_2",
     .cmdline_contains = "set-password",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-002_3",
     .cmdline_contains = "grant-easy-access",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-003_1",
     .cmdline_contains = "screenconnect",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-003_2",
     .cmdline_contains = "connectwise",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-003_3",
     .cmdline_contains = "splashtop",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-004_1",
     .cmdline_contains = "meshcentral",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-rmm-004_2",
     .cmdline_contains = "atera",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-006_1",
     .cmdline_contains = "msiexec",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-006_2",
     .cmdline_contains = "/qn",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-007_1",
     .cmdline_contains = "cmstp",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-007_2",
     .cmdline_contains = ".inf",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-008_1",
     .cmdline_contains = "msxsl",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-persist-007_1",
     .cmdline_contains = "sc create",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-persist-007_2",
     .cmdline_contains = "binpath=",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-persist-008_1",
     .file_path_contains = "startup",
     .event_type = EDR_EVENT_FILE_WRITE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_file_path = 1},
    {.name = "r-defense-005_1",
     .cmdline_contains = "advfirewall",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lmove-004_1",
     .cmdline_contains = "psexec",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lolbin-009_1",
     .cmdline_contains = "bitsadmin",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-persist-009_1",
     .cmdline_contains = "root\\subscription",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-defense-006_1",
     .cmdline_contains = "wevtutil",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-defense-007_1",
     .cmdline_contains = "sc stop",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-exec-005_1",
     .cmdline_contains = "invoke-webrequest",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-cred-005_1",
     .cmdline_contains = "cmdkey",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-lmove-005_1",
     .cmdline_contains = "net view \\\\",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-disc-001_1",
     .cmdline_contains = "whoami",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-001_1",
     .cmdline_contains = "invoke-expression",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-001_2",
     .cmdline_contains = "Assembly]::Load",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-002_1",
     .cmdline_contains = "scrobj",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-003_1",
     .cmdline_contains = "installutil",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-004_1",
     .cmdline_contains = "//e:jscript",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-005_1",
     .cmdline_contains = "forfiles",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
    {.name = "r-fileless-006_1",
     .cmdline_contains = "odbcconf",
     .event_type = EDR_EVENT_PROCESS_CREATE,
     .action = EdrEmitRuleActionEmitAlways,
     .icase_cmdline = 1},
};

static void apply_builtin_preprocess_rules(EdrConfig *cfg) {
  size_t n = sizeof(kBuiltinPreprocessRules) / sizeof(kBuiltinPreprocessRules[0]);
  size_t bytes = n * sizeof(EdrEmitRule);
  cfg->preprocessing.rules = (EdrEmitRule *)malloc(bytes);
  if (!cfg->preprocessing.rules) {
    cfg->preprocessing.rules_count = 0u;
    return;
  }
  memcpy(cfg->preprocessing.rules, kBuiltinPreprocessRules, bytes);
  cfg->preprocessing.rules_count = (uint32_t)n;
}

static void take_string(toml_datum_t d, char *dst, size_t cap) {
  if (d.ok && d.u.s && cap > 0) {
    snprintf(dst, cap, "%s", d.u.s);
    free(d.u.s);
  }
}

static void take_string_array_csv(toml_array_t *arr, char *dst, size_t cap) {
  if (!arr || !dst || cap == 0u) {
    return;
  }
  dst[0] = '\0';
  int n = toml_array_nelem(arr);
  size_t used = 0u;
  for (int i = 0; i < n; i++) {
    toml_datum_t d = toml_string_at(arr, i);
    if (!d.ok || !d.u.s) {
      continue;
    }
    const char *s = d.u.s;
    while (*s && isspace((unsigned char)*s)) {
      s++;
    }
    size_t len = strlen(s);
    while (len > 0u && isspace((unsigned char)s[len - 1u])) {
      len--;
    }
    if (len > 0u) {
      if (used > 0u && used + 1u < cap) {
        dst[used++] = ',';
        dst[used] = '\0';
      }
      size_t room = cap - used - 1u;
      size_t copy = len < room ? len : room;
      if (copy > 0u) {
        memcpy(dst + used, s, copy);
        used += copy;
        dst[used] = '\0';
      }
    }
    free(d.u.s);
    if (used + 1u >= cap) {
      break;
    }
  }
}

static void load_server(toml_table_t *t, EdrConfig *cfg) {
  take_string(toml_string_in(t, "address"), cfg->server.address, sizeof(cfg->server.address));
  {
    toml_datum_t d = toml_bool_in(t, "grpc_enabled");
    if (d.ok) {
      cfg->server.grpc_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "grpc_insecure");
    if (d.ok) {
      cfg->server.grpc_insecure = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "ca_cert"), cfg->server.ca_cert, sizeof(cfg->server.ca_cert));
  take_string(toml_string_in(t, "client_cert"), cfg->server.client_cert,
              sizeof(cfg->server.client_cert));
  take_string(toml_string_in(t, "client_key"), cfg->server.client_key, sizeof(cfg->server.client_key));
  take_string(toml_string_in(t, "client_key_provider"), cfg->server.client_key_provider,
              sizeof(cfg->server.client_key_provider));
  take_string(toml_string_in(t, "client_cert_store"), cfg->server.client_cert_store,
              sizeof(cfg->server.client_cert_store));
  take_string(toml_string_in(t, "client_cert_thumbprint"), cfg->server.client_cert_thumbprint,
              sizeof(cfg->server.client_cert_thumbprint));
  take_string(toml_string_in(t, "pkcs11_module"), cfg->server.pkcs11_module,
              sizeof(cfg->server.pkcs11_module));
  take_string(toml_string_in(t, "pkcs11_key_uri"), cfg->server.pkcs11_key_uri,
              sizeof(cfg->server.pkcs11_key_uri));
  take_string(toml_string_in(t, "tpm_key_uri"), cfg->server.tpm_key_uri,
              sizeof(cfg->server.tpm_key_uri));
  {
    toml_datum_t d = toml_int_in(t, "connect_timeout_s");
    if (d.ok) {
      cfg->server.connect_timeout_s = (int)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "keepalive_interval_s");
    if (d.ok) {
      cfg->server.keepalive_interval_s = (int)d.u.i;
    }
  }
}

static void load_agent(toml_table_t *t, EdrConfig *cfg) {
  take_string(toml_string_in(t, "endpoint_id"), cfg->agent.endpoint_id,
              sizeof(cfg->agent.endpoint_id));
  take_string(toml_string_in(t, "tenant_id"), cfg->agent.tenant_id, sizeof(cfg->agent.tenant_id));
}

static void load_collection(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "etw_enabled");
    if (d.ok) {
      cfg->collection.etw_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_dns_client_provider");
    if (d.ok) {
      cfg->collection.etw_dns_client_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_powershell_provider");
    if (d.ok) {
      cfg->collection.etw_powershell_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_amsi_provider");
    if (d.ok) {
      cfg->collection.etw_amsi_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_schannel_provider");
    if (d.ok) {
      cfg->collection.etw_schannel_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_security_audit_provider");
    if (d.ok) {
      cfg->collection.etw_security_audit_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_wmi_provider");
    if (d.ok) {
      cfg->collection.etw_wmi_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_tcpip_provider");
    if (d.ok) {
      cfg->collection.etw_tcpip_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_firewall_provider");
    if (d.ok) {
      cfg->collection.etw_firewall_provider = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "ebpf_enabled");
    if (d.ok) {
      cfg->collection.ebpf_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "auditd_enabled");
    if (d.ok) {
      cfg->collection.auditd_enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "auditd_log_path"), cfg->collection.auditd_log_path,
              sizeof(cfg->collection.auditd_log_path));
  {
    toml_datum_t d = toml_int_in(t, "poll_interval_s");
    if (d.ok) {
      cfg->collection.poll_interval_s = (int)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_event_queue_size");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->collection.max_event_queue_size = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "adaptive_enabled");
    if (d.ok) {
      cfg->collection.adaptive_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "adaptive_boost_seconds");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->collection.adaptive_boost_seconds = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "adaptive_min_severity");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->collection.adaptive_min_severity = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "adaptive_admit_budget_per_min");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->collection.adaptive_admit_budget_per_min = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "boost_expires_at_unix_ms");
    if (d.ok && d.u.i >= 0) {
      cfg->collection.boost_expires_at_unix_ms = (uint64_t)d.u.i;
    }
  }
}

static void load_event_filter(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->event_filter.enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "version"), cfg->event_filter.version,
              sizeof(cfg->event_filter.version));
  {
    toml_datum_t d = toml_bool_in(t, "agent_internal_forensic");
    if (d.ok) {
      cfg->event_filter.agent_internal_forensic = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "low_value_file_process");
    if (d.ok) {
      cfg->event_filter.low_value_file_process = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "low_value_file_suffix");
    if (d.ok) {
      cfg->event_filter.low_value_file_suffix = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "temp_xml");
    if (d.ok) {
      cfg->event_filter.temp_xml = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "builtin_windows_noise");
    if (d.ok) {
      cfg->event_filter.builtin_windows_noise = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "builtin_registry_noise");
    if (d.ok) {
      cfg->event_filter.builtin_registry_noise = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "powershell_startup_cache_noise");
    if (d.ok) {
      cfg->event_filter.powershell_startup_cache_noise = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "low_value_process_names"),
              cfg->event_filter.low_value_process_names,
              sizeof(cfg->event_filter.low_value_process_names));
  take_string(toml_string_in(t, "low_value_suffixes"),
              cfg->event_filter.low_value_suffixes,
              sizeof(cfg->event_filter.low_value_suffixes));
  take_string(toml_string_in(t, "temp_xml_patterns"),
              cfg->event_filter.temp_xml_patterns,
              sizeof(cfg->event_filter.temp_xml_patterns));
  take_string(toml_string_in(t, "agent_internal_patterns"),
              cfg->event_filter.agent_internal_patterns,
              sizeof(cfg->event_filter.agent_internal_patterns));
  take_string(toml_string_in(t, "low_value_noise_dirs"),
              cfg->event_filter.low_value_noise_dirs,
              sizeof(cfg->event_filter.low_value_noise_dirs));
  take_string(toml_string_in(t, "low_value_process_path_rules"),
              cfg->event_filter.low_value_process_path_rules,
              sizeof(cfg->event_filter.low_value_process_path_rules));
  take_string(toml_string_in(t, "low_value_registry_keys"),
              cfg->event_filter.low_value_registry_keys,
              sizeof(cfg->event_filter.low_value_registry_keys));
  take_string(toml_string_in(t, "noise_exclude_paths"),
              cfg->event_filter.noise_exclude_paths,
              sizeof(cfg->event_filter.noise_exclude_paths));
  take_string(toml_string_in(t, "noise_exclude_processes"),
              cfg->event_filter.noise_exclude_processes,
              sizeof(cfg->event_filter.noise_exclude_processes));
}

static void rule_take_str(toml_table_t *rt, const char *key, char *dst, size_t cap) {
  toml_datum_t d = toml_string_in(rt, key);
  if (d.ok && d.u.s && cap > 0) {
    snprintf(dst, cap, "%s", d.u.s);
    free(d.u.s);
  }
}

/** 返回 -1=ANY；-2=未知字符串 */
static int32_t edr_parse_event_type_filter(const char *s) {
  if (!s || !s[0] || strcmp(s, "ANY") == 0) {
    return -1;
  }
  static const struct {
    const char *name;
    int32_t v;
  } tbl[] = {
      {"PROCESS_CREATE", EDR_EVENT_PROCESS_CREATE},
      {"PROCESS_TERMINATE", EDR_EVENT_PROCESS_TERMINATE},
      {"PROCESS_INJECT", EDR_EVENT_PROCESS_INJECT},
      {"DLL_LOAD", EDR_EVENT_DLL_LOAD},
      {"THREAD_CREATE_REMOTE", EDR_EVENT_THREAD_CREATE_REMOTE},
      {"FILE_CREATE", EDR_EVENT_FILE_CREATE},
      {"FILE_WRITE", EDR_EVENT_FILE_WRITE},
      {"FILE_DELETE", EDR_EVENT_FILE_DELETE},
      {"FILE_RENAME", EDR_EVENT_FILE_RENAME},
      {"FILE_PERMISSION_CHANGE", EDR_EVENT_FILE_PERMISSION_CHANGE},
      {"NET_CONNECT", EDR_EVENT_NET_CONNECT},
      {"NET_LISTEN", EDR_EVENT_NET_LISTEN},
      {"NET_DNS_QUERY", EDR_EVENT_NET_DNS_QUERY},
      {"NET_TLS_HANDSHAKE", EDR_EVENT_NET_TLS_HANDSHAKE},
      {"REG_CREATE_KEY", EDR_EVENT_REG_CREATE_KEY},
      {"REG_SET_VALUE", EDR_EVENT_REG_SET_VALUE},
      {"REG_DELETE_KEY", EDR_EVENT_REG_DELETE_KEY},
      {"SCRIPT_POWERSHELL", EDR_EVENT_SCRIPT_POWERSHELL},
      {"SCRIPT_BASH", EDR_EVENT_SCRIPT_BASH},
      {"SCRIPT_PYTHON", EDR_EVENT_SCRIPT_PYTHON},
      {"SCRIPT_WMI", EDR_EVENT_SCRIPT_WMI},
      {"AUTH_LOGIN", EDR_EVENT_AUTH_LOGIN},
      {"AUTH_LOGOUT", EDR_EVENT_AUTH_LOGOUT},
      {"AUTH_FAILED", EDR_EVENT_AUTH_FAILED},
      {"AUTH_PRIVILEGE_ESC", EDR_EVENT_AUTH_PRIVILEGE_ESC},
      {"SERVICE_CREATE", EDR_EVENT_SERVICE_CREATE},
      {"SCHEDULED_TASK_CREATE", EDR_EVENT_SCHEDULED_TASK_CREATE},
      {"DRIVER_LOAD", EDR_EVENT_DRIVER_LOAD},
      {"PROTOCOL_SHELLCODE", EDR_EVENT_PROTOCOL_SHELLCODE},
      {"WEBSHELL_DETECTED", EDR_EVENT_WEBSHELL_DETECTED},
      {"FIREWALL_RULE_CHANGE", EDR_EVENT_FIREWALL_RULE_CHANGE},
      {"LOG_CLEARED", EDR_EVENT_LOG_CLEARED},
      {"DEFENDER_ALERT", EDR_EVENT_DEFENDER_ALERT},
  };
  for (size_t i = 0; i < sizeof(tbl) / sizeof(tbl[0]); i++) {
    if (strcmp(s, tbl[i].name) == 0) {
      return tbl[i].v;
    }
  }
  return -2;
}

static void load_preprocessing_rules(toml_table_t *t, EdrConfig *cfg) {
  toml_array_t *arr = toml_array_in(t, "rules");
  if (!arr) {
    return;
  }
  free(cfg->preprocessing.rules);
  cfg->preprocessing.rules = NULL;
  cfg->preprocessing.rules_count = 0;
  int n = toml_array_nelem(arr);
  if (n < 0) {
    return;
  }
  EdrEmitRule *block = NULL;
  uint32_t nvalid = 0;
  for (int i = 0; i < n; i++) {
    toml_table_t *rt = toml_table_at(arr, i);
    if (!rt) {
      continue;
    }
    toml_datum_t ac = toml_string_in(rt, "action");
    if (!ac.ok || !ac.u.s) {
      fprintf(stderr, "[config] preprocessing.rules[%d]: missing action, skipped\n", i);
      continue;
    }
    EdrEmitRule R;
    memset(&R, 0, sizeof(R));
    R.event_type = -1;
    rule_take_str(rt, "name", R.name, sizeof(R.name));
    if (!R.name[0]) {
      snprintf(R.name, sizeof(R.name), "rule_%d", i);
    }
    if (strcmp(ac.u.s, "drop") == 0) {
      R.action = EdrEmitRuleActionDrop;
    } else if (strcmp(ac.u.s, "emit_always") == 0) {
      R.action = EdrEmitRuleActionEmitAlways;
    } else {
      fprintf(stderr, "[config] preprocessing.rules[%d]: invalid action=%s\n", i, ac.u.s);
      free(ac.u.s);
      continue;
    }
    free(ac.u.s);

    rule_take_str(rt, "exe_path_contains", R.exe_path_contains, sizeof(R.exe_path_contains));
    rule_take_str(rt, "cmdline_contains", R.cmdline_contains, sizeof(R.cmdline_contains));
    rule_take_str(rt, "file_path_contains", R.file_path_contains, sizeof(R.file_path_contains));
    rule_take_str(rt, "dns_query_contains", R.dns_query_contains, sizeof(R.dns_query_contains));
    rule_take_str(rt, "script_snippet_contains", R.script_snippet_contains,
                  sizeof(R.script_snippet_contains));

    {
      toml_datum_t et = toml_string_in(rt, "event_type");
      if (et.ok && et.u.s) {
        R.event_type = edr_parse_event_type_filter(et.u.s);
        if (R.event_type == -2) {
          fprintf(stderr, "[config] preprocessing.rules[%d]: unknown event_type=%s\n", i, et.u.s);
          free(et.u.s);
          continue;
        }
        free(et.u.s);
      }
    }
    {
      toml_datum_t b;
      b = toml_bool_in(rt, "icase_exe_path");
      if (b.ok) {
        R.icase_exe_path = b.u.b ? 1 : 0;
      }
      b = toml_bool_in(rt, "icase_cmdline");
      if (b.ok) {
        R.icase_cmdline = b.u.b ? 1 : 0;
      }
      b = toml_bool_in(rt, "icase_file_path");
      if (b.ok) {
        R.icase_file_path = b.u.b ? 1 : 0;
      }
      b = toml_bool_in(rt, "icase_dns");
      if (b.ok) {
        R.icase_dns = b.u.b ? 1 : 0;
      }
      b = toml_bool_in(rt, "icase_script");
      if (b.ok) {
        R.icase_script = b.u.b ? 1 : 0;
      }
    }

    {
      int has_pat = R.exe_path_contains[0] || R.cmdline_contains[0] || R.file_path_contains[0] ||
                    R.dns_query_contains[0] || R.script_snippet_contains[0];
      int has_et = (R.event_type >= 0);
      if (!has_pat && !has_et) {
        fprintf(stderr, "[config] preprocessing.rules[%s]: no matchers, skipped\n", R.name);
        continue;
      }
    }

    EdrEmitRule *nb = (EdrEmitRule *)realloc(block, (size_t)(nvalid + 1u) * sizeof(EdrEmitRule));
    if (!nb) {
      fprintf(stderr, "[config] preprocessing.rules: realloc failed at rule %s\n", R.name);
      break;
    }
    block = nb;
    block[nvalid] = R;
    nvalid++;
  }
  cfg->preprocessing.rules = block;
  cfg->preprocessing.rules_count = nvalid;
}

static void load_preprocessing(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_int_in(t, "dedup_window_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->preprocessing.dedup_window_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "high_freq_threshold");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->preprocessing.high_freq_threshold = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "sampling_rate_whitelist");
    if (d.ok) {
      cfg->preprocessing.sampling_rate_whitelist = d.u.d;
    }
  }
  take_string(toml_string_in(t, "rules_version"), cfg->preprocessing.rules_version,
              sizeof(cfg->preprocessing.rules_version));
  load_preprocessing_rules(t, cfg);
}

EdrError edr_config_load_preprocessing_rules(const char *path, EdrConfig *cfg) {
  char errbuf[512];
  toml_table_t *root;
  toml_table_t *preprocessing;
  EdrConfig parsed;
  EdrEmitRule *old_rules;
  if (!path || !path[0] || !cfg) {
    return EDR_ERR_INVALID_ARG;
  }
  memset(errbuf, 0, sizeof(errbuf));
  root = edr_config_parse_file_compat(path, errbuf, (int)sizeof(errbuf));
  if (!root) {
    if (errbuf[0]) {
      fprintf(stderr, "preprocessing TOML parse error: %s\n", errbuf);
    }
    return EDR_ERR_CONFIG_PARSE;
  }
  preprocessing = toml_table_in(root, "preprocessing");
  if (!preprocessing) {
    toml_free(root);
    fprintf(stderr, "[config] remote rules rejected: missing [preprocessing]\n");
    return EDR_ERR_CONFIG_PARSE;
  }
  memset(&parsed, 0, sizeof(parsed));
  edr_config_apply_defaults(&parsed);
  load_preprocessing(preprocessing, &parsed);
  toml_free(root);
  if (!parsed.preprocessing.rules_version[0] ||
      !parsed.preprocessing.rules || parsed.preprocessing.rules_count == 0u) {
    edr_config_free_heap(&parsed);
    fprintf(stderr, "[config] remote rules rejected: versioned non-empty rules required\n");
    return EDR_ERR_CONFIG_PARSE;
  }

  old_rules = cfg->preprocessing.rules;
  cfg->preprocessing = parsed.preprocessing;
  parsed.preprocessing.rules = NULL;
  parsed.preprocessing.rules_count = 0u;
  free(old_rules);
  edr_config_free_heap(&parsed);
  return EDR_OK;
}

/* 把 [[detection_policy.suppression]] 数组表序列化为控制符分隔的紧凑串，供检测引擎消费。
 * 规则间 0x1e，字段间 0x1f：target,process,action,reason,contains_all[,contains_none]；token 间 0x1d。 */
static int sup_append(char *out, size_t cap, size_t *len, const char *s) {
  if (!s) {
    return 0;
  }
  size_t n = strlen(s);
  if (n >= cap - *len) return 0;
  for (const char *p = s; *p; p++) {
    if ((unsigned char)*p < 0x20u) return 0;
  }
  memcpy(out + *len, s, n);
  *len += n;
  out[*len] = '\0';
  return 1;
}

static int sup_separator(char *out, size_t cap, size_t *len, char separator) {
  if (*len + 1u >= cap) return 0;
  out[(*len)++] = separator;
  out[*len] = '\0';
  return 1;
}

static int sup_string(toml_table_t *t, const char *key, char *out, size_t cap) {
  toml_datum_t d = toml_string_in(t, key);
  if (!d.ok) return toml_key_exists(t, key) ? 0 : 1;
  int ok = d.u.s && strlen(d.u.s) < cap;
  if (ok) memcpy(out, d.u.s, strlen(d.u.s) + 1u);
  free(d.u.s);
  return ok;
}

static int sup_tokens(toml_table_t *t, const char *key, char *out,
                      size_t cap, size_t *len) {
  toml_array_t *arr = toml_array_in(t, key);
  if (!arr) return toml_key_exists(t, key) ? 0 : 1;
  int n = toml_array_nelem(arr), written = 0;
  if (n < 0) return 0;
  for (int i = 0; i < n; i++) {
    toml_datum_t d = toml_string_at(arr, i);
    if (!d.ok || !d.u.s) return 0;
    /* The matcher stores complete tokens in a 256-byte buffer. */
    int ok = strlen(d.u.s) < 256u;
    if (ok && d.u.s[0]) {
      ok = (!written || sup_separator(out, cap, len, '\x1d')) &&
           sup_append(out, cap, len, d.u.s);
      written = 1;
    }
    free(d.u.s);
    if (!ok) return 0;
  }
  return 1;
}

static void load_detection_policy_suppression(toml_table_t *t, EdrConfig *cfg) {
  cfg->detection_policy.suppression_rules[0] = '\0';
  toml_array_t *arr = toml_array_in(t, "suppression");
  if (!arr) {
    return;
  }
  int n = toml_array_nelem(arr);
  if (n < 0) {
    return;
  }
  char *out = cfg->detection_policy.suppression_rules;
  size_t cap = sizeof(cfg->detection_policy.suppression_rules);
  size_t len = 0u;
  int written = 0;
  for (int i = 0; i < n; i++) {
    toml_table_t *rt = toml_table_at(arr, i);
    if (!rt) {
      continue;
    }
    char target[96] = "";
    char process[128] = "";
    char action[32] = "";
    char reason[96] = "";
    size_t start = len;
    if (!sup_string(rt, "target_rule_id", target, sizeof(target)) ||
        !sup_string(rt, "process_name", process, sizeof(process)) ||
        !sup_string(rt, "action", action, sizeof(action)) ||
        !sup_string(rt, "reason", reason, sizeof(reason))) goto rejected;
    if (!action[0]) {
      snprintf(action, sizeof(action), "%s", "downgrade");
    }
    if (strcmp(action, "downgrade") && strcmp(action, "drop")) goto rejected;
    if ((written && !sup_separator(out, cap, &len, '\x1e')) ||
        !sup_append(out, cap, &len, target) ||
        !sup_separator(out, cap, &len, '\x1f') ||
        !sup_append(out, cap, &len, process) ||
        !sup_separator(out, cap, &len, '\x1f') ||
        !sup_append(out, cap, &len, action) ||
        !sup_separator(out, cap, &len, '\x1f') ||
        !sup_append(out, cap, &len, reason) ||
        !sup_separator(out, cap, &len, '\x1f') ||
        !sup_tokens(rt, "contains_all", out, cap, &len)) goto rejected;
    if (toml_key_exists(rt, "contains_none") &&
        (!sup_separator(out, cap, &len, '\x1f') ||
         !sup_tokens(rt, "contains_none", out, cap, &len))) goto rejected;
    out[len] = '\0';
    written = 1;
    continue;
rejected:
    /* Never activate a prefix after losing an AND condition or exception. */
    len = start;
    out[len] = '\0';
    fprintf(stderr, "[config] suppression rule %d rejected: invalid or oversized field\n", i);
  }
}

static void load_detection_policy(toml_table_t *t, EdrConfig *cfg) {
  take_string(toml_string_in(t, "source"), cfg->detection_policy.source, sizeof(cfg->detection_policy.source));
  take_string(toml_string_in(t, "audit_id"), cfg->detection_policy.audit_id, sizeof(cfg->detection_policy.audit_id));
  take_string(toml_string_in(t, "policy_version"), cfg->detection_policy.policy_version,
              sizeof(cfg->detection_policy.policy_version));
  take_string(toml_string_in(t, "rollback_version"), cfg->detection_policy.rollback_version,
              sizeof(cfg->detection_policy.rollback_version));
  take_string(toml_string_in(t, "fp_policy_version"), cfg->detection_policy.fp_policy_version,
              sizeof(cfg->detection_policy.fp_policy_version));
  take_string(toml_string_in(t, "fp_rollback_version"), cfg->detection_policy.fp_rollback_version,
              sizeof(cfg->detection_policy.fp_rollback_version));
  take_string(toml_string_in(t, "rmm_policy_version"), cfg->detection_policy.rmm_policy_version,
              sizeof(cfg->detection_policy.rmm_policy_version));
  take_string(toml_string_in(t, "rmm_rollback_version"), cfg->detection_policy.rmm_rollback_version,
              sizeof(cfg->detection_policy.rmm_rollback_version));
  take_string(toml_string_in(t, "allow_paths"), cfg->detection_policy.allow_paths,
              sizeof(cfg->detection_policy.allow_paths));
  take_string(toml_string_in(t, "script_dirs"), cfg->detection_policy.script_dirs,
              sizeof(cfg->detection_policy.script_dirs));
  take_string(toml_string_in(t, "management_tools"), cfg->detection_policy.management_tools,
              sizeof(cfg->detection_policy.management_tools));
  take_string(toml_string_in(t, "fp_feedback"), cfg->detection_policy.fp_feedback,
              sizeof(cfg->detection_policy.fp_feedback));
  load_detection_policy_suppression(t, cfg);
}

static void load_detection(toml_table_t *t, EdrConfig *cfg) {
  toml_datum_t b = toml_bool_in(t, "auto_profile");
  if (b.ok) cfg->detection.auto_profile = b.u.b != 0;
  toml_datum_t shellcode = toml_int_in(t, "shellcode_mode");
  if (shellcode.ok && shellcode.u.i >= -1 && shellcode.u.i <= 1) {
    cfg->detection.shellcode_mode = (int)shellcode.u.i;
  }
  toml_datum_t webshell = toml_int_in(t, "webshell_mode");
  if (webshell.ok && webshell.u.i >= -1 && webshell.u.i <= 1) {
    cfg->detection.webshell_mode = (int)webshell.u.i;
  }
  toml_datum_t pmfe = toml_int_in(t, "pmfe_mode");
  if (pmfe.ok && pmfe.u.i >= -1 && pmfe.u.i <= 2) {
    cfg->detection.pmfe_mode = (int)pmfe.u.i;
  }
}

static void load_correlation(toml_table_t *t, EdrConfig *cfg) {
  cfg->correlation.configured = true;
  toml_datum_t enabled = toml_bool_in(t, "enabled");
  if (enabled.ok) {
    cfg->correlation.enabled = enabled.u.b != 0;
  }
  toml_datum_t feedback = toml_bool_in(t, "inject_feedback_enabled");
  if (feedback.ok) {
    cfg->correlation.inject_feedback_enabled = feedback.u.b != 0;
  }
}

static int policy_mode_value(toml_table_t *t, const char *key, int fallback) {
  toml_datum_t d = toml_string_in(t, key);
  int mode = fallback;
  if (!d.ok || !d.u.s) return fallback;
  if (strcmp(d.u.s, "off") == 0) mode = 0;
  else if (strcmp(d.u.s, "observe") == 0) mode = 1;
  else if (strcmp(d.u.s, "alert") == 0) mode = 2;
  else if (strcmp(d.u.s, "block") == 0) mode = 3;
  free(d.u.s);
  return mode;
}

static void policy_bool_value(toml_table_t *t, const char *key, bool *out) {
  toml_datum_t d = toml_bool_in(t, key);
  if (d.ok && out) *out = d.u.b != 0;
}

static void load_policy_v2(toml_table_t *t, EdrConfig *cfg) {
  cfg->policy_v2.credential_mode = policy_mode_value(t, "credential_mode", cfg->policy_v2.credential_mode);
  cfg->policy_v2.lateral_mode = policy_mode_value(t, "lateral_mode", cfg->policy_v2.lateral_mode);
  cfg->policy_v2.privilege_mode = policy_mode_value(t, "privilege_mode", cfg->policy_v2.privilege_mode);
  cfg->policy_v2.evasion_mode = policy_mode_value(t, "evasion_mode", cfg->policy_v2.evasion_mode);
  cfg->policy_v2.persistence_mode = policy_mode_value(t, "persistence_mode", cfg->policy_v2.persistence_mode);
  cfg->policy_v2.script_mode = policy_mode_value(t, "script_mode", cfg->policy_v2.script_mode);
  cfg->policy_v2.webshell_mode = policy_mode_value(t, "webshell_mode", cfg->policy_v2.webshell_mode);
  cfg->policy_v2.exfil_mode = policy_mode_value(t, "exfil_mode", cfg->policy_v2.exfil_mode);
  cfg->policy_v2.impact_mode = policy_mode_value(t, "impact_mode", cfg->policy_v2.impact_mode);
  policy_bool_value(t, "ransomware_behavior", &cfg->policy_v2.ransomware_behavior);
  policy_bool_value(t, "ransomware_mass_write", &cfg->policy_v2.ransomware_mass_write);
  policy_bool_value(t, "ransomware_vss", &cfg->policy_v2.ransomware_vss);
  policy_bool_value(t, "ransomware_spread", &cfg->policy_v2.ransomware_spread);
  policy_bool_value(t, "ransomware_honey", &cfg->policy_v2.ransomware_honey);
  policy_bool_value(t, "ransomware_managed_bait", &cfg->policy_v2.ransomware_managed_bait);
  toml_datum_t interval = toml_int_in(t, "ransomware_managed_bait_interval_s");
  if (interval.ok && interval.u.i >= EDR_BAIT_INTERVAL_MIN_S && interval.u.i <= EDR_BAIT_INTERVAL_MAX_S)
    cfg->policy_v2.ransomware_managed_bait_interval_s = (uint32_t)interval.u.i;
  toml_datum_t locations = toml_string_in(t, "ransomware_managed_bait_locations");
  if (locations.ok) {
    if (strlen(locations.u.s) < sizeof(cfg->policy_v2.ransomware_managed_bait_locations))
      strcpy(cfg->policy_v2.ransomware_managed_bait_locations, locations.u.s);
    else
      strcpy(cfg->policy_v2.ransomware_managed_bait_locations, "-");
    free(locations.u.s);
  } else if (toml_raw_in(t, "ransomware_managed_bait_locations")) {
    /* Invalid input must not fall back to placing the legacy single bait. */
    strcpy(cfg->policy_v2.ransomware_managed_bait_locations, "-");
  }
  toml_datum_t contain = toml_string_in(t, "ransomware_auto_contain_mode");
  if (contain.ok) {
    if (strcmp(contain.u.s, "kill_tree") == 0 || strcmp(contain.u.s, "kill_tree_isolate") == 0) {
      snprintf(cfg->policy_v2.ransomware_auto_contain_mode,
               sizeof(cfg->policy_v2.ransomware_auto_contain_mode), "%s", contain.u.s);
    } else {
      snprintf(cfg->policy_v2.ransomware_auto_contain_mode,
               sizeof(cfg->policy_v2.ransomware_auto_contain_mode), "%s", "off");
    }
    free(contain.u.s);
  }
  policy_bool_value(t, "ransomware_forensic", &cfg->policy_v2.ransomware_forensic);
}

static void config_setenv_if_value(const char *name, const char *value) {
  if (!name || !name[0] || !value || !value[0]) {
    return;
  }
#ifdef _WIN32
  (void)_putenv_s(name, value);
#else
  (void)setenv(name, value, 1);
#endif
}

static void apply_detection_policy_env(const EdrConfig *cfg) {
  if (!cfg) {
    return;
  }
  config_setenv_if_value("EDR_DETECTION_POLICY_SOURCE", cfg->detection_policy.source);
  config_setenv_if_value("EDR_DETECTION_POLICY_AUDIT_ID", cfg->detection_policy.audit_id);
  config_setenv_if_value("EDR_DETECTION_POLICY_VERSION", cfg->detection_policy.policy_version);
  config_setenv_if_value("EDR_DETECTION_ROLLBACK_VERSION", cfg->detection_policy.rollback_version);
  config_setenv_if_value("EDR_DETECTION_FP_POLICY_VERSION", cfg->detection_policy.fp_policy_version);
  config_setenv_if_value("EDR_DETECTION_FP_ROLLBACK_VERSION", cfg->detection_policy.fp_rollback_version);
  config_setenv_if_value("EDR_DETECTION_RMM_POLICY_VERSION", cfg->detection_policy.rmm_policy_version);
  config_setenv_if_value("EDR_DETECTION_RMM_ROLLBACK_VERSION", cfg->detection_policy.rmm_rollback_version);
  config_setenv_if_value("EDR_DETECTION_ALLOW_PATHS", cfg->detection_policy.allow_paths);
  config_setenv_if_value("EDR_DETECTION_SCRIPT_DIRS", cfg->detection_policy.script_dirs);
  config_setenv_if_value("EDR_DETECTION_MGMT_TOOLS", cfg->detection_policy.management_tools);
  if (strcmp(cfg->detection_policy.source, "server") == 0) {
    /* Empty signed feedback revokes both previously installed channels. */
#ifdef _WIN32
    (void)_putenv_s("EDR_DETECTION_FP_FEEDBACK", cfg->detection_policy.fp_feedback);
    (void)_putenv_s("EDR_DETECTION_SUPPRESSION_RULES", cfg->detection_policy.suppression_rules);
#else
    (void)setenv("EDR_DETECTION_FP_FEEDBACK", cfg->detection_policy.fp_feedback, 1);
    (void)setenv("EDR_DETECTION_SUPPRESSION_RULES", cfg->detection_policy.suppression_rules, 1);
#endif
  } else {
    config_setenv_if_value("EDR_DETECTION_FP_FEEDBACK", cfg->detection_policy.fp_feedback);
    config_setenv_if_value("EDR_DETECTION_SUPPRESSION_RULES", cfg->detection_policy.suppression_rules);
  }
}

static void load_ave(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->ave.enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "scan_threads");
    if (d.ok) {
      cfg->ave.scan_threads = (int)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_file_size_mb");
    if (d.ok) {
      cfg->ave.max_file_size_mb = (int)d.u.i;
    }
  }
  take_string(toml_string_in(t, "sensitivity"), cfg->ave.sensitivity, sizeof(cfg->ave.sensitivity));
  {
    toml_datum_t d = toml_bool_in(t, "cert_whitelist_enabled");
    if (d.ok) {
      cfg->ave.cert_whitelist_enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "cert_whitelist_db_path"), cfg->ave.cert_whitelist_db_path,
              sizeof(cfg->ave.cert_whitelist_db_path));
  take_string(toml_string_in(t, "file_whitelist_db_path"), cfg->ave.file_whitelist_db_path,
              sizeof(cfg->ave.file_whitelist_db_path));
  take_string(toml_string_in(t, "ioc_db_path"), cfg->ave.ioc_db_path, sizeof(cfg->ave.ioc_db_path));
  {
    toml_datum_t d = toml_bool_in(t, "ioc_precheck_enabled");
    if (d.ok) {
      cfg->ave.ioc_precheck_enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "behavior_policy_db_path"), cfg->ave.behavior_policy_db_path,
              sizeof(cfg->ave.behavior_policy_db_path));
  {
    toml_datum_t d = toml_bool_in(t, "behavior_monitor_enabled");
    if (d.ok) {
      cfg->ave.behavior_monitor_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "cert_revocation_check");
    if (d.ok) {
      cfg->ave.cert_revocation_check = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "l4_realtime_behavior_link");
    if (d.ok) {
      cfg->ave.l4_realtime_behavior_link = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "l4_realtime_anomaly_threshold");
    if (d.ok) {
      cfg->ave.l4_realtime_anomaly_threshold = (float)d.u.d;
    }
  }
}

static void load_upload(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_int_in(t, "batch_max_events");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->upload.batch_max_events = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "batch_max_size_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->upload.batch_max_size_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "batch_timeout_s");
    if (d.ok) {
      cfg->upload.batch_timeout_s = (int)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_upload_mbps");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->upload.max_upload_mbps = (uint32_t)d.u.i;
    }
  }
}

static int load_offline(toml_table_t *t, EdrConfig *cfg) {
  take_string(toml_string_in(t, "queue_db_path"), cfg->offline.queue_db_path,
              sizeof(cfg->offline.queue_db_path));
  take_string(toml_string_in(t, "evidence_cache_path"), cfg->offline.evidence_cache_path,
              sizeof(cfg->offline.evidence_cache_path));
  {
    toml_datum_t d = toml_int_in(t, "max_queue_size_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->offline.max_queue_size_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "retention_hours");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->offline.retention_hours = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "evidence_cache_max_size_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->offline.evidence_cache_max_size_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "evidence_cache_retention_hours");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->offline.evidence_cache_retention_hours = (uint32_t)d.u.i;
    }
  }
  struct { const char *name; uint32_t *value; uint32_t max; } fields[] = {
    {"evidence_cache_selected_retention_hours", &cfg->offline.evidence_cache_selected_retention_hours, 87600u},
    {"command_state_owner_budget_mb", &cfg->offline.command_state_owner_budget_mb, 1048576u},
    {"storage_min_free_mb", &cfg->offline.storage_min_free_mb, 1048576u},
    {"evidence_cache_adaptive_retention_min_hours", &cfg->offline.evidence_cache_adaptive_retention_min_hours, 720u},
    {"evidence_cache_adaptive_retention_max_hours", &cfg->offline.evidence_cache_adaptive_retention_max_hours, 720u},
    {"evidence_cache_adaptive_target_utilization_bps", &cfg->offline.evidence_cache_adaptive_target_utilization_bps, 10000u},
    {"process_flood_per_min", &cfg->offline.process_flood_per_min, 100000u}
  };
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    if (!toml_raw_in(t, fields[i].name)) continue;
    toml_datum_t d = toml_int_in(t, fields[i].name);
    if (!d.ok || d.u.i < 0 || (uint64_t)d.u.i > fields[i].max) {
      fprintf(stderr, "invalid offline.%s (expected 0..%u)\n", fields[i].name, fields[i].max);
      return -1;
    }
    *fields[i].value = (uint32_t)d.u.i;
  }
  if (toml_raw_in(t, "evidence_cache_adaptive_retention_enabled")) {
    toml_datum_t d = toml_bool_in(t, "evidence_cache_adaptive_retention_enabled");
    if (!d.ok) {
      fprintf(stderr, "invalid offline.evidence_cache_adaptive_retention_enabled (expected bool)\n");
      return -1;
    }
    cfg->offline.evidence_cache_adaptive_retention_enabled = d.u.b != 0;
  }
  if (cfg->offline.evidence_cache_selected_retention_hours &&
      cfg->offline.evidence_cache_selected_retention_hours < cfg->offline.evidence_cache_retention_hours) {
    fprintf(stderr, "offline.evidence_cache_selected_retention_hours must cover the recent window\n");
    return -1;
  }
  if (cfg->offline.evidence_cache_adaptive_retention_enabled) {
    uint32_t selected = cfg->offline.evidence_cache_selected_retention_hours
        ? cfg->offline.evidence_cache_selected_retention_hours
        : (cfg->offline.retention_hours ? cfg->offline.retention_hours : cfg->offline.evidence_cache_retention_hours);
    if (selected < cfg->offline.evidence_cache_retention_hours) {
      selected = cfg->offline.evidence_cache_retention_hours;
    }
    uint32_t ar_min = cfg->offline.evidence_cache_adaptive_retention_min_hours;
    uint32_t ar_max = cfg->offline.evidence_cache_adaptive_retention_max_hours
        ? cfg->offline.evidence_cache_adaptive_retention_max_hours
        : cfg->offline.evidence_cache_retention_hours;
    uint32_t ar_target = cfg->offline.evidence_cache_adaptive_target_utilization_bps
        ? cfg->offline.evidence_cache_adaptive_target_utilization_bps : 6000u;
    if (ar_min < 24u || ar_min > ar_max || ar_max > selected) {
      fprintf(stderr, "invalid offline adaptive retention bounds (expected 24 <= min(%u) <= max(%u) <= selected(%u))\n",
              ar_min, ar_max, selected);
      return -1;
    }
    if (ar_target < 4000u || ar_target > 7500u) {
      fprintf(stderr, "invalid offline.evidence_cache_adaptive_target_utilization_bps (expected 4000..7500)\n");
      return -1;
    }
    cfg->offline.evidence_cache_adaptive_target_utilization_bps = ar_target;
  }
  struct {
    const char *name;
    bool *value;
    bool *configured;
  } bool_fields[] = {
    {"ordinary_history", &cfg->offline.storage.ordinary_history,
     &cfg->offline.storage.ordinary_history_configured},
    {"evidence_owner_ranges", &cfg->offline.storage.evidence_owner_ranges,
     &cfg->offline.storage.evidence_owner_ranges_configured},
    {"evidence_field_encrypt", &cfg->offline.storage.evidence_field_encrypt,
     &cfg->offline.storage.evidence_field_encrypt_configured},
    {"p0_post_script_cas", &cfg->offline.storage.p0_post_script_cas,
     &cfg->offline.storage.p0_post_script_cas_configured},
    {"baseline_sidecar_encrypt", &cfg->offline.storage.baseline_sidecar_encrypt,
     &cfg->offline.storage.baseline_sidecar_encrypt_configured},
    {"evidence_cache_compress_owner_manifests", &cfg->offline.storage.compress_owner_manifests,
     &cfg->offline.storage.compress_owner_manifests_configured},
  };
  for (size_t i = 0; i < sizeof(bool_fields) / sizeof(bool_fields[0]); ++i) {
    if (!toml_raw_in(t, bool_fields[i].name)) continue;
    toml_datum_t d = toml_bool_in(t, bool_fields[i].name);
    if (!d.ok) {
      fprintf(stderr, "invalid offline.%s (expected bool)\n", bool_fields[i].name);
      return -1;
    }
    *bool_fields[i].value = d.u.b != 0;
    *bool_fields[i].configured = true;
  }
  if (toml_raw_in(t, "ordinary_history_engine")) {
    toml_datum_t d = toml_string_in(t, "ordinary_history_engine");
    if (!d.ok || !d.u.s) {
      free(d.u.s);
      fprintf(stderr, "invalid offline.ordinary_history_engine (expected string)\n");
      return -1;
    }
    if (d.u.s[0] && strcmp(d.u.s, "sqlite") != 0 && strcmp(d.u.s, "dual") != 0) {
      free(d.u.s);
      fprintf(stderr, "invalid offline.ordinary_history_engine (expected \"sqlite\" or \"dual\")\n");
      return -1;
    }
    snprintf(cfg->offline.storage.ordinary_history_engine,
             sizeof(cfg->offline.storage.ordinary_history_engine), "%s", d.u.s);
    cfg->offline.storage.ordinary_history_engine_configured = true;
    free(d.u.s);
  }
  return 0;
}

static void load_resource_limit(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_int_in(t, "cpu_limit_percent");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.cpu_limit_percent = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "memory_limit_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.memory_limit_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "emergency_cpu_limit");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.emergency_cpu_limit = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "pmfe_scans_per_min");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.pmfe_scans_per_min = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "webshell_scan_mb_per_min");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.webshell_scan_mb_per_min = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "shellcode_packets_per_sec");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->resource_limit.shellcode_packets_per_sec = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "low_priority_keep_percent_under_pressure");
    if (d.ok && d.u.i >= 0 && d.u.i <= 100) {
      cfg->resource_limit.low_priority_keep_percent_under_pressure = (uint32_t)d.u.i;
    }
  }
}

static void load_health_monitor(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->health_monitor.enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "profile"), cfg->health_monitor.profile,
              sizeof(cfg->health_monitor.profile));
  {
    toml_datum_t d = toml_int_in(t, "interval_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->health_monitor.interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "expires_at_unix_ms");
    if (d.ok && d.u.i >= 0) {
      cfg->health_monitor.expires_at_unix_ms = (uint64_t)d.u.i;
    }
  }
  take_string(toml_string_in(t, "request_id"), cfg->health_monitor.request_id,
              sizeof(cfg->health_monitor.request_id));
  {
    toml_datum_t d = toml_bool_in(t, "steady_backoff_enabled");
    if (d.ok) {
      cfg->health_monitor.steady_backoff_enabled = d.u.b != 0;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "heartbeat_interval_s");
    if (d.ok && d.u.i >= 30 && d.u.i <= 600) {
      cfg->health_monitor.heartbeat_interval_s = (uint32_t)d.u.i;
    } else if (d.ok) {
      cfg->health_monitor.heartbeat_interval_s = 60u;
    }
  }
}

static void load_logging(toml_table_t *t, EdrConfig *cfg) {
  take_string(toml_string_in(t, "level"), cfg->logging.level, sizeof(cfg->logging.level));
  take_string(toml_string_in(t, "log_dir"), cfg->logging.log_dir, sizeof(cfg->logging.log_dir));
  {
    toml_datum_t d = toml_int_in(t, "max_log_size_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->logging.max_log_size_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_log_files");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->logging.max_log_files = (uint32_t)d.u.i;
    }
  }
}

/** 解析 `80,443, 8080` 为去重端口表；成功写入 out_count。 */
static void edr_parse_comma_tcp_ports(const char *in, uint16_t *out, size_t *out_count, size_t max_out) {
  *out_count = 0;
  if (!in || !in[0] || !out || max_out == 0) {
    return;
  }
  const char *p = in;
  while (*p && *out_count < max_out) {
    while (*p == ' ' || *p == '\t' || *p == ',') {
      p++;
    }
    if (!*p) {
      break;
    }
    unsigned long v = 0;
    int any = 0;
    while (*p >= '0' && *p <= '9') {
      any = 1;
      v = v * 10ul + (unsigned long)(*p - '0');
      if (v > 65535ul) {
        v = 65535ul;
      }
      p++;
    }
    if (any && v >= 1ul && v <= 65535ul) {
      uint16_t pv = (uint16_t)v;
      int dup = 0;
      for (size_t i = 0; i < *out_count; i++) {
        if (out[i] == pv) {
          dup = 1;
          break;
        }
      }
      if (!dup) {
        out[(*out_count)++] = pv;
      }
    }
    while (*p && *p != ',') {
      p++;
    }
    if (*p == ',') {
      p++;
    }
  }
}

static void load_shellcode_detector(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->shellcode_detector.enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "windivert_priority");
    if (d.ok && d.u.i >= -0x7fffffffLL && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.windivert_priority = (int)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_payload_inspect");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.max_payload_inspect = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "alert_threshold");
    if (d.ok) {
      cfg->shellcode_detector.alert_threshold = d.u.d;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "auto_isolate_threshold");
    if (d.ok) {
      cfg->shellcode_detector.auto_isolate_threshold = d.u.d;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "auto_isolate_execute");
    if (d.ok) {
      cfg->shellcode_detector.auto_isolate_execute = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "heuristic_score_scale");
    if (d.ok) {
      cfg->shellcode_detector.heuristic_score_scale = d.u.d;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "pmfe_followup_enabled");
    if (d.ok) cfg->shellcode_detector.pmfe_followup_enabled = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_double_in(t, "pmfe_heuristic_threshold");
    if (d.ok) cfg->shellcode_detector.pmfe_heuristic_threshold = d.u.d;
  }
  {
    toml_datum_t d = toml_int_in(t, "yara_rules_reload_interval_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.yara_rules_reload_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "flow_scan_first_bytes");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.flow_scan_first_bytes = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "reassembly_max_flows");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.reassembly_max_flows = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "reassembly_memory_limit_kb");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.reassembly_memory_limit_kb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "reassembly_idle_timeout_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.reassembly_idle_timeout_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "scan_tls_appdata");
    if (d.ok) {
      cfg->shellcode_detector.scan_tls_appdata = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "exclude_self_traffic");
    if (d.ok) {
      cfg->shellcode_detector.exclude_self_traffic = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "windivert_queue_length");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.windivert_queue_length = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "scan_queue_capacity");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.scan_queue_capacity = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "windivert_queue_size_kb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.windivert_queue_size_kb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "windivert_queue_time_ms");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.windivert_queue_time_ms = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_smb");
    if (d.ok) {
      cfg->shellcode_detector.monitor_smb = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_rdp");
    if (d.ok) {
      cfg->shellcode_detector.monitor_rdp = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_winrm");
    if (d.ok) {
      cfg->shellcode_detector.monitor_winrm = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_msrpc");
    if (d.ok) {
      cfg->shellcode_detector.monitor_msrpc = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_ldap");
    if (d.ok) {
      cfg->shellcode_detector.monitor_ldap = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_tls");
    if (d.ok) {
      cfg->shellcode_detector.monitor_tls = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "detector_threads");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.detector_threads = (uint32_t)d.u.i;
    }
  }
  take_string(toml_string_in(t, "yara_rules_dir"), cfg->shellcode_detector.yara_rules_dir,
              sizeof(cfg->shellcode_detector.yara_rules_dir));
  take_string(toml_string_in(t, "forensic_dir"), cfg->shellcode_detector.forensic_dir,
              sizeof(cfg->shellcode_detector.forensic_dir));
  {
    toml_datum_t d = toml_bool_in(t, "forensic_save_pcap");
    if (d.ok) {
      cfg->shellcode_detector.forensic_save_pcap = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "evidence_preview_bytes");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.evidence_preview_bytes = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "forensic_ring_slots");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.forensic_ring_slots = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "forensic_ring_max_packet_bytes");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->shellcode_detector.forensic_ring_max_packet_bytes = (uint32_t)d.u.i;
    }
  }
  take_string(toml_string_in(t, "windivert_tcp_ports"), cfg->shellcode_detector.windivert_tcp_ports,
              sizeof(cfg->shellcode_detector.windivert_tcp_ports));

  cfg->shellcode_detector.windivert_ports_is_custom = false;
  cfg->shellcode_detector.windivert_tcp_ports_parsed_count = 0;
  if (cfg->shellcode_detector.windivert_tcp_ports[0]) {
    edr_parse_comma_tcp_ports(cfg->shellcode_detector.windivert_tcp_ports,
                              cfg->shellcode_detector.windivert_tcp_ports_parsed,
                              &cfg->shellcode_detector.windivert_tcp_ports_parsed_count,
                              sizeof(cfg->shellcode_detector.windivert_tcp_ports_parsed) /
                                  sizeof(cfg->shellcode_detector.windivert_tcp_ports_parsed[0]));
    if (cfg->shellcode_detector.windivert_tcp_ports_parsed_count > 0) {
      cfg->shellcode_detector.windivert_ports_is_custom = true;
    } else {
      fprintf(stderr, "[config] shellcode_detector.windivert_tcp_ports has no valid port; using built-in WinDivert port table\n");
    }
  }
}

static void load_webshell_detector(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->webshell_detector.enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "discovery_interval_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.discovery_interval_s = (uint32_t)d.u.i;
    }
  }
  take_string(toml_string_in(t, "iis_config_path"), cfg->webshell_detector.iis_config_path,
              sizeof(cfg->webshell_detector.iis_config_path));
  take_string(toml_string_in(t, "roots"), cfg->webshell_detector.roots,
              sizeof(cfg->webshell_detector.roots));
  {
    toml_datum_t d = toml_int_in(t, "max_watch_dirs");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.max_watch_dirs = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "monitor_subdirs");
    if (d.ok) {
      cfg->webshell_detector.monitor_subdirs = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "webshell_rules_dir"), cfg->webshell_detector.webshell_rules_dir,
              sizeof(cfg->webshell_detector.webshell_rules_dir));
  {
    toml_datum_t d = toml_int_in(t, "scan_threads");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.scan_threads = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_file_size_mb");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.max_file_size_mb = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "defer_retry_ms");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.defer_retry_ms = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "alert_threshold");
    if (d.ok) {
      cfg->webshell_detector.alert_threshold = d.u.d;
    }
  }
  {
    toml_datum_t d = toml_double_in(t, "l2_review_threshold");
    if (d.ok) {
      cfg->webshell_detector.l2_review_threshold = d.u.d;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "upload_webshell_files");
    if (d.ok) {
      cfg->webshell_detector.upload_webshell_files = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "upload_timeout_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.upload_timeout_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_upload_size_mb");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->webshell_detector.max_upload_size_mb = (uint32_t)d.u.i;
    }
  }
}

static void load_pmfe(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "idle_scan_enabled");
    if (d.ok) cfg->pmfe.idle_scan_enabled = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_int_in(t, "idle_scan_interval_min");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) cfg->pmfe.idle_scan_interval_min = (uint32_t)d.u.i;
  }
  {
    toml_datum_t d = toml_int_in(t, "idle_scan_max_procs");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) cfg->pmfe.idle_scan_max_procs = (uint32_t)d.u.i;
  }
  {
    toml_datum_t d = toml_double_in(t, "idle_cpu_threshold");
    if (d.ok) {
      cfg->pmfe.idle_cpu_threshold = d.u.d;
    } else {
      toml_datum_t di = toml_int_in(t, "idle_cpu_threshold");
      if (di.ok) cfg->pmfe.idle_cpu_threshold = (double)di.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "idle_skip_on_battery");
    if (d.ok) cfg->pmfe.idle_skip_on_battery = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_int_in(t, "stomp_bytes");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) cfg->pmfe.stomp_bytes = (uint32_t)d.u.i;
  }
  {
    toml_datum_t d = toml_bool_in(t, "yara_enabled");
    if (d.ok) cfg->pmfe.yara_enabled = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "dns_scan_enabled");
    if (d.ok) cfg->pmfe.dns_scan_enabled = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "linux_anon_exec_only");
    if (d.ok) cfg->pmfe.linux_anon_exec_only = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "target_outbound_hosts");
    if (d.ok) cfg->pmfe.target_outbound_hosts = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "target_linux_unbacked_exec");
    if (d.ok) cfg->pmfe.target_linux_unbacked_exec = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "target_profile_browsers");
    if (d.ok) cfg->pmfe.target_profile_browsers = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "target_profile_office");
    if (d.ok) cfg->pmfe.target_profile_office = d.u.b ? true : false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "target_profile_lolbins");
    if (d.ok) cfg->pmfe.target_profile_lolbins = d.u.b ? true : false;
  }
  take_string(toml_string_in(t, "target_custom_procs"), cfg->pmfe.target_custom_procs,
              sizeof(cfg->pmfe.target_custom_procs));
  {
    toml_datum_t d = toml_int_in(t, "skip_idle_above_rss_mb");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) cfg->pmfe.skip_idle_above_rss_mb = (uint32_t)d.u.i;
  }
}

static void load_local_baseline(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) cfg->local_baseline.enabled = d.u.b ? true : false;
  }
  take_string(toml_string_in(t, "cohort_tag"), cfg->local_baseline.cohort_tag,
              sizeof(cfg->local_baseline.cohort_tag));
  {
    toml_datum_t d = toml_int_in(t, "staging_hours");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) cfg->local_baseline.staging_hours = (uint32_t)d.u.i;
  }
  {
    toml_datum_t d = toml_int_in(t, "rollback_hours");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) cfg->local_baseline.rollback_hours = (uint32_t)d.u.i;
  }
  {
    toml_datum_t d = toml_int_in(t, "maintenance_until_unix_ms");
    if (d.ok && d.u.i >= 0) cfg->local_baseline.maintenance_until_unix_ms = (int64_t)d.u.i;
  }
  take_string(toml_string_in(t, "trusted_publishers"), cfg->local_baseline.trusted_publishers,
              sizeof(cfg->local_baseline.trusted_publishers));
}

static void edr_config_clamp(EdrConfig *cfg) {
  if (cfg->collection.max_event_queue_size < 256u) {
    cfg->collection.max_event_queue_size = 256u;
  }
  if (cfg->collection.max_event_queue_size > 65536u) {
    cfg->collection.max_event_queue_size = 65536u;
  }
  if (cfg->upload.batch_max_size_mb < 1u) {
    cfg->upload.batch_max_size_mb = 4u;
  }
  if (cfg->upload.batch_max_size_mb > 64u) {
    cfg->upload.batch_max_size_mb = 64u;
  }
  if (cfg->preprocessing.high_freq_threshold < 1u) {
    cfg->preprocessing.high_freq_threshold = 100u;
  }
  if (cfg->upload.batch_max_events == 0u) {
    cfg->upload.batch_max_events = 500u;
  }
  if (cfg->upload.batch_max_events > 50000u) {
    cfg->upload.batch_max_events = 50000u;
  }
  if (cfg->platform.telemetry_sampling_pct < 1u) {
    cfg->platform.telemetry_sampling_pct = 1u;
  }
  if (cfg->platform.telemetry_sampling_pct > 100u) {
    cfg->platform.telemetry_sampling_pct = 100u;
  }
  if (cfg->shellcode_detector.alert_threshold < 0.0) {
    cfg->shellcode_detector.alert_threshold = 0.0;
  }
  if (cfg->shellcode_detector.alert_threshold > 1.0) {
    cfg->shellcode_detector.alert_threshold = 1.0;
  }
  if (cfg->shellcode_detector.auto_isolate_threshold < 0.0) {
    cfg->shellcode_detector.auto_isolate_threshold = 0.0;
  }
  if (cfg->shellcode_detector.auto_isolate_threshold > 1.0) {
    cfg->shellcode_detector.auto_isolate_threshold = 1.0;
  }
  if (cfg->shellcode_detector.heuristic_score_scale < 0.01) {
    cfg->shellcode_detector.heuristic_score_scale = 0.01;
  }
  if (cfg->shellcode_detector.heuristic_score_scale > 3.0) {
    cfg->shellcode_detector.heuristic_score_scale = 3.0;
  }
  if (cfg->shellcode_detector.pmfe_heuristic_threshold < 0.70) {
    cfg->shellcode_detector.pmfe_heuristic_threshold = 0.70;
  } else if (cfg->shellcode_detector.pmfe_heuristic_threshold > 1.0) {
    cfg->shellcode_detector.pmfe_heuristic_threshold = 1.0;
  }
  if (cfg->shellcode_detector.yara_rules_reload_interval_s > 86400u) {
    cfg->shellcode_detector.yara_rules_reload_interval_s = 86400u;
  }
  if (cfg->shellcode_detector.max_payload_inspect < 256u) {
    cfg->shellcode_detector.max_payload_inspect = 256u;
  }
  if (cfg->shellcode_detector.max_payload_inspect > 65535u) {
    cfg->shellcode_detector.max_payload_inspect = 65535u;
  }
  if (cfg->shellcode_detector.detector_threads < 1u) {
    cfg->shellcode_detector.detector_threads = 1u;
  }
  if (cfg->shellcode_detector.detector_threads > 4u) {
    cfg->shellcode_detector.detector_threads = 4u;
  }
  if (cfg->shellcode_detector.reassembly_max_flows < 64u) {
    cfg->shellcode_detector.reassembly_max_flows = 64u;
  } else if (cfg->shellcode_detector.reassembly_max_flows > 16384u) {
    cfg->shellcode_detector.reassembly_max_flows = 16384u;
  }
  if (cfg->shellcode_detector.reassembly_memory_limit_kb < 1024u) {
    cfg->shellcode_detector.reassembly_memory_limit_kb = 1024u;
  } else if (cfg->shellcode_detector.reassembly_memory_limit_kb > 262144u) {
    cfg->shellcode_detector.reassembly_memory_limit_kb = 262144u;
  }
  if (cfg->shellcode_detector.reassembly_idle_timeout_s < 5u) {
    cfg->shellcode_detector.reassembly_idle_timeout_s = 5u;
  } else if (cfg->shellcode_detector.reassembly_idle_timeout_s > 600u) {
    cfg->shellcode_detector.reassembly_idle_timeout_s = 600u;
  }
  if (cfg->shellcode_detector.scan_queue_capacity < 32u) {
    cfg->shellcode_detector.scan_queue_capacity = 32u;
  } else if (cfg->shellcode_detector.scan_queue_capacity > 4096u) {
    cfg->shellcode_detector.scan_queue_capacity = 4096u;
  }
  /* P2 #8：WinDivert 队列参数 clamp（0 保留为“用内置默认”，不 clamp）。 */
  if (cfg->shellcode_detector.windivert_queue_length != 0u) {
    if (cfg->shellcode_detector.windivert_queue_length < 32u) {
      cfg->shellcode_detector.windivert_queue_length = 32u;
    } else if (cfg->shellcode_detector.windivert_queue_length > 16384u) {
      cfg->shellcode_detector.windivert_queue_length = 16384u;
    }
  }
  if (cfg->shellcode_detector.windivert_queue_size_kb != 0u) {
    if (cfg->shellcode_detector.windivert_queue_size_kb < 64u) {
      cfg->shellcode_detector.windivert_queue_size_kb = 64u;
    } else if (cfg->shellcode_detector.windivert_queue_size_kb > 32768u) {
      cfg->shellcode_detector.windivert_queue_size_kb = 32768u;
    }
  }
  if (cfg->shellcode_detector.windivert_queue_time_ms != 0u) {
    if (cfg->shellcode_detector.windivert_queue_time_ms < 100u) {
      cfg->shellcode_detector.windivert_queue_time_ms = 100u;
    } else if (cfg->shellcode_detector.windivert_queue_time_ms > 16000u) {
      cfg->shellcode_detector.windivert_queue_time_ms = 16000u;
    }
  }
  if (cfg->shellcode_detector.evidence_preview_bytes > 512u) {
    cfg->shellcode_detector.evidence_preview_bytes = 512u;
  }
  if (cfg->shellcode_detector.forensic_ring_slots > 512u) {
    cfg->shellcode_detector.forensic_ring_slots = 512u;
  }
  if (cfg->shellcode_detector.forensic_ring_max_packet_bytes < 256u) {
    cfg->shellcode_detector.forensic_ring_max_packet_bytes = 256u;
  }
  if (cfg->shellcode_detector.forensic_ring_max_packet_bytes > 65535u) {
    cfg->shellcode_detector.forensic_ring_max_packet_bytes = 65535u;
  }
  if (cfg->self_protect.event_bus_pressure_warn_pct > 100u) {
    cfg->self_protect.event_bus_pressure_warn_pct = 100u;
  }
  if (cfg->webshell_detector.max_watch_dirs < 1u) {
    cfg->webshell_detector.max_watch_dirs = 64u;
  }
  if (cfg->webshell_detector.max_watch_dirs > 4096u) {
    cfg->webshell_detector.max_watch_dirs = 4096u;
  }
  if (cfg->webshell_detector.scan_threads < 1u) {
    cfg->webshell_detector.scan_threads = 1u;
  }
  if (cfg->webshell_detector.scan_threads > 8u) {
    cfg->webshell_detector.scan_threads = 8u;
  }
  if (cfg->webshell_detector.max_file_size_mb < 1u) {
    cfg->webshell_detector.max_file_size_mb = 10u;
  }
  if (cfg->webshell_detector.max_file_size_mb > 1024u) {
    cfg->webshell_detector.max_file_size_mb = 1024u;
  }
  if (cfg->webshell_detector.defer_retry_ms > 60000u) {
    cfg->webshell_detector.defer_retry_ms = 60000u;
  }
  if (cfg->webshell_detector.alert_threshold < 0.0) {
    cfg->webshell_detector.alert_threshold = 0.0;
  }
  if (cfg->webshell_detector.alert_threshold > 1.0) {
    cfg->webshell_detector.alert_threshold = 1.0;
  }
  if (cfg->webshell_detector.l2_review_threshold < 0.0) {
    cfg->webshell_detector.l2_review_threshold = 0.0;
  }
  if (cfg->webshell_detector.l2_review_threshold > 1.0) {
    cfg->webshell_detector.l2_review_threshold = 1.0;
  }
  if (cfg->webshell_detector.upload_timeout_s > 3600u) {
    cfg->webshell_detector.upload_timeout_s = 3600u;
  }
  if (cfg->webshell_detector.max_upload_size_mb < 1u) {
    cfg->webshell_detector.max_upload_size_mb = 10u;
  }
  if (cfg->webshell_detector.max_upload_size_mb > 1024u) {
    cfg->webshell_detector.max_upload_size_mb = 1024u;
  }

  /* §19.8 攻击面：间隔秒数、TOP 上限、防火墙规则枚举上限 */
  {
    uint32_t *iv[] = {
        &cfg->attack_surface.port_interval_s,
        &cfg->attack_surface.conn_interval_s,
        &cfg->attack_surface.service_interval_s,
        &cfg->attack_surface.policy_interval_s,
        &cfg->attack_surface.full_snapshot_interval_s,
    };
    for (size_t i = 0; i < sizeof(iv) / sizeof(iv[0]); i++) {
      if (*iv[i] < 30u) {
        *iv[i] = 30u;
      }
      if (*iv[i] > 604800u) {
        *iv[i] = 604800u;
      }
    }
  }
  if (cfg->attack_surface.outbound_top_n < 1u) {
    cfg->attack_surface.outbound_top_n = 1u;
  }
  if (cfg->attack_surface.outbound_top_n > 8192u) {
    cfg->attack_surface.outbound_top_n = 8192u;
  }
  if (cfg->attack_surface.egress_top_n < 1u) {
    cfg->attack_surface.egress_top_n = 1u;
  }
  if (cfg->attack_surface.egress_top_n > 256u) {
    cfg->attack_surface.egress_top_n = 256u;
  }
  if (cfg->attack_surface.firewall_rule_detail_max < 1u) {
    cfg->attack_surface.firewall_rule_detail_max = 1u;
  }
  if (cfg->attack_surface.firewall_rule_detail_max > 500000u) {
    cfg->attack_surface.firewall_rule_detail_max = 500000u;
  }
  if (cfg->attack_surface.etw_refresh_debounce_s < 1u) {
    cfg->attack_surface.etw_refresh_debounce_s = 1u;
  }
  if (cfg->attack_surface.etw_refresh_debounce_s > 300u) {
    cfg->attack_surface.etw_refresh_debounce_s = 300u;
  }
  if (cfg->attack_surface.win_listen_cache_ttl_ms > 300000u) {
    cfg->attack_surface.win_listen_cache_ttl_ms = 300000u;
  }
  if (cfg->auth_monitor.brute_force_threshold < 3u) {
    cfg->auth_monitor.brute_force_threshold = 3u;
  }
  if (cfg->auth_monitor.brute_force_threshold > 100u) {
    cfg->auth_monitor.brute_force_threshold = 100u;
  }

  if (cfg->ave.l4_realtime_anomaly_threshold < 0.f) {
    cfg->ave.l4_realtime_anomaly_threshold = 0.f;
  }
  if (cfg->ave.l4_realtime_anomaly_threshold > 1.f) {
    cfg->ave.l4_realtime_anomaly_threshold = 1.f;
  }
  if (cfg->health_monitor.profile[0] == '\0') {
    snprintf(cfg->health_monitor.profile, sizeof(cfg->health_monitor.profile), "%s", "basic");
  } else {
    for (size_t i = 0; i < sizeof(cfg->health_monitor.profile) && cfg->health_monitor.profile[i]; i++) {
      cfg->health_monitor.profile[i] = (char)tolower((unsigned char)cfg->health_monitor.profile[i]);
    }
    if (strcmp(cfg->health_monitor.profile, "basic") != 0 &&
        strcmp(cfg->health_monitor.profile, "diagnostic") != 0) {
      snprintf(cfg->health_monitor.profile, sizeof(cfg->health_monitor.profile), "%s", "basic");
    }
  }
  if (cfg->health_monitor.interval_s < 30u) {
    cfg->health_monitor.interval_s = 30u;
  }
  if (cfg->health_monitor.interval_s > 3600u) {
    cfg->health_monitor.interval_s = 3600u;
  }
  {
    const char *e = getenv("EDR_AVE_CERT_REVOCATION");
    if (e && e[0] == '1') {
      cfg->ave.cert_revocation_check = true;
    }
    if (e && e[0] == '0') {
      cfg->ave.cert_revocation_check = false;
    }
  }
  if (cfg->pmfe.idle_scan_interval_min < 5u) cfg->pmfe.idle_scan_interval_min = 5u;
  if (cfg->pmfe.idle_scan_interval_min > 1440u) cfg->pmfe.idle_scan_interval_min = 1440u;
  if (cfg->pmfe.idle_scan_max_procs < 1u) cfg->pmfe.idle_scan_max_procs = 1u;
  if (cfg->pmfe.idle_scan_max_procs > 64u) cfg->pmfe.idle_scan_max_procs = 64u;
  if (cfg->pmfe.idle_cpu_threshold < 5.0) cfg->pmfe.idle_cpu_threshold = 5.0;
  if (cfg->pmfe.idle_cpu_threshold > 80.0) cfg->pmfe.idle_cpu_threshold = 80.0;
  if (cfg->pmfe.stomp_bytes < 16u) cfg->pmfe.stomp_bytes = 16u;
  if (cfg->pmfe.stomp_bytes > 4096u) cfg->pmfe.stomp_bytes = 4096u;
  if (cfg->pmfe.skip_idle_above_rss_mb > 65536u) cfg->pmfe.skip_idle_above_rss_mb = 65536u;

  if (!cfg->local_baseline.cohort_tag[0]) {
    snprintf(cfg->local_baseline.cohort_tag, sizeof(cfg->local_baseline.cohort_tag), "%s", "default");
  }
  if (cfg->local_baseline.staging_hours < 1u) cfg->local_baseline.staging_hours = 1u;
  if (cfg->local_baseline.staging_hours > 168u) cfg->local_baseline.staging_hours = 168u;
  if (cfg->local_baseline.rollback_hours < 1u) cfg->local_baseline.rollback_hours = 1u;
  if (cfg->local_baseline.rollback_hours > 336u) cfg->local_baseline.rollback_hours = 336u;
  if (cfg->local_baseline.maintenance_until_unix_ms < 0) cfg->local_baseline.maintenance_until_unix_ms = 0;
}

void edr_config_free_heap(EdrConfig *cfg) {
  if (!cfg) {
    return;
  }
  free(cfg->preprocessing.rules);
  cfg->preprocessing.rules = NULL;
  cfg->preprocessing.rules_count = 0;
  free(cfg->attack_surface.high_risk_immediate_ports);
  cfg->attack_surface.high_risk_immediate_ports = NULL;
  cfg->attack_surface.high_risk_immediate_ports_count = 0;
}

void edr_config_apply_defaults(EdrConfig *cfg) {
  memset(cfg, 0, sizeof(*cfg));
  static const EdrEvidenceCachePolicy cache_defaults = EDR_EVIDENCE_CACHE_POLICY_DEFAULT;
  cfg->evidence_cache = cache_defaults;
  cfg->server.address[0] = '\0';
  cfg->server.grpc_enabled = false;
  cfg->server.grpc_insecure = false;
  snprintf(cfg->server.client_key_provider, sizeof(cfg->server.client_key_provider), "%s", "pem");
  cfg->server.connect_timeout_s = 10;
  cfg->server.keepalive_interval_s = 30;

  snprintf(cfg->agent.endpoint_id, sizeof(cfg->agent.endpoint_id), "%s", "auto");
  snprintf(cfg->agent.tenant_id, sizeof(cfg->agent.tenant_id), "%s", "tenant_default");

  cfg->collection.etw_enabled = true;
  cfg->collection.etw_dns_client_provider = false;
  cfg->collection.etw_powershell_provider = true;
  cfg->collection.etw_amsi_provider = true;
  cfg->collection.etw_schannel_provider = false;
  cfg->collection.etw_security_audit_provider = true;
  cfg->collection.etw_wmi_provider = true;
  cfg->collection.etw_tcpip_provider = false;
  cfg->collection.etw_firewall_provider = false;
  cfg->collection.ebpf_enabled = false;
  cfg->collection.auditd_enabled = false;
  cfg->linux_collectors.inotify = -1;
  cfg->linux_collectors.auditd = -1;
  cfg->linux_collectors.ebpf = -1;
  snprintf(cfg->collection.auditd_log_path, sizeof(cfg->collection.auditd_log_path), "%s", "/var/log/audit/audit.log");
  cfg->collection.poll_interval_s = 1;
  cfg->collection.max_event_queue_size = 1024u;
  cfg->collection.adaptive_enabled = true;
  cfg->collection.adaptive_boost_seconds = 180u;
  cfg->collection.adaptive_min_severity = 3u;
  cfg->collection.adaptive_admit_budget_per_min = 1200u;
  cfg->collection.boost_expires_at_unix_ms = 0u;

  cfg->event_filter.enabled = true;
  snprintf(cfg->event_filter.version, sizeof(cfg->event_filter.version), "%s",
           "agent-event-filter-v1");
  cfg->event_filter.agent_internal_forensic = true;
  cfg->event_filter.low_value_file_process = true;
  cfg->event_filter.low_value_file_suffix = true;
  cfg->event_filter.temp_xml = true;
  cfg->event_filter.builtin_windows_noise = true;
  cfg->event_filter.builtin_registry_noise = true;
  cfg->event_filter.powershell_startup_cache_noise = true;
  snprintf(cfg->event_filter.low_value_process_names,
           sizeof(cfg->event_filter.low_value_process_names), "%s",
           "svchost.exe, runtimebroker.exe, backgroundtaskhost.exe, "
           "microsoftedgeupdate.exe, mousocoreworker.exe");
  snprintf(cfg->event_filter.low_value_suffixes, sizeof(cfg->event_filter.low_value_suffixes),
           "%s", ":wofcompresseddata, .js.map, .tmp, .etl, .blf, .regtrans-ms, .cache");
  snprintf(cfg->event_filter.temp_xml_patterns, sizeof(cfg->event_filter.temp_xml_patterns),
           "%s", "\\appdata\\local\\temp\\xml_file");
  snprintf(cfg->event_filter.agent_internal_patterns,
           sizeof(cfg->event_filter.agent_internal_patterns), "%s",
           "\\edr_forensic\\, /edr_forensic/, cmd_forensic_, auto-forensic_, "
           "forensic_bundle, source=agent_internal");
  cfg->event_filter.low_value_noise_dirs[0] = '\0';
  cfg->event_filter.low_value_process_path_rules[0] = '\0';
  cfg->event_filter.low_value_registry_keys[0] = '\0';
  cfg->event_filter.noise_exclude_paths[0] = '\0';
  cfg->event_filter.noise_exclude_processes[0] = '\0';

  cfg->preprocessing.dedup_window_s = 30u;
  cfg->preprocessing.high_freq_threshold = 100u;
  cfg->preprocessing.sampling_rate_whitelist = 0.1;
  snprintf(cfg->preprocessing.rules_version, sizeof(cfg->preprocessing.rules_version), "%s",
           EDR_PREPROCESS_RULES_VERSION_DEFAULT);
  apply_builtin_preprocess_rules(cfg);
  snprintf(cfg->detection_policy.source, sizeof(cfg->detection_policy.source), "%s", "local_default");
  snprintf(cfg->detection_policy.policy_version, sizeof(cfg->detection_policy.policy_version), "%s", "local-default");
  cfg->detection.auto_profile = true;
  cfg->detection.shellcode_mode = 0;
  cfg->detection.webshell_mode = 0;
  cfg->detection.pmfe_mode = 0;
  cfg->correlation.configured = false;
  cfg->correlation.enabled = false;
  cfg->correlation.inject_feedback_enabled = true;
  cfg->policy_v2.credential_mode = 2;
  cfg->policy_v2.lateral_mode = 2;
  cfg->policy_v2.privilege_mode = 2;
  cfg->policy_v2.evasion_mode = 2;
  cfg->policy_v2.persistence_mode = 2;
  cfg->policy_v2.script_mode = 2;
  cfg->policy_v2.webshell_mode = 2;
  cfg->policy_v2.exfil_mode = 2;
  cfg->policy_v2.impact_mode = 2;
  cfg->policy_v2.ransomware_behavior = true;
  cfg->policy_v2.ransomware_mass_write = true;
  cfg->policy_v2.ransomware_vss = true;
  cfg->policy_v2.ransomware_spread = true;
  cfg->policy_v2.ransomware_honey = true;
  cfg->policy_v2.ransomware_managed_bait = false;
  snprintf(cfg->policy_v2.ransomware_auto_contain_mode,
           sizeof(cfg->policy_v2.ransomware_auto_contain_mode), "%s", "off");
  cfg->policy_v2.ransomware_forensic = true;

  cfg->ave.enabled = true;
  cfg->ave.scan_threads = 2;
  cfg->ave.max_file_size_mb = 256;
  snprintf(cfg->ave.sensitivity, sizeof(cfg->ave.sensitivity), "%s", "MEDIUM");
#ifdef _WIN32
  cfg->ave.cert_whitelist_enabled = true;
#else
  cfg->ave.cert_whitelist_enabled = false;
#endif
  cfg->ave.cert_whitelist_db_path[0] = '\0';
  cfg->ave.file_whitelist_db_path[0] = '\0';
  cfg->ave.ioc_db_path[0] = '\0';
  cfg->ave.ioc_precheck_enabled = true;
  cfg->ave.behavior_policy_db_path[0] = '\0';
  cfg->ave.behavior_monitor_enabled = false;
  cfg->ave.cert_revocation_check = false;
  cfg->ave.l4_realtime_behavior_link = false;
  cfg->ave.l4_realtime_anomaly_threshold = 0.65f;

  cfg->upload.batch_max_events = 500u;
  cfg->upload.batch_max_size_mb = 4u;
  cfg->upload.batch_timeout_s = 5;
  cfg->upload.max_upload_mbps = 1u;

#ifdef _WIN32
  snprintf(cfg->offline.queue_db_path, sizeof(cfg->offline.queue_db_path), "%s",
           "C:\\Program Files\\FDSecurity\\queue\\edr_queue.db");
#else
  snprintf(cfg->offline.queue_db_path, sizeof(cfg->offline.queue_db_path), "%s",
           "edr_queue.db");
#endif
  cfg->offline.max_queue_size_mb = 512u;
  cfg->offline.retention_hours = 72u;
#ifdef _WIN32
  snprintf(cfg->offline.evidence_cache_path, sizeof(cfg->offline.evidence_cache_path), "%s",
           "C:\\Program Files\\FDSecurity\\evidence\\local_evidence_cache.db");
#else
  snprintf(cfg->offline.evidence_cache_path, sizeof(cfg->offline.evidence_cache_path), "%s",
           "local_evidence_cache.db");
#endif
  cfg->offline.evidence_cache_max_size_mb = 128u;
  cfg->offline.evidence_cache_retention_hours = 24u;
  cfg->offline.evidence_cache_selected_retention_hours = 0u;
  cfg->offline.command_state_owner_budget_mb = 0u;
  cfg->offline.storage_min_free_mb = 0u;
  cfg->offline.evidence_cache_adaptive_retention_enabled = false;
  cfg->offline.evidence_cache_adaptive_retention_min_hours = 24u;
  cfg->offline.evidence_cache_adaptive_retention_max_hours = 0u;
  cfg->offline.evidence_cache_adaptive_target_utilization_bps = 6000u;
  cfg->offline.process_flood_per_min = 2000u;
  {
    const EdrOfflineStorageOptions storage_defaults = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
    cfg->offline.storage = storage_defaults;
    /* Default-ON for shipping Agents (readers >= 3.2.788); explicit TOML false
     * or EDR_EVIDENCE_COMPRESS_OWNER_MANIFESTS=0 opts out. */
    cfg->offline.storage.compress_owner_manifests = true;
  }

  cfg->resource_limit.cpu_limit_percent = 1u;
  cfg->resource_limit.memory_limit_mb = 100u;
  cfg->resource_limit.emergency_cpu_limit = 5u;
  cfg->resource_limit.pmfe_scans_per_min = 3u;
  cfg->resource_limit.webshell_scan_mb_per_min = 64u;
  cfg->resource_limit.shellcode_packets_per_sec = 2000u;
  cfg->resource_limit.low_priority_keep_percent_under_pressure = 5u;

  cfg->health_monitor.enabled = true;
  snprintf(cfg->health_monitor.profile, sizeof(cfg->health_monitor.profile), "%s", "basic");
  cfg->health_monitor.interval_s = 60u;
  cfg->health_monitor.expires_at_unix_ms = 0u;
  cfg->health_monitor.request_id[0] = '\0';
  cfg->health_monitor.steady_backoff_enabled = true;
  cfg->health_monitor.heartbeat_interval_s = 60u;

  snprintf(cfg->logging.level, sizeof(cfg->logging.level), "%s", "info");
#ifdef _WIN32
  snprintf(cfg->logging.log_dir, sizeof(cfg->logging.log_dir), "%s",
           "C:\\Program Files\\FDSecurity\\logs");
#else
  snprintf(cfg->logging.log_dir, sizeof(cfg->logging.log_dir), "%s", "/var/log/edr");
#endif
  cfg->logging.max_log_size_mb = 50u;
  cfg->logging.max_log_files = 3u;

  cfg->shellcode_detector.enabled = false;
  cfg->shellcode_detector.windivert_priority = -1000;
  cfg->shellcode_detector.max_payload_inspect = 16384u;
  cfg->shellcode_detector.alert_threshold = 0.70;
  cfg->shellcode_detector.auto_isolate_threshold = 0.95;
  cfg->shellcode_detector.auto_isolate_execute = false;
  cfg->shellcode_detector.heuristic_score_scale = 1.0;
  cfg->shellcode_detector.pmfe_followup_enabled = true;
  cfg->shellcode_detector.pmfe_heuristic_threshold = 0.90;
  cfg->shellcode_detector.flow_scan_first_bytes = 65536u;
  cfg->shellcode_detector.reassembly_max_flows = 512u;
  cfg->shellcode_detector.reassembly_memory_limit_kb = 16384u;
  cfg->shellcode_detector.reassembly_idle_timeout_s = 30u;
  cfg->shellcode_detector.scan_tls_appdata = false;
  cfg->shellcode_detector.exclude_self_traffic = true;
  cfg->shellcode_detector.yara_rules_reload_interval_s = 300u;
  cfg->shellcode_detector.monitor_smb = true;
  cfg->shellcode_detector.monitor_rdp = true;
  cfg->shellcode_detector.monitor_winrm = true;
  cfg->shellcode_detector.monitor_msrpc = true;
  cfg->shellcode_detector.monitor_ldap = true;
  cfg->shellcode_detector.monitor_tls = true;
  cfg->shellcode_detector.detector_threads = 2u;
  cfg->shellcode_detector.scan_queue_capacity = 256u;
  cfg->shellcode_detector.windivert_queue_length = 8192u;
  cfg->shellcode_detector.windivert_queue_size_kb = 8192u;
  cfg->shellcode_detector.windivert_queue_time_ms = 2000u;
  /* 默认指向 bundled 规则目录（开发态相对路径；安装器写入部署绝对路径）。
   * YARA 缺失或目录无规则时，shellcode_known 自动回退内置匹配器。 */
  snprintf(cfg->shellcode_detector.yara_rules_dir, sizeof(cfg->shellcode_detector.yara_rules_dir), "%s",
           "src/shellcode_detector/rules");
  cfg->shellcode_detector.forensic_dir[0] = '\0';
  cfg->shellcode_detector.forensic_save_pcap = false;
  cfg->shellcode_detector.evidence_preview_bytes = 0u;
  cfg->shellcode_detector.forensic_ring_slots = 0u;
  cfg->shellcode_detector.forensic_ring_max_packet_bytes = 2048u;
  cfg->shellcode_detector.windivert_tcp_ports[0] = '\0';
  cfg->shellcode_detector.windivert_ports_is_custom = false;
  cfg->shellcode_detector.windivert_tcp_ports_parsed_count = 0;

  cfg->net_fanout.enabled = false;
  cfg->net_fanout.window_s = 120u;
  cfg->net_fanout.distinct_ip_threshold = 50u;
  cfg->net_fanout.ports[0] = '\0';
  cfg->webshell_detector.enabled = false;
  cfg->webshell_detector.discovery_interval_s = 1800u;
  cfg->webshell_detector.iis_config_path[0] = '\0';
  cfg->webshell_detector.roots[0] = '\0';
  cfg->webshell_detector.max_watch_dirs = 64u;
  cfg->webshell_detector.monitor_subdirs = true;
  cfg->webshell_detector.webshell_rules_dir[0] = '\0';
  cfg->webshell_detector.scan_threads = 2u;
  cfg->webshell_detector.max_file_size_mb = 10u;
  cfg->webshell_detector.defer_retry_ms = 1000u;
  cfg->webshell_detector.alert_threshold = 0.50;
  cfg->webshell_detector.l2_review_threshold = 0.80;
  cfg->webshell_detector.upload_webshell_files = true;
  cfg->webshell_detector.upload_timeout_s = 60u;
  cfg->webshell_detector.max_upload_size_mb = 10u;

  cfg->command.allow_dangerous = false;
  cfg->command.allow_rtq_readonly = true;
  cfg->command.allow_lifecycle_maintenance = true;
  cfg->command.rtr_shell_allowlist[0] = '\0';
  cfg->command.rtr_shell_max_timeout_sec = 60u;
  cfg->command.signing_public_key_path[0] = '\0';
  cfg->command.isolate_allow_cidrs[0] = '\0';
  cfg->command.isolate_allow_ports[0] = '\0';
  cfg->command.signing_public_key_pem[0] = '\0';
  cfg->command.forensic_yara_rules_dir[0] = '\0';
  cfg->forensic_auto.enabled = false;
  cfg->forensic_auto.cooldown_s = 30u;
  cfg->forensic_auto.per_pid_cooldown_s = 300u;
  cfg->forensic_auto.max_per_hour = 20u;
  cfg->forensic_auto.trigger_on_p0 = true;
  cfg->forensic_auto.collect_process_tree = true;

  snprintf(cfg->platform.rest_user_id, sizeof(cfg->platform.rest_user_id), "%s", "edr-agent");
  cfg->config_signing.signature_required = false;
  cfg->config_signing.signing_key_id[0] = '\0';
  cfg->config_signing.public_key_pem[0] = '\0';
  cfg->platform.http2_enabled = false;
  cfg->platform.http2_require = false;
  cfg->platform.control_http2_enabled = false;
  cfg->platform.control_http2_require = false;
  cfg->platform.control_http1_fallback = true;
  cfg->platform.control_stream_enabled = true;
  cfg->platform.long_poll_fallback = true;
  cfg->platform.report_events_v2_enabled = true;
  snprintf(cfg->platform.data_plane_encoding, sizeof(cfg->platform.data_plane_encoding), "%s", "protobuf");
  snprintf(cfg->platform.data_plane_compression, sizeof(cfg->platform.data_plane_compression), "%s", "identity");
  snprintf(cfg->platform.control_dict_version, sizeof(cfg->platform.control_dict_version), "%s", "edr-zstd-dict-v1");
  snprintf(cfg->platform.control_schema_version, sizeof(cfg->platform.control_schema_version), "%s", "edr-control-schema-v1");
  snprintf(cfg->platform.control_profile_id, sizeof(cfg->platform.control_profile_id), "%s",
           "default-http1-protobuf");
  snprintf(cfg->platform.qos_dscp, sizeof(cfg->platform.qos_dscp), "%s", "AF21");
  snprintf(cfg->platform.telemetry_threshold, sizeof(cfg->platform.telemetry_threshold), "%s", "medium");
  cfg->platform.telemetry_sampling_pct = 100u;
  cfg->platform.backpressure_enabled = true;
  snprintf(cfg->platform.proxy_mode, sizeof(cfg->platform.proxy_mode), "%s", "auto");
  cfg->platform.request_signing.enabled = false;
  cfg->platform.request_signing.key_id[0] = '\0';
  cfg->platform.request_signing.secret[0] = '\0';

  cfg->attack_surface.enabled = false;
  cfg->attack_surface.listeners_enabled = true;
  cfg->attack_surface.public_service_enabled = true;
  cfg->attack_surface.local_admins_enabled = true;
  cfg->attack_surface.services_enabled = true;
  cfg->attack_surface.shares_enabled = true;
  cfg->attack_surface.browser_enabled = false;
  cfg->attack_surface.software_enabled = true;
  cfg->attack_surface.defender_enabled = true;
  cfg->attack_surface.egress_enabled = true;
  cfg->attack_surface.host_profile_enabled = true;
  cfg->attack_surface.credential_exposure_enabled = true;
  cfg->attack_surface.port_interval_s = 1800u;
  cfg->attack_surface.conn_interval_s = 1800u;
  cfg->attack_surface.service_interval_s = 7200u;
  cfg->attack_surface.policy_interval_s = 14400u;
  cfg->attack_surface.full_snapshot_interval_s = 21600u;
  cfg->attack_surface.outbound_top_n = 128u;
  cfg->attack_surface.egress_top_n = 32u;
  cfg->attack_surface.outbound_exclude_loopback = true;
  snprintf(cfg->attack_surface.geoip_db_path, sizeof(cfg->attack_surface.geoip_db_path), "%s",
           "/opt/edr/data/GeoLite2-City.mmdb");
  cfg->attack_surface.firewall_rule_detail_max = 500u;
  cfg->attack_surface.high_risk_immediate_ports = NULL;
  cfg->attack_surface.high_risk_immediate_ports_count = 0;
  cfg->attack_surface.etw_refresh_triggers_snapshot = false;
  cfg->attack_surface.etw_refresh_debounce_s = 60u;
  cfg->attack_surface.win_listen_cache_ttl_ms = 2000u;
  cfg->auth_monitor.logon_anomaly_enabled = true;
  cfg->auth_monitor.brute_force_threshold = 5u;

  cfg->self_protect.anti_debug = false;
  cfg->self_protect.job_object_windows = false;
  cfg->self_protect.watchdog_log_interval_s = 0u;
  cfg->self_protect.event_bus_pressure_warn_pct = 90u;
  cfg->self_protect.subsystem_stale_timeout_s = 0u;
  cfg->self_protect.watchdog_process = false;
  cfg->self_protect.watchdog_heartbeat_interval_s = 5u;
  cfg->self_protect.watchdog_stale_timeout_s = 30u;
  cfg->self_protect.watchdog_max_restarts_per_min = 5u;
  cfg->self_protect.watchdog_heartbeat_path[0] = '\0';

  cfg->pmfe.idle_scan_enabled = false;
  cfg->pmfe.idle_scan_interval_min = 30u;
  cfg->pmfe.idle_scan_max_procs = 8u;
  cfg->pmfe.idle_cpu_threshold = 15.0;
  cfg->pmfe.idle_skip_on_battery = true;
  cfg->pmfe.stomp_bytes = 64u;
  cfg->pmfe.yara_enabled = true;
  cfg->pmfe.dns_scan_enabled = true;
  cfg->pmfe.linux_anon_exec_only = false;
  cfg->pmfe.target_outbound_hosts = true;
  cfg->pmfe.target_linux_unbacked_exec = true;
  cfg->pmfe.target_profile_browsers = true;
  cfg->pmfe.target_profile_office = true;
  cfg->pmfe.target_profile_lolbins = true;
  cfg->pmfe.target_custom_procs[0] = '\0';
  cfg->pmfe.skip_idle_above_rss_mb = 4096u;

  cfg->local_baseline.enabled = true;
  snprintf(cfg->local_baseline.cohort_tag, sizeof(cfg->local_baseline.cohort_tag), "%s", "default");
  cfg->local_baseline.staging_hours = 24u;
  cfg->local_baseline.rollback_hours = 48u;
  cfg->local_baseline.maintenance_until_unix_ms = 0;
  cfg->local_baseline.trusted_publishers[0] = '\0';
}

static void load_command(toml_table_t *t, EdrConfig *cfg) {
  toml_datum_t d = toml_bool_in(t, "allow_dangerous");
  if (d.ok) {
    cfg->command.allow_dangerous = d.u.b ? true : false;
  }
  d = toml_bool_in(t, "allow_rtq_readonly");
  if (d.ok) {
    cfg->command.allow_rtq_readonly = d.u.b ? true : false;
  }
  d = toml_bool_in(t, "allow_lifecycle_maintenance");
  if (d.ok) {
    cfg->command.allow_lifecycle_maintenance = d.u.b ? true : false;
  }
  take_string(toml_string_in(t, "rtr_shell_allowlist"), cfg->command.rtr_shell_allowlist,
              sizeof(cfg->command.rtr_shell_allowlist));
  take_string(toml_string_in(t, "signing_public_key_path"), cfg->command.signing_public_key_path,
              sizeof(cfg->command.signing_public_key_path));
  take_string(toml_string_in(t, "signing_public_key_pem"), cfg->command.signing_public_key_pem,
              sizeof(cfg->command.signing_public_key_pem));
  take_string(toml_string_in(t, "forensic_yara_rules_dir"), cfg->command.forensic_yara_rules_dir,
              sizeof(cfg->command.forensic_yara_rules_dir));
  take_string(toml_string_in(t, "isolate_allow_cidrs"), cfg->command.isolate_allow_cidrs,
              sizeof(cfg->command.isolate_allow_cidrs));
  take_string(toml_string_in(t, "isolate_allow_ports"), cfg->command.isolate_allow_ports,
              sizeof(cfg->command.isolate_allow_ports));
  {
    toml_datum_t mt = toml_int_in(t, "rtr_shell_max_timeout_sec");
    if (mt.ok && mt.u.i >= 1 && mt.u.i <= 300) {
      cfg->command.rtr_shell_max_timeout_sec = (uint32_t)mt.u.i;
    }
  }
  toml_table_t *rt = toml_table_in(t, "rtr_shell");
  if (rt) {
    take_string(toml_string_in(rt, "allowlist"), cfg->command.rtr_shell_allowlist,
                sizeof(cfg->command.rtr_shell_allowlist));
    take_string_array_csv(toml_array_in(rt, "allowlist"), cfg->command.rtr_shell_allowlist,
                          sizeof(cfg->command.rtr_shell_allowlist));
    toml_datum_t mt = toml_int_in(rt, "max_timeout_sec");
    if (mt.ok && mt.u.i >= 1 && mt.u.i <= 300) {
      cfg->command.rtr_shell_max_timeout_sec = (uint32_t)mt.u.i;
    }
  }
}

static void load_forensic_auto(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->forensic_auto.enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "cooldown_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 3600) {
      cfg->forensic_auto.cooldown_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "per_pid_cooldown_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 86400) {
      cfg->forensic_auto.per_pid_cooldown_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "max_per_hour");
    if (d.ok && d.u.i >= 0 && d.u.i <= 10000) {
      cfg->forensic_auto.max_per_hour = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "trigger_on_p0");
    if (d.ok) {
      cfg->forensic_auto.trigger_on_p0 = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "collect_process_tree");
    if (d.ok) {
      cfg->forensic_auto.collect_process_tree = d.u.b ? true : false;
    }
  }
}

static void load_platform(toml_table_t *t, EdrConfig *cfg) {
  int control_http2_enabled_set = 0;
  int control_http2_require_set = 0;
  int control_http1_fallback_set = 0;
  take_string(toml_string_in(t, "rest_base_url"), cfg->platform.rest_base_url,
              sizeof(cfg->platform.rest_base_url));
  take_string(toml_string_in(t, "base_urls_csv"), cfg->platform.base_urls_csv,
              sizeof(cfg->platform.base_urls_csv));
  take_string(toml_string_in(t, "rest_user_id"), cfg->platform.rest_user_id,
              sizeof(cfg->platform.rest_user_id));
  take_string(toml_string_in(t, "rest_bearer_token"), cfg->platform.rest_bearer_token,
              sizeof(cfg->platform.rest_bearer_token));
  {
    toml_datum_t d = toml_bool_in(t, "http2_enabled");
    if (d.ok) {
      cfg->platform.http2_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "http2_require");
    if (d.ok) {
      cfg->platform.http2_require = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "control_http2_enabled");
    if (d.ok) {
      cfg->platform.control_http2_enabled = d.u.b ? true : false;
      control_http2_enabled_set = 1;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "control_http2_require");
    if (d.ok) {
      cfg->platform.control_http2_require = d.u.b ? true : false;
      control_http2_require_set = 1;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "control_http1_fallback");
    if (d.ok) {
      cfg->platform.control_http1_fallback = d.u.b ? true : false;
      control_http1_fallback_set = 1;
    }
  }
  if (!control_http2_enabled_set) {
    cfg->platform.control_http2_enabled = cfg->platform.http2_enabled;
  }
  if (!control_http2_require_set) {
    cfg->platform.control_http2_require = cfg->platform.http2_require;
  }
  if (!control_http1_fallback_set) {
    cfg->platform.control_http1_fallback = !cfg->platform.control_http2_require;
  }
  if (cfg->platform.control_http2_require) {
    cfg->platform.control_http2_enabled = true;
    cfg->platform.control_http1_fallback = false;
  }
  {
    toml_datum_t d = toml_bool_in(t, "control_stream_enabled");
    if (d.ok) {
      cfg->platform.control_stream_enabled = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "long_poll_fallback");
    if (d.ok) {
      cfg->platform.long_poll_fallback = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "report_events_v2_enabled");
    if (d.ok) {
      cfg->platform.report_events_v2_enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "data_plane_encoding"), cfg->platform.data_plane_encoding,
              sizeof(cfg->platform.data_plane_encoding));
  take_string(toml_string_in(t, "data_plane_compression"), cfg->platform.data_plane_compression,
              sizeof(cfg->platform.data_plane_compression));
  take_string(toml_string_in(t, "control_dict_version"), cfg->platform.control_dict_version,
              sizeof(cfg->platform.control_dict_version));
  take_string(toml_string_in(t, "control_schema_version"), cfg->platform.control_schema_version,
              sizeof(cfg->platform.control_schema_version));
  take_string(toml_string_in(t, "control_profile_id"), cfg->platform.control_profile_id,
              sizeof(cfg->platform.control_profile_id));
  take_string(toml_string_in(t, "qos_dscp"), cfg->platform.qos_dscp,
              sizeof(cfg->platform.qos_dscp));
  take_string(toml_string_in(t, "telemetry_threshold"), cfg->platform.telemetry_threshold,
              sizeof(cfg->platform.telemetry_threshold));
  {
    toml_datum_t d = toml_int_in(t, "telemetry_sampling_pct");
    if (d.ok) {
      cfg->platform.telemetry_sampling_pct = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "backpressure_enabled");
    if (d.ok) {
      cfg->platform.backpressure_enabled = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "proxy_mode"), cfg->platform.proxy_mode,
              sizeof(cfg->platform.proxy_mode));
  take_string(toml_string_in(t, "proxy_url"), cfg->platform.proxy_url,
              sizeof(cfg->platform.proxy_url));
  take_string(toml_string_in(t, "relay_url"), cfg->platform.relay_url,
              sizeof(cfg->platform.relay_url));
  {
    toml_table_t *rs = toml_table_in(t, "request_signing");
    if (rs) {
      toml_datum_t d = toml_bool_in(rs, "enabled");
      if (d.ok) {
        cfg->platform.request_signing.enabled = d.u.b ? true : false;
      }
      take_string(toml_string_in(rs, "key_id"), cfg->platform.request_signing.key_id,
                  sizeof(cfg->platform.request_signing.key_id));
      take_string(toml_string_in(rs, "secret"), cfg->platform.request_signing.secret,
                  sizeof(cfg->platform.request_signing.secret));
    }
  }
}

static void load_config_signing(toml_table_t *t, EdrConfig *cfg) {
  toml_datum_t d = toml_bool_in(t, "signature_required");
  if (d.ok) {
    cfg->config_signing.signature_required = d.u.b ? true : false;
  }
  take_string(toml_string_in(t, "signing_key_id"), cfg->config_signing.signing_key_id,
              sizeof(cfg->config_signing.signing_key_id));
  take_string(toml_string_in(t, "public_key_pem"), cfg->config_signing.public_key_pem,
              sizeof(cfg->config_signing.public_key_pem));
  if (cfg->config_signing.public_key_pem[0]) {
    char expanded[sizeof(cfg->config_signing.public_key_pem)];
    size_t o = 0u;
    for (size_t i = 0u; cfg->config_signing.public_key_pem[i] && o + 1u < sizeof(expanded); i++) {
      if (cfg->config_signing.public_key_pem[i] == '\\' && cfg->config_signing.public_key_pem[i + 1u] == 'n') {
        expanded[o++] = '\n';
        i++;
      } else {
        expanded[o++] = cfg->config_signing.public_key_pem[i];
      }
    }
    expanded[o] = '\0';
    snprintf(cfg->config_signing.public_key_pem, sizeof(cfg->config_signing.public_key_pem), "%s", expanded);
  }
}

static void load_attack_surface(toml_table_t *t, EdrConfig *cfg) {
  free(cfg->attack_surface.high_risk_immediate_ports);
  cfg->attack_surface.high_risk_immediate_ports = NULL;
  cfg->attack_surface.high_risk_immediate_ports_count = 0;

  {
    toml_datum_t d = toml_bool_in(t, "enabled");
    if (d.ok) {
      cfg->attack_surface.enabled = d.u.b ? true : false;
    }
  }
  policy_bool_value(t, "listeners_enabled", &cfg->attack_surface.listeners_enabled);
  policy_bool_value(t, "public_service_enabled", &cfg->attack_surface.public_service_enabled);
  policy_bool_value(t, "local_admins_enabled", &cfg->attack_surface.local_admins_enabled);
  policy_bool_value(t, "services_enabled", &cfg->attack_surface.services_enabled);
  policy_bool_value(t, "shares_enabled", &cfg->attack_surface.shares_enabled);
  policy_bool_value(t, "browser_enabled", &cfg->attack_surface.browser_enabled);
  policy_bool_value(t, "software_enabled", &cfg->attack_surface.software_enabled);
  policy_bool_value(t, "defender_enabled", &cfg->attack_surface.defender_enabled);
  policy_bool_value(t, "egress_enabled", &cfg->attack_surface.egress_enabled);
  policy_bool_value(t, "host_profile_enabled", &cfg->attack_surface.host_profile_enabled);
  policy_bool_value(t, "credential_exposure_enabled", &cfg->attack_surface.credential_exposure_enabled);
  {
    toml_datum_t d = toml_int_in(t, "port_interval_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.port_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "conn_interval_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.conn_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "service_interval_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.service_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "policy_interval_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.policy_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "full_snapshot_interval_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.full_snapshot_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "outbound_top_n");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.outbound_top_n = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "egress_top_n");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.egress_top_n = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "outbound_exclude_loopback");
    if (d.ok) {
      cfg->attack_surface.outbound_exclude_loopback = d.u.b ? true : false;
    }
  }
  take_string(toml_string_in(t, "geoip_db_path"), cfg->attack_surface.geoip_db_path,
              sizeof(cfg->attack_surface.geoip_db_path));
  {
    toml_datum_t d = toml_int_in(t, "firewall_rule_detail_max");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.firewall_rule_detail_max = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "etw_refresh_triggers_snapshot");
    if (d.ok) {
      cfg->attack_surface.etw_refresh_triggers_snapshot = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "etw_refresh_debounce_s");
    if (d.ok && d.u.i > 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.etw_refresh_debounce_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "win_listen_cache_ttl_ms");
    if (d.ok && d.u.i >= 0 && d.u.i <= 0x7fffffffLL) {
      cfg->attack_surface.win_listen_cache_ttl_ms = (uint32_t)d.u.i;
    }
  }

  {
    toml_array_t *ap = toml_array_in(t, "high_risk_immediate_ports");
    if (ap) {
      int n = toml_array_nelem(ap);
      if (n > 0) {
        uint16_t tmp[EDR_ATTACK_SURFACE_PORTS_MAX];
        int c = 0;
        for (int i = 0; i < n && c < EDR_ATTACK_SURFACE_PORTS_MAX; i++) {
          toml_datum_t p = toml_int_at(ap, i);
          if (!p.ok) {
            fprintf(stderr,
                    "[config] [attack_surface] high_risk_immediate_ports[%d]: expected integer, skipped\n",
                    i);
            continue;
          }
          if (p.u.i < 1 || p.u.i > 65535) {
            fprintf(stderr,
                    "[config] [attack_surface] high_risk_immediate_ports[%d]: out of uint16 range, "
                    "skipped\n",
                    i);
            continue;
          }
          tmp[c++] = (uint16_t)p.u.i;
        }
        if (c > 0) {
          uint16_t *buf = (uint16_t *)malloc((size_t)c * sizeof(uint16_t));
          if (!buf) {
            fprintf(stderr, "[config] [attack_surface]: malloc high_risk_immediate_ports failed\n");
          } else {
            memcpy(buf, tmp, (size_t)c * sizeof(uint16_t));
            cfg->attack_surface.high_risk_immediate_ports = buf;
            cfg->attack_surface.high_risk_immediate_ports_count = (size_t)c;
          }
        }
      }
    }
  }
}

static void load_self_protect(toml_table_t *t, EdrConfig *cfg) {
  {
    toml_datum_t d = toml_bool_in(t, "anti_debug");
    if (d.ok) {
      cfg->self_protect.anti_debug = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "job_object_windows");
    if (d.ok) {
      cfg->self_protect.job_object_windows = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "watchdog_log_interval_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 86400) {
      cfg->self_protect.watchdog_log_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "event_bus_pressure_warn_pct");
    if (d.ok && d.u.i >= 0 && d.u.i <= 100) {
      cfg->self_protect.event_bus_pressure_warn_pct = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "subsystem_stale_timeout_s");
    if (d.ok && d.u.i >= 0 && d.u.i <= 86400) {
      cfg->self_protect.subsystem_stale_timeout_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_bool_in(t, "watchdog_process");
    if (d.ok) {
      cfg->self_protect.watchdog_process = d.u.b ? true : false;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "watchdog_heartbeat_interval_s");
    if (d.ok && d.u.i >= 1 && d.u.i <= 3600) {
      cfg->self_protect.watchdog_heartbeat_interval_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "watchdog_stale_timeout_s");
    if (d.ok && d.u.i >= 2 && d.u.i <= 86400) {
      cfg->self_protect.watchdog_stale_timeout_s = (uint32_t)d.u.i;
    }
  }
  {
    toml_datum_t d = toml_int_in(t, "watchdog_max_restarts_per_min");
    if (d.ok && d.u.i >= 0 && d.u.i <= 1000) {
      cfg->self_protect.watchdog_max_restarts_per_min = (uint32_t)d.u.i;
    }
  }
  take_string(toml_string_in(t, "watchdog_heartbeat_path"), cfg->self_protect.watchdog_heartbeat_path,
              sizeof(cfg->self_protect.watchdog_heartbeat_path));
}

unsigned edr_config_linux_collector_mask(const EdrConfig *cfg) {
  if (!cfg) return 0;
  const char *audit_env = getenv("EDR_LINUX_AUDITD");
  bool legacy = cfg->collection.etw_enabled;
  bool audit = audit_env && audit_env[0] ? audit_env[0] == '1' : cfg->collection.auditd_enabled;
  unsigned mask = 0;
  if (cfg->linux_collectors.inotify < 0 ? legacy : cfg->linux_collectors.inotify == 1) {
    mask |= EDR_LINUX_COLLECT_INOTIFY;
  }
  if (cfg->linux_collectors.auditd < 0 ? legacy && audit : cfg->linux_collectors.auditd == 1) {
    mask |= EDR_LINUX_COLLECT_AUDITD;
  }
  if (cfg->linux_collectors.ebpf < 0 ? legacy && cfg->collection.ebpf_enabled : cfg->linux_collectors.ebpf == 1) {
    mask |= EDR_LINUX_COLLECT_EBPF;
  }
  return mask;
}

static int load_linux_collectors(toml_table_t *table, EdrConfig *cfg) {
  const struct { const char *key; int *value; } fields[] = {
    {"inotify_enabled", &cfg->linux_collectors.inotify},
    {"auditd_enabled", &cfg->linux_collectors.auditd},
    {"ebpf_enabled", &cfg->linux_collectors.ebpf},
  };
  for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); ++i) {
    if (!toml_key_exists(table, fields[i].key)) continue;
    toml_datum_t value = toml_bool_in(table, fields[i].key);
    if (!value.ok) {
      fprintf(stderr, "[config] linux_collectors.%s must be boolean\n", fields[i].key);
      return -1;
    }
    *fields[i].value = value.u.b ? 1 : 0;
  }
  return 0;
}

static int load_evidence_cache_policy(toml_table_t *table, EdrEvidenceCachePolicy *policy) {
  if (!table) return -1;
  const char *key;
  for (int i = 0; (key = toml_key_in(table, i)) != NULL; ++i) {
    if (!strcmp(key, "file_write_coalesce_ms")) {
      toml_datum_t value = toml_int_in(table, key);
      if (!value.ok || value.u.i < 0 || value.u.i > EDR_ORDINARY_WRITE_MAX_MS) return -1;
      policy->file_write_coalesce_ms = (uint32_t)value.u.i;
    } else {
      toml_datum_t value = toml_bool_in(table, key);
      if (!value.ok) return -1;
      if (!strcmp(key, "include_runtime_writes")) policy->include_runtime_writes = value.u.b != 0;
      else if (!strcmp(key, "include_system_dll")) policy->include_system_dll = value.u.b != 0;
      else if (!strcmp(key, "ordinary_dedup")) policy->ordinary_dedup = value.u.b != 0;
      else return -1;
    }
    policy->configured = true;
  }
  return policy->configured ? 0 : -1;
}

EdrError edr_config_load(const char *path, EdrConfig *cfg) {
  if (!cfg) {
    return EDR_ERR_INVALID_ARG;
  }
  edr_config_free_heap(cfg);
  edr_config_apply_defaults(cfg);
  if (!path || !path[0]) {
    apply_detection_policy_env(cfg);
#ifdef _WIN32
    edr_win_listen_apply_config(cfg);
#endif
    return EDR_OK;
  }

  char errbuf[512];
  memset(errbuf, 0, sizeof(errbuf));
  toml_table_t *root = edr_config_parse_file_compat(path, errbuf, (int)sizeof(errbuf));

  if (!root) {
    if (errbuf[0]) {
      fprintf(stderr, "TOML parse error: %s\n", errbuf);
    }
    return EDR_ERR_CONFIG_PARSE;
  }

  {
    toml_table_t *t = toml_table_in(root, "server");
    if (t) {
      load_server(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "agent");
    if (t) {
      load_agent(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "collection");
    if (t) {
      load_collection(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "linux_collectors");
    if ((!t && toml_key_exists(root, "linux_collectors")) || (t && load_linux_collectors(t, cfg) != 0)) {
      toml_free(root);
      return EDR_ERR_CONFIG_PARSE;
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "event_filter");
    if (t) {
      load_event_filter(t, cfg);
    }
  }
  if (toml_key_exists(root, "evidence_cache") &&
      load_evidence_cache_policy(toml_table_in(root, "evidence_cache"), &cfg->evidence_cache) != 0) {
    fprintf(stderr, "[config] invalid evidence_cache policy: expected boolean options and file_write_coalesce_ms in 0..250\n");
    toml_free(root);
    return EDR_ERR_CONFIG_PARSE;
  }
  {
    toml_table_t *t = toml_table_in(root, "preprocessing");
    if (t) {
      load_preprocessing(t, cfg);
    }
  }
  {
		toml_table_t *t = toml_table_in(root, "detection");
		if (t) {
			load_detection(t, cfg);
		}
	}
	{
		toml_table_t *t = toml_table_in(root, "policy_v2");
		if (t) {
			load_policy_v2(t, cfg);
		}
	}
	{
		toml_table_t *t = toml_table_in(root, "correlation");
		if (t) {
			load_correlation(t, cfg);
		}
	}
	{
    toml_table_t *t = toml_table_in(root, "detection_policy");
    if (t) {
      load_detection_policy(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "ave");
    if (t) {
      load_ave(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "upload");
    if (t) {
      load_upload(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "offline");
    if (t) {
      if (load_offline(t, cfg) != 0) { toml_free(root); return EDR_ERR_CONFIG_PARSE; }
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "resource_limit");
    if (t) {
      load_resource_limit(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "health_monitor");
    if (t) {
      load_health_monitor(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "logging");
    if (t) {
      load_logging(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "shellcode_detector");
    if (t) {
      load_shellcode_detector(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "command");
    if (t) {
      load_command(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "forensic_auto");
    if (t) {
      load_forensic_auto(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "platform");
    if (t) {
      load_platform(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "config_signing");
    if (t) {
      load_config_signing(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "attack_surface");
    if (t) {
      load_attack_surface(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "auth_monitor");
    if (t) {
      policy_bool_value(t, "logon_anomaly_enabled", &cfg->auth_monitor.logon_anomaly_enabled);
      toml_datum_t d = toml_int_in(t, "brute_force_threshold");
      if (d.ok && d.u.i >= 1 && d.u.i <= 1000) {
        cfg->auth_monitor.brute_force_threshold = (uint32_t)d.u.i;
      }
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "self_protect");
    if (t) {
      load_self_protect(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "webshell_detector");
    if (t) {
      load_webshell_detector(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "net_fanout");
    if (t) {
      toml_datum_t d = toml_bool_in(t, "enabled");
      if (d.ok) {
        cfg->net_fanout.enabled = d.u.b ? true : false;
      }
      d = toml_int_in(t, "window_s");
      if (d.ok && d.u.i >= 1 && d.u.i <= 3600) {
        cfg->net_fanout.window_s = (uint32_t)d.u.i;
      }
      d = toml_int_in(t, "distinct_ip_threshold");
      if (d.ok && d.u.i >= 1 && d.u.i <= 100000) {
        cfg->net_fanout.distinct_ip_threshold = (uint32_t)d.u.i;
      }
      take_string(toml_string_in(t, "ports"), cfg->net_fanout.ports, sizeof(cfg->net_fanout.ports));
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "pmfe");
    if (t) {
      load_pmfe(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "local_baseline");
    if (t) {
      load_local_baseline(t, cfg);
    }
  }
  {
    toml_table_t *t = toml_table_in(root, "applied_remote_policy");
    if (t) {
      toml_datum_t seq = toml_int_in(t, "sequence");
      take_string(toml_string_in(t, "version"), cfg->applied_remote_policy.version,
                  sizeof(cfg->applied_remote_policy.version));
      take_string(toml_string_in(t, "hash"), cfg->applied_remote_policy.hash,
                  sizeof(cfg->applied_remote_policy.hash));
      if (seq.ok && seq.u.i > 0) cfg->applied_remote_policy.sequence = (uint64_t)seq.u.i;
    }
  }
  toml_free(root);
  edr_config_clamp(cfg);
  apply_detection_policy_env(cfg);
#ifdef _WIN32
  edr_win_listen_apply_config(cfg);
#endif
  return EDR_OK;
}

EdrError edr_config_reload_if_modified(const char *path, EdrConfig *cfg, time_t *mtime_cache,
                                       int *out_reloaded) {
  if (!cfg || !mtime_cache) {
    return EDR_ERR_INVALID_ARG;
  }
  if (out_reloaded) {
    *out_reloaded = 0;
  }
  if (!path || !path[0]) {
    return EDR_OK;
  }
  struct stat st;
  if (stat(path, &st) != 0) {
    return EDR_OK;
  }
  if (*mtime_cache != (time_t)0 && st.st_mtime == *mtime_cache) {
    return EDR_OK;
  }
  EdrConfig candidate = {0};
  EdrError e = edr_config_load(path, &candidate);
  if (e == EDR_OK) {
    edr_config_free_heap(cfg);
    *cfg = candidate;
    *mtime_cache = st.st_mtime;
    if (out_reloaded) {
      *out_reloaded = 1;
    }
  } else {
    edr_config_free_heap(&candidate);
  }
  return e;
}

void edr_config_fingerprint(const char *path, char *out_hex, size_t cap) {
  if (!out_hex || cap < 17u) {
    return;
  }
  out_hex[0] = 0;
  if (!path || !path[0]) {
    return;
  }
  FILE *fp = fopen(path, "rb");
  if (!fp) {
    return;
  }
  uint64_t h = 14695981039346656037ULL;
  unsigned char buf[4096];
  size_t n;
  size_t total = 0;
  while (total < 65536u && (n = fread(buf, 1, sizeof(buf), fp)) > 0u) {
    for (size_t i = 0; i < n; i++) {
      h ^= (uint64_t)buf[i];
      h *= 1099511628211ULL;
    }
    total += n;
  }
  fclose(fp);
  snprintf(out_hex, cap, "%016llx", (unsigned long long)h);
}

/* Only fields owned by edr_agent_apply_remote_policy are materialized from
 * memory. All other values (including secrets and trust settings) are retained
 * from the parsed local source, never copied from environment-derived state. */
typedef enum { POLICY_BOOL, POLICY_OPTIONAL_BOOL, POLICY_STRING, POLICY_INT, POLICY_I64, POLICY_U32, POLICY_U64,
               POLICY_DOUBLE, POLICY_MODE, POLICY_PORTS, POLICY_SUPPRESSION } PolicyValueKind;
enum {
  POLICY_FLAG_NONE             = 0u,
  POLICY_FLAG_REMOTE_TABLE     = 1u << 0,
  POLICY_FLAG_RESTART_REQUIRED = 1u << 1,
};
typedef struct {
  const char *section;
  const char *key;
  size_t offset;
  size_t size;
  PolicyValueKind kind;
  unsigned flags;
  size_t configured_offset;
} PolicyField;
#define POLICY_FIELD(section, key, member, kind) \
  {section, key, offsetof(EdrConfig, member), sizeof(((EdrConfig *)0)->member), POLICY_##kind, POLICY_FLAG_NONE, 0u}
#define POLICY_FIELD_REMOTE(section, key, member, kind, flags) \
  {section, key, offsetof(EdrConfig, member), sizeof(((EdrConfig *)0)->member), POLICY_##kind, (flags), 0u}
#define POLICY_FIELD_REMOTE_CFG(section, key, member, kind, flags, cfg_member) \
  {section, key, offsetof(EdrConfig, member), sizeof(((EdrConfig *)0)->member), POLICY_##kind, (flags), offsetof(EdrConfig, cfg_member)}
static const PolicyField policy_fields[] = {
  POLICY_FIELD("applied_remote_policy", "version", applied_remote_policy.version, STRING),
  POLICY_FIELD("applied_remote_policy", "hash", applied_remote_policy.hash, STRING),
  POLICY_FIELD("applied_remote_policy", "sequence", applied_remote_policy.sequence, U64),
  POLICY_FIELD("preprocessing", "rules_version", preprocessing.rules_version, STRING),
  POLICY_FIELD("detection_policy", "source", detection_policy.source, STRING),
  POLICY_FIELD("detection_policy", "audit_id", detection_policy.audit_id, STRING),
  POLICY_FIELD("detection_policy", "policy_version", detection_policy.policy_version, STRING),
  POLICY_FIELD("detection_policy", "rollback_version", detection_policy.rollback_version, STRING),
  POLICY_FIELD("detection_policy", "fp_policy_version", detection_policy.fp_policy_version, STRING),
  POLICY_FIELD("detection_policy", "fp_rollback_version", detection_policy.fp_rollback_version, STRING),
  POLICY_FIELD("detection_policy", "rmm_policy_version", detection_policy.rmm_policy_version, STRING),
  POLICY_FIELD("detection_policy", "rmm_rollback_version", detection_policy.rmm_rollback_version, STRING),
  POLICY_FIELD("detection_policy", "allow_paths", detection_policy.allow_paths, STRING),
  POLICY_FIELD("detection_policy", "script_dirs", detection_policy.script_dirs, STRING),
  POLICY_FIELD("detection_policy", "management_tools", detection_policy.management_tools, STRING),
  POLICY_FIELD("detection_policy", "fp_feedback", detection_policy.fp_feedback, STRING),
  POLICY_FIELD("detection_policy", "suppression", detection_policy.suppression_rules, SUPPRESSION),
  POLICY_FIELD("collection", "etw_enabled", collection.etw_enabled, BOOL),
  POLICY_FIELD("collection", "etw_dns_client_provider", collection.etw_dns_client_provider, BOOL),
  POLICY_FIELD("collection", "etw_powershell_provider", collection.etw_powershell_provider, BOOL),
  POLICY_FIELD("collection", "etw_amsi_provider", collection.etw_amsi_provider, BOOL),
  POLICY_FIELD("collection", "etw_schannel_provider", collection.etw_schannel_provider, BOOL),
  POLICY_FIELD("collection", "etw_security_audit_provider", collection.etw_security_audit_provider, BOOL),
  POLICY_FIELD("collection", "etw_wmi_provider", collection.etw_wmi_provider, BOOL),
  POLICY_FIELD("collection", "etw_tcpip_provider", collection.etw_tcpip_provider, BOOL),
  POLICY_FIELD("collection", "etw_firewall_provider", collection.etw_firewall_provider, BOOL),
  POLICY_FIELD("collection", "max_event_queue_size", collection.max_event_queue_size, U32),
  POLICY_FIELD("collection", "adaptive_enabled", collection.adaptive_enabled, BOOL),
  POLICY_FIELD("collection", "adaptive_boost_seconds", collection.adaptive_boost_seconds, U32),
  POLICY_FIELD("collection", "adaptive_min_severity", collection.adaptive_min_severity, U32),
  POLICY_FIELD("collection", "adaptive_admit_budget_per_min", collection.adaptive_admit_budget_per_min, U32),
  POLICY_FIELD("collection", "boost_expires_at_unix_ms", collection.boost_expires_at_unix_ms, U64),
  POLICY_FIELD("linux_collectors", "inotify_enabled", linux_collectors.inotify, OPTIONAL_BOOL),
  POLICY_FIELD("linux_collectors", "auditd_enabled", linux_collectors.auditd, OPTIONAL_BOOL),
  POLICY_FIELD("linux_collectors", "ebpf_enabled", linux_collectors.ebpf, OPTIONAL_BOOL),
  POLICY_FIELD("event_filter", "enabled", event_filter.enabled, BOOL),
  POLICY_FIELD("event_filter", "version", event_filter.version, STRING),
  POLICY_FIELD("event_filter", "agent_internal_forensic", event_filter.agent_internal_forensic, BOOL),
  POLICY_FIELD("event_filter", "low_value_file_process", event_filter.low_value_file_process, BOOL),
  POLICY_FIELD("event_filter", "low_value_file_suffix", event_filter.low_value_file_suffix, BOOL),
  POLICY_FIELD("event_filter", "temp_xml", event_filter.temp_xml, BOOL),
  POLICY_FIELD("event_filter", "low_value_process_names", event_filter.low_value_process_names, STRING),
  POLICY_FIELD("event_filter", "low_value_suffixes", event_filter.low_value_suffixes, STRING),
  POLICY_FIELD("event_filter", "temp_xml_patterns", event_filter.temp_xml_patterns, STRING),
  POLICY_FIELD("event_filter", "agent_internal_patterns", event_filter.agent_internal_patterns, STRING),
  POLICY_FIELD("event_filter", "low_value_noise_dirs", event_filter.low_value_noise_dirs, STRING),
  POLICY_FIELD("event_filter", "low_value_process_path_rules", event_filter.low_value_process_path_rules, STRING),
  POLICY_FIELD("event_filter", "builtin_windows_noise", event_filter.builtin_windows_noise, BOOL),
  POLICY_FIELD("event_filter", "builtin_registry_noise", event_filter.builtin_registry_noise, BOOL),
  POLICY_FIELD("event_filter", "powershell_startup_cache_noise", event_filter.powershell_startup_cache_noise, BOOL),
  POLICY_FIELD("event_filter", "low_value_registry_keys", event_filter.low_value_registry_keys, STRING),
  POLICY_FIELD("event_filter", "noise_exclude_paths", event_filter.noise_exclude_paths, STRING),
  POLICY_FIELD("event_filter", "noise_exclude_processes", event_filter.noise_exclude_processes, STRING),
  POLICY_FIELD("evidence_cache", "include_runtime_writes", evidence_cache.include_runtime_writes, BOOL),
  POLICY_FIELD("evidence_cache", "include_system_dll", evidence_cache.include_system_dll, BOOL),
  POLICY_FIELD("evidence_cache", "ordinary_dedup", evidence_cache.ordinary_dedup, BOOL),
  POLICY_FIELD("evidence_cache", "file_write_coalesce_ms", evidence_cache.file_write_coalesce_ms, U32),
  POLICY_FIELD("detection", "auto_profile", detection.auto_profile, BOOL),
  POLICY_FIELD("detection", "shellcode_mode", detection.shellcode_mode, INT),
  POLICY_FIELD("detection", "webshell_mode", detection.webshell_mode, INT),
  POLICY_FIELD("detection", "pmfe_mode", detection.pmfe_mode, INT),
  POLICY_FIELD("correlation", "enabled", correlation.enabled, BOOL),
  POLICY_FIELD("correlation", "inject_feedback_enabled", correlation.inject_feedback_enabled, BOOL),
  POLICY_FIELD("policy_v2", "credential_mode", policy_v2.credential_mode, MODE),
  POLICY_FIELD("policy_v2", "lateral_mode", policy_v2.lateral_mode, MODE),
  POLICY_FIELD("policy_v2", "privilege_mode", policy_v2.privilege_mode, MODE),
  POLICY_FIELD("policy_v2", "evasion_mode", policy_v2.evasion_mode, MODE),
  POLICY_FIELD("policy_v2", "persistence_mode", policy_v2.persistence_mode, MODE),
  POLICY_FIELD("policy_v2", "script_mode", policy_v2.script_mode, MODE),
  POLICY_FIELD("policy_v2", "webshell_mode", policy_v2.webshell_mode, MODE),
  POLICY_FIELD("policy_v2", "exfil_mode", policy_v2.exfil_mode, MODE),
  POLICY_FIELD("policy_v2", "impact_mode", policy_v2.impact_mode, MODE),
  POLICY_FIELD("policy_v2", "ransomware_behavior", policy_v2.ransomware_behavior, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_mass_write", policy_v2.ransomware_mass_write, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_vss", policy_v2.ransomware_vss, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_spread", policy_v2.ransomware_spread, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_honey", policy_v2.ransomware_honey, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_managed_bait", policy_v2.ransomware_managed_bait, BOOL),
  POLICY_FIELD("policy_v2", "ransomware_managed_bait_locations", policy_v2.ransomware_managed_bait_locations, STRING),
  POLICY_FIELD("policy_v2", "ransomware_managed_bait_interval_s", policy_v2.ransomware_managed_bait_interval_s, U32),
  POLICY_FIELD("policy_v2", "ransomware_auto_contain_mode", policy_v2.ransomware_auto_contain_mode, STRING),
  POLICY_FIELD("policy_v2", "ransomware_forensic", policy_v2.ransomware_forensic, BOOL),
  POLICY_FIELD("webshell_detector", "roots", webshell_detector.roots, STRING),
  POLICY_FIELD("webshell_detector", "upload_webshell_files", webshell_detector.upload_webshell_files, BOOL),
  POLICY_FIELD("webshell_detector", "alert_threshold", webshell_detector.alert_threshold, DOUBLE),
  POLICY_FIELD("webshell_detector", "max_file_size_mb", webshell_detector.max_file_size_mb, U32),
  POLICY_FIELD("webshell_detector", "max_upload_size_mb", webshell_detector.max_upload_size_mb, U32),
  POLICY_FIELD("webshell_detector", "monitor_subdirs", webshell_detector.monitor_subdirs, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_smb", shellcode_detector.monitor_smb, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_rdp", shellcode_detector.monitor_rdp, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_winrm", shellcode_detector.monitor_winrm, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_msrpc", shellcode_detector.monitor_msrpc, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_ldap", shellcode_detector.monitor_ldap, BOOL),
  POLICY_FIELD("shellcode_detector", "monitor_tls", shellcode_detector.monitor_tls, BOOL),
  POLICY_FIELD("shellcode_detector", "scan_tls_appdata", shellcode_detector.scan_tls_appdata, BOOL),
  POLICY_FIELD("shellcode_detector", "exclude_self_traffic", shellcode_detector.exclude_self_traffic, BOOL),
  POLICY_FIELD("shellcode_detector", "flow_scan_first_bytes", shellcode_detector.flow_scan_first_bytes, U32),
  POLICY_FIELD("shellcode_detector", "reassembly_max_flows", shellcode_detector.reassembly_max_flows, U32),
  POLICY_FIELD("shellcode_detector", "windivert_tcp_ports", shellcode_detector.windivert_tcp_ports, STRING),
  POLICY_FIELD("shellcode_detector", "forensic_save_pcap", shellcode_detector.forensic_save_pcap, BOOL),
  POLICY_FIELD("upload", "batch_max_events", upload.batch_max_events, U32),
  POLICY_FIELD("upload", "batch_max_size_mb", upload.batch_max_size_mb, U32),
  POLICY_FIELD("upload", "batch_timeout_s", upload.batch_timeout_s, INT),
  POLICY_FIELD("upload", "max_upload_mbps", upload.max_upload_mbps, U32),
  POLICY_FIELD("resource_limit", "cpu_limit_percent", resource_limit.cpu_limit_percent, U32),
  POLICY_FIELD("resource_limit", "memory_limit_mb", resource_limit.memory_limit_mb, U32),
  POLICY_FIELD("resource_limit", "emergency_cpu_limit", resource_limit.emergency_cpu_limit, U32),
  POLICY_FIELD("resource_limit", "pmfe_scans_per_min", resource_limit.pmfe_scans_per_min, U32),
  POLICY_FIELD("resource_limit", "webshell_scan_mb_per_min", resource_limit.webshell_scan_mb_per_min, U32),
  POLICY_FIELD("resource_limit", "shellcode_packets_per_sec", resource_limit.shellcode_packets_per_sec, U32),
  POLICY_FIELD("resource_limit", "low_priority_keep_percent_under_pressure", resource_limit.low_priority_keep_percent_under_pressure, U32),
  POLICY_FIELD("health_monitor", "enabled", health_monitor.enabled, BOOL),
  POLICY_FIELD("health_monitor", "profile", health_monitor.profile, STRING),
  POLICY_FIELD("health_monitor", "interval_s", health_monitor.interval_s, U32),
  POLICY_FIELD("health_monitor", "expires_at_unix_ms", health_monitor.expires_at_unix_ms, U64),
  POLICY_FIELD("health_monitor", "request_id", health_monitor.request_id, STRING),
  POLICY_FIELD_REMOTE("health_monitor", "steady_backoff_enabled", health_monitor.steady_backoff_enabled, BOOL, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("health_monitor", "heartbeat_interval_s", health_monitor.heartbeat_interval_s, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD("command", "allow_dangerous", command.allow_dangerous, BOOL),
  POLICY_FIELD("command", "allow_rtq_readonly", command.allow_rtq_readonly, BOOL),
  POLICY_FIELD("command", "allow_lifecycle_maintenance", command.allow_lifecycle_maintenance, BOOL),
  POLICY_FIELD("command", "rtr_shell_allowlist", command.rtr_shell_allowlist, STRING),
  POLICY_FIELD("command", "rtr_shell_max_timeout_sec", command.rtr_shell_max_timeout_sec, U32),
  POLICY_FIELD("command", "signing_public_key_path", command.signing_public_key_path, STRING),
  POLICY_FIELD("command", "signing_public_key_pem", command.signing_public_key_pem, STRING),
  POLICY_FIELD("command", "forensic_yara_rules_dir", command.forensic_yara_rules_dir, STRING),
  POLICY_FIELD("command", "isolate_allow_cidrs", command.isolate_allow_cidrs, STRING),
  POLICY_FIELD("command", "isolate_allow_ports", command.isolate_allow_ports, STRING),
  POLICY_FIELD("forensic_auto", "enabled", forensic_auto.enabled, BOOL),
  POLICY_FIELD("forensic_auto", "cooldown_s", forensic_auto.cooldown_s, U32),
  POLICY_FIELD("forensic_auto", "per_pid_cooldown_s", forensic_auto.per_pid_cooldown_s, U32),
  POLICY_FIELD("forensic_auto", "max_per_hour", forensic_auto.max_per_hour, U32),
  POLICY_FIELD("forensic_auto", "trigger_on_p0", forensic_auto.trigger_on_p0, BOOL),
  POLICY_FIELD("forensic_auto", "collect_process_tree", forensic_auto.collect_process_tree, BOOL),
  POLICY_FIELD("platform", "http2_enabled", platform.http2_enabled, BOOL),
  POLICY_FIELD("platform", "http2_require", platform.http2_require, BOOL),
  POLICY_FIELD("platform", "control_http2_enabled", platform.control_http2_enabled, BOOL),
  POLICY_FIELD("platform", "control_http2_require", platform.control_http2_require, BOOL),
  POLICY_FIELD("platform", "control_http1_fallback", platform.control_http1_fallback, BOOL),
  POLICY_FIELD("platform", "control_stream_enabled", platform.control_stream_enabled, BOOL),
  POLICY_FIELD("platform", "long_poll_fallback", platform.long_poll_fallback, BOOL),
  POLICY_FIELD("platform", "report_events_v2_enabled", platform.report_events_v2_enabled, BOOL),
  POLICY_FIELD("platform", "data_plane_encoding", platform.data_plane_encoding, STRING),
  POLICY_FIELD("platform", "data_plane_compression", platform.data_plane_compression, STRING),
  POLICY_FIELD("platform", "control_dict_version", platform.control_dict_version, STRING),
  POLICY_FIELD("platform", "control_schema_version", platform.control_schema_version, STRING),
  POLICY_FIELD("platform", "control_profile_id", platform.control_profile_id, STRING),
  POLICY_FIELD("platform", "qos_dscp", platform.qos_dscp, STRING),
  POLICY_FIELD("platform", "telemetry_threshold", platform.telemetry_threshold, STRING),
  POLICY_FIELD("platform", "telemetry_sampling_pct", platform.telemetry_sampling_pct, U32),
  POLICY_FIELD("platform", "backpressure_enabled", platform.backpressure_enabled, BOOL),
  POLICY_FIELD("platform", "proxy_mode", platform.proxy_mode, STRING),
  POLICY_FIELD("platform", "proxy_url", platform.proxy_url, STRING),
  POLICY_FIELD("platform", "relay_url", platform.relay_url, STRING),
  POLICY_FIELD("ave", "scan_threads", ave.scan_threads, INT),
  POLICY_FIELD("ave", "max_file_size_mb", ave.max_file_size_mb, INT),
  POLICY_FIELD("ave", "sensitivity", ave.sensitivity, STRING),
  POLICY_FIELD("ave", "behavior_monitor_enabled", ave.behavior_monitor_enabled, BOOL),
  POLICY_FIELD("attack_surface", "enabled", attack_surface.enabled, BOOL),
  POLICY_FIELD("attack_surface", "listeners_enabled", attack_surface.listeners_enabled, BOOL),
  POLICY_FIELD("attack_surface", "public_service_enabled", attack_surface.public_service_enabled, BOOL),
  POLICY_FIELD("attack_surface", "local_admins_enabled", attack_surface.local_admins_enabled, BOOL),
  POLICY_FIELD("attack_surface", "services_enabled", attack_surface.services_enabled, BOOL),
  POLICY_FIELD("attack_surface", "shares_enabled", attack_surface.shares_enabled, BOOL),
  POLICY_FIELD("attack_surface", "browser_enabled", attack_surface.browser_enabled, BOOL),
  POLICY_FIELD("attack_surface", "software_enabled", attack_surface.software_enabled, BOOL),
  POLICY_FIELD("attack_surface", "defender_enabled", attack_surface.defender_enabled, BOOL),
  POLICY_FIELD("attack_surface", "egress_enabled", attack_surface.egress_enabled, BOOL),
  POLICY_FIELD("attack_surface", "host_profile_enabled", attack_surface.host_profile_enabled, BOOL),
  POLICY_FIELD("attack_surface", "credential_exposure_enabled", attack_surface.credential_exposure_enabled, BOOL),
  POLICY_FIELD("auth_monitor", "logon_anomaly_enabled", auth_monitor.logon_anomaly_enabled, BOOL),
  POLICY_FIELD("auth_monitor", "brute_force_threshold", auth_monitor.brute_force_threshold, U32),
  POLICY_FIELD("attack_surface", "port_interval_s", attack_surface.port_interval_s, U32),
  POLICY_FIELD("attack_surface", "conn_interval_s", attack_surface.conn_interval_s, U32),
  POLICY_FIELD("attack_surface", "service_interval_s", attack_surface.service_interval_s, U32),
  POLICY_FIELD("attack_surface", "policy_interval_s", attack_surface.policy_interval_s, U32),
  POLICY_FIELD("attack_surface", "full_snapshot_interval_s", attack_surface.full_snapshot_interval_s, U32),
  POLICY_FIELD("attack_surface", "outbound_top_n", attack_surface.outbound_top_n, U32),
  POLICY_FIELD("attack_surface", "egress_top_n", attack_surface.egress_top_n, U32),
  POLICY_FIELD("attack_surface", "outbound_exclude_loopback", attack_surface.outbound_exclude_loopback, BOOL),
  POLICY_FIELD("attack_surface", "geoip_db_path", attack_surface.geoip_db_path, STRING),
  POLICY_FIELD("attack_surface", "firewall_rule_detail_max", attack_surface.firewall_rule_detail_max, U32),
  POLICY_FIELD("attack_surface", "high_risk_immediate_ports", attack_surface.high_risk_immediate_ports, PORTS),
  POLICY_FIELD("attack_surface", "etw_refresh_triggers_snapshot", attack_surface.etw_refresh_triggers_snapshot, BOOL),
  POLICY_FIELD("attack_surface", "etw_refresh_debounce_s", attack_surface.etw_refresh_debounce_s, U32),
  POLICY_FIELD("attack_surface", "win_listen_cache_ttl_ms", attack_surface.win_listen_cache_ttl_ms, U32),
  POLICY_FIELD("self_protect", "event_bus_pressure_warn_pct", self_protect.event_bus_pressure_warn_pct, U32),
  POLICY_FIELD("self_protect", "anti_debug", self_protect.anti_debug, BOOL),
  POLICY_FIELD("self_protect", "subsystem_stale_timeout_s", self_protect.subsystem_stale_timeout_s, U32),
  POLICY_FIELD("self_protect", "watchdog_process", self_protect.watchdog_process, BOOL),
  POLICY_FIELD("self_protect", "watchdog_max_restarts_per_min", self_protect.watchdog_max_restarts_per_min, U32),
  POLICY_FIELD("command.rtr_shell", "allowlist", command.rtr_shell_allowlist, STRING),
  POLICY_FIELD("command.rtr_shell", "max_timeout_sec", command.rtr_shell_max_timeout_sec, U32),
  POLICY_FIELD("pmfe", "idle_scan_enabled", pmfe.idle_scan_enabled, BOOL),
  POLICY_FIELD("pmfe", "idle_scan_interval_min", pmfe.idle_scan_interval_min, U32),
  POLICY_FIELD("pmfe", "idle_scan_max_procs", pmfe.idle_scan_max_procs, U32),
  POLICY_FIELD("pmfe", "idle_cpu_threshold", pmfe.idle_cpu_threshold, DOUBLE),
  POLICY_FIELD("pmfe", "idle_skip_on_battery", pmfe.idle_skip_on_battery, BOOL),
  POLICY_FIELD("pmfe", "stomp_bytes", pmfe.stomp_bytes, U32),
  POLICY_FIELD("pmfe", "yara_enabled", pmfe.yara_enabled, BOOL),
  POLICY_FIELD("pmfe", "dns_scan_enabled", pmfe.dns_scan_enabled, BOOL),
  POLICY_FIELD("pmfe", "linux_anon_exec_only", pmfe.linux_anon_exec_only, BOOL),
  POLICY_FIELD("pmfe", "target_outbound_hosts", pmfe.target_outbound_hosts, BOOL),
  POLICY_FIELD("pmfe", "target_linux_unbacked_exec", pmfe.target_linux_unbacked_exec, BOOL),
  POLICY_FIELD("pmfe", "target_profile_browsers", pmfe.target_profile_browsers, BOOL),
  POLICY_FIELD("pmfe", "target_profile_office", pmfe.target_profile_office, BOOL),
  POLICY_FIELD("pmfe", "target_profile_lolbins", pmfe.target_profile_lolbins, BOOL),
  POLICY_FIELD("pmfe", "target_custom_procs", pmfe.target_custom_procs, STRING),
  POLICY_FIELD("pmfe", "skip_idle_above_rss_mb", pmfe.skip_idle_above_rss_mb, U32),
  POLICY_FIELD("local_baseline", "enabled", local_baseline.enabled, BOOL),
  POLICY_FIELD("local_baseline", "cohort_tag", local_baseline.cohort_tag, STRING),
  POLICY_FIELD("local_baseline", "staging_hours", local_baseline.staging_hours, U32),
  POLICY_FIELD("local_baseline", "rollback_hours", local_baseline.rollback_hours, U32),
  POLICY_FIELD("local_baseline", "maintenance_until_unix_ms", local_baseline.maintenance_until_unix_ms, I64),
  POLICY_FIELD("local_baseline", "trusted_publishers", local_baseline.trusted_publishers, STRING),
  POLICY_FIELD_REMOTE("offline", "max_queue_size_mb", offline.max_queue_size_mb, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "retention_hours", offline.retention_hours, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_max_size_mb", offline.evidence_cache_max_size_mb, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_retention_hours", offline.evidence_cache_retention_hours, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_selected_retention_hours", offline.evidence_cache_selected_retention_hours, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "command_state_owner_budget_mb", offline.command_state_owner_budget_mb, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "storage_min_free_mb", offline.storage_min_free_mb, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_adaptive_retention_enabled", offline.evidence_cache_adaptive_retention_enabled, BOOL, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_adaptive_retention_min_hours", offline.evidence_cache_adaptive_retention_min_hours, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_adaptive_retention_max_hours", offline.evidence_cache_adaptive_retention_max_hours, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("offline", "evidence_cache_adaptive_target_utilization_bps", offline.evidence_cache_adaptive_target_utilization_bps, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("offline", "process_flood_per_min", offline.process_flood_per_min, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE_CFG("offline", "ordinary_history", offline.storage.ordinary_history, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.ordinary_history_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "ordinary_history_engine", offline.storage.ordinary_history_engine, STRING, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.ordinary_history_engine_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "evidence_owner_ranges", offline.storage.evidence_owner_ranges, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.evidence_owner_ranges_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "evidence_field_encrypt", offline.storage.evidence_field_encrypt, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.evidence_field_encrypt_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "p0_post_script_cas", offline.storage.p0_post_script_cas, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.p0_post_script_cas_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "baseline_sidecar_encrypt", offline.storage.baseline_sidecar_encrypt, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.baseline_sidecar_encrypt_configured),
  POLICY_FIELD_REMOTE_CFG("offline", "evidence_cache_compress_owner_manifests", offline.storage.compress_owner_manifests, BOOL, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED, offline.storage.compress_owner_manifests_configured),
  POLICY_FIELD_REMOTE("logging", "level", logging.level, STRING, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("logging", "max_log_size_mb", logging.max_log_size_mb, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("logging", "max_log_files", logging.max_log_files, U32, POLICY_FLAG_REMOTE_TABLE | POLICY_FLAG_RESTART_REQUIRED),
  POLICY_FIELD_REMOTE("net_fanout", "enabled", net_fanout.enabled, BOOL, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("net_fanout", "window_s", net_fanout.window_s, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("net_fanout", "distinct_ip_threshold", net_fanout.distinct_ip_threshold, U32, POLICY_FLAG_REMOTE_TABLE),
  POLICY_FIELD_REMOTE("net_fanout", "ports", net_fanout.ports, STRING, POLICY_FLAG_REMOTE_TABLE),
};
#undef POLICY_FIELD
#undef POLICY_FIELD_REMOTE
#undef POLICY_FIELD_REMOTE_CFG

static void policy_string(FILE *out, const char *value) {
  const unsigned char *p = (const unsigned char *)value;
  fputc('"', out);
  for (; *p; ++p) {
    switch (*p) {
      case '"': fputs("\\\"", out); break;
      case '\\': fputs("\\\\", out); break;
      case '\n': fputs("\\n", out); break;
      case '\r': fputs("\\r", out); break;
      case '\t': fputs("\\t", out); break;
      default:
        if (*p < 32u || *p == 127u) fprintf(out, "\\u%04x", (unsigned)*p);
        else fputc(*p, out);
    }
  }
  fputc('"', out);
}

static void policy_key(FILE *out, const char *key) {
  const unsigned char *p = (const unsigned char *)key;
  for (; *p; ++p) if (!isalnum(*p) && *p != '_' && *p != '-') break;
  if (!*p && key[0]) fputs(key, out);
  else policy_string(out, key);
}

static const PolicyField *policy_field(const char *section, const char *key) {
  size_t i;
  for (i = 0; i < sizeof(policy_fields) / sizeof(policy_fields[0]); ++i)
    if (!strcmp(section, policy_fields[i].section) && !strcmp(key, policy_fields[i].key))
      return &policy_fields[i];
  return NULL;
}

static int policy_suppression_string(FILE *out, const char *start, size_t len, size_t cap) {
  char value[256];
  if (len >= cap || len >= sizeof(value)) return -1;
  for (size_t i = 0; i < len; ++i)
    if ((unsigned char)start[i] < 0x20u) return -1;
  memcpy(value, start, len); value[len] = 0;
  policy_string(out, value);
  return 0;
}

/* Inverse of load_detection_policy_suppression: reject incomplete compact
 * rules before they can replace the durable authority file. */
static int policy_suppression(FILE *out, const EdrConfig *cfg) {
  const char *start = cfg->detection_policy.suppression_rules;
  const char *end = memchr(start, 0, sizeof(cfg->detection_policy.suppression_rules));
  const char *names[] = {"target_rule_id", "process_name", "action", "reason", "contains_all", "contains_none"};
  const size_t caps[] = {96u, 128u, 32u, 96u};
  int written = 0;
  if (!end) return -1;
  fputc('[', out);
  while (start < end) {
    const char *row_end = memchr(start, '\x1e', (size_t)(end - start));
    const char *fields[6], *ends[6];
    size_t count = 0;
    const char *p = start;
    if (!row_end) row_end = end;
    if (row_end == start) return -1;
    do {
      const char *sep = memchr(p, '\x1f', (size_t)(row_end - p));
      if (count == 6u) return -1;
      fields[count] = p; ends[count++] = sep ? sep : row_end;
      if (!sep) break;
      p = sep + 1;
    } while (p <= row_end);
    if (count != 5u && count != 6u) return -1;
    size_t action_len = (size_t)(ends[2] - fields[2]);
    if (!((action_len == 9u && !memcmp(fields[2], "downgrade", 9u)) ||
          (action_len == 4u && !memcmp(fields[2], "drop", 4u)))) return -1;
    if (written++) fputs(", ", out);
    fputc('{', out);
    for (size_t i = 0; i < count; ++i) {
      if (i) fputs(", ", out);
      fprintf(out, "%s = ", names[i]);
      if (i < 4u) {
        if (policy_suppression_string(out, fields[i], (size_t)(ends[i] - fields[i]), caps[i])) return -1;
      } else {
        int tokens = 0;
        p = fields[i];
        fputc('[', out);
        while (p < ends[i]) {
          const char *sep = memchr(p, '\x1d', (size_t)(ends[i] - p));
          const char *token_end = sep ? sep : ends[i];
          if (token_end == p || (sep && sep + 1 == ends[i])) return -1;
          if (tokens++) fputs(", ", out);
          if (policy_suppression_string(out, p, (size_t)(token_end - p), 256u)) return -1;
          p = sep ? sep + 1 : ends[i];
        }
        fputc(']', out);
      }
    }
    fputc('}', out);
    if (row_end != end && row_end + 1 == end) return -1;
    start = row_end == end ? end : row_end + 1;
  }
  fputc(']', out);
  return ferror(out) ? -1 : 0;
}

static int policy_value(FILE *out, const PolicyField *field, const EdrConfig *cfg) {
  const void *value = (const char *)cfg + field->offset;
  static const char *modes[] = {"off", "observe", "alert", "block"};
  size_t i;
  switch (field->kind) {
    case POLICY_BOOL: fputs(*(const bool *)value ? "true" : "false", out); break;
    case POLICY_OPTIONAL_BOOL: fputs(*(const int *)value == 1 ? "true" : "false", out); break;
    case POLICY_STRING: policy_string(out, (const char *)value); break;
    case POLICY_INT: fprintf(out, "%d", *(const int *)value); break;
    case POLICY_I64: fprintf(out, "%lld", (long long)*(const int64_t *)value); break;
    case POLICY_U32: fprintf(out, "%u", *(const uint32_t *)value); break;
    case POLICY_U64: fprintf(out, "%llu", (unsigned long long)*(const uint64_t *)value); break;
    case POLICY_DOUBLE: fprintf(out, "%.2f", *(const double *)value); break;
    case POLICY_MODE: {
      int mode = *(const int *)value;
      policy_string(out, modes[mode >= 0 && mode <= 3 ? mode : 2]);
      break;
    }
    case POLICY_PORTS:
      fputc('[', out);
      for (i = 0; i < cfg->attack_surface.high_risk_immediate_ports_count; ++i) {
        if (i) fputs(", ", out);
        fprintf(out, "%u", cfg->attack_surface.high_risk_immediate_ports[i]);
      }
      fputc(']', out);
      break;
    case POLICY_SUPPRESSION: return policy_suppression(out, cfg);
  }
  return ferror(out) ? -1 : 0;
}

static int policy_table(FILE *, toml_table_t *, const char *, const EdrConfig *, unsigned, int);
static int policy_array(FILE *out, toml_array_t *arr, unsigned depth) {
  int i;
  if (depth > 64u) return -1;
  fputc('[', out);
  for (i = 0; i < toml_array_nelem(arr); ++i) {
    toml_raw_t raw = toml_raw_at(arr, i);
    if (i) fputs(", ", out);
    if (raw) fputs(raw, out);
    else if (toml_array_at(arr, i)) {
      if (policy_array(out, toml_array_at(arr, i), depth + 1u)) return -1;
    } else if (toml_table_at(arr, i)) {
      if (policy_table(out, toml_table_at(arr, i), "", NULL, depth + 1u, 1)) return -1;
    } else return -1;
  }
  fputc(']', out);
  return 0;
}

/* TOML inline tables preserve unknown nested keys and arrays of tables. */
static int policy_table(FILE *out, toml_table_t *table, const char *section,
                        const EdrConfig *cfg, unsigned depth, int inlined) {
  int i, written = 0;
  size_t n;
  const char *key;
  if (depth > 64u) return -1;
  if (inlined) fputc('{', out);
  for (i = 0; table && (key = toml_key_in(table, i)) != NULL; ++i) {
    const PolicyField *field = cfg ? policy_field(section, key) : NULL;
    toml_raw_t raw = toml_raw_in(table, key);
    if (field && field->kind == POLICY_OPTIONAL_BOOL &&
        *(const int *)((const char *)cfg + field->offset) < 0) continue;
    if (inlined && written++) fputs(", ", out);
    policy_key(out, key); fputs(" = ", out);
    if (field) {
      if (policy_value(out, field, cfg)) return -1;
    }
    else if (raw) fputs(raw, out);
    else if (toml_array_in(table, key)) {
      if (policy_array(out, toml_array_in(table, key), depth + 1u)) return -1;
    } else if (toml_table_in(table, key)) {
      char child[512];
      if (snprintf(child, sizeof(child), "%s.%s", section, key) >= (int)sizeof(child)) return -1;
      if (policy_table(out, toml_table_in(table, key), child, cfg, depth + 1u, 1)) return -1;
    } else return -1;
    if (!inlined) fputc('\n', out);
  }
  for (n = 0; cfg && n < sizeof(policy_fields) / sizeof(policy_fields[0]); ++n) {
    const PolicyField *field = &policy_fields[n];
    if (strcmp(section, field->section) || (table && toml_key_exists(table, field->key))) continue;
    if (field->kind == POLICY_OPTIONAL_BOOL &&
        *(const int *)((const char *)cfg + field->offset) < 0) continue;
    /* Do not turn the legacy env-only correlation configuration into an
     * explicit disabled policy unless a remote/local policy configured it. */
    if (!strcmp(section, "correlation") && !cfg->correlation.configured) continue;
    /* Do not emit empty/zero offline.ordinary_history_engine or optional
     * unconfigured flags which would fail strict TOML parsing or pollute files. */
    if (!strcmp(section, "offline")) {
      if (!strcmp(field->key, "ordinary_history_engine") &&
          !cfg->offline.storage.ordinary_history_engine[0]) continue;
      if (!strcmp(field->key, "ordinary_history") &&
          !cfg->offline.storage.ordinary_history_configured &&
          !cfg->offline.storage.ordinary_history) continue;
      if (!strcmp(field->key, "evidence_field_encrypt") &&
          !cfg->offline.storage.evidence_field_encrypt_configured &&
          !cfg->offline.storage.evidence_field_encrypt) continue;
      if (!strcmp(field->key, "evidence_owner_ranges") &&
          !cfg->offline.storage.evidence_owner_ranges_configured &&
          !cfg->offline.storage.evidence_owner_ranges) continue;
      if (!strcmp(field->key, "p0_post_script_cas") &&
          !cfg->offline.storage.p0_post_script_cas_configured &&
          !cfg->offline.storage.p0_post_script_cas) continue;
      if (!strcmp(field->key, "baseline_sidecar_encrypt") &&
          !cfg->offline.storage.baseline_sidecar_encrypt_configured &&
          !cfg->offline.storage.baseline_sidecar_encrypt) continue;
      if (!strcmp(field->key, "evidence_cache_compress_owner_manifests") &&
          !cfg->offline.storage.compress_owner_manifests_configured &&
          cfg->offline.storage.compress_owner_manifests) continue;
      if (!strcmp(field->key, "evidence_cache_adaptive_retention_max_hours") &&
          cfg->offline.evidence_cache_adaptive_retention_max_hours == 0u) continue;
      if (!strcmp(field->key, "evidence_cache_adaptive_target_utilization_bps") &&
          cfg->offline.evidence_cache_adaptive_target_utilization_bps == 0u) continue;
      if (!strcmp(field->key, "evidence_cache_selected_retention_hours") &&
          cfg->offline.evidence_cache_selected_retention_hours == 0u) continue;
      if (!strcmp(field->key, "command_state_owner_budget_mb") &&
          cfg->offline.command_state_owner_budget_mb == 0u) continue;
      if (!strcmp(field->key, "storage_min_free_mb") &&
          cfg->offline.storage_min_free_mb == 0u) continue;
      if (!strcmp(field->key, "process_flood_per_min") &&
          cfg->offline.process_flood_per_min == 2000u) continue;
    }
    if (!strcmp(section, "health_monitor")) {
      if (!strcmp(field->key, "steady_backoff_enabled") &&
          cfg->health_monitor.steady_backoff_enabled) continue;
      if (!strcmp(field->key, "heartbeat_interval_s") &&
          cfg->health_monitor.heartbeat_interval_s == 60u) continue;
    }
    if (!strcmp(section, "policy_v2") &&
        !strcmp(field->key, "ransomware_auto_contain_mode") &&
        strcmp(cfg->policy_v2.ransomware_auto_contain_mode, "kill_tree") != 0 &&
        strcmp(cfg->policy_v2.ransomware_auto_contain_mode, "kill_tree_isolate") != 0) {
      continue;
    }
    if (inlined && written++) fputs(", ", out);
    policy_key(out, field->key); fputs(" = ", out);
    if (policy_value(out, field, cfg)) return -1;
    if (!inlined) fputc('\n', out);
  }
  if (inlined) fputc('}', out);
  return ferror(out) ? -1 : 0;
}

#ifdef _WIN32
/* Existing files can be stricter than installer defaults (including an
 * unprotected, explicit read-only Administrators ACE on last_good_agent.toml).
 * For new files ask Windows for the effective child ACL, without creating a
 * readable placeholder. Only plain allow lists can safely be intersected. */
static int config_limit_acl(const char *path, PACL requested) {
  GENERIC_MAPPING mapping = {FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_GENERIC_EXECUTE, FILE_ALL_ACCESS};
  PSECURITY_DESCRIPTOR sd = NULL, parent = NULL;
  DWORD status = GetNamedSecurityInfoA((LPSTR)path, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                       NULL, NULL, NULL, NULL, &sd);
  HANDLE token = NULL;
  union { TOKEN_USER user; BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE]; } caller;
  BOOL console = requested->AceCount == 3;
  DWORD used;
  BOOL present, defaulted;
  PACL prior = NULL;
  int ok = 0;
  if (status != ERROR_SUCCESS && status != ERROR_FILE_NOT_FOUND) return 0;
  if (status == ERROR_FILE_NOT_FOUND) {
    char dir[2304], *name = NULL;
    DWORD n = GetFullPathNameA(path, sizeof(dir), dir, &name);
    if (!n || n >= sizeof(dir) || !name) return 0;
    if (name > dir + 1 && name[-2] != ':') --name;
    *name = 0;
    if (GetNamedSecurityInfoA(dir, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              NULL, NULL, NULL, NULL, &parent) != ERROR_SUCCESS ||
        !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token) ||
        !CreatePrivateObjectSecurity(parent, NULL, &sd, FALSE, token, &mapping)) goto done;
  }
  if (console && ((!token && !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) ||
                  !GetTokenInformation(token, TokenUser, &caller, sizeof(caller), &used))) goto done;
  if (!GetSecurityDescriptorDacl(sd, &present, &prior, &defaulted) || !present ||
      !prior || !IsValidAcl(prior)) goto done;
  for (DWORD i = requested->AceCount; i > 0; --i) {
    ACCESS_ALLOWED_ACE *grant = NULL;
    DWORD mask = 0;
    if (!GetAce(requested, i - 1, (void **)&grant)) goto done;
    for (DWORD j = 0; j < prior->AceCount; ++j) {
      ACCESS_ALLOWED_ACE *entry = NULL;
      if (!GetAce(prior, j, (void **)&entry) ||
          entry->Header.AceType != ACCESS_ALLOWED_ACE_TYPE) goto done;
      if (entry->Header.AceFlags & INHERIT_ONLY_ACE) continue;
      if (EqualSid(&entry->SidStart, &grant->SidStart) ||
          (console && i == 3 && EqualSid(&entry->SidStart, caller.user.User.Sid))) mask |= entry->Mask;
    }
    MapGenericMask(&mask, &mapping);
    grant->Mask &= mask;
    /* The service or console owner must be able to read back its recovery file. */
    if (i == (console ? 3u : 1u) && !(grant->Mask & FILE_READ_DATA)) goto done;
    if (!grant->Mask && !DeleteAce(requested, i - 1)) goto done;
  }
  ok = requested->AceCount > 0;
done:
  if (token) CloseHandle(token);
  if (parent) {
    LocalFree(parent);
    if (sd) DestroyPrivateObjectSecurity(&sd);
  } else if (sd) LocalFree(sd);
  return ok;
}

/* MoveFileEx keeps the replacement's security descriptor. Apply the installer's
 * protected DACL at CREATE_NEW, before any credential is written. Only a
 * non-elevated console process also needs access as the owner of its file. */
static int config_create_private(const char *path, const char *tmp) {
  BYTE admins[SECURITY_MAX_SID_SIZE];
  DWORD size = sizeof(admins);
  BOOL elevated = FALSE;
  PSECURITY_DESCRIPTOR sd = NULL, actual = NULL;
  PACL expected = NULL, acl = NULL;
  BOOL present, defaulted;
  SECURITY_DESCRIPTOR_CONTROL control;
  DWORD revision;
  int fd = -1;
  if (!CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, admins, &size) ||
      !CheckTokenMembership(NULL, admins, &elevated) ||
      !ConvertStringSecurityDescriptorToSecurityDescriptorA(
          elevated ? "D:P(A;;FA;;;SY)(A;;FA;;;BA)" : "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)",
          SDDL_REVISION_1, &sd, NULL)) {
    errno = EACCES;
    return -1;
  }
  if (!GetSecurityDescriptorDacl(sd, &present, &expected, &defaulted) || !present || !expected ||
      !config_limit_acl(path, expected)) {
    LocalFree(sd);
    fprintf(stderr, "[config] cannot preserve the file ACL during replacement\n");
    errno = EACCES;
    return -1;
  }
  SECURITY_ATTRIBUTES sa = {sizeof(sa), sd, FALSE};
  /* The policy parser reopens the temporary file read-only for validation. */
  HANDLE file = CreateFileA(tmp, GENERIC_WRITE | READ_CONTROL, FILE_SHARE_READ,
                            &sa, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
  if (file == INVALID_HANDLE_VALUE) {
    DWORD error = GetLastError();
    LocalFree(sd);
    errno = error == ERROR_FILE_EXISTS ? EEXIST : EACCES;
    SetLastError(error);
    return -1;
  }
  /* A file system without persistent ACLs may ignore the descriptor. Verify
   * the opened object, not a second path lookup, before handing it to stdio. */
  int ok = GetSecurityInfo(file, SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                           NULL, NULL, &acl, NULL, &actual) == ERROR_SUCCESS &&
           GetSecurityDescriptorControl(actual, &control, &revision) && (control & SE_DACL_PROTECTED) &&
           acl && IsValidAcl(acl) && acl->AceCount == expected->AceCount;
  for (DWORD i = 0; ok && i < acl->AceCount; ++i) {
    ACE_HEADER *want = NULL, *got = NULL;
    ok = GetAce(expected, i, (void **)&want) && GetAce(acl, i, (void **)&got) &&
         want->AceSize == got->AceSize && !memcmp(want, got, want->AceSize);
  }
  if (actual) LocalFree(actual);
  LocalFree(sd);
  if (ok) fd = _open_osfhandle((intptr_t)file, _O_WRONLY | _O_BINARY | _O_NOINHERIT);
  if (fd < 0) {
    CloseHandle(file);
    DeleteFileA(tmp);
    errno = EACCES;
  }
  return fd;
}
#endif

FILE *edr_config_atomic_open(const char *path, char *tmp, size_t cap) {
  static unsigned serial;
  unsigned attempt;
  int fd;
  for (attempt = 0; attempt < 16u; ++attempt) {
#ifdef _WIN32
    int pid = _getpid();
#else
    int pid = (int)getpid();
#endif
    if (snprintf(tmp, cap, "%s.tmp.%d.%u", path, pid, ++serial) >= (int)cap) return NULL;
#ifdef _WIN32
    fd = config_create_private(path, tmp);
#else
    fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL, 0600);
#endif
    if (fd >= 0) {
#ifdef _WIN32
      FILE *out = _fdopen(fd, "wb");
      if (!out) { _close(fd); remove(tmp); }
#else
      FILE *out = fdopen(fd, "wb");
      if (!out) { close(fd); remove(tmp); }
#endif
      return out;
    }
    if (errno != EEXIST) return NULL;
  }
  return NULL;
}

int edr_config_atomic_finish(FILE *out, const char *tmp, const char *path, int failed) {
  if (ferror(out) || fflush(out)) failed = 1;
#ifdef _WIN32
  if (_commit(_fileno(out))) failed = 1;
#else
  if (fsync(fileno(out))) failed = 1;
#endif
  if (fclose(out)) failed = 1;
  if (!failed) {
#ifdef _WIN32
    if (!MoveFileExA(tmp, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) failed = 1;
#else
    if (rename(tmp, path)) failed = 1;
    if (!failed) {
      char parent[2304];
      char *slash;
      int dir;
      snprintf(parent, sizeof(parent), "%s", path);
      slash = strrchr(parent, '/');
      if (slash) { if (slash == parent) slash[1] = 0; else *slash = 0; }
      else snprintf(parent, sizeof(parent), ".");
      dir = open(parent, O_RDONLY);
      if (dir < 0) failed = 1;
      else { if (fsync(dir)) failed = 1; close(dir); }
    }
#endif
  }
  if (failed) remove(tmp);
  return failed ? -1 : 0;
}

int edr_config_atomic_copy(const char *source, const char *path) {
  char tmp[2304];
  unsigned char buf[8192];
  size_t n;
  int failed;
  FILE *in, *out;
  if (!source || !path || !(in = fopen(source, "rb"))) return -1;
  out = edr_config_atomic_open(path, tmp, sizeof(tmp));
  if (!out) { fclose(in); return -1; }
  while ((n = fread(buf, 1, sizeof(buf), in)) != 0u)
    if (fwrite(buf, 1, n, out) != n) break;
  failed = ferror(in) || ferror(out);
  if (fclose(in)) failed = 1;
  return edr_config_atomic_finish(out, tmp, path, failed);
}

int edr_config_save_effective_policy(const char *source, const char *path, const EdrConfig *cfg) {
  char error[256], tmp[2304];
  toml_table_t *root;
  FILE *out;
  const char *key;
  int i, failed = 0;
  size_t n, prev;
  if (!source || !path || !cfg) return -1;
  root = edr_config_parse_file_compat(source, error, sizeof(error));
  if (!root) return -1;
  out = edr_config_atomic_open(path, tmp, sizeof(tmp));
  if (!out) { toml_free(root); return -1; }
  fputs("# Local configuration with the last applied remote policy.\n", out);
  /* Write root scalars before any section headers. */
  for (i = 0; (key = toml_key_in(root, i)) != NULL; ++i) {
    if (toml_table_in(root, key)) continue;
    policy_key(out, key); fputs(" = ", out);
    if (toml_raw_in(root, key)) fputs(toml_raw_in(root, key), out);
    else if (policy_array(out, toml_array_in(root, key), 0)) failed = 1;
    fputc('\n', out);
  }
  for (i = 0; (key = toml_key_in(root, i)) != NULL; ++i) {
    toml_table_t *table = toml_table_in(root, key);
    if (!table) continue;
    if (!strcmp(key, "evidence_cache") && !cfg->evidence_cache.configured) continue;
    fputs("\n[", out); policy_key(out, key); fputs("]\n", out);
    if (policy_table(out, table, key, cfg, 0, 0)) failed = 1;
  }
  for (n = 0; n < sizeof(policy_fields) / sizeof(policy_fields[0]); ++n) {
    const char *section = policy_fields[n].section;
    if (strchr(section, '.') || toml_table_in(root, section)) continue;
    for (prev = 0; prev < n; ++prev) if (!strcmp(section, policy_fields[prev].section)) break;
    if (prev != n || (!strcmp(section, "correlation") && !cfg->correlation.configured)) continue;
    if (!strcmp(section, "evidence_cache") && !cfg->evidence_cache.configured) continue;
    if (!strcmp(section, "offline") &&
        !cfg->offline.evidence_cache_adaptive_retention_enabled &&
        cfg->offline.process_flood_per_min == 2000u &&
        !cfg->offline.storage.ordinary_history_configured &&
        !cfg->offline.storage.ordinary_history_engine_configured &&
        !cfg->offline.storage.evidence_owner_ranges_configured &&
        !cfg->offline.storage.evidence_field_encrypt_configured &&
        !cfg->offline.storage.p0_post_script_cas_configured &&
        !cfg->offline.storage.baseline_sidecar_encrypt_configured &&
        !cfg->offline.storage.compress_owner_manifests_configured &&
        cfg->offline.evidence_cache_selected_retention_hours == 0u &&
        cfg->offline.command_state_owner_budget_mb == 0u &&
        cfg->offline.storage_min_free_mb == 0u) continue;
    if (!strcmp(section, "logging") &&
        (!cfg->logging.level[0] || !strcmp(cfg->logging.level, "info")) &&
        cfg->logging.max_log_size_mb == 50u &&
        cfg->logging.max_log_files == 3u) continue;
    if (!strcmp(section, "net_fanout") &&
        !cfg->net_fanout.enabled &&
        !cfg->net_fanout.ports[0]) continue;
    if (!strcmp(section, "linux_collectors") && cfg->linux_collectors.inotify < 0 &&
        cfg->linux_collectors.auditd < 0 && cfg->linux_collectors.ebpf < 0) continue;
    fprintf(out, "\n[%s]\n", section);
    if (policy_table(out, NULL, section, cfg, 0, 0)) failed = 1;
  }
  toml_free(root);
  /* Parse our complete output before replacing the authority file. This avoids
   * both truncation and partial writes becoming the new recovery source. */
  if (fflush(out)) failed = 1;
  if (!failed) {
    root = edr_config_parse_file_compat(tmp, error, sizeof(error));
    if (!root) failed = 1;
    else toml_free(root);
  }
  return edr_config_atomic_finish(out, tmp, path, failed);
}

static int policy_field_copy(EdrConfig *dst, const EdrConfig *src, const PolicyField *f) {
  void *dp = (char *)dst + f->offset;
  const void *sp = (const char *)src + f->offset;
  int diff = 0;
  switch (f->kind) {
    case POLICY_BOOL:
      if (*(bool *)dp != *(const bool *)sp) { *(bool *)dp = *(const bool *)sp; diff = 1; }
      break;
    case POLICY_INT:
      if (*(int *)dp != *(const int *)sp) { *(int *)dp = *(const int *)sp; diff = 1; }
      break;
    case POLICY_I64:
      if (*(int64_t *)dp != *(const int64_t *)sp) { *(int64_t *)dp = *(const int64_t *)sp; diff = 1; }
      break;
    case POLICY_U32:
      if (*(uint32_t *)dp != *(const uint32_t *)sp) { *(uint32_t *)dp = *(const uint32_t *)sp; diff = 1; }
      break;
    case POLICY_U64:
      if (*(uint64_t *)dp != *(const uint64_t *)sp) { *(uint64_t *)dp = *(const uint64_t *)sp; diff = 1; }
      break;
    case POLICY_DOUBLE:
      if (*(double *)dp != *(const double *)sp) { *(double *)dp = *(const double *)sp; diff = 1; }
      break;
    case POLICY_STRING:
      if (f->size > 0u && strncmp((const char *)dp, (const char *)sp, f->size) != 0) {
        snprintf((char *)dp, f->size, "%s", (const char *)sp);
        diff = 1;
      }
      break;
    default:
      break;
  }
  if (f->configured_offset != 0u) {
    bool *cfg_flag = (bool *)((char *)dst + f->configured_offset);
    if (!*cfg_flag) *cfg_flag = true;
  }
  return diff;
}

unsigned edr_config_merge_remote_fields(EdrConfig *dst, const EdrConfig *remote,
                                        const char *remote_toml_path,
                                        int *out_restart_required) {
  char error[256];
  toml_table_t *root;
  unsigned mask = 0u;
  if (out_restart_required) *out_restart_required = 0;
  if (!dst || !remote || !remote_toml_path || !remote_toml_path[0]) return 0u;
  root = edr_config_parse_file_compat(remote_toml_path, error, sizeof(error));
  if (!root) return 0u;
  for (size_t n = 0; n < sizeof(policy_fields) / sizeof(policy_fields[0]); ++n) {
    const PolicyField *f = &policy_fields[n];
    if (!(f->flags & POLICY_FLAG_REMOTE_TABLE)) continue;
    toml_table_t *tbl = toml_table_in(root, f->section);
    if (!tbl || !toml_key_exists(tbl, f->key)) continue;
    int changed = policy_field_copy(dst, remote, f);
    if (changed && (f->flags & POLICY_FLAG_RESTART_REQUIRED) && out_restart_required) {
      *out_restart_required = 1;
    }
    if (!strcmp(f->section, "offline")) {
      if (!strcmp(f->key, "process_flood_per_min")) {
        mask |= EDR_CONFIG_MERGE_OFFLINE_FLOOD;
      } else if (strncmp(f->key, "evidence_cache_adaptive_", 24) == 0) {
        mask |= EDR_CONFIG_MERGE_OFFLINE_ADAPTIVE;
      }
    } else if (!strcmp(f->section, "logging")) {
      mask |= EDR_CONFIG_MERGE_LOGGING;
    } else if (!strcmp(f->section, "net_fanout")) {
      mask |= EDR_CONFIG_MERGE_NET_FANOUT;
    } else if (!strcmp(f->section, "health_monitor")) {
      mask |= EDR_CONFIG_MERGE_HEALTH_MONITOR;
    }
  }
  toml_free(root);
  return mask;
}

int edr_config_signature_required(const EdrConfig *cfg) {
  const char *v = getenv("EDR_AGENT_CONFIG_SIGNATURE_REQUIRED");
  if (v && (v[0] == '1' || v[0] == 't' || v[0] == 'T' || v[0] == 'y' || v[0] == 'Y')) {
    return 1;
  }
  return cfg && cfg->config_signing.signature_required;
}
