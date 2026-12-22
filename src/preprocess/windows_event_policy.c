#include "edr/windows_event_policy.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
static SRWLOCK g_event_filter_lock = SRWLOCK_INIT;
static SRWLOCK g_event_filter_stats_lock = SRWLOCK_INIT;
static volatile LONG64 g_event_filter_evaluated_atomic = 0;
static void event_filter_rlock(void) { AcquireSRWLockShared(&g_event_filter_lock); }
static void event_filter_runlock(void) { ReleaseSRWLockShared(&g_event_filter_lock); }
static void event_filter_wlock(void) { AcquireSRWLockExclusive(&g_event_filter_lock); }
static void event_filter_wunlock(void) { ReleaseSRWLockExclusive(&g_event_filter_lock); }
static void event_filter_stats_lock(void) { AcquireSRWLockExclusive(&g_event_filter_stats_lock); }
static void event_filter_stats_unlock(void) { ReleaseSRWLockExclusive(&g_event_filter_stats_lock); }
static void event_filter_eval_inc(void) { (void)InterlockedIncrement64(&g_event_filter_evaluated_atomic); }
static void event_filter_eval_reset(void) { (void)InterlockedExchange64(&g_event_filter_evaluated_atomic, 0); }
static uint64_t event_filter_eval_load(void) {
  return (uint64_t)InterlockedCompareExchange64(&g_event_filter_evaluated_atomic, 0, 0);
}
#else
#include <pthread.h>
#include <stdatomic.h>
static pthread_mutex_t g_event_filter_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t g_event_filter_stats_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_uint_fast64_t g_event_filter_evaluated_atomic = ATOMIC_VAR_INIT(0u);
static void event_filter_rlock(void) { (void)pthread_mutex_lock(&g_event_filter_lock); }
static void event_filter_runlock(void) { (void)pthread_mutex_unlock(&g_event_filter_lock); }
static void event_filter_wlock(void) { (void)pthread_mutex_lock(&g_event_filter_lock); }
static void event_filter_wunlock(void) { (void)pthread_mutex_unlock(&g_event_filter_lock); }
static void event_filter_stats_lock(void) { (void)pthread_mutex_lock(&g_event_filter_stats_lock); }
static void event_filter_stats_unlock(void) { (void)pthread_mutex_unlock(&g_event_filter_stats_lock); }
static void event_filter_eval_inc(void) {
  (void)atomic_fetch_add_explicit(&g_event_filter_evaluated_atomic, 1u, memory_order_relaxed);
}
static void event_filter_eval_reset(void) {
  atomic_store_explicit(&g_event_filter_evaluated_atomic, 0u, memory_order_relaxed);
}
static uint64_t event_filter_eval_load(void) {
  return (uint64_t)atomic_load_explicit(&g_event_filter_evaluated_atomic, memory_order_relaxed);
}
#endif

#define EDR_EVENT_FILTER_VERSION_DEFAULT "agent-event-filter-v1"

static EdrWindowsEventFilterConfig g_event_filter_cfg = {
    .enabled = 1u,
    .agent_internal_forensic = 1u,
    .low_value_file_process = 1u,
    .low_value_file_suffix = 1u,
    .temp_xml = 1u,
    .version = EDR_EVENT_FILTER_VERSION_DEFAULT,
    .low_value_process_names = "",
    .low_value_suffixes = "",
    .temp_xml_patterns = "",
    .agent_internal_patterns = "",
    .low_value_noise_dirs = "",
    .low_value_process_path_rules = "",
    .low_value_registry_keys = "",
    .noise_exclude_paths = "",
    .noise_exclude_processes = "",
};
static uint64_t g_event_filter_dropped = 0u;
static uint64_t g_event_filter_agent_internal = 0u;
static uint64_t g_event_filter_low_value_process = 0u;
static uint64_t g_event_filter_low_value_suffix = 0u;
static uint64_t g_event_filter_temp_xml = 0u;
static uint64_t g_event_filter_windows_noise_path = 0u;
static uint64_t g_event_filter_metadata_only = 0u;
static char g_event_filter_last_drop_reason[96];
static char g_event_filter_last_drop_process[96];
static char g_event_filter_last_drop_path[256];
static char g_event_filter_last_drop_cmdline[256];

static void reset_event_filter_counters_locked(void) {
  event_filter_eval_reset();
  g_event_filter_dropped = 0u;
  g_event_filter_agent_internal = 0u;
  g_event_filter_low_value_process = 0u;
  g_event_filter_low_value_suffix = 0u;
  g_event_filter_temp_xml = 0u;
  g_event_filter_windows_noise_path = 0u;
  g_event_filter_metadata_only = 0u;
  g_event_filter_last_drop_reason[0] = '\0';
  g_event_filter_last_drop_process[0] = '\0';
  g_event_filter_last_drop_path[0] = '\0';
  g_event_filter_last_drop_cmdline[0] = '\0';
}

void edr_windows_event_policy_configure(const EdrWindowsEventFilterConfig *cfg) {
  event_filter_wlock();
  memset(&g_event_filter_cfg, 0, sizeof(g_event_filter_cfg));
  if (cfg) {
    g_event_filter_cfg.enabled = cfg->enabled ? 1u : 0u;
    g_event_filter_cfg.agent_internal_forensic = cfg->agent_internal_forensic ? 1u : 0u;
    g_event_filter_cfg.low_value_file_process = cfg->low_value_file_process ? 1u : 0u;
    g_event_filter_cfg.low_value_file_suffix = cfg->low_value_file_suffix ? 1u : 0u;
    g_event_filter_cfg.temp_xml = cfg->temp_xml ? 1u : 0u;
    g_event_filter_cfg.disable_builtin_windows_noise =
        cfg->disable_builtin_windows_noise ? 1u : 0u;
    g_event_filter_cfg.disable_builtin_registry_noise =
        cfg->disable_builtin_registry_noise ? 1u : 0u;
    g_event_filter_cfg.disable_powershell_startup_cache_noise =
        cfg->disable_powershell_startup_cache_noise ? 1u : 0u;
    snprintf(g_event_filter_cfg.version, sizeof(g_event_filter_cfg.version), "%s",
             cfg->version[0] ? cfg->version : EDR_EVENT_FILTER_VERSION_DEFAULT);
    snprintf(g_event_filter_cfg.low_value_process_names,
             sizeof(g_event_filter_cfg.low_value_process_names), "%s",
             cfg->low_value_process_names);
    snprintf(g_event_filter_cfg.low_value_suffixes, sizeof(g_event_filter_cfg.low_value_suffixes),
             "%s", cfg->low_value_suffixes);
    snprintf(g_event_filter_cfg.temp_xml_patterns, sizeof(g_event_filter_cfg.temp_xml_patterns),
             "%s", cfg->temp_xml_patterns);
    snprintf(g_event_filter_cfg.agent_internal_patterns,
             sizeof(g_event_filter_cfg.agent_internal_patterns), "%s",
             cfg->agent_internal_patterns);
    snprintf(g_event_filter_cfg.low_value_noise_dirs,
             sizeof(g_event_filter_cfg.low_value_noise_dirs), "%s",
             cfg->low_value_noise_dirs);
    snprintf(g_event_filter_cfg.low_value_process_path_rules,
             sizeof(g_event_filter_cfg.low_value_process_path_rules), "%s",
             cfg->low_value_process_path_rules);
    snprintf(g_event_filter_cfg.low_value_registry_keys,
             sizeof(g_event_filter_cfg.low_value_registry_keys), "%s",
             cfg->low_value_registry_keys);
    snprintf(g_event_filter_cfg.noise_exclude_paths,
             sizeof(g_event_filter_cfg.noise_exclude_paths), "%s",
             cfg->noise_exclude_paths);
    snprintf(g_event_filter_cfg.noise_exclude_processes,
             sizeof(g_event_filter_cfg.noise_exclude_processes), "%s",
             cfg->noise_exclude_processes);
  } else {
    g_event_filter_cfg.enabled = 1u;
    g_event_filter_cfg.agent_internal_forensic = 1u;
    g_event_filter_cfg.low_value_file_process = 1u;
    g_event_filter_cfg.low_value_file_suffix = 1u;
    g_event_filter_cfg.temp_xml = 1u;
    g_event_filter_cfg.disable_builtin_windows_noise = 0u;
    g_event_filter_cfg.disable_builtin_registry_noise = 0u;
    g_event_filter_cfg.disable_powershell_startup_cache_noise = 0u;
    snprintf(g_event_filter_cfg.version, sizeof(g_event_filter_cfg.version), "%s",
             EDR_EVENT_FILTER_VERSION_DEFAULT);
    snprintf(g_event_filter_cfg.low_value_process_names,
             sizeof(g_event_filter_cfg.low_value_process_names), "%s",
             "svchost.exe, runtimebroker.exe, backgroundtaskhost.exe, "
             "microsoftedgeupdate.exe, mousocoreworker.exe");
    snprintf(g_event_filter_cfg.low_value_suffixes, sizeof(g_event_filter_cfg.low_value_suffixes),
             "%s", ":wofcompresseddata, .js.map, .tmp, .etl, .blf, .regtrans-ms, .cache");
    snprintf(g_event_filter_cfg.temp_xml_patterns, sizeof(g_event_filter_cfg.temp_xml_patterns),
             "%s", "\\appdata\\local\\temp\\xml_file");
    snprintf(g_event_filter_cfg.agent_internal_patterns,
             sizeof(g_event_filter_cfg.agent_internal_patterns), "%s",
             "\\edr_forensic\\, /edr_forensic/, cmd_forensic_, auto-forensic_, "
             "forensic_bundle, source=agent_internal");
    g_event_filter_cfg.low_value_noise_dirs[0] = '\0';
    g_event_filter_cfg.low_value_process_path_rules[0] = '\0';
    g_event_filter_cfg.low_value_registry_keys[0] = '\0';
    g_event_filter_cfg.noise_exclude_paths[0] = '\0';
    g_event_filter_cfg.noise_exclude_processes[0] = '\0';
  }
  event_filter_wunlock();
  /* Never nest config and stats locks; acquire sequentially to prevent AB-BA deadlocks. */
  event_filter_stats_lock();
  reset_event_filter_counters_locked();
  event_filter_stats_unlock();
}

static void snapshot_event_filter_cfg(EdrWindowsEventFilterConfig *dst) {
  event_filter_rlock();
  *dst = g_event_filter_cfg;
  event_filter_runlock();
}

void edr_windows_event_policy_get_status(EdrWindowsEventFilterStatus *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  event_filter_rlock();
  out->enabled = g_event_filter_cfg.enabled;
  snprintf(out->version, sizeof(out->version), "%s",
           g_event_filter_cfg.version[0] ? g_event_filter_cfg.version
                                         : EDR_EVENT_FILTER_VERSION_DEFAULT);
  event_filter_runlock();

  out->evaluated = event_filter_eval_load();
  event_filter_stats_lock();
  out->dropped = g_event_filter_dropped;
  out->agent_internal_forensic = g_event_filter_agent_internal;
  out->low_value_file_process = g_event_filter_low_value_process;
  out->low_value_file_suffix = g_event_filter_low_value_suffix;
  out->temp_xml = g_event_filter_temp_xml;
  out->windows_noise_path = g_event_filter_windows_noise_path;
  out->metadata_only = g_event_filter_metadata_only;
  snprintf(out->last_drop_reason, sizeof(out->last_drop_reason), "%s",
           g_event_filter_last_drop_reason);
  snprintf(out->last_drop_process, sizeof(out->last_drop_process), "%s",
           g_event_filter_last_drop_process);
  snprintf(out->last_drop_path, sizeof(out->last_drop_path), "%s",
           g_event_filter_last_drop_path);
  snprintf(out->last_drop_cmdline, sizeof(out->last_drop_cmdline), "%s",
           g_event_filter_last_drop_cmdline);
  event_filter_stats_unlock();
}

static int is_file_event(EdrEventType t) {
  return t == EDR_EVENT_FILE_CREATE || t == EDR_EVENT_FILE_WRITE ||
         t == EDR_EVENT_FILE_DELETE || t == EDR_EVENT_FILE_RENAME ||
         t == EDR_EVENT_FILE_PERMISSION_CHANGE || t == EDR_EVENT_FILE_READ;
}

static int is_registry_event(EdrEventType t) {
  return t == EDR_EVENT_REG_CREATE_KEY || t == EDR_EVENT_REG_SET_VALUE ||
         t == EDR_EVENT_REG_DELETE_KEY;
}

static char fold_char(char c) {
  if (c == '/') {
    c = '\\';
  }
  return (char)tolower((unsigned char)c);
}

static int has_ci_path(const char *hay, const char *needle) {
  if (!needle || !needle[0]) {
    return 1;
  }
  if (!hay || !hay[0]) {
    return 0;
  }
  for (; *hay; hay++) {
    const char *a = hay;
    const char *b = needle;
    while (*a && *b && fold_char(*a) == fold_char(*b)) {
      a++;
      b++;
    }
    if (!*b) {
      return 1;
    }
  }
  return 0;
}

static int ends_ci_path(const char *s, const char *suffix) {
  size_t a;
  size_t b;
  if (!s || !suffix) {
    return 0;
  }
  a = strlen(s);
  b = strlen(suffix);
  if (b == 0u || a < b) {
    return 0;
  }
  return has_ci_path(s + (a - b), suffix);
}

static int any_contains(const char *s, const char *const *items, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (has_ci_path(s, items[i])) {
      return 1;
    }
  }
  return 0;
}

static int contains_non_winsxs_temp(const char *path, const char *const *user_temp_dirs,
                                    size_t count) {
  static const char winsxs_prefix[] = "\\windows\\winsxs";
  static const size_t winsxs_prefix_len = sizeof(winsxs_prefix) - 1u;
  if (!path || !path[0]) {
    return 0;
  }
  for (size_t i = 0; i < count; ++i) {
    if (strcmp(user_temp_dirs[i], "\\temp\\") != 0) {
      if (has_ci_path(path, user_temp_dirs[i])) {
        return 1;
      }
      continue;
    }
    for (const char *p = path; *p; ++p) {
      const char *a = p;
      const char *b = "\\temp\\";
      while (*a && *b && fold_char(*a) == fold_char(*b)) {
        ++a;
        ++b;
      }
      if (!*b) {
        size_t offset = (size_t)(p - path);
        if (offset >= winsxs_prefix_len) {
          const char *check = p - winsxs_prefix_len;
          const char *wb = winsxs_prefix;
          while (*wb && fold_char(*check) == fold_char(*wb)) {
            ++check;
            ++wb;
          }
          if (!*wb) {
            continue;
          }
        }
        return 1;
      }
    }
  }
  return 0;
}

static int any_ends(const char *s, const char *const *items, size_t count) {
  for (size_t i = 0; i < count; i++) {
    if (ends_ci_path(s, items[i])) {
      return 1;
    }
  }
  return 0;
}

static int next_list_token(const char **cursor, char *out, size_t cap) {
  const char *p;
  size_t n = 0u;
  if (!cursor || !*cursor || !out || cap == 0u) {
    return 0;
  }
  p = *cursor;
  while (*p && (*p == ',' || *p == ';' || *p == '\n' || *p == '\r' ||
                isspace((unsigned char)*p))) {
    p++;
  }
  while (*p && *p != ',' && *p != ';' && *p != '\n' && *p != '\r') {
    if (n + 1u < cap) {
      out[n++] = *p;
    }
    p++;
  }
  while (n > 0u && isspace((unsigned char)out[n - 1u])) {
    n--;
  }
  out[n] = '\0';
  *cursor = p;
  return n > 0u;
}

static int list_contains_ci(const char *hay, const char *list) {
  const char *cursor = list;
  char token[160];
  if (!hay || !hay[0] || !list || !list[0]) {
    return 0;
  }
  while (next_list_token(&cursor, token, sizeof(token))) {
    if (has_ci_path(hay, token)) {
      return 1;
    }
  }
  return 0;
}

static int list_ends_or_contains_ci(const char *hay, const char *list) {
  const char *cursor = list;
  char token[160];
  if (!hay || !hay[0] || !list || !list[0]) {
    return 0;
  }
  while (next_list_token(&cursor, token, sizeof(token))) {
    if (token[0] == ':' || token[0] == '\\' || token[0] == '/') {
      if (has_ci_path(hay, token)) {
        return 1;
      }
    } else if (ends_ci_path(hay, token) || has_ci_path(hay, token)) {
      return 1;
    }
  }
  return 0;
}

/* Configured noise directories must be concrete subdirectories; reject short,
 * wildcard, or top-level system/user roots so misconfiguration cannot blind detection. */
static int valid_low_value_noise_dir_token(const char *raw, char *norm_out, size_t cap) {
  static const char *const forbidden_roots[] = {
      "\\windows\\",     "\\windows\\system32\\", "\\users\\",
      "\\appdata\\",     "\\program files\\",     "\\program files (x86)\\",
      "\\programdata\\", "\\device\\",
  };
  if (!raw || !raw[0] || !norm_out || cap == 0u) {
    return 0;
  }
  size_t len = 0u;
  size_t seps = 0u;
  for (const char *p = raw; *p; ++p) {
    if (*p == '*' || *p == '?') {
      return 0;
    }
    char c = fold_char(*p);
    if (len + 1u >= cap) {
      return 0;
    }
    norm_out[len++] = c;
    if (c == '\\') {
      seps++;
    }
  }
  norm_out[len] = '\0';
  if (len < 8u || seps < 2u) {
    return 0;
  }
  char cmp[260];
  if (len + 2u > sizeof(cmp)) {
    return 0;
  }
  memcpy(cmp, norm_out, len + 1u);
  if (cmp[len - 1u] != '\\') {
    cmp[len] = '\\';
    cmp[len + 1u] = '\0';
  }
  const char *no_drive =
      (isalpha((unsigned char)cmp[0]) && cmp[1] == ':') ? cmp + 2 : cmp;
  for (size_t i = 0u; i < sizeof(forbidden_roots) / sizeof(forbidden_roots[0]); ++i) {
    if (strcmp(no_drive, forbidden_roots[i]) == 0) {
      return 0;
    }
  }
  return 1;
}

static int list_contains_valid_noise_dir_ci(const char *hay, const char *list) {
  const char *cursor = list;
  char token[256];
  char norm[256];
  if (!hay || !hay[0] || !list || !list[0]) {
    return 0;
  }
  while (next_list_token(&cursor, token, sizeof(token))) {
    if (valid_low_value_noise_dir_token(token, norm, sizeof(norm)) &&
        has_ci_path(hay, norm)) {
      return 1;
    }
  }
  return 0;
}

static int pp_str_eq_ci(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
    ++a;
    ++b;
  }
  return *a == '\0' && *b == '\0';
}

/* Iterative O(N) single-segment glob match: '*' matches 0..N non-separator chars
 * and NEVER crosses '\'. Zero recursion, zero backtracking. */
static int match_segment_glob_ci(const char *pat, size_t plen, const char *str, size_t slen) {
  size_t pi = 0u, si = 0u;
  size_t star_p = (size_t)-1, star_s = 0u;
  while (si < slen) {
    if (pi < plen && pat[pi] == '*') {
      star_p = pi++;
      star_s = si;
    } else if (pi < plen && tolower((unsigned char)pat[pi]) == tolower((unsigned char)str[si])) {
      ++pi;
      ++si;
    } else if (star_p != (size_t)-1) {
      pi = star_p + 1u;
      si = ++star_s;
    } else {
      return 0;
    }
  }
  while (pi < plen && pat[pi] == '*') ++pi;
  return pi == plen;
}

static uint64_t event_filter_now_unix_ms(const EdrBehaviorRecord *r) {
  time_t now_s = time(NULL);
  if (now_s > 0) return (uint64_t)now_s * 1000ULL;
  if (r && r->event_time_ns > 0) return (uint64_t)r->event_time_ns / 1000000ULL;
  return 0u;
}

static int parse_rule_expiry_ms(const char *s, uint64_t *out) {
  uint64_t val = 0u;
  if (!s || !s[0] || !out) return 0;
  for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
    if (*p < '0' || *p > '9') return 0;
    uint64_t d = (uint64_t)(*p - '0');
    if (val > (UINT64_MAX - d) / 10u) return 0;
    val = val * 10u + d;
  }
  if (val == 0u) return 0;
  *out = val;
  return 1;
}

static int norm_backslash_lower(const char *src, char *dst, size_t cap) {
  size_t o = 0u;
  if (!src || !dst || cap == 0u) return 0;
  for (size_t i = 0u; src[i]; ++i) {
    unsigned char c = (unsigned char)src[i];
    if (c == '/') c = '\\';
    else c = (unsigned char)tolower(c);
    if (o + 1u >= cap) return 0;
    dst[o++] = (char)c;
  }
  dst[o] = '\0';
  return 1;
}

static int split_path_segments(char *buf, const char **segs, size_t max_segs, size_t *out_count) {
  size_t n = 0u;
  char *p = buf;
  while (*p) {
    while (*p == '\\') ++p;
    if (!*p) break;
    if (n >= max_segs) return 0;
    segs[n++] = p;
    while (*p && *p != '\\') ++p;
    if (*p == '\\') *p++ = '\0';
  }
  *out_count = n;
  return 1;
}

/* Format: comma/semicolon-separated entries "process_name|path_pattern[|expires_unix_ms]".
 * Enforces >=2 literal segments, >=10 literal chars, no broad root wildcards,
 * single-segment non-backtracking '*', and fail-safe TTL expiry. */
static int match_configured_process_path_rules_ci(const EdrBehaviorRecord *r,
                                                  const char *path,
                                                  const char *rules_csv) {
  if (!r || !path || !path[0] || !rules_csv || !rules_csv[0] || !r->process_name[0]) {
    return 0;
  }
  const char *rec_proc = r->process_name;
  for (const char *p = rec_proc; *p; ++p) {
    if (*p == '\\' || *p == '/') rec_proc = p + 1;
  }
  char path_buf[512];
  if (!norm_backslash_lower(path, path_buf, sizeof(path_buf))) return 0;
  const char *path_segs[32];
  size_t path_seg_count = 0u;
  if (!split_path_segments(path_buf, path_segs, 32u, &path_seg_count) || path_seg_count == 0u) {
    return 0;
  }
  uint64_t now_ms = event_filter_now_unix_ms(r);

  const char *cur = rules_csv;
  while (*cur) {
    while (*cur == ' ' || *cur == '\t' || *cur == ',' || *cur == ';') ++cur;
    if (!*cur) break;
    const char *start = cur;
    while (*cur && *cur != ',' && *cur != ';') ++cur;
    const char *end = cur;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
    size_t elen = (size_t)(end - start);
    if (elen == 0u || elen >= 384u) continue;
    char entry[384];
    memcpy(entry, start, elen);
    entry[elen] = '\0';

    char *bar1 = strchr(entry, '|');
    if (!bar1) continue;
    *bar1++ = '\0';
    char *bar2 = strchr(bar1, '|');
    char *exp_str = NULL;
    if (bar2) {
      *bar2++ = '\0';
      if (strchr(bar2, '|')) continue; /* reject extra fields */
      exp_str = bar2;
    }

    char *proc = entry;
    while (*proc == ' ' || *proc == '\t') ++proc;
    size_t prlen = strlen(proc);
    while (prlen > 0u && (proc[prlen - 1u] == ' ' || proc[prlen - 1u] == '\t')) proc[--prlen] = '\0';
    if (!prlen || strpbrk(proc, "*?\\/") != NULL) continue;
    if (!pp_str_eq_ci(proc, rec_proc)) continue;

    if (exp_str) {
      while (*exp_str == ' ' || *exp_str == '\t') ++exp_str;
      size_t xlen = strlen(exp_str);
      while (xlen > 0u && (exp_str[xlen - 1u] == ' ' || exp_str[xlen - 1u] == '\t')) exp_str[--xlen] = '\0';
      uint64_t exp_ms = 0u;
      if (!parse_rule_expiry_ms(exp_str, &exp_ms)) continue;
      if (now_ms > 0u && now_ms > exp_ms) continue; /* fail-safe retain after expiry */
    }

    char *raw_pat = bar1;
    while (*raw_pat == ' ' || *raw_pat == '\t') ++raw_pat;
    size_t ptlen = strlen(raw_pat);
    while (ptlen > 0u && (raw_pat[ptlen - 1u] == ' ' || raw_pat[ptlen - 1u] == '\t')) raw_pat[--ptlen] = '\0';
    if (!ptlen || strchr(raw_pat, '?') != NULL) continue;

    int dir_prefix_match = (ptlen > 0u && (raw_pat[ptlen - 1u] == '\\' || raw_pat[ptlen - 1u] == '/'));
    char pat_buf[320];
    if (!norm_backslash_lower(raw_pat, pat_buf, sizeof(pat_buf))) continue;
    const char *pat_segs[16];
    size_t pat_seg_count = 0u;
    if (!split_path_segments(pat_buf, pat_segs, 16u, &pat_seg_count) || pat_seg_count < 2u) {
      continue;
    }

    /* Strip leading drive segment like "c:" for broad-root checks & validation. */
    size_t lit_segs = 0u;
    size_t lit_chars = 0u;
    for (size_t i = 0u; i < pat_seg_count; ++i) {
      const char *sg = pat_segs[i];
      if (i == 0u && strlen(sg) == 2u && isalpha((unsigned char)sg[0]) && sg[1] == ':') continue;
      size_t seg_lits = 0u;
      for (const char *c = sg; *c; ++c) {
        if (*c != '*') { ++seg_lits; ++lit_chars; }
      }
      if (seg_lits > 0u) ++lit_segs;
    }
    if (lit_segs < 2u || lit_chars < 10u) continue;

    /* Reject bare trailing wildcard under well-known broad OS roots. */
    if (strcmp(pat_segs[pat_seg_count - 1u], "*") == 0) {
      static const char *const k_broad_roots[] = {
          "windows\\system32", "windows\\syswow64", "windows\\temp", "windows\\systemtemp",
          "users", "programdata", "program files", "program files (x86)"
      };
      char prefix[256] = "";
      size_t off = 0u;
      size_t start_seg = (strlen(pat_segs[0]) == 2u && isalpha((unsigned char)pat_segs[0][0]) &&
                          pat_segs[0][1] == ':') ? 1u : 0u;
      for (size_t i = start_seg; i + 1u < pat_seg_count; ++i) {
        int wn = snprintf(prefix + off, sizeof(prefix) - off, "%s%s",
                          off ? "\\" : "", pat_segs[i]);
        if (wn <= 0 || (size_t)wn >= sizeof(prefix) - off) break;
        off += (size_t)wn;
      }
      int is_broad = 0;
      for (size_t k = 0u; k < sizeof(k_broad_roots) / sizeof(k_broad_roots[0]); ++k) {
        if (strcmp(prefix, k_broad_roots[k]) == 0) { is_broad = 1; break; }
      }
      if (is_broad) continue;
    }

    if (pat_seg_count > path_seg_count) continue;
    size_t start_pos = dir_prefix_match ? 0u : (path_seg_count - pat_seg_count);
    for (size_t pos = start_pos; pos + pat_seg_count <= path_seg_count; ++pos) {
      int matched = 1;
      for (size_t k = 0u; k < pat_seg_count; ++k) {
        if (!match_segment_glob_ci(pat_segs[k], strlen(pat_segs[k]),
                                   path_segs[pos + k], strlen(path_segs[pos + k]))) {
          matched = 0;
          break;
        }
      }
      if (matched) return 1;
    }
  }
  return 0;
}

/* Configured registry noise keys must be concrete subtrees; reject wildcards,
 * broad parent prefixes, or bidirectional overlap with persistence/credential roots. */
static int valid_low_value_registry_key_token(const char *raw, char *norm_out, size_t cap) {
  static const char *const forbidden_roots[] = {
      "\\software\\",
      "\\system\\",
      "\\software\\microsoft\\",
      "\\software\\microsoft\\windows\\",
      "\\software\\microsoft\\windows\\currentversion\\",
      "\\software\\wow6432node\\microsoft\\windows\\currentversion\\",
      "\\software\\microsoft\\windows nt\\currentversion\\",
      "\\system\\currentcontrolset\\",
      "\\system\\currentcontrolset\\control\\",
      "\\software\\classes\\",
      "\\software\\policies\\",
  };
  static const char *const protected_roots[] = {
      "\\software\\microsoft\\windows\\currentversion\\run",
      "\\software\\microsoft\\windows\\currentversion\\runonce",
      "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run",
      "\\system\\currentcontrolset\\services\\",
      "\\windows nt\\currentversion\\winlogon",
      "\\image file execution options\\",
      "\\silentprocessexit\\",
      "\\windows nt\\currentversion\\windows",
      "\\control\\lsa",
      "\\securitypackages",
      "\\wdigest",
      "\\windows defender",
      "\\policies\\microsoft\\windows defender",
      "\\security center",
      "\\terminal server",
      "\\firewallpolicy\\",
      "\\sharedaccess\\parameters\\firewallpolicy",
      "\\software\\microsoft\\office\\",
      "\\software\\microsoft\\windows\\currentversion\\policies\\system",
  };
  static const char *const hive_prefixes[] = {
      "hklm\\", "hkcu\\", "hkcr\\", "hku\\", "hkcc\\",
      "hkey_local_machine\\", "hkey_current_user\\", "hkey_classes_root\\",
      "hkey_users\\", "hkey_current_config\\",
      "\\registry\\machine\\", "\\registry\\user\\",
  };
  if (!raw || !raw[0] || !norm_out || cap == 0u) {
    return 0;
  }
  size_t len = 0u;
  size_t seps = 0u;
  for (const char *p = raw; *p; ++p) {
    if (*p == '*' || *p == '?') {
      return 0;
    }
    char c = fold_char(*p);
    if (len + 1u >= cap) {
      return 0;
    }
    norm_out[len++] = c;
    if (c == '\\') {
      seps++;
    }
  }
  norm_out[len] = '\0';
  if (len < 12u || seps < 2u) {
    return 0;
  }
  const char *stripped = norm_out;
  for (size_t i = 0u; i < sizeof(hive_prefixes) / sizeof(hive_prefixes[0]); ++i) {
    size_t hlen = strlen(hive_prefixes[i]);
    if (strncmp(stripped, hive_prefixes[i], hlen) == 0) {
      stripped += hlen;
      break;
    }
  }
  size_t slen = 0u;
  size_t sseps = 0u;
  for (const char *p = stripped; *p; ++p) {
    slen++;
    if (*p == '\\') {
      sseps++;
    }
  }
  if (slen < 10u || sseps < 1u) {
    return 0;
  }
  char cmp[264];
  size_t clen = 0u;
  if (stripped[0] != '\\') {
    cmp[clen++] = '\\';
  }
  for (const char *p = stripped; *p; ++p) {
    if (clen + 2u >= sizeof(cmp)) {
      return 0;
    }
    cmp[clen++] = *p;
  }
  int had_trailing_slash = (clen > 0u && cmp[clen - 1u] == '\\');
  if (!had_trailing_slash) {
    cmp[clen++] = '\\';
  }
  cmp[clen] = '\0';
  for (size_t i = 0u; i < sizeof(forbidden_roots) / sizeof(forbidden_roots[0]); ++i) {
    if (strcmp(cmp, forbidden_roots[i]) == 0) {
      return 0;
    }
  }
  for (size_t i = 0u; i < sizeof(protected_roots) / sizeof(protected_roots[0]); ++i) {
    if (has_ci_path(cmp, protected_roots[i]) || has_ci_path(protected_roots[i], cmp)) {
      return 0;
    }
  }
  /* Emit the hive-stripped relative key with a leading backslash so HKLM\...
   * also matches kernel ETW \REGISTRY\MACHINE\... key paths. */
  size_t emit_len = had_trailing_slash ? clen : (clen - 1u);
  if (emit_len + 1u > cap) {
    return 0;
  }
  memcpy(norm_out, cmp, emit_len);
  norm_out[emit_len] = '\0';
  return 1;
}

static int list_contains_valid_registry_key_ci(const char *hay, const char *list) {
  const char *cursor = list;
  char token[256];
  char norm[256];
  if (!hay || !hay[0] || !list || !list[0]) {
    return 0;
  }
  while (next_list_token(&cursor, token, sizeof(token))) {
    if (valid_low_value_registry_key_token(token, norm, sizeof(norm)) &&
        has_ci_path(hay, norm)) {
      return 1;
    }
  }
  return 0;
}

static int valid_noise_exclude_path_token(const char *raw, char *norm_out, size_t cap) {
  if (!raw || !raw[0] || !norm_out || cap == 0u) {
    return 0;
  }
  size_t len = 0u;
  size_t seps = 0u;
  for (const char *p = raw; *p; ++p) {
    if (*p == '*' || *p == '?') {
      return 0;
    }
    char c = fold_char(*p);
    if (len + 1u >= cap) {
      return 0;
    }
    norm_out[len++] = c;
    if (c == '\\') {
      seps++;
    }
  }
  norm_out[len] = '\0';
  if (len < 4u || seps < 1u) {
    return 0;
  }
  if (strcmp(norm_out, "\\") == 0 || strcmp(norm_out, "\\\\") == 0 ||
      (isalpha((unsigned char)norm_out[0]) && strcmp(norm_out + 1, ":\\") == 0)) {
    return 0;
  }
  return 1;
}

static int valid_noise_exclude_process_token(const char *raw, char *norm_out, size_t cap) {
  if (!raw || !raw[0] || !norm_out || cap == 0u) {
    return 0;
  }
  size_t len = 0u;
  for (const char *p = raw; *p; ++p) {
    if (*p == '*' || *p == '?' || *p == '\\' || *p == '/') {
      return 0;
    }
    if (len + 1u >= cap) {
      return 0;
    }
    norm_out[len++] = (char)tolower((unsigned char)*p);
  }
  norm_out[len] = '\0';
  return len >= 3u;
}

static const char *path_basename_ci(const char *path) {
  if (!path || !path[0]) {
    return "";
  }
  const char *base = path;
  for (const char *p = path; *p; ++p) {
    if (*p == '\\' || *p == '/') {
      base = p + 1;
    }
  }
  return base;
}

static int record_is_noise_excluded(const EdrBehaviorRecord *r,
                                    const EdrWindowsEventFilterConfig *cfg) {
  if (!r || !cfg) {
    return 0;
  }
  if (cfg->noise_exclude_paths[0]) {
    const char *cursor = cfg->noise_exclude_paths;
    char token[256];
    char norm[256];
    while (next_list_token(&cursor, token, sizeof(token))) {
      if (!valid_noise_exclude_path_token(token, norm, sizeof(norm))) {
        continue;
      }
      if ((r->file_path[0] && has_ci_path(r->file_path, norm)) ||
          (r->exe_path[0] && has_ci_path(r->exe_path, norm)) ||
          (r->reg_key_path[0] && has_ci_path(r->reg_key_path, norm))) {
        return 1;
      }
    }
  }
  if (cfg->noise_exclude_processes[0]) {
    const char *cursor = cfg->noise_exclude_processes;
    char token[160];
    char norm[160];
    const char *exe_base = path_basename_ci(r->exe_path);
    while (next_list_token(&cursor, token, sizeof(token))) {
      if (!valid_noise_exclude_process_token(token, norm, sizeof(norm))) {
        continue;
      }
      if ((r->process_name[0] && edr_win_path_eq_ci(r->process_name, norm)) ||
          (exe_base[0] && edr_win_path_eq_ci(exe_base, norm))) {
        return 1;
      }
    }
  }
  return 0;
}

static int has_ci_boundary_token(const char *path, const char *needle) {
  if (!path || !path[0] || !needle || !needle[0]) {
    return 0;
  }
  size_t n = strlen(needle);
  for (const char *at = path; *at; ++at) {
    size_t j = 0u;
    while (j < n && at[j] && fold_char(at[j]) == needle[j]) {
      j++;
    }
    if (j == n && (at[n] == '\0' || at[n] == ':' || at[n] == '.' || at[n] == '-')) {
      return 1;
    }
  }
  return 0;
}

static int is_cloud_or_dev_credential_path(const char *path) {
  static const char *const kExactOrStream[] = {
      "\\.aws\\credentials",
      "\\.kube\\config",
      "\\.docker\\config.json",
      "\\.git-credentials",
      "\\.npmrc",
      "\\.pypirc",
      "\\.azure\\accesstokens.json",
      "\\.azure\\msal_token_cache",
  };
  if (!path || !path[0]) {
    return 0;
  }
  for (size_t i = 0u; i < sizeof(kExactOrStream) / sizeof(kExactOrStream[0]); ++i) {
    const char *needle = kExactOrStream[i];
    size_t n = strlen(needle);
    for (const char *at = path; *at; ++at) {
      size_t j = 0u;
      while (j < n && at[j] && fold_char(at[j]) == needle[j]) {
        j++;
      }
      if (j == n && (at[n] == '\0' || at[n] == ':')) {
        return 1;
      }
    }
  }
  if (has_ci_path(path, "\\.ssh\\id_") && !ends_ci_path(path, ".pub") &&
      !has_ci_path(path, ".pub:")) {
    return 1;
  }
  return 0;
}

static int is_browser_credential_path(const char *path) {
  static const char *const targets[] = {
      "\\login data",
      "\\cookies",
      "\\local state",
      "\\web data",
  };
  if (!path || !path[0]) {
    return 0;
  }
  for (size_t i = 0u; i < sizeof(targets) / sizeof(targets[0]); ++i) {
    const char *needle = targets[i];
    size_t n = strlen(needle);
    for (const char *at = path; *at; ++at) {
      size_t j = 0u;
      while (j < n && at[j] && fold_char(at[j]) == needle[j]) {
        j++;
      }
      if (j == n) {
        char next = at[n];
        if (!next || next == '-' || next == '.' || next == ':' ||
            fold_char(next) == '\\' ||
            (i == 0u && has_ci_path(at + n, " for account") &&
             fold_char(at[n]) == ' ')) {
          return 1;
        }
      }
    }
  }
  return 0;
}

static int is_browser_profile_credential_path(const char *path, int *out_brand) {
  static const struct {
    const char *root;
    int brand;
  } kRoots[] = {
      {"\\google\\chrome\\user data\\", 1},
      {"\\microsoft\\edge\\user data\\", 2},
      {"\\bravesoftware\\brave-browser\\user data\\", 3},
      {"\\mozilla\\firefox\\profiles\\", 4},
      {"\\opera software\\", 5},
      {"\\vivaldi\\user data\\", 6},
      {"\\microsoft\\copilot\\user data\\", 7},
  };
  static const char *const kFirefoxCreds[] = {
      "\\logins.json",
      "\\key4.db",
      "\\key3.db",
      "\\cookies.sqlite",
  };
  if (out_brand) {
    *out_brand = 0;
  }
  if (!path || !path[0]) {
    return 0;
  }
  int brand = 0;
  for (size_t i = 0u; i < sizeof(kRoots) / sizeof(kRoots[0]); ++i) {
    if (has_ci_path(path, kRoots[i].root)) {
      brand = kRoots[i].brand;
      break;
    }
  }
  if (brand == 0) {
    return 0;
  }
  if (is_browser_credential_path(path)) {
    if (out_brand) {
      *out_brand = brand;
    }
    return 1;
  }
  for (size_t i = 0u; i < sizeof(kFirefoxCreds) / sizeof(kFirefoxCreds[0]); ++i) {
    if (has_ci_boundary_token(path, kFirefoxCreds[i])) {
      if (out_brand) {
        *out_brand = brand;
      }
      return 1;
    }
  }
  return 0;
}

static const char *strip_windows_volume_prefix(const char *exe) {
  static const char kDevPrefix[] = "\\device\\harddiskvolume";
  if (!exe || !exe[0]) {
    return NULL;
  }
  if (isalpha((unsigned char)exe[0]) && exe[1] == ':') {
    return exe + 2;
  }
  if (fold_char(exe[0]) == '\\') {
    const char *p = exe;
    const char *q = kDevPrefix;
    while (*p && *q && fold_char(*p) == *q) {
      ++p;
      ++q;
    }
    if (!*q && isdigit((unsigned char)*p)) {
      while (isdigit((unsigned char)*p)) {
        ++p;
      }
      return p;
    }
    return exe;
  }
  return NULL;
}

static int path_matches_user_appdata_suffix(const char *rel, const char *suffix) {
  static const char kUsersPrefix[] = "\\users\\";
  if (!rel || !suffix) {
    return 0;
  }
  for (size_t i = 0u; kUsersPrefix[i]; ++i) {
    if (fold_char(rel[i]) != kUsersPrefix[i]) {
      return 0;
    }
  }
  const char *user = rel + sizeof(kUsersPrefix) - 1u;
  if (!*user || fold_char(*user) == '\\') {
    return 0;
  }
  while (*user && fold_char(*user) != '\\') {
    user++;
  }
  if (fold_char(*user) != '\\') {
    return 0;
  }
  return edr_win_path_eq_ci(user, suffix);
}

static int is_trusted_browser_self_read(const EdrBehaviorRecord *r, int brand) {
  if (!r || !r->exe_path[0] || brand <= 0) {
    return 0;
  }
  const char *rel = strip_windows_volume_prefix(r->exe_path);
  if (!rel || !rel[0]) {
    return 0;
  }
  switch (brand) {
    case 1:
      return edr_win_path_eq_ci(rel, "\\program files\\google\\chrome\\application\\chrome.exe") ||
             edr_win_path_eq_ci(
                 rel, "\\program files (x86)\\google\\chrome\\application\\chrome.exe") ||
             path_matches_user_appdata_suffix(
                 rel, "\\appdata\\local\\google\\chrome\\application\\chrome.exe");
    case 2:
      return edr_win_path_eq_ci(rel, "\\program files\\microsoft\\edge\\application\\msedge.exe") ||
             edr_win_path_eq_ci(
                 rel, "\\program files (x86)\\microsoft\\edge\\application\\msedge.exe") ||
             path_matches_user_appdata_suffix(
                 rel, "\\appdata\\local\\microsoft\\edge\\application\\msedge.exe");
    case 3:
      return edr_win_path_eq_ci(
                 rel, "\\program files\\bravesoftware\\brave-browser\\application\\brave.exe") ||
             edr_win_path_eq_ci(
                 rel,
                 "\\program files (x86)\\bravesoftware\\brave-browser\\application\\brave.exe") ||
             path_matches_user_appdata_suffix(
                 rel, "\\appdata\\local\\bravesoftware\\brave-browser\\application\\brave.exe");
    case 4:
      return edr_win_path_eq_ci(rel, "\\program files\\mozilla firefox\\firefox.exe") ||
             edr_win_path_eq_ci(rel, "\\program files (x86)\\mozilla firefox\\firefox.exe") ||
             path_matches_user_appdata_suffix(
                 rel, "\\appdata\\local\\mozilla firefox\\firefox.exe");
    default:
      return 0;
  }
}

static int process_name_is(const EdrBehaviorRecord *r, const char *name) {
  return r && name && name[0] && has_ci_path(r->process_name, name);
}

static int file_path_usable_for_policy(const char *path) {
  if (!path || !path[0]) {
    return 0;
  }
  if (!(strchr(path, '\\') || strchr(path, '/') ||
        (isalpha((unsigned char)path[0]) && path[1] == ':') ||
        has_ci_path(path, "\\device\\") || has_ci_path(path, "\\??\\"))) {
    return 0;
  }
  const char *base = path;
  for (const char *p = path; *p; p++) {
    if (*p == '\\' || *p == '/') {
      base = p + 1;
    }
  }
  return base && strlen(base) >= 3u;
}

static int record_mentions_process(const EdrBehaviorRecord *r, const char *name) {
  return r && name && name[0] &&
         (has_ci_path(r->process_name, name) || has_ci_path(r->exe_path, name) ||
          has_ci_path(r->cmdline, name) || has_ci_path(r->file_path, name));
}

static int low_value_file_process_record(const EdrBehaviorRecord *r,
                                         const EdrWindowsEventFilterConfig *cfg) {
  static const char *const names[] = {
      "cleanmgr.exe",       "taskmgr.exe",          "wmiprvse.exe",
      "trustedinstaller.exe", "tiworker.exe",       "searchindexer.exe",
      "searchprotocolhost.exe", "searchfilterhost.exe", "ctfmon.exe",
      "compattelrunner.exe", "runtimebroker.exe",   "backgroundtaskhost.exe",
      "microsoftedgeupdate.exe", "officeclicktorun.exe", "msmpeng.exe",
      "nissrv.exe",          "taskhostw.exe",       "usoclient.exe",
      "checknetisolation.exe", "conhost.exe",       "ecagent.exe",
  };
  if (!r) {
    return 0;
  }
  if (cfg && (list_contains_ci(r->process_name, cfg->low_value_process_names) ||
              list_contains_ci(r->exe_path, cfg->low_value_process_names) ||
              list_contains_ci(r->cmdline, cfg->low_value_process_names) ||
              list_contains_ci(r->file_path, cfg->low_value_process_names))) {
    return 1;
  }
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++) {
    if (record_mentions_process(r, names[i])) {
      return 1;
    }
  }
  return 0;
}

static void set_reason(EdrWindowsEventPolicy *p, const char *reason);
static void add_tag(EdrWindowsEventPolicy *p, const char *tag);

static void mark_noisy(EdrWindowsEventPolicy *p, const char *reason, const char *tag) {
  p->noisy = 1u;
  p->should_emit = 0u;
  p->should_persist = 0u;
  set_reason(p, reason);
  add_tag(p, tag);
}

static int agent_internal_forensic_marker(const EdrBehaviorRecord *r,
                                          const EdrWindowsEventFilterConfig *cfg) {
  if (!r) {
    return 0;
  }
  if (cfg && (list_contains_ci(r->file_path, cfg->agent_internal_patterns) ||
              list_contains_ci(r->cmdline, cfg->agent_internal_patterns) ||
              list_contains_ci(r->script_snippet, cfg->agent_internal_patterns) ||
              list_contains_ci(r->detection_context, cfg->agent_internal_patterns))) {
    return 1;
  }
  return has_ci_path(r->file_path, "\\edr_forensic\\") ||
         has_ci_path(r->file_path, "/edr_forensic/") ||
         has_ci_path(r->file_path, "cmd_forensic_") ||
         has_ci_path(r->file_path, "auto-forensic-") ||
         has_ci_path(r->cmdline, "\\edr_forensic\\") ||
         has_ci_path(r->cmdline, "/edr_forensic/") ||
         has_ci_path(r->cmdline, "cmd_forensic_") ||
         has_ci_path(r->cmdline, "auto-forensic-") ||
         has_ci_path(r->script_snippet, "forensic_bundle") ||
         has_ci_path(r->script_snippet, "source=agent_internal") ||
         has_ci_path(r->detection_context, "\"edr_internal\":true") ||
         has_ci_path(r->detection_context, "\"source\":\"agent_internal\"");
}

static int service_temp_dav_cache_activity(const EdrBehaviorRecord *r, const char *path) {
  if (!r || !path || !path[0]) {
    return 0;
  }
  if (!has_ci_path(path, "\\serviceprofiles\\localservice\\appdata\\local\\temp\\tfsstore\\tfs_dav\\")) {
    return 0;
  }
  return !r->process_name[0] || process_name_is(r, "xtac64se.exe");
}

static int ransom_note_like_path(const char *path) {
  static const char *const note_exts[] = {".txt", ".hta", ".htm", ".html"};
  static const char *const note_tokens[] = {
      "readme", "read_me", "read___me", "decrypt", "encrypted", "recover",
      "restore", "restore-files", "restore_files", "get_your_files_back",
      "help_instruction", "help_to_save_files", "how_to_decrypt", "how_to_back", "how_to_restore",
      "howtobackyourfiles", "howtorestoreyourfiles", "return_files",
      "your_files_back", "use_to_repair", "ransom",
  };
  return any_ends(path, note_exts, sizeof(note_exts) / sizeof(note_exts[0])) &&
         any_contains(path, note_tokens, sizeof(note_tokens) / sizeof(note_tokens[0]));
}

static void set_reason(EdrWindowsEventPolicy *p, const char *reason) {
  if (p && reason && reason[0] && !p->reason[0]) {
    snprintf(p->reason, sizeof(p->reason), "%s", reason);
  }
}

static void add_tag(EdrWindowsEventPolicy *p, const char *tag) {
  size_t n;
  if (!p || !tag || !tag[0]) {
    return;
  }
  if (has_ci_path(p->tags, tag)) {
    return;
  }
  n = strlen(p->tags);
  if (n && n + 1u < sizeof(p->tags)) {
    p->tags[n++] = ',';
    p->tags[n] = '\0';
  }
  (void)snprintf(p->tags + n, sizeof(p->tags) - n, "%s", tag);
}

static void mark_high(EdrWindowsEventPolicy *p, const char *reason, const char *tag) {
  p->high_value = 1u;
  p->should_emit = 1u;
  p->should_persist = 1u;
  set_reason(p, reason);
  add_tag(p, tag);
}

static void mark_suspicious(EdrWindowsEventPolicy *p, const char *reason, const char *tag) {
  mark_high(p, reason, tag);
  p->suspicious = 1u;
}

static int registry_hive_file_path(const char *path) {
  static const char *const hives[] = {
      "\\config\\sam", "\\config\\system", "\\config\\security", "\\config\\software"};
  if (!path) return 0;
  for (size_t i=0; i<sizeof(hives)/sizeof(hives[0]); i++) {
    size_t n=strlen(hives[i]);
    for (const char *at=path; *at; at++) {
      size_t j=0;
      while (j<n && at[j] && fold_char(at[j])==hives[i][j]) j++;
      /* SYSTEMprofile and SAMple are directories, not hive files. Retain
       * hive logs, backups and alternate streams as sensitive evidence. */
      if (j==n && (!at[n] || at[n]=='.' || at[n]==':')) return 1;
    }
  }
  return 0;
}

static int record_has_priority_signal(const EdrBehaviorRecord *r) {
  return (r->priority == 0u && !r->ransom_admission_promoted && !r->p0_admission_promoted) ||
         has_ci_path(r->detection_context, "\"confidence\":0.7") ||
         has_ci_path(r->detection_context, "\"confidence\":0.8") ||
         has_ci_path(r->detection_context, "\"confidence\":0.9") ||
         has_ci_path(r->detection_context, "\"confidence\":1");
}

static int match_builtin_system_file_noise(const EdrBehaviorRecord *r, const char *path,
                                           int include_late_rules,
                                           const char **out_reason, const char **out_tag) {
  static const char *const system_driver_exts[] = {".sys", ".sys.mui"};
  static const char *const edge_temp_keep_exts[] = {
      ".exe", ".dll", ".scr", ".com", ".msi", ".cpl", ".ocx", ".sys",
      ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse",
      ".wsf", ".hta", ".sct", ".php", ".phtml", ".asp", ".aspx", ".jsp",
  };
  const char *reason = NULL;
  const char *tag = NULL;
  if (!r || !path || !path[0]) {
    return 0;
  }
  if (has_ci_path(path, "__PSScriptPolicyTest_")) {
    reason = "powershell_script_policy_probe";
    tag = "noise_powershell_policy";
  } else if (has_ci_path(path,
                         "\\windows\\system32\\config\\systemprofile\\appdata\\local\\microsoft\\windows\\caches\\")) {
    reason = "systemprofile_windows_cache_db";
    tag = "noise_system_cache";
  } else if (has_ci_path(path,
                         "\\windows\\system32\\config\\systemprofile\\appdata\\local\\microsoft\\installservice\\") &&
             has_ci_path(path, ".catalogitem")) {
    reason = "systemprofile_installservice_catalog";
    tag = "noise_installservice_cache";
  } else if (has_ci_path(path,
                         "\\windows\\system32\\config\\systemprofile\\appdata\\locallow\\microsoft\\cryptneturlcache\\metadata\\") ||
             has_ci_path(path,
                         "\\windows\\system32\\config\\systemprofile\\appdata\\locallow\\microsoft\\cryptneturlcache\\content\\")) {
    reason = "systemprofile_cryptnet_url_cache";
    tag = "noise_cryptnet_cache";
  } else if (has_ci_path(path,
                         "\\windows\\system32\\config\\systemprofile\\appdata\\local\\microsoft\\windowsapps")) {
    reason = "systemprofile_windowsapps_cache";
    tag = "noise_windowsapps_cache";
  } else if (process_name_is(r, "svchost.exe") &&
             has_ci_path(path, "\\program files\\windowsapps\\microsoftwindows.client.webexperience_") &&
             has_ci_path(path, "\\dashboard\\webcontent\\wwwroot\\")) {
    reason = "windowsapps_webexperience_assets";
    tag = "noise_windowsapps_cache";
  } else if (process_name_is(r, "microsoftedgeupdate.exe") &&
             (has_ci_path(path, "\\program files (x86)\\microsoft\\temp\\euf") ||
              has_ci_path(r->exe_path, "\\program files (x86)\\microsoft\\temp\\euf") ||
              has_ci_path(r->cmdline, "\\program files (x86)\\microsoft\\temp\\euf"))) {
    reason = "microsoft_edge_update_temp_staging";
    tag = "noise_edge_update";
  } else if (process_name_is(r, "msedge.exe") &&
             (has_ci_path(path, "\\windows\\systemtemp\\msedge_chrome_unpacker_") ||
              has_ci_path(path, "\\windows\\systemtemp\\scoped_dir")) &&
             !any_ends(path, edge_temp_keep_exts,
                       sizeof(edge_temp_keep_exts) / sizeof(edge_temp_keep_exts[0]))) {
    reason = "msedge_systemtemp_unpack_noise";
    tag = "noise_edge_temp";
  } else if (process_name_is(r, "mousocoreworker.exe") &&
             has_ci_path(path, "\\windows\\system32\\drivers\\umdf\\") &&
             has_ci_path(path, ".dll.mui")) {
    reason = "windows_update_umdf_mui";
    tag = "noise_windows_update";
  } else if (process_name_is(r, "backgroundtaskhost.exe") &&
             has_ci_path(path, "\\windows\\system32\\tasks\\microsoft\\windows\\installservice\\smartretry")) {
    reason = "installservice_smartretry_task";
    tag = "noise_installservice_task";
  } else if (include_late_rules) {
    if ((has_ci_path(path, "\\windows\\system32\\drivers\\") ||
         has_ci_path(path, "\\windows\\system32\\driverstore\\") ||
         has_ci_path(path, "/windows/system32/drivers/") ||
         has_ci_path(path, "/windows/system32/driverstore/")) &&
        (r->type == EDR_EVENT_FILE_READ ||
         has_ci_path(path, ":wofcompresseddata") ||
         ends_ci_path(path, ".sys.mui")) &&
        (any_ends(path, system_driver_exts, sizeof(system_driver_exts) / sizeof(system_driver_exts[0])) ||
         has_ci_path(path, ".sys.mui") || has_ci_path(path, ".sys"))) {
      reason = "known_windows_driver_enumeration";
      tag = "noise_driver";
    } else if ((has_ci_path(path, "\\program files\\windowsapps\\") ||
                has_ci_path(path, "/program files/windowsapps/")) &&
               (has_ci_path(path, "languageexperiencepack") || has_ci_path(path, ".js.map"))) {
      reason = "windowsapps_language_or_sourcemap_noise";
      tag = "noise_windowsapps_cache";
    }
  }
  if (!reason) {
    return 0;
  }
  if (out_reason) *out_reason = reason;
  if (out_tag) *out_tag = tag;
  return 1;
}

static void classify_file(const EdrBehaviorRecord *r,
                          const EdrWindowsEventFilterConfig *cfg,
                          EdrWindowsEventPolicy *p) {
  const char *path = r->file_path[0] ? r->file_path : r->exe_path;
  int excluded = record_is_noise_excluded(r, cfg);
  int builtin_win = !cfg || !cfg->disable_builtin_windows_noise;
  static const char *const web_roots[] = {
      "\\inetpub\\wwwroot\\", "\\wwwroot\\", "\\xampp\\htdocs\\",
      "\\phpstudy\\", "\\tomcat\\webapps\\", "\\nginx\\html\\",
      "\\apache\\htdocs\\", "\\wamp64\\www\\", "\\laragon\\www\\",
  };
  static const char *const script_exts[] = {
      ".php", ".phtml", ".asp", ".aspx", ".ashx", ".asmx", ".jsp",
      ".jspx", ".js", ".jse", ".vbs", ".vbe", ".wsf", ".hta",
      ".ps1", ".psm1", ".sct", ".cmd", ".bat",
  };
  static const char *const executable_exts[] = {
      ".exe", ".dll", ".scr", ".com", ".msi", ".cpl", ".ocx", ".sys",
  };
  static const char *const user_temp_dirs[] = {
      "\\appdata\\local\\temp\\", "\\appdata\\roaming\\microsoft\\windows\\templates\\",
      "\\windows\\temp\\", "\\users\\public\\", "\\temp\\",
  };
  static const char *const startup_dirs[] = {
      "\\microsoft\\windows\\start menu\\programs\\startup\\",
      "\\windows\\system32\\tasks\\", "\\windows\\tasks\\",
  };
  static const char *const service_driver_dirs[] = {
      "\\windows\\system32\\drivers\\", "\\windows\\system32\\driverstore\\",
      "\\windows\\system32\\spool\\drivers\\", "\\windows\\system32\\tasks\\",
  };
  static const char *const noisy_dirs[] = {
      "\\windows\\prefetch\\", "\\windows\\softwaredistribution\\",
      "\\windows\\logs\\", "\\windows\\temp\\", "\\windows\\system32\\winevt\\logs\\",
      "\\windows\\system32\\config\\systemprofile\\appdata\\local\\",
      "\\programdata\\microsoft\\windows defender\\",
      "\\programdata\\microsoft\\windows\\werm\\",
      "\\appdata\\local\\microsoft\\windows\\inetcache\\",
      "\\appdata\\local\\microsoft\\edge\\user data\\",
      "\\appdata\\local\\microsoft\\copilot\\user data\\",
      "\\appdata\\local\\google\\chrome\\user data\\",
      "\\appdata\\local\\packages\\", "\\appdata\\local\\crashdumps\\",
      "\\windowsapps\\",
  };
  static const char *const cred_files[] = {
      "\\ntds.dit", "lsass.dmp", "\\lsass", "\\sam.save", "\\system.save",
  };
  if (r->file_path[0] && !file_path_usable_for_policy(r->file_path)) {
    mark_noisy(p, "invalid_file_path_metadata", "metadata_only");
    return;
  }
  if (!path || !path[0]) {
    if (!excluded && cfg && cfg->low_value_file_process &&
        low_value_file_process_record(r, cfg)) {
      mark_noisy(p, "known_low_value_file_process", "noise_process");
      return;
    }
    mark_noisy(p, "empty_file_metadata", "metadata_only");
    return;
  }
  if (cfg && cfg->agent_internal_forensic && agent_internal_forensic_marker(r, cfg)) {
    /* Paths and command/context labels can be supplied by any process. Keep
     * the configured diagnostic hint without granting a telemetry or P0
     * exemption; the ordinary file classification still runs below. */
    add_tag(p, "agent_internal_marker");
  }
  const char *sys_reason = NULL;
  const char *sys_tag = NULL;
  if (builtin_win && !excluded &&
      match_builtin_system_file_noise(r, path, 0, &sys_reason, &sys_tag)) {
    mark_noisy(p, sys_reason, sys_tag);
    return;
  }

  int browser_brand = 0;
  if (registry_hive_file_path(path) || any_contains(path, cred_files, sizeof(cred_files) / sizeof(cred_files[0]))) {
    mark_suspicious(p, "credential_store_or_dump_path", "credential_access");
  }
  if (is_cloud_or_dev_credential_path(path)) {
    mark_high(p, "credential_store_file_access", "credential_access");
  } else if (is_browser_profile_credential_path(path, &browser_brand) &&
             !is_trusted_browser_self_read(r, browser_brand)) {
    mark_high(p, "non_browser_credential_store_access", "credential_access");
  }
  if (any_contains(path, web_roots, sizeof(web_roots) / sizeof(web_roots[0]))) {
    mark_high(p, "web_root_file_activity", "web_root");
    if (any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0]))) {
      mark_suspicious(p, "webshell_script_in_web_root", "webshell_candidate");
    }
  }
  if (any_contains(path, startup_dirs, sizeof(startup_dirs) / sizeof(startup_dirs[0]))) {
    if (r->type == EDR_EVENT_FILE_READ) {
      if (record_has_priority_signal(r)) {
        mark_high(p, "prioritized_startup_or_task_read", "persistence_path");
      }
    } else {
      mark_suspicious(p, "startup_or_scheduled_task_path", "persistence_path");
    }
  }
  if (builtin_win && !excluded &&
      match_builtin_system_file_noise(r, path, 1, &sys_reason, &sys_tag) &&
      strcmp(sys_reason, "known_windows_driver_enumeration") == 0) {
    mark_noisy(p, sys_reason, sys_tag);
    return;
  }
  if (any_contains(path, service_driver_dirs, sizeof(service_driver_dirs) / sizeof(service_driver_dirs[0])) &&
      (any_ends(path, executable_exts, sizeof(executable_exts) / sizeof(executable_exts[0])) ||
       any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0])) ||
       r->type == EDR_EVENT_FILE_CREATE || r->type == EDR_EVENT_FILE_WRITE ||
       r->type == EDR_EVENT_FILE_PERMISSION_CHANGE)) {
    mark_suspicious(p, "service_or_driver_path_modified", "service_driver_path");
  }
  if (!p->high_value && builtin_win && !excluded && service_temp_dav_cache_activity(r, path)) {
    mark_noisy(p, "service_temp_dav_cache", "noise_service_cache");
    return;
  }
  if (contains_non_winsxs_temp(path, user_temp_dirs,
                               sizeof(user_temp_dirs) / sizeof(user_temp_dirs[0]))) {
    /* Reading or deleting an existing staging artifact does not establish a file
     * drop. Preserve an independent priority signal before ordinary noise filters. */
    if (r->type == EDR_EVENT_FILE_READ) {
      if (record_has_priority_signal(r) &&
          (any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0])) ||
           any_ends(path, executable_exts, sizeof(executable_exts) / sizeof(executable_exts[0])))) {
        mark_high(p, "prioritized_staging_file_read", "prioritized_file_read");
      }
    } else if (r->type == EDR_EVENT_FILE_CREATE ||
               r->type == EDR_EVENT_FILE_WRITE ||
               r->type == EDR_EVENT_FILE_RENAME ||
               r->type == EDR_EVENT_FILE_PERMISSION_CHANGE) {
      if (any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0]))) {
        mark_suspicious(p, "script_drop_in_user_temp_path", "script_temp_staging");
      } else if (any_ends(path, executable_exts, sizeof(executable_exts) / sizeof(executable_exts[0]))) {
        mark_suspicious(p, "executable_drop_in_user_temp_path", "executable_temp_staging");
      }
    }
  }
  if (!p->high_value && builtin_win && !excluded &&
      edr_windows_is_dllhost_settingbackup_noise(r, path)) {
    mark_noisy(p, "windows_settingbackup_noise", "noise_settingbackup");
    return;
  }
  if (ransom_note_like_path(path) || has_ci_path(r->script_snippet, "ransom_counter=1") ||
      has_ci_path(r->script_snippet, "ransom_note_burst=1")) {
    mark_suspicious(p, "ransomware_note_or_file_burst", "ransomware_behavior");
  }
  if (r->type != EDR_EVENT_FILE_READ && has_ci_path(path, "\\users\\public\\") &&
      (any_ends(path, executable_exts, sizeof(executable_exts) / sizeof(executable_exts[0])) ||
       any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0])))) {
    mark_suspicious(p, "public_directory_execution_artifact", "public_staging");
  }
  const int protected_noise_guard =
      any_ends(path, executable_exts, sizeof(executable_exts) / sizeof(executable_exts[0])) ||
      any_ends(path, script_exts, sizeof(script_exts) / sizeof(script_exts[0])) ||
      is_browser_credential_path(path) ||
      is_browser_profile_credential_path(path, NULL) ||
      is_cloud_or_dev_credential_path(path);
  if (!p->high_value && !protected_noise_guard && builtin_win && !excluded &&
      any_contains(path, noisy_dirs, sizeof(noisy_dirs) / sizeof(noisy_dirs[0]))) {
    mark_noisy(p, "known_windows_noise_path", "noise_path");
  }
  if (!p->high_value && !protected_noise_guard && !excluded && cfg &&
      list_contains_valid_noise_dir_ci(path, cfg->low_value_noise_dirs)) {
    mark_noisy(p, "configured_low_value_noise_dir", "noise_path");
  }
  if (!p->high_value && !p->suspicious && !protected_noise_guard && !excluded && cfg && r &&
      r->priority != 0 &&
      match_configured_process_path_rules_ci(r, path, cfg->low_value_process_path_rules)) {
    mark_noisy(p, "configured_low_value_process_path", "noise_path");
  }
  if (!p->high_value && builtin_win && !excluded &&
      match_builtin_system_file_noise(r, path, 1, &sys_reason, &sys_tag) &&
      strcmp(sys_reason, "windowsapps_language_or_sourcemap_noise") == 0) {
    mark_noisy(p, sys_reason, sys_tag);
  }
  if (!p->high_value && !excluded && cfg && cfg->temp_xml &&
      (has_ci_path(path, "\\appdata\\local\\temp\\xml_file") ||
       list_contains_ci(path, cfg->temp_xml_patterns))) {
    mark_noisy(p, "temp_xml_low_value_file", "noise_temp_xml");
    return;
  }
  if (!p->high_value && !excluded && cfg && cfg->low_value_file_process &&
      low_value_file_process_record(r, cfg)) {
    mark_noisy(p, "known_low_value_file_process", "noise_process");
  }
  if (!p->high_value && !excluded && cfg && cfg->low_value_file_suffix &&
      (has_ci_path(path, ":wofcompresseddata") || has_ci_path(path, ".js.map") ||
       has_ci_path(path, ".tmp") || has_ci_path(path, ".etl") || has_ci_path(path, ".blf") ||
       has_ci_path(path, ".regtrans-ms") || has_ci_path(path, ".cache") ||
       list_ends_or_contains_ci(path, cfg->low_value_suffixes) ||
       (has_ci_path(path, "\\appdata\\local\\temp\\") &&
        (has_ci_path(path, ".log") || has_ci_path(path, ".dat") ||
         has_ci_path(path, ".json") || has_ci_path(path, ".xml"))))) {
    mark_noisy(p, "known_low_value_file_suffix", "noise_suffix");
    return;
  }
}

static int reg_value_is(const EdrBehaviorRecord *r, const char *name) {
  return has_ci_path(r->reg_value_name, name) || has_ci_path(r->reg_value_data, name);
}

static void classify_registry(const EdrBehaviorRecord *r,
                              const EdrWindowsEventFilterConfig *cfg,
                              EdrWindowsEventPolicy *p) {
  const char *key = r->reg_key_path;
  int excluded = record_is_noise_excluded(r, cfg);
  int builtin_reg = !cfg || !cfg->disable_builtin_registry_noise;
  static const char *const noisy_keys[] = {
      "\\software\\classes\\local settings\\software\\microsoft\\windows\\shell\\bags",
      "\\software\\microsoft\\windows\\currentversion\\explorer\\",
      "\\software\\microsoft\\windows\\currentversion\\search\\",
      "\\software\\microsoft\\windows nt\\currentversion\\appcompatflags\\compatibility assistant\\store",
      "\\software\\microsoft\\windows\\currentversion\\internet settings\\connections",
  };

  if (!key || !key[0]) {
    return;
  }

  if (has_ci_path(key, "\\software\\microsoft\\windows\\currentversion\\run") ||
      has_ci_path(key, "\\software\\microsoft\\windows\\currentversion\\runonce") ||
      has_ci_path(key, "\\software\\wow6432node\\microsoft\\windows\\currentversion\\run")) {
    mark_suspicious(p, "autorun_registry_modified", "autorun_persistence");
  }
  if (has_ci_path(key, "\\system\\currentcontrolset\\services\\")) {
    mark_suspicious(p, "service_registry_modified", "service_persistence");
  }
  if (has_ci_path(key, "\\windows nt\\currentversion\\winlogon") &&
      (reg_value_is(r, "shell") || reg_value_is(r, "userinit") || reg_value_is(r, "notify"))) {
    mark_suspicious(p, "winlogon_persistence_modified", "winlogon_persistence");
  }
  if (has_ci_path(key, "\\image file execution options\\") ||
      has_ci_path(key, "\\silentprocessexit\\")) {
    mark_suspicious(p, "ifeo_debugger_persistence_modified", "ifeo_persistence");
  }
  if (has_ci_path(key, "\\windows nt\\currentversion\\windows") &&
      reg_value_is(r, "appinit_dlls")) {
    mark_suspicious(p, "appinit_dlls_modified", "appinit_persistence");
  }
  if (has_ci_path(key, "\\control\\lsa") || has_ci_path(key, "\\securitypackages") ||
      has_ci_path(key, "\\wdigest")) {
    mark_suspicious(p, "lsa_or_wdigest_modified", "credential_access");
  }
  if (has_ci_path(key, "\\windows defender") ||
      has_ci_path(key, "\\policies\\microsoft\\windows defender") ||
      has_ci_path(key, "\\security center")) {
    mark_suspicious(p, "security_product_policy_modified", "defense_evasion");
  }
  if (has_ci_path(key, "\\terminal server") && reg_value_is(r, "fdenytsconnections")) {
    mark_high(p, "rdp_exposure_policy_modified", "rdp_exposure");
  }
  if (has_ci_path(key, "\\firewallpolicy\\") || has_ci_path(key, "\\sharedaccess\\parameters\\firewallpolicy")) {
    mark_high(p, "firewall_policy_modified", "firewall_policy");
  }
  if (has_ci_path(key, "\\software\\microsoft\\office\\") &&
      (has_ci_path(key, "\\security") || reg_value_is(r, "vbawarnings") ||
       reg_value_is(r, "accessvbom"))) {
    mark_high(p, "office_macro_policy_modified", "office_macro_policy");
  }
  if (has_ci_path(key, "\\software\\microsoft\\windows\\currentversion\\policies\\system") &&
      (reg_value_is(r, "enablelua") || reg_value_is(r, "consentpromptbehavioradmin"))) {
    mark_high(p, "uac_policy_modified", "uac_policy");
  }
  if (!p->high_value && !excluded && builtin_reg &&
      any_contains(key, noisy_keys, sizeof(noisy_keys) / sizeof(noisy_keys[0]))) {
    mark_noisy(p, "known_windows_registry_noise", "noise_registry");
  }
  if (!p->high_value && !excluded && cfg &&
      list_contains_valid_registry_key_ci(key, cfg->low_value_registry_keys)) {
    mark_noisy(p, "configured_low_value_registry_key", "noise_registry");
  }
}

static void edr_windows_event_policy_evaluate_with_cfg(
    const EdrBehaviorRecord *r, const EdrWindowsEventFilterConfig *cfg,
    EdrWindowsEventPolicy *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  out->should_emit = 1u;
  out->should_persist = 1u;
  if (!r) {
    return;
  }
  if (!cfg || !cfg->enabled) {
    return;
  }
  if (is_file_event(r->type)) {
    out->applies = 1u;
    out->should_emit = 0u;
    out->should_persist = 0u;
    classify_file(r, cfg, out);
  } else if (is_registry_event(r->type)) {
    out->applies = 1u;
    out->should_emit = 0u;
    out->should_persist = 0u;
    classify_registry(r, cfg, out);
  } else {
    return;
  }

  if (!out->noisy && record_has_priority_signal(r)) {
    out->should_emit = 1u;
    out->should_persist = 1u;
  }
  if (!out->reason[0]) {
    set_reason(out, out->noisy ? "ordinary_windows_noise" : "ordinary_windows_metadata_only");
  }
  if (!out->tags[0]) {
    add_tag(out, out->noisy ? "noise" : "metadata_only");
  }
}

void edr_windows_event_policy_evaluate(const EdrBehaviorRecord *r,
                                       EdrWindowsEventPolicy *out) {
  EdrWindowsEventFilterConfig cfg;
  snapshot_event_filter_cfg(&cfg);
  edr_windows_event_policy_evaluate_with_cfg(r, &cfg, out);
}

static int is_configured_noise_dir_with_cfg(const EdrBehaviorRecord *r,
                                            const EdrWindowsEventFilterConfig *cfg,
                                            int pmfe_positive) {
  if (!r || !cfg || !cfg->enabled ||
      (!cfg->low_value_noise_dirs[0] && !cfg->low_value_process_path_rules[0]) ||
      !is_file_event(r->type)) {
    return 0;
  }
  if (record_has_priority_signal(r) || pmfe_positive ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0]) {
    return 0;
  }
  const char *path = r->file_path[0] ? r->file_path : r->exe_path;
  if (!path || !path[0]) {
    return 0;
  }
  EdrWindowsEventPolicy pol;
  edr_windows_event_policy_evaluate_with_cfg(r, cfg, &pol);
  if (!pol.applies || !pol.noisy || pol.high_value || pol.suspicious) {
    return 0;
  }
  return list_contains_valid_noise_dir_ci(path, cfg->low_value_noise_dirs) ||
         match_configured_process_path_rules_ci(r, path, cfg->low_value_process_path_rules);
}

static int is_builtin_system_file_noise_with_cfg(const EdrBehaviorRecord *r,
                                                 const EdrWindowsEventFilterConfig *cfg,
                                                 int noise_excluded,
                                                 int pmfe_positive) {
  const char *path;
  if (!r || !cfg || !cfg->enabled || cfg->disable_builtin_windows_noise ||
      noise_excluded || !is_file_event(r->type)) {
    return 0;
  }
  if (record_has_priority_signal(r) || pmfe_positive ||
      r->cert_revoked_ancestor || r->collector_evidence_gate[0]) {
    return 0;
  }
  path = r->file_path[0] ? r->file_path : r->exe_path;
  if (!path || !path[0]) {
    return 0;
  }
  return match_builtin_system_file_noise(r, path, 1, NULL, NULL);
}

int edr_windows_event_policy_is_configured_noise_dir(const EdrBehaviorRecord *r) {
  event_filter_rlock();
  int res = is_configured_noise_dir_with_cfg(
      r, &g_event_filter_cfg, (r && r->pmfe_snapshot[0] != '\0') ? 1 : 0);
  event_filter_runlock();
  return res;
}

int edr_windows_event_policy_builtin_windows_noise_enabled(void) {
  event_filter_rlock();
  int res = (g_event_filter_cfg.enabled && !g_event_filter_cfg.disable_builtin_windows_noise) ? 1 : 0;
  event_filter_runlock();
  return res;
}

int edr_windows_event_policy_powershell_startup_cache_noise_enabled(void) {
  event_filter_rlock();
  int res = (g_event_filter_cfg.enabled &&
             !g_event_filter_cfg.disable_powershell_startup_cache_noise)
                ? 1
                : 0;
  event_filter_runlock();
  return res;
}

int edr_windows_event_policy_is_noise_excluded(const EdrBehaviorRecord *r) {
  if (!r) {
    return 0;
  }
  event_filter_rlock();
  int res = (g_event_filter_cfg.enabled && record_is_noise_excluded(r, &g_event_filter_cfg))
                ? 1
                : 0;
  event_filter_runlock();
  return res;
}

int edr_windows_event_policy_is_builtin_system_file_noise(const EdrBehaviorRecord *r) {
  event_filter_rlock();
  int excluded = (r && g_event_filter_cfg.enabled)
                     ? record_is_noise_excluded(r, &g_event_filter_cfg)
                     : 0;
  int res = is_builtin_system_file_noise_with_cfg(
      r, &g_event_filter_cfg, excluded, (r && r->pmfe_snapshot[0] != '\0') ? 1 : 0);
  event_filter_runlock();
  return res;
}

void edr_windows_event_policy_inspect_cache_file_ex(const EdrBehaviorRecord *r,
                                                    int pmfe_positive,
                                                    EdrWindowsCacheFileFlags *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  if (!r) {
    return;
  }
  event_filter_rlock();
  const EdrWindowsEventFilterConfig *cfg = &g_event_filter_cfg;
  if (cfg->enabled) {
    out->builtin_windows_noise = cfg->disable_builtin_windows_noise ? 0u : 1u;
    out->powershell_startup_cache_noise =
        cfg->disable_powershell_startup_cache_noise ? 0u : 1u;
    out->noise_excluded = record_is_noise_excluded(r, cfg) ? 1u : 0u;
    if (!out->noise_excluded) {
      out->builtin_system_file_noise =
          is_builtin_system_file_noise_with_cfg(r, cfg, 0, pmfe_positive) ? 1u : 0u;
      out->configured_noise_dir =
          is_configured_noise_dir_with_cfg(r, cfg, pmfe_positive) ? 1u : 0u;
    }
  }
  event_filter_runlock();
}

void edr_windows_event_policy_inspect_cache_file(const EdrBehaviorRecord *r,
                                                 EdrWindowsCacheFileFlags *out) {
  edr_windows_event_policy_inspect_cache_file_ex(
      r, (r && r->pmfe_snapshot[0] != '\0') ? 1 : 0, out);
}

void edr_windows_event_policy_apply(EdrBehaviorRecord *r) {
  EdrWindowsEventPolicy p;
  size_t n;
  if (!r) {
    return;
  }
  edr_windows_event_policy_evaluate(r, &p);
  if (!p.applies) {
    return;
  }
  if (p.suspicious && r->priority > 0u) {
    r->priority = 0u;
  } else if (p.high_value && r->priority > 1u) {
    r->priority = 1u;
  } else if (!p.high_value && r->priority > 0u && r->priority < 2u &&
             (is_file_event(r->type) || is_registry_event(r->type))) {
    r->priority = 2u;
  }
  n = strlen(r->script_snippet);
  if (n + 32u >= sizeof(r->script_snippet)) {
    return;
  }
  (void)snprintf(r->script_snippet + n, sizeof(r->script_snippet) - n,
                 "%swin_policy=%s win_policy_tags=%s",
                 n ? " " : "", p.reason, p.tags);
}

static const char *event_filter_record_path(const EdrBehaviorRecord *r) {
  if (!r) {
    return "";
  }
  if (r->file_path[0]) {
    return r->file_path;
  }
  if (r->reg_key_path[0]) {
    return r->reg_key_path;
  }
  if (r->exe_path[0]) {
    return r->exe_path;
  }
  return "";
}

/* Filter status is an operator-facing explanation, not a second evidence
 * payload.  Retaining an arbitrary prefix here would make a long path or
 * command look complete, so surface a stable omission marker instead. */
static void copy_event_filter_status_text(char *dst, size_t cap, const char *src) {
  static const char overlong[] = "<overlong>";
  size_t len;
  if (!dst || cap == 0u) {
    return;
  }
  dst[0] = '\0';
  if (!src) {
    return;
  }
  len = strlen(src);
  if (len >= cap) {
    if (sizeof(overlong) <= cap) {
      memcpy(dst, overlong, sizeof(overlong));
    }
    return;
  }
  if (len > 0u) {
    memcpy(dst, src, len);
  }
  dst[len] = '\0';
}

static void record_event_filter_decision(const EdrBehaviorRecord *r,
                                         const EdrWindowsEventPolicy *p) {
  if (!p || !p->applies) {
    return;
  }
  event_filter_eval_inc();
  if (p->should_emit) {
    return;
  }
  event_filter_stats_lock();
  g_event_filter_dropped++;
  if (has_ci_path(p->reason, "agent_internal_forensic")) {
    g_event_filter_agent_internal++;
  } else if (has_ci_path(p->reason, "known_low_value_file_process")) {
    g_event_filter_low_value_process++;
  } else if (has_ci_path(p->reason, "known_low_value_file_suffix")) {
    g_event_filter_low_value_suffix++;
  } else if (has_ci_path(p->reason, "temp_xml_low_value_file")) {
    g_event_filter_temp_xml++;
  } else if (has_ci_path(p->reason, "known_windows_noise_path") ||
             has_ci_path(p->reason, "configured_low_value_noise_dir") ||
             has_ci_path(p->reason, "configured_low_value_process_path") ||
             has_ci_path(p->reason, "windowsapps_language_or_sourcemap_noise") ||
             has_ci_path(p->reason, "known_windows_driver_enumeration")) {
    g_event_filter_windows_noise_path++;
  } else if (has_ci_path(p->reason, "ordinary_windows_metadata_only") ||
             has_ci_path(p->reason, "empty_file_metadata") ||
             has_ci_path(p->reason, "invalid_file_path_metadata")) {
    g_event_filter_metadata_only++;
  }
  copy_event_filter_status_text(g_event_filter_last_drop_reason,
                                sizeof(g_event_filter_last_drop_reason), p->reason);
  copy_event_filter_status_text(g_event_filter_last_drop_process,
                                sizeof(g_event_filter_last_drop_process),
                                r ? r->process_name : "");
  copy_event_filter_status_text(g_event_filter_last_drop_path,
                                sizeof(g_event_filter_last_drop_path),
                                event_filter_record_path(r));
  copy_event_filter_status_text(g_event_filter_last_drop_cmdline,
                                sizeof(g_event_filter_last_drop_cmdline),
                                r ? r->cmdline : "");
  event_filter_stats_unlock();
}

int edr_windows_event_policy_should_emit(const EdrBehaviorRecord *r) {
  EdrWindowsEventPolicy p;
  edr_windows_event_policy_evaluate(r, &p);
  record_event_filter_decision(r, &p);
  return (!p.applies || p.should_emit) ? 1 : 0;
}

int edr_windows_event_policy_should_persist(const EdrBehaviorRecord *r) {
  EdrWindowsEventPolicy p;
  edr_windows_event_policy_evaluate(r, &p);
  return (!p.applies || p.should_persist) ? 1 : 0;
}
