#include "edr/adaptive_collection.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#define EDR_ADAPTIVE_PID_CACHE 96u
#define EDR_ADAPTIVE_BUDGET_WINDOW_MS 60000ULL
#define EDR_ADAPTIVE_DEFAULT_ADMIT_BUDGET_PER_MIN 1200L
#define EDR_ADAPTIVE_DEFAULT_SCRIPT_BUDGET_PER_MIN 240L

typedef struct {
  EdrLiveProcessGeneration generation;
  uint64_t until_ms;
} EdrAdaptivePidEntry;

/* AVE and preprocess publish while the collector reads. Keep the identity,
 * expiry and rule label coherent without holding a lock over any OS query. */
#if defined(_WIN32)
static SRWLOCK s_generation_lock = SRWLOCK_INIT;
#define GENERATION_LOCK() AcquireSRWLockExclusive(&s_generation_lock)
#define GENERATION_UNLOCK() ReleaseSRWLockExclusive(&s_generation_lock)
#else
static pthread_mutex_t s_generation_lock = PTHREAD_MUTEX_INITIALIZER;
#define GENERATION_LOCK() pthread_mutex_lock(&s_generation_lock)
#define GENERATION_UNLOCK() pthread_mutex_unlock(&s_generation_lock)
#endif

static volatile long s_enabled = 1;
static volatile long s_ttl_s = 180;
static volatile long s_min_severity = 3;
static volatile long s_level;
static volatile uint64_t s_until_ms;
static volatile uint64_t s_boosts;
static volatile uint64_t s_last_boost_unix_ms;
static volatile uint64_t s_budget_window_ms;
static volatile uint64_t s_budget_used;
static volatile uint64_t s_shadow_used;
static volatile uint64_t s_script_budget_used;
static volatile uint64_t s_boost_expires_unix_ms;
static volatile long s_admit_budget_per_min = EDR_ADAPTIVE_DEFAULT_ADMIT_BUDGET_PER_MIN;
static volatile long s_script_budget_per_min = EDR_ADAPTIVE_DEFAULT_SCRIPT_BUDGET_PER_MIN;
static EdrAdaptivePidEntry s_pid_cache[EDR_ADAPTIVE_PID_CACHE];
static uint32_t s_pid_next;
/* Shadow scores cannot evict an alert grant or activate global collection. */
static EdrAdaptivePidEntry s_baseline_cache[EDR_ADAPTIVE_PID_CACHE];
static volatile uint64_t s_baseline_until_ms;
static char s_last_rule_id[64];

/* Sensor-interest matching must never run against a prefix that looks like a
 * complete record value. */
static int adaptive_copy_cstr_exact(char *out, size_t out_cap, const char *source,
                                    size_t source_cap) {
  const char *end;
  size_t length;
  if (!out || out_cap == 0u || !source || source_cap == 0u) {
    return 0;
  }
  end = (const char *)memchr(source, '\0', source_cap);
  if (!end) {
    return 0;
  }
  length = (size_t)(end - source);
  if (length >= out_cap) {
    return 0;
  }
  memcpy(out, source, length + 1u);
  return 1;
}

static int adaptive_env_bool(const char *name, int fallback) {
  const char *v = getenv(name);
  if (!v || !v[0]) {
    return fallback;
  }
  return !(v[0] == '0' || v[0] == 'n' || v[0] == 'N' || v[0] == 'f' || v[0] == 'F');
}

static long adaptive_env_long(const char *name, long fallback, long minv, long maxv) {
  const char *v = getenv(name);
  long out = fallback;
  if (v && v[0]) {
    out = strtol(v, NULL, 10);
  }
  if (out < minv) {
    out = minv;
  }
  if (out > maxv) {
    out = maxv;
  }
  return out;
}

static uint64_t adaptive_monotonic_ms(void) {
#if defined(EDR_ADAPTIVE_COLLECTION_TESTING)
  extern uint64_t edr_adaptive_collection_test_monotonic_ms(void);
  return edr_adaptive_collection_test_monotonic_ms();
#elif defined(_WIN32)
  return (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static uint64_t adaptive_unix_ms(void) {
#if defined(_WIN32)
  FILETIME ft;
  ULARGE_INTEGER u;
  GetSystemTimeAsFileTime(&ft);
  u.LowPart = ft.dwLowDateTime;
  u.HighPart = ft.dwHighDateTime;
  if (u.QuadPart < 116444736000000000ULL) {
    return 0;
  }
  return (u.QuadPart - 116444736000000000ULL) / 10000ULL;
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000ULL);
#endif
}

static uint64_t adaptive_load64(volatile uint64_t *p) {
#if defined(_WIN32)
  return (uint64_t)InterlockedCompareExchange64((volatile LONG64 *)p, 0, 0);
#elif defined(__GNUC__) || defined(__clang__)
  return __atomic_load_n(p, __ATOMIC_RELAXED);
#else
  return *p;
#endif
}

static void adaptive_store64(volatile uint64_t *p, uint64_t v) {
#if defined(_WIN32)
  (void)InterlockedExchange64((volatile LONG64 *)p, (LONG64)v);
#elif defined(__GNUC__) || defined(__clang__)
  __atomic_store_n(p, v, __ATOMIC_RELAXED);
#else
  *p = v;
#endif
}

static uint64_t adaptive_inc64(volatile uint64_t *p) {
#if defined(_WIN32)
  return (uint64_t)InterlockedIncrement64((volatile LONG64 *)p);
#elif defined(__GNUC__) || defined(__clang__)
  return __atomic_add_fetch(p, 1, __ATOMIC_RELAXED);
#else
  return ++(*p);
#endif
}

static uint64_t adaptive_exchange64(volatile uint64_t *p, uint64_t v) {
#if defined(_WIN32)
  return (uint64_t)InterlockedExchange64((volatile LONG64 *)p, (LONG64)v);
#elif defined(__GNUC__) || defined(__clang__)
  return __atomic_exchange_n(p, v, __ATOMIC_RELAXED);
#else
  uint64_t old = *p;
  *p = v;
  return old;
#endif
}

static long adaptive_load_long(volatile long *p) {
#if defined(_WIN32)
  return InterlockedCompareExchange(p, 0, 0);
#elif defined(__GNUC__) || defined(__clang__)
  return __atomic_load_n(p, __ATOMIC_RELAXED);
#else
  return *p;
#endif
}

static void adaptive_store_long(volatile long *p, long v) {
#if defined(_WIN32)
  (void)InterlockedExchange(p, v);
#elif defined(__GNUC__) || defined(__clang__)
  __atomic_store_n(p, v, __ATOMIC_RELAXED);
#else
  *p = v;
#endif
}

static int adaptive_contains_ci(const char *s, const char *needle) {
  size_t n;
  if (!s || !needle || !needle[0]) {
    return 0;
  }
  n = strlen(needle);
  for (; *s; s++) {
    size_t i = 0u;
    while (i < n && s[i]) {
      char a = s[i], b = needle[i];
      if (a >= 'A' && a <= 'Z') {
        a = (char)(a - 'A' + 'a');
      }
      if (b >= 'A' && b <= 'Z') {
        b = (char)(b - 'A' + 'a');
      }
      if (a != b) {
        break;
      }
      i++;
    }
    if (i == n) {
      return 1;
    }
  }
  return 0;
}

static int adaptive_process_interesting(const char *name) {
  static const char *items[] = {
      "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe", "mshta.exe",
      "rundll32.exe", "regsvr32.exe", "certutil.exe", "bitsadmin.exe", "wmic.exe",
      "psexec.exe", "psexesvc.exe", "curl.exe", "wget.exe", "rclone.exe", "ngrok.exe",
      "frpc.exe", "chisel.exe", "plink.exe", "anydesk.exe", "teamviewer.exe",
  };
  if (!name || !name[0]) {
    return 0;
  }
  for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
    if (adaptive_contains_ci(name, items[i])) {
      return 1;
    }
  }
  return 0;
}

static int adaptive_remote_admin_port(uint32_t port) {
  switch (port) {
    case 22:
    case 135:
    case 139:
    case 445:
    case 3389:
    case 5985:
    case 5986:
    case 47001:
      return 1;
    default:
      return 0;
  }
}

static int adaptive_event_is_script(EdrEventType type) {
  return type == EDR_EVENT_SCRIPT_POWERSHELL || type == EDR_EVENT_SCRIPT_WMI;
}

static int adaptive_budget_allow(EdrEventType type, uint64_t now_ms, int shadow) {
  long limit = adaptive_load_long(&s_admit_budget_per_min);
  long script_limit = adaptive_load_long(&s_script_budget_per_min);
  uint64_t window = adaptive_load64(&s_budget_window_ms);
  uint64_t used;
  if (limit <= 0) {
    return 1;
  }
  if (window == 0u || now_ms < window || now_ms - window >= EDR_ADAPTIVE_BUDGET_WINDOW_MS) {
    adaptive_store64(&s_budget_window_ms, now_ms);
    adaptive_exchange64(&s_budget_used, 0u);
    adaptive_exchange64(&s_shadow_used, 0u);
    adaptive_exchange64(&s_script_budget_used, 0u);
  }
  /* Shadow traffic shares the configured hard cap. Reserve at least three
   * quarters of it for existing alert collection, including very small caps. */
  if (shadow && adaptive_inc64(&s_shadow_used) > (uint64_t)limit / 4u) return 0;
  if (adaptive_event_is_script(type) && script_limit > 0) {
    used = adaptive_inc64(&s_script_budget_used);
    if (used > (uint64_t)script_limit) {
      return 0;
    }
  }
  used = adaptive_inc64(&s_budget_used);
  return used <= (uint64_t)limit;
}

/* ETW often supplies only the actor StartKey. At least one generation field
 * must match and every field observed on both sides must agree. */
static int same_generation(const EdrLiveProcessGeneration *a,
                           const EdrLiveProcessGeneration *b) {
  if (!a->pid || a->pid != b->pid) return 0;
  int key = a->process_start_key && b->process_start_key;
  int birth = a->creation_filetime_100ns && b->creation_filetime_100ns;
  return (key || birth) && (!key || a->process_start_key == b->process_start_key) &&
         (!birth || a->creation_filetime_100ns == b->creation_filetime_100ns);
}

static uint64_t generation_until_locked(const EdrLiveProcessGeneration *generation,
                                        uint64_t now_ms) {
  uint64_t until = 0u;
  if (!generation->pid || (!generation->process_start_key && !generation->creation_filetime_100ns))
    return 0u;
  for (size_t i = 0; i < EDR_ADAPTIVE_PID_CACHE; ++i) {
    const EdrAdaptivePidEntry *entry = &s_pid_cache[i];
    if (entry->until_ms < now_ms || !same_generation(&entry->generation, generation)) continue;
    /* A partial observation cannot choose between two active lifetimes. */
    if (until) return 0u;
    until = entry->until_ms;
  }
  return until;
}

static void mark_generation_locked(const EdrLiveProcessGeneration *generation,
                                   uint64_t now_ms, uint64_t until_ms) {
  if (!generation || !generation->pid ||
      (!generation->process_start_key && !generation->creation_filetime_100ns)) return;
  EdrAdaptivePidEntry *available = NULL, *match = NULL;
  for (size_t i = 0; i < EDR_ADAPTIVE_PID_CACHE; ++i) {
    EdrAdaptivePidEntry *entry = &s_pid_cache[i];
    if (!entry->until_ms || entry->until_ms < now_ms) {
      if (!available) available = entry;
      continue;
    }
    if (!same_generation(&entry->generation, generation)) continue;
    if (!match) {
      match = entry;
      continue;
    }
    /* A partial trigger cannot renew either of two ambiguous lifetimes.
     * A complete trigger may unify a key-only and a birth-only grant. */
    if (!generation->process_start_key || !generation->creation_filetime_100ns) return;
    if (entry->until_ms > until_ms) until_ms = entry->until_ms;
    entry->until_ms = 0u;
  }
  if (match) {
    if (generation->process_start_key) match->generation.process_start_key = generation->process_start_key;
    if (generation->creation_filetime_100ns)
      match->generation.creation_filetime_100ns = generation->creation_filetime_100ns;
    if (until_ms > match->until_ms) match->until_ms = until_ms;
    return;
  }
  if (!available) available = &s_pid_cache[s_pid_next++ % EDR_ADAPTIVE_PID_CACHE];
  available->generation = *generation;
  available->until_ms = until_ms;
}

static EdrLiveProcessGeneration subject_generation(const EdrBehaviorRecord *r) {
  return (EdrLiveProcessGeneration){r->pid, r->process_start_key, r->process_creation_filetime_100ns};
}

static EdrLiveProcessGeneration parent_generation(const EdrBehaviorRecord *r) {
  return (EdrLiveProcessGeneration){r->ppid, r->parent_process_start_key,
                                   r->parent_process_creation_filetime_100ns};
}

static uint64_t baseline_until_locked(const EdrLiveProcessGeneration *g, uint64_t now) {
  /* ETW file and registry feeds may have only StartKey. Never use a bare
   * PID, and refuse a partial match spanning two different lifetimes. */
  if (!g->pid || !g->process_start_key || now >= adaptive_load64(&s_baseline_until_ms)) return 0u;
  uint64_t until = 0;
  for (size_t i = 0; i < EDR_ADAPTIVE_PID_CACHE; ++i) {
    const EdrAdaptivePidEntry *entry = &s_baseline_cache[i];
    if (entry->until_ms <= now || !same_generation(&entry->generation, g)) continue;
    if (until) return 0;
    until = entry->until_ms;
  }
  return until;
}

static void baseline_grant_locked(const EdrLiveProcessGeneration *g, uint64_t now, uint64_t until) {
  if (!g->pid || !g->process_start_key || !g->creation_filetime_100ns ||
      baseline_until_locked(g, now)) return; /* Repeats do not slide the deadline. */
  for (size_t i = 0; i < EDR_ADAPTIVE_PID_CACHE; ++i) {
    if (s_baseline_cache[i].until_ms > now) continue;
    s_baseline_cache[i].generation = *g;
    s_baseline_cache[i].until_ms = until;
    if (until > adaptive_load64(&s_baseline_until_ms)) adaptive_store64(&s_baseline_until_ms, until);
    break;
  }
}

void edr_adaptive_collection_observe_baseline(const EdrBehaviorRecord *record) {
  if (!record || !adaptive_load_long(&s_enabled) ||
      !memchr(record->process_generation_source, 0, sizeof(record->process_generation_source))) return;
  const char *source = record->process_generation_source;
  if (strcmp(source, "kernel_payload_live_telemetry") &&
      strcmp(source, "etw_start_key_live_telemetry") &&
      strcmp(source, "process_tree_cache_verified")) return;
  EdrLiveProcessGeneration g = subject_generation(record);
  uint64_t now = adaptive_monotonic_ms();
  GENERATION_LOCK();
  if (adaptive_load_long(&s_enabled))
    baseline_grant_locked(&g, now, now + (uint64_t)adaptive_load_long(&s_ttl_s) * 1000u);
  GENERATION_UNLOCK();
}

void edr_adaptive_collection_observe_parent(const EdrBehaviorRecord *record) {
  if (!record || !edr_adaptive_collection_active() || !edr_behavior_parent_context_bound(record)) return;
  EdrLiveProcessGeneration child = subject_generation(record);
  EdrLiveProcessGeneration parent = parent_generation(record);
  uint64_t now = adaptive_monotonic_ms();
  GENERATION_LOCK();
  uint64_t until = generation_until_locked(&parent, now);
  if (until) mark_generation_locked(&child, now, until);
  else if ((until = baseline_until_locked(&parent, now)) != 0u)
    baseline_grant_locked(&child, now, until);
  GENERATION_UNLOCK();
}

void edr_adaptive_collection_configure(const EdrConfig *cfg) {
  long enabled = 1;
  long ttl = 180;
  long minsev = 3;
  long admit_budget = EDR_ADAPTIVE_DEFAULT_ADMIT_BUDGET_PER_MIN;
  uint64_t boost_expires_ms = 0u;
  if (cfg) {
    enabled = cfg->collection.adaptive_enabled ? 1 : 0;
    ttl = (long)cfg->collection.adaptive_boost_seconds;
    minsev = (long)cfg->collection.adaptive_min_severity;
    if (cfg->collection.adaptive_admit_budget_per_min > 0u) {
      long b = (long)cfg->collection.adaptive_admit_budget_per_min;
      if (b < 100L) b = 100L;
      if (b > 6000L) b = 6000L;
      admit_budget = b;
    }
    boost_expires_ms = cfg->collection.boost_expires_at_unix_ms;
  }
  enabled = adaptive_env_bool("EDR_ADAPTIVE_COLLECTION", (int)enabled) ? 1 : 0;
  ttl = adaptive_env_long("EDR_ADAPTIVE_COLLECTION_TTL_S", ttl, 30, 1800);
  minsev = adaptive_env_long("EDR_ADAPTIVE_COLLECTION_MIN_SEVERITY", minsev, 1, 5);
  adaptive_store_long(&s_admit_budget_per_min,
                      adaptive_env_long("EDR_ADAPTIVE_COLLECTION_ADMIT_BUDGET_PER_MIN",
                                        admit_budget, 0, 100000));
  adaptive_store_long(&s_script_budget_per_min,
                      adaptive_env_long("EDR_ADAPTIVE_COLLECTION_SCRIPT_BUDGET_PER_MIN",
                                        EDR_ADAPTIVE_DEFAULT_SCRIPT_BUDGET_PER_MIN, 0, 100000));
  adaptive_store64(&s_boost_expires_unix_ms, boost_expires_ms);
  adaptive_store64(&s_budget_window_ms, 0u);
  adaptive_exchange64(&s_budget_used, 0u);
  adaptive_exchange64(&s_script_budget_used, 0u);
  GENERATION_LOCK();
  memset(s_baseline_cache, 0, sizeof(s_baseline_cache));
  adaptive_store64(&s_baseline_until_ms, 0u);
  adaptive_store_long(&s_enabled, enabled);
  GENERATION_UNLOCK();
  adaptive_store_long(&s_ttl_s, ttl);
  adaptive_store_long(&s_min_severity, minsev);
}

static int adaptive_cohort_boost_active(void) {
  uint64_t expires_ms = adaptive_load64(&s_boost_expires_unix_ms);
  return expires_ms > 0u && adaptive_unix_ms() < expires_ms;
}

static void adaptive_raise(int severity, const char *rule_id,
                           const EdrLiveProcessGeneration *subject,
                           const EdrLiveProcessGeneration *parent) {
  long effective_min_severity = adaptive_load_long(&s_min_severity);
  if (adaptive_cohort_boost_active() && effective_min_severity > 2L) {
    effective_min_severity = 2L;
  }
  if (!adaptive_load_long(&s_enabled) || severity < effective_min_severity) {
    return;
  }
  uint64_t now = adaptive_monotonic_ms();
  uint64_t ttl_ms = (uint64_t)adaptive_load_long(&s_ttl_s) * 1000ULL;
  uint64_t until = now + ttl_ms;
  uint64_t raised_at = adaptive_unix_ms();
  GENERATION_LOCK();
  uint64_t current = adaptive_load64(&s_until_ms);
  if (until > current) {
    adaptive_store64(&s_until_ms, until);
  }
  if (severity > adaptive_load_long(&s_level)) {
    adaptive_store_long(&s_level, severity);
  }
  mark_generation_locked(subject, now, until);
  mark_generation_locked(parent, now, until);
  adaptive_store64(&s_last_boost_unix_ms, raised_at);
  adaptive_inc64(&s_boosts);
  if (rule_id && rule_id[0]) {
    snprintf(s_last_rule_id, sizeof(s_last_rule_id), "%s", rule_id);
  }
  GENERATION_UNLOCK();
}

void edr_adaptive_collection_raise(int severity, const char *rule_id,
                                   const EdrBehaviorRecord *record) {
  if (!record) return;
  EdrLiveProcessGeneration subject = subject_generation(record);
  EdrLiveProcessGeneration parent = parent_generation(record);
  adaptive_raise(severity, rule_id, &subject,
                 edr_behavior_parent_context_bound(record) ? &parent : NULL);
}

void edr_adaptive_collection_raise_for_generation(int severity, const char *rule_id,
                                                  const EdrLiveProcessGeneration *generation) {
  adaptive_raise(severity, rule_id, generation, NULL);
}

int edr_adaptive_collection_active(void) {
  if (!adaptive_load_long(&s_enabled)) {
    return 0;
  }
  uint64_t now = adaptive_monotonic_ms();
  return now <= adaptive_load64(&s_until_ms) || now < adaptive_load64(&s_baseline_until_ms) ||
         adaptive_cohort_boost_active();
}

int edr_adaptive_collection_should_admit_interest(const EdrSensorInterestEvent *event) {
  uint64_t now;
  int pid_hit;
  if (!event || !edr_adaptive_collection_active()) {
    return 0;
  }
  now = adaptive_monotonic_ms();
  /* Raw parent_pid has no lifetime proof. Inheritance happens only after
   * the parent binding has been verified at the child's birth. */
  EdrLiveProcessGeneration subject = {event->pid, event->process_start_key,
                                       event->process_creation_filetime_100ns};
  GENERATION_LOCK();
  pid_hit = generation_until_locked(&subject, now) != 0u;
  int shadow = !pid_hit && baseline_until_locked(&subject, now) != 0u;
  GENERATION_UNLOCK();
  if (shadow) {
    switch (event->type) {
      case EDR_EVENT_PROCESS_CREATE:
      case EDR_EVENT_NET_CONNECT:
      case EDR_EVENT_NET_LISTEN:
      case EDR_EVENT_NET_DNS_QUERY:
      case EDR_EVENT_NET_TLS_HANDSHAKE:
      case EDR_EVENT_FILE_CREATE:
      case EDR_EVENT_FILE_WRITE:
      case EDR_EVENT_FILE_DELETE:
      case EDR_EVENT_FILE_RENAME:
      case EDR_EVENT_REG_CREATE_KEY:
      case EDR_EVENT_REG_SET_VALUE:
      case EDR_EVENT_REG_DELETE_KEY:
        if (adaptive_budget_allow(event->type, now, 1)) return 1;
        break; /* An independent alert can still admit this event. */
      default: break;
    }
  }
  if (now > adaptive_load64(&s_until_ms) && !adaptive_cohort_boost_active()) return 0;
  if (!pid_hit &&
      !(event->type == EDR_EVENT_NET_CONNECT || event->type == EDR_EVENT_NET_LISTEN ||
        event->type == EDR_EVENT_NET_DNS_QUERY || event->type == EDR_EVENT_NET_TLS_HANDSHAKE) &&
      !(event->type == EDR_EVENT_PROTOCOL_SHELLCODE || event->type == EDR_EVENT_WEBSHELL_DETECTED ||
        event->type == EDR_EVENT_BEHAVIOR_ONNX_ALERT)) {
    return 0;
  }
  if (!adaptive_budget_allow(event->type, now, 0)) {
    return 0;
  }
  switch (event->type) {
    case EDR_EVENT_PROCESS_CREATE:
    case EDR_EVENT_SCRIPT_POWERSHELL:
    case EDR_EVENT_SCRIPT_WMI:
    case EDR_EVENT_PROTOCOL_SHELLCODE:
    case EDR_EVENT_WEBSHELL_DETECTED:
    case EDR_EVENT_BEHAVIOR_ONNX_ALERT:
      return 1;
    case EDR_EVENT_NET_CONNECT:
    case EDR_EVENT_NET_LISTEN:
    case EDR_EVENT_NET_DNS_QUERY:
    case EDR_EVENT_NET_TLS_HANDSHAKE:
      return pid_hit || adaptive_process_interesting(event->process_name) ||
             adaptive_remote_admin_port(event->remote_port) ||
             adaptive_env_bool("EDR_ADAPTIVE_COLLECTION_KEEP_ALL_NET", 0);
    case EDR_EVENT_FILE_CREATE:
    case EDR_EVENT_FILE_WRITE:
    case EDR_EVENT_FILE_DELETE:
    case EDR_EVENT_FILE_RENAME:
    case EDR_EVENT_FILE_PERMISSION_CHANGE:
    case EDR_EVENT_FILE_READ:
    case EDR_EVENT_REG_CREATE_KEY:
    case EDR_EVENT_REG_SET_VALUE:
    case EDR_EVENT_REG_DELETE_KEY:
      return pid_hit;
    case EDR_EVENT_PROCESS_TERMINATE:
    case EDR_EVENT_DLL_LOAD:
      return pid_hit && adaptive_env_bool("EDR_ADAPTIVE_COLLECTION_KEEP_LIFECYCLE", 0);
    case EDR_EVENT_AUTH_LOGIN:
    case EDR_EVENT_AUTH_LOGOUT:
    case EDR_EVENT_AUTH_FAILED:
      return adaptive_env_bool("EDR_ADAPTIVE_COLLECTION_KEEP_AUTH", 0);
    default:
      return 0;
  }
}

int edr_adaptive_collection_should_admit_record(const EdrBehaviorRecord *record) {
  EdrSensorInterestEvent event;
  const char *path;
  size_t path_cap;
  if (!record) {
    return 0;
  }
  memset(&event, 0, sizeof(event));
  event.type = record->type;
  event.pid = record->pid;
  event.parent_pid = record->ppid;
  event.process_start_key = record->process_start_key;
  event.process_creation_filetime_100ns = record->process_creation_filetime_100ns;
  event.remote_port = (uint32_t)record->net_dport;
  if (record->file_path[0]) {
    path = record->file_path;
    path_cap = sizeof(record->file_path);
  } else if (record->network_aux_path[0]) {
    path = record->network_aux_path;
    path_cap = sizeof(record->network_aux_path);
  } else {
    path = record->exe_path;
    path_cap = sizeof(record->exe_path);
  }
  if (!adaptive_copy_cstr_exact(event.process_name, sizeof(event.process_name),
                                record->process_name, sizeof(record->process_name)) ||
      !adaptive_copy_cstr_exact(event.path, sizeof(event.path), path, path_cap) ||
      !adaptive_copy_cstr_exact(event.registry_path, sizeof(event.registry_path),
                                record->reg_key_path, sizeof(record->reg_key_path))) {
    fprintf(stderr, "[adaptive_collection] record rejected: interest field is not losslessly representable\n");
    return 0;
  }
  edr_adaptive_collection_observe_parent(record);
  return edr_adaptive_collection_should_admit_interest(&event);
}

void edr_adaptive_collection_get_status(EdrAdaptiveCollectionStatus *out_status) {
  uint64_t now;
  uint64_t until;
  if (!out_status) {
    return;
  }
  memset(out_status, 0, sizeof(*out_status));
  now = adaptive_monotonic_ms();
  GENERATION_LOCK();
  until = adaptive_load64(&s_until_ms);
  uint64_t shadow = adaptive_load64(&s_baseline_until_ms);
  if (shadow > until && shadow > now) until = shadow;
  out_status->enabled = adaptive_load_long(&s_enabled) ? 1 : 0;
  out_status->active = out_status->enabled && now <= until;
  out_status->ttl_s = (uint32_t)adaptive_load_long(&s_ttl_s);
  out_status->min_severity = (uint32_t)adaptive_load_long(&s_min_severity);
  out_status->level = (int)adaptive_load_long(&s_level);
  out_status->boosts = adaptive_load64(&s_boosts);
  out_status->last_boost_unix_ms = adaptive_load64(&s_last_boost_unix_ms);
  if (out_status->active && until > now) {
    out_status->remaining_s = (uint32_t)((until - now + 999ULL) / 1000ULL);
  }
  {
    uint64_t unix_now = adaptive_unix_ms();
    uint64_t boost_exp = adaptive_load64(&s_boost_expires_unix_ms);
    if (adaptive_load_long(&s_enabled) && boost_exp > unix_now) {
      uint32_t boost_rem_s = (uint32_t)((boost_exp - unix_now + 999ULL) / 1000ULL);
      out_status->active = 1;
      if (boost_rem_s > out_status->remaining_s) {
        out_status->remaining_s = boost_rem_s;
      }
      if (out_status->min_severity > 2u) {
        out_status->min_severity = 2u;
      }
    }
  }
  snprintf(out_status->last_rule_id, sizeof(out_status->last_rule_id), "%s", s_last_rule_id);
  GENERATION_UNLOCK();
}
