/* §9 自保护 — 信号审计、防调试、总线背压、可选 Windows Job Object、看门狗 */

#include "edr/self_protect.h"

#include "edr/config.h"
#include "edr/event_bus.h"
#include "edr/heartbeat.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifndef _WIN32
#include <signal.h>
#include <unistd.h>
#endif

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#endif

static int s_active;
static char s_pidfile_path[1024];
static int s_pidfile_written;
static void (*s_shutdown_hook)(int);

static const EdrConfig *s_cfg;
static EdrEventBus *s_bus;

#ifdef _WIN32
static HANDLE s_job;
#endif

static int s_dbg_last;
static unsigned s_poll_tick;
static unsigned s_pressure_warn_count;
static unsigned s_subsystem_stale_warn_count;

void edr_self_protect_set_shutdown_hook(void (*cb)(int signo)) { s_shutdown_hook = cb; }

#ifndef _WIN32
static void edr_sp_on_signal(int s) {
  fprintf(stderr, "[self_protect] signal received %d (audit)\n", s);
  if (s_shutdown_hook) {
    s_shutdown_hook(s);
  }
}
#endif

int edr_self_protect_debugger_attached(void) {
#ifdef _WIN32
  if (IsDebuggerPresent()) {
    return 1;
  }
  BOOL remote = FALSE;
  if (CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote) {
    return 1;
  }
  return 0;
#else
  FILE *f = fopen("/proc/self/status", "r");
  if (!f) {
    return 0;
  }
  char line[256];
  while (fgets(line, sizeof(line), f)) {
    int tracer = 0;
    if (sscanf(line, "TracerPid: %d", &tracer) == 1) {
      fclose(f);
      return tracer != 0;
    }
  }
  fclose(f);
  return 0;
#endif
}

/* Use the same per-type snapshot as health reporting. Reading three counters
 * separately under load can produce a total inconsistent with its two parts.
 * These are rejected enqueue attempts, not unique lost events. */
static void format_bus_counters(char *buf, size_t cap) {
  EdrEventBusRejections rejected;
  uint64_t ordinary = 0, p0 = 0;
  edr_event_bus_rejection_snapshot(s_bus, &rejected);
  for (size_t i = 0; i < EDR_EVENT_BUS_REJECTION_TYPES; ++i) {
    ordinary += rejected.ordinary[i];
    p0 += rejected.p0[i];
  }
  int n = snprintf(buf, cap, "hw_hits=%llu dropped=%llu",
                   (unsigned long long)(s_bus ? edr_event_bus_high_water_hits(s_bus) : 0ull),
                   (unsigned long long)(ordinary + p0));
  if (n < 0 || (size_t)n >= cap) return;
  /* Older status callers may only have room for the original aggregate. */
  int extra = snprintf(buf + n, cap - (size_t)n, " ordinary_reserve_rejected=%llu p0_reserve_rejected=%llu",
                       (unsigned long long)ordinary, (unsigned long long)p0);
  if (extra < 0 || (size_t)extra >= cap - (size_t)n) buf[n] = '\0';
}

static void format_status(char *buf, size_t cap, const EdrEventBusSnapshot *snapshot) {
  if (!buf || cap < 32u) {
    return;
  }
  unsigned pct = 0;
  if (s_bus) {
    uint32_t c = edr_event_bus_capacity(s_bus);
    if (c > 0u) {
      uint32_t used = snapshot ? snapshot->used : edr_event_bus_used_approx(s_bus);
      pct = (unsigned)(100ull * used / c);
    }
  }
#ifdef _WIN32
  int job = (s_job != NULL && s_job != INVALID_HANDLE_VALUE) ? 1 : 0;
#else
  int job = 0;
#endif
  int ac = s_active ? 1 : 0;
  int adcfg = (s_cfg && s_cfg->self_protect.anti_debug) ? 1 : 0;
  int n = snprintf(buf, cap, "active=%d debugger=%d bus_pct=%u job_win=%d anti_debug_cfg=%d ",
                   ac, edr_self_protect_debugger_attached(), pct, job, adcfg);
  if (n < 0 || (size_t)n >= cap) return;
  if (snapshot) {
    /* Windows watchdog already captured both rejection classes under one
     * try-lock and prints them with the flow counters. Do not lock again. */
    snprintf(buf + n, cap - (size_t)n, "hw_hits=%llu dropped=%llu",
             (unsigned long long)snapshot->high_water_hits, (unsigned long long)snapshot->dropped);
  } else {
    format_bus_counters(buf + n, cap - (size_t)n);
  }
}

void edr_self_protect_format_status(char *buf, size_t cap) {
  format_status(buf, cap, NULL);
}

#ifdef _WIN32
static uint64_t filetime_ticks(FILETIME value) {
  return ((uint64_t)value.dwHighDateTime << 32) | value.dwLowDateTime;
}

/* One Windows bus per Agent lifetime. Read counters under the existing lock,
 * then collect process costs outside it. Never infer a pop from POSIX estimates. */
static void log_windows_watchdog(void) {
  char status[192], cost[160] = "";
  EdrEventBusSnapshot bus;
  if (!edr_event_bus_try_snapshot(s_bus, &bus)) {
    fprintf(stderr, "[self_protect] watchdog bus_snapshot=unavailable\n");
    return;
  }
  ULONGLONG tick = GetTickCount64();
  format_status(status, sizeof(status), &bus);
  HANDLE process = GetCurrentProcess();
  FILETIME born, exited, kernel, user;
  if (!GetProcessTimes(process, &born, &exited, &kernel, &user)) {
    fprintf(stderr, "[self_protect] watchdog %s process_times_error=%lu\n", status, GetLastError());
    return;
  }
  IO_COUNTERS io;
  PROCESS_MEMORY_COUNTERS memory;
  if (GetProcessIoCounters(process, &io) &&
      GetProcessMemoryInfo(process, &memory, sizeof(memory))) {
    snprintf(cost, sizeof(cost), " working_set=%llu read_bytes=%llu write_bytes=%llu",
             (unsigned long long)memory.WorkingSetSize, io.ReadTransferCount, io.WriteTransferCount);
  }
  fprintf(stderr, "[self_protect] watchdog %s tick_ms=%llu pid=%lu born_100ns=%llu "
          "capacity=%u used=%u pushed=%llu ordinary_rejected=%llu p0_rejected=%llu cpu_100ns=%llu%s\n",
          status, tick, GetCurrentProcessId(), (unsigned long long)filetime_ticks(born),
          edr_event_bus_capacity(s_bus), bus.used, (unsigned long long)bus.pushed,
          (unsigned long long)bus.ordinary_rejected, (unsigned long long)bus.p0_rejected,
          (unsigned long long)(filetime_ticks(kernel) + filetime_ticks(user)), cost);
}
#endif

static void try_install_job_windows(void) {
#ifdef _WIN32
  if (!s_cfg || !s_cfg->self_protect.job_object_windows) {
    return;
  }
  if (s_job && s_job != INVALID_HANDLE_VALUE) {
    return;
  }
  s_job = CreateJobObjectW(NULL, NULL);
  if (!s_job || s_job == INVALID_HANDLE_VALUE) {
    fprintf(stderr, "[self_protect] CreateJobObject failed (%lu)\n", (unsigned long)GetLastError());
    s_job = NULL;
    return;
  }
  {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits;
    memset(&limits, 0, sizeof(limits));
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_BREAKAWAY_OK;
    if (!SetInformationJobObject(s_job, JobObjectExtendedLimitInformation,
                                 &limits, sizeof(limits))) {
      fprintf(stderr, "[self_protect] SetInformationJobObject breakaway failed (%lu)\n",
              (unsigned long)GetLastError());
      CloseHandle(s_job);
      s_job = NULL;
      return;
    }
  }
  if (!AssignProcessToJobObject(s_job, GetCurrentProcess())) {
    fprintf(stderr, "[self_protect] AssignProcessToJobObject failed (%lu)\n", (unsigned long)GetLastError());
    CloseHandle(s_job);
    s_job = NULL;
    return;
  }
  fprintf(stderr, "[self_protect] Windows Job Object assigned\n");
#else
  (void)0;
#endif
}

void edr_self_protect_apply_config(const EdrConfig *cfg) {
  s_cfg = cfg;
  try_install_job_windows();
}

void edr_self_protect_set_event_bus(EdrEventBus *bus) { s_bus = bus; }

void edr_self_protect_init(void) {
  if (s_active) {
    return;
  }
  s_pidfile_written = 0;
  s_pidfile_path[0] = '\0';
  const char *pf = getenv("EDR_SELF_PROTECT_PIDFILE");
  if (pf && pf[0]) {
    size_t n = 0;
    while (n + 1u < sizeof(s_pidfile_path) && pf[n]) {
      s_pidfile_path[n] = pf[n];
      n++;
    }
    s_pidfile_path[n] = '\0';
    FILE *f = fopen(s_pidfile_path, "w");
    if (f) {
#ifdef _WIN32
      fprintf(f, "%lu\n", (unsigned long)GetCurrentProcessId());
#else
      fprintf(f, "%d\n", (int)getpid());
#endif
      fclose(f);
      s_pidfile_written = 1;
      fprintf(stderr, "[self_protect] pid file written %s\n", s_pidfile_path);
    } else {
      fprintf(stderr, "[self_protect] pid file write failed %s\n", s_pidfile_path);
    }
  }
#ifndef _WIN32
  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = edr_sp_on_signal;
  sigemptyset(&sa.sa_mask);
  (void)sigaction(SIGTERM, &sa, NULL);
  (void)sigaction(SIGINT, &sa, NULL);
#endif
  s_active = 1;
#ifdef _WIN32
  fprintf(stderr, "[self_protect] enabled (audit)\n");
#else
  fprintf(stderr, "[self_protect] enabled (SIGTERM/SIGINT audit)\n");
#endif
}

void edr_self_protect_shutdown(void) {
#ifdef _WIN32
  if (s_job && s_job != INVALID_HANDLE_VALUE) {
    CloseHandle(s_job);
    s_job = NULL;
  }
#endif
  if (s_pidfile_written && s_pidfile_path[0]) {
    if (remove(s_pidfile_path) == 0) {
      fprintf(stderr, "[self_protect] pid file removed %s\n", s_pidfile_path);
    }
    s_pidfile_written = 0;
  }
  s_active = 0;
  s_bus = NULL;
  s_cfg = NULL;
}

void edr_self_protect_poll(void) {
  if (!s_active) {
    return;
  }
  s_poll_tick++;

  if (s_cfg && s_cfg->self_protect.anti_debug) {
    int d = edr_self_protect_debugger_attached();
    if (d && !s_dbg_last) {
      fprintf(stderr, "[self_protect] warning: debugger attached (audit, no exit)\n");
    }
    s_dbg_last = d;
  }

  if (s_bus && s_cfg && s_cfg->self_protect.event_bus_pressure_warn_pct > 0u) {
#ifdef _WIN32
    /* Spill space must not postpone an existing pressure warning. */
    uint32_t cap = edr_event_bus_configured_capacity(s_bus);
#else
    uint32_t cap = edr_event_bus_capacity(s_bus);
#endif
    if (cap > 0u) {
      uint32_t used = edr_event_bus_used_approx(s_bus);
      unsigned pct = (unsigned)(100u * used / cap);
      if (pct >= s_cfg->self_protect.event_bus_pressure_warn_pct) {
        if ((s_pressure_warn_count++ % 25u) == 0u) {
          char counters[160];
          format_bus_counters(counters, sizeof(counters));
          fprintf(stderr, "[self_protect] event bus usage %u%% (threshold %u%%) %s\n", pct,
                  (unsigned)s_cfg->self_protect.event_bus_pressure_warn_pct, counters);
        }
      }
    }
  }

  if (s_cfg && s_cfg->self_protect.subsystem_stale_timeout_s > 0u) {
    uint64_t max_age_ns = (uint64_t)s_cfg->self_protect.subsystem_stale_timeout_s * 1000000000ULL;
    uint32_t stale = edr_health_stale_mask(max_age_ns);
    if (stale != 0u && (s_subsystem_stale_warn_count++ % 25u) == 0u) {
      for (unsigned i = 0; i < (unsigned)EDR_HEALTH_COMPONENT_COUNT; i++) {
        if ((stale & (1u << i)) != 0u) {
          fprintf(stderr, "[self_protect] subsystem hang suspected: %s idle %llus (threshold %us)\n",
                  edr_health_component_name((EdrHealthComponent)i),
                  (unsigned long long)(edr_health_age_ns((EdrHealthComponent)i) / 1000000000ULL),
                  (unsigned)s_cfg->self_protect.subsystem_stale_timeout_s);
        }
      }
    }
  }

  if (s_cfg && s_cfg->self_protect.watchdog_log_interval_s > 0u) {
    unsigned ticks_per_s = 5u;
    unsigned period = s_cfg->self_protect.watchdog_log_interval_s * ticks_per_s;
    if (period > 0u && (s_poll_tick % period) == 0u) {
#ifdef _WIN32
      log_windows_watchdog();
#else
      char st[256];
      edr_self_protect_format_status(st, sizeof(st));
      fprintf(stderr, "[self_protect] watchdog %s\n", st);
#endif
    }
  }

  const char *w = getenv("EDR_SELF_PROTECT_WATCHDOG");
  if (w && w[0] == '1') {
    if ((s_poll_tick % 600u) == 0u) {
      fprintf(stderr, "[self_protect] watchdog tick (EDR_SELF_PROTECT_WATCHDOG=1)\n");
    }
  }
}
