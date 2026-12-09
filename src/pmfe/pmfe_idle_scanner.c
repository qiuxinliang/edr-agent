#include "edr/pmfe_idle_scanner.h"
#include "edr/pmfe_engine_internal.h"
#include "edr/pmfe_target_policy.h"
#include "edr/resource.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <psapi.h>
#include <tlhelp32.h>
#pragma comment(lib, "iphlpapi.lib")
#pragma comment(lib, "psapi.lib")

/* NtQuerySystemInformation: 单次内核调用获取全部进程信息，比 CreateToolhelp32Snapshot 快 30-50% */
typedef LONG NTSTATUS;
#define SystemProcessInformation 5
typedef struct _UNICODE_STRING_SYS {
  USHORT Length;
  USHORT MaximumLength;
  PWSTR  Buffer;
} UNICODE_STRING_SYS;
typedef struct _SYSTEM_PROCESS_INFORMATION {
  ULONG NextEntryOffset;
  ULONG NumberOfThreads;
  LARGE_INTEGER SpareLi1;
  LARGE_INTEGER SpareLi2;
  LARGE_INTEGER SpareLi3;
  LARGE_INTEGER CreateTime;
  LARGE_INTEGER UserTime;
  LARGE_INTEGER KernelTime;
  UNICODE_STRING_SYS ImageName;
  int BasePriority;
  HANDLE UniqueProcessId;
  HANDLE InheritedFromUniqueProcessId;
  ULONG HandleCount;
  ULONG SessionId;
  ULONG_PTR PageDirectoryBase;
  SIZE_T PeakVirtualSize;
  SIZE_T VirtualSize;
  ULONG PageFaultCount;
  SIZE_T PeakWorkingSetSize;
  SIZE_T WorkingSetSize;
  SIZE_T QuotaPeakPagedPoolUsage;
  SIZE_T QuotaPagedPoolUsage;
  SIZE_T QuotaPeakNonPagedPoolUsage;
  SIZE_T QuotaNonPagedPoolUsage;
  SIZE_T PagefileUsage;
  SIZE_T PeakPagefileUsage;
  SIZE_T PrivatePageCount;
  LARGE_INTEGER ReadOperationCount;
  LARGE_INTEGER WriteOperationCount;
  LARGE_INTEGER OtherOperationCount;
  LARGE_INTEGER ReadTransferCount;
  LARGE_INTEGER WriteTransferCount;
  LARGE_INTEGER OtherTransferCount;
} SYSTEM_PROCESS_INFORMATION;

typedef NTSTATUS (WINAPI *PmfeNtQuerySystemInformationFn)(
  ULONG SystemInformationClass,
  PVOID SystemInformation,
  ULONG SystemInformationLength,
  PULONG ReturnLength
);

static PmfeNtQuerySystemInformationFn s_pNtQuerySystemInformation = NULL;

static int init_nt_query(void) {
  if (s_pNtQuerySystemInformation) return 1;
  HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
  if (!ntdll) return 0;
  FARPROC fn = GetProcAddress(ntdll, "NtQuerySystemInformation");
  if (!fn) return 0;
  s_pNtQuerySystemInformation = (PmfeNtQuerySystemInformationFn)fn;
  return 1;
}
#else
#include <dirent.h>
#include <unistd.h>
#include <time.h>
#endif

static const EdrConfig *s_cfg = NULL;
#ifdef _WIN32
static volatile LONG s_stop;
static volatile LONG s_running;
#else
static volatile int s_stop;
static volatile int s_running;
#define InterlockedExchange(a, b) (*(a) = (b))
#endif
static uint64_t s_last_scan_ms;
static uint64_t s_last_idle_time;
static int s_idle_ticks;
static int s_busy_ticks;

#ifdef _WIN32
static const char *g_system_services[] = {
  "svchost.exe", "lsass.exe",   "spoolsv.exe", "services.exe",
  "winlogon.exe", "csrss.exe",  "dwm.exe",     "taskhostw.exe",
  "wlms.exe",     "wininit.exe","WmiPrvSE.exe", "msdtc.exe",
  "VSSVC.exe",    NULL
};

static int is_system_service(const char *name) {
  if (!name) return 0;
  const char *base = strrchr(name, '\\');
  base = base ? base + 1 : name;
  for (int i = 0; g_system_services[i]; i++) {
#ifdef _WIN32
    if (_stricmp(base, g_system_services[i]) == 0) return 1;
#else
    if (strcasecmp(base, g_system_services[i]) == 0) return 1;
#endif
  }
  return 0;
}
#endif

#ifdef _WIN32
static int build_tcp_pid_set(uint8_t *pid_set, size_t pid_set_cap) {
  memset(pid_set, 0, pid_set_cap);
  ULONG size = 0;
  GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
  if (size == 0) return 0;
  MIB_TCPTABLE_OWNER_PID *t = (MIB_TCPTABLE_OWNER_PID *)malloc(size);
  if (!t) return 0;
  if (GetExtendedTcpTable(t, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0) != NO_ERROR) {
    free(t);
    return 0;
  }
  int count = 0;
  for (DWORD i = 0; i < t->dwNumEntries; i++) {
    if (t->table[i].dwState == MIB_TCP_STATE_ESTAB) {
      DWORD pid = t->table[i].dwOwningPid;
      if ((size_t)(pid / 8) < pid_set_cap) {
        pid_set[pid / 8] |= (uint8_t)(1u << (pid % 8));
        count++;
      }
    }
  }
  free(t);
  return count;
}

static double cpu_usage_60s(void) {
  static FILETIME prev_idle, prev_kernel, prev_user;
  static int first = 1;
  FILETIME idle, kernel, user;
  if (!GetSystemTimes(&idle, &kernel, &user)) return 0.0;
  if (first) {
    prev_idle = idle; prev_kernel = kernel; prev_user = user;
    first = 0;
    return 0.0;
  }
  ULARGE_INTEGER d_idle, d_kernel, d_user;
  d_idle.QuadPart = *(ULONGLONG *)&idle - *(ULONGLONG *)&prev_idle;
  d_kernel.QuadPart = *(ULONGLONG *)&kernel - *(ULONGLONG *)&prev_kernel;
  d_user.QuadPart = *(ULONGLONG *)&user - *(ULONGLONG *)&prev_user;
  prev_idle = idle; prev_kernel = kernel; prev_user = user;
  ULONGLONG total_sys = d_kernel.QuadPart + d_user.QuadPart;
  if (total_sys == 0) return 0.0;
  return 100.0 * (1.0 - (double)d_idle.QuadPart / (double)total_sys);
}

static int is_on_battery(void) {
  SYSTEM_POWER_STATUS sps;
  if (!GetSystemPowerStatus(&sps)) return 0;
  return (sps.ACLineStatus == 0);
}

static int is_fullscreen(void) {
  HWND fg = GetForegroundWindow();
  if (!fg) return 0;
  RECT r;
  if (!GetWindowRect(fg, &r)) return 0;
  int w = r.right - r.left;
  int h = r.bottom - r.top;
  int sw = GetSystemMetrics(SM_CXSCREEN);
  int sh = GetSystemMetrics(SM_CYSCREEN);
  return (w >= sw && h >= sh);
}
#elif defined(__linux__)
static int parse_proc_net_tcp_inodes(const char *path, uint64_t *inodes, size_t max_inodes, size_t *out_n) {
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  char line[512];
  int first = 1;
  while (fgets(line, sizeof(line), f)) {
    if (first) { first = 0; continue; }
    unsigned long sl = 0, state = 0;
    unsigned long long inode = 0;
    char laddr[64], raddr[64];
    unsigned long txq = 0, rxq = 0, tr = 0, tm = 0, retr = 0, uid = 0, timeout = 0;
    if (sscanf(line, " %lu: %63s %63s %lx %lx:%lx %lx:%lx %lx %lu %lu %llu",
               &sl, laddr, raddr, &state, &txq, &rxq, &tr, &tm, &retr, &uid, &timeout, &inode) >= 12) {
      /* 01 == TCP_ESTABLISHED */
      if (state == 0x01 && inode > 0 && *out_n < max_inodes) {
        inodes[(*out_n)++] = (uint64_t)inode;
      }
    }
  }
  fclose(f);
  return (int)*out_n;
}

static int pid_has_established_inode(uint32_t pid, const uint64_t *inodes, size_t ninodes) {
  if (ninodes == 0) return 0;
  char fd_dir[64];
  snprintf(fd_dir, sizeof(fd_dir), "/proc/%u/fd", pid);
  DIR *d = opendir(fd_dir);
  if (!d) return 0;
  struct dirent *ent;
  int found = 0;
  while ((ent = readdir(d)) != NULL) {
    if (ent->d_name[0] == '.') continue;
    char link_path[320];
    char target[128];
    snprintf(link_path, sizeof(link_path), "/proc/%u/fd/%.128s", pid, ent->d_name);
    ssize_t n = readlink(link_path, target, sizeof(target) - 1);
    if (n > 8 && strncmp(target, "socket:[", 8) == 0) {
      target[n] = '\0';
      unsigned long long ino = strtoull(target + 8, NULL, 10);
      for (size_t i = 0; i < ninodes; i++) {
        if (inodes[i] == (uint64_t)ino) {
          found = 1;
          break;
        }
      }
      if (found) break;
    }
  }
  closedir(d);
  return found;
}

static int linux_pid_rss_mb(uint32_t pid, uint64_t *rss_mb_out) {
  *rss_mb_out = 0;
  char path[64];
  snprintf(path, sizeof(path), "/proc/%u/status", pid);
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char line[256];
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, "VmRSS:", 6) == 0) {
      unsigned long long kb = 0;
      if (sscanf(line + 6, " %llu", &kb) == 1) {
        *rss_mb_out = (uint64_t)(kb / 1024ull);
        fclose(f);
        return 0;
      }
    }
  }
  fclose(f);
  return 0;
}

static int linux_pid_has_unbacked_exec(uint32_t pid) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%u/maps", pid);
  FILE *f = fopen(path, "r");
  if (!f) return 0;
  char line[512];
  while (fgets(line, sizeof(line), f)) {
    if ((strstr(line, " r-xp ") || strstr(line, " rwxp ")) &&
        (strstr(line, "(deleted)") || strstr(line, "memfd:"))) {
      fclose(f);
      return 1;
    }
  }
  fclose(f);
  return 0;
}

static int build_tcp_pid_set(uint8_t *pid_set, size_t pid_set_cap) {
  memset(pid_set, 0, pid_set_cap);
  uint64_t inodes[512];
  size_t ninodes = 0;
  parse_proc_net_tcp_inodes("/proc/net/tcp", inodes, 512, &ninodes);
  parse_proc_net_tcp_inodes("/proc/net/tcp6", inodes, 512, &ninodes);
  if (ninodes == 0) return 0;
  DIR *proc = opendir("/proc");
  if (!proc) return 0;
  int count = 0;
  struct dirent *ent;
  while ((ent = readdir(proc)) != NULL) {
    if (!isdigit((unsigned char)ent->d_name[0])) continue;
    unsigned long pid = strtoul(ent->d_name, NULL, 10);
    if (pid <= 100 || (size_t)(pid / 8) >= pid_set_cap) continue;
    if (pid_has_established_inode((uint32_t)pid, inodes, ninodes)) {
      pid_set[pid / 8] |= (uint8_t)(1u << (pid % 8));
      count++;
    }
  }
  closedir(proc);
  return count;
}

static double cpu_usage_60s(void) {
  static unsigned long long prev_total = 0, prev_idle = 0;
  static int first = 1;
  FILE *f = fopen("/proc/stat", "r");
  if (!f) return 0.0;
  char line[256];
  if (!fgets(line, sizeof(line), f)) { fclose(f); return 0.0; }
  fclose(f);
  unsigned long long user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
  if (sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
             &user, &nice, &sys, &idle, &iowait, &irq, &softirq, &steal) < 4) {
    return 0.0;
  }
  unsigned long long idle_all = idle + iowait;
  unsigned long long total = user + nice + sys + idle_all + irq + softirq + steal;
  if (first) {
    prev_total = total;
    prev_idle = idle_all;
    first = 0;
    return 0.0;
  }
  unsigned long long d_total = total - prev_total;
  unsigned long long d_idle = idle_all - prev_idle;
  prev_total = total;
  prev_idle = idle_all;
  if (d_total == 0) return 0.0;
  return 100.0 * (1.0 - (double)d_idle / (double)d_total);
}
static int is_on_battery(void) { return 0; }
static int is_fullscreen(void) { return 0; }
#else
static int build_tcp_pid_set(uint8_t *pid_set, size_t pid_set_cap) {
  (void)pid_set; (void)pid_set_cap;
  return 0;
}
static double cpu_usage_60s(void) { return 0.0; }
static int is_on_battery(void) { return 0; }
static int is_fullscreen(void) { return 0; }
#endif

static int is_idle(const EdrConfig *cfg) {
  double cpu = cpu_usage_60s();
  if (cpu < 0.001 && s_last_idle_time == 0) {
    s_last_idle_time = 1; /* first call, skip */
    return 0;
  }
  if (cpu > cfg->pmfe.idle_cpu_threshold) {
    s_busy_ticks++;
    s_idle_ticks = 0;
    return 0;
  }
  s_idle_ticks++;
  s_busy_ticks = 0;
  if (s_idle_ticks < 2) return 0;
  if (cfg->pmfe.idle_skip_on_battery && is_on_battery()) return 0;
  if (is_fullscreen()) return 0;
  return 1;
}

extern int edr_pmfe_submit_etw_scan(const char *reason, uint32_t pid);

void pmfe_idle_scanner_init(const EdrConfig *cfg) {
  s_cfg = cfg;
  s_last_scan_ms = 0;
  s_idle_ticks = 0;
  s_busy_ticks = 0;
  s_last_idle_time = 0;
  InterlockedExchange(&s_running, cfg->pmfe.idle_scan_enabled ? 1 : 0);
  InterlockedExchange(&s_stop, 0);
  if (cfg->pmfe.idle_scan_enabled) {
    fprintf(stderr, "[pmfe] idle scanner init: interval=%umin max_procs=%u cpu_thr=%.1f%%\n",
            cfg->pmfe.idle_scan_interval_min, cfg->pmfe.idle_scan_max_procs, cfg->pmfe.idle_cpu_threshold);
  }
}

void pmfe_idle_scanner_tick(void) {
  if (!s_running || !s_cfg) return;
  if (!s_cfg->pmfe.idle_scan_enabled) return;
  if (edr_resource_preprocess_throttle_active()) return;

  uint64_t now_ms = 0;
#ifdef _WIN32
  now_ms = GetTickCount64();
#else
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  now_ms = (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
#endif

  uint64_t interval_ms = (uint64_t)s_cfg->pmfe.idle_scan_interval_min * 60000ull;
  if (s_last_scan_ms != 0 && now_ms - s_last_scan_ms < interval_ms) return;
  if (!is_idle(s_cfg)) return;

  s_last_scan_ms = now_ms;

  uint8_t tcp_pids[65536 / 8];
  int tcp_count = build_tcp_pid_set(tcp_pids, sizeof(tcp_pids));

  uint32_t submitted = 0;
  uint32_t max_procs = s_cfg->pmfe.idle_scan_max_procs;

#ifdef _WIN32
  if (init_nt_query()) {
    /* 使用 NtQuerySystemInformation 单次内核调用枚举进程 (比 Toolhelp 快 ~40%) */
    ULONG buf_size = 512 * 1024;
    void *buf = malloc(buf_size);
    if (buf) {
      ULONG ret_len = 0;
      NTSTATUS st = s_pNtQuerySystemInformation(SystemProcessInformation, buf, buf_size, &ret_len);
      if (st == (NTSTATUS)0xC0000004L /* STATUS_INFO_LENGTH_MISMATCH */ && ret_len > buf_size) {
        void *buf2 = realloc(buf, ret_len);
        if (buf2) { buf = buf2; buf_size = ret_len; }
        st = s_pNtQuerySystemInformation(SystemProcessInformation, buf, buf_size, &ret_len);
      }
      if (st == 0) {
        SYSTEM_PROCESS_INFORMATION *spi = (SYSTEM_PROCESS_INFORMATION *)buf;
        for (;;) {
          if (submitted >= max_procs) break;
          DWORD pid = (DWORD)(ULONG_PTR)spi->UniqueProcessId;
          if (pid > 100 && pid < 65536) {
            size_t tcp_off = (size_t)(pid / 8);
            BYTE tcp_bit = (BYTE)(1u << (pid % 8));
            int has_tcp = (tcp_pids[tcp_off] & tcp_bit) ? 1 : 0;
            uint64_t rss_mb = (uint64_t)(spi->WorkingSetSize / (1024ull * 1024ull));
            if (!edr_pmfe_idle_should_skip_rss(s_cfg, rss_mb, EDR_PMFE_BAND_P2) &&
                spi->ImageName.Buffer && spi->ImageName.Length > 0) {
              char name_lower[260];
              int wlen = spi->ImageName.Length / (int)sizeof(WCHAR);
              if (wlen > 259) wlen = 259;
              int n = WideCharToMultiByte(CP_ACP, 0, spi->ImageName.Buffer, wlen, name_lower, (int)sizeof(name_lower) - 1, NULL, NULL);
              if (n > 0) {
                name_lower[n] = '\0';
                if ((has_tcp && is_system_service(name_lower)) ||
                    edr_pmfe_matches_target_profile(s_cfg, name_lower, has_tcp, 0)) {
                  edr_pmfe_submit_etw_scan("idle_scan", pid);
                  submitted++;
                }
              }
            }
          }
          if (spi->NextEntryOffset == 0) break;
          spi = (SYSTEM_PROCESS_INFORMATION *)((BYTE *)spi + spi->NextEntryOffset);
        }
      }
      free(buf);
    }
  }
#elif defined(__linux__)
  DIR *proc = opendir("/proc");
  if (proc) {
    uint32_t self_pid = (uint32_t)getpid();
    struct dirent *ent;
    while ((ent = readdir(proc)) != NULL) {
      if (submitted >= max_procs) break;
      if (!isdigit((unsigned char)ent->d_name[0])) continue;
      unsigned long pid_ul = strtoul(ent->d_name, NULL, 10);
      if (pid_ul <= 100 || pid_ul >= 65536 || (uint32_t)pid_ul == self_pid) continue;
      uint32_t pid = (uint32_t)pid_ul;
      int has_tcp = (tcp_pids[pid / 8] & (uint8_t)(1u << (pid % 8))) ? 1 : 0;
      uint64_t rss_mb = 0;
      (void)linux_pid_rss_mb(pid, &rss_mb);
      if (edr_pmfe_idle_should_skip_rss(s_cfg, rss_mb, EDR_PMFE_BAND_P2)) continue;
      char comm_path[64];
      char comm[128] = {0};
      snprintf(comm_path, sizeof(comm_path), "/proc/%u/comm", pid);
      FILE *cf = fopen(comm_path, "r");
      if (cf) {
        if (fgets(comm, sizeof(comm), cf)) {
          size_t clen = strlen(comm);
          while (clen > 0 && (comm[clen - 1] == '\n' || comm[clen - 1] == '\r')) {
            comm[--clen] = '\0';
          }
        }
        fclose(cf);
      }
      int has_unbacked = (s_cfg->pmfe.target_linux_unbacked_exec && linux_pid_has_unbacked_exec(pid)) ? 1 : 0;
      if (edr_pmfe_matches_target_profile(s_cfg, comm, has_tcp, has_unbacked)) {
        edr_pmfe_submit_etw_scan("idle_scan", pid);
        submitted++;
      }
    }
    closedir(proc);
  }
#else
  (void)tcp_pids;
  (void)tcp_count;
  (void)max_procs;
  (void)submitted;
#endif

  if (submitted > 0) {
    fprintf(stderr, "[pmfe] idle scan round: tcp_procs=%d submitted=%u\n", tcp_count, submitted);
  }
}

void pmfe_idle_scanner_stop(void) {
  InterlockedExchange(&s_stop, 1);
  InterlockedExchange(&s_running, 0);
}

bool pmfe_idle_scanner_running(void) {
  return s_running != 0;
}
