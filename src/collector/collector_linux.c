/**
 * Linux 采集：M1 使用 inotify 监视目录，将文件事件以 ETW1 文本格式推入事件总线，
 * 与 `behavior_from_slot` / Windows TDH 输出对齐。
 * 可选 **`EDR_LINUX_PROC_CONNECTOR=1`**：通过内核 proc connector（NETLINK）订阅 fork/exec/exit，
 * 以 **≤2 次/秒** 触发 **`edr_pmfe_on_process_lifecycle_hint`**（与 PMFE 内 1s 去抖叠加），刷新宿主监听表。
 * 本文件仅应由 CMake 在目标为 Linux 时编入。
 */
#if !defined(__linux__)
#error "collector_linux.c is Linux-only; use collector_stub.c on other POSIX systems"
#endif

#include <arpa/inet.h>
#include <ctype.h>
#include <auparse.h>
#include <libaudit.h>
#include <linux/audit.h>
#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <stdbool.h>
#include <stdatomic.h>
#include <sched.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/inotify.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <linux/netlink.h>
#include <linux/connector.h>
#include <linux/cn_proc.h>

#include "edr/collector.h"
#include "edr/adaptive_collection.h"
#include "edr/behavior_from_slot.h"
#include "edr/config.h"
#include "edr/error.h"
#include "edr/event_bus.h"
#include "edr/heartbeat.h"
#include "edr/linux_security_observation.h"
#include "edr/pmfe.h"
#include "edr/p0_rule_ir.h"
#include "edr/sensor_interest.h"
#include "edr/types.h"
#include "linux_auth_parse.h"
#include "linux_audit_process.h"

/* Linux 3.10 supports this UAPI flag, but glibc 2.17 omits it. */
#ifndef TFD_TIMER_CANCEL_ON_SET
#define TFD_TIMER_CANCEL_ON_SET (1 << 1)
#endif

#define MAX_WATCHES 32
#define INOTIFY_READ_BUF 16384
#define EDR_EBPF_PIPE "/run/edr-agent/ebpf-events.pipe"
#define EDR_EBPF_UNIT "edr-agent-ebpf.service"
#define EDR_EBPF_FRAGMENT "/etc/systemd/system/" EDR_EBPF_UNIT

typedef struct {
  int wd;
  char dir[PATH_MAX];
} watch_entry_t;

static watch_entry_t s_watches[MAX_WATCHES];
static int s_nwatch;

static EdrEventBus *s_bus;
static int s_ifd = -1;
static int s_pipe[2] = {-1, -1};
static _Atomic int s_stop_inotify, s_stop_audit, s_stop_ebpf, s_stop_proc, s_stop_auth;
static _Atomic int s_auth_logon_anomaly_enabled = 1;
static _Atomic int s_inotify_running;
static _Atomic uint64_t s_inotify_events;
static _Atomic uint64_t s_dropped;
static pthread_t s_thread;
static int s_inotify_thread_valid;
static int s_started;
static unsigned s_sources;
static int s_ebpf_override = -1;
static pthread_mutex_t s_lifecycle = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t s_health_lock = PTHREAD_MUTEX_INITIALIZER;

/** 可选：内核 proc connector（NETLINK），`EDR_LINUX_PROC_CONNECTOR=1` 时启用，用于 `edr_pmfe_on_process_lifecycle_hint` 去抖刷新监听表 */
static pthread_t s_proc_thread;
static int s_proc_thread_valid;
static int s_nl_sock = -1;
static pthread_t s_audit_thread;
static int s_audit_thread_valid;
static FILE *s_audit_fp;
static int s_audit_clock_fd = -1;
static uint64_t s_audit_clock_since_ns;
static int s_audit_live_identity_on;
static char s_audit_path[PATH_MAX];
static int open_sensor_source(const char *path, int allow_fifo, int *is_fifo);
static pthread_t s_ebpf_thread;
static int s_ebpf_thread_valid;
static FILE *s_ebpf_fp;
static uint64_t s_boot_epoch_s;
static pthread_t s_auth_thread;
static int s_auth_thread_valid;
static FILE *s_auth_fp;
static pid_t s_auth_journal_pid = -1;
static char s_auth_path[PATH_MAX];

static uint64_t linux_boot_epoch(void) {
  FILE *fp = fopen("/proc/stat", "r");
  if (!fp) return 0;
  char line[512];
  uint64_t seconds = 0;
  while (fgets(line, sizeof(line), fp)) {
    if (sscanf(line, "btime %" SCNu64, &seconds) == 1) break;
  }
  fclose(fp);
  return seconds;
}

static EdrCollectorHealth s_health;
static EdrLinuxHostCapabilities s_host_caps;

typedef struct {
  const char *name;
  int x86_64_nr;
  int aarch64_nr;
  EdrEventType event_type;
} LinuxAuditSyscallMap;

static const LinuxAuditSyscallMap kAuditSyscalls[] = {
    {"execve", 59, 221, EDR_EVENT_PROCESS_CREATE},
    {"execveat", 322, 281, EDR_EVENT_PROCESS_CREATE},
    {"connect", 42, 203, EDR_EVENT_NET_CONNECT},
    {"open", 2, -1, EDR_EVENT_FILE_READ},
    {"openat", 257, 56, EDR_EVENT_FILE_READ},
    {"truncate", 76, 45, EDR_EVENT_FILE_WRITE},
    {"rename", 82, -1, EDR_EVENT_FILE_RENAME},
    {"renameat", 264, 38, EDR_EVENT_FILE_RENAME},
    {"renameat2", 316, 276, EDR_EVENT_FILE_RENAME},
    {"unlink", 87, -1, EDR_EVENT_FILE_DELETE},
    {"unlinkat", 263, 35, EDR_EVENT_FILE_DELETE},
    {"chmod", 90, -1, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"fchmod", 91, 52, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"fchmodat", 268, 53, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"chown", 92, -1, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"fchown", 93, 55, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"lchown", 94, -1, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"fchownat", 260, 54, EDR_EVENT_FILE_PERMISSION_CHANGE},
    {"setuid", 105, 146, EDR_EVENT_AUTH_PRIVILEGE_ESC},
    {"ptrace", 101, 117, EDR_EVENT_PROCESS_INJECT},
    {"process_vm_readv", 310, 270, EDR_EVENT_PROCESS_INJECT},
    {"process_vm_writev", 311, 271, EDR_EVENT_PROCESS_INJECT},
    {"memfd_create", 319, 279, EDR_EVENT_PROCESS_INJECT},
    {"io_uring_setup", 425, 425, EDR_EVENT_PROCESS_INJECT},
    {"bpf", 321, 280, EDR_EVENT_DRIVER_LOAD},
    {"init_module", 175, 105, EDR_EVENT_DRIVER_LOAD},
    {"finit_module", 313, 273, EDR_EVENT_DRIVER_LOAD},
    {"delete_module", 176, 106, EDR_EVENT_DRIVER_LOAD},
};

static uint64_t edr_realtime_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
    return 0;
  }
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static void trim_spaces(char *s) {
  if (!s || !s[0]) {
    return;
  }
  char *p = s;
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  if (p != s) {
    memmove(s, p, strlen(p) + 1u);
  }
  size_t n = strlen(s);
  while (n > 0 && (s[n - 1] == ' ' || s[n - 1] == '\t')) {
    s[--n] = '\0';
  }
}

/* Only complete top-level fields are authoritative. In particular pid= must
 * never match ppid=/target_pid= or text inside a quoted comm/exe value. */
static const char *audit_field(const char *line, const char *key) {
  const size_t key_len = strlen(key);
  const char *p = line;
  while (p && *p) {
    while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n') p++;
    if (strncmp(p, key, key_len) == 0) return p + key_len;
    int quoted = 0;
    while (*p) {
      if (*p == '"') quoted = !quoted;
      else if (!quoted && (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n')) break;
      p++;
    }
  }
  return NULL;
}

static void copy_between_quotes(const char *line, const char *key, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  const char *p = audit_field(line, key);
  if (!p) {
    return;
  }
  if (*p == '"') {
    p++;
    size_t i = 0;
    while (p[i] && p[i] != '"' && i + 1u < cap) {
      out[i] = p[i];
      i++;
    }
    out[i] = '\0';
    if (p[i] != '"') out[0] = '\0';
  } else {
    size_t i = 0;
    while (p[i] && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n' && i + 1u < cap) {
      out[i] = p[i];
      i++;
    }
    out[i] = '\0';
    if (p[i] && p[i] != ' ' && p[i] != '\t' && p[i] != '\r' && p[i] != '\n') out[0] = '\0';
  }
}

static long audit_long_field(const char *line, const char *key, long defv) {
  char value[32];
  copy_between_quotes(line, key, value, sizeof(value));
  char *end = NULL;
  errno = 0;
  long v = strtol(value, &end, 10);
  return value[0] && end && *end == '\0' && errno != ERANGE ? v : defv;
}

static unsigned long audit_hex_field(const char *line, const char *key, unsigned long defv) {
  char text[32];
  copy_between_quotes(line, key, text, sizeof(text));
  char *end = NULL;
  errno = 0;
  unsigned long value = strtoul(text, &end, 16);
  return text[0] && text[0] != '-' && end && *end == '\0' && errno != ERANGE ? value : defv;
}

static int env_truthy(const char *key) {
  const char *v = getenv(key);
  return v && (v[0] == '1' || v[0] == 'y' || v[0] == 'Y' || v[0] == 't' || v[0] == 'T');
}

static int audit_append_field(char *buf, size_t cap, const char *out_key, const char *value) {
  if (!buf || !out_key || !value || cap == 0u) {
    return 0;
  }
  size_t used = strnlen(buf, cap);
  if (used == cap) {
    return 0;
  }
  size_t remaining = cap - used;
  size_t key_len = strlen(out_key);
  size_t value_len = strlen(value);
  if (key_len >= remaining) {
    return 0;
  }
  memcpy(buf + used, out_key, key_len);
  used += key_len;
  remaining -= key_len;
  if (remaining < 3u || value_len > remaining - 3u) {
    return 0;
  }
  buf[used++] = '=';
  for (size_t i = 0; i < value_len; ++i) {
    char c = value[i];
    buf[used++] = c == '\r' || c == '\n' ? '_' : c;
  }
  buf[used++] = '\n';
  buf[used] = '\0';
  return 1;
}

static int audit_copy_optional(const char *line, const char *key, const char *out_key,
                               char *buf, size_t cap) {
  char val[PATH_MAX];
  copy_between_quotes(line, key, val, sizeof(val));
  if (!val[0]) {
    return 1;
  }
  return audit_append_field(buf, cap, out_key, val);
}

static int audit_append_outcome(const char *line, char *buf, size_t cap) {
  char success[16], result[32], canonical[32];
  copy_between_quotes(line, "success=", success, sizeof(success));
  copy_between_quotes(line, "exit=", result, sizeof(result));
  if (!result[0]) copy_between_quotes(line, "ret=", result, sizeof(result));
  int known = 0;
  int succeeded = 0;
  if (strcmp(success, "yes") == 0 || strcmp(success, "true") == 0 || strcmp(success, "1") == 0) {
    known = 1;
    succeeded = 1;
  } else if (strcmp(success, "no") == 0 || strcmp(success, "false") == 0 || strcmp(success, "0") == 0) {
    known = 1;
  }
  char *end = NULL;
  errno = 0;
  intmax_t value = strtoimax(result, &end, 10);
  if (result[0] && end && *end == '\0' && errno != ERANGE && value >= INT64_MIN && value <= INT64_MAX) {
    snprintf(canonical, sizeof(canonical), "%" PRId64, (int64_t)value);
    if (!audit_append_field(buf, cap, "syscall_result", canonical)) return 0;
    if (!known || value < 0) {
      known = 1;
      succeeded = value >= 0;
    }
  }
  return !known || audit_append_field(buf, cap, "syscall_success", succeeded ? "true" : "false");
}

/* bpftrace %rh is hex bytes separated by spaces. Accept compact hex from
 * older/newer producers as well; reject a partial byte or non-hex input. */
static int ebpf_bytes(const char *line, const char *key, unsigned char *bytes, size_t cap) {
  char hex[2048];
  copy_between_quotes(line, key, hex, sizeof(hex));
  size_t count = 0;
  for (const char *p = hex; *p;) {
    if (*p == ' ') { ++p; continue; }
    if (count == cap || !isxdigit((unsigned char)p[0]) || !isxdigit((unsigned char)p[1]))
      return -1;
    char pair[3] = {p[0], p[1], 0};
    bytes[count++] = (unsigned char)strtoul(pair, NULL, 16);
    p += 2;
  }
  return (int)count;
}

static int ebpf_copy_text(const char *line, const char *hex_key, const char *legacy_key,
                          const char *out_key, char *buf, size_t cap) {
  unsigned char bytes[512];
  if (!audit_field(line, hex_key)) return audit_copy_optional(line, legacy_key, out_key, buf, cap);
  int len = ebpf_bytes(line, hex_key, bytes, sizeof(bytes) - 1u);
  if (len < 0) return 0;
  /* str() reserves its last byte for NUL. A 63-byte path may be a prefix. */
  if ((strcmp(out_key, "img") == 0 || strcmp(out_key, "img_raw") == 0) && len >= 63 && !memchr(bytes, 0, 63u))
    return audit_append_field(buf, cap, "source_truncated_fields", strcmp(out_key, "img") == 0 ? "source.exe_path,source.process_name" : "source.image_path_raw");
  bytes[len] = 0;
  return audit_append_field(buf, cap, out_key, (const char *)bytes);
}

/* Render one captured argv element at a time. Spaces in a path must not
 * turn it into multiple operands. Shell command text following -c retains
 * its existing representation for consumers that parse that language. */
static int append_linux_argument(char *command, size_t cap, size_t *used,
                                 const char *arg, int command_text) {
  int quote = !command_text && (!*arg || strpbrk(arg, " \t") != NULL);
  char delimiter = strchr(arg, '"') && !strchr(arg, '\'') ? '\'' : '"';
  size_t n = strlen(arg), start = *used;
  if (start && start < cap) command[start++] = ' ';
  if (quote && start < cap) command[start++] = delimiter;
  for (size_t i = 0; i < n; i++) {
    if (quote && arg[i] == delimiter) {
      if (start >= cap) return 0;
      command[start++] = '\\';
    }
    if (start >= cap) return 0;
    command[start++] = arg[i];
  }
  if (quote && start < cap) command[start++] = delimiter;
  if (start >= cap) return 0;
  command[start] = 0;
  *used = start;
  return 1;
}

static int linux_command_text_follows(const char *arg) {
  return !strcmp(arg, "-c") || !strcasecmp(arg, "-command") || !strcasecmp(arg, "/c");
}

static int ebpf_exec_args(const char *line, char *buf, size_t cap) {
  if (!audit_field(line, "argv_len=")) return 1;
  unsigned char args[513];
  int count = ebpf_bytes(line, "argv_hex=", args, sizeof(args) - 1u);
  if (count <= 0 || count != audit_long_field(line, "argv_len=", -1) || args[count - 1] != 0)
    return audit_append_field(buf, cap, "source_truncated_fields", "source.cmdline");
  char command[sizeof(args) * 3];
  size_t used = 0;
  int command_text = 0;
  for (const char *arg = (const char *)args; arg < (const char *)args + count; arg += strlen(arg) + 1) {
    if (!append_linux_argument(command, sizeof(command), &used, arg, command_text))
      return audit_append_field(buf, cap, "source_truncated_fields", "source.cmdline");
    command_text = linux_command_text_follows(arg);
  }
  return audit_append_field(buf, cap, "cmd", command);
}

static _Atomic int s_host_ns_init;
static _Atomic uint32_t s_host_mnt_ns;
static _Atomic uint32_t s_host_pid_ns;

static void ensure_host_ns_inodes(void) {
  if (atomic_load_explicit(&s_host_ns_init, memory_order_acquire)) return;
  struct stat st;
  if (stat("/proc/1/ns/mnt", &st) == 0 && st.st_ino > 0 && st.st_ino <= UINT32_MAX)
    atomic_store_explicit(&s_host_mnt_ns, (uint32_t)st.st_ino, memory_order_relaxed);
  if (stat("/proc/1/ns/pid", &st) == 0 && st.st_ino > 0 && st.st_ino <= UINT32_MAX)
    atomic_store_explicit(&s_host_pid_ns, (uint32_t)st.st_ino, memory_order_relaxed);
  atomic_store_explicit(&s_host_ns_init, 1, memory_order_release);
}

static int ebpf_append_container_context(const char *line, char *buf, size_t cap) {
  if (!audit_copy_optional(line, "cgroup_id=", "cgroup_id", buf, cap) ||
      !audit_copy_optional(line, "mnt_ns=", "mnt_ns", buf, cap) ||
      !audit_copy_optional(line, "pid_ns=", "pid_ns", buf, cap)) {
    return 0;
  }
  long mnt_ns = audit_long_field(line, "mnt_ns=", 0);
  long pid_ns = audit_long_field(line, "pid_ns=", 0);
  if (mnt_ns > 0 || pid_ns > 0) {
    ensure_host_ns_inodes();
    uint32_t host_mnt = atomic_load_explicit(&s_host_mnt_ns, memory_order_relaxed);
    uint32_t host_pid = atomic_load_explicit(&s_host_pid_ns, memory_order_relaxed);
    if ((mnt_ns > 0 && host_mnt > 0 && (uint64_t)mnt_ns != host_mnt) ||
        (pid_ns > 0 && host_pid > 0 && (uint64_t)pid_ns != host_pid)) {
      return audit_append_field(buf, cap, "in_container", "1");
    }
  }
  return 1;
}

/* Only the managed producer snapshots d_name on the observed task's
 * executable object. comm and argv[0] are independently mutable. */
static int ebpf_executable_actor(const char *line, char *out, size_t cap) {
  if (!audit_field(line, "actor_len=")) return 1;
  long len = audit_long_field(line, "actor_len=", -1);
  unsigned char name[64];
  if (len <= 0 || len >= (long)sizeof(name) ||
      ebpf_bytes(line, "actor_hex=", name, sizeof(name)-1) != len ||
      memchr(name, 0, len) || memchr(name, '/', len) ||
      memchr(name, '\n', len) || memchr(name, '\r', len))
    return audit_append_field(out, cap, "source_truncated_fields", "source.process_name");
  name[len] = 0;
  return audit_append_field(out, cap, "linux_exe_basename", (char *)name);
}

static int ebpf_socket(const char *line, char *buf, size_t cap) {
  if (!audit_field(line, "sockaddr_hex=")) return 1;
  struct sockaddr_storage storage = {0};
  int n = ebpf_bytes(line, "sockaddr_hex=", (unsigned char *)&storage, sizeof(storage));
  char addr[INET6_ADDRSTRLEN], port[8];
  if (n < 0) return 0;
  if (storage.ss_family == AF_INET && n >= (int)sizeof(struct sockaddr_in)) {
    const struct sockaddr_in *sa = (const struct sockaddr_in *)&storage;
    if (!inet_ntop(AF_INET, &sa->sin_addr, addr, sizeof(addr))) return 0;
    snprintf(port, sizeof(port), "%u", ntohs(sa->sin_port));
  } else if (storage.ss_family == AF_INET6 && n >= (int)sizeof(struct sockaddr_in6)) {
    const struct sockaddr_in6 *sa = (const struct sockaddr_in6 *)&storage;
    if (!inet_ntop(AF_INET6, &sa->sin6_addr, addr, sizeof(addr))) return 0;
    snprintf(port, sizeof(port), "%u", ntohs(sa->sin6_port));
  } else return 1;
  return audit_append_field(buf, cap, "dst", addr) && audit_append_field(buf, cap, "dpt", port);
}

static int audit_append_unsigned(char *buf, size_t cap, const char *out_key, unsigned long value) {
  char text[32];
  int n = snprintf(text, sizeof(text), "%lu", value);
  if (n < 0 || (size_t)n >= sizeof(text)) {
    return 0;
  }
  return audit_append_field(buf, cap, out_key, text);
}

static int audit_append_raw_prefix(char *buf, size_t cap, const char *line, size_t limit) {
  char raw[1101];
  if (!line || limit >= sizeof(raw)) {
    return 0;
  }
  size_t len = 0u;
  while (len < limit && line[len]) {
    len++;
  }
  memcpy(raw, line, len);
  raw[len] = '\0';
  if (!audit_append_field(buf, cap, "raw", raw)) {
    return 0;
  }
  return line[len] == '\0' || audit_append_field(buf, cap, "raw_truncated", "true");
}

static const LinuxAuditSyscallMap *audit_lookup_syscall(const char *line) {
  char name[64];
  copy_between_quotes(line, "syscall=", name, sizeof(name));
  if (!name[0]) {
    return NULL;
  }
  for (size_t i = 0; i < sizeof(kAuditSyscalls) / sizeof(kAuditSyscalls[0]); i++) {
    if (strcmp(name, kAuditSyscalls[i].name) == 0) {
      return &kAuditSyscalls[i];
    }
  }
  char *end = NULL;
  long nr = strtol(name, &end, 10);
  if (end == name || *end != '\0') {
    return NULL;
  }
  char arch[16];
  copy_between_quotes(line, "arch=", arch, sizeof(arch));
  int aarch64 = strcmp(arch, "c00000b7") == 0;
  if (!aarch64 && strcmp(arch, "c000003e") != 0) return NULL;
  for (size_t i = 0; i < sizeof(kAuditSyscalls) / sizeof(kAuditSyscalls[0]); i++) {
    int expected = aarch64 ? kAuditSyscalls[i].aarch64_nr : kAuditSyscalls[i].x86_64_nr;
    if (expected >= 0 && nr == expected) {
      return &kAuditSyscalls[i];
    }
  }
  return NULL;
}

static const char *lookup_dir(int wd) {
  for (int i = 0; i < s_nwatch; i++) {
    if (s_watches[i].wd == wd) {
      return s_watches[i].dir;
    }
  }
  return "";
}

static uint32_t edr_linux_inotify_default_mask(void) {
  uint32_t mask = IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO |
                  IN_DELETE | IN_DELETE_SELF | IN_ATTRIB;
  const char *v = getenv("EDR_INOTIFY_INCLUDE_MODIFY");
  if (v && (v[0] == '1' || v[0] == 'y' || v[0] == 'Y' || v[0] == 't' || v[0] == 'T')) {
    mask |= IN_MODIFY;
  }
  if ((v = getenv("EDR_INOTIFY_VERBOSE_ACCESS")) != NULL &&
      (v[0] == '1' || v[0] == 'y' || v[0] == 'Y' || v[0] == 't' || v[0] == 'T')) {
    mask |= IN_OPEN | IN_ACCESS | IN_CLOSE_NOWRITE;
  }
  return mask;
}

static int edr_linux_map_inotify_mask(uint32_t mask, EdrEventType *out_type) {
  if (!out_type) {
    return 0;
  }
  if ((mask & (IN_DELETE | IN_DELETE_SELF)) != 0u) {
    *out_type = EDR_EVENT_FILE_DELETE;
    return 1;
  }
  if ((mask & IN_CREATE) != 0u) {
    *out_type = EDR_EVENT_FILE_CREATE;
    return 1;
  }
  if ((mask & (IN_MOVED_FROM | IN_MOVED_TO)) != 0u) {
    *out_type = EDR_EVENT_FILE_RENAME;
    return 1;
  }
  if ((mask & IN_ATTRIB) != 0u) {
    *out_type = EDR_EVENT_FILE_PERMISSION_CHANGE;
    return 1;
  }
  if ((mask & (IN_CLOSE_WRITE | IN_MODIFY)) != 0u) {
    *out_type = EDR_EVENT_FILE_WRITE;
    return 1;
  }
  return 0;
}

static void push_inotify_event(uint32_t mask, const char *fullpath) {
  if (!s_bus || !fullpath || !fullpath[0]) {
    return;
  }
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = edr_realtime_ns();
  if (!edr_linux_map_inotify_mask(mask, &slot.type)) {
    return;
  }
  slot.consumed = false;
  slot.priority = 1;
  slot.is_linux_inotify_object = 1u;
  /* inotify reports the watched object, never its writer. Escape record
   * separators even when a filename contains a newline followed by "pid=". */
  memcpy(slot.data, "ETW1\nprov=inotify\n", sizeof("ETW1\nprov=inotify\n"));
  if (!audit_append_field((char *)slot.data, sizeof(slot.data), "file", fullpath)) {
    atomic_fetch_add(&s_dropped, 1u);
    return;
  }
  slot.size = (uint32_t)strlen((char *)slot.data);
  if (!edr_event_bus_try_push(s_bus, &slot)) {
    atomic_fetch_add(&s_dropped, 1u);
  } else {
    atomic_fetch_add(&s_inotify_events, 1u);
  }
}

/* auparse delivers one kernel event (timestamp/serial/node), even when the
 * associated records are interleaved with records from other tasks. */
static bool audit_record_find_field(auparse_state_t *au, const char *key) {
  if (auparse_first_field(au) <= 0) return false;
  do {
    const char *name = auparse_get_field_name(au);
    if (name && strcmp(name, key) == 0) return true;
  } while (auparse_next_field(au) > 0);
  return false;
}

static const char *audit_record_value(auparse_state_t *au, const char *key) {
  return audit_record_find_field(au, key) ? auparse_interpret_field(au) : NULL;
}

static int audit_append_exec_args(auparse_state_t *au, char *payload, size_t cap) {
  /* Large or split argument lists cannot be represented by this slot. Mark
   * the field incomplete rather than joining fragments from different args. */
  const char *record = auparse_get_record_text(au);
  long argc = audit_long_field(record, "argc=", -1);
  char command[EDR_MAX_EVENT_PAYLOAD];
  size_t used = 0;
  int command_text = 0;
  if (argc > 0 && argc <= 128) {
    for (long i = 0; i < argc; ++i) {
      char key[16];
      snprintf(key, sizeof(key), "a%u", (unsigned)i);
      const char *arg = audit_record_value(au, key);
      if (!arg) break;
      if (!append_linux_argument(command, sizeof(command), &used, arg, command_text)) break;
      command_text = linux_command_text_follows(arg);
      if (i + 1 == argc && used + strlen(payload) + 8u < cap)
        return audit_append_field(payload, cap, "cmd", command);
    }
  }
  return audit_append_field(payload, cap, "source_truncated_fields", "source.cmdline");
}

static int audit_path_regular(auparse_state_t *au) {
  const char *mode = audit_record_value(au, "mode") ? auparse_get_field_str(au) : NULL;
  char *end;
  unsigned long bits = mode ? strtoul(mode, &end, 8) : 0;
  return mode && end != mode && !*end && bits <= 0177777UL && S_ISREG(bits);
}

static int audit_event_details(auparse_state_t *au, const LinuxAuditSyscallMap *m,
                               const char *line, EdrEventSlot *slot) {
  char *payload = (char *)slot->data;
  size_t cap = sizeof(slot->data);
  const char *flags_field = strcmp(m->name, "open") == 0 ? "a1=" :
      strcmp(m->name, "openat") == 0 ? "a2=" : NULL;
  unsigned long flags = flags_field ? audit_hex_field(line, flags_field, ULONG_MAX) : 0;
  int successful = audit_long_field(line, "exit=", -1) >= 0;
  int direct_truncate = strcmp(m->name, "truncate") == 0;
  /* An unsuccessful, path-only or directory open establishes no file access.
   * -1 means deliberately omitted; 0 is a malformed/truncated record. */
  /* auditd can replay either supported ABI; O_DIRECTORY is 0x4000 on
   * AArch64 and 0x10000 on x86-64. O_PATH is 0x200000 on both. */
  unsigned long directory = audit_hex_field(line, "arch=", 0) == AUDIT_ARCH_AARCH64 ? 0x4000UL : 0x10000UL;
  if ((flags_field && (!successful || flags == ULONG_MAX || (flags & (0x200000UL | directory)))) ||
      (direct_truncate && !successful)) return -1;
  int rename_target = m->event_type == EDR_EVENT_FILE_RENAME && successful;
  int delete_target = m->event_type == EDR_EVENT_FILE_DELETE && successful;
  int got_args = 0;
  int got_path = 0;
  int rename_source_count = 0;
  int rename_destination_count = 0;
  int rename_source_regular = 0;
  int rename_target_exact = 0;
  char rename_replacement_path[PATH_MAX];
  rename_replacement_path[0] = '\0';
  int rename_create_matches_replacement = 0;
  if (auparse_first_record(au) <= 0) return 0;
  do {
    int type = auparse_get_type(au);
    if (type == AUDIT_EXECVE && m->event_type == EDR_EVENT_PROCESS_CREATE && !got_args) {
      got_args = 1;
      if (!audit_append_exec_args(au, payload, cap)) return 0;
    } else if (type == AUDIT_SOCKADDR && m->event_type == EDR_EVENT_NET_CONNECT &&
               audit_record_value(au, "saddr")) {
      const char *addr = auparse_interpret_sock_address(au);
      unsigned char ip[16];
      if (addr && (inet_pton(AF_INET, addr, ip) || inet_pton(AF_INET6, addr, ip))) {
        if (!audit_append_field(payload, cap, "dst", addr)) return 0;
        const char *port = auparse_interpret_sock_port(au);
        if (port && !audit_append_field(payload, cap, "dpt", port)) return 0;
      }
    } else if (type == AUDIT_PATH && (flags_field || direct_truncate || rename_target || delete_target) &&
               (!got_path || rename_target)) {
      const char *kind = audit_record_value(au, "nametype");
      /* Legacy kernels call the PATH role objtype. */
      if (!kind) kind = audit_record_value(au, "objtype");
      if (!kind) continue;
      int created = strcmp(kind, "CREATE") == 0;
      int deleted = strcmp(kind, "DELETE") == 0;
      if (rename_target && created) {
        ++rename_destination_count;
        if (rename_replacement_path[0]) {
          if (!audit_record_value(au, "name")) continue;
          const char *path = auparse_interpret_realpath(au);
          rename_create_matches_replacement = path && !strcmp(path, rename_replacement_path);
          continue;
        }
      }
      if (rename_target && deleted) {
        ++rename_source_count;
        int regular = audit_path_regular(au);
        if (!audit_record_value(au, "name")) continue;
        const char *old_path = auparse_interpret_realpath(au);
        if (!old_path || old_path[0] != '/' || strpbrk(old_path, "\r\n")) continue;
        if (rename_source_count == 1) {
          if (!audit_append_field(payload, cap, "old_file", old_path)) return 0;
          rename_source_regular = regular;
        } else if (rename_source_count == 2 && regular && !got_path &&
                   strlen(old_path) < sizeof(rename_replacement_path)) {
          /* The kernel audits both existing objects as DELETE when a rename
           * replaces a destination. Either exact pathname can be a canary. */
          if (!audit_append_field(payload, cap, "file", old_path)) return 0;
          snprintf(rename_replacement_path, sizeof(rename_replacement_path), "%s", old_path);
          got_path = 1;
        }
        continue;
      }
      if (got_path) continue;
      if (delete_target ? strcmp(kind, "DELETE") != 0 :
          ((!created && (rename_target || strcmp(kind, "NORMAL") != 0)) ||
           (direct_truncate && created))) continue;
      int regular = audit_path_regular(au);
      if (!audit_record_value(au, "name")) continue;
      const char *path = auparse_interpret_realpath(au);
      if (!path || path[0] != '/') continue;
      /* A writable fd alone does not establish that a write occurred. */
      if (flags_field && created) slot->type = EDR_EVENT_FILE_CREATE;
      else if (flags_field && (flags & O_TRUNC)) slot->type = EDR_EVENT_FILE_WRITE;
      else if (flags_field && (flags & O_ACCMODE) != O_RDONLY && (flags & O_ACCMODE) != O_RDWR) return -1;
      if (!audit_append_field(payload, cap, "file", path)) return 0;
      if (!strpbrk(path, "\r\n")) {
        if (regular && (direct_truncate || (flags_field && !created && (flags & O_TRUNC))))
          slot->linux_audit_mutation = EDR_LINUX_AUDIT_MUTATION_TRUNCATE;
        if (regular && delete_target) slot->linux_audit_mutation = EDR_LINUX_AUDIT_MUTATION_UNLINK;
        if (rename_target) rename_target_exact = 1;
      }
      got_path = 1;
    }
  } while (auparse_next_record(au) > 0);
  if (rename_source_regular &&
      ((rename_target_exact && rename_source_count == 1 && rename_destination_count == 1) ||
       (rename_replacement_path[0] && rename_source_count == 2 &&
        (rename_destination_count == 0 || (rename_destination_count == 1 && rename_create_matches_replacement)))))
    slot->linux_audit_mutation = EDR_LINUX_AUDIT_MUTATION_RENAME;
  return (flags_field || direct_truncate) && !got_path ? -1 : 1;
}

/* Audit uses wall-clock timestamps. Never bind an old audit record to the
 * current PID after a discontinuous clock adjustment. The poller owns this
 * nonblocking timer; unsupported kernels still retain ordinary audit facts. */
static int arm_audit_clock_guard(void) {
  struct timespec now;
  if (s_audit_clock_fd < 0 || clock_gettime(CLOCK_REALTIME, &now) != 0) return 0;
  struct itimerspec deadline = {0};
  deadline.it_value.tv_sec = now.tv_sec + 86400;
  if (timerfd_settime(s_audit_clock_fd, TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET,
                     &deadline, NULL) != 0) return 0;
  s_audit_clock_since_ns = edr_realtime_ns();
  return s_audit_clock_since_ns != 0;
}

static int audit_clock_covers(uint64_t timestamp) {
  if (s_audit_clock_fd < 0 || !s_audit_clock_since_ns) return 0;
  uint64_t expired;
  if (read(s_audit_clock_fd, &expired, sizeof(expired)) < 0 && errno == EAGAIN)
    return timestamp >= s_audit_clock_since_ns;
  /* Expiry, ECANCELED, and any other error invalidate this observation. */
  if (!arm_audit_clock_guard()) s_audit_clock_since_ns = 0;
  return 0;
}

#include "linux_audit_fork.inc"

static bool parse_audit_uid(const char *value, uint32_t *out) {
  if (!value || !value[0] || strspn(value, "0123456789") != strlen(value)) return false;
  unsigned long long uid = strtoull(value, NULL, 10);
  if (uid >= UINT32_MAX) return false;
  *out = (uint32_t)uid;
  return true;
}

static bool audit_uid(const char *line, const char *key, uint32_t *out) {
  char value[16];
  copy_between_quotes(line, key, value, sizeof(value));
  return parse_audit_uid(value, out);
}

/* USER_LOGIN establishes the session after successful authentication.
 * Only failed USER_AUTH records provide additional evidence. */
static void push_audit_ssh_session(auparse_state_t *au, int type) {
  if (!s_bus || !s_boot_epoch_s) return;
  const char *line = auparse_get_record_text(au);
  uint32_t pid, session = 0;
  if (!line || !audit_uid(line, "pid=", &pid) || !pid) return;
  const char *value = audit_record_value(au, "exe");
  if (!value || (strcmp(value, "/usr/sbin/sshd") &&
                 strcmp(value, "/usr/libexec/openssh/sshd-session") &&
                 strcmp(value, "/usr/lib/openssh/sshd-session") &&
                 strcmp(value, "/usr/libexec/sshd-session"))) return;
  value = audit_record_value(au, "terminal");
  if (!value || (strcmp(value, "ssh") && strncmp(value, "/dev/pts/", 9))) return;
  value = audit_record_value(au, "res");
  int failed = type == AUDIT_USER_AUTH;
  if (!value || (failed ? strcmp(value, "failed") && strcmp(value, "failure")
                        : strcmp(value, "success"))) return;
  if (!failed && !audit_uid(line, "ses=", &session)) return;
  char account[65] = {0}, peer[INET6_ADDRSTRLEN], login_uid_field[40] = {0};
  value = audit_record_value(au, "acct");
  if (value && value[0] && strlen(value) < sizeof(account) &&
      strspn(value, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.@$-") == strlen(value))
    snprintf(account, sizeof(account), "%s", value);
  if (!failed) {
    uint32_t login_uid;
    if (audit_uid(line, "auid=", &login_uid))
      snprintf(login_uid_field, sizeof(login_uid_field), ",\"login_uid\":%u", login_uid);
  }
  if (!account[0] && !login_uid_field[0]) return;
  value = audit_record_value(au, "addr");
  if (!edr_linux_observation_peer(value, peer)) return;

  uint64_t seconds = (uint64_t)auparse_get_time(au);
  if (seconds < s_boot_epoch_s) return;
  EdrEventSlot slot = {0};
  slot.timestamp_ns = seconds * UINT64_C(1000000000) +
      (uint64_t)auparse_get_milli(au) * UINT64_C(1000000);
  slot.type = failed ? EDR_EVENT_AUTH_FAILED :
      type == AUDIT_USER_END ? EDR_EVENT_AUTH_LOGOUT : EDR_EVENT_AUTH_LOGIN;
  slot.priority = 1;
  int n = snprintf((char *)slot.data, sizeof(slot.data),
      "ETW1\nprov=auditd\npid=%u\nlinux_observation="
      "{\"schema\":\"" EDR_LINUX_OBSERVATION_SCHEMA "\",\"kind\":\"%s\","
      "\"sensor\":\"auditd\",\"peer\":\"%s\",\"account\":\"%s\","
      "\"boot\":%" PRIu64 ",\"session\":%u%s}\n",
      pid, failed ? "ssh_failure" : type == AUDIT_USER_END ? "ssh_end" : "ssh_login",
      peer, account, s_boot_epoch_s, session, login_uid_field);
  if (n <= 0 || (size_t)n >= sizeof(slot.data)) {
    atomic_fetch_add(&s_dropped, 1u);
    return;
  }
  slot.size = (uint32_t)n;
  pthread_mutex_lock(&s_health_lock);
  s_health.auditd_events++;
  s_health.auditd_last_error[0] = 0;
  s_health.security_audit_visible = 1;
  pthread_mutex_unlock(&s_health_lock);
  publish_audit_slot(&slot);
}

static void push_audit_event(const char *line, auparse_state_t *event) {
  if (!s_bus || !line || !line[0]) {
    return;
  }
  const LinuxAuditSyscallMap *m = audit_lookup_syscall(line);
  if (!m) {
    return;
  }
  char comm[128], exe[PATH_MAX], auid[64], uid[64], gid[64], ses[64];
  copy_between_quotes(line, "comm=", comm, sizeof(comm));
  copy_between_quotes(line, "exe=", exe, sizeof(exe));
  copy_between_quotes(line, "auid=", auid, sizeof(auid));
  copy_between_quotes(line, "uid=", uid, sizeof(uid));
  copy_between_quotes(line, "gid=", gid, sizeof(gid));
  copy_between_quotes(line, "ses=", ses, sizeof(ses));
  long pid = audit_long_field(line, "pid=", 0);

  unsigned long target_pid = 0;
  if (strcmp(m->name, "ptrace") == 0) {
    target_pid = audit_hex_field(line, "a1=", 0);
  } else if (strcmp(m->name, "process_vm_readv") == 0 || strcmp(m->name, "process_vm_writev") == 0) {
    target_pid = audit_hex_field(line, "a0=", 0);
  }
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = event ? (uint64_t)auparse_get_time(event) * 1000000000u +
      (uint64_t)auparse_get_milli(event) * 1000000u : edr_realtime_ns();
  slot.type = m->event_type;
  slot.priority = 0;
  slot.consumed = false;
  int n = snprintf((char *)slot.data, EDR_MAX_EVENT_PAYLOAD,
                   "ETW1\nprov=auditd\nsensor=auditd\nsyscall=%s\nsyscall_name=%s\npid=%ld\nimg=%s\nprocess=%s\nauid=%s\nuid=%s\ngid=%s\nsession=%s\n",
                   m->name, m->name, pid, exe, comm, auid[0] ? auid : "-",
                   uid[0] ? uid : "-", gid[0] ? gid : "-", ses[0] ? ses : "-");
  if (n <= 0 || (size_t)n >= EDR_MAX_EVENT_PAYLOAD) {
    return;
  }
  if (!audit_copy_optional(line, "ppid=", "ppid", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "cwd=", "cwd", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "name=", "file", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "addr=", "dst", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "family=", "family", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "success=", "success", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "exit=", "exit", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_append_outcome(line, (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      (target_pid > 0 &&
       !audit_append_unsigned((char *)slot.data, EDR_MAX_EVENT_PAYLOAD, "target_pid", target_pid)) ||
      (env_truthy("EDR_LINUX_INCLUDE_RAW_AUDIT") &&
       !audit_append_raw_prefix((char *)slot.data, EDR_MAX_EVENT_PAYLOAD, line, 900u))) {
    atomic_fetch_add(&s_dropped, 1u);
    return;
  }
  if (event) {
    if (slot.type == EDR_EVENT_PROCESS_CREATE && pid > 0 && (unsigned long)pid <= UINT32_MAX &&
        audit_record_find_field(event, "euid")) {
      // Preserve the kernel's numeric identity without resolving the account.
      slot.linux_audit_users.pid = (uint32_t)pid;
      slot.linux_audit_users.has_effective_uid =
          parse_audit_uid(auparse_get_field_str(event), &slot.linux_audit_users.effective_uid);
    }
    int details = audit_event_details(event, m, line, &slot);
    if (details <= 0) {
      if (details == 0) atomic_fetch_add(&s_dropped, 1u);
      return;
    }
  }
  int canary_configured = getenv("EDR_RANSOM_CANARY_PATH") || getenv("EDR_RANSOM_CANARY_PATH_FILE") ||
      getenv("EDR_RANSOM_CANARY_TOKENS") || getenv("EDR_RANSOM_CANARY_TOKENS_FILE");
  if (canary_configured && slot.linux_audit_mutation && pid > 0 && (unsigned long)pid <= UINT32_MAX) {
    slot.linux_audit_users.pid = (uint32_t)pid;
    slot.linux_audit_users.has_effective_uid = audit_uid(line, "euid=", &slot.linux_audit_users.effective_uid);
    slot.linux_audit_users.has_login_uid = audit_uid(line, "auid=", &slot.linux_audit_users.login_uid);
  }
  bool managed_file_actor = false;
  if (s_audit_live_identity_on && event &&
      (slot.type == EDR_EVENT_FILE_READ || slot.type == EDR_EVENT_FILE_WRITE ||
       slot.type == EDR_EVENT_FILE_CREATE)) {
    // Only the installer's bounded file-audit source gets this extra lookup.
    char key[32];
    copy_between_quotes(line, "key=", key, sizeof(key));
    managed_file_actor = !strcmp(key, "edr_file_coverage");
  }
  bool has_existing_live_scope = m->event_type == EDR_EVENT_PROCESS_CREATE ||
      (canary_configured && slot.linux_audit_mutation);
  if (s_audit_live_identity_on && event && (has_existing_live_scope || managed_file_actor) &&
      pid > 0 && (unsigned long)pid <= UINT32_MAX) {
    char success[8];
    copy_between_quotes(line, "success=", success, sizeof(success));
    long ppid = audit_long_field(line, "ppid=", 0);
    uint32_t parent = has_existing_live_scope && ppid > 0 && (unsigned long)ppid <= UINT32_MAX ? (uint32_t)ppid : 0u;
    char parent_image[PATH_MAX];
    uint32_t parent_uid = UINT32_MAX;
    uint64_t child_start, parent_start;
    if (!strcmp(success, "yes") && audit_clock_covers(slot.timestamp_ns) &&
        edr_linux_audit_live_context((uint32_t)pid, parent, exe, slot.timestamp_ns,
            s_boot_epoch_s, &child_start, &parent_start,
            parent_image, sizeof(parent_image), has_existing_live_scope && slot.linux_audit_mutation ? &parent_uid : NULL) &&
        audit_clock_covers(slot.timestamp_ns)) {
      slot.linux_boot_epoch_s = s_boot_epoch_s;
      slot.linux_child_start_ns = child_start;
      if (parent_start && audit_append_parent_image(&slot, parent_image)) {
        slot.linux_parent_start_ns = parent_start;
        if (parent_uid != UINT32_MAX) {
          slot.linux_audit_users.parent_pid = parent;
          slot.linux_audit_users.parent_effective_uid = parent_uid;
          slot.linux_audit_users.has_parent_effective_uid = true;
        }
      }
    }
  }
  slot.size = (uint32_t)strlen((char *)slot.data);
  pthread_mutex_lock(&s_health_lock);
  s_health.auditd_events++;
  s_health.auditd_last_error[0] = 0;
  s_health.security_audit_visible = 1;
  if (m->event_type == EDR_EVENT_PROCESS_CREATE) {
    s_health.powershell_visible |= (strstr(comm, "powershell") || strstr(exe, "powershell") ||
                                    strstr(comm, "pwsh") || strstr(exe, "pwsh")) ? 1 : 0;
  }
  pthread_mutex_unlock(&s_health_lock);
  if (event && m->event_type == EDR_EVENT_PROCESS_CREATE && !slot.linux_child_start_ns &&
      pid > 0 && (unsigned long)pid <= UINT32_MAX && s_audit_fork.ack) {
    char success[8];
    copy_between_quotes(line, "success=", success, sizeof(success));
    long ppid = audit_long_field(line, "ppid=", 0);
    const char *basename = exe[0] == '/' ? strrchr(exe, '/') + 1 : "";
    int creator_fallback = edr_p0_rule_ir_fork_child_candidate(basename);
    if (!strcmp(success, "yes") && ppid > 0 && (unsigned long)ppid <= UINT32_MAX &&
        (s_audit_live_identity_on || creator_fallback)) {
      edr_behavior_assign_event_id(slot.linux_audit_fork_event_id,
                                   sizeof(slot.linux_audit_fork_event_id), (int64_t)slot.timestamp_ns);
      if (audit_fork_defer_child(&slot, (uint32_t)ppid, (uint32_t)pid, exe, creator_fallback)) return;
    }
  }
  publish_audit_slot(&slot);
}

#include "linux_file_write_decode.inc"

static void push_ebpf_trace_event(const char *line, int trusted_fifo) {
  if (!s_bus || !line || !line[0]) {
    return;
  }
  if (*line == '{') {
    push_writer_message(line, trusted_fifo);
    return;
  }
  char syscall[64];
  copy_between_quotes(line, "syscall=", syscall, sizeof(syscall));
  EdrEventType type = EDR_EVENT_PROCESS_CREATE;
  const char *op = "execve";
  if (strcmp(syscall, "connect") == 0) {
    type = EDR_EVENT_NET_CONNECT;
    op = "connect";
  } else if (strcmp(syscall, "openat") == 0) {
    type = EDR_EVENT_FILE_READ;
    op = "openat";
  } else if (strcmp(syscall, "rename") == 0 || strcmp(syscall, "renameat") == 0 || strcmp(syscall, "renameat2") == 0) {
    type = EDR_EVENT_FILE_RENAME;
    op = "rename";
  } else if (strcmp(syscall, "unlink") == 0 || strcmp(syscall, "unlinkat") == 0) {
    type = EDR_EVENT_FILE_DELETE;
    op = "unlink";
  } else if (strcmp(syscall, "chmod") == 0 || strcmp(syscall, "chown") == 0) {
    type = EDR_EVENT_FILE_PERMISSION_CHANGE;
    op = strcmp(syscall, "chown") == 0 ? "chown" : "chmod";
  } else if (strcmp(syscall, "setuid") == 0) {
    type = EDR_EVENT_AUTH_PRIVILEGE_ESC;
    op = "setuid";
  } else if (strcmp(syscall, "ptrace") == 0) {
    type = EDR_EVENT_PROCESS_INJECT;
    op = "ptrace";
  } else if (strcmp(syscall, "process_vm_writev") == 0) {
    type = EDR_EVENT_PROCESS_INJECT;
    op = "process_vm_writev";
  } else if (strcmp(syscall, "process_vm_readv") == 0) {
    type = EDR_EVENT_PROCESS_INJECT;
    op = "process_vm_readv";
  } else if (strcmp(syscall, "memfd_create") == 0) {
    type = EDR_EVENT_PROCESS_INJECT;
    op = "memfd_create";
  } else if (strcmp(syscall, "io_uring_setup") == 0) {
    type = EDR_EVENT_PROCESS_INJECT;
    op = "io_uring_setup";
  } else if (strcmp(syscall, "bpf") == 0) {
    type = EDR_EVENT_DRIVER_LOAD;
    op = "bpf";
  } else if (strcmp(syscall, "module_load") == 0) {
    type = EDR_EVENT_DRIVER_LOAD;
    op = "module_load";
  } else if (strcmp(syscall, "execve") != 0) {
    return;
  }
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = edr_realtime_ns();
  slot.type = type;
  slot.priority = 0;
  long pid = audit_long_field(line, "pid=", 0);
  if (type == EDR_EVENT_PROCESS_CREATE && trusted_fifo && s_boot_epoch_s) {
    long child = audit_long_field(line, "start_ns=", 0);
    long parent = audit_long_field(line, "parent_start_ns=", 0);
    if (child > 0 && parent > 0 && parent <= child &&
        s_boot_epoch_s <= slot.timestamp_ns / UINT64_C(1000000000) &&
        (uint64_t)child <= slot.timestamp_ns - s_boot_epoch_s * UINT64_C(1000000000)) {
      slot.linux_child_start_ns = (uint64_t)child;
      slot.linux_parent_start_ns = (uint64_t)parent;
      slot.linux_boot_epoch_s = s_boot_epoch_s;
      /* Missing fields are an old producer. Present-but-invalid fields are
       * an unknown new snapshot and must not regain a cache-derived depth. */
      slot.linux_process_chain_depth_present =
          audit_field(line, "ancestry_depth=") != NULL ||
          audit_field(line, "ancestry_complete=") != NULL;
      long depth = audit_long_field(line, "ancestry_depth=", -1);
      long complete = audit_long_field(line, "ancestry_complete=", -1);
      if (depth >= 0 && depth <= 128 && (complete == 0 || complete == 1)) {
        slot.linux_process_chain_depth = (uint16_t)depth;
        slot.linux_process_chain_depth_complete = (uint8_t)complete;
        slot.linux_process_chain_depth_present = 1;
      }
    }
  }
  int n = snprintf((char *)slot.data, EDR_MAX_EVENT_PAYLOAD,
                   "ETW1\nprov=ebpf\nsensor=ebpf\nsyscall=%s\nsyscall_name=%s\npid=%ld\n", op, op, pid);
  if (n <= 0 || (size_t)n >= EDR_MAX_EVENT_PAYLOAD) {
    return;
  }
  if (!audit_append_outcome(line, (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      (type == EDR_EVENT_PROCESS_CREATE &&
       (!audit_copy_optional(line, "ppid=", "ppid", (char *)slot.data, sizeof(slot.data)) ||
        !ebpf_copy_text(line, "parent_hex=", "parent=", "parent_comm", (char *)slot.data, sizeof(slot.data)) ||
        !ebpf_exec_args(line, (char *)slot.data, sizeof(slot.data)))) ||
      ((type == EDR_EVENT_NET_CONNECT || type == EDR_EVENT_PROCESS_CREATE) && trusted_fifo &&
       !ebpf_executable_actor(line, (char *)slot.data, sizeof(slot.data))) ||
      (type == EDR_EVENT_NET_CONNECT && !ebpf_socket(line, (char *)slot.data, sizeof(slot.data))) ||
      !ebpf_copy_text(line, "comm_hex=", "comm=", "process", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !ebpf_copy_text(line, "exe_hex=", "exe=",
                      type == EDR_EVENT_PROCESS_CREATE && trusted_fifo && audit_field(line, "actor_len=")
                          ? "img_raw" : "img",
                      (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "file=", "file", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "path=", "file", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "dst=", "dst", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "dport=", "dpt", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !audit_copy_optional(line, "target_pid=", "target_pid", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !ebpf_copy_text(line, "name_hex=", "name=", "memfd_name", (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      !ebpf_append_container_context(line, (char *)slot.data, EDR_MAX_EVENT_PAYLOAD) ||
      (env_truthy("EDR_LINUX_INCLUDE_RAW_EBPF") &&
       !audit_append_raw_prefix((char *)slot.data, EDR_MAX_EVENT_PAYLOAD, line, 1100u))) {
    atomic_fetch_add(&s_dropped, 1u);
    return;
  }
  slot.size = (uint32_t)strlen((char *)slot.data);
  int admitted = edr_event_bus_try_push(s_bus, &slot);
  if (!admitted) atomic_fetch_add(&s_dropped, 1u);
  pthread_mutex_lock(&s_health_lock);
  s_health.ebpf_events++;
  if (admitted) s_health.ebpf_session_events++;
  s_health.ebpf_loaded = 1;
  s_health.ebpf_last_error[0] = 0;
  pthread_mutex_unlock(&s_health_lock);
}

static void process_inotify_buffer(const char *buf, ssize_t len) {
  for (ssize_t i = 0; i < len;) {
    const struct inotify_event *ev = (const struct inotify_event *)(buf + i);
    size_t step = sizeof(struct inotify_event) + (size_t)ev->len;
    i += (ssize_t)step;

    const char *base = lookup_dir(ev->wd);
    if (!base[0]) {
      continue;
    }
    char full[PATH_MAX * 2];
    if (ev->len > 0u) {
      if (snprintf(full, sizeof(full), "%s/%s", base, ev->name) >= (int)sizeof(full)) {
        continue;
      }
    } else {
      if (snprintf(full, sizeof(full), "%s", base) >= (int)sizeof(full)) {
        continue;
      }
    }
    push_inotify_event(ev->mask, full);
  }
}

static int add_watches(int ifd) {
  s_nwatch = 0;
  const char *env = getenv("EDR_INOTIFY_PATHS");
  const char *csv = (env && env[0]) ? env : "/tmp";
  char *dup = strdup(csv);
  if (!dup) {
    return -1;
  }
  char *save = NULL;
  for (char *tok = strtok_r(dup, ",", &save); tok != NULL; tok = strtok_r(NULL, ",", &save)) {
    trim_spaces(tok);
    if (!tok[0]) {
      continue;
    }
    if (s_nwatch >= MAX_WATCHES) {
      fprintf(stderr, "[collector_linux] inotify watch limit reached (%d); ignoring remaining paths\n", MAX_WATCHES);
      break;
    }
    struct stat st;
    if (stat(tok, &st) != 0 || !S_ISDIR(st.st_mode)) {
      fprintf(stderr, "[collector_linux] skipping non-directory or inaccessible path: %s\n", tok);
      continue;
    }
    uint32_t mask = edr_linux_inotify_default_mask();
    int wd = inotify_add_watch(ifd, tok, mask);
    if (wd < 0) {
      fprintf(stderr, "[collector_linux] inotify_add_watch failed %s: %s\n", tok, strerror(errno));
      continue;
    }
    s_watches[s_nwatch].wd = wd;
    snprintf(s_watches[s_nwatch].dir, sizeof(s_watches[s_nwatch].dir), "%s", tok);
    s_nwatch++;
  }
  free(dup);
  return s_nwatch > 0 ? 0 : -1;
}

static void close_pipe_pair(void) {
  if (s_pipe[0] >= 0) {
    close(s_pipe[0]);
    s_pipe[0] = -1;
  }
  if (s_pipe[1] >= 0) {
    close(s_pipe[1]);
    s_pipe[1] = -1;
  }
}

static void *inotify_thread_main(void *arg) {
  (void)arg;
  char buf[INOTIFY_READ_BUF] __attribute__((aligned(sizeof(struct inotify_event))));

  while (!s_stop_inotify) {
    /* inotify poll 超时 1s，空闲也会跳动，不会误报“卡死” */
    edr_health_beat(EDR_HEALTH_COLLECTOR);
    struct pollfd fds[2];
    fds[0].fd = s_ifd;
    fds[0].events = POLLIN;
    fds[1].fd = s_pipe[0];
    fds[1].events = POLLIN;
    int pr = poll(fds, 2u, 1000);
    if (pr < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (s_stop_inotify) {
      break;
    }
    if ((fds[1].revents & (POLLIN | POLLHUP)) != 0) {
      char drain[16];
      if (read(s_pipe[0], drain, sizeof(drain)) < 0 && errno != EAGAIN && errno != EINTR) {
        fprintf(stderr, "[collector] shutdown pipe read failed: %s\n", strerror(errno));
      }
      break;
    }
    if ((fds[0].revents & POLLIN) == 0) {
      continue;
    }
    while (!s_stop_inotify) {
      ssize_t n = read(s_ifd, buf, sizeof(buf));
      if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          break;
        }
        break;
      }
      if (n == 0) {
        break;
      }
      process_inotify_buffer(buf, n);
    }
  }
  atomic_store(&s_inotify_running, 0);
  return NULL;
}

static void push_linux_auth_event(const EdrLinuxAuthParsed *parsed) {
  if (!s_bus || !parsed || !atomic_load(&s_auth_logon_anomaly_enabled)) return;
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.timestamp_ns = edr_realtime_ns();
  slot.type = parsed->event_type;
  slot.consumed = false;
  slot.priority = parsed->event_type == EDR_EVENT_AUTH_FAILED ? 1u : 0u;
  memcpy(slot.data, "ETW1\nprov=linux_auth\neid=0\n",
         sizeof("ETW1\nprov=linux_auth\neid=0\n"));
  char *p = (char *)slot.data;
  size_t cap = sizeof(slot.data);
  if (parsed->kind[0] && !audit_append_field(p, cap, "kind", parsed->kind)) return;
  if (parsed->outcome[0] && !audit_append_field(p, cap, "outcome", parsed->outcome)) return;
  if (parsed->user[0] && !audit_append_field(p, cap, "user", parsed->user)) return;
  if (parsed->src_ip[0] && !audit_append_field(p, cap, "src", parsed->src_ip)) return;
  if (parsed->src_port > 0u &&
      !audit_append_unsigned(p, cap, "port", (unsigned long)parsed->src_port)) return;
  if (parsed->method[0] && !audit_append_field(p, cap, "method", parsed->method)) return;
  if (parsed->exe[0] && !audit_append_field(p, cap, "exe", parsed->exe)) return;
  if (parsed->session[0] && !audit_append_field(p, cap, "session", parsed->session)) return;
  slot.size = (uint32_t)strlen(p);
  if (!edr_event_bus_try_push(s_bus, &slot)) {
    atomic_fetch_add(&s_dropped, 1u);
  }
}

static void audit_event_ready(auparse_state_t *au, auparse_cb_event_t kind, void *user) {
  (void)user;
  if (kind != AUPARSE_CB_EVENT_READY || auparse_first_record(au) <= 0) return;
  do {
    int rtype = auparse_get_type(au);
    if (rtype == AUDIT_SYSCALL) {
      const char *line = auparse_get_record_text(au);
      if (line && s_audit_fork.ack)
        audit_fork_parent_record(line, (uint64_t)auparse_get_time(au) * UINT64_C(1000000000) +
                                         (uint64_t)auparse_get_milli(au) * UINT64_C(1000000));
      push_audit_event(line, au);

      return;
    }
#ifdef AUDIT_USER_AUTH
    if (rtype == AUDIT_USER_AUTH || rtype == AUDIT_USER_LOGIN || rtype == AUDIT_USER_END) {
      if (!atomic_load(&s_auth_logon_anomaly_enabled)) return;
      if (linux_observations_enabled()) {
        push_audit_ssh_session(au, rtype);
        return;
      }
      const char *rec = auparse_get_record_text(au);
      EdrLinuxAuthParsed parsed;
      if (rec && edr_linux_parse_audit_auth_line(rec, &parsed) == 0) {
        push_linux_auth_event(&parsed);
      }
      return;
    }
#endif
  } while (auparse_next_record(au) > 0);
}

/* Called only after the old stream reached EOF. Opening through the same
 * trust boundary preserves ownership, mode and no-symlink requirements. */
static int audit_refresh_source(auparse_state_t *au) {
  struct stat old, next;
  if (fstat(fileno(s_audit_fp), &old) != 0) return -1;
  int fd = open_sensor_source(s_audit_path, 0, NULL);
  if (fd < 0) {
    pthread_mutex_lock(&s_health_lock);
    snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "source_reopen_failed:%s", strerror(errno));
    s_health.security_audit_visible = 0;
    pthread_mutex_unlock(&s_health_lock);
    return 0;
  }
  if (fstat(fd, &next) != 0) { close(fd); return -1; }
  if (old.st_dev == next.st_dev && old.st_ino == next.st_ino) {
    close(fd);
    off_t position = ftello(s_audit_fp);
    if (position >= 0 && old.st_size < position) {
      if (auparse_flush_feed(au) != 0 || fseeko(s_audit_fp, 0, SEEK_SET) != 0) return -1;
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "source_truncated_restarted");
      s_health.security_audit_visible = 0;
      pthread_mutex_unlock(&s_health_lock);
      return 1;
    }
    return 0;
  }
  /* Recheck the old inode after acquiring the new trusted descriptor. Do not
   * leave bytes already appended to the old stream unread. */
  off_t position = ftello(s_audit_fp);
  if (position < 0 || fstat(fileno(s_audit_fp), &old) != 0) { close(fd); return -1; }
  if (old.st_size > position) { close(fd); return 1; }
  FILE *replacement = fdopen(fd, "r");
  if (!replacement) { close(fd); return -1; }
  /* Preserve pending records: one kernel audit event can span both files. */
  fclose(s_audit_fp);
  s_audit_fp = replacement; /* starts at byte zero, including pre-open records */
  pthread_mutex_lock(&s_health_lock);
  s_health.security_audit_visible = 0;
  snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "source_rotated_awaiting_event");
  pthread_mutex_unlock(&s_health_lock);
  return 1;
}

static void *audit_thread_main(void *arg) {
  auparse_state_t *au = arg;
  s_audit_live_identity_on = env_truthy("EDR_LINUX_AUDIT_PROCFS_IDENTITY");
  int fork_identity = 0;
#ifndef EDR_LINUX_AUDIT_FORK_READER_ONLY
  fork_identity = env_truthy("EDR_LINUX_AUDIT_FORK_IDENTITY") &&
      !strcmp(s_audit_path, "/var/log/audit/audit.log");
#endif
  if (s_audit_live_identity_on || fork_identity) {
    s_audit_clock_fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
    if (!arm_audit_clock_guard()) {
      if (s_audit_clock_fd >= 0) close(s_audit_clock_fd);
      s_audit_clock_fd = -1;
      fprintf(stderr, "[collector_linux] audit process identity clock guard unavailable\n");
    }
  }
  if (fork_identity && s_audit_clock_fd >= 0) audit_fork_start();
  char data[8192];
  while (!s_stop_audit) {
    edr_health_beat(EDR_HEALTH_COLLECTOR);
    audit_fork_drain_connector();
    size_t n = fread(data, 1u, sizeof(data), s_audit_fp);
    if (n && auparse_feed(au, data, n) != 0) {
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "parse_failed:%s", strerror(errno));
      pthread_mutex_unlock(&s_health_lock);
      break;
    }
    if (ferror(s_audit_fp)) {
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "read_failed:%s", strerror(errno));
      pthread_mutex_unlock(&s_health_lock);
      break;
    }
    if (fork_identity) audit_fork_publish_pending(0);
    if (feof(s_audit_fp)) {
      auparse_feed_age_events(au);
      if (fork_identity) audit_fork_publish_pending(0);
      clearerr(s_audit_fp);
      int refresh = audit_refresh_source(au);
      if (refresh < 0) {
        pthread_mutex_lock(&s_health_lock);
        snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "source_refresh_failed:%s", strerror(errno));
        pthread_mutex_unlock(&s_health_lock);
        break;
      }
      if (refresh > 0) continue;
      audit_fork_wait_for_next_audit_read();
    }
  }
  if (auparse_flush_feed(au) != 0) atomic_fetch_add(&s_dropped, 1u);
  if (fork_identity) {
    audit_fork_publish_pending(1);
    audit_fork_disable();
  }
  auparse_destroy(au);
  if (s_audit_clock_fd >= 0) close(s_audit_clock_fd);
  s_audit_clock_fd = -1;
  s_audit_clock_since_ns = 0;
  pthread_mutex_lock(&s_health_lock);
  s_health.auditd_running = 0;
  s_health.security_audit_visible = 0;
  pthread_mutex_unlock(&s_health_lock);
  return NULL;
}

/* Validate the opened object before treating its records as kernel facts. */
static int open_sensor_source(const char *path, int allow_fifo, int *is_fifo) {
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  struct stat st;
  int error = 0;
  if (fstat(fd, &st) < 0) error = errno;
  else if (st.st_uid != 0 || (st.st_mode & (S_IWGRP | S_IWOTH)) ||
           !(S_ISREG(st.st_mode) || (allow_fifo && S_ISFIFO(st.st_mode)))) error = EPERM;
  if (error) {
    close(fd);
    errno = error;
    return -1;
  }
  if (is_fifo) *is_fifo = S_ISFIFO(st.st_mode);
  return fd;
}

static void *ebpf_trace_thread_main(void *arg) {
  (void)arg;
  char line[2048];
  size_t used = 0;
  int discard_line = 0;
  int trusted_fifo = 0;
  int regular_file = 0;
  const char *path = getenv("EDR_LINUX_EBPF_TRACE_PIPE_PATH");
  if (!path || !*path) path = EDR_EBPF_PIPE;
  while (!s_stop_ebpf) {
    edr_health_beat(EDR_HEALTH_COLLECTOR);
    if (!s_ebpf_fp) {
      int fd = open_sensor_source(path, 1, &trusted_fifo);
      if (fd < 0) {
        pthread_mutex_lock(&s_health_lock);
        snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "trace_pipe_open_failed:%s", strerror(errno));
        pthread_mutex_unlock(&s_health_lock);
        usleep(500000);
        continue;
      }
      regular_file = !trusted_fifo;
      s_ebpf_fp = fdopen(fd, "r");
      if (!s_ebpf_fp) {
        close(fd);
        pthread_mutex_lock(&s_health_lock);
        snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "trace_pipe_fdopen_failed:%s", strerror(errno));
        pthread_mutex_unlock(&s_health_lock);
        usleep(500000);
        continue;
      }
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "awaiting_probe_event");
      pthread_mutex_unlock(&s_health_lock);
    }
    if (fgets(line + used, sizeof(line) - used, s_ebpf_fp)) {
      used += strlen(line + used);
      int complete = used && line[used - 1] == '\n';
      if (complete || regular_file) {
        if (!discard_line) push_ebpf_trace_event(line, trusted_fifo);
        discard_line = 0;
        used = 0;
      } else if (used == sizeof(line) - 1u) {
        /* Consume the whole oversized FIFO record before accepting another.
         * A suffix must not be interpreted as a new kernel observation. */
        if (!discard_line) atomic_fetch_add(&s_dropped, 1u);
        discard_line = 1;
        used = 0;
      }
      continue;
    }
    if ((feof(s_ebpf_fp) && regular_file) ||
        (!feof(s_ebpf_fp) && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR))) {
      clearerr(s_ebpf_fp);
      usleep(100000);
      continue;
    }
    writer_status_reset("probe_disconnected");
    pthread_mutex_lock(&s_health_lock);
    s_health.ebpf_loaded = 0;
    if (feof(s_ebpf_fp)) {
      snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "%s", "probe_disconnected");
    } else {
      snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "trace_pipe_read_failed:%s", strerror(errno));
    }
    pthread_mutex_unlock(&s_health_lock);
    fclose(s_ebpf_fp);
    s_ebpf_fp = NULL;
    used = 0;
    discard_line = 0;
    usleep(250000);
  }
  return NULL;
}

static int proc_send_mcast_op(int sock, enum proc_cn_mcast_op op) {
  char buff[sizeof(struct nlmsghdr) + sizeof(struct cn_msg) + sizeof(int)];
  struct nlmsghdr *hdr = (struct nlmsghdr *)buff;
  memset(buff, 0, sizeof(buff));
  hdr->nlmsg_len = (uint32_t)sizeof(buff);
  hdr->nlmsg_type = NLMSG_DONE;
  hdr->nlmsg_flags = 0;
  hdr->nlmsg_seq = 0;
  hdr->nlmsg_pid = (uint32_t)getpid();
  struct cn_msg *msg = (struct cn_msg *)NLMSG_DATA(hdr);
  msg->id.idx = CN_IDX_PROC;
  msg->id.val = CN_VAL_PROC;
  msg->seq = 0;
  msg->ack = 0;
  msg->flags = 0;
  msg->len = sizeof(int);
  memcpy((unsigned char *)msg + sizeof(struct cn_msg), &op, sizeof(int));
  if (send(sock, buff, hdr->nlmsg_len, 0) < 0) {
    return -1;
  }
  return 0;
}

static int proc_connector_register(void) {
  s_nl_sock = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
  if (s_nl_sock < 0) {
    fprintf(stderr, "[collector_linux] proc_connector socket: %s\n", strerror(errno));
    return -1;
  }
  struct sockaddr_nl sa;
  memset(&sa, 0, sizeof(sa));
  sa.nl_family = AF_NETLINK;
  sa.nl_groups = CN_IDX_PROC;
  sa.nl_pid = (uint32_t)getpid();
  if (bind(s_nl_sock, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
    fprintf(stderr, "[collector_linux] proc_connector bind: %s\n", strerror(errno));
    close(s_nl_sock);
    s_nl_sock = -1;
    return -1;
  }
  if (proc_send_mcast_op(s_nl_sock, PROC_CN_MCAST_LISTEN) != 0) {
    fprintf(stderr, "[collector_linux] proc_connector subscribe failed: %s\n", strerror(errno));
    close(s_nl_sock);
    s_nl_sock = -1;
    return -1;
  }
  return 0;
}

static void *proc_connector_thread_main(void *arg) {
  (void)arg;
  char buf[8192];
  uint64_t last_hint_ns = 0;
  struct timespec ts;
  while (!s_stop_proc) {
    struct pollfd pfd;
    pfd.fd = s_nl_sock;
    pfd.events = POLLIN;
    int pr = poll(&pfd, 1u, 1000);
    if (pr < 0) {
      if (errno == EINTR) {
        continue;
      }
      break;
    }
    if (s_stop_proc) {
      break;
    }
    if (pr == 0) {
      continue;
    }
    if ((pfd.revents & POLLIN) == 0) {
      continue;
    }
    ssize_t n = recv(s_nl_sock, buf, sizeof(buf), MSG_DONTWAIT);
    if (n <= 0) {
      continue;
    }
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
      continue;
    }
    uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
    if (now_ns - last_hint_ns < 500000000ULL) {
      continue;
    }
    last_hint_ns = now_ns;
    edr_pmfe_on_process_lifecycle_hint();
  }
  return NULL;
}

static void start_proc_connector(void) {
  if (s_proc_thread_valid) return;
  const char *configured = getenv("EDR_LINUX_PROC_CONNECTOR");
  if (!configured || configured[0] != '1' || proc_connector_register() != 0) return;
  s_stop_proc = 0;
  if (pthread_create(&s_proc_thread, NULL, proc_connector_thread_main, NULL) == 0) {
    s_proc_thread_valid = 1;
  } else {
    fprintf(stderr, "[collector_linux] proc_connector pthread_create failed\n");
    (void)proc_send_mcast_op(s_nl_sock, PROC_CN_MCAST_IGNORE);
    close(s_nl_sock);
    s_nl_sock = -1;
  }
}

static int stop_proc_connector(void) {
  if (!s_proc_thread_valid) return 1;
  s_stop_proc = 1;
  if (pthread_join(s_proc_thread, NULL) != 0) return 0;
  s_proc_thread_valid = 0;
  (void)proc_send_mcast_op(s_nl_sock, PROC_CN_MCAST_IGNORE);
  close(s_nl_sock);
  s_nl_sock = -1;
  return 1;
}

static void release_inotify(void) {
  if (s_ifd >= 0) {
    for (int i = 0; i < s_nwatch; i++) (void)inotify_rm_watch(s_ifd, s_watches[i].wd);
    close(s_ifd);
    s_ifd = -1;
  }
  s_nwatch = 0;
  close_pipe_pair();
}

static void start_inotify(void) {
  s_stop_inotify = 0;
  atomic_store(&s_inotify_events, 0);
  s_health.inotify_last_error[0] = '\0';
  const char *failure = "shutdown_pipe_failed";
  if (pipe2(s_pipe, O_CLOEXEC | O_NONBLOCK) == 0) {
    failure = "inotify_open_failed";
    s_ifd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    if (s_ifd >= 0) {
      failure = "no_watch_directories";
      if (add_watches(s_ifd) == 0) {
        failure = "thread_start_failed";
        atomic_store(&s_inotify_running, 1);
        if (pthread_create(&s_thread, NULL, inotify_thread_main, NULL) == 0) {
          s_inotify_thread_valid = 1;
          return;
        }
        atomic_store(&s_inotify_running, 0);
      }
    }
  }
  snprintf(s_health.inotify_last_error, sizeof(s_health.inotify_last_error), "%s", failure);
  fprintf(stderr, "[collector_linux] inotify unavailable: %s\n", failure);
  release_inotify();
}

static int stop_inotify(void) {
  s_stop_inotify = 1;
  if (s_inotify_thread_valid && s_pipe[1] >= 0) {
    char b = 0;
    if (write(s_pipe[1], &b, 1) != 1 && errno != EAGAIN && errno != EINTR) {
      fprintf(stderr, "[collector_linux] inotify shutdown pipe write failed: %s\n", strerror(errno));
    }
  }
  if (s_inotify_thread_valid && pthread_join(s_thread, NULL) != 0) return 0;
  s_inotify_thread_valid = 0;
  atomic_store(&s_inotify_running, 0);
  release_inotify();
  s_health.inotify_last_error[0] = '\0';
  return 1;
}

static void start_audit(const EdrConfig *cfg) {
  s_stop_audit = 0;
  s_health.auditd_enabled = 1;
  s_health.auditd_last_error[0] = '\0';
  s_health.auditd_session_events = 0;
  const char *path = getenv("EDR_LINUX_AUDITD_LOG");
  if (!path || !path[0]) {
    path = cfg->collection.auditd_log_path[0] ? cfg->collection.auditd_log_path : "/var/log/audit/audit.log";
  }
  snprintf(s_audit_path, sizeof(s_audit_path), "%s", path);
  int fd = open_sensor_source(s_audit_path, 0, NULL);
  if (fd >= 0) {
    s_audit_fp = fdopen(fd, "r");
    if (!s_audit_fp) {
      int error = errno;
      close(fd);
      errno = error;
    }
  }
  if (!s_audit_fp) {
    snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "open_failed:%s", strerror(errno));
    return;
  }

  (void)fseek(s_audit_fp, 0, SEEK_END);
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  if (au) {
    auparse_set_escape_mode(au, AUPARSE_ESC_RAW);
    auparse_add_callback(au, audit_event_ready, NULL, NULL);
    s_health.auditd_running = 1;
    if (pthread_create(&s_audit_thread, NULL, audit_thread_main, au) == 0) {
      s_audit_thread_valid = 1;
      return;
    }
    auparse_destroy(au);
  }
  snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "%s",
           au ? "pthread_create_failed" : "auparse_init_failed");
  s_health.auditd_running = 0;
  fclose(s_audit_fp);
  s_audit_fp = NULL;
}

static int stop_audit(void) {
  s_stop_audit = 1;
  if (s_audit_thread_valid && pthread_join(s_audit_thread, NULL) != 0) return 0;
  s_audit_thread_valid = 0;
  if (s_audit_fp) {
    fclose(s_audit_fp);
    s_audit_fp = NULL;
  }
  s_health.auditd_enabled = 0;
  s_health.auditd_running = 0;
  s_health.security_audit_visible = 0;
  s_health.auditd_last_error[0] = '\0';
  return 1;
}

/* The producer belongs to the strong Linux installation. Never invoke a
 * policy-supplied executable/unit or manage an externally configured source. */
static int ebpf_systemctl(const char *action, const char *option, char *output, size_t capacity) {
  const char *timeout = access("/usr/bin/timeout", X_OK) == 0 ? "/usr/bin/timeout" : "/bin/timeout";
  const char *systemctl = access("/usr/bin/systemctl", X_OK) == 0 ? "/usr/bin/systemctl" : "/bin/systemctl";
  char *const args[] = {(char *)timeout, "--kill-after=1s", "3s", (char *)systemctl, "--no-ask-password",
                        "--no-pager", (char *)action, EDR_EBPF_UNIT, (char *)option, NULL};
  char *const env[] = {"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", NULL};
  FILE *capture = output ? tmpfile() : NULL;
  if (output && !capture) return 0;
  posix_spawn_file_actions_t actions;
  int rc = posix_spawn_file_actions_init(&actions);
  if (rc != 0) {
    if (capture) fclose(capture);
    return 0;
  }
  rc = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  if (rc == 0) rc = posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  if (rc == 0) {
    rc = capture ? posix_spawn_file_actions_adddup2(&actions, fileno(capture), STDOUT_FILENO)
                 : posix_spawn_file_actions_addopen(&actions, STDOUT_FILENO, "/dev/null", O_WRONLY, 0);
  }
  pid_t child;
  if (rc == 0) rc = posix_spawn(&child, timeout, &actions, NULL, args, env);
  posix_spawn_file_actions_destroy(&actions);
  int status = 0;
  pid_t waited = -1;
  if (rc == 0) {
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
  }
  int ok = waited >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
  if (capture) {
    if (ok && fseek(capture, 0, SEEK_SET) == 0) {
      size_t count = fread(output, 1, capacity - 1, capture);
      output[count] = '\0';
    } else {
      ok = 0;
    }
    fclose(capture);
  }
  return ok;
}

static void reconcile_managed_ebpf(int enabled) {
  const char *path = getenv("EDR_LINUX_EBPF_TRACE_PIPE_PATH");
  const char *trace = getenv("EDR_LINUX_EBPF_TRACE_PIPE");
  s_health.ebpf_probe_error[0] = '\0';
  if ((path && *path && strcmp(path, EDR_EBPF_PIPE) != 0) || (trace && trace[0] == '0')) return;
  int fd = open_sensor_source(EDR_EBPF_FRAGMENT, 0, NULL);
  if (fd < 0) return;
  FILE *unit = fdopen(fd, "r");
  if (!unit) { close(fd); return; }
  char line[512];
  int ours = 0;
  while (fgets(line, sizeof(line), unit)) {
    if (strcmp(line, "ExecStart=/usr/local/lib/edr-agent/edr-ebpf-trace.sh\n") == 0) {
      ours = 1;
      break;
    }
  }
  fclose(unit);
  if (!ours) return;
  char fragment[192];
  const char *error = NULL;
  if (!ebpf_systemctl("show", "--property=FragmentPath", fragment, sizeof(fragment)) ||
      strcmp(fragment, "FragmentPath=" EDR_EBPF_FRAGMENT "\n") != 0) {
    error = "managed_probe_unit_unavailable";
  } else if (!ebpf_systemctl(enabled ? "start" : "stop", NULL, NULL, 0)) {
    error = enabled ? "managed_probe_start_failed" : "managed_probe_stop_failed";
  }
  if (error) snprintf(s_health.ebpf_probe_error, sizeof(s_health.ebpf_probe_error), "%s", error);
}

static void start_ebpf(void) {
  s_stop_ebpf = 0;
  s_health.ebpf_enabled = 1;
  s_health.ebpf_loaded = 0;
  s_health.ebpf_session_events = 0;
  writer_status_reset("awaiting_status");
  const char *trace = getenv("EDR_LINUX_EBPF_TRACE_PIPE");
  if (trace && trace[0] == '0') {
    snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "%s", "disabled_by_local_configuration");
  } else if (pthread_create(&s_ebpf_thread, NULL, ebpf_trace_thread_main, NULL) != 0) {
    snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "%s", "trace_pipe_thread_failed");
  } else {
    s_ebpf_thread_valid = 1;
  }
}

static int stop_ebpf(void) {
  s_stop_ebpf = 1;
  if (s_ebpf_thread_valid && pthread_join(s_ebpf_thread, NULL) != 0) return 0;
  s_ebpf_thread_valid = 0;
  if (s_ebpf_fp) {
    fclose(s_ebpf_fp);
    s_ebpf_fp = NULL;
  }
  s_health.ebpf_enabled = 0;
  s_health.ebpf_loaded = 0;
  s_health.ebpf_last_error[0] = '\0';
  writer_status_reset("disabled");
  return 1;
}

static int open_auth_log_file(const char *path) {
  if (!path || !path[0]) return -1;
  int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || (st.st_mode & S_IWOTH) != 0) {
    close(fd);
    return -1;
  }
  return fd;
}

static void *auth_thread_main(void *arg) {
  (void)arg;
  struct stat prev_st;
  memset(&prev_st, 0, sizeof(prev_st));
  if (s_auth_fp && s_auth_journal_pid < 0) (void)fstat(fileno(s_auth_fp), &prev_st);
  char line[1024];
  while (!atomic_load(&s_stop_auth)) {
    if (s_auth_journal_pid > 0) {
      if (s_auth_fp && fgets(line, sizeof(line), s_auth_fp) != NULL) {
        EdrLinuxAuthParsed parsed;
        if (edr_linux_parse_sshd_log_line(line, &parsed) == 0) {
          push_linux_auth_event(&parsed);
        }
        continue;
      }
      if (s_auth_fp) {
        if (feof(s_auth_fp)) break;
        clearerr(s_auth_fp);
      }
      usleep(300000);
      continue;
    }
    if (!s_auth_fp) {
      int fd = open_auth_log_file(s_auth_path);
      if (fd >= 0) {
        s_auth_fp = fdopen(fd, "r");
        if (!s_auth_fp) close(fd);
        else {
          (void)fseek(s_auth_fp, 0, SEEK_END);
          (void)fstat(fileno(s_auth_fp), &prev_st);
        }
      }
      if (!s_auth_fp) {
        usleep(500000);
        continue;
      }
    }
    if (fgets(line, sizeof(line), s_auth_fp) != NULL) {
      EdrLinuxAuthParsed parsed;
      if (edr_linux_parse_sshd_log_line(line, &parsed) == 0) {
        push_linux_auth_event(&parsed);
      }
      continue;
    }
    clearerr(s_auth_fp);
    struct stat cur_st;
    if (stat(s_auth_path, &cur_st) == 0 &&
        (cur_st.st_ino != prev_st.st_ino || cur_st.st_size < prev_st.st_size)) {
      int fd = open_auth_log_file(s_auth_path);
      if (fd >= 0) {
        FILE *nf = fdopen(fd, "r");
        if (nf) {
          fclose(s_auth_fp);
          s_auth_fp = nf;
          prev_st = cur_st;
          continue;
        }
        close(fd);
      }
    }
    usleep(300000);
  }
  if (s_auth_fp) {
    fclose(s_auth_fp);
    s_auth_fp = NULL;
  }
  return NULL;
}

static int start_auth_journald_reader(void) {
  const char *jctl = access("/usr/bin/journalctl", X_OK) == 0 ? "/usr/bin/journalctl"
                   : access("/bin/journalctl", X_OK) == 0 ? "/bin/journalctl" : NULL;
  if (!jctl) return -1;
  int pfd[2];
  if (pipe2(pfd, O_CLOEXEC) != 0) return -1;
  posix_spawn_file_actions_t actions;
  posix_spawn_file_actions_init(&actions);
  posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0);
  posix_spawn_file_actions_adddup2(&actions, pfd[1], STDOUT_FILENO);
  posix_spawn_file_actions_addopen(&actions, STDERR_FILENO, "/dev/null", O_WRONLY, 0);
  posix_spawn_file_actions_addclose(&actions, pfd[0]);
  posix_spawn_file_actions_addclose(&actions, pfd[1]);
  char *argv[] = {(char *)jctl, "-f", "-n", "0", "-o", "short", "--no-pager",
                  "-u", "sshd", "-u", "ssh", NULL};
  extern char **environ;
  pid_t child = -1;
  int rc = posix_spawn(&child, jctl, &actions, NULL, argv, environ);
  posix_spawn_file_actions_destroy(&actions);
  close(pfd[1]);
  if (rc != 0 || child <= 0) {
    close(pfd[0]);
    return -1;
  }
  int flags = fcntl(pfd[0], F_GETFL);
  if (flags >= 0) (void)fcntl(pfd[0], F_SETFL, flags | O_NONBLOCK);
  FILE *fp = fdopen(pfd[0], "r");
  if (!fp) {
    kill(child, SIGTERM);
    (void)waitpid(child, NULL, 0);
    close(pfd[0]);
    return -1;
  }
  s_auth_journal_pid = child;
  s_auth_fp = fp;
  snprintf(s_auth_path, sizeof(s_auth_path), "%s", "journald");
  return 0;
}

static void start_auth_tail(void) {
  if (s_auth_thread_valid) return;
  const char *env_path = getenv("EDR_LINUX_AUTH_LOG");
  const char *cand = (env_path && env_path[0]) ? env_path : NULL;
  if (!cand) {
    if (access("/var/log/auth.log", R_OK) == 0) cand = "/var/log/auth.log";
    else if (access("/var/log/secure", R_OK) == 0) cand = "/var/log/secure";
    else {
      if (start_auth_journald_reader() != 0) return;
      atomic_store(&s_stop_auth, 0);
      if (pthread_create(&s_auth_thread, NULL, auth_thread_main, NULL) == 0) {
        s_auth_thread_valid = 1;
      } else {
        if (s_auth_fp) { fclose(s_auth_fp); s_auth_fp = NULL; }
        if (s_auth_journal_pid > 0) {
          kill(s_auth_journal_pid, SIGTERM);
          (void)waitpid(s_auth_journal_pid, NULL, 0);
          s_auth_journal_pid = -1;
        }
      }
      return;
    }
  }
  snprintf(s_auth_path, sizeof(s_auth_path), "%s", cand);
  int fd = open_auth_log_file(s_auth_path);
  if (fd >= 0) {
    s_auth_fp = fdopen(fd, "r");
    if (s_auth_fp) (void)fseek(s_auth_fp, 0, SEEK_END);
    else close(fd);
  }
  atomic_store(&s_stop_auth, 0);
  if (pthread_create(&s_auth_thread, NULL, auth_thread_main, NULL) == 0) {
    s_auth_thread_valid = 1;
  } else if (s_auth_fp) {
    fclose(s_auth_fp);
    s_auth_fp = NULL;
  }
}

static int stop_auth_tail(void) {
  atomic_store(&s_stop_auth, 1);
  if (s_auth_journal_pid > 0) {
    kill(s_auth_journal_pid, SIGTERM);
  }
  if (s_auth_thread_valid) {
    if (pthread_join(s_auth_thread, NULL) != 0) return 0;
    s_auth_thread_valid = 0;
  }
  if (s_auth_journal_pid > 0) {
    (void)waitpid(s_auth_journal_pid, NULL, 0);
    s_auth_journal_pid = -1;
  }
  if (s_auth_fp) {
    fclose(s_auth_fp);
    s_auth_fp = NULL;
  }
  return 1;
}

EdrError edr_collector_apply_linux_policy(EdrEventBus *bus, const EdrConfig *cfg) {
  if (!bus || !cfg) return EDR_ERR_INVALID_ARG;
  pthread_mutex_lock(&s_lifecycle);
  if (!s_started) {
    s_bus = bus;
    s_boot_epoch_s = linux_boot_epoch();
    memset(&s_health, 0, sizeof(s_health));
    edr_linux_capabilities_probe(&s_host_caps);
    atomic_store(&s_dropped, 0);
    s_started = 1;
  } else if (s_bus != bus) {
    pthread_mutex_unlock(&s_lifecycle);
    return EDR_ERR_INVALID_ARG;
  }

  unsigned requested = edr_config_linux_collector_mask(cfg);
  unsigned changed = s_sources ^ requested;
  unsigned failed = 0;
  int proc_stopped = 1;
  if (cfg->collection.etw_enabled) start_proc_connector();
  else proc_stopped = stop_proc_connector();
  atomic_store(&s_auth_logon_anomaly_enabled, cfg->auth_monitor.logon_anomaly_enabled ? 1 : 0);
  int auth_stopped = 1;
  if (cfg->auth_monitor.logon_anomaly_enabled) start_auth_tail();
  else auth_stopped = stop_auth_tail();
  if (s_ebpf_override != cfg->linux_collectors.ebpf ||
      (cfg->linux_collectors.ebpf >= 0 && (changed & EDR_LINUX_COLLECT_EBPF))) {
    reconcile_managed_ebpf((requested & EDR_LINUX_COLLECT_EBPF) != 0);
    s_ebpf_override = cfg->linux_collectors.ebpf;
  }
  if (changed & EDR_LINUX_COLLECT_INOTIFY) {
    if (requested & EDR_LINUX_COLLECT_INOTIFY) start_inotify();
    else if (!stop_inotify()) {
      failed |= EDR_LINUX_COLLECT_INOTIFY;
      snprintf(s_health.inotify_last_error, sizeof(s_health.inotify_last_error), "%s", "thread_stop_failed");
    }
  }
  if (changed & EDR_LINUX_COLLECT_AUDITD) {
    if (requested & EDR_LINUX_COLLECT_AUDITD) start_audit(cfg);
    else if (!stop_audit()) {
      failed |= EDR_LINUX_COLLECT_AUDITD;
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.auditd_last_error, sizeof(s_health.auditd_last_error), "%s", "thread_stop_failed");
      pthread_mutex_unlock(&s_health_lock);
    }
  }
  if (changed & EDR_LINUX_COLLECT_EBPF) {
    if (requested & EDR_LINUX_COLLECT_EBPF) start_ebpf();
    else if (!stop_ebpf()) {
      failed |= EDR_LINUX_COLLECT_EBPF;
      pthread_mutex_lock(&s_health_lock);
      snprintf(s_health.ebpf_last_error, sizeof(s_health.ebpf_last_error), "%s", "thread_stop_failed");
      pthread_mutex_unlock(&s_health_lock);
    }
  }

  s_sources = requested | failed;
  pthread_mutex_unlock(&s_lifecycle);
  return failed || !proc_stopped || !auth_stopped ? EDR_ERR_INTERNAL : EDR_OK;
}

EdrError edr_collector_start(EdrEventBus *bus, const EdrConfig *cfg) {
  return edr_collector_apply_linux_policy(bus, cfg);
}

int edr_collector_stop(const EdrShutdownObserver *shutdown_observer) {
  (void)shutdown_observer;
  pthread_mutex_lock(&s_lifecycle);
  int inotify_stopped = stop_inotify();
  int audit_stopped = stop_audit();
  int ebpf_stopped = stop_ebpf();
  int proc_stopped = stop_proc_connector();
  int auth_stopped = stop_auth_tail();
  int stopped = inotify_stopped && audit_stopped && ebpf_stopped && proc_stopped && auth_stopped;
  if (stopped) {
    s_started = 0;
    s_sources = 0;
    s_ebpf_override = -1;
    s_bus = NULL;
  }
  pthread_mutex_unlock(&s_lifecycle);
  return stopped;
}

void edr_collector_stop_orphan_etw_session(void) {}

void edr_collector_register_policy_canary_process(uint32_t pid, const char *command) {
  (void)pid;
  (void)command;
}

int edr_collector_get_health(EdrCollectorHealth *out_health) {
  EdrAdaptiveCollectionStatus adaptive;
  EdrSensorInterestStatus si;
  if (!out_health) {
    return -1;
  }
  pthread_mutex_lock(&s_lifecycle);
  pthread_mutex_lock(&s_health_lock);
  *out_health = s_health;
  pthread_mutex_unlock(&s_health_lock);
  out_health->collector_dropped = atomic_load(&s_dropped);
  out_health->linux_capabilities = s_host_caps;
  out_health->linux_collector_control = 1;
  out_health->inotify_enabled = (s_sources & EDR_LINUX_COLLECT_INOTIFY) != 0;
  out_health->inotify_events = out_health->inotify_enabled ? atomic_load(&s_inotify_events) : 0;
  out_health->ebpf_running = s_ebpf_thread_valid && out_health->ebpf_loaded;
  if (!out_health->auditd_enabled) out_health->auditd_session_events = 0;
  if (!out_health->ebpf_enabled) out_health->ebpf_session_events = 0;
  if (s_started && out_health->ebpf_enabled) writer_status_snapshot(&out_health->file_writer);
  /* A configured collector is not a live collector after stop/failure. */
  out_health->etw_or_inotify_enabled = atomic_load(&s_inotify_running);
  if (!s_started) {
    out_health->auditd_running = 0;
    out_health->ebpf_loaded = 0;
    out_health->security_audit_visible = 0;
  }
  if (s_bus) {
    out_health->queue_dropped = edr_event_bus_dropped_total(s_bus);
  }
  pthread_mutex_unlock(&s_lifecycle);
  memset(&si, 0, sizeof(si));
  edr_sensor_interest_get_status(&si);
  out_health->sensor_interest_enabled = si.enabled;
  out_health->sensor_interest_loaded = si.loaded;
  out_health->sensor_interest_file_read_full_admission = si.file_read_full_admission;
  out_health->sensor_interest_file_write_full_admission = si.file_write_full_admission;
  out_health->sensor_interest_registry_set_full_admission = si.registry_set_full_admission;
  out_health->sensor_interest_full_admission_contract_valid = si.full_admission_contract_valid;
  out_health->sensor_interest_p0_binding_valid = si.p0_binding_valid;
  snprintf(out_health->sensor_interest_version, sizeof(out_health->sensor_interest_version), "%s", si.version);
  snprintf(out_health->sensor_interest_rules_version, sizeof(out_health->sensor_interest_rules_version), "%s", si.rules_version);
  snprintf(out_health->sensor_interest_p0_artifact_sha256,
           sizeof(out_health->sensor_interest_p0_artifact_sha256), "%s", si.p0_artifact_sha256);
  snprintf(out_health->sensor_interest_p0_rule_coverage_sha256,
           sizeof(out_health->sensor_interest_p0_rule_coverage_sha256), "%s", si.p0_rule_coverage_sha256);
  snprintf(out_health->sensor_interest_manifest_sha256,
           sizeof(out_health->sensor_interest_manifest_sha256), "%s", si.sensor_interest_manifest_sha256);
  snprintf(out_health->sensor_interest_manifest_hash_mode,
           sizeof(out_health->sensor_interest_manifest_hash_mode), "%s", si.sensor_interest_manifest_hash_mode);
  out_health->sensor_interest_p0_artifact_rule_count = si.p0_artifact_rule_count;
  out_health->sensor_interest_snapshot_epoch = si.snapshot_epoch;
  out_health->sensor_interest_process_names = si.process_name_count;
  out_health->sensor_interest_process_prefixes = si.process_prefix_count;
  out_health->sensor_interest_ports = si.port_count;
  out_health->sensor_interest_file_prefixes = si.file_prefix_count;
  out_health->sensor_interest_file_contains = si.file_contains_count;
  out_health->sensor_interest_registry_prefixes = si.registry_prefix_count;
  out_health->sensor_interest_registry_contains = si.registry_contains_count;
  out_health->sensor_interest_cmd_tokens = si.cmd_token_count;
  out_health->sensor_interest_parent_child_pairs = si.parent_child_pair_count;
  out_health->sensor_interest_required_fields = si.attack_stage_required_field_count;
  out_health->sensor_interest_checked = si.checked;
  out_health->sensor_interest_matched = si.matched;
  out_health->sensor_interest_dropped = si.dropped;
  out_health->sensor_interest_provider_hits = si.provider_hits;
  out_health->sensor_interest_adaptive_hits = si.adaptive_hits;
  out_health->sensor_interest_process_hits = si.process_hits;
  out_health->sensor_interest_port_hits = si.port_hits;
  out_health->sensor_interest_path_hits = si.path_hits;
  out_health->sensor_interest_registry_hits = si.registry_hits;
  out_health->sensor_interest_parent_child_hits = si.parent_child_hits;
  memset(&adaptive, 0, sizeof(adaptive));
  edr_adaptive_collection_get_status(&adaptive);
  out_health->adaptive_collection_enabled = adaptive.enabled;
  out_health->adaptive_collection_active = adaptive.active;
  out_health->adaptive_collection_ttl_s = adaptive.ttl_s;
  out_health->adaptive_collection_remaining_s = adaptive.remaining_s;
  out_health->adaptive_collection_min_severity = adaptive.min_severity;
  out_health->adaptive_collection_level = adaptive.level;
  out_health->adaptive_collection_boosts = adaptive.boosts;
  out_health->adaptive_collection_last_boost_unix_ms = adaptive.last_boost_unix_ms;
  snprintf(out_health->adaptive_collection_last_rule_id,
           sizeof(out_health->adaptive_collection_last_rule_id), "%s", adaptive.last_rule_id);
  return 0;
}
