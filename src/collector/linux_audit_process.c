#include "linux_audit_process.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/magic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/statfs.h>
#include <time.h>
#include <unistd.h>

#define NS_PER_S UINT64_C(1000000000)
#define CLOCK_SAMPLE_MAX_NS UINT64_C(2000000)
#define AUDIT_LIFETIME_MARGIN_NS UINT64_C(10000000)
#define MAX_AUDIT_AGE_NS (UINT64_C(6) * NS_PER_S)
#define PROC_EXE_LIMIT 4096u

static int read_uint(const char *text, const char **end, uint64_t *out) {
  if (*text < '0' || *text > '9') return 0;
  errno = 0;
  char *tail;
  unsigned long long v = strtoull(text, &tail, 10);
  if (errno || (*tail != ' ' && *tail != '\t' && *tail != '\n' && *tail != '\0')) return 0;
  *out = (uint64_t)v;
  *end = tail;
  return 1;
}

int edr_linux_audit_parse_stat(const char *text, uint32_t pid, EdrLinuxProcStat *out) {
  uint64_t actual_pid, parent, birth;
  const char *cursor, *end;
  if (!text || !out || !pid || !read_uint(text, &cursor, &actual_pid) ||
      actual_pid != pid || cursor[0] != ' ' || cursor[1] != '(') return 0;
  cursor = strrchr(cursor, ')');
  if (!cursor || cursor[1] != ' ' || !cursor[2] || cursor[2] == ' ' ||
      cursor[3] != ' ') return 0;
  cursor += 4; /* state (field 3) precedes parent PID (field 4). */
  if (!read_uint(cursor, &end, &parent) || parent > UINT32_MAX || *end != ' ') return 0;
  cursor = end + 1;
  for (unsigned field = 5; field < 22; ++field) {
    end = strchr(cursor, ' ');
    if (!end || end == cursor || memchr(cursor, '\n', (size_t)(end - cursor))) return 0;
    cursor = end + 1;
  }
  if (!read_uint(cursor, &end, &birth) || !birth) return 0;
  *out = (EdrLinuxProcStat){(uint32_t)parent, birth};
  return 1;
}

int edr_linux_audit_birth_in_event(uint64_t ticks, unsigned hz, uint64_t upper_boot_ns,
                                   uint64_t event_ns, uint64_t *start_ns) {
  if (!ticks || !hz || hz > 1000000u || !upper_boot_ns || event_ns <= upper_boot_ns ||
      ticks >= UINT64_MAX / NS_PER_S - 1u || !start_ns) return 0;
  /* /proc/stat starttime is rounded down to USER_HZ. Leave an additional
   * clock-sampling margin rather than identify a process born in this bin. */
  uint64_t latest_birth = ((ticks + 1u) * NS_PER_S + hz - 1u) / hz;
  uint64_t age = event_ns - upper_boot_ns;
  if (age < AUDIT_LIFETIME_MARGIN_NS || latest_birth > age - AUDIT_LIFETIME_MARGIN_NS) return 0;
  *start_ns = ticks * NS_PER_S / hz;
  return 1;
}

static int read_stat_at(int dir, uint32_t pid, EdrLinuxProcStat *out) {
  char text[4096];
  int fd = openat(dir, "stat", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return 0;
  ssize_t n = read(fd, text, sizeof(text) - 1u);
  close(fd);
  if (n <= 0 || (size_t)n >= sizeof(text) - 1u) return 0;
  text[n] = '\0';
  return edr_linux_audit_parse_stat(text, pid, out);
}

static uint32_t read_effective_uid_at(int dir) {
  char text[4096];
  int fd = openat(dir, "status", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return UINT32_MAX;
  ssize_t n = read(fd, text, sizeof(text) - 1u);
  close(fd);
  if (n <= 0) return UINT32_MAX;
  text[n] = '\0';
  const char *cursor = strstr(text, "\nUid:");
  if (!cursor) return UINT32_MAX;
  const char *end = strchr(cursor + 1, '\n');
  if (!end) return UINT32_MAX;
  cursor += 5;
  uint64_t real_uid, effective_uid;
  cursor += strspn(cursor, " \t");
  if (!read_uint(cursor, &cursor, &real_uid) || cursor >= end) return UINT32_MAX;
  cursor += strspn(cursor, " \t");
  if (!read_uint(cursor, &cursor, &effective_uid) || cursor >= end ||
      effective_uid >= UINT32_MAX) return UINT32_MAX;
  return (uint32_t)effective_uid;
}

static int read_exe_at(int dir, char *path, size_t cap) {
  if (cap < 2u) return 0;
  ssize_t n = readlinkat(dir, "exe", path, cap - 1u);
  if (n <= 0 || (size_t)n >= cap - 1u || path[0] != '/') return 0;
  path[n] = '\0';
  /* These characters cannot survive this collector's text field encoding. */
  return !strpbrk(path, "\r\n");
}

static int read_parent_initial(int dir, uint32_t pid, EdrLinuxProcStat *stat, char *path,
                               size_t cap, uint32_t *uid) {
  if (!read_stat_at(dir, pid, stat) || !read_exe_at(dir, path, cap)) return 0;
  if (uid) *uid = read_effective_uid_at(dir);
  return 1;
}

static int read_parent_final(int dir, uint32_t pid, EdrLinuxProcStat *stat, char *path,
                             size_t cap, uint32_t *uid) {
  if (uid) *uid = read_effective_uid_at(dir);
  return read_stat_at(dir, pid, stat) && read_exe_at(dir, path, cap);
}

static int open_pid_dir(int proc, uint32_t pid) {
  if (!pid) return -1;
  char name[16];
  (void)snprintf(name, sizeof(name), "%u", pid);
  return openat(proc, name, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
}

static int open_proc_dir(void) {
  int proc = open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (proc < 0) return -1;
  struct statfs fs;
  if (fstatfs(proc, &fs) == 0 && fs.f_type == PROC_SUPER_MAGIC) return proc;
  close(proc);
  return -1;
}

static int same_stat(const EdrLinuxProcStat *a, const EdrLinuxProcStat *b) {
  return a->start_ticks == b->start_ticks && a->parent_pid == b->parent_pid;
}

static uint64_t timestamp_ns(const struct timespec *ts) {
  return (uint64_t)ts->tv_sec * NS_PER_S + (uint64_t)ts->tv_nsec;
}

static int clock_for_event(uint64_t event_ns, uint64_t boot_s, uint64_t *upper) {
  struct timespec before, uptime, after;
  if (!boot_s || clock_gettime(CLOCK_REALTIME, &before) ||
      clock_gettime(CLOCK_BOOTTIME, &uptime) || clock_gettime(CLOCK_REALTIME, &after)) return 0;
  uint64_t a = timestamp_ns(&before), b = timestamp_ns(&uptime), c = timestamp_ns(&after);
  if (c < a || c - a > CLOCK_SAMPLE_MAX_NS || c < b || c < event_ns ||
      c - event_ns > MAX_AUDIT_AGE_NS) return 0;
  uint64_t epoch = c - b;
  /* /proc/stat btime and the paired clocks must describe the same boot.
   * Discontinuous time changes are checked by the audit reader's timer. */
  uint64_t seconds = epoch / NS_PER_S;
  if (seconds < boot_s || seconds - boot_s > 1u) return 0;
  *upper = epoch;
  return 1;
}

static int snapshot_start(uint64_t ticks, unsigned hz, uint64_t upper, uint64_t event,
                          int require_aged, uint64_t *start) {
  if (require_aged) return edr_linux_audit_birth_in_event(ticks, hz, upper, event, start);
  if (!ticks || ticks > UINT64_MAX / NS_PER_S) return 0;
  *start = ticks * NS_PER_S / hz;
  return *start != 0;
}

uint64_t edr_linux_audit_read_birth(uint32_t child_pid, uint32_t creator_pid) {
  long hz = sysconf(_SC_CLK_TCK);
  if (!child_pid || !creator_pid || child_pid == creator_pid || hz <= 0 || hz > 1000000) return 0;
  int proc = open_proc_dir();
  if (proc < 0) return 0;
  int child = open_pid_dir(proc, child_pid);
  close(proc);
  if (child < 0) return 0;
  EdrLinuxProcStat stat;
  uint64_t start = 0;
  if (read_stat_at(child, child_pid, &stat) && stat.parent_pid == creator_pid)
    (void)snapshot_start(stat.start_ticks, (unsigned)hz, 0, 0, 0, &start);
  close(child);
  return start;
}

static int read_live_context(uint32_t pid, uint32_t parent_pid, const char *audit_exe,
                             uint64_t event_ns, uint64_t kernel_boot_s, int require_aged,
                             uint64_t *child_ns, uint64_t *parent_ns,
                             char *parent_exe, size_t parent_exe_cap,
                             uint32_t *parent_effective_uid) {
  if (!child_ns || !parent_ns || !parent_exe || !parent_exe_cap) return 0;
  *child_ns = *parent_ns = 0u;
  if (parent_effective_uid) *parent_effective_uid = UINT32_MAX;
  parent_exe[0] = '\0';
  uint64_t upper;
  long hz = sysconf(_SC_CLK_TCK);
  if (!audit_exe || audit_exe[0] != '/' || !pid || hz <= 0 || hz > 1000000 ||
      !clock_for_event(event_ns, kernel_boot_s, &upper)) return 0;
  int proc = open_proc_dir();
  if (proc < 0) return 0;
  int child = open_pid_dir(proc, pid);
  int parent = parent_pid != pid ? open_pid_dir(proc, parent_pid) : -1;
  close(proc);
  if (child < 0) {
    if (parent >= 0) close(parent);
    return 0;
  }
  EdrLinuxProcStat first, last, pfirst, plast;
  char image[PROC_EXE_LIMIT], last_image[PROC_EXE_LIMIT], parent_image[PROC_EXE_LIMIT];
  int match = read_stat_at(child, pid, &first) && read_exe_at(child, image, sizeof(image)) &&
      !strcmp(image, audit_exe) && read_stat_at(child, pid, &last) && same_stat(&first, &last) &&
      snapshot_start(first.start_ticks, (unsigned)hz, upper, event_ns, require_aged, child_ns);
  /* Fork can fall in the parent's USER_HZ tick. The kernel PPID and
   * the stable /proc observations identify the distinct parent task. */
  uint32_t first_uid = UINT32_MAX, last_uid = UINT32_MAX;
  if (match && parent >= 0 && first.parent_pid == parent_pid &&
      read_parent_initial(parent, parent_pid, &pfirst, parent_image, sizeof(parent_image),
                          parent_effective_uid ? &first_uid : NULL) && pfirst.start_ticks <= first.start_ticks &&
      read_stat_at(child, pid, &last) && same_stat(&first, &last) &&
      read_exe_at(child, last_image, sizeof(last_image)) && !strcmp(image, last_image) &&
      read_parent_final(parent, parent_pid, &plast, last_image, sizeof(last_image),
                        parent_effective_uid ? &last_uid : NULL) &&
      same_stat(&pfirst, &plast) && !strcmp(parent_image, last_image) &&
      strlen(parent_image) < parent_exe_cap &&
      snapshot_start(pfirst.start_ticks, (unsigned)hz, upper, event_ns, require_aged, parent_ns)) {
    memcpy(parent_exe, parent_image, strlen(parent_image) + 1u);
    if (parent_effective_uid && first_uid == last_uid) *parent_effective_uid = first_uid;
  }
  close(child);
  if (parent >= 0) close(parent);
  return match;
}

int edr_linux_audit_live_context(uint32_t pid, uint32_t parent_pid, const char *audit_exe,
                                 uint64_t event_ns, uint64_t kernel_boot_s,
                                 uint64_t *child_ns, uint64_t *parent_ns,
                                 char *parent_exe, size_t parent_exe_cap,
                                 uint32_t *parent_effective_uid) {
  return read_live_context(pid, parent_pid, audit_exe, event_ns, kernel_boot_s, 1,
                           child_ns, parent_ns, parent_exe, parent_exe_cap, parent_effective_uid);
}

int edr_linux_audit_recent_pair(uint32_t pid, uint32_t parent_pid, const char *audit_exe,
                                uint64_t event_ns, uint64_t kernel_boot_s,
                                uint64_t *child_ns, uint64_t *parent_ns,
                                char *parent_exe, size_t parent_exe_cap) {
  return read_live_context(pid, parent_pid, audit_exe, event_ns, kernel_boot_s, 0,
                           child_ns, parent_ns, parent_exe, parent_exe_cap, NULL) &&
         *parent_ns != 0;
}

void edr_linux_lifecycle_reset(EdrLinuxLifecycleProof *proof) {
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    unsigned online = proof->cpu[i].online;
    proof->cpu[i] = (EdrLinuxLifecycleCpu){0};
    proof->cpu[i].online = online;
  }
  proof->next = proof->count = 0;
  proof->discarded_through_ns = 0;
}

int edr_linux_lifecycle_observe(EdrLinuxLifecycleProof *proof, unsigned cpu, uint32_t sequence,
                                const EdrLinuxLifecycleWitness *event) {
  if (cpu >= EDR_LINUX_LIFECYCLE_CPUS || !proof->cpu[cpu].online || !event->monotonic_ns) {
    edr_linux_lifecycle_reset(proof);
    return 0;
  }
  EdrLinuxLifecycleCpu *lane = &proof->cpu[cpu];
  if (lane->first_ns && (sequence != lane->sequence + UINT32_C(1) ||
                         event->monotonic_ns < lane->last_ns)) {
    edr_linux_lifecycle_reset(proof);
    return 0;
  }
  if (!lane->first_ns) lane->first_ns = event->monotonic_ns;
  lane->sequence = sequence;
  lane->last_ns = event->monotonic_ns;
  if (event->kind == EDR_LINUX_LIFECYCLE_OTHER) return 1;
  if (proof->count == EDR_LINUX_LIFECYCLE_WITNESSES) {
    uint64_t discarded = proof->event[proof->next].monotonic_ns;
    if (discarded > proof->discarded_through_ns) proof->discarded_through_ns = discarded;
  } else {
    ++proof->count;
  }
  proof->event[proof->next] = *event;
  proof->next = (proof->next + 1u) % EDR_LINUX_LIFECYCLE_WITNESSES;
  return 1;
}

int edr_linux_lifecycle_window_ready(const EdrLinuxLifecycleProof *proof,
                                     EdrLinuxLifecycleWindow window) {
  int online = 0;
  if (window.lower_ns <= proof->discarded_through_ns || window.upper_ns < window.lower_ns)
    return 0;
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    const EdrLinuxLifecycleCpu *lane = &proof->cpu[i];
    if (!lane->online) continue;
    online = 1;
    /* Connector drops are discoverable only after a later packet from that
     * CPU. A just-seen matching event cannot itself certify the other CPUs. */
    if (!lane->first_ns || lane->first_ns >= window.lower_ns ||
        lane->last_ns <= window.upper_ns) return 0;
  }
  return online;
}

static int lifecycle_contains(EdrLinuxLifecycleWindow window, uint64_t stamp) {
  return window.lower_ns <= stamp && stamp <= window.upper_ns;
}

static uint64_t lifecycle_exec(const EdrLinuxLifecycleProof *proof, uint32_t pid,
                               EdrLinuxLifecycleWindow audited_exec) {
  if (!edr_linux_lifecycle_window_ready(proof, audited_exec)) return 0;
  uint64_t exec_ns = 0;
  for (size_t i = 0; i < proof->count; ++i) {
    const EdrLinuxLifecycleWitness *event = &proof->event[i];
    if (event->pid != pid || event->kind != EDR_LINUX_LIFECYCLE_EXEC ||
        !lifecycle_contains(audited_exec, event->monotonic_ns)) continue;
    if (exec_ns) return 0;
    exec_ns = event->monotonic_ns;
  }
  return exec_ns;
}

uint64_t edr_linux_lifecycle_exec_start(const EdrLinuxLifecycleProof *proof, uint32_t child_pid,
                                        uint32_t creator_pid, EdrLinuxLifecycleWindow audited_exec) {
  if (!child_pid || !creator_pid || child_pid == creator_pid) return 0;
  uint64_t exec_ns = lifecycle_exec(proof, child_pid, audited_exec);
  if (!exec_ns) return 0;
  const EdrLinuxLifecycleWitness *birth = NULL;
  for (size_t i = 0; i < proof->count; ++i) {
    const EdrLinuxLifecycleWitness *event = &proof->event[i];
    if (event->pid != child_pid || event->kind != EDR_LINUX_LIFECYCLE_FORK ||
        event->monotonic_ns >= exec_ns) continue;
    if (!birth || event->monotonic_ns > birth->monotonic_ns) birth = event;
  }
  if (!birth || birth->parent_pid != creator_pid || !birth->start_ns ||
      birth->birth_observed_ns < birth->monotonic_ns) return 0;
  uint64_t end = birth->birth_observed_ns > exec_ns ? birth->birth_observed_ns : exec_ns;
  EdrLinuxLifecycleWindow lifetime = {birth->monotonic_ns, end};
  if (!edr_linux_lifecycle_window_ready(proof, lifetime)) return 0;
  for (size_t i = 0; i < proof->count; ++i) {
    const EdrLinuxLifecycleWitness *event = &proof->event[i];
    if (event != birth && event->pid == child_pid &&
        (event->kind == EDR_LINUX_LIFECYCLE_FORK || event->kind == EDR_LINUX_LIFECYCLE_EXIT) &&
        lifecycle_contains(lifetime, event->monotonic_ns)) return 0;
  }
  return birth->start_ns;
}

int edr_linux_lifecycle_creator(const EdrLinuxLifecycleProof *proof, uint32_t child_pid,
                                 uint32_t creator_pid, EdrLinuxLifecycleWindow audited_fork,
                                 EdrLinuxLifecycleWindow audited_exec,
                                 const EdrLinuxLifecycleWindow *snapshot,
                                 int *snapshot_verified) {
  if (snapshot_verified) *snapshot_verified = 0;
  if (!child_pid || !creator_pid || child_pid == creator_pid ||
      !edr_linux_lifecycle_window_ready(proof, audited_fork)) return 0;
  uint64_t exec_ns = lifecycle_exec(proof, child_pid, audited_exec);
  if (!exec_ns) return 0;
  uint64_t fork_ns = 0;
  for (size_t i = 0; i < proof->count; ++i) {
    const EdrLinuxLifecycleWitness *event = &proof->event[i];
    if (event->kind == EDR_LINUX_LIFECYCLE_FORK && event->parent_pid == creator_pid &&
        lifecycle_contains(audited_fork, event->monotonic_ns)) {
      /* The audit syscall return is expressed in the caller's namespace.
       * Reject overlap with another birth even when its host PID differs. */
      if (fork_ns || event->pid != child_pid) return 0;
      fork_ns = event->monotonic_ns;
    }
  }
  if (!fork_ns || exec_ns <= fork_ns) return 0;
  uint64_t receipt_end = audited_fork.upper_ns > audited_exec.upper_ns
      ? audited_fork.upper_ns : audited_exec.upper_ns;
  int continuous = snapshot && snapshot_verified && exec_ns < snapshot->lower_ns &&
      snapshot->lower_ns <= snapshot->upper_ns &&
      edr_linux_lifecycle_window_ready(proof, (EdrLinuxLifecycleWindow){fork_ns, snapshot->upper_ns});
  for (size_t i = 0; i < proof->count; ++i) {
    const EdrLinuxLifecycleWitness *event = &proof->event[i];
    if (continuous && event->monotonic_ns <= snapshot->upper_ns &&
        ((event->pid == child_pid && event->monotonic_ns > exec_ns) ||
         (event->pid == creator_pid && event->monotonic_ns >= fork_ns))) continuous = 0;
    if (event->pid == creator_pid && event->monotonic_ns >= fork_ns &&
        event->monotonic_ns <= receipt_end) {
      /* An observed transition makes this creator correlation ambiguous.
       * Even a complete connector window certifies a fork-time creator only. */
      return 0;
    }
    if (event->pid == child_pid &&
        (event->kind == EDR_LINUX_LIFECYCLE_FORK || event->kind == EDR_LINUX_LIFECYCLE_EXIT) &&
        event->monotonic_ns >= fork_ns && event->monotonic_ns <= exec_ns &&
        !(event->pid == child_pid && event->kind == EDR_LINUX_LIFECYCLE_FORK &&
          event->parent_pid == creator_pid && event->monotonic_ns == fork_ns)) return 0;
  }
  if (snapshot_verified) *snapshot_verified = continuous;
  return 1;
}
