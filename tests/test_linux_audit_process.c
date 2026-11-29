#include "linux_audit_process.h"

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define REQUIRE(condition) do { \
  if (!(condition)) { fprintf(stderr,"line %d: %s\n", __LINE__, #condition); return 1; } \
} while (0)

static uint64_t realtime_ns(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_REALTIME, &now)) return 0;
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + (uint64_t)now.tv_nsec;
}

static uint64_t boot_epoch(void) {
  unsigned long long btime = 0;
  char line[256];
  FILE *fp = fopen("/proc/stat", "r");
  if (!fp) return 0;
  while (fgets(line, sizeof(line), fp)) {
    if (sscanf(line, "btime %llu", &btime) == 1) break;
  }
  fclose(fp);
  return (uint64_t)btime;
}

static int stat_and_clock_cases(void) {
  static const char record[] = "42 (x ) with closing )) S 13 1 2 0 -1 4 0 0 0 0 0 0 0 0 20 0 1 0 819 123\n";
  EdrLinuxProcStat out = {0};
  REQUIRE(edr_linux_audit_parse_stat(record, 42u, &out));
  REQUIRE(out.parent_pid == 13u && out.start_ticks == 819u);
  REQUIRE(!edr_linux_audit_parse_stat(record, 43u, &out));
  REQUIRE(!edr_linux_audit_parse_stat("42 (short) S 13 7 6 5", 42u, &out));
  REQUIRE(!edr_linux_audit_parse_stat("42 (short)", 42u, &out));
  uint64_t start = 0;
  REQUIRE(edr_linux_audit_birth_in_event(20u, 100u, 1000000000u, 1300000000u, &start));
  REQUIRE(start == 200000000u);
  REQUIRE(!edr_linux_audit_birth_in_event(20u, 100u, 1000000000u, 1201000000u, &start));
  REQUIRE(!edr_linux_audit_birth_in_event(45u, 100u, 1000000000u, 1201000000u, &start));
  REQUIRE(!edr_linux_audit_birth_in_event(UINT64_MAX, 1u, 1000000000u, UINT64_MAX, &start));
  return 0;
}

static int wait_for_tick(void) {
  const struct timespec span = {0, 65000000L};
  return nanosleep(&span, NULL);
}

/* Read the kernel view by directory descriptor. Under user-space x86
 * translation, /proc/self/exe can be virtualized independently of exe_at. */
static int kernel_image(uint32_t pid, char *path, size_t cap) {
  char dir[32];
  (void)snprintf(dir, sizeof(dir), "/proc/%u", pid);
  int fd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
  if (fd < 0) return 0;
  ssize_t n = readlinkat(fd, "exe", path, cap - 1u);
  close(fd);
  if (n <= 0 || (size_t)n >= cap - 1u) return 0;
  path[n] = '\0';
  return 1;
}

static int live_cases(void) {
  char exe[4096], parent[4096], expected_parent[4096];
  uint64_t boot = boot_epoch(), old_event = realtime_ns();
  REQUIRE(boot > 0 && old_event > 0 && !wait_for_tick());
  int hold[2];
  REQUIRE(pipe(hold) == 0);
  pid_t child = fork();
  if (!child) {
    alarm(5);
    close(hold[1]);
    char byte;
    (void)read(hold[0], &byte, 1);
    _exit(0);
  }
  close(hold[0]);
  REQUIRE(child > 0);
  REQUIRE(!wait_for_tick());
  REQUIRE(kernel_image((uint32_t)child, exe, sizeof(exe)));
  REQUIRE(kernel_image((uint32_t)getpid(), expected_parent, sizeof(expected_parent)));
  uint64_t event = realtime_ns(), kid = 0, dad = 0;
  uint32_t parent_uid = UINT32_MAX;
  REQUIRE(edr_linux_audit_live_context((uint32_t)child, (uint32_t)getpid(), exe, event, boot,
                                      &kid, &dad, parent, sizeof(parent), &parent_uid));
  REQUIRE(kid && dad && kid > dad && !strcmp(parent, expected_parent) && parent_uid == geteuid());
  const uint64_t child_start = kid, parent_start = dad;
  struct timespec uptime;
  REQUIRE(clock_gettime(CLOCK_BOOTTIME, &uptime) == 0);
  uint64_t boot_time = realtime_ns() - ((uint64_t)uptime.tv_sec * UINT64_C(1000000000) +
                                          (uint64_t)uptime.tv_nsec);
  /* Use the real start tick with a same-tick audit timestamp. The aged
   * check must still reject it. A lifecycle proof is required to use the read. */
  uint64_t same_tick = boot_time + child_start;
  REQUIRE(!edr_linux_audit_live_context((uint32_t)child, (uint32_t)getpid(), exe, same_tick,
                                       boot, &kid, &dad, parent, sizeof(parent), NULL));
  REQUIRE(edr_linux_audit_recent_pair((uint32_t)child, (uint32_t)getpid(), exe, same_tick,
                                     boot, &kid, &dad, parent, sizeof(parent)));
  REQUIRE(kid == child_start && dad == parent_start && !strcmp(parent, expected_parent));
  REQUIRE(edr_linux_audit_read_birth((uint32_t)child, (uint32_t)getpid()) == child_start);
  REQUIRE(!edr_linux_audit_read_birth((uint32_t)child, (uint32_t)child));
  REQUIRE(!edr_linux_audit_recent_pair((uint32_t)child, (uint32_t)child, exe, same_tick,
                                      boot, &kid, &dad, parent, sizeof(parent)));
  REQUIRE(!edr_linux_audit_recent_pair((uint32_t)child, (uint32_t)getpid(), "/wrong/exe", same_tick,
                                      boot, &kid, &dad, parent, sizeof(parent)));
  REQUIRE(!edr_linux_audit_live_context((uint32_t)child, (uint32_t)getpid(), exe, old_event, boot,
                                       &kid, &dad, parent, sizeof(parent), &parent_uid));
  REQUIRE(kid == 0 && dad == 0 && !parent[0] && parent_uid == UINT32_MAX);
  REQUIRE(!edr_linux_audit_live_context((uint32_t)child, (uint32_t)getpid(), "/wrong/exe", event, boot,
                                       &kid, &dad, parent, sizeof(parent), &parent_uid));
  REQUIRE(edr_linux_audit_live_context((uint32_t)child, (uint32_t)child, exe, event, boot,
                                      &kid, &dad, parent, sizeof(parent), &parent_uid));
  REQUIRE(kid && !dad && !parent[0] && parent_uid == UINT32_MAX);
  close(hold[1]);
  int status;
  REQUIRE(waitpid(child, &status, 0) == child && WIFEXITED(status));
  REQUIRE(!edr_linux_audit_live_context((uint32_t)child, (uint32_t)getpid(), exe, event, boot,
                                      &kid, &dad, parent, sizeof(parent), &parent_uid));
  REQUIRE(kid == 0 && dad == 0 && !parent[0] && parent_uid == UINT32_MAX);
  REQUIRE(!edr_linux_audit_recent_pair((uint32_t)child, (uint32_t)getpid(), exe, same_tick,
                                      boot, &kid, &dad, parent, sizeof(parent)));
  REQUIRE(!edr_linux_audit_read_birth((uint32_t)child, (uint32_t)getpid()));
  return 0;
}

static int witness(EdrLinuxLifecycleProof *proof, unsigned cpu, uint32_t seq, uint64_t stamp,
                   EdrLinuxLifecycleKind kind, uint32_t pid, uint32_t parent) {
  EdrLinuxLifecycleWitness event = {.monotonic_ns=stamp, .pid=pid, .parent_pid=parent, .kind=kind};
  return edr_linux_lifecycle_observe(proof, cpu, seq, &event);
}

static void begin_proof(EdrLinuxLifecycleProof *proof) {
  memset(proof, 0, sizeof(*proof));
  proof->cpu[0].online = proof->cpu[1].online = 1;
}

static int early_exec_cases(void) {
  EdrLinuxLifecycleProof proof;
  const EdrLinuxLifecycleWindow execution = {40, 66};
  for (int which = 0; which < 6; ++which) {
    begin_proof(&proof);
    REQUIRE(witness(&proof, 0, 9, 9, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    REQUIRE(witness(&proof, 1, 9, 9, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    EdrLinuxLifecycleWitness birth = {.monotonic_ns=30, .pid=42, .parent_pid=11,
        .kind=EDR_LINUX_LIFECYCLE_FORK, .start_ns=1000, .birth_observed_ns=36};
    if (which == 2) birth.birth_observed_ns = 61; /* Read after exiting. */
    if (which == 3) birth.start_ns = 0;
    if (which == 4) birth.parent_pid = 12;
    REQUIRE(edr_linux_lifecycle_observe(&proof, 0, 10, &birth));
    REQUIRE(witness(&proof, 0, 11, 38, EDR_LINUX_LIFECYCLE_FORK, 43, 11));
    REQUIRE(witness(&proof, 1, 10, 48, EDR_LINUX_LIFECYCLE_EXEC, 42, 0));
    if (which == 1) {
      /* Recycled PID. The later incarnation was never read successfully. */
      REQUIRE(witness(&proof, 0, 12, 51, EDR_LINUX_LIFECYCLE_EXIT, 42, 0));
      REQUIRE(witness(&proof, 0, 13, 53, EDR_LINUX_LIFECYCLE_FORK, 42, 11));
      REQUIRE(witness(&proof, 0, 14, 62, EDR_LINUX_LIFECYCLE_EXEC, 42, 0));
      REQUIRE(witness(&proof, 0, 15, 70, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    } else {
      REQUIRE(witness(&proof, 0, 12, 55, EDR_LINUX_LIFECYCLE_EXIT, 42, 0));
      REQUIRE(witness(&proof, 0, 13, 70, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    }
    REQUIRE(edr_linux_lifecycle_exec_start(&proof, 42, 11, execution)==0);
    REQUIRE(witness(&proof, 1, 11, 71, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    if (which == 5)
      REQUIRE(!witness(&proof, 1, 13, 72, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    REQUIRE(edr_linux_lifecycle_exec_start(&proof, 42, 11, execution)==(which == 0 ? 1000u : 0u));
    if (which == 1)
      REQUIRE(!edr_linux_lifecycle_exec_start(&proof, 42, 11, (EdrLinuxLifecycleWindow){58,66}));
  }
  return 0;
}

static int lifecycle_cases(void) {
  EdrLinuxLifecycleProof proof;
  /* The parent audit may be read after the child's exec record. Evidence
   * must follow the kernel chronology and both CPUs' complete watermarks. */
  const EdrLinuxLifecycleWindow fork_receipt = {25, 60};
  const EdrLinuxLifecycleWindow exec_receipt = {35, 56};
  begin_proof(&proof);
  REQUIRE(witness(&proof, 0, 7, 10, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(witness(&proof, 1, 12, 12, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(witness(&proof, 0, 8, 30, EDR_LINUX_LIFECYCLE_FORK, 42, 11));
  REQUIRE(witness(&proof, 0, 9, 34, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(witness(&proof, 1, 13, 40, EDR_LINUX_LIFECYCLE_EXEC, 42, 0));
  REQUIRE(!edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, NULL, NULL));
  REQUIRE(witness(&proof, 0, 10, 68, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(!edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, NULL, NULL));
  REQUIRE(witness(&proof, 1, 14, 69, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, NULL, NULL));
  REQUIRE(!edr_linux_lifecycle_creator(&proof, 42, 12, fork_receipt, exec_receipt, NULL, NULL));
  int verified = 0;
  EdrLinuxLifecycleWindow snapshot = {42, 72};
  REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, &snapshot, &verified));
  REQUIRE(!verified);
  REQUIRE(witness(&proof, 0, 11, 73, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(witness(&proof, 1, 15, 74, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, &snapshot, &verified));
  REQUIRE(verified);
  snapshot.lower_ns = 39;
  REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, &snapshot, &verified));
  REQUIRE(!verified);
  snapshot = (EdrLinuxLifecycleWindow){80, 90};
  REQUIRE(witness(&proof, 0, 12, 79, EDR_LINUX_LIFECYCLE_EXIT, 42, 0));
  REQUIRE(witness(&proof, 1, 16, 85, EDR_LINUX_LIFECYCLE_FORK, 42, 11));
  REQUIRE(witness(&proof, 0, 13, 91, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(witness(&proof, 1, 17, 92, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, &snapshot, &verified));
  REQUIRE(!verified);
  REQUIRE(!witness(&proof, 1, 19, 94, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
  REQUIRE(!edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, &snapshot, &verified));
  REQUIRE(!verified);

  for (unsigned conflict = 0; conflict < 7; ++conflict) {
    begin_proof(&proof);
    REQUIRE(witness(&proof, 0, 7, 10, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    REQUIRE(witness(&proof, 1, 12, 12, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    /* A prior child lifetime stays distinct from the witnessed birth. */
    REQUIRE(witness(&proof, 0, 8, 20, EDR_LINUX_LIFECYCLE_EXIT, 42, 0));
    REQUIRE(witness(&proof, 0, 9, 30, EDR_LINUX_LIFECYCLE_FORK, 42, 11));
    if (conflict == 1)
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_FORK, 43, 11));
    else if (conflict == 2)
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_EXIT, 42, 0));
    else if (conflict == 3)
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_EXIT, 11, 0));
    else if (conflict == 4)
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_EXEC, 42, 0));
    else if (conflict == 5)
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_EXEC, 11, 0));
    else
      REQUIRE(witness(&proof, 0, 10, 38, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    REQUIRE(witness(&proof, 1, 13, 40, EDR_LINUX_LIFECYCLE_EXEC, 42, 0));
    if (conflict == 6) {
      REQUIRE(witness(&proof, 0, 11, 59, EDR_LINUX_LIFECYCLE_EXEC, 11, 0));
      REQUIRE(witness(&proof, 0, 12, 68, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    } else {
      REQUIRE(witness(&proof, 0, 11, 68, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    }
    REQUIRE(witness(&proof, 1, 14, 69, EDR_LINUX_LIFECYCLE_OTHER, 0, 0));
    REQUIRE(edr_linux_lifecycle_creator(&proof, 42, 11, fork_receipt, exec_receipt, NULL, NULL) ==
            (conflict == 0));
  }
  /* History eviction cannot certify a now-unrepresented prior lifetime. */
  for (unsigned i = 0; i <= EDR_LINUX_LIFECYCLE_WITNESSES; ++i)
    REQUIRE(witness(&proof, 0, 13 + i, 80 + i, EDR_LINUX_LIFECYCLE_EXEC, 3, 0));
  REQUIRE(!edr_linux_lifecycle_window_ready(&proof, fork_receipt));
  return 0;
}

int main(void) {
  return stat_and_clock_cases() || live_cases() || lifecycle_cases() || early_exec_cases();
}
