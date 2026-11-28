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
  return 0;
}

int main(void) {
  return stat_and_clock_cases() || live_cases();
}
