#ifndef EDR_CGROUP_LIMITS_H
#define EDR_CGROUP_LIMITS_H
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
static int edr_cgroup_value(const char *text, unsigned long long *value, const char **rest) {
  char *end;
  if (!text || *text < '0' || *text > '9') return 0;
  errno = 0;
  unsigned long long n = strtoull(text, &end, 10);
  if (errno || !n || n > 9007199254740991ULL) return 0;
  if (rest) {
    if (*end != ' ') return 0;
    *rest = end + strspn(end, " ");
  } else if (end[strspn(end, " \t\r\n")]) return 0;
  *value = n;
  return 1;
}

/* Only finite limits at the container's cgroup v2 root. Never substitute
 * visible hardware capacity or the Agent's own resource budgets. */
static void edr_cgroup_format_limits(char out[128], const char *cpu, const char *memory) {
  unsigned long long quota, period, bytes;
  const char *rest;
  out[0] = 0;
  if (edr_cgroup_value(cpu, &quota, &rest) && edr_cgroup_value(rest, &period, NULL)) {
    unsigned long long milli = (quota * 1000ULL) / period;
    if (milli && milli <= UINT32_MAX)
      snprintf(out, 128, "\"cgroup_cpu_millicores\":%llu,", milli);
  }
  if (edr_cgroup_value(memory, &bytes, NULL)) {
    size_t used = strlen(out);
    snprintf(out + used, 128 - used, "\"cgroup_memory_bytes\":%llu,", bytes);
  }
}

static void edr_cgroup_read_line(const char *path, char line[96]) {
  line[0] = 0;
  FILE *fp = fopen(path, "r");
  if (!fp) return;
  if (!fgets(line, 96, fp) || !strchr(line, '\n')) line[0] = 0;
  fclose(fp);
}

static inline void edr_cgroup_limits_json(char out[128]) {
  char membership[96], cpu[96], memory[96];
  out[0] = 0;
  edr_cgroup_read_line("/proc/self/cgroup", membership);
  if (strcmp(membership, "0::/\n")) return;
  edr_cgroup_read_line("/sys/fs/cgroup/cpu.max", cpu);
  edr_cgroup_read_line("/sys/fs/cgroup/memory.max", memory);
  edr_cgroup_format_limits(out, cpu, memory);
}
#else
static inline void edr_cgroup_limits_json(char out[128]) { out[0] = 0; }
#endif
#endif
