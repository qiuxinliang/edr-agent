#ifndef EDR_LINUX_AUDIT_PROCESS_H
#define EDR_LINUX_AUDIT_PROCESS_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
  uint32_t parent_pid;
  uint64_t start_ticks;
} EdrLinuxProcStat;

/* Parse fields 4 and 22 of /proc/<pid>/stat. comm can contain ')' and spaces. */
int edr_linux_audit_parse_stat(const char *text, uint32_t pid, EdrLinuxProcStat *out);

/* A process occupying the audit PID now can only own an earlier observation
 * if its entire possible birth tick precedes the observation. */
int edr_linux_audit_birth_in_event(uint64_t ticks, unsigned hz, uint64_t upper_boot_ns,
                                   uint64_t event_ns, uint64_t *start_ns);

/* Snapshot a live /proc process only after its successful audit exec. The
 * executable names in the outputs are /proc observations. If requested,
 * parent_effective_uid reports the stable live snapshot, or UINT32_MAX. */
int edr_linux_audit_live_context(uint32_t pid, uint32_t parent_pid, const char *audit_exe,
                                 uint64_t event_ns, uint64_t kernel_boot_s,
                                 uint64_t *child_ns, uint64_t *parent_ns,
                                 char *parent_exe, size_t parent_exe_cap,
                                 uint32_t *parent_effective_uid);

#endif
