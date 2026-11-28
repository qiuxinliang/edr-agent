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

/* Capture a same-tick candidate. The caller must prove continuity of both
 * process generations from the audit events through the entire read. */
int edr_linux_audit_recent_pair(uint32_t pid, uint32_t parent_pid, const char *audit_exe,
                                uint64_t event_ns, uint64_t kernel_boot_s,
                                uint64_t *child_ns, uint64_t *parent_ns,
                                char *parent_exe, size_t parent_exe_cap);

#define EDR_LINUX_LIFECYCLE_CPUS 256u
#define EDR_LINUX_LIFECYCLE_WITNESSES 1024u

typedef enum {
  EDR_LINUX_LIFECYCLE_OTHER,
  EDR_LINUX_LIFECYCLE_FORK,
  EDR_LINUX_LIFECYCLE_EXEC,
  EDR_LINUX_LIFECYCLE_EXIT
} EdrLinuxLifecycleKind;

typedef struct {
  uint64_t monotonic_ns;
  uint32_t pid;
  uint32_t parent_pid;
  EdrLinuxLifecycleKind kind;
} EdrLinuxLifecycleWitness;

typedef struct {
  uint64_t first_ns;
  uint64_t last_ns;
  uint32_t sequence;
  unsigned online;
} EdrLinuxLifecycleCpu;

typedef struct {
  EdrLinuxLifecycleCpu cpu[EDR_LINUX_LIFECYCLE_CPUS];
  EdrLinuxLifecycleWitness event[EDR_LINUX_LIFECYCLE_WITNESSES];
  size_t next, count;
  uint64_t discarded_through_ns;
} EdrLinuxLifecycleProof;

typedef struct {
  uint64_t lower_ns;
  uint64_t upper_ns;
} EdrLinuxLifecycleWindow;

void edr_linux_lifecycle_reset(EdrLinuxLifecycleProof *proof);
int edr_linux_lifecycle_observe(EdrLinuxLifecycleProof *proof, unsigned cpu, uint32_t sequence,
                                const EdrLinuxLifecycleWitness *event);
int edr_linux_lifecycle_window_ready(const EdrLinuxLifecycleProof *proof,
                                     EdrLinuxLifecycleWindow window);
/* Bind occurrence witnesses. If supplied, report whether their continuity
 * also authenticates the procfs read window. Occurrence times are not keys. */
int edr_linux_lifecycle_creator(const EdrLinuxLifecycleProof *proof, uint32_t child_pid,
                                 uint32_t creator_pid, EdrLinuxLifecycleWindow audited_fork,
                                 EdrLinuxLifecycleWindow audited_exec,
                                 const EdrLinuxLifecycleWindow *snapshot,
                                 int *snapshot_verified);

#endif
