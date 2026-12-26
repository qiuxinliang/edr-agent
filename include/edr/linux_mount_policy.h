#ifndef EDR_LINUX_MOUNT_POLICY_H
#define EDR_LINUX_MOUNT_POLICY_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Return 1 when any configured business data volume resides on a distinct
 * filesystem/mount (st_dev != root_dev), indicating that the multi-mount
 * fanotify writer should be selected instead of the root-only eBPF writer. */
static inline int edr_linux_detect_non_root_mount_needed(uint64_t root_dev,
                                                         const uint64_t *scope_devs,
                                                         size_t count) {
  if (!scope_devs || count == 0u) return 0;
  for (size_t i = 0u; i < count; ++i) {
    if (scope_devs[i] != 0u && scope_devs[i] != root_dev) {
      return 1;
    }
  }
  return 0;
}

/* Critical Linux system & EDR daemons that policy_enforcement must never kill. */
static inline int edr_linux_protected_process_name(const char *path_or_name) {
  if (!path_or_name || !path_or_name[0]) return 0;
  const char *base = path_or_name;
  for (const char *p = path_or_name; *p; ++p) {
    if (*p == '/') base = p + 1;
  }
  static const char *const k_protected[] = {
      "systemd", "init", "sshd", "dbus-daemon", "systemd-journald",
      "udevd", "systemd-udevd", "edr_agent", "fdsensor", "edr_linux_file_write",
      "edr_linux_fanotify_writer", "edr_linux_ebpf_probe",
  };
  for (size_t i = 0u; i < sizeof(k_protected) / sizeof(k_protected[0]); ++i) {
    if (strcmp(base, k_protected[i]) == 0) return 1;
  }
  return 0;
}

#endif
