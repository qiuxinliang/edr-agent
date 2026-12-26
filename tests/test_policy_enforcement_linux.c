#include "edr/linux_mount_policy.h"

#include <assert.h>
#include <stdio.h>

int main(void) {
  /* Multi-mount selection when any business scope resides off root_dev */
  uint64_t root_only[] = {2049u, 2049u};
  uint64_t multi_mount[] = {2049u, 2065u};
  assert(edr_linux_detect_non_root_mount_needed(2049u, root_only, 2u) == 0);
  assert(edr_linux_detect_non_root_mount_needed(2049u, multi_mount, 2u) == 1);
  assert(edr_linux_detect_non_root_mount_needed(2049u, NULL, 0u) == 0);

  /* Critical Linux daemon protection */
  assert(edr_linux_protected_process_name("/usr/lib/systemd/systemd") == 1);
  assert(edr_linux_protected_process_name("/usr/sbin/sshd") == 1);
  assert(edr_linux_protected_process_name("/usr/local/bin/edr_agent") == 1);
  assert(edr_linux_protected_process_name("/usr/lib/edr-agent/edr_linux_fanotify_writer") == 1);
  assert(edr_linux_protected_process_name("/tmp/encryptor") == 0);

  printf("test_policy_enforcement_linux OK\n");
  return 0;
}
