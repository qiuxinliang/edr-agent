#ifndef EDR_LINUX_HOST_CAPABILITIES_H
#define EDR_LINUX_HOST_CAPABILITIES_H

#include "edr/linux_btf_resolver.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
  int probed;
  int btf_vmlinux_available;
  int bpf_syscall_allowed;
  int bpf_ringbuf_supported;
  int fanotify_supported;
  int auditd_available;
  int proc_connector_available;
  int inotify_available;
  int kallsyms_readable;
  int is_root;
  int has_cap_bpf;
  int has_cap_perfmon;
  int has_cap_sys_admin;
  int has_cap_audit_read;
  int native_ebpf_probe_present;
  unsigned kernel_major;
  unsigned kernel_minor;
  char distro_family[24];
  char lsm_mode[24];
  char btf_source[16];
  char recommended_tier[24];
  char ebpf_degrade_reason[32];
} EdrLinuxHostCapabilities;

/* Closed-vocabulary validators shared by capability classification and egress policy. */
static inline int edr_linux_distro_family_valid(const char *s) {
  return s && (!strcmp(s, "kylin") || !strcmp(s, "openeuler") ||
               !strcmp(s, "uos") || !strcmp(s, "anolis") ||
               !strcmp(s, "rhel") || !strcmp(s, "debian") ||
               !strcmp(s, "suse") || !strcmp(s, "alpine") ||
               !strcmp(s, "unknown"));
}

static inline int edr_linux_lsm_mode_valid(const char *s) {
  return s && (!strcmp(s, "none") || !strcmp(s, "selinux_enforcing") ||
               !strcmp(s, "selinux_permissive") || !strcmp(s, "apparmor") ||
               !strcmp(s, "kysec_enforcing") || !strcmp(s, "kysec_warning") ||
               !strcmp(s, "kysec_softmode") || !strcmp(s, "kysec_unknown") ||
               !strcmp(s, "mixed") || !strcmp(s, "unknown"));
}

static inline int edr_linux_recommended_tier_valid(const char *s) {
  return s && (!strcmp(s, "ebpf_core") || !strcmp(s, "audit_fanotify") ||
               !strcmp(s, "audit_only") || !strcmp(s, "baseline_inotify"));
}

static inline int edr_linux_ebpf_degrade_reason_valid(const char *s) {
  return s && (!strcmp(s, "none") || !strcmp(s, "btf_unavailable") ||
               !strcmp(s, "bpf_permission_denied") ||
               !strcmp(s, "bpf_blocked_by_lsm") ||
               !strcmp(s, "ringbuf_unsupported") ||
               !strcmp(s, "probe_asset_missing") ||
               !strcmp(s, "kernel_unsupported"));
}

void edr_linux_capabilities_parse_os_family(const char *os_release_text, char *out, size_t cap);
int edr_linux_capabilities_parse_cap_eff(const char *proc_status_text, uint64_t *cap_eff_out);
void edr_linux_capabilities_parse_lsm(const char *lsm_list, int selinux_enforce,
                                      int apparmor_enabled, const char *kysec_status,
                                      char *out, size_t cap);
int edr_linux_capabilities_parse_kernel_release(const char *uts_release,
                                                unsigned *major_out, unsigned *minor_out);
void edr_linux_capabilities_classify(EdrLinuxHostCapabilities *caps);
void edr_linux_capabilities_probe(EdrLinuxHostCapabilities *out);

#endif
