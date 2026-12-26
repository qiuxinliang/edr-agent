#include "edr/linux_host_capabilities.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void test_os_family(void) {
  char out[32];
  edr_linux_capabilities_parse_os_family("ID=\"kylin\"\nID_LIKE=\"openeuler rhel\"\n", out, sizeof(out));
  assert(strcmp(out, "kylin") == 0);
  edr_linux_capabilities_parse_os_family("ID=openEuler\nVERSION_ID=\"24.03\"\n", out, sizeof(out));
  assert(strcmp(out, "openeuler") == 0);
  edr_linux_capabilities_parse_os_family("ID=uos\nPRETTY_NAME=\"UnionTech OS Server 20\"\n", out, sizeof(out));
  assert(strcmp(out, "uos") == 0);
  edr_linux_capabilities_parse_os_family("ID=anolis\nVERSION_ID=\"8.8\"\n", out, sizeof(out));
  assert(strcmp(out, "anolis") == 0);
  edr_linux_capabilities_parse_os_family("ID=centos\nVERSION_ID=\"7\"\n", out, sizeof(out));
  assert(strcmp(out, "rhel") == 0);
  edr_linux_capabilities_parse_os_family("ID=ubuntu\nVERSION_ID=\"22.04\"\n", out, sizeof(out));
  assert(strcmp(out, "debian") == 0);
  edr_linux_capabilities_parse_os_family("ID=sles\nVERSION_ID=\"15.5\"\n", out, sizeof(out));
  assert(strcmp(out, "suse") == 0);
  edr_linux_capabilities_parse_os_family("ID=alpine\nVERSION_ID=\"3.19\"\n", out, sizeof(out));
  assert(strcmp(out, "alpine") == 0);
  edr_linux_capabilities_parse_os_family("ID=customos\nID_LIKE=\"rhel fedora\"\n", out, sizeof(out));
  assert(strcmp(out, "rhel") == 0);
  edr_linux_capabilities_parse_os_family("ID=mystery\n", out, sizeof(out));
  assert(strcmp(out, "unknown") == 0);
}

static void test_cap_eff_and_kernel(void) {
  uint64_t cap = 0;
  assert(edr_linux_capabilities_parse_cap_eff("Name:\tedr_agent\nCapEff:\t000000e000200000\n", &cap) == 0);
  assert((cap & (1ULL << 21)) != 0); /* CAP_SYS_ADMIN */
  assert((cap & (1ULL << 37)) != 0); /* CAP_AUDIT_READ */
  assert((cap & (1ULL << 38)) != 0); /* CAP_PERFMON */
  assert((cap & (1ULL << 39)) != 0); /* CAP_BPF */
  assert(edr_linux_capabilities_parse_cap_eff("Name:\tfoo\n", &cap) == -1);
  assert(edr_linux_capabilities_parse_cap_eff("CapEff:\tnothex\n", &cap) == -1);

  unsigned maj = 0, min = 0;
  assert(edr_linux_capabilities_parse_kernel_release("6.6.0-72.0.0.76.oe2403sp1.x86_64", &maj, &min) == 0);
  assert(maj == 6 && min == 6);
  assert(edr_linux_capabilities_parse_kernel_release("4.19.90-24.4.v2101.ky10.x86_64", &maj, &min) == 0);
  assert(maj == 4 && min == 19);
  assert(edr_linux_capabilities_parse_kernel_release("3.10.0-1160.el7.x86_64", &maj, &min) == 0);
  assert(maj == 3 && min == 10);
  assert(edr_linux_capabilities_parse_kernel_release("invalid", &maj, &min) == -1);
}

static void test_lsm(void) {
  char out[32];
  edr_linux_capabilities_parse_lsm("lockdown,capability,kysec", -1, 0, "enforcing", out, sizeof(out));
  assert(strcmp(out, "kysec_enforcing") == 0);
  edr_linux_capabilities_parse_lsm("capability,selinux", 1, 0, "", out, sizeof(out));
  assert(strcmp(out, "selinux_enforcing") == 0);
  edr_linux_capabilities_parse_lsm("capability,selinux", 0, 0, "", out, sizeof(out));
  assert(strcmp(out, "selinux_permissive") == 0);
  edr_linux_capabilities_parse_lsm("capability,apparmor", -1, 1, "", out, sizeof(out));
  assert(strcmp(out, "apparmor") == 0);
  edr_linux_capabilities_parse_lsm("capability,selinux,kysec", 1, 0, "warning", out, sizeof(out));
  assert(strcmp(out, "mixed") == 0);
  edr_linux_capabilities_parse_lsm("capability,yama", -1, 0, "", out, sizeof(out));
  assert(strcmp(out, "none") == 0);
  edr_linux_capabilities_parse_lsm("capability,kysec", -1, 0, "disabled", out, sizeof(out));
  assert(strcmp(out, "none") == 0);
}

static void test_classify_matrix(void) {
  EdrLinuxHostCapabilities c;

  /* Kylin 6.6 with BTF, BPF, RingBuf, and native probe -> ebpf_core. */
  memset(&c, 0, sizeof(c));
  strcpy(c.distro_family, "kylin");
  strcpy(c.lsm_mode, "none");
  c.is_root = 1;
  c.btf_vmlinux_available = 1;
  c.bpf_syscall_allowed = 1;
  c.bpf_ringbuf_supported = 1;
  c.native_ebpf_probe_present = 1;
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "none") == 0);
  assert(strcmp(c.recommended_tier, "ebpf_core") == 0);

  /* Missing BTF with auditd + fanotify -> audit_fanotify. */
  c.btf_vmlinux_available = 0;
  c.auditd_available = 1;
  c.fanotify_supported = 1;
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "btf_unavailable") == 0);
  assert(strcmp(c.recommended_tier, "audit_fanotify") == 0);

  /* Root blocked by KYSEC enforcing with auditd only -> audit_only. */
  c.btf_vmlinux_available = 1;
  c.bpf_syscall_allowed = 0;
  c.fanotify_supported = 0;
  strcpy(c.lsm_mode, "kysec_enforcing");
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "bpf_blocked_by_lsm") == 0);
  assert(strcmp(c.recommended_tier, "audit_only") == 0);

  /* Unprivileged container without auditd -> baseline_inotify. */
  c.is_root = 0;
  c.auditd_available = 0;
  strcpy(c.lsm_mode, "none");
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "bpf_permission_denied") == 0);
  assert(strcmp(c.recommended_tier, "baseline_inotify") == 0);

  /* RingBuf unsupported on older kernel. */
  c.is_root = 1;
  c.bpf_syscall_allowed = 1;
  c.bpf_ringbuf_supported = 0;
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "ringbuf_unsupported") == 0);

  /* Probe asset missing. */
  c.bpf_ringbuf_supported = 1;
  c.native_ebpf_probe_present = 0;
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.ebpf_degrade_reason, "probe_asset_missing") == 0);
  assert(strcmp(c.btf_source, "vmlinux") == 0);

  /* External custom_btf enables ebpf_core when kernel lacks built-in vmlinux BTF. */
  c.native_ebpf_probe_present = 1;
  strcpy(c.btf_source, "custom_btf");
  edr_linux_capabilities_classify(&c);
  assert(strcmp(c.btf_source, "custom_btf") == 0);
  assert(strcmp(c.ebpf_degrade_reason, "none") == 0);
  assert(strcmp(c.recommended_tier, "ebpf_core") == 0);
}

int main(void) {
  test_os_family();
  test_cap_eff_and_kernel();
  test_lsm();
  test_classify_matrix();
  puts("PASS test_linux_host_capabilities");
  return 0;
}
