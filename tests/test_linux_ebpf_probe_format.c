#include "../src/collector/linux_ebpf_probe_format.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

static void fill_bytes(edr_probe_u8 *dst, const char *s, size_t n) {
  memcpy(dst, s, n);
}

static void test_execve_normal_and_overlong_actor(void) {
  struct edr_probe_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.kind = EDR_PROBE_EXECVE;
  ev.pid = 4242;
  ev.ppid = 100;
  ev.start_ns = 9000000ULL;
  ev.parent_start_ns = 1000000ULL;
  ev.ancestry_depth = 3;
  ev.ancestry_complete = 1;
  ev.cgroup_id = 12345ULL;
  ev.mnt_ns = 4026532200U;
  ev.pid_ns = 4026532201U;
  ev.parent_len = 5;
  fill_bytes(ev.parent, "nginx", 5);
  ev.actor_len = 4;
  fill_bytes(ev.actor, "dash", 4);
  const char argv[] = "dash\0-c\0id";
  ev.argv_len = (edr_probe_u32)sizeof(argv);
  ev.argv_captured = (edr_probe_u32)sizeof(argv);
  memcpy(ev.argv, argv, sizeof(argv));

  char out[2048];
  int n = edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out));
  assert(n > 0 && out[n - 1] == '\n');
  assert(strstr(out, "edr syscall=execve success=yes pid=4242 ppid=100 ") == out);
  assert(strstr(out, "start_ns=9000000 parent_start_ns=1000000 ") != NULL);
  assert(strstr(out, "ancestry_depth=3 ancestry_complete=1 ") != NULL);
  assert(strstr(out, "cgroup_id=12345 mnt_ns=4026532200 pid_ns=4026532201 ") != NULL);
  assert(strstr(out, "parent_hex=\"6e67696e78\" exe_hex=\"\" ") != NULL);
  assert(strstr(out, "actor_len=4 actor_hex=\"64617368\" ") != NULL);
  assert(strstr(out, "argv_len=11 argv_hex=\"64617368002d6300696400\"\n") != NULL);

  /* Overlong executable basename (>= 64) must emit empty actor_hex while preserving actor_len. */
  ev.actor_len = 64;
  n = edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out));
  assert(n > 0);
  assert(strstr(out, "actor_len=64 actor_hex=\"\" ") != NULL);

  /* Reject tiny output buffer cleanly. */
  char tiny[16];
  assert(edr_linux_ebpf_probe_format_event(&ev, tiny, sizeof(tiny)) == -1);
  assert(tiny[0] == '\0');
}

static void test_execve_256b_argv(void) {
  struct edr_probe_event ev;
  memset(&ev, 0, sizeof(ev));
  ev.kind = EDR_PROBE_EXECVE;
  ev.pid = 7;
  ev.ppid = 1;
  ev.actor_len = 2;
  fill_bytes(ev.actor, "sh", 2);
  ev.argv_len = 300;
  ev.argv_captured = EDR_PROBE_ARGV_MAX;
  memset(ev.argv, 'a', EDR_PROBE_ARGV_MAX);

  char out[2048];
  int n = edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out));
  assert(n > 0);
  assert(strstr(out, "argv_len=300 argv_hex=\"") != NULL);
  assert(strlen(out) > 600);
}

static void test_connect_and_remaining_kinds(void) {
  struct edr_probe_event ev;
  char out[2048];

  /* IPv4 connect */
  memset(&ev, 0, sizeof(ev));
  ev.kind = EDR_PROBE_CONNECT;
  ev.pid = 42;
  ev.ret = -115;
  ev.actor_len = 4;
  fill_bytes(ev.actor, "curl", 4);
  ev.sockaddr_len = 16;
  const edr_probe_u8 sa4[16] = {0x02, 0x00, 0x01, 0xbb, 127, 0, 0, 1, 0};
  memcpy(ev.sockaddr, sa4, sizeof(sa4));
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=connect pid=42 exit=-115 actor_len=4 actor_hex=\"6375726c\" "
                     "sockaddr_hex=\"020001bb7f0000010000000000000000\"\n") == 0);

  /* ptrace */
  memset(&ev, 0, sizeof(ev));
  ev.kind = EDR_PROBE_PTRACE;
  ev.pid = 10;
  ev.target_pid = 20;
  ev.comm_len = 3;
  fill_bytes(ev.comm, "gdb", 3);
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=ptrace pid=10 target_pid=20 comm_hex=\"676462\"\n") == 0);

  /* process_vm_writev */
  ev.kind = EDR_PROBE_PROCESS_VM_WRITEV;
  ev.ret = 64;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=process_vm_writev pid=10 target_pid=20 exit=64 comm_hex=\"676462\"\n") == 0);

  /* process_vm_readv */
  ev.kind = EDR_PROBE_PROCESS_VM_READV;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=process_vm_readv pid=10 target_pid=20 comm_hex=\"676462\"\n") == 0);

  /* memfd_create */
  ev.kind = EDR_PROBE_MEMFD_CREATE;
  ev.ret = 5;
  ev.name_len = 4;
  fill_bytes(ev.name, "mem\0", 4);
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=memfd_create pid=10 exit=5 comm_hex=\"676462\" name_hex=\"6d656d00\"\n") == 0);

  /* bpf */
  ev.kind = EDR_PROBE_BPF;
  ev.ret = 7;
  ev.cgroup_id = 99;
  ev.mnt_ns = 1001;
  ev.pid_ns = 1002;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=bpf pid=10 exit=7 comm_hex=\"676462\" "
                     "cgroup_id=99 mnt_ns=1001 pid_ns=1002\n") == 0);

  /* io_uring_setup */
  ev.kind = EDR_PROBE_IO_URING_SETUP;
  ev.ret = 8;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=io_uring_setup pid=10 exit=8 comm_hex=\"676462\" "
                     "cgroup_id=99 mnt_ns=1001 pid_ns=1002\n") == 0);

  /* module_load */
  ev.kind = EDR_PROBE_MODULE_LOAD;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) > 0);
  assert(strcmp(out, "edr syscall=module_load pid=10 comm_hex=\"676462\"\n") == 0);

  /* Unknown kind & invalid field lengths must fail closed. */
  ev.kind = 999;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) == -1);
  ev.kind = EDR_PROBE_MODULE_LOAD;
  ev.comm_len = EDR_PROBE_COMM_MAX + 1u;
  assert(edr_linux_ebpf_probe_format_event(&ev, out, sizeof(out)) == -1);
}

int main(void) {
  test_execve_normal_and_overlong_actor();
  test_execve_256b_argv();
  test_connect_and_remaining_kinds();
  puts("PASS test_linux_ebpf_probe_format");
  return 0;
}
