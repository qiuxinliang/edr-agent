#ifndef EDR_LINUX_EBPF_PROBE_FORMAT_H
#define EDR_LINUX_EBPF_PROBE_FORMAT_H

#include "linux_ebpf_probe_shared.h"
#include <inttypes.h>
#include <stddef.h>
#include <stdio.h>

static inline void edr_probe_encode_hex(const edr_probe_u8 *src, size_t len, char *out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < len; i++) {
    unsigned char b = src[i];
    out[i * 2] = digits[b >> 4];
    out[i * 2 + 1] = digits[b & 0x0fu];
  }
  out[len * 2] = '\0';
}

/* Format a structured BPF core-probe event into the exact line-oriented FIFO
 * wire format consumed by push_ebpf_trace_event() in collector_linux.c.
 * Returns formatted byte length (excluding NUL), or -1 on invalid input / truncation. */
static inline int edr_linux_ebpf_probe_format_event(const struct edr_probe_event *ev,
                                                    char *out, size_t cap) {
  if (!ev || !out || cap == 0u) {
    return -1;
  }
  out[0] = '\0';

  if (ev->parent_len > EDR_PROBE_PARENT_MAX ||
      ev->argv_captured > EDR_PROBE_ARGV_MAX ||
      ev->sockaddr_len > EDR_PROBE_SOCKADDR_MAX ||
      ev->name_len > EDR_PROBE_NAME_MAX ||
      ev->comm_len > EDR_PROBE_COMM_MAX) {
    return -1;
  }

  char parent_hex[EDR_PROBE_PARENT_MAX * 2u + 1u];
  char actor_hex[EDR_PROBE_ACTOR_MAX * 2u + 1u];
  char argv_hex[EDR_PROBE_ARGV_MAX * 2u + 1u];
  char sockaddr_hex[EDR_PROBE_SOCKADDR_MAX * 2u + 1u];
  char name_hex[EDR_PROBE_NAME_MAX * 2u + 1u];
  char comm_hex[EDR_PROBE_COMM_MAX * 2u + 1u];

  /* Match edr-linux.bt anti-truncation contract: an overlong executable
   * basename (>= 64 bytes) emits empty actor_hex while preserving actor_len. */
  size_t actor_captured = ev->actor_len < EDR_PROBE_ACTOR_MAX ? (size_t)ev->actor_len : 0u;

  int n = -1;
  switch (ev->kind) {
    case EDR_PROBE_EXECVE:
      if (ev->ancestry_depth > EDR_PROBE_ANCESTRY_MAX || ev->ancestry_complete > 1u) {
        return -1;
      }
      edr_probe_encode_hex(ev->parent, ev->parent_len, parent_hex);
      edr_probe_encode_hex(ev->actor, actor_captured, actor_hex);
      edr_probe_encode_hex(ev->argv, ev->argv_captured, argv_hex);
      n = snprintf(
          out, cap,
          "edr syscall=execve success=yes pid=%" PRIu32 " ppid=%" PRIu32
          " start_ns=%" PRIu64 " parent_start_ns=%" PRIu64
          " ancestry_depth=%" PRIu16 " ancestry_complete=%" PRIu8
          " cgroup_id=%" PRIu64 " mnt_ns=%" PRIu32 " pid_ns=%" PRIu32
          " parent_hex=\"%s\" exe_hex=\"\" actor_len=%" PRIu32
          " actor_hex=\"%s\" argv_len=%" PRIu32 " argv_hex=\"%s\"\n",
          ev->pid, ev->ppid, (uint64_t)ev->start_ns, (uint64_t)ev->parent_start_ns,
          ev->ancestry_depth, ev->ancestry_complete, (uint64_t)ev->cgroup_id,
          ev->mnt_ns, ev->pid_ns, parent_hex, ev->actor_len, actor_hex,
          ev->argv_len, argv_hex);
      break;

    case EDR_PROBE_CONNECT:
      edr_probe_encode_hex(ev->actor, actor_captured, actor_hex);
      edr_probe_encode_hex(ev->sockaddr, ev->sockaddr_len, sockaddr_hex);
      n = snprintf(
          out, cap,
          "edr syscall=connect pid=%" PRIu32 " exit=%" PRId64
          " actor_len=%" PRIu32 " actor_hex=\"%s\" sockaddr_hex=\"%s\"\n",
          ev->pid, (int64_t)ev->ret, ev->actor_len, actor_hex, sockaddr_hex);
      break;

    case EDR_PROBE_PTRACE:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=ptrace pid=%" PRIu32 " target_pid=%" PRIu32
          " comm_hex=\"%s\"\n",
          ev->pid, ev->target_pid, comm_hex);
      break;

    case EDR_PROBE_PROCESS_VM_WRITEV:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=process_vm_writev pid=%" PRIu32 " target_pid=%" PRIu32
          " exit=%" PRId64 " comm_hex=\"%s\"\n",
          ev->pid, ev->target_pid, (int64_t)ev->ret, comm_hex);
      break;

    case EDR_PROBE_PROCESS_VM_READV:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=process_vm_readv pid=%" PRIu32 " target_pid=%" PRIu32
          " comm_hex=\"%s\"\n",
          ev->pid, ev->target_pid, comm_hex);
      break;

    case EDR_PROBE_MEMFD_CREATE:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      edr_probe_encode_hex(ev->name, ev->name_len, name_hex);
      n = snprintf(
          out, cap,
          "edr syscall=memfd_create pid=%" PRIu32 " exit=%" PRId64
          " comm_hex=\"%s\" name_hex=\"%s\"\n",
          ev->pid, (int64_t)ev->ret, comm_hex, name_hex);
      break;

    case EDR_PROBE_BPF:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=bpf pid=%" PRIu32 " exit=%" PRId64
          " comm_hex=\"%s\" cgroup_id=%" PRIu64
          " mnt_ns=%" PRIu32 " pid_ns=%" PRIu32 "\n",
          ev->pid, (int64_t)ev->ret, comm_hex,
          (uint64_t)ev->cgroup_id, ev->mnt_ns, ev->pid_ns);
      break;

    case EDR_PROBE_IO_URING_SETUP:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=io_uring_setup pid=%" PRIu32 " exit=%" PRId64
          " comm_hex=\"%s\" cgroup_id=%" PRIu64
          " mnt_ns=%" PRIu32 " pid_ns=%" PRIu32 "\n",
          ev->pid, (int64_t)ev->ret, comm_hex,
          (uint64_t)ev->cgroup_id, ev->mnt_ns, ev->pid_ns);
      break;

    case EDR_PROBE_MODULE_LOAD:
      edr_probe_encode_hex(ev->comm, ev->comm_len, comm_hex);
      n = snprintf(
          out, cap,
          "edr syscall=module_load pid=%" PRIu32 " comm_hex=\"%s\"\n",
          ev->pid, comm_hex);
      break;

    default:
      return -1;
  }

  if (n <= 0 || (size_t)n >= cap) {
    out[0] = '\0';
    return -1;
  }
  return n;
}

#endif
