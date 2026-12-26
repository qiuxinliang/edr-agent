#ifndef EDR_LINUX_EBPF_PROBE_SHARED_H
#define EDR_LINUX_EBPF_PROBE_SHARED_H

#if defined(__BPF__)
#include <linux/types.h>
typedef __u8 edr_probe_u8;
typedef __u16 edr_probe_u16;
typedef __u32 edr_probe_u32;
typedef __u64 edr_probe_u64;
typedef __s64 edr_probe_s64;
#else
#include <stdint.h>
typedef uint8_t edr_probe_u8;
typedef uint16_t edr_probe_u16;
typedef uint32_t edr_probe_u32;
typedef uint64_t edr_probe_u64;
typedef int64_t edr_probe_s64;
#endif

#define EDR_PROBE_ARGV_MAX 256u
#define EDR_PROBE_ACTOR_MAX 64u
#define EDR_PROBE_PARENT_MAX 16u
#define EDR_PROBE_SOCKADDR_MAX 28u
#define EDR_PROBE_NAME_MAX 64u
#define EDR_PROBE_COMM_MAX 16u
#define EDR_PROBE_PENDING_MAX 4096u
#define EDR_PROBE_ANCESTRY_MAX 128u

enum edr_probe_kind {
  EDR_PROBE_EXECVE = 1,
  EDR_PROBE_CONNECT = 2,
  EDR_PROBE_PTRACE = 3,
  EDR_PROBE_PROCESS_VM_WRITEV = 4,
  EDR_PROBE_PROCESS_VM_READV = 5,
  EDR_PROBE_MEMFD_CREATE = 6,
  EDR_PROBE_BPF = 7,
  EDR_PROBE_IO_URING_SETUP = 8,
  EDR_PROBE_MODULE_LOAD = 9
};

enum edr_probe_stat {
  EDR_PROBE_STAT_EMITTED = 0,
  EDR_PROBE_STAT_RING_FAILED = 1,
  EDR_PROBE_STAT_PENDING_FAILED = 2,
  EDR_PROBE_STAT_COUNT = 3
};

struct edr_probe_config {
  edr_probe_u32 ready;
  edr_probe_u32 check_only;
};

struct edr_probe_event {
  edr_probe_u32 kind;
  edr_probe_u32 pid;
  edr_probe_u32 ppid;
  edr_probe_u32 target_pid;
  edr_probe_s64 ret;
  edr_probe_u64 start_ns;
  edr_probe_u64 parent_start_ns;
  edr_probe_u64 cgroup_id;
  edr_probe_u32 mnt_ns;
  edr_probe_u32 pid_ns;
  edr_probe_u16 ancestry_depth;
  edr_probe_u8 ancestry_complete;
  edr_probe_u8 parent_len;
  edr_probe_u32 actor_len;
  edr_probe_u32 argv_len;
  edr_probe_u32 argv_captured;
  edr_probe_u32 sockaddr_len;
  edr_probe_u32 name_len;
  edr_probe_u32 comm_len;
  edr_probe_u8 parent[EDR_PROBE_PARENT_MAX];
  edr_probe_u8 actor[EDR_PROBE_ACTOR_MAX];
  edr_probe_u8 argv[EDR_PROBE_ARGV_MAX];
  edr_probe_u8 sockaddr[EDR_PROBE_SOCKADDR_MAX];
  edr_probe_u8 name[EDR_PROBE_NAME_MAX];
  edr_probe_u8 comm[EDR_PROBE_COMM_MAX];
};

#endif
