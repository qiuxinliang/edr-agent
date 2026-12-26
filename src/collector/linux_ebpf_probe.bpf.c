/* Native libbpf CO-RE core telemetry probe replacing runtime bpftrace.
 *
 * Emits fixed-size records over a BPF ring buffer for formatting into the
 * existing line-oriented FIFO protocol consumed by collector_linux.c.
 * Designed for BTF-enabled kernels (e.g. openEuler/Kylin 6.6 LTS, Ubuntu 22.04+)
 * without requiring bpftrace, LLVM, or kernel headers on the target host.
 */
#include "linux_ebpf_probe_shared.h"
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <linux/bpf.h>
enum { EDR_BPF_MAP_TYPE_RINGBUF = 27 };

#define CORE __attribute__((preserve_access_index))
#define EDR_BPF_PROG_LOAD 5

struct qstr {
  unsigned int len;
  const unsigned char *name;
} CORE;

struct dentry {
  struct qstr d_name;
} CORE;

struct path {
  struct dentry *dentry;
} CORE;

struct file {
  struct path f_path;
} CORE;

struct mm_struct {
  struct file *exe_file;
  unsigned long arg_start;
  unsigned long arg_end;
} CORE;

struct ns_common {
  unsigned int inum;
} CORE;

struct mnt_namespace {
  struct ns_common ns;
} CORE;

struct pid_namespace {
  struct ns_common ns;
} CORE;

struct nsproxy {
  struct mnt_namespace *mnt_ns;
  struct pid_namespace *pid_ns_for_children;
} CORE;

struct task_struct {
  int pid;
  int tgid;
  struct task_struct *real_parent;
  struct task_struct *group_leader;
  struct mm_struct *mm;
  struct nsproxy *nsproxy;
  char comm[EDR_PROBE_COMM_MAX];
  unsigned long long start_boottime;
} CORE;

struct task_struct___old {
  unsigned long long real_start_time;
} CORE;

struct edr_tp_sys_enter_args {
  unsigned long long common;
  int nr;
  unsigned int pad;
  unsigned long long arg0;
  unsigned long long arg1;
  unsigned long long arg2;
};

struct edr_tp_sys_exit_args {
  unsigned long long common;
  int nr;
  unsigned int pad;
  long long ret;
};

struct edr_sockaddr_pending {
  __u32 len;
  __u8 data[EDR_PROBE_SOCKADDR_MAX];
};

struct edr_memfd_pending {
  __u32 len;
  __u8 name[EDR_PROBE_NAME_MAX];
};

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct edr_probe_config);
} config SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, EDR_PROBE_STAT_COUNT);
  __type(key, __u32);
  __type(value, __u64);
} stats SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct edr_probe_event);
} scratch SEC(".maps");

struct {
  __uint(type, EDR_BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1024 * 1024);
} events SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_PROBE_PENDING_MAX);
  __type(key, __u32);
  __type(value, struct edr_sockaddr_pending);
} connect_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_PROBE_PENDING_MAX);
  __type(key, __u32);
  __type(value, __u32);
} writev_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_PROBE_PENDING_MAX);
  __type(key, __u32);
  __type(value, struct edr_memfd_pending);
} memfd_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_PROBE_PENDING_MAX);
  __type(key, __u32);
  __type(value, __u8);
} bpf_pending SEC(".maps");

struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_PROBE_PENDING_MAX);
  __type(key, __u32);
  __type(value, __u8);
} iouring_pending SEC(".maps");

static __always_inline void stat_inc(__u32 key) {
  __u64 *n = bpf_map_lookup_elem(&stats, &key);
  if (n)
    __sync_fetch_and_add(n, 1);
}

static __always_inline int probe_active(void) {
  __u32 zero = 0;
  struct edr_probe_config *cfg = bpf_map_lookup_elem(&config, &zero);
  return cfg && cfg->ready && !cfg->check_only;
}

static __always_inline struct edr_probe_event *alloc_scratch(__u32 kind) {
  __u32 zero = 0;
  struct edr_probe_event *ev = bpf_map_lookup_elem(&scratch, &zero);
  if (!ev)
    return NULL;
  __builtin_memset(ev, 0, sizeof(*ev));
  ev->kind = kind;
  ev->pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
  return ev;
}

static __always_inline void emit_event(struct edr_probe_event *ev) {
  if (bpf_ringbuf_output(&events, ev, sizeof(*ev), 0))
    stat_inc(EDR_PROBE_STAT_RING_FAILED);
  else
    stat_inc(EDR_PROBE_STAT_EMITTED);
}

static __always_inline __u64 task_start_time_ns(struct task_struct *t) {
  __u64 val = 0;
  if (!t)
    return 0;
  if (bpf_core_field_exists(((struct task_struct *)0)->start_boottime)) {
    (void)BPF_CORE_READ_INTO(&val, t, start_boottime);
  } else {
    struct task_struct___old *old = (struct task_struct___old *)t;
    (void)BPF_CORE_READ_INTO(&val, old, real_start_time);
  }
  return val;
}

static __always_inline void read_task_ns(struct task_struct *t, struct edr_probe_event *ev) {
  ev->cgroup_id = bpf_get_current_cgroup_id();
  struct nsproxy *ns = BPF_CORE_READ(t, nsproxy);
  if (!ns)
    return;
  ev->mnt_ns = BPF_CORE_READ(ns, mnt_ns, ns.inum);
  ev->pid_ns = BPF_CORE_READ(ns, pid_ns_for_children, ns.inum);
}

static __always_inline void read_task_comm(struct task_struct *t, struct edr_probe_event *ev) {
  long n = BPF_CORE_READ_STR_INTO(&ev->comm, t, comm);
  if (n > 0 && n <= (long)EDR_PROBE_COMM_MAX) {
    ev->comm_len = (__u32)n;
  } else {
    ev->comm_len = 0;
  }
}

static __always_inline void read_exe_basename(struct task_struct *t, __u32 *len_out,
                                              __u8 *dst, __u32 dst_cap) {
  *len_out = 0;
  struct dentry *de = BPF_CORE_READ(t, mm, exe_file, f_path.dentry);
  if (!de)
    return;
  unsigned int len = 0;
  const unsigned char *name = NULL;
  if (BPF_CORE_READ_INTO(&len, de, d_name.len) ||
      BPF_CORE_READ_INTO(&name, de, d_name.name) || !name)
    return;
  *len_out = len;
  if (len == 0 || len >= dst_cap)
    return;
  __u32 copy_len = len;
  asm volatile("" : "+r"(copy_len));
  copy_len &= (dst_cap - 1u);
  if (copy_len == 0 || copy_len >= dst_cap)
    return;
  if (bpf_probe_read_kernel(dst, copy_len, name))
    *len_out = 0;
}

SEC("tracepoint/sched/sched_process_exec")
int tp_exec(void *ctx) {
  (void)ctx;
  if (!probe_active())
    return 0;
  struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_EXECVE);
  if (!ev)
    return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  struct task_struct *leader = BPF_CORE_READ(t, group_leader);
  struct task_struct *real_parent = BPF_CORE_READ(t, real_parent);
  struct task_struct *parent = real_parent ? BPF_CORE_READ(real_parent, group_leader) : NULL;

  if (parent) {
    int ptgid = 0;
    (void)BPF_CORE_READ_INTO(&ptgid, parent, tgid);
    ev->ppid = ptgid > 0 ? (__u32)ptgid : 0;
    ev->parent_start_ns = task_start_time_ns(parent);
    __u32 plen = 0;
    read_exe_basename(parent, &plen, ev->parent, EDR_PROBE_PARENT_MAX);
    ev->parent_len = (plen > 0 && plen < EDR_PROBE_PARENT_MAX) ? (__u8)plen : 0;
  }

  ev->start_ns = task_start_time_ns(leader ? leader : t);
  read_task_ns(t, ev);

  struct task_struct *ancestor = leader ? leader : t;
  __u16 depth = 0;
  __u64 cur_start = task_start_time_ns(ancestor);
  int cur_tgid = 0;
  (void)BPF_CORE_READ_INTO(&cur_tgid, ancestor, tgid);
  for (__u32 i = 0; i < EDR_PROBE_ANCESTRY_MAX; i++) {
    asm volatile("" : "+r"(i));
    if (cur_tgid <= 1)
      break;
    struct task_struct *rp = BPF_CORE_READ(ancestor, real_parent);
    struct task_struct *next = rp ? BPF_CORE_READ(rp, group_leader) : NULL;
    if (!next || next == ancestor)
      break;
    int next_tgid = 0;
    (void)BPF_CORE_READ_INTO(&next_tgid, next, tgid);
    if (next_tgid <= 0)
      break;
    __u64 next_start = task_start_time_ns(next);
    if (next_start >= cur_start)
      break;
    depth++;
    ancestor = next;
    cur_tgid = next_tgid;
    cur_start = next_start;
  }
  ev->ancestry_depth = depth;
  ev->ancestry_complete = cur_tgid == 1 ? 1 : 0;

  read_exe_basename(t, &ev->actor_len, ev->actor, EDR_PROBE_ACTOR_MAX);

  unsigned long arg_start = 0, arg_end = 0;
  struct mm_struct *mm = BPF_CORE_READ(t, mm);
  if (mm && !BPF_CORE_READ_INTO(&arg_start, mm, arg_start) &&
      !BPF_CORE_READ_INTO(&arg_end, mm, arg_end) && arg_end > arg_start) {
    unsigned long total = arg_end - arg_start;
    ev->argv_len = total > 0xffffffffUL ? 0xffffffffU : (__u32)total;
    __u32 capture = total > EDR_PROBE_ARGV_MAX ? EDR_PROBE_ARGV_MAX : (__u32)total;
    if (capture > 0 && capture <= EDR_PROBE_ARGV_MAX) {
      asm volatile("" : "+r"(capture));
      if (capture > EDR_PROBE_ARGV_MAX)
        capture = EDR_PROBE_ARGV_MAX;
      if (capture > 0 && !bpf_probe_read_user(ev->argv, capture, (const void *)arg_start))
        ev->argv_captured = capture;
    }
  }

  emit_event(ev);
  return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_exit(void *ctx) {
  (void)ctx;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  bpf_map_delete_elem(&connect_pending, &tid);
  bpf_map_delete_elem(&writev_pending, &tid);
  bpf_map_delete_elem(&memfd_pending, &tid);
  bpf_map_delete_elem(&bpf_pending, &tid);
  bpf_map_delete_elem(&iouring_pending, &tid);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_enter_connect(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active())
    return 0;
  unsigned long long addrlen = ctx->arg2;
  if (addrlen < 2 || addrlen > 128)
    return 0;
  __u32 copy_len = addrlen > EDR_PROBE_SOCKADDR_MAX ? EDR_PROBE_SOCKADDR_MAX : (__u32)addrlen;
  asm volatile("" : "+r"(copy_len));
  if (copy_len < 2 || copy_len > EDR_PROBE_SOCKADDR_MAX)
    return 0;
  struct edr_sockaddr_pending pend = {0};
  pend.len = copy_len;
  if (bpf_probe_read_user(pend.data, copy_len, (const void *)ctx->arg1))
    return 0;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  if (bpf_map_update_elem(&connect_pending, &tid, &pend, BPF_ANY))
    stat_inc(EDR_PROBE_STAT_PENDING_FAILED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_connect")
int tp_exit_connect(struct edr_tp_sys_exit_args *ctx) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  struct edr_sockaddr_pending *pend = bpf_map_lookup_elem(&connect_pending, &tid);
  if (!pend)
    return 0;
  if (probe_active()) {
    struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_CONNECT);
    if (ev) {
      struct task_struct *t = (struct task_struct *)bpf_get_current_task();
      ev->ret = ctx->ret;
      ev->sockaddr_len = pend->len <= EDR_PROBE_SOCKADDR_MAX ? pend->len : EDR_PROBE_SOCKADDR_MAX;
      __builtin_memcpy(ev->sockaddr, pend->data, EDR_PROBE_SOCKADDR_MAX);
      read_exe_basename(t, &ev->actor_len, ev->actor, EDR_PROBE_ACTOR_MAX);
      emit_event(ev);
    }
  }
  bpf_map_delete_elem(&connect_pending, &tid);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_enter_ptrace(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active())
    return 0;
  struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_PTRACE);
  if (!ev)
    return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  ev->target_pid = (__u32)ctx->arg1;
  read_task_comm(t, ev);
  emit_event(ev);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_process_vm_writev")
int tp_enter_writev(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active())
    return 0;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u32 target = (__u32)ctx->arg0;
  if (bpf_map_update_elem(&writev_pending, &tid, &target, BPF_ANY))
    stat_inc(EDR_PROBE_STAT_PENDING_FAILED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_process_vm_writev")
int tp_exit_writev(struct edr_tp_sys_exit_args *ctx) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u32 *target = bpf_map_lookup_elem(&writev_pending, &tid);
  if (!target)
    return 0;
  if (probe_active()) {
    struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_PROCESS_VM_WRITEV);
    if (ev) {
      struct task_struct *t = (struct task_struct *)bpf_get_current_task();
      ev->target_pid = *target;
      ev->ret = ctx->ret;
      read_task_comm(t, ev);
      emit_event(ev);
    }
  }
  bpf_map_delete_elem(&writev_pending, &tid);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_process_vm_readv")
int tp_enter_readv(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active())
    return 0;
  struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_PROCESS_VM_READV);
  if (!ev)
    return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  ev->target_pid = (__u32)ctx->arg0;
  read_task_comm(t, ev);
  emit_event(ev);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_enter_memfd(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active())
    return 0;
  struct edr_memfd_pending pend = {0};
  long n = bpf_probe_read_user_str(pend.name, sizeof(pend.name), (const void *)ctx->arg0);
  if (n > 0)
    pend.len = (__u32)n;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  if (bpf_map_update_elem(&memfd_pending, &tid, &pend, BPF_ANY))
    stat_inc(EDR_PROBE_STAT_PENDING_FAILED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_memfd_create")
int tp_exit_memfd(struct edr_tp_sys_exit_args *ctx) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  struct edr_memfd_pending *pend = bpf_map_lookup_elem(&memfd_pending, &tid);
  if (!pend)
    return 0;
  if (probe_active()) {
    struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_MEMFD_CREATE);
    if (ev) {
      struct task_struct *t = (struct task_struct *)bpf_get_current_task();
      ev->ret = ctx->ret;
      ev->name_len = pend->len <= EDR_PROBE_NAME_MAX ? pend->len : EDR_PROBE_NAME_MAX;
      __builtin_memcpy(ev->name, pend->name, EDR_PROBE_NAME_MAX);
      read_task_comm(t, ev);
      emit_event(ev);
    }
  }
  bpf_map_delete_elem(&memfd_pending, &tid);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_bpf")
int tp_enter_bpf(struct edr_tp_sys_enter_args *ctx) {
  if (!probe_active() || ctx->arg0 != EDR_BPF_PROG_LOAD)
    return 0;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u8 one = 1;
  if (bpf_map_update_elem(&bpf_pending, &tid, &one, BPF_ANY))
    stat_inc(EDR_PROBE_STAT_PENDING_FAILED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_bpf")
int tp_exit_bpf(struct edr_tp_sys_exit_args *ctx) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u8 *flag = bpf_map_lookup_elem(&bpf_pending, &tid);
  if (!flag)
    return 0;
  if (probe_active()) {
    struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_BPF);
    if (ev) {
      struct task_struct *t = (struct task_struct *)bpf_get_current_task();
      ev->ret = ctx->ret;
      read_task_comm(t, ev);
      read_task_ns(t, ev);
      emit_event(ev);
    }
  }
  bpf_map_delete_elem(&bpf_pending, &tid);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_io_uring_setup")
int tp_enter_iouring(struct edr_tp_sys_enter_args *ctx) {
  (void)ctx;
  if (!probe_active())
    return 0;
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u8 one = 1;
  if (bpf_map_update_elem(&iouring_pending, &tid, &one, BPF_ANY))
    stat_inc(EDR_PROBE_STAT_PENDING_FAILED);
  return 0;
}

SEC("tracepoint/syscalls/sys_exit_io_uring_setup")
int tp_exit_iouring(struct edr_tp_sys_exit_args *ctx) {
  __u32 tid = (__u32)bpf_get_current_pid_tgid();
  __u8 *flag = bpf_map_lookup_elem(&iouring_pending, &tid);
  if (!flag)
    return 0;
  if (probe_active()) {
    struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_IO_URING_SETUP);
    if (ev) {
      struct task_struct *t = (struct task_struct *)bpf_get_current_task();
      ev->ret = ctx->ret;
      read_task_comm(t, ev);
      read_task_ns(t, ev);
      emit_event(ev);
    }
  }
  bpf_map_delete_elem(&iouring_pending, &tid);
  return 0;
}

static __always_inline int emit_module_load(void) {
  if (!probe_active())
    return 0;
  struct edr_probe_event *ev = alloc_scratch(EDR_PROBE_MODULE_LOAD);
  if (!ev)
    return 0;
  struct task_struct *t = (struct task_struct *)bpf_get_current_task();
  read_task_comm(t, ev);
  emit_event(ev);
  return 0;
}

SEC("tracepoint/syscalls/sys_enter_init_module")
int tp_enter_init_module(void *ctx) {
  (void)ctx;
  return emit_module_load();
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int tp_enter_finit_module(void *ctx) {
  (void)ctx;
  return emit_module_load();
}

SEC("tracepoint/syscalls/sys_enter_delete_module")
int tp_enter_delete_module(void *ctx) {
  (void)ctx;
  return emit_module_load();
}

char LICENSE[] SEC("license") = "GPL";
