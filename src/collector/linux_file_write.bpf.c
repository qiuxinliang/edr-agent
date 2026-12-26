/* Native successful-write evidence, tested against Ubuntu ARM64 5.15/6.8.
 *
 * The loader anchors /proc/1 root and namespace identities. A private mount
 * namespace is eligible only when its root is the identical host dentry, its
 * active PID namespace and user namespace are the host namespaces, and both
 * roots independently pass mount-cover checks. A file must be on that same root mount: submounts, chroots,
 * and covered dentries are intentionally unsupported. Full absolute paths are
 * reconstructed from at most 16 dentries; rename_lock, mount_lock, fs seqcount,
 * and each dentry seqcount must remain unchanged and even across the write.
 * A successful VFS return is paired inside one target syscall generation.
 *
 * Private symbol addresses and seqlock offsets are resolved/validated from the
 * running kernel by the loader. No fixed layout offsets or best-effort paths.
 */
#include "linux_file_write_shared.h"
#include <asm/unistd.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>
enum { EDR_BPF_MAP_TYPE_RINGBUF = 27 };
#ifndef __NR_pwritev2
#if defined(__TARGET_ARCH_x86)
#define __NR_pwritev2 328
#elif defined(__TARGET_ARCH_arm64)
#define __NR_pwritev2 287
#endif
#endif
#ifndef EDR_WRITER_PENDING_MAX
#define EDR_WRITER_PENDING_MAX 4096
#endif
#ifndef EDR_WRITER_CALLS_MAX
#define EDR_WRITER_CALLS_MAX 4096
#endif
#define CORE __attribute__((preserve_access_index))
struct qstr {
  unsigned len;
  const unsigned char *name;
} CORE;
struct seqcount {
  unsigned sequence;
} CORE;
struct seqcount_spinlock {
  struct seqcount seqcount;
} CORE;
struct hlist_bl_node {
  void *next;
  void *pprev;
} CORE;
struct super_block {
  unsigned s_dev;
} CORE;
struct inode {
  unsigned short i_mode;
  unsigned long i_ino;
  struct super_block *i_sb;
} CORE;
struct dentry {
  unsigned int d_flags;
  struct qstr d_name;
  struct dentry *d_parent;
  struct seqcount_spinlock d_seq;
  struct hlist_bl_node d_hash;
  struct inode *d_inode;
} CORE;
struct path {
  void *mnt;
  struct dentry *dentry;
} CORE;
struct file {
  struct path f_path;
  struct inode *f_inode;
} CORE;
struct mm_struct {
  struct file *exe_file;
} CORE;
struct fs_struct {
  struct path root;
  struct seqcount_spinlock seq;
} CORE;
struct ns_common {
  unsigned int inum;
} CORE;
struct mount;
struct mnt_namespace {
  struct ns_common ns;
  struct mount *root;
} CORE;
struct pid { unsigned int level; } CORE;
struct pid_namespace { struct task_struct *child_reaper; } CORE;
struct cred { void *user_ns; } CORE;
struct nsproxy {
  struct mnt_namespace *mnt_ns;
  struct pid_namespace *pid_ns_for_children;
} CORE;
struct vfsmount {
  struct dentry *mnt_root;
  struct super_block *mnt_sb;
} CORE;
struct list_head {
  struct list_head *next;
  struct list_head *prev;
} CORE;
struct mount {
  struct vfsmount mnt;
  struct mount *mnt_parent;
  struct dentry *mnt_mountpoint;
  struct list_head mnt_mounts;
  struct list_head mnt_child;
  struct mnt_namespace *mnt_ns;
  int mnt_id;
} CORE;
struct task_struct {
  int pid, tgid;
  struct pid *thread_pid;
  const struct cred *cred;
  struct mm_struct *mm;
  struct fs_struct *fs;
  struct nsproxy *nsproxy;
  struct task_struct *group_leader;
  unsigned long long start_boottime;
} CORE;
struct pending {
  struct event event;
  __u64 file, inode, exe, root_mnt, root_dentry, namespace, since;
  __u64 dentries[16];
  __u32 sequences[16];
  __u64 host_task, host_fs, writer_fs;
  __u32 host_fs_seq;
  __u64 generation;
  __u32 rename_seq, mount_seq, fs_seq, root_seq, count, ready, depth, reason;
  char reverse[256], component[256];
};
const struct pending initial = {};
/* Stats are known counters, never synthesized readiness. */
struct call {
  __u64 generation;
  __u32 active;
  __u32 reserved;
};
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_WRITER_CALLS_MAX);
  __type(key, __u32);
  __type(value, struct call);
} calls SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, STAT_COUNT);
  __type(key, __u32);
  __type(value, __u64);
} stats SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, EDR_WRITER_SCOPES_MAX);
  __type(key, __u32);
  __type(value, struct scope);
} scopes SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} generation SEC(".maps");
static __always_inline int scoped(struct event *e, __u32 count) {
  if (!count || count > EDR_WRITER_SCOPES_MAX)
    return 0;
  for (__u64 i = 0; i < EDR_WRITER_SCOPES_MAX; i++) {
    if (i >= count)
      break;
    __u32 key = i;
    struct scope *s = bpf_map_lookup_elem(&scopes, &key);
    if (!s || !s->length || s->length >= 255 || s->path[0] != '/')
      continue;
    int equal = 1;
    for (__u64 j = 0; j < 255; j++) {
      asm volatile("" : "+r"(j));
      if (j >= s->length)
        break;
      if (e->path[j & 255] != s->path[j & 255]) {
        equal = 0;
        break;
      }
    }
    if (equal && e->path[s->length & 255] == '/')
      return 1;
  }
  return 0;
}
static __always_inline void count(__u32 reason) {
  __u64 *n = bpf_map_lookup_elem(&stats, &reason);
  if (n)
    __sync_fetch_and_add(n, 1);
}
static __always_inline int uncovered(struct dentry *d) {
  __u32 flags;
  if (BPF_CORE_READ_INTO(&flags, d, d_flags))
    return 0; /* DCACHE_MOUNTED: 5.15 dcache.h 0x00010000; 6.8 BIT(16). */
  return !(flags & 0x00010000);
}

/* Per-CPU construction avoids occupying pending slots for pipes or proven
 * out-of-scope writes. BPF execution is nonpreemptible; the probe uses only
 * read/map helpers and cannot recursively enter VFS from this scratch use. */
struct {
  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct pending);
} scratch SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_HASH);
  __uint(max_entries, EDR_WRITER_PENDING_MAX);
  __type(key, __u32);
  __type(value, struct pending);
} writes SEC(".maps");
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, struct control);
} config SEC(".maps");
struct {
  __uint(type, EDR_BPF_MAP_TYPE_RINGBUF);
  __uint(max_entries, 1024 * 1024);
} events SEC(".maps");
static __always_inline __u32 global_seq(__u64 address, __u32 offset) {
  __u32 v = 1;
  if (!address || offset > 128 ||
      bpf_probe_read_kernel(&v, 4, (void *)(address + offset)))
    return 1;
  return v;
}
static __always_inline __u32 fs_seq(struct task_struct *t) {
  __u32 v = 1;
  if (BPF_CORE_READ_INTO(&v, t, fs, seq.seqcount.sequence))
    return 1;
  return v;
}
static __always_inline __u32 dseq(struct dentry *d) {
  __u32 v = 1;
  if (BPF_CORE_READ_INTO(&v, d, d_seq.seqcount.sequence))
    return 1;
  return v;
}
static __always_inline int host_bound(struct task_struct *t, struct control *c) {
  struct vfsmount *rm = BPF_CORE_READ(t, fs, root.mnt);
  if (!rm)
    return 0;
  struct mount *m = (void *)((char *)rm - __builtin_preserve_field_info(
                                              ((struct mount *)0)->mnt,
                                              BPF_FIELD_BYTE_OFFSET));
  int id = 0;
  if (BPF_CORE_READ_INTO(&id, m, mnt_id) || id <= 0 || id != c->mnt_id)
    return 0;
  struct inode *ri = BPF_CORE_READ(t, fs, root.dentry, d_inode);
  if (!ri)
    return 0;
  return c->ns_inum && c->root_dev && c->root_ino &&
         BPF_CORE_READ(t, nsproxy, mnt_ns, ns.inum) == c->ns_inum &&
         BPF_CORE_READ(ri, i_ino) == c->root_ino &&
         BPF_CORE_READ(ri, i_sb, s_dev) == c->root_dev;
}
/* DCACHE_MOUNTED is shared across mount namespaces. Only the already
 * authenticated root may need an exact check in its own mount tree. All other
 * marked dentries remain rejected. Child-list mutation is protected by the
 * real mount_lock sequence sampled before/after construction and write.
 * This lookup runs only after the full path has matched a configured scope.
 */
/* Each ancestor attachment must occupy its parent's root dentry exclusively.
 * No non-root attachment is inferred from matching inode or namespace. */
__noinline int root_attachment(__u64 root_address, __u64 parent_address,
                               __u64 namespace_address) {
  struct mount *root = (void *)root_address;
  struct mount *ns_root = (void *)parent_address;
  struct mnt_namespace *ns = (void *)namespace_address;
  struct mount *parent = NULL;
  struct mnt_namespace *owner = NULL;
  struct dentry *point = NULL;
  struct dentry *parent_root = NULL;
  if (!ns_root || BPF_CORE_READ_INTO(&parent, root, mnt_parent) ||
      parent != ns_root ||
      BPF_CORE_READ_INTO(&owner, ns_root, mnt_ns) || owner != ns ||
      BPF_CORE_READ_INTO(&point, root, mnt_mountpoint) || !point ||
      BPF_CORE_READ_INTO(&parent_root, ns_root, mnt.mnt_root) ||
      point != parent_root) {
    count(ROOT_QUERY_FAILED);
    return 0;
  }
  struct list_head *head = __builtin_preserve_access_index(&ns_root->mnt_mounts);
  struct list_head *node = NULL;
  if (BPF_CORE_READ_INTO(&node, ns_root, mnt_mounts.next) || !node) {
    count(ROOT_QUERY_FAILED);
    return 0;
  }
  __u32 found = 0;
  for (__u64 i = 0; i < 128; i++) {
    asm volatile("" : "+r"(i));
    if (node == head) {
      if (found == 1)
        return 1;
      count(ROOT_QUERY_FAILED);
      return 0;
    }
    struct mount *child = (void *)((char *)node - __builtin_preserve_field_info(
        ((struct mount *)0)->mnt_child, BPF_FIELD_BYTE_OFFSET));
    struct dentry *child_point = NULL;
    struct mnt_namespace *child_owner = NULL;
    struct mount *child_parent = NULL;
    if (BPF_CORE_READ_INTO(&child_point, child, mnt_mountpoint) || !child_point ||
        BPF_CORE_READ_INTO(&child_owner, child, mnt_ns) || child_owner != ns ||
        BPF_CORE_READ_INTO(&child_parent, child, mnt_parent) ||
        child_parent != ns_root) {
      count(ROOT_QUERY_FAILED);
      return 0;
    }
    if (child_point == point) {
      if (child != root || found) {
        count(ROOT_COVERED);
        return 0;
      }
      found = 1;
    }
    if (BPF_CORE_READ_INTO(&node, node, next) || !node) {
      count(ROOT_QUERY_FAILED);
      return 0;
    }
  }
  if (node == head && found == 1)
    return 1;
  count(ROOT_QUERY_LIMIT);
  return 0;
}

/* A bounded linear chain supports stacked root mounts without multiplying
 * verifier paths. The global mount sequence protects all list/parent reads. */
static __always_inline int visible_root_chain(__u64 root_address, __u64 ns_root_address,
                                 __u64 namespace_address) {
  struct mount *current = (void *)root_address;
  struct mount *ns_root = (void *)ns_root_address;
  struct mnt_namespace *ns = (void *)namespace_address;
  if (!current || !ns_root || !ns)
    return 0;
  for (__u64 depth = 0; depth < 8; depth++) {
    asm volatile("" : "+r"(depth));
    struct mount *parent = NULL;
    struct mnt_namespace *owner = NULL;
    if (BPF_CORE_READ_INTO(&owner, current, mnt_ns) || owner != ns ||
        BPF_CORE_READ_INTO(&parent, current, mnt_parent) || !parent)
      return 0;
    if (current == ns_root)
      return parent == current;
    if (parent == current ||
        !root_attachment((__u64)current, (__u64)parent, namespace_address))
      return 0;
    current = parent;
  }
  count(ROOT_QUERY_LIMIT);
  return 0;
}

__noinline int root_uncovered(__u64 root_mnt, __u64 root_dentry, __u64 namespace) {
  struct dentry *d = (void *)root_dentry;
  __u32 flags;
  if (BPF_CORE_READ_INTO(&flags, d, d_flags)) {
    count(ROOT_QUERY_FAILED);
    return 0;
  }
  struct vfsmount *vf = (void *)root_mnt;
  struct mount *root = (void *)((char *)vf - __builtin_preserve_field_info(
                                                 ((struct mount *)0)->mnt,
                                                 BPF_FIELD_BYTE_OFFSET));
  struct mnt_namespace *ns = (void *)namespace;
  struct mount *ns_root = NULL;
  struct mnt_namespace *owner = NULL;
  struct dentry *mount_root = NULL;
  if (BPF_CORE_READ_INTO(&ns_root, ns, root) || !ns_root ||
      BPF_CORE_READ_INTO(&owner, root, mnt_ns) || owner != ns ||
      BPF_CORE_READ_INTO(&mount_root, vf, mnt_root) || mount_root != d) {
    count(ROOT_QUERY_FAILED);
    return 0;
  }
  if (ns_root != root && !visible_root_chain((__u64)root, (__u64)ns_root, (__u64)ns))
    return 0;
  if (!(flags & 0x00010000))
    return 1;
  struct list_head *head = __builtin_preserve_access_index(&root->mnt_mounts);
  struct list_head *node = NULL;
  if (BPF_CORE_READ_INTO(&node, root, mnt_mounts.next) || !node) {
    count(ROOT_QUERY_FAILED);
    return 0;
  }
  for (__u64 i = 0; i < 128; i++) {
    asm volatile("" : "+r"(i));
    if (node == head)
      return 1;
    struct mount *child =
        (void *)((char *)node -
                 __builtin_preserve_field_info(((struct mount *)0)->mnt_child,
                                               BPF_FIELD_BYTE_OFFSET));
    struct dentry *point = NULL;
    struct mnt_namespace *child_ns = NULL;
    if (BPF_CORE_READ_INTO(&point, child, mnt_mountpoint) || !point ||
        BPF_CORE_READ_INTO(&child_ns, child, mnt_ns) || child_ns != ns) {
      count(ROOT_QUERY_FAILED);
      return 0;
    }
    if (point == d) {
      count(ROOT_COVERED);
      return 0;
    }
    if (BPF_CORE_READ_INTO(&node, node, next) || !node) {
      count(ROOT_QUERY_FAILED);
      return 0;
    }
  }
  if (node == head)
    return 1;
  count(ROOT_QUERY_LIMIT);
  return 0;
}

/* The children namespace supplies only a candidate. Global PID identities,
 * the loader's anchored PID1 contract and the task's active PID level prove it. */
static __always_inline struct task_struct *host_task_impl(struct task_struct *t,
                                                     struct control *c) {
  struct pid *active = BPF_CORE_READ(t, thread_pid);
  unsigned int level = ~0U;
  if (!active || BPF_CORE_READ_INTO(&level, active, level) || level != 0)
    return NULL;
  struct task_struct *h = BPF_CORE_READ(t, nsproxy, pid_ns_for_children, child_reaper);
  if (!h || BPF_CORE_READ(h, pid) != 1 || BPF_CORE_READ(h, tgid) != 1 ||
      !host_bound(h, c))
    return NULL;
  active = BPF_CORE_READ(h, thread_pid);
  level = ~0U;
  if (!active || BPF_CORE_READ_INTO(&level, active, level) || level != 0)
    return NULL;
  return h;
}
/* Scalar arguments allow independent verifier proof without sharing caller
 * pointer state. Kernel addresses are read only through probe-read helpers. */
__noinline __u64 host_task_address(__u64 task_address) {
  __u32 zero = 0;
  struct control *c = bpf_map_lookup_elem(&config, &zero);
  if (!c || !c->ready)
    return 0;
  return (__u64)host_task_impl((struct task_struct *)task_address, c);
}
static __always_inline struct task_struct *host_task(struct task_struct *t,
                                                     struct control *c) {
  (void)c;
  return (struct task_struct *)host_task_address((__u64)t);
}
__noinline int identity_bound(__u64 writer_address, __u64 host_address) {
  struct task_struct *writer = (void *)writer_address;
  struct task_struct *host = (void *)host_address;
  if (!writer || !host)
    return 0;
  void *user = BPF_CORE_READ(writer, cred, user_ns);
  struct dentry *root = BPF_CORE_READ(writer, fs, root.dentry);
  return user && root && user == BPF_CORE_READ(host, cred, user_ns) &&
         root == BPF_CORE_READ(host, fs, root.dentry);
}
static __always_inline int bound(struct task_struct *t, struct control *c,
                                 struct task_struct *h) {
  (void)c;
  return identity_bound((__u64)t, (__u64)h);
}
__noinline int roots_uncovered_address(__u64 writer_address, __u64 host_address) {
  struct task_struct *t = (void *)writer_address;
  struct task_struct *h = (void *)host_address;
  struct dentry *d = BPF_CORE_READ(t, fs, root.dentry);
  if (!h || !d || d != BPF_CORE_READ(h, fs, root.dentry))
    return 0;
  __u64 writer_mount = (__u64)BPF_CORE_READ(t, fs, root.mnt);
  __u64 host_mount = (__u64)BPF_CORE_READ(h, fs, root.mnt);
  __u64 writer_namespace = (__u64)BPF_CORE_READ(t, nsproxy, mnt_ns);
  __u64 host_namespace = (__u64)BPF_CORE_READ(h, nsproxy, mnt_ns);
  if (!writer_namespace || !host_namespace)
    return 0;
  if (writer_mount == host_mount && writer_namespace == host_namespace)
    return root_uncovered(writer_mount, (__u64)d, writer_namespace);
  return root_uncovered(writer_mount, (__u64)d, writer_namespace) &&
         root_uncovered(host_mount, (__u64)d, host_namespace);
}

static __always_inline int roots_uncovered(struct task_struct *t,
                                           struct task_struct *h) {
  return roots_uncovered_address((__u64)t, (__u64)h);
}

static __always_inline void enter(struct file *f, __u32 op) {
  __u64 ids = bpf_get_current_pid_tgid();
  __u32 tid = ids, z = 0;
  struct control *c = bpf_map_lookup_elem(&config, &z);
  if (!c || !c->ready || c->check_only)
    return;
  struct call *call = bpf_map_lookup_elem(&calls, &tid);
  if (!call || !call->active)
    return;
  struct pending *old = bpf_map_lookup_elem(&writes, &tid);
  if (old) {
    old->ready = 0;
    if (old->depth < 8)
      old->depth++;
    return;
  }
  if (bpf_map_update_elem(&scratch, &z, &initial, BPF_ANY)) {
    count(PENDING_FAILED);
    return;
  }
  struct pending *p = bpf_map_lookup_elem(&scratch, &z);
  if (!p)
    return;
  p->depth = 1;
  p->file = (__u64)f;
  p->since = bpf_ktime_get_boot_ns();
  p->event.operation = op;
  p->generation = call->generation;
  p->reason = 0;
  struct inode *i = BPF_CORE_READ(f, f_inode);
  if (!i || (BPF_CORE_READ(i, i_mode) & 0170000) != 0100000)
    return;
  struct task_struct *t = (void *)bpf_get_current_task();
  p->rename_seq = global_seq(c->rename_addr, c->sequence_offset);
  p->mount_seq = global_seq(c->mount_addr, c->sequence_offset);
  p->writer_fs = (__u64)BPF_CORE_READ(t, fs);
  p->fs_seq = fs_seq(t);
  struct task_struct *host = host_task(t, c);
  if (!host)
    return;
  p->host_task = (__u64)host;
  p->host_fs = (__u64)BPF_CORE_READ(host, fs);
  p->host_fs_seq = fs_seq(host);
  p->root_mnt = (__u64)BPF_CORE_READ(t, fs, root.mnt);
  p->root_dentry = (__u64)BPF_CORE_READ(t, fs, root.dentry);
  p->namespace = (__u64)BPF_CORE_READ(t, nsproxy, mnt_ns);
  if (!bound(t, c, host) || (__u64)BPF_CORE_READ(f, f_path.mnt) != p->root_mnt)
    return;
  p->reason = UNCLASSIFIED;
  p->root_seq = dseq((void *)p->root_dentry);
  if ((p->rename_seq | p->mount_seq | p->fs_seq | p->host_fs_seq | p->root_seq) & 1 ||
      !bound(t, c, host) || (__u64)BPF_CORE_READ(f, f_path.mnt) != p->root_mnt)
    goto persist;

  struct file *exe = BPF_CORE_READ(t, mm, exe_file);
  if (!exe)
    goto persist;
  unsigned elen = BPF_CORE_READ(exe, f_path.dentry, d_name.len);
  if (!elen || elen >= 64 ||
      bpf_probe_read_kernel_str(
          p->event.exe, 64, BPF_CORE_READ(exe, f_path.dentry, d_name.name)) !=
          elen + 1)
    goto persist;
  struct dentry *d = BPF_CORE_READ(f, f_path.dentry);
  if (!d || !BPF_CORE_READ(d, d_hash.pprev) || BPF_CORE_READ(d, d_inode) != i)
    goto persist;
  p->reason = UNCLASSIFIED;
  __u32 pos = 255;
  p->reverse[255] = 0;
  int complete = 0;
#pragma unroll
  for (int n = 0; n < 16; n++) {
    if ((__u64)d == p->root_dentry) {
      complete = 1;
      break;
    }
    if (!uncovered(d))
      goto persist;
    __u32 seq = dseq(d);
    if (seq & 1)
      goto persist;
    unsigned len = BPF_CORE_READ(d, d_name.len);
    const unsigned char *name = BPF_CORE_READ(d, d_name.name);
    struct dentry *parent = BPF_CORE_READ(d, d_parent);
    if (!len || len > 254 || len + 1 > pos || !name || !parent || parent == d)
      goto persist;
    pos -= len;
    if (bpf_probe_read_kernel_str(p->component, 256, name) != len + 1)
      goto persist;
    for (unsigned j = 0; j < 255; j++) {
      if (j >= len)
        break;
      p->reverse[(pos + j) & 255] = p->component[j & 255];
    }
    pos--;
    p->reverse[pos & 255] = '/';
    if (dseq(d) != seq)
      goto persist;
    p->dentries[n] = (__u64)d;
    p->sequences[n] = seq;
    p->count = n + 1;
    d = parent;
  }
  if ((__u64)d == p->root_dentry)
    complete = 1;
  if (!complete || pos >= 255)
    goto persist;
  __u64 length = 256 - (__u64)pos;
  asm volatile("" : "+r"(length));
  if (length < 2 || length > 256)
    goto persist;
  /* Preserve the verifier-visible bound after compiler CFG merging.
   * This cannot change the length already proven to be in [2, 256]. */
  asm volatile("%0 &= 511" : "+r"(length));
  if (bpf_probe_read_kernel(p->event.path, length, &p->reverse[pos]))
    goto persist;
  p->event.path_len = length;
  if (!scoped(&p->event, c->scope_count))
    return;
  if (!roots_uncovered(t, host))
    goto persist;
  p->reason = GUARD_DROP;
  if (global_seq(c->rename_addr, c->sequence_offset) != p->rename_seq ||
      global_seq(c->mount_addr, c->sequence_offset) != p->mount_seq ||
      fs_seq(t) != p->fs_seq || !bound(t, c, host))
    goto persist;
  p->event.pid = ids >> 32;
  p->event.tid = tid;
  p->event.start_ns = BPF_CORE_READ(t, group_leader, start_boottime);
  p->event.task_start_ns = BPF_CORE_READ(t, start_boottime);
  if (!p->event.start_ns || !p->event.task_start_ns)
    goto persist;
  p->event.inode = BPF_CORE_READ(i, i_ino);
  p->event.dev = BPF_CORE_READ(i, i_sb, s_dev);
  if (!p->event.inode || !p->event.dev)
    goto persist;
  p->inode = (__u64)i;
  p->exe = (__u64)exe;
  p->event.path_len = length;
  p->event.exe_len = elen + 1;
  p->ready = 1;
persist:
  if (bpf_map_update_elem(&writes, &tid, p, BPF_NOEXIST))
    count(PENDING_FAILED);
}
#ifdef EDR_TEST_SKIP_ONCE
/* Kernel-path fault injection only, never defined by the release build. */
struct {
  __uint(type, BPF_MAP_TYPE_ARRAY);
  __uint(max_entries, 1);
  __type(key, __u32);
  __type(value, __u64);
} test_skip SEC(".maps");
#endif
static __always_inline void leave(long ret, __u32 op) {
  __u32 tid = bpf_get_current_pid_tgid(), z = 0;
  struct pending *p = bpf_map_lookup_elem(&writes, &tid);
  if (!p)
    return;
  if (p->depth > 1) {
    p->depth--;
    return;
  }
#ifdef EDR_TEST_SKIP_ONCE
  if (ret > 0 && p->ready) {
    __u64 *n = bpf_map_lookup_elem(&test_skip, &z);
    if (n && !*n) {
      *n = 1;
      return;
    }
  }
#endif
  struct task_struct *t = (void *)bpf_get_current_task();
  struct control *c = bpf_map_lookup_elem(&config, &z);
  struct file *f = (void *)p->file;
  struct call *call = bpf_map_lookup_elem(&calls, &tid);
  int ok = call && call->active && call->generation == p->generation &&
           ret > 0 && p->ready && c && c->ready && p->event.operation == op &&
           bpf_ktime_get_boot_ns() - p->since < 5000000000ULL;
  struct task_struct *host = ok ? host_task(t, c) : NULL;
  if (ok) {
    ok = host && (__u64)host == p->host_task &&
         (__u64)BPF_CORE_READ(host, fs) == p->host_fs &&
         fs_seq(host) == p->host_fs_seq && bound(t, c, host) && p->root_mnt == (__u64)BPF_CORE_READ(t, fs, root.mnt) &&
         p->root_dentry == (__u64)BPF_CORE_READ(t, fs, root.dentry) &&
         p->namespace == (__u64)BPF_CORE_READ(t, nsproxy, mnt_ns) &&
         global_seq(c->rename_addr, c->sequence_offset) == p->rename_seq &&
         global_seq(c->mount_addr, c->sequence_offset) == p->mount_seq &&
         (__u64)BPF_CORE_READ(t, fs) == p->writer_fs &&
         fs_seq(t) == p->fs_seq &&
         p->event.start_ns == BPF_CORE_READ(t, group_leader, start_boottime) &&
         p->event.task_start_ns == BPF_CORE_READ(t, start_boottime) &&
         p->exe == (__u64)BPF_CORE_READ(t, mm, exe_file) &&
         p->inode == (__u64)BPF_CORE_READ(f, f_inode) &&
         (__u64)BPF_CORE_READ(f, f_path.mnt) == p->root_mnt;
  }
#pragma unroll
  for (int n = 0; n < 16; n++) {
    if (n < p->count) {
      struct dentry *d = (void *)p->dentries[n];
      if (dseq(d) != p->sequences[n] || !uncovered(d))
        ok = 0;
    }
  }
  struct dentry *leaf = (void *)p->dentries[0];
  struct task_struct *saved_host = (void *)p->host_task;
  if (ok && !c->check_only && roots_uncovered(t, host) &&
      dseq((void *)p->root_dentry) == p->root_seq &&
      global_seq(c->mount_addr, c->sequence_offset) == p->mount_seq &&
      global_seq(c->rename_addr, c->sequence_offset) == p->rename_seq &&
      fs_seq(t) == p->fs_seq &&
      (__u64)BPF_CORE_READ(t, fs) == p->writer_fs &&
      (__u64)host_task(t, c) == p->host_task &&
      (__u64)BPF_CORE_READ(saved_host, fs) == p->host_fs &&
      fs_seq(saved_host) == p->host_fs_seq &&
      bound(t, c, host) &&
      global_seq(c->mount_addr, c->sequence_offset) == p->mount_seq &&
      global_seq(c->rename_addr, c->sequence_offset) == p->rename_seq &&
      BPF_CORE_READ(f, f_path.dentry) == (void *)p->dentries[0] &&
      BPF_CORE_READ(leaf, d_hash.pprev) &&
      BPF_CORE_READ(leaf, d_inode) == (void *)p->inode) {
    p->event.bytes = ret;
    p->event.event_ns = bpf_ktime_get_boot_ns();
    if (bpf_ringbuf_output(&events, &p->event, sizeof(p->event), 0))
      count(RING_FAILED);
    else
      count(EMITTED);
  } else if (ret > 0 && p->reason)
    count(p->ready ? GUARD_DROP : p->reason);
  bpf_map_delete_elem(&writes, &tid);
}
SEC("kprobe/vfs_write") int BPF_KPROBE(write_enter, struct file *f) {
  enter(f, 1);
  return 0;
}
SEC("kretprobe/vfs_write") int BPF_KRETPROBE(write_exit, long ret) {
  leave(ret, 1);
  return 0;
}
SEC("kprobe/vfs_writev") int BPF_KPROBE(writev_enter, struct file *f) {
  enter(f, 2);
  return 0;
}
SEC("kretprobe/vfs_writev") int BPF_KRETPROBE(writev_exit, long ret) {
  leave(ret, 2);
  return 0;
}
SEC("tracepoint/sched/sched_process_exit") int cleanup(void *ctx) {
  __u32 tid = bpf_get_current_pid_tgid();
  bpf_map_delete_elem(&writes, &tid);
  bpf_map_delete_elem(&calls, &tid);
  return 0;
}

struct sys_enter {
  unsigned long common;
  long id;
  unsigned long args[6];
};
struct sys_exit {
  unsigned long common;
  long id;
  long ret;
};
/* Non-write syscalls perform no HASH lookup/delete. Target syscall exit and
 * the next target entry remove stale pairs even if one kretprobe was missed. */
static __always_inline int target_syscall(long id) {
  return id == __NR_write || id == __NR_writev || id == __NR_pwrite64 ||
         id == __NR_pwritev || id == __NR_pwritev2;
}
SEC("tracepoint/raw_syscalls/sys_enter")
int syscall_enter(struct sys_enter *ctx) {
  if (!target_syscall(ctx->id))
    return 0;
  __u32 tid = bpf_get_current_pid_tgid(), z = 0;
  struct control *ctl = bpf_map_lookup_elem(&config, &z);
  if (!ctl || !ctl->ready || ctl->check_only)
    return 0;
  bpf_map_delete_elem(&writes, &tid);
  bpf_map_delete_elem(&calls, &tid);
  __u64 *g = bpf_map_lookup_elem(&generation, &z);
  if (!g) {
    count(CALL_FAILED);
    return 0;
  }
  /* A target syscall cannot reenter this tracepoint on the same CPU.
   * The counter remains nonpreemptible; CPU identity prevents migration
   * from reusing a generation. ARM64 5.15 lacks fetch-return BPF atomics. */
  __u64 next = *g + 1;
  __u32 cpu = bpf_get_smp_processor_id();
  if (cpu >= 65536 || !next || next >= (1ULL << 48)) {
    ctl->ready = 0;
    count(CALL_FAILED);
    return 0;
  }
  *g = next;
  struct call first = {.generation = ((__u64)cpu << 48) | next, .active = 1};
  if (bpf_map_update_elem(&calls, &tid, &first, BPF_NOEXIST))
    count(CALL_FAILED);
  return 0;
}
SEC("tracepoint/raw_syscalls/sys_exit") int syscall_exit(struct sys_exit *ctx) {
  if (!target_syscall(ctx->id))
    return 0;
  __u32 tid = bpf_get_current_pid_tgid();
  struct pending *p = bpf_map_lookup_elem(&writes, &tid);
  if (p && ctx->ret > 0 && p->ready)
    count(UNPAIRED_SUCCESS);
  bpf_map_delete_elem(&writes, &tid);
  bpf_map_delete_elem(&calls, &tid);
  return 0;
}
char LICENSE[] SEC("license") = "GPL";
