#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "edr/linux_btf_resolver.h"
#include "edr/linux_file_writer_status.h"
#include "edr/sha256.h"
#include "linux_file_write_shared.h"
#ifndef EDR_LINUX_FILE_WRITE_OBJECT_SHA256
#include "linux_file_write_object_sha.h"
#endif
#include <bpf/bpf.h>
#include <bpf/btf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <limits.h>
#include <linux/magic.h>
#if defined(__has_include) && __has_include(<linux/nsfs.h>)
#include <linux/nsfs.h>
#endif
#if defined(__has_include) && __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#else
struct open_how {
  uint64_t flags;
  uint64_t mode;
  uint64_t resolve;
};
#ifndef RESOLVE_NO_MAGICLINKS
#define RESOLVE_NO_MAGICLINKS 0x02
#endif
#ifndef RESOLVE_NO_SYMLINKS
#define RESOLVE_NO_SYMLINKS 0x04
#endif
#ifndef RESOLVE_IN_ROOT
#define RESOLVE_IN_ROOT 0x10
#endif
#endif
#include <sched.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#ifndef SYS_openat2
#define SYS_openat2 437
#endif
#ifndef NSFS_MAGIC
#define NSFS_MAGIC 0x6e736673
#endif
#ifndef NS_GET_NSTYPE
#define NS_GET_NSTYPE _IO(0xb7, 0x03)
#endif
#include <sys/sysmacros.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#define INPUT_MAX (1024u * 1024u)
#define OBJECT_MAX (4u * 1024u * 1024u)
#define JSON_SAFE_MAX UINT64_C(9007199254740991)
#define UNSUPPORTED 77
struct reference {
  int proc, one, root, ns;
  uint64_t dev, ino;
  uint32_t ns_inum, mount;
};
struct session {
  struct bpf_object *object;
  struct bpf_link *links[16];
  size_t link_count;
  struct ring_buffer *ring;
  struct control control;
  struct reference reference;
  struct scope scopes[EDR_WRITER_SCOPES_MAX];
  int scope_fds[EDR_WRITER_SCOPES_MAX];
  uint64_t scope_devs[EDR_WRITER_SCOPES_MAX], scope_inos[EDR_WRITER_SCOPES_MAX];
  unsigned count, requested;
  int config_fd, stats_fd, output_failed;
  uint64_t events, local_dropped;
  uint64_t last_stats[STAT_COUNT];
  int stats_known, partial, check, scope_unknown;
};
static volatile sig_atomic_t stopped, startup_timeout;
static void stop_signal(int number) {
  if (number == SIGALRM)
    startup_timeout = 1;
  stopped = 1;
}
static uint64_t monotonic_ms(void) {
  struct timespec t;
  if (clock_gettime(CLOCK_MONOTONIC, &t))
    return 0;
  return (uint64_t)t.tv_sec * 1000u + (uint64_t)t.tv_nsec / 1000000u;
}
static uint64_t kernel_dev(dev_t d) {
  unsigned a = major(d), b = minor(d);
  if (a > 4095u || b > 1048575u)
    return 0;
  return ((uint64_t)a << 20) | b;
}
static uint64_t add(uint64_t a, uint64_t b) {
  return UINT64_MAX - a < b ? UINT64_MAX : a + b;
}
static int write_record(struct session *s, const char *line, size_t length) {
  if (!length || length > 2048u)
    return -1;
  ssize_t written;
  unsigned attempts = 0;
  do {
    written = write(STDOUT_FILENO, line, length);
  } while (written < 0 && errno == EINTR && ++attempts < 3 && !stopped);
  if (written != (ssize_t)length) {
    s->output_failed = 1;
    return -1;
  }
  return 0;
}
static int status(struct session *s, const char *state, const char *cause,
                  uint64_t dropped, int unknown) {
  if (!edr_linux_writer_state(state) || !edr_linux_writer_probe_cause(cause) ||
      (unknown && !strcmp(state, "ready")))
    return -1;
  if (s->events > JSON_SAFE_MAX || dropped > JSON_SAFE_MAX)
    return -1;
  char count[32], line[512];
  if (unknown)
    strcpy(count, "null");
  else
    snprintf(count, sizeof(count), "%" PRIu64, dropped);
  int n = snprintf(line, sizeof(line),
                   "{\"schema\":\"edr.linux.file_write.status.v1\",\"state\":"
                   "\"%s\",\"cause\":\"%s\",\"events\":%" PRIu64
                   ",\"dropped\":%s,\"scope_count\":%u}\n",
                   state, cause, s->events, count, s->count);
  return n > 0 && (size_t)n < sizeof(line) ? write_record(s, line, (size_t)n)
                                           : -1;
}
static uint64_t dropped_count(struct session *,
                              const uint64_t stats[STAT_COUNT]);
static int fail(struct session *s, const char *cause) {
  if (startup_timeout)
    cause = "initialization_timeout";
  fprintf(stderr, "native file source: %s (errno=%d)\n", cause, errno);
  (void)status(s, "unsupported", cause, dropped_count(s, s->last_stats),
               !s->stats_known || s->scope_unknown);
  return UNSUPPORTED;
}
static int read_fd(int fd, size_t limit, unsigned char **out, size_t *length) {
  unsigned char *data = malloc(limit + 1u);
  if (!data)
    return -1;
  size_t used = 0;
  unsigned interrupted = 0;
  while (used < limit) {
    ssize_t n = read(fd, data + used, limit - used);
    if (n == 0)
      break;
    if (n < 0) {
      if (errno == EINTR && ++interrupted < 3 && !stopped)
        continue;
      free(data);
      return -1;
    }
    used += (size_t)n;
  }
  unsigned char extra;
  ssize_t n = read(fd, &extra, 1);
  if (n != 0 || stopped) {
    free(data);
    return -1;
  }
  data[used] = 0;
  *out = data;
  *length = used;
  return 0;
}
static int trusted_file(const char *path, size_t limit, unsigned char **out,
                        size_t *length) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return -1;
  struct stat st;
  int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           !(st.st_mode & (S_IWGRP | S_IWOTH)) && st.st_size > 0 &&
           (uint64_t)st.st_size <= limit;
  int rc = ok ? read_fd(fd, limit, out, length) : -1;
  close(fd);
  return rc;
}
static int read_at(int directory, const char *name, size_t limit,
                   unsigned char **out, size_t *length) {
  int fd = openat(directory, name, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    return -1;
  int rc = read_fd(fd, limit, out, length);
  close(fd);
  return rc;
}
static int fd_mount(int proc, int fd, uint32_t *mount) {
  char name[64];
  snprintf(name, sizeof(name), "self/fdinfo/%d", fd);
  unsigned char *data;
  size_t length;
  if (read_at(proc, name, 4096, &data, &length))
    return -1;
  (void)length;
  unsigned matches = 0;
  uint32_t value = 0;
  char *save = NULL;
  for (char *line = strtok_r((char *)data, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    if (strncmp(line, "mnt_id:", 7))
      continue;
    char *start = line + 7;
    while (*start == ' ' || *start == '\t')
      start++;
    char *end = NULL;
    errno = 0;
    unsigned long long n = strtoull(start, &end, 10);
    if (errno || !*start || !end || *end || n == 0 || n > UINT32_MAX) {
      free(data);
      return -1;
    }
    value = (uint32_t)n;
    matches++;
  }
  free(data);
  if (matches != 1)
    return -1;
  *mount = value;
  return 0;
}
static int reference_open(struct reference *r) {
  struct statfs fs;
  struct stat root, ns;
  r->proc = open("/proc", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (r->proc < 0 || fstatfs(r->proc, &fs) ||
      (unsigned long)fs.f_type != PROC_SUPER_MAGIC)
    return -1;
  r->one = openat(r->proc, "1", O_PATH | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
  if (r->one < 0)
    return -1;
  r->root = openat(r->one, "root", O_PATH | O_DIRECTORY | O_CLOEXEC);
  r->ns = openat(r->one, "ns/mnt", O_RDONLY | O_CLOEXEC);
  if (r->root < 0 || r->ns < 0 || fstat(r->root, &root) || fstat(r->ns, &ns) ||
      fstatfs(r->ns, &fs) || (unsigned long)fs.f_type != NSFS_MAGIC ||
      ioctl(r->ns, NS_GET_NSTYPE) != CLONE_NEWNS || root.st_uid != 0 ||
      (root.st_mode & (S_IWGRP | S_IWOTH)) || ns.st_ino == 0 ||
      (uint64_t)ns.st_ino > UINT32_MAX || fd_mount(r->proc, r->root, &r->mount))
    return -1;
  r->dev = kernel_dev(root.st_dev);
  r->ino = root.st_ino;
  r->ns_inum = (uint32_t)ns.st_ino;
  return r->dev && r->ino ? 0 : -1;
}
static int reference_same(const struct reference *r) {
  int root = openat(r->one, "root", O_PATH | O_DIRECTORY | O_CLOEXEC);
  int ns = openat(r->one, "ns/mnt", O_RDONLY | O_CLOEXEC);
  struct stat a, b;
  uint32_t mount = 0;
  int valid = root >= 0 && ns >= 0 && fstat(root, &a) == 0 &&
              fstat(ns, &b) == 0 && kernel_dev(a.st_dev) == r->dev &&
              (uint64_t)a.st_ino == r->ino &&
              (uint64_t)b.st_ino == r->ns_inum &&
              fd_mount(r->proc, root, &mount) == 0 && mount == r->mount;
  if (root >= 0)
    close(root);
  if (ns >= 0)
    close(ns);
  return valid;
}
static int prefix(const char *parent, const char *child) {
  size_t n = strlen(parent);
  return !strncmp(parent, child, n) && (child[n] == '/' || child[n] == 0);
}
static int canonical(const char *path) {
  size_t n = strlen(path);
  if (n < 2 || n >= 255 || path[0] != '/' || path[n - 1] == '/')
    return 0;
  for (const unsigned char *p = (const unsigned char *)path; *p; p++)
    if (*p < 32 || *p == 127)
      return 0;
  const char *start = path + 1;
  while (*start) {
    const char *end = strchr(start, '/');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (!len || (len == 1 && start[0] == '.') ||
        (len == 2 && start[0] == '.' && start[1] == '.'))
      return 0;
    if (!end)
      break;
    start = end + 1;
  }
  return 1;
}
static int unescape_mount(char *out, size_t cap, const char *text) {
  size_t at = 0;
  for (size_t i = 0; text[i]; i++) {
    unsigned char c = (unsigned char)text[i];
    if (c == '\\') {
      if (!text[i + 1] || !text[i + 2] || !text[i + 3] || text[i + 1] < '0' ||
          text[i + 1] > '7' || text[i + 2] < '0' || text[i + 2] > '7' ||
          text[i + 3] < '0' || text[i + 3] > '7')
        return -1;
      c = (unsigned char)((text[i + 1] - '0') * 64 + (text[i + 2] - '0') * 8 +
                          text[i + 3] - '0');
      i += 3;
      if (!c)
        return -1;
    }
    if (at + 1 >= cap)
      return -1;
    out[at++] = (char)c;
  }
  out[at] = 0;
  return 0;
}
static int mountinfo_scope(const struct reference *r, const char *scope,
                           const unsigned char *data) {
  char *copy = strdup((const char *)data);
  if (!copy)
    return -1;
  unsigned root_matches = 0;
  int valid = 1;
  char *save = NULL;
  for (char *line = strtok_r(copy, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    unsigned id, parent, ma, mi;
    char raw_root[4096], raw_point[4096], point[4096];
    if (sscanf(line, "%u %u %u:%u %4095s %4095s", &id, &parent, &ma, &mi,
               raw_root, raw_point) != 6 ||
        unescape_mount(point, sizeof(point), raw_point)) {
      valid = 0;
      break;
    }
    (void)parent;
    (void)raw_root;
    if (id == r->mount) {
      if (strcmp(point, "/") || ma > 4095 || mi > 1048575 ||
          (((uint64_t)ma << 20) | mi) != r->dev)
        valid = 0;
      root_matches++;
    }
    if (id != r->mount && prefix(scope, point))
      valid = 0;
  }
  free(copy);
  return valid && root_matches == 1 ? 0 : -1;
}
static int open_scope(const struct reference *r, const char *path,
                      struct stat *st) {
  struct open_how how = {.flags = O_PATH | O_DIRECTORY | O_CLOEXEC,
                         .resolve = RESOLVE_IN_ROOT | RESOLVE_NO_SYMLINKS |
                                    RESOLVE_NO_MAGICLINKS};
  int fd = (int)syscall(SYS_openat2, r->root, path + 1, &how, sizeof(how));
  uint32_t mount;
  if (fd < 0)
    return -1;
  if (fstat(fd, st) || !S_ISDIR(st->st_mode) || fd_mount(r->proc, fd, &mount) ||
      mount != r->mount || kernel_dev(st->st_dev) != r->dev) {
    close(fd);
    return -1;
  }
  return fd;
}
static int scopes_read(struct session *s, const char *path) {
  unsigned char *text, *mountinfo, *after;
  size_t length, mount_length, after_length;
  if (trusted_file(path, 8192, &text, &length))
    return -1;
  if (memchr(text, 0, length)) {
    free(text);
    return -1;
  }
  if (read_at(s->reference.one, "mountinfo", INPUT_MAX, &mountinfo,
              &mount_length)) {
    free(text);
    return -1;
  }
  char *save = NULL;
  int bad = 0;
  for (char *line = strtok_r((char *)text, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    if (!canonical(line) || ++s->requested > EDR_WRITER_SCOPES_MAX) {
      bad = 1;
      break;
    }
    int duplicate = 0;
    for (unsigned i = 0; i < s->count; i++)
      if (!strcmp(s->scopes[i].path, line))
        duplicate = 1;
    if (duplicate) {
      s->requested--;
      continue;
    }
    struct stat st;
    int fd = open_scope(&s->reference, line, &st);
    if (fd < 0 || mountinfo_scope(&s->reference, line, mountinfo)) {
      if (fd >= 0)
        close(fd);
      s->partial = 1;
      continue;
    }
    struct scope *scope = &s->scopes[s->count];
    scope->length = (uint32_t)strlen(line);
    memcpy(scope->path, line, scope->length + 1);
    s->scope_fds[s->count] = fd;
    s->scope_devs[s->count] = kernel_dev(st.st_dev);
    s->scope_inos[s->count] = st.st_ino;
    s->count++;
  }
  if (read_at(s->reference.one, "mountinfo", INPUT_MAX, &after, &after_length))
    bad = 1;
  else {
    if (mount_length != after_length || memcmp(mountinfo, after, mount_length))
      bad = 1;
    free(after);
  }
  free(mountinfo);
  free(text);
  return !bad && s->count && reference_same(&s->reference) ? 0 : -1;
}
static int scopes_same(struct session *s) {
  if (!reference_same(&s->reference))
    return 0;
  unsigned char *info;
  size_t length;
  if (read_at(s->reference.one, "mountinfo", INPUT_MAX, &info, &length))
    return 0;
  (void)length;
  int same = 1;
  for (unsigned i = 0; i < s->count; i++) {
    struct stat st;
    int fd = open_scope(&s->reference, s->scopes[i].path, &st);
    if (fd < 0 || kernel_dev(st.st_dev) != s->scope_devs[i] ||
        (uint64_t)st.st_ino != s->scope_inos[i] ||
        mountinfo_scope(&s->reference, s->scopes[i].path, info))
      same = 0;
    if (fd >= 0)
      close(fd);
  }
  free(info);
  return same;
}
static int sequence_offset(const char *btf_path) {
  struct btf *b = btf__parse(btf_path ? btf_path : "/sys/kernel/btf/vmlinux", NULL);
  if (libbpf_get_error(b))
    return -1;
  int id = btf__find_by_name_kind(b, "seqlock_t", BTF_KIND_TYPEDEF),
      result = -1;
  unsigned offset = 0;
  for (unsigned depth = 0; id > 0 && depth < 5; depth++) {
    id = btf__resolve_type(b, id);
    const struct btf_type *t = btf__type_by_id(b, id);
    if (!t || btf_kind(t) != BTF_KIND_STRUCT)
      break;
    const struct btf_member *m = btf_members(t);
    int next = -1;
    for (unsigned j = 0; j < btf_vlen(t); j++) {
      const char *name = btf__name_by_offset(b, m[j].name_off);
      unsigned bits = m[j].offset;
      if (btf_kflag(t)) {
        if (bits >> 24)
          continue;
        bits &= 0xffffff;
      }
      if (bits % 8)
        continue;
      if (!strcmp(name, "sequence")) {
        const struct btf_type *v =
            btf__type_by_id(b, btf__resolve_type(b, m[j].type));
        if (v && btf_kind(v) == BTF_KIND_INT && v->size == 4 &&
            offset + bits / 8 <= 128)
          result = (int)(offset + bits / 8);
      }
      if (!strcmp(name, "seqcount")) {
        offset += bits / 8;
        next = (int)m[j].type;
      }
    }
    if (result >= 0)
      break;
    id = next;
  }
  btf__free(b);
  return result;
}
static uint64_t symbol_address(int proc, const char *wanted) {
  int fd = openat(proc, "kallsyms", O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0)
    return 0;
  FILE *f = fdopen(fd, "r");
  if (!f) {
    close(fd);
    return 0;
  }
  char line[512], name[256], kind;
  unsigned long long value = 0, address;
  unsigned count = 0;
  while (fgets(line, sizeof(line), f)) {
    if (stopped) {
      value = 0;
      break;
    }
    if (sscanf(line, "%llx %c %255s", &address, &kind, name) == 3 &&
        !strcmp(name, wanted)) {
      count++;
      value = address;
      if (strchr(line, '[') || !strchr("BbDdRr", kind))
        value = 0;
    }
  }
  fclose(f);
  return count == 1 ? value : 0;
}
static int utf8_text(const char *value, size_t length) {
  if (!length || value[length - 1] != 0 || memchr(value, 0, length - 1))
    return 0;
  for (size_t i = 0; i + 1 < length;) {
    unsigned c = (unsigned char)value[i++];
    if (c < 128) {
      if (c < 32 || c == 127)
        return 0;
      continue;
    }
    unsigned n, point;
    if (c >= 0xc2 && c <= 0xdf) {
      n = 1;
      point = c & 31;
    } else if (c >= 0xe0 && c <= 0xef) {
      n = 2;
      point = c & 15;
    } else if (c >= 0xf0 && c <= 0xf4) {
      n = 3;
      point = c & 7;
    } else
      return 0;
    if (i + n > length - 1)
      return 0;
    for (unsigned j = 0; j < n; j++) {
      unsigned x = (unsigned char)value[i++];
      if ((x & 0xc0) != 0x80)
        return 0;
      point = (point << 6) | (x & 63);
    }
    if ((n == 2 && point < 0x800) || (n == 3 && point < 0x10000) ||
        point > 0x10ffff || (point >= 0xd800 && point <= 0xdfff))
      return 0;
  }
  return 1;
}
static void hex(const char *in, size_t length, char *out) {
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i < length; i++) {
    unsigned c = (unsigned char)in[i];
    out[i * 2] = digits[c >> 4];
    out[i * 2 + 1] = digits[c & 15];
  }
  out[length * 2] = 0;
}
static int sample(void *context, void *data, size_t length) {
  struct session *s = context;
  if (s->check)
    return 0;
  if (length != sizeof(struct event)) {
    s->local_dropped++;
    return 0;
  }
  const struct event *e = data;
  if (!e->pid || !e->tid || !e->start_ns || e->task_start_ns < e->start_ns ||
      e->event_ns < e->task_start_ns || e->bytes <= 0 || e->bytes > INT32_MAX ||
      !e->inode || !e->dev || (e->operation != 1 && e->operation != 2) ||
      e->path_len > 256 || e->exe_len > 64 ||
      !utf8_text(e->path, e->path_len) || !utf8_text(e->exe, e->exe_len) ||
      e->path[0] != '/' || strchr(e->exe, '/') || strchr(e->exe, '\\')) {
    s->local_dropped++;
    return 0;
  }
  char path[513], exe[129], line[2048];
  hex(e->path, e->path_len, path);
  hex(e->exe, e->exe_len, exe);
  int n = snprintf(
      line, sizeof(line),
      "{\"schema\":\"edr.linux.file_write.v1\",\"pid\":%u,\"tid\":%u,\"start_"
      "ns\":\"%" PRIu64 "\",\"task_start_ns\":\"%" PRIu64
      "\",\"event_boot_ns\":\"%" PRIu64 "\",\"bytes\":%" PRId64
      ",\"operation\":\"%s\",\"dev\":\"%" PRIu64 "\",\"inode\":\"%" PRIu64
      "\",\"path_hex\":\"%s\",\"exe_name_hex\":\"%s\",\"complete\":true}\n",
      e->pid, e->tid, (uint64_t)e->start_ns, (uint64_t)e->task_start_ns,
      (uint64_t)e->event_ns, (int64_t)e->bytes,
      e->operation == 1 ? "write" : "writev", (uint64_t)e->dev,
      (uint64_t)e->inode, path, exe);
  if (n <= 0 || (size_t)n >= sizeof(line) || write_record(s, line, (size_t)n))
    s->local_dropped++;
  else
    s->events++;
  return 0;
}
static int read_stats(struct session *s, uint64_t out[STAT_COUNT]) {
  for (uint32_t i = 0; i < STAT_COUNT; i++)
    if (bpf_map_lookup_elem(s->stats_fd, &i, &out[i]))
      return -1;
  return 0;
}
static uint64_t dropped_count(struct session *s,
                              const uint64_t stats[STAT_COUNT]) {
  uint64_t n = s->local_dropped;
  for (unsigned i = PENDING_FAILED; i < UNCLASSIFIED; i++)
    n = add(n, stats[i]);
  return n;
}
static void cleanup(struct session *s) {
  if (s->config_fd >= 0) {
    uint32_t z = 0;
    s->control.ready = 0;
    (void)bpf_map_update_elem(s->config_fd, &z, &s->control, BPF_ANY);
  }
  if (s->ring)
    ring_buffer__free(s->ring);
  while (s->link_count)
    bpf_link__destroy(s->links[--s->link_count]);
  if (s->object)
    bpf_object__close(s->object);
  for (unsigned i = 0; i < s->count; i++)
    if (s->scope_fds[i] >= 0)
      close(s->scope_fds[i]);
  if (s->reference.ns >= 0)
    close(s->reference.ns);
  if (s->reference.root >= 0)
    close(s->reference.root);
  if (s->reference.one >= 0)
    close(s->reference.one);
  if (s->reference.proc >= 0)
    close(s->reference.proc);
}
static int usage(void) {
  fputs("usage: edr_linux_file_write --object PATH --scopes PATH [--btf PATH] [--check]\n", stderr);
  return 2;
}
int main(int argc, char **argv) {
  const char *object = NULL, *scopes = NULL, *btf_override = NULL;
  struct session s = {0};
  s.config_fd = s.stats_fd = -1;
  s.reference.proc = s.reference.one = s.reference.root = s.reference.ns = -1;
  for (unsigned i = 0; i < EDR_WRITER_SCOPES_MAX; i++)
    s.scope_fds[i] = -1;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--check")) {
      s.check = 1;
      continue;
    }
    if ((!strcmp(argv[i], "--object") || !strcmp(argv[i], "--scopes") ||
         !strcmp(argv[i], "--btf")) &&
        i + 1 < argc) {
      const char *key = argv[i++];
      if (!strcmp(key, "--object") && !object)
        object = argv[i];
      else if (!strcmp(key, "--scopes") && !scopes)
        scopes = argv[i];
      else if (!strcmp(key, "--btf") && !btf_override)
        btf_override = argv[i];
      else
        return usage();
    } else
      return usage();
  }
  if (!object || !scopes)
    return usage();
  signal(SIGINT, stop_signal);
  signal(SIGTERM, stop_signal);
  signal(SIGALRM, stop_signal);
  signal(SIGPIPE, SIG_IGN);
  alarm(30);
  libbpf_set_print(NULL);
  int rc = UNSUPPORTED;
  unsigned char *bytes = NULL;
  size_t size = 0;
  uint32_t zero = 0;
  if (geteuid() != 0) {
    rc = fail(&s, "kernel_symbol_unavailable");
    goto done;
  }
  if (!s.check) {
    struct stat output;
    if (fstat(STDOUT_FILENO, &output) || !S_ISFIFO(output.st_mode) ||
        output.st_uid != 0 || (output.st_mode & (S_IWGRP | S_IWOTH))) {
      rc = fail(&s, "output_failed");
      goto done;
    }
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK)) {
      rc = fail(&s, "output_failed");
      goto done;
    }
  }
  if (trusted_file(object, OBJECT_MAX, &bytes, &size)) {
    rc = fail(&s, "object_untrusted");
    goto done;
  }
  char digest[65];
  if (edr_sha256_hex(bytes, size, digest) ||
      strcmp(digest, EDR_LINUX_FILE_WRITE_OBJECT_SHA256)) {
    rc = fail(&s, "object_untrusted");
    goto done;
  }
  if (reference_open(&s.reference) || scopes_read(&s, scopes)) {
    rc = fail(&s, "scope_unavailable");
    goto done;
  }
  char resolved_btf[512] = {0};
  char btf_source[16] = {0};
  if (btf_override) {
    if (!edr_linux_btf_file_valid(btf_override, 1)) {
      rc = fail(&s, "kernel_btf_unavailable");
      goto done;
    }
    snprintf(resolved_btf, sizeof(resolved_btf), "%s", btf_override);
    snprintf(btf_source, sizeof(btf_source), "%s", "custom_btf");
  } else {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    (void)uname(&uts);
    if (edr_linux_btf_resolve(uts.release, getenv("EDR_LINUX_BTF_PATH"),
                              resolved_btf, sizeof(resolved_btf),
                              btf_source, sizeof(btf_source)) != 0) {
      rc = fail(&s, "kernel_btf_unavailable");
      goto done;
    }
  }
  int sequence = sequence_offset(resolved_btf);
  if (sequence < 0) {
    rc = fail(&s, "kernel_btf_unavailable");
    goto done;
  }
  s.control.sequence_offset = (uint32_t)sequence;
  s.control.rename_addr = symbol_address(s.reference.proc, "rename_lock");
  s.control.mount_addr = symbol_address(s.reference.proc, "mount_lock");
  if (!s.control.rename_addr || !s.control.mount_addr) {
    rc = fail(&s, "kernel_symbol_unavailable");
    goto done;
  }
  s.control.root_dev = s.reference.dev;
  s.control.root_ino = s.reference.ino;
  s.control.ns_inum = s.reference.ns_inum;
  s.control.mnt_id = s.reference.mount;
  s.control.scope_count = s.count;
  s.control.check_only = s.check;
  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  if (strcmp(btf_source, "custom_btf") == 0) {
    open_opts.btf_custom_path = resolved_btf;
  }
  s.object = bpf_object__open_mem(bytes, size, &open_opts);
  if (libbpf_get_error(s.object)) {
    s.object = NULL;
    rc = fail(&s, "load_failed");
    goto done;
  }
  int load_result = bpf_object__load(s.object);
  if (load_result) {
    errno = load_result < 0 ? -load_result : EIO;
    rc = fail(&s, "load_failed");
    goto done;
  }
  struct bpf_map *config = bpf_object__find_map_by_name(s.object, "config");
  struct bpf_map *scope_map = bpf_object__find_map_by_name(s.object, "scopes");
  struct bpf_map *stats = bpf_object__find_map_by_name(s.object, "stats");
  struct bpf_map *events = bpf_object__find_map_by_name(s.object, "events");
  if (!config || !scope_map || !stats || !events ||
      bpf_map__value_size(config) != sizeof(s.control) ||
      bpf_map__value_size(scope_map) != sizeof(struct scope) ||
      bpf_map__value_size(stats) != sizeof(uint64_t) ||
      bpf_map__max_entries(stats) != STAT_COUNT) {
    rc = fail(&s, "load_failed");
    goto done;
  }
  s.config_fd = bpf_map__fd(config);
  s.stats_fd = bpf_map__fd(stats);
  int scope_fd = bpf_map__fd(scope_map);
  if (bpf_map_update_elem(s.config_fd, &zero, &s.control, BPF_ANY)) {
    rc = fail(&s, "load_failed");
    goto done;
  }
  for (uint32_t i = 0; i < s.count; i++)
    if (bpf_map_update_elem(scope_fd, &i, &s.scopes[i], BPF_ANY)) {
      rc = fail(&s, "scope_unavailable");
      goto done;
    }
  struct bpf_program *p = NULL;
  while ((p = bpf_object__next_program(s.object, p))) {
    if (s.link_count >= 16) {
      rc = fail(&s, "attach_failed");
      goto done;
    }
    struct bpf_link *link = bpf_program__attach(p);
    if (libbpf_get_error(link)) {
      errno = (int)-libbpf_get_error(link);
      rc = fail(&s, "attach_failed");
      goto done;
    }
    s.links[s.link_count++] = link;
  }
  if (s.link_count != 7) {
    rc = fail(&s, "attach_failed");
    goto done;
  }
  if (read_stats(&s, s.last_stats)) {
    rc = fail(&s, "stats_unavailable");
    goto done;
  }
  s.stats_known = 1;
  if (!scopes_same(&s)) {
    rc = fail(&s, "scope_unavailable");
    goto done;
  }
  s.ring = ring_buffer__new(bpf_map__fd(events), sample, &s, NULL);
  if (!s.ring) {
    rc = fail(&s, "load_failed");
    goto done;
  }
  s.control.ready = 1;
  if (bpf_map_update_elem(s.config_fd, &zero, &s.control, BPF_ANY)) {
    rc = fail(&s, "load_failed");
    goto done;
  }
  alarm(0);
  if (status(&s, s.partial ? "degraded" : "ready",
             s.partial ? "scope_partial" : "ok",
             dropped_count(&s, s.last_stats), 0)) {
    rc = 1;
    goto done;
  }
  if (s.check) {
    rc = 0;
    goto done;
  }
  uint64_t last = monotonic_ms(),
           previous_dropped = dropped_count(&s, s.last_stats);
  rc = 0;
  while (!stopped && !s.output_failed) {
    int result = ring_buffer__poll(s.ring, 100);
    if (result < 0 && result != -EINTR) {
      (void)status(&s, "degraded", "output_failed",
                   dropped_count(&s, s.last_stats), 0);
      rc = 1;
      break;
    }
    uint64_t now = monotonic_ms();
    if (!now || now - last < 10000)
      continue;
    last = now;
    if (!scopes_same(&s)) {
      (void)status(&s, "unsupported", "scope_unavailable",
                   dropped_count(&s, s.last_stats), !s.stats_known);
      rc = UNSUPPORTED;
      break;
    }
    uint64_t values[STAT_COUNT];
    if (read_stats(&s, values)) {
      s.stats_known = 0;
      (void)status(&s, "degraded", "stats_unavailable", 0, 1);
      continue;
    }
    struct control current;
    if (bpf_map_lookup_elem(s.config_fd, &zero, &current) || !current.ready) {
      (void)status(&s, "degraded", "event_dropped", dropped_count(&s, values),
                   0);
      rc = 1;
      break;
    }
    int reversed = 0;
    for (unsigned i = 0; i < STAT_COUNT; i++)
      if (values[i] < s.last_stats[i])
        reversed = 1;
    if (reversed) {
      s.stats_known = 0;
      (void)status(&s, "degraded", "stats_unavailable", 0, 1);
      rc = 1;
      break;
    }
    uint64_t dropped = dropped_count(&s, values);
    int uncertain = values[UNCLASSIFIED] > s.last_stats[UNCLASSIFIED];
    const char *state = "ready", *cause = "ok";
    if (uncertain) {
      state = "degraded";
      cause = "scope_uncertain";
    } else if (dropped > previous_dropped) {
      state = "degraded";
      cause = "event_dropped";
    } else if (s.partial) {
      state = "degraded";
      cause = "scope_partial";
    }
    s.stats_known = 1;
    s.scope_unknown = uncertain;
    memcpy(s.last_stats, values, sizeof(values));
    previous_dropped = dropped;
    (void)status(&s, state, cause, dropped, uncertain);
  }
  if (s.output_failed) {
    fprintf(stderr, "native file source: output_failed (errno=%d)\n", errno);
    rc = 1;
  }
  if (stopped && !s.output_failed) {
    // Stop kernel admission before draining the finite ring and reporting final
    // counters. No stopped heartbeat may race a still-enabled producer.
    s.control.ready = 0;
    if (bpf_map_update_elem(s.config_fd, &zero, &s.control, BPF_ANY))
      s.stats_known = 0;
    else if (ring_buffer__consume(s.ring) < 0)
      s.stats_known = 0;
    uint64_t final_stats[STAT_COUNT];
    if (read_stats(&s, final_stats))
      s.stats_known = 0;
    else {
      for (unsigned i = 0; i < STAT_COUNT; i++)
        if (final_stats[i] < s.last_stats[i])
          s.stats_known = 0;
      if (final_stats[UNCLASSIFIED] > s.last_stats[UNCLASSIFIED])
        s.scope_unknown = 1;
      memcpy(s.last_stats, final_stats, sizeof(final_stats));
    }
    (void)status(&s, "stopped", "stopped", dropped_count(&s, s.last_stats),
                 !s.stats_known || s.scope_unknown);
  }
done:
  alarm(0);
  cleanup(&s);
  free(bytes);
  return rc;
}
