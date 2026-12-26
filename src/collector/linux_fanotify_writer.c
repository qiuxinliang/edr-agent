/* Multi-mountpoint zero-BPF Linux file writer fallback using fanotify.
 *
 * Emits the exact edr.linux.file_write.v1 / edr.linux.file_write.status.v1
 * JSONL FIFO protocol consumed by linux_file_write_decode.inc when the primary
 * eBPF writer is unsupported (e.g. separate /var or /data mounts, older 4.19
 * kernels, missing kallsyms, or LSM policies blocking BPF). */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "linux_fanotify_writer_format.h"

#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fanotify.h>
#ifndef FAN_MARK_FILESYSTEM
#define FAN_MARK_FILESYSTEM 0x00000100
#endif
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>

#define UNSUPPORTED 77

struct fan_session {
  int fan_fd;
  int check_only;
  int output_failed;
  int partial;
  char scope_storage[EDR_FANOTIFY_SCOPES_MAX][EDR_FANOTIFY_PATH_MAX];
  const char *scopes[EDR_FANOTIFY_SCOPES_MAX];
  unsigned scope_count;
  dev_t marked_devs[EDR_FANOTIFY_SCOPES_MAX];
  unsigned marked_count;
  uint64_t events;
  uint64_t dropped;
  long clk_tck;
};

static volatile sig_atomic_t g_stopped;

static void on_stop(int sig) {
  (void)sig;
  g_stopped = 1;
}

static uint64_t boot_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static uint64_t kernel_dev(dev_t d) {
  unsigned ma = major(d), mi = minor(d);
  if (ma > 4095u || mi > 1048575u) return 0;
  return ((uint64_t)ma << 20) | mi;
}

static int write_line(struct fan_session *s, const char *line, size_t len) {
  if (!len || len > 2048u) return -1;
  ssize_t w;
  unsigned tries = 0;
  do {
    w = write(STDOUT_FILENO, line, len);
  } while (w < 0 && errno == EINTR && ++tries < 3 && !g_stopped);
  if (w != (ssize_t)len) {
    s->output_failed = 1;
    return -1;
  }
  return 0;
}

static int emit_status(struct fan_session *s, const char *state, const char *cause, int unknown) {
  char line[512];
  int n = edr_fanotify_format_status(state, cause, s->events, s->dropped,
                                     unknown, s->scope_count, line, sizeof(line));
  return n > 0 ? write_line(s, line, (size_t)n) : -1;
}

static int read_scopes(struct fan_session *s, const char *path) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
      (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 || st.st_size <= 0 || st.st_size > 8192) {
    close(fd);
    return -1;
  }
  char buf[8193];
  ssize_t got = read(fd, buf, (size_t)st.st_size);
  close(fd);
  if (got <= 0 || memchr(buf, 0, (size_t)got) != NULL) return -1;
  buf[got] = '\0';

  char *save = NULL;
  for (char *line = strtok_r(buf, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
    if (!edr_fanotify_canonical_path(line) || s->scope_count >= EDR_FANOTIFY_SCOPES_MAX) {
      return -1;
    }
    int dup = 0;
    for (unsigned i = 0; i < s->scope_count; i++) {
      if (strcmp(s->scope_storage[i], line) == 0) { dup = 1; break; }
    }
    if (dup) continue;
    struct stat ds;
    if (stat(line, &ds) != 0 || !S_ISDIR(ds.st_mode)) {
      s->partial = 1;
      continue;
    }
    snprintf(s->scope_storage[s->scope_count], EDR_FANOTIFY_PATH_MAX, "%s", line);
    s->scopes[s->scope_count] = s->scope_storage[s->scope_count];
    s->scope_count++;
  }
  return s->scope_count > 0 ? 0 : -1;
}

static int mark_unique_mounts(struct fan_session *s) {
  for (unsigned i = 0; i < s->scope_count; i++) {
    struct stat st;
    if (stat(s->scopes[i], &st) != 0 || !S_ISDIR(st.st_mode)) {
      s->partial = 1;
      continue;
    }
    int seen = 0;
    for (unsigned j = 0; j < s->marked_count; j++) {
      if (s->marked_devs[j] == st.st_dev) { seen = 1; break; }
    }
    if (seen) continue;
    /* Prefer superblock-wide FAN_MARK_FILESYSTEM (Linux 4.20+) so host writes
     * remain visible across systemd private mount namespaces (ProtectSystem=strict,
     * PrivateTmp=true). Fall back to FAN_MARK_MOUNT on older 4.19 kernels or
     * filesystems rejecting filesystem marks. */
    if (fanotify_mark(s->fan_fd, FAN_MARK_ADD | FAN_MARK_FILESYSTEM,
                      FAN_CLOSE_WRITE, AT_FDCWD, s->scopes[i]) != 0) {
      if ((errno != EINVAL && errno != EOPNOTSUPP && errno != ENOSYS) ||
          fanotify_mark(s->fan_fd, FAN_MARK_ADD | FAN_MARK_MOUNT,
                        FAN_CLOSE_WRITE, AT_FDCWD, s->scopes[i]) != 0) {
        s->partial = 1;
        continue;
      }
    }
    s->marked_devs[s->marked_count++] = st.st_dev;
  }
  return s->marked_count > 0 ? 0 : -1;
}

static int read_writer_identity(pid_t pid, long clk_tck, uint64_t *start_ns_out,
                                char *exe_base, size_t exe_cap, int *exited_out) {
  if (exited_out) *exited_out = 0;
  if (pid <= 0 || clk_tck <= 0) return -1;
  char spath[64];
  snprintf(spath, sizeof(spath), "/proc/%d/stat", (int)pid);
  int fd = open(spath, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    if (exited_out && (errno == ENOENT || errno == ESRCH)) *exited_out = 1;
    return -1;
  }
  char sbuf[1024];
  ssize_t n = read(fd, sbuf, sizeof(sbuf) - 1u);
  int read_err = errno;
  close(fd);
  if (n <= 0) {
    if (exited_out && n < 0 && (read_err == ENOENT || read_err == ESRCH)) *exited_out = 1;
    return -1;
  }
  sbuf[n] = '\0';
  uint64_t ticks = 0;
  if (edr_fanotify_parse_proc_stat_starttime(sbuf, &ticks) != 0) return -1;
  uint64_t ns = (ticks / (uint64_t)clk_tck) * UINT64_C(1000000000) +
                ((ticks % (uint64_t)clk_tck) * UINT64_C(1000000000)) / (uint64_t)clk_tck;
  if (!ns) return -1;

  char epath[64], target[PATH_MAX];
  snprintf(epath, sizeof(epath), "/proc/%d/exe", (int)pid);
  ssize_t el = readlink(epath, target, sizeof(target) - 1u);
  if (el <= 0) {
    if (exited_out && el < 0 && (errno == ENOENT || errno == ESRCH)) *exited_out = 1;
    return -1;
  }
  target[el] = '\0';
  const char *slash = strrchr(target, '/');
  const char *base = slash ? slash + 1 : target;
  if (!base[0] || strlen(base) >= exe_cap) return -1;
  /* Strip trailing " (deleted)" suffix only if absent; keep unknown names untouched. */
  snprintf(exe_base, exe_cap, "%s", base);
  *start_ns_out = ns;
  return 0;
}

static void handle_fan_event(struct fan_session *s, const struct fanotify_event_metadata *meta) {
  if (meta->fd < 0) {
    s->dropped++;
    return;
  }
  struct stat st;
  if (fstat(meta->fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
    close(meta->fd);
    return;
  }
  char fd_link[64], path[EDR_FANOTIFY_PATH_MAX];
  snprintf(fd_link, sizeof(fd_link), "/proc/self/fd/%d", meta->fd);
  ssize_t plen = readlink(fd_link, path, sizeof(path) - 1u);
  close(meta->fd);
  if (plen <= 0) {
    s->dropped++;
    return;
  }
  path[plen] = '\0';
  if (!edr_fanotify_scope_match(path, s->scopes, s->scope_count)) {
    return;
  }

  uint64_t now = boot_ns();
  uint64_t dev = kernel_dev(st.st_dev);
  uint64_t bytes = (uint64_t)st.st_size;
  if (bytes > (uint64_t)INT_MAX) bytes = (uint64_t)INT_MAX;
  if (!now || !dev) {
    s->dropped++;
    return;
  }

  uint64_t start_ns = 0;
  char exe_base[EDR_FANOTIFY_EXE_MAX];
  int exited = 0;
  char line[2048];
  int len = -1;
  if (read_writer_identity(meta->pid, s->clk_tck, &start_ns, exe_base, sizeof(exe_base), &exited) == 0) {
    if (now < start_ns) {
      s->dropped++;
      return;
    }
    len = edr_fanotify_format_write_event((uint32_t)meta->pid, start_ns, now, bytes,
                                          dev, (uint64_t)st.st_ino, path, exe_base,
                                          line, sizeof(line));
  } else if (exited) {
    len = edr_fanotify_format_exited_write_event((uint32_t)meta->pid, now, bytes,
                                                 dev, (uint64_t)st.st_ino, path,
                                                 line, sizeof(line));
  } else {
    s->dropped++;
    return;
  }
  if (len <= 0 || write_line(s, line, (size_t)len) != 0) {
    s->dropped++;
  } else {
    s->events++;
  }
}

static int usage(void) {
  fputs("usage: edr_linux_fanotify_writer --scopes PATH [--check]\n", stderr);
  return 2;
}

int main(int argc, char **argv) {
  const char *scopes_path = NULL;
  struct fan_session s;
  memset(&s, 0, sizeof(s));
  s.fan_fd = -1;
  s.clk_tck = sysconf(_SC_CLK_TCK);

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--check")) {
      s.check_only = 1;
      continue;
    }
    if (!strcmp(argv[i], "--scopes") && i + 1 < argc && !scopes_path) {
      scopes_path = argv[++i];
    } else {
      return usage();
    }
  }
  if (!scopes_path) return usage();

  signal(SIGINT, on_stop);
  signal(SIGTERM, on_stop);
  signal(SIGPIPE, SIG_IGN);

  if (geteuid() != 0) {
    (void)emit_status(&s, "unsupported", "kernel_hook_unavailable", 1);
    return UNSUPPORTED;
  }
  if (!s.check_only) {
    struct stat out_st;
    if (fstat(STDOUT_FILENO, &out_st) != 0 || !S_ISFIFO(out_st.st_mode) ||
        out_st.st_uid != 0 || (out_st.st_mode & (S_IWGRP | S_IWOTH)) != 0) {
      fprintf(stderr, "fanotify file source: untrusted output FIFO\n");
      return UNSUPPORTED;
    }
    int flags = fcntl(STDOUT_FILENO, F_GETFL);
    if (flags < 0 || fcntl(STDOUT_FILENO, F_SETFL, flags | O_NONBLOCK) != 0) {
      fprintf(stderr, "fanotify file source: cannot enable nonblocking FIFO\n");
      return UNSUPPORTED;
    }
  }
  if (read_scopes(&s, scopes_path) != 0) {
    (void)emit_status(&s, "unsupported", "scope_unavailable", 1);
    return UNSUPPORTED;
  }
  s.fan_fd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF | FAN_NONBLOCK,
                           O_RDONLY | O_LARGEFILE | O_CLOEXEC);
  if (s.fan_fd < 0) {
    (void)emit_status(&s, "unsupported", "kernel_hook_unavailable", 1);
    return UNSUPPORTED;
  }
  if (mark_unique_mounts(&s) != 0) {
    close(s.fan_fd);
    (void)emit_status(&s, "unsupported", "scope_unavailable", 1);
    return UNSUPPORTED;
  }

  (void)emit_status(&s, s.partial ? "degraded" : "ready",
                    s.partial ? "scope_partial" : "ok", 0);
  if (s.check_only) {
    close(s.fan_fd);
    return 0;
  }

  char buf[8192] __attribute__((aligned(__alignof__(struct fanotify_event_metadata))));
  uint64_t last_status = boot_ns();
  uint64_t prev_dropped = 0;

  while (!g_stopped && !s.output_failed) {
    struct pollfd pfd = {.fd = s.fan_fd, .events = POLLIN};
    int pr = poll(&pfd, 1, 100);
    if (pr > 0 && (pfd.revents & POLLIN)) {
      for (;;) {
        ssize_t n = read(s.fan_fd, buf, sizeof(buf));
        if (n <= 0) break;
        const struct fanotify_event_metadata *meta =
            (const struct fanotify_event_metadata *)buf;
        while (FAN_EVENT_OK(meta, n)) {
          if (meta->vers != FANOTIFY_METADATA_VERSION) {
            if (meta->fd >= 0) close(meta->fd);
            s.dropped++;
          } else if (meta->mask & FAN_Q_OVERFLOW) {
            s.dropped++;
          } else if (meta->mask & FAN_CLOSE_WRITE) {
            handle_fan_event(&s, meta);
          } else if (meta->fd >= 0) {
            close(meta->fd);
          }
          meta = FAN_EVENT_NEXT(meta, n);
        }
      }
    }
    uint64_t now = boot_ns();
    if (now && now - last_status >= UINT64_C(10000000000)) {
      last_status = now;
      const char *state = "ready", *cause = "ok";
      if (s.dropped > prev_dropped) {
        state = "degraded";
        cause = "event_dropped";
      } else if (s.partial) {
        state = "degraded";
        cause = "scope_partial";
      }
      prev_dropped = s.dropped;
      (void)emit_status(&s, state, cause, 0);
    }
  }

  if (g_stopped && !s.output_failed) {
    (void)emit_status(&s, "stopped", "stopped", 0);
  }
  close(s.fan_fd);
  return s.output_failed ? 1 : 0;
}
