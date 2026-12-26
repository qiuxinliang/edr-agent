#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "edr/linux_btf_resolver.h"
#include "edr/sha256.h"
#include "linux_ebpf_probe_format.h"
#include "linux_ebpf_probe_shared.h"
#ifndef EDR_LINUX_EBPF_PROBE_OBJECT_SHA256
#include "linux_ebpf_probe_object_sha.h"
#endif

#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/utsname.h>
#include <unistd.h>

#define OBJECT_MAX (4u * 1024u * 1024u)
#define UNSUPPORTED 77
#define MAX_LINKS 24

struct probe_session {
  struct bpf_object *object;
  struct bpf_link *links[MAX_LINKS];
  size_t link_count;
  struct ring_buffer *ring;
  int config_fd;
  int output_failed;
  int check_only;
};

static volatile sig_atomic_t g_stopped;
static volatile sig_atomic_t g_startup_timeout;

static void on_signal(int sig) {
  if (sig == SIGALRM) {
    g_startup_timeout = 1;
  }
  g_stopped = 1;
}

static int is_required_program(const char *name) {
  return name && (!strcmp(name, "tp_exec") ||
                  !strcmp(name, "tp_exit") ||
                  !strcmp(name, "tp_enter_connect") ||
                  !strcmp(name, "tp_exit_connect"));
}

static int read_fd_bounded(int fd, size_t limit, unsigned char **out, size_t *length) {
  unsigned char *data = (unsigned char *)malloc(limit + 1u);
  if (!data) {
    return -1;
  }
  size_t used = 0;
  unsigned interrupted = 0;
  while (used < limit) {
    ssize_t n = read(fd, data + used, limit - used);
    if (n == 0) {
      break;
    }
    if (n < 0) {
      if (errno == EINTR && ++interrupted < 3 && !g_stopped) {
        continue;
      }
      free(data);
      return -1;
    }
    used += (size_t)n;
  }
  unsigned char extra = 0;
  ssize_t n = read(fd, &extra, 1);
  if (n != 0 || g_stopped) {
    free(data);
    return -1;
  }
  data[used] = 0;
  *out = data;
  *length = used;
  return 0;
}

static int load_trusted_object(const char *path, size_t limit,
                               unsigned char **out, size_t *length) {
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) {
    return -1;
  }
  struct stat st;
  int ok = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
           !(st.st_mode & (S_IWGRP | S_IWOTH)) && st.st_size > 0 &&
           (uint64_t)st.st_size <= limit;
  int rc = ok ? read_fd_bounded(fd, limit, out, length) : -1;
  close(fd);
  return rc;
}

static int fail_probe(const char *cause) {
  if (g_startup_timeout) {
    cause = "initialization_timeout";
  }
  fprintf(stderr, "native core probe: %s (errno=%d)\n", cause, errno);
  return UNSUPPORTED;
}

static int write_all_line(struct probe_session *s, const char *line, size_t len) {
  size_t off = 0;
  unsigned interrupted = 0;
  while (off < len) {
    ssize_t w = write(STDOUT_FILENO, line + off, len - off);
    if (w < 0) {
      if (errno == EINTR && ++interrupted < 3 && !g_stopped) {
        continue;
      }
      s->output_failed = 1;
      return -1;
    }
    if (w == 0) {
      s->output_failed = 1;
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

static int handle_event(void *ctx, void *data, size_t size) {
  struct probe_session *s = (struct probe_session *)ctx;
  if (s->check_only || s->output_failed) {
    return 0;
  }
  if (size != sizeof(struct edr_probe_event)) {
    return 0;
  }
  char line[2048];
  int len = edr_linux_ebpf_probe_format_event((const struct edr_probe_event *)data,
                                              line, sizeof(line));
  if (len > 0) {
    (void)write_all_line(s, line, (size_t)len);
  }
  return 0;
}

static void cleanup_session(struct probe_session *s) {
  if (s->config_fd >= 0) {
    uint32_t zero = 0;
    struct edr_probe_config cfg = {0, (uint32_t)s->check_only};
    (void)bpf_map_update_elem(s->config_fd, &zero, &cfg, BPF_ANY);
  }
  if (s->ring) {
    ring_buffer__free(s->ring);
    s->ring = NULL;
  }
  while (s->link_count > 0) {
    bpf_link__destroy(s->links[--s->link_count]);
  }
  if (s->object) {
    bpf_object__close(s->object);
    s->object = NULL;
  }
}

static int usage(void) {
  fputs("usage: edr_linux_ebpf_probe --object PATH [--btf PATH] [--check]\n", stderr);
  return 2;
}

int main(int argc, char **argv) {
  const char *object_path = NULL;
  const char *btf_path = NULL;
  struct probe_session s;
  memset(&s, 0, sizeof(s));
  s.config_fd = -1;

  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--check")) {
      s.check_only = 1;
      continue;
    }
    if ((!strcmp(argv[i], "--object") || !strcmp(argv[i], "--btf")) && i + 1 < argc) {
      const char *flag = argv[i++];
      if (!strcmp(flag, "--object") && !object_path) {
        object_path = argv[i];
      } else if (!strcmp(flag, "--btf") && !btf_path) {
        btf_path = argv[i];
      } else {
        return usage();
      }
    } else {
      return usage();
    }
  }
  if (!object_path) {
    return usage();
  }

  signal(SIGINT, on_signal);
  signal(SIGTERM, on_signal);
  signal(SIGALRM, on_signal);
  signal(SIGPIPE, SIG_IGN);
  alarm(30);
  libbpf_set_print(NULL);

  int rc = UNSUPPORTED;
  unsigned char *bytes = NULL;
  size_t byte_len = 0;

  if (geteuid() != 0) {
    rc = fail_probe("permission_denied");
    goto done;
  }
  if (load_trusted_object(object_path, OBJECT_MAX, &bytes, &byte_len) != 0) {
    rc = fail_probe("object_untrusted");
    goto done;
  }
  char digest[65];
  if (edr_sha256_hex(bytes, byte_len, digest) != 0 ||
      strcmp(digest, EDR_LINUX_EBPF_PROBE_OBJECT_SHA256) != 0) {
    rc = fail_probe("object_untrusted");
    goto done;
  }

  char resolved_btf[512] = {0};
  char btf_source[16] = {0};
  if (btf_path) {
    if (!edr_linux_btf_file_valid(btf_path, 1)) {
      rc = fail_probe("kernel_btf_unavailable");
      goto done;
    }
    snprintf(resolved_btf, sizeof(resolved_btf), "%s", btf_path);
    snprintf(btf_source, sizeof(btf_source), "%s", "custom_btf");
  } else {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    (void)uname(&uts);
    if (edr_linux_btf_resolve(uts.release, getenv("EDR_LINUX_BTF_PATH"),
                              resolved_btf, sizeof(resolved_btf),
                              btf_source, sizeof(btf_source)) != 0) {
      rc = fail_probe("kernel_btf_unavailable");
      goto done;
    }
  }

  LIBBPF_OPTS(bpf_object_open_opts, open_opts);
  if (strcmp(btf_source, "custom_btf") == 0) {
    open_opts.btf_custom_path = resolved_btf;
  }
  s.object = bpf_object__open_mem(bytes, byte_len, &open_opts);
  if (libbpf_get_error(s.object)) {
    errno = (int)-libbpf_get_error(s.object);
    s.object = NULL;
    rc = fail_probe("load_failed");
    goto done;
  }

  int load_rc = bpf_object__load(s.object);
  if (load_rc != 0) {
    errno = load_rc < 0 ? -load_rc : EIO;
    rc = fail_probe("load_failed");
    goto done;
  }

  struct bpf_map *config_map = bpf_object__find_map_by_name(s.object, "config");
  struct bpf_map *stats_map = bpf_object__find_map_by_name(s.object, "stats");
  struct bpf_map *events_map = bpf_object__find_map_by_name(s.object, "events");
  if (!config_map || !stats_map || !events_map ||
      bpf_map__value_size(config_map) != sizeof(struct edr_probe_config) ||
      bpf_map__value_size(stats_map) != sizeof(uint64_t) ||
      bpf_map__max_entries(stats_map) != EDR_PROBE_STAT_COUNT) {
    rc = fail_probe("load_failed");
    goto done;
  }
  s.config_fd = bpf_map__fd(config_map);

  /* Confirm required programs are present even during --check. */
  const char *required_names[] = {"tp_exec", "tp_exit", "tp_enter_connect", "tp_exit_connect"};
  for (size_t i = 0; i < sizeof(required_names) / sizeof(required_names[0]); i++) {
    if (!bpf_object__find_program_by_name(s.object, required_names[i])) {
      rc = fail_probe("load_failed");
      goto done;
    }
  }

  if (s.check_only) {
    alarm(0);
    rc = 0;
    goto done;
  }

  unsigned required_attached = 0;
  struct bpf_program *prog = NULL;
  while ((prog = bpf_object__next_program(s.object, prog)) != NULL) {
    const char *pname = bpf_program__name(prog);
    int req = is_required_program(pname);
    if (s.link_count >= MAX_LINKS) {
      if (req) {
        rc = fail_probe("attach_failed");
        goto done;
      }
      fprintf(stderr, "native core probe: link limit reached, skipping optional %s\n",
              pname ? pname : "unknown");
      continue;
    }
    struct bpf_link *link = bpf_program__attach(prog);
    if (libbpf_get_error(link)) {
      int err = (int)-libbpf_get_error(link);
      if (req) {
        errno = err;
        rc = fail_probe("attach_failed");
        goto done;
      }
      fprintf(stderr, "native core probe: optional tracepoint %s unavailable (errno=%d)\n",
              pname ? pname : "unknown", err);
      continue;
    }
    s.links[s.link_count++] = link;
    if (req) {
      required_attached++;
    }
  }
  if (required_attached != sizeof(required_names) / sizeof(required_names[0])) {
    rc = fail_probe("attach_failed");
    goto done;
  }

  s.ring = ring_buffer__new(bpf_map__fd(events_map), handle_event, &s, NULL);
  if (!s.ring) {
    rc = fail_probe("load_failed");
    goto done;
  }

  uint32_t zero = 0;
  struct edr_probe_config active_cfg = {1u, 0u};
  if (bpf_map_update_elem(s.config_fd, &zero, &active_cfg, BPF_ANY) != 0) {
    rc = fail_probe("load_failed");
    goto done;
  }
  alarm(0);

  rc = 0;
  while (!g_stopped && !s.output_failed) {
    int pr = ring_buffer__poll(s.ring, 100);
    if (pr < 0 && pr != -EINTR) {
      fprintf(stderr, "native core probe: ringbuf poll failed (err=%d)\n", pr);
      rc = 1;
      break;
    }
  }

  if (g_stopped && !s.output_failed) {
    struct edr_probe_config stop_cfg = {0u, 0u};
    (void)bpf_map_update_elem(s.config_fd, &zero, &stop_cfg, BPF_ANY);
    (void)ring_buffer__consume(s.ring);
  }
  if (s.output_failed) {
    fprintf(stderr, "native core probe: output_failed (errno=%d)\n", errno);
    rc = 1;
  }

done:
  alarm(0);
  cleanup_session(&s);
  free(bytes);
  return rc;
}
