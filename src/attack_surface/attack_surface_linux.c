#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "attack_surface_linux.h"

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#ifdef __linux__
#include <sys/syscall.h>
#endif
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static long long monotonic_ms(void) {
  struct timespec now;
  if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
  return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int close_inherited(int max_fd) {
#ifdef SYS_close_range
  if (syscall(SYS_close_range, 3u, ~0u, 0u) == 0) return 1;
#endif
  if (max_fd < 0) return 0;
  for (int fd = 3; fd < max_fd; ++fd) close(fd);
  return 1;
}

EdrSurfaceRead edr_surface_capture(const char *const argv[], char *out, size_t cap) {
  if (cap < 2) return EDR_SURFACE_READ_FAILED;
  out[0] = 0;
  long long start = monotonic_ms();
  struct rlimit limit;
  if (start < 0 || getrlimit(RLIMIT_NOFILE, &limit) != 0) {
    return EDR_SURFACE_READ_FAILED;
  }
  int max_fd = limit.rlim_max > INT_MAX ? -1 : (int)limit.rlim_max;
  int pipes[2];
#ifdef __linux__
  if (pipe2(pipes, O_CLOEXEC) != 0) return EDR_SURFACE_READ_FAILED;
#else
  if (pipe(pipes) != 0) return EDR_SURFACE_READ_FAILED;
#endif
  for (int i = 0; i < 2; ++i) {
    if (pipes[i] > STDERR_FILENO) continue;
    int spare = fcntl(pipes[i], F_DUPFD_CLOEXEC, 3);
    if (spare < 0) {
      close(pipes[0]);
      close(pipes[1]);
      return EDR_SURFACE_READ_FAILED;
    }
    close(pipes[i]);
    pipes[i] = spare;
  }
  if (fcntl(pipes[0], F_SETFD, FD_CLOEXEC) < 0 || fcntl(pipes[1], F_SETFD, FD_CLOEXEC) < 0 ||
      fcntl(pipes[0], F_SETFL, O_NONBLOCK) < 0) {
    close(pipes[0]);
    close(pipes[1]);
    return EDR_SURFACE_READ_FAILED;
  }
  pid_t child = fork();
  if (child < 0) {
    close(pipes[0]);
    close(pipes[1]);
    return EDR_SURFACE_READ_FAILED;
  }
  if (child == 0) {
    (void)setpgid(0, 0);
    close(pipes[0]);
    int null = open("/dev/null", O_RDWR);
    if (null < 0 || dup2(null, STDIN_FILENO) < 0 || dup2(null, STDERR_FILENO) < 0 ||
        dup2(pipes[1], STDOUT_FILENO) < 0) _exit(126);
    if (!close_inherited(max_fd)) _exit(126);
    execvp(argv[0], (char *const *)argv);
    _exit(errno == ENOENT ? 127 : 126);
  }
  (void)setpgid(child, child);
  close(pipes[1]);

  int status = 0, eof = 0, exited = 0, clipped = 0;
  size_t used = 0;
  long long now;
  while ((now = monotonic_ms()) >= 0 && now - start < 5000) {
    struct pollfd input = {pipes[0], POLLIN, 0};
    int ready = poll(&input, eof ? 0 : 1, 20);
    if (ready < 0 && errno != EINTR) break;
    if (ready > 0) {
      char buf[4096];
      ssize_t got = read(pipes[0], buf, sizeof(buf));
      if (got == 0) eof = 1;
      else if (got > 0) {
        size_t room = cap - used - 1;
        size_t take = (size_t)got < room ? (size_t)got : room;
        memcpy(out + used, buf, take);
        used += take;
        clipped |= (size_t)got > take;
      } else if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
    }
    if (eof) {
      pid_t ended = waitpid(child, &status, WNOHANG);
      if (ended < 0 && errno != EINTR) break;
      exited = ended == child;
    }
    if (exited && eof) break;
  }
  close(pipes[0]);
  if (!exited || !eof) {
    if (!exited) {
      if (kill(-child, SIGKILL) != 0) (void)kill(child, SIGKILL);
      while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
    }
    out[0] = 0;
    return EDR_SURFACE_READ_FAILED;
  }
  if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
    out[0] = 0;
    return WIFEXITED(status) && WEXITSTATUS(status) == 127
         ? EDR_SURFACE_READ_MISSING : EDR_SURFACE_READ_FAILED;
  }
  out[used] = 0;
  if (clipped) {
    char *last_line = strrchr(out, '\n');
    if (last_line) last_line[1] = 0;
    else out[0] = 0;
  }
  return clipped ? EDR_SURFACE_READ_PARTIAL : EDR_SURFACE_READ_OK;
}

static int split_address(const char *text, char *address, size_t cap, int *port) {
  const char *split = strrchr(text, ':');
  if (!split || split == text) return 0;
  size_t len = (size_t)(split - text);
  if (text[0] == '[' && split[-1] == ']') {
    ++text;
    len -= 2;
  }
  if (len == 0 || len >= cap) return 0;
  char *end;
  long number = strcmp(split + 1, "*") == 0 ? 0 : strtol(split + 1, &end, 10);
  if (strcmp(split + 1, "*") != 0 && (end == split + 1 || *end || number < 0 || number > 65535)) {
    return 0;
  }
  memcpy(address, text, len);
  address[len] = 0;
  *port = (int)number;
  return 1;
}

static void ss_process(const char *tail, EdrSurfaceSocket *row) {
  const char *owner = strstr(tail, "users:((\"");
  if (!owner) return;
  owner += strlen("users:((\"");
  const char *end = strchr(owner, '"');
  if (!end || (size_t)(end - owner) >= sizeof(row->process) || strncmp(end, "\",pid=", 6)) return;
  int pid = -1;
  if (sscanf(end + 6, "%d", &pid) != 1 || pid <= 0) return;
  row->pid = pid;
  memcpy(row->process, owner, (size_t)(end - owner));
}

static int socket_row(char *line, int netstat, EdrSurfaceSocket *row) {
  char protocol[16], state[32] = {0}, local[128], peer[128];
  int tail = 0;
  if (sscanf(line, "%15s", protocol) != 1) return 0;
  int tcp = strcmp(protocol, "tcp") == 0 || strcmp(protocol, "tcp6") == 0;
  if (!tcp && strcmp(protocol, "udp") != 0 && strcmp(protocol, "udp6") != 0) return 0;
  if (netstat) {
    if (sscanf(line, "%*15s %*u %*u %127s %127s %n", local, peer, &tail) != 2 || !tail) return -1;
    if (tcp) {
      int offset = 0;
      if (sscanf(line + tail, "%31s %n", state, &offset) != 1) return -1;
      tail += offset;
    }
  } else if (sscanf(line, "%*15s %31s %*u %*u %127s %127s %n", state, local, peer, &tail) != 3 || !tail) {
    return -1;
  }
  if (!split_address(local, row->local, sizeof(row->local), &row->local_port) ||
      !split_address(peer, row->peer, sizeof(row->peer), &row->peer_port)) return -1;
  row->listening = tcp ? strcmp(state, "LISTEN") == 0 : row->peer_port == 0;
  if (row->listening ? row->local_port == 0 :
      row->peer_port == 0 || (tcp && strcmp(state, "ESTAB") != 0 && strcmp(state, "ESTABLISHED") != 0)) return 0;
  memcpy(row->protocol, tcp ? "tcp" : "udp", 4);
  if (strchr(row->local, ':') || strchr(row->peer, ':') || protocol[3] == '6') {
    row->protocol[3] = '6';
  }
  row->pid = -1;
  if (!netstat) {
    ss_process(line + tail, row);
  } else {
    const char *owner = line + tail;
    if (!tcp && (strncmp(owner, "ESTABLISHED ", 12) == 0 || strncmp(owner, "CONNECTED ", 10) == 0)) {
      owner = strchr(owner, ' ') + 1;
    }
    int pid = -1;
    if (sscanf(owner, "%d/%159s", &pid, row->process) == 2 && pid > 0) row->pid = pid;
    else row->process[0] = 0;
  }
  return 1;
}

EdrSurfaceRead edr_surface_read_sockets(EdrSurfaceSocketVisit visit, void *user) {
  enum { SOCKET_OUTPUT_MAX = 512 * 1024 };
  char *out = malloc(SOCKET_OUTPUT_MAX);
  if (!out) return EDR_SURFACE_READ_FAILED;
  const char *const cmd_ss[] = {"ss", "-tuanp", NULL};
  const char *const cmd_netstat[] = {"netstat", "-tuanp", NULL};
  EdrSurfaceRead result = edr_surface_capture(cmd_ss, out, SOCKET_OUTPUT_MAX);
  int netstat = result != EDR_SURFACE_READ_OK && result != EDR_SURFACE_READ_PARTIAL;
  if (netstat) result = edr_surface_capture(cmd_netstat, out, SOCKET_OUTPUT_MAX);
  if (result == EDR_SURFACE_READ_OK || result == EDR_SURFACE_READ_PARTIAL) {
    char *next = NULL;
    for (char *line = strtok_r(out, "\n", &next); line; line = strtok_r(NULL, "\n", &next)) {
      EdrSurfaceSocket row = {0};
      int parsed = socket_row(line, netstat, &row);
      if (parsed < 0) result = EDR_SURFACE_READ_PARTIAL;
      if (parsed > 0) visit(&row, user);
    }
  }
  free(out);
  return result;
}
#endif
