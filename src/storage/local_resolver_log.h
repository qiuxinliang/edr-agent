/* Only an existing, locally administered dedicated log is eligible. Never enable logging.
 * A snapshot belongs only to this cache lifetime and this agent identity. */
#pragma once

#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

typedef struct {
  char tenant[128], endpoint[128];
  dev_t device;
  ino_t inode;
  off_t start;
  time_t since;
  int enabled;
} LocalResolverScope;

/* An unset variable discovers the standard log. An explicit empty value
 * or "off" disables discovery. No value ever supplies a path to openat. */
static inline int resolver_log_policy(const char *setting) {
  if (!setting || !strcmp(setting, "/var/log/dnsmasq.log")) return 1;
  if (!*setting || !strcasecmp(setting, "off")) return 0;
  return -1;
}

static inline int resolver_log_open(struct stat *info) {
  const char *parts[] = {"/var", "log", "dnsmasq.log"};
  int dir = AT_FDCWD;
  for (size_t i = 0; i < 3; ++i) {
    int fd = openat(dir, parts[i], O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOFOLLOW |
                                  (i < 2 ? O_DIRECTORY : 0));
    if (dir != AT_FDCWD) close(dir);
    if (fd < 0) return -1;
    if (fstat(fd, info) || info->st_uid != 0 || (info->st_mode & (S_IWGRP | S_IWOTH)) ||
        (i == 2 && (!S_ISREG(info->st_mode) || info->st_nlink != 1))) {
      close(fd);
      return -1;
    }
    dir = fd;
  }
  return dir;
}

static inline void resolver_start_at_end(LocalResolverScope *scope, const struct stat *info) {
  scope->device = info->st_dev;
  scope->inode = info->st_ino;
  scope->start = info->st_size;
  /* The log carries whole seconds. Discard the ambiguous first second. */
  time_t now = time(NULL);
  scope->since = now > 0 ? now + 1 : 0;
}

/* Standard file format, not forwarded replies or the resolver's cache dump.
 * Report neither the resolver's PID nor the requesting IP as a process. */
static inline int resolver_query_line(const char *line, time_t now, char domain[254], int64_t *ts) {
  char month[4], kind[17], client[46], trailing;
  int day, hour, min, sec;
  if (sscanf(line, "%3[A-Za-z] %2d %2d:%2d:%2d dnsmasq[%*10[0-9]]: query[%16[A-Za-z0-9]] "
                   "%253[A-Za-z0-9_.-] from %45[0-9a-fA-F:.]%c",
             month, &day, &hour, &min, &sec, kind, domain, client, &trailing) != 8 ||
      (strcmp(client, "127.0.0.1") && strcmp(client, "::1"))) return 0;
  size_t label = 0;
  for (const char *s = domain; *s; ++s) {
    if (*s == '.') {
      if (!label) return 0;
      label = 0;
    } else if (++label > 63) return 0;
  }
  if (!label) return 0;
  struct tm local;
  if (!localtime_r(&now, &local)) return 0;
  const char *months = "JanFebMarAprMayJunJulAugSepOctNovDec";
  const char *m = strstr(months, month);
  if (!m || strlen(month) != 3 || (m-months)%3) return 0;
  int mon = (int)(m - months) / 3;
  if (!local.tm_mon && mon == 11) --local.tm_year;
  local.tm_mon = mon;
  local.tm_mday = day;
  local.tm_hour = hour;
  local.tm_min = min;
  local.tm_sec = sec;
  local.tm_isdst = -1;
  time_t observed = mktime(&local);
  if (observed <= 0 || observed > now || local.tm_mon != mon || local.tm_mday != day ||
      local.tm_hour != hour || local.tm_min != min || local.tm_sec != sec) return 0;
  /* Do not guess the offset in the repeated hour of a DST transition. */
  struct tm alternate = local;
  alternate.tm_isdst = !local.tm_isdst;
  time_t other = mktime(&alternate);
  if (other != (time_t)-1 && other != observed && alternate.tm_mon == mon && alternate.tm_mday == day &&
      alternate.tm_hour == hour && alternate.tm_min == min && alternate.tm_sec == sec) return 0;
  *ts = (int64_t)observed * INT64_C(1000000000);
  return 1;
}
