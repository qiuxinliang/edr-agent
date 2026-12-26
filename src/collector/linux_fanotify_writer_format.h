#ifndef EDR_LINUX_FANOTIFY_WRITER_FORMAT_H
#define EDR_LINUX_FANOTIFY_WRITER_FORMAT_H

#include "edr/linux_file_writer_status.h"
#include <errno.h>
#include <inttypes.h>
#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define EDR_FANOTIFY_SCOPES_MAX 32u
#define EDR_FANOTIFY_PATH_MAX 256u
#define EDR_FANOTIFY_EXE_MAX 64u
#define EDR_FANOTIFY_JSON_SAFE_MAX UINT64_C(9007199254740991)

static inline int edr_fanotify_canonical_path(const char *path) {
  if (!path) return 0;
  size_t n = strlen(path);
  if (n < 2u || n >= EDR_FANOTIFY_PATH_MAX || path[0] != '/' || path[n - 1u] == '/') return 0;
  for (size_t i = 0; i < n; i++) {
    unsigned char c = (unsigned char)path[i];
    if (c < 32u || c == 127u) return 0;
  }
  const char *start = path + 1;
  while (*start) {
    const char *end = strchr(start, '/');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (!len || (len == 1u && start[0] == '.') ||
        (len == 2u && start[0] == '.' && start[1] == '.')) return 0;
    if (!end) break;
    start = end + 1;
  }
  return 1;
}

static inline int edr_fanotify_scope_match(const char *path, const char *const *scopes, size_t count) {
  if (!edr_fanotify_canonical_path(path) || !scopes || !count) return 0;
  for (size_t i = 0; i < count; i++) {
    const char *s = scopes[i];
    if (!s || !s[0]) continue;
    size_t slen = strlen(s);
    if (strncmp(path, s, slen) == 0 && path[slen] == '/') return 1;
  }
  return 0;
}

/* Parse field 22 (starttime in clock ticks) from /proc/<pid>/stat, skipping
 * the parenthesized comm field via the LAST ')' so spaces/parens stay safe. */
static inline int edr_fanotify_parse_proc_stat_starttime(const char *stat_line, uint64_t *ticks_out) {
  if (!stat_line || !ticks_out) return -1;
  const char *rparen = strrchr(stat_line, ')');
  if (!rparen || rparen[1] != ' ') return -1;
  const char *p = rparen + 2;
  /* After ") ", the first token is field 3 (state). Field 22 is index 19 (0-based). */
  unsigned field = 3u;
  while (*p) {
    while (*p == ' ' || *p == '\t') p++;
    if (!*p) break;
    if (field == 22u) {
      if (*p < '0' || *p > '9') return -1;
      char *end = NULL;
      errno = 0;
      unsigned long long val = strtoull(p, &end, 10);
      if (errno || !end || (*end != ' ' && *end != '\t' && *end != '\n' && *end != '\r' && *end != '\0') ||
          val == 0ULL) return -1;
      *ticks_out = (uint64_t)val;
      return 0;
    }
    while (*p && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    field++;
  }
  return -1;
}

static inline int edr_fanotify_hex_cstr(const char *text, size_t max_with_nul, char *out, size_t out_cap) {
  if (!text || !out) return -1;
  size_t len = strlen(text);
  if (len == 0u || len + 1u > max_with_nul) return -1;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)text[i];
    if (c < 32u || c == 127u) return -1;
  }
  size_t needed = (len + 1u) * 2u + 1u;
  if (out_cap < needed) return -1;
  static const char digits[] = "0123456789abcdef";
  for (size_t i = 0; i <= len; i++) {
    unsigned char b = (unsigned char)text[i];
    out[i * 2u] = digits[b >> 4];
    out[i * 2u + 1u] = digits[b & 0x0fu];
  }
  out[(len + 1u) * 2u] = '\0';
  return 0;
}

static inline int edr_fanotify_format_write_event(uint32_t pid, uint64_t start_ns,
                                                  uint64_t event_boot_ns, uint64_t bytes,
                                                  uint64_t dev, uint64_t inode,
                                                  const char *path, const char *exe_base,
                                                  char *out, size_t cap) {
  if (!out || !cap || !pid || pid > (uint32_t)INT_MAX || !start_ns ||
      event_boot_ns < start_ns || !bytes || bytes > (uint64_t)INT_MAX ||
      !inode || !edr_fanotify_canonical_path(path) || !exe_base || !exe_base[0] ||
      strchr(exe_base, '/') || !strcmp(exe_base, ".") || !strcmp(exe_base, "..")) {
    return -1;
  }
  char path_hex[EDR_FANOTIFY_PATH_MAX * 2u + 1u];
  char exe_hex[EDR_FANOTIFY_EXE_MAX * 2u + 1u];
  if (edr_fanotify_hex_cstr(path, EDR_FANOTIFY_PATH_MAX, path_hex, sizeof(path_hex)) != 0 ||
      edr_fanotify_hex_cstr(exe_base, EDR_FANOTIFY_EXE_MAX, exe_hex, sizeof(exe_hex)) != 0) {
    return -1;
  }
  int n = snprintf(
      out, cap,
      "{\"schema\":\"edr.linux.file_write.v1\",\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
      ",\"start_ns\":\"%" PRIu64 "\",\"task_start_ns\":\"%" PRIu64
      "\",\"event_boot_ns\":\"%" PRIu64 "\",\"bytes\":%" PRIu64
      ",\"operation\":\"write\",\"dev\":\"%" PRIu64 "\",\"inode\":\"%" PRIu64
      "\",\"path_hex\":\"%s\",\"exe_name_hex\":\"%s\",\"complete\":true}\n",
      pid, pid, start_ns, start_ns, event_boot_ns, bytes, dev, inode, path_hex, exe_hex);
  if (n <= 0 || (size_t)n >= cap) {
    out[0] = '\0';
    return -1;
  }
  return n;
}

static inline int edr_fanotify_format_exited_write_event(uint32_t pid,
                                                         uint64_t event_boot_ns,
                                                         uint64_t bytes,
                                                         uint64_t dev,
                                                         uint64_t inode,
                                                         const char *path,
                                                         char *out,
                                                         size_t cap) {
  if (!out || !cap || !pid || pid > (uint32_t)INT_MAX || !event_boot_ns ||
      !bytes || bytes > (uint64_t)INT_MAX || !inode ||
      !edr_fanotify_canonical_path(path)) {
    return -1;
  }
  char path_hex[EDR_FANOTIFY_PATH_MAX * 2u + 1u];
  if (edr_fanotify_hex_cstr(path, EDR_FANOTIFY_PATH_MAX, path_hex, sizeof(path_hex)) != 0) {
    return -1;
  }
  int n = snprintf(
      out, cap,
      "{\"schema\":\"edr.linux.file_write.exited.v1\",\"pid\":%" PRIu32
      ",\"tid\":%" PRIu32 ",\"event_boot_ns\":\"%" PRIu64
      "\",\"bytes\":%" PRIu64 ",\"operation\":\"write\",\"dev\":\"%" PRIu64
      "\",\"inode\":\"%" PRIu64 "\",\"path_hex\":\"%s\","
      "\"identity_state\":\"exited\",\"complete\":true}\n",
      pid, pid, event_boot_ns, bytes, dev, inode, path_hex);
  if (n <= 0 || (size_t)n >= cap) {
    out[0] = '\0';
    return -1;
  }
  return n;
}

static inline int edr_fanotify_format_status(const char *state, const char *cause,
                                             uint64_t events, uint64_t dropped,
                                             int dropped_unknown, unsigned scope_count,
                                             char *out, size_t cap) {
  if (!out || !cap || !edr_linux_writer_state(state) || !edr_linux_writer_probe_cause(cause) ||
      (dropped_unknown && !strcmp(state, "ready")) ||
      events > EDR_FANOTIFY_JSON_SAFE_MAX || dropped > EDR_FANOTIFY_JSON_SAFE_MAX) {
    return -1;
  }
  char dropped_buf[32];
  if (dropped_unknown) strcpy(dropped_buf, "null");
  else snprintf(dropped_buf, sizeof(dropped_buf), "%" PRIu64, dropped);
  int n = snprintf(
      out, cap,
      "{\"schema\":\"edr.linux.file_write.status.v1\",\"state\":\"%s\","
      "\"cause\":\"%s\",\"events\":%" PRIu64 ",\"dropped\":%s,\"scope_count\":%u}\n",
      state, cause, events, dropped_buf, scope_count);
  if (n <= 0 || (size_t)n >= cap) {
    out[0] = '\0';
    return -1;
  }
  return n;
}

#endif
