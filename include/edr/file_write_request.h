#ifndef EDR_FILE_WRITE_REQUEST_H
#define EDR_FILE_WRITE_REQUEST_H

#include <stddef.h>
#include <stdint.h>

#define EDR_FILE_WRITE_HISTORY_ROOT_ENV "EDR_FILE_WRITE_HISTORY_PILOT_ROOT"
#define EDR_FILE_WRITE_HISTORY_PATH_CAP 1024u

/* Windows Kernel-File Event 16 describes the write request. Unknown values
 * have no surrogate in FileKey, FileObject, or a reopened path. */
typedef struct {
  uint64_t provider_byte_offset;
  uint32_t requested_bytes;
  uint32_t io_flags;
  uint8_t observed;
  uint8_t event_version;
} EdrFileWriteRequest;

static inline int edr_file_write_path_separator(char c) { return c == '\\' || c == '/'; }

static inline unsigned char edr_file_write_path_fold(unsigned char c) {
  if (edr_file_write_path_separator((char)c)) return '/';
  if (c >= 'A' && c <= 'Z') return (unsigned char)(c + ('a' - 'A'));
  return c;
}

static inline int edr_file_write_path_dot_segment(const char *path) {
  for (const char *p = path; *p; ++p) {
    if (edr_file_write_path_separator(*p) && p[1] == '.') {
      const char *end = p + (p[2] == '.' ? 3 : 2);
      if (!*end || edr_file_write_path_separator(*end)) return 1;
    }
  }
  return 0;
}

/* Compare path components on the exact same boundary as the sidecar writer.
 * Only an absolute drive directory selects observations. */
static inline size_t edr_file_write_scope_length(const char *root) {
  if (!root) return 0;
  size_t n = 0;
  while (n < EDR_FILE_WRITE_HISTORY_PATH_CAP && root[n]) ++n;
  if (n < 4u || n >= EDR_FILE_WRITE_HISTORY_PATH_CAP ||
      !((root[0] >= 'A' && root[0] <= 'Z') || (root[0] >= 'a' && root[0] <= 'z')) ||
      root[1] != ':' || !edr_file_write_path_separator(root[2]) ||
      edr_file_write_path_dot_segment(root)) return 0;
  while (n > 3u && edr_file_write_path_separator(root[n - 1u])) --n;
  return n > 3u ? n : 0u;
}

static inline int edr_file_write_path_in_scope(const char *path, const char *root, size_t n) {
  if (!path || !root || !n) return 0;
  for (size_t i = 0; i < n; ++i) {
    if (!path[i] ||
        edr_file_write_path_fold((unsigned char)path[i]) != edr_file_write_path_fold((unsigned char)root[i]))
      return 0;
  }
  return edr_file_write_path_separator(path[n]) && path[n + 1u] && !edr_file_write_path_dot_segment(path);
}

#endif
