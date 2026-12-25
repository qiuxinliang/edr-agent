#ifndef EDR_CORE_AGENT_STORAGE_FOOTPRINT_H
#define EDR_CORE_AGENT_STORAGE_FOOTPRINT_H

/* Bounded, symlink-safe total Agent disk footprint sampler.
 * Refreshes at most every 5 minutes and NEVER acquires evidence_cache_lock().
 * On Windows, ProgramData\FDSecurity excludes evidence/queue/logs dirs so
 * total_bytes never double-counts overlapping roots.
 */

#include "edr/config.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <dirent.h>
#include <pthread.h>
#include <sys/stat.h>
#endif

#define EDR_FOOTPRINT_REFRESH_MS 300000ULL
#define EDR_FOOTPRINT_MAX_DEPTH 4u
#define EDR_FOOTPRINT_MAX_ENTRIES 2048u

typedef struct {
  uint64_t evidence_bytes;
  uint64_t queue_bytes;
  uint64_t logs_bytes;
  uint64_t program_data_other_bytes;
  uint64_t total_bytes;
  uint8_t truncated;
  uint8_t sampled;
} EdrAgentStorageFootprint;

static inline void edr_fp_parent_dir(const char *path, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!path || !path[0]) return;
  size_t len = strlen(path);
  size_t last_sep = len;
  for (size_t i = 0u; i < len; ++i) {
    if (path[i] == '\\' || path[i] == '/') last_sep = i;
  }
  if (last_sep == len || last_sep == 0u) return;
  if (last_sep >= cap) last_sep = cap - 1u;
  memcpy(out, path, last_sep);
  out[last_sep] = '\0';
}

static inline int edr_fp_path_eq(const char *a, const char *b) {
  if (!a || !b || !a[0] || !b[0]) return 0;
  size_t ia = 0u, ib = 0u;
  while (a[ia] && b[ib]) {
    unsigned char ca = (unsigned char)a[ia];
    unsigned char cb = (unsigned char)b[ib];
    if (ca == '/') ca = '\\';
    if (cb == '/') cb = '\\';
#ifdef _WIN32
    ca = (unsigned char)tolower(ca);
    cb = (unsigned char)tolower(cb);
#endif
    if (ca != cb) return 0;
    ++ia;
    ++ib;
  }
  while (a[ia] == '/' || a[ia] == '\\') ++ia;
  while (b[ib] == '/' || b[ib] == '\\') ++ib;
  return a[ia] == '\0' && b[ib] == '\0';
}

static inline int edr_fp_is_excluded(const char *path, const char *const *exclude_dirs,
                                     size_t exclude_count) {
  for (size_t i = 0u; i < exclude_count; ++i) {
    if (exclude_dirs[i] && exclude_dirs[i][0] && edr_fp_path_eq(path, exclude_dirs[i])) {
      return 1;
    }
  }
  return 0;
}

static inline void edr_fp_walk(const char *dir, const char *const *exclude_dirs,
                               size_t exclude_count, uint32_t depth, uint32_t max_depth,
                               uint32_t *entries, uint32_t max_entries,
                               uint64_t *out_bytes, uint8_t *out_truncated) {
  if (!dir || !dir[0] || depth > max_depth) return;
  if (*entries >= max_entries) {
    *out_truncated = 1u;
    return;
  }
  if (depth > 0u && edr_fp_is_excluded(dir, exclude_dirs, exclude_count)) return;

#ifdef _WIN32
  char pattern[1024];
  size_t dlen = strlen(dir);
  int need_sep = (dlen > 0u && dir[dlen - 1u] != '\\' && dir[dlen - 1u] != '/');
  int pn = snprintf(pattern, sizeof(pattern), "%s%s*", dir, need_sep ? "\\" : "");
  if (pn <= 0 || (size_t)pn >= sizeof(pattern)) {
    *out_truncated = 1u;
    return;
  }
  wchar_t wpattern[1024];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, pattern, -1, wpattern, 1024)) return;
  WIN32_FIND_DATAW fd;
  HANDLE h = FindFirstFileW(wpattern, &fd);
  if (h == INVALID_HANDLE_VALUE) return;
  do {
    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
    if (++(*entries) > max_entries) {
      *out_truncated = 1u;
      break;
    }
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
    if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
      if (depth >= max_depth) {
        *out_truncated = 1u;
        continue;
      }
      char name[512];
      if (!WideCharToMultiByte(CP_UTF8, 0, fd.cFileName, -1, name, (int)sizeof(name), NULL, NULL)) {
        continue;
      }
      char child[1024];
      int cn = snprintf(child, sizeof(child), "%s%s%s", dir, need_sep ? "\\" : "", name);
      if (cn <= 0 || (size_t)cn >= sizeof(child)) {
        *out_truncated = 1u;
        continue;
      }
      edr_fp_walk(child, exclude_dirs, exclude_count, depth + 1u, max_depth,
                  entries, max_entries, out_bytes, out_truncated);
    } else {
      uint64_t sz = ((uint64_t)fd.nFileSizeHigh << 32) | (uint64_t)fd.nFileSizeLow;
      *out_bytes += sz;
    }
  } while (FindNextFileW(h, &fd));
  FindClose(h);
#else
  DIR *dp = opendir(dir);
  if (!dp) return;
  size_t dlen = strlen(dir);
  int need_sep = (dlen > 0u && dir[dlen - 1u] != '/');
  struct dirent *de;
  while ((de = readdir(dp)) != NULL) {
    if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
    if (++(*entries) > max_entries) {
      *out_truncated = 1u;
      break;
    }
    char child[1024];
    int cn = snprintf(child, sizeof(child), "%s%s%s", dir, need_sep ? "/" : "", de->d_name);
    if (cn <= 0 || (size_t)cn >= sizeof(child)) {
      *out_truncated = 1u;
      continue;
    }
    struct stat st;
    if (lstat(child, &st) != 0) continue;
    if (S_ISLNK(st.st_mode)) continue;
    if (S_ISDIR(st.st_mode)) {
      if (depth >= max_depth) {
        *out_truncated = 1u;
        continue;
      }
      edr_fp_walk(child, exclude_dirs, exclude_count, depth + 1u, max_depth,
                  entries, max_entries, out_bytes, out_truncated);
    } else if (S_ISREG(st.st_mode) && st.st_size > 0) {
      *out_bytes += (uint64_t)st.st_size;
    }
  }
  closedir(dp);
#endif
}

static inline void edr_footprint_dir_bytes(const char *dir, const char *const *exclude_dirs,
                                           size_t exclude_count, uint32_t max_depth,
                                           uint32_t max_entries, uint64_t *out_bytes,
                                           uint8_t *out_truncated) {
  if (out_bytes) *out_bytes = 0u;
  if (out_truncated) *out_truncated = 0u;
  if (!dir || !dir[0] || !out_bytes || !out_truncated) return;
  uint32_t entries = 0u;
  edr_fp_walk(dir, exclude_dirs, exclude_count, 0u, max_depth,
              &entries, max_entries, out_bytes, out_truncated);
}

static inline uint64_t edr_fp_file_bytes_nosym(const char *path) {
  if (!path || !path[0]) return 0u;
#ifdef _WIN32
  wchar_t wpath[1024];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wpath, 1024)) return 0u;
  WIN32_FILE_ATTRIBUTE_DATA fad;
  if (!GetFileAttributesExW(wpath, GetFileExInfoStandard, &fad)) return 0u;
  if (fad.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) return 0u;
  return ((uint64_t)fad.nFileSizeHigh << 32) | (uint64_t)fad.nFileSizeLow;
#else
  struct stat st;
  if (lstat(path, &st) != 0) return 0u;
  if (!S_ISREG(st.st_mode) || st.st_size <= 0) return 0u;
  return (uint64_t)st.st_size;
#endif
}

/* Sums a SQLite DB file and its sidecars (-wal, -shm, -journal, .lock). */
static inline uint64_t edr_fp_db_family_bytes(const char *db_path) {
  static const char *const kSuffixes[] = { "", "-wal", "-shm", "-journal", ".lock" };
  if (!db_path || !db_path[0]) return 0u;
  uint64_t total = 0u;
  for (size_t i = 0u; i < sizeof(kSuffixes) / sizeof(kSuffixes[0]); ++i) {
    char p[1024];
    int n = snprintf(p, sizeof(p), "%s%s", db_path, kSuffixes[i]);
    if (n > 0 && (size_t)n < sizeof(p)) {
      total += edr_fp_file_bytes_nosym(p);
    }
  }
  return total;
}

static inline void edr_fp_canonical_dir(const char *path, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (!path || !path[0]) return;
#ifndef _WIN32
  char *resolved = realpath(path, NULL);
  if (resolved != NULL) {
    size_t n = strlen(resolved);
    if (n >= cap) n = cap - 1u;
    memcpy(out, resolved, n);
    out[n] = '\0';
    free(resolved);
    return;
  }
#endif
  size_t n = strlen(path);
  if (n >= cap) n = cap - 1u;
  memcpy(out, path, n);
  out[n] = '\0';
}

static inline void edr_agent_storage_footprint_get(const EdrConfig *cfg, uint64_t now_mono_ms,
                                                   int force_refresh,
                                                   EdrAgentStorageFootprint *out) {
#ifdef _WIN32
  static SRWLOCK s_fp_lock = SRWLOCK_INIT;
#else
  static pthread_mutex_t s_fp_lock = PTHREAD_MUTEX_INITIALIZER;
#endif
  static EdrAgentStorageFootprint s_cached;
  static uint64_t s_last_mono_ms;
  if (!out) return;

#ifdef _WIN32
  AcquireSRWLockExclusive(&s_fp_lock);
#else
  pthread_mutex_lock(&s_fp_lock);
#endif
  if (!force_refresh && s_cached.sampled && now_mono_ms >= s_last_mono_ms &&
      (now_mono_ms - s_last_mono_ms) < EDR_FOOTPRINT_REFRESH_MS) {
    *out = s_cached;
#ifdef _WIN32
    ReleaseSRWLockExclusive(&s_fp_lock);
#else
    pthread_mutex_unlock(&s_fp_lock);
#endif
    return;
  }
#ifdef _WIN32
  ReleaseSRWLockExclusive(&s_fp_lock);
#else
  pthread_mutex_unlock(&s_fp_lock);
#endif

  EdrAgentStorageFootprint fp;
  memset(&fp, 0, sizeof(fp));
  if (cfg) {
    char ev_dir_raw[512], q_dir_raw[512];
    char ev_dir[512], q_dir[512], logs_dir[512];
    const char *ev_path = getenv("EDR_EVIDENCE_CACHE_PATH");
    if (!ev_path || !ev_path[0]) ev_path = cfg->offline.evidence_cache_path;
    const char *q_path = getenv("EDR_QUEUE_PATH");
    if (!q_path || !q_path[0]) q_path = cfg->offline.queue_db_path;
    edr_fp_parent_dir(ev_path, ev_dir_raw, sizeof(ev_dir_raw));
    edr_fp_parent_dir(q_path, q_dir_raw, sizeof(q_dir_raw));
    edr_fp_canonical_dir(ev_dir_raw, ev_dir, sizeof(ev_dir));
    edr_fp_canonical_dir(q_dir_raw, q_dir, sizeof(q_dir));
    edr_fp_canonical_dir(cfg->logging.log_dir, logs_dir, sizeof(logs_dir));

    uint8_t trunc = 0u;
    const int shared_ev_q_dir = (ev_dir[0] && q_dir[0] && edr_fp_path_eq(ev_dir, q_dir));
    if (shared_ev_q_dir) {
      /* Flat layout (e.g. Linux /var/lib/edr): attribute SQLite families directly
       * and exclude logs_dir so logs are never double-counted into evidence_bytes. */
      fp.evidence_bytes = edr_fp_db_family_bytes(ev_path);
      fp.queue_bytes = edr_fp_db_family_bytes(q_path);

      uint64_t shared_dir_bytes = 0u;
      const char *ev_excl[1] = { logs_dir };
      edr_footprint_dir_bytes(ev_dir, ev_excl, 1u, EDR_FOOTPRINT_MAX_DEPTH,
                              EDR_FOOTPRINT_MAX_ENTRIES, &shared_dir_bytes, &trunc);
      fp.truncated |= trunc;
      uint64_t attributed = fp.evidence_bytes + fp.queue_bytes;
      fp.program_data_other_bytes = shared_dir_bytes > attributed ? (shared_dir_bytes - attributed) : 0u;
    } else {
      const char *ev_excl[2] = { q_dir, logs_dir };
      edr_footprint_dir_bytes(ev_dir, ev_excl, 2u, EDR_FOOTPRINT_MAX_DEPTH,
                              EDR_FOOTPRINT_MAX_ENTRIES, &fp.evidence_bytes, &trunc);
      fp.truncated |= trunc;

      const char *q_excl[2] = { ev_dir, logs_dir };
      if (q_dir[0]) {
        edr_footprint_dir_bytes(q_dir, q_excl, 2u, EDR_FOOTPRINT_MAX_DEPTH,
                                EDR_FOOTPRINT_MAX_ENTRIES, &fp.queue_bytes, &trunc);
        fp.truncated |= trunc;
      }
    }

    const char *l_excl[2] = { ev_dir, q_dir };
    if (logs_dir[0] && !edr_fp_path_eq(logs_dir, ev_dir) && !edr_fp_path_eq(logs_dir, q_dir)) {
      edr_footprint_dir_bytes(logs_dir, l_excl, 2u, EDR_FOOTPRINT_MAX_DEPTH,
                              EDR_FOOTPRINT_MAX_ENTRIES, &fp.logs_bytes, &trunc);
      fp.truncated |= trunc;
    }

#ifdef _WIN32
    char pd_dir[512];
    const char *pd_env = getenv("ProgramData");
    if (pd_env && pd_env[0]) {
      snprintf(pd_dir, sizeof(pd_dir), "%s\\FDSecurity", pd_env);
    } else {
      snprintf(pd_dir, sizeof(pd_dir), "C:\\ProgramData\\FDSecurity");
    }
    const char *pd_excl[3] = { ev_dir, q_dir, logs_dir };
    if (!edr_fp_is_excluded(pd_dir, pd_excl, 3u)) {
      uint64_t pd_other = 0u;
      edr_footprint_dir_bytes(pd_dir, pd_excl, 3u, EDR_FOOTPRINT_MAX_DEPTH,
                              EDR_FOOTPRINT_MAX_ENTRIES, &pd_other, &trunc);
      fp.program_data_other_bytes += pd_other;
      fp.truncated |= trunc;
    }
#endif
  }

  fp.total_bytes = fp.evidence_bytes + fp.queue_bytes + fp.logs_bytes + fp.program_data_other_bytes;
  fp.sampled = 1u;

#ifdef _WIN32
  AcquireSRWLockExclusive(&s_fp_lock);
#else
  pthread_mutex_lock(&s_fp_lock);
#endif
  s_cached = fp;
  s_last_mono_ms = now_mono_ms;
  *out = fp;
#ifdef _WIN32
  ReleaseSRWLockExclusive(&s_fp_lock);
#else
  pthread_mutex_unlock(&s_fp_lock);
#endif
}

#endif
