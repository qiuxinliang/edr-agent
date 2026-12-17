#ifndef EDR_HISTORY_ROLLBACK_PREFLIGHT_H
#define EDR_HISTORY_ROLLBACK_PREFLIGHT_H

/* A rollback runs the installed binary before stop and again after the writer
 * drains. Never create a key, open the SQLite pager or checkpoint the WAL.
 * Return 1 for a known newer format, -1 when compatibility is uncertain. */
#include <stdint.h>
#include "edr/evidence_cache_policy.h"
#include "../storage/history_probe_file.h"

static uint32_t history_preflight_be32(const unsigned char *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
         ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint32_t history_preflight_le32(const unsigned char *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void history_preflight_wal_checksum(int big_endian, const unsigned char *data,
                                           size_t len, uint32_t s[2]) {
  for (size_t i = 0; i + 8u <= len; i += 8u) {
    uint32_t x0 = big_endian ? history_preflight_be32(data + i) : history_preflight_le32(data + i);
    uint32_t x1 = big_endian ? history_preflight_be32(data + i + 4u) : history_preflight_le32(data + i + 4u);
    s[0] += x0 + s[1];
    s[1] += x1 + s[0];
  }
}

static int history_preflight_read_exact(
#ifdef _WIN32
    HANDLE f,
#else
    int fd,
#endif
    unsigned char *buf, size_t len, size_t *got) {
  size_t total = 0u;
  while (total < len) {
#ifdef _WIN32
    DWORD n = 0;
    if (!ReadFile(f, buf + total, (DWORD)(len - total), &n, NULL)) return -1;
    if (n == 0) break;
    total += (size_t)n;
#else
    ssize_t n = read(fd, buf + total, len - total);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) break;
    total += (size_t)n;
#endif
  }
  *got = total;
  return 0;
}

static int history_preflight_probe_wal(const char *path, uint32_t page_size, uint32_t *committed_uv, int *has_committed) {
  char wal[2052];
  int wn = snprintf(wal, sizeof(wal), "%s-wal", path);
  if (wn < 1 || (size_t)wn >= sizeof(wal)) return -1;
#ifdef _WIN32
  WCHAR wide[2052];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, wal, -1, wide,
                           (int)(sizeof(wide) / sizeof(wide[0])))) return -1;
  HANDLE f = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (f == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0 : -1;
  }
  BY_HANDLE_FILE_INFORMATION info;
  LARGE_INTEGER fsz;
  if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
      info.nNumberOfLinks != 1 || !GetFileSizeEx(f, &fsz)) {
    CloseHandle(f); return -1;
  }
  uint64_t size = (uint64_t)fsz.QuadPart;
#else
  int fd = open(wal, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) return errno == ENOENT ? 0 : -1;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_size < 0) {
    close(fd); return -1;
  }
  uint64_t size = (uint64_t)st.st_size;
#endif
  if (size == 0u) {
#ifdef _WIN32
    return CloseHandle(f) ? 0 : -1;
#else
    return close(fd) == 0 ? 0 : -1;
#endif
  }
  if (size < 32u) {
#ifdef _WIN32
    CloseHandle(f);
#else
    close(fd);
#endif
    return -1;
  }
  unsigned char whdr[32];
  size_t got = 0u;
#ifdef _WIN32
  int rrc = history_preflight_read_exact(f, whdr, sizeof(whdr), &got);
#else
  int rrc = history_preflight_read_exact(fd, whdr, sizeof(whdr), &got);
#endif
  if (rrc != 0 || got != sizeof(whdr)) {
#ifdef _WIN32
    CloseHandle(f);
#else
    close(fd);
#endif
    return -1;
  }
  uint32_t magic = history_preflight_be32(whdr);
  uint32_t wal_ver = history_preflight_be32(whdr + 4u);
  uint32_t wal_pgsz = history_preflight_be32(whdr + 8u);
  if ((magic != UINT32_C(0x377f0682) && magic != UINT32_C(0x377f0683)) ||
      wal_ver != UINT32_C(3007000) || wal_pgsz != page_size) {
#ifdef _WIN32
    CloseHandle(f);
#else
    close(fd);
#endif
    return -1;
  }
  int be = magic == UINT32_C(0x377f0683);
  uint32_t s[2] = {0u, 0u};
  history_preflight_wal_checksum(be, whdr, 24u, s);
  if (s[0] != history_preflight_be32(whdr + 24u) ||
      s[1] != history_preflight_be32(whdr + 28u)) {
#ifdef _WIN32
    CloseHandle(f);
#else
    close(fd);
#endif
    return -1;
  }
  uint32_t salt1 = history_preflight_be32(whdr + 16u);
  uint32_t salt2 = history_preflight_be32(whdr + 20u);
  size_t frame_len = 24u + (size_t)page_size;
  unsigned char *frame = (unsigned char *)malloc(frame_len);
  if (!frame) {
#ifdef _WIN32
    CloseHandle(f);
#else
    close(fd);
#endif
    return -1;
  }
  uint32_t staged_uv = 0u;
  int has_staged = 0;
  int ret = 0;
  for (;;) {
#ifdef _WIN32
    rrc = history_preflight_read_exact(f, frame, frame_len, &got);
#else
    rrc = history_preflight_read_exact(fd, frame, frame_len, &got);
#endif
    if (rrc != 0) { ret = -1; break; }
    if (got == 0u) break;
    if (got != frame_len) break;
    uint32_t pgno = history_preflight_be32(frame);
    uint32_t db_size = history_preflight_be32(frame + 4u);
    if (pgno == 0u ||
        history_preflight_be32(frame + 8u) != salt1 ||
        history_preflight_be32(frame + 12u) != salt2) {
      break;
    }
    history_preflight_wal_checksum(be, frame, 8u, s);
    history_preflight_wal_checksum(be, frame + 24u, page_size, s);
    if (s[0] != history_preflight_be32(frame + 16u) ||
        s[1] != history_preflight_be32(frame + 20u)) {
      break;
    }
    const unsigned char *pg = frame + 24u;
    if (pgno == 1u && page_size >= 100u && memcmp(pg, "SQLite format 3", 16) == 0) {
      staged_uv = history_preflight_be32(pg + 60u);
      has_staged = 1;
    }
    if (db_size != 0u && has_staged) {
      *committed_uv = staged_uv;
      *has_committed = 1;
      has_staged = 0;
    }
  }
  free(frame);
#ifdef _WIN32
  if (!CloseHandle(f)) ret = -1;
#else
  if (close(fd) != 0) ret = -1;
#endif
  return ret;
}

static int history_preflight_has_sidecar(const char *path, int check_wal) {
  static const char *const suffixes[] = {"-journal", "-wal"};
  char sidecar[2060];
  size_t count = check_wal ? 2u : 1u;
  for (size_t i = 0u; i < count; ++i) {
    int n = snprintf(sidecar, sizeof(sidecar), "%s%s", path, suffixes[i]);
    if (n < 1 || (size_t)n >= sizeof(sidecar)) return 1;
    if (history_probe_file(sidecar, NULL, 0) != 0) return 1;
  }
  return 0;
}

static int history_probe_main_user_version(const char *path) {
  unsigned char header[100];
#ifdef _WIN32
  WCHAR wide[2048];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide,
                           (int)(sizeof(wide) / sizeof(wide[0])))) return -1;
  HANDLE f = CreateFileW(wide, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                         NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  if (f == INVALID_HANDLE_VALUE) {
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND)
      return history_preflight_has_sidecar(path, 1) ? -1 : 0;
    return -1;
  }
  BY_HANDLE_FILE_INFORMATION info;
  LARGE_INTEGER fsz;
  if (GetFileType(f) != FILE_TYPE_DISK || !GetFileInformationByHandle(f, &info) ||
      (info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) ||
      info.nNumberOfLinks != 1 || !GetFileSizeEx(f, &fsz)) {
    CloseHandle(f); return -1;
  }
  uint64_t size = (uint64_t)fsz.QuadPart;
  size_t got = 0u;
  int rrc = size ? history_preflight_read_exact(f, header, sizeof(header), &got) : 0;
  if (!CloseHandle(f) || rrc != 0) return -1;
#else
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
  if (fd < 0) {
    return errno == ENOENT ? (history_preflight_has_sidecar(path, 1) ? -1 : 0) : -1;
  }
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_nlink != 1 || st.st_size < 0) {
    close(fd); return -1;
  }
  uint64_t size = (uint64_t)st.st_size;
  size_t got = 0u;
  int rrc = size ? history_preflight_read_exact(fd, header, sizeof(header), &got) : 0;
  if (close(fd) != 0 || rrc != 0) return -1;
#endif
  if (size == 0u) return history_preflight_has_sidecar(path, 1) ? -1 : 0;
  if (got < 16u || memcmp(header, "SQLite format 3", 16) != 0)
    return history_preflight_has_sidecar(path, 1) ? -1 : 0;
  if (got < sizeof(header)) return -1;
  uint32_t page_size = ((uint32_t)header[16] << 8) | (uint32_t)header[17];
  if (page_size == 1u) page_size = 65536u;
  if (page_size < 512u || page_size > 65536u || (page_size & (page_size - 1u)) != 0u) return -1;
  uint32_t wal_uv = 0u;
  int has_wal_uv = 0;
  if (history_preflight_probe_wal(path, page_size, &wal_uv, &has_wal_uv) != 0) return -1;
  uint32_t effective_uv = has_wal_uv ? wal_uv : history_preflight_be32(header + 60u);
  if (effective_uv >= 6u) return 1;
  return history_preflight_has_sidecar(path, 0) ? -1 : 0;
}

static int history_rollback_preflight(const char *path, const EdrOfflineStorageOptions *opts) {
  char sidecar[2048];
  unsigned char header[100];
  const char *engine = getenv("EDR_ORDINARY_HISTORY_ENGINE");
  const char *enabled = getenv("EDR_ORDINARY_HISTORY");
  const char *owner_ranges = getenv("EDR_EVIDENCE_OWNER_RANGES");
  if (!path || !path[0]) return -1;
  int want_owner_ranges = (owner_ranges && owner_ranges[0])
      ? !strcmp(owner_ranges, "1")
      : (opts && opts->evidence_owner_ranges);
  if (want_owner_ranges) return 1;
  int want_history = (enabled && enabled[0])
      ? !strcmp(enabled, "1")
      : (opts && opts->ordinary_history);
  const char *eff_engine = (engine && engine[0])
      ? engine
      : ((opts && opts->ordinary_history_engine_configured && opts->ordinary_history_engine[0])
             ? opts->ordinary_history_engine
             : NULL);
  if (want_history && eff_engine && !strcmp(eff_engine, "dual")) return 1;
  int main_newer = history_probe_main_user_version(path);
  if (main_newer != 0) return main_newer;
  int n = snprintf(sidecar, sizeof(sidecar), "%s.ordinary-history", path);
  if (n < 1 || (size_t)n + sizeof(".segments") > sizeof(sidecar)) return -1;
  memcpy(sidecar + n, ".segments", sizeof(".segments"));
  int found = history_probe_file(sidecar, NULL, 0);
  if (found) return found;
  sidecar[n] = 0;
  found = history_probe_file(sidecar, header, sizeof(header));
  if (found < 0) return -1;
  if (found) {
    /* The dual key domain always encrypts page one. The application marker
     * also rejects a plaintext export of the newer directory by itself. */
    return memcmp(header, "SQLite format 3", 16) != 0 || !memcmp(header + 68, "EDH1", 4);
  }
  const char *suffixes[] = {"-wal", "-journal", "-shm"};
  for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
    memcpy(sidecar + n, suffixes[i], strlen(suffixes[i]) + 1);
    if (history_probe_file(sidecar, NULL, 0)) return -1;
  }
  return 0;
}
#endif
