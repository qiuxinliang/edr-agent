#include "edr/linux_btf_resolver.h"

#include <stdio.h>

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static uint16_t read_u16_endian(const uint8_t *p, int big_endian) {
  return big_endian ? (uint16_t)(((uint16_t)p[0] << 8) | p[1])
                    : (uint16_t)(((uint16_t)p[1] << 8) | p[0]);
}

static uint32_t read_u32_endian(const uint8_t *p, int big_endian) {
  if (big_endian) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
  }
  return ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) |
         ((uint32_t)p[1] << 8) | (uint32_t)p[0];
}

int edr_linux_btf_header_valid(const uint8_t *buf, size_t buf_len, uint64_t file_len) {
  if (!buf || buf_len < EDR_LINUX_BTF_HEADER_MIN || file_len < EDR_LINUX_BTF_HEADER_MIN ||
      buf_len > file_len || file_len > EDR_LINUX_BTF_FILE_MAX) {
    return 0;
  }
  int big_endian = 0;
  uint16_t magic_le = read_u16_endian(buf, 0);
  uint16_t magic_be = read_u16_endian(buf, 1);
  if (magic_le == EDR_LINUX_BTF_MAGIC) {
    big_endian = 0;
  } else if (magic_be == EDR_LINUX_BTF_MAGIC) {
    big_endian = 1;
  } else {
    return 0;
  }

  uint8_t version = buf[2];
  uint32_t hdr_len = read_u32_endian(buf + 4, big_endian);
  uint32_t type_off = read_u32_endian(buf + 8, big_endian);
  uint32_t type_len = read_u32_endian(buf + 12, big_endian);
  uint32_t str_off = read_u32_endian(buf + 16, big_endian);
  uint32_t str_len = read_u32_endian(buf + 20, big_endian);

  if (version != 1u || hdr_len < EDR_LINUX_BTF_HEADER_MIN || (uint64_t)hdr_len > file_len) {
    return 0;
  }
  if ((uint64_t)type_off + (uint64_t)type_len < (uint64_t)type_off ||
      (uint64_t)type_off + (uint64_t)type_len > (uint64_t)str_off) {
    return 0;
  }
  if ((uint64_t)str_off + (uint64_t)str_len < (uint64_t)str_off ||
      (uint64_t)hdr_len + (uint64_t)str_off + (uint64_t)str_len > file_len) {
    return 0;
  }
  return 1;
}

int edr_linux_btf_release_safe(const char *release) {
  if (!release || !release[0]) return 0;
  size_t len = strlen(release);
  if (len > 128u || strstr(release, "..") != NULL) return 0;
  for (size_t i = 0; i < len; i++) {
    unsigned char c = (unsigned char)release[i];
    int ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
             (c >= '0' && c <= '9') || c == '.' || c == '_' ||
             c == '+' || c == '-';
    if (!ok) return 0;
  }
  return 1;
}

#ifndef _WIN32

int edr_linux_btf_file_valid(const char *path, int require_root_owned) {
  if (!path || !path[0]) return 0;
  int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
  if (fd < 0) return 0;
  struct stat st;
  if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
      (require_root_owned && st.st_uid != 0) ||
      (st.st_mode & (S_IWGRP | S_IWOTH)) != 0 ||
      st.st_size < (off_t)EDR_LINUX_BTF_HEADER_MIN ||
      (uint64_t)st.st_size > EDR_LINUX_BTF_FILE_MAX) {
    close(fd);
    return 0;
  }
  uint8_t header[EDR_LINUX_BTF_HEADER_MIN];
  size_t got = 0;
  while (got < sizeof(header)) {
    ssize_t n = read(fd, header + got, sizeof(header) - got);
    if (n < 0 && errno == EINTR) continue;
    if (n <= 0) {
      close(fd);
      return 0;
    }
    got += (size_t)n;
  }
  close(fd);
  return edr_linux_btf_header_valid(header, got, (uint64_t)st.st_size);
}

int edr_linux_btf_resolve(const char *release, const char *override_path,
                          char *out_path, size_t out_cap,
                          char *source_out, size_t source_cap) {
  if (out_path && out_cap > 0u) out_path[0] = '\0';
  if (source_out && source_cap > 0u) snprintf(source_out, source_cap, "%s", "none");

  static const char kVmlinux[] = "/sys/kernel/btf/vmlinux";
  if (access(kVmlinux, R_OK) == 0) {
    if (out_path && out_cap > 0u) snprintf(out_path, out_cap, "%s", kVmlinux);
    if (source_out && source_cap > 0u) snprintf(source_out, source_cap, "%s", "vmlinux");
    return 0;
  }

  if (override_path && override_path[0] && edr_linux_btf_file_valid(override_path, 1)) {
    if (out_path && out_cap > 0u) {
      int n = snprintf(out_path, out_cap, "%s", override_path);
      if (n <= 0 || (size_t)n >= out_cap) return -1;
    }
    if (source_out && source_cap > 0u) snprintf(source_out, source_cap, "%s", "custom_btf");
    return 0;
  }

  if (edr_linux_btf_release_safe(release)) {
    static const char *const kDirs[] = {
      "/etc/edr-agent/btf",
      "/usr/local/lib/edr-agent/btf"
    };
    char candidate[512];
    for (size_t i = 0; i < sizeof(kDirs) / sizeof(kDirs[0]); i++) {
      int n = snprintf(candidate, sizeof(candidate), "%s/%s.btf", kDirs[i], release);
      if (n <= 0 || (size_t)n >= sizeof(candidate)) continue;
      if (edr_linux_btf_file_valid(candidate, 1)) {
        if (out_path && out_cap > 0u) {
          int w = snprintf(out_path, out_cap, "%s", candidate);
          if (w <= 0 || (size_t)w >= out_cap) return -1;
        }
        if (source_out && source_cap > 0u) snprintf(source_out, source_cap, "%s", "custom_btf");
        return 0;
      }
    }
  }
  return -1;
}

#else

int edr_linux_btf_file_valid(const char *path, int require_root_owned) {
  (void)path;
  (void)require_root_owned;
  return 0;
}

int edr_linux_btf_resolve(const char *release, const char *override_path,
                          char *out_path, size_t out_cap,
                          char *source_out, size_t source_cap) {
  (void)release;
  (void)override_path;
  if (out_path && out_cap > 0u) out_path[0] = '\0';
  if (source_out && source_cap > 0u) snprintf(source_out, source_cap, "%s", "none");
  return -1;
}

#endif
