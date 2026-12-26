#ifndef EDR_LINUX_BTF_RESOLVER_H
#define EDR_LINUX_BTF_RESOLVER_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define EDR_LINUX_BTF_HEADER_MIN 24u
#define EDR_LINUX_BTF_MAGIC 0xeb9fu
#define EDR_LINUX_BTF_FILE_MAX (64u * 1024u * 1024u)

/* Closed vocabulary for BTF source reporting across health and egress contracts. */
static inline int edr_linux_btf_source_valid(const char *s) {
  return s && (!strcmp(s, "vmlinux") || !strcmp(s, "custom_btf") || !strcmp(s, "none"));
}

/* Validate a BTF header prefix against total known file size (file_len). */
int edr_linux_btf_header_valid(const uint8_t *buf, size_t buf_len, uint64_t file_len);

/* Reject path traversal, separators, whitespace, and control chars in uname -r. */
int edr_linux_btf_release_safe(const char *release);

/* Verify an on-disk BTF file is regular, bounded, non-writable by group/others,
 * optionally root-owned, and carries a structurally valid BTF header. */
int edr_linux_btf_file_valid(const char *path, int require_root_owned);

/* Resolve BTF path with precedence:
 *   1. /sys/kernel/btf/vmlinux (source="vmlinux")
 *   2. override_path (source="custom_btf")
 *   3. /etc/edr-agent/btf/<release>.btf (source="custom_btf")
 *   4. /usr/local/lib/edr-agent/btf/<release>.btf (source="custom_btf")
 * Returns 0 on resolution, -1 when unavailable (source="none"). */
int edr_linux_btf_resolve(const char *release, const char *override_path,
                          char *out_path, size_t out_cap,
                          char *source_out, size_t source_cap);

#endif
