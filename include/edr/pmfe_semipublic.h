#ifndef EDR_PMFE_SEMIPUBLIC_H
#define EDR_PMFE_SEMIPUBLIC_H

#include <ctype.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Pure classification helpers for triggered read-only memory forensics.
 * Host-independent so unit tests verify the predicates on every platform. */

static inline int edr_pmfe_working_set_page_is_cow_dirty(uint64_t valid, uint64_t shared) {
  return (valid != 0u && shared == 0u) ? 1 : 0;
}

static inline int edr_pmfe_debug_regs_hw_bp_active_x64(
    uint64_t dr0, uint64_t dr1, uint64_t dr2, uint64_t dr3, uint64_t dr7) {
  const uint64_t regs[4] = {dr0, dr1, dr2, dr3};
  for (unsigned i = 0u; i < 4u; ++i) {
    uint64_t enabled_mask = UINT64_C(3) << (i * 2u);
    if ((dr7 & enabled_mask) != 0u && regs[i] != 0u) {
      return 1;
    }
  }
  return 0;
}

static inline int edr_pmfe_debug_regs_hw_bp_active_arm64(
    const uint32_t *bcr, const uint64_t *bvr, size_t count) {
  if (!bcr || !bvr) return 0;
  for (size_t i = 0u; i < count; ++i) {
    if ((bcr[i] & 1u) != 0u && bvr[i] != 0u) {
      return 1;
    }
  }
  return 0;
}

static inline int edr_pmfe_handle_access_is_sensitive(uint32_t granted_access) {
  /* PROCESS_CREATE_THREAD (0x0002), PROCESS_VM_OPERATION (0x0008),
   * PROCESS_VM_READ (0x0010), PROCESS_VM_WRITE (0x0020), PROCESS_DUP_HANDLE (0x0040). */
  return (granted_access & 0x007au) != 0u ? 1 : 0;
}

static inline int edr_pmfe_ascii_icmp_local(const char *a, const char *b) {
  if (!a || !b) return 1;
  while (*a && *b) {
    int ca = tolower((unsigned char)*a++);
    int cb = tolower((unsigned char)*b++);
    if (ca != cb) return ca - cb;
  }
  return (unsigned char)*a - (unsigned char)*b;
}

static inline int edr_pmfe_is_script_host_path(const char *path) {
  if (!path || !path[0]) return 0;
  const char *base = path;
  for (const char *p = path; *p; ++p) {
    if (*p == '\\' || *p == '/') {
      base = p + 1;
    }
  }
  static const char *const kHosts[] = {
      "powershell.exe", "pwsh.exe", "wscript.exe", "cscript.exe", "mshta.exe",
  };
  for (size_t i = 0u; i < sizeof(kHosts) / sizeof(kHosts[0]); ++i) {
    if (edr_pmfe_ascii_icmp_local(base, kHosts[i]) == 0) {
      return 1;
    }
  }
  return 0;
}

#endif
