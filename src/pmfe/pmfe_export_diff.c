#include "edr/pmfe_export_diff.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

static uint16_t rd_u16(const uint8_t *p) {
  return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t rd_u32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
         ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void to_hex(const uint8_t *in, size_t len, char *out, size_t cap) {
  static const char kHex[] = "0123456789abcdef";
  size_t pos = 0u;
  for (size_t i = 0u; i < len && pos + 2u < cap; i++) {
    out[pos++] = kHex[(in[i] >> 4) & 0x0fu];
    out[pos++] = kHex[in[i] & 0x0fu];
  }
  out[pos] = '\0';
}

static const char *base_of_path(const char *p) {
  if (!p) return "";
  const char *b = p;
  for (const char *q = p; *q; q++) {
    if (*q == '/' || *q == '\\') b = q + 1;
  }
  return b;
}

static int ascii_icmp(const char *a, const char *b) {
  if (!a || !b) return -1;
  while (*a && *b) {
    unsigned char ca = (unsigned char)tolower((unsigned char)*a);
    unsigned char cb = (unsigned char)tolower((unsigned char)*b);
    if (ca != cb) return (int)ca - (int)cb;
    a++;
    b++;
  }
  return (int)(unsigned char)tolower((unsigned char)*a) -
         (int)(unsigned char)tolower((unsigned char)*b);
}

int edr_pmfe_is_watched_hook_module(const char *module_path) {
  const char *base = base_of_path(module_path);
  return ascii_icmp(base, "amsi.dll") == 0 || ascii_icmp(base, "ntdll.dll") == 0;
}

static int rva_to_file_offset(const uint8_t *pe, size_t pe_len,
                              uint32_t sec_table_off, uint16_t num_secs,
                              uint32_t rva, uint32_t *out_off) {
  if (rva < 0x1000u && rva < pe_len) {
    /* Header RVA fallback */
  }
  for (uint16_t i = 0u; i < num_secs; i++) {
    size_t sh = (size_t)sec_table_off + (size_t)i * 40u;
    if (sh + 40u > pe_len) return -1;
    uint32_t va = rd_u32(pe + sh + 12u);
    uint32_t vsz = rd_u32(pe + sh + 8u);
    uint32_t rptr = rd_u32(pe + sh + 20u);
    uint32_t rsz = rd_u32(pe + sh + 16u);
    uint32_t span = vsz > rsz ? vsz : rsz;
    if (rva >= va && (uint64_t)(rva - va) < (uint64_t)span) {
      uint32_t delta = rva - va;
      if (delta >= rsz || (uint64_t)rptr + (uint64_t)delta >= (uint64_t)pe_len) {
        return -1;
      }
      *out_off = rptr + delta;
      return 0;
    }
  }
  if ((size_t)rva < pe_len) {
    *out_off = rva;
    return 0;
  }
  return -1;
}

int edr_pmfe_pe_find_export(const uint8_t *pe_bytes, size_t pe_len,
                            const char *symbol_name,
                            uint32_t *out_rva, uint32_t *out_file_offset) {
  if (!pe_bytes || pe_len < 0x100u || !symbol_name || !symbol_name[0] ||
      !out_rva || !out_file_offset) {
    return -1;
  }
  if (pe_bytes[0] != 'M' || pe_bytes[1] != 'Z') return -1;
  uint32_t pe_off = rd_u32(pe_bytes + 0x3Cu);
  if ((uint64_t)pe_off + 24u > (uint64_t)pe_len) return -1;
  if (memcmp(pe_bytes + pe_off, "PE\0\0", 4u) != 0) return -1;

  uint16_t num_secs = rd_u16(pe_bytes + pe_off + 6u);
  uint16_t opt_sz = rd_u16(pe_bytes + pe_off + 20u);
  uint32_t opt_off = pe_off + 24u;
  if ((uint64_t)opt_off + (uint64_t)opt_sz > (uint64_t)pe_len || opt_sz < 96u) return -1;

  uint16_t magic = rd_u16(pe_bytes + opt_off);
  uint32_t export_dir_off = 0u;
  if (magic == 0x020Bu) { /* PE32+ */
    if (opt_sz < 112u + 8u) return -1;
    export_dir_off = opt_off + 112u;
  } else if (magic == 0x010Bu) { /* PE32 */
    if (opt_sz < 96u + 8u) return -1;
    export_dir_off = opt_off + 96u;
  } else {
    return -1;
  }

  uint32_t exp_rva = rd_u32(pe_bytes + export_dir_off);
  uint32_t exp_sz = rd_u32(pe_bytes + export_dir_off + 4u);
  if (exp_rva == 0u || exp_sz < 40u) return -1;

  uint32_t sec_off = opt_off + opt_sz;
  uint32_t exp_file = 0u;
  if (rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, exp_rva, &exp_file) != 0) {
    return -1;
  }
  if ((uint64_t)exp_file + 40u > (uint64_t)pe_len) return -1;

  uint32_t num_funcs = rd_u32(pe_bytes + exp_file + 20u);
  uint32_t num_names = rd_u32(pe_bytes + exp_file + 24u);
  uint32_t addr_funcs_rva = rd_u32(pe_bytes + exp_file + 28u);
  uint32_t addr_names_rva = rd_u32(pe_bytes + exp_file + 32u);
  uint32_t addr_ords_rva = rd_u32(pe_bytes + exp_file + 36u);

  if (num_names > 65535u || num_funcs > 65535u) return -1;

  uint32_t addr_funcs_off = 0u, addr_names_off = 0u, addr_ords_off = 0u;
  if (rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, addr_funcs_rva, &addr_funcs_off) != 0 ||
      rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, addr_names_rva, &addr_names_off) != 0 ||
      rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, addr_ords_rva, &addr_ords_off) != 0) {
    return -1;
  }

  for (uint32_t i = 0u; i < num_names; i++) {
    if ((uint64_t)addr_names_off + (uint64_t)(i + 1u) * 4u > (uint64_t)pe_len) break;
    if ((uint64_t)addr_ords_off + (uint64_t)(i + 1u) * 2u > (uint64_t)pe_len) break;
    uint32_t name_rva = rd_u32(pe_bytes + addr_names_off + i * 4u);
    uint32_t name_off = 0u;
    if (rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, name_rva, &name_off) != 0) continue;
    size_t max_name = pe_len - (size_t)name_off;
    size_t sym_len = strlen(symbol_name);
    if (sym_len >= max_name) continue;
    if (memcmp(pe_bytes + name_off, symbol_name, sym_len + 1u) == 0) {
      uint16_t ord = rd_u16(pe_bytes + addr_ords_off + i * 2u);
      if (ord >= num_funcs ||
          (uint64_t)addr_funcs_off + (uint64_t)(ord + 1u) * 4u > (uint64_t)pe_len) {
        return -1;
      }
      uint32_t fn_rva = rd_u32(pe_bytes + addr_funcs_off + (uint32_t)ord * 4u);
      /* Skip forwarded exports pointing inside export directory */
      if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_sz) return -1;
      uint32_t fn_off = 0u;
      if (rva_to_file_offset(pe_bytes, pe_len, sec_off, num_secs, fn_rva, &fn_off) != 0) {
        return -1;
      }
      *out_rva = fn_rva;
      *out_file_offset = fn_off;
      return 0;
    }
  }
  return -1;
}

void edr_pmfe_classify_prologue_patch(const uint8_t *clean, const uint8_t *live,
                                      size_t len, uint32_t *out_first_diff,
                                      char out_class[48]) {
  if (out_first_diff) *out_first_diff = 0u;
  if (!clean || !live || len == 0u) {
    snprintf(out_class, 48u, "%s", "invalid");
    return;
  }
  size_t diff = len;
  for (size_t i = 0u; i < len; i++) {
    if (clean[i] != live[i]) {
      diff = i;
      break;
    }
  }
  if (diff == len) {
    snprintf(out_class, 48u, "%s", "clean");
    return;
  }
  if (out_first_diff) *out_first_diff = (uint32_t)diff;

  /* Check classic AMSI/ETW prologue bypass patterns starting from diff offset */
  const uint8_t *p = live + diff;
  size_t rem = len - diff;
  if (rem >= 6u && p[0] == 0xB8u && p[1] == 0x57u && p[2] == 0x00u &&
      p[3] == 0x07u && p[4] == 0x80u && (p[5] == 0xC3u || p[5] == 0xC2u)) {
    snprintf(out_class, 48u, "%s", "amsi_ret_e_invalidarg");
    return;
  }
  if (rem >= 3u && (p[0] == 0x31u || p[0] == 0x33u) && p[1] == 0xC0u &&
      (p[2] == 0xC3u || p[2] == 0xC2u)) {
    snprintf(out_class, 48u, "%s", "etw_xor_eax_ret");
    return;
  }
  if (rem >= 1u && (p[0] == 0xC3u || p[0] == 0xC2u)) {
    snprintf(out_class, 48u, "%s", "early_ret_patch");
    return;
  }
  if (rem >= 5u && p[0] == 0xE9u) {
    snprintf(out_class, 48u, "%s", "inline_rel32_jmp");
    return;
  }
  if ((rem >= 12u && p[0] == 0x48u && p[1] == 0xB8u && p[10] == 0xFFu && p[11] == 0xE0u) ||
      (rem >= 6u && p[0] == 0xFFu && p[1] == 0x25u)) {
    snprintf(out_class, 48u, "%s", "inline_abs64_jmp");
    return;
  }
  snprintf(out_class, 48u, "%s", "prologue_byte_patch");
}

int edr_pmfe_scan_module_exports_memory(const uint8_t *disk_pe, size_t disk_len,
                                        const char *module_name,
                                        EdrPmfeReadMemoryFn read_mem, void *mem_ctx,
                                        EdrPmfeExportHookDiff *out_diffs,
                                        size_t max_diffs) {
  if (!disk_pe || disk_len < 0x100u || !module_name || !read_mem ||
      !out_diffs || max_diffs == 0u) {
    return -1;
  }
  static const char *const kAmsiSyms[] = {"AmsiScanBuffer", "AmsiOpenSession"};
  static const char *const kNtdllSyms[] = {"EtwEventWrite", "NtTraceEvent", "NtProtectVirtualMemory"};
  const char *base = base_of_path(module_name);
  const char *const *syms = NULL;
  size_t sym_count = 0u;
  if (ascii_icmp(base, "amsi.dll") == 0) {
    syms = kAmsiSyms;
    sym_count = sizeof(kAmsiSyms) / sizeof(kAmsiSyms[0]);
  } else if (ascii_icmp(base, "ntdll.dll") == 0) {
    syms = kNtdllSyms;
    sym_count = sizeof(kNtdllSyms) / sizeof(kNtdllSyms[0]);
  } else {
    return 0;
  }

  int found = 0;
  for (size_t i = 0u; i < sym_count && (size_t)found < max_diffs; i++) {
    uint32_t rva = 0u, file_off = 0u;
    if (edr_pmfe_pe_find_export(disk_pe, disk_len, syms[i], &rva, &file_off) != 0) continue;
    size_t avail = disk_len - (size_t)file_off;
    size_t cmp_len = avail < EDR_PMFE_PROLOGUE_BYTES ? avail : EDR_PMFE_PROLOGUE_BYTES;
    if (cmp_len < 8u) continue;
    uint8_t live_bytes[EDR_PMFE_PROLOGUE_BYTES];
    memset(live_bytes, 0, sizeof(live_bytes));
    if (read_mem(mem_ctx, rva, live_bytes, cmp_len) != 0) continue;

    if (memcmp(disk_pe + file_off, live_bytes, cmp_len) != 0) {
      EdrPmfeExportHookDiff *d = &out_diffs[found++];
      memset(d, 0, sizeof(*d));
      snprintf(d->module_name, sizeof(d->module_name), "%s", base);
      snprintf(d->symbol_name, sizeof(d->symbol_name), "%s", syms[i]);
      d->export_rva = rva;
      d->prologue_len = (uint32_t)cmp_len;
      edr_pmfe_classify_prologue_patch(disk_pe + file_off, live_bytes, cmp_len,
                                       &d->first_diff_offset, d->classification);
      to_hex(disk_pe + file_off, cmp_len, d->clean_hex, sizeof(d->clean_hex));
      to_hex(live_bytes, cmp_len, d->patched_hex, sizeof(d->patched_hex));
    }
  }
  return found;
}
