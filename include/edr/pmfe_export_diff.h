#ifndef EDR_PMFE_EXPORT_DIFF_H
#define EDR_PMFE_EXPORT_DIFF_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_PMFE_PROLOGUE_BYTES 32u

typedef struct EdrPmfeExportHookDiff {
  char module_name[64];
  char symbol_name[64];
  uint32_t export_rva;
  uint32_t prologue_len;
  uint32_t first_diff_offset;
  char clean_hex[EDR_PMFE_PROLOGUE_BYTES * 2u + 1u];
  char patched_hex[EDR_PMFE_PROLOGUE_BYTES * 2u + 1u];
  char classification[48];
} EdrPmfeExportHookDiff;

typedef int (*EdrPmfeReadMemoryFn)(void *ctx, uint32_t rva, uint8_t *out, size_t len);

/** Resolve an exported symbol RVA and file offset in a PE32/PE32+ disk image buffer.
 *  Returns 0 on success, <0 if malformed PE or symbol not exported. */
int edr_pmfe_pe_find_export(const uint8_t *pe_bytes, size_t pe_len,
                            const char *symbol_name,
                            uint32_t *out_rva, uint32_t *out_file_offset);

/** Classify inline prologue bytes vs clean disk prologue. */
void edr_pmfe_classify_prologue_patch(const uint8_t *clean, const uint8_t *live,
                                      size_t len, uint32_t *out_first_diff,
                                      char out_class[48]);

/** Compare a watched module's clean disk exports against live memory callback.
 *  Returns number of hooked exports written into out_diffs (0..max_diffs), or <0 on error. */
int edr_pmfe_scan_module_exports_memory(const uint8_t *disk_pe, size_t disk_len,
                                        const char *module_name,
                                        EdrPmfeReadMemoryFn read_mem, void *mem_ctx,
                                        EdrPmfeExportHookDiff *out_diffs,
                                        size_t max_diffs);

/** Returns 1 if module filename (basename CI) is a watched AMSI/ETW/NTDLL hook target. */
int edr_pmfe_is_watched_hook_module(const char *module_path);

#ifdef __cplusplus
}
#endif

#endif
