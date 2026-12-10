#ifndef EDR_AMSI_ETW_CONTEXT_H
#define EDR_AMSI_ETW_CONTEXT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EDR_AMSI_CTX_RING_CAP 64u

typedef struct EdrAmsiEtwObservation {
  uint32_t pid;
  uint64_t process_creation_filetime_100ns;
  uint32_t amsi_result;
  char app_name[128];
  char content_name[256];
  char script_hash[65];
  char script_block_id[64];
  char snippet_preview[512];
  uint8_t has_ps4104_match;
} EdrAmsiEtwObservation;

void edr_amsi_etw_context_reset(void);

int edr_amsi_etw_record(uint32_t pid, uint64_t creation_100ns,
                        uint32_t amsi_result, const char *app_name,
                        const char *content_name, const char *script_hash,
                        const char *snippet_preview);

int edr_amsi_etw_correlate_ps4104(uint32_t pid, uint64_t creation_100ns,
                                  const char *script_block_id,
                                  const char *ps4104_text);

int edr_amsi_etw_lookup(uint32_t pid, uint64_t creation_100ns,
                        EdrAmsiEtwObservation *out);

size_t edr_amsi_etw_format_json(uint32_t pid, uint64_t creation_100ns,
                                char *out, size_t out_cap);

#ifdef __cplusplus
}
#endif

#endif
