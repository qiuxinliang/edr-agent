#ifndef EDR_WFP_SELF_CHECK_H
#define EDR_WFP_SELF_CHECK_H

#include <stdint.h>

typedef struct {
  uint32_t scanned_layers;
  uint32_t blocked_count;
  uint32_t removed_count;
  uint32_t error_code;
} EdrWfpSelfCheckReport;

/* Pure classification helper: returns 1 when an ALE connect block filter
 * matches our own executable and does NOT belong to a built-in Windows/Defender
 * provider (making it safe to flag as EDRSilencer-style tampering and remove). */
int edr_wfp_filter_is_third_party_self_block(int is_block_action,
                                             const char *provider_name,
                                             const char *filter_name,
                                             int matches_self_app);

/* Enumerate active Windows WFP ALE outbound connect filters targeting the
 * current Agent binary. When auto_recover is non-zero, remove third-party
 * block filters targeting self. Returns number of self-block filters found. */
int edr_wfp_self_check_scan(int auto_recover, EdrWfpSelfCheckReport *out);

#endif
