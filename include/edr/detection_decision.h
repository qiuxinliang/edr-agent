#ifndef EDR_DETECTION_DECISION_H
#define EDR_DETECTION_DECISION_H

/* Exact target/process matching, counterexamples and empty-policy revocation. */
#define EDR_DETECTION_SUPPRESSION_CONTRACT "2"

#include "edr/behavior_record.h"

#include <stdint.h>

typedef struct EdrDetectionDecision {
  float confidence;
  float confidence_before_suppression;
  uint8_t suppress;
  uint8_t drop;
  uint8_t has_remote;
  uint8_t suspicious_parent;
  uint8_t allowlisted_path;
  uint8_t context_correlated;
  uint8_t persistence_change;
  uint8_t trigger_pmfe_scan;
  uint8_t trigger_single_process_minidump;
  /* A proved P0 miss on a complete ordinary baseline. Local consumers must
   * still run before the standalone-upload gate; scheduling is independent. */
  uint8_t p0_miss_local_only;
  char detection_profile[32];
  char suppression_reason[96];
  char suppression_policy_version[64];
  char suppression_rollback_version[64];
  uint32_t suppression_hit_count;
  char trigger_reason[192];
  char reason[256];
  /* Event Quality Score: 可解释的上传价值评分，区别于 confidence（检测置信度）。
   * score/suppression_score 为 0~100；selection_action ∈ {emit_alert,emit_context,local_only,drop}。 */
  uint8_t event_quality_score;
  uint8_t suppression_score;
  char signal_reasons[256];
  char noise_reasons[256];
  char selection_action[16];
} EdrDetectionDecision;

void edr_detection_decision_evaluate(EdrBehaviorRecord *r, EdrDetectionDecision *out);
/* Only the active authenticated matcher may supply p0_proven_miss. */
void edr_detection_decision_evaluate_after_p0(EdrBehaviorRecord *r,
    EdrDetectionDecision *out, int p0_proven_miss);

/* Read-only check matching detection_decision's Tier-2 conditional suppression
 * guardrails (returns 1 when matched, 0 otherwise; optional outputs). */
int edr_detection_decision_matches_conditional_suppression(
    const EdrBehaviorRecord *r, char *reason_out, size_t reason_cap,
    int *drop_out);

typedef int (*EdrHashBlocklistLookupFn)(const char *sha256, int64_t now_unix_ms,
                                        char *out_rule_id, size_t out_rule_cap);
void edr_detection_register_hash_blocklist_fn(EdrHashBlocklistLookupFn fn);

#endif
