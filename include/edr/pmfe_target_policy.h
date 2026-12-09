#ifndef EDR_PMFE_TARGET_POLICY_H
#define EDR_PMFE_TARGET_POLICY_H

#include "edr/config.h"
#include "edr/pmfe.h"

#include <stdint.h>

/**
 * Evaluate the 3-layer conditional APT targeting profile against a host process.
 * Layer 1: dynamic anomaly signals (active outbound TCP, Linux unbacked exec)
 * Layer 2: APT profile groups (browsers, office/collaboration, LOLBins/scripts)
 * Layer 3: tenant custom process list (comma/semicolon/whitespace separated)
 */
int edr_pmfe_matches_target_profile(const EdrConfig *cfg,
                                    const char *image_name,
                                    int has_outbound_tcp,
                                    int has_unbacked_exec);

/**
 * Determine whether an idle scan should skip a process due to high RSS.
 * HARD INVARIANT: EDR_PMFE_BAND_P0 (injection / RWX immediate alerts) is NEVER exempted.
 */
int edr_pmfe_idle_should_skip_rss(const EdrConfig *cfg,
                                  uint64_t rss_mb,
                                  EdrPmfeTriggerBand band);

#endif
