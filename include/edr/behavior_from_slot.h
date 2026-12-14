#ifndef EDR_BEHAVIOR_FROM_SLOT_H
#define EDR_BEHAVIOR_FROM_SLOT_H

#include "edr/behavior_record.h"
#include "edr/types.h"

#include <stdint.h>

void edr_behavior_from_slot(const EdrEventSlot *slot, EdrBehaviorRecord *r);
/* Parse Windows DNS QueryResults strings (e.g. "type: 1 192.0.2.10;...") into
 * comma-joined normalized answers while extracting the first literal IP. */
int edr_dns_parse_query_results(const char *raw, char *answers_out,
                                size_t answers_cap, char *first_ip_out,
                                size_t first_ip_cap, uint8_t *truncated_out);
void edr_behavior_assign_event_id(char *out, size_t cap, int64_t time_ns);
/* Bounded pre-queue observation: -1 unrelated/disabled, 0 protected canary or
 * active mass-write burst, 1 ordinary mass-write input. May attach an internal
 * content snapshot to r; it never emits a detection or response action. */
int edr_behavior_file_activity_priority(EdrBehaviorRecord *r);
/* Preprocess-thread only, after actor binding. Parsing a slot has no counters/actions. */
void edr_behavior_enrich_file_activity(EdrBehaviorRecord *r);

#if defined(_WIN32)
void edr_behavior_get_ppid_stats(int64_t *out_zero, int64_t *out_total,
                                 int64_t *out_snap_ok, int64_t *out_ntqi_ok,
                                 int64_t *out_wmi_ok, int64_t *out_env_ok,
                                 int64_t *out_infer_ok);
#endif

#endif
