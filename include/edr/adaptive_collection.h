#ifndef EDR_ADAPTIVE_COLLECTION_H
#define EDR_ADAPTIVE_COLLECTION_H

#include "edr/behavior_record.h"
#include "edr/config.h"
#include "edr/process_generation.h"
#include "edr/sensor_interest.h"

#include <stdint.h>

typedef struct {
  int enabled;
  int active;
  uint32_t ttl_s;
  uint32_t remaining_s;
  uint32_t min_severity;
  int level;
  uint64_t boosts;
  uint64_t last_boost_unix_ms;
  char last_rule_id[64];
} EdrAdaptiveCollectionStatus;

void edr_adaptive_collection_configure(const EdrConfig *cfg);
/* Unknown identities may activate the independent network/detector policy,
 * but never grant process-specific admission by PID or image name alone. */
void edr_adaptive_collection_raise(int severity, const char *rule_id,
                                   const EdrBehaviorRecord *record);
void edr_adaptive_collection_raise_for_generation(int severity, const char *rule_id,
                                                  const EdrLiveProcessGeneration *generation);
/* Grant collection to this verified lifetime without raising a global alert. */
void edr_adaptive_collection_observe_baseline(const EdrBehaviorRecord *record);
void edr_adaptive_collection_observe_parent(const EdrBehaviorRecord *record);
int edr_adaptive_collection_active(void);
int edr_adaptive_collection_should_admit_interest(const EdrSensorInterestEvent *event);
int edr_adaptive_collection_should_admit_record(const EdrBehaviorRecord *record);
void edr_adaptive_collection_get_status(EdrAdaptiveCollectionStatus *out_status);

#endif
