/* External consumers only. TDH, cache lifetimes, resolver, slot construction,
 * source-only staging and ETW1 projection all use their production code.
 * Keep unreachable service dependencies explicit: some PE linkers retain
 * their references even with function-level garbage collection enabled. */
#include "collector_file_io_test.h"
#include "edr/adaptive_collection.h"
#include "edr/ave_sdk.h"
#include "edr/command.h"
#include "edr/edr_a44_split_path_win.h"
#include "edr/etw_observability_win.h"
#include "edr/p0_rule_ir.h"
#include "edr/pmfe.h"
#include "edr/policy_v2.h"
#include "edr/process_tree_cache.h"
#include "edr/sensor_interest.h"
#include "../src/collector/ave_etw_feed_win.h"
#include <assert.h>
#include <stdlib.h>

int edr_collector_test_sensor_admit = 1;
int edr_collector_test_rule_match = 1;

/* Every intact fixture path is interesting. This isolates binding behavior
 * from the machine's installed rules without skipping collector admission. */
int edr_p0_rule_ir_file_read_path_may_match(const char *path, uint64_t *epoch) {
  assert(path && path[0]);
  if (epoch) *epoch = 1u;
  return 1;
}

int edr_sensor_interest_should_admit(const EdrSensorInterestEvent *event) {
  assert(event && (event->type == EDR_EVENT_FILE_READ || event->type == EDR_EVENT_FILE_WRITE ||
                   event->type == EDR_EVENT_FILE_CREATE || event->type == EDR_EVENT_FILE_RENAME) && event->path[0]);
  return edr_collector_test_sensor_admit;
}

void edr_ave_etw_feed_from_event(EVENT_RECORD *record, EdrEventType type,
                                uint64_t at, const char *ip, const char *domain) {
  assert(record && (type == EDR_EVENT_FILE_READ || type == EDR_EVENT_FILE_WRITE ||
                    type == EDR_EVENT_FILE_CREATE || type == EDR_EVENT_FILE_RENAME) && at);
  assert(!ip && !domain);
}

/* An unexpected side effect or entry into another event family is a test
 * failure, not a successful mock operation. abort also works with NDEBUG. */
int edr_policy_v2_ransomware_enabled(const char *control) { assert(control); return 0; }
int edr_policy_v2_mode_for_category(const char *category) { (void)category; return EDR_POLICY_MODE_OFF; }
const char *edr_policy_v2_ransomware_auto_contain_mode(void) { return "off"; }
void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { abort(); }
int edr_p0_rule_ir_br_matches_any(const EdrBehaviorRecord *record) {
  assert(record && (record->type == EDR_EVENT_FILE_WRITE || record->type == EDR_EVENT_FILE_CREATE ||
                    record->type == EDR_EVENT_FILE_RENAME));
  return edr_collector_test_rule_match;
}
int edr_p0_rule_ir_is_ready(void) { return 1; }
int edr_p0_rule_ir_is_interesting_remote_port(uint32_t port) { abort(); }
int edr_p0_rule_ir_is_interesting_process_name(const char *name) { abort(); }
int edr_adaptive_collection_should_admit_record(const EdrBehaviorRecord *record) { abort(); }
void edr_adaptive_collection_get_status(EdrAdaptiveCollectionStatus *status) { abort(); }
void edr_sensor_interest_set_ordinary_history(int enabled) { (void)enabled; abort(); }
void edr_sensor_interest_lazy_init(void) { abort(); }
void edr_sensor_interest_get_status(EdrSensorInterestStatus *status) { abort(); }
void edr_pmfe_on_process_lifecycle_hint(void) { abort(); }
/* Only the event log fixture may resolve a 4104 process generation. */
int edr_pt_cache_generation_verified_at(uint32_t pid, uint64_t at,
                                         uint64_t *key, uint64_t *birth) { abort(); }
int edr_pt_cache_generation_candidate_at(uint32_t pid, uint64_t at,
                                          uint64_t *key, uint64_t *birth) { abort(); }
int edr_pt_cache_mark_exit_generation(uint32_t pid, uint64_t key, uint64_t at) { abort(); }
unsigned edr_collector_test_stop_calls;
uint32_t edr_collector_test_stop_pid;
uint64_t edr_collector_test_stop_key, edr_collector_test_stop_birth, edr_collector_test_stop_exit;
EdrProcessExitResult edr_collector_test_stop_result = EDR_PTC_EXIT_PENDING;
EdrProcessExitResult edr_pt_cache_observe_exit_generation(
    uint32_t pid, uint64_t key, uint64_t birth, uint64_t at) {
  ++edr_collector_test_stop_calls;
  edr_collector_test_stop_pid = pid;
  edr_collector_test_stop_key = key;
  edr_collector_test_stop_birth = birth;
  edr_collector_test_stop_exit = at;
  return edr_collector_test_stop_result;
}
void AVE_CALL AVE_NotifyProcessExit(uint32_t pid) { abort(); }
void edr_etw_observability_on_slot_payload_empty(void) { abort(); }
void edr_etw_observability_on_callback(const char *tag) { abort(); }
uint64_t edr_event_bus_dropped_total(EdrEventBus *bus) { abort(); }
int edr_a44_split_path_enabled(void) { abort(); }
int edr_a44_get_stats(EdrA44Stats *stats) { abort(); }
EdrError edr_a44_split_path_start(EdrEventBus *bus) { abort(); }
int edr_a44_split_path_stop(void) { abort(); }
int edr_a44_item_pack(EVENT_RECORD *r, uint64_t at, EdrEventType type,
                      const char *tag, EdrA44QueueItem *out, int *reason) { abort(); }
int edr_a44_try_push(const EdrA44QueueItem *item) { abort(); }
void edr_a44_note_sync_fallback(void) { abort(); }
void edr_a44_item_to_event_record(const EdrA44QueueItem *item, EVENT_RECORD *record) { abort(); }
