#ifndef EDR_COLLECTOR_FILE_IO_TEST_H
#define EDR_COLLECTOR_FILE_IO_TEST_H

#ifndef EDR_COLLECTOR_FILE_IO_TESTING
#error Test-only collector entry points
#endif

#include <windows.h>
#include <evntcons.h>
#include "edr/event_bus.h"
#include "edr/collector.h"
#include "edr/process_generation.h"
#include "edr/behavior_record.h"

void edr_collector_file_io_test_reset(EdrEventBus *bus);
void edr_collector_file_io_test_monitor(const struct EdrConfig *cfg);
uint64_t edr_collector_file_io_test_new_epoch(void);
void edr_collector_file_io_test_feed(EVENT_RECORD *record, uint64_t event_ns);
/* Load the real collector cache through its production exact-generation owner. */
void edr_collector_file_io_test_observe_process(const EdrBehaviorRecord *record);
/* Exercise the production Stop decoder/binding before optional admission. */
int edr_collector_process_stop_test_observe(EVENT_RECORD *record);
int edr_collector_file_io_test_pending(EdrEventSlot *slot);
void edr_collector_file_io_test_health(EdrCollectorHealth *health);
void edr_collector_file_io_test_self_identity(const EdrLiveProcessGeneration *identity);
/* Isolated processing-clock control; zero restores the production clock. */
void edr_collector_file_io_test_canary_clock(uint64_t processing_ns);
/* Test-owned injection at the real binding append boundary. */
void edr_collector_file_io_test_before_binding(EdrEventSlot *slot);

#endif
