#include "pair_slot.h"

/* Synthetic fields only. Time assembly and successful pushes separately
 * from drain. Hash every returned payload byte for comparison across variants. */
static void pair_producer(void) {
  static const char *fields[][2] = {
      {"prov","kproc"},{"pid","4234"},{"ppid","4"},{"img","C:\\PublicFixture\\diag-child.exe"},
      {"process_creation_filetime_100ns","133700000000000001"},{"process_start_key","1000001"},
      {"cmd","C:\\PublicFixture\\diag-child.exe --source=public\r\ntest"},
      {"command_line_origin","live_same_generation"},{"img_canonical","C:\\PublicFixture\\diag-child.exe"},
      {"img_resolution_status","RESOLVED"},{"img_resolution_source","event"},{"evidence_revision","1"}};
  EdrEventBus *bus = edr_event_bus_create(8192u);
  uint64_t pushed_ns = 0, checksum = 0;
  assert(bus);
  for (unsigned j = 0; j < 8u; ++j) {
    uint64_t start = edr_monotonic_ns();
    for (unsigned i = 0; i < 4096u; ++i) {
      EdrEventSlot x = {0};
      x.type = EDR_EVENT_PROCESS_CREATE;
      x.timestamp_ns = i + 4096u*j;
      memcpy(x.data, "ETW1\n", 6u);
      x.size = 6u;
      for (unsigned k = 0; k < sizeof(fields)/sizeof(fields[0]); ++k)
        assert(edr_collector_slot_append_kv(&x, fields[k][0], fields[k][1]) == EDR_SLOT_KV_APPENDED);
      assert(edr_event_bus_try_push(bus, &x));
    }
    pushed_ns += edr_monotonic_ns() - start;
    for (unsigned i = 0; i < 4096u; ++i) {
      EdrEventSlot x;
      assert(edr_event_bus_try_pop(bus, &x));
      assert(x.timestamp_ns == i + 4096u*j && x.size > 0 && x.size <= sizeof(x.data));
      for (uint32_t n = 0; n < x.size; ++n) checksum = checksum * 131u + x.data[n];
    }
  }
  assert(edr_event_bus_used_approx(bus) == 0u && edr_event_bus_pushed_total(bus) == 32768u &&
         edr_event_bus_dropped_total(bus) == 0u);
  printf("{\"kind\":\"pair_producer\",\"events\":32768,\"push_ns\":%llu,\"checksum\":%llu}\n",
         (unsigned long long)pushed_ns, (unsigned long long)checksum);
  edr_event_bus_destroy(bus);
}
