/* Synthetic writer/reader process boundary; the installed Agent supplies real
 * ETW records in the separate Windows exercise. Use a fresh private directory. */
#include "file_write_history_input.h"
#include "edr/windows_event_policy.h"
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
#include "../src/command/file_write_history_pilot_grant.h"
#endif
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
static int history_fixture_seed_overflow(int64_t first_ns) {
  EdrBehaviorRecord r;
  edr_behavior_record_init(&r);
  r.type = EDR_EVENT_FILE_WRITE;
  r.priority = 1;
  r.pid = 97000;
  r.process_start_key = 97000;
  r.process_creation_filetime_100ns = UINT64_C(133700000000097000);
  r.file_actor_generation_validated = 1;
  r.file_key = 20;
  strcpy(r.tenant_id, "demand-tenant");
  strcpy(r.endpoint_id, "demand-endpoint");
  strcpy(r.process_name, "validation.exe");
  strcpy(r.exe_path, "C:\\Validation\\validation.exe");
  strcpy(r.source_completeness, "COMPLETE");
  strcpy(r.file_path, "C:\\UserData\\overflow.bin");
  for (unsigned i = 0; i < 17u; ++i) {
    r.event_time_ns = first_ns + i * INT64_C(1000000);
    snprintf(r.event_id, sizeof(r.event_id), "overflow-%02u", i);
    if (edr_local_evidence_cache_is_candidate(&r)) return 3;
    edr_local_evidence_cache_record_behavior(&r);
  }
  return 0;
}
#endif

int main(int argc, char **argv) {
  if (argc != 4 || edr_local_evidence_cache_open_with_policy(argv[2], 64, 4, 4) != 0) return 2;
  int rc = 2;
  if (!strcmp(argv[1], "seed")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed(strtoll(argv[3], NULL, 10));
  }
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
  else if (!strcmp(argv[1], "seed-overflow")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed_overflow(strtoll(argv[3], NULL, 10));
  }
  else if (!strcmp(argv[1], "read")) {
    EdrConfig cfg = {0};
    strcpy(cfg.agent.tenant_id, "demand-tenant");
    strcpy(cfg.agent.endpoint_id, "demand-endpoint");
    rc = history_pilot_consume(&cfg, argv[2], getenv("EDR_FILE_WRITE_HISTORY_PILOT_GRANT")) ? 4 : 0;
  }
#endif
  edr_local_evidence_cache_close();
  return rc;
}
