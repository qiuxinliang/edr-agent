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

int main(int argc, char **argv) {
  if (argc != 4 || edr_local_evidence_cache_open_with_policy(argv[2], 64, 4, 4) != 0) return 2;
  int rc = 2;
  if (!strcmp(argv[1], "seed")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed(strtoll(argv[3], NULL, 10));
  }
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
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
