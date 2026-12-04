/* Synthetic writer/reader process boundary; the installed Agent supplies real
 * ETW records in the separate Windows exercise. Use a fresh private directory. */
#include "file_write_history_input.h"
#include "edr/windows_event_policy.h"
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
#include "../src/command/file_write_history_pilot_grant.h"
#include <sqlite3.h>
#endif
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
static unsigned history_fixture_sidecar_opens;
static sqlite3_vfs *history_fixture_base_vfs;

static int history_fixture_fail_recheck(sqlite3_vfs *vfs, const char *path,
    sqlite3_file *file, int flags, int *opened_flags) {
  (void)vfs;
  if ((flags & SQLITE_OPEN_MAIN_DB) && (flags & SQLITE_OPEN_READONLY) && path &&
      strstr(path, ".file-write-history-pilot") && ++history_fixture_sidecar_opens == 2u)
    return SQLITE_BUSY;
  return history_fixture_base_vfs->xOpen(history_fixture_base_vfs, path, file, flags, opened_flags);
}

static int history_fixture_seed_requests(int64_t ns, int with_requests) {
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
  strcpy(r.process_generation_source, "etw_start_key_live_telemetry");
  const char *ids[] = {"request-off-zero", "request-off-64", "request-reused-path"};
  const uint64_t offsets[] = {0, UINT64_C(4294967327), UINT64_MAX};
  const unsigned lengths[] = {17u, 89u, 0u};
  const unsigned flags[] = {0u, 0x80000002u, 0u};
  for (unsigned i = 0; i < 3u; ++i) {
    r.event_time_ns = ns + (int64_t)i * INT64_C(1000000);
    strcpy(r.event_id, ids[i]);
    strcpy(r.file_path, "C:\\UserData\\scope.bin");
    r.kernel_file_write = 1;
    r.file_write_request = (EdrFileWriteRequest){
        .provider_byte_offset = offsets[i], .requested_bytes = lengths[i], .io_flags = flags[i],
        .observed = with_requests != 0, .event_version = i != 0};
    edr_local_evidence_cache_record_behavior(&r);
    if (i == 0u) {
      EdrBehaviorRecord anchor = r;
      anchor.type = EDR_EVENT_PROCESS_CREATE;
      anchor.priority = 0;
      anchor.event_time_ns = ns + 1;
      strcpy(anchor.event_id, "request-anchor");
      strcpy(anchor.detection_context, "{\"severity\":\"P1\"}");
      if (!edr_local_evidence_cache_is_candidate(&anchor)) return 3;
      edr_local_evidence_cache_record_behavior(&anchor);
    }
  }
  return 0;
}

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
  if (argc != 4) return 2;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  int archived = !strcmp(argv[1], "read-at");
  /* An archived input may already have aged out on the test machine. The
   * cache clock changes locally; grant signing and the replay ledger still
   * use the real process clock. */
  if (archived) edr_local_evidence_cache_test_set_now_unix_ns(strtoll(argv[3], NULL, 10));
#else
  int archived = 0;
#endif
  if (edr_local_evidence_cache_open_with_policy(argv[2], 64, 4, 4) != 0) return 2;
  int rc = 2;
  if (!strcmp(argv[1], "seed")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed(strtoll(argv[3], NULL, 10));
  }
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
  else if (!strcmp(argv[1], "seed-requests") || !strcmp(argv[1], "seed-requests-legacy")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed_requests(strtoll(argv[3], NULL, 10), !strcmp(argv[1], "seed-requests"));
  }
  else if (!strcmp(argv[1], "seed-overflow")) {
    edr_windows_event_policy_configure(NULL);
    rc = history_fixture_seed_overflow(strtoll(argv[3], NULL, 10));
  }
  else if (!strcmp(argv[1], "read") || !strcmp(argv[1], "read-requests") ||
           !strcmp(argv[1], "read-recheck-fault") || archived) {
    int recheck_fault = !strcmp(argv[1], "read-recheck-fault");
    sqlite3_vfs fault_vfs;
    EdrConfig cfg = {0};
    strcpy(cfg.agent.tenant_id, archived ? "synthetic-tenant" : "demand-tenant");
    strcpy(cfg.agent.endpoint_id, archived ? "synthetic-endpoint" : "demand-endpoint");
    if (recheck_fault) {
      history_fixture_base_vfs = sqlite3_vfs_find(NULL);
      if (!history_fixture_base_vfs) return 2;
      fault_vfs = *history_fixture_base_vfs;
      fault_vfs.zName = "fixture-sidecar-recheck-fault";
      fault_vfs.xOpen = history_fixture_fail_recheck;
      if (sqlite3_vfs_register(&fault_vfs, 1) != SQLITE_OK) return 2;
    }
    if (!strcmp(argv[1], "read-requests"))
      rc = history_pilot_consume_kind(&cfg, argv[2], getenv(HISTORY_SOURCE_PILOT_GRANT_ENV), 1) ? 4 : 0;
    else
      rc = history_pilot_consume(&cfg, argv[2], getenv("EDR_FILE_WRITE_HISTORY_PILOT_GRANT")) ? 4 : 0;
    if (recheck_fault) sqlite3_vfs_unregister(&fault_vfs);
  }
#endif
  edr_local_evidence_cache_close();
  return rc;
}
