#ifndef EDR_TEST_FILE_WRITE_HISTORY_INPUT_H
#define EDR_TEST_FILE_WRITE_HISTORY_INPUT_H
#include "edr/behavior_proto.h"
#include "edr/behavior_record.h"
#include "edr/detection_decision.h"
#include "edr/local_evidence_cache.h"
#include "edr/preprocess.h"
#include "edr/sha256.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static int history_fixture_seed(int64_t base_ns) {
  static const char *const ids[] = {"pre", "post-one", "post-two"};
  static const char *const paths[] = {"C:\\UserData\\required-pre.bin", "C:\\UserData\\required-post.bin",
                                      "C:\\UserData\\required-post.bin"};
  static const int64_t offsets[] = {-1000000000, 1000000000, 1001000000};
  for (size_t i = 0; i < 3u; i++) {
    EdrBehaviorRecord r;
    edr_behavior_record_init(&r);
    r.type = EDR_EVENT_FILE_WRITE;
    r.priority = 1;
    r.pid = 97000;
    r.process_start_key = 97000;
    r.process_creation_filetime_100ns = UINT64_C(133700000000097000);
    r.file_actor_generation_validated = 1;
    r.event_time_ns = base_ns + offsets[i];
    r.file_key = (uint64_t)(offsets[i] + INT64_C(2000000000));
    strcpy(r.tenant_id, "demand-tenant");
    strcpy(r.endpoint_id, "demand-endpoint");
    strcpy(r.process_name, "validation.exe");
    strcpy(r.exe_path, "C:\\Validation\\validation.exe");
    strcpy(r.source_completeness, "COMPLETE");
    strcpy(r.event_id, ids[i]);
    strcpy(r.file_path, paths[i]);
    EdrDetectionDecision decision;
    edr_detection_decision_evaluate_after_p0(&r, &decision, 1);
    int candidate = edr_local_evidence_cache_is_candidate(&r);
    int admitted = edr_preprocess_admit_telemetry(&r, &decision);
    int upload = edr_preprocess_upload_admit(&r, &decision, 1, 0);
    uint8_t wire[8192];
    char sha[65];
    size_t bytes = edr_behavior_record_encode_protobuf(&r, wire, sizeof(wire));
    if (!bytes || edr_sha256_hex(wire, bytes, sha) != 0 || candidate) return 3;
    printf("{\"id\":\"%s\",\"ns\":\"%" PRId64 "\",\"candidate\":%d,\"admitted\":%d,"
           "\"upload_filter\":%d,\"encoded_bytes\":%zu,\"sha256\":\"%s\"}\n",
           ids[i], r.event_time_ns, candidate, admitted, upload, bytes, sha);
  }
  return 0;
}
#endif
