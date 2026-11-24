#include "edr/alert_governor.h"
#include "edr/behavior_alert_emit.h"
#include "edr/event_batch.h"
#include "edr/evidence_projection.h"
#include "edr/egress_batch_policy.h"
#include "edr/policy_v2.h"
#include "edr/p0_source_only_contract.h"
#include "edr/preprocess.h"
#include "edr/process_tree_cache.h"
#include "edr/storage_queue.h"

#include "edr/v1/event.pb.h"
#include <pb_decode.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <assert.h>

static int s_queue_open;
static int s_policy_denied;
static EdrError s_enqueue_result;
static unsigned s_enqueue_calls;
static int s_enqueue_severity;
static char s_batch_id[128];
static uint8_t s_header[16];
static uint8_t s_wire[edr_v1_BehaviorEvent_size];
static size_t s_wire_len;
static unsigned s_snapshot_calls, s_deferred_calls;

int edr_policy_v2_alert_allowed(const char *triggered_tactics, const char *subject_json) {
  (void)triggered_tactics;
  (void)subject_json;
  return !s_policy_denied;
}

int edr_pt_cache_snapshot_generation_at(uint32_t pid, uint64_t key,
                                        uint64_t event_time_ns, ProcessTreeEntry *out) {
  (void)key;
  (void)pid;
  (void)event_time_ns;
  (void)out;
  s_snapshot_calls++;
  return -1;
}

int edr_pt_cache_put_generation_with_parent_state(uint32_t pid, uint32_t ppid,
    const char *name, const char *parent_name, const char *path, const char *cmd,
    uint64_t timestamp, uint64_t key, uint64_t birth, uint8_t truncation, uint8_t state) {
  (void)pid; (void)ppid; (void)name; (void)parent_name; (void)path; (void)cmd;
  (void)timestamp; (void)key; (void)birth; (void)truncation; (void)state;
  /* This durable-queue fixture has no captured generation and its cache
   * always misses. Real conflict writes are tested by ave_parent_integrity. */
  assert(!"unexpected generation cache write in durable-queue fixture");
  return -1;
}

void edr_preprocess_copy_agent_ids(char *endpoint_id, size_t endpoint_cap, char *tenant_id,
                                   size_t tenant_cap) {
  if (endpoint_cap > 0u) endpoint_id[0] = '\0';
  if (tenant_cap > 0u) tenant_id[0] = '\0';
}

int edr_event_batch_push(const uint8_t *wire, size_t wire_len) {
  (void)wire;
  (void)wire_len;
  return -1;
}

int edr_storage_queue_is_open(void) { return s_queue_open; }

EdrError edr_storage_queue_p0_deferred_complete(const char *key,const char *batch,
    const uint8_t *wire,size_t length,const char *reason) {
  (void)key; (void)reason;
  s_deferred_calls++;
  return edr_storage_queue_enqueue(batch,wire,length,0,EDR_STORAGE_QUEUE_SEVERITY_TERMINAL);
}

EdrError edr_storage_queue_enqueue(const char *batch_id, const uint8_t *wire,
                                   size_t wire_len, int compressed, int severity) {
  (void)compressed;
  s_enqueue_calls++;
  snprintf(s_batch_id, sizeof(s_batch_id), "%s", batch_id ? batch_id : "");
  s_enqueue_severity = severity;
  if (s_enqueue_result == EDR_OK && wire_len >= 16u && wire_len - 16u <= sizeof(s_wire)) {
    uint32_t n = (uint32_t)wire[12] | ((uint32_t)wire[13] << 8) |
                 ((uint32_t)wire[14] << 16) | ((uint32_t)wire[15] << 24);
    if ((size_t)n == wire_len - 16u) {
      memcpy(s_header, wire, sizeof(s_header));
      memcpy(s_wire, wire + 16u, n);
      s_wire_len = n;
    }
  }
  return s_enqueue_result;
}

static int prepare_object_fixture(void *context) {
  unsigned *calls = context;
  (*calls)++;
  return 1;
}

static int frozen_gate(void *context) { return *(const int *)context; }

static void test_frozen_owner_handoff(void) {
  static const uint8_t wire[]={'B','A','T','1',1,0,0,0,8,0,0,0,4,0,0,0,0x71,0x72,0x73,0x74};
  const char *owner="frozen-owner-key";
  AVEBehaviorAlert alert={0};
  alert.timestamp_ns=1700000000000000000LL;
  strcpy(alert.user_subject_json,"{\"rule_id\":\"frozen-handoff-fixture\"}");
  unsigned baseline=s_deferred_calls;
  int gate=0;
  edr_alert_governor_reset_for_test();
  assert(edr_behavior_alert_replay_frozen(&alert,owner,wire,sizeof(wire),frozen_gate,&gate)==
         EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED);
  assert(s_deferred_calls==baseline);
  gate=1;
  s_policy_denied=1;
  assert(edr_behavior_alert_replay_frozen(&alert,owner,wire,sizeof(wire),frozen_gate,&gate)==
         EDR_BEHAVIOR_RECORD_ALERT_EMIT_POLICY_DENIED);
  assert(s_deferred_calls==baseline);
  s_policy_denied=0;
  s_enqueue_result=EDR_ERR_SQLITE_WRITE;
  assert(edr_behavior_alert_replay_frozen(&alert,owner,wire,sizeof(wire),frozen_gate,&gate)==
         EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED);
  assert(s_deferred_calls==baseline+1u);
  s_enqueue_result=EDR_OK;
  assert(edr_behavior_alert_replay_frozen(&alert,owner,wire,sizeof(wire),frozen_gate,&gate)==
         EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED);
  assert(s_deferred_calls==baseline+2u && s_wire_len==sizeof(wire)-16u);
  assert(!memcmp(s_header,wire,16u) && !memcmp(s_wire,wire+16u,s_wire_len));
}

int main(void) {
  EdrBehaviorRecord record;
  AVEBehaviorAlert alert;
  edr_v1_BehaviorEvent decoded = edr_v1_BehaviorEvent_init_zero;

  memset(&record, 0, sizeof(record));
  snprintf(record.event_id, sizeof(record.event_id), "source-frame");
  snprintf(record.exe_path, sizeof(record.exe_path), "C:/source.exe");
  record.pid = 8080u;

  memset(&alert, 0, sizeof(alert));
  alert.pid = 8080u;
  snprintf(alert.process_name, sizeof(alert.process_name), "source.exe");
  snprintf(alert.user_subject_json, sizeof(alert.user_subject_json),
           "{\"rule_id\":\"R-TEST\"}");

  edr_alert_governor_reset_for_test();
  s_queue_open = 0;
  s_enqueue_result = EDR_OK;
  if (edr_behavior_record_alert_emit_to_batch(&record, &alert) != 0 || s_enqueue_calls != 0u) {
    fprintf(stderr, "closed durable queue was reported as a successful combined frame\n");
    return 1;
  }

  s_queue_open = 1;
  s_enqueue_result = EDR_ERR_QUEUE_FULL;
  if (edr_behavior_record_alert_emit_to_batch(&record, &alert) != 0 || s_enqueue_calls != 1u) {
    fprintf(stderr, "queue-full durable handoff was reported as successful\n");
    return 2;
  }
  s_enqueue_result = EDR_ERR_SQLITE_WRITE;
  if (edr_behavior_record_alert_emit_to_batch(&record, &alert) != 0 || s_enqueue_calls != 2u) {
    fprintf(stderr, "storage write failure was reported as successful\n");
    return 3;
  }
  s_enqueue_result = EDR_OK;
  if (edr_behavior_record_alert_emit_to_batch(&record, &alert) != 1 || s_enqueue_calls != 3u ||
      s_enqueue_severity != 1) {
    fprintf(stderr, "combined frame was not durably accepted at high priority\n");
    return 4;
  }
  if (strncmp(s_batch_id, "p0-", 3u) != 0 || strlen(s_batch_id) != 67u) {
    fprintf(stderr, "combined P0 batch id is not a full durable payload SHA-256\n");
    return 5;
  }
  {
    EdrAlertGovernorStats stats;
    edr_alert_governor_get_stats(&stats);
    if (stats.admitted != 1u || stats.suppressed != 0u) {
      fprintf(stderr, "failed push polluted governor state\n");
      return 5;
    }
  }
  pb_istream_t stream = pb_istream_from_buffer(s_wire, s_wire_len);
  if (!pb_decode(&stream, edr_v1_BehaviorEvent_fields, &decoded) ||
      strcmp(decoded.event_id, record.event_id) != 0 || !decoded.has_behavior_alert ||
      strcmp(decoded.behavior_alert.user_subject_json, alert.user_subject_json) != 0) {
    fprintf(stderr, "combined frame did not preserve source and nested alert\n");
    return 6;
  }
  memset(&decoded, 0, sizeof(decoded));
  record.type = EDR_EVENT_PROCESS_CREATE;
  if (!edr_p0_source_only_build_pre_evaluation_record(
          &record, "missing_process_identity", &record)) {
    fprintf(stderr, "production pre-evaluation source-only builder rejected valid input\n");
    return 7;
  }
  if (edr_behavior_record_emit_durable(&record) != 1 || s_enqueue_calls != 4u ||
      s_enqueue_severity != EDR_STORAGE_QUEUE_SEVERITY_P0_SOURCE_ONLY) {
    fprintf(stderr, "source-only P0 disposition was not durably accepted\n");
    return 7;
  }
  if (strncmp(s_batch_id, "p0-source-", 10u) != 0 || strlen(s_batch_id) != 74u) {
    fprintf(stderr, "source-only P0 batch id is not a full durable payload SHA-256\n");
    return 8;
  }
  stream = pb_istream_from_buffer(s_wire, s_wire_len);
  if (!pb_decode(&stream, edr_v1_BehaviorEvent_fields, &decoded) ||
      decoded.has_behavior_alert || strcmp(decoded.event_id, record.event_id) != 0 ||
      strcmp(decoded.ave_result_json, record.detection_context) != 0) {
    fprintf(stderr, "source-only P0 disposition did not preserve source evidence\n");
    return 8;
  }
  snprintf(record.detection_context, sizeof(record.detection_context),
           "{\"p0_disposition\":\"NOT_EVALUABLE\",\"reason\":\"missing_process_identity\"}");
  if (edr_behavior_record_emit_durable(&record) != 0 || s_enqueue_calls != 4u) {
    fprintf(stderr, "malformed source-only P0 disposition bypassed the durable contract\n");
    return 9;
  }
  /* Deferred combined frames must use the atomic owner port, and cannot
   * enrich the retained source from a later PID/time-only cache snapshot. */
  record.detection_context[0]='\0';
  snprintf(record.event_id,sizeof(record.event_id),"deferred-source-frame");
  record.process_start_key=UINT64_C(11540474045138508);
  record.process_creation_filetime_100ns=UINT64_C(134337835418663457);
  snprintf(record.parent_name,sizeof(record.parent_name),"captured-parent.exe");
  edr_alert_governor_reset_for_test();
  s_snapshot_calls=0u;
  s_enqueue_result=EDR_ERR_SQLITE_WRITE;
  if (edr_behavior_record_alert_emit_deferred(&record,&alert,"retained-owner",NULL) !=
          EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED ||
      s_deferred_calls!=1u || s_snapshot_calls!=0u) {
    fprintf(stderr,"failed deferred atomic handoff or immutable source contract violated\n");
    return 10;
  }
  s_enqueue_result=EDR_OK;
  if (edr_behavior_record_alert_emit_deferred(&record,&alert,"retained-owner",NULL) !=
          EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED || s_deferred_calls!=2u || s_snapshot_calls!=0u) {
    fprintf(stderr,"deferred handoff did not recover through its durable owner\n");
    return 11;
  }
  memset(&decoded,0,sizeof(decoded));
  stream=pb_istream_from_buffer(s_wire,s_wire_len);
  if (!pb_decode(&stream,edr_v1_BehaviorEvent_fields,&decoded) ||
      strcmp(decoded.event_id,record.event_id) || !decoded.has_behavior_alert ||
      !decoded.has_process_context ||
      strcmp(decoded.process_context.parent_name,record.parent_name)) {
    fprintf(stderr,"deferred wire lost captured source or parent fields\n");
    return 12;
  }
  memset(&record, 0, sizeof(record));
  memset(&alert, 0, sizeof(alert));
  record.type = EDR_EVENT_FILE_WRITE;
  record.is_linux_inotify_object = 1u;
  record.event_time_ns = INT64_C(1795490097376126000);
  record.priority = 1u;
  record.evidence_projection_version = EDR_EVIDENCE_PROJECTION_VERSION;
  record.required_evidence_fields = EDR_EVIDENCE_FILE;
  alert.anomaly_score = 0.95f;
  alert.timestamp_ns = record.event_time_ns;
  snprintf(record.event_id, sizeof(record.event_id), "e-167a251d20b810-18eadcbb0bd5e343-1b3");
  snprintf(record.endpoint_id, sizeof(record.endpoint_id), "object-probe");
  snprintf(record.tenant_id, sizeof(record.tenant_id), "isolated-fixture");
  snprintf(record.file_path, sizeof(record.file_path), "/tmp/edr-safe-20261124-2d46e8de60744a4cae53a488f683cf4a-pos.edrprobe");
  snprintf(alert.user_subject_json, sizeof(alert.user_subject_json),
           "{\"subject_type\":\"edr_dynamic_rule\",\"rule_id\":\"R-LINUX-901\","
           "\"rules_bundle_version\":\"edr-linux-p0-v1-d64e422d4b18f076df1be9870d7654e8\","
           "\"rules_bundle_sha256\":\"72e9fee5051c756dd8363c3459050b58bcd963199398e7327e72ce8daaf02a01\","
           "\"context\":{\"source_event_id\":\"%s\",\"pid\":0,\"event_type\":11,"
           "\"endpoint_id\":\"object-probe\",\"tenant_id\":\"isolated-fixture\"},"
           "\"enforcement\":{\"requested\":false,\"attempted\":false,\"succeeded\":false}}", record.event_id);
  edr_alert_governor_reset_for_test();
  unsigned expected_calls = s_enqueue_calls + 1u;
  unsigned prepares = 0u;
  unsigned snapshots = s_snapshot_calls;
  EdrBehaviorRecordAlertEmitOutcome outcome = edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(
      &record, &alert, prepare_object_fixture, &prepares);
  if (outcome != EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED || s_enqueue_calls != expected_calls) {
    fprintf(stderr,"valid observed object-only alert rejected: outcome=%d prepare_calls=%u queue_calls=%u (expected %u)\n",
            outcome, prepares, s_enqueue_calls, expected_calls);
    return 13;
  }
  memset(&decoded, 0, sizeof(decoded));
  stream = pb_istream_from_buffer(s_wire, s_wire_len);
  if (!pb_decode(&stream, edr_v1_BehaviorEvent_fields, &decoded) ||
      !decoded.has_behavior_alert || decoded.pid || decoded.behavior_alert.pid ||
      strcmp(decoded.event_id, record.event_id) || decoded.which_detail != edr_v1_BehaviorEvent_file_tag ||
      strcmp(decoded.detail.file.target_path, record.file_path) || prepares != 1u ||
      s_snapshot_calls != snapshots) {
    fprintf(stderr, "object-only alert lost object identity or invented a writer\n");
    return 14;
  }
  const char *wire_path = getenv("EDR_TEST_OBJECT_ALERT_FRAME");
  if (wire_path && wire_path[0]) {
    FILE *wire = fopen(wire_path, "wb");
    if (!wire) return 15;
    int ok = fwrite(s_header, 1u, sizeof(s_header), wire) == sizeof(s_header) &&
        fwrite(s_wire, 1u, s_wire_len, wire) == s_wire_len;
    if (fclose(wire) != 0 || !ok) return 15;
  }
  char policy_reason[96];
  uint8_t *bat = malloc(s_wire_len + 4u);
  if (!bat) return 16;
  memcpy(bat, s_header + 12, 4u);
  memcpy(bat + 4u, s_wire, s_wire_len);
  int admitted = edr_egress_batch_validate(s_header, 12u, bat, s_wire_len + 4u,
                                          policy_reason, sizeof(policy_reason));
  printf("old reader wire acceptance=%d reason=%s\n", admitted, policy_reason);
  free(bat);
  edr_alert_governor_reset_for_test();
  record.is_linux_inotify_object = 0u;
  if (edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(&record, &alert, prepare_object_fixture, &prepares) ==
      EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED || s_enqueue_calls != expected_calls || prepares != 1u) return 16;
  record.is_linux_inotify_object = 1u;
  if (edr_behavior_record_alert_emit_to_batch(&record, &alert) || s_enqueue_calls != expected_calls) return 17;
  char original_subject[sizeof(alert.user_subject_json)];
  memcpy(original_subject, alert.user_subject_json, sizeof(original_subject));
  char *requested = strstr(alert.user_subject_json, "\"requested\":false");
  if (!requested) return 18;
  memcpy(requested + strlen("\"requested\":"), "true ", 5u);
  if (edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(&record, &alert, prepare_object_fixture, &prepares) ==
      EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED || s_enqueue_calls != expected_calls) return 19;
  memcpy(alert.user_subject_json, original_subject, sizeof(original_subject));
  snprintf(alert.user_subject_json, sizeof(alert.user_subject_json),
           "{\"subject_type\":\"edr_dynamic_rule\",\"captured_process\":{},\"enforcement\":{\"requested\":false,\"attempted\":false,\"succeeded\":false}}");
  if (edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(&record, &alert, prepare_object_fixture, &prepares) ==
      EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED || s_enqueue_calls != expected_calls) return 20;
  puts("object-only direct alert accepted with no writer; unproven and action claims rejected");
  test_frozen_owner_handoff();
  return 0;
}
