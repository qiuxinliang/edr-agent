#include "edr/validation_trace.h"
#include "edr/behavior_alert_emit.h"

#include "edr/alert_governor.h"
#include "edr/behavior_proto.h"
#include "edr/event_batch.h"
#include "edr/local_evidence_cache.h"
#include "edr/preprocess.h"
#include "edr/policy_v2.h"
#include "edr/process_tree_cache.h"
#include "edr/process_generation.h"
#include "edr/p0_source_only_contract.h"
#include "edr/sha256.h"
#include "edr/storage_queue.h"
#include "edr/transport_sink.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include "cJSON.h"

#ifndef EDR_HAVE_NANOPB
#pragma message("WARNING: EDR_HAVE_NANOPB not defined; ALL P0 and AVE behavior alerts will be silently dropped. Build with nanopb support for production use.")
#endif

static void warn_encoding_once(void) {
  static int s_done;
  const char *enc = getenv("EDR_BEHAVIOR_ENCODING");
  if (s_done) {
    return;
  }
  if (enc && strcmp(enc, "protobuf") != 0 && strcmp(enc, "protobuf_c") != 0) {
    fprintf(stderr,
            "[edr] behavior alert frames use protobuf; for platform ingest use "
            "EDR_BEHAVIOR_ENCODING=protobuf (or protobuf_c) so batches are uniformly decodable.\n");
  }
  s_done = 1;
}

#ifdef EDR_HAVE_NANOPB
static int process_name_is_placeholder(const char *name) {
  if (!name || !name[0]) return 1;
  if (strncmp(name, "pid:", 4) != 0) return 0;
  const char *p = name + 4;
  if (!*p) return 0;
  while (*p >= '0' && *p <= '9') p++;
  return *p == '\0';
}

/* The P0 rule already matched the monitored object. A real inotify write
 * can carry that observation even when no writer identity is available. */
static int is_unattributed_p0_file_alert(const EdrBehaviorRecord *record,
                                         const AVEBehaviorAlert *alert) {
  if (!record->is_linux_inotify_object ||
      (record->type != EDR_EVENT_FILE_WRITE && record->type != EDR_EVENT_FILE_CREATE) ||
      !record->file_path[0] || record->pid || record->ppid || alert->pid || alert->ppid ||
      record->process_start_key || record->process_creation_filetime_100ns ||
      record->process_name[0] || record->exe_path[0] || record->cmdline[0] ||
      alert->process_name[0] || alert->process_path[0] || alert->cmdline[0]) {
    return 0;
  }
  cJSON *subject = cJSON_ParseWithOpts(alert->user_subject_json, NULL, 1);
  const cJSON *type = cJSON_GetObjectItemCaseSensitive(subject, "subject_type");
  const cJSON *enforcement = cJSON_GetObjectItemCaseSensitive(subject, "enforcement");
  int valid = cJSON_IsString(type) && strcmp(type->valuestring, "edr_dynamic_rule") == 0 &&
      !cJSON_GetObjectItemCaseSensitive(subject, "captured_process") &&
      !cJSON_GetObjectItemCaseSensitive(subject, "enforcement_terminal") &&
      cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(enforcement, "requested")) &&
      cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(enforcement, "attempted")) &&
      cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(enforcement, "succeeded"));
  cJSON_Delete(subject);
  return valid;
}

static int enrich_alert_process_snapshot(AVEBehaviorAlert *alert) {
  if (!alert || alert->pid == 0u) return 0;
  EdrAveProcessIdentity capture;
  int captured = edr_behavior_alert_process_identity(alert, &capture);
  if (captured < 0) return 0;
  /* The legacy SDK has no captured child generation. Never infer its parent
   * from a PID/time-only snapshot. Valid source PPID remains untouched. */
  if (!captured ||
      !capture.process_start_key || !capture.process_creation_filetime_100ns ||
      alert->timestamp_ns <= 0 ||
      !edr_process_generation_contains_event(capture.process_creation_filetime_100ns,
                                              (uint64_t)alert->timestamp_ns)) return 1;
  ProcessTreeEntry snapshot;
  uint64_t event_time_ns = alert->timestamp_ns > 0 ? (uint64_t)alert->timestamp_ns : 0u;
  if (edr_pt_cache_snapshot_generation_at(alert->pid, capture.process_start_key, event_time_ns, &snapshot) != 0 ||
      snapshot.creation_filetime_100ns != capture.process_creation_filetime_100ns ||
      (snapshot.source_truncation_mask & EDR_PTC_SOURCE_TRUNC_EXE_PATH) ||
      (alert->process_path[0] && snapshot.exe_path[0] && strcmp(alert->process_path, snapshot.exe_path))) return 1;
  uint32_t merged_pid = capture.parent_pid;
  uint8_t merged_state = capture.parent_pid_state;
  edr_parent_pid_merge(&merged_pid, &merged_state, snapshot.ppid, snapshot.parent_pid_state);
  if (merged_state == EDR_PARENT_PID_CONFLICT &&
      snapshot.parent_pid_state != EDR_PARENT_PID_CONFLICT) {
    /* The tree owns this exact lifetime. Remember the disagreement even if
     * rebuilding this alert fails; later sparse events must not confirm it. */
    (void)edr_pt_cache_put_generation_with_parent_state(alert->pid, snapshot.ppid,
        NULL, NULL, NULL, NULL, snapshot.last_seen_ns, snapshot.process_start_key,
        snapshot.creation_filetime_100ns, 0u, EDR_PARENT_PID_CONFLICT);
  }
  if (merged_pid != capture.parent_pid || merged_state != capture.parent_pid_state) {
    cJSON *subject = cJSON_ParseWithOpts(alert->user_subject_json, NULL, 1);
    cJSON *captured = cJSON_GetObjectItemCaseSensitive(subject, "captured_process");
    cJSON *ctx = cJSON_GetObjectItemCaseSensitive(subject, "detection_context");
    cJSON *process = cJSON_GetObjectItemCaseSensitive(ctx, "process");
    int updated = cJSON_IsObject(captured) &&
      cJSON_ReplaceItemInObjectCaseSensitive(captured, "parent_pid", cJSON_CreateNumber(merged_pid)) &&
      cJSON_ReplaceItemInObjectCaseSensitive(captured, "parent_pid_state", cJSON_CreateNumber(merged_state)) &&
      (!cJSON_IsObject(process) ||
       cJSON_ReplaceItemInObjectCaseSensitive(process, "parent_pid", cJSON_CreateNumber(merged_pid)));
    char *text = updated ? cJSON_PrintUnformatted(subject) : NULL;
    if (!text || strlen(text) >= sizeof(alert->user_subject_json)) {
      free(text); cJSON_Delete(subject);
      fprintf(stderr, "[edr] parent identity projection failed; new alert was not queued\n");
      return 0;
    }
    memcpy(alert->user_subject_json, text, strlen(text) + 1u);
    alert->ppid = merged_pid;
    free(text); cJSON_Delete(subject);
  }
  if (process_name_is_placeholder(alert->process_name) && snapshot.process_name[0]) {
    snprintf(alert->process_name, sizeof(alert->process_name), "%s", snapshot.process_name);
  }
  if (!alert->process_path[0] && snapshot.exe_path[0]) {
    snprintf(alert->process_path, sizeof(alert->process_path), "%s", snapshot.exe_path);
  }
  if (!alert->cmdline[0] && snapshot.cmdline[0]) {
    snprintf(alert->cmdline, sizeof(alert->cmdline), "%s", snapshot.cmdline);
  }
  return 1;
}

static int emit_raw(const AVEBehaviorAlert *a, const char *ep, const char *te) {
  uint8_t buf[65536];
  size_t n = edr_behavior_alert_encode_protobuf(a, ep, te, buf, sizeof(buf));
  if (n > 0) {
    return edr_event_batch_push(buf, n) == 0;
  } else {
    static int s_logged_once = 0;
    if (!s_logged_once) {
      fprintf(stderr, "[P0 WARN] Alert encode failed: endpoint=%s tenant=%s\n", ep, te);
      s_logged_once = 1;
    }
  }
  return 0;
}

static size_t behavior_frame_encode_durable_wire(const uint8_t *frame, size_t frame_len,
                                                 uint8_t *wire, size_t wire_cap) {
  size_t body_len;
  size_t wire_len;
  if (!frame || frame_len == 0u || !wire || frame_len > UINT32_MAX - 4u) {
    return 0u;
  }
  body_len = 4u + frame_len;
  wire_len = 12u + body_len;
  if (wire_len > wire_cap) {
    return 0u;
  }
  /* BAT1 header + exactly one length-prefixed protobuf frame. */
  wire[0] = (uint8_t)(EDR_TRANSPORT_BATCH_MAGIC_RAW & 0xffu);
  wire[1] = (uint8_t)((EDR_TRANSPORT_BATCH_MAGIC_RAW >> 8) & 0xffu);
  wire[2] = (uint8_t)((EDR_TRANSPORT_BATCH_MAGIC_RAW >> 16) & 0xffu);
  wire[3] = (uint8_t)((EDR_TRANSPORT_BATCH_MAGIC_RAW >> 24) & 0xffu);
  wire[4] = 1u; wire[5] = 0u; wire[6] = 0u; wire[7] = 0u;
  wire[8] = (uint8_t)(body_len & 0xffu);
  wire[9] = (uint8_t)((body_len >> 8) & 0xffu);
  wire[10] = (uint8_t)((body_len >> 16) & 0xffu);
  wire[11] = (uint8_t)((body_len >> 24) & 0xffu);
  wire[12] = (uint8_t)(frame_len & 0xffu);
  wire[13] = (uint8_t)((frame_len >> 8) & 0xffu);
  wire[14] = (uint8_t)((frame_len >> 16) & 0xffu);
  wire[15] = (uint8_t)((frame_len >> 24) & 0xffu);
  memmove(wire + 16u, frame, frame_len);
  return wire_len;
}

int edr_behavior_durable_wire_batch_id(const char *kind, const uint8_t *wire, size_t wire_len,
                                       char *out, size_t out_cap) {
  char sha256[65];
  if (!kind || !wire || wire_len == 0u || !out || out_cap == 0u ||
      edr_sha256_hex(wire, wire_len, sha256) != 0) {
    if (out && out_cap > 0u) out[0] = '\0';
    return 0;
  }
  snprintf(out, out_cap, "%s-%s", kind, sha256);
  return out[0] != '\0';
}

static size_t record_frame_encode(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert,uint8_t *frame,size_t capacity,int outbound) {
#ifdef EDR_HAVE_NANOPB
  char *subject = NULL, *parent = NULL;
  edr_local_evidence_cache_resolve_commands(record, &subject, &parent);
  size_t n = outbound?
    edr_behavior_record_encode_protobuf_facts(record,alert,subject,parent,frame,capacity):
    edr_behavior_record_encode_protobuf_full_facts(record,alert,subject,parent,frame,capacity);
  free(subject); free(parent);
  return n;
#else
  (void)record; (void)alert; (void)frame; (void)capacity;
  return 0;
#endif
}
size_t edr_behavior_record_encode_frame(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert,uint8_t *frame,size_t capacity) {
  return record_frame_encode(record,alert,frame,capacity,1);
}

size_t edr_behavior_record_alert_encode_durable_wire(const EdrBehaviorRecord *record,
                                                      const AVEBehaviorAlert *alert,
                                                      uint8_t *wire, size_t wire_cap) {
#ifdef EDR_HAVE_NANOPB
  if (!wire || wire_cap <= 16u) return 0;
  size_t n = record_frame_encode(record,alert,wire+16u,wire_cap-16u,0);
  return behavior_frame_encode_durable_wire(wire + 16u, n, wire, wire_cap);
#else
  (void)record;
  (void)alert;
  (void)wire;
  (void)wire_cap;
  return 0u;
#endif
}

size_t edr_behavior_record_encode_durable_wire(const EdrBehaviorRecord *record,
                                               uint8_t *wire, size_t wire_cap) {
#ifdef EDR_HAVE_NANOPB
  if (!wire || wire_cap <= 16u) return 0;
  size_t n = record_frame_encode(record,NULL,wire+16u,wire_cap-16u,0);
  return behavior_frame_encode_durable_wire(wire + 16u, n, wire, wire_cap);
#else
  (void)record;
  (void)wire;
  (void)wire_cap;
  return 0u;
#endif
}

static int enqueue_durable_p0_wire(const char *batch_id, const uint8_t *wire, size_t wire_len,
                                   int severity) {
  if (!batch_id || !batch_id[0] || !wire || wire_len == 0u || !edr_storage_queue_is_open()) {
    return 0;
  }
  return edr_storage_queue_enqueue(batch_id, wire, wire_len, 0, severity) == EDR_OK;
}

static uint8_t *alloc_wire_facts(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert,const EdrCommandFacts *facts,size_t *length,int outbound) {
  const size_t cap = EDR_EVENT_BATCH_CAP;
  uint8_t *wire;
  if (!length) return NULL;
  *length = 0;
  wire = (uint8_t *)malloc(cap);
  if (!wire) return NULL;
#ifdef EDR_HAVE_NANOPB
  if (facts) {
    /* Snapshot-owned bodies are authoritative for this replay. Do not query
     * a later cache observation or depend on evidence-cache retention. */
    size_t n = outbound?
      edr_behavior_record_encode_protobuf_facts(record,alert,facts->subject,facts->parent,wire+16u,cap-16u):
      edr_behavior_record_encode_protobuf_full_facts(record,alert,facts->subject,facts->parent,wire+16u,cap-16u);
    *length = behavior_frame_encode_durable_wire(wire + 16u, n, wire, cap);
  } else
#else
  (void)facts;
#endif
  {
#ifdef EDR_HAVE_NANOPB
    if (outbound) {
      size_t n=record_frame_encode(record,alert,wire+16u,cap-16u,1);
      *length=behavior_frame_encode_durable_wire(wire+16u,n,wire,cap);
    } else
#endif
    { *length = alert ? edr_behavior_record_alert_encode_durable_wire(record, alert, wire, cap)
                      : edr_behavior_record_encode_durable_wire(record, wire, cap); }
  }
  if (!*length) { free(wire); return NULL; }
  return wire;
}
uint8_t *edr_behavior_record_alloc_durable_wire_facts(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert,const EdrCommandFacts *facts,size_t *length) {
  return alloc_wire_facts(record,alert,facts,length,0);
}
uint8_t *edr_behavior_record_alloc_outbound_wire_facts(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert,const EdrCommandFacts *facts,size_t *length) {
  return alloc_wire_facts(record,alert,facts,length,1);
}

uint8_t *edr_behavior_record_alloc_durable_wire(const EdrBehaviorRecord *record,
    const AVEBehaviorAlert *alert, size_t *length) {
  return edr_behavior_record_alloc_durable_wire_facts(record, alert, NULL, length);
}

static int emit_record_alert_raw(const EdrBehaviorRecord *record, const AVEBehaviorAlert *alert) {
  char batch_id[128];
  size_t wire_len = 0;
  uint8_t *wire = edr_behavior_record_alloc_outbound_wire_facts(record,alert,NULL,&wire_len);
  if (wire_len == 0u ||
      !edr_behavior_durable_wire_batch_id("p0", wire, wire_len, batch_id, sizeof(batch_id))) {
    free(wire);
    return 0;
  }
  edr_validation_trace_bind(record, batch_id, wire, wire_len);
  int ok = enqueue_durable_p0_wire(batch_id, wire, wire_len,
                                  EDR_STORAGE_QUEUE_SEVERITY_TERMINAL);
  edr_validation_trace_event(record, "alert_enqueue", ok ? "accepted" : "failed");
  free(wire);
  return ok;
}

typedef struct CombinedEmitContext {
  const EdrBehaviorRecord *record;
  const AVEBehaviorAlert *alert;
  EdrBehaviorRecordAlertPrepareFn prepare;
  void *prepare_context;
  const char *deferred_key;
  const EdrCommandFacts *facts;
  const uint8_t *frozen_wire;
  size_t frozen_length;
} CombinedEmitContext;

static int emit_record_alert_callback(void *context) {
  CombinedEmitContext *combined = context;
  if (!combined) return 0;
  if (combined->prepare && !combined->prepare(combined->prepare_context)) return 0;
  if (combined->deferred_key) {
    char batch_id[128];
    size_t n = 0;
    if (combined->frozen_wire) {
      return edr_behavior_durable_wire_batch_id("p0",combined->frozen_wire,combined->frozen_length,batch_id,sizeof(batch_id)) &&
          edr_storage_queue_p0_deferred_complete(combined->deferred_key,batch_id,
              combined->frozen_wire,combined->frozen_length,"queue_accepted")==EDR_OK;
    }
    uint8_t *wire = edr_behavior_record_alloc_outbound_wire_facts(combined->record,combined->alert,combined->facts,&n);
    int ok = n && edr_behavior_durable_wire_batch_id("p0", wire, n, batch_id, sizeof(batch_id));
    if (ok) {
      edr_validation_trace_bind(combined->record, batch_id, wire, n);
      ok = edr_storage_queue_p0_deferred_complete(combined->deferred_key,
          batch_id, wire, n, "queue_accepted") == EDR_OK;
    }
    edr_validation_trace_event(combined->record, "alert_enqueue", ok ? "accepted" : "failed");
    free(wire);
    return ok;
  }
  return emit_record_alert_raw(combined->record, combined->alert);
}

static void emit_volume_summary(uint64_t suppressed_count, uint64_t timestamp_ns,
                                const char *ep, const char *te) {
  /* The governor owns aggregate health counters, already exposed by the
   * capability manifest. A pid=0 pseudo-alert would contaminate a batch of
   * genuine alerts and has no detection provenance. Keep its local diagnostic
   * and send only the whitelisted health counters through their normal owner. */
  (void)timestamp_ns; (void)ep; (void)te;
  fprintf(stderr, "[alert-governor] suppressed_count=%llu period_seconds=60\n",
          (unsigned long long)suppressed_count);
}
#else
size_t edr_behavior_record_alert_encode_durable_wire(const EdrBehaviorRecord *record,
                                                      const AVEBehaviorAlert *alert,
                                                      uint8_t *wire, size_t wire_cap) {
  (void)record;
  (void)alert;
  (void)wire;
  (void)wire_cap;
  return 0u;
}

size_t edr_behavior_record_encode_durable_wire(const EdrBehaviorRecord *record,
                                               uint8_t *wire, size_t wire_cap) {
  (void)record;
  (void)wire;
  (void)wire_cap;
  return 0u;
}

int edr_behavior_durable_wire_batch_id(const char *kind, const uint8_t *wire, size_t wire_len,
                                       char *out, size_t out_cap) {
  char sha256[65];
  if (!kind || !wire || wire_len == 0u || !out || out_cap == 0u ||
      edr_sha256_hex(wire, wire_len, sha256) != 0) {
    if (out && out_cap > 0u) out[0] = '\0';
    return 0;
  }
  snprintf(out, out_cap, "%s-%s", kind, sha256);
  return out[0] != '\0';
}
#endif

void edr_behavior_alert_emit_to_batch(const AVEBehaviorAlert *a) {
  if (!a) {
    return;
  }
  if (!edr_policy_v2_alert_allowed(a->triggered_tactics, a->user_subject_json)) {
    return;
  }
#ifdef EDR_HAVE_NANOPB
  EdrAlertGovernorDecision decision;
  warn_encoding_once();
  char ep[128];
  char te[128];
  edr_preprocess_copy_agent_ids(ep, sizeof(ep), te, sizeof(te));
  edr_alert_governor_admit(a, 0, &decision);
  if (decision.emit_summary) {
    emit_volume_summary(decision.summary_suppressed, a->timestamp_ns, ep, te);
  }
  if (decision.allow_original) {
    AVEBehaviorAlert enriched = *a;
    if (!enrich_alert_process_snapshot(&enriched)) return;
    emit_raw(&enriched, ep, te);
    static int s_debug_enabled = -1;
    if (s_debug_enabled < 0) {
      s_debug_enabled = (getenv("EDR_P0_DEBUG") != NULL) ? 1 : 0;
    }
    if (s_debug_enabled) {
      fprintf(stderr, "[P0 DEBUG] Alert emitted: endpoint=%s tenant=%s\n", ep, te);
    }
  }
#else
  {
    static int s_no_nanopb_logged = 0;
    if (!s_no_nanopb_logged) {
      fprintf(stderr,
              "[edr] FATAL: EDR_HAVE_NANOPB is not defined; ALL behavior alerts "
              "(P0 direct emit + AVE behavior heuristic) are being SILENTLY DISCARDED. "
              "Rebuild with nanopb support enabled.\n");
      s_no_nanopb_logged = 1;
    }
  }
  (void)a;
#endif
}

#ifdef EDR_HAVE_NANOPB
static EdrBehaviorRecordAlertEmitOutcome admit_combined(
    const AVEBehaviorAlert *alert,CombinedEmitContext *combined) {
  EdrAlertGovernorDecision decision;
  EdrAlertGovernorEmitOutcome governor_outcome;
  governor_outcome = edr_alert_governor_admit_and_emit(
      alert, 0, emit_record_alert_callback, combined, &decision);
  if (decision.emit_summary) {
    char ep[128];
    char te[128];
    edr_preprocess_copy_agent_ids(ep, sizeof(ep), te, sizeof(te));
    emit_volume_summary(decision.summary_suppressed, alert->timestamp_ns, ep, te);
  }
  if (governor_outcome == EDR_ALERT_GOVERNOR_EMIT_ACCEPTED) {
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED;
  }
  if (governor_outcome == EDR_ALERT_GOVERNOR_EMIT_SUPPRESSED) {
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_GOVERNOR_SUPPRESSED;
  }
  return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
}
#endif

static EdrBehaviorRecordAlertEmitOutcome emit_combined_outcome(
    const EdrBehaviorRecord *record, const AVEBehaviorAlert *alert,
    EdrBehaviorRecordAlertPrepareFn prepare, void *prepare_context,
    const char *deferred_key, const EdrCommandFacts *facts) {
  if (!record || !alert) {
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
  }
  if (!edr_policy_v2_alert_allowed(alert->triggered_tactics, alert->user_subject_json)) {
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_POLICY_DENIED;
  }
#ifdef EDR_HAVE_NANOPB
  CombinedEmitContext combined = {0};
  warn_encoding_once();
  AVEBehaviorAlert enriched = *alert;
  /* Deferred sources already own their captured generation. A later cache
   * lookup by PID/time alone cannot fill an exact-generation record safely. */
  if (!deferred_key && !(prepare && is_unattributed_p0_file_alert(record, &enriched)) &&
      !enrich_alert_process_snapshot(&enriched))
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
  combined.record = record;
  combined.alert = &enriched;
  combined.prepare = prepare;
  combined.prepare_context = prepare_context;
  combined.deferred_key = deferred_key;
  combined.facts = facts;
  return admit_combined(alert,&combined);
#else
  (void)prepare;
  (void)prepare_context;
  (void)deferred_key;
  (void)facts;
  return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
#endif
}

EdrBehaviorRecordAlertEmitOutcome edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(
    const EdrBehaviorRecord *record, const AVEBehaviorAlert *alert,
    EdrBehaviorRecordAlertPrepareFn prepare, void *prepare_context) {
  return emit_combined_outcome(record, alert, prepare, prepare_context, NULL, NULL);
}

EdrBehaviorRecordAlertEmitOutcome edr_behavior_record_alert_emit_deferred(
    const EdrBehaviorRecord *record, const AVEBehaviorAlert *alert,
    const char *deferred_key, const EdrCommandFacts *facts) {
  if (!deferred_key || !deferred_key[0]) return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
  return emit_combined_outcome(record, alert, NULL, NULL, deferred_key, facts);
}

EdrBehaviorRecordAlertEmitOutcome edr_behavior_alert_replay_frozen(
    const AVEBehaviorAlert *alert,const char *key,const uint8_t *wire,size_t length,
    EdrBehaviorRecordAlertPrepareFn prepare,void *prepare_context) {
#ifndef EDR_HAVE_NANOPB
  (void)alert;(void)key;(void)wire;(void)length;(void)prepare;(void)prepare_context;
  return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
#else
  if (!alert || !key || !*key || !wire || !length || !prepare)
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_PREPARE_OR_QUEUE_FAILED;
  if (!edr_policy_v2_alert_allowed(alert->triggered_tactics,alert->user_subject_json))
    return EDR_BEHAVIOR_RECORD_ALERT_EMIT_POLICY_DENIED;
  CombinedEmitContext combined = {0};
  combined.alert = alert;
  combined.prepare = prepare;
  combined.prepare_context = prepare_context;
  combined.deferred_key = key;
  combined.frozen_wire = wire;
  combined.frozen_length = length;
  return admit_combined(alert,&combined);
#endif
}

int edr_behavior_record_alert_emit_to_batch_with_prepare(
    const EdrBehaviorRecord *record, const AVEBehaviorAlert *alert,
    EdrBehaviorRecordAlertPrepareFn prepare, void *prepare_context) {
  return edr_behavior_record_alert_emit_to_batch_with_prepare_outcome(
             record, alert, prepare, prepare_context) ==
         EDR_BEHAVIOR_RECORD_ALERT_EMIT_ACCEPTED;
}

int edr_behavior_record_alert_emit_to_batch(const EdrBehaviorRecord *record,
                                            const AVEBehaviorAlert *alert) {
  return edr_behavior_record_alert_emit_to_batch_with_prepare(record, alert, NULL, NULL);
}

int edr_behavior_record_emit_durable(const EdrBehaviorRecord *record) {
#ifdef EDR_HAVE_NANOPB
  char batch_id[128];
  if (!record || !edr_p0_source_only_validate_record(record)) {
    return 0;
  }
  size_t wire_len = 0;
  uint8_t *wire = edr_behavior_record_alloc_durable_wire(record, NULL, &wire_len);
  if (wire_len == 0u ||
      !edr_behavior_durable_wire_batch_id("p0-source", wire, wire_len,
                                          batch_id, sizeof(batch_id))) {
    free(wire);
    return 0;
  }
  int ok = enqueue_durable_p0_wire(batch_id, wire, wire_len,
                                  EDR_STORAGE_QUEUE_SEVERITY_P0_SOURCE_ONLY);
  free(wire);
  return ok;
#else
  (void)record;
  return 0;
#endif
}

void edr_behavior_alert_emit_periodic_summary(void) {
#ifdef EDR_HAVE_NANOPB
  uint64_t suppressed_count = 0;
  static int64_t s_last_poll_second;
  int64_t now_s = (int64_t)time(NULL);
  char ep[128];
  char te[128];
  if (now_s == s_last_poll_second) return;
  s_last_poll_second = now_s;
  if (!edr_alert_governor_poll_summary(now_s, &suppressed_count)) return;
  edr_preprocess_copy_agent_ids(ep, sizeof(ep), te, sizeof(te));
  emit_volume_summary(suppressed_count, (uint64_t)now_s * 1000000000ULL, ep, te);
#endif
}
