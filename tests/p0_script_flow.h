/* Test process only. One controlled 4104 observation per private case directory.
 * There is no shell, script execution, Windows process lookup or live transport. */
#include "edr/command_result_json.h"
#include "edr/egress_request_policy.h"
#include "edr/behavior_from_slot.h"
#include "../src/collector/ps4104_reassembler.h"
#include <errno.h>

static const char *script_text(const cJSON *object, const char *field) {
  cJSON *v = cJSON_GetObjectItemCaseSensitive(object, field);
  assert(cJSON_IsString(v));
  return v->valuestring;
}

static uint64_t script_decimal(const cJSON *object, const char *field) {
  const char *v = script_text(object, field);
  assert(*v && strspn(v, "0123456789") == strlen(v));
  errno = 0;
  uint64_t n = strtoull(v, NULL, 10);
  assert(!errno);
  return n;
}

static uint32_t script_number(const cJSON *object, const char *field) {
  cJSON *v = cJSON_GetObjectItemCaseSensitive(object, field);
  assert(cJSON_IsNumber(v) && v->valuedouble >= 0 && v->valuedouble <= UINT32_MAX &&
         v->valuedouble == (uint32_t)v->valuedouble);
  return (uint32_t)v->valuedouble;
}

/* Only the synthetic process lifetime is supplied here. The XML path, slot,
 * event ID, script and truncation status come from the normal collector. */
static void script_xml_generation(EdrPs4104Source *source, uint64_t stamp) {
  assert(stamp && source->pid == 42);
  source->start_key = 10234;
  source->creation_time = UINT64_C(133000000000000111);
}

static void script_xml_record(EdrBehaviorRecord *r, const cJSON *obj, const cJSON *parts) {
  uint64_t stamp = script_decimal(obj, "event_time_ns");
  assert(stamp && stamp <= INT64_MAX && cJSON_IsArray(parts) && cJSON_GetArraySize(parts) > 0);
  EdrPs4104Reassembler assembler;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&assembler);
  assembler.resolve_generation = script_xml_generation;
  const cJSON *part;
  cJSON_ArrayForEach(part, parts) {
    assert(cJSON_IsString(part));
    int rc = edr_ps4104_process_xml(&assembler, part->valuestring, stamp, stamp, &slot);
    assert(rc == (part->next == NULL));
  }
  edr_ps4104_reassembler_shutdown(&assembler);
  edr_behavior_from_slot(&slot, r);
  assert(r->type == EDR_EVENT_SCRIPT_POWERSHELL && r->event_id[0] && r->event_time_ns == (int64_t)stamp);
  assert(!strcmp(r->file_path, script_text(obj, "expected_path")) && !r->exe_hash[0]);
  assert(!strcmp(r->process_generation_source, "process_tree_cache_verified"));
  if (cJSON_GetObjectItemCaseSensitive(obj, "expected_digest")) {
    assert(!strcmp(r->source_completeness, "TRUNCATED") && r->source_truncated_fields[0]);
    assert(strstr(r->script_snippet, script_text(obj, "expected_digest")));
  } else assert(!r->source_truncated_fields[0]);
  strcpy(r->tenant_id, "tenant-command-fact");
  strcpy(r->endpoint_id, "ep-command-fact");
}

static void script_record(EdrBehaviorRecord *r, const cJSON *obj, int lab) {
  const cJSON *parts = cJSON_GetObjectItemCaseSensitive(obj, "xml_parts");
  if (lab && parts) {
    script_xml_record(r, obj, parts);
    return;
  }
  edr_behavior_record_init(r);
  strcpy(r->tenant_id, "tenant-command-fact");
  strcpy(r->endpoint_id, "ep-command-fact");
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->pid = script_number(obj, "pid");
  r->ppid = script_number(obj, "ppid");
  uint32_t priority = script_number(obj, "priority");
  assert(r->pid && priority <= UINT8_MAX);
  r->priority = (uint8_t)priority;
  uint64_t t = script_decimal(obj, "event_time_ns");
  assert(t && t <= INT64_MAX);
  r->event_time_ns = (int64_t)t;
  r->process_start_key = script_decimal(obj, "process_start_key");
  r->process_creation_filetime_100ns = script_decimal(obj, "process_creation_filetime_100ns");
#define SCRIPT_TEXT(field) do { const char *s = script_text(obj, #field); \
  assert(strlen(s) < sizeof(r->field)); strcpy(r->field, s); } while (0)
  SCRIPT_TEXT(event_id);
  SCRIPT_TEXT(process_generation_source);
  SCRIPT_TEXT(process_name);
  SCRIPT_TEXT(script_snippet);
  if (lab && cJSON_GetObjectItemCaseSensitive(obj, "powershell_script_block")) {
    SCRIPT_TEXT(powershell_script_block);
    assert(strstr(r->script_snippet, r->powershell_script_block));
  }
  SCRIPT_TEXT(source_completeness);
  SCRIPT_TEXT(source_truncated_fields);
#undef SCRIPT_TEXT
  assert(r->event_id[0] && r->script_snippet[0]);
  assert((!strcmp(r->process_generation_source, "ps4104_unverified") &&
          !r->process_start_key && !r->process_creation_filetime_100ns) ||
         (!strcmp(r->process_generation_source, "process_tree_cache_verified") &&
          r->process_start_key && r->process_creation_filetime_100ns));
}

static void script_test_env(const char *k, const char *value) {
#ifdef _WIN32
  assert(!_putenv_s(k, value));
#else
  assert(!setenv(k, value, 1));
#endif
}

/* Same isolated parser contract as test_p0_rule_ir_exclusions. Never write to
 * the provided production bundle or register the lab rule outside this run. */
static void script_lab_rule(int pair) {
  const char *path = "ps4104-lab.json";
  FILE *f = fopen(path, "wbx");
  assert(f);
  int n = fprintf(f,
    "{\"kind\":\"" EDR_P0_RULE_IR_BUNDLE_KIND "\",\"ir_schema_version\":%u,"
    "\"rules_bundle_version\":\"synthetic-4104\",\"rule_count\":%d,"
    "\"sensor_interest_manifest_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
    "\"sensor_interest_manifest_hash_mode\":\"raw-json-v1-p0-artifact-sha256-zeroed\","
    "\"rules\":[{\"effect\":\"security_alert\",\"id\":\"R-LAB-4104\","
    "\"event_type\":\"script_powershell\","
    "\"condition\":{\"command_regex_any\":[\"EDR4104[0-9a-fA-F]{32}\"]}}%s]}",
    EDR_P0_RULE_IR_SCHEMA_VERSION, pair ? 2 : 1,
    pair ? ",{\"effect\":\"security_alert\",\"id\":\"R-LAB-4104-B\","
           "\"event_type\":\"script_powershell\","
           "\"condition\":{\"command_regex_any\":[\"# x{62}EDR4104\"]}}" : "");
  assert(n > 0 && !fclose(f));
  script_test_env("EDR_P0_IR_PATH", path);
  assert(edr_p0_rule_ir_validate_candidate_path(path));
}

static const char *script_history_rows(cJSON *rows, const char *event_id,
                                       cJSON *ids, cJSON *hashes, cJSON *sizes) {
  cJSON *row;
  const char *text = NULL;
  cJSON_ArrayForEach(row, rows) {
    const char *id = script_text(row, "source_event_id");
    const char *command = script_text(row, "cmdline");
    size_t bytes = strlen(command);
    char hash[65];
    assert(!edr_sha256_hex((const uint8_t *)command, bytes, hash));
    assert(cJSON_AddItemToArray(ids, cJSON_CreateString(id)));
    assert(cJSON_AddItemToArray(hashes, cJSON_CreateString(hash)));
    assert(cJSON_AddItemToArray(sizes, cJSON_CreateNumber((double)bytes)));
    if (!strcmp(id, event_id)) {
      assert(!text);
      text = command;
    }
  }
  return text;
}

/* Storage-reader fixture only. It has neither a signed command nor a
 * platform case. The source ID also labels this local first-page query. */
static void script_v2_read(const EdrBehaviorRecord *source, int64_t from, int64_t until,
                           cJSON *report, const char *name) {
  EdrOrdinaryHistoryPageQuery page = {0};
  EdrAlertWindowQuery *q = &page.scope;
  q->kind = EDR_ORDINARY_HISTORY_COMMAND;
  q->tenant_id = source->tenant_id;
  q->endpoint_id = source->endpoint_id;
  q->alert_id = q->source_event_id = source->event_id;
  q->pid = source->pid;
  q->process_start_key = source->process_start_key;
  q->process_creation_filetime_100ns = source->process_creation_filetime_100ns;
  q->source_time_ns = source->event_time_ns;
  q->from_ns = from;
  q->until_ns = until;
  q->max_bytes = EDR_ALERT_WINDOW_RESULT_LIMIT;
  q->limit = 200;
  q->expires_unix_ms = until / 1000000 + 60000;
  page.expires_unix_ms = until / 1000000 + 300000;
  page.snapshot_sha256 = page.previous_task_id = page.previous_result_sha256 = "";
  char body[EDR_ALERT_WINDOW_RESULT_LIMIT + 1];
  int rc = edr_local_evidence_cache_query_ordinary_history_page_json(&page, body, sizeof(body));
  cJSON *result = cJSON_AddObjectToObject(report, name);
  cJSON_AddNumberToObject(result, "rc", rc);
  cJSON_AddNumberToObject(result, "wire_bytes", (double)strlen(body));
  cJSON *ids = cJSON_AddArrayToObject(result, "ids");
  cJSON *hashes = cJSON_AddArrayToObject(result, "sha256");
  cJSON *sizes = cJSON_AddArrayToObject(result, "bytes");
  if (rc) {
    assert(!body[0]);
    return;
  }
  cJSON *response = cJSON_Parse(body);
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(response, "rows");
  cJSON *flag = cJSON_GetObjectItemCaseSensitive(response, "output_truncated");
  assert(cJSON_IsArray(rows) && cJSON_IsBool(flag));
  assert(!strcmp(script_text(response, "schema"), "edr.ordinary-history.v2"));
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(response, "absence_is_evidence")));
  assert(!script_number(response, "integrity_errors"));
  cJSON_AddStringToObject(result, "snapshot_sha256", script_text(response, "snapshot_sha256"));
  cJSON_AddBoolToObject(result, "output_truncated", cJSON_IsTrue(flag));
  script_history_rows(rows, source->event_id, ids, hashes, sizes);
  cJSON_Delete(response);
}

static void script_v2_step(const EdrBehaviorRecord *r, int index, cJSON *out, int reopen) {
  int64_t t = r[index].event_time_ns;
  script_v2_read(&r[index], t, t, out, reopen ? "reopened_v2_single" : "v2_single");
  /* From the second observation on, anchor the growing range to the
   * middle 512-byte alert, including its original pre-event. */
  script_v2_read(&r[index ? 1 : 0], r->event_time_ns, t, out, reopen ? "reopened_v2_range" : "v2_range");
}

static void script_history(const EdrBehaviorRecord *r, int64_t start, cJSON *report, int reopen) {
  char body[16384];
  cJSON *ids = cJSON_AddArrayToObject(report, reopen ? "reopened_history_ids" : "history_ids");
  cJSON *hashes = cJSON_AddArrayToObject(report, reopen ? "reopened_history_sha256" : "history_sha256");
  cJSON *sizes = cJSON_AddArrayToObject(report, reopen ? "reopened_history_bytes" : "history_bytes");
  int rc = edr_local_evidence_cache_query_ordinary_history_json(
      r->tenant_id, r->endpoint_id, r->process_start_key ? r->pid : 0, r->process_start_key,
      r->process_creation_filetime_100ns, start, r->event_time_ns, 3, body, sizeof(body));
  cJSON_AddNumberToObject(report, reopen ? "reopened_rc" : "ordinary_rc", rc);
  cJSON *response = rc ? NULL : cJSON_Parse(body);
  cJSON *rows = cJSON_GetObjectItemCaseSensitive(response, "rows");
  assert(rc || cJSON_IsArray(rows));
  const char *text = script_history_rows(rows, r->event_id, ids, hashes, sizes);
  if (!reopen) {
    cJSON_AddNumberToObject(report, "ordinary", text != NULL);
    cJSON_AddNumberToObject(report, "ordinary_exact", text && !strcmp(text, r->script_snippet));
    cJSON_AddNumberToObject(report, "ordinary_bytes", text ? strlen(text) : 0);
    cJSON_AddNumberToObject(report, "ordinary_prefix_exact", text && *text &&
                            !strncmp(text, r->script_snippet, strlen(text)));
  }
  cJSON_Delete(response);
}

/* The window projection has no script kind. Exercise an exact source lookup
 * using the existing network reader; an empty network list is not script data. */
static void script_window(const EdrBehaviorRecord *r, const char *outer_id, cJSON *report) {
  EdrAlertWindowQuery q = {0};
  q.tenant_id = r->tenant_id;
  q.endpoint_id = r->endpoint_id;
  q.alert_id = outer_id;
  q.source_event_id = r->event_id;
  q.pid = r->pid;
  q.process_start_key = r->process_start_key;
  q.process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  q.kind = "network";
  q.source_time_ns = q.from_ns = q.until_ns = r->event_time_ns;
  q.expires_unix_ms = r->event_time_ns / 1000000 + 60000;
  q.limit = 1;
  q.max_bytes = 8192;
  char body[8193];
  int rc = edr_local_evidence_cache_query_alert_window_json(&q, body, sizeof(body));
  cJSON_AddNumberToObject(report, "network_case_rc", rc);
  if (!rc) {
    cJSON *answer = cJSON_Parse(body);
    cJSON_AddStringToObject(report, "network_case_coverage", script_text(answer, "coverage"));
    cJSON_AddNumberToObject(report, "network_case_rows",
                            cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(answer, "rows")));
    cJSON_Delete(answer);
  }
}

static int script_detail_has(const char *detail, const char *token, size_t length) {
  char bounded[40];
  if (!token || strlen(token) < length || length >= sizeof(bounded)) return 0;
  memcpy(bounded, token, length);
  bounded[length] = '\0';
  return strstr(detail, bounded) != NULL;
}

static void script_frame(const EdrBehaviorRecord *r, cJSON *report, int pair, int cold) {
  char reason[160];
  assert(edr_egress_batch_validate(expected_wire, 12u, expected_wire + 12u, expected_size - 12u,
                                   reason, sizeof(reason)));
  edr_v1_BehaviorEvent *ev = calloc(1, sizeof(*ev));
  pb_istream_t stream = pb_istream_from_buffer(expected_wire + 16, expected_size - 16);
  assert(ev && pb_decode(&stream, edr_v1_BehaviorEvent_fields, ev) && ev->has_behavior_alert);
  const edr_v1_BehaviorAlert *a = &ev->behavior_alert;
  cJSON *subject = cJSON_Parse(a->user_subject_json);
  assert(subject && a->pid == r->pid && a->timestamp_ns == r->event_time_ns);
  assert(!strcmp(ev->event_id, r->event_id) && ev->event_time_ns == r->event_time_ns);
  assert(!strcmp(ev->tenant_id, r->tenant_id) && !strcmp(ev->endpoint_id, r->endpoint_id));
  assert(ev->type == (int)r->type && ev->pid == r->pid && ev->process_start_key == r->process_start_key &&
         ev->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
         !strcmp(ev->process_generation_source, r->process_generation_source));
  const char *rule = script_text(subject, "rule_id");
  if (!pair) assert(!strcmp(rule, script_text(report, "rule_id")));
  else assert(!strcmp(rule, "R-LAB-4104") || !strcmp(rule, "R-LAB-4104-B"));
  const char *detail = ev->which_detail == edr_v1_BehaviorEvent_script_tag ?
      ev->detail.script.snippet : "";
  const char *marker = strstr(r->script_snippet, "EDR4104");
  const char *block = strstr(r->script_snippet, "scriptblock_id=");
  if (block) block += strlen("scriptblock_id=");
  cJSON *context = cJSON_GetObjectItemCaseSensitive(subject, "context");
  const cJSON *field = cJSON_GetObjectItemCaseSensitive(context, "powershell_script_block");
  assert(!field || cJSON_IsString(field));
  const char *aux = field ? field->valuestring : "";
  cJSON_AddNumberToObject(report, "wire_frame_bytes", (double)expected_size);
  cJSON_AddNumberToObject(report, "wire_subject_marker", script_detail_has(a->user_subject_json, marker, 39));
  cJSON_AddNumberToObject(report, "wire_aux_marker", script_detail_has(aux, marker, 39));
  cJSON_AddNumberToObject(report, "wire_aux_bytes", strlen(aux));
  cJSON_AddNumberToObject(report, "wire_aux_prefix", !strncmp(aux, r->powershell_script_block, strlen(aux)));
  const char *id = script_text(context, "source_event_id");
  assert(!strcmp(id, r->event_id));
  char ns[32];
  snprintf(ns, sizeof(ns), "%lld", (long long)a->timestamp_ns);
  cJSON_AddStringToObject(report, "wire_event_id", id);
  cJSON_AddStringToObject(report, "wire_outer_event_id", ev->event_id);
  cJSON_AddStringToObject(report, "wire_event_time_ns", ns);
  cJSON_AddNumberToObject(report, "wire_pid", a->pid);
  snprintf(ns, sizeof(ns), "%lld", (long long)ev->event_time_ns);
  cJSON_AddStringToObject(report, "wire_outer_event_time_ns", ns);
  cJSON_AddNumberToObject(report, "wire_outer_pid", ev->pid);
  cJSON_AddStringToObject(report, "wire_rule_id", rule);
  cJSON_AddNumberToObject(report, "wire_script_exact", !strcmp(detail, r->script_snippet));
  cJSON_AddNumberToObject(report, "wire_script_bytes", strlen(detail));
  cJSON_AddNumberToObject(report, "wire_source", !strcmp(id, r->event_id));
  cJSON_AddNumberToObject(report, "wire_time", a->timestamp_ns == r->event_time_ns);
  cJSON_AddNumberToObject(report, "wire_marker", script_detail_has(detail, marker, 39));
  cJSON_AddNumberToObject(report, "wire_block", script_detail_has(detail, block, 36));
  if (!cold) script_window(r, ev->event_id, report);
  cJSON_Delete(subject);
  free(ev);
}

/* One source may queue two different reports. Verify each delivery against
 * its own original bytes, independently of the queue's drain order. */
static struct {
  char id[256];
  uint8_t *wire;
  size_t size;
  int sent;
} script_batches[2];

static void script_select_batch(const char *id) {
  assert(id && *id);
  int i = 0;
  while (i < script_batch_count && strcmp(id, script_batches[i].id)) ++i;
  assert(i < script_batch_count && !script_batches[i].sent);
  script_batches[i].sent = 1;
  expected_wire = script_batches[i].wire;
  expected_size = script_batches[i].size;
}

static void script_deliver(const char *path, const EdrBehaviorRecord *r, cJSON *report, int pair, int cold) {
  sqlite3 *db = read_queue(path);
  sqlite3_stmt *st = NULL;
  assert(!script_batch_count && sqlite3_prepare_v2(db,
      "SELECT batch_id,payload FROM event_queue WHERE status='pending'", -1, &st, NULL) == SQLITE_OK);
  cJSON *batches = pair ? cJSON_AddArrayToObject(report, "batches") : NULL;
  int rc;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    assert(script_batch_count < (pair ? 2 : 1));
    int i = script_batch_count++;
    const char *id = (const char *)sqlite3_column_text(st, 0);
    assert(id && *id && strlen(id) < sizeof(script_batches[i].id));
    strcpy(script_batches[i].id, id);
    script_batches[i].size = expected_size = (size_t)sqlite3_column_bytes(st, 1);
    assert(expected_size > 16);
    script_batches[i].wire = expected_wire = malloc(expected_size);
    assert(expected_wire);
    memcpy(expected_wire, sqlite3_column_blob(st, 1), expected_size);
    cJSON *frame = pair ? cJSON_CreateObject() : report;
    if (pair) assert(cJSON_AddItemToArray(batches, frame) && cJSON_AddStringToObject(frame, "batch_id", id));
    script_frame(r, frame, pair, cold);
  }
  assert(rc == SQLITE_DONE && script_batch_count > 0 && !sqlite3_finalize(st) && !sqlite3_close(db));
  edr_storage_queue_poll_drain();
  for (int i = 0; i < script_batch_count; ++i) {
    assert(script_batches[i].sent);
    free(script_batches[i].wire);
  }
  memset(script_batches, 0, sizeof(script_batches));
  script_batch_count = 0;
  expected_wire = NULL;
}

static const char *script_cache = "ps4104-cache.db", *script_queue = "ps4104-queue.db";

#ifdef EDR_TEST_HISTORY_SEGMENTS
#include <sys/stat.h>
#include <time.h>

static uint64_t script_clock_ns(clockid_t clock_id) {
  struct timespec now;
  assert(!clock_gettime(clock_id, &now));
  return (uint64_t)now.tv_sec * UINT64_C(1000000000) + now.tv_nsec;
}

/* Sample actual allocated bytes while all three owners are still open.
 * The comparison includes WAL, SHM, key and the entire segment reservation. */
static double script_allocation(const char *stem, const char *extra) {
  const char *suffixes[] = {"", "-wal", "-shm", extra};
  int64_t bytes = 0;
  for (unsigned i = 0; i < 4 && suffixes[i]; ++i) {
    char path[128];
    int n = snprintf(path, sizeof(path), "%s%s", stem, suffixes[i]);
    assert(n > 0 && (size_t)n < sizeof(path));
    struct stat info;
    if (stat(path, &info)) {
      assert(i && i != 3 && errno == ENOENT);
      continue;
    }
    assert(S_ISREG(info.st_mode) && info.st_blocks >= 0);
    bytes += (int64_t)info.st_blocks * 512;
  }
  return (double)bytes;
}

static void script_space_sample(cJSON *step, const char *name) {
  sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
  sqlite3_stmt *sync = NULL;
  assert(db && sqlite3_prepare_v2(db, "PRAGMA synchronous", -1, &sync, NULL) == SQLITE_OK &&
         sqlite3_step(sync) == SQLITE_ROW && sqlite3_column_int(sync, 0) == 2 && !sqlite3_finalize(sync));
  const char *trial = getenv("EDR_TEST_HISTORY_SEGMENTS");
  const char *compact = getenv("EDR_TEST_HISTORY_COMPACT");
  int private_index = trial && !strcmp(trial, "1");
  int segmented = private_index && (!compact || (strcmp(compact, "1") && strcmp(compact, "direct")));
  const char *history = private_index ? "ps4104-cache.db.ordinary-history.trial" :
                        trial && !strcmp(trial, "text") ? "ps4104-cache.db.ordinary-history.text" :
                        "ps4104-cache.db.ordinary-history";
  cJSON *out = cJSON_AddObjectToObject(step, name);
  cJSON_AddNumberToObject(out, "history", script_allocation(history, segmented ? ".segments" : NULL));
  cJSON_AddNumberToObject(out, "owner", script_allocation(script_cache, ".key"));
  cJSON_AddNumberToObject(out, "queue", script_allocation(script_queue, NULL));
}

/* Synthetic storage-only negative controls. Same PID, start key and time
 * as the trigger, different birth. No extra rule or delivery is claimed. */
static void script_background(const EdrBehaviorRecord *trigger, cJSON *out, const char *profile) {
  int interleaved = !strcmp(profile, "mixed");
  int mixed = interleaved || !strcmp(profile, "grouped");
  int short_only = !strcmp(profile, "short");
  assert(mixed || short_only || !strcmp(profile, "long"));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r && trigger->process_creation_filetime_100ns < UINT64_MAX);
  edr_behavior_record_init(r);
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->pid = trigger->pid;
  r->priority = 1;
  r->process_start_key = trigger->process_start_key;
  r->process_creation_filetime_100ns = trigger->process_creation_filetime_100ns + 1;
  r->event_time_ns = trigger->event_time_ns;
  strcpy(r->tenant_id, trigger->tenant_id);
  strcpy(r->endpoint_id, trigger->endpoint_id);
  strcpy(r->process_generation_source, trigger->process_generation_source);
  cJSON *times = cJSON_AddArrayToObject(out, "background_ns");
  assert(times);
  for (int i = 0; i < 96; ++i) {
    /* Same 96 records and timestamps, only the arrival order changes. */
    int id = interleaved ? i / 2 + (i % 2) * 48 : i;
    size_t bytes = short_only || (mixed && id < 48) ? 608 : 2048;
    snprintf(r->event_id, sizeof(r->event_id), "other-birth-%03d", id);
    memset(r->script_snippet, 'A' + id % 26, bytes);
    r->script_snippet[bytes] = 0;
    uint64_t started = script_clock_ns(CLOCK_MONOTONIC);
    edr_local_evidence_cache_record_behavior(r);
    uint64_t elapsed = script_clock_ns(CLOCK_MONOTONIC) - started;
    assert(cJSON_AddItemToArray(times, cJSON_CreateNumber((double)elapsed)));
    if ((i + 1) % 32 == 0) {
      char name[32];
      snprintf(name, sizeof(name), "background_%d", i + 1);
      script_space_sample(out, name);
    }
  }
  free(r);
}
#endif

static cJSON *script_step(const char *mode, const EdrBehaviorRecord *r, int64_t start, int cold) {
  edr_local_evidence_cache_test_set_now_unix_ns(r->event_time_ns);
  int pair = cold || !strcmp(mode, "lab-pair");
  cJSON *report = cJSON_CreateObject();
  /* The paired case observes only the emitter's single evaluation. */
  if (!pair) {
    EdrP0RuleIrEvaluation eval;
    assert(edr_p0_rule_ir_evaluate_record(r, NULL, &eval));
    EdrP0RuleIrMatch first = {0};
    unsigned matched = eval.match_count;
    if (matched) assert(edr_p0_rule_ir_evaluation_get_match(&eval, 0, &first));
    edr_p0_rule_ir_evaluation_free(&eval);
    cJSON_AddStringToObject(report, "rule_id", first.rule_id);
    cJSON_AddNumberToObject(report, "matched", matched);
  }
  unsigned previous = delivered;
  int emitted = edr_p0_rule_try_emit(r);
  if (emitted && (!strcmp(mode, "lab-trigger") || !strcmp(mode, "lab-trigger-exit")))
    script_test_env("EDR_ORDINARY_HISTORY", "1");
  edr_local_evidence_cache_record_behavior(r);
  int pending = sql_number(script_queue, "SELECT count(*) FROM event_queue WHERE status='pending'");
  char hash[65];
  assert(!edr_sha256_hex((const uint8_t *)r->script_snippet, strlen(r->script_snippet), hash));
  cJSON_AddStringToObject(report, "mode", mode);
  cJSON_AddStringToObject(report, "event_id", r->event_id);
  cJSON_AddStringToObject(report, "snippet_sha256", hash);
  cJSON_AddNumberToObject(report, "emitted", emitted);
  cJSON_AddNumberToObject(report, "candidates", sql_number(script_cache, "SELECT count(*) FROM p0_candidates"));
  if (!cold) script_history(r, start, report, 0);
  cJSON_AddNumberToObject(report, "queued", pending);
  if (pending) script_deliver(script_queue, r, report, pair, cold);
  int after = sql_number(script_queue, "SELECT count(*) FROM event_queue");
  assert(!after && delivered - previous == (unsigned)pending);
  cJSON_AddNumberToObject(report, "pending_after", after);
  cJSON_AddNumberToObject(report, "delivered", delivered - previous);
  assert(!sql_number(script_queue, "SELECT count(*) FROM enforcement_terminal_journal"));
  return report;
}

static int test_p0_script_flow(const char *mode, int sequence) {
  /* Leave history and window queries to the reader. Querying ordinary
   * history here would commit a pending writer batch. */
  int on_hit = sequence && (!strcmp(mode, "lab-trigger") || !strcmp(mode, "lab-trigger-exit"));
  int cold = on_hit || (sequence && (!strcmp(mode, "lab-start") || !strcmp(mode, "lab-start-exit")));
  int pair = cold || (sequence && !strcmp(mode, "lab-pair"));
  int lab = pair || !strcmp(mode, "lab");
  assert(lab || (!sequence && !strcmp(mode, "production")));
  assert(getenv("EDR_P0_PURPOSE_ARCHIVE_BASE") && *getenv("EDR_P0_PURPOSE_ARCHIVE_BASE"));
  /* The lab XML case includes a 128 KiB input plus fragment metadata. */
  const size_t input_cap = lab && sequence ? 192u * 1024u : 32768u;
  char *input = malloc(input_cap);
  assert(input);
  strcpy(input, "{\"data\":");
  size_t n = strlen(input);
  n += fread(input + n, 1, input_cap - n, stdin);
  assert(n < input_cap && !ferror(stdin));
  input[n++] = '}';
  cJSON *obj = edr_egress_parse_purpose_object(input, n);
  free(input);
  cJSON *data = cJSON_GetObjectItemCaseSensitive(obj, "data");
  int count = sequence ? cJSON_GetArraySize(data) : 1;
  assert(sequence ? cJSON_IsArray(data) && (count == 3 || (count == 2 &&
                     (!strcmp(mode, "lab-trigger") || !strcmp(mode, "lab-start"))))
                  : cJSON_IsObject(data));
  EdrBehaviorRecord *r = calloc(count, sizeof(*r));
  assert(r);
  for (int i = 0; i < count; ++i) {
    script_record(&r[i], sequence ? cJSON_GetArrayItem(data, i) : data, lab);
    if (sequence) {
      assert(r[i].pid == r->pid && r[i].process_start_key && r[i].process_start_key == r->process_start_key &&
             r[i].process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
             (!i || r[i-1].event_time_ns < r[i].event_time_ns));
    }
  }
  cJSON_Delete(obj);
  if (!getenv("EDR_TEST_P0_INSTALL_PROFILE")) script_test_env("EDR_ORDINARY_HISTORY", on_hit ? "0" : "1");
  if (lab) script_lab_rule(pair);
  else assert(getenv("EDR_P0_IR_PATH") && *getenv("EDR_P0_IR_PATH"));
  edr_p0_rule_ir_reload();
  assert(edr_p0_rule_ir_is_ready() && (!lab || edr_p0_rule_ir_rule_count() == (pair ? 2u : 1u)));
  edr_local_evidence_cache_test_set_now_unix_ns(r->event_time_ns);
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  assert(edr_storage_queue_open(script_queue) == EDR_OK);
  edr_p0_rule_source_only_set_runtime_identity(r->tenant_id, r->endpoint_id);
  edr_p0_rule_register_projection_authority();
  assert(edr_p0_rule_source_only_recover_after_queue_open() == 1);
  cJSON *report = cJSON_CreateArray();
  for (int i = 0; i < count; ++i) {
    cJSON *step = script_step(mode, &r[i], r->event_time_ns, cold);
    if (!cold) script_v2_step(r, i, step, 0);
#ifdef EDR_TEST_HISTORY_SEGMENTS
    if (!cold && sequence && getenv("EDR_TEST_HISTORY_ALLOCATION")) script_space_sample(step, "open_allocated");
#endif
    assert(cJSON_AddItemToArray(report, step));
  }
  if (cold) {
    char *out = cJSON_PrintUnformatted(report);
    assert(out && puts(out) >= 0 && !fflush(stdout));
    /* A distinct exit status detects a mistaken graceful shutdown. */
    if (!strcmp(mode, "lab-trigger-exit") || !strcmp(mode, "lab-start-exit")) _Exit(73);
    edr_storage_queue_close();
    edr_local_evidence_cache_close();
    cJSON_free(out);
    cJSON_Delete(report);
    free(r);
    return 0;
  }
#ifdef EDR_TEST_HISTORY_SEGMENTS
  const char *background = getenv("EDR_TEST_HISTORY_BACKGROUND");
  uint64_t wall = script_clock_ns(CLOCK_MONOTONIC), cpu = script_clock_ns(CLOCK_PROCESS_CPUTIME_ID);
  if (sequence && background) script_background(&r[1], cJSON_GetArrayItem(report, 2), background);
#endif
  edr_storage_queue_close();
  edr_local_evidence_cache_close();
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (sequence && background) {
    cJSON *step = cJSON_GetArrayItem(report, 2);
    cJSON_AddNumberToObject(step, "background_to_close_ns", (double)(script_clock_ns(CLOCK_MONOTONIC) - wall));
    cJSON_AddNumberToObject(step, "background_cpu_ns", (double)(script_clock_ns(CLOCK_PROCESS_CPUTIME_ID) - cpu));
  }
#endif
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  /* Probe the cold v2 reader before any v1 query can open the sidecar. */
  for (int i = 0; i < count; ++i)
    script_v2_step(r, i, cJSON_GetArrayItem(report, i), 1);
  for (int i = 0; i < count; ++i)
    script_history(&r[i], r->event_time_ns, cJSON_GetArrayItem(report, i), 1);
  edr_local_evidence_cache_close();
  char *out = cJSON_PrintUnformatted(sequence ? report : cJSON_GetArrayItem(report, 0));
  assert(out);
  puts(out);
  cJSON_free(out);
  cJSON_Delete(report);
  free(r);
  return 0;
}
