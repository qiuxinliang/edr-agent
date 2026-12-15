#ifndef EDR_COMMAND_ALERT_WINDOW_SCOPE_H
#define EDR_COMMAND_ALERT_WINDOW_SCOPE_H

#include "cJSON.h"
#include "edr/local_evidence_cache.h"
#include "edr/alert_window_page.h"
#include "edr/alert_window_gap.h"
#include "edr/rtq_contract.h"
#include <errno.h>
#include <stdlib.h>
#include <string.h>

#include "edr/command_result_json.h"
#include "../storage/registry_transition_json.h"
#define ALERT_WINDOW_COMMAND EDR_ALERT_WINDOW_COMMAND
#define ALERT_WINDOW_MAX_BYTES EDR_ALERT_WINDOW_RESULT_LIMIT
#define ALERT_WINDOW_RADIUS_NS UINT64_C(120000000000)

/* All numeric JSON tokens in either window schema are unsigned integers.
 * Reject fractional/exponent spellings before cJSON rounds to a double. */
static inline int window_wire_valid(const uint8_t *wire, size_t size) {
  if (!rtq_payload_text_valid(wire, size)) return 0;
  int quoted = 0;
  for (size_t i = 0; i < size; ++i) {
    uint8_t c = wire[i];
    if (quoted && c == '\\') {
      ++i;
      continue;
    }
    if (c == '"') {
      quoted = !quoted;
      continue;
    }
    if (quoted) continue;
    if (c == '-' || c == '+' || c == '.') return 0;
    if (c >= '0' && c <= '9') {
      size_t start = i;
      while (i + 1u < size && wire[i + 1u] >= '0' && wire[i + 1u] <= '9')
        ++i;
      if ((wire[start] == '0' && i != start) || i - start >= 10u ||
          (i + 1u < size && (wire[i + 1u] == 'e' || wire[i + 1u] == 'E')))
        return 0;
    }
  }
  return !quoted;
}

static inline const char *window_string(const cJSON *object, const char *key) {
  return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
}

static inline int window_decimal(const cJSON *object, const char *key, uint64_t max, uint64_t *result) {
  const char *s = window_string(object, key);
  if (!s || *s < '1' || *s > '9' || strlen(s) > 20 || s[strspn(s, "0123456789")]) return 0;
  errno = 0;
  unsigned long long value = strtoull(s, NULL, 10);
  if (errno || value > max) return 0;
  *result = (uint64_t)value;
  return 1;
}

static inline int window_uint(const cJSON *object, const char *key, uint32_t min, uint32_t max, uint32_t *result) {
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, key);
  if (!cJSON_IsNumber(item) || !(item->valuedouble >= min && item->valuedouble <= max) ||
      item->valuedouble != (double)(uint32_t)item->valuedouble)
    return 0;
  *result = (uint32_t)item->valuedouble;
  return 1;
}

static inline int window_identifier(const char *s, size_t max) {
  if (!s || !*s) return 0;
  size_t n = strlen(s);
  return n <= max && strspn(s, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.:-") == n;
}

/* All pointers borrow the parsed purpose. Both supported shapes are closed. */
static inline int window_scope(const cJSON *request, EdrAlertWindowQuery *q) {
  uint64_t from, anchor, until;
  const cJSON *page = cJSON_GetObjectItemCaseSensitive(request, "pre_page");
  if (!cJSON_IsObject(request)) return 0;
  q->tenant_id = window_string(request, "tenant_id");
  q->endpoint_id = window_string(request, "endpoint_id");
  q->alert_id = window_string(request, "alert_id");
  q->source_event_id = window_string(request, "source_event_id");
  q->kind = window_string(request, "kind");
  int port_query = q->kind && !strcmp(q->kind, "network_port");
  const cJSON *gap_detail = cJSON_GetObjectItemCaseSensitive(request, "include_gap_detail");
  const cJSON *coverage_gaps = cJSON_GetObjectItemCaseSensitive(request, "include_coverage_gaps");
  q->include_gap_detail = gap_detail != NULL;
  q->include_coverage_gaps = coverage_gaps != NULL;
  q->remote_port = 0;
  if ((gap_detail && (!cJSON_IsTrue(gap_detail) || edr_registry_transition_window(q->kind))) ||
      (coverage_gaps && (!cJSON_IsTrue(coverage_gaps) || page != NULL)) ||
      cJSON_GetArraySize(request) != 13 + (page != NULL) + port_query + q->include_gap_detail + q->include_coverage_gaps ||
      (port_query ? page || !window_uint(request, "remote_port", 1, 65535, &q->remote_port)
                  : cJSON_GetObjectItemCaseSensitive(request, "remote_port") != NULL)) return 0;
  if (!window_identifier(q->tenant_id, sizeof(((EdrBehaviorRecord *)0)->tenant_id) - 1u) ||
      !window_identifier(q->endpoint_id, EDR_BR_ID_LEN - 1u) || !window_identifier(q->alert_id, 127) ||
      !window_identifier(q->source_event_id, EDR_BR_ID_LEN - 1u) || !q->kind ||
      (strcmp(q->kind, "network") && strcmp(q->kind, "registry") && !edr_registry_transition_window(q->kind) &&
       strcmp(q->kind, "file_write") && !port_query) ||
      !window_uint(request, "pid", 1, UINT32_MAX, &q->pid) || !window_uint(request, "limit", 1, 50, &q->limit) ||
      !window_uint(request, "max_bytes", 512, ALERT_WINDOW_MAX_BYTES, &q->max_bytes) ||
      !window_decimal(request, "process_start_key", UINT64_MAX, &q->process_start_key) ||
      !window_decimal(request, "process_creation_filetime_100ns", UINT64_MAX, &q->process_creation_filetime_100ns) ||
      !window_decimal(request, "from_ns", INT64_MAX, &from) ||
      !window_decimal(request, "source_time_ns", INT64_MAX, &anchor) ||
      !window_decimal(request, "until_ns", INT64_MAX, &until) || from > anchor || until < anchor ||
      anchor - from > ALERT_WINDOW_RADIUS_NS || until - anchor > ALERT_WINDOW_RADIUS_NS)
    return 0;
  q->from_ns = (int64_t)from;
  q->source_time_ns = (int64_t)anchor;
  q->until_ns = (int64_t)until;
  q->pre_start_slot = 0;
  q->pre_snapshot_sha256 = q->previous_task_id = q->previous_result_sha256 = NULL;
  if (page) {
    if (!cJSON_IsObject(page) || cJSON_GetArraySize(page) != 4 ||
        !window_uint(page, "start_slot", 0, 31, &q->pre_start_slot) ||
        !(q->pre_snapshot_sha256 = window_string(page, "snapshot_sha256")) ||
        !(q->previous_task_id = window_string(page, "previous_task_id")) ||
        !(q->previous_result_sha256 = window_string(page, "previous_result_sha256"))) return 0;
  }
  return edr_window_page_valid(q);
}
/* Separate signed domain. Never accept a history cursor on an alert window
 * or reuse the +/-120 second alert authorization for ordinary history. */
static inline int ordinary_page_scope(const cJSON *request, EdrOrdinaryHistoryPageQuery *out) {
  const cJSON *page = cJSON_GetObjectItemCaseSensitive(request, "history_page");
  const cJSON *selection = cJSON_GetObjectItemCaseSensitive(page, "selection");
  uint64_t from, anchor, until, expires, first;
  if (!out || !cJSON_IsObject(request) || cJSON_GetArraySize(request) != 14 ||
      !cJSON_IsObject(page) || cJSON_GetArraySize(page) != (selection ? 8 : 7) ||
      (selection && !cJSON_IsString(selection))) return 0;
  memset(out, 0, sizeof(*out));
  if (selection) {
    if (!strcmp(selection->valuestring, "edges_v1")) out->edges_v1 = 1;
    else if (!strcmp(selection->valuestring, "p0_script_v1")) out->p0_script_v1 = 1;
    else if (!strcmp(selection->valuestring, "p0_script_post_v1")) out->p0_script_post_v1 = 1;
    else return 0;
  }
  EdrAlertWindowQuery *q = &out->scope;
  q->tenant_id = window_string(request, "tenant_id");
  q->endpoint_id = window_string(request, "endpoint_id");
  q->alert_id = window_string(request, "alert_id");
  q->source_event_id = window_string(request, "source_event_id");
  q->kind = window_string(request, "kind");
  if (!window_identifier(q->tenant_id, sizeof(((EdrBehaviorRecord *)0)->tenant_id) - 1u) ||
      !window_identifier(q->endpoint_id, EDR_BR_ID_LEN - 1u) || !window_identifier(q->alert_id, 127) ||
      !window_identifier(q->source_event_id, EDR_BR_ID_LEN - 1u) ||
      !q->kind || strcmp(q->kind, EDR_ORDINARY_HISTORY_COMMAND) ||
      !window_uint(request, "pid", 1, UINT32_MAX, &q->pid) ||
      !window_uint(request, "limit", 1, 200, &q->limit) ||
      !window_uint(request, "max_bytes", 512, ALERT_WINDOW_MAX_BYTES, &q->max_bytes) ||
      !window_decimal(request, "process_start_key", UINT64_MAX, &q->process_start_key) ||
      !window_decimal(request, "process_creation_filetime_100ns", UINT64_MAX, &q->process_creation_filetime_100ns) ||
      !window_decimal(request, "from_ns", INT64_MAX, &from) ||
      !window_decimal(request, "source_time_ns", INT64_MAX, &anchor) ||
      !window_decimal(request, "until_ns", INT64_MAX, &until) ||
      from > anchor || until < anchor || until - from > UINT64_C(1800000000000) ||
      (out->edges_v1 && (until != anchor || from == anchor || q->limit != 200)) ||
      (edr_ordinary_page_is_script(out) &&
       (from != anchor || until - anchor > ALERT_WINDOW_RADIUS_NS || q->limit != 200)) ||
      (out->p0_script_post_v1 && (until == anchor || (until - anchor) % UINT64_C(1000000000))) ||
      !window_decimal(page, "expires_unix_ms", INT64_MAX, &expires) ||
      !window_uint(page, "consumed", 0, q->limit - 1, &out->consumed) ||
      (out->p0_script_v1 && until == anchor && out->consumed) ||
      !(out->snapshot_sha256 = window_string(page, "snapshot_sha256")) ||
      !(out->previous_task_id = window_string(page, "previous_task_id")) ||
      !(out->previous_result_sha256 = window_string(page, "previous_result_sha256"))) return 0;
  q->from_ns = (int64_t)from;
  q->source_time_ns = (int64_t)anchor;
  q->until_ns = (int64_t)until;
  q->expires_unix_ms = out->expires_unix_ms = (int64_t)expires;
  if (!out->consumed) {
    const char *zero = window_string(page, "after_first_ns"), *seq = window_string(page, "after_host_seq");
    return zero && !strcmp(zero, "0") && seq && !strcmp(seq, "0") &&
           !*out->snapshot_sha256 && !*out->previous_task_id && !*out->previous_result_sha256;
  }
  /* A coalesced row may start before from_ns and overlap the closed interval. */
  if (!window_decimal(page, "after_first_ns", until, &first) ||
      !window_decimal(page, "after_host_seq", INT64_MAX, &out->after_host_seq) ||
      (edr_ordinary_page_is_script(out) &&
       (out->after_host_seq != out->consumed ||
        (out->p0_script_v1 && out->consumed == 1 ? first != anchor : first <= anchor))) ||
      !edr_window_hex(out->snapshot_sha256, 64) || !edr_window_hex(out->previous_result_sha256, 64) ||
      strncmp(out->previous_task_id, "lcq-", 4) || !edr_window_hex(out->previous_task_id + 4, 48)) return 0;
  out->after_first_ns = (int64_t)first;
  return 1;
}

/* Both objects must have passed window_scope, including canonical decimal parsing. */
static inline int window_same_scope(const EdrAlertWindowQuery *a, const EdrAlertWindowQuery *b) {
  return (a->pre_snapshot_sha256 ? b->pre_snapshot_sha256 && a->pre_start_slot == b->pre_start_slot &&
             !strcmp(a->pre_snapshot_sha256, b->pre_snapshot_sha256) && !strcmp(a->previous_task_id, b->previous_task_id) &&
             !strcmp(a->previous_result_sha256, b->previous_result_sha256) : !b->pre_snapshot_sha256) &&
         !strcmp(a->tenant_id, b->tenant_id) && !strcmp(a->endpoint_id, b->endpoint_id) &&
         !strcmp(a->alert_id, b->alert_id) && !strcmp(a->source_event_id, b->source_event_id) &&
         !strcmp(a->kind, b->kind) && a->include_gap_detail == b->include_gap_detail &&
         a->include_coverage_gaps == b->include_coverage_gaps &&
         a->remote_port == b->remote_port && a->pid == b->pid && a->limit == b->limit && a->max_bytes == b->max_bytes &&
         a->from_ns == b->from_ns && a->until_ns == b->until_ns && a->source_time_ns == b->source_time_ns &&
         a->process_start_key == b->process_start_key &&
         a->process_creation_filetime_100ns == b->process_creation_filetime_100ns;
}
#endif
