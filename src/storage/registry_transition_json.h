#ifndef EDR_REGISTRY_TRANSITION_JSON_H
#define EDR_REGISTRY_TRANSITION_JSON_H

#include "edr/registry_transition.h"
#include "cJSON.h"

#include <stdio.h>
#include <string.h>

#define EDR_REGISTRY_TRANSITION_KIND "registry_transition"
#define EDR_REGISTRY_AUDIT_WINDOW_KIND "registry_transition_observations"
#define EDR_REGISTRY_SYSTEM_AUDIT_FIELD "system_success_audit"

static inline int edr_registry_audit_window(const char *kind) {
  return kind && !strcmp(kind, EDR_REGISTRY_AUDIT_WINDOW_KIND);
}

static inline int edr_registry_transition_window(const char *kind) {
  return kind && (!strcmp(kind, EDR_REGISTRY_TRANSITION_KIND) || edr_registry_audit_window(kind));
}

static inline const char *edr_registry_transition_string(const cJSON *object, const char *key) {
  return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
}

/* This is a single observed machine policy point, never an interval.
 * The signed internal timestamp keeps state and time in one atomic value. */
static inline int edr_registry_audit_json(const cJSON *object, int64_t from_ns, int64_t until_ns,
                                         int64_t *sample) {
  const char *state = edr_registry_transition_string(object, "state");
  *sample = 0;
  if (!cJSON_IsObject(object) || !state) return 0;
  if (!strcmp(state, "unknown")) return cJSON_GetArraySize(object) == 1;
  const int enabled = !strcmp(state, "success_enabled");
  if ((!enabled && strcmp(state, "success_disabled")) || cJSON_GetArraySize(object) != 2) return 0;
  const char *time = edr_registry_transition_string(object, "observed_at_ns");
  const uint64_t ns = time ? edr_registry_transition_decimal(time, strlen(time)) : 0;
  if (!ns || from_ns <= 0 || until_ns < from_ns || ns < (uint64_t)from_ns || ns > (uint64_t)until_ns)
    return 0;
  *sample = enabled ? (int64_t)ns : -(int64_t)ns;
  return 1;
}

static inline const char *edr_registry_transition_status(uint8_t status) {
  static const char *const states[] = {
    NULL, "missing", "not_applicable", "unavailable", "empty", "complete", "truncated", "normalized"
  };
  return status < sizeof(states) / sizeof(states[0]) ? states[status] : NULL;
}

static inline const char *edr_registry_transition_comparison(uint8_t comparison) {
  static const char *const comparisons[] = {"unknown", "same_rendered_text", "different_rendered_text"};
  return comparison < sizeof(comparisons) / sizeof(comparisons[0]) ? comparisons[comparison] : NULL;
}

static inline int edr_registry_transition_side_write(cJSON *parent, const char *name,
                                                     const EdrRegistryTransitionSide *side) {
  const char *state = edr_registry_transition_status(side->status);
  cJSON *object = cJSON_AddObjectToObject(parent, name);
  return object && state && cJSON_AddStringToObject(object, "status", state) &&
         (!side->type_index || cJSON_AddNumberToObject(object, "type_token",
             EDR_REG_TYPE_TOKEN_FIRST + side->type_index - 1u)) &&
         (side->status < EDR_REG_TEXT_EMPTY ||
          (cJSON_AddNumberToObject(object, "source_text_bytes", side->source_text_bytes) &&
           cJSON_AddNumberToObject(object, "captured_text_bytes", side->captured_text_bytes)));
}

/* NULL is reserved for the old or otherwise unproven provider projection.
 * Writers omit the entire field instead of fabricating legacy metadata. */
static inline int edr_registry_transition_fill(cJSON *object, const EdrRegistryTransition *transition) {
  if (!cJSON_AddStringToObject(object, "source", transition ? "security_4657" : "unknown")) return 0;
  if (!transition) return 1;
  if (transition->record_id) {
    char decimal[21];
    snprintf(decimal, sizeof(decimal), "%llu", (unsigned long long)transition->record_id);
    if (!cJSON_AddStringToObject(object, "record_id", decimal)) return 0;
  }
  const char *relation = edr_registry_transition_comparison(transition->comparison);
  return relation && cJSON_AddStringToObject(object, "comparison", relation) &&
         (!transition->default_name_observed || cJSON_AddBoolToObject(object, "default_name_observed", 1)) &&
         edr_registry_transition_side_write(object, "before", &transition->before) &&
         edr_registry_transition_side_write(object, "after", &transition->after);
}

static inline int edr_registry_transition_write(cJSON *parent, const EdrRegistryTransition *transition) {
  cJSON *object = cJSON_CreateObject();
  if (object && edr_registry_transition_fill(object, transition) &&
      cJSON_AddItemToObject(parent, EDR_REGISTRY_TRANSITION_KIND, object)) return 1;
  cJSON_Delete(object);
  return 0;
}

static inline int edr_registry_transition_uint(const cJSON *value, uint32_t min, uint32_t max,
                                                uint32_t *result) {
  if (!cJSON_IsNumber(value) || !(value->valuedouble >= min && value->valuedouble <= max) ||
      value->valuedouble != (double)(uint32_t)value->valuedouble) return 0;
  *result = (uint32_t)value->valuedouble;
  return 1;
}

static inline int edr_registry_transition_side_read(const cJSON *object, EdrRegistryTransitionSide *out) {
  const char *state = edr_registry_transition_string(object, "status");
  if (!cJSON_IsObject(object) || !state) return 0;
  for (uint8_t status = EDR_REG_TEXT_MISSING; status <= EDR_REG_TEXT_NORMALIZED; ++status) {
    if (!strcmp(state, edr_registry_transition_status(status))) {
      out->status = status;
      break;
    }
  }
  if (!out->status) return 0;
  const cJSON *type = cJSON_GetObjectItemCaseSensitive(object, "type_token");
  const int has_lengths = out->status >= EDR_REG_TEXT_EMPTY;
  if (cJSON_GetArraySize(object) != 1 + (type != NULL) + 2 * has_lengths) return 0;
  if (type) {
    uint32_t token;
    if (out->status == EDR_REG_TEXT_NOT_APPLICABLE ||
        !edr_registry_transition_uint(type, EDR_REG_TYPE_TOKEN_FIRST, EDR_REG_TYPE_TOKEN_LAST, &token)) return 0;
    out->type_index = (uint8_t)(token - EDR_REG_TYPE_TOKEN_FIRST + 1u);
  }
  if (!has_lengths) return 1;
  if (!edr_registry_transition_uint(cJSON_GetObjectItemCaseSensitive(object, "source_text_bytes"),
          0, EDR_REG_SOURCE_TEXT_MAX, &out->source_text_bytes)) return 0;
  uint32_t captured;
  if (!edr_registry_transition_uint(cJSON_GetObjectItemCaseSensitive(object, "captured_text_bytes"),
          0, EDR_REG_CAPTURE_TEXT_MAX, &captured)) return 0;
  out->captured_text_bytes = (uint16_t)captured;
  switch (out->status) {
  case EDR_REG_TEXT_EMPTY: return !captured && !out->source_text_bytes;
  case EDR_REG_TEXT_TRUNCATED:
    /* A truncated UTF-8 prefix may lose up to three additional bytes
     * when the last scalar straddles the capture boundary. */
    return out->source_text_bytes > EDR_REG_CAPTURE_TEXT_MAX && captured >= EDR_REG_CAPTURE_TEXT_MAX - 3u;
  default: return captured > 0u && captured == out->source_text_bytes;
  }
}

/* The latest writer and this signed result validator share the exact schema.
 * No pass-through object can add arbitrary strings to an authorized result. */
static inline int edr_registry_transition_valid(const cJSON *object, const char *op, int allow_unknown) {
  const char *source = edr_registry_transition_string(object, "source");
  if (!cJSON_IsObject(object) || !source || !op) return 0;
  if (!strcmp(source, "unknown")) return allow_unknown && cJSON_GetArraySize(object) == 1;
  if (strcmp(source, "security_4657") || (strcmp(op, "set_value") && strcmp(op, "delete_value"))) return 0;
  const cJSON *record_id = cJSON_GetObjectItemCaseSensitive(object, "record_id");
  const cJSON *default_name = cJSON_GetObjectItemCaseSensitive(object, "default_name_observed");
  if (cJSON_GetArraySize(object) != 4 + (record_id != NULL) + (default_name != NULL) ||
      (default_name && !cJSON_IsTrue(default_name))) return 0;
  if (record_id) {
    const char *id = cJSON_GetStringValue(record_id);
    if (!id || !edr_registry_transition_decimal(id, strlen(id))) return 0;
  }
  EdrRegistryTransitionSide before = {0}, after = {0};
  if (!edr_registry_transition_side_read(cJSON_GetObjectItemCaseSensitive(object, "before"), &before) ||
      !edr_registry_transition_side_read(cJSON_GetObjectItemCaseSensitive(object, "after"), &after) ||
      ((after.status == EDR_REG_TEXT_NOT_APPLICABLE) != !strcmp(op, "delete_value")) ||
      (before.status == EDR_REG_TEXT_NOT_APPLICABLE && after.status == EDR_REG_TEXT_NOT_APPLICABLE))
    return 0;
  const char *comparison = edr_registry_transition_string(object, "comparison");
  if (!comparison) return 0;
  if (!before.type_index || before.type_index != after.type_index ||
      !edr_registry_text_complete(before.status) || !edr_registry_text_complete(after.status))
    return !strcmp(comparison, "unknown");
  if (!strcmp(comparison, "same_rendered_text"))
    return before.source_text_bytes == after.source_text_bytes;
  return !strcmp(comparison, "different_rendered_text") && (before.source_text_bytes || after.source_text_bytes);
}

static inline uint64_t edr_registry_transition_order_number(const cJSON *object, const char *name) {
  const char *text = edr_registry_transition_string(object, name);
  return text ? edr_registry_transition_decimal(text, strlen(text)) : 0;
}

/* Compare validated rows. Ties with unknown audit IDs are stable, using
 * the existing slot or fact identity. The primary clock is the event time. */
static inline int edr_registry_transition_row_compare(const cJSON *a, const cJSON *b) {
  uint64_t at = edr_registry_transition_order_number(a, "event_time_ns");
  uint64_t bt = edr_registry_transition_order_number(b, "event_time_ns");
  if (at != bt) return at < bt ? -1 : 1;
  at = edr_registry_transition_order_number(cJSON_GetObjectItemCaseSensitive(a, EDR_REGISTRY_TRANSITION_KIND),
      "record_id");
  bt = edr_registry_transition_order_number(cJSON_GetObjectItemCaseSensitive(b, EDR_REGISTRY_TRANSITION_KIND),
      "record_id");
  if (at != bt) return at < bt ? -1 : 1;
  const char *af = edr_registry_transition_string(a, "fact_id");
  const char *bf = edr_registry_transition_string(b, "fact_id");
  if (af && bf) return strcmp(af, bf);
  if (af || bf) return af ? 1 : -1;
  return cJSON_GetObjectItemCaseSensitive(a, "slot")->valueint -
         cJSON_GetObjectItemCaseSensitive(b, "slot")->valueint;
}

#endif
