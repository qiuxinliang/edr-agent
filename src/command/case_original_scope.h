#ifndef EDR_CASE_ORIGINAL_SCOPE_H
#define EDR_CASE_ORIGINAL_SCOPE_H

#include <ctype.h>
#include <stdint.h>
#include <string.h>
#include "cJSON.h"

#define EDR_CASE_ORIGINAL_MAX_BYTES 4194304u
#define EDR_CASE_ORIGINAL_MAX_DEADLINE_MS 120000u

typedef struct EdrCaseOriginal {
  const char *alert;
  const char *path;
  const char *sha;
  uint32_t bytes;
} EdrCaseOriginal;

static inline int case_original_path(const char *path) {
  if (!path || strlen(path) < 4u || strlen(path) > 768u ||
      !isalpha((unsigned char)path[0]) || path[1] != ':' || path[2] != '\\') return 0;
  const char *part = path + 3;
  for (const char *p = part;; ++p) {
    if (*p == '\\' || !*p) {
      if (p == part || p[-1] == '.' || p[-1] == ' ') return 0;
      if (!*p) return 1;
      part = p + 1;
    } else if ((unsigned char)*p < 0x20u || strchr("/:?\"<>|*", *p)) {
      return 0;
    }
  }
}

static inline int case_original_id(const char *s, size_t max) {
  if (!s || !*s || strlen(s) > max) return 0;
  for (; *s; ++s)
    if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'z') ||
          (*s >= 'A' && *s <= 'Z') || *s == '-' || *s == '_')) return 0;
  return 1;
}

static inline int case_original_digest(const char *s) {
  if (!s || strlen(s) != 64u) return 0;
  for (; *s; ++s)
    if (!((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f'))) return 0;
  return 1;
}


static inline int case_original_scope(const cJSON *request, EdrCaseOriginal *scope) {
  if (!cJSON_IsObject(request) || cJSON_GetArraySize(request) != 4) return 0;
  scope->alert = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(request, "alert_id"));
  scope->path = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(request, "path"));
  scope->sha = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(request, "expected_sha256"));
  const cJSON *size = cJSON_GetObjectItemCaseSensitive(request, "expected_size_bytes");
  if (!case_original_id(scope->alert, 127) || !case_original_path(scope->path) ||
      !case_original_digest(scope->sha) || !cJSON_IsNumber(size) ||
      !(size->valuedouble >= 1.0 && size->valuedouble <= EDR_CASE_ORIGINAL_MAX_BYTES) ||
      size->valuedouble != (uint32_t)size->valuedouble) return 0;
  scope->bytes = (uint32_t)size->valuedouble;
  return 1;
}

static inline int case_original_window_valid(int64_t issued, uint32_t deadline, int64_t now) {
  return issued > 0 && deadline > 0 && deadline <= EDR_CASE_ORIGINAL_MAX_DEADLINE_MS &&
      issued <= INT64_MAX - deadline && now >= issued && now < issued + deadline;
}
#endif
