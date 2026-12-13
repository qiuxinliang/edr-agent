#ifndef EDR_BASELINE_ALERT_SCOPE_H
#define EDR_BASELINE_ALERT_SCOPE_H

#include "cJSON.h"
#include <string.h>

/* Only an opaque, canonical SHA-256 selector can leave the signed request. */
static inline const char *baseline_alert_ref(const cJSON *scope) {
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(scope, "alert_ref");
  const char *key = cJSON_IsString(item) ? item->valuestring : NULL;
  return key && strlen(key) == 64 && strspn(key, "0123456789abcdef") == 64 ? key : NULL;
}

#endif
