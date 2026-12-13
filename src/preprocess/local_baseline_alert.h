#ifndef EDR_LOCAL_BASELINE_ALERT_H
#define EDR_LOCAL_BASELINE_ALERT_H

#include "edr/behavior_record.h"
#include "edr/sha256.h"
#include "edr/utf8_text.h"

#include <stdio.h>
#include <string.h>

static inline int baseline_alert_id_valid(const char *id, size_t cap) {
  const char *end = (const char *)memchr(id, '\0', cap);
  if (!end || end == id || !edr_utf8_text_valid(id, (size_t)(end - id))) return 0;
  for (const char *p = id; p < end; ++p) {
    unsigned char c = (unsigned char)*p;
    if (c < 0x20u || c == 0x7fu || (c == 0xc2u && (unsigned char)p[1] <= 0x9fu)) return 0;
  }
  return 1;
}

/* The signed pull uses the lowercase hex of this exact UTF-8 digest. Never
 * substitute a process name, a PID alone, or a synthetic evaluation time. */
static inline int baseline_alert_ref_digest(const EdrBehaviorRecord *br, uint8_t ref[EDR_SHA256_DIGEST_LEN]) {
  if (!br || br->event_time_ns <= 0 || !br->pid || !br->process_start_key ||
      !br->process_creation_filetime_100ns ||
      !baseline_alert_id_valid(br->tenant_id, sizeof(br->tenant_id)) ||
      !baseline_alert_id_valid(br->endpoint_id, sizeof(br->endpoint_id)) ||
      !baseline_alert_id_valid(br->event_id, sizeof(br->event_id))) return 0;
  char key[sizeof(br->tenant_id) + sizeof(br->endpoint_id) + sizeof(br->event_id) + 56u];
  int n = snprintf(key, sizeof(key), "%s\n%s\n%s\n%u\n%llu\n%llu",
                   br->tenant_id, br->endpoint_id, br->event_id, (unsigned)br->pid,
                   (unsigned long long)br->process_start_key,
                   (unsigned long long)br->process_creation_filetime_100ns);
  if (n <= 0 || (size_t)n >= sizeof(key)) return 0;
  EdrSha256Ctx ctx;
  edr_sha256_init(&ctx);
  edr_sha256_update(&ctx, (const uint8_t *)key, (size_t)n);
  edr_sha256_final(&ctx, ref);
  return 1;
}

#endif
