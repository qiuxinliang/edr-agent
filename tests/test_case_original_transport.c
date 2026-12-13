#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "edr/egress_request_policy.h"
#include "edr/sha256.h"

static const char s_tenant[] = "fixture-tenant";
static const char s_endpoint[] = "fixture-endpoint";
static const char command[] = "cmd_case_original_fixture";
static const char alert[] = "fixture-alert";
static const char path[] = "C:\\fixture\\original.txt";
static unsigned posts;
static int ready = 1, strict_h2, bad_ack, other_endpoint, policy_held;
static int64_t clock_ms = 100;
static const uint8_t body[] = "synthetic witness";

static int alert_window_transport_configured(void) { return ready; }
static int case_original_h2_ready(void) { return strict_h2; }
static int64_t native_request_now_ms(void *unused) { (void)unused; return clock_ms; }

int edr_egress_task_preflight(EdrEgressPurpose purpose, const char *id, EdrEgressTaskScope *scope) {
  assert(purpose == EDR_EGRESS_CASE_ORIGINAL);
  if (policy_held || strcmp(id, command)) return EDR_EGRESS_REQUEST_DENIED;
  memset(scope, 0, sizeof(*scope));
  snprintf(scope->tenant_id, sizeof(scope->tenant_id), "%s", s_tenant);
  snprintf(scope->endpoint_id, sizeof(scope->endpoint_id), "%s", other_endpoint ? "foreign" : s_endpoint);
  snprintf(scope->case_alert_id, sizeof(scope->case_alert_id), "%s", alert);
  snprintf(scope->case_original_path, sizeof(scope->case_original_path), "%s", path);
  scope->case_original_size = sizeof(body) - 1;
  scope->execution_expires_unix_ms = 300;
  assert(!edr_sha256_hex(body, sizeof(body) - 1, scope->artifact_sha256));
  return 0;
}

static int case_original_post(const char *content_type,
                                            const char *pre, size_t pre_len,
                                            const uint8_t *snapshot, size_t len,
                                            const char *post, size_t post_len,
                                            char *out, size_t out_size,
                                            int64_t expiry_ms) {
  ++posts;
  assert(strstr(content_type, "multipart/form-data"));
  assert(strstr(pre, command) && pre_len && post_len && post);
  assert(expiry_ms == 300 && snapshot == body && len == sizeof(body) - 1);
  char hash[65];
  assert(!edr_sha256_hex(snapshot, len, hash));
  snprintf(out, out_size, "{\"data\":{\"command_id\":\"%s\",\"artifact_id\":\"%s\","
      "\"alert_id\":\"%s\",\"endpoint_id\":\"%s\",\"sha256\":\"%s\",\"size_bytes\":%zu}}",
      command, command, bad_ack ? "other-alert" : alert, s_endpoint, hash, len);
  return 0;
}

#ifndef _WIN32
#define _WIN32 /* Exercise only the transport's supported-platform branch. */
#endif
#include "case_original_transport.inc"

int main(void) {
  uint8_t different[sizeof(body) - 1];
  memcpy(different, body, sizeof(different));
  different[0] ^= 1;
  ready = 0;
  assert(edr_ingest_http_send_case_original(command, path, body, sizeof(body) - 1) == EDR_EGRESS_REQUEST_DENIED);
  ready = 1;
  assert(!edr_ingest_http_case_original_ready());
  strict_h2 = 1;
  assert(edr_ingest_http_case_original_ready());
  assert(edr_ingest_http_send_case_original("cmd_case_original_fabricated", path,
         body, sizeof(body) - 1) == EDR_EGRESS_REQUEST_DENIED);
  policy_held = 1;
  assert(edr_ingest_http_send_case_original(command, path, body, sizeof(body) - 1) == EDR_EGRESS_REQUEST_DENIED);
  policy_held = 0;
  other_endpoint = 1;
  assert(edr_ingest_http_send_case_original(command, path, body, sizeof(body) - 1) == EDR_EGRESS_REQUEST_DENIED);
  other_endpoint = 0;
  assert(edr_ingest_http_send_case_original(command, "another-path",
         body, sizeof(body) - 1) == EDR_EGRESS_REQUEST_DENIED);
  assert(edr_ingest_http_send_case_original(command, path,
         different, sizeof(different)) == EDR_EGRESS_REQUEST_DENIED);
  assert(edr_ingest_http_send_case_original(command, path, body, sizeof(body) - 2) == EDR_EGRESS_REQUEST_DENIED);
  clock_ms = 300;
  assert(edr_ingest_http_send_case_original(command, path,
         body, sizeof(body) - 1) == EDR_EGRESS_AUTHORIZATION_EXPIRED);
  clock_ms = 100;
  assert(posts == 0);
  bad_ack = 1;
  assert(edr_ingest_http_send_case_original(command, path,
         body, sizeof(body) - 1) == EDR_EGRESS_OUTCOME_UNKNOWN);
  bad_ack = 0;
  assert(!edr_ingest_http_send_case_original(command, path, body, sizeof(body) - 1));
  assert(posts == 2);
  return 0;
}
