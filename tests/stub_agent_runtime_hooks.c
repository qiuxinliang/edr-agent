/**
 * Test-only runtime hooks for AVE pipeline/link tests. These tests exercise the
 * behavior pipeline without linking the full command dispatcher or resource
 * monitor.
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "edr/command.h"
#include "edr/command_executor.h"
#include "edr/command_state.h"
#include "edr/command_util.h"
#include "edr/agent_update_command.h"

/* No command configuration is bound in an isolated AVE pipeline. */
const struct EdrConfig *edr_command_get_config(void) {
  return NULL;
}

/* The isolated pipeline has no command policy owner or signed inbox. */
int edr_command_dangerous_enabled(void) {
  return 0;
}

bool edr_resource_preprocess_throttle_active(void) {
  return false;
}

void edr_command_on_envelope(const char *command_id, const char *command_type, const uint8_t *payload,
                             size_t payload_len, const EdrSoarCommandMeta *soar_meta) {
  (void)command_id;
  (void)command_type;
  (void)payload;
  (void)payload_len;
  (void)soar_meta;
}

void edr_command_on_internal_envelope(const char *command_id, const char *command_type,
                                      const uint8_t *payload, size_t payload_len,
                                      const EdrSoarCommandMeta *soar_meta) {
  edr_command_on_envelope(command_id, command_type, payload, payload_len, soar_meta);
}

int edr_command_receive_envelope(const char *command_id, const char *command_type,
                                 const uint8_t *payload, size_t payload_len,
                                 const EdrSoarCommandMeta *soar_meta) {
  (void)command_id;
  (void)command_type;
  (void)payload;
  (void)payload_len;
  (void)soar_meta;
  return 0;
}

void edr_command_executor_wake(void) {}

/* AVE-only tests admit no commands and therefore own no result egress. The
 * signed-command/loopback tests link the real durable command state instead. */
int edr_command_state_result_authorized(const char *tenant, const char *endpoint,
                                        const void *body, size_t len) {
  (void)tenant;
  (void)endpoint;
  (void)body;
  (void)len;
  return 0;
}

int edr_command_state_task_scope(const char *command_id, EdrEgressTaskScope *out) {
  (void)command_id;
  if (out) {
    EdrEgressTaskScope empty = {0};
    *out = empty;
  }
  return EDR_EGRESS_REQUEST_DENIED;
}

int edr_agent_update_log_authorized(const EdrEgressTaskScope *scope,
    const char *upload_id, const char *path, const char *sha256, uint64_t *expected_size) {
  (void)scope;
  (void)upload_id;
  (void)path;
  (void)sha256;
  if (expected_size) *expected_size = 0;
  return EDR_EGRESS_REQUEST_DENIED;
}

void edr_command_audit_both(const char *cmd_id, const char *msg) {
  (void)cmd_id;
  (void)msg;
}

int edr_command_state_upsert_pending_ack(const EdrControlAckRecord *record) {
  (void)record;
  return 0;
}

int edr_command_state_collect_pending_acks(EdrControlAckRecord *out, size_t cap) {
  (void)out;
  (void)cap;
  return 0;
}

int edr_command_state_collect_due_pending_acks(
    EdrControlAckRecord *out, size_t out_cap, int64_t now_unix_ms,
    size_t scan_budget, EdrControlAckScanStats *out_stats) {
  (void)out;
  (void)out_cap;
  (void)now_unix_ms;
  (void)scan_budget;
  if (out_stats) {
    EdrControlAckScanStats empty = {0};
    *out_stats = empty;
  }
  return 0;
}

void edr_command_state_delete_pending_ack(const char *command_id) {
  (void)command_id;
}
