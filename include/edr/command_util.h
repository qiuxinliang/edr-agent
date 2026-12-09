#ifndef EDR_COMMAND_UTIL_H
#define EDR_COMMAND_UTIL_H

#include "edr/command.h"
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct EdrConfig;

void edr_command_bind_config(const struct EdrConfig *cfg);
/* Frozen policy/reporting intent for the isolated local worker; no transport init. */
void edr_command_bind_worker_context(int allow_dangerous,int report_pending);
const struct EdrConfig *edr_command_get_config(void);

int edr_command_dangerous_enabled(void);
int edr_command_rtq_readonly_enabled(void);
int edr_command_lifecycle_maintenance_enabled(void);
int edr_command_kill_pid_allowed(long pid);
int edr_command_set_isolate_policy_allowlist(const char *cidrs, const char *ports);
const char *edr_command_get_isolate_policy_cidrs(void);
const char *edr_command_get_isolate_policy_ports(void);
void edr_command_merge_isolate_allowlist(const char *ctrl_addrs, const char *ctrl_ports,
                                         const char *policy_cidrs, const char *policy_ports,
                                         char *out_addrs, size_t out_addrs_cap,
                                         char *out_ports, size_t out_ports_cap);

void edr_command_audit_both(const char *cmd_id, const char *msg);

int edr_command_soar_want_report(const EdrSoarCommandMeta *m);
void edr_command_soar_emit(const char *cmd_id, const EdrSoarCommandMeta *sm,
                           EdrCommandExecutionStatus st, int exit_code, const char *detail);
void edr_command_emit_always_typed(const char *cmd_id, const char *command_type,
                                   const EdrSoarCommandMeta *sm,
                                   EdrCommandExecutionStatus st, int exit_code, const char *detail);
int edr_command_emit_always_typed_status(const char *cmd_id, const char *command_type,
                                          const EdrSoarCommandMeta *sm,
                                          EdrCommandExecutionStatus st, int exit_code,
                                          const char *detail, const char *response_status);
/* Same normalization/cancellation owner, with atomic duplicate terminal handling.
 * Return values match edr_command_state_finish_once. */
int edr_command_emit_always_typed_status_once(const char *cmd_id, const char *command_type,
    const EdrSoarCommandMeta *sm, EdrCommandExecutionStatus st, int exit_code,
    const char *detail, const char *response_status);

void edr_command_emit_always(const char *cmd_id, const EdrSoarCommandMeta *sm,
                             EdrCommandExecutionStatus st, int exit_code, const char *detail);

int edr_command_parse_pid_json(const uint8_t *p, size_t len, long *out_pid);
int edr_command_parse_path_json(const uint8_t *p, size_t len, char *out, size_t outcap);
int edr_command_parse_server_address_json(const uint8_t *p, size_t len, char *out, size_t outcap);

int edr_command_streq(const char *a, const char *b);

/* A task terminal already acknowledged by its authoritative lifecycle stream
 * is immutable.  A late cancel may still override an ordinary in-flight
 * command result, but must not rewrite that acknowledged terminal. */
int edr_command_terminal_allows_cancel_override(
    int authoritative_terminal_acked, int exit_code,
    const char *response_status);

extern unsigned long g_cmd_handled;
extern unsigned long g_cmd_rejected;
extern unsigned long g_cmd_exec_ok;
extern unsigned long g_cmd_exec_fail;

static inline void edr_cmd_inc_handled(void) { g_cmd_handled++; }
static inline void edr_cmd_inc_rejected(void) { g_cmd_rejected++; }
static inline void edr_cmd_inc_exec_ok(void) { g_cmd_exec_ok++; }
static inline void edr_cmd_inc_exec_fail(void) { g_cmd_exec_fail++; }

#ifdef __cplusplus
}
#endif

#endif
