#ifndef EDR_COMMAND_RESULT_JSON_H
#define EDR_COMMAND_RESULT_JSON_H

#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The two command domains share only the private receiver and ACK.
 * Neither legacy command is allowed on this route. */
#define EDR_ALERT_WINDOW_COMMAND "alert_window_query_v2"
#define EDR_ORDINARY_HISTORY_COMMAND "ordinary_history_v2"
/* Manifest only. Script requests retain the signed ordinary_history_v2 domain. */
#define EDR_P0_SCRIPT_ONLY_CAPABILITY "p0_script_only_v1"
static inline int edr_is_private_window_command(const char *type) {
  return type && (!strcmp(type, EDR_ALERT_WINDOW_COMMAND) ||
                  !strcmp(type, EDR_ORDINARY_HISTORY_COMMAND));
}
#define EDR_ALERT_WINDOW_RESULT_SUFFIX "ingest/alert-window-result"
#define EDR_ALERT_FILE_METADATA_RESULT_SUFFIX "ingest/alert-file-metadata-result-v1"
#define EDR_ALERT_WINDOW_RESULT_LIMIT 8192u
int edr_alert_window_result_acked(const char *json, const char *command_id,
                                  const char *endpoint_id, const char *detail);

/** Builds the HTTP command-result contract consumed by PostReportCommandResult. */
char *edr_command_result_http_json(const char *endpoint_id,
                                   const char *agent_version,
                                   const char *command_id,
                                   const char *command_type,
                                   int execution_status,
                                   int exit_code,
                                   const char *detail_utf8,
                                   int64_t finished_unix_ms,
                                   const char *soar_correlation_id,
                                   const char *playbook_run_id,
                                   const char *playbook_step_id);

/** Returns non-zero only when an HTTP response contains a positive application ACK. */
int edr_command_result_http_response_acked(const char *json);

/** Returns non-zero when a non-terminal chunk was accepted. A complete ACK is
 * also accepted so retrying a chunk after server-side assembly remains safe. */
int edr_command_result_http_chunk_response_acked(const char *json);

void edr_command_result_json_free(char *json);

#ifdef __cplusplus
}
#endif

#endif
