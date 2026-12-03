#include "command_file_metadata_path_linux.inc"

static void do_alert_file_metadata(const char *id, const uint8_t *payload, size_t size,
                                   const EdrSoarCommandMeta *meta) {
  const EdrCommandResultAuthorization *authority = meta ? &meta->result_authorization : NULL;
  if (!authority || strcmp(authority->command_id, id) ||
      strcmp(authority->command_type, "alert_file_metadata_v1")) {
    audit_both(id, "file metadata result purpose missing");
    return;
  }
  cJSON *received = edr_egress_parse_purpose_object(payload, size);
  cJSON *purpose = edr_egress_parse_purpose_object(authority->content_contract,
                                                   strlen(authority->content_contract));
  const cJSON *authorized = cJSON_GetObjectItemCaseSensitive(purpose, "request");
  const char *expected = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(authorized, "path"));
  const char *actual = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(received, "path"));
  char path[1024];
  int authorized_path = expected && actual && expected[0] == '/' && expected[1] &&
      !strcmp(expected, actual) && strlen(expected) < sizeof(path);
  if (authorized_path) memcpy(path, expected, strlen(expected) + 1);
  cJSON_Delete(received);
  cJSON_Delete(purpose);
  if (!authorized_path) {
    audit_both(id, "file metadata request does not match its signed purpose");
    return;
  }
  EdrAlertFileMetadata result = alert_file_metadata_at_path(path);
  char extra[128] = "";
  if (result.execution == EdrCmdExecOk) {
    snprintf(extra, sizeof(extra), ",\"size_bytes\":%lld,\"mtime_unix_ms\":%lld",
             (long long)result.size_bytes, (long long)result.mtime_unix_ms);
  }
  char detail[512];
  snprintf(detail, sizeof(detail),
      "{\"schema\":\"edr.alert_file_metadata.result.v1\",\"observation\":\"current_path\","
      "\"status\":\"%s\",\"reason\":\"%s\",\"observed_unix_ms\":%lld%s}",
      result.status, result.reason, (long long)command_now_ms(), extra);
  s_handled++;
  if (result.execution == EdrCmdExecOk) s_exec_ok++;
  else s_exec_fail++;
  audit_both(id, result.reason);
  soar_emit(id, meta, result.execution, result.exit_code, detail);
}
