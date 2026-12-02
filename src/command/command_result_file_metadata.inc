/* The transition reader validates this receipt without admitting new commands. */
static int file_metadata_request_valid(const cJSON *request) {
  if (!cJSON_IsObject(request) || cJSON_GetArraySize(request) != 2 ||
      strcmp(result_text(request, "schema"), "edr.alert_file_metadata.request.v1")) {
    return 0;
  }
  const char *path = result_text(request, "path");
  if (*path != '/' || !path[1] || strlen(path) > 1023 ||
      !typed_text_valid(path, 1023)) {
    return 0;
  }
  for (const unsigned char *byte = (const unsigned char *)path; *byte; ++byte) {
    if (*byte < 32 || *byte == 127 || *byte == '\\') return 0;
  }
  for (const char *part = path + 1; part;) {
    const char *separator = strchr(part, '/');
    size_t length = separator ? (size_t)(separator - part) : strlen(part);
    if (!length || length > 255 || (length == 1 && part[0] == '.') ||
        (length == 2 && part[0] == '.' && part[1] == '.')) return 0;
    if (part == path + 1 &&
        ((length == 4 && !memcmp(part, "proc", 4)) ||
         (length == 3 && (!memcmp(part, "sys", 3) || !memcmp(part, "dev", 3))))) return 0;
    part = separator ? separator + 1 : NULL;
  }
  return 1;
}

static cJSON *result_file_metadata(const cJSON *body, const cJSON *request,
                                   int execution_status, int exit_code) {
  if (!file_metadata_request_valid(request) || !cJSON_IsObject(body) ||
      strcmp(result_text(body, "schema"), "edr.alert_file_metadata.result.v1") ||
      strcmp(result_text(body, "observation"), "current_path") ||
      !result_integer(body, "observed_unix_ms", 1, 9007199254740991.0, NULL)) return NULL;

  const char *status = result_text(body, "status");
  const char *reason = result_text(body, "reason");
  int observed = execution_status == 1 && exit_code == 0 &&
      !strcmp(status, "observed") && !strcmp(reason, "ok");
  int missing = execution_status == 3 && exit_code == 3 &&
      !strcmp(status, "missing") && !strcmp(reason, "not_found");
  int rejected = execution_status == 2 && exit_code == 2 && !strcmp(status, "rejected") &&
      result_member(reason, "path_not_allowed|symlink_refused|non_regular");
  int unavailable = execution_status == 3 && exit_code == 4 && !strcmp(status, "unavailable") &&
      result_member(reason, "permission_denied|io_error|metadata_out_of_range");
  if (!(observed || missing || rejected || unavailable) ||
      cJSON_GetArraySize(body) != (observed ? 7 : 5)) return NULL;
  if (observed && (!result_integer(body, "size_bytes", 0, 9007199254740991.0, NULL) ||
      !result_integer(body, "mtime_unix_ms", -9007199254740991.0, 9007199254740991.0, NULL))) return NULL;
  return typed_fields(body, "schema|observation|status|reason",
      observed ? "observed_unix_ms|size_bytes|mtime_unix_ms" : "observed_unix_ms", "");
}
