int edr_ingest_http_case_original_ready(void) {
#ifdef _WIN32
  return alert_window_transport_configured() && case_original_h2_ready();
#else
  return 0;
#endif
}

int edr_ingest_http_send_case_original(const char *command, const char *opened_path,
                                       const uint8_t *snapshot, size_t len) {
  if (!edr_ingest_http_case_original_ready() || !opened_path || !snapshot ||
      !command || strlen(command) > 127u || strpbrk(command, "\r\n"))
    return EDR_EGRESS_REQUEST_DENIED;
  EdrEgressTaskScope scope;
  int rc = edr_egress_task_preflight(EDR_EGRESS_CASE_ORIGINAL, command, &scope);
  if (rc) return rc;
  if (strcmp(scope.tenant_id, s_tenant) || strcmp(scope.endpoint_id, s_endpoint) ||
      strcmp(scope.case_original_path, opened_path) || len != scope.case_original_size)
    return EDR_EGRESS_REQUEST_DENIED;
  int64_t expiry_ms = scope.execution_expires_unix_ms;
  if (native_request_now_ms(NULL) >= expiry_ms) return EDR_EGRESS_AUTHORIZATION_EXPIRED;
  const char *alert = scope.case_alert_id, *endpoint = scope.endpoint_id;
  const char *sha = scope.artifact_sha256;
  char snapshot_sha[65];
  if (edr_sha256_hex(snapshot, len, snapshot_sha) || strcmp(snapshot_sha, sha))
    return EDR_EGRESS_REQUEST_DENIED;
  char boundary[65], content_type[128], pre[1024], post[80], response[2048];
  snprintf(boundary, sizeof(boundary), "edr-case-original-%.40s", sha);
  snprintf(content_type, sizeof(content_type), "multipart/form-data; boundary=%s", boundary);
  int pre_size = snprintf(pre, sizeof(pre),
      "--%s\r\nContent-Disposition: form-data; name=\"command_id\"\r\n\r\n%s\r\n"
      "--%s\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\n%s\r\n"
      "--%s\r\nContent-Disposition: form-data; name=\"endpoint_id\"\r\n\r\n%s\r\n"
      "--%s\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n%s\r\n"
      "--%s\r\nContent-Disposition: form-data; name=\"file_name\"\r\n\r\ncase-original.bin\r\n"
      "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"case-original.bin\"\r\n"
      "Content-Type: application/octet-stream\r\n\r\n",
      boundary, command, boundary, command, boundary, endpoint, boundary, sha, boundary, boundary);
  int post_size = snprintf(post, sizeof(post), "\r\n--%s--\r\n", boundary);
  if (pre_size <= 0 || (size_t)pre_size >= sizeof(pre) ||
      post_size <= 0 || (size_t)post_size >= sizeof(post)) {
    return EDR_EGRESS_LOCAL_STATE_FAILURE;
  }
  response[0] = '\0';
  if (case_original_post(content_type,
                                        pre, (size_t)pre_size, snapshot, len,
                                        post, (size_t)post_size,
                                        response, sizeof(response), expiry_ms))
    return EDR_EGRESS_OUTCOME_UNKNOWN;
  cJSON *root = edr_egress_parse_purpose_object(response, strlen(response));
  const cJSON *data = cJSON_GetObjectItemCaseSensitive(root, "data");
  const cJSON *size = cJSON_GetObjectItemCaseSensitive(data, "size_bytes");
  int valid = cJSON_IsObject(data) && cJSON_IsNumber(size) && size->valuedouble == (double)len;
  const char *names[] = {"command_id", "artifact_id", "alert_id", "endpoint_id", "sha256"};
  const char *values[] = {command, command, alert, endpoint, sha};
  for (size_t i = 0; valid && i < sizeof(names) / sizeof(names[0]); ++i) {
    const char *value = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(data, names[i]));
    valid = value && !strcmp(value, values[i]);
  }
  cJSON_Delete(root);
  return valid ? 0 : EDR_EGRESS_OUTCOME_UNKNOWN;
}
