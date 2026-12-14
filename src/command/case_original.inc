/* One human-authorized original. The verified remote envelope binds all input. */
#ifdef _WIN32
#include "case_original_scope.h"

static int case_original_read(const char *path, uint8_t *body, DWORD len) {
  WCHAR input[1024], final_path[1024];
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, input, 1024)) return 0;
  WCHAR root[] = {input[0], L':', L'\\', 0};
  if (GetDriveTypeW(root) != DRIVE_FIXED) return 0;
  /* Prevent writers/deleters and verify the actual opened object, including
   * resolved ancestor junctions and final-component reparse points. */
  HANDLE file = CreateFileW(input, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
  if (file == INVALID_HANDLE_VALUE) return 0;
  BY_HANDLE_FILE_INFORMATION info;
  LARGE_INTEGER size;
  DWORD got = 0, extra = 0;
  uint8_t tail;
  DWORD canonical = GetFinalPathNameByHandleW(file, final_path, 1024, FILE_NAME_NORMALIZED);
  int ok = GetFileType(file) == FILE_TYPE_DISK && canonical > 4 && canonical < 1024 &&
      !wcsncmp(final_path, L"\\\\?\\", 4) && !_wcsicmp(final_path + 4, input) &&
      GetFileInformationByHandle(file, &info) &&
      !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)) &&
      GetFileSizeEx(file, &size) && size.QuadPart == len &&
      ReadFile(file, body, len, &got, NULL) && got == len &&
      ReadFile(file, &tail, 1, &extra, NULL) && extra == 0;
  CloseHandle(file);
  return ok;
}

static void do_case_original(const char *id, const uint8_t *payload, size_t len,
                             const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    audit_both(id, "case_original_policy_disabled");
    soar_emit(id, sm, EdrCmdExecRejected, 1, "case_original_policy_disabled");
    return;
  }
  const char *failure = "case_original_invalid_scope";
  uint8_t *body = NULL;
  cJSON *request = NULL;
  const EdrCommandResultAuthorization *auth = &sm->result_authorization;
  int64_t now = command_now_ms();
  if (strncmp(id, "cmd_case_original_", 18u) || !case_original_id(id, 128) ||
      strcmp(auth->command_id, id) || strcmp(auth->command_type, "collect_case_original_v1") ||
      !auth->tenant_id[0] || !auth->endpoint_id[0] || !len || len > 2048u ||
      !case_original_window_valid(sm->issued_at_unix_ms, sm->deadline_ms, now)) goto failed;
  if (!edr_ingest_http_case_original_ready()) {
    failure = "case_original_transport_or_deadline_unavailable";
    goto failed;
  }
  request = edr_egress_parse_purpose_object(payload, len);
  EdrCaseOriginal scope;
  if (!case_original_scope(request, &scope)) goto failed;
  body = malloc(scope.bytes);
  char digest[65];
  if (!body || !case_original_read(scope.path, body, scope.bytes) ||
      edr_sha256_hex(body, scope.bytes, digest) || strcmp(digest, scope.sha)) {
    failure = "case_original_open_size_or_digest_mismatch";
    goto failed;
  }
  if (!dangerous_enabled()) {
    failure = "case_original_policy_disabled";
    goto failed;
  }
  if (edr_ingest_http_send_case_original(id, scope.path, body, scope.bytes) != 0) {
    failure = "case_original_transfer_unconfirmed";
    goto failed;
  }
  free(body);
  cJSON_Delete(request);
  audit_both(id, "case_original_verified");
  soar_emit(id, sm, EdrCmdExecOk, 0, "case_original_verified");
  return;
failed:
  free(body);
  cJSON_Delete(request);
  audit_both(id, failure);
  soar_emit(id, sm, EdrCmdExecFailed, 3, failure);
}
#endif
