#ifndef EDR_FILE_WRITE_HISTORY_PILOT_GRANT_H
#define EDR_FILE_WRITE_HISTORY_PILOT_GRANT_H

/* One-shot, local laboratory reader. The regular service registers no remote
 * command and never sends these rows to a command-result or telemetry sink. */
#include "alert_window_scope.h"
#include "edr/command_signature.h"
#include "edr/command_state.h"
#include "edr/config.h"
#include "edr/egress_request_policy.h"
#include <ctype.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

#define HISTORY_PILOT_COMMAND "file_write_history_v1"
#define HISTORY_PILOT_MAX_MS 60000u

/* The destination comes only from the locally configured isolated evidence
 * path. Never follow/replace an existing receipt or write rows into Agent logs. */
static int history_pilot_publish(const char *cache_path, const char *id, const char *detail) {
  char path[1200], staging[1280], body[8448];
  int pn = snprintf(path, sizeof(path), "%s.file-write-history-receipt.json", cache_path);
  int sn = snprintf(staging, sizeof(staging), "%s.%s.part", path, id);
  int n = snprintf(body, sizeof(body), "{\"command_id\":\"%s\",\"receipt\":%s}\n", id, detail);
  if (pn <= 0 || (size_t)pn >= sizeof(path) || sn <= 0 || (size_t)sn >= sizeof(staging) ||
      n <= 0 || (size_t)n >= sizeof(body)) return -1;
#ifdef _WIN32
  if (!isalpha((unsigned char)path[0]) || path[1] != ':' ||
      (path[2] != '\\' && path[2] != '/') || strchr(path + 2, ':')) return -1;
  char drive[4] = {path[0], ':', '\\', 0};
  if (GetDriveTypeA(drive) != DRIVE_FIXED) return -1;
  PSECURITY_DESCRIPTOR descriptor = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorA("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;OW)",
          SDDL_REVISION_1, &descriptor, NULL)) return -1;
  SECURITY_ATTRIBUTES sa = {sizeof(sa), descriptor, FALSE};
  HANDLE file = CreateFileA(staging, GENERIC_WRITE, 0, &sa, CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
  LocalFree(descriptor);
  if (file == INVALID_HANDLE_VALUE) return -1;
  DWORD written = 0;
  int ok = WriteFile(file, body, (DWORD)n, &written, NULL) && written == (DWORD)n && FlushFileBuffers(file);
  if (!CloseHandle(file)) ok = 0;
  if (ok) ok = MoveFileExA(staging, path, MOVEFILE_WRITE_THROUGH) != 0;
  if (!ok) DeleteFileA(staging);
#else
  if (path[0] != '/') return -1;
  int fd = open(staging, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) return -1;
  int ok = write(fd, body, (size_t)n) == n && fsync(fd) == 0;
  if (close(fd)) ok = 0;
  if (ok) ok = link(staging, path) == 0;
  if (unlink(staging) != 0) ok = 0;
#endif
  return ok ? 0 : -1;
}

static int64_t history_pilot_now_ms(void) {
  struct timespec now;
  if (timespec_get(&now, TIME_UTC) != TIME_UTC) return 0;
  return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

static int history_pilot_scope(const cJSON *request, const EdrConfig *cfg,
                               EdrFileWriteHistoryQuery *q) {
  uint64_t from, until;
  const char *tenant = window_string(request, "tenant_id");
  const char *endpoint = window_string(request, "endpoint_id");
  if (cJSON_GetArraySize(request) != 9 ||
      !window_identifier(tenant, sizeof(q->tenant_id) - 1u) ||
      !window_identifier(endpoint, sizeof(q->endpoint_id) - 1u) ||
      strcmp(tenant, cfg->agent.tenant_id) || strcmp(endpoint, cfg->agent.endpoint_id) ||
      !window_uint(request, "pid", 1, UINT32_MAX, &q->pid) ||
      !window_uint(request, "limit", 1, 50, &q->limit) ||
      !window_uint(request, "max_bytes", 512, 8192, &q->max_bytes) ||
      !window_decimal(request, "process_start_key", UINT64_MAX, &q->process_start_key) ||
      !window_decimal(request, "process_creation_filetime_100ns", UINT64_MAX, &q->process_creation_filetime_100ns) ||
      !window_decimal(request, "from_ns", INT64_MAX, &from) ||
      !window_decimal(request, "until_ns", INT64_MAX, &until) ||
      from > until || until - from > UINT64_C(14400000000000)) return 0;
  memcpy(q->tenant_id, tenant, strlen(tenant) + 1u);
  memcpy(q->endpoint_id, endpoint, strlen(endpoint) + 1u);
  q->from_ns = (int64_t)from;
  q->until_ns = (int64_t)until;
  return 1;
}

/* No task state is touched before authenticating exact bytes, endpoint,
 * purpose and deadline. The receipt file is private, exclusive, and separate
 * from the normal command ledger. The latter keeps only a terminal status. */
static int history_pilot_consume(const EdrConfig *cfg, const char *cache_path,
                                 const char *wire) {
  if (!cfg || !cache_path || !wire || strlen(wire) > 4096u) return -1;
  cJSON *envelope = edr_egress_parse_purpose_object(wire, strlen(wire));
  cJSON *scope = NULL;
  int result = -1;
  EdrFileWriteHistoryQuery query = {0};
  EdrSoarCommandMeta meta = {0};
  const CommandSignaturePolicy policy = {1};
  const char *id = window_string(envelope, "command_id");
  const char *payload = window_string(envelope, "payload");
  const char *sig = window_string(envelope, "signature");
  uint64_t issued;
  const int64_t now = history_pilot_now_ms();
  if (!cJSON_IsObject(envelope) || cJSON_GetArraySize(envelope) != 5 || !id ||
      strncmp(id, "history-", 8) || !edr_window_hex(id + 8, 32) ||
      !sig || strlen(sig) != 86u || strspn(sig,
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != 86u ||
      !payload || strlen(payload) > 1536u ||
      !window_wire_valid((const uint8_t *)payload, strlen(payload)) ||
      !window_decimal(envelope, "issued_ms", INT64_MAX - HISTORY_PILOT_MAX_MS, &issued) ||
      !window_uint(envelope, "deadline_ms", 1, HISTORY_PILOT_MAX_MS, &meta.deadline_ms) ||
      now <= 0 || issued > (uint64_t)now || (uint64_t)now >= issued + meta.deadline_ms) goto done;
  meta.issued_at_unix_ms = (int64_t)issued;
  query.expires_unix_ms = (int64_t)issued + meta.deadline_ms;
  snprintf(meta.idempotency_key, sizeof(meta.idempotency_key), "%s|sigv2|ed25519|pilot|%s", id, sig);
  snprintf(meta.soar_correlation_id, sizeof(meta.soar_correlation_id), "%s", id);
  char reason[160];
  if (!edr_command_signature_verify(id, HISTORY_PILOT_COMMAND, (const uint8_t *)payload,
                                    strlen(payload), &meta, &policy, reason, sizeof(reason))) goto done;
  scope = edr_egress_parse_purpose_object(payload, strlen(payload));
  if (!cJSON_IsObject(scope) || !history_pilot_scope(scope, cfg, &query)) goto done;
  if (edr_command_state_replay_begin_policy(id, HISTORY_PILOT_COMMAND, &meta, 0, NULL, NULL) !=
      EDR_COMMAND_STATE_BEGIN_READY) goto done;
  char detail[8193] = {0};
  int rc = edr_local_evidence_cache_query_file_write_history_json(&query, detail, sizeof(detail));
  const int64_t finished = history_pilot_now_ms();
  if (!rc && finished >= meta.issued_at_unix_ms && finished < query.expires_unix_ms)
    rc = history_pilot_publish(cache_path, id, detail);
  else rc = -1;
  if (edr_command_state_finish_once(id, HISTORY_PILOT_COMMAND, &meta, rc ? "failed" : "success",
          rc ? 3 : 1, rc ? 1 : 0, "", "", 0) == 0 && rc == 0) result = 0;
done:
  cJSON_Delete(scope);
  cJSON_Delete(envelope);
  return result;
}
#endif
