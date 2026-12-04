#ifndef EDR_LOCAL_HISTORY_GRANT_H
#define EDR_LOCAL_HISTORY_GRANT_H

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

#define HISTORY_PILOT_MAX_MS 60000u

/* The destination comes only from the locally configured isolated evidence
 * path. Never follow/replace an existing receipt or write rows into Agent logs. */
static int history_pilot_publish(const char *cache_path, const char *suffix,
                                 const char *id, const char *detail) {
  char path[1200], staging[1280], body[8448];
  int pn = snprintf(path, sizeof(path), "%s%s", cache_path, suffix);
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

/* The command name is part of the existing Ed25519 domain. Only these local
 * startup entry points can select a private receipt sink. */
static cJSON *history_pilot_authorize(const char *wire, const char *command,
                                     EdrSoarCommandMeta *meta, char id_out[41]) {
  if (!wire || strlen(wire) > 4096u) return NULL;
  cJSON *envelope = edr_egress_parse_purpose_object(wire, strlen(wire));
  cJSON *scope = NULL;
  const CommandSignaturePolicy policy = {1};
  const char *id = window_string(envelope, "command_id");
  const char *payload = window_string(envelope, "payload");
  const char *sig = window_string(envelope, "signature");
  const int64_t now = history_pilot_now_ms();
  uint64_t issued;
  if (!cJSON_IsObject(envelope) || cJSON_GetArraySize(envelope) != 5 || !id ||
      strncmp(id, "history-", 8) || !edr_window_hex(id + 8, 32) ||
      !sig || strlen(sig) != 86u || strspn(sig,
          "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-") != 86u ||
      !payload || strlen(payload) > 1536u ||
      !window_wire_valid((const uint8_t *)payload, strlen(payload)) ||
      !window_decimal(envelope, "issued_ms", INT64_MAX - HISTORY_PILOT_MAX_MS, &issued) ||
      !window_uint(envelope, "deadline_ms", 1, HISTORY_PILOT_MAX_MS, &meta->deadline_ms) ||
      now <= 0 || issued > (uint64_t)now || (uint64_t)now >= issued + meta->deadline_ms) goto done;
  meta->issued_at_unix_ms = (int64_t)issued;
  snprintf(meta->idempotency_key, sizeof(meta->idempotency_key), "%s|sigv2|ed25519|pilot|%s", id, sig);
  snprintf(meta->soar_correlation_id, sizeof(meta->soar_correlation_id), "%s", id);
  char reason[160];
  if (!edr_command_signature_verify(id, command, (const uint8_t *)payload,
                                    strlen(payload), meta, &policy, reason, sizeof(reason))) goto done;
  scope = edr_egress_parse_purpose_object(payload, strlen(payload));
  if (scope) memcpy(id_out, id, 41u);
done:
  cJSON_Delete(envelope);
  return scope;
}
#endif
