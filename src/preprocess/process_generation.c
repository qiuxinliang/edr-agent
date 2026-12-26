#include "edr/process_generation.h"
#include "edr/parent_pid.h"
#if defined(__linux__)
#include "edr/linux_mount_policy.h"
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#endif

#include <limits.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void set_reason(char *reason, size_t cap, const char *value) {
  if (!reason || cap == 0u) return;
  snprintf(reason, cap, "%s", value ? value : "unknown");
}

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

/* Microsoft documents this exact structure, but it intentionally has no SDK
 * header.  Keep the documented type local and runtime-link the native query.
 * See PROCESS_TELEMETRY_ID_INFORMATION_TYPE and NtQueryInformationProcess. */
typedef struct {
  ULONG HeaderSize;
  ULONG ProcessId;
  ULONGLONG ProcessStartKey;
  ULONGLONG CreateTime;
  ULONGLONG CreateInterruptTime;
  ULONGLONG CreateUnbiasedInterruptTime;
  ULONGLONG ProcessSequenceNumber;
  ULONGLONG SessionCreateTime;
  ULONG SessionId;
  ULONG BootId;
  ULONG ImageChecksum;
  ULONG ImageTimeDateStamp;
  ULONG UserSidOffset;
  ULONG ImagePathOffset;
  ULONG PackageNameOffset;
  ULONG RelativeAppNameOffset;
  ULONG CommandLineOffset;
} EdrProcessTelemetryIdInformation;

/* Documented PROCESSINFOCLASS value: ProcessTelemetryIdInformation. */
#define EDR_PROCESS_INFO_CLASS_TELEMETRY_ID 64u
#define EDR_PROCESS_INFO_CLASS_COMMAND_LINE 60u
typedef LONG (WINAPI *EdrNtQueryInformationProcessFn)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef struct {
  USHORT Length;
  USHORT MaximumLength;
  PWSTR Buffer;
} EdrUnicodeString;

static EdrNtQueryInformationProcessFn resolve_native_query(void) {
  HMODULE ntdll = GetModuleHandleA("ntdll.dll");
  return ntdll ? (EdrNtQueryInformationProcessFn)(void *)GetProcAddress(
                     ntdll, "NtQueryInformationProcess")
               : NULL;
}

int edr_process_terminate_checked(uint32_t pid, uint64_t expected_creation_filetime,
                                  uint32_t timeout_ms, char *reason, size_t reason_cap) {
  if (pid <= 4u || pid == GetCurrentProcessId() || !expected_creation_filetime ||
      timeout_ms == 0u || timeout_ms > 5000u) {
    set_reason(reason, reason_cap, "invalid_or_self_process_target");
    return 0;
  }
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE | SYNCHRONIZE,
                                FALSE, (DWORD)pid);
  if (!process) {
    DWORD error = GetLastError();
    set_reason(reason, reason_cap, error == ERROR_INVALID_PARAMETER ? "process_already_gone" : "process_open_failed");
    return error == ERROR_INVALID_PARAMETER;
  }
  FILETIME created, exited, kernel, user;
  int ok = 0;
  BOOL critical = FALSE;
  typedef BOOL (WINAPI *IsCriticalFn)(HANDLE, PBOOL);
  HMODULE kernel32 = GetModuleHandleA("kernel32.dll");
  IsCriticalFn is_critical = kernel32 ? (IsCriticalFn)(void *)GetProcAddress(kernel32, "IsProcessCritical") : NULL;
  if (!GetProcessTimes(process, &created, &exited, &kernel, &user)) {
    set_reason(reason, reason_cap, "process_identity_query_failed");
  } else if ((((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime) != expected_creation_filetime) {
    set_reason(reason, reason_cap, "process_generation_mismatch");
  } else if (WaitForSingleObject(process, 0u) == WAIT_OBJECT_0) {
    set_reason(reason, reason_cap, "process_already_gone");
    ok = 1;
  } else if (!is_critical || !is_critical(process, &critical)) {
    set_reason(reason, reason_cap, "process_protection_query_failed");
  } else if (critical) {
    set_reason(reason, reason_cap, "protected_process_target");
  } else if (!TerminateProcess(process, 1u)) {
    set_reason(reason, reason_cap, "process_terminate_failed");
  } else {
    DWORD waited = WaitForSingleObject(process, timeout_ms);
    ok = waited == WAIT_OBJECT_0;
    set_reason(reason, reason_cap, ok ? "process_exit_verified" :
               waited == WAIT_TIMEOUT ? "process_exit_timeout" : "process_exit_wait_failed");
  }
  CloseHandle(process);
  return ok;
}

int edr_process_generation_query_live(void *native_process_handle,
                                      EdrLiveProcessGeneration *out,
                                      char *reason, size_t reason_cap) {
  EdrProcessTelemetryIdInformation info;
  EdrProcessTelemetryIdInformation *reply = &info;
  EdrNtQueryInformationProcessFn query;
  ULONG returned = 0u;
  ULONG capacity = (ULONG)sizeof(info);
  LONG status;
  if (out) memset(out, 0, sizeof(*out));
  if (!native_process_handle || !out) {
    set_reason(reason, reason_cap, "invalid_process_handle");
    return 0;
  }
  query = resolve_native_query();
  if (!query) {
    set_reason(reason, reason_cap, "telemetry_id_api_unavailable");
    return 0;
  }
  memset(&info, 0, sizeof(info));
  /* HeaderSize bounds the fixed structure portion we require. */
  info.HeaderSize = (ULONG)sizeof(info);
  status = query((HANDLE)native_process_handle, EDR_PROCESS_INFO_CLASS_TELEMETRY_ID,
                 &info, capacity, &returned);
  /* The documented response includes optional variable-length strings after
   * the fixed header.  Do not assume sizeof(fixed-header) is always enough:
   * retry once with the API-reported bounded size rather than treating a
   * valid process instance as a false generation mismatch. */
  if (status < 0 && returned > capacity && returned <= 65536u) {
    reply = (EdrProcessTelemetryIdInformation *)calloc(1u, returned);
    if (!reply) {
      set_reason(reason, reason_cap, "telemetry_id_buffer_unavailable");
      return 0;
    }
    capacity = returned;
    reply->HeaderSize = (ULONG)sizeof(*reply);
    returned = 0u;
    status = query((HANDLE)native_process_handle, EDR_PROCESS_INFO_CLASS_TELEMETRY_ID,
                   reply, capacity, &returned);
  }
  if (status < 0) {
    if (reply != &info) free(reply);
    set_reason(reason, reason_cap, "telemetry_id_query_unsupported");
    return 0;
  }
  if (capacity < offsetof(EdrProcessTelemetryIdInformation, CreateTime) +
                     sizeof(reply->CreateTime) ||
      reply->HeaderSize < offsetof(EdrProcessTelemetryIdInformation, CreateTime) +
                          sizeof(reply->CreateTime) ||
      reply->ProcessId == 0u || reply->ProcessStartKey == 0u || reply->CreateTime == 0u) {
    if (reply != &info) free(reply);
    set_reason(reason, reason_cap, "telemetry_id_incomplete");
    return 0;
  }
  out->pid = (uint32_t)reply->ProcessId;
  out->process_start_key = (uint64_t)reply->ProcessStartKey;
  out->creation_filetime_100ns = (uint64_t)reply->CreateTime;
  if (reply != &info) free(reply);
  set_reason(reason, reason_cap, "ok");
  return 1;
}

/* Microsoft documents this BasicInformation layout for
 * ZwQueryInformationProcess, including InheritedFromUniqueProcessId. Like the
 * existing telemetry query, resolve it at runtime and reject a changed reply. */
typedef struct {
  LONG exit_status;
  PVOID peb_base_address;
  ULONG_PTR affinity_mask;
  LONG base_priority;
  ULONG_PTR unique_process_id;
  ULONG_PTR inherited_from_unique_process_id;
} EdrProcessBasicInformation;

int edr_process_parent_pid_query_live(void *native_process_handle,
                                      const EdrLiveProcessGeneration *expected,
                                      uint32_t *out_parent_pid,
                                      uint8_t *out_parent_state,
                                      char *reason, size_t reason_cap) {
  EdrLiveProcessGeneration observed;
  EdrProcessBasicInformation basic;
  FILETIME created, exited, kernel, user;
  EdrNtQueryInformationProcessFn query;
  ULONG returned = 0u;
  uint64_t creation;
  if (out_parent_pid) *out_parent_pid = 0u;
  if (out_parent_state) *out_parent_state = EDR_PARENT_PID_UNKNOWN;
  if (!native_process_handle || !expected || !out_parent_pid || !out_parent_state ||
      !expected->pid || !expected->process_start_key || !expected->creation_filetime_100ns) {
    set_reason(reason, reason_cap, "live_parent_invalid_input");
    return 0;
  }
  if (!edr_process_generation_query_live(native_process_handle, &observed,
                                        reason, reason_cap) ||
      !GetProcessTimes((HANDLE)native_process_handle, &created, &exited, &kernel, &user)) {
    set_reason(reason, reason_cap, "live_parent_generation_unavailable");
    return 0;
  }
  creation = ((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime;
  if (observed.pid != expected->pid ||
      observed.process_start_key != expected->process_start_key ||
      observed.creation_filetime_100ns != expected->creation_filetime_100ns ||
      creation != expected->creation_filetime_100ns) {
    set_reason(reason, reason_cap, "live_parent_generation_mismatch");
    return 0;
  }
  query = resolve_native_query();
  memset(&basic, 0, sizeof(basic));
  if (!query || query((HANDLE)native_process_handle, 0u, &basic, sizeof(basic),
                      &returned) < 0) {
    set_reason(reason, reason_cap, "live_parent_query_unavailable");
    return 0;
  }
  if (returned != sizeof(basic) || basic.unique_process_id != expected->pid ||
      basic.inherited_from_unique_process_id > UINT32_MAX ||
      basic.inherited_from_unique_process_id == expected->pid) {
    set_reason(reason, reason_cap, "live_parent_reply_invalid");
    return 0;
  }
  *out_parent_pid = (uint32_t)basic.inherited_from_unique_process_id;
  *out_parent_state = *out_parent_pid ? EDR_PARENT_PID_KNOWN : EDR_PARENT_PID_EXPLICIT_ZERO;
  set_reason(reason, reason_cap, *out_parent_pid ? "live_child_parent_known"
                                               : "live_child_parent_explicit_zero");
  return 1;
}

static int query_command_line(void *native_process_handle,
                               char *out, size_t out_cap, char **allocated,
                               char *reason, size_t reason_cap) {
  EdrNtQueryInformationProcessFn query;
  EdrUnicodeString *value;
  unsigned char *raw;
  uintptr_t raw_begin;
  uintptr_t raw_end;
  uintptr_t text_begin;
  ULONG needed = 0u;
  ULONG capacity;
  LONG status;
  size_t chars;
  int utf8_needed;
  int written;

  if (out && out_cap > 0u) out[0] = '\0';
  if (!native_process_handle || (!allocated && (!out || out_cap < 2u))) {
    set_reason(reason, reason_cap, "invalid_command_line_output");
    return 0;
  }
  query = resolve_native_query();
  if (!query) {
    set_reason(reason, reason_cap, "command_line_api_unavailable");
    return 0;
  }
  (void)query((HANDLE)native_process_handle, EDR_PROCESS_INFO_CLASS_COMMAND_LINE,
              NULL, 0u, &needed);
  if (needed < (ULONG)sizeof(EdrUnicodeString) || needed > 1024u * 1024u) {
    set_reason(reason, reason_cap, "command_line_size_unavailable");
    return 0;
  }
  capacity = needed;
  raw = (unsigned char *)calloc(1u, (size_t)capacity + sizeof(wchar_t));
  if (!raw) {
    set_reason(reason, reason_cap, "command_line_buffer_unavailable");
    return 0;
  }
  status = query((HANDLE)native_process_handle, EDR_PROCESS_INFO_CLASS_COMMAND_LINE,
                 raw, capacity, &needed);
  if (status < 0) {
    free(raw);
    set_reason(reason, reason_cap, "command_line_query_failed");
    return 0;
  }
  value = (EdrUnicodeString *)raw;
  raw_begin = (uintptr_t)raw;
  raw_end = raw_begin + (uintptr_t)capacity;
  text_begin = (uintptr_t)value->Buffer;
  if (!value->Buffer || value->Length == 0u ||
      (value->Length % sizeof(wchar_t)) != 0u ||
      value->MaximumLength < value->Length || text_begin < raw_begin ||
      text_begin > raw_end || (uintptr_t)value->Length > raw_end - text_begin) {
    free(raw);
    set_reason(reason, reason_cap, "command_line_reply_invalid");
    return 0;
  }
  chars = (size_t)value->Length / sizeof(wchar_t);
  if (chars > (size_t)INT_MAX) {
    free(raw);
    set_reason(reason, reason_cap, "command_line_too_long");
    return 0;
  }
  utf8_needed = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value->Buffer,
                                    (int)chars, NULL, 0, NULL, NULL);
  if (utf8_needed <= 0 || (size_t)utf8_needed >= EDR_PROCESS_COMMAND_FACT_CAP ||
      (!allocated && (size_t)utf8_needed >= out_cap)) {
    free(raw);
    set_reason(reason, reason_cap,
               utf8_needed > 0 ? "command_line_too_long" : "command_line_encoding_invalid");
    return 0;
  }
  if (allocated) {
    out = (char *)malloc((size_t)utf8_needed + 1u);
    if (!out) {
      free(raw);
      set_reason(reason, reason_cap, "command_line_buffer_unavailable");
      return 0;
    }
  }
  written = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value->Buffer,
                                (int)chars, out, utf8_needed, NULL, NULL);
  free(raw);
  if (written != utf8_needed) {
    out[0] = '\0';
    if (allocated) free(out);
    set_reason(reason, reason_cap, "command_line_encoding_failed");
    return 0;
  }
  out[written] = '\0';
  if (allocated) *allocated = out;
  set_reason(reason, reason_cap, "ok");
  return 1;
}

int edr_process_command_line_query_live(void *handle, char *out, size_t cap,
                                        char *reason, size_t reason_cap) {
  return query_command_line(handle, out, cap, NULL, reason, reason_cap);
}

char *edr_process_command_line_query_alloc(void *handle, char *reason, size_t cap) {
  char *result = NULL;
  (void)query_command_line(handle, NULL, 0u, &result, reason, cap);
  return result;
}

int edr_process_generation_validate_live(void *native_process_handle,
                                         uint32_t expected_pid,
                                         uint64_t expected_process_start_key,
                                         uint64_t *out_creation_filetime_100ns,
                                         char *reason, size_t reason_cap) {
  EdrLiveProcessGeneration observed;
  if (out_creation_filetime_100ns) *out_creation_filetime_100ns = 0u;
  if (!expected_pid || !expected_process_start_key ||
      !edr_process_generation_query_live(native_process_handle, &observed, reason, reason_cap)) {
    return 0;
  }
  if (observed.pid != expected_pid) {
    set_reason(reason, reason_cap, "telemetry_pid_mismatch");
    return 0;
  }
  if (observed.process_start_key != expected_process_start_key) {
    set_reason(reason, reason_cap, "process_start_key_mismatch");
    return 0;
  }
  if (out_creation_filetime_100ns) {
    *out_creation_filetime_100ns = observed.creation_filetime_100ns;
  }
  set_reason(reason, reason_cap, "ok");
  return 1;
}

int edr_process_generation_prove_event_on_handle(void *native_process_handle,
    uint64_t expected_creation_filetime_100ns, uint64_t event_unix_ns) {
  HANDLE handle = (HANDLE)native_process_handle;
  if (!handle ||
      !edr_process_generation_contains_event(expected_creation_filetime_100ns, event_unix_ns)) return 0;

  FILETIME before_wait, created, exited, kernel, user;
  GetSystemTimePreciseAsFileTime(&before_wait);
  const DWORD state = WaitForSingleObject(handle, 0u);
  if ((state != WAIT_TIMEOUT && state != WAIT_OBJECT_0) ||
      !GetProcessTimes(handle, &created, &exited, &kernel, &user)) return 0;

  const uint64_t birth = ((uint64_t)created.dwHighDateTime << 32u) | created.dwLowDateTime;
  /* GetProcessTimes defines the exit timestamp for a signaled process only.
   * A timeout instead proves the earlier clock sample was within its life. */
  const FILETIME upper = state == WAIT_OBJECT_0 ? exited : before_wait;
  const uint64_t end = ((uint64_t)upper.dwHighDateTime << 32u) | upper.dwLowDateTime;
  const uint64_t epoch = UINT64_C(116444736000000000);
  return birth == expected_creation_filetime_100ns && end > birth && end - epoch <= UINT64_MAX / 100u &&
      event_unix_ns > (birth - epoch) * 100u && event_unix_ns < (end - epoch) * 100u;
}

#else

int edr_process_parent_pid_query_live(void *native_process_handle,
                                      const EdrLiveProcessGeneration *expected,
                                      uint32_t *out_parent_pid,
                                      uint8_t *out_parent_state,
                                      char *reason, size_t reason_cap) {
  (void)native_process_handle;
  (void)expected;
  if (out_parent_pid) *out_parent_pid = 0u;
  if (out_parent_state) *out_parent_state = EDR_PARENT_PID_UNKNOWN;
  set_reason(reason, reason_cap, "live_parent_query_unavailable");
  return 0;
}


char *edr_process_command_line_query_alloc(void *handle, char *reason, size_t cap) {
  (void)handle;
  set_reason(reason, cap, "unsupported_platform");
  return NULL;
}

int edr_process_terminate_checked(uint32_t pid, uint64_t expected_creation_filetime,
                                  uint32_t timeout_ms, char *reason, size_t reason_cap) {
#if defined(__linux__)
  if (pid <= 1u || (pid_t)pid == getpid()) {
    set_reason(reason, reason_cap, "invalid_or_self_process_target");
    return 0;
  }
  if (!expected_creation_filetime) {
    set_reason(reason, reason_cap, "observed_process_identity_required");
    return 0;
  }
  char stat_path[64];
  snprintf(stat_path, sizeof(stat_path), "/proc/%u/stat", (unsigned)pid);
  FILE *sf = fopen(stat_path, "r");
  if (!sf) {
    set_reason(reason, reason_cap,
               (errno == ENOENT || errno == ESRCH) ? "process_already_gone" : "proc_stat_open_failed");
    return 0;
  }
  char sbuf[1024];
  size_t sgot = fread(sbuf, 1, sizeof(sbuf) - 1u, sf);
  fclose(sf);
  if (sgot == 0u) {
    set_reason(reason, reason_cap, "proc_stat_read_failed");
    return 0;
  }
  sbuf[sgot] = '\0';
  const char *lp = strchr(sbuf, '(');
  const char *rp = strrchr(sbuf, ')');
  if (!lp || !rp || rp <= lp || rp[1] != ' ') {
    set_reason(reason, reason_cap, "proc_stat_parse_failed");
    return 0;
  }
  if (rp[2] == 'Z' || rp[2] == 'X') {
    set_reason(reason, reason_cap, "process_already_gone");
    return 0;
  }
  char comm[256] = {0};
  size_t clen = (size_t)(rp - lp - 1);
  if (clen >= sizeof(comm)) clen = sizeof(comm) - 1u;
  memcpy(comm, lp + 1, clen);
  comm[clen] = '\0';
  if (edr_linux_protected_process_name(comm)) {
    set_reason(reason, reason_cap, "protected_process_target");
    return 0;
  }
  char exe_link[64], live_exe[512];
  snprintf(exe_link, sizeof(exe_link), "/proc/%u/exe", (unsigned)pid);
  ssize_t elen = readlink(exe_link, live_exe, sizeof(live_exe) - 1u);
  if (elen > 0) {
    live_exe[elen] = '\0';
    const char *del = " (deleted)";
    size_t dlen = strlen(del);
    if ((size_t)elen > dlen && strcmp(live_exe + elen - dlen, del) == 0) {
      live_exe[elen - dlen] = '\0';
    }
    if (edr_linux_protected_process_name(live_exe)) {
      set_reason(reason, reason_cap, "protected_process_target");
      return 0;
    }
  }
  uint64_t live_ticks = 0u;
  unsigned field = 3u;
  char *save = NULL;
  for (char *tok = strtok_r((char *)rp + 2, " ", &save); tok && field <= 22u;
       tok = strtok_r(NULL, " ", &save), field++) {
    if (field == 22u) live_ticks = strtoull(tok, NULL, 10);
  }
  long clk_tck = sysconf(_SC_CLK_TCK);
  if (!live_ticks || clk_tck <= 0) {
    set_reason(reason, reason_cap, "proc_starttime_unavailable");
    return 0;
  }
  uint64_t btime_s = 0u;
  FILE *bf = fopen("/proc/stat", "r");
  if (bf) {
    char bline[256];
    while (fgets(bline, sizeof(bline), bf) != NULL) {
      if (strncmp(bline, "btime ", 6) == 0) {
        btime_s = strtoull(bline + 6, NULL, 10);
        break;
      }
    }
    fclose(bf);
  }
  uint64_t live_start_ns = (live_ticks / (uint64_t)clk_tck) * UINT64_C(1000000000) +
                           ((live_ticks % (uint64_t)clk_tck) * UINT64_C(1000000000)) / (uint64_t)clk_tck;
  uint64_t one_tick_ns = UINT64_C(1000000000) / (uint64_t)clk_tck;
  int gen_ok = 0;
  if (expected_creation_filetime >= UINT64_C(116444736000000000)) {
    if (btime_s > 0u) {
      uint64_t live_ft = (btime_s + UINT64_C(11644473600)) * UINT64_C(10000000) + live_start_ns / 100u;
      uint64_t diff = expected_creation_filetime > live_ft
                          ? expected_creation_filetime - live_ft
                          : live_ft - expected_creation_filetime;
      if (diff <= UINT64_C(20000000)) gen_ok = 1;
    }
  } else if (expected_creation_filetime >= UINT64_C(1000000000)) {
    uint64_t diff = expected_creation_filetime > live_start_ns
                        ? expected_creation_filetime - live_start_ns
                        : live_start_ns - expected_creation_filetime;
    if (diff <= one_tick_ns) gen_ok = 1;
  } else {
    if (expected_creation_filetime == live_ticks) gen_ok = 1;
  }
  if (!gen_ok) {
    set_reason(reason, reason_cap, "process_generation_mismatch");
    return 0;
  }
  if (kill((pid_t)pid, SIGKILL) != 0) {
    set_reason(reason, reason_cap, errno == ESRCH ? "process_already_gone" : "kill_failed");
    return 0;
  }
  uint32_t wait_ms = timeout_ms;
  if (wait_ms < 50u) wait_ms = 50u;
  if (wait_ms > 10000u) wait_ms = 10000u;
  for (uint32_t elapsed = 0u; elapsed < wait_ms; elapsed += 5u) {
    if (kill((pid_t)pid, 0) == -1 && errno == ESRCH) {
      set_reason(reason, reason_cap, "process_exit_verified");
      return 1;
    }
    FILE *zf = fopen(stat_path, "r");
    if (!zf) {
      set_reason(reason, reason_cap, "process_exit_verified");
      return 1;
    }
    char zbuf[256];
    size_t zgot = fread(zbuf, 1, sizeof(zbuf) - 1u, zf);
    fclose(zf);
    zbuf[zgot] = '\0';
    const char *zrp = strrchr(zbuf, ')');
    if (zrp && zrp[1] == ' ' && (zrp[2] == 'Z' || zrp[2] == 'X')) {
      set_reason(reason, reason_cap, "process_exit_verified");
      return 1;
    }
    usleep(5000);
  }
  set_reason(reason, reason_cap, "process_exit_timeout");
  return 0;
#else
  (void)pid; (void)expected_creation_filetime; (void)timeout_ms;
  /* No safe process-object binding is implemented by this Windows identity
   * module on other platforms. Never degrade a signed target to PID-only kill. */
  set_reason(reason, reason_cap, "verified_termination_unsupported_platform");
  return 0;
#endif
}

int edr_process_generation_query_live(void *native_process_handle,
                                      EdrLiveProcessGeneration *out,
                                      char *reason, size_t reason_cap) {
  (void)native_process_handle;
  if (out) memset(out, 0, sizeof(*out));
  set_reason(reason, reason_cap, "unsupported_platform");
  return 0;
}

int edr_process_generation_validate_live(void *native_process_handle,
                                         uint32_t expected_pid,
                                         uint64_t expected_process_start_key,
                                         uint64_t *out_creation_filetime_100ns,
                                         char *reason, size_t reason_cap) {
  (void)native_process_handle;
  (void)expected_pid;
  (void)expected_process_start_key;
  if (out_creation_filetime_100ns) *out_creation_filetime_100ns = 0u;
  set_reason(reason, reason_cap, "unsupported_platform");
  return 0;
}

int edr_process_command_line_query_live(void *native_process_handle,
                                        char *out, size_t out_cap,
                                        char *reason, size_t reason_cap) {
  (void)native_process_handle;
  if (out && out_cap > 0u) out[0] = '\0';
  set_reason(reason, reason_cap, "unsupported_platform");
  return 0;
}

#endif
