#include "edr/etw_guids_win.h"
#include "edr/etw_tdh_win.h"
#include "edr/behavior_from_slot.h"

#include <tdh.h>
#include <assert.h>
#include <limits.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

/* Only the OS property lookup is replaced. UTF-16 conversion, production
 * payload building and delayed behavior normalization run unchanged. */
typedef struct { PCWSTR name; const void *data; ULONG bytes; } Property;
static Property s_properties[16];
static size_t s_count;
static PEVENT_RECORD s_record;

void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { (void)record; }

static Property *find_property(PCWSTR name) {
  for (size_t i = 0; i < s_count; ++i)
    if (wcscmp(name, s_properties[i].name) == 0) return &s_properties[i];
  return NULL;
}

static void add(PCWSTR name, const void *data, size_t bytes) {
  assert(s_count < sizeof(s_properties) / sizeof(s_properties[0]));
  assert(bytes <= ULONG_MAX);
  s_properties[s_count++] = (Property){name, data, (ULONG)bytes};
}

ULONG WINAPI edr_test_tdh_get_property_size(PEVENT_RECORD record, ULONG count,
    PTDH_CONTEXT context, ULONG property_count, PPROPERTY_DATA_DESCRIPTOR descriptors,
    PULONG size) {
  (void)count; (void)context;
  assert(record == s_record && property_count == 1u && descriptors && size);
  Property *p = find_property((PCWSTR)(ULONG_PTR)descriptors[0].PropertyName);
  if (!p) return ERROR_NOT_FOUND;
  *size = p->bytes;
  return ERROR_SUCCESS;
}

ULONG WINAPI edr_test_tdh_get_property(PEVENT_RECORD record, ULONG count,
    PTDH_CONTEXT context, ULONG property_count, PPROPERTY_DATA_DESCRIPTOR descriptors,
    ULONG bytes, PBYTE buffer) {
  (void)count; (void)context;
  assert(record == s_record && property_count == 1u && descriptors && buffer);
  Property *p = find_property((PCWSTR)(ULONG_PTR)descriptors[0].PropertyName);
  if (!p) return ERROR_NOT_FOUND;
  if (bytes < p->bytes) return ERROR_INSUFFICIENT_BUFFER;
  memcpy(buffer, p->data, p->bytes);
  return ERROR_SUCCESS;
}

static void test_payload(size_t command_chars, int duplicate_alias, WCHAR character,
                           int security_audit) {
  EVENT_RECORD event = {0};
  EdrEventSlot slot = {0};
  EdrBehaviorRecord record;
  WCHAR command[9001];
  const WCHAR image[] = L"C:\\Fixture\\child.exe";
  const WCHAR parent_image[] = L"C:\\Fixture\\parent.exe";
  const WCHAR cwd[] = L"C:\\Fixture";
  const uint32_t parent_pid = 4242u, actor_pid = 9001u, zero = 0u;
  const uint64_t key = 900u, creation = UINT64_C(134359259706010050);
  assert(command_chars < sizeof(command) / sizeof(command[0]));
  for (size_t i = 0u; i < command_chars; ++i) command[i] = character;
  command[command_chars] = L'\0';
  event.EventHeader.ProviderId = security_audit ? EDR_ETW_GUID_SECURITY_AUDIT
                                               : EDR_ETW_GUID_KERNEL_PROCESS;
  event.EventHeader.ProcessId = 4u; /* Logger is not the target process. */
  event.EventHeader.EventDescriptor.Id = security_audit ? 4688u : 1u;
  s_record = &event;
  s_count = 0u;
  add(security_audit ? L"CreatorProcessId" : L"ParentProcessId", &parent_pid, sizeof(parent_pid));
  add(security_audit ? L"NewProcessId" : L"ProcessId", &actor_pid, sizeof(actor_pid));
  if (duplicate_alias) {
    add(security_audit ? L"ParentProcessId" : L"ParentProcessID", &zero, sizeof(zero));
    add(security_audit ? L"ProcessId" : L"ProcessID", &zero, sizeof(zero));
  }
  add(L"ProcessStartKey", &key, sizeof(key));
  add(L"CreateTime", &creation, sizeof(creation));
  add(security_audit ? L"NewProcessName" : L"ImageFileName", image, sizeof(image));
  add(L"CommandLine", command, (command_chars + 1u) * sizeof(command[0]));
  add(L"ParentProcessName", parent_image, sizeof(parent_image));
  add(L"CurrentDirectory", cwd, sizeof(cwd));
  slot.type = EDR_EVENT_PROCESS_CREATE;
  slot.timestamp_ns = UINT64_C(1791454000000000000);
  slot.size = (uint32_t)edr_tdh_build_slot_payload(&event, security_audit ? "sec" : "kproc",
                                                   slot.data, sizeof(slot.data));
  assert(slot.size && slot.size <= sizeof(slot.data));
  edr_behavior_from_slot(&slot, &record);
  printf("{\"provider\":\"%s\",\"command_chars\":%zu,\"unicode\":%d,\"duplicate_alias\":%d,"
         "\"payload_bytes\":%u,\"pid\":%u,\"ppid\":%u,\"start_key\":%llu,"
         "\"command_bytes\":%zu,\"source_completeness\":\"%s\",\"truncated_fields\":\"%s\"}\n",
         security_audit ? "sec" : "kproc", command_chars, character != L'x', duplicate_alias, slot.size, record.pid,
         record.ppid, (unsigned long long)record.process_start_key, strlen(record.cmdline),
         record.source_completeness, record.source_truncated_fields);
  assert(record.pid == actor_pid && record.ppid == parent_pid);
  if (!security_audit)
    assert(record.process_start_key == key && record.process_creation_filetime_100ns == creation);
  else
    /* Security-Audit has no trusted target StartKey contract here. Identity
     * must not be invented from the logger's extended item or fixture text. */
    assert(record.process_start_key == 0u && record.process_creation_filetime_100ns == 0u);
  const char *parent = strstr((const char *)slot.data, "\nppid=");
  const char *actor = strstr((const char *)slot.data, "\nepid=");
  assert(parent && actor && !strstr(parent + 1, "\nppid=") && !strstr(actor + 1, "\nepid="));
  assert(strcmp(record.parent_path, "C:\\Fixture\\parent.exe") == 0);
  if (command_chars == 16u) {
    assert(strlen(record.cmdline) == command_chars && !record.source_truncated_fields[0]);
    const char *cmd = strstr((const char *)slot.data, "\ncmd=");
    assert(cmd && parent < cmd && actor < cmd);
  } else {
    assert(!record.cmdline[0]);
    assert(edr_behavior_source_field_truncated(&record, "source.cmdline"));
    assert(strcmp(record.source_completeness, "TRUNCATED") == 0);
    assert(!strstr((const char *)slot.data, "\ncmd="));
  }
  assert(edr_tdh_build_slot_payload(&event, security_audit ? "sec" : "kproc", slot.data, 32u) == 0u);
}

static void test_stop_target_fields(void) {
  const uint64_t epoch = UINT64_C(116444736000000000);
  for (int fault = 0; fault <= 15; ++fault) {
    EVENT_RECORD event = {0};
    EdrKernelProcessStop stop;
    const char *reason = NULL;
    uint32_t pid = fault == 14 ? 0u : 701u;
    uint64_t pid_wide = pid;
    uint64_t birth = fault == 5 ? 0u : UINT64_C(134364124853938854);
    uint64_t exit = fault == 6 ? 0u : birth + UINT64_C(20000000);
    uint64_t arbitrary_key = 999u;
    if (fault == 7) exit = birth - 1u;
    if (fault == 8) exit = UINT64_MAX;
    event.EventHeader.ProviderId = fault == 12 ? EDR_ETW_GUID_SECURITY_AUDIT
                                               : EDR_ETW_GUID_KERNEL_PROCESS;
    event.EventHeader.ProcessId = 4u;
    event.EventHeader.EventDescriptor.Id = 2u;
    event.EventHeader.EventDescriptor.Task = fault == 10 ? 3u : 2u;
    event.EventHeader.EventDescriptor.Opcode = fault == 11 ? 1u : 2u;
    event.EventHeader.EventDescriptor.Version = fault == 9 ? 3u : 2u;
    event.EventHeader.TimeStamp.QuadPart = (LONGLONG)(birth + 90000000u);
    s_record = &event;
    s_count = 0u;
    add(fault == 1 ? L"ProcessId" : L"ProcessID",
        fault == 2 ? (const void *)&pid_wide : (const void *)&pid,
        fault == 2 ? sizeof(pid_wide) : sizeof(pid));
    add(fault == 15 ? L"CreationTime" : L"CreateTime", &birth, fault == 3 ? 4u : sizeof(birth));
    add(fault == 13 ? L"Timestamp" : L"ExitTime", &exit, fault == 4 ? 4u : sizeof(exit));
    add(L"ProcessStartKey", &arbitrary_key, sizeof(arbitrary_key));
    add(L"UniqueProcessKey", &arbitrary_key, sizeof(arbitrary_key));
    add(L"ProcessSequenceNumber", &arbitrary_key, sizeof(arbitrary_key));
    memset(&stop, 0xa5, sizeof(stop));
    int accepted = edr_tdh_kernel_process_stop(&event, &stop, &reason);
    assert(reason && reason[0]);
    if (fault == 0) {
      assert(accepted && stop.pid == pid && stop.creation_filetime_100ns == birth);
      assert(stop.exit_time_ns == (exit - epoch) * 100u);
    } else {
      assert(!accepted && !stop.pid && !stop.creation_filetime_100ns && !stop.exit_time_ns);
    }
  }
  puts("typed Stop target fields: exact widths, missing/alias identities, bad times and descriptors rejected");
}

static void test_diagnostic_start_target(void) {
  const uint32_t pid = 741u;
  const uint64_t wide_pid = pid, birth = UINT64_C(134359259706010050), logger_key = 999u;
  const WCHAR image[] = L"\\Device\\Volume\\Fixture\\truth.exe";
  int64_t errors, successes, missing, errors_after, successes_after, missing_after;
  edr_tdh_win_get_property_stats_ext(&errors, &successes, &missing);
  for (unsigned fault = 0; fault <= 8u; ++fault) {
    EVENT_RECORD event = {0}; EdrSensorInterestEvent target;
    event.EventHeader.ProviderId = fault == 1u ? EDR_ETW_GUID_SECURITY_AUDIT : EDR_ETW_GUID_KERNEL_PROCESS;
    event.EventHeader.ProcessId = 4u;
    event.EventHeader.EventDescriptor.Id = fault == 2u ? 2u : 1u;
    event.EventHeader.EventDescriptor.Opcode = fault == 3u ? 2u : 1u;
    event.EventHeader.EventDescriptor.Version = fault == 4u ? 5u : 4u;
    s_record = &event; s_count = 0u;
    if (fault != 5u) {
      if (fault == 6u) add(L"ProcessID", &wide_pid, sizeof(wide_pid));
      else add(L"ProcessID", &pid, sizeof(pid));
    }
    add(L"CreateTime", &birth, fault == 7u ? 4u : sizeof(birth));
    add(L"ProcessStartKey", &logger_key, sizeof(logger_key));
    if (fault != 8u) add(L"ImageName", image, sizeof(image));
    int ok = edr_tdh_diagnostic_process_start(&event, &target);
    assert(!!ok == (fault == 0u));
    if (ok) {
      assert(target.type == EDR_EVENT_PROCESS_CREATE && target.pid == pid);
      assert(target.process_creation_filetime_100ns == birth && !target.process_start_key);
      assert(!strcmp(target.process_name, "truth.exe"));
    }
  }
  /* Extra diagnostic lookups are not part of product TDH health. */
  edr_tdh_win_get_property_stats_ext(&errors_after, &successes_after, &missing_after);
  assert(errors == errors_after && successes == successes_after && missing == missing_after);
}

int main(void) {
  test_diagnostic_start_target();
  test_stop_target_fields();
  for (int security_audit = 0; security_audit <= 1; ++security_audit) {
    test_payload(16u, 0, L'x', security_audit);
    test_payload(4050u, 0, L'x', security_audit);
    test_payload(5000u, 0, L'x', security_audit);
    test_payload(16u, 1, L'x', security_audit);
    test_payload(9000u, 0, L'x', security_audit);
    test_payload(4050u, 0, L'\x4e2d', security_audit);
  }
  return 0;
}
