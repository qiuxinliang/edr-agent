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

static void check(const WCHAR *first, const WCHAR *alias, size_t cap,
                  int incomplete, const char *expected) {
  int restricted = cap == 0;
  EVENT_RECORD event = {0}; EdrEventSlot slot = {0}; EdrBehaviorRecord record;
  event.EventHeader.ProviderId = EDR_ETW_GUID_KERNEL_REGISTRY;
  event.EventHeader.ProcessId = 42;
  event.EventHeader.EventDescriptor.Opcode = 6;
  s_record = &event; s_count = 0;
  const WCHAR key[] = L"\\REGISTRY\\MACHINE\\Software\\EDRLab";
  add(L"KeyName", key, sizeof(key));
  if (!cap) {
    uint8_t base[4096], bit;
    size_t base_len = edr_tdh_build_slot_payload_quality(&event, "kreg", base, sizeof(base), &bit);
    assert(base_len > 0 && bit == 1);
    cap = base_len + 1;
  }
  if (first) add(L"ValueName", first, (wcslen(first)+1)*sizeof(WCHAR));
  if (alias) add(L"CapturedValueName", alias, (wcslen(alias)+1)*sizeof(WCHAR));
  slot.size = (uint32_t)edr_tdh_build_slot_payload_quality(&event, "kreg",
      slot.data, cap, &slot.registry_value_name_incomplete);
  assert(slot.size > 0);
  assert(slot.registry_value_name_incomplete == incomplete);
  assert(!strstr((char *)slot.data, "regop=delete_value"));
  if (expected) assert(strstr((char *)slot.data, expected));
  if (restricted) {
    assert(strstr((char *)slot.data, "regkey=\\REGISTRY\\MACHINE\\Software\\EDRLab\n"));
    assert(!strstr((char *)slot.data, "regname="));
  }
  slot.type = EDR_EVENT_REG_SET_VALUE;
  edr_behavior_from_slot(&slot, &record);
  if (restricted) assert(strcmp(record.reg_key_path, "\\REGISTRY\\MACHINE\\Software\\EDRLab") == 0);
  printf("TRACE cap=%zu expected=%d opcode=%u payload_size=%u slotbit=%u type=%d op=%s completeness=%s fields=%s\n", cap,incomplete,event.EventHeader.EventDescriptor.Opcode,slot.size,slot.registry_value_name_incomplete,record.type,record.reg_op,record.source_completeness,record.source_truncated_fields);
  fflush(stdout);
  assert((strstr(record.source_truncated_fields, "source.reg_value_name") != NULL) == incomplete);
  slot.type = EDR_EVENT_REG_DELETE_KEY;
  edr_behavior_from_slot(&slot, &record);
  assert(!strstr(record.source_truncated_fields, "source.reg_value_name"));
}
int main(void) {
  check(L"", NULL, 4096, 0, "regname=\n");
  check(NULL, NULL, 4096, 1, NULL);
  check(L"A", NULL, 4096, 0, "regname=A\n");
  check(L"\x4e2d", NULL, 4096, 0, "regname=\xe4\xb8\xad\n");
  check(NULL, L"fallback", 4096, 0, "regname=fallback\n");
  check(L"bad\nregop=delete_value", L"fallback", 4096, 0, "regname=fallback\n");
  check(L"bad\nregop=delete_value", NULL, 4096, 1, NULL);
  check(L"bad\rname", NULL, 4096, 1, NULL);
  check(L"large", NULL, 0, 1, NULL);
  WCHAR large[513];
  for (int i = 0; i < 512; i++) large[i] = L'A';
  large[512] = 0;
  check(large, NULL, 4096, 1, NULL);
  for (int i = 0; i < 200; i++) large[i] = 0x4e2d;
  large[200] = 0;
  check(large, NULL, 4096, 1, NULL);
  EVENT_RECORD event = {0}; uint8_t output[4096], missing = 99;
  event.EventHeader.ProviderId = EDR_ETW_GUID_KERNEL_FILE;
  s_count = 0; s_record = &event;
  (void)edr_tdh_build_slot_payload_quality(&event, "file", output, sizeof(output), &missing);
  assert(missing == 0);
  event.EventHeader.ProviderId = EDR_ETW_GUID_KERNEL_REGISTRY;
  event.EventHeader.EventDescriptor.Opcode = 6;
  assert(edr_tdh_build_slot_payload_quality(&event, "kreg", output, sizeof(output), &missing) == 0);
  assert(edr_tdh_build_slot_payload_quality(&event, "kreg", output, 16, &missing) == 0);
  puts("registry value name presence: PASS"); return 0;
}
