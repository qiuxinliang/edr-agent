/**
 * TDH：TdhGetPropertySize / TdhGetProperty 提取字段并格式化为 UTF-8（§3.1.3）。
 */

#if !defined(_WIN32)
#error etw_tdh_win.c is Windows-only
#endif

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include <evntcons.h>
#include <tdh.h>

#include "edr/etw_guids_win.h"
#include "edr/etw_tdh_win.h"
#include "edr/script_preview.h"
#include "edr/sha256.h"

#include <stddef.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

#if defined(EDR_TDH_TESTING)
ULONG WINAPI edr_test_tdh_get_property_size(
    PEVENT_RECORD rec, ULONG context_count, PTDH_CONTEXT context,
    ULONG property_count, PPROPERTY_DATA_DESCRIPTOR properties,
    PULONG property_size);
ULONG WINAPI edr_test_tdh_get_property(
    PEVENT_RECORD rec, ULONG context_count, PTDH_CONTEXT context,
    ULONG property_count, PPROPERTY_DATA_DESCRIPTOR properties,
    ULONG buffer_size, PBYTE buffer);
#define EDR_TDH_GET_PROPERTY_SIZE edr_test_tdh_get_property_size
#define EDR_TDH_GET_PROPERTY edr_test_tdh_get_property
#else
#define EDR_TDH_GET_PROPERTY_SIZE TdhGetPropertySize
#define EDR_TDH_GET_PROPERTY TdhGetProperty
#endif

/* Kept at the TDH boundary so the observability path can distinguish an
 * expected missing property from a failed TDH call without inspecting event
 * payloads a second time. */
static volatile LONG64 s_tdh_property_api_errors;
static volatile LONG64 s_tdh_property_lines_ok;
static volatile LONG64 s_tdh_property_not_found;

static void edr_tdh_note_property_status(ULONG status) {
  if (status == ERROR_SUCCESS) {
    (void)InterlockedIncrement64(&s_tdh_property_lines_ok);
  } else if (status == ERROR_NOT_FOUND) {
    (void)InterlockedIncrement64(&s_tdh_property_not_found);
  } else {
    (void)InterlockedIncrement64(&s_tdh_property_api_errors);
  }
}

void edr_tdh_win_get_property_stats(int64_t *out_tdh_api_err, int64_t *out_tdh_line_ok) {
  if (out_tdh_api_err) {
    *out_tdh_api_err = (int64_t)InterlockedCompareExchange64(&s_tdh_property_api_errors, 0, 0);
  }
  if (out_tdh_line_ok) {
    *out_tdh_line_ok = (int64_t)InterlockedCompareExchange64(&s_tdh_property_lines_ok, 0, 0);
  }
}

void edr_tdh_win_get_property_stats_ext(int64_t *out_api_err, int64_t *out_line_ok,
                                        int64_t *out_prop_not_found) {
  edr_tdh_win_get_property_stats(out_api_err, out_line_ok);
  if (out_prop_not_found) {
    *out_prop_not_found = (int64_t)InterlockedCompareExchange64(&s_tdh_property_not_found, 0, 0);
  }
}

static size_t append_utf8(char *base, size_t cap, size_t *off, const char *fmt, ...) {
  if (*off >= cap) {
    return 0;
  }
  va_list ap;
  va_start(ap, fmt);
  int n = vsnprintf(base + *off, cap - *off, fmt, ap);
  va_end(ap);
  if (n < 0 || (size_t)n >= cap - *off) {
    *off = cap - 1;
    base[cap - 1] = '\0';
    return 0;
  }
  *off += (size_t)n;
  return (size_t)n;
}

static int utf8_looks_text(const char *s) {
  if (!s || !s[0]) {
    return 0;
  }
  size_t printable = 0;
  for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
    if (*p < 0x20u && *p != '\t') {
      return 0;
    }
    if (*p >= 0x20u && *p != 0x7fu) {
      printable++;
    }
  }
  return printable >= 2u ? 1 : 0;
}

static ULONG edr_prop_utf8(PEVENT_RECORD rec, PCWSTR prop_name, char *out,
                           size_t out_cap) {
  if (!rec || !prop_name || !out || out_cap == 0) {
    return ERROR_INVALID_PARAMETER;
  }
  PROPERTY_DATA_DESCRIPTOR pdd;
  memset(&pdd, 0, sizeof(pdd));
  pdd.PropertyName = (ULONGLONG)(ULONG_PTR)prop_name;
  pdd.ArrayIndex = ULONG_MAX;

  ULONG cb = 0;
  ULONG st = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &pdd, &cb);
  if (st != ERROR_SUCCESS || cb == 0 || cb > 65536) {
    ULONG result = st != ERROR_SUCCESS ? st
                                      : (cb > 65536 ? ERROR_INSUFFICIENT_BUFFER : ERROR_NOT_FOUND);
    edr_tdh_note_property_status(result);
    return result;
  }

  BYTE stack_tmp[4096];
  BYTE *tmp = stack_tmp;
  int heap_tmp = 0;
  if (cb > sizeof(stack_tmp)) {
    tmp = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, cb);
    if (!tmp) {
      return ERROR_NOT_ENOUGH_MEMORY;
    }
    heap_tmp = 1;
  } else {
    memset(stack_tmp, 0, cb);
  }

  st = EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &pdd, cb, tmp);
  if (st != ERROR_SUCCESS) {
    edr_tdh_note_property_status(st);
    if (heap_tmp) {
      HeapFree(GetProcessHeap(), 0, tmp);
    }
    return st;
  }

  if (cb == 4) {
    ULONG v = *(ULONG *)tmp;
    snprintf(out, out_cap, "%lu", (unsigned long)v);
    edr_tdh_note_property_status(ERROR_SUCCESS);
    if (heap_tmp) {
      HeapFree(GetProcessHeap(), 0, tmp);
    }
    return ERROR_SUCCESS;
  }

  if (cb >= 2 && (cb % 2u) == 0) {
    int nchars = (int)(cb / sizeof(WCHAR));
    int n = WideCharToMultiByte(CP_UTF8, 0, (LPCWSTR)tmp, nchars, out, (int)out_cap - 1,
                                NULL, NULL);
    if (n > 0) {
      out[n] = '\0';
      if (!utf8_looks_text(out)) {
        if (heap_tmp) {
          HeapFree(GetProcessHeap(), 0, tmp);
        }
        out[0] = '\0';
        edr_tdh_note_property_status(ERROR_NOT_FOUND);
        return ERROR_NOT_FOUND;
      }
      edr_tdh_note_property_status(ERROR_SUCCESS);
      if (heap_tmp) {
        HeapFree(GetProcessHeap(), 0, tmp);
      }
      return ERROR_SUCCESS;
    }
    if (GetLastError() == ERROR_INSUFFICIENT_BUFFER) {
      if (heap_tmp) HeapFree(GetProcessHeap(), 0, tmp);
      edr_tdh_note_property_status(ERROR_INSUFFICIENT_BUFFER);
      return ERROR_INSUFFICIENT_BUFFER;
    }
  }

  if (heap_tmp) {
    HeapFree(GetProcessHeap(), 0, tmp);
  }
  edr_tdh_note_property_status(ERROR_NOT_FOUND);
  return ERROR_NOT_FOUND;
}

static int edr_kernel_network_port_property(PEVENT_RECORD rec,
                                            PCWSTR prop_name) {
  return rec && prop_name &&
         memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_NETWORK,
                sizeof(GUID)) == 0 &&
         (wcscmp(prop_name, L"dport") == 0 ||
          wcscmp(prop_name, L"sport") == 0);
}

/* Microsoft-Windows-Kernel-Network declares dport/sport as UInt16/Port.
 * TdhGetProperty returns the two payload bytes, which remain in network byte
 * order.  Decode that provider contract at the TDH boundary; other providers
 * may expose host-order integers or text and must retain the generic path. */
static ULONG edr_network_prop_utf8(PEVENT_RECORD rec, PCWSTR prop_name,
                                   char *out, size_t out_cap) {
  PROPERTY_DATA_DESCRIPTOR pdd;
  BYTE raw[sizeof(uint16_t)];
  ULONG cb = 0u;
  ULONG st;
  uint16_t port;
  if (!edr_kernel_network_port_property(rec, prop_name)) {
    return edr_prop_utf8(rec, prop_name, out, out_cap);
  }
  if (!out || out_cap == 0u) {
    return ERROR_INVALID_PARAMETER;
  }
  out[0] = '\0';
  memset(&pdd, 0, sizeof(pdd));
  pdd.PropertyName = (ULONGLONG)(ULONG_PTR)prop_name;
  pdd.ArrayIndex = ULONG_MAX;
  st = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &pdd, &cb);
  if (st != ERROR_SUCCESS || cb != sizeof(raw)) {
    st = st != ERROR_SUCCESS ? st : ERROR_NOT_FOUND;
    edr_tdh_note_property_status(st);
    return st;
  }
  st = EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &pdd, cb, raw);
  if (st != ERROR_SUCCESS) {
    edr_tdh_note_property_status(st);
    return st;
  }
  port = (uint16_t)(((uint16_t)raw[0] << 8u) | (uint16_t)raw[1]);
  snprintf(out, out_cap, "%u", (unsigned)port);
  edr_tdh_note_property_status(ERROR_SUCCESS);
  return ERROR_SUCCESS;
}

/* Typed extraction is intentionally separate from the UTF-8 helper: a
 * two-character string also occupies eight bytes, so generic size-based
 * conversion would corrupt normal ETW text fields. */
static ULONG edr_prop_u64(PEVENT_RECORD rec, PCWSTR prop_name, uint64_t *out) {
  PROPERTY_DATA_DESCRIPTOR pdd;
  BYTE raw[sizeof(uint64_t)];
  uint64_t value = 0u;
  ULONG cb = 0u;
  ULONG st;
  if (out) *out = 0u;
  if (!rec || !prop_name || !out) return ERROR_INVALID_PARAMETER;
  memset(&pdd, 0, sizeof(pdd));
  pdd.PropertyName = (ULONGLONG)(ULONG_PTR)prop_name;
  pdd.ArrayIndex = ULONG_MAX;
  st = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &pdd, &cb);
  /* FileKey is a win:Pointer, so it is four bytes on 32-bit ETW consumers
   * and eight bytes on x64/ARM64.  Accept only those exact typed widths. */
  if (st != ERROR_SUCCESS || (cb != sizeof(uint32_t) && cb != sizeof(uint64_t))) {
    st = st != ERROR_SUCCESS ? st : ERROR_NOT_FOUND;
    edr_tdh_note_property_status(st);
    return st;
  }
  memset(raw, 0, sizeof(raw));
  st = EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &pdd, cb, raw);
  if (st == ERROR_SUCCESS) {
    if (cb == sizeof(uint32_t)) {
      uint32_t value32 = 0u;
      memcpy(&value32, raw, sizeof(value32));
      value = value32;
    } else {
      memcpy(&value, raw, sizeof(value));
    }
  }
  if (st != ERROR_SUCCESS || value == 0u) {
    st = st != ERROR_SUCCESS ? st : ERROR_NOT_FOUND;
    edr_tdh_note_property_status(st);
    return st;
  }
  *out = (uint64_t)value;
  edr_tdh_note_property_status(ERROR_SUCCESS);
  return ERROR_SUCCESS;
}

#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
#if defined(EDR_TDH_WRITE_SCHEMA_TESTING)
ULONG WINAPI edr_test_tdh_get_write_event_information(
    PEVENT_RECORD record, ULONG context_count, PTDH_CONTEXT context,
    PTRACE_EVENT_INFO info, PULONG info_size);
#define EDR_TDH_GET_WRITE_EVENT_INFORMATION edr_test_tdh_get_write_event_information
#else
#define EDR_TDH_GET_WRITE_EVENT_INFORMATION TdhGetEventInformation
#endif

/* Manifest input codes and tag flag, also supported by older MinGW headers
 * that declare the TDH structures without these Windows SDK enum names. */
enum {
  EDR_TDH_WRITE_UINT32 = 8,
  EDR_TDH_WRITE_UINT64 = 10,
  EDR_TDH_WRITE_PROPERTY_HAS_TAGS = 0x40,
  EDR_TDH_WRITE_SCHEMA_MAX_BYTES = 64 * 1024
};

typedef struct {
  PCWSTR name;
  USHORT input_type;
  ULONG width;
  void *value;
} EdrTdhWriteScalar;

static int edr_tdh_write_schema_valid(PEVENT_RECORD rec, const TRACE_EVENT_INFO *info,
                                      ULONG bytes, const EdrTdhWriteScalar *fields, unsigned count) {
  const size_t prefix = offsetof(TRACE_EVENT_INFO, EventPropertyInfoArray);
  if (bytes < prefix || info->DecodingSource != DecodingSourceXMLFile ||
      memcmp(&info->ProviderGuid, &rec->EventHeader.ProviderId, sizeof(GUID)) ||
      info->EventDescriptor.Id != rec->EventHeader.EventDescriptor.Id ||
      info->EventDescriptor.Version != rec->EventHeader.EventDescriptor.Version ||
      info->EventDescriptor.Task != rec->EventHeader.EventDescriptor.Task ||
      info->EventDescriptor.Opcode != rec->EventHeader.EventDescriptor.Opcode ||
      info->PropertyCount > (bytes - prefix) / sizeof(EVENT_PROPERTY_INFO) ||
      info->TopLevelPropertyCount > info->PropertyCount) return 0;
  const size_t names_start = prefix + (size_t)info->PropertyCount * sizeof(EVENT_PROPERTY_INFO);
  unsigned seen = 0;
  for (ULONG i = 0; i < info->TopLevelPropertyCount; ++i) {
    const EVENT_PROPERTY_INFO *property = &info->EventPropertyInfoArray[i];
    const ULONG offset = property->NameOffset;
    if (offset < names_start || offset >= bytes || offset % sizeof(WCHAR)) return 0;
    const WCHAR *name = (const WCHAR *)((const BYTE *)info + offset);
    const size_t units = (bytes - offset) / sizeof(WCHAR);
    for (unsigned j = 0; j < count; ++j) {
      const size_t length = wcslen(fields[j].name);
      if (units <= length || name[length] || wmemcmp(name, fields[j].name, length)) continue;
      /* An explicit one-element array still has an array flag. Only display
       * tags can accompany a native scalar here. */
      if ((seen & (1u << j)) || ((unsigned)property->Flags & ~EDR_TDH_WRITE_PROPERTY_HAS_TAGS) ||
          property->count != 1u || property->nonStructType.InType != fields[j].input_type ||
          (property->length && property->length != fields[j].width)) return 0;
      seen |= 1u << j;
    }
  }
  return seen == (1u << count) - 1u;
}

static int edr_tdh_write_manifest_matches(PEVENT_RECORD rec, const EdrTdhWriteScalar *fields, unsigned count) {
  union {
    TRACE_EVENT_INFO alignment;
    BYTE bytes[4096];
  } stack = {0};
  ULONG capacity = sizeof(stack.bytes);
  ULONG size = capacity;
  TRACE_EVENT_INFO *info = (TRACE_EVENT_INFO *)stack.bytes;
  ULONG status = EDR_TDH_GET_WRITE_EVENT_INFORMATION(rec, 0, NULL, info, &size);
  if (status == ERROR_INSUFFICIENT_BUFFER && size > capacity && size <= EDR_TDH_WRITE_SCHEMA_MAX_BYTES) {
    capacity = size;
    info = calloc(1, size);
    if (!info) return 0;
    status = EDR_TDH_GET_WRITE_EVENT_INFORMATION(rec, 0, NULL, info, &size);
  }
  const int matched = status == ERROR_SUCCESS && size <= capacity &&
      edr_tdh_write_schema_valid(rec, info, size, fields, count);
  if (info != (TRACE_EVENT_INFO *)stack.bytes) free(info);
  return matched;
}

static int edr_tdh_read_write_scalar(PEVENT_RECORD rec, PCWSTR property, void *value, ULONG width) {
  PROPERTY_DATA_DESCRIPTOR descriptor = {0};
  descriptor.PropertyName = (ULONGLONG)(ULONG_PTR)property;
  descriptor.ArrayIndex = ULONG_MAX;
  ULONG bytes = 0;
  return EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &descriptor, &bytes) == ERROR_SUCCESS &&
      bytes == width &&
      EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &descriptor, bytes, (PBYTE)value) == ERROR_SUCCESS;
}

int edr_tdh_kernel_file_extract_write_request(PEVENT_RECORD rec, EdrFileWriteRequest *out) {
  if (!out) return 0;
  *out = (EdrFileWriteRequest){0};
  if (!rec || memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID))) return 0;
  const EVENT_DESCRIPTOR *d = &rec->EventHeader.EventDescriptor;
  if (d->Id != 16u || d->Task != 16u || d->Opcode || d->Version > 1u ||
      (d->Keyword & 0x220u) != 0x220u) return 0;
  EdrFileWriteRequest request = {0};
  const EdrTdhWriteScalar fields[] = {
      {L"ByteOffset", EDR_TDH_WRITE_UINT64, sizeof(request.provider_byte_offset), &request.provider_byte_offset},
      {L"IOSize", EDR_TDH_WRITE_UINT32, sizeof(request.requested_bytes), &request.requested_bytes},
      {L"IOFlags", EDR_TDH_WRITE_UINT32, sizeof(request.io_flags), &request.io_flags},
  };
  const unsigned count = sizeof(fields) / sizeof(fields[0]);
  if (!edr_tdh_write_manifest_matches(rec, fields, count)) return 0;
  for (unsigned i = 0; i < count; ++i)
    if (!edr_tdh_read_write_scalar(rec, fields[i].name, fields[i].value, fields[i].width)) return 0;
  request.event_version = d->Version;
  request.observed = 1;
  *out = request;
  return 1;
}
#endif

int edr_tdh_kernel_file_extract_file_key(PEVENT_RECORD rec, uint64_t *out_file_key) {
  return edr_prop_u64(rec, L"FileKey", out_file_key) == ERROR_SUCCESS;
}

int edr_tdh_kernel_file_extract_file_object(PEVENT_RECORD rec, uint64_t *out_file_object) {
  return edr_prop_u64(rec, L"FileObject", out_file_object) == ERROR_SUCCESS;
}

int edr_tdh_kernel_file_extract_mutation_path(PEVENT_RECORD rec,
                                              char *path_out, size_t path_cap) {
  if (!rec || !path_out || !path_cap) return 0;
  path_out[0] = '\0';
  const EVENT_DESCRIPTOR *d = &rec->EventHeader.EventDescriptor;
  if (memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) ||
      d->Task != d->Id || d->Opcode != 0u || d->Version > 1u ||
      !((d->Id == 26u && (d->Keyword & 0x400u)) ||
        (d->Id == 27u && (d->Keyword & 0x800u)))) return 0;
  return edr_prop_utf8(rec, L"FilePath", path_out, path_cap) == ERROR_SUCCESS &&
         path_out[0] != '\0';
}

int edr_tdh_kernel_file_extract_create_binding(PEVENT_RECORD rec, uint64_t *out_file_object,
                                               char *path_out, size_t path_cap) {
  if (out_file_object) *out_file_object = 0u;
  if (!rec || !out_file_object || !path_out || path_cap == 0u) return 0;
  path_out[0] = '\0';
  return edr_tdh_kernel_file_extract_file_object(rec, out_file_object) &&
         edr_prop_utf8(rec, L"FileName", path_out, path_cap) == ERROR_SUCCESS &&
         path_out[0] != '\0';
}

int edr_tdh_kernel_file_extract_name_binding(PEVENT_RECORD rec, uint64_t *out_file_key,
                                             char *path_out, size_t path_cap) {
  if (out_file_key) *out_file_key = 0u;
  if (!rec || !out_file_key || !path_out || path_cap == 0u) return 0;
  path_out[0] = '\0';
  return edr_tdh_kernel_file_extract_file_key(rec, out_file_key) &&
         edr_prop_utf8(rec, L"FileName", path_out, path_cap) == ERROR_SUCCESS &&
         path_out[0] != '\0';
}

typedef struct {
  PCWSTR name;
  const char *key;
} EdrPropTry;

/* An ETW1 field is a fact, not a preview: never write a partial line. Process
 * identity precedes text, and loss metadata has its own bounded reservation. */
static int edr_append_process_kv(char *out, size_t cap, size_t *off,
                                 const char *key, char *value) {
  size_t key_len = strlen(key), value_len = strlen(value);
  if (*off >= cap || key_len + value_len + 2u >= cap - *off) return 0;
  for (size_t i = 0u; i < value_len; ++i)
    if (value[i] == '\r' || value[i] == '\n') value[i] = ' ';
  return append_utf8(out, cap, off, "%s=%s\n", key, value) != 0u;
}

/* Registry string properties have a text schema; byte count is not a type.
 * In particular UTF16 "A\\0" is four bytes, not integer 65. */
static ULONG edr_registry_text_decode(PEVENT_RECORD rec, PCWSTR name, char *out, size_t cap) {
  PROPERTY_DATA_DESCRIPTOR d;
  WCHAR raw[2048]; ULONG bytes = 0, status;
  memset(&d, 0, sizeof(d)); d.PropertyName = (ULONGLONG)(ULONG_PTR)name;
  d.ArrayIndex = ULONG_MAX; out[0] = 0;
  status = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &d, &bytes);
  if (status != ERROR_SUCCESS) return status;
  if (bytes < 2 || bytes % 2 || bytes > sizeof(raw)) return ERROR_INVALID_DATA;
  status = EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &d, bytes, (PBYTE)raw);
  if (status != ERROR_SUCCESS) return status;
  const WCHAR *w = (const WCHAR *)raw;
  size_t count = bytes / 2u;
  if (w[count - 1] != 0) return ERROR_INVALID_DATA;
  for (size_t i = 0; i + 1 < count; ++i)
    if (!w[i] || w[i] == L'\r' || w[i] == L'\n') return ERROR_INVALID_DATA;
  if (count == 1) return ERROR_SUCCESS;
  int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, w,
      (int)count - 1, out, (int)cap - 1, NULL, NULL);
  if (!n) { out[0] = 0; return GetLastError(); }
  out[n] = 0; return ERROR_SUCCESS;
}

static ULONG edr_registry_text(PEVENT_RECORD rec, PCWSTR name, char *out, size_t cap) {
  ULONG status = edr_registry_text_decode(rec, name, out, cap);
  edr_tdh_note_property_status(status);
  return status;
}

static int edr_registry_missing(ULONG status) {
  return status == ERROR_NOT_FOUND;
}

static int edr_registry_set_payload(PEVENT_RECORD rec, char *out, size_t cap,
    size_t *off, uint8_t *observation) {
  /* Reserve complete loss metadata before writing any registry text. */
  if (*off >= cap || cap - *off <= 160u) return 0;
  size_t text_cap = cap - 160u;
  char a[512], b[512], key[1024];
  ULONG sa = edr_registry_text(rec, L"ValueName", a, sizeof(a));
  ULONG sb = edr_registry_text(rec, L"CapturedValueName", b, sizeof(b));
  uint8_t state = EDR_REG_NAME_UNKNOWN;
  const char *value = NULL;
  if (sa == ERROR_SUCCESS && sb == ERROR_SUCCESS && strcmp(a,b))
    state = EDR_REG_NAME_CONFLICT;
  else if ((!edr_registry_missing(sa) && sa != ERROR_SUCCESS) ||
           (!edr_registry_missing(sb) && sb != ERROR_SUCCESS)) state = EDR_REG_NAME_LOSS;
  else if (sa == ERROR_SUCCESS || sb == ERROR_SUCCESS) {
    value = sa == ERROR_SUCCESS ? a : b;
    state = value[0] ? EDR_REG_NAME_OBSERVED : EDR_REG_NAME_DEFAULT;
  }
  if (value && !edr_append_process_kv(out, text_cap, off, "regname", (char *)value))
    state = EDR_REG_NAME_LOSS;
  if (observation) *observation = state;
  int name_lost = state == EDR_REG_NAME_CONFLICT || state == EDR_REG_NAME_LOSS;
  int key_lost = 0;
  ULONG sk = edr_registry_text(rec, L"KeyName", key, sizeof(key));
  if (sk == ERROR_SUCCESS && key[0])
    key_lost = !edr_append_process_kv(out, text_cap, off, "regkey", key);
  else if (!edr_registry_missing(sk) && sk != ERROR_SUCCESS) key_lost = 1;
  ULONG sr = edr_registry_text(rec, L"RelativeName", key, sizeof(key));
  if (sr == ERROR_SUCCESS && key[0]) {
    if (!edr_append_process_kv(out, text_cap, off, "regpath", key)) key_lost = 1;
  } else if (!edr_registry_missing(sr) && sr != ERROR_SUCCESS) key_lost = 1;
  if (name_lost || key_lost) {
    if (!append_utf8(out, cap, off, "source_completeness=TRUNCATED\n")) return 0;
    if (!append_utf8(out, cap, off, "source_truncated_fields=%s%s%s\n",
        name_lost ? "source.reg_value_name" : "",
        name_lost && key_lost ? "," : "", key_lost ? "source.reg_key_path" : "")) return 0;
  }
  return 1;
}

static void edr_process_loss(char *lost, size_t cap, const char *field) {
  size_t used = strlen(lost), len = strlen(field);
  if (used + (used ? 1u : 0u) + len >= cap) {
    snprintf(lost, cap, "%s", "source.list_overflow");
    return;
  }
  if (used) lost[used++] = ',';
  memcpy(lost + used, field, len + 1u);
}

static int edr_append_process_alias(PEVENT_RECORD rec, const EdrPropTry *tries,
                                    size_t n, char *line, size_t line_cap,
                                    char *out, size_t cap, size_t *off,
                                    char *lost, size_t lost_cap,
                                    const char *field) {
  for (size_t i = 0u; i < n; ++i) {
    ULONG status = edr_prop_utf8(rec, tries[i].name, line, line_cap);
    if (status == ERROR_INSUFFICIENT_BUFFER) {
      edr_process_loss(lost, lost_cap, field);
      return 1;
    }
    if (status == ERROR_SUCCESS && line[0]) {
      /* The first available provider alias owns the canonical key. A later
       * zero/empty alias cannot overwrite its process relationship. */
      if (!edr_append_process_kv(out, cap, off, tries[i].key, line)) {
        edr_process_loss(lost, lost_cap, field);
        return 0;
      }
      return 1;
    }
  }
  return 1;
}

static void edr_append_process_text(PEVENT_RECORD rec, const EdrPropTry *tries,
                                     size_t n, char *line, size_t line_cap,
                                     char *out, size_t cap, size_t *off,
                                     char *lost, size_t lost_cap) {
  for (size_t i = 0u; i < n;) {
    size_t end = i + 1u;
    const char *key = tries[i].key;
    const char *field;
    while (end < n && strcmp(key, tries[end].key) == 0) ++end;
    if (strcmp(key, "img") == 0)
      field = "source.exe_path,source.process_name,source.image_path_raw";
    else if (strcmp(key, "cmd") == 0) field = "source.cmdline";
    else if (strcmp(key, "parent_img") == 0)
      field = "source.parent_path,source.parent_name";
    else if (strcmp(key, "parent_cmdline") == 0) field = "source.parent_cmdline";
    else if (strcmp(key, "cwd") == 0) field = "source.current_directory";
    else if (strcmp(key, "user") == 0) field = "source.username";
    else if (strcmp(key, "ip") == 0) field = "source.net_dst_ip";
    else field = "source.sensor_detail";
    (void)edr_append_process_alias(rec, tries + i, end - i, line, line_cap,
                                   out, cap, off, lost, lost_cap, field);
    i = end;
  }
}

static void edr_try_append_all(PEVENT_RECORD rec, const EdrPropTry *tries, size_t n,
                               char *line_buf, size_t line_cap, char *out, size_t out_cap,
                               size_t *off) {
  for (size_t i = 0; i < n; i++) {
    if (edr_prop_utf8(rec, tries[i].name, line_buf, line_cap) == ERROR_SUCCESS &&
        line_buf[0]) {
      append_utf8(out, out_cap, off, "%s=%s\n", tries[i].key, line_buf);
    }
  }
}

/* TDH 4104 is one UnicodeString fragment, not a reassembled XML record.
 * Keep an intact line when it fits. Only a preview receives a fragment
 * digest; it is never a complete-script ticket or an interpreter hash. */
static int edr_tdh_ps4104(PEVENT_RECORD rec, const EdrPropTry *props, size_t count,
                          char *line, size_t line_cap, char *out, size_t cap, size_t *off) {
  char lost[128] = {0};
  /* Reserve loss, fragment metadata, a 384-byte tail and a short preview. */
  if (*off >= cap || cap - *off <= 896u) return 0;
  for (size_t i = 0u; i < count;) {
    size_t end = i + 1u;
    const char *key = props[i].key;
    while (end < count && !strcmp(key, props[end].key)) ++end;
    if (strcmp(key, "script")) {
      const char *field = !strcmp(key, "epid") ? "source.pid" :
                          !strcmp(key, "path") ? "source.file_path" : "source.scriptblock_id";
      (void)edr_append_process_alias(rec, props + i, end - i, line, line_cap,
                                     out, cap - 896u, off, lost, sizeof(lost), field);
    }
    i = end;
  }

  PROPERTY_DATA_DESCRIPTOR d = {0};
  d.PropertyName = (ULONGLONG)(ULONG_PTR)L"ScriptBlockText";
  d.ArrayIndex = ULONG_MAX;
  ULONG cb = 0;
  ULONG status = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &d, &cb);
  WCHAR stack[2048], *raw = NULL;
  char *text = NULL;
  size_t bytes = 0u;
  int n = 0;
  if (status == ERROR_SUCCESS) {
    if (!cb || cb % sizeof(WCHAR)) status = ERROR_INVALID_DATA;
    else if (cb > 65536u) status = ERROR_INSUFFICIENT_BUFFER;
  }
  if (status == ERROR_SUCCESS) {
    /* At most three UTF-8 bytes per UTF-16 code unit, plus a terminator. */
    bytes = cb + 3u * (cb / sizeof(WCHAR)) + 1u;
    raw = bytes <= sizeof(stack) ? stack : (WCHAR *)HeapAlloc(GetProcessHeap(), 0, bytes);
    status = raw ? EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &d, cb, (PBYTE)raw)
                 : ERROR_NOT_ENOUGH_MEMORY;
  }
  if (status == ERROR_SUCCESS) {
    int units = (int)(cb / sizeof(WCHAR));
    if (!raw[units - 1]) --units;
    text = (char *)raw + cb;
    if (units) n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, raw, units,
                                        text, 3 * units, NULL, NULL);
    if (!n || memchr(text, 0, (size_t)n)) status = ERROR_INVALID_DATA;
    text[n] = 0;
  }
  edr_tdh_note_property_status(status);

  int ok = 1;
  size_t loss_bytes = lost[0] ? sizeof("source_completeness=TRUNCATED\nsource_truncated_fields=\n") - 1u + strlen(lost) : 0u;
  if (status == ERROR_SUCCESS && !strpbrk(text, "\r\n") &&
      (size_t)n + sizeof("script=\n") + loss_bytes <= cap - *off) {
    ok = edr_append_process_kv(out, cap, off, "script", text);
    n = 0;
  } else {
    edr_process_loss(lost, sizeof(lost), "source.script_snippet");
    if (status != ERROR_SUCCESS) n = 0;
  }
  if (lost[0]) {
    ok = ok && append_utf8(out, cap, off, "source_completeness=TRUNCATED\nsource_truncated_fields=%s\n", lost);
  }
  if (n) {
    char sha[65];
    EdrScriptPreviewStats stats;
    edr_script_preview_analyze(text, (size_t)n, &stats);
    ok = ok && append_utf8(out, cap, off, "original_length=%d\n", n);
    if (edr_sha256_hex((const uint8_t *)text, (size_t)n, sha) == 0)
      ok = ok && append_utf8(out, cap, off, "script_fragment_sha256=%s\n", sha);
    if (stats.ws_padding_suspected)
      ok = ok && append_utf8(out, cap, off, "script_ws_padding=1\nscript_ws_pct=%u\n", stats.ws_pct);
    /* The history command field retains only a prefix. Place the tail in
     * the existing metadata prefix as for the bounded XML preview. */
    if (ok && stats.collapsed_len > 1024u &&
        edr_script_tail_format(text, (size_t)n, line, 385u))
      ok = edr_append_process_kv(out, cap, off, "script_tail", line);
    size_t room = cap - *off - (sizeof("script=\n") - 1u);
    if (ok && edr_script_preview_format(text, (size_t)n, line, room < line_cap ? room : line_cap, NULL))
      ok = edr_append_process_kv(out, cap, off, "script", line);
    SecureZeroMemory(line, line_cap);
  }
  if (raw) {
    SecureZeroMemory(raw, bytes);
    if (raw != stack) HeapFree(GetProcessHeap(), 0, raw);
  }
  return ok;
}

static void edr_try_append_network_all(PEVENT_RECORD rec,
                                       const EdrPropTry *tries, size_t n,
                                       char *line_buf, size_t line_cap,
                                       char *out, size_t out_cap, size_t *off) {
  for (size_t i = 0; i < n; i++) {
    if (edr_network_prop_utf8(rec, tries[i].name, line_buf, line_cap) ==
            ERROR_SUCCESS &&
        line_buf[0]) {
      append_utf8(out, out_cap, off, "%s=%s\n", tries[i].key, line_buf);
    }
  }
}

static int edr_prop_first_utf8(PEVENT_RECORD rec, const PCWSTR *names, size_t n,
                               char *out, size_t out_cap) {
  if (!out || out_cap == 0u) {
    return 0;
  }
  out[0] = '\0';
  for (size_t i = 0; i < n; i++) {
    if (edr_prop_utf8(rec, names[i], out, out_cap) == ERROR_SUCCESS && out[0]) {
      return 1;
    }
  }
  return 0;
}

static int edr_prop_first_network_utf8(PEVENT_RECORD rec, const PCWSTR *names,
                                       size_t n, char *out, size_t out_cap) {
  if (!out || out_cap == 0u) {
    return 0;
  }
  out[0] = '\0';
  for (size_t i = 0; i < n; i++) {
    if (edr_network_prop_utf8(rec, names[i], out, out_cap) == ERROR_SUCCESS &&
        out[0]) {
      return 1;
    }
  }
  return 0;
}

static int edr_legacy_registry_key_utf8(PEVENT_RECORD rec, char *out, size_t out_cap) {
  size_t pointer_bytes;
  size_t key_offset;
  size_t wchar_count;
  const WCHAR *key_name;
  int n;
  if (!rec || !out || out_cap < 2u ||
      memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) != 0 ||
      !rec->UserData) {
    return 0;
  }
  out[0] = '\0';
  pointer_bytes = (rec->EventHeader.Flags & EVENT_HEADER_FLAG_32_BIT_HEADER) ? 4u : 8u;
  /* Registry_TypeGroup1: InitialTime(8), Status(4), Index(4), KeyHandle(pointer), KeyName(WCHAR[]). */
  key_offset = 16u + pointer_bytes;
  if ((size_t)rec->UserDataLength < key_offset + sizeof(WCHAR)) {
    return 0;
  }
  key_name = (const WCHAR *)((const BYTE *)rec->UserData + key_offset);
  wchar_count = ((size_t)rec->UserDataLength - key_offset) / sizeof(WCHAR);
  size_t len = 0u;
  while (len < wchar_count && key_name[len] != L'\0') {
    len++;
  }
  if (len == 0u || len == wchar_count || len > 32767u) {
    return 0;
  }
  n = WideCharToMultiByte(CP_UTF8, 0, key_name, (int)len, out,
                          (int)out_cap - 1, NULL, NULL);
  if (n <= 0) {
    out[0] = '\0';
    return 0;
  }
  out[n] = '\0';
  if (!utf8_looks_text(out)) {
    out[0] = '\0';
    return 0;
  }
  return 1;
}

static uint32_t edr_parse_u32_ascii(const char *s) {
  uint32_t v = 0;
  if (!s) {
    return 0;
  }
  while (*s == ' ' || *s == '\t') {
    s++;
  }
  if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
    s += 2;
    while ((*s >= '0' && *s <= '9') || (*s >= 'a' && *s <= 'f') || (*s >= 'A' && *s <= 'F')) {
      uint32_t d = 0;
      if (*s >= '0' && *s <= '9') {
        d = (uint32_t)(*s - '0');
      } else if (*s >= 'a' && *s <= 'f') {
        d = (uint32_t)(*s - 'a' + 10);
      } else {
        d = (uint32_t)(*s - 'A' + 10);
      }
      uint32_t nv = (v << 4) | d;
      if (nv < v) {
        return v;
      }
      v = nv;
      s++;
    }
    return v;
  }
  while (*s >= '0' && *s <= '9') {
    uint32_t nv = v * 10u + (uint32_t)(*s - '0');
    if (nv < v) {
      return v;
    }
    v = nv;
    s++;
  }
  return v;
}

/* TCPIP 1123 v0/v1 is ListenerActivated. SocketAddress is a binary
 * SOCKADDR, not UTF-16 text. Its payload ProcessId owns the socket; the ETW
 * logger/header is not a substitute. Confirmed against native provider metadata. */
static int edr_tcpip_listener_descriptor(PEVENT_RECORD rec) {
  return rec && memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_MICROSOFT_TCPIP, sizeof(GUID)) == 0 &&
      rec->EventHeader.EventDescriptor.Id == 1123u;
}
static int edr_prop_exact(PEVENT_RECORD rec, PCWSTR name, void *out, ULONG size) {
  PROPERTY_DATA_DESCRIPTOR p = {0}; ULONG actual = 0;
  p.PropertyName = (ULONGLONG)(ULONG_PTR)name; p.ArrayIndex = ULONG_MAX;
  ULONG rc = EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &p, &actual);
  if (rc == ERROR_SUCCESS && actual != size) rc = ERROR_INVALID_DATA;
  if (rc == ERROR_SUCCESS) rc = EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &p, size, out);
  edr_tdh_note_property_status(rc); return rc == ERROR_SUCCESS;
}

int edr_tdh_kernel_process_stop(PEVENT_RECORD rec, EdrKernelProcessStop *out,
                                 const char **reason) {
  EdrKernelProcessStop parsed = {0};
  uint64_t exit_filetime = 0u;
  const uint64_t epoch = UINT64_C(116444736000000000);
  if (out) memset(out, 0, sizeof(*out));
  if (reason) *reason = "stop_descriptor_unavailable";
  /* Native provider metadata for ProcessStop v0/v1/v2 declares ProcessID as
   * UInt32 and CreateTime/ExitTime as FILETIME. v2's ProcessSequenceNumber is
   * not a ProcessStartKey. Unknown schemas and generic aliases cannot grant
   * lifecycle authority. TDH handles each version's distinct field offsets. */
  if (!out || !rec ||
      memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) != 0 ||
      rec->EventHeader.EventDescriptor.Id != 2u ||
      rec->EventHeader.EventDescriptor.Task != 2u ||
      rec->EventHeader.EventDescriptor.Opcode != 2u ||
      rec->EventHeader.EventDescriptor.Version > 2u) return 0;
  if (reason) *reason = "stop_target_pid_unavailable";
  if (!edr_prop_exact(rec, L"ProcessID", &parsed.pid, sizeof(parsed.pid)) || !parsed.pid) return 0;
  if (reason) *reason = "stop_target_birth_unavailable";
  if (!edr_prop_exact(rec, L"CreateTime", &parsed.creation_filetime_100ns,
                       sizeof(parsed.creation_filetime_100ns)) ||
      parsed.creation_filetime_100ns <= epoch) return 0;
  if (reason) *reason = "stop_exit_time_unavailable";
  if (!edr_prop_exact(rec, L"ExitTime", &exit_filetime, sizeof(exit_filetime)) ||
      exit_filetime <= epoch) return 0;
  if (reason) *reason = "stop_lifetime_invalid";
  if (exit_filetime < parsed.creation_filetime_100ns ||
      exit_filetime - epoch > (uint64_t)INT64_MAX / 100u) return 0;
  parsed.exit_time_ns = (exit_filetime - epoch) * 100u;
  *out = parsed;
  if (reason) *reason = "stop_target_lifetime_captured";
  return 1;
}
static int edr_tcpip_listener_fields(PEVENT_RECORD rec, uint32_t *pid, uint64_t *key,
                                      char address[64], unsigned *port) {
  uint32_t status = 0, family = 0, size = 0; BYTE raw[28] = {0};
  *pid = 0; *key = 0; *port = 0; address[0] = '\0';
  if (rec->EventHeader.EventDescriptor.Version > 1u || rec->EventHeader.EventDescriptor.Opcode != 0u ||
      !edr_prop_exact(rec, L"Status", &status, 4u) || status != 0u ||
      !edr_prop_exact(rec, L"ProcessId", pid, 4u) || !*pid ||
      !edr_prop_exact(rec, L"AddressFamily", &family, 4u) ||
      !edr_prop_exact(rec, L"AddressLength", &size, 4u) ||
      !(size == 16u || size == 28u) ||
      !edr_prop_exact(rec, L"SocketAddress", raw, size)) return 0;
  /* Native ListenerActivated can report outer AF_UNSPEC. The typed binary
   * SOCKADDR still supplies its family; require an exact family/length pair
   * and reject any explicit outer-family conflict. Never infer from size. */
  unsigned socket_family = (unsigned)raw[0] | (unsigned)raw[1] << 8u;
  if (!((socket_family == 2u && size == 16u) || (socket_family == 23u && size == 28u)) ||
      (family != 0u && family != socket_family)) return 0;
  family = socket_family;
  if (rec->EventHeader.EventDescriptor.Version == 1u &&
      (!edr_prop_exact(rec, L"ProcessStartKey", key, 8u) || !*key)) return 0;
  *port = (unsigned)raw[2] * 256u + raw[3];
  if (!*port) return 0;
  if (family == 2u) snprintf(address, 64u, "%u.%u.%u.%u", raw[4], raw[5], raw[6], raw[7]);
  else snprintf(address, 64u, "%x:%x:%x:%x:%x:%x:%x:%x",
      raw[8]*256u+raw[9], raw[10]*256u+raw[11], raw[12]*256u+raw[13], raw[14]*256u+raw[15],
      raw[16]*256u+raw[17], raw[18]*256u+raw[19], raw[20]*256u+raw[21], raw[22]*256u+raw[23]);
  return 1;
}

int edr_tdh_build_sensor_interest_event(PEVENT_RECORD rec, EdrEventType type,
                                        const char *prov_tag,
                                        EdrSensorInterestEvent *out_event) {
  const GUID *g;
  char tmp[1536];
  if (!rec || !out_event) {
    return 0;
  }
  memset(out_event, 0, sizeof(*out_event));
  if (edr_tcpip_listener_descriptor(rec)) {
    char address[64]; unsigned port;
    if (type != EDR_EVENT_NET_LISTEN || !edr_tcpip_listener_fields(rec, &out_event->pid,
        &out_event->process_start_key, address, &port)) return 0;
    out_event->type = type; out_event->event_id = 1123u;
    snprintf(out_event->provider, sizeof(out_event->provider), "tcpip");
    /* No remote endpoint exists for a listen. Do not manufacture one merely
     * to satisfy a remote-port signal or an outbound connection rule. */
    return 1;
  }

  out_event->type = type;
  out_event->event_id = rec->EventHeader.EventDescriptor.Id;
  out_event->opcode = rec->EventHeader.EventDescriptor.Opcode;
  out_event->pid = rec->EventHeader.ProcessId;
  /* Kernel-Network's header names the logger, not necessarily the socket
   * owner. A missing payload PID must remain unknown, never header fallback. */
  if (memcmp(&rec->EventHeader.ProviderId, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0)
    out_event->pid = 0u;
  snprintf(out_event->provider, sizeof(out_event->provider), "%s", prov_tag ? prov_tag : "unknown");

  static const PCWSTR proc_try[] = {
      L"ImageFileName", L"ImageName", L"Filename", L"ProcessName", L"NewProcessName",
      L"ApplicationName",
  };
  static const PCWSTR parent_proc_try[] = {
      L"ParentProcessName", L"ParentImageName", L"ParentImage", L"ParentProcessPath",
      L"CreatorProcessName",
  };
  static const PCWSTR file_try[] = {
      L"FileName", L"OpenPath", L"Path",
  };
  static const PCWSTR reg_try[] = {
      L"KeyName", L"RelativeName", L"ValueName", L"CapturedValueName",
  };
  static const PCWSTR port_try[] = {
      L"dport", L"Dport", L"RemotePort", L"rport", L"DestPort", L"DestinationPort",
  };
  static const PCWSTR pid_try[] = {
      L"NewProcessId", L"NewProcessID", L"ProcessId", L"ProcessID", L"PID",
  };
  static const PCWSTR parent_pid_try[] = {
      L"CreatorProcessId", L"ParentProcessId", L"ParentProcessID", L"ParentID", L"ParentId",
  };
  static const PCWSTR cmd_try[] = {
      L"CommandLine", L"Commandline", L"ProcessCommandLine", L"Command", L"ScriptBlockText",
      L"Content", L"Buffer",
  };
  static const PCWSTR dns_qname_try[] = {
      L"QueryName", L"Name", L"HostName",
  };

  (void)edr_prop_first_utf8(rec, proc_try, sizeof(proc_try) / sizeof(proc_try[0]),
                            out_event->process_name, sizeof(out_event->process_name));
  (void)edr_prop_first_utf8(rec, parent_proc_try,
                            sizeof(parent_proc_try) / sizeof(parent_proc_try[0]),
                            out_event->parent_process_name,
                            sizeof(out_event->parent_process_name));
  if (edr_prop_first_utf8(rec, pid_try, sizeof(pid_try) / sizeof(pid_try[0]), tmp, sizeof(tmp))) {
    uint32_t pid = edr_parse_u32_ascii(tmp);
    if (pid != 0u) {
      out_event->pid = pid;
    }
  }
  if (edr_prop_first_utf8(rec, parent_pid_try, sizeof(parent_pid_try) / sizeof(parent_pid_try[0]), tmp, sizeof(tmp))) {
    out_event->parent_pid = edr_parse_u32_ascii(tmp);
  }
  g = &rec->EventHeader.ProviderId;
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
    uint32_t target_pid = 0u;
    uint64_t target_birth = 0u;
    if (type == EDR_EVENT_PROCESS_CREATE &&
        edr_prop_exact(rec, L"ProcessID", &target_pid, sizeof(target_pid)) &&
        target_pid && target_pid == out_event->pid &&
        edr_prop_exact(rec, L"CreateTime", &target_birth, sizeof(target_birth))) {
      out_event->process_creation_filetime_100ns = target_birth;
    }
    if (type != EDR_EVENT_PROCESS_TERMINATE) {
      static const PCWSTR process_key_names[] = {
          L"ProcessStartKey", L"UniqueProcessKey", L"ProcessKey"};
      for (size_t i = 0u; i < sizeof(process_key_names) / sizeof(process_key_names[0]); ++i) {
        if (edr_prop_u64(rec, process_key_names[i], &out_event->process_start_key) ==
            ERROR_SUCCESS) {
          break;
        }
      }
    }
    if (type == EDR_EVENT_PROCESS_TERMINATE) {
      /* Even diagnostics/AVE must not substitute the logger or a generic
       * payload alias for the process named by the native Stop schema. */
      out_event->pid = 0u;
      out_event->process_start_key = 0u;
      out_event->process_creation_filetime_100ns = 0u;
      if (edr_prop_exact(rec, L"ProcessID", &target_pid, sizeof(target_pid)))
        out_event->pid = target_pid;
      if (target_pid && edr_prop_exact(rec, L"CreateTime", &target_birth, sizeof(target_birth)))
        out_event->process_creation_filetime_100ns = target_birth;
    }
  }
  if (memcmp(g, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) {
    (void)edr_prop_first_utf8(rec, file_try, sizeof(file_try) / sizeof(file_try[0]),
                              out_event->path, sizeof(out_event->path));
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_SYSTEM_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0) {
    if (!edr_prop_first_utf8(rec, reg_try, sizeof(reg_try) / sizeof(reg_try[0]),
                             out_event->registry_path, sizeof(out_event->registry_path))) {
      (void)edr_legacy_registry_key_utf8(rec, out_event->registry_path,
                                         sizeof(out_event->registry_path));
    }
    if (!out_event->path[0]) {
      snprintf(out_event->path, sizeof(out_event->path), "%s", out_event->registry_path);
    }
  } else if (type == EDR_EVENT_NET_CONNECT || type == EDR_EVENT_NET_LISTEN ||
             type == EDR_EVENT_NET_DNS_QUERY || type == EDR_EVENT_NET_TLS_HANDSHAKE) {
    if (edr_prop_first_network_utf8(
            rec, port_try, sizeof(port_try) / sizeof(port_try[0]), tmp,
            sizeof(tmp))) {
      out_event->remote_port = edr_parse_u32_ascii(tmp);
    }
    /* DNS 查询：优先把查询名填入 path，供关联引擎按查询名做隧道检测；取不到再回退 cmd_try。 */
    if (type == EDR_EVENT_NET_DNS_QUERY) {
      (void)edr_prop_first_utf8(rec, dns_qname_try, sizeof(dns_qname_try) / sizeof(dns_qname_try[0]),
                                out_event->path, sizeof(out_event->path));
    }
    if (!out_event->path[0]) {
      (void)edr_prop_first_utf8(rec, cmd_try, sizeof(cmd_try) / sizeof(cmd_try[0]),
                                out_event->path, sizeof(out_event->path));
    }
  } else if (type == EDR_EVENT_PROCESS_CREATE || type == EDR_EVENT_SCRIPT_POWERSHELL ||
             type == EDR_EVENT_SCRIPT_WMI) {
    (void)edr_prop_first_utf8(rec, cmd_try, sizeof(cmd_try) / sizeof(cmd_try[0]),
                              out_event->path, sizeof(out_event->path));
  }
  return 1;
}

size_t edr_tdh_build_slot_payload_observed(PEVENT_RECORD rec, const char *prov_tag,
    uint8_t *out, size_t out_cap, EdrEventType type, uint8_t *observation) {
  if (observation) *observation = EDR_REG_NAME_UNKNOWN;
  if (!rec || !out || out_cap < 32) {
    return 0;
  }

  if (edr_tcpip_listener_descriptor(rec)) {
    char address[64]; unsigned port; uint32_t pid; uint64_t key;
    if (!edr_tcpip_listener_fields(rec, &pid, &key, address, &port)) return 0;
    int n = snprintf((char *)out, out_cap,
        "ETW1\nprov=tcpip\npid=%lu\nepid=%lu\neid=1123\nop=0\nsrc=%s\nspt=%u\nproto=tcp\nprocess_start_key=%llu\n",
        (unsigned long)pid, (unsigned long)pid, address, port, (unsigned long long)key);
    return n > 0 && (size_t)n < out_cap ? (size_t)n : 0u;
  }
  char line[8192];
  size_t off = 0;

  append_utf8((char *)out, out_cap, &off, "ETW1\n");
  append_utf8((char *)out, out_cap, &off, "prov=%s\n",
              prov_tag ? prov_tag : "unknown");
  append_utf8((char *)out, out_cap, &off, "pid=%lu\n",
              (unsigned long)rec->EventHeader.ProcessId);
  append_utf8((char *)out, out_cap, &off, "eid=%u\n",
              (unsigned)rec->EventHeader.EventDescriptor.Id);
  append_utf8((char *)out, out_cap, &off, "op=%u\n",
              (unsigned)rec->EventHeader.EventDescriptor.Opcode);

  const size_t off_after_hdr = off;

  static const EdrPropTry proc_identity_try[] = {
      {L"ParentProcessId", "ppid"}, {L"ParentProcessID", "ppid"},
      {L"ParentID", "ppid"}, {L"ParentId", "ppid"}, {L"CreatorProcessId", "ppid"},
      {L"ProcessId", "epid"}, {L"ProcessID", "epid"}, {L"PID", "epid"},
      {L"NewProcessId", "epid"}, {L"NewProcessID", "epid"},
  };
  static const EdrPropTry proc_try[] = {
      {L"ImageFileName", "img"}, {L"ImageName", "img"}, {L"Filename", "img"},
      {L"ProcessName", "img"}, {L"NewProcessName", "img"}, {L"ApplicationName", "img"},
      {L"CommandLine", "cmd"}, {L"Commandline", "cmd"},
      {L"ProcessCommandLine", "cmd"}, {L"Command", "cmd"},
      {L"ParentProcessName", "parent_img"}, {L"ParentImageName", "parent_img"},
      {L"ParentImage", "parent_img"}, {L"ParentProcessPath", "parent_img"},
      {L"CreatorProcessName", "parent_img"},
      {L"ParentCommandLine", "parent_cmdline"},
      {L"ParentProcessCommandLine", "parent_cmdline"},
      {L"CreatorCommandLine", "parent_cmdline"},
      {L"CurrentDirectory", "cwd"}, {L"WorkingDirectory", "cwd"},
  };
  static const EdrPropTry file_try[] = {
      {L"FileName", "file"},
      {L"FilePath", "file"},
      {L"Path", "file"},
      {L"OpenPath", "file"},
  };
  static const EdrPropTry net_try[] = {
      {L"daddr", "dst"}, {L"saddr", "src"}, {L"dport", "dpt"}, {L"sport", "spt"},
      {L"PID", "epid"}, {L"ProcessId", "epid"}, {L"ProcessID", "epid"},
  };
  static const EdrPropTry reg_try[] = {
      {L"PID", "epid"},
      {L"ProcessId", "epid"},
      {L"ProcessID", "epid"},
      {L"KeyName", "regkey"},
      {L"RelativeName", "regpath"},
      {L"ValueName", "regname"},
      {L"CapturedValueName", "regname"},
      {L"ValueData", "regdata"},
  };
  static const EdrPropTry dns_try[] = {
      {L"QueryName", "qname"},
      {L"QueryType", "qtype"},
      {L"QueryStatus", "dns_rcode"},
      {L"QueryResults", "dns_answers_raw"},
  };
  static const EdrPropTry ps_try[] = {
      {L"PID", "epid"},
      {L"ProcessId", "epid"},
      {L"ProcessID", "epid"},
      {L"ScriptBlockText", "script"},
      {L"ScriptBlockId", "scriptblock_id"},
      {L"ScriptBlockID", "scriptblock_id"},
      {L"Path", "path"},
  };
  static const EdrPropTry amsi_try[] = {
      {L"PID", "epid"},
      {L"ProcessId", "epid"},
      {L"ProcessID", "epid"},
      {L"ProcessName", "module"},
      {L"ImageName", "module"},
      {L"AppName", "app_name"},
      {L"appname", "app_name"},
      {L"ApplicationName", "app_name"},
      {L"ContentName", "path"},
      {L"contentname", "path"},
      {L"Content", "amsi_content"},
      {L"Buffer", "amsi_content"},
      {L"ScriptContent", "script_content"},
      {L"ScanResult", "amsi_result"},
      {L"scanResult", "amsi_result"},
      {L"Result", "amsi_result"},
      {L"Session", "amsi_session"},
      {L"session", "amsi_session"},
      {L"OriginalSize", "amsi_size"},
      {L"originalsize", "amsi_size"},
      {L"ContentSize", "amsi_size"},
      {L"contentsize", "amsi_size"},
      {L"ContentFiltered", "amsi_filtered"},
      {L"contentFiltered", "amsi_filtered"},
      {L"Hash", "script_hash"},
      {L"hash", "script_hash"},
  };
  static const EdrPropTry schannel_try[] = {
      {L"PID", "epid"},
      {L"ProcessId", "epid"},
      {L"ProcessID", "epid"},
      {L"TargetName", "tls_sni"},
      {L"ServerName", "tls_sni"},
      {L"Sni", "tls_sni"},
      {L"SNI", "tls_sni"},
      {L"HostName", "tls_sni"},
      {L"ErrorCode", "tls_error"},
      {L"Status", "tls_error"},
      {L"AlertDescription", "tls_alert"},
      {L"CertificateHash", "cert_hash"},
      {L"CertHash", "cert_hash"},
      {L"SubjectName", "cert_subject"},
      {L"CertSubjectName", "cert_subject"},
      {L"IssuerName", "cert_issuer"},
      {L"CertIssuerName", "cert_issuer"},
  };
  static const EdrPropTry sec_identity_try[] = {
      {L"CreatorProcessId", "ppid"}, {L"ParentProcessId", "ppid"},
      {L"NewProcessId", "epid"}, {L"NewProcessID", "epid"},
      {L"ProcessId", "epid"}, {L"ProcessID", "epid"},
  };
  static const EdrPropTry sec_try[] = {
      {L"SubjectUserName", "user"},
      {L"NewProcessName", "img"},
      {L"ProcessName", "img"},
      {L"CommandLine", "cmd"},
      {L"ParentProcessName", "parent_img"},
      {L"ParentImageName", "parent_img"},
      {L"ParentImage", "parent_img"},
      {L"ParentProcessPath", "parent_img"},
      {L"CreatorProcessName", "parent_img"},
      {L"ParentCommandLine", "parent_cmdline"},
      {L"ParentProcessCommandLine", "parent_cmdline"},
      {L"CreatorCommandLine", "parent_cmdline"},
      {L"CurrentDirectory", "cwd"},
      {L"WorkingDirectory", "cwd"},
      {L"IpAddress", "ip"},
      {L"WorkstationName", "ws"},
  };
  static const EdrPropTry wmi_try[] = {
      {L"Query", "query"},
      {L"Consumer", "consumer"},
  };
  static const EdrPropTry tcpip_try[] = {
      {L"saddr", "src"},       {L"daddr", "dst"}, {L"sport", "spt"}, {L"dport", "dpt"},
      {L"Sport", "spt"},       {L"Dport", "dpt"}, {L"SAddr", "src"}, {L"DAddr", "dst"},
      {L"LocalAddress", "laddr"}, {L"RemoteAddress", "raddr"},
      {L"LocalPort", "lport"},    {L"RemotePort", "rport"},
      {L"PID", "epid"},           {L"ProcessId", "epid"},
  };
  static const EdrPropTry wf_try[] = {
      {L"RuleId", "fw_id"},
      {L"RuleName", "fw_rule"},
      {L"ModifyingApplication", "fw_mod"},
      {L"FilterOrigin", "fw_origin"},
      {L"RemoteAddresses", "fw_remote"},
      {L"LocalPorts", "fw_lports"},
  };

  const GUID *g = &rec->EventHeader.ProviderId;

  if (memcmp(g, &EDR_ETW_GUID_KERNEL_PROCESS, sizeof(GUID)) == 0) {
    char lost[192] = {0};
    /* Numeric actor/parent facts and the exact target generation must survive
     * large command text. Keep one value per canonical provider property. */
    for (size_t i = 0u; i < sizeof(proc_identity_try) / sizeof(proc_identity_try[0]);) {
      size_t end = i + 1u;
      while (end < sizeof(proc_identity_try) / sizeof(proc_identity_try[0]) &&
             strcmp(proc_identity_try[i].key, proc_identity_try[end].key) == 0) ++end;
      if (!edr_append_process_alias(rec, proc_identity_try + i, end - i, line,
            sizeof(line), (char *)out, out_cap, &off, lost, sizeof(lost),
            strcmp(proc_identity_try[i].key, "ppid") == 0 ? "source.ppid" : "source.pid"))
        return 0u;
      i = end;
    }
    {
      static const PCWSTR process_key_names[] = {
          L"ProcessStartKey", L"UniqueProcessKey", L"ProcessKey"};
      static const PCWSTR create_time_names[] = {
          L"CreateTime", L"ProcessCreateTime", L"CreationTime"};
      uint64_t process_key = 0u;
      uint64_t create_time = 0u;
      for (size_t i = 0u; i < sizeof(process_key_names) / sizeof(process_key_names[0]); ++i) {
        if (edr_prop_u64(rec, process_key_names[i], &process_key) == ERROR_SUCCESS) {
          /* This is the target process key from the Kernel-Process payload.
           * EVENT_HEADER_EXT_TYPE_PROCESS_START_KEY identifies the process
           * that logged the event and must never replace this value. */
          append_utf8((char *)out, out_cap, &off, "process_start_key=%llu\n",
                      (unsigned long long)process_key);
          break;
        }
      }
      for (size_t i = 0u; i < sizeof(create_time_names) / sizeof(create_time_names[0]); ++i) {
        if (edr_prop_u64(rec, create_time_names[i], &create_time) == ERROR_SUCCESS) {
          append_utf8((char *)out, out_cap, &off,
                      "process_creation_filetime_100ns=%llu\n",
                      (unsigned long long)create_time);
          break;
        }
      }
      append_utf8((char *)out, out_cap, &off, "process_generation_source=%s\n",
                  process_key != 0u && create_time != 0u
                      ? "kernel_process_payload"
                      : (process_key != 0u ? "kernel_process_payload_key_only"
                                           : "kernel_process_payload_unavailable"));
    }
    /* The loss envelope is at most 246 bytes including its terminating NUL.
     * Reserve it before optional text, rather than trying to append it after
     * the event payload has already filled its fixed capacity. */
    if (out_cap <= off + 256u) return 0u;
    const size_t text_cap = out_cap - 256u;
    edr_append_process_text(rec, proc_try, sizeof(proc_try) / sizeof(proc_try[0]),
                             line, sizeof(line), (char *)out, text_cap, &off,
                             lost, sizeof(lost));
    if (lost[0]) {
      append_utf8((char *)out, out_cap, &off, "source_completeness=TRUNCATED\n");
      append_utf8((char *)out, out_cap, &off, "source_truncated_fields=%s\n", lost);
    }
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_FILE, sizeof(GUID)) == 0) {
    edr_try_append_all(rec, file_try, sizeof(file_try) / sizeof(file_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_NETWORK, sizeof(GUID)) == 0) {
    edr_try_append_network_all(rec, net_try,
                               sizeof(net_try) / sizeof(net_try[0]), line,
                               sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_KERNEL_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_SYSTEM_REGISTRY, sizeof(GUID)) == 0 ||
             memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0) {
    if (type == EDR_EVENT_REG_SET_VALUE) {
      /* Keep numeric actor/data behavior; text names share strict decoding. */
      edr_try_append_all(rec, reg_try, 3u, line, sizeof(line), (char *)out, out_cap, &off);
      if (!edr_registry_set_payload(rec, (char *)out, out_cap, &off, observation)) return 0u;
      edr_try_append_all(rec, reg_try + 7u, 1u, line, sizeof(line), (char *)out, out_cap, &off);
    } else {
      edr_try_append_all(rec, reg_try, sizeof(reg_try) / sizeof(reg_try[0]), line,
                         sizeof(line), (char *)out, out_cap, &off);
    }
    if (memcmp(g, &EDR_ETW_GUID_LEGACY_REGISTRY, sizeof(GUID)) == 0 &&
        edr_legacy_registry_key_utf8(rec, line, sizeof(line))) {
      append_utf8((char *)out, out_cap, &off, "regkey=%s\n", line);
    }
  } else if (memcmp(g, &EDR_ETW_GUID_DNS_CLIENT, sizeof(GUID)) == 0) {
    edr_try_append_all(rec, dns_try, sizeof(dns_try) / sizeof(dns_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_POWERSHELL, sizeof(GUID)) == 0) {
    append_utf8((char *)out, out_cap, &off, "sensor=scriptblock\n");
    append_utf8((char *)out, out_cap, &off, "provider=Microsoft-Windows-PowerShell\n");
    if (rec->EventHeader.EventDescriptor.Id == 4104u) {
      if (!edr_tdh_ps4104(rec, ps_try, sizeof(ps_try) / sizeof(ps_try[0]), line,
                           sizeof(line), (char *)out, out_cap, &off)) return 0u;
    } else {
      edr_try_append_all(rec, ps_try, sizeof(ps_try) / sizeof(ps_try[0]), line,
                         sizeof(line), (char *)out, out_cap, &off);
    }
  } else if (memcmp(g, &EDR_ETW_GUID_AMSI, sizeof(GUID)) == 0) {
    const size_t amsi_start = off;
    append_utf8((char *)out, out_cap, &off, "sensor=amsi\n");
    append_utf8((char *)out, out_cap, &off, "provider=Microsoft-Antimalware-Scan-Interface\n");
    edr_try_append_all(rec, amsi_try, sizeof(amsi_try) / sizeof(amsi_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
    /* AMSI Event 1101 may expose `content` and `hash` as raw binary blobs rather than strings. */
    {
      static const PCWSTR hash_names[] = {L"hash", L"Hash"};
      for (size_t hi = 0u; hi < 2u; hi++) {
        PROPERTY_DATA_DESCRIPTOR pdd;
        ULONG cb = 0u;
        BYTE raw[64];
        memset(&pdd, 0, sizeof(pdd));
        pdd.PropertyName = (ULONGLONG)(ULONG_PTR)hash_names[hi];
        pdd.ArrayIndex = ULONG_MAX;
        if (EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &pdd, &cb) == ERROR_SUCCESS &&
            cb > 0u && cb <= sizeof(raw) &&
            EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &pdd, cb, raw) == ERROR_SUCCESS) {
          static const char kHex[] = "0123456789abcdef";
          char hhex[129];
          size_t hlen = cb > 32u ? 32u : (size_t)cb;
          for (size_t j = 0u; j < hlen; j++) {
            hhex[j * 2u] = kHex[(raw[j] >> 4) & 0x0fu];
            hhex[j * 2u + 1u] = kHex[raw[j] & 0x0fu];
          }
          hhex[hlen * 2u] = '\0';
          append_utf8((char *)out, out_cap, &off, "script_hash=%s\n", hhex);
          break;
        }
      }
    }
    if (off < out_cap) out[off] = '\0';
    int have_hash = (off > amsi_start && strstr((const char *)out + amsi_start, "script_hash=") != NULL);
    {
      enum { EDR_AMSI_TDH_MAX_BYTES = 131072u };
      static const PCWSTR content_names[] = {L"content", L"Content"};
      for (size_t ci = 0u; ci < 2u; ci++) {
        PROPERTY_DATA_DESCRIPTOR pdd;
        ULONG cb = 0u;
        memset(&pdd, 0, sizeof(pdd));
        pdd.PropertyName = (ULONGLONG)(ULONG_PTR)content_names[ci];
        pdd.ArrayIndex = ULONG_MAX;
        if (EDR_TDH_GET_PROPERTY_SIZE(rec, 0, NULL, 1, &pdd, &cb) == ERROR_SUCCESS && cb > 0u) {
          if (cb > EDR_AMSI_TDH_MAX_BYTES) {
            append_utf8((char *)out, out_cap, &off, "amsi_content_oversized=1\n");
            append_utf8((char *)out, out_cap, &off, "amsi_original_bytes=%lu\n", (unsigned long)cb);
            break;
          }
          BYTE stack_raw[4096];
          BYTE *raw_buf = (cb <= (ULONG)sizeof(stack_raw))
                              ? stack_raw
                              : (BYTE *)HeapAlloc(GetProcessHeap(), 0, cb);
          if (!raw_buf) break;
          if (EDR_TDH_GET_PROPERTY(rec, 0, NULL, 1, &pdd, cb, raw_buf) == ERROR_SUCCESS) {
            if (!have_hash) {
              char computed_hash[65];
              if (edr_sha256_hex(raw_buf, (size_t)cb, computed_hash) == 0) {
                append_utf8((char *)out, out_cap, &off, "script_hash=%s\n", computed_hash);
              }
            }
            char stack_dec[8192];
            size_t dec_cap = (size_t)cb * 2u + 8u;
            char *dec_buf = (dec_cap <= sizeof(stack_dec))
                                ? stack_dec
                                : (char *)HeapAlloc(GetProcessHeap(), 0, dec_cap);
            size_t actual_dec_cap = (dec_buf == stack_dec) ? sizeof(stack_dec) : dec_cap;
            if (dec_buf) {
              size_t dec_len = 0u;
              (void)edr_amsi_decode_raw_to_utf8(raw_buf, (size_t)cb, dec_buf, actual_dec_cap, &dec_len);
              if (dec_len > 0u) {
                EdrScriptPreviewStats stats;
                edr_script_preview_analyze(dec_buf, dec_len, &stats);
                /* Emit short metadata before amsi_content so long scripts cannot starve metadata. */
                append_utf8((char *)out, out_cap, &off, "original_length=%zu\n", dec_len);
                if (stats.ws_padding_suspected) {
                  append_utf8((char *)out, out_cap, &off, "script_ws_padding=1\n");
                  append_utf8((char *)out, out_cap, &off, "script_ws_pct=%u\n", stats.ws_pct);
                }
                size_t remain = (out_cap > off + 32u) ? (out_cap - off - 32u) : 0u;
                size_t preview_cap = remain < 2048u ? remain : 2048u;
                if (preview_cap >= 16u) {
                  char preview[2048];
                  (void)edr_script_preview_format(dec_buf, dec_len, preview, preview_cap, NULL);
                  if (preview[0]) {
                    append_utf8((char *)out, out_cap, &off, "amsi_content=%s\n", preview);
                  }
                  SecureZeroMemory(preview, sizeof(preview));
                }
              }
              SecureZeroMemory(dec_buf, actual_dec_cap);
              if (dec_buf != stack_dec) HeapFree(GetProcessHeap(), 0, dec_buf);
            }
          }
          SecureZeroMemory(raw_buf, cb);
          if (raw_buf != stack_raw) HeapFree(GetProcessHeap(), 0, raw_buf);
          break;
        }
      }
    }
  } else if (memcmp(g, &EDR_ETW_GUID_SCHANNEL, sizeof(GUID)) == 0) {
    append_utf8((char *)out, out_cap, &off, "sensor=tls_etw\n");
    append_utf8((char *)out, out_cap, &off, "provider=Microsoft-Windows-Schannel\n");
    append_utf8((char *)out, out_cap, &off, "proto=tls\n");
    edr_try_append_all(rec, schannel_try, sizeof(schannel_try) / sizeof(schannel_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_SECURITY_AUDIT, sizeof(GUID)) == 0) {
    char lost[192] = {0};
    for (size_t i = 0u; i < sizeof(sec_identity_try) / sizeof(sec_identity_try[0]);) {
      size_t end = i + 1u;
      while (end < sizeof(sec_identity_try) / sizeof(sec_identity_try[0]) &&
             strcmp(sec_identity_try[i].key, sec_identity_try[end].key) == 0) ++end;
      if (!edr_append_process_alias(rec, sec_identity_try + i, end - i, line,
            sizeof(line), (char *)out, out_cap, &off, lost, sizeof(lost),
            strcmp(sec_identity_try[i].key, "ppid") == 0 ? "source.ppid" : "source.pid"))
        return 0u;
      i = end;
    }
    if (out_cap <= off + 256u) return 0u;
    edr_append_process_text(rec, sec_try, sizeof(sec_try) / sizeof(sec_try[0]),
                             line, sizeof(line), (char *)out, out_cap - 256u, &off,
                             lost, sizeof(lost));
    if (lost[0]) {
      append_utf8((char *)out, out_cap, &off, "source_completeness=TRUNCATED\n");
      append_utf8((char *)out, out_cap, &off, "source_truncated_fields=%s\n", lost);
    }
  } else if (memcmp(g, &EDR_ETW_GUID_WMI_ACTIVITY, sizeof(GUID)) == 0) {
    edr_try_append_all(rec, wmi_try, sizeof(wmi_try) / sizeof(wmi_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_MICROSOFT_TCPIP, sizeof(GUID)) == 0) {
    edr_try_append_all(rec, tcpip_try, sizeof(tcpip_try) / sizeof(tcpip_try[0]), line,
                       sizeof(line), (char *)out, out_cap, &off);
  } else if (memcmp(g, &EDR_ETW_GUID_WINFIREWALL_WFAS, sizeof(GUID)) == 0) {
    edr_try_append_all(rec, wf_try, sizeof(wf_try) / sizeof(wf_try[0]), line, sizeof(line),
                       (char *)out, out_cap, &off);
  }

  if (off == off_after_hdr) {
    out[0] = '\0';
    return 0;
  }

  if (off < out_cap) {
    out[off] = '\0';
    return off + 1u;
  }
  out[out_cap - 1] = '\0';
  return out_cap;
}

size_t edr_tdh_extract_ave_net_fields(PEVENT_RECORD rec, EdrEventType ty, char *ip_out, size_t ip_cap,
                                      char *dom_out, size_t dom_cap) {
  if (!rec) {
    return 0;
  }
  if (ip_out && ip_cap) {
    ip_out[0] = '\0';
  }
  if (dom_out && dom_cap) {
    dom_out[0] = '\0';
  }
  char line[1536];

  if (ty == EDR_EVENT_NET_DNS_QUERY) {
    if (dom_out && dom_cap > 1u && edr_prop_utf8(rec, L"QueryName", line, sizeof(line)) == ERROR_SUCCESS &&
        line[0]) {
      snprintf(dom_out, dom_cap, "%s", line);
    }
    return 1;
  }

  static const PCWSTR ip_try[] = {
      L"daddr", L"raddr", L"DAddr", L"RemoteAddress", L"dst", L"saddr", L"LocalAddress",
  };
  if (ip_out && ip_cap > 1u) {
    for (size_t i = 0; i < sizeof(ip_try) / sizeof(ip_try[0]); i++) {
      if (edr_prop_utf8(rec, ip_try[i], line, sizeof(line)) == ERROR_SUCCESS && line[0]) {
        snprintf(ip_out, ip_cap, "%s", line);
        break;
      }
    }
  }
  return 1;
}

size_t edr_tdh_build_slot_payload(PEVENT_RECORD rec, const char *prov_tag,
    uint8_t *out, size_t out_cap) {
  return edr_tdh_build_slot_payload_observed(rec, prov_tag, out, out_cap,
      (EdrEventType)0, NULL);
}
