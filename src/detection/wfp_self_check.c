#include "edr/wfp_self_check.h"

#include <ctype.h>
#include <string.h>

static int wfp_contains_ci(const char *hay, const char *needle) {
  if (!hay || !needle || !needle[0]) return 0;
  size_t nlen = strlen(needle);
  for (const char *p = hay; *p; p++) {
    size_t i = 0u;
    while (i < nlen && p[i] &&
           tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
      i++;
    }
    if (i == nlen) return 1;
  }
  return 0;
}

int edr_wfp_filter_is_third_party_self_block(int is_block_action,
                                             const char *provider_name,
                                             const char *filter_name,
                                             int matches_self_app) {
  if (!is_block_action || !matches_self_app) return 0;
  if (provider_name && provider_name[0]) {
    if (wfp_contains_ci(provider_name, "microsoft") ||
        wfp_contains_ci(provider_name, "windows defender") ||
        wfp_contains_ci(provider_name, "base filtering engine")) {
      return 0;
    }
  }
  if (filter_name && filter_name[0]) {
    if (wfp_contains_ci(filter_name, "windows defender") ||
        wfp_contains_ci(filter_name, "microsoft default")) {
      return 0;
    }
  }
  return 1;
}

#ifdef _WIN32
#include <windows.h>
#include <stdlib.h>

/* Minimal ABI-compatible WFP definitions for dynamic fwpuclnt.dll loading
 * so builds never depend on newer MinGW SDK fwpmu.h header revisions. */
#define EDR_FWP_ACTION_BLOCK 0x00001001u
#define EDR_FWP_BYTE_BLOB_TYPE 12u
#define EDR_FWPM_CONDITION_ALE_APP_ID_GUID {0xd78e1e87, 0x8644, 0x4ea5, {0x94, 0x37, 0xd8, 0x09, 0xec, 0xef, 0xc9, 0x71}}
#define EDR_FWPM_LAYER_ALE_AUTH_CONNECT_V4_GUID {0xc38d57d1, 0x05a7, 0x4c33, {0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82}}
#define EDR_FWPM_LAYER_ALE_AUTH_CONNECT_V6_GUID {0x4a72393b, 0x319f, 0x44bc, {0x84, 0xc3, 0xba, 0x54, 0xdc, 0xb3, 0xb6, 0xb4}}

typedef struct {
  UINT32 size;
  UINT8 *data;
} EdrFwpByteBlob;

typedef struct {
  wchar_t *name;
  wchar_t *description;
} EdrFwpmDisplayData0;

typedef struct {
  UINT32 type;
  union {
    UINT64 uint64;
    EdrFwpByteBlob *byteBlob;
    void *ptr;
  };
} EdrFwpValue0;

typedef struct {
  UINT32 type;
  union {
    UINT64 uint64;
    EdrFwpByteBlob *byteBlob;
    void *ptr;
  };
} EdrFwpConditionValue0;

typedef struct {
  GUID fieldKey;
  UINT32 matchType;
  EdrFwpConditionValue0 conditionValue;
} EdrFwpmFilterCondition0;

typedef struct {
  UINT32 type;
  union {
    GUID filterType;
    GUID calloutKey;
  };
} EdrFwpmAction0;

typedef struct {
  GUID filterKey;
  EdrFwpmDisplayData0 displayData;
  UINT32 flags;
  GUID *providerKey;
  EdrFwpByteBlob providerData;
  GUID layerKey;
  GUID subLayerKey;
  EdrFwpValue0 weight;
  UINT32 numFilterConditions;
  EdrFwpmFilterCondition0 *filterCondition;
  EdrFwpmAction0 action;
  union {
    UINT64 rawContext;
    GUID providerContextKey;
  };
  GUID *reserved;
  UINT64 filterId;
  EdrFwpValue0 effectiveWeight;
} EdrFwpmFilter0;

typedef struct {
  DWORD flags;
  void *providerKey;
  UINT32 layerKeyPresent;
  GUID layerKey;
  UINT32 enumType;
  UINT32 actionMask;
  UINT32 numFilterConditions;
  void *filterCondition;
  void *providerContextKey;
  void *reserved;
} EdrFwpmFilterEnumTemplate0;

typedef DWORD (WINAPI *FnFwpmEngineOpen0)(const wchar_t *, UINT32, void *, void *, HANDLE *);
typedef DWORD (WINAPI *FnFwpmEngineClose0)(HANDLE);
typedef DWORD (WINAPI *FnFwpmGetAppIdFromFileName0)(const wchar_t *, EdrFwpByteBlob **);
typedef DWORD (WINAPI *FnFwpmFilterCreateEnumHandle0)(HANDLE, const void *, HANDLE *);
typedef DWORD (WINAPI *FnFwpmFilterDestroyEnumHandle0)(HANDLE, HANDLE);
typedef DWORD (WINAPI *FnFwpmFilterEnum0)(HANDLE, HANDLE, UINT32, EdrFwpmFilter0 ***, UINT32 *);
typedef DWORD (WINAPI *FnFwpmFilterDeleteById0)(HANDLE, UINT64);
typedef void  (WINAPI *FnFwpmFreeMemory0)(void **);

static int blob_equals_ci_wide(const EdrFwpByteBlob *a, const EdrFwpByteBlob *b) {
  if (!a || !b || !a->data || !b->data || a->size == 0u || a->size != b->size) return 0;
  if (memcmp(a->data, b->data, a->size) == 0) return 1;
  if ((a->size % sizeof(wchar_t)) == 0u) {
    return _wcsnicmp((const wchar_t *)a->data, (const wchar_t *)b->data,
                     a->size / sizeof(wchar_t)) == 0;
  }
  return 0;
}

static void wide_to_utf8_trunc(const wchar_t *src, char *dst, size_t cap) {
  if (!dst || cap == 0u) return;
  dst[0] = '\0';
  if (!src || !src[0]) return;
  (void)WideCharToMultiByte(CP_UTF8, 0, src, -1, dst, (int)cap, NULL, NULL);
  dst[cap - 1u] = '\0';
}

int edr_wfp_self_check_scan(int auto_recover, EdrWfpSelfCheckReport *out) {
  EdrWfpSelfCheckReport rep;
  memset(&rep, 0, sizeof(rep));

  HMODULE mod = LoadLibraryW(L"fwpuclnt.dll");
  if (!mod) {
    rep.error_code = (uint32_t)GetLastError();
    if (out) *out = rep;
    return 0;
  }

  FnFwpmEngineOpen0 pOpen = (FnFwpmEngineOpen0)GetProcAddress(mod, "FwpmEngineOpen0");
  FnFwpmEngineClose0 pClose = (FnFwpmEngineClose0)GetProcAddress(mod, "FwpmEngineClose0");
  FnFwpmGetAppIdFromFileName0 pAppId = (FnFwpmGetAppIdFromFileName0)GetProcAddress(mod, "FwpmGetAppIdFromFileName0");
  FnFwpmFilterCreateEnumHandle0 pCreateEnum = (FnFwpmFilterCreateEnumHandle0)GetProcAddress(mod, "FwpmFilterCreateEnumHandle0");
  FnFwpmFilterDestroyEnumHandle0 pDestroyEnum = (FnFwpmFilterDestroyEnumHandle0)GetProcAddress(mod, "FwpmFilterDestroyEnumHandle0");
  FnFwpmFilterEnum0 pEnum = (FnFwpmFilterEnum0)GetProcAddress(mod, "FwpmFilterEnum0");
  FnFwpmFilterDeleteById0 pDelete = (FnFwpmFilterDeleteById0)GetProcAddress(mod, "FwpmFilterDeleteById0");
  FnFwpmFreeMemory0 pFree = (FnFwpmFreeMemory0)GetProcAddress(mod, "FwpmFreeMemory0");

  if (!pOpen || !pClose || !pAppId || !pCreateEnum || !pDestroyEnum || !pEnum || !pDelete || !pFree) {
    rep.error_code = ERROR_PROC_NOT_FOUND;
    FreeLibrary(mod);
    if (out) *out = rep;
    return 0;
  }

  wchar_t self_path[MAX_PATH * 2];
  DWORD path_len = GetModuleFileNameW(NULL, self_path, (DWORD)(sizeof(self_path) / sizeof(self_path[0])));
  if (path_len == 0u || path_len >= sizeof(self_path) / sizeof(self_path[0])) {
    rep.error_code = (uint32_t)GetLastError();
    FreeLibrary(mod);
    if (out) *out = rep;
    return 0;
  }

  EdrFwpByteBlob *self_blob = NULL;
  DWORD rc = pAppId(self_path, &self_blob);
  if (rc != ERROR_SUCCESS || !self_blob) {
    rep.error_code = rc;
    FreeLibrary(mod);
    if (out) *out = rep;
    return 0;
  }

  HANDLE engine = NULL;
  rc = pOpen(NULL, 10u /* RPC_C_AUTHN_WINNT */, NULL, NULL, &engine);
  if (rc != ERROR_SUCCESS || !engine) {
    rep.error_code = rc;
    pFree((void **)&self_blob);
    FreeLibrary(mod);
    if (out) *out = rep;
    return 0;
  }

  const GUID kAppIdField = EDR_FWPM_CONDITION_ALE_APP_ID_GUID;
  const GUID kLayers[2] = {
      EDR_FWPM_LAYER_ALE_AUTH_CONNECT_V4_GUID,
      EDR_FWPM_LAYER_ALE_AUTH_CONNECT_V6_GUID,
  };

  for (size_t li = 0u; li < 2u; ++li) {
    HANDLE enum_h = NULL;
    if (pCreateEnum(engine, NULL, &enum_h) != ERROR_SUCCESS || !enum_h) {
      continue;
    }
    rep.scanned_layers++;
    EdrFwpmFilter0 **filters = NULL;
    UINT32 count = 0u;
    if (pEnum(engine, enum_h, 256u, &filters, &count) == ERROR_SUCCESS && filters) {
      for (UINT32 i = 0u; i < count; ++i) {
        EdrFwpmFilter0 *f = filters[i];
        if (!f) continue;
        if (memcmp(&f->layerKey, &kLayers[li], sizeof(GUID)) != 0) continue;
        if (f->action.type != EDR_FWP_ACTION_BLOCK) continue;
        int matches_self = 0;
        for (UINT32 ci = 0u; ci < f->numFilterConditions && f->filterCondition; ++ci) {
          EdrFwpmFilterCondition0 *cond = &f->filterCondition[ci];
          if (memcmp(&cond->fieldKey, &kAppIdField, sizeof(GUID)) == 0 &&
              cond->conditionValue.type == EDR_FWP_BYTE_BLOB_TYPE &&
              blob_equals_ci_wide(cond->conditionValue.byteBlob, self_blob)) {
            matches_self = 1;
            break;
          }
        }
        char fname[256];
        wide_to_utf8_trunc(f->displayData.name, fname, sizeof(fname));
        if (edr_wfp_filter_is_third_party_self_block(1, NULL, fname, matches_self)) {
          rep.blocked_count++;
          if (auto_recover && pDelete(engine, f->filterId) == ERROR_SUCCESS) {
            rep.removed_count++;
          }
        }
      }
      pFree((void **)&filters);
    }
    pDestroyEnum(engine, enum_h);
  }

  pClose(engine);
  pFree((void **)&self_blob);
  FreeLibrary(mod);
  if (out) *out = rep;
  return (int)rep.blocked_count;
}
#else
int edr_wfp_self_check_scan(int auto_recover, EdrWfpSelfCheckReport *out) {
  (void)auto_recover;
  if (out) memset(out, 0, sizeof(*out));
  return 0;
}
#endif
