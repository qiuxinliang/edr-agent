#include "edr/process_inspect.h"
#include "edr/pmfe_export_diff.h"
#include "edr/process_generation.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#else
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#endif

static EdrProcessInspectTestProviderFn s_test_provider = NULL;

void edr_process_inspect_set_provider_for_test(EdrProcessInspectTestProviderFn fn) {
  s_test_provider = fn;
}

#ifdef _WIN32
typedef struct WinMemCtx {
  HANDLE proc;
  uint8_t *base;
} WinMemCtx;

static int win_read_module_rva(void *ctx, uint32_t rva, uint8_t *out, size_t len) {
  WinMemCtx *mc = (WinMemCtx *)ctx;
  SIZE_T br = 0u;
  if (!mc || !mc->proc || !mc->base) return -1;
  return ReadProcessMemory(mc->proc, mc->base + rva, out, len, &br) && br == len ? 0 : -1;
}

static int inspect_windows_pid(uint32_t pid, uint64_t expected_creation,
                               cJSON *root) {
  HANDLE h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!h) h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) {
    cJSON_AddStringToObject(root, "status", "access_denied_or_gone");
    return -1;
  }
  uint64_t live_ctime = 0u;
  EdrLiveProcessGeneration live = {0};
  if (edr_process_generation_query_live(h, &live, NULL, 0) && live.pid == pid)
    live_ctime = live.creation_filetime_100ns;
  if (expected_creation > 0u && live_ctime != expected_creation) {
    CloseHandle(h);
    cJSON_AddStringToObject(root, "status", "process_generation_mismatch");
    return -2;
  }
  char image[1024] = {0};
  DWORD ilen = (DWORD)sizeof(image);
  (void)QueryFullProcessImageNameA(h, 0, image, &ilen);
  cJSON_AddStringToObject(root, "status", "ok");
  cJSON_AddStringToObject(root, "image_path", image);
  char cstr[32];
  snprintf(cstr, sizeof(cstr), "%llu", (unsigned long long)live_ctime);
  cJSON_AddStringToObject(root, "process_creation_filetime_100ns", cstr);

  DWORD handle_cnt = 0u;
  (void)GetProcessHandleCount(h, &handle_cnt);
  cJSON_AddNumberToObject(root, "handles_count", (double)handle_cnt);

  cJSON *dlls = cJSON_AddArrayToObject(root, "dlls");
  cJSON *hooks = cJSON_AddArrayToObject(root, "inline_hook_diffs");
  HMODULE mods[256];
  DWORD cb = 0u;
  if (EnumProcessModulesEx(h, mods, sizeof(mods), &cb, LIST_MODULES_ALL)) {
    unsigned n = cb / (DWORD)sizeof(HMODULE);
    if (n > 64u) n = 64u;
    for (unsigned i = 0u; i < n; i++) {
      MODULEINFO mi;
      memset(&mi, 0, sizeof(mi));
      char modpath[MAX_PATH] = {0};
      (void)GetModuleInformation(h, mods[i], &mi, sizeof(mi));
      (void)GetModuleFileNameExA(h, mods[i], modpath, (DWORD)sizeof(modpath));
      cJSON *d = cJSON_CreateObject();
      char addr[32];
      snprintf(addr, sizeof(addr), "0x%llx", (unsigned long long)(uintptr_t)mi.lpBaseOfDll);
      cJSON_AddStringToObject(d, "baseAddress", addr);
      cJSON_AddStringToObject(d, "path", modpath);
      cJSON_AddItemToArray(dlls, d);

      if (modpath[0] && edr_pmfe_is_watched_hook_module(modpath)) {
        FILE *fp = fopen(modpath, "rb");
        if (fp) {
          if (fseek(fp, 0, SEEK_END) == 0) {
            long fsz = ftell(fp);
            if (fsz > 0 && fsz <= 16L * 1024L * 1024L && fseek(fp, 0, SEEK_SET) == 0) {
              uint8_t *pe = (uint8_t *)malloc((size_t)fsz);
              if (pe) {
                size_t nr = fread(pe, 1u, (size_t)fsz, fp);
                EdrPmfeExportHookDiff diffs[4];
                WinMemCtx mc = {h, (uint8_t *)mi.lpBaseOfDll};
                int nd = edr_pmfe_scan_module_exports_memory(
                    pe, nr, modpath, win_read_module_rva, &mc, diffs, 4u);
                for (int k = 0; k < nd; k++) {
                  cJSON *hk = cJSON_CreateObject();
                  cJSON_AddStringToObject(hk, "module", diffs[k].module_name);
                  cJSON_AddStringToObject(hk, "symbol", diffs[k].symbol_name);
                  cJSON_AddStringToObject(hk, "cleanHex", diffs[k].clean_hex);
                  cJSON_AddStringToObject(hk, "patchedHex", diffs[k].patched_hex);
                  cJSON_AddStringToObject(hk, "classification", diffs[k].classification);
                  cJSON_AddItemToArray(hooks, hk);
                }
                free(pe);
              }
            }
          }
          fclose(fp);
        }
      }
    }
  }

  cJSON *regions = cJSON_AddArrayToObject(root, "regions");
  uint8_t *va = (uint8_t *)(uintptr_t)0x10000u;
  MEMORY_BASIC_INFORMATION mbi;
  int rcount = 0;
  while (rcount < 24 && VirtualQueryEx(h, va, &mbi, sizeof(mbi)) == sizeof(mbi)) {
    if (mbi.State == MEM_COMMIT && (mbi.Protect & PAGE_EXECUTE_READWRITE)) {
      cJSON *reg = cJSON_CreateObject();
      char raddr[32];
      snprintf(raddr, sizeof(raddr), "0x%llx", (unsigned long long)(uintptr_t)mbi.BaseAddress);
      cJSON_AddStringToObject(reg, "address", raddr);
      cJSON_AddNumberToObject(reg, "sizeBytes", (double)mbi.RegionSize);
      cJSON_AddStringToObject(reg, "protection", "RWX");
      cJSON_AddStringToObject(reg, "backing", mbi.Type == MEM_PRIVATE ? "PrivateMemory" : "Mapped");
      cJSON_AddItemToArray(regions, reg);
      rcount++;
    }
    uint8_t *next = (uint8_t *)mbi.BaseAddress + mbi.RegionSize;
    if (next <= va) break;
    va = next;
  }

  cJSON *threads = cJSON_AddArrayToObject(root, "threads");
  HANDLE ts = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
  if (ts != INVALID_HANDLE_VALUE) {
    THREADENTRY32 te;
    te.dwSize = sizeof(te);
    int tcnt = 0;
    if (Thread32First(ts, &te)) {
      do {
        if (te.th32OwnerProcessID == pid && tcnt < 32) {
          cJSON *th = cJSON_CreateObject();
          cJSON_AddNumberToObject(th, "tid", (double)te.th32ThreadID);
          cJSON_AddItemToArray(threads, th);
          tcnt++;
        }
      } while (Thread32Next(ts, &te));
    }
    CloseHandle(ts);
  }
  CloseHandle(h);
  return 0;
}
#endif

int edr_process_inspect_json(uint32_t pid, uint64_t expected_creation_100ns,
                             char *out, size_t out_cap) {
  if (!out || out_cap < 128u || pid == 0u) {
    return -1;
  }
  if (s_test_provider) {
    return s_test_provider(pid, expected_creation_100ns, out, out_cap);
  }
  cJSON *root = cJSON_CreateObject();
  if (!root) return -1;
  cJSON_AddStringToObject(root, "schema", "edr.process_inspect.v1");
  cJSON_AddNumberToObject(root, "pid", (double)pid);
  int rc = 0;

#ifdef _WIN32
  rc = inspect_windows_pid(pid, expected_creation_100ns, root);
#elif defined(__linux__)
  char exe_link[64], image[1024] = {0};
  snprintf(exe_link, sizeof(exe_link), "/proc/%u/exe", (unsigned)pid);
  ssize_t rlen = readlink(exe_link, image, sizeof(image) - 1u);
  if (rlen < 0) {
    cJSON_AddStringToObject(root, "status", "process_unavailable");
    rc = -1;
  } else {
    image[rlen] = '\0';
    cJSON_AddStringToObject(root, "status", "ok");
    cJSON_AddStringToObject(root, "image_path", image);
    cJSON *regions = cJSON_AddArrayToObject(root, "regions");
    cJSON *dlls = cJSON_AddArrayToObject(root, "dlls");
    cJSON *threads = cJSON_AddArrayToObject(root, "threads");
    cJSON_AddArrayToObject(root, "inline_hook_diffs");

    char maps_path[64];
    snprintf(maps_path, sizeof(maps_path), "/proc/%u/maps", (unsigned)pid);
    FILE *mfp = fopen(maps_path, "r");
    if (mfp) {
      char line[512];
      int rcnt = 0;
      while (rcnt < 32 && fgets(line, (int)sizeof(line), mfp)) {
        if (strstr(line, "rwxp") || strstr(line, ".so")) {
          cJSON *item = cJSON_CreateObject();
          line[strcspn(line, "\r\n")] = '\0';
          cJSON_AddStringToObject(item, "map", line);
          if (strstr(line, "rwxp")) cJSON_AddItemToArray(regions, item);
          else cJSON_AddItemToArray(dlls, item);
          rcnt++;
        }
      }
      fclose(mfp);
    }
    char task_dir[64];
    snprintf(task_dir, sizeof(task_dir), "/proc/%u/task", (unsigned)pid);
    DIR *td = opendir(task_dir);
    if (td) {
      struct dirent *ent;
      while ((ent = readdir(td)) != NULL) {
        if (ent->d_name[0] >= '0' && ent->d_name[0] <= '9') {
          cJSON *th = cJSON_CreateObject();
          cJSON_AddNumberToObject(th, "tid", (double)strtoul(ent->d_name, NULL, 10));
          cJSON_AddItemToArray(threads, th);
        }
      }
      closedir(td);
    }
    int fd_cnt = 0;
    char fd_dir[64];
    snprintf(fd_dir, sizeof(fd_dir), "/proc/%u/fd", (unsigned)pid);
    DIR *fdd = opendir(fd_dir);
    if (fdd) {
      struct dirent *ent;
      while ((ent = readdir(fdd)) != NULL) {
        if (ent->d_name[0] != '.') fd_cnt++;
      }
      closedir(fdd);
    }
    cJSON_AddNumberToObject(root, "handles_count", (double)fd_cnt);
  }
  (void)expected_creation_100ns;
#else
  int alive = (kill((pid_t)pid, 0) == 0 || errno == EPERM) ? 1 : 0;
  cJSON_AddStringToObject(root, "status", alive ? "ok_posix_minimal" : "process_unavailable");
  cJSON_AddStringToObject(root, "image_path", alive ? "(posix-process)" : "");
  cJSON_AddArrayToObject(root, "dlls");
  cJSON_AddArrayToObject(root, "regions");
  cJSON_AddArrayToObject(root, "threads");
  cJSON_AddArrayToObject(root, "inline_hook_diffs");
  cJSON_AddNumberToObject(root, "handles_count", 0);
  if (!alive) rc = -1;
  (void)expected_creation_100ns;
#endif

  char *txt = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  if (!txt) return -1;
  size_t len = strlen(txt);
  if (len >= out_cap) {
    memcpy(out, txt, out_cap - 1u);
    out[out_cap - 1u] = '\0';
    cJSON_free(txt);
    return rc;
  }
  memcpy(out, txt, len + 1u);
  cJSON_free(txt);
  return rc;
}
