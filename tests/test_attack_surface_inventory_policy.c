#include "edr/attack_surface_inventory.h"
#include "cJSON.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include "edr/attack_surface_win_util.h"
#include <wchar.h>
#endif

static cJSON *read_inventory(const EdrConfig *cfg, EdrAsurfInventorySummary *summary) {
  FILE *fp = tmpfile();
  assert(fp != NULL);
  fputc('{', fp);
  edr_asurf_inventory_write_json(fp, cfg, 0, summary);
  fputc('}', fp);
  assert(fflush(fp) == 0);
  assert(fseek(fp, 0, SEEK_END) == 0);
  long length = ftell(fp);
  assert(length > 2);
  rewind(fp);
  char *body = (char *)calloc((size_t)length + 1u, 1u);
  assert(body != NULL);
  assert(fread(body, 1u, (size_t)length, fp) == (size_t)length);
  fclose(fp);

  cJSON *root = cJSON_Parse(body);
  free(body);
  assert(root != NULL);
  return root;
}

static cJSON *inventory_items(cJSON *root, const char *key) {
  cJSON *bucket = cJSON_GetObjectItemCaseSensitive(root, key);
  cJSON *items = cJSON_GetObjectItemCaseSensitive(bucket, "items");
  assert(cJSON_IsArray(items));
  return items;
}

static void assert_collection_status(cJSON *root, const char *key, const char *expected) {
  cJSON *bucket = cJSON_GetObjectItemCaseSensitive(root, key);
  cJSON *st = cJSON_GetObjectItemCaseSensitive(bucket, "collectionStatus");
  assert(cJSON_IsString(st) && st->valuestring && st->valuestring[0] != '\0');
  if (expected) {
    assert(strcmp(st->valuestring, expected) == 0);
  } else {
    assert(strcmp(st->valuestring, "collected") == 0 ||
           strcmp(st->valuestring, "partial") == 0 ||
           strcmp(st->valuestring, "unknown") == 0);
  }
}

#ifdef _WIN32
static void test_utf8_conversion(void) {
  const wchar_t label[] = L"\u672c\u5730\U0001f680X";
  const char prefix[] = "\xe6\x9c\xac\xe5\x9c\xb0";
  char text[12];
  assert(edr_asurf_win_utf8_text(label, text, sizeof(text)));
  assert(strcmp(text, "\xe6\x9c\xac\xe5\x9c\xb0\xf0\x9f\x9a\x80X") == 0);
  assert(!edr_asurf_win_utf8_text(label, text, 9));
  assert(strcmp(text, prefix) == 0);
  assert(!edr_asurf_win_utf8_text(label, text, 1));
  assert(text[0] == '\0');
  const wchar_t invalid[] = {0xd800, 0};
  assert(!edr_asurf_win_utf8_text(invalid, text, sizeof(text)));
  assert(text[0] == '\0');
}

static void fixture_path(wchar_t *path, const wchar_t *root, const wchar_t *suffix) {
  int length = swprintf(path, MAX_PATH, L"%ls\\%ls", root, suffix);
  assert(length > 0 && length < MAX_PATH);
}

static void test_unicode_inventory(void) {
  const wchar_t *folders[] = {
    L"System32", L"System32\\Tasks",
    L"Google", L"Google\\Chrome", L"Google\\Chrome\\User Data",
    L"Google\\Chrome\\User Data\\\u914d\u7f6e",
    L"Google\\Chrome\\User Data\\\u914d\u7f6e\\Extensions",
    L"Google\\Chrome\\User Data\\\u914d\u7f6e\\Extensions\\fixture",
  };
  wchar_t temp[MAX_PATH], root[MAX_PATH], path[MAX_PATH];
  DWORD length = GetTempPathW(ARRAYSIZE(temp), temp);
  assert(length > 0 && length < ARRAYSIZE(temp));
  assert(GetTempFileNameW(temp, L"asf", 0, root));
  assert(DeleteFileW(root));
  assert(CreateDirectoryW(root, NULL));
  for (size_t i = 0; i < ARRAYSIZE(folders); ++i) {
    fixture_path(path, root, folders[i]);
    assert(CreateDirectoryW(path, NULL));
  }
  const wchar_t task[] = L"System32\\Tasks\\\u4efb\u52a1\U0001f680";
  fixture_path(path, root, task);
  HANDLE file = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
  assert(file != INVALID_HANDLE_VALUE);
  assert(CloseHandle(file));
  /* These overrides only affect this test process. */
  assert(SetEnvironmentVariableW(L"WINDIR", root));
  assert(SetEnvironmentVariableW(L"LOCALAPPDATA", root));
  EdrConfig cfg = {0};
  cfg.attack_surface.services_enabled = 1;
  cfg.attack_surface.browser_enabled = 1;
  cJSON *inventory = read_inventory(&cfg, NULL);
  cJSON *tasks = inventory_items(inventory, "scheduledTasks");
  cJSON *extensions = inventory_items(inventory, "browserExtensions");
  assert_collection_status(inventory, "services", NULL);
  assert_collection_status(inventory, "scheduledTasks", NULL);
  assert_collection_status(inventory, "startupItems", NULL);
  assert_collection_status(inventory, "browserExtensions", NULL);
  assert_collection_status(inventory, "localAccounts", "disabled");
  assert_collection_status(inventory, "localGroups", "disabled");
  assert_collection_status(inventory, "shares", "disabled");
  assert_collection_status(inventory, "installedSoftware", "disabled");
  assert(cJSON_GetArraySize(tasks) == 1);
  assert(cJSON_GetArraySize(extensions) == 1);
  const char *task_name = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(tasks, 0), "name"));
  const char *profile = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(cJSON_GetArrayItem(extensions, 0), "profile"));
  assert(task_name && strcmp(task_name, "\xe4\xbb\xbb\xe5\x8a\xa1\xf0\x9f\x9a\x80") == 0);
  assert(profile && strcmp(profile, "\xe9\x85\x8d\xe7\xbd\xae") == 0);
  cJSON_Delete(inventory);
  assert(DeleteFileW(path));
  for (size_t i = ARRAYSIZE(folders); i > 0; --i) {
    fixture_path(path, root, folders[i - 1]);
    assert(RemoveDirectoryW(path));
  }
  assert(RemoveDirectoryW(root));
}
#endif

int main(void) {
  EdrConfig cfg = {0};
  EdrAsurfInventorySummary summary;
  cJSON *root = read_inventory(&cfg, &summary);
  const char *keys[] = {"services", "scheduledTasks", "startupItems", "localAccounts", "localGroups",
                        "shares", "browserExtensions", "installedSoftware"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
    assert(cJSON_GetArraySize(inventory_items(root, keys[i])) == 0);
    assert_collection_status(root, keys[i], "disabled");
  }
  assert(summary.service_count == 0);
  assert(summary.browser_extension_count == 0);
  assert(summary.installed_software_count == 0);
  cJSON_Delete(root);
#ifdef _WIN32
  test_utf8_conversion();
  test_unicode_inventory();
  {
    EdrConfig all_cfg = {0};
    all_cfg.attack_surface.services_enabled = 1;
    all_cfg.attack_surface.local_admins_enabled = 1;
    all_cfg.attack_surface.shares_enabled = 1;
    all_cfg.attack_surface.browser_enabled = 1;
    all_cfg.attack_surface.software_enabled = 1;
    cJSON *all_root = read_inventory(&all_cfg, NULL);
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); ++i) {
      assert_collection_status(all_root, keys[i], NULL);
    }
    cJSON_Delete(all_root);
  }
#endif
  return 0;
}
