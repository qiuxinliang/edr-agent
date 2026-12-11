#ifdef NDEBUG
#undef NDEBUG
#endif
#include <assert.h>
#include "case_original_scope.h"

static cJSON *request(const char *path, const char *digest, double size) {
  cJSON *root = cJSON_CreateObject();
  assert(root && cJSON_AddStringToObject(root, "alert_id", "fixture-case") &&
         cJSON_AddStringToObject(root, "path", path) &&
         cJSON_AddStringToObject(root, "expected_sha256", digest) &&
         cJSON_AddNumberToObject(root, "expected_size_bytes", size));
  return root;
}

int main(void) {
  const char *digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  const char *path = "C:\\fixture\\witness.txt";
  EdrCaseOriginal scope;
  cJSON *good = request(path, digest, 42);
  assert(case_original_scope(good, &scope) && scope.bytes == 42 && !strcmp(scope.sha, digest));
  cJSON_AddStringToObject(good, "endpoint_id", "other");
  assert(!case_original_scope(good, &scope));
  cJSON_Delete(good);

  const char *paths[] = {"relative.txt", "\\\\server\\share\\witness", "C:\\fixture\\..\\witness",
      "C:\\fixture\\witness.txt:stream", "C:\\fixture\\*.txt", "C:\\fixture\\witness.txt.",
      "C:\\fixture\\", "C:\\fixture\\\\witness.txt", "C:\\fixture\\bad\"name"};
  for (unsigned i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    cJSON *bad = request(paths[i], digest, 42);
    assert(!case_original_scope(bad, &scope));
    cJSON_Delete(bad);
  }

  const double sizes[] = {0, -1, 42.5, EDR_CASE_ORIGINAL_MAX_BYTES + 1.0};
  for (unsigned i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
    cJSON *bad = request(path, digest, sizes[i]);
    assert(!case_original_scope(bad, &scope));
    cJSON_Delete(bad);
  }
  cJSON *bad = request(path, "not-a-digest", 42);
  assert(!case_original_scope(bad, &scope));
  cJSON_Delete(bad);

  assert(case_original_window_valid(100, 200, 299));
  assert(!case_original_window_valid(100, 200, 99));
  assert(!case_original_window_valid(100, 200, 300));
  assert(!case_original_window_valid(100, 0, 100));
  assert(!case_original_window_valid(100, EDR_CASE_ORIGINAL_MAX_DEADLINE_MS + 1u, 100));
  assert(!case_original_window_valid(INT64_MAX - 1, 2, INT64_MAX));
  return 0;
}
