#include "edr/managed_ransom_bait.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#define rmdir _rmdir
#define test_mkdir(path) _mkdir(path)
#else
#include <unistd.h>
#include <sys/stat.h>
#define test_mkdir(path) mkdir(path, 0700)
#endif

static void write_contents(const char *path, const char *contents) {
  FILE *file = fopen(path, "wb");
  assert(file);
  assert(fputs(contents, file) >= 0);
  assert(fclose(file) == 0);
}

static void test_locations(const char *root) {
  char state_dir[860], state_prefix[900], state_docs[950], state_projects[950];
  char docs[900], projects[900], copy[900], moved[900], reserved[900], mapping[3700];
  snprintf(state_dir, sizeof(state_dir), "%s/private", root);
  assert(test_mkdir(state_dir) == 0);
  snprintf(state_prefix, sizeof(state_prefix), "%s/bait", state_dir);
  snprintf(state_docs, sizeof(state_docs), "%s.docs.v2", state_prefix);
  snprintf(state_projects, sizeof(state_projects), "%s.projects.v2", state_prefix);
  snprintf(docs, sizeof(docs), "%s/document.txt", root);
  snprintf(projects, sizeof(projects), "%s/projects.txt", root);
  snprintf(copy, sizeof(copy), "%s/copied.txt", root);
  snprintf(moved, sizeof(moved), "%s/moved.txt", root);
  snprintf(reserved, sizeof(reserved), "%s/no-bait.txt", state_dir);
  EdrManagedBaitLocation locations[EDR_BAIT_LOCATIONS_MAX];
  snprintf(mapping, sizeof(mapping), "docs=%s;projects=%s;private=%s;unselected=%s", docs, projects, reserved, moved);

  assert(edr_managed_bait_locations_check(locations, "docs,../bad", mapping, state_prefix, "t", "e", 1000) == 0);
  assert(fopen(docs, "rb") == NULL);
  assert(edr_managed_bait_locations_check(locations, "docs,docs", mapping, state_prefix, "t", "e", 1000) == 0);
  assert(edr_managed_bait_locations_check(locations, "docs,projects,unknown,private", mapping, state_prefix, "t", "e", 1000) == 4u);
  assert(strcmp(locations[0].bait.status, "monitoring") == 0);
  assert(strcmp(locations[1].bait.status, "monitoring") == 0);
  assert(strcmp(locations[0].bait.bait_id, locations[1].bait.bait_id) != 0);
  assert(strcmp(locations[2].bait.status, "not_configured") == 0);
  assert(strcmp(locations[3].bait.status, "state_unavailable") == 0);
  assert(fopen(reserved, "rb") == NULL && fopen(moved, "rb") == NULL);

  /* A normal read and a backup copy leave the monitored object intact. */
  char original[128] = {0};
  FILE *reader = fopen(docs, "rb");
  assert(reader && fread(original, 1, sizeof(original) - 1u, reader) > 0 && fclose(reader) == 0);
  write_contents(copy, original);
  assert(edr_managed_bait_locations_check(locations, "docs,projects", mapping, state_prefix, "t", "e", 2000) == 2u);
  assert(!locations[0].bait.last_trigger_ms && !locations[1].bait.last_trigger_ms);

  /* An atomic replacement with identical bytes still changes file identity. */
#ifdef _WIN32
  assert(MoveFileExA(copy, docs, MOVEFILE_REPLACE_EXISTING));
#else
  assert(rename(copy, docs) == 0);
#endif
  write_contents(projects, "only the dedicated test file changed");
  assert(edr_managed_bait_locations_check(locations, "docs,projects", mapping, state_prefix, "t", "e", 3000) == 2u);
  assert(strcmp(locations[0].bait.status, "replaced") == 0 && locations[0].bait.last_trigger_ms == 3000);
  assert(strcmp(locations[1].bait.status, "modified") == 0 && locations[1].bait.last_trigger_ms == 3000);
  assert(rename(projects, moved) == 0);
  assert(edr_managed_bait_locations_check(locations, "docs,projects", mapping, state_prefix, "t", "e", 4000) == 2u);
  assert(locations[0].bait.last_trigger_ms == 3000);
  assert(strcmp(locations[1].bait.status, "missing") == 0 && locations[1].bait.last_trigger_ms == 4000);
  assert(rename(moved, projects) == 0);
  write_contents(projects, original);
  assert(edr_managed_bait_locations_check(locations, "docs,projects", mapping, state_prefix, "t", "e", 5000) == 2u);
  assert(strcmp(locations[1].bait.status, "monitoring") == 0 && locations[1].bait.last_trigger_ms == 4000);
  assert(remove(projects) == 0);
  assert(edr_managed_bait_locations_check(locations, "projects", mapping, state_prefix, "t", "e", 6000) == 1u);
  assert(strcmp(locations[0].bait.status, "missing") == 0 && locations[0].bait.last_trigger_ms == 6000);
  assert(fopen(projects, "rb") == NULL);

  snprintf(mapping, sizeof(mapping), "docs=%s;projects=%s", docs, docs);
  assert(edr_managed_bait_locations_check(locations, "docs,projects", mapping, state_prefix, "t", "e", 7000) == 2u);
  assert(strcmp(locations[0].bait.status, "invalid_location") == 0 && !locations[0].bait.last_trigger_ms);
  assert(strcmp(locations[1].bait.status, "invalid_location") == 0 && !locations[1].bait.last_trigger_ms);
  char localized[900], state_localized[950];
  snprintf(localized, sizeof(localized), "%s/\xe8\xaf\x81\xe6\x8d\xae.txt", root);
  snprintf(state_localized, sizeof(state_localized), "%s.localized.v2", state_prefix);
  snprintf(mapping, sizeof(mapping), "localized=%s", localized);
  assert(edr_managed_bait_locations_check(locations, "localized", mapping, state_prefix, "t", "e", 8000) == 1u);
  assert(strcmp(locations[0].bait.status, "monitoring") == 0 && !locations[0].bait.last_trigger_ms);
#ifdef _WIN32
  wchar_t localized_wide[900];
  assert(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, localized, -1, localized_wide, 900));
  assert(DeleteFileW(localized_wide));
#else
  assert(remove(localized) == 0);
#endif
  assert(edr_managed_bait_locations_check(locations, "localized", mapping, state_prefix, "t", "e", 9000) == 1u);
  assert(strcmp(locations[0].bait.status, "missing") == 0 && locations[0].bait.last_trigger_ms == 9000);
  assert(remove(state_localized) == 0);
  assert(remove(docs) == 0 && remove(state_docs) == 0 && remove(state_projects) == 0 && rmdir(state_dir) == 0);
}

static void test_check_cadence(void) {
  const uint64_t second = 1000000000ULL;
  assert(edr_bait_check_due(1, 0, 30));
  assert(!edr_bait_check_due(6 * second - 1, second, 5));
  assert(edr_bait_check_due(6 * second, second, 5));
  assert(!edr_bait_check_due(31 * second - 1, second, 30));
  assert(edr_bait_check_due(31 * second, second, 30));
  assert(!edr_bait_check_due(61 * second - 1, second, 60));
  assert(edr_bait_check_due(61 * second, second, 60));
  for (uint32_t configured = 0; configured <= 61; configured += 61) {
    assert(!edr_bait_check_due(11 * second - 1, second, configured));
    assert(edr_bait_check_due(11 * second, second, configured));
  }
}

int main(void) {
  test_check_cadence();
  char root[800], bait[1000], state[1000], conflict[1000], relative[1000];
#ifdef _WIN32
  char temp[700];
  assert(GetTempPathA(sizeof(temp), temp));
  assert(GetTempFileNameA(temp, "emb", 0, root));
  assert(DeleteFileA(root) && _mkdir(root) == 0);
#else
  strcpy(root, "/tmp/edr-managed-bait.XXXXXX");
  assert(mkdtemp(root));
#endif
  snprintf(bait, sizeof(bait), "%s/document.txt", root);
  snprintf(state, sizeof(state), "%s/state", root);
  snprintf(conflict, sizeof(conflict), "%s/existing.txt", root);
  snprintf(relative, sizeof(relative), "%s/../unsafe.txt", root);

  EdrManagedRansomBait report;
  edr_managed_ransom_bait_check(&report, NULL, state, "tenant", "endpoint", 1000);
  assert(strcmp(report.status, "not_configured") == 0);
  edr_managed_ransom_bait_check(&report, relative, state, "tenant", "endpoint", 2000);
  assert(strcmp(report.status, "invalid_location") == 0);
  write_contents(conflict, "leave this file intact");
  edr_managed_ransom_bait_check(&report, conflict, state, "tenant", "endpoint", 3000);
  assert(strcmp(report.status, "location_conflict") == 0 && !report.last_trigger_ms);
  FILE *existing = fopen(conflict, "rb");
  char data[128] = {0};
  assert(existing && fgets(data, sizeof(data), existing) && fclose(existing) == 0);
  assert(strcmp(data, "leave this file intact") == 0);

  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 4000);
  assert(strcmp(report.status, "monitoring") == 0 && strlen(report.bait_id) == 64 && !report.last_trigger_ms);
  FILE *seed = fopen(bait, "rb");
  char original[128] = {0};
  assert(seed && fread(original, 1, sizeof(original) - 1, seed) > 0 && fclose(seed) == 0);
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 5000);
  assert(strcmp(report.status, "monitoring") == 0 && report.checked_at_ms == 5000 && !report.last_trigger_ms);

  /* A same-size write is real evidence without relying on a file-size change. */
  char first = original[0];
  original[0] = first == 'X' ? 'Y' : 'X';
  write_contents(bait, original);
  original[0] = first;
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 6000);
  assert(strcmp(report.status, "modified") == 0 && report.last_trigger_ms == 6000);
  memset(&report, 0, sizeof(report));
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 7000);
  assert(strcmp(report.status, "modified") == 0 && report.last_trigger_ms == 6000);
  write_contents(bait, original);
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 8000);
  assert(strcmp(report.status, "monitoring") == 0 && report.last_trigger_ms == 6000 && !strcmp(report.last_mutation, "modified"));
  assert(remove(bait) == 0);
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 9000);
  assert(strcmp(report.status, "missing") == 0 && report.last_trigger_ms == 9000);
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 10000);
  assert(strcmp(report.status, "missing") == 0 && report.last_trigger_ms == 9000);
  assert(fopen(bait, "rb") == NULL);
  write_contents(bait, "other enrollment must not inherit the previous trigger");
  edr_managed_ransom_bait_check(&report, bait, state, "other-tenant", "endpoint", 10500);
  assert(strcmp(report.status, "location_conflict") == 0 && !report.last_trigger_ms);
  assert(remove(bait) == 0);

#ifndef _WIN32
  assert(symlink(conflict, bait) == 0);
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 11000);
  assert(strcmp(report.status, "check_unavailable") == 0);
  assert(unlink(bait) == 0);
#endif
  write_contents(state, "invalid receipt");
  edr_managed_ransom_bait_check(&report, bait, state, "tenant", "endpoint", 12000);
  assert(strcmp(report.status, "state_unavailable") == 0 && fopen(bait, "rb") == NULL);
  assert(remove(state) == 0 && remove(conflict) == 0);
  test_locations(root);
  /* Rich >=64KB document templates (.pdf / .docx / .xlsx) and real-time Canary registry. */
  {
    const char *exts[] = {"/tmp/!00_test.pdf", "/tmp/!00_test.docx", "/tmp/!00_test.xlsx"};
    for (size_t i = 0; i < 3; ++i) {
      uint8_t *buf = NULL;
      size_t len = 0;
      assert(edr_managed_bait_build_template(exts[i], &buf, &len) == 0);
      assert(buf != NULL && len >= 65536u);
      if (i == 0) {
        assert(memcmp(buf, "%PDF-1.4\n", 9) == 0);
        assert(strstr((const char *)buf + len - 16, "%%EOF") != NULL);
      } else {
        assert(buf[0] == 'P' && buf[1] == 'K' && buf[2] == 3 && buf[3] == 4);
      }
      free(buf);
    }
    uint8_t *legacy = NULL;
    size_t legacy_len = 0;
    assert(edr_managed_bait_build_template("/tmp/legacy.txt", &legacy, &legacy_len) == 0);
    assert(legacy_len == 42u);
    free(legacy);

    const char *reg_paths[] = {"/tmp/!00_Finance_Summary.xlsx"};
    edr_managed_bait_register_canary_paths(reg_paths, 1);
    assert(edr_managed_bait_is_active_canary_path("/tmp/!00_Finance_Summary.xlsx") == 1);
    assert(edr_managed_bait_is_active_canary_path("/tmp/other.xlsx") == 0);
    edr_managed_bait_register_canary_paths(NULL, 0);
    assert(edr_managed_bait_is_active_canary_path("/tmp/!00_Finance_Summary.xlsx") == 0);

    char auto_map[2048] = {0};
    int discovered = edr_managed_bait_auto_discover_mapping(auto_map, sizeof(auto_map));
    if (discovered > 0) {
      assert(strstr(auto_map, "!00_") != NULL);
    }
  }
  assert(rmdir(root) == 0);
  puts("PASS: single and multiple placements, real file changes, same-byte replacement, backup read, durable receipts");
  puts("PASS: localized filename and bounded check cadence");
  return 0;
}
