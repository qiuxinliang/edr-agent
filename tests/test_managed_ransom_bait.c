#include "edr/managed_ransom_bait.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <direct.h>
#define rmdir _rmdir
#else
#include <unistd.h>
#endif

static void write_contents(const char *path, const char *contents) {
  FILE *file = fopen(path, "wb");
  assert(file);
  assert(fputs(contents, file) >= 0);
  assert(fclose(file) == 0);
}

int main(void) {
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
  assert(remove(state) == 0 && remove(conflict) == 0 && rmdir(root) == 0);
  puts("PASS: authorized placement, no overwrite, real content change, missing file, durable receipt, invalid path and state");
  return 0;
}
