#ifndef EDR_HISTORY_ROLLBACK_PREFLIGHT_H
#define EDR_HISTORY_ROLLBACK_PREFLIGHT_H

/* A rollback runs the installed binary before stop and again after the writer
 * drains. Never create a key, open the SQLite pager or checkpoint the WAL.
 * Return 1 for a known newer format, -1 when compatibility is uncertain. */
#include "../storage/history_probe_file.h"

static int history_rollback_preflight(const char *path) {
  char sidecar[2048];
  unsigned char header[100];
  const char *engine = getenv("EDR_ORDINARY_HISTORY_ENGINE");
  const char *enabled = getenv("EDR_ORDINARY_HISTORY");
  if (!path || !path[0]) return -1;
  if (enabled && !strcmp(enabled, "1") && engine && !strcmp(engine, "dual")) return 1;
  int n = snprintf(sidecar, sizeof(sidecar), "%s.ordinary-history", path);
  if (n < 1 || (size_t)n + sizeof(".segments") > sizeof(sidecar)) return -1;
  memcpy(sidecar + n, ".segments", sizeof(".segments"));
  int found = history_probe_file(sidecar, NULL, 0);
  if (found) return found;
  sidecar[n] = 0;
  found = history_probe_file(sidecar, header, sizeof(header));
  if (found < 0) return -1;
  if (found) {
    /* The dual key domain always encrypts page one. The application marker
     * also rejects a plaintext export of the newer directory by itself. */
    return memcmp(header, "SQLite format 3", 16) != 0 || !memcmp(header + 68, "EDH1", 4);
  }
  const char *suffixes[] = {"-wal", "-journal", "-shm"};
  for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
    memcpy(sidecar + n, suffixes[i], strlen(suffixes[i]) + 1);
    if (history_probe_file(sidecar, NULL, 0)) return -1;
  }
  return 0;
}
#endif
