#include "edr/managed_ransom_bait.h"
#include "edr/forensic_path.h"
#include "edr/sha256.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <io.h>
#else
#include <unistd.h>
#endif

/* Stable contents permit recovery after creation but before the receipt was
 * committed. The file contains no host identity, user data, or executable code. */
static const char bait_contents[] = "Office supplies\nPaper, envelopes, folders\n";

typedef struct {
  char bait_id[65];
  uint64_t last_trigger_ms;
  unsigned last_mutation;
  unsigned active_mutation;
} BaitState;

enum { BAIT_INTACT, BAIT_MODIFIED, BAIT_MISSING };

static int local_absolute_path(const char *path) {
  if (!path || !path[0] || strlen(path) >= 1024u) return 0;
#ifdef _WIN32
  if (strlen(path) < 4u || path[1] != ':' || (path[2] != '\\' && path[2] != '/')) return 0;
  char root[] = {path[0], ':', '\\', 0};
  return GetDriveTypeA(root) == DRIVE_FIXED;
#else
  return path[0] == '/';
#endif
}

static int finish_write(FILE *file, int written) {
  int ok = written && fflush(file) == 0;
#ifdef _WIN32
  if (ok) ok = _commit(_fileno(file)) == 0;
#else
  if (ok) ok = fsync(fileno(file)) == 0;
#endif
  return fclose(file) == 0 && ok;
}

/* Returns 1 for absent state, 0 for a valid record and -1 on I/O or an
 * invalid record. A corrupt record must never authorize redeployment. */
static int read_state(EdrForensicPath *path, BaitState *state) {
  uint64_t size;
  int rc = edr_forensic_path_size(path, &size);
  if (rc != 0) return rc;
  char data[128];
  if (!size || size >= sizeof(data)) return -1;
  FILE *file = edr_forensic_path_file(path, "rb");
  if (!file) return -1;
  size_t read = fread(data, 1, sizeof(data) - 1, file);
  int ok = !ferror(file) && read == size && feof(file);
  if (fclose(file) != 0 || !ok) return -1;
  data[read] = 0;
  int parsed = 0;
  if (sscanf(data, "v1 %64[0-9a-f] %" SCNu64 " %u %u\n%n", state->bait_id,
             &state->last_trigger_ms, &state->last_mutation, &state->active_mutation, &parsed) != 4 ||
      (size_t)parsed != read || strlen(state->bait_id) != 64u ||
      state->last_mutation > BAIT_MISSING || state->active_mutation > BAIT_MISSING ||
      (state->last_trigger_ms == 0u) != (state->last_mutation == BAIT_INTACT) ||
      (state->active_mutation && state->active_mutation != state->last_mutation)) return -1;
  return 0;
}

static int save_state(EdrForensicPath *path, const char *state_path, const BaitState *state) {
  char temporary_path[1100];
  int len = snprintf(temporary_path, sizeof(temporary_path), "%s.tmp", state_path);
  EdrForensicPath *temporary = NULL;
  if (len <= 0 || (size_t)len >= sizeof(temporary_path) ||
      edr_forensic_path_acquire(temporary_path, 0, &temporary) != 0) return 0;
  /* Only the Agent's private state directory contains this scratch file. */
  (void)edr_forensic_path_remove_temp(temporary);
  FILE *file = edr_forensic_path_file(temporary, "wbx");
  const int created = file != NULL;
  int ok = file && finish_write(file, fprintf(file, "v1 %s %" PRIu64 " %u %u\n", state->bait_id,
                                state->last_trigger_ms, state->last_mutation, state->active_mutation) > 0);
  if (ok) ok = edr_forensic_path_move(temporary, path, 1) == 0;
  if (!ok && created) (void)edr_forensic_path_remove_temp(temporary);
  edr_forensic_path_release(temporary);
  return ok;
}

static int inspect_bait(EdrForensicPath *target) {
  uint64_t bytes;
  int rc = edr_forensic_path_size(target, &bytes);
  if (rc != 0) return rc == 1 ? BAIT_MISSING : -1;
  if (bytes != sizeof(bait_contents) - 1u) return BAIT_MODIFIED;
  FILE *file = edr_forensic_path_file(target, "rb");
  if (!file) return -1;
  char data[sizeof(bait_contents)];
  size_t n = fread(data, 1, sizeof(data), file);
  int ok = !ferror(file);
  if (fclose(file) != 0 || !ok) return -1;
  return n == sizeof(bait_contents) - 1u && !memcmp(data, bait_contents, n) ? BAIT_INTACT : BAIT_MODIFIED;
}

static const char *mutation_name(unsigned mutation) {
  return mutation == BAIT_MISSING ? "missing" : mutation == BAIT_MODIFIED ? "modified" : "";
}

void edr_managed_ransom_bait_check(EdrManagedRansomBait *result, const char *path,
                                 const char *state_path, const char *tenant_id,
                                 const char *endpoint_id, uint64_t now_ms) {
  *result = (EdrManagedRansomBait){.status = "not_configured", .last_mutation = "", .checked_at_ms = now_ms};
  if (!path || !path[0]) return;
  result->status = "invalid_location";
  EdrForensicPath *target = NULL, *receipt = NULL;
  if (!local_absolute_path(path) || edr_forensic_path_acquire(path, 0, &target) != 0) return;
  const char *target_path = edr_forensic_path_text(target);
  char id[65];
  char identity[1400];
  int identity_len = snprintf(identity, sizeof(identity), "%s%c%s%c%s", tenant_id, 0, endpoint_id, 0, target_path);
  result->status = "state_unavailable";
  /* Re-enrollment must not expose a prior tenant or endpoint's observations. */
  if (identity_len < 0 || (size_t)identity_len >= sizeof(identity) ||
      edr_sha256_hex((const uint8_t *)identity, (size_t)identity_len, id) != 0 ||
      edr_forensic_path_acquire(state_path, 0, &receipt) != 0) goto done;
  /* Pin the state parent while publishing a durable change. A placement may
   * never occupy either the receipt or its reserved temporary pathname. */
  edr_forensic_path_pin(receipt);
  const char *receipt_path = edr_forensic_path_text(receipt);
  size_t receipt_len = strlen(receipt_path);
#ifdef _WIN32
  int reserved = _stricmp(target_path, receipt_path) == 0 ||
      (_strnicmp(target_path, receipt_path, receipt_len) == 0 && _stricmp(target_path + receipt_len, ".tmp") == 0);
#else
  int reserved = strcmp(target_path, receipt_path) == 0 ||
      (strncmp(target_path, receipt_path, receipt_len) == 0 && strcmp(target_path + receipt_len, ".tmp") == 0);
#endif
  if (reserved) goto done;
  BaitState state = {0};
  int state_rc = read_state(receipt, &state);
  if (state_rc < 0) goto done;
  int new_location = state_rc == 1 || strcmp(id, state.bait_id) != 0;
  result->status = "check_unavailable";
  int observed = inspect_bait(target);
  if (observed < 0) goto done;
  if (new_location) {
    result->status = "location_conflict";
    if (observed == BAIT_MODIFIED) goto done;
    if (observed == BAIT_MISSING) {
      result->status = "create_failed";
      FILE *file = edr_forensic_path_file(target, "wbx");
      if (!file || !finish_write(file, fwrite(bait_contents, 1, sizeof(bait_contents) - 1, file) ==
                                 sizeof(bait_contents) - 1) ||
          edr_forensic_path_sync_parent(target) != 0 || inspect_bait(target) != BAIT_INTACT) goto done;
      observed = BAIT_INTACT;
    }
    memset(&state, 0, sizeof(state));
    memcpy(state.bait_id, id, sizeof(id));
  }
  int changed = state.active_mutation != (unsigned)observed;
  if (changed && observed != BAIT_INTACT) {
    state.last_mutation = (unsigned)observed;
    state.last_trigger_ms = now_ms;
  }
  state.active_mutation = (unsigned)observed;
  if (new_location || changed) {
    result->status = "state_unavailable";
    if (!save_state(receipt, state_path, &state)) goto done;
  }
  memcpy(result->bait_id, id, sizeof(id));
  result->status = observed == BAIT_INTACT ? "monitoring" : mutation_name((unsigned)observed);
  result->last_trigger_ms = state.last_trigger_ms;
  result->last_mutation = mutation_name(state.last_mutation);
done:
  edr_forensic_path_release(receipt);
  edr_forensic_path_release(target);
}
