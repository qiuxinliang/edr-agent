#ifndef EDR_LINUX_FILE_WRITER_STATUS_H
#define EDR_LINUX_FILE_WRITER_STATUS_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef struct {
  char state[16];
  char cause[32];
  unsigned scope_count;
  uint8_t dropped_unknown;
  uint64_t events, dropped;
} EdrLinuxFileWriterStatus;

/* Closed vocabulary for both the local sidecar and the egress projection. */
static inline int edr_linux_writer_state(const char *s) {
  return s && (!strcmp(s, "ready") || !strcmp(s, "unsupported") ||
               !strcmp(s, "degraded") || !strcmp(s, "stopped"));
}
static inline int edr_linux_writer_probe_cause(const char *s) {
  static const char *const causes[] = {"ok","helper_missing","object_untrusted","scope_unavailable",
    "kernel_hook_unavailable","kernel_btf_unavailable","kernel_symbol_unavailable","load_failed",
    "attach_failed","initialization_timeout","output_failed","event_dropped",
    "scope_partial","scope_uncertain","stats_unavailable","stopped"};
  if (s) for (size_t i = 0; i < sizeof(causes)/sizeof(causes[0]); i++)
    if (!strcmp(s, causes[i])) return 1;
  return 0;
}
static inline int edr_linux_writer_health_cause(const char *s) {
  return edr_linux_writer_probe_cause(s) ||
      (s && (!strcmp(s, "status_stale") || !strcmp(s, "awaiting_status") || !strcmp(s, "probe_disconnected")));
}
#endif
