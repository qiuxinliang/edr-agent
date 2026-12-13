#ifndef EDR_ETW_LOSS_H
#define EDR_ETW_LOSS_H

#include "edr/collector.h"

typedef struct {
  uint64_t generation, events, buffers;
  int64_t observed_ns;
} EdrEtwLossCursor;

/* The signed v1 receipt allows one ETW reason and requires a positive
 * count. Prefer the event delta. A buffer-only gap has unknown event count,
 * so report one inexact occurrence, never a sum of different units.
 * Call with a copy of the cursor and commit only after a successful write. */
static inline uint64_t edr_etw_loss_observe(EdrEtwLossCursor *cursor,
                                           const EdrCollectorHealth *ch,
                                           int64_t now_ns, int64_t *from_ns,
                                           int *count_exact) {
  *count_exact = 0;
  *from_ns = now_ns;
  if (!ch->etw_loss_available || !ch->etw_session_generation || now_ns <= 0)
    return 0u;
  int same = cursor->generation == ch->etw_session_generation;
  int64_t start = same ? cursor->observed_ns : (int64_t)ch->etw_session_start_ns;
  if (start > 0 && start <= now_ns) *from_ns = start;
  uint64_t events = ch->etw_events_lost;
  uint64_t buffers = ch->etw_buffers_lost;
  int regressed = same && (events < cursor->events || buffers < cursor->buffers);
  if (same && events >= cursor->events) events -= cursor->events;
  if (same && buffers >= cursor->buffers) buffers -= cursor->buffers;
  cursor->generation = ch->etw_session_generation;
  cursor->events = ch->etw_events_lost;
  cursor->buffers = ch->etw_buffers_lost;
  cursor->observed_ns = now_ns;
  *count_exact = events && !buffers && !regressed;
  return events ? events : (buffers ? 1u : 0u);
}

#endif
