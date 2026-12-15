#ifndef EDR_PS4104_GENERATION_WIN_H
#define EDR_PS4104_GENERATION_WIN_H

#include "ps4104_reassembler.h"
#include "edr/behavior_record.h"
#include "edr/process_generation.h"
#include "edr/process_tree_cache.h"

/* Only established lifetimes may be used to group fragments. */
static inline void edr_ps_4104_generation(EdrPs4104Source *source, uint64_t ts) {
  (void)edr_pt_cache_generation_verified_at(source->pid, ts, &source->start_key,
                                             &source->creation_time);
}

/* A tree observation before the script ran may lack a covering lifetime.
 * Prove that exact event on one handle, outside the tree lock.
 * Never promote the PID alone or extend a shared lifetime from this event. */
static inline void edr_ps_4104_prove_single(EdrPs4104Source *source, uint64_t at) {
  uint64_t key, birth, observed, current_key, current_birth;
  if (edr_pt_cache_generation_candidate_at(source->pid, at, &key, &birth) != 0) return;

  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, source->pid);
  if (!process) return;
  int proved = edr_process_generation_validate_live(process, source->pid, key, &observed, NULL, 0) &&
               observed == birth &&
               edr_process_generation_prove_event_on_handle(process, birth, at);
  CloseHandle(process);
  if (!proved ||
      edr_pt_cache_generation_candidate_at(source->pid, at, &current_key, &current_birth) != 0 ||
      key != current_key || birth != current_birth) return;

  source->start_key = key;
  source->creation_time = birth;
}

static inline void edr_ps4104_bind_windows(EdrPs4104Reassembler *r) {
  r->resolve_generation = edr_ps_4104_generation;
  r->prove_single = edr_ps_4104_prove_single;
  r->stage_original = edr_behavior_stage_ps4104;
}

#endif
