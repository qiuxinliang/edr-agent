#ifndef EDR_FILE_OBJECT_BINDING_H
#define EDR_FILE_OBJECT_BINDING_H

#include "edr/file_key_lifetime.h"
#include <stddef.h>
#include <string.h>

/* A closed FileKey name is not authority over a newer, independently proven
 * FileObject lifetime. Conflicting live names must still fail closed. */
static inline const char *edr_file_mutation_binding_select(
    const char *key_path, const char *object_path, int key_rejected,
    int key_expired, int *conflict) {
  if (conflict) *conflict = 0;
  if (key_path && object_path) {
    const unsigned char *a = (const unsigned char *)key_path;
    const unsigned char *b = (const unsigned char *)object_path;
    while (*a && *b) {
      unsigned char ac = (*a >= 'A' && *a <= 'Z') ? (unsigned char)(*a + 32) : *a;
      unsigned char bc = (*b >= 'A' && *b <= 'Z') ? (unsigned char)(*b + 32) : *b;
      if (ac != bc) break;
      ++a; ++b;
    }
    if (*a || *b) {
      if (conflict) *conflict = 1;
      return NULL;
    }
  }
  if (key_path) return key_path;
  return (!key_rejected || key_expired) ? object_path : NULL;
}

/* Matches the maximum intact path admitted by EdrSensorInterestEvent. */
#define EDR_FILE_OBJECT_PATH_CAP 1024u
typedef enum {
  EDR_FILE_OBJECT_MISSING = 0,
  EDR_FILE_OBJECT_RESOLVED,
  EDR_FILE_OBJECT_CLOSED,
  EDR_FILE_OBJECT_PATH_UNAVAILABLE,
  EDR_FILE_OBJECT_CONFLICT,
  EDR_FILE_OBJECT_HISTORY_DISCARDED,
  EDR_FILE_OBJECT_UNKNOWN_BOUNDARY
} EdrFileObjectResolutionStatus;

typedef struct {
  uint64_t object;
  uint64_t opened_at;
  uint64_t closed_at;
  EdrFileObjectResolutionStatus status;
  char path[EDR_FILE_OBJECT_PATH_CAP];
} EdrFileObjectBinding;

typedef struct {
  size_t next;
  uint64_t discarded_through;
  uint64_t last_evicted_object;
  uint64_t last_evicted_at;
  uint64_t evictions;
} EdrFileObjectHistory;

typedef struct {
  EdrFileObjectResolutionStatus status;
  uint64_t opened_at;
  uint64_t closed_at;
} EdrFileObjectResolution;

static inline const char *edr_file_object_resolution_name(EdrFileObjectResolutionStatus status) {
  switch (status) {
    case EDR_FILE_OBJECT_RESOLVED: return "resolved";
    case EDR_FILE_OBJECT_CLOSED: return "lifetime_ended";
    case EDR_FILE_OBJECT_PATH_UNAVAILABLE: return "path_unavailable";
    case EDR_FILE_OBJECT_CONFLICT: return "same_time_conflict";
    case EDR_FILE_OBJECT_HISTORY_DISCARDED: return "object_history_discarded";
    case EDR_FILE_OBJECT_UNKNOWN_BOUNDARY: return "unidentified_boundary";
    default: return "no_retained_lifetime";
  }
}

/* Preserve the boundaries, but revoke only paths whose identity may have
 * been affected. object=0 denotes a genuinely unidentified provider boundary. */
static inline void edr_file_object_binding_quarantine(EdrFileObjectBinding *entries,
    size_t count, uint64_t object, uint64_t through, EdrFileObjectResolutionStatus status) {
  for (size_t i = 0; i < count; ++i) {
    EdrFileObjectBinding *entry = &entries[i];
    if ((!object || entry->object == object) && entry->opened_at && entry->opened_at <= through) {
      entry->path[0] = '\0';
      entry->status = status;
    }
  }
}

static inline void edr_file_object_binding_unknown_boundary(EdrFileObjectBinding *entries,
    size_t count, EdrFileObjectHistory *history, uint64_t at) {
  edr_file_object_binding_quarantine(entries, count, 0, at, EDR_FILE_OBJECT_UNKNOWN_BOUNDARY);
  if (at > history->discarded_through) history->discarded_through = at;
}

/* Caller serializes access and clears this session-local history on restart.
 * The object namespace is distinct from FileKey; never cast one into the other. */
static inline EdrFileObjectBinding *edr_file_object_binding_slot(
    EdrFileObjectBinding *entries, size_t count, EdrFileObjectHistory *history) {
  EdrFileObjectBinding *retired = NULL;
  uint64_t retired_at = UINT64_MAX;
  for (size_t i = 0; i < count; ++i) {
    EdrFileObjectBinding *entry = &entries[i];
    if (!entry->object) return entry;
    /* Closed boundaries must still advance the admission watermark when
     * removed. Prefer the oldest such fact over an intact open path; a
     * delayed Create/Close still quarantines older same-object residents. */
    if (entry->closed_at || entry->status != EDR_FILE_OBJECT_RESOLVED || !entry->path[0]) {
      uint64_t at = entry->closed_at > entry->opened_at ? entry->closed_at : entry->opened_at;
      if (!retired || at < retired_at) { retired = entry; retired_at = at; }
    }
  }
  if (!count) return NULL;
  EdrFileObjectBinding *slot = retired ? retired : &entries[history->next++ % count];
  uint64_t discarded = slot->closed_at > slot->opened_at ? slot->closed_at : slot->opened_at;
  /* Admission watermark prevents a discarded Close/reuse from being undone
   * by a delayed Create. Existing paths are revoked only for this object:
   * a known A eviction is not evidence against an intact B lifetime. */
  edr_file_object_binding_quarantine(entries, count, slot->object, discarded,
                                    EDR_FILE_OBJECT_HISTORY_DISCARDED);
  history->last_evicted_object = slot->object;
  history->last_evicted_at = discarded;
  history->evictions++;
  if (discarded > history->discarded_through) history->discarded_through = discarded;
  return slot;
}

static inline void edr_file_object_binding_open(EdrFileObjectBinding *entries,
    size_t count, EdrFileObjectHistory *history, uint64_t object, uint64_t at, const char *path) {
  EdrFileObjectBinding *slot = NULL;
  uint64_t end = 0u;
  if (!object || !at) return;
  if (at <= history->discarded_through) {
    for (size_t i = 0; i < count; ++i) {
      EdrFileObjectBinding *entry = &entries[i];
      if (entry->object == object && entry->opened_at == at) {
        if (entry->status == EDR_FILE_OBJECT_RESOLVED &&
            (!path || strcmp(entry->path, path) != 0)) {
          entry->path[0] = '\0';
          entry->status = EDR_FILE_OBJECT_CONFLICT;
        }
        return;
      }
    }
    /* Ignoring a late same-object Create would leave its older resident
     * lifetime usable after this newly observed reuse. */
    edr_file_object_binding_quarantine(entries, count, object, at,
                                      EDR_FILE_OBJECT_HISTORY_DISCARDED);
    return;
  }
  for (size_t i = 0; i < count; ++i) {
    EdrFileObjectBinding *entry = &entries[i];
    if (entry->object != object) continue;
    if (entry->opened_at == at) {
      /* Conflicting same-time deliveries remain quarantined, including after
       * another duplicate of the original name. */
      if (entry->status == EDR_FILE_OBJECT_RESOLVED &&
          (!path || strcmp(entry->path, path) != 0)) {
        entry->path[0] = '\0';
        entry->status = EDR_FILE_OBJECT_CONFLICT;
      }
      return;
    }
  }
  /* Reserve before bounding older lifetimes with this Create. Otherwise an
   * evicted old entry would carry the current at as a synthetic Close and
   * the admission floor would reject the very Create that established it. */
  slot = edr_file_object_binding_slot(entries, count, history);
  if (!slot) return;
  if (at <= history->discarded_through) {
    edr_file_object_binding_quarantine(entries, count, object, at,
                                      EDR_FILE_OBJECT_HISTORY_DISCARDED);
    memset(slot, 0, sizeof(*slot));
    return;
  }
  for (size_t i = 0; i < count; ++i) {
    EdrFileObjectBinding *entry = &entries[i];
    if (entry->object != object) continue;
    if (entry->opened_at) {
      entry->closed_at = edr_file_key_lifetime_end(entry->opened_at, entry->closed_at, at);
      end = edr_file_key_lifetime_end(at, end, entry->opened_at);
    } else if (entry->closed_at >= at && (!end || entry->closed_at < end)) {
      end = entry->closed_at;
    }
  }
  memset(slot, 0, sizeof(*slot));
  slot->object = object;
  slot->opened_at = at;
  slot->closed_at = end;
  slot->status = EDR_FILE_OBJECT_PATH_UNAVAILABLE;
  if (path && path[0] && strlen(path) < sizeof(slot->path)) {
    memcpy(slot->path, path, strlen(path) + 1u);
    slot->status = EDR_FILE_OBJECT_RESOLVED;
  }
}

static inline void edr_file_object_binding_close(EdrFileObjectBinding *entries,
    size_t count, EdrFileObjectHistory *history, uint64_t object, uint64_t at) {
  EdrFileObjectBinding *latest = NULL;
  if (!object || !at) return;
  if (at <= history->discarded_through) {
    edr_file_object_binding_quarantine(entries, count, object, at,
                                      EDR_FILE_OBJECT_HISTORY_DISCARDED);
    return;
  }
  for (size_t i = 0; i < count; ++i) {
    EdrFileObjectBinding *entry = &entries[i];
    if (entry->object != object || entry->opened_at > at) continue;
    if (!entry->opened_at && entry->closed_at == at) return;
    if (!latest || entry->opened_at > latest->opened_at) latest = entry;
  }
  if (latest && latest->opened_at) {
    if (!latest->closed_at || at < latest->closed_at) latest->closed_at = at;
  }
  /* Keep the closing event even when an older generation exists: a newer
   * Create can arrive after this Close and still needs the upper bound. */
  latest = edr_file_object_binding_slot(entries, count, history);
  if (!latest) return;
  memset(latest, 0, sizeof(*latest));
  if (at <= history->discarded_through) return;
  latest->object = object;
  latest->closed_at = at;
}

static inline const char *edr_file_object_binding_resolve_detail(
    const EdrFileObjectBinding *entries, size_t count, const EdrFileObjectHistory *history,
    uint64_t object, uint64_t at, EdrFileObjectResolution *detail) {
  const EdrFileObjectBinding *latest = NULL;
  (void)history; /* Admission floor is not a global invalidation of residents. */
  if (detail) memset(detail, 0, sizeof(*detail));
  if (!object || !at) return NULL;
  for (size_t i = 0; i < count; ++i) {
    const EdrFileObjectBinding *entry = &entries[i];
    if (entry->object != object || !entry->opened_at || entry->opened_at > at) continue;
    if (!latest || entry->opened_at > latest->opened_at) latest = entry;
  }
  if (!latest) return NULL;
  EdrFileObjectResolutionStatus status = latest->status;
  if (status == EDR_FILE_OBJECT_RESOLVED &&
      !edr_file_key_lifetime_contains(latest->opened_at, latest->closed_at, at))
    status = EDR_FILE_OBJECT_CLOSED;
  if (detail) {
    detail->status = status;
    detail->opened_at = latest->opened_at;
    detail->closed_at = latest->closed_at;
  }
  return status == EDR_FILE_OBJECT_RESOLVED && latest->path[0] ? latest->path : NULL;
}

static inline const char *edr_file_object_binding_resolve(
    const EdrFileObjectBinding *entries, size_t count, const EdrFileObjectHistory *history,
    uint64_t object, uint64_t at) {
  return edr_file_object_binding_resolve_detail(entries, count, history, object, at, NULL);
}

/* Optional O(1)-lookup / O(log N)-eviction index over a caller-owned
 * EdrFileObjectBinding array. Preserves the exact admission watermark,
 * per-object quarantine, conflict and oldest-retired eviction semantics of
 * the unindexed functions above. Zero heap allocation; caller serializes. */
#define EDR_FILE_OBJECT_IDX_NONE UINT32_MAX

typedef struct {
  uint32_t *buckets;
  size_t bucket_mask; /* bucket_count - 1; bucket_count must be power of two */
  uint32_t *hash_next;
  uint32_t *heap_slot;
  uint64_t *heap_at;
  int32_t *heap_pos;
  size_t capacity;
  size_t used_high_water;
  size_t heap_size;
} EdrFileObjectIndex;

static inline size_t edr_file_object_index_bucket(const EdrFileObjectIndex *idx, uint64_t object) {
  uint64_t h = object;
  h ^= h >> 33u;
  h *= 0xff51afd7ed558ccdULL;
  h ^= h >> 33u;
  h *= 0xc4ceb9fe1a85ec53ULL;
  h ^= h >> 33u;
  return (size_t)(h & (uint64_t)idx->bucket_mask);
}

static inline void edr_file_object_index_reset(EdrFileObjectIndex *idx) {
  size_t bucket_count;
  if (!idx || !idx->buckets || !idx->hash_next || !idx->heap_slot || !idx->heap_at || !idx->heap_pos) {
    return;
  }
  bucket_count = idx->bucket_mask + 1u;
  for (size_t i = 0u; i < bucket_count; ++i) idx->buckets[i] = EDR_FILE_OBJECT_IDX_NONE;
  for (size_t i = 0u; i < idx->capacity; ++i) {
    idx->hash_next[i] = EDR_FILE_OBJECT_IDX_NONE;
    idx->heap_pos[i] = -1;
  }
  idx->used_high_water = 0u;
  idx->heap_size = 0u;
}

static inline int edr_file_object_entry_is_retired(const EdrFileObjectBinding *entry) {
  return entry->object &&
         (entry->closed_at || entry->status != EDR_FILE_OBJECT_RESOLVED || !entry->path[0]);
}

static inline uint64_t edr_file_object_entry_retired_at(const EdrFileObjectBinding *entry) {
  return entry->closed_at > entry->opened_at ? entry->closed_at : entry->opened_at;
}

static inline void edr_file_object_heap_swap(EdrFileObjectIndex *idx, size_t a, size_t b) {
  uint32_t sa = idx->heap_slot[a];
  uint32_t sb = idx->heap_slot[b];
  uint64_t ta = idx->heap_at[a];
  uint64_t tb = idx->heap_at[b];
  idx->heap_slot[a] = sb;
  idx->heap_slot[b] = sa;
  idx->heap_at[a] = tb;
  idx->heap_at[b] = ta;
  idx->heap_pos[sa] = (int32_t)b;
  idx->heap_pos[sb] = (int32_t)a;
}

static inline void edr_file_object_heap_sift_up(EdrFileObjectIndex *idx, size_t pos) {
  while (pos > 0u) {
    size_t parent = (pos - 1u) / 2u;
    if (idx->heap_at[parent] < idx->heap_at[pos] ||
        (idx->heap_at[parent] == idx->heap_at[pos] &&
         idx->heap_slot[parent] <= idx->heap_slot[pos])) {
      break;
    }
    edr_file_object_heap_swap(idx, parent, pos);
    pos = parent;
  }
}

static inline void edr_file_object_heap_sift_down(EdrFileObjectIndex *idx, size_t pos) {
  for (;;) {
    size_t left = pos * 2u + 1u;
    size_t right = left + 1u;
    size_t smallest = pos;
    if (left < idx->heap_size &&
        (idx->heap_at[left] < idx->heap_at[smallest] ||
         (idx->heap_at[left] == idx->heap_at[smallest] &&
          idx->heap_slot[left] < idx->heap_slot[smallest]))) {
      smallest = left;
    }
    if (right < idx->heap_size &&
        (idx->heap_at[right] < idx->heap_at[smallest] ||
         (idx->heap_at[right] == idx->heap_at[smallest] &&
          idx->heap_slot[right] < idx->heap_slot[smallest]))) {
      smallest = right;
    }
    if (smallest == pos) break;
    edr_file_object_heap_swap(idx, pos, smallest);
    pos = smallest;
  }
}

static inline void edr_file_object_heap_remove(EdrFileObjectIndex *idx, uint32_t slot) {
  int32_t pos = idx->heap_pos[slot];
  if (pos < 0) return;
  size_t upos = (size_t)pos;
  size_t last = --idx->heap_size;
  idx->heap_pos[slot] = -1;
  if (upos == last) return;
  idx->heap_slot[upos] = idx->heap_slot[last];
  idx->heap_at[upos] = idx->heap_at[last];
  idx->heap_pos[idx->heap_slot[upos]] = (int32_t)upos;
  edr_file_object_heap_sift_up(idx, upos);
  edr_file_object_heap_sift_down(idx, upos);
}

static inline void edr_file_object_heap_set(EdrFileObjectIndex *idx, uint32_t slot, uint64_t at) {
  int32_t pos = idx->heap_pos[slot];
  if (pos < 0) {
    size_t n = idx->heap_size++;
    idx->heap_slot[n] = slot;
    idx->heap_at[n] = at;
    idx->heap_pos[slot] = (int32_t)n;
    edr_file_object_heap_sift_up(idx, n);
    return;
  }
  size_t upos = (size_t)pos;
  uint64_t prev = idx->heap_at[upos];
  idx->heap_at[upos] = at;
  if (at < prev) edr_file_object_heap_sift_up(idx, upos);
  else if (at > prev) edr_file_object_heap_sift_down(idx, upos);
}

static inline void edr_file_object_index_sync_retired(
    EdrFileObjectIndex *idx, const EdrFileObjectBinding *entries, uint32_t slot) {
  if (edr_file_object_entry_is_retired(&entries[slot])) {
    edr_file_object_heap_set(idx, slot, edr_file_object_entry_retired_at(&entries[slot]));
  } else {
    edr_file_object_heap_remove(idx, slot);
  }
}

static inline void edr_file_object_index_hash_remove(
    EdrFileObjectIndex *idx, uint64_t object, uint32_t slot) {
  if (!object) return;
  size_t b = edr_file_object_index_bucket(idx, object);
  uint32_t *link = &idx->buckets[b];
  while (*link != EDR_FILE_OBJECT_IDX_NONE) {
    if (*link == slot) {
      *link = idx->hash_next[slot];
      idx->hash_next[slot] = EDR_FILE_OBJECT_IDX_NONE;
      return;
    }
    link = &idx->hash_next[*link];
  }
}

static inline void edr_file_object_index_hash_insert(
    EdrFileObjectIndex *idx, uint64_t object, uint32_t slot) {
  if (!object) return;
  size_t b = edr_file_object_index_bucket(idx, object);
  idx->hash_next[slot] = idx->buckets[b];
  idx->buckets[b] = slot;
}

static inline void edr_file_object_index_quarantine(
    EdrFileObjectBinding *entries, EdrFileObjectIndex *idx, uint64_t object,
    uint64_t through, EdrFileObjectResolutionStatus status) {
  if (!object) {
    for (size_t i = 0u; i < idx->used_high_water; ++i) {
      EdrFileObjectBinding *entry = &entries[i];
      if (entry->object && entry->opened_at && entry->opened_at <= through) {
        entry->path[0] = '\0';
        entry->status = status;
        edr_file_object_index_sync_retired(idx, entries, (uint32_t)i);
      }
    }
    return;
  }
  size_t b = edr_file_object_index_bucket(idx, object);
  for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
    EdrFileObjectBinding *entry = &entries[s];
    if (entry->object == object && entry->opened_at && entry->opened_at <= through) {
      entry->path[0] = '\0';
      entry->status = status;
      edr_file_object_index_sync_retired(idx, entries, s);
    }
  }
}

static inline void edr_file_object_index_unknown_boundary(
    EdrFileObjectBinding *entries, EdrFileObjectIndex *idx,
    EdrFileObjectHistory *history, uint64_t at) {
  edr_file_object_index_quarantine(entries, idx, 0u, at, EDR_FILE_OBJECT_UNKNOWN_BOUNDARY);
  if (at > history->discarded_through) history->discarded_through = at;
}

static inline uint32_t edr_file_object_index_alloc_slot(
    EdrFileObjectBinding *entries, EdrFileObjectIndex *idx, EdrFileObjectHistory *history) {
  if (!idx->capacity) return EDR_FILE_OBJECT_IDX_NONE;
  if (idx->used_high_water < idx->capacity) {
    return (uint32_t)idx->used_high_water++;
  }
  uint32_t slot = idx->heap_size > 0u
      ? idx->heap_slot[0]
      : (uint32_t)(history->next++ % idx->capacity);
  EdrFileObjectBinding *target = &entries[slot];
  if (!target->object) {
    edr_file_object_heap_remove(idx, slot);
    memset(target, 0, sizeof(*target));
    return slot;
  }
  uint64_t old_object = target->object;
  uint64_t discarded = target->closed_at > target->opened_at ? target->closed_at : target->opened_at;
  edr_file_object_index_quarantine(entries, idx, old_object, discarded,
                                     EDR_FILE_OBJECT_HISTORY_DISCARDED);
  history->last_evicted_object = old_object;
  history->last_evicted_at = discarded;
  history->evictions++;
  if (discarded > history->discarded_through) history->discarded_through = discarded;
  edr_file_object_heap_remove(idx, slot);
  edr_file_object_index_hash_remove(idx, old_object, slot);
  memset(target, 0, sizeof(*target));
  return slot;
}

static inline void edr_file_object_index_open(
    EdrFileObjectBinding *entries, EdrFileObjectIndex *idx, EdrFileObjectHistory *history,
    uint64_t object, uint64_t at, const char *path) {
  uint32_t slot;
  uint64_t end = 0u;
  size_t b;
  if (!object || !at || !idx->capacity) return;
  b = edr_file_object_index_bucket(idx, object);
  if (at <= history->discarded_through) {
    for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
      EdrFileObjectBinding *entry = &entries[s];
      if (entry->object == object && entry->opened_at == at) {
        if (entry->status == EDR_FILE_OBJECT_RESOLVED &&
            (!path || strcmp(entry->path, path) != 0)) {
          entry->path[0] = '\0';
          entry->status = EDR_FILE_OBJECT_CONFLICT;
          edr_file_object_index_sync_retired(idx, entries, s);
        }
        return;
      }
    }
    edr_file_object_index_quarantine(entries, idx, object, at, EDR_FILE_OBJECT_HISTORY_DISCARDED);
    return;
  }
  for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
    EdrFileObjectBinding *entry = &entries[s];
    if (entry->object != object) continue;
    if (entry->opened_at == at) {
      if (entry->status == EDR_FILE_OBJECT_RESOLVED &&
          (!path || strcmp(entry->path, path) != 0)) {
        entry->path[0] = '\0';
        entry->status = EDR_FILE_OBJECT_CONFLICT;
        edr_file_object_index_sync_retired(idx, entries, s);
      }
      return;
    }
  }
  slot = edr_file_object_index_alloc_slot(entries, idx, history);
  if (slot == EDR_FILE_OBJECT_IDX_NONE) return;
  if (at <= history->discarded_through) {
    edr_file_object_index_quarantine(entries, idx, object, at, EDR_FILE_OBJECT_HISTORY_DISCARDED);
    memset(&entries[slot], 0, sizeof(entries[slot]));
    edr_file_object_heap_set(idx, slot, 0u);
    return;
  }
  for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
    EdrFileObjectBinding *entry = &entries[s];
    if (entry->object != object) continue;
    if (entry->opened_at) {
      entry->closed_at = edr_file_key_lifetime_end(entry->opened_at, entry->closed_at, at);
      end = edr_file_key_lifetime_end(at, end, entry->opened_at);
      edr_file_object_index_sync_retired(idx, entries, s);
    } else if (entry->closed_at >= at && (!end || entry->closed_at < end)) {
      end = entry->closed_at;
    }
  }
  EdrFileObjectBinding *dst = &entries[slot];
  memset(dst, 0, sizeof(*dst));
  dst->object = object;
  dst->opened_at = at;
  dst->closed_at = end;
  dst->status = EDR_FILE_OBJECT_PATH_UNAVAILABLE;
  if (path && path[0] && strlen(path) < sizeof(dst->path)) {
    memcpy(dst->path, path, strlen(path) + 1u);
    dst->status = EDR_FILE_OBJECT_RESOLVED;
  }
  edr_file_object_index_hash_insert(idx, object, slot);
  edr_file_object_index_sync_retired(idx, entries, slot);
}

static inline void edr_file_object_index_close(
    EdrFileObjectBinding *entries, EdrFileObjectIndex *idx, EdrFileObjectHistory *history,
    uint64_t object, uint64_t at) {
  uint32_t latest_slot = EDR_FILE_OBJECT_IDX_NONE;
  uint64_t latest_opened = 0u;
  uint32_t slot;
  size_t b;
  if (!object || !at || !idx->capacity) return;
  if (at <= history->discarded_through) {
    edr_file_object_index_quarantine(entries, idx, object, at, EDR_FILE_OBJECT_HISTORY_DISCARDED);
    return;
  }
  b = edr_file_object_index_bucket(idx, object);
  for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
    const EdrFileObjectBinding *entry = &entries[s];
    if (entry->object != object || entry->opened_at > at) continue;
    if (!entry->opened_at && entry->closed_at == at) return;
    if (latest_slot == EDR_FILE_OBJECT_IDX_NONE || entry->opened_at > latest_opened) {
      latest_slot = s;
      latest_opened = entry->opened_at;
    }
  }
  if (latest_slot != EDR_FILE_OBJECT_IDX_NONE && entries[latest_slot].opened_at) {
    if (!entries[latest_slot].closed_at || at < entries[latest_slot].closed_at) {
      entries[latest_slot].closed_at = at;
      edr_file_object_index_sync_retired(idx, entries, latest_slot);
    }
  }
  slot = edr_file_object_index_alloc_slot(entries, idx, history);
  if (slot == EDR_FILE_OBJECT_IDX_NONE) return;
  memset(&entries[slot], 0, sizeof(entries[slot]));
  if (at <= history->discarded_through) {
    edr_file_object_heap_set(idx, slot, 0u);
    return;
  }
  entries[slot].object = object;
  entries[slot].closed_at = at;
  edr_file_object_index_hash_insert(idx, object, slot);
  edr_file_object_index_sync_retired(idx, entries, slot);
}

static inline const char *edr_file_object_index_resolve_detail(
    const EdrFileObjectBinding *entries, const EdrFileObjectIndex *idx,
    const EdrFileObjectHistory *history, uint64_t object, uint64_t at,
    EdrFileObjectResolution *detail) {
  const EdrFileObjectBinding *latest = NULL;
  size_t b;
  (void)history;
  if (detail) memset(detail, 0, sizeof(*detail));
  if (!object || !at || !idx->buckets) return NULL;
  b = edr_file_object_index_bucket(idx, object);
  for (uint32_t s = idx->buckets[b]; s != EDR_FILE_OBJECT_IDX_NONE; s = idx->hash_next[s]) {
    const EdrFileObjectBinding *entry = &entries[s];
    if (entry->object != object || !entry->opened_at || entry->opened_at > at) continue;
    if (!latest || entry->opened_at > latest->opened_at) latest = entry;
  }
  if (!latest) return NULL;
  EdrFileObjectResolutionStatus status = latest->status;
  if (status == EDR_FILE_OBJECT_RESOLVED &&
      !edr_file_key_lifetime_contains(latest->opened_at, latest->closed_at, at))
    status = EDR_FILE_OBJECT_CLOSED;
  if (detail) {
    detail->status = status;
    detail->opened_at = latest->opened_at;
    detail->closed_at = latest->closed_at;
  }
  return status == EDR_FILE_OBJECT_RESOLVED && latest->path[0] ? latest->path : NULL;
}
#endif
