#include "edr/file_object_binding.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

void edr_test_file_object_binding_contract(void);

static void test_unrelated_eviction(size_t count, uint64_t close_at) {
  EdrFileObjectBinding *entries = calloc(count, sizeof(*entries));
  EdrFileObjectHistory history = {0};
  assert(entries);
  edr_file_object_binding_close(entries, count, &history, 11, close_at);
  edr_file_object_binding_open(entries, count, &history, 22, 200, "C:\\Fixture\\target.txt");
  for (size_t i = 2; i < count; ++i)
    edr_file_object_binding_open(entries, count, &history, 100 + i, 500 + i,
                                "C:\\Fixture\\other.txt");
  assert(edr_file_object_binding_resolve(entries, count, &history, 22, 10000));
  edr_file_object_binding_open(entries, count, &history, 99999, 9000, "C:\\Fixture\\new.txt");
  assert(entries[1].object == 22 && entries[1].opened_at == 200 && !entries[1].closed_at);
  /* Eviction affected object11, not the still-open resident object22. */
  assert(edr_file_object_binding_resolve(entries, count, &history, 22, 10000));
  /* A delayed boundary must still retire that resident, even below the
   * admission watermark left by unrelated traffic. */
  edr_file_object_binding_close(entries, count, &history, 22, 300);
  assert(!edr_file_object_binding_resolve(entries, count, &history, 22, 10000));
  free(entries);
}

static void test_new_generation_does_not_evict_its_own_boundary(void) {
  EdrFileObjectBinding entries[2] = {{0}};
  EdrFileObjectHistory history = {0};
  edr_file_object_binding_open(entries, 2, &history, 11, 100, "old");
  edr_file_object_binding_open(entries, 2, &history, 22, 200, "other");
  assert(history.next == 0 && entries[0].object == 11);
  edr_file_object_binding_open(entries, 2, &history, 11, 300, "new");
  const char *path = edr_file_object_binding_resolve(entries, 2, &history, 11, 350);
  assert(path && strcmp(path, "new") == 0);
  assert(history.discarded_through == 100 && history.discarded_through < 300);
  /* Delayed old metadata cannot replace the accepted new generation. */
  edr_file_object_binding_open(entries, 2, &history, 11, 100, "old");
  path = edr_file_object_binding_resolve(entries, 2, &history, 11, 350);
  assert(path && strcmp(path, "new") == 0);
  assert(!edr_file_object_binding_resolve(entries, 2, &history, 11, 150));
}

static void test_scoped_history_and_diagnostics(void) {
  EdrFileObjectBinding entries[4] = {{0}};
  EdrFileObjectHistory history = {0};
  EdrFileObjectResolution detail;
  edr_file_object_binding_close(entries, 4, &history, 11, 400);
  edr_file_object_binding_open(entries, 4, &history, 22, 200, "target");
  edr_file_object_binding_open(entries, 4, &history, 33, 500, "other");
  edr_file_object_binding_open(entries, 4, &history, 44, 600, "other");
  edr_file_object_binding_open(entries, 4, &history, 55, 700, "other");
  assert(history.evictions == 1 && history.last_evicted_object == 11);
  assert(history.last_evicted_at == 400 && history.discarded_through == 400);
  /* Duplicate resident Create does not revoke its already proven path. */
  edr_file_object_binding_open(entries, 4, &history, 22, 200, "target");
  assert(edr_file_object_binding_resolve_detail(entries, 4, &history, 22, 800, &detail));
  assert(detail.status == EDR_FILE_OBJECT_RESOLVED && detail.opened_at == 200);
  /* A delayed NEW generation below the floor cannot leave the older path live. */
  edr_file_object_binding_open(entries, 4, &history, 22, 300, "reuse");
  assert(!edr_file_object_binding_resolve_detail(entries, 4, &history, 22, 800, &detail));
  assert(detail.status == EDR_FILE_OBJECT_HISTORY_DISCARDED);
  edr_file_object_binding_open(entries, 4, &history, 22, 200, "target");
  assert(!edr_file_object_binding_resolve(entries, 4, &history, 22, 800));

  edr_file_object_binding_open(entries, 4, &history, 22, 900, "fresh");
  edr_file_object_binding_close(entries, 4, &history, 22, 300);
  assert(edr_file_object_binding_resolve(entries, 4, &history, 22, 950));
  /* Unknown identity is still global, and a duplicate cannot undo it. */
  edr_file_object_binding_unknown_boundary(entries, 4, &history, 1000);
  edr_file_object_binding_open(entries, 4, &history, 22, 900, "fresh");
  assert(!edr_file_object_binding_resolve_detail(entries, 4, &history, 22, 1100, &detail));
  assert(detail.status == EDR_FILE_OBJECT_UNKNOWN_BOUNDARY);
  assert(strcmp(edr_file_object_resolution_name(detail.status), "unidentified_boundary") == 0);
  edr_file_object_binding_open(entries, 4, &history, 22, 1200, "new_epoch_fact");
  assert(edr_file_object_binding_resolve(entries, 4, &history, 22, 1250));
  edr_file_object_binding_close(entries, 4, &history, 22, 1300);
  assert(!edr_file_object_binding_resolve_detail(entries, 4, &history, 22, 1300, &detail));
  assert(detail.status == EDR_FILE_OBJECT_CLOSED && detail.closed_at == 1300);
  assert(!edr_file_object_binding_resolve_detail(entries, 4, &history, 999, 1300, &detail));
  assert(detail.status == EDR_FILE_OBJECT_MISSING && !detail.opened_at);
}

/* Compare pressure against the same observed history without eviction. A
 * bounded cache may withhold evidence, but must never invent a usable path
 * or resurrect another lifetime. Exhaust all 720 arrival orders at 2/4 slots. */
static void check_arrival_order(const unsigned *order, size_t capacity) {
  EdrFileObjectBinding bounded[4] = {{0}}, retained[16] = {{0}};
  EdrFileObjectHistory small = {0}, full = {0};
  static const uint64_t objects[] = {11,11,11,11,22,22};
  static const uint64_t times[] = {100,200,300,400,150,350};
  static const char *const paths[] = {"A",NULL,"B",NULL,"C",NULL};
  for (size_t step = 0; step < 6; ++step) {
    unsigned e = order[step];
    if (paths[e]) {
      edr_file_object_binding_open(bounded, capacity, &small, objects[e], times[e], paths[e]);
      edr_file_object_binding_open(retained, 16, &full, objects[e], times[e], paths[e]);
    } else {
      edr_file_object_binding_close(bounded, capacity, &small, objects[e], times[e]);
      edr_file_object_binding_close(retained, 16, &full, objects[e], times[e]);
    }
    for (uint64_t object = 11; object <= 22; object += 11)
      for (uint64_t at = 100; at <= 450; at += 25) {
        const char *actual = edr_file_object_binding_resolve(bounded, capacity, &small, object, at);
        const char *expected = edr_file_object_binding_resolve(retained, 16, &full, object, at);
        if (actual) assert(expected && strcmp(actual, expected) == 0);
      }
  }
}

static void permute_arrivals(unsigned *order, size_t depth) {
  if (depth == 6) {
    check_arrival_order(order, 2); check_arrival_order(order, 4);
    return;
  }
  for (unsigned e = 0; e < 6; ++e) {
    size_t i;
    for (i = 0; i < depth && order[i] != e; ++i) {}
    if (i != depth) continue;
    order[depth] = e;
    permute_arrivals(order, depth + 1);
  }
}

static void test_open_path_survives_close_pressure(size_t capacity) {
  EdrFileObjectBinding *entries = calloc(capacity, sizeof(*entries));
  EdrFileObjectHistory history = {0};
  assert(entries);
  edr_file_object_binding_open(entries, capacity, &history, 11, 100, "anchor");
  for (size_t i = 0; i < capacity * 2; ++i)
    edr_file_object_binding_close(entries, capacity, &history, 1000 + i, 1000 + i);
  const char *path = edr_file_object_binding_resolve(entries, capacity, &history, 11, 20000);
  assert(path && strcmp(path, "anchor") == 0 && history.evictions > 0);
  /* Keeping the open path cannot override a delayed Close below the floor. */
  edr_file_object_binding_close(entries, capacity, &history, 11, 150);
  assert(!edr_file_object_binding_resolve(entries, capacity, &history, 11, 20000));
  edr_file_object_binding_open(entries, capacity, &history, 11, 100, "anchor");
  assert(!edr_file_object_binding_resolve(entries, capacity, &history, 11, 20000));
  free(entries);
}

static void test_oldest_retired_fact_and_open_fallback(void) {
  EdrFileObjectBinding entries[4] = {{0}};
  EdrFileObjectHistory history = {0};
  edr_file_object_binding_open(entries, 4, &history, 11, 100, "anchor");
  edr_file_object_binding_close(entries, 4, &history, 22, 900);
  edr_file_object_binding_close(entries, 4, &history, 33, 200);
  edr_file_object_binding_close(entries, 4, &history, 44, 800);
  edr_file_object_binding_open(entries, 4, &history, 55, 1000, "new");
  assert(history.last_evicted_object == 33 && history.discarded_through == 200);
  assert(edr_file_object_binding_resolve(entries, 4, &history, 11, 1050));
  edr_file_object_binding_open(entries, 4, &history, 33, 150, "late_before_evicted_close");
  assert(!edr_file_object_binding_resolve(entries, 4, &history, 33, 1050));
  edr_file_object_binding_open(entries, 4, &history, 33, 1200, "fresh_generation");
  edr_file_object_binding_close(entries, 4, &history, 33, 200);
  assert(edr_file_object_binding_resolve(entries, 4, &history, 33, 1250));

  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  for (uint64_t i = 1; i <= 4; ++i)
    edr_file_object_binding_open(entries, 4, &history, i, i * 100, i == 2 ? NULL : "open");
  edr_file_object_binding_open(entries, 4, &history, 5, 500, "new");
  assert(history.last_evicted_object == 2);
  assert(edr_file_object_binding_resolve(entries, 4, &history, 1, 550));
  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  for (uint64_t i = 1; i <= 4; ++i)
    edr_file_object_binding_open(entries, 4, &history, i, i * 100, "open");
  edr_file_object_binding_open(entries, 4, &history, 5, 500, "new");
  assert(history.evictions == 1 && history.last_evicted_object == 1);
  assert(!edr_file_object_binding_resolve(entries, 4, &history, 1, 550));
  assert(edr_file_object_binding_resolve(entries, 4, &history, 5, 550));
}

/* More pressure/reuse histories than the exhaustive six-event permutation.
 * A small cache may return fewer facts than full history, never a new path. */
static void test_generated_histories_match_retained_facts(void) {
  uint32_t random = 0x7211u;
  for (unsigned trial = 0; trial < 200; ++trial) {
    EdrFileObjectBinding bounded[8] = {{0}}, retained[64] = {{0}};
    EdrFileObjectHistory small = {0}, full = {0};
    size_t capacity = (size_t)1u << (trial % 4u);
    for (unsigned step = 0; step < 30; ++step) {
      random = random * 1664525u + 1013904223u;
      uint64_t object = 11u + ((random >> 8u) % 4u);
      uint64_t at = 100u + ((random >> 12u) % 30u) * 100u;
      if ((random >> 24u) % 3u == 0u) {
        edr_file_object_binding_close(bounded, capacity, &small, object, at);
        edr_file_object_binding_close(retained, 64, &full, object, at);
      } else {
        const char *path = (random & 1u) ? "path_A" : "path_B";
        edr_file_object_binding_open(bounded, capacity, &small, object, at, path);
        edr_file_object_binding_open(retained, 64, &full, object, at, path);
      }
      for (uint64_t target = 11; target <= 14; ++target)
        for (uint64_t query = 100; query <= 3200; query += 400) {
          const char *actual = edr_file_object_binding_resolve(bounded, capacity, &small, target, query);
          const char *expected = edr_file_object_binding_resolve(retained, 64, &full, target, query);
          if (actual) assert(expected && strcmp(actual, expected) == 0);
        }
    }
  }
}

static void test_indexed_matches_unindexed_histories(void) {
  uint32_t random = 0x51a9u;
  for (unsigned trial = 0; trial < 200; ++trial) {
    size_t capacity = (size_t)1u << (trial % 4u); /* 1, 2, 4, 8 */
    size_t bucket_count = capacity * 2u;
    if (bucket_count < 2u) bucket_count = 2u;
    EdrFileObjectBinding plain[8] = {{0}}, indexed[8] = {{0}};
    uint32_t buckets[16], hash_next[8], heap_slot[8];
    uint64_t heap_at[8];
    int32_t heap_pos[8];
    EdrFileObjectIndex idx = {buckets, bucket_count - 1u, hash_next, heap_slot, heap_at, heap_pos,
                              capacity, 0u, 0u};
    EdrFileObjectHistory hp = {0}, hi = {0};
    edr_file_object_index_reset(&idx);
    for (unsigned step = 0; step < 40; ++step) {
      random = random * 1664525u + 1013904223u;
      uint64_t object = 11u + ((random >> 8u) % 5u);
      uint64_t at = 100u + ((random >> 12u) % 30u) * 100u;
      unsigned op = (random >> 24u) % 10u;
      if (op == 0u) {
        edr_file_object_binding_unknown_boundary(plain, capacity, &hp, at);
        edr_file_object_index_unknown_boundary(indexed, &idx, &hi, at);
      } else if (op <= 3u) {
        edr_file_object_binding_close(plain, capacity, &hp, object, at);
        edr_file_object_index_close(indexed, &idx, &hi, object, at);
      } else {
        const char *path = (op == 4u) ? NULL : ((random & 1u) ? "path_A" : "path_B");
        edr_file_object_binding_open(plain, capacity, &hp, object, at, path);
        edr_file_object_index_open(indexed, &idx, &hi, object, at, path);
      }
      assert(hp.evictions == hi.evictions);
      assert(hp.discarded_through == hi.discarded_through);
      assert(hp.last_evicted_object == hi.last_evicted_object);
      assert(hp.last_evicted_at == hi.last_evicted_at);
      for (uint64_t target = 11; target <= 15; ++target) {
        for (uint64_t query = 100; query <= 3100; query += 500) {
          EdrFileObjectResolution dp, di;
          const char *rp = edr_file_object_binding_resolve_detail(plain, capacity, &hp, target, query, &dp);
          const char *ri = edr_file_object_index_resolve_detail(indexed, &idx, &hi, target, query, &di);
          assert((rp == NULL) == (ri == NULL));
          if (rp) assert(strcmp(rp, ri) == 0);
          assert(dp.status == di.status);
          assert(dp.opened_at == di.opened_at);
          assert(dp.closed_at == di.closed_at);
        }
      }
    }
  }
}

void edr_test_file_object_binding_contract(void) {
  test_indexed_matches_unindexed_histories();
  test_new_generation_does_not_evict_its_own_boundary();
  test_unrelated_eviction(4, 150);
  test_unrelated_eviction(4, 400);
  test_unrelated_eviction(4096, 150);
  test_unrelated_eviction(4096, 400);
  test_scoped_history_and_diagnostics();
  test_open_path_survives_close_pressure(4);
  test_open_path_survives_close_pressure(4096);
  test_oldest_retired_fact_and_open_fallback();
  test_generated_histories_match_retained_facts();
  unsigned order[6];
  permute_arrivals(order, 0);
  EdrFileObjectBinding entries[32] = {{0}};
  EdrFileObjectHistory history = {0};
  const size_t count = sizeof(entries) / sizeof(entries[0]);
  const uint64_t object = 0xffff848901f66ea0ULL;
  const char *path = "C:\\Fixture\\existing.txt";
  /* Captured Windows sequence: existing-file Create -> Write -> Cleanup,
   * without NameCreate. Decode can happen after Cleanup. */
  edr_file_object_binding_open(entries, count, &history, object, 100, path);
  edr_file_object_binding_close(entries, count, &history, object, 200);
  assert(strcmp(edr_file_object_binding_resolve(entries, count, &history, object, 150), path) == 0);
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 200));
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 99));
  assert(!edr_file_object_binding_resolve(entries, count, &history, 0, 150));
  assert(!edr_file_object_binding_resolve(entries, count, &history, object + 1, 150));
  /* The same lifetime contract applies to Read. No NameCreate is needed
   * when the actual Read's FileObject has an independently observed Create.
   * Neither an absent binding nor a conflicting live FileKey may be guessed. */
  int read_conflict = 0;
  const char *read_path = edr_file_object_binding_resolve(entries, count, &history, object, 150);
  assert(edr_file_mutation_binding_select(NULL, read_path, 0, 0, &read_conflict) == read_path);
  assert(!read_conflict);
  assert(!edr_file_mutation_binding_select("C:\\Wrong.txt", read_path, 0, 0, &read_conflict));
  assert(read_conflict);
  assert(!edr_file_mutation_binding_select(NULL,
      edr_file_object_binding_resolve(entries, count, &history, object, 200),
      0, 0, &read_conflict));
  edr_file_object_binding_open(entries, count, &history, object, 300, "C:\\Fixture\\new.txt");
  assert(strcmp(edr_file_object_binding_resolve(entries, count, &history, object, 150), path) == 0);
  assert(strstr(edr_file_object_binding_resolve(entries, count, &history, object, 350), "new.txt"));
  edr_file_object_binding_close(entries, count, &history, object, 400);
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 450));
  /* Duplicate Close must not close a later reuse. */
  edr_file_object_binding_close(entries, count, &history, object, 200);
  assert(strstr(edr_file_object_binding_resolve(entries, count, &history, object, 350), "new.txt"));
  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 150));
  edr_file_object_binding_close(entries, count, &history, object, 200);
  edr_file_object_binding_open(entries, count, &history, object, 100, path);
  assert(edr_file_object_binding_resolve(entries, count, &history, object, 150));
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 201));
  /* Close before a reused object's Create must retain its time, even with
   * an older, already-closed generation in the cache. */
  edr_file_object_binding_close(entries, count, &history, object, 400);
  edr_file_object_binding_open(entries, count, &history, object, 300, path);
  assert(edr_file_object_binding_resolve(entries, count, &history, object, 350));
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 400));
  edr_file_object_binding_open(entries, count, &history, object, 300, "C:\\Other.txt");
  edr_file_object_binding_open(entries, count, &history, object, 300, path);
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 350));
  edr_file_object_binding_open(entries, count, &history, object, 500, NULL);
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 550));
  char long_path[EDR_FILE_OBJECT_PATH_CAP + 1];
  memset(long_path, 'x', sizeof(long_path)); long_path[sizeof(long_path) - 1] = 0;
  edr_file_object_binding_open(entries, count, &history, object, 600, long_path);
  assert(!edr_file_object_binding_resolve(entries, count, &history, object, 650));

  /* Cache pressure must not lose a Close then accept its delayed Create. */
  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  edr_file_object_binding_close(entries, 2, &history, object, 400);
  edr_file_object_binding_open(entries, 2, &history, object + 1, 500, path);
  edr_file_object_binding_open(entries, 2, &history, object + 2, 600, path);
  assert(history.discarded_through == 400);
  edr_file_object_binding_open(entries, 2, &history, object, 300, path);
  assert(!edr_file_object_binding_resolve(entries, 2, &history, object, 450));
  assert(edr_file_object_binding_resolve(entries, 2, &history, object + 2, 650));
  /* A retained, closed NameCreate must not shadow a fresh FileObject/Create
   * on a subsequent write pass. No fallback is allowed for live conflicts. */
  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  edr_file_object_binding_open(entries, count, &history, object, 100, path);
  edr_file_object_binding_close(entries, count, &history, object, 200);
  edr_file_object_binding_open(entries, count, &history, object, 300, path);
  const char *current = edr_file_object_binding_resolve(entries, count, &history, object, 350);
  int conflict = 0;
  assert(edr_file_mutation_binding_select(NULL, current, 1, 1, &conflict) == current);
  assert(!conflict);
  assert(!edr_file_mutation_binding_select(NULL, current, 1, 0, &conflict));
  assert(!edr_file_mutation_binding_select("C:\\Other.txt", current, 0, 0, &conflict));
  assert(conflict);
  assert(edr_file_mutation_binding_select("c:\\fixture\\existing.txt", current, 0, 0, &conflict));
  assert(!conflict);
  edr_file_object_binding_close(entries, count, &history, object, 400);
  current = edr_file_object_binding_resolve(entries, count, &history, object, 450);
  assert(!edr_file_mutation_binding_select(NULL, current, 1, 1, &conflict));
  /* Evicting a reused generation must not revive an older open generation. */
  memset(entries, 0, sizeof(entries)); memset(&history, 0, sizeof(history));
  edr_file_object_binding_open(entries, 2, &history, object, 100, path);
  edr_file_object_binding_open(entries, 2, &history, object, 300, "C:\\Other.txt");
  history.next = 1;
  edr_file_object_binding_open(entries, 2, &history, object + 1, 500, path);
  assert(!edr_file_object_binding_resolve(entries, 2, &history, object, 450));
}

#ifndef EDR_FILE_OBJECT_BINDING_NO_MAIN
int main(void) {
  edr_test_file_object_binding_contract();
  puts("FileObject binding: existing files, close, reuse, reordering, conflicts and eviction passed");
  return 0;
}
#endif
