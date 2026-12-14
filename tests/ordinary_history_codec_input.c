/* Test-only producer. The runner gives each split an empty temporary cwd.
 * Reuse the fake clocks and transport stubs of the retention benchmark. */
#define main historical_retention_comparison_main
#include "evidence_retention_comparison.c"
#undef main

int main(int argc, char **argv) {
  assert(argc == 3);
  int train = strcmp(argv[1], "train") == 0;
  int repeated = strcmp(argv[2], "repeat") == 0;
  int query = strcmp(argv[1], "query") == 0;
  assert(train || query || strcmp(argv[1], "holdout") == 0);
  assert(repeated || strcmp(argv[2], "unique") == 0);
  const int64_t base = INT64_C(1750000000000000000) +
      (train ? 0 : INT64_C(86400000000000));
  const unsigned offset = (train ? 0u : 100000u) + (repeated ? 200000u : 0u);
  test_setenv("EDR_ORDINARY_HISTORY", "1");
  edr_local_evidence_cache_test_set_now_unix_ns(base);
  benchmark_sync_retention_clock();
  assert(edr_local_evidence_cache_open_with_policy("fixture.db", 8, 1, 1) == 0);
  if (query) {
    static char output[131072];
    uint64_t start = 10000000u + offset;
    assert(edr_local_evidence_cache_query_ordinary_history_json(
        "codec-fixture", repeated ? "holdout-repeat" : "holdout-unique",
        4242, start, 133700000000000000ULL + start,
        base, base + INT64_C(300000000000), 200, output, sizeof(output)) == 0);
    puts(output);
    edr_local_evidence_cache_close();
    return 0;
  }
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  for (unsigned i = 0; i < 4096u; i++) {
    /* Independent event IDs even for repeated subjects. Reverse an adjacent
     * timestamp pair occasionally. No adjacent writes share a file key. */
    unsigned tick = (i % 128 < 2) ? (i ^ 1u) : i;
    unsigned item = offset + (repeated ? i % 8 : i);
    init_record(r, EDR_EVENT_FILE_WRITE);
    r->pid = 4242u + (i % 8);
    set_record_generation(r, 10000000u + item);
    r->event_time_ns = base + (int64_t)tick * 300000007;
    r->file_key = UINT64_C(11400714819323198485) * (item + 1u);
    strcpy(r->tenant_id, "codec-fixture");
    snprintf(r->endpoint_id, sizeof(r->endpoint_id), "%s-%s", argv[1], argv[2]);
    snprintf(r->file_path, sizeof(r->file_path),
             "C:\\UserData\\\xe6\xb5\x8b\xe8\xaf\x95\\Sample-%016llx.bin",
             (unsigned long long)r->file_key);
    strcpy(r->source_completeness, "COMPLETE");
    snprintf(r->event_id, sizeof(r->event_id), "codec-%06u", offset + i);
    edr_local_evidence_cache_record_behavior(r);
  }
  free(r);
  edr_local_evidence_cache_close();
  return 0;
}
