/* Fixed non-executable inputs. Change block IDs at every execution, then
 * reopen with CAS writes off and check each protected trigger independently. */
#include "edr/time_util.h"

static void p0_profile_fill(EdrBehaviorRecord *r, const char *profile, unsigned i) {
  script_evidence_source(r, INT64_C(1797195603874472001) + i);
  snprintf(r->event_id, sizeof(r->event_id), "fixture-%04u", i);
  char *s = r->script_snippet;
  unsigned edge = !strncmp(profile, "edge", 4) ? (unsigned)atoi(profile + 4) : 0u;
  int noisy = !strcmp(profile, "noisy-repeat") || !strcmp(profile, "noisy-unique");
  unsigned n = edge ? edge : noisy ? 2047u : !strcmp(profile, "short") ? 16u : 2602u;
  uint32_t state = 12345u + ((edge || !strcmp(profile, "unique") || !strcmp(profile, "noisy-unique")) ? i : 0u);
  s[0] = '#';
  for (unsigned j = 1; j < n; ++j) {
    state = state * 1664525u + 1013904223u;
    s[j] = (edge || noisy) ? (char)('!' + (state >> 24) % 94u) : (char)('A' + (state >> 24) % 26u);
  }
  if (edge) { s[n] = 0; return; }
  int suffix = snprintf(s + n, sizeof(r->script_snippet) - n,
      " source=eventlog_ps_4104 scriptblock_id=00000000-0000-4000-8000-%012u original_length=%u", i, n);
  assert(suffix > 0 && (size_t)suffix < sizeof(r->script_snippet) - n);
}

static void p0_profile_verify(EdrBehaviorRecord *r, const char *profile, unsigned count) {
  script_test_env("EDR_P0_SCRIPT_CAS", "0");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  for (unsigned i = 0; i < count; ++i) {
    p0_profile_fill(r, profile, i);
    uint64_t start = edr_monotonic_ns();
    script_evidence_read(r, r->event_time_ns, 0, 1);
    printf("read_ns=%llu\n", (unsigned long long)(edr_monotonic_ns() - start));
  }
  edr_local_evidence_cache_close();
}

static int test_p0_script_storage_profile(const char *profile, int verify_restored, unsigned count) {
  assert(count == 1 || count == 2 || count == 3 || count == 32);
#ifdef EDR_HAVE_ZSTD
  puts("zstd=1");
#else
  puts("zstd=0");
#endif
  assert(!strcmp(profile, "short") || !strcmp(profile, "repeat") || !strcmp(profile, "unique") ||
         !strcmp(profile, "noisy-repeat") || !strcmp(profile, "noisy-unique") || !strcmp(profile, "edge512") ||
         !strcmp(profile, "edge128") || !strcmp(profile, "edge255") || !strcmp(profile, "edge256"));
  assert(!getenv("EDR_EVIDENCE_FIELD_KEY_HEX"));
  if (!verify_restored) {
    FILE *new_db = fopen(script_cache, "wbx");
    assert(new_db && !fclose(new_db));
  } else {
    FILE *copy = fopen(script_cache, "rb");
    assert(copy && !fclose(copy));
  }
  script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  script_test_env("EDR_ORDINARY_HISTORY", "1");
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  p0_profile_fill(r, profile, 0);
  edr_local_evidence_cache_test_set_now_unix_ns(r->event_time_ns + 1000);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  if (verify_restored) {
    p0_profile_verify(r, profile, count);
    free(r);
    return 0;
  }
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  for (unsigned i = 0; i < count; ++i) {
    p0_profile_fill(r, profile, i);
    uint64_t start = edr_monotonic_ns();
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    printf("write_ns=%llu\n", (unsigned long long)(edr_monotonic_ns() - start));
  }
  edr_local_evidence_cache_close();
  p0_profile_verify(r, profile, count);
  free(r);
  printf("Verified %u independent trigger reads after reopening\n", count);
  return 0;
}

static EdrBehaviorRecord *p0_profile_quota_start(void) {
  assert(!getenv("EDR_EVIDENCE_FIELD_KEY_HEX") && !getenv("EDR_TEST_P0_SCRIPT_CAS_BYTES"));
  FILE *empty = fopen(script_cache, "wbx");
  assert(empty && !fclose(empty));
  script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  script_test_env("EDR_ORDINARY_HISTORY", "1");
  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  p0_profile_fill(r, "short", 0);
  edr_local_evidence_cache_test_set_now_unix_ns(r->event_time_ns + 10000);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(!edr_local_evidence_cache_open(script_cache, 64, 24));
  return r;
}

/* Derive the exact charge of a fixed-length inline record independently.
 * Keep the original alert whenever the supplement is refused. */
static int test_p0_script_quota(void) {
  EdrBehaviorRecord *r = p0_profile_quota_start();
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  int bytes = sql_number(script_cache,
      "SELECT length(candidate_id)+length(fact_id)+length(body) FROM p0_script_evidence");
  assert(bytes > (int)strlen(r->script_snippet));
  char limit[32];
  snprintf(limit, sizeof(limit), "%d", 2 * bytes - 1);
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", limit);
  EdrEvidenceCacheStatus a, b;
  edr_local_evidence_cache_get_status(&a);
  p0_profile_fill(r, "short", 1);
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  edr_local_evidence_cache_get_status(&b);
  assert(b.db_budget_dropped == a.db_budget_dropped + 1);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == 2);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 1);
  snprintf(limit, sizeof(limit), "%d", 2 * bytes);
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", limit);
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, r->event_time_ns, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  p0_profile_fill(r, "short", 2);
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, r->event_time_ns, 0, 1);
  assert(sql_number(script_cache, "SELECT sum(length(candidate_id)+length(fact_id)+length(body)) "
      "FROM p0_script_evidence") == 2 * bytes);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(script_cache, 64, 24));
  p0_profile_fill(r, "short", 3);
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, r->event_time_ns, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  p0_profile_fill(r, "short", 4);
  ++r->process_creation_filetime_100ns;
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, r->event_time_ns, 0, 1);
  p0_profile_fill(r, "short", 0);
  script_evidence_read(r, r->event_time_ns, 0, 1);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == 5);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 3);
  edr_local_evidence_cache_close();
  free(r);
  printf("P0 quota exact=%d overflow=1 replay=refused same_pid_new_birth=preserved\n", 2 * bytes);
  return 0;
}

/* Run the same fixed sequence with the unmodified generation cap. The second
 * run sizes the final 256 inputs on a fresh copy for an offline comparison.
 * No fixture increases the limit or stores a rejected body in the first DB. */
static int test_p0_script_flood(int sample_tail) {
  EdrBehaviorRecord *r = p0_profile_quota_start();
  EdrEvidenceCacheStatus a, b = {0};
  edr_local_evidence_cache_get_status(&a);
  enum { events = 1056 };
  int start = sample_tail ? events - 256 : 0, first_refusal = events;
  for (int i = start; i < events; ++i) {
    p0_profile_fill(r, "noisy-unique", (unsigned)i);
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    edr_local_evidence_cache_get_status(&b);
    if (first_refusal == events && b.db_budget_dropped > a.db_budget_dropped) first_refusal = i;
  }
  assert(sample_tail ? first_refusal == events : (first_refusal >= events - 256 && first_refusal < events));
  assert(b.db_budget_dropped - a.db_budget_dropped == (uint64_t)(events - first_refusal));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == events - start);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == first_refusal - start);
  p0_profile_fill(r, "noisy-unique", events);
  ++r->process_creation_filetime_100ns;
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, r->event_time_ns, 0, 1);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(script_cache, 64, 24));
  for (int i = start; i < events; ++i) {
    p0_profile_fill(r, "noisy-unique", (unsigned)i);
    if (i < first_refusal) script_evidence_read(r, r->event_time_ns, 0, 1);
    else script_evidence_read(r, r->event_time_ns, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  }
  edr_local_evidence_cache_close();
  free(r);
  printf("P0 quota protected=%d rejected=%d new_birth=1\n", first_refusal - start, events - first_refusal);
  return 0;
}
