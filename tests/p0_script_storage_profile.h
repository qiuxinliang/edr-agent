/* Fixed non-executable inputs. Change block IDs at every execution, then
 * reopen with CAS writes off and check each protected trigger independently. */
static void p0_profile_fill(EdrBehaviorRecord *r, const char *profile, unsigned i) {
  script_evidence_source(r, INT64_C(1797195603874472001) + i);
  snprintf(r->event_id, sizeof(r->event_id), "fixture-%04u", i);
  char *s = r->script_snippet;
  unsigned edge = !strncmp(profile, "edge", 4) ? (unsigned)atoi(profile + 4) : 0u;
  unsigned n = edge ? edge : !strcmp(profile, "short") ? 16u : 2602u;
  uint32_t state = 12345u + ((edge || !strcmp(profile, "unique")) ? i : 0u);
  s[0] = '#';
  for (unsigned j = 1; j < n; ++j) {
    state = state * 1664525u + 1013904223u;
    s[j] = edge ? (char)('!' + (state >> 24) % 94u) : (char)('A' + (state >> 24) % 26u);
  }
  if (edge) { s[n] = 0; return; }
  int suffix = snprintf(s + n, sizeof(r->script_snippet) - n,
      " source=eventlog_ps_4104 scriptblock_id=00000000-0000-4000-8000-%012u original_length=%u", i, n);
  assert(suffix > 0 && (size_t)suffix < sizeof(r->script_snippet) - n);
}

static void p0_profile_verify(EdrBehaviorRecord *r, const char *profile) {
  script_test_env("EDR_P0_SCRIPT_CAS", "0");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  for (unsigned i = 0; i < 32; ++i) {
    p0_profile_fill(r, profile, i);
    script_evidence_read(r, r->event_time_ns, 0, 1);
  }
  edr_local_evidence_cache_close();
}

static int test_p0_script_storage_profile(const char *profile, int verify_restored) {
  assert(!strcmp(profile, "short") || !strcmp(profile, "repeat") || !strcmp(profile, "unique") ||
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
    p0_profile_verify(r, profile);
    free(r);
    return 0;
  }
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  for (unsigned i = 0; i < 32; ++i) {
    p0_profile_fill(r, profile, i);
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  }
  edr_local_evidence_cache_close();
  p0_profile_verify(r, profile);
  free(r);
  puts("Verified 32 independent trigger reads after reopening");
  return 0;
}
