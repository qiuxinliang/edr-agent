/* Synthetic marker text only. A trigger and a later execution share a
 * prefix, never an event identity or an authorization. */
static void cas_test_suffix(EdrBehaviorRecord *r, unsigned block) {
  int n = snprintf(r->script_snippet + 2047, sizeof(r->script_snippet) - 2047,
      " source=eventlog_ps_4104 scriptblock_id=00000000-0000-4000-8000-%012u original_length=2047", block);
  assert(n > 0 && (size_t)n < sizeof(r->script_snippet) - 2047);
}

static int test_p0_script_cas(void) {
  assert(!getenv("EDR_EVIDENCE_FIELD_KEY_HEX"));
  FILE *fresh = fopen(script_cache, "wbx");
  assert(fresh && !fclose(fresh));
  script_test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  script_test_env("EDR_ORDINARY_HISTORY", "1");
  script_test_env("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  script_test_env("EDR_P0_SCRIPT_CAS", "0");
  const int64_t t = INT64_C(1797195603874472001);
  edr_local_evidence_cache_test_set_now_unix_ns(t + 100);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  EdrBehaviorRecord *source = calloc(4, sizeof(*source));
  assert(source);
  EdrBehaviorRecord *legacy = source + 1, *post = source + 2, *other = source + 3;
  script_evidence_source(source, t);
  cas_test_suffix(source, 1);
  *legacy = *source;
  legacy->pid = 41;
  strcpy(legacy->event_id, "legacy");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  assert(!edr_local_evidence_cache_record_alert_context(legacy, NULL));
  edr_local_evidence_cache_close();
  assert(!sql_number(script_cache, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'"));
  script_evidence_sql("CREATE TABLE original_v1 AS SELECT * FROM p0_script_evidence");

  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  *other = *legacy;
  strcpy(other->event_id, "small-budget");
  strcpy(other->script_snippet, "# small");
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "1");
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  assert(!sql_number(script_cache, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'"));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 1);
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "2097152");
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  *post = *source;
  strcpy(post->event_id, "alpha");
  ++post->event_time_ns;
  cas_test_suffix(post, 2);
  edr_local_evidence_cache_record_behavior(post);
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_read_rows(source, t + 1, 0, 2, post->script_snippet);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 3);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas WHERE length(key_id)=32 "
      "AND instr(body,CAST('xxxxxxxxxxxxxxxxxxxx' AS BLOB))=0") == 1);
#ifdef EDR_HAVE_ZSTD
  assert(sql_number(script_cache, "SELECT length(body) FROM p0_script_cas") < 2047);
#endif
  /* A generation cap refuses only the supplement. The original P0 owner
   * stays committed, and replay may not fill in missing historical bytes. */
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "1");
  *other = *source;
  strcpy(other->event_id, "budget");
  other->event_time_ns += 2;
  other->script_snippet[1] = 'b';
  EdrEvidenceCacheStatus before, after;
  edr_local_evidence_cache_get_status(&before);
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  edr_local_evidence_cache_get_status(&after);
  assert(after.db_budget_dropped == before.db_budget_dropped + 1);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_candidates") == 4);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 3);
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 1);
  script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "2097152");
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  script_evidence_read(other, t + 2, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);

  *other = *source;
  strcpy(other->event_id, "second-owner");
  other->pid = 43;
  cas_test_suffix(other, 3);
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 1);
  /* Same bytes on a different endpoint must have a different opaque ID. */
  strcpy(other->endpoint_id, "second-endpoint");
  strcpy(other->event_id, "other-endpoint");
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 2);
  script_evidence_read(other, t, 0, 1);
  /* A full-length observation without a recognized block suffix still
   * authenticates the execution, including its empty change suffix. */
  strcpy(other->event_id, "full-length");
  memset(other->script_snippet, 'r', sizeof(other->script_snippet) - 1);
  other->script_snippet[sizeof(other->script_snippet) - 1] = 0;
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 3);
  script_evidence_read(other, t, 0, 1);
  edr_local_evidence_cache_close();

  script_test_env("EDR_P0_SCRIPT_CAS", "0");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read(legacy, t, 0, 1);
  script_evidence_read(source, t, 0, 1);
  script_evidence_read_rows(source, t + 1, 0, 2, post->script_snippet);
  edr_local_evidence_cache_close();
  assert(!sql_number(script_cache, "SELECT count(*) FROM (SELECT * FROM original_v1 "
                                     "EXCEPT SELECT * FROM p0_script_evidence)"));
  /* Copy an otherwise valid reference from a different owner. */
  script_evidence_sql("CREATE TABLE cas_refs AS SELECT * FROM p0_script_evidence;"
      "UPDATE p0_script_evidence SET body=(SELECT e.body FROM cas_refs e JOIN p0_candidates p "
      "USING(candidate_id) WHERE p.pid=43 AND p.endpoint_id='endpoint') "
      "WHERE candidate_id IN (SELECT candidate_id FROM p0_candidates WHERE pid=42);");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read(source, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  edr_local_evidence_cache_close();
  /* Remove only supplement references in this copy. The retention owner
   * still protects the candidates and their original facts. */
  script_evidence_sql("UPDATE p0_script_evidence SET body=(SELECT e.body FROM cas_refs e "
      "WHERE e.candidate_id=p0_script_evidence.candidate_id AND e.fact_id=p0_script_evidence.fact_id);"
      "DELETE FROM p0_script_evidence WHERE candidate_id IN "
      "(SELECT candidate_id FROM p0_candidates WHERE endpoint_id='second-endpoint');");
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 1);
  script_evidence_sql("DELETE FROM p0_script_evidence WHERE candidate_id IN "
                      "(SELECT candidate_id FROM p0_candidates WHERE pid=43);");
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 1);
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read_rows(source, t + 1, 0, 2, post->script_snippet);
  edr_local_evidence_cache_close();
  script_evidence_sql("CREATE TABLE pool_copy AS SELECT * FROM p0_script_cas;"
                      "UPDATE p0_script_cas SET body=zeroblob(length(body))");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read(source, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  /* A replay cannot establish a conflict while the original is unreadable. */
  assert(!edr_local_evidence_cache_record_alert_context(source, NULL));
  script_evidence_read(source, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  script_evidence_read(legacy, t, 0, 1);
  edr_local_evidence_cache_close();
  assert(!sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence WHERE conflict<>0"));
  script_evidence_sql("UPDATE p0_script_cas SET body=(SELECT body FROM pool_copy "
                      "WHERE pool_copy.key_id=p0_script_cas.key_id)");
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  script_evidence_read_rows(source, t + 1, 0, 2, post->script_snippet);
  edr_local_evidence_cache_close();
  script_evidence_sql("DELETE FROM p0_script_evidence WHERE candidate_id IN "
                      "(SELECT candidate_id FROM p0_candidates WHERE pid=42);");
  assert(!sql_number(script_cache, "SELECT count(*) FROM p0_script_cas"));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence") == 1);
  /* A surviving encrypted object, even without any surviving grant, must
   * prevent key initialization after key loss. */
  script_evidence_sql("DELETE FROM p0_script_evidence; INSERT INTO p0_script_cas SELECT * FROM pool_copy;");
#ifdef _WIN32
  const char *key = "ps4104-cache.db.key.dpapi";
#else
  const char *key = "ps4104-cache.db.key";
#endif
  assert(!rename(key, "held.key"));
  assert(!edr_local_evidence_cache_open(script_cache, 16, 24));
  strcpy(other->event_id, "missing-key");
  other->event_time_ns += 5;
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  edr_local_evidence_cache_close();
  assert(!fopen(key, "rb") && !rename("held.key", key));
  assert(!sql_number(script_cache, "SELECT count(*) FROM p0_script_evidence"));
  assert(sql_number(script_cache, "SELECT count(*) FROM p0_script_cas") == 1);
  free(source);
  puts("P0 script CAS: mixed v1, shared body, per-event suffix, budget, owner binding and retirement passed");
  return 0;
}
