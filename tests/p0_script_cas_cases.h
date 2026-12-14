/* Synthetic marker text only. A trigger and a later execution share a
 * prefix, never an event identity or an authorization. */
static void cas_test_suffix(EdrBehaviorRecord *r, unsigned block, unsigned bytes) {
  assert(bytes < sizeof(r->script_snippet));
  int n = snprintf(r->script_snippet + bytes, sizeof(r->script_snippet) - bytes,
      " source=eventlog_ps_4104 scriptblock_id=00000000-0000-4000-8000-%012u original_length=%u", block, bytes);
  assert(n > 0 && (size_t)n < sizeof(r->script_snippet) - bytes);
}

/* Low compression gain despite the changing 4104 trailer. A provisional
 * duplicate hint cannot outlive an open cache or be earned by a replay. */
static void cas_test_choice(EdrBehaviorRecord *r, int64_t t) {
  const char *path = "cas-choice.db";
  FILE *fresh = fopen(path, "wbx");
  assert(fresh && !fclose(fresh));
  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", "0");
  script_evidence_source(r, t);
  uint32_t state = 12345;
  for (unsigned i = 1; i < 960; ++i) {
    state = state * 1664525u + 1013904223u;
    r->script_snippet[i] = (char)(1u + (state >> 24) % 127u);
  }
  for (unsigned i = 0; i < 4; ++i) {
    if (i != 2) assert(!edr_local_evidence_cache_open(path, 16, 24));
    cas_test_suffix(r, i, 960);
    if (!i) {
      /* A refused supplement cannot leave a duplicate hint. */
      script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "1");
      strcpy(r->event_id, "uncommitted");
      assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
      assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_evidence'"));
      script_test_env("EDR_TEST_P0_SCRIPT_CAS_BYTES", "2097152");
    }
    snprintf(r->event_id, sizeof(r->event_id), "choice-%u", i);
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    script_evidence_read(r, t, 0, 1);
    if (i < 2) {
      assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name LIKE 'p0_script_cas%'"));
    } else {
      assert(sql_number(path, "SELECT count(*) FROM p0_script_cas") == 1);
      assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence WHERE length(body)>960") == 2);
    }
    if (i != 1) edr_local_evidence_cache_close();
  }
  /* An old pool may hold a body below today's write threshold. Authenticate
   * and reuse it on a new open, even in a build without compression. */
  memset(r->script_snippet, 'u', 256);
  r->script_snippet[0] = '#';
  r->script_snippet[256] = 0;
  for (unsigned i = 0; i < 2; ++i) {
    script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", i ? "0" : "1");
    assert(!edr_local_evidence_cache_open(path, 16, 24));
    snprintf(r->event_id, sizeof(r->event_id), "prior-%u", i);
    assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
    script_evidence_read(r, t, 0, 1);
    edr_local_evidence_cache_close();
  }
  assert(sql_number(path, "SELECT count(*) FROM p0_script_cas") == 2);
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence WHERE length(body)=72") == 2);
  /* A dangling old reference must not be hidden by a new inline fallback,
   * even when another PID would qualify for a separate generation budget. */
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, "DELETE FROM p0_script_cas WHERE key_id IN "
      "(SELECT substr(body,13,32) FROM p0_script_evidence WHERE length(body)=72)",
      NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  strcpy(r->event_id, "dangling");
  ++r->pid;
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 6);
  /* Losing all three schema objects must not let an unrelated generation
   * retroactively make an old grant readable by supplying the same bytes. */
  script_evidence_source(r, t);
  r->pid = 48;
#ifndef EDR_HAVE_ZSTD
  script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", "1");
#endif
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  script_evidence_read(r, t, 0, 1);
  edr_local_evidence_cache_close();
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, "DROP TRIGGER p0_script_cas_retire; DROP INDEX p0_script_cas_refs;"
      "DROP TABLE p0_script_cas", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(db) == SQLITE_OK);
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  script_evidence_read(r, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  ++r->process_creation_filetime_100ns;
  strcpy(r->event_id, "new-generation");
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  --r->process_creation_filetime_100ns;
  strcpy(r->event_id, "trigger");
  script_evidence_read(r, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
  assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name LIKE 'p0_script_cas%'"));
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 7);
  edr_local_evidence_cache_close();
}

/* Inspect committed rows from another connection. No observer may see
 * only one new grant, or see pooled references before the shared object. */
typedef struct {
  const char *path;
  int pooled, visible;
} CasPairObservation;

static int cas_test_observe(unsigned mask, void *context, void *statement, void *elapsed) {
  (void)mask; (void)elapsed;
  if (!sqlite3_get_autocommit(sqlite3_db_handle(statement))) return 0;
  CasPairObservation *obs = context;
  int count = sql_number(obs->path, "SELECT count(*) FROM p0_script_evidence");
  assert(count == 2 || count == 4);
  assert(sql_number(obs->path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'") ==
         (count == 4 && obs->pooled));
  if (count == 4) {
    if (obs->pooled) assert(sql_number(obs->path, "SELECT count(*) FROM p0_script_cas") == 1);
    obs->visible = 1;
  }
  return 0;
}

static void cas_test_pair(EdrBehaviorRecord *r, int64_t t, int legacy) {
  const char *path = legacy ? "cas-pair-legacy.db" : "cas-pair.db";
  CasPairObservation obs = {path, legacy, 0};
#ifdef EDR_HAVE_ZSTD
  obs.pooled = 1;
#endif
  FILE *fresh = fopen(path, "wbx");
  assert(fresh && !fclose(fresh));
  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", legacy ? "1" : "0");
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  for (unsigned i = 0; i < 2; ++i) {
    script_evidence_source(&r[i], t + i);
    snprintf(r[i].event_id, sizeof(r[i].event_id), "owner-%u", i);
    snprintf(r[i].script_snippet, sizeof(r[i].script_snippet), "# short %u", i);
    assert(!edr_local_evidence_cache_record_alert_context(&r[i], NULL));
  }
  assert(sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 2);
  assert(!sql_number(path, "SELECT count(*) FROM sqlite_master WHERE name LIKE 'p0_script_cas%'"));
  EdrBehaviorRecord *post = r + 2;
  script_evidence_source(post, t + 2);
  strcpy(post->event_id, "alpha");
  cas_test_suffix(post, 7, 2047);
  sqlite3 *writer = edr_local_evidence_cache_test_sqlite_connection();
  assert(writer && sqlite3_trace_v2(writer, SQLITE_TRACE_PROFILE, cas_test_observe, &obs) == SQLITE_OK);
  for (int replay = 0; replay < 2; ++replay) {
    edr_local_evidence_cache_record_behavior(post);
    assert(obs.visible && sql_number(path, "SELECT count(*) FROM p0_script_evidence") == 4);
    if (obs.pooled) assert(sql_number(path, "SELECT count(*)=2 AND count(DISTINCT candidate_id)=2 "
        "AND count(DISTINCT fact_id)=1 AND count(DISTINCT e.body)=2 FROM p0_script_evidence e "
        "JOIN p0_script_cas c ON c.key_id=substr(e.body,13,32) WHERE e.conflict=0"));
    else assert(sql_number(path, "SELECT count(*)=2 AND count(DISTINCT candidate_id)=2 "
        "AND count(DISTINCT fact_id)=1 FROM p0_script_evidence WHERE length(body)>2047 AND conflict=0"));
    for (unsigned i = 0; i < 2; ++i)
      script_evidence_read_rows(&r[i], t + 2, 0, 2, post->script_snippet);
  }
  assert(sqlite3_trace_v2(writer, 0, NULL, NULL) == SQLITE_OK);
  edr_local_evidence_cache_close();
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
  cas_test_pair(source, t, 0);
#ifndef EDR_HAVE_ZSTD
  /* With no codec the new writer's first execution stays inline. Exercise
   * first-pool fanout as well using the previous admission policy. */
  cas_test_pair(source, t, 1);
#endif
  cas_test_choice(source, t);
  script_test_env("EDR_P0_SCRIPT_CAS", "0");
#ifndef EDR_HAVE_ZSTD
  /* Preserve the original pooled trigger and damage cases without a codec. */
  script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", "1");
#endif
  EdrBehaviorRecord *legacy = source + 1, *post = source + 2, *other = source + 3;
  script_evidence_source(source, t);
  cas_test_suffix(source, 1, 2047);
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
  cas_test_suffix(post, 2, 2047);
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
  cas_test_suffix(other, 3, 2047);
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
  script_test_env("EDR_P0_SCRIPT_CAS", "1");
  script_test_env("EDR_TEST_P0_FIXTURE_LEGACY_POOL", "0");
  *other = *source;
  strcpy(other->event_id, "damaged");
  other->pid = 47;
  assert(!edr_local_evidence_cache_record_alert_context(other, NULL));
  script_evidence_read(other, t, EDR_PARENT_CONTEXT_ERROR_INTEGRITY, 0);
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
