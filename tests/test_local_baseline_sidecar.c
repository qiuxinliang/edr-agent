#include "edr/local_baseline_sidecar.h"
#include "edr/config.h"
#include "../src/preprocess/local_baseline_alert.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef EDR_HAVE_SQLITE
#include <sqlite3.h>
#endif
#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

static char s_test_dir[512];
static char s_baseline_db[600];

static void init_test_dir(void) {
#ifdef _WIN32
  char tmp[MAX_PATH];
  assert(GetTempPathA((DWORD)sizeof(tmp), tmp) > 0u);
  assert(GetTempFileNameA(tmp, "edr", 0u, s_test_dir) != 0u);
  assert(DeleteFileA(s_test_dir) && CreateDirectoryA(s_test_dir, NULL));
#else
  const char *tmp = getenv("TMPDIR");
  int n = snprintf(s_test_dir, sizeof(s_test_dir), "%s/edr-bls.XXXXXX",
                   (tmp && tmp[0]) ? tmp : "/tmp");
  assert(n > 0 && (size_t)n < sizeof(s_test_dir));
  assert(mkdtemp(s_test_dir) != NULL);
#endif
  int bn = snprintf(s_baseline_db, sizeof(s_baseline_db), "%s/local_baseline.db", s_test_dir);
  assert(bn > 0 && (size_t)bn < sizeof(s_baseline_db));
}

static void make_test_path(char *out, size_t cap, const char *name) {
  int n = snprintf(out, cap, "%s/%s", s_test_dir, name);
  assert(n > 0 && (size_t)n < cap);
}

static void remove_db_trio(const char *path) {
  char aux[640];
  (void)remove(path);
  snprintf(aux, sizeof(aux), "%s-wal", path);
  (void)remove(aux);
  snprintf(aux, sizeof(aux), "%s-shm", path);
  (void)remove(aux);
}

static void cleanup_test_dir(void) {
#ifdef _WIN32
  (void)RemoveDirectoryA(s_test_dir);
#else
  (void)rmdir(s_test_dir);
#endif
}

static uint64_t test_sidecar_fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

#ifdef EDR_HAVE_SQLITE
/* A pre-extension writer replaces the engine and its anchor but leaves
 * unknown columns in place. Exercise saves within the same clock tick. */
static void legacy_checkpoint_write(sqlite3 *db, EdrLocalBaselineEngine *eng, size_t len) {
  char anchor[17];
  snprintf(anchor, sizeof(anchor), "%016llx", (unsigned long long)test_sidecar_fnv1a_64(eng, len));
  sqlite3_stmt *q = NULL;
  assert(sqlite3_prepare_v2(db, "UPDATE baseline_checkpoint SET engine_blob=?, anchor_hash=? WHERE id=1",
                            -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_bind_blob(q, 1, eng, (int)len, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_bind_text(q, 2, anchor, -1, SQLITE_STATIC) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_DONE && sqlite3_changes(db) == 1);
  sqlite3_finalize(q);
}

/* Use actual checkpoints across restart. A successful rollback must replace
 * the HST/CMS/Markov bytes and discard new staging, not just decrement stats. */
static void test_weight_rollback(const char *cache) {
  const char *path = s_baseline_db;
  remove_db_trio(path);
  const int64_t hour = 3600000000000LL;
  int64_t start = (int64_t)time(NULL) * 1000000000LL;
  EdrBaselineObservation o = {0};
  EdrBaselineVerdict v;
  EdrLocalBaselineRuntimeStats stats;
  assert(edr_local_baseline_runtime_init(cache, "weights") == 0);
  o.signer_trusted = 1;
  o.parent_family_hash = 1;
  o.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1;
  for (unsigned i = 0; i < 512; ++i) {
    o.event_ns = start + i * 1000000000LL;
    o.cms_keys[EDR_CMS_CH_PROCESS_PATH] = o.child_family_hash = 2 + i % 4;
    assert(!edr_local_baseline_runtime_evaluate(&o, &v) && !v.request_collection);
  }
  assert(!edr_local_baseline_runtime_tick(start + hour));
  EdrLocalBaselineEngine *before = edr_local_baseline_create(0);
  EdrLocalBaselineEngine *after = edr_local_baseline_create(0);
  EdrLocalBaselineSidecar *reader = edr_baseline_sidecar_open(path);
  assert(reader && before && after);
  assert(!edr_baseline_sidecar_load_checkpoint(reader, before, NULL, 0));
  assert(edr_local_baseline_matured_samples(before) == 512);
  o.event_ns = start + 3 * hour;
  o.parent_family_hash = 77;
  o.cms_keys[EDR_CMS_CH_PROCESS_PATH] = o.child_family_hash = 99;
  assert(!edr_local_baseline_runtime_evaluate(&o, &v) && v.admitted_to_staging);
  assert(edr_local_baseline_runtime_tick(start + 28 * hour) == 1);
  assert(!edr_baseline_sidecar_load_checkpoint(reader, after, NULL, 0));
  size_t bytes = edr_local_baseline_weight_bytes();
  assert(memcmp(before, after, bytes) && edr_local_baseline_matured_samples(after) == 513);
  o.event_ns = start + 49 * hour;
  assert(!edr_local_baseline_runtime_evaluate(&o, &v) && v.admitted_to_staging);
  assert(!edr_local_baseline_runtime_get_stats(&stats));
  if (stats.sidecar_encrypted) {
    edr_local_baseline_runtime_shutdown();
    assert(!edr_local_baseline_runtime_init(cache, "weights"));
  }
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_exec(db, "CREATE TRIGGER block_replace BEFORE UPDATE ON baseline_checkpoint "
                          "BEGIN SELECT RAISE(ABORT,'blocked'); END;", NULL, NULL, NULL) == SQLITE_OK);
  edr_local_baseline_runtime_on_alert(start + 50 * hour);
  assert(!edr_local_baseline_runtime_get_stats(&stats));
  assert(stats.weight_gaps == 1 && !stats.weight_restores && stats.matured_count == 513);
  assert(sqlite3_exec(db, "DROP TRIGGER block_replace", NULL, NULL, NULL) == SQLITE_OK);
  assert(stats.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  assert(!edr_local_baseline_runtime_tick(start + 51 * hour));
  assert(!edr_local_baseline_runtime_get_stats(&stats));
  assert(stats.weight_restores == 1 && stats.matured_count == 512 && stats.warmup_ready);
  assert(!edr_baseline_sidecar_load_checkpoint(reader, after, NULL, 0));
  assert(!memcmp(before, after, bytes));
  uint64_t saved_count = stats.checkpoint_saves;
  for (unsigned i = 0; i < 32; ++i) edr_local_baseline_runtime_on_alert(start + 52 * hour + i);
  assert(!edr_local_baseline_runtime_get_stats(&stats));
  assert(stats.weight_restores == 1 && stats.weight_gaps == 1 && stats.checkpoint_saves == saved_count);
  edr_local_baseline_runtime_shutdown();
  assert(!edr_local_baseline_runtime_init(cache, "weights"));
  assert(!edr_local_baseline_runtime_tick(start + 80 * hour));
  assert(!edr_local_baseline_runtime_get_stats(&stats) && stats.matured_count == 512);
  sqlite3_stmt *q = NULL;
  assert(sqlite3_prepare_v2(db, "SELECT count(*),length(payload),substr(payload,1,8) FROM baseline_weights_v1",
                            -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_ROW);
  assert(sqlite3_column_int(q, 0) == 1);
  if (stats.sidecar_encrypted) assert(!memcmp(sqlite3_column_blob(q, 2), "EDRBENC1", 8));
  printf("weight rollback 513 -> 512, prefix=%zu, snapshot=%d bytes\n", bytes, sqlite3_column_int(q, 1));
  sqlite3_finalize(q);
  assert(sqlite3_exec(db, "UPDATE baseline_weights_v1 SET payload=zeroblob(length(payload))",
                      NULL, NULL, NULL) == SQLITE_OK);
  edr_local_baseline_runtime_on_alert(start + 81 * hour);
  assert(!edr_local_baseline_runtime_get_stats(&stats));
  assert(stats.weight_gaps == 1 && !stats.weight_restores && stats.matured_count == 512);
  assert(stats.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  assert(!edr_local_baseline_runtime_tick(start + 82 * hour));
  for (unsigned i = 0; i < 64; ++i) {
    o.event_ns = start + 83 * hour + i * 1000000000LL;
    o.cms_keys[EDR_CMS_CH_PROCESS_PATH] = o.child_family_hash = 2 + i % 4;
    o.parent_family_hash = 1;
    assert(!edr_local_baseline_runtime_evaluate(&o, &v));
  }
  assert(v.state == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);
  for (unsigned i = 0; i < 6; ++i) {
    o.event_ns = start + (84 + 25 * i) * hour;
    assert(!edr_local_baseline_runtime_evaluate(&o, &v));
    edr_local_baseline_runtime_tick(o.event_ns);
  }
  assert(sqlite3_prepare_v2(db, "SELECT count(*) FROM baseline_weights_v1", -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == 4);
  sqlite3_finalize(q);
  sqlite3_close(db);
  edr_baseline_sidecar_close(reader);
  edr_local_baseline_destroy(before);
  edr_local_baseline_destroy(after);
  edr_local_baseline_runtime_shutdown();
}

static void test_checkpoint_compat(const char *path, EdrLocalBaselineSidecar *sc,
                                   EdrLocalBaselineEngine *eng, EdrLocalBaselineEngine *loaded) {
  size_t v2 = edr_local_baseline_v2_memory_bytes();
  size_t full = edr_local_baseline_memory_bytes();
  assert(edr_local_baseline_last_adwin_delta(eng) > 0.0f);
  assert(!memcmp(eng, loaded, full));
  sqlite3 *db = NULL;
  sqlite3_stmt *q = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "SELECT engine_blob,anchor_hash,adwin_v3 FROM baseline_checkpoint WHERE id=1",
                            -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW);
  const char *key = getenv("EDR_BASELINE_KEY_HEX");
  const char *encrypt = getenv("EDR_BASELINE_SIDECAR_ENCRYPT");
  if ((key && *key) || (encrypt && !strcmp(encrypt, "1"))) {
    assert(sqlite3_column_bytes(q, 0) == (int)full + 36);
    assert(!memcmp(sqlite3_column_blob(q, 0), "EDRBENC1", 8));
    assert(sqlite3_column_type(q, 2) == SQLITE_NULL); /* No plaintext tail. */
    sqlite3_finalize(q);
    sqlite3_close(db);
    return;
  }
  /* Match both tests in 59e8460e before it copies the v2 engine. */
  assert(sqlite3_column_bytes(q, 0) == (int)v2);
  assert(!memcmp(sqlite3_column_blob(q, 0), eng, v2));
  char anchor[17];
  snprintf(anchor, sizeof(anchor), "%016llx", (unsigned long long)test_sidecar_fnv1a_64(eng, v2));
  assert(!strcmp((const char *)sqlite3_column_text(q, 1), anchor));
  sqlite3_finalize(q);

  EdrLocalBaselineEngine *other = edr_local_baseline_create(17);
  assert(other && memcmp(other, eng, v2));
  legacy_checkpoint_write(db, other, v2);
  assert(edr_baseline_sidecar_load_checkpoint(sc, loaded, NULL, 0) == 0);
  assert(!memcmp(other, loaded, full)); /* No stale ADWIN window from eng. */
  assert(sqlite3_exec(db, "UPDATE baseline_checkpoint SET adwin_v3=zeroblob(length(adwin_v3))",
                      NULL, NULL, NULL) == SQLITE_OK);
  legacy_checkpoint_write(db, eng, full);
  assert(edr_baseline_sidecar_load_checkpoint(sc, loaded, NULL, 0) == 0);
  assert(!memcmp(eng, loaded, full)); /* A full v3 writer wins. */
  edr_local_baseline_destroy(other);
  sqlite3_close(db);
}

static void test_corrupt_checkpoint(const char *evidence_path) {
  sqlite3 *db = NULL;
  assert(sqlite3_open(s_baseline_db, &db) == SQLITE_OK);
  assert(sqlite3_exec(db, "UPDATE baseline_checkpoint SET "
                         "anchor_hash=CASE WHEN adwin_v3 IS NULL THEN 'invalid' ELSE anchor_hash END,"
                         "adwin_v3=zeroblob(length(adwin_v3))",
                      NULL, NULL, NULL) == SQLITE_OK && sqlite3_changes(db) == 1);
  sqlite3_close(db);
  for (int i = 0; i < 2; i++) {
    /* A failed load must not turn into a fresh model at init, tick or exit. */
    assert(edr_local_baseline_runtime_init(evidence_path, "corrupt") == -5);
    assert(edr_local_baseline_runtime_tick(0) == 0);
    edr_local_baseline_runtime_shutdown();
  }
}

static void ref_hex(const uint8_t ref[32], char hex[65]) {
  for (int i = 0; i < 32; ++i) snprintf(hex + 2 * i, 3u, "%02x", (unsigned)ref[i]);
}

static void test_alert_snapshots(const char *evidence_path) {
  EdrBehaviorRecord br = {0};
  strcpy(br.tenant_id, "tenant-a");
  strcpy(br.endpoint_id, "endpoint-42");
  strcpy(br.event_id, "source-event-99");
  br.pid = 4120u;
  br.process_start_key = 9223372036854775825ULL;
  br.process_creation_filetime_100ns = 133812345678901234ULL;
  br.event_time_ns = 1765000000123456789LL;
  uint8_t ref[32], other[32];
  char hex[65], mismatch[65], snap[4096];
  assert(baseline_alert_ref_digest(&br, ref));
  ref_hex(ref, hex);
  assert(!strcmp(hex, "402e762a0305870c312b3a6c3dc08a462455d009aca4dcd856fda50dae3e0264"));
  br.process_start_key++;
  assert(baseline_alert_ref_digest(&br, other) && memcmp(other, ref, sizeof(ref)));
  ref_hex(other, mismatch);
  br.process_start_key--;
  br.process_creation_filetime_100ns++;
  assert(baseline_alert_ref_digest(&br, other) && memcmp(other, ref, sizeof(ref)));
  br.process_creation_filetime_100ns--;
  br.pid = 0;
  assert(!baseline_alert_ref_digest(&br, other));
  br.pid = 4120u;
  br.event_time_ns = 0;
  assert(!baseline_alert_ref_digest(&br, other));
  br.event_time_ns = 1765000000123456789LL;
  strcpy(br.event_id, "invalid\nid");
  assert(!baseline_alert_ref_digest(&br, other));
  strcpy(br.event_id, "invalid\xff");
  assert(!baseline_alert_ref_digest(&br, other));

  EdrBaselineObservation obs = {0};
  EdrBaselineVerdict v;
  obs.event_ns = br.event_time_ns;
  obs.static_heur_score = 0.28f;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"not_available\"}"));
  sqlite3 *db = NULL;
  sqlite3_stmt *q = NULL;
  assert(sqlite3_open(s_baseline_db, &db) == SQLITE_OK);
  assert(sqlite3_prepare_v2(db, "PRAGMA page_size", -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == 2048);
  sqlite3_finalize(q);
  assert(sqlite3_prepare_v2(db, "SELECT 1 FROM sqlite_master WHERE name='baseline_alert_v1'",
                            -1, &q, NULL) == SQLITE_OK && sqlite3_step(q) == SQLITE_DONE);
  sqlite3_finalize(q);
  sqlite3_close(db);
  obs.hard_ioa_score = 0.90f;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, "parent", "child", "private command", "issuer", ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  char first[512];
  snprintf(first, sizeof(first),
           "\"alert_evaluation\":{\"ref\":\"%s\",\"status\":\"found\",\"event_ns\":\"1765000000123456789\","
           "\"state\":\"%s\",\"total_score\":%.4f,\"hst_score\":%.4f,\"markov_score\":%.4f,"
           "\"cms_score\":%.4f,\"hard_ioa_score\":0.9000,\"static_heur_score\":0.2800,"
           "\"hard_prior_shortcircuit\":%s,\"drift_triggered\":%s}",
           hex, edr_local_baseline_state_name(v.state), (double)v.total_score, (double)v.hst_score,
           (double)v.markov_score, (double)v.cms_score,
           v.hard_prior_shortcircuit ? "true" : "false", v.drift_triggered ? "true" : "false");
  assert(strstr(snap, first) && !strstr(snap, "private command"));
  assert(strstr(snap, "\"schema\":\"edr.local_baseline.alert.v1\",\"status\":\"ok\""));
  assert(!strstr(snap, "cohort") && !strstr(snap, "top_anomalies") && !strstr(snap, "last_"));
  assert(strlen(snap) < 512u && !strcmp(snap + strlen(snap) - 2u, "}}"));
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, 64u) < 0 && !snap[0]);
  assert(edr_local_baseline_runtime_snapshot_json(snap, sizeof(snap)) == 0);
  assert(!strstr(snap, "alert_evaluation"));
  assert(edr_local_baseline_runtime_alert_snapshot_json(mismatch, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"not_available\"}") && !strstr(snap, first));
  mismatch[0] = 'A';
  assert(edr_local_baseline_runtime_alert_snapshot_json(mismatch, snap, sizeof(snap)) == -1 && !snap[0]);

  /* A rescore must not become the original observation, even after reopen. */
  obs.static_heur_score = 0.99f;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0 && strstr(snap, first));
  static EdrConfig cfg;
  cfg.local_baseline.enabled = 0;
  edr_local_baseline_runtime_apply_config(&cfg);
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, other, &v) == 1);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}") && !strstr(snap, "total_score"));
  edr_local_baseline_runtime_shutdown();
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}") && !strstr(snap, "total_score"));
  assert(edr_local_baseline_runtime_init(evidence_path, "win11-arm64-test") == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0 && strstr(snap, first));

  /* Check binding, corruption and the hard cap through a second connection. */
  assert(sqlite3_open(s_baseline_db, &db) == SQLITE_OK);
  /* A previous writer may have added its time index before handing back
   * the same store. A replay must still resolve to the original score. */
  assert(sqlite3_exec(db, "CREATE INDEX baseline_alert_time ON baseline_alert_v1(event_ns)",
                      NULL, NULL, NULL) == SQLITE_OK);
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0 && strstr(snap, first));
  /* Return to a sparse, unindexed store for the first real eviction. */
  assert(sqlite3_exec(db, "DROP INDEX baseline_alert_time", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, "UPDATE baseline_alert_v1 SET event_ns=event_ns+1", NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_changes(db) == 1);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}") && !strstr(snap, first));
  assert(sqlite3_exec(db, "UPDATE baseline_alert_v1 SET event_ns=event_ns-1", NULL, NULL, NULL) == SQLITE_OK);
  /* A distinct timestamp makes both replays ambiguous for this reference. */
  obs.event_ns++;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  obs.event_ns--;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}") && !strstr(snap, "total_score"));
  char oldest[65];
  for (int i = 0; i < EDR_BASELINE_ALERT_EVALUATIONS_CAP; ++i) {
    snprintf(br.event_id, sizeof(br.event_id), "distinct-%d", i);
    assert(baseline_alert_ref_digest(&br, other));
    if (!i) ref_hex(other, oldest);
    obs.event_ns++;
    assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
        &obs, 1u, NULL, NULL, NULL, NULL, other, &v) == 0);
  }
  obs.event_ns = br.event_time_ns;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"not_available\"}"));
  ref_hex(other, mismatch);
  assert(edr_local_baseline_runtime_alert_snapshot_json(mismatch, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"found\""));
  /* At equal times the smaller digest is evicted. Verify through the
   * public lookup, including after a close and reopen. */
  uint8_t high_ref[32];
  memset(high_ref, 0xff, sizeof(high_ref));
  char high_hex[65];
  ref_hex(high_ref, high_hex);
  obs.event_ns = br.event_time_ns + 1;
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, high_ref, &v) == 0);
  edr_local_baseline_runtime_shutdown();
  assert(edr_local_baseline_runtime_init(evidence_path, "win11-arm64-test") == 0);
  assert(edr_local_baseline_runtime_alert_snapshot_json(oldest, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"not_available\""));
  assert(edr_local_baseline_runtime_alert_snapshot_json(high_hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"found\""));
  /* Exercise the already-open writer across the schema failure below. */
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, high_ref, &v) == 0);
  assert(sqlite3_prepare_v2(db, "SELECT count(*),max(length(evaluation)) FROM baseline_alert_v1 "
                                "INDEXED BY baseline_alert_time",
                            -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW);
  assert(sqlite3_column_int(q, 0) == EDR_BASELINE_ALERT_EVALUATIONS_CAP);
  assert(sqlite3_column_int(q, 1) <= 116);
  sqlite3_finalize(q);
  assert(sqlite3_exec(db, "UPDATE baseline_alert_v1 SET evaluation=zeroblob(length(evaluation)) "
                         "WHERE event_ns=(SELECT max(event_ns) FROM baseline_alert_v1)", NULL, NULL, NULL) == SQLITE_OK);
  assert(edr_local_baseline_runtime_alert_snapshot_json(mismatch, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}"));
  assert(sqlite3_exec(db, "DROP TABLE baseline_alert_v1", NULL, NULL, NULL) == SQLITE_OK);
  assert(edr_local_baseline_runtime_evaluate_detail_with_ref(
      &obs, 1u, NULL, NULL, NULL, NULL, ref, &v) == 0 && v.hard_prior_shortcircuit);
  assert(edr_local_baseline_runtime_alert_snapshot_json(hex, snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"status\":\"unavailable\"}"));
  sqlite3_close(db);
}
#endif

int main(void) {
  init_test_dir();
  char db_path[600];
  make_test_path(db_path, sizeof(db_path), "test_local_baseline_sidecar.db");
  remove_db_trio(db_path);

  EdrLocalBaselineSidecar *sc = edr_baseline_sidecar_open(db_path);
  assert(sc != NULL);

  EdrLocalBaselineEngine *eng = edr_local_baseline_create(77);
  assert(eng != NULL);

  int64_t t0 = 1765000000LL * 1000000000LL;
  EdrBaselineObservation obs;
  EdrBaselineVerdict v;
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* 1. Save & restore checkpoint via SQLite WAL */
  assert(edr_baseline_sidecar_save_checkpoint(sc, "win11-corp-finance", eng, t0 + 50LL) == 0);

  EdrLocalBaselineEngine *loaded = edr_local_baseline_create(1);
  char cohort[64] = {0};
  assert(edr_baseline_sidecar_load_checkpoint(sc, loaded, cohort, sizeof(cohort)) == 0);
  assert(strcmp(cohort, "win11-corp-finance") == 0);
  assert(edr_local_baseline_get_state(loaded) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
#ifdef EDR_HAVE_SQLITE
  test_checkpoint_compat(db_path, sc, eng, loaded);
#endif

  /* 2. Staging queue enqueue & 48h alert rollback purge */
  const char *sample = "sample_payload_v1";
  assert(edr_baseline_sidecar_enqueue_staging(sc, t0 - 100000LL, t0, "svchost.exe", "thumb-old", sample, strlen(sample)) == 0);
  assert(edr_baseline_sidecar_enqueue_staging(sc, t0 + 1000LL, t0 + 86400LL, "powershell.exe", "thumb-new", sample, strlen(sample)) == 0);
  int deleted = 0;
  assert(edr_baseline_sidecar_purge_staging_since(sc, t0, &deleted) == 0);
  assert(deleted == 1);

  /* 3. Cohort prior upsert & version query */
  const char *prior = "cohort_prior_blob_v3";
  assert(edr_baseline_sidecar_upsert_cohort_prior(sc, "win11-corp-finance", 3, prior, strlen(prior), t0 + 100LL) == 0);
  int64_t ver = 0;
  assert(edr_baseline_sidecar_get_cohort_prior_version(sc, "win11-corp-finance", &ver) == 0);
  assert(ver == 3);

  edr_local_baseline_destroy(loaded);
  edr_local_baseline_destroy(eng);
  edr_baseline_sidecar_close(sc);
  remove_db_trio(db_path);

  /* Attribute recovery resets without modifying the stored engine or trusting
   * a high score. Only the current streak and its origin survive restart. */
  char cache[600];
  make_test_path(cache, sizeof(cache), "local_evidence_cache.db");
#ifdef EDR_HAVE_SQLITE
  test_weight_rollback(cache);
#endif
  remove_db_trio(s_baseline_db);
  assert(edr_local_baseline_runtime_init(cache, "recovery-test") == 0);
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  }
  assert(v.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  assert(v.recovery_reset == EDR_BASELINE_RESET_HARD_IOA);
  EdrLocalBaselineRuntimeStats before, after;
  assert(edr_local_baseline_runtime_get_stats(&before) == 0 && before.reset_hard_ioa > 0);
  obs.hard_ioa_score = 0.0f;
  obs.event_ns++;
  assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  assert(v.recovery_reset == EDR_BASELINE_RESET_UNTRUSTED);
  obs.signer_trusted = 1u;
  obs.cms_present[EDR_CMS_CH_UNSIGNED_DLL] = 1u;
  obs.cms_keys[EDR_CMS_CH_UNSIGNED_DLL] = 0xfeedfaceULL;
  obs.static_heur_score = 1.0f;
  obs.event_ns++;
  assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  assert(v.recovery_reset == EDR_BASELINE_RESET_SCORE);
  int64_t alert_ns = obs.event_ns + 1;
  edr_local_baseline_runtime_on_alert(alert_ns);
  memset(&obs, 0, sizeof(obs));
  obs.signer_trusted = 1u;
  for (int i = 1; i <= 63; i++) {
    obs.event_ns = alert_ns + (int64_t)i * 30000000000LL;
    assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
    assert(v.recovery_reset == EDR_BASELINE_RESET_NONE && !v.admitted_to_staging);
  }
  assert(edr_local_baseline_runtime_get_stats(&after) == 0);
  assert(after.reset_alert == 1 && after.reset_untrusted == 1 && after.reset_score == 1);
  assert(after.reset_hard_ioa == before.reset_hard_ioa);
  assert(after.frozen_clean_streak == 63 && after.frozen_since_ns == alert_ns);
  (void)edr_local_baseline_runtime_tick((int64_t)time(NULL) * 1000000000LL + 901000000000LL);
#ifdef EDR_HAVE_SQLITE
  /* Read the durable state independently without a graceful shutdown flush. */
  EdrLocalBaselineSidecar *reader = edr_baseline_sidecar_open(s_baseline_db);
  EdrLocalBaselineEngine *saved = edr_local_baseline_create(0);
  assert(reader && saved && !edr_baseline_sidecar_load_checkpoint(reader, saved, NULL, 0));
  assert(edr_local_baseline_frozen_streak(saved, NULL) == 63);
  alert_ns = obs.event_ns + 1000;
  edr_local_baseline_runtime_on_alert(alert_ns);
  int64_t origin = 0;
  assert(!edr_baseline_sidecar_load_checkpoint(reader, saved, NULL, 0));
  assert(!edr_local_baseline_frozen_streak(saved, &origin) && origin == alert_ns);
  edr_local_baseline_destroy(saved);
  edr_baseline_sidecar_close(reader);
  for (int i = 1; i <= 63; i++) {
    obs.event_ns = alert_ns + (int64_t)i * 30000000000LL;
    assert(!edr_local_baseline_runtime_evaluate(&obs, &v));
    assert(v.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  }
#endif
  edr_local_baseline_runtime_shutdown();
  assert(edr_local_baseline_runtime_init(cache, "recovery-test") == 0);
  assert(edr_local_baseline_runtime_get_stats(&after) == 0);
  assert(after.reset_alert == 0 && after.reset_untrusted == 0 &&
         after.reset_score == 0 && after.reset_hard_ioa == 0);
  assert(after.frozen_clean_streak == 63 && after.frozen_since_ns == alert_ns);
  obs.event_ns += 30000000000LL;
  assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  assert(v.state == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);
  assert(edr_local_baseline_runtime_get_stats(&after) == 0);
  assert(after.frozen_clean_streak == 0 && after.frozen_since_ns == 0);
  edr_local_baseline_runtime_shutdown();

  /* 4. Runtime facade lifecycle (init -> benign feed -> tick -> snapshot -> on_alert -> shutdown) */
  remove_db_trio(s_baseline_db);
  assert(edr_local_baseline_runtime_init(cache, "win11-arm64-test") == 0);
  int64_t rt_now = (int64_t)time(NULL) * 1000000000LL;
  for (int i = 0; i < 20; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = rt_now + (int64_t)i * 1000000000LL;
    obs.parent_family_hash = 0x1111ULL;
    obs.child_family_hash = 0x2222ULL + (uint64_t)(i % 3);
    obs.cms_keys[EDR_CMS_CH_PROCESS_PATH] = obs.child_family_hash;
    obs.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
    obs.signer_trusted = 1u;
    obs.hard_ioa_score = 0.0f;
    assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  }
  /* A checkpoint tick must not train bootstrap observations a second time. */
  assert(edr_local_baseline_runtime_tick(rt_now + 25LL * 3600LL * 1000000000LL) == 0u);
  EdrLocalBaselineRuntimeStats st;
  assert(edr_local_baseline_runtime_get_stats(&st) == 0);
  assert(st.evaluated_count == 20u);
  assert(st.benign_evaluated_count == 20u);
  assert(st.alert_evaluated_count == 0u);
  assert(st.matured_count == 20u);
  assert(st.staging_admitted_count == 0u);
  assert(st.sidecar_open == 1u);
  assert(st.checkpoint_saves >= 2u);

  char snap[1024];
  assert(edr_local_baseline_runtime_snapshot_json(snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"schema\":\"edr.local_baseline.snapshot.v1\"") != NULL);
  assert(strstr(snap, "\"evaluated_count\":20") != NULL);
  assert(strstr(snap, "\"benign_evaluated_count\":20") != NULL);
  assert(strstr(snap, "\"cohort\":\"win11-arm64-test\"") != NULL);

  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0 + 26LL * 3600LL * 1000000000LL;
  obs.hard_ioa_score = 0.92f;
  assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  assert(v.hard_prior_shortcircuit == 1u);
  edr_local_baseline_runtime_on_alert(obs.event_ns + 1000LL);

  /* No pre-window checkpoint: recover with the usual clean streak before warmup. */
  assert(!edr_local_baseline_runtime_get_stats(&st));
  assert(st.weight_gaps == 1 && st.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  for (int i = 0; i < 64 + 520; ++i) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = rt_now + 27LL * 3600LL * 1000000000LL + (int64_t)i * 1000000LL;
    obs.parent_family_hash = 0x1111ULL;
    obs.child_family_hash = 0x2222ULL + (uint64_t)(i % 3);
    obs.cms_keys[EDR_CMS_CH_PROCESS_PATH] = obs.child_family_hash;
    obs.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
    obs.signer_trusted = 1u;
    obs.static_heur_score = 0.03f;
    assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  }
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = rt_now + 28LL * 3600LL * 1000000000LL;
  obs.parent_family_hash = 0xdeadbeef0001ULL;
  obs.child_family_hash = 0xdeadbeef0002ULL;
  obs.cms_keys[EDR_CMS_CH_PERSIST_OBJ] = 0xdeadbeef0003ULL;
  obs.cms_present[EDR_CMS_CH_PERSIST_OBJ] = 1u;
  obs.signer_trusted = 0u;
  obs.static_heur_score = 0.55f;
  assert(edr_local_baseline_runtime_evaluate_ctx(
             &obs, 61u, "pid:4120", "\\Microsoft\\Windows\\AegisAptTask\\", &v) == 0);
  char snap_anom[4096];
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  assert(strstr(snap_anom, "\"parent\":\"pid:4120\"") != NULL);
  assert(strstr(snap_anom, "\"child\":\"AegisAptTask\"") != NULL);

  memset(&obs, 0, sizeof(obs));
  obs.event_ns = rt_now + 29LL * 3600LL * 1000000000LL;
  obs.parent_family_hash = 0ULL;
  obs.child_family_hash = 0xdeadbeef1111ULL;
  obs.cms_keys[EDR_CMS_CH_PERSIST_OBJ] = 0xdeadbeef1112ULL;
  obs.cms_present[EDR_CMS_CH_PERSIST_OBJ] = 1u;
  obs.signer_trusted = 0u;
  obs.static_heur_score = 0.65f;
  for (int k = 0; k < 16; ++k) obs.features[k] = 0.99f;
  const char *task = "ActionCenterDeferralTask-88950bcd-257d-400b-9850-fdaffae1c884";
  assert(edr_local_baseline_runtime_evaluate_detail(
             &obs,
             61u,
             NULL,
             task,
             "\\Microsoft\\Windows\\Shell\\ActionCenterDeferralTask-88950bcd-257d-400b-9850-fdaffae1c884",
             "Microsoft Windows",
             &v) == 0);
  assert(v.markov_score == 0.0f);
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  assert(strstr(snap_anom, "ActionCenterDeferralTask-<GUID>") != NULL);
  assert(strstr(snap_anom, "\"actor_signer\":\"Microsoft Windows\"") != NULL);
  assert(strstr(snap_anom, "\"detail\":\"/Microsoft/Windows/Shell/ActionCenterDeferralTask-<GUID>\"") != NULL);

  /* Later hits count toward the group without changing the peak's provenance. */
  char peak_time[64], peak_score[48];
  snprintf(peak_time, sizeof(peak_time), "\"event_ns\":%lld", (long long)obs.event_ns);
  float first_score = v.total_score;
  snprintf(peak_score, sizeof(peak_score), "\"total_score\":%.4f", (double)first_score);
  obs.event_ns += 1000000000LL;
  obs.static_heur_score = 0.35f;
  obs.signer_trusted = 1u;
  assert(edr_local_baseline_runtime_evaluate_detail(
      &obs, 61u, NULL, task, "lower detail", "lower signer", &v) == 0);
  assert(v.total_score < first_score);
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  assert(strstr(snap_anom, "\"hit_count\":2"));
  assert(strstr(snap_anom, peak_time));
  assert(strstr(snap_anom, peak_score));
  assert(strstr(snap_anom, "\"detail\":\"/Microsoft/Windows/Shell/ActionCenterDeferralTask-<GUID>\""));
  assert(strstr(snap_anom, "\"actor_signer\":\"Microsoft Windows\""));
  assert(!strstr(snap_anom, "\"signer_trusted\":true"));

  /* A higher score without optional text must not inherit the old text. */
  obs.event_ns += 1000000000LL;
  obs.static_heur_score = 0.95f;
  assert(edr_local_baseline_runtime_evaluate_detail(
      &obs, 61u, NULL, task, NULL, "", &v) == 0);
  assert(v.total_score > first_score);
  assert(obs.signer_trusted && v.request_collection);
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  snprintf(peak_time, sizeof(peak_time), "\"event_ns\":%lld", (long long)obs.event_ns);
  snprintf(peak_score, sizeof(peak_score), "\"total_score\":%.4f", (double)v.total_score);
  assert(strstr(snap_anom, "\"hit_count\":3"));
  assert(strstr(snap_anom, peak_time));
  assert(strstr(snap_anom, peak_score));
  assert(strstr(snap_anom, "\"signer_trusted\":true"));
  assert(!strstr(snap_anom, "\"actor_signer\":"));
  assert(!strstr(snap_anom, "\"detail\":"));

#ifdef EDR_HAVE_SQLITE
  test_alert_snapshots(cache);
#endif
  edr_local_baseline_runtime_shutdown();

  /* 4b. Signed change ledger authorizes bounded drift for 24h and resets on shutdown */
  assert(edr_local_baseline_runtime_init(cache, "signed-change-test") == 0);
#ifdef EDR_HAVE_SQLITE
  /* Persisted Top-K anomalies must survive shutdown and reopen cleanly. */
  memset(snap_anom, 0, sizeof(snap_anom));
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  assert(strstr(snap_anom, "\"parent\":\"pid:4120\"") != NULL);
  assert(strstr(snap_anom, "\"child\":\"AegisAptTask\"") != NULL);
  assert(strstr(snap_anom, "ActionCenterDeferralTask-<GUID>") != NULL);
  assert(strstr(snap_anom, "\"hit_count\":3") != NULL);
#endif
  int64_t sc_now_ms = 1700000000000LL;
  assert(edr_local_baseline_runtime_has_recent_signed_change(sc_now_ms) == 0);
  edr_local_baseline_runtime_record_signed_change(sc_now_ms, "signed_installer_msi");
  assert(edr_local_baseline_runtime_has_recent_signed_change(sc_now_ms + 3600000LL) == 1);
  assert(edr_local_baseline_runtime_drift_authorized(sc_now_ms + 3600000LL) == 1);
  assert(edr_local_baseline_runtime_has_recent_signed_change(sc_now_ms + 25LL * 3600000LL) == 0);
  assert(edr_local_baseline_runtime_drift_authorized(sc_now_ms + 25LL * 3600000LL) == 0);
  edr_local_baseline_runtime_shutdown();
  assert(edr_local_baseline_runtime_has_recent_signed_change(sc_now_ms + 3600000LL) == 0);

#ifdef EDR_HAVE_SQLITE
  test_corrupt_checkpoint(cache);
  /* 5. Sidecar legacy auto_vacuum=0 + >64 freelist reclamation & v1 checkpoint load */
  char legacy_db[600];
  make_test_path(legacy_db, sizeof(legacy_db), "test_local_baseline_legacy_hygiene.db");
  remove_db_trio(legacy_db);

  sqlite3 *raw_db = NULL;
  assert(sqlite3_open(legacy_db, &raw_db) == SQLITE_OK && raw_db != NULL);
  assert(sqlite3_exec(raw_db,
      "PRAGMA page_size=4096;"
      "PRAGMA auto_vacuum=NONE;"
      "PRAGMA journal_mode=WAL;"
      "CREATE TABLE baseline_checkpoint(id INTEGER PRIMARY KEY CHECK (id = 1),"
      "  cohort_tag TEXT NOT NULL, state TEXT NOT NULL, engine_blob BLOB NOT NULL,"
      "  updated_ns INTEGER NOT NULL, anchor_hash TEXT NOT NULL);",
      NULL, NULL, NULL) == SQLITE_OK);
  EdrLocalBaselineEngine *v1_eng = edr_local_baseline_create(99);
  assert(v1_eng != NULL);
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    edr_local_baseline_evaluate(v1_eng, &obs, &v);
  }
  size_t v1_sz = edr_local_baseline_v1_memory_bytes();
  char anchor_buf[32];
  snprintf(anchor_buf, sizeof(anchor_buf), "%016llx",
           (unsigned long long)test_sidecar_fnv1a_64(v1_eng, v1_sz));
  sqlite3_stmt *ins = NULL;
  assert(sqlite3_prepare_v2(raw_db,
      "INSERT INTO baseline_checkpoint(id, cohort_tag, state, engine_blob, updated_ns, anchor_hash) "
      "VALUES(1, 'v1-cohort', 'FROZEN_SUSPICIOUS_DRIFT', ?, 123, ?);", -1, &ins, NULL) == SQLITE_OK);
  sqlite3_bind_blob(ins, 1, v1_eng, (int)v1_sz, SQLITE_TRANSIENT);
  sqlite3_bind_text(ins, 2, anchor_buf, -1, SQLITE_TRANSIENT);
  assert(sqlite3_step(ins) == SQLITE_DONE);
  sqlite3_finalize(ins);
  assert(sqlite3_exec(raw_db,
      "CREATE TABLE junk(x TEXT);"
      "WITH RECURSIVE cnt(n) AS (SELECT 1 UNION ALL SELECT n+1 FROM cnt WHERE n<1500) "
      "INSERT INTO junk SELECT printf('%0500d', n) FROM cnt;"
      "DROP TABLE junk;", NULL, NULL, NULL) == SQLITE_OK);
  sqlite3_close(raw_db);

  EdrLocalBaselineSidecar *hyg_sc = edr_baseline_sidecar_open(legacy_db);
  assert(hyg_sc != NULL);
  EdrLocalBaselineEngine *v1_loaded = edr_local_baseline_create(1);
  char cohort_buf[64] = {0};
  assert(edr_baseline_sidecar_load_checkpoint(hyg_sc, v1_loaded, cohort_buf, sizeof(cohort_buf)) == 0);
  assert(strcmp(cohort_buf, "v1-cohort") == 0);
  assert(edr_local_baseline_get_state(v1_loaded) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  for (int s = 0; s < 10; s++) {
    assert(edr_baseline_sidecar_save_checkpoint(hyg_sc, "v1-cohort", v1_loaded, t0 + 99LL + s) == 0);
  }
  edr_baseline_sidecar_close(hyg_sc);
  edr_local_baseline_destroy(v1_loaded);
  edr_local_baseline_destroy(v1_eng);

  assert(sqlite3_open(legacy_db, &raw_db) == SQLITE_OK);
  sqlite3_stmt *q = NULL;
  int av = -1, fl = -1;
  assert(sqlite3_prepare_v2(raw_db, "PRAGMA page_size", -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW && sqlite3_column_int(q, 0) == 4096);
  sqlite3_finalize(q);
  assert(sqlite3_prepare_v2(raw_db, "PRAGMA auto_vacuum;", -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW);
  av = sqlite3_column_int(q, 0);
  sqlite3_finalize(q);
  assert(sqlite3_prepare_v2(raw_db, "PRAGMA freelist_count;", -1, &q, NULL) == SQLITE_OK);
  assert(sqlite3_step(q) == SQLITE_ROW);
  fl = sqlite3_column_int(q, 0);
  sqlite3_finalize(q);
  sqlite3_close(raw_db);
  assert(av == 2);
  assert(fl == 0);

  remove_db_trio(legacy_db);
#endif

  /* Confirm local_baseline.db materialized independently */
  FILE *chk = fopen(s_baseline_db, "rb");
  assert(chk != NULL);
  fclose(chk);
  remove_db_trio(s_baseline_db);
  cleanup_test_dir();

  printf("PASS: test_local_baseline_sidecar\n");
  return 0;
}
