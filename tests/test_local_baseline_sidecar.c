#include "edr/local_baseline_sidecar.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef EDR_HAVE_SQLITE
#include <sqlite3.h>
#endif

static uint64_t test_sidecar_fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

int main(void) {
  const char *db_path = "/tmp/test_local_baseline_sidecar.db";
  (void)remove(db_path);
  (void)remove("/tmp/test_local_baseline_sidecar.db-wal");
  (void)remove("/tmp/test_local_baseline_sidecar.db-shm");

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
  (void)remove(db_path);
  (void)remove("/tmp/test_local_baseline_sidecar.db-wal");
  (void)remove("/tmp/test_local_baseline_sidecar.db-shm");

  /* 4. Runtime facade lifecycle (init -> benign feed -> tick -> snapshot -> on_alert -> shutdown) */
  const char *fake_ev = "/tmp/local_evidence_cache.db";
  (void)remove("/tmp/local_baseline.db");
  (void)remove("/tmp/local_baseline.db-wal");
  (void)remove("/tmp/local_baseline.db-shm");
  assert(edr_local_baseline_runtime_init(fake_ev, "win11-arm64-test") == 0);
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

  /* Warm up to 512 matured samples and verify pid:<ppid> & trailing-slash task object labels survive */
  for (int i = 0; i < 520; ++i) {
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
  assert(edr_local_baseline_runtime_snapshot_json(snap_anom, sizeof(snap_anom)) == 0);
  snprintf(peak_time, sizeof(peak_time), "\"event_ns\":%lld", (long long)obs.event_ns);
  snprintf(peak_score, sizeof(peak_score), "\"total_score\":%.4f", (double)v.total_score);
  assert(strstr(snap_anom, "\"hit_count\":3"));
  assert(strstr(snap_anom, peak_time));
  assert(strstr(snap_anom, peak_score));
  assert(strstr(snap_anom, "\"signer_trusted\":true"));
  assert(!strstr(snap_anom, "\"actor_signer\":"));
  assert(!strstr(snap_anom, "\"detail\":"));

  edr_local_baseline_runtime_shutdown();

#ifdef EDR_HAVE_SQLITE
  /* 5. Sidecar legacy auto_vacuum=0 + >64 freelist reclamation & v1 checkpoint load */
  const char *legacy_db = "/tmp/test_local_baseline_legacy_hygiene.db";
  (void)remove(legacy_db);
  (void)remove("/tmp/test_local_baseline_legacy_hygiene.db-wal");
  (void)remove("/tmp/test_local_baseline_legacy_hygiene.db-shm");

  sqlite3 *raw_db = NULL;
  assert(sqlite3_open(legacy_db, &raw_db) == SQLITE_OK && raw_db != NULL);
  assert(sqlite3_exec(raw_db,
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

  (void)remove(legacy_db);
  (void)remove("/tmp/test_local_baseline_legacy_hygiene.db-wal");
  (void)remove("/tmp/test_local_baseline_legacy_hygiene.db-shm");
#endif

  /* Confirm local_baseline.db materialized independently */
  FILE *chk = fopen("/tmp/local_baseline.db", "rb");
  assert(chk != NULL);
  fclose(chk);
  (void)remove("/tmp/local_baseline.db");
  (void)remove("/tmp/local_baseline.db-wal");
  (void)remove("/tmp/local_baseline.db-shm");

  printf("PASS: test_local_baseline_sidecar\n");
  return 0;
}
