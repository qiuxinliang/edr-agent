#include "edr/local_baseline_sidecar.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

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
  /* Periodic tick: 25h later should mature staging and save checkpoint */
  (void)edr_local_baseline_runtime_tick(rt_now + 25LL * 3600LL * 1000000000LL);
  EdrLocalBaselineRuntimeStats st;
  assert(edr_local_baseline_runtime_get_stats(&st) == 0);
  assert(st.evaluated_count == 20u);
  assert(st.benign_evaluated_count == 20u);
  assert(st.alert_evaluated_count == 0u);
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

  edr_local_baseline_runtime_shutdown();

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
