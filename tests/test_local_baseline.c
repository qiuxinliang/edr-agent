#include "edr/local_baseline.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t test_fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

static void test_guid_and_hex_normalization(void) {
  uint64_t g1 = edr_local_baseline_hash_normalized(
      "ActionCenterDeferralTask-88950bcd-257d-400b-9850-fdaffae1c884");
  uint64_t g2 = edr_local_baseline_hash_normalized(
      "ActionCenterDeferralTask-11112222-3333-4444-5555-666677778888");
  uint64_t g3 = edr_local_baseline_hash_normalized(
      "actioncenterdeferraltask-{AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE}");
  uint64_t g4 = edr_local_baseline_hash_normalized(
      "actioncenterdeferraltask-{99999999-8888-7777-6666-555544443333}");
  assert(g1 != 0ULL && g1 == g2);
  assert(g3 != 0ULL && g3 == g4 && g3 != g1);

  uint64_t h1 = edr_local_baseline_hash_normalized(
      "C:\\Users\\alice\\AppData\\Local\\Temp\\job_0123456789abcdef\\run.tmp");
  uint64_t h2 = edr_local_baseline_hash_normalized(
      "C:\\Users\\ALICE\\AppData\\Local\\Temp\\job_fedcba987654321001\\run.tmp");
  assert(h1 != 0ULL && h1 == h2);

  /* Short hex (<16 chars) and regular process names remain distinct. */
  uint64_t s1 = edr_local_baseline_hash_normalized("task_0123456789abcde");
  uint64_t s2 = edr_local_baseline_hash_normalized("task_fedcba987654321");
  assert(s1 != s2);
  assert(edr_local_baseline_hash_normalized("svchost.exe") !=
         edr_local_baseline_hash_normalized("notepad.exe"));
}

static void test_frozen_recovery_and_v1_load(void) {
  EdrLocalBaselineEngine *eng = edr_local_baseline_create(123);
  assert(eng != NULL);

  int64_t t0 = 1765000000LL * 1000000000LL;
  EdrBaselineObservation obs;
  EdrBaselineVerdict v;

  /* Freeze engine via suspicious hard_ioa drift. */
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    obs.signer_trusted = 1u;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* Helper clean trusted observation (< 0.35 total_score). */
  int64_t t_rec = t0 + 100LL * 1000000000LL;

  /* 1. 63 clean samples over 40 min -> MUST stay frozen (< 64 samples). */
  for (int i = 0; i < 63; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_rec + (int64_t)i * 40LL * 1000000000LL;
    obs.signer_trusted = 1u;
    obs.static_heur_score = 0.02f;
    edr_local_baseline_evaluate(eng, &obs, &v);
    assert(v.total_score < 0.35f);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* Untrusted event resets clean streak -> 64 more inside 29 min must STILL stay frozen. */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t_rec + 2500LL * 1000000000LL;
  obs.signer_trusted = 0u;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  int64_t t_short = t_rec + 2600LL * 1000000000LL;
  for (int i = 0; i < 70; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_short + (int64_t)i * 20LL * 1000000000LL; /* < 25 min total */
    obs.signer_trusted = 1u;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* hard_ioa > 0 resets streak & cooldown. */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t_short + 2000LL * 1000000000LL;
  obs.signer_trusted = 1u;
  obs.hard_ioa_score = 0.50f;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* Alert rollback also resets cooldown/streak so a subsequent single clean event cannot unlock. */
  int64_t t_pre_rb = t_short + 4000LL * 1000000000LL;
  for (int i = 0; i < 63; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_pre_rb + (int64_t)i * 30LL * 1000000000LL;
    obs.signer_trusted = 1u;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  (void)edr_local_baseline_rollback_on_alert_window(eng, t_pre_rb + 1900LL * 1000000000LL, 0);
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t_pre_rb + 1950LL * 1000000000LL;
  obs.signer_trusted = 1u;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* High total_score (>= 0.35f) resets cooldown even when hard_ioa_score == 0 and signer_trusted == 1. */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t_pre_rb + 4000LL * 1000000000LL;
  obs.signer_trusted = 1u;
  obs.static_heur_score = 1.0f;
  obs.cms_keys[EDR_CMS_CH_UNSIGNED_DLL] = 0xfeedfaceULL;
  obs.cms_present[EDR_CMS_CH_UNSIGNED_DLL] = 1u;
  obs.parent_family_hash = 0xaaaa1111ULL;
  obs.child_family_hash = 0xbbbb2222ULL;
  for (int k = 0; k < 16; k++) obs.features[k] = 0.99f;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.total_score >= 0.35f);
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* Full recovery: >= 64 clean trusted samples spanning >= 30 min transitions to ADAPTIVE_ACTIVE. */
  int64_t t_ok = t_pre_rb + 5000LL * 1000000000LL;
  for (int i = 0; i < 63; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_ok + (int64_t)i * 30LL * 1000000000LL;
    obs.signer_trusted = 1u;
    edr_local_baseline_evaluate(eng, &obs, &v);
    assert(v.state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  }
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t_ok + 63LL * 30LL * 1000000000LL; /* 1890s > 1800s */
  obs.signer_trusted = 1u;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.state == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);

  /* Verify v1 checkpoint backward-compatible load preserves frozen state. */
  size_t v1_sz = edr_local_baseline_v1_memory_bytes();
  size_t cur_sz = edr_local_baseline_memory_bytes();
  assert(v1_sz < cur_sz);
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_ok + 8000LL * 1000000000LL + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  const char *v1_path = "/tmp/test_local_baseline_v1.ckpt";
  struct {
    uint32_t magic;
    uint32_t version;
    uint64_t payload_bytes;
    uint64_t payload_fnv64;
  } v1_hdr;
  v1_hdr.magic = 0x45445242u;
  v1_hdr.version = 1u;
  v1_hdr.payload_bytes = (uint64_t)v1_sz;
  v1_hdr.payload_fnv64 = test_fnv1a_64(eng, v1_sz);
  FILE *fp = fopen(v1_path, "wb");
  assert(fp != NULL);
  assert(fwrite(&v1_hdr, sizeof(v1_hdr), 1u, fp) == 1u);
  assert(fwrite(eng, v1_sz, 1u, fp) == 1u);
  fclose(fp);

  EdrLocalBaselineEngine *restored = edr_local_baseline_create(55);
  assert(restored != NULL);
  assert(edr_local_baseline_load_file(restored, v1_path) == 0);
  assert(edr_local_baseline_get_state(restored) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);
  (void)remove(v1_path);

  edr_local_baseline_destroy(restored);
  edr_local_baseline_destroy(eng);
}

static void test_steady_state_staging_and_missing_parent_markov(void) {
  EdrLocalBaselineEngine *eng = edr_local_baseline_create(77);
  assert(eng != NULL);

  int64_t t0 = 1766000000LL * 1000000000LL;
  EdrBaselineObservation obs;
  EdrBaselineVerdict v;

  /* Warm up past 512 matured samples */
  for (int i = 0; i < 520; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)i * 1000000LL;
    obs.parent_family_hash = 0x1001ULL;
    obs.child_family_hash = 0x2001ULL + (uint64_t)(i % 4);
    obs.cms_keys[EDR_CMS_CH_PROCESS_PATH] = obs.child_family_hash;
    obs.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
    obs.signer_trusted = 1u;
    obs.static_heur_score = 0.03f;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_matured_samples(eng) >= 512u);

  /* Missing parent_family_hash (0ULL) must not fabricate 0.84 Markov rarity spike */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0 + 1000LL * 1000000000LL;
  obs.parent_family_hash = 0ULL;
  obs.child_family_hash = 0x99887766ULL;
  obs.cms_keys[EDR_CMS_CH_PERSIST_OBJ] = 0x99887766ULL;
  obs.cms_present[EDR_CMS_CH_PERSIST_OBJ] = 1u;
  obs.signer_trusted = 1u;
  obs.static_heur_score = 0.03f;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.markov_score == 0.0f);
  assert(v.markov_nll == 0.0f);

  /* Newly seen trusted signed software (cms=1.0, parent!=0 -> total ~0.39) must admit to Staging */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0 + 2000LL * 1000000000LL;
  obs.parent_family_hash = 0x55551111ULL;
  obs.child_family_hash = 0x66662222ULL;
  obs.cms_keys[EDR_CMS_CH_PROCESS_PATH] = 0x66662222ULL;
  obs.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
  obs.signer_trusted = 1u;
  obs.static_heur_score = 0.03f;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.total_score >= 0.25f && v.total_score < 0.50f);
  assert(v.admitted_to_staging == 1u);

  /* Freeze engine, then feed unseen trusted CMS=1.0 nominal traffic (~0.39) over >=30m -> must recover */
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + 3000LL * 1000000000LL + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 10) ? 0.03f : 0.85f;
    obs.signer_trusted = 1u;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  int64_t t_unlock = t0 + 4000LL * 1000000000LL;
  for (int i = 0; i < 65; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t_unlock + (int64_t)i * 30LL * 1000000000LL;
    obs.parent_family_hash = 0x77770000ULL + (uint64_t)i;
    obs.child_family_hash = 0x88880000ULL + (uint64_t)i;
    obs.cms_keys[EDR_CMS_CH_PROCESS_PATH] = obs.child_family_hash;
    obs.cms_present[EDR_CMS_CH_PROCESS_PATH] = 1u;
    obs.signer_trusted = 1u;
    obs.static_heur_score = 0.03f;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);

  edr_local_baseline_destroy(eng);
}

int main(void) {
  size_t mem = edr_local_baseline_memory_bytes();
  printf("local_baseline engine struct size: %zu bytes (%.2f MB)\n", mem, (double)mem / (1024.0 * 1024.0));
  /* Verify bounded constant memory <= 2.2 MB */
  assert(mem <= 2300u * 1024u);

  EdrLocalBaselineEngine *eng = edr_local_baseline_create(42);
  assert(eng != NULL);

  int64_t t0 = 1765000000LL * 1000000000LL;
  EdrBaselineObservation obs;
  EdrBaselineVerdict v;

  /* 1. Unsigned poisoning attempt must be blocked from staging even if low score */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0;
  obs.parent_family_hash = 1001;
  obs.child_family_hash = 2001;
  obs.signer_trusted = 0;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.admitted_to_staging == 0);

  /* 2. Immutable ATT&CK hard prior (e.g. LSASS access) must short-circuit and never enter staging */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0 + 1000000000LL;
  obs.signer_trusted = 1;
  obs.hard_ioa_score = 0.95f;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.hard_prior_shortcircuit == 1);
  assert(v.total_score >= 0.94f);
  assert(v.admitted_to_staging == 0);

  /* 3. 6-channel CMS detects rare unsigned DLL side-loading (channel 5) and short-lived task (channel 6) */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = t0 + 2000000000LL;
  obs.parent_family_hash = 3001;
  obs.child_family_hash = 3002;
  obs.cms_keys[EDR_CMS_CH_UNSIGNED_DLL] = 0xDEADBEEF1234ULL;
  obs.cms_present[EDR_CMS_CH_UNSIGNED_DLL] = 1;
  obs.cms_keys[EDR_CMS_CH_PERSIST_OBJ] = 0xCAFEBABE5678ULL;
  obs.cms_present[EDR_CMS_CH_PERSIST_OBJ] = 1;
  edr_local_baseline_evaluate(eng, &obs, &v);
  assert(v.cms_score > 0.95f);

  /* 4. Uncorrelated suspicious drift freezes baseline */
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = t0 + (int64_t)(10 + i) * 1000000000LL;
    obs.hard_ioa_score = (i < 15) ? 0.05f : 0.85f;
    obs.maintenance_or_signed_update = 0;
    edr_local_baseline_evaluate(eng, &obs, &v);
  }
  assert(edr_local_baseline_get_state(eng) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* 5. Alert rollback clears recent 48h staging */
  size_t cleared = edr_local_baseline_rollback_on_alert(eng, t0 + 100LL * 1000000000LL);
  (void)cleared;

  /* 6. Atomic checkpoint persistence round-trip & tamper detection */
  const char *ckpt_path = "/tmp/test_local_baseline.ckpt";
  assert(edr_local_baseline_save_file(eng, ckpt_path) == 0);

  EdrLocalBaselineEngine *restored = edr_local_baseline_create(99);
  assert(restored != NULL);
  assert(edr_local_baseline_get_state(restored) == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);
  assert(edr_local_baseline_load_file(restored, ckpt_path) == 0);
  assert(edr_local_baseline_get_state(restored) == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT);

  /* Corrupt 1 byte in checkpoint payload -> load must fail and preserve existing state */
  FILE *fp = fopen(ckpt_path, "r+b");
  assert(fp != NULL);
  assert(fseek(fp, 64L, SEEK_SET) == 0);
  int ch = fgetc(fp);
  assert(ch != EOF);
  assert(fseek(fp, 64L, SEEK_SET) == 0);
  assert(fputc(ch ^ 0xFF, fp) != EOF);
  fclose(fp);

  EdrLocalBaselineEngine *clean = edr_local_baseline_create(7);
  assert(edr_local_baseline_load_file(clean, ckpt_path) == -7);
  assert(edr_local_baseline_get_state(clean) == EDR_BASELINE_STATE_ADAPTIVE_ACTIVE);
  (void)remove(ckpt_path);

  edr_local_baseline_destroy(clean);
  edr_local_baseline_destroy(restored);
  edr_local_baseline_destroy(eng);
  test_guid_and_hex_normalization();
  test_frozen_recovery_and_v1_load();
  test_steady_state_staging_and_missing_parent_markov();
  printf("test_local_baseline: ALL PASS\n");
  return 0;
}
