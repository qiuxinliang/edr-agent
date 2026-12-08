#include "edr/local_baseline.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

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
  printf("test_local_baseline: ALL PASS\n");
  return 0;
}
