#include "edr/config.h"
#include "edr/local_baseline.h"
#include "edr/local_baseline_sidecar.h"
#include "edr/pmfe_target_policy.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
void edr_win_listen_apply_config(const EdrConfig *cfg) { (void)cfg; }
#endif

static void test_phase3_defaults_and_toml_roundtrip(void) {
  EdrConfig def_cfg;
  memset(&def_cfg, 0, sizeof(def_cfg));
  edr_config_apply_defaults(&def_cfg);
  assert(!def_cfg.pmfe.idle_scan_enabled);
  assert(def_cfg.pmfe.idle_scan_interval_min == 30u);
  assert(def_cfg.pmfe.idle_scan_max_procs == 8u);
  assert(def_cfg.pmfe.idle_cpu_threshold > 14.9 && def_cfg.pmfe.idle_cpu_threshold < 15.1);
  assert(def_cfg.pmfe.idle_skip_on_battery);
  assert(def_cfg.pmfe.stomp_bytes == 64u);
  assert(def_cfg.pmfe.yara_enabled);
  assert(def_cfg.pmfe.dns_scan_enabled);
  assert(!def_cfg.pmfe.linux_anon_exec_only);
  assert(def_cfg.pmfe.target_outbound_hosts);
  assert(def_cfg.pmfe.target_linux_unbacked_exec);
  assert(def_cfg.pmfe.target_profile_browsers);
  assert(def_cfg.pmfe.target_profile_office);
  assert(def_cfg.pmfe.target_profile_lolbins);
  assert(def_cfg.pmfe.target_custom_procs[0] == '\0');
  assert(def_cfg.pmfe.skip_idle_above_rss_mb == 4096u);

  assert(def_cfg.local_baseline.enabled);
  assert(strcmp(def_cfg.local_baseline.cohort_tag, "default") == 0);
  assert(def_cfg.local_baseline.staging_hours == 24u);
  assert(def_cfg.local_baseline.rollback_hours == 48u);
  assert(def_cfg.local_baseline.maintenance_until_unix_ms == 0);
  assert(def_cfg.local_baseline.trusted_publishers[0] == '\0');
  edr_config_free_heap(&def_cfg);

  const char *src_path = "edr_test_phase3_src.toml";
  const char *out_path = "edr_test_phase3_mat.toml";
  FILE *f = fopen(src_path, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"ep-phase3\"\n\n"
          "[pmfe]\n"
          "idle_scan_enabled = true\n"
          "idle_scan_interval_min = 2\n"
          "idle_scan_max_procs = 200\n"
          "idle_cpu_threshold = 95.0\n"
          "idle_skip_on_battery = false\n"
          "stomp_bytes = 256\n"
          "yara_enabled = false\n"
          "dns_scan_enabled = false\n"
          "linux_anon_exec_only = true\n"
          "target_outbound_hosts = false\n"
          "target_linux_unbacked_exec = true\n"
          "target_profile_browsers = false\n"
          "target_profile_office = true\n"
          "target_profile_lolbins = true\n"
          "target_custom_procs = \"my_erp.exe,nginx-worker\"\n"
          "skip_idle_above_rss_mb = 2048\n\n"
          "[local_baseline]\n"
          "enabled = false\n"
          "cohort_tag = \"finance-win11\"\n"
          "staging_hours = 12\n"
          "rollback_hours = 72\n"
          "maintenance_until_unix_ms = 1900000000000\n"
          "trusted_publishers = \"Contoso Corp, Internal Build CA\"\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  assert(edr_config_load(src_path, &cfg) == EDR_OK);
  assert(cfg.pmfe.idle_scan_enabled);
  /* Verify clamping */
  assert(cfg.pmfe.idle_scan_interval_min == 5u);
  assert(cfg.pmfe.idle_scan_max_procs == 64u);
  assert(cfg.pmfe.idle_cpu_threshold == 80.0);
  assert(!cfg.pmfe.idle_skip_on_battery);
  assert(cfg.pmfe.stomp_bytes == 256u);
  assert(!cfg.pmfe.yara_enabled);
  assert(!cfg.pmfe.dns_scan_enabled);
  assert(cfg.pmfe.linux_anon_exec_only);
  assert(!cfg.pmfe.target_outbound_hosts);
  assert(cfg.pmfe.target_linux_unbacked_exec);
  assert(!cfg.pmfe.target_profile_browsers);
  assert(cfg.pmfe.target_profile_office);
  assert(cfg.pmfe.target_profile_lolbins);
  assert(strcmp(cfg.pmfe.target_custom_procs, "my_erp.exe,nginx-worker") == 0);
  assert(cfg.pmfe.skip_idle_above_rss_mb == 2048u);

  assert(!cfg.local_baseline.enabled);
  assert(strcmp(cfg.local_baseline.cohort_tag, "finance-win11") == 0);
  assert(cfg.local_baseline.staging_hours == 12u);
  assert(cfg.local_baseline.rollback_hours == 72u);
  assert(cfg.local_baseline.maintenance_until_unix_ms == 1900000000000LL);
  assert(strcmp(cfg.local_baseline.trusted_publishers, "Contoso Corp, Internal Build CA") == 0);

  assert(edr_config_save_effective_policy(src_path, out_path, &cfg) == 0);
  EdrConfig reloaded;
  memset(&reloaded, 0, sizeof(reloaded));
  assert(edr_config_load(out_path, &reloaded) == EDR_OK);
  assert(reloaded.pmfe.idle_scan_enabled);
  assert(reloaded.pmfe.stomp_bytes == 256u);
  assert(strcmp(reloaded.pmfe.target_custom_procs, "my_erp.exe,nginx-worker") == 0);
  assert(!reloaded.local_baseline.enabled);
  assert(strcmp(reloaded.local_baseline.cohort_tag, "finance-win11") == 0);
  assert(reloaded.local_baseline.maintenance_until_unix_ms == 1900000000000LL);

  edr_config_free_heap(&cfg);
  edr_config_free_heap(&reloaded);
  (void)remove(src_path);
  (void)remove(out_path);
}

static void test_pmfe_target_profile_and_p0_invariant(void) {
  EdrConfig cfg;
  edr_config_apply_defaults(&cfg);

  assert(edr_pmfe_matches_target_profile(&cfg, "unknown.bin", 1, 0) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "unknown.bin", 0, 1) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "C:\\Program Files\\Google\\chrome.exe", 0, 0) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "C:\\Windows\\System32\\rundll32.exe", 0, 0) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "WINWORD.EXE", 0, 0) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "notepad.exe", 0, 0) == 0);

  cfg.pmfe.target_profile_browsers = false;
  cfg.pmfe.target_profile_office = false;
  cfg.pmfe.target_profile_lolbins = false;
  snprintf(cfg.pmfe.target_custom_procs, sizeof(cfg.pmfe.target_custom_procs), "notepad.exe;custom_daemon");
  assert(edr_pmfe_matches_target_profile(&cfg, "C:\\Windows\\chrome.exe", 0, 0) == 0);
  assert(edr_pmfe_matches_target_profile(&cfg, "C:\\Windows\\notepad.exe", 0, 0) == 1);
  assert(edr_pmfe_matches_target_profile(&cfg, "/opt/bin/custom_daemon", 0, 0) == 1);

  /* High RSS exempts idle/P2 scan, NEVER exempts P0 injection immediate scan. */
  cfg.pmfe.skip_idle_above_rss_mb = 4096u;
  assert(edr_pmfe_idle_should_skip_rss(&cfg, 8192u, EDR_PMFE_BAND_P2) == 1);
  assert(edr_pmfe_idle_should_skip_rss(&cfg, 2048u, EDR_PMFE_BAND_P2) == 0);
  assert(edr_pmfe_idle_should_skip_rss(&cfg, 8192u, EDR_PMFE_BAND_P0) == 0);
  assert(edr_pmfe_idle_should_skip_rss(&cfg, 65536u, EDR_PMFE_BAND_P0) == 0);

  edr_config_free_heap(&cfg);
}

static void test_local_baseline_runtime_policy(void) {
  EdrConfig cfg;
  edr_config_apply_defaults(&cfg);
  cfg.local_baseline.enabled = true;
  snprintf(cfg.local_baseline.cohort_tag, sizeof(cfg.local_baseline.cohort_tag), "%s", "corp-web");
  cfg.local_baseline.staging_hours = 1u;
  cfg.local_baseline.rollback_hours = 2u;
  cfg.local_baseline.maintenance_until_unix_ms = 2000000LL;
  snprintf(cfg.local_baseline.trusted_publishers, sizeof(cfg.local_baseline.trusted_publishers),
           "%s", "Contoso Signer, MyOrg Root");

  edr_local_baseline_runtime_apply_config(&cfg);
  assert(edr_local_baseline_runtime_init("", cfg.local_baseline.cohort_tag) == 0);
  assert(edr_local_baseline_runtime_in_maintenance(1500000LL) == 1);
  assert(edr_local_baseline_runtime_in_maintenance(2500000LL) == 0);
  assert(edr_local_baseline_runtime_match_trusted_publisher("Signed by Contoso Signer Ltd") == 1);
  assert(edr_local_baseline_runtime_match_trusted_publisher("Untrusted Unknown") == 0);

  EdrBaselineObservation obs;
  EdrBaselineVerdict verdict;
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = 10LL * 3600LL * 1000000000LL;
  obs.parent_family_hash = 1001ULL;
  obs.child_family_hash = 2002ULL;
  obs.signer_trusted = 1u;
  /* Trusted bootstrap observations train once. Only later observations
   * participate in the configured one-hour staging delay. */
  for (int i = 0; i < 512; ++i) {
    obs.event_ns += 1000000LL;
    obs.child_family_hash = 2002ULL + (uint64_t)(i % 4);
    assert(edr_local_baseline_runtime_evaluate_ctx(&obs, 1u, "parent", "child", &verdict) == 0);
    assert(!verdict.admitted_to_staging && !verdict.staging_full);
  }
  EdrLocalBaselineRuntimeStats stats;
  assert(edr_local_baseline_runtime_get_stats(&stats) == 0);
  assert(stats.warmup_ready && stats.matured_count == 512u && stats.staging_admitted_count == 0u);
  obs.event_ns += 1000000LL;
  assert(edr_local_baseline_runtime_evaluate_ctx(&obs, 1u, "parent", "child", &verdict) == 0);
  assert(verdict.admitted_to_staging == 1u);

  /* At +1h (staging_hours=1), sample should mature */
  assert(edr_local_baseline_runtime_tick(obs.event_ns + 3540LL * 1000000000LL) == 0u);
  size_t matured = edr_local_baseline_runtime_tick(obs.event_ns + 3600LL * 1000000000LL);
  assert(matured == 1u);
  assert(edr_local_baseline_runtime_get_stats(&stats) == 0);
  assert(stats.matured_count == 513u && stats.staging_admitted_count == 1u);

  /* Disable baseline dynamically and confirm evaluation becomes no-op (returns 1) */
  cfg.local_baseline.enabled = false;
  edr_local_baseline_runtime_apply_config(&cfg);
  assert(edr_local_baseline_runtime_evaluate_ctx(&obs, 1u, "parent", "child", &verdict) == 1);

  edr_local_baseline_runtime_shutdown();
  edr_config_free_heap(&cfg);
}

int main(void) {
  test_phase3_defaults_and_toml_roundtrip();
  test_pmfe_target_profile_and_p0_invariant();
  test_local_baseline_runtime_policy();
  printf("test_phase3_policy_contract: PASS\n");
  return 0;
}
