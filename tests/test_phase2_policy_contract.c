#include "edr/command_util.h"
#include "edr/config.h"
#include "edr/forensic_result_contract.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
void edr_win_listen_apply_config(const EdrConfig *cfg) { (void)cfg; }
#endif

int edr_command_cancel_requested(const char *command_id) { (void)command_id; return 0; }
int edr_ingest_http_configured(void) { return 1; }
int edr_command_state_finish(const char *command_id, const char *command_type,
                             const EdrSoarCommandMeta *meta, const char *response_status,
                             int execution_status, int exit_code, const char *detail,
                             const char *artifacts, int report_pending) {
  (void)command_id; (void)command_type; (void)meta; (void)response_status;
  (void)execution_status; (void)exit_code; (void)detail; (void)artifacts; (void)report_pending;
  return 0;
}
int edr_command_state_finish_once(const char *command_id, const char *command_type,
                                  const EdrSoarCommandMeta *meta, const char *response_status,
                                  int execution_status, int exit_code, const char *detail,
                                  const char *artifacts, int report_pending) {
  return edr_command_state_finish(command_id, command_type, meta, response_status,
                                  execution_status, exit_code, detail, artifacts, report_pending);
}
void edr_command_state_delete_inbox(const char *command_id) { (void)command_id; }
const char *edr_command_normalize_forensic_result(const char *command_type,
                                                  EdrCommandExecutionStatus status,
                                                  int exit_code, const char *detail,
                                                  char *out, size_t out_cap) {
  (void)command_type; (void)status; (void)exit_code; (void)out; (void)out_cap;
  return detail;
}
int edr_parse_json_string(const uint8_t *payload, size_t len, const char *key,
                          char *out, size_t out_size) {
  (void)payload; (void)len; (void)key;
  if (out && out_size > 0u) out[0] = '\0';
  return 0;
}
int edr_parse_json_int(const uint8_t *payload, size_t len, const char *key, int *out) {
  (void)payload; (void)len; (void)key; (void)out;
  return 0;
}

static void test_phase2_toml_roundtrip_and_materialize(void) {
  const char *src_path = "edr_test_phase2_src.toml";
  const char *out_path = "edr_test_phase2_mat.toml";
  FILE *f = fopen(src_path, "wb");
  assert(f != NULL);
  fprintf(f,
          "[agent]\nendpoint_id = \"ep-phase2\"\n\n"
          "[webshell_detector]\n"
          "upload_webshell_files = false\n"
          "alert_threshold = 0.72\n"
          "max_file_size_mb = 32\n"
          "max_upload_size_mb = 8\n"
          "monitor_subdirs = false\n\n"
          "[shellcode_detector]\n"
          "monitor_smb = true\n"
          "monitor_rdp = false\n"
          "flow_scan_first_bytes = 32768\n"
          "reassembly_max_flows = 2048\n"
          "windivert_tcp_ports = \"445,3389\"\n"
          "forensic_save_pcap = true\n\n"
          "[command]\n"
          "isolate_allow_cidrs = \"10.20.0.0/16,192.168.10.5\"\n"
          "isolate_allow_ports = \"443,8443\"\n\n"
          "[self_protect]\n"
          "anti_debug = true\n"
          "subsystem_stale_timeout_s = 45\n"
          "watchdog_process = true\n"
          "watchdog_max_restarts_per_min = 4\n");
  fclose(f);

  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  EdrError err = edr_config_load(src_path, &cfg);
  assert(err == EDR_OK);
  assert(!cfg.webshell_detector.upload_webshell_files);
  assert(cfg.webshell_detector.alert_threshold > 0.71 && cfg.webshell_detector.alert_threshold < 0.73);
  assert(cfg.webshell_detector.max_file_size_mb == 32u);
  assert(cfg.webshell_detector.max_upload_size_mb == 8u);
  assert(!cfg.webshell_detector.monitor_subdirs);
  assert(cfg.shellcode_detector.monitor_smb);
  assert(!cfg.shellcode_detector.monitor_rdp);
  assert(cfg.shellcode_detector.flow_scan_first_bytes == 32768u);
  assert(cfg.shellcode_detector.reassembly_max_flows == 2048u);
  assert(strcmp(cfg.shellcode_detector.windivert_tcp_ports, "445,3389") == 0);
  assert(cfg.shellcode_detector.forensic_save_pcap);
  assert(strcmp(cfg.command.isolate_allow_cidrs, "10.20.0.0/16,192.168.10.5") == 0);
  assert(strcmp(cfg.command.isolate_allow_ports, "443,8443") == 0);
  assert(cfg.self_protect.anti_debug);
  assert(cfg.self_protect.subsystem_stale_timeout_s == 45u);
  assert(cfg.self_protect.watchdog_process);
  assert(cfg.self_protect.watchdog_max_restarts_per_min == 4u);

  assert(edr_config_save_effective_policy(src_path, out_path, &cfg) == 0);
  EdrConfig reloaded;
  memset(&reloaded, 0, sizeof(reloaded));
  assert(edr_config_load(out_path, &reloaded) == EDR_OK);
  assert(strcmp(reloaded.command.isolate_allow_cidrs, "10.20.0.0/16,192.168.10.5") == 0);
  assert(strcmp(reloaded.shellcode_detector.windivert_tcp_ports, "445,3389") == 0);
  assert(reloaded.self_protect.watchdog_process);

  edr_config_free_heap(&cfg);
  edr_config_free_heap(&reloaded);
  (void)remove(src_path);
  (void)remove(out_path);
}

static void test_isolate_allowlist_control_plane_lock_and_wildcard_reject(void) {
  char addrs[256];
  char ports[128];

  edr_command_merge_isolate_allowlist(
      "10.0.0.10", "443",
      "0.0.0.0/0, ::/0, *, 0.0.0.0, 10.20.0.0/16, 10.0.0.10, bad;host",
      "0, 70000, 443, 8443, abc",
      addrs, sizeof(addrs), ports, sizeof(ports));

  assert(strcmp(addrs, "10.0.0.10,10.20.0.0/16") == 0);
  assert(strcmp(ports, "443,8443") == 0);

  /* Boot config fallback test */
  EdrConfig cfg;
  edr_config_apply_defaults(&cfg);
  snprintf(cfg.command.isolate_allow_cidrs, sizeof(cfg.command.isolate_allow_cidrs), "172.16.1.0/24");
  snprintf(cfg.command.isolate_allow_ports, sizeof(cfg.command.isolate_allow_ports), "9443");
  edr_command_bind_config(&cfg);
  edr_command_set_isolate_policy_allowlist("", "");
  assert(strcmp(edr_command_get_isolate_policy_cidrs(), "172.16.1.0/24") == 0);
  assert(strcmp(edr_command_get_isolate_policy_ports(), "9443") == 0);
  edr_command_set_isolate_policy_allowlist("10.99.0.0/16,0.0.0.0/0", "10443,99999");
  assert(strcmp(edr_command_get_isolate_policy_cidrs(), "10.99.0.0/16") == 0);
  assert(strcmp(edr_command_get_isolate_policy_ports(), "10443") == 0);
  edr_command_bind_config(NULL);
}

int main(void) {
  test_phase2_toml_roundtrip_and_materialize();
  test_isolate_allowlist_control_plane_lock_and_wildcard_reject();
  printf("test_phase2_policy_contract: PASS\n");
  return 0;
}
