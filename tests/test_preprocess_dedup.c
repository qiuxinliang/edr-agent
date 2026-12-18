#include "edr/behavior_record.h"
#include "edr/dedup.h"
#include "edr/emit_rules.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

int edr_emit_rules_evaluate(const EdrBehaviorRecord *r) {
  (void)r;
  return -1;
}

static void init_script(EdrBehaviorRecord *r, uint32_t pid, int64_t ts_ns,
                        const char *snippet) {
  edr_behavior_record_init(r);
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->priority = 1u;
  r->pid = pid;
  r->event_time_ns = ts_ns;
  snprintf(r->process_name, sizeof(r->process_name), "%s", "powershell.exe");
  snprintf(r->script_snippet, sizeof(r->script_snippet), "%s", snippet ? snippet : "");
}

static void test_scriptblock_duplicate_is_coalesced(void) {
  EdrBehaviorRecord r;
  uint64_t dedup_drops = 0u;
  uint64_t rate_drops = 0u;
  edr_dedup_configure(30u, 1000u);
  edr_dedup_reset();

  init_script(&r, 1234u, 1000000000LL,
              "sensor=scriptblock provider=Microsoft-Windows-PowerShell");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "\\Device\\HarddiskVolume3\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "powershell.exe -NoProfile");
  assert(edr_preprocess_should_emit(&r) == 1);

  init_script(&r, 1234u, 1001000000LL,
              "sensor=scriptblock provider=Microsoft-Windows-PowerShell");
  snprintf(r.exe_path, sizeof(r.exe_path), "%s",
           "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r.cmdline, sizeof(r.cmdline), "%s", "powershell.exe -NoProfile");
  assert(edr_preprocess_should_emit(&r) == 0);

  edr_dedup_get_stats(&dedup_drops, &rate_drops);
  assert(dedup_drops == 1u);
  assert(rate_drops == 0u);
}

static void test_distinct_scriptblock_id_is_kept(void) {
  EdrBehaviorRecord r;
  edr_dedup_configure(30u, 1000u);
  edr_dedup_reset();

  init_script(&r, 2222u, 2000000000LL,
              "sensor=scriptblock provider=Microsoft-Windows-PowerShell scriptblock_id=aaa");
  assert(edr_preprocess_should_emit(&r) == 1);

  init_script(&r, 2222u, 2001000000LL,
              "sensor=scriptblock provider=Microsoft-Windows-PowerShell scriptblock_id=bbb");
  assert(edr_preprocess_should_emit(&r) == 1);
}

static void test_same_script_content_coalesces_across_scriptblock_ids(void) {
  EdrBehaviorRecord r;
  edr_dedup_configure(30u, 1000u);
  edr_dedup_reset();

  init_script(&r, 4444u, 2500000000LL,
              "sensor=scriptblock\nprovider=Microsoft-Windows-PowerShell\n"
              "scriptblock_id=aaa\nscript=Get-Process powershell");
  assert(edr_preprocess_should_emit(&r) == 1);

  init_script(&r, 4444u, 2501000000LL,
              "sensor=scriptblock\nprovider=Microsoft-Windows-PowerShell\n"
              "scriptblock_id=bbb\nscript=get-process   powershell");
  assert(edr_preprocess_should_emit(&r) == 0);
}

static void test_priority_zero_script_sensor_still_coalesces(void) {
  EdrBehaviorRecord r;
  edr_dedup_configure(30u, 1000u);
  edr_dedup_reset();

  init_script(&r, 3333u, 3000000000LL,
              "sensor=amsi provider=Microsoft-Antimalware-Scan-Interface amsi_session=1");
  r.priority = 0u;
  assert(edr_preprocess_should_emit(&r) == 1);

  init_script(&r, 3333u, 3001000000LL,
              "sensor=amsi provider=Microsoft-Antimalware-Scan-Interface amsi_session=1");
  r.priority = 0u;
  assert(edr_preprocess_should_emit(&r) == 0);
}

static void test_network_distinct_ports_and_beacon_cadence(void) {
  EdrBehaviorRecord r;
  edr_dedup_configure(30u, 1000u);
  edr_dedup_reset();

  for (uint32_t port = 19001u; port <= 19007u; port++) {
    edr_behavior_record_init(&r);
    r.type = EDR_EVENT_NET_CONNECT;
    r.priority = 2u;
    r.pid = 6660u;
    r.event_time_ns = 4000000000LL;
    snprintf(r.process_name, sizeof(r.process_name), "%s", "powershell.exe");
    snprintf(r.net_dst, sizeof(r.net_dst), "%s", "192.168.1.155");
    r.net_dport = port;
    assert(edr_preprocess_should_emit(&r) == 1);
  }

  /* Same (dst, port) throttled within 10s, allowed after 12s even under 30s default dedup. */
  r.net_dport = 8080u;
  r.event_time_ns = 10000000000LL;
  assert(edr_preprocess_should_emit(&r) == 1);
  r.event_time_ns = 15000000000LL;
  assert(edr_preprocess_should_emit(&r) == 0);
  r.event_time_ns = 22000000000LL;
  assert(edr_preprocess_should_emit(&r) == 1);
}

int main(void) {
  test_scriptblock_duplicate_is_coalesced();
  test_distinct_scriptblock_id_is_kept();
  test_same_script_content_coalesces_across_scriptblock_ids();
  test_priority_zero_script_sensor_still_coalesces();
  test_network_distinct_ports_and_beacon_cadence();
  puts("preprocess_dedup ok");
  return 0;
}
