#include "edr/behavior_from_slot.h"
#include "edr/command.h"
#include "edr/config.h"
#include "edr/policy_v2.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_auto_kill_calls = 0;
static char g_last_cmd[64];

int edr_ransom_auto_response_enabled(void) { return 1; }

void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) {
  (void)record;
  g_auto_kill_calls++;
  snprintf(g_last_cmd, sizeof(g_last_cmd), "%s", "kill_process_tree");
}

static void fill_high_entropy(uint8_t *buf, size_t n, uint32_t seed) {
  uint32_t x = seed ? seed : 0x9e3779b9u;
  for (size_t i = 0; i < n; i++) {
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    buf[i] = (uint8_t)(x & 0xffu);
  }
}

static void feed_event(uint32_t pid, uint64_t start_key, uint64_t ft, int64_t ts_ns,
                       EdrEventType type, const char *path,
                       int has_sample, double entropy,
                       EdrBehaviorRecord *out) {
  EdrEventSlot slot;
  memset(&slot, 0, sizeof(slot));
  slot.type = type;
  slot.timestamp_ns = (uint64_t)ts_ns;
  int n = snprintf((char *)slot.data, sizeof(slot.data),
      "ETW1\nprov=kfile\nsensor=etw\npid=%u\nprocess=sim.exe\nimg=/tmp/sim\nfile=%s\n"
      "process_start_key=%llu\nprocess_creation_filetime_100ns=%llu\n",
      (unsigned)pid, path, (unsigned long long)start_key, (unsigned long long)ft);
  slot.size = (uint32_t)n;
  memset(out, 0, sizeof(*out));
  edr_behavior_from_slot(&slot, out);
  out->file_actor_generation_validated = 1u;
  out->kernel_file_activity = 1u;
  out->kernel_file_write = (type == EDR_EVENT_FILE_WRITE) ? 1u : 0u;
  if (has_sample) {
    out->ransom_content_sampled = 1u;
    out->ransom_sample_process_start_key = start_key;
    out->ransom_content.file_bytes = 8448u;
    out->ransom_content.region_bytes = 4096u;
    out->ransom_content.region_count = 1u;
    out->ransom_content.entropy[0] = (float)entropy;
  }
  edr_behavior_enrich_file_activity(out);
}

int main(void) {
  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.policy_v2.ransomware_behavior = 1;
  cfg.policy_v2.ransomware_mass_write = 1;
  cfg.policy_v2.ransomware_honey = 0;
  cfg.policy_v2.ransomware_spread = 1;
  snprintf(cfg.policy_v2.ransomware_auto_contain_mode,
           sizeof(cfg.policy_v2.ransomware_auto_contain_mode), "%s", "kill_tree");
  edr_policy_v2_configure(&cfg);

  /* Case 1: 25 single-extension (.locked) high-entropy Create+Delete pairs in 1 dir.
   * Must confirm at pair 20 with replace_create_delete and invoke auto-containment. */
  g_auto_kill_calls = 0;
  g_last_cmd[0] = '\0';
  int confirmed_at = -1;
  int64_t ts = 1700000000000000000LL;
  for (int i = 0; i < 25; i++) {
    char orig[256], enc[256];
    snprintf(orig, sizeof(orig), "/data1/shared/doc_%03d.txt", i);
    snprintf(enc, sizeof(enc), "/data1/shared/doc_%03d.txt.locked", i);
    EdrBehaviorRecord r1, r2;
    feed_event(4200u, 111111u, 134000000000000000ULL, ts + (int64_t)i * 20000000LL,
               EDR_EVENT_FILE_WRITE, enc, 1, 7.95, &r1);
    feed_event(4200u, 111111u, 134000000000000000ULL, ts + (int64_t)i * 20000000LL + 10000000LL,
               EDR_EVENT_FILE_DELETE, orig, 0, 0.0, &r2);
    if (confirmed_at < 0 && strstr(r2.script_snippet, "ransomware_kind=ENCRYPTION_CONFIRMED")) {
      assert(strstr(r2.script_snippet, "confirmation_basis=replace_create_delete") != NULL);
      confirmed_at = i + 1;
    }
  }
  assert(confirmed_at == 20);
  assert(g_auto_kill_calls == 1);
  assert(strcmp(g_last_cmd, "kill_process_tree") == 0);

  /* Case 2: 25 single-extension (.bak) low-entropy plaintext Create+Delete pairs in 1 dir.
   * Must NOT confirm encryption or trigger auto-containment. */
  g_auto_kill_calls = 0;
  for (int i = 0; i < 25; i++) {
    char orig[256], bak[256];
    snprintf(orig, sizeof(orig), "/data1/shared/plain_%03d.txt", i);
    snprintf(bak, sizeof(bak), "/data1/shared/plain_%03d.txt.bak", i);
    EdrBehaviorRecord r1, r2;
    feed_event(4201u, 222222u, 134000000000000000ULL, ts + (int64_t)i * 20000000LL,
               EDR_EVENT_FILE_WRITE, bak, 1, 4.10, &r1);
    feed_event(4201u, 222222u, 134000000000000000ULL, ts + (int64_t)i * 20000000LL + 10000000LL,
               EDR_EVENT_FILE_DELETE, orig, 0, 0.0, &r2);
    assert(strstr(r1.script_snippet, "ransomware_kind=ENCRYPTION_CONFIRMED") == NULL);
    assert(strstr(r2.script_snippet, "ransomware_kind=ENCRYPTION_CONFIRMED") == NULL);
  }
  assert(g_auto_kill_calls == 0);

  uint8_t dummy[16];
  fill_high_entropy(dummy, sizeof(dummy), 1u);
  puts("PASS test_ransom_replace_confirm");
  return 0;
}