#include "../src/storage/evidence_heavy_hitter.h"
#include "../src/core/agent_storage_footprint.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#endif

static void test_path_normalization_and_privacy(void) {
  char out[EDR_HH_PATH_CAP];

  edr_hh_normalize_path(
      "C:\\Users\\Alice\\AppData\\Local\\Temp\\msedge_chrome_Unpacker_12345_abcd\\data.bin",
      out, sizeof(out));
  assert(strstr(out, "Users\\<user>\\") != NULL);
  assert(strstr(out, "Alice") == NULL);
  assert(strstr(out, "msedge_chrome_Unpacker_*") != NULL);

  edr_hh_normalize_path(
      "C:\\Windows\\SystemTemp\\scoped_dir9988_123456789\\{A1B2C3D4-E5F6-7890-ABCD-EF1234567890}\\f.dat:Zone.Identifier?foo=1",
      out, sizeof(out));
  assert(strstr(out, "scoped_dir*") != NULL);
  assert(strstr(out, "<guid>") != NULL);
  assert(strstr(out, "Zone.Identifier") == NULL);
  assert(strstr(out, "foo=1") == NULL);

  edr_hh_normalize_path(
      "/home/bob/work/0123456789abcdef/file\x07\x1b.tmp",
      out, sizeof(out));
  assert(strstr(out, "/home/<user>/") != NULL);
  assert(strstr(out, "bob") == NULL);
  assert(strstr(out, "<hex>") != NULL);
  for (size_t i = 0; out[i]; ++i) {
    assert((unsigned char)out[i] >= 0x20u && (unsigned char)out[i] != 0x7fu);
  }
  assert(strlen(out) < EDR_HH_PATH_CAP);

  char proc[EDR_HH_PROC_CAP];
  edr_hh_normalize_proc("C:\\Program Files\\FDSecurity\\msedge.exe\x01", proc, sizeof(proc));
  assert(strcmp(proc, "msedge.exe") == 0);
}

static void test_space_saving_and_summary(void) {
  EdrHeavyHitterTable t;
  edr_hh_reset(&t, 1000u);

  for (int i = 0; i < 10; ++i) {
    edr_hh_record(&t, "msedge.exe",
                  "C:\\Windows\\SystemTemp\\msedge_chrome_Unpacker_111\\a.pak",
                  11u, 0u, 1000u);
  }
  for (int i = 0; i < 5; ++i) {
    edr_hh_record(&t, "ecagent.exe",
                  "C:\\Users\\Bob\\AppData\\Roaming\\key3.db",
                  11u, 1u, 500u);
  }
  /* Fill beyond EDR_HH_SLOTS to verify bounded Space-Saving eviction. */
  char pbuf[128];
  for (uint32_t i = 0; i < EDR_HH_SLOTS + 40u; ++i) {
    snprintf(pbuf, sizeof(pbuf), "proc_%u.exe", i);
    edr_hh_record(&t, pbuf, "C:\\Temp\\x.log", 12u, 0u, 10u);
  }
  assert(t.used_count == EDR_HH_SLOTS);
  assert(t.total_bytes == 10000u + 2500u + (EDR_HH_SLOTS + 40u) * 10u);
  assert(t.total_rows == 15u + EDR_HH_SLOTS + 40u);

  EdrHeavyHitterSlot top[5];
  size_t n = edr_hh_top_k(&t, top, 5u);
  assert(n == 5u);
  assert(strcmp(top[0].process_name, "msedge.exe") == 0);
  assert(top[0].bytes == 10000u);
  assert(strcmp(top[1].process_name, "ecagent.exe") == 0);
  assert(top[1].bytes == 2500u);

  /* < 60s window yields zero ingest rate and zero ETA (finite, no NaN/Inf). */
  EdrHeavyHitterSummary s;
  edr_hh_summarize(&t, 30000u, 1000u, 100000u, &s);
  assert(s.ingest_bytes_per_active_hour == 0u);
  assert(s.fill_eta_hours == 0u);

  /* 1 hour elapsed => ingest rate == total_bytes */
  edr_hh_summarize(&t, 1000u + 3600000u, 0u, t.total_bytes * 10u, &s);
  assert(s.ingest_bytes_per_active_hour == t.total_bytes);
  assert(s.fill_eta_hours == 10u);
  assert(s.top1_share_bps > 0u && s.top1_share_bps <= 10000u);
  assert(s.top5_share_bps >= s.top1_share_bps && s.top5_share_bps <= 10000u);

  /* Over capacity => ETA 0 */
  edr_hh_summarize(&t, 1000u + 3600000u, 500000u, 100000u, &s);
  assert(s.fill_eta_hours == 0u);

  /* Reset clears session cleanly */
  edr_hh_reset(&t, 9999u);
  assert(t.used_count == 0u && t.total_bytes == 0u && t.total_rows == 0u);
}

#ifndef _WIN32
static void test_footprint_exclusion_and_symlink(void) {
  char root[] = "/tmp/edr-fp-test-XXXXXX";
  assert(mkdtemp(root) != NULL);

  char sub[512], file1[600], file2[600], link[600];
  snprintf(sub, sizeof(sub), "%s/sub", root);
  assert(mkdir(sub, 0700) == 0);

  snprintf(file1, sizeof(file1), "%s/a.bin", root);
  FILE *f = fopen(file1, "wb");
  assert(f);
  char buf[100];
  memset(buf, 'A', sizeof(buf));
  assert(fwrite(buf, 1, sizeof(buf), f) == sizeof(buf));
  fclose(f);

  snprintf(file2, sizeof(file2), "%s/b.bin", sub);
  f = fopen(file2, "wb");
  assert(f);
  assert(fwrite(buf, 1, 50, f) == 50);
  fclose(f);

  snprintf(link, sizeof(link), "%s/sym.bin", root);
  assert(symlink(file1, link) == 0);

  uint64_t bytes = 0;
  uint8_t trunc = 0;
  edr_footprint_dir_bytes(root, NULL, 0, 4, 100, &bytes, &trunc);
  assert(bytes == 150u && trunc == 0u); /* symlink NOT double counted */

  const char *excl[1] = { sub };
  edr_footprint_dir_bytes(root, excl, 1, 4, 100, &bytes, &trunc);
  assert(bytes == 100u && trunc == 0u); /* excluded dir NOT counted */

  unlink(link);
  unlink(file2);
  unlink(file1);
  rmdir(sub);
  rmdir(root);
}
#endif

int main(void) {
  test_path_normalization_and_privacy();
  test_space_saving_and_summary();
#ifndef _WIN32
  test_footprint_exclusion_and_symlink();
#endif
  puts("evidence_heavy_hitter ok");
  return 0;
}
