#include "edr/encrypt_p0_rules.h"
#include "edr/evidence_projection.h"
#include "edr/p0_rule_ir.h"
#include "edr/sha256.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
#include <windows.h>

static DWORD WINAPI prepare_initial_bundle(void *unused) {
  (void)unused;
  edr_p0_rule_ir_lazy_init();
  return 0;
}

static void wait_one_ms(void) { Sleep(1); }
#else
#include <pthread.h>
#include <time.h>
#include <unistd.h>

static void *prepare_initial_bundle(void *unused) {
  (void)unused;
  edr_p0_rule_ir_lazy_init();
  return NULL;
}

static void wait_one_ms(void) {
  const struct timespec interval = {0, 1000000L};
  (void)nanosleep(&interval, NULL);
}
#endif

int main(void) {
  static const char rules[] =
      "{\"kind\":\"edr_p0_rule_bundle_ir_v1\",\"ir_schema_version\":10,\"rule_count\":1,"
      "\"rules_bundle_version\":\"projection-startup-fixture\","
      "\"sensor_interest_manifest_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\","
      "\"sensor_interest_manifest_hash_mode\":\"raw-json-v1-p0-artifact-sha256-zeroed\","
      "\"rules\":[{\"id\":\"R-LAB-001\",\"severity\":3,\"title\":\"Synthetic worker\","
      "\"effect\":\"security_alert\",\"event_type\":\"file_write\","
      "\"condition\":{\"file_path_regex_any\":[\"(?i)synthetic-alert\\\\.bin$\"]}}]}";
  char base[128], archive[232], sha[65], missing_sha[65];
  uint8_t *encrypted = NULL;
  size_t encrypted_size = 0;
  assert(edr_sha256_hex((const uint8_t *)rules, sizeof(rules) - 1u, sha) == 0);
  assert(edr_sha256_hex((const uint8_t *)"missing", 7u, missing_sha) == 0);
  assert(edr_p0_encrypt_encrypt_edr1_for_test((const uint8_t *)rules, sizeof(rules) - 1u,
      &encrypted, &encrypted_size) == 0);
#ifdef _WIN32
  unsigned long pid = (unsigned long)GetCurrentProcessId();
#else
  unsigned long pid = (unsigned long)getpid();
#endif
  snprintf(base, sizeof(base), "p0-projection-startup-%lu.edr1", pid);
  snprintf(archive, sizeof(archive), "%s.purpose-%s.edr1", base, sha);
  FILE *f = fopen(base, "wbx");
  assert(f && fwrite(encrypted, 1u, encrypted_size, f) == encrypted_size && fclose(f) == 0);
  free(encrypted);

#ifdef _WIN32
  assert(_putenv_s("EDR_P0_IR_PATH", base) == 0);
  assert(_putenv_s("EDR_P0_PURPOSE_ARCHIVE_BASE", "") == 0);
#else
  assert(setenv("EDR_P0_IR_PATH", base, 1) == 0);
  assert(unsetenv("EDR_P0_PURPOSE_ARCHIVE_BASE") == 0);
#endif
  edr_p0_rule_ir_test_pause_preparation(1);
#ifdef _WIN32
  HANDLE publisher = CreateThread(NULL, 0, prepare_initial_bundle, NULL, 0, NULL);
  assert(publisher);
#else
  pthread_t publisher;
  assert(pthread_create(&publisher, NULL, prepare_initial_bundle, NULL) == 0);
#endif
  unsigned elapsed = 0;
  while (elapsed < 5000u && !edr_p0_rule_ir_test_preparation_paused()) {
    ++elapsed;
    wait_one_ms();
  }
  assert(elapsed < 5000u && !edr_p0_rule_ir_is_ready());
  int pending = edr_p0_rule_ir_projection_matches("R-LAB-001", sha, EDR_EVIDENCE_FILE, "");
  int malformed = edr_p0_rule_ir_projection_matches("R-LAB-001", "invalid", EDR_EVIDENCE_FILE, "");
  edr_p0_rule_ir_test_pause_preparation(0);
#ifdef _WIN32
  assert(WaitForSingleObject(publisher, 5000u) == WAIT_OBJECT_0 && CloseHandle(publisher));
#else
  assert(pthread_join(publisher, NULL) == 0);
#endif
  assert(edr_p0_rule_ir_is_ready());
  int proven = edr_p0_rule_ir_projection_matches("R-LAB-001", sha, EDR_EVIDENCE_FILE, "");
  int forged = edr_p0_rule_ir_projection_matches("R-LAB-001", sha,
      EDR_EVIDENCE_FILE | EDR_EVIDENCE_COMMAND, "");
  int missing = edr_p0_rule_ir_projection_matches("R-LAB-001", missing_sha, EDR_EVIDENCE_FILE, "");
  edr_p0_rule_ir_shutdown();
  assert(remove(base) == 0 && remove(archive) == 0);
  printf("projection pending=%d proven=%d malformed=%d forged=%d missing=%d\n",
         pending, proven, malformed, forged, missing);
  return pending == -1 && proven == 1 && malformed == 0 && forged == 0 && missing == 0 ? 0 : 1;
}
