#include "edr/adaptive_collection.h"
#include "edr/behavior_record.h"
#include "edr/config.h"
#include "edr/sensor_interest.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

void edr_correlation_observe_interest(const EdrSensorInterestEvent *ev) {
  (void)ev;
}

static uint64_t test_now_ms = 1000u;
uint64_t edr_adaptive_collection_test_monotonic_ms(void) { return test_now_ms; }

#if defined(_WIN32)
#include <stdlib.h>
static void set_env_value(const char *name, const char *value) {
  _putenv_s(name, value ? value : "");
}
#else
#include <stdlib.h>
static void set_env_value(const char *name, const char *value) {
  setenv(name, value ? value : "", 1);
}
#endif

static EdrConfig adaptive_config(int enabled) {
  EdrConfig cfg;
  memset(&cfg, 0, sizeof(cfg));
  cfg.collection.adaptive_enabled = enabled ? true : false;
  cfg.collection.adaptive_boost_seconds = 180u;
  cfg.collection.adaptive_min_severity = 3u;
  return cfg;
}

static EdrSensorInterestEvent event_of(EdrEventType type, uint32_t pid,
                                       uint32_t ppid, const char *process_name,
                                       const char *path) {
  EdrSensorInterestEvent e;
  memset(&e, 0, sizeof(e));
  e.type = type;
  e.pid = pid;
  e.parent_pid = ppid;
  e.process_start_key = 10000u + pid;
  e.process_creation_filetime_100ns = 20000u + pid;
  snprintf(e.process_name, sizeof(e.process_name), "%s", process_name ? process_name : "");
  snprintf(e.path, sizeof(e.path), "%s", path ? path : "");
  return e;
}

static void set_generation(EdrBehaviorRecord *r, uint32_t pid, uint32_t ppid) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->pid = pid;
  r->process_start_key = 10000u + pid;
  r->process_creation_filetime_100ns = 20000u + pid;
  r->ppid = ppid;
  if (ppid) {
    r->parent_process_start_key = 10000u + ppid;
    r->parent_process_creation_filetime_100ns = 20000u + ppid;
    strcpy(r->parent_resolution_source, "process_tree_cache_verified");
    edr_behavior_bind_parent_context(r);
  }
}

static void test_adaptive_requires_boosted_process_tree(void) {
  EdrConfig cfg = adaptive_config(1);
  EdrBehaviorRecord record;
  set_generation(&record, 100u, 50u);
  edr_adaptive_collection_configure(&cfg);
  edr_adaptive_collection_raise(3, "R-EXEC-002", &record);

  EdrSensorInterestEvent unrelated =
      event_of(EDR_EVENT_FILE_READ, 200u, 20u, "powershell.exe",
               "C:\\Users\\alice\\Documents\\notes.txt");
  assert(edr_adaptive_collection_should_admit_interest(&unrelated) == 0);

  EdrSensorInterestEvent related =
      event_of(EDR_EVENT_FILE_WRITE, 100u, 50u, "powershell.exe",
               "C:\\Users\\alice\\Documents\\notes.txt");
  assert(edr_adaptive_collection_should_admit_interest(&related) == 1);

  EdrSensorInterestEvent child =
      event_of(EDR_EVENT_PROCESS_CREATE, 101u, 100u, "cmd.exe", "");
  assert(edr_adaptive_collection_should_admit_interest(&child) == 0);
  set_generation(&record, 101u, 100u);
  assert(edr_adaptive_collection_should_admit_record(&record) == 1);
  assert(edr_adaptive_collection_should_admit_interest(&child) == 1);

  EdrSensorInterestEvent unrelated_proc =
      event_of(EDR_EVENT_PROCESS_CREATE, 300u, 20u, "cmd.exe", "");
  assert(edr_adaptive_collection_should_admit_interest(&unrelated_proc) == 0);
}

static void test_adaptive_generation_and_inherited_deadline(void) {
  EdrConfig cfg = adaptive_config(1);
  cfg.collection.adaptive_boost_seconds = 30;
  edr_adaptive_collection_configure(&cfg);
  EdrBehaviorRecord r;
  set_generation(&r, 42u, 0u);
  EdrSensorInterestEvent e = event_of(EDR_EVENT_FILE_WRITE, 42u, 0u, "same.exe", "");
  edr_adaptive_collection_raise(2, "below", &r);
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  edr_adaptive_collection_raise(3, "target", &r);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_creation_filetime_100ns++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key--;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_creation_filetime_100ns = 0u;  /* ETW actor key only. */
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key = 0u;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_creation_filetime_100ns = r.process_creation_filetime_100ns;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  r.process_creation_filetime_100ns++;
  assert(!edr_adaptive_collection_should_admit_record(&r));

  test_now_ms += 20000u;
  set_generation(&r, 57u, 0u);
  edr_adaptive_collection_raise(3, "unrelated", &r);
  set_generation(&r, 43u, 42u);
  e = event_of(EDR_EVENT_FILE_WRITE, 43u, 42u, "child.exe", "");
  r.parent_process_start_key++;
  edr_behavior_bind_parent_context(&r);
  assert(!edr_adaptive_collection_should_admit_record(&r));
  r.parent_process_start_key--; /* The old proof must not survive this change. */
  assert(!edr_adaptive_collection_should_admit_record(&r));
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  edr_behavior_bind_parent_context(&r);
  edr_adaptive_collection_observe_parent(&r);
  e.parent_pid = 0;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key--;
  test_now_ms += 10001u;
  assert(edr_adaptive_collection_active()); /* Only the unrelated deadline is later. */
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  assert(!edr_adaptive_collection_should_admit_record(&r));
}

static void test_adaptive_unknown_and_partial_generation(void) {
  EdrConfig cfg = adaptive_config(1);
  edr_adaptive_collection_configure(&cfg);
  EdrBehaviorRecord r;
  set_generation(&r, 710u, 707u);
  r.process_start_key = r.process_creation_filetime_100ns = 0u;
  edr_adaptive_collection_raise(4, "unknown", &r);
  EdrSensorInterestEvent e = event_of(EDR_EVENT_FILE_READ, 710u, 707u, "same.exe", "");
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  EdrSensorInterestEvent parent = event_of(EDR_EVENT_FILE_READ, 707u, 0u, "parent.exe", "");
  assert(!edr_adaptive_collection_should_admit_interest(&parent));
  EdrLiveProcessGeneration av = {0};
  edr_adaptive_collection_raise_for_generation(4, "ave-unknown", &av);
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.type = EDR_EVENT_NET_CONNECT;
  e.remote_port = 445;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.remote_port = 32123;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  av.pid = e.pid;
  av.process_start_key = e.process_start_key;
  edr_adaptive_collection_raise_for_generation(4, "ave", &av);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key = 0u; /* No common field with a key-only trigger. */
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key = av.process_start_key + 1u;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
}

static void test_ambiguous_partial_trigger_cannot_renew_a_lifetime(void) {
  EdrConfig cfg = adaptive_config(1);
  cfg.collection.adaptive_boost_seconds = 30;
  edr_adaptive_collection_configure(&cfg);
  EdrLiveProcessGeneration generation = {911u, 10911u, 20911u};
  EdrSensorInterestEvent e = event_of(EDR_EVENT_FILE_READ, generation.pid, 0u, "", "");
  edr_adaptive_collection_raise_for_generation(4, "first", &generation);
  generation.process_start_key++;
  edr_adaptive_collection_raise_for_generation(4, "second", &generation);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 20000u;
  generation.process_start_key = e.process_start_key = 0u;
  edr_adaptive_collection_raise_for_generation(4, "ambiguous", &generation);
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 10001u;
  assert(edr_adaptive_collection_active());
  e.process_start_key = 10911u;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
}

static void test_full_trigger_binds_disjoint_partial_grants(void) {
  EdrConfig cfg = adaptive_config(1);
  cfg.collection.adaptive_boost_seconds = 30;
  edr_adaptive_collection_configure(&cfg);
  EdrSensorInterestEvent e = event_of(EDR_EVENT_FILE_READ, 912u, 0u, "", "");
  EdrLiveProcessGeneration generation = {e.pid, e.process_start_key, 0u};
  edr_adaptive_collection_raise_for_generation(4, "key-only", &generation);
  generation.process_start_key = 0u;
  generation.creation_filetime_100ns = e.process_creation_filetime_100ns;
  edr_adaptive_collection_raise_for_generation(4, "birth-only", &generation);
  /* A read cannot grant authority to join two otherwise disjoint entries. */
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 20000u;
  generation.process_start_key = e.process_start_key;
  edr_adaptive_collection_raise_for_generation(4, "complete", &generation);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key--;
  test_now_ms += 10001u;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 20000u;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
}

static void test_adaptive_budget_limits_expansion(void) {
  EdrConfig cfg = adaptive_config(1);
  set_env_value("EDR_ADAPTIVE_COLLECTION_ADMIT_BUDGET_PER_MIN", "2");
  set_env_value("EDR_ADAPTIVE_COLLECTION_SCRIPT_BUDGET_PER_MIN", "1");
  edr_adaptive_collection_configure(&cfg);
  EdrBehaviorRecord r;
  set_generation(&r, 1000u, 900u);
  edr_adaptive_collection_raise(3, "R-FILELESS-001", &r);

  EdrSensorInterestEvent first =
      event_of(EDR_EVENT_SCRIPT_POWERSHELL, 1000u, 900u, "powershell.exe", "");
  EdrSensorInterestEvent second =
      event_of(EDR_EVENT_SCRIPT_POWERSHELL, 1000u, 900u, "powershell.exe", "");
  EdrSensorInterestEvent third =
      event_of(EDR_EVENT_FILE_WRITE, 1000u, 900u, "powershell.exe",
               "C:\\Users\\alice\\Documents\\notes.txt");
  assert(edr_adaptive_collection_should_admit_interest(&first) == 1);
  assert(edr_adaptive_collection_should_admit_interest(&second) == 0);
  assert(edr_adaptive_collection_should_admit_interest(&third) == 1);

  EdrSensorInterestEvent fourth =
      event_of(EDR_EVENT_FILE_CREATE, 1000u, 900u, "powershell.exe",
               "C:\\Users\\alice\\Documents\\next.txt");
  assert(edr_adaptive_collection_should_admit_interest(&fourth) == 0);
  set_env_value("EDR_ADAPTIVE_COLLECTION_ADMIT_BUDGET_PER_MIN", "");
  set_env_value("EDR_ADAPTIVE_COLLECTION_SCRIPT_BUDGET_PER_MIN", "");
}

static void test_adaptive_record_rejects_unrepresentable_interest_field(void) {
  EdrConfig cfg = adaptive_config(1);
  EdrBehaviorRecord record;
  edr_adaptive_collection_configure(&cfg);
  set_generation(&record, 714u, 713u);
  edr_adaptive_collection_raise(3, "R-EXEC-002", &record);
  record.type = EDR_EVENT_FILE_WRITE;
  snprintf(record.process_name, sizeof(record.process_name), "%s", "scanner.exe");
  memset(record.file_path, 'p', sizeof(record.file_path) - 1u);
  record.file_path[sizeof(record.file_path) - 1u] = '\0';
  assert(edr_adaptive_collection_should_admit_record(&record) == 0);

  snprintf(record.file_path, sizeof(record.file_path), "%s", "/tmp/lossless-interest.txt");
  assert(edr_adaptive_collection_should_admit_record(&record) == 1);
}

static void test_sensor_interest_fails_full_without_verified_p0_binding(void) {
  EdrConfig cfg = adaptive_config(0);
  const char *manifest_path = "sensor_interest_test_manifest.json";
  FILE *f = fopen(manifest_path, "wb");
  assert(f != NULL);
  fputs("{\"interest_version\":\"sensor-interest-test\","
        "\"rules_bundle_version\":\"test\","
        "\"process_names\":[\"powershell.exe\"],"
        "\"full_admission_event_types\":[],"
        "\"file_path_contains\":[\"\\\\appdata\\\\local\\\\temp\\\\\"],"
        "\"registry_path_contains\":[\"\\\\software\\\\microsoft\\\\windows\\\\currentversion\\\\run\"],"
        "\"remote_ports\":[445]}",
        f);
  fclose(f);
  set_env_value("EDR_SENSOR_INTEREST_PATH", manifest_path);
  set_env_value("EDR_SENSOR_INTEREST_ENABLED", "1");
  edr_adaptive_collection_configure(&cfg);
  edr_sensor_interest_reload();

  EdrSensorInterestEvent ordinary =
      event_of(EDR_EVENT_FILE_READ, 4321u, 1234u, "powershell.exe",
               "C:\\Users\\alice\\Documents\\notes.txt");
  /* A hand-written/narrow manifest without a current P0 artifact binding
   * cannot remove telemetry before the matcher. */
  assert(edr_sensor_interest_should_admit(&ordinary) == 1);

  EdrSensorInterestEvent temp_script =
      event_of(EDR_EVENT_FILE_WRITE, 4321u, 1234u, "powershell.exe",
               "C:\\Users\\alice\\AppData\\Local\\Temp\\payload.ps1");
  assert(edr_sensor_interest_should_admit(&temp_script) == 1);
  {
    EdrSensorInterestStatus status;
    edr_sensor_interest_get_status(&status);
    assert(status.full_admission_contract_valid == 0);
    assert(status.p0_binding_valid == 0);
    assert(status.file_read_full_admission == 1);
    assert(status.file_write_full_admission == 1);
    assert(status.registry_set_full_admission == 1);
  }
  remove(manifest_path);
}

static void test_file_regex_requires_full_event_type_admission(void) {
  EdrConfig cfg = adaptive_config(0);
  const char *manifest_path = "sensor_interest_regex_manifest.json";
  FILE *f = fopen(manifest_path, "wb");
  assert(f != NULL);
  fputs("{\"interest_version\":\"sensor-interest-regex\","
        "\"rules_bundle_version\":\"test\","
        "\"full_admission_event_types\":[\"file_read\",\"file_write\",\"registry_set\"]}", f);
  fclose(f);
  set_env_value("EDR_SENSOR_INTEREST_PATH", manifest_path);
  set_env_value("EDR_SENSOR_INTEREST_ENABLED", "1");
  edr_adaptive_collection_configure(&cfg);
  edr_sensor_interest_reload();

  /* These paths deliberately do not occur in the literal-interest lists.
   * Their enabled P0 rules use regex, so collection must retain them for the
   * authoritative IR matcher rather than guessing regex tokens here. */
  EdrSensorInterestEvent login_data =
      event_of(EDR_EVENT_FILE_READ, 4321u, 1234u, "reader.exe",
               "C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\Default\\Login Data");
  EdrSensorInterestEvent cloud_credentials =
      event_of(EDR_EVENT_FILE_READ, 4321u, 1234u, "reader.exe",
               "C:\\Users\\alice\\.aws\\credentials");
  EdrSensorInterestEvent webshell =
      event_of(EDR_EVENT_FILE_WRITE, 4321u, 1234u, "w3wp.exe",
               "D:\\arbitrary\\unlisted\\shell.php");
  EdrSensorInterestEvent archive =
      event_of(EDR_EVENT_FILE_WRITE, 4321u, 1234u, "archiver.exe",
               "D:\\arbitrary\\unlisted\\archive.7z");
  EdrSensorInterestEvent registry_value_only =
      event_of(EDR_EVENT_REG_SET_VALUE, 4321u, 1234u, "reg.exe",
               "HKCU\\Unlisted\\Arbitrary\\Path");
  assert(edr_sensor_interest_should_admit(&login_data) == 1);
  assert(edr_sensor_interest_should_admit(&cloud_credentials) == 1);
  assert(edr_sensor_interest_should_admit(&webshell) == 1);
  assert(edr_sensor_interest_should_admit(&archive) == 1);
  assert(edr_sensor_interest_should_admit(&registry_value_only) == 1);
  remove(manifest_path);
}

static void test_baseline_collection_stays_local(void) {
  EdrConfig cfg = adaptive_config(1);
  EdrBehaviorRecord r, child;
  set_generation(&r, 331, 0);
  set_generation(&child, 332, 331);
  test_now_ms += 3600000u;
  cfg.collection.adaptive_boost_seconds = 30;
  edr_adaptive_collection_configure(&cfg);
  EdrSensorInterestEvent e = event_of(EDR_EVENT_FILE_WRITE, 331, 0, "actor", "file");
  edr_adaptive_collection_observe_baseline(&r);
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  strcpy(r.process_generation_source, "kernel_payload_live_telemetry");
  edr_adaptive_collection_observe_baseline(&r);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_creation_filetime_100ns++;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e.process_creation_filetime_100ns = 0;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  e.process_start_key = 0;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e = event_of(EDR_EVENT_SCRIPT_POWERSHELL, 331, 0, "actor", "");
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e = event_of(EDR_EVENT_NET_CONNECT, 999, 0, "powershell.exe", "");
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  e = event_of(EDR_EVENT_REG_SET_VALUE, 332, 331, "child", "");
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 29000u;
  edr_adaptive_collection_observe_baseline(&r);
  edr_adaptive_collection_observe_parent(&child);
  assert(edr_adaptive_collection_should_admit_interest(&e));
  test_now_ms += 1000u;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  assert(!edr_adaptive_collection_active());
  set_env_value("EDR_ADAPTIVE_COLLECTION_ADMIT_BUDGET_PER_MIN", "4");
  edr_adaptive_collection_configure(&cfg);
  edr_adaptive_collection_observe_baseline(&r);
  e = event_of(EDR_EVENT_FILE_WRITE, 331, 0, "actor", "file");
  assert(edr_adaptive_collection_should_admit_interest(&e));
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  set_generation(&child, 333, 0);
  edr_adaptive_collection_raise(4, "other-alert", &child);
  set_env_value("EDR_ADAPTIVE_COLLECTION_KEEP_ALL_NET", "1");
  e.type = EDR_EVENT_NET_CONNECT;
  assert(edr_adaptive_collection_should_admit_interest(&e));
  set_env_value("EDR_ADAPTIVE_COLLECTION_KEEP_ALL_NET", "");
  e.type = EDR_EVENT_FILE_WRITE;
  edr_adaptive_collection_raise(4, "priority", &r);
  for (int i = 0; i < 2; ++i) assert(edr_adaptive_collection_should_admit_interest(&e));
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  set_env_value("EDR_ADAPTIVE_COLLECTION_ADMIT_BUDGET_PER_MIN", "");
  test_now_ms += 60000u;
  edr_adaptive_collection_configure(&cfg);
  edr_adaptive_collection_observe_baseline(&r);
  r.process_creation_filetime_100ns++;
  edr_adaptive_collection_observe_baseline(&r);
  e.process_creation_filetime_100ns = 0;
  assert(!edr_adaptive_collection_should_admit_interest(&e));
  cfg.collection.adaptive_enabled = false;
  edr_adaptive_collection_configure(&cfg);
  edr_adaptive_collection_observe_baseline(&r);
  assert(!edr_adaptive_collection_active());
}

static void test_combat_boost_ttl_and_budget(void) {
  EdrConfig cfg = adaptive_config(1);
  test_now_ms += 120000u;
  cfg.collection.adaptive_min_severity = 4u;
  cfg.collection.adaptive_admit_budget_per_min = 100u;
  cfg.collection.boost_expires_at_unix_ms = ((uint64_t)time(NULL) + 120ULL) * 1000ULL;
  edr_adaptive_collection_configure(&cfg);
  assert(edr_adaptive_collection_active());
  EdrAdaptiveCollectionStatus st;
  edr_adaptive_collection_get_status(&st);
  assert(st.active == 1 && st.min_severity <= 2u && st.remaining_s >= 100u);

  /* During active cohort boost, severity=2 alert temporarily lowers threshold and admits script/network. */
  EdrBehaviorRecord r;
  set_generation(&r, 551, 0);
  edr_adaptive_collection_raise(2, "combat-sev2", &r);
  EdrSensorInterestEvent net = event_of(EDR_EVENT_NET_CONNECT, 551, 0, "powershell.exe", "");
  assert(edr_adaptive_collection_should_admit_interest(&net));

  /* Expired boost_expires_at_unix_ms cleanly reverts to min_severity=4 and inactive baseline. */
  test_now_ms += 240000u;
  cfg.collection.boost_expires_at_unix_ms = 1ULL;
  edr_adaptive_collection_configure(&cfg);
  assert(!edr_adaptive_collection_active());
  edr_adaptive_collection_raise(3, "below-minsev4", &r);
  assert(!edr_adaptive_collection_should_admit_interest(&net));
}

int main(void) {
  test_baseline_collection_stays_local();
  test_adaptive_requires_boosted_process_tree();
  test_adaptive_generation_and_inherited_deadline();
  test_adaptive_unknown_and_partial_generation();
  test_ambiguous_partial_trigger_cannot_renew_a_lifetime();
  test_full_trigger_binds_disjoint_partial_grants();
  test_adaptive_budget_limits_expansion();
  test_adaptive_record_rejects_unrepresentable_interest_field();
  test_sensor_interest_fails_full_without_verified_p0_binding();
  test_file_regex_requires_full_event_type_admission();
  test_combat_boost_ttl_and_budget();
  puts("collection_admission ok");
  return 0;
}
