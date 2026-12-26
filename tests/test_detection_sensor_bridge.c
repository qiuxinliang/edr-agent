#include "edr/behavior_from_slot.h"
#include "edr/detection_decision.h"
#include "edr/policy_v2.h"
#include "edr/windows_event_policy.h"
#include "edr/process_generation.h"
#include "cJSON.h"
#include "../src/collector/security_registry_slot.h"
#include "../src/collector/security_event_xml.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <stdlib.h>
static void test_setenv(const char *k, const char *v) { _putenv_s(k, v); }
static void test_unsetenv(const char *k) { _putenv_s(k, ""); }
#else
#include <unistd.h>
static void test_setenv(const char *k, const char *v) { setenv(k, v, 1); }
static void test_unsetenv(const char *k) { unsetenv(k); }
#endif

static unsigned ransom_response_calls;
static uint32_t last_ransom_response_pid;
int edr_ransom_auto_response_enabled(void) { return 0; }
void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { assert(record); ransom_response_calls++; last_ransom_response_pid = record->pid; }

static void fill_slot(EdrEventSlot *slot, EdrEventType type, const char *text) {
  memset(slot, 0, sizeof(*slot));
  slot->type = type;
  slot->priority = 1u;
  slot->timestamp_ns = 1779338400000000000LL;
  snprintf((char *)slot->data, sizeof(slot->data), "%s", text);
  slot->size = (uint32_t)strlen((const char *)slot->data);
}

/* Counter tests supply an already-bound actor fixture. Separate tests below
 * exercise raw parsing and rejection before that trusted boundary. */
static void enrich_slot_fixture(const EdrEventSlot *slot, EdrBehaviorRecord *r) {
  edr_behavior_from_slot(slot, r);
  if (r->kernel_file_activity) {
    r->file_actor_generation_validated = 1u;
    if (!r->process_start_key) r->process_start_key = ((uint64_t)r->pid << 32u) | 1u;
    if (!r->process_creation_filetime_100ns) {
      r->process_creation_filetime_100ns = 116444736000000001ULL;
    }
  }
  edr_behavior_enrich_file_activity(r);
}

static void eval_slot(const EdrEventSlot *slot, EdrBehaviorRecord *r, EdrDetectionDecision *d) {
  enrich_slot_fixture(slot, r);
  edr_detection_decision_evaluate(r, d);
  assert(!d->drop);
}

static int prepare_file_slot_for_admission(EdrEventSlot *slot) {
  EdrBehaviorRecord record;
  edr_behavior_from_slot(slot, &record);
  int priority = edr_behavior_file_activity_priority(&record);
  if (priority >= 0) {
    slot->priority = (uint8_t)priority;
    slot->p0_critical = priority == 0 ? 1u : 0u;
    slot->ransom_sample_process_start_key = record.ransom_sample_process_start_key;
    slot->ransom_content = record.ransom_content;
    slot->ransom_content_sampled = record.ransom_content_sampled;
  }
  return priority;
}

static void write_high_entropy_fixture(const char *path) {
  FILE *f = fopen(path, "wb");
  if (!f) perror(path);
  assert(f != NULL);
  for (int i = 0; i < 8192; i++) {
    assert(fputc(i & 0xff, f) != EOF);
  }
  assert(fclose(f) == 0);
}

static void create_fixture_directory(char *dir, size_t capacity) {
#ifdef _WIN32
  char temp_path[MAX_PATH];
  DWORD length = GetTempPathA(sizeof(temp_path), temp_path);
  assert(length > 0 && length < sizeof(temp_path));
  assert(capacity >= MAX_PATH);
  assert(GetTempFileNameA(temp_path, "edr", 0, dir) != 0);
  assert(DeleteFileA(dir));
  assert(CreateDirectoryA(dir, NULL));
#else
  const char *tmp = getenv("TMPDIR");
  int length = snprintf(dir, capacity, "%s/edr-ransom.XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
  assert(length > 0 && (size_t)length < capacity);
  assert(mkdtemp(dir) != NULL);
#endif
}

static void remove_fixture_directory(const char *dir) {
#ifdef _WIN32
  assert(RemoveDirectoryA(dir));
#else
  assert(rmdir(dir) == 0);
#endif
}

static void test_ransom_admission_snapshot_is_internal_only(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\nprov=kfile\npid=58990\nprocess_start_key=8990\n"
            "img=C:\\Tools\\fixture.exe\nfile=C:\\Fixture\\doc.bin\n"
            "ransom_content_sampled=1\nransom_content_entropy=8\n"
            "ransom_content_sample_bytes=8192\nransom_sample_process_start_key=8990\n");
  edr_behavior_from_slot(&slot, &record);
  assert(!record.ransom_content_sampled);
  assert(record.ransom_content.region_bytes == 0u);
  assert(record.ransom_sample_process_start_key == 0u);

  slot.ransom_content_sampled = 1u;
  slot.ransom_content.entropy[0] = 7.75f;
  slot.ransom_content.region_bytes = 8192u;
  slot.ransom_sample_process_start_key = 8990u;
  edr_behavior_from_slot(&slot, &record);
  assert(record.ransom_content_sampled);
  assert(record.ransom_content.entropy[0] == 7.75f);
  assert(record.ransom_content.region_bytes == 8192u);
  assert(record.ransom_sample_process_start_key == 8990u);
}

static void test_scriptblock_sensor_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL,
            "ETW1\n"
            "prov=powershell\n"
            "pid=4301\n"
            "ppid=2100\n"
            "img=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "cmd=powershell.exe -nop -enc SQBFAFgA\n"
            "sensor=scriptblock\n"
            "provider=Microsoft-Windows-PowerShell\n"
            "scriptblock_id=9\n"
            "amsi_content=IEX DownloadString AmsiUtils amsiInitFailed\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "sensor=scriptblock") != NULL);
  assert(strstr(r.script_snippet, "amsi_content=IEX_DownloadString_AmsiUtils_amsiInitFailed") != NULL);
  assert(strstr(d.reason, "script_sensor_content") != NULL);
  assert(strstr(r.detection_context, "\"script_sensor\":true") != NULL);
}

static void test_script_digest_scope(void) {
  static const char hash[] =
      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  char input[512];
  snprintf(input, sizeof(input), "ETW1\nprov=ps\neid=4104\npid=4301\n"
           "source=eventlog_ps_4104\noriginal_length=5200\nsha256=%s\n"
           "source_truncated=1\nscript=preview\n", hash);
  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL, input);
  edr_behavior_from_slot(&slot, &r);
  assert(!r.exe_hash[0]);
  assert(strstr(r.script_snippet, hash));
  assert(strstr(r.script_snippet, "original_length=5200"));
  assert(strstr(r.script_snippet, "preview"));

  snprintf(input, sizeof(input), "ETW1\nprov=proc\npid=4301\nsha256=%s\n", hash);
  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE, input);
  edr_behavior_from_slot(&slot, &r);
  assert(!strcmp(r.exe_hash, hash));
}

static void test_amsi_sensor_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL,
            "ETW1\n"
            "prov=amsi\n"
            "pid=4302\n"
            "img=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "sensor=amsi\n"
            "provider=Microsoft-Antimalware-Scan-Interface\n"
            "app_name=PowerShell\n"
            "amsi_content=IEX DownloadString AmsiScanBuffer disable-amsi\n"
            "amsi_result=detected\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "sensor=amsi") != NULL);
  assert(strstr(r.script_snippet, "provider=Microsoft-Antimalware-Scan-Interface") != NULL);
  assert(strstr(d.reason, "script_sensor_content") != NULL);
  assert(strstr(r.detection_context, "\"script_sensor\":true") != NULL);
}

static void test_amsi_source_completeness_and_truncation(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL,
            "ETW1\n"
            "prov=amsi\n"
            "pid=4303\n"
            "img=PowerShell_C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0.26100.9949\n"
            "file=C:\\WINDOWS\\system32\\WindowsPowerShell\\v1.0\\Modules\\Microsoft.PowerShell.Utility\\Microsoft.PowerShell.Utility.psd1\n"
            "sensor=amsi\n"
            "provider=Microsoft-Antimalware-Scan-Interface\n"
            "amsi_content=ModuleVersion = '3.1.0.0'\n");
  edr_behavior_from_slot(&slot, &r);
  assert(strcmp(r.source_completeness, "COMPLETE") == 0);
  assert(r.source_truncated_fields[0] == '\0');

  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL,
            "ETW1\n"
            "prov=amsi\n"
            "pid=4304\n"
            "img=PowerShell_C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0.26100.9949\n"
            "sensor=amsi\n"
            "provider=Microsoft-Antimalware-Scan-Interface\n"
            "amsi_content=Write-Host head ...[TRUNCATED]... Write-Host tail\n");
  edr_behavior_from_slot(&slot, &r);
  assert(strcmp(r.source_completeness, "TRUNCATED") == 0);
  assert(edr_behavior_source_field_truncated(&r, "source.script_snippet"));

  fill_slot(&slot, EDR_EVENT_SCRIPT_POWERSHELL,
            "ETW1\n"
            "prov=amsi\n"
            "pid=4305\n"
            "img=PowerShell_C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\powershell.exe_10.0.26100.9949\n"
            "sensor=amsi\n"
            "provider=Microsoft-Antimalware-Scan-Interface\n"
            "amsi_content_oversized=1\n"
            "amsi_original_bytes=200000\n");
  edr_behavior_from_slot(&slot, &r);
  assert(strcmp(r.source_completeness, "TRUNCATED") == 0);
  assert(edr_behavior_source_field_truncated(&r, "source.script_snippet"));
}

static void test_tls_sensor_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_NET_TLS_HANDSHAKE,
            "ETW1\n"
            "prov=tls\n"
            "pid=4666\n"
            "img=C:\\Windows\\System32\\rundll32.exe\n"
            "dst=203.0.113.44\n"
            "dpt=443\n"
            "proto=tls\n"
            "ja3=72a589da586844d7f0818ce684948eea\n"
            "ja3_rare=1\n"
            "sni=cdn-login.example\n"
            "sni_mismatch=1\n"
            "cert_self_signed=1\n"
            "cert_revoked_ancestor=1\n");
  eval_slot(&slot, &r, &d);
  assert(r.net_dport == 443u);
  assert(r.cert_revoked_ancestor == 1u);
  assert(strstr(r.script_snippet, "ja3_rare=1") != NULL);
  assert(strstr(d.reason, "tls_ja3_sni_cert_anomaly") != NULL);
  assert(strstr(r.detection_context, "\"tls_anomaly\":true") != NULL);
}

static void test_schannel_cert_error_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_NET_TLS_HANDSHAKE,
            "ETW1\n"
            "prov=schannel\n"
            "sensor=tls_etw\n"
            "provider=Microsoft-Windows-Schannel\n"
            "pid=4667\n"
            "tls_sni=bad.example\n"
            "tls_error=0x800B0109\n"
            "cert_subject=CN=bad.example\n"
            "cert_issuer=CN=Untrusted\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "tls_error=0x800B0109") != NULL);
  assert(strstr(d.reason, "tls_ja3_sni_cert_anomaly") != NULL);
  assert(strstr(r.detection_context, "\"tls_anomaly\":true") != NULL);
}

static void test_ransom_counter_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=file_counter\n"
            "pid=4777\n"
            "img=C:\\Users\\alice\\AppData\\Roaming\\backup_update.exe\n"
            "file=C:\\Users\\alice\\Documents\\q1.locked\n"
            "ransom_counter=1\n"
            "file_rate=140\n"
            "ext_burst=31\n"
            "entropy_delta=2.4\n"
            "extension_burst=1\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "file_rate=140") != NULL);
  assert(strstr(d.reason, "ransom_behavior_counter") != NULL);
  assert(strstr(r.detection_context, "\"ransom_behavior\":true") != NULL);
}

static void test_ransom_sliding_window_counter(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrBehaviorRecord signal_record;
  EdrDetectionDecision d;
  int signal_count = 0;
  memset(&signal_record, 0, sizeof(signal_record));

  for (int i = 0; i < 85; i++) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\n"
             "prov=kfile\n"
             "pid=4888\n"
             "img=C:\\Users\\alice\\AppData\\Roaming\\sync_update.exe\n"
             "file=C:\\Users\\alice\\Documents\\quarterly\\doc%02d.%02dlock\n",
             i, i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns = 1779338500000000000LL + (int64_t)i * 10000000LL;
    enrich_slot_fixture(&slot, &r);
    if (strstr(r.script_snippet, "ransom_counter=1") != NULL) {
      signal_record = r;
      signal_count++;
    }
  }

  assert(signal_count >= 1);
  assert(signal_count <= 2);
  edr_detection_decision_evaluate(&signal_record, &d);
  assert(!d.drop);
  assert(strstr(signal_record.script_snippet, "file_rate=") != NULL);
  assert(strstr(signal_record.script_snippet, "ext_burst=") != NULL);
  assert(strstr(signal_record.script_snippet, "ransom_counter_transition=1") != NULL);
  assert(strstr(d.reason, "ransom_behavior_counter") != NULL);
  assert(strstr(signal_record.detection_context, "\"ransom_behavior\":true") != NULL);
  assert(strstr(signal_record.detection_context, "\"state_transition\":true") != NULL);
  assert(strstr(signal_record.detection_context, "ENCRYPTION_CONFIRMED") == NULL);
  assert(strstr(signal_record.detection_context, "\"content_changed_file_count\":0") != NULL);
}

static void test_ransom_repeated_file_and_non_mutations(void) {
  const EdrEventType types[] = {EDR_EVENT_FILE_WRITE, EDR_EVENT_FILE_CREATE, EDR_EVENT_FILE_DELETE};
  unsigned before = ransom_response_calls;
  for (unsigned type = 0; type < sizeof(types) / sizeof(types[0]); ++type) {
    for (unsigned i = 0; i < 220; ++i) {
      EdrEventSlot slot;
      EdrBehaviorRecord r;
      EdrDetectionDecision d;
      char payload[768];
      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=%u\nimg=C:\\Tools\\copyworker.exe\n"
               "file=C:\\Fixture\\d%u\\ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.e%u\n",
               59000u + type, type ? i : 0u, type ? i : 0u);
      fill_slot(&slot, types[type], payload);
      slot.timestamp_ns += (int64_t)i * 100000000LL;
      eval_slot(&slot, &r, &d);
      assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
      assert(strstr(r.detection_context, "ENCRYPTION_CONFIRMED") == NULL);
    }
  }
  assert(ransom_response_calls == before);
}

static void test_ransom_generation_and_file_key_dedup(void) {
  unsigned before = ransom_response_calls;
  for (unsigned i = 0; i < 100; ++i) {
    EdrEventSlot slot;
    EdrBehaviorRecord r;
    char payload[768];
    /* One object renamed repeatedly is one file, not a hundred victims. */
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59010\nprocess_start_key=8001\nfile_key=0x12345\n"
             "img=C:\\Tools\\copyworker.exe\nfile=C:\\Fixture\\doc%u.e%u\n"
             "old_file=C:\\Fixture\\doc%u.e%u\n", i, i, i ? i - 1u : 0u, i ? i - 1u : 0u);
    fill_slot(&slot, EDR_EVENT_FILE_RENAME, payload);
    slot.timestamp_ns += (int64_t)i * 100000000LL;
    enrich_slot_fixture(&slot, &r);
    assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
  }
  for (unsigned i = 0; i < 30; ++i) {
    EdrEventSlot slot;
    EdrBehaviorRecord r;
    char payload[768];
    /* Each generation has only ten files; PID reuse must not merge them. */
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59011\nprocess_start_key=%u\n"
             "img=C:\\Tools\\copyworker.exe\nfile=C:\\Fixture\\doc%u.txt\n", 9000u + i / 10u, i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += (int64_t)i * 100000000LL;
    enrich_slot_fixture(&slot, &r);
    assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
  }
  assert(ransom_response_calls == before);
}

static void test_ransom_content_change_contract(void) {
  char dir[512];
  create_fixture_directory(dir, sizeof(dir));
  test_setenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS", "1");
  test_setenv("EDR_RANSOM_RATE_CONFIRM_FILES", "20");
  for (int changed = 0; changed < 3; ++changed) {
    unsigned before = ransom_response_calls;
    int confirmations = 0;
    for (int pass = 0; pass < 3; ++pass) {
      for (int i = 0; i < 20; ++i) {
        EdrEventSlot slot;
        EdrBehaviorRecord r;
        EdrDetectionDecision d;
        char path[768], payload[1200];
        snprintf(path, sizeof(path), "%s/doc%02d.bin", dir, i);
        if (pass == 0 && changed) {
          FILE *f = fopen(path, "wb");
          assert(f != NULL);
          for (int n = 0; n < 8192; ++n) assert(fputc('a', f) != EOF);
          assert(fclose(f) == 0);
        } else {
          write_high_entropy_fixture(path);
        }
        snprintf(payload, sizeof(payload),
                 "ETW1\nprov=kfile\npid=%u\nprocess_start_key=9500\n"
                 "img=C:\\Tools\\fixture.exe\nfile=%s\n", 59020u + (unsigned)changed, path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20 + i) * 1000000000LL;
        if (changed == 2) {
          /* Native Create supplies the baseline without a FileKey. Subsequent
           * opens may reuse the same kernel key for different file paths. */
          slot.type = EDR_EVENT_FILE_CREATE;
          enrich_slot_fixture(&slot, &r);
          if (pass == 0) continue;
          slot.type = EDR_EVENT_FILE_WRITE;
          size_t n = strlen((const char *)slot.data);
          snprintf((char *)slot.data + n, sizeof(slot.data) - n, "file_key=0xabc\n");
          slot.size = (uint32_t)strlen((const char *)slot.data);
          slot.timestamp_ns += 1LL;
        }
        eval_slot(&slot, &r, &d);
        if (strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) {
          assert(changed && pass > 0);
          assert(strstr(r.detection_context, "\"evidence_version\":3"));
          assert(strstr(r.detection_context, "\"confirmation_basis\":\"content_change\""));
          assert(strstr(r.detection_context, "\"unique_file_count\":20"));
          assert(strstr(r.detection_context, "\"content_changed_file_count\":20"));
          confirmations++;
        }
      }
    }
    assert(changed ? confirmations > 0 : confirmations == 0);
    assert(ransom_response_calls == before + (unsigned)(changed != 0));
  }
  for (unsigned i = 0; i < 20; ++i) {
    char path[768], payload[1200];
    EdrEventSlot slot;
    EdrBehaviorRecord record;
    snprintf(path, sizeof(path), "%s/doc%02u.bin", dir, i);
    FILE *file = fopen(path, "wb");
    assert(file && fclose(file) == 0);
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59800\nimg=C:\\Tools\\fixture.exe\nfile=%s\n", path);
    fill_slot(&slot, EDR_EVENT_FILE_CREATE, payload);
    slot.timestamp_ns += (int64_t)i * 20000000LL;
    enrich_slot_fixture(&slot, &record);
    /* CreateNewFile repeats the empty-file notification, not a mutation. */
    slot.timestamp_ns += 1LL;
    enrich_slot_fixture(&slot, &record);
    file = fopen(path, "wb");
    assert(file);
    for (unsigned n = 0; n < 8192; ++n) assert(fputc('a', file) != EOF);
    assert(fclose(file) == 0);
    slot.type = EDR_EVENT_FILE_WRITE;
    slot.timestamp_ns += 1LL;
    enrich_slot_fixture(&slot, &record);
    if (i == 19u) {
      assert(strstr(record.script_snippet, "content_entropy_ok=1"));
      assert(strstr(record.script_snippet, "content_sample_bytes=8192"));
      assert(strstr(record.script_snippet, "sampled_file_count=20"));
    }
  }
  test_unsetenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS");
  test_unsetenv("EDR_RANSOM_RATE_CONFIRM_FILES");
  for (int i = 0; i < 20; ++i) {
    char path[768];
    snprintf(path, sizeof(path), "%s/doc%02d.bin", dir, i);
    assert(remove(path) == 0);
  }
  remove_fixture_directory(dir);
}

static void test_ransom_delayed_queue_preserves_burst_and_content_change(void) {
  enum { FILE_COUNT = 220, MAX_QUEUED = FILE_COUNT * 2 };
  char dir[512];
  EdrEventSlot *queued = (EdrEventSlot *)calloc(MAX_QUEUED, sizeof(*queued));
  assert(queued != NULL);
  create_fixture_directory(dir, sizeof(dir));

  size_t queued_count = 0u;
  unsigned before = ransom_response_calls;
  for (int i = 0; i < FILE_COUNT; ++i) {
    char path[768], payload[1200];
    FILE *file;
    EdrEventSlot slot;
    snprintf(path, sizeof(path), "%s/bulk%03d.bin", dir, i);
    file = fopen(path, "wb");
    assert(file != NULL);
    for (int n = 0; n < 8192; ++n) assert(fputc('a', file) != EOF);
    assert(fclose(file) == 0);
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59910\nprocess_start_key=9910\n"
             "img=C:\\Tools\\bulk-writer.exe\nfile=%s\n", path);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += (uint64_t)i * 10000000ULL;
    int priority = prepare_file_slot_for_admission(&slot);
    assert(priority == (i < 19 ? 1 : 0));
    if (i < 19) {
      assert(!slot.ransom_content_sampled);
    } else if (i < 83) {
      assert(slot.ransom_content_sampled);
      assert(slot.ransom_content.region_bytes == 8192u);
    }
    /* Model a saturated ordinary partition: only burst-promoted records reach
     * preprocess, and none are consumed until the later overwrite finishes. */
    if (priority == 0) queued[queued_count++] = slot;
  }
  for (int i = 0; i < FILE_COUNT; ++i) {
    char path[768], payload[1200];
    EdrEventSlot slot;
    snprintf(path, sizeof(path), "%s/bulk%03d.bin", dir, i);
    write_high_entropy_fixture(path);
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59910\nprocess_start_key=9910\n"
             "img=C:\\Tools\\bulk-writer.exe\nfile=%s\n", path);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += 3000000000ULL + (uint64_t)i * 10000000ULL;
    assert(prepare_file_slot_for_admission(&slot) == 0);
    assert(slot.ransom_content_sampled == (i >= 19 && i < 83 ? 1u : 0u));
    queued[queued_count++] = slot;
  }
  assert(queued_count == (size_t)(FILE_COUNT - 19 + FILE_COUNT));

  int confirmations = 0;
  for (size_t i = 0; i < queued_count; ++i) {
    EdrBehaviorRecord record;
    EdrDetectionDecision decision;
    eval_slot(&queued[i], &record, &decision);
    if (strstr(record.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) {
      assert(strstr(record.detection_context, "\"confirmation_basis\":\"content_change\""));
      assert(strstr(record.script_snippet, "content_sample_source=collector_admission"));
      assert(strstr(record.detection_context, "\"content_changed_file_count\":20"));
      confirmations++;
    }
  }
  assert(confirmations > 0);
  assert(ransom_response_calls == before + 1u);

  for (int i = 0; i < FILE_COUNT; ++i) {
    char path[768];
    snprintf(path, sizeof(path), "%s/bulk%03d.bin", dir, i);
    assert(remove(path) == 0);
  }
  remove_fixture_directory(dir);
  free(queued);
}

/* Harmless file fixtures: no encryption program or recovery command is executed.
 * Only the test directory is written, and response remains a counted hook. */
static void write_partial_fixture(const char *path, int tail_changed, int high_prefix, int resized) {
  FILE *f = fopen(path, "wb");
  assert(f);
  unsigned size = 262144u + (resized ? 4096u : 0u);
  for (unsigned i = 0; i < size; ++i) {
    int changed = (tail_changed && i >= size - 2048u) || (high_prefix && i < 8192u);
    assert(fputc(changed ? (int)(i & 255u) : 'a', f) != EOF);
  }
  assert(fclose(f) == 0);
}

static void test_ransom_partial_content_regions(void) {
  char dir[512];
  create_fixture_directory(dir, sizeof(dir));
  test_setenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS", "1");
  test_setenv("EDR_RANSOM_RATE_CONFIRM_FILES", "20");
  for (unsigned scenario = 0; scenario < 5; ++scenario) {
    unsigned before = ransom_response_calls;
    unsigned confirmed = 0u;
    for (unsigned pass = 0; pass < 2; ++pass) {
      for (unsigned i = 0; i < 20; ++i) {
        char path[768], payload[1200];
        EdrEventSlot slot;
        EdrBehaviorRecord r;
        EdrDetectionDecision d;
        snprintf(path, sizeof(path), "%s/partial-%u.bin", dir, i);
        /* 0 tail-only, 1 tail plus already-high prefix, 2 unchanged archive,
         * 3 resize invalidates geometry, 4 first observation already changed. */
        int changed = (scenario < 2 || scenario == 3) ? pass != 0 : scenario == 4;
        write_partial_fixture(path, changed, scenario == 1 || scenario == 2, scenario == 3 && pass);
        snprintf(payload, sizeof(payload), "ETW1\nprov=kfile\npid=%u\nprocess_start_key=9550\n"
            "img=C:\\Tools\\fixture.exe\nfile=%s\n", 59600u + scenario, path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20 + i) * 1000000000LL;
        eval_slot(&slot, &r, &d);
        if (strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) confirmed++;
        if (pass && i == 19 && scenario < 2 && confirmed) {
          assert(strstr(r.script_snippet, "content_sample_regions=4"));
          assert(strstr(r.script_snippet, "content_sample_bytes=2048"));
          cJSON *context = cJSON_Parse(r.detection_context);
          assert(context);
          cJSON *control = cJSON_GetObjectItemCaseSensitive(context, "ransom_control");
          cJSON *regions = cJSON_GetObjectItemCaseSensitive(control, "content_sample_regions");
          cJSON *file_bytes = cJSON_GetObjectItemCaseSensitive(control, "content_sample_file_bytes");
          assert(cJSON_IsNumber(regions) && regions->valueint == 4);
          assert(cJSON_IsString(file_bytes) && strcmp(file_bytes->valuestring, "262144") == 0);
          cJSON_Delete(context);
        }
      }
    }
    if ((scenario < 2) != (confirmed > 0u)) {
      fprintf(stderr, "partial scenario %u confirmations=%u\n", scenario, confirmed);
      abort();
    }
    assert(ransom_response_calls == before + (scenario < 2 ? 1u : 0u));
  }
  for (unsigned i = 0; i < 20; ++i) {
    char path[768]; snprintf(path, sizeof(path), "%s/partial-%u.bin", dir, i); assert(remove(path) == 0);
  }
  test_unsetenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS");
  test_unsetenv("EDR_RANSOM_RATE_CONFIRM_FILES");
  remove_fixture_directory(dir);
}

static void test_ransom_slow_window_and_unreadable_content(void) {
  char dir[512]; create_fixture_directory(dir, sizeof(dir));
  test_setenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS", "1");
  test_setenv("EDR_RANSOM_RATE_CONFIRM_FILES", "20");
  for (unsigned extended = 0; extended < 2; ++extended) {
    test_setenv("EDR_RANSOM_COUNTER_WINDOW_S", extended ? "300" : "60");
    unsigned before = ransom_response_calls;
    for (unsigned pass = 0; pass < 2; ++pass) {
      for (unsigned i = 0; i < 20; ++i) {
        char path[768], payload[1200]; EdrEventSlot slot; EdrBehaviorRecord r;
        snprintf(path, sizeof(path), "%s/slow-%u.bin", dir, i);
        write_partial_fixture(path, pass != 0, 0, 0);
        snprintf(payload, sizeof(payload), "ETW1\nprov=kfile\npid=%u\nprocess_start_key=9560\n"
            "img=C:\\Tools\\fixture.exe\nfile=%s\n", 59610u + extended, path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20 + i) * 4000000000LL;
        enrich_slot_fixture(&slot, &r);
      }
    }
    assert(ransom_response_calls == before + extended);
  }
  unsigned before = ransom_response_calls;
  for (unsigned i = 0; i < 20; ++i) {
    char path[768], payload[1200]; EdrEventSlot slot; EdrBehaviorRecord r;
    snprintf(path, sizeof(path), "%s/slow-%u.bin", dir, i); assert(remove(path) == 0);
    snprintf(payload, sizeof(payload), "ETW1\nprov=kfile\npid=59612\nprocess_start_key=9561\n"
        "img=C:\\Tools\\fixture.exe\nfile=%s\n", path);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload); enrich_slot_fixture(&slot, &r);
  }
  assert(ransom_response_calls == before);
  test_unsetenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS");
  test_unsetenv("EDR_RANSOM_RATE_CONFIRM_FILES");
  test_unsetenv("EDR_RANSOM_COUNTER_WINDOW_S");
  remove_fixture_directory(dir);
}

static void test_ransom_tracking_capacity_is_explicit(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  unsigned before = ransom_response_calls;
  for (unsigned i = 0; i < 2050; ++i) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59030\nimg=C:\\Tools\\copyworker.exe\n"
             "file=C:\\Fixture\\doc%u.txt\n", i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += (int64_t)i * 1000000LL;
    enrich_slot_fixture(&slot, &r);
    assert(strstr(r.script_snippet, "ENCRYPTION_CONFIRMED") == NULL);
  }
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(r.detection_context, "\"tracking_saturated\":true"));
  assert(ransom_response_calls == before);
}

static void test_ransom_alert_volume_is_bounded(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  int signal_count = 0;
  int transition_count = 0;
  int summary_count = 0;

  test_setenv("EDR_RANSOM_COUNTER_WINDOW_S", "600");
  test_setenv("EDR_RANSOM_COUNTER_SUMMARY_S", "30");
  for (int i = 0; i < 1000; i++) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\n"
             "prov=kfile\n"
             "pid=5098\n"
             "img=C:\\Users\\alice\\AppData\\Roaming\\sync_update.exe\n"
             "file=C:\\Users\\alice\\Documents\\bulk\\d%02d\\doc%04d.e%02d\n",
             i % 16, i, i % 20);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns = 1779338900000000000LL + (int64_t)i * 100000000LL;
    enrich_slot_fixture(&slot, &r);
    edr_windows_event_policy_apply(&r);
    if (strstr(r.script_snippet, "ransom_counter=1") == NULL) {
      continue;
    }
    signal_count++;
    transition_count += strstr(r.script_snippet, "ransom_counter_transition=1") != NULL;
    summary_count += strstr(r.script_snippet, "ransom_counter_summary=1") != NULL;
    assert(r.priority == 0u);
    edr_detection_decision_evaluate(&r, &d);
    assert(strstr(d.reason, "ransom_behavior_counter") != NULL);
  }
  test_unsetenv("EDR_RANSOM_COUNTER_WINDOW_S");
  test_unsetenv("EDR_RANSOM_COUNTER_SUMMARY_S");

  assert(signal_count >= 3);
  assert(signal_count <= 5);
  assert(transition_count >= 1);
  assert(transition_count <= 2);
  assert(summary_count <= 3);
}

static void test_invalid_file_path_does_not_raise_ransom_counter(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=kfile\n"
            "pid=4889\n"
            "img=C:\\Program Files (x86)\\Sangfor\\SSL\\ECAgent\\ECAgent.exe\n"
            "file=badname\n");
  enrich_slot_fixture(&slot, &r);
  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(r.script_snippet, "invalid_file_path=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_counter_suppressed=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
  assert(strstr(d.reason, "ransom_behavior_counter") == NULL);
  assert(strstr(d.reason, "ransom_kill_chain_candidate") == NULL);
}

static void test_low_value_process_does_not_raise_ransom_counter(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;

  for (int i = 0; i < 90; i++) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\n"
             "prov=kfile\n"
             "pid=4890\n"
             "img=C:\\Program Files (x86)\\Sangfor\\SSL\\ECAgent\\ECAgent.exe\n"
             "file=C:\\ProgramData\\Sangfor\\SSL\\cache\\doc%02d.%02dlock\n",
             i, i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns = 1779338550000000000LL + (int64_t)i * 10000000LL;
    enrich_slot_fixture(&slot, &r);
  }

  edr_detection_decision_evaluate(&r, &d);
  assert(strstr(r.script_snippet, "low_value_ransom_process=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_counter_suppressed=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
  assert(strstr(d.reason, "ransom_behavior_counter") == NULL);
  assert(strstr(d.reason, "ransom_kill_chain_candidate") == NULL);
}

static void test_ransom_note_burst_counter(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;

  for (int i = 0; i < 2; i++) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\n"
             "prov=kfile\n"
             "pid=4998\n"
             "img=C:\\Users\\alice\\AppData\\Roaming\\sync_update.exe\n"
             "file=C:\\Users\\alice\\Documents\\HOW_TO_RESTORE_%02d.txt\n",
             i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns = 1779338600000000000LL + (int64_t)i * 1000000000LL;
    enrich_slot_fixture(&slot, &r);
  }

  edr_detection_decision_evaluate(&r, &d);
  assert(!d.drop);
  assert(strstr(r.script_snippet, "ransom_note_count=2") != NULL);
  assert(strstr(r.script_snippet, "ransom_note_burst=1") != NULL);
  assert(strstr(d.reason, "ransom_note_burst") != NULL);
  assert(strstr(r.detection_context, "\"ransom_note_burst\":true") != NULL);
}

static void test_ransom_canary_deterministic_context(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  test_setenv("EDR_RANSOM_CANARY_PATH", "C:\\Users\\Public\\~$canary.docx");
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=kfile\n"
            "pid=5008\n"
            "img=C:\\Users\\alice\\AppData\\Roaming\\sync_update.exe\n"
            "file=C:\\Users\\Public\\~$canary.docx\n");
  eval_slot(&slot, &r, &d);
  test_unsetenv("EDR_RANSOM_CANARY_PATH");
  assert(r.priority == 0u);
  assert(strstr(r.script_snippet, "ransom_canary=1") != NULL);
  assert(strstr(d.reason, "ransom_canary_deterministic_encryption") != NULL);
  assert(strstr(r.detection_context, "\"kind\":\"DETERMINISTIC_ENCRYPTION\"") != NULL);
  assert(strstr(r.detection_context, "\"canary\":true") != NULL);
  assert(strstr(r.detection_context, "\"severity\":4") != NULL);
  assert(strstr(r.detection_context, "\"confirmation_basis\":\"canary_mutation\"") != NULL);
  test_setenv("EDR_RANSOM_CANARY_PATH", "C:\\Users\\Public\\~$canary.docx");
  unsigned before = ransom_response_calls;
  slot.type = EDR_EVENT_FILE_CREATE;
  eval_slot(&slot, &r, &d);
  test_unsetenv("EDR_RANSOM_CANARY_PATH");
  assert(strstr(r.detection_context, "\"canary\":true") == NULL);
  assert(ransom_response_calls == before);
}

static void test_ransom_generic_canary_filename_is_not_deterministic(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  test_unsetenv("EDR_RANSOM_CANARY_PATH");
  test_unsetenv("EDR_RANSOM_CANARY_TOKENS");
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=kfile\n"
            "pid=5009\n"
            "img=C:\\Users\\alice\\AppData\\Roaming\\word.exe\n"
            "file=C:\\Users\\alice\\Documents\\canary.docx\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "ransom_canary=1") == NULL);
  assert(strstr(d.reason, "ransom_canary_deterministic_encryption") == NULL);
}

static void test_ransom_counter_allowlist_suppresses_rate_only(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  test_setenv("EDR_RANSOM_COUNTER_ALLOWLIST", "C:\\Program Files\\TrustedBackup\\trustedbackup.exe");
  for (int i = 0; i < 90; i++) {
    char payload[768];
    snprintf(payload, sizeof(payload),
             "ETW1\n"
             "prov=kfile\n"
             "pid=5018\n"
             "img=C:\\Program Files\\TrustedBackup\\trustedbackup.exe\n"
             "file=C:\\Users\\alice\\Documents\\bulk\\doc%02d.%02dlock\n",
             i, i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns = 1779338700000000000LL + (int64_t)i * 10000000LL;
    enrich_slot_fixture(&slot, &r);
  }
  edr_detection_decision_evaluate(&r, &d);
  test_unsetenv("EDR_RANSOM_COUNTER_ALLOWLIST");
  assert(!d.drop);
  assert(strstr(r.script_snippet, "ransom_counter_allowlisted=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
  assert(strstr(r.detection_context, "\"ransom_counter_allowlisted\":true") != NULL);
  assert(strstr(r.detection_context, "\"counter_suppressed\":true") != NULL);
}

static void test_ransom_allowlist_does_not_match_similar_identity(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  test_setenv("EDR_RANSOM_COUNTER_ALLOWLIST", "C:\\Program Files\\TrustedBackup\\trustedbackup.exe");
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=kfile\n"
            "pid=5019\n"
            "img=C:\\Program Files\\TrustedBackup\\trustedbackup.exe.bak\n"
            "file=C:\\Users\\alice\\Documents\\bulk\\doc01.locked\n");
  enrich_slot_fixture(&slot, &r);
  edr_detection_decision_evaluate(&r, &d);
  test_unsetenv("EDR_RANSOM_COUNTER_ALLOWLIST");
  assert(strstr(r.script_snippet, "ransom_counter_allowlisted=1") == NULL);
  assert(strstr(r.detection_context, "\"counter_suppressed\":true") == NULL);
}

static void test_ransom_content_entropy_and_extension_change(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  char dir[512], path[768];
  create_fixture_directory(dir, sizeof(dir));
  snprintf(path, sizeof(path), "%s/edr_ransom_entropy_fixture.locked", dir);
  write_high_entropy_fixture(path);
  char payload[1200];
  snprintf(payload, sizeof(payload),
           "ETW1\n"
           "prov=kfile\n"
           "pid=5028\n"
           "ppid=4028\n"
           "parent_img=C:\\Users\\alice\\AppData\\Roaming\\dropper.exe\n"
           "img=C:\\Users\\alice\\AppData\\Roaming\\encryptor.exe\n"
           "old_file=C:\\Users\\alice\\Documents\\report.docx\n"
           "file=%s\n",
           path);
  fill_slot(&slot, EDR_EVENT_FILE_RENAME, payload);
  eval_slot(&slot, &r, &d);
  assert(remove(path) == 0);
  remove_fixture_directory(dir);
  assert(strstr(r.script_snippet, "old_ext=docx") != NULL);
  assert(strstr(r.script_snippet, "new_ext=locked") != NULL);
  assert(strstr(r.script_snippet, "ext_changed=1") != NULL);
  assert(strstr(r.script_snippet, "content_entropy_ok=1") != NULL);
  assert(strstr(r.detection_context, "\"extension_changed\":true") != NULL);
  assert(strstr(r.detection_context, "\"content_entropy\":") != NULL);
  assert(strstr(r.detection_context, "\"attribution_key\":\"tree:4028\"") != NULL);
}

static void test_ransom_signer_path_allowlist_suppresses_counter(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  test_setenv("EDR_RANSOM_SIGNER_ALLOWLIST", "TrustedBackup_Corp");
  test_setenv("EDR_RANSOM_SIGNED_PATH_ALLOWLIST", "C:\\Program Files\\TrustedBackup\\trustedbackup.exe");
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=kfile\n"
            "pid=5038\n"
            "img=C:\\Program Files\\TrustedBackup\\trustedbackup.exe\n"
            "signer=TrustedBackup Corp\n"
            "signature_status=trusted\n"
            "file=C:\\Users\\alice\\Documents\\bulk\\doc01.locked\n");
  eval_slot(&slot, &r, &d);
  test_unsetenv("EDR_RANSOM_SIGNER_ALLOWLIST");
  test_unsetenv("EDR_RANSOM_SIGNED_PATH_ALLOWLIST");
  assert(strstr(r.script_snippet, "ransom_counter_allowlisted=1") != NULL);
  assert(strstr(r.script_snippet, "ransom_signer_allowlisted=1") != NULL);
  assert(strstr(r.detection_context, "\"ransom_signer_allowlisted\":true") != NULL);
  assert(strstr(r.detection_context, "\"signer_allowlisted\":true") != NULL);
}

static void test_webshell_semantic_bridge_keeps_yara_evidence(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_WEBSHELL_DETECTED,
            "ETW1\n"
            "prov=webshell\n"
            "detector=yara\n"
            "rule=PHP_Webshell_Eval\n"
            "score=0.91\n"
            "proto=http\n"
            "mitre=T1505.003\n"
            "file=/var/www/html/upload/shell.php\n"
            "script=service=nginx action=write\n"
            "ast_score=0.91\n"
            "token_score=0.88\n"
            "ast=webshell\n"
            "token=webshell\n"
            "features=base64_decode,assert,cmd\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "detector=yara") != NULL);
  assert(strstr(r.script_snippet, "ast_score=0.91") != NULL);
  assert(strstr(r.script_snippet, "features=base64_decode,assert,cmd") != NULL);
  assert(strstr(r.detection_context, "\"engine\":\"webshell\"") != NULL);
  assert(strstr(r.detection_context, "\"webshell_semantic\":true") != NULL);
}

static void test_sensor_alias_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_NET_TLS_HANDSHAKE,
            "ETW1\n"
            "prov=tls_sensor\n"
            "pid=4999\n"
            "img=C:\\Windows\\System32\\rundll32.exe\n"
            "dst=198.51.100.24\n"
            "dpt=443\n"
            "remote_url=https://login-cdn.example/a\n"
            "ja3_hash=abcd1234\n"
            "tls_sni=login-cdn.example\n"
            "cert_chain_anomaly=1\n"
            "sha256=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
            "cert_untrusted=1\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.dns_query, "https://login-cdn.example/a") != NULL);
  assert(strstr(r.exe_hash, "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") != NULL);
  assert(strstr(r.script_snippet, "ja3_hash=abcd1234") != NULL);
  assert(strstr(r.script_snippet, "tls_sni=login-cdn.example") != NULL);
  assert(strstr(d.reason, "tls_ja3_sni_cert_anomaly") != NULL);
  assert(strstr(r.detection_context, "\"tls_anomaly\":true") != NULL);

  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\n"
            "prov=webshell_semantic\n"
            "pid=5001\n"
            "img=C:\\php\\php-cgi.exe\n"
            "file=C:\\inetpub\\wwwroot\\upload\\img.php\n"
            "semantic_score=0.92\n"
            "ast_tokens=eval,base64_decode\n"
            "token_features=cmd,assert\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.script_snippet, "semantic_score=0.92") != NULL);
  assert(strstr(d.reason, "webshell_ast_token_semantic") != NULL);
  assert(strstr(r.detection_context, "\"webshell_semantic\":true") != NULL);
}

static void test_integer_ip_fields_are_normalized(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_NET_CONNECT,
            "ETW1\n"
            "prov=net\n"
            "pid=6001\n"
            "img=C:\\Windows\\System32\\CheckNetIsolation.exe\n"
            "dest_ip=16777343\n"
            "dpt=80\n"
            "src_ip=16777343\n"
            "spt=50123\n");
  eval_slot(&slot, &r, &d);
  assert(strcmp(r.net_dst, "127.0.0.1") == 0);
  assert(strcmp(r.net_src, "127.0.0.1") == 0);
  assert(r.net_dport == 80u);
  assert(r.net_sport == 50123u);

  fill_slot(&slot, EDR_EVENT_NET_CONNECT,
            "ETW1\n"
            "prov=net\n"
            "pid=6002\n"
            "img=C:\\Windows\\System32\\svchost.exe\n"
            "dst=203.0.113.44\n"
            "dpt=443\n");
  eval_slot(&slot, &r, &d);
  assert(strcmp(r.net_dst, "203.0.113.44") == 0);
}

static void test_security_4657_source_identity(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  fill_slot(&slot, EDR_EVENT_REG_SET_VALUE,
            "ETW1\nprov=security_4657\npid=5101\nregkey=HKCU/test\nregname=\n"
            "regdata=unchanged\nregop=set_value\nregistry_source=security_4657\n");
  edr_behavior_from_slot(&slot, &record);
  assert(!record.reg_value_name[0] && !record.source_truncated_fields[0]);
  slot.registry_value_name_incomplete = 1;
  edr_behavior_from_slot(&slot, &record);
  assert(!strcmp(record.source_truncated_fields, "source.reg_value_name"));
  assert(!strcmp(record.reg_key_path, "HKCU/test") && !strcmp(record.reg_value_data, "unchanged"));
  slot.registry_key_incomplete = 1;
  edr_behavior_from_slot(&slot, &record);
  assert(edr_behavior_source_field_truncated(&record, "source.reg_key_path"));
  assert(edr_behavior_source_field_truncated(&record, "source.reg_value_name"));
  assert(!strcmp(record.source_completeness, "TRUNCATED") && !strcmp(record.reg_op, "set_value"));

  fill_slot(&slot, EDR_EVENT_REG_DELETE_KEY,
            "ETW1\nprov=security_4657\npid=5101\nregkey=HKCU/test\nregname=preview\n"
            "regop=delete_value\nregistry_source=security_4657\n");
  slot.timestamp_ns = UINT64_C(1735689602000000200);
  slot.registry_value_name_incomplete = 1;
  edr_behavior_from_slot(&slot, &record);
  assert(record.event_time_ns == INT64_C(1735689602000000200) &&
         record.type == EDR_EVENT_REG_DELETE_KEY && !strcmp(record.reg_op, "delete_value"));
  assert(!strcmp(record.reg_source, "security_4657") && !strcmp(record.reg_value_name, "preview") &&
         edr_behavior_source_field_truncated(&record, "source.reg_value_name"));
}

static void test_security_4657_value_quality(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  EdrDetectionDecision decision;
  char old_value[1024], new_value[1024];
  char xml[4096], long_value[1025], utf8_value[1025];
  size_t old_bytes, new_bytes;

  memset(long_value, 'x', sizeof(long_value) - 1u);
  long_value[sizeof(long_value) - 1u] = 0;
  memcpy(utf8_value, long_value, sizeof(utf8_value));
  memcpy(utf8_value + 1022u, "\xc3\xa9", 2);
  const struct {
    const char *operation_token;
    const char *old_xml;
    const char *new_xml;
    size_t old_bytes, new_bytes;
    size_t old_preview, new_preview;
    int old_incomplete, new_incomplete;
  } cases[] = {
    {"%%1905", "A&amp;B", "0", 3u, 1u, 3u, 1u, 0, 0},
    {"%%1905", "", "x", 0u, 1u, 0u, 1u, 0, 0},
    {"%%1905", NULL, "", 0u, 0u, 0u, 0u, 1, 0},
    {"%%1905", "", NULL, 0u, 0u, 0u, 0u, 0, 1},
    {"%%1905", "A\nB", "0", 3u, 1u, 3u, 1u, 1, 0},
    {"%%1905", "0", "A&#10;B", 1u, 0u, 1u, 7u, 0, 1},
    {"%%1905", long_value + 1, "0", 1023u, 1u, 1023u, 1u, 0, 0},
    {"%%1905", long_value, "0", 1024u, 1u, 1023u, 1u, 1, 0},
    {"%%1905", "0", long_value, 1u, 1024u, 1u, 1023u, 0, 1},
    {"%%1905", "0", utf8_value, 1u, 1024u, 1u, 1022u, 0, 1},
    {"%%1904", NULL, "0", 0u, 1u, 0u, 1u, 0, 0},
    {"%%1906", "0", NULL, 1u, 0u, 1u, 0u, 0, 0},
  };

  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    snprintf(xml, sizeof(xml),
             "<Event><Data Name='ProcessId'>5101</Data>"
             "<Data Name='SubjectUserName'>test-actor</Data>"
             "<Data Name='ObjectName'>\\REGISTRY\\MACHINE\\Software\\Microsoft"
             "\\Windows\\CurrentVersion\\Run</Data>"
             "<Data Name='ObjectValueName'/><Data Name='OperationType'>%s</Data>"
             "%s%s%s%s%s%s</Event>",
             cases[i].operation_token,
             cases[i].old_xml ? "<Data Name='OldValue'>" : "",
             cases[i].old_xml ? cases[i].old_xml : "",
             cases[i].old_xml ? "</Data>" : "",
             cases[i].new_xml ? "<Data Name='NewValue'>" : "",
             cases[i].new_xml ? cases[i].new_xml : "",
             cases[i].new_xml ? "</Data>" : "");
    int old_unresolved, new_unresolved;
    (void)edr_security_xml_read_data(xml, "OldValue", old_value, sizeof(old_value),
                                    &old_bytes, &old_unresolved, 1);
    (void)edr_security_xml_read_data(xml, "NewValue", new_value, sizeof(new_value),
                                    &new_bytes, &new_unresolved, 1);
    assert((old_unresolved ? 0u : old_bytes) == cases[i].old_bytes);
    assert((new_unresolved ? 0u : new_bytes) == cases[i].new_bytes);
    const uint64_t timestamp = UINT64_C(1735689602000000200);
    int has_process_id = 0;
    EdrSecurity4657SlotResult result =
        edr_security_build_registry_4657(xml, timestamp, &slot, &has_process_id);
    assert(result == EDR_SECURITY_4657_READY && has_process_id);
    eval_slot(&slot, &record, &decision);
    assert(edr_behavior_source_field_truncated(&record, "source.reg_old_value_data") ==
           cases[i].old_incomplete);
    assert(edr_behavior_source_field_truncated(&record, "source.reg_value_data") ==
           cases[i].new_incomplete);
    assert(!record.reg_value_name[0]);
    assert(!edr_behavior_source_field_truncated(&record, "source.reg_value_name"));
    assert(strlen(record.reg_old_value_data) == cases[i].old_preview);
    assert(strlen(record.reg_value_data) == cases[i].new_preview);
    assert(record.event_time_ns == (int64_t)timestamp);
    assert(!strcmp(record.username, "test-actor"));
    if (!strcmp(cases[i].operation_token, "%%1906")) {
      assert(record.type == EDR_EVENT_REG_DELETE_KEY && !strcmp(record.reg_op, "delete_value"));
    } else {
      assert(record.type == EDR_EVENT_REG_SET_VALUE && !strcmp(record.reg_op, "set_value"));
      assert(strstr(decision.reason, "persistence_change_indicator"));
    }
    if (i == 0u) assert(!strcmp(record.reg_old_value_data, "A&B"));
    if (i == 4u) assert(!strcmp(record.reg_old_value_data, "A B"));
  }
}

static void test_registry_persistence_alias_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_REG_SET_VALUE,
            "ETW1\n"
            "prov=registry\n"
            "pid=5101\n"
            "ppid=2100\n"
            "img=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "cmd=powershell.exe Set-ItemProperty HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Run Updater\n"
            "registry_path=HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\n"
            "value_name=Updater\n"
            "old_value_data=cmd.exe_/c_old\n"
            "value_data=powershell.exe_-w_hidden_-enc_SQBFAFgA\n"
            "operation=set_value\n"
            "registry_source=security_4657\n"
            "registry_attribution=process_id\n"
            "registry_detail_status=captured\n");
  eval_slot(&slot, &r, &d);
  assert(strstr(r.reg_key_path, "CurrentVersion\\Run") != NULL);
  assert(strstr(r.reg_value_name, "Updater") != NULL);
  assert(strcmp(r.reg_source, "security_4657") == 0);
  assert(strcmp(r.reg_attribution, "process_id") == 0);
  assert(strcmp(r.reg_detail_status, "captured") == 0);
  assert(strstr(r.reg_old_value_data, "cmd.exe") != NULL);
  assert(strstr(d.reason, "persistence_change_indicator") != NULL);
  assert(strstr(r.detection_context, "\"registry\"") != NULL);
  assert(strstr(r.detection_context, "\"source\":\"security_4657\"") != NULL);
  assert(strstr(r.detection_context, "\"attribution\":\"process_id\"") != NULL);
  assert(strstr(r.detection_context, "\"old_value_data\":\"cmd.exe_/c_old\"") != NULL);
  assert(strstr(r.detection_context, "\"persistence_change\":true") != NULL);
  assert(strstr(r.detection_context, "persistence_changes") != NULL);
}

static void test_pmfe_followup_bridge_preserves_link_without_false_mitre(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_PMFE_SCAN_RESULT,
            "ETW1\n"
            "prov=pmfe\n"
            "pid=864\n"
            "cmd_id=etw:shellcode:sc-bridge-1\n"
            "followup_only=1\n"
            "source_alert_id=sc-bridge-1\n"
            "pmfe_status=completed_clean\n"
            "pmfe_verdict=clean\n"
            "score=0.05\n"
            "mitre=-\n"
            "detector=pmfe\n");
  eval_slot(&slot, &r, &d);
  assert(r.pid == 864u);
  assert(strstr(r.script_snippet, "source_alert_id=sc-bridge-1") != NULL);
  assert(strstr(r.script_snippet, "pmfe_status=completed_clean") != NULL);
  assert(r.mitre_ttp_count == 0);
  assert(d.suppress);
  assert(strcmp(d.selection_action, "emit_context") == 0);
  assert(strstr(r.detection_context, "\"source_alert_id\":\"sc-bridge-1\"") != NULL);
}

static void test_pmfe_structured_signals_reach_detection_context(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_PMFE_SCAN_RESULT,
            "ETW1\n"
            "prov=pmfe\n"
            "pid=865\n"
            "pmfe_status=completed_suspicious\n"
            "pmfe_verdict=suspicious\n"
            "private_exec=2\n"
            "memfd_exec=1\n"
            "deleted_exec=1\n"
            "mz_hits=1\n"
            "stomp_suspicious=1\n"
            "thread_start_matches=1\n"
            "read_failures=3\n"
            "injection_observed=1\n"
            "score=0.94\n"
            "mitre=T1055\n"
            "detector=pmfe\n");
  eval_slot(&slot, &r, &d);
  assert(!d.drop);
  assert(strstr(r.script_snippet, "private_exec=2") != NULL);
  assert(strstr(r.detection_context, "\"private_exec\":2") != NULL);
  assert(strstr(r.detection_context, "\"memfd_exec\":1") != NULL);
  assert(strstr(r.detection_context, "\"deleted_exec\":1") != NULL);
  assert(strstr(r.detection_context, "\"mz_hits\":1") != NULL);
  assert(strstr(r.detection_context, "\"stomp_suspicious\":1") != NULL);
  assert(strstr(r.detection_context, "\"thread_start_matches\":1") != NULL);
  assert(strstr(r.detection_context, "\"read_failures\":3") != NULL);
  assert(strstr(r.detection_context, "\"injection_observed\":true") != NULL);
}

static void test_kernel_file_read_generation_bridge(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;

  /* Windows collector seam: a manifest Read is emitted only after the
   * NameCreate FileKey binding and exact StartKey actor cache have populated
   * this typed payload. */
  fill_slot(&slot, EDR_EVENT_FILE_READ,
            "ETW1\n"
            "prov=kfile\n"
            "pid=7211\n"
            "img=C:\\ProgramData\\P0Validation\\reader.exe\n"
            "img_canonical=C:\\ProgramData\\P0Validation\\reader.exe\n"
            "img_resolution_status=RESOLVED\n"
            "img_resolution_source=exact_process_start_key_cache\n"
            "cmd=reader.exe --read-once\n"
            "file=C:\\Users\\fixture\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\n"
            "file_key=0x7f00aa11\n"
            "file_read_binding_quality=etw_filekey_namecreate\n"
            "process_start_key=723401\n"
            "process_creation_filetime_100ns=133777777770000000\n"
            "process_generation_source=etw_start_key_live_telemetry\n"
            "file_read_actor_quality=exact_process_start_key_cache\n"
            "source_completeness=COALESCED\n");
  enrich_slot_fixture(&slot, &r);
  assert(r.type == EDR_EVENT_FILE_READ);
  assert(strcmp(r.file_op, "read") == 0);
  assert(strcmp(r.file_path,
                "C:\\Users\\fixture\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data") == 0);
  assert(r.pid == 7211u);
  assert(r.process_start_key == 723401u);
  assert(r.process_creation_filetime_100ns == 133777777770000000ULL);
  assert(strcmp(r.process_generation_source, "etw_start_key_live_telemetry") == 0);
  assert(strcmp(r.image_path_canonical, "C:\\ProgramData\\P0Validation\\reader.exe") == 0);
  assert(strcmp(r.source_completeness, "COALESCED") == 0);

  /* FileObject/Create is independent path evidence for an actual Read, not
   * proof of actor generation. Preserve the binding provenance in the record. */
  fill_slot(&slot, EDR_EVENT_FILE_READ,
            "ETW1\nprov=kfile\npid=7211\nfile=C:\\Fixture\\existing.txt\n"
            "file_key=0x7f00aa11\nfile_read_file_object=0x123456789\n"
            "file_read_binding_quality=etw_fileobject_create\n");
  edr_behavior_from_slot(&slot, &r);
  assert(strcmp(r.file_path, "C:\\Fixture\\existing.txt") == 0);
  assert(strcmp(r.file_op, "read") == 0);
  assert(strstr(r.script_snippet, "file_read_binding_quality=etw_fileobject_create"));
  assert(strstr(r.script_snippet, "file_read_file_object=0x123456789"));
  assert(r.process_start_key == 0u);
  assert(r.process_creation_filetime_100ns == 0u);

  /* A provider that cannot return ProcessStartKey remains source-only.  It
   * must not acquire a fabricated generation from PID or callback time. */
  fill_slot(&slot, EDR_EVENT_FILE_READ,
            "ETW1\n"
            "prov=kfile\n"
            "pid=7211\n"
            "file=C:\\Users\\fixture\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\n"
            "file_key=0x7f00aa11\n"
            "file_read_binding_quality=etw_filekey_namecreate\n"
            "process_generation_source=etw_process_start_key_unavailable\n"
            "file_read_generation_quality=process_start_key_unavailable\n"
            "source_completeness=NOT_EVALUABLE\n");
  enrich_slot_fixture(&slot, &r);
  assert(r.process_start_key == 0u);
  assert(r.process_creation_filetime_100ns == 0u);
  assert(strcmp(r.source_completeness, "NOT_EVALUABLE") == 0);
}

static void test_windows_image_resolution_and_4688_identity(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\n"
            "prov=sec\n"
            "eid=4688\n"
            "epid=4096\n"
            "img=\\Device\\HarddiskVolume7\\Windows\\Temp\\powershell.exe\n"
            "img_raw=\\Device\\HarddiskVolume7\\Windows\\Temp\\powershell.exe\n"
            "img_canonical=C:\\Windows\\Temp\\powershell.exe\n"
            "img_namespace=nt_device\n"
            "img_resolution_status=RESOLVED\n"
            "img_resolution_source=querydosdevice_cache\n"
            "source_completeness=ENRICHMENT_ONLY\n"
            "evidence_revision=2\n"
            "process_creation_time=2026-08-30T00:00:00Z\n"
            "process_creation_filetime_100ns=0x1d0000000000000\n"
            "user=alice\n"
            "user_domain=CONTOSO\n"
            "user_sid=S-1-5-21-100\n"
            "logon_id=0xabc\n"
            "creator_user=svc\n"
            "creator_domain=CONTOSO\n");
  enrich_slot_fixture(&slot, &r);
  assert(r.is_security_4688 == 1u);
  assert(strcmp(r.exe_path, "C:\\Windows\\Temp\\powershell.exe") == 0);
  assert(strcmp(r.image_path_raw, "\\Device\\HarddiskVolume7\\Windows\\Temp\\powershell.exe") == 0);
  assert(strcmp(r.image_path_resolution_status, "RESOLVED") == 0);
  assert(strcmp(r.source_completeness, "ENRICHMENT_ONLY") == 0);
  assert(r.evidence_revision == 2u);
  assert(r.process_creation_filetime_100ns == 0x1d0000000000000ULL);
  assert(strcmp(r.username, "CONTOSO\\alice") == 0);
  assert(strcmp(r.creator_username, "svc") == 0);

  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\nprov=sec\neid=4688\nepid=4096\n"
            "img=C:\\Windows\\Temp\\cmd.exe\n"
            "creator_user=launcher\ncreator_domain=CONTOSO\ncreator_sid=S-1-5-21-creator\n");
  enrich_slot_fixture(&slot, &r);
  assert(strcmp(r.creator_username, "launcher") == 0);
  assert(strcmp(r.creator_sid, "S-1-5-21-creator") == 0);
  assert(!r.username[0] && !r.user_sid[0]);
  assert(strcmp(r.identity_quality, "creator_fallback") == 0);

  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\nprov=sec\neid=4688\nepid=4098\n"
            "img=C:\\Windows\\Temp\\placeholder.exe\n"
            "user=-\nuser_domain=-\nuser_sid=S-1-0-0\nlogon_id=0x0\n"
            "creator_user=SYSTEM\ncreator_domain=NT AUTHORITY\n"
            "creator_sid=S-1-5-18\ncreator_logon_id=0x3e7\n");
  enrich_slot_fixture(&slot, &r);
  assert(!r.username[0] && !r.user_sid[0] && !r.logon_id[0]);
  assert(strcmp(r.creator_sid, "S-1-5-18") == 0);
  assert(strcmp(r.identity_quality, "creator_fallback") == 0);

  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\nprov=kproc\npid=4097\n"
            "img=\\Device\\HarddiskVolume99\\Temp\\powershell.exe\n"
            "img_raw=\\Device\\HarddiskVolume99\\Temp\\powershell.exe\n"
            "img_namespace=nt_device\n"
            "img_resolution_status=NOT_EVALUABLE\n"
            "img_resolution_source=device_map_miss\n");
  enrich_slot_fixture(&slot, &r);
  assert(strcmp(r.image_path_resolution_status, "NOT_EVALUABLE") == 0);
  assert(strcmp(r.exe_path, "\\Device\\HarddiskVolume99\\Temp\\powershell.exe") == 0);

  /* The generic EventHeader PID is not target-process authority.  Preserve
   * the Kernel Process payload target PID end to end. */
  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\nprov=kproc\npid=3764\nepid=8200\nppid=3764\n"
            "img=C:\\Windows\\Temp\\P0CASE\\powershell.exe\n"
            "cmd=powershell.exe -NoProfile -Command exit 0\n"
            "process_start_key=6473924464403231\n"
            "process_creation_filetime_100ns=134170000000000000\n"
            "process_generation_source=kernel_process_payload\n");
  enrich_slot_fixture(&slot, &r);
  assert(r.pid == 8200u);
  assert(r.ppid == 3764u);
  assert(r.process_start_key == 6473924464403231ULL);
  assert(strcmp(r.process_name, "powershell.exe") == 0);
}

static void test_source_truncation_withholds_and_names_rule_fields(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  char payload[sizeof(slot.data)];
  char long_basename[320];
  char long_generation[96];
  char long_hash[80];
  char long_registry_key[1600];
  int written;

  memset(long_basename, 'p', sizeof(long_basename) - 1u);
  long_basename[sizeof(long_basename) - 1u] = '\0';
  memset(long_generation, 'g', sizeof(long_generation) - 1u);
  long_generation[sizeof(long_generation) - 1u] = '\0';
  memset(long_hash, 'a', sizeof(long_hash) - 1u);
  long_hash[sizeof(long_hash) - 1u] = '\0';
  memset(long_registry_key, 'k', sizeof(long_registry_key) - 1u);
  long_registry_key[sizeof(long_registry_key) - 1u] = '\0';

  written = snprintf(payload, sizeof(payload),
                     "ETW1\n"
                     "prov=kproc\n"
                     "pid=9001\n"
                     "img=C:\\Temp\\%s\n"
                     "process_generation_source=%s\n"
                     "sha256=%s\n"
                     "regkey=%s\n",
                     long_basename, long_generation, long_hash, long_registry_key);
  assert(written > 0 && (size_t)written < sizeof(payload));
  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE, payload);
  enrich_slot_fixture(&slot, &r);

  assert(r.process_name[0] == '\0');
  assert(r.process_generation_source[0] == '\0');
  assert(r.exe_hash[0] == '\0');
  assert(r.reg_key_path[0] == '\0');
  assert(strcmp(r.source_completeness, "TRUNCATED") == 0);
  assert(strstr(r.source_truncated_fields, "source.process_name") != NULL);
  assert(strstr(r.source_truncated_fields, "source.process_generation_source") != NULL);
  assert(strstr(r.source_truncated_fields, "source.exe_hash") != NULL);
  assert(strstr(r.source_truncated_fields, "source.reg_key_path") != NULL);
}

static void test_file_write_identity_and_parse_purity(const char *binding_quality, unsigned pid) {
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  unsigned before = ransom_response_calls;
  char payload[1024];
  test_setenv("EDR_RANSOM_CANARY_PATH", "C:\\Fixture\\write-canary.txt");
  snprintf(payload, sizeof(payload),
            "ETW1\nprov=kfile\neid=16\npid=%u\nfile_key=0x987654321\n"
            "file=C:\\Fixture\\write-canary.txt\n"
            "file_write_binding_quality=%s\nfile_write_file_object=0x123456789\n"
            "img=C:\\Fixture\\writer.exe\nprocess_start_key=98765\n"
            "process_creation_filetime_100ns=134238120000000000\n"
            "file_actor_generation_validated=1\n", pid, binding_quality);
  fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
  for (int i = 0; i < 10; ++i) {
    edr_behavior_from_slot(&slot, &record);
    assert(record.kernel_file_write && !record.file_actor_generation_validated);
    assert(record.pid == pid && record.file_key == 0x987654321ULL);
    assert(edr_behavior_file_activity_priority(&record) == 0);
    assert(strstr(record.script_snippet, binding_quality));
    assert(strstr(record.script_snippet, "file_write_file_object=0x123456789"));
    assert(strstr(record.script_snippet, "file_write_file_key=0x987654321"));
    assert(!strstr(record.script_snippet, "ransom_counter=1"));
  }
  assert(ransom_response_calls == before);
  edr_behavior_enrich_file_activity(&record);
  assert(strstr(record.script_snippet, "file_write_actor_unverified=1"));
  assert(!strstr(record.script_snippet, "ransom_canary=1"));
  assert(ransom_response_calls == before);

  edr_behavior_from_slot(&slot, &record);
  record.file_actor_generation_validated = 1u; /* Verified-handle boundary. */
  edr_behavior_enrich_file_activity(&record);
  assert(strstr(record.script_snippet, "confirmation_basis=canary_mutation"));
  assert(strstr(record.script_snippet, "file_event_count=1"));
  assert(ransom_response_calls == before + 1u);
  edr_behavior_enrich_file_activity(&record);
  assert(ransom_response_calls == before + 1u);
  assert(!strstr(record.script_snippet, "file_event_count=2"));

  edr_behavior_from_slot(&slot, &record);
  record.file_actor_generation_validated = 1u;
  record.process_creation_filetime_100ns = 0u;
  edr_behavior_enrich_file_activity(&record);
  assert(strstr(record.script_snippet, "file_write_actor_unverified=1"));
  assert(ransom_response_calls == before + 1u);
  test_unsetenv("EDR_RANSOM_CANARY_PATH");

  const uint64_t epoch = 116444736000000000ULL;
  assert(edr_process_generation_contains_event(epoch + 20u, 2000u));
  assert(edr_process_generation_contains_event(epoch + 20u, 2100u));
  assert(!edr_process_generation_contains_event(epoch + 21u, 2000u));
  assert(!edr_process_generation_contains_event(0u, 2000u));
  assert(!edr_process_generation_contains_event(epoch, 2000u));
  assert(!edr_process_generation_contains_event(UINT64_MAX, 2000u));
  assert(!edr_process_generation_contains_event(epoch + 20u, 0u));
}

static void test_unbound_create_cannot_reset_writer_window(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  unsigned before = ransom_response_calls;
  for (unsigned i = 0; i < 20; ++i) {
    char payload[512];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59500\nimg=C:\\Fixture\\writer.exe\n"
             "file=C:\\Fixture\\mixed%u.dat\n", i);
    fill_slot(&slot, EDR_EVENT_FILE_CREATE, payload);
    slot.timestamp_ns += (int64_t)i * 1000000LL;
    edr_behavior_from_slot(&slot, &record);
    edr_behavior_enrich_file_activity(&record);
    slot.type = EDR_EVENT_FILE_WRITE;
    enrich_slot_fixture(&slot, &record);
  }
  assert(strstr(record.script_snippet, "file_event_count=20"));
  assert(strstr(record.script_snippet, "unique_file_count=20"));
  assert(ransom_response_calls == before);
}

static void test_mutation_identity_and_bounded_context(void) {
  test_setenv("EDR_RANSOM_CANARY_PATH", "C:\\Fixture\\mutation-canary.txt");
  const EdrEventType types[] = {EDR_EVENT_FILE_RENAME, EDR_EVENT_FILE_DELETE};
  for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); ++i) {
    EdrEventSlot slot;
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    char payload[512];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=%u\nimg=C:\\Fixture\\mutator.exe\n"
             "file=%s\nold_file=%s\n", 59600u + (unsigned)i,
             i == 0u ? "C:\\Fixture\\renamed.txt" : "C:\\Fixture\\mutation-canary.txt",
             i == 0u ? "C:\\Fixture\\mutation-canary.txt" : "");
    fill_slot(&slot, types[i], payload);
    unsigned before = ransom_response_calls;
    edr_behavior_from_slot(&slot, &r);
    assert(r.kernel_file_activity && !r.file_actor_generation_validated);
    assert(edr_behavior_file_activity_priority(&r) == 0);
    edr_behavior_enrich_file_activity(&r);
    assert(strstr(r.script_snippet, "file_actor_unverified=1"));
    assert(ransom_response_calls == before);
    enrich_slot_fixture(&slot, &r);
    assert(ransom_response_calls == before + 1u);
    memset(r.cmdline, '\\', sizeof(r.cmdline) - 1u);
    memset(r.reg_key_path, '\\', sizeof(r.reg_key_path) - 1u);
    memset(r.reg_value_data, '\\', sizeof(r.reg_value_data) - 1u);
    memset(r.reg_old_value_data, '\\', sizeof(r.reg_old_value_data) - 1u);
    edr_detection_decision_evaluate(&r, &d);
    cJSON *root = cJSON_ParseWithOpts(r.detection_context, NULL, 1);
    assert(root && !cJSON_GetObjectItemCaseSensitive(root, "context_error"));
    cJSON *control = cJSON_GetObjectItemCaseSensitive(root, "ransom_control");
    assert(cJSON_IsObject(control));
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(control, "canary")));
    assert(cJSON_IsArray(cJSON_GetObjectItemCaseSensitive(root, "omitted_fields")));
    assert(cJSON_IsObject(cJSON_GetObjectItemCaseSensitive(root, "signals")));
    cJSON_Delete(root);
  }
  test_unsetenv("EDR_RANSOM_CANARY_PATH");
}

static void test_parent_directory_is_not_a_ransom_note(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  EdrDetectionDecision d;
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\nprov=kfile\npid=59700\nimg=C:\\Fixture\\writer.exe\n"
            "file=C:\\RansomTests\\invoice.txt\nwin_policy_tags=ransomware_behavior\n");
  eval_slot(&slot, &r, &d);
  cJSON *root = cJSON_ParseWithOpts(r.detection_context, NULL, 1);
  assert(root);
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(
      cJSON_GetObjectItemCaseSensitive(root, "signals"), "ransom_note")));
  cJSON_Delete(root);
}

static void test_linux_syscall_evidence_keeps_unknown_distinct(void) {
  const struct {
    const char *fields;
    int known;
    int succeeded;
    const char *result;
  } cases[] = {
    {"syscall_success=true\nsyscall_result=4294967297\n", 1, 1, "4294967297"},
    {"syscall_success=false\nsyscall_result=-13\n", 1, 0, "-13"},
    {"syscall_success=true\nsyscall_result=0\n", 1, 1, "0"},
    {"", 0, 0, NULL},
    {"syscall_success=maybe\nsyscall_result=12trailing\n", 0, 0, NULL},
    {"syscall_success=true\nsyscall_result=-1\n", 1, 0, "-1"},
    {"syscall_result=9223372036854775808\n", 0, 0, NULL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    EdrEventSlot slot;
    EdrBehaviorRecord record;
    EdrDetectionDecision decision;
    char payload[512];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=auditd\nsensor=auditd\npid=501\ntarget_pid=777\n"
             "syscall_name=process_vm_writev\nprocess_start_key=3001\n%s", cases[i].fields);
    fill_slot(&slot, EDR_EVENT_PROCESS_INJECT, payload);
    edr_behavior_from_slot(&slot, &record);
    assert(record.pid == 501 && record.syscall_target_pid == 777);
    assert(record.process_start_key == 3001);
    assert(record.syscall_success_known == cases[i].known);
    assert(!cases[i].known || record.syscall_success == cases[i].succeeded);
    assert(record.syscall_result_known == (cases[i].result != NULL));
    edr_detection_decision_evaluate(&record, &decision);
    int is_injection = cases[i].known && cases[i].succeeded &&
                       cases[i].result && record.syscall_result > 0;
    assert((strstr(decision.reason, "process_injection_signal") != NULL) == is_injection);
    cJSON *context = cJSON_Parse(record.detection_context);
    assert(context);
    cJSON *evidence = cJSON_GetObjectItemCaseSensitive(context, "engine_evidence");
    cJSON *syscall = cJSON_GetObjectItemCaseSensitive(evidence, "linux_syscall");
    assert(cJSON_IsObject(syscall));
    assert(strcmp(cJSON_GetObjectItemCaseSensitive(syscall, "name")->valuestring, "process_vm_writev") == 0);
    cJSON *success = cJSON_GetObjectItemCaseSensitive(syscall, "success");
    assert(cases[i].known ? cJSON_IsBool(success) : success == NULL);
    if (cases[i].known) assert(cJSON_IsTrue(success) == cases[i].succeeded);
    cJSON *result = cJSON_GetObjectItemCaseSensitive(syscall, "result");
    assert(cases[i].result ? cJSON_IsString(result) : result == NULL);
    if (cases[i].result) assert(strcmp(result->valuestring, cases[i].result) == 0);
    cJSON_Delete(context);
  }
  /* A script/command may discuss a syscall but cannot create collector facts. */
  EdrEventSlot slot;
  EdrBehaviorRecord record;
  fill_slot(&slot, EDR_EVENT_PROCESS_CREATE,
            "ETW1\nprov=proc\nsensor=auditd\nsyscall_name=process_vm_writev\n"
            "syscall_success=true\nsyscall_result=4096\n"
            "cmd=echo syscall_success=true syscall_result=4096\n");
  edr_behavior_from_slot(&slot, &record);
  assert(!record.syscall_name[0] && !record.syscall_result_known && !record.syscall_success_known);
  fill_slot(&slot, EDR_EVENT_PROCESS_INJECT,
            "ETW1\nprov=ebpf\nsensor=auditd\nsyscall_name=process_vm_writev\n"
            "syscall_success=true\nsyscall_result=4096\n");
  edr_behavior_from_slot(&slot, &record);
  assert(!record.syscall_name[0]);
  assert(!edr_behavior_is_injection_evidence(&record));
  fill_slot(&slot, EDR_EVENT_PROCESS_INJECT,
            "ETW1\nprov=auditd\npid=501\nsyscall=process_vm_writev\n");
  edr_behavior_from_slot(&slot, &record);
  assert(strcmp(record.syscall_sensor, "auditd") == 0);
  assert(!edr_behavior_is_injection_evidence(&record));
}

static void test_settingbackup_noise_and_security_boundaries(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  test_setenv("EDR_RANSOM_CANARY_PATH",
              "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\canary.dat");
  for (int i = 0; i < 60; ++i) {
    char payload[1024];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59920\nprocess_start_key=9920\n"
             "process_creation_filetime_100ns=134238120000000000\n"
             "img=C:\\Windows\\System32\\dllhost.exe\n"
             "file=C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\item_%d.dat\n",
             i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += (uint64_t)i * 1000000ULL;
    edr_behavior_from_slot(&slot, &r);
    assert(edr_behavior_file_activity_priority(&r) == 1);
    assert(r.ransom_admission_promoted == 0u);
    r.file_actor_generation_validated = 1u;
    edr_behavior_enrich_file_activity(&r);
    assert(strstr(r.script_snippet, "low_value_ransom_process=1") != NULL);
    assert(strstr(r.script_snippet, "ransom_counter=1") == NULL);
    assert(r.priority == 1u);
  }

  /* Negative security cases must NOT be treated as SettingBackup noise. */
  memset(&r, 0, sizeof(r));
  r.type = EDR_EVENT_FILE_WRITE;
  r.priority = 1u;
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\evil.ps1");
  assert(!edr_windows_is_dllhost_settingbackup_noise(&r, r.file_path));
  r.type = EDR_EVENT_FILE_RENAME;
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\locked.enc");
  assert(!edr_windows_is_dllhost_settingbackup_noise(&r, r.file_path));
  r.type = EDR_EVENT_FILE_WRITE;
  snprintf(r.file_path, sizeof(r.file_path),
           "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\plain.dat");
  r.exe_path[0] = '\0';
  assert(!edr_windows_is_dllhost_settingbackup_noise(&r, r.file_path));
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\evil\\Windows\\System32\\dllhost.exe");
  assert(!edr_windows_is_dllhost_settingbackup_noise(&r, r.file_path));
  snprintf(r.exe_path, sizeof(r.exe_path), "C:\\Windows\\System32\\dllhost.exe");
  snprintf(r.detection_context, sizeof(r.detection_context), "{\"confidence\":0.95}");
  assert(!edr_windows_is_dllhost_settingbackup_noise(&r, r.file_path));

  /* Canary under SettingBackup still triggers priority=0 and deterministic canary. */
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\nprov=kfile\npid=59920\nprocess_start_key=9920\n"
            "process_creation_filetime_100ns=134238120000000000\n"
            "img=C:\\Windows\\System32\\dllhost.exe\n"
            "file=C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\canary.dat\n");
  edr_behavior_from_slot(&slot, &r);
  assert(edr_behavior_file_activity_priority(&r) == 0);
  assert(r.ransom_admission_promoted == 0u);
  enrich_slot_fixture(&slot, &r);
  assert(strstr(r.script_snippet, "ransom_canary=1") != NULL);
  assert(r.priority == 0u);
  test_unsetenv("EDR_RANSOM_CANARY_PATH");

  /* Collector bus promotion does not leak priority=0 into unverified-actor records. */
  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\nprov=kfile\npid=59921\nprocess_start_key=9921\n"
            "img=C:\\Tools\\burst.exe\nfile=C:\\Tools\\a.dat\n");
  slot.priority = 0u;
  slot.p0_critical = 1u;
  slot.ransom_admission_promoted = 1u;
  edr_behavior_from_slot(&slot, &r);
  assert(r.ransom_admission_promoted == 1u);
  assert(r.priority == 1u);
}

static void test_ransom_admission_semantic_burst_budget(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;
  int p0_bus_slots = 0;
  int coalesced_priority_one = 0;
  int transition_priority_zero = 0;
  for (int i = 0; i < 1000; ++i) {
    char payload[1024];
    snprintf(payload, sizeof(payload),
             "ETW1\nprov=kfile\npid=59925\nprocess_start_key=9925\n"
             "process_creation_filetime_100ns=134238120000000000\n"
             "img=C:\\Tools\\unsampled_flood.exe\n"
             "file=C:\\Tools\\unsampled\\f_%04d.dat\n", i);
    fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
    slot.timestamp_ns += (uint64_t)i * 100000ULL;
    edr_behavior_from_slot(&slot, &r);
    int prio = edr_behavior_file_activity_priority(&r);
    if (prio == 0) {
      p0_bus_slots++;
      slot.priority = 0u;
      slot.p0_critical = 1u;
      slot.ransom_admission_promoted = r.ransom_admission_promoted;
    }
    enrich_slot_fixture(&slot, &r);
    if (strstr(r.script_snippet, "ransom_counter=1")) {
      assert(r.priority == 0u);
      transition_priority_zero++;
    } else if (i >= 19) {
      assert(r.priority == 1u);
      coalesced_priority_one++;
    }
  }
  /* First 450 burst slots + bounded checkpoints (<= 32) instead of 981 unbounded. */
  assert(p0_bus_slots > 440 && p0_bus_slots <= 500);
  assert(transition_priority_zero >= 1 && transition_priority_zero <= 3);
  assert(coalesced_priority_one > 900);

  /* Post-budget rename & note semantics retain dedicated bounded P0 quotas. */
  fill_slot(&slot, EDR_EVENT_FILE_RENAME,
            "ETW1\nprov=kfile\npid=59925\nprocess_start_key=9925\n"
            "img=C:\\Tools\\unsampled_flood.exe\n"
            "old_file=C:\\Tools\\unsampled\\f_0001.dat\n"
            "file=C:\\Tools\\unsampled\\f_0001.dat.locked\n");
  slot.timestamp_ns += 200000000LL;
  edr_behavior_from_slot(&slot, &r);
  assert(edr_behavior_file_activity_priority(&r) == 0);

  fill_slot(&slot, EDR_EVENT_FILE_WRITE,
            "ETW1\nprov=kfile\npid=59925\nprocess_start_key=9925\n"
            "img=C:\\Tools\\unsampled_flood.exe\n"
            "file=C:\\Tools\\unsampled\\HOW_TO_DECRYPT.txt\n");
  slot.timestamp_ns += 200000000LL;
  edr_behavior_from_slot(&slot, &r);
  assert(edr_behavior_file_activity_priority(&r) == 0);
}

static void test_p0_admission_promotion_decoupling(void) {
  EdrEventSlot slot;
  EdrBehaviorRecord r;

  fill_slot(&slot, EDR_EVENT_FILE_READ,
            "ETW1\nprov=kfile\npid=59930\nprocess_start_key=9930\n"
            "img=C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\n"
            "file=C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\config\\machine.config\n");
  slot.priority = 0u;
  slot.p0_critical = 1u;
  slot.p0_admission_promoted = 1u;
  edr_behavior_from_slot(&slot, &r);
  assert(slot.priority == 0u && slot.p0_critical == 1u);
  assert(r.p0_admission_promoted == 1u);
  assert(r.priority == 1u);

  /* Native priority=0 without speculative admission promotion must remain 0. */
  fill_slot(&slot, EDR_EVENT_FILE_READ,
            "ETW1\nprov=kfile\npid=59931\nprocess_start_key=9931\n"
            "img=C:\\Tools\\mimikatz.exe\n"
            "file=C:\\Users\\alice\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data\n");
  slot.priority = 0u;
  slot.p0_critical = 1u;
  slot.p0_admission_promoted = 0u;
  slot.ransom_admission_promoted = 0u;
  edr_behavior_from_slot(&slot, &r);
  assert(r.p0_admission_promoted == 0u);
  assert(r.priority == 0u);

  /* SettingBackup high-signal guard must not elevate speculative p0_admission_promoted. */
  memset(&r, 0, sizeof(r));
  r.type = EDR_EVENT_FILE_WRITE;
  r.priority = 0u;
  r.p0_admission_promoted = 1u;
  assert(edr_windows_settingbackup_has_high_signal(&r) == 0);
  r.p0_admission_promoted = 0u;
  assert(edr_windows_settingbackup_has_high_signal(&r) == 1);
}

static void write_sized_entropy_fixture(const char *path, unsigned size, unsigned high_prefix_bytes,
                                        unsigned high_tail_bytes) {
  FILE *f = fopen(path, "wb");
  assert(f != NULL);
  for (unsigned i = 0; i < size; ++i) {
    int high = (i < high_prefix_bytes) ||
               (high_tail_bytes > 0u && i >= size - high_tail_bytes);
    assert(fputc(high ? (int)(i & 255u) : 'a', f) != EOF);
  }
  assert(fclose(f) == 0);
}

static void test_ransom_resized_inplace_and_replace_encrypt(void) {
  char dir[512];
  create_fixture_directory(dir, sizeof(dir));
  test_setenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS", "1");
  test_setenv("EDR_RANSOM_RATE_CONFIRM_FILES", "20");

  /* Case A: Multi-region resized overwrite (262144 -> 262656 bytes, body encrypted + 512B footer). */
  {
    unsigned before = ransom_response_calls;
    int confirmations = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
      for (unsigned i = 0; i < 20; ++i) {
        char path[768], payload[1200];
        EdrEventSlot slot;
        EdrBehaviorRecord r;
        EdrDetectionDecision d;
        snprintf(path, sizeof(path), "%s/rszA-%02u.bin", dir, i);
        write_sized_entropy_fixture(path, pass ? 262656u : 262144u, pass ? 262656u : 0u, 0u);
        snprintf(payload, sizeof(payload),
                 "ETW1\nprov=kfile\npid=59700\nprocess_start_key=9700\n"
                 "img=C:\\Tools\\fixture.exe\nfile=%s\n", path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20u + i) * 1000000000LL;
        eval_slot(&slot, &r, &d);
        if (strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) {
          assert(pass == 1u);
          assert(strstr(r.detection_context, "\"confirmation_basis\":\"content_change\""));
          confirmations++;
        }
      }
    }
    assert(confirmations > 0);
    assert(ransom_response_calls == before + 1u);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/rszA-%02u.bin", dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case B: Small-file (<=8KB) resized overwrite (4096 -> 4608 bytes, +12.5% growth). */
  {
    unsigned before = ransom_response_calls;
    int confirmations = 0;
    for (unsigned pass = 0; pass < 2; ++pass) {
      for (unsigned i = 0; i < 20; ++i) {
        char path[768], payload[1200];
        EdrEventSlot slot;
        EdrBehaviorRecord r;
        EdrDetectionDecision d;
        snprintf(path, sizeof(path), "%s/rszB-%02u.bin", dir, i);
        write_sized_entropy_fixture(path, pass ? 4608u : 4096u, pass ? 4608u : 0u, 0u);
        snprintf(payload, sizeof(payload),
                 "ETW1\nprov=kfile\npid=59701\nprocess_start_key=9701\n"
                 "img=C:\\Tools\\fixture.exe\nfile=%s\n", path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20u + i) * 1000000000LL;
        eval_slot(&slot, &r, &d);
        if (strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) {
          assert(pass == 1u);
          confirmations++;
        }
      }
    }
    assert(confirmations > 0);
    assert(ransom_response_calls == before + 1u);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/rszB-%02u.bin", dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case C (negative): Small-file large append (>25% growth, 1024 -> 4096 bytes) must not confirm. */
  {
    unsigned before = ransom_response_calls;
    for (unsigned pass = 0; pass < 2; ++pass) {
      for (unsigned i = 0; i < 20; ++i) {
        char path[768], payload[1200];
        EdrEventSlot slot;
        EdrBehaviorRecord r;
        EdrDetectionDecision d;
        snprintf(path, sizeof(path), "%s/rszC-%02u.bin", dir, i);
        write_sized_entropy_fixture(path, pass ? 4096u : 1024u, 0u, pass ? 3072u : 0u);
        snprintf(payload, sizeof(payload),
                 "ETW1\nprov=kfile\npid=59702\nprocess_start_key=9702\n"
                 "img=C:\\Tools\\fixture.exe\nfile=%s\n", path);
        fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
        slot.timestamp_ns += (int64_t)(pass * 20u + i) * 1000000000LL;
        eval_slot(&slot, &r, &d);
        assert(strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"") == NULL);
      }
    }
    assert(ransom_response_calls == before);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/rszC-%02u.bin", dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case D: Replace-encrypt (write doc%02d.docx.akira high-entropy + delete doc%02d.docx). */
  {
    unsigned before = ransom_response_calls;
    int confirmations = 0;
    for (unsigned i = 0; i < 20; ++i) {
      char enc_path[768], orig_path[768], payload[1200];
      EdrEventSlot slot;
      EdrBehaviorRecord r;
      EdrDetectionDecision d;
      snprintf(orig_path, sizeof(orig_path), "%s/doc%02u.docx", dir, i);
      snprintf(enc_path, sizeof(enc_path), "%s/doc%02u.docx.akira", dir, i);
      write_high_entropy_fixture(enc_path);
      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=59703\nprocess_start_key=9703\n"
               "img=C:\\Tools\\fixture.exe\nfile=%s\n", enc_path);
      fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
      slot.timestamp_ns += (int64_t)(i * 2u) * 1000000000LL;
      eval_slot(&slot, &r, &d);

      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=59703\nprocess_start_key=9703\n"
               "img=C:\\Tools\\fixture.exe\nfile=%s\n", orig_path);
      fill_slot(&slot, EDR_EVENT_FILE_DELETE, payload);
      slot.timestamp_ns += (int64_t)(i * 2u + 1u) * 1000000000LL;
      eval_slot(&slot, &r, &d);
      if (strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"")) {
        confirmations++;
      }
    }
    assert(confirmations > 0);
    assert(ransom_response_calls == before + 1u);
    for (unsigned i = 0; i < 20; ++i) {
      char enc_path[768];
      snprintf(enc_path, sizeof(enc_path), "%s/doc%02u.docx.akira", dir, i);
      assert(remove(enc_path) == 0);
    }
  }

  /* Case E (negative): Same-path temp write + delete must not confirm. */
  {
    unsigned before = ransom_response_calls;
    for (unsigned i = 0; i < 20; ++i) {
      char tmp_path[768], payload[1200];
      EdrEventSlot slot;
      EdrBehaviorRecord r;
      EdrDetectionDecision d;
      snprintf(tmp_path, sizeof(tmp_path), "%s/tmp%02u.bin", dir, i);
      write_high_entropy_fixture(tmp_path);
      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=59704\nprocess_start_key=9704\n"
               "img=C:\\Tools\\fixture.exe\nfile=%s\n", tmp_path);
      fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
      slot.timestamp_ns += (int64_t)(i * 2u) * 1000000000LL;
      eval_slot(&slot, &r, &d);
      assert(strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"") == NULL);

      assert(remove(tmp_path) == 0);
      fill_slot(&slot, EDR_EVENT_FILE_DELETE, payload);
      slot.timestamp_ns += (int64_t)(i * 2u + 1u) * 1000000000LL;
      eval_slot(&slot, &r, &d);
      assert(strstr(r.detection_context, "\"kind\":\"ENCRYPTION_CONFIRMED\"") == NULL);
    }
    assert(ransom_response_calls == before);
  }

  test_unsetenv("EDR_RANSOM_CONTENT_ENTROPY_ALWAYS");
  test_unsetenv("EDR_RANSOM_RATE_CONFIRM_FILES");
  remove_fixture_directory(dir);
}

static void test_remote_smb_5140_5145_and_pid4_correlation(void) {
  /* Case 1: Event 5140/5145 XML parsing and noise filtering. */
  const char *xml_5140 =
      "<Event><System><EventID>5140</EventID></System><EventData>"
      "<Data Name='SubjectUserName'>alice</Data>"
      "<Data Name='SubjectDomainName'>CORP</Data>"
      "<Data Name='SubjectUserSid'>S-1-5-21-100-200</Data>"
      "<Data Name='SubjectLogonId'>0x1234</Data>"
      "<Data Name='IpAddress'>10.20.30.40</Data>"
      "<Data Name='ShareName'>\\\\*\\Finance</Data>"
      "<Data Name='ShareLocalPath'>\\??\\D:\\Finance</Data>"
      "</EventData></Event>";
  EdrEventSlot slot;
  assert(edr_security_build_smb_share_slot(xml_5140, 5140u, 1779338400000000000ULL, &slot) == 0);
  assert(slot.type == EDR_EVENT_FILE_CREATE);
  assert(strstr((const char *)slot.data, "file=D:\\Finance\n") != NULL);
  assert(strstr((const char *)slot.data, "smb_remote_ip=10.20.30.40") != NULL);

  const char *xml_ipc =
      "<Event><EventData><Data Name='IpAddress'>10.20.30.40</Data>"
      "<Data Name='ShareName'>\\\\*\\IPC$</Data></EventData></Event>";
  assert(edr_security_build_smb_share_slot(xml_ipc, 5140u, 100ULL, &slot) == -1);
  const char *xml_loopback =
      "<Event><EventData><Data Name='IpAddress'>127.0.0.1</Data>"
      "<Data Name='ShareName'>\\\\*\\Finance</Data></EventData></Event>";
  assert(edr_security_build_smb_share_slot(xml_loopback, 5140u, 100ULL, &slot) == -1);

  const char *xml_5145_ro =
      "<Event><EventData><Data Name='IpAddress'>10.20.30.40</Data>"
      "<Data Name='ShareName'>\\\\*\\Finance</Data>"
      "<Data Name='ShareLocalPath'>\\??\\D:\\Finance</Data>"
      "<Data Name='RelativeTargetName'>doc01.docx</Data>"
      "<Data Name='AccessList'>%%4416 ReadData</Data>"
      "<Data Name='AccessMask'>0x1</Data></EventData></Event>";
  assert(edr_security_build_smb_share_slot(xml_5145_ro, 5145u, 100ULL, &slot) == -1);

  const char *xml_5145_rw =
      "<Event><EventData><Data Name='IpAddress'>10.20.30.40</Data>"
      "<Data Name='ShareName'>\\\\*\\Finance</Data>"
      "<Data Name='ShareLocalPath'>\\??\\D:\\Finance</Data>"
      "<Data Name='RelativeTargetName'>doc01.docx.akira</Data>"
      "<Data Name='AccessList'>%%4417 WriteData</Data>"
      "<Data Name='AccessMask'>0x2</Data></EventData></Event>";
  assert(edr_security_build_smb_share_slot(xml_5145_rw, 5145u, 100ULL, &slot) == 0);
  assert(slot.type == EDR_EVENT_FILE_WRITE);
  assert(strstr((const char *)slot.data, "file=D:\\Finance\\doc01.docx.akira\n") != NULL);

  /* Case 2: Event 5145 direct high-entropy burst confirms REMOTE_SMB_ENCRYPTION. */
  char dir[512];
  create_fixture_directory(dir, sizeof(dir));
  {
    unsigned before = ransom_response_calls;
    int confirmed = 0;
    for (unsigned i = 0; i < 20; ++i) {
      char path[768], rel[128], xml[2048];
      EdrBehaviorRecord r;
      EdrDetectionDecision d;
      snprintf(rel, sizeof(rel), "smb5145-%02u.bin", i);
      snprintf(path, sizeof(path), "%s/%s", dir, rel);
      write_high_entropy_fixture(path);
      snprintf(xml, sizeof(xml),
               "<Event><EventData>"
               "<Data Name='SubjectUserName'>attacker</Data>"
               "<Data Name='IpAddress'>10.20.30.40</Data>"
               "<Data Name='ShareName'>\\\\*\\Finance</Data>"
               "<Data Name='ShareLocalPath'>\\??\\%s</Data>"
               "<Data Name='RelativeTargetName'>%s</Data>"
               "<Data Name='AccessList'>%%4417 WriteData</Data>"
               "<Data Name='AccessMask'>0x2</Data>"
               "</EventData></Event>", dir, rel);
      uint64_t ts = 1779338500000000000ULL + (uint64_t)i * 1000000000ULL;
      assert(edr_security_build_smb_share_slot(xml, 5145u, ts, &slot) == 0);
      eval_slot(&slot, &r, &d);
      if (strstr(r.script_snippet, "ransomware_kind=REMOTE_SMB_ENCRYPTION")) {
        assert(strstr(r.script_snippet, "remote_smb_ransom=1") != NULL);
        assert(strstr(r.script_snippet, "smb_remote_ip=10.20.30.40") != NULL);
        assert(strstr(d.reason, "remote_smb_ransomware_encryption") != NULL);
        assert(d.confidence >= 0.90f);
        confirmed++;
      }
    }
    assert(confirmed == 1);
    assert(ransom_response_calls == before + 1u);
    assert(last_ransom_response_pid == 0u);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/smb5145-%02u.bin", dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case 3: Event 5140 session + PID 4 (System) kernel write correlation. */
  char payroll_dir[512];
  create_fixture_directory(payroll_dir, sizeof(payroll_dir));
  {
    char xml[1600];
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    uint64_t base_ts = 1779338600000000000ULL;
    snprintf(xml, sizeof(xml),
             "<Event><EventData>"
             "<Data Name='SubjectUserName'>svc_backup</Data>"
             "<Data Name='IpAddress'>10.20.30.55</Data>"
             "<Data Name='ShareName'>\\\\*\\Payroll</Data>"
             "<Data Name='ShareLocalPath'>\\??\\%s</Data>"
             "</EventData></Event>", payroll_dir);
    assert(edr_security_build_smb_share_slot(xml, 5140u, base_ts, &slot) == 0);
    eval_slot(&slot, &r, &d);
    assert(strstr(r.script_snippet, "ransomware_kind=REMOTE_SMB_ENCRYPTION") == NULL);

    unsigned before = ransom_response_calls;
    int confirmed = 0;
    for (unsigned i = 0; i < 20; ++i) {
      char path[768], payload[1200];
      snprintf(path, sizeof(path), "%s/pay-%02u.bin", payroll_dir, i);
      write_high_entropy_fixture(path);
      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=4\nfile=%s\n", path);
      fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
      slot.timestamp_ns = base_ts + (uint64_t)(i + 1u) * 1000000000ULL;
      eval_slot(&slot, &r, &d);
      if (strstr(r.script_snippet, "ransomware_kind=REMOTE_SMB_ENCRYPTION")) {
        assert(strstr(r.script_snippet, "smb_remote_ip=10.20.30.55") != NULL);
        assert(strstr(r.script_snippet, "smb_share=\\\\*\\Payroll") != NULL);
        confirmed++;
      }
    }
    assert(confirmed == 1);
    assert(ransom_response_calls == before + 1u);
    assert(last_ransom_response_pid == 0u);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/pay-%02u.bin", payroll_dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case 4: Multiple active SMB clients on same share reports smb_remote_ip=multiple. */
  char shared_dir[512];
  create_fixture_directory(shared_dir, sizeof(shared_dir));
  {
    char xml[1600];
    EdrBehaviorRecord r;
    EdrDetectionDecision d;
    uint64_t base_ts = 1779338700000000000ULL;
    const char *ips[2] = {"10.20.30.61", "10.20.30.62"};
    for (int k = 0; k < 2; ++k) {
      snprintf(xml, sizeof(xml),
               "<Event><EventData>"
               "<Data Name='SubjectUserName'>user%d</Data>"
               "<Data Name='IpAddress'>%s</Data>"
               "<Data Name='ShareName'>\\\\*\\Shared</Data>"
               "<Data Name='ShareLocalPath'>\\??\\%s</Data>"
               "</EventData></Event>", k, ips[k], shared_dir);
      assert(edr_security_build_smb_share_slot(xml, 5140u, base_ts + (uint64_t)k, &slot) == 0);
      eval_slot(&slot, &r, &d);
    }
    unsigned before = ransom_response_calls;
    int confirmed = 0;
    for (unsigned i = 0; i < 20; ++i) {
      char path[768], payload[1200];
      snprintf(path, sizeof(path), "%s/shr-%02u.bin", shared_dir, i);
      write_high_entropy_fixture(path);
      snprintf(payload, sizeof(payload),
               "ETW1\nprov=kfile\npid=4\nfile=%s\n", path);
      fill_slot(&slot, EDR_EVENT_FILE_WRITE, payload);
      slot.timestamp_ns = base_ts + (uint64_t)(i + 2u) * 1000000000ULL;
      eval_slot(&slot, &r, &d);
      if (strstr(r.script_snippet, "ransomware_kind=REMOTE_SMB_ENCRYPTION")) {
        assert(strstr(r.script_snippet, "smb_remote_ip=multiple") != NULL);
        confirmed++;
      }
    }
    assert(confirmed == 1);
    assert(ransom_response_calls == before + 1u);
    assert(last_ransom_response_pid == 0u);
    for (unsigned i = 0; i < 20; ++i) {
      char path[768];
      snprintf(path, sizeof(path), "%s/shr-%02u.bin", shared_dir, i);
      assert(remove(path) == 0);
    }
  }

  /* Case 5: Disabling ransomware_spread suppresses non-canary 5145 burst confirmation. */
  {
    EdrConfig cfg;
    memset(&cfg, 0, sizeof(cfg));
    cfg.policy_v2.ransomware_behavior = true;
    cfg.policy_v2.ransomware_mass_write = true;
    cfg.policy_v2.ransomware_vss = true;
    cfg.policy_v2.ransomware_spread = false;
    cfg.policy_v2.ransomware_honey = true;
    cfg.policy_v2.ransomware_forensic = true;
    edr_policy_v2_configure(&cfg);

    unsigned before = ransom_response_calls;
    for (unsigned i = 0; i < 20; ++i) {
      char path[768], rel[128], xml[2048];
      EdrBehaviorRecord r;
      EdrDetectionDecision d;
      snprintf(rel, sizeof(rel), "smb5145-off-%02u.bin", i);
      snprintf(path, sizeof(path), "%s/%s", dir, rel);
      write_high_entropy_fixture(path);
      snprintf(xml, sizeof(xml),
               "<Event><EventData>"
               "<Data Name='SubjectUserName'>attacker</Data>"
               "<Data Name='IpAddress'>10.20.30.99</Data>"
               "<Data Name='ShareName'>\\\\*\\Finance</Data>"
               "<Data Name='ShareLocalPath'>\\??\\%s</Data>"
               "<Data Name='RelativeTargetName'>%s</Data>"
               "<Data Name='AccessList'>%%4417 WriteData</Data>"
               "<Data Name='AccessMask'>0x2</Data>"
               "</EventData></Event>", dir, rel);
      uint64_t ts = 1779338900000000000ULL + (uint64_t)i * 1000000000ULL;
      assert(edr_security_build_smb_share_slot(xml, 5145u, ts, &slot) == 0);
      eval_slot(&slot, &r, &d);
      assert(strstr(r.script_snippet, "ransomware_kind=REMOTE_SMB_ENCRYPTION") == NULL);
      assert(strstr(d.reason, "remote_smb_ransomware_encryption") == NULL);
      assert(remove(path) == 0);
    }
    assert(ransom_response_calls == before);

    cfg.policy_v2.ransomware_spread = true;
    edr_policy_v2_configure(&cfg);
  }

  remove_fixture_directory(dir);
  remove_fixture_directory(payroll_dir);
  remove_fixture_directory(shared_dir);
}

int main(void) {
  test_linux_syscall_evidence_keeps_unknown_distinct();
  test_ransom_admission_snapshot_is_internal_only();
  test_mutation_identity_and_bounded_context();
  test_parent_directory_is_not_a_ransom_note();
  test_unbound_create_cannot_reset_writer_window();
  test_file_write_identity_and_parse_purity("etw_filekey_namecreate", 59400u);
  test_file_write_identity_and_parse_purity("etw_fileobject_create", 59401u);
  test_scriptblock_sensor_bridge();
  test_script_digest_scope();
  test_amsi_sensor_bridge();
  test_amsi_source_completeness_and_truncation();
  test_tls_sensor_bridge();
  test_schannel_cert_error_bridge();
  test_ransom_counter_bridge();
  test_ransom_sliding_window_counter();
  test_ransom_repeated_file_and_non_mutations();
  test_ransom_generation_and_file_key_dedup();
  test_ransom_content_change_contract();
  test_ransom_delayed_queue_preserves_burst_and_content_change();
  test_ransom_partial_content_regions();
  test_ransom_slow_window_and_unreadable_content();
  test_ransom_tracking_capacity_is_explicit();
  test_ransom_alert_volume_is_bounded();
  test_invalid_file_path_does_not_raise_ransom_counter();
  test_low_value_process_does_not_raise_ransom_counter();
  test_ransom_note_burst_counter();
  test_ransom_canary_deterministic_context();
  test_ransom_generic_canary_filename_is_not_deterministic();
  test_ransom_counter_allowlist_suppresses_rate_only();
  test_ransom_allowlist_does_not_match_similar_identity();
  test_ransom_content_entropy_and_extension_change();
  test_ransom_signer_path_allowlist_suppresses_counter();
  test_webshell_semantic_bridge_keeps_yara_evidence();
  test_sensor_alias_bridge();
  test_integer_ip_fields_are_normalized();
  test_registry_persistence_alias_bridge();
  test_security_4657_source_identity();
  test_security_4657_value_quality();
  test_pmfe_followup_bridge_preserves_link_without_false_mitre();
  test_pmfe_structured_signals_reach_detection_context();
  test_kernel_file_read_generation_bridge();
  test_windows_image_resolution_and_4688_identity();
  test_source_truncation_withholds_and_names_rule_fields();
  test_settingbackup_noise_and_security_boundaries();
  test_ransom_admission_semantic_burst_budget();
  test_p0_admission_promotion_decoupling();
  test_ransom_resized_inplace_and_replace_encrypt();
  test_remote_smb_5140_5145_and_pid4_correlation();
  puts("detection_sensor_bridge ok");
  return 0;
}
