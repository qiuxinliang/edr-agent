#include "edr/local_evidence_cache.h"
#include "edr/behavior_record.h"
#include "edr/storage_queue.h"
#include "edr/transport_sink.h"

#include <assert.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

/* Minimal runtime stubs matching test_adaptive_retention_replay.c. */
bool edr_resource_preprocess_throttle_active(void) { return false; }
static uint64_t s_test_mono_ns = UINT64_C(10000000000);
uint64_t edr_monotonic_ns(void) {
  struct timespec ts;
  if (timespec_get(&ts, TIME_UTC) == TIME_UTC) {
    return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
  }
  return s_test_mono_ns++;
}
void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *r) { (void)r; }
int edr_ingest_http_configured(void) { return 0; }
int edr_ingest_http_circuit_open(void) { return 0; }
int edr_ingest_http_telemetry_deferred(void) { return 0; }
int edr_transport_v2_report_events(const char *id, const uint8_t *header, size_t h,
                                   const uint8_t *body, size_t n) {
  (void)id; (void)header; (void)h; (void)body; (void)n;
  return -1;
}

static int make_temp_db(char *out, size_t cap) {
#if defined(_WIN32)
  char temp[MAX_PATH], file[MAX_PATH];
  DWORD temp_len = GetTempPathA((DWORD)sizeof(temp), temp);
  if (!out || !cap || !temp_len || temp_len >= sizeof(temp) ||
      !GetTempFileNameA(temp, "edr", 0u, file)) return -1;
  if ((size_t)snprintf(out, cap, "%s", file) >= cap) { (void)remove(file); return -1; }
  return 0;
#else
  char pattern[] = "/tmp/edr-zstd-replay-XXXXXX";
  int fd = mkstemp(pattern);
  if (fd < 0) return -1;
  close(fd);
  if ((size_t)snprintf(out, cap, "%s", pattern) >= cap) { (void)remove(pattern); return -1; }
  return 0;
#endif
}

static void cleanup_temp_db(const char *db) {
  char sidecar[640];
  (void)remove(db);
  snprintf(sidecar, sizeof(sidecar), "%s-wal", db);
  (void)remove(sidecar);
  snprintf(sidecar, sizeof(sidecar), "%s-shm", db);
  (void)remove(sidecar);
  snprintf(sidecar, sizeof(sidecar), "%s-journal", db);
  (void)remove(sidecar);
}

static int64_t file_size_bytes(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return 0;
  if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return 0; }
  long sz = ftell(f);
  fclose(f);
  return sz > 0 ? (int64_t)sz : 0;
}

static int64_t scalar_i64(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;
  int64_t v = -1;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  return v;
}

static void fill_behavior(EdrBehaviorRecord *r, unsigned idx, int64_t base_ns) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 1u; /* high-priority / P0 candidate */
  r->p0_admission_promoted = 1u;
  r->pid = 1000u + idx;
  r->ppid = 400u;
  r->process_start_key = (uint64_t)(900000u + idx);
  r->process_creation_filetime_100ns = (uint64_t)(134000000000000000ULL + idx * 1000000ULL);
  r->parent_process_start_key = 500u;
  r->parent_process_creation_filetime_100ns = 134000000000000000ULL;
  r->event_time_ns = base_ns + (int64_t)idx * INT64_C(1000000);
  snprintf(r->tenant_id, sizeof(r->tenant_id), "demo-tenant");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-zstd-replay");
  snprintf(r->event_id, sizeof(r->event_id), "evt-zstd-%04u", idx);
  snprintf(r->process_name, sizeof(r->process_name), "powershell.exe");
  snprintf(r->exe_path, sizeof(r->exe_path), "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r->cmdline, sizeof(r->cmdline),
           "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"Get-Process | Where-Object { $_.CPU -gt %u }\"",
           idx % 17u);
  snprintf(r->parent_name, sizeof(r->parent_name), "explorer.exe");
  snprintf(r->parent_path, sizeof(r->parent_path), "C:\\Windows\\explorer.exe");
  snprintf(r->process_generation_source, sizeof(r->process_generation_source), "native_start");
  snprintf(r->source_completeness, sizeof(r->source_completeness), "complete");
  /* Realistic repetitive detection context (~2 KiB each). */
  size_t off = 0u;
  off += (size_t)snprintf(r->detection_context + off, sizeof(r->detection_context) - off, "{\"severity\":\"P0\",\"matches\":[");
  for (unsigned m = 0u; m < 16u && off + 200u < sizeof(r->detection_context); ++m) {
    off += (size_t)snprintf(r->detection_context + off, sizeof(r->detection_context) - off,
                            "%s{\"rule\":\"WIN-P0-TEST\",\"field\":\"cmdline\",\"value\":\"Get-Process -Name svchost\",\"idx\":%u}",
                            m ? "," : "", m);
  }
  if (off + 3u < sizeof(r->detection_context)) {
    snprintf(r->detection_context + off, sizeof(r->detection_context) - off, "]}");
  }
}

static void fill_pre_network_port(EdrBehaviorRecord *r, unsigned idx, unsigned seq,
                                  unsigned port, int64_t base_ns) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_NET_CONNECT;
  r->priority = 0u;
  r->pid = 1000u + idx;
  r->ppid = 400u;
  r->process_start_key = (uint64_t)(900000u + idx);
  r->process_creation_filetime_100ns = (uint64_t)(134000000000000000ULL + idx * 1000000ULL);
  r->parent_process_start_key = 500u;
  r->parent_process_creation_filetime_100ns = 134000000000000000ULL;
  r->event_time_ns = base_ns - INT64_C(10000000000) + (int64_t)seq * INT64_C(100000000);
  snprintf(r->tenant_id, sizeof(r->tenant_id), "demo-tenant");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-zstd-replay");
  snprintf(r->event_id, sizeof(r->event_id), "evt-pre-net-%04u-%02u", idx, seq);
  snprintf(r->process_name, sizeof(r->process_name), "powershell.exe");
  snprintf(r->exe_path, sizeof(r->exe_path), "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe");
  snprintf(r->net_dst, sizeof(r->net_dst), "192.0.2.%u", 74u + (seq % 10u));
  r->net_dport = port;
  snprintf(r->source_completeness, sizeof(r->source_completeness), "complete");
}

static void fill_incompressible_behavior(EdrBehaviorRecord *r, int64_t base_ns) {
  static const char alphabet[] =
      "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-_";
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 1u;
  r->p0_admission_promoted = 1u;
  r->pid = 9999u;
  r->ppid = 400u;
  r->process_start_key = UINT64_C(999999);
  r->process_creation_filetime_100ns = UINT64_C(134000000999000000);
  r->parent_process_start_key = 500u;
  r->parent_process_creation_filetime_100ns = UINT64_C(134000000000000000);
  r->event_time_ns = base_ns + INT64_C(500000000);
  snprintf(r->tenant_id, sizeof(r->tenant_id), "demo-tenant");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-zstd-replay");
  snprintf(r->event_id, sizeof(r->event_id), "evt-incomp-0001");
  snprintf(r->process_name, sizeof(r->process_name), "a.exe");
  snprintf(r->exe_path, sizeof(r->exe_path), "C:\\a.exe");
  snprintf(r->source_completeness, sizeof(r->source_completeness), "complete");
  uint32_t state = UINT32_C(0x9e3779b9);
  size_t off = (size_t)snprintf(r->detection_context, sizeof(r->detection_context),
                                "{\"severity\":\"P0\",\"noise\":\"");
  for (size_t i = 0u; i < 640u && off + 4u < sizeof(r->detection_context); ++i) {
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    r->detection_context[off++] = alphabet[state & 63u];
  }
  snprintf(r->detection_context + off, sizeof(r->detection_context) - off, "\"}");
}

static void fill_small_behavior(EdrBehaviorRecord *r, int64_t base_ns) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_PROCESS_CREATE;
  r->priority = 1u;
  r->p0_admission_promoted = 1u;
  r->pid = 9998u;
  r->ppid = 400u;
  r->process_start_key = UINT64_C(999998);
  r->process_creation_filetime_100ns = UINT64_C(134000000998000000);
  r->parent_process_start_key = 500u;
  r->parent_process_creation_filetime_100ns = UINT64_C(134000000000000000);
  r->event_time_ns = base_ns + INT64_C(400000000);
  snprintf(r->tenant_id, sizeof(r->tenant_id), "demo-tenant");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-zstd-replay");
  snprintf(r->event_id, sizeof(r->event_id), "evt-small-0001");
  snprintf(r->process_name, sizeof(r->process_name), "s.exe");
  snprintf(r->exe_path, sizeof(r->exe_path), "C:\\s.exe");
  snprintf(r->detection_context, sizeof(r->detection_context), "{\"severity\":\"P0\"}");
}

static void run_replay_arm(const char *label, const char *path, int compress,
                           unsigned count, char *sample_window_out, size_t sample_cap,
                           int64_t *out_art_bytes, int64_t *out_blob_rows,
                           int64_t *out_text_rows) {
  EdrOfflineStorageOptions opts = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
  opts.compress_owner_manifests = compress != 0;
  opts.compress_owner_manifests_configured = true;
  edr_local_evidence_cache_apply_storage_options(&opts);
  assert(edr_local_evidence_cache_open(path, 512u, 72u) == 0);

  int64_t base_ns = INT64_C(1797900000000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(base_ns);
  EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
  assert(rec != NULL);

  /* Record pre-window network events for candidates 0..19 (realistic multi-event
   * p0_context_bundle rows) so alert window recall and compression factor both
   * cover populated bundles as well as empty-context bundles. */
  for (unsigned i = 0u; i < 20u && i < count; ++i) {
    for (unsigned s = 0u; s < 12u; ++s) {
      fill_pre_network_port(rec, i, s, s == 0u ? 443u : 8000u + s, base_ns);
      edr_local_evidence_cache_record_behavior(rec);
    }
  }

  for (unsigned i = 0u; i < count; ++i) {
    fill_behavior(rec, i, base_ns);
    assert(edr_local_evidence_cache_is_candidate(rec));
    edr_local_evidence_cache_record_behavior(rec);
  }

  /* Measure replay dedup: re-record identical candidate 0 and verify row is untouched. */
  sqlite3 *db = NULL;
  assert(sqlite3_open(path, &db) == SQLITE_OK);
  fill_behavior(rec, 0u, base_ns);
  int64_t total_changes_before = scalar_i64(db,
      "SELECT created_ns FROM artifacts WHERE artifact_type='p0_context_bundle' ORDER BY created_ns ASC LIMIT 1;");
  edr_local_evidence_cache_record_behavior(rec);
  int64_t total_changes_after = scalar_i64(db,
      "SELECT created_ns FROM artifacts WHERE artifact_type='p0_context_bundle' ORDER BY created_ns ASC LIMIT 1;");
  assert(total_changes_before > 0 && total_changes_after == total_changes_before);

  /* Measure storage accounting separately (allocated / freelist / net_live / WAL). */
  int64_t page_sz = scalar_i64(db, "PRAGMA page_size;");
  int64_t page_cnt = scalar_i64(db, "PRAGMA page_count;");
  int64_t free_cnt = scalar_i64(db, "PRAGMA freelist_count;");
  int64_t art_bytes = scalar_i64(db,
      "SELECT COALESCE(SUM(length(CAST(manifest_json AS BLOB))),0) FROM artifacts WHERE artifact_type='p0_context_bundle';");
  int64_t blob_rows = scalar_i64(db,
      "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='blob';");
  int64_t text_rows = scalar_i64(db,
      "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='text';");
  char wal_path[640];
  snprintf(wal_path, sizeof(wal_path), "%s-wal", path);
  int64_t wal_bytes = file_size_bytes(wal_path);

  /* Verify alert window recall returns valid JSON matching the other arm. */
  fill_behavior(rec, 0u, base_ns);
  EdrAlertWindowQuery q;
  memset(&q, 0, sizeof(q));
  q.tenant_id = "demo-tenant";
  q.endpoint_id = "ep-zstd-replay";
  q.alert_id = "evt-zstd-0000";
  q.source_event_id = "evt-zstd-0000";
  q.source_time_ns = base_ns;
  q.pid = rec->pid;
  q.process_start_key = rec->process_start_key;
  q.process_creation_filetime_100ns = rec->process_creation_filetime_100ns;
  q.kind = "network";
  q.from_ns = base_ns - INT64_C(60000000000);
  q.until_ns = base_ns + INT64_C(60000000000);
  q.limit = 20u;
  q.max_bytes = 8192u;
  q.expires_unix_ms = (base_ns / INT64_C(1000000)) + INT64_C(60000);
  sample_window_out[0] = '\0';
  int qrc = edr_local_evidence_cache_query_alert_window_json(&q, sample_window_out, sample_cap);
  if (qrc != 0 || sample_window_out[0] != '{' || !strstr(sample_window_out, "443")) {
    fprintf(stderr, "[%s] query_alert_window qrc=%d out=%s\n", label, qrc, sample_window_out);
  }
  assert(qrc == 0 && sample_window_out[0] == '{' && strstr(sample_window_out, "443") != NULL);

  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  printf("[%s] rows=%lld (blob=%lld text=%lld) manifest_bytes=%lld "
         "allocated=%lld freelist=%lld net_live=%lld wal=%lld "
         "lock_samples=%llu lock_wait_p95_ns=%llu lock_wait_max_ns=%llu\n",
         label, (long long)(blob_rows + text_rows),
         (long long)blob_rows, (long long)text_rows, (long long)art_bytes,
         (long long)(page_cnt * page_sz), (long long)(free_cnt * page_sz),
         (long long)((page_cnt - free_cnt) * page_sz), (long long)wal_bytes,
         (unsigned long long)st.mutex_lock_samples,
         (unsigned long long)st.mutex_wait_p95_ns,
         (unsigned long long)st.mutex_wait_max_ns);

  *out_art_bytes = art_bytes;
  *out_blob_rows = blob_rows;
  *out_text_rows = text_rows;
  sqlite3_close(db);
  free(rec);
  edr_local_evidence_cache_close();
}

int main(void) {
  char db_text[512], db_zstd[512];
  assert(make_temp_db(db_text, sizeof(db_text)) == 0);
  assert(make_temp_db(db_zstd, sizeof(db_zstd)) == 0);

  char win_text[65536], win_zstd[65536];
  int64_t text_art = 0, text_blobs = 0, text_texts = 0;
  int64_t zstd_art = 0, zstd_blobs = 0, zstd_texts = 0;

  run_replay_arm("TEXT", db_text, 0, 120u, win_text, sizeof(win_text),
                 &text_art, &text_blobs, &text_texts);
  run_replay_arm("ZSTD", db_zstd, 1, 120u, win_zstd, sizeof(win_zstd),
                 &zstd_art, &zstd_blobs, &zstd_texts);

  assert(text_blobs == 0 && text_texts == 120);
#ifdef EDR_HAVE_ZSTD
  assert(zstd_blobs == 120 && zstd_texts == 0);
  assert(zstd_art > 0 && zstd_art * 2 < text_art); /* >= 2x compression required (typically 3-6x) */
  printf("RATIO text=%lld zstd=%lld factor=%.2fx savings=%.1f%%\n",
         (long long)text_art, (long long)zstd_art,
         (double)text_art / (double)zstd_art,
         100.0 * (1.0 - (double)zstd_art / (double)text_art));
#else
  assert(zstd_blobs == 0 && zstd_texts == 120);
  printf("NO_ZSTD build cleanly fell back to TEXT (%lld bytes)\n", (long long)zstd_art);
#endif

  /* Byte-identical alert window recall across TEXT and ZSTD. */
  assert(strcmp(win_text, win_zstd) == 0);

  /* Minimal & noisy-detection-context candidates under compress=1:
   * Real p0_context_bundle.v1 manifests carry fixed metadata (~1165 bytes minimum),
   * and detection_context is not embedded in manifest_json. Verify both commit
   * cleanly without error and produce valid readable rows (text or smaller blob). */
  char db_fallback[512];
  assert(make_temp_db(db_fallback, sizeof(db_fallback)) == 0);
  {
    int64_t base_ns = INT64_C(1797900000000000000);
    EdrOfflineStorageOptions opts_fb = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
    opts_fb.compress_owner_manifests = true;
    opts_fb.compress_owner_manifests_configured = true;
    edr_local_evidence_cache_apply_storage_options(&opts_fb);
    assert(edr_local_evidence_cache_open(db_fallback, 512u, 72u) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base_ns);
    EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
    assert(rec != NULL);
    fill_small_behavior(rec, base_ns);
    assert(edr_local_evidence_cache_is_candidate(rec));
    edr_local_evidence_cache_record_behavior(rec);
    fill_incompressible_behavior(rec, base_ns);
    assert(edr_local_evidence_cache_is_candidate(rec));
    edr_local_evidence_cache_record_behavior(rec);
    sqlite3 *fdb = NULL;
    assert(sqlite3_open(db_fallback, &fdb) == SQLITE_OK);
    int64_t fb_total = scalar_i64(fdb, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle';");
    int64_t fb_text = scalar_i64(fdb, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='text';");
    int64_t fb_blob = scalar_i64(fdb, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='blob';");
    printf("[MINIMAL] total=%lld text=%lld blob=%lld\n",
           (long long)fb_total, (long long)fb_text, (long long)fb_blob);
    assert(fb_total == 2 && (fb_text + fb_blob) == 2);
#ifdef EDR_HAVE_ZSTD
    assert(fb_blob == 2);
#else
    assert(fb_text == 2 && fb_blob == 0);
#endif
    sqlite3_close(fdb);
    free(rec);
    edr_local_evidence_cache_close();
  }
  cleanup_temp_db(db_fallback);

  /* Rollback preflight checks. */
  EdrOfflineStorageOptions opts_off = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
  EdrOfflineStorageOptions opts_on = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
  opts_on.compress_owner_manifests = true;
  opts_on.compress_owner_manifests_configured = true;

  assert(edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(db_text, &opts_off) == 0);
  assert(edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(db_text, &opts_on) == 1);
#ifdef EDR_HAVE_ZSTD
  assert(edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(db_zstd, &opts_off) == 1);

  /* Transition check: reopen compressed db_zstd with compress=0, confirm
   * byte-identical recall, re-record candidate 0, and verify BLOB->TEXT rewrite. */
  {
    int64_t base_ns = INT64_C(1797900000000000000);
    char win_after_off[65536];
    edr_local_evidence_cache_apply_storage_options(&opts_off);
    assert(edr_local_evidence_cache_open(db_zstd, 512u, 72u) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base_ns);
    EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
    assert(rec != NULL);
    fill_behavior(rec, 0u, base_ns);
    EdrAlertWindowQuery q;
    memset(&q, 0, sizeof(q));
    q.tenant_id = "demo-tenant";
    q.endpoint_id = "ep-zstd-replay";
    q.alert_id = "evt-zstd-0000";
    q.source_event_id = "evt-zstd-0000";
    q.source_time_ns = base_ns;
    q.pid = rec->pid;
    q.process_start_key = rec->process_start_key;
    q.process_creation_filetime_100ns = rec->process_creation_filetime_100ns;
    q.kind = "network";
    q.from_ns = base_ns - INT64_C(60000000000);
    q.until_ns = base_ns + INT64_C(60000000000);
    q.limit = 20u;
    q.max_bytes = 8192u;
    q.expires_unix_ms = (base_ns / INT64_C(1000000)) + INT64_C(60000);
    win_after_off[0] = '\0';
    assert(edr_local_evidence_cache_query_alert_window_json(&q, win_after_off, sizeof(win_after_off)) == 0);
    assert(strcmp(win_text, win_after_off) == 0);
    edr_local_evidence_cache_record_behavior(rec);
    sqlite3 *tdb = NULL;
    assert(sqlite3_open(db_zstd, &tdb) == SQLITE_OK);
    int64_t text_after = scalar_i64(tdb, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='text';");
    int64_t blob_after = scalar_i64(tdb, "SELECT COUNT(*) FROM artifacts WHERE artifact_type='p0_context_bundle' AND typeof(manifest_json)='blob';");
    printf("[TRANSITION 1->0] text=%lld blob=%lld\n", (long long)text_after, (long long)blob_after);
    assert(text_after == 1 && blob_after == 119);
    sqlite3_close(tdb);
    free(rec);
    edr_local_evidence_cache_close();
  }
#endif
  /* Detached non-empty WAL on empty DB fails closed (-1). */
  char empty_db[512], empty_wal[640];
  assert(make_temp_db(empty_db, sizeof(empty_db)) == 0);
  snprintf(empty_wal, sizeof(empty_wal), "%s-wal", empty_db);
  FILE *wf = fopen(empty_wal, "wb");
  assert(wf != NULL);
  fputs("wal-data", wf);
  fclose(wf);
  assert(edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(empty_db, &opts_off) == -1);
  cleanup_temp_db(empty_db);

  /* Corrupt DB fails closed (-1). */
  char corrupt_db[512];
  assert(make_temp_db(corrupt_db, sizeof(corrupt_db)) == 0);
  FILE *cf = fopen(corrupt_db, "wb");
  assert(cf != NULL);
  fputs("not a valid sqlite database header", cf);
  fclose(cf);
  assert(edr_local_evidence_cache_owner_manifest_rollback_preflight_with_options(corrupt_db, &opts_off) == -1);
  cleanup_temp_db(corrupt_db);

  /* Post-context manifest_template_json compaction & strict reader contract:
   * - File-write omits inapplicable empty/zero fields while keeping required keys.
   * - Undecoded-destination network event keeps remote_ip="" and remote_port=0.
   * (Script type=40 empty quality preservation is covered by Windows CI p0_script tests.) */
  {
    char db_cf[512];
    assert(make_temp_db(db_cf, sizeof(db_cf)) == 0);
    int64_t base_ns = INT64_C(1797900000000000000);
    edr_local_evidence_cache_apply_storage_options(&opts_off);
    assert(edr_local_evidence_cache_open(db_cf, 512u, 72u) == 0);
    edr_local_evidence_cache_test_set_now_unix_ns(base_ns);
    EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
    assert(rec != NULL);
    /* Admit candidate 0 so post-context events attach to it. */
    fill_behavior(rec, 0u, base_ns);
    assert(edr_local_evidence_cache_is_candidate(rec));
    edr_local_evidence_cache_record_behavior(rec);

    /* 1. Post-context file write with empty quality/parent/net/reg/dns fields. */
    memset(rec, 0, sizeof(*rec));
    rec->type = EDR_EVENT_FILE_WRITE;
    rec->pid = 1000u;
    rec->ppid = 400u;
    rec->process_start_key = UINT64_C(900000);
    rec->process_creation_filetime_100ns = UINT64_C(134000000000000000);
    rec->event_time_ns = base_ns + INT64_C(1000000000);
    snprintf(rec->tenant_id, sizeof(rec->tenant_id), "demo-tenant");
    snprintf(rec->endpoint_id, sizeof(rec->endpoint_id), "ep-zstd-replay");
    snprintf(rec->event_id, sizeof(rec->event_id), "evt-post-fw-1");
    snprintf(rec->process_name, sizeof(rec->process_name), "powershell.exe");
    snprintf(rec->file_path, sizeof(rec->file_path), "C:\\Temp\\note.txt");
    edr_local_evidence_cache_record_behavior(rec);

    /* 2. Post-context undecoded-destination network event (empty dst, port 0). */
    memset(rec, 0, sizeof(*rec));
    rec->type = EDR_EVENT_NET_CONNECT;
    rec->pid = 1000u;
    rec->ppid = 400u;
    rec->process_start_key = UINT64_C(900000);
    rec->process_creation_filetime_100ns = UINT64_C(134000000000000000);
    rec->event_time_ns = base_ns + INT64_C(2000000000);
    snprintf(rec->tenant_id, sizeof(rec->tenant_id), "demo-tenant");
    snprintf(rec->endpoint_id, sizeof(rec->endpoint_id), "ep-zstd-replay");
    snprintf(rec->event_id, sizeof(rec->event_id), "evt-post-net-empty");
    snprintf(rec->process_name, sizeof(rec->process_name), "powershell.exe");
    edr_local_evidence_cache_record_behavior(rec);

    sqlite3 *cdb = NULL;
    assert(sqlite3_open(db_cf, &cdb) == SQLITE_OK);
    sqlite3_stmt *cst = NULL;
    assert(sqlite3_prepare_v2(cdb,
        "SELECT json_extract(manifest_template_json,'$.source_event_id'), manifest_template_json "
        "FROM context_facts;", -1, &cst, NULL) == SQLITE_OK);
    int saw_fw = 0, saw_net = 0;
    while (sqlite3_step(cst) == SQLITE_ROW) {
      const char *eid = (const char *)sqlite3_column_text(cst, 0);
      const char *mj = (const char *)sqlite3_column_text(cst, 1);
      assert(eid && mj && strstr(mj, "\"candidate_id\":null") != NULL);
      if (strcmp(eid, "evt-post-fw-1") == 0) {
        saw_fw = 1;
        assert(!strstr(mj, "\"dns_query\""));
        assert(!strstr(mj, "\"remote_ip\""));
        assert(!strstr(mj, "\"remote_port\""));
        assert(!strstr(mj, "\"registry_key\""));
        assert(!strstr(mj, "\"registry_value\""));
        assert(!strstr(mj, "\"registry_op\""));
        assert(!strstr(mj, "\"parent_process_start_key\""));
        assert(!strstr(mj, "\"source_completeness\""));
        assert(!strstr(mj, "\"source_truncated_fields\""));
        assert(strstr(mj, "\"process_start_key\"") != NULL);
        assert(strstr(mj, "\"process_creation_filetime_100ns\"") != NULL);
        printf("[CF_COMPACT fw] bytes=%zu\n", strlen(mj));
      } else if (strcmp(eid, "evt-post-net-empty") == 0) {
        saw_net = 1;
        assert(strstr(mj, "\"remote_ip\":\"\"") != NULL);
        assert(strstr(mj, "\"remote_port\":0") != NULL);
        printf("[CF_COMPACT net_empty] bytes=%zu\n", strlen(mj));
      }
    }
    sqlite3_finalize(cst);
    assert(saw_fw == 1 && saw_net == 1);

    /* Ensure alert window query accepts undecoded-destination network row cleanly. */
    EdrAlertWindowQuery q;
    memset(&q, 0, sizeof(q));
    q.tenant_id = "demo-tenant";
    q.endpoint_id = "ep-zstd-replay";
    q.alert_id = "evt-zstd-0000";
    q.source_event_id = "evt-zstd-0000";
    q.source_time_ns = base_ns;
    q.pid = 1000u;
    q.process_start_key = UINT64_C(900000);
    q.process_creation_filetime_100ns = UINT64_C(134000000000000000);
    q.kind = "network";
    q.from_ns = base_ns - INT64_C(60000000000);
    q.until_ns = base_ns + INT64_C(60000000000);
    q.limit = 20u;
    q.max_bytes = 8192u;
    q.expires_unix_ms = (base_ns / INT64_C(1000000)) + INT64_C(60000);
    char wout[16384];
    assert(edr_local_evidence_cache_query_alert_window_json(&q, wout, sizeof(wout)) == 0);
    sqlite3_close(cdb);
    free(rec);
    edr_local_evidence_cache_close();
    cleanup_temp_db(db_cf);
  }

  cleanup_temp_db(db_text);
  cleanup_temp_db(db_zstd);
  printf("test_owner_manifest_zstd_replay PASS\n");
  return 0;
}
