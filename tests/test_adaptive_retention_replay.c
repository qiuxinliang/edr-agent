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
#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif

/* Minimal runtime stubs matching test_local_evidence_cache_candidate.c. */
bool edr_resource_preprocess_throttle_active(void) { return false; }
static uint64_t s_test_mono_ns = UINT64_C(10000000000);
uint64_t edr_monotonic_ns(void) { return s_test_mono_ns; }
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
  char temp[MAX_PATH];
  char file[MAX_PATH];
  DWORD temp_len = GetTempPathA((DWORD)sizeof(temp), temp);
  if (!out || cap == 0u || !temp_len || temp_len >= sizeof(temp) ||
      !GetTempFileNameA(temp, "edr", 0u, file)) {
    return -1;
  }
  if ((size_t)snprintf(out, cap, "%s", file) >= cap) {
    (void)remove(file);
    return -1;
  }
  return 0;
#else
  char pattern[] = "/tmp/edr-ar-replay-XXXXXX";
  int fd = mkstemp(pattern);
  if (fd < 0) return -1;
  close(fd);
  if ((size_t)snprintf(out, cap, "%s", pattern) >= cap) {
    (void)remove(pattern);
    return -1;
  }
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
}

static int64_t scalar_i64(sqlite3 *db, const char *sql) {
  sqlite3_stmt *st = NULL;
  int64_t v = -1;
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  if (sqlite3_step(st) == SQLITE_ROW) v = sqlite3_column_int64(st, 0);
  sqlite3_finalize(st);
  return v;
}

static void seed_candidate(sqlite3 *db, const char *cid, const char *proc,
                           int value_class, int64_t ts_ns, size_t manifest_bytes) {
  char *manifest = malloc(manifest_bytes + 32u);
  assert(manifest != NULL);
  manifest[0] = '{';
  manifest[1] = '"';
  manifest[2] = 'p';
  manifest[3] = '"';
  manifest[4] = ':';
  manifest[5] = '"';
  memset(manifest + 6, 'x', manifest_bytes);
  manifest[6 + manifest_bytes] = '"';
  manifest[7 + manifest_bytes] = '}';
  manifest[8 + manifest_bytes] = '\0';

  sqlite3_stmt *st = NULL;
  const char *cand_sql =
      "INSERT INTO p0_candidates("
      "candidate_id,endpoint_id,tenant_id,event_time_ns,type,pid,ppid,"
      "process_name,exe_path,cmdline,created_ns,context_post_until_ns,"
      "retention_policy_version,retention_value_class,retention_value_reason,"
      "local_retention_state,alert_context_protect_until_active_ms,"
      "context_window_protect_until_active_ms)"
      "VALUES(?1,'ep-replay','demo-tenant',?2,1,100,1,?3,?3,'cmd',?2,1,1,?4,'replay',"
      "'retained',0,0);";
  assert(sqlite3_prepare_v2(db, cand_sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, cid, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 2, ts_ns) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 3, proc, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_int(st, 4, value_class) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);

  char aid[192];
  snprintf(aid, sizeof(aid), "%s:p0_context_bundle:candidate", cid);
  const char *art_sql =
      "INSERT INTO artifacts("
      "artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,"
      "path,sha256,manifest_json,created_ns,upload_status,minio_key)"
      "VALUES(?1,'ep-replay','demo-tenant',?2,'p0_context_bundle',"
      "'','',?3,?4,'local_manifest','');";
  assert(sqlite3_prepare_v2(db, art_sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, aid, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 2, cid, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 3, manifest, -1, SQLITE_TRANSIENT) == SQLITE_OK);
  assert(sqlite3_bind_int64(st, 4, ts_ns) == SQLITE_OK);
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);
  free(manifest);
}

static void seed_bulk_scenario(sqlite3 *db, int64_t now_ns,
                               unsigned class2_count, unsigned class1_count,
                               int64_t class2_age_hours, int64_t class1_age_hours,
                               size_t manifest_bytes) {
  assert(sqlite3_exec(db, "BEGIN IMMEDIATE;", NULL, NULL, NULL) == SQLITE_OK);
  for (unsigned i = 0; i < class2_count; ++i) {
    char cid[128];
    snprintf(cid, sizeof(cid), "c2-ecagent-%04u", i);
    int64_t ts = now_ns - class2_age_hours * 3600LL * 1000000000LL + (int64_t)i * 1000LL;
    seed_candidate(db, cid, "ecagent.exe", 2, ts, manifest_bytes);
  }
  for (unsigned i = 0; i < class1_count; ++i) {
    char cid[128];
    snprintf(cid, sizeof(cid), "c1-detail-%04u", i);
    int64_t ts = now_ns - class1_age_hours * 3600LL * 1000000000LL + (int64_t)i * 1000LL;
    seed_candidate(db, cid, "worker.exe", 1, ts, manifest_bytes);
  }
  assert(sqlite3_exec(db, "COMMIT;", NULL, NULL, NULL) == SQLITE_OK);
}

/* Scenario A: class=2 dominated (>= 85% of 2 MiB budget), only 2 class=1 rows (<5%).
 * Must report skipped_low_yield / reclaimable_below_floor and keep all class=2 rows. */
static void test_scenario_a_class2_dominated_skips_low_yield(void) {
  char path[512];
  assert(make_temp_db(path, sizeof(path)) == 0);
  const int64_t now_ns = INT64_C(1797920000) * INT64_C(1000000000);
  s_test_mono_ns = UINT64_C(10000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now_ns);
  edr_local_evidence_cache_test_set_ar_session_active_ms(-1);
  edr_local_evidence_cache_configure_adaptive_retention(1, 24u, 72u, 6000u);
  assert(edr_local_evidence_cache_open_with_policy(path, 2u, 72u, 72u) == 0);

  sqlite3 *db = edr_local_evidence_cache_test_sqlite_connection();
  assert(db != NULL);
  /* 60 * 24 KiB + SQLite overhead ≈ 1.80 MiB (~86% of 2 MiB, below 100% hard pressure);
   * 2 * 24 KiB ≈ 48 KiB (< 5% = 104 KiB). */
  seed_bulk_scenario(db, now_ns, 60u, 2u, 60, 62, 24576u);

  s_test_mono_ns += UINT64_C(120000000000);
  edr_local_evidence_cache_test_set_ar_session_active_ms(65LL * 60LL * 1000LL);
  edr_local_evidence_cache_poll_maintenance();

  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  printf("[Scenario A] net_live=%llu freelist=%llu reclaimable=%llu eff_h=%u action=%s reason=%s\n",
         (unsigned long long)st.ar_net_live_bytes,
         (unsigned long long)st.ar_freelist_bytes,
         (unsigned long long)st.ar_reclaimable_bytes,
         st.ar_effective_recent_hours,
         st.ar_last_action,
         st.ar_last_reason);
  assert(st.ar_enabled == 1u);
  assert(st.ar_net_live_bytes >= (2ULL * 1024ULL * 1024ULL * 80ULL) / 100ULL);
  assert(strcmp(st.ar_last_action, "skipped_low_yield") == 0);
  assert(strcmp(st.ar_last_reason, "reclaimable_below_floor") == 0);
  assert(st.ar_effective_recent_hours == 72u);
  assert(scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2;") == 60);

  edr_local_evidence_cache_test_set_ar_session_active_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_close();
  cleanup_temp_db(path);
  puts("Scenario A (class=2 dominated -> skipped_low_yield) PASS");
}

/* Scenario B: class=1 dominated with ~24 KiB exclusive p0_context_bundle artifacts.
 * Proves artifacts bytes are included in the probe (without them p0_candidates rows
 * alone would be < 5% of 2 MiB!), then walks cold_start -> tighten -> retire + reclaim
 * -> net_live <= 50% -> relax, while preserving 100% of ecagent.exe (class=2, 60h). */
static void test_scenario_b_class1_tighten_reclaim_relax(void) {
  char path[512];
  assert(make_temp_db(path, sizeof(path)) == 0);
  const int64_t now_ns = INT64_C(1797920000) * INT64_C(1000000000);
  s_test_mono_ns = UINT64_C(10000000000);
  edr_local_evidence_cache_test_set_now_unix_ns(now_ns);
  edr_local_evidence_cache_test_set_ar_session_active_ms(-1);
  edr_local_evidence_cache_configure_adaptive_retention(1, 24u, 72u, 6000u);
  assert(edr_local_evidence_cache_open_with_policy(path, 2u, 72u, 72u) == 0);

  sqlite3 *db = edr_local_evidence_cache_test_sqlite_connection();
  assert(db != NULL);
  /* 16 class=2 (60h, protected) + 46 class=1 (62h, reclaimable once H tightens 72->54).
   * Total ≈ 62 * 24 KiB + overhead ≈ 1.80 MiB (~86% of 2 MiB, below 100% hard pressure).
   * Note: class=1 p0_candidates rows alone ≈ 46 * 300B ≈ 14 KiB (< 5% = 104 KiB),
   * while WITH exclusive artifacts ≈ 46 * 24 KiB ≈ 1.10 MiB (>> 5%). */
  seed_bulk_scenario(db, now_ns, 16u, 46u, 60, 62, 24576u);

  /* 1. Cold-start guard at 30 active minutes */
  s_test_mono_ns += UINT64_C(120000000000);
  edr_local_evidence_cache_test_set_ar_session_active_ms(30LL * 60LL * 1000LL);
  edr_local_evidence_cache_poll_maintenance();
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  printf("[Scenario B1 cold-start] net_live=%llu eff_h=%u action=%s reason=%s\n",
         (unsigned long long)st.ar_net_live_bytes,
         st.ar_effective_recent_hours, st.ar_last_action, st.ar_last_reason);
  assert(strcmp(st.ar_last_action, "skipped_cold_start") == 0);
  assert(strcmp(st.ar_last_reason, "cold_start") == 0);
  assert(st.ar_effective_recent_hours == 72u);

  /* 2. Past cold-start at 65 active minutes -> tighten 72 -> 54 (-25%) */
  s_test_mono_ns += UINT64_C(120000000000);
  edr_local_evidence_cache_test_set_ar_session_active_ms(65LL * 60LL * 1000LL);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&st);
  printf("[Scenario B2 tighten] net_live=%llu reclaimable=%llu eff_h=%u action=%s reason=%s c1_left=%lld c2_left=%lld\n",
         (unsigned long long)st.ar_net_live_bytes,
         (unsigned long long)st.ar_reclaimable_bytes,
         st.ar_effective_recent_hours, st.ar_last_action, st.ar_last_reason,
         (long long)scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=1;"),
         (long long)scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2;"));
  assert(strcmp(st.ar_last_action, "tighten") == 0);
  assert(strcmp(st.ar_last_reason, "high_utilization_tighten") == 0);
  assert(st.ar_effective_recent_hours == 54u);
  assert(st.ar_reclaimable_bytes >= (2ULL * 1024ULL * 1024ULL * 5ULL) / 100ULL);

  /* 3. Bounded maintenance polls retire class=1 rows and incremental_vacuum reclaims pages */
  int64_t c1_left = 46;
  for (unsigned turn = 0; turn < 20u; ++turn) {
    s_test_mono_ns += UINT64_C(120000000000);
    edr_local_evidence_cache_poll_maintenance();
    edr_local_evidence_cache_get_status(&st);
    c1_left = scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=1;");
    if (c1_left == 0 && st.ar_net_live_bytes <= (2ULL * 1024ULL * 1024ULL * 50ULL) / 100ULL) {
      break;
    }
  }
  printf("[Scenario B3 drained] net_live=%llu freelist=%llu eff_h=%u c1_left=%lld c2_left=%lld art_c2=%lld\n",
         (unsigned long long)st.ar_net_live_bytes,
         (unsigned long long)st.ar_freelist_bytes,
         st.ar_effective_recent_hours,
         (long long)c1_left,
         (long long)scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2;"),
         (long long)scalar_i64(db, "SELECT COUNT(*) FROM artifacts WHERE candidate_id LIKE 'c2-ecagent-%';"));
  assert(c1_left == 0);
  assert(st.ar_net_live_bytes <= (2ULL * 1024ULL * 1024ULL * 50ULL) / 100ULL);
  assert(scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2;") == 16);
  assert(scalar_i64(db, "SELECT COUNT(*) FROM artifacts WHERE candidate_id LIKE 'c2-ecagent-%';") == 16);

  /* 4. Past 30m cooldown (100 active minutes) at <= 50% -> relax 54 -> 67 */
  s_test_mono_ns += UINT64_C(120000000000);
  edr_local_evidence_cache_test_set_ar_session_active_ms(100LL * 60LL * 1000LL);
  edr_local_evidence_cache_poll_maintenance();
  edr_local_evidence_cache_get_status(&st);
  printf("[Scenario B4 relax] net_live=%llu eff_h=%u action=%s reason=%s\n",
         (unsigned long long)st.ar_net_live_bytes,
         st.ar_effective_recent_hours, st.ar_last_action, st.ar_last_reason);
  assert(strcmp(st.ar_last_action, "relax") == 0);
  assert(strcmp(st.ar_last_reason, "low_utilization_relax") == 0);
  assert(st.ar_effective_recent_hours == 67u);
  assert(scalar_i64(db, "SELECT COUNT(*) FROM p0_candidates WHERE retention_value_class=2;") == 16);
  assert(scalar_i64(db, "SELECT COUNT(*) FROM artifacts WHERE candidate_id LIKE 'c2-ecagent-%';") == 16);

  edr_local_evidence_cache_test_set_ar_session_active_ms(-1);
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  edr_local_evidence_cache_close();
  cleanup_temp_db(path);
  puts("Scenario B (cold_start -> tighten -> reclaim -> relax) PASS");
}

int main(void) {
  test_scenario_a_class2_dominated_skips_low_yield();
  test_scenario_b_class1_tighten_reclaim_relax();
  puts("adaptive_retention_replay ok");
  return 0;
}
