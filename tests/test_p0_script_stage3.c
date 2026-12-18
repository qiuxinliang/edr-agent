#include "edr/behavior_record.h"
#include "edr/behavior_from_slot.h"
#include "edr/command_result_json.h"
#include "edr/local_evidence_cache.h"
#include "edr/sha256.h"
#include "edr/utf8_text.h"
#include "ps4104_reassembler.h"
#include "cJSON.h"

#include <assert.h>
#include <sqlite3.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

static void s3_setenv(const char *name, const char *value) {
#if defined(_WIN32)
  assert(_putenv_s(name, value) == 0);
#else
  assert(setenv(name, value, 1) == 0);
#endif
}

static void s3_unsetenv(const char *name) {
#if defined(_WIN32)
  assert(_putenv_s(name, "") == 0);
#else
  assert(unsetenv(name) == 0);
#endif
}

bool edr_resource_preprocess_throttle_active(void) { return false; }
uint64_t edr_monotonic_ns(void) { return UINT64_C(1000000000); }
void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { (void)record; }
int edr_ingest_http_configured(void) { return 0; }
int edr_ingest_http_circuit_open(void) { return 0; }
int edr_ingest_http_telemetry_deferred(void) { return 0; }
int edr_transport_v2_report_events(const char *id, const uint8_t *header, size_t h,
                                   const uint8_t *body, size_t n) {
  (void)id; (void)header; (void)h; (void)body; (void)n;
  assert(!"unexpected event upload");
  return -1;
}

static int s_db_seq = 0;
static void make_db_path(char *out, size_t cap, const char *tag) {
#ifdef _WIN32
  unsigned long pid = GetCurrentProcessId();
#else
  unsigned long pid = (unsigned long)getpid();
#endif
  int n = snprintf(out, cap, "s3-%s-%lu-%d.db", tag, pid, ++s_db_seq);
  assert(n > 0 && (size_t)n < cap);
}

static void remove_db_files(const char *path) {
  char buf[512];
  static const char *const suffixes[] = {
      "", "-wal", "-shm", "-journal", ".key", ".key.dpapi",
      ".ordinary-history", ".ordinary-history-wal", ".ordinary-history-shm",
      ".ordinary-history.key", ".ordinary-history.key.dpapi", ".ordinary-history.segments"
  };
  for (size_t i = 0u; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
    snprintf(buf, sizeof(buf), "%s%s", path, suffixes[i]);
    remove(buf);
  }
}

static sqlite3_int64 sql_i64(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  sqlite3_int64 val = -1;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  if (sqlite3_prepare_v2(db, sql, -1, &st, NULL) != SQLITE_OK) {
    EdrEvidenceCacheStatus ecs;
    edr_local_evidence_cache_get_status(&ecs);
    fprintf(stderr, "sql_i64 prepare failed: sql=[%s] err=[%s] status_err=[%s]\n",
            sql, sqlite3_errmsg(db), ecs.last_error);
    assert(0);
  }
  int step = sqlite3_step(st);
  if (step == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER) {
    val = sqlite3_column_int64(st, 0);
  }
  sqlite3_finalize(st);
  assert(sqlite3_close(db) == SQLITE_OK);
  return val;
}

static void sql_exec(const char *path, const char *sql) {
  sqlite3 *db = NULL;
  assert(sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
  assert(sqlite3_exec(db, sql, NULL, NULL, NULL) == SQLITE_OK);
  assert(sqlite3_close(db) == SQLITE_OK);
}

typedef struct {
  uint64_t allocated_bytes;
  uint64_t net_live_bytes;
  uint64_t freelist_bytes;
  sqlite3_int64 payload_bytes;
} DbSizeMetrics;

static void measure_db_metrics(const char *path, DbSizeMetrics *m) {
  memset(m, 0, sizeof(*m));
  char wal[512], shm[512];
  snprintf(wal, sizeof(wal), "%s-wal", path);
  snprintf(shm, sizeof(shm), "%s-shm", path);
  const char *files[] = {path, wal, shm};
  uint64_t sizes[3] = {0};
  for (size_t i = 0; i < 3; ++i) {
#ifdef _WIN32
    HANDLE h = CreateFileA(files[i], FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
      assert(i && GetLastError() == ERROR_FILE_NOT_FOUND);
      continue;
    }
    FILE_STANDARD_INFO info;
    assert(GetFileInformationByHandleEx(h, FileStandardInfo, &info, sizeof(info)) && CloseHandle(h));
    assert(info.EndOfFile.QuadPart >= 0 && info.AllocationSize.QuadPart >= 0);
    sizes[i] = (uint64_t)info.EndOfFile.QuadPart;
    m->allocated_bytes += (uint64_t)info.AllocationSize.QuadPart;
#else
    struct stat st;
    if (stat(files[i], &st)) {
      assert(i && errno == ENOENT);
      continue;
    }
    assert(S_ISREG(st.st_mode) && st.st_size >= 0 && st.st_blocks >= 0);
    sizes[i] = (uint64_t)st.st_size;
    m->allocated_bytes += (uint64_t)st.st_blocks * 512u;
#endif
  }
  uint64_t main_sz = sizes[0], wal_sz = sizes[1];
  sqlite3_int64 psize = sql_i64(path, "PRAGMA page_size");
  sqlite3_int64 fcnt = sql_i64(path, "PRAGMA freelist_count");
  m->freelist_bytes = (psize > 0 && fcnt > 0) ? (uint64_t)psize * (uint64_t)fcnt : 0u;
  m->net_live_bytes = (main_sz + wal_sz >= m->freelist_bytes)
                          ? (main_sz + wal_sz - m->freelist_bytes)
                          : 0u;
  sqlite3_int64 ev = sql_i64(path, "SELECT coalesce(sum(length(body)),0) FROM p0_script_evidence");
  sqlite3_int64 pc = 0;
  if (sql_i64(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_post_cas'") == 1) {
    pc = sql_i64(path, "SELECT coalesce(sum(length(key_id)+length(body)),0) FROM p0_script_post_cas");
  }
  m->payload_bytes = (ev >= 0 ? ev : 0) + (pc >= 0 ? pc : 0);
}

static void init_proc_p0(EdrBehaviorRecord *proc, int64_t t0, uint32_t pid,
                         uint64_t key, uint64_t birth, const char *eid) {
  edr_behavior_record_init(proc);
  proc->type = EDR_EVENT_PROCESS_CREATE;
  proc->priority = 1u;
  proc->pid = pid;
  proc->event_time_ns = t0;
  proc->process_start_key = key;
  proc->process_creation_filetime_100ns = birth;
  strcpy(proc->tenant_id, "tenant-s3");
  strcpy(proc->endpoint_id, "ep-s3");
  strcpy(proc->event_id, eid);
  strcpy(proc->process_name, "PowerShell.EXE");
  strcpy(proc->process_generation_source, "kernel_payload_live_telemetry");
  strcpy(proc->source_completeness, "COMPLETE");
  strcpy(proc->cmdline, "powershell.exe -NoP -W Hidden");
}

static void init_ps4104_rec(EdrBehaviorRecord *r, int64_t ts, uint32_t pid,
                            uint64_t key, uint64_t birth, const char *eid,
                            const char *preview) {
  edr_behavior_record_init(r);
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->priority = 0u;
  r->pid = pid;
  r->event_time_ns = ts;
  r->process_start_key = key;
  r->process_creation_filetime_100ns = birth;
  strcpy(r->tenant_id, "tenant-s3");
  strcpy(r->endpoint_id, "ep-s3");
  strcpy(r->event_id, eid);
  strcpy(r->process_generation_source, "process_tree_cache_verified");
  strcpy(r->source_completeness, "TRUNCATED");
  strcpy(r->source_truncated_fields, "script_snippet");
  snprintf(r->script_snippet, sizeof(r->script_snippet), "%s", preview);
}

static void record_post_original(EdrBehaviorRecord *post, uint64_t first_ns,
                                 const char *original, size_t len) {
  post->ps4104_ticket = edr_behavior_stage_ps4104(
      post->pid, post->process_start_key, post->process_creation_filetime_100ns,
      first_ns, (uint64_t)post->event_time_ns, original, len);
  assert(post->ps4104_ticket != 0u);
  edr_local_evidence_cache_record_behavior(post);
  edr_behavior_release_ps4104(post->ps4104_ticket);
  post->ps4104_ticket = 0u;
}

static int query_post_page(const EdrBehaviorRecord *owner, int64_t until_ns,
                           unsigned consumed, int64_t after_first_ns, uint64_t after_seq,
                           const char *snap_hash, cJSON **out_doc) {
  EdrOrdinaryHistoryPageQuery page = {0};
  page.scope.tenant_id = owner->tenant_id;
  page.scope.endpoint_id = owner->endpoint_id;
  page.scope.alert_id = "s3-alert";
  page.scope.source_event_id = owner->event_id;
  page.scope.kind = EDR_ORDINARY_HISTORY_COMMAND;
  page.scope.pid = owner->pid;
  page.scope.process_start_key = owner->process_start_key;
  page.scope.process_creation_filetime_100ns = owner->process_creation_filetime_100ns;
  page.scope.source_time_ns = page.scope.from_ns = owner->event_time_ns;
  page.scope.until_ns = until_ns;
  page.scope.max_bytes = EDR_ALERT_WINDOW_RESULT_LIMIT;
  page.scope.limit = 200u;
  page.scope.expires_unix_ms = until_ns / 1000000 + 60000;
  page.expires_unix_ms = until_ns / 1000000 + 300000;
  page.p0_script_post_v1 = 1;
  page.consumed = consumed;
  page.after_first_ns = after_first_ns;
  page.after_host_seq = after_seq;
  page.snapshot_sha256 = snap_hash ? snap_hash : "";
  page.previous_task_id = consumed ? "lcq-000000000000000000000000000000000000000000000000" : "";
  page.previous_result_sha256 = snap_hash ? snap_hash : "";

  char out[EDR_ALERT_WINDOW_RESULT_LIMIT + 1];
  int rc = edr_local_evidence_cache_query_ordinary_history_page_json(&page, out, sizeof(out));
  if (rc == 0 && out_doc) {
    *out_doc = cJSON_Parse(out);
    assert(*out_doc != NULL);
  }
  return rc;
}

static void verify_post_scripts_paginated(const EdrBehaviorRecord *owner, int64_t until_ns,
                                          size_t expected_count, const char *const *originals,
                                          const size_t *lengths) {
  size_t seen_idx = 0u, offset = 0u;
  unsigned consumed = 0u;
  int64_t after_ns = 0;
  uint64_t after_seq = 0u;
  char snap[65] = "";
  int more = 1;
  while (more) {
    cJSON *doc = NULL;
    int rc = query_post_page(owner, until_ns, consumed, after_ns, after_seq, snap, &doc);
    assert(rc == 0);
    const char *sh = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(doc, "snapshot_sha256"));
    assert(sh && strlen(sh) == 64u);
    if (!snap[0]) strcpy(snap, sh);
    assert(!strcmp(snap, sh));
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(doc, "rows");
    assert(cJSON_IsArray(rows) && cJSON_GetArraySize(rows) > 0);
    const cJSON *row = NULL;
    cJSON_ArrayForEach(row, rows) {
      assert(seen_idx < expected_count);
      const char *text = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "cmdline"));
      const char *seq_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "host_seq"));
      const char *ns_s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "first_ns"));
      assert(text && seq_s && ns_s);
      size_t chunk = strlen(text);
      assert(offset + chunk <= lengths[seen_idx]);
      assert(memcmp(originals[seen_idx] + offset, text, chunk) == 0);
      offset += chunk;
      consumed++;
      after_ns = (int64_t)strtoll(ns_s, NULL, 10);
      after_seq = (uint64_t)strtoull(seq_s, NULL, 10);
      if (offset == lengths[seen_idx]) {
        seen_idx++;
        offset = 0u;
      }
    }
    more = cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(doc, "output_truncated"));
    cJSON_Delete(doc);
  }
  assert(seen_idx == expected_count && offset == 0u);
}

/* 1. End-to-end 32 KiB 4104 XML -> behavior_from_slot preserves spaces in script_tail. */
static void test_4104_whitespace_end_to_end(void) {
  EdrPs4104Reassembler reasm;
  EdrEventSlot slot;
  EdrBehaviorRecord rec;
  edr_ps4104_reassembler_init(&reasm);

  size_t len = 32768u + 40u;
  char *script = malloc(len + 1u);
  assert(script);
  memcpy(script, "#START ", 7u);
  for (size_t i = 7u; i < 32768u; ++i) script[i] = (i % 6u == 0u) ? '\t' : ' ';
  const char *evil = "IEX (New-Object Net.WebClient)";
  memcpy(script + 32768u, evil, strlen(evil) + 1u);
  size_t slen = strlen(script);

  char raw_hash[65], expected_hash_kv[96];
  assert(edr_sha256_hex((const uint8_t *)script, slen, raw_hash) == 0);
  snprintf(expected_hash_kv, sizeof(expected_hash_kv), "script_hash=%s", raw_hash);

  size_t xml_cap = slen + 512u;
  char *xml = malloc(xml_cap);
  assert(xml);
  snprintf(xml, xml_cap,
      "<Event><System><Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
      "<EventID>4104</EventID><Execution ProcessID='555'/></System><EventData>"
      "<Data Name='MessageNumber'>1</Data><Data Name='MessageTotal'>1</Data>"
      "<Data Name='ScriptBlockId'>{12345678-1234-1234-1234-123456789012}</Data>"
      "<Data Name='ScriptBlockText'>%s</Data></EventData></Event>", script);

  assert(edr_ps4104_process_xml(&reasm, xml, 1000000ULL, 1000000ULL, &slot) == 1);
  edr_behavior_from_slot(&slot, &rec);
  assert(strstr(rec.script_snippet, expected_hash_kv) != NULL);
  assert(strstr(rec.script_snippet, "script_ws_padding=1") != NULL);
  assert(strstr(rec.script_snippet, "script_ws_pct=99") != NULL);
  const char *tail_kv = strstr(rec.script_snippet, "script_tail=");
  assert(tail_kv != NULL);
  assert(strstr(tail_kv, evil) != NULL); /* Spaces in tail are preserved verbatim! */

  free(xml);
  free(script);
  edr_ps4104_reassembler_shutdown(&reasm);
}

/* 2. 64 KiB 4104 post CAS (EDR_P0_POST_SCRIPT_CAS=1) vs inline, tamper, rollback, restore. */
static void test_post_script_cas_and_restore(void) {
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797200000000000000);
  char db_inline[256], db_cas[256];
  make_db_path(db_inline, sizeof(db_inline), "post-inline");
  make_db_path(db_cas, sizeof(db_cas), "post-cas");
  remove_db_files(db_inline);
  remove_db_files(db_cas);

  size_t len64k = EDR_PS4104_ORIGINAL_MAX;
  char *orig64k = malloc(len64k + 1u);
  assert(orig64k);
  memset(orig64k, 'A', len64k);
  memcpy(orig64k, "# REPEATED 64K PAYLOAD\n", 23u);
  memcpy(orig64k + len64k - 16u, "\nIEX $decoded64!", 16u);
  orig64k[len64k] = '\0';

  EdrBehaviorRecord *proc = calloc(1, sizeof(*proc));
  EdrBehaviorRecord *post = calloc(1, sizeof(*post));
  assert(proc && post);
  init_proc_p0(proc, t0, 777u, 9001u, UINT64_C(133000000000000777), "proc-cas-1");

  DbSizeMetrics m_inline, m_cas;
  for (int mode = 0; mode < 2; ++mode) {
    const char *path = mode ? db_cas : db_inline;
    s3_setenv("EDR_ORDINARY_HISTORY", "1");
    s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
    s3_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
    s3_setenv("EDR_P0_SCRIPT_CAS", "0");
    s3_setenv("EDR_P0_POST_SCRIPT_CAS", mode ? "1" : "0");
    edr_local_evidence_cache_test_set_now_unix_ns(t0);
    edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
    assert(edr_local_evidence_cache_open(path, 32u, 24u) == 0);
    assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);

    for (unsigned i = 0; i < 2; ++i) {
      char eid[32];
      snprintf(eid, sizeof(eid), "post-64k-%u", i);
      edr_local_evidence_cache_test_set_now_unix_ns(t0 + (int64_t)(i + 1u) * sec);
      init_ps4104_rec(post, t0 + (int64_t)(i + 1u) * sec, 777u, 9001u,
                      UINT64_C(133000000000000777), eid, "preview");
      record_post_original(post, (uint64_t)(t0 + (int64_t)(i + 1u) * sec - 100000),
                           orig64k, len64k);
    }
    edr_local_evidence_cache_close();

    assert(sql_i64(path, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 2);
    if (!mode) {
      assert(sql_i64(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_post_cas'") == 0);
      assert(sql_i64(path, "SELECT min(length(body)) FROM p0_script_evidence") > (sqlite3_int64)len64k);
      measure_db_metrics(path, &m_inline);
    } else {
      assert(sql_i64(path, "SELECT count(*) FROM sqlite_master WHERE name='p0_script_post_cas'") == 1);
      assert(sql_i64(path, "SELECT count(*) FROM p0_script_post_cas") == 1);
      assert(sql_i64(path, "SELECT count(*) FROM p0_script_evidence WHERE length(body)=80") == 2);
      measure_db_metrics(path, &m_cas);
    }
  }
  printf("Post-64K CAS (2 copies): inline net_live=%llu payload=%lld vs cas net_live=%llu payload=%lld (freelist inline=%llu cas=%llu)\n",
         (unsigned long long)m_inline.net_live_bytes, (long long)m_inline.payload_bytes,
         (unsigned long long)m_cas.net_live_bytes, (long long)m_cas.payload_bytes,
         (unsigned long long)m_inline.freelist_bytes, (unsigned long long)m_cas.freelist_bytes);
  assert(m_cas.payload_bytes < m_inline.payload_bytes);
  assert(m_cas.net_live_bytes < m_inline.net_live_bytes);

  /* Rollback preflight must block BOTH target_reads_cas=0 and target_reads_cas=1. */
  assert(edr_local_evidence_cache_script_rollback_preflight(db_cas, 0) == 1);
  assert(edr_local_evidence_cache_script_rollback_preflight(db_cas, 1) == 1);

  /* Reopen with EDR_P0_POST_SCRIPT_CAS=0 -> reader still decodes EDR:P0:41C:1 verbatim. */
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", "0");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 10 * sec);
  assert(edr_local_evidence_cache_open(db_cas, 32u, 24u) == 0);
  const char *origs[2] = {orig64k, orig64k};
  const size_t lens[2] = {len64k, len64k};
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 2u, origs, lens);
  edr_local_evidence_cache_close();

  /* Offline restore converts 64 KiB EDR:P0:41C:1 back to inline EDR:P0:4104:1 without stack overflow. */
  char err[256] = "";
  assert(edr_local_evidence_cache_test_p0_restore(db_cas, 32u, 20000u, err, sizeof(err)) == 0);
  assert(sql_i64(db_cas, "SELECT count(*) FROM p0_script_post_cas") == 0);
  assert(sql_i64(db_cas, "SELECT count(*) FROM p0_script_evidence WHERE length(body)>65536 AND conflict=0") == 2);
  assert(edr_local_evidence_cache_script_rollback_preflight(db_cas, 1) == 1);
  assert(edr_local_evidence_cache_open(db_cas, 32u, 24u) == 0);
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 2u, origs, lens);
  edr_local_evidence_cache_close();

  /* Adversarial: incompressible random 64 KiB + simultaneous EDR_P0_SCRIPT_CAS=1 + pool tamper/delete fail-closed. */
  char db_adv[256];
  make_db_path(db_adv, sizeof(db_adv), "post-adv");
  remove_db_files(db_adv);
  char *rand64k = malloc(len64k + 1u);
  assert(rand64k);
  uint32_t rng = 0x13579bdfu;
  for (size_t i = 0; i < len64k; ++i) {
    rng = rng * 1664525u + 1013904223u;
    rand64k[i] = (char)('!' + (rng >> 24) % 94u);
  }
  rand64k[len64k] = '\0';

  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  s3_setenv("EDR_P0_SCRIPT_CAS", "1");
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", "1");
  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db_adv, 32u, 24u) == 0);
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);

  /* Also record a type=40 preview trigger alert to confirm dual-pool coexistence. */
  EdrBehaviorRecord *trig = calloc(1, sizeof(*trig));
  assert(trig);
  init_ps4104_rec(trig, t0 + sec, 778u, 9002u, UINT64_C(133000000000000778), "trig-preview", "# ");
  trig->priority = 1u;
  memset(trig->script_snippet + 2u, 'Z', 1024u);
  trig->script_snippet[1026] = '\0';
  assert(edr_local_evidence_cache_record_alert_context(trig, NULL) == 0);
  free(trig);

  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 2 * sec);
  init_ps4104_rec(post, t0 + 2 * sec, 777u, 9001u,
                  UINT64_C(133000000000000777), "post-rand", "preview");
  record_post_original(post, (uint64_t)(t0 + sec + 500), rand64k, len64k);
  const char *rorigs[1] = {rand64k};
  const size_t rlens[1] = {len64k};
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 1u, rorigs, rlens);
  edr_local_evidence_cache_close();

  /* Save copy of pool body, tamper it, and verify fail-closed read. */
  sql_exec(db_adv, "CREATE TABLE saved_post_pool AS SELECT key_id,body FROM p0_script_post_cas;"
                   "UPDATE p0_script_post_cas SET body=zeroblob(length(body));");
  assert(edr_local_evidence_cache_open(db_adv, 32u, 24u) == 0);
  assert(query_post_page(proc, t0 + 60 * sec, 0u, 0, 0u, "", NULL) == EDR_PARENT_CONTEXT_ERROR_INTEGRITY);
  edr_local_evidence_cache_close();

  /* Delete pool row while 80-byte EDR:P0:41C:1 ref still exists: rollback preflight still blocks (1),
   * and reading fails closed; new generation with same body refuses to silently repair damaged pool. */
  sql_exec(db_adv, "DELETE FROM p0_script_post_cas;");
  assert(edr_local_evidence_cache_script_rollback_preflight(db_adv, 1) == 1);
  assert(edr_local_evidence_cache_open(db_adv, 32u, 24u) == 0);
  assert(query_post_page(proc, t0 + 60 * sec, 0u, 0, 0u, "", NULL) == EDR_PARENT_CONTEXT_ERROR_INTEGRITY);

  EdrBehaviorRecord *proc2 = calloc(1, sizeof(*proc2));
  assert(proc2);
  init_proc_p0(proc2, t0 + 5 * sec, 779u, 9003u, UINT64_C(133000000000000779), "proc-cas-2");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 5 * sec);
  assert(edr_local_evidence_cache_record_alert_context(proc2, NULL) == 0);
  init_ps4104_rec(post, t0 + 6 * sec, 779u, 9003u,
                  UINT64_C(133000000000000779), "post-rand-2", "preview");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 6 * sec);
  record_post_original(post, (uint64_t)(t0 + 5 * sec + 500), rand64k, len64k);
  assert(sql_i64(db_adv, "SELECT count(*) FROM p0_script_post_cas") == 0);
  assert(query_post_page(proc, t0 + 60 * sec, 0u, 0, 0u, "", NULL) == EDR_PARENT_CONTEXT_ERROR_INTEGRITY);
  edr_local_evidence_cache_close();

  free(proc2);
  free(rand64k);
  free(orig64k);
  free(proc);
  free(post);
  remove_db_files(db_inline);
  remove_db_files(db_cas);
  remove_db_files(db_adv);
  s3_unsetenv("EDR_P0_SCRIPT_CAS");
  s3_unsetenv("EDR_P0_POST_SCRIPT_CAS");
}

/* 3. Delayed-alert race: 4104 arrives before ProcessCreate P0 alert -> drained & paginated verbatim. */
static void test_delayed_alert_race(void) {
  const int64_t ms = INT64_C(1000000);
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797201000000000000);
  char db_race[256];
  make_db_path(db_race, sizeof(db_race), "delay-race");
  remove_db_files(db_race);

  size_t len40k = 40960u;
  char *orig40k = malloc(len40k + 1u);
  assert(orig40k);
  memset(orig40k, 'D', len40k);
  memcpy(orig40k, "# DELAYED 4104 PAYLOAD ", 23u);
  memcpy(orig40k + len40k - 14u, "# END_40K_RACE", 14u);
  orig40k[len40k] = '\0';

  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  s3_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  s3_setenv("EDR_P0_SCRIPT_CAS", "0");
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", "0");
  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db_race, 32u, 24u) == 0);

  /* Stage 4104 (T0 + 200ms, first_ns = T0 + 100ms) BEFORE ProcessCreate(T0) exists. */
  EdrBehaviorRecord *ps = calloc(1, sizeof(*ps));
  EdrBehaviorRecord *proc = calloc(1, sizeof(*proc));
  assert(ps && proc);
  init_ps4104_rec(ps, t0 + 200 * ms, 888u, 8001u, UINT64_C(133000000000000888),
                  "race-4104-1", "preview");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 200 * ms);
  record_post_original(ps, (uint64_t)(t0 + 100 * ms), orig40k, len40k);
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_candidates") == 0);

  /* Adversarial pre-trigger / same-instant (first_ns == T0) and wrong-generation staged too. */
  EdrBehaviorRecord *bad = calloc(1, sizeof(*bad));
  assert(bad);
  init_ps4104_rec(bad, t0 + 250 * ms, 888u, 8001u, UINT64_C(133000000000000888),
                  "race-same-instant", "preview");
  record_post_original(bad, (uint64_t)t0, "#pre", 4u);

  init_ps4104_rec(bad, t0 + 260 * ms, 888u, 8001u, UINT64_C(133000000000000999),
                  "race-wrong-birth", "preview");
  record_post_original(bad, (uint64_t)(t0 + 150 * ms), "#wrongbirth", 11u);

  /* Advance monotonic clock +500 ms (within 10s TTL) and admit ProcessCreate P0(T0). */
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1500);
  init_proc_p0(proc, t0, 888u, 8001u, UINT64_C(133000000000000888), "proc-race-1");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);

  /* Only race-4104-1 drained! Both pre-trigger and wrong-birth were rejected. */
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 1);
  assert(sql_i64(db_race, "SELECT count(*) FROM context_reference_projection WHERE artifact_id LIKE '%:post_context:%'") == 1);
  const char *origs[1] = {orig40k};
  const size_t lens[1] = {len40k};
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 1u, origs, lens);

  /* Replaying the exact same 4104 after drain produces ZERO duplicate fact_id or conflict. */
  record_post_original(ps, (uint64_t)(t0 + 100 * ms), orig40k, len40k);
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 1);
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_script_evidence WHERE conflict<>0") == 0);
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 1u, origs, lens);

  /* Expired TTL (> 10s monotonic): stage new generation, jump +11s, admit ProcessCreate -> NOT drained. */
  edr_local_evidence_cache_test_set_retention_monotonic_ms(2000);
  init_ps4104_rec(ps, t0 + 5 * sec, 889u, 8002u, UINT64_C(133000000000000889),
                  "race-expired", "preview");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 5 * sec);
  record_post_original(ps, (uint64_t)(t0 + 4 * sec + 500 * ms), "#expired", 8u);

  edr_local_evidence_cache_test_set_retention_monotonic_ms(13000); /* 11s > 10s TTL */
  init_proc_p0(proc, t0 + 4 * sec, 889u, 8002u, UINT64_C(133000000000000889), "proc-race-exp");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 1);

  /* close() must cleanse & wipe delay ring across reopen. */
  init_ps4104_rec(ps, t0 + 7 * sec, 890u, 8003u, UINT64_C(133000000000000890),
                  "race-closed", "preview");
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 7 * sec);
  record_post_original(ps, (uint64_t)(t0 + 6 * sec + 500 * ms), "#closed", 7u);
  edr_local_evidence_cache_close();

  assert(edr_local_evidence_cache_open(db_race, 32u, 24u) == 0);
  init_proc_p0(proc, t0 + 6 * sec, 890u, 8003u, UINT64_C(133000000000000890), "proc-race-closed");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);
  assert(sql_i64(db_race, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 1);
  edr_local_evidence_cache_close();

  free(bad);
  free(proc);
  free(ps);
  free(orig40k);
  remove_db_files(db_race);
}

/* A real read exhausts this minute's ordinary context allowance before the
 * matching process alert arrives. The script must not borrow or reset it. */
static void test_delayed_script_read_budget(int cas) {
  const int64_t sec = INT64_C(1000000000), t0 = INT64_C(1797201000000000000);
  const uint64_t birth = UINT64_C(133000000000000888);
  const char body[] = "# delayed original";
  char db[256];
  make_db_path(db, sizeof(db), "delay-budget");
  remove_db_files(db);
  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  s3_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  s3_setenv("EDR_EVIDENCE_CACHE_WRITE_BUDGET_PER_MIN", "2");
  s3_setenv("EDR_EVIDENCE_CACHE_ORDINARY_CONTEXT_WRITE_BUDGET_PER_MIN", "1");
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", cas ? "1" : "0");
  s3_setenv("EDR_EVIDENCE_OWNER_RANGES", cas ? "1" : "0");
#ifdef EDR_HAVE_SQLCIPHER
  s3_setenv("EDR_ORDINARY_HISTORY_ENGINE", cas ? "dual" : "sqlite");
#endif
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + sec);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db, 32u, 24u) == 0);
  EdrBehaviorRecord *proc = calloc(1, sizeof(*proc)), *ps = calloc(1, sizeof(*ps));
  EdrBehaviorRecord *read_event = calloc(1, sizeof(*read_event));
  assert(proc && ps && read_event);
  init_proc_p0(proc, t0 - sec, 889u, 8002u, birth + 1, "read-owner");
  assert(!edr_local_evidence_cache_record_alert_context(proc, NULL));
  *read_event = *proc;
  read_event->type = EDR_EVENT_FILE_READ;
  read_event->event_time_ns = t0;
  strcpy(read_event->event_id, "read-1");
  strcpy(read_event->process_name, "reader.exe");
  read_event->cmdline[0] = 0;
  strcpy(read_event->file_path, "C:/Synthetic/one.txt");
  assert(!edr_local_evidence_cache_is_candidate(read_event));
  edr_local_evidence_cache_record_behavior(read_event);
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.write_budget_ordinary_context_limit == 1 && st.write_budget_ordinary_context_used == 1);

  init_ps4104_rec(ps, t0 + 1, 888u, 8001u, birth, "before", "preview");
  record_post_original(ps, t0 - 1, "#pre", 4);
  init_ps4104_rec(ps, t0 + 2, 888u, 8001u, birth, "equal", "preview");
  record_post_original(ps, t0, "#same", 5);
  init_ps4104_rec(ps, t0 + 3, 888u, 8001u, birth + 1, "other", "preview");
  record_post_original(ps, t0 + 1, "#other", 6);
  init_ps4104_rec(ps, t0 + 4, 888u, 8001u, birth, "delayed", "preview");
  record_post_original(ps, t0 + 1, body, sizeof(body) - 1);
  init_proc_p0(proc, t0, 888u, 8001u, birth, "delayed-owner");
  assert(!edr_local_evidence_cache_record_alert_context(proc, NULL));
  edr_local_evidence_cache_get_status(&st);
  assert(st.write_budget_ordinary_context_used == 1 && !st.write_budget_ordinary_context_dropped);
  assert(sql_i64(db, "SELECT count(*) FROM p0_script_evidence WHERE conflict=0") == 1);
  record_post_original(ps, t0 + 1, body, sizeof(body) - 1);
  read_event->event_time_ns = t0 + 5;
  strcpy(read_event->event_id, "read-2");
  strcpy(read_event->file_path, "C:/Synthetic/two.txt");
  edr_local_evidence_cache_record_behavior(read_event);
  edr_local_evidence_cache_get_status(&st);
  assert(st.write_budget_ordinary_context_used == 1 && st.write_budget_ordinary_context_dropped == 1);
  edr_local_evidence_cache_close();

  assert(sql_i64(db, "SELECT sum(count) FROM coverage_gaps "
                    "WHERE reason='policy_write_budget' AND pid=889") == 1);
  assert(sql_i64(db, "SELECT count(*) FROM p0_script_evidence") == 1);
  assert(sql_i64(db, "SELECT count(*) FROM context_reference_projection r "
                    "JOIN p0_script_evidence e USING(candidate_id,fact_id) "
                    "JOIN p0_candidates c USING(candidate_id) WHERE c.pid=888 AND e.conflict=0") == 1);
  assert(sql_i64(db, "PRAGMA user_version") == (cas ? 6 : 1));
  if (cas) assert(sql_i64(db, "SELECT count(*) FROM p0_script_post_cas") == 1);
  assert(!edr_local_evidence_cache_open(db, 32u, 24u));
  const char *originals[] = {body};
  const size_t lengths[] = {sizeof(body) - 1};
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 1u, originals, lengths);
  edr_local_evidence_cache_close();
  free(proc);
  free(ps);
  free(read_event);
  remove_db_files(db);
}

typedef struct {
  int count;
  EdrP0ScriptFloodAlert last;
} S3FloodCapture;

static void s3_flood_cb(const EdrP0ScriptFloodAlert *alert, void *user) {
  S3FloodCapture *cap = (S3FloodCapture *)user;
  if (!cap || !alert) return;
  cap->count++;
  cap->last = *alert;
}

static void test_p0_script_budget_flood_observability(void) {
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797202000000000000);
  const uint64_t birth_a = UINT64_C(133000000000000910);
  const uint64_t birth_b = UINT64_C(133000000000000911);
  char db[256];
  make_db_path(db, sizeof(db), "flood-obs");
  remove_db_files(db);

  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  s3_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  s3_setenv("EDR_P0_SCRIPT_CAS", "0");
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", "0");
  s3_unsetenv("EDR_TEST_P0_SCRIPT_CAS_BYTES");
  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db, 32u, 24u) == 0);

  S3FloodCapture cap = {0};
  edr_local_evidence_cache_set_script_flood_callback(s3_flood_cb, &cap);

  EdrBehaviorRecord *proc = calloc(1, sizeof(*proc));
  EdrBehaviorRecord *ps = calloc(1, sizeof(*ps));
  assert(proc && ps);
  init_proc_p0(proc, t0, 910u, 9101u, birth_a, "proc-flood-a");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);

  s3_setenv("EDR_TEST_P0_SCRIPT_CAS_BYTES", "1");
  EdrEvidenceCacheStatus st0, st1, st2;
  edr_local_evidence_cache_get_status(&st0);

  edr_local_evidence_cache_test_set_now_unix_ns(t0 + sec);
  init_ps4104_rec(ps, t0 + sec, 910u, 9101u, birth_a, "flood-a-1", "preview");
  record_post_original(ps, (uint64_t)(t0 + sec - 1000), "# flood payload 1", 17u);
  edr_local_evidence_cache_get_status(&st1);
  assert(st1.db_budget_dropped == st0.db_budget_dropped + 1u);
  assert(st1.p0_script_budget_dropped == st0.p0_script_budget_dropped + 1u);
  assert(cap.count == 1);
  assert(cap.last.pid == 910u && cap.last.process_start_key == 9101u);
  assert(cap.last.process_creation_filetime_100ns == birth_a);
  assert(strcmp(cap.last.source_event_id, "flood-a-1") == 0);
  assert(cap.last.budget_bytes == 1u && cap.last.dropped_count == 1u);

  /* Second drop in same generation increments counters and coverage gap, NOT callback. */
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 2 * sec);
  init_ps4104_rec(ps, t0 + 2 * sec, 910u, 9101u, birth_a, "flood-a-2", "preview");
  record_post_original(ps, (uint64_t)(t0 + 2 * sec - 1000), "# flood payload 2", 17u);
  edr_local_evidence_cache_get_status(&st2);
  assert(st2.db_budget_dropped == st0.db_budget_dropped + 2u);
  assert(st2.p0_script_budget_dropped == st0.p0_script_budget_dropped + 2u);
  assert(cap.count == 1);

  /* Signed alert-window coverage_gaps surfaces the cache_capacity/policy_write_budget gap. */
  EdrAlertWindowQuery wq = {0};
  wq.tenant_id = proc->tenant_id;
  wq.endpoint_id = proc->endpoint_id;
  wq.alert_id = "flood-alert-1";
  wq.source_event_id = proc->event_id;
  wq.kind = "network";
  wq.pid = proc->pid;
  wq.process_start_key = proc->process_start_key;
  wq.process_creation_filetime_100ns = proc->process_creation_filetime_100ns;
  wq.source_time_ns = proc->event_time_ns;
  wq.from_ns = proc->event_time_ns;
  wq.until_ns = t0 + 60 * sec;
  wq.limit = 50u;
  wq.max_bytes = EDR_ALERT_WINDOW_RESULT_LIMIT;
  wq.expires_unix_ms = (t0 + 600 * sec) / 1000000;
  wq.include_coverage_gaps = 1;
  char wout[EDR_ALERT_WINDOW_RESULT_LIMIT + 1];
  assert(edr_local_evidence_cache_query_alert_window_json(&wq, wout, sizeof(wout)) == 0);
  cJSON *wdoc = cJSON_Parse(wout);
  assert(wdoc != NULL);
  const cJSON *gaps = cJSON_GetObjectItemCaseSensitive(wdoc, "coverage_gaps");
  assert(cJSON_IsArray(gaps) && cJSON_GetArraySize(gaps) == 1);
  const cJSON *gap0 = cJSON_GetArrayItem(gaps, 0);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(gap0, "source")), "cache_capacity"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(gap0, "reason")), "policy_write_budget"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(gap0, "scope")), "process_generation"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(gap0, "count")), "2"));
  cJSON_Delete(wdoc);

  /* Distinct generation with same PID gets its own single flood notification. */
  init_proc_p0(proc, t0 + 3 * sec, 910u, 9101u, birth_b, "proc-flood-b");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 4 * sec);
  init_ps4104_rec(ps, t0 + 4 * sec, 910u, 9101u, birth_b, "flood-b-1", "preview");
  record_post_original(ps, (uint64_t)(t0 + 4 * sec - 1000), "# flood payload b", 17u);
  assert(cap.count == 2);
  assert(cap.last.process_creation_filetime_100ns == birth_b);
  assert(strcmp(cap.last.source_event_id, "flood-b-1") == 0);

  char status_json[16384];
  edr_local_evidence_cache_status_json(status_json, sizeof(status_json));
  assert(strstr(status_json, "\"p0_script_budget_dropped\":3") != NULL);

  edr_local_evidence_cache_set_script_flood_callback(NULL, NULL);
  edr_local_evidence_cache_close();
  assert(sql_i64(db, "SELECT COALESCE(SUM(count),0) FROM coverage_gaps "
                     "WHERE source='cache_capacity' AND reason='policy_write_budget' "
                     "AND policy_version='p0_script_generation_budget_v1'") == 3);
  free(proc);
  free(ps);
  remove_db_files(db);
  s3_unsetenv("EDR_TEST_P0_SCRIPT_CAS_BYTES");
}

typedef struct {
  int count;
  EdrTelemetryFloodAlert last;
  EdrTelemetryFloodAlert items[16];
} S3TelemetryFloodCapture;

static void s3_proc_flood_cb(const EdrTelemetryFloodAlert *alert, void *user) {
  S3TelemetryFloodCapture *cap = (S3TelemetryFloodCapture *)user;
  if (!cap || !alert) return;
  if (cap->count < 16) cap->items[cap->count] = *alert;
  cap->count++;
  cap->last = *alert;
}

static void init_ordinary_file_rec(EdrBehaviorRecord *r, int64_t ts_ns, uint32_t pid,
                                   uint64_t start_key, uint64_t birth,
                                   const char *eid, const char *path) {
  memset(r, 0, sizeof(*r));
  r->type = EDR_EVENT_FILE_WRITE;
  r->priority = 2u;
  r->event_time_ns = ts_ns;
  r->pid = pid;
  r->ppid = 100u;
  r->process_start_key = start_key;
  r->process_creation_filetime_100ns = birth;
  snprintf(r->tenant_id, sizeof(r->tenant_id), "tenant-s3");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "endpoint-s3");
  snprintf(r->event_id, sizeof(r->event_id), "%s", eid);
  snprintf(r->process_name, sizeof(r->process_name), "noisy.exe");
  snprintf(r->exe_path, sizeof(r->exe_path), "C:\\Temp\\noisy.exe");
  snprintf(r->file_path, sizeof(r->file_path), "%s", path);
}

static void test_process_flood_limiter_and_generation_elevation(void) {
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797203000000000000);
  const uint64_t birth_a = UINT64_C(133000000000000920);
  const uint64_t birth_b = UINT64_C(133000000000000921);
  char db[256];
  make_db_path(db, sizeof(db), "proc-flood");
  remove_db_files(db);

  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S", "60");
  s3_setenv("EDR_TEST_PROCESS_FLOOD_PER_MIN", "3");
  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db, 32u, 24u) == 0);

  S3TelemetryFloodCapture cap = {0};
  edr_local_evidence_cache_set_process_flood_callback(s3_proc_flood_cb, &cap);

  EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
  assert(rec != NULL);

  EdrEvidenceCacheStatus st0, st1;
  edr_local_evidence_cache_get_status(&st0);

  /* First 3 ordinary events for generation A pass through; 4th & 5th are throttled. */
  for (int i = 0; i < 5; i++) {
    char eid[32], fpath[64];
    snprintf(eid, sizeof(eid), "pf-a-%d", i);
    snprintf(fpath, sizeof(fpath), "C:\\Temp\\noise_%d.log", i);
    edr_local_evidence_cache_test_set_now_unix_ns(t0 + (int64_t)i * 1000000LL);
    init_ordinary_file_rec(rec, t0 + (int64_t)i * 1000000LL, 920u, 9201u, birth_a, eid, fpath);
    edr_local_evidence_cache_record_behavior(rec);
  }
  edr_local_evidence_cache_get_status(&st1);
  assert(st1.process_flood_dropped == st0.process_flood_dropped + 2u);
  assert(cap.count == 1);
  assert(cap.last.pid == 920u && cap.last.process_start_key == 9201u);
  assert(cap.last.process_creation_filetime_100ns == birth_a);
  assert(cap.last.threshold_per_min == 3u && cap.last.dropped_count == 1u);
  assert(strcmp(cap.last.source_event_id, "pf-a-3") == 0);

  char status_json[16384];
  edr_local_evidence_cache_status_json(status_json, sizeof(status_json));
  assert(strstr(status_json, "\"process_flood_dropped\":2") != NULL);

  /* Distinct generation with same PID stays unthrottled and triggers no extra flood alert. */
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + sec);
  init_ordinary_file_rec(rec, t0 + sec, 920u, 9202u, birth_b, "pf-b-0", "C:\\Temp\\clean_b.log");
  edr_local_evidence_cache_record_behavior(rec);
  edr_local_evidence_cache_get_status(&st1);
  assert(st1.process_flood_dropped == st0.process_flood_dropped + 2u);
  assert(cap.count == 1);

  /* Elevating generation A exempts its subsequent ordinary events from flood throttling. */
  edr_local_evidence_cache_elevate_generation(920u, 9201u, birth_a, t0 + 2 * sec);
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 2 * sec);
  init_ordinary_file_rec(rec, t0 + 2 * sec, 920u, 9201u, birth_a, "pf-a-elev", "C:\\Temp\\elevated.log");
  edr_local_evidence_cache_record_behavior(rec);
  edr_local_evidence_cache_get_status(&st1);
  assert(st1.process_flood_dropped == st0.process_flood_dropped + 2u);

  edr_local_evidence_cache_set_process_flood_callback(NULL, NULL);
  edr_local_evidence_cache_close();
  assert(sql_i64(db, "SELECT COALESCE(SUM(count),0) FROM coverage_gaps "
                     "WHERE source='cache_capacity' AND reason='policy_write_budget' "
                     "AND policy_version='process_flood_limiter_v1'") == 2);
  free(rec);
  remove_db_files(db);
  s3_unsetenv("EDR_TEST_PROCESS_FLOOD_PER_MIN");
}

static void test_flood_rollover_settingbackup_and_storage_options(void) {
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797204000000000000);
  char db[256];
  make_db_path(db, sizeof(db), "flood-sb-opts");
  remove_db_files(db);

  s3_unsetenv("EDR_ORDINARY_HISTORY");
  s3_unsetenv("EDR_ORDINARY_HISTORY_ENGINE");
  s3_unsetenv("EDR_EVIDENCE_OWNER_RANGES");
  s3_unsetenv("EDR_EVIDENCE_FIELD_ENCRYPT");
  s3_unsetenv("EDR_P0_POST_SCRIPT_CAS");
  s3_setenv("EDR_TEST_PROCESS_FLOOD_PER_MIN", "3");

  /* Apply [offline] storage options via config contract without env vars. */
  EdrOfflineStorageOptions opts = EDR_OFFLINE_STORAGE_OPTIONS_DEFAULT;
  opts.ordinary_history = true;
  opts.ordinary_history_configured = true;
  snprintf(opts.ordinary_history_engine, sizeof(opts.ordinary_history_engine), "sqlite");
  opts.ordinary_history_engine_configured = true;
  opts.evidence_owner_ranges = true;
  opts.evidence_owner_ranges_configured = true;
  opts.p0_post_script_cas = true;
  opts.p0_post_script_cas_configured = true;
  edr_local_evidence_cache_apply_storage_options(&opts);

  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db, 32u, 24u) == 0);
  assert(sql_i64(db, "PRAGMA user_version") == 6);
  assert(sql_i64(db, "SELECT count(*) FROM sqlite_master WHERE type='table' "
                     "AND name='compact_context_owner_ranges'") == 1);
  assert(edr_local_evidence_cache_script_rollback_preflight_with_options(db, 1, &opts) == 1);

  S3TelemetryFloodCapture cap = {0};
  edr_local_evidence_cache_set_process_flood_callback(s3_proc_flood_cb, &cap);
  EdrBehaviorRecord *rec = calloc(1, sizeof(*rec));
  assert(rec != NULL);

  /* 1. Legitimate dllhost.exe SettingBackup writes stay noise: no p0_candidates, no flood alert. */
  for (int i = 0; i < 8; ++i) {
    char eid[32], fpath[160];
    snprintf(eid, sizeof(eid), "sb-%d", i);
    snprintf(fpath, sizeof(fpath),
             "C:\\Users\\alice\\AppData\\Local\\Microsoft\\Windows\\SettingBackup\\item_%d.dat", i);
    edr_local_evidence_cache_test_set_now_unix_ns(t0 + (int64_t)i * 1000000LL);
    init_ordinary_file_rec(rec, t0 + (int64_t)i * 1000000LL, 930u, 9301u,
                           UINT64_C(133000000000000930), eid, fpath);
    snprintf(rec->process_name, sizeof(rec->process_name), "dllhost.exe");
    snprintf(rec->exe_path, sizeof(rec->exe_path), "C:\\Windows\\System32\\dllhost.exe");
    edr_local_evidence_cache_record_behavior(rec);
  }
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  assert(st.p0_candidates_written == 0u);
  assert(st.artifacts_written == 0u);
  assert(st.process_flood_dropped == 0u);
  assert(cap.count == 0);

  /* 2. Two distinct non-noise processes flooding + minute rollover summary alert. */
  for (int i = 0; i < 6; ++i) {
    char eid[32], fpath[64];
    snprintf(eid, sizeof(eid), "f1-%d", i);
    snprintf(fpath, sizeof(fpath), "C:\\Temp\\f1_%d.txt", i);
    edr_local_evidence_cache_test_set_now_unix_ns(t0 + 10000000LL + (int64_t)i * 1000000LL);
    init_ordinary_file_rec(rec, t0 + 10000000LL + (int64_t)i * 1000000LL, 931u, 9311u,
                           UINT64_C(133000000000000931), eid, fpath);
    edr_local_evidence_cache_record_behavior(rec);
  }
  for (int i = 0; i < 5; ++i) {
    char eid[32], fpath[64];
    snprintf(eid, sizeof(eid), "f2-%d", i);
    snprintf(fpath, sizeof(fpath), "C:\\Temp\\f2_%d.txt", i);
    edr_local_evidence_cache_test_set_now_unix_ns(t0 + 20000000LL + (int64_t)i * 1000000LL);
    init_ordinary_file_rec(rec, t0 + 20000000LL + (int64_t)i * 1000000LL, 932u, 9321u,
                           UINT64_C(133000000000000932), eid, fpath);
    edr_local_evidence_cache_record_behavior(rec);
  }
  assert(cap.count == 2);
  assert(cap.items[0].pid == 931u && cap.items[0].dropped_count == 1u);
  assert(cap.items[1].pid == 932u && cap.items[1].dropped_count == 1u);

  /* Advance to next minute for pid 931 -> flushes rollover summary with dropped_count=3. */
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + 65 * sec);
  init_ordinary_file_rec(rec, t0 + 65 * sec, 931u, 9311u,
                         UINT64_C(133000000000000931), "f1-nextmin", "C:\\Temp\\f1_next.txt");
  edr_local_evidence_cache_record_behavior(rec);
  assert(cap.count == 3);
  assert(cap.items[2].pid == 931u && cap.items[2].dropped_count == 3u);
  assert(strcmp(cap.items[2].source_event_id, "f1-5") == 0);

  edr_local_evidence_cache_set_process_flood_callback(NULL, NULL);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_apply_storage_options(NULL);
  free(rec);
  remove_db_files(db);
  s3_unsetenv("EDR_TEST_PROCESS_FLOOD_PER_MIN");
}

static void test_p0_script_unqualified_noise_isolated_on_readback(void) {
  const int64_t sec = INT64_C(1000000000);
  const int64_t t0 = INT64_C(1797205000000000000);
  char db[256];
  make_db_path(db, sizeof(db), "script-noise-filter");
  remove_db_files(db);

  s3_setenv("EDR_ORDINARY_HISTORY", "1");
  s3_setenv("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  s3_setenv("EDR_P0_SCRIPT_CAS", "1");
  s3_setenv("EDR_P0_POST_SCRIPT_CAS", "1");
  edr_local_evidence_cache_test_set_now_unix_ns(t0);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(1000);
  assert(edr_local_evidence_cache_open(db, 32u, 24u) == 0);

  EdrBehaviorRecord *proc = calloc(1, sizeof(*proc));
  EdrBehaviorRecord *post = calloc(1, sizeof(*post));
  assert(proc && post);
  init_proc_p0(proc, t0, 950u, 9501u, UINT64_C(133000000000000950), "proc-noise-owner");
  assert(edr_local_evidence_cache_record_alert_context(proc, NULL) == 0);

  /* 1. Unqualified process_tree_snapshot type=40 (e.g. windows_isolate_host.ps1 callback). */
  edr_local_evidence_cache_test_set_now_unix_ns(t0 + sec);
  init_ps4104_rec(post, t0 + sec, 950u, 9501u,
                  UINT64_C(133000000000000950), "noise-snapshot-1", "snap");
  snprintf(post->process_generation_source, sizeof(post->process_generation_source),
           "process_tree_snapshot");
  edr_local_evidence_cache_record_behavior(post);

  /* 2. Verified type=40 without a ps4104_ticket inside type=1 powershell window. */
  init_ps4104_rec(post, t0 + 2 * sec, 950u, 9501u,
                  UINT64_C(133000000000000950), "noise-noticket-2", "preview");
  edr_local_evidence_cache_record_behavior(post);

  /* 3. Valid staged 4104 block succeeds and reads back cleanly with zero integrity errors. */
  const char *orig_text = "Write-Output 'legit-p0-script-body'";
  init_ps4104_rec(post, t0 + 3 * sec, 950u, 9501u,
                  UINT64_C(133000000000000950), "valid-post-3", orig_text);
  record_post_original(post, (uint64_t)(t0 + 2 * sec + 500), orig_text, strlen(orig_text));

  assert(sql_i64(db, "SELECT count(*) FROM context_facts WHERE json_extract(manifest_template_json,'$.type')=40") == 1);
  const char *origs[1] = {orig_text};
  const size_t lens[1] = {strlen(orig_text)};
  verify_post_scripts_paginated(proc, t0 + 60 * sec, 1u, origs, lens);

  edr_local_evidence_cache_close();
  free(proc);
  free(post);
  remove_db_files(db);
  s3_unsetenv("EDR_ORDINARY_HISTORY");
  s3_unsetenv("EDR_EVIDENCE_FIELD_ENCRYPT");
  s3_unsetenv("EDR_P0_SCRIPT_CAS");
  s3_unsetenv("EDR_P0_POST_SCRIPT_CAS");
}

int main(void) {
  test_4104_whitespace_end_to_end();
  test_post_script_cas_and_restore();
  test_delayed_alert_race();
  test_delayed_script_read_budget(0);
  test_delayed_script_read_budget(1);
  test_p0_script_budget_flood_observability();
  test_process_flood_limiter_and_generation_elevation();
  test_flood_rollover_settingbackup_and_storage_options();
  test_p0_script_unqualified_noise_isolated_on_readback();
  puts("p0_script_stage3 ok");
  return 0;
}
