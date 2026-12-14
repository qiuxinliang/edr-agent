#ifdef EDR_TEST_HISTORY_SEGMENTS
#include <sys/resource.h>

extern void edr_test_preview_stats(uint64_t *rows, uint64_t *plain, uint64_t *encoded,
                                   uint64_t *packed, uint64_t *reads, uint64_t *expanded);

/* Observe the real writer connection without committing the batch being
 * tested. A repeated delivery is not a new occurrence or a coalesced run. */
static int64_t replay_rows(const char *id, int expected) {
  sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
  sqlite3_stmt *s = NULL;
  assert(db && !sqlite3_prepare_v2(db, "SELECT count(*),count(DISTINCT host_seq),"
      "max(host_seq),sum(coalesce_count) FROM ordinary_events WHERE source_event_id=?1",
      -1, &s, NULL));
  assert(!sqlite3_bind_text(s, 1, id, -1, SQLITE_STATIC) && sqlite3_step(s) == SQLITE_ROW);
  int count = sqlite3_column_int(s, 0);
  int64_t seq = sqlite3_column_int64(s, 2);
  if (count != expected)
    fprintf(stderr, "4104 fixture %s expected=%d rows=%d last_seq=%lld\n", id, expected, count, (long long)seq);
  assert(count == expected && sqlite3_column_int(s, 1) == expected && sqlite3_column_int(s, 3) == expected);
  assert(sqlite3_step(s) == SQLITE_DONE && !sqlite3_finalize(s));
  return seq;
}

static void replay_keep_pair(EdrBehaviorRecord *a, EdrBehaviorRecord *b, const char *id) {
  strcpy(a->event_id, id);
  strcpy(b->event_id, id);
  edr_local_evidence_cache_record_behavior(a);
  edr_local_evidence_cache_record_behavior(b);
  assert(replay_rows(id, 2) > 0);
}

static void history_trial_replay_boundaries(void) {
  const char *path = "history-replay.db";
  const char *xml = "<Event><System><EventID>4104</EventID><Execution ProcessID='42'/></System>"
      "<EventData><Data Name='ScriptBlockId'>synthetic-repeat</Data>"
      "<Data Name='ScriptBlockText'>Write-Output 'fixture'</Data></EventData></Event>";
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(getenv("EDR_TEST_HISTORY_REPLAY") &&
         (!strcmp(getenv("EDR_TEST_HISTORY_REPLAY"), "1") || !strcmp(getenv("EDR_TEST_HISTORY_REPLAY"), "sparse")));
  assert(!history_v2_exists(path) && !edr_local_evidence_cache_open(path, 16, 24));
  EdrBehaviorRecord *base = calloc(3, sizeof(*base));
  assert(base);
  EdrBehaviorRecord *a = base + 1, *b = base + 2;
  EdrPs4104Reassembler reasm;
  edr_ps4104_reassembler_init(&reasm);
  reasm.resolve_generation = history_ps_generation;
  for (unsigned i = 0; i < 2; ++i) {
    EdrEventSlot slot;
    EdrBehaviorRecord *r = base + i;
    assert(edr_ps4104_process_xml(&reasm, xml, HISTORY_PS_TIME, 1000 + i, &slot) == 1);
    edr_behavior_from_slot(&slot, r);
    assert(r->type == EDR_EVENT_SCRIPT_POWERSHELL && r->event_id[0] && r->pid == 42 &&
           r->process_start_key == UINT64_MAX && r->process_creation_filetime_100ns == HISTORY_BIRTH &&
           !strcmp(r->process_generation_source, "process_tree_cache_verified"));
    strcpy(r->tenant_id, "t");
    strcpy(r->endpoint_id, "ep");
    edr_local_evidence_cache_record_behavior(r);
  }
  edr_ps4104_reassembler_shutdown(&reasm);
  assert(strcmp(base->event_id, a->event_id) && !strcmp(base->script_snippet, a->script_snippet));
  assert(replay_rows(base->event_id, 1) == 1 && replay_rows(a->event_id, 1) == 2);
  fprintf(stderr, "4104 XML decodes=2 distinct_ids=2 completeness=%s priority=%u revision=%u required=%d\n",
          *base->source_completeness ? base->source_completeness : "(empty)",
          base->priority, base->evidence_revision, !!base->required_evidence_fields);

  /* The declared completeness below belongs only to the controlled copy. */
  assert(!base->source_truncated_fields[0] && !base->evidence_revision && !base->required_evidence_fields &&
         base->priority && !edr_local_evidence_cache_is_candidate(base));
  strcpy(base->source_completeness, "COMPLETE");
  strcpy(base->event_id, "exact");
  edr_local_evidence_cache_record_behavior(base);
  edr_local_evidence_cache_record_behavior(base);
  assert(replay_rows("exact", 1) == 3);

  *a = *base;
  memset(a->script_snippet, 'x', 2049);
  a->script_snippet[2049] = 0;
  *b = *a;
  b->script_snippet[2048] = 'y';
  replay_keep_pair(a, b, "tail-byte");
  assert(replay_rows("tail-byte", 2) == 5);
  *a = *b = *base; ++b->event_time_ns;
  replay_keep_pair(a, b, "time");
  *a = *b = *base;
  strcpy(a->powershell_script_block, "aux");
  strcpy(b->wmi_filter, "aux");
  replay_keep_pair(a, b, "different-offset");
  *a = *base;
  *b = *base; --b->process_start_key;
  replay_keep_pair(a, b, "start");
  *b = *base; ++b->process_creation_filetime_100ns;
  replay_keep_pair(a, b, "birth");
  *b = *base; strcpy(b->endpoint_id, "other");
  replay_keep_pair(a, b, "endpoint");
  *b = *base; strcpy(b->process_generation_source, "ps4104_unverified");
  replay_keep_pair(a, b, "changed-source");
  replay_keep_pair(b, b, "unverified");
  *b = *base; b->source_completeness[0] = 0;
  replay_keep_pair(b, b, "undeclared");
  *b = *base; b->evidence_revision = 1;
  replay_keep_pair(b, b, "revision");
  *b = *base; b->required_evidence_fields = EDR_EVIDENCE_SCRIPT;
  replay_keep_pair(b, b, "required");
  *b = *base; edr_behavior_mark_source_truncated(b, "source.script_snippet");
  replay_keep_pair(b, b, "truncated");
  *b = *base; b->process_start_key = 0;
  replay_keep_pair(b, b, "no-start");
  *b = *base; b->process_creation_filetime_100ns = 0;
  replay_keep_pair(b, b, "no-birth");

  strcpy(base->event_id, "interrupted");
  *a = *base;
  a->type = EDR_EVENT_AUTH_LOGOUT;
  strcpy(a->event_id, "not-selected");
  edr_local_evidence_cache_record_behavior(base);
  edr_local_evidence_cache_record_behavior(a);
  edr_local_evidence_cache_record_behavior(base);
  assert(!replay_rows("not-selected", 0) && replay_rows("interrupted", 2) > 0);

  strcpy(base->event_id, "commit");
  edr_local_evidence_cache_record_behavior(base);
  char answer[1024];
  assert(!edr_local_evidence_cache_query_ordinary_history_json("t", "ep", 42, UINT64_MAX,
      HISTORY_BIRTH, HISTORY_PS_TIME + 2, HISTORY_PS_TIME + 3, 1, answer, sizeof(answer)));
  sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
  assert(db && sqlite3_get_autocommit(db));
  edr_local_evidence_cache_record_behavior(base);
  assert(replay_rows("commit", 2) > 0);
  strcpy(base->event_id, "restart");
  edr_local_evidence_cache_record_behavior(base);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(path, 16, 24));
  edr_local_evidence_cache_record_behavior(base);
  assert(replay_rows("restart", 2) > 0 && replay_rows("exact", 1) == 3);

  db = edr_local_evidence_cache_test_ordinary_connection();
  assert(db && !sqlite3_exec(db, "CREATE TEMP TRIGGER reject_first BEFORE INSERT ON ordinary_events "
      "BEGIN SELECT RAISE(ABORT,'synthetic'); END", NULL, NULL, NULL));
  strcpy(base->event_id, "retry");
  edr_local_evidence_cache_record_behavior(base);
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(strstr(status.last_error, "ordinary history insert failed") && !replay_rows("retry", 0));
  assert(!sqlite3_exec(db, "DROP TRIGGER reject_first", NULL, NULL, NULL));
  edr_local_evidence_cache_record_behavior(base);
  assert(replay_rows("retry", 1) > 0);
  *b = *base; b->cert_revoked_ancestor = 1;
  replay_keep_pair(b, b, "high-signal");
  *b = *base; b->priority = 0;
  replay_keep_pair(b, b, "priority-zero");
  *b = *base; strcpy(b->script_snippet, "ransom_counter=1");
  replay_keep_pair(b, b, "signal-text");
  *b = *base; strcpy(b->detection_context, "{");
  replay_keep_pair(b, b, "bad-context");
  *b = *base; strcpy(b->detection_context, "{\"severity\":\"P0\"}");
  assert(edr_local_evidence_cache_is_candidate(b));
  replay_keep_pair(b, b, "candidate");
  free(base);
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  puts("4104 controlled COMPLETE replay: exact=1 decoded=2 interrupted=2 commit=2 restart=2 retry=1");
}

static void replay_chain_step(char hash[65], int64_t epoch, unsigned seq, const char *id) {
  char preimage[320];
  int len = snprintf(preimage, sizeof(preimage), "%s:%lld:%u:%s", hash, (long long)epoch, seq, id);
  assert(len > 0 && (size_t)len < sizeof(preimage) &&
         !edr_sha256_hex((const uint8_t *)preimage, (size_t)len, hash));
}

/* Reconstruct the persisted pre-trigger anchor independently of the writer.
 * Duplicates surviving transaction boundaries still have their own sequence. */
static unsigned replay_check_pre(const char *path, int copies, int enabled, unsigned ids[224], char hash[65]) {
  char health[32768];
  edr_local_evidence_cache_status_json(health, sizeof(health));
  memset(hash, '0', 64);
  hash[64] = 0;
  sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
  sqlite3_stmt *st = NULL;
  assert(db && sqlite3_get_autocommit(db));
  assert(!sqlite3_prepare_v2(db, "SELECT host_seq,agent_epoch,source_event_id,coalesce_count "
      "FROM ordinary_events ORDER BY host_seq", -1, &st, NULL));
  unsigned n = 0, count[112] = {0};
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    const char *id = (const char *)sqlite3_column_text(st, 2);
    unsigned i;
    assert(n < 224 && id && sscanf(id, "history-%u", &i) == 1 && i < 112 &&
           (!n || i >= ids[n-1]) && sqlite3_column_int(st, 3) == 1);
    ids[n++] = i;
    ++count[i];
    assert(sqlite3_column_int64(st, 0) == n);
    replay_chain_step(hash, sqlite3_column_int64(st, 1), n, id);
  }
  assert(step == SQLITE_DONE && !sqlite3_finalize(st));
  for (unsigned i = 0; i < 112; ++i)
    assert(count[i] == (unsigned)copies || (enabled && count[i] == 1));
  sqlite3 *owner = NULL;
  assert(!sqlite3_open_v2(path, &owner, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(owner, "SELECT committed_seq,chain_sha256 FROM evidence_anchor WHERE id=1",
                             -1, &st, NULL));
  assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 0) == n &&
         !strcmp((const char *)sqlite3_column_text(st, 1), hash));
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(owner));
  return n;
}

static void replay_script(EdrBehaviorRecord *r, int64_t t, unsigned i) {
  history_actor(r, t - (112 - i) * HISTORY_NS, i);
  r->type = EDR_EVENT_SCRIPT_POWERSHELL;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  strcpy(r->source_completeness, "COMPLETE");
  strcpy(r->process_generation_source, "process_tree_cache_verified");
  memset(r->script_snippet, 'a' + i % 26, 608);
  r->script_snippet[608] = 0;
}

/* Synthetic PowerShell data only. Build once outside the measured loop;
 * the signed reader must return these exact bytes, including the UTF-8. */
#include <glob.h>
typedef char ReplayPreview[2049];

/* Sample only this private fixture, without triggering a flush, opening
 * a reader or changing the transaction being measured. */
static void replay_allocation(const char *stage) {
  glob_t files = {0};
  assert(glob("ingress.db*", GLOB_ERR, NULL, &files) == 0);
  uint64_t history = 0, total = 0, segment = 0;
  for (size_t i = 0; i < files.gl_pathc; ++i) {
    struct stat st;
    const char *name = files.gl_pathv[i];
    assert(!lstat(name, &st) && S_ISREG(st.st_mode) && st.st_blocks >= 0);
    uint64_t size = (uint64_t)st.st_blocks * 512;
    total += size;
    if (strstr(name, ".ordinary-history")) history += size;
    if (strstr(name, ".segments")) segment += size;
  }
  globfree(&files);
  assert(total > history && history);
  printf("allocation %s_history=%llu %s_cache=%llu %s_segment=%llu\n",
         stage, (unsigned long long)history, stage, (unsigned long long)total,
         stage, (unsigned long long)segment);
}

static size_t replay_profile_preview(ReplayPreview out, const char *profile, unsigned i) {
  int mixed = !strcmp(profile, "mixed"), entropy = !strcmp(profile, "entropy");
  int n;
  if (!strcmp(profile, "short") || (mixed && i % 4 < 2)) {
    n = snprintf(out, sizeof(ReplayPreview), i % 2 ?
        "Test-Path -LiteralPath '.\\reports\\daily-%03u.csv' -PathType Leaf" :
        "Write-Output '日常巡检：第 %03u 批报表已归档'", i);
  } else {
    assert(mixed || entropy || !strcmp(profile, "typical"));
    static const char *jobs[] = {"backup", "archive", "billing", "shipment", "import"};
    n = snprintf(out, sizeof(ReplayPreview),
        "$ErrorActionPreference = 'Stop'\n"
        "$batch = '%s-%03u'\n"
        "$folder = Join-Path '.\\reports' $batch\n"
        "$source = Join-Path $folder 'durations.csv'\n"
        "if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {\n"
        "    Write-Warning \"本批次尚未收到耗时统计：$batch\"\n    return\n}\n"
        "$events = Import-Csv -LiteralPath $source -Encoding UTF8\n"
        "$summary = $events | Group-Object -Property Stage | ForEach-Object {\n"
        "    $stats = $_.Group | Measure-Object -Property Seconds -Average -Maximum\n"
        "    [PSCustomObject]@{\n"
        "        Batch = $batch\n        Stage = $_.Name\n        Count = $_.Count\n"
        "        MeanSeconds = [math]::Round($stats.Average, 2)\n"
        "        PeakSeconds = $stats.Maximum\n    }\n}\n"
        "$summary | Sort-Object PeakSeconds -Descending | Format-Table -AutoSize\n",
        jobs[i % 5], i);
    if (mixed && i % 4 == 3) {
      assert(n > 0 && (size_t)n < sizeof(ReplayPreview));
      int extra = snprintf(out + n, sizeof(ReplayPreview) - (size_t)n,
          "$threshold = %u\n"
          "$slow = @($summary | Where-Object { $_.PeakSeconds -gt $threshold })\n"
          "$failures = @($events | Where-Object { $_.Result -eq 'Failed' })\n"
          "$report = [ordered]@{\n"
          "    CreatedUtc = (Get-Date).ToUniversalTime().ToString('o')\n"
          "    Batch = $batch\n    LimitSeconds = $threshold\n"
          "    FailedJobs = $failures.Count\n    SlowStages = $slow.Count\n"
          "    Details = @($slow | Select-Object Stage, Count, MeanSeconds, PeakSeconds)\n"
          "    RecentFailures = @($failures | Sort-Object FinishedAt -Descending |\n"
          "        Select-Object -First 5 Stage, FinishedAt, Result)\n}\n"
          "Write-Output ($report | ConvertTo-Json -Depth 4)\n"
          "if ($slow.Count -gt 0) { Write-Warning '部分步骤超出计划时长' }\n", 120 + i);
      assert(extra > 0);
      n += extra;
    }
  }
  assert(n > 0 && (size_t)n < sizeof(ReplayPreview));
  if (entropy) {
    /* A deterministic printable comment, byte-matched to the typical arm. */
    uint32_t state = (i + 1) * UINT32_C(0x9e3779b9);
    out[0] = '#';
    for (int j = 1; j < n; ++j) {
      state ^= state << 13;
      state ^= state >> 17;
      state ^= state << 5;
      out[j] = (char)('!' + state % 94);
    }
  }
  return (size_t)n;
}

/* Only the preview comes from the XML decoder. The ingress fixture keeps its
 * 112 independent source IDs and timestamps, even for a repeated block. */
static uint64_t replay_xml_previews(ReplayPreview *previews, const char *profile,
                                    EdrBehaviorRecord *r) {
  int distinct = !strcmp(profile, "xml-distinct"), varied = !strcmp(profile, "xml-varied");
  assert(distinct || varied || !strcmp(profile, "xml-stable"));
  EdrPs4104Reassembler reasm;
  edr_ps4104_reassembler_init(&reasm);
  reasm.resolve_generation = history_ps_generation;
  ReplayPreview *bodies = calloc(112, sizeof(*bodies));
  assert(bodies);
  char blocks[112][37];
  unsigned body_count = 0, block_count = 0, preview_count = 0;
  uint64_t bytes = 0;
  for (unsigned i = 0; i < 112; ++i) {
    size_t len = replay_profile_preview(bodies[i], "typical", varied ? i : 0);
    assert(!strpbrk(bodies[i], "<&"));
    assert(snprintf(blocks[i], sizeof(blocks[i]), "09394c08-e61c-4745-a137-%012u", distinct ? i : 0) == 36);
    char xml[3072];
    int n = snprintf(xml, sizeof(xml),
        "<Event><System><EventID>4104</EventID><Execution ProcessID='42'/></System>"
        "<EventData><Data Name='ScriptBlockId'>%s</Data>"
        "<Data Name='ScriptBlockText'>%s</Data></EventData></Event>", blocks[i], bodies[i]);
    assert(n > 0 && (size_t)n < sizeof(xml));
    EdrEventSlot slot;
    assert(edr_ps4104_process_xml(&reasm, xml, HISTORY_PS_TIME, 1000 + i, &slot) == 1);
    edr_behavior_from_slot(&slot, r);
    assert(r->type == EDR_EVENT_SCRIPT_POWERSHELL && r->pid == 42 &&
           r->process_start_key == UINT64_MAX && r->process_creation_filetime_100ns == HISTORY_BIRTH &&
           !strcmp(r->process_generation_source, "process_tree_cache_verified"));
    const char *text = r->cmdline[0] ? r->cmdline : r->script_snippet;
    ReplayPreview normalized;
    edr_etw1_sanitize_value(normalized, sizeof(normalized), bodies[i]);
    assert(strlen(text) < sizeof(*previews) && !strncmp(text, normalized, len) &&
           strstr(text + len, "scriptblock_id=") && strstr(text + len, blocks[i]));
    strcpy(previews[i], text);
    bytes += strlen(text);
    int new_body = 1, new_block = 1, new_preview = 1;
    for (unsigned j = 0; j < i; ++j) {
      if (!strcmp(bodies[i], bodies[j])) new_body = 0;
      if (!strcmp(blocks[i], blocks[j])) new_block = 0;
      if (!strcmp(previews[i], previews[j])) new_preview = 0;
    }
    body_count += new_body;
    block_count += new_block;
    preview_count += new_preview;
  }
  free(bodies);
  edr_ps4104_reassembler_shutdown(&reasm);
  assert(body_count == (varied ? 112u : 1u) && block_count == (distinct ? 112u : 1u) &&
         preview_count == (varied || distinct ? 112u : 1u));
  printf("projection rows=112 bodies=%u blocks=%u previews=%u\n", body_count, block_count, preview_count);
  return bytes;
}

typedef struct { uint64_t rows, plain, encoded, packed, reads, expanded; } ReplayStats;

static ReplayStats replay_profile_stats(void) {
  ReplayStats s;
  edr_test_preview_stats(&s.rows, &s.plain, &s.encoded, &s.packed, &s.reads, &s.expanded);
  return s;
}

static int replay_compare_ns(const void *a, const void *b) {
  uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
  return (x > y) - (x < y);
}

/* A single candidate owns the network observation and one shared post
 * script fact. Ordinary history keeps both protected deliveries. */
static void replay_check_owner(const char *path, unsigned n, char hash[65]) {
  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(!sqlite3_open_v2(path, &db, SQLITE_OPEN_READONLY, NULL));
  assert(!sqlite3_prepare_v2(db, "SELECT c.candidate_id,a.agent_epoch,a.committed_seq,a.chain_sha256 "
      "FROM p0_candidates c CROSS JOIN evidence_anchor a WHERE a.id=1", -1, &st, NULL));
  assert(sqlite3_step(st) == SQLITE_ROW && sqlite3_column_int64(st, 2) == n + 5);
  const char *owner = (const char *)sqlite3_column_text(st, 0);
  const char *suffix[] = {owner, "e", "history-700", "protected", "protected"};
  for (unsigned i = 0; i < 5; ++i) replay_chain_step(hash, sqlite3_column_int64(st, 1), n + 1 + i, suffix[i]);
  assert(!strcmp((const char *)sqlite3_column_text(st, 3), hash));
  assert(sqlite3_step(st) == SQLITE_DONE && !sqlite3_finalize(st));
  assert(!sqlite3_prepare_v2(db, "SELECT f.manifest_template_json FROM compact_context_refs r "
      "JOIN context_candidates cc ON cc.id=r.candidate_key JOIN p0_candidates c ON c.candidate_id=cc.candidate_id "
      "JOIN context_fact_keys k ON k.id=r.fact_key JOIN context_facts f ON f.fact_id=k.fact_id", -1, &st, NULL));
  unsigned net = 0, script = 0;
  int step;
  while ((step = sqlite3_step(st)) == SQLITE_ROW) {
    cJSON *fact = cJSON_Parse((const char *)sqlite3_column_text(st, 0));
    if (!strcmp(fixture_string(fact, "schema"), "p0_post_context_event.v1")) {
      const char *id = fixture_string(fact, "source_event_id");
      if (!strcmp(id, "history-700")) ++net;
      else if (!strcmp(id, "protected")) ++script;
      else assert(0);
    }
    cJSON_Delete(fact);
  }
  assert(net == 1 && script == 1 && step == SQLITE_DONE && !sqlite3_finalize(st) && !sqlite3_close(db));
}

static void replay_check_post(EVP_PKEY *key, int64_t t, EdrCommandStateRecord *record) {
  int64_t issued = history_pilot_now_ms();
  cJSON *q = history_v2_request(t, issued);
  char until[32];
  snprintf(until, sizeof(until), "%lld", (long long)(t + 2 * HISTORY_NS));
  history_v2_replace(q, "from_ns", fixture_string(q, "source_time_ns"));
  history_v2_replace(q, "until_ns", until);
  cJSON *receipt = history_v2_run(key, q, issued, 0, 0, NULL, record);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
  assert(cJSON_GetArraySize(rows) == 4 && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
  const char *ids[] = {"e", "history-700", "protected", "protected"};
  for (int i = 0; i < 4; ++i) {
    const cJSON *row = cJSON_GetArrayItem(rows, i);
    assert(!strcmp(fixture_string(row, "source_event_id"), ids[i]));
    if (i >= 2) {
      const char *text = fixture_string(row, "cmdline");
      assert(!strcmp(fixture_string(row, "first_ns"), until) && strlen(text) == 608 && strspn(text, "h") == 608);
    }
  }
  cJSON_Delete(receipt);
  cJSON_Delete(q);
}

static void replay_check_window(EVP_PKEY *key, int64_t t, EdrCommandStateRecord *record,
                                EdrBehaviorRecord *r, const unsigned *ids, unsigned n, int edges, char summary[128],
                                ReplayPreview *previews) {
  int64_t issued = history_pilot_now_ms();
  cJSON *request = edges_request(t, issued, 270, "e", edges);
  unsigned seen = 0, unique = 0, pages = 0, source = 0;
  unsigned char returned[112] = {0};
  unsigned limit = n + 1 > 200 ? 200 : n + 1;
  size_t bytes = 0;
  while (seen < limit) {
    cJSON *receipt = history_v2_run(key, request, pages ? history_pilot_now_ms() : issued, 0, 0, NULL, record);
    ++pages;
    bytes += history_window_body(record);
    const cJSON *rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
    assert(cJSON_GetArraySize(rows) > 0);
    cJSON_ArrayForEach(row, rows) {
      unsigned pos = edges && seen >= 100 ? seen + n + 1 - 200 : seen;
      assert(seen < limit && strtoull(fixture_string(row, "host_seq"), NULL, 10) == pos + 1);
      if (pos < n) {
        replay_script(r, t, ids[pos]);
        assert(!strcmp(fixture_string(row, "source_event_id"), r->event_id) &&
               !strcmp(fixture_string(row, "cmdline"), previews ? previews[ids[pos]] : r->script_snippet) &&
               strtoll(fixture_string(row, "first_ns"), NULL, 10) == r->event_time_ns);
        if (!returned[ids[pos]]) ++unique;
        returned[ids[pos]] = 1;
      } else {
        assert(!strcmp(fixture_string(row, "source_event_id"), "e") &&
               strtoll(fixture_string(row, "first_ns"), NULL, 10) == t);
        ++source;
      }
      ++seen;
    }
    const cJSON *cut = cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated");
    assert(cJSON_IsBool(cut) && cJSON_IsTrue(cut) == (seen < n + 1));
    if (seen < limit) history_v2_next(request, receipt, record);
    cJSON_Delete(receipt);
  }
  cJSON_Delete(request);
  int len = snprintf(summary, 128, "unique=%u source=%u pages=%u body=%zu", unique, source, pages, bytes);
  assert(len > 0 && len < 128);
  if (n == 224) {
    assert(unique == 100 && source == (unsigned)edges);
    for (unsigned i = 0; i < 112; ++i)
      assert(returned[i] == (edges ? (i < 50 || i >= 62) : i < 100));
  } else assert(unique == 112 && source == 1);
}

static int64_t replay_write_post(EdrBehaviorRecord *r, int64_t t) {
  history_actor(r, t + HISTORY_NS, 700);
  edr_local_evidence_cache_record_behavior(r);
  /* The active alert protects even an otherwise eligible repeated script. */
  replay_script(r, t + 3 * HISTORY_NS, 111);
  strcpy(r->event_id, "protected");
  edr_local_evidence_cache_record_behavior(r);
  edr_local_evidence_cache_record_behavior(r);
  return replay_rows("protected", 2);
}

static void replay_commit_post(EdrBehaviorRecord *r, int64_t t, int allocation) {
  history_trigger(r, t);
  assert(replay_write_post(r, t) > 0);
  if (allocation) replay_allocation("post");
  edr_local_evidence_cache_close();
}

static EVP_PKEY *replay_reopen(const char *path, int64_t t, unsigned n, char hash[65],
                               EdrCommandStateRecord *record, int report_gaps) {
  assert(!edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  cJSON *post = history_alert_answer(key, t, 8192, 0);
  const cJSON *net = cJSON_GetObjectItemCaseSensitive(post, "rows");
  assert(cJSON_GetArraySize(net) == 1);
  const cJSON *link = cJSON_GetArrayItem(net, 0);
  assert(!strcmp(fixture_string(link, "phase"), "post") &&
         cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(link, "remote_port")) == 51700);
  if (report_gaps)
    printf("window_gap truncated=%d unknown=%d\n", history_has_gap(post, "pre_window_truncated"),
           history_has_gap(post, "unknown"));
  cJSON_Delete(post);
  replay_check_owner(path, n, hash);
  replay_check_post(key, t, record);
  return key;
}

static void history_trial_ingress(int copies, int64_t t) {
  const char *path = "ingress.db", *flag = getenv("EDR_TEST_HISTORY_REPLAY");
  int enabled = flag && (!strcmp(flag, "1") || !strcmp(flag, "sparse"));
  assert((copies == 1 || copies == 2) && t > 270 * HISTORY_NS && t < INT64_MAX - 120 * HISTORY_NS);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!history_v2_exists(path) && !edr_local_evidence_cache_open_with_policy(path, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  EdrCommandStateRecord *record = calloc(1, sizeof(*record));
  assert(r && record);
  const char *profile = getenv("EDR_TEST_HISTORY_PROFILE");
  ReplayPreview *previews = NULL;
  uint64_t costs[112], input = 0;
  if (profile && profile[0]) {
    assert(copies == 1 && !enabled);
    previews = calloc(112, sizeof(*previews));
    assert(previews);
    if (!strncmp(profile, "xml-", 4)) {
      input = replay_xml_previews(previews, profile, r);
    } else {
      for (unsigned i = 0; i < 112; ++i) {
        input += replay_profile_preview(previews[i], profile, i);
        for (unsigned j = 0; j < i; ++j) assert(strcmp(previews[i], previews[j]));
      }
    }
  }
  uint64_t worst = 0;
  clock_t start = clock();
  for (unsigned i = 0; i < 112; ++i) {
    replay_script(r, t, i);
    if (previews) strcpy(r->script_snippet, previews[i]);
    for (int k = 0; k < copies; ++k) {
      uint64_t begin = edr_monotonic_ns();
      edr_local_evidence_cache_record_behavior(r);
      uint64_t cost = edr_monotonic_ns() - begin;
      if (previews) costs[i] = cost;
      if (cost > worst) worst = cost;
    }
  }
  clock_t end = clock();
  assert(start != (clock_t)-1 && end >= start);
  double cpu_ms = 1000.0 * (double)(end - start) / CLOCKS_PER_SEC;
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  assert(status.hot_ring_ingested == 112u * (unsigned)copies);
  unsigned ids[224];
  char hash[65];
  unsigned n = replay_check_pre(path, copies, enabled, ids, hash);
  ReplayStats writes = {0};
  if (previews) {
    writes = replay_profile_stats();
    const char *layout = getenv("EDR_TEST_HISTORY_SEGMENTS");
    assert(layout);
    if (!strcmp(layout, "0")) {
      /* No preview hook in the original writer. Measure the actual v1
       * ciphertext bytes independently, excluding hex and envelope costs. */
      sqlite3_stmt *stmt = NULL;
      sqlite3 *db = edr_local_evidence_cache_test_ordinary_connection();
      assert(!sqlite3_prepare_v2(db, "SELECT count(*),sum((length(cmdline)-65)/2) "
          "FROM ordinary_events WHERE cmdline LIKE 'enc:v1:%'", -1, &stmt, NULL));
      assert(sqlite3_step(stmt) == SQLITE_ROW);
      writes.rows = sqlite3_column_int64(stmt, 0);
      writes.plain = input;
      writes.encoded = sqlite3_column_int64(stmt, 1);
      assert(writes.encoded == input && !sqlite3_finalize(stmt));
    }
    assert(writes.rows == 112 && writes.plain == input && writes.packed <= writes.rows);
    replay_allocation("pre");
  }
  replay_commit_post(r, t, previews != NULL);
  EVP_PKEY *key = replay_reopen(path, t, n, hash, record, 0);
  char summary[128];
  if (copies == 2 && !enabled) {
    replay_check_window(key, t, record, r, ids, n, 1, summary, NULL);
    printf("edges %s\n", summary);
  }
  ReplayStats before = {0};
  clock_t read_start = 0;
  if (previews) {
    before = replay_profile_stats();
    read_start = clock();
  }
  replay_check_window(key, t, record, r, ids, n, 0, summary, previews);
  if (previews) {
    clock_t read_end = clock();
    ReplayStats after = replay_profile_stats();
    assert(read_start != (clock_t)-1 && read_end >= read_start);
    assert(after.reads >= before.reads && after.expanded >= before.expanded);
    struct rusage usage;
    assert(!getrusage(RUSAGE_SELF, &usage) && usage.ru_maxrss > 0);
    uint64_t rss = (uint64_t)usage.ru_maxrss;
#ifndef __APPLE__
    rss *= 1024;
#endif
    qsort(costs, 112, sizeof(costs[0]), replay_compare_ns);
    /* Nearest rank P99 of 112 insert calls is ordered sample 111. */
    printf("profile rows=%llu plain=%llu encoded=%llu packed=%llu reads=%llu expanded=%llu "
           "rss_bytes=%llu p99_us=%.3f read_cpu_ms=%.3f\n",
           (unsigned long long)writes.rows, (unsigned long long)writes.plain,
           (unsigned long long)writes.encoded, (unsigned long long)writes.packed,
           (unsigned long long)(after.reads - before.reads), (unsigned long long)(after.expanded - before.expanded),
           (unsigned long long)rss, (double)costs[110] / 1000.0,
           1000.0 * (double)(read_end - read_start) / CLOCKS_PER_SEC);
    free(previews);
  }
  printf("ingress copies=%d enabled=%d stored=%u post=1 protected=2 cpu_ms=%.3f worst_us=%.3f %s\n",
         copies, enabled, n, cpu_ms, (double)worst / 1000.0, summary);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  EVP_PKEY_free(key);
  free(record);
  free(r);
}
#include "ordinary_history_scope_cases.h"
#endif
