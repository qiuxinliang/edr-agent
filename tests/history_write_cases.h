/* Isolated service-shape replay. Counters cover SQLite calls, not SSD writes.
 * Every query below is signed after measurement; no raw event is exported. */
#include "retention_benchmark_support.h"

#define WRITE_DB "write-case.db"
enum { WRITE_MAIN, WRITE_WAL, WRITE_JOURNAL, WRITE_HISTORY, WRITE_H_WAL, WRITE_H_JOURNAL,
       WRITE_OTHER, WRITE_KINDS };
static const char *const write_names[] = {
  WRITE_DB, WRITE_DB "-wal", WRITE_DB "-journal", WRITE_DB ".ordinary-history",
  WRITE_DB ".ordinary-history-wal", WRITE_DB ".ordinary-history-journal"
};
typedef struct { uint64_t bytes, calls, commits; } WriteCount;
static WriteCount write_totals[WRITE_KINDS];
static int write_dense_subject;
static uint32_t write_pages[262145]; /* 128 MiB / smallest SQLite page plus page zero */
static unsigned write_geometry[WRITE_KINDS];

static uint32_t write_big_endian(const uint8_t *b) {
  return (uint32_t)b[0] << 24 | (uint32_t)b[1] << 16 | (uint32_t)b[2] << 8 | b[3];
}

static sqlite3_io_methods write_methods[WRITE_KINDS];

static int write_open(sqlite3_vfs *vfs, const char *name, sqlite3_file *file, int flags, int *out) {
  int rc = retention_bench_open(vfs, name, file, flags, out);
  if (rc == SQLITE_OK) {
    const char *leaf = name;
    if (name) for (const char *p = name; *p; ++p) if (*p == '/' || *p == '\\') leaf = p + 1;
    unsigned i = 0;
    while (i < WRITE_OTHER && (!leaf || strcmp(leaf, write_names[i]))) ++i;
    file->pMethods = &write_methods[i];
  }
  return rc;
}

static int write_observe(sqlite3_file *file, const void *bytes, int count, sqlite3_int64 off) {
  int rc = bench_write(file, bytes, count, off);
  if (rc != SQLITE_OK) return rc;
  unsigned i = (unsigned)(file->pMethods - write_methods);
  assert(i < WRITE_KINDS);
  write_totals[i].bytes += (unsigned)count;
  ++write_totals[i].calls;
  if (i != WRITE_WAL && i != WRITE_H_WAL) return rc;
  const uint8_t *header = bytes;
  if (off == 0 && count == 32) {
    assert((write_big_endian(header) & ~1u) == 0x377f0682u);
    unsigned size = write_big_endian(header + 8);
    assert(size >= 512 && size <= 65536 && !(size & (size - 1)));
    assert(!write_geometry[i] || write_geometry[i] == size);
    write_geometry[i] = size;
  }
  if ((count == 24 || (write_geometry[i] && count == (int)(24u + write_geometry[i]))) &&
      off >= 32 && write_geometry[i] &&
      (off - 32) % (24 + write_geometry[i]) == 0) {
    if (write_big_endian(header + 4)) ++write_totals[i].commits;
    if (i == WRITE_WAL) {
      uint32_t page = write_big_endian(header);
      assert(page && page < sizeof(write_pages) / sizeof(*write_pages));
      ++write_pages[page];
    }
  }
  return rc;
}

static void write_sample(const char *step) {
  EdrEvidenceCacheStatus st;
  edr_local_evidence_cache_get_status(&st);
  uint64_t total = 0;
  for (unsigned i = 0; i < WRITE_KINDS; ++i) total += write_totals[i].bytes;
  assert(total == retention_bench_writes);
  printf("{\"stage\":\"%s\",\"vfs_bytes\":%llu,\"syncs\":%llu,\"candidates\":%llu,"
         "\"facts\":%llu,\"refs\":%llu,\"refusals\":%llu,\"segments_reserved\":%llu,"
         "\"segments_committed\":%llu,\"files\":[", step, (unsigned long long)total,
         (unsigned long long)retention_bench_syncs, (unsigned long long)st.candidate_admitted,
         (unsigned long long)st.context_facts_written, (unsigned long long)st.context_refs_written,
         (unsigned long long)st.write_budget_dropped, (unsigned long long)st.ordinary_history_segment_bytes,
         (unsigned long long)st.ordinary_history_segment_used);
  for (unsigned i = 0; i < WRITE_KINDS; ++i)
    printf("%s[%llu,%llu,%llu]", i ? "," : "", (unsigned long long)write_totals[i].bytes,
           (unsigned long long)write_totals[i].calls, (unsigned long long)write_totals[i].commits);
  puts("]}");
  assert(!st.ordinary_history_engine_error[0]);
}

static unsigned write_tool_count(unsigned group) { return group % 4 == 2 ? 1 : 38; }

/* Reuse four PIDs while changing the lifetime keys. File IDs, ordering and
 * event timestamps are independent of packet delivery and query times. */
static void write_record(EdrBehaviorRecord *r, unsigned group, unsigned index,
                         EdrEventType kind, int64_t when, int priority) {
  edr_behavior_record_init(r);
  strcpy(r->tenant_id, "t");
  strcpy(r->endpoint_id, "ep");
  r->pid = group == 0 ? 42u : 100u + group % 4;
  r->process_start_key = group == 0 ? UINT64_MAX : UINT64_MAX - group - 1;
  r->process_creation_filetime_100ns = group == 0 ? HISTORY_BIRTH : HISTORY_BIRTH + group + 1;
  r->event_time_ns = when;
  r->type = kind;
  r->priority = priority ? 0 : 1;
  strcpy(r->process_name, group % 4 == 1 ? "robocopy.exe" : "tar.exe");
  strcpy(r->exe_path, group % 4 == 1 ? "C:/Windows/System32/robocopy.exe" : "C:/Windows/System32/tar.exe");
  if (write_dense_subject) {
    strcpy(r->process_name, "powershell.exe");
    strcpy(r->exe_path, "C:/Windows/System32/WindowsPowerShell/v1.0/powershell.exe");
  }
  strcpy(r->process_generation_source, "etw_start_key_live_telemetry");
  strcpy(r->source_completeness, "COMPLETE");
  snprintf(r->event_id, sizeof(r->event_id), "fixture-%u-%u-%u", group, kind, index);
  if (!group && priority && kind == EDR_EVENT_FILE_WRITE && index == 1) strcpy(r->event_id, "e");
  if (kind == EDR_EVENT_PROCESS_CREATE) return;
  r->file_actor_generation_validated = 1;
  r->file_key = 1100 + group * 1000 + index;
  snprintf(r->file_path, sizeof(r->file_path), "C:/synthetic/round%u/Document-%03u.txt", group, index);
}

/* The alert reader has an 8 KiB output limit. Keep its first, middle and
 * last write in this generation distinguishable from all the creations. */
static EdrEventType write_kind(unsigned g, unsigned i, unsigned length, int priority) {
  if (!i) return EDR_EVENT_PROCESS_CREATE;
  if (g || i == 1 || (priority && i == 2) || i == length / 2 || i == length) return EDR_EVENT_FILE_WRITE;
  return EDR_EVENT_FILE_CREATE;
}

static void write_seed(EdrBehaviorRecord *r, int64_t base, unsigned g, unsigned j, unsigned selected) {
  write_record(r, g, j, EDR_EVENT_FILE_READ, base - HISTORY_NS + j * 10000, 1);
  if (!g && j == selected) strcpy(r->event_id, "e");
  /* 91 distinct source times for one file within 0.9 ms. Earlier reads
   * are independent files. Every candidate keeps its own deadline. */
  if (selected) {
    strcpy(r->source_completeness, "TRUNCATED");
    strcpy(r->source_truncated_fields, "cmdline");
    unsigned file = j < 37 ? j : 37;
    snprintf(r->file_path, sizeof(r->file_path), "C:/synthetic/read/Document-%03u.txt", file);
    r->file_key = file + 1;
  }
}

/* Each receipt covers at most 12 rows, preserving the normal byte cap. */
static void write_verify(EVP_PKEY *key, EdrConfig *cfg, const char *dbpath, EdrBehaviorRecord *r,
                         int64_t base, unsigned groups, unsigned rows, int priority) {
  unsigned files = 0, processes = 0;
  for (unsigned g = 0; g < groups; ++g) {
    int64_t t = base + g * 2 * HISTORY_NS;
    unsigned count = rows ? rows : write_tool_count(g);
    write_record(r, g, 0, EDR_EVENT_PROCESS_CREATE, t, 0);
    for (unsigned start = 0; start <= count; start += 12) {
      unsigned end = count < start + 11 ? count : start + 11;
      cJSON *receipt = history_signed_actor(key, cfg, dbpath, r->pid, r->process_start_key,
          r->process_creation_filetime_100ns, t + start, t + end, 12, 8192, 1);
      const cJSON *list = cJSON_GetObjectItemCaseSensitive(receipt, "rows"), *row;
      assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(receipt, "output_truncated")));
      unsigned item = start;
      cJSON_ArrayForEach(row, list) {
        assert(item <= end);
        write_record(r, g, item, write_kind(g, item, count, priority), t + item, priority);
        assert(!strcmp(fixture_string(row, "source_event_id"), r->event_id));
        assert(strtoll(fixture_string(row, "first_ns"), NULL, 10) == t + item);
        if (item) {
          assert(!strcmp(fixture_string(row, "path"), r->file_path));
          ++files;
        } else ++processes;
        ++item;
      }
      assert(item == end + 1);
      cJSON_Delete(receipt);
    }
    cJSON *other = history_signed_actor(key, cfg, dbpath, r->pid, r->process_start_key,
        r->process_creation_filetime_100ns + 1, t, t + count, 10, 8192, 1);
    assert(!cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(other, "rows")));
    cJSON_Delete(other);
  }
  assert(processes == groups && files == (rows ? rows : 460u));
  int64_t mid = base + (rows ? rows : 38u) / 2;
  cJSON *different = history_signed_actor(key, cfg, dbpath, 42, UINT64_MAX - 100, HISTORY_BIRTH + 100,
                                         mid, mid, 2, 8192, 1);
  const cJSON *list = cJSON_GetObjectItemCaseSensitive(different, "rows");
  assert(cJSON_GetArraySize(list) == 1 &&
         !strcmp(fixture_string(cJSON_GetArrayItem(list, 0), "path"), "C:/synthetic/round0/Document-998.txt"));
  cJSON_Delete(different);
  printf("{\"stage\":\"recalled\",\"generations\":%u,\"files\":%u,\"foreign\":0}\n", processes, files);
}

/* Upgrade the exact already-committed owner, after a cold restart and all
 * the measured operations. Do not manufacture replacement post events. */
static void write_late_alert(EVP_PKEY *key, EdrBehaviorRecord *r, const char *path, int64_t base,
                             unsigned count, int priority) {
  if (priority) write_record(r, 0, 1, EDR_EVENT_FILE_WRITE, base + 1, 1);
  else {
    unsigned selected = count == 512 ? 63 : 0;
    write_seed(r, base, 0, selected, selected);
  }
  int64_t t = r->event_time_ns;
  assert(!strcmp(r->event_id, "e") && !edr_local_evidence_cache_record_alert_context(r, NULL));
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open(path, 128, 24));
  file_write_mode = 1;
  start_replay_executor();
  cJSON *answer = history_alert_answer(key, t, 8192, 0);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  unsigned before = 0, after = 0;
  const unsigned positions[] = { priority ? 2u : 1u, count / 2, count };
  int64_t pre_time = count == 512 ? t - 1 : base - 2 * HISTORY_NS;
  cJSON_ArrayForEach(row, rows) {
    const char *file = fixture_string(row, "file_path");
    if (!strcmp(fixture_string(row, "phase"), "pre")) {
      assert(!strcmp(file, "C:/synthetic/round0/Document-999.txt"));
      assert(strtoll(fixture_string(row, "event_time_ns"), NULL, 10) == pre_time);
      ++before;
    } else {
      /* Legacy post retrieval is ordered by artifact ID, not event time. */
      assert(!strcmp(fixture_string(row, "phase"), "post"));
      int64_t stamp = strtoll(fixture_string(row, "event_time_ns"), NULL, 10);
      unsigned bit = 0;
      while (bit < 3 && stamp != base + positions[bit]) ++bit;
      assert(bit < 3 && !(after & (1u << bit)));
      write_record(r, 0, positions[bit], EDR_EVENT_FILE_WRITE, stamp, priority);
      assert(!strcmp(file, r->file_path));
      after |= 1u << bit;
    }
  }
  assert(before == 1 && after == 7u);
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")));
  cJSON_Delete(answer);
  assert(edr_command_executor_shutdown_timeout(1000));
  puts("{\"stage\":\"alert\",\"before\":1,\"after\":3}");
}

static void history_write_case(const char *profile, const char *engine, int64_t base, int recall) {
  int priority = !strcmp(profile, "priority");
  int ordinary = !strcmp(profile, "ordinary"), single = !strcmp(profile, "single");
  int dense = !strcmp(profile, "dense"), budget = !strcmp(profile, "budget");
  int feedback = !strcmp(profile, "feedback");
  write_dense_subject = dense;
  assert(base > 0 && base < INT64_MAX - 45 * HISTORY_NS);
  assert(priority || ordinary || single || dense || budget || feedback);
  assert(!strcmp(engine, "sqlite") || !strcmp(engine, "dual"));
  assert(!test_env("EDR_ORDINARY_HISTORY_ENGINE", engine));
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  char path[1024];
#ifdef _WIN32
  DWORD size = GetFullPathNameA(WRITE_DB, (DWORD)sizeof(path), path, NULL);
  assert(size && size < sizeof(path));
#else
  assert(getcwd(path, sizeof(path)) && strlen(path) + sizeof(WRITE_DB) + 1 < sizeof(path));
  strcat(path, "/" WRITE_DB);
#endif
  unsigned groups = dense || budget || feedback ? 1 : 16;
  unsigned count = dense ? 512 : (budget || feedback) ? 100 : 0;
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  if (recall) {
    assert(!feedback && !budget && history_v2_exists(path));
    assert(!edr_local_evidence_cache_open(path, 128, 24));
    EVP_PKEY *key = test_signer();
    write_verify(key, &cfg, path, r, base, groups, count, priority);
    if (!ordinary) write_late_alert(key, r, path, base, count ? count : 38u, priority);
    EVP_PKEY_free(key);
    edr_local_evidence_cache_close();
    edr_command_bind_config(NULL);
    free(r);
    return;
  }
  assert(!history_v2_exists(path));
  retention_bench_vfs_parent = sqlite3_vfs_find(NULL);
  assert(retention_bench_vfs_parent);
  sqlite3_vfs vfs = *retention_bench_vfs_parent;
  vfs.zName = "write-attribution";
  vfs.pNext = NULL;
  vfs.szOsFile += (int)sizeof(RetentionBenchFile);
  for (unsigned i = 0; i < WRITE_KINDS; ++i) {
    write_methods[i] = retention_bench_methods;
    write_methods[i].xWrite = write_observe;
  }
  vfs.xOpen = write_open;
  assert(sqlite3_vfs_register(&vfs, 1) == SQLITE_OK);
  assert(!edr_local_evidence_cache_open(path, 128, 24));
  write_sample("open");
  unsigned owners = dense ? 128 : (single || budget) ? 1 : 0;
  if (single || priority) {
    write_record(r, 0, 999, EDR_EVENT_FILE_WRITE, base - 2 * HISTORY_NS, 0);
    edr_local_evidence_cache_record_behavior(r);
  }
  for (unsigned g = 0; g < groups; ++g)
    for (unsigned j = 0; j < owners; ++j) {
      if (dense && j == 63) {
        write_record(r, 0, 999, EDR_EVENT_FILE_WRITE, base - HISTORY_NS + j * 10000 - 1, 0);
        edr_local_evidence_cache_record_behavior(r);
      }
      write_seed(r, base, g, j, dense ? 63 : 0);
      edr_local_evidence_cache_record_behavior(r);
    }
  write_sample("seed");
  memset(write_pages, 0, sizeof(write_pages));
  RetentionBenchMetrics begin = retention_bench_metrics();
  for (unsigned g = 0; g < groups; ++g) {
    int64_t t = base + g * 2 * HISTORY_NS;
    write_record(r, g, 0, EDR_EVENT_PROCESS_CREATE, t, 0);
    if (!feedback && !budget) edr_local_evidence_cache_record_behavior(r);
    unsigned length = count ? count : write_tool_count(g);
    for (unsigned j = 1; j <= length; ++j) {
      if (!g && !feedback && !budget && j == length / 2) {
        write_record(r, 0, 998, EDR_EVENT_FILE_WRITE, t + j, 0);
        r->process_start_key -= 100u;
        r->process_creation_filetime_100ns += 100u;
        edr_local_evidence_cache_record_behavior(r);
      }
      write_record(r, g, j, budget ? EDR_EVENT_FILE_READ : write_kind(g, j, length, priority), t + j, priority);
      if (feedback) {
        /* Negative control at the cache boundary. Windows collection may
         * already have suppressed these exact IF-OBSERVED self-writes. */
#ifdef _WIN32
        r->pid = GetCurrentProcessId();
#else
        r->pid = (uint32_t)getpid();
#endif
        r->file_key = 0;
        snprintf(r->file_path, sizeof(r->file_path), "%s%s", path,
                 j % 2 ? "-wal" : ".ordinary-history-wal");
      }
      edr_local_evidence_cache_record_behavior(r);
    }
  }
  write_sample("work");
  RetentionBenchMetrics end = retention_bench_metrics();
  printf("{\"stage\":\"page_counts\",\"wal_page_size\":%u,\"cpu_seconds\":%.6f,\"frames\":{",
         write_geometry[WRITE_WAL],
         end.user_seconds + end.system_seconds - begin.user_seconds - begin.system_seconds);
  int comma = 0;
  for (unsigned id = 1; id < sizeof(write_pages)/sizeof(*write_pages); ++id) {
    if (write_pages[id]) {
      printf("%s\"%u\":%u", comma ? "," : "", id, write_pages[id]);
      comma = 1;
    }
  }
  puts("}}");
  edr_local_evidence_cache_close();
  write_sample("close");
  assert(sqlite3_vfs_register(retention_bench_vfs_parent, 1) == SQLITE_OK);
  assert(sqlite3_vfs_unregister(&vfs) == SQLITE_OK);
  edr_command_bind_config(NULL);
  free(r);
}
#undef WRITE_DB
