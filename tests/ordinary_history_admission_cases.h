/* Run only with probe_cache_admission.py in a fresh directory. The parent
 * supplies a numeric, single-object write trace. All content is synthetic.
 * A receipt at each break prevents a merge across omitted operations. */
#define ADMISSION_DB "admission.db"

typedef struct {
  unsigned generation, run, cmd_bytes, id_bytes;
  int64_t ns;
  int truncated;
} AdmissionWrite;

static void admission_actor(EdrBehaviorRecord *r, const AdmissionWrite *w, unsigned i,
                            unsigned target, const char *mode) {
  history_actor(r, w->ns, 0);
  r->type = EDR_EVENT_FILE_WRITE;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  r->file_actor_generation_validated = 1;
  r->file_key = !strcmp(mode, "no-key") ? 0 : UINT64_C(999777);
  if (w->generation != target) {
    r->pid += w->generation;
    r->process_creation_filetime_100ns += w->generation;
    r->process_start_key -= w->generation;
  }
  strcpy(r->process_name, "powershell.exe");
  strcpy(r->file_path, "C:/Windows/System32/config/systemprofile/AppData/Local/Microsoft/"
                       "Windows/PowerShell/StartupProfileData-NonInteractive");
  assert(w->id_bytes >= 8 && w->id_bytes < sizeof(r->event_id));
  snprintf(r->event_id, sizeof(r->event_id), "w%0*u", (int)w->id_bytes - 1, i);
  assert(w->cmd_bytes >= 8 && w->cmd_bytes < sizeof(r->cmdline));
  memset(r->cmdline, 'a', w->cmd_bytes);
  r->cmdline[w->cmd_bytes] = 0;
  if (w->truncated && strcmp(mode, "witness")) {
    strcpy(r->source_truncated_fields, "cmdline");
    strcpy(r->source_completeness, "TRUNCATED");
  }
  if (!strcmp(mode, "witness")) strcpy(r->source_completeness, "COMPLETE");
  if (!strcmp(mode, "changed"))
    snprintf(r->cmdline + w->cmd_bytes - 6, 7, "%06u", i);
}

/* Verify every interval, with original start, end, count, first source and
 * decrypted command, both before and after reopening the cache. */
static unsigned admission_read(EdrBehaviorRecord *r, const AdmissionWrite *writes,
    unsigned first, unsigned end, unsigned target, const char *mode, unsigned ms) {
  static char result[512 * 1024];
  admission_actor(r, &writes[first], first, target, mode);
  assert(!edr_local_evidence_cache_query_ordinary_history_receipt_json(
      "t", "ep", r->pid, r->process_start_key, r->process_creation_filetime_100ns,
      writes[first].ns, writes[end - 1].ns, 200, result, sizeof(result)));
  cJSON *root = cJSON_Parse(result);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(root, "rows"), *row;
  assert(cJSON_IsArray(rows) && cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(root, "output_truncated")));
  unsigned next = first, count = 0;
  cJSON_ArrayForEach(row, rows) {
    assert(next < end);
    admission_actor(r, &writes[next], next, target, mode);
    assert(!strcmp(fixture_string(row, "source_event_id"), r->event_id));
    assert(!strcmp(fixture_string(row, "path"), r->file_path));
    assert(!strcmp(fixture_string(row, "cmdline"), r->cmdline));
    unsigned n = (unsigned)cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count"));
    assert(n && n <= end - next);
    assert(strtoll(fixture_string(row, "first_ns"), NULL, 10) == writes[next].ns);
    assert(strtoll(fixture_string(row, "last_ns"), NULL, 10) == writes[next + n - 1].ns);
    if (n > 1) {
      assert(ms && writes[next + n - 1].ns - writes[next].ns <= ms * INT64_C(1000000));
      assert(!strcmp(mode, "ordinary") || !strcmp(mode, "truncated") ||
             (!strcmp(mode, "active") && writes[next].generation != target));
      for (unsigned i = next; i < next + n; ++i)
        assert(!writes[i].truncated && writes[i].cmd_bytes == writes[next].cmd_bytes);
    }
    next += n;
    ++count;
  }
  assert(next == end);
  cJSON_Delete(root);
  return count;
}

/* A and B are separate optional writes. Re-delivering only B must not push
 * A out of either the 32-position buffer or the signed 8 KiB response. */
static void admission_optional_check(void) {
  unsigned attempts, history, dedup;
  assert(scanf("%u %u %u", &attempts, &history, &dedup) == 3);
  assert(attempts && attempts <= 128 && history <= 1 && dedup <= 1);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  if (!history) assert(!test_env("EDR_ORDINARY_HISTORY", ""));
  assert(!history_v2_exists(ADMISSION_DB));
  EdrEvidenceCachePolicy p = EDR_EVIDENCE_CACHE_POLICY_DEFAULT;
  p.configured = true;
  p.include_runtime_writes = true;
  p.ordinary_dedup = dedup;
  p.file_write_coalesce_ms = 0;
  edr_local_evidence_cache_apply_policy(&p);
  assert(!edr_local_evidence_cache_open_with_policy(ADMISSION_DB, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  const int64_t t = transition_stamp() - 3 * HISTORY_NS;
  assert(r);
  history_actor(r, t - HISTORY_NS, 0);
  r->type = EDR_EVENT_FILE_WRITE;
  r->net_dst[0] = 0;
  r->net_dport = 0;
  r->file_actor_generation_validated = 1;
  strcpy(r->process_name, "OneDrive.exe");
  strcpy(r->exe_path, "C:/synthetic/OneDrive.exe");
  strcpy(r->source_completeness, "COMPLETE");
  strcpy(r->process_generation_source, "etw_start_key_live_telemetry");
  strcpy(r->cmdline, "synthetic test");
  for (unsigned i = 0; i < 2; i++) {
    r->event_time_ns++;
    r->file_key = 999 + i;
    snprintf(r->event_id, sizeof(r->event_id), "event-%u", i);
    snprintf(r->file_path, sizeof(r->file_path),
        "C:/Users/synthetic/AppData/Local/Microsoft/OneDrive/logs/Business1/%u.aodl", i);
    for (unsigned repeat = 0; repeat < (i ? attempts : 1u); ++repeat)
      edr_local_evidence_cache_record_behavior(r);
  }
  EdrEvidenceCacheStatus state;
  edr_local_evidence_cache_get_status(&state);
  history_trigger(r, t);
  edr_local_evidence_cache_close();
  assert(!edr_local_evidence_cache_open_with_policy(ADMISSION_DB, 16, 1, 4));
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  file_write_mode = 1;
  cJSON *answer = history_alert_answer(key, t, 8192, 0);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  unsigned a = 0, b = 0;
  cJSON_ArrayForEach(row, rows) {
    const char *path = fixture_string(row, "file_path");
    if (strstr(path, "/0.aodl")) ++a;
    if (strstr(path, "/1.aodl")) ++b;
  }
  cJSON_Delete(answer);
  unsigned ordinary = 0;
  if (history) {
    char path[1024];
#ifdef _WIN32
    DWORD len = GetFullPathNameA(ADMISSION_DB, (DWORD)sizeof(path), path, NULL);
    assert(len && len < sizeof(path));
#else
    assert(getcwd(path, sizeof(path)));
    assert(strlen(path) + sizeof(ADMISSION_DB) + 1 < sizeof(path));
    strcat(path, "/" ADMISSION_DB);
#endif
    cJSON *receipt = history_signed(key, &cfg, path, t - HISTORY_NS, t - 1, 10, 1);
    rows = cJSON_GetObjectItemCaseSensitive(receipt, "rows");
    cJSON_ArrayForEach(row, rows) {
      assert(!strcmp(fixture_string(row, "source_event_id"), ordinary ? "event-1" : "event-0"));
      assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "count")) == 1);
      ++ordinary;
    }
    cJSON_Delete(receipt);
  } else {
    assert(!history_v2_exists(ADMISSION_DB ".ordinary-history"));
  }
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  free(r);
  printf("{\"attempts\":%u,\"ordinary_signed_rows\":%u,\"hot\":%llu,\"evictions\":%llu,"
         "\"signed_A\":%u,\"signed_B\":%u}\n", attempts, ordinary,
         (unsigned long long)state.hot_ring_ingested, (unsigned long long)state.hot_ring_evictions, a, b);
  fflush(stdout);
  assert(a == 1 && b == 1 && state.hot_ring_ingested == 2 && !state.hot_ring_evictions);
  assert(ordinary == 2u * history);
}

/* Sample at write, first close and close after a read-only reopen. SQLite can
 * leave an empty WAL and a newly allocated SHM after the read. Charge both. */
static uint64_t admission_allocated(uint64_t *history_shm) {
  static const char *paths[] = {ADMISSION_DB, ADMISSION_DB "-wal", ADMISSION_DB "-shm",
      ADMISSION_DB ".key", ADMISSION_DB ".key.dpapi", ADMISSION_DB ".ordinary-history",
      ADMISSION_DB ".ordinary-history-wal", ADMISSION_DB ".ordinary-history-shm",
      ADMISSION_DB ".ordinary-history.segments"};
  uint64_t total = 0;
  if (history_shm) *history_shm = 0;
  for (unsigned i = 0; i < sizeof(paths) / sizeof(*paths); ++i) {
    uint64_t previous = total;
#ifdef _WIN32
    HANDLE h = CreateFileA(paths[i], FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) {
      assert(GetLastError() == ERROR_FILE_NOT_FOUND);
      continue;
    }
    FILE_STANDARD_INFO info;
    assert(GetFileInformationByHandleEx(h, FileStandardInfo, &info, sizeof(info)) && CloseHandle(h));
    assert(info.AllocationSize.QuadPart >= 0);
    total += (uint64_t)info.AllocationSize.QuadPart;
#else
    struct stat st;
    if (stat(paths[i], &st)) {
      assert(errno == ENOENT);
      continue;
    }
    assert(S_ISREG(st.st_mode) && st.st_blocks >= 0);
    total += (uint64_t)st.st_blocks * 512u;
#endif
    if (history_shm && !strcmp(paths[i], ADMISSION_DB ".ordinary-history-shm"))
      *history_shm = total - previous;
  }
  return total;
}

static void admission_trial(const char *mode) {
  if (!strcmp(mode, "optional")) {
    admission_optional_check();
    return;
  }
  static AdmissionWrite writes[4096];
  EdrConfig cfg = {0};
  EdrEvidenceCachePolicy p = EDR_EVIDENCE_CACHE_POLICY_DEFAULT;
  unsigned ms, allow, n;
  assert(scanf("%u %u %u", &ms, &allow, &n) == 3 && n > 0 && n <= 4096);
  assert(ms <= EDR_ORDINARY_WRITE_MAX_MS && allow <= 1);
  int active = !strcmp(mode, "active"), replay = !strcmp(mode, "replay");
  int stress = !strcmp(mode, "all-truncated"), single = !strcmp(mode, "truncated");
  assert(active || replay || stress || single ||
         !strcmp(mode, "no-key") || !strcmp(mode, "changed") || !strcmp(mode, "ordinary"));
  for (unsigned i = 0; i < n; ++i) {
    AdmissionWrite *w = &writes[i];
    long long t;
    assert(scanf("%u %u %lld %u %u", &w->generation, &w->run, &t, &w->cmd_bytes, &w->id_bytes) == 5);
    assert(t >= 0 && t <= 1800 * HISTORY_NS && w->generation && w->generation <= n);
    w->ns = t;
    w->truncated = stress || (single && i == n - 2);
    assert(!i || t > writes[i - 1].ns);
  }
  const unsigned target = writes[n - 1].generation;
  const int64_t t = transition_stamp() - 3 * HISTORY_NS;
  const int64_t base = t - HISTORY_NS - writes[n - 1].ns;
  const int64_t alert = active ? t - 2 * HISTORY_NS : t;
  unsigned protected_count = 0;
  for (unsigned i = 0; i < n; ++i) writes[i].ns += base;
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  history_v2_configure(&cfg);
  assert(!history_v2_exists(ADMISSION_DB) && !history_v2_exists(ADMISSION_DB ".ordinary-history"));
  p.configured = true;
  p.include_runtime_writes = allow;
  p.file_write_coalesce_ms = ms;
  edr_local_evidence_cache_apply_policy(&p);
  assert(!edr_local_evidence_cache_open_with_policy(ADMISSION_DB, 16, 1, 4));
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  admission_actor(r, &writes[n - 1], n, target, "witness");
  r->file_key = 999990;
  r->event_time_ns = alert - HISTORY_NS * 2;
  strcpy(r->file_path, "C:/Documents/required-before.txt");
  strcpy(r->event_id, "required-before");
  edr_local_evidence_cache_record_behavior(r);
  /* The same writes either precede a delayed alert or follow an active one. */
  if (active) history_trigger(r, alert);
  EdrEvidenceCacheStatus before, after;
  edr_local_evidence_cache_get_status(&before);
  unsigned retained = 0;
  for (unsigned first = 0; first < n;) {
    unsigned end = first;
    do {
      admission_actor(r, &writes[end], end, target, mode);
      if (active && writes[end].generation == target) {
        assert(writes[end].ns > alert);
        ++protected_count;
      }
      edr_local_evidence_cache_record_behavior(r);
      if (replay) edr_local_evidence_cache_record_behavior(r);
    } while (++end < n && writes[end].run == writes[first].run);
    retained += admission_read(r, writes, first, end, target, mode, ms);
    first = end;
  }
  edr_local_evidence_cache_get_status(&after);
  const uint64_t skipped = after.ordinary_reasons[EDR_EVIDENCE_POLICY_FILTERED] -
                           before.ordinary_reasons[EDR_EVIDENCE_POLICY_FILTERED];
  const uint64_t hot = after.hot_ring_ingested - before.hot_ring_ingested;
  /* Later snapshots include the post-event or a freshly reopened cache. */
  const uint64_t evicted = after.hot_ring_evictions - before.hot_ring_evictions;
  assert(skipped + hot == n * (1u + replay));
  unsigned truncated = stress ? n : single ? 1u : 0u;
  assert(hot == (truncated ? truncated : allow ? n * (1u + replay) - protected_count : 0u));
  assert(before.candidate_requests == after.candidate_requests);
  if (!active) history_trigger(r, alert);
  admission_actor(r, &writes[n - 1], n, target, "witness");
  r->event_time_ns = t + HISTORY_NS;
  r->file_key = 999991;
  strcpy(r->event_id, "required-after");
  strcpy(r->file_path, "C:/Documents/required-after.txt");
  edr_local_evidence_cache_record_behavior(r);
  /* Flush the last ordinary batch through the same consumer. */
  char post_result[4096];
  assert(!edr_local_evidence_cache_query_ordinary_history_receipt_json(
      "t", "ep", r->pid, r->process_start_key, r->process_creation_filetime_100ns,
      r->event_time_ns, r->event_time_ns, 1, post_result, sizeof(post_result)));
  assert(strstr(post_result, "required-after.txt"));
  const char *engine = getenv("EDR_ORDINARY_HISTORY_ENGINE");
  int dual = engine && !strcmp(engine, "dual");
  edr_local_evidence_cache_get_status(&after);
  uint64_t committed = after.ordinary_history_segment_used;
  uint64_t reserved = after.ordinary_history_segment_bytes;
  if (dual) {
    assert(!strcmp(after.ordinary_history_engine, "dual") && after.ordinary_history_open);
    assert(!after.ordinary_history_engine_error[0] && committed && committed <= reserved);
  }
  uint64_t open_bytes = admission_allocated(NULL), closed_shm = 0, reopened_shm = 0;
  edr_local_evidence_cache_close();
  uint64_t closed_bytes = admission_allocated(&closed_shm);

  assert(!edr_local_evidence_cache_open_with_policy(ADMISSION_DB, 16, 1, 4));
  unsigned recovered = 0;
  for (unsigned first = 0; first < n;) {
    unsigned end = first + 1;
    while (end < n && writes[end].run == writes[first].run) ++end;
    recovered += admission_read(r, writes, first, end, target, mode, ms);
    first = end;
  }
  assert(retained == recovered);
  if (dual) {
    edr_local_evidence_cache_get_status(&after);
    assert(!strcmp(after.ordinary_history_engine, "dual") && !after.ordinary_history_engine_error[0]);
    assert(after.ordinary_history_segment_used == committed && after.ordinary_history_segment_bytes == reserved);
  }
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  file_write_mode = 1;
  cJSON *answer = history_alert_answer(key, alert, 8192, 0);
  const cJSON *rows = cJSON_GetObjectItemCaseSensitive(answer, "rows"), *row;
  unsigned pre = 0, post = 0, optional = 0;
  cJSON_ArrayForEach(row, rows) {
    const char *path = fixture_string(row, "file_path");
    if (!strcmp(path, "C:/Documents/required-before.txt")) ++pre;
    else if (!strcmp(path, "C:/Documents/required-after.txt")) ++post;
    else if (strstr(path, "StartupProfileData-NonInteractive")) ++optional;
  }
  fprintf(stderr, "checks mode=%s before=%u after=%u runtime=%u hot=%llu\n", mode, pre, post, optional, (unsigned long long)hot);
  if (stress) {
    fprintf(stderr, "incomplete-source stress, mixed query cut=%d evictions=%llu\n",
        cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(answer, "output_truncated")),
        (unsigned long long)evicted);
  }
  assert(pre == 1 && post == 1 && !!optional == (truncated || (allow && !active)));
  cJSON_Delete(answer);
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();
  uint64_t reopened = admission_allocated(&reopened_shm);
  assert(closed_bytes - closed_shm == reopened - reopened_shm);
  edr_command_bind_config(NULL);
  free(r);
  printf("{\"segment_used\":%llu,\"segment_reserved\":%llu,"
         "\"cache_open_allocated\":%llu,\"cache_closed_allocated\":%llu,"
         "\"cache_reopened_allocated\":%llu,\"history_shm_closed\":%llu,\"history_shm_reopened\":%llu,"
         "\"protected\":%u,\"inputs\":%u,\"main_filtered\":%llu,\"hot\":%llu,\"ordinary_rows\":%u,"
         "\"ordinary_actions\":%u,\"replayed\":%u,\"signed_before\":%u,\"signed_after\":%u,"
         "\"signed_runtime\":%u}\n", (unsigned long long)committed, (unsigned long long)reserved,
         (unsigned long long)open_bytes, (unsigned long long)closed_bytes,
         (unsigned long long)reopened, (unsigned long long)closed_shm, (unsigned long long)reopened_shm,
         protected_count, n * (1u + replay), (unsigned long long)skipped,
         (unsigned long long)hot, retained, n, replay ? n : 0u, pre, post, optional);
}
