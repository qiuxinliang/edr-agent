/* Optional local-only companion to the unchanged Security 4657 window facts. */
#if !defined(_WIN32) && !defined(EDR_REGISTRY_CONTENT_HOST_TEST_ONLY)
#error The portable registry content storage is restricted to the host replay fixture.
#endif
#define REGISTRY_CONTENT_TTL_NS INT64_C(14400000000000)
#define REGISTRY_CONTENT_FLUSH_NS UINT64_C(250000000)
#define REGISTRY_CONTENT_PRUNE_NS UINT64_C(60000000000)
#define REGISTRY_CONTENT_MAX_DB UINT64_C(1048576)
#define REGISTRY_CONTENT_RESERVE (3u * REGISTRY_CONTENT_MAX_DB)
#define REGISTRY_CONTENT_SUFFIX ".registry-content-pilot"
#define REGISTRY_CONTENT_APP_ID 1162105426 /* EDRR */
#define REGISTRY_CONTENT_BLOB_CAP 4096u
#define REGISTRY_CONTENT_MISSING UINT16_MAX
#define REGISTRY_CONTENT_CONFLICT -2

typedef struct {
  uint8_t identity[EDR_SHA256_DIGEST_LEN];
  int64_t timestamp_ns;
  uint8_t body[4u + 2u * EDR_REG_CAPTURE_TEXT_MAX];
  uint16_t bytes;
} RegistryContentSample;

static struct {
  sqlite3 *writer;
  char key[EDR_REGISTRY_CONTENT_KEY_MAX + 1u];
  char path[sizeof(s_status.path) + sizeof(REGISTRY_CONTENT_SUFFIX)];
  char primary[sizeof(s_status.path)];
  char legacy_file_store[sizeof(s_status.path) + 32u];
  uint64_t primary_limit, legacy_file_reserve, next_flush_ns, next_prune_ns;
  RegistryContentSample pending[8];
  unsigned count;
  int storage_failed;
} s_registry_content;

#ifdef _WIN32
static SRWLOCK s_registry_content_lock = SRWLOCK_INIT;
static int registry_content_try_lock(void) { return TryAcquireSRWLockExclusive(&s_registry_content_lock) != 0; }
static void registry_content_lock(void) { AcquireSRWLockExclusive(&s_registry_content_lock); }
static void registry_content_unlock(void) { ReleaseSRWLockExclusive(&s_registry_content_lock); }
#else
static pthread_mutex_t s_registry_content_lock = PTHREAD_MUTEX_INITIALIZER;
static int registry_content_try_lock(void) { return pthread_mutex_trylock(&s_registry_content_lock) == 0; }
static void registry_content_lock(void) { (void)pthread_mutex_lock(&s_registry_content_lock); }
static void registry_content_unlock(void) { (void)pthread_mutex_unlock(&s_registry_content_lock); }
#endif

static void registry_content_identity(uint8_t *digest, const char *tenant, const char *endpoint,
                                      uint32_t pid, uint64_t start, uint64_t birth, int64_t ts,
                                      uint64_t audit_id, const char *key, const char *name,
                                      const char *op) {
  EdrSha256Ctx hash;
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, EDR_REGISTRY_CONTENT_SCHEMA);
  candidate_digest_text(&hash, tenant);
  candidate_digest_text(&hash, endpoint);
  candidate_digest_u64(&hash, pid);
  candidate_digest_u64(&hash, start);
  candidate_digest_u64(&hash, birth);
  candidate_digest_u64(&hash, (uint64_t)ts);
  candidate_digest_u64(&hash, audit_id);
  candidate_digest_text(&hash, key);
  candidate_digest_text(&hash, name);
  candidate_digest_text(&hash, op);
  edr_sha256_final(&hash, digest);
}

static uint16_t registry_content_length(const EdrRegistryTransitionSide *side, const char *text) {
  if (!edr_registry_text_complete(side->status) || side->source_text_bytes > EDR_REG_CAPTURE_TEXT_MAX ||
      side->captured_text_bytes != side->source_text_bytes ||
      strlen(text) != side->captured_text_bytes || !manifest_utf8_valid(text))
    return REGISTRY_CONTENT_MISSING;
  return side->captured_text_bytes;
}

/* A metadata-only scope may infer an interval from process start and PID.
 * Private text additionally requires the source actor's exact image and a
 * generation proved alive at the observation (or known to exit afterward). */
static int registry_content_actor_matches(const EdrBehaviorRecord *r, const ProcessTreeEntry *actor) {
  const char *image = r->image_path_raw;
  const char *legacy_image = r->image_path_canonical[0] ? r->image_path_canonical : r->exe_path;
  uint64_t birth_ns;
  return r->event_time_ns > 0 && r->pid && r->registry_transition.content_actor_pid == r->pid &&
      image[0] && legacy_image[0] && manifest_utf8_valid(image) &&
      !edr_behavior_source_field_truncated(r, "source.image_path_raw") &&
      !edr_behavior_source_field_truncated(r, "source.image_path_canonical") &&
      !edr_behavior_source_field_truncated(r, "source.exe_path") &&
      actor->process_start_key && actor->start_time_ns &&
      generation_birth_unix_ns(actor->creation_filetime_100ns, &birth_ns) &&
      !actor->generation_conflict && birth_ns < (uint64_t)r->event_time_ns &&
      actor->start_time_ns < (uint64_t)r->event_time_ns &&
      (!actor->exit_time_ns || (uint64_t)r->event_time_ns < actor->exit_time_ns) &&
      actor->exe_path[0] && !(actor->source_truncation_mask & EDR_PTC_SOURCE_TRUNC_EXE_PATH) &&
      same_ci(image, actor->exe_path) && same_ci(legacy_image, actor->exe_path);
}

#ifdef _WIN32
static int registry_content_live_actor(const EdrBehaviorRecord *r, const ProcessTreeEntry *actor) {
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, r->pid);
  if (!process) return 0;
  uint64_t telemetry_birth = 0;
  char path[EDR_BR_STR_LONG];
  const int verified = edr_process_generation_validate_live(process, r->pid, actor->process_start_key,
          &telemetry_birth, NULL, 0) &&
      telemetry_birth == actor->creation_filetime_100ns &&
      edr_process_generation_prove_event_on_handle(process, telemetry_birth, (uint64_t)r->event_time_ns) &&
      edr_windows_process_image_path_utf8(process, path, sizeof(path)) &&
      edr_windows_utf8_path_compare_ci(path, r->image_path_raw) == EDR_WINDOWS_UTF8_PATH_COMPARE_MATCH;
  CloseHandle(process);
  return verified;
}
#endif

static int registry_content_eligible(const EdrBehaviorRecord *r) {
  if (!registry_transition_observed(r) || !r->registry_transition.content_identity_observed ||
      r->registry_transition.content_actor_pid != r->pid ||
      !r->registry_transition.record_id || !r->tenant_id[0] || !r->endpoint_id[0] ||
      !r->pid || r->collector_evidence_gate[0] || r->event_time_ns <= 0 ||
      !edr_registry_content_key_matches_policy(getenv(EDR_REGISTRY_CONTENT_KEY_ENV), r->reg_key_path) ||
      edr_behavior_source_field_truncated(r, "source.reg_key_path") ||
      edr_behavior_source_field_truncated(r, "source.reg_value_name") ||
      edr_behavior_source_field_truncated(r, "source.reg_op") ||
      (!r->reg_value_name[0] && !r->registry_transition.default_name_observed) ||
      (!edr_registry_text_complete(r->registry_transition.before.status) &&
       !edr_registry_text_complete(r->registry_transition.after.status)) ||
      evidence_cache_pressure_active()) return 0;
  EdrWindowsEventPolicy policy;
  edr_windows_event_policy_evaluate(r, &policy);
  return policy.applies && policy.high_value;
}

static EvidenceProcessGeneration registry_content_prepare_actor(const EdrBehaviorRecord *r) {
  const EvidenceProcessGeneration unknown = {0};
  ProcessTreeEntry actor;
  int verified = edr_pt_cache_snapshot_verified_at(r->pid, (uint64_t)r->event_time_ns, &actor) == 0;
  if ((!verified && edr_pt_cache_snapshot_at(r->pid, (uint64_t)r->event_time_ns, &actor) != 0) ||
      !registry_content_actor_matches(r, &actor) ||
      ((r->process_start_key || r->process_creation_filetime_100ns) &&
       (r->process_start_key != actor.process_start_key ||
        r->process_creation_filetime_100ns != actor.creation_filetime_100ns))) return unknown;
  if (verified && !actor.exit_time_observed)
    verified = (uint64_t)r->event_time_ns < actor.verified_alive_until_ns;
#ifdef _WIN32
  if (!verified) verified = registry_content_live_actor(r, &actor);
#endif
  /* This tuple labels only the encrypted companion. No PID history or
   * original record fields are modified by looking up a private actor. */
  return verified ? (EvidenceProcessGeneration){actor.process_start_key, actor.creation_filetime_100ns,
                                               actor.start_time_ns} : unknown;
}

static void registry_content_capture(const EdrBehaviorRecord *r, const EvidenceProcessGeneration *actor) {
  if (!s_registry_content.key[0] ||
      !edr_registry_content_key_equal(s_registry_content.key, r->reg_key_path) ||
      evidence_cache_pressure_active()) return;
  /* Preserve agreement with the ordinary event-time owner and reject a
   * conflict that became visible while the handle was being queried. */
  ProcessTreeEntry current;
  if (edr_pt_cache_snapshot_at(r->pid, (uint64_t)r->event_time_ns, &current) != 0 ||
      !registry_content_actor_matches(r, &current) ||
      current.process_start_key != actor->process_start_key ||
      current.creation_filetime_100ns != actor->creation_filetime_100ns) return;
  const uint16_t before = registry_content_length(&r->registry_transition.before, r->reg_old_value_data);
  const uint16_t after = registry_content_length(&r->registry_transition.after, r->reg_value_data);
  if ((before == REGISTRY_CONTENT_MISSING && after == REGISTRY_CONTENT_MISSING) ||
      !registry_content_try_lock()) return;
  if (s_registry_content.count < sizeof(s_registry_content.pending) / sizeof(s_registry_content.pending[0])) {
    RegistryContentSample *sample = &s_registry_content.pending[s_registry_content.count++];
    registry_content_identity(sample->identity, r->tenant_id, r->endpoint_id, r->pid, actor->process_start_key,
        actor->creation_filetime_100ns, r->event_time_ns, r->registry_transition.record_id,
        r->reg_key_path, r->reg_value_name, r->reg_op);
    sample->timestamp_ns = r->event_time_ns;
    sample->body[0] = (uint8_t)before;
    sample->body[1] = (uint8_t)(before >> 8);
    sample->body[2] = (uint8_t)after;
    sample->body[3] = (uint8_t)(after >> 8);
    sample->bytes = 4u;
    if (before != REGISTRY_CONTENT_MISSING) {
      memcpy(sample->body + sample->bytes, r->reg_old_value_data, before);
      sample->bytes += before;
    }
    if (after != REGISTRY_CONTENT_MISSING) {
      memcpy(sample->body + sample->bytes, r->reg_value_data, after);
      sample->bytes += after;
    }
  }
  registry_content_unlock();
}

static int registry_content_integer(sqlite3 *db, const char *sql, int expected) {
  sqlite3_stmt *st = NULL;
  int valid = sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
      sqlite3_column_int(st, 0) == expected && sqlite3_step(st) == SQLITE_DONE;
  sqlite3_finalize(st);
  return valid;
}

#ifndef _WIN32
/* The non-Windows replay uses the same storage contract with a private file.
 * Security 4657 is only collected natively on Windows. */
static int registry_content_private_file(const char *path, int create) {
  int fd = open(path, O_RDONLY | O_NOFOLLOW);
  if (fd < 0 && errno == ENOENT && create)
    fd = open(path, O_RDWR | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  if (fd < 0) return 0;
  struct stat st;
  const int valid = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) &&
      st.st_uid == geteuid() && (st.st_mode & 077) == 0 && st.st_nlink == 1;
  return close(fd) == 0 && valid;
}
#endif

static int registry_content_open_db(sqlite3 **db, int writing) {
  int flags = writing ? SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE : SQLITE_OPEN_READONLY;
#ifdef SQLITE_OPEN_NOFOLLOW
  flags |= SQLITE_OPEN_NOFOLLOW;
#endif
#ifndef _WIN32
  if (!registry_content_private_file(s_registry_content.path, writing)) return 0;
#endif
  if (sqlite3_open_v2(s_registry_content.path, db, flags, NULL) != SQLITE_OK ||
      sqlite3_exec(*db, "PRAGMA trusted_schema=OFF;PRAGMA temp_store=MEMORY;", NULL, NULL, NULL) != SQLITE_OK)
    return 0;
  if (writing) {
    /* Preserve original facts under pressure. The optional database is capped
     * at one MiB, uses an on-disk rollback journal, and erases expired cells. */
    if (sqlite3_exec(*db, "PRAGMA page_size=4096;PRAGMA journal_mode=DELETE;"
        "PRAGMA synchronous=FULL;PRAGMA secure_delete=ON;", NULL, NULL, NULL) != SQLITE_OK ||
        !registry_content_integer(*db, "PRAGMA page_size", 4096) ||
        !registry_content_integer(*db, "PRAGMA max_page_count=256", 256)) return 0;
    sqlite3_stmt *mode = NULL;
    int rollback_journal = sqlite3_prepare_v2(*db, "PRAGMA journal_mode", -1, &mode, NULL) == SQLITE_OK &&
        sqlite3_step(mode) == SQLITE_ROW && sqlite3_column_type(mode, 0) == SQLITE_TEXT &&
        !strcmp((const char *)sqlite3_column_text(mode, 0), "delete");
    sqlite3_finalize(mode);
    if (!rollback_journal) return 0;
    if (registry_content_integer(*db, "PRAGMA application_id", 0)) {
      if (!registry_content_integer(*db, "SELECT count(*) FROM sqlite_master", 0) ||
          sqlite3_exec(*db, "BEGIN IMMEDIATE;"
            "PRAGMA application_id=1162105426;"
            "CREATE TABLE registry_content(identity BLOB PRIMARY KEY NOT NULL,ts INTEGER NOT NULL,body BLOB);"
            "CREATE INDEX registry_content_expiry ON registry_content(ts);COMMIT;", NULL, NULL, NULL) != SQLITE_OK)
        return 0;
    }
  }
  return registry_content_integer(*db, "PRAGMA application_id", REGISTRY_CONTENT_APP_ID);
}

static int registry_content_step(sqlite3 *db, const char *sql, const uint8_t *identity,
                                 int64_t timestamp, const void *body, int bytes) {
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(db, sql, -1, &st, NULL);
  if (rc == SQLITE_OK)
    rc = identity ? sqlite3_bind_blob(st, 1, identity, EDR_SHA256_DIGEST_LEN, SQLITE_STATIC) :
                    sqlite3_bind_int64(st, 1, timestamp);
  if (rc == SQLITE_OK && body) rc = sqlite3_bind_int64(st, 2, timestamp);
  if (rc == SQLITE_OK && body) rc = sqlite3_bind_blob(st, 3, body, bytes, SQLITE_STATIC);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  sqlite3_finalize(st);
  return rc == SQLITE_DONE;
}

static int registry_content_get(sqlite3 *db, const uint8_t *identity, int64_t timestamp,
                                uint8_t *plain, size_t cap) {
  if (!db) return 0;
  sqlite3_stmt *st = NULL;
  int rc = -1;
  if (sqlite3_prepare_v2(db, "SELECT body FROM registry_content WHERE identity=?1 AND ts=?2",
      -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_blob(st, 1, identity, EDR_SHA256_DIGEST_LEN, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_int64(st, 2, timestamp) != SQLITE_OK) goto done;
  const int step = sqlite3_step(st);
  if (step == SQLITE_DONE) { rc = 0; goto done; }
  if (step != SQLITE_ROW) goto done;
  if (sqlite3_column_type(st, 0) == SQLITE_NULL) { rc = REGISTRY_CONTENT_CONFLICT; goto done; }
  if (sqlite3_column_type(st, 0) != SQLITE_BLOB) goto done;
  const void *body = sqlite3_column_blob(st, 0);
  const int bytes = sqlite3_column_bytes(st, 0);
  if (!body || bytes <= 0 || (unsigned)bytes > REGISTRY_CONTENT_BLOB_CAP) goto done;
#ifdef _WIN32
  /* DPAPI under the service account authenticates the content and binds it
   * to this exact observation. The database and its journal hold ciphertext. */
  DATA_BLOB encoded = {(DWORD)bytes, (BYTE *)body};
  DATA_BLOB entropy = {EDR_SHA256_DIGEST_LEN, (BYTE *)identity}, decoded = {0};
  if (!CryptUnprotectData(&encoded, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &decoded)) goto done;
  if (decoded.cbData >= 4u && decoded.cbData <= cap) {
    rc = (int)decoded.cbData;
    memcpy(plain, decoded.pbData, decoded.cbData);
  }
  SecureZeroMemory(decoded.pbData, decoded.cbData);
  LocalFree(decoded.pbData);
#else
  if (bytes >= 4 && (size_t)bytes <= cap) {
    rc = bytes;
    memcpy(plain, body, (size_t)bytes);
  }
#endif
done:
  sqlite3_finalize(st);
  return rc;
}

static int registry_content_save(sqlite3 *db, const RegistryContentSample *sample) {
  const char *insert = "INSERT INTO registry_content VALUES(?1,?2,?3) ON CONFLICT(identity) DO NOTHING";
  uint8_t previous[sizeof(sample->body)];
  int n = registry_content_get(db, sample->identity, sample->timestamp_ns, previous, sizeof(previous));
  if (n == REGISTRY_CONTENT_CONFLICT) return 1;
  if (n < 0) return 0;
  if (n > 0) {
    int same = n == sample->bytes && memcmp(previous, sample->body, sample->bytes) == 0;
    memset(previous, 0, sizeof(previous));
    /* A conflicting replay never replaces the first observation or returns
     * either version. Mark only this identity unavailable until expiry. */
    return same || registry_content_step(db, "UPDATE registry_content SET body=NULL WHERE identity=?1",
                                         sample->identity, 0, NULL, 0);
  }
#ifdef _WIN32
  DATA_BLOB plain = {sample->bytes, (BYTE *)sample->body};
  DATA_BLOB entropy = {EDR_SHA256_DIGEST_LEN, (BYTE *)sample->identity}, encoded = {0};
  if (!CryptProtectData(&plain, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &encoded)) return 0;
  int saved = encoded.cbData <= REGISTRY_CONTENT_BLOB_CAP &&
      registry_content_step(db, insert, sample->identity, sample->timestamp_ns, encoded.pbData, (int)encoded.cbData);
  LocalFree(encoded.pbData);
  return saved;
#else
  return registry_content_step(db, insert, sample->identity, sample->timestamp_ns, sample->body, sample->bytes);
#endif
}

static uint64_t registry_content_store_bytes(const char *path) {
  if (!path[0]) return 0;
  char companion[sizeof(s_registry_content.legacy_file_store) + sizeof("-journal")];
  const char *const suffixes[] = {"-wal", "-shm", "-journal"};
  uint64_t used = path_size_bytes(path);
  for (size_t i = 0; i < sizeof(suffixes) / sizeof(suffixes[0]); ++i) {
    const int n = snprintf(companion, sizeof(companion), "%s%s", path, suffixes[i]);
    if (n < 0 || (size_t)n >= sizeof(companion)) return UINT64_MAX;
    used = edr_storage_add_bytes(used, path_size_bytes(companion));
  }
  return used;
}

static int registry_content_headroom(void) {
  uint64_t used = registry_content_store_bytes(s_registry_content.primary);
  used = edr_storage_add_bytes(used, registry_content_store_bytes(s_registry_content.path));
  used = edr_storage_add_bytes(used, registry_content_store_bytes(s_registry_content.legacy_file_store));
  /* All paths are siblings of the main DB. Keep the older file pilot's
   * future physical allowance available after an optional registry write. */
  const uint64_t reserve = REGISTRY_CONTENT_RESERVE + s_registry_content.legacy_file_reserve;
  return !evidence_cache_pressure_active() && s_registry_content.primary_limit >= reserve &&
      used <= s_registry_content.primary_limit - reserve &&
      optional_pilot_physical_admit(s_registry_content.path, reserve) == 0;
}

static void registry_content_flush_locked(uint64_t now_mono) {
  if (!s_registry_content.path[0] || now_mono < s_registry_content.next_flush_ns) return;
  int prune = now_mono >= s_registry_content.next_prune_ns;
  if (!s_registry_content.count && (!prune || !path_size_bytes(s_registry_content.path))) return;
  s_registry_content.next_flush_ns = now_mono + REGISTRY_CONTENT_FLUSH_NS;
  if (prune) s_registry_content.next_prune_ns = now_mono + REGISTRY_CONTENT_PRUNE_NS;
  int64_t source_now = now_unix_ns();
  if (source_now <= REGISTRY_CONTENT_TTL_NS || !registry_content_headroom()) goto finish;
  if (!s_registry_content.writer && !registry_content_open_db(&s_registry_content.writer, 1)) goto failed;
  sqlite3 *db = s_registry_content.writer;
  const int64_t cutoff = source_now - REGISTRY_CONTENT_TTL_NS;
  int ok = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) == SQLITE_OK;
  if (ok && prune)
    ok = registry_content_step(db, "DELETE FROM registry_content WHERE rowid IN "
        "(SELECT rowid FROM registry_content WHERE ts<?1 ORDER BY ts LIMIT 32)", NULL, cutoff, NULL, 0);
  for (unsigned i = 0; ok && i < s_registry_content.count; ++i) {
    const RegistryContentSample *sample = &s_registry_content.pending[i];
    if (sample->timestamp_ns >= cutoff && sample->timestamp_ns <= source_now + INT64_C(1000000000))
      ok = registry_content_save(db, sample);
  }
  if (ok && sqlite3_exec(db, "COMMIT", NULL, NULL, NULL) == SQLITE_OK) {
    s_registry_content.storage_failed = 0;
    goto finish;
  }
  (void)sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
failed:
  if (s_registry_content.writer) sqlite3_close(s_registry_content.writer);
  s_registry_content.writer = NULL;
  if (!s_registry_content.storage_failed)
    fprintf(stderr, "[registry-content-pilot] private storage unavailable\n");
  s_registry_content.storage_failed = 1;
finish:
  memset(s_registry_content.pending, 0, sizeof(s_registry_content.pending));
  s_registry_content.count = 0;
}

static void registry_content_pilot_open(void) {
  const char *key = getenv(EDR_REGISTRY_CONTENT_KEY_ENV);
  const int enabled = edr_registry_content_key_valid(key);
  if (key && *key && !enabled)
    fprintf(stderr, "[registry-content-pilot] expected one complete canonical HKLM or HKU key\n");
  registry_content_lock();
  snprintf(s_registry_content.path, sizeof(s_registry_content.path), "%s%s", s_status.path, REGISTRY_CONTENT_SUFFIX);
  if (enabled || path_size_bytes(s_registry_content.path)) {
    if (enabled) copy_s(s_registry_content.key, sizeof(s_registry_content.key), key);
    copy_s(s_registry_content.primary, sizeof(s_registry_content.primary), s_status.path);
    s_registry_content.primary_limit = sqlite_capacity_live_target();
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
    /* Both cache owners are opening on this same main-cache lifecycle turn. */
    if (atomic_load(&s_file_history_enabled)) {
      copy_s(s_registry_content.legacy_file_store, sizeof(s_registry_content.legacy_file_store), s_file_history.path);
      s_registry_content.legacy_file_reserve = FILE_HISTORY_PHYSICAL_RESERVE;
    }
#endif
  } else {
    s_registry_content.path[0] = 0;
  }
  registry_content_unlock();
}

static void registry_content_pilot_close(void) {
  registry_content_lock();
  s_registry_content.next_flush_ns = 0;
  registry_content_flush_locked(edr_monotonic_ns());
  if (s_registry_content.writer) sqlite3_close(s_registry_content.writer);
  memset(&s_registry_content, 0, sizeof(s_registry_content));
  registry_content_unlock();
}

void edr_local_evidence_cache_poll_registry_content_pilot(void) {
  if (!registry_content_try_lock()) return;
  registry_content_flush_locked(edr_monotonic_ns());
  registry_content_unlock();
}
