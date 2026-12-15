/* The candidate and its chain link always commit together. After SQLite
 * rolls a new owner back for lack of space, keep a small encrypted intent in
 * the same pager, if it still fits. It is not a candidate, query result or
 * delivery acknowledgement. The trigger also fences older client writers.
 * All callers hold the evidence-cache mutex. */
enum { PENDING_MAX_OWNERS = 16, PENDING_MAX_POST = 64, PENDING_MAX_RAW = 128 * 1024, PENDING_MAX_FRAME = 3760 };

typedef struct {
  char id[160], source[EDR_BR_ID_LEN], tenant[64], endpoint[128];
  uint32_t pid, ppid;
  uint64_t key, birth, parent_key, parent_birth;
  int missing;
  int64_t from, until;
  char reason[sizeof(s_status.last_error)];
} PendingOwnerScope;
static PendingOwnerScope s_pending_owners[PENDING_MAX_OWNERS];

static int pending_owner_replay(const char *id) {
  for (unsigned i = 0; i < s_pending_owner_count; ++i) {
    if (!strcmp(id, s_pending_owners[i].id)) {
      set_error(s_pending_owners[i].reason);
      s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
      return 1;
    }
  }
  return 0;
}

static const char *pending_text(const cJSON *o, const char *key) {
  return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(o, key));
}

static int pending_number(const cJSON *o, const char *key, uint64_t *out) {
  const char *p = pending_text(o, key);
  if (!p) return 0;
  if (!strcmp(p, "0")) {
    *out = 0;
    return 1;
  }
  return sqlite_decimal_u64(p, out);
}

static void pending_aad(const char *id, uint8_t aad[EDR_SHA256_DIGEST_LEN]) {
  EdrSha256Ctx hash;
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, "edr.p0.pending-owner.v1");
  candidate_digest_text(&hash, id);
  edr_sha256_final(&hash, aad);
}

/* Bind the exact identity, manifest, deadlines and post facts as a unit.
 * Refuse unprotected storage even if ordinary-history encryption is off. */
static int pending_seal(const char *id, const cJSON *packet, uint8_t *box) {
  int bytes = 0;
  char *raw = cJSON_PrintUnformatted(packet);
  if (!raw) return 0;
  size_t size = strlen(raw);
  if (size <= PENDING_MAX_RAW && evidence_field_crypto_ensure_key_locked() == 1) {
    uint8_t frame[PENDING_MAX_FRAME], aad[EDR_SHA256_DIGEST_LEN];
    pending_aad(id, aad);
    size_t n = ZSTD_compress(frame, sizeof(frame), raw, size, 3);
    if (!ZSTD_isError(n) && p0_script_box(1, aad, frame, (int)n, box)) bytes = (int)n + 28;
    OPENSSL_cleanse(frame, sizeof(frame));
  }
  OPENSSL_cleanse(raw, size);
  cJSON_free(raw);
  return bytes;
}

static cJSON *pending_read(const char *id, const uint8_t *box, int bytes) {
  if (!box || bytes <= 28 || bytes > PENDING_MAX_FRAME + 28 || evidence_field_crypto_load_key_locked(0) != 1)
    return NULL;
  uint8_t frame[PENDING_MAX_FRAME], aad[EDR_SHA256_DIGEST_LEN];
  pending_aad(id, aad);
  cJSON *packet = NULL;
  int n = bytes - 28;
  if (p0_script_box(0, aad, box, n, frame)) {
    unsigned long long size = ZSTD_getFrameContentSize(frame, (size_t)n);
    if (size > 0 && size <= PENDING_MAX_RAW) {
      char *raw = malloc((size_t)size + 1u);
      if (raw) {
        if (ZSTD_decompress(raw, (size_t)size, frame, (size_t)n) == size) {
          raw[size] = 0;
          packet = cJSON_ParseWithOpts(raw, NULL, 1);
        }
        OPENSSL_cleanse(raw, (size_t)size);
        free(raw);
      }
    }
  }
  OPENSSL_cleanse(frame, sizeof(frame));
  if (!cJSON_IsArray(packet) || cJSON_GetArraySize(packet) > PENDING_MAX_POST + 1 ||
      !cJSON_IsObject(cJSON_GetArrayItem(packet, 0))) {
    cJSON_Delete(packet);
    return NULL;
  }
  return packet;
}

static int pending_write(const char *id, cJSON *packet, int first) {
  uint8_t box[PENDING_MAX_FRAME + 28];
  int bytes = pending_seal(id, packet, box);
  if (!bytes) return -1;
  sqlite3_stmt *st = NULL;
  const char *sql = first ? "INSERT INTO p0_pending_owner_v1(owner,packet) SELECT ?1,?2 "
                            "WHERE NOT EXISTS(SELECT 1 FROM p0_pending_owner_v1 WHERE owner=?1) "
                            "AND (SELECT count(*) FROM p0_pending_owner_v1)<?3"
                          : "UPDATE p0_pending_owner_v1 SET packet=?2 WHERE owner=?1";
  int ok = sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK &&
           sqlite3_bind_text(st, 1, id, -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_blob(st, 2, box, bytes, SQLITE_STATIC) == SQLITE_OK &&
           (!first || sqlite3_bind_int(st, 3, PENDING_MAX_OWNERS) == SQLITE_OK) &&
           sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s_db) == 1;
  sqlite3_finalize(st);
  return ok && !sqlite_live_size_over_limit((uint64_t)s_status.max_db_mb * 1024u * 1024u) &&
                 !sqlite_commit_candidate_transaction()
             ? 0
             : -1;
}

/* Explicit fields only. Never persist a native structure, padding, pointers
 * or unrelated script data. The same field list bounds the decode. */
#define PENDING_TEXT_FIELDS(X)                                                                                    \
  X(event_id)                                                                                                     \
  X(tenant_id) X(endpoint_id) X(process_name) X(cmdline) X(exe_path) X(exe_hash) X(process_generation_source)     \
      X(source_completeness) X(source_truncated_fields) X(username) X(domain) X(user_sid) X(logon_id)             \
          X(identity_source) X(identity_quality) X(detection_context) X(parent_name) X(parent_path)               \
              X(parent_cmdline) X(parent_resolution_source) X(parent_resolution_status)
#define PENDING_NUMBER_FIELDS(X)                                                                                  \
  X(ppid)                                                                                                         \
  X(parent_process_start_key) X(parent_process_creation_filetime_100ns) X(pid) X(process_start_key)               \
      X(process_creation_filetime_100ns) X(event_time_ns) X(priority) X(parent_pid_state)

static void pending_watch(PendingOwnerScope *w, const EdrBehaviorRecord *r, const char *id,
                          int64_t until, const char *reason, int missing) {
  copy_s(w->reason, sizeof(w->reason), reason);
  copy_s(w->id, sizeof(w->id), id);
  copy_s(w->source, sizeof(w->source), r->event_id);
  copy_s(w->tenant, sizeof(w->tenant), r->tenant_id);
  copy_s(w->endpoint, sizeof(w->endpoint), r->endpoint_id);
  w->pid = r->pid;
  w->from = r->event_time_ns;
  w->until = until;
  w->key = r->process_start_key;
  w->birth = r->process_creation_filetime_100ns;
  w->ppid = r->ppid;
  w->parent_key = r->parent_process_start_key;
  w->parent_birth = r->parent_process_creation_filetime_100ns;
  w->missing = missing;
}

static void pending_owner_freeze(const EdrBehaviorRecord *r, const char *id, const char *manifest, int64_t until,
                                 uint32_t pre_count, int activation_gap,
                                 const RetainedAlertParentContext *parent) {
  if (s_pending_owner_count >= PENDING_MAX_OWNERS || !sqlite3_get_autocommit(s_db) || !r->event_id[0] ||
      !r->tenant_id[0] || !r->endpoint_id[0] || !r->process_start_key || !r->process_creation_filetime_100ns ||
      !r->pid || r->event_time_ns <= 0 || r->type != EDR_EVENT_PROCESS_CREATE ||
      (r->ppid && !record_parent_context_proven(r)) || until <= r->event_time_ns)
    return;
  char reason[sizeof(s_status.last_error)];
  copy_s(reason, sizeof(reason), s_status.last_error);
  uint64_t floor_ms = s_retention_clock.pending_ms;
  char *initial = NULL;
  cJSON *packet = cJSON_CreateArray(), *o = cJSON_CreateObject();
  if (!packet || !o || !cJSON_AddItemToArray(packet, o)) {
    cJSON_Delete(o);
    goto done;
  }
  if (!manifest) {
    int unchanged = 0;
    if (build_context_manifest_json(r, id, pre_count, until, &initial, &unchanged) || !initial || unchanged)
      goto done;
    manifest = initial;
  }
#define SAVE_TEXT(f)                                                                                              \
  if (!manifest_add_text(o, #f, r->f)) goto done;
#define SAVE_NUMBER(f)                                                                                            \
  if (!manifest_add_u64_text(o, #f, r->f)) goto done;
  PENDING_TEXT_FIELDS(SAVE_TEXT)
  PENDING_NUMBER_FIELDS(SAVE_NUMBER)
#undef SAVE_TEXT
#undef SAVE_NUMBER
  if (!manifest_add_text(o, "first_error", reason) ||
      !manifest_add_text(o, "manifest", manifest) || !manifest_add_u64_text(o, "until", until) ||
      !manifest_add_u64_text(o, "mono", edr_monotonic_ns()) || !manifest_add_u64_text(o, "floor", floor_ms) ||
      !manifest_add_u64_text(
          o, "parent_ms",
          parent && parent->parent_known ? (uint64_t)s_status.selected_retention_hours * 3600000u : 0) ||
      !manifest_add_u64_text(o, "pre", pre_count) || !manifest_add_u64_text(o, "activation", activation_gap) ||
      !manifest_add_u64_text(o, "direct", parent != NULL) ||
      !manifest_add_u64_text(o, "subject_unavailable", parent && parent->subject_command_unavailable) ||
      !manifest_add_u64_text(o, "parent_unavailable", parent && parent->parent_command_unavailable))
    goto done;
  if (!sqlite_database_write_allow(16384) || exec_sql("BEGIN IMMEDIATE;") || sqlite_retention_clock_stage() ||
      exec_sql(
          "CREATE TABLE IF NOT EXISTS p0_pending_owner_v1("
          "id INTEGER PRIMARY KEY,owner TEXT NOT NULL,packet BLOB NOT NULL,missing INTEGER NOT NULL DEFAULT 0);"
          "CREATE TRIGGER IF NOT EXISTS p0_pending_owner_fence_v1 BEFORE INSERT ON p0_candidates "
          "WHEN EXISTS(SELECT 1 FROM p0_pending_owner_v1 WHERE owner=NEW.candidate_id) "
          "BEGIN SELECT RAISE(ABORT,'first retention pending'); END;") ||
      pending_write(id, packet, 1))
    goto done;
  pending_watch(&s_pending_owners[s_pending_owner_count++], r, id, until, reason, 0);
done:
  if (!sqlite3_get_autocommit(s_db)) sqlite_rollback_silent();
  cJSON_free(initial);
  cJSON_Delete(packet);
  set_error(reason);
  s_persistence_failure = EDR_EVIDENCE_FAILURE_STORAGE;
}

static int pending_append(const PendingOwnerScope *w, const EdrBehaviorRecord *r) {
  cJSON *packet = NULL;
  sqlite3_stmt *st = NULL;
  char *post = NULL;
  int rc = -1;
  if (!sqlite3_get_autocommit(s_db) || !sqlite_database_write_allow(16384) || exec_sql("BEGIN IMMEDIATE;"))
    return -1;
  if (sqlite3_prepare_v2(s_db, "SELECT packet FROM p0_pending_owner_v1 WHERE owner=?1", -1, &st,
                         NULL) == SQLITE_OK &&
      sqlite3_bind_text(st, 1, w->id, -1, SQLITE_STATIC) == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW)
    packet = pending_read(w->id, sqlite3_column_blob(st, 0), sqlite3_column_bytes(st, 0));
  sqlite3_finalize(st);
  if (!packet || build_post_context_manifest_template_json(r, &post)) goto done;
  int count = cJSON_GetArraySize(packet);
  for (int i = 1; i < count; ++i) {
    const char *stored = cJSON_GetStringValue(cJSON_GetArrayItem(packet, i));
    if (!stored) goto done;
    if (!strcmp(stored, post)) {
      rc = 1;
      goto done;
    }
  }
  if (count > PENDING_MAX_POST) goto done;
  cJSON *text = cJSON_CreateString(post);
  if (!text || !cJSON_AddItemToArray(packet, text)) {
    cJSON_Delete(text);
    goto done;
  }
  rc = pending_write(w->id, packet, 0);
done:
  if (!sqlite3_get_autocommit(s_db)) sqlite_rollback_silent();
  cJSON_free(post);
  cJSON_Delete(packet);
  return rc;
}

static int pending_mark_gap(const char *id) {
  sqlite3_stmt *st = NULL;
  int ok = sqlite3_get_autocommit(s_db) && sqlite_database_write_allow(4096) &&
           sqlite3_prepare_v2(s_db, "UPDATE p0_pending_owner_v1 SET missing=1 WHERE owner=?", -1, &st,
                              NULL) == SQLITE_OK &&
           sqlite3_bind_text(st, 1, id, -1, SQLITE_STATIC) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE &&
           sqlite3_changes(s_db) == 1;
  sqlite3_finalize(st);
  if (!ok) set_error("pending owner post and gap write unavailable");
  return ok;
}

static int pending_generation_matches(const PendingOwnerScope *w, uint32_t pid,
                                      const EvidenceProcessGeneration *generation) {
  return (pid == w->pid && generation->process_start_key == w->key &&
          generation->creation_filetime_100ns == w->birth) ||
         (w->ppid && pid == w->ppid && generation->process_start_key == w->parent_key &&
          generation->creation_filetime_100ns == w->parent_birth);
}

static void pending_owner_observe(const EdrBehaviorRecord *r, EvidenceWriteClass write_class) {
  EvidenceProcessGeneration actor, parent;
  int have_actor = record_process_generation(r, &actor);
  int have_parent = record_parent_generation(r, &parent);
  for (unsigned i = 0; i < s_pending_owner_count; ++i) {
    PendingOwnerScope *w = &s_pending_owners[i];
    if (r->event_time_ns < w->from || r->event_time_ns > w->until || strcmp(w->tenant, r->tenant_id) ||
        strcmp(w->endpoint, r->endpoint_id) || !strcmp(w->source, r->event_id))
      continue;
    /* The normal window also covers the proven parent and children. Mark
     * the missing relation or script supplement without granting new scope. */
    int subject = have_actor && r->pid == w->pid && actor.process_start_key == w->key &&
                  actor.creation_filetime_100ns == w->birth;
    if (!(have_actor && pending_generation_matches(w, r->pid, &actor)) &&
        !(have_parent && pending_generation_matches(w, r->ppid, &parent)))
      continue;
    uint32_t units = 0;
    int result = subject && r->event_id[0] && sqlite_write_budget_allow(1u, write_class, &units)
                     ? pending_append(w, r) : -1;
    if (result && units && sqlite3_get_autocommit(s_db)) sqlite_write_budget_release(units, s_write_budget_minute);
    if ((result < 0 || r->type == EDR_EVENT_SCRIPT_POWERSHELL) && !w->missing && pending_mark_gap(w->id)) {
      w->missing = 1;
      set_error("pending owner post unavailable; partial evidence retained");
    }
  }
}

/* Replay through the same fact and reference writers inside the candidate
 * transaction. Never activate a window or advance the anchor on partial work. */
static int pending_owner_posts(const EdrBehaviorRecord *r, const char *id, int64_t until, cJSON *packet) {
  EdrBehaviorRecord *post = calloc(1, sizeof(*post));
  if (!post) return -1;
  copy_s(post->tenant_id, sizeof(post->tenant_id), r->tenant_id);
  copy_s(post->endpoint_id, sizeof(post->endpoint_id), r->endpoint_id);
  char ids[1][160];
  copy_s(ids[0], sizeof(ids[0]), id);
  int rc = 0;
  int count = cJSON_GetArraySize(packet);
  for (int i = 1; i < count; ++i) {
    const char *manifest = cJSON_GetStringValue(cJSON_GetArrayItem(packet, i));
    cJSON *event = manifest ? cJSON_ParseWithOpts(manifest, NULL, 1) : NULL;
    const char *src = pending_text(event, "source_event_id");
    uint64_t key = 0, birth = 0;
    uint32_t pid = 0;
    sqlite3_stmt *st = NULL;
    int ok = event && window_matches(event, "schema", "p0_post_context_event.v1") && src && *src &&
             strlen(src) < sizeof(post->event_id) && strcmp(r->event_id, src) &&
             parent_context_number(event, "pid", &pid) && pid == r->pid &&
             pending_number(event, "process_start_key", &key) && key == r->process_start_key &&
             pending_number(event, "process_creation_filetime_100ns", &birth) &&
             birth == r->process_creation_filetime_100ns &&
             sqlite3_prepare_v2(s_db, "SELECT json_extract(?1,'$.event_time_ns')", -1, &st, NULL) == SQLITE_OK &&
             sqlite3_bind_text(st, 1, manifest, -1, SQLITE_STATIC) == SQLITE_OK &&
             sqlite3_step(st) == SQLITE_ROW && sqlite3_column_type(st, 0) == SQLITE_INTEGER &&
             sqlite3_column_int64(st, 0) >= r->event_time_ns && sqlite3_column_int64(st, 0) <= until;
    sqlite3_finalize(st);
    PreparedContextArtifacts a = {0};
    if (ok) {
      copy_s(post->event_id, sizeof(post->event_id), src);
      artifact_source_identity_for(post, a.source_identity, sizeof(a.source_identity));
      a.manifest_template = cJSON_malloc(strlen(manifest) + 1u);
      if (a.manifest_template) strcpy(a.manifest_template, manifest);
      ok = a.manifest_template &&
           !context_fact_id_for_identity(post->endpoint_id, post->tenant_id, a.source_identity, manifest,
                                         a.fact_id) &&
           !sqlite_prepare_context_artifacts(post, ids, 1, &a) &&
           (!a.ref_count || !sqlite_record_context_artifacts(post, ids, &a, 1));
    }
    sqlite_free_prepared_context_artifacts(&a);
    cJSON_Delete(event);
    if (!ok) {
      rc = -1;
      break;
    }
  }
  free(post);
  return rc;
}

static int pending_restore(const char *id, cJSON *packet, int missing, PendingOwnerScope *watch) {
  const cJSON *o = cJSON_GetArrayItem(packet, 0);
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  RetainedAlertParentContext *parent = calloc(1, sizeof(*parent));
  int rc = -1;
  uint64_t v, until, pre, activation, direct, subject_missing, parent_missing;
  PendingOwnerRestore restore = {0};
  restore.packet = packet;
  restore.manifest = pending_text(o, "manifest");
  if (!o || !r || !parent || !restore.manifest) goto done;
#define READ_TEXT(f)                                                                                              \
  do {                                                                                                            \
    const char *p = pending_text(o, #f);                                                                          \
    if (!p || strlen(p) >= sizeof(r->f)) goto done;                                                               \
    strcpy(r->f, p);                                                                                              \
  } while (0);
#define READ_NUMBER(f)                                                                                            \
  do {                                                                                                            \
    if (!pending_number(o, #f, &v)) goto done;                                                                    \
    r->f = v;                                                                                                     \
    if ((uint64_t)r->f != v) goto done;                                                                           \
  } while (0);
  PENDING_TEXT_FIELDS(READ_TEXT)
  PENDING_NUMBER_FIELDS(READ_NUMBER)
#undef READ_TEXT
#undef READ_NUMBER
#undef PENDING_TEXT_FIELDS
#undef PENDING_NUMBER_FIELDS
  r->type = EDR_EVENT_PROCESS_CREATE;
  char expected[160];
  candidate_id_for(r, expected, sizeof(expected));
  if (strcmp(expected, id) || sqlite_candidate_exists(id) != 0 || !pending_number(o, "until", &until) ||
      !pending_number(o, "floor", &restore.floor_ms) || !pending_number(o, "mono", &restore.mono_ns) ||
      !pending_number(o, "pre", &pre) || pre > UINT32_MAX || !pending_number(o, "activation", &activation) ||
      !pending_number(o, "direct", &direct) || !pending_number(o, "parent_ms", &restore.parent_ms) ||
      !pending_number(o, "subject_unavailable", &subject_missing) ||
      !pending_number(o, "parent_unavailable", &parent_missing) || direct > 1 || activation > 1 ||
      subject_missing > 1 || parent_missing > 1 || restore.floor_ms > s_retention_clock.base_ms ||
      !restore.mono_ns || restore.parent_ms > (uint64_t)INT64_MAX - restore.floor_ms ||
      restore.parent_ms % 3600000u || until > INT64_MAX || r->event_time_ns <= 0 ||
      until <= (uint64_t)r->event_time_ns || until - (uint64_t)r->event_time_ns > UINT64_C(120000000000) ||
      !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns)
    goto done;
  const char *cause = pending_text(o, "first_error");
  pending_watch(watch, r, id, (int64_t)until, cause ? cause : "P0 first owner pending: sqlite=13", missing);
  unsigned written = 0;
  parent->subject_command_unavailable = (int)subject_missing;
  parent->parent_command_unavailable = (int)parent_missing;
  if (r->ppid) {
    edr_behavior_bind_parent_context(r);
    if (!record_parent_context_proven(r) || !record_parent_snapshot(r, &parent->parent)) goto done;
    parent->parent_known = 1;
    if (direct && !parent_missing && r->parent_cmdline[0]) {
      EdrBehaviorRecord *p = calloc(1, sizeof(*p));
      if (!p) goto done;
      p->pid = r->ppid;
      p->process_start_key = r->parent_process_start_key;
      p->process_creation_filetime_100ns = r->parent_process_creation_filetime_100ns;
      strcpy(p->endpoint_id, r->endpoint_id);
      strcpy(p->tenant_id, r->tenant_id);
      int saved = save_command_fact_locked(p, r->parent_cmdline, 1, &written);
      free(p);
      if (saved) goto done;
    }
  }
  if (direct && !subject_missing && r->cmdline[0] && save_command_fact_locked(r, r->cmdline, 1, &written))
    goto done;
  rc = sqlite_record_candidate(r, id, (uint32_t)pre, (int64_t)until, activation || missing, direct ? parent : NULL,
                               1, 0, NULL, &restore);
done:
  if (r) OPENSSL_cleanse(r, sizeof(*r));
  free(r);
  free(parent);
  return rc;
}

/* Remove the pending row and install the candidate in one transaction.
 * A failed restore rolls back to the intact encrypted packet and fence. */
static int pending_owner_recover(void) {
  s_pending_owner_count = 0;
  sqlite3_stmt *st = NULL;
  int rc = sqlite3_prepare_v2(
      s_db, "SELECT 1 FROM sqlite_master WHERE name='p0_pending_owner_v1' AND type='table'", -1, &st, NULL);
  if (rc == SQLITE_OK) rc = sqlite3_step(st);
  sqlite3_finalize(st);
  if (rc == SQLITE_DONE) return 0;
  if (rc != SQLITE_ROW) return -1;
  sqlite3_int64 last = 0;
  for (unsigned i = 0; i < PENDING_MAX_OWNERS; ++i) {
    int can_restore = sqlite_database_write_allow(EDR_EVIDENCE_MANIFEST_MAX_BYTES);
    if (exec_sql("BEGIN IMMEDIATE;")) return -1;
    st = NULL;
    rc = sqlite3_prepare_v2(
        s_db, "SELECT id,owner,packet,missing FROM p0_pending_owner_v1 WHERE id>?1 ORDER BY id LIMIT 1", -1, &st,
        NULL);
    if (rc == SQLITE_OK) rc = sqlite3_bind_int64(st, 1, last);
    if (rc == SQLITE_OK) rc = sqlite3_step(st);
    if (rc != SQLITE_ROW) {
      sqlite3_finalize(st);
      sqlite_rollback_silent();
      return rc == SQLITE_DONE && sqlite3_get_autocommit(s_db) ? 0 : -1;
    }
    last = sqlite3_column_int64(st, 0);
    char id[160];
    copy_s(id, sizeof(id), (const char *)sqlite3_column_text(st, 1));
    cJSON *packet = pending_read(id, sqlite3_column_blob(st, 2), sqlite3_column_bytes(st, 2));
    int missing = sqlite3_column_int(st, 3);
    sqlite3_finalize(st);
    st = NULL;
    int removed =
        can_restore && packet &&
        sqlite3_prepare_v2(s_db, "DELETE FROM p0_pending_owner_v1 WHERE id=?", -1, &st, NULL) == SQLITE_OK &&
        sqlite3_bind_int64(st, 1, last) == SQLITE_OK && sqlite3_step(st) == SQLITE_DONE &&
        sqlite3_changes(s_db) == 1;
    sqlite3_finalize(st);
    /* Release the emergency page on the final restore. DDL and owner
     * inserts roll back together, including the fence, on any failure. */
    int last_owner = 0;
    if (removed) {
      st = NULL;
      rc = sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_pending_owner_v1 LIMIT 1", -1, &st, NULL);
      if (rc == SQLITE_OK) rc = sqlite3_step(st);
      sqlite3_finalize(st);
      last_owner = rc == SQLITE_DONE;
      if (last_owner)
        removed = !exec_sql("DROP TRIGGER p0_pending_owner_fence_v1;DROP TABLE p0_pending_owner_v1;");
      else if (rc != SQLITE_ROW)
        removed = 0;
    }
    PendingOwnerScope watch = {0};
    int restored = removed && pending_restore(id, packet, missing, &watch) == 0;
    if (!restored) {
      if (!sqlite3_get_autocommit(s_db)) sqlite_rollback_silent();
      /* A failed replay does not end the original observation window. Only
       * publish an authenticated scope after confirming its row survived. */
      if (sqlite3_get_autocommit(s_db) && watch.id[0]) {
        s_pending_owners[s_pending_owner_count++] = watch;
        set_error(watch.reason);
      } else if (missing || pending_mark_gap(id)) {
        set_error("P0 first owner recovery pending; observation gap recorded");
      }
    }
    cJSON_Delete(packet);
    if (!sqlite3_get_autocommit(s_db)) return -1;
    if (restored && last_owner) break;
  }
  return 0;
}
