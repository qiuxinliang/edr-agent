/* A supplement to the committed P0 owner, never an alternate source of
 * authority. The original trigger/ref writes commit first: SQLITE_FULL can
 * roll back an entire transaction, including work preceding a savepoint.
 * A crash or refusal here leaves the original facts readable and makes the
 * separate script grant fail closed. No lookup of pre-trigger observations. */
typedef struct {
  int64_t at;
  char id[EDR_BR_ID_LEN], fact[65];
} P0ScriptRef;

struct P0ScriptSelection {
  unsigned count;
  P0ScriptRef refs[200];
};

static int p0_script_available_locked(void) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  /* Native installs protect only the P0 supplement by default. Its own
   * GCM writer requires the DPAPI key. Never enable ordinary history or
   * change the encoding of unrelated fields. Preserve explicit profiles. */
  int enabled = ordinary_history_enabled() && evidence_field_crypto_enabled();
#ifdef _WIN32
  if (!getenv("EDR_ORDINARY_HISTORY") && !getenv("EDR_EVIDENCE_FIELD_ENCRYPT") &&
      !getenv("EDR_EVIDENCE_FIELD_KEY_HEX")) enabled = 1;
#endif
  return enabled && s_db && s_status.db_open && s_field_crypto.key_state >= 0 &&
      sqlite3_db_readonly(s_db, "main") == 0;
#else
  return 0;
#endif
}

static int p0_script_qualified(const cJSON *event) {
  return window_matches(event, "process_generation_source", "process_tree_cache_verified") &&
         window_matches(event, "source_truncated_fields", "") &&
         (window_matches(event, "source_completeness", "") ||
          window_matches(event, "source_completeness", "COMPLETE"));
}

static int p0_script_trigger_ref(AlertWindowRead *r, const char *fid, const char *raw) {
  const EdrAlertWindowQuery *q = r->query;
  cJSON *fact = edr_egress_parse_purpose_object(raw, strlen(raw));
  const cJSON *child = cJSON_GetObjectItemCaseSensitive(fact, "child");
  uint32_t pid;
  uint64_t time;
  char expected[65];
  EdrBehaviorRecord *source = calloc(1, sizeof(*source));
  if (source) {
    copy_s(source->event_id, sizeof(source->event_id), q->source_event_id);
    copy_s(source->tenant_id, sizeof(source->tenant_id), q->tenant_id);
    copy_s(source->endpoint_id, sizeof(source->endpoint_id), q->endpoint_id);
  }
  int ok = source && fact && !context_fact_id_for(source, raw, expected) && !strcmp(expected, fid) &&
      window_matches(fact, "schema", "edr.local-alert-parent-context.v1") &&
      window_matches(fact, "source_event_id", q->source_event_id) &&
      parent_context_u64(fact, "event_time_ns", &time) && time == (uint64_t)q->source_time_ns &&
      parent_context_number(child, "pid", &pid) && pid == q->pid &&
      window_matches(child, "process_start_key", r->start) &&
      window_matches(child, "process_creation_filetime_100ns", r->birth);
  free(source);
  cJSON_Delete(fact);
  if (!ok || r->scripts->refs[0].fact[0]) return -1;
  P0ScriptRef *ref = r->scripts->refs;
  ref->at = q->source_time_ns;
  copy_s(ref->id, sizeof(ref->id), q->source_event_id);
  copy_s(ref->fact, sizeof(ref->fact), fid);
  return 0;
}

static int p0_script_post_ref(AlertWindowRead *r, const cJSON *event, int64_t ts, const char *fid) {
  const EdrAlertWindowQuery *q = r->query;
  uint32_t type, pid;
  if (!parent_context_number(event, "type", &type) || !parent_context_number(event, "pid", &pid))
    return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (type != EDR_EVENT_SCRIPT_POWERSHELL || ts <= q->source_time_ns || ts > r->last_ns ||
      ts > q->until_ns || pid != q->pid || !window_matches(event, "process_start_key", r->start) ||
      !window_matches(event, "process_creation_filetime_100ns", r->birth)) return 0;
  const char *id = parent_context_text(event, "source_event_id");
  if (!parent_context_scope_text(id, EDR_BR_ID_LEN) || !strcmp(id, q->source_event_id) ||
      !p0_script_qualified(event)) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (r->scripts->count >= q->limit) return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  P0ScriptRef *ref = &r->scripts->refs[r->scripts->count++];
  ref->at = ts;
  copy_s(ref->id, sizeof(ref->id), id);
  copy_s(ref->fact, sizeof(ref->fact), fid);
  return 0;
}

#ifdef EDR_HAVE_FIELD_AES_GCM
static int p0_script_order(const void *a, const void *b) {
  const P0ScriptRef *x = a, *y = b;
  return x->at != y->at ? (x->at < y->at ? -1 : 1) : strcmp(x->id, y->id);
}

/* Avoid starting a transaction or initializing a key for a script merely
 * related to a non-script alarm. The writer rechecks the exact owner and
 * source reference inside its transaction. */
static int p0_script_has_owner(char candidates[][160], uint32_t count) {
  sqlite3_stmt *st = NULL;
  int found = 0;
  if (sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_script_evidence WHERE candidate_id=? LIMIT 1",
                         -1, &st, NULL) == SQLITE_OK) {
    for (uint32_t i = 0; i < count && !found; ++i) {
      bind_text(st, 1, candidates[i]);
      found = sqlite3_step(st) == SQLITE_ROW;
      if (sqlite3_reset(st) != SQLITE_OK) break;
    }
  }
  sqlite3_finalize(st);
  return found;
}

/* Twelve-byte random IV, payload, 16-byte GCM tag. The caller supplies
 * the domain-specific AAD and owns the bounded input/output buffers. */
static int p0_script_box(int encrypt, const uint8_t *aad, const void *src, int bytes, uint8_t *dst) {
  if (!src || bytes < 0 || bytes > (int)EDR_BR_STR_LONG || s_field_crypto.key_state != 1) return 0;
  if (encrypt && RAND_bytes(dst, 12) != 1) return 0;
  const uint8_t *iv = encrypt ? dst : src, *input = encrypt ? src : iv + 12;
  uint8_t *out = encrypt ? dst + 12 : dst;
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len = 0;
  int ok = ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_gcm(), NULL, s_field_crypto.key, iv, encrypt) == 1 &&
      EVP_CipherUpdate(ctx, NULL, &len, aad, EDR_SHA256_DIGEST_LEN) == 1 &&
      EVP_CipherUpdate(ctx, out, &len, input, bytes) == 1 && len == bytes &&
      (encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, (void *)(input + bytes)) == 1) &&
      EVP_CipherFinal_ex(ctx, out + bytes, &len) == 1 && !len &&
      (!encrypt || EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, out + bytes) == 1);
  EVP_CIPHER_CTX_free(ctx);
  return ok;
}

/* Preserve v1's exact AAD when key_id is NULL. A pooled reference always
 * authenticates the content address and its own event-specific suffix. */
static int p0_script_crypt(int encrypt, const EdrAlertWindowQuery *scope, const char *owner,
                           const P0ScriptRef *ref, const uint8_t *key_id,
                           const void *src, int bytes, uint8_t *dst) {
  if (bytes < (key_id ? 0 : 1) || bytes >= (int)EDR_BR_STR_LONG) return 0;
  EdrSha256Ctx hash;
  uint8_t aad[EDR_SHA256_DIGEST_LEN];
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, key_id ? "edr.p0-script.cas.ref.v1" : "edr.p0-script.v1");
  candidate_digest_text(&hash, scope->tenant_id);
  candidate_digest_text(&hash, scope->endpoint_id);
  candidate_digest_text(&hash, owner);
  candidate_digest_u64(&hash, scope->pid);
  candidate_digest_u64(&hash, scope->process_start_key);
  candidate_digest_u64(&hash, scope->process_creation_filetime_100ns);
  candidate_digest_u64(&hash, (uint64_t)scope->source_time_ns);
  candidate_digest_u64(&hash, (uint64_t)scope->until_ns);
  candidate_digest_text(&hash, ref->id);
  candidate_digest_text(&hash, ref->fact);
  candidate_digest_u64(&hash, (uint64_t)ref->at);
  candidate_digest_u64(&hash, (uint64_t)bytes);
  if (key_id) edr_sha256_update(&hash, key_id, EDR_SHA256_DIGEST_LEN);
  edr_sha256_final(&hash, aad);
  return p0_script_box(encrypt, aad, src, bytes, dst);
}

#include "p0_script_cas.inc"

static int p0_script_store_one(const EdrBehaviorRecord *r, const char *owner, int first,
                               const PreparedContextArtifacts *post, P0CasChoice *choice, int *added) {
  /* Only a newly committed edge may acquire a body. A replay can detect a
   * conflict but never fill an old gap or replace an earlier observation. */
  static const char sql[] =
      "SELECT p.event_time_ns,p.context_post_until_ns,r.fact_id,e.body,e.conflict "
      "FROM p0_candidates p JOIN context_reference_projection r ON p.candidate_id=r.candidate_id "
      "LEFT JOIN p0_script_evidence e ON e.candidate_id=p.candidate_id AND e.fact_id=r.fact_id "
      "WHERE p.candidate_id=?1 AND p.type=40 AND p.alert_context_protect_until_active_ms>0 "
      "AND p.local_retention_state='retained' AND p.tenant_id=?2 AND p.endpoint_id=?3 AND p.pid=?4 "
      "AND p.process_start_key=?5 AND p.process_creation_filetime_100ns=?6 "
      "AND r.artifact_id=?7 AND r.upload_status='local_manifest'";
  char artifact[256], start[32], birth[32];
  if (post) {
    if (artifact_id_with_source(r, owner, "post_context", post->source_identity, artifact, sizeof(artifact))) return 0;
  } else snprintf(artifact, sizeof(artifact), "%s:alert_parent_context", owner);
  sqlite_u64_decimal(r->process_start_key, start);
  sqlite_u64_decimal(r->process_creation_filetime_100ns, birth);
  sqlite3_stmt *st = NULL;
  int ok = 0;
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) != SQLITE_OK) goto done;
  bind_text(st, 1, owner); bind_text(st, 2, r->tenant_id); bind_text(st, 3, r->endpoint_id);
  sqlite3_bind_int64(st, 4, r->pid);
  bind_text(st, 5, start); bind_text(st, 6, birth); bind_text(st, 7, artifact);
  int step = sqlite3_step(st);
  if (step == SQLITE_DONE) { ok = 1; goto done; } /* Unrelated parent or non-script owner. */
  if (step != SQLITE_ROW) goto done;
  EdrAlertWindowQuery scope = {0};
  scope.tenant_id = r->tenant_id; scope.endpoint_id = r->endpoint_id;
  scope.pid = r->pid; scope.process_start_key = r->process_start_key;
  scope.process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  scope.source_time_ns = sqlite3_column_int64(st, 0);
  scope.until_ns = sqlite3_column_int64(st, 1);
  if ((post ? r->event_time_ns <= scope.source_time_ns : r->event_time_ns != scope.source_time_ns) ||
      r->event_time_ns > scope.until_ns) { ok = 1; goto done; }
  const char *fid = window_column(st, 2, 64);
  if (!fid || strlen(fid) != 64 || (post && strcmp(post->fact_id, fid))) goto done;
  P0ScriptRef ref = {0};
  ref.at = r->event_time_ns;
  copy_s(ref.id, sizeof(ref.id), r->event_id);
  copy_s(ref.fact, sizeof(ref.fact), fid);
  int exists = sqlite3_column_type(st, 3) != SQLITE_NULL;
  if (exists) {
    if (sqlite3_column_int(st, 4)) { ok = 1; goto done; }
    uint8_t plain[EDR_BR_STR_LONG];
    int opened = sqlite3_column_type(st, 3) == SQLITE_BLOB &&
        p0_script_open(&scope, owner, &ref, sqlite3_column_blob(st, 3), sqlite3_column_bytes(st, 3), plain, NULL);
    int same = opened && !strcmp((char *)plain, r->script_snippet);
    OPENSSL_cleanse(plain, sizeof(plain));
    if (!opened) goto done; /* Only authenticated bytes can establish a conflict. */
    if (same) { ok = 1; goto done; }
  } else if (!first) { ok = 1; goto done; }
  if (sqlite3_step(st) != SQLITE_DONE) goto done;
  sqlite3_finalize(st); st = NULL;
  const char *write = exists ?
      "UPDATE p0_script_evidence SET conflict=1 WHERE candidate_id=?1 AND fact_id=?2" :
      "INSERT INTO p0_script_evidence(candidate_id,fact_id,body) SELECT ?1,?2,?3 "
      "WHERE (SELECT count(*) FROM p0_script_evidence WHERE candidate_id=?1)<200 "
      "AND (?4 OR EXISTS(SELECT 1 FROM p0_script_evidence e JOIN context_reference_projection v "
      "ON e.candidate_id=v.candidate_id AND e.fact_id=v.fact_id WHERE e.candidate_id=?1 "
      "AND v.artifact_id=?1||':alert_parent_context' AND e.conflict=0))";
  if (sqlite3_prepare_v2(s_db, write, -1, &st, NULL) != SQLITE_OK) goto done;
  bind_text(st, 1, owner); bind_text(st, 2, ref.fact);
  if (!exists) {
    uint8_t sealed[EDR_BR_STR_LONG + 28];
    int n = (int)strlen(r->script_snippet);
    if (choice && choice->shared < 0 && !p0_cas_choose(choice, &scope, owner, r->script_snippet, n)) goto done;
    int size = p0_script_seal(&scope, owner, &ref, r->script_snippet, n, choice, sealed);
    if (!size || sqlite3_bind_blob(st, 3, sealed, size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(st, 4, !post) != SQLITE_OK) goto done;
    if (sqlite3_step(st) != SQLITE_DONE) goto done;
    ok = 1;
    if (sqlite3_changes(s_db)) ++*added;
  } else {
    ok = sqlite3_step(st) == SQLITE_DONE;
  }
done:
  sqlite3_finalize(st);
  return ok;
}
#endif

static void p0_script_capture_locked(const EdrBehaviorRecord *r, const char *trigger,
    unsigned first, char candidates[][160], uint32_t count, const PreparedContextArtifacts *post) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  if (!p0_script_available_locked() || !sqlite3_get_autocommit(s_db) ||
      !parent_context_scope_text(r->event_id, sizeof(r->event_id)) ||
      !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns ||
      strcmp(r->process_generation_source, "process_tree_cache_verified") ||
      (*r->source_completeness && strcmp(r->source_completeness, "COMPLETE")) ||
      *r->source_truncated_fields || !r->script_snippet[0] ||
      !memchr(r->script_snippet, 0, sizeof(r->script_snippet)) ||
      !edr_utf8_text_valid(r->script_snippet, strlen(r->script_snippet))) return;
  if (!trigger && !p0_script_has_owner(candidates, count)) return;
  /* Never run pressure retirement or use reserved headroom to admit an
   * optional supplement. One bounded transaction per source, not per owner. */
  const char *mode = getenv("EDR_P0_SCRIPT_CAS");
  int cas = mode && !strcmp(mode, "1");
  const uint64_t work = 32768u + 8192u * (count + 1u);
  if (db_size_over_limit() != 0 ||
      edr_storage_add_bytes(edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), work) >
          sqlite_capacity_live_target() || !sqlite_database_write_allow(work) ||
      evidence_field_crypto_ensure_key_locked() != 1 || exec_sql("BEGIN IMMEDIATE;")) {
    set_error("P0 script supplement unavailable; original context retained");
    return;
  }
  int ok = 1;
  if (trigger && first) {
    ok = !exec_sql(
      "CREATE TABLE IF NOT EXISTS p0_script_evidence("
      "candidate_id TEXT NOT NULL,fact_id TEXT NOT NULL,body BLOB NOT NULL,"
      "conflict INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(candidate_id,fact_id)) WITHOUT ROWID;"
      "CREATE TRIGGER IF NOT EXISTS p0_script_evidence_retire AFTER DELETE ON p0_candidates "
      "BEGIN DELETE FROM p0_script_evidence WHERE candidate_id=OLD.candidate_id; END;");
  }
  int inserted = 0;
  P0CasChoice plan;
  plan.shared = -1;
  P0CasChoice *choice = cas ? &plan : NULL;
  if (ok && trigger) ok = p0_script_store_one(r, trigger, first, NULL, choice, &inserted);
  for (uint32_t i = 0; ok && i < count; ++i) {
    int added = 0;
    for (uint32_t j = 0; j < post->ref_count; ++j) {
      if (post->refs[j].candidate_index == i) { added = !post->refs[j].prior_fact; break; }
    }
    ok = p0_script_store_one(r, candidates[i], added, post, choice, &inserted);
  }
  /* A replay, a refused edge or a v1 write needs no pool DDL or object
   * reserve. All references and the sole new object commit together. */
  if (ok && inserted && cas && plan.packed_bytes) {
    uint64_t pooled_work = work + 32768u;
    ok = edr_storage_add_bytes(edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), pooled_work)
             <= sqlite_capacity_live_target() && sqlite_database_write_allow(pooled_work) &&
         p0_cas_schema(plan.first_pool ? inserted : 0) && p0_cas_save(&plan);
  }
  int budget = ok && inserted ? p0_cas_generation_budget(r) : 1;
  if (!ok || budget != 1 || sqlite_live_size_over_limit(sqlite_capacity_live_target()) != 0 || exec_sql("COMMIT;")) {
    if (!sqlite3_get_autocommit(s_db)) sqlite_fence_failed_rollback("P0 script supplement");
    if (!budget) {
      ++s_status.db_budget_dropped;
      set_error("P0 script process budget exceeded; original context retained");
    } else set_error("P0 script supplement write failed; original context retained");
  } else if (inserted && cas && plan.remember) p0_cas_recent(plan.id, 1);
  if (cas) OPENSSL_cleanse(&plan, sizeof(plan));
#else
  (void)r; (void)trigger; (void)first; (void)candidates; (void)count; (void)post;
#endif
}

static int p0_script_rows_locked(const EdrOrdinaryHistoryPageQuery *page, AlertWindowRead *read,
                                 EdrSha256Ctx *hash, int (*emit)(void *, cJSON *), void *context) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  if (!p0_script_available_locked()) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  const EdrAlertWindowQuery *q = &page->scope;
  struct P0ScriptSelection *selection = calloc(1, sizeof(*selection));
  if (!selection) return EDR_PARENT_CONTEXT_ERROR_STORAGE;
  read->scripts = selection;
  selection->count = 1; /* Slot 0 belongs exclusively to the trigger's parent ref. */
  int rc = window_read_owner(read);
  if (!rc && !read->owner[0]) rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (!rc) rc = window_check_projection(read);
  if (!rc) rc = window_read_post(read);
  if (!rc && read->scan_limited) rc = EDR_PARENT_CONTEXT_ERROR_BUDGET;
  if (!rc && !selection->refs[0].fact[0]) rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  sqlite3_stmt *st = NULL;
  uint8_t plain[EDR_BR_STR_LONG];
  if (rc) goto done;
  rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  /* A hidden/removed reference cannot turn a surviving protected supplement
   * into a successful shorter answer. Verify the reverse edge as well. */
  if (sqlite3_prepare_v2(s_db, "SELECT 1 FROM p0_script_evidence e WHERE e.candidate_id=?1 "
      "AND NOT EXISTS(SELECT 1 FROM context_reference_projection r WHERE r.candidate_id=?1 "
      "AND r.fact_id=e.fact_id) LIMIT 1", -1, &st, NULL) != SQLITE_OK ||
      sqlite3_bind_text(st, 1, read->owner, -1, SQLITE_STATIC) != SQLITE_OK) goto done;
  int missing = sqlite3_step(st);
  if (missing == SQLITE_ROW) { rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY; goto done; }
  if (missing != SQLITE_DONE) goto done;
  sqlite3_finalize(st); st = NULL;
  if (sqlite3_prepare_v2(s_db, "SELECT body,conflict FROM p0_script_evidence WHERE candidate_id=?1 AND fact_id=?2",
                         -1, &st, NULL) != SQLITE_OK || evidence_field_crypto_load_key_locked(0) != 1) goto done;
  candidate_digest_text(hash, read->owner);
  candidate_digest_u64(hash, (uint64_t)read->last_ns);
  EdrAlertWindowQuery frozen = *q;
  frozen.until_ns = read->last_ns;
  qsort(selection->refs, selection->count, sizeof(*selection->refs), p0_script_order);
  for (unsigned i = 0; i < selection->count; ++i) {
    const P0ScriptRef *ref = &selection->refs[i];
    if ((rc = alert_window_deadline_error(read)) != 0) goto done;
    rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
    for (unsigned j = 0; j < i; ++j)
      if (!strcmp(ref->id, selection->refs[j].id)) goto done;
    bind_text(st, 1, read->owner); bind_text(st, 2, ref->fact);
    if (sqlite3_step(st) != SQLITE_ROW || sqlite3_column_type(st, 0) != SQLITE_BLOB ||
        sqlite3_column_type(st, 1) != SQLITE_INTEGER || sqlite3_column_int(st, 1) != 0 ||
        !p0_script_open(&frozen, read->owner, ref, sqlite3_column_blob(st, 0), sqlite3_column_bytes(st, 0), plain, NULL) ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_reset(st) != SQLITE_OK) goto done;
    cJSON *row = cJSON_CreateObject();
    rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
    if (!row || !manifest_add_u64_text(row, "host_seq", i + 1u) ||
        !manifest_add_u64(row, "type", EDR_EVENT_SCRIPT_POWERSHELL) ||
        !manifest_add_text(row, "source_event_id", ref->id) ||
        !manifest_add_u64_text(row, "first_ns", (uint64_t)ref->at) ||
        !manifest_add_u64_text(row, "last_ns", (uint64_t)ref->at) ||
        !manifest_add_u64(row, "count", 1) || !manifest_add_text(row, "path", "") ||
        !manifest_add_text(row, "old_path", "") || !manifest_add_text(row, "cmdline", (char *)plain) ||
        !manifest_add_text(row, "net_dst", "") || !manifest_add_u64(row, "net_dport", 0) ||
        !manifest_add_text(row, "dns_query", "") || !manifest_add_text(row, "reg_key", "") ||
        !manifest_add_text(row, "reg_op", "") || !manifest_add_text(row, "task_path", "") ||
        !manifest_add_text(row, "logon_id", "")) {
      cJSON_Delete(row);
      goto done;
    }
    rc = emit(context, row); /* Consumes the row, even on error. */
    if (rc) goto done;
  }
  rc = 0;
done:
  OPENSSL_cleanse(plain, sizeof(plain));
  sqlite3_finalize(st);
  free(selection);
  read->scripts = NULL;
  return rc;
#else
  (void)page; (void)read; (void)hash; (void)emit; (void)context;
  return EDR_PARENT_CONTEXT_ERROR_STORAGE;
#endif
}

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
#include "p0_script_restore.inc"
#endif
