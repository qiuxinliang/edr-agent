/* A supplement to the committed P0 owner, never an alternate source of
 * authority. The original trigger/ref writes commit first: SQLITE_FULL can
 * roll back an entire transaction, including work preceding a savepoint.
 * A crash or refusal here leaves the original facts readable and makes the
 * separate script grant fail closed. No lookup of pre-trigger observations. */
typedef struct {
  int64_t at;
  uint64_t first_ns;
  int process_post;
  char id[EDR_BR_ID_LEN], fact[65];
} P0ScriptRef;

struct P0ScriptSelection {
  unsigned count;
  int process_post, anchor_seen;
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
      !getenv("EDR_EVIDENCE_FIELD_KEY_HEX") &&
      !s_storage_opts.ordinary_history_configured &&
      !s_storage_opts.evidence_field_encrypt_configured) enabled = 1;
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

/* The live process-create source may be coalesced, but never a truncated
 * name, a PID-only lookup or an inferred script. Use the same predicate at
 * first observation, transactional admission and signed readback. */
static int p0_script_process_row(sqlite3_stmt *st, int col, const cJSON *bundle) {
  const char *name = window_column(st, col, 63);
  const char *source = window_column(st, col + 1, 63);
  const char *quality = window_column(st, col + 2, 31);
  const char *omissions = window_column(st, col + 3, 0);
  return name && (!sqlite3_stricmp(name, "powershell.exe") || !sqlite3_stricmp(name, "pwsh.exe")) &&
         source && (!strcmp(source, "kernel_payload_live_telemetry") || !strcmp(source, "target_live_telemetry")) &&
         quality && (!strcmp(quality, "COMPLETE") || !strcmp(quality, "COALESCED")) && omissions &&
         (!bundle || (window_matches(bundle, "process_name", name) &&
                      window_matches(bundle, "process_generation_source", source) &&
                      window_matches(bundle, "source_completeness", quality) &&
                      window_matches(bundle, "source_truncated_fields", "")));
}

static int p0_script_owner_qualified(AlertWindowRead *r, sqlite3_stmt *st, const cJSON *bundle) {
  uint32_t type;
  const unsigned expected = r->scripts->process_post ? EDR_EVENT_PROCESS_CREATE : EDR_EVENT_SCRIPT_POWERSHELL;
  return sqlite3_column_int64(st, 8) == expected && sqlite3_column_int64(st, 9) > 0 &&
         window_matches(bundle, "source_event_id", r->query->source_event_id) &&
         parent_context_number(bundle, "type", &type) && type == expected &&
         (r->scripts->process_post ? p0_script_process_row(st, 10, bundle) : p0_script_qualified(bundle));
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
  if (!ok || r->scripts->anchor_seen) return -1;
  r->scripts->anchor_seen = 1;
  if (r->scripts->process_post) return 0; /* Verify the process, never emit it as script text. */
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
      (r->scripts->process_post ? !window_matches(event, "process_generation_source", "process_tree_cache_verified")
                                : !p0_script_qualified(event))) return EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (r->scripts->count >= q->limit) return EDR_PARENT_CONTEXT_ERROR_BUDGET;
  P0ScriptRef *ref = &r->scripts->refs[r->scripts->count++];
  ref->process_post = r->scripts->process_post;
  ref->at = ts;
  copy_s(ref->id, sizeof(ref->id), id);
  copy_s(ref->fact, sizeof(ref->fact), fid);
  return 0;
}

#ifdef EDR_HAVE_FIELD_AES_GCM
enum { P0_SCRIPT_DELAY_SLOTS = 8u };
static const uint64_t P0_SCRIPT_DELAY_TTL_MS = 10000u;

typedef struct {
  int used;
  EdrBehaviorRecord *record;
  char *original;
  size_t length;
  uint64_t first_ns;
  uint64_t enqueued_ms;
} P0ScriptDelaySlot;

static P0ScriptDelaySlot s_p0_script_delay[P0_SCRIPT_DELAY_SLOTS];
static uint32_t s_p0_script_delay_next;

typedef struct {
  const char *original;
  size_t length;
  uint64_t first_ns;
} P0ScriptDelayOverride;

static const P0ScriptDelayOverride *s_p0_script_delay_override;

static int p0_script_delay_override_active(void) {
  return s_p0_script_delay_override != NULL;
}

static void p0_script_delay_free_slot_locked(P0ScriptDelaySlot *s) {
  if (!s) return;
  if (s->original) {
    OPENSSL_cleanse(s->original, s->length + 1u);
    free(s->original);
  }
  if (s->record) {
    OPENSSL_cleanse(s->record, sizeof(*s->record));
    free(s->record);
  }
  memset(s, 0, sizeof(*s));
}
#endif

static void p0_script_delay_clear_locked(void) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  for (size_t i = 0u; i < P0_SCRIPT_DELAY_SLOTS; ++i) {
    p0_script_delay_free_slot_locked(&s_p0_script_delay[i]);
  }
  s_p0_script_delay_next = 0u;
  s_p0_script_delay_override = NULL;
#endif
}

#ifndef EDR_HAVE_FIELD_AES_GCM
static int p0_script_delay_override_active(void) {
  return 0;
}
#endif

static void p0_script_delay_stage_locked(const EdrBehaviorRecord *r) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  if (!r || !p0_script_available_locked() || r->type != EDR_EVENT_SCRIPT_POWERSHELL ||
      !r->ps4104_ticket || !r->pid || !r->process_start_key ||
      !r->process_creation_filetime_100ns || r->event_time_ns <= 0 ||
      strcmp(r->process_generation_source, "process_tree_cache_verified") ||
      !parent_context_scope_text(r->event_id, sizeof(r->event_id))) {
    return;
  }
  for (size_t i = 0u; i < P0_SCRIPT_DELAY_SLOTS; ++i) {
    const P0ScriptDelaySlot *s = &s_p0_script_delay[i];
    if (s->used && s->record &&
        s->record->pid == r->pid &&
        s->record->process_start_key == r->process_start_key &&
        s->record->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
        !strcmp(s->record->tenant_id, r->tenant_id) &&
        !strcmp(s->record->endpoint_id, r->endpoint_id) &&
        !strcmp(s->record->event_id, r->event_id)) {
      return;
    }
  }
  uint64_t first_ns = 0u;
  size_t len = 0u;
  char *orig = edr_behavior_copy_ps4104(r, &first_ns, &len);
  if (!orig || !len || len > EDR_PS4104_ORIGINAL_MAX || !first_ns ||
      first_ns > (uint64_t)r->event_time_ns || orig[len] ||
      !edr_utf8_text_valid(orig, len)) {
    if (orig) {
      OPENSSL_cleanse(orig, len + 1u);
      free(orig);
    }
    return;
  }
  EdrBehaviorRecord *copy = (EdrBehaviorRecord *)malloc(sizeof(*copy));
  if (!copy) {
    OPENSSL_cleanse(orig, len + 1u);
    free(orig);
    return;
  }
  *copy = *r;
  copy->ps4104_ticket = 0u;
  uint64_t now_ms = retention_monotonic_ms();
  size_t pick = P0_SCRIPT_DELAY_SLOTS;
  for (size_t i = 0u; i < P0_SCRIPT_DELAY_SLOTS; ++i) {
    P0ScriptDelaySlot *s = &s_p0_script_delay[i];
    if (!s->used) {
      pick = i;
      break;
    }
    if (now_ms < s->enqueued_ms || now_ms - s->enqueued_ms > P0_SCRIPT_DELAY_TTL_MS) {
      p0_script_delay_free_slot_locked(s);
      pick = i;
      break;
    }
  }
  if (pick == P0_SCRIPT_DELAY_SLOTS) {
    pick = s_p0_script_delay_next++ % P0_SCRIPT_DELAY_SLOTS;
    p0_script_delay_free_slot_locked(&s_p0_script_delay[pick]);
  }
  P0ScriptDelaySlot *dst = &s_p0_script_delay[pick];
  dst->used = 1;
  dst->record = copy;
  dst->original = orig;
  dst->length = len;
  dst->first_ns = first_ns;
  dst->enqueued_ms = now_ms;
#else
  (void)r;
#endif
}

static void p0_script_delay_drain_locked(const EdrBehaviorRecord *owner_rec,
                                         const char *candidate_id,
                                         int64_t post_until_ns) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  if (!owner_rec || !candidate_id || !candidate_id[0] || !p0_script_available_locked() ||
      owner_rec->type != EDR_EVENT_PROCESS_CREATE || owner_rec->event_time_ns <= 0 ||
      post_until_ns <= owner_rec->event_time_ns || !owner_rec->pid ||
      !owner_rec->process_start_key || !owner_rec->process_creation_filetime_100ns ||
      (sqlite3_stricmp(owner_rec->process_name, "powershell.exe") &&
       sqlite3_stricmp(owner_rec->process_name, "pwsh.exe")) ||
      (strcmp(owner_rec->process_generation_source, "kernel_payload_live_telemetry") &&
       strcmp(owner_rec->process_generation_source, "target_live_telemetry")) ||
      (strcmp(owner_rec->source_completeness, "COMPLETE") &&
       strcmp(owner_rec->source_completeness, "COALESCED")) ||
      owner_rec->source_truncated_fields[0]) {
    return;
  }
  uint64_t now_ms = retention_monotonic_ms();
  size_t matched[P0_SCRIPT_DELAY_SLOTS];
  size_t mcount = 0u;
  for (size_t i = 0u; i < P0_SCRIPT_DELAY_SLOTS; ++i) {
    P0ScriptDelaySlot *s = &s_p0_script_delay[i];
    if (!s->used) continue;
    if (!s->record || !s->original || now_ms < s->enqueued_ms ||
        now_ms - s->enqueued_ms > P0_SCRIPT_DELAY_TTL_MS) {
      p0_script_delay_free_slot_locked(s);
      continue;
    }
    const EdrBehaviorRecord *rec = s->record;
    if (rec->pid == owner_rec->pid &&
        rec->process_start_key == owner_rec->process_start_key &&
        rec->process_creation_filetime_100ns == owner_rec->process_creation_filetime_100ns &&
        !strcmp(rec->tenant_id, owner_rec->tenant_id) &&
        !strcmp(rec->endpoint_id, owner_rec->endpoint_id) &&
        s->first_ns > (uint64_t)owner_rec->event_time_ns &&
        rec->event_time_ns > owner_rec->event_time_ns &&
        rec->event_time_ns <= post_until_ns &&
        strcmp(rec->event_id, owner_rec->event_id) != 0) {
      matched[mcount++] = i;
    }
  }
  for (size_t i = 1u; i < mcount; ++i) {
    size_t idx = matched[i], j = i;
    while (j > 0u) {
      const EdrBehaviorRecord *a = s_p0_script_delay[matched[j - 1u]].record;
      const EdrBehaviorRecord *b = s_p0_script_delay[idx].record;
      if (a->event_time_ns < b->event_time_ns ||
          (a->event_time_ns == b->event_time_ns && strcmp(a->event_id, b->event_id) <= 0)) break;
      matched[j] = matched[j - 1u];
      --j;
    }
    matched[j] = idx;
  }
  for (size_t i = 0u; i < mcount; ++i) {
    P0ScriptDelaySlot *s = &s_p0_script_delay[matched[i]];
    P0ScriptDelayOverride ov = { s->original, s->length, s->first_ns };
    char ids[1][160];
    uint32_t written = 0u;
    copy_s(ids[0], sizeof(ids[0]), candidate_id);
    s_p0_script_delay_override = &ov;
    int rc = sqlite_record_budgeted_context_artifacts(
        s->record, ids, 1u, evidence_context_write_class(s->record, NULL), &written, NULL);
    s_p0_script_delay_override = NULL;
    if (rc == 0) {
      s_status.artifacts_written += written;
    } else {
      record_persistence_failure(s->record, s->record->event_time_ns, 0, s_persistence_failure);
    }
    p0_script_delay_free_slot_locked(s);
  }
#else
  (void)owner_rec; (void)candidate_id; (void)post_until_ns;
#endif
}

#ifdef EDR_HAVE_FIELD_AES_GCM
static int p0_script_order(const void *a, const void *b) {
  const P0ScriptRef *x = a, *y = b;
  return x->at != y->at ? (x->at < y->at ? -1 : 1) : strcmp(x->id, y->id);
}

typedef struct {
  int preview_ok;
  char *original;
  uint64_t first_ns;
  size_t length;
  unsigned owners;
  uint8_t *scratch;
  int raw_added;
  int post_cas_added;
} P0ScriptInput;

/* No original is copied for ordinary activity. A verified 4104 can have a
 * truncated ETW preview. Only the distinct, live, generation-bound ticket
 * can supply the process-anchored body. Never fall back to a preview. */
static int p0_script_has_owner(const EdrBehaviorRecord *r, char candidates[][160], uint32_t count,
                                int table, P0ScriptInput *input) {
  sqlite3_stmt *st = NULL;
  int found = 0, attempted = 0;
  char start[32], birth[32], canonical[160];
  sqlite_u64_decimal(r->process_start_key, start);
  sqlite_u64_decimal(r->process_creation_filetime_100ns, birth);
  candidate_id_for(r, canonical, sizeof(canonical));
#define P0_SCRIPT_PREFLIGHT \
      "SELECT p.type,p.process_name,p.process_generation_source,p.source_completeness,p.source_truncated_fields,p.event_time_ns " \
      "FROM p0_candidates p WHERE p.candidate_id=?1 AND p.alert_context_protect_until_active_ms>0 " \
      "AND p.event_time_ns<?2 AND p.context_post_until_ns>=?2 AND p.local_retention_state='retained' " \
      "AND p.pid=?3 AND p.process_start_key=?4 AND p.process_creation_filetime_100ns=?5 " \
      "AND p.tenant_id=?6 AND p.endpoint_id=?7 "
  const char *sql = table && input->preview_ok ?
      P0_SCRIPT_PREFLIGHT "AND (p.type=1 OR (p.type=40 AND EXISTS(SELECT 1 FROM p0_script_evidence WHERE candidate_id=?1)))" :
      P0_SCRIPT_PREFLIGHT "AND p.type=1";
#undef P0_SCRIPT_PREFLIGHT
  if (sqlite3_prepare_v2(s_db, sql, -1, &st, NULL) == SQLITE_OK) {
    sqlite3_bind_int64(st, 2, r->event_time_ns);
    sqlite3_bind_int64(st, 3, r->pid);
    bind_text(st, 4, start); bind_text(st, 5, birth);
    bind_text(st, 6, r->tenant_id); bind_text(st, 7, r->endpoint_id);
    for (uint32_t i = 0; i < count; ++i) {
      if (!strcmp(candidates[i], canonical)) continue;
      if (sqlite3_bind_text(st, 1, candidates[i], -1, SQLITE_TRANSIENT) != SQLITE_OK) goto failed;
      int step = sqlite3_step(st);
      if (step == SQLITE_ROW) {
        if (sqlite3_column_int(st, 0) == EDR_EVENT_SCRIPT_POWERSHELL) {
          found = 1;
        } else if (p0_script_process_row(st, 1, NULL)) {
          if (!attempted) {
            attempted = 1;
            if (s_p0_script_delay_override) {
              size_t n = s_p0_script_delay_override->length;
              if (n && n <= EDR_PS4104_ORIGINAL_MAX &&
                  s_p0_script_delay_override->first_ns <= (uint64_t)r->event_time_ns &&
                  edr_utf8_text_valid(s_p0_script_delay_override->original, n)) {
                input->original = malloc(n + 1u);
                if (!input->original) goto failed;
                memcpy(input->original, s_p0_script_delay_override->original, n);
                input->original[n] = '\0';
                input->first_ns = s_p0_script_delay_override->first_ns;
                input->length = n;
              }
            } else {
              input->original = edr_behavior_copy_ps4104(r, &input->first_ns, &input->length);
            }
            if (input->original && (!input->length || input->length > EDR_PS4104_ORIGINAL_MAX ||
                input->first_ns > (uint64_t)r->event_time_ns || input->original[input->length] ||
                !edr_utf8_text_valid(input->original, input->length))) goto failed;
          }
          if (input->original && input->first_ns > (uint64_t)sqlite3_column_int64(st, 5)) ++input->owners;
        }
      } else if (step != SQLITE_DONE) goto failed;
      if (sqlite3_reset(st) != SQLITE_OK) goto failed;
    }
  }
  sqlite3_finalize(st);
  return found || input->owners;
failed:
  sqlite3_finalize(st);
  return 0;
}

/* Twelve-byte random IV, payload, 16-byte GCM tag. The caller supplies
 * the domain-specific AAD and owns the bounded input/output buffers. */
static int p0_script_box_bounded(int encrypt, const uint8_t *aad, const void *src,
                                  int bytes, uint8_t *dst, int max_bytes) {
  if (!src || bytes < 0 || bytes > max_bytes || s_field_crypto.key_state != 1) return 0;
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

static int p0_script_box(int encrypt, const uint8_t *aad, const void *src, int bytes, uint8_t *dst) {
  return p0_script_box_bounded(encrypt, aad, src, bytes, dst, (int)EDR_BR_STR_LONG);
}

/* Preserve v1's exact AAD when key_id is NULL. A pooled reference always
 * authenticates the content address and its own event-specific suffix. */
static int p0_script_crypt(int encrypt, const EdrAlertWindowQuery *scope, const char *owner,
                           const P0ScriptRef *ref, const uint8_t *key_id,
                           const void *src, int bytes, uint8_t *dst) {
  int post_cas = ref->process_post && key_id != NULL;
  int max_bytes = post_cas ? 0 : (ref->process_post ? (int)EDR_PS4104_ORIGINAL_MAX : (int)EDR_BR_STR_LONG - 1);
  if (bytes < ((key_id && !ref->process_post) || post_cas ? 0 : 1) || bytes > max_bytes ||
      (ref->process_post && ((!post_cas && key_id) || scope->source_time_ns <= 0 ||
       ref->first_ns <= (uint64_t)scope->source_time_ns || ref->first_ns > (uint64_t)ref->at ||
       ref->at > scope->until_ns))) return 0;
  EdrSha256Ctx hash;
  uint8_t aad[EDR_SHA256_DIGEST_LEN];
  edr_sha256_init(&hash);
  candidate_digest_text(&hash, post_cas ? "edr.p0-script.4104.cas.ref.v1"
                                        : (key_id ? "edr.p0-script.cas.ref.v1" : "edr.p0-script.v1"));
  if (ref->process_post) {
    if (!post_cas) candidate_digest_text(&hash, "edr.p0-script.4104.original.v1");
    candidate_digest_u64(&hash, ref->first_ns);
  }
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
  return p0_script_box_bounded(encrypt, aad, src, bytes, dst, max_bytes);
}

#include "p0_script_cas.inc"

static int p0_script_store_one(const EdrBehaviorRecord *r, const char *owner, int first,
                               const PreparedContextArtifacts *post, P0CasChoice *choice,
                               P0PostCasPlan *post_cas_plan, int *added, P0ScriptInput *input) {
  /* Only a newly committed edge may acquire a body. A replay can detect a
   * conflict but never fill an old gap or replace an earlier observation. */
  static const char sql[] =
      "SELECT p.event_time_ns,p.context_post_until_ns,r.fact_id,e.body,e.conflict,p.type,"
      "p.process_name,p.process_generation_source,p.source_completeness,p.source_truncated_fields "
      "FROM p0_candidates p JOIN context_reference_projection r ON p.candidate_id=r.candidate_id "
      "LEFT JOIN p0_script_evidence e ON e.candidate_id=p.candidate_id AND e.fact_id=r.fact_id "
      "WHERE p.candidate_id=?1 AND p.alert_context_protect_until_active_ms>0 "
      "AND (p.type=40 OR (p.type=1 AND EXISTS(SELECT 1 FROM context_reference_projection v "
      "WHERE v.candidate_id=?1 AND v.artifact_id=?1||':alert_parent_context' AND v.upload_status='local_manifest'))) "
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
  int process_post = sqlite3_column_int(st, 5) == EDR_EVENT_PROCESS_CREATE;
  if (process_post) {
    char source[160];
    if (!post || !input->original || !input->scratch || !p0_script_process_row(st, 6, NULL) ||
        candidate_id_for(r, source, sizeof(source)) || !strcmp(source, owner) ||
        input->first_ns <= (uint64_t)sqlite3_column_int64(st, 0)) { ok = 1; goto done; }
    choice = NULL; /* A raw 4104 body is never a preview CAS object or suffix. */
  } else if (!input->preview_ok) { ok = 1; goto done; }
  const char *text = process_post ? input->original : r->script_snippet;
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
  ref.process_post = process_post;
  if (process_post) ref.first_ns = input->first_ns;
  ref.at = r->event_time_ns;
  copy_s(ref.id, sizeof(ref.id), r->event_id);
  copy_s(ref.fact, sizeof(ref.fact), fid);
  int exists = sqlite3_column_type(st, 3) != SQLITE_NULL;
  if (exists) {
    if (sqlite3_column_int(st, 4)) { ok = 1; goto done; }
    uint8_t preview[EDR_BR_STR_LONG];
    uint8_t *plain = process_post ? input->scratch : preview;
    size_t cap = process_post ? EDR_PS4104_ORIGINAL_MAX + 1u : sizeof(preview);
    int opened = sqlite3_column_type(st, 3) == SQLITE_BLOB &&
        p0_script_open(&scope, owner, &ref, sqlite3_column_blob(st, 3), sqlite3_column_bytes(st, 3), plain, cap, NULL);
    int same = opened && !strcmp((char *)plain, text);
    OPENSSL_cleanse(plain, cap);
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
    uint8_t preview[EDR_BR_STR_LONG + 28];
    uint8_t *sealed = process_post ? input->scratch : preview;
    int n = process_post ? (int)input->length : (int)strlen(text);
    int use_post_cas = process_post && post_cas_plan != NULL;
    if (use_post_cas) {
      if (!post_cas_plan->ready && !p0_post_cas_prepare(post_cas_plan, &scope, text, n)) goto done;
    } else if (choice && choice->shared < 0 && !p0_cas_choose(choice, &scope, owner, text, n)) goto done;
    int size = p0_script_seal(&scope, owner, &ref, text, n, choice,
                              use_post_cas ? post_cas_plan : NULL, sealed);
    if (!size || sqlite3_bind_blob(st, 3, sealed, size, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_int(st, 4, !post || process_post) != SQLITE_OK) goto done;
    if (sqlite3_step(st) != SQLITE_DONE) goto done;
    ok = 1;
    if (sqlite3_changes(s_db)) {
      ++*added;
      if (use_post_cas) ++input->post_cas_added;
      else if (process_post) ++input->raw_added;
    }
  } else {
    ok = sqlite3_step(st) == SQLITE_DONE;
  }
done:
  sqlite3_finalize(st);
  return ok;
}

/* A complete UTF-8 string is already authenticated here. Bound both the raw
 * field and its compact JSON encoding; split only at character boundaries.
 * The retained body and evidence identity are independent of result pages. */
enum { P0_SCRIPT_MAX_PARTS = 65, P0_SCRIPT_PART_JSON_BYTES = 4800 };
static unsigned p0_script_parts(const uint8_t *text, size_t len, size_t ends[P0_SCRIPT_MAX_PARTS]) {
  unsigned parts = 0;
  for (size_t start = 0; start < len;) {
    if (parts == P0_SCRIPT_MAX_PARTS) return 0;
    size_t end = start, json = 0;
    while (end < len && end - start < EDR_BR_STR_LONG - 1u) {
      uint8_t c = text[end];
      size_t bytes = c == '"' || c == '\\' ? 2u : c >= 32 ? 1u : strchr("\b\f\n\r\t", c) ? 2u : 6u;
      if (json + bytes > P0_SCRIPT_PART_JSON_BYTES) break;
      json += bytes;
      ++end;
    }
    while (end > start && end < len && (text[end] & 0xc0u) == 0x80u) --end;
    if (end == start) return 0;
    ends[parts++] = end;
    start = end;
  }
  return parts;
}

static cJSON *p0_script_row(const P0ScriptRef *ref, const char *text, unsigned sequence,
                             unsigned index, unsigned total, const char *sha256) {
  cJSON *row = cJSON_CreateObject();
  if (!row || !manifest_add_u64_text(row, "host_seq", sequence) ||
      !manifest_add_u64(row, "type", EDR_EVENT_SCRIPT_POWERSHELL) ||
      !manifest_add_text(row, "source_event_id", ref->id) ||
      !manifest_add_u64_text(row, "first_ns", (uint64_t)ref->at) ||
      !manifest_add_u64_text(row, "last_ns", (uint64_t)ref->at) ||
      !manifest_add_u64(row, "count", 1) || !manifest_add_text(row, "path", "") ||
      !manifest_add_text(row, "old_path", "") || !manifest_add_text(row, "cmdline", text) ||
      !manifest_add_text(row, "net_dst", "") || !manifest_add_u64(row, "net_dport", 0) ||
      !manifest_add_text(row, "dns_query", "") || !manifest_add_text(row, "reg_key", "") ||
      !manifest_add_text(row, "reg_op", "") || !manifest_add_text(row, "task_path", "") ||
      !manifest_add_text(row, "logon_id", "")) {
    goto failed;
  }
  if (total > 1) {
    cJSON *part = cJSON_AddObjectToObject(row, "script_part");
    if (!part || !manifest_add_u64(part, "index", index) || !manifest_add_u64(part, "total", total) ||
        !manifest_add_text(part, "sha256", sha256)) goto failed;
  }
  return row;
failed:
  cJSON_Delete(row);
  return NULL;
}
#endif

#define EDR_P0_SCRIPT_FLOOD_DEDUP_SLOTS 32u

typedef struct {
  int used;
  char tenant_id[64];
  char endpoint_id[64];
  uint32_t pid;
  uint64_t process_start_key;
  uint64_t process_creation_filetime_100ns;
} P0ScriptFloodDedupSlot;

static P0ScriptFloodDedupSlot s_p0_script_flood_notified[EDR_P0_SCRIPT_FLOOD_DEDUP_SLOTS];
static uint32_t s_p0_script_flood_next_slot;
static EdrP0ScriptFloodAlert s_p0_script_flood_pending;
static int s_p0_script_flood_pending_ready;

static void p0_script_flood_reset_locked(void) {
  memset(s_p0_script_flood_notified, 0, sizeof(s_p0_script_flood_notified));
  s_p0_script_flood_next_slot = 0u;
  memset(&s_p0_script_flood_pending, 0, sizeof(s_p0_script_flood_pending));
  s_p0_script_flood_pending_ready = 0;
}

static int p0_script_flood_take_locked(EdrP0ScriptFloodAlert *out) {
  if (!out || !s_p0_script_flood_pending_ready) return 0;
  *out = s_p0_script_flood_pending;
  memset(&s_p0_script_flood_pending, 0, sizeof(s_p0_script_flood_pending));
  s_p0_script_flood_pending_ready = 0;
  return 1;
}

#ifdef EDR_HAVE_FIELD_AES_GCM
static void p0_script_flood_note_locked(const EdrBehaviorRecord *r, uint64_t budget_bytes) {
  if (!r || !r->pid || !r->process_start_key || !r->process_creation_filetime_100ns ||
      !r->tenant_id[0] || !r->endpoint_id[0] || !r->event_id[0] || r->event_time_ns <= 0 ||
      !budget_bytes) {
    return;
  }
  for (size_t i = 0u; i < EDR_P0_SCRIPT_FLOOD_DEDUP_SLOTS; ++i) {
    const P0ScriptFloodDedupSlot *slot = &s_p0_script_flood_notified[i];
    if (slot->used && slot->pid == r->pid &&
        slot->process_start_key == r->process_start_key &&
        slot->process_creation_filetime_100ns == r->process_creation_filetime_100ns &&
        !strcmp(slot->tenant_id, r->tenant_id) &&
        !strcmp(slot->endpoint_id, r->endpoint_id)) {
      return;
    }
  }
  P0ScriptFloodDedupSlot *dst =
      &s_p0_script_flood_notified[s_p0_script_flood_next_slot % EDR_P0_SCRIPT_FLOOD_DEDUP_SLOTS];
  s_p0_script_flood_next_slot++;
  memset(dst, 0, sizeof(*dst));
  dst->used = 1;
  copy_s(dst->tenant_id, sizeof(dst->tenant_id), r->tenant_id);
  copy_s(dst->endpoint_id, sizeof(dst->endpoint_id), r->endpoint_id);
  dst->pid = r->pid;
  dst->process_start_key = r->process_start_key;
  dst->process_creation_filetime_100ns = r->process_creation_filetime_100ns;

  memset(&s_p0_script_flood_pending, 0, sizeof(s_p0_script_flood_pending));
  copy_s(s_p0_script_flood_pending.tenant_id, sizeof(s_p0_script_flood_pending.tenant_id), r->tenant_id);
  copy_s(s_p0_script_flood_pending.endpoint_id, sizeof(s_p0_script_flood_pending.endpoint_id), r->endpoint_id);
  copy_s(s_p0_script_flood_pending.source_event_id, sizeof(s_p0_script_flood_pending.source_event_id), r->event_id);
  copy_s(s_p0_script_flood_pending.process_name, sizeof(s_p0_script_flood_pending.process_name), r->process_name);
  copy_s(s_p0_script_flood_pending.process_path, sizeof(s_p0_script_flood_pending.process_path), r->exe_path);
  s_p0_script_flood_pending.pid = r->pid;
  s_p0_script_flood_pending.process_start_key = r->process_start_key;
  s_p0_script_flood_pending.process_creation_filetime_100ns = r->process_creation_filetime_100ns;
  s_p0_script_flood_pending.timestamp_ns = r->event_time_ns;
  s_p0_script_flood_pending.budget_bytes = budget_bytes;
  s_p0_script_flood_pending.dropped_count = 1u;
  s_p0_script_flood_pending_ready = 1;
}
#endif

static void p0_script_capture_locked(const EdrBehaviorRecord *r, const char *trigger,
    unsigned first, char candidates[][160], uint32_t count, const PreparedContextArtifacts *post) {
#ifdef EDR_HAVE_FIELD_AES_GCM
  if (!p0_script_available_locked() || !sqlite3_get_autocommit(s_db) ||
      !parent_context_scope_text(r->event_id, sizeof(r->event_id)) ||
      r->type != EDR_EVENT_SCRIPT_POWERSHELL || !r->pid || !r->process_start_key ||
      !r->process_creation_filetime_100ns || strcmp(r->process_generation_source, "process_tree_cache_verified")) return;
  P0ScriptInput input = {0};
  input.preview_ok = (!*r->source_completeness || !strcmp(r->source_completeness, "COMPLETE")) &&
      !*r->source_truncated_fields && r->script_snippet[0] &&
      memchr(r->script_snippet, 0, sizeof(r->script_snippet)) &&
      edr_utf8_text_valid(r->script_snippet, strlen(r->script_snippet));
  if (trigger && !input.preview_ok) return;
  int create = trigger ? !!first :
      sqlite3_table_column_metadata(s_db, "main", "p0_script_evidence", "body", NULL, NULL, NULL, NULL, NULL) != SQLITE_OK;
  if (!trigger && !p0_script_has_owner(r, candidates, count, !create, &input)) goto finish;
  if (input.owners) {
    input.scratch = malloc(EDR_PS4104_ORIGINAL_MAX + P0_POST_OVERHEAD);
    if (!input.scratch) {
      set_error("P0 script supplement buffer unavailable; original context retained");
      goto finish;
    }
  }
  /* Never run pressure retirement or use reserved headroom to admit an
   * optional supplement. One bounded transaction per source, not per owner. */
  const char *mode = getenv("EDR_P0_SCRIPT_CAS");
  int cas = mode && !strcmp(mode, "1");
  int post_cas = cache_opt_bool("EDR_P0_POST_SCRIPT_CAS",
                                s_storage_opts.p0_post_script_cas,
                                s_storage_opts.p0_post_script_cas_configured, 0);
  const uint64_t work = 32768u + 8192u * (count + 1u) +
      (post_cas ? (2ULL * input.owners * P0_POST_CAS_REF_BYTES +
                   (input.owners ? input.length + 128u : 0u))
                : 2ULL * input.owners * (input.length + P0_POST_OVERHEAD));
  if (db_size_over_limit() != 0 ||
      edr_storage_add_bytes(edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), work) >
          sqlite_capacity_live_target() || !sqlite_database_write_allow(work) ||
      evidence_field_crypto_ensure_key_locked() != 1 || exec_sql("BEGIN IMMEDIATE;")) {
    set_error("P0 script supplement unavailable; original context retained");
    goto finish;
  }
  int ok = 1;
  if (create) {
    ok = !exec_sql(
      "CREATE TABLE IF NOT EXISTS p0_script_evidence("
      "candidate_id TEXT NOT NULL,fact_id TEXT NOT NULL,body BLOB NOT NULL,"
      "conflict INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(candidate_id,fact_id)) WITHOUT ROWID;"
      "CREATE TRIGGER IF NOT EXISTS p0_script_evidence_retire AFTER DELETE ON p0_candidates "
      "BEGIN DELETE FROM p0_script_evidence WHERE candidate_id=OLD.candidate_id; END;");
  }
  int inserted = 0;
  P0CasChoice plan = {0};
  plan.shared = -1;
  P0PostCasPlan post_plan = {0};
  P0CasChoice *choice = cas ? &plan : NULL;
  P0PostCasPlan *post_cas_plan = post_cas ? &post_plan : NULL;
  if (ok && trigger) ok = p0_script_store_one(r, trigger, first, NULL, choice, NULL, &inserted, &input);
  for (uint32_t i = 0; ok && i < count; ++i) {
    int added = 0;
    for (uint32_t j = 0; j < post->ref_count; ++j) {
      if (post->refs[j].candidate_index == i) { added = !post->refs[j].prior_fact; break; }
    }
    ok = p0_script_store_one(r, candidates[i], added, post, choice, post_cas_plan, &inserted, &input);
  }
  int preview_added = inserted - input.raw_added - input.post_cas_added;
  /* A replay, a refused edge or a v1 write needs no pool DDL or object
   * reserve. All references and the sole new object commit together. */
  if (ok && preview_added > 0 && cas && plan.packed_bytes) {
    uint64_t pooled_work = work + 32768u;
    ok = edr_storage_add_bytes(edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), pooled_work)
             <= sqlite_capacity_live_target() && sqlite_database_write_allow(pooled_work) &&
         p0_cas_schema(plan.first_pool ? preview_added : 0) && p0_cas_save(&plan);
  }
  if (ok && input.post_cas_added > 0 && post_cas && post_plan.save_needed) {
    uint64_t post_work = 32768u + (uint64_t)post_plan.packed_bytes;
    ok = edr_storage_add_bytes(edr_storage_add_bytes(s_status.db_bytes, s_status.wal_bytes), post_work)
             <= sqlite_capacity_live_target() && sqlite_database_write_allow(post_work) &&
         p0_post_cas_schema(post_plan.first_pool ? input.post_cas_added : 0) &&
         p0_post_cas_save(&post_plan);
  }
  int budget = ok && inserted ? p0_cas_generation_budget(r) : 1;
  if (!ok || budget != 1 || sqlite_live_size_over_limit(sqlite_capacity_live_target()) != 0 || exec_sql("COMMIT;")) {
    if (!sqlite3_get_autocommit(s_db)) sqlite_fence_failed_rollback("P0 script supplement");
    if (!budget) {
      ++s_status.db_budget_dropped;
      ++s_status.p0_script_budget_dropped;
      if (s_db && sqlite3_get_autocommit(s_db) && r->event_time_ns > 0 &&
          r->tenant_id[0] && r->endpoint_id[0]) {
        (void)coverage_gaps_record_locked(
            "cache_capacity", "policy_write_budget",
            r->tenant_id, r->endpoint_id,
            r->pid, r->process_start_key, r->process_creation_filetime_100ns,
            r->event_time_ns, r->event_time_ns, 1u, 1,
            "p0_script_generation_budget_v1");
      }
      p0_script_flood_note_locked(r, (uint64_t)p0_cas_generation_budget_limit());
      set_error("P0 script process budget exceeded; original context retained");
    } else set_error("P0 script supplement write failed; original context retained");
  } else if (preview_added > 0 && cas && plan.remember) p0_cas_recent(plan.id, 1);
  if (cas) OPENSSL_cleanse(&plan, sizeof(plan));
  p0_post_cas_plan_free(&post_plan);
finish:
  if (input.original) {
    OPENSSL_cleanse(input.original, input.length + 1u);
    free(input.original);
  }
  if (input.scratch) {
    OPENSSL_cleanse(input.scratch, EDR_PS4104_ORIGINAL_MAX + P0_POST_OVERHEAD);
    free(input.scratch);
  }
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
  selection->process_post = page->p0_script_post_v1;
  selection->count = !selection->process_post;
  int rc = window_read_owner(read);
  if (!rc && !read->owner[0]) rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  if (!rc) rc = window_check_projection(read);
  if (!rc) rc = window_read_post(read);
  if (!rc && read->scan_limited) rc = EDR_PARENT_CONTEXT_ERROR_BUDGET;
  if (!rc && (!selection->anchor_seen || !selection->count)) rc = EDR_PARENT_CONTEXT_ERROR_INTEGRITY;
  sqlite3_stmt *st = NULL;
  uint8_t preview[EDR_BR_STR_LONG], *plain = NULL;
  size_t cap = selection->process_post ? EDR_PS4104_ORIGINAL_MAX + 1u : sizeof(preview);
  if (rc) goto done;
  rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  plain = selection->process_post ? malloc(cap) : preview;
  if (!plain) goto done;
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
  unsigned sequence = 0;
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
        !p0_script_open(&frozen, read->owner, ref, sqlite3_column_blob(st, 0), sqlite3_column_bytes(st, 0), plain, cap, NULL) ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_reset(st) != SQLITE_OK) goto done;
    size_t ends[P0_SCRIPT_MAX_PARTS], len = strlen((char *)plain);
    unsigned parts = 1;
    ends[0] = len;
    if (ref->process_post) parts = p0_script_parts(plain, len, ends);
    if (!parts || parts > q->limit - sequence) { rc = EDR_PARENT_CONTEXT_ERROR_BUDGET; goto done; }
    char digest[65] = "";
    if (parts > 1 && edr_sha256_hex(plain, len, digest)) goto done;
    for (unsigned j = 0; j < parts; ++j) {
      if ((rc = alert_window_deadline_error(read)) != 0) goto done;
      uint8_t saved = plain[ends[j]];
      plain[ends[j]] = 0;
      cJSON *row = p0_script_row(ref, (char *)plain + (j ? ends[j - 1] : 0), ++sequence, j + 1, parts, digest);
      plain[ends[j]] = saved;
      if (!row) { rc = EDR_PARENT_CONTEXT_ERROR_STORAGE; goto done; }
      rc = emit(context, row); /* Consumes the row, even on error. */
      if (rc) goto done;
    }
  }
  rc = 0;
done:
  if (plain) OPENSSL_cleanse(plain, cap);
  if (selection->process_post) free(plain);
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
