#if defined(EDR_HAVE_SQLITE)
#include "evidence_context_store.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fail(EdrContextStore *s, const char *operation) {
  s->sqlite_error_code = sqlite3_extended_errcode(s->db);
  snprintf(s->error, sizeof(s->error), "%s: sqlite=%d %s", operation,
           s->sqlite_error_code, sqlite3_errmsg(s->db));
  return -1;
}

static int sql(EdrContextStore *s, const char *text) {
  if (sqlite3_exec(s->db, text, NULL, NULL, NULL) != SQLITE_OK)
    return fail(s, "context SQL failed");
  return 0;
}

static int prepare(EdrContextStore *s, sqlite3_stmt **st, const char *text) {
  if (sqlite3_prepare_v2(s->db, text, -1, st, NULL) != SQLITE_OK)
    return fail(s, "prepare context statement failed");
  return 0;
}

static int text(sqlite3_stmt *st, int n, const char *value) {
  return value ? sqlite3_bind_text(st, n, value, -1, SQLITE_TRANSIENT)
               : sqlite3_bind_null(st, n);
}

static void reset(sqlite3_stmt *st) {
  sqlite3_reset(st);
  sqlite3_clear_bindings(st);
}

static int layout_to_user_version(int format, int fenced) {
  if (format <= 2) return format + (fenced ? 3 : 0);
  return fenced ? 7 : 6;
}

static int version(EdrContextStore *s) {
  sqlite3_stmt *st = NULL;
  int v = -1;
  if (prepare(s, &st, "PRAGMA user_version") == 0 && sqlite3_step(st) == SQLITE_ROW)
    v = sqlite3_column_int(st, 0);
  sqlite3_finalize(st);
  if (v < 0 || v > 7) {
    snprintf(s->error, sizeof(s->error), "unsupported evidence cache format %d", v);
    return -1;
  }
  int fenced = (v >= 3 && v <= 5) || v == 7;
  if (fenced) {
    /* An unsupported reader rejects user_version before replacing views.
     * Never interpret an arbitrary future/corrupt marker as a supported store. */
    int valid = 0;
    if (prepare(s, &st, "SELECT 1 FROM context_retirement_progress r JOIN p0_candidates p "
        "ON p.candidate_id=r.candidate_id WHERE r.phase=2 AND p.retention_policy_version=1 "
        "AND p.local_retention_state='retirement_eligible' LIMIT 1;") == 0)
      valid = sqlite3_step(st) == SQLITE_ROW;
    sqlite3_finalize(st);
    if (!valid) {
      snprintf(s->error,sizeof(s->error),"unsupported evidence cache retirement fence %d",v);
      return -1;
    }
  }
  if (v >= 6) return 3;
  return fenced ? v - 3 : v;
}

static const char legacy_schema[] =
    "CREATE TABLE IF NOT EXISTS context_facts ("
    "fact_id TEXT PRIMARY KEY,endpoint_id TEXT,tenant_id TEXT,"
    "manifest_template_json TEXT NOT NULL,created_ns INTEGER,updated_ns INTEGER);"
    "CREATE INDEX IF NOT EXISTS idx_context_facts_ep_time ON context_facts(endpoint_id,updated_ns);"
    "CREATE TABLE IF NOT EXISTS candidate_context_refs ("
    "artifact_id TEXT PRIMARY KEY,candidate_id TEXT NOT NULL,fact_id TEXT NOT NULL,"
    "candidate_id_json TEXT NOT NULL,created_ns INTEGER,upload_status TEXT,minio_key TEXT,"
    "UNIQUE(candidate_id,fact_id));"
    "CREATE INDEX IF NOT EXISTS idx_candidate_context_refs_candidate ON candidate_context_refs(candidate_id,created_ns);"
    "CREATE INDEX IF NOT EXISTS idx_candidate_context_refs_fact ON candidate_context_refs(fact_id);";

static const char compact_schema[] =
    "CREATE TABLE context_fact_keys (id INTEGER PRIMARY KEY,fact_id TEXT NOT NULL UNIQUE "
    "REFERENCES context_facts(fact_id));"
    "CREATE TABLE context_candidates (id INTEGER PRIMARY KEY,candidate_id TEXT NOT NULL UNIQUE,"
    "candidate_id_json TEXT NOT NULL);"
    "CREATE TABLE compact_context_refs (id INTEGER PRIMARY KEY,"
    "candidate_key INTEGER NOT NULL REFERENCES context_candidates(id),"
    "fact_key INTEGER NOT NULL REFERENCES context_fact_keys(id),"
    "source_identity BLOB,artifact_override TEXT UNIQUE,candidate_json_override TEXT,"
    "created_ns INTEGER,upload_status TEXT,minio_key TEXT,"
    "CHECK((source_identity IS NOT NULL AND length(source_identity)=32 AND artifact_override IS NULL) OR "
    "(source_identity IS NULL AND artifact_override IS NOT NULL)),"
    /* Keep the table constraint used by retirement's owner/fact cursor. */
    "UNIQUE(candidate_key,fact_key));"
    /* Keep the name expected by installed startup cost probes. Rows for one
     * source arrive together during fanout. Keeping this index unique also
     * preserves the installed writer's candidate/source conflict target. */
    "CREATE UNIQUE INDEX idx_compact_context_candidate_time "
    "ON compact_context_refs(source_identity,candidate_key);"
    "CREATE INDEX idx_compact_context_fact ON compact_context_refs(fact_key);"
    /* INTEGER PRIMARY KEY is already the index's implicit tie-breaker. Keeping
     * candidate_key here widens every entry and forces a sort for oldest-id
     * scans. Existing wider indexes remain compatible; do not rebuild them
     * during startup or a near-full reference migration. */
    "CREATE INDEX idx_compact_context_time ON compact_context_refs(created_ns);";

static const char owner_ranges_schema[] =
    "CREATE TABLE compact_context_owner_ranges ("
    "id INTEGER PRIMARY KEY,"
    "first_candidate_key INTEGER NOT NULL REFERENCES context_candidates(id),"
    "last_candidate_key INTEGER NOT NULL REFERENCES context_candidates(id),"
    "fact_key INTEGER NOT NULL REFERENCES context_fact_keys(id),"
    "source_identity BLOB NOT NULL CHECK(length(source_identity)=32),"
    "created_ns INTEGER NOT NULL,"
    "CHECK(last_candidate_key>first_candidate_key AND last_candidate_key-first_candidate_key<256),"
    "UNIQUE(source_identity,first_candidate_key),"
    "UNIQUE(fact_key,first_candidate_key));"
    "CREATE INDEX idx_owner_ranges_owner ON compact_context_owner_ranges(first_candidate_key,last_candidate_key);"
    "CREATE INDEX idx_owner_ranges_fact ON compact_context_owner_ranges(fact_key);"
    "CREATE INDEX idx_owner_ranges_time ON compact_context_owner_ranges(created_ns);";

/* SQLite retains CREATE text without its final semicolon. Exact byte matching
 * is intentional: a same-name old or damaged guard is never accepted merely
 * because it exists. The caller supplies only its authoritative SQL constant.
 * SAVEPOINT also makes a standalone replacement atomic on CREATE failure. */
int edr_context_store_ensure_schema_object(EdrContextStore *s, const char *kind,
                                      const char *name,
                                      const char *create_sql) {
  sqlite3_stmt *st = NULL; char *drop = NULL; int result = -1, matches = 0;
  if (!s || !s->db || !name || !create_sql || !kind ||
      (strcmp(kind,"trigger") && strcmp(kind,"view"))) return -1;
  if (sql(s, "SAVEPOINT startup_schema_object;") != 0) return -1;
  if (prepare(s, &st, "SELECT sql FROM main.sqlite_master WHERE type=?1 AND name=?2;") != 0 ||
      sqlite3_bind_text(st, 1, kind, -1, SQLITE_STATIC) != SQLITE_OK ||
      sqlite3_bind_text(st, 2, name, -1, SQLITE_STATIC) != SQLITE_OK) goto done;
  int step = sqlite3_step(st);
  if (step == SQLITE_ROW) {
    size_t expected = strlen(create_sql);
    if (expected && create_sql[expected - 1u] == ';') --expected;
    const char *stored = (const char *)sqlite3_column_text(st, 0);
    int bytes = sqlite3_column_bytes(st, 0);
    matches = sqlite3_column_type(st, 0) == SQLITE_TEXT && stored && bytes >= 0 &&
        (size_t)bytes == expected && !memcmp(stored, create_sql, expected);
    if (sqlite3_step(st) != SQLITE_DONE) { fail(s, "read schema definition failed"); goto done; }
  } else if (step != SQLITE_DONE) { fail(s, "read schema definition failed"); goto done; }
  sqlite3_finalize(st); st = NULL;
  if (!matches) {
    drop = sqlite3_mprintf("DROP %s IF EXISTS \"%w\";", kind, name);
    if (!drop) { snprintf(s->error,sizeof(s->error),"allocate schema replacement failed"); goto done; }
    if (sql(s, drop) != 0 || sql(s, create_sql) != 0) goto done;
  }
  if (sql(s, "RELEASE startup_schema_object;") != 0) goto done;
  result = 0;
done:
  sqlite3_finalize(st); sqlite3_free(drop);
  if (result) {
    /* A quota/FULL error may have rolled back the whole SQLite transaction.
     * Never replace the original failure with a missing-savepoint diagnostic. */
    (void)sqlite3_exec(s->db,"ROLLBACK TO startup_schema_object;RELEASE startup_schema_object;",NULL,NULL,NULL);
  }
  return result;
}

static int views(EdrContextStore *s) {
  const char *projection = s->format >= 3 ?
      "CREATE VIEW context_reference_projection AS "
      "SELECT artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key "
      "FROM candidate_context_refs UNION ALL "
      "SELECT COALESCE(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity))),"
      "c.candidate_id,f.fact_id,COALESCE(r.candidate_json_override,c.candidate_id_json),"
      "r.created_ns,r.upload_status,r.minio_key FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "UNION ALL SELECT c.candidate_id||':post_context:'||lower(hex(g.source_identity)),"
      "c.candidate_id,f.fact_id,c.candidate_id_json,g.created_ns,'local_manifest','' "
      "FROM compact_context_owner_ranges g "
      "JOIN context_candidates c ON c.id>=g.first_candidate_key AND c.id<=g.last_candidate_key "
      "JOIN context_fact_keys f ON f.id=g.fact_key "
      "WHERE g.first_candidate_key BETWEEN c.id-255 AND c.id;" :
      s->format ?
      "CREATE VIEW context_reference_projection AS "
      "SELECT artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key "
      "FROM candidate_context_refs UNION ALL "
      "SELECT COALESCE(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity))),"
      "c.candidate_id,f.fact_id,COALESCE(r.candidate_json_override,c.candidate_id_json),"
      "r.created_ns,r.upload_status,r.minio_key FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key;"
      : "CREATE VIEW context_reference_projection AS SELECT artifact_id,candidate_id,fact_id,"
        "candidate_id_json,created_ns,upload_status,minio_key FROM candidate_context_refs;";
  if (edr_context_store_ensure_schema_object(s,"view","context_reference_projection",projection) != 0) return -1;
  return edr_context_store_ensure_schema_object(s,"view","materialized_artifacts",
      "CREATE VIEW materialized_artifacts AS "
      "SELECT artifact_id,endpoint_id,tenant_id,candidate_id,artifact_type,path,sha256,"
      "manifest_json,created_ns,upload_status,minio_key FROM artifacts a "
      "WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=a.candidate_id AND p.local_retention_state='retirement_eligible') "
      "AND (a.artifact_type<>'post_context' OR NOT EXISTS ("
      "SELECT 1 FROM context_reference_projection r WHERE r.artifact_id=a.artifact_id)) "
      "UNION ALL SELECT r.artifact_id,f.endpoint_id,f.tenant_id,r.candidate_id,'post_context','','',"
      "replace(f.manifest_template_json,'\"candidate_id\":null','\"candidate_id\":'||r.candidate_id_json),"
      "CASE WHEN f.updated_ns>r.created_ns THEN f.updated_ns ELSE r.created_ns END,"
      "r.upload_status,r.minio_key FROM context_reference_projection r "
      "JOIN context_facts f ON f.fact_id=r.fact_id WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p "
      "WHERE p.candidate_id=r.candidate_id AND p.local_retention_state='retirement_eligible');");
}

int edr_context_store_check_format(EdrContextStore *s, sqlite3 *db) {
  memset(s, 0, sizeof(*s));
  s->db = db;
  s->format = version(s);
  return s->format < 0 ? -1 : 0;
}

int edr_context_store_open(EdrContextStore *s, sqlite3 *db) {
  if (edr_context_store_check_format(s, db) != 0) return -1;
  if (sql(s, "PRAGMA foreign_keys=ON;") != 0) return -1;
  /* Do not create missing compact tables on a versioned database: that would
   * turn corruption into an apparently successful empty store. */
  if (s->format) {
    sqlite3_stmt *st = NULL;
    if (prepare(s, &st, "SELECT r.id,c.candidate_id,f.id FROM compact_context_refs r "
                        "JOIN context_candidates c ON c.id=r.candidate_key "
                        "JOIN context_fact_keys f ON f.id=r.fact_key LIMIT 0") != 0) return -1;
    sqlite3_finalize(st);
    if (s->format >= 3) {
      if (prepare(s, &st, "SELECT g.id,g.first_candidate_key,g.last_candidate_key,g.fact_key,"
                          "g.source_identity,g.created_ns FROM compact_context_owner_ranges g LIMIT 0") != 0)
        return -1;
      sqlite3_finalize(st);
    }
  } else if (sql(s, legacy_schema) != 0) return -1;
  /* octet_length arrived in SQLite 3.43. Unlike length(CAST(text AS BLOB)),
   * its column-size optimization avoids reading overflow payload pages.
   * column_bytes counts UTF-8 after text conversion; keep the original path
   * for UTF-16 databases so retirement's literal-byte budget stays identical. */
  if (sqlite3_libversion_number() >= 3043000) {
    sqlite3_stmt *st = NULL;
    if (prepare(s, &st, "PRAGMA main.encoding;") != 0) return -1;
    if (sqlite3_step(st) != SQLITE_ROW) {
      sqlite3_finalize(st);
      return fail(s, "read context database encoding failed");
    }
    const char *encoding = (const char *)sqlite3_column_text(st, 0);
    s->use_fact_octet_length = encoding && !strcmp(encoding, "UTF-8");
    sqlite3_finalize(st);
    if (s->use_fact_octet_length) {
      /* An additive/foreign schema still receives the original SELECT * byte
       * accounting. Only replace the payload in the exact owned layout. */
      static const char *columns[] = {"fact_id", "endpoint_id", "tenant_id",
          "manifest_template_json", "created_ns", "updated_ns"};
      if (prepare(s, &st, "SELECT * FROM context_facts LIMIT 0;") != 0) return -1;
      s->use_fact_octet_length = sqlite3_column_count(st) == 6;
      for (int i = 0; s->use_fact_octet_length && i < 6; ++i) {
        const char *name = sqlite3_column_name(st, i);
        s->use_fact_octet_length = name && !strcmp(name, columns[i]);
      }
      sqlite3_finalize(st);
    }
  }
  if (sql(s, "BEGIN IMMEDIATE;") != 0) return -1;
  if (views(s) != 0 || sql(s, "COMMIT;") != 0) {
    sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL);
    return -1;
  }
  return 0;
}

static void store_finalize_cached_stmts(EdrContextStore *s) {
  if (!s) return;
  sqlite3_stmt **slots[] = {
      &s->cached_lookup, &s->cached_fresh_source,
      &s->cached_candidate_find,
      &s->cached_candidate_insert,
      &s->cached_fact_find,
      &s->cached_fact_number,
      &s->cached_ref_insert,
      &s->cached_old_delete,
      &s->cached_legacy_insert,
      &s->cached_range_insert,
      &s->cached_batch_fresh,
  };
  for (size_t i = 0u; i < sizeof(slots) / sizeof(slots[0]); ++i) {
    if (*slots[i]) {
      sqlite3_finalize(*slots[i]);
      *slots[i] = NULL;
    }
  }
}

void edr_context_store_enable_stmt_cache(EdrContextStore *s) {
  if (s && s->db) s->cache_stmts = 1;
}

void edr_context_store_close(EdrContextStore *s) {
  if (!s) return;
  store_finalize_cached_stmts(s);
  s->cache_stmts = 0;
  s->db = NULL;
}

/* At most one small progress row per existing policy owner; no payloads or
 * tombstones. Validation cursors are disposable, physical-drain intent is not.
 * Replays, delivery changes and scope changes invalidate proof before deletion.
 * Once logically retired, a candidate cannot acquire a new delivery/reference.
 * Shared fact payload updates remain legal: their scope and references, rather
 * than payload age, determine whether the fact can be physically removed. */
static int retirement_progress_schema(EdrContextStore *s) {
  if (sql(s,
      "CREATE TABLE IF NOT EXISTS context_retirement_progress("
      "candidate_id TEXT PRIMARY KEY REFERENCES p0_candidates(candidate_id) ON DELETE CASCADE,"
      "phase INTEGER NOT NULL CHECK(phase BETWEEN 0 AND 2),reason INTEGER NOT NULL CHECK(reason IN(0,1)),"
      "legacy_cursor TEXT NOT NULL DEFAULT '',compact_cursor INTEGER NOT NULL DEFAULT 0 CHECK(compact_cursor>=0));"
      "CREATE INDEX IF NOT EXISTS idx_context_retirement_phase ON context_retirement_progress(phase);"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_candidate_write BEFORE UPDATE ON p0_candidates "
      "WHEN OLD.local_retention_state='retirement_eligible' "
      "BEGIN SELECT RAISE(ABORT,'candidate retirement in progress'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_candidate_invalidate AFTER UPDATE ON p0_candidates "
      "BEGIN DELETE FROM context_retirement_progress WHERE candidate_id=OLD.candidate_id AND phase<2; END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_scope BEFORE UPDATE OF fact_id,endpoint_id,tenant_id ON context_facts "
      "WHEN (NEW.fact_id IS NOT OLD.fact_id OR NEW.endpoint_id IS NOT OLD.endpoint_id OR NEW.tenant_id IS NOT OLD.tenant_id) "
      "AND EXISTS(SELECT 1 FROM context_reference_projection r JOIN context_retirement_progress p ON p.candidate_id=r.candidate_id "
      "WHERE r.fact_id=OLD.fact_id AND p.phase=2) "
      "BEGIN SELECT RAISE(ABORT,'retiring context fact scope is immutable'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_invalidate AFTER UPDATE OF fact_id,endpoint_id,tenant_id ON context_facts "
      "WHEN NEW.fact_id IS NOT OLD.fact_id OR NEW.endpoint_id IS NOT OLD.endpoint_id OR NEW.tenant_id IS NOT OLD.tenant_id "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND candidate_id IN("
      "SELECT candidate_id FROM context_reference_projection WHERE fact_id=OLD.fact_id OR fact_id=NEW.fact_id); END;") != 0) return -1;
  static const struct { const char *table, *owner; } tables[] = {
    {"artifacts", "%s.candidate_id"},
    {"candidate_context_refs", "%s.candidate_id"},
    {"context_candidates", "%s.candidate_id"},
    {"compact_context_refs", "(SELECT candidate_id FROM context_candidates WHERE id=%s.candidate_key)"}
  };
  for (unsigned i=0; i<(s->format ? 4u : 2u); ++i) {
    char *old=sqlite3_mprintf(tables[i].owner,"OLD"), *fresh=sqlite3_mprintf(tables[i].owner,"NEW");
    if (!old || !fresh) { sqlite3_free(old); sqlite3_free(fresh); return -1; }
    for (unsigned op=0; op<3; ++op) {
      const char *event=op==0 ? "INSERT" : op==1 ? "UPDATE" : "DELETE";
      char *statement=sqlite3_mprintf(
          "CREATE TRIGGER IF NOT EXISTS retirement_progress_%s_%s AFTER %s ON %s "
          "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND (candidate_id=%s OR candidate_id=%s); END;",
          tables[i].table,event,event,tables[i].table,op==0 ? fresh : old,op==2 ? old : fresh);
      int rc=statement ? sql(s,statement) : -1; sqlite3_free(statement);
      if (!rc && op<2) {
        if (s->format >= 3 && op == 0 && i == 3) {
          statement=sqlite3_mprintf(
            "CREATE TRIGGER IF NOT EXISTS retirement_freeze_compact_context_refs_INSERT BEFORE INSERT ON compact_context_refs "
            "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
            "WHERE c.id=NEW.candidate_key AND p.local_retention_state='retirement_eligible') "
            "AND NOT(NEW.source_identity IS NOT NULL AND NEW.artifact_override IS NULL AND NEW.candidate_json_override IS NULL "
            "AND NEW.upload_status='local_manifest' AND NEW.minio_key='' AND EXISTS(SELECT 1 FROM compact_context_owner_ranges g "
            "WHERE g.first_candidate_key BETWEEN NEW.candidate_key-255 AND NEW.candidate_key AND g.last_candidate_key>=NEW.candidate_key "
            "AND g.fact_key=NEW.fact_key AND g.source_identity=NEW.source_identity AND g.created_ns=NEW.created_ns)) "
            "BEGIN SELECT RAISE(ABORT,'candidate retirement in progress'); END;");
        } else {
          statement=sqlite3_mprintf(
            "CREATE TRIGGER IF NOT EXISTS retirement_freeze_%s_%s BEFORE %s ON %s "
            "WHEN EXISTS(SELECT 1 FROM p0_candidates WHERE local_retention_state='retirement_eligible' "
            "AND (candidate_id=%s OR candidate_id=%s)) "
            "BEGIN SELECT RAISE(ABORT,'candidate retirement in progress'); END;",
            tables[i].table,event,event,tables[i].table,op==0 ? fresh : old,fresh);
        }
        rc=statement ? sql(s,statement) : -1; sqlite3_free(statement);
      }
      if (rc) { sqlite3_free(old); sqlite3_free(fresh); return -1; }
    }
    sqlite3_free(old); sqlite3_free(fresh);
  }
  if (s->format >= 3 && sql(s,
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_owner_ranges_INSERT AFTER INSERT ON compact_context_owner_ranges "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND candidate_id IN("
      "SELECT candidate_id FROM context_candidates WHERE id>=NEW.first_candidate_key AND id<=NEW.last_candidate_key); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_owner_ranges_UPDATE AFTER UPDATE ON compact_context_owner_ranges "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND candidate_id IN("
      "SELECT candidate_id FROM context_candidates WHERE (id>=OLD.first_candidate_key AND id<=OLD.last_candidate_key) "
      "OR (id>=NEW.first_candidate_key AND id<=NEW.last_candidate_key)); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_owner_ranges_DELETE AFTER DELETE ON compact_context_owner_ranges "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND candidate_id IN("
      "SELECT candidate_id FROM context_candidates WHERE id>=OLD.first_candidate_key AND id<=OLD.last_candidate_key); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_freeze_owner_ranges_INSERT BEFORE INSERT ON compact_context_owner_ranges "
      "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
      "WHERE c.id>=NEW.first_candidate_key AND c.id<=NEW.last_candidate_key AND p.local_retention_state='retirement_eligible') "
      "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.fact_key=NEW.fact_key "
      "AND g.source_identity=NEW.source_identity AND g.created_ns=NEW.created_ns "
      "AND g.first_candidate_key BETWEEN NEW.first_candidate_key-255 AND NEW.first_candidate_key "
      "AND g.last_candidate_key>=NEW.last_candidate_key) "
      "BEGIN SELECT RAISE(ABORT,'candidate retirement in progress'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_freeze_owner_ranges_UPDATE BEFORE UPDATE ON compact_context_owner_ranges "
      "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
      "WHERE ((c.id>=OLD.first_candidate_key AND c.id<=OLD.last_candidate_key) OR "
      "(c.id>=NEW.first_candidate_key AND c.id<=NEW.last_candidate_key)) AND p.local_retention_state='retirement_eligible') "
      "AND (NEW.fact_key IS NOT OLD.fact_key OR NEW.source_identity IS NOT OLD.source_identity "
      "OR NEW.created_ns IS NOT OLD.created_ns OR NEW.first_candidate_key<OLD.first_candidate_key "
      "OR NEW.last_candidate_key>OLD.last_candidate_key OR EXISTS("
      "SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
      "WHERE c.id>=OLD.first_candidate_key AND c.id<=OLD.last_candidate_key "
      "AND (c.id<NEW.first_candidate_key OR c.id>NEW.last_candidate_key) "
      "AND p.local_retention_state!='retirement_eligible' "
      "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=c.id AND r.fact_key=OLD.fact_key "
      "AND r.source_identity=OLD.source_identity AND r.artifact_override IS NULL AND r.candidate_json_override IS NULL "
      "AND r.created_ns=OLD.created_ns AND r.upload_status='local_manifest' AND r.minio_key='') "
      "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.id!=OLD.id "
      "AND g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id "
      "AND g.fact_key=OLD.fact_key AND g.source_identity=OLD.source_identity AND g.created_ns=OLD.created_ns))) "
      "BEGIN SELECT RAISE(ABORT,'candidate retirement in progress'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_key_update BEFORE UPDATE ON context_fact_keys "
      "WHEN EXISTS(SELECT 1 FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key "
      "JOIN context_retirement_progress p ON p.candidate_id=c.candidate_id WHERE r.fact_key=OLD.id AND p.phase=2) "
      "OR EXISTS(SELECT 1 FROM compact_context_owner_ranges g JOIN context_candidates c "
      "ON c.id>=g.first_candidate_key AND c.id<=g.last_candidate_key JOIN context_retirement_progress p "
      "ON p.candidate_id=c.candidate_id WHERE g.fact_key=OLD.id AND p.phase=2) "
      "BEGIN SELECT RAISE(ABORT,'retiring fact dictionary is immutable'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_key_invalidate AFTER UPDATE ON context_fact_keys "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND (candidate_id IN(SELECT c.candidate_id "
      "FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key WHERE r.fact_key IN(OLD.id,NEW.id)) "
      "OR candidate_id IN(SELECT c.candidate_id FROM compact_context_owner_ranges g JOIN context_candidates c "
      "ON c.id>=g.first_candidate_key AND c.id<=g.last_candidate_key WHERE g.fact_key IN(OLD.id,NEW.id))); END;") != 0)
    return -1;
  if (s->format && s->format < 3 && sql(s,
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_key_update BEFORE UPDATE ON context_fact_keys "
      "WHEN EXISTS(SELECT 1 FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key "
      "JOIN context_retirement_progress p ON p.candidate_id=c.candidate_id WHERE r.fact_key=OLD.id AND p.phase=2) "
      "BEGIN SELECT RAISE(ABORT,'retiring fact dictionary is immutable'); END;"
      "CREATE TRIGGER IF NOT EXISTS retirement_progress_fact_key_invalidate AFTER UPDATE ON context_fact_keys "
      "BEGIN DELETE FROM context_retirement_progress WHERE phase<2 AND candidate_id IN(SELECT c.candidate_id "
      "FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key WHERE r.fact_key IN(OLD.id,NEW.id)); END;")!=0) return -1;
  return 0;
}

int edr_context_store_index_inventory(sqlite3 *db, const char *table, uint64_t *bytes) {
  if (!db || !table || !bytes) return 0;
  sqlite3_stmt *st=NULL; char *query=NULL, *next=NULL; unsigned columns=0;
  char *pragma=sqlite3_mprintf("PRAGMA table_info(\"%w\");",table);
  if(!pragma || sqlite3_prepare_v2(db,pragma,-1,&st,NULL)!=SQLITE_OK) {sqlite3_free(pragma);return 0;}
  sqlite3_free(pragma);
  query=sqlite3_mprintf("SELECT COALESCE(SUM(128");
  if(!query) goto failed;
  int rc;
  while((rc=sqlite3_step(st))==SQLITE_ROW) {
    const char *column=(const char *)sqlite3_column_text(st,1);
    if(!column) goto failed;
    next=sqlite3_mprintf("%s+16+COALESCE(length(CAST(\"%w\" AS BLOB)),0)",query,column);
    sqlite3_free(query);query=next;next=NULL;
    if(!query) goto failed;
    ++columns;
  }
  sqlite3_finalize(st);st=NULL;
  if(rc!=SQLITE_DONE) goto failed;
  if(!columns) {*bytes=0;sqlite3_free(query);return 1;}
  next=sqlite3_mprintf("%s),0) FROM \"%w\";",query,table);
  sqlite3_free(query);query=next;next=NULL;
  if(!query || sqlite3_prepare_v2(db,query,-1,&st,NULL)!=SQLITE_OK || sqlite3_step(st)!=SQLITE_ROW ||
      sqlite3_column_type(st,0)!=SQLITE_INTEGER || sqlite3_column_int64(st,0)<0) goto failed;
  *bytes=(uint64_t)sqlite3_column_int64(st,0);
  sqlite3_finalize(st);sqlite3_free(query);return 1;
failed:
  sqlite3_finalize(st);sqlite3_free(query);return 0;
}

int edr_context_store_retirement_schema_pages(EdrContextStore *s,
    uint64_t pages, uint64_t page_size, uint64_t *required) {
  sqlite3 *model = NULL; sqlite3_stmt *objects = NULL, *existing = NULL;
  int result = -1, step, inventory_measured = 0;
  uint64_t inventory = 0;
  if (!s || !s->db || !required || page_size < 512 || page_size > 65536 || pages > UINT32_MAX) return -1;
  *required = 0;
  /* Render the SAME DDL into a bounded, empty private catalog. The placeholders
   * have no endpoint data and only satisfy CREATE TRIGGER's table lookup.
   * This is neither a copy of the evidence DB nor a speculative new schema. */
  if (sqlite3_open(":memory:",&model) != SQLITE_OK) goto done;
  EdrContextStore probe = {0}; probe.db=model; probe.format=s->format;
  if (sql(&probe,"PRAGMA max_page_count=64;"
      "CREATE TABLE p0_candidates(candidate_id TEXT);CREATE TABLE artifacts(candidate_id TEXT);"
      "CREATE TABLE context_facts(fact_id TEXT);CREATE TABLE candidate_context_refs(candidate_id TEXT);"
      "CREATE TABLE context_candidates(id INTEGER,candidate_id TEXT);"
      "CREATE TABLE compact_context_refs(candidate_key INTEGER,fact_key INTEGER,source_identity BLOB,artifact_override TEXT,candidate_json_override TEXT,created_ns INTEGER,upload_status TEXT,minio_key TEXT);"
      "CREATE TABLE context_fact_keys(id INTEGER);") ||
      (s->format >= 3 && sql(&probe,"CREATE TABLE compact_context_owner_ranges(id INTEGER PRIMARY KEY,"
      "first_candidate_key INTEGER,last_candidate_key INTEGER,fact_key INTEGER,source_identity BLOB,created_ns INTEGER);")) ||
      retirement_progress_schema(&probe)) goto done;
  if (sqlite3_prepare_v2(model,"SELECT type,name,sql,rootpage FROM sqlite_master WHERE "
      "type='trigger' OR tbl_name='context_retirement_progress';",-1,&objects,NULL)!=SQLITE_OK ||
      prepare(s,&existing,"SELECT type,sql FROM sqlite_master WHERE name=?1;")!=0) goto done;
  /* A rowid catalog branch has at least two children. Charging a whole split
   * path per new object deliberately overestimates normal packed catalogs;
   * do not infer free space inside already occupied catalog pages. Add a leaf
   * and overflow allowance for the literal DDL/record header and actual roots.
   * This admission bound is conservative, not a promise against later IO/busy. */
  uint64_t depth=1;
  for (uint64_t n=pages; n>1; n=(n+1)/2) ++depth;
  /* Maximum reserved region (255), database header (100), B-tree header and
   * cell-pointer allowance (16). Per-record headers are charged below. */
  uint64_t usable=page_size-255u-100u-16u;
  while ((step=sqlite3_step(objects))==SQLITE_ROW) {
    reset(existing);
    if (sqlite3_bind_value(existing,1,sqlite3_column_value(objects,1))!=SQLITE_OK) goto done;
    int found=sqlite3_step(existing);
    if (found==SQLITE_ROW) {
      const char *kind=(const char *)sqlite3_column_text(objects,0);
      const char *old_kind=(const char *)sqlite3_column_text(existing,0);
      int a=sqlite3_column_bytes(objects,2), b=sqlite3_column_bytes(existing,1);
      if (!kind || !old_kind || strcmp(kind,old_kind) || a!=b ||
          sqlite3_column_type(objects,2)!=sqlite3_column_type(existing,1) ||
          (a && memcmp(sqlite3_column_text(objects,2),sqlite3_column_text(existing,1),(size_t)a))) goto done;
      continue;
    }
    if (found!=SQLITE_DONE) goto done;
    uint64_t bytes=(uint64_t)sqlite3_column_bytes(objects,2)+
                   (uint64_t)sqlite3_column_bytes(objects,1)*2u+128u;
    *required += depth+1u+(bytes+usable-1u)/usable+
                 (sqlite3_column_int64(objects,3)>0 ? 1u : 0u);
    if (!strcmp((const char *)sqlite3_column_text(objects,0),"index")) {
      /* A supported old store may already have nonempty progress. Reuse the
       * physical-startup inventory: twice all source-row bytes bounds the
       * sparse index; DDL/root costs alone describe only an empty table.
       * The caller's read transaction and progress deadline also cover SUM. */
      if (!inventory_measured &&
          !edr_context_store_index_inventory(s->db,"context_retirement_progress",&inventory)) goto done;
      inventory_measured=1;
      if (inventory>UINT64_MAX/2u) goto done;
      uint64_t payload=inventory*2u;
      uint64_t row_pages=payload/usable+(payload%usable!=0);
      if (row_pages>UINT64_MAX-*required) goto done;
      *required+=row_pages;
    }
  }
  if (step==SQLITE_DONE) result=0;
done:
  sqlite3_finalize(objects); sqlite3_finalize(existing); if(model)sqlite3_close(model);
  return result;
}

int edr_context_store_sync_retirement_fence(EdrContextStore *s) {
  sqlite3_stmt *st=NULL; int pending=-1;
  if (!s || sqlite3_get_autocommit(s->db)) return -1;
  if (prepare(s,&st,"SELECT 1 FROM context_retirement_progress WHERE phase=2 LIMIT 1;")==0) {
    int rc=sqlite3_step(st);
    if (rc==SQLITE_ROW || rc==SQLITE_DONE) pending=rc==SQLITE_ROW;
  }
  sqlite3_finalize(st); if(pending<0)return -1;
  st=NULL; int current=-1;
  if (prepare(s,&st,"PRAGMA user_version;")==0 && sqlite3_step(st)==SQLITE_ROW)
    current=sqlite3_column_int(st,0);
  sqlite3_finalize(st); if(current<0)return -1;
  int expected = layout_to_user_version(s->format, pending);
  if (current == expected) return 0;
  char statement[64];
  snprintf(statement,sizeof(statement),"PRAGMA user_version=%d;",expected);
  return sql(s,statement);
}

static int set_layout_version(EdrContextStore *s, int layout) {
  sqlite3_stmt *st=NULL; int raw=-1;
  if (prepare(s,&st,"PRAGMA user_version;")==0 && sqlite3_step(st)==SQLITE_ROW)
    raw=sqlite3_column_int(st,0);
  sqlite3_finalize(st); if(raw<0 || raw>7)return -1;
  int fenced = (raw >= 3 && raw <= 5) || raw == 7;
  char statement[64];
  snprintf(statement,sizeof(statement),"PRAGMA user_version=%d;",layout_to_user_version(layout, fenced));
  return sql(s,statement);
}

int edr_context_store_install_retention_guards(EdrContextStore *s) {
  if (retirement_progress_schema(s) != 0) return -1;
  if (sql(s,
      "CREATE TRIGGER IF NOT EXISTS candidate_retention_delete BEFORE DELETE ON p0_candidates "
      "WHEN NOT(OLD.retention_policy_version=1 AND OLD.local_retention_state='retirement_eligible') "
      "OR EXISTS(SELECT 1 FROM context_reference_projection WHERE candidate_id=OLD.candidate_id) "
      "BEGIN SELECT RAISE(ABORT,'candidate retirement owner required'); END;"
      "CREATE TRIGGER IF NOT EXISTS candidate_artifact_retention_delete BEFORE DELETE ON artifacts "
      "WHEN (EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=OLD.candidate_id AND p.local_retention_state!='retirement_eligible') "
      "AND NOT(OLD.artifact_type='post_context' AND EXISTS(SELECT 1 FROM context_reference_projection r JOIN context_facts f ON f.fact_id=r.fact_id "
      "WHERE r.artifact_id=OLD.artifact_id AND r.candidate_id=OLD.candidate_id AND f.endpoint_id IS OLD.endpoint_id AND f.tenant_id IS OLD.tenant_id "
      "AND replace(f.manifest_template_json,'\"candidate_id\":null','\"candidate_id\":'||r.candidate_id_json) IS OLD.manifest_json))) "
      "OR (OLD.artifact_type='process_command_line' AND EXISTS(SELECT 1 FROM p0_candidates p WHERE p.subject_command_fact_id=OLD.artifact_id OR p.parent_command_fact_id=OLD.artifact_id)) "
      "BEGIN SELECT RAISE(ABORT,'retained candidate artifact dependency'); END;"
      "CREATE TRIGGER IF NOT EXISTS context_fact_retention_delete BEFORE DELETE ON context_facts "
      "WHEN EXISTS(SELECT 1 FROM context_reference_projection WHERE fact_id=OLD.fact_id) "
      "BEGIN SELECT RAISE(ABORT,'referenced context fact'); END;") != 0) return -1;
  /* A migration first writes the exact replacement in the compact layout.
   * The old row then has two identical projected identities in one transaction.
   * No migration or old maintenance can remove the final retained reference. */
  if (edr_context_store_ensure_schema_object(s,"trigger","context_legacy_ref_retention_delete",s->format ?
      "CREATE TRIGGER context_legacy_ref_retention_delete BEFORE DELETE ON candidate_context_refs "
      "WHEN EXISTS(SELECT 1 FROM p0_candidates WHERE candidate_id=OLD.candidate_id AND local_retention_state!='retirement_eligible') "
      "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE c.candidate_id=OLD.candidate_id AND f.fact_id=OLD.fact_id AND COALESCE(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity)))=OLD.artifact_id "
      "AND COALESCE(r.candidate_json_override,c.candidate_id_json) IS OLD.candidate_id_json AND r.created_ns IS OLD.created_ns AND r.upload_status IS OLD.upload_status AND r.minio_key IS OLD.minio_key) "
      "BEGIN SELECT RAISE(ABORT,'retained candidate context reference'); END;" :
      "CREATE TRIGGER context_legacy_ref_retention_delete BEFORE DELETE ON candidate_context_refs "
      "WHEN EXISTS(SELECT 1 FROM p0_candidates WHERE candidate_id=OLD.candidate_id AND local_retention_state!='retirement_eligible') "
      "BEGIN SELECT RAISE(ABORT,'retained candidate context reference'); END;") != 0) return -1;
  if (!s->format) return 0;
  if (s->format >= 3) {
    return sql(s,
        "CREATE TRIGGER IF NOT EXISTS context_compact_ref_retention_delete BEFORE DELETE ON compact_context_refs "
        "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id WHERE c.id=OLD.candidate_key AND p.local_retention_state!='retirement_eligible') "
        "BEGIN SELECT RAISE(ABORT,'retained candidate compact reference'); END;"
        "CREATE TRIGGER IF NOT EXISTS context_owner_range_retention_delete BEFORE DELETE ON compact_context_owner_ranges "
        "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
        "WHERE c.id>=OLD.first_candidate_key AND c.id<=OLD.last_candidate_key "
        "AND p.local_retention_state!='retirement_eligible' "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=c.id AND r.fact_key=OLD.fact_key "
        "AND r.source_identity=OLD.source_identity AND r.artifact_override IS NULL AND r.candidate_json_override IS NULL "
        "AND r.created_ns=OLD.created_ns AND r.upload_status='local_manifest' AND r.minio_key='') "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.id!=OLD.id "
        "AND g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id "
        "AND g.fact_key=OLD.fact_key AND g.source_identity=OLD.source_identity AND g.created_ns=OLD.created_ns)) "
        "BEGIN SELECT RAISE(ABORT,'retained candidate owner range'); END;"
        "CREATE TRIGGER IF NOT EXISTS context_owner_range_retention_update BEFORE UPDATE ON compact_context_owner_ranges "
        "WHEN NEW.fact_key IS NOT OLD.fact_key OR NEW.source_identity IS NOT OLD.source_identity "
        "OR NEW.created_ns IS NOT OLD.created_ns OR NEW.first_candidate_key<OLD.first_candidate_key "
        "OR NEW.last_candidate_key>OLD.last_candidate_key OR EXISTS("
        "SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id "
        "WHERE c.id>=OLD.first_candidate_key AND c.id<=OLD.last_candidate_key "
        "AND (c.id<NEW.first_candidate_key OR c.id>NEW.last_candidate_key) "
        "AND p.local_retention_state!='retirement_eligible' "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=c.id AND r.fact_key=OLD.fact_key "
        "AND r.source_identity=OLD.source_identity AND r.artifact_override IS NULL AND r.candidate_json_override IS NULL "
        "AND r.created_ns=OLD.created_ns AND r.upload_status='local_manifest' AND r.minio_key='') "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.id!=OLD.id "
        "AND g.first_candidate_key BETWEEN c.id-255 AND c.id AND g.last_candidate_key>=c.id "
        "AND g.fact_key=OLD.fact_key AND g.source_identity=OLD.source_identity AND g.created_ns=OLD.created_ns)) "
        "BEGIN SELECT RAISE(ABORT,'retained candidate owner range'); END;"
        "CREATE TRIGGER IF NOT EXISTS context_fact_key_retention_delete BEFORE DELETE ON context_fact_keys "
        "WHEN EXISTS(SELECT 1 FROM compact_context_refs WHERE fact_key=OLD.id) "
        "OR EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE fact_key=OLD.id) "
        "BEGIN SELECT RAISE(ABORT,'referenced context fact key'); END;"
        "CREATE TRIGGER IF NOT EXISTS context_candidate_key_retention_delete BEFORE DELETE ON context_candidates "
        "WHEN EXISTS(SELECT 1 FROM compact_context_refs WHERE candidate_key=OLD.id) "
        "OR EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE first_candidate_key BETWEEN OLD.id-255 AND OLD.id AND last_candidate_key>=OLD.id) "
        "BEGIN SELECT RAISE(ABORT,'referenced context candidate key'); END;"
        "CREATE TRIGGER IF NOT EXISTS context_candidate_key_range_update BEFORE UPDATE OF id,candidate_id,candidate_id_json ON context_candidates "
        "WHEN EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE first_candidate_key BETWEEN OLD.id-255 AND OLD.id AND last_candidate_key>=OLD.id) "
        "BEGIN SELECT RAISE(ABORT,'referenced context candidate key'); END;");
  }
  return sql(s,
      "CREATE TRIGGER IF NOT EXISTS context_compact_ref_retention_delete BEFORE DELETE ON compact_context_refs "
      "WHEN EXISTS(SELECT 1 FROM context_candidates c JOIN p0_candidates p ON p.candidate_id=c.candidate_id WHERE c.id=OLD.candidate_key AND p.local_retention_state!='retirement_eligible') "
      "BEGIN SELECT RAISE(ABORT,'retained candidate compact reference'); END;"
      "CREATE TRIGGER IF NOT EXISTS context_fact_key_retention_delete BEFORE DELETE ON context_fact_keys "
      "WHEN EXISTS(SELECT 1 FROM compact_context_refs WHERE fact_key=OLD.id) "
      "BEGIN SELECT RAISE(ABORT,'referenced context fact key'); END;"
      "CREATE TRIGGER IF NOT EXISTS context_candidate_key_retention_delete BEFORE DELETE ON context_candidates "
      "WHEN EXISTS(SELECT 1 FROM compact_context_refs WHERE candidate_key=OLD.id) "
      "BEGIN SELECT RAISE(ABORT,'referenced context candidate key'); END;");
}

static int begin_compact_layout(EdrContextStore *s, int target_format, int require_empty_legacy) {
  s->sqlite_error_code = SQLITE_OK;
  if (s->format) return s->format == target_format ? 0 : -1;
  store_finalize_cached_stmts(s);
  if (sql(s, "BEGIN IMMEDIATE;") != 0) return -1;
  if (require_empty_legacy) {
    sqlite3_stmt *empty = NULL;
    int has_rows = 1;
    if (prepare(s, &empty, "SELECT 1 FROM candidate_context_refs LIMIT 1;") != 0) goto rollback;
    int rc = sqlite3_step(empty);
    has_rows = rc != SQLITE_DONE;
    sqlite3_finalize(empty);
    if (rc != SQLITE_DONE || has_rows) {
      snprintf(s->error, sizeof(s->error), "owner ranges require empty legacy references");
      goto rollback;
    }
  }
  if (sql(s, compact_schema) != 0) goto rollback;
  if (target_format >= 3 && sql(s, owner_ranges_schema) != 0) goto rollback;
  s->format = target_format;
  if (views(s) != 0) goto rollback;
  sqlite3_stmt *guard=NULL;
  if (prepare(s,&guard,"SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='candidate_retention_delete';") != 0) goto rollback;
  int guarded=sqlite3_step(guard)==SQLITE_ROW; sqlite3_finalize(guard);
  if ((guarded && edr_context_store_install_retention_guards(s)!=0) ||
      set_layout_version(s,target_format)!=0 || sql(s,"COMMIT;")!=0) goto rollback;
  return 0;
rollback:
  sqlite3_exec(s->db, "ROLLBACK", NULL, NULL, NULL);
  s->format = 0;
  return -1;
}

int edr_context_store_begin_upgrade(EdrContextStore *s) {
  return begin_compact_layout(s, 1, 0);
}

int edr_context_store_begin_owner_ranges(EdrContextStore *s) {
  return begin_compact_layout(s, 3, 1);
}

/* Only byte-exact lowercase identities use the compact representation. All
 * other historical artifact IDs retain their original text without guessing. */
static int decode_source(const char *artifact, size_t *prefix, unsigned char out[32]) {
  static const char marker[] = ":post_context:";
  size_t n = artifact ? strlen(artifact) : 0;
  if (n < sizeof(marker) - 1 + 64) return 0;
  *prefix = n - (sizeof(marker) - 1) - 64;
  if (memcmp(artifact + *prefix, marker, sizeof(marker) - 1) != 0) return 0;
  for (unsigned i = 0; i < 64; ++i) {
    unsigned char ch = (unsigned char)artifact[n - 64 + i];
    int nibble = ch >= '0' && ch <= '9' ? ch - '0' : ch >= 'a' && ch <= 'f' ? ch - 'a' + 10 : -1;
    if (nibble < 0) return 0;
    if (!(i & 1)) out[i / 2] = (unsigned char)(nibble << 4);
    else out[i / 2] |= (unsigned char)nibble;
  }
  return 1;
}

int edr_context_store_fresh_source(EdrContextStore *s, const char *artifact) {
  /* Older layouts lead with candidate_key. Do not scan a whole ledger to
   * discover an absent source. Check both alternate identity paths as well. */
  static const char compact_query[] =
      "SELECT CASE WHEN (SELECT name FROM pragma_index_info('idx_compact_context_candidate_time') "
      "WHERE seqno=0)='source_identity' THEN "
      "NOT EXISTS(SELECT 1 FROM candidate_context_refs) AND "
      "NOT EXISTS(SELECT 1 FROM compact_context_refs WHERE artifact_override>'') AND "
      "NOT EXISTS(SELECT 1 FROM compact_context_refs INDEXED BY idx_compact_context_candidate_time "
      "WHERE source_identity=?1) ELSE 0 END";
  static const char range_query[] =
      "SELECT CASE WHEN (SELECT name FROM pragma_index_info('idx_compact_context_candidate_time') "
      "WHERE seqno=0)='source_identity' THEN "
      "NOT EXISTS(SELECT 1 FROM candidate_context_refs) AND "
      "NOT EXISTS(SELECT 1 FROM compact_context_refs WHERE artifact_override>'') AND "
      "NOT EXISTS(SELECT 1 FROM compact_context_refs INDEXED BY idx_compact_context_candidate_time "
      "WHERE source_identity=?1) AND "
      "NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE source_identity=?1) ELSE 0 END";
  unsigned char source[32];
  size_t prefix;
  if (!s->format || !decode_source(artifact, &prefix, source)) return 0;
  sqlite3_stmt *st = s->cached_fresh_source;
  if (!st && prepare(s, &st, s->format >= 3 ? range_query : compact_query)) return -1;
  if (s->cache_stmts) s->cached_fresh_source = st;
  int fresh = -1;
  if (sqlite3_bind_blob(st, 1, source, sizeof(source), SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_ROW) {
    int absent = sqlite3_column_int(st, 0);
    if (sqlite3_step(st) == SQLITE_DONE) fresh = absent;
  }
  if (fresh < 0) fail(s, "read shared context source failed");
  if (s->cache_stmts) reset(st);
  else sqlite3_finalize(st);
  return fresh;
}

sqlite3_stmt *edr_context_store_prepare_lookup(EdrContextStore *s) {
  sqlite3_stmt *st = NULL;
  const char *query = s->format >= 3 ?
      "SELECT c.candidate_id,f.fact_id,r.created_ns,1 FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.candidate_key=(SELECT id FROM context_candidates WHERE candidate_id=?1) AND r.source_identity=?2 "
      "UNION ALL SELECT c.candidate_id,f.fact_id,r.created_ns,1 FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.artifact_override=?3 "
      "UNION ALL SELECT candidate_id,fact_id,created_ns,0 FROM candidate_context_refs WHERE artifact_id=?3 "
      "UNION ALL SELECT c.candidate_id,f.fact_id,g.created_ns,2 FROM compact_context_owner_ranges g "
      "JOIN context_candidates c ON c.candidate_id=?1 JOIN context_fact_keys f ON f.id=g.fact_key "
      "WHERE g.source_identity=?2 AND g.first_candidate_key BETWEEN c.id-255 AND c.id "
      "AND g.last_candidate_key>=c.id;" : s->format ?
      "SELECT c.candidate_id,f.fact_id,r.created_ns,1 FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.candidate_key=(SELECT id FROM context_candidates WHERE candidate_id=?1) AND r.source_identity=?2 "
      "UNION ALL SELECT c.candidate_id,f.fact_id,r.created_ns,1 FROM compact_context_refs r "
      "JOIN context_candidates c ON c.id=r.candidate_key JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.artifact_override=?3 "
      "UNION ALL SELECT candidate_id,fact_id,created_ns,0 FROM candidate_context_refs WHERE artifact_id=?3;"
      : "SELECT candidate_id,fact_id,created_ns,0 FROM candidate_context_refs WHERE artifact_id=?3;";
  if (prepare(s, &st, query) != 0) return NULL;
  return st;
}

sqlite3_stmt *edr_context_store_acquire_lookup(EdrContextStore *s) {
  if (!s) return NULL;
  if (s->cache_stmts) {
    if (!s->cached_lookup) s->cached_lookup = edr_context_store_prepare_lookup(s);
    return s->cached_lookup;
  }
  return edr_context_store_prepare_lookup(s);
}

void edr_context_store_release_lookup(EdrContextStore *s, sqlite3_stmt *st) {
  if (!st) return;
  if (s && s->cache_stmts && st == s->cached_lookup) {
    reset(st);
  } else {
    sqlite3_finalize(st);
  }
}

int edr_context_store_bind_lookup(EdrContextStore *s, sqlite3_stmt *st, const char *artifact) {
  unsigned char source[32];
  size_t prefix = 0;
  reset(st);
  if (decode_source(artifact, &prefix, source)) {
    if (sqlite3_bind_text(st, 1, artifact, (int)prefix, SQLITE_TRANSIENT) != SQLITE_OK ||
        sqlite3_bind_blob(st, 2, source, 32, SQLITE_TRANSIENT) != SQLITE_OK)
      return fail(s, "bind context identity failed");
  }
  return text(st, 3, artifact) == SQLITE_OK ? 0 : fail(s, "bind context artifact failed");
}

static int writer_stmt_get(EdrContextStore *s, sqlite3_stmt **w_slot,
                           sqlite3_stmt **s_slot, const char *query) {
  if (s->cache_stmts) {
    if (!*s_slot && prepare(s, s_slot, query) != 0) return -1;
    *w_slot = *s_slot;
    return 0;
  }
  return prepare(s, w_slot, query);
}

void edr_context_writer_close(EdrContextWriter *w) {
  if (!w) return;
  if (w->batch_count && w->store && !w->store->error[0])
    snprintf(w->store->error, sizeof(w->store->error), "unflushed context batch discarded");
  if (w->store && w->store->cache_stmts) {
    sqlite3_stmt *stmts[] = {
        w->candidate_find, w->candidate_insert, w->fact_find,    w->fact_number,
        w->ref_insert,     w->old_delete,       w->lookup,       w->legacy_insert,
        w->range_insert,   w->batch_fresh};
    for (size_t i = 0u; i < sizeof(stmts) / sizeof(stmts[0]); ++i) {
      if (stmts[i]) reset(stmts[i]);
    }
  } else {
    sqlite3_finalize(w->candidate_find); sqlite3_finalize(w->candidate_insert);
    sqlite3_finalize(w->fact_find); sqlite3_finalize(w->fact_number);
    sqlite3_finalize(w->ref_insert); sqlite3_finalize(w->old_delete);
    sqlite3_finalize(w->lookup);
    sqlite3_finalize(w->legacy_insert);
    sqlite3_finalize(w->range_insert);
    sqlite3_finalize(w->batch_fresh);
  }
  memset(w, 0, sizeof(*w));
}

static const char legacy_ref_upsert[] =
    "INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key) "
    "VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(artifact_id) DO UPDATE SET "
    "candidate_id=excluded.candidate_id,fact_id=excluded.fact_id,candidate_id_json=excluded.candidate_id_json,"
    "created_ns=excluded.created_ns,upload_status=excluded.upload_status,minio_key=excluded.minio_key "
    "WHERE ?8 IS NULL OR (?8<>'' AND candidate_id=excluded.candidate_id AND fact_id=?8);";

static int insert_canonical_singleton(EdrContextStore *s, sqlite3_int64 candidate_key,
                                      sqlite3_int64 fact_key, const void *source_32,
                                      sqlite3_int64 created_ns) {
  sqlite3_stmt *st = NULL;
  if (prepare(s, &st,
      "INSERT INTO compact_context_refs(candidate_key,fact_key,source_identity,artifact_override,"
      "candidate_json_override,created_ns,upload_status,minio_key) VALUES(?1,?2,?3,NULL,NULL,?4,'local_manifest','');") != 0)
    return -1;
  int ok = sqlite3_bind_int64(st, 1, candidate_key) == SQLITE_OK &&
      sqlite3_bind_int64(st, 2, fact_key) == SQLITE_OK &&
      sqlite3_bind_blob(st, 3, source_32, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
      sqlite3_bind_int64(st, 4, created_ns) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) == 1;
  int rc = ok ? 0 : fail(s, "insert split singleton reference failed");
  sqlite3_finalize(st);
  return rc;
}

static int insert_owner_range_row(EdrContextStore *s, sqlite3_int64 first_k, sqlite3_int64 last_k,
                                  sqlite3_int64 fact_key, const void *source_32,
                                  sqlite3_int64 created_ns) {
  sqlite3_stmt *st = NULL;
  if (prepare(s, &st,
      "INSERT INTO compact_context_owner_ranges(first_candidate_key,last_candidate_key,"
      "fact_key,source_identity,created_ns) VALUES(?1,?2,?3,?4,?5);") != 0)
    return -1;
  int ok = sqlite3_bind_int64(st, 1, first_k) == SQLITE_OK &&
      sqlite3_bind_int64(st, 2, last_k) == SQLITE_OK &&
      sqlite3_bind_int64(st, 3, fact_key) == SQLITE_OK &&
      sqlite3_bind_blob(st, 4, source_32, 32, SQLITE_TRANSIENT) == SQLITE_OK &&
      sqlite3_bind_int64(st, 5, created_ns) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) == 1;
  int rc = ok ? 0 : fail(s, "insert owner range failed");
  sqlite3_finalize(st);
  return rc;
}

static int update_owner_range_bound(EdrContextStore *s, sqlite3_int64 range_id,
                                    int update_first, sqlite3_int64 value) {
  sqlite3_stmt *st = NULL;
  const char *sql_text = update_first
      ? "UPDATE compact_context_owner_ranges SET first_candidate_key=?1 WHERE id=?2;"
      : "UPDATE compact_context_owner_ranges SET last_candidate_key=?1 WHERE id=?2;";
  if (prepare(s, &st, sql_text) != 0) return -1;
  int ok = sqlite3_bind_int64(st, 1, value) == SQLITE_OK &&
      sqlite3_bind_int64(st, 2, range_id) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) == 1;
  int rc = ok ? 0 : fail(s, "update owner range boundary failed");
  sqlite3_finalize(st);
  return rc;
}

static int delete_owner_range_row(EdrContextStore *s, sqlite3_int64 range_id) {
  sqlite3_stmt *st = NULL;
  if (prepare(s, &st, "DELETE FROM compact_context_owner_ranges WHERE id=?1;") != 0) return -1;
  int ok = sqlite3_bind_int64(st, 1, range_id) == SQLITE_OK &&
      sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) == 1;
  int rc = ok ? 0 : fail(s, "delete owner range failed");
  sqlite3_finalize(st);
  return rc;
}

/* Remove k from [a, b] while keeping [a, b] \ {k} protected across concurrent
 * phase-2 drains and avoiding UNIQUE(first_candidate_key) conflicts. */
static int split_owner_range_member(EdrContextStore *s, sqlite3_int64 range_id,
                                    sqlite3_int64 a, sqlite3_int64 b, sqlite3_int64 k,
                                    sqlite3_int64 fact_key, const void *source_32,
                                    sqlite3_int64 created_ns) {
  if (!s || b <= a || b - a >= (sqlite3_int64)EDR_CONTEXT_RANGE_MAX || k < a || k > b || !source_32) {
    snprintf(s->error, sizeof(s->error), "owner range split bounds invalid");
    return -1;
  }
  if (k == a) {
    if (a + 1 == b) {
      if (insert_canonical_singleton(s, b, fact_key, source_32, created_ns) != 0) return -1;
      return delete_owner_range_row(s, range_id);
    }
    return update_owner_range_bound(s, range_id, 1, a + 1);
  }
  if (k == a + 1) {
    if (insert_canonical_singleton(s, a, fact_key, source_32, created_ns) != 0) return -1;
    if (k == b) return delete_owner_range_row(s, range_id);
    if (k + 1 == b) {
      if (insert_canonical_singleton(s, b, fact_key, source_32, created_ns) != 0) return -1;
      return delete_owner_range_row(s, range_id);
    }
    return update_owner_range_bound(s, range_id, 1, k + 1);
  }
  if (k + 1 == b) {
    if (insert_canonical_singleton(s, b, fact_key, source_32, created_ns) != 0) return -1;
  } else if (k + 1 < b) {
    if (insert_owner_range_row(s, k + 1, b, fact_key, source_32, created_ns) != 0) return -1;
  }
  return update_owner_range_bound(s, range_id, 0, k - 1);
}

static int cmp_sqlite_i64(const void *pa, const void *pb) {
  sqlite3_int64 a = *(const sqlite3_int64 *)pa;
  sqlite3_int64 b = *(const sqlite3_int64 *)pb;
  return (a > b) - (a < b);
}

static int writer_emit_runs(EdrContextWriter *w, const sqlite3_int64 *keys, unsigned count) {
  EdrContextStore *s = w->store;
  unsigned i = 0;
  while (i < count) {
    unsigned j = i + 1;
    while (j < count && keys[j] == keys[j - 1] + 1 && j - i < EDR_CONTEXT_RANGE_MAX) ++j;
    sqlite3_int64 first_k = keys[i], last_k = keys[j - 1];
    if (first_k == last_k) {
      sqlite3_stmt *st = w->ref_insert;
      reset(st);
      if (sqlite3_bind_int64(st, 1, first_k) != SQLITE_OK ||
          sqlite3_bind_int64(st, 2, w->batch_fact_key) != SQLITE_OK ||
          sqlite3_bind_blob(st, 3, w->batch_source, 32, SQLITE_TRANSIENT) != SQLITE_OK ||
          sqlite3_bind_null(st, 4) != SQLITE_OK || sqlite3_bind_null(st, 5) != SQLITE_OK ||
          sqlite3_bind_int64(st, 6, w->batch_created_ns) != SQLITE_OK ||
          text(st, 7, "local_manifest") != SQLITE_OK || text(st, 8, "") != SQLITE_OK) {
        int err = fail(s, "bind compact context batch singleton failed"); reset(st); return err;
      }
      if (sqlite3_step(st) != SQLITE_DONE) {
        int err = fail(s, "write compact context batch singleton failed"); reset(st); return err;
      }
      reset(st);
    } else {
      sqlite3_stmt *st = w->range_insert;
      reset(st);
      if (sqlite3_bind_int64(st, 1, first_k) != SQLITE_OK ||
          sqlite3_bind_int64(st, 2, last_k) != SQLITE_OK ||
          sqlite3_bind_int64(st, 3, w->batch_fact_key) != SQLITE_OK ||
          sqlite3_bind_blob(st, 4, w->batch_source, 32, SQLITE_TRANSIENT) != SQLITE_OK ||
          sqlite3_bind_int64(st, 5, w->batch_created_ns) != SQLITE_OK) {
        int err = fail(s, "bind compact context owner range failed"); reset(st); return err;
      }
      if (sqlite3_step(st) != SQLITE_DONE) {
        int err = fail(s, "write compact context owner range failed"); reset(st); return err;
      }
      reset(st);
    }
    i = j;
  }
  return 0;
}

static int writer_split_and_upsert_singleton(EdrContextWriter *w, sqlite3_int64 candidate_key,
                                             sqlite3_int64 fact_key, const void *source_32,
                                             const char *override, sqlite3_int64 created_ns,
                                             int created_null, const char *upload, const char *key) {
  EdrContextStore *s = w->store;
  sqlite3_stmt *find = NULL;
  if (prepare(s, &find,
      "SELECT id,first_candidate_key,last_candidate_key,fact_key,created_ns "
      "FROM compact_context_owner_ranges WHERE source_identity=?1 "
      "AND first_candidate_key BETWEEN ?2-255 AND ?2 AND last_candidate_key>=?2;") != 0)
    return -1;
  if (sqlite3_bind_blob(find, 1, source_32, 32, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_int64(find, 2, candidate_key) != SQLITE_OK ||
      sqlite3_step(find) != SQLITE_ROW) {
    fail(s, "locate covering owner range failed");
    sqlite3_finalize(find);
    return -1;
  }
  sqlite3_int64 rid = sqlite3_column_int64(find, 0);
  sqlite3_int64 a = sqlite3_column_int64(find, 1);
  sqlite3_int64 b = sqlite3_column_int64(find, 2);
  sqlite3_int64 old_fk = sqlite3_column_int64(find, 3);
  sqlite3_int64 old_ns = sqlite3_column_int64(find, 4);
  if (sqlite3_step(find) != SQLITE_DONE) {
    fail(s, "ambiguous covering owner range");
    sqlite3_finalize(find);
    return -1;
  }
  sqlite3_finalize(find);
  if (fact_key != old_fk) {
    sqlite3_stmt *ov = NULL;
    if (prepare(s, &ov,
        "SELECT 1 FROM compact_context_owner_ranges WHERE fact_key=?1 "
        "AND first_candidate_key BETWEEN ?2-255 AND ?2 AND last_candidate_key>=?2 AND id!=?3 LIMIT 1;") != 0)
      return -1;
    int hit = sqlite3_bind_int64(ov, 1, fact_key) == SQLITE_OK &&
        sqlite3_bind_int64(ov, 2, candidate_key) == SQLITE_OK &&
        sqlite3_bind_int64(ov, 3, rid) == SQLITE_OK ? sqlite3_step(ov) : SQLITE_ERROR;
    sqlite3_finalize(ov);
    if (hit == SQLITE_ROW) {
      snprintf(s->error, sizeof(s->error), "compact context fact overlaps owner range");
      return -1;
    }
    if (hit != SQLITE_DONE) return fail(s, "check owner range fact overlap failed");
  }
  if (insert_canonical_singleton(s, candidate_key, old_fk, source_32, old_ns) != 0 ||
      split_owner_range_member(s, rid, a, b, candidate_key, old_fk, source_32, old_ns) != 0)
    return -1;
  sqlite3_stmt *st = w->ref_insert;
  reset(st);
  if (sqlite3_bind_int64(st, 1, candidate_key) != SQLITE_OK ||
      sqlite3_bind_int64(st, 2, fact_key) != SQLITE_OK ||
      sqlite3_bind_blob(st, 3, source_32, 32, SQLITE_TRANSIENT) != SQLITE_OK ||
      sqlite3_bind_null(st, 4) != SQLITE_OK ||
      text(st, 5, override) != SQLITE_OK ||
      (created_null ? sqlite3_bind_null(st, 6) : sqlite3_bind_int64(st, 6, created_ns)) != SQLITE_OK ||
      text(st, 7, upload) != SQLITE_OK || text(st, 8, key) != SQLITE_OK) {
    int err = fail(s, "bind split singleton upsert failed"); reset(st); return err;
  }
  if (sqlite3_step(st) != SQLITE_DONE) {
    int err = fail(s, "upsert split singleton failed"); reset(st); return err;
  }
  reset(st);
  return 0;
}

int edr_context_writer_flush(EdrContextWriter *w) {
  if (!w || !w->store) return -1;
  EdrContextStore *s = w->store;
  if (!w->batch_count) return 0;
  if (sqlite3_get_autocommit(s->db)) {
    snprintf(s->error, sizeof(s->error), "context writer flush requires an active transaction");
    return -1;
  }
  unsigned count = w->batch_count;
  qsort(w->batch_keys, count, sizeof(w->batch_keys[0]), cmp_sqlite_i64);
  for (unsigned i = 1; i < count; ++i) {
    if (w->batch_keys[i] == w->batch_keys[i - 1]) {
      snprintf(s->error, sizeof(s->error), "duplicate context candidate in batch");
      return -1;
    }
  }
  sqlite3_stmt *fst = w->batch_fresh;
  reset(fst);
  int fresh = -1;
  if (sqlite3_bind_blob(fst, 1, w->batch_source, 32, SQLITE_STATIC) == SQLITE_OK &&
      sqlite3_bind_int64(fst, 2, w->batch_fact_key) == SQLITE_OK &&
      sqlite3_step(fst) == SQLITE_ROW) {
    fresh = sqlite3_column_int(fst, 0);
    if (sqlite3_step(fst) != SQLITE_DONE) fresh = -1;
  }
  if (fresh < 0) {
    int err = fail(s, "check batch freshness failed"); reset(fst); return err;
  }
  reset(fst);
  if (fresh == 1) {
    int rc = writer_emit_runs(w, w->batch_keys, count);
    if (rc == 0) w->batch_count = 0;
    return rc;
  }
  sqlite3_int64 safe_keys[EDR_CONTEXT_RANGE_MAX];
  unsigned safe_count = 0;
  sqlite3_stmt *chk = NULL;
  if (prepare(s, &chk,
      "SELECT 1,r.fact_key FROM compact_context_refs r WHERE r.candidate_key=?1 AND (r.source_identity=?2 OR r.fact_key=?3) "
      "UNION ALL SELECT 2,g.fact_key FROM compact_context_owner_ranges g WHERE g.first_candidate_key BETWEEN ?1-255 AND ?1 "
      "AND g.last_candidate_key>=?1 AND (g.source_identity=?2 OR g.fact_key=?3) "
      "UNION ALL SELECT 0,0 FROM candidate_context_refs lr JOIN context_candidates c ON c.id=?1 "
      "JOIN context_fact_keys fk ON fk.id=?3 WHERE lr.candidate_id=c.candidate_id AND "
      "(lr.artifact_id=c.candidate_id||':post_context:'||lower(hex(?2)) OR lr.fact_id=fk.fact_id);") != 0)
    return -1;
  int rc = 0;
  for (unsigned i = 0; i < count; ++i) {
    sqlite3_int64 k = w->batch_keys[i];
    reset(chk);
    if (sqlite3_bind_int64(chk, 1, k) != SQLITE_OK ||
        sqlite3_bind_blob(chk, 2, w->batch_source, 32, SQLITE_STATIC) != SQLITE_OK ||
        sqlite3_bind_int64(chk, 3, w->batch_fact_key) != SQLITE_OK) {
      rc = fail(s, "bind batch overlap check failed"); break;
    }
    int step = sqlite3_step(chk);
    if (step == SQLITE_DONE) {
      safe_keys[safe_count++] = k;
      continue;
    }
    if (step != SQLITE_ROW) { rc = fail(s, "step batch overlap check failed"); break; }
    if (w->batch_expected_empty) {
      snprintf(s->error, sizeof(s->error), "context fact changed after replay check");
      rc = -1;
      break;
    }
    int layout_kind = sqlite3_column_int(chk, 0);
    if (sqlite3_step(chk) != SQLITE_DONE) {
      snprintf(s->error, sizeof(s->error), "ambiguous context artifact identity");
      rc = -1;
      break;
    }
    if (layout_kind == 0) {
      snprintf(s->error, sizeof(s->error), "legacy candidate overlap in batch");
      rc = -1;
      break;
    } else if (layout_kind == 2) {
      rc = writer_split_and_upsert_singleton(w, k, w->batch_fact_key, w->batch_source,
          NULL, w->batch_created_ns, 0, "local_manifest", "");
      if (rc != 0) break;
    } else {
      sqlite3_stmt *ins = w->ref_insert;
      reset(ins);
      if (sqlite3_bind_int64(ins, 1, k) != SQLITE_OK ||
          sqlite3_bind_int64(ins, 2, w->batch_fact_key) != SQLITE_OK ||
          sqlite3_bind_blob(ins, 3, w->batch_source, 32, SQLITE_STATIC) != SQLITE_OK ||
          sqlite3_bind_null(ins, 4) != SQLITE_OK || sqlite3_bind_null(ins, 5) != SQLITE_OK ||
          sqlite3_bind_int64(ins, 6, w->batch_created_ns) != SQLITE_OK ||
          text(ins, 7, "local_manifest") != SQLITE_OK || text(ins, 8, "") != SQLITE_OK) {
        rc = fail(s, "bind batch replay upsert failed"); reset(ins); break;
      }
      if (sqlite3_step(ins) != SQLITE_DONE) {
        rc = fail(s, "upsert batch replay singleton failed"); reset(ins); break;
      }
      reset(ins);
    }
  }
  sqlite3_finalize(chk);
  if (rc == 0) rc = writer_emit_runs(w, safe_keys, safe_count);
  if (rc == 0) w->batch_count = 0;
  return rc;
}

int edr_context_writer_open(EdrContextStore *s, EdrContextWriter *w,
                            int migrate_existing) {
  memset(w, 0, sizeof(*w)); w->store = s;
  if (migrate_existing != 0 && migrate_existing != 1) {
    snprintf(s->error, sizeof(s->error), "context writer migration mode invalid"); return -1;
  }
  if (sqlite3_get_autocommit(s->db)) {
    snprintf(s->error, sizeof(s->error), "context writer requires an active transaction"); return -1;
  }
  w->migrate_existing = migrate_existing;
  if (!s->format) {
    return writer_stmt_get(s, &w->ref_insert, &s->cached_ref_insert, legacy_ref_upsert);
  }
  if (writer_stmt_get(s, &w->candidate_find, &s->cached_candidate_find,
                      "SELECT id,candidate_id_json FROM context_candidates WHERE candidate_id=?") ||
      writer_stmt_get(s, &w->fact_find, &s->cached_fact_find,
                      "SELECT id FROM context_fact_keys WHERE fact_id=?") ||
      writer_stmt_get(s, &w->ref_insert, &s->cached_ref_insert,
        "INSERT INTO compact_context_refs(candidate_key,fact_key,source_identity,artifact_override,candidate_json_override,"
        "created_ns,upload_status,minio_key) VALUES(?1,?2,?3,?4,?5,?6,?7,?8) "
        "ON CONFLICT(candidate_key,source_identity) DO UPDATE SET fact_key=excluded.fact_key,candidate_json_override=excluded.candidate_json_override,"
        "created_ns=excluded.created_ns,upload_status=excluded.upload_status,minio_key=excluded.minio_key "
        "ON CONFLICT(artifact_override) DO UPDATE SET fact_key=excluded.fact_key,candidate_json_override=excluded.candidate_json_override,"
        "created_ns=excluded.created_ns,upload_status=excluded.upload_status,minio_key=excluded.minio_key;") ||
      !(w->lookup = edr_context_store_acquire_lookup(s)) ||
      (s->format >= 3 &&
       (writer_stmt_get(s, &w->range_insert, &s->cached_range_insert,
            "INSERT INTO compact_context_owner_ranges(first_candidate_key,last_candidate_key,"
            "fact_key,source_identity,created_ns) VALUES(?1,?2,?3,?4,?5);") ||
        writer_stmt_get(s, &w->batch_fresh, &s->cached_batch_fresh,
            "SELECT NOT EXISTS(SELECT 1 FROM candidate_context_refs) "
            "AND NOT EXISTS(SELECT 1 FROM compact_context_refs WHERE artifact_override>'') "
            "AND NOT EXISTS(SELECT 1 FROM compact_context_refs INDEXED BY idx_compact_context_candidate_time WHERE source_identity=?1) "
            "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE source_identity=?1) "
            "AND NOT EXISTS(SELECT 1 FROM compact_context_refs WHERE fact_key=?2) "
            "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges WHERE fact_key=?2);")))) {
    edr_context_writer_close(w); return -1;
  }
  return 0;
}

int edr_context_writer_put(EdrContextWriter *w, const char *artifact, const char *candidate,
                           const char *fact, const char *candidate_json, sqlite3_int64 created, int created_null,
                           const char *upload, const char *key) {
  EdrContextStore *s = w->store;
  sqlite3_stmt *legacy = !s->format ? w->ref_insert : NULL;
  if (sqlite3_get_autocommit(s->db) || !artifact || !candidate || !fact || !candidate_json) {
    snprintf(s->error, sizeof(s->error), "context reference requires valid input and transaction"); return -1;
  }
  unsigned char source[32]; size_t prefix = 0;
  int canonical = s->format && decode_source(artifact, &prefix, source) &&
                  strlen(candidate) == prefix && memcmp(artifact, candidate, prefix) == 0;
  int batchable = s->format >= 3 && !w->migrate_existing && canonical && !created_null &&
                  upload && !strcmp(upload, "local_manifest") && key && !*key &&
                  (!w->expected_fact || !*w->expected_fact);
  int split_existing_range = 0;
  if (s->format && !batchable) {
    if (w->batch_count && edr_context_writer_flush(w) != 0) return -1;
    sqlite3_stmt *lookup = w->lookup;
    if (edr_context_store_bind_lookup(s, lookup, artifact) != 0) return -1;
    int rc = sqlite3_step(lookup);
    if (rc == SQLITE_ROW) {
      const char *owner = (const char *)sqlite3_column_text(lookup, 0);
      if (!owner || strcmp(owner, candidate)) {
        snprintf(s->error, sizeof(s->error), "context artifact candidate conflict"); reset(lookup); return -1;
      }
      if (w->expected_fact) {
        const char *prior = (const char *)sqlite3_column_text(lookup, 1);
        if (!prior || !*w->expected_fact || strcmp(prior, w->expected_fact)) {
          snprintf(s->error, sizeof(s->error), "context fact changed after replay check"); reset(lookup); return -1;
        }
      }
      int lkind = sqlite3_column_type(lookup, 3) == SQLITE_INTEGER ? sqlite3_column_int(lookup, 3) : -1;
      if (lkind != 0 && lkind != 1 && (s->format < 3 || lkind != 2)) {
        snprintf(s->error, sizeof(s->error), "context reference layout invalid"); reset(lookup); return -1;
      }
      if (lkind == 2) split_existing_range = 1;
      if (!w->migrate_existing && lkind == 0) {
        if (!w->legacy_insert && writer_stmt_get(s, &w->legacy_insert, &s->cached_legacy_insert, legacy_ref_upsert)) {
          reset(lookup); return -1;
        }
        legacy = w->legacy_insert;
      }
      rc = sqlite3_step(lookup);
    }
    if (rc != SQLITE_DONE) { fail(s, "ambiguous context artifact identity"); reset(lookup); return -1; }
    reset(lookup);
  }
  if (legacy) {
    sqlite3_stmt *st = legacy; reset(st);
    if (text(st, 1, artifact) != SQLITE_OK || text(st, 2, candidate) != SQLITE_OK ||
        text(st, 3, fact) != SQLITE_OK || text(st, 4, candidate_json) != SQLITE_OK ||
        (created_null ? sqlite3_bind_null(st, 5) : sqlite3_bind_int64(st, 5, created)) != SQLITE_OK ||
        text(st, 6, upload) != SQLITE_OK || text(st, 7, key) != SQLITE_OK ||
        text(st, 8, w->expected_fact) != SQLITE_OK) {
      int err = fail(s, "bind legacy context reference failed"); reset(st); return err;
    }
    int step_rc = sqlite3_step(st);
    int err = (step_rc == SQLITE_DONE) ? 0 : fail(s, "write legacy context reference failed");
    if (!err && w->expected_fact && sqlite3_changes(s->db) != 1) {
      snprintf(s->error, sizeof(s->error), "context fact changed after replay check"); err = -1;
    }
    reset(st);
    return err;
  }
  sqlite3_stmt *st;
  int rc;
  sqlite3_int64 candidate_key, fact_key;
  const char *override = NULL;
  st = w->candidate_find; reset(st);
  if (text(st, 1, candidate) != SQLITE_OK) {
    int err = fail(s, "bind context candidate lookup failed"); reset(st); return err;
  }
  rc = sqlite3_step(st);
  if (rc == SQLITE_ROW) {
    candidate_key = sqlite3_column_int64(st, 0);
    const char *json = (const char *)sqlite3_column_text(st, 1);
    if (!json || strcmp(json, candidate_json)) override = candidate_json;
  } else if (rc == SQLITE_DONE) {
    if (!w->candidate_insert && writer_stmt_get(s, &w->candidate_insert, &s->cached_candidate_insert,
        "INSERT INTO context_candidates(candidate_id,candidate_id_json) VALUES(?,?)")) {
      reset(st); return -1;
    }
    sqlite3_stmt *insert = w->candidate_insert; reset(insert);
    if (text(insert, 1, candidate) != SQLITE_OK || text(insert, 2, candidate_json) != SQLITE_OK) {
      int err = fail(s, "bind context candidate failed"); reset(insert); reset(st); return err;
    }
    if (sqlite3_step(insert) != SQLITE_DONE) {
      int err = fail(s, "intern context candidate failed"); reset(insert); reset(st); return err;
    }
    reset(insert);
    candidate_key = sqlite3_last_insert_rowid(s->db);
  } else {
    int err = fail(s, "read context candidate failed"); reset(st); return err;
  }
  reset(st);
  if (w->last_fact_valid && !strcmp(w->last_fact_id, fact)) {
    fact_key = w->last_fact_key;
  } else {
    w->last_fact_valid = 0;
    st = w->fact_find; reset(st);
    if (text(st, 1, fact) != SQLITE_OK) {
      int err = fail(s, "bind context fact lookup failed"); reset(st); return err;
    }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
      fact_key = sqlite3_column_int64(st, 0);
    } else if (rc == SQLITE_DONE) {
      if (!w->fact_number && writer_stmt_get(s, &w->fact_number, &s->cached_fact_number,
          "INSERT INTO context_fact_keys(fact_id) VALUES(?)")) { reset(st); return -1; }
      sqlite3_stmt *insert = w->fact_number; reset(insert);
      if (text(insert, 1, fact) != SQLITE_OK) {
        int err = fail(s, "bind context fact key failed"); reset(insert); reset(st); return err;
      }
      if (sqlite3_step(insert) != SQLITE_DONE) {
        int err = fail(s, "intern context fact failed (missing fact or storage error)");
        reset(insert); reset(st); return err;
      }
      reset(insert);
      fact_key = sqlite3_last_insert_rowid(s->db);
    } else {
      int err = fail(s, "read context fact key failed"); reset(st); return err;
    }
    reset(st);
    /* A post-context bundle shares one fact across all its candidates. Cache
     * that key only in this transaction's writer; unusual legacy IDs retain
     * the uncached path instead of acquiring a new length restriction. */
    size_t fact_length = strlen(fact);
    if (fact_length < sizeof(w->last_fact_id)) {
      memcpy(w->last_fact_id, fact, fact_length + 1u);
      w->last_fact_key = fact_key;
      w->last_fact_valid = 1;
    }
  }
  if (batchable && !override) {
    int expected_empty = w->expected_fact != NULL;
    if (w->batch_count &&
        (fact_key != w->batch_fact_key || memcmp(source, w->batch_source, 32) != 0 ||
         created != w->batch_created_ns || expected_empty != w->batch_expected_empty ||
         w->batch_count == EDR_CONTEXT_RANGE_MAX)) {
      if (edr_context_writer_flush(w) != 0) return -1;
    }
    if (!w->batch_count) {
      w->batch_fact_key = fact_key;
      memcpy(w->batch_source, source, 32);
      w->batch_created_ns = created;
      w->batch_expected_empty = expected_empty;
    }
    w->batch_keys[w->batch_count++] = candidate_key;
    return 0;
  }
  if (batchable && w->batch_count && edr_context_writer_flush(w) != 0) return -1;
  if (s->format >= 3 && !split_existing_range) {
    sqlite3_stmt *ov = NULL;
    if (prepare(s, &ov,
        "SELECT 1 FROM compact_context_owner_ranges WHERE fact_key=?1 "
        "AND first_candidate_key BETWEEN ?2-255 AND ?2 AND last_candidate_key>=?2 LIMIT 1;") != 0)
      return -1;
    int hit = sqlite3_bind_int64(ov, 1, fact_key) == SQLITE_OK &&
        sqlite3_bind_int64(ov, 2, candidate_key) == SQLITE_OK ? sqlite3_step(ov) : SQLITE_ERROR;
    sqlite3_finalize(ov);
    if (hit == SQLITE_ROW) {
      snprintf(s->error, sizeof(s->error), "compact context fact overlaps owner range");
      return -1;
    }
    if (hit != SQLITE_DONE) return fail(s, "check owner range fact overlap failed");
  }
  if (split_existing_range) {
    return writer_split_and_upsert_singleton(w, candidate_key, fact_key, source,
        override, created, created_null, upload, key);
  }
  st = w->ref_insert; reset(st);
  if (sqlite3_bind_int64(st, 1, candidate_key) != SQLITE_OK || sqlite3_bind_int64(st, 2, fact_key) != SQLITE_OK ||
      (canonical ? sqlite3_bind_blob(st, 3, source, 32, SQLITE_TRANSIENT) : text(st, 4, artifact)) != SQLITE_OK ||
      text(st, 5, override) != SQLITE_OK ||
      (created_null ? sqlite3_bind_null(st, 6) : sqlite3_bind_int64(st, 6, created)) != SQLITE_OK ||
      text(st, 7, upload) != SQLITE_OK || text(st, 8, key) != SQLITE_OK) {
    int err = fail(s, "bind compact context reference failed"); reset(st); return err;
  }
  if (sqlite3_step(st) != SQLITE_DONE) {
    int err = fail(s, "write compact context reference failed"); reset(st); return err;
  }
  reset(st);
  /* Only explicit migration moves an existing legacy row. */
  if (w->migrate_existing) {
    if (!w->old_delete && writer_stmt_get(s, &w->old_delete, &s->cached_old_delete,
        "DELETE FROM candidate_context_refs WHERE artifact_id=?")) return -1;
    st = w->old_delete; reset(st);
    if (text(st, 1, artifact) != SQLITE_OK) {
      int err = fail(s, "bind moved legacy reference failed"); reset(st); return err;
    }
    if (sqlite3_step(st) != SQLITE_DONE) {
      int err = fail(s, "remove moved legacy reference failed"); reset(st); return err;
    }
    reset(st);
  }
  return 0;
}

int edr_context_store_migrate_batch(EdrContextStore *s, unsigned limit,
                                    unsigned *moved, int *complete) {
  EdrContextWriter writer;
  sqlite3_stmt *read = NULL;
  *moved = 0; *complete = 0;
  if ((s->format != 1 && s->format != 2) || !limit || limit > 64) {
    snprintf(s->error, sizeof(s->error), "context migration requires format 1/2 and 1..64 rows"); return -1;
  }
  if (sql(s, "BEGIN IMMEDIATE;") != 0) return -1;
  if (edr_context_writer_open(s, &writer, 1) != 0) goto rollback;
  /* Follow the existing artifact primary-key index. Rowid order can scatter
   * each small batch across the wide artifact/candidate indexes, exhausting
   * the migration reserve and repeating work after rollback. Identity order
   * keeps related references together without a sort buffer or a new index. */
  if (prepare(s, &read, "SELECT artifact_id,candidate_id,fact_id,candidate_id_json,created_ns,upload_status,minio_key "
                        "FROM candidate_context_refs ORDER BY artifact_id LIMIT 1;") != 0) goto done;
  for (unsigned i = 0; i < limit; ++i) {
    int rc = sqlite3_step(read);
    if (rc == SQLITE_DONE) { *complete = 1; break; }
    if (rc != SQLITE_ROW) { fail(s, "read migration reference failed"); goto done; }
    char *v[6] = {0};
    const int columns[] = {0, 1, 2, 3, 5, 6};
    int allocated = 1;
    for (unsigned j = 0; j < 6; ++j) {
      if (sqlite3_column_type(read, columns[j]) != SQLITE_NULL) {
        const char *value = (const char *)sqlite3_column_text(read, columns[j]);
        if (sqlite3_column_type(read, columns[j]) != SQLITE_TEXT || !value ||
            strlen(value) != (size_t)sqlite3_column_bytes(read, columns[j])) allocated = 0;
        v[j] = sqlite3_mprintf("%s", sqlite3_column_text(read, columns[j]));
        if (!v[j]) allocated = 0;
      }
    }
    sqlite3_int64 created = sqlite3_column_int64(read, 4);
    int created_null = sqlite3_column_type(read, 4) == SQLITE_NULL;
    if (!created_null && sqlite3_column_type(read, 4) != SQLITE_INTEGER) allocated = 0;
    reset(read);
    rc = allocated ? edr_context_writer_put(&writer, v[0], v[1], v[2], v[3], created, created_null, v[4], v[5]) : -1;
    for (unsigned j = 0; j < 6; ++j) sqlite3_free(v[j]);
    if (rc != 0) { if (!allocated) snprintf(s->error, sizeof(s->error), "migration row has invalid storage type, text encoding or allocation failed"); goto done; }
    ++*moved;
  }
  sqlite3_finalize(read); read = NULL;
  if (edr_context_writer_flush(&writer) != 0) goto rollback;
  edr_context_writer_close(&writer);
  if (*complete && set_layout_version(s,2) != 0) goto rollback;
  /* Reuse the migration transaction for bounded reclamation. Separate FULL
   * vacuum commits and a second WAL checkpoint dominated small Windows
   * batches. Scaling reclamation with the validated row limit lets the
   * caller's reserve guard split and roll back the entire unit together. */
  char reclaim[64];
  snprintf(reclaim, sizeof(reclaim), "PRAGMA incremental_vacuum(%u);", limit);
  if (sql(s, reclaim) != 0) goto rollback;
  if (sql(s, "COMMIT;") != 0) goto rollback;
  if (*complete) s->format = 2;
  return 0;
done:
  sqlite3_finalize(read);
  edr_context_writer_close(&writer);
rollback:
  sqlite3_exec(s->db, "ROLLBACK", NULL, NULL, NULL);
  *moved = 0; *complete = 0;
  return -1;
}

int edr_context_store_collect_facts(EdrContextStore *s, unsigned *removed) {
  *removed = 0;
  if (s->format && sql(s, s->format >= 3 ?
      "DELETE FROM context_fact_keys WHERE NOT EXISTS (SELECT 1 FROM compact_context_refs r "
      "WHERE r.fact_key=context_fact_keys.id) AND NOT EXISTS ("
      "SELECT 1 FROM compact_context_owner_ranges g WHERE g.fact_key=context_fact_keys.id);" :
      "DELETE FROM context_fact_keys WHERE NOT EXISTS (SELECT 1 FROM compact_context_refs r "
      "WHERE r.fact_key=context_fact_keys.id);") != 0) return -1;
  /* Select identities through the existing covering index before touching
   * fact rows. A direct DELETE scan reads pages containing the wide manifest
   * bodies even when every fact is still referenced. Rowids are used only
   * inside this statement; no persistent identity or deletion predicate changes. */
  const char *query = s->format ?
    "DELETE FROM context_facts WHERE rowid IN (SELECT f.rowid FROM context_facts f "
    "WHERE NOT EXISTS (SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=f.fact_id) "
    "AND NOT EXISTS(SELECT 1 FROM context_fact_keys k WHERE k.fact_id=f.fact_id));"
    : "DELETE FROM context_facts WHERE rowid IN (SELECT f.rowid FROM context_facts f "
      "WHERE NOT EXISTS (SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=f.fact_id));";
  if (sql(s, query) != 0) return -1;
  *removed = (unsigned)sqlite3_changes(s->db);
  if (s->format && sql(s, s->format >= 3 ?
      "DELETE FROM context_candidates WHERE NOT EXISTS (SELECT 1 FROM compact_context_refs r "
      "WHERE r.candidate_key=context_candidates.id) AND NOT EXISTS ("
      "SELECT 1 FROM compact_context_owner_ranges g WHERE g.first_candidate_key "
      "BETWEEN context_candidates.id-255 AND context_candidates.id AND g.last_candidate_key>=context_candidates.id);" :
      "DELETE FROM context_candidates WHERE NOT EXISTS (SELECT 1 FROM compact_context_refs r "
      "WHERE r.candidate_key=context_candidates.id);") != 0) return -1;
  return 0;
}

int edr_context_store_expire(EdrContextStore *s, sqlite3_int64 cutoff, unsigned *removed) {
  sqlite3_stmt *st = NULL; *removed = 0;
  if (!s->format) return 0; /* legacy expiration remains owned by the existing loop */
  if (prepare(s, &st, "DELETE FROM compact_context_refs WHERE created_ns<?") != 0) return -1;
  sqlite3_bind_int64(st, 1, cutoff);
  int rc = sqlite3_step(st); sqlite3_finalize(st);
  if (rc != SQLITE_DONE) return fail(s, "expire compact context references failed");
  *removed = (unsigned)sqlite3_changes(s->db);
  if (s->format >= 3) {
    sqlite3_int64 range_edges = 0;
    if (prepare(s, &st, "SELECT COALESCE(SUM(last_candidate_key-first_candidate_key+1),0) "
                        "FROM compact_context_owner_ranges WHERE created_ns<?") != 0) return -1;
    if (sqlite3_bind_int64(st, 1, cutoff) != SQLITE_OK || sqlite3_step(st) != SQLITE_ROW) {
      int err = fail(s, "count expired owner ranges failed"); sqlite3_finalize(st); return err;
    }
    range_edges = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st);
    if (range_edges > 0) {
      if (prepare(s, &st, "DELETE FROM compact_context_owner_ranges WHERE created_ns<?") != 0) return -1;
      sqlite3_bind_int64(st, 1, cutoff);
      rc = sqlite3_step(st); sqlite3_finalize(st);
      if (rc != SQLITE_DONE) return fail(s, "expire owner ranges failed");
      *removed += (unsigned)range_edges;
    }
  }
  return 0;
}

static int evict_orphan_range_member(EdrContextStore *s, sqlite3_int64 cand_key, sqlite3_int64 fact_key) {
  sqlite3_stmt *st = NULL;
  if (prepare(s, &st, "SELECT id FROM compact_context_refs WHERE candidate_key=?1 AND fact_key=?2;") != 0)
    return -1;
  int rc = sqlite3_bind_int64(st, 1, cand_key) == SQLITE_OK &&
      sqlite3_bind_int64(st, 2, fact_key) == SQLITE_OK ? sqlite3_step(st) : SQLITE_ERROR;
  if (rc == SQLITE_ROW) {
    sqlite3_int64 ref_id = sqlite3_column_int64(st, 0);
    sqlite3_finalize(st); st = NULL;
    if (prepare(s, &st, "DELETE FROM compact_context_refs WHERE id=?1;") != 0) return -1;
    int ok = sqlite3_bind_int64(st, 1, ref_id) == SQLITE_OK &&
        sqlite3_step(st) == SQLITE_DONE && sqlite3_changes(s->db) == 1;
    int err = ok ? 0 : fail(s, "delete split orphan singleton failed");
    sqlite3_finalize(st);
    return err;
  }
  sqlite3_finalize(st); st = NULL;
  if (rc != SQLITE_DONE) return fail(s, "probe split orphan singleton failed");
  if (prepare(s, &st,
      "SELECT id,first_candidate_key,last_candidate_key,source_identity,created_ns "
      "FROM compact_context_owner_ranges WHERE fact_key=?1 AND first_candidate_key BETWEEN ?2-255 AND ?2 "
      "AND last_candidate_key>=?2;") != 0)
    return -1;
  if (sqlite3_bind_int64(st, 1, fact_key) != SQLITE_OK ||
      sqlite3_bind_int64(st, 2, cand_key) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_ROW) {
    int err = fail(s, "locate orphan covering owner range failed");
    sqlite3_finalize(st);
    return err;
  }
  sqlite3_int64 rid = sqlite3_column_int64(st, 0);
  sqlite3_int64 a = sqlite3_column_int64(st, 1);
  sqlite3_int64 b = sqlite3_column_int64(st, 2);
  const void *src = sqlite3_column_blob(st, 3);
  int src_len = sqlite3_column_bytes(st, 3);
  sqlite3_int64 cns = sqlite3_column_int64(st, 4);
  unsigned char source[32];
  if (!src || src_len != 32) {
    sqlite3_finalize(st);
    return -1;
  }
  memcpy(source, src, 32);
  sqlite3_finalize(st);
  return split_owner_range_member(s, rid, a, b, cand_key, fact_key, source, cns);
}

int edr_context_store_evict(EdrContextStore *s, int orphans, unsigned limit,
                            unsigned *removed, unsigned *facts_removed) {
  *removed = 0; *facts_removed = 0;
  if (!limit || limit > 4096) return -1;
  if (sql(s, "BEGIN IMMEDIATE;CREATE TEMP TABLE IF NOT EXISTS context_reclaim("
             "kind INTEGER,id INTEGER,fact_id TEXT,candidate_key INTEGER,fact_key INTEGER);"
             "DELETE FROM context_reclaim;") != 0) goto rollback;
  unsigned count = 0;
  if (s->format >= 3) {
    sqlite3_stmt *sel = NULL, *reclaim_ins = NULL;
    if (prepare(s, &reclaim_ins,
        "INSERT INTO context_reclaim(kind,id,fact_id,candidate_key,fact_key) VALUES(?1,?2,?3,?4,?5);") != 0)
      goto rollback;
    if (orphans) {
      const char *q =
          "SELECT kind,id,fact_id,candidate_key,fact_key FROM ("
          "SELECT 0 kind,r.rowid id,r.fact_id fact_id,0 candidate_key,0 fact_key,r.created_ns stamp "
          "FROM candidate_context_refs r WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=r.candidate_id) "
          "UNION ALL "
          "SELECT 1,r.id,f.fact_id,r.candidate_key,r.fact_key,r.created_ns FROM compact_context_refs r "
          "JOIN context_fact_keys f ON f.id=r.fact_key "
          "WHERE r.candidate_key IN (SELECT c.id FROM context_candidates c "
          "WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=c.candidate_id)) "
          "UNION ALL "
          "SELECT 2,g.id,f.fact_id,c.id,g.fact_key,g.created_ns FROM compact_context_owner_ranges g "
          "JOIN context_fact_keys f ON f.id=g.fact_key "
          "JOIN context_candidates c ON c.id>=g.first_candidate_key AND c.id<=g.last_candidate_key "
          "WHERE g.first_candidate_key BETWEEN c.id-255 AND c.id "
          "AND NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=c.candidate_id)) "
          "ORDER BY stamp,kind,id,candidate_key LIMIT ?1;";
      if (prepare(s, &sel, q) != 0 || sqlite3_bind_int(sel, 1, (int)limit) != SQLITE_OK) {
        sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback;
      }
      int rc;
      while ((rc = sqlite3_step(sel)) == SQLITE_ROW) {
        int kind = sqlite3_column_int(sel, 0);
        sqlite3_int64 eid = sqlite3_column_int64(sel, 1);
        const char *fid = (const char *)sqlite3_column_text(sel, 2);
        sqlite3_int64 ck = sqlite3_column_int64(sel, 3);
        sqlite3_int64 fk = sqlite3_column_int64(sel, 4);
        if (!fid) { sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback; }
        reset(reclaim_ins);
        if (sqlite3_bind_int(reclaim_ins, 1, kind) != SQLITE_OK ||
            sqlite3_bind_int64(reclaim_ins, 2, eid) != SQLITE_OK ||
            text(reclaim_ins, 3, fid) != SQLITE_OK ||
            sqlite3_bind_int64(reclaim_ins, 4, ck) != SQLITE_OK ||
            sqlite3_bind_int64(reclaim_ins, 5, fk) != SQLITE_OK ||
            sqlite3_step(reclaim_ins) != SQLITE_DONE) {
          sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback;
        }
      }
      sqlite3_finalize(sel);
      if (rc != SQLITE_DONE) { sqlite3_finalize(reclaim_ins); goto rollback; }
      sqlite3_finalize(reclaim_ins);
      if (sql(s, "DELETE FROM candidate_context_refs WHERE rowid IN (SELECT id FROM context_reclaim WHERE kind=0)") != 0)
        goto rollback;
      count += (unsigned)sqlite3_changes(s->db);
      if (sql(s, "DELETE FROM compact_context_refs WHERE id IN (SELECT id FROM context_reclaim WHERE kind=1)") != 0)
        goto rollback;
      count += (unsigned)sqlite3_changes(s->db);
      sqlite3_stmt *rng_st = NULL;
      if (prepare(s, &rng_st, "SELECT candidate_key,fact_key FROM context_reclaim WHERE kind=2 ORDER BY rowid;") != 0)
        goto rollback;
      while ((rc = sqlite3_step(rng_st)) == SQLITE_ROW) {
        if (evict_orphan_range_member(s, sqlite3_column_int64(rng_st, 0), sqlite3_column_int64(rng_st, 1)) != 0) {
          sqlite3_finalize(rng_st);
          goto rollback;
        }
        ++count;
      }
      sqlite3_finalize(rng_st);
      if (rc != SQLITE_DONE) goto rollback;
    } else {
      const char *q =
          "SELECT kind,id,fact_id,a,b,fact_key,source_identity,created_ns FROM ("
          "SELECT 0 kind,r.rowid id,r.fact_id fact_id,0 a,0 b,0 fact_key,NULL source_identity,r.created_ns stamp "
          "FROM candidate_context_refs r UNION ALL "
          "SELECT 1,r.id,f.fact_id,r.candidate_key,r.candidate_key,r.fact_key,NULL,r.created_ns "
          "FROM compact_context_refs r JOIN context_fact_keys f ON f.id=r.fact_key UNION ALL "
          "SELECT 2,g.id,f.fact_id,g.first_candidate_key,g.last_candidate_key,g.fact_key,g.source_identity,g.created_ns "
          "FROM compact_context_owner_ranges g JOIN context_fact_keys f ON f.id=g.fact_key) "
          "ORDER BY stamp,kind,id LIMIT ?1;";
      if (prepare(s, &sel, q) != 0 || sqlite3_bind_int(sel, 1, (int)limit) != SQLITE_OK) {
        sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback;
      }
      typedef struct { int kind; sqlite3_int64 id, a, b, fk, cns; char fid[160]; unsigned char src[32]; } OldItem;
      OldItem *items = calloc(limit, sizeof(OldItem));
      unsigned nitems = 0;
      if (!items) { sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback; }
      unsigned rem = limit;
      int rc;
      while (rem > 0 && (rc = sqlite3_step(sel)) == SQLITE_ROW) {
        OldItem *it = &items[nitems++];
        it->kind = sqlite3_column_int(sel, 0);
        it->id = sqlite3_column_int64(sel, 1);
        const char *fid = (const char *)sqlite3_column_text(sel, 2);
        it->a = sqlite3_column_int64(sel, 3);
        it->b = sqlite3_column_int64(sel, 4);
        it->fk = sqlite3_column_int64(sel, 5);
        it->cns = sqlite3_column_int64(sel, 7);
        if (!fid || strlen(fid) >= sizeof(it->fid)) { free(items); sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback; }
        memcpy(it->fid, fid, strlen(fid) + 1u);
        if (it->kind == 2) {
          const void *sb = sqlite3_column_blob(sel, 6);
          if (!sb || sqlite3_column_bytes(sel, 6) != 32) { free(items); sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback; }
          memcpy(it->src, sb, 32);
        }
        unsigned span = it->kind == 2 ? (unsigned)(it->b - it->a + 1) : 1u;
        rem = span >= rem ? 0u : rem - span;
      }
      if (rem > 0 && rc != SQLITE_DONE) { free(items); sqlite3_finalize(sel); sqlite3_finalize(reclaim_ins); goto rollback; }
      sqlite3_finalize(sel);
      rem = limit;
      for (unsigned idx = 0; idx < nitems && rem > 0; ++idx) {
        const OldItem *it = &items[idx];
        unsigned span = it->kind == 2 ? (unsigned)(it->b - it->a + 1) : 1u;
        unsigned take = span <= rem ? span : rem;
        for (unsigned k = 0; k < take; ++k) {
          reset(reclaim_ins);
          if (sqlite3_bind_int(reclaim_ins, 1, it->kind) != SQLITE_OK ||
              sqlite3_bind_int64(reclaim_ins, 2, it->id) != SQLITE_OK ||
              text(reclaim_ins, 3, it->fid) != SQLITE_OK ||
              sqlite3_bind_int64(reclaim_ins, 4, it->kind ? it->a + (sqlite3_int64)k : 0) != SQLITE_OK ||
              sqlite3_bind_int64(reclaim_ins, 5, it->fk) != SQLITE_OK ||
              sqlite3_step(reclaim_ins) != SQLITE_DONE) {
            free(items); sqlite3_finalize(reclaim_ins); goto rollback;
          }
        }
        if (it->kind == 2) {
          if (take == span) {
            if (delete_owner_range_row(s, it->id) != 0) { free(items); sqlite3_finalize(reclaim_ins); goto rollback; }
          } else {
            sqlite3_int64 new_first = it->a + (sqlite3_int64)take;
            if (new_first == it->b) {
              if (insert_canonical_singleton(s, it->b, it->fk, it->src, it->cns) != 0 ||
                  delete_owner_range_row(s, it->id) != 0) { free(items); sqlite3_finalize(reclaim_ins); goto rollback; }
            } else if (update_owner_range_bound(s, it->id, 1, new_first) != 0) {
              free(items); sqlite3_finalize(reclaim_ins); goto rollback;
            }
          }
          count += take;
        }
        rem -= take;
      }
      free(items);
      sqlite3_finalize(reclaim_ins);
      if (sql(s, "DELETE FROM candidate_context_refs WHERE rowid IN (SELECT id FROM context_reclaim WHERE kind=0)") != 0)
        goto rollback;
      count += (unsigned)sqlite3_changes(s->db);
      if (sql(s, "DELETE FROM compact_context_refs WHERE id IN (SELECT id FROM context_reclaim WHERE kind=1)") != 0)
        goto rollback;
      count += (unsigned)sqlite3_changes(s->db);
    }
    if (sql(s,
        "DELETE FROM context_fact_keys WHERE fact_id IN (SELECT fact_id FROM context_reclaim) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.fact_key=context_fact_keys.id) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.fact_key=context_fact_keys.id);") != 0)
      goto rollback;
    if (sql(s,
        "DELETE FROM context_facts WHERE fact_id IN (SELECT fact_id FROM context_reclaim) "
        "AND NOT EXISTS(SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=context_facts.fact_id) "
        "AND NOT EXISTS(SELECT 1 FROM context_fact_keys k WHERE k.fact_id=context_facts.fact_id);") != 0)
      goto rollback;
    unsigned fact_count = (unsigned)sqlite3_changes(s->db);
    if (sql(s,
        "DELETE FROM context_candidates WHERE id IN (SELECT candidate_key FROM context_reclaim) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=context_candidates.id) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g "
        "WHERE g.first_candidate_key BETWEEN context_candidates.id-255 AND context_candidates.id "
        "AND g.last_candidate_key>=context_candidates.id);") != 0)
      goto rollback;
    if (sql(s, "DELETE FROM context_reclaim;COMMIT;") != 0) goto rollback;
    *removed = count; *facts_removed = fact_count; return 0;
  }
  const char *orphan_query =
    "INSERT INTO context_reclaim(kind,id) SELECT kind,id FROM ("
    "SELECT 0 kind,r.rowid id,r.created_ns stamp FROM candidate_context_refs r "
    "WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=r.candidate_id) UNION ALL "
    "SELECT 1,r.id,r.created_ns FROM compact_context_refs r WHERE candidate_key IN ("
    "SELECT c.id FROM context_candidates c WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=c.candidate_id))) "
    "ORDER BY stamp,kind,id LIMIT ?;";
  const char *oldest_query =
    "INSERT INTO context_reclaim(kind,id) SELECT kind,id FROM ("
    "SELECT 0 kind,rowid id,created_ns stamp FROM candidate_context_refs UNION ALL "
    "SELECT 1,id,created_ns FROM compact_context_refs) ORDER BY stamp,kind,id LIMIT ?;";
  sqlite3_stmt *st = NULL;
  const char *query = orphans ? orphan_query : oldest_query;
  if (!s->format) {
    query = orphans
        ? "INSERT INTO context_reclaim(kind,id) SELECT 0,r.rowid FROM candidate_context_refs r "
          "WHERE NOT EXISTS(SELECT 1 FROM p0_candidates p WHERE p.candidate_id=r.candidate_id) "
          "ORDER BY r.created_ns,r.rowid LIMIT ?;"
        : "INSERT INTO context_reclaim(kind,id) SELECT 0,rowid FROM candidate_context_refs "
          "ORDER BY created_ns,rowid LIMIT ?;";
  }
  if (prepare(s, &st, query) != 0) goto rollback;
  sqlite3_bind_int(st, 1, (int)limit); int rc = sqlite3_step(st); sqlite3_finalize(st);
  if (rc != SQLITE_DONE) { fail(s, "select context reclaim failed"); goto rollback; }
  /* Resolve identities only for the selected batch, before unlinking it.
   * These identities never outlive this transaction or survive key reuse. */
  if (sql(s, "UPDATE context_reclaim SET fact_id=(SELECT r.fact_id FROM candidate_context_refs r "
             "WHERE r.rowid=context_reclaim.id) WHERE kind=0;") != 0) goto rollback;
  if (s->format && sql(s,
      "UPDATE context_reclaim SET (fact_id,candidate_key)=(SELECT f.fact_id,r.candidate_key "
      "FROM compact_context_refs r JOIN context_fact_keys f ON f.id=r.fact_key "
      "WHERE r.id=context_reclaim.id) WHERE kind=1;") != 0) goto rollback;
  if (prepare(s, &st, "SELECT COUNT(*) FROM context_reclaim WHERE fact_id IS NULL;") != 0) goto rollback;
  rc = sqlite3_step(st);
  int missing_identity = rc != SQLITE_ROW || sqlite3_column_int(st, 0) != 0;
  sqlite3_finalize(st);
  if (missing_identity) { fail(s, "context reclaim identity unavailable"); goto rollback; }
  if (sql(s, "DELETE FROM candidate_context_refs WHERE rowid IN (SELECT id FROM context_reclaim WHERE kind=0)") != 0) goto rollback;
  count = (unsigned)sqlite3_changes(s->db);
  if (s->format) {
    if (sql(s, "DELETE FROM compact_context_refs WHERE id IN (SELECT id FROM context_reclaim WHERE kind=1)") != 0) goto rollback;
    count += (unsigned)sqlite3_changes(s->db);
    if (sql(s, "DELETE FROM context_fact_keys WHERE fact_id IN (SELECT fact_id FROM context_reclaim) "
               "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.fact_key=context_fact_keys.id);") != 0) goto rollback;
  }
  query = s->format
      ? "DELETE FROM context_facts WHERE fact_id IN (SELECT fact_id FROM context_reclaim) "
        "AND NOT EXISTS(SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=context_facts.fact_id) "
        "AND NOT EXISTS(SELECT 1 FROM context_fact_keys k WHERE k.fact_id=context_facts.fact_id);"
      : "DELETE FROM context_facts WHERE fact_id IN (SELECT fact_id FROM context_reclaim) "
        "AND NOT EXISTS(SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=context_facts.fact_id);";
  if (sql(s, query) != 0) goto rollback;
  unsigned fact_count = (unsigned)sqlite3_changes(s->db);
  if (s->format && sql(s,
      "DELETE FROM context_candidates WHERE id IN (SELECT candidate_key FROM context_reclaim) "
      "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=context_candidates.id);") != 0) goto rollback;
  if (sql(s, "DELETE FROM context_reclaim;COMMIT;") != 0) goto rollback;
  *removed = count; *facts_removed = fact_count; return 0;
rollback:
  sqlite3_exec(s->db, "ROLLBACK", NULL, NULL, NULL); return -1;
}

static int retirement_error(EdrContextStore *s, const char *cause, int result) {
  snprintf(s->error, sizeof(s->error), "%s", cause);
  return result;
}

static int retirement_column(sqlite3_stmt *st, const char *name) {
  for (int i = 0; i < sqlite3_column_count(st); ++i)
    if (!strcmp(sqlite3_column_name(st, i), name)) return i;
  return -1;
}

/* Identity comparisons must not accept a matching prefix before an embedded
 * NUL, including databases originally created without modern constraints. */
static const char *retirement_text(sqlite3_stmt *st, int column) {
  if (column < 0 || sqlite3_column_type(st, column) != SQLITE_TEXT) return NULL;
  const char *value = (const char *)sqlite3_column_text(st, column);
  return value && (size_t)sqlite3_column_bytes(st, column) == strlen(value)
      ? value : NULL;
}

static int retirement_equal(sqlite3_stmt *st, const char *column, const char *value) {
  const char *actual = retirement_text(st, retirement_column(st, column));
  return actual && !strcmp(actual, value);
}

/* SELECTs below return original fields, plus a few bounded identity fields.
 * Counting the latter again intentionally overestimates the amount of work.
 * No SQLite page/index/WAL size is inferred from these literal byte counts. */
static int retirement_charge(sqlite3_stmt *st, unsigned *rows, uint64_t *bytes,
                              unsigned max_rows, uint64_t max_bytes,
                              int literal_bytes_column) {
  if (*rows >= max_rows) return 1;
  ++*rows;
  uint64_t added = 0;
  for (int i = 0; i < sqlite3_column_count(st); ++i) {
    int type = sqlite3_column_type(st, i);
    uint64_t n = i == literal_bytes_column ? (uint64_t)sqlite3_column_int64(st, i) :
        type == SQLITE_NULL ? 0u :
        type == SQLITE_INTEGER || type == SQLITE_FLOAT ? 8u :
        (uint64_t)sqlite3_column_bytes(st, i);
    if (n > max_bytes - added) { *bytes = max_bytes; return 1; }
    added += n;
  }
  if (added > max_bytes - *bytes) { *bytes = max_bytes; return 1; }
  *bytes += added;
  return 0;
}

static int retirement_json_identity(EdrContextStore *s, const char *json,
                                     const char *candidate) {
  /* cJSON strings are NUL-terminated. Do not let an encoded NUL make an
   * otherwise different identity compare equal to a valid prefix. */
  if (!json || strstr(json, "\\u0000"))
    return retirement_error(s, "retirement context candidate identity invalid", -1);
  cJSON *value = cJSON_ParseWithOpts(json, NULL, 1);
  int valid = cJSON_IsString(value) && value->valuestring &&
              !strcmp(value->valuestring, candidate);
  cJSON_Delete(value);
  return valid ? 0 : retirement_error(s, "retirement context candidate identity invalid", -1);
}

static int retirement_save_progress(EdrContextStore *s, const char *id, int phase, int pressure,
                                     const char *legacy, sqlite3_int64 compact) {
  sqlite3_stmt *st=NULL;
  if (prepare(s,&st,"INSERT INTO context_retirement_progress(candidate_id,phase,legacy_cursor,compact_cursor,reason) "
      "VALUES(?1,?2,?3,?4,?5) ON CONFLICT(candidate_id) DO UPDATE SET phase=excluded.phase,reason=excluded.reason,"
      "legacy_cursor=excluded.legacy_cursor,compact_cursor=excluded.compact_cursor;") != 0) return -1;
  int rc=text(st,1,id)==SQLITE_OK && sqlite3_bind_int(st,2,phase)==SQLITE_OK &&
      text(st,3,legacy)==SQLITE_OK && sqlite3_bind_int64(st,4,compact)==SQLITE_OK && sqlite3_bind_int(st,5,pressure!=0)==SQLITE_OK && sqlite3_step(st)==SQLITE_DONE;
  sqlite3_finalize(st);
  return rc ? 0 : fail(s,"save retirement progress failed");
}

enum { RETIRE_FACT_READ, RETIRE_KEY_READ, RETIRE_LEGACY_DELETE, RETIRE_COMPACT_DELETE,
       RETIRE_KEY_DELETE, RETIRE_FACT_DELETE, RETIRE_STATEMENT_COUNT };

/* Return 0 ok, 1 unfinished, 2 scope protected (result=1), -1 error. */
static int retire_prove_fact_and_key(EdrContextStore *s, sqlite3_stmt *repeat[RETIRE_STATEMENT_COUNT],
                                     const char *fact, const char *endpoint, const char *tenant,
                                     unsigned *rows, uint64_t *bytes, unsigned max_rows,
                                     uint64_t max_bytes) {
  const char *fact_query = s->use_fact_octet_length ?
      "SELECT fact_id,endpoint_id,tenant_id,CASE typeof(manifest_template_json) "
      "WHEN 'null' THEN 0 WHEN 'integer' THEN 8 WHEN 'real' THEN 8 "
      "ELSE octet_length(manifest_template_json) END AS manifest_literal_bytes,"
      "created_ns,updated_ns FROM context_facts WHERE fact_id=?;" :
      "SELECT * FROM context_facts WHERE fact_id=?;";
  if (!repeat[RETIRE_FACT_READ] && prepare(s,&repeat[RETIRE_FACT_READ],fact_query)!=0) return -1;
  sqlite3_stmt *fact_read=repeat[RETIRE_FACT_READ];
  if (text(fact_read,1,fact)!=SQLITE_OK || sqlite3_step(fact_read)!=SQLITE_ROW) {
    retirement_error(s,"retirement referenced fact unavailable",-1); return -1;
  }
  if (s->use_fact_octet_length && (sqlite3_column_type(fact_read,3)!=SQLITE_INTEGER ||
      sqlite3_column_int64(fact_read,3)<0)) {
    retirement_error(s,"retirement fact byte length unavailable",-1); return -1;
  }
  if (retirement_charge(fact_read,rows,bytes,max_rows,max_bytes,
      s->use_fact_octet_length ? 3 : -1)) return 1;
  if (!retirement_equal(fact_read,"endpoint_id",endpoint) || !retirement_equal(fact_read,"tenant_id",tenant)) {
    retirement_error(s,"retirement fact belongs to another scope",1); return 2;
  }
  reset(fact_read);
  if (s->format) {
    if (!repeat[RETIRE_KEY_READ] && prepare(s,&repeat[RETIRE_KEY_READ],"SELECT * FROM context_fact_keys WHERE fact_id=?;")!=0) return -1;
    sqlite3_stmt *key_read=repeat[RETIRE_KEY_READ];
    if (text(key_read,1,fact)!=SQLITE_OK) { fail(s,"retirement progress storage failed"); return -1; }
    int rc=sqlite3_step(key_read);
    if (rc==SQLITE_ROW) {
      if (retirement_charge(key_read,rows,bytes,max_rows,max_bytes,-1)) return 1;
    } else if (rc!=SQLITE_DONE) { fail(s,"retirement progress storage failed"); return -1; }
    reset(key_read);
  }
  return 0;
}

static int retire_delete_orphan_fact(EdrContextStore *s, sqlite3_stmt *repeat[RETIRE_STATEMENT_COUNT],
                                     const char *fact, EdrContextRetirement *counts) {
  if (s->format) {
    const char *key_sql = s->format >= 3 ?
        "DELETE FROM context_fact_keys WHERE fact_id=? AND NOT EXISTS("
        "SELECT 1 FROM compact_context_refs r WHERE r.fact_key=context_fact_keys.id) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.fact_key=context_fact_keys.id);" :
        "DELETE FROM context_fact_keys WHERE fact_id=? AND NOT EXISTS("
        "SELECT 1 FROM compact_context_refs r WHERE r.fact_key=context_fact_keys.id);";
    if (!repeat[RETIRE_KEY_DELETE] && prepare(s,&repeat[RETIRE_KEY_DELETE],key_sql)!=0) return -1;
    if (text(repeat[RETIRE_KEY_DELETE],1,fact)!=SQLITE_OK || sqlite3_step(repeat[RETIRE_KEY_DELETE])!=SQLITE_DONE)
      return fail(s,"retirement progress storage failed");
    reset(repeat[RETIRE_KEY_DELETE]);
  }
  const char *query = s->format ?
      "DELETE FROM context_facts WHERE fact_id=? AND NOT EXISTS(SELECT 1 FROM "
      "candidate_context_refs r WHERE r.fact_id=context_facts.fact_id) AND NOT EXISTS("
      "SELECT 1 FROM context_fact_keys k WHERE k.fact_id=context_facts.fact_id);" :
      "DELETE FROM context_facts WHERE fact_id=? AND NOT EXISTS(SELECT 1 FROM candidate_context_refs r WHERE r.fact_id=context_facts.fact_id);";
  if (!repeat[RETIRE_FACT_DELETE] && prepare(s,&repeat[RETIRE_FACT_DELETE],query)!=0) return -1;
  if (text(repeat[RETIRE_FACT_DELETE],1,fact)!=SQLITE_OK || sqlite3_step(repeat[RETIRE_FACT_DELETE])!=SQLITE_DONE)
    return fail(s,"retirement progress storage failed");
  counts->facts += (unsigned)sqlite3_changes(s->db);
  reset(repeat[RETIRE_FACT_DELETE]);
  return 0;
}

/* Proof advances by indexed reference identity, with no deletion until both
 * layouts have been proved. Every intervening owner/reference mutation drops
 * that proof. Logical retirement and the phase-2 marker commit atomically;
 * readers then report unavailable, and frozen ownership prevents resurrection.
 * Each drain unit removes one edge and only its now-unreferenced fact/keys.
 * A deadline stops BETWEEN units, preserving committed progress on restart. */
int edr_context_store_retire_candidate(EdrContextStore *s,
                                       const char *candidate_id, int pressure,
                                       unsigned max_rows, uint64_t max_bytes,
                                       int (*yield_required)(void *), void *yield_context,
                                       EdrContextRetirement *out) {
  sqlite3_stmt *st=NULL, *ref=NULL, *stream_ref=NULL, *stream_rng=NULL;
  /* Reuse only within this caller-owned transaction. Every yield/error
   * finalizes these statements; no bound identity survives a resumed slice. */
  sqlite3_stmt *repeat[RETIRE_STATEMENT_COUNT] = {0};
  char *endpoint=NULL, *tenant=NULL, *bundle=NULL, *legacy=NULL;
  sqlite3_int64 candidate_rowid=0, bundle_rowid=0, candidate_key=0, cursor=0;
  unsigned rows=0; uint64_t bytes=0;
  int result=-1, rc, phase=0, saved=0;
  EdrContextRetirement counts={0};
  if (out) memset(out,0,sizeof(*out));
  if (!s || !s->db || !out || !candidate_id || !candidate_id[0] ||
      !max_rows || max_rows>4096u || !max_bytes || sqlite3_get_autocommit(s->db)) {
    if (s) retirement_error(s,"candidate retirement requires a bounded caller transaction",-1);
    return -1;
  }
  if (sql(s,"SAVEPOINT context_candidate_retirement;") != 0) return -1;
  bundle=sqlite3_mprintf("%s:p0_context_bundle:candidate",candidate_id);
  if (prepare(s,&st,"SELECT phase,legacy_cursor,compact_cursor,reason FROM context_retirement_progress WHERE candidate_id=?;") != 0) goto done;
  if (text(st,1,candidate_id)!=SQLITE_OK) goto storage_failed;
  rc=sqlite3_step(st);
  if (rc==SQLITE_ROW) {
    phase=sqlite3_column_int(st,0); cursor=sqlite3_column_int64(st,2);
    if (phase==2) pressure=sqlite3_column_int(st,3);
    const char *value=retirement_text(st,1);
    if (phase<0 || phase>2 || cursor<0 || !value) { retirement_error(s,"invalid retirement progress; evidence preserved",-1); goto done; }
    legacy=sqlite3_mprintf("%s",value); saved=1;
  } else if (rc==SQLITE_DONE) legacy=sqlite3_mprintf("");
  else goto storage_failed;
  sqlite3_finalize(st); st=NULL;
  if (!bundle || !legacy) { retirement_error(s,"retirement progress allocation failed",-1); goto done; }
  if (prepare(s, &st, "SELECT rowid,* FROM p0_candidates WHERE candidate_id=?;") != 0)
    goto done;
  if (text(st, 1, candidate_id) != SQLITE_OK || (rc = sqlite3_step(st)) != SQLITE_ROW) {
    if (sqlite3_errcode(s->db) != SQLITE_OK && sqlite3_errcode(s->db) != SQLITE_DONE)
      fail(s, "read retirement candidate failed");
    else retirement_error(s, "retirement candidate identity unavailable", -1);
    goto done;
  }
  if (retirement_charge(st, &rows, &bytes, max_rows, max_bytes,-1)) goto unfinished;
  int policy = retirement_column(st, "retention_policy_version");
  if (policy < 0 || sqlite3_column_type(st, policy) != SQLITE_INTEGER ||
      sqlite3_column_int64(st, policy) != 1 ||
      !retirement_equal(st, "local_retention_state", phase==2 ? "retirement_eligible" : "retained")) {
    result = retirement_error(s, "candidate retention policy protects this group", 1);
    goto done;
  }
  const char *scope = retirement_text(st, retirement_column(st, "endpoint_id"));
  const char *owner = retirement_text(st, retirement_column(st, "tenant_id"));
  if (!scope || !scope[0] || !owner || !owner[0]) {
    result = retirement_error(s, "candidate retirement scope is unclassified", 1);
    goto done;
  }
  endpoint = sqlite3_mprintf("%s", scope);
  tenant = sqlite3_mprintf("%s", owner);
  candidate_rowid = sqlite3_column_int64(st, 0);
  if (!endpoint || !tenant) {
    retirement_error(s, "candidate retirement scope allocation failed", -1);
    goto done;
  }
  sqlite3_finalize(st); st = NULL;

  if (prepare(s, &st, "SELECT rowid,* FROM artifacts WHERE candidate_id=? LIMIT 2;") != 0)
    goto done;
  if (text(st, 1, candidate_id) != SQLITE_OK) { fail(s, "bind retirement artifact failed"); goto done; }
  unsigned bundles = 0;
  while ((rc = sqlite3_step(st)) == SQLITE_ROW) {
    if (yield_required && yield_required(yield_context)) { goto unfinished; }
    if (retirement_charge(st, &rows, &bytes, max_rows, max_bytes,-1)) goto unfinished;
    if (!retirement_equal(st, "artifact_type", "p0_context_bundle") ||
        !retirement_equal(st, "artifact_id", bundle) ||
        !retirement_equal(st, "upload_status", "local_manifest") ||
        !retirement_equal(st, "minio_key", "") ||
        !retirement_equal(st, "endpoint_id", endpoint) ||
        !retirement_equal(st, "tenant_id", tenant)) {
      result = retirement_error(s, "candidate artifact owner or delivery state is protected", 1);
      goto done;
    }
    if (++bundles != 1u) {
      retirement_error(s, "retirement candidate bundle identity ambiguous", -1);
      goto done;
    }
    bundle_rowid = sqlite3_column_int64(st, 0);
  }
  if (rc != SQLITE_DONE) { fail(s, "read retirement artifacts failed"); goto done; }
  if (bundles != 1u) {
    retirement_error(s, "retirement candidate bundle unavailable", -1);
    goto done;
  }
  sqlite3_finalize(st); st = NULL;

  if (s->format) {
    if (prepare(s, &st, "SELECT * FROM context_candidates WHERE candidate_id=?;") != 0)
      goto done;
    if (text(st, 1, candidate_id) != SQLITE_OK) { fail(s, "bind retirement dictionary failed"); goto done; }
    rc = sqlite3_step(st);
    if (rc == SQLITE_ROW) {
      if (retirement_charge(st, &rows, &bytes, max_rows, max_bytes,-1)) goto unfinished;
      candidate_key = sqlite3_column_int64(st, retirement_column(st, "id"));
      if (candidate_key <= 0) {
        retirement_error(s, "retirement candidate dictionary identity invalid", -1);
        goto done;
      }
      if (retirement_json_identity(s, retirement_text(st,
            retirement_column(st, "candidate_id_json")), candidate_id) != 0) goto done;
    } else if (rc != SQLITE_DONE) { fail(s, "read retirement dictionary failed"); goto done; }
    sqlite3_finalize(st); st = NULL;
  }


  int layout=phase==2 ? 0 : phase;
  for (;;) {
    if (yield_required && yield_required(yield_context)) goto unfinished;
    if (rows>=max_rows || bytes>=max_bytes) goto unfinished;
    if (layout>(s->format ? 1 : 0)) {
      if (phase==2) break;
      /* The proof is complete in the current writer transaction. This is the
       * only point where a retained group becomes unavailable to consumers. */
      phase=2; layout=0;
      if (retirement_save_progress(s,candidate_id,phase,pressure,legacy,cursor)!=0) goto done;
      saved=1;
      if (prepare(s,&st,"UPDATE p0_candidates SET local_retention_state='retirement_eligible' "
          "WHERE candidate_id=? AND retention_policy_version=1 AND local_retention_state='retained';")!=0) goto done;
      if (text(st,1,candidate_id)!=SQLITE_OK || sqlite3_step(st)!=SQLITE_DONE || sqlite3_changes(s->db)!=1) goto storage_failed;
      sqlite3_finalize(st); st=NULL; ++counts.progressed;
      if (edr_context_store_sync_retirement_fence(s)!=0) goto done;
      continue;
    }
    int compact=layout;
    if (compact && !candidate_key) { ++layout; continue; }
    if (compact && phase != 2 && s->format >= 3) {
      if (prepare(s, &stream_ref,
          "SELECT r.id,r.candidate_key,r.fact_key,r.source_identity,r.artifact_override,"
          "r.candidate_json_override,r.created_ns,r.upload_status,r.minio_key,f.fact_id "
          "FROM compact_context_refs r LEFT JOIN context_fact_keys f ON f.id=r.fact_key "
          "WHERE r.candidate_key=?1 AND (?2=0 OR r.fact_key>?2) ORDER BY r.fact_key;") != 0 ||
          prepare(s, &stream_rng,
          "SELECT g.id,g.first_candidate_key,g.last_candidate_key,g.fact_key,g.source_identity,g.created_ns,f.fact_id "
          "FROM compact_context_owner_ranges g LEFT JOIN context_fact_keys f ON f.id=g.fact_key "
          "WHERE g.first_candidate_key BETWEEN ?1-255 AND ?1 AND g.last_candidate_key>=?1 AND (?2=0 OR g.fact_key>?2) ORDER BY g.fact_key;") != 0)
        goto done;
      if (sqlite3_bind_int64(stream_ref, 1, candidate_key) != SQLITE_OK ||
          sqlite3_bind_int64(stream_ref, 2, cursor) != SQLITE_OK ||
          sqlite3_bind_int64(stream_rng, 1, candidate_key) != SQLITE_OK ||
          sqlite3_bind_int64(stream_rng, 2, cursor) != SQLITE_OK)
        goto storage_failed;
      int rc_ref = sqlite3_step(stream_ref);
      int rc_rng = sqlite3_step(stream_rng);
      if ((rc_ref != SQLITE_ROW && rc_ref != SQLITE_DONE) ||
          (rc_rng != SQLITE_ROW && rc_rng != SQLITE_DONE)) goto storage_failed;
      while (rc_ref == SQLITE_ROW || rc_rng == SQLITE_ROW) {
        if (yield_required && yield_required(yield_context)) goto unfinished;
        if (rows >= max_rows || bytes >= max_bytes) goto unfinished;
        sqlite3_int64 fk_ref = rc_ref == SQLITE_ROW ? sqlite3_column_int64(stream_ref, 2) : INT64_MAX;
        sqlite3_int64 fk_rng = rc_rng == SQLITE_ROW ? sqlite3_column_int64(stream_rng, 3) : INT64_MAX;
        if (rc_ref == SQLITE_ROW && rc_rng == SQLITE_ROW && fk_ref == fk_rng) {
          retirement_error(s, "duplicate compact and range reference", -1); goto done;
        }
        int use_rng = rc_ref != SQLITE_ROW || (rc_rng == SQLITE_ROW && fk_rng < fk_ref);
        sqlite3_stmt *cur = use_rng ? stream_rng : stream_ref;
        if (retirement_charge(cur, &rows, &bytes, max_rows, max_bytes, -1)) goto unfinished;
        if (!use_rng) {
          int source = retirement_column(cur, "source_identity"), override = retirement_column(cur, "artifact_override");
          const char *artifact = retirement_text(cur, override);
          if (!((sqlite3_column_type(cur, source) == SQLITE_BLOB && sqlite3_column_bytes(cur, source) == 32 &&
                 sqlite3_column_type(cur, override) == SQLITE_NULL) ||
                (sqlite3_column_type(cur, source) == SQLITE_NULL && artifact && artifact[0]))) {
            retirement_error(s, "retirement compact reference identity invalid", -1); goto done;
          }
          if (!retirement_equal(cur, "upload_status", "local_manifest") || !retirement_equal(cur, "minio_key", "")) {
            result = retirement_error(s, "candidate reference delivery state is protected", 1); goto done;
          }
          int json = retirement_column(cur, "candidate_json_override");
          if (sqlite3_column_type(cur, json) != SQLITE_NULL &&
              retirement_json_identity(s, retirement_text(cur, json), candidate_id) != 0) goto done;
        } else if (sqlite3_column_type(cur, 4) != SQLITE_BLOB || sqlite3_column_bytes(cur, 4) != 32) {
          retirement_error(s, "retirement owner range source invalid", -1); goto done;
        }
        const char *fact = retirement_text(cur, retirement_column(cur, "fact_id"));
        if (!fact || !fact[0]) { retirement_error(s, "retirement reference fact identity unavailable", -1); goto done; }
        sqlite3_int64 fk = use_rng ? fk_rng : fk_ref;
        if (fk <= 0 || fk <= cursor) { retirement_error(s, "retirement fact dictionary identity invalid", -1); goto done; }
        int pr = retire_prove_fact_and_key(s, repeat, fact, endpoint, tenant, &rows, &bytes, max_rows, max_bytes);
        if (pr == 1) goto unfinished;
        if (pr == 2) { result = 1; goto done; }
        if (pr != 0) goto done;
        cursor = fk;
        ++counts.progressed;
        if (use_rng) {
          rc_rng = sqlite3_step(stream_rng);
          if (rc_rng != SQLITE_ROW && rc_rng != SQLITE_DONE) goto storage_failed;
        } else {
          rc_ref = sqlite3_step(stream_ref);
          if (rc_ref != SQLITE_ROW && rc_ref != SQLITE_DONE) goto storage_failed;
        }
      }
      sqlite3_finalize(stream_ref); stream_ref = NULL;
      sqlite3_finalize(stream_rng); stream_rng = NULL;
      ++layout;
      if (layout <= 1) { phase = layout; ++counts.progressed; }
      continue;
    }
    int from_range = 0;
    int first=phase==2 || (compact ? cursor==0 : legacy[0]=='\0');
    const char *query=compact ? (phase==2 && s->format >= 3 ?
        "SELECT r.id,r.candidate_key,r.fact_key,r.source_identity,r.artifact_override,"
        "r.candidate_json_override,r.created_ns,r.upload_status,r.minio_key,f.fact_id "
        "FROM compact_context_refs r LEFT JOIN context_fact_keys f ON f.id=r.fact_key "
        "WHERE r.candidate_key=?1 LIMIT 1;" : first ?
        "SELECT r.id,r.candidate_key,r.fact_key,r.source_identity,r.artifact_override,"
        "r.candidate_json_override,r.created_ns,r.upload_status,r.minio_key,f.fact_id "
        "FROM compact_context_refs r LEFT JOIN context_fact_keys f ON f.id=r.fact_key "
        "WHERE r.candidate_key=?1 ORDER BY r.fact_key LIMIT 1;" :
        "SELECT r.id,r.candidate_key,r.fact_key,r.source_identity,r.artifact_override,"
        "r.candidate_json_override,r.created_ns,r.upload_status,r.minio_key,f.fact_id "
        "FROM compact_context_refs r LEFT JOIN context_fact_keys f ON f.id=r.fact_key "
        "WHERE r.candidate_key=?1 AND r.fact_key>?2 ORDER BY r.fact_key LIMIT 1;") : (first ?
        "SELECT rowid,* FROM candidate_context_refs WHERE candidate_id=?1 ORDER BY fact_id LIMIT 1;" :
        "SELECT rowid,* FROM candidate_context_refs WHERE candidate_id=?1 AND fact_id>?2 ORDER BY fact_id LIMIT 1;");
    if (prepare(s,&ref,query)!=0) goto done;
    if ((compact ? sqlite3_bind_int64(ref,1,candidate_key) : text(ref,1,candidate_id))!=SQLITE_OK ||
        (!first && !(phase==2 && s->format >= 3) && (compact ? sqlite3_bind_int64(ref,2,cursor) : text(ref,2,legacy))!=SQLITE_OK)) goto storage_failed;
    rc=sqlite3_step(ref);
    if (rc==SQLITE_DONE && compact && phase==2 && s->format >= 3) {
      sqlite3_finalize(ref); ref=NULL;
      if (prepare(s,&ref,
          "SELECT g.id,g.first_candidate_key,g.last_candidate_key,g.fact_key,g.source_identity,g.created_ns,f.fact_id "
          "FROM compact_context_owner_ranges g LEFT JOIN context_fact_keys f ON f.id=g.fact_key "
          "WHERE g.first_candidate_key BETWEEN ?1-255 AND ?1 AND g.last_candidate_key>=?1 LIMIT 1;")!=0) goto done;
      if (sqlite3_bind_int64(ref,1,candidate_key)!=SQLITE_OK) goto storage_failed;
      rc=sqlite3_step(ref);
      from_range = 1;
    }
    if (rc==SQLITE_DONE) {
      sqlite3_finalize(ref); ref=NULL; ++layout;
      if (phase!=2 && layout<=1) { phase=layout; ++counts.progressed; }
      continue;
    }
    if (rc!=SQLITE_ROW) goto storage_failed;
    if (retirement_charge(ref,&rows,&bytes,max_rows,max_bytes,-1)) goto unfinished;
    if (!compact) {
      const char *artifact=retirement_text(ref,retirement_column(ref,"artifact_id"));
      if (!artifact || !artifact[0]) { retirement_error(s,"retirement reference artifact identity invalid",-1); goto done; }
    } else if (from_range) {
      if (sqlite3_column_type(ref,4)!=SQLITE_BLOB || sqlite3_column_bytes(ref,4)!=32) {
        retirement_error(s,"retirement owner range source invalid",-1); goto done;
      }
    } else {
      int source=retirement_column(ref,"source_identity"), override=retirement_column(ref,"artifact_override");
      const char *artifact=retirement_text(ref,override);
      if (!((sqlite3_column_type(ref,source)==SQLITE_BLOB && sqlite3_column_bytes(ref,source)==32 &&
             sqlite3_column_type(ref,override)==SQLITE_NULL) ||
            (sqlite3_column_type(ref,source)==SQLITE_NULL && artifact && artifact[0]))) {
        retirement_error(s,"retirement compact reference identity invalid",-1); goto done;
      }
    }
    if (!from_range) {
      if (!retirement_equal(ref,"upload_status","local_manifest") || !retirement_equal(ref,"minio_key","")) {
        result=retirement_error(s,"candidate reference delivery state is protected",1); goto done;
      }
      int json=retirement_column(ref,compact ? "candidate_json_override" : "candidate_id_json");
      if ((!compact || sqlite3_column_type(ref,json)!=SQLITE_NULL) &&
          retirement_json_identity(s,retirement_text(ref,json),candidate_id)!=0) goto done;
    }
    const char *fact=retirement_text(ref,retirement_column(ref,"fact_id"));
    if (!fact || !fact[0]) { retirement_error(s,"retirement reference fact identity unavailable",-1); goto done; }
    sqlite3_int64 ref_id=sqlite3_column_int64(ref,0);
    sqlite3_int64 fact_key=compact ? sqlite3_column_int64(ref,retirement_column(ref,"fact_key")) : 0;
    if (compact && fact_key<=0) { retirement_error(s,"retirement fact dictionary identity invalid",-1); goto done; }
    {
      int pr = retire_prove_fact_and_key(s, repeat, fact, endpoint, tenant, &rows, &bytes, max_rows, max_bytes);
      if (pr == 1) goto unfinished;
      if (pr == 2) { result = 1; goto done; }
      if (pr != 0) goto done;
    }
    /* A complete unit has been proved and charged. Do not yield between its
     * edge and fact/key deletion; an I/O error rolls back this whole slice. */
    if (phase==2) {
      if (from_range) {
        sqlite3_int64 range_a = sqlite3_column_int64(ref, 1);
        sqlite3_int64 range_b = sqlite3_column_int64(ref, 2);
        unsigned char src_buf[32];
        memcpy(src_buf, sqlite3_column_blob(ref, 4), 32);
        sqlite3_int64 range_ns = sqlite3_column_int64(ref, 5);
        if (split_owner_range_member(s, ref_id, range_a, range_b, candidate_key, fact_key, src_buf, range_ns) != 0)
          goto done;
        ++counts.references;
      } else {
        query=compact ? "DELETE FROM compact_context_refs WHERE id=?1 AND candidate_key=?2;" :
            "DELETE FROM candidate_context_refs WHERE rowid=?1 AND candidate_id=?2;";
        unsigned edge_slot=compact ? RETIRE_COMPACT_DELETE : RETIRE_LEGACY_DELETE;
        if (!repeat[edge_slot] && prepare(s,&repeat[edge_slot],query)!=0) goto done;
        sqlite3_stmt *edge_delete=repeat[edge_slot];
        if (sqlite3_bind_int64(edge_delete,1,ref_id)!=SQLITE_OK ||
            (compact ? sqlite3_bind_int64(edge_delete,2,candidate_key) : text(edge_delete,2,candidate_id))!=SQLITE_OK ||
            sqlite3_step(edge_delete)!=SQLITE_DONE || sqlite3_changes(s->db)!=1) goto storage_failed;
        reset(edge_delete); ++counts.references;
      }
      if (retire_delete_orphan_fact(s, repeat, fact, &counts) != 0) goto done;
    } else if (compact) cursor=fact_key;
    else {
      char *next=sqlite3_mprintf("%s",fact);
      if (!next) { retirement_error(s,"retirement cursor allocation failed",-1); goto done; }
      sqlite3_free(legacy); legacy=next;
    }
    ++counts.progressed;
    sqlite3_finalize(ref); ref=NULL;
  }
  if (s->format && candidate_key) {
    if (prepare(s, &st, s->format >= 3 ?
        "DELETE FROM context_candidates WHERE id=?1 AND candidate_id=?2 "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=context_candidates.id) "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_owner_ranges g WHERE g.first_candidate_key BETWEEN ?1-255 AND ?1 "
        "AND g.last_candidate_key>=?1);" :
        "DELETE FROM context_candidates WHERE id=?1 AND candidate_id=?2 "
        "AND NOT EXISTS(SELECT 1 FROM compact_context_refs r WHERE r.candidate_key=context_candidates.id);") != 0)
      goto done;
    if (sqlite3_bind_int64(st, 1, candidate_key) != SQLITE_OK || text(st, 2, candidate_id) != SQLITE_OK ||
        sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s->db) != 1) {
      fail(s, "delete retirement candidate dictionary failed"); goto done;
    }
    sqlite3_finalize(st); st = NULL;
  }
  if (prepare(s, &st, "DELETE FROM artifacts WHERE rowid=?1 AND artifact_id=?2 AND candidate_id=?3;") != 0)
    goto done;
  if (sqlite3_bind_int64(st, 1, bundle_rowid) != SQLITE_OK || text(st, 2, bundle) != SQLITE_OK ||
      text(st, 3, candidate_id) != SQLITE_OK || sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s->db) != 1) {
    fail(s, "delete retirement bundle failed"); goto done;
  }
  sqlite3_finalize(st); st = NULL;
  if (prepare(s, &st, "DELETE FROM p0_candidates WHERE rowid=?1 AND candidate_id=?2 "
      "AND retention_policy_version=1 AND local_retention_state='retirement_eligible';") != 0) goto done;
  if (sqlite3_bind_int64(st, 1, candidate_rowid) != SQLITE_OK || text(st, 2, candidate_id) != SQLITE_OK ||
      sqlite3_step(st) != SQLITE_DONE || sqlite3_changes(s->db) != 1) {
    fail(s, "delete retirement candidate failed"); goto done;
  }
  sqlite3_finalize(st); st = NULL;
  if (edr_context_store_sync_retirement_fence(s)!=0) goto done;
  counts.candidates=1; counts.artifacts=1; ++counts.progressed;
  result=0; goto done;
unfinished:
  sqlite3_finalize(st); st=NULL; sqlite3_finalize(ref); ref=NULL;
  sqlite3_finalize(stream_ref); stream_ref=NULL; sqlite3_finalize(stream_rng); stream_rng=NULL;
  for (unsigned i=0;i<RETIRE_STATEMENT_COUNT;++i) if (repeat[i]) reset(repeat[i]);
  if (counts.progressed && retirement_save_progress(s,candidate_id,phase,pressure,legacy,cursor)!=0) goto done;
  counts.compact_proof_pending=counts.progressed && phase==1 && cursor>0;
  result=2; goto done;
storage_failed:
  fail(s,"retirement progress storage failed");
done:
  sqlite3_finalize(st); sqlite3_finalize(ref);
  sqlite3_finalize(stream_ref); sqlite3_finalize(stream_rng);
  for (unsigned i=0;i<RETIRE_STATEMENT_COUNT;++i) sqlite3_finalize(repeat[i]);
  if (result==1 && phase==2) result=-1;
  if (result<0 || result==1) {
    if (sql(s,"ROLLBACK TO context_candidate_retirement;")!=0) result=-1;
    if (result==1 && saved && phase<2) {
      if (prepare(s,&st,"DELETE FROM context_retirement_progress WHERE candidate_id=? AND phase<2;")!=0 ||
          text(st,1,candidate_id)!=SQLITE_OK || sqlite3_step(st)!=SQLITE_DONE) result=-1;
      sqlite3_finalize(st);
    }
    memset(&counts,0,sizeof(counts));
  }
  if (sql(s,"RELEASE context_candidate_retirement;")!=0) {
    result=-1;
    sqlite3_exec(s->db,"ROLLBACK TO context_candidate_retirement;RELEASE context_candidate_retirement;",NULL,NULL,NULL);
  }
  sqlite3_free(endpoint); sqlite3_free(tenant); sqlite3_free(bundle); sqlite3_free(legacy);
  if (result>=0) { counts.pressure=pressure!=0; counts.work_rows=rows; counts.payload_bytes=bytes; *out=counts; }
  return result;
}

#endif
