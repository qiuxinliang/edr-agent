#ifndef EDR_CONTEXT_CONFIRMED_ROLLBACK_CASES_H
#define EDR_CONTEXT_CONFIRMED_ROLLBACK_CASES_H

#include "edr/validation_trace.h"

static unsigned rollback_ordinary_units(void) {
  EdrEvidenceCacheStatus status;
  edr_local_evidence_cache_get_status(&status);
  return status.write_budget_ordinary_context_used;
}

#define ROLLBACK_FIXTURE_WALL INT64_C(1750061200000000000)
#define ROLLBACK_FIXTURE_OLD_SOURCE "rollback-before"
#define ROLLBACK_FIXTURE_TARGET_SOURCE "rollback-failed-shared"
#define ROLLBACK_FIXTURE_QUOTA_SOURCE "rollback-second-after-replay"
#define ROLLBACK_FIXTURE_OWNERS 2u
static int64_t rollback_fixture_now;

typedef struct {
  unsigned reject_commit;
  unsigned reject_rollback;
  unsigned commits;
  unsigned rollbacks;
  unsigned rollback_attempts;
} RollbackFixtureFailure;

static int rollback_fixture_authorizer(void *context,int kind,const char *tx,const char *a,const char *b,const char *c) {
  (void)a; (void)b; (void)c;
  if (kind!=SQLITE_TRANSACTION || !tx) return SQLITE_OK;
  RollbackFixtureFailure *failure=context;
  if (!strcmp(tx,"COMMIT") && failure->reject_commit) {
    --failure->reject_commit;
    ++failure->commits;
    return SQLITE_DENY;
  }
  if (!strcmp(tx,"ROLLBACK")) {
    ++failure->rollback_attempts;
    if (failure->reject_rollback) {
      ++failure->rollbacks;
      return SQLITE_DENY;
    }
  }
  return SQLITE_OK;
}

static EdrEvidenceCacheStatus rollback_fixture_status(void) {
  EdrEvidenceCacheStatus result;
  edr_local_evidence_cache_get_status(&result);
  return result;
}

static void rollback_fixture_owner(EdrBehaviorRecord *r,unsigned owner) {
  init_window_replacement_candidate(r,0,ROLLBACK_FIXTURE_WALL+(int64_t)owner*1000);
  snprintf(r->event_id,sizeof(r->event_id),"rollback-fixture-owner-%u",owner);
  r->ppid=0;
  r->parent_pid_state=EDR_PARENT_PID_EXPLICIT_ZERO;
  assert(edr_local_evidence_cache_is_candidate(r));
}

static void rollback_fixture_context(EdrBehaviorRecord *r,const char *source,int ordinary,unsigned port) {
  rollback_fixture_owner(r,0);
  r->event_time_ns=ROLLBACK_FIXTURE_WALL+1000000;
  r->net_dport=port;
  strcpy(r->net_proto,"tcp");
  snprintf(r->event_id,sizeof(r->event_id),"%s",source);
  if (ordinary) {
    r->type=EDR_EVENT_FILE_READ;
    strcpy(r->file_path,"C:/UserData/rollback-fixture-input.txt");
  }
  assert(!edr_local_evidence_cache_is_candidate(r));
}

static sqlite3_int64 rollback_fixture_witness_count(sqlite3 *db,const char *source,int references) {
  sqlite3_stmt *stmt;
  const char *table=references?"context_reference_projection r JOIN context_facts f ON f.fact_id=r.fact_id":"context_facts f";
  char sql[400];
  int len=snprintf(sql,sizeof(sql),"SELECT count(*) FROM %s WHERE json_extract(f.manifest_template_json,'$.source_event_id')=?;",table);
  assert(len>0 && (size_t)len<sizeof(sql));
  assert(sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)==SQLITE_OK);
  assert(sqlite3_bind_text(stmt,1,source,-1,SQLITE_STATIC)==SQLITE_OK);
  assert(sqlite3_step(stmt)==SQLITE_ROW);
  sqlite3_int64 n=sqlite3_column_int64(stmt,0);
  assert(sqlite3_step(stmt)==SQLITE_DONE && sqlite3_finalize(stmt)==SQLITE_OK);
  return n;
}

static unsigned rollback_fixture_exact_links(sqlite3 *db,const char *source,char expected[ROLLBACK_FIXTURE_OWNERS][160]) {
  sqlite3_stmt *stmt;
  const char sql[]="SELECT r.candidate_id FROM context_reference_projection r JOIN context_facts f ON f.fact_id=r.fact_id "
                   "WHERE json_extract(f.manifest_template_json,'$.source_event_id')=?;";
  assert(sqlite3_prepare_v2(db,sql,-1,&stmt,NULL)==SQLITE_OK);
  assert(sqlite3_bind_text(stmt,1,source,-1,SQLITE_STATIC)==SQLITE_OK);
  unsigned mask=0;
  int rc;
  while ((rc=sqlite3_step(stmt))==SQLITE_ROW) {
    const char *got=(const char *)sqlite3_column_text(stmt,0);
    assert(got);
    unsigned match=0;
    for (unsigned i=0;i<ROLLBACK_FIXTURE_OWNERS;++i)
      if (!strcmp(got,expected[i])) match=1u<<i;
    assert(match && !(mask&match));
    mask|=match;
  }
  assert(rc==SQLITE_DONE && sqlite3_finalize(stmt)==SQLITE_OK);
  return mask;
}

static unsigned rollback_fixture_query(int wrong,int available) {
  EdrBehaviorRecord owner;
  rollback_fixture_owner(&owner,0);
  EdrAlertWindowQuery q={
    .tenant_id=owner.tenant_id,.endpoint_id=owner.endpoint_id,.alert_id=owner.event_id,.source_event_id=owner.event_id,
    .kind="network_port",.remote_port=52401,.pid=owner.pid,.process_start_key=owner.process_start_key+(uint64_t)wrong,
    .process_creation_filetime_100ns=owner.process_creation_filetime_100ns,.source_time_ns=ROLLBACK_FIXTURE_WALL,
    .from_ns=ROLLBACK_FIXTURE_WALL,.until_ns=ROLLBACK_FIXTURE_WALL+INT64_C(2000000),.expires_unix_ms=rollback_fixture_now/INT64_C(1000000)+30000,
    .limit=50,.max_bytes=8192
  };
  char body[8193]={0};
  int rc=edr_local_evidence_cache_query_alert_window_json(&q,body,sizeof(body));
  if (!available) {
    assert(rc!=0 && !body[0]);
    return 0;
  }
  assert(rc==0);
  cJSON *o=cJSON_Parse(body);
  assert(o);
  cJSON *rows=cJSON_GetObjectItemCaseSensitive(o,"rows");
  assert(cJSON_IsArray(rows));
  unsigned count=(unsigned)cJSON_GetArraySize(rows);
  if (wrong) {
    cJSON *coverage=cJSON_GetObjectItemCaseSensitive(o,"coverage");
    assert(cJSON_IsString(coverage) && !strcmp(coverage->valuestring,"owner_unavailable"));
  } else if (count==1u) {
    cJSON *r=cJSON_GetArrayItem(rows,0);
    assert(cJSON_GetObjectItemCaseSensitive(r,"remote_port")->valueint==52401);
    assert(!strcmp(cJSON_GetObjectItemCaseSensitive(r,"remote_ip")->valuestring,"192.0.2.40"));
  }
  cJSON_Delete(o);
  return count;
}

static void rollback_fixture_observe(const char *stage,sqlite3 *writer,sqlite3 *other,const RollbackFixtureFailure *fault) {
  EdrEvidenceCacheStatus s=rollback_fixture_status();
  printf("{\"stage\":\"%s\",\"autocommit\":%d,\"writer_available\":%d,\"units\":%u,"
         "\"denied_commit\":%u,\"denied_rollback\":%u,\"pending_fact\":%lld,\"pending_refs\":%lld,"
         "\"committed_fact\":%lld,\"committed_refs\":%lld,\"old_fact\":%lld,\"old_refs\":%lld,"
         "\"fact_counter\":%llu,\"ref_counter\":%llu,\"drops\":%llu,\"cause\":\"%s\"}\n",
         stage,writer?sqlite3_get_autocommit(writer):-1,edr_local_evidence_cache_test_sqlite_connection()!=NULL,rollback_ordinary_units(),
         fault->commits,fault->rollbacks,
         (long long)(writer?rollback_fixture_witness_count(writer,ROLLBACK_FIXTURE_TARGET_SOURCE,0):-1),
         (long long)(writer?rollback_fixture_witness_count(writer,ROLLBACK_FIXTURE_TARGET_SOURCE,1):-1),
         (long long)rollback_fixture_witness_count(other,ROLLBACK_FIXTURE_TARGET_SOURCE,0),(long long)rollback_fixture_witness_count(other,ROLLBACK_FIXTURE_TARGET_SOURCE,1),
         (long long)rollback_fixture_witness_count(other,ROLLBACK_FIXTURE_OLD_SOURCE,0),(long long)rollback_fixture_witness_count(other,ROLLBACK_FIXTURE_OLD_SOURCE,1),
         (unsigned long long)s.context_facts_written,(unsigned long long)s.context_refs_written,
         (unsigned long long)s.records_dropped,s.last_error);
}

static void rollback_fixture_query_broad(int available) {
  static const char absent[]=
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
  char mixed[8192]="dirty", hash[4096]="dirty";
  uint32_t returned=99u,scanned=99u;
  int truncated=99;
  int mixed_rc=edr_local_evidence_cache_query_json(
    "{\"limit\":10,\"time_window_s\":600}",mixed,sizeof(mixed));
  int hash_rc=edr_local_evidence_cache_query_file_hash_json(
    absent,"",".bin",10u,hash,sizeof(hash),&returned,&scanned,&truncated);
  printf("{\"stage\":\"broad_queries\",\"available\":%d,\"mixed_rc\":%d,"
         "\"mixed_bytes\":%zu,\"hash_rc\":%d,\"hash_bytes\":%zu,"
         "\"hash_returned\":%u,\"hash_scanned\":%u,\"hash_truncated\":%d}\n",
         available,mixed_rc,strlen(mixed),hash_rc,strlen(hash),returned,scanned,truncated);
  if (available) {
    assert(mixed_rc==0 && mixed[0] && hash_rc==0 && !strcmp(hash,"[]") && returned==0 && !truncated);
    cJSON *doc=cJSON_Parse(mixed);
    assert(doc);
    cJSON_Delete(doc);
  } else {
    assert(mixed_rc!=0 && !mixed[0] && hash_rc!=0 && !hash[0] && !returned && !scanned && !truncated);
  }
}

static void rollback_fixture_owner_floors(sqlite3 *db,char owners[ROLLBACK_FIXTURE_OWNERS][160],
                                         sqlite3_int64 values[ROLLBACK_FIXTURE_OWNERS][2]) {
  sqlite3_stmt *stmt=NULL;
  assert(sqlite3_prepare_v2(db,"SELECT context_window_protect_until_active_ms,alert_context_protect_until_active_ms "
    "FROM p0_candidates WHERE candidate_id=?;",-1,&stmt,NULL)==SQLITE_OK);
  for (unsigned i=0;i<ROLLBACK_FIXTURE_OWNERS;++i) {
    assert(sqlite3_bind_text(stmt,1,owners[i],-1,SQLITE_STATIC)==SQLITE_OK);
    assert(sqlite3_step(stmt)==SQLITE_ROW);
    for (int j=0;j<2;++j) {
      assert(sqlite3_column_type(stmt,j)==SQLITE_INTEGER);
      values[i][j]=sqlite3_column_int64(stmt,j);
    }
    assert(values[i][0]>0 && values[i][1]>=0);
    assert(sqlite3_step(stmt)==SQLITE_DONE && sqlite3_reset(stmt)==SQLITE_OK);
  }
  assert(sqlite3_finalize(stmt)==SQLITE_OK);
}

static void rollback_fixture_native_results(void) {
  unsigned valid=rollback_fixture_query(0,1);
  unsigned deny=rollback_fixture_query(1,1);
  printf("{\"stage\":\"native_after_reopen\",\"old_correct\":%u,\"old_wrong_generation\":%u}\n",valid,deny);
  assert(valid==1 && deny==0);
}

static void test_context_confirmed_rollback_case(const char *db,const char *mode) {
  const int healthy=!strcmp(mode,"healthy");
  const int busy_denied=!strcmp(mode,"busy-denied");
  const int busy_allowed=!strcmp(mode,"busy-allowed");
  const int close_pending=!strcmp(mode,"close") || busy_allowed || busy_denied;
  const int rollover=!strcmp(mode,"rollover");
  assert(healthy || close_pending || rollover || !strcmp(mode,"commit-rollback"));
  int opened_after_busy=0;
  const int prior_real_monotonic=s_test_real_monotonic;
  test_setenv("EDR_STORAGE_MIN_FREE_MB","2048");
  test_setenv("EDR_EVIDENCE_CONTEXT_WINDOW_S","45");
  test_setenv("EDR_EVIDENCE_CACHE_ORDINARY_CONTEXT_WRITE_BUDGET_PER_MIN","1");
  rollback_fixture_now=ROLLBACK_FIXTURE_WALL;
  edr_local_evidence_cache_test_set_now_unix_ns(rollback_fixture_now);
  s_test_real_monotonic=0;
  s_test_monotonic_ns=UINT64_C(1000000000);
  edr_local_evidence_cache_test_set_retention_monotonic_ms(-1);
  assert(!edr_local_evidence_cache_open(db,8,72));
  sqlite3 *writer=edr_local_evidence_cache_test_sqlite_connection(),*independent=NULL;
  assert(writer);
  EdrBehaviorRecord *r=calloc(1,sizeof(*r));
  assert(r);
  char owners[ROLLBACK_FIXTURE_OWNERS][160];
  for (unsigned i=0;i<ROLLBACK_FIXTURE_OWNERS;++i) {
    rollback_fixture_owner(r,i);
    edr_local_evidence_cache_record_behavior(r);
    sqlite_candidate_id_for_source_event(db,r->event_id,owners[i],sizeof(owners[i]));
  }
  rollback_fixture_context(r,ROLLBACK_FIXTURE_OLD_SOURCE,0,52401u);
  edr_local_evidence_cache_record_behavior(r);
  assert(sqlite3_open_v2(db,&independent,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK);
  assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_OLD_SOURCE,0)==1 && rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_OLD_SOURCE,owners)==3u);
  assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==0 && rollback_ordinary_units()==0u);
  assert(rollback_fixture_query(0,1)==1u);
  sqlite3_int64 protection[ROLLBACK_FIXTURE_OWNERS][2];
  rollback_fixture_owner_floors(independent,owners,protection);
  RollbackFixtureFailure fault={0};
  rollback_fixture_observe("seeded",writer,independent,&fault);
  rollback_fixture_context(r,ROLLBACK_FIXTURE_TARGET_SOURCE,1,52402u);
  if (!healthy) {
    fault.reject_commit=1;
    fault.reject_rollback=1;
    assert(sqlite3_set_authorizer(writer,rollback_fixture_authorizer,&fault)==SQLITE_OK);
  }
  edr_local_evidence_cache_record_behavior(r);
  rollback_fixture_observe("first_delivery",writer,independent,&fault);
  if (!healthy) {
    assert(fault.commits==1 && fault.rollbacks>0 && !sqlite3_get_autocommit(writer));
    assert(rollback_fixture_witness_count(writer,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==1 && rollback_fixture_exact_links(writer,ROLLBACK_FIXTURE_TARGET_SOURCE,owners)==3u);
    assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==0 && rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,1)==0);
    assert(!edr_local_evidence_cache_test_sqlite_connection() && rollback_ordinary_units()==1);
    EdrEvidenceCacheStatus detached=rollback_fixture_status();
    assert(!detached.db_open && detached.maintenance_pending);
    char path[1024], trace_name[720];
    int trace_length=snprintf(trace_name,sizeof(trace_name),"%s-pending-replay.ndjson",db);
    assert(trace_length>0 && (size_t)trace_length<sizeof(trace_name));
#ifdef _WIN32
    assert(GetFullPathNameA(trace_name,sizeof(path),path,NULL)>0u);
#else
    if (trace_name[0]=='/') {
      assert(strlen(trace_name)<sizeof(path));
      strcpy(path,trace_name);
    } else {
      assert(getcwd(path,sizeof(path)) && strlen(path)+strlen(trace_name)+2u<sizeof(path));
      strcat(path,"/");
      strcat(path,trace_name);
    }
#endif
    EdrEvidenceCacheStatus status=rollback_fixture_status();
    char first_cause[sizeof(status.last_error)];
    strcpy(first_cause,status.last_error);
    assert(first_cause[0]);
    assert(!edr_validation_trace_start(path,r->process_name,5u));
    edr_local_evidence_cache_record_behavior(r);
    edr_validation_trace_stop();
    FILE *trace=fopen(path,"rb");
    assert(trace);
    char line[4096];
    unsigned committed=0;
    while (fgets(line,sizeof(line),trace))
      if (strstr(line,"\"event_id\":\"" ROLLBACK_FIXTURE_TARGET_SOURCE "\"") &&
          strstr(line,"\"reason\":\"context_committed\"")) ++committed;
    assert(!ferror(trace) && fclose(trace)==0);
    printf("{\"stage\":\"same_source_trace\",\"reported_commit\":%u}\n",committed);
    assert(!committed);
    assert(!strcmp(first_cause,rollback_fixture_status().last_error));
    rollback_fixture_observe("same_source_while_pending",writer,independent,&fault);
    (void)rollback_fixture_query(0,0);
    rollback_fixture_query_broad(0);
    assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==0);
    assert(rollback_ordinary_units()==1u);
    if (busy_denied || busy_allowed) {
      sqlite3_stmt *held=NULL;
      assert(sqlite3_prepare_v2(writer,"SELECT 1;",-1,&held,NULL)==SQLITE_OK);
      fault.reject_rollback=(unsigned)busy_denied;
      edr_local_evidence_cache_close();
      assert(edr_local_evidence_cache_test_last_close_sqlite_rc()==SQLITE_BUSY);
      assert(!strcmp(first_cause,rollback_fixture_status().last_error));
      rollback_fixture_observe("close_busy",writer,independent,&fault);
      assert(!edr_local_evidence_cache_test_sqlite_connection());
      assert(rollback_ordinary_units()==(unsigned)busy_denied);
      assert(sqlite3_get_autocommit(writer)==busy_allowed);
      assert(edr_local_evidence_cache_open(db,8,72)!=0);
      assert(edr_local_evidence_cache_test_last_close_sqlite_rc()==SQLITE_BUSY);
      assert(!strcmp(first_cause,rollback_fixture_status().last_error));
      rollback_fixture_observe("open_busy",writer,independent,&fault);
      assert(!edr_local_evidence_cache_test_sqlite_connection());
      assert(rollback_ordinary_units()==(unsigned)busy_denied);
      assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==0);
      assert(sqlite3_finalize(held)==SQLITE_OK);
      assert(!edr_local_evidence_cache_open(db,8,72));
      opened_after_busy=1;
      rollback_fixture_observe("open_after_statement_release",edr_local_evidence_cache_test_sqlite_connection(),independent,&fault);
      assert(rollback_ordinary_units()==0);
    } else if (!close_pending) {
      unsigned attempts=fault.rollback_attempts;
      for (unsigned i=0;i<5u;++i)
        edr_local_evidence_cache_poll_maintenance();
      assert(fault.rollback_attempts==attempts);
      s_test_monotonic_ns+=UINT64_C(61000000000);
      edr_local_evidence_cache_poll_maintenance();
      assert(fault.rollback_attempts==attempts+1u);
      assert(!edr_local_evidence_cache_test_sqlite_connection() && rollback_ordinary_units()==1u);
      rollback_fixture_observe("one_due_rollback_still_denied",writer,independent,&fault);
      for (unsigned i=0;i<5u;++i)
        edr_local_evidence_cache_poll_maintenance();
      assert(fault.rollback_attempts==attempts+1u);
      printf("{\"stage\":\"rollback_poll_cadence\",\"attempts_fast\":0,\"attempts_due_denied\":1}\n");
      if (rollover) {
        rollback_fixture_now+=INT64_C(61000000000);
        edr_local_evidence_cache_test_set_now_unix_ns(rollback_fixture_now);
      }
      fault.reject_rollback=0;
      s_test_monotonic_ns+=UINT64_C(61000000000);
      edr_local_evidence_cache_poll_maintenance();
      assert(fault.rollback_attempts==attempts+2u);
      assert(edr_local_evidence_cache_test_sqlite_connection()==writer && sqlite3_get_autocommit(writer));
      assert(!rollback_ordinary_units() && rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==0);
      rollback_fixture_observe("rollback_completed",writer,independent,&fault);
      printf("{\"stage\":\"rollback_poll_recovered\",\"attempts_due_allowed\":1}\n");
      rollback_fixture_query_broad(1);
      edr_local_evidence_cache_poll_maintenance();
      assert(!rollback_ordinary_units());
      edr_local_evidence_cache_record_behavior(r);
      rollback_fixture_observe("same_source_after_recovery",writer,independent,&fault);
    }
  }
  int durable_target=healthy || !close_pending;
  if (durable_target) {
    assert(rollback_ordinary_units()==1u);
    assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==1 && rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,owners)==3u);
    edr_local_evidence_cache_record_behavior(r);
    assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==1 && rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,owners)==3u);
    assert(rollback_ordinary_units()==1u);
    rollback_fixture_context(r,ROLLBACK_FIXTURE_QUOTA_SOURCE,1,52403u);
    edr_local_evidence_cache_record_behavior(r);
    assert(rollback_ordinary_units()==1u && rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_QUOTA_SOURCE,0)==0);
    rollback_fixture_observe("same_source_dedup_and_quota",writer,independent,&fault);
  }
  assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_OLD_SOURCE,0)==1 && rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_OLD_SOURCE,owners)==3u);
  sqlite3_int64 observed_floors[ROLLBACK_FIXTURE_OWNERS][2];
  rollback_fixture_owner_floors(independent,owners,observed_floors);
  assert(!memcmp(protection,observed_floors,sizeof(protection)));
  assert(sqlite3_close(independent)==SQLITE_OK);
  if (!opened_after_busy) {
    edr_local_evidence_cache_close();
    assert(!edr_local_evidence_cache_open(db,8,72));
  }
  assert(sqlite3_open_v2(db,&independent,SQLITE_OPEN_READONLY,NULL)==SQLITE_OK);
  rollback_fixture_native_results();
  assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,0)==durable_target);
  assert(rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_TARGET_SOURCE,owners)==(durable_target?3u:0u));
  assert(rollback_fixture_witness_count(independent,ROLLBACK_FIXTURE_OLD_SOURCE,0)==1 && rollback_fixture_exact_links(independent,ROLLBACK_FIXTURE_OLD_SOURCE,owners)==3u);
  rollback_fixture_owner_floors(independent,owners,observed_floors);
  assert(!memcmp(protection,observed_floors,sizeof(protection)));
  for (unsigned i=0;i<ROLLBACK_FIXTURE_OWNERS;++i)
    printf("{\"stage\":\"owner_frozen_floor\",\"id\":\"%s\",\"window\":%lld,\"alert\":%lld}\n",
      owners[i],(long long)observed_floors[i][0],(long long)observed_floors[i][1]);
  if (close_pending)
    rollback_fixture_query_broad(1);
  rollback_fixture_observe("terminal_reopen",edr_local_evidence_cache_test_sqlite_connection(),independent,&fault);
  assert(compact_scalar(independent,"SELECT COUNT(*) FROM pragma_foreign_key_check")==0);
  assert(sqlite3_close(independent)==SQLITE_OK);
  edr_local_evidence_cache_close();
  edr_local_evidence_cache_test_set_now_unix_ns(0);
  s_test_monotonic_ns=UINT64_C(1000000000);
  s_test_real_monotonic=prior_real_monotonic;
  test_unsetenv("EDR_EVIDENCE_CACHE_ORDINARY_CONTEXT_WRITE_BUDGET_PER_MIN");
  test_unsetenv("EDR_EVIDENCE_CONTEXT_WINDOW_S");
  test_unsetenv("EDR_STORAGE_MIN_FREE_MB");
  free(r);
}

#endif
