/* Owner-bound synthetic workload for native command execution and signed
 * receipt delivery. Transport modes accept only an isolated loopback receiver. */
#include "edr/command.h"
#include "edr/command_cancel.h"
#include "edr/command_executor.h"
#include "edr/ingest_http.h"
#include "edr/command_state.h"
#include "edr/command_result_json.h"
#include "edr/config.h"
#include "edr/egress_request_policy.h"
#include "edr/local_evidence_cache.h"
#include "edr/sha256.h"
#include "edr/time_util.h"
#include "edr/behavior_from_slot.h"
#include "edr/behavior_proto.h"
#include "../src/collector/security_registry_slot.h"
#include "../src/command/ordinary_history_grant.h"
#include "cJSON.h"
#include <sqlite3.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#define test_env(k, v) _putenv_s(k, v)
#else
#include <unistd.h>
#include <sys/stat.h>
#define test_env(k, v) setenv(k, v, 1)
#endif

static const char type[] = "alert_window_query_v2";
static char payload[640];
static uint64_t replay_deadline_ns;
static int registry_observation_mode;
static int network_port_mode;
static int file_write_mode;

static void start_replay_executor(void) {
  replay_deadline_ns = edr_monotonic_ns() + UINT64_C(20000000000);
  assert(edr_command_executor_start() == 0);
}

static void replay_pause(void) {
#ifdef _WIN32
  Sleep(5);
#else
  struct timespec delay = {0, 5000000L};
  nanosleep(&delay, NULL);
#endif
}

/* Hold the normal active-command identity across admission and policy changes.
 * Both manual and background replay must leave that durable inbox untouched. */
static void replay_held_command(const char *id, const EdrSoarCommandMeta *meta) {
  assert(edr_command_cancel_active(id) && !edr_command_cancel_requested(id));
  assert(edr_command_state_count_inbox() == 1 && edr_command_state_has_final(id, meta) == 0);
  assert(edr_command_replay_persisted_inbox_once() == 0);
  assert(edr_command_state_count_inbox() == 1 && edr_command_state_has_final(id, meta) == 0);
  edr_command_cancel_end(id);
  edr_command_executor_wake();
  for (;;) {
    int final = edr_command_state_has_final(id, meta);
    assert(final >= 0);
    if (final && edr_command_state_count_inbox() == 0 && !edr_command_cancel_active(id)) return;
    if (edr_monotonic_ns() >= replay_deadline_ns) {
      fprintf(stderr, "signed command did not reach its durable terminal: %s\n", id);
      assert(0);
    }
    replay_pause();
  }
}

static void make_request(int64_t anchor) {
  int n = snprintf(
      payload, sizeof(payload),
      "{\"tenant_id\":\"t\",\"endpoint_id\":\"ep\",\"alert_id\":\"a\",\"source_event_id\":\"e\",\"pid\":42,"
      "\"process_start_key\":\"18446744073709551615\",\"process_creation_filetime_100ns\":\"133700000000000001\","
      "\"source_time_ns\":\"%lld\",\"kind\":\"%s\",\"from_ns\":\"%lld\","
      "\"until_ns\":\"%lld\",\"limit\":50,\"max_bytes\":8192}",
      (long long)anchor, file_write_mode ? "file_write" : "network",
      (long long)(anchor - INT64_C(120000000000)), (long long)(anchor + INT64_C(120000000000)));
  assert(n > 0 && (size_t)n < sizeof(payload));
  if(network_port_mode) {
    cJSON *q=cJSON_Parse(payload); assert(q);
    assert(cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(q,"kind"),"network_port"));
    assert(cJSON_AddNumberToObject(q,"remote_port",51742));
    char *wire=cJSON_PrintUnformatted(q); assert(wire && strlen(wire)<sizeof(payload));
    strcpy(payload,wire); cJSON_free(wire); cJSON_Delete(q);
  }
  if(registry_observation_mode) {
    cJSON *q=cJSON_Parse(payload); assert(q);
    assert(cJSON_SetValuestring(cJSON_GetObjectItemCaseSensitive(q,"kind"),"registry"));
    char *wire=cJSON_PrintUnformatted(q); assert(wire && strlen(wire)<sizeof(payload));
    strcpy(payload,wire); cJSON_free(wire); cJSON_Delete(q);
  }
}

/* Match cachedInvestigationTaskID's JSON array and 24-byte SHA-256 prefix.
 * Keep the synthetic UUID stable while deriving its time and task from this run. */
static void fixture_investigation_ids(int64_t issued_ms, const char *tenant, const char *alert,
                                      char request_id[80], char task_id[53]) {
  char seed[256], digest[65];
  int n = snprintf(request_id, 80, "lcq1.%lld.69c92518-3a30-4201-a51a-081303e114bd", (long long)issued_ms);
  assert(n > 0 && n < 80);
  n = snprintf(seed, sizeof(seed), "[\"edr.local-cache-investigation.v1\",\"%s\",\"%s\",\"synthetic-analyst\",\"%s\"]",
               tenant, alert, request_id);
  assert(n > 0 && (size_t)n < sizeof(seed) && edr_sha256_hex((const uint8_t *)seed, (size_t)n, digest) == 0);
  assert(snprintf(task_id, 53, "lcq-%.48s", digest) == 52);
}

static void make_investigation_ids(int64_t issued_ms, char request_id[80], char task_id[53]) {
  fixture_investigation_ids(issued_ms, "t", "a", request_id, task_id);
}

/* Materialize the owner, its actual edge and a recycled PID through the same
 * record writer as the Agent. The independent SQL witness joins the original
 * fact to that owner before reading any result. */
static void record_evidence(int64_t anchor, char fact_id[65]) {
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  edr_behavior_record_init(r);
  strcpy(r->endpoint_id, "ep");
  strcpy(r->tenant_id, "t");
  strcpy(r->event_id, "e");
  r->pid = 42;
  r->priority = 1;
  r->process_start_key = UINT64_MAX;
  r->process_creation_filetime_100ns = UINT64_C(133700000000000001);
  r->event_time_ns = anchor;
  r->type = EDR_EVENT_FILE_WRITE;
  r->file_actor_generation_validated = 1;
  strcpy(r->file_path, "C:/synthetic/window-source.exe");
  strcpy(r->detection_context, "{\"severity\":\"P1\"}");
  if(registry_observation_mode) {
    EdrBehaviorRecord *pre=malloc(sizeof(*pre)); assert(pre); *pre=*r;
    pre->type=EDR_EVENT_REG_SET_VALUE; pre->priority=0; pre->detection_context[0]=0;
    strcpy(pre->event_id,"registry-pre-default"); pre->event_time_ns=anchor-1;
    strcpy(pre->reg_key_path,"HKCU\\SyntheticDefault"); strcpy(pre->reg_op,"set_value");
    pre->registry_name_observation=EDR_REG_NAME_DEFAULT;
    edr_local_evidence_cache_record_behavior(pre); free(pre);
  }
  if (file_write_mode) {
    EdrBehaviorRecord *early = malloc(sizeof(*early));
    assert(early);
    *early = *r;
    early->detection_context[0] = 0;
    early->priority = 0;
    early->event_time_ns = anchor + 1;
    strcpy(early->event_id, "file-before-activation");
    strcpy(early->file_path, "C:/synthetic/missing-file.bin");
    assert(!edr_local_evidence_cache_is_candidate(early));
    edr_local_evidence_cache_record_behavior(early);
    free(early);
  }
  assert(edr_local_evidence_cache_is_candidate(r));
  edr_local_evidence_cache_record_behavior(r);
  r->type = EDR_EVENT_NET_CONNECT;
  r->file_path[0] = r->detection_context[0] = 0;
  strcpy(r->net_dst, "192.0.2.74");
  strcpy(r->event_id, "synthetic-related");
  r->net_dport = 51742;
  r->event_time_ns = anchor + 1;
  assert(!edr_local_evidence_cache_is_candidate(r));
  edr_local_evidence_cache_record_behavior(r);
  r->process_creation_filetime_100ns++;
  r->event_time_ns++;
  r->net_dport = 51744;
  strcpy(r->event_id, "synthetic-recycled");
  edr_local_evidence_cache_record_behavior(r);
  if (file_write_mode) {
    --r->process_creation_filetime_100ns;
    r->type = EDR_EVENT_FILE_WRITE;
    r->net_dport = 0;
    r->net_dst[0] = 0;
    r->priority = 0;
    r->event_time_ns = anchor + 3;
    strcpy(r->file_path, "C:/synthetic/retained-file.bin");
    strcpy(r->event_id, "file-after-activation");
    assert(!edr_local_evidence_cache_is_candidate(r));
    edr_local_evidence_cache_record_behavior(r);
  }
  if(registry_observation_mode) {
    r->process_creation_filetime_100ns--; r->type=EDR_EVENT_REG_SET_VALUE;
    r->net_dport=0; r->net_dst[0]=0; r->priority=0;
    strcpy(r->reg_key_path,"HKCU\\SyntheticDefault"); strcpy(r->reg_op,"set_value");
    strcpy(r->event_id,"registry-post-default"); r->event_time_ns=anchor+3;
    r->registry_name_observation=EDR_REG_NAME_DEFAULT;
    edr_local_evidence_cache_record_behavior(r);
    strcpy(r->event_id,"registry-post-unknown"); r->event_time_ns=anchor+4;
    r->registry_name_observation=EDR_REG_NAME_UNKNOWN;
    edr_local_evidence_cache_record_behavior(r);
    edr_local_evidence_cache_close();
    assert(!edr_local_evidence_cache_open_with_policy("synthetic-cache.db",16,1,4));
  }
  free(r);

  sqlite3 *db = NULL;
  sqlite3_stmt *st = NULL;
  assert(sqlite3_open_v2("synthetic-cache.db", &db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
  const char *sql =
      "SELECT f.fact_id FROM context_facts f JOIN context_reference_projection r ON r.fact_id=f.fact_id "
      "JOIN artifacts a ON a.candidate_id=r.candidate_id AND a.artifact_type='p0_context_bundle' "
      "WHERE a.tenant_id='t' AND a.endpoint_id='ep' AND json_extract(a.manifest_json,'$.source_event_id')='e' "
      "AND json_extract(f.manifest_template_json,'$.source_event_id')=?1";
  assert(sqlite3_prepare_v2(db, sql, -1, &st, NULL) == SQLITE_OK);
  assert(sqlite3_bind_text(st, 1, file_write_mode ? "file-after-activation" : "synthetic-related", -1, SQLITE_STATIC)
         == SQLITE_OK && sqlite3_step(st) == SQLITE_ROW);
  assert(sqlite3_column_bytes(st, 0) == 64);
  memcpy(fact_id, sqlite3_column_text(st, 0), 64);
  fact_id[64] = 0;
  assert(sqlite3_step(st) == SQLITE_DONE);
  sqlite3_finalize(st);
  sqlite3_close(db);
}

static void install_test_public_key(EVP_PKEY *key) {
  BIO *pub = BIO_new(BIO_s_mem());
  char pem[256];
  assert(pub && PEM_write_bio_PUBKEY(pub, key) == 1);
  int n = BIO_read(pub, pem, sizeof(pem) - 1);
  assert(n > 0 && (size_t)n < sizeof(pem));
  pem[n] = 0;
  assert(test_env("EDR_COMMAND_SIGNING_PUBLIC_KEY", pem) == 0);
  BIO_free(pub);
}

static EVP_PKEY *test_signer(void) {
  EVP_PKEY_CTX *generator = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, NULL);
  EVP_PKEY *key = NULL;
  assert(generator && EVP_PKEY_keygen_init(generator) == 1 && EVP_PKEY_keygen(generator, &key) == 1);
  EVP_PKEY_CTX_free(generator);
  install_test_public_key(key);
  return key;
}

static void sign_named_command(EVP_PKEY *key, const char *id, const char *type, const char *payload, EdrSoarCommandMeta *m) {
  char hash[65], wire[512];
  unsigned char signature[64], encoded[89];
  size_t size = sizeof(signature);
  assert(edr_sha256_hex((const uint8_t *)payload, strlen(payload), hash) == 0);
  int n = snprintf(wire, sizeof(wire), "%s\n%s\n%s\n%lld\n%u\n%s", id, type, id, (long long)m->issued_at_unix_ms,
                   m->deadline_ms, hash);
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  assert(n > 0 && (size_t)n < sizeof(wire) && ctx);
  assert(EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1);
  assert(EVP_DigestSign(ctx, signature, &size, (const unsigned char *)wire, (size_t)n) == 1 && size == 64);
  EVP_MD_CTX_free(ctx);
  assert(EVP_EncodeBlock(encoded, signature, (int)size) == 88);
  for (char *c = (char *)encoded; *c; ++c) {
    if (*c == '+')
      *c = '-';
    else if (*c == '/')
      *c = '_';
    else if (*c == '=') {
      *c = 0;
      break;
    }
  }
  snprintf(m->idempotency_key, sizeof(m->idempotency_key), "%s|sigv2|ed25519|test|%s", id, encoded);
  snprintf(m->soar_correlation_id, sizeof(m->soar_correlation_id), "%s", id);
}

static void sign_command(EVP_PKEY *key, const char *id, EdrSoarCommandMeta *m) {
 sign_named_command(key,id,type,payload,m);
}

/* The loopback receiver disappears once (old server), then returns a swapped
 * ACK. Recovery reopens the durable terminal before the exact ACK arrives. */
static void private_transport(const char *base, EdrCommandStateRecord *r, EdrSoarCommandMeta *meta) {
  edr_ingest_http_configure(base,"t","test","synthetic-token","ep","test","ca.pem","client.pem",
                            "client.key","pem",NULL,NULL,"direct",NULL,NULL);
  char command[sizeof(r->command_type)];
  strcpy(command, r->command_type);
  meta->result_finished_unix_ms = r->result_finished_unix_ms;
  if (!strcmp(command, EDR_ORDINARY_HISTORY_COMMAND)) {
    assert(edr_ingest_http_post_command_result_typed(r->command_id, command, meta, 1, 0, r->detail)
           != EDR_INGEST_COMMAND_RESULT_OK);
  }
  EdrRequestSigningConfig signing = {1, "synthetic-key", "c3ludGhldGlj"};
  edr_ingest_http_configure_request_signing(&signing);
  const int64_t first_finish = r->result_finished_unix_ms;
  for (int i = 0; i < 3; ++i) {
    int rc = edr_ingest_http_post_command_result_typed(r->command_id,command,meta,1,0,r->detail);
    const char *denied = getenv("EDR_TEST_HISTORY_DENIAL_STATUS");
    if (i == 0 && !strcmp(command, EDR_ORDINARY_HISTORY_COMMAND) && denied && *denied) {
      int retryable = 1;
      char error[256];
      assert(!strcmp(denied, "401") || !strcmp(denied, "403"));
      edr_ingest_http_get_last_command_result_delivery_error(error, sizeof(error), &retryable);
      assert(rc == EDR_INGEST_COMMAND_RESULT_REJECTED && !retryable &&
             !strncmp(error, "HTTP ", 5) && !strncmp(error + 5, denied, 3));
      return;
    }
    if (i == 2) {
      assert(rc == EDR_INGEST_COMMAND_RESULT_OK && edr_command_state_mark_reported(r) == 0);
    } else {
      assert(rc == EDR_INGEST_COMMAND_RESULT_RETRYABLE_FAILURE);
      assert(edr_command_state_mark_report_retry(r,"synthetic receiver unavailable",first_finish) == 0);
      char id[sizeof(r->command_id)];
      strcpy(id,r->command_id);
      assert(edr_command_state_begin(id,command,meta,NULL,r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
      assert(r->report_pending && r->result_finished_unix_ms == first_finish);
    }
  }
}

static cJSON *fixture_object(const char *path, char *wire, size_t capacity) {
  FILE *f = fopen(path, "rb");
  assert(f);
  size_t length = fread(wire, 1, capacity, f);
  assert(!ferror(f) && feof(f) && length > 0 && length < capacity);
  assert(fclose(f) == 0);
  wire[length] = 0;
  cJSON *o = edr_egress_parse_purpose_object(wire, length);
  assert(o);
  return o;
}

static const char *fixture_string(const cJSON *object, const char *key) {
  const char *s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object,key));
  assert(s && *s);
  return s;
}

/* Verify the exact bytes that Go signed. Re-encoding the payload would
 * discard its original wire representation. The caller holds the ID until
 * its synthetic input is ready, then uses the normal inbox replay. */
static const char *admit_go_fixture(const cJSON *job, const cJSON *request, const char *raw_payload,
                                    const char *command, EdrSoarCommandMeta *m) {
  const cJSON *env = cJSON_GetObjectItemCaseSensitive(job,"envelope");
  assert(cJSON_Compare(request,cJSON_GetObjectItemCaseSensitive(env,"payload"),1));
  const char *pub = fixture_string(job,"public_key_hex");
  unsigned char raw[32];
  assert(strlen(pub)==64 && strspn(pub,"0123456789abcdef")==64);
  for (size_t i = 0; i < sizeof(raw); i++) {
    unsigned pair;
    assert(sscanf(pub + i*2,"%2x",&pair) == 1);
    raw[i] = (unsigned char)pair;
  }
  EVP_PKEY *key = EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,NULL,raw,sizeof(raw));
  assert(key);
  install_test_public_key(key);
  EVP_PKEY_free(key);
  const char *id = fixture_string(env,"command_id"), *correlation = fixture_string(env,"soar_correlation_id");
  const char *idem = fixture_string(env,"idempotency_key");
  assert(!strcmp(fixture_string(env,"command_type"),command) && !strcmp(id,correlation));
  assert(strlen(correlation)<sizeof(m->soar_correlation_id) && strlen(idem)<sizeof(m->idempotency_key));
  strcpy(m->soar_correlation_id,correlation);
  strcpy(m->idempotency_key,idem);
  double issued = cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(env,"issued_at_unix_ms"));
  assert(issued > 0 && issued < 9007199254740992.0 && issued == (double)(int64_t)issued);
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(env,"deadline_ms")) == 60000);
  m->issued_at_unix_ms = (int64_t)issued;
  m->deadline_ms = 60000;
  start_replay_executor();
  assert(edr_command_cancel_begin(id));
  assert(edr_command_receive_envelope(id,command,(const uint8_t *)raw_payload,strlen(raw_payload),m)==1);
  return id;
}

static EdrCommandStateRecord *go_fixture_result(const char *id, const char *command, EdrSoarCommandMeta *m) {
  replay_held_command(id, m);
  EdrCommandStateRecord *r=calloc(1,sizeof(*r));
  assert(r && edr_command_state_begin(id,command,m,NULL,r)==EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(r->execution_status==1 && !r->exit_code && r->report_pending && !r->report_policy_held);
  return r;
}

static void configure_go_transport(const char *transport_path, const EdrConfig *cfg) {
  char options[4096], user[128];
  cJSON *transport = fixture_object(transport_path,options,sizeof(options));
  const char *url = fixture_string(transport,"base_url");
  unsigned port;
  int consumed = 0;
  assert(sscanf(url,"https://127.0.0.1:%u/api/v1%n",&port,&consumed)==1 &&
         consumed > 0 && (size_t)consumed==strlen(url) && port>0 && port<=65535);
  int n = snprintf(user, sizeof(user), "agent:%s", cfg->agent.endpoint_id);
  assert(n > 0 && (size_t)n < sizeof(user));
  /* A developer's relay settings must never redirect a loopback test. */
  assert(!test_env("EDR_RELAY_URL", "") && !test_env("EDR_PROXY_MODE", "direct") && !test_env("EDR_PROXY_URL", ""));
  edr_ingest_http_configure(url,cfg->agent.tenant_id,user,fixture_string(transport,"bearer"),cfg->agent.endpoint_id,"test",
      fixture_string(transport,"ca_file"),fixture_string(transport,"cert_file"),fixture_string(transport,"key_file"),
      "pem",NULL,NULL,"direct",NULL,NULL);
  edr_ingest_http_configure_control_transport_options(0,0,1);
  EdrRequestSigningConfig signing={0};
  signing.enabled=1;
  const char *kid=fixture_string(transport,"key_id"), *secret=fixture_string(transport,"secret");
  assert(strlen(kid)<sizeof(signing.key_id) && strlen(secret)<sizeof(signing.secret));
  strcpy(signing.key_id,kid);
  strcpy(signing.secret,secret);
  edr_ingest_http_configure_request_signing(&signing);
  cJSON_Delete(transport);
}

static void post_go_fixture(const EdrCommandStateRecord *r, EdrSoarCommandMeta *m) {
  m->result_finished_unix_ms = r->result_finished_unix_ms;
  assert(edr_ingest_http_post_command_result_typed(r->command_id, r->command_type, m,
      r->execution_status, r->exit_code, r->detail) == EDR_INGEST_COMMAND_RESULT_OK);
  assert(edr_command_state_mark_reported(r) == 0);
}

static void ordered_go_receipt(const char *envelope_path, const char *transport_path) {
  char wire[16384], raw_payload[4097];
  cJSON *job = fixture_object(envelope_path,wire,sizeof(wire));
  cJSON *request = fixture_object("payload.json",raw_payload,sizeof(raw_payload));
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id,"t");
  strcpy(cfg.agent.endpoint_id,"ep");
  cfg.command.allow_rtq_readonly=1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR","command-state")==0);
  configure_go_transport(transport_path, &cfg);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db",16,1,4)==0);
  char fact_id[65];
  record_evidence(strtoll(fixture_string(request,"source_time_ns"),NULL,10),fact_id);
  EdrSoarCommandMeta m={0};
  const char *id = admit_go_fixture(job, request, raw_payload, type, &m);
  EdrCommandStateRecord *r = go_fixture_result(id, type, &m);
  assert(strstr(r->detail,fact_id) && !strstr(r->detail,"51744"));
  post_go_fixture(r, &m);
  assert(edr_command_executor_shutdown_timeout(1000));
  free(r);
  edr_local_evidence_cache_close();
  edr_command_bind_config(NULL);
  cJSON_Delete(request);
  cJSON_Delete(job);
}

#include "alert_window_registry_transition_cases.h"
#include "alert_window_registry_audit_cases.h"
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
#include "registry_content_pilot_cases.h"
#endif

static void signed_window_gap_detail(void) {
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR", "gap-detail-command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
  int64_t stamp = transition_stamp();
  char fact[65];
  record_evidence(stamp, fact);
  edr_local_evidence_cache_close();
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  const char *states[] = {"expired", "interrupted"};
  const char *stored[] = {"restart_after_window", "activation_gap+window_capacity_replaced"};
  const char *expected[] = {"restart_after_window", "window_capacity_replaced"};
  for (unsigned i = 0; i < 2; ++i) {
    sqlite3 *db = NULL;
    sqlite3_stmt *stmt = NULL;
    assert(sqlite3_open_v2("synthetic-cache.db", &db, SQLITE_OPEN_READWRITE, NULL) == SQLITE_OK);
    assert(sqlite3_prepare_v2(db, "UPDATE p0_candidates SET context_window_state=?1, "
        "context_window_gap_reason=?2 WHERE event_time_ns=?3 AND pid=42;", -1, &stmt, NULL) == SQLITE_OK);
    assert(sqlite3_bind_text(stmt, 1, states[i], -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_text(stmt, 2, stored[i], -1, SQLITE_STATIC) == SQLITE_OK &&
           sqlite3_bind_int64(stmt, 3, stamp) == SQLITE_OK && sqlite3_step(stmt) == SQLITE_DONE &&
           sqlite3_changes(db) == 1);
    assert(sqlite3_finalize(stmt) == SQLITE_OK && sqlite3_close(db) == SQLITE_OK);
    assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
    make_request(stamp);
    cJSON *legacy = transition_signed(key, i ? "gap-capacity-legacy" : "gap-restart-legacy", 1);
    assert(!cJSON_GetObjectItemCaseSensitive(legacy, "window_gap_detail"));
    assert(!strcmp(fixture_string(legacy, "gap_reason"), "window_interrupted"));
    size_t len = strlen(payload);
    assert(len && payload[len - 1u] == '}' && len + sizeof(",\"include_gap_detail\":true}") <= sizeof(payload));
    strcpy(payload + len - 1u, ",\"include_gap_detail\":true}");
    cJSON *rich = transition_signed(key, i ? "gap-capacity-detailed" : "gap-restart-detailed", 1);
    assert(!strcmp(fixture_string(rich, "window_gap_detail"), expected[i]));
    assert(cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(cJSON_GetObjectItemCaseSensitive(rich, "scope"), "include_gap_detail")));
    assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(rich, "rows")) > 0);
    cJSON_DeleteItemFromObjectCaseSensitive(rich, "window_gap_detail");
    cJSON_DeleteItemFromObjectCaseSensitive(cJSON_GetObjectItemCaseSensitive(rich, "scope"), "include_gap_detail");
    assert(cJSON_Compare(legacy, rich, 1));
    cJSON_Delete(legacy);
    cJSON_Delete(rich);
    edr_local_evidence_cache_close();
  }
  assert(edr_command_executor_shutdown_timeout(1000));
  EVP_PKEY_free(key);
  edr_command_bind_config(NULL);
}

#include "ordinary_history_window_cases.h"
#include "ordinary_history_v2_cases.h"
#include "ordinary_history_edges_cases.h"
#include "ordinary_history_dns_cases.h"
#include "ordinary_history_admission_cases.h"
#include "history_write_cases.h"
#ifdef EDR_HAVE_SQLCIPHER
#include "ordinary_history_dual_cases.h"
#endif
#ifdef EDR_TEST_HISTORY_SEGMENTS
#include "ordinary_history_scope_manifest.h"
#include "ordinary_history_script_delivery.h"
#endif
#include "ordinary_history_replay_cases.h"

#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
#include "alert_window_overlap_cases.h"
#endif
#ifdef EDR_TEST_HISTORY_SEGMENTS
#include "ordinary_history_pair_cases.h"
#endif

int main(int argc, char **argv) {
  if (argc == 5 && (!strcmp(argv[1], "--history-vfs") || !strcmp(argv[1], "--history-vfs-read"))) {
    history_write_case(argv[2], argv[3], strtoll(argv[4], NULL, 10), !strcmp(argv[1], "--history-vfs-read"));
    return 0;
  }
#ifdef EDR_HAVE_SQLCIPHER
  if (argc == 4 && !strcmp(argv[1], "--history-dual")) {
    history_dual_case(argv[2], strtoll(argv[3], NULL, 10));
    return 0;
  }
#endif
  if (argc == 3 && !strcmp(argv[1], "--history-admission")) {
    admission_trial(argv[2]);
    return 0;
  }
#ifdef EDR_TEST_HISTORY_SEGMENTS
  if (argc == 2 && !strcmp(argv[1], "--history-v2-signed-scripts")) {
    history_v2_signed_input(history_script_seed, 0);
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--history-v2-script-pages")) {
    history_script_pages();
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "--history-trial-pair")) {
    history_trial_pair(argv[2], strtoll(argv[3], NULL, 10));
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "--history-trial-hold")) {
    history_trial_hold(argv[2], strtoll(argv[3], NULL, 10));
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "--history-trial-scope")) {
    history_trial_scope(argv[2], strtoll(argv[3], NULL, 10));
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "--history-trial-ingress")) {
    history_trial_ingress(atoi(argv[2]), strtoll(argv[3], NULL, 10));
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--history-trial-replay")) {
    history_trial_replay_boundaries();
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--history-trial-edges")) {
    history_trial_edges();
    return 0;
  }
  if (argc == 2 && (!strcmp(argv[1], "--history-trial-metadata") || !strcmp(argv[1], "--history-trial-format"))) {
    history_trial_metadata(!strcmp(argv[1], "--history-trial-format"));
    return 0;
  }
  if (argc == 2 && (!strcmp(argv[1], "--history-segment-pages") || !strcmp(argv[1], "--history-compact-pages") ||
                    !strcmp(argv[1], "--history-direct-pages") || !strcmp(argv[1], "--history-direct-corrupt") ||
                    !strcmp(argv[1], "--history-segment-corrupt"))) {
    history_segment_pages(strstr(argv[1], "-direct-") ? 2 : !strcmp(argv[1], "--history-compact-pages"),
                          strstr(argv[1], "-corrupt") != NULL);
    return 0;
  }
#endif
  if ((argc == 3 || argc == 4) && !strcmp(argv[1], "--history-v2-native-script")) {
    if (argc == 4) assert(strlen(argv[3]) == 13 && strspn(argv[3], "0123456789") == 13);
    history_native_script(argv[2], argc == 4 ? strtoll(argv[3], NULL, 10) : 0, 0);
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1], "--history-v2-native-script-at")) {
    assert(strlen(argv[3]) == 19 && strspn(argv[3], "0123456789") == 19);
    int64_t source_ns = strtoll(argv[3], NULL, 10);
    assert(source_ns > 0 && source_ns < INT64_MAX);
    history_native_script(argv[2], 0, source_ns);
    return 0;
  }
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING
  if (argc == 2 && !strcmp(argv[1], "--overlap")) {
    overlap_test();
    return 0;
  }
#endif
  if (argc == 2 && !strcmp(argv[1], "--history-v2-process-post")) {
    EdrConfig cfg = {0};
    strcpy(cfg.agent.tenant_id, "t");
    strcpy(cfg.agent.endpoint_id, "ep");
    history_v2_configure(&cfg);
    EVP_PKEY *key = test_signer();
    EdrBehaviorRecord *r = calloc(1, sizeof(*r));
    EdrCommandStateRecord *record = calloc(1, sizeof(*record));
    assert(r && record && !history_v2_exists("signed-post.db"));
    start_replay_executor();
    history_post_signed(key, r, record, &cfg);
    assert(edr_command_executor_shutdown_timeout(1000));
    edr_local_evidence_cache_close();
    edr_command_bind_config(NULL);
    EVP_PKEY_free(key);
    free(record);
    free(r);
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--history-v2-windows")) {
    history_v2_windows();
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--history-v2-edges")) {
    history_v2_edges();
    return 0;
  }
  if (argc == 2 && (!strcmp(argv[1], "--history-v2-signed-input") ||
                    !strcmp(argv[1], "--history-v2-signed-delivery"))) {
    history_v2_signed_input(history_v2_seed, !strcmp(argv[1], "--history-v2-signed-delivery"));
    return 0;
  }
  if ((argc == 2 && (!strcmp(argv[1], "--history-v2") || !strcmp(argv[1], "--history-v2-receipts"))) ||
      (argc == 3 && !strcmp(argv[1], "--private-history-transport"))) {
    test_ordinary_v2(argc == 3 ? argv[2] : NULL, !strcmp(argv[1], "--history-v2-receipts"));
    return 0;
  }
  if (argc == 2 && (!strcmp(argv[1], "--history-window") || !strcmp(argv[1], "--history-page-trial"))) {
    test_ordinary_history_window(!strcmp(argv[1], "--history-page-trial"));
    return 0;
  }
  if (argc == 2 && !strcmp(argv[1], "--gap-detail")) {
    signed_window_gap_detail();
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "--registry-audit-observations")) {
    registry_audit_observation_replay(argv[2]);
    return 0;
  }
#if defined(EDR_REGISTRY_CONTENT_HOST_TEST_ONLY) && defined(EDR_ENABLE_FILE_WRITE_HISTORY_PILOT)
  if (argc == 3 && !strcmp(argv[1], "--registry-content-pilot-headroom")) {
    registry_content_pilot_headroom(argv[2]);
    return 0;
  }
#endif
#ifdef EDR_ENABLE_REGISTRY_CONTENT_PILOT
  if (argc == 2 && !strcmp(argv[1], "--registry-content-pilot-actor")) {
    registry_content_pilot_actor_replay();
    return 0;
  }
  if (argc == 3 && !strcmp(argv[1], "--registry-content-pilot")) {
    registry_content_pilot_replay(argv[2]);
    return 0;
  }
#endif
  if (argc == 3 && !strcmp(argv[1], "--registry-transition")) {
    registry_transition_replay(argv[2]);
    return 0;
  }
  if (argc == 4 && !strcmp(argv[1],"--ordered-go")) {
    ordered_go_receipt(argv[2],argv[3]);
    return 0;
  }
  assert(argc == 1 || argc == 2 || (argc == 3 && !strcmp(argv[1],"--private-transport")));
  registry_observation_mode=getenv("EDR_TEST_SIGNED_REGISTRY_OBSERVATION")!=NULL;
  network_port_mode=getenv("EDR_TEST_SIGNED_NETWORK_PORT")!=NULL;
  file_write_mode = getenv("EDR_TEST_SIGNED_FILE_WRITE") != NULL;
  assert(network_port_mode + registry_observation_mode + file_write_mode <= 1);
  const char *id = "lcq-synthetic-window-signed";
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(test_env("EDR_COMMAND_STATE_DIR", "command-state") == 0);
  assert(test_env("EDR_SOAR_REPORT_ALWAYS", "1") == 0);
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  assert(edr_local_evidence_cache_open_with_policy("synthetic-cache.db", 16, 1, 4) == 0);
  struct timespec now;
  assert(timespec_get(&now, TIME_UTC) == TIME_UTC);
  int64_t anchor = (int64_t)now.tv_sec * INT64_C(1000000000) + now.tv_nsec;
  make_request(anchor);
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = anchor / INT64_C(1000000);
  meta.deadline_ms = 60000;
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  sign_command(key, id, &meta);
  if(network_port_mode) {
    char altered[sizeof(payload)]; strcpy(altered,payload);
    char *port=strstr(altered,"51742"); assert(port);port[4]='3';
    assert(edr_command_receive_envelope(id,type,(const uint8_t*)altered,strlen(altered),&meta)==0);
    assert(edr_command_state_count_inbox()==0);
  }
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)"{}", 2, &meta) == 0);
  assert(edr_command_state_has_final(id, &meta) == 0 && edr_command_state_count_inbox() == 0);
  assert(edr_command_cancel_begin(id));
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  replay_held_command(id, &meta);
  assert(edr_command_state_count_inbox() == 0);
  EdrCommandStateRecord *r = calloc(1, sizeof(*r));
  assert(r && edr_command_state_begin(id, type, &meta, NULL, r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(r->execution_status == 1 && !r->exit_code && r->report_pending && !r->report_policy_held);
  cJSON *receipt = cJSON_Parse(r->detail);
  assert(receipt &&
         !strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(receipt, "coverage")), "owner_unavailable"));
  assert(cJSON_GetArraySize(cJSON_GetObjectItemCaseSensitive(receipt, "rows")) == 0);
  char *http = edr_command_result_http_json("ep", "test", id, type, 1, 0, r->detail, r->result_finished_unix_ms,
                                            r->soar_correlation_id, "", "");
  char why[128];
  assert(http && edr_egress_request_validate_for_scope("POST", EDR_ALERT_WINDOW_RESULT_SUFFIX, "application/json",
                                                       http, strlen(http), "t", "ep", why, sizeof(why)) == 0);
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 0);
  assert(edr_command_state_count_inbox() == 0);

  /* Listener admission uses the real receive/dispatch owner. No valid request
   * is executed here: unsigned, tampered and internal inputs never enter inbox. */
  assert(test_env("EDR_COMMAND_ALLOW_UNSIGNED", "1") == 0);
  assert(test_env("EDR_COMMAND_ALLOW_UNSIGNED_DANGEROUS", "1") == 0);
  const char *listener_types[]={"get_listener_summary_v1","GET_LISTENER_SUMMARY_V1"};
  const char *listener_payload="{\"schema_version\":1,\"scope\":\"listeners_minimal\"}";
  for(unsigned i=0;i<2;i++) {
    char lid[64];snprintf(lid,sizeof(lid),"listener-negative-%u",i);
    EdrSoarCommandMeta lm={0};lm.issued_at_unix_ms=anchor/INT64_C(1000000);lm.deadline_ms=60000;
    assert(edr_command_receive_envelope(lid,listener_types[i],(const uint8_t*)listener_payload,strlen(listener_payload),&lm)==0);
    /* The existing signed alert request cannot authorize a different command. */
    lm=meta;lm.issued_at_unix_ms=anchor/INT64_C(1000000);
    assert(edr_command_receive_envelope(lid,listener_types[i],(const uint8_t*)listener_payload,strlen(listener_payload),&lm)==0);
    edr_command_on_internal_envelope(lid,listener_types[i],(const uint8_t*)listener_payload,strlen(listener_payload),NULL);
    assert(edr_command_state_count_inbox()==0 && !edr_command_state_has_final(lid,NULL));
  }
  edr_command_result_json_free(http);
  cJSON_Delete(receipt);
  char fact_id[65];
  record_evidence(anchor, fact_id);
  char request_id[80], task_id[53];
  make_investigation_ids(meta.issued_at_unix_ms, request_id, task_id);
  long long key_time_ms = 0;
  assert(sscanf(request_id, "lcq1.%lld.", &key_time_ms) == 1 && key_time_ms == meta.issued_at_unix_ms);
  id = task_id;
  sign_command(key, id, &meta);
  assert(edr_command_cancel_begin(id));
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  replay_held_command(id, &meta);
  assert(edr_command_state_begin(id, type, &meta, NULL, r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(r->execution_status == 1 && r->exit_code == 0 && r->report_pending && !r->report_policy_held);
  receipt = cJSON_Parse(r->detail);
  assert(receipt);
  const cJSON *rows=cJSON_GetObjectItemCaseSensitive(receipt,"rows");
  if(registry_observation_mode) {
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(receipt,"coverage")),"retained_window"));
    char *gaps=cJSON_PrintUnformatted(cJSON_GetObjectItemCaseSensitive(receipt,"gap_reasons"));
    assert(gaps && strstr(gaps,"registry_fields_missing")); cJSON_free(gaps);
    assert(cJSON_GetArraySize(rows)==2);
    for(int i=0;i<2;i++) {
      const cJSON *row=cJSON_GetArrayItem(rows,i);
      const cJSON *value=cJSON_GetObjectItemCaseSensitive(row,"registry_value");
      assert(cJSON_IsString(value) && !value->valuestring[0]);
      assert(!cJSON_GetObjectItemCaseSensitive(row,"default_observed"));
      assert(cJSON_GetArraySize(row)==9);
    }
  } else if (file_write_mode) {
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(receipt, "coverage")), "retained_window"));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(receipt, "gap_reason")), "activation_gap"));
    assert(cJSON_GetArraySize(rows) == 1);
    const cJSON *row = cJSON_GetArrayItem(rows, 0);
    assert(!strcmp(fixture_string(row, "fact_id"), fact_id));
    assert(!strcmp(fixture_string(row, "file_path"), "C:/synthetic/retained-file.bin"));
    assert(!strcmp(fixture_string(row, "file_path_quality"), "unconfirmed"));
  } else {
  assert(receipt &&
         !strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(receipt, "coverage")), "retained_window"));
  assert(cJSON_GetArraySize(rows) == 1);
  const cJSON *row = cJSON_GetArrayItem(rows, 0);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "fact_id")), fact_id));
  assert(cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(row, "remote_port")) == 51742);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(row, "remote_ip")), "192.0.2.74"));
  }
  assert(!strcmp(r->soar_correlation_id, id));
  http = edr_command_result_http_json("ep", "test", id, type, 1, 0, r->detail, r->result_finished_unix_ms,
                                      r->soar_correlation_id, "", "");
  assert(http && edr_egress_request_validate_for_scope("POST", EDR_ALERT_WINDOW_RESULT_SUFFIX, "application/json",
                                                       http, strlen(http), "t", "ep", why, sizeof(why)) == 0);
  assert(edr_egress_request_validate_for_scope("POST", "ingest/report-command-result", "application/json",
                                              http, strlen(http), "t", "ep", why, sizeof(why)) != 0);
  printf("{\"request_id\":\"%s\",\"actor\":\"synthetic-analyst\",\"issued_at_unix_ms\":%lld,\"deadline_ms\":%u,"
         "\"request\":%s,\"http\":%s}\n", request_id, (long long)meta.issued_at_unix_ms, meta.deadline_ms, payload, http);
  if (argc == 2) {
    /* Opt-in cross-language fixture. Export only the ephemeral public key. */
    uint8_t public_key[32];
    size_t key_size = sizeof(public_key);
    assert(EVP_PKEY_get_raw_public_key(key, public_key, &key_size) == 1 && key_size == sizeof(public_key));
    FILE *fixture = fopen(argv[1], "wbx");
    assert(fixture && fprintf(fixture, "{\"public_key_hex\":\"") > 0);
    for (size_t i = 0; i < key_size; ++i) assert(fprintf(fixture, "%02x", (unsigned)public_key[i]) == 2);
    assert(fprintf(fixture, "\",\"request_id\":\"%s\",\"actor\":\"synthetic-analyst\",\"envelope\":{"
        "\"command_id\":\"%s\",\"command_type\":\"%s\",\"issued_at_unix_ms\":%lld,\"deadline_ms\":%u,"
        "\"idempotency_key\":\"%s\",\"soar_correlation_id\":\"%s\",\"payload\":%s},\"http\":%s}\n",
        request_id, id, type, (long long)meta.issued_at_unix_ms, meta.deadline_ms,
        meta.idempotency_key, meta.soar_correlation_id, payload, http) > 0);
    assert(fclose(fixture) == 0);
  }

  if (argc == 3) private_transport(argv[2],r,&meta);

  id = "lcq-synthetic-rebound";
  sign_command(key, id, &meta);
  assert(edr_command_cancel_begin(id));
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  strcpy(cfg.agent.tenant_id, "other");
  edr_command_bind_config(&cfg);
  replay_held_command(id, &meta);
  assert(edr_command_state_begin(id, type, &meta, NULL, r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(r->execution_status != 1 && !strstr(r->detail, "edr.alert-window.v1"));
  strcpy(cfg.agent.tenant_id, "t");
  edr_command_bind_config(&cfg);

  id = "lcq-synthetic-window-disabled";
  sign_command(key, id, &meta);
  assert(edr_command_cancel_begin(id));
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  assert(test_env("EDR_RTQ_READONLY_ENABLED", "0") == 0);
  replay_held_command(id, &meta);
  assert(edr_command_state_begin(id, type, &meta, NULL, r) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(r->execution_status != 1 && !strstr(r->detail, "edr.alert-window.v1"));

  id = "lcq-synthetic-expired";
  meta.issued_at_unix_ms -= 120000;
  sign_command(key, id, &meta);
  assert(edr_command_receive_envelope(id, type, (const uint8_t *)payload, strlen(payload), &meta) == 0);
  assert(edr_command_state_count_inbox() == 0);
  edr_command_on_internal_envelope("auto-synthetic-window", type, (const uint8_t *)payload, strlen(payload), NULL);
  assert(edr_command_state_count_inbox() == 0 && !edr_command_state_has_final("auto-synthetic-window", NULL));

  edr_command_result_json_free(http);
  cJSON_Delete(receipt);
#ifndef _WIN32
  /* Real signed dispatcher/producer with hooks isolating only OS effects. */
  cfg.command.allow_dangerous=1;edr_command_bind_config(&cfg);
  assert(test_env("EDR_ISOLATE_STAMP_PATH","native-isolation-intent")==0);
  assert(test_env("EDR_ISOLATE_HOOK","true")==0);
  assert(test_env("EDR_RESTORE_HOOK","true")==0);
  const char *active="printf '%s' '{\"schema\":\"edr.isolation.status.v1\",\"isolated\":true,\"restored\":false,\"enforcement_verified\":true}'";
  const char *restored="printf '%s' '{\"schema\":\"edr.isolation.status.v1\",\"isolated\":false,\"restored\":true,\"enforcement_verified\":true}'";
  assert(test_env("EDR_ISOLATE_STATUS_HOOK",active)==0);
  const char *native_types[]={"isolate_host","restore_host","restore_host","isolate_status"};
  for(unsigned i=0;i<4;i++) {
    char native_id[64];snprintf(native_id,sizeof(native_id),"native-isolation-%u",i);
    if(i>=2)assert(test_env("EDR_ISOLATE_STATUS_HOOK",restored)==0);
    EdrSoarCommandMeta nm={0};nm.issued_at_unix_ms=anchor/INT64_C(1000000);nm.deadline_ms=60000;
    sign_named_command(key,native_id,native_types[i],"{}",&nm);
    assert(edr_command_receive_envelope(native_id,native_types[i],(const uint8_t*)"{}",2,&nm)==1);
    assert(edr_command_replay_persisted_inbox_once()==1);
    assert(edr_command_state_begin(native_id,native_types[i],&nm,NULL,r)==EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
    assert((r->execution_status==1)==(i!=1));
    if(i!=1)assert(!r->report_policy_held && strstr(r->detail,"edr.isolation.status.v1"));
    FILE *intent=fopen("native-isolation-intent","r");
    assert((intent!=NULL)==(i<2));if(intent)fclose(intent);
  }
  FILE *sentinel=fopen("native-private","w");assert(sentinel);assert(fputs("UNCHANGED",sentinel)>=0);assert(fclose(sentinel)==0);
  assert(symlink("native-private","native-symlink")==0);
  assert(link("native-private","native-hardlink")==0);
  assert(mkfifo("native-fifo",0600)==0);
  const char *unsafe_paths[]={"native-symlink","native-hardlink","native-fifo"};
  for(unsigned i=0;i<3;i++) {
    char unsafe_id[64];snprintf(unsafe_id,sizeof(unsafe_id),"native-unsafe-%u",i);
    assert(test_env("EDR_ISOLATE_STAMP_PATH",unsafe_paths[i])==0);
    EdrSoarCommandMeta um={0};um.issued_at_unix_ms=anchor/INT64_C(1000000);um.deadline_ms=60000;
    sign_named_command(key,unsafe_id,"isolate_host","{}",&um);
    assert(edr_command_receive_envelope(unsafe_id,"isolate_host",(const uint8_t*)"{}",2,&um)==1);
    assert(edr_command_replay_persisted_inbox_once()==1);
    assert(edr_command_state_begin(unsafe_id,"isolate_host",&um,NULL,r)==EDR_COMMAND_STATE_BEGIN_DUP_FINAL && r->execution_status!=1);
  }
  char preserved[32]={0};sentinel=fopen("native-private","r");assert(sentinel);assert(fread(preserved,1,sizeof(preserved)-1,sentinel)==9);fclose(sentinel);assert(!strcmp(preserved,"UNCHANGED"));
#endif
  assert(edr_command_executor_shutdown_timeout(1000));
  free(r);
  EVP_PKEY_free(key);
  edr_local_evidence_cache_close();

  /* WP1: coverage_gaps persistence, coalescing, epoch increment, isolation,
   * budget truncation (gaps trimmed before rows), and near-full DB yield. */
  assert(edr_local_evidence_cache_open("wp1_gaps.db", 128u, 24u) == 0);
  int64_t g_base = 1700000000000000000LL;
  assert(edr_local_evidence_cache_record_coverage_gap(
             "etw_session", "etw_buffer_loss", "t", "e", 0u, 0u, 0u,
             g_base + 1000000000LL, g_base + 2000000000LL, 3u, 1, "") == 0);
  assert(edr_local_evidence_cache_record_coverage_gap(
             "etw_session", "etw_buffer_loss", "t", "e", 0u, 0u, 0u,
             g_base + 5000000000LL, g_base + 6000000000LL, 4u, 1, "") == 0);
  /* Incomplete 3-tuple (pid != 0, start_key == 0) must fall back to endpoint scope (pid=0). */
  assert(edr_local_evidence_cache_record_coverage_gap(
             "cache_capacity", "disk_pressure_evicted", "t", "e", 42u, 0u, 0u,
             g_base + 7000000000LL, g_base + 7000000000LL, 1u, 1, "") == 0);
  /* Reopen increments persisted agent_epoch and prevents cross-restart merge. */
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open("wp1_gaps.db", 128u, 24u) == 0);
  assert(edr_local_evidence_cache_record_coverage_gap(
             "etw_session", "etw_buffer_loss", "t", "e", 0u, 0u, 0u,
             g_base + 8000000000LL, g_base + 8000000000LL, 2u, 1, "") == 0);
  EdrAlertWindowQuery gq = {
      .tenant_id = "t", .endpoint_id = "e", .alert_id = "a", .source_event_id = "evt",
      .kind = "network", .pid = 42u, .limit = 50u, .max_bytes = 8192u,
      .process_start_key = 99u, .process_creation_filetime_100ns = 133700000000000001ULL,
      .source_time_ns = g_base + 5000000000LL,
      .from_ns = g_base - 30000000000LL, .until_ns = g_base + 60000000000LL,
      .expires_unix_ms = (g_base / 1000000LL) + 999999999999LL,
      .include_coverage_gaps = 0};
  char g_out[8193];
  assert(edr_local_evidence_cache_query_alert_window_json(&gq, g_out, sizeof(g_out)) == 0);
  assert(!strstr(g_out, "\"coverage_gaps\""));
  gq.include_coverage_gaps = 1;
  assert(edr_local_evidence_cache_query_alert_window_json(&gq, g_out, sizeof(g_out)) == 0);
  cJSON *g_root = cJSON_Parse(g_out);
  assert(g_root);
  cJSON *g_arr = cJSON_GetObjectItemCaseSensitive(g_root, "coverage_gaps");
  assert(cJSON_IsArray(g_arr) && cJSON_GetArraySize(g_arr) == 3);
  cJSON *g0 = cJSON_GetArrayItem(g_arr, 0);
  cJSON *g1 = cJSON_GetArrayItem(g_arr, 1);
  cJSON *g2 = cJSON_GetArrayItem(g_arr, 2);
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(g0, "count")), "7"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(g0, "agent_epoch")), "1"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(g1, "scope")), "endpoint"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(g2, "count")), "2"));
  assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(g2, "agent_epoch")), "2"));
  cJSON_Delete(g_root);
  /* Cross-tenant isolation: other tenant sees no coverage_gaps. */
  gq.tenant_id = "other-tenant";
  assert(edr_local_evidence_cache_query_alert_window_json(&gq, g_out, sizeof(g_out)) == 0);
  assert(!strstr(g_out, "\"coverage_gaps\""));
  /* Tight max_bytes trims coverage_gaps without failing owner_unavailable or setting output_truncated. */
  gq.tenant_id = "t";
  gq.max_bytes = 512u;
  assert(edr_local_evidence_cache_query_alert_window_json(&gq, g_out, sizeof(g_out)) == 0);
  assert(!strstr(g_out, "\"coverage_gaps\""));
  assert(strstr(g_out, "\"output_truncated\":false") != NULL);
  /* > EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS distinct coverage_gaps on owner_unavailable caps at 8 without output_truncated=true. */
  gq.max_bytes = 8192u;
  static const char *k_srcs[8] = {
      "etw_session", "event_bus", "cache_capacity", "cache_capacity",
      "audit_policy", "audit_policy", "service_restart", "cache_capacity"};
  static const char *k_rsns[8] = {
      "etw_buffer_loss", "consumer_backlog", "disk_pressure_evicted", "policy_write_budget",
      "audit_policy_disabled", "access_denied", "agent_restart", "retention_evicted"};
  for (int gi = 0; gi < 8; ++gi) {
    assert(edr_local_evidence_cache_record_coverage_gap(
               k_srcs[gi], k_rsns[gi], "t", "e", 0u, 0u, 0u,
               g_base + (int64_t)gi * 1000000LL, g_base + (int64_t)gi * 1000000LL, 1u, 1, "") == 0);
    assert(edr_local_evidence_cache_record_coverage_gap(
               k_srcs[gi], k_rsns[gi], "t", "e", 42u, 99u, 133700000000000001ULL,
               g_base + (int64_t)gi * 1000000LL, g_base + (int64_t)gi * 1000000LL, 1u, 1, "") == 0);
  }
  edr_local_evidence_cache_close();
  assert(edr_local_evidence_cache_open("wp1_gaps.db", 128u, 24u) == 0);
  for (int gi = 0; gi < 4; ++gi) {
    assert(edr_local_evidence_cache_record_coverage_gap(
               k_srcs[gi], k_rsns[gi], "t", "e", 0u, 0u, 0u,
               g_base + 50000000LL, g_base + 50000000LL, 1u, 1, "") == 0);
  }
  assert(edr_local_evidence_cache_query_alert_window_json(&gq, g_out, sizeof(g_out)) == 0);
  g_root = cJSON_Parse(g_out);
  assert(g_root);
  g_arr = cJSON_GetObjectItemCaseSensitive(g_root, "coverage_gaps");
  assert(cJSON_IsArray(g_arr) && cJSON_GetArraySize(g_arr) == (int)EDR_COVERAGE_GAPS_MAX_REPLY_ITEMS);
  assert(cJSON_IsFalse(cJSON_GetObjectItemCaseSensitive(g_root, "output_truncated")));
  cJSON_Delete(g_root);
  edr_local_evidence_cache_close();

  /* WP2: verify AUTH_LOGIN, SERVICE_CREATE, SCHEDULED_TASK_CREATE slot decoding
   * and candidate retention eligibility. */
  EdrEventSlot wp2_slot;
  static EdrBehaviorRecord wp2_br;
  memset(&wp2_slot, 0, sizeof(wp2_slot));
  wp2_slot.type = EDR_EVENT_SCHEDULED_TASK_CREATE;
  wp2_slot.timestamp_ns = (uint64_t)g_base;
  snprintf((char *)wp2_slot.data, sizeof(wp2_slot.data),
           "ETW1\nprov=sec\neid=4698\nop=0\ntask_name=\\Lab\\Demo\ntask_op=create\n"
           "task_action=rundll32.exe a.dll,Main\nlogon_id=0x1234abcd\n");
  wp2_slot.size = (uint32_t)strlen((const char *)wp2_slot.data);
  edr_behavior_from_slot(&wp2_slot, &wp2_br);
  assert(!strcmp(wp2_br.scheduled_task_path, "\\Lab\\Demo"));
  assert(!strcmp(wp2_br.cmdline, "rundll32.exe a.dll,Main"));
  assert(!strcmp(wp2_br.logon_id, "0x1234abcd"));
  assert(edr_local_evidence_cache_is_candidate(&wp2_br) == 1);

  memset(&wp2_slot, 0, sizeof(wp2_slot));
  wp2_slot.type = EDR_EVENT_AUTH_LOGIN;
  wp2_slot.timestamp_ns = (uint64_t)g_base;
  snprintf((char *)wp2_slot.data, sizeof(wp2_slot.data),
           "ETW1\nprov=sec\neid=4624\nop=0\nlogon_type=10\ntarget_logon_id=0x1234abcd\nsrc=192.0.2.55\n");
  wp2_slot.size = (uint32_t)strlen((const char *)wp2_slot.data);
  edr_behavior_from_slot(&wp2_slot, &wp2_br);
  assert(!strcmp(wp2_br.logon_id, "0x1234abcd"));
  assert(!strcmp(wp2_br.net_src, "192.0.2.55"));
  assert(edr_local_evidence_cache_is_candidate(&wp2_br) == 1);

  memset(&wp2_slot, 0, sizeof(wp2_slot));
  wp2_slot.type = EDR_EVENT_SERVICE_CREATE;
  wp2_slot.timestamp_ns = (uint64_t)g_base;
  snprintf((char *)wp2_slot.data, sizeof(wp2_slot.data),
           "ETW1\nprov=sec\neid=4697\nop=0\nservice_name=DemoSvc\nservice_image=C:\\Lab\\svc.exe\n");
  wp2_slot.size = (uint32_t)strlen((const char *)wp2_slot.data);
  edr_behavior_from_slot(&wp2_slot, &wp2_br);
  assert(!strcmp(wp2_br.file_path, "C:\\Lab\\svc.exe"));
  assert(edr_local_evidence_cache_is_candidate(&wp2_br) == 1);

  /* WP3 & WP4: DNS 3008 answer decoding, unique resolution->connect lookup,
   * ambiguity rejection, and max_db_mb_source health reporting. */
  assert(edr_local_evidence_cache_open("wp34.db", 0u, 24u) == 0);
  EdrEvidenceCacheStatus st_def;
  char acct_buf[16384];
  edr_local_evidence_cache_get_status(&st_def);
  assert(st_def.max_db_mb == 128u && st_def.max_db_mb_defaulted == 1u);
  edr_local_evidence_cache_status_json(acct_buf, sizeof(acct_buf));
  assert(strstr(acct_buf, "\"max_db_mb_source\":\"default\""));
  edr_local_evidence_cache_close();

  assert(edr_local_evidence_cache_open("wp34.db", 256u, 24u) == 0);
  edr_local_evidence_cache_get_status(&st_def);
  assert(st_def.max_db_mb == 256u && st_def.max_db_mb_defaulted == 0u);
  edr_local_evidence_cache_status_json(acct_buf, sizeof(acct_buf));
  assert(strstr(acct_buf, "\"max_db_mb_source\":\"configured\""));

  EdrEventSlot dns_slot;
  static EdrBehaviorRecord dns_br;
  memset(&dns_slot, 0, sizeof(dns_slot));
  dns_slot.type = EDR_EVENT_NET_DNS_QUERY;
  dns_slot.timestamp_ns = (uint64_t)g_base;
  snprintf((char *)dns_slot.data, sizeof(dns_slot.data),
           "ETW1\nprov=dns\neid=3008\nop=0\npid=77\nprocess_start_key=777\n"
           "process_creation_filetime_100ns=133700000000000077\n"
           "qname=example.test\nqtype=1\ndns_rcode=0\n"
           "dns_answers_raw=type: 1 192.0.2.10;type: 1 192.0.2.11;\n");
  dns_slot.size = (uint32_t)strlen((const char *)dns_slot.data);
  edr_behavior_from_slot(&dns_slot, &dns_br);
  snprintf(dns_br.tenant_id, sizeof(dns_br.tenant_id), "t");
  snprintf(dns_br.endpoint_id, sizeof(dns_br.endpoint_id), "e");
  snprintf(dns_br.event_id, sizeof(dns_br.event_id), "dns-evt-1");
  edr_local_evidence_cache_record_behavior(&dns_br);

  char dom[256], qid[EDR_BR_ID_LEN];
  assert(edr_local_evidence_cache_lookup_dns_resolution(
             "t", "e", 77u, 777u, 133700000000000077ULL, "192.0.2.10",
             g_base + 5000000000LL, dom, sizeof(dom), qid, sizeof(qid)) == 1);
  assert(!strcmp(dom, "example.test") && !strcmp(qid, "dns-evt-1"));
  /* Wrong generation returns 0. */
  assert(edr_local_evidence_cache_lookup_dns_resolution(
             "t", "e", 77u, 778u, 133700000000000077ULL, "192.0.2.10",
             g_base + 5000000000LL, dom, sizeof(dom), qid, sizeof(qid)) == 0);
  /* Second distinct domain resolving to same IP makes lookup ambiguous (0). */
  snprintf(dns_br.dns_query, sizeof(dns_br.dns_query), "other.test");
  snprintf(dns_br.event_id, sizeof(dns_br.event_id), "dns-evt-2");
  edr_local_evidence_cache_record_behavior(&dns_br);
  assert(edr_local_evidence_cache_lookup_dns_resolution(
             "t", "e", 77u, 777u, 133700000000000077ULL, "192.0.2.10",
             g_base + 5000000000LL, dom, sizeof(dom), qid, sizeof(qid)) == 0);
  edr_local_evidence_cache_close();

  /* WP5: FileRename preserves old_path, file_key, file_identity_quality in
   * post_context_manifest_template_json; WP7: PID reuse in process_cache never
   * misattributes old generation to new generation. */
  assert(edr_local_evidence_cache_open("wp57.db", 128u, 24u) == 0);
  static EdrBehaviorRecord wp5_cand;
  edr_behavior_record_init(&wp5_cand);
  snprintf(wp5_cand.tenant_id, sizeof(wp5_cand.tenant_id), "t");
  snprintf(wp5_cand.endpoint_id, sizeof(wp5_cand.endpoint_id), "e");
  snprintf(wp5_cand.event_id, sizeof(wp5_cand.event_id), "cand-wp5-1");
  wp5_cand.type = EDR_EVENT_PROCESS_CREATE;
  wp5_cand.priority = 0u;
  wp5_cand.pid = 500u;
  wp5_cand.process_start_key = 5001u;
  wp5_cand.process_creation_filetime_100ns = 133700000000005001ULL;
  snprintf(wp5_cand.process_generation_source, sizeof(wp5_cand.process_generation_source), "kernel_process");
  wp5_cand.event_time_ns = g_base;
  snprintf(wp5_cand.process_name, sizeof(wp5_cand.process_name), "p.exe");
  snprintf(wp5_cand.detection_context, sizeof(wp5_cand.detection_context), "{\"severity\":\"P0\"}");
  edr_local_evidence_cache_record_behavior(&wp5_cand);

  /* FileRename post-context event within 60s window */
  static EdrBehaviorRecord wp5_ren;
  edr_behavior_record_init(&wp5_ren);
  snprintf(wp5_ren.tenant_id, sizeof(wp5_ren.tenant_id), "t");
  snprintf(wp5_ren.endpoint_id, sizeof(wp5_ren.endpoint_id), "e");
  snprintf(wp5_ren.event_id, sizeof(wp5_ren.event_id), "ren-wp5-1");
  wp5_ren.type = EDR_EVENT_FILE_RENAME;
  wp5_ren.priority = 2u;
  wp5_ren.pid = 500u;
  wp5_ren.process_start_key = 5001u;
  wp5_ren.process_creation_filetime_100ns = 133700000000005001ULL;
  wp5_ren.event_time_ns = g_base + 1000000000LL;
  wp5_ren.file_key = 0xdeadbeef01ULL;
  snprintf(wp5_ren.file_old_path, sizeof(wp5_ren.file_old_path), "C:\\Temp\\a.tmp");
  snprintf(wp5_ren.file_path, sizeof(wp5_ren.file_path), "C:\\Lab\\a.exe");
  edr_local_evidence_cache_record_behavior(&wp5_ren);

  /* Verify old_path & file_key persisted in context_facts */
  static char wp5_q[4096];
  assert(edr_local_evidence_cache_query_json("{\"endpoint_id\":\"e\",\"pid\":500,\"limit\":10}",
                                             wp5_q, sizeof(wp5_q)) == 0);
  /* Verify WP7: PID 500 reused with new generation 5002 overwrites process_cache
   * row, and querying old generation 5001 returns -2 (never misattributed). */
  static EdrBehaviorRecord wp7_new;
  wp7_new = wp5_cand;
  snprintf(wp7_new.event_id, sizeof(wp7_new.event_id), "cand-wp7-2");
  wp7_new.process_start_key = 5002u;
  wp7_new.process_creation_filetime_100ns = 133700000000005002ULL;
  wp7_new.event_time_ns = g_base + 2000000000LL;
  edr_local_evidence_cache_record_behavior(&wp7_new);
  static char pt_out[4096];
  assert(edr_local_evidence_cache_process_tree_generation_json(
             500u, "e", 5001u, 133700000000005001ULL, pt_out, sizeof(pt_out)) == -2);
  assert(edr_local_evidence_cache_process_tree_generation_json(
             500u, "e", 5002u, 133700000000005002ULL, pt_out, sizeof(pt_out)) == 0);
  edr_local_evidence_cache_close();

  /* WP8 + WP9: Ordinary history sidecar is opt-in (default OFF creates no
   * sidecar), persists unalerted events across reopen, coalesces consecutive
   * FILE_WRITE within 250ms, never coalesces across FILE_RENAME, rejects
   * wrong process generation, and returns absence_is_evidence:false. */
  test_env("EDR_ORDINARY_HISTORY", "");
  remove("wp89.db");
  remove("wp89.db.ordinary-history");
  assert(edr_local_evidence_cache_open("wp89.db", 128u, 24u) == 0);
  static EdrBehaviorRecord wp8_w1;
  edr_behavior_record_init(&wp8_w1);
  snprintf(wp8_w1.tenant_id, sizeof(wp8_w1.tenant_id), "t");
  snprintf(wp8_w1.endpoint_id, sizeof(wp8_w1.endpoint_id), "e");
  snprintf(wp8_w1.event_id, sizeof(wp8_w1.event_id), "oh-w1");
  wp8_w1.type = EDR_EVENT_FILE_WRITE;
  wp8_w1.priority = 2u;
  wp8_w1.pid = 810u;
  wp8_w1.process_start_key = 8101u;
  wp8_w1.process_creation_filetime_100ns = 133700000000008101ULL;
  wp8_w1.event_time_ns = g_base;
  wp8_w1.file_key = 0xabc111ULL;
  snprintf(wp8_w1.file_path, sizeof(wp8_w1.file_path), "C:\\Work\\doc.txt");
  edr_local_evidence_cache_record_behavior(&wp8_w1);
  edr_local_evidence_cache_close();
  assert(fopen("wp89.db.ordinary-history", "rb") == NULL);

  test_env("EDR_ORDINARY_HISTORY", "1");
  assert(edr_local_evidence_cache_open("wp89.db", 128u, 24u) == 0);
  edr_local_evidence_cache_record_behavior(&wp8_w1);
  static EdrBehaviorRecord wp8_w2;
  wp8_w2 = wp8_w1;
  snprintf(wp8_w2.event_id, sizeof(wp8_w2.event_id), "oh-w2");
  wp8_w2.event_time_ns = g_base + 100000000LL; /* +100ms: coalesces */
  edr_local_evidence_cache_record_behavior(&wp8_w2);
  static EdrBehaviorRecord wp8_ren;
  wp8_ren = wp8_w1;
  snprintf(wp8_ren.event_id, sizeof(wp8_ren.event_id), "oh-ren");
  wp8_ren.type = EDR_EVENT_FILE_RENAME;
  wp8_ren.event_time_ns = g_base + 120000000LL; /* +120ms: must NOT coalesce */
  snprintf(wp8_ren.file_old_path, sizeof(wp8_ren.file_old_path), "C:\\Work\\doc.txt");
  snprintf(wp8_ren.file_path, sizeof(wp8_ren.file_path), "C:\\Work\\doc.exe");
  edr_local_evidence_cache_record_behavior(&wp8_ren);
  static EdrBehaviorRecord wp8_w3;
  wp8_w3 = wp8_w1;
  snprintf(wp8_w3.event_id, sizeof(wp8_w3.event_id), "oh-w3");
  wp8_w3.event_time_ns = g_base + 150000000LL; /* after rename: new row */
  snprintf(wp8_w3.file_path, sizeof(wp8_w3.file_path), "C:\\Work\\doc.exe");
  edr_local_evidence_cache_record_behavior(&wp8_w3);
  edr_local_evidence_cache_close();

  /* Reopen and query ordinary history */
  assert(edr_local_evidence_cache_open("wp89.db", 128u, 24u) == 0);
  static char oh_out[8192];
  assert(edr_local_evidence_cache_query_ordinary_history_json(
             "t", "e", 810u, 8101u, 133700000000008101ULL,
             g_base - 1000000000LL, g_base + 1000000000LL, 16u, oh_out,
             sizeof(oh_out)) == 0);
  assert(strstr(oh_out, "\"absence_is_evidence\":false") != NULL);
  assert(strstr(oh_out, "\"count\":2") != NULL);
  assert(strstr(oh_out, "\"oh-ren\"") != NULL);
  assert(strstr(oh_out, "\"oh-w3\"") != NULL);
  /* Wrong generation must return zero rows */
  assert(edr_local_evidence_cache_query_ordinary_history_json(
             "t", "e", 810u, 9999u, 133700000000009999ULL,
             g_base - 1000000000LL, g_base + 1000000000LL, 16u, oh_out,
             sizeof(oh_out)) == 0);
  assert(strstr(oh_out, "\"rows\":[]") != NULL);
  edr_local_evidence_cache_close();
  test_env("EDR_ORDINARY_HISTORY", "");

  /* WP10 + WP11: AES-256-GCM sensitive field encryption (cmdline, reg_key,
   * task_path) + tamper/wrong-key rejection + monotonic evidence_anchor. */
  remove("wp1011.db");
  remove("wp1011.db.ordinary-history");
  test_env("EDR_ORDINARY_HISTORY", "1");
  test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "1");
  test_env("EDR_EVIDENCE_FIELD_KEY_HEX",
           "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef");
  assert(edr_local_evidence_cache_open("wp1011.db", 128u, 24u) == 0);

  /* Pure non-candidate ordinary event (<32 ops, <1s): staged in uncommitted sidecar tx,
   * so main-DB evidence_anchor must NOT be written prematurely. */
  static EdrBehaviorRecord wp10_ord;
  edr_behavior_record_init(&wp10_ord);
  snprintf(wp10_ord.tenant_id, sizeof(wp10_ord.tenant_id), "t");
  snprintf(wp10_ord.endpoint_id, sizeof(wp10_ord.endpoint_id), "e");
  snprintf(wp10_ord.event_id, sizeof(wp10_ord.event_id), "oh-plain-file-1");
  wp10_ord.type = EDR_EVENT_FILE_WRITE;
  wp10_ord.priority = 2u;
  wp10_ord.pid = 9999u;
  wp10_ord.process_start_key = 99999u;
  wp10_ord.process_creation_filetime_100ns = 133700000000099999ULL;
  wp10_ord.event_time_ns = g_base - 1000000LL;
  snprintf(wp10_ord.file_path, sizeof(wp10_ord.file_path), "C:\\Users\\Alice\\Documents\\notes.txt");
  assert(edr_local_evidence_cache_is_candidate(&wp10_ord) == 0);
  edr_local_evidence_cache_record_behavior(&wp10_ord);
  {
    sqlite3 *chk_db = NULL;
    sqlite3_stmt *chk_st = NULL;
    assert(sqlite3_open_v2("wp1011.db", &chk_db, SQLITE_OPEN_READONLY, NULL) == SQLITE_OK);
    int prep_rc = sqlite3_prepare_v2(chk_db, "SELECT committed_seq FROM evidence_anchor WHERE id=1;", -1, &chk_st, NULL);
    if (prep_rc == SQLITE_OK) {
      assert(sqlite3_step(chk_st) == SQLITE_DONE);
      sqlite3_finalize(chk_st);
    }
    sqlite3_close(chk_db);
  }

  static EdrBehaviorRecord wp10_ev;
  edr_behavior_record_init(&wp10_ev);
  snprintf(wp10_ev.tenant_id, sizeof(wp10_ev.tenant_id), "t");
  snprintf(wp10_ev.endpoint_id, sizeof(wp10_ev.endpoint_id), "e");
  snprintf(wp10_ev.event_id, sizeof(wp10_ev.event_id), "oh-enc-1");
  wp10_ev.type = EDR_EVENT_PROCESS_CREATE;
  wp10_ev.priority = 2u;
  wp10_ev.pid = 1010u;
  wp10_ev.process_start_key = 10101u;
  wp10_ev.process_creation_filetime_100ns = 133700000000010101ULL;
  wp10_ev.event_time_ns = g_base;
  snprintf(wp10_ev.cmdline, sizeof(wp10_ev.cmdline), "powershell.exe -enc SECRET_TOKEN_101");
  snprintf(wp10_ev.reg_key_path, sizeof(wp10_ev.reg_key_path), "HKCU\\Software\\TestSecretKey");
  edr_local_evidence_cache_record_behavior(&wp10_ev);

  /* Host-level scheduled task EventLog record (pid=0, start_key=0, birth=0) */
  static EdrBehaviorRecord wp10_task;
  edr_behavior_record_init(&wp10_task);
  snprintf(wp10_task.tenant_id, sizeof(wp10_task.tenant_id), "t");
  snprintf(wp10_task.endpoint_id, sizeof(wp10_task.endpoint_id), "e");
  snprintf(wp10_task.event_id, sizeof(wp10_task.event_id), "oh-task-4698");
  wp10_task.type = EDR_EVENT_SCHEDULED_TASK_CREATE;
  wp10_task.priority = 2u;
  wp10_task.event_time_ns = g_base + 50000000LL;
  snprintf(wp10_task.scheduled_task_path, sizeof(wp10_task.scheduled_task_path), "\\Microsoft\\SecretTask");
  edr_local_evidence_cache_record_behavior(&wp10_task);

  /* Authorized query decrypts back to original cmdline (host task must NOT leak into PID query) */
  static char dec_out[8192];
  assert(edr_local_evidence_cache_query_ordinary_history_json(
             "t", "e", 1010u, 10101u, 133700000000010101ULL,
             g_base - 1000000000LL, g_base + 1000000000LL, 16u, dec_out,
             sizeof(dec_out)) == 0);
  assert(strstr(dec_out, "SECRET_TOKEN_101") != NULL);
  assert(strstr(dec_out, "TestSecretKey") != NULL);
  assert(strstr(dec_out, "SecretTask") == NULL);
  assert(strstr(dec_out, "\"integrity_errors\":0") != NULL);

  /* Host-level query (0,0,0) returns decrypted SecretTask without PID rows */
  assert(edr_local_evidence_cache_query_ordinary_history_json(
             "t", "e", 0u, 0u, 0u,
             g_base - 1000000000LL, g_base + 1000000000LL, 16u, dec_out,
             sizeof(dec_out)) == 0);
  assert(strstr(dec_out, "SecretTask") != NULL);
  assert(strstr(dec_out, "SECRET_TOKEN_101") == NULL);

  /* Signed ordinary_history_v1 runtime grant verification (positive + 7 negative cases) */
  {
    static EdrConfig oh_cfg;
    static char abs_wp1011[1024], abs_receipt[1100], grant_req[640], grant_id[41], grant_issued[32];
    memset(&oh_cfg, 0, sizeof(oh_cfg));
    snprintf(oh_cfg.agent.tenant_id, sizeof(oh_cfg.agent.tenant_id), "t");
    snprintf(oh_cfg.agent.endpoint_id, sizeof(oh_cfg.agent.endpoint_id), "e");
#ifdef _WIN32
    DWORD alen = GetFullPathNameA("wp1011.db", (DWORD)sizeof(abs_wp1011), abs_wp1011, NULL);
    assert(alen > 0 && alen < sizeof(abs_wp1011));
#else
    assert(getcwd(abs_wp1011, sizeof(abs_wp1011)) != NULL);
    size_t dlen = strlen(abs_wp1011);
    snprintf(abs_wp1011 + dlen, sizeof(abs_wp1011) - dlen, "/wp1011.db");
#endif
    snprintf(abs_receipt, sizeof(abs_receipt), "%s%s", abs_wp1011, ORDINARY_HISTORY_RECEIPT);
    remove(abs_receipt);

    EVP_PKEY *oh_key = test_signer();
    EdrSoarCommandMeta oh_meta;

    /* 1. Positive signed generation-bound grant */
    memset(&oh_meta, 0, sizeof(oh_meta));
    oh_meta.issued_at_unix_ms = history_pilot_now_ms();
    oh_meta.deadline_ms = 60000u;
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008101");
    snprintf(grant_issued, sizeof(grant_issued), "%lld", (long long)oh_meta.issued_at_unix_ms);
    snprintf(grant_req, sizeof(grant_req),
             "{\"tenant_id\":\"t\",\"endpoint_id\":\"e\",\"pid\":1010,"
             "\"process_start_key\":\"10101\",\"process_creation_filetime_100ns\":\"133700000000010101\","
             "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
             (long long)(g_base - 1000000000LL), (long long)(g_base + 1000000000LL));
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    const char *oh_sig = strrchr(oh_meta.idempotency_key, '|');
    assert(oh_sig != NULL);
    cJSON *oh_wire_obj = cJSON_CreateObject();
    assert(oh_wire_obj &&
           cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id) &&
           cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued) &&
           cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms) &&
           cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req) &&
           cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1));
    char *oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(oh_wire != NULL);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) == 0);
    FILE *rf = fopen(abs_receipt, "rb");
    assert(rf != NULL);
    size_t rbytes = fread(dec_out, 1, sizeof(dec_out) - 1u, rf);
    fclose(rf);
    dec_out[rbytes] = '\0';
    assert(strstr(dec_out, "\"command_id\":\"history-00000000000000000000000000008101\"") != NULL);
    assert(strstr(dec_out, "SECRET_TOKEN_101") != NULL);
    assert(strstr(dec_out, "SecretTask") == NULL);

    /* Negative 1: Replay duplicate with same command_id must be rejected */
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);

    /* Negative 2: Tampered signature must be rejected */
    size_t wlen = strlen(oh_wire);
    oh_wire[wlen - 3u] = (oh_wire[wlen - 3u] == 'A') ? 'B' : 'A';
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);
    remove(abs_receipt);

    /* Negative 3: Wrong command domain signature (alert_window_query_v2 vs ordinary_history_v1) */
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008102");
    sign_named_command(oh_key, grant_id, "alert_window_query_v2", grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);

    /* Negative 4: Expired deadline */
    memset(&oh_meta, 0, sizeof(oh_meta));
    oh_meta.issued_at_unix_ms = history_pilot_now_ms() - 65000LL;
    oh_meta.deadline_ms = 60000u;
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008103");
    snprintf(grant_issued, sizeof(grant_issued), "%lld", (long long)oh_meta.issued_at_unix_ms);
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);

    /* Negative 5: Wrong tenant */
    memset(&oh_meta, 0, sizeof(oh_meta));
    oh_meta.issued_at_unix_ms = history_pilot_now_ms();
    oh_meta.deadline_ms = 60000u;
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008104");
    snprintf(grant_issued, sizeof(grant_issued), "%lld", (long long)oh_meta.issued_at_unix_ms);
    snprintf(grant_req, sizeof(grant_req),
             "{\"tenant_id\":\"other\",\"endpoint_id\":\"e\",\"pid\":1010,"
             "\"process_start_key\":\"10101\",\"process_creation_filetime_100ns\":\"133700000000010101\","
             "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
             (long long)(g_base - 1000000000LL), (long long)(g_base + 1000000000LL));
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);

    /* Negative 6: Window > 30 minutes */
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008105");
    snprintf(grant_req, sizeof(grant_req),
             "{\"tenant_id\":\"t\",\"endpoint_id\":\"e\",\"pid\":1010,"
             "\"process_start_key\":\"10101\",\"process_creation_filetime_100ns\":\"133700000000010101\","
             "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
             (long long)g_base, (long long)(g_base + 1800000000001LL));
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);

    /* Negative 7: Partial generation (pid > 0 with process_start_key == 0) */
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008106");
    snprintf(grant_req, sizeof(grant_req),
             "{\"tenant_id\":\"t\",\"endpoint_id\":\"e\",\"pid\":1010,"
             "\"process_start_key\":\"0\",\"process_creation_filetime_100ns\":\"133700000000010101\","
             "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
             (long long)(g_base - 1000000000LL), (long long)(g_base + 1000000000LL));
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) != 0);
    cJSON_free(oh_wire);

    /* 2. Positive signed host-scoped (0,0,0) grant */
    snprintf(grant_id, sizeof(grant_id), "history-00000000000000000000000000008107");
    snprintf(grant_req, sizeof(grant_req),
             "{\"tenant_id\":\"t\",\"endpoint_id\":\"e\",\"pid\":0,"
             "\"process_start_key\":\"0\",\"process_creation_filetime_100ns\":\"0\","
             "\"from_ns\":\"%lld\",\"until_ns\":\"%lld\",\"limit\":16,\"max_bytes\":4096}",
             (long long)(g_base - 1000000000LL), (long long)(g_base + 1000000000LL));
    sign_named_command(oh_key, grant_id, ORDINARY_HISTORY_COMMAND, grant_req, &oh_meta);
    oh_sig = strrchr(oh_meta.idempotency_key, '|');
    oh_wire_obj = cJSON_CreateObject();
    cJSON_AddStringToObject(oh_wire_obj, "command_id", grant_id);
    cJSON_AddStringToObject(oh_wire_obj, "issued_ms", grant_issued);
    cJSON_AddNumberToObject(oh_wire_obj, "deadline_ms", oh_meta.deadline_ms);
    cJSON_AddStringToObject(oh_wire_obj, "payload", grant_req);
    cJSON_AddStringToObject(oh_wire_obj, "signature", oh_sig + 1);
    oh_wire = cJSON_PrintUnformatted(oh_wire_obj);
    cJSON_Delete(oh_wire_obj);
    assert(ordinary_history_grant_consume(&oh_cfg, abs_wp1011, oh_wire) == 0);
    cJSON_free(oh_wire);
    rf = fopen(abs_receipt, "rb");
    assert(rf != NULL);
    rbytes = fread(dec_out, 1, sizeof(dec_out) - 1u, rf);
    fclose(rf);
    dec_out[rbytes] = '\0';
    assert(strstr(dec_out, "SecretTask") != NULL);
    assert(strstr(dec_out, "SECRET_TOKEN_101") == NULL);
    remove(abs_receipt);
    EVP_PKEY_free(oh_key);
  }

  /* Status JSON emits monotonic evidence_anchor (2 candidates + 3 ordinary history = 5) */
  static char st_json[32768];
  edr_local_evidence_cache_status_json(st_json, sizeof(st_json));
  assert(strstr(st_json, "\"evidence_anchor\":{\"agent_epoch\":") != NULL);
  assert(strstr(st_json, "\"committed_seq\":5") != NULL || strstr(st_json, "\"committed_seq\":4") != NULL);
  edr_local_evidence_cache_close();

  /* Raw SQLite file after close/WAL-checkpoint must not contain plaintext */
  FILE *rawf = fopen("wp1011.db.ordinary-history", "rb");
  assert(rawf != NULL);
  static char rawbuf[65536];
  size_t rlen = fread(rawbuf, 1, sizeof(rawbuf) - 1u, rawf);
  fclose(rawf);
  rawbuf[rlen] = '\0';
  for (size_t i = 0; i < rlen; ++i) {
    if (rawbuf[i] == '\0') rawbuf[i] = ' ';
  }
  assert(strstr(rawbuf, "SECRET_TOKEN_101") == NULL);
  assert(strstr(rawbuf, "SecretTask") == NULL);
  assert(strstr(rawbuf, "enc:v1:") != NULL);

  /* Reopen with wrong key: GCM tag verification fails closed */
  test_env("EDR_EVIDENCE_FIELD_KEY_HEX",
           "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
  assert(edr_local_evidence_cache_open("wp1011.db", 128u, 24u) == 0);
  assert(edr_local_evidence_cache_query_ordinary_history_json(
             "t", "e", 1010u, 10101u, 133700000000010101ULL,
             g_base - 1000000000LL, g_base + 1000000000LL, 16u, dec_out,
             sizeof(dec_out)) == 0);
  assert(strstr(dec_out, "[ENCRYPTED_INTEGRITY_ERROR]") != NULL);
  assert(strstr(dec_out, "SECRET_TOKEN_101") == NULL);
  assert(strstr(dec_out, "\"integrity_errors\":1") != NULL);
  edr_local_evidence_cache_status_json(st_json, sizeof(st_json));
  assert(strstr(st_json, "\"field_encrypt_integrity_failures\":2") != NULL);
  assert(strstr(st_json, "\"field_encrypt_truncations\":0") != NULL);
  assert(strstr(st_json, "\"committed_seq\":5") != NULL || strstr(st_json, "\"committed_seq\":4") != NULL);
  edr_local_evidence_cache_close();
  test_env("EDR_ORDINARY_HISTORY", "");
  test_env("EDR_EVIDENCE_FIELD_ENCRYPT", "");
  test_env("EDR_EVIDENCE_FIELD_KEY_HEX", "");

  history_dns_signed();
  {
    remove("unbound_gen_skip.db");
    remove("unbound_gen_skip.db-wal");
    remove("unbound_gen_skip.db-shm");
    remove("unbound_gen_skip.db.ordinary-history");
    remove("unbound_gen_skip.db.ordinary-history-wal");
    remove("unbound_gen_skip.db.ordinary-history-shm");
    test_env("EDR_ORDINARY_HISTORY", "1");
    assert(edr_local_evidence_cache_open("unbound_gen_skip.db", 128u, 24u) == 0);
    EdrEvidenceCacheStatus st_before, st_mid, st_after;
    edr_local_evidence_cache_get_status(&st_before);

    EdrBehaviorRecord unbound;
    edr_behavior_record_init(&unbound);
    strcpy(unbound.tenant_id, "t");
    strcpy(unbound.endpoint_id, "e");
    strcpy(unbound.event_id, "unbound-fw-1");
    unbound.type = EDR_EVENT_FILE_WRITE;
    unbound.priority = 2u;
    unbound.event_time_ns = g_base;
    unbound.pid = 4242u;
    unbound.process_start_key = 0u;
    unbound.process_creation_filetime_100ns = 0u;
    strcpy(unbound.file_path, "C:\\work\\unbound.txt");
    edr_local_evidence_cache_record_behavior(&unbound);
    edr_local_evidence_cache_get_status(&st_mid);
    assert(st_mid.ordinary_history_unbound_generation_skipped ==
           st_before.ordinary_history_unbound_generation_skipped + 1u);

    EdrBehaviorRecord bound = unbound;
    strcpy(bound.event_id, "bound-fw-1");
    bound.process_start_key = 8888u;
    bound.process_creation_filetime_100ns = UINT64_C(133700000000010101);
    bound.file_key = 7777u;
    strcpy(bound.process_name, "tool.exe");
    strcpy(bound.exe_path, "C:\\Tools\\tool.exe");
    strcpy(bound.file_path, "C:\\work\\bound.txt");
    edr_local_evidence_cache_record_behavior(&bound);
    edr_local_evidence_cache_get_status(&st_after);
    assert(st_after.ordinary_history_unbound_generation_skipped ==
           st_mid.ordinary_history_unbound_generation_skipped);

    char oh_out[8192];
    assert(edr_local_evidence_cache_query_ordinary_history_json(
               "t", "e", 4242u, 8888u, UINT64_C(133700000000010101),
               g_base - 1000000000LL, g_base + 1000000000LL, 16u, oh_out,
               sizeof(oh_out)) == 0);
    assert(strstr(oh_out, "bound.txt") != NULL);
    assert(strstr(oh_out, "unbound.txt") == NULL);
    assert(edr_local_evidence_cache_query_ordinary_history_json(
               "t", "e", 0u, 0u, 0u, g_base - 1000000000LL,
               g_base + 1000000000LL, 16u, oh_out, sizeof(oh_out)) == 0);
    assert(strstr(oh_out, "unbound.txt") == NULL);

    edr_local_evidence_cache_close();
    test_env("EDR_ORDINARY_HISTORY", "");
    remove("unbound_gen_skip.db");
    remove("unbound_gen_skip.db-wal");
    remove("unbound_gen_skip.db-shm");
    remove("unbound_gen_skip.db.ordinary-history");
    remove("unbound_gen_skip.db.ordinary-history-wal");
    remove("unbound_gen_skip.db.ordinary-history-shm");
  }
  edr_command_bind_config(NULL);
  puts("signed alert-window replay: owner miss and exact post connection, final egress verified, duplicate "
       "suppressed, readonly policy enforced");
  return 0;
}
