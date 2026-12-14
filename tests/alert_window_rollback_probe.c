/* Built only in the exported tree by run_alert_window_rollback.py. Use each
 * revision's own signer, inbox replay and command-result authorization. */
#define main original_replay_main
#include "original_signed_replay.c"
#undef main
#ifdef NDEBUG
#error This probe requires Debug assertions
#endif

/* Match T18's budget pair. The maintenance baseline predates its helper. */
static void probe_actor(EdrBehaviorRecord *r, int64_t when, unsigned i, int other) {
  edr_behavior_record_init(r);
  strcpy(r->tenant_id, "t");
  strcpy(r->endpoint_id, "ep");
  snprintf(r->event_id, sizeof(r->event_id), "history-%03u", i);
  r->pid = other ? 89 : 42;
  r->process_start_key = other ? 89 : UINT64_MAX;
  r->process_creation_filetime_100ns = UINT64_C(133700000000000001) + (other ? 89 : 0);
  r->event_time_ns = when;
  r->priority = 1;
}

static void deliver(const char *op, int64_t t) {
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  assert(r);
  int sole = !strcmp(op, "freeze-sole");
  int unrelated = !strcmp(op, "freeze-unrelated");
  if (!strcmp(op, "freeze") || sole || unrelated) {
    for (unsigned i = 0; i < 257; ++i) {
      int other = unrelated || (i > 0 && (sole || i < 252));
      probe_actor(r, t - INT64_C(1000000000) + i, i, other);
      r->type = EDR_EVENT_NET_CONNECT;
      strcpy(r->net_dst, "192.0.2.74");
      r->net_dport = 51000 + i;
      assert(!edr_local_evidence_cache_is_candidate(r));
      edr_local_evidence_cache_record_behavior(r);
    }
  } else assert(!strcmp(op, "rewrite"));
  probe_actor(r, t, 0, 0);
  strcpy(r->event_id, "e");
  if (!strcmp(op, "rewrite")) strcpy(r->process_name, "compat-enriched.exe");
  r->type = EDR_EVENT_FILE_WRITE;
  r->file_actor_generation_validated = 1;
  strcpy(r->file_path, "C:/synthetic/window-source.exe");
  strcpy(r->detection_context, "{\"severity\":\"P0\"}");
  assert(!edr_local_evidence_cache_record_alert_context(r, NULL));
  edr_local_evidence_cache_record_behavior(r);
  free(r);
}

int main(int argc, char **argv) {
  assert(argc == 4);
  int64_t t = strtoll(argv[3], NULL, 10);
  EdrConfig cfg = {0};
  strcpy(cfg.agent.tenant_id, "t");
  strcpy(cfg.agent.endpoint_id, "ep");
  cfg.command.allow_rtq_readonly = 1;
  edr_command_bind_config(&cfg);
  assert(!test_env("EDR_COMMAND_STATE_DIR", "command-state"));
  assert(!test_env("EDR_SOAR_REPORT_ALWAYS", "1"));
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  EVP_PKEY *key = test_signer();
  start_replay_executor();
  assert(!edr_local_evidence_cache_open_with_policy(argv[2], 16, 1, 4));
  if (strcmp(argv[1], "read")) deliver(argv[1], t);
  char request_id[80], task_id[53];
  EdrSoarCommandMeta meta = {0};
  meta.issued_at_unix_ms = history_pilot_now_ms();
  meta.deadline_ms = 60000;
  make_request(t);
  make_investigation_ids(meta.issued_at_unix_ms, request_id, task_id);
  sign_command(key, task_id, &meta);
  assert(edr_command_cancel_begin(task_id));
  assert(edr_command_receive_envelope(task_id, type, (const uint8_t *)payload, strlen(payload), &meta) == 1);
  replay_held_command(task_id, &meta);
  EdrCommandStateRecord *state = calloc(1, sizeof(*state));
  assert(state && edr_command_state_begin(task_id, type, &meta, NULL, state) == EDR_COMMAND_STATE_BEGIN_DUP_FINAL);
  assert(state->execution_status == 1 && state->exit_code == 0);
  printf("RECEIPT %s\n", state->detail);
  free(state);
  assert(edr_command_executor_shutdown_timeout(1000));
  edr_local_evidence_cache_close();
  EVP_PKEY_free(key);
  edr_command_bind_config(NULL);
}
