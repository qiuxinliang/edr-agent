#include "edr/amsi_etw_context.h"
#include "edr/command.h"
#include "edr/command_contract.h"
#include "edr/command_registry.h"
#include "edr/command_state.h"
#include "edr/detection_decision.h"
#include "edr/hash_blocklist.h"
#include "edr/local_baseline.h"
#include "edr/local_baseline_sidecar.h"
#include "edr/pmfe_export_diff.h"
#include "edr/process_inspect.h"
#include "edr/response_capability_manifest.h"
#include "cJSON.h"

#include <assert.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#include <process.h>
static void test_env(const char *k, const char *v) { _putenv_s(k, v); }
static int test_getpid(void) { return _getpid(); }
#else
#include <sys/stat.h>
#include <unistd.h>
static void test_env(const char *k, const char *v) { setenv(k, v, 1); }
static int test_getpid(void) { return (int)getpid(); }
#endif

/* ---- Stubs required by command_process / hash_blocklist / command_state ---- */
static uint32_t s_kill_order[8];
static size_t s_kill_count = 0u;
static const uint64_t kChild1Ctime = 134170000000000200ULL;
static const uint64_t kChild2Ctime = 134170000000000300ULL;

int edr_process_terminate_checked(uint32_t pid, uint64_t expected_creation,
                                  uint32_t timeout_ms, char *reason, size_t cap) {
  (void)expected_creation;
  (void)timeout_ms;
  if (s_kill_count < 8u) s_kill_order[s_kill_count++] = pid;
  snprintf(reason, cap, "%s", "process_exit_verified");
  return 1;
}
void edr_command_on_internal_envelope(const char *id, const char *type,
                                      const uint8_t *payload, size_t len,
                                      const EdrSoarCommandMeta *meta) {
  (void)id; (void)type; (void)payload; (void)len; (void)meta;
}
int edr_command_cancel_active(const char *id) { (void)id; return 0; }
int edr_command_cancel_requested(const char *id) { (void)id; return 0; }
int edr_ingest_http_configured(void) { return 1; }
const char *edr_command_normalize_forensic_result(const char *type,
    EdrCommandExecutionStatus status, int code, const char *detail,
    char *out, size_t cap) {
  (void)type; (void)status; (void)code; (void)out; (void)cap;
  return detail;
}
int edr_parse_json_string(const uint8_t *p, size_t n, const char *k, char *out, size_t cap) {
  (void)p; (void)n; (void)k;
  if (cap) out[0] = '\0';
  return 0;
}
int edr_parse_json_int(const uint8_t *p, size_t n, const char *k, int *out) {
  (void)p; (void)n; (void)k; (void)out;
  return 0;
}
int edr_local_evidence_cache_record_command_result(const char *id, const char *type,
    const char *status, int execution, int code, const char *detail, const char *artifacts) {
  (void)id; (void)type; (void)status; (void)execution; (void)code;
  (void)detail; (void)artifacts;
  return 0;
}

static size_t stub_tree_enum(uint32_t root_pid, uint64_t root_creation,
                             EdrProcessTreeNodeSpec *out, size_t max_nodes) {
  (void)root_pid;
  (void)root_creation;
  assert(max_nodes >= 2u);
  out[0].pid = 7001u;
  out[0].process_creation_filetime_100ns = kChild1Ctime;
  out[1].pid = 7002u;
  out[1].process_creation_filetime_100ns = kChild2Ctime;
  return 2u;
}

static void wr_u16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
}
static void wr_u32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v & 0xffu);
  p[1] = (uint8_t)((v >> 8) & 0xffu);
  p[2] = (uint8_t)((v >> 16) & 0xffu);
  p[3] = (uint8_t)((v >> 24) & 0xffu);
}

typedef struct TestPeMem {
  const uint8_t *buf;
  size_t len;
  uint8_t patched_fn[32];
  uint32_t fn_rva;
  int patch_active;
} TestPeMem;

static int test_read_pe_mem(void *ctx, uint32_t rva, uint8_t *out, size_t len) {
  TestPeMem *pm = (TestPeMem *)ctx;
  if (pm->patch_active && rva == pm->fn_rva && len <= sizeof(pm->patched_fn)) {
    memcpy(out, pm->patched_fn, len);
    return 0;
  }
  if ((size_t)rva + len > pm->len) return -1;
  memcpy(out, pm->buf + rva, len);
  return 0;
}

static void test_capability_manifest_and_contracts(void) {
  char entries[2048];
  assert(edr_response_capability_manifest_json(1, 1, entries, sizeof(entries)) > 0);
  char full[2400];
  snprintf(full, sizeof(full), "{%s\"ok\":true}", entries);
  cJSON *root = cJSON_Parse(full);
  assert(root != NULL);
  assert(cJSON_GetObjectItemCaseSensitive(root, "kill_process_tree") != NULL);
  assert(cJSON_GetObjectItemCaseSensitive(root, "block_hash") != NULL);
  assert(cJSON_GetObjectItemCaseSensitive(root, "rtr_process_inspect") != NULL);
  cJSON_Delete(root);

  char reason[192];
  const char *valid_tree =
      "{\"pid\":7000,\"process_creation_filetime_100ns\":\"134170000000000100\",\"max_nodes\":32}";
  assert(edr_command_contract_validate("kill_process_tree", (const uint8_t *)valid_tree,
                                       strlen(valid_tree), reason, sizeof(reason)) == 1);

  const char *valid_bh =
      "{\"sha256\":\"9adef73a6255f6bcb203e84cbe9304d000f3c5354d3d7bf3fc3b2a0128b624c3\","
      "\"policy_version\":\"v5.0\",\"ttl_seconds\":3600}";
  assert(edr_command_contract_validate("block_hash", (const uint8_t *)valid_bh,
                                       strlen(valid_bh), reason, sizeof(reason)) == 1);

  const char *bad_bh = "{\"sha256\":\"not-a-hash\"}";
  assert(edr_command_contract_validate("block_hash", (const uint8_t *)bad_bh,
                                       strlen(bad_bh), reason, sizeof(reason)) == 0);

  const char *valid_insp = "{\"pid\":1234}";
  assert(edr_command_contract_validate("rtr_process_inspect", (const uint8_t *)valid_insp,
                                       strlen(valid_insp), reason, sizeof(reason)) == 1);
}

static void test_private_dir(char dir[512]) {
#ifdef _WIN32
  char tmp[MAX_PATH];
  assert(GetTempPathA(sizeof(tmp), tmp));
  assert(GetTempFileNameA(tmp, "edr", 0, dir));
  assert(DeleteFileA(dir) && CreateDirectoryA(dir, NULL));
#else
  const char *tmp = getenv("TMPDIR");
  int n = snprintf(dir, 512, "%s/edr-v5.XXXXXX", tmp && tmp[0] ? tmp : "/tmp");
  assert(n > 0 && n < 512);
  assert(mkdtemp(dir) != NULL);
#endif
}

static void test_kill_process_tree_and_block_hash(void) {
  char dir[512];
  test_private_dir(dir);
  char db_path[640], inbox_dir[640], hb_path[640], lock_path[680];
  snprintf(db_path, sizeof(db_path), "%s/state.jsonl", dir);
  snprintf(inbox_dir, sizeof(inbox_dir), "%s/inbox", dir);
  snprintf(hb_path, sizeof(hb_path), "%s/hash_blocklist.json", dir);
  snprintf(lock_path, sizeof(lock_path), "%s.lock", db_path);

  test_env("EDR_COMMAND_STATE_DB", db_path);
  test_env("EDR_COMMAND_INBOX_DIR", inbox_dir);
  test_env("EDR_CMD_ENABLED", "1");
  test_env("EDR_CMD_KILL_ALLOWLIST", "7000,7001,7002");

  s_kill_count = 0u;
  edr_command_set_tree_enumerator_for_test(stub_tree_enum);
  const char *tree_pl = "{\"pid\":7000,\"process_creation_filetime_100ns\":\"134170000000000100\"}";
  int retry = 0;
  EdrCommandStateRecord dup;
  assert(edr_command_state_store_inbox("cmd-tree-1", "kill_process_tree",
                                       (const uint8_t *)tree_pl, strlen(tree_pl), NULL) == 0);
  assert(edr_command_state_begin("cmd-tree-1", "kill_process_tree", NULL, &retry, &dup) >= 0);
  assert(edr_command_kill_process_tree("cmd-tree-1", (const uint8_t *)tree_pl,
                                       strlen(tree_pl), NULL) == EdrCmdExecOk);
  edr_command_set_tree_enumerator_for_test(NULL);
  /* Bottom-up verification: 7002 -> 7001 -> 7000 */
  assert(s_kill_count == 3u);
  assert(s_kill_order[0] == 7002u && s_kill_order[1] == 7001u && s_kill_order[2] == 7000u);

  EdrCommandStateRecord recs[8];
  int cnt = edr_command_state_collect_pending(recs, 8);
  int found_tree = 0;
  for (int i = 0; i < cnt; i++) {
    if (strcmp(recs[i].command_id, "cmd-tree-1") == 0) {
      cJSON *d = cJSON_Parse(recs[i].detail);
      assert(d != NULL);
      assert(strcmp(cJSON_GetObjectItem(d, "schema")->valuestring, "edr.process_tree_response.v1") == 0);
      assert((int)cJSON_GetObjectItem(d, "killed_count")->valuedouble == 3);
      assert(cJSON_IsTrue(cJSON_GetObjectItem(d, "enforcement_verified")));
      cJSON_Delete(d);
      found_tree = 1;
    }
  }
  assert(found_tree == 1);

  /* block_hash + detection_decision P0 hook + unblock_hash */
  assert(edr_hash_blocklist_init(hb_path) == 0);
  edr_hash_blocklist_clear_for_test();
  const char *bh_pl =
      "{\"sha256\":\"9ADEF73A6255F6BCB203E84CBE9304D000F3C5354D3D7BF3FC3B2A0128B624C3\","
      "\"policy_version\":\"p0-v5\",\"rule_id\":\"BLK-9ADE\"}";
  assert(edr_command_state_store_inbox("cmd-bh-1", "block_hash",
                                       (const uint8_t *)bh_pl, strlen(bh_pl), NULL) == 0);
  assert(edr_command_state_begin("cmd-bh-1", "block_hash", NULL, &retry, &dup) >= 0);
  assert(edr_command_block_hash("cmd-bh-1", (const uint8_t *)bh_pl,
                                strlen(bh_pl), NULL) == EdrCmdExecOk);
  assert(edr_hash_blocklist_count() == 1u);

  EdrBehaviorRecord br;
  EdrDetectionDecision dec;
  memset(&br, 0, sizeof(br));
  snprintf(br.process_name, sizeof(br.process_name), "%s", "evil_loader.exe");
  snprintf(br.exe_hash, sizeof(br.exe_hash), "%s",
           "9adef73a6255f6bcb203e84cbe9304d000f3c5354d3d7bf3fc3b2a0128b624c3");
  br.priority = 3u;
  br.event_time_ns = (int64_t)time(NULL) * 1000000000LL;
  edr_detection_decision_evaluate(&br, &dec);
  assert(br.priority == 0u);
  assert(dec.confidence >= 0.99f);
  assert(strstr(dec.reason, "sha256_blocklist_hit") != NULL);

  const char *ubh_pl =
      "{\"sha256\":\"9adef73a6255f6bcb203e84cbe9304d000f3c5354d3d7bf3fc3b2a0128b624c3\"}";
  assert(edr_command_state_store_inbox("cmd-ubh-1", "unblock_hash",
                                       (const uint8_t *)ubh_pl, strlen(ubh_pl), NULL) == 0);
  assert(edr_command_state_begin("cmd-ubh-1", "unblock_hash", NULL, &retry, &dup) >= 0);
  assert(edr_command_unblock_hash("cmd-ubh-1", (const uint8_t *)ubh_pl,
                                  strlen(ubh_pl), NULL) == EdrCmdExecOk);
  assert(edr_hash_blocklist_count() == 0u);
  edr_hash_blocklist_shutdown();

  (void)remove(db_path);
  (void)remove(lock_path);
  (void)remove(hb_path);
#ifndef _WIN32
  (void)rmdir(inbox_dir);
  (void)rmdir(dir);
#endif
}

static void test_pmfe_export_diff_pe64(void) {
  /* Build a minimal 8KB PE32+ image with 1 section (.edata/.text mapped identity RVA==FileOff). */
  uint8_t pe[4096];
  memset(pe, 0, sizeof(pe));
  pe[0] = 'M'; pe[1] = 'Z';
  wr_u32(pe + 0x3Cu, 0x80u);
  memcpy(pe + 0x80u, "PE\0\0", 4u);
  wr_u16(pe + 0x80u + 4u, 0x8664u); /* AMD64 */
  wr_u16(pe + 0x80u + 6u, 1u);      /* NumberOfSections */
  wr_u16(pe + 0x80u + 20u, 0xF0u);  /* SizeOfOptionalHeader (PE32+) */
  uint32_t opt = 0x80u + 24u;
  wr_u16(pe + opt, 0x020Bu);        /* PE32+ magic */
  wr_u32(pe + opt + 112u, 0x1000u); /* Export Directory RVA */
  wr_u32(pe + opt + 116u, 0x0100u); /* Export Directory Size */
  uint32_t sec = opt + 0xF0u;
  memcpy(pe + sec, ".edata\0\0", 8u);
  wr_u32(pe + sec + 8u, 0x0800u);   /* VirtualSize */
  wr_u32(pe + sec + 12u, 0x1000u);  /* VirtualAddress - oops make RVA=0x0400 fit cleanly! */
  /* Use RVA 0x0400 == FileOffset 0x0400 so VA=0x0400, RawPtr=0x0400 */
  wr_u32(pe + opt + 112u, 0x0400u);
  wr_u32(pe + sec + 8u, 0x0C00u);
  wr_u32(pe + sec + 12u, 0x0400u);
  wr_u32(pe + sec + 16u, 0x0C00u);  /* SizeOfRawData */
  wr_u32(pe + sec + 20u, 0x0400u);  /* PointerToRawData */

  /* Export Directory at 0x0400 */
  uint32_t exp = 0x0400u;
  wr_u32(pe + exp + 20u, 1u);       /* NumberOfFunctions */
  wr_u32(pe + exp + 24u, 1u);       /* NumberOfNames */
  wr_u32(pe + exp + 28u, 0x0440u);  /* AddressOfFunctions */
  wr_u32(pe + exp + 32u, 0x0450u);  /* AddressOfNames */
  wr_u32(pe + exp + 36u, 0x0460u);  /* AddressOfNameOrdinals */
  wr_u32(pe + 0x0440u, 0x0500u);    /* AmsiScanBuffer RVA = 0x0500 */
  wr_u32(pe + 0x0450u, 0x0480u);    /* Name RVA */
  wr_u16(pe + 0x0460u, 0u);         /* Ord 0 */
  memcpy(pe + 0x0480u, "AmsiScanBuffer", 15u);

  /* Clean function prologue at 0x0500: sub rsp, 0x28; xor eax, eax; ret */
  static const uint8_t clean_code[16] = {
      0x48, 0x83, 0xEC, 0x28, 0x45, 0x33, 0xC9, 0x48,
      0x85, 0xD2, 0x74, 0x10, 0x33, 0xC0, 0x48, 0x83};
  memcpy(pe + 0x0500u, clean_code, sizeof(clean_code));

  TestPeMem mem = {pe, sizeof(pe), {0}, 0x0500u, 0};
  EdrPmfeExportHookDiff diffs[4];
  assert(edr_pmfe_scan_module_exports_memory(pe, sizeof(pe), "C:\\Windows\\System32\\amsi.dll",
                                             test_read_pe_mem, &mem, diffs, 4u) == 0);

  /* Now patch memory with mov eax, 0x80070057; ret (B8 57 00 07 80 C3) */
  memcpy(mem.patched_fn, pe + 0x0500u, 32u);
  mem.patched_fn[0] = 0xB8u;
  mem.patched_fn[1] = 0x57u;
  mem.patched_fn[2] = 0x00u;
  mem.patched_fn[3] = 0x07u;
  mem.patched_fn[4] = 0x80u;
  mem.patched_fn[5] = 0xC3u;
  mem.patch_active = 1;

  int nd = edr_pmfe_scan_module_exports_memory(pe, sizeof(pe), "C:\\Windows\\System32\\amsi.dll",
                                               test_read_pe_mem, &mem, diffs, 4u);
  assert(nd == 1);
  assert(strcmp(diffs[0].symbol_name, "AmsiScanBuffer") == 0);
  assert(strcmp(diffs[0].classification, "amsi_ret_e_invalidarg") == 0);
  assert(diffs[0].first_diff_offset == 0u);
  assert(strncmp(diffs[0].patched_hex, "b857000780c3", 12u) == 0);
}

static void test_process_inspect_and_amsi_context(void) {
  char insp[4096];
  assert(edr_process_inspect_json((uint32_t)test_getpid(), 0u, insp, sizeof(insp)) == 0);
  assert(strstr(insp, "\"schema\":\"edr.process_inspect.v1\"") != NULL);

  edr_amsi_etw_context_reset();
  assert(edr_amsi_etw_record(4200u, 1001ULL, 32768u, "PowerShell_5.1",
                             "C:\\Temp\\evil.ps1", "deadbeef01",
                             "[Ref].Assembly.GetType('AmsiUtils')") == 0);
  assert(edr_amsi_etw_correlate_ps4104(4200u, 1001ULL, "{sb-111}", "IEX ...AmsiUtils") == 0);
  /* PID reuse with different creation timestamp must NOT match generation 1001 */
  assert(edr_amsi_etw_correlate_ps4104(4200u, 2002ULL, "{sb-222}", "benign") == 1);

  EdrAmsiEtwObservation obs;
  assert(edr_amsi_etw_lookup(4200u, 1001ULL, &obs) == 0);
  assert(obs.has_ps4104_match == 1u);
  assert(strcmp(obs.script_block_id, "{sb-111}") == 0);
  assert(edr_amsi_etw_lookup(4200u, 2002ULL, &obs) != 0);

  /* A new observation in the same process must never borrow the previous
   * script's association, optional text or hash. */
  assert(edr_amsi_etw_record(4200u, 1001ULL, 0u, NULL, "b.txt", "digest-b", "beta") == 0);
  assert(edr_amsi_etw_lookup(4200u, 1001ULL, &obs) == 0);
  assert(!obs.has_ps4104_match && !obs.script_block_id[0] && !obs.app_name[0]);
  assert(strcmp(obs.script_hash, "digest-b") == 0 && strcmp(obs.snippet_preview, "beta") == 0);
  assert(edr_amsi_etw_correlate_ps4104(4200u, 1001ULL, "", "beta") < 0);
  assert(edr_amsi_etw_correlate_ps4104(4200u, 1001ULL, "{sb-222}", "beta") == 0);
  assert(edr_amsi_etw_record(4200u, 1001ULL, 1u, "test", "", NULL, NULL) == 0);
  assert(edr_amsi_etw_lookup(4200u, 1001ULL, &obs) == 0);
  assert(obs.amsi_result == 1u && !obs.content_name[0] && !obs.script_hash[0]);
  assert(!obs.snippet_preview[0] && !obs.script_block_id[0] && !obs.has_ps4104_match);
  edr_amsi_etw_context_reset();
  assert(edr_amsi_etw_correlate_ps4104(4200u, 1001ULL, "{early}", "alpha") == 1);
  assert(edr_amsi_etw_record(4200u, 1001ULL, 0u, "test", "a.txt", "digest-a", "alpha") == 0);
  char json[2048];
  assert(edr_amsi_etw_format_json(4200u, 1001ULL, json, sizeof(json)) > 0);
  assert(strstr(json, "\"has_ps4104_match\":false") && !strstr(json, "{early}"));
  edr_amsi_etw_context_reset();
}

static void test_adwin_and_encrypted_sidecar(void) {
  char dir[512], ev_path[640], bl_path[640];
  test_private_dir(dir);
  snprintf(ev_path, sizeof(ev_path), "%s/test_v5_enc_ev.db", dir);
  snprintf(bl_path, sizeof(bl_path), "%s/local_baseline.db", dir);

  test_env("EDR_BASELINE_KEY_HEX",
           "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff");
  assert(edr_local_baseline_runtime_init(ev_path, "adwin-enc-cohort") == 0);
  int64_t now_ns = (int64_t)time(NULL) * 1000000000LL;
  EdrBaselineObservation obs;
  EdrBaselineVerdict v;
  /* The drift cases have nonzero IOA and must never train the engine. */
  memset(&obs, 0, sizeof(obs));
  obs.event_ns = now_ns - 1000000000LL;
  obs.child_family_hash = 42u;
  obs.signer_trusted = 1u;
  assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  for (int i = 0; i < 40; i++) {
    memset(&obs, 0, sizeof(obs));
    obs.event_ns = now_ns + (int64_t)i * 1000000000LL;
    obs.hard_ioa_score = (i < 16) ? 0.05f : 0.90f;
    obs.signer_trusted = 1u;
    assert(edr_local_baseline_runtime_evaluate(&obs, &v) == 0);
  }
  EdrLocalBaselineRuntimeStats st;
  assert(edr_local_baseline_runtime_get_stats(&st) == 0);
  assert(st.sidecar_open && st.sidecar_encrypted);
  assert(st.last_adwin_delta > 0.0f);

  char snap[2048];
  assert(edr_local_baseline_runtime_snapshot_json(snap, sizeof(snap)) == 0);
  assert(strstr(snap, "\"adwin_delta\":") != NULL);
  assert(strstr(snap, "\"adwin_threshold\":") != NULL);
  assert(strstr(snap, "\"sidecar_encrypted\":true") != NULL);

  edr_local_baseline_runtime_shutdown();
  assert(edr_local_baseline_runtime_init(ev_path, "adwin-enc-cohort") == 0);
  EdrLocalBaselineRuntimeStats loaded;
  assert(edr_local_baseline_runtime_get_stats(&loaded) == 0);
  assert(loaded.sidecar_open && loaded.sidecar_encrypted);
  assert(st.matured_count == 1 && loaded.matured_count == st.matured_count);
  edr_local_baseline_runtime_shutdown();
  test_env("EDR_BASELINE_KEY_HEX", "");
  assert(edr_baseline_legacy_preflight(ev_path) == 1);
  /* The read-only WAL probe may leave its empty shared-memory pair. */
  char aux[660];
  snprintf(aux, sizeof(aux), "%s-wal", bl_path);
  assert(remove(aux) == 0 || errno == ENOENT);
  snprintf(aux, sizeof(aux), "%s-shm", bl_path);
  assert(remove(aux) == 0 || errno == ENOENT);
  assert(remove(bl_path) == 0);
  assert(edr_baseline_legacy_preflight(ev_path) == 0);
#ifdef _WIN32
  assert(RemoveDirectoryA(dir));
#else
  assert(rmdir(dir) == 0);
#endif
}

int main(void) {
  test_capability_manifest_and_contracts();
  test_kill_process_tree_and_block_hash();
  test_pmfe_export_diff_pe64();
  test_process_inspect_and_amsi_context();
  test_adwin_and_encrypted_sidecar();
  puts("all native v5 capability tests passed");
  return 0;
}
