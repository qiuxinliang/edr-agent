#include "edr/command.h"
#include "edr/command_cancel.h"
#include "edr/command_util.h"
#include "edr/policy_v2.h"
#include "edr/process_generation.h"
#include "cJSON.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#include <tlhelp32.h>
#elif defined(__linux__)
#include <dirent.h>
#include <unistd.h>
#endif

static int auto_contain_is_kill_tree(void) {
  const char *m = edr_policy_v2_ransomware_auto_contain_mode();
  return m && (strcmp(m, "kill_tree") == 0 || strcmp(m, "kill_tree_isolate") == 0);
}

static int auto_contain_is_isolate(void) {
  const char *value = getenv("EDR_RANSOM_AUTO_ISOLATE");
  const char *m = edr_policy_v2_ransomware_auto_contain_mode();
  return (value && strcmp(value, "1") == 0) ||
         (m && strcmp(m, "kill_tree_isolate") == 0) ||
         edr_policy_v2_mode_for_category("impact") == EDR_POLICY_MODE_BLOCK;
}

int edr_ransom_auto_response_enabled(void) {
  return auto_contain_is_isolate() || auto_contain_is_kill_tree();
}

static int auto_terminate_enabled(void) {
  const char *value = getenv("EDR_RANSOM_AUTO_TERMINATE");
  return value && strcmp(value, "1") == 0;
}

static EdrCommandExecutionStatus process_result(const char *id, const EdrSoarCommandMeta *meta,
    uint32_t pid, uint64_t creation, EdrCommandExecutionStatus status, int exit_code,
    const char *reason) {
  /* Reasons are owned by this module/process_generation, never target input.
   * Keep identity as a decimal string so JSON consumers cannot round uint64. */
  char detail[768];
  int verified = status == EdrCmdExecOk && strcmp(reason, "process_exit_verified") == 0;
  snprintf(detail, sizeof(detail),
      "{\"schema\":\"edr.process_response.v1\",\"action\":\"kill_process\","
      "\"pid\":%u,\"process_creation_filetime_100ns\":\"%llu\","
      "\"reason\":\"%s\",\"enforcement_verified\":%s}",
      (unsigned)pid, (unsigned long long)creation, reason, verified ? "true" : "false");
  int persisted = edr_command_emit_always_typed_status(id, "kill_process", meta, status, exit_code, detail,
      exit_code == 130 ? "cancelled" : status == EdrCmdExecOk ? "ok" : status == EdrCmdExecRejected ? "denied" : "failed");
  return persisted == 0 ? status : EdrCmdExecFailed;
}

EdrCommandExecutionStatus edr_command_kill_process(const char *id,
    const uint8_t *payload, size_t payload_len, const EdrSoarCommandMeta *meta) {
  char reason[160] = {0};
  uint64_t creation = 0;
  uint32_t pid = 0;
  cJSON *root = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
  const cJSON *pid_value = cJSON_GetObjectItemCaseSensitive(root, "pid");
  const cJSON *creation_value = cJSON_GetObjectItemCaseSensitive(root, "process_creation_filetime_100ns");
  if (cJSON_IsNumber(pid_value) && pid_value->valuedouble > 0 &&
      pid_value->valuedouble <= 2147483647.0 &&
      (double)(uint32_t)pid_value->valuedouble == pid_value->valuedouble) {
    pid = (uint32_t)pid_value->valuedouble;
  }
  if (cJSON_IsString(creation_value) && creation_value->valuestring[0] &&
      strspn(creation_value->valuestring, "0123456789") == strlen(creation_value->valuestring)) {
    errno = 0;
    creation = strtoull(creation_value->valuestring, NULL, 10);
    if (errno) creation = 0;
  }
  cJSON_Delete(root);
  if (!pid || !creation) {
    return process_result(id, meta, pid, creation, EdrCmdExecRejected, 2, "observed_process_identity_required");
  }
  int automatic = meta && strcmp(meta->initiated_by, "agent_auto") == 0 &&
      id && strncmp(id, "auto-ransom-", 12u) == 0;
  if (!edr_command_dangerous_enabled() ||
      (automatic && (!edr_ransom_auto_response_enabled() || !auto_terminate_enabled()))) {
    return process_result(id, meta, pid, creation, EdrCmdExecRejected, 1, "policy_disabled");
  }
  if (pid <= 4u || !edr_command_kill_pid_allowed((long)pid)) {
    return process_result(id, meta, pid, creation, EdrCmdExecRejected, 7, "protected_or_disallowed_process");
  }
  if (edr_command_cancel_requested(id)) {
    return process_result(id, meta, pid, creation, EdrCmdExecFailed, 130, "cancelled_before_execution");
  }
  int ok = edr_process_terminate_checked(pid, creation, 5000u, reason, sizeof(reason));
  if (ok && strcmp(reason, "process_exit_verified") == 0) {
    return process_result(id, meta, pid, creation, EdrCmdExecOk, 0, reason);
  }
  /* An already absent PID is a no-op, not evidence that we stopped encryption. */
  int denied = strcmp(reason, "process_already_gone") == 0 ||
      strcmp(reason, "process_generation_mismatch") == 0 ||
      strcmp(reason, "invalid_or_self_process_target") == 0 ||
      strcmp(reason, "protected_process_target") == 0 ||
      strcmp(reason, "verified_termination_unsupported_platform") == 0;
  return process_result(id, meta, pid, creation, denied ? EdrCmdExecRejected : EdrCmdExecFailed,
      denied ? 7 : 4, reason[0] ? reason : "process_termination_unverified");
}

static EdrProcessTreeEnumFn s_tree_enum_test_fn = NULL;

void edr_command_set_tree_enumerator_for_test(EdrProcessTreeEnumFn fn) {
  s_tree_enum_test_fn = fn;
}

static size_t append_tree_node_unique(EdrProcessTreeNodeSpec *nodes, size_t count, size_t max_nodes,
                                      uint32_t pid, uint64_t creation) {
  if (count >= max_nodes || !pid || !creation) return count;
  for (size_t i = 0u; i < count; i++) {
    if (nodes[i].pid == pid && nodes[i].process_creation_filetime_100ns == creation) return count;
  }
  nodes[count].pid = pid;
  nodes[count].process_creation_filetime_100ns = creation;
  return count + 1u;
}

#ifdef _WIN32
static size_t discover_windows_tree(uint32_t root_pid, uint64_t root_creation,
                                    EdrProcessTreeNodeSpec *nodes, size_t count, size_t max_nodes) {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return count;
  typedef struct {
    uint32_t pid;
    uint32_t ppid;
    uint64_t creation;
  } ProcEntry;
  ProcEntry entries[512];
  size_t n_entries = 0u;
  PROCESSENTRY32W pe;
  memset(&pe, 0, sizeof(pe));
  pe.dwSize = sizeof(pe);
  if (Process32FirstW(snap, &pe)) {
    do {
      if (n_entries >= 512u) break;
      if (pe.th32ProcessID <= 4u) continue;
      uint64_t ctime = 0u;
      HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
      if (h) {
        EdrLiveProcessGeneration live = {0};
        if (edr_process_generation_query_live(h, &live, NULL, 0) && live.pid == pe.th32ProcessID)
          ctime = live.creation_filetime_100ns;
        CloseHandle(h);
      }
      entries[n_entries].pid = (uint32_t)pe.th32ProcessID;
      entries[n_entries].ppid = (uint32_t)pe.th32ParentProcessID;
      entries[n_entries].creation = ctime;
      n_entries++;
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);

  /* BFS downward from root_pid ensuring child creation >= parent creation to avoid PID reuse. */
  size_t scan_idx = 0u;
  while (scan_idx < count && count < max_nodes) {
    uint32_t cur_pid = nodes[scan_idx].pid;
    uint64_t cur_ctime = nodes[scan_idx].process_creation_filetime_100ns;
    for (size_t i = 0u; i < n_entries && count < max_nodes; i++) {
      if (entries[i].ppid == cur_pid && entries[i].creation >= cur_ctime && entries[i].creation >= root_creation) {
        count = append_tree_node_unique(nodes, count, max_nodes, entries[i].pid, entries[i].creation);
      }
    }
    scan_idx++;
  }
  return count;
}
#elif defined(__linux__)
static uint64_t linux_read_btime_s(void) {
  FILE *fp = fopen("/proc/stat", "r");
  if (!fp) return 0u;
  char line[256];
  uint64_t btime = 0u;
  while (fgets(line, sizeof(line), fp) != NULL) {
    if (strncmp(line, "btime ", 6) == 0) {
      btime = strtoull(line + 6, NULL, 10);
      break;
    }
  }
  fclose(fp);
  return btime;
}

static uint64_t linux_convert_starttime(uint64_t ticks, long clk_tck,
                                        uint64_t btime_s, uint64_t ref_unit) {
  if (!ticks) return 0u;
  if (ref_unit >= UINT64_C(116444736000000000) && clk_tck > 0 && btime_s > 0u) {
    uint64_t start_ns = (ticks / (uint64_t)clk_tck) * UINT64_C(1000000000) +
                        ((ticks % (uint64_t)clk_tck) * UINT64_C(1000000000)) / (uint64_t)clk_tck;
    return (btime_s + UINT64_C(11644473600)) * UINT64_C(10000000) + start_ns / 100u;
  }
  if (ref_unit >= UINT64_C(1000000000) && clk_tck > 0) {
    return (ticks / (uint64_t)clk_tck) * UINT64_C(1000000000) +
           ((ticks % (uint64_t)clk_tck) * UINT64_C(1000000000)) / (uint64_t)clk_tck;
  }
  return ticks;
}

static size_t discover_linux_tree(uint32_t root_pid, uint64_t root_creation,
                                  EdrProcessTreeNodeSpec *nodes, size_t count, size_t max_nodes) {
  DIR *dir = opendir("/proc");
  if (!dir) return count;
  long clk_tck = sysconf(_SC_CLK_TCK);
  uint64_t btime_s = linux_read_btime_s();
  uint64_t tol = (root_creation >= UINT64_C(116444736000000000)) ? UINT64_C(20000000) : 0u;
  typedef struct {
    uint32_t pid;
    uint32_t ppid;
    uint64_t creation;
  } ProcEntry;
  ProcEntry entries[512];
  size_t n_entries = 0u;
  struct dirent *de;
  while ((de = readdir(dir)) != NULL && n_entries < 512u) {
    char *end = NULL;
    long p = strtol(de->d_name, &end, 10);
    if (!end || *end != '\0' || p <= 1L) continue;
    char stat_path[64];
    snprintf(stat_path, sizeof(stat_path), "/proc/%ld/stat", p);
    FILE *fp = fopen(stat_path, "r");
    if (!fp) continue;
    char buf[512];
    size_t got = fread(buf, 1, sizeof(buf) - 1u, fp);
    fclose(fp);
    if (got == 0u) continue;
    buf[got] = '\0';
    char *rp = strrchr(buf, ')');
    if (!rp || rp[1] != ' ') continue;
    char *tok = rp + 2;
    /* field 3 = state, 4 = ppid, 22 = starttime */
    unsigned field = 3u;
    uint32_t ppid = 0u;
    uint64_t starttime = 0u;
    char *save = NULL;
    for (char *part = strtok_r(tok, " ", &save); part && field <= 22u;
         part = strtok_r(NULL, " ", &save), field++) {
      if (field == 4u) ppid = (uint32_t)strtoul(part, NULL, 10);
      else if (field == 22u) starttime = strtoull(part, NULL, 10);
    }
    if (ppid > 0u) {
      entries[n_entries].pid = (uint32_t)p;
      entries[n_entries].ppid = ppid;
      entries[n_entries].creation = linux_convert_starttime(starttime, clk_tck, btime_s, root_creation);
      n_entries++;
    }
  }
  closedir(dir);

  size_t scan_idx = 0u;
  while (scan_idx < count && count < max_nodes) {
    uint32_t cur_pid = nodes[scan_idx].pid;
    uint64_t cur_ctime = nodes[scan_idx].process_creation_filetime_100ns;
    for (size_t i = 0u; i < n_entries && count < max_nodes; i++) {
      if (entries[i].ppid == cur_pid &&
          entries[i].creation + tol >= cur_ctime &&
          entries[i].creation + tol >= root_creation) {
        count = append_tree_node_unique(nodes, count, max_nodes, entries[i].pid, entries[i].creation);
      }
    }
    scan_idx++;
  }
  return count;
}
#endif

static EdrCommandExecutionStatus tree_result(const char *id, const EdrSoarCommandMeta *meta,
    uint32_t root_pid, uint64_t creation, size_t killed, size_t failed, size_t skipped,
    EdrCommandExecutionStatus status, int exit_code, const char *reason) {
  char detail[768];
  int verified = (status == EdrCmdExecOk && killed > 0u && failed == 0u);
  snprintf(detail, sizeof(detail),
      "{\"schema\":\"edr.process_tree_response.v1\",\"action\":\"kill_process_tree\","
      "\"root_pid\":%u,\"process_creation_filetime_100ns\":\"%llu\","
      "\"killed_count\":%zu,\"failed_count\":%zu,\"skipped_count\":%zu,"
      "\"reason\":\"%s\",\"enforcement_verified\":%s}",
      (unsigned)root_pid, (unsigned long long)creation, killed, failed, skipped,
      reason ? reason : "", verified ? "true" : "false");
  int persisted = edr_command_emit_always_typed_status(id, "kill_process_tree", meta, status, exit_code, detail,
      exit_code == 130 ? "cancelled" : status == EdrCmdExecOk ? "ok" : status == EdrCmdExecRejected ? "denied" : "failed");
  return persisted == 0 ? status : EdrCmdExecFailed;
}

EdrCommandExecutionStatus edr_command_kill_process_tree(const char *id,
    const uint8_t *payload, size_t payload_len, const EdrSoarCommandMeta *meta) {
  uint32_t root_pid = 0u;
  uint64_t root_creation = 0u;
  size_t max_nodes = 64u;
  EdrProcessTreeNodeSpec nodes[64];
  memset(nodes, 0, sizeof(nodes));
  size_t node_count = 0u;

  cJSON *root = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
  const cJSON *pid_val = cJSON_GetObjectItemCaseSensitive(root, "pid");
  const cJSON *crt_val = cJSON_GetObjectItemCaseSensitive(root, "process_creation_filetime_100ns");
  const cJSON *max_val = cJSON_GetObjectItemCaseSensitive(root, "max_nodes");
  const cJSON *desc = cJSON_GetObjectItemCaseSensitive(root, "descendants");

  if (cJSON_IsNumber(pid_val) && pid_val->valuedouble > 0 &&
      pid_val->valuedouble <= 2147483647.0 &&
      (double)(uint32_t)pid_val->valuedouble == pid_val->valuedouble) {
    root_pid = (uint32_t)pid_val->valuedouble;
  }
  if (cJSON_IsString(crt_val) && crt_val->valuestring[0] &&
      strspn(crt_val->valuestring, "0123456789") == strlen(crt_val->valuestring)) {
    errno = 0;
    root_creation = strtoull(crt_val->valuestring, NULL, 10);
    if (errno) root_creation = 0u;
  }
  if (cJSON_IsNumber(max_val) && max_val->valuedouble >= 1 && max_val->valuedouble <= 64) {
    max_nodes = (size_t)max_val->valuedouble;
  }
  node_count = append_tree_node_unique(nodes, node_count, max_nodes, root_pid, root_creation);
  if (cJSON_IsArray(desc)) {
    const cJSON *item = NULL;
    cJSON_ArrayForEach(item, desc) {
      if (node_count >= max_nodes) break;
      const cJSON *dp = cJSON_GetObjectItemCaseSensitive(item, "pid");
      const cJSON *dc = cJSON_GetObjectItemCaseSensitive(item, "process_creation_filetime_100ns");
      uint32_t c_pid = 0u;
      uint64_t c_crt = 0u;
      if (cJSON_IsNumber(dp) && dp->valuedouble > 0 && dp->valuedouble <= 2147483647.0) {
        c_pid = (uint32_t)dp->valuedouble;
      }
      if (cJSON_IsString(dc) && dc->valuestring[0] &&
          strspn(dc->valuestring, "0123456789") == strlen(dc->valuestring)) {
        c_crt = strtoull(dc->valuestring, NULL, 10);
      }
      node_count = append_tree_node_unique(nodes, node_count, max_nodes, c_pid, c_crt);
    }
  }
  cJSON_Delete(root);

  if (!root_pid || !root_creation) {
    return tree_result(id, meta, root_pid, root_creation, 0u, 0u, 0u,
                       EdrCmdExecRejected, 2, "observed_process_identity_required");
  }
  if (!edr_command_dangerous_enabled()) {
    return tree_result(id, meta, root_pid, root_creation, 0u, 0u, 0u,
                       EdrCmdExecRejected, 1, "policy_disabled");
  }
  {
    int automatic = meta && strcmp(meta->initiated_by, "agent_auto") == 0 &&
        id && strncmp(id, "auto-ransom-", 12u) == 0;
    if (automatic && !auto_contain_is_kill_tree()) {
      return tree_result(id, meta, root_pid, root_creation, 0u, 0u, 0u,
                         EdrCmdExecRejected, 1, "policy_disabled");
    }
  }
  if (root_pid <= 4u || !edr_command_kill_pid_allowed((long)root_pid)) {
    return tree_result(id, meta, root_pid, root_creation, 0u, 0u, 1u,
                       EdrCmdExecRejected, 7, "protected_or_disallowed_process");
  }

  if (s_tree_enum_test_fn) {
    EdrProcessTreeNodeSpec extra[64];
    size_t n_extra = s_tree_enum_test_fn(root_pid, root_creation, extra, 64u);
    for (size_t i = 0u; i < n_extra && node_count < max_nodes; i++) {
      node_count = append_tree_node_unique(nodes, node_count, max_nodes,
                                           extra[i].pid, extra[i].process_creation_filetime_100ns);
    }
  }
#ifdef _WIN32
  else {
    node_count = discover_windows_tree(root_pid, root_creation, nodes, node_count, max_nodes);
  }
#elif defined(__linux__)
  else {
    node_count = discover_linux_tree(root_pid, root_creation, nodes, node_count, max_nodes);
  }
#endif

  /* Terminate bottom-up: descendants first, root process last. */
  size_t killed = 0u, failed = 0u, skipped = 0u;
  char last_reason[160] = "process_tree_exit_verified";
  for (size_t rev = node_count; rev > 0u; rev--) {
    const EdrProcessTreeNodeSpec *n = &nodes[rev - 1u];
    if (edr_command_cancel_requested(id)) {
      return tree_result(id, meta, root_pid, root_creation, killed, failed, skipped,
                         EdrCmdExecFailed, 130, "cancelled_during_tree_termination");
    }
    if (n->pid <= 4u || !edr_command_kill_pid_allowed((long)n->pid)) {
      skipped++;
      continue;
    }
    char reason[160] = {0};
    int ok = edr_process_terminate_checked(n->pid, n->process_creation_filetime_100ns,
                                           5000u, reason, sizeof(reason));
    if (ok && strcmp(reason, "process_exit_verified") == 0) {
      killed++;
    } else if (strcmp(reason, "process_already_gone") == 0 ||
               strcmp(reason, "protected_process_target") == 0 ||
               strcmp(reason, "invalid_or_self_process_target") == 0 ||
               strcmp(reason, "process_generation_mismatch") == 0) {
      skipped++;
      snprintf(last_reason, sizeof(last_reason), "%s", reason);
    } else {
      failed++;
      if (reason[0]) snprintf(last_reason, sizeof(last_reason), "%s", reason);
    }
  }
  if (killed > 0u && failed == 0u) {
    return tree_result(id, meta, root_pid, root_creation, killed, failed, skipped,
                       EdrCmdExecOk, 0, "process_tree_exit_verified");
  }
  int denied = (killed == 0u && failed == 0u);
  return tree_result(id, meta, root_pid, root_creation, killed, failed, skipped,
                     denied ? EdrCmdExecRejected : EdrCmdExecFailed,
                     denied ? 7 : 4, last_reason);
}

void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) {
  if (!record || !edr_ransom_auto_response_enabled()) return;
  EdrSoarCommandMeta meta;
  memset(&meta, 0, sizeof(meta));
  snprintf(meta.soar_correlation_id, sizeof(meta.soar_correlation_id), "%s", record->event_id);
  snprintf(meta.playbook_run_id, sizeof(meta.playbook_run_id), "%s", "ransom-auto");
  snprintf(meta.initiated_by, sizeof(meta.initiated_by), "%s", "agent_auto");
  meta.deadline_ms = 30000u;
  uint64_t creation = record->process_creation_filetime_100ns;
  /* The Linux file audit parent snapshot qualifies display evidence only. */
  if (record->linux_audit_mutation &&
      strcmp(record->process_generation_source, "linux_procfs_start_ticks") == 0)
    creation = 0u;
  /* Missing identity gets a rejection tied to this evidence occurrence, never
   * a live PID lookup that could silently bind to a replacement process. */
  uint64_t identity = creation ? creation : (uint64_t)record->event_time_ns;
  char id[128], payload[128];
  if (auto_contain_is_kill_tree() && record->pid > 4u) {
    snprintf(id, sizeof(id), "auto-ransom-%u-%llu-terminate", (unsigned)record->pid, (unsigned long long)identity);
    snprintf(meta.idempotency_key, sizeof(meta.idempotency_key), "%s", id);
    snprintf(meta.playbook_step_id, sizeof(meta.playbook_step_id), "%s", "terminate");
    snprintf(payload, sizeof(payload), "{\"pid\":%u,\"process_creation_filetime_100ns\":\"%llu\"}",
        (unsigned)record->pid, (unsigned long long)creation);
    edr_command_on_internal_envelope(id, "kill_process_tree", (const uint8_t *)payload, strlen(payload), &meta);
  } else if (auto_terminate_enabled() && record->pid > 4u) {
    snprintf(id, sizeof(id), "auto-ransom-%u-%llu-terminate", (unsigned)record->pid, (unsigned long long)identity);
    snprintf(meta.idempotency_key, sizeof(meta.idempotency_key), "%s", id);
    snprintf(meta.playbook_step_id, sizeof(meta.playbook_step_id), "%s", "terminate");
    /* Missing identity follows the same durable admission and receipt path;
     * the handler rejects it before touching any process. */
    snprintf(payload, sizeof(payload), "{\"pid\":%u,\"process_creation_filetime_100ns\":\"%llu\"}",
        (unsigned)record->pid, (unsigned long long)creation);
    edr_command_on_internal_envelope(id, "kill_process", (const uint8_t *)payload, strlen(payload), &meta);
  }
  if (auto_contain_is_isolate()) {
    snprintf(id, sizeof(id), "auto-ransom-%u-%llu-isolate", (unsigned)record->pid, (unsigned long long)identity);
    snprintf(meta.idempotency_key, sizeof(meta.idempotency_key), "%s", id);
    snprintf(meta.playbook_step_id, sizeof(meta.playbook_step_id), "%s", "isolate");
    edr_command_on_internal_envelope(id, "isolate_host", (const uint8_t *)"{}", 2u, &meta);
  }
}
