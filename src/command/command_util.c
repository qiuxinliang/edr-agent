#include "edr/command_util.h"
#include "edr/command_cancel.h"
#include "edr/command_state.h"
#include "edr/config.h"
#include "edr/forensic_result_contract.h"
#include "edr/ingest_http.h"
#include "edr/shell_exec.h"
#include "edr/transport_v2.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <sched.h>
#include <stdatomic.h>
#endif

unsigned long g_cmd_handled;
unsigned long g_cmd_rejected;
unsigned long g_cmd_exec_ok;
unsigned long g_cmd_exec_fail;

static const EdrConfig *s_bound_cfg;
static int s_worker_reporting = -1, s_worker_dangerous = -1;
void edr_command_bind_worker_context(int allow_dangerous,int report_pending) {
  s_worker_dangerous=allow_dangerous!=0;s_worker_reporting=report_pending!=0;
}
static int command_report_configured(void) {
  return s_worker_reporting<0 ? edr_ingest_http_configured() : s_worker_reporting;
}
#ifdef _MSC_VER
static __declspec(thread) char s_active_command_type[64];
#else
static _Thread_local char s_active_command_type[64];
#endif
static const char *command_response_status_label(EdrCommandExecutionStatus st);

static void command_apply_cancel_override(const char *cmd_id,
                                          EdrCommandExecutionStatus *st,
                                          int *exit_code, const char **detail,
                                          const char **response_status,
                                          char *cancel_detail,
                                          size_t cancel_detail_cap) {
  if (!cmd_id || !st || !exit_code || !detail || !response_status ||
      !cancel_detail || cancel_detail_cap == 0u ||
      !edr_command_cancel_requested(cmd_id) || *exit_code == 130 ||
      (*response_status && strcmp(*response_status, "cancelled") == 0)) {
    return;
  }
  snprintf(cancel_detail, cancel_detail_cap,
           "cancellation requested while action was running; backend returned status=%s exit=%d detail=%.1200s",
           command_response_status_label(*st), *exit_code,
           *detail ? *detail : "");
  *st = EdrCmdExecFailed;
  *exit_code = 130;
  *detail = cancel_detail;
  *response_status = "cancelled";
}

void edr_command_bind_config(const struct EdrConfig *cfg) { s_bound_cfg = cfg; }

void edr_command_set_active_type(const char *command_type) {
  snprintf(s_active_command_type, sizeof(s_active_command_type), "%s", command_type ? command_type : "");
}

const struct EdrConfig *edr_command_get_config(void) { return s_bound_cfg; }

int edr_command_streq(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }

int edr_command_terminal_allows_cancel_override(
    int authoritative_terminal_acked, int exit_code,
    const char *response_status) {
  if (authoritative_terminal_acked || exit_code == 130) return 0;
  return !response_status || strcmp(response_status, "cancelled") != 0;
}

int edr_command_dangerous_enabled(void) {
  if(s_worker_dangerous>=0)return s_worker_dangerous;
  const char *e = getenv("EDR_CMD_ENABLED");
  if (e && e[0] == '1') {
    return 1;
  }
  if (e && e[0] == '0') {
    return 0;
  }
  e = getenv("EDR_CMD_DANGEROUS");
  if (e && e[0] == '1') {
    return 1;
  }
  if (e && e[0] == '0') {
    return 0;
  }
  /* fail-safe 默认:未显式开启则禁止高危指令（与原 command_stub.c 语义一致）。 */
  if (s_bound_cfg && s_bound_cfg->command.allow_dangerous) {
    return 1;
  }
  return 0;
}

int edr_command_rtq_readonly_enabled(void) {
  const char *e = getenv("EDR_RTQ_READONLY_ENABLED");
  if (e && e[0] == '1') {
    return 1;
  }
  if (e && e[0] == '0') {
    return 0;
  }
  if (edr_command_dangerous_enabled()) {
    return 1;
  }
  if (s_bound_cfg) {
    return s_bound_cfg->command.allow_rtq_readonly ? 1 : 0;
  }
  return 1;
}

int edr_command_lifecycle_maintenance_enabled(void) {
  const char *e = getenv("EDR_LIFECYCLE_MAINTENANCE_ENABLED");
  if (e && e[0] == '1') return 1;
  if (e && e[0] == '0') return 0;
  return s_bound_cfg && s_bound_cfg->command.allow_lifecycle_maintenance;
}

int edr_command_kill_pid_allowed(long pid) {
  const char *list = getenv("EDR_CMD_KILL_ALLOWLIST");
  if (!list || !list[0]) {
    return 1;
  }
  char buf[1024];
  size_t n = strlen(list);
  if (n >= sizeof(buf)) {
    n = sizeof(buf) - 1u;
  }
  memcpy(buf, list, n);
  buf[n] = 0;
  char *p = buf;
  while (p && *p) {
    char *comma = strchr(p, ',');
    if (comma) {
      *comma++ = 0;
    }
    while (*p == ' ' || *p == '\t') {
      p++;
    }
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (end != p && v == pid) {
      return 1;
    }
    p = comma;
  }
  return 0;
}

#ifdef _WIN32
static CRITICAL_SECTION s_cmd_audit_lock;
static volatile LONG s_cmd_audit_lock_ready;
static void command_audit_lock(void) {
  LONG state = InterlockedCompareExchange(&s_cmd_audit_lock_ready, 1, 0);
  if (state == 0) {
    InitializeCriticalSection(&s_cmd_audit_lock);
    InterlockedExchange(&s_cmd_audit_lock_ready, 2);
  } else {
    while (InterlockedCompareExchange(&s_cmd_audit_lock_ready, 0, 0) == 1) {
      Sleep(0);
    }
  }
  EnterCriticalSection(&s_cmd_audit_lock);
}
static void command_audit_unlock(void) { LeaveCriticalSection(&s_cmd_audit_lock); }
#else
static atomic_flag s_cmd_audit_lock = ATOMIC_FLAG_INIT;
static void command_audit_lock(void) {
  while (atomic_flag_test_and_set_explicit(&s_cmd_audit_lock, memory_order_acquire)) {
    sched_yield();
  }
}
static void command_audit_unlock(void) {
  atomic_flag_clear_explicit(&s_cmd_audit_lock, memory_order_release);
}
#endif

static uint64_t command_audit_max_bytes(void) {
  const char *raw = getenv("EDR_CMD_AUDIT_MAX_BYTES");
  if (!raw || !raw[0]) {
    return 16ULL * 1024ULL * 1024ULL;
  }
  char *end = NULL;
  unsigned long long v = strtoull(raw, &end, 10);
  if (end == raw || *end != '\0') {
    return 16ULL * 1024ULL * 1024ULL;
  }
  if (v == 0ULL) return 0ULL;
  if (v < 4096ULL) v = 4096ULL;
  if (v > 128ULL * 1024ULL * 1024ULL) v = 128ULL * 1024ULL * 1024ULL;
  return (uint64_t)v;
}

static unsigned command_audit_max_backups(void) {
  const char *raw = getenv("EDR_CMD_AUDIT_MAX_BACKUPS");
  if (!raw || !raw[0]) return 2u;
  char *end = NULL;
  unsigned long v = strtoul(raw, &end, 10);
  if (end == raw || *end != '\0') return 2u;
  if (v < 1u) v = 1u;
  if (v > 5u) v = 5u;
  return (unsigned)v;
}

static void command_audit_rotate_if_needed_locked(const char *ap) {
  uint64_t max_bytes = command_audit_max_bytes();
  if (!ap || !ap[0] || max_bytes == 0ULL) return;
#ifdef _WIN32
  struct __stat64 st;
  if (_stat64(ap, &st) != 0) return;
#else
  struct stat st;
  if (stat(ap, &st) != 0) return;
#endif
  if (st.st_size <= 0 || (uint64_t)st.st_size < max_bytes) return;
  unsigned backups = command_audit_max_backups();
  char src[1100], dst[1100];
  for (unsigned idx = backups; idx >= 1u; --idx) {
    if (idx == 1u) {
      snprintf(src, sizeof(src), "%s", ap);
    } else {
      snprintf(src, sizeof(src), "%s.%u", ap, idx - 1u);
    }
    snprintf(dst, sizeof(dst), "%s.%u", ap, idx);
#ifdef _WIN32
    (void)MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING);
#else
    (void)rename(src, dst);
#endif
  }
}

void edr_command_audit_both(const char *cmd_id, const char *msg) {
  fprintf(stderr, "[command][audit] id=%s %s\n", cmd_id ? cmd_id : "", msg);
  const char *ap = getenv("EDR_CMD_AUDIT_PATH");
  if (!ap || !ap[0]) {
    return;
  }
  time_t t = time(NULL);
#ifdef _WIN32
  struct tm tmst;
  localtime_s(&tmst, &t);
#else
  struct tm tmst;
  localtime_r(&t, &tmst);
#endif
  char ts[40];
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%S", &tmst);
  command_audit_lock();
  command_audit_rotate_if_needed_locked(ap);
  FILE *f = fopen(ap, "a");
  if (f) {
    fprintf(f, "%s id=%s %s\n", ts, cmd_id ? cmd_id : "", msg);
    fclose(f);
  }
  command_audit_unlock();
}

int edr_command_soar_want_report(const EdrSoarCommandMeta *m) {
  const char *a = getenv("EDR_SOAR_REPORT_ALWAYS");
  if (a && a[0] == '1') {
    return 1;
  }
  if (!m) {
    return 0;
  }
  return m->soar_correlation_id[0] || m->playbook_run_id[0];
}

void edr_command_soar_emit(const char *cmd_id, const EdrSoarCommandMeta *sm,
                           EdrCommandExecutionStatus st, int exit_code, const char *detail) {
  char cancel_detail[1536];
  const char *response_status = NULL;
  command_apply_cancel_override(cmd_id, &st, &exit_code, &detail,
                                &response_status, cancel_detail,
                                sizeof(cancel_detail));
  int should_report = edr_command_soar_want_report(sm) ||
                      (cmd_id && strncmp(cmd_id, "cmd_", 4u) == 0);
  if (edr_command_state_finish(cmd_id, s_active_command_type, sm,
                               response_status ? response_status : command_response_status_label(st),
                               (int)st, exit_code, detail ? detail : "", "",
                               should_report && command_report_configured()) == 0) {
    edr_command_state_delete_inbox(cmd_id);
  }
}

static const char *command_response_status_label(EdrCommandExecutionStatus st) {
  switch (st) {
    case EdrCmdExecOk:
      return "ok";
    case EdrCmdExecRejected:
      return "denied";
    case EdrCmdExecFailed:
      return "failed";
    case EdrCmdExecUnknownType:
      return "unknown_type";
    default:
      return "unknown";
  }
}

static int command_emit_always_typed_status(const char *cmd_id, const char *command_type,
                                          const EdrSoarCommandMeta *sm,
                                          EdrCommandExecutionStatus st, int exit_code,
                                          const char *detail, const char *response_status, int once) {
  /* A rejected legacy periodic refresh has a local audit owner, but no
   * signed result recipient. Keep its terminal state out of the send queue. */
  int local_refresh_denial = st == EdrCmdExecRejected && exit_code == 19 &&
      edr_command_streq(command_type, "GET_ATTACK_SURFACE") &&
      cmd_id && strncmp(cmd_id, "auto-", 5u) == 0 && sm &&
      edr_command_streq(sm->initiated_by, "agent_auto") &&
      sm->result_authorization.expires_unix_ms == 0;
  char cancel_detail[1536];
  /* kill_process owns its pre-action cancellation check and structured OS
   * receipt. A late cancellation cannot undo a verified process exit or erase
   * the target identity from that receipt. */
  if (!edr_command_streq(command_type, "kill_process")) {
    command_apply_cancel_override(cmd_id, &st, &exit_code, &detail,
                                  &response_status, cancel_detail,
                                  sizeof(cancel_detail));
  }
  char forensic_detail[8192];
  detail = edr_command_normalize_forensic_result(command_type, st, exit_code, detail,
                                                 forensic_detail, sizeof(forensic_detail));
  edr_command_audit_both(cmd_id, detail);
  int (*finish)(const char *, const char *, const EdrSoarCommandMeta *, const char *,
                int, int, const char *, const char *, int) =
      once ? edr_command_state_finish_once : edr_command_state_finish;
  int state_rc = finish(cmd_id, command_type ? command_type : "", sm,
                               response_status && response_status[0]
                                   ? response_status
                                   : command_response_status_label(st),
                               (int)st, exit_code,
                               detail ? detail : "", "",
                               !local_refresh_denial && command_report_configured());
  if (state_rc >= 0) {
    edr_command_state_delete_inbox(cmd_id);
  } else {
    edr_command_audit_both(cmd_id, state_rc == -2
        ? "conflicting durable terminal command state; existing result and inbox preserved"
        : "terminal command state persist failed; durable inbox retained");
  }
  return state_rc;
}

int edr_command_emit_always_typed_status(const char *cmd_id, const char *command_type,
    const EdrSoarCommandMeta *sm, EdrCommandExecutionStatus st, int exit_code,
    const char *detail, const char *response_status) {
  return command_emit_always_typed_status(cmd_id, command_type, sm, st, exit_code,
                                         detail, response_status, 0);
}

int edr_command_emit_always_typed_status_once(const char *cmd_id, const char *command_type,
    const EdrSoarCommandMeta *sm, EdrCommandExecutionStatus st, int exit_code,
    const char *detail, const char *response_status) {
  return command_emit_always_typed_status(cmd_id, command_type, sm, st, exit_code,
                                         detail, response_status, 1);
}

void edr_command_emit_always_typed(const char *cmd_id, const char *command_type,
                                   const EdrSoarCommandMeta *sm,
                                   EdrCommandExecutionStatus st, int exit_code, const char *detail) {
  edr_command_emit_always_typed_status(cmd_id, command_type, sm, st, exit_code,
                                       detail, NULL);
}

void edr_command_emit_always(const char *cmd_id, const EdrSoarCommandMeta *sm,
                             EdrCommandExecutionStatus st, int exit_code, const char *detail) {
  edr_command_emit_always_typed(cmd_id, s_active_command_type, sm, st, exit_code, detail);
}

int edr_command_parse_pid_json(const uint8_t *p, size_t len, long *out_pid) {
  int pid = -1;
  if (!out_pid || !edr_parse_json_int(p, len, "pid", &pid) || pid <= 0) {
    return -1;
  }
  *out_pid = (long)pid;
  return 0;
}

int edr_command_parse_path_json(const uint8_t *p, size_t len, char *out, size_t outcap) {
  return edr_parse_json_string(p, len, "path", out, outcap) && out[0] ? 0 : -1;
}

int edr_command_parse_server_address_json(const uint8_t *p, size_t len, char *out, size_t outcap) {
  const char *keys[] = {"server_address", "server_addr", "address"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
    if (edr_parse_json_string(p, len, keys[i], out, outcap) && out[0]) {
      return 0;
    }
  }
  return -1;
}

static char s_policy_isolate_allow_cidrs[512];
static char s_policy_isolate_allow_ports[128];

static int isolate_token_is_safe_cidr_or_ip(const char *tok) {
  if (!tok || !tok[0]) return 0;
  if (strcmp(tok, "0.0.0.0/0") == 0 || strcmp(tok, "::/0") == 0 ||
      strcmp(tok, "*") == 0 || strcmp(tok, "0.0.0.0") == 0) {
    return 0;
  }
  if (!strchr(tok, '.') && !strchr(tok, ':')) return 0;
  const char *slash = strchr(tok, '/');
  if (slash && (strcmp(slash, "/0") == 0 || slash[1] == '\0')) return 0;
  for (const char *p = tok; *p; ++p) {
    unsigned char ch = (unsigned char)*p;
    if (!(isxdigit(ch) || ch == '.' || ch == ':' || ch == '/')) return 0;
  }
  return 1;
}

static void isolate_append_unique_tokens(char *dst, size_t dst_cap, const char *raw, int port_mode) {
  if (!dst || dst_cap == 0 || !raw || !raw[0]) return;
  char buf[512];
  snprintf(buf, sizeof(buf), "%s", raw);
  char *cursor = buf;
  while (*cursor) {
    while (*cursor == ',' || *cursor == ';' || *cursor == ' ' || *cursor == '\t') cursor++;
    if (!*cursor) break;
    char *start = cursor;
    while (*cursor && *cursor != ',' && *cursor != ';' && *cursor != ' ' && *cursor != '\t') cursor++;
    if (*cursor) *cursor++ = '\0';
    if (port_mode) {
      char *endptr = NULL;
      long port = strtol(start, &endptr, 10);
      if (!endptr || *endptr != '\0' || port < 1 || port > 65535) continue;
    } else if (!isolate_token_is_safe_cidr_or_ip(start)) {
      continue;
    }
    if (strstr(dst, start) != NULL) {
      size_t slen = strlen(start);
      int dup = 0;
      const char *scan = dst;
      while ((scan = strstr(scan, start)) != NULL) {
        int left_ok = (scan == dst || scan[-1] == ',');
        int right_ok = (scan[slen] == '\0' || scan[slen] == ',');
        if (left_ok && right_ok) { dup = 1; break; }
        scan += slen;
      }
      if (dup) continue;
    }
    size_t cur_len = strlen(dst);
    size_t add_len = strlen(start) + (cur_len ? 1u : 0u);
    if (cur_len + add_len >= dst_cap) continue;
    if (cur_len > 0) strncat(dst, ",", dst_cap - cur_len - 1u);
    strncat(dst, start, dst_cap - strlen(dst) - 1u);
  }
}

void edr_command_merge_isolate_allowlist(const char *ctrl_addrs, const char *ctrl_ports,
                                         const char *policy_cidrs, const char *policy_ports,
                                         char *out_addrs, size_t out_addrs_cap,
                                         char *out_ports, size_t out_ports_cap) {
  if (out_addrs && out_addrs_cap > 0) {
    out_addrs[0] = '\0';
    if (ctrl_addrs && ctrl_addrs[0]) {
      snprintf(out_addrs, out_addrs_cap, "%s", ctrl_addrs);
    }
    isolate_append_unique_tokens(out_addrs, out_addrs_cap, policy_cidrs, 0);
  }
  if (out_ports && out_ports_cap > 0) {
    out_ports[0] = '\0';
    if (ctrl_ports && ctrl_ports[0]) {
      snprintf(out_ports, out_ports_cap, "%s", ctrl_ports);
    }
    isolate_append_unique_tokens(out_ports, out_ports_cap, policy_ports, 1);
  }
}

int edr_command_set_isolate_policy_allowlist(const char *cidrs, const char *ports) {
  s_policy_isolate_allow_cidrs[0] = '\0';
  s_policy_isolate_allow_ports[0] = '\0';
  if (cidrs && cidrs[0]) {
    isolate_append_unique_tokens(s_policy_isolate_allow_cidrs, sizeof(s_policy_isolate_allow_cidrs), cidrs, 0);
  }
  if (ports && ports[0]) {
    isolate_append_unique_tokens(s_policy_isolate_allow_ports, sizeof(s_policy_isolate_allow_ports), ports, 1);
  }
  return 0;
}

const char *edr_command_get_isolate_policy_cidrs(void) {
  if (s_policy_isolate_allow_cidrs[0]) return s_policy_isolate_allow_cidrs;
  if (s_bound_cfg && s_bound_cfg->command.isolate_allow_cidrs[0]) return s_bound_cfg->command.isolate_allow_cidrs;
  return "";
}

const char *edr_command_get_isolate_policy_ports(void) {
  if (s_policy_isolate_allow_ports[0]) return s_policy_isolate_allow_ports;
  if (s_bound_cfg && s_bound_cfg->command.isolate_allow_ports[0]) return s_bound_cfg->command.isolate_allow_ports;
  return "";
}
