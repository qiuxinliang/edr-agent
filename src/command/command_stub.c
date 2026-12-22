#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif

/* §8 响应指令执行器 — HTTPS control 分发；高危操作需 EDR_CMD_ENABLED=1；AVE 见 ave_* */

#ifdef _MSC_VER
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _CRT_NONSTDC_NO_WARNINGS
#define _CRT_NONSTDC_NO_WARNINGS
#endif
#endif

#include "edr/attack_surface_report.h"
#include "edr/agent_update_command.h"
#include "edr/agent_lifecycle_command.h"
#include "edr/command.h"
#include "command_upload_outbox.h"
#include "edr/storage_reservation.h"
#include "edr/command_cancel.h"
#include "edr/command_contract.h"
#include "alert_window_scope.h"
#include "baseline_alert_scope.h"
#include "edr/command_executor.h"
#include "edr/command_registry.h"
#include "edr/command_state.h"
#include "edr/command_signature.h"
#include "edr/command_util.h"
#include "edr/deep_collector.h"
#include "edr/ave.h"
#include "edr/ave_sdk.h"
#include "edr/local_baseline_sidecar.h"
#include "../core/agent_storage_footprint.h"
#include "edr/config.h"
#include "edr/error.h"
#include "edr/egress_request_policy.h"
#include "edr/event_batch.h"
#include "edr/forensic_result_contract.h"
#include "edr/ingest_http.h"
#include "edr/local_evidence_cache.h"
#include "edr/pmfe.h"
#include "edr/policy_v2.h"
#include "edr/preprocess.h"
#include "edr/response.h"
#include "edr/response_utils.h"
#include "edr/hash_blocklist.h"
#include "edr/process_inspect.h"
#include "edr/process_generation.h"
#include "edr/resource.h"
#include "edr/time_util.h"
#include "edr/transport_v2.h"
#include "edr/self_protect.h"
#include "edr/sha256.h"
#include "edr/shell_exec.h"
#include "edr/shell_session.h"
#include "cJSON.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* MSVC 无 POSIX strcasecmp:映射到 _stricmp(POSIX 编译时此宏不生效)。 */
#ifdef _WIN32
#define strcasecmp _stricmp
#endif

#if defined(EDR_HAVE_OPENSSL_HTTP) || defined(EDR_HAVE_OPENSSL_FL)
#define EDR_HAVE_COMMAND_SIGNATURE_OPENSSL 1
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#endif

#ifdef _WIN32
#include <windows.h>
#include <sddl.h>
#include <tlhelp32.h>
#include <winevt.h>
#include <wintrust.h>
#include <softpub.h>
#include <mscat.h>
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#pragma comment(lib, "wintrust.lib")
#else
#include <arpa/inet.h>
#include <dirent.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>
#include <pthread.h>
#endif

static unsigned long s_handled;
static unsigned long s_unknown;
static unsigned long s_rejected;
static unsigned long s_exec_ok;
static unsigned long s_exec_fail;
#ifdef _MSC_VER
static __declspec(thread) char s_active_command_type[96];
#else
static _Thread_local char s_active_command_type[96];
#endif

static void command_set_active_type_owned(const char *command_type) {
  snprintf(s_active_command_type, sizeof(s_active_command_type), "%s",
           command_type ? command_type : "");
  edr_command_set_active_type(s_active_command_type);
}
/* PMFE workers must not perform transport I/O. Keep terminal results until
 * the normal command poll loop can persist and emit them. */
#define PMFE_COMPLETION_CAP 32
typedef struct {
  int used;
  char command_id[96];
  uint32_t pid;
  int scan_status;
  char detail[1200];
  EdrPmfeScanResult result;
  EdrPmfeCommandContext context;
} PmfeCompletion;
static PmfeCompletion s_pmfe_completions[PMFE_COMPLETION_CAP];
#ifdef _WIN32
static CRITICAL_SECTION s_pmfe_completion_lock;
static volatile LONG s_pmfe_completion_lock_ready;
static void pmfe_completion_lock_init(void) {
  LONG state = InterlockedCompareExchange(&s_pmfe_completion_lock_ready, 1, 0);
  if (state == 0) {
    InitializeCriticalSection(&s_pmfe_completion_lock);
    InterlockedExchange(&s_pmfe_completion_lock_ready, 2);
  } else {
    while (InterlockedCompareExchange(&s_pmfe_completion_lock_ready, 0, 0) == 1) {
      Sleep(0);
    }
  }
}
static void pmfe_completion_lock(void) {
  pmfe_completion_lock_init();
  EnterCriticalSection(&s_pmfe_completion_lock);
}
static void pmfe_completion_unlock(void) { LeaveCriticalSection(&s_pmfe_completion_lock); }
#else
static pthread_mutex_t s_pmfe_completion_lock = PTHREAD_MUTEX_INITIALIZER;
static void pmfe_completion_lock(void) { pthread_mutex_lock(&s_pmfe_completion_lock); }
static void pmfe_completion_unlock(void) { pthread_mutex_unlock(&s_pmfe_completion_lock); }
#endif

#ifdef _WIN32
static CRITICAL_SECTION s_delivery_health_lock;
static volatile LONG s_delivery_health_lock_ready;
static void delivery_health_lock_init(void) {
  LONG state = InterlockedCompareExchange(&s_delivery_health_lock_ready, 1, 0);
  if (state == 0) {
    InitializeCriticalSection(&s_delivery_health_lock);
    InterlockedExchange(&s_delivery_health_lock_ready, 2);
  } else {
    while (InterlockedCompareExchange(&s_delivery_health_lock_ready, 0, 0) == 1) {
      Sleep(0);
    }
  }
}
static void delivery_health_lock(void) {
  delivery_health_lock_init();
  EnterCriticalSection(&s_delivery_health_lock);
}
static void delivery_health_unlock(void) { LeaveCriticalSection(&s_delivery_health_lock); }
#else
static pthread_mutex_t s_delivery_health_lock = PTHREAD_MUTEX_INITIALIZER;
static void delivery_health_lock(void) { pthread_mutex_lock(&s_delivery_health_lock); }
static void delivery_health_unlock(void) { pthread_mutex_unlock(&s_delivery_health_lock); }
#endif

static int64_t command_now_ms(void);
static uint64_t command_monotonic_ms(void);
static int file_exists_c(const char *path);

static EdrCommandDeliveryHealth s_delivery_health;
static int64_t s_upload_outbox_next_retry_ms;
static uint32_t s_upload_outbox_fail_streak;
static int64_t s_result_outbox_next_flush_ms;
static int64_t s_compact_next_allowed_ms;

static void command_result_outbox_allow_flush(void) {
  delivery_health_lock();
  s_result_outbox_next_flush_ms = 0;
  delivery_health_unlock();
}

static uint32_t command_u32_env_clamped(const char *name, uint32_t defv, uint32_t minv, uint32_t maxv) {
  const char *e = getenv(name);
  uint32_t v = defv;
  if (e && e[0]) {
    unsigned long parsed = strtoul(e, NULL, 10);
    if (parsed > 0ul) {
      v = (uint32_t)parsed;
    }
  }
  if (v < minv) {
    v = minv;
  }
  if (v > maxv) {
    v = maxv;
  }
  return v;
}

static uint32_t command_elapsed_ms_u32(uint64_t start_ms) {
  uint64_t now = command_monotonic_ms();
  uint64_t elapsed = now > start_ms ? now - start_ms : 0u;
  return elapsed > 0xFFFFFFFFULL ? 0xFFFFFFFFu : (uint32_t)elapsed;
}

static void command_update_max_u32(uint32_t value, uint32_t *max_value) {
  if (max_value && value > *max_value) {
    *max_value = value;
  }
}

static void delivery_health_upload_backoff_skipped(void) {
  delivery_health_lock();
  s_delivery_health.upload_skipped_backoff++;
  delivery_health_unlock();
}

static int delivery_health_upload_locally_paused(int64_t now_ms) {
  delivery_health_lock();
  int paused=s_upload_outbox_next_retry_ms>now_ms;
  if(paused)s_delivery_health.upload_skipped_backoff++;
  delivery_health_unlock();
  return paused;
}

static void delivery_health_upload_attempted(void) {
  delivery_health_lock();
  s_delivery_health.upload_attempted++;
  delivery_health_unlock();
}

static void delivery_health_upload_result(int succeeded,int local_retry,int64_t now_ms) {
  delivery_health_lock();
  if(succeeded)s_delivery_health.upload_succeeded++;
  else s_delivery_health.upload_failed++;
  if (succeeded && !local_retry) {
    s_upload_outbox_fail_streak = 0u;
    s_upload_outbox_next_retry_ms = 0;
  } else {
    s_upload_outbox_fail_streak++;
    uint32_t base_s = command_u32_env_clamped("EDR_UPLOAD_OUTBOX_RETRY_BACKOFF_S",
                                               60u, 10u, 3600u);
    uint32_t cap_s = command_u32_env_clamped("EDR_UPLOAD_OUTBOX_MAX_BACKOFF_S",
                                              900u, base_s, 86400u);
    uint32_t mult = s_upload_outbox_fail_streak > 5u ? 5u : s_upload_outbox_fail_streak;
    uint64_t backoff_s = (uint64_t)base_s * (uint64_t)(mult ? mult : 1u);
    if (backoff_s > cap_s) {
      backoff_s = cap_s;
    }
    /* Normal remote failures own durable per-file schedules. Retain the
     * existing volatile brake only when local receipt/schedule persistence
     * failed, so an unavailable disk cannot cause a rapid uncertain retry. */
    s_upload_outbox_next_retry_ms = local_retry ? now_ms + (int64_t)backoff_s * 1000LL : 0;
  }
  delivery_health_unlock();
}

static void delivery_health_upload_pending(uint32_t pending_seen) {
  delivery_health_lock();
  s_delivery_health.upload_pending_seen = pending_seen;
  s_delivery_health.upload_fail_streak = s_upload_outbox_fail_streak;
  s_delivery_health.upload_next_retry_unix_ms = s_upload_outbox_next_retry_ms;
  delivery_health_unlock();
}

static int streq(const char *a, const char *b) { return a && b && strcmp(a, b) == 0; }

/* Command and forensic output are evidence.  Never hand a prefix to a shell,
 * state store, or caller as if it were the complete value. */
static int command_bounded_cstr_len(const char *source, size_t source_cap, size_t *length_out) {
  size_t length = 0u;
  if (!source || !length_out || source_cap == 0u) {
    return 0;
  }
  while (length < source_cap && source[length]) {
    length++;
  }
  if (length == source_cap) {
    return 0;
  }
  *length_out = length;
  return 1;
}

static int command_copy_bounded_cstr_exact(char *out, size_t out_cap,
                                           const char *source, size_t source_cap) {
  size_t length = 0u;
  if (!out || out_cap == 0u ||
      !command_bounded_cstr_len(source, source_cap, &length) || length >= out_cap) {
    if (out && out_cap > 0u) {
      out[0] = '\0';
    }
    return 0;
  }
  memcpy(out, source, length + 1u);
  return 1;
}

/* The parts passed here are locally constructed C strings. */
static int command_join_cstrs(char *out, size_t out_cap,
                              const char *const *parts, size_t part_count) {
  size_t used = 0u;
  if (!out || out_cap == 0u || !parts) {
    return 0;
  }
  out[0] = '\0';
  for (size_t i = 0u; i < part_count; i++) {
    size_t length;
    if (!parts[i]) {
      return 0;
    }
    length = strlen(parts[i]);
    if (length > out_cap - 1u - used) {
      out[0] = '\0';
      return 0;
    }
    memcpy(out + used, parts[i], length);
    used += length;
  }
  out[used] = '\0';
  return 1;
}

static int dangerous_enabled(void) {
  return edr_command_dangerous_enabled();
}

static void audit_both(const char *cmd_id, const char *msg) {
  fprintf(stderr, "[command][audit] id=%s %s\n", cmd_id ? cmd_id : "", msg);
  const char *ap = getenv("EDR_CMD_AUDIT_PATH");
  if (!ap || !ap[0]) {
    return;
  }
  FILE *f = fopen(ap, "a");
  if (!f) {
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
  fprintf(f, "%s id=%s %s\n", ts, cmd_id ? cmd_id : "", msg);
  fclose(f);
}

static int soar_want_report(const EdrSoarCommandMeta *m) {
  const char *a = getenv("EDR_SOAR_REPORT_ALWAYS");
  if (a && a[0] == '1') {
    return 1;
  }
  if (!m) {
    return 0;
  }
  return m->soar_correlation_id[0] || m->playbook_run_id[0];
}

static int command_should_report(const char *cmd_id, const char *command_type,
                                 const EdrSoarCommandMeta *m, int execution_status,
                                 int exit_code) {
  /* Upgrade command IDs use agent_update_, not cmd_. Only an admission
   * rejection with an authenticated result purpose opts into this exception. */
  if (execution_status == EdrCmdExecRejected && exit_code == 19 &&
      cmd_id && command_type && !strcmp(command_type, "agent_update") && m &&
      !strcmp(m->result_authorization.command_id, cmd_id) &&
      !strcmp(m->result_authorization.command_type, command_type) &&
      m->result_authorization.expires_unix_ms > 0) return 1;
  if (soar_want_report(m)) {
    return 1;
  }
  return cmd_id && strncmp(cmd_id, "cmd_", 4u) == 0;
}

static const char *response_status_label(EdrCommandExecutionStatus st) {
  switch (st) {
    case EdrCmdExecOk:
      return "ok";
    case EdrCmdExecRejected:
      return "denied";
    case EdrCmdExecFailed:
      return "failed";
    case EdrCmdExecUnknownType:
      return "failed";
    default:
      return "failed";
  }
}

static void json_escape_to(char *dst, size_t cap, const char *s) {
  if (!dst || cap == 0u) {
    return;
  }
  size_t o = 0;
  dst[o++] = '"';
  if (!s) {
    s = "";
  }
  for (; *s && o + 2u < cap; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      dst[o++] = '\\';
      dst[o++] = (char)c;
    } else if (c == '\n') {
      dst[o++] = '\\';
      dst[o++] = 'n';
    } else if (c == '\r') {
      dst[o++] = '\\';
      dst[o++] = 'r';
    } else if (c == '\t') {
      dst[o++] = '\\';
      dst[o++] = 't';
    } else if (c < 0x20u) {
      if (o + 7u >= cap) {
        break;
      }
      o += (size_t)snprintf(dst + o, cap - o, "\\u%04x", (unsigned)c);
    } else {
      dst[o++] = (char)c;
    }
  }
  if (o + 1u < cap) {
    dst[o++] = '"';
  }
  dst[o < cap ? o : cap - 1u] = '\0';
}

static char *json_escape_alloc_bytes_cmd(const uint8_t *data, size_t len) {
  if (!data && len != 0u) {
    return NULL;
  }
  if (len > (((size_t)-1) - 3u) / 6u) {
    return NULL;
  }
  size_t cap = len * 6u + 3u;
  char *out = (char *)malloc(cap);
  if (!out) {
    return NULL;
  }
  size_t o = 0;
  out[o++] = '"';
  for (size_t i = 0u; i < len; i++) {
    unsigned char c = data[i];
    if (c == '"' || c == '\\') {
      out[o++] = '\\';
      out[o++] = (char)c;
    } else if (c == '\n') {
      out[o++] = '\\';
      out[o++] = 'n';
    } else if (c == '\r') {
      out[o++] = '\\';
      out[o++] = 'r';
    } else if (c == '\t') {
      out[o++] = '\\';
      out[o++] = 't';
    } else if (c < 0x20u) {
      o += (size_t)snprintf(out + o, cap - o, "\\u%04x", (unsigned)c);
    } else {
      out[o++] = (char)c;
    }
  }
  out[o++] = '"';
  out[o] = '\0';
  return out;
}

static char *json_escape_alloc_cmd(const char *s) {
  if (!s) {
    s = "";
  }
  return json_escape_alloc_bytes_cmd((const uint8_t *)s, strlen(s));
}

/* Autorun rows are written to an artifact and optionally inlined.  Allocate
 * their exact JSON representation so a long command line is either complete
 * or rejected by the caller; never emit an apparently complete prefix. */
static char *command_autorun_json_alloc(const char *type, const char *name,
                                        const char *command, const char *location) {
  char *typej = json_escape_alloc_cmd(type);
  char *namej = json_escape_alloc_cmd(name);
  char *commandj = json_escape_alloc_cmd(command);
  char *locationj = json_escape_alloc_cmd(location);
  char *out = NULL;
  if (!typej || !namej || !commandj || !locationj) {
    goto done;
  }
  const char *fields[] = {typej, namej, commandj, locationj};
  size_t need = sizeof("{\"type\":,\"name\":,\"command\":,\"location\":}");
  for (size_t i = 0u; i < sizeof(fields) / sizeof(fields[0]); i++) {
    size_t length = strlen(fields[i]);
    if (length > ((size_t)-1) - need) {
      goto done;
    }
    need += length;
  }
  out = (char *)malloc(need);
  if (out) {
    int written = snprintf(out, need,
                           "{\"type\":%s,\"name\":%s,\"command\":%s,\"location\":%s}",
                           typej, namej, commandj, locationj);
    if (written < 0 || (size_t)written >= need) {
      free(out);
      out = NULL;
    }
  }
done:
  free(typej);
  free(namej);
  free(commandj);
  free(locationj);
  return out;
}

/* True only for a successful, reportable terminal persisted in the outbox. */
static int soar_emit_ex_policy(const char *cmd_id, const EdrSoarCommandMeta *sm,
                                EdrCommandExecutionStatus st, int exit_code,
                                const char *detail, const char *response_status,
                                const char *artifacts,
                                int authoritative_terminal_acked) {
  char cancel_detail[1536];
  if (cmd_id && edr_command_cancel_requested(cmd_id) &&
      edr_command_terminal_allows_cancel_override(
          authoritative_terminal_acked, exit_code, response_status)) {
    snprintf(cancel_detail, sizeof(cancel_detail),
             "cancellation requested while action was running; backend returned status=%s exit=%d detail=%.1200s",
             response_status_label(st), exit_code, detail ? detail : "");
    st = EdrCmdExecFailed;
    exit_code = 130;
    detail = cancel_detail;
    response_status = "cancelled";
  }
  char forensic_detail[8192];
  detail = edr_command_normalize_forensic_result(s_active_command_type, st, exit_code, detail,
                                                 forensic_detail, sizeof(forensic_detail));
  char taskj[300];
  char statusj[96];
  char *detail_json = NULL;
  const char *persist_detail = NULL;
  char *raw = NULL;
  char *err = NULL;
  const char *rstatus = response_status && response_status[0] ? response_status : response_status_label(st);
  const char *artifact_json = artifacts && artifacts[0] ? artifacts : "[]";
  const char *err_text = st == EdrCmdExecOk ? "" : (detail ? detail : response_status_label(st));
  int retryable = (st == EdrCmdExecFailed && exit_code != 1 && exit_code != 2 && exit_code != 7) ? 1 : 0;
  json_escape_to(taskj, sizeof(taskj), cmd_id ? cmd_id : "");
  json_escape_to(statusj, sizeof(statusj), rstatus);
  raw = json_escape_alloc_cmd(detail ? detail : "");
  err = json_escape_alloc_cmd(err_text);
  if (raw && err) {
    size_t need = strlen(taskj) + strlen(statusj) + strlen(artifact_json) +
                  strlen(err) + strlen(raw) + 256u;
    detail_json = (char *)malloc(need);
    if (detail_json) {
      snprintf(detail_json, need,
               "{\"task_id\":%s,\"status\":%s,\"exit_code\":%d,"
               "\"evidence_refs\":[],\"upload_refs\":[],\"artifacts\":%s,\"error\":%s,"
               "\"retryable\":%s,\"raw_detail\":%s}",
               taskj, statusj, exit_code, artifact_json, err,
               retryable ? "true" : "false", raw);
    }
  }
  if (!detail_json) {
    char fallback[4096];
    char small_raw[1800];
    char small_err[1200];
    json_escape_to(small_raw, sizeof(small_raw), detail ? detail : "");
    json_escape_to(small_err, sizeof(small_err), err_text);
    snprintf(fallback, sizeof(fallback),
             "{\"task_id\":%s,\"status\":%s,\"exit_code\":%d,"
             "\"evidence_refs\":[],\"upload_refs\":[],\"artifacts\":[],\"error\":%s,"
             "\"retryable\":%s,\"raw_detail\":%s}",
             taskj, statusj, exit_code, small_err,
             retryable ? "true" : "false", small_raw);
    persist_detail = fallback;
    int report_pending = command_should_report(cmd_id, s_active_command_type, sm, (int)st, exit_code);
    int state_rc = edr_command_state_finish(cmd_id, s_active_command_type,
                                            sm, rstatus, (int)st, exit_code,
                                            persist_detail, artifacts ? artifacts : "",
                                            report_pending);
    if (state_rc == 0) {
      edr_command_state_delete_inbox(cmd_id);
    } else {
      audit_both(cmd_id, "terminal command state persist failed; durable inbox retained");
    }
    free(raw);
    free(err);
    return 0;
  }
  persist_detail = detail_json;
  int report_pending = command_should_report(cmd_id, s_active_command_type, sm, (int)st, exit_code);
  int state_rc = edr_command_state_finish(cmd_id, s_active_command_type,
                                          sm, rstatus, (int)st, exit_code,
                                          persist_detail,
                                          artifacts ? artifacts : "",
                                          report_pending);
  /* The inbox is the crash-recovery record. Delete it only after a terminal
   * result is durably recorded; async forensic commands therefore remain
   * replayable while their collector is running. */
  if (state_rc == 0) {
    edr_command_state_delete_inbox(cmd_id);
  } else {
    audit_both(cmd_id, "terminal command state persist failed; durable inbox retained");
  }
  free(raw);
  free(err);
  free(detail_json);
  return state_rc == 0 && report_pending && st == EdrCmdExecOk && !exit_code;
}

#ifdef __linux__
#include "listener_summary_linux.h"
#endif

static int soar_emit_ex(const char *cmd_id, const EdrSoarCommandMeta *sm,
                         EdrCommandExecutionStatus st, int exit_code,
                         const char *detail, const char *response_status,
                         const char *artifacts) {
  return soar_emit_ex_policy(cmd_id, sm, st, exit_code, detail, response_status,
                             artifacts, 0);
}

static int soar_emit(const char *cmd_id, const EdrSoarCommandMeta *sm, EdrCommandExecutionStatus st,
                     int exit_code, const char *detail) {
  return soar_emit_ex(cmd_id, sm, st, exit_code, detail, NULL, NULL);
}

static int parse_json_string_field(const uint8_t *p, size_t len, const char *key,
                                   char *out, size_t outcap) {
  return edr_parse_json_string(p, len, key, out, outcap) ? 0 : -1;
}

static int parse_json_int_field(const uint8_t *p, size_t len, const char *key, long *out) {
  int value = 0;
  if (!out || !edr_parse_json_int(p, len, key, &value)) {
    return -1;
  }
  *out = (long)value;
  return 0;
}

static int parse_json_bool_field(const uint8_t *p, size_t len, const char *key, int *out) {
  return edr_parse_json_bool(p, len, key, out) ? 0 : -1;
}

static int parse_json_u64_field(const uint8_t *p, size_t len, const char *key,
                                uint64_t *out) {
  char text[64];
  cJSON *root = NULL;
  const cJSON *value = NULL;
  char *end = NULL;
  unsigned long long parsed;
  if (!p || !key || !out) {
    return -1;
  }
  if (edr_parse_json_string(p, len, key, text, sizeof(text))) {
    if (text[0] < '0' || text[0] > '9') {
      return -1;
    }
    errno = 0;
    parsed = strtoull(text, &end, 10);
    if (errno != ERANGE && end != text && *end == '\0' && parsed != 0u) {
      *out = (uint64_t)parsed;
      return 0;
    }
    return -1;
  }
  root = cJSON_ParseWithLength((const char *)p, len);
  value = root ? cJSON_GetObjectItemCaseSensitive(root, key) : NULL;
  /* JSON numbers are parsed as doubles by cJSON.  Values above 2^53 cannot
   * carry an exact process-generation identity; require the wire contract's
   * decimal string form for those values instead of silently rounding a PID
   * lifetime into a different one. */
  if (!cJSON_IsNumber(value) || value->valuedouble <= 0.0 ||
      value->valuedouble > 9007199254740991.0) {
    cJSON_Delete(root);
    return -1;
  }
  parsed = (unsigned long long)value->valuedouble;
  if ((double)parsed != value->valuedouble) {
    cJSON_Delete(root);
    return -1;
  }
  *out = (uint64_t)parsed;
  cJSON_Delete(root);
  return 0;
}

static int parse_pid_json(const uint8_t *p, size_t len, long *out_pid) {
  int pid = -1;
  if (!out_pid || !edr_parse_json_int(p, len, "pid", &pid) || pid <= 0) {
    return -1;
  }
  *out_pid = (long)pid;
  return 0;
}

static void do_telemetry_profile_update(const char *cmd_id, const uint8_t *pl, size_t len,
                                        const EdrSoarCommandMeta *sm) {
  char dict_ver[64] = "";
  char schema_ver[64] = "";
  char profile_id[64] = "";
  char qos_dscp[32] = "";
  char threshold[32] = "";
  long batch_events = 0;
  long flush_s = 0;
  long sampling_pct = 100;
  int h2 = -1;
  int h2_enabled = -1;
  int h2_required = -1;
  int control_h2_enabled = -1;
  int control_h2_required = -1;
  int control_h1_fallback = -1;
  int zstd = -1;
  int control_stream_enabled = -1;
  int long_poll_fallback = -1;
  int report_events_v2_enabled = -1;
  int backpressure = -1;

  (void)parse_json_string_field(pl, len, "dict_ver", dict_ver, sizeof(dict_ver));
  (void)parse_json_string_field(pl, len, "schema_ver", schema_ver, sizeof(schema_ver));
  (void)parse_json_string_field(pl, len, "profile_id", profile_id, sizeof(profile_id));
  (void)parse_json_string_field(pl, len, "qos_dscp", qos_dscp, sizeof(qos_dscp));
  (void)parse_json_string_field(pl, len, "threshold", threshold, sizeof(threshold));
  if (parse_json_int_field(pl, len, "batch_events", &batch_events) != 0) {
    (void)parse_json_int_field(pl, len, "batch_max_events", &batch_events);
  }
  (void)parse_json_int_field(pl, len, "flush_interval_s", &flush_s);
  (void)parse_json_int_field(pl, len, "sampling_pct", &sampling_pct);
  (void)parse_json_bool_field(pl, len, "h2", &h2);
  h2_enabled = h2;
  (void)parse_json_bool_field(pl, len, "http2_enabled", &h2_enabled);
  (void)parse_json_bool_field(pl, len, "h2_required", &h2_required);
  (void)parse_json_bool_field(pl, len, "control_http2_enabled", &control_h2_enabled);
  (void)parse_json_bool_field(pl, len, "control_http2_require", &control_h2_required);
  (void)parse_json_bool_field(pl, len, "control_http1_fallback", &control_h1_fallback);
  (void)parse_json_bool_field(pl, len, "zstd", &zstd);
  (void)parse_json_bool_field(pl, len, "control_stream_enabled", &control_stream_enabled);
  (void)parse_json_bool_field(pl, len, "long_poll_fallback", &long_poll_fallback);
  (void)parse_json_bool_field(pl, len, "report_events_v2_enabled", &report_events_v2_enabled);
  (void)parse_json_bool_field(pl, len, "backpressure_enabled", &backpressure);

  if (batch_events < 0) {
    batch_events = 0;
  }
  if (batch_events > 50000) {
    batch_events = 50000;
  }
  if (flush_s < 0) {
    flush_s = 0;
  }
  if (flush_s > 300) {
    flush_s = 300;
  }
  if (sampling_pct < 1) {
    sampling_pct = 1;
  }
  if (sampling_pct > 100) {
    sampling_pct = 100;
  }

  edr_event_batch_apply_profile((uint32_t)batch_events, (int)flush_s);
  edr_ingest_http_apply_telemetry_profile(dict_ver, schema_ver, profile_id, h2, zstd,
                                          qos_dscp, (unsigned)sampling_pct, threshold,
                                          backpressure);
  edr_ingest_http_apply_transport_flags(h2_enabled, h2_required, control_stream_enabled,
                                        long_poll_fallback, report_events_v2_enabled);
  if (control_h2_enabled < 0) {
    control_h2_enabled = h2_enabled;
  }
  if (control_h2_required < 0) {
    control_h2_required = h2_required;
  }
  if (control_h1_fallback < 0 && control_h2_required >= 0) {
    control_h1_fallback = control_h2_required ? 0 : 1;
  }
  edr_ingest_http_apply_control_transport_flags(control_h2_enabled, control_h2_required,
                                                control_h1_fallback);

  char detail[512];
  snprintf(detail, sizeof(detail),
           "telemetry profile applied profile=%s dict=%s schema=%s batch=%ld flush=%lds sampling=%ld%% dscp=%s backpressure=%s",
           profile_id[0] ? profile_id : "-",
           dict_ver[0] ? dict_ver : "-",
           schema_ver[0] ? schema_ver : "-",
           batch_events, flush_s, sampling_pct,
           qos_dscp[0] ? qos_dscp : "-",
           backpressure == 1 ? "on" : (backpressure == 0 ? "off" : "inherit"));
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

/** payload UTF-8 JSON：`{"path":"C:\\file.exe"}` 或含 `"path":"..."` */
static int parse_path_json(const uint8_t *p, size_t len, char *out, size_t outcap) {
  return parse_json_string_field(p, len, "path", out, outcap);
}

static int parse_server_address_json(const uint8_t *p, size_t len, char *out, size_t outcap) {
  const char *keys[] = {"server_address", "server_addr", "address"};
  for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
    if (edr_parse_json_string(p, len, keys[i], out, outcap) && out[0]) {
      return 0;
    }
  }
  return -1;
}

static int ctx_has(const EdrBehaviorRecord *r, const char *needle) {
  return r && needle && needle[0] && strstr(r->detection_context, needle) != NULL;
}

static int env_truthy_cmd(const char *name) {
  const char *v = getenv(name);
  if (!v || !v[0]) {
    return 0;
  }
  return strcmp(v, "1") == 0 || streq(v, "true") || streq(v, "TRUE") || streq(v, "yes") || streq(v, "on");
}

static int env_falsy_cmd(const char *name) {
  const char *v = getenv(name);
  if (!v || !v[0]) {
    return 0;
  }
  return strcmp(v, "0") == 0 || streq(v, "false") || streq(v, "FALSE") || streq(v, "no") || streq(v, "off");
}

static uint32_t env_u32_cmd(const char *name, uint32_t defv, uint32_t minv, uint32_t maxv) {
  const char *v = getenv(name);
  if (!v || !v[0]) {
    return defv;
  }
  char *end = NULL;
  unsigned long n = strtoul(v, &end, 10);
  if (end == v) {
    return defv;
  }
  if (n < minv) {
    n = minv;
  }
  if (n > maxv) {
    n = maxv;
  }
  return (uint32_t)n;
}

static int auto_recommended_rate_allow(uint32_t pid) {
  static int64_t s_global_last_ms;
  static uint32_t s_last_pid;
  static int64_t s_last_pid_ms;
  static int64_t s_hour_start_ms;
  static uint32_t s_hour_count;
  int64_t now = command_now_ms();
  uint32_t global_cd_s = edr_command_get_config() ? edr_command_get_config()->forensic_auto.cooldown_s : 30u;
  uint32_t pid_cd_s = edr_command_get_config() ? edr_command_get_config()->forensic_auto.per_pid_cooldown_s : 300u;
  uint32_t max_per_hour = edr_command_get_config() ? edr_command_get_config()->forensic_auto.max_per_hour : 20u;
  global_cd_s = env_u32_cmd("EDR_AUTO_RECOMMENDED_FORENSICS_COOLDOWN_S", global_cd_s, 0u, 3600u);
  pid_cd_s = env_u32_cmd("EDR_AUTO_RECOMMENDED_FORENSICS_PER_PID_COOLDOWN_S", pid_cd_s, 0u, 86400u);
  max_per_hour = env_u32_cmd("EDR_AUTO_RECOMMENDED_FORENSICS_MAX_PER_HOUR", max_per_hour, 0u, 10000u);
  if (s_hour_start_ms == 0 || now - s_hour_start_ms >= 3600000LL) {
    s_hour_start_ms = now;
    s_hour_count = 0;
  }
  if (max_per_hour > 0u && s_hour_count >= max_per_hour) {
    return 0;
  }
  if (global_cd_s > 0u && s_global_last_ms > 0 &&
      now - s_global_last_ms < (int64_t)global_cd_s * 1000LL) {
    return 0;
  }
  if (pid != 0u && pid_cd_s > 0u && s_last_pid == pid && s_last_pid_ms > 0 &&
      now - s_last_pid_ms < (int64_t)pid_cd_s * 1000LL) {
    return 0;
  }
  s_global_last_ms = now;
  s_hour_count++;
  if (pid != 0u) {
    s_last_pid = pid;
    s_last_pid_ms = now;
  }
  return 1;
}

static int auto_pmfe_recommended_enabled(void) {
  if (env_falsy_cmd("EDR_AUTO_RECOMMENDED_PMFE")) {
    return 0;
  }
  if (env_truthy_cmd("EDR_AUTO_RECOMMENDED_PMFE")) {
    return 1;
  }
  return edr_pmfe_is_running();
}

int edr_command_dispatch_recommended_forensics(const EdrBehaviorRecord *r) {
  if (!r || !r->detection_context[0] || !ctx_has(r, "\"recommended_forensics\"")) {
    return 0;
  }
  if ((ctx_has(r, "ransom") || ctx_has(r, "T1486") || ctx_has(r, "T1490")) &&
      !edr_policy_v2_ransomware_enabled("forensic")) {
    return 0;
  }
  if (env_falsy_cmd("EDR_AUTO_RECOMMENDED_FORENSICS")) {
    return 0;
  }
  if (edr_command_get_config() && !edr_command_get_config()->forensic_auto.enabled &&
      !env_truthy_cmd("EDR_AUTO_RECOMMENDED_FORENSICS_FORCE")) {
    return 0;
  }
  if (!edr_command_get_config() && !env_truthy_cmd("EDR_AUTO_RECOMMENDED_FORENSICS")) {
    return 0;
  }
  if (!dangerous_enabled()) {
    return 0;
  }
  if (!auto_recommended_rate_allow(r->pid)) {
    return 0;
  }
  EdrSoarCommandMeta sm;
  memset(&sm, 0, sizeof(sm));
  snprintf(sm.soar_correlation_id, sizeof(sm.soar_correlation_id), "%s", "agent_auto_recommended_forensics");
  snprintf(sm.playbook_run_id, sizeof(sm.playbook_run_id), "%s", r->event_id[0] ? r->event_id : "local_event");
  sm.issued_at_unix_ms = (int64_t)time(NULL) * 1000LL;

  int dispatched = 0;
  if (r->pid != 0u && ctx_has(r, "pmfe_scan") && auto_pmfe_recommended_enabled()) {
    char id[96];
    char payload[96];
    snprintf(id, sizeof(id), "auto-pmfe-%s", r->event_id[0] ? r->event_id : "event");
    snprintf(payload, sizeof(payload), "{\"pid\":%u,\"reason\":\"recommended_forensics\"}", (unsigned)r->pid);
    edr_command_on_internal_envelope(id, "pmfe_scan", (const uint8_t *)payload, strlen(payload), &sm);
    dispatched++;
  }

  if (ctx_has(r, "process_tree") || ctx_has(r, "timeline_window") || ctx_has(r, "targeted_files") ||
      ctx_has(r, "webshell_files") || ctx_has(r, "single_process_minidump")) {
    char id[96];
    char payload[4096];
    char ev[192];
    char pname[256];
    char exe[512];
    char cmd[768];
    char file[512];
    char rip[160];
    char rurl[512];
    json_escape_to(ev, sizeof(ev), r->event_id);
    json_escape_to(pname, sizeof(pname), r->process_name);
    json_escape_to(exe, sizeof(exe), r->exe_path);
    json_escape_to(cmd, sizeof(cmd), r->cmdline);
    json_escape_to(file, sizeof(file), r->file_path);
    json_escape_to(rip, sizeof(rip), r->net_dst);
    json_escape_to(rurl, sizeof(rurl), r->dns_query);
    snprintf(id, sizeof(id), "auto-forensic-%s", r->event_id[0] ? r->event_id : "event");
    snprintf(payload, sizeof(payload),
             "{"
             "\"pid\":%u,\"ppid\":%u,\"event_id\":%s,\"process_name\":%s,"
             "\"exe_path\":%s,\"cmdline\":%s,\"file_path\":%s,"
             "\"remote_ip\":%s,\"remote_url\":%s,"
             "\"recommended_from_detection_context\":true,"
             "\"recommended_forensics\":\"%s%s%s%s%s\""
             "}",
             (unsigned)r->pid, (unsigned)r->ppid, ev, pname,
             exe, cmd, file, rip, rurl,
             ctx_has(r, "process_tree") ? "process_tree," : "",
             ctx_has(r, "timeline_window") ? "timeline_window," : "",
             ctx_has(r, "targeted_files") || ctx_has(r, "webshell_files") ? "targeted_files," : "",
             ctx_has(r, "ioc_lookup") ? "ioc_lookup," : "",
             ctx_has(r, "single_process_minidump") ? "single_process_minidump_if_needed" : "");
    edr_command_on_internal_envelope(id, "forensic", (const uint8_t *)payload, strlen(payload), &sm);
    dispatched++;
  }
  return dispatched;
}

static void do_ave_status(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  int mf = 0, nf = 0, rd = 0;
  edr_ave_get_scan_counts(&mf, &nf, &rd);
  char detail[256];
  snprintf(detail, sizeof(detail), "model_files=%d non_dir_files=%d ready=%d", mf, nf, rd);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static const char *ave_verdict_tag(EDRVerdict v) {
  switch (v) {
    case VERDICT_CLEAN:
      return "CLEAN";
    case VERDICT_SUSPICIOUS:
      return "SUSPICIOUS";
    case VERDICT_MALWARE:
      return "MALWARE";
    case VERDICT_TRUSTED_CERT:
      return "TRUSTED_CERT";
    case VERDICT_WHITELISTED:
      return "WHITELISTED";
    case VERDICT_IOC_CONFIRMED:
      return "IOC_CONFIRMED";
    case VERDICT_CERT_REVOKED:
      return "CERT_REVOKED";
    case VERDICT_CERT_TAMPERED:
      return "CERT_TAMPERED";
    case VERDICT_TIMEOUT:
      return "TIMEOUT";
    case VERDICT_ERROR:
      return "ERROR";
    default:
      return "UNKNOWN";
  }
}

static void do_ave_fingerprint(const char *cmd_id, const uint8_t *pl, size_t len,
                                const EdrSoarCommandMeta *sm) {
  char path[4096];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_fingerprint: payload 需 JSON {\"path\":\"...\"}");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 10, "invalid path payload");
    return;
  }
  char hex[32];
  if (edr_ave_file_fingerprint(path, hex, sizeof(hex)) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_fingerprint: 读文件或指纹失败");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 11, "fingerprint failed");
    return;
  }
  char detail[220];
  snprintf(detail, sizeof(detail), "fp=%s", hex);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

/* Keep the published `ave_infer` command name for platform compatibility.
 * Endpoint execution is now the rules/IOC/behavior-heuristic scan path. */
static void do_ave_infer(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  if (!edr_command_get_config()) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: 未绑定配置（内部错误）");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 20, "config not bound");
    return;
  }
  char path[4096];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: payload 需 JSON {\"path\":\"...\"}");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 10, "invalid path payload");
    return;
  }
  AVEScanResult res;
  memset(&res, 0, sizeof(res));
  int ar = AVE_ScanFile(path, &res);
  if (ar == AVE_ERR_NOT_INITIALIZED) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: AVE 未初始化（需先 edr_agent_init）");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 22, "ave not initialized");
    return;
  }
  if (ar == AVE_ERR_FILE_NOT_FOUND) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: 文件不存在");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 23, "file not found");
    return;
  }
  if (ar == AVE_ERR_ACCESS_DENIED) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: 无读取权限");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 24, "access denied");
    return;
  }
  if (ar != AVE_OK) {
    s_exec_fail++;
    audit_both(cmd_id, "ave_infer: 扫描失败");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 21, "scan error");
    return;
  }

  char detail[512];
  snprintf(detail, sizeof(detail),
           "final=%s raw=%s final_conf=%.4f raw_conf=%.4f layer=%.3s sha256=%s dur_ms=%lld",
           ave_verdict_tag(res.final_verdict), ave_verdict_tag(res.raw_ai_verdict),
           (double)res.final_confidence, (double)res.raw_confidence, res.verification_layer, res.sha256,
           (long long)res.scan_duration_ms);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static void do_self_protect_status(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  char detail[512];
  edr_self_protect_format_status(detail, sizeof(detail));
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static void do_pull_local_baseline(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  char detail[4096];
  int rc = edr_local_baseline_runtime_snapshot_json(detail, sizeof(detail));
  s_handled++;
  if (rc == 0) {
    s_exec_ok++;
    audit_both(cmd_id, detail);
    soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
  } else {
    s_exec_fail++;
    audit_both(cmd_id, detail);
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 1, detail);
  }
}

static void do_pull_evidence_cache_profile(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  char detail[12288];
  EdrAgentStorageFootprint fp;
  memset(&fp, 0, sizeof(fp));
  const EdrConfig *cfg = edr_command_get_config();
  edr_agent_storage_footprint_get(cfg, edr_monotonic_ns() / 1000000ULL, 0, &fp);
  int rc = edr_local_evidence_cache_profile_json(
      fp.evidence_bytes, fp.queue_bytes, fp.logs_bytes,
      fp.program_data_other_bytes, fp.total_bytes, fp.truncated,
      detail, sizeof(detail));
  s_handled++;
  if (rc == 0) {
    s_exec_ok++;
    audit_both(cmd_id, "evidence cache profile queried");
    soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
  } else {
    s_exec_fail++;
    snprintf(detail, sizeof(detail), "evidence cache profile unavailable");
    audit_both(cmd_id, detail);
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 1, detail);
  }
}

static void do_pull_alert_baseline(const char *cmd_id, const uint8_t *payload,
                                    size_t len, const EdrSoarCommandMeta *sm) {
  char detail[4096] = {0};
  cJSON *request = edr_egress_parse_purpose_object(payload, len);
  const char *ref = baseline_alert_ref(request);
  int rc;
  if (!ref) {
    rc = -1;
    snprintf(detail, sizeof(detail), "invalid baseline scope");
  } else {
    /* An unsigned compatibility request has no durable signed grant. Never
     * use it to look up an event or write its details into the audit log. */
    const EdrCommandResultAuthorization *auth = sm ? &sm->result_authorization : NULL;
    const EdrConfig *cfg = edr_command_get_config();
    cJSON *contract = auth && memchr(auth->content_contract, 0, sizeof(auth->content_contract))
        ? edr_egress_parse_purpose_object(auth->content_contract, strlen(auth->content_contract)) : NULL;
    const char *bound = baseline_alert_ref(cJSON_GetObjectItemCaseSensitive(contract, "request"));
    const char *schema = window_string(contract, "schema"), *kind = window_string(contract, "kind");
    struct timespec wall;
    int64_t now = timespec_get(&wall, TIME_UTC) == TIME_UTC
                    ? (int64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000 : 0;
    if (!auth || !cfg || !bound || strcmp(ref, bound) || !schema || strcmp(schema, "edr.command.result-purpose.v1") ||
        !kind || strcmp(kind, "typed") || !cmd_id ||
        !memchr(auth->command_id, 0, sizeof(auth->command_id)) || strcmp(auth->command_id, cmd_id) ||
        !memchr(auth->command_type, 0, sizeof(auth->command_type)) || strcmp(auth->command_type, "pull_alert_baseline") ||
        !memchr(auth->tenant_id, 0, sizeof(auth->tenant_id)) || strcmp(auth->tenant_id, cfg->agent.tenant_id) ||
        !memchr(auth->endpoint_id, 0, sizeof(auth->endpoint_id)) || strcmp(auth->endpoint_id, cfg->agent.endpoint_id) ||
        sm->issued_at_unix_ms <= 0 || now < sm->issued_at_unix_ms || now >= auth->expires_unix_ms ||
        sm->deadline_ms > 60000 || now - sm->issued_at_unix_ms >= sm->deadline_ms ||
        cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(contract, "issued_unix_ms")) != (double)sm->issued_at_unix_ms) {
      rc = -1;
      snprintf(detail, sizeof(detail), "baseline alert scope not authorized");
    } else {
      rc = edr_local_baseline_runtime_alert_snapshot_json(ref, detail, sizeof(detail));
    }
    cJSON_Delete(contract);
  }
  cJSON_Delete(request);
  s_handled++;
  if (rc == 0) {
    s_exec_ok++;
    audit_both(cmd_id, "alert baseline queried");
    soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
  } else {
    s_exec_fail++;
    audit_both(cmd_id, "alert baseline unavailable");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 1, detail);
  }
}

static void do_update_server_address(const char *cmd_id, const uint8_t *pl, size_t len,
                                     const EdrSoarCommandMeta *sm) {
  char addr[256];
  if (parse_server_address_json(pl, len, addr, sizeof(addr)) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "update_server_address: payload 需 JSON {\"server_address\":\"host:port\"}");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 12, "invalid server address payload");
    return;
  }
  if (strstr(addr, "://") || strchr(addr, '/')) {
    s_exec_fail++;
    audit_both(cmd_id, "update_server_address: 仅支持 host:port");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 13, "server address must be host:port");
    return;
  }
  s_exec_fail++;
  audit_both(cmd_id, "update_server_address: 不再支持 server.address 切换；请通过远程配置更新 platform.rest_base_url");
  soar_emit(cmd_id, sm, EdrCmdExecFailed, 14, "update_server_address unsupported; use platform.rest_base_url");
}

static int isolate_stamp_path(char *path, size_t cap) {
  const char *stamp = getenv("EDR_ISOLATE_STAMP_PATH");
  if (stamp && stamp[0]) {
    const char *parts[] = {stamp};
    return command_join_cstrs(path, cap, parts, sizeof(parts) / sizeof(parts[0])) ? 0 : -1;
  } else {
#ifdef _WIN32
    const char *tmp = getenv("TEMP");
    if (!tmp || !tmp[0]) {
      tmp = getenv("TMP");
    }
    if (!tmp || !tmp[0]) {
      tmp = ".";
    }
    {
      const char *parts[] = {tmp, "\\edr_isolated.state"};
      return command_join_cstrs(path, cap, parts, sizeof(parts) / sizeof(parts[0])) ? 0 : -1;
    }
#else
    const char *parts[] = {"/tmp/edr_isolated.state"};
    return command_join_cstrs(path, cap, parts, sizeof(parts) / sizeof(parts[0])) ? 0 : -1;
#endif
  }
}

static void isolate_setenv(const char *k, const char *v) {
#ifdef _WIN32
  (void)_putenv_s(k, v ? v : "");
#else
  (void)setenv(k, v ? v : "", 1);
#endif
}

/* 可执行文件所在目录。 */
static int isolate_self_dir(char *out, size_t cap) {
#ifdef _WIN32
  char buf[1024];
  DWORD n = GetModuleFileNameA(NULL, buf, (DWORD)sizeof(buf));
  if (n == 0 || n >= sizeof(buf)) {
    return -1;
  }
  char *slash = strrchr(buf, '\\');
  if (!slash) {
    return -1;
  }
  *slash = '\0';
  return command_copy_bounded_cstr_exact(out, cap, buf, sizeof(buf)) ? 0 : -1;
#else
  char buf[1024];
  ssize_t n = readlink("/proc/self/exe", buf, sizeof(buf) - 1u);
  if (n <= 0) {
    return -1;
  }
  buf[n] = '\0';
  char *slash = strrchr(buf, '/');
  if (!slash) {
    return -1;
  }
  *slash = '\0';
  return command_copy_bounded_cstr_exact(out, cap, buf, sizeof(buf)) ? 0 : -1;
#endif
}

/* 解析随包隔离脚本:EDR_ISOLATE_SCRIPT > 可执行同目录 > 同目录 scripts/。 */
static int isolate_resolve_script(char *out, size_t cap) {
  const char *ov = getenv("EDR_ISOLATE_SCRIPT");
  if (ov && ov[0]) {
    const char *parts[] = {ov};
    if (!command_join_cstrs(out, cap, parts, sizeof(parts) / sizeof(parts[0]))) {
      return -1;
    }
    return file_exists_c(out) ? 0 : -1;
  }
  char dir[1024];
  if (isolate_self_dir(dir, sizeof(dir)) != 0) {
    return -1;
  }
#ifdef _WIN32
  const char *name = "windows_isolate_host.ps1";
  const char *direct_parts[] = {dir, "\\", name};
  if (!command_join_cstrs(out, cap, direct_parts, sizeof(direct_parts) / sizeof(direct_parts[0]))) {
    return -1;
  }
  if (file_exists_c(out)) return 0;
  const char *script_parts[] = {dir, "\\scripts\\", name};
  if (!command_join_cstrs(out, cap, script_parts, sizeof(script_parts) / sizeof(script_parts[0]))) {
    return -1;
  }
  if (file_exists_c(out)) return 0;
#else
  const char *name = "linux_isolate_host.sh";
  const char *direct_parts[] = {dir, "/", name};
  if (!command_join_cstrs(out, cap, direct_parts, sizeof(direct_parts) / sizeof(direct_parts[0]))) {
    return -1;
  }
  if (file_exists_c(out)) return 0;
  const char *script_parts[] = {dir, "/scripts/", name};
  if (!command_join_cstrs(out, cap, script_parts, sizeof(script_parts) / sizeof(script_parts[0]))) {
    return -1;
  }
  if (file_exists_c(out)) return 0;
#endif
  return -1;
}

#ifdef __linux__
static int isolate_has_custom_backend(void) {
  const char *const names[] = {"EDR_ISOLATE_SCRIPT", "EDR_ISOLATE_HOOK", "EDR_RESTORE_HOOK",
                               "EDR_ISOLATE_RESTORE_HOOK", "EDR_ISOLATE_STATUS_HOOK"};
  for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
    const char *value = getenv(names[i]);
    if (value && *value) return 1;
  }
  return 0;
}

static int isolate_resolve_linux_observer(char *path, size_t cap) {
  const char marker[] = "#!/usr/bin/env bash\n# edr.isolation.observation.v2\n";
  const char *mode = getenv("EDR_ISOLATE_MODE");
  const char *dry_run = getenv("EDR_ISOLATE_DRY_RUN");
  if (geteuid() != 0 || isolate_has_custom_backend() || (mode && !strcmp(mode, "stamp")) ||
      (dry_run && !strcmp(dry_run, "1")) || access("/usr/bin/timeout", X_OK) != 0 ||
      isolate_resolve_script(path, cap) != 0 || strchr(path, '\'')) return -1;

  /* A newer executable can be installed alongside an older packaged script. */
  int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
  if (fd < 0) return -1;
  struct stat st;
  char header[sizeof(marker) - 1u];
  int ready = fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
              !(st.st_mode & 0022) && read(fd, header, sizeof(header)) == (ssize_t)sizeof(header) &&
              memcmp(header, marker, sizeof(header)) == 0;
  close(fd);
  return ready ? 0 : -1;
}

int edr_command_linux_containment_observation_available(void) {
  char path[1024];
  return isolate_resolve_linux_observer(path, sizeof(path)) == 0;
}
#endif

/* 隔离前自动放行管理通道:控制面通道始终强制锁定放行(不可被策略覆盖),
   在此基础上安全追加运维通过策略下发的非通配额外放行网段与端口。 */
static void isolate_autofill_allowlist(void) {
  const char *env_addrs = getenv("EDR_ISOLATE_ALLOW_REMOTE_ADDRS");
  const char *env_ports = getenv("EDR_ISOLATE_ALLOW_REMOTE_PORTS");
  char ctrl_addrs[512];
  char ctrl_ports[64];
  ctrl_addrs[0] = '\0';
  ctrl_ports[0] = '\0';

  if (env_addrs && env_addrs[0]) {
    snprintf(ctrl_addrs, sizeof(ctrl_addrs), "%s", env_addrs);
  } else {
    char base[512];
    base[0] = '\0';
    edr_ingest_http_get_rest_base(base, sizeof(base));
    if (!base[0]) {
      return;
    }
    char host[256] = {0};
    char port[16] = {0};
    const char *p = strstr(base, "://");
    p = p ? p + 3 : base;
    size_t i = 0;
    while (*p && *p != ':' && *p != '/' && i < sizeof(host) - 1u) {
      host[i++] = *p++;
    }
    host[i] = '\0';
    if (*p == ':') {
      p++;
      size_t j = 0;
      while (*p && *p != '/' && j < sizeof(port) - 1u) {
        port[j++] = *p++;
      }
      port[j] = '\0';
    }
    if (!host[0]) {
      return;
    }
    if (!port[0]) {
      snprintf(port, sizeof(port), "%s", strncmp(base, "https", 5) == 0 ? "443" : "80");
    }
#ifndef _WIN32
    struct addrinfo hints, *res = NULL, *it;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, NULL, &hints, &res) == 0) {
      for (it = res; it; it = it->ai_next) {
        char ip[INET6_ADDRSTRLEN] = {0};
        void *sa = NULL;
        if (it->ai_family == AF_INET) {
          sa = &((struct sockaddr_in *)it->ai_addr)->sin_addr;
        } else if (it->ai_family == AF_INET6) {
          sa = &((struct sockaddr_in6 *)it->ai_addr)->sin6_addr;
        }
        if (sa && inet_ntop(it->ai_family, sa, ip, sizeof(ip))) {
          if (ctrl_addrs[0]) {
            strncat(ctrl_addrs, ",", sizeof(ctrl_addrs) - strlen(ctrl_addrs) - 1u);
          }
          strncat(ctrl_addrs, ip, sizeof(ctrl_addrs) - strlen(ctrl_addrs) - 1u);
        }
      }
      freeaddrinfo(res);
    }
#endif
    if (!ctrl_addrs[0]) {
      snprintf(ctrl_addrs, sizeof(ctrl_addrs), "%s", host);
    }
    if (strcmp(port, "443") == 0) {
      snprintf(ctrl_ports, sizeof(ctrl_ports), "443");
    } else {
      snprintf(ctrl_ports, sizeof(ctrl_ports), "%s,443", port);
    }
  }
  if (env_ports && env_ports[0]) {
    snprintf(ctrl_ports, sizeof(ctrl_ports), "%s", env_ports);
  }

  char merged_addrs[1024];
  char merged_ports[256];
  edr_command_merge_isolate_allowlist(ctrl_addrs, ctrl_ports,
                                      edr_command_get_isolate_policy_cidrs(),
                                      edr_command_get_isolate_policy_ports(),
                                      merged_addrs, sizeof(merged_addrs),
                                      merged_ports, sizeof(merged_ports));
  if (merged_addrs[0]) {
    isolate_setenv("EDR_ISOLATE_ALLOW_REMOTE_ADDRS", merged_addrs);
  }
  if (merged_ports[0]) {
    isolate_setenv("EDR_ISOLATE_ALLOW_REMOTE_PORTS", merged_ports);
  }
}

/* 运行隔离 enforcement。返回 0=成功;-1=失败;-2=无可用 enforcement(无 hook 且无脚本)。
   优先 EDR_ISOLATE_HOOK/EDR_RESTORE_HOOK(运维自定义);否则随包脚本(ps1/sh)。 */
static int isolate_run(int enable, const char *cmd_id) {
#ifndef _WIN32
  const char *dry_run=getenv("EDR_ISOLATE_DRY_RUN");
  if(dry_run && !strcmp(dry_run,"1"))return -1;
#endif
  isolate_setenv("EDR_CMD_ID", cmd_id ? cmd_id : "");
  const char *hook;
  if (enable) {
    hook = getenv("EDR_ISOLATE_HOOK");
  } else {
    hook = getenv("EDR_RESTORE_HOOK");
    if (!hook || !hook[0]) {
      hook = getenv("EDR_ISOLATE_RESTORE_HOOK");
    }
  }
  if (hook && hook[0]) {
    return (system(hook) == 0) ? 0 : -1;
  }
  char script[1024];
  if (isolate_resolve_script(script, sizeof(script)) != 0) {
    return -2;
  }
  char cmd[1400];
#ifdef _WIN32
  const char *parts[] = {"powershell -NoProfile -ExecutionPolicy Bypass -File \"", script,
                         "\" -Action ", enable ? "Enable" : "Remove"};
#else
  const char *parts[] = {"/bin/bash \"", script, "\" ", enable ? "enable" : "remove"};
#endif
  if (!command_join_cstrs(cmd, sizeof(cmd), parts, sizeof(parts) / sizeof(parts[0]))) {
    return -1;
  }
  return (system(cmd) == 0) ? 0 : -1;
}

/* Status is a second signal from the enforcement backend, not a restatement
 * of the agent stamp. Built-in scripts are required to report an active rule
 * set; custom hooks may provide EDR_ISOLATE_STATUS_HOOK for the same check. */
typedef enum IsolationStatusMode {
  IsolationStatusActionProof,
  IsolationStatusLegacyQuery,
  IsolationStatusLinuxObservation,
  IsolationStatusLinuxWorkbench,
} IsolationStatusMode;

static int isolate_run_status(char *evidence, size_t evidence_cap, IsolationStatusMode mode) {
  if (!evidence || evidence_cap < 2u) return -1;
  evidence[0] = '\0';
  const char *hook = getenv("EDR_ISOLATE_STATUS_HOOK");
  char script[1024], stamp[512], outpath[700], cmd[1800];
#ifdef __linux__
  const int linux_observe = mode == IsolationStatusLinuxObservation || mode == IsolationStatusLinuxWorkbench;
  if (linux_observe) {
    if (isolate_resolve_linux_observer(script, sizeof(script)) != 0) return -2;
  } else
#endif
  if ((!hook || !hook[0]) && isolate_resolve_script(script, sizeof(script)) != 0) return -2;
  if (isolate_stamp_path(stamp, sizeof(stamp)) != 0) return -1;
  const char *out_parts[] = {stamp, ".status"};
  if (!command_join_cstrs(outpath, sizeof(outpath), out_parts, 2u)) return -1;
#ifndef _WIN32
  if (strlen(outpath)+7u >= sizeof(outpath)) return -1;
  strcat(outpath,".XXXXXX");
  int status_fd=mkstemp(outpath);
  if(status_fd<0)return -1;
  if(close(status_fd)!=0){remove(outpath);return -1;}
#endif
  int formatted;
  if (hook && hook[0]) {
    formatted = snprintf(cmd, sizeof(cmd), "%s > \"%s\" 2>&1", hook, outpath);
  } else {
#ifdef _WIN32
    formatted = snprintf(cmd, sizeof(cmd), "powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"%s\" -Action %s > \"%s\" 2>&1", script, mode == IsolationStatusLegacyQuery ? "Observe" : "Status", outpath);
#elif defined(__linux__)
    if (linux_observe) {
      if (strchr(outpath, '\'')) { remove(outpath); return -1; }
      formatted = snprintf(cmd, sizeof(cmd), "EDR_RTR_VERIFY_REMOVAL=%d /usr/bin/timeout -k 1s 25s /bin/bash '%s' observe > '%s' 2>&1",
                           mode == IsolationStatusLinuxWorkbench, script, outpath);
    } else {
      formatted = snprintf(cmd, sizeof(cmd), "/bin/bash \"%s\" status > \"%s\" 2>&1", script, outpath);
    }
#else
    (void)mode;
    formatted = snprintf(cmd, sizeof(cmd), "/bin/bash \"%s\" status > \"%s\" 2>&1", script, outpath);
#endif
  }
  if (formatted < 0 || (size_t)formatted >= sizeof(cmd)) {
#ifndef _WIN32
    remove(outpath);
#endif
    return -1;
  }
  int rc = system(cmd) == 0 ? 0 : -1;
  FILE *f = fopen(outpath, "rb");
  if (!f) return -1;
  size_t n = fread(evidence, 1, evidence_cap - 1u, f);
  evidence[n] = '\0';
  if (ferror(f) || fgetc(f) != EOF || n == 0u) rc = -1;
  if (fclose(f) != 0) rc = -1;
  if (remove(outpath) != 0) rc = -1;
  return rc;
}

static int isolate_status_reports_active(const char *evidence) {
  return response_isolation_status_verified(evidence, 1);
}

static int isolate_stamp_only_mode(void) {
  const char *mode = getenv("EDR_ISOLATE_MODE");
  return mode && strcmp(mode, "stamp") == 0;
}

static int do_isolate(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled() || isolate_stamp_only_mode()) {
    s_rejected++;
    audit_both(cmd_id, "isolate: policy disabled or stamp-only mode has no verifiable enforcement");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "verified network enforcement is required");
    return -1;
  }
  char path[512];
  if (isolate_stamp_path(path, sizeof(path)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "isolation state path is too long");
    return -2;
  }
#ifdef _WIN32
  FILE *f = fopen(path, "w");
#else
  int intent_fd = open(path, O_WRONLY | O_CREAT | O_NOFOLLOW | O_NONBLOCK, 0600);
  struct stat intent_stat;
  if (intent_fd >= 0 && (fstat(intent_fd, &intent_stat) != 0 || !S_ISREG(intent_stat.st_mode) ||
      intent_stat.st_nlink != 1 || intent_stat.st_uid != geteuid() || ftruncate(intent_fd, 0) != 0)) {
    close(intent_fd);
    intent_fd = -1;
  }
  FILE *f = intent_fd < 0 ? NULL : fdopen(intent_fd, "w");
  if (!f && intent_fd >= 0) close(intent_fd);
#endif
  int written = f ? fprintf(f, "pending=1\ncommand_id=%s\nupdated_unix_ms=%lld\n",
                            cmd_id ? cmd_id : "", (long long)command_now_ms()) : -1;
  int closed = f ? fclose(f) : -1;
  if (written < 0 || closed != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "cannot persist isolation intent");
    return -2;
  }
  isolate_autofill_allowlist();
  int rc = isolate_run(1, cmd_id);
  char evidence[2048];
  if (rc != 0 || isolate_run_status(evidence, sizeof(evidence), IsolationStatusActionProof) != 0 ||
      !isolate_status_reports_active(evidence)) {
    /* Keep the intent on uncertainty; the OS script retains its recovery
     * baseline. A failed command may have partially changed enforcement. */
    s_exec_fail++;
    audit_both(cmd_id, "isolate: enforcement not verified; recovery baseline retained");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, rc == -2 ? 4 : 5,
              "isolation enforcement not verified; inspect recovery baseline");
    return -5;
  }
  s_exec_ok++;
  audit_both(cmd_id, "isolate: enforcement verified");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0,
            "{\"schema\":\"edr.isolation.status.v1\",\"isolated\":true,\"restored\":false,\"enforcement_verified\":true}");
  return 0;
}

static void do_restore_host(const char *cmd_id, const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled() || isolate_stamp_only_mode()) {
    s_rejected++;
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "verified network enforcement is required");
    return;
  }
  char path[512];
  if (isolate_stamp_path(path, sizeof(path)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "isolation state path is too long");
    return;
  }
  int rc = isolate_run(0, cmd_id);
  char evidence[2048];
  if (rc == 0 && (isolate_run_status(evidence, sizeof(evidence), IsolationStatusActionProof) != 0 ||
                 !response_isolation_status_verified(evidence, 0))) rc = -1;
  if (rc != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "restore: OS restoration not verified; recovery baseline retained");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "restore enforcement not verified");
    return;
  }
  if (remove(path) != 0 && errno != ENOENT) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "restored network but intent cleanup failed");
    return;
  }
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "restore_host: completed");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0,
            "{\"schema\":\"edr.isolation.status.v1\",\"isolated\":false,\"restored\":true,\"enforcement_verified\":true}");
}

static void do_isolate_status(const char *cmd_id, const EdrSoarCommandMeta *sm, IsolationStatusMode mode) {
  char evidence[2048];
  if (isolate_stamp_only_mode() || isolate_run_status(evidence, sizeof(evidence), mode) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "isolation state unknown; OS evidence unavailable");
    return;
  }
  if (!response_isolation_observation_valid(evidence) &&
      !response_isolation_status_verified(evidence, 1) &&
      !response_isolation_status_verified(evidence, 0)) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "isolation/restoration state not verified");
    return;
  }
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, evidence);
  s_handled++;
  s_exec_ok++;
}

void edr_isolate_auto_from_shellcode_alarm(void) {
#if !defined(_WIN32)
  return;
#else
  if (!edr_command_get_config() || !edr_command_get_config()->shellcode_detector.auto_isolate_execute) {
    return;
  }
  if (!dangerous_enabled()) {
    return;
  }
  static volatile LONG s_shellcode_auto_iso_once;
  if (InterlockedCompareExchange(&s_shellcode_auto_iso_once, 1, 0) != 0) {
    return;
  }
  do_isolate("auto-shellcode", NULL);
#endif
}

static int forensic_copy_one_file(const char *src, const char *dst) {
#ifdef _WIN32
  return CopyFileA(src, dst, FALSE) ? 0 : -1;
#else
  int fi = open(src, O_RDONLY);
  if (fi < 0) {
    return -1;
  }
  int fo = open(dst, O_CREAT | O_WRONLY | O_TRUNC, 0644);
  if (fo < 0) {
    close(fi);
    return -1;
  }
  char buf[65536];
  ssize_t nr;
  while ((nr = read(fi, buf, sizeof(buf))) > 0) {
    ssize_t off = 0;
    while (off < nr) {
      ssize_t nw = write(fo, buf + off, (size_t)(nr - off));
      if (nw <= 0) {
        close(fi);
        close(fo);
        return -1;
      }
      off += nw;
    }
  }
  close(fi);
  close(fo);
  return nr < 0 ? -1 : 0;
#endif
}

static int mkdir_one_quiet(const char *path) {
  if (!path || !path[0]) {
    return -1;
  }
#ifdef _WIN32
  if (CreateDirectoryA(path, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
    return 0;
  }
  return -1;
#else
  if (mkdir(path, 0755) == 0 || errno == EEXIST) {
    return 0;
  }
  return -1;
#endif
}

static int mkdir_p_quiet(char *path) {
  if (!path || !path[0]) {
    return -1;
  }
  char tmp[700];
  snprintf(tmp, sizeof(tmp), "%s", path);
  size_t n = strlen(tmp);
  while (n > 1u && (tmp[n - 1u] == '/' || tmp[n - 1u] == '\\')) {
    tmp[--n] = '\0';
  }
  for (char *p = tmp + 1; *p; p++) {
    if (*p == '/' || *p == '\\') {
      char save = *p;
      *p = '\0';
#ifdef _WIN32
      if (!(strlen(tmp) == 2u && tmp[1] == ':')) {
        (void)mkdir_one_quiet(tmp);
      }
#else
      (void)mkdir_one_quiet(tmp);
#endif
      *p = save;
    }
  }
  return mkdir_one_quiet(tmp);
}

static const char *path_basename_c(const char *path) {
  const char *b = path && path[0] ? path : "file";
  for (const char *p = b; *p; p++) {
    if (*p == '/' || *p == '\\') {
      b = p + 1;
    }
  }
  return b && b[0] ? b : "file";
}

static void sanitize_component(char *s) {
  if (!s) {
    return;
  }
  for (; *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (!isalnum(c) && *s != '-' && *s != '_' && *s != '.') {
      *s = '_';
    }
  }
}

static int file_exists_c(const char *path) {
  if (!path || !path[0]) {
    return 0;
  }
#ifdef _WIN32
  DWORD a = GetFileAttributesA(path);
  return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
#else
  struct stat st;
  return stat(path, &st) == 0 && S_ISREG(st.st_mode);
#endif
}

static int file_size_mtime(const char *path, unsigned long long *size_out, long long *mtime_out) {
  if (!path || !path[0]) {
    return -1;
  }
#ifdef _WIN32
  WIN32_FILE_ATTRIBUTE_DATA d;
  if (!GetFileAttributesExA(path, GetFileExInfoStandard, &d) || (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
    return -1;
  }
  ULARGE_INTEGER sz;
  sz.HighPart = d.nFileSizeHigh;
  sz.LowPart = d.nFileSizeLow;
  if (size_out) {
    *size_out = sz.QuadPart;
  }
  if (mtime_out) {
    ULARGE_INTEGER ft;
    ft.HighPart = d.ftLastWriteTime.dwHighDateTime;
    ft.LowPart = d.ftLastWriteTime.dwLowDateTime;
    *mtime_out = (long long)((ft.QuadPart / 10000000ULL) - 11644473600ULL);
  }
  return 0;
#else
  struct stat st;
  if (stat(path, &st) != 0 || !S_ISREG(st.st_mode)) {
    return -1;
  }
  if (size_out) {
    *size_out = (unsigned long long)st.st_size;
  }
  if (mtime_out) {
    *mtime_out = (long long)st.st_mtime;
  }
  return 0;
#endif
}

static int file_sha256_hex(const char *path, char out65[65]) {
  FILE *f = fopen(path, "rb");
  if (!f) {
    if (out65) {
      out65[0] = '\0';
    }
    return -1;
  }
  EdrSha256Ctx ctx;
  uint8_t digest[EDR_SHA256_DIGEST_LEN];
  uint8_t buf[65536];
  edr_sha256_init(&ctx);
  for (;;) {
    size_t n = fread(buf, 1, sizeof(buf), f);
    if (n > 0u) {
      edr_sha256_update(&ctx, buf, n);
    }
    if (n < sizeof(buf)) {
      if (ferror(f)) {
        fclose(f);
        out65[0] = '\0';
        return -1;
      }
      break;
    }
  }
  fclose(f);
  edr_sha256_final(&ctx, digest);
  static const char *hex = "0123456789abcdef";
  for (size_t i = 0; i < EDR_SHA256_DIGEST_LEN; i++) {
    out65[i * 2u] = hex[(digest[i] >> 4) & 0x0f];
    out65[i * 2u + 1u] = hex[digest[i] & 0x0f];
  }
  out65[64] = '\0';
  return 0;
}

static void quarantine_base_dir(char *out, size_t cap) {
  const char *e = getenv("EDR_QUARANTINE_DIR");
  if (e && e[0]) {
    snprintf(out, cap, "%s", e);
    return;
  }
#ifdef _WIN32
  snprintf(out, cap, "%s", "C:\\Program Files\\FDSecurity\\quarantine");
#else
  snprintf(out, cap, "%s", "/tmp/edr_quarantine");
#endif
}

static int quarantine_path_allowed(const char *base, const char *path) {
  if (!base || !base[0] || !path || !path[0]) {
    return 0;
  }
  size_t n = strlen(base);
  while (n > 0u && (base[n - 1u] == '/' || base[n - 1u] == '\\')) {
    n--;
  }
#ifdef _WIN32
  if (_strnicmp(base, path, n) != 0) {
    return 0;
  }
#else
  if (strncmp(base, path, n) != 0) {
    return 0;
  }
#endif
  if (path[n] != '/' && path[n] != '\\') return 0;
  const char *leaf = path + n + 1u;
  return leaf[0] && !strchr(leaf, '/') && !strchr(leaf, '\\') &&
         strcmp(leaf, ".") != 0 && strcmp(leaf, "..") != 0 && !strchr(leaf, ':');
}

static int quarantine_move_no_replace(const char *src, const char *dst) {
  /* Do not overwrite a destination or emulate an atomic move with an
   * unchecked cross-volume copy/delete. Unsupported volumes fail untouched. */
#ifdef _WIN32
  return MoveFileExA(src, dst, MOVEFILE_WRITE_THROUGH) ? 0 : -1;
#else
  if (link(src, dst) != 0) return -1;
  if (unlink(src) == 0) return 0;
  if (unlink(dst) != 0) return -2; /* Both paths remain: caller must retain recovery metadata. */
  return -1;
#endif
}

static int quarantine_unlock(const char *p) {
#ifdef _WIN32
  DWORD attr = GetFileAttributesA(p);
  if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT)) return -1;
  attr &= ~FILE_ATTRIBUTE_READONLY;
  return SetFileAttributesA(p, attr ? attr : FILE_ATTRIBUTE_NORMAL) ? 0 : -1;
#else
  (void)p; /* rename/unlink require parent permissions, not writable file content. */
  return 0;
#endif
}

static int quarantine_write_metadata(const char *path, cJSON *record) {
  char *json = cJSON_PrintUnformatted(record);
  if (!json) return -1;
  if (strlen(json) >= 16383u) { cJSON_free(json); return -1; }
#ifdef _WIN32
  int fd = _open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
  FILE *f = fd < 0 ? NULL : _fdopen(fd, "wb");
  if (!f && fd >= 0) _close(fd);
#else
  int fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
  FILE *f = fd < 0 ? NULL : fdopen(fd, "wb");
  if (!f && fd >= 0) close(fd);
#endif
  if (!f) { cJSON_free(json); return -1; }
  size_t length = strlen(json);
  int ok = fwrite(json, 1, length, f) == length && fflush(f) == 0;
#ifdef _WIN32
  if (ok) ok = _commit(fd) == 0;
#else
  if (ok) ok = fsync(fd) == 0;
#endif
  if (fclose(f) != 0) ok = 0;
  cJSON_free(json);
  return ok ? 0 : -1;
}

static int quarantine_hash_matches(const char *path, const char *expected) {
  EdrResponseFileSecurity ignored;
  char actual[65];
  return expected && strlen(expected) == 64u &&
      response_file_security_snapshot(path, &ignored) == 0 &&
      file_sha256_hex(path, actual) == 0 && strcmp(actual, expected) == 0;
}

static int quarantine_rollback(const char *qpath, const char *original,
                               const char *sha, const EdrResponseFileSecurity *saved) {
  if (quarantine_unlock(qpath) != 0 || quarantine_move_no_replace(qpath, original) != 0) return -1;
  /* Check content before restoring the original ACL, which may remove Agent access. */
  return quarantine_hash_matches(original, sha) && response_file_security_restore(original, saved) == 0 ? 0 : -1;
}

static void quarantine_failure(const char *cmd_id, const EdrSoarCommandMeta *sm, int code,
                                const char *why, const char *meta, const char *qpath) {
  char detail[3300];
  snprintf(detail, sizeof(detail), "%s; recovery_metadata=%s; quarantine_path=%s", why, meta, qpath);
  s_exec_fail++;
  audit_both(cmd_id, detail);
  soar_emit(cmd_id, sm, EdrCmdExecFailed, code, detail);
}

#ifdef __linux__
#include "command_file_metadata_linux.inc"
#endif

static void do_file_stat(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  char path[1024];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid path payload");
    return;
  }
  unsigned long long sz = 0;
  long long mt = 0;
  char sha[65];
  sha[0] = '\0';
  if (file_size_mtime(path, &sz, &mt) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "file not found or not regular");
    return;
  }
  if (file_sha256_hex(path, sha) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 4, "file hash failed");
    return;
  }
  char escaped_path[6146];
  json_escape_to(escaped_path, sizeof(escaped_path), path);
  char detail[6500];
  snprintf(detail, sizeof(detail),
           "{\"path\":%s,\"size\":%llu,\"mtime\":%lld,\"sha256\":\"%s\"}",
           escaped_path, sz, mt, sha);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "rtr_file_stat: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static int parse_int_json_default(const uint8_t *p, size_t len, const char *key, int defv) {
  int value = defv;
  return edr_parse_json_int(p, len, key, &value) ? value : defv;
}

static int ascii_case_equal(const char *a, const char *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int env_int_default(const char *name, int defv) {
  const char *e = getenv(name);
  if (!e || !e[0]) {
    return defv;
  }
  char *end = NULL;
  long v = strtol(e, &end, 10);
  if (end == e) {
    return defv;
  }
  if (v < 1) {
    return 1;
  }
  if (v > 300) {
    return 300;
  }
  return (int)v;
}

static void rtr_shell_normalize_token(const char *raw, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!raw) {
    return;
  }
  while (*raw && isspace((unsigned char)*raw)) {
    raw++;
  }
  char tmp[256];
  size_t n = 0;
  while (raw[n] && !isspace((unsigned char)raw[n]) && raw[n] != ',' && raw[n] != ';' && n + 1u < sizeof(tmp)) {
    tmp[n] = raw[n];
    n++;
  }
  tmp[n] = '\0';
  while (n > 0u && isspace((unsigned char)tmp[n - 1u])) {
    tmp[--n] = '\0';
  }
  if (n >= 2u && ((tmp[0] == '"' && tmp[n - 1u] == '"') || (tmp[0] == '\'' && tmp[n - 1u] == '\''))) {
    memmove(tmp, tmp + 1u, n - 2u);
    tmp[n - 2u] = '\0';
  }
  const char *base = tmp;
  for (const char *p = tmp; *p; p++) {
    if (*p == '/' || *p == '\\') {
      base = p + 1;
    }
  }
  size_t o = 0;
  for (const char *p = base; *p && o + 1u < cap; p++) {
    out[o++] = (char)tolower((unsigned char)*p);
  }
  out[o] = '\0';
  size_t olen = strlen(out);
  if (olen > 4u && strcmp(out + olen - 4u, ".exe") == 0) {
    out[olen - 4u] = '\0';
  } else if (olen > 4u && strcmp(out + olen - 4u, ".com") == 0) {
    out[olen - 4u] = '\0';
  }
}

static void rtr_shell_first_token(const char *command, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!command) {
    return;
  }
  while (*command && isspace((unsigned char)*command)) {
    command++;
  }
  char raw[256];
  size_t n = 0;
  if (*command == '"' || *command == '\'') {
    char quote = *command++;
    while (*command && *command != quote && n + 1u < sizeof(raw)) {
      raw[n++] = *command++;
    }
  } else {
    while (*command && !isspace((unsigned char)*command) && n + 1u < sizeof(raw)) {
      raw[n++] = *command++;
    }
  }
  raw[n] = '\0';
  rtr_shell_normalize_token(raw, out, cap);
}

static int rtr_shell_has_control_operator(const char *command) {
  if (!command) {
    return 1;
  }
  for (const char *p = command; *p; p++) {
    if (*p == '\n' || *p == '\r' || *p == ';' || *p == '|' || *p == '`' || *p == '<' || *p == '>') {
      return 1;
    }
    if (*p == '&') {
      return 1;
    }
    if (*p == '$' && p[1] == '(') {
      return 1;
    }
  }
  return 0;
}

static void lower_copy(char *dst, size_t cap, const char *src) {
  if (!dst || cap == 0u) {
    return;
  }
  size_t i = 0;
  if (!src) {
    src = "";
  }
  for (; src[i] && i + 1u < cap; i++) {
    dst[i] = (char)tolower((unsigned char)src[i]);
  }
  dst[i] = '\0';
}

static int rtr_shell_matches_block_term(const char *lower_cmd, const char *term) {
  if (!lower_cmd || !term || !term[0]) {
    return 0;
  }
  char padded[2300];
  snprintf(padded, sizeof(padded), " %s ", lower_cmd);
  return strstr(padded, term) != NULL || strstr(lower_cmd, term) != NULL;
}

static int rtr_shell_blocked(const char *command, char *reason, size_t reason_cap) {
  char lower[2200];
  lower_copy(lower, sizeof(lower), command);
  static const char *const defaults[] = {
      " rm ", " del ", " erase ", " rmdir ", " rd ", " format ", " fdisk ",
      " shutdown", " reboot", " halt", " poweroff", " logoff", " taskkill",
      " pkill ", " kill ", " reg delete", " reg add", " reg import", " sc delete",
      " net user", " net localgroup", " wevtutil cl", " vssadmin delete", " cipher /w",
      " bcdedit", "-encodedcommand", " encodedcommand", " frombase64string",
      " invoke-expression", " iex ", " downloadstring", " downloadfile", NULL};
  for (int i = 0; defaults[i]; i++) {
    if (rtr_shell_matches_block_term(lower, defaults[i])) {
      snprintf(reason, reason_cap, "blocked term: %s", defaults[i]);
      return 1;
    }
  }
  const char *extra = getenv("EDR_RTR_SHELL_BLOCKLIST");
  if (!extra || !extra[0]) {
    return 0;
  }
  char list[2048];
  snprintf(list, sizeof(list), "%s", extra);
  char *p = list;
  while (p && *p) {
    char *sep = strpbrk(p, ",;");
    if (sep) {
      *sep++ = '\0';
    }
    while (*p && isspace((unsigned char)*p)) {
      p++;
    }
    char term[256];
    lower_copy(term, sizeof(term), p);
    size_t n = strlen(term);
    while (n > 0u && isspace((unsigned char)term[n - 1u])) {
      term[--n] = '\0';
    }
    if (term[0] && rtr_shell_matches_block_term(lower, term)) {
      snprintf(reason, reason_cap, "blocked by EDR_RTR_SHELL_BLOCKLIST: %s", term);
      return 1;
    }
    p = sep;
  }
  return 0;
}

static int rtr_shell_token_allowed(const char *token, char *matched, size_t matched_cap,
                                   char *reason, size_t reason_cap) {
  if (matched && matched_cap > 0u) {
    matched[0] = '\0';
  }
  if (!token || !token[0]) {
    snprintf(reason, reason_cap, "missing executable token");
    return 0;
  }
  const char *list_src = NULL;
  const char *source = "policy";
  if (edr_command_get_config() && edr_command_get_config()->command.rtr_shell_allowlist[0]) {
    list_src = edr_command_get_config()->command.rtr_shell_allowlist;
  }
  if (!list_src || !list_src[0]) {
    list_src = getenv("EDR_RTR_SHELL_ALLOWLIST");
    source = "EDR_RTR_SHELL_ALLOWLIST";
  }
  if (!list_src || !list_src[0]) {
    list_src = getenv("EDR_SHELL_ALLOWLIST");
    source = "EDR_SHELL_ALLOWLIST";
  }
  if (!list_src || !list_src[0]) {
    snprintf(reason, reason_cap, "rtr_shell allowlist not configured");
    return 0;
  }
  char list_buf[2048];
  snprintf(list_buf, sizeof(list_buf), "%s", list_src);
  char *p = list_buf;
  while (p && *p) {
    char *sep = strpbrk(p, ",;");
    if (sep) {
      *sep++ = '\0';
    }
    while (*p && isspace((unsigned char)*p)) {
      p++;
    }
    char item[128];
    rtr_shell_normalize_token(p, item, sizeof(item));
    if (item[0] && ascii_case_equal(token, item)) {
      if (matched && matched_cap > 0u) {
        snprintf(matched, matched_cap, "%s", item);
      }
      return 1;
    }
    p = sep;
  }
  snprintf(reason, reason_cap, "command token not in allowlist (%s): %s", source, token);
  return 0;
}

#ifdef _WIN32
static void rtr_shell_output_to_utf8(char *s, size_t cap) {
  if (!s || !s[0] || cap == 0u) {
    return;
  }
  int wlen = MultiByteToWideChar(CP_ACP, 0, s, -1, NULL, 0);
  if (wlen <= 0) {
    return;
  }
  wchar_t *wbuf = (wchar_t *)malloc((size_t)wlen * sizeof(wchar_t));
  if (!wbuf) {
    return;
  }
  if (MultiByteToWideChar(CP_ACP, 0, s, -1, wbuf, wlen) > 0) {
    int u8len = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, NULL, 0, NULL, NULL);
    if (u8len > 0 && (size_t)u8len < cap) {
      (void)WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, s, u8len, NULL, NULL);
    }
  }
  free(wbuf);
}
#endif

static int rtr_shell_cancel_check(void *user) {
  return edr_command_cancel_requested((const char *)user);
}

static void do_rtr_shell(const char *cmd_id, const uint8_t *pl, size_t len,
                         const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject rtr_shell: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled", "denied", NULL);
    return;
  }
  char command[2048];
  if (parse_json_string_field(pl, len, "command", command, sizeof(command)) != 0 &&
      parse_json_string_field(pl, len, "cmd", command, sizeof(command)) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_shell: payload 缺少 command");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 2, "missing command", "failed", NULL);
    return;
  }
  if (rtr_shell_has_control_operator(command)) {
    s_rejected++;
    audit_both(cmd_id, "rtr_shell: rejected control operator");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 3, "control operators are not allowed", "denied", NULL);
    return;
  }
  char token[128];
  char allow_item[128];
  char reason[256];
  rtr_shell_first_token(command, token, sizeof(token));
  reason[0] = '\0';
  if (!rtr_shell_token_allowed(token, allow_item, sizeof(allow_item), reason, sizeof(reason))) {
    s_rejected++;
    audit_both(cmd_id, reason[0] ? reason : "rtr_shell: command not allowlisted");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 4,
                 reason[0] ? reason : "command not allowlisted", "denied", NULL);
    return;
  }
  reason[0] = '\0';
  if (rtr_shell_blocked(command, reason, sizeof(reason))) {
    s_rejected++;
    audit_both(cmd_id, reason[0] ? reason : "rtr_shell: blocked command");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 5,
                 reason[0] ? reason : "command blocked", "denied", NULL);
    return;
  }
  int timeout_sec = parse_int_json_default(pl, len, "timeout_sec", 30);
  timeout_sec = parse_int_json_default(pl, len, "timeout_s", timeout_sec);
  int max_timeout = edr_command_get_config() && edr_command_get_config()->command.rtr_shell_max_timeout_sec > 0u
                        ? (int)edr_command_get_config()->command.rtr_shell_max_timeout_sec
                        : env_int_default("EDR_RTR_SHELL_MAX_TIMEOUT_SEC", 60);
  if (timeout_sec <= 0) {
    timeout_sec = 30;
  }
  if (timeout_sec > max_timeout) {
    timeout_sec = max_timeout;
  }
  if (sm && sm->issued_at_unix_ms > 0 && sm->deadline_ms > 0u) {
    int64_t remaining_ms = sm->issued_at_unix_ms + (int64_t)sm->deadline_ms - command_now_ms();
    if (remaining_ms <= 0) {
      s_rejected++;
      audit_both(cmd_id, "rtr_shell: deadline expired before execution");
      soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 124, "deadline expired before execution", "timeout", NULL);
      return;
    }
    int remaining_sec = (int)((remaining_ms + 999) / 1000);
    if (remaining_sec > 0 && timeout_sec > remaining_sec) {
      timeout_sec = remaining_sec;
    }
  }
  char audit_msg[2400];
  snprintf(audit_msg, sizeof(audit_msg), "rtr_shell: start token=%s timeout_sec=%d command=%.2000s",
           token, timeout_sec, command);
  audit_both(cmd_id, audit_msg);

  char out[8192];
  int exit_code = 0;
  int rc = edr_shell_exec_cancellable(command, timeout_sec, out, sizeof(out), &exit_code,
                                      rtr_shell_cancel_check, (void *)cmd_id);
#ifdef _WIN32
  rtr_shell_output_to_utf8(out, sizeof(out));
#endif
  char commandj[4300], tokenj[300], outputj[10000], detail[16000];
  json_escape_to(commandj, sizeof(commandj), command);
  json_escape_to(tokenj, sizeof(tokenj), token);
  json_escape_to(outputj, sizeof(outputj), out);
  snprintf(detail, sizeof(detail),
           "{\"command\":%s,\"allowed_token\":%s,\"timeout_sec\":%d,"
           "\"exit_code\":%d,\"output_truncated\":%s,\"output\":%s}",
           commandj, tokenj, timeout_sec, exit_code,
           strlen(out) + 1u >= sizeof(out) ? "true" : "false", outputj);
  s_handled++;
  if (rc != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_shell: exec failed");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, exit_code ? exit_code : 6, detail, "failed", NULL);
    return;
  }
  if (exit_code == 124) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_shell: timeout");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 124, detail, "timeout", NULL);
    return;
  }
  if (exit_code == 130 || edr_command_cancel_requested(cmd_id)) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_shell: cancelled");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 130, detail, "cancelled", NULL);
    return;
  }
  if (exit_code != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_shell: command returned non-zero");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, exit_code, detail, "failed", NULL);
    return;
  }
  s_exec_ok++;
  audit_both(cmd_id, "rtr_shell: ok");
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, "ok", NULL);
}

static int shell_stream_output_cb(const char *sid, uint64_t seq, const char *data, size_t len,
                                   int exit_code, bool closed,
                                   const EdrCommandResultAuthorization *authorization, void *user) {
  (void)user;
  char sid_copy[EDR_SS_ID_LEN];
  if (!command_copy_bounded_cstr_exact(sid_copy, sizeof(sid_copy), sid, EDR_SS_ID_LEN) ||
      !sid_copy[0]) {
    audit_both("", "shell_stream rejected: invalid session id");
    return -1;
  }
  char cmd_id[160];
  int cmd_id_written = snprintf(cmd_id, sizeof(cmd_id), "%s.s%06llu", sid_copy,
                                (unsigned long long)seq);
  if (cmd_id_written < 0 || (size_t)cmd_id_written >= sizeof(cmd_id)) {
    audit_both("", "shell_stream rejected: stream command id is too long");
    return -1;
  }

  char *sessionj = json_escape_alloc_cmd(sid_copy);
  char *dataj = NULL;
  if (closed && !data) {
    dataj = json_escape_alloc_cmd("");
  } else if (data && len > 0u && len <= EDR_SS_STREAM_CHUNK_BYTES) {
    dataj = json_escape_alloc_bytes_cmd((const uint8_t *)data, len);
  } else {
    audit_both(cmd_id, "shell_stream rejected: stream chunk exceeds durable limit");
    goto persist_failure;
  }
  if (!sessionj || !dataj) {
    audit_both(cmd_id, "shell_stream rejected: JSON serialization allocation failed");
    goto persist_failure;
  }
  int detail_written = snprintf(
      NULL, 0,
      "{\"schema\":\"edr.shell.stream.v1\",\"session_id\":%s,\"seq\":%llu,"
      "\"stream\":\"stdout\",\"data\":%s,\"exit_code\":%d,\"closed\":%s}",
      sessionj, (unsigned long long)seq, dataj, exit_code, closed ? "true" : "false");
  if (detail_written < 0 || (size_t)detail_written >= EDR_COMMAND_STATE_DETAIL_CAP) {
    audit_both(cmd_id, "shell_stream rejected: JSON record exceeds durable limit");
    goto persist_failure;
  }
  char *detail = (char *)malloc((size_t)detail_written + 1u);
  if (!detail) {
    audit_both(cmd_id, "shell_stream rejected: JSON record allocation failed");
    goto persist_failure;
  }
  if (snprintf(detail, (size_t)detail_written + 1u,
               "{\"schema\":\"edr.shell.stream.v1\",\"session_id\":%s,\"seq\":%llu,"
               "\"stream\":\"stdout\",\"data\":%s,\"exit_code\":%d,\"closed\":%s}",
               sessionj, (unsigned long long)seq, dataj, exit_code,
               closed ? "true" : "false") != detail_written) {
    free(detail);
    audit_both(cmd_id, "shell_stream rejected: JSON record formatting failed");
    goto persist_failure;
  }

  EdrSoarCommandMeta dummy;
  memset(&dummy, 0, sizeof(dummy));
  if (authorization) dummy.result_authorization = *authorization;
  (void)command_copy_bounded_cstr_exact(dummy.soar_correlation_id,
                                         sizeof(dummy.soar_correlation_id), sid_copy,
                                         sizeof(sid_copy));
  int persisted = edr_command_state_finish(cmd_id, "shell_stream", &dummy, closed ? "closed" : "ok",
                               (int)EdrCmdExecOk, exit_code, detail, "", 1);
  if (persisted == 0) {
    edr_command_state_delete_inbox(cmd_id);
  } else {
    audit_both(cmd_id, "shell_stream state persist failed");
  }
  free(detail);
  free(sessionj);
  free(dataj);
  return persisted == 0 ? 0 : -1;

persist_failure:
  free(sessionj);
  free(dataj);
  /* Keep the original bytes with their owner; a substitute failure result
   * would consume the same sequence and silently discard the actual output. */
  return -1;
}

static void ensure_shell_session_initialized(void) {
  static int initialized = 0;
  if (!initialized) {
    edr_shell_session_init(EDR_SS_MAX_SESSIONS, 600u, EDR_SS_BUF_KB, shell_stream_output_cb, NULL);
    initialized = 1;
  }
}

static void do_shell_open(const char *cmd_id, const uint8_t *pl, size_t len,
                          const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "shell_open: rejected (allow_dangerous=false)");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 1,
                 "interactive shell disabled: enable TOML [command] allow_dangerous=true via Agent policy",
                 "denied", NULL);
    return;
  }
  char session_id[EDR_SS_ID_LEN];
  if (!command_copy_bounded_cstr_exact(session_id, sizeof(session_id), cmd_id, 128u) ||
      !session_id[0]) {
    s_rejected++;
    audit_both(cmd_id, "shell_open: session id exceeds owner limit");
    soar_emit_ex(cmd_id, sm, EdrCmdExecRejected, 1, "invalid shell session id", "denied", NULL);
    return;
  }
  char shell_type[128];
#ifdef _WIN32
  snprintf(shell_type, sizeof(shell_type), "%s", "cmd.exe /Q /K chcp 65001 > nul");
#else
  snprintf(shell_type, sizeof(shell_type), "%s", "/bin/sh");
#endif
  char requested_shell[128];
  requested_shell[0] = '\0';
  if (parse_json_string_field(pl, len, "shell_type", requested_shell,
                              sizeof(requested_shell)) == 0 && requested_shell[0]) {
    snprintf(shell_type, sizeof(shell_type), "%s", requested_shell);
  }
  ensure_shell_session_initialized();
  int rc = edr_shell_session_open(session_id, shell_type, &sm->result_authorization);
  if (rc != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "shell_open: failed");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, rc, "shell_open failed", "failed", NULL);
    return;
  }
  s_handled++;
  s_exec_ok++;
  char sessionj[EDR_SS_ID_LEN * 6u + 3u], detail[EDR_SS_ID_LEN * 6u + 192u];
  json_escape_to(sessionj, sizeof(sessionj), session_id);
  snprintf(detail, sizeof(detail),
           "{\"schema\":\"edr.shell.session.v1\",\"session_id\":%s,"
           "\"status\":\"ok\",\"exit_code\":0,\"closed\":false}", sessionj);
  audit_both(cmd_id, "shell_open: ok");
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, "ok", NULL);
}

static void do_shell_input(const char *cmd_id, const uint8_t *pl, size_t len,
                           const EdrSoarCommandMeta *sm) {
  char session_id[EDR_SS_ID_LEN];
  char input[4096];
  session_id[0] = '\0';
  input[0] = '\0';
  (void)edr_parse_json_string(pl, len, "session_id", session_id, sizeof(session_id));
  (void)edr_parse_json_string(pl, len, "input", input, sizeof(input));
  if (!session_id[0] || !input[0]) {
    s_exec_fail++;
    audit_both(cmd_id, "shell_input: missing session_id or input");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 1, "missing session_id or input", "failed", NULL);
    return;
  }
  size_t ilen = strlen(input);
#ifdef _WIN32
  if (ilen + 2u <= sizeof(input)) {
    input[ilen++] = '\r';
    input[ilen++] = '\n';
  }
#else
  if (ilen + 1u <= sizeof(input)) {
    input[ilen++] = '\n';
  }
#endif
  int rc = edr_shell_session_input(session_id, input, ilen);
  if (rc != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "shell_input: write failed");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, rc,
                 "shell_input write failed: shell session not open or stdin unavailable",
                 "failed", NULL);
    return;
  }
  s_handled++;
  s_exec_ok++;
  char detail[160];
  snprintf(detail, sizeof(detail), "shell_input sent %zu bytes to session %s", ilen, session_id);
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, "ok", NULL);
}

static void do_shell_close(const char *cmd_id, const uint8_t *pl, size_t len,
                           const EdrSoarCommandMeta *sm) {
  char session_id[EDR_SS_ID_LEN];
  session_id[0] = '\0';
  (void)edr_parse_json_string(pl, len, "session_id", session_id, sizeof(session_id));
  if (!session_id[0]) {
    s_exec_fail++;
    audit_both(cmd_id, "shell_close: missing session_id");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 1, "missing session_id", "failed", NULL);
    return;
  }
  edr_shell_session_close(session_id);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "shell_close: ok");
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, "shell session closed", "ok", NULL);
}

#include "case_original.inc"

static void do_rtr_get_file(const char *cmd_id, const uint8_t *pl, size_t len,
                            const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject rtr_get_file: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  char path[1024];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid path payload");
    return;
  }
  unsigned long long sz = 0;
  long long mt = 0;
  if (file_size_mtime(path, &sz, &mt) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "file not found or not regular");
    return;
  }
  int max_size = parse_int_json_default(pl, len, "max_size_bytes", 100 * 1024 * 1024);
  if (max_size <= 0) {
    max_size = 100 * 1024 * 1024;
  }
  if (sz > (unsigned long long)max_size) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 4, "file size exceeds max_size_bytes");
    return;
  }
  char sha[65];
  sha[0] = '\0';
  if (file_sha256_hex(path, sha) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "sha256 failed");
    return;
  }
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "rtr_get_file", path, sha,
                                                        minio_key, sizeof(minio_key));
  char pathj[1400], keyj[1400], artifacts[3600], detail[4096];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(keyj, sizeof(keyj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"rtr_file\",\"path\":%s,\"sha256\":\"%s\",\"size\":%llu,"
           "\"mtime\":%lld,\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, sz, mt, upload_rc == 0 ? "ok" : "failed", keyj);
  snprintf(detail, sizeof(detail),
           "{\"path\":%s,\"sha256\":\"%s\",\"size\":%llu,\"mtime\":%lld,"
           "\"upload_status\":\"%s\",\"minio_key\":%s}",
           pathj, sha, sz, mt, upload_rc == 0 ? "ok" : "failed", keyj);
  s_handled++;
  if (upload_rc == 0) {
    s_exec_ok++;
    audit_both(cmd_id, "rtr_get_file: upload ok");
    soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, "ok", artifacts);
  } else {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_get_file: file readable but upload failed");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 6, detail, "partial_success", artifacts);
  }
}

static void do_rtr_rm_file(const char *cmd_id, const uint8_t *pl, size_t len,
                           const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject rtr_rm_file: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  char path[1024];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid path payload");
    return;
  }
  if (!file_exists_c(path)) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "file not found or not regular");
    return;
  }
  if (remove(path) != 0) {
    s_exec_fail++;
    audit_both(cmd_id, "rtr_rm_file: remove failed");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 4, "remove failed");
    return;
  }
  char pathj[1400], detail[1600];
  json_escape_to(pathj, sizeof(pathj), path);
  snprintf(detail, sizeof(detail), "{\"removed\":true,\"path\":%s}", pathj);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "rtr_rm_file: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static void command_artifact_path(const char *cmd_id, const char *prefix, const char *ext,
                                  char *out, size_t cap) {
  const char *base = getenv("EDR_RESPONSE_ARTIFACT_DIR");
  char root[700];
  if (base && base[0]) {
    snprintf(root, sizeof(root), "%s", base);
  } else {
#ifdef _WIN32
    const char *tmp = getenv("TEMP");
    if (!tmp || !tmp[0]) {
      tmp = getenv("TMP");
    }
    if (!tmp || !tmp[0]) {
      tmp = ".";
    }
    snprintf(root, sizeof(root), "%s\\edr_response", tmp);
#else
    snprintf(root, sizeof(root), "%s", "/tmp/edr_response");
#endif
  }
  (void)mkdir_p_quiet(root);
  char safe[180];
  snprintf(safe, sizeof(safe), "%s", (cmd_id && cmd_id[0]) ? cmd_id : "cmd");
  sanitize_component(safe);
#ifdef _WIN32
  snprintf(out, cap, "%s\\%s_%s_%lld.%s", root, prefix ? prefix : "artifact", safe,
           (long long)time(NULL), ext ? ext : "json");
#else
  snprintf(out, cap, "%s/%s_%s_%lld.%s", root, prefix ? prefix : "artifact", safe,
           (long long)time(NULL), ext ? ext : "json");
#endif
}

static void fprint_json_escaped(FILE *f, const char *s) {
  if (!f) {
    return;
  }
  if (!s) {
    s = "";
  }
  for (const char *p = s; *p; p++) {
    unsigned char c = (unsigned char)*p;
    if (c == '"' || c == '\\') {
      fputc('\\', f);
      fputc(c, f);
    } else if (c == '\n') {
      fputs("\\n", f);
    } else if (c == '\r') {
      fputs("\\r", f);
    } else if (c == '\t') {
      fputs("\\t", f);
    } else if (c >= 32u) {
      fputc(c, f);
    } else {
      fputc(' ', f);
    }
  }
}

#ifdef _WIN32
#define EDR_EVENTLOG_XML_MAX (256u * 1024u)

static void eventlog_xml_text(const char *xml, const char *tag, char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!xml || !tag) {
    return;
  }
  char open[64];
  snprintf(open, sizeof(open), "<%s", tag);
  const char *p = strstr(xml, open);
  if (!p) {
    return;
  }
  p = strchr(p, '>');
  if (!p) {
    return;
  }
  p++;
  char close[72];
  snprintf(close, sizeof(close), "</%s>", tag);
  const char *end = strstr(p, close);
  if (!end || end <= p) {
    return;
  }
  size_t n = (size_t)(end - p);
  if (n >= cap) {
    n = cap - 1u;
  }
  memcpy(out, p, n);
  out[n] = '\0';
}

static void eventlog_xml_attr(const char *xml, const char *element, const char *attr,
                              char *out, size_t cap) {
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  char open[96];
  snprintf(open, sizeof(open), "<%s", element ? element : "");
  const char *p = strstr(xml ? xml : "", open);
  if (!p) {
    return;
  }
  const char *close = strchr(p, '>');
  const char *a = strstr(p, attr ? attr : "");
  if (!a || (close && a > close)) {
    return;
  }
  a = strchr(a, '=');
  if (!a || !a[1]) {
    return;
  }
  char quote = a[1] == '\'' || a[1] == '"' ? a[1] : 0;
  const char *start = quote ? a + 2 : a + 1;
  const char *end = quote ? strchr(start, quote) : strpbrk(start, " \t\r\n>");
  if (!end || end <= start) {
    return;
  }
  size_t n = (size_t)(end - start);
  if (n >= cap) {
    n = cap - 1u;
  }
  memcpy(out, start, n);
  out[n] = '\0';
}

static void eventlog_write_windows_record(FILE *f, const char *xml) {
  char event_id[64], provider[256], record_id[64], level[64], timestamp[128], message[4096];
  eventlog_xml_text(xml, "EventID", event_id, sizeof(event_id));
  eventlog_xml_attr(xml, "Provider", "Name", provider, sizeof(provider));
  eventlog_xml_text(xml, "EventRecordID", record_id, sizeof(record_id));
  eventlog_xml_text(xml, "Level", level, sizeof(level));
  eventlog_xml_attr(xml, "TimeCreated", "SystemTime", timestamp, sizeof(timestamp));
  eventlog_xml_text(xml, "Message", message, sizeof(message));
  fputs("{\"schema\":\"edr.eventlog.v1\",\"event_id\":\"", f);
  fprint_json_escaped(f, event_id);
  fputs("\",\"provider\":\"", f);
  fprint_json_escaped(f, provider);
  fputs("\",\"record_id\":\"", f);
  fprint_json_escaped(f, record_id);
  fputs("\",\"level\":\"", f);
  fprint_json_escaped(f, level);
  fputs("\",\"timestamp\":\"", f);
  fprint_json_escaped(f, timestamp);
  fputs("\",\"message\":\"", f);
  fprint_json_escaped(f, message);
  fputs("\",\"event_xml\":\"", f);
  fprint_json_escaped(f, xml);
  fputs("\"}", f);
}

static int eventlog_query_to_file(const char *channel, int max_events, FILE *f,
                                  const char *cmd_id) {
  wchar_t wchannel[256];
  if (!channel || !channel[0]) {
    channel = "Security";
  }
  if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, channel, -1, wchannel, 256)) return -1;
  EVT_HANDLE hq = EvtQuery(NULL, wchannel, L"*", EvtQueryChannelPath);
  if (!hq) {
    return -1;
  }
  EVT_HANDLE events[16];
  DWORD returned = 0;
  int total = 0;
  int first = 1;
  while (total < max_events) {
    if (edr_command_cancel_requested(cmd_id)) {
      EvtClose(hq);
      return -2;
    }
    if (!EvtNext(hq, 16, events, 1000, 0, &returned)) {
      if (GetLastError() != ERROR_NO_MORE_ITEMS) total = -1;
      break;
    }
    for (DWORD i = 0; i < returned; i++) {
      if (edr_command_cancel_requested(cmd_id)) {
        for (DWORD j = i; j < returned; j++) {
          EvtClose(events[j]);
        }
        EvtClose(hq);
        return -2;
      }
      if (total >= max_events) {
        EvtClose(events[i]);
        continue;
      }
      int prior = total;
      DWORD used = 0;
      DWORD props = 0;
      (void)EvtRender(NULL, events[i], EvtRenderEventXml, 0, NULL, &used, &props);
      if (used > 0u && used < EDR_EVENTLOG_XML_MAX) {
        WCHAR *wxml = (WCHAR *)calloc(1, (size_t)used + sizeof(WCHAR));
        if (wxml && EvtRender(NULL, events[i], EvtRenderEventXml, used, wxml, &used, &props)) {
          int need = WideCharToMultiByte(CP_UTF8, 0, wxml, -1, NULL, 0, NULL, NULL);
          if (need > 1) {
            char *utf8 = (char *)malloc((size_t)need);
            if (utf8) {
              WideCharToMultiByte(CP_UTF8, 0, wxml, -1, utf8, need, NULL, NULL);
              if (!first) {
                fputs(",\n", f);
              }
              first = 0;
              eventlog_write_windows_record(f, utf8);
              total++;
              free(utf8);
            }
          }
        }
        free(wxml);
      }
      EvtClose(events[i]);
      if (prior == total) {
        for (DWORD j = i + 1; j < returned; j++) EvtClose(events[j]);
        EvtClose(hq);
        return -1;
      }
    }
  }
  EvtClose(hq);
  return total;
}
#else
static int eventlog_query_to_file(const char *channel, int max_events, FILE *f,
                                  const char *cmd_id) {
  if (max_events <= 0) {
    max_events = 100;
  }
  /* 把 Windows 风格 channel 映射到 journalctl 过滤，不扩大未知通道的范围。 */
  const char *filt = "";
  if (channel && channel[0]) {
    if (strcasecmp(channel, "Security") == 0) {
      filt = " SYSLOG_FACILITY=10 SYSLOG_FACILITY=4"; /* authpriv / auth */
    } else if (strcasecmp(channel, "System") == 0) {
      filt = " -k"; /* 内核日志 */
    } else if (strcasecmp(channel, "Application") == 0) {
      filt = " SYSLOG_FACILITY=1 SYSLOG_FACILITY=3"; /* user / daemon */
    }
  }
  if (!*filt) return -1;
  char cmd[256];
  snprintf(cmd, sizeof(cmd), "journalctl --output=json -n %d%s 2>/dev/null", max_events, filt);
  size_t output_cap = (size_t)max_events * 8192u + 1u;
  if (output_cap > 8u * 1024u * 1024u) {
    output_cap = 8u * 1024u * 1024u;
  }
  char *output = (char *)calloc(1u, output_cap);
  int exit_code = 0;
  if (!output) {
    return -1;
  }
  if (edr_shell_exec_cancellable(cmd, 30, output, output_cap, &exit_code,
                                 rtr_shell_cancel_check, (void *)cmd_id) != 0) {
    free(output);
    return -1;
  }
  if (exit_code == 130 || edr_command_cancel_requested(cmd_id)) {
    free(output);
    return -2;
  }
  if (exit_code != 0 || strlen(output) >= output_cap - 1) {
    free(output);
    return -1;
  }
  int first = 1;
  int count = 0;
  char *line = output;
  while (*line && count < max_events) {
    char *next = strpbrk(line, "\r\n");
    if (next) {
      *next = '\0';
      char *after = next + 1;
      while (*after == '\r' || *after == '\n') after++;
      next = after;
    }
    if (!line[0]) {
      if (!next) break;
      line = next;
      continue;
    }
    cJSON *record = cJSON_ParseWithOpts(line, NULL, 1);
    int valid = cJSON_IsObject(record);
    cJSON_Delete(record);
    if (!valid) {
      free(output);
      return -1;
    }
    if (!first) {
      fputs(",\n", f);
    }
    first = 0;
    fputs(line, f);
    count++;
    if (!next) break;
    line = next;
  }
  free(output);
  return count;
}
#endif

static void do_eventlog_view(const char *cmd_id, const uint8_t *pl, size_t len,
                             const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject eventlog_view: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  int batch = cmd_id && !strncmp(cmd_id, "cmd_eventlog_query_", sizeof("cmd_eventlog_query_") - 1);
  char channel[96];
  if (parse_json_string_field(pl, len, "channel", channel, sizeof(channel)) != 0 || !channel[0]) {
    if (batch) {
      s_rejected++;
      soar_emit(cmd_id, sm, EdrCmdExecRejected, 2, "invalid eventlog channel");
      return;
    }
    snprintf(channel, sizeof(channel), "%s", "Security");
  }
  int max_events = parse_int_json_default(pl, len, "max_events", 100);
  if (max_events <= 0 || max_events > 1000) {
    max_events = 100;
  }
  char path[900];
  command_artifact_path(cmd_id, "eventlog", "json", path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "cannot create eventlog artifact");
    return;
  }
  fputs("{\"channel\":\"", f);
  fprint_json_escaped(f, channel);
  fputs("\",\"events\":[\n", f);
  int count = eventlog_query_to_file(channel, max_events, f, cmd_id);
  if (count == -2 || edr_command_cancel_requested(cmd_id)) {
    fclose(f);
    (void)remove(path);
    audit_both(cmd_id, "eventlog_view: cancelled during collection");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 130, "event log collection cancelled",
                 "cancelled", NULL);
    return;
  }
  if (count < 0) {
    fclose(f);
    (void)remove(path);
    s_exec_fail++;
    audit_both(cmd_id, "eventlog_view: query backend unavailable or query failed");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "eventlog query backend unavailable or query failed");
    return;
  }
  fprintf(f, "\n],\"total\":%d}\n", count);
  int write_failed = ferror(f);
  char sha[65] = {0};
  if (fclose(f) || write_failed || file_sha256_hex(path, sha) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 4, "cannot finalize eventlog artifact");
    return;
  }
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "eventlog", path, sha,
                                                        minio_key, sizeof(minio_key));
  if (batch) {
    if (upload_rc != 0) {
      s_exec_fail++;
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "eventlog artifact upload failed");
      return;
    }
    s_handled++;
    s_exec_ok++;
    soar_emit(cmd_id, sm, EdrCmdExecOk, 0, "eventlog artifact uploaded");
    return;
  }
  char pathj[1200], channelj[256], keyj[1200], artifacts[3200], detail[4096];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(channelj, sizeof(channelj), channel);
  json_escape_to(keyj, sizeof(keyj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"eventlog\",\"path\":%s,\"sha256\":\"%s\",\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, upload_rc == 0 ? "ok" : "failed", keyj);
  /* 内联回流:事件只在产物里,上传失败时不内联会"成功却无数据"。读回产物({channel,events,total},
   * 受 max_events 约束)直接作 detail;上传失败仅降级 ok_upload_failed,不判任务失败。 */
  detail[0] = '\0';
  {
    unsigned long long fsz = 0ull;
    long long fmt_unused = 0;
    if (file_size_mtime(path, &fsz, &fmt_unused) == 0 && fsz > 0ull && fsz < sizeof(detail)) {
      FILE *rf = fopen(path, "rb");
      if (rf) {
        size_t rn = fread(detail, 1, sizeof(detail) - 1, rf);
        fclose(rf);
        detail[rn] = '\0';
        if (rn == 0u || detail[0] != '{') {
          detail[0] = '\0';
        }
      }
    }
  }
  if (!detail[0]) {
    snprintf(detail, sizeof(detail),
             "{\"channel\":%s,\"count\":%d,\"artifact_path\":%s,\"sha256\":\"%s\","
             "\"upload_status\":\"%s\",\"minio_key\":%s}",
             channelj, count, pathj, sha, upload_rc == 0 ? "ok" : "failed", keyj);
  }
  s_handled++;
  s_exec_ok++;
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail,
               upload_rc == 0 ? "ok" : "ok_upload_failed", artifacts);
}

#ifdef _WIN32
static HKEY registry_parse_root(const char *key_path, const char **subkey_out) {
  if (!key_path || !subkey_out) {
    return NULL;
  }
  if (strncmp(key_path, "HKLM\\", 5) == 0 || strncmp(key_path, "HKLM/", 5) == 0) {
    *subkey_out = key_path + 5;
    return HKEY_LOCAL_MACHINE;
  }
  if (strncmp(key_path, "HKCU\\", 5) == 0 || strncmp(key_path, "HKCU/", 5) == 0) {
    *subkey_out = key_path + 5;
    return HKEY_CURRENT_USER;
  }
  if (strncmp(key_path, "HKU\\", 4) == 0 || strncmp(key_path, "HKU/", 4) == 0) {
    *subkey_out = key_path + 4;
    return HKEY_USERS;
  }
  if (strncmp(key_path, "HKCR\\", 5) == 0 || strncmp(key_path, "HKCR/", 5) == 0) {
    *subkey_out = key_path + 5;
    return HKEY_CLASSES_ROOT;
  }
  if (strncmp(key_path, "HKCC\\", 5) == 0 || strncmp(key_path, "HKCC/", 5) == 0) {
    *subkey_out = key_path + 5;
    return HKEY_CURRENT_CONFIG;
  }
  return NULL;
}

static void registry_format_data(FILE *f, DWORD type, const BYTE *data, DWORD size) {
  if (!f || !data) {
    return;
  }
  if (type == REG_SZ || type == REG_EXPAND_SZ || type == REG_MULTI_SZ) {
    char *tmp = (char *)calloc(1, (size_t)size + 1u);
    if (tmp) {
      memcpy(tmp, data, size);
      fprint_json_escaped(f, tmp);
      free(tmp);
    }
  } else if (type == REG_DWORD && size >= sizeof(DWORD)) {
    DWORD v = 0;
    memcpy(&v, data, sizeof(v));
    fprintf(f, "0x%08lx", (unsigned long)v);
  } else if (type == REG_QWORD && size >= 8u) {
    unsigned long long v = 0;
    memcpy(&v, data, sizeof(v));
    fprintf(f, "0x%016llx", v);
  } else {
    fputs("hex:", f);
    DWORD n = size < 128u ? size : 128u;
    for (DWORD i = 0; i < n; i++) {
      fprintf(f, "%02x", data[i]);
    }
  }
}

static int registry_values_to_file(const char *key_path, int max_values, FILE *f) {
  const char *subkey = NULL;
  HKEY root = registry_parse_root(key_path, &subkey);
  if (!root || !subkey) {
    return -1;
  }
  HKEY hkey;
  if (RegOpenKeyExA(root, subkey, 0, KEY_READ, &hkey) != ERROR_SUCCESS) {
    return -1;
  }
  int first = 1;
  int count = 0;
  for (DWORD idx = 0; count < max_values; idx++) {
    char name[512];
    BYTE data[8192];
    DWORD name_size = sizeof(name);
    DWORD data_size = sizeof(data);
    DWORD type = 0;
    LONG lr = RegEnumValueA(hkey, idx, name, &name_size, NULL, &type, data, &data_size);
    if (lr != ERROR_SUCCESS) {
      break;
    }
    if (!first) {
      fputs(",\n", f);
    }
    first = 0;
    fputs("{\"name\":\"", f);
    fprint_json_escaped(f, name);
    fprintf(f, "\",\"type\":%lu,\"data\":\"", (unsigned long)type);
    registry_format_data(f, type, data, data_size);
    fputs("\"}", f);
    count++;
  }
  RegCloseKey(hkey);
  return count;
}
#endif

static void do_registry_query(const char *cmd_id, const uint8_t *pl, size_t len,
                              const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject registry_query: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  if (cmd_id && !strncmp(cmd_id, "cmd_registry_query_", sizeof("cmd_registry_query_")-1)) {
#ifdef _WIN32
    const EdrCommandResultAuthorization *a = sm ? &sm->result_authorization : NULL;
    cJSON *contract = a && !strcmp(a->command_id, cmd_id) && !strcmp(a->command_type, "reg_query")
        ? edr_egress_parse_purpose_object(a->content_contract, strlen(a->content_contract)) : NULL;
    const char *kind = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(contract, "kind"));
    cJSON *filter = cJSON_GetObjectItemCaseSensitive(contract, "request");
    char query[4096], reason[160];
    int valid = kind && !strcmp(kind, "batch_registry") && cJSON_IsObject(filter) &&
                cJSON_GetArraySize(filter) == 2 && cJSON_HasObjectItem(filter, "registry_path") &&
                cJSON_HasObjectItem(filter, "registry_mode") &&
                cJSON_PrintPreallocated(filter, query, sizeof(query), 0) &&
                edr_command_contract_validate("rtq_execute", (const uint8_t *)query, strlen(query), reason, sizeof(reason));
    cJSON_Delete(contract);
    if (valid) {
      edr_response_rtq_execute(cmd_id, (const uint8_t *)query, strlen(query), sm);
      return;
    }
#endif
    s_rejected++;
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 2, "Windows signed registry scope required");
    return;
  }
  char key[1024];
  if (parse_json_string_field(pl, len, "key", key, sizeof(key)) != 0 &&
      parse_json_string_field(pl, len, "path", key, sizeof(key)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "missing registry key");
    return;
  }
  int max_values = parse_int_json_default(pl, len, "max_values", 200);
  if (max_values <= 0 || max_values > 1000) {
    max_values = 200;
  }
#ifndef _WIN32
  char keyj[1400], detail[1800];
  json_escape_to(keyj, sizeof(keyj), key);
  snprintf(detail, sizeof(detail), "{\"key\":%s,\"supported\":false,\"platform\":\"non_windows\"}", keyj);
  s_handled++;
  s_exec_ok++;
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
#else
  char path[900];
  command_artifact_path(cmd_id, "registry", "json", path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "cannot create registry artifact");
    return;
  }
  fputs("{\"key\":\"", f);
  fprint_json_escaped(f, key);
  fputs("\",\"values\":[\n", f);
  int count = registry_values_to_file(key, max_values, f);
  if (count < 0) {
    count = 0;
  }
  fprintf(f, "\n],\"total\":%d}\n", count);
  fclose(f);
  char sha[65];
  sha[0] = '\0';
  (void)file_sha256_hex(path, sha);
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "registry", path, sha,
                                                        minio_key, sizeof(minio_key));
  char pathj[1200], keyj[1400], minioj[1200], artifacts[4800], detail[4800];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(keyj, sizeof(keyj), key);
  json_escape_to(minioj, sizeof(minioj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"registry\",\"path\":%s,\"registry_key\":%s,\"sha256\":\"%s\","
           "\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, keyj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  /* 内联回流:注册表值只在产物文件里,上传失败时若不内联,前端会"成功却无数据"。
   * 读回产物({key,values,total},受 max_values 约束体积可控)直接作 detail,
   * 前端 extractRecords 取 values;上传失败仅降级 ok_upload_failed,不再判任务失败。 */
  detail[0] = '\0';
  {
    unsigned long long fsz = 0ull;
    long long fmt_unused = 0;
    if (file_size_mtime(path, &fsz, &fmt_unused) == 0 && fsz > 0ull && fsz < sizeof(detail)) {
      FILE *rf = fopen(path, "rb");
      if (rf) {
        size_t rn = fread(detail, 1, sizeof(detail) - 1, rf);
        fclose(rf);
        detail[rn] = '\0';
        if (rn == 0u || detail[0] != '{') {
          detail[0] = '\0';
        }
      }
    }
  }
  if (!detail[0]) {
    /* 产物过大或读回失败:退化为摘要 detail(仅 count),数据仍在产物中。 */
    snprintf(detail, sizeof(detail),
             "{\"key\":%s,\"count\":%d,\"artifact_path\":%s,\"sha256\":\"%s\","
             "\"upload_status\":\"%s\",\"minio_key\":%s}",
             keyj, count, pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  }
  s_handled++;
  s_exec_ok++;
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail,
               upload_rc == 0 ? "ok" : "ok_upload_failed", artifacts);
#endif
}

static void do_quarantine_file(const char *cmd_id, const uint8_t *pl, size_t len,
                               const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject quarantine_file: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  char path[1024];
  if (parse_path_json(pl, len, path, sizeof(path)) != 0 || !file_exists_c(path)) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid path or file not found");
    return;
  }
  char reason[256];
  if (parse_json_string_field(pl, len, "reason", reason, sizeof(reason)) != 0) {
    snprintf(reason, sizeof(reason), "%s", "manual");
  }
  char base[700];
  quarantine_base_dir(base, sizeof(base));
  if (mkdir_p_quiet(base) != 0 || response_file_security_lock(base, 1) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "quarantine directory create failed");
    return;
  }
  char stem[512];
  char safe_cmd[128];
  char safe_base[256];
  const char *cmd_name = (cmd_id && cmd_id[0]) ? cmd_id : "cmd";
  const char *base_name = path_basename_c(path);
  size_t cmd_n = strlen(cmd_name);
  size_t base_n = strlen(base_name);
  if (cmd_n >= sizeof(safe_cmd)) {
    cmd_n = sizeof(safe_cmd) - 1u;
  }
  if (base_n >= sizeof(safe_base)) {
    base_n = sizeof(safe_base) - 1u;
  }
  memcpy(safe_cmd, cmd_name, cmd_n);
  safe_cmd[cmd_n] = '\0';
  memcpy(safe_base, base_name, base_n);
  safe_base[base_n] = '\0';
  snprintf(stem, sizeof(stem), "%lld_%s_%s", (long long)time(NULL),
           safe_cmd, safe_base);
  sanitize_component(stem);
  char qpath[1400], meta[1400];
#ifdef _WIN32
  snprintf(qpath, sizeof(qpath), "%s\\%s.bin", base, stem);
  snprintf(meta, sizeof(meta), "%s\\%s.meta", base, stem);
#else
  snprintf(qpath, sizeof(qpath), "%s/%s.bin", base, stem);
  snprintf(meta, sizeof(meta), "%s/%s.meta", base, stem);
#endif
  unsigned long long sz = 0;
  long long mt = 0;
  char sha[65];
  sha[0] = '\0';
  EdrResponseFileSecurity saved;
  if (response_file_security_snapshot(path, &saved) != 0 ||
      file_size_mtime(path, &sz, &mt) != 0 || file_sha256_hex(path, sha) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "source evidence or security snapshot failed; source untouched");
    return;
  }
  cJSON *record = cJSON_CreateObject();
  int record_ok = record &&
      cJSON_AddStringToObject(record, "schema", "edr.file.quarantine.v2") &&
      cJSON_AddStringToObject(record, "original_path", path) &&
      cJSON_AddStringToObject(record, "sha256", sha) &&
      cJSON_AddStringToObject(record, "dacl", saved.dacl) &&
      cJSON_AddNumberToObject(record, "attributes", saved.attributes) &&
      cJSON_AddNumberToObject(record, "mode", saved.mode) &&
      cJSON_AddNumberToObject(record, "uid", saved.uid) &&
      cJSON_AddNumberToObject(record, "gid", saved.gid) &&
      cJSON_AddStringToObject(record, "reason", reason);
  int metadata_ok = record_ok && quarantine_write_metadata(meta, record) == 0;
  cJSON_Delete(record);
  if (!metadata_ok) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "durable metadata create failed; source untouched");
    return;
  }
  if (quarantine_move_no_replace(path, qpath) != 0) {
    quarantine_failure(cmd_id, sm, 4, "no-overwrite move failed (conflict or unsupported volume); metadata retained", meta, qpath);
    return;
  }
  if (!quarantine_hash_matches(qpath, sha) || response_file_security_lock(qpath, 0) != 0 ||
      !quarantine_hash_matches(qpath, sha) ||
      file_exists_c(path)) {
    int rollback_ok = quarantine_rollback(qpath, path, sha, &saved) == 0;
    quarantine_failure(cmd_id, sm, 5, rollback_ok ?
              "quarantine verification failed; rollback verified; metadata retained" :
              "quarantine verification failed; rollback failed; remaining files retained", meta, qpath);
    return;
  }
  char stemj[700], pathj[1400], qpathj[1600], metaj[1600], detail[5600];
  json_escape_to(stemj, sizeof(stemj), stem);
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(qpathj, sizeof(qpathj), qpath);
  json_escape_to(metaj, sizeof(metaj), meta);
  snprintf(detail, sizeof(detail),
           "{\"quarantine_id\":%s,\"original_path\":%s,\"quarantine_path\":%s,"
           "\"meta_path\":%s,\"sha256\":\"%s\",\"size\":%llu,\"locked\":true}",
           stemj, pathj, qpathj, metaj, sha, sz);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "quarantine_file: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static int quarantine_read_metadata(const char *meta, char *original, size_t cap,
                                     char *sha, EdrResponseFileSecurity *saved) {
  EdrResponseFileSecurity ignored;
  if (response_file_security_snapshot(meta, &ignored) != 0) return -1;
  FILE *f = fopen(meta, "rb");
  if (!f) return -1;
  char raw[16384];
  size_t n = fread(raw, 1, sizeof(raw) - 1u, f);
  int ok = !ferror(f) && feof(f);
  if (fclose(f) != 0) ok = 0;
  raw[n] = '\0';
  cJSON *record = ok ? cJSON_ParseWithOpts(raw, NULL, 1) : NULL;
  if (!cJSON_IsObject(record)) { cJSON_Delete(record); return -1; }
  const cJSON *item;
  cJSON_ArrayForEach(item, record) {
    if (cJSON_GetObjectItemCaseSensitive(record, item->string) != item) ok = 0;
  }
  const cJSON *schema = cJSON_GetObjectItemCaseSensitive(record, "schema");
  const cJSON *path = cJSON_GetObjectItemCaseSensitive(record, "original_path");
  const cJSON *digest = cJSON_GetObjectItemCaseSensitive(record, "sha256");
  const cJSON *dacl = cJSON_GetObjectItemCaseSensitive(record, "dacl");
  ok = ok && cJSON_IsString(schema) && strcmp(schema->valuestring, "edr.file.quarantine.v2") == 0 &&
      cJSON_IsString(path) && path->valuestring[0] && strlen(path->valuestring) < cap &&
      cJSON_IsString(digest) && strlen(digest->valuestring) == 64u &&
      strspn(digest->valuestring, "0123456789abcdef") == 64u &&
      cJSON_IsString(dacl) && strlen(dacl->valuestring) < sizeof(saved->dacl);
  const char *keys[] = {"attributes", "mode", "uid", "gid"};
  uint32_t *fields[] = {&saved->attributes, &saved->mode, &saved->uid, &saved->gid};
  for (size_t i = 0; i < 4u; ++i) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(record, keys[i]);
    if (!cJSON_IsNumber(v) || v->valuedouble < 0 || v->valuedouble > UINT32_MAX ||
        v->valuedouble != (double)(uint32_t)v->valuedouble) { ok = 0; break; }
    *fields[i] = (uint32_t)v->valuedouble;
  }
  if (saved->mode > 07777u) ok = 0;
  if (ok) {
    memcpy(original, path->valuestring, strlen(path->valuestring) + 1u);
    memcpy(sha, digest->valuestring, 65u);
    memcpy(saved->dacl, dacl->valuestring, strlen(dacl->valuestring) + 1u);
  }
  cJSON_Delete(record);
  return ok ? 0 : -1;
}

static void do_unquarantine_file(const char *cmd_id, const uint8_t *pl, size_t len,
                                 const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject unquarantine_file: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  char qid[512];
  char base[700], meta[1400];
  quarantine_base_dir(base, sizeof(base));
  char direct_qpath[1400], direct_restore[1400];
  int has_direct_paths = parse_json_string_field(pl, len, "quarantine_path", direct_qpath,
                                                   sizeof(direct_qpath)) == 0 &&
                         (parse_json_string_field(pl, len, "dest", direct_restore,
                                                   sizeof(direct_restore)) == 0 ||
                          parse_json_string_field(pl, len, "restore_path", direct_restore,
                                                   sizeof(direct_restore)) == 0);
  if (has_direct_paths && (!direct_qpath[0] || !direct_restore[0] ||
                           strlen(direct_qpath) >= 1024u ||
                           strlen(direct_restore) >= 1024u)) {
    has_direct_paths = 0;
  }
  if (has_direct_paths) {
    if (!quarantine_path_allowed(base, direct_qpath) || !file_exists_c(direct_qpath)) {
      s_exec_fail++;
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "quarantine_path is outside quarantine directory or missing");
      return;
    }
    snprintf(qid, sizeof(qid), "%s", path_basename_c(direct_qpath));
    char *dot = strrchr(qid, '.');
    if (dot && strcmp(dot, ".bin") == 0) {
      *dot = '\0';
    }
  } else if (parse_json_string_field(pl, len, "quarantine_id", qid, sizeof(qid)) != 0 &&
             parse_json_string_field(pl, len, "id", qid, sizeof(qid)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "missing quarantine_id or quarantine_path/dest");
    return;
  }
  if (!qid[0] || strspn(qid, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_.-") != strlen(qid) ||
      strcmp(qid, ".") == 0 || strcmp(qid, "..") == 0 ||
      response_file_security_lock(base, 1) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "invalid quarantine identity or unsafe directory");
    return;
  }
#ifdef _WIN32
  snprintf(meta, sizeof(meta), "%s\\%s.meta", base, qid);
#else
  snprintf(meta, sizeof(meta), "%s/%s.meta", base, qid);
#endif
  char qpath[1400], original[1024], restore[1400], sha[65];
  EdrResponseFileSecurity saved = {0};
#ifdef _WIN32
  snprintf(qpath, sizeof(qpath), "%s\\%s.bin", base, qid);
#else
  snprintf(qpath, sizeof(qpath), "%s/%s.bin", base, qid);
#endif
  if (quarantine_read_metadata(meta, original, sizeof(original), sha, &saved) != 0 ||
      !quarantine_hash_matches(qpath, sha)) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3,
              "quarantine metadata/security/hash invalid; legacy metadata requires manual recovery; files retained");
    return;
  }
  if (has_direct_paths) {
    if (strcmp(qpath, direct_qpath) != 0) {
      s_exec_fail++;
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "quarantine_path does not match metadata identity");
      return;
    }
    snprintf(restore, sizeof(restore), "%s", direct_restore);
  } else {
    if (parse_json_string_field(pl, len, "restore_path", restore, sizeof(restore)) != 0) {
      snprintf(restore, sizeof(restore), "%s", original);
    }
  }
  if (file_exists_c(restore)) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 4, "restore target already exists");
    return;
  }
  if (quarantine_unlock(qpath) != 0 || quarantine_move_no_replace(qpath, restore) != 0) {
    int locked = response_file_security_lock(qpath, 0) == 0;
    quarantine_failure(cmd_id, sm, 5, locked ? "restore move failed; quarantine relocked; metadata retained" :
              "restore move failed; relock failed; metadata retained", meta, qpath);
    return;
  }
  if (!quarantine_hash_matches(restore, sha) || response_file_security_restore(restore, &saved) != 0) {
    int returned = quarantine_unlock(restore) == 0 && quarantine_move_no_replace(restore, qpath) == 0 && response_file_security_lock(qpath, 0) == 0;
    quarantine_failure(cmd_id, sm, 5, returned ?
              "restore evidence/security verification failed; file returned to quarantine; metadata retained" :
              "restore verification and rollback failed; inspect destination and quarantine; metadata retained", meta, qpath);
    return;
  }
  if (remove(meta) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "file restored and verified but metadata cleanup failed");
    return;
  }
  char qidj[700], restorej[1400], originalj[1400], detail[4200];
  json_escape_to(qidj, sizeof(qidj), qid);
  json_escape_to(restorej, sizeof(restorej), restore);
  json_escape_to(originalj, sizeof(originalj), original);
  snprintf(detail, sizeof(detail),
           "{\"quarantine_id\":%s,\"restored_path\":%s,\"original_path\":%s}",
           qidj, restorej, originalj);
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "unquarantine_file: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static void forensic_copy_lines(const char *jobdir, const uint8_t *pl, size_t len) {
  if (!response_forensic_copy_paths_enabled() || !pl || len == 0u) {
    return;
  }
  char work[8192];
  if (len >= sizeof(work)) {
    len = sizeof(work) - 1u;
  }
  memcpy(work, pl, len);
  work[len] = 0;
  char *p = work;
  int idx = 0;
  for (;;) {
    char *line = p;
    char *nl = strchr(p, '\n');
    if (nl) {
      *nl = 0;
    }
    while (*line == ' ' || *line == '\r') {
      line++;
    }
    if (line[0] && line[0] != '#') {
      char dst[900];
#ifdef _WIN32
      snprintf(dst, sizeof(dst), "%s\\copied_%02d", jobdir, idx++);
#else
      snprintf(dst, sizeof(dst), "%s/copied_%02d", jobdir, idx++);
#endif
      (void)forensic_copy_one_file(line, dst);
    }
    if (!nl) {
      break;
    }
    p = nl + 1;
  }
}

typedef struct {
  int used;
  int retry_count;
  int64_t next_audit_ms;
  char command_id[128];
} DupRunningAuditThrottleSlot;

typedef struct {
  int used;
  int64_t next_check_ms;
  char path[1000];
} OutboxPolicyHoldCooldownSlot;

static DupRunningAuditThrottleSlot s_dup_running_audit[16];
static uint32_t s_dup_running_audit_next = 0u;
static OutboxPolicyHoldCooldownSlot s_outbox_policy_hold[32];
static uint32_t s_outbox_policy_hold_next = 0u;

#ifdef _WIN32
static CRITICAL_SECTION s_command_throttle_lock;
static volatile LONG s_command_throttle_lock_ready;
static void command_throttle_lock(void) {
  LONG state = InterlockedCompareExchange(&s_command_throttle_lock_ready, 1, 0);
  if (state == 0) {
    InitializeCriticalSection(&s_command_throttle_lock);
    InterlockedExchange(&s_command_throttle_lock_ready, 2);
  } else {
    while (InterlockedCompareExchange(&s_command_throttle_lock_ready, 0, 0) == 1) {
      Sleep(0);
    }
  }
  EnterCriticalSection(&s_command_throttle_lock);
}
static void command_throttle_unlock(void) { LeaveCriticalSection(&s_command_throttle_lock); }
#else
static pthread_mutex_t s_command_throttle_lock = PTHREAD_MUTEX_INITIALIZER;
static void command_throttle_lock(void) { pthread_mutex_lock(&s_command_throttle_lock); }
static void command_throttle_unlock(void) { pthread_mutex_unlock(&s_command_throttle_lock); }
#endif

static int command_dup_running_audit_due(const char *command_id, int retry_count, int64_t now_ms) {
  const char *raw = getenv("EDR_COMMAND_DUP_RUNNING_AUDIT_MS");
  uint32_t cooldown_ms = 60000u;
  if (raw && strcmp(raw, "0") == 0) {
    return 1;
  }
  cooldown_ms = command_u32_env_clamped("EDR_COMMAND_DUP_RUNNING_AUDIT_MS", 60000u, 1000u, 300000u);
  if (!command_id || !command_id[0]) return 1;
  command_throttle_lock();
  DupRunningAuditThrottleSlot *slot = NULL;
  DupRunningAuditThrottleSlot *free_slot = NULL;
  for (size_t i = 0u; i < 16u; ++i) {
    DupRunningAuditThrottleSlot *s = &s_dup_running_audit[i];
    if (!s->used) {
      if (!free_slot) free_slot = s;
      continue;
    }
    if (strcmp(s->command_id, command_id) == 0) {
      slot = s;
      break;
    }
  }
  if (slot && slot->retry_count == retry_count && now_ms < slot->next_audit_ms) {
    command_throttle_unlock();
    return 0;
  }
  if (!slot) {
    slot = free_slot ? free_slot : &s_dup_running_audit[s_dup_running_audit_next++ % 16u];
  }
  slot->used = 1;
  slot->retry_count = retry_count;
  slot->next_audit_ms = now_ms + (int64_t)cooldown_ms;
  snprintf(slot->command_id, sizeof(slot->command_id), "%s", command_id);
  command_throttle_unlock();
  return 1;
}

static uint32_t outbox_policy_hold_recheck_ms(void) {
  const char *raw = getenv("EDR_FORENSIC_POLICY_HOLD_RECHECK_MS");
  if (raw && strcmp(raw, "0") == 0) {
    return 0u;
  }
  return command_u32_env_clamped("EDR_FORENSIC_POLICY_HOLD_RECHECK_MS", 60000u, 1000u, 300000u);
}

static int outbox_policy_hold_skip(const char *path, int64_t now_ms) {
  uint32_t recheck_ms = outbox_policy_hold_recheck_ms();
  if (recheck_ms == 0u || !path || !path[0]) return 0;
  command_throttle_lock();
  int skip = 0;
  for (size_t i = 0u; i < 32u; ++i) {
    OutboxPolicyHoldCooldownSlot *s = &s_outbox_policy_hold[i];
    if (s->used && strcmp(s->path, path) == 0) {
      if (now_ms < s->next_check_ms) skip = 1;
      break;
    }
  }
  command_throttle_unlock();
  return skip;
}

static void outbox_policy_hold_record(const char *path, int64_t now_ms, int is_held) {
  uint32_t recheck_ms = outbox_policy_hold_recheck_ms();
  if (!path || !path[0]) return;
  command_throttle_lock();
  OutboxPolicyHoldCooldownSlot *slot = NULL;
  OutboxPolicyHoldCooldownSlot *free_slot = NULL;
  for (size_t i = 0u; i < 32u; ++i) {
    OutboxPolicyHoldCooldownSlot *s = &s_outbox_policy_hold[i];
    if (!s->used) {
      if (!free_slot) free_slot = s;
      continue;
    }
    if (strcmp(s->path, path) == 0) {
      slot = s;
      break;
    }
  }
  if (!is_held || recheck_ms == 0u) {
    if (slot) memset(slot, 0, sizeof(*slot));
    command_throttle_unlock();
    return;
  }
  if (!slot) {
    slot = free_slot ? free_slot : &s_outbox_policy_hold[s_outbox_policy_hold_next++ % 32u];
  }
  slot->used = 1;
  slot->next_check_ms = now_ms + (int64_t)recheck_ms;
  snprintf(slot->path, sizeof(slot->path), "%s", path);
  command_throttle_unlock();
}

static void flush_upload_outbox(void) {
  static char scan_dir[700];
  static uint32_t next_scan_index;
  char dir[700];
  edr_command_upload_outbox_dir(dir, sizeof(dir));
  if (strcmp(scan_dir, dir) != 0) {
    snprintf(scan_dir, sizeof(scan_dir), "%s", dir);
    next_scan_index = 0u;
  }
  int64_t now_ms = command_now_ms();
  if(delivery_health_upload_locally_paused(now_ms))return;
  uint32_t max_per_poll = command_u32_env_clamped("EDR_UPLOAD_OUTBOX_MAX_PER_POLL", 1u, 1u, 64u);
  static size_t stage_cursor;
  if(edr_storage_artifact_reserved()) {
    EdrCommandArtifactStage stage;
    if(edr_command_state_artifact_next(&stage_cursor,&stage)==1) {
      (void)edr_command_upload_outbox_publish_stage(&stage);
      /* Recovery consumes one existing outbox poll slot, never adds another
       * background pass or increases the configured work budget. */
      if(--max_per_poll==0u)return;
    }
  }
  uint32_t attempted_this_poll = 0u;
  uint32_t seen_this_poll = 0u;
  uint32_t scan_start = next_scan_index, examined_this_poll = 0u;
  int traversal_complete = 1;
#ifdef _WIN32
  char pattern[900];
  snprintf(pattern, sizeof(pattern), "%s\\*.pending", dir);
  WIN32_FIND_DATAA fd;
  HANDLE h = FindFirstFileA(pattern, &fd);
  if (h == INVALID_HANDLE_VALUE) {
    return;
  }
  do {
    if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
      char path[1000];
      snprintf(path, sizeof(path), "%s\\%s", dir, fd.cFileName);
      seen_this_poll++;
      /* Continue from the previous pass even when a damaged file cannot be
       * retired. Use the existing poll budget for artifact hashing as well as
       * network attempts. Directory changes
       * can defer a record to the next wrap, but cannot pin every poll to it. */
      if (seen_this_poll - 1u < scan_start || examined_this_poll >= max_per_poll ||
          attempted_this_poll >= max_per_poll) continue;
      if (outbox_policy_hold_skip(path, now_ms)) {
        next_scan_index = seen_this_poll;
        continue;
      }
      examined_this_poll++;
      next_scan_index = seen_this_poll;
      int attempted = 0;
      int rc = edr_command_upload_outbox_flush_one(path, &attempted);
      outbox_policy_hold_record(path, now_ms, edr_egress_is_policy_hold(rc));
      if (rc == -6) delivery_health_upload_backoff_skipped();
      if (attempted) {
        attempted_this_poll++;
        delivery_health_upload_attempted();
        delivery_health_upload_result(rc!=-1 && rc!=EDR_UPLOAD_OUTBOX_RETRY_PERSIST_FAILED,
            rc==-2 || rc==EDR_UPLOAD_OUTBOX_RETRY_PERSIST_FAILED,now_ms);
      }
      /* Each file persists its own retry due time. One failed destination
       * cannot postpone unrelated due artifacts or lose backoff on restart. */
    }
  } while (FindNextFileA(h, &fd));
  FindClose(h);
#else
  DIR *d = opendir(dir);
  if (!d) {
    return;
  }
  struct dirent *ent;
  while ((ent = readdir(d)) != NULL) {
    const char *name = ent->d_name;
    size_t n = strlen(name);
    if (n > 8u && strcmp(name + n - 8u, ".pending") == 0) {
      char path[1000];
      snprintf(path, sizeof(path), "%s/%s", dir, name);
      seen_this_poll++;
      /* Continue from the previous pass even when a damaged file cannot be
       * retired. Use the existing poll budget for artifact hashing as well as
       * network attempts. Directory changes
       * can defer a record to the next wrap, but cannot pin every poll to it. */
      if (seen_this_poll - 1u < scan_start || examined_this_poll >= max_per_poll ||
          attempted_this_poll >= max_per_poll) continue;
      if (outbox_policy_hold_skip(path, now_ms)) {
        next_scan_index = seen_this_poll;
        continue;
      }
      examined_this_poll++;
      next_scan_index = seen_this_poll;
      int attempted = 0;
      int rc = edr_command_upload_outbox_flush_one(path, &attempted);
      outbox_policy_hold_record(path, now_ms, edr_egress_is_policy_hold(rc));
      if (rc == -6) delivery_health_upload_backoff_skipped();
      if (attempted) {
        attempted_this_poll++;
        delivery_health_upload_attempted();
        delivery_health_upload_result(rc!=-1 && rc!=EDR_UPLOAD_OUTBOX_RETRY_PERSIST_FAILED,
            rc==-2 || rc==EDR_UPLOAD_OUTBOX_RETRY_PERSIST_FAILED,now_ms);
      }
      /* The per-record durable schedule also survives service restarts. */
    }
  }
  closedir(d);
#endif
  if (traversal_complete && (next_scan_index >= seen_this_poll || scan_start >= seen_this_poll))
    next_scan_index = 0u;
  delivery_health_upload_pending(seen_this_poll);
}

/* 取证 velo 仅人工下发 gate:命令需带 initiated_by="operator"(或 payload {"initiated_by":"operator"}/{"manual":true})。
 * env EDR_FORENSIC_OPERATOR_ONLY="0" 可关闭(默认开)。返回 1=放行,0=拒绝。 */
static int forensic_operator_gate(const EdrSoarCommandMeta *sm, const uint8_t *pl, size_t len) {
  const char *e = getenv("EDR_FORENSIC_OPERATOR_ONLY");
  if (e && e[0] == '0') {
    return 1; /* 显式关闭 gate */
  }
  if (sm && sm->initiated_by[0]) {
    if (strcasecmp(sm->initiated_by, "operator") == 0 || strcasecmp(sm->initiated_by, "manual") == 0) {
      return 1;
    }
  }
  /* payload 兜底:结构化解析 {"initiated_by":"operator"/"manual"}(后端对人工命令注入此字段)。
   * 不再用松散 strstr 子串匹配,避免被其它字段值伪造绕过。 */
  char ib[32];
  ib[0] = '\0';
  if (parse_json_string_field(pl, len, "initiated_by", ib, sizeof(ib)) == 0 &&
      (strcasecmp(ib, "operator") == 0 || strcasecmp(ib, "manual") == 0)) {
    return 1;
  }
  return 0;
}

static void do_forensic(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject forensic: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  char base[512];
  const char *o = getenv("EDR_FORENSIC_OUT");
  if (o && o[0]) {
    snprintf(base, sizeof(base), "%s", o);
  } else {
#ifdef _WIN32
    const char *tmp = getenv("TEMP");
    if (!tmp || !tmp[0]) {
      tmp = getenv("TMP");
    }
    if (!tmp || !tmp[0]) {
      tmp = ".";
    }
    snprintf(base, sizeof(base), "%s\\edr_forensic", tmp);
#else
    snprintf(base, sizeof(base), "%s", "/tmp/edr_forensic");
#endif
  }
  const char *job = (cmd_id && cmd_id[0]) ? cmd_id : "job";
  char dir[700];
#ifdef _WIN32
  snprintf(dir, sizeof(dir), "%s\\%s", base, job);
  {
    char cmdline[900];
    snprintf(cmdline, sizeof(cmdline), "cmd /c mkdir \"%s\" 2>nul", dir);
    (void)system(cmdline);
  }
#else
  snprintf(dir, sizeof(dir), "%s/%s", base, job);
  {
    char cmdline[800];
    snprintf(cmdline, sizeof(cmdline), "mkdir -p \"%s\" 2>/dev/null", dir);
    if (system(cmdline) != 0) {
      s_exec_fail++;
      audit_both(cmd_id, "forensic: output directory create failed");
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "forensic output directory create failed");
      return;
    }
  }
#endif
  char manifest[800];
#ifdef _WIN32
  snprintf(manifest, sizeof(manifest), "%s\\manifest.txt", dir);
#else
  snprintf(manifest, sizeof(manifest), "%s/manifest.txt", dir);
#endif
  FILE *f = fopen(manifest, "w");
  if (!f) {
    s_exec_fail++;
    audit_both(cmd_id, "forensic: 写 manifest 失败");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "manifest write failed");
    return;
  }
  fprintf(f, "command_id=%s\npayload_len=%zu\n", cmd_id ? cmd_id : "", len);
  {
    char shahex[65];
    if (pl && len > 0u) {
      (void)edr_sha256_hex(pl, len, shahex);
      fprintf(f, "payload_sha256=%s\n", shahex);
    } else {
      fprintf(f, "payload_sha256=\n");
    }
  }
#ifdef _WIN32
  fprintf(f, "platform=windows\n");
  {
    char hn[256];
    DWORD hnl = sizeof(hn);
    if (GetComputerNameA(hn, &hnl)) {
      fprintf(f, "hostname=%s\n", hn);
    }
  }
#else
  fprintf(f, "platform=posix\n");
  {
    char hn[256];
    if (gethostname(hn, sizeof(hn)) == 0) {
      hn[sizeof(hn) - 1] = '\0';
      fprintf(f, "hostname=%s\n", hn);
    }
  }
#endif
  if (edr_command_get_config()) {
    fprintf(f, "endpoint_id=%s\ntenant_id=%s\n", edr_command_get_config()->agent.endpoint_id[0] ? edr_command_get_config()->agent.endpoint_id : "",
            edr_command_get_config()->agent.tenant_id[0] ? edr_command_get_config()->agent.tenant_id : "");
  }
  fclose(f);
  forensic_copy_lines(dir, pl, len);
  char bundle[800];
#ifdef _WIN32
  snprintf(bundle, sizeof(bundle), "%s\\bundle.tgz", dir);
  {
    char tarcmd[1800];
    snprintf(tarcmd, sizeof(tarcmd), "cmd /c tar czf \"%s\" -C \"%s\" . 2>nul", bundle, dir);
    (void)system(tarcmd);
  }
#else
  snprintf(bundle, sizeof(bundle), "%s/bundle.tgz", dir);
  {
    char tarcmd[1700];
    snprintf(tarcmd, sizeof(tarcmd), "tar czf \"%s\" -C \"%s\" . 2>/dev/null", bundle, dir);
    if (system(tarcmd) != 0) {
      s_exec_fail++;
      audit_both(cmd_id, "forensic: bundle archive command failed");
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "forensic bundle create failed");
      return;
    }
  }
#endif
  if (!file_exists_c(bundle)) {
    s_exec_fail++;
    audit_both(cmd_id, "forensic: bundle.tgz 生成失败");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "forensic bundle create failed");
    return;
  }
  char bundle_sha[65];
  bundle_sha[0] = '\0';
  (void)file_sha256_hex(bundle, bundle_sha);
  char upload_key[1024];
  upload_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "forensic", bundle, bundle_sha,
                                                        upload_key, sizeof(upload_key));
  int outbox_rc = 0;
  if (upload_rc != 0) {
    outbox_rc = edr_command_upload_outbox_write_legacy(cmd_id, bundle, bundle_sha, manifest);
  }
  char manifest_json[900];
#ifdef _WIN32
  snprintf(manifest_json, sizeof(manifest_json), "%s\\artifact_manifest.json", dir);
#else
  snprintf(manifest_json, sizeof(manifest_json), "%s/artifact_manifest.json", dir);
#endif
  {
    FILE *af = fopen(manifest_json, "w");
    if (af) {
      char mj[1200], bj[1200], kj[1200];
      json_escape_to(mj, sizeof(mj), manifest);
      json_escape_to(bj, sizeof(bj), bundle);
      json_escape_to(kj, sizeof(kj), upload_key);
      fprintf(af,
              "{\"command_id\":\"%s\",\"manifest_path\":%s,\"bundle_path\":%s,"
              "\"bundle_sha256\":\"%s\",\"upload_status\":\"%s\",\"minio_key\":%s}\n",
              cmd_id ? cmd_id : "", mj, bj, bundle_sha, upload_rc == 0 ? "ok" : "failed", kj);
      fclose(af);
    }
  }
  s_handled++;
  audit_both(cmd_id, upload_rc == 0
                         ? "forensic: manifest + bundle.tgz + artifact upload ok"
                         : outbox_rc == 0
                               ? "forensic: manifest + bundle.tgz ok; artifact upload failed, queued outbox"
                               : "forensic: artifact upload and retry queue persistence failed; local bundle retained");
  {
    char manifestj[1200], bundlej[1200], keyj[1200], artifacts[4200], detail[4800];
    json_escape_to(manifestj, sizeof(manifestj), manifest);
    json_escape_to(bundlej, sizeof(bundlej), bundle);
    json_escape_to(keyj, sizeof(keyj), upload_key);
    snprintf(artifacts, sizeof(artifacts),
             "[{\"type\":\"forensic_bundle\",\"path\":%s,\"manifest_path\":%s,\"sha256\":\"%s\","
             "\"upload_status\":\"%s\",\"minio_key\":%s}]",
             bundlej, manifestj, bundle_sha, upload_rc == 0 ? "ok" : "failed", keyj);
    snprintf(detail, sizeof(detail),
             "{\"manifest_path\":%s,\"bundle_path\":%s,\"sha256\":\"%s\",\"upload_status\":\"%s\","
             "\"minio_key\":%s,\"outbox\":\"%s\"}",
             manifestj, bundlej, bundle_sha, upload_rc == 0 ? "ok" : "failed", keyj,
             upload_rc == 0 ? "none" : outbox_rc == 0 ? "queued" : "failed");
    if (upload_rc == 0) {
      s_exec_ok++;
      soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, "ok", artifacts);
    } else {
      s_exec_fail++;
      soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 4, detail, "partial_success", artifacts);
    }
  }
}

#ifdef _WIN32
/* Allow one configured ETW flush interval before sampling the FIFO.
 * If the consumer was behind, include arrivals during catch-up once:
 * ETW decoding can publish an older write after the first sample.
 * Never chase a continuously growing queue or move the query cutoff. */
static int wait_for_file_observations(const char *id, int64_t cutoff_ms, int64_t expires_ms) {
  const uint64_t start = command_monotonic_ms();
  uint64_t goal = 0, run = 0, first = 0;
  EdrFileQueryProgress progress = {0};
  int sampled = 0, behind = 1;
  for (unsigned step = 0; step < 750; ++step) {
    if (edr_command_cancel_requested(id)) return -1;
    struct timespec wall;
    if (timespec_get(&wall, TIME_UTC) != TIME_UTC) break;
    int64_t now = (int64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
    uint64_t elapsed = command_monotonic_ms() - start;
    if (now < cutoff_ms || expires_ms - now <= 1500 || elapsed >= 15000u) break;
    int status = edr_preprocess_file_progress(&progress);
    if (status < 0 || (status && run && run != progress.run)) break;
    if (status) {
      if (!run) {
        run = progress.run;
        first = progress.completed;
      }
      if (!sampled && elapsed >= 1000u) {
        goal = progress.pushed;
        sampled = 1;
      }
      if (sampled == 1 && progress.completed >= goal && progress.completed < progress.pushed) {
        goal = progress.pushed;
        sampled = 2;
      }
      if (sampled && progress.completed >= goal) {
        behind = 0;
        break;
      }
    }
    Sleep(20);
  }
  char note[192];
  snprintf(note, sizeof(note), "rtq files progress first=%llu target=%llu completed=%llu elapsed_ms=%llu partial=%d samples=%d",
           (unsigned long long)first, (unsigned long long)goal, (unsigned long long)progress.completed,
           (unsigned long long)(command_monotonic_ms() - start), behind, sampled);
  audit_both(id, note);
  return behind;
}
#endif

static void do_rtq_query(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  if (!edr_command_rtq_readonly_enabled()) {
    s_rejected++;
    audit_both(cmd_id,"reject rtq_query: readonly RTQ disabled");
    soar_emit(cmd_id,sm,EdrCmdExecRejected,1,"readonly RTQ disabled");
    return;
  }
  (void)pl; (void)len; /* Only the already verified frozen purpose owns this query. */
  /* Only signed file queries budget the extra escaping of raw_detail.
   * Preserve the producer ceiling for all other cached queries. */
  char detail[EDR_COMMAND_STATE_DETAIL_CAP];
  size_t cap = 12000u;
  long type;
  if (sm && memchr(sm->result_authorization.content_contract, 0, sizeof(sm->result_authorization.content_contract))) {
    const char *contract = sm->result_authorization.content_contract;
    if (!parse_json_int_field((const uint8_t *)contract, strlen(contract), "event_type", &type) &&
        type == EDR_EVENT_FILE_WRITE) cap = sizeof(detail);
  }
  EdrFileQueryWait wait = NULL;
#ifdef _WIN32
  wait = wait_for_file_observations;
#endif
  if (edr_local_evidence_cache_query_live_json(cmd_id, sm, detail, cap, wait) != 0) {
    s_exec_fail++;
    /* Preserve the first failure locally without logging request/row text
     * or changing the signed failure receipt. */
    static const char *const causes[] = {
      "evidence query authorization invalid", "evidence query authorization expired",
      "evidence query pin capacity exhausted", "evidence query queue pin unavailable or exhausted",
      "evidence query snapshot busy", "evidence query snapshot prepare failed",
      "evidence query storage unavailable", "evidence query queue integrity or storage failure",
      "evidence query deadline reached", "evidence query result byte budget exhausted",
      "evidence query retained context storage failure", "evidence query pre-context integrity failed",
      "evidence query post-context hash or identity invalid"
    };
    const char *cause = "rtq_query: scoped query rejected or unavailable";
    for (size_t i = 0; i < sizeof(causes)/sizeof(causes[0]); ++i)
      if (!strcmp(detail, causes[i])) { cause = causes[i]; break; }
    audit_both(cmd_id, cause);
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, detail);
    return;
  }
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "rtq_query: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

static void command_delivery_notify_script_page(const char *id);

static void do_private_window_query(const char *id, const uint8_t *payload, size_t len,
                                    const EdrSoarCommandMeta *meta, const char *type) {
  const int history = !strcmp(type, EDR_ORDINARY_HISTORY_COMMAND);
  EdrOrdinaryHistoryPageQuery page = {0};
  EdrAlertWindowQuery q = {0}, signed_scope = {0};
  cJSON *contract = NULL, *request = NULL;
  char detail[ALERT_WINDOW_MAX_BYTES + 1u];
  const char *failure = "alert window result authorization invalid";
  struct timespec wall;
  if (!edr_command_rtq_readonly_enabled()) {
    failure = "readonly RTQ disabled";
    goto rejected;
  }
  if (!meta || !id || !payload || !len || len > 4096 || !window_wire_valid(payload, len) || !meta->deadline_ms ||
      meta->deadline_ms > 60000 || meta->issued_at_unix_ms <= 0 ||
      meta->issued_at_unix_ms > INT64_MAX - meta->deadline_ms || timespec_get(&wall, TIME_UTC) != TIME_UTC)
    goto rejected;
  const EdrCommandResultAuthorization *auth = &meta->result_authorization;
  const EdrConfig *cfg = edr_command_get_config();
  if (!memchr(auth->command_id, 0, sizeof(auth->command_id)) || strcmp(auth->command_id, id) ||
      !memchr(auth->command_type, 0, sizeof(auth->command_type)) ||
      strcmp(auth->command_type, type) || !memchr(auth->tenant_id, 0, sizeof(auth->tenant_id)) ||
      !memchr(auth->endpoint_id, 0, sizeof(auth->endpoint_id)) ||
      !memchr(auth->content_contract, 0, sizeof(auth->content_contract)) || !cfg ||
      strcmp(cfg->agent.tenant_id, auth->tenant_id) || strcmp(cfg->agent.endpoint_id, auth->endpoint_id))
    goto rejected;
  contract = edr_egress_parse_purpose_object(auth->content_contract, strlen(auth->content_contract));
  request = edr_egress_parse_purpose_object(payload, len);
  const char *schema = window_string(contract, "schema"), *kind = window_string(contract, "kind");
  uint32_t bytes, rows;
  const cJSON *frozen = cJSON_GetObjectItemCaseSensitive(contract, "request");
  if (history) {
    if (!ordinary_page_scope(frozen, &page) || !cJSON_Compare(frozen, request, 1) ||
        !strcmp(page.previous_task_id, id) || meta->issued_at_unix_ms + meta->deadline_ms > page.expires_unix_ms ||
        page.expires_unix_ms - meta->issued_at_unix_ms > 300000 || auth->expires_unix_ms > page.expires_unix_ms)
      goto rejected;
    q = page.scope;
  } else if (!window_scope(frozen, &q) || !window_scope(request, &signed_scope) ||
             !window_same_scope(&q, &signed_scope)) goto rejected;
  if (!schema || strcmp(schema, "edr.command.result-purpose.v1") || !kind || strcmp(kind, type) ||
      cJSON_GetNumberValue(cJSON_GetObjectItemCaseSensitive(contract, "issued_unix_ms")) !=
          (double)meta->issued_at_unix_ms ||
      strcmp(auth->tenant_id, q.tenant_id) || strcmp(auth->endpoint_id, q.endpoint_id) ||
      !window_uint(contract, "max_bytes", q.max_bytes, q.max_bytes, &bytes) ||
      !window_uint(contract, "max_rows", q.limit, q.limit, &rows))
    goto rejected;
  q.expires_unix_ms = meta->issued_at_unix_ms + meta->deadline_ms;
  if (auth->expires_unix_ms < q.expires_unix_ms) q.expires_unix_ms = auth->expires_unix_ms;
  int64_t now = (int64_t)wall.tv_sec * 1000 + wall.tv_nsec / 1000000;
  if (now < meta->issued_at_unix_ms || now >= q.expires_unix_ms) {
    failure = "alert window authorization expired";
    goto rejected;
  }
  int rc = EDR_PARENT_CONTEXT_ERROR_STORAGE;
  if (history) {
#if defined(EDR_HAVE_SQLITE)
    page.scope.expires_unix_ms = q.expires_unix_ms;
    rc = edr_local_evidence_cache_query_ordinary_history_page_json(&page, detail, (size_t)q.max_bytes + 1u);
#endif
  } else {
    rc = edr_local_evidence_cache_query_alert_window_json(&q, detail, (size_t)q.max_bytes + 1u);
  }
  cJSON_Delete(request);
  cJSON_Delete(contract);
  if (rc) {
    const char *cause;
    int code;
    switch (rc) {
      case EDR_PARENT_CONTEXT_ERROR_INVALID:   code = 2; cause = "alert window request invalid"; break;
      case EDR_PARENT_CONTEXT_ERROR_EXPIRED:   code = 4; cause = "alert window request expired"; break;
      case EDR_PARENT_CONTEXT_ERROR_BUDGET:    code = 5; cause = "alert window budget exceeded"; break;
      case EDR_PARENT_CONTEXT_ERROR_INTEGRITY: code = 6; cause = "alert window integrity conflict"; break;
      case EDR_PARENT_CONTEXT_ERROR_BUSY:      code = 7; cause = "alert window cache busy"; break;
      case EDR_PARENT_CONTEXT_ERROR_STORAGE:   code = 8; cause = "alert window storage unavailable"; break;
      default:                                 code = 3; cause = "alert window query unavailable"; break;
    }
    ++s_exec_fail;
    audit_both(id, cause);
    soar_emit(id, meta, EdrCmdExecFailed, code, cause);
    return;
  }
  ++s_handled;
  ++s_exec_ok;
  audit_both(id, history ? "ordinary history page complete" : "alert window query complete");
  if (soar_emit(id, meta, EdrCmdExecOk, 0, detail) && edr_ordinary_page_is_script(&page))
    command_delivery_notify_script_page(id);
  return;
rejected:
  cJSON_Delete(request);
  cJSON_Delete(contract);
  ++s_rejected;
  audit_both(id, failure);
  soar_emit(id, meta, EdrCmdExecFailed, 2, failure);
}

static void do_rtr_process_tree(const char *cmd_id, const uint8_t *pl, size_t len,
                                const EdrSoarCommandMeta *sm) {
  (void)pl; (void)len; /* The signed frozen request owns both query and fields. */
  const char *failure = "parent_context authorization invalid";
  cJSON *contract = NULL;
  char *request_json = NULL;
  EdrParentContextRequest request;
  EdrParentContextQuery query = {0};
  struct timespec wall;
  if (!edr_command_rtq_readonly_enabled()) { failure = "readonly RTQ disabled"; goto rejected; }
  if (!cmd_id || !sm || !memchr(sm->result_authorization.content_contract, 0, sizeof(sm->result_authorization.content_contract)) ||
      !memchr(sm->result_authorization.command_id, 0, sizeof(sm->result_authorization.command_id)) ||
      !memchr(sm->result_authorization.command_type, 0, sizeof(sm->result_authorization.command_type)) ||
      !memchr(sm->result_authorization.tenant_id, 0, sizeof(sm->result_authorization.tenant_id)) ||
      !memchr(sm->result_authorization.endpoint_id, 0, sizeof(sm->result_authorization.endpoint_id)) ||
      strcmp(sm->result_authorization.command_id, cmd_id) || strcmp(sm->result_authorization.command_type, "rtr_process_tree") ||
      !sm->result_authorization.tenant_id[0] || !sm->result_authorization.endpoint_id[0] ||
      sm->issued_at_unix_ms <= 0 || !sm->deadline_ms || sm->deadline_ms > 30000u ||
      sm->issued_at_unix_ms > INT64_MAX - sm->deadline_ms || timespec_get(&wall, TIME_UTC) != TIME_UTC) goto rejected;
  int64_t now_ms = (int64_t)wall.tv_sec * 1000LL + wall.tv_nsec / 1000000LL;
  query.expires_unix_ms = sm->issued_at_unix_ms + sm->deadline_ms;
  if (query.expires_unix_ms > sm->result_authorization.expires_unix_ms) query.expires_unix_ms = sm->result_authorization.expires_unix_ms;
  if (now_ms < sm->issued_at_unix_ms || now_ms >= query.expires_unix_ms) { failure = "parent_context authorization expired"; goto rejected; }
  contract = edr_egress_parse_purpose_object(sm->result_authorization.content_contract, strlen(sm->result_authorization.content_contract));
  const cJSON *schema = cJSON_GetObjectItemCaseSensitive(contract, "schema"), *kind = cJSON_GetObjectItemCaseSensitive(contract, "kind"),
      *frozen = cJSON_GetObjectItemCaseSensitive(contract, "request"), *max_bytes = cJSON_GetObjectItemCaseSensitive(contract, "max_bytes"),
      *issued = cJSON_GetObjectItemCaseSensitive(contract, "issued_unix_ms");
  char reason[256];
  if (!cJSON_IsString(schema) || strcmp(schema->valuestring, "edr.command.result-purpose.v1") ||
      !cJSON_IsString(kind) || strcmp(kind->valuestring, "parent_context") || !cJSON_IsObject(frozen) ||
      !cJSON_IsNumber(issued) || issued->valuedouble != (double)sm->issued_at_unix_ms ||
      !(request_json = cJSON_PrintUnformatted(frozen)) ||
      !edr_command_parent_context_request_parse((const uint8_t *)request_json, strlen(request_json), &request, reason, sizeof(reason)) ||
      strcmp(request.endpoint_id, sm->result_authorization.endpoint_id) || !cJSON_IsNumber(max_bytes) || max_bytes->valuedouble != request.max_bytes) goto rejected;
  query.tenant_id = sm->result_authorization.tenant_id; query.endpoint_id = request.endpoint_id;
  query.source_event_id = request.source_event_id; query.child_pid = request.child_pid;
  query.child_process_start_key = request.child_process_start_key; query.child_creation_filetime_100ns = request.child_creation_filetime_100ns;
  query.from_ns = request.from_ns; query.until_ns = request.until_ns; query.fields = request.fields;
  char detail[EDR_COMMAND_STATE_DETAIL_CAP];
  int r = edr_local_evidence_cache_query_parent_context_json(&query, detail, (size_t)request.max_bytes + 1u);
  cJSON_free(request_json); cJSON_Delete(contract);
  if (r != 0) {
    s_exec_fail++;
    const char *cause = r == EDR_PARENT_CONTEXT_ERROR_BUDGET ? "parent_context budget_exceeded" :
        r == EDR_PARENT_CONTEXT_ERROR_EXPIRED ? "parent_context authorization expired" :
        r == EDR_PARENT_CONTEXT_ERROR_INTEGRITY ? "parent_context retained integrity conflict" :
        r == EDR_PARENT_CONTEXT_ERROR_BUSY ? "parent_context cache busy" :
        r == EDR_PARENT_CONTEXT_ERROR_STORAGE ? "parent_context storage unavailable" : "parent_context scope invalid";
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, cause);
    return;
  }
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "rtr_process_tree: bounded parent_context complete");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
  return;
rejected:
  cJSON_free(request_json); cJSON_Delete(contract);
  s_exec_fail++;
  soar_emit(cmd_id, sm, EdrCmdExecRejected, 2, failure);
}

static void do_rtr_list_connections(const char *cmd_id, const uint8_t *pl, size_t len,
                                    const EdrSoarCommandMeta *sm) {
  char payload[4096];
  if (pl && len > 0u) {
    if (len >= sizeof(payload)) {
      len = sizeof(payload) - 1u;
    }
    memcpy(payload, pl, len);
    payload[len] = '\0';
  } else {
    snprintf(payload, sizeof(payload), "{\"event_type\":\"network\",\"limit\":50,\"time_window_s\":600}");
  }
  char requested_type[64] = "";
  int has_event_type = edr_parse_json_string((const uint8_t *)payload, strlen(payload),
                                             "event_type", requested_type,
                                             sizeof(requested_type));
  if (!has_event_type) {
    has_event_type = edr_parse_json_string((const uint8_t *)payload, strlen(payload),
                                           "type", requested_type,
                                           sizeof(requested_type));
  }
  if (!has_event_type) {
    char wrapped[4096];
    const char *body = payload;
    while (*body && isspace((unsigned char)*body)) {
      body++;
    }
    if (*body == '{') {
      body++;
      snprintf(wrapped, sizeof(wrapped), "{\"event_type\":\"network\",%s", body);
    } else {
      snprintf(wrapped, sizeof(wrapped), "{\"event_type\":\"network\",\"limit\":50,\"time_window_s\":600}");
    }
    snprintf(payload, sizeof(payload), "%s", wrapped);
  }
  char detail[12000];
  if (edr_local_evidence_cache_query_json(payload, detail, sizeof(detail)) != 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "connection query failed");
    return;
  }
  s_handled++;
  s_exec_ok++;
  audit_both(cmd_id, "rtr_list_connections: ok");
  soar_emit(cmd_id, sm, EdrCmdExecOk, 0, detail);
}

/* 主机显微镜：枚举指定进程已加载的模块（Win: Toolhelp 模块快照；Linux: /proc/pid/maps 可执行映射）。
 * 镜像 do_registry_query：落 JSON 产物 + SHA-256 + 上传 + soar_emit_ex 带 artifacts。只读巡检，沿用 dangerous 门控。 */
#ifdef _WIN32
/* 真 Authenticode 验签：先验内嵌签名，再查系统目录（catalog，多数 OS DLL 无内嵌签名）。
 * 返回 1=已签名且受信任，0=确定未签名/不受信任，-1=无法判定（默认保守，前端按"未知"处理，绝不误报未签名）。
 * 兼容 SHA256（Win8+ CryptCATAdminAcquireContext2）与 SHA1 旧 catalog。禁用网络吊销检查以加速。 */
static int win_file_signed(const char *path) {
  if (!path || !path[0]) {
    return -1;
  }
  wchar_t wpath[1024];
  if (MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, 1024) == 0) {
    return -1;
  }
  /* 1) 内嵌签名 */
  WINTRUST_FILE_INFO fi;
  memset(&fi, 0, sizeof(fi));
  fi.cbStruct = sizeof(fi);
  fi.pcwszFilePath = wpath;
  GUID gv = WINTRUST_ACTION_GENERIC_VERIFY_V2;
  WINTRUST_DATA wd;
  memset(&wd, 0, sizeof(wd));
  wd.cbStruct = sizeof(wd);
  wd.dwUIChoice = WTD_UI_NONE;
  wd.fdwRevocationChecks = WTD_REVOKE_NONE;
  wd.dwUnionChoice = WTD_CHOICE_FILE;
  wd.pFile = &fi;
  wd.dwStateAction = WTD_STATEACTION_VERIFY;
  wd.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
  LONG st = WinVerifyTrust(NULL, &gv, &wd);
  wd.dwStateAction = WTD_STATEACTION_CLOSE;
  WinVerifyTrust(NULL, &gv, &wd);
  if (st == 0) {
    return 1; /* ERROR_SUCCESS：内嵌签名受信任 */
  }
  int embedded_nosig = ((unsigned long)st == 0x800B0100UL); /* TRUST_E_NOSIGNATURE */
  /* 2) 系统 catalog 验签 */
  HANDLE hf = CreateFileW(wpath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL,
                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hf == INVALID_HANDLE_VALUE) {
    return -1;
  }
  HCATADMIN hca = NULL;
  BYTE *hash = NULL;
  DWORD hlen = 0;
  int hashed = 0;
  if (CryptCATAdminAcquireContext2(&hca, NULL, L"SHA256", NULL, 0)) {
    CryptCATAdminCalcHashFromFileHandle2(hca, hf, &hlen, NULL, 0);
    if (hlen > 0 && (hash = (BYTE *)malloc(hlen)) != NULL &&
        CryptCATAdminCalcHashFromFileHandle2(hca, hf, &hlen, hash, 0)) {
      hashed = 1;
    }
  }
  if (!hashed) {
    if (hca) { CryptCATAdminReleaseContext(hca, 0); hca = NULL; }
    free(hash); hash = NULL; hlen = 0;
    if (CryptCATAdminAcquireContext(&hca, NULL, 0)) {
      CryptCATAdminCalcHashFromFileHandle(hf, &hlen, NULL, 0);
      if (hlen > 0 && (hash = (BYTE *)malloc(hlen)) != NULL &&
          CryptCATAdminCalcHashFromFileHandle(hf, &hlen, hash, 0)) {
        hashed = 1;
      }
    }
  }
  int result = -1;
  if (hashed && hca) {
    HCATINFO hci = CryptCATAdminEnumCatalogFromHash(hca, hash, hlen, 0, NULL);
    if (hci) {
      result = 1; /* 命中系统 catalog → OS 受信任 */
      CryptCATAdminReleaseCatalogContext(hca, hci, 0);
    } else {
      result = embedded_nosig ? 0 : -1; /* 仅在内嵌确为无签名且不在 catalog 时判未签名 */
    }
  }
  free(hash);
  if (hca) {
    CryptCATAdminReleaseContext(hca, 0);
  }
  CloseHandle(hf);
  return result;
}
#endif

static void do_list_modules(const char *cmd_id, const uint8_t *pl, size_t len,
                            const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject list_modules: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  long pid = -1;
  if (parse_pid_json(pl, len, &pid) != 0 || pid <= 0) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid pid payload");
    return;
  }
  int max_modules = parse_int_json_default(pl, len, "max_modules", 200);
  if (max_modules <= 0 || max_modules > 1000) {
    max_modules = 200;
  }
  char path[900];
  command_artifact_path(cmd_id, "modules", "json", path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "cannot create modules artifact");
    return;
  }
  fprintf(f, "{\"pid\":%ld,\"modules\":[\n", pid);
  int count = 0;
  int cancelled = 0;
  /* 同步累积前若干条模块的内联 JSON，随结果回流（主机显微镜内联表格直接展示，无需下载产物）。 */
  char inline_mods[9000];
  size_t io = 0;
  int inline_count = 0;
  inline_mods[0] = '\0';
  /* 把一条已构造好的模块对象 obj 写入文件，并在容量允许时追加到内联缓冲。 */
#define EDR_MOD_EMIT(obj)                                                              \
  do {                                                                                 \
    if (count) fputs(",\n", f);                                                        \
    fputs((obj), f);                                                                   \
    size_t _ol = strlen(obj);                                                          \
    if (io + _ol + 2u < sizeof(inline_mods)) {                                         \
      if (inline_count) { inline_mods[io++] = ','; }                                   \
      memcpy(inline_mods + io, (obj), _ol);                                            \
      io += _ol;                                                                       \
      inline_mods[io] = '\0';                                                          \
      inline_count++;                                                                  \
    }                                                                                  \
    count++;                                                                           \
  } while (0)
#ifdef _WIN32
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, (DWORD)pid);
  if (snap != INVALID_HANDLE_VALUE) {
    MODULEENTRY32 me;
    me.dwSize = sizeof(me);
    if (Module32First(snap, &me)) {
      do {
        if (edr_command_cancel_requested(cmd_id)) {
          cancelled = 1;
          break;
        }
        if (count >= max_modules) {
          break;
        }
        char nmj[600], pthj2[1100], obj[1960];
        json_escape_to(nmj, sizeof(nmj), me.szModule);
        json_escape_to(pthj2, sizeof(pthj2), me.szExePath);
        int sg = win_file_signed(me.szExePath); /* 1=signed 0=unsigned -1=unknown */
        char sgf[24];
        if (sg == 1) snprintf(sgf, sizeof(sgf), ",\"signed\":true");
        else if (sg == 0) snprintf(sgf, sizeof(sgf), ",\"signed\":false");
        else sgf[0] = '\0';
        snprintf(obj, sizeof(obj), "{\"name\":%s,\"path\":%s,\"base\":\"0x%llx\",\"size\":%lu%s}",
                 nmj, pthj2, (unsigned long long)(size_t)me.modBaseAddr, (unsigned long)me.modBaseSize, sgf);
        EDR_MOD_EMIT(obj);
      } while (Module32Next(snap, &me));
    }
    CloseHandle(snap);
  }
#else
  char maps[64];
  snprintf(maps, sizeof(maps), "/proc/%ld/maps", pid);
  FILE *mp = fopen(maps, "r");
  if (mp) {
    char line[4096];
    char prevpath[512];
    prevpath[0] = '\0';
    while (fgets(line, sizeof(line), mp) && count < max_modules) {
      if (edr_command_cancel_requested(cmd_id)) {
        cancelled = 1;
        break;
      }
      unsigned long long a0 = 0, a1 = 0;
      char perms[8] = {0};
      char pathbuf[512] = {0};
      /* maps 行格式：addr_start-addr_end perms offset dev inode pathname */
      if (sscanf(line, "%llx-%llx %7s %*s %*s %*s %511[^\n]", &a0, &a1, perms, pathbuf) >= 3) {
        char *pp = pathbuf;
        while (*pp == ' ' || *pp == '\t') {
          pp++;
        }
        if (pp[0] != '/') {
          continue; /* 仅文件映射的模块 */
        }
        if (!strchr(perms, 'x')) {
          continue; /* 仅可执行映射 */
        }
        if (strcmp(pp, prevpath) == 0) {
          continue; /* 相邻段去重（同一映像多段连续出现） */
        }
        snprintf(prevpath, sizeof(prevpath), "%s", pp);
        char pthj2[1100], prmj[64], obj[1300];
        json_escape_to(pthj2, sizeof(pthj2), pp);
        json_escape_to(prmj, sizeof(prmj), perms);
        snprintf(obj, sizeof(obj), "{\"path\":%s,\"base\":\"0x%llx\",\"perms\":%s}", pthj2, a0, prmj);
        EDR_MOD_EMIT(obj);
      }
    }
    fclose(mp);
  }
#endif
#undef EDR_MOD_EMIT
  if (cancelled || edr_command_cancel_requested(cmd_id)) {
    fclose(f);
    (void)remove(path);
    s_exec_fail++;
    audit_both(cmd_id, "list_modules: cancelled during enumeration");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 130, "module enumeration cancelled",
                 "cancelled", NULL);
    return;
  }
  fprintf(f, "\n],\"total\":%d}\n", count);
  fclose(f);
  char sha[65];
  sha[0] = '\0';
  (void)file_sha256_hex(path, sha);
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "modules", path, sha,
                                               minio_key, sizeof(minio_key));
  char pathj[1200], minioj[1200], artifacts[3200], detail[11000];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(minioj, sizeof(minioj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"modules\",\"path\":%s,\"sha256\":\"%s\","
           "\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  /* detail 内联前 inline_count 条模块（剩余在产物文件中），主机显微镜据此渲染表格。 */
  snprintf(detail, sizeof(detail),
           "{\"pid\":%ld,\"count\":%d,\"inline_count\":%d,\"modules\":[%s],"
           "\"artifact_path\":%s,\"sha256\":\"%s\",\"upload_status\":\"%s\",\"minio_key\":%s}",
           pid, count, inline_count, inline_mods, pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  s_handled++;
  s_exec_ok++;
  /* 数据已内联回流，采集即成功；上传失败只降级为 upload_status=failed（详情/产物已标注），不再判任务失败。 */
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, upload_rc == 0 ? "ok" : "ok_upload_failed", artifacts);
}

/* 主机显微镜主干：全机进程快照（Win Toolhelp / Linux /proc），输出扁平 {pid,ppid,name} 列表。
 * 只读巡检，沿用 dangerous 门控；镜像 do_list_modules 的产物+内联+上传结构。前端据此构进程树。
 * 为尽量内联完整列表，Tier 1 省略 image（≈ name），命令行/用户经 rtr_process_tree 下钻。 */
static void do_host_process_tree(const char *cmd_id, const uint8_t *pl, size_t len,
                                 const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject host_process_tree: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  int max_procs = parse_int_json_default(pl, len, "max_procs", 2000);
  if (max_procs <= 0 || max_procs > 5000) {
    max_procs = 2000;
  }
  char path[900];
  command_artifact_path(cmd_id, "proctree", "json", path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "cannot create proctree artifact");
    return;
  }
  fputs("{\"processes\":[\n", f);
  int count = 0;
  int cancelled = 0;
  char inline_procs[28000];
  size_t io = 0;
  int inline_count = 0;
  inline_procs[0] = '\0';
#define EDR_PROC_EMIT(obj)                                                             \
  do {                                                                                 \
    if (count) fputs(",\n", f);                                                        \
    fputs((obj), f);                                                                   \
    size_t _ol = strlen(obj);                                                          \
    if (io + _ol + 2u < sizeof(inline_procs)) {                                        \
      if (inline_count) { inline_procs[io++] = ','; }                                  \
      memcpy(inline_procs + io, (obj), _ol);                                           \
      io += _ol;                                                                       \
      inline_procs[io] = '\0';                                                         \
      inline_count++;                                                                  \
    }                                                                                  \
    count++;                                                                           \
  } while (0)
#ifdef _WIN32
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap != INVALID_HANDLE_VALUE) {
    PROCESSENTRY32W pe;
    pe.dwSize = (DWORD)sizeof(pe);
    if (Process32FirstW(snap, &pe)) {
      do {
        if (edr_command_cancel_requested(cmd_id)) {
          cancelled = 1;
          break;
        }
        if (count >= max_procs) {
          break;
        }
        char name[520];
        WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, name, (int)sizeof(name), NULL, NULL);
        char nmj[600], obj[800];
        json_escape_to(nmj, sizeof(nmj), name);
        snprintf(obj, sizeof(obj), "{\"pid\":%lu,\"ppid\":%lu,\"name\":%s}",
                 (unsigned long)pe.th32ProcessID, (unsigned long)pe.th32ParentProcessID, nmj);
        EDR_PROC_EMIT(obj);
      } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
  }
#else
  DIR *pd = opendir("/proc");
  if (pd) {
    struct dirent *ent;
    while ((ent = readdir(pd)) != NULL && count < max_procs) {
      if (edr_command_cancel_requested(cmd_id)) {
        cancelled = 1;
        break;
      }
      const char *nm = ent->d_name;
      int isnum = nm[0] != '\0';
      for (const char *q = nm; *q; q++) {
        if (*q < '0' || *q > '9') { isnum = 0; break; }
      }
      if (!isnum) {
        continue;
      }
      /* Linux PIDs are decimal values.  Do not form a truncated /proc path
       * from an untrusted directory name. */
      if (strlen(nm) > 20u) {
        continue;
      }
      long pid = strtol(nm, NULL, 10);
      long ppid = 0;
      char comm[256];
      comm[0] = '\0';
      char statp[80];
      {
        const char *parts[] = {"/proc/", nm, "/stat"};
        if (!command_join_cstrs(statp, sizeof(statp), parts, sizeof(parts) / sizeof(parts[0]))) {
          continue;
        }
      }
      FILE *sf = fopen(statp, "r");
      if (sf) {
        char line[4096];
        if (fgets(line, sizeof(line), sf)) {
          char *lp = strchr(line, '(');
          char *rp = lp ? strrchr(line, ')') : NULL;
          if (lp && rp && rp > lp) {
            size_t cl = (size_t)(rp - lp - 1);
            if (cl >= sizeof(comm)) {
              cl = sizeof(comm) - 1;
            }
            memcpy(comm, lp + 1, cl);
            comm[cl] = '\0';
            char stc;
            long pp = 0;
            if (sscanf(rp + 1, " %c %ld", &stc, &pp) >= 2) {
              ppid = pp;
            }
          }
        }
        fclose(sf);
      }
      char nmj[600], obj[800];
      json_escape_to(nmj, sizeof(nmj), comm[0] ? comm : nm);
      snprintf(obj, sizeof(obj), "{\"pid\":%ld,\"ppid\":%ld,\"name\":%s}", pid, ppid, nmj);
      EDR_PROC_EMIT(obj);
    }
    closedir(pd);
  }
#endif
#undef EDR_PROC_EMIT
  if (cancelled || edr_command_cancel_requested(cmd_id)) {
    fclose(f);
    (void)remove(path);
    s_exec_fail++;
    audit_both(cmd_id, "host_process_tree: cancelled during enumeration");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 130, "process snapshot cancelled",
                 "cancelled", NULL);
    return;
  }
  fprintf(f, "\n],\"total\":%d}\n", count);
  fclose(f);
  char sha[65];
  sha[0] = '\0';
  (void)file_sha256_hex(path, sha);
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "proctree", path, sha,
                                               minio_key, sizeof(minio_key));
  char pathj[1200], minioj[1200], artifacts[3200], detail[30000];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(minioj, sizeof(minioj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"process_tree\",\"path\":%s,\"sha256\":\"%s\","
           "\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  snprintf(detail, sizeof(detail),
           "{\"count\":%d,\"inline_count\":%d,\"processes\":[%s],"
           "\"artifact_path\":%s,\"sha256\":\"%s\",\"upload_status\":\"%s\",\"minio_key\":%s}",
           count, inline_count, inline_procs, pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  s_handled++;
  s_exec_ok++;
  /* 数据已内联回流，采集即成功；上传失败只降级为 upload_status=failed，不再判任务失败。 */
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, upload_rc == 0 ? "ok" : "ok_upload_failed", artifacts);
}

typedef struct EdrVeloValidatedOutput {
  char *raw;
  cJSON *root;
  int partial;
  int rows_manifest;
  char provider_status[32];
  char provider_error[512];
} EdrVeloValidatedOutput;

static void velo_validated_output_free(EdrVeloValidatedOutput *out) {
  if (!out) return;
  cJSON_Delete(out->root);
  free(out->raw);
  memset(out, 0, sizeof(*out));
}

static int velo_load_validated_output(const char *path, unsigned long long file_size,
                                      EdrVeloValidatedOutput *out, char *error,
                                      size_t error_cap) {
  const unsigned long long max_contract_bytes = 64ull * 1024ull * 1024ull;
  if (!out || !path || !path[0]) return 0;
  memset(out, 0, sizeof(*out));
  if (file_size == 0ull || file_size > max_contract_bytes) {
    if (error && error_cap) {
      snprintf(error, error_cap, "query output size is outside the validated 1..64MiB contract");
    }
    return 0;
  }
  out->raw = (char *)malloc((size_t)file_size + 1u);
  if (!out->raw) {
    if (error && error_cap) snprintf(error, error_cap, "out of memory validating query output");
    return 0;
  }
  FILE *f = fopen(path, "rb");
  size_t read_bytes = f ? fread(out->raw, 1, (size_t)file_size, f) : 0u;
  if (f) fclose(f);
  out->raw[read_bytes] = '\0';
  if (read_bytes != (size_t)file_size) {
    if (error && error_cap) snprintf(error, error_cap, "query output could not be read completely");
    velo_validated_output_free(out);
    return 0;
  }
  out->root = cJSON_Parse(out->raw);
  if (!out->root || !cJSON_IsObject(out->root)) {
    if (error && error_cap) snprintf(error, error_cap, "query output is not a JSON object");
    velo_validated_output_free(out);
    return 0;
  }
  cJSON *schema = cJSON_GetObjectItemCaseSensitive(out->root, "schema");
  if (cJSON_IsString(schema) && schema->valuestring &&
      strcmp(schema->valuestring, "edr.velo_rows.manifest.v1") == 0) {
    cJSON *chunks = cJSON_GetObjectItemCaseSensitive(out->root, "chunks");
    if (!cJSON_IsArray(chunks)) {
      if (error && error_cap) snprintf(error, error_cap, "velo rows manifest is missing the required chunks array");
      velo_validated_output_free(out);
      return 0;
    }
    out->rows_manifest = 1;
  } else {
    cJSON *rows = cJSON_GetObjectItemCaseSensitive(out->root, "rows");
    if (!cJSON_IsArray(rows)) {
      if (error && error_cap) snprintf(error, error_cap, "query output is missing the required rows array");
      velo_validated_output_free(out);
      return 0;
    }
  }
  cJSON *provider_error = cJSON_GetObjectItemCaseSensitive(out->root, "error");
  if (provider_error && !cJSON_IsNull(provider_error) && !cJSON_IsString(provider_error)) {
    if (error && error_cap) snprintf(error, error_cap, "query output error must be a string");
    velo_validated_output_free(out);
    return 0;
  }
  if (cJSON_IsString(provider_error) && provider_error->valuestring && provider_error->valuestring[0]) {
    snprintf(out->provider_error, sizeof(out->provider_error), "%s", provider_error->valuestring);
  }
  cJSON *status = cJSON_GetObjectItemCaseSensitive(out->root, "status");
  if (status && !cJSON_IsString(status)) {
    if (error && error_cap) snprintf(error, error_cap, "query output status must be a string");
    velo_validated_output_free(out);
    return 0;
  }
  if (cJSON_IsString(status) && status->valuestring) {
    snprintf(out->provider_status, sizeof(out->provider_status), "%s", status->valuestring);
    if (strcasecmp(status->valuestring, "failed") == 0 ||
        strcasecmp(status->valuestring, "error") == 0 ||
        strcasecmp(status->valuestring, "rejected") == 0 ||
        strcasecmp(status->valuestring, "cancelled") == 0 ||
        strcasecmp(status->valuestring, "canceled") == 0) {
      if (error && error_cap) {
        snprintf(error, error_cap, "collector reported status %.80s%s%.400s", status->valuestring,
                 out->provider_error[0] ? ": " : "", out->provider_error);
      }
      velo_validated_output_free(out);
      return 0;
    }
    if (strcasecmp(status->valuestring, "partial") == 0 ||
        strcasecmp(status->valuestring, "partial_success") == 0 ||
        strcasecmp(status->valuestring, "degraded") == 0) {
      out->partial = 1;
    } else if (status->valuestring[0] && strcasecmp(status->valuestring, "ok") != 0 &&
               strcasecmp(status->valuestring, "success") != 0 &&
               strcasecmp(status->valuestring, "completed") != 0) {
      if (error && error_cap) snprintf(error, error_cap, "collector returned unsupported status %.80s", status->valuestring);
      velo_validated_output_free(out);
      return 0;
    }
  }
  if (out->provider_error[0] && !out->partial) {
    if (error && error_cap) snprintf(error, error_cap, "collector returned an error: %.400s", out->provider_error);
    velo_validated_output_free(out);
    return 0;
  }
  return 1;
}

static void path_dirname_to(const char *path, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  snprintf(out, cap, "%s", ".");
  if (!path || !path[0]) return;
  size_t n = strlen(path);
  if (n >= cap) n = cap - 1u;
  memcpy(out, path, n);
  out[n] = '\0';
  char *last = NULL;
  for (char *p = out; *p; p++) {
    if (*p == '/' || *p == '\\') last = p;
  }
  if (!last) {
    snprintf(out, cap, "%s", ".");
  } else if (last == out) {
    last[1] = '\0';
  } else {
    *last = '\0';
  }
}

static int relative_chunk_path_safe(const char *rel) {
  if (!rel || !rel[0]) return 0;
  if (rel[0] == '/' || rel[0] == '\\' || strchr(rel, ':')) return 0;
  const char *p = rel;
  while (*p) {
    while (*p == '/' || *p == '\\') p++;
    const char *start = p;
    while (*p && *p != '/' && *p != '\\') p++;
    size_t len = (size_t)(p - start);
    if (len == 2u && start[0] == '.' && start[1] == '.') return 0;
  }
  return 1;
}

static int join_relative_path(const char *dir, const char *rel, char *out, size_t cap) {
  if (!out || cap == 0u || !relative_chunk_path_safe(rel)) return -1;
  int n = snprintf(out, cap, "%s/%s", (dir && dir[0]) ? dir : ".", rel);
  return (n > 0 && (size_t)n < cap) ? 0 : -1;
}

static int velo_write_manifest_file(const char *path, cJSON *root, char *error, size_t error_cap) {
  char *body = cJSON_PrintUnformatted(root);
  if (!body) {
    if (error && error_cap) snprintf(error, error_cap, "manifest serialization failed");
    return -1;
  }
  FILE *f = fopen(path, "wb");
  if (!f) {
    if (error && error_cap) snprintf(error, error_cap, "manifest rewrite failed");
    cJSON_free(body);
    return -1;
  }
  size_t len = strlen(body);
  size_t n = fwrite(body, 1, len, f);
  int close_rc = fclose(f);
  cJSON_free(body);
  if (n != len || close_rc != 0) {
    if (error && error_cap) snprintf(error, error_cap, "manifest rewrite incomplete");
    return -1;
  }
  return 0;
}

static int velo_upload_manifest_chunks(const char *cmd_id, const char *manifest_path, cJSON *root,
                                       char *error, size_t error_cap) {
  cJSON *chunks = cJSON_GetObjectItemCaseSensitive(root, "chunks");
  if (!cJSON_IsArray(chunks)) {
    if (error && error_cap) snprintf(error, error_cap, "manifest chunks missing");
    return -1;
  }
  char dir[900];
  path_dirname_to(manifest_path, dir, sizeof(dir));
  cJSON *chunk = NULL;
  cJSON_ArrayForEach(chunk, chunks) {
    if (!cJSON_IsObject(chunk)) continue;
    cJSON *storage = cJSON_GetObjectItemCaseSensitive(chunk, "storage_key");
    cJSON *object_key = cJSON_GetObjectItemCaseSensitive(chunk, "object_key");
    cJSON *minio_key = cJSON_GetObjectItemCaseSensitive(chunk, "minio_key");
    if ((cJSON_IsString(storage) && storage->valuestring && storage->valuestring[0]) ||
        (cJSON_IsString(object_key) && object_key->valuestring && object_key->valuestring[0]) ||
        (cJSON_IsString(minio_key) && minio_key->valuestring && minio_key->valuestring[0])) {
      continue;
    }
    cJSON *path = cJSON_GetObjectItemCaseSensitive(chunk, "path");
    if (!cJSON_IsString(path) || !path->valuestring || !path->valuestring[0]) {
      if (error && error_cap) snprintf(error, error_cap, "manifest chunk path missing");
      return -1;
    }
    char chunk_path[1200];
    if (join_relative_path(dir, path->valuestring, chunk_path, sizeof(chunk_path)) != 0 || !file_exists_c(chunk_path)) {
      if (error && error_cap) snprintf(error, error_cap, "manifest chunk not found: %.200s", path->valuestring);
      return -1;
    }
    char sha[65];
    sha[0] = '\0';
    if (file_sha256_hex(chunk_path, sha) != 0 || !sha[0]) {
      if (error && error_cap) snprintf(error, error_cap, "manifest chunk hash failed: %.200s", path->valuestring);
      return -1;
    }
    char key[1024];
    key[0] = '\0';
    if (edr_transport_v2_upload_file(cmd_id ? cmd_id : "velo_rows", chunk_path, sha, key, sizeof(key)) != 0 || !key[0]) {
      if (error && error_cap) snprintf(error, error_cap, "manifest chunk upload failed: %.200s", path->valuestring);
      return -1;
    }
    cJSON_DeleteItemFromObjectCaseSensitive(chunk, "sha256");
    cJSON_AddStringToObject(chunk, "sha256", sha);
    cJSON_DeleteItemFromObjectCaseSensitive(chunk, "storage_key");
    cJSON_AddStringToObject(chunk, "storage_key", key);
    cJSON_DeleteItemFromObjectCaseSensitive(chunk, "object_key");
    cJSON_AddStringToObject(chunk, "object_key", key);
    cJSON_DeleteItemFromObjectCaseSensitive(chunk, "minio_key");
    cJSON_AddStringToObject(chunk, "minio_key", key);
    (void)remove(chunk_path);
  }
  return velo_write_manifest_file(manifest_path, root, error, error_cap);
}

/* 主机显微镜·Velociraptor 富数据（V1：进程）。调外部采集器 query 模式跑 VQL → JSONL 行 →
 * 适配器写 out-file 为 {source,artifact,rows:[...],total}；本命令读回并内联回流（前端 extractRecords 取 rows）。
 * 只读、沿用 dangerous 门控；不自动回退（前端有"数据源"手动开关）。 */
static void do_velo_query(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject velo_query: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  uint64_t total_started_ms = command_monotonic_ms();
  long pid = -1;
  (void)parse_pid_json(pl, len, &pid); /* 可选 */
  /* 大结果走产物下载通道，limit 上限提到 5000（与适配器一致）；默认 1000 以含较全集。 */
  int limit = parse_int_json_default(pl, len, "limit", 1000);
  if (limit <= 0 || limit > 5000) {
    limit = 1000;
  }
  char scope[64];
  if (parse_json_string_field(pl, len, "scope", scope, sizeof(scope)) != 0 || !scope[0]) {
    snprintf(scope, sizeof(scope), "%s", "inspect_process");
  }
  /* 闸：仅放行 inspect_* 前缀 + 字符集/长度护栏（[a-z0-9_]，≤48）。具体 scope 由适配器注册表精确校验。
   * scope 串不进 VQL（仅查表 + 拼 action），无注入面。 */
  {
    size_t sl = strlen(scope);
    int ok = (strncmp(scope, "inspect_", 8) == 0) && sl > 8u && sl <= 48u;
    for (size_t i = 0; ok && i < sl; i++) {
      char ch = scope[i];
      if (!((ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '_')) {
        ok = 0;
      }
    }
    if (!ok) {
      s_exec_fail++;
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 2, "invalid velo scope (allow: inspect_<name>)");
      return;
    }
  }
  char reqpath[900], rowspath[900];
  command_artifact_path(cmd_id, "veloreq", "json", reqpath, sizeof(reqpath));
  command_artifact_path(cmd_id, "velorows", "json", rowspath, sizeof(rowspath));
  {
    FILE *rf = fopen(reqpath, "w");
    if (!rf) {
      s_exec_fail++;
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "cannot create velo request file");
      return;
    }
    fprintf(rf, "{\"scope\":\"%s\",\"pid\":%ld,\"limit\":%d}", scope, pid, limit);
    fclose(rf);
  }
  char extra[2048];
  snprintf(extra, sizeof(extra), "--mode=query --request=%s --out-file=%s --limit=%d", reqpath, rowspath, limit);
  EdrCollectorRunSpec spec;
  memset(&spec, 0, sizeof(spec));
  spec.scope = scope;
  spec.output_dir = ".";
  spec.extra_args = extra;
  spec.timeout_s = 60u;
  spec.cpu_limit_percent = 40u;
  spec.needs_velociraptor = 1; /* velo_query 走 velo 适配器,运行前确保 velo 就绪 */
  spec.cancel_requested = rtr_shell_cancel_check;
  spec.cancel_user = (void *)cmd_id;
  char dc_detail[512];
  dc_detail[0] = '\0';
  uint64_t collector_started_ms = command_monotonic_ms();
  int rc = edr_deep_collector_run_blocking(&spec, dc_detail, sizeof(dc_detail));
  uint64_t collector_finished_ms = command_monotonic_ms();
  (void)remove(reqpath);
  if (rc == 5) {
    s_exec_fail++;
    audit_both(cmd_id, "velo_query: velociraptor 采集器未部署");
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 5, "velociraptor 采集器未部署（设 EDR_FORENSIC_COLLECTOR_BIN 或随包 velociraptor）");
    return;
  }
  if (rc != 0 && rc != 2) {
    s_exec_fail++;
    char fail[640];
    snprintf(fail, sizeof(fail), "velo_query failed rc=%d: %.560s", rc, dc_detail);
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 6, fail);
    return;
  }
  /* 读回适配器产出的 {source,artifact,rows:[...],total}。
   * 大产物上传对象存储 → 前端经 /rtr/velo/:task/rows 取回全量；小产物直接内联回流（前端 extractRecords 取 rows）。
   * 镜像 do_list_modules 的 sha+上传+artifacts+内联 结构（截断不再判失败，改走下载通道）。 */
  unsigned long long fsz = 0ull;
  long long fmt_unused = 0;
  if (file_size_mtime(rowspath, &fsz, &fmt_unused) != 0 || fsz == 0ull) {
    (void)remove(rowspath);
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 7, "velo_query: empty or missing query output");
    return;
  }
  EdrVeloValidatedOutput validated;
  char validation_error[640];
  validation_error[0] = '\0';
  if (!velo_load_validated_output(rowspath, fsz, &validated, validation_error, sizeof(validation_error))) {
    (void)remove(rowspath);
    s_exec_fail++;
    char fail[760];
    snprintf(fail, sizeof(fail), "velo_query: invalid collector result: %.640s",
             validation_error[0] ? validation_error : "unknown contract violation");
    audit_both(cmd_id, fail);
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 7, fail);
    return;
  }
  int provider_partial = validated.partial;
  int rows_manifest = validated.rows_manifest;
  char provider_status[sizeof(validated.provider_status)];
  char provider_error[sizeof(validated.provider_error)];
  snprintf(provider_status, sizeof(provider_status), "%s", validated.provider_status);
  snprintf(provider_error, sizeof(provider_error), "%s", validated.provider_error);
  if (rows_manifest) {
    if (velo_upload_manifest_chunks(cmd_id, rowspath, validated.root, validation_error, sizeof(validation_error)) != 0) {
      velo_validated_output_free(&validated);
      (void)remove(rowspath);
      s_exec_fail++;
      char fail[760];
      snprintf(fail, sizeof(fail), "velo_query: upload manifest chunks failed: %.640s",
               validation_error[0] ? validation_error : "unknown error");
      audit_both(cmd_id, fail);
      soar_emit(cmd_id, sm, EdrCmdExecFailed, 8, fail);
      return;
    }
    free(validated.raw);
    validated.raw = NULL;
  }
  char sha[65];
  sha[0] = '\0';
  (void)file_sha256_hex(rowspath, sha);
  int manifest_total = -1;
  char manifest_artifact[256];
  manifest_artifact[0] = '\0';
  if (rows_manifest && validated.root) {
    cJSON *total_item = cJSON_GetObjectItemCaseSensitive(validated.root, "total");
    if (cJSON_IsNumber(total_item)) manifest_total = total_item->valueint;
    cJSON *artifact_item = cJSON_GetObjectItemCaseSensitive(validated.root, "artifact");
    if (cJSON_IsString(artifact_item) && artifact_item->valuestring) {
      snprintf(manifest_artifact, sizeof(manifest_artifact), "%s", artifact_item->valuestring);
    }
  }
  char minio_key[1024];
  minio_key[0] = '\0';
  uint64_t upload_started_ms = command_monotonic_ms();
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "velo_rows", rowspath, sha,
                                               minio_key, sizeof(minio_key));
  uint64_t upload_finished_ms = command_monotonic_ms();
  char pathj[1200], minioj[1200], artifacts[3200];
  json_escape_to(pathj, sizeof(pathj), rowspath);
  json_escape_to(minioj, sizeof(minioj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"velo_rows\",\"path\":%s,\"sha256\":\"%s\","
           "\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  /* raw_detail is JSON-escaped again inside the command-result envelope. Keep
   * inline rows below the durable command-state cap; larger results use the
   * already-uploaded velo_rows artifact instead of becoming invalid JSON. */
  const unsigned long long state_safe_inline_cap =
      EDR_COMMAND_STATE_DETAIL_CAP > 8192u
          ? (unsigned long long)(EDR_COMMAND_STATE_DETAIL_CAP - 8192u) / 2ull
          : 1024ull;
  unsigned long long inline_cap = state_safe_inline_cap;
  {
    const char *cs = getenv("EDR_VELO_INLINE_CAP");
    if (cs && cs[0]) {
      long long v = atoll(cs);
      if (v > 0) {
        inline_cap = (unsigned long long)v;
      }
    }
    if (inline_cap > state_safe_inline_cap) {
      inline_cap = state_safe_inline_cap;
    }
  }
  if (!rows_manifest && fsz <= inline_cap) {
    /* 小产物：已验证的文件内容直接内联回流。 */
    char *detail = validated.raw;
    cJSON *root = validated.root;
    validated.raw = NULL;
    validated.root = NULL;
    (void)remove(rowspath);
    if (root && detail) {
      char combined_error[760];
      combined_error[0] = '\0';
      if (provider_error[0]) {
        snprintf(combined_error, sizeof(combined_error), "%s", provider_error);
      } else if (provider_partial) {
        snprintf(combined_error, sizeof(combined_error), "%s", "collector returned a partial result");
      }
      if (upload_rc != 0) {
        size_t used = strlen(combined_error);
        snprintf(combined_error + used, sizeof(combined_error) - used, "%sartifact upload failed; inline rows retained",
                 used ? "; " : "");
      }
      if (provider_status[0]) {
        cJSON_DeleteItemFromObjectCaseSensitive(root, "provider_status");
        cJSON_AddStringToObject(root, "provider_status", provider_status);
      }
      cJSON_DeleteItemFromObjectCaseSensitive(root, "schema");
      cJSON_AddStringToObject(root, "schema", "edr.forensic.result.v1");
      cJSON_DeleteItemFromObjectCaseSensitive(root, "status");
      cJSON_AddStringToObject(root, "status", (provider_partial || upload_rc != 0) ? "partial_success" : "success");
      if (!cJSON_GetObjectItemCaseSensitive(root, "source"))
        cJSON_AddStringToObject(root, "source", "velociraptor");
      if (!cJSON_GetObjectItemCaseSensitive(root, "artifact"))
        cJSON_AddStringToObject(root, "artifact", rowspath);
      cJSON_DeleteItemFromObjectCaseSensitive(root, "sha256");
      cJSON_AddStringToObject(root, "sha256", sha);
      cJSON_DeleteItemFromObjectCaseSensitive(root, "object_key");
      cJSON_AddStringToObject(root, "object_key", minio_key);
      cJSON_DeleteItemFromObjectCaseSensitive(root, "truncated");
      cJSON_AddBoolToObject(root, "truncated", 0);
      cJSON_DeleteItemFromObjectCaseSensitive(root, "upload_status");
      cJSON_AddStringToObject(root, "upload_status", upload_rc == 0 ? "ok" : "failed");
      cJSON_DeleteItemFromObjectCaseSensitive(root, "error");
      cJSON_AddStringToObject(root, "error", combined_error);
      cJSON_DeleteItemFromObjectCaseSensitive(root, "cpu_limit_percent");
      cJSON_AddNumberToObject(root, "cpu_limit_percent", spec.cpu_limit_percent);
      cJSON *timings = cJSON_CreateObject();
      if (timings) {
        cJSON_AddNumberToObject(timings, "prepare_ms",
                                (double)(collector_started_ms - total_started_ms));
        cJSON_AddNumberToObject(timings, "collector_ms",
                                (double)(collector_finished_ms - collector_started_ms));
        cJSON_AddNumberToObject(timings, "process_ms",
                                (double)(upload_started_ms - collector_finished_ms));
        cJSON_AddNumberToObject(timings, "upload_ms",
                                (double)(upload_finished_ms - upload_started_ms));
        cJSON_AddNumberToObject(timings, "total_ms",
                                (double)(command_monotonic_ms() - total_started_ms));
        cJSON_DeleteItemFromObjectCaseSensitive(root, "timings_ms");
        cJSON_AddItemToObject(root, "timings_ms", timings);
      }
      char *contract_detail = cJSON_PrintUnformatted(root);
      cJSON_Delete(root);
      s_handled++;
      s_exec_ok++;
      audit_both(cmd_id, provider_partial ? "velo_query: partial (inline)" : "velo_query: ok (inline)");
      soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, contract_detail ? contract_detail : detail,
                   provider_partial ? "ok_partial" : (upload_rc == 0 ? "ok" : "ok_upload_failed"), artifacts);
      if (contract_detail) cJSON_free(contract_detail);
      free(detail);
      return;
    }
  }
  velo_validated_output_free(&validated);
  (void)remove(rowspath);
  /* 大产物（或内联缓冲分配失败）：空内联 + 下载标记，前端经下载通道取全量。 */
  {
    int can_dl = (upload_rc == 0 && minio_key[0]) ? 1 : 0;
    const char *large_status = can_dl ? (provider_partial ? "partial_success" : "success") : "failed";
    const char *large_error = can_dl
                                  ? (provider_error[0] ? provider_error
                                                       : (provider_partial ? "collector returned a partial result" : ""))
                                  : "large result upload failed; no retrievable rows";
    cJSON *result = cJSON_CreateObject();
    cJSON *timings = result ? cJSON_CreateObject() : NULL;
    cJSON *rows = result ? cJSON_CreateArray() : NULL;
    if (!result || !timings || !rows) {
      cJSON_Delete(rows);
      cJSON_Delete(timings);
      cJSON_Delete(result);
      rows = NULL;
      timings = NULL;
      result = NULL;
    } else {
      cJSON_AddStringToObject(result, "schema", "edr.forensic.result.v1");
      cJSON_AddStringToObject(result, "status", large_status);
      cJSON_AddStringToObject(result, "source", "velociraptor");
      cJSON_AddStringToObject(result, "artifact",
                             manifest_artifact[0] ? manifest_artifact : rowspath);
      cJSON_AddStringToObject(result, "sha256", sha);
      cJSON_AddStringToObject(result, "object_key", minio_key);
      cJSON_AddBoolToObject(result, "truncated", 1);
      cJSON_AddStringToObject(result, "upload_status", upload_rc == 0 ? "ok" : "failed");
      cJSON_AddStringToObject(result, "error", large_error);
      cJSON_AddNumberToObject(result, "cpu_limit_percent", spec.cpu_limit_percent);
      cJSON_AddBoolToObject(result, "download", can_dl);
      cJSON_AddNumberToObject(result, "total", manifest_total);
      cJSON_AddItemToObject(result, "rows", rows);
      rows = NULL;
      cJSON_AddNumberToObject(timings, "prepare_ms",
                              (double)(collector_started_ms - total_started_ms));
      cJSON_AddNumberToObject(timings, "collector_ms",
                              (double)(collector_finished_ms - collector_started_ms));
      cJSON_AddNumberToObject(timings, "process_ms",
                              (double)(upload_started_ms - collector_finished_ms));
      cJSON_AddNumberToObject(timings, "upload_ms",
                              (double)(upload_finished_ms - upload_started_ms));
      cJSON_AddNumberToObject(timings, "total_ms",
                              (double)(command_monotonic_ms() - total_started_ms));
      cJSON_AddItemToObject(result, "timings_ms", timings);
      timings = NULL;
    }
    char *detail = result ? cJSON_PrintUnformatted(result) : NULL;
    cJSON_Delete(rows);
    cJSON_Delete(timings);
    cJSON_Delete(result);
    s_handled++;
    if (can_dl) {
      s_exec_ok++;
    } else {
      s_exec_fail++;
    }
    audit_both(cmd_id, can_dl ? (provider_partial ? "velo_query: partial (download)" : "velo_query: ok (download)")
                              : "velo_query: large result, upload failed");
    soar_emit_ex(cmd_id, sm, can_dl ? EdrCmdExecOk : EdrCmdExecFailed, can_dl ? 0 : 9,
                 detail ? detail : "{\"schema\":\"edr.forensic.result.v1\",\"status\":\"failed\",\"source\":\"velociraptor\",\"error\":\"result serialization failed\"}",
                 can_dl && provider_partial ? "ok_partial" : (upload_rc == 0 ? "ok" : "upload_failed"), artifacts);
    if (detail) cJSON_free(detail);
  }
}

/* 主机显微镜·持久化全景（类 Autoruns）：枚举常见自启动位置 → 扁平 {type,name,command,location} 行。
 * Win：Run/RunOnce 注册表 + 计划任务 + 启动项；Linux：cron + systemd + rc.local + autostart。
 * 只读巡检，沿用 dangerous 门控；镜像 do_list_modules 的产物+内联+上传结构。 */
static void do_list_autoruns(const char *cmd_id, const uint8_t *pl, size_t len,
                             const EdrSoarCommandMeta *sm) {
  if (!dangerous_enabled()) {
    s_rejected++;
    audit_both(cmd_id, "reject list_autoruns: 设置 EDR_CMD_ENABLED=1 或 TOML [command] allow_dangerous=true");
    soar_emit(cmd_id, sm, EdrCmdExecRejected, 1, "policy disabled");
    return;
  }
  int max_rows = parse_int_json_default(pl, len, "max_rows", 500);
  if (max_rows <= 0 || max_rows > 2000) {
    max_rows = 500;
  }
  char path[900];
  command_artifact_path(cmd_id, "autoruns", "json", path, sizeof(path));
  FILE *f = fopen(path, "w");
  if (!f) {
    s_exec_fail++;
    soar_emit(cmd_id, sm, EdrCmdExecFailed, 3, "cannot create autoruns artifact");
    return;
  }
  fputs("{\"autoruns\":[\n", f);
  int count = 0;
  int cancelled = 0;
  int serialization_failed = 0;
  char inl[24000];
  size_t io = 0;
  int inl_n = 0;
  inl[0] = '\0';
#define EDR_AR_EMIT(obj)                                                               \
  do {                                                                                 \
    if (count) fputs(",\n", f);                                                        \
    fputs((obj), f);                                                                   \
    size_t _ol = strlen(obj);                                                          \
    if (io + _ol + 2u < sizeof(inl)) {                                                 \
      if (inl_n) { inl[io++] = ','; }                                                  \
      memcpy(inl + io, (obj), _ol);                                                    \
      io += _ol;                                                                       \
      inl[io] = '\0';                                                                  \
      inl_n++;                                                                         \
    }                                                                                  \
    count++;                                                                           \
  } while (0)
#ifdef _WIN32
  {
    static const struct { HKEY root; const char *sub; const char *label; } RUN_KEYS[] = {
      { HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\...\\Run" },
      { HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKLM\\...\\RunOnce" },
      { HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "HKCU\\...\\Run" },
      { HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce", "HKCU\\...\\RunOnce" },
      { HKEY_LOCAL_MACHINE, "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run", "HKLM\\Wow6432\\Run" },
    };
    for (size_t ki = 0; ki < sizeof(RUN_KEYS) / sizeof(RUN_KEYS[0]) && count < max_rows && !serialization_failed; ki++) {
      if (edr_command_cancel_requested(cmd_id)) { cancelled = 1; break; }
      HKEY hk;
      if (RegOpenKeyExA(RUN_KEYS[ki].root, RUN_KEYS[ki].sub, 0, KEY_READ, &hk) != ERROR_SUCCESS) {
        continue;
      }
      for (DWORD idx = 0; count < max_rows && !serialization_failed; idx++) {
        if (edr_command_cancel_requested(cmd_id)) { cancelled = 1; break; }
        char name[512];
        BYTE data[4096];
        DWORD ns = sizeof(name), ds = sizeof(data), type = 0;
        LONG lr = RegEnumValueA(hk, idx, name, &ns, NULL, &type, data, &ds);
        if (lr != ERROR_SUCCESS) {
          break;
        }
        if (type != REG_SZ && type != REG_EXPAND_SZ) {
          continue;
        }
        char cmd[4096];
        DWORD cl = ds < (DWORD)(sizeof(cmd) - 1) ? ds : (DWORD)(sizeof(cmd) - 1);
        memcpy(cmd, data, cl);
        cmd[cl] = '\0'; /* REG_SZ data 末尾含 NUL；此处再兜底终止 */
        char *obj = command_autorun_json_alloc("run_key", name, cmd, RUN_KEYS[ki].label);
        if (!obj) {
          serialization_failed = 1;
          break;
        }
        EDR_AR_EMIT(obj);
        free(obj);
      }
      RegCloseKey(hk);
      if (cancelled) break;
    }
    /* 计划任务 + 启动项：通过可取消执行器采样，避免 popen/fgets 无输出时卡住。 */
    static const struct { const char *cmd; const char *type; const char *loc; } WIN_CMDS[] = {
      { "schtasks /query /fo csv /nh 2>nul", "scheduled_task", "schtasks" },
      { "wmic startup get Caption,Command /format:csv 2>nul", "startup_item", "wmic_startup" },
    };
    for (size_t ci = 0; !cancelled && !serialization_failed &&
                        ci < sizeof(WIN_CMDS) / sizeof(WIN_CMDS[0]) && count < max_rows; ci++) {
      char *output = (char *)calloc(1u, 65536u);
      int exit_code = 0;
      if (!output) { continue; }
      if (edr_shell_exec_cancellable(WIN_CMDS[ci].cmd, 15, output, 65536u, &exit_code,
                                     rtr_shell_cancel_check, (void *)cmd_id) != 0) {
        free(output);
        continue;
      }
      if (exit_code == 130 || edr_command_cancel_requested(cmd_id)) {
        cancelled = 1;
        free(output);
        break;
      }
      char *line = output;
      while (*line && count < max_rows && !serialization_failed) {
        char *next = strpbrk(line, "\r\n");
        if (next) {
          *next = '\0';
          char *after = next + 1;
          while (*after == '\r' || *after == '\n') after++;
          next = after;
        }
        if (!line[0]) { line = next ? next : line + strlen(line); continue; }
        char *obj = command_autorun_json_alloc(WIN_CMDS[ci].type, line, line, WIN_CMDS[ci].loc);
        if (!obj) {
          serialization_failed = 1;
          break;
        }
        EDR_AR_EMIT(obj);
        free(obj);
        if (!next) break;
        line = next;
      }
      free(output);
    }
  }
#else
  {
    static const struct { const char *cmd; const char *type; const char *loc; } NIX_CMDS[] = {
      { "crontab -l 2>/dev/null", "cron", "user_crontab" },
      { "ls -1 /etc/cron.d /etc/cron.daily /etc/cron.hourly /etc/cron.weekly /etc/cron.monthly 2>/dev/null", "cron_system", "/etc/cron.*" },
      { "systemctl list-unit-files --type=service --state=enabled --no-legend 2>/dev/null | head -300", "systemd", "systemd_enabled" },
      { "cat /etc/rc.local 2>/dev/null", "rc_local", "/etc/rc.local" },
      { "ls -1 ~/.config/autostart /etc/xdg/autostart 2>/dev/null", "autostart", "autostart" },
    };
    for (size_t ci = 0; !cancelled && !serialization_failed &&
                        ci < sizeof(NIX_CMDS) / sizeof(NIX_CMDS[0]) && count < max_rows; ci++) {
      char *output = (char *)calloc(1u, 65536u);
      int exit_code = 0;
      if (!output) { continue; }
      if (edr_shell_exec_cancellable(NIX_CMDS[ci].cmd, 15, output, 65536u, &exit_code,
                                     rtr_shell_cancel_check, (void *)cmd_id) != 0) {
        free(output);
        continue;
      }
      if (exit_code == 130 || edr_command_cancel_requested(cmd_id)) {
        cancelled = 1;
        free(output);
        break;
      }
      char *line = output;
      while (*line && count < max_rows && !serialization_failed) {
        char *next = strpbrk(line, "\r\n");
        if (next) {
          *next = '\0';
          char *after = next + 1;
          while (*after == '\r' || *after == '\n') after++;
          next = after;
        }
        if (!line[0] || line[0] == '#') { line = next ? next : line + strlen(line); continue; }
        char *obj = command_autorun_json_alloc(NIX_CMDS[ci].type, line, line, NIX_CMDS[ci].loc);
        if (!obj) {
          serialization_failed = 1;
          break;
        }
        EDR_AR_EMIT(obj);
        free(obj);
        if (!next) break;
        line = next;
      }
      free(output);
    }
  }
#endif
#undef EDR_AR_EMIT
  if (serialization_failed) {
    fclose(f);
    (void)remove(path);
    s_exec_fail++;
    audit_both(cmd_id, "list_autoruns: result row rejected before lossless JSON serialization");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 5,
                 "autoruns result row could not be serialized losslessly", "failed", NULL);
    return;
  }
  if (cancelled || edr_command_cancel_requested(cmd_id)) {
    fclose(f);
    (void)remove(path);
    s_exec_fail++;
    audit_both(cmd_id, "list_autoruns: cancelled during enumeration");
    soar_emit_ex(cmd_id, sm, EdrCmdExecFailed, 130, "autoruns collection cancelled",
                 "cancelled", NULL);
    return;
  }
  fprintf(f, "\n],\"total\":%d}\n", count);
  fclose(f);
  char sha[65];
  sha[0] = '\0';
  (void)file_sha256_hex(path, sha);
  char minio_key[1024];
  minio_key[0] = '\0';
  int upload_rc = edr_transport_v2_upload_file(cmd_id ? cmd_id : "autoruns", path, sha,
                                               minio_key, sizeof(minio_key));
  char pathj[1200], minioj[1200], artifacts[3200], detail[26000];
  json_escape_to(pathj, sizeof(pathj), path);
  json_escape_to(minioj, sizeof(minioj), minio_key);
  snprintf(artifacts, sizeof(artifacts),
           "[{\"type\":\"autoruns\",\"path\":%s,\"sha256\":\"%s\","
           "\"upload_status\":\"%s\",\"minio_key\":%s}]",
           pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  snprintf(detail, sizeof(detail),
           "{\"count\":%d,\"inline_count\":%d,\"autoruns\":[%s],"
           "\"artifact_path\":%s,\"sha256\":\"%s\",\"upload_status\":\"%s\",\"minio_key\":%s}",
           count, inl_n, inl, pathj, sha, upload_rc == 0 ? "ok" : "failed", minioj);
  s_handled++;
  s_exec_ok++;
  /* 数据已内联回流，采集即成功；上传失败只降级为 upload_status=failed，不再判任务失败。 */
  soar_emit_ex(cmd_id, sm, EdrCmdExecOk, 0, detail, upload_rc == 0 ? "ok" : "ok_upload_failed", artifacts);
}

static void do_pmfe_scan(const char *cmd_id, const uint8_t *pl, size_t len, const EdrSoarCommandMeta *sm) {
  edr_response_pmfe_scan(cmd_id, pl, len, sm);
}

static int64_t command_now_ms(void) {
  return (int64_t)time(NULL) * 1000LL;
}

static uint64_t command_monotonic_ms(void) {
#ifdef _WIN32
  return (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    return 0u;
  }
  return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
#endif
}

static int command_deadline_expired(const EdrSoarCommandMeta *sm, char *reason, size_t cap) {
  if (!sm || sm->issued_at_unix_ms <= 0 || sm->deadline_ms == 0u) {
    return 0;
  }
  int64_t deadline = sm->issued_at_unix_ms + (int64_t)sm->deadline_ms;
  int64_t now = command_now_ms();
  if (now <= deadline) {
    return 0;
  }
  snprintf(reason, cap, "command expired issued_at=%lld deadline_ms=%u now=%lld",
           (long long)sm->issued_at_unix_ms, (unsigned)sm->deadline_ms, (long long)now);
  return 1;
}

static int command_lane_filter(const char *command_type, void *user) {
  int lane = user ? *(const int *)user : -1;
  return lane < 0 || (int)edr_command_registry_execution_lane(command_type) == lane;
}

static int command_signature_policy_for(const char *cmd_id, const char *cmd_type,
                                        const EdrSoarCommandMeta *sm, int internal_trusted,
                                        CommandSignaturePolicy *out, char *reason, size_t reason_cap) {
  const EdrCommandDescriptor *listener_def = edr_command_registry_lookup(cmd_type);
  if (internal_trusted && (!strcmp(cmd_type,"pull_alert_baseline") || edr_is_private_window_command(cmd_type) || !strcmp(cmd_type,"containment_observation_v2") ||
      (listener_def && listener_def->kind == EDR_COMMAND_KIND_LISTENER_SUMMARY_V1))) {
    snprintf(reason,reason_cap,"read-only evidence command requires an external signed request");
    return 0;
  }
  /* Both initial admission and durable inbox replay pass here before the
   * common verifier. Legacy HMAC compatibility cannot authorize this domain. */
  if (!strcmp(cmd_type, EDR_ORDINARY_HISTORY_COMMAND) &&
      (!sm || !memchr(sm->idempotency_key, 0, sizeof(sm->idempotency_key)) ||
       !cmd_id || strncmp(cmd_id, "lcq-", 4) || !edr_window_hex(cmd_id + 4, 48) ||
       strncmp(sm->idempotency_key, cmd_id, 52) ||
       strncmp(sm->idempotency_key + 52, "|sigv2|ed25519|", sizeof("|sigv2|ed25519|") - 1))) {
    snprintf(reason, reason_cap, "ordinary history requires signed Ed25519 investigation identity");
    return 0;
  }
  int required = internal_trusted ? 0 : edr_command_contract_signature_required(cmd_id, cmd_type);
  if (out) out->required = required;
  if (required && (!sm || sm->issued_at_unix_ms <= 0 || sm->deadline_ms == 0u)) {
    snprintf(reason, reason_cap, "signed external command requires issued_at_unix_ms and deadline_ms");
    return 0;
  }
  if (required) {
    int64_t now_ms = command_now_ms();
    uint32_t max_future_skew_ms = command_u32_env_clamped("EDR_COMMAND_MAX_FUTURE_SKEW_MS", 300000u, 1000u, 3600000u);
    if (sm->issued_at_unix_ms > now_ms + (int64_t)max_future_skew_ms) {
      snprintf(reason, reason_cap, "command issued_at_unix_ms is too far in the future");
      return 0;
    }
  }
  return 1;
}

int edr_command_replay_persisted_inbox_once_for_lane(int lane) {
  EdrCommandInboxRecord *inbox = calloc(16u, sizeof(*inbox));
  if (!inbox) { audit_both("", "command inbox replay allocation failed; durable inbox retained"); return -1; }
  int n = edr_command_state_collect_inbox_filtered(inbox, 16u, command_lane_filter, &lane);
  int work_done = 0;
  int saw_error = 0;
  for (int i = 0; i < n; i++) {
    if (!edr_command_cancel_begin(inbox[i].command_id)) {
      continue;
    }
    command_set_active_type_owned(inbox[i].command_type);
    char sig_reason[160];
    sig_reason[0] = '\0';
    int internal_trusted = strncmp(inbox[i].command_id, "auto-", 5u) == 0 &&
                           strcmp(inbox[i].meta.initiated_by, "agent_auto") == 0;
    CommandSignaturePolicy signature_policy;
    if (!command_signature_policy_for(inbox[i].command_id, inbox[i].command_type, &inbox[i].meta,
                                       internal_trusted, &signature_policy, sig_reason, sizeof(sig_reason))) {
      audit_both(inbox[i].command_id, sig_reason);
      soar_emit(inbox[i].command_id, &inbox[i].meta, EdrCmdExecRejected, 15, sig_reason);
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    if (!edr_command_signature_verify(inbox[i].command_id, inbox[i].command_type,
                                  inbox[i].payload, inbox[i].payload_len,
                                  &inbox[i].meta, &signature_policy,
                                  sig_reason, sizeof(sig_reason))) {
      audit_both(inbox[i].command_id, sig_reason[0] ? sig_reason : "persisted command signature rejected");
      soar_emit(inbox[i].command_id, &inbox[i].meta, EdrCmdExecRejected, 15,
                sig_reason[0] ? sig_reason : "persisted command signature rejected");
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    if (strcmp(inbox[i].command_type, "agent_update") == 0) {
      EdrAgentUpdateRecovery recovery;
      int recovery_rc = edr_agent_update_recover(inbox[i].command_id, inbox[i].payload,
                                                   inbox[i].payload_len, &recovery);
      if (recovery_rc == 2) {
        /* Stage and task lifecycle data is delivered only through the durable
         * upgrade-event outbox. The command result is an ACK-gated transport
         * terminal and deliberately carries no task-event detail. */
        /* The server has already accepted the journal terminal event.  A cancel
         * request that arrives after that acknowledgement is stale and must not
         * rewrite the command result to cancelled, otherwise task and command
         * terminals diverge and first-terminal-wins reconciliation conflicts. */
        soar_emit_ex_policy(
            inbox[i].command_id, &inbox[i].meta,
            recovery.succeeded ? EdrCmdExecOk : EdrCmdExecFailed,
            recovery.exit_code, "agent update terminal event acknowledged",
            recovery.succeeded ? "ok" : "failed",
            recovery.installer_artifact_json[0]
                ? recovery.installer_artifact_json
                : NULL,
            1);
        edr_command_cancel_end(inbox[i].command_id);
        work_done = 1;
        break;
      }
      if (recovery_rc < 0) {
        audit_both(inbox[i].command_id, edr_egress_is_policy_hold(recovery_rc) ? "agent update delivery policy-held; inbox and evidence retained" : "agent update recovery unavailable; inbox retained");
        edr_command_cancel_end(inbox[i].command_id);
        saw_error = 1;
        continue;
      }
      if (recovery_rc == 1) {
        edr_command_cancel_end(inbox[i].command_id);
        continue;
      }
      /* No journal yet: this may be the first execution of the queued command.
       * Continue through durable begin; final-only replay policy will block an
       * already-started command rather than launch replacement twice. */
    }
    if (strcmp(inbox[i].command_type, "agent_restart_service") == 0) {
      EdrAgentLifecycleRecovery recovery;
      int recovery_rc = edr_agent_lifecycle_recover(
          inbox[i].command_id, inbox[i].payload, inbox[i].payload_len, &recovery);
      if (recovery_rc == 2) {
        soar_emit_ex(inbox[i].command_id, &inbox[i].meta,
                     recovery.succeeded ? EdrCmdExecOk : EdrCmdExecFailed,
                     recovery.exit_code,
                     recovery.detail[0] ? recovery.detail : "Agent service restart completed",
                     recovery.succeeded ? "ok" : "failed", NULL);
        edr_command_cancel_end(inbox[i].command_id);
        work_done = 1;
        break;
      }
      if (recovery_rc < 0) {
        audit_both(inbox[i].command_id,
                   "Agent lifecycle journal recovery failed; inbox retained");
        edr_command_cancel_end(inbox[i].command_id);
        saw_error = 1;
        continue;
      }
      if (recovery_rc == 1) {
        edr_command_cancel_end(inbox[i].command_id);
        continue;
      }
    }
    int retry_count = 0;
    EdrCommandStateRecord dup;
    int allow_replay = edr_command_registry_replay_policy(inbox[i].command_type) ==
                       EDR_COMMAND_REPLAY_IDEMPOTENT;
    int begin_rc = edr_command_state_replay_begin_policy(
        inbox[i].command_id, inbox[i].command_type, &inbox[i].meta, allow_replay,
        &retry_count, &dup);
    if (begin_rc == EDR_COMMAND_STATE_BEGIN_DUP_FINAL) {
      audit_both(inbox[i].command_id, "persisted command replay suppressed by final idempotency state");
      edr_command_state_delete_inbox(inbox[i].command_id);
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    /* A leftover inbox may outlive the already persisted terminal receipt.
     * Preserve that receipt before evaluating an expired execution deadline. */
    char reason[180];
    reason[0] = '\0';
    if (begin_rc != EDR_COMMAND_STATE_BEGIN_ERROR &&
        command_deadline_expired(&inbox[i].meta, reason, sizeof(reason))) {
      audit_both(inbox[i].command_id, reason);
      soar_emit_ex(inbox[i].command_id, &inbox[i].meta, EdrCmdExecFailed, 16,
                   reason, "timeout", NULL);
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    if (begin_rc == EDR_COMMAND_STATE_BEGIN_DUP_RUNNING) {
      if (edr_command_cancel_requested(inbox[i].command_id)) {
        edr_command_emit_always_typed_status(
            inbox[i].command_id, inbox[i].command_type, &inbox[i].meta,
            EdrCmdExecFailed, 130, "command cancelled before action started", "cancelled");
        edr_command_cancel_end(inbox[i].command_id);
        work_done = 1;
        break;
      }
      char duplicate_id[sizeof(dup.command_id)];
      char duplicate_type[sizeof(dup.command_type)];
      const char *source_id = dup.command_id[0] ? dup.command_id : inbox[i].command_id;
      size_t source_id_cap = dup.command_id[0] ? sizeof(dup.command_id) : sizeof(inbox[i].command_id);
      const char *source_type = dup.command_type[0] ? dup.command_type : inbox[i].command_type;
      size_t source_type_cap = dup.command_type[0] ? sizeof(dup.command_type) : sizeof(inbox[i].command_type);
      if (!command_copy_bounded_cstr_exact(duplicate_id, sizeof(duplicate_id), source_id,
                                            source_id_cap) ||
          !command_copy_bounded_cstr_exact(duplicate_type, sizeof(duplicate_type), source_type,
                                            source_type_cap)) {
        audit_both(inbox[i].command_id,
                   "persisted command replay deferred: duplicate identity is malformed");
        edr_command_cancel_end(inbox[i].command_id);
        saw_error = 1;
        continue;
      }
      char detail[320];
      int detail_written = snprintf(detail, sizeof(detail),
                                    "persisted command replay deferred; command already running id=%s type=%s retry=%d",
                                    duplicate_id, duplicate_type, retry_count);
      if (detail_written < 0 || (size_t)detail_written >= sizeof(detail)) {
        audit_both(inbox[i].command_id,
                   "persisted command replay deferred: duplicate audit detail is unrepresentable");
        edr_command_cancel_end(inbox[i].command_id);
        saw_error = 1;
        continue;
      }
      if (command_dup_running_audit_due(inbox[i].command_id, retry_count, command_now_ms())) {
        audit_both(inbox[i].command_id, detail);
      }
      edr_command_cancel_end(inbox[i].command_id);
      continue;
    }
    if (begin_rc == EDR_COMMAND_STATE_BEGIN_REPLAY_BLOCKED) {
      if (strcmp(inbox[i].command_type, "agent_update") == 0) {
        audit_both(inbox[i].command_id,
                   "agent update already launched; awaiting terminal updater journal");
        edr_command_cancel_end(inbox[i].command_id);
        continue;
      }
      if (strcmp(inbox[i].command_type, "agent_restart_service") == 0) {
        audit_both(inbox[i].command_id,
                   "Agent restart already launched; awaiting terminal worker journal");
        edr_command_cancel_end(inbox[i].command_id);
        continue;
      }
      int was_cancelling = strcmp(dup.response_status, "cancelling") == 0;
      audit_both(inbox[i].command_id, was_cancelling
                                            ? "persisted cancelled command suppressed on replay"
                                            : "persisted command replay blocked by command replay policy");
      soar_emit_ex(inbox[i].command_id, &inbox[i].meta, EdrCmdExecFailed,
                   was_cancelling ? 130 : 17,
                   was_cancelling ? "command cancellation recovered after restart"
                                  : "command was interrupted and is not safe to replay",
                   was_cancelling ? "cancelled" : "failed", NULL);
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    if (begin_rc != EDR_COMMAND_STATE_BEGIN_READY) {
      audit_both(inbox[i].command_id, "persisted command replay begin failed");
      edr_command_cancel_end(inbox[i].command_id);
      saw_error = 1;
      continue;
    }
    audit_both(inbox[i].command_id, "replaying persisted command inbox");
    if (edr_command_cancel_requested(inbox[i].command_id)) {
      edr_command_emit_always_typed_status(
          inbox[i].command_id, inbox[i].command_type, &inbox[i].meta,
          EdrCmdExecFailed, 130, "command cancelled before action started", "cancelled");
      edr_command_cancel_end(inbox[i].command_id);
      work_done = 1;
      break;
    }
    edr_command_execute_persisted_envelope(inbox[i].command_id, inbox[i].command_type,
                                           inbox[i].payload, inbox[i].payload_len,
                                           &inbox[i].meta);
    edr_command_cancel_end(inbox[i].command_id);
    work_done = 1;
    break;
  }
  for (int i = 0; i < n; i++) {
    edr_command_state_free_inbox_record(&inbox[i]);
  }
  free(inbox);
  if (work_done) {
    return 1;
  }
  return saw_error ? -1 : 0;
}

int edr_command_replay_persisted_inbox_once(void) {
  for (int lane = 0; lane < EDR_COMMAND_LANE_COUNT; lane++) {
    int rc = edr_command_replay_persisted_inbox_once_for_lane(lane);
    if (rc != 0) {
      return rc;
    }
  }
  return 0;
}

static uint32_t command_result_retry_delay_ms(const EdrCommandStateRecord *record) {
  uint64_t delay = command_u32_env_clamped("EDR_COMMAND_RESULT_RETRY_BASE_MS", 5000u, 1000u, 60000u);
  uint64_t cap = command_u32_env_clamped("EDR_COMMAND_RESULT_RETRY_MAX_MS", 300000u, 5000u, 3600000u);
  uint32_t attempts = record && record->report_attempts ? record->report_attempts : 1u;
  for (uint32_t i = 1u; i < attempts && delay < cap; i++) {
    delay *= 2u;
    if (delay > cap) {
      delay = cap;
    }
  }
  /* Deterministic bounded jitter avoids endpoints retrying the same result in
   * lockstep while preserving a reproducible delay for a persisted record. */
  uint32_t hash = 2166136261u;
  if (record) {
    for (const unsigned char *p = (const unsigned char *)record->command_id; p && *p; p++) {
      hash = (hash ^ *p) * 16777619u;
    }
  }
  uint64_t jitter = delay / 10u;
  if (jitter > 0u) {
    delay += hash % (jitter + 1u);
  }
  return (uint32_t)(delay > cap ? cap : delay);
}

static void record_command_result_delivery_failure(const EdrCommandStateRecord *record, int rc) {
  char error[192];
  int retryable = 1;
  error[0] = '\0';
  edr_ingest_http_get_last_command_result_delivery_error(error, sizeof(error), &retryable);
  if (!error[0]) {
    snprintf(error, sizeof(error), "%s", "command result delivery failed");
  }
  if (rc == EDR_EGRESS_AUTHORIZATION_EXPIRED) {
    if(edr_command_state_mark_report_held(record,"result_authorization_expired") != 0)
      audit_both(record->command_id,"result policy hold persistence failed; pending bytes retained");
    else audit_both(record->command_id,"result authorization expired; durable policy hold, no ACK");
    return;
  }
  if (rc != EDR_EGRESS_LOCAL_STATE_FAILURE && (rc == EDR_INGEST_COMMAND_RESULT_REJECTED || !retryable)) {
    if (edr_command_state_mark_report_rejected(record, error) != 0) {
      audit_both(record->command_id,
                 "command result rejection received but terminal state persistence failed; pending result retained");
    } else {
      audit_both(record->command_id,
                 "command result permanently rejected; retained in local dead-letter state");
    }
    return;
  }
  uint32_t alert_attempts = command_u32_env_clamped("EDR_COMMAND_RESULT_RETRY_ALERT_ATTEMPTS", 12u, 1u, 1000u);
  if (record->report_attempts == alert_attempts) {
    audit_both(record->command_id, "command result retry threshold reached; durable retry remains active");
  }
  int64_t next_retry = command_now_ms() + (int64_t)command_result_retry_delay_ms(record);
  if (edr_command_state_mark_report_retry(record, error, next_retry) != 0) {
    audit_both(record->command_id, "command result delivery failed and retry state could not be persisted");
  }
}

static int command_outbox_should_report(const EdrCommandStateRecord *record) {
  EdrSoarCommandMeta meta = {0};
  snprintf(meta.soar_correlation_id, sizeof(meta.soar_correlation_id), "%s", record->soar_correlation_id);
  snprintf(meta.playbook_run_id, sizeof(meta.playbook_run_id), "%s", record->playbook_run_id);
  snprintf(meta.playbook_step_id, sizeof(meta.playbook_step_id), "%s", record->playbook_step_id);
  meta.result_authorization = record->result_authorization;
  return command_should_report(record->command_id, record->command_type, &meta,
                               record->execution_status, record->exit_code);
}

enum { RESULT_BATCH = 16 };

static void flush_command_result_outbox(EdrCommandResultSelector selector) {
  EdrCommandStateRecord *pending = calloc(RESULT_BATCH, sizeof(*pending));
  if (!pending) { audit_both("", "command result flush allocation failed; durable results retained"); return; }
  int n = edr_command_state_collect_pending_filtered(pending, RESULT_BATCH, selector);
  if (n <= 0) { free(pending); return; }
  for (int i = 0; i < n; i++) {
    EdrSoarCommandMeta sm;
    memset(&sm, 0, sizeof(sm));
    snprintf(sm.soar_correlation_id, sizeof(sm.soar_correlation_id), "%s", pending[i].soar_correlation_id);
    snprintf(sm.playbook_run_id, sizeof(sm.playbook_run_id), "%s", pending[i].playbook_run_id);
    snprintf(sm.playbook_step_id, sizeof(sm.playbook_step_id), "%s", pending[i].playbook_step_id);
    sm.result_authorization = pending[i].result_authorization;
    sm.result_finished_unix_ms = pending[i].result_finished_unix_ms;
    int rc = -1;
    if (edr_ingest_http_configured()) {
      rc = edr_transport_v2_command_result_typed(pending[i].command_id, pending[i].command_type, &sm,
                                                 pending[i].execution_status, pending[i].exit_code,
                                                 pending[i].detail);
    }
    if (rc == 0) {
      if (edr_command_state_mark_reported(&pending[i]) != 0) {
        audit_both(pending[i].command_id,
                   "command result accepted but reported-state persistence failed; idempotent delivery remains pending");
      }
    } else {
      record_command_result_delivery_failure(&pending[i], rc);
    }
  }
  free(pending);
}

void edr_command_on_pmfe_scan_complete(const char *command_id, uint32_t pid, int scan_status,
                                       const char *detail,
                                       const EdrPmfeScanResult *result,
                                       const struct EdrPmfeCommandContext *context) {
  if (!command_id || !command_id[0]) {
    return;
  }
  pmfe_completion_lock();
  for (size_t i = 0; i < PMFE_COMPLETION_CAP; i++) {
    if (s_pmfe_completions[i].used) {
      continue;
    }
    PmfeCompletion *slot = &s_pmfe_completions[i];
    memset(slot, 0, sizeof(*slot));
    slot->used = 1;
    snprintf(slot->command_id, sizeof(slot->command_id), "%s", command_id);
    slot->pid = pid;
    slot->scan_status = scan_status;
    snprintf(slot->detail, sizeof(slot->detail), "%s", detail ? detail : "pmfe scan completed without detail");
    if (result) {
      slot->result = *result;
    }
    if (context) {
      slot->context = *context;
    }
    pmfe_completion_unlock();
    return;
  }
  pmfe_completion_unlock();
  edr_command_audit_both(command_id, "pmfe completion queue full; terminal result remains in command inbox");
}

static cJSON *pmfe_region_json(const char *command_id, EdrPmfeRegionResult *r,
                              cJSON *artifacts, int *upload_failed) {
  cJSON *item = cJSON_CreateObject();
  if (!item || !r) return item;
  char base[32];
  char allocation_base[32];
  snprintf(base, sizeof(base), "0x%llx", (unsigned long long)r->base);
  snprintf(allocation_base, sizeof(allocation_base), "0x%llx",
           (unsigned long long)r->allocation_base);
  cJSON_AddStringToObject(item, "base", base);
  cJSON_AddStringToObject(item, "allocation_base", allocation_base);
  cJSON_AddNumberToObject(item, "size_bytes", (double)r->size_bytes);
  cJSON_AddNumberToObject(item, "bytes_sampled", (double)r->bytes_sampled);
  cJSON_AddStringToObject(item, "protection", r->protection_name);
  cJSON_AddStringToObject(item, "allocation_protection",
                          r->allocation_protection_name);
  cJSON_AddStringToObject(item, "kind", r->kind);
  if (r->mapped_path[0]) {
    cJSON_AddStringToObject(item, "mapped_path", r->mapped_path);
  }
  cJSON_AddNumberToObject(item, "score", r->score);
  cJSON_AddNumberToObject(item, "entropy", r->entropy);
  cJSON_AddStringToObject(item, "reason", r->reason);
  cJSON_AddStringToObject(item, "sha256", r->sha256);
  cJSON_AddBoolToObject(item, "read_ok", r->read_ok ? 1 : 0);
  cJSON_AddBoolToObject(item, "image_header_valid", r->image_header_valid ? 1 : 0);
  cJSON_AddBoolToObject(item, "private_executable", r->private_executable ? 1 : 0);
  if (r->pe_arch[0]) {
    cJSON *pe = cJSON_AddObjectToObject(item, "pe");
    cJSON_AddStringToObject(pe, "arch", r->pe_arch);
    cJSON_AddNumberToObject(pe, "sections", r->pe_sections);
    cJSON_AddNumberToObject(pe, "timestamp", r->pe_timestamp);
    cJSON_AddNumberToObject(pe, "entrypoint_rva", r->pe_entrypoint_rva);
    if (r->entrypoint_preview_hex[0]) {
      cJSON_AddStringToObject(pe, "entrypoint_preview_hex",
                              r->entrypoint_preview_hex);
    }
  }
  cJSON *thread_starts = cJSON_AddArrayToObject(item, "thread_starts");
  for (uint8_t i = 0; i < r->thread_start_count &&
                          i < EDR_PMFE_MAX_THREAD_STARTS; i++) {
    cJSON *thread_start = cJSON_CreateObject();
    char start_address[32];
    snprintf(start_address, sizeof(start_address), "0x%llx",
             (unsigned long long)r->thread_starts[i].start_address);
    cJSON_AddNumberToObject(thread_start, "tid", r->thread_starts[i].tid);
    cJSON_AddStringToObject(thread_start, "start_address", start_address);
    cJSON_AddItemToArray(thread_starts, thread_start);
  }
  cJSON *yara = cJSON_AddArrayToObject(item, "yara_hits");
  for (uint8_t i = 0; i < r->yara_hit_count && i < EDR_PMFE_MAX_YARA_HITS; i++) {
    cJSON_AddItemToArray(yara, cJSON_CreateString(r->yara_hits[i]));
  }
  if (r->artifact_path[0]) {
    char object_key[1024];
    object_key[0] = '\0';
    int upload_rc = edr_transport_v2_upload_file(command_id, r->artifact_path,
                                                   r->sha256, object_key,
                                                   sizeof(object_key));
    if (upload_rc != 0 && upload_failed) *upload_failed = 1;
    cJSON *evidence = cJSON_AddObjectToObject(item, "evidence");
    cJSON_AddStringToObject(evidence, "local_path", r->artifact_path);
    cJSON_AddStringToObject(evidence, "object_key", object_key);
    cJSON_AddStringToObject(evidence, "sha256", r->sha256);
    cJSON_AddStringToObject(evidence, "upload_status", upload_rc == 0 ? "ok" : "failed");
    if (artifacts) {
      cJSON *artifact = cJSON_CreateObject();
      cJSON_AddStringToObject(artifact, "type", "pmfe_region");
      cJSON_AddStringToObject(artifact, "path", r->artifact_path);
      cJSON_AddStringToObject(artifact, "sha256", r->sha256);
      cJSON_AddStringToObject(artifact, "object_key", object_key);
      cJSON_AddStringToObject(artifact, "upload_status", upload_rc == 0 ? "ok" : "failed");
      cJSON_AddItemToArray(artifacts, artifact);
    }
    if (upload_rc == 0) {
      (void)remove(r->artifact_path);
      r->artifact_path[0] = '\0';
    }
  }
  if (r->reconstruction_status[0]) {
    cJSON *reconstruction = cJSON_AddObjectToObject(item, "reconstruction");
    cJSON_AddStringToObject(reconstruction, "status", r->reconstruction_status);
    cJSON_AddStringToObject(reconstruction, "sha256", r->reconstructed_sha256);
    if (r->reconstructed_path[0]) {
      char object_key[1024];
      object_key[0] = '\0';
      int upload_rc = edr_transport_v2_upload_file(
          command_id, r->reconstructed_path, r->reconstructed_sha256,
          object_key, sizeof(object_key));
      if (upload_rc != 0 && upload_failed) *upload_failed = 1;
      cJSON_AddStringToObject(reconstruction, "local_path", r->reconstructed_path);
      cJSON_AddStringToObject(reconstruction, "object_key", object_key);
      cJSON_AddStringToObject(reconstruction, "upload_status",
                              upload_rc == 0 ? "ok" : "failed");
      if (artifacts) {
        cJSON *artifact = cJSON_CreateObject();
        cJSON_AddStringToObject(artifact, "type", "pmfe_reconstructed_pe");
        cJSON_AddStringToObject(artifact, "path", r->reconstructed_path);
        cJSON_AddStringToObject(artifact, "sha256", r->reconstructed_sha256);
        cJSON_AddStringToObject(artifact, "object_key", object_key);
        cJSON_AddStringToObject(artifact, "upload_status",
                                upload_rc == 0 ? "ok" : "failed");
        cJSON_AddItemToArray(artifacts, artifact);
      }
      if (upload_rc == 0) {
        (void)remove(r->reconstructed_path);
        r->reconstructed_path[0] = '\0';
      }
    }
  }
  return item;
}

static void pmfe_mark_upload_partial(PmfeCompletion *completion, cJSON *root) {
  if (!completion || !root) return;
  snprintf(completion->result.status, sizeof(completion->result.status), "%s", "partial");
  cJSON_DeleteItemFromObjectCaseSensitive(root, "status");
  cJSON_AddStringToObject(root, "status", "partial");
  if (!cJSON_GetObjectItemCaseSensitive(root, "artifact_upload_failed")) {
    cJSON_AddBoolToObject(root, "artifact_upload_failed", 1);
    cJSON *warnings = cJSON_GetObjectItemCaseSensitive(root, "warnings");
    if (!cJSON_IsArray(warnings)) warnings = cJSON_AddArrayToObject(root, "warnings");
    cJSON_AddItemToArray(warnings, cJSON_CreateString("one or more PMFE evidence artifacts failed to upload"));
  }
}

static char *pmfe_completion_result_json(PmfeCompletion *completion) {
  if (!completion) return NULL;
  EdrPmfeScanResult *r = &completion->result;
  cJSON *root = cJSON_CreateObject();
  if (!root) return NULL;
  cJSON_AddStringToObject(root, "schema", EDR_PMFE_RESULT_SCHEMA);
  cJSON_AddStringToObject(root, "status", r->status[0] ? r->status :
                         (completion->scan_status == 0 ? "completed_clean" : "failed"));
  cJSON_AddStringToObject(root, "verdict", r->verdict[0] ? r->verdict : "inconclusive");
  cJSON_AddStringToObject(root, "task_id", completion->command_id);
  cJSON *target = cJSON_AddObjectToObject(root, "target");
  cJSON_AddNumberToObject(target, "pid", completion->pid);
  cJSON_AddStringToObject(target, "path", r->image_path);
  cJSON *scan = cJSON_AddObjectToObject(root, "scan");
  cJSON_AddNumberToObject(scan, "started_unix_ms", (double)r->started_unix_ms);
  cJSON_AddNumberToObject(scan, "finished_unix_ms", (double)r->finished_unix_ms);
  cJSON_AddNumberToObject(scan, "duration_ms", (double)r->duration_ms);
  cJSON_AddNumberToObject(scan, "regions_total", r->regions_total);
  cJSON_AddNumberToObject(scan, "regions_read", r->regions_read);
  cJSON_AddNumberToObject(scan, "read_failures", r->read_failures);
  cJSON_AddNumberToObject(scan, "threads_total", r->threads_total);
  cJSON_AddNumberToObject(scan, "thread_start_matches", r->thread_start_matches);
  cJSON_AddNumberToObject(scan, "thread_query_failures", r->thread_query_failures);
  cJSON_AddNumberToObject(scan, "bytes_sampled", (double)r->bytes_sampled);
  cJSON_AddBoolToObject(scan, "truncated", r->truncated ? 1 : 0);
  cJSON *signals = cJSON_AddObjectToObject(root, "signals");
  cJSON_AddNumberToObject(signals, "stomp_suspicious", r->stomp_suspicious);
  cJSON_AddNumberToObject(signals, "mz_hits", r->mz_hits);
  cJSON_AddNumberToObject(signals, "dns_hits", r->dns_hits);
  cJSON_AddNumberToObject(signals, "dns_best", r->dns_best);
  cJSON_AddStringToObject(signals, "dns_sample", r->dns_sample);
  cJSON_AddStringToObject(signals, "dns_owner", r->dns_owner);
  cJSON_AddNumberToObject(signals, "ave_max_score", r->ave_max_score);
  cJSON_AddStringToObject(signals, "yara_status", r->yara_status);
  cJSON_AddStringToObject(signals, "ave_status", r->ave_status);
  cJSON_AddStringToObject(signals, "dns_status", r->dns_status);
  cJSON_AddNumberToObject(signals, "entropy_max", r->entropy_max);
  cJSON_AddNumberToObject(signals, "regions_scanned", r->regions_total);
  cJSON_AddNumberToObject(signals, "private_exec", r->private_exec);
  cJSON_AddNumberToObject(signals, "private_exec_image_hits", r->private_exec_image_hits);
  cJSON_AddNumberToObject(signals, "private_exec_thread_starts", r->private_exec_thread_starts);
  cJSON_AddNumberToObject(signals, "cow_dirty_image_pages", r->cow_dirty_image_pages);
  cJSON_AddNumberToObject(signals, "hw_breakpoint_threads", r->hw_breakpoint_threads);
  cJSON_AddNumberToObject(signals, "sensitive_handle_hits", r->sensitive_handle_hits);
  cJSON_AddStringToObject(signals, "module_integrity_scope", r->module_integrity_scope);
  cJSON_AddNumberToObject(signals, "memfd_exec", r->memfd_exec);
  cJSON_AddNumberToObject(signals, "deleted_exec", r->deleted_exec);
  cJSON_AddStringToObject(signals, "module_consistency", r->module_consistency);
  cJSON *correlation = cJSON_AddObjectToObject(root, "correlation");
  cJSON *cross_process_write = cJSON_AddObjectToObject(
      correlation, "cross_process_write");
  cJSON_AddStringToObject(cross_process_write, "status",
                          r->cross_process_write_status[0]
                              ? r->cross_process_write_status
                              : "not_observed");
  cJSON_AddStringToObject(
      cross_process_write, "explanation",
      "No source-to-target memory write telemetry was available for this scan");
  cJSON *injection = cJSON_AddObjectToObject(correlation, "injection_signal");
  cJSON_AddBoolToObject(injection, "observed", r->injection_observed ? 1 : 0);
  cJSON_AddStringToObject(injection, "status", r->injection_status);
  if (r->injection_observed) {
    char event_time_ns[32];
    snprintf(event_time_ns, sizeof(event_time_ns), "%lld",
             (long long)r->injection_event_time_ns);
    cJSON_AddStringToObject(injection, "event_time_ns", event_time_ns);
    cJSON_AddNumberToObject(injection, "age_ms", (double)r->injection_age_ms);
    cJSON_AddStringToObject(injection, "technique", r->injection_technique);
    cJSON_AddStringToObject(injection, "source", r->injection_source);
    cJSON_AddStringToObject(
        injection, "scope",
        "process_level_correlation_not_region_writer_attribution");
  }
  cJSON *artifacts = cJSON_AddArrayToObject(root, "artifacts");
  if (r->inline_hook_count > 0u) {
    cJSON *hooks = cJSON_AddArrayToObject(root, "inline_hook_diffs");
    for (uint8_t hi = 0u; hi < r->inline_hook_count && hi < EDR_PMFE_MAX_INLINE_HOOKS; hi++) {
      const EdrPmfeInlineHookResult *hk = &r->inline_hooks[hi];
      cJSON *item = cJSON_CreateObject();
      cJSON_AddStringToObject(item, "module", hk->module_name);
      cJSON_AddStringToObject(item, "symbol", hk->symbol_name);
      cJSON_AddNumberToObject(item, "exportRva", (double)hk->export_rva);
      cJSON_AddNumberToObject(item, "firstDiffOffset", (double)hk->first_diff_offset);
      cJSON_AddStringToObject(item, "cleanHex", hk->clean_hex);
      cJSON_AddStringToObject(item, "patchedHex", hk->patched_hex);
      cJSON_AddStringToObject(item, "classification", hk->classification);
      cJSON_AddItemToArray(hooks, item);
    }
  }
  cJSON *regions = cJSON_AddArrayToObject(root, "regions");
  int upload_failed = 0;
  for (uint8_t i = 0; i < r->region_count && i < EDR_PMFE_MAX_REGIONS; i++) {
    cJSON_AddItemToArray(regions, pmfe_region_json(completion->command_id, &r->regions[i], artifacts,
                                                   &upload_failed));
  }
  if (upload_failed) pmfe_mark_upload_partial(completion, root);
  if (r->warning[0]) {
    cJSON *warnings = cJSON_AddArrayToObject(root, "warnings");
    cJSON_AddItemToArray(warnings, cJSON_CreateString(r->warning));
  }
  cJSON_AddStringToObject(root, "raw_detail", completion->detail);

  char result_path[1024];
  command_artifact_path(completion->command_id, "pmfe_result", "json",
                        result_path, sizeof(result_path));
  char *file_json = cJSON_PrintUnformatted(root);
  if (file_json) {
    FILE *fp = fopen(result_path, "wb");
    if (fp && fwrite(file_json, 1, strlen(file_json), fp) == strlen(file_json)) {
      fclose(fp);
      char sha[65];
      char object_key[1024];
      sha[0] = '\0';
      object_key[0] = '\0';
      int hash_rc = file_sha256_hex(result_path, sha);
      int upload_rc = hash_rc == 0
                          ? edr_transport_v2_upload_file(completion->command_id, result_path, sha,
                                                         object_key, sizeof(object_key))
                          : -1;
      if (upload_rc != 0) upload_failed = 1;
      cJSON *evidence = cJSON_AddObjectToObject(root, "evidence");
      cJSON_AddStringToObject(evidence, "object_key", object_key);
      cJSON_AddStringToObject(evidence, "sha256", sha);
      cJSON_AddStringToObject(evidence, "content_type", "application/json");
      cJSON_AddStringToObject(evidence, "upload_status", upload_rc == 0 ? "ok" : "failed");
      cJSON *artifact = cJSON_CreateObject();
      cJSON_AddStringToObject(artifact, "type", "pmfe_result");
      cJSON_AddStringToObject(artifact, "path", result_path);
      cJSON_AddStringToObject(artifact, "sha256", sha);
      cJSON_AddStringToObject(artifact, "object_key", object_key);
      cJSON_AddStringToObject(artifact, "upload_status", upload_rc == 0 ? "ok" : "failed");
      cJSON_AddItemToArray(artifacts, artifact);
      if (upload_rc == 0) (void)remove(result_path);
    } else if (fp) {
      fclose(fp);
      upload_failed = 1;
    } else {
      upload_failed = 1;
    }
    cJSON_free(file_json);
  } else {
    upload_failed = 1;
  }
  if (upload_failed) pmfe_mark_upload_partial(completion, root);
  char *out = cJSON_PrintUnformatted(root);
  cJSON_Delete(root);
  return out;
}

static void drain_pmfe_completions(void) {
  for (;;) {
    PmfeCompletion completion;
    int found = 0;
    pmfe_completion_lock();
    for (size_t i = 0; i < PMFE_COMPLETION_CAP; i++) {
      if (!s_pmfe_completions[i].used) {
        continue;
      }
      completion = s_pmfe_completions[i];
      memset(&s_pmfe_completions[i], 0, sizeof(s_pmfe_completions[i]));
      found = 1;
      break;
    }
    pmfe_completion_unlock();
    if (!found) {
      return;
    }
    EdrSoarCommandMeta sm;
    memset(&sm, 0, sizeof(sm));
    snprintf(sm.soar_correlation_id, sizeof(sm.soar_correlation_id), "%s",
             completion.context.soar_correlation_id);
    snprintf(sm.playbook_run_id, sizeof(sm.playbook_run_id), "%s",
             completion.context.playbook_run_id);
    snprintf(sm.playbook_step_id, sizeof(sm.playbook_step_id), "%s",
             completion.context.playbook_step_id);
    char *result = pmfe_completion_result_json(&completion);
    if (!result) {
      result = (char *)malloc(1600u);
      if (result) {
        snprintf(result, 1600u, "pmfe_scan %s pid=%u detail=%s",
                 completion.scan_status == 0 ? "completed" : "failed",
                 completion.pid, completion.detail);
      }
    }
    if (completion.scan_status == 0) {
      s_exec_ok++;
      edr_command_emit_always_typed_status(
          completion.command_id, "pmfe_scan", &sm, EdrCmdExecOk, 0,
          result ? result : completion.detail,
          strcmp(completion.result.status, "partial") == 0 ? "partial_success" : "ok");
    } else {
      s_exec_fail++;
      edr_command_emit_always_typed(completion.command_id, "pmfe_scan", &sm,
                                    EdrCmdExecFailed, 8,
                                    result ? result : completion.detail);
    }
    cJSON_free(result);
  }
}

static void command_delivery_run_once(void) {
  static int64_t last_poll_ms;
  drain_pmfe_completions();
  int64_t now = command_now_ms();
  int pressure = edr_resource_preprocess_throttle_active() ? 1 : 0;
  uint32_t poll_ms = command_u32_env_clamped("EDR_COMMAND_DELIVERY_POLL_MS", 5000u, 1000u, 600000u);
  if (edr_shell_session_active_count() > 0u && poll_ms > 200u) {
    poll_ms = 200u;
  }
  if (last_poll_ms > 0 && now - last_poll_ms < (int64_t)poll_ms) {
    return;
  }
  last_poll_ms = now;
  uint64_t total_start = command_monotonic_ms();
  delivery_health_lock();
  s_delivery_health.poll_count++;
  s_delivery_health.last_poll_unix_ms = now;
  delivery_health_unlock();
  edr_ingest_http_retry_pending_control_acks();
  uint64_t step_start = command_monotonic_ms();
  flush_upload_outbox();
  uint32_t upload_ms = command_elapsed_ms_u32(step_start);
  delivery_health_lock();
  s_delivery_health.last_upload_ms = upload_ms;
  command_update_max_u32(upload_ms, &s_delivery_health.max_upload_ms);
  delivery_health_unlock();
  edr_command_executor_wake();
  uint32_t result_ms = 0u;
  /* Resource pressure can clear while a result interval is pending. A prior
   * pressure sample must not defer new completed commands after recovery. */
  delivery_health_lock();
  if (!pressure) s_result_outbox_next_flush_ms = 0;
  int result_due = s_result_outbox_next_flush_ms <= 0 || now >= s_result_outbox_next_flush_ms;
  delivery_health_unlock();
  if (result_due) {
    step_start = command_monotonic_ms();
    flush_command_result_outbox(command_outbox_should_report);
    result_ms = command_elapsed_ms_u32(step_start);
    int64_t next_flush_ms = 0;
    if (pressure) {
      uint32_t next_ms = command_u32_env_clamped("EDR_COMMAND_RESULT_PRESSURE_INTERVAL_MS",
                                                 5000u, 1000u, 60000u);
      /* Delivery failures already persist per-record backoff. A slow successful
       * batch must not impose that backoff on subsequently completed results. */
      next_flush_ms = now + (int64_t)next_ms;
    }
    delivery_health_lock();
    s_result_outbox_next_flush_ms = next_flush_ms;
    delivery_health_unlock();
  }
  delivery_health_lock();
  s_delivery_health.last_result_ms = result_ms;
  command_update_max_u32(result_ms, &s_delivery_health.max_result_ms);
  delivery_health_unlock();
  uint32_t compact_ms = 0u;
  if (!pressure && (s_compact_next_allowed_ms <= 0 || now >= s_compact_next_allowed_ms)) {
    step_start = command_monotonic_ms();
    edr_command_state_compact_if_needed();
    compact_ms = command_elapsed_ms_u32(step_start);
    if (compact_ms >=
        command_u32_env_clamped("EDR_COMMAND_DELIVERY_SLOW_MS", 750u, 100u, 60000u)) {
      uint32_t next_ms = command_u32_env_clamped("EDR_COMMAND_COMPACT_SLOW_BACKOFF_MS",
                                                600000u, 60000u, 3600000u);
      s_compact_next_allowed_ms = now + (int64_t)next_ms;
    }
  }
  uint32_t total_ms = command_elapsed_ms_u32(total_start);
  delivery_health_lock();
  s_delivery_health.last_compact_ms = compact_ms;
  command_update_max_u32(compact_ms, &s_delivery_health.max_compact_ms);
  s_delivery_health.last_total_ms = total_ms;
  command_update_max_u32(total_ms, &s_delivery_health.max_total_ms);
  delivery_health_unlock();
}

enum {
  COMMAND_DELIVERY_STOPPED = 0,
  COMMAND_DELIVERY_RUNNING = 1,
  COMMAND_DELIVERY_STOPPING = 2
};

#ifdef _WIN32
static HANDLE s_delivery_thread;
static SRWLOCK s_delivery_thread_mu = SRWLOCK_INIT;
static CONDITION_VARIABLE s_delivery_wake = CONDITION_VARIABLE_INIT;
static LONG s_delivery_thread_state;
static volatile LONG s_delivery_thread_stop;
static volatile LONG s_delivery_thread_exited;

static void delivery_lock(void) { AcquireSRWLockExclusive(&s_delivery_thread_mu); }
static void delivery_unlock(void) { ReleaseSRWLockExclusive(&s_delivery_thread_mu); }
static void delivery_signal(void) { WakeConditionVariable(&s_delivery_wake); }
static void delivery_wait(uint32_t ms) {
  (void)SleepConditionVariableSRW(&s_delivery_wake, &s_delivery_thread_mu, ms, 0);
}
#else
static pthread_t s_delivery_thread;
static pthread_mutex_t s_delivery_thread_mu = PTHREAD_MUTEX_INITIALIZER;
static int s_delivery_thread_state;
static int s_delivery_thread_stop;
static int s_delivery_thread_exited;

static void delivery_lock(void) { pthread_mutex_lock(&s_delivery_thread_mu); }
static void delivery_unlock(void) { pthread_mutex_unlock(&s_delivery_thread_mu); }
#ifdef __APPLE__
static pthread_cond_t s_delivery_wake = PTHREAD_COND_INITIALIZER;
static void delivery_signal(void) { pthread_cond_signal(&s_delivery_wake); }
static void delivery_wait(uint32_t ms) {
  struct timespec delay = {ms / 1000u, (long)(ms % 1000u) * 1000000L};
  (void)pthread_cond_timedwait_relative_np(&s_delivery_wake, &s_delivery_thread_mu, &delay);
}
#else
static pthread_cond_t s_delivery_wake;
static int s_delivery_wake_ready;
static void delivery_init_wait(void) {
  if (s_delivery_wake_ready) return;
  pthread_condattr_t attr;
  if (pthread_condattr_init(&attr) == 0) {
    s_delivery_wake_ready = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC) == 0 &&
                            pthread_cond_init(&s_delivery_wake, &attr) == 0;
    pthread_condattr_destroy(&attr);
  }
  if (!s_delivery_wake_ready)
    audit_both("command_delivery", "monotonic wake unavailable; retaining periodic delivery");
}
static void delivery_signal(void) {
  if (s_delivery_wake_ready) pthread_cond_signal(&s_delivery_wake);
}
static void delivery_wait(uint32_t ms) {
  struct timespec ts;
  if (!s_delivery_wake_ready || clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
    delivery_unlock();
    usleep(ms * 1000u);
    delivery_lock();
    return;
  }
  ts.tv_nsec += (long)ms * 1000000L;
  ts.tv_sec += ts.tv_nsec / 1000000000L;
  ts.tv_nsec %= 1000000000L;
  (void)pthread_cond_timedwait(&s_delivery_wake, &s_delivery_thread_mu, &ts);
}
#endif
#endif

/* Only hints for a first attempt. When stopped, throttled or full, the same
 * durable outbox is still serviced by the normal poll. No receipt lives here. */
typedef struct {
  unsigned count;
  char ids[RESULT_BATCH][sizeof(((EdrCommandStateRecord *)0)->command_id)];
} ScriptPageHints;
static ScriptPageHints s_ready_pages;     /* guarded by s_delivery_thread_mu */
static ScriptPageHints s_delivery_pages;  /* delivery worker only */

static void command_delivery_notify_script_page(const char *id) {
  delivery_lock();
  if (s_delivery_thread_state == COMMAND_DELIVERY_RUNNING && s_ready_pages.count < RESULT_BATCH &&
      strlen(id) < sizeof(s_ready_pages.ids[0])) {
    strcpy(s_ready_pages.ids[s_ready_pages.count++], id);
    if (s_ready_pages.count == 1) delivery_signal();
  }
  delivery_unlock();
}

static int command_first_script_attempt(const EdrCommandStateRecord *r) {
  if (r->report_attempts || r->report_next_retry_unix_ms || r->report_policy_held ||
      r->execution_status != EdrCmdExecOk || r->exit_code ||
      strcmp(r->command_type, EDR_ORDINARY_HISTORY_COMMAND)) return 0;
  for (unsigned i = 0; i < s_delivery_pages.count; ++i)
    if (!strcmp(r->command_id, s_delivery_pages.ids[i])) return command_outbox_should_report(r);
  return 0;
}

static void command_delivery_loop(void) {
  uint64_t poll_at = 0, pages_at = 0;
  delivery_lock();
  while (!s_delivery_thread_stop) {
    uint64_t now = command_monotonic_ms();
    if (!now || now >= poll_at) {
      delivery_unlock();
      command_delivery_run_once();
      poll_at = command_monotonic_ms() + 1000u;
      delivery_lock();
      if (!now && !s_delivery_thread_stop) delivery_wait(1000u);
    } else if (s_ready_pages.count && now >= pages_at) {
      s_delivery_pages = s_ready_pages;
      s_ready_pages.count = 0;
      delivery_unlock();
      if (!edr_resource_preprocess_throttle_active())
        flush_command_result_outbox(command_first_script_attempt);
      /* Coalesce bursts without moving the periodic poll or waking unrelated
       * uploads, control ACKs, executor work or retries. */
      pages_at = command_monotonic_ms() + 100u;
      delivery_lock();
    } else {
      uint64_t due = s_ready_pages.count && pages_at < poll_at ? pages_at : poll_at;
      delivery_wait((uint32_t)(due - now));
    }
  }
  s_ready_pages.count = 0;
  delivery_unlock();
}

#ifdef _WIN32
static DWORD WINAPI command_delivery_thread_main(LPVOID unused) {
  (void)unused;
  command_delivery_loop();
  InterlockedExchange(&s_delivery_thread_exited, 1);
  return 0;
}

static void command_delivery_thread_start(void) {
  AcquireSRWLockExclusive(&s_delivery_thread_mu);
  if (s_delivery_thread_state != COMMAND_DELIVERY_STOPPED) {
    ReleaseSRWLockExclusive(&s_delivery_thread_mu);
    return;
  }
  InterlockedExchange(&s_delivery_thread_stop, 0);
  InterlockedExchange(&s_delivery_thread_exited, 0);
  HANDLE thread = CreateThread(NULL, 0u, command_delivery_thread_main, NULL, 0u, NULL);
  if (thread) {
    s_delivery_thread = thread;
    s_delivery_thread_state = COMMAND_DELIVERY_RUNNING;
  }
  ReleaseSRWLockExclusive(&s_delivery_thread_mu);
}
#else
static void *command_delivery_thread_main(void *unused) {
  (void)unused;
  command_delivery_loop();
  pthread_mutex_lock(&s_delivery_thread_mu);
  s_delivery_thread_exited = 1;
  pthread_mutex_unlock(&s_delivery_thread_mu);
  return NULL;
}

static void command_delivery_thread_start(void) {
  pthread_mutex_lock(&s_delivery_thread_mu);
  if (s_delivery_thread_state != COMMAND_DELIVERY_STOPPED) {
    pthread_mutex_unlock(&s_delivery_thread_mu);
    return;
  }
  s_delivery_thread_stop = 0;
  s_delivery_thread_exited = 0;
#ifndef __APPLE__
  delivery_init_wait();
#endif
  if (pthread_create(&s_delivery_thread, NULL, command_delivery_thread_main, NULL) == 0) {
    s_delivery_thread_state = COMMAND_DELIVERY_RUNNING;
  }
  pthread_mutex_unlock(&s_delivery_thread_mu);
}
#endif

void edr_command_poll_reliable_delivery(void) {
  command_delivery_thread_start();
}

int edr_command_delivery_shutdown_timeout(uint32_t timeout_ms) {
  edr_ingest_http_cancel_inflight();
#ifdef _WIN32
  AcquireSRWLockExclusive(&s_delivery_thread_mu);
  if (s_delivery_thread_state == COMMAND_DELIVERY_STOPPED) {
    ReleaseSRWLockExclusive(&s_delivery_thread_mu);
    return 1;
  }
  if (s_delivery_thread_state == COMMAND_DELIVERY_RUNNING) {
    s_delivery_thread_state = COMMAND_DELIVERY_STOPPING;
  }
  InterlockedExchange(&s_delivery_thread_stop, 1);
  delivery_signal();
  HANDLE thread = s_delivery_thread;
  ReleaseSRWLockExclusive(&s_delivery_thread_mu);
  DWORD wait_rc = thread ? WaitForSingleObject(thread, (DWORD)timeout_ms) : WAIT_OBJECT_0;
  AcquireSRWLockExclusive(&s_delivery_thread_mu);
  if (wait_rc == WAIT_OBJECT_0) {
    if (thread) CloseHandle(thread);
    s_delivery_thread = NULL;
    s_delivery_thread_state = COMMAND_DELIVERY_STOPPED;
  }
  ReleaseSRWLockExclusive(&s_delivery_thread_mu);
  if (wait_rc != WAIT_OBJECT_0) {
    audit_both("command_delivery", "delivery thread did not stop after transport cancellation");
    return 0;
  }
  return 1;
#else
  pthread_mutex_lock(&s_delivery_thread_mu);
  if (s_delivery_thread_state == COMMAND_DELIVERY_STOPPED) {
    pthread_mutex_unlock(&s_delivery_thread_mu);
    return 1;
  }
  if (s_delivery_thread_state == COMMAND_DELIVERY_RUNNING) {
    s_delivery_thread_state = COMMAND_DELIVERY_STOPPING;
  }
  s_delivery_thread_stop = 1;
  delivery_signal();
  pthread_t thread = s_delivery_thread;
  pthread_mutex_unlock(&s_delivery_thread_mu);

  uint32_t waited_ms = 0u;
  for (;;) {
    pthread_mutex_lock(&s_delivery_thread_mu);
    int exited = s_delivery_thread_exited;
    pthread_mutex_unlock(&s_delivery_thread_mu);
    if (exited) break;
    if (waited_ms >= timeout_ms) {
      audit_both("command_delivery", "delivery thread did not stop after transport cancellation");
      return 0;
    }
    uint32_t step_ms = timeout_ms - waited_ms;
    if (step_ms > 10u) step_ms = 10u;
    usleep((useconds_t)step_ms * 1000u);
    waited_ms += step_ms;
  }
  int join_rc = pthread_join(thread, NULL);
  pthread_mutex_lock(&s_delivery_thread_mu);
  s_delivery_thread_state = join_rc == 0 ? COMMAND_DELIVERY_STOPPED : COMMAND_DELIVERY_RUNNING;
  pthread_mutex_unlock(&s_delivery_thread_mu);
  if (join_rc != 0) {
    audit_both("command_delivery", "delivery thread join failed after transport cancellation");
    return 0;
  }
  return 1;
#endif
}

void edr_command_delivery_shutdown(void) {
  (void)edr_command_delivery_shutdown_timeout(10000u);
}

void edr_command_get_delivery_health(EdrCommandDeliveryHealth *out_health) {
  if (!out_health) {
    return;
  }
  delivery_health_lock();
  *out_health = s_delivery_health;
  out_health->upload_fail_streak = s_upload_outbox_fail_streak;
  out_health->upload_next_retry_unix_ms = s_upload_outbox_next_retry_ms;
  delivery_health_unlock();
  EdrCommandStateQuarantineStats quarantine;
  memset(&quarantine, 0, sizeof(quarantine));
  edr_command_state_get_quarantine_stats(&quarantine);
  out_health->inbox_quarantined = quarantine.inbox_record_count;
  out_health->ack_quarantined = quarantine.ack_record_count;
  out_health->quarantine_move_failed = quarantine.move_failure_count;
  out_health->last_quarantine_unix_ms = quarantine.last_quarantine_unix_ms;
  snprintf(out_health->last_quarantine_kind, sizeof(out_health->last_quarantine_kind), "%s",
           quarantine.last_record_kind);
  snprintf(out_health->last_quarantine_reason, sizeof(out_health->last_quarantine_reason), "%s",
           quarantine.last_reason);
}

static int command_receive_envelope_impl(const char *command_id, const char *command_type,
                                         const uint8_t *payload, size_t payload_len,
                                         const EdrSoarCommandMeta *soar_meta,
                                         int internal_trusted) {
  EdrSoarCommandMeta empty;
  memset(&empty, 0, sizeof(empty));
  EdrSoarCommandMeta normalized_meta = soar_meta ? *soar_meta : empty;
  memset(&normalized_meta.result_authorization, 0, sizeof(normalized_meta.result_authorization));
  const EdrSoarCommandMeta *sm = &normalized_meta;
  const char *t = command_type ? command_type : "";
  const char *id = command_id ? command_id : "";
  command_set_active_type_owned(t);

  /* Unverified input has no authority over command IDs or replay state.
   * Keep the rejection audit, without creating a trusted terminal record. */
  char sig_reason[160];
  sig_reason[0] = 0;
  CommandSignaturePolicy signature_policy;
  if (!command_signature_policy_for(id, t, sm, internal_trusted, &signature_policy,
                                    sig_reason, sizeof(sig_reason))) {
    s_rejected++;
    audit_both(id, sig_reason[0] ? sig_reason : "command signature policy rejected");
    return 0;
  }
  if (!edr_command_signature_verify(id, t, payload, payload_len, sm, &signature_policy,
                                sig_reason, sizeof(sig_reason))) {
    s_rejected++;
    audit_both(id, sig_reason[0] ? sig_reason : "command signature rejected");
    return 0;
  }

  if (!strcmp(t, "alert_file_metadata_v1") &&
      (!signature_policy.required || internal_trusted)) {
    audit_both(id, "file metadata requires signed remote authorization");
    return 0;
  }

  if (!strcmp(t, "collect_case_original_v1") &&
      (!signature_policy.required || internal_trusted || sm->issued_at_unix_ms <= 0 ||
       !sm->deadline_ms || sm->deadline_ms > 120000u ||
       sm->issued_at_unix_ms > INT64_MAX - sm->deadline_ms)) {
    audit_both(id, "case original requires signed remote authorization and original deadline");
    return 0;
  }

  int existing_final=edr_command_state_has_final(id,sm);
  if(existing_final) {
    audit_both(id,existing_final>0 ? "duplicate command suppressed before admission; original durable result retained" : "command duplicate check unavailable; receipt deferred");
    if(existing_final>0)command_result_outbox_allow_flush();
    return existing_final>0 ? 0 : -1;
  }

  if (normalized_meta.issued_at_unix_ms <= 0) {
    normalized_meta.issued_at_unix_ms = command_now_ms();
  }
  if (normalized_meta.deadline_ms == 0u) {
    normalized_meta.deadline_ms = edr_command_registry_default_timeout_s(t) * 1000u;
  }
  sm = &normalized_meta;

  /* Remote requests require signature admission. Internal ransomware actions
   * receive only the same bounded, durable typed receipt; other automation and
   * unsigned compatibility commands cannot authorize extra egress. */
  const EdrConfig *cfg = edr_command_get_config();
  const EdrCommandDescriptor *result_owner = edr_command_registry_lookup(t);
  if (!internal_trusted && signature_policy.required && cfg && result_owner &&
      cfg->agent.tenant_id[0] && cfg->agent.endpoint_id[0]) {
    EdrCommandResultAuthorization *a = &normalized_meta.result_authorization;
    if (!command_copy_bounded_cstr_exact(a->command_id, sizeof(a->command_id), id, 128u) ||
        !command_copy_bounded_cstr_exact(a->command_type, sizeof(a->command_type),
                                        !strcmp(t,"REFRESH_ATTACK_SURFACE") ? t : result_owner->canonical_type, 64u)) return -1;
    memcpy(a->tenant_id, cfg->agent.tenant_id, sizeof(a->tenant_id));
    memcpy(a->endpoint_id, cfg->agent.endpoint_id, sizeof(a->endpoint_id));
    if (!strcmp(t,"REFRESH_ATTACK_SURFACE") &&
        (normalized_meta.deadline_ms>300000u || normalized_meta.issued_at_unix_ms>INT64_MAX-86400000LL)) {
      audit_both(id,"attack surface execution deadline exceeds supported bound");
      return 0;
    }
    a->expires_unix_ms = normalized_meta.issued_at_unix_ms + 86400000LL;
    if (edr_command_result_bind_contract(a, payload, payload_len,
                                         normalized_meta.issued_at_unix_ms) != 0) {
      audit_both(id, "command result purpose exceeds supported content bounds; execution rejected");
      soar_emit(id, sm, EdrCmdExecRejected, 19, "result purpose contract rejected");
      return 0;
    }
  } else if (internal_trusted && !strncmp(id,"auto-ransom-",12u)) {
    if (!cfg || !edr_ransom_auto_response_enabled() ||
        edr_command_result_bind_local_ransom(&normalized_meta,id,t,payload,payload_len,
                                            cfg->agent.tenant_id,cfg->agent.endpoint_id) != 0) {
      audit_both(id,"local ransomware result purpose rejected before execution");
      return -1;
    }
  }

  char deadline_reason[180];
  deadline_reason[0] = '\0';
  if (command_deadline_expired(sm, deadline_reason, sizeof(deadline_reason))) {
    s_rejected++;
    audit_both(id, deadline_reason);
    soar_emit_ex(id, sm, EdrCmdExecFailed, 16, deadline_reason, "timeout", NULL);
    return 0;
  }

  char contract_reason[192];
  contract_reason[0] = '\0';
  if (!edr_command_contract_validate(t, payload, payload_len,
                                     contract_reason, sizeof(contract_reason))) {
    const EdrCommandDescriptor *descriptor = edr_command_registry_lookup(t);
    s_rejected++;
    audit_both(id, contract_reason[0] ? contract_reason : "command payload contract rejected");
    const char *detail = contract_reason[0] ? contract_reason : "command payload contract rejected";
    /* Closed diagnostics preserve the actionable cause without granting the
     * rejected payload authority to export arbitrary field names or values. */
    if (descriptor && !strcmp(t, "agent_update")) {
      detail = !strcmp(contract_reason, "invalid length for payload field: publisher_subject")
          ? "{\"schema\":\"edr.command.status.v1\",\"status\":2,\"exit_code\":19,\"diagnostic\":\"agent_update_publisher_subject_length_invalid\"}"
          : "{\"schema\":\"edr.command.status.v1\",\"status\":2,\"exit_code\":19,\"diagnostic\":\"agent_update_payload_contract_rejected\"}";
    }
    soar_emit(id, sm, descriptor ? EdrCmdExecRejected : EdrCmdExecUnknownType,
              descriptor ? 19 : 1, detail);
    return 0;
  }

  if (!edr_command_executor_admit(t)) {
    audit_both(id, "command durable queue full; receipt deferred");
    return -1;
  }

  int inbox_store_rc = edr_command_state_store_inbox(id, t, payload, payload_len, sm);
  edr_command_executor_release_admission();
  if (inbox_store_rc != 0) {
    s_exec_fail++;
    audit_both(id, "command inbox persist failed; command not acked");
    return -1;
  }

  int retry_count = 0;
  EdrCommandStateRecord dup;
  int dup_rc = edr_command_state_begin(id, t, sm, &retry_count, &dup);
  (void)retry_count;
  if (dup_rc == EDR_COMMAND_STATE_BEGIN_DUP_FINAL) {
    /* Duplicate delivery neither changes result identity nor grants authority.
     * Existing retry/backoff/ACK/hold state remains authoritative. */
    audit_both(id, "duplicate command suppressed; original durable result retained");
    command_result_outbox_allow_flush();
    return 0;
  }
  if (dup_rc == EDR_COMMAND_STATE_BEGIN_DUP_RUNNING) {
    char detail[320];
    snprintf(detail, sizeof(detail), "duplicate command already running; command_id=%s type=%s retry=%d",
             dup.command_id[0] ? dup.command_id : id, dup.command_type[0] ? dup.command_type : t,
             retry_count);
    audit_both(id, detail);
    return 0;
  }
  if (dup_rc != EDR_COMMAND_STATE_BEGIN_READY) {
    s_exec_fail++;
    audit_both(id, "command queued-state persist failed; command not acked");
    return -1;
  }
  return 1;
}

int edr_command_receive_envelope(const char *command_id, const char *command_type,
                                 const uint8_t *payload, size_t payload_len,
                                 const EdrSoarCommandMeta *soar_meta) {
  return command_receive_envelope_impl(command_id, command_type, payload, payload_len,
                                       soar_meta, 0);
}

void edr_command_execute_received_envelope(const char *command_id, const char *command_type,
                                           const uint8_t *payload, size_t payload_len,
                                           const EdrSoarCommandMeta *soar_meta) {
  EdrSoarCommandMeta empty;
  memset(&empty, 0, sizeof(empty));
  const EdrSoarCommandMeta *sm = soar_meta ? soar_meta : &empty;
  const EdrCommandDescriptor *descriptor = edr_command_registry_lookup(command_type);
  const char *t = descriptor ? descriptor->canonical_type : "";
  const char *id = command_id ? command_id : "";
  command_set_active_type_owned(t);

  if (!descriptor) {
    fprintf(stderr, "[command] unknown type id=%s type=%s\n", id,
            command_type ? command_type : "");
    s_unknown++;
    soar_emit(id, sm, EdrCmdExecUnknownType, 1, "unknown command_type");
    return;
  }

  switch (descriptor->kind) {
    case EDR_COMMAND_KIND_NOOP:
      fprintf(stderr, "[command] ok id=%s type=%s\n", id, t);
      s_handled++;
      soar_emit(id, sm, EdrCmdExecOk, 0, t);
      return;
    case EDR_COMMAND_KIND_ECHO:
      fprintf(stderr, "[command] echo id=%s len=%zu\n", id, payload_len);
      if (payload && payload_len > 0u && payload_len < 4096u) {
        fwrite(payload, 1, payload_len, stderr);
        fputc('\n', stderr);
      }
      s_handled++;
      soar_emit(id, sm, EdrCmdExecOk, 0, "echo");
      return;
    case EDR_COMMAND_KIND_TELEMETRY_PROFILE_UPDATE:
      do_telemetry_profile_update(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_ISOLATE_HOST:
      if (strncmp(id, "auto-ransom-", 12u) == 0 &&
          strcmp(sm->initiated_by, "agent_auto") == 0 && !edr_ransom_auto_response_enabled()) {
        s_rejected++;
        soar_emit(id, sm, EdrCmdExecRejected, 1, "ransomware isolation policy disabled before execution");
        return;
      }
      do_isolate(id, sm);
      return;
    case EDR_COMMAND_KIND_RESTORE_HOST:
      do_restore_host(id, sm);
      return;
    case EDR_COMMAND_KIND_ISOLATE_STATUS:
      /* Automated containment probes accept current state only. Restrict the
       * extra read-only checkpoint check to signed workbench requests. */
      if (!strcmp(command_type, "containment_observation_v2")) {
        do_isolate_status(id, sm, !strncmp(id, "cmd_wbr_", 8)
          ? IsolationStatusLinuxWorkbench : IsolationStatusLinuxObservation);
      } else {
        do_isolate_status(id, sm, IsolationStatusLegacyQuery);
      }
      return;
    case EDR_COMMAND_KIND_KILL_PROCESS: {
      EdrCommandExecutionStatus status = edr_command_kill_process(id, payload, payload_len, sm);
      if (status == EdrCmdExecOk) s_exec_ok++;
      else if (status == EdrCmdExecRejected) s_rejected++;
      else s_exec_fail++;
      return;
    }
    case EDR_COMMAND_KIND_KILL_PROCESS_TREE: {
      EdrCommandExecutionStatus status = edr_command_kill_process_tree(id, payload, payload_len, sm);
      if (status == EdrCmdExecOk) s_exec_ok++;
      else if (status == EdrCmdExecRejected) s_rejected++;
      else s_exec_fail++;
      return;
    }
    case EDR_COMMAND_KIND_BLOCK_HASH: {
      EdrCommandExecutionStatus status = edr_command_block_hash(id, payload, payload_len, sm);
      if (status == EdrCmdExecOk) s_exec_ok++;
      else if (status == EdrCmdExecRejected) s_rejected++;
      else s_exec_fail++;
      return;
    }
    case EDR_COMMAND_KIND_UNBLOCK_HASH: {
      EdrCommandExecutionStatus status = edr_command_unblock_hash(id, payload, payload_len, sm);
      if (status == EdrCmdExecOk) s_exec_ok++;
      else if (status == EdrCmdExecRejected) s_rejected++;
      else s_exec_fail++;
      return;
    }
    case EDR_COMMAND_KIND_PROCESS_INSPECT: {
      uint32_t pid = 0u;
      uint64_t creation = 0u;
      cJSON *root = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
      const cJSON *pv = cJSON_GetObjectItemCaseSensitive(root, "pid");
      const cJSON *cv = cJSON_GetObjectItemCaseSensitive(root, "process_creation_filetime_100ns");
      if (cJSON_IsNumber(pv) && pv->valuedouble > 0) pid = (uint32_t)pv->valuedouble;
      if (cJSON_IsString(cv) && cv->valuestring[0]) creation = strtoull(cv->valuestring, NULL, 10);
      cJSON_Delete(root);
      char inspect_json[16384];
      int irc = edr_process_inspect_json(pid, creation, inspect_json, sizeof(inspect_json));
      if (irc == 0) {
        s_handled++;
        s_exec_ok++;
        edr_command_emit_always_typed(id, "rtr_process_inspect", sm, EdrCmdExecOk, 0, inspect_json);
      } else {
        s_exec_fail++;
        edr_command_emit_always_typed(id, "rtr_process_inspect", sm, EdrCmdExecFailed, irc,
                                      inspect_json[0] ? inspect_json : "process_inspect_failed");
      }
      return;
    }
    case EDR_COMMAND_KIND_COLLECT_FORENSIC:
      edr_response_collect_forensic(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_FORENSIC:
      do_forensic(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_MEMORY_DUMP:
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        edr_command_audit_both(id, "reject memory_dump: operator-only(人工下发) gate");
        edr_command_emit_always(id, sm, EdrCmdExecRejected, 8,
                                "forensic requires operator-initiated dispatch");
        return;
      }
      edr_response_memory_dump(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_TARGETED_FORENSIC:
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        edr_command_audit_both(id, "reject targeted_forensic: operator-only(人工下发) gate");
        edr_command_emit_always(id, sm, EdrCmdExecRejected, 8,
                                "forensic requires operator-initiated dispatch");
        return;
      }
      edr_response_targeted_forensic(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_YARA_SCAN:
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        edr_command_audit_both(id, "reject yara_scan: operator-only(人工下发) gate");
        edr_command_emit_always(id, sm, EdrCmdExecRejected, 8,
                                "forensic requires operator-initiated dispatch");
        return;
      }
      edr_response_yara_scan(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_FORENSIC_CANCEL: {
      char target[96];
      target[0] = '\0';
      (void)parse_json_string_field(payload, payload_len, "target_cmd_id", target, sizeof(target));
      EdrCommandStateRecord target_state;
      memset(&target_state, 0, sizeof(target_state));
      int state_rc = target[0]
                         ? edr_command_state_request_cancel(target, &target_state)
                         : EDR_COMMAND_STATE_CANCEL_NOT_FOUND;
      int active_hit = target[0] ? edr_command_cancel_request(target) : 0;
      int forensic_hit = edr_response_forensic_async_cancel(target[0] ? target : NULL);

      if (state_rc == EDR_COMMAND_STATE_CANCEL_REQUESTED &&
          strcmp(target_state.response_status, "queued") == 0 && !active_hit && !forensic_hit) {
        EdrSoarCommandMeta target_meta;
        char target_type[sizeof(target_state.command_type)];
        memset(&target_meta, 0, sizeof(target_meta));
        if (!command_copy_bounded_cstr_exact(target_meta.idempotency_key,
                                             sizeof(target_meta.idempotency_key),
                                             target_state.idempotency_key,
                                             sizeof(target_state.idempotency_key)) ||
            !command_copy_bounded_cstr_exact(target_meta.soar_correlation_id,
                                             sizeof(target_meta.soar_correlation_id),
                                             target_state.soar_correlation_id,
                                             sizeof(target_state.soar_correlation_id)) ||
            !command_copy_bounded_cstr_exact(target_meta.playbook_run_id,
                                             sizeof(target_meta.playbook_run_id),
                                             target_state.playbook_run_id,
                                             sizeof(target_state.playbook_run_id)) ||
            !command_copy_bounded_cstr_exact(target_meta.playbook_step_id,
                                             sizeof(target_meta.playbook_step_id),
                                             target_state.playbook_step_id,
                                             sizeof(target_state.playbook_step_id)) ||
            !command_copy_bounded_cstr_exact(target_type, sizeof(target_type),
                                             target_state.command_type,
                                             sizeof(target_state.command_type))) {
          edr_cmd_inc_exec_fail();
          audit_both(id,
                     "forensic_cancel: target state metadata is unrepresentable; target result withheld");
          edr_command_emit_always(id, sm, EdrCmdExecFailed, 5,
                                  "target cancellation was recorded but target metadata is invalid");
          return;
        }
        edr_command_emit_always_typed_status(
            target, target_type, &target_meta, EdrCmdExecFailed, 130,
            "command cancelled before execution", "cancelled");
      }
      char detail[384];
      snprintf(detail, sizeof(detail),
               "cancel target=%s state=%d active=%d forensic=%d mode=%d",
               target[0] ? target : "current_forensic", state_rc, active_hit, forensic_hit,
               target_state.command_type[0]
                   ? (int)edr_command_registry_cancel_mode(target_state.command_type)
                   : (int)EDR_COMMAND_CANCEL_HARD);
      if (state_rc == EDR_COMMAND_STATE_CANCEL_ERROR) {
        edr_cmd_inc_exec_fail();
        edr_command_emit_always(id, sm, EdrCmdExecFailed, 5,
                                "cancel request could not be durably recorded");
      } else if (state_rc == EDR_COMMAND_STATE_CANCEL_REQUESTED || active_hit || forensic_hit) {
        edr_cmd_inc_handled();
        edr_cmd_inc_exec_ok();
        edr_command_emit_always(id, sm, EdrCmdExecOk, 0, detail);
      } else {
        edr_cmd_inc_exec_fail();
        edr_command_emit_always(id, sm, EdrCmdExecFailed, 4,
                                target[0] ? "cancel target not found or already final"
                                          : "no active forensic task to cancel");
      }
      return;
    }
    case EDR_COMMAND_KIND_DEEP_FORENSIC:
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        edr_command_audit_both(id, "reject deep_forensic: operator-only(人工下发) gate");
        edr_command_emit_always(id, sm, EdrCmdExecRejected, 8,
                                "forensic requires operator-initiated dispatch");
        return;
      }
      edr_response_deep_forensic(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_PUT_FILE:
      edr_response_put_file(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_RTQ_EXECUTE:
      edr_response_rtq_execute(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_ALERT_WINDOW_QUERY:
      do_private_window_query(id,payload,payload_len,sm,ALERT_WINDOW_COMMAND);
      return;
    case EDR_COMMAND_KIND_ORDINARY_HISTORY_QUERY:
      do_private_window_query(id,payload,payload_len,sm,EDR_ORDINARY_HISTORY_COMMAND);
      return;
    case EDR_COMMAND_KIND_RTQ_QUERY:
      do_rtq_query(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_PROCESS_TREE:
      do_rtr_process_tree(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_LIST_CONNECTIONS:
      do_rtr_list_connections(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_LIST_MODULES:
      do_list_modules(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_PROCESS_SNAPSHOT:
      do_host_process_tree(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_LIST_AUTORUNS:
      do_list_autoruns(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_VELO_QUERY:
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        edr_command_audit_both(id, "reject velo_query: operator-only(人工下发) gate");
        edr_command_emit_always(id, sm, EdrCmdExecRejected, 8,
                                "velo_query requires operator-initiated dispatch");
        return;
      }
      do_velo_query(id, payload, payload_len, sm);
      return;
#ifdef __linux__
    case EDR_COMMAND_KIND_ALERT_FILE_METADATA_V1:
      do_alert_file_metadata(id, payload, payload_len, sm);
      return;
#endif
    case EDR_COMMAND_KIND_FILE_STAT:
      do_file_stat(id, payload, payload_len, sm);
      return;
#ifdef _WIN32
    case EDR_COMMAND_KIND_CASE_ORIGINAL:
      do_case_original(id, payload, payload_len, sm);
      return;
#endif
    case EDR_COMMAND_KIND_GET_FILE:
      do_rtr_get_file(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_REMOVE_FILE:
      do_rtr_rm_file(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_EVENTLOG_VIEW:
      do_eventlog_view(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_REGISTRY_QUERY:
      do_registry_query(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_QUARANTINE_FILE:
      do_quarantine_file(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_RESTORE_FILE:
      do_unquarantine_file(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_PMFE_SCAN:
      do_pmfe_scan(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_SHELL_OPEN:
      do_shell_open(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_SHELL_INPUT:
      do_shell_input(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_SHELL_CLOSE:
      do_shell_close(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_RTR_SHELL:
      do_rtr_shell(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_AVE_STATUS:
      do_ave_status(id, sm);
      return;
    case EDR_COMMAND_KIND_AVE_FINGERPRINT:
      do_ave_fingerprint(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_AVE_INFER:
      do_ave_infer(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_SELF_PROTECT_STATUS:
      do_self_protect_status(id, sm);
      return;
    case EDR_COMMAND_KIND_PULL_LOCAL_BASELINE:
      do_pull_local_baseline(id, sm);
      return;
    case EDR_COMMAND_KIND_PULL_EVIDENCE_CACHE_PROFILE:
      do_pull_evidence_cache_profile(id, sm);
      return;
    case EDR_COMMAND_KIND_PULL_ALERT_BASELINE:
      do_pull_alert_baseline(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_UPDATE_SERVER_ADDRESS:
      do_update_server_address(id, payload, payload_len, sm);
      return;
    case EDR_COMMAND_KIND_RESULT_DELIVERY_RENEWAL: {
      int rc=edr_command_state_renew_delivery(id,payload,payload_len,sm);
      if(rc==0) {
        command_result_outbox_allow_flush();
        audit_both(id,"signed result delivery renewal durably applied; original execution retained");
        soar_emit_ex(id,sm,EdrCmdExecOk,0,"delivery_authorization_renewed","ok",NULL);
      } else {
        audit_both(id,rc==EDR_EGRESS_LOCAL_STATE_FAILURE ? "delivery renewal local persistence failed" : "delivery renewal rejected: scope, hash, deadline or replay mismatch");
        soar_emit_ex(id,sm,EdrCmdExecRejected,rc,"delivery_authorization_renewal_rejected","denied",NULL);
      }
      return;
    }
    case EDR_COMMAND_KIND_AGENT_UPDATE: {
      char detail[1024];
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        s_rejected++;
        soar_emit_ex(id, sm, EdrCmdExecRejected, 8,
                     "agent_update requires operator-initiated dispatch", "denied", NULL);
        return;
      }
      int update_rc = edr_agent_update_execute(id, payload, payload_len, detail, sizeof(detail));
      if (update_rc == EDR_AGENT_UPDATE_EXIT_LAUNCHED) {
        s_handled++;
        audit_both(id, detail);
        /* Deliberately nonterminal: the durable inbox is retained. The restarted
         * Agent consumes the updater journal and only then persists/emits the
         * succeeded, failed, or rolled-back terminal result. */
        return;
      }
      s_exec_fail++;
      soar_emit_ex(id, sm,
                   update_rc == EDR_AGENT_UPDATE_EXIT_UNSUPPORTED ? EdrCmdExecRejected : EdrCmdExecFailed,
                   update_rc, detail, update_rc == EDR_AGENT_UPDATE_EXIT_UNSUPPORTED ? "unsupported" : "failed", NULL);
      return;
    }
    case EDR_COMMAND_KIND_AGENT_RESTART_SERVICE:
    case EDR_COMMAND_KIND_AGENT_OFFBOARD:
    case EDR_COMMAND_KIND_AGENT_UNINSTALL: {
      char detail[1024];
      if (!edr_command_lifecycle_maintenance_enabled()) {
        s_rejected++;
        soar_emit_ex(id, sm, EdrCmdExecRejected, 1,
                     "endpoint lifecycle maintenance is disabled by endpoint policy",
                     "denied", NULL);
        return;
      }
      if (!forensic_operator_gate(sm, payload, payload_len)) {
        s_rejected++;
        soar_emit_ex(id, sm, EdrCmdExecRejected, 8,
                     "endpoint lifecycle command requires operator-initiated dispatch",
                     "denied", NULL);
        return;
      }
      int lifecycle_rc = edr_agent_lifecycle_execute(id, payload, payload_len,
                                                       detail, sizeof(detail));
      if (lifecycle_rc == EDR_AGENT_LIFECYCLE_EXIT_LAUNCHED) {
        s_handled++;
        audit_both(id, detail);
        return;
      }
      if (lifecycle_rc == EDR_AGENT_LIFECYCLE_EXIT_HANDOFF) {
        s_handled++;
        s_exec_ok++;
        audit_both(id, detail);
        soar_emit_ex(id, sm, EdrCmdExecOk, 0, detail, "ok", NULL);
        return;
      }
      s_exec_fail++;
      soar_emit_ex(id, sm,
                   lifecycle_rc == EDR_AGENT_LIFECYCLE_EXIT_UNSUPPORTED
                       ? EdrCmdExecRejected : EdrCmdExecFailed,
                   lifecycle_rc, detail,
                   lifecycle_rc == EDR_AGENT_LIFECYCLE_EXIT_UNSUPPORTED
                       ? "unsupported" : "failed",
                   NULL);
      return;
    }
    case EDR_COMMAND_KIND_LISTENER_SUMMARY_V1: {
      const EdrConfig *cfg = edr_command_get_config();
      const char *allowed = getenv("EDR_MANUAL_LISTENER_ENDPOINT_ID");
      cJSON *request = payload ? cJSON_ParseWithLength((const char *)payload, payload_len) : NULL;
      const cJSON *version = cJSON_GetObjectItemCaseSensitive(request, "schema_version");
      const cJSON *scope = cJSON_GetObjectItemCaseSensitive(request, "scope");
      int valid = cJSON_IsObject(request) && cJSON_GetArraySize(request) == 2 &&
          cJSON_IsNumber(version) && version->valuedouble == 1 && cJSON_IsString(scope) &&
          !strcmp(scope->valuestring, "listeners_minimal");
      cJSON_Delete(request);
      int authorized = 0;
#ifdef __linux__
      authorized = cfg && listener_summary_authorized(allowed,cfg->agent.endpoint_id);
#endif
      if (!authorized || !valid) {
        s_exec_fail++;
        audit_both(id,"GET_LISTENER_SUMMARY_V1: denied");
        edr_command_emit_always_typed(id,"get_listener_summary_v1",sm,EdrCmdExecRejected,1,"manual_listener_not_authorized");
        return;
      }
      char *summary = NULL;
#ifdef __linux__
      summary = listener_summary_collect();
#endif
      audit_both(id,summary ? "GET_LISTENER_SUMMARY_V1: collected" : "GET_LISTENER_SUMMARY_V1: failed");
      if (summary) { s_handled++; s_exec_ok++; }
      else s_exec_fail++;
      edr_command_emit_always_typed(id,"get_listener_summary_v1",sm,
          summary ? EdrCmdExecOk : EdrCmdExecFailed, summary ? 0 : 3,
          summary ? summary : "listener_summary_collection_failed");
      free(summary);
      return;
    }
    case EDR_COMMAND_KIND_ATTACK_SURFACE: {
      if(!command_type || strcmp(command_type,"REFRESH_ATTACK_SURFACE") || strcmp(sm->result_authorization.command_type,"REFRESH_ATTACK_SURFACE")) {
        edr_command_emit_always_typed(id,t,sm,EdrCmdExecRejected,19,"attack_surface_task_required");return;
      }
      char detail[384];
      int r = edr_attack_surface_execute(id, payload, payload_len,
                                         edr_command_get_config(), detail, sizeof(detail));
      if (r != 0) {
        s_exec_fail++;
        char diagnostic[448];
        snprintf(diagnostic, sizeof(diagnostic), "GET_ATTACK_SURFACE: failed rc=%d cause=%.384s", r, detail);
        audit_both(id, diagnostic);
        edr_command_emit_always_typed(id,"REFRESH_ATTACK_SURFACE",sm,EdrCmdExecFailed,r,"{\"schema\":\"edr.command.status.v1\"}");
      } else {
        s_handled++;
        s_exec_ok++;
        audit_both(id, "GET_ATTACK_SURFACE: ok");
        edr_command_emit_always_typed(id,"REFRESH_ATTACK_SURFACE",sm,EdrCmdExecOk,0,"{\"schema\":\"edr.command.status.v1\"}");
      }
      return;
    }
    case EDR_COMMAND_KIND_UNKNOWN:
    default:
      fprintf(stderr, "[command] registry dispatch missing id=%s type=%s\n", id, t);
      s_unknown++;
      soar_emit(id, sm, EdrCmdExecUnknownType, 1, "command registry dispatch missing");
      return;
  }
}

void edr_command_execute_persisted_envelope(const char *command_id, const char *command_type,
                                            const uint8_t *payload, size_t payload_len,
                                            const EdrSoarCommandMeta *soar_meta) {
  edr_command_execute_received_envelope(command_id, command_type, payload, payload_len, soar_meta);
}

void edr_command_on_envelope(const char *command_id, const char *command_type, const uint8_t *payload,
                             size_t payload_len, const EdrSoarCommandMeta *soar_meta) {
  int receive_rc = edr_command_receive_envelope(command_id, command_type, payload, payload_len, soar_meta);
  if (receive_rc <= 0) {
    return;
  }
  edr_command_executor_wake();
}

void edr_command_on_internal_envelope(const char *command_id, const char *command_type,
                                      const uint8_t *payload, size_t payload_len,
                                      const EdrSoarCommandMeta *soar_meta) {
  if (!command_id || strncmp(command_id, "auto-", 5u) != 0) {
    audit_both(command_id, "trusted internal command rejected: command_id must use auto- prefix");
    return;
  }
  if (command_type && !strcmp(command_type, "GET_ATTACK_SURFACE")) {
    audit_both(command_id, "periodic attack surface skipped; signed REFRESH_ATTACK_SURFACE required");
    return;
  }
  EdrSoarCommandMeta internal_meta;
  memset(&internal_meta, 0, sizeof(internal_meta));
  if (soar_meta) {
    internal_meta = *soar_meta;
  }
  snprintf(internal_meta.initiated_by, sizeof(internal_meta.initiated_by), "%s", "agent_auto");
  int receive_rc = command_receive_envelope_impl(command_id, command_type, payload, payload_len,
                                                  &internal_meta, 1);
  if (receive_rc > 0) {
    edr_command_executor_wake();
  }
}

unsigned long edr_command_handled_count(void) { return s_handled; }

unsigned long edr_command_unknown_count(void) { return s_unknown; }

unsigned long edr_command_rejected_count(void) { return s_rejected; }

unsigned long edr_command_exec_ok_count(void) { return s_exec_ok; }

unsigned long edr_command_exec_fail_count(void) { return s_exec_fail; }
