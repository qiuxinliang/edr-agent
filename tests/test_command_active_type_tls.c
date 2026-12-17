#include "edr/command_util.h"
#include "edr/forensic_result_contract.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#ifdef _WIN32
#include <windows.h>
static CRITICAL_SECTION s_mu;
static CONDITION_VARIABLE s_cv;
typedef HANDLE TestThread;
#else
#include <pthread.h>
#include <unistd.h>
static pthread_mutex_t s_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_cv = PTHREAD_COND_INITIALIZER;
typedef pthread_t TestThread;
#endif

typedef struct {
  const char *command_id;
  const char *command_type;
} WorkerArg;

static int s_ready;
static char s_type_a[64];
static char s_type_b[64];
static int s_direct_report_pending = -1;
static int s_internal_report_pending = -1;

static void lock_test(void) {
#ifdef _WIN32
  EnterCriticalSection(&s_mu);
#else
  pthread_mutex_lock(&s_mu);
#endif
}

static void unlock_test(void) {
#ifdef _WIN32
  LeaveCriticalSection(&s_mu);
#else
  pthread_mutex_unlock(&s_mu);
#endif
}

static void wait_for_both_workers(void) {
  lock_test();
  s_ready++;
  if (s_ready == 2) {
#ifdef _WIN32
    WakeAllConditionVariable(&s_cv);
#else
    pthread_cond_broadcast(&s_cv);
#endif
  } else {
    while (s_ready < 2) {
#ifdef _WIN32
      SleepConditionVariableCS(&s_cv, &s_mu, INFINITE);
#else
      pthread_cond_wait(&s_cv, &s_mu);
#endif
    }
  }
  unlock_test();
}

static void worker_run(const WorkerArg *arg) {
  edr_command_set_active_type(arg->command_type);
  wait_for_both_workers();
  edr_command_emit_always(arg->command_id, NULL, EdrCmdExecOk, 0, "ok");
}

#ifdef _WIN32
static DWORD WINAPI worker_main(void *opaque) {
  worker_run((const WorkerArg *)opaque);
  return 0;
}
#else
static void *worker_main(void *opaque) {
  worker_run((const WorkerArg *)opaque);
  return NULL;
}
#endif

int edr_command_cancel_requested(const char *command_id) {
  (void)command_id;
  return 0;
}

int edr_ingest_http_configured(void) { return 1; }

int edr_command_state_finish(const char *command_id, const char *command_type,
                             const EdrSoarCommandMeta *meta, const char *response_status,
                             int execution_status, int exit_code, const char *detail,
                             const char *artifacts, int report_pending) {
  (void)meta;
  (void)response_status;
  (void)execution_status;
  (void)exit_code;
  (void)detail;
  (void)artifacts;
  lock_test();
  if (strcmp(command_id, "cmd-a") == 0) {
    snprintf(s_type_a, sizeof(s_type_a), "%s", command_type ? command_type : "");
  } else if (strcmp(command_id, "cmd-b") == 0) {
    snprintf(s_type_b, sizeof(s_type_b), "%s", command_type ? command_type : "");
  } else if (strcmp(command_id, "cmd_put_direct") == 0) {
    s_direct_report_pending = report_pending;
  } else if (strcmp(command_id, "internal-maintenance") == 0) {
    s_internal_report_pending = report_pending;
  }
  unlock_test();
  return 0;
}

int edr_command_state_finish_once(const char *command_id, const char *command_type,
    const EdrSoarCommandMeta *meta, const char *response_status, int execution_status,
    int exit_code, const char *detail, const char *artifacts, int report_pending) {
  return edr_command_state_finish(command_id, command_type, meta, response_status,
                                  execution_status, exit_code, detail, artifacts, report_pending);
}

void edr_command_state_delete_inbox(const char *command_id) { (void)command_id; }

const char *edr_command_normalize_forensic_result(const char *command_type,
                                                  EdrCommandExecutionStatus status,
                                                  int exit_code, const char *detail,
                                                  char *out, size_t out_cap) {
  (void)command_type;
  (void)status;
  (void)exit_code;
  (void)out;
  (void)out_cap;
  return detail;
}

int edr_parse_json_string(const uint8_t *payload, size_t len, const char *key,
                          char *out, size_t out_size) {
  (void)payload;
  (void)len;
  (void)key;
  if (out && out_size > 0u) out[0] = '\0';
  return 0;
}

int edr_parse_json_int(const uint8_t *payload, size_t len, const char *key, int *out) {
  (void)payload;
  (void)len;
  (void)key;
  (void)out;
  return 0;
}

int main(void) {
  WorkerArg args[2] = {{"cmd-a", "shell_open"}, {"cmd-b", "get_attack_surface"}};
  TestThread threads[2];
#ifdef _WIN32
  InitializeCriticalSection(&s_mu);
  InitializeConditionVariable(&s_cv);
  threads[0] = CreateThread(NULL, 0, worker_main, &args[0], 0, NULL);
  threads[1] = CreateThread(NULL, 0, worker_main, &args[1], 0, NULL);
  if (!threads[0] || !threads[1]) return 1;
  WaitForMultipleObjects(2, threads, TRUE, INFINITE);
  CloseHandle(threads[0]);
  CloseHandle(threads[1]);
#else
  if (pthread_create(&threads[0], NULL, worker_main, &args[0]) != 0 ||
      pthread_create(&threads[1], NULL, worker_main, &args[1]) != 0) {
    return 1;
  }
  pthread_join(threads[0], NULL);
  pthread_join(threads[1], NULL);
#endif
  edr_command_set_active_type("rtr_put");
  edr_command_soar_emit("cmd_put_direct", NULL, EdrCmdExecOk, 0, "PUT_OK");
  edr_command_soar_emit("internal-maintenance", NULL, EdrCmdExecOk, 0, "ok");
  if (strcmp(s_type_a, "shell_open") != 0 ||
      strcmp(s_type_b, "get_attack_surface") != 0) {
    fprintf(stderr, "command type crossed worker threads: a=%s b=%s\n", s_type_a, s_type_b);
    return 1;
  }
  if (s_direct_report_pending != 1 || s_internal_report_pending != 0) {
    fprintf(stderr, "direct result reporting mismatch: direct=%d internal=%d\n",
            s_direct_report_pending, s_internal_report_pending);
    return 1;
  }
  if (edr_command_terminal_allows_cancel_override(1, 0, "ok") ||
      edr_command_terminal_allows_cancel_override(1, 1, "failed") ||
      !edr_command_terminal_allows_cancel_override(0, 0, "ok") ||
      edr_command_terminal_allows_cancel_override(0, 130, "failed") ||
      edr_command_terminal_allows_cancel_override(0, 1, "cancelled")) {
    fprintf(stderr, "authoritative terminal late-cancel policy mismatch\n");
    return 1;
  }
#ifdef _WIN32
  DeleteCriticalSection(&s_mu);
#endif
  /* Verify edr_command_audit_both rotates bounded backups without unbounded growth. */
  {
    char audit_path[256], b1[280], b2[280], b3[280];
    unsigned long pid_num =
#ifdef _WIN32
        (unsigned long)GetCurrentProcessId();
#else
        (unsigned long)getpid();
#endif
    snprintf(audit_path, sizeof(audit_path), "./cmd-audit-rotate-%lu.log", pid_num);
    snprintf(b1, sizeof(b1), "%s.1", audit_path);
    snprintf(b2, sizeof(b2), "%s.2", audit_path);
    snprintf(b3, sizeof(b3), "%s.3", audit_path);
    (void)remove(audit_path);
    (void)remove(b1);
    (void)remove(b2);
    (void)remove(b3);
#ifdef _WIN32
    _putenv_s("EDR_CMD_AUDIT_PATH", audit_path);
    _putenv_s("EDR_CMD_AUDIT_MAX_BYTES", "4096");
    _putenv_s("EDR_CMD_AUDIT_MAX_BACKUPS", "2");
#else
    setenv("EDR_CMD_AUDIT_PATH", audit_path, 1);
    setenv("EDR_CMD_AUDIT_MAX_BYTES", "4096", 1);
    setenv("EDR_CMD_AUDIT_MAX_BACKUPS", "2", 1);
#endif
    char payload[240];
    memset(payload, 'x', sizeof(payload) - 1u);
    payload[sizeof(payload) - 1u] = '\0';
    for (int i = 0; i < 60; ++i) {
      char id[32];
      snprintf(id, sizeof(id), "rot-%02d", i);
      edr_command_audit_both(id, payload);
    }
    struct stat st_active, st_b1, st_b2, st_b3;
    if (stat(audit_path, &st_active) != 0 || st_active.st_size >= 8192 ||
        stat(b1, &st_b1) != 0 || stat(b2, &st_b2) != 0 || stat(b3, &st_b3) == 0) {
      fprintf(stderr, "command_audit rotation contract failed\n");
      return 1;
    }
#ifdef _WIN32
    _putenv_s("EDR_CMD_AUDIT_PATH", "");
    _putenv_s("EDR_CMD_AUDIT_MAX_BYTES", "");
    _putenv_s("EDR_CMD_AUDIT_MAX_BACKUPS", "");
#else
    unsetenv("EDR_CMD_AUDIT_PATH");
    unsetenv("EDR_CMD_AUDIT_MAX_BYTES");
    unsetenv("EDR_CMD_AUDIT_MAX_BACKUPS");
#endif
    (void)remove(audit_path);
    (void)remove(b1);
    (void)remove(b2);
  }
  return 0;
}
