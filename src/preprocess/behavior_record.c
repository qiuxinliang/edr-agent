#include "edr/behavior_record.h"
#include "edr/utf8_text.h"
#include <stdlib.h>

#include <ctype.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <pthread.h>
#include <unistd.h>
#endif

/* The event bus has fixed-size slots. Keep originals only while their
 * authenticated collector observations are queued, never in previews,
 * snapshots, serialized records, or a PID-addressable history. */
typedef struct {
  uint32_t ticket, pid;
  uint64_t key, birth, first_ns, last_ns;
  size_t length;
  char *bytes;
} Ps4104Original;

#define PS4104_IN_FLIGHT 16u
static Ps4104Original originals[PS4104_IN_FLIGHT];
static uint32_t last_ticket;
#ifdef _WIN32
static SRWLOCK original_lock = SRWLOCK_INIT;
static void originals_lock(void) { AcquireSRWLockExclusive(&original_lock); }
static void originals_unlock(void) { ReleaseSRWLockExclusive(&original_lock); }
#else
static pthread_mutex_t original_lock = PTHREAD_MUTEX_INITIALIZER;
static void originals_lock(void) { pthread_mutex_lock(&original_lock); }
static void originals_unlock(void) { pthread_mutex_unlock(&original_lock); }
#endif

uint32_t edr_behavior_stage_ps4104(uint32_t pid, uint64_t key, uint64_t birth,
                                   uint64_t first_ns, uint64_t last_ns,
                                   const char *text, size_t len) {
  uint32_t ticket = 0;
  if (!pid || !key || !birth || !first_ns || first_ns > last_ns || last_ns > INT64_MAX ||
      !len || len > EDR_PS4104_ORIGINAL_MAX || !edr_utf8_text_valid(text, len)) return 0;
  originals_lock();
  /* A ticket is never reused, even after the corresponding slot is freed. */
  for (size_t i = 0; i < PS4104_IN_FLIGHT && last_ticket < UINT32_MAX; ++i) {
    Ps4104Original *p = &originals[i];
    if (p->ticket) continue;
    p->bytes = malloc(len + 1u);
    if (!p->bytes) break;
    memcpy(p->bytes, text, len);
    p->bytes[len] = '\0';
    p->length = len;
    p->pid = pid;
    p->key = key;
    p->birth = birth;
    p->first_ns = first_ns;
    p->last_ns = last_ns;
    p->ticket = ticket = ++last_ticket;
    break;
  }
  originals_unlock();
  return ticket;
}

char *edr_behavior_copy_ps4104(const EdrBehaviorRecord *r, uint64_t *first_ns, size_t *len) {
  char *copy = NULL;
  if (!first_ns || !len) return NULL;
  *first_ns = 0;
  *len = 0;
  if (!r || r->type != EDR_EVENT_SCRIPT_POWERSHELL || !r->ps4104_ticket ||
      strcmp(r->process_generation_source, "process_tree_cache_verified")) return NULL;
  originals_lock();
  for (size_t i = 0; i < PS4104_IN_FLIGHT; ++i) {
    const Ps4104Original *p = &originals[i];
    if (p->ticket != r->ps4104_ticket) continue;
    if (p->pid != r->pid || p->key != r->process_start_key ||
        p->birth != r->process_creation_filetime_100ns ||
        p->last_ns != (uint64_t)r->event_time_ns) break;
    copy = malloc(p->length + 1u);
    if (copy) {
      memcpy(copy, p->bytes, p->length + 1u);
      *first_ns = p->first_ns;
      *len = p->length;
    }
    break;
  }
  originals_unlock();
  return copy;
}

void edr_behavior_release_ps4104(uint32_t ticket) {
  if (!ticket) return;
  originals_lock();
  for (size_t i = 0; i < PS4104_IN_FLIGHT; ++i) {
    Ps4104Original *p = &originals[i];
    if (p->ticket != ticket) continue;
    volatile char *bytes = p->bytes;
    for (size_t j = 0; j < p->length; ++j) bytes[j] = 0;
    free(p->bytes);
    memset(p, 0, sizeof(*p));
    break;
  }
  originals_unlock();
}

void edr_behavior_record_init(EdrBehaviorRecord *r) {
  if (!r) {
    return;
  }
  memset(r, 0, sizeof(*r));
  snprintf(r->tenant_id, sizeof(r->tenant_id), "tenant_default");
  snprintf(r->endpoint_id, sizeof(r->endpoint_id), "ep-local");
}

int edr_linux_syscall_reportable(EdrEventType type, const char *name,
                                 int64_t result, uint32_t actor, uint32_t target) {
  if (!actor || !name) return 0;
  if (type == EDR_EVENT_DRIVER_LOAD)
    return (result == 0 && (!strcmp(name, "init_module") || !strcmp(name, "finit_module"))) ||
           (!strcmp(name, "bpf") && result >= 0 && result <= INT32_MAX);
  if (type != EDR_EVENT_PROCESS_INJECT) return 0;
  if (!strcmp(name, "memfd_create") || !strcmp(name, "io_uring_setup"))
    return result >= 0 && result <= INT32_MAX;
  return result > 0 && target && target != actor &&
         (!strcmp(name, "process_vm_readv") || !strcmp(name, "process_vm_writev"));
}

int edr_behavior_linux_syscall_reportable(const EdrBehaviorRecord *r) {
  return r && (!strcmp(r->syscall_sensor, "auditd") || !strcmp(r->syscall_sensor, "ebpf")) &&
         r->syscall_success_known && r->syscall_success && r->syscall_result_known &&
         edr_linux_syscall_reportable(r->type, r->syscall_name, r->syscall_result, r->pid, r->syscall_target_pid);
}

int edr_behavior_is_injection_evidence(const EdrBehaviorRecord *r) {
  if (!r || (r->type != EDR_EVENT_PROCESS_INJECT && r->type != EDR_EVENT_THREAD_CREATE_REMOTE))
    return 0;
  if (strcmp(r->syscall_sensor, "auditd") != 0 && strcmp(r->syscall_sensor, "ebpf") != 0)
    return 1;
  if (!r->syscall_success_known || !r->syscall_success || !r->syscall_result_known)
    return 0;
  if (strcmp(r->syscall_name, "process_vm_writev") == 0) return r->syscall_result > 0;
  /* The ptrace request is not captured: successful ATTACH/GETREGS is not
   * evidence of a memory write. Retain the event without upgrading it. */
  return 0;
}

int edr_behavior_source_field_truncated(const EdrBehaviorRecord *r, const char *field) {
  const char *cursor;
  size_t len;
  if (!r || !field || !field[0]) return 0;
  len = strlen(field);
  cursor = r->source_truncated_fields;
  while (*cursor) {
    const char *end = strchr(cursor, ',');
    size_t item_len = end ? (size_t)(end - cursor) : strlen(cursor);
    if ((item_len == len && memcmp(cursor, field, len) == 0) ||
        (item_len == sizeof("source.list_overflow") - 1u &&
         memcmp(cursor, "source.list_overflow", item_len) == 0)) return 1;
    if (!end) break;
    cursor = end + 1u;
  }
  return 0;
}

int edr_behavior_p0_source_quality_hard_reject(const EdrBehaviorRecord *r) {
  if (!r) return 1;
  return (strcmp(r->source_completeness, "TRUNCATED") == 0 &&
          !r->source_truncated_fields[0]) ||
         (strcmp(r->source_completeness, "NOT_EVALUABLE") == 0 &&
          r->source_truncated_fields[0]) ||
         edr_behavior_source_field_truncated(r, "source.list_overflow") ||
         edr_behavior_source_field_truncated(r, "source.source_completeness");
}

void edr_behavior_mark_source_truncated(EdrBehaviorRecord *r, const char *field) {
  size_t used, len;
  if (!r || !field || !field[0]) return;
  if (!edr_behavior_source_field_truncated(r, field)) {
    used = strlen(r->source_truncated_fields);
    len = strlen(field);
    if (used + (used ? 1u : 0u) + len < sizeof(r->source_truncated_fields)) {
      if (used) r->source_truncated_fields[used++] = ',';
      memcpy(r->source_truncated_fields + used, field, len + 1u);
    } else {
      snprintf(r->source_truncated_fields, sizeof(r->source_truncated_fields), "%s",
               "source.list_overflow");
    }
  }
  if (strcmp(r->source_completeness, "NOT_EVALUABLE") != 0)
    snprintf(r->source_completeness, sizeof(r->source_completeness), "%s", "TRUNCATED");
}

void edr_behavior_resolve_source_truncated(EdrBehaviorRecord *r, const char *field) {
  if (!r || !field || !field[0]) return;
  if (edr_remove_omission(r->source_truncated_fields, field) &&
      !r->source_truncated_fields[0] && !strcmp(r->source_completeness, "TRUNCATED"))
    snprintf(r->source_completeness, sizeof(r->source_completeness), "%s", "COALESCED");
}

void edr_behavior_record_enrich_system_context(EdrBehaviorRecord *r) {
  if (!r) {
    return;
  }
  if (!r->hostname[0]) {
#ifdef _WIN32
    DWORD n = sizeof(r->hostname);
    if (!GetComputerNameA(r->hostname, &n)) {
      r->hostname[0] = '\0';
    }
#else
    if (gethostname(r->hostname, sizeof(r->hostname)) != 0) {
      r->hostname[0] = '\0';
    }
#endif
  }
  /* USERDOMAIN belongs to the Agent service, not necessarily the observed process.
   * Leave an unknown process domain empty instead of manufacturing attribution. */
}

int edr_process_create_is_lifecycle_authoritative(const EdrBehaviorRecord *r) {
  return r && r->type == EDR_EVENT_PROCESS_CREATE && !r->is_security_4688;
}

int edr_behavior_has_process_actor(const EdrBehaviorRecord *r) {
  return r && !r->is_security_4688 &&
      (r->type == EDR_EVENT_PROCESS_CREATE || r->type == EDR_EVENT_FILE_READ ||
       r->kernel_file_activity || r->type == EDR_EVENT_NET_CONNECT ||
       r->type == EDR_EVENT_NET_LISTEN);
}

int edr_path_is_os_system_dll(const char *path) {
  if (!path || !path[0]) return 0;

  /* Reject any ".." traversal component across the entire path before prefix checks. */
  for (const char *q = path; *q;) {
    const char *seg = q;
    while (*q && *q != '\\' && *q != '/') ++q;
    if ((size_t)(q - seg) == 2u && seg[0] == '.' && seg[1] == '.') {
      return 0;
    }
    if (*q) ++q;
  }

  char norm[512];
  size_t n = 0u;
  while (path[n] && n + 1u < sizeof(norm)) {
    unsigned char c = (unsigned char)path[n];
    norm[n] = (c == '/') ? '\\' : (char)tolower(c);
    ++n;
  }
  norm[n] = '\0';

  const char *p = norm;
  if (strncmp(p, "\\??\\", 4) == 0 || strncmp(p, "\\\\?\\", 4) == 0) {
    p += 4;
  }

  const char *after_vol = NULL;
  if (p[0] >= 'a' && p[0] <= 'z' && p[1] == ':' && p[2] == '\\') {
    after_vol = p + 2;
  } else if (strncmp(p, "\\device\\harddiskvolume", 22) == 0) {
    const char *d = p + 22;
    if (!isdigit((unsigned char)*d)) return 0;
    while (isdigit((unsigned char)*d)) ++d;
    if (*d != '\\') return 0;
    after_vol = d;
  } else {
    return 0;
  }

  return strncmp(after_vol, "\\windows\\system32\\", 18) == 0 ||
         strncmp(after_vol, "\\windows\\syswow64\\", 18) == 0 ||
         strncmp(after_vol, "\\windows\\winsxs\\", 16) == 0;
}

void edr_behavior_format_time_ns(int64_t ns, char *out, size_t cap) {
  struct tm tmv;
  char date[24];
  time_t sec;
  int written;
  if (!out || !cap) return;
  out[0] = '\0';
  if (ns <= 0) return;
  sec = (time_t)(ns / INT64_C(1000000000));
#ifdef _WIN32
  if (gmtime_s(&tmv, &sec) != 0) return;
#else
  if (!gmtime_r(&sec, &tmv)) return;
#endif
  if (!strftime(date, sizeof(date), "%Y-%m-%dT%H:%M:%S", &tmv)) return;
  written = snprintf(out, cap, "%s.%09luZ", date,
                     (unsigned long)(ns % INT64_C(1000000000)));
  if (written < 0 || (size_t)written >= cap) out[0] = '\0';
}
