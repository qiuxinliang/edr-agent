/* Both producers use the root-owned eBPF FIFO. Only the file writer emits
 * these schemas. Hex-encoded strings make a complete record one pipe write. */
#include "cJSON.h"
#include "edr/utf8_text.h"

static uint64_t writer_boot_time_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_BOOTTIME, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * UINT64_C(1000000000) + (uint64_t)ts.tv_nsec;
}

static int writer_decimal(const cJSON *object, const char *name, uint64_t *out) {
  const char *s = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, name));
  if (!s || *s < '0' || *s > '9' || (*s == '0' && s[1])) return 0;
  char *end;
  errno = 0;
  uintmax_t number = strtoumax(s, &end, 10);
  if (errno || *end || number > UINT64_MAX) return 0;
  *out = (uint64_t)number;
  return 1;
}

static int writer_count(const cJSON *object, const char *name, uint64_t maximum, uint64_t *out) {
  const cJSON *item = cJSON_GetObjectItemCaseSensitive(object, name);
  if (!cJSON_IsNumber(item) || !(item->valuedouble >= 0 && item->valuedouble <= (double)maximum))
    return 0;
  *out = (uint64_t)item->valuedouble;
  return (double)*out == item->valuedouble;
}

static int writer_hex_nibble(char c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return 10 + c - 'a';
  return -1;
}

static int writer_hex_text(const cJSON *object, const char *key, char *out, size_t cap) {
  const char *hex = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, key));
  if (!hex) return 0;
  size_t n = strlen(hex);
  if (n < 4 || n % 2 || n / 2 > cap || strcmp(hex + n - 2, "00")) return 0;
  for (size_t i = 0; i < n - 2; i += 2) {
    int hi = writer_hex_nibble(hex[i]), lo = writer_hex_nibble(hex[i + 1]);
    if (hi < 0 || lo < 0) return 0;
    unsigned char byte = (unsigned char)(hi * 16 + lo);
    if (byte < 32 || byte == 127) return 0;
    out[i / 2] = (char)byte;
  }
  out[n / 2 - 1] = 0;
  return edr_utf8_text_valid(out, n / 2 - 1);
}

static int writer_event_slot(const cJSON *object, EdrEventSlot *slot) {
  uint64_t pid, tid, bytes, start, task_start, event, dev, inode;
  char path[256], name[64];
  const char *op = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "operation"));
  /* The exact count and all required keys also reject duplicates. */
  if (cJSON_GetArraySize(object) != 13 || !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(object, "complete")) ||
      !op || (strcmp(op, "write") && strcmp(op, "writev")) ||
      !writer_count(object, "pid", INT_MAX, &pid) || !pid ||
      !writer_count(object, "tid", INT_MAX, &tid) || !tid ||
      !writer_count(object, "bytes", INT_MAX, &bytes) || !bytes ||
      !writer_decimal(object, "start_ns", &start) || !start ||
      !writer_decimal(object, "task_start_ns", &task_start) || task_start < start ||
      (pid == tid && start != task_start) ||
      !writer_decimal(object, "event_boot_ns", &event) || event < task_start ||
      !writer_decimal(object, "dev", &dev) || !writer_decimal(object, "inode", &inode) || !inode ||
      !writer_hex_text(object, "path_hex", path, sizeof(path)) || path[0] != '/' ||
      path[strlen(path) - 1] == '/' || strstr(path, "//") || strstr(path, "/./") || strstr(path, "/../") ||
      !writer_hex_text(object, "exe_name_hex", name, sizeof(name)) || strchr(name, '/'))
    return 0;

  const char *leaf = strrchr(path, '/') + 1;
  if (!strcmp(leaf, ".") || !strcmp(leaf, "..") || !strcmp(name, ".") || !strcmp(name, ".."))
    return 0;
  uint64_t now = writer_boot_time_ns(), realtime = edr_realtime_ns();
  if (!s_boot_epoch_s || event > now || now - event > realtime) return 0;
  slot->type = EDR_EVENT_FILE_WRITE;
  slot->timestamp_ns = realtime - (now - event);
  if (s_boot_epoch_s > slot->timestamp_ns / UINT64_C(1000000000) ||
      start > slot->timestamp_ns - s_boot_epoch_s * UINT64_C(1000000000)) return 0;
  slot->linux_child_start_ns = start;
  slot->linux_boot_epoch_s = s_boot_epoch_s;
  int n = snprintf((char *)slot->data, sizeof(slot->data),
      "ETW1\nprov=ebpf\nsensor=ebpf\nsyscall_name=%s\nsyscall_result=%" PRIu64
      "\nsyscall_success=true\npid=%" PRIu64 "\nlinux_exe_basename=%s\nfile=%s\n"
      "linux_file_dev=%" PRIu64 "\nlinux_file_inode=%" PRIu64 "\nlinux_writer_tid=%" PRIu64
      "\nlinux_task_start_ns=%" PRIu64 "\nlinux_event_boot_ns=%" PRIu64 "\n",
      op, bytes, pid, name, path, dev, inode, tid, task_start, event);
  if (n <= 0 || (size_t)n >= sizeof(slot->data)) return 0;
  slot->size = (uint32_t)n;
  return 1;
}

static int writer_exited_event_slot(const cJSON *object, EdrEventSlot *slot) {
  uint64_t pid, tid, bytes, event, dev, inode;
  char path[256];
  const char *op = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "operation"));
  const char *id_state = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "identity_state"));
  if (cJSON_GetArraySize(object) != 11 ||
      !cJSON_IsTrue(cJSON_GetObjectItemCaseSensitive(object, "complete")) ||
      !op || (strcmp(op, "write") && strcmp(op, "writev")) ||
      !id_state || strcmp(id_state, "exited") != 0 ||
      !writer_count(object, "pid", INT_MAX, &pid) || !pid ||
      !writer_count(object, "tid", INT_MAX, &tid) || tid != pid ||
      !writer_count(object, "bytes", INT_MAX, &bytes) || !bytes ||
      !writer_decimal(object, "event_boot_ns", &event) || !event ||
      !writer_decimal(object, "dev", &dev) || !writer_decimal(object, "inode", &inode) || !inode ||
      !writer_hex_text(object, "path_hex", path, sizeof(path)) || path[0] != '/' ||
      path[strlen(path) - 1] == '/' || strstr(path, "//") || strstr(path, "/./") || strstr(path, "/../"))
    return 0;

  const char *leaf = strrchr(path, '/') + 1;
  if (!strcmp(leaf, ".") || !strcmp(leaf, "..")) return 0;
  uint64_t now = writer_boot_time_ns(), realtime = edr_realtime_ns();
  if (!s_boot_epoch_s || event > now || now - event > realtime) return 0;
  slot->type = EDR_EVENT_FILE_WRITE;
  slot->timestamp_ns = realtime - (now - event);
  slot->linux_child_start_ns = 0; /* Explicitly unverified: never bind PID-reuse kills. */
  slot->linux_boot_epoch_s = s_boot_epoch_s;
  int n = snprintf((char *)slot->data, sizeof(slot->data),
      "ETW1\nprov=ebpf\nsensor=fanotify\nsyscall_name=%s\nsyscall_result=%" PRIu64
      "\nsyscall_success=true\npid=%" PRIu64 "\nlinux_exe_basename=<exited>\n"
      "linux_writer_identity=exited\nfile=%s\nlinux_file_dev=%" PRIu64
      "\nlinux_file_inode=%" PRIu64 "\nlinux_writer_tid=%" PRIu64
      "\nlinux_event_boot_ns=%" PRIu64 "\n",
      op, bytes, pid, path, dev, inode, tid, event);
  if (n <= 0 || (size_t)n >= sizeof(slot->data)) return 0;
  slot->size = (uint32_t)n;
  return 1;
}

static pthread_mutex_t s_writer_lock = PTHREAD_MUTEX_INITIALIZER;
static EdrLinuxFileWriterStatus s_writer_status;
static uint64_t s_writer_status_ns;

static void writer_status_reset(const char *cause) {
  pthread_mutex_lock(&s_writer_lock);
  memset(&s_writer_status, 0, sizeof(s_writer_status));
  strcpy(s_writer_status.state, "degraded");
  s_writer_status.dropped_unknown = 1;
  snprintf(s_writer_status.cause, sizeof(s_writer_status.cause), "%s", cause);
  s_writer_status_ns = 0;
  pthread_mutex_unlock(&s_writer_lock);
}

static int writer_status_update(const cJSON *object) {
  const char *state = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "state"));
  const char *cause = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "cause"));
  EdrLinuxFileWriterStatus next = {0};
  uint64_t scopes;
  next.dropped_unknown = cJSON_IsNull(cJSON_GetObjectItemCaseSensitive(object, "dropped"));
  if (cJSON_GetArraySize(object) != 6 || !edr_linux_writer_state(state) ||
      !edr_linux_writer_probe_cause(cause) ||
      !writer_count(object, "events", UINT64_C(9007199254740991), &next.events) ||
      ((!strcmp(cause, "stats_unavailable") || !strcmp(cause, "scope_uncertain")) && !next.dropped_unknown) ||
      (next.dropped_unknown && !strcmp(state, "ready")) ||
      (!next.dropped_unknown && !writer_count(object, "dropped", UINT64_C(9007199254740991), &next.dropped)) ||
      !writer_count(object, "scope_count", 32, &scopes) ||
      ((!strcmp(state, "ready")) != (!strcmp(cause, "ok"))) ||
      (!strcmp(state, "ready") && !scopes)) return 0;
  snprintf(next.state, sizeof(next.state), "%s", state);
  snprintf(next.cause, sizeof(next.cause), "%s", cause);
  next.scope_count = (unsigned)scopes;
  pthread_mutex_lock(&s_writer_lock);
  s_writer_status = next;
  s_writer_status_ns = writer_boot_time_ns();
  pthread_mutex_unlock(&s_writer_lock);
  return 1;
}

static void writer_status_snapshot(EdrLinuxFileWriterStatus *out) {
  pthread_mutex_lock(&s_writer_lock);
  *out = s_writer_status;
  if ((!strcmp(out->state, "ready") || !strcmp(out->state, "degraded")) && s_writer_status_ns &&
      writer_boot_time_ns() - s_writer_status_ns >= UINT64_C(30000000000)) {
    strcpy(out->state, "degraded");
    strcpy(out->cause, "status_stale");
    out->dropped_unknown = 1;
  }
  pthread_mutex_unlock(&s_writer_lock);
}

/* cJSON stores numbers as doubles. Validate the producer's integer spelling
 * before conversion so rounded fractions cannot become a PID or byte count. */
static int writer_wire_tokens_valid(const char *line) {
  int quoted = 0;
  for (const char *p = line; *p; p++) {
    if (*p == '\\') return 0;
    if (*p == '"') quoted = !quoted;
    if (quoted) continue;
    if (*p == '-' || *p == '+') return 0;
    if (*p >= '0' && *p <= '9') {
      const char *first = p;
      while (p[1] >= '0' && p[1] <= '9') p++;
      if ((*first == '0' && first != p) || !strchr(",} \t\r\n", p[1])) return 0;
    }
  }
  return !quoted;
}

static void push_writer_message(const char *line, int trusted_fifo) {
  if (!trusted_fifo) return;
  /* No string in this protocol admits JSON escapes. Reject them before cJSON
   * can normalize an escaped NUL or a quoted alternate spelling of a key. */
  cJSON *object = writer_wire_tokens_valid(line) ? cJSON_ParseWithOpts(line, NULL, 1) : NULL;
  const char *schema = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(object, "schema"));
  EdrEventSlot slot = {0};
  if (schema && !strcmp(schema, "edr.linux.file_write.status.v1")) {
    if (!writer_status_update(object)) atomic_fetch_add(&s_dropped, 1u);
  } else if (schema &&
             ((!strcmp(schema, "edr.linux.file_write.v1") && writer_event_slot(object, &slot)) ||
              (!strcmp(schema, "edr.linux.file_write.exited.v1") && writer_exited_event_slot(object, &slot)))) {
    if (edr_event_bus_try_push(s_bus, &slot)) {
      pthread_mutex_lock(&s_health_lock);
      s_health.ebpf_session_events++;
      s_health.ebpf_loaded = 1;
      s_health.ebpf_last_error[0] = 0;
      pthread_mutex_unlock(&s_health_lock);
    } else {
      atomic_fetch_add(&s_dropped, 1u);
    }
  } else {
    atomic_fetch_add(&s_dropped, 1u);
  }
  cJSON_Delete(object);
}
