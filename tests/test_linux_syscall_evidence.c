/* Exercise the actual audit/eBPF text boundary without starting collectors or
 * attaching probes. Link-time section GC removes unrelated lifecycle I/O. */
#include "../src/collector/linux_audit_process.h"
#include <assert.h>
#include <string.h>

static int file_actor_fixture;
static unsigned file_actor_lookups;

static int audit_live_context_for_test(uint32_t pid, uint32_t parent_pid, const char *exe,
                                      uint64_t timestamp, uint64_t boot,
                                      uint64_t *child_start, uint64_t *parent_start,
                                      char *parent_image, size_t parent_cap, uint32_t *parent_uid) {
  if (!file_actor_fixture)
    return edr_linux_audit_live_context(pid, parent_pid, exe, timestamp, boot,
                                      child_start, parent_start, parent_image, parent_cap, parent_uid);
  // The kernel proof reader has its own tests. Here, require the collector
  // to request the exact audited actor without trying to enrich its parent.
  assert(pid == 641u && parent_pid == 0u && !strcmp(exe, "/usr/bin/fixture") && boot && !parent_uid);
  file_actor_lookups++;
  *child_start = file_actor_fixture == 1 ? UINT64_C(1000000000) : 0u;
  *parent_start = 0u;
  parent_image[0] = '\0';
  return *child_start != 0;
}

#define edr_linux_audit_live_context audit_live_context_for_test
#include "../src/collector/collector_linux.c"
#undef edr_linux_audit_live_context
#include "edr/behavior_from_slot.h"
#include "edr/detection_decision.h"
#include "edr/behavior_proto.h"
#include "edr/egress_batch_policy.h"
#include "edr/v1/event.pb.h"
#include <pb_decode.h>
#include "edr/policy_v2.h"
#include "cJSON.h"

static EdrEventSlot captured;
static unsigned captured_count;
static EdrEventSlot previous;
struct EdrEventBus { int unused; };

bool edr_event_bus_try_push(EdrEventBus *bus, const EdrEventSlot *slot) {
  assert(bus == s_bus);
  previous = captured;
  captured = *slot;
  captured_count++;
  return true;
}

uint64_t edr_event_bus_dropped_total(EdrEventBus *bus) {(void)bus;return 0;}
int edr_p0_rule_ir_fork_child_candidate(const char *name) {(void)name;return 0;}
void edr_sensor_interest_get_status(EdrSensorInterestStatus *out) {memset(out,0,sizeof(*out));}
void edr_adaptive_collection_get_status(EdrAdaptiveCollectionStatus *out) {memset(out,0,sizeof(*out));}

void edr_isolate_auto_from_ransom_alarm(const EdrBehaviorRecord *record) { (void)record; }

static void check_event(const char *line, int ebpf, const char *name, int known,
                         int success, int64_t result, uint32_t target) {
  unsigned before = captured_count;
  if (ebpf) push_ebpf_trace_event(line, 0);
  else push_audit_event(line, NULL);
  assert(captured_count == before + 1u);
  EdrBehaviorRecord record;
  EdrDetectionDecision decision;
  edr_behavior_from_slot(&captured, &record);
  assert(record.pid == 501u);
  assert(record.syscall_target_pid == target);
  assert(strcmp(record.syscall_name, name) == 0);
  assert(record.syscall_result_known == known);
  assert(record.syscall_success_known == known);
  if (known) {
    assert(record.syscall_result == result);
    assert(record.syscall_success == success);
  }
  assert(record.process_start_key == 0u); /* Source supplied no generation. */
  edr_detection_decision_evaluate(&record, &decision);
  int injection = strcmp(name, "process_vm_writev") == 0 && known && success && result > 0;
  assert(edr_behavior_is_injection_evidence(&record) == injection);
  assert((strstr(decision.reason, "process_injection_signal") != NULL) == injection);
  cJSON *context = cJSON_Parse(record.detection_context);
  assert(context);
  cJSON *event_type = cJSON_GetObjectItemCaseSensitive(context, "event_type");
  assert(cJSON_IsString(event_type) && strcmp(event_type->valuestring, "process_inject") == 0);
  cJSON *syscall = cJSON_GetObjectItemCaseSensitive(
      cJSON_GetObjectItemCaseSensitive(context, "engine_evidence"), "linux_syscall");
  assert(cJSON_IsObject(syscall));
  cJSON *outcome = cJSON_GetObjectItemCaseSensitive(syscall, "success");
  cJSON *returned = cJSON_GetObjectItemCaseSensitive(syscall, "result");
  if (known) {
    char expected[32];
    snprintf(expected, sizeof(expected), "%" PRId64, result);
    assert(cJSON_IsBool(outcome) && cJSON_IsTrue(outcome) == success);
    assert(cJSON_IsString(returned) && strcmp(expected, returned->valuestring) == 0);
  } else {
    assert(!outcome && !returned);
  }
  if (captured_count == 1u) {
    cJSON *payload = cJSON_CreateObject();
    cJSON *dc = cJSON_AddObjectToObject(payload, "detection_context");
    cJSON *engine = cJSON_AddObjectToObject(dc, "engine_evidence");
    cJSON_AddItemToObject(dc, "event_type", cJSON_Duplicate(event_type, 1));
    cJSON_AddItemToObject(engine, "linux_syscall", cJSON_Duplicate(syscall, 1));
    char *text = cJSON_PrintUnformatted(payload);
    assert(text);
    printf("collector consumer fixture: %s\n", text);
    free(text);
    cJSON_Delete(payload);
  }
  cJSON_Delete(context);
}

#include "linux_network_audit_cases.h"

static void check_linux_chain(void) {
  static EdrBehaviorRecord r;
  unsigned before = captured_count;
  push_inotify_event(IN_CLOSE_WRITE, "/tmp/name\npid=999");
  edr_behavior_from_slot(&captured, &r);
  assert(captured_count == before + 1 && !r.pid && !strcmp(r.file_path, "/tmp/name_pid=999"));

  push_ebpf_trace_event("edr syscall=execve pid=42 ppid=41 parent_hex=\"6e 67 69 6e 78 00\" "
                        "exe_hex=\"2f 62 69 6e 2f 73 68 00\" argv_len=6 argv_hex=\"73 68 00 2d 69 00\"", 0);
  edr_behavior_from_slot(&captured, &r);
  assert(r.pid == 42 && r.ppid == 41 && !strcmp(r.parent_name, "nginx") && !r.parent_path[0]);
  assert(!strcmp(r.cmdline, "sh -i") && !strcmp(r.exe_path, "/bin/sh"));
  /* The requested script and argv0 do not identify its kernel interpreter. */
  push_ebpf_trace_event("edr syscall=execve pid=42 exe_hex=\"2f746d702f73637269707400\" actor_len=4 actor_hex=\"64617368\" argv_len=6 argv_hex=\"6e67696e7800\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.process_name, "dash") && !r.exe_path[0]);
  assert(!strcmp(r.image_path_resolution_source,"linux_task_exe_basename"));
  push_ebpf_trace_event("edr syscall=execve pid=42 exe_hex=\"2f62696e2f6461736800\" actor_len=4 actor_hex=\"64617368\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.process_name, "dash") && !r.exe_path[0] && !strcmp(r.image_path_raw, "/bin/dash"));
  push_ebpf_trace_event("edr syscall=execve pid=42 exe_hex=\"2f62696e2f736800\" actor_len=64 actor_hex=\"64617368\" argv_len=6 argv_hex=\"6e67696e7800\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.process_name[0] && !r.exe_path[0] &&
         edr_behavior_source_field_truncated(&r, "source.process_name"));
  push_ebpf_trace_event("edr syscall=execve pid=42 exe_hex=\"2f62696e2f736800\" actor_len=4 actor_hex=\"64612f68\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.process_name[0] && !r.exe_path[0]);
  /* Same basename scripts or symlinks cannot establish an executable path. */
  push_ebpf_trace_event("edr syscall=execve pid=42 exe_hex=\"2f746d702f6461736800\" actor_len=4 actor_hex=\"64617368\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.exe_path[0] && !strcmp(r.process_name, "dash") && !strcmp(r.image_path_raw, "/tmp/dash"));
  char requested_long[127];
  memset(requested_long, '6', 126); requested_long[126] = 0;
  char actor_line[400];
  snprintf(actor_line, sizeof(actor_line), "edr syscall=execve pid=42 exe_hex=\"%s00\" actor_len=4 actor_hex=\"64617368\"", requested_long);
  push_ebpf_trace_event(actor_line, 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.exe_path[0] && !strcmp(r.process_name, "dash") &&
         !edr_behavior_source_field_truncated(&r, "source.process_name") &&
         edr_behavior_source_field_truncated(&r, "source.image_path_raw"));
  push_ebpf_trace_event("edr syscall=execve pid=42 argv_len=26 argv_hex=\"70777368002d46696c65002f746d702f4120422f702e70733100\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.cmdline, "pwsh -File \"/tmp/A B/p.ps1\""));
  push_ebpf_trace_event("edr syscall=execve pid=42 argv_len=90 argv_hex=\"73 68 00\"", 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.cmdline[0] && edr_behavior_source_field_truncated(&r, "source.cmdline") && !edr_behavior_p0_source_quality_hard_reject(&r));
  s_boot_epoch_s = edr_realtime_ns() / UINT64_C(1000000000) - 10u;
  const char *exec = "edr syscall=execve pid=42 ppid=41 start_ns=2500000 parent_start_ns=10000 parent_hex=\"6e67696e7800\"";
  push_ebpf_trace_event(exec, 1);
  edr_behavior_from_slot(&captured, &r);
  assert(edr_behavior_parent_context_bound(&r) && r.process_start_key == 2500000u);
  assert(r.parent_process_start_key == 10000u && !strcmp(r.parent_name, "nginx"));
  push_ebpf_trace_event(exec, 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!edr_behavior_parent_context_bound(&r) && !r.process_start_key);
  char long_path[127];
  memset(long_path, '6', sizeof(long_path) - 1u);
  long_path[sizeof(long_path) - 1u] = 0;
  char line[256];
  snprintf(line, sizeof(line), "edr syscall=execve pid=42 argv_len=90 argv_hex=\"73 68 00\" exe_hex=\"%s00\"", long_path);
  push_ebpf_trace_event(line, 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.exe_path[0] && edr_behavior_source_field_truncated(&r, "source.exe_path"));
  assert(edr_behavior_source_field_truncated(&r, "source.cmdline") && !edr_behavior_p0_source_quality_hard_reject(&r));
  push_ebpf_trace_event("edr syscall=connect pid=42 exit=-111 sockaddr_hex=\"0a0001bb000000000000000000000000000000000000000100000000\"", 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.net_dst, "::1") && r.net_dport == 443 && r.syscall_success_known && !r.syscall_success);

  push_ebpf_trace_event("edr syscall=connect pid=42 exit=0 actor_len=6 actor_hex=\"63 68 69 73 65 6c\" comm=worker sockaddr_hex=\"020004387f0000010000000000000000\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.process_name,"chisel") && !r.exe_path[0]);
  push_ebpf_trace_event("edr syscall=connect pid=42 exit=0 comm_hex=\"63 68 69 73 65 6c 00\" exe=\"/bin/maint\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.process_name,"maint") && !strcmp(r.exe_path,"/bin/maint"));
  push_ebpf_trace_event("edr syscall=connect pid=42 comm=\"123456789012345\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.process_name[0]); /* The old probe supplied only a thread name. */
  push_ebpf_trace_event("edr syscall=connect pid=42 actor_len=128 actor_hex=\"6368\"", 1);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.process_name[0] && edr_behavior_source_field_truncated(&r, "source.process_name"));
  push_ebpf_trace_event("edr syscall=connect pid=42 actor_len=2 actor_hex=\"6e63\"", 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!r.process_name[0]);
  EdrEventSlot other={0};other.type=EDR_EVENT_NET_CONNECT;
  snprintf((char*)other.data,sizeof(other.data),"ETW1\nprov=auditd\nsensor=auditd\nprocess=chisel\npid=42\n");
  other.size=(uint32_t)strlen((char*)other.data);
  edr_behavior_from_slot(&other,&r);assert(!r.process_name[0] && !r.exe_path[0]);
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  assert(au);
  auparse_set_escape_mode(au, AUPARSE_ESC_RAW);
  auparse_add_callback(au, audit_event_ready, NULL, NULL);
  const char *events =
      "type=SYSCALL msg=audit(1700000000.001:10): arch=c000003e syscall=59 success=yes exit=0 ppid=41 pid=42 comm=\"sh\" exe=\"/bin/sh\"\n"
      "type=SYSCALL msg=audit(1700000000.002:11): arch=c00000b7 syscall=203 success=yes exit=0 ppid=51 pid=52 exe=\"/bin/client\"\n"
      "type=EXECVE msg=audit(1700000000.001:10): argc=3 a0=\"sh\" a1=\"-c\" a2=6563686F206F6B\n"
      "type=EOE msg=audit(1700000000.001:10):\n";
  before = captured_count;
  assert(auparse_feed(au, events, strlen(events)) == 0);
  const char *network =
      "type=SOCKADDR msg=audit(1700000000.002:11): saddr=020046A17F0000010000000000000000\n"
      "type=EOE msg=audit(1700000000.002:11):\n";
  assert(auparse_feed(au, network, strlen(network)) == 0);
  assert(auparse_flush_feed(au) == 0);
  edr_behavior_from_slot(&previous, &r);
  assert(r.pid == 42 && r.ppid == 41 && !strcmp(r.cmdline, "sh -c echo ok"));
  assert(r.event_time_ns == INT64_C(1700000000001000000));
  edr_behavior_from_slot(&captured, &r);
  assert(captured_count == before + 2 && r.pid == 52 && !r.cmdline[0]);
  assert(!strcmp(r.net_dst, "127.0.0.1") && r.net_dport == 18081);
  const char *spaced =
      "type=SYSCALL msg=audit(1700000001.010:83): arch=c00000b7 syscall=221 success=yes exit=0 pid=42 ppid=41 exe=\"/bin/pwsh\"\n"
      "type=EXECVE msg=audit(1700000001.010:83): argc=3 a0=\"pwsh\" a1=\"-File\" a2=2f746d702f4120422f702e707331\n"
      "type=EOE msg=audit(1700000001.010:83):\n";
  assert(auparse_feed(au, spaced, strlen(spaced)) == 0 && auparse_flush_feed(au) == 0);
  edr_behavior_from_slot(&captured, &r);
  assert(!strcmp(r.cmdline, "pwsh -File \"/tmp/A B/p.ps1\""));
  const char *file =
      "type=SYSCALL msg=audit(1700000001.000:12): arch=c00000b7 syscall=56 success=yes exit=3 a2=241 ppid=41 pid=42 exe=\"/bin/sh\"\n"
      "type=CWD msg=audit(1700000001.000:12): cwd=\"/work\"\n"
      "type=PATH msg=audit(1700000001.000:12): item=0 name=\"/work/\" nametype=PARENT\n"
      "type=PATH msg=audit(1700000001.000:12): item=1 name=\"/work/trace.txt\" nametype=CREATE\n"
      "type=EOE msg=audit(1700000001.000:12):\n";
  assert(auparse_feed(au, file, strlen(file)) == 0 && auparse_flush_feed(au) == 0);
  edr_behavior_from_slot(&captured, &r);
  assert(r.type == EDR_EVENT_FILE_CREATE && r.pid == 42 && !strcmp(r.file_path, "/work/trace.txt"));
  const struct { const char *flags, *exit; int emitted; EdrEventType type; } opens[] = {
      {"0", "3", 1, EDR_EVENT_FILE_READ}, {"2", "3", 1, EDR_EVENT_FILE_READ},
      {"201", "3", 1, EDR_EVENT_FILE_WRITE}, {"401", "3", 0, 0},
      {"200000", "3", 0, 0}, {"4000", "3", 0, 0}, {"0", "-13", 0, 0},
      {"badflags", "3", 0, 0}};
  for (unsigned i = 0; i < sizeof(opens) / sizeof(opens[0]); ++i) {
    char input[768];
    snprintf(input, sizeof(input),
        "type=SYSCALL msg=audit(1700000002.000:%u): arch=c00000b7 syscall=56 success=%s exit=%s a2=%s ppid=41 pid=42 exe=\"/bin/cat\"\n"
        "type=PATH msg=audit(1700000002.000:%u): name=\"/root/.aws/credentials\" nametype=NORMAL\n"
        "type=EOE msg=audit(1700000002.000:%u):\n", i+20, opens[i].exit[0]=='-' ? "no":"yes",
        opens[i].exit, opens[i].flags, i+20, i+20);
    before = captured_count;
    assert(auparse_feed(au, input, strlen(input)) == 0 && auparse_flush_feed(au) == 0);
    if (captured_count != before + opens[i].emitted) fprintf(stderr, "audit open flags=%s result=%s expected=%d observed=%u\n", opens[i].flags, opens[i].exit, opens[i].emitted, captured_count-before);
    assert(captured_count == before + opens[i].emitted);
    if (opens[i].emitted) {
      edr_behavior_from_slot(&captured, &r);
      assert(r.type == opens[i].type && r.pid == 42 && !strcmp(r.file_path, "/root/.aws/credentials"));
    }
  }
  auparse_destroy(au);
}

static void check_sensor_source(void) {
  char path[] = "/tmp/edr-sensor-test-XXXXXX";
  int file = mkstemp(path);
  assert(file >= 0);
  if (geteuid() == 0) {
    int fifo = 1;
    int fd = open_sensor_source(path, 1, &fifo);
    assert(fd >= 0 && !fifo);
    close(fd);
  } else {
    assert(open_sensor_source(path, 0, NULL) < 0 && errno == EPERM);
  }
  assert(fchmod(file, 0660) == 0);
  assert(open_sensor_source(path, 0, NULL) < 0 && errno == EPERM);
  close(file);
  assert(unlink(path) == 0);
  assert(symlink("/dev/null", path) == 0);
  assert(open_sensor_source(path, 1, NULL) < 0 && errno == ELOOP);
  assert(unlink(path) == 0);
}

static void check_audit_rotation(void) {
  if (geteuid() != 0) return; /* trusted audit sources must be root-owned */
  char path[] = "/tmp/edr-audit-rotation-XXXXXX", oldpath[PATH_MAX], data[64];
  int fd = mkstemp(path); assert(fd >= 0);
  assert(write(fd, "old\n", 4) == 4); close(fd);
  snprintf(s_audit_path,sizeof(s_audit_path),"%s",path);
  s_audit_fp=fopen(path,"r"); assert(s_audit_fp);
  assert(fgets(data,sizeof(data),s_audit_fp) && !strcmp(data,"old\n"));
  auparse_state_t *au=auparse_init(AUSOURCE_FEED,NULL); assert(au);
  snprintf(oldpath,sizeof(oldpath),"%s.old",path); assert(rename(path,oldpath)==0);
  assert(audit_refresh_source(au)==0); /* missing new source retains old fd */
  fd=open(oldpath,O_WRONLY|O_APPEND);assert(fd>=0);
  assert(write(fd,"tail\n",5)==5);close(fd);
  fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0);
  assert(write(fd,"new\n",4)==4);close(fd);
  assert(audit_refresh_source(au)==1);
  assert(fgets(data,sizeof(data),s_audit_fp) && !strcmp(data,"tail\n"));
  assert(audit_refresh_source(au)==1);
  assert(fgets(data,sizeof(data),s_audit_fp) && !strcmp(data,"new\n"));
  /* Preserve a SYSCALL/EXECVE event split across a normal rotation. */
  auparse_add_callback(au,audit_event_ready,NULL,NULL);
  const char *begin="type=SYSCALL msg=audit(1700000099.000:99): arch=c00000b7 syscall=221 success=yes exit=0 ppid=41 pid=42 comm=\"sh\" exe=\"/bin/sh\"\n";
  const char *end="type=EXECVE msg=audit(1700000099.000:99): argc=2 a0=\"sh\" a1=\"-c\"\ntype=EOE msg=audit(1700000099.000:99):\n";
  assert(auparse_feed(au,begin,strlen(begin))==0);
  assert(unlink(oldpath)==0 && rename(path,oldpath)==0);
  fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0);
  assert(write(fd,end,strlen(end))==(ssize_t)strlen(end));close(fd);
  assert(audit_refresh_source(au)==1);
  char records[1024];size_t size=fread(records,1,sizeof(records),s_audit_fp);assert(size==strlen(end));
  assert(auparse_feed(au,records,size)==0 && auparse_flush_feed(au)==0);
  EdrBehaviorRecord merged;edr_behavior_from_slot(&captured,&merged);
  assert(merged.pid==42 && !strcmp(merged.cmdline,"sh -c"));
  /* copytruncate resets the same trusted inode, rather than waiting forever. */
  fd=open(path,O_WRONLY|O_TRUNC);assert(fd>=0);assert(write(fd,"x\n",2)==2);close(fd);
  assert(audit_refresh_source(au)==1);
  assert(fgets(data,sizeof(data),s_audit_fp) && !strcmp(data,"x\n"));
  /* A world-writable replacement cannot take over the trusted reader. */
  assert(unlink(oldpath)==0 && rename(path,oldpath)==0);
  fd=open(path,O_CREAT|O_EXCL|O_WRONLY,0600);assert(fd>=0);assert(fchmod(fd,0666)==0);close(fd);
  assert(audit_refresh_source(au)==0);
  assert(unlink(path)==0 && symlink(oldpath,path)==0);
  assert(audit_refresh_source(au)==0);
  fclose(s_audit_fp);s_audit_fp=NULL;auparse_destroy(au);
  assert(unlink(path)==0 && unlink(oldpath)==0);
}

/* The shipped sources do not share an exec-occurrence identity. Audit serial
 * is audit-only; task start is unchanged by same-PID re-exec. Keep each source
 * observation rather than guessing equivalence from PID, argv or timestamps. */
static void audit_exec_observation(unsigned serial, const char *result, const char *actor) {
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  assert(au);
  auparse_add_callback(au, audit_event_ready, NULL, NULL);
  char event[768];
  int n = snprintf(event, sizeof(event),
      "type=SYSCALL msg=audit(1700000000.001:%u): arch=c000003e syscall=59 %s ppid=170 pid=171 %s comm=\"nmap\" exe=\"/sim/nmap\"\n"
      "type=EXECVE msg=audit(1700000000.001:%u): argc=1 a0=\"nmap\"\n"
      "type=EOE msg=audit(1700000000.001:%u):\n", serial, result, actor, serial, serial);
  assert(n > 0 && (size_t)n < sizeof(event));
  assert(auparse_feed(au, event, (size_t)n) == 0);
  auparse_flush_feed(au);
  auparse_destroy(au);
}

static void check_audit_exec_user(void) {
  const struct { const char *result, *actor, *want; } cases[] = {
      {"success=yes exit=0", "auid=1001 uid=1002 euid=0", "UID 0"},
      {"success=yes exit=0", "auid=1001 uid=1002 euid=1003", "UID 1003"},
      {"success=yes exit=0", "auid=1001 uid=1002", ""},
      {"success=yes exit=0", "euid=4294967295", ""},
      {"success=yes exit=0", "euid=invalid", ""},
      {"success=no exit=-13", "euid=1003", ""},
  };
  static EdrBehaviorRecord record;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    unsigned before = captured_count;
    audit_exec_observation(2000u + (unsigned)i, cases[i].result, cases[i].actor);
    assert(captured_count == before + 1u);
    edr_behavior_from_slot(&captured, &record);
    assert(record.type == EDR_EVENT_PROCESS_CREATE && record.pid == 171u && record.ppid == 170u);
    assert(!strcmp(record.username, cases[i].want));
    assert(!strcmp(record.identity_source, cases[i].want[0] ? "linux_audit_euid" : ""));
    assert(!strcmp(record.identity_quality, cases[i].want[0] ? "effective_uid" : ""));
    assert(!record.linux_audit_users.has_effective_uid);
  }
  audit_exec_observation(2010u, "success=yes exit=0", "euid=1003");
  captured.linux_audit_users.pid++;
  edr_behavior_from_slot(&captured, &record);
  assert(!record.username[0]);
}

static void check_audit_file_operation(unsigned serial, const char *syscall,
                                       const char *path_record, EdrEventType expected,
                                       const char *path) {
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  assert(au);
  auparse_add_callback(au, audit_event_ready, NULL, NULL);
  char event[2048];
  int len = snprintf(event, sizeof(event),
      "type=SYSCALL msg=audit(1700000000.001:%u): %s ppid=640 pid=641 exe=\"/usr/bin/fixture\"\n"
      "type=CWD msg=audit(1700000000.001:%u): cwd=\"/tmp\"\n"
      "type=PATH msg=audit(1700000000.001:%u): %s\n"
      "type=EOE msg=audit(1700000000.001:%u):\n", serial, syscall, serial, serial, path_record, serial);
  assert(len > 0 && (size_t)len < sizeof(event));
  unsigned before = captured_count;
  assert(auparse_feed(au, event, (size_t)len) == 0);
  auparse_flush_feed(au);
  auparse_destroy(au);
  if (!path) {
    assert(captured_count == before);
    return;
  }
  assert(captured_count == before + 1u);
  static EdrBehaviorRecord record;
  edr_behavior_from_slot(&captured, &record);
  assert(record.type == expected && record.pid == 641u && !strcmp(record.file_path, path));
}

static void check_audit_canary_decision(void) {
  static EdrBehaviorRecord record;
  static EdrConfig config;
  EdrDetectionDecision decision;
  const char *fixture =
      "item=0 name=\"/tmp/fixture.txt\" inode=669 dev=fd:03 mode=0100600 objtype=NORMAL";
  const char *other_case =
      "item=0 name=\"/tmp/FIXTURE.txt\" inode=670 dev=fd:03 mode=0100600 objtype=NORMAL";
  const char *fifo =
      "item=0 name=\"/tmp/fixture.txt\" inode=671 dev=fd:03 mode=010600 objtype=NORMAL";

  assert(setenv("EDR_RANSOM_CANARY_PATH", "/tmp/fixture.txt", 1) == 0);
  config.policy_v2.ransomware_honey = 1;
  config.policy_v2.impact_mode = EDR_POLICY_MODE_ALERT;
  edr_policy_v2_configure(&config);
  check_audit_file_operation(310, "arch=c000003e syscall=2 success=yes exit=0 a1=201 uid=1001 auid=1001 euid=0",
      fixture, EDR_EVENT_FILE_WRITE, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  edr_detection_decision_evaluate(&record, &decision);
  assert(record.linux_canary_mutation && !strcmp(decision.selection_action, "emit_alert"));
  assert(record.linux_audit_users.has_effective_uid && record.linux_audit_users.effective_uid == 0);
  assert(record.linux_audit_users.has_login_uid && record.linux_audit_users.login_uid == 1001);
  assert(!record.linux_audit_users.has_parent_effective_uid);
  assert(strstr(record.detection_context, "\"schema\":\"linux_canary_mutation_v1\""));
  assert(strstr(record.detection_context, "\"confirmation_basis\":\"canary_mutation\""));

  char reason[128];
  static uint8_t frame[EDR_EGRESS_FRAME_MAX];
  static edr_v1_BehaviorEvent wire;
  strcpy(record.event_id, "linux-audit-users");
  strcpy(record.endpoint_id, "ep");
  strcpy(record.tenant_id, "t");
  edr_detection_decision_evaluate(&record, &decision);
  size_t size = edr_behavior_record_encode_protobuf(&record, frame, sizeof(frame));
  assert(size && edr_egress_frame_validate(frame, size, reason, sizeof(reason)));
  pb_istream_t stream = pb_istream_from_buffer(frame, size);
  assert(pb_decode(&stream, edr_v1_BehaviorEvent_fields, &wire));
  assert(wire.has_linux_audit_users && wire.linux_audit_users.has_effective_uid &&
         wire.linux_audit_users.effective_uid == 0 &&
         wire.linux_audit_users.has_login_uid && wire.linux_audit_users.login_uid == 1001 &&
         !wire.linux_audit_users.has_parent_effective_uid);
  record.linux_audit_users.pid++;
  size = edr_behavior_record_encode_protobuf(&record, frame, sizeof(frame));
  assert(size && edr_egress_frame_validate(frame, size, reason, sizeof(reason)));
  stream = pb_istream_from_buffer(frame, size);
  assert(pb_decode(&stream, edr_v1_BehaviorEvent_fields, &wire));
  assert(!wire.has_linux_audit_users);

  config.policy_v2.impact_mode = EDR_POLICY_MODE_OBSERVE;
  edr_policy_v2_configure(&config);
  edr_detection_decision_evaluate(&record, &decision);
  assert(!strstr(record.detection_context, "linux_canary_mutation_v1"));

  config.policy_v2.impact_mode = EDR_POLICY_MODE_ALERT;
  edr_policy_v2_configure(&config);
  check_audit_file_operation(311, "arch=c000003e syscall=257 success=yes exit=3 a2=201",
      other_case, EDR_EVENT_FILE_WRITE, "/tmp/FIXTURE.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  edr_detection_decision_evaluate(&record, &decision);
  assert(record.linux_audit_mutation && !record.linux_canary_mutation);
  assert(!strstr(record.detection_context, "linux_canary_mutation_v1"));
  check_audit_file_operation(312, "arch=c000003e syscall=2 success=yes exit=3 a1=201",
      fifo, EDR_EVENT_FILE_WRITE, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(!record.linux_audit_mutation && !record.linux_canary_mutation);
  check_audit_file_operation(313, "arch=c000003e syscall=76 success=yes exit=0 uid=1001 auid=4294967295 euid=-1",
      fixture, EDR_EVENT_FILE_WRITE, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  edr_detection_decision_evaluate(&record, &decision);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_TRUNCATE);
  assert(!record.linux_audit_users.has_effective_uid && !record.linux_audit_users.has_login_uid);
  assert(strstr(record.detection_context, "\"schema\":\"linux_canary_mutation_v1\""));
  check_audit_file_operation(314, "arch=c000003e syscall=87 success=yes exit=0",
      "item=0 name=\"/tmp/fixture.txt\" inode=669 mode=0100600 objtype=DELETE",
      EDR_EVENT_FILE_DELETE, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_UNLINK);

  check_audit_file_operation(315, "arch=c000003e syscall=82 success=yes exit=0",
      "item=0 name=\"/tmp/fixture.txt\" inode=669 mode=0100600 objtype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:315): item=1 name=\"/tmp/destination.txt\" inode=669 mode=0100600 objtype=CREATE",
      EDR_EVENT_FILE_RENAME, "/tmp/destination.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  edr_detection_decision_evaluate(&record, &decision);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_RENAME);
  assert(record.linux_canary_old_path && !strcmp(record.file_old_path, "/tmp/fixture.txt"));
  assert(strstr(record.detection_context, "\"file\":{\"path\":\"/tmp/fixture.txt\""));
  check_audit_file_operation(316, "arch=c000003e syscall=82 success=yes exit=0",
      "item=0 name=\"/tmp/source.txt\" inode=669 mode=0100600 objtype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:316): item=1 name=\"/tmp/fixture.txt\" inode=669 mode=0100600 objtype=CREATE",
      EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_RENAME && !record.linux_canary_old_path);
  check_audit_file_operation(317, "arch=c000003e syscall=82 success=yes exit=0",
      "item=2 name=\"/tmp/source.txt\" inode=669 mode=0100600 objtype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:317): item=3 name=\"/tmp/fixture.txt\" inode=671 mode=0100600 objtype=DELETE",
      EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_RENAME && !record.linux_canary_old_path);
  check_audit_file_operation(318, "arch=c000003e syscall=82 success=yes exit=0",
      "item=0 name=\"/tmp/fixture.txt\" inode=669 mode=0100600 objtype=CREATE",
      EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(!record.linux_canary_mutation && !strstr(record.script_snippet, "ransom_canary=1"));
  /* CentOS 7 auditd emits a CREATE referring to the replaced path as
   * well as the two DELETE records. An unrelated CREATE is ambiguous. */
  check_audit_file_operation(319, "arch=c000003e syscall=82 success=yes exit=0",
      "item=2 name=\"/tmp/source.txt\" inode=669 mode=0100600 nametype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:319): item=3 name=\"/tmp/fixture.txt\" inode=671 mode=0100600 nametype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:319): item=4 name=\"/tmp/fixture.txt\" inode=669 mode=0100600 nametype=CREATE",
      EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  edr_detection_decision_evaluate(&record, &decision);
  assert(record.linux_canary_mutation == EDR_LINUX_AUDIT_MUTATION_RENAME && !record.linux_canary_old_path);
  assert(strstr(record.detection_context, "\"schema\":\"linux_canary_mutation_v1\""));
  check_audit_file_operation(320, "arch=c000003e syscall=82 success=yes exit=0",
      "item=2 name=\"/tmp/source.txt\" inode=669 mode=0100600 nametype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:320): item=3 name=\"/tmp/fixture.txt\" inode=671 mode=0100600 nametype=DELETE\n"
      "type=PATH msg=audit(1700000000.001:320): item=4 name=\"/tmp/unrelated.txt\" inode=669 mode=0100600 nametype=CREATE",
      EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  edr_behavior_from_slot(&captured, &record);
  edr_behavior_enrich_file_activity(&record);
  assert(!record.linux_canary_mutation && !strstr(record.script_snippet, "ransom_canary=1"));
  unsetenv("EDR_RANSOM_CANARY_PATH");
}

static void check_legacy_audit_file_records(void) {
  const char *object_created =
      "item=0 name=\"/tmp/fixture.txt\" inode=669 dev=fd:03 mode=0100600 objtype=CREATE";
  const char *object_normal =
      "item=0 name=\"/tmp/fixture.txt\" inode=669 dev=fd:03 mode=0100600 objtype=NORMAL";
  const char *name_created =
      "item=0 name=\"/tmp/fixture.txt\" inode=669 dev=fd:03 mode=0100600 nametype=CREATE";
  check_audit_file_operation(201, "arch=c000003e syscall=2 success=yes exit=3 a1=800c1 a2=180",
      object_created, EDR_EVENT_FILE_CREATE, "/tmp/fixture.txt");
  check_audit_file_operation(202, "arch=c000003e syscall=2 success=yes exit=3 a1=80201 a2=180",
      object_normal, EDR_EVENT_FILE_WRITE, "/tmp/fixture.txt");
  check_audit_file_operation(203, "arch=c000003e syscall=257 success=yes exit=3 a1=80000 a2=c1",
      object_created, EDR_EVENT_FILE_CREATE, "/tmp/fixture.txt");
  check_audit_file_operation(204, "arch=c00000b7 syscall=56 success=yes exit=3 a1=80000 a2=c1",
      name_created, EDR_EVENT_FILE_CREATE, "/tmp/fixture.txt");
  check_audit_file_operation(205, "arch=c000003e syscall=82 success=yes exit=0",
      object_created, EDR_EVENT_FILE_RENAME, "/tmp/fixture.txt");
  check_audit_file_operation(206, "arch=c000003e syscall=87 success=yes exit=0",
      "item=0 name=\"/tmp/fixture.txt\" inode=669 dev=fd:03 mode=0100600 objtype=DELETE",
      EDR_EVENT_FILE_DELETE, "/tmp/fixture.txt");
  check_audit_file_operation(207, "arch=c000003e syscall=2 success=yes exit=3 a1=1",
      object_normal, EDR_EVENT_FILE_WRITE, NULL);
  check_audit_file_operation(208, "arch=c000003e syscall=2 success=no exit=-13 a1=201",
      object_normal, EDR_EVENT_FILE_WRITE, NULL);
  check_audit_file_operation(209, "arch=c000003e syscall=2 success=yes exit=3 a1=10000",
      object_normal, EDR_EVENT_FILE_READ, NULL);
}

/* Compare the same source fact before and after collector-owned identity
 * evidence arrives. A PPID and parent pathname alone never prove a tuple. */
static void check_audit_process_identity_projection(void) {
  static EdrBehaviorRecord record;
  EdrEventSlot slot = {0};
  slot.type = EDR_EVENT_PROCESS_CREATE;
  const uint64_t boot = UINT64_C(1700000000);
  slot.timestamp_ns = (boot + 6u) * UINT64_C(1000000000);
  (void)snprintf((char *)slot.data, sizeof(slot.data),
                 "ETW1\nprov=auditd\nsensor=auditd\nsyscall_name=execve\n"
                 "pid=642\nppid=641\nimg=/usr/bin/child\nparent_img=/usr/bin/parent\n");
  slot.size = (uint32_t)strlen((char *)slot.data);
  edr_behavior_from_slot(&slot, &record);
  assert(record.pid == 642u && record.ppid == 641u);
  assert(record.process_start_key == 0u && !edr_behavior_parent_context_bound(&record));

  slot.linux_boot_epoch_s = boot;
  slot.linux_child_start_ns = UINT64_C(5000000000);
  slot.linux_parent_start_ns = UINT64_C(2000000000);
  edr_behavior_from_slot(&slot, &record);
  assert(record.process_start_key == slot.linux_child_start_ns);
  assert(record.process_creation_filetime_100ns == (boot + UINT64_C(11644473605)) * UINT64_C(10000000));
  assert(!strcmp(record.image_path_canonical, "/usr/bin/child"));
  assert(!strcmp(record.process_generation_source, "linux_procfs_start_ticks"));
  assert(edr_behavior_parent_context_bound(&record));
  assert(!strcmp(record.parent_name, "parent"));
  assert(!strcmp(record.parent_resolution_status, "RESOLVED"));

  slot.linux_parent_start_ns = slot.linux_child_start_ns;
  edr_behavior_from_slot(&slot, &record);
  assert(edr_behavior_parent_context_bound(&record));
  assert(record.parent_process_start_key == record.process_start_key);
  assert(!strcmp(record.parent_name, "parent"));

  slot.linux_parent_start_ns = slot.linux_child_start_ns + 1u;
  edr_behavior_from_slot(&slot, &record);
  assert(record.process_start_key && !edr_behavior_parent_context_bound(&record));
  slot.linux_child_start_ns = UINT64_C(7000000000);
  edr_behavior_from_slot(&slot, &record);
  assert(!record.process_start_key && !edr_behavior_parent_context_bound(&record));

  slot.type = EDR_EVENT_FILE_WRITE;
  slot.linux_audit_mutation = EDR_LINUX_AUDIT_MUTATION_TRUNCATE;
  slot.linux_child_start_ns = UINT64_C(5000000000);
  slot.linux_parent_start_ns = UINT64_C(4000000000);
  snprintf((char *)slot.data, sizeof(slot.data),
           "ETW1\nprov=auditd\nsensor=auditd\nsyscall_name=truncate\n"
           "syscall_success=true\nsyscall_result=0\npid=642\nppid=641\n"
           "img=/usr/bin/child\nparent_img=/usr/bin/parent\nfile=/tmp/fixture.txt\n");
  slot.size = (uint32_t)strlen((char *)slot.data);
  edr_behavior_from_slot(&slot, &record);
  assert(edr_behavior_parent_context_bound(&record) && !strcmp(record.parent_name, "parent"));
  slot.linux_parent_start_ns = UINT64_C(7000000000);
  edr_behavior_from_slot(&slot, &record);
  assert(!edr_behavior_parent_context_bound(&record));
}

static void check_managed_audit_file_actor(void) {
  const uint64_t saved_boot = s_boot_epoch_s;
  s_boot_epoch_s = edr_realtime_ns() / UINT64_C(1000000000) - 10u;
  s_audit_live_identity_on = 1;
  s_audit_clock_fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
  assert(s_audit_clock_fd >= 0 && arm_audit_clock_guard());
  // Allow the audit timestamp to follow the clock guard at millisecond precision.
  struct timespec delay = {0, 5000000};
  assert(nanosleep(&delay, NULL) == 0);
  const struct { const char *key, *flags; EdrEventType type; int fresh, expect_lookup, prove; } cases[] = {
      {"edr_file_coverage", "0", EDR_EVENT_FILE_READ, 1, 1, 1},
      {"edr_file_coverage", "201", EDR_EVENT_FILE_WRITE, 1, 1, 1},
      {"other_audit", "0", EDR_EVENT_FILE_READ, 1, 0, 0},
      {"edr_file_coverage", "0", EDR_EVENT_FILE_READ, 0, 0, 0},
      {"edr_file_coverage", "0", EDR_EVENT_FILE_READ, 1, 1, 0},
  };
  static EdrBehaviorRecord record;
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    uint64_t now = edr_realtime_ns() / UINT64_C(1000000);
    if (!cases[i].fresh) now -= 30000u;
    char id[64], input[768];
    snprintf(id, sizeof(id), "%llu.%03llu:%u", (unsigned long long)(now / 1000u),
             (unsigned long long)(now % 1000u), 2100u + (unsigned)i);
    int size = snprintf(input, sizeof(input),
        "type=SYSCALL msg=audit(%s): arch=c000003e syscall=257 success=yes exit=3 a2=%s ppid=640 pid=641 exe=\"/usr/bin/fixture\" key=\"%s\"\n"
        "type=PATH msg=audit(%s): item=0 name=\"/tmp/fixture.txt\" mode=0100600 nametype=NORMAL\n"
        "type=EOE msg=audit(%s):\n", id, cases[i].flags, cases[i].key, id, id);
    assert(size > 0 && (size_t)size < sizeof(input));
    auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
    assert(au);
    auparse_add_callback(au, audit_event_ready, NULL, NULL);
    unsigned before = captured_count;
    file_actor_fixture = cases[i].prove ? 1 : 2;
    file_actor_lookups = 0;
    assert(auparse_feed(au, input, (size_t)size) == 0 && auparse_flush_feed(au) == 0);
    auparse_destroy(au);
    assert(captured_count == before + 1u && file_actor_lookups == (unsigned)cases[i].expect_lookup);
    edr_behavior_from_slot(&captured, &record);
    assert(record.type == cases[i].type && record.ppid == 640u);
    assert((record.process_start_key != 0 && record.process_creation_filetime_100ns != 0) ==
           cases[i].prove);
    assert(!record.parent_process_start_key && !record.username[0]);
  }
  close(s_audit_clock_fd);
  s_audit_clock_fd = -1;
  file_actor_fixture = 0;
  s_boot_epoch_s = saved_boot;
  s_audit_live_identity_on = 0;
}

static void observe_lifecycle(unsigned cpu, uint32_t seq, uint64_t time,
                              EdrLinuxLifecycleKind kind, uint32_t pid, uint32_t ppid) {
  EdrLinuxLifecycleWitness event = {.monotonic_ns=time, .pid=pid, .parent_pid=ppid, .kind=kind};
  assert(edr_linux_lifecycle_observe(&s_audit_fork.connector, cpu, seq, &event));
}

static void check_recent_audit_publish(int reused, int stopping, int stat_only) {
  unsigned char cpus[EDR_LINUX_LIFECYCLE_CPUS];
  assert(audit_fork_cpu_mask(cpus));
  memset(&s_audit_fork, 0, sizeof(s_audit_fork));
  s_audit_fork.fd = -1;
  s_audit_fork.ack = 1;
  s_audit_clock_fd = timerfd_create(CLOCK_REALTIME, TFD_NONBLOCK | TFD_CLOEXEC);
  assert(s_audit_clock_fd >= 0 && arm_audit_clock_guard());

  AuditForkPending *entry = &s_audit_fork.pending[0];
  EdrEventSlot *slot = &entry->slot;
  slot->type = EDR_EVENT_PROCESS_CREATE;
  slot->timestamp_ns = edr_realtime_ns();
  s_boot_epoch_s = slot->timestamp_ns / UINT64_C(1000000000) - 10u;
  snprintf((char *)slot->data, sizeof(slot->data),
           "ETW1\nprov=auditd\nsensor=auditd\nsyscall_name=execve\n"
           "syscall_success=true\nsyscall_result=0\npid=642\nppid=641\nimg=/fixture/sh\n");
  slot->size = (uint32_t)strlen((char *)slot->data);
  strcpy(slot->linux_audit_fork_event_id, "recent-exec-sample");
  uint64_t now = audit_fork_clock(CLOCK_MONOTONIC);
  uint64_t base = now - (reused ? AUDIT_FORK_SNAPSHOT_WAIT_NS : 0u) - 1000u;
  entry->child = 642;
  entry->creator = 641;
  entry->clock_epoch = s_audit_clock_since_ns;
  entry->source_held = 1;
  entry->creator_fallback = !stat_only;
  entry->interval = (EdrLinuxLifecycleWindow){base + 20, base + 40};
  if (!stat_only) entry->snapshot = (EdrLinuxLifecycleWindow){base + 50, base + 70};
  entry->child_start_ns = UINT64_C(4800000000);
  entry->parent_start_ns = UINT64_C(4800000000); /* distinct PIDs, same tick */
  strcpy(entry->parent_exe, "/fixture/nginx");
  AuditForkSource *fork = &s_audit_fork.forks[0];
  *fork = (AuditForkSource){.interval = {base + 5, base + 35}, .creator = 641,
                            .child = 642, .name = "nginx"};
  unsigned witness_cpu = EDR_LINUX_LIFECYCLE_CPUS;
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    s_audit_fork.connector.cpu[i].online = cpus[i];
    if (!cpus[i]) continue;
    observe_lifecycle(i, 1, base, EDR_LINUX_LIFECYCLE_OTHER, 0, 0);
    if (witness_cpu == EDR_LINUX_LIFECYCLE_CPUS) witness_cpu = i;
    else observe_lifecycle(i, 2, base + 90, EDR_LINUX_LIFECYCLE_OTHER, 0, 0);
  }
  assert(witness_cpu < EDR_LINUX_LIFECYCLE_CPUS);
  EdrLinuxLifecycleWitness birth = {.monotonic_ns=base+12, .pid=642, .parent_pid=641,
      .kind=EDR_LINUX_LIFECYCLE_FORK, .start_ns=entry->child_start_ns,
      .birth_observed_ns=base+15};
  assert(edr_linux_lifecycle_observe(&s_audit_fork.connector, witness_cpu, 2, &birth));
  observe_lifecycle(witness_cpu, 3, base + 30, EDR_LINUX_LIFECYCLE_EXEC, 642, 0);
  if (reused) {
    observe_lifecycle(witness_cpu, 4, base + 43, EDR_LINUX_LIFECYCLE_EXIT, 642, 0);
    observe_lifecycle(witness_cpu, 5, base + 46, EDR_LINUX_LIFECYCLE_FORK, 642, 641);
  }
  observe_lifecycle(witness_cpu, reused ? 6 : 4, base + 90, EDR_LINUX_LIFECYCLE_OTHER, 0, 0);
  s_audit_fork.last_watermark_ns = now;
  unsigned original = captured_count;
  audit_fork_publish_pending(stopping);
  assert(!entry->child && captured_count == original + (reused && !stopping ? 2u : 1u));

  EdrBehaviorRecord record;
  edr_behavior_from_slot(&captured, &record);
  assert(!strcmp(record.event_id, "recent-exec-sample"));
  if (reused || stopping) {
    assert(record.process_start_key == 0 && !edr_behavior_parent_context_bound(&record));
    assert(!strcmp(record.linux_audit_fork_creator, stopping ? "" : "nginx"));
    if (reused && !stopping) {
      edr_behavior_from_slot(&previous, &record);
      assert(!strcmp(record.event_id, "recent-exec-sample"));
      assert(!record.process_start_key && !record.linux_audit_fork_creator[0]);
    }
  } else {
    assert(record.process_start_key == entry->child_start_ns);
    assert(record.process_creation_filetime_100ns && !record.linux_audit_fork_creator[0]);
    assert(!!edr_behavior_parent_context_bound(&record) == !stat_only);
    assert(!strcmp(record.parent_path, stat_only ? "" : "/fixture/nginx"));
    assert(!strcmp(record.image_path_canonical, stat_only ? "" : "/fixture/sh"));
    uint8_t encoded[8192];
    size_t length = edr_behavior_record_encode_protobuf(&record, encoded, sizeof(encoded));
    edr_v1_BehaviorEvent wire = edr_v1_BehaviorEvent_init_zero;
    pb_istream_t stream = pb_istream_from_buffer(encoded, length);
    assert(length && pb_decode(&stream, edr_v1_BehaviorEvent_fields, &wire));
    assert(wire.process_start_key == record.process_start_key &&
           wire.process_creation_filetime_100ns == record.process_creation_filetime_100ns);
  }
  audit_fork_disable();
  close(s_audit_clock_fd);
  s_audit_clock_fd = -1;
  s_audit_clock_since_ns = 0;
}

static void check_independent_exec_sources(void) {
  const char *trace = "edr syscall=execve success=yes pid=171 ppid=170 start_ns=2500000 parent_start_ns=10000 exe_hex=\"2f73696d2f6e6d617000\" argv_len=5 argv_hex=\"6e6d617000\"";
  EdrCollectorHealth saved = s_health;
  unsigned before = captured_count;
  s_health.ebpf_loaded = 1;
  audit_exec_observation(100, "success=yes exit=0", "");
  assert(captured_count == before + 1);
  assert(strstr((char *)captured.data, "sensor=auditd"));
  push_ebpf_trace_event(trace, 0);
  assert(captured_count == before + 2);
  assert(strstr((char *)captured.data, "sensor=ebpf"));
  /* Legitimate re-exec: same PID, same argv, even same audit millisecond. */
  audit_exec_observation(101, "success=yes exit=0", "");
  push_ebpf_trace_event(trace, 0);
  assert(captured_count == before + 4);
  /* Neither source's availability may suppress the independent fallback. */
  s_health.ebpf_loaded = 0;
  audit_exec_observation(102, "success=yes exit=0", "");
  assert(captured_count == before + 5);
  s_health.auditd_running = 0;
  push_ebpf_trace_event(trace, 0);
  assert(captured_count == before + 6);
  s_health = saved;
}

/* Only a trusted same-exec snapshot can supply exact depth or a lower bound. */
static void test_exec_depth(void) {
  struct EdrEventBus bus;
  EdrEventBus *saved_bus = s_bus;
  uint64_t saved_boot_epoch = s_boot_epoch_s;
  s_bus = &bus;
  s_boot_epoch_s = edr_realtime_ns() / UINT64_C(1000000000) - 10u;
  const struct {
    int depth;
    int complete;
    int trusted;
    uint32_t expected_depth;
    uint32_t expected_lower_bound;
  } cases[] = {
      {80, 1, 1, 80, 0}, {81, 1, 1, 81, 0},
      {128, 1, 1, 128, 0}, {3, 1, 1, 3, 0},
      {128, 0, 1, 0, 128}, {129, 1, 1, 0, 0},
      {-1, 1, 1, 0, 0}, {81, 0, 1, 0, 0}, {81, 2, 1, 0, 0},
      {81, 1, 0, 0, 0},
  };
  for (unsigned i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
    char line[512];
    snprintf(line, sizeof(line),
        "edr syscall=execve pid=42 ppid=41 start_ns=2500000 parent_start_ns=10000 "
        "parent_hex=\"6e67696e7800\" ancestry_depth=%d ancestry_complete=%d",
        cases[i].depth, cases[i].complete);
    push_ebpf_trace_event(line, cases[i].trusted);
    EdrBehaviorRecord record;
    edr_behavior_from_slot(&captured, &record);
    assert(record.process_chain_depth == cases[i].expected_depth);
    assert(record.process_chain_depth_lower_bound == cases[i].expected_lower_bound);
    assert(record.process_chain_depth_observed == (uint8_t)(cases[i].trusted != 0));
    if (cases[i].expected_lower_bound) {
      assert(record.process_chain_depth_observed);
      assert(edr_behavior_source_field_truncated(&record, EDR_LINUX_DEPTH_LIMIT_MARKER));
    }
  }
  /* An old producer has generation keys but no ancestry snapshot. Keep its
   * original cache fallback eligible, rather than treating it as a failed walk. */
  push_ebpf_trace_event(
      "edr syscall=execve pid=42 ppid=41 start_ns=2500000 parent_start_ns=10000", 1);
  EdrBehaviorRecord record;
  edr_behavior_from_slot(&captured, &record);
  assert(record.process_chain_depth == 0);
  assert(!record.process_chain_depth_observed);
  const char *invalid[] = {
      "edr syscall=execve pid=42 ppid=42 start_ns=2500000 parent_start_ns=10000 ancestry_depth=81 ancestry_complete=1",
      "edr syscall=execve pid=42 ppid=41 start_ns=2500000 parent_start_ns=3500000 ancestry_depth=81 ancestry_complete=1",
      "edr syscall=execve pid=42 ppid=41 start_ns=999999999999999999 parent_start_ns=10000 ancestry_depth=81 ancestry_complete=1",
  };
  for (unsigned i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++) {
    push_ebpf_trace_event(invalid[i], 1);
    edr_behavior_from_slot(&captured, &record);
    assert(record.process_chain_depth == 0);
    assert(record.process_chain_depth_lower_bound == 0);
  }
  s_bus = saved_bus;
  s_boot_epoch_s = saved_boot_epoch;
}

static void check_file_writer(void) {
  const char *event =
      "{\"schema\":\"edr.linux.file_write.v1\",\"pid\":42,\"tid\":43,"
      "\"start_ns\":\"10000\",\"task_start_ns\":\"12000\",\"event_boot_ns\":\"14000\","
      "\"bytes\":55,\"operation\":\"writev\",\"dev\":\"2\",\"inode\":\"1733\","
      "\"path_hex\":\"2f7661722f7777772f612e70687000\",\"exe_name_hex\":\"6170616368653200\",\"complete\":true}";
  const char *ready = "{\"schema\":\"edr.linux.file_write.status.v1\",\"state\":\"ready\","
                      "\"cause\":\"ok\",\"events\":2,\"dropped\":0,\"scope_count\":1}";
  uint64_t saved_epoch = s_boot_epoch_s;
  s_boot_epoch_s = (edr_realtime_ns() - writer_boot_time_ns()) / UINT64_C(1000000000);
  unsigned before = captured_count;
  int core_ready = s_health.ebpf_loaded;
  push_ebpf_trace_event(event, 0);
  assert(captured_count == before);
  push_ebpf_trace_event(event, 1);
  assert(captured_count == before + 1 && captured.type == EDR_EVENT_FILE_WRITE);
  EdrBehaviorRecord r;
  edr_behavior_from_slot(&captured, &r);
  assert(r.pid == 42 && r.process_start_key == 10000 && r.process_creation_filetime_100ns);
  assert(!strcmp(r.process_name, "apache2") && !strcmp(r.file_path, "/var/www/a.php"));
  assert(!r.exe_path[0] && !strcmp(r.syscall_name, "writev") && r.syscall_result == 55 && r.syscall_success);
  assert(strstr(r.script_snippet, "linux_file_inode=1733") && strstr(r.script_snippet, "linux_writer_tid=43"));

  cJSON *unicode = cJSON_Parse(event);
  assert(cJSON_ReplaceItemInObjectCaseSensitive(unicode, "path_hex",
      cJSON_CreateString("2f7661722f7777772fe6b8ac20e8a9a62e70687000")));
  EdrEventSlot unicode_slot = {0};
  assert(writer_event_slot(unicode, &unicode_slot));
  edr_behavior_from_slot(&unicode_slot, &r);
  assert(!strcmp(r.file_path, "/var/www/測 試.php"));
  cJSON_Delete(unicode);

  static const struct { const char *key, *invalid; } bad[] = {
      {"complete","false"}, {"operation","\"open\""}, {"bytes","0"}, {"bytes","-9"},
      {"pid","0"}, {"start_ns","\"-1\""}, {"task_start_ns","\"5000\""}, {"dev","\"02\""},
      {"inode","\"18446744073709551616\""}, {"event_boot_ns","\"18446744073709551615\""},
      {"path_hex","\"2f61006200\""}, {"path_hex","\"2f2e2e2f6100\""}, {"path_hex","\"2fff00\""},
      {"path_hex","\"2ff490808000\""}, {"path_hex","\"2ff88880808000\""},
      {"path_hex","\"2f780a00\""}, {"path_hex","\"2f6162\""}, {"exe_name_hex","\"612f6200\""}
  };
  for (size_t i = 0; i < sizeof(bad)/sizeof(bad[0]); i++) {
    cJSON *copy = cJSON_Parse(event);
    assert(cJSON_ReplaceItemInObjectCaseSensitive(copy, bad[i].key, cJSON_Parse(bad[i].invalid)));
    char *line = cJSON_PrintUnformatted(copy);
    push_ebpf_trace_event(line, 1);
    assert(captured_count == before + 1);
    cJSON_free(line); cJSON_Delete(copy);
  }
  assert(!writer_wire_tokens_valid("{\"pid\":42.000000000000000000001}"));
  assert(!writer_wire_tokens_valid("{\"bytes\":55e0}"));
  assert(!writer_wire_tokens_valid("{\"bytes\":055}"));
  assert(!writer_wire_tokens_valid("{\"p\\u0069d\":42}"));
  cJSON *duplicate = cJSON_Parse(event);
  cJSON_AddNumberToObject(duplicate, "pid", 99);
  char *dup = cJSON_PrintUnformatted(duplicate);
  push_ebpf_trace_event(dup, 1);
  assert(captured_count == before + 1);
  cJSON_free(dup); cJSON_Delete(duplicate);

  writer_status_reset("awaiting_status");
  EdrLinuxFileWriterStatus state;
  push_ebpf_trace_event(ready, 0);
  writer_status_snapshot(&state);
  assert(!strcmp(state.cause, "awaiting_status"));
  push_ebpf_trace_event(ready, 1);
  writer_status_snapshot(&state);
  assert(!strcmp(state.state, "ready") && state.events == 2 && state.scope_count == 1);
  s_writer_status_ns = writer_boot_time_ns() - UINT64_C(30000000001);
  writer_status_snapshot(&state);
  assert(!strcmp(state.state, "degraded") && !strcmp(state.cause, "status_stale") && state.dropped_unknown);
  push_ebpf_trace_event("{\"schema\":\"edr.linux.file_write.status.v1\",\"state\":\"degraded\","
                        "\"cause\":\"stats_unavailable\",\"events\":3,\"dropped\":null,\"scope_count\":1}", 1);
  writer_status_snapshot(&state);
  assert(state.dropped_unknown && !strcmp(state.cause, "stats_unavailable") && state.events == 3);
  assert(s_health.ebpf_loaded == core_ready);
  s_boot_epoch_s = saved_epoch;
}

static void check_audit_ssh_sessions(void) {
  assert(setenv("EDR_LINUX_SECURITY_OBSERVATIONS", "1", 1) == 0);
  const uint64_t previous_boot = s_boot_epoch_s;
  s_boot_epoch_s = 1699999900;
  auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
  assert(au);
  auparse_set_escape_mode(au, AUPARSE_ESC_RAW);
  auparse_add_callback(au, audit_event_ready, NULL, NULL);
  const struct {
    const char *input;
    EdrEventType type;
    const char *kind;
  } cases[] = {
    {"type=USER_AUTH msg=audit(1700000000.001:1): pid=510 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct=\"audit-fixture\" exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=ssh res=failed'\n",
     EDR_EVENT_AUTH_FAILED, "ssh_failure"},
    {"type=USER_AUTH msg=audit(1700000000.002:2): pid=511 uid=0 auid=4294967295 ses=4294967295 msg='op=PAM:authentication acct=\"audit-fixture\" exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=ssh res=success'\n",
     0, NULL},
    {"type=USER_LOGIN msg=audit(1700000000.003:3): pid=511 uid=0 auid=1000 ses=0 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=/dev/pts/0 res=success'\n",
     EDR_EVENT_AUTH_LOGIN, "ssh_login"},
    {"type=USER_END msg=audit(1700000000.004:4): pid=511 uid=0 auid=1000 ses=0 msg='op=PAM:session_close acct=\"audit-fixture\" exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=ssh res=success'\n",
     EDR_EVENT_AUTH_LOGOUT, "ssh_end"},
    {"type=USER_LOGIN msg=audit(1700000000.005:5): pid=512 uid=0 auid=1000 ses=7 msg='op=login id=1000 exe=\"/usr/bin/login\" hostname=? addr=192.0.2.20 terminal=/dev/pts/0 res=success'\n",
     0, NULL},
    {"type=USER_LOGIN msg=audit(1700000000.006:6): pid=512 uid=0 auid=1000 ses=4294967295 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=ssh res=success'\n",
     0, NULL},
    {"type=USER_LOGIN msg=audit(1699999899.999:7): pid=512 uid=0 auid=1000 ses=7 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=192.0.2.20 terminal=ssh res=success'\n",
     0, NULL},
    {"type=USER_LOGIN msg=audit(1700000000.007:8): pid=512 uid=0 auid=1000 ses=7 msg='op=login id=1000 exe=\"/usr/sbin/sshd\" hostname=? addr=::ffff:127.0.0.1 terminal=ssh res=success'\n",
     0, NULL},
  };
  for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
    unsigned before = captured_count;
    assert(auparse_feed(au, cases[i].input, strlen(cases[i].input)) == 0 && auparse_flush_feed(au) == 0);
    assert(captured_count == before + (cases[i].type != 0));
    if (!cases[i].type) continue;
    EdrBehaviorRecord r;
    edr_behavior_from_slot(&captured, &r);
    assert(r.type == cases[i].type && (r.pid == 510 || r.pid == 511));
    assert(!strcmp(r.syscall_sensor, "auditd"));
    cJSON *j = cJSON_Parse(r.detection_context);
    assert(j && !strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(j, "kind")), cases[i].kind));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(j, "peer")), "192.0.2.20"));
    if (r.type == EDR_EVENT_AUTH_LOGIN)
      assert(cJSON_GetObjectItem(j, "session")->valueint == 0 && cJSON_GetObjectItem(j, "login_uid")->valueint == 1000);
    cJSON_Delete(j);

    strcpy(r.tenant_id, "fixture-tenant");
    strcpy(r.endpoint_id, "fixture-endpoint");
    uint8_t frame[8192];
    char reason[96];
    size_t n = edr_behavior_record_encode_protobuf(&r, frame, sizeof(frame));
    assert(n > 0 && edr_egress_frame_validate(frame, n, reason, sizeof(reason)));
    edr_v1_BehaviorEvent *decoded = calloc(1, sizeof(*decoded));
    assert(decoded);
    pb_istream_t stream = pb_istream_from_buffer(frame, n);
    assert(pb_decode(&stream, edr_v1_BehaviorEvent_fields, decoded));
    assert(!decoded->has_behavior_alert && !decoded->which_detail && !decoded->cmdline[0]);
    free(decoded);
  }
  unsigned before = captured_count;
  atomic_store(&s_auth_logon_anomaly_enabled, 0);
  assert(auparse_feed(au, cases[0].input, strlen(cases[0].input)) == 0 && auparse_flush_feed(au) == 0);
  assert(captured_count == before);
  atomic_store(&s_auth_logon_anomaly_enabled, 1);
  assert(unsetenv("EDR_LINUX_SECURITY_OBSERVATIONS") == 0);
  assert(auparse_feed(au, cases[0].input, strlen(cases[0].input)) == 0 && auparse_flush_feed(au) == 0);
  assert(captured_count == before + 1 && strstr((const char *)captured.data, "prov=linux_auth"));
  auparse_destroy(au);
  s_boot_epoch_s = previous_boot;
}

static void check_bpf_iouring_and_long_argv(void) {
  EdrBehaviorRecord rec;
  EdrDetectionDecision dec;
  cJSON *ctx, *ev_type, *engine, *sc;

  /* bpf(BPF_PROG_LOAD) success -> reportable driver_load with container metadata */
  push_ebpf_trace_event("edr syscall=bpf pid=501 exit=7 comm_hex=\"627066\" cgroup_id=12345 mnt_ns=4026532200 pid_ns=4026532201", 1);
  edr_behavior_from_slot(&captured, &rec);
  assert(rec.type == EDR_EVENT_DRIVER_LOAD);
  assert(strcmp(rec.syscall_name, "bpf") == 0);
  assert(rec.syscall_success_known && rec.syscall_success && rec.syscall_result_known && rec.syscall_result == 7);
  assert(rec.linux_cgroup_id == 12345ULL && rec.linux_mnt_ns == 4026532200U && rec.linux_pid_ns == 4026532201U);
  assert(edr_behavior_linux_syscall_reportable(&rec));
  edr_detection_decision_evaluate(&rec, &dec);
  ctx = cJSON_Parse(rec.detection_context);
  assert(ctx);
  ev_type = cJSON_GetObjectItemCaseSensitive(ctx, "event_type");
  assert(cJSON_IsString(ev_type) && strcmp(ev_type->valuestring, "driver_load") == 0);
  engine = cJSON_GetObjectItemCaseSensitive(ctx, "engine_evidence");
  sc = cJSON_GetObjectItemCaseSensitive(engine, "linux_syscall");
  assert(cJSON_IsObject(sc));
  assert(cJSON_GetObjectItemCaseSensitive(sc, "cgroup_id")->valuedouble == 12345.0);
  assert(cJSON_GetObjectItemCaseSensitive(sc, "mnt_ns")->valuedouble == 4026532200.0);
  assert(cJSON_GetObjectItemCaseSensitive(sc, "pid_ns")->valuedouble == 4026532201.0);
  cJSON_Delete(ctx);

  /* bpf(BPF_PROG_LOAD) failure -> NOT reportable */
  push_ebpf_trace_event("edr syscall=bpf pid=501 exit=-1 comm_hex=\"627066\"", 1);
  edr_behavior_from_slot(&captured, &rec);
  assert(rec.type == EDR_EVENT_DRIVER_LOAD && !edr_behavior_linux_syscall_reportable(&rec));

  /* io_uring_setup success -> reportable process_inject */
  push_ebpf_trace_event("edr syscall=io_uring_setup pid=501 exit=5 comm_hex=\"72696e67\"", 1);
  edr_behavior_from_slot(&captured, &rec);
  assert(rec.type == EDR_EVENT_PROCESS_INJECT);
  assert(strcmp(rec.syscall_name, "io_uring_setup") == 0);
  assert(rec.syscall_success_known && rec.syscall_success && rec.syscall_result == 5);
  assert(edr_behavior_linux_syscall_reportable(&rec));
  assert(!edr_behavior_is_injection_evidence(&rec));

  /* io_uring_setup failure -> NOT reportable */
  push_ebpf_trace_event("edr syscall=io_uring_setup pid=501 exit=-1 comm_hex=\"72696e67\"", 1);
  edr_behavior_from_slot(&captured, &rec);
  assert(rec.type == EDR_EVENT_PROCESS_INJECT && !edr_behavior_linux_syscall_reportable(&rec));

  /* execve with 200-byte argv preserved without source.cmdline truncation */
  char hex[401];
  for (int i = 0; i < 199; i++) {
    hex[i * 2] = '6';
    hex[i * 2 + 1] = '1'; /* 'a' */
  }
  hex[398] = '0';
  hex[399] = '0'; /* NUL terminator */
  hex[400] = '\0';
  char line[600];
  snprintf(line, sizeof(line), "edr syscall=execve pid=42 actor_len=2 actor_hex=\"7368\" argv_len=200 argv_hex=\"%s\"", hex);
  push_ebpf_trace_event(line, 1);
  assert(strstr((char *)captured.data, "source_truncated_fields=source.cmdline") == NULL);
  assert(strstr((char *)captured.data, "cmd=aaaa") != NULL);
}

int main(void) {

  EdrCollectorHealth reported;
  s_health.etw_or_inotify_enabled = s_health.auditd_running = 1;
  s_health.ebpf_loaded = s_health.security_audit_visible = 1;
  s_started = 0;
  assert(edr_collector_get_health(&reported) == 0);
  assert(!reported.etw_or_inotify_enabled && !reported.auditd_running);
  assert(!reported.ebpf_loaded && !reported.security_audit_visible);
  s_started = 1; s_ifd = 99;
  assert(edr_collector_get_health(&reported) == 0 && !reported.etw_or_inotify_enabled);
  atomic_store(&s_inotify_running, 1);
  assert(edr_collector_get_health(&reported) == 0 && reported.etw_or_inotify_enabled);
  atomic_store(&s_inotify_running, 0);
  s_started = 0; s_ifd = -1;
  check_sensor_source();
  EdrEventBus bus;
  memset(&bus, 0, sizeof(bus));
  s_bus = &bus;
  check_file_writer();
  check_audit_rotation();
  check_event("type=SYSCALL arch=c000003e syscall=311 success=yes exit=4294967297 "
              "a0=309 ppid=900 pid=501 uid=42 auid=1000 comm=\"fixture\" exe=\"/usr/bin/fixture\"",
              0, "process_vm_writev", 1, 1, INT64_C(4294967297), 777);
  check_event("type=SYSCALL arch=c00000b7 syscall=271 success=no exit=-13 "
              "a0=309 ppid=900 pid=501 comm=\"fixture\"", 0, "process_vm_writev", 1, 0, -13, 777);
  check_event("type=SYSCALL arch=c000003e syscall=319 success=yes exit=0 pid=501",
              0, "memfd_create", 1, 1, 0, 0);
  check_event("type=SYSCALL syscall=process_vm_writev a0=309 pid=501 "
              "comm=\"ignored success=yes exit=42 pid=999\"", 0, "process_vm_writev", 0, 0, 0, 777);
  check_event("type=SYSCALL syscall=memfd_create pid=501 exit=9223372036854775808",
              0, "memfd_create", 0, 0, 0, 0);
  check_event("edr syscall=process_vm_writev target_pid=777 pid=501 exit=4096 comm_hex=\"66 69 78 74 75 72 65 00\"",
              1, "process_vm_writev", 1, 1, 4096, 777);
  check_event("edr syscall=process_vm_writev pid=501 exit=-1 target_pid=777",
              1, "process_vm_writev", 1, 0, -1, 777);
  check_event("edr syscall=process_vm_writev pid=501 target_pid=777", 1, "process_vm_writev", 0, 0, 0, 777);
  check_event("edr syscall=memfd_create pid=501 exit=0 name_hex=\"66 64 0a 73 79 73 63 61 6c 6c 5f 73 75 63 63 65 73 73 3d 74 72 75 65\"",
              1, "memfd_create", 1, 1, 0, 0);
  assert(strstr((char *)captured.data, "memfd_name=fd_syscall_success=true\n"));
  check_event("edr syscall=memfd_create pid=501 ret=27 comm=\"connect process_vm_writev\"",
              1, "memfd_create", 1, 1, 27, 0);
  unsigned before = captured_count;
  push_ebpf_trace_event("edr comm=\"process_vm_writev\" pid=501", 0);
  assert(captured_count == before);

  /* inotify is object-only even if a watched path resembles a process record. */
  push_inotify_event(IN_CLOSE_WRITE, "/var/www/html/coverage.php");
  EdrBehaviorRecord object;
  edr_behavior_from_slot(&captured, &object);
  assert(object.type == EDR_EVENT_FILE_WRITE && !object.pid);
  assert(!object.process_name[0] && !object.exe_path[0]);
  assert(!strcmp(object.file_path, "/var/www/html/coverage.php"));
  check_audit_network_result("yes", 0, 3389u);
  check_audit_network_result("no", -EINPROGRESS, 5985u);
  check_audit_network_result("no", -ECONNREFUSED, 5986u);
  check_independent_exec_sources();
  check_audit_exec_user();
  check_legacy_audit_file_records();
  check_audit_canary_decision();
  check_audit_process_identity_projection();
  check_managed_audit_file_actor();
  check_recent_audit_publish(0, 0, 0);
  check_recent_audit_publish(1, 0, 0);
  check_recent_audit_publish(0, 1, 0);
  check_recent_audit_publish(0, 0, 1);
  check_linux_chain();
  test_exec_depth();
  check_audit_ssh_sessions();
  check_bpf_iouring_and_long_argv();
  puts("linux_syscall_evidence ok");
  return 0;
}
