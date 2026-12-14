/* Opt-in Windows lab probe. Include the real internal callbacks; never
 * start the Agent's ETW sessions or touch an existing bus or evidence DB. */
#include "../src/collector/collector_win.c"

/* Fresh refreshes the real tree at delivery. Prior supplies only the
 * observation before the script ran. Stale models the wrong generation
 * under the same PID, never a liveness witness for a synthetic tuple. */
typedef struct {
  HANDLE process;
  EdrLiveProcessGeneration actor;
  int refresh;
  volatile LONG failed;
} LabSource;

static uint64_t sample_alive(LabSource *source) {
  FILETIME now;
  GetSystemTimePreciseAsFileTime(&now);
  uint64_t t = ((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime;
  return WaitForSingleObject(source->process, 0) == WAIT_TIMEOUT ?
      (t - UINT64_C(116444736000000000)) * 100u : 0;
}

static DWORD WINAPI observe_script(EVT_SUBSCRIBE_NOTIFY_ACTION action, PVOID ctx, EVT_HANDLE event) {
  LabSource *s = ctx;
  if (action != EvtSubscribeActionDeliver || !event ||
      (s->refresh && edr_pt_cache_mark_alive_generation(s->actor.pid, s->actor.process_start_key,
                            s->actor.creation_filetime_100ns, sample_alive(s)) != 0)) {
    InterlockedExchange(&s->failed, 1);
    return ERROR_SUCCESS;
  }
  return edr_ps_4104_callback(action, NULL, event);
}

static int verify_parent(unsigned pid, LabSource *s, int stale) {
  EdrLiveProcessGeneration self;
  uint32_t owner;
  uint8_t state;
  FILETIME created, exited, kernel, user;
  if (!edr_process_generation_query_live(GetCurrentProcess(), &self, NULL, 0) ||
      !edr_process_parent_pid_query_live(GetCurrentProcess(), &self, &owner, &state, NULL, 0) ||
      owner != pid) return 0;
  s->process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, owner);
  if (!s->process || !edr_process_generation_query_live(s->process, &s->actor, NULL, 0) ||
      s->actor.pid != owner || !GetProcessTimes(s->process, &created, &exited, &kernel, &user) ||
      ((uint64_t)created.dwHighDateTime << 32 | created.dwLowDateTime) != s->actor.creation_filetime_100ns ||
      self.creation_filetime_100ns < s->actor.creation_filetime_100ns) return 0;
  uint64_t at = sample_alive(s);
  if (stale)
    return at && !edr_pt_cache_put_generation(owner, 0, "", "", "", "", at,
        s->actor.process_start_key ^ UINT64_C(0x10000), s->actor.creation_filetime_100ns - 10000000u);
  return at && !edr_pt_cache_put_generation(owner, 0, "", "", "", "", at,
                                            s->actor.process_start_key, s->actor.creation_filetime_100ns) &&
         !edr_pt_cache_mark_alive_generation(owner, s->actor.process_start_key, s->actor.creation_filetime_100ns, at);
}

/* Export the original identity and a commitment to the normalized bytes.
 * The host can reconstruct only this test's fixed ASCII template. Never
 * copy a script body, command line, or unrelated event to the report. */
static int report_behavior(const EdrBehaviorRecord *r) {
  char sha[65];
  size_t n = strlen(r->script_snippet);
  if (!n || !r->event_id[0] || r->ppid || r->process_name[0] ||
      r->cmdline[0] || r->powershell_script_block[0] || r->file_path[0] || r->exe_path[0] ||
      strspn(r->event_id, "0123456789abcdef-") != strlen(r->event_id) ||
      strspn(r->source_completeness, "ABCDEFGHIJKLMNOPQRSTUVWXYZ_") != strlen(r->source_completeness) ||
      strspn(r->source_truncated_fields, "abcdefghijklmnopqrstuvwxyz_.,") != strlen(r->source_truncated_fields) ||
      edr_sha256_hex((const uint8_t *)r->script_snippet, n, sha) != 0) return 0;
  printf("behavior=%s bytes=%zu sha=%s priority=%u generation_source=%s completeness=%s omissions=%s\n",
         r->event_id, n, sha, (unsigned)r->priority, r->process_generation_source,
         r->source_completeness, r->source_truncated_fields);
  return 1;
}

static int observe(unsigned parent, unsigned bytes, const char *digest, const char *mode, int shadow, int flow) {
  LabSource source = {0};
  source.refresh = !strcmp(mode, "fresh");
  const int prior = !strcmp(mode, "prior");
  wchar_t query[256];
  int result = 3;
  EVT_HANDLE sec = NULL, ps = NULL;
  EdrBehaviorRecord *r = calloc(1, sizeof(*r));
  if (!r) return 2;
  if (!verify_parent(parent, &source, !strcmp(mode, "stale"))) { fprintf(stderr, "callback parent verification failed\n"); goto done; }
  swprintf(query, 256, L"*[System[EventID=4688] and EventData[Data[@Name='ProcessId']='0x%x']]", parent);
  sec = EvtSubscribe(NULL, NULL, L"Security", query, NULL, NULL, edr_security_eventlog_callback,
                     EvtSubscribeToFutureEvents);
  if (!sec) { fprintf(stderr, "4688 subscription error=%lu\n", GetLastError()); goto done; }
  swprintf(query, 256, L"*[System[EventID=4104 and Execution[@ProcessID=%u]]]", parent);
  ps = EvtSubscribe(NULL, NULL, L"Microsoft-Windows-PowerShell/Operational", query, NULL, &source,
                    observe_script, EvtSubscribeToFutureEvents);
  if (!ps) { fprintf(stderr, "4104 subscription error=%lu\n", GetLastError()); goto done; }

  SYSTEM_INFO info;
  GetNativeSystemInfo(&info);
  puts("ready");
  printf("arch=%u\n", (unsigned)info.wProcessorArchitecture);
  if (shadow) printf("actor=%u key=%llu birth=%llu\n", parent,
                     (unsigned long long)source.actor.process_start_key,
                     (unsigned long long)source.actor.creation_filetime_100ns);
  fflush(stdout);
  DWORD started = GetTickCount();
  unsigned scripts = 0, children = 0;
  EdrEventSlot slot;
  char hash[96], length[64];
  snprintf(hash, sizeof(hash), "script_hash=%s", digest);
  snprintf(length, sizeof(length), "original_length=%u", bytes);
  while (GetTickCount() - started < 12000u) {
    if (!edr_event_bus_try_pop(s_bus, &slot)) { Sleep(10); continue; }
    edr_behavior_from_slot(&slot, r);
    if (r->type == EDR_EVENT_PROCESS_CREATE && r->is_security_4688) {
      /* The receiver's own 4688 may arrive after subscription. The driver
       * compares this PID and timestamp to the actual child and audit log. */
      const char *arg = strstr(r->cmdline, "--fixture-child");
      if (!arg) continue;
      if (shadow && (strncmp(arg, "--fixture-child ", 16) ||
                     strlen(arg + 16) != 32 || strspn(arg + 16, "0123456789abcdef") != 32)) continue;
      if (!r->pid || r->ppid != parent || r->event_time_ns <= 0 || r->process_start_key ||
          r->process_creation_filetime_100ns) {
        result = 4;
        goto done;
      }
      printf("process=%u time=%lld", r->pid, (long long)r->event_time_ns);
      if (shadow) printf(" tag=%s", arg + 16);
      putchar('\n');
      children++;
    }
    if (r->type == EDR_EVENT_SCRIPT_POWERSHELL) {
      if (bytes == 512u) {
        /* Complete single-part records have no collector-added script_hash. */
        char actual[65];
        if (strlen(r->script_snippet) <= bytes || r->script_snippet[bytes] != ' ' ||
            edr_sha256_hex((const uint8_t *)r->script_snippet, bytes, actual) != 0 ||
            strcmp(actual, digest)) continue;
      } else if (!strstr((char *)slot.data, hash)) continue;
      const char *scope = bytes > 65536u ? "script_hash_scope=retained" : "script_hash_scope=full";
      const int verified = source.refresh || (prior && bytes <= 65536u);
      if (r->pid != parent || r->event_time_ns <= 0 ||
          r->process_start_key != (verified ? source.actor.process_start_key : 0u) ||
          r->process_creation_filetime_100ns != (verified ? source.actor.creation_filetime_100ns : 0u) ||
          strcmp(r->process_generation_source, verified ? "process_tree_cache_verified" : "ps4104_unverified")) {
        result = 5; goto done;
      }
      if (prior) {
        uint64_t key, birth;
        if (edr_pt_cache_generation_verified_at(parent, (uint64_t)r->event_time_ns, &key, &birth) != -2 ||
            key || birth) { result = 11; goto done; }
      }
      if (!strstr(r->script_snippet, length) ||
          (bytes == 512u ? (strstr(r->script_snippet, "script_hash=") || r->source_truncated_fields[0]) :
           (!strstr(r->script_snippet, hash) || !strstr(r->script_snippet, scope) ||
            !strstr(r->source_truncated_fields, "source.xml_bounded")))) {
        result = 6;
        goto done;
      }
      printf("script=%u time=%lld\n", bytes, (long long)r->event_time_ns);
      if (shadow) {
        const char *block = strstr(r->script_snippet, "scriptblock_id=");
        if (!block || (block != r->script_snippet && block[-1] != ' ')) { result = 9; goto done; }
        block += strlen("scriptblock_id=");
        if (strspn(block, "0123456789abcdefABCDEF-") != 36 || (block[36] && block[36] != ' ') ||
            strstr(block, "scriptblock_id=")) { result = 9; goto done; }
        printf("block=%.36s\n", block);
        printf("generation=%llu birth=%llu\n", (unsigned long long)r->process_start_key,
               (unsigned long long)r->process_creation_filetime_100ns);
        if (flow && !report_behavior(r)) { result = 10; goto done; }
      }
      scripts++;
    }
    if (scripts && children >= (shadow ? 2u : 1u)) break;
  }
  result = scripts == 1 && children == (shadow ? 2u : 1u) ? 0 : 7;
done:
  if (sec) EvtClose(sec);
  if (ps) EvtClose(ps);
  if (source.failed) result = 8;
  if (source.process) CloseHandle(source.process);
  if (result) fprintf(stderr, "callback result=%d received_4688=%llu completed_4104=%llu\n", result,
                       (unsigned long long)s_health.security_4688_received, (unsigned long long)s_health.ps_4104_received);
  free(r);
  return result;
}

int main(int argc, char **argv) {
  if (argc == 2 && !strcmp(argv[1], "--fixture-child")) return 0;
  if (argc == 3 && !strcmp(argv[1], "--fixture-child") &&
      strlen(argv[2]) == 32 && strspn(argv[2], "0123456789abcdef") == 32) return 0;
  int flow = argc == 6 && !strcmp(argv[5], "--native-flow");
  int shadow = flow || (argc == 6 && !strcmp(argv[5], "--shadow"));
  if ((argc != 5 && !shadow) || (strcmp(argv[4], "fresh") && strcmp(argv[4], "stale") &&
      (shadow || strcmp(argv[4], "prior"))) ||
      strlen(argv[3]) != 64u || strspn(argv[3], "0123456789abcdef") != 64u) return 2;
  unsigned parent = (unsigned)strtoul(argv[1], NULL, 10), bytes = (unsigned)strtoul(argv[2], NULL, 10);
  if (!parent || (bytes != 6144 && bytes != 73728 && !((flow || !shadow) && bytes == 512)) ||
      getenv("EDR_COLLECTOR_ADMIT_ALL")) return 2;
  s_bus = edr_event_bus_create(32);
  if (!s_bus) return 2;
  edr_pt_cache_init();
  edr_ps_4104_init();
  int rc = observe(parent, bytes, argv[3], argv[4], shadow, flow);
  edr_ps4104_reassembler_shutdown(&s_ps4104_reassembler);
  edr_pt_cache_shutdown();
  edr_event_bus_destroy(s_bus);
  return rc;
}
