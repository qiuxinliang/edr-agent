#include "ps4104_reassembler.h"
#include "edr/behavior_record.h"
#include <assert.h>
#if defined(_WIN32)
#include "ps4104_generation_win.h"
#include <fcntl.h>
#include <io.h>
#endif

static int part_with_path(EdrPs4104Reassembler *r, const char *channel, uint32_t pid,
                          const char *id, unsigned number, unsigned total, const char *text,
                          const char *path, uint64_t ts, EdrEventSlot *slot) {
  size_t cap = strlen(text) + strlen(id) + (path ? strlen(path) : 0u) + 512u;
  char *xml = malloc(cap);
  assert(xml);
  int n = snprintf(xml, cap,
      "<Event><System><Channel>%s</Channel><Execution ProcessID='%u'/></System>"
      "<EventData><Data Name='MessageNumber'>%u</Data><Data Name='MessageTotal'>%u</Data>"
      "<Data Name='ScriptBlockId'>%s</Data><Data Name='ScriptBlockText'>%s</Data>"
      "%s%s%s</EventData></Event>", channel, pid, number, total, id, text,
      path ? "<Data Name='Path'>" : "", path ? path : "", path ? "</Data>" : "");
  assert(n > 0 && (size_t)n < cap);
  int rc = edr_ps4104_process_xml(r, xml, ts, ts, slot);
  free(xml);
  return rc;
}

static int part(EdrPs4104Reassembler *r, const char *channel, uint32_t pid,
                const char *id, unsigned number, unsigned total, const char *text,
                uint64_t ts, EdrEventSlot *slot) {
  return part_with_path(r, channel, pid, id, number, total, text, NULL, ts, slot);
}

static void test_sources(void) {
  const char *ps = "Microsoft-Windows-PowerShell/Operational";
  const char *core = "PowerShellCore/Operational";
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  assert(part(&r, ps, 10, "same", 1, 2, "L1", 1, &slot) == 0);
  assert(part(&r, core, 10, "same", 2, 2, "C2", 2, &slot) == 0);
  assert(part(&r, ps, 20, "same", 2, 2, "P2", 3, &slot) == 0);
  assert(part(&r, ps, 10, "same", 2, 2, "L2", 4, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=L1L2"));
  assert(strstr((const char *)slot.data, "process_generation_source=ps4104_unverified"));
  assert(!strstr((const char *)slot.data, "process_start_key="));
  assert(part(&r, core, 10, "same", 1, 2, "C1", 5, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=C1C2"));
  assert(part(&r, ps, 20, "same", 1, 2, "P1", 6, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=P1P2"));
  edr_ps4104_reassembler_shutdown(&r);
}

static void generation(EdrPs4104Source *source, uint64_t ts) {
  if (ts < 10u) return;
  source->start_key = ts / 10u;
  source->creation_time = ts / 10u + 100u;
}

static void test_generations_and_conflicts(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  r.resolve_generation = generation;
  assert(part(&r, "ps", 10, "a", 1, 2, "unverified", 2, &slot) == 0);
  assert(part(&r, "ps", 10, "a", 2, 2, "old", 10, &slot) == 0);
  assert(part(&r, "ps", 10, "a", 1, 2, "new", 20, &slot) == 0);
  assert(part(&r, "ps", 10, "a", 2, 2, "2", 21, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=new2"));
  assert(strstr((const char *)slot.data, "process_start_key=2\n"));
  assert(strstr((const char *)slot.data, "process_creation_filetime_100ns=102\n"));
  assert(part(&r, "ps", 10, "a", 1, 2, "1", 11, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=1old"));
  assert(part(&r, "ps", 10, "b", 1, 2, "x", 30, &slot) == 0);
  assert(part(&r, "ps", 10, "b", 1, 2, "x", 31, &slot) == 0);
  assert(part(&r, "ps", 10, "b", 1, 2, "y", 32, &slot) == -2);
  assert(part(&r, "ps", 10, "b", 2, 2, "z", 33, &slot) == -2);
  assert(part(&r, "ps", 10, "c", 1, 2, "x", 34, &slot) == 0);
  assert(part(&r, "ps", 10, "c", 2, 3, "y", 35, &slot) == -2);
  assert(part(&r, "ps", 10, "single", 1, 2, "x", 35, &slot) == 0);
  assert(part(&r, "ps", 10, "single", 1, 1, "y", 36, &slot) == -2);
  assert(part(&r, "ps", 10, "single", 2, 2, "z", 37, &slot) == -2);
  assert(r.fragment_conflicts == 3u);
  assert(part(&r, "ps", 10, "reused", 1, 2, "old", 35, &slot) == 0);
  assert(part(&r, "ps", 10, "reused", 1, 1, "new", 40, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=new"));
  assert(part(&r, "ps", 10, "reused", 2, 2, "2", 38, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=old2"));
  assert(part(&r, "ps", 0, "d", 1, 2, "x", 36, &slot) < 0);
  assert(part(&r, "ps", 10, "d", 0, 2, "x", 37, &slot) < 0);
  char overlong[98];
  memset(overlong, 'A', sizeof(overlong) - 1u);
  overlong[sizeof(overlong) - 1u] = 0;
  assert(part(&r, "ps", 10, overlong, 1, 2, "x", 38, &slot) < 0);
  assert(part(&r, overlong, 10, "d", 1, 2, "x", 39, &slot) < 0);
  edr_ps4104_reassembler_shutdown(&r);
}

static unsigned proofs;
static void prove_one(EdrPs4104Source *source, uint64_t ts) {
  assert(source->pid == 10 && ts && !source->start_key && !source->creation_time);
  ++proofs;
  source->start_key = 1;
  source->creation_time = 101;
}

static void test_single_proof(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  r.resolve_generation = generation;
  r.prove_single = prove_one;
  assert(part(&r, "ps", 10, "no-time", 1, 1, "x", 0, &slot) == 1);
  assert(!slot.ps4104_single.start_key);
  assert(part(&r, "ps", 10, "verified", 1, 1, "x", 20, &slot) == 1);
  assert(slot.ps4104_single.start_key == 2 && !proofs);
  assert(part(&r, "ps", 10, "prior", 1, 1, "x", 1, &slot) == 1);
  assert(slot.ps4104_single.start_key == 1 && slot.ps4104_single.creation_filetime_100ns == 101);
  assert(!r.slots && proofs == 1);
  /* Two out-of-order, unverified parts must complete without borrowing
   * the handle proof of an unrelated single-record event. */
  assert(part(&r, "ps", 10, "parts", 2, 2, "b", 4, &slot) == 0);
  assert(part(&r, "ps", 10, "parts", 1, 2, "a", 3, &slot) == 1);
  assert(strstr((const char *)slot.data, "script=ab") &&
         strstr((const char *)slot.data, "process_generation_source=ps4104_unverified"));
  assert(proofs == 1);
  /* Reject same-block collisions both before and after the late proof. */
  assert(part(&r, "ps", 10, "unknown", 1, 2, "a", 3, &slot) == 0);
  assert(part(&r, "ps", 10, "unknown", 1, 1, "b", 4, &slot) == -2);
  assert(proofs == 1);
  assert(part(&r, "ps", 10, "known", 1, 2, "a", 10, &slot) == 0);
  assert(part(&r, "ps", 10, "known", 1, 1, "b", 8, &slot) == -2);
  assert(part(&r, "ps", 10, "known", 2, 2, "c", 11, &slot) == -2);
  assert(proofs == 2 && r.fragment_conflicts == 2);
  edr_ps4104_reassembler_shutdown(&r);
}

static void prove_fragment(EdrPs4104Source *source, uint64_t ts) {
  assert(!source->start_key && !source->creation_time);
  if (ts != 7) generation(source, ts + 10);
}

static void test_original_ticket(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  EdrBehaviorRecord *br = calloc(1, sizeof(*br));
  assert(br);
  edr_ps4104_reassembler_init(&r);
  r.prove_single = prove_fragment;
  r.stage_original = edr_behavior_stage_ps4104;
  assert(part(&r, "ps", 10, "raw", 1, 2, "# &amp;\r\n", 1, &slot) == 0);
  assert(part(&r, "ps", 10, "raw", 2, 2, "b", 3, &slot) == 1);
  assert(slot.ps4104_single.original_ticket && slot.ps4104_single.start_key == 1);
  br->ps4104_ticket = slot.ps4104_single.original_ticket;
  br->pid = 10;
  br->type = EDR_EVENT_SCRIPT_POWERSHELL;
  strcpy(br->process_generation_source, "process_tree_cache_verified");
  br->process_start_key = 1;
  br->process_creation_filetime_100ns = 101;
  br->event_time_ns = 3;
  uint64_t first = 0;
  size_t len = 0;
  char *raw = edr_behavior_copy_ps4104(br, &first, &len);
  assert(raw && first == 1 && len == 6 && !strcmp(raw, "# &\r\nb"));
  free(raw);
  br->event_time_ns++;
  assert(!edr_behavior_copy_ps4104(br, &first, &len));
  br->event_time_ns--;
  br->process_creation_filetime_100ns++;
  assert(!edr_behavior_copy_ps4104(br, &first, &len));
  br->process_creation_filetime_100ns--;
  edr_behavior_release_ps4104(br->ps4104_ticket);
  assert(!edr_behavior_copy_ps4104(br, &first, &len));
  free(br);
  /* Each endpoint of an unverified group must be proved independently.
   * A different lifetime or partial proof cannot attest an original. */
  assert(part(&r, "ps", 10, "partial", 1, 2, "x", 6, &slot) == 0);
  assert(part(&r, "ps", 10, "partial", 2, 2, "y", 7, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  assert(part(&r, "ps", 10, "changed", 1, 2, "x", 8, &slot) == 0);
  assert(part(&r, "ps", 10, "changed", 2, 2, "y", 10, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  assert(part(&r, "ps", 10, "ambiguous", 1, 1, "x</Data><Data Name=\"ScriptBlockText\">y", 11, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  assert(part(&r, "ps", 10, "bad", 1, 1, "x&unknown;", 12, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  assert(part(&r, "ps", 10, "bad-two", 1, 2, "&unknown;", 13, &slot) == 0);
  assert(part(&r, "ps", 10, "bad-two", 2, 2, "y", 14, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  char *long_text = malloc(EDR_PS4104_MAX_BYTES + 2u);
  assert(long_text);
  memset(long_text, 'X', EDR_PS4104_MAX_BYTES + 1u);
  long_text[EDR_PS4104_MAX_BYTES + 1u] = 0;
  assert(part(&r, "ps", 10, "long", 1, 1, long_text, 15, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  long_text[EDR_PS4104_MAX_BYTES] = 0;
  assert(part(&r, "ps", 10, "limit", 1, 1, long_text, 16, &slot) == 1);
  assert(slot.ps4104_single.original_ticket);
  edr_behavior_release_ps4104(slot.ps4104_single.original_ticket);
  free(long_text);
  assert(!edr_behavior_stage_ps4104(10, 1, 101, 1, 1, "a\0b", 3));
  uint32_t tickets[16];
  for (size_t i = 0; i < 16; ++i) {
    tickets[i] = edr_behavior_stage_ps4104(10, 1, 101, 1, 1, "x", 1);
    assert(tickets[i]);
  }
  assert(!edr_behavior_stage_ps4104(10, 1, 101, 1, 1, "y", 1));
  edr_behavior_release_ps4104(tickets[0]);
  uint32_t next = edr_behavior_stage_ps4104(10, 1, 101, 1, 1, "z", 1);
  assert(next && next != tickets[0]);
  for (size_t i = 0; i < 16; ++i) edr_behavior_release_ps4104(tickets[i]);
  edr_behavior_release_ps4104(next);
  edr_ps4104_reassembler_shutdown(&r);
}

#ifdef _WIN32
/* Use the real Windows handle and tree. The only tree observation precedes
 * both events. Neither the single nor multipart proof may extend it. */
static void test_live_generation(void) {
  EdrLiveProcessGeneration self = {0};
  assert(edr_process_generation_query_live(GetCurrentProcess(), &self, NULL, 0));
  assert(self.pid == GetCurrentProcessId() && self.process_start_key && self.creation_filetime_100ns);
  uint64_t birth_ns = (self.creation_filetime_100ns - UINT64_C(116444736000000000)) * 100u;
  edr_pt_cache_init();
  assert(!edr_pt_cache_put_generation(self.pid, 0, "", "", "", "", birth_ns,
                                     self.process_start_key, self.creation_filetime_100ns));
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  edr_ps4104_bind_windows(&r);
  FILETIME now;
  GetSystemTimePreciseAsFileTime(&now);
  uint64_t t = ((((uint64_t)now.dwHighDateTime << 32) | now.dwLowDateTime) -
                UINT64_C(116444736000000000)) * 100u;
  assert(t > birth_ns);
  Sleep(2);
  uint64_t key = 0, birth = 0;
  assert(edr_pt_cache_generation_verified_at(self.pid, t, &key, &birth) == -2 && !key && !birth);
  for (unsigned n = 1; n <= 2; ++n) {
    for (unsigned i = 1; i <= n; ++i) {
      assert(part(&r, "Microsoft-Windows-PowerShell/Operational", self.pid,
                  n == 1 ? "single" : "multi", i, n, "# test", t + i, &slot) == (i == n));
    }
    assert(slot.ps4104_single.original_ticket && slot.ps4104_single.start_key == self.process_start_key &&
           slot.ps4104_single.creation_filetime_100ns == self.creation_filetime_100ns);
    edr_behavior_release_ps4104(slot.ps4104_single.original_ticket);
    assert(edr_pt_cache_generation_verified_at(self.pid, t + n, &key, &birth) == -2 && !key && !birth);
  }
  edr_pt_cache_shutdown();
  assert(part(&r, "ps", self.pid, "no-tree", 1, 1, "# test", t, &slot) == 1);
  assert(!slot.ps4104_single.original_ticket);
  edr_ps4104_reassembler_shutdown(&r);
}
#endif

static void test_limits(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  assert(part(&r, "ps", 10, "cap", 1, 129, "x", 1, &slot) < 0);
  assert(!r.slots);
  for (unsigned i = 0; i < 128; i++)
    assert(part(&r, "ps", 10, "cap", 128-i, 128, "x", i, &slot) == (i == 127));
  assert(strstr((const char *)slot.data, "original_length=128"));
  for (unsigned i = 0; i < 17; i++) {
    assert(part(&r, "ps", i+1, "id", 1, 2, "x", i+200, &slot) == 0);
    assert(r.capacity_evictions == (i == 16));
  }
  assert(part(&r, "ps", 2, "id", 1, 2, "x", 200 + EDR_PS4104_TTL_NS, &slot) == 0);
  assert(r.ttl_evictions == 0u);
  assert(part(&r, "ps", 2, "id", 2, 2, "z", 201 + EDR_PS4104_TTL_NS, &slot) == 0);
  assert(r.ttl_evictions == 1u);
  edr_ps4104_reassembler_shutdown(&r);
}

static void test_paths(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  r.resolve_generation = generation;
  const char *a = "C:\\a.txt", *b = "C:\\b.txt";
  char oversized[1026], limit[1024];
  memset(oversized, 'x', sizeof(oversized));
  memcpy(oversized + 1022, "\xe4\xb8\xad", 4u);
  memset(limit, 'x', sizeof(limit) - 1u);
  limit[sizeof(limit) - 1u] = 0;
  const char *pairs[][2] = {
      {a, a}, {a, b}, {a, NULL}, {a, ""}, {NULL, NULL}, {a, oversized}};
  for (size_t i = 0; i < sizeof(pairs) / sizeof(pairs[0]); ++i) {
    EdrEventSlot forward;
    for (unsigned reverse = 0; reverse < 2; ++reverse) {
      for (unsigned k = 0; k < 2; ++k) {
        unsigned idx = k ^ reverse;
        assert(part_with_path(&r, "ps", 10, "paths", idx + 1u, 2,
            idx ? "TAIL" : "#HEAD", pairs[i][idx], 20, &slot) == (int)k);
      }
      const char *data = (const char *)slot.data;
      assert(strstr(data, "\nscript=#HEADTAIL\n"));
      if (!i) assert(strstr(data, "\npath=C:\\a.txt\n"));
      else assert(!strstr(data, "\npath="));
      if (!reverse) forward = slot;
      else assert(!strcmp((const char *)forward.data, data));
    }
  }
  /* An identical replay cannot silently change or restore attribution. */
  assert(part_with_path(&r, "ps", 10, "again", 1, 2, "#", a, 20, &slot) == 0);
  assert(part_with_path(&r, "ps", 10, "again", 1, 2, "#", b, 20, &slot) == 0);
  assert(part_with_path(&r, "ps", 10, "again", 2, 2, "!", a, 20, &slot) == 1);
  assert(!strstr((const char *)slot.data, "\npath=") && !r.fragment_conflicts);

  const char *bad[] = {"C:\\a</Data><Data Name='Path'>C:\\b", "C:\\a\r\nb",
                       "C:\\unresolved&#65;", "C:\\cut\xe4\xb8"};
  for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
    assert(part_with_path(&r, "ps", 10, "bad", 1, 1, "#ok", bad[i], 20, &slot) == 1);
    assert(!strstr((const char *)slot.data, "\npath="));
    assert(strstr((const char *)slot.data, "\nscript=#ok\n"));
  }
  /* This text fits without a path. Withholding a cut path must not promote
   * an otherwise truncated preview to a complete text candidate. */
  char body[3201];
  memset(body, 'x', sizeof(body) - 1u);
  body[sizeof(body) - 1u] = 0;
  assert(part(&r, "ps", 10, "len", 1, 1, body, 20, &slot) == 1);
  assert(!strstr((const char *)slot.data, "\nsource_truncated="));
  EdrEventSlot valid;
  assert(part_with_path(&r, "ps", 10, "len", 1, 1, body, limit, 20, &valid) == 1);
  assert(strstr((const char *)valid.data, limit));
  assert(part_with_path(&r, "ps", 10, "len", 1, 1, body, oversized, 20, &slot) == 1);
  const char *data = (const char *)slot.data;
  assert(!strstr(data, "\npath=") && strstr(data, "\nsource_truncated=1\n"));
  const char *expected = strstr((const char *)valid.data, "\nscript_hash=");
  assert(expected && strstr(data, expected));
  edr_ps4104_reassembler_shutdown(&r);
}

static void test_unretained_replays(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  size_t cap = EDR_PS4104_MAX_BYTES;
  char *wide = malloc(2u * cap + 1u);
  assert(wide);
  memset(wide, 'x', cap + 1u);
  wide[cap + 1u] = 0;
  /* The first piece pushes the entire second one out of the prefix. */
  assert(part(&r, "ps", 10, "evicted", 2, 3, "TAILA", 1, &slot) == 0);
  assert(part(&r, "ps", 10, "evicted", 1, 3, wide, 2, &slot) == 0);
  assert(part(&r, "ps", 10, "evicted", 2, 3, "TAILA", 3, &slot) == 0);
  assert(part(&r, "ps", 10, "evicted", 2, 3, "TAILB", 4, &slot) == -2);
  assert(part(&r, "ps", 10, "evicted", 3, 3, "!", 5, &slot) == -2);
  /* The changed byte is beyond even the per-fragment decode buffer. */
  assert(part(&r, "ps", 10, "wide", 1, 2, wide, 6, &slot) == 0);
  assert(part(&r, "ps", 10, "wide", 1, 2, wide, 7, &slot) == 0);
  wide[cap] = 'b';
  assert(part(&r, "ps", 10, "wide", 1, 2, wide, 8, &slot) == -2);
  assert(part(&r, "ps", 10, "wide", 2, 2, "!", 9, &slot) == -2);
  /* Matching both ends does not establish equality of the discarded middle. */
  memset(wide + cap, 'x', cap);
  wide[2u * cap] = 0;
  assert(part(&r, "ps", 10, "middle", 1, 2, wide, 10, &slot) == 0);
  wide[cap + 1024u] = 'b';
  assert(part(&r, "ps", 10, "middle", 1, 2, wide, 11, &slot) == -2);
  assert(r.fragment_conflicts == 3u);

  /* A direct prefix-only caller cannot prove an identical retransmission. */
  EdrPs4104Source source = {0};
  source.pid = 10;
  EdrPs4104Assembled out;
  assert(edr_ps4104_reassembler_ingest(&r, &source, "partial", 1, 2,
      wide, cap, cap + 1u, 10, &out) == 0);
  assert(edr_ps4104_reassembler_ingest(&r, &source, "partial", 1, 2,
      wide, cap, cap + 1u, 11, &out) == -2);
  free(wide);
  edr_ps4104_reassembler_shutdown(&r);
}

typedef struct {
  EdrPs4104Reassembler *r;
  const char *text;
  int result;
} Replay;

#if defined(_WIN32)
static DWORD WINAPI concurrent_part(void *arg) {
#else
static void *concurrent_part(void *arg) {
#endif
  Replay *job = (Replay *)arg;
  EdrEventSlot slot;
  job->result = part(job->r, "ps", 10, "race", 2, 3, job->text, 2, &slot);
  return 0;
}

static void test_replay_lifetime(void) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  char *wide = malloc(EDR_PS4104_MAX_BYTES + 1u);
  assert(wide);
  memset(wide, 'x', EDR_PS4104_MAX_BYTES);
  wide[EDR_PS4104_MAX_BYTES] = 0;
  assert(part(&r, "ps", 10, "race", 1, 3, wide, 1, &slot) == 0);
  free(wide);
  Replay jobs[2] = {{&r, "TAILA", -1}, {&r, "TAILB", -1}};
#if defined(_WIN32)
  HANDLE threads[2];
  for (unsigned i = 0; i < 2; ++i) {
    threads[i] = CreateThread(NULL, 0, concurrent_part, &jobs[i], 0, NULL);
    assert(threads[i]);
  }
  assert(WaitForMultipleObjects(2, threads, TRUE, 5000) == WAIT_OBJECT_0);
  for (unsigned i = 0; i < 2; ++i) CloseHandle(threads[i]);
#else
  pthread_t threads[2];
  for (unsigned i = 0; i < 2; ++i)
    assert(pthread_create(&threads[i], NULL, concurrent_part, &jobs[i]) == 0);
  for (unsigned i = 0; i < 2; ++i) assert(pthread_join(threads[i], NULL) == 0);
#endif
  assert((jobs[0].result == 0 && jobs[1].result == -2) ||
         (jobs[0].result == -2 && jobs[1].result == 0));
  assert(part(&r, "ps", 10, "race", 3, 3, "!", 3, &slot) == -2);
  /* A new out-of-order block at expiry must not reuse the stale digest
   * or count its eviction twice during the out-of-lock hash. */
  uint64_t now = 2u + EDR_PS4104_TTL_NS;
  assert(part(&r, "ps", 10, "race", 2, 3, "fresh", now, &slot) == 0);
  assert(r.ttl_evictions == 1u && r.fragment_conflicts == 1u);
  assert(part(&r, "ps", 10, "race", 1, 3, "#", now + 1u, &slot) == 0);
  assert(part(&r, "ps", 10, "race", 3, 3, "!", now + 2u, &slot) == 1);
  assert(strstr((const char *)slot.data, "\nscript=#fresh!\n"));
  /* A valid replay must not extend an unfinished block's lifetime. */
  assert(part(&r, "ps", 10, "ttl", 2, 2, "old", now + 3u, &slot) == 0);
  now += EDR_PS4104_TTL_NS;
  assert(part(&r, "ps", 10, "ttl", 2, 2, "old", now + 2u, &slot) == 0);
  assert(part(&r, "ps", 10, "ttl", 2, 2, "new", now + 3u, &slot) == 0);
  assert(r.ttl_evictions == 2u && r.fragment_conflicts == 1u);
  assert(part(&r, "ps", 10, "ttl", 1, 2, "#", now + 4u, &slot) == 1);
  assert(strstr((const char *)slot.data, "\nscript=#new\n"));
  edr_ps4104_reassembler_shutdown(&r);
}

/* A single XML record can attest to bytes beyond its preview. Changing
 * only the tail must affect the text digest, adding a path must not. */
static void test_single_digest(size_t bytes) {
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  char *text = malloc(bytes + 1u);
  assert(text);
  memset(text, 'x', bytes);
  memcpy(text, "#HEAD", 5u);
  for (size_t i = 5u; i + 3u <= bytes - 5u; i += 3u)
    memcpy(text + i, "\xe4\xb8\xad", 3u);
  memcpy(text + bytes - 5u, "TAILA", 6u);
  for (int i = 0; i < 3; ++i) {
    const char *path = i ? "C:\\lab\\inert&amp;notes.txt" : NULL;
    if (i == 2) text[bytes - 1u] = 'B';
    assert(part_with_path(&r, "ps", 10, "single", 1, 1, text, path, 20, &slot) == 1);
    const char *data = (const char *)slot.data;
    assert(path ? strstr(data, "\npath=C:\\lab\\inert&notes.txt\n") != NULL
                : strstr(data, "\npath=") == NULL);
    assert(!strstr(data, "\nsha256="));
    char hash[65], field[100];
    edr_sha256_hex((const uint8_t *)text, bytes, hash);
    snprintf(field, sizeof(field), "\nscript_hash=%s\n", hash);
    assert(strstr(data, field) && strstr(data, "\nscript_hash_scope=full\n"));
    snprintf(field, sizeof(field), "\noriginal_length=%zu\n", bytes);
    assert(strstr(data, field) && strstr(data, "\nsource_truncated=1\n"));
    const char *preview = strstr(data, "\nscript=");
    assert(preview);
    preview += strlen("\nscript=");
    size_t n = strcspn(preview, "\n");
    assert(n >= 8u && n < bytes && !memcmp(preview, text, n));
    assert((n - 5u) % 3u == 0u);
  }
  free(text);
  edr_ps4104_reassembler_shutdown(&r);
}

static void test_prefix(size_t bytes, int utf8) {
  const char *orders[] = {"123", "132", "213", "231", "312", "321"};
  const size_t first = bytes / 3u;
  size_t len[] = {first, first, bytes - first * 2u};
  char *text = malloc(bytes + 1u);
  assert(text);
  for (unsigned i = 0; i < 3; i++) memset(text + first * i, 'A' + i, len[i]);
  text[bytes] = 0;
  size_t retained = bytes < 65536u ? bytes : 65536u;
  if (utf8) {
    memcpy(text + 65534u, "\xe4\xb8\xad", 3u);
    retained = 65534u;
  }
  char hash[65], field[100];
  edr_sha256_hex((const uint8_t *)text, retained, hash);
  snprintf(field, sizeof(field), "script_hash=%s", hash);
  EdrPs4104Reassembler r;
  edr_ps4104_reassembler_init(&r);
  for (unsigned j = 0; j < 6; ++j) {
    EdrEventSlot slot;
    for (unsigned k = 0; k < 3; ++k) {
      unsigned i = (unsigned)(orders[j][k] - '1');
      size_t end = first * i + len[i];
      char save = text[end];
      text[end] = 0;
      assert(part(&r, "ps", 10, "test", i + 1, 3, text + first * i,
                  j * 3u + k, &slot) == (k == 2));
      text[end] = save;
    }
    assert(strstr((const char *)slot.data, field));
    assert(strstr((const char *)slot.data, bytes <= 65536u ?
                  "script_hash_scope=full" : "script_hash_scope=retained"));
    snprintf(field, sizeof(field), "original_length=%zu", bytes);
    assert(strstr((const char *)slot.data, field));
    snprintf(field, sizeof(field), "script_hash=%s", hash);
  }
  edr_ps4104_reassembler_shutdown(&r);
  free(text);
}

/* Opt-in lab probe. The PowerShell driver selects only its own marker and
 * sends length-prefixed UTF-8 EventLog XML. Never print the script or XML. */
static int native_xml(int argc, char **argv) {
  if (argc != 6) return 2;
  unsigned pid = (unsigned)strtoul(argv[2], NULL, 10);
  unsigned count = (unsigned)strtoul(argv[3], NULL, 10);
  unsigned bytes = (unsigned)strtoul(argv[4], NULL, 10);
  if (!pid || !count || count > EDR_PS4104_MAX_FRAGS_PER_SLOT ||
      !bytes || strlen(argv[5]) != 64u) return 2;
#if defined(_WIN32)
  if (_setmode(_fileno(stdin), _O_BINARY) < 0) return 2;
#endif
  EdrPs4104Reassembler r;
  EdrEventSlot slot;
  edr_ps4104_reassembler_init(&r);
  int result = 3;
  for (unsigned i = 0; i < count; i++) {
    uint32_t size;
    if (fread(&size, sizeof(size), 1, stdin) != 1 || !size || size > 524288u) goto done;
    char *xml = malloc(size + 1u);
    if (!xml) goto done;
    size_t got = fread(xml, 1u, size, stdin);
    xml[got] = 0;
    int rc = got == size && strlen(xml) == size
                 ? edr_ps4104_process_xml(&r, xml, 0, i + 1u, &slot) : -1;
    free(xml);
    if (rc != (i + 1u == count)) goto done;
  }
  {
    char expected[96];
    const char *data = (const char *)slot.data;
    snprintf(expected, sizeof(expected), "\npid=%u\n", pid);
    if (!strstr(data, expected)) { result = 4; goto done; }
    snprintf(expected, sizeof(expected), "\noriginal_length=%u\n", bytes);
    if (!strstr(data, expected)) { result = 5; goto done; }
    snprintf(expected, sizeof(expected), "\nscript_hash=%s\n", argv[5]);
    if (!strstr(data, expected)) { result = 6; goto done; }
    const char *scope = count > 1 && bytes > EDR_PS4104_MAX_BYTES ? "retained" : "full";
    snprintf(expected, sizeof(expected), "\nscript_hash_scope=%s\n", scope);
    if (!strstr(data, expected)) { result = 7; goto done; }
    printf("native_4104 parts=%u bytes=%u scope=%s pid_and_hash=ok\n", count, bytes, scope);
    result = 0;
  }
done:
  edr_ps4104_reassembler_shutdown(&r);
  return result;
}

int main(int argc, char **argv) {
  if (argc > 1) return !strcmp(argv[1], "--native-xml") ? native_xml(argc, argv) : 2;
  test_sources();
  test_generations_and_conflicts();
  test_single_proof();
  test_original_ticket();
#ifdef _WIN32
  test_live_generation();
  puts("P0 4104 live generation: single and multipart verified without extending tree");
#endif
  test_limits();
  test_paths();
  test_unretained_replays();
  test_replay_lifetime();
  test_single_digest(16384);
  test_single_digest(65536);
  test_single_digest(131072);
  test_prefix(16384, 0);
  test_prefix(61440, 0);
  test_prefix(65535, 0);
  test_prefix(65536, 0);
  test_prefix(65537, 0);
  test_prefix(73728, 0);
  test_prefix(65537, 1);
  test_prefix(131072, 0);
  test_prefix(210000, 0);
  {
    /* 32 KiB single-part whitespace padding evasion -> preserves ws metrics and unmangled script_tail. */
    EdrPs4104Reassembler rw;
    EdrEventSlot wslot;
    edr_ps4104_reassembler_init(&rw);
    size_t body_len = 32768u + 48u;
    char *body = malloc(body_len + 1u);
    assert(body);
    memcpy(body, "#HEAD ", 6u);
    for (size_t i = 6u; i < 32768u; ++i) body[i] = (i % 5u == 0u) ? '\t' : ' ';
    const char *evil = "IEX (New-Object Net.WebClient)";
    memcpy(body + 32768u, evil, strlen(evil) + 1u);
    assert(part(&rw, "ps", 10, "wspad", 1, 1, body, 100, &wslot) == 1);
    const char *sdata = (const char *)wslot.data;
    assert(strstr(sdata, "\nscript_ws_padding=1\n") != NULL);
    assert(strstr(sdata, "\nscript_ws_pct=99\n") != NULL);
    const char *st = strstr(sdata, "\nscript_tail=");
    assert(st != NULL);
    const char *se = strchr(st + 1u, '\n');
    assert(se != NULL && (size_t)(se - st) < 420u);
    assert(strstr(st, evil) != NULL && strstr(st, evil) < se);

    /* Multi-part out-of-order with tiny 8-byte whitespace final fragment + duplicate replay. */
    memset(body, 'A', 4000u);
    memcpy(body + 3980u, "INVOKE_PENULT_TAIL!!", 20u);
    body[4000] = '\0';
    assert(part(&rw, "ps", 10, "short-final", 2, 2, "        ", 101, &wslot) == 0);
    assert(part(&rw, "ps", 10, "short-final", 2, 2, "        ", 102, &wslot) == 0);
    assert(part(&rw, "ps", 10, "short-final", 1, 2, body, 103, &wslot) == 1);
    assert(strstr((const char *)wslot.data, "script_ws_padding=") == NULL);
    assert(strstr((const char *)wslot.data, "INVOKE_PENULT_TAIL!!") != NULL);

    /* >64 KiB multi-part retains real tail from final fragment and avoids double-counting replays. */
    char *big = malloc(70001u);
    assert(big);
    memset(big, ' ', 70000u);
    memcpy(big, "#BIG ", 5u);
    big[70000] = '\0';
    const char *f2 = "   IEX (Real-Tail-Over-64K)";
    assert(part(&rw, "ps", 10, "big-multi", 1, 2, big, 104, &wslot) == 0);
    assert(part(&rw, "ps", 10, "big-multi", 1, 2, big, 105, &wslot) == 0);
    assert(part(&rw, "ps", 10, "big-multi", 2, 2, f2, 106, &wslot) == 1);
    sdata = (const char *)wslot.data;
    assert(strstr(sdata, "\nscript_ws_padding=1\n") != NULL);
    assert(strstr(sdata, "\nscript_ws_pct=100\n") == NULL); /* 5 chars '#BIG ' + non-ws tail */
    st = strstr(sdata, "\nscript_tail=");
    assert(st != NULL && strstr(st, "IEX (Real-Tail-Over-64K)") != NULL);
    free(big);
    free(body);
    edr_ps4104_reassembler_shutdown(&rw);
  }
  puts("ps4104_reassembly ok");
  return 0;
}
