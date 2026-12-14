#include "ps4104_reassembler.h"
#include <assert.h>
#if defined(_WIN32)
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
  test_limits();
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
  puts("ps4104_reassembly ok");
  return 0;
}
