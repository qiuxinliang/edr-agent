#include "collector_file_io_test.h"
#include "edr/config.h"
#include "edr/behavior_from_slot.h"
#include "edr/etw_guids_win.h"
#include "edr/etw_tdh_win.h"
#include "edr/file_object_binding.h"
#include "edr/p0_source_only_contract.h"
#include "edr/process_tree_cache.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifdef NDEBUG
#error Collector fixtures require active assertions
#endif

extern int edr_collector_test_sensor_admit;
extern int edr_collector_test_rule_match;
static int reject_bus;

/* Capture the actual publication boundary; no resolver or slot logic lives
 * in this sink. Metadata and rejected Reads must never reach it. */
struct EdrEventBus {
  unsigned published;
  EdrEventSlot last;
};
static struct EdrEventBus bus;
static size_t binding_space = SIZE_MAX;
static const char *case_name = "initialization";
static unsigned case_version;
static size_t case_width;
static const uint32_t reader_pid = 7211u;
static const uint32_t opener_pid = 2048u;
static const WCHAR old_name[] = L"C:\\Fixture\\existing.txt";
static const WCHAR new_name[] = L"C:\\Fixture\\reused.txt";
static const char old_path[] = "C:\\Fixture\\existing.txt";
static const char new_path[] = "C:\\Fixture\\reused.txt";

bool edr_event_bus_try_push(EdrEventBus *target, const EdrEventSlot *slot) {
  assert(target == &bus && slot && (slot->type == EDR_EVENT_FILE_READ || slot->type == EDR_EVENT_FILE_WRITE ||
                                      slot->type == EDR_EVENT_FILE_CREATE || slot->type == EDR_EVENT_FILE_RENAME));
  assert(slot->size && slot->size <= sizeof(slot->data));
  if (reject_bus) return false;
  bus.last = *slot;
  ++bus.published;
  return true;
}

bool edr_event_bus_publish_file(EdrEventBus *target, const EdrEventSlot *slot, bool *used_spill) {
  if (used_spill) *used_spill = false;
  return edr_event_bus_try_push(target, slot);
}

void edr_collector_file_io_test_before_binding(EdrEventSlot *slot) {
  if (binding_space == SIZE_MAX) return;
  assert(slot->type == EDR_EVENT_FILE_READ || slot->type == EDR_EVENT_FILE_WRITE ||
                                      slot->type == EDR_EVENT_FILE_CREATE || slot->type == EDR_EVENT_FILE_RENAME);
  size_t used = strlen((const char *)slot->data);
  size_t target = sizeof(slot->data) - 1u - binding_space;
  assert(target > used + 10u && target < sizeof(slot->data));
  /* A valid, otherwise ignored ETW1 line consumes the requested space. The
   * production appender, not this hook, decides whether each field fits. */
  memcpy(slot->data + used, "padding=", 8u);
  memset(slot->data + used + 8u, 'x', target - used - 8u);
  slot->data[target - 1u] = '\n';
  slot->data[target] = '\0';
  slot->size = (uint32_t)(target + 1u);
}

typedef struct {
  EVENT_RECORD record;
  BYTE data[8192];
} Fixture;

static void number(Fixture *f, size_t *used, uint64_t value, size_t bytes) {
  assert(*used + bytes <= sizeof(f->data));
  memcpy(f->data + *used, &value, bytes);
  *used += bytes;
}

/* Real manifest layouts, also exercised by test_kernel_file_io_windows.
 * TDH performs the property extraction; fixtures never supply resolved paths
 * to the collector or substitute FileObject for FileKey. */
static void make_event(Fixture *f, unsigned id, unsigned version, size_t width,
                       uint64_t object, uint64_t key, const WCHAR *name) {
  size_t used = 0u;
  memset(f, 0, sizeof(*f));
  f->record.EventHeader.ProviderId = EDR_ETW_GUID_KERNEL_FILE;
  f->record.EventHeader.Flags = width == 8u ? EVENT_HEADER_FLAG_64_BIT_HEADER
                                           : EVENT_HEADER_FLAG_32_BIT_HEADER;
  f->record.EventHeader.ProcessId = (id == 15u || id == 16u || id == 27u || id == 30u)
                                      ? reader_pid : opener_pid;
  f->record.EventHeader.EventDescriptor.Id = (USHORT)id;
  f->record.EventHeader.EventDescriptor.Task = (USHORT)id;
  f->record.EventHeader.EventDescriptor.Version = (BYTE)(id <= 11u ? 0u : version);
  f->record.EventHeader.EventDescriptor.Level = 4u;
  f->record.EventHeader.EventDescriptor.Keyword = id <= 11u ? 0x10u
      : id == 12u ? 0xa0u : id == 15u ? 0x120u : id == 16u ? 0x220u
      : id == 27u ? 0x800u : id == 30u ? 0x1000u : 0x20u;
  if (id <= 11u) {
    number(f, &used, key, width);
  } else {
    if (id == 15u || id == 16u) number(f, &used, 0u, 8u); /* ByteOffset */
    number(f, &used, 1u, width); /* Irp */
    if (version == 0u) number(f, &used, 7u, width); /* ThreadId */
    number(f, &used, object, width);
    if (id != 12u && id != 30u) number(f, &used, key, width);
    if (id == 27u) number(f, &used, 0u, width); /* ExtraInfo */
    if (version == 1u) number(f, &used, 7u, 4u); /* IssuingThreadId */
    if (id == 12u || id == 30u) {
      number(f, &used, 0u, 4u); /* CreateOptions */
      number(f, &used, 0u, 4u); /* CreateAttributes */
      number(f, &used, 3u, 4u); /* ShareAccess */
    } else if (id == 27u) {
      number(f, &used, 0u, 4u); /* InfoClass */
    } else if (id == 15u || id == 16u) {
      number(f, &used, 512u, 4u); /* IOSize */
      number(f, &used, 0u, 4u); /* IOFlags */
      if (version == 1u) number(f, &used, 0u, 4u); /* ExtraFlags */
    }
  }
  if (name) {
    size_t bytes = (wcslen(name) + 1u) * sizeof(WCHAR);
    assert(used + bytes <= sizeof(f->data));
    memcpy(f->data + used, name, bytes);
    used += bytes;
  }
  f->record.UserData = f->data;
  f->record.UserDataLength = (USHORT)used;
}

static void begin_case(const char *name) {
  case_name = name;
  fprintf(stderr, "[fixture] CASE %s version=%u width=%zu collector_pid=%lu\n",
          case_name, case_version, case_width * 8u, (unsigned long)GetCurrentProcessId());
}

static void reset(const char *name) {
  memset(&bus, 0, sizeof(bus));
  binding_space = SIZE_MAX;
  reject_bus = 0;
  edr_collector_test_sensor_admit = 1;
  edr_collector_test_rule_match = 1;
  edr_collector_file_io_test_reset(&bus);
  begin_case(name);
}

static void diagnose(void) {
  EdrCollectorHealth health;
  EdrEventSlot pending;
  EdrBehaviorRecord record;
  edr_collector_file_io_test_health(&health);
  fprintf(stderr,
          "[fixture] health published=%u dropped=%llu metadata_dropped=%llu queue_dropped=%llu "
          "self_interest=%llu self_record=%llu name_bindings=%llu name_misses=%llu "
          "key_ambiguities=%llu gate_staged=%llu gate_paused=%llu gate_durable_failures=%llu "
          "capability_healthy=%d capability_reason=%s\n",
          bus.published, (unsigned long long)health.collector_dropped,
          (unsigned long long)health.metadata_dropped, (unsigned long long)health.queue_dropped,
          (unsigned long long)health.agent_self_interest_suppressed,
          (unsigned long long)health.agent_self_record_suppressed,
          (unsigned long long)health.file_read_name_bindings,
          (unsigned long long)health.file_read_name_cache_misses,
          (unsigned long long)health.file_read_file_key_ambiguities,
          (unsigned long long)health.file_read_metadata_gate_staged,
          (unsigned long long)health.file_read_metadata_gate_paused_events,
          (unsigned long long)health.file_read_metadata_gate_durable_failures,
          health.file_read_p0_capability_healthy, health.file_read_p0_capability_reason);
  if (edr_collector_file_io_test_pending(&pending)) {
    edr_behavior_from_slot(&pending, &record);
    fprintf(stderr, "[fixture] pending reason=%s completeness=%s pid=%u at=%lld key=0x%llx path=%s\n",
            record.collector_evidence_reason, record.source_completeness, record.pid,
            (long long)record.event_time_ns, (unsigned long long)record.file_key, record.file_path);
  } else {
    fprintf(stderr, "[fixture] pending=none\n");
  }
}

static void diagnose_tdh_after_failure(Fixture *f, uint64_t at) {
  uint64_t object = 0u, key = 0u;
  char path[EDR_BR_STR_LONG] = {0};
  unsigned id = f->record.EventHeader.EventDescriptor.Id;
  int object_ok = id >= 12u && edr_tdh_kernel_file_extract_file_object(&f->record, &object);
  int key_ok = id != 12u && edr_tdh_kernel_file_extract_file_key(&f->record, &key);
  int path_ok = id == 12u
      ? edr_tdh_kernel_file_extract_create_binding(&f->record, &object, path, sizeof(path))
      : id == 10u && edr_tdh_kernel_file_extract_name_binding(&f->record, &key, path, sizeof(path));
  diagnose();
  /* Only reached after the expected publication/gate outcome has already
   * failed. Never prewarm TDH on the production feed or on successful cases;
   * these probes cannot change the outcome checked by the following assert. */
  fprintf(stderr,
          "[fixture] POST-FAILURE TDH case=%s version=%u width=%zu id=%u pid=%lu at=%llu bytes=%u "
          "tdh_object_ok=%d object=0x%llx tdh_key_ok=%d key=0x%llx path_ok=%d path_bytes=%zu\n",
          case_name, case_version, case_width * 8u, id,
          (unsigned long)f->record.EventHeader.ProcessId, (unsigned long long)at,
          (unsigned)f->record.UserDataLength, object_ok, (unsigned long long)object,
          key_ok, (unsigned long long)key, path_ok, strlen(path));
  if (id == 15u) {
    EdrSensorInterestEvent interest;
    int ok = edr_tdh_build_sensor_interest_event(&f->record, EDR_EVENT_FILE_READ, "kfile", &interest);
    fprintf(stderr, "[fixture] POST-FAILURE raw_interest ok=%d pid=%u parent_pid=%u path_bytes=%zu\n",
            ok, ok ? interest.pid : 0u, ok ? interest.parent_pid : 0u,
            ok ? strlen(interest.path) : 0u);
  }
}

static void feed(Fixture *f, uint64_t at) {
  edr_collector_file_io_test_feed(&f->record, at);
}

static void expect_read(Fixture *read, uint64_t at, const char *path,
                         uint64_t key, uint64_t object, const char *quality) {
  unsigned before = bus.published;
  EdrBehaviorRecord record;
  char object_kv[80];
  feed(read, at);
  if (bus.published != before + 1u) diagnose_tdh_after_failure(read, at);
  assert(bus.published == before + 1u);
  edr_behavior_from_slot(&bus.last, &record);
  assert(record.type == EDR_EVENT_FILE_READ && strcmp(record.file_op, "read") == 0);
  assert(record.pid == reader_pid && record.pid != opener_pid);
  assert(record.event_time_ns == (int64_t)at);
  assert(record.evidence_revision == 1u);
  /* A real original read has a revision; an unresolved actor still has no
   * image namespace, regardless of the target file's absolute pathname. */
  assert(!record.image_path_namespace[0] && !record.image_path_raw[0]);
  assert(strcmp(record.file_path, path) == 0 && record.file_key == key);
  assert(record.process_start_key == 0u && record.process_creation_filetime_100ns == 0u);
  assert(!record.file_actor_generation_validated);
  assert(!record.collector_evidence_gate[0]);
  assert(strstr(record.script_snippet, quality));
  snprintf(object_kv, sizeof(object_kv), "file_read_file_object=0x%llx",
           (unsigned long long)object);
  assert(strstr(record.script_snippet, object_kv));
}

static void expect_rejected(Fixture *read, uint64_t at, const char *reason) {
  unsigned before = bus.published;
  EdrEventSlot pending;
  EdrBehaviorRecord record;
  feed(read, at);
  if (bus.published != before || !edr_collector_file_io_test_pending(&pending))
    diagnose_tdh_after_failure(read, at);
  assert(bus.published == before);
  assert(edr_collector_file_io_test_pending(&pending));
  edr_behavior_from_slot(&pending, &record);
  assert(strcmp(record.source_completeness, "NOT_EVALUABLE") == 0);
  assert(strcmp(record.collector_evidence_gate, EDR_P0_FILE_READ_METADATA_GATE) == 0);
  assert(strcmp(record.collector_evidence_reason, reason) == 0);
  assert(record.pid == reader_pid && record.event_time_ns == (int64_t)at);
  assert(pending.p0_critical && pending.type == EDR_EVENT_FILE_READ);
}

static void test_sequence(unsigned version, size_t width) {
  case_version = version;
  case_width = width;
  const uint64_t object = width == 8u ? UINT64_C(0xffff848901b137c0) : 0x01b137c0u;
  const uint64_t key = width == 8u ? UINT64_C(0xffffba876f41a180) : 0x6f41a180u;
  Fixture create, read, close, name;
  make_event(&create, 12u, version, width, object, 0u, old_name);
  make_event(&read, 15u, version, width, object, key, NULL);
  make_event(&close, 14u, version, width, object, key, NULL);

  reset("diagnostic_read_cost_sampling");
  {
    static EdrConfig cfg;
    EdrCollectorHealth snapshot;
    cfg.health_monitor.enabled = 1;
    strcpy(cfg.health_monitor.profile, "diagnostic");
    cfg.health_monitor.expires_at_unix_ms = 1u;
    edr_collector_file_io_test_monitor(&cfg);
    feed(&create, 100u);
    feed(&read, 150u);
    edr_collector_file_io_test_health(&snapshot);
    assert(bus.published == 1 && snapshot.etw_read_resolve_samples == 0u);
    cfg.health_monitor.expires_at_unix_ms = 0u;
    edr_collector_file_io_test_monitor(&cfg);
    for (unsigned i = 0; i < 128u; ++i) feed(&read, 150u);
    assert(bus.published == 129);
    feed(&close, 200u);
    expect_rejected(&read, 201u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
    edr_collector_file_io_test_health(&snapshot);
    assert(snapshot.etw_read_resolve_samples == 2u);
    assert(snapshot.etw_read_interest_samples == 1u);
    assert(snapshot.etw_read_publish_samples == 1u);
  }

  /* Fill the production object cache using real typed metadata.
   * Evict a different object's Close after the target's earlier Create;
   * the complete target Read must still cross the publication boundary. */
  reset("unrelated_object_eviction_preserves_read");
  EdrCollectorHealth cap_health;
  edr_collector_file_io_test_health(&cap_health);
  const unsigned obj_cap = cap_health.file_object_history_capacity;
  assert(obj_cap == 8192u);
  Fixture pressure;
  make_event(&pressure, 14u, version, width, object + 1u, key + 1u, NULL);
  feed(&pressure, 400u);
  feed(&create, 200u);
  for (unsigned i = 2u; i < obj_cap; ++i) {
    make_event(&pressure, 12u, version, width, object + i, 0u, new_name);
    feed(&pressure, 500u + i);
  }
  make_event(&pressure, 12u, version, width, object + obj_cap + 1000u, 0u, new_name);
  feed(&pressure, (uint64_t)obj_cap + 5000u);
  expect_read(&read, (uint64_t)obj_cap + 6000u, old_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");
  begin_case("unidentified_boundary_still_rejects_read");
  make_event(&pressure, 14u, version, width, 0u, 0u, NULL);
  feed(&pressure, (uint64_t)obj_cap + 7000u);
  expect_rejected(&read, (uint64_t)obj_cap + 7500u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);

  reset("no_namecreate_read");
  feed(&create, 100u);
  assert(!bus.published); /* Open metadata is not a Read. */
  expect_read(&read, 150u, old_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");
  feed(&close, 200u);
  begin_case("delayed_read_before_close");
  /* Decode after Close uses event time, and cannot cross the close boundary. */
  expect_read(&read, 150u, old_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");
  begin_case("read_at_close_rejected");
  expect_rejected(&read, 200u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  begin_case("reuse_delayed_duplicate_close");
  make_event(&create, 12u, version, width, object, 0u, new_name);
  feed(&create, 300u);
  feed(&close, 200u); /* Delayed duplicate Close must not close the reuse. */
  expect_read(&read, 150u, old_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");
  begin_case("read_reused_object");
  expect_read(&read, 350u, new_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");

  /* Close can arrive before Create; the retained boundary still applies. */
  reset("close_delivered_before_create");
  feed(&close, 400u);
  feed(&create, 300u);
  expect_read(&read, 350u, new_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");
  begin_case("read_after_close_rejected");
  expect_rejected(&read, 401u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);

  /* A live conflicting FileKey must block the otherwise usable object. */
  reset("live_key_object_conflict");
  make_event(&name, 10u, version, width, 0u, key, old_name);
  feed(&name, 100u);
  feed(&create, 110u);
  expect_rejected(&read, 150u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  /* The conflict has no authoritative path; staging normalizes the reason
   * to the contract's nullable-path reason. No guessed path is published. */

  reset("live_key_object_agreement");
  make_event(&create, 12u, version, width, object, 0u, old_name);
  feed(&name, 100u);
  feed(&create, 110u);
  expect_read(&read, 150u, old_path, key, object,
              "file_read_binding_quality=etw_filekey_namecreate");

  /* A closed key cannot shadow a fresh, independently timed object. */
  reset("expired_key_fresh_object");
  feed(&name, 100u);
  make_event(&name, 11u, version, width, 0u, key, NULL);
  feed(&name, 200u);
  make_event(&create, 12u, version, width, object, 0u, new_name);
  feed(&create, 300u);
  expect_read(&read, 350u, new_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");

  /* Same-time conflicting Create stays quarantined after an exact duplicate. */
  reset("same_time_create_conflict");
  feed(&create, 100u);
  make_event(&create, 12u, version, width, object, 0u, old_name);
  feed(&create, 100u);
  make_event(&create, 12u, version, width, object, 0u, new_name);
  feed(&create, 100u);
  expect_rejected(&read, 150u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);

  /* Both name and object history must be cleared at the real reset seam. */
  reset("epoch_reset_clears_both_caches");
  make_event(&name, 10u, version, width, 0u, key, new_name);
  feed(&name, 100u);
  feed(&create, 110u);
  uint64_t epoch = edr_collector_file_io_test_new_epoch();
  assert(edr_collector_file_io_test_new_epoch() != epoch);
  expect_rejected(&read, 150u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  begin_case("new_epoch_create_read");
  feed(&create, 300u);
  expect_read(&read, 350u, new_path, key, object,
              "file_read_binding_quality=etw_fileobject_create");

  /* Missing typed key/object, zero PID, and overlong Create cannot recover. */
  for (unsigned invalid = 0u; invalid < 4u; ++invalid) {
    static const char *const invalid_cases[] = {
      "missing_key", "missing_object", "zero_pid", "overlong_create_path"
    };
    WCHAR long_name[EDR_FILE_OBJECT_PATH_CAP + 1u];
    reset(invalid_cases[invalid]);
    for (size_t i = 0u; i < EDR_FILE_OBJECT_PATH_CAP; ++i) long_name[i] = L'x';
    long_name[EDR_FILE_OBJECT_PATH_CAP] = L'\0';
    make_event(&create, 12u, version, width, object, 0u,
                invalid == 3u ? long_name : old_name);
    feed(&create, 100u);
    make_event(&read, 15u, version, width, invalid == 1u ? 0u : object,
                invalid == 0u ? 0u : key, NULL);
    if (invalid == 2u) read.record.EventHeader.ProcessId = 0u;
    if (invalid == 2u) {
      feed(&read, 150u);
      assert(!bus.published);
      EdrEventSlot pending;
      assert(edr_collector_file_io_test_pending(&pending));
    } else {
      expect_rejected(&read, 150u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
    }
  }

  /* Capacity failures at first field, after the object/path, and at the last
   * provenance field must stage a complete source-only subject, never publish
   * the partial normal slot. Exact fit is a separate positive control. */
  char object_line[80], key_line[80];
  snprintf(object_line, sizeof(object_line), "file_read_file_object=0x%llx\n",
           (unsigned long long)object);
  snprintf(key_line, sizeof(key_line), "file_key=0x%llx\n", (unsigned long long)key);
  size_t path_bytes = strlen("file=\n") + strlen(old_path);
  size_t revision_bytes = strlen("evidence_revision=1\n");
  size_t total = revision_bytes + strlen(object_line) + path_bytes + strlen(key_line) +
      strlen("file_read_binding_quality=etw_fileobject_create\n");
  const size_t spaces[] = {0u, revision_bytes + strlen(object_line) + path_bytes,
                           total - 1u, total};
  for (size_t i = 0u; i < sizeof(spaces) / sizeof(spaces[0]); ++i) {
    static const char *const capacity_cases[] = {
      "capacity_first_field", "capacity_after_object_path", "capacity_last_field", "capacity_exact_fit"
    };
    reset(capacity_cases[i]);
    make_event(&create, 12u, version, width, object, 0u, old_name);
    make_event(&read, 15u, version, width, object, key, NULL);
    feed(&create, 100u);
    binding_space = spaces[i];
    if (spaces[i] == total) {
      expect_read(&read, 150u, old_path, key, object,
                  "file_read_binding_quality=etw_fileobject_create");
      assert(bus.last.size == sizeof(bus.last.data));
    } else {
      expect_rejected(&read, 150u, EDR_P0_FILE_READ_REASON_PAYLOAD_UNAVAILABLE);
      EdrEventSlot pending;
      EdrBehaviorRecord record;
      assert(edr_collector_file_io_test_pending(&pending));
      edr_behavior_from_slot(&pending, &record);
      assert(strcmp(record.file_path, old_path) == 0 && record.file_key == key);
      assert(!record.evidence_revision && !record.image_path_namespace[0]);
      assert(strcmp(record.source_completeness, "NOT_EVALUABLE") == 0);
    }
  }
}


static void test_exact_cached_actor_provenance(unsigned version, size_t width) {
  const uint64_t object = 0x721100u, file_key = 0x721101u;
  uint64_t actor_key = UINT64_C(0x721102);
  Fixture create, read;
  EVENT_HEADER_EXTENDED_DATA_ITEM extended;
  EdrBehaviorRecord actor, observed;
  const char *paths[] = {"C:\\Windows\\reader.exe", "reader.exe"};
  for (size_t i = 0u; i < sizeof(paths) / sizeof(paths[0]); ++i) {
    reset(i ? "cached_unknown_namespace_is_not_win32" : "cached_actor_namespace_and_original_revision");
    memset(&actor, 0, sizeof(actor));
    actor.type = EDR_EVENT_PROCESS_CREATE;
    actor.pid = reader_pid;
    actor.process_start_key = actor_key;
    actor.evidence_revision = 9u; /* belongs to ProcessCreate, never this Read */
    snprintf(actor.process_name, sizeof(actor.process_name), "%s", "reader.exe");
    snprintf(actor.exe_path, sizeof(actor.exe_path), "%s", paths[i]);
    edr_collector_file_io_test_observe_process(&actor);
    /* The same PID's other generation cannot replace the selected actor. */
    actor.process_start_key = actor_key + 1u;
    snprintf(actor.exe_path, sizeof(actor.exe_path), "%s", "D:\\replacement.exe");
    edr_collector_file_io_test_observe_process(&actor);
    make_event(&create, 12u, version, width, object, 0u, old_name);
    make_event(&read, 15u, version, width, object, file_key, NULL);
    memset(&extended, 0, sizeof(extended));
    extended.ExtType = 0x000Du; /* documented PROCESS_START_KEY */
    extended.DataSize = (USHORT)sizeof(actor_key);
    extended.DataPtr = (ULONGLONG)(uintptr_t)&actor_key;
    read.record.ExtendedData = &extended;
    read.record.ExtendedDataCount = 1u;
    feed(&create, 100u);
    feed(&read, 150u);
    assert(bus.published == 1u);
    edr_behavior_from_slot(&bus.last, &observed);
    assert(observed.process_start_key == actor_key && observed.evidence_revision == 1u);
    assert(strcmp(observed.exe_path, paths[i]) == 0);
    assert(strcmp(observed.image_path_raw, paths[i]) == 0);
    assert(strcmp(observed.image_path_canonical, paths[i]) == 0);
    assert(strcmp(observed.image_path_namespace, i ? "" : "win32") == 0);
    assert(strcmp(observed.image_path_resolution_source, "exact_process_start_key_cache") == 0);
    assert(strcmp(observed.file_path, old_path) == 0);
    /* A key without a cached lifetime must retain the missing attribution. */
    actor_key += 2u;
    feed(&read, 160u);
    assert(bus.published == 2u);
    edr_behavior_from_slot(&bus.last, &observed);
    assert(observed.evidence_revision == 1u);
    assert(!observed.image_path_namespace[0] && !observed.image_path_raw[0]);
  }
}

static void expect_write_failure(Fixture *write, uint64_t at,
                                  EdrFileWriteUnresolvedReason reason) {
  feed(write, at);
  EdrCollectorHealth health;
  EdrEventSlot pending;
  edr_collector_file_io_test_health(&health);
  assert(health.disposition_accounting_available);
  assert(!bus.published && !edr_collector_file_io_test_pending(&pending));
  assert(health.file_write_path_unresolved == 1u && !health.file_write_path_resolved);
  assert(!health.collector_dropped && !health.queue_dropped && !health.file_write_payload_incomplete);
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i) {
    if (health.file_write_unresolved_reasons[i] != (i == (size_t)reason ? 1u : 0u)) diagnose();
    assert(health.file_write_unresolved_reasons[i] == (i == (size_t)reason ? 1u : 0u));
  }
}

static void test_write_accounting(unsigned version, size_t width) {
  Fixture write, create, close, name;
  const uint64_t object = 0x721101u, key = 0x721102u;
  case_version = version;
  case_width = width;
  make_event(&write, 16u, version, width, object, key, NULL);
  make_event(&create, 12u, version, width, object, 0u, old_name);
  make_event(&close, 14u, version, width, object, key, NULL);
  reset("write_invalid_timestamp");
  expect_write_failure(&write, 0u, EDR_FILE_WRITE_UNRESOLVED_INVALID_EVENT);
  reset("write_missing_key");
  make_event(&write, 16u, version, width, object, 0u, NULL);
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_MISSING_KEY);
  make_event(&write, 16u, version, width, object, key, NULL);
  reset("write_no_retained_lifetime");
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME);
  reset("write_actor_unavailable");
  feed(&create, 100u);
  write.record.EventHeader.ProcessId = 0u;
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_ACTOR);
  write.record.EventHeader.ProcessId = reader_pid;
  reset("write_closed_lifetime");
  feed(&create, 100u);
  feed(&close, 200u);
  expect_write_failure(&write, 250u, EDR_FILE_WRITE_UNRESOLVED_LIFETIME_ENDED);
  reset("write_key_boundary_ambiguous");
  make_event(&name, 10u, version, width, 0u, key, old_name);
  feed(&name, 100u);
  make_event(&name, 11u, version, width, 0u, key, NULL);
  feed(&name, 200u);
  expect_write_failure(&write, 200u, EDR_FILE_WRITE_UNRESOLVED_KEY_AMBIGUOUS);
  reset("write_key_ambiguity_precedes_missing_actor");
  make_event(&name, 10u, version, width, 0u, key, old_name);
  feed(&name, 100u);
  make_event(&name, 11u, version, width, 0u, key, NULL);
  feed(&name, 200u);
  write.record.EventHeader.ProcessId = 0u;
  expect_write_failure(&write, 200u, EDR_FILE_WRITE_UNRESOLVED_KEY_AMBIGUOUS);
  write.record.EventHeader.ProcessId = reader_pid;
  reset("write_key_object_conflict");
  make_event(&name, 10u, version, width, 0u, key, new_name);
  feed(&name, 100u);
  feed(&create, 110u);
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_BINDING_CONFLICT);
  reset("write_object_conflict");
  feed(&create, 100u);
  make_event(&create, 12u, version, width, object, 0u, new_name);
  feed(&create, 100u);
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_OBJECT_CONFLICT);
  reset("write_path_unavailable");
  WCHAR long_name[EDR_FILE_OBJECT_PATH_CAP + 1u];
  for (size_t i = 0u; i < EDR_FILE_OBJECT_PATH_CAP; ++i) long_name[i] = L'x';
  long_name[EDR_FILE_OBJECT_PATH_CAP] = L'\0';
  make_event(&create, 12u, version, width, object, 0u, long_name);
  feed(&create, 100u);
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_PATH_UNAVAILABLE);
  reset("write_unknown_boundary");
  make_event(&create, 12u, version, width, object, 0u, old_name);
  feed(&create, 100u);
  make_event(&close, 14u, version, width, 0u, 0u, NULL);
  feed(&close, 120u);
  expect_write_failure(&write, 150u, EDR_FILE_WRITE_UNRESOLVED_UNKNOWN_BOUNDARY);

  reset("write_history_discarded");
  /* Fill the production object history and evict the oldest lifetime. */
  EdrCollectorHealth cap_health;
  edr_collector_file_io_test_health(&cap_health);
  const size_t obj_cap = cap_health.file_object_history_capacity;
  assert(obj_cap == 8192u);
  for (size_t i = 0u; i <= obj_cap; ++i) {
    make_event(&create, 12u, version, width, object + i, 0u, old_name);
    feed(&create, 100u + i);
  }
  expect_write_failure(&write, 100u, EDR_FILE_WRITE_UNRESOLVED_HISTORY_DISCARDED);

  for (unsigned mode = 0; mode < 5u; ++mode) {
    reset("write_resolved_disposition");
    make_event(&create, 12u, version, width, object, 0u, old_name);
    feed(&create, 100u);
    edr_collector_test_sensor_admit = mode != 1u;
    edr_collector_test_rule_match = mode != 2u;
    reject_bus = mode == 3u;
    if (mode == 4u) binding_space = 0u;
    feed(&write, 150u);
    EdrCollectorHealth health;
    edr_collector_file_io_test_health(&health);
    assert(health.file_write_path_unresolved == 0u);
    assert(health.collector_dropped == (mode == 1u || mode == 2u ? 1u : 0u));
    assert(health.collector_drop_reasons[EDR_COLLECTOR_DROP_SENSOR_INTEREST] == (mode == 1u ? 1u : 0u));
    assert(health.collector_drop_reasons[EDR_COLLECTOR_DROP_SLOT_ADMISSION] == (mode == 2u ? 1u : 0u));
    assert(health.queue_dropped == (mode == 3u ? 1u : 0u));
    assert(health.file_write_payload_incomplete == (mode == 4u ? 1u : 0u));
    assert(health.file_write_path_resolved == (mode == 1u || mode == 4u ? 0u : 1u));
    assert(bus.published == (mode == 0u ? 1u : 0u));
  }
}

/* Multiple decoder workers can reject concurrently. Invalid timestamps take
 * the real resolver rejection exit without touching any ETW session or cache. */
static DWORD WINAPI concurrent_write_failures(void *context) {
  Fixture *write = (Fixture *)context;
  for (unsigned i = 0u; i < 1000u; ++i) feed(write, 0u);
  return 0u;
}

static void test_concurrent_write_accounting(void) {
  Fixture write;
  HANDLE workers[4];
  reset("write_concurrent_reason_accounting");
  make_event(&write, 16u, 1u, 8u, 0x721101u, 0x721102u, NULL);
  for (size_t i = 0u; i < 4u; ++i) {
    workers[i] = CreateThread(NULL, 0u, concurrent_write_failures, &write, 0u, NULL);
    assert(workers[i]);
  }
  assert(WaitForMultipleObjects(4u, workers, TRUE, 30000u) == WAIT_OBJECT_0);
  for (size_t i = 0u; i < 4u; ++i) assert(CloseHandle(workers[i]));
  EdrCollectorHealth health;
  edr_collector_file_io_test_health(&health);
  assert(health.file_write_path_unresolved == 4000u);
  assert(health.file_write_unresolved_reasons[EDR_FILE_WRITE_UNRESOLVED_INVALID_EVENT] == 4000u);
  assert(!health.collector_dropped && !health.queue_dropped && !bus.published);
}

static void test_canary_processing_time(unsigned version, size_t width) {
  const char *const cases[] = {
      "canary_write_path_late_event", "canary_write_registered_late_event",
      "canary_read_registered_late_event", "canary_read_future_event",
      "canary_write_no_start_key", "canary_write_diagnostic_self",
      "canary_write_expired", "canary_read_expired",
      "canary_write_expired_conflicting_start_key", "canary_concurrent_newer_registration"};
  const uint64_t processing = UINT64_C(1000000000);
  EdrLiveProcessGeneration self = {
      reader_pid, UINT64_C(0x7211), UINT64_C(116444736000000001)};
  case_version = version;
  case_width = width;
  assert(_putenv_s("EDR_POLICY_CANARY_TTL_S", "120") == 0);
  for (unsigned mode = 0u; mode < sizeof(cases) / sizeof(cases[0]); ++mode) {
    Fixture create, io;
    const int is_read = mode == 2u || mode == 3u || mode == 7u;
    const int expired = mode >= 6u && mode <= 8u;
    uint64_t start_key = mode == 8u ? UINT64_C(0x9999) : self.process_start_key;
    EVENT_HEADER_EXTENDED_DATA_ITEM extended;
    reset(cases[mode]);
    edr_collector_file_io_test_self_identity(&self);
    edr_collector_file_io_test_canary_clock(processing);
    if (mode != 0u && mode != 4u && mode != 5u)
      edr_collector_register_policy_canary_process(reader_pid, "EDR_POLICY_CANARY_registered");
    make_event(&create, 12u, version, width, 0x721101u, 0u,
               mode == 0u || mode == 4u || mode == 5u
                   ? L"C:\\Fixture\\EDR_POLICY_CANARY_late.txt" : old_name);
    make_event(&io, is_read ? 15u : 16u, version, width, 0x721101u, 0x721102u, NULL);
    memset(&extended, 0, sizeof(extended));
    extended.ExtType = 13u; /* documented ProcessStartKey extended item */
    extended.DataSize = sizeof(start_key);
    extended.DataPtr = (ULONGLONG)(ULONG_PTR)&start_key;
    if (mode != 4u) {
      io.record.ExtendedData = &extended;
      io.record.ExtendedDataCount = 1u;
    }
    if (expired) edr_collector_file_io_test_canary_clock(processing + UINT64_C(120000000001));
    /* Models a caller whose clock capture preceded another worker's refresh. */
    if (mode == 9u) edr_collector_file_io_test_canary_clock(processing - 1u);
    if (mode == 5u) assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "1") == 0);
    feed(&create, 100u);
    uint64_t event_ns = mode == 3u ? UINT64_C(500000000000) : 150u;
    feed(&io, event_ns);
    EdrCollectorHealth health;
    EdrEventSlot pending;
    edr_collector_file_io_test_health(&health);
    const unsigned expected = mode == 6u || mode == 7u ? 0u : 1u;
    if (bus.published != expected) diagnose();
    assert(bus.published == expected && !edr_collector_file_io_test_pending(&pending));
    assert(health.agent_self_record_suppressed == 0u);
    assert(health.agent_self_interest_suppressed == (mode == 6u ? 1u : 0u));
    assert(health.agent_self_direct_pid_suppressed == (mode == 7u ? 1u : 0u));
    assert(health.collector_dropped == 0u && health.file_write_path_unresolved == 0u);
    if (expected) {
      EdrBehaviorRecord br;
      edr_behavior_from_slot(&bus.last, &br);
      assert(br.pid == reader_pid && br.event_time_ns == (int64_t)event_ns);
      assert(br.process_start_key == (mode == 4u ? 0u : start_key));
    }
    assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "0") == 0);
  }
  edr_collector_file_io_test_canary_clock(0u);
}

/* The decoder owns real TDH path resolution before the self decision. Never
 * hide a path canary or metadata merely because its header names the Agent. */
static void test_self_mutation_lifetime(unsigned version, size_t width) {
  assert(_putenv_s("EDR_POLICY_CANARY_TTL_S", "120") == 0);
  const unsigned ids[] = {16u, 30u, 27u};
  const char *const cases[] = {
      "self_mutation_missing_key", "self_mutation_matching_key",
      "self_mutation_conflicting_key", "self_mutation_other_pid",
      "self_mutation_before_birth", "self_mutation_zero_time",
      "self_mutation_unknown_key", "self_mutation_unknown_birth",
      "self_mutation_keep", "self_mutation_path_canary",
      "self_mutation_registered_canary", "self_mutation_expired_canary",
      "self_mutation_new_target_canary_missing_key",
      "self_mutation_new_target_canary_matching_key",
      "self_rename_missing_target_missing_key", "self_rename_missing_target_matching_key",
      "self_rename_unknown_target_missing_key", "self_rename_unknown_target_matching_key"};
  for (size_t kind = 0u; kind < sizeof(ids) / sizeof(ids[0]); ++kind) {
    for (size_t mode = 0u; mode < sizeof(cases) / sizeof(cases[0]); ++mode) {
      if ((ids[kind] == 16u && mode >= 12u) ||
          (ids[kind] != 27u && mode >= 14u)) continue;
      Fixture open, io;
      uint64_t key = mode == 2u ? UINT64_C(0x9999) : UINT64_C(0x7211);
      EVENT_HEADER_EXTENDED_DATA_ITEM extended = {0};
      EdrLiveProcessGeneration self = {
          reader_pid, UINT64_C(0x7211), UINT64_C(116444736000000001)};
      case_version = version; case_width = width;
      reset(cases[mode]);
      edr_collector_file_io_test_canary_clock(UINT64_C(1000000000));
      if (mode == 4u) self.creation_filetime_100ns++;
      if (mode == 6u) self.process_start_key = 0u;
      if (mode == 7u) self.creation_filetime_100ns = 0u;
      edr_collector_file_io_test_self_identity(&self);
      const WCHAR *path = mode == 9u ? L"C:\\Fixture\\EDR_POLICY_CANARY_mutation.txt" : old_name;
      make_event(&open, 12u, version, width, 0x721101u, 0u, path);
      make_event(&io, ids[kind], version, width, 0x721101u, 0x721102u,
                 mode >= 16u ? L"\\Device\\HarddiskVolume999\\unknown.txt" :
                 mode >= 12u ? L"C:\\Fixture\\EDR_POLICY_CANARY_new_target.txt" :
                 ids[kind] == 16u ? NULL : path);
      if (mode == 14u || mode == 15u)
        io.record.UserDataLength -= (USHORT)((wcslen(L"C:\\Fixture\\EDR_POLICY_CANARY_new_target.txt") + 1u) * sizeof(WCHAR));
      if (mode == 3u) io.record.EventHeader.ProcessId = reader_pid + 1u;
      if (mode == 1u || mode == 2u || mode == 13u || mode == 15u || mode == 17u) {
        extended.ExtType = 13u;
        extended.DataSize = sizeof(key);
        extended.DataPtr = (ULONGLONG)(ULONG_PTR)&key;
        io.record.ExtendedData = &extended; io.record.ExtendedDataCount = 1u;
      }
      if (mode == 8u) assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "1") == 0);
      if (mode == 10u || mode == 11u)
        edr_collector_register_policy_canary_process(reader_pid, "EDR_POLICY_CANARY_mutation");
      if (mode == 11u)
        edr_collector_file_io_test_canary_clock(UINT64_C(121000000001));
      feed(&open, 100u);
      feed(&io, mode == 5u ? 0u : 150u);
      EdrCollectorHealth health;
      edr_collector_file_io_test_health(&health);
      const int suppressed = mode == 0u || mode == 1u || mode == 11u;
      const unsigned published = !suppressed && mode != 5u && mode < 14u ? 1u : 0u;
      if (bus.published != published) diagnose();
      assert(bus.published == published);
      assert(health.agent_self_interest_suppressed == (unsigned)suppressed);
      assert(!health.agent_self_direct_pid_suppressed && !health.agent_self_record_suppressed);
      if (mode >= 14u) assert(health.metadata_dropped > 0u);
      if (published) {
        EdrBehaviorRecord br;
        edr_behavior_from_slot(&bus.last, &br);
        assert(br.pid == io.record.EventHeader.ProcessId && br.event_time_ns == 150);
        assert(br.type == (ids[kind] == 16u ? EDR_EVENT_FILE_WRITE :
                           ids[kind] == 30u ? EDR_EVENT_FILE_CREATE : EDR_EVENT_FILE_RENAME));
        assert(strcmp(br.file_path, mode >= 12u ? "C:\\Fixture\\EDR_POLICY_CANARY_new_target.txt" :
                                  mode == 9u ? "C:\\Fixture\\EDR_POLICY_CANARY_mutation.txt" : old_path) == 0);
      }
      assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "0") == 0);
    }
  }
  edr_collector_file_io_test_canary_clock(0u);
}

static void test_self_metadata_preserves_other_actor(unsigned version, size_t width) {
  Fixture open, name, close, io;
  EdrLiveProcessGeneration self = {
      opener_pid, UINT64_C(0x2048), UINT64_C(116444736000000001)};
  case_version = version; case_width = width;
  reset("self_metadata_other_actor_and_object_reuse");
  edr_collector_file_io_test_self_identity(&self);
  make_event(&open, 12u, version, width, 0x721101u, 0u, old_name);
  make_event(&name, 10u, version, width, 0u, 0x721102u, old_name);
  make_event(&close, 14u, version, width, 0x721101u, 0x721102u, NULL);
  feed(&open, 100u); feed(&name, 110u);
  assert(!bus.published);
  make_event(&io, 16u, version, width, 0x721101u, 0x721102u, NULL);
  feed(&io, 150u);
  assert(bus.published == 1u);
  feed(&close, 200u);
  assert(bus.published == 1u);
  make_event(&name, 11u, version, width, 0u, 0x721102u, NULL);
  feed(&name, 210u);
  make_event(&open, 12u, version, width, 0x721101u, 0u, new_name);
  feed(&open, 300u);
  make_event(&io, 16u, version, width, 0x721101u, 0x721103u, NULL);
  feed(&io, 350u);
  assert(bus.published == 2u);
  EdrBehaviorRecord br;
  edr_behavior_from_slot(&bus.last, &br);
  assert(br.pid == reader_pid && strcmp(br.file_path, new_path) == 0);
  /* Delayed writes retain their original, closed object generation. */
  make_event(&io, 16u, version, width, 0x721101u, 0x721102u, NULL);
  feed(&io, 150u);
  assert(bus.published == 3u);
  edr_behavior_from_slot(&bus.last, &br);
  assert(br.pid == reader_pid && strcmp(br.file_path, old_path) == 0);
  EdrCollectorHealth health;
  edr_collector_file_io_test_health(&health);
  assert(!health.agent_self_suppressed);
}

static DWORD WINAPI register_canary_concurrently(void *context) {
  uint32_t pid = (uint32_t)(ULONG_PTR)context;
  for (unsigned i = 0u; i < 1000u; ++i)
    edr_collector_register_policy_canary_process(pid, "EDR_POLICY_CANARY_parallel");
  return 0u;
}

static void test_concurrent_canary_registration(void) {
  HANDLE workers[4];
  Fixture create, write;
  reset("canary_parallel_registration");
  edr_collector_file_io_test_canary_clock(UINT64_C(1000000000));
  for (size_t i = 0u; i < 4u; ++i) {
    workers[i] = CreateThread(NULL, 0u, register_canary_concurrently,
                             (void *)(ULONG_PTR)(reader_pid + i), 0u, NULL);
    assert(workers[i]);
  }
  assert(WaitForMultipleObjects(4u, workers, TRUE, 30000u) == WAIT_OBJECT_0);
  for (size_t i = 0u; i < 4u; ++i) {
    assert(CloseHandle(workers[i]));
    EdrLiveProcessGeneration self = {
        reader_pid + (uint32_t)i, UINT64_C(0x7211), UINT64_C(116444736000000001)};
    edr_collector_file_io_test_self_identity(&self);
    make_event(&create, 12u, 1u, 8u, 0x721101u + i, 0u, old_name);
    make_event(&write, 16u, 1u, 8u, 0x721101u + i, 0x721102u, NULL);
    write.record.EventHeader.ProcessId = self.pid;
    EVENT_HEADER_EXTENDED_DATA_ITEM extended;
    memset(&extended, 0, sizeof(extended));
    extended.ExtType = 13u; extended.DataSize = sizeof(self.process_start_key);
    extended.DataPtr = (ULONGLONG)(ULONG_PTR)&self.process_start_key;
    write.record.ExtendedData = &extended; write.record.ExtendedDataCount = 1u;
    feed(&create, 100u); feed(&write, 150u);
    assert(bus.published == i + 1u);
  }
  edr_collector_file_io_test_canary_clock(0u);
}

static void test_no_lifetime_diagnostics(unsigned version, size_t width) {
  Fixture write, create, close;
  const uint64_t object = 0x721101u, key = 0x721102u;
  case_version = version; case_width = width;
  reset("write_no_lifetime_identity_object_matrix");
  for (unsigned actor = 0u; actor < 3u; ++actor) {
    for (unsigned missing_object = 0u; missing_object < 2u; ++missing_object) {
      EdrLiveProcessGeneration self = {
          actor == 2u ? 99999u : reader_pid, UINT64_C(0x7211), UINT64_C(116444736000000001)};
      edr_collector_file_io_test_self_identity(&self);
      make_event(&write, 16u, version, width, missing_object ? 0u : object, key, NULL);
      EVENT_HEADER_EXTENDED_DATA_ITEM extended;
      memset(&extended, 0, sizeof(extended));
      extended.ExtType = 13u; extended.DataSize = sizeof(self.process_start_key);
      extended.DataPtr = (ULONGLONG)(ULONG_PTR)&self.process_start_key;
      if (actor == 0u) { write.record.ExtendedData = &extended; write.record.ExtendedDataCount = 1u; }
      feed(&write, 150u);
      EdrCollectorHealth h;
      edr_collector_file_io_test_health(&h);
      unsigned added = actor * 2u + missing_object;
      assert(h.file_write_path_unresolved == added + 1u);
      assert(h.file_write_unresolved_reasons[EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME] == added + 1u);
      for (unsigned i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i)
        assert(h.file_write_no_lifetime_reasons[i] == (i <= added ? 1u : 0u));
      assert(!bus.published && !h.collector_dropped);
    }
  }
  for (unsigned mode = 0u; mode < 2u; ++mode) {
    reset(mode ? "write_prebirth_not_verified_self" : "write_conflicting_key_not_verified_self");
    EdrLiveProcessGeneration self = {reader_pid, 0x7211u,
        mode ? UINT64_C(116444736000000002) : UINT64_C(116444736000000001)};
    edr_collector_file_io_test_self_identity(&self);
    make_event(&write, 16u, version, width, object, key, NULL);
    uint64_t event_key = mode ? self.process_start_key : 0x9999u;
    EVENT_HEADER_EXTENDED_DATA_ITEM extended;
    memset(&extended, 0, sizeof(extended));
    extended.ExtType = 13u; extended.DataSize = sizeof(event_key);
    extended.DataPtr = (ULONGLONG)(ULONG_PTR)&event_key;
    write.record.ExtendedData = &extended; write.record.ExtendedDataCount = 1u;
    feed(&write, 150u);
    EdrCollectorHealth h; edr_collector_file_io_test_health(&h);
    assert(h.file_write_no_lifetime_reasons[EDR_FILE_WRITE_NO_LIFETIME_SELF_PID_OBJECT] == 1u);
    assert(!h.file_write_no_lifetime_reasons[EDR_FILE_WRITE_NO_LIFETIME_SELF_OBJECT]);
  }
  reset("object_history_occupancy_partition");
  make_event(&create, 12u, version, width, object, 0u, old_name); feed(&create, 100u);
  make_event(&create, 12u, version, width, object + 1u, 0u, old_name); feed(&create, 110u);
  make_event(&close, 14u, version, width, object + 1u, key, NULL); feed(&close, 200u);
  make_event(&create, 12u, version, width, object + 2u, 0u, old_name); feed(&create, 120u);
  make_event(&create, 12u, version, width, object + 2u, 0u, new_name); feed(&create, 120u);
  EdrCollectorHealth h; edr_collector_file_io_test_health(&h);
  assert(h.file_object_history_available && h.file_object_history_capacity == 8192u);
  assert(h.file_object_history_open_paths == 1u && h.file_object_history_open_unusable == 1u);
  assert(h.file_object_history_closed_lifetimes == 1u && h.file_object_history_close_boundaries == 1u);
  assert(!h.file_object_history_evictions);
}

static DWORD WINAPI concurrent_no_lifetime_failures(void *context) {
  for (unsigned i = 0u; i < 1000u; ++i) feed((Fixture *)context, 150u);
  return 0u;
}

static void test_concurrent_no_lifetime_snapshot(void) {
  Fixture write;
  HANDLE workers[4];
  reset("write_no_lifetime_snapshot_during_concurrent_decode");
  make_event(&write, 16u, 1u, 8u, 0u, 0x721102u, NULL);
  for (size_t i = 0u; i < 4u; ++i) {
    workers[i] = CreateThread(NULL, 0u, concurrent_no_lifetime_failures, &write, 0u, NULL);
    assert(workers[i]);
  }
  uint64_t deadline = GetTickCount64() + 30000u;
  DWORD wait;
  do {
    EdrCollectorHealth h;
    edr_collector_file_io_test_health(&h);
    uint64_t total = 0u;
    for (size_t i = 0u; i < EDR_FILE_WRITE_NO_LIFETIME_REASON_COUNT; ++i)
      total += h.file_write_no_lifetime_reasons[i];
    assert(total == h.file_write_unresolved_reasons[EDR_FILE_WRITE_UNRESOLVED_NO_LIFETIME]);
    assert(total == h.file_write_path_unresolved);
    wait = WaitForMultipleObjects(4u, workers, TRUE, 0u);
    assert(wait == WAIT_OBJECT_0 || wait == WAIT_TIMEOUT);
    assert(GetTickCount64() <= deadline);
    if (wait == WAIT_TIMEOUT) Sleep(1u);
  } while (wait == WAIT_TIMEOUT);
  for (size_t i = 0u; i < 4u; ++i) assert(CloseHandle(workers[i]));
  EdrCollectorHealth h; edr_collector_file_io_test_health(&h);
  assert(h.file_write_path_unresolved == 4000u);
  assert(h.file_write_no_lifetime_reasons[EDR_FILE_WRITE_NO_LIFETIME_OTHER_NO_OBJECT] == 4000u);
}

static void test_open_binding_under_close_pressure(unsigned version, size_t width) {
  Fixture create, close, write, read;
  const uint64_t object = 0x721101u, key = 0x721102u;
  case_version = version; case_width = width;
  reset("open_binding_survives_close_pressure_for_read_and_write");
  make_event(&create, 12u, version, width, object, 0u, old_name); feed(&create, 100u);
  for (unsigned i = 0u; i < 8192u; ++i) {
    make_event(&close, 14u, version, width, 0x900000u + i, 0u, NULL);
    feed(&close, 1000u + i);
  }
  make_event(&write, 16u, version, width, object, key, NULL);
  feed(&write, 10000u);
  if (bus.published != 1u) diagnose();
  assert(bus.published == 1u);
  EdrBehaviorRecord br; edr_behavior_from_slot(&bus.last, &br);
  assert(br.type == EDR_EVENT_FILE_WRITE && br.pid == reader_pid);
  assert(br.event_time_ns == 10000 && strcmp(br.file_path, old_path) == 0);
  make_event(&read, 15u, version, width, object, key, NULL);
  expect_read(&read, 10000u, old_path, key, object, "etw_fileobject_create");
  EdrCollectorHealth h; edr_collector_file_io_test_health(&h);
  assert(h.file_object_history_evictions > 0u && h.file_object_history_open_paths == 1u);
  assert(!h.file_write_path_unresolved && !h.collector_dropped && !h.queue_dropped);
  /* The retained path must still be invalidated by a delayed same-object
   * Close below the admission floor; it cannot escape its actual lifetime. */
  make_event(&close, 14u, version, width, object, key, NULL); feed(&close, 200u);
  feed(&write, 10000u);
  EdrEventSlot pending;
  edr_collector_file_io_test_health(&h);
  assert(bus.published == 2u && !edr_collector_file_io_test_pending(&pending));
  assert(h.file_write_path_resolved == 1u && h.file_write_path_unresolved == 1u);
  assert(!h.collector_dropped && !h.queue_dropped && !h.file_write_payload_incomplete);
  for (size_t i = 0u; i < EDR_FILE_WRITE_UNRESOLVED_REASON_COUNT; ++i) {
    assert(h.file_write_unresolved_reasons[i] ==
           (i == EDR_FILE_WRITE_UNRESOLVED_HISTORY_DISCARDED ? 1u : 0u));
  }
}

/* The native TDH provider decodes these real ProcessStop v0/v1/v2 layouts.
 * Only the PTC update sink is captured: this verifies the actual collector
 * hands it target birth/ExitTime, never logger StartKey/header notification. */
static void test_process_stop_target_binding(void) {
  extern unsigned edr_collector_test_stop_calls;
  extern uint32_t edr_collector_test_stop_pid;
  extern uint64_t edr_collector_test_stop_key, edr_collector_test_stop_birth,
                  edr_collector_test_stop_exit;
  extern EdrProcessExitResult edr_collector_test_stop_result;
  const uint64_t birth = UINT64_C(134364124853938854);
  const uint64_t exit = birth + UINT64_C(20000000);
  const uint64_t epoch = UINT64_C(116444736000000000);
  for (unsigned version = 0u; version <= 2u; ++version) {
    for (unsigned width = 4u; width <= 8u; width += 4u) {
    Fixture f;
    size_t used = 0u;
    memset(&f, 0, sizeof(f));
    f.record.EventHeader.ProviderId = EDR_ETW_GUID_KERNEL_PROCESS;
    f.record.EventHeader.Flags = width == 8u ? EVENT_HEADER_FLAG_64_BIT_HEADER
                                            : EVENT_HEADER_FLAG_32_BIT_HEADER;
    f.record.EventHeader.ProcessId = 4u; /* Different logger, as in native ETW. */
    f.record.EventHeader.EventDescriptor.Id = 2u;
    f.record.EventHeader.EventDescriptor.Task = 2u;
    f.record.EventHeader.EventDescriptor.Opcode = 2u;
    f.record.EventHeader.EventDescriptor.Version = (BYTE)version;
    f.record.EventHeader.EventDescriptor.Level = 4u;
    f.record.EventHeader.EventDescriptor.Keyword = 0x10u;
    f.record.EventHeader.TimeStamp.QuadPart = (LONGLONG)(exit + 112896u);
    number(&f, &used, 7448u, 4u);
    if (version == 2u) number(&f, &used, 987654u, 8u); /* SequenceNumber != native key. */
    number(&f, &used, birth, 8u);
    number(&f, &used, exit, 8u);
    for (unsigned i = 0u; i < 3u; ++i) number(&f, &used, 0u, 4u);
    for (unsigned i = 0u; i < 2u; ++i) number(&f, &used, 0u, 8u);
    if (version >= 1u) {
      number(&f, &used, 0u, 8u);
      for (unsigned i = 0u; i < 5u; ++i) number(&f, &used, 0u, 4u);
    }
    memcpy(f.data + used, "fixture.exe", sizeof("fixture.exe"));
    used += sizeof("fixture.exe");
    f.record.UserData = f.data;
    f.record.UserDataLength = (USHORT)used;
    uint64_t logger_key = UINT64_C(9999999);
    EVENT_HEADER_EXTENDED_DATA_ITEM extended = {0};
    extended.ExtType = 13u;
    extended.DataSize = sizeof(logger_key);
    extended.DataPtr = (ULONGLONG)(ULONG_PTR)&logger_key;
    f.record.ExtendedData = &extended;
    f.record.ExtendedDataCount = 1u;
    edr_collector_test_stop_result = EDR_PTC_EXIT_PENDING;
    unsigned before = edr_collector_test_stop_calls;
    assert(edr_collector_process_stop_test_observe(&f.record) == EDR_PTC_EXIT_PENDING);
    assert(edr_collector_test_stop_calls == before + 1u);
    assert(edr_collector_test_stop_pid == 7448u && edr_collector_test_stop_key == 0u);
    assert(edr_collector_test_stop_birth == birth);
    assert(edr_collector_test_stop_exit == (exit - epoch) * 100u);
    EdrSensorInterestEvent interest;
    assert(edr_tdh_build_sensor_interest_event(&f.record, EDR_EVENT_PROCESS_TERMINATE,
                                               "kproc", &interest));
    assert(interest.pid == 7448u && !interest.process_start_key);
    assert(interest.process_creation_filetime_100ns == birth);
    /* No logger extension is necessary; a different one cannot change target. */
    f.record.ExtendedDataCount = 0u;
    edr_collector_test_stop_result = EDR_PTC_EXIT_APPLIED;
    assert(edr_collector_process_stop_test_observe(&f.record) == EDR_PTC_EXIT_APPLIED);
    assert(edr_collector_test_stop_key == 0u && edr_collector_test_stop_birth == birth);
    edr_collector_test_stop_result = EDR_PTC_EXIT_CONFLICT;
    assert(edr_collector_process_stop_test_observe(&f.record) == EDR_PTC_EXIT_CONFLICT);
    edr_collector_test_stop_result = EDR_PTC_EXIT_CAPACITY;
    assert(edr_collector_process_stop_test_observe(&f.record) == EDR_PTC_EXIT_CAPACITY);
    before = edr_collector_test_stop_calls;
    f.record.UserDataLength = 2u;
    assert(edr_collector_process_stop_test_observe(&f.record) == -4);
    assert(edr_collector_test_stop_calls == before);
    f.record.UserDataLength = (USHORT)used;
    uint64_t invalid_exit = birth - 1u;
    memcpy(f.data + 4u + (version == 2u ? 8u : 0u) + 8u, &invalid_exit, 8u);
    assert(edr_collector_process_stop_test_observe(&f.record) == -4);
    assert(edr_collector_test_stop_calls == before);
    printf("process_stop v%u header%u native TDH target binding and rejection passed\n",
           version, width * 8u);
    }
  }
}

static void test_self_unresolved_write_cache_and_canary_invalidation(void) {
  const uint64_t object = UINT64_C(0x721191);
  const uint64_t key = UINT64_C(0x721192);
  EdrLiveProcessGeneration self = {
      reader_pid, UINT64_C(0x7211), UINT64_C(116444736000000001)};
  Fixture write, create;
  EdrCollectorHealth health;

  case_version = 1u;
  case_width = 8u;
  reset("self_unresolved_write_cache_and_canary_invalidation");
  edr_collector_file_io_test_self_identity(&self);
  make_event(&write, 16u, 1u, 8u, object, key, NULL);

  /* 1st pre-session self FileWrite keeps NO_LIFETIME accounting (0fa0c4cd),
   * while writes #2..#10 are suppressed in O(1) without growing unresolved counters. */
  feed(&write, 150u);
  edr_collector_file_io_test_health(&health);
  assert(health.file_write_path_unresolved == 1u);
  assert(health.file_write_no_lifetime_reasons[EDR_FILE_WRITE_NO_LIFETIME_SELF_PID_OBJECT] == 1u);
  assert(health.agent_self_direct_pid_suppressed == 0u);

  for (unsigned i = 0u; i < 9u; ++i) {
    feed(&write, 160u + i);
  }
  edr_collector_file_io_test_health(&health);
  assert(health.file_write_path_unresolved == 1u);
  assert(health.file_write_no_lifetime_reasons[EDR_FILE_WRITE_NO_LIFETIME_SELF_PID_OBJECT] == 1u);
  assert(health.agent_self_direct_pid_suppressed == 9u);
  assert(bus.published == 0u);

  /* Reusing the same FileObject for a Create of a canary path immediately invalidates
   * the cached entry so the subsequent FileWrite is resolved and published. */
  make_event(&create, 12u, 1u, 8u, object, 0u,
             L"C:\\Fixture\\EDR_POLICY_CANARY_reused.txt");
  feed(&create, 200u);
  feed(&write, 210u);
  edr_collector_file_io_test_health(&health);
  assert(bus.published == 1u);
  assert(health.file_write_path_unresolved == 1u);

  /* Non-self PID unresolved writes continue accounting every event. */
  make_event(&write, 16u, 1u, 8u, object + 10u, key + 10u, NULL);
  write.record.EventHeader.ProcessId = opener_pid;
  feed(&write, 220u);
  feed(&write, 230u);
  edr_collector_file_io_test_health(&health);
  assert(health.file_write_path_unresolved == 3u);
}

int main(void) {
  test_process_stop_target_binding();
  setvbuf(stderr, NULL, _IONBF, 0);
  fprintf(stderr, "[fixture] native collector diagnostic build; no ETW consumer is started, "
                  "so capability_healthy=0 is expected independently of Read publication\n");
  /* Do not inherit bypass/admission or debug settings from a developer shell. */
  assert(_putenv_s("EDR_COLLECTOR_ADMIT_ALL", "0") == 0);
  assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "0") == 0);
  assert(_putenv_s("EDR_TDH_DEBUG", "0") == 0);
  for (unsigned version = 0u; version <= 1u; ++version) {
    test_sequence(version, 4u);
    test_sequence(version, 8u);
    test_exact_cached_actor_provenance(version, 4u);
    test_exact_cached_actor_provenance(version, 8u);
    test_write_accounting(version, 4u);
    test_write_accounting(version, 8u);
    test_canary_processing_time(version, 4u);
    test_canary_processing_time(version, 8u);
    test_self_mutation_lifetime(version, 4u);
    test_self_mutation_lifetime(version, 8u);
    test_self_metadata_preserves_other_actor(version, 4u);
    test_self_metadata_preserves_other_actor(version, 8u);
    test_no_lifetime_diagnostics(version, 4u);
    test_no_lifetime_diagnostics(version, 8u);
    test_open_binding_under_close_pressure(version, 4u);
    test_open_binding_under_close_pressure(version, 8u);
  }
  test_concurrent_write_accounting();
  test_concurrent_canary_registration();
  test_concurrent_no_lifetime_snapshot();
  /* A long-lived Agent handle can have no retained Create or NameCreate.
   * Suppress only the proven live Agent generation before it opens a P0 gate. */
  reset("self_unbound_read_does_not_open_gate");
  EdrLiveProcessGeneration self = {
      reader_pid, UINT64_C(0x7211), UINT64_C(116444736000000001)};
  edr_collector_file_io_test_self_identity(&self);
  Fixture self_read;
  make_event(&self_read, 15u, 1u, 8u, UINT64_C(0x721100), UINT64_C(0x721101), NULL);
  feed(&self_read, 150u);
  EdrCollectorHealth health;
  EdrEventSlot pending;
  edr_collector_file_io_test_health(&health);
  assert(bus.published == 0u && !edr_collector_file_io_test_pending(&pending));
  assert(health.agent_self_direct_pid_suppressed == 1u);
  assert(health.file_read_name_cache_misses == 0u &&
         health.file_read_metadata_gate_staged == 0u);

  reset("explicit_self_diagnostics_retains_source_only");
  edr_collector_file_io_test_self_identity(&self);
  assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "1") == 0);
  expect_rejected(&self_read, 150u,
                  EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  assert(_putenv_s("EDR_COLLECTOR_KEEP_AGENT_SELF", "0") == 0);

  reset("precreation_pid_reuse_remains_source_only");
  self.creation_filetime_100ns = UINT64_C(116444736000000002);
  edr_collector_file_io_test_self_identity(&self);
  expect_rejected(&self_read, 150u, EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  edr_collector_file_io_test_health(&health);
  assert(health.agent_self_direct_pid_suppressed == 0u);

  reset("canary_marked_agent_read_remains_source_only");
  self.creation_filetime_100ns = UINT64_C(116444736000000001);
  edr_collector_file_io_test_self_identity(&self);
  edr_collector_register_policy_canary_process(reader_pid,
                                               "EDR_POLICY_CANARY_collector_fixture");
  FILETIME now;
  GetSystemTimePreciseAsFileTime(&now);
  uint64_t now_filetime = ((uint64_t)now.dwHighDateTime << 32u) | now.dwLowDateTime;
  assert(now_filetime > UINT64_C(116444736000000000));
  expect_rejected(&self_read,
                  (now_filetime - UINT64_C(116444736000000000)) * 100u,
                  EDR_P0_FILE_READ_REASON_CANONICAL_PATH_UNRESOLVED);
  edr_collector_file_io_test_health(&health);
  assert(health.agent_self_direct_pid_suppressed == 0u);

  test_self_unresolved_write_cache_and_canary_invalidation();

  puts("collector_file_read_windows: real metadata/resolver/slot/gate cases passed (v0/v1, 32/64-bit)");
  return 0;
}
