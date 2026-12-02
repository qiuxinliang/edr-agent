/* Pull signed policy through the production owner and observe the real event bus. */
#include "../src/core/agent.c"

#include <assert.h>
#include <fcntl.h>

static void emit_fixture(unsigned step, unsigned expected, int *probe) {
  char path[512];
  snprintf(path, sizeof(path), "%s/file-%u", getenv("EDR_INOTIFY_PATHS"), step);
  FILE *watch = fopen(path, "w");
  assert(watch && fputs("collector acceptance\n", watch) >= 0 && fclose(watch) == 0);
  const char *log_path = getenv("EDR_LINUX_AUDITD_LOG");
  if (access(log_path, F_OK) == 0) {
    FILE *audit = fopen(log_path, "a");
    long at = (long)time(NULL);
    assert(audit);
    assert(fprintf(audit,
        "type=SYSCALL msg=audit(%ld.123:%u): arch=c00000b7 syscall=221 success=yes exit=0 a0=0 a1=0 a2=0 a3=0 items=0 ppid=1 pid=%ld auid=0 uid=0 gid=0 ses=1 comm=\"true\" exe=\"/usr/bin/true\" key=\"collector_test\"\n"
        "type=EOE msg=audit(%ld.123:%u):\n", at, step, (long)getpid(), at, step) > 0);
    assert(fclose(audit) == 0);
  }
  const char *fifo = getenv("EDR_LINUX_EBPF_TRACE_PIPE_PATH");
  if (expected & EDR_LINUX_COLLECT_EBPF) {
    if (*probe < 0) {
      /* The managed writer also waits for a reader before writing its feed. */
      alarm(4);
      *probe = open(fifo, O_WRONLY | O_CLOEXEC);
      alarm(0);
    }
    assert(*probe >= 0);
    assert(dprintf(*probe, "syscall=execve pid=%ld ppid=1 comm=true exe=/usr/bin/true\n", (long)getpid()) > 0);
  } else {
    if (*probe >= 0) { close(*probe); *probe = -1; }
    int fd = open(fifo, O_WRONLY | O_NONBLOCK);
    assert(fd < 0 && (errno == ENXIO || errno == ENOENT));
  }
}

static unsigned consume_sources(EdrEventBus *bus) {
  unsigned sources = 0;
  EdrEventSlot event;
  while (edr_event_bus_try_pop(bus, &event)) {
    const char *data = (const char *)event.data;
    if (strstr(data, "prov=inotify\n")) sources |= EDR_LINUX_COLLECT_INOTIFY;
    if (strstr(data, "prov=auditd\n")) sources |= EDR_LINUX_COLLECT_AUDITD;
    if (strstr(data, "prov=ebpf\n")) sources |= EDR_LINUX_COLLECT_EBPF;
  }
  return sources;
}

int main(int argc, char **argv) {
  assert(argc == 7 && geteuid() == 0);
  EdrAgent *agent = edr_agent_create();
  assert(agent);
  agent->config_path = strdup(argv[6]);
  assert(agent->config_path && edr_config_load(agent->config_path, &agent->cfg) == EDR_OK);
  snprintf(agent->cfg.platform.rest_base_url, sizeof(agent->cfg.platform.rest_base_url), "%s", argv[1]);
  snprintf(agent->cfg.offline.queue_db_path, sizeof(agent->cfg.offline.queue_db_path), "%s", argv[5]);
  edr_ingest_http_configure(argv[1], "synthetic-tenant", "", "", "synthetic-endpoint", "test-v1",
                           argv[2], argv[3], argv[4], "pem", "", "", "direct", "", "");
  edr_resource_init(&agent->cfg);
  agent->event_bus = edr_event_bus_create(512);
  assert(agent->event_bus && edr_collector_start(agent->event_bus, &agent->cfg) == EDR_OK);
  agent->collector_started = 1;

  const unsigned expected[] = {7, 6, 5, 3, 3, 0, 7, 1, 1, 1, 1, 1, 1};
  unsigned previous = 0;
  EdrCollectorHealth prior = {0};
  int probe = -1;
  uint64_t last_remote = 0, last_health = 0;
  for (unsigned i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
    if (i == 8u) {
      assert(unlink(getenv("EDR_LINUX_AUDITD_LOG")) == 0);
      assert(unlink(getenv("EDR_LINUX_EBPF_TRACE_PIPE_PATH")) == 0);
    }
    agent->maintenance_schedule[0].interval_s = 60u;
    agent->maintenance_schedule[0].next_ns = 1u;
    edr_agent_poll_remote_config(agent, &last_remote, NULL);
    EdrConfig persisted;
    assert(edr_config_load(agent->config_path, &persisted) == EDR_OK);
    assert(edr_config_linux_collector_mask(&persisted) == (i == 8u ? 7 : expected[i]));
    assert(persisted.policy_v2.ransomware_managed_bait == ((i >= 2u && i <= 4u) || i >= 9u));
    assert(strcmp(persisted.policy_v2.ransomware_managed_bait_locations,
                  i >= 9u && i <= 11u ? "docs,projects" : "") == 0);
    assert(persisted.policy_v2.ransomware_managed_bait_interval_s == (i == 9u ? 5u : i == 10u || i == 11u ? 30u : 0u));
    if (i == 7u) {
      assert(persisted.linux_collectors.inotify == -1 && persisted.linux_collectors.auditd == -1 &&
             persisted.linux_collectors.ebpf == -1);
    }
    edr_config_free_heap(&persisted);

    (void)consume_sources(agent->event_bus);
    emit_fixture(i + 1, expected[i], &probe);
    unsigned received = 0;
    for (unsigned poll = 0; poll < 100; ++poll) {
      received |= consume_sources(agent->event_bus);
      if (received == expected[i] && poll >= 32u) break;
      usleep(20000);
    }
    if (received != expected[i]) fprintf(stderr, "step %u expected %u got %u\n", i, expected[i], received);
    assert(received == expected[i]);

    EdrCollectorHealth health;
    assert(edr_collector_get_health(&health) == 0);
    if ((previous & expected[i]) & EDR_LINUX_COLLECT_INOTIFY) assert(health.inotify_events > prior.inotify_events);
    if ((previous & expected[i]) & EDR_LINUX_COLLECT_AUDITD) assert(health.auditd_session_events > prior.auditd_session_events);
    if ((previous & expected[i]) & EDR_LINUX_COLLECT_EBPF) assert(health.ebpf_session_events > prior.ebpf_session_events);
    if (i == 8u) assert(health.auditd_enabled && !health.auditd_running && health.auditd_last_error[0] &&
                        health.ebpf_enabled && !health.ebpf_running && health.ebpf_last_error[0]);
    if (i == 3u) {
      FILE *bait = fopen(getenv("EDR_MANAGED_RANSOM_BAIT_PATH"), "wb");
      assert(bait && fputs("harmless test file change\n", bait) >= 0 && fclose(bait) == 0);
    }
    if (i == 10u) {
      char root[1024], docs[1100], projects[1100];
      edr_agent_config_dir(agent->config_path, root, sizeof(root));
      snprintf(docs, sizeof(docs), "%s/shares/docs.txt", root);
      snprintf(projects, sizeof(projects), "%s/backups/projects.txt", root);
      assert(access(docs, F_OK) == 0 && access(projects, F_OK) == 0);
      edr_agent_poll_managed_bait(agent);
      FILE *bait = fopen(docs, "wb");
      assert(bait && fputs("dedicated bait mutation\n", bait) >= 0 && fclose(bait) == 0);
      assert(unlink(projects) == 0);
      uint64_t now = edr_monotonic_ns();
      assert(now > 31u * 1000000000ULL);
      agent->managed_bait_last_check_ns = now - 15u * 1000000000ULL;
      edr_agent_poll_managed_bait(agent);
      for (size_t loc = 0; loc < agent->managed_bait_location_count; ++loc)
        assert(strcmp(agent->managed_bait_locations[loc].bait.status, "monitoring") == 0);
      agent->managed_bait_last_check_ns = now - 31u * 1000000000ULL;
    }
    edr_agent_poll_engine_health(agent, &last_health, 1);
    prior = health;
    previous = expected[i];
  }
  assert(probe < 0);
  edr_agent_destroy(agent);
  return 0;
}
