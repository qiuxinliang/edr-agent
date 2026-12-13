/* Optional local audit/connector attribution. This state has one owner, the
 * audit thread. Connector occurrence timestamps do not become start keys. */
#define AUDIT_FORK_SLOTS 128u
#define AUDIT_FORK_PENDING 64u
#define AUDIT_FORK_TIMEOUT_NS UINT64_C(8000000000)
#define AUDIT_FORK_SNAPSHOT_WAIT_NS UINT64_C(1250000000)
#define AUDIT_FORK_CLOCK_MARGIN_NS UINT64_C(2000000)
#define AUDIT_FORK_WATERMARK_INTERVAL_NS UINT64_C(500000000)
#define AUDIT_FORK_COVERAGE_ATTEMPTS 8u
#define AUDIT_FORK_KEY "edr_proc_fork"

typedef struct {
  EdrLinuxLifecycleWindow interval;
  uint32_t creator, child;
  char name[EDR_LINUX_FORK_CREATOR_NAME_CAP];
} AuditForkSource;

typedef struct {
  EdrEventSlot slot;
  EdrLinuxLifecycleWindow interval;
  EdrLinuxLifecycleWindow snapshot;
  uint64_t child_start_ns, parent_start_ns;
  char parent_exe[PATH_MAX];
  uint32_t creator, child;
  uint64_t clock_epoch;
  int source_held;
  int creator_fallback;
} AuditForkPending;

static struct {
  int fd;
  int ack;
  uint32_t port;
  uint64_t ack_deadline;
  uint64_t last_watermark_ns;
  unsigned coverage_attempts;
  int coverage_ready;
  uint64_t suspend_low_ns, suspend_high_ns;
  EdrLinuxLifecycleProof connector;
  AuditForkSource forks[AUDIT_FORK_SLOTS];
  AuditForkPending pending[AUDIT_FORK_PENDING];
  unsigned next_fork;
} s_audit_fork = { .fd = -1 };

static uint64_t audit_fork_clock(clockid_t clock) {
  struct timespec value;
  if (clock_gettime(clock, &value) != 0) return 0;
  return (uint64_t)value.tv_sec * UINT64_C(1000000000) + (uint64_t)value.tv_nsec;
}

static int audit_fork_cpu_mask(unsigned char mask[EDR_LINUX_LIFECYCLE_CPUS]) {
  FILE *file = fopen("/sys/devices/system/cpu/online", "r");
  char list[2048];
  if (!file) return 0;
  int read = fgets(list, sizeof(list), file) && strchr(list, '\n');
  fclose(file);
  if (!read) return 0;
  memset(mask, 0, EDR_LINUX_LIFECYCLE_CPUS);
  for (const char *s = list; *s && *s != '\n';) {
    char *next;
    if (*s < '0' || *s > '9') return 0;
    unsigned long first = strtoul(s, &next, 10), last = first;
    if (*next == '-') {
      s = next + 1;
      if (*s < '0' || *s > '9') return 0;
      last = strtoul(s, &next, 10);
    }
    if (last < first || last >= EDR_LINUX_LIFECYCLE_CPUS) return 0;
    for (unsigned long cpu = first; cpu <= last; ++cpu) mask[cpu] = 1;
    if (*next != ',' && *next != '\n') return 0;
    s = *next == ',' ? next + 1 : next;
  }
  return 1;
}

static int audit_fork_control(enum proc_cn_mcast_op op) {
  _Alignas(struct nlmsghdr) unsigned char packet[NLMSG_SPACE(sizeof(struct cn_msg) + sizeof(op))] = {0};
  struct nlmsghdr *header = (struct nlmsghdr *)packet;
  header->nlmsg_len = NLMSG_LENGTH(sizeof(struct cn_msg) + sizeof(op));
  header->nlmsg_type = NLMSG_DONE;
  header->nlmsg_pid = s_audit_fork.port;
  struct cn_msg *message = NLMSG_DATA(header);
  message->id.idx = CN_IDX_PROC;
  message->id.val = CN_VAL_PROC;
  message->seq = s_audit_fork.port;
  message->len = sizeof(op);
  memcpy(message->data, &op, sizeof(op));
  const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
  return sendto(s_audit_fork.fd, packet, header->nlmsg_len, 0,
                (const struct sockaddr *)&kernel, sizeof(kernel)) == (ssize_t)header->nlmsg_len;
}

static void audit_fork_disable(void) {
  if (s_audit_fork.fd >= 0) {
    if (s_audit_fork.ack) (void)audit_fork_control(PROC_CN_MCAST_IGNORE);
    close(s_audit_fork.fd);
    s_audit_fork.fd = -1;
  }
  s_audit_fork.ack = 0;
  s_audit_fork.coverage_ready = 0;
  s_audit_fork.coverage_attempts = 0;
  s_audit_fork.last_watermark_ns = 0;
  edr_linux_lifecycle_reset(&s_audit_fork.connector);
}

static void audit_fork_start(void) {
  unsigned char cpus[EDR_LINUX_LIFECYCLE_CPUS];
  if (!audit_fork_cpu_mask(cpus)) {
    fprintf(stderr, "[collector_linux] audit fork creator unavailable: CPU coverage\n");
    return;
  }
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i)
    s_audit_fork.connector.cpu[i].online = cpus[i];
  s_audit_fork.fd = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, NETLINK_CONNECTOR);
  if (s_audit_fork.fd >= 0) {
    struct sockaddr_nl address = { .nl_family = AF_NETLINK, .nl_groups = CN_IDX_PROC };
    socklen_t length = sizeof(address);
    if (bind(s_audit_fork.fd, (struct sockaddr *)&address, sizeof(address)) == 0 &&
        getsockname(s_audit_fork.fd, (struct sockaddr *)&address, &length) == 0) {
      s_audit_fork.port = address.nl_pid;
      s_audit_fork.ack_deadline = audit_fork_clock(CLOCK_MONOTONIC) + UINT64_C(3000000000);
      if (audit_fork_control(PROC_CN_MCAST_LISTEN)) return;
    }
  }
  audit_fork_disable();
  fprintf(stderr, "[collector_linux] audit fork creator unavailable: connector subscription\n");
}

static int audit_fork_connector_event(const struct cn_msg *message, size_t available) {
  if (available < sizeof(*message)) return 0;
  if (message->id.idx != CN_IDX_PROC || message->id.val != CN_VAL_PROC) return 1;
  if (message->len > available - sizeof(*message) ||
      message->len < offsetof(struct proc_event, event_data)) return 0;
  struct proc_event event = {0};
  size_t length = message->len < sizeof(event) ? message->len : sizeof(event);
  memcpy(&event, message->data, length);
  if (event.what == PROC_EVENT_NONE) {
    if (message->seq != s_audit_fork.port || message->ack != 1) return 1;
    if (length < offsetof(struct proc_event, event_data) + sizeof(event.event_data.ack) ||
        event.event_data.ack.err) return 0;
    s_audit_fork.ack = 1;
    fprintf(stderr, "[collector_linux] audit fork creator connector acknowledged; establishing CPU coverage\n");
    return 1;
  }
  if (!s_audit_fork.ack) return 1;
  EdrLinuxLifecycleWitness witness = { .monotonic_ns = event.timestamp_ns };
  if (event.what == PROC_EVENT_FORK) {
    if (length < offsetof(struct proc_event, event_data) + sizeof(event.event_data.fork)) return 0;
    if (event.event_data.fork.child_pid == event.event_data.fork.child_tgid) {
      witness.kind = EDR_LINUX_LIFECYCLE_FORK;
      witness.pid = (uint32_t)event.event_data.fork.child_tgid;
      witness.parent_pid = (uint32_t)event.event_data.fork.parent_tgid;
      if (s_audit_live_identity_on) {
        witness.start_ns = edr_linux_audit_read_birth(witness.pid, witness.parent_pid);
        if (witness.start_ns) witness.birth_observed_ns = audit_fork_clock(CLOCK_MONOTONIC);
      }
    }
  } else if (event.what == PROC_EVENT_EXEC) {
    if (length < offsetof(struct proc_event, event_data) + sizeof(event.event_data.exec)) return 0;
    if (event.event_data.exec.process_pid == event.event_data.exec.process_tgid) {
      witness.kind = EDR_LINUX_LIFECYCLE_EXEC;
      witness.pid = (uint32_t)event.event_data.exec.process_tgid;
    }
  } else if (event.what == PROC_EVENT_EXIT) {
    /* Newer headers append parent IDs after the legacy pid/tgid/exit fields. */
    if (length < offsetof(struct proc_event, event_data.exit.process_tgid) +
                 sizeof(event.event_data.exit.process_tgid)) return 0;
    if (event.event_data.exit.process_pid == event.event_data.exit.process_tgid) {
      witness.kind = EDR_LINUX_LIFECYCLE_EXIT;
      witness.pid = (uint32_t)event.event_data.exit.process_tgid;
    }
  }
  (void)edr_linux_lifecycle_observe(&s_audit_fork.connector, event.cpu, message->seq, &witness);
  return 1;
}

static void audit_fork_drain_connector(void) {
  if (s_audit_fork.fd < 0) return;
  if (!s_audit_fork.ack && audit_fork_clock(CLOCK_MONOTONIC) >= s_audit_fork.ack_deadline) {
    audit_fork_disable();
    fprintf(stderr, "[collector_linux] audit fork creator unavailable: connector acknowledgment timeout\n");
    return;
  }
  for (unsigned attempt = 0; attempt < 256u; ++attempt) {
    _Alignas(struct nlmsghdr) unsigned char payload[8192];
    struct sockaddr_nl from = {0};
    struct iovec bytes = { .iov_base = payload, .iov_len = sizeof(payload) };
    struct msghdr datagram = { .msg_name = &from, .msg_namelen = sizeof(from),
                              .msg_iov = &bytes, .msg_iovlen = 1 };
    ssize_t n = recvmsg(s_audit_fork.fd, &datagram, MSG_DONTWAIT);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) return;
    if (n < 0 || (datagram.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
      edr_linux_lifecycle_reset(&s_audit_fork.connector);
      if (n < 0 && errno != ENOBUFS) audit_fork_disable();
      return;
    }
    if (datagram.msg_namelen < sizeof(from) || from.nl_family != AF_NETLINK || from.nl_pid != 0)
      continue;
    int remaining = (int)n;
    for (const struct nlmsghdr *header = (const struct nlmsghdr *)payload;
         NLMSG_OK(header, remaining); header = NLMSG_NEXT(header, remaining)) {
      if (header->nlmsg_type == NLMSG_DONE &&
          !audit_fork_connector_event(NLMSG_DATA(header), NLMSG_PAYLOAD(header, 0))) {
        if (!s_audit_fork.ack) audit_fork_disable();
        edr_linux_lifecycle_reset(&s_audit_fork.connector);
        return;
      }
      if (header->nlmsg_type == NLMSG_OVERRUN || header->nlmsg_type == NLMSG_ERROR) {
        edr_linux_lifecycle_reset(&s_audit_fork.connector);
        return;
      }
    }
    if (remaining) edr_linux_lifecycle_reset(&s_audit_fork.connector);
  }
}

static int audit_fork_interval(uint64_t timestamp, EdrLinuxLifecycleWindow *out) {
  if (!s_audit_fork.ack || !audit_clock_covers(timestamp)) return 0;
  uint64_t before = audit_fork_clock(CLOCK_MONOTONIC);
  uint64_t boot = audit_fork_clock(CLOCK_BOOTTIME);
  uint64_t real = audit_fork_clock(CLOCK_REALTIME);
  uint64_t after = audit_fork_clock(CLOCK_MONOTONIC);
  if (!before || boot < before || real < timestamp || real < before || after < before ||
      after - before > AUDIT_FORK_CLOCK_MARGIN_NS || real - timestamp > AUDIT_FORK_TIMEOUT_NS ||
      !audit_clock_covers(timestamp)) return 0;
  uint64_t low = boot > after ? boot - after : 0, high = boot - before;
  if (s_audit_fork.suspend_high_ns + AUDIT_FORK_CLOCK_MARGIN_NS < low ||
      high + AUDIT_FORK_CLOCK_MARGIN_NS < s_audit_fork.suspend_low_ns) {
    memset(s_audit_fork.forks, 0, sizeof(s_audit_fork.forks));
    edr_linux_lifecycle_reset(&s_audit_fork.connector);
  }
  s_audit_fork.suspend_low_ns = low;
  s_audit_fork.suspend_high_ns = high;
  uint64_t elapsed_upper = real - timestamp + AUDIT_FORK_CLOCK_MARGIN_NS;
  if (elapsed_upper >= before) return 0;
  *out = (EdrLinuxLifecycleWindow){before - elapsed_upper, after};
  return 1;
}

static void audit_fork_parent_record(const char *line, uint64_t timestamp) {
  if (!s_audit_fork.ack) return;
  char key[64], success[8], image[PATH_MAX];
  copy_between_quotes(line, "key=", key, sizeof(key));
  if (strcmp(key, AUDIT_FORK_KEY)) return;
  unsigned long arch = audit_hex_field(line, "arch=", 0);
  long syscall = audit_long_field(line, "syscall=", -1);
  /* fork/clone use the parent task as the creator. vfork behaves similarly.
   * Explicit thread, inherited-parent and namespace creation are rejected. */
  int clone_call = (arch == AUDIT_ARCH_X86_64 && syscall == 56) ||
                   (arch == AUDIT_ARCH_AARCH64 && syscall == 220) ||
                   (arch == AUDIT_ARCH_I386 && syscall == 120);
  if (!clone_call && !(arch == AUDIT_ARCH_X86_64 && (syscall == 57 || syscall == 58)) &&
      !(arch == AUDIT_ARCH_I386 && (syscall == 2 || syscall == 190))) return;
  if (clone_call &&
      (audit_hex_field(line, "a0=", ULONG_MAX) &
       (CLONE_THREAD | CLONE_PARENT | CLONE_NEWPID | CLONE_VM))) return;
  copy_between_quotes(line, "success=", success, sizeof(success));
  copy_between_quotes(line, "exe=", image, sizeof(image));
  long creator = audit_long_field(line, "pid=", -1);
  long child = audit_long_field(line, "exit=", -1);
  if (strcmp(success, "yes") || creator <= 0 || child <= 0 || creator == child ||
      (unsigned long)creator > UINT32_MAX || (unsigned long)child > UINT32_MAX ||
      image[0] != '/' || strpbrk(image, "\r\n")) return;
  const char *name = strrchr(image, '/') + 1;
  if (!name[0] || strlen(name) >= EDR_LINUX_FORK_CREATOR_NAME_CAP || strstr(name, " (deleted)")) return;
  EdrLinuxLifecycleWindow interval;
  if (!audit_fork_interval(timestamp, &interval)) return;
  AuditForkSource *slot = &s_audit_fork.forks[s_audit_fork.next_fork++ % AUDIT_FORK_SLOTS];
  *slot = (AuditForkSource){ .interval = interval, .creator = (uint32_t)creator,
                             .child = (uint32_t)child };
  memcpy(slot->name, name, strlen(name) + 1u);
}

static int publish_audit_slot(const EdrEventSlot *slot) {
  if (edr_event_bus_try_push(s_bus, slot)) {
    pthread_mutex_lock(&s_health_lock);
    s_health.auditd_session_events++;
    pthread_mutex_unlock(&s_health_lock);
    return 1;
  }
  atomic_fetch_add(&s_dropped, 1u);
  return 0;
}

static int audit_append_parent_image(EdrEventSlot *slot, const char *parent_exe) {
  size_t room = sizeof(slot->data) - strlen((const char *)slot->data);
  return room >= sizeof("parent_img=\n") + strlen(parent_exe) &&
      audit_append_field((char *)slot->data, sizeof(slot->data), "parent_img", parent_exe);
}

static int audit_fork_defer_child(const EdrEventSlot *slot, uint32_t creator, uint32_t child,
                                  const char *exe, int creator_fallback) {
  EdrLinuxLifecycleWindow interval;
  if (!creator || !child || creator == child || !audit_fork_interval(slot->timestamp_ns, &interval)) return 0;
  for (unsigned i = 0; i < AUDIT_FORK_PENDING; ++i) {
    AuditForkPending *pending = &s_audit_fork.pending[i];
    if (pending->child) continue;
    pending->slot = *slot;
    pending->interval = interval;
    pending->clock_epoch = s_audit_clock_since_ns;
    pending->snapshot = (EdrLinuxLifecycleWindow){0};
    pending->creator_fallback = creator_fallback;
    if (s_audit_live_identity_on) {
      uint64_t before = audit_fork_clock(CLOCK_MONOTONIC);
      if (before && edr_linux_audit_recent_pair(child, creator, exe, slot->timestamp_ns,
              s_boot_epoch_s, &pending->child_start_ns, &pending->parent_start_ns,
              pending->parent_exe, sizeof(pending->parent_exe))) {
        uint64_t after = audit_fork_clock(CLOCK_MONOTONIC);
        if (after >= before && audit_clock_covers(slot->timestamp_ns) &&
            pending->clock_epoch == s_audit_clock_since_ns)
          pending->snapshot = (EdrLinuxLifecycleWindow){before, after};
      }
    }
    /* Give the kernel stream time to close the read window. The Web rule
     * keeps its creator-only delivery path when no live pair was read. */
    pending->source_held = pending->snapshot.lower_ns != 0 ||
        (s_audit_live_identity_on && !creator_fallback);
    if (!pending->source_held && !publish_audit_slot(slot)) return 1;
    pending->creator = creator;
    pending->child = child;
    return 1;
  }
  return 0;
}

static int audit_fork_verify_cpu_map(void) {
  unsigned char cpus[EDR_LINUX_LIFECYCLE_CPUS];
  if (!audit_fork_cpu_mask(cpus)) {
    audit_fork_disable();
    return 0;
  }
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    if (cpus[i] != s_audit_fork.connector.cpu[i].online) {
      audit_fork_disable();
      fprintf(stderr, "[collector_linux] audit fork creator unavailable: CPU topology changed\n");
      return 0;
    }
  }
  return 1;
}

static int audit_fork_advance_watermarks(uint64_t now, int establish_coverage) {
  if (s_audit_fork.last_watermark_ns &&
      now - s_audit_fork.last_watermark_ns < AUDIT_FORK_WATERMARK_INTERVAL_NS) return 1;
  if (establish_coverage && ++s_audit_fork.coverage_attempts > AUDIT_FORK_COVERAGE_ATTEMPTS)
    return 0;
  s_audit_fork.last_watermark_ns = now;
  cpu_set_t original;
  char name[16] = {0};
  if (sched_getaffinity(0, sizeof(original), &original) != 0 ||
      prctl(PR_GET_NAME, (unsigned long)name, 0ul, 0ul, 0ul) != 0) return 0;
  unsigned count = 0;
  for (unsigned i = 0; i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    if (!s_audit_fork.connector.cpu[i].online) continue;
    if (!CPU_ISSET(i, &original) || ++count > 64u) return 0;
  }
  int ok = count != 0;
  for (unsigned i = 0; ok && i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    if (!s_audit_fork.connector.cpu[i].online) continue;
    cpu_set_t only;
    CPU_ZERO(&only);
    CPU_SET(i, &only);
    ok = sched_setaffinity(0, sizeof(only), &only) == 0 &&
         prctl(PR_SET_NAME, (unsigned long)name, 0ul, 0ul, 0ul) == 0;
  }
  /* PR_SET_NAME with the unchanged name generates a native COMM event.
   * The received sequence/clock still has to demonstrate the watermark. */
  int restored = sched_setaffinity(0, sizeof(original), &original) == 0;
  return ok && restored;
}

static void audit_fork_publish_pending(int stop) {
  uint64_t now = audit_fork_clock(CLOCK_MONOTONIC);
  int establish_coverage = 0, may_need_watermark = 0;
  /* Establish a lower bound on quiet CPUs before the first candidate. A
   * later watermark can close a window but cannot reconstruct lost history. */
  for (unsigned i = 0; s_audit_fork.ack && i < EDR_LINUX_LIFECYCLE_CPUS; ++i) {
    const EdrLinuxLifecycleCpu *cpu = &s_audit_fork.connector.cpu[i];
    if (cpu->online && !cpu->first_ns) {
      establish_coverage = 1;
      break;
    }
  }
  if (s_audit_fork.ack && !establish_coverage && !s_audit_fork.coverage_ready) {
    s_audit_fork.coverage_ready = 1;
    s_audit_fork.coverage_attempts = 0;
    fprintf(stderr, "[collector_linux] audit fork creator CPU coverage established\n");
  } else if (s_audit_fork.coverage_ready && establish_coverage) {
    s_audit_fork.coverage_ready = 0;
    fprintf(stderr, "[collector_linux] audit fork creator coverage interrupted; reestablishing it\n");
  }
  for (unsigned i = 0; i < AUDIT_FORK_PENDING; ++i) {
    AuditForkPending *pending = &s_audit_fork.pending[i];
    if (!pending->child) continue;
    int healthy = !stop && s_audit_fork.ack && now &&
        audit_clock_covers(pending->slot.timestamp_ns) &&
        pending->clock_epoch == s_audit_clock_since_ns;
    const AuditForkSource *creator = NULL;
    int snapshot_verified = 0;
    if (healthy) {
      for (unsigned j = 0; j < AUDIT_FORK_SLOTS; ++j) {
        const AuditForkSource *fork = &s_audit_fork.forks[j];
        if (fork->child != pending->child || fork->creator != pending->creator) continue;
        may_need_watermark = 1;
        int continuous = 0;
        if (!edr_linux_lifecycle_creator(&s_audit_fork.connector, pending->child,
                pending->creator, fork->interval, pending->interval,
                pending->snapshot.lower_ns ? &pending->snapshot : NULL, &continuous)) continue;
        if (creator) {
          creator = NULL;
          healthy = 0;
          break;
        }
        creator = fork;
        snapshot_verified = continuous;
      }
    }
    int creator_verified = creator && audit_fork_verify_cpu_map();
    if (creator_verified && pending->source_held && snapshot_verified &&
        !strcmp(strrchr(pending->parent_exe, '/') + 1, creator->name) &&
        audit_append_parent_image(&pending->slot, pending->parent_exe)) {
      pending->slot.size = (uint32_t)strlen((const char *)pending->slot.data);
      pending->slot.linux_child_start_ns = pending->child_start_ns;
      pending->slot.linux_parent_start_ns = pending->parent_start_ns;
      pending->slot.linux_boot_epoch_s = s_boot_epoch_s;
      (void)publish_audit_slot(&pending->slot);
      pending->child = 0;
      continue;
    }
    if (healthy && s_audit_fork.ack && pending->source_held && !pending->creator_fallback) {
      may_need_watermark = 1;
      uint64_t birth = edr_linux_lifecycle_exec_start(&s_audit_fork.connector, pending->child,
                                                     pending->creator, pending->interval);
      if (birth && audit_fork_verify_cpu_map()) {
        pending->slot.linux_child_start_ns = birth;
        pending->slot.linux_boot_epoch_s = s_boot_epoch_s;
        pending->slot.linux_audit_birth_only = true;
        (void)publish_audit_slot(&pending->slot);
        pending->child = 0;
        continue;
      }
    }
    healthy = healthy && s_audit_fork.ack;
    if (pending->source_held) {
      if (healthy && !snapshot_verified && now >= pending->interval.upper_ns &&
          now - pending->interval.upper_ns < AUDIT_FORK_SNAPSHOT_WAIT_NS) continue;
      pending->snapshot = (EdrLinuxLifecycleWindow){0};
      pending->source_held = 0;
      if (!publish_audit_slot(&pending->slot)) {
        pending->child = 0;
        continue;
      }
    }
    if (creator_verified && pending->creator_fallback) {
      memcpy(pending->slot.linux_audit_fork_creator, creator->name, strlen(creator->name) + 1u);
      (void)publish_audit_slot(&pending->slot);
      pending->child = 0;
      continue;
    }
    if (pending->creator_fallback && healthy && now >= pending->interval.upper_ns &&
        now - pending->interval.upper_ns < AUDIT_FORK_TIMEOUT_NS) {
      continue;
    }
    pending->child = 0;
  }
  if ((establish_coverage || may_need_watermark) && !stop && now &&
      !audit_fork_advance_watermarks(now, establish_coverage)) {
    fprintf(stderr, "[collector_linux] audit fork creator unavailable: per-CPU watermark\n");
    audit_fork_disable();
  }
}

static void audit_fork_wait_for_next_audit_read(void) {
  if (s_audit_fork.fd < 0) {
    usleep(250000);
    return;
  }
  uint64_t start = audit_fork_clock(CLOCK_MONOTONIC);
  if (!start) {
    usleep(250000);
    return;
  }
  uint64_t until = start + UINT64_C(250000000);
  while (!s_stop_audit && s_audit_fork.fd >= 0) {
    uint64_t now = audit_fork_clock(CLOCK_MONOTONIC);
    if (now < start || now >= until) break;
    int remaining = (int)((until - now + UINT64_C(999999)) / UINT64_C(1000000));
    struct pollfd process = {.fd = s_audit_fork.fd, .events = POLLIN};
    if (poll(&process, 1, remaining) <= 0) break;
    audit_fork_drain_connector();
    audit_fork_publish_pending(0);
  }
}
