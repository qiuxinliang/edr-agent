#include "edr/linux_host_capabilities.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __linux__
#include <fcntl.h>
#include <linux/bpf.h>
#include <linux/fanotify.h>
#include <linux/netlink.h>
#include <sys/fanotify.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#ifndef BPF_MAP_TYPE_RINGBUF
#define BPF_MAP_TYPE_RINGBUF 27
#endif
#endif

static void cap_trim(char *s) {
  if (!s) return;
  char *p = s;
  while (*p && isspace((unsigned char)*p)) p++;
  if (p != s) memmove(s, p, strlen(p) + 1u);
  size_t n = strlen(s);
  while (n > 0u && isspace((unsigned char)s[n - 1u])) s[--n] = '\0';
}

static void cap_lower(char *s) {
  if (!s) return;
  for (; *s; s++) *s = (char)tolower((unsigned char)*s);
}

static int cap_token_eq(const char *list, const char *delim, const char *target) {
  if (!list || !list[0] || !target || !target[0]) return 0;
  char buf[512];
  snprintf(buf, sizeof(buf), "%s", list);
  char *p = buf;
  while (*p) {
    p += strspn(p, delim);
    if (!*p) break;
    size_t tlen = strcspn(p, delim);
    char saved = p[tlen];
    p[tlen] = '\0';
    cap_trim(p);
    cap_lower(p);
    if (strcmp(p, target) == 0) return 1;
    p += tlen;
    if (saved != '\0') p++;
  }
  return 0;
}

static const char *map_exact_family(const char *id) {
  if (!id || !id[0]) return NULL;
  if (strcmp(id, "kylin") == 0 || strcmp(id, "kylinlinux") == 0 ||
      strcmp(id, "kylin-sec") == 0 || strcmp(id, "neokylin") == 0) return "kylin";
  if (strcmp(id, "openeuler") == 0 || strcmp(id, "euleros") == 0) return "openeuler";
  if (strcmp(id, "uos") == 0 || strcmp(id, "deepin") == 0) return "uos";
  if (strcmp(id, "anolis") == 0 || strcmp(id, "opencloudos") == 0) return "anolis";
  if (strcmp(id, "centos") == 0 || strcmp(id, "rhel") == 0 ||
      strcmp(id, "rocky") == 0 || strcmp(id, "almalinux") == 0 ||
      strcmp(id, "ol") == 0 || strcmp(id, "fedora") == 0) return "rhel";
  if (strcmp(id, "ubuntu") == 0 || strcmp(id, "debian") == 0) return "debian";
  if (strcmp(id, "sles") == 0 || strcmp(id, "opensuse") == 0 ||
      strcmp(id, "opensuse-leap") == 0 || strcmp(id, "opensuse-tumbleweed") == 0) return "suse";
  if (strcmp(id, "alpine") == 0) return "alpine";
  return NULL;
}

void edr_linux_capabilities_parse_os_family(const char *os_release_text, char *out, size_t cap) {
  if (!out || cap == 0u) return;
  snprintf(out, cap, "%s", "unknown");
  if (!os_release_text || !os_release_text[0]) return;

  char id[128] = {0};
  char id_like[256] = {0};
  const char *p = os_release_text;
  while (*p) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    char line[512];
    if (len >= sizeof(line)) len = sizeof(line) - 1u;
    memcpy(line, p, len);
    line[len] = '\0';
    cap_trim(line);
    if (line[0] && line[0] != '#') {
      char *eq = strchr(line, '=');
      if (eq) {
        *eq = '\0';
        char *val = eq + 1;
        cap_trim(val);
        size_t vlen = strlen(val);
        if (vlen >= 2u && ((val[0] == '"' && val[vlen - 1u] == '"') ||
                           (val[0] == '\'' && val[vlen - 1u] == '\''))) {
          val[vlen - 1u] = '\0';
          val++;
        }
        if (strcmp(line, "ID") == 0) {
          snprintf(id, sizeof(id), "%s", val);
          cap_lower(id);
        } else if (strcmp(line, "ID_LIKE") == 0) {
          snprintf(id_like, sizeof(id_like), "%s", val);
          cap_lower(id_like);
        }
      }
    }
    if (!nl) break;
    p = nl + 1;
  }

  const char *family = map_exact_family(id);
  if (!family && id_like[0]) {
    if (cap_token_eq(id_like, " \t,", "openeuler")) family = "openeuler";
    else if (cap_token_eq(id_like, " \t,", "rhel") ||
             cap_token_eq(id_like, " \t,", "centos") ||
             cap_token_eq(id_like, " \t,", "fedora")) family = "rhel";
    else if (cap_token_eq(id_like, " \t,", "debian") ||
             cap_token_eq(id_like, " \t,", "ubuntu")) family = "debian";
    else if (cap_token_eq(id_like, " \t,", "suse") ||
             cap_token_eq(id_like, " \t,", "sles")) family = "suse";
  }
  snprintf(out, cap, "%s", family ? family : "unknown");
}

int edr_linux_capabilities_parse_cap_eff(const char *proc_status_text, uint64_t *cap_eff_out) {
  if (!proc_status_text || !cap_eff_out) return -1;
  const char *p = proc_status_text;
  while (*p) {
    const char *nl = strchr(p, '\n');
    size_t len = nl ? (size_t)(nl - p) : strlen(p);
    if (strncmp(p, "CapEff:", 7u) == 0) {
      char line[128];
      size_t take = len - 7u;
      if (take >= sizeof(line)) take = sizeof(line) - 1u;
      memcpy(line, p + 7u, take);
      line[take] = '\0';
      cap_trim(line);
      if (!line[0]) return -1;
      char *end = NULL;
      errno = 0;
      unsigned long long val = strtoull(line, &end, 16);
      if (errno || !end || *end != '\0') return -1;
      *cap_eff_out = (uint64_t)val;
      return 0;
    }
    if (!nl) break;
    p = nl + 1;
  }
  return -1;
}

static const char *classify_kysec(const char *raw) {
  if (!raw || !raw[0]) return NULL;
  char buf[128];
  snprintf(buf, sizeof(buf), "%s", raw);
  cap_trim(buf);
  cap_lower(buf);
  if (!buf[0]) return NULL;
  if (strstr(buf, "enforc") || strcmp(buf, "normal") == 0) return "kysec_enforcing";
  if (strstr(buf, "warn")) return "kysec_warning";
  if (strstr(buf, "soft") || strstr(buf, "permiss")) return "kysec_softmode";
  if (strstr(buf, "disabl") || strcmp(buf, "off") == 0 || strcmp(buf, "0") == 0) return NULL;
  return "kysec_unknown";
}

void edr_linux_capabilities_parse_lsm(const char *lsm_list, int selinux_enforce,
                                      int apparmor_enabled, const char *kysec_status,
                                      char *out, size_t cap) {
  if (!out || cap == 0u) return;
  int has_selinux = cap_token_eq(lsm_list, ",", "selinux");
  int has_apparmor = cap_token_eq(lsm_list, ",", "apparmor");
  int has_kysec = cap_token_eq(lsm_list, ",", "kysec");
  const char *kysec_mode = classify_kysec(kysec_status);
  if (kysec_mode != NULL) {
    has_kysec = 1;
  } else if (has_kysec && kysec_status && kysec_status[0]) {
    /* Explicitly disabled KYSEC should not be reported active. */
    has_kysec = 0;
  }

  int active_selinux = has_selinux && (selinux_enforce == 0 || selinux_enforce == 1 || selinux_enforce < 0);
  int active_apparmor = has_apparmor && (apparmor_enabled == 1);
  int active_kysec = has_kysec;
  int active_count = (active_selinux ? 1 : 0) + (active_apparmor ? 1 : 0) + (active_kysec ? 1 : 0);

  if (active_count > 1) {
    snprintf(out, cap, "%s", "mixed");
    return;
  }
  if (active_kysec) {
    snprintf(out, cap, "%s", kysec_mode ? kysec_mode : "kysec_unknown");
    return;
  }
  if (active_selinux) {
    if (selinux_enforce == 1) snprintf(out, cap, "%s", "selinux_enforcing");
    else if (selinux_enforce == 0) snprintf(out, cap, "%s", "selinux_permissive");
    else snprintf(out, cap, "%s", "unknown");
    return;
  }
  if (active_apparmor) {
    snprintf(out, cap, "%s", "apparmor");
    return;
  }
  snprintf(out, cap, "%s", "none");
}

int edr_linux_capabilities_parse_kernel_release(const char *uts_release,
                                                unsigned *major_out, unsigned *minor_out) {
  if (!uts_release || !uts_release[0] || !major_out || !minor_out) return -1;
  unsigned maj = 0, min = 0;
  if (sscanf(uts_release, "%u.%u", &maj, &min) != 2) return -1;
  *major_out = maj;
  *minor_out = min;
  return 0;
}

void edr_linux_capabilities_classify(EdrLinuxHostCapabilities *caps) {
  if (!caps) return;
  if (!edr_linux_distro_family_valid(caps->distro_family)) {
    snprintf(caps->distro_family, sizeof(caps->distro_family), "%s", "unknown");
  }
  if (!edr_linux_lsm_mode_valid(caps->lsm_mode)) {
    snprintf(caps->lsm_mode, sizeof(caps->lsm_mode), "%s", "unknown");
  }
  if (!edr_linux_btf_source_valid(caps->btf_source)) {
    snprintf(caps->btf_source, sizeof(caps->btf_source), "%s",
             caps->btf_vmlinux_available ? "vmlinux" : "none");
  }

  /* Strictly classify from probed kernel/LSM/capability facts, never distro name. */
  const char *reason = "none";
  if (!caps->btf_vmlinux_available) {
    reason = "btf_unavailable";
  } else if (!caps->bpf_syscall_allowed) {
    int lsm_blocking = strcmp(caps->lsm_mode, "selinux_enforcing") == 0 ||
                       strcmp(caps->lsm_mode, "kysec_enforcing") == 0 ||
                       strcmp(caps->lsm_mode, "mixed") == 0;
    if ((caps->is_root || caps->has_cap_bpf || caps->has_cap_sys_admin) && lsm_blocking) {
      reason = "bpf_blocked_by_lsm";
    } else {
      reason = "bpf_permission_denied";
    }
  } else if (!caps->bpf_ringbuf_supported) {
    reason = "ringbuf_unsupported";
  } else if (!caps->native_ebpf_probe_present) {
    reason = "probe_asset_missing";
  }

  snprintf(caps->ebpf_degrade_reason, sizeof(caps->ebpf_degrade_reason), "%s", reason);
  if (strcmp(reason, "none") == 0) {
    snprintf(caps->recommended_tier, sizeof(caps->recommended_tier), "%s", "ebpf_core");
  } else if (caps->auditd_available && caps->fanotify_supported) {
    snprintf(caps->recommended_tier, sizeof(caps->recommended_tier), "%s", "audit_fanotify");
  } else if (caps->auditd_available) {
    snprintf(caps->recommended_tier, sizeof(caps->recommended_tier), "%s", "audit_only");
  } else {
    snprintf(caps->recommended_tier, sizeof(caps->recommended_tier), "%s", "baseline_inotify");
  }
}

#ifdef __linux__

static int cap_read_text_flags(const char *path, char *buf, size_t cap, int allow_symlink) {
  if (!path || !buf || cap < 2u) return -1;
  buf[0] = '\0';
  int flags = O_RDONLY | O_CLOEXEC | (allow_symlink ? 0 : O_NOFOLLOW);
  int fd = open(path, flags);
  if (fd < 0) return -1;
  ssize_t n = read(fd, buf, cap - 1u);
  close(fd);
  if (n <= 0) return -1;
  buf[n] = '\0';
  return 0;
}

static int cap_read_text(const char *path, char *buf, size_t cap) {
  return cap_read_text_flags(path, buf, cap, 0);
}

static int probe_kallsyms_readable(void) {
  FILE *fp = fopen("/proc/kallsyms", "r");
  if (!fp) return 0;
  char line[256];
  int readable = 0;
  for (int i = 0; i < 32 && fgets(line, sizeof(line), fp); i++) {
    unsigned long long addr = 0;
    if (sscanf(line, "%llx", &addr) == 1 && addr != 0ULL) {
      readable = 1;
      break;
    }
  }
  fclose(fp);
  return readable;
}

static void probe_kysec_status(char *out, size_t cap) {
  if (!out || cap == 0u) return;
  out[0] = '\0';
  if (cap_read_text("/sys/kernel/security/kysec/status", out, cap) == 0) {
    cap_trim(out);
    return;
  }
  char conf[1024];
  if (cap_read_text("/etc/kysec/kysec.conf", conf, sizeof(conf)) == 0) {
    const char *p = conf;
    while (*p) {
      const char *nl = strchr(p, '\n');
      size_t len = nl ? (size_t)(nl - p) : strlen(p);
      char line[256];
      if (len >= sizeof(line)) len = sizeof(line) - 1u;
      memcpy(line, p, len);
      line[len] = '\0';
      cap_trim(line);
      if (strncasecmp(line, "mode=", 5) == 0 || strncasecmp(line, "kysec=", 6) == 0) {
        const char *eq = strchr(line, '=');
        if (eq && eq[1]) {
          snprintf(out, cap, "%s", eq + 1);
          cap_trim(out);
          return;
        }
      }
      if (!nl) break;
      p = nl + 1;
    }
  }
}

void edr_linux_capabilities_probe(EdrLinuxHostCapabilities *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  snprintf(out->distro_family, sizeof(out->distro_family), "%s", "unknown");
  snprintf(out->lsm_mode, sizeof(out->lsm_mode), "%s", "unknown");

  out->is_root = (geteuid() == 0);

  struct utsname uts;
  memset(&uts, 0, sizeof(uts));
  if (uname(&uts) == 0) {
    (void)edr_linux_capabilities_parse_kernel_release(uts.release, &out->kernel_major, &out->kernel_minor);
  }

  char osrel[4096];
  /* /etc/os-release is a standard symlink to ../usr/lib/os-release on Ubuntu/openEuler/Kylin. */
  if (cap_read_text_flags("/etc/os-release", osrel, sizeof(osrel), 1) == 0 ||
      cap_read_text_flags("/usr/lib/os-release", osrel, sizeof(osrel), 1) == 0) {
    edr_linux_capabilities_parse_os_family(osrel, out->distro_family, sizeof(out->distro_family));
  }

  char status_buf[4096];
  if (cap_read_text("/proc/self/status", status_buf, sizeof(status_buf)) == 0) {
    uint64_t cap_eff = 0;
    if (edr_linux_capabilities_parse_cap_eff(status_buf, &cap_eff) == 0) {
      out->has_cap_sys_admin = (cap_eff & (1ULL << 21)) != 0;
      out->has_cap_audit_read = (cap_eff & (1ULL << 37)) != 0;
      out->has_cap_perfmon = (cap_eff & (1ULL << 38)) != 0;
      out->has_cap_bpf = (cap_eff & (1ULL << 39)) != 0;
    }
  }

  char lsm_list[256] = {0};
  (void)cap_read_text("/sys/kernel/security/lsm", lsm_list, sizeof(lsm_list));
  int selinux_enforce = -1;
  char tmp[32];
  if (cap_read_text("/sys/fs/selinux/enforce", tmp, sizeof(tmp)) == 0) {
    cap_trim(tmp);
    if (tmp[0] == '0') selinux_enforce = 0;
    else if (tmp[0] == '1') selinux_enforce = 1;
  }
  int apparmor_enabled = 0;
  if (cap_read_text("/sys/module/apparmor/parameters/enabled", tmp, sizeof(tmp)) == 0) {
    cap_trim(tmp);
    if (tmp[0] == 'Y' || tmp[0] == 'y' || tmp[0] == '1') apparmor_enabled = 1;
  }
  char kysec_status[128] = {0};
  probe_kysec_status(kysec_status, sizeof(kysec_status));
  edr_linux_capabilities_parse_lsm(lsm_list, selinux_enforce, apparmor_enabled,
                                   kysec_status, out->lsm_mode, sizeof(out->lsm_mode));

  char btf_path[512];
  out->btf_vmlinux_available =
      (edr_linux_btf_resolve(uts.release, getenv("EDR_LINUX_BTF_PATH"),
                             btf_path, sizeof(btf_path),
                             out->btf_source, sizeof(out->btf_source)) == 0);
  out->kallsyms_readable = probe_kallsyms_readable();
  out->auditd_available = (access("/var/log/audit/audit.log", R_OK) == 0);
  out->native_ebpf_probe_present =
      (access("/usr/local/lib/edr-agent/edr_linux_ebpf_probe", X_OK) == 0 &&
       access("/usr/local/lib/edr-agent/edr-linux-ebpf-probe.bpf.o", R_OK) == 0);

  int ifd = inotify_init1(IN_CLOEXEC);
  if (ifd >= 0) {
    out->inotify_available = 1;
    close(ifd);
  }

  int nl = socket(PF_NETLINK, SOCK_DGRAM | SOCK_CLOEXEC, NETLINK_CONNECTOR);
  if (nl >= 0) {
    out->proc_connector_available = 1;
    close(nl);
  } else if (errno != EPROTONOSUPPORT && errno != EAFNOSUPPORT && errno != EPERM && errno != EACCES) {
    out->proc_connector_available = 0;
  }

  if (out->is_root || out->has_cap_sys_admin) {
    int ffd = fanotify_init(FAN_CLOEXEC | FAN_CLASS_NOTIF, O_RDONLY);
    if (ffd >= 0) {
      out->fanotify_supported = 1;
      close(ffd);
    }
  }

#ifdef __NR_bpf
  if (out->is_root || out->has_cap_bpf || out->has_cap_sys_admin) {
    union bpf_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.map_type = BPF_MAP_TYPE_RINGBUF;
    attr.key_size = 0;
    attr.value_size = 0;
    attr.max_entries = 4096;
    errno = 0;
    long mfd = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
    if (mfd >= 0) {
      out->bpf_syscall_allowed = 1;
      out->bpf_ringbuf_supported = 1;
      close((int)mfd);
    } else if (errno == EINVAL || errno == E2BIG) {
      /* RingBuf unavailable, probe basic ARRAY map to separate syscall permission from kernel feature. */
      memset(&attr, 0, sizeof(attr));
      attr.map_type = BPF_MAP_TYPE_ARRAY;
      attr.key_size = 4;
      attr.value_size = 4;
      attr.max_entries = 1;
      errno = 0;
      long afd = syscall(__NR_bpf, BPF_MAP_CREATE, &attr, sizeof(attr));
      if (afd >= 0) {
        out->bpf_syscall_allowed = 1;
        out->bpf_ringbuf_supported = 0;
        close((int)afd);
      }
    }
  }
#endif

  edr_linux_capabilities_classify(out);
  out->probed = 1;
}

#else

void edr_linux_capabilities_probe(EdrLinuxHostCapabilities *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  snprintf(out->distro_family, sizeof(out->distro_family), "%s", "unknown");
  snprintf(out->lsm_mode, sizeof(out->lsm_mode), "%s", "unknown");
  edr_linux_capabilities_classify(out);
  out->probed = 0;
}

#endif
