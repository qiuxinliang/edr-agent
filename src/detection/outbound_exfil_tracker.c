#include "edr/outbound_exfil_tracker.h"

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif

#define EXFIL_BUCKETS 128u
#define EXFIL_DEFAULT_THRESHOLD (200ULL * 1024ULL * 1024ULL)
#define EXFIL_DEFAULT_WINDOW_NS (300ULL * 1000000000ULL)
#define EXFIL_COOLDOWN_NS       (60ULL * 1000000000ULL)

typedef struct {
  uint32_t pid;
  uint64_t start_key;
  char dst_ip[64];
  uint64_t window_start_ns;
  uint64_t last_seen_ns;
  uint64_t total_bytes;
  uint64_t last_alert_ns;
} ExfilBucket;

static ExfilBucket g_buckets[EXFIL_BUCKETS];

static int eq_ci_exfil(const char *a, const char *b) {
  if (!a || !b) return 0;
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) return 0;
    a++; b++;
  }
  return *a == '\0' && *b == '\0';
}

static const char *exfil_basename(const char *path) {
  if (!path) return "";
  const char *b = path;
  for (const char *p = path; *p; p++) {
    if (*p == '\\' || *p == '/') b = p + 1;
  }
  return b;
}

static int exfil_allowlisted_proc(const char *exe_path) {
  const char *base = exfil_basename(exe_path);
  if (!base[0]) return 0;
  static const char *const k_allow[] = {
      "onedrive.exe", "dropbox.exe", "chrome.exe", "msedge.exe",
      "firefox.exe", "fdsensor.exe", "edr_agent", "edr_agent.exe",
  };
  for (size_t i = 0u; i < sizeof(k_allow) / sizeof(k_allow[0]); i++) {
    if (eq_ci_exfil(base, k_allow[i])) return 1;
  }
  return 0;
}

int edr_exfil_ip_is_public(const char *ip) {
  if (!ip || !ip[0] || strlen(ip) >= 64u) return 0;
  struct in_addr v4;
  if (inet_pton(AF_INET, ip, &v4) == 1) {
    const unsigned char *b = (const unsigned char *)&v4.s_addr;
    if (b[0] == 0u || b[0] == 10u || b[0] == 127u) return 0;
    if (b[0] == 169u && b[1] == 254u) return 0;
    if (b[0] == 172u && b[1] >= 16u && b[1] <= 31u) return 0;
    if (b[0] == 192u && b[1] == 168u) return 0;
    if (b[0] == 100u && b[1] >= 64u && b[1] <= 127u) return 0;
    return 1;
  }
  struct in6_addr v6;
  if (inet_pton(AF_INET6, ip, &v6) == 1) {
    const unsigned char *b = (const unsigned char *)&v6.s6_addr;
    static const unsigned char k_zero[16] = {0};
    static const unsigned char k_loop[16] = {0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1};
    if (memcmp(b, k_zero, 16) == 0 || memcmp(b, k_loop, 16) == 0) return 0;
    if ((b[0] & 0xfeu) == 0xfcu) return 0;              /* ULA fc00::/7 */
    if (b[0] == 0xfeu && (b[1] & 0xc0u) == 0x80u) return 0; /* link-local fe80::/10 */
    return 1;
  }
  return 0;
}

static uint64_t exfil_threshold_bytes(void) {
  const char *env = getenv("EDR_EXFIL_OUTBOUND_BYTES_THRESHOLD");
  if (env && env[0]) {
    unsigned long long v = strtoull(env, NULL, 10);
    if (v >= 1024ULL * 1024ULL) return (uint64_t)v;
  }
  return EXFIL_DEFAULT_THRESHOLD;
}

static uint64_t exfil_window_ns(void) {
  const char *env = getenv("EDR_EXFIL_WINDOW_SEC");
  if (env && env[0]) {
    unsigned long long s = strtoull(env, NULL, 10);
    if (s >= 10ULL && s <= 3600ULL) return (uint64_t)s * 1000000000ULL;
  }
  return EXFIL_DEFAULT_WINDOW_NS;
}

void edr_outbound_exfil_reset(void) {
  memset(g_buckets, 0, sizeof(g_buckets));
}

int edr_outbound_exfil_record(uint32_t pid,
                              uint64_t start_key,
                              const char *exe_path,
                              const char *dst_ip,
                              uint64_t bytes,
                              uint64_t now_ns,
                              uint64_t *window_total_out) {
  if (pid == 0u || bytes == 0u || !edr_exfil_ip_is_public(dst_ip) ||
      exfil_allowlisted_proc(exe_path)) {
    return 0;
  }
  uint64_t win_ns = exfil_window_ns();
  uint64_t thresh = exfil_threshold_bytes();

  ExfilBucket *slot = NULL;
  ExfilBucket *oldest = &g_buckets[0];
  for (size_t i = 0u; i < EXFIL_BUCKETS; i++) {
    ExfilBucket *b = &g_buckets[i];
    if (b->pid == pid && b->start_key == start_key && strcmp(b->dst_ip, dst_ip) == 0) {
      slot = b;
      break;
    }
    if (b->pid == 0u) {
      slot = b;
      break;
    }
    if (b->last_seen_ns < oldest->last_seen_ns) {
      oldest = b;
    }
  }
  if (!slot) slot = oldest;

  int expired = (slot->pid == 0u) || (slot->pid != pid) || (slot->start_key != start_key) ||
                (strcmp(slot->dst_ip, dst_ip) != 0) ||
                (now_ns > slot->window_start_ns && now_ns - slot->window_start_ns > win_ns);
  if (expired) {
    memset(slot, 0, sizeof(*slot));
    slot->pid = pid;
    slot->start_key = start_key;
    strncpy(slot->dst_ip, dst_ip, sizeof(slot->dst_ip) - 1u);
    slot->window_start_ns = now_ns;
  }
  slot->last_seen_ns = now_ns;
  slot->total_bytes += bytes;
  if (window_total_out) *window_total_out = slot->total_bytes;

  if (slot->total_bytes >= thresh &&
      (slot->last_alert_ns == 0u || now_ns - slot->last_alert_ns >= EXFIL_COOLDOWN_NS)) {
    slot->last_alert_ns = now_ns;
    return 1;
  }
  return 0;
}
