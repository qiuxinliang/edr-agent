/* §19 攻击面：GET_ATTACK_SURFACE — 轻量采集 + 复用内置 HTTP 传输栈 POST 平台 */

#include "edr/attack_surface_report.h"
#include "attack_surface_groups.h"
#include "edr/attack_surface_egress.h"
#include "edr/attack_surface_inventory.h"
#include "edr/security_policy_collect.h"
#include "edr/host_profile_collect.h"
#include "edr/credential_exposure_collect.h"
#include "edr/ingest_http.h"
#include "edr/egress_request_policy.h"
#include "cJSON.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include "edr/attack_surface_win_util.h"
#include "edr/listen_table_win.h"
#define EDR_GETPID() ((int)GetCurrentProcessId())
#else
#include <pthread.h>
#include <sys/resource.h>
#include <limits.h>
#include <sys/wait.h>
#include <unistd.h>
#define EDR_GETPID() ((int)getpid())
#endif

static void asurf_remove_temp_file(const char *path) {
  if (!path || !path[0]) return;
  if (remove(path) == 0) return;
#ifdef _WIN32
  for (int attempt = 0; attempt < 6; ++attempt) {
    if (DeleteFileA(path)) return;
    DWORD attrs = GetFileAttributesA(path);
    if (attrs == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND) return;
    Sleep(50);
    if (remove(path) == 0) return;
  }
#endif
}

#ifdef _WIN32
/** Windows 临时路径统一转为正斜杠，避免后续文件读取/日志中的反斜杠转义歧义。 */
static void win_path_fwd_slashes(char *p) {
  if (!p) {
    return;
  }
  for (; *p; ++p) {
    if (*p == '\\') {
      *p = '/';
    }
  }
}
#endif

/** 与 `[attack_surface]` 对齐：单次 ss 解析与快照序列化上限 */
#define EDR_ASURF_LISTENERS_MAX 256
#define EDR_ASURF_EGRESS_OUT_MAX 256

typedef struct {
  char bind[160];
  int port;
  char proto[8];
  char scope[20];
  char id[40];
  int pid;
  char proc[160];
} AsListener;

static void json_escape_str(FILE *f, const char *s) {
  fputc('"', f);
  for (; s && *s; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      fputc('\\', f);
      fputc((int)c, f);
    } else if (c < 32u) {
      fprintf(f, "\\u%04x", (unsigned)c);
    } else {
      fputc((int)c, f);
    }
  }
  fputc('"', f);
}

static int copy_text_file_to_stream(FILE *out, const char *path) {
  FILE *in = fopen(path, "rb");
  if (!in) return -1;
  char buf[4096];
  for (;;) {
    size_t n = fread(buf, 1u, sizeof(buf), in);
    if (n > 0u) {
      if (fwrite(buf, 1u, n, out) != n) {
        fclose(in);
        return -1;
      }
    }
    if (n < sizeof(buf)) {
      break;
    }
  }
  int failed = ferror(in);
  if (fclose(in) != 0) failed = 1;
  return failed ? -1 : 0;
}

#ifdef __linux__
#include "attack_surface_linux.h"

static const char *scope_for_bind(const char *bind) {
  if (!strncmp(bind, "127.", 4) || !strcmp(bind, "::1") || !strncmp(bind, "::ffff:127.", 11)) {
    return "loopback";
  }
  if (!strcmp(bind, "0.0.0.0") || !strcmp(bind, "*") || !strcmp(bind, "::")) {
    return "public";
  }
  return "lan";
}

typedef struct {
  AsListener *out;
  int capacity;
  int count;
  int truncated;
} LinuxListenerSample;

static void collect_listener(const EdrSurfaceSocket *socket, void *user) {
  LinuxListenerSample *sample = user;
  if (!socket->listening) return;
  if (sample->count >= sample->capacity) {
    sample->truncated = 1;
    return;
  }
  AsListener *entry = &sample->out[sample->count];
  memset(entry, 0, sizeof(*entry));
  entry->pid = socket->pid;
  entry->port = socket->local_port;
  snprintf(entry->id, sizeof(entry->id), "l-%d", sample->count++);
  snprintf(entry->bind, sizeof(entry->bind), "%s", socket->local);
  snprintf(entry->proto, sizeof(entry->proto), "%s", socket->protocol);
  snprintf(entry->scope, sizeof(entry->scope), "%s", scope_for_bind(socket->local));
  snprintf(entry->proc, sizeof(entry->proc), "%s", socket->process);
}

static int collect_listeners_linux(AsListener *out, int max_out, int *truncated) {
  LinuxListenerSample sample = {.out = out, .capacity = max_out};
  EdrSurfaceRead result = edr_surface_read_sockets(collect_listener, &sample);
  *truncated = sample.truncated || result == EDR_SURFACE_READ_PARTIAL;
  return result == EDR_SURFACE_READ_OK || result == EDR_SURFACE_READ_PARTIAL ? sample.count : -1;
}
#elif defined(_WIN32)

static int collect_listeners_win32(AsListener *out, int max_out, int *truncated) {
  EdrWinListenRow *tmp = (EdrWinListenRow *)malloc((size_t)max_out * sizeof(EdrWinListenRow));
  if (!tmp) {
    *truncated = 0;
    return 0;
  }
  int n = edr_win_listen_collect_rows(tmp, max_out, truncated);
  for (int i = 0; i < n; i++) {
    AsListener *L = &out[i];
    memset(L, 0, sizeof(*L));
    L->pid = tmp[i].pid;
    L->port = tmp[i].port;
    snprintf(L->bind, sizeof(L->bind), "%s", tmp[i].bind);
    snprintf(L->scope, sizeof(L->scope), "%s", tmp[i].scope);
    snprintf(L->proto, sizeof(L->proto), "%s", tmp[i].proto);
    edr_asurf_win_pid_exe_name((DWORD)L->pid, L->proc, sizeof(L->proc));
    snprintf(L->id, sizeof(L->id), "l-%d", i);
  }
  free(tmp);
  return n;
}
#else
static int collect_listeners_none(AsListener *out, int max_out, int *truncated) {
  (void)out;
  (void)max_out;
  *truncated = 0;
  return 0;
}
#endif

#if defined(__linux__)
static int collect_listeners_platform(AsListener *out, int max_out, int *truncated) {
  return collect_listeners_linux(out, max_out, truncated);
}
#elif defined(_WIN32)
static int collect_listeners_platform(AsListener *out, int max_out, int *truncated) {
  return collect_listeners_win32(out, max_out, truncated);
}
#else
static int collect_listeners_platform(AsListener *out, int max_out, int *truncated) {
  return collect_listeners_none(out, max_out, truncated);
}
#endif

static uint32_t attack_surface_clamp_interval(uint32_t value) {
  if (value < 60u) return 60u;
  return value > 604800u ? 604800u : value;
}
void edr_attack_surface_periodic_intervals(const EdrConfig *cfg, uint32_t intervals[4]) {
  uint32_t network = cfg->attack_surface.port_interval_s < cfg->attack_surface.conn_interval_s
                         ? cfg->attack_surface.port_interval_s : cfg->attack_surface.conn_interval_s;
  intervals[0] = attack_surface_clamp_interval(cfg->attack_surface.full_snapshot_interval_s);
  intervals[1] = attack_surface_clamp_interval(network);
  intervals[2] = attack_surface_clamp_interval(cfg->attack_surface.service_interval_s);
  intervals[3] = attack_surface_clamp_interval(cfg->attack_surface.policy_interval_s);
}

uint32_t edr_attack_surface_effective_periodic_interval_s(const EdrConfig *cfg) {
  if (!cfg) {
    return 7200u;
  }
  uint32_t m = cfg->attack_surface.port_interval_s;
  if (cfg->attack_surface.service_interval_s < m) {
    m = cfg->attack_surface.service_interval_s;
  }
  if (cfg->attack_surface.policy_interval_s < m) {
    m = cfg->attack_surface.policy_interval_s;
  }
  if (cfg->attack_surface.full_snapshot_interval_s < m) {
    m = cfg->attack_surface.full_snapshot_interval_s;
  }
  if (m < 60u) {
    m = 60u;
  }
  if (m > 604800u) {
    m = 604800u;
  }
  return m;
}

static int ttl_seconds_from_cfg(const EdrConfig *cfg) {
  if (!cfg) {
    return 1800;
  }
  uint32_t t = edr_attack_surface_effective_periodic_interval_s(cfg);
  if (t > 86400u) {
    t = 86400u;
  }
  return (int)t;
}

static int geoip_db_readable(const EdrConfig *cfg) {
  const char *p = cfg->attack_surface.geoip_db_path;
  if (!p || !p[0]) {
    return 0;
  }
#ifdef _WIN32
  return GetFileAttributesA(p) != INVALID_FILE_ATTRIBUTES ? 1 : 0;
#else
  return access(p, R_OK) == 0 ? 1 : 0;
#endif
}

static int port_in_high_risk_list(const EdrConfig *cfg, int port) {
  if (!cfg->attack_surface.high_risk_immediate_ports || cfg->attack_surface.high_risk_immediate_ports_count == 0) {
    return 0;
  }
  for (size_t i = 0; i < cfg->attack_surface.high_risk_immediate_ports_count; i++) {
    if ((int)cfg->attack_surface.high_risk_immediate_ports[i] == port) {
      return 1;
    }
  }
  return 0;
}

static int bind_is_all_interfaces(const char *b) {
  if (!b || !b[0]) {
    return 0;
  }
  return strcmp(b, "0.0.0.0") == 0 || strcmp(b, "*") == 0 || strcmp(b, "::") == 0 || strcmp(b, "[::]") == 0;
}

/** 常见高危/管理面端口（与控制台演示种子对齐的启发式子集） */
static int port_builtin_sensitive(int port) {
  static const int pts[] = {20,  21,  22,  23,  25,  53,   69,  80,  110, 111, 135,  137, 138, 139, 143, 161, 445,
                            993, 995, 1433, 1521, 1723, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443,
                            9200, 11211, 27017};
  for (size_t i = 0; i < sizeof(pts) / sizeof(pts[0]); i++) {
    if (pts[i] == port) {
      return 1;
    }
  }
  return 0;
}

/** §19.2 对齐的 1–3 级启发式；回环默认不标注 */
static void emit_listener_risk_fields(FILE *f, const EdrConfig *cfg, const AsListener *L) {
  const int crit = port_builtin_sensitive(L->port) || port_in_high_risk_list(cfg, L->port);
  const int all = bind_is_all_interfaces(L->bind);
  int level = 0;
  char rs[300];
  rs[0] = 0;

  if (strcmp(L->scope, "public") == 0) {
    level = crit ? 3 : 2;
    snprintf(rs, sizeof(rs), "%s",
             crit ? "Public bind: port is sensitive or listed in high_risk_immediate_ports; prioritize review"
                  : "Public bind: tighten bind address, source ACLs, or edge firewall");
  } else if (strcmp(L->scope, "lan") == 0) {
    if (all && crit) {
      level = 2;
      snprintf(rs, sizeof(rs), "%s",
               "All-interfaces bind (0.0.0.0/::) with sensitive port; split interface or disable unused service");
    } else if (crit) {
      level = 1;
      snprintf(rs, sizeof(rs), "%s", "LAN listener on sensitive port; review lateral movement and ACLs");
    } else if (all) {
      level = 1;
      snprintf(rs, sizeof(rs), "%s", "All-interfaces bind; confirm exposure on every interface is intended");
    }
  }

  if (level <= 0 || !rs[0]) {
    return;
  }
  fprintf(f, ",\"riskLevel\":%d", level);
  fprintf(f, ",\"riskReason\":");
  json_escape_str(f, rs);
}

/**
 * 按 `[attack_surface]`：`outbound_top_n` 暂作快照内监听条数上限（出站采集落地后改为仅约束 egress）；
 * `outbound_exclude_loopback` 为 true 时丢弃 scope=loopback 的监听行。
 */
static int build_emit_listeners(const EdrConfig *cfg, const AsListener *L, int nL, AsListener *E, int maxE,
                                int *trunc_emit) {
  *trunc_emit = 0;
  int cap = (int)cfg->attack_surface.outbound_top_n;
  if (cap < 1) {
    cap = 1;
  }
  if (cap > maxE) {
    cap = maxE;
  }
  int eligible = 0;
  for (int i = 0; i < nL; i++) {
    if (cfg->attack_surface.outbound_exclude_loopback && strcmp(L[i].scope, "loopback") == 0) {
      continue;
    }
    eligible++;
  }
  if (eligible > cap) {
    *trunc_emit = 1;
  }
  int n = 0;
  for (int i = 0; i < nL; i++) {
    if (cfg->attack_surface.outbound_exclude_loopback && strcmp(L[i].scope, "loopback") == 0) {
      continue;
    }
    if (n >= cap) {
      *trunc_emit = 1;
      break;
    }
    E[n++] = L[i];
  }
  return n;
}

/** §19 关键对外服务：由常见 Web 端口 + 进程名启发式推导（完整 §18 Web 缓存后续再接）。 */
static int web_listener_heuristic(const AsListener *L) {
  if (strncmp(L->proto, "tcp", 3) != 0) return 0;
  int p = L->port;
  if (p != 80 && p != 443 && p != 8080 && p != 8443 && p != 8000 && p != 8888) {
    return 0;
  }
  if (strcmp(L->scope, "loopback") == 0) {
    return 0;
  }
  return 1;
}

static void infer_web_label(const AsListener *L, char *svc, size_t cap) {
  const char *p = L->proc;
  if (strstr(p, "nginx") || strstr(p, "Nginx")) {
    snprintf(svc, cap, "nginx");
    return;
  }
  if (strstr(p, "apache") || strstr(p, "httpd") || strstr(p, "Apache")) {
    snprintf(svc, cap, "apache");
    return;
  }
  if (strstr(p, "node")) {
    snprintf(svc, cap, "node");
    return;
  }
  if (strstr(p, "java")) {
    snprintf(svc, cap, "java");
    return;
  }
  snprintf(svc, cap, "http");
}

static void emit_web_services_array(FILE *f, const AsListener *E, int nE) {
  fprintf(f, "\"webServices\":[");
  int first = 1;
  for (int i = 0; i < nE; i++) {
    if (!web_listener_heuristic(&E[i])) {
      continue;
    }
    if (!first) {
      fputc(',', f);
    }
    first = 0;
    char svc[48];
    infer_web_label(&E[i], svc, sizeof(svc));
    char wid[72];
    snprintf(wid, sizeof(wid), "ws-%d-%d", E[i].port, i);
    fprintf(f, "{\"id\":");
    json_escape_str(f, wid);
    fprintf(f, ",\"serviceName\":");
    json_escape_str(f, svc);
    fprintf(f, ",\"listenPort\":%d,\"pid\":", E[i].port);
    if (E[i].pid >= 0) {
      fprintf(f, "%d", E[i].pid);
    } else {
      fprintf(f, "null");
    }
    fprintf(f, ",\"rootDirs\":[],\"configPath\":null}");
  }
  fprintf(f, "],");
}

typedef struct {
  const EdrConfig *cfg;
  EdrSecurityPolicySnap *sp;
  EdrAsurfEgressRow *eg;
  int eg_max;
  int *n_eg;
  int *susp;
  int *eg_trunc;
  int eg_result;
} AsurfGatherParallel;

#ifdef _WIN32
static DWORD WINAPI asurf_thread_policy(void *arg) {
  AsurfGatherParallel *g = (AsurfGatherParallel *)arg;
  edr_security_policy_snap_collect(g->cfg, g->sp);
  return 0;
}

static DWORD WINAPI asurf_thread_egress(void *arg) {
  AsurfGatherParallel *g = (AsurfGatherParallel *)arg;
  g->eg_result = edr_asurf_collect_egress(g->cfg, g->eg, g->eg_max, g->n_eg, g->susp, g->eg_trunc);
  return 0;
}
#else
static void *asurf_thread_policy(void *arg) {
  AsurfGatherParallel *g = (AsurfGatherParallel *)arg;
  edr_security_policy_snap_collect(g->cfg, g->sp);
  return NULL;
}

static void *asurf_thread_egress(void *arg) {
  AsurfGatherParallel *g = (AsurfGatherParallel *)arg;
  g->eg_result = edr_asurf_collect_egress(g->cfg, g->eg, g->eg_max, g->n_eg, g->susp, g->eg_trunc);
  return NULL;
}
#endif

/** §19.4：出站与策略摘要互不依赖，并行采集以缩短快照延迟（失败则退回顺序）。 */
static int asurf_gather_policy_and_egress(const EdrConfig *cfg, EdrSecurityPolicySnap *sp,
                                           EdrAsurfEgressRow *eg, int eg_max, int *n_eg, int *susp,
                                           int *eg_trunc) {
  if (!cfg->attack_surface.defender_enabled || !cfg->attack_surface.egress_enabled) {
    if(cfg->attack_surface.defender_enabled)edr_security_policy_snap_collect(cfg,sp);
    return cfg->attack_surface.egress_enabled ? edr_asurf_collect_egress(cfg,eg,eg_max,n_eg,susp,eg_trunc) : 0;
  }
  AsurfGatherParallel ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.cfg = cfg;
  ctx.sp = sp;
  ctx.eg = eg;
  ctx.eg_max = eg_max;
  ctx.n_eg = n_eg;
  ctx.susp = susp;
  ctx.eg_trunc = eg_trunc;
#ifdef _WIN32
  HANDLE tp = CreateThread(NULL, 0, asurf_thread_policy, &ctx, 0, NULL);
  HANDLE te = CreateThread(NULL, 0, asurf_thread_egress, &ctx, 0, NULL);
  if (tp && te) {
    HANDLE arr[2] = {tp, te};
    (void)WaitForMultipleObjects(2, arr, TRUE, INFINITE);
  } else if (tp) {
    ctx.eg_result = edr_asurf_collect_egress(cfg, eg, eg_max, n_eg, susp, eg_trunc);
    (void)WaitForSingleObject(tp, INFINITE);
  } else if (te) {
    edr_security_policy_snap_collect(cfg, sp);
    (void)WaitForSingleObject(te, INFINITE);
  } else {
    edr_security_policy_snap_collect(cfg, sp);
    ctx.eg_result = edr_asurf_collect_egress(cfg, eg, eg_max, n_eg, susp, eg_trunc);
  }
  if (tp) {
    CloseHandle(tp);
  }
  if (te) {
    CloseHandle(te);
  }
#else
  pthread_t tpol = 0;
  pthread_t tegr = 0;
  int have_policy = pthread_create(&tpol, NULL, asurf_thread_policy, &ctx) == 0;
  int have_egress = pthread_create(&tegr, NULL, asurf_thread_egress, &ctx) == 0;
  if (!have_policy) {
    edr_security_policy_snap_collect(cfg, sp);
  }
  if (!have_egress) {
    ctx.eg_result = edr_asurf_collect_egress(cfg, eg, eg_max, n_eg, susp, eg_trunc);
  }
  if (have_policy) {
    (void)pthread_join(tpol, NULL);
  }
  if (have_egress) {
    (void)pthread_join(tegr, NULL);
  }
#endif
  return ctx.eg_result;
}

static int asurf_listeners_only_mode(const char *command_id, const uint8_t *payload,
                                     size_t payload_len) {
  const char *lo = getenv("EDR_ATTACK_SURFACE_LISTENERS_ONLY");
  if (lo && lo[0] == '1') {
    return 1;
  }
  int etw_trigger = command_id && strcmp(command_id, "etw_tcpip_wf") == 0;
  if (payload && payload_len > 0u && payload_len <= 4096u) {
    cJSON *root = cJSON_ParseWithLength((const char *)payload, payload_len);
    if (root) {
      cJSON *reason = cJSON_GetObjectItemCaseSensitive(root, "reason");
      cJSON *light = cJSON_GetObjectItemCaseSensitive(root, "listeners_only");
      if (cJSON_IsString(reason) && reason->valuestring &&
          strcmp(reason->valuestring, "etw_tcpip_wf") == 0) etw_trigger = 1;
      if (cJSON_IsTrue(light)) etw_trigger = 1;
      cJSON_Delete(root);
    }
  }
  if (etw_trigger) {
    const char *el = getenv("EDR_ATTACK_SURFACE_ETW_LIGHT");
    if (!el || el[0] != '0') return 1;
  }
  return 0;
}

static uint64_t asurf_monotonic_ms(void) {
#ifdef _WIN32
  return (uint64_t)GetTickCount64();
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0u;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

#ifdef _WIN32
static volatile LONG s_asurf_execute_running;
static int asurf_execute_try_lock(void) {
  return InterlockedCompareExchange(&s_asurf_execute_running, 1, 0) == 0;
}
static void asurf_execute_unlock(void) { InterlockedExchange(&s_asurf_execute_running, 0); }
#else
static volatile unsigned s_asurf_execute_running;
static int asurf_execute_try_lock(void) {
  unsigned expected = 0u;
  return __atomic_compare_exchange_n(&s_asurf_execute_running, &expected, 1u, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
}
static void asurf_execute_unlock(void) {
  __atomic_store_n(&s_asurf_execute_running, 0u, __ATOMIC_RELEASE);
}
#endif

static int write_snapshot_json(const char *path, const EdrConfig *cfg, const AsListener *L, int nL,
                               int truncated_ss, EdrAttackSurfaceMode mode) {
  const int listeners_only = !edr_asurf_samples_inventory(mode);
  FILE *f = fopen(path, "wb");
  if (!f) {
    return -1;
  }
  /* collectedAt: UTC (trailing Z). Compare with local OS clock by converting local -> UTC. */
  time_t now = time(NULL);
#ifdef _WIN32
  struct tm tmb;
  gmtime_s(&tmb, &now);
  struct tm *tmv = &tmb;
#else
  struct tm tmb;
  struct tm *tmv = gmtime_r(&now, &tmb);
#endif
  char ts[40];
  strftime(ts, sizeof(ts), "%Y-%m-%dT%H:%M:%SZ", tmv);

  AsListener E[EDR_ASURF_LISTENERS_MAX];
  int trunc_cap = 0;
  int nE = build_emit_listeners(cfg, L, nL, E, EDR_ASURF_LISTENERS_MAX, &trunc_cap);
  int truncated = truncated_ss || trunc_cap;

  EdrSecurityPolicySnap sp;
  EdrAsurfEgressRow Eg[EDR_ASURF_EGRESS_OUT_MAX];
  int nEg = 0;
  int suspEg = 0;
  int egTrunc = 0;
  int egResult = -1;
  memset(&sp, 0, sizeof(sp));
  if (mode == EDR_ASURF_FULL) {
    egResult = asurf_gather_policy_and_egress(cfg, &sp, Eg, EDR_ASURF_EGRESS_OUT_MAX, &nEg, &suspEg, &egTrunc);
  } else if (edr_asurf_samples_policy(mode)) {
    edr_security_policy_snap_collect(cfg, &sp);
  } else if (edr_asurf_samples_egress(mode)) {
    egResult = edr_asurf_collect_egress(cfg, Eg, EDR_ASURF_EGRESS_OUT_MAX, &nEg, &suspEg, &egTrunc);
  }
  if (!cfg->attack_surface.egress_enabled) { nEg = 0; suspEg = 0; egTrunc = 0; }
  if (!cfg->attack_surface.defender_enabled) memset(&sp, 0, sizeof(sp));

  EdrAsurfInventorySummary inv;
  memset(&inv, 0, sizeof(inv));
  char inv_path[1100];
  snprintf(inv_path, sizeof(inv_path), "%s.inv", path);
  FILE *invf = fopen(inv_path, "wb");
  if (!invf) {
    fclose(f);
    asurf_remove_temp_file(path);
    return -1;
  }
  edr_asurf_inventory_write_json(invf, cfg, listeners_only, &inv);
  int inventory_failed = ferror(invf);
  if (fclose(invf) != 0) inventory_failed = 1;
  if (inventory_failed) {
    fclose(f);
    asurf_remove_temp_file(inv_path);
    asurf_remove_temp_file(path);
    return -1;
  }

  int pub = 0;
  int webInst = 0;
  for (int i = 0; i < nE; i++) {
    if (cfg->attack_surface.public_service_enabled && strcmp(E[i].scope, "public") == 0) {
      pub++;
    }
    if (web_listener_heuristic(&E[i])) {
      webInst++;
    }
  }

  const int ttl = ttl_seconds_from_cfg(cfg);

  fprintf(f, "{\"endpointId\":");
  json_escape_str(f, cfg->agent.endpoint_id);
  fprintf(f, ",\"collectedAt\":");
  json_escape_str(f, ts);
  fprintf(f, ",\"snapshotKind\":");
  if (listeners_only) {
    fprintf(f, "\"listenersOnly\"");
  } else {
    fprintf(f, "\"full\"");
  }
  fprintf(f, ",\"stale\":false,\"ttlSeconds\":%d,", ttl);

  fprintf(f, "\"summary\":{\"listenerCount\":%d,\"publicListenerCount\":%d,\"webInstanceCount\":%d,"
          "\"suspiciousEgressCount\":%d,"
          "\"serviceCount\":%d,\"autoStartServiceCount\":%d,\"scheduledTaskCount\":%d,"
          "\"enabledScheduledTaskCount\":%d,\"startupItemCount\":%d,\"privilegedAccountCount\":%d,"
          "\"adminGroupMemberCount\":%d,\"shareCount\":%d,\"riskyShareCount\":%d,"
          "\"persistenceFindingCount\":%d,\"browserExtensionCount\":%d,\"installedSoftwareCount\":%d},",
          nE, pub, webInst, suspEg, inv.service_count, inv.auto_start_service_count, inv.scheduled_task_count,
          inv.enabled_scheduled_task_count, inv.startup_item_count, inv.privileged_account_count,
          inv.admin_group_member_count, inv.share_count, inv.risky_share_count, inv.persistence_finding_count,
          inv.browser_extension_count, inv.installed_software_count);

  fprintf(f, "\"listeners\":{\"items\":[");
  for (int i = 0; i < nE; i++) {
    if (i) {
      fputc(',', f);
    }
    fprintf(f, "{");
    fprintf(f, "\"id\":");
    json_escape_str(f, E[i].id);
    fprintf(f, ",\"protocol\":");
    json_escape_str(f, E[i].proto);
    fprintf(f, ",\"bindAddr\":");
    json_escape_str(f, E[i].bind);
    fprintf(f, ",\"port\":%d,", E[i].port);
    fprintf(f, "\"pid\":");
    if (E[i].pid >= 0) {
      fprintf(f, "%d", E[i].pid);
    } else {
      fprintf(f, "null");
    }
    fprintf(f, ",\"processName\":");
    if (E[i].proc[0]) {
      json_escape_str(f, E[i].proc);
    } else {
      fprintf(f, "null");
    }
    fprintf(f, ",\"processPath\":null,\"serviceName\":null,\"scope\":");
    json_escape_str(f, E[i].scope);
    emit_listener_risk_fields(f, cfg, &E[i]);
    fprintf(f, "}");
  }
  fprintf(f, "],\"truncated\":%s},", truncated ? "true" : "false");

  emit_web_services_array(f, E, nE);
  fprintf(f, "\"egressTop\":[");
  for (int i = 0; i < nEg; i++) {
    if (i) {
      fputc(',', f);
    }
    char eid[32];
    snprintf(eid, sizeof(eid), "e-%d", i);
    fprintf(f, "{\"id\":");
    json_escape_str(f, eid);
    fprintf(f, ",\"remoteIp\":");
    json_escape_str(f, Eg[i].remote_ip);
    fprintf(f, ",\"remotePort\":%d,\"protocol\":", Eg[i].remote_port);
    json_escape_str(f, Eg[i].protocol[0] ? Eg[i].protocol : "tcp");
    fprintf(f, ",\"pid\":");
    if (Eg[i].pid >= 0) {
      fprintf(f, "%d", Eg[i].pid);
    } else {
      fprintf(f, "null");
    }
    fprintf(f, ",\"processName\":");
    if (Eg[i].proc_name[0]) {
      json_escape_str(f, Eg[i].proc_name);
    } else {
      fprintf(f, "null");
    }
    fprintf(f, ",\"lastSeen\":");
    json_escape_str(f, ts);
    fprintf(f, ",\"connectionCount\":%d", Eg[i].connection_count);
    if (Eg[i].mark_risk) {
      fprintf(f, ",\"riskTag\":");
      json_escape_str(f, "non_rfc1918");
    }
    fprintf(f, "}");
  }
  fprintf(f, "],");
  fprintf(f, "\"processHighlights\":[");
  {
    int nh = 0;
    const int nh_max = 32;
    for (int i = 0; i < nE && nh < nh_max; i++) {
      if (!port_in_high_risk_list(cfg, E[i].port)) {
        continue;
      }
      if (nh) {
        fputc(',', f);
      }
      fprintf(f, "{\"id\":");
      json_escape_str(f, E[i].id);
      fprintf(f, ",\"pid\":%d,", E[i].pid >= 0 ? E[i].pid : 0);
      fprintf(f, "\"name\":");
      if (E[i].proc[0]) {
        json_escape_str(f, E[i].proc);
      } else {
        json_escape_str(f, "unknown");
      }
      fprintf(f, ",\"path\":null,\"reason\":");
      json_escape_str(f, "监听端口命中 high_risk_immediate_ports 配置列表");
      fprintf(f, ",\"severity\":\"high\",\"observedAt\":");
      json_escape_str(f, ts);
      fprintf(f, "}");
      nh++;
    }
    for (int i = 0; i < nE && nh < nh_max; i++) {
      if (strcmp(E[i].scope, "public") != 0) {
        continue;
      }
      if (port_in_high_risk_list(cfg, E[i].port)) {
        continue;
      }
      if (nh) {
        fputc(',', f);
      }
      char hid[48];
      snprintf(hid, sizeof(hid), "ph-pub-%s", E[i].id);
      fprintf(f, "{\"id\":");
      json_escape_str(f, hid);
      fprintf(f, ",\"pid\":%d,", E[i].pid >= 0 ? E[i].pid : 0);
      fprintf(f, "\"name\":");
      if (E[i].proc[0]) {
        json_escape_str(f, E[i].proc);
      } else {
        json_escape_str(f, "unknown");
      }
      fprintf(f, ",\"path\":null,\"reason\":");
      json_escape_str(f, "公网暴露监听（非回环/内网绑定）");
      fprintf(f, ",\"severity\":\"medium\",\"observedAt\":");
      json_escape_str(f, ts);
      fprintf(f, "}");
      nh++;
    }
  }
  fprintf(f, "],");
  int inventory_copy = copy_text_file_to_stream(f, inv_path);
  asurf_remove_temp_file(inv_path);
  if (inventory_copy != 0) {
    fclose(f);
    asurf_remove_temp_file(path);
    return -1;
  }
  fprintf(f, ",");

  fprintf(f, "\"policy\":{},\"firewall\":{");
  fprintf(f, "\"enabled\":");
  if (sp.top_fw_enabled_known) {
    fprintf(f, "%s", sp.top_fw_enabled ? "true" : "false");
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"profile\":");
  if (sp.top_fw_profile[0]) {
    json_escape_str(f, sp.top_fw_profile);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"approximateRuleCount\":");
  if (sp.top_rule_count_known) {
    fprintf(f, "%d", sp.top_rule_count);
  } else {
    fprintf(f, "null");
  }
  fprintf(f, ",\"notes\":[");
  json_escape_str(f, "edr-agent GET_ATTACK_SURFACE：§18.3.5.4 P2 egressTop(ss)+processHighlights；§19.3.3 P1 securityPolicy");
  if (listeners_only) {
    fprintf(f, ",");
    json_escape_str(f, "snapshotKind=listenersOnly：未采集 egressTop 与 securityPolicy 系统查询");
  }
  {
    char note_fw[160];
    snprintf(note_fw, sizeof(note_fw), "firewall_rule_detail_max(config_limit)=%u",
             cfg->attack_surface.firewall_rule_detail_max);
    fprintf(f, ",");
    json_escape_str(f, note_fw);
  }
  if (egTrunc) {
    fprintf(f, ",");
    json_escape_str(f, "egressTop 聚合达到桶上限，已截断");
  }
  {
    const char *gp = cfg->attack_surface.geoip_db_path;
    if (gp && gp[0]) {
      char note_geo[768];
      if (geoip_db_readable(cfg)) {
        snprintf(note_geo, sizeof(note_geo), "geoip_db_path readable: %.680s", gp);
      } else {
        snprintf(note_geo, sizeof(note_geo), "geoip_db_path not ready (skipped): %.680s", gp);
      }
      fprintf(f, ",");
      json_escape_str(f, note_geo);
    }
  }
  fprintf(f, "]}");
  const char *listener_status = "unknown";
  const char *public_status = "unknown";
  const char *egress_status = "unknown";
  if (edr_asurf_samples_listeners(mode)) {
    const char *sample_status = nL < 0 ? "unknown" : truncated ? "partial" : "collected";
    listener_status = cfg->attack_surface.listeners_enabled ? sample_status : "disabled";
    public_status = cfg->attack_surface.public_service_enabled ? sample_status : "disabled";
    if (cfg->attack_surface.listeners_enabled && nL >= 0) {
      for (int i = 0; i < nE; ++i) {
        if (E[i].pid <= 0 || !E[i].proc[0]) {
          listener_status = "partial";
          break;
        }
      }
    }
  }
  if (edr_asurf_samples_egress(mode)) {
    if (!cfg->attack_surface.egress_enabled) egress_status = "disabled";
    else if (egResult >= 0) egress_status = egTrunc || egResult > 0 ? "partial" : "collected";
  }
  fprintf(f, ",\"collectionStatus\":{\"listeners\":\"%s\",\"publicListeners\":\"%s\",\"egress\":\"%s\"}",
          listener_status, public_status, egress_status);
  fprintf(f, ",\"securityPolicy\":");
  edr_security_policy_snap_write_policy_object(f, cfg, &sp);
  if (!listeners_only && cfg->attack_surface.host_profile_enabled) {
    EdrHostProfileSnap hp;
    edr_host_profile_snap_collect(&hp);
    fprintf(f, ",\"hostProfile\":");
    edr_host_profile_write_json(f, &hp);
  }
  if (!listeners_only && cfg->attack_surface.credential_exposure_enabled) {
    EdrCredExposureSnap ce;
    edr_cred_exposure_snap_collect(&ce);
    fprintf(f, ",\"credentialExposure\":");
    edr_cred_exposure_write_json(f, &ce);
  }
  fprintf(f, "}");
  int failed = ferror(f);
  if (fclose(f) != 0) failed = 1;
  if (failed) asurf_remove_temp_file(path);
  return failed ? -1 : 0;
}

static char *read_text_file_alloc(const char *path, size_t max_bytes, size_t *out_len) {
  if (out_len) {
    *out_len = 0u;
  }
  FILE *f = fopen(path, "rb");
  if (!f) {
    return NULL;
  }
  if (fseek(f, 0, SEEK_END) != 0) {
    fclose(f);
    return NULL;
  }
  long sz = ftell(f);
  if (sz < 0 || (size_t)sz > max_bytes) {
    fclose(f);
    return NULL;
  }
  rewind(f);
  char *buf = (char *)malloc((size_t)sz + 1u);
  if (!buf) {
    fclose(f);
    return NULL;
  }
  size_t n = fread(buf, 1u, (size_t)sz, f);
  fclose(f);
  buf[n] = 0;
  if (out_len) {
    *out_len = n;
  }
  return buf;
}

static int response_json_refresh_pending_buf(const char *buf) {
  if (!buf) {
    return 0;
  }
  return (strstr(buf, "\"refreshPending\":true") != NULL || strstr(buf, "\"refreshPending\": true") != NULL) ? 1 : 0;
}

int edr_attack_surface_refresh_pending(const EdrConfig *cfg) {
  if (!cfg || !cfg->agent.endpoint_id[0] || strcmp(cfg->agent.endpoint_id, "auto") == 0) {
    return 0;
  }
  char suffix[512];
  snprintf(suffix, sizeof(suffix), "endpoints/%s/attack-surface/refresh-request", cfg->agent.endpoint_id);
  char resp[16384];
  resp[0] = 0;
  if (edr_ingest_http_get_suffix(suffix, resp, sizeof(resp)) != 0) {
    return -1;
  }
  return response_json_refresh_pending_buf(resp);
}

static int edr_attack_surface_execute_impl(const char *command_id, const uint8_t *payload,
                                           size_t payload_len, const EdrConfig *cfg,
                                           char *detail, size_t detail_cap) {
  if (!detail || detail_cap == 0) {
    return 3;
  }
  detail[0] = 0;
  if (!cfg || !cfg->agent.endpoint_id[0] || strcmp(cfg->agent.endpoint_id, "auto") == 0) {
    snprintf(detail, detail_cap, "bad_endpoint_id");
    return 2;
  }

  EdrEgressTaskScope scope;
  int admission=edr_egress_task_preflight(EDR_EGRESS_ATTACK_SURFACE,command_id,&scope);
  if (admission) {
    snprintf(detail,detail_cap,"%s",edr_egress_is_policy_hold(admission)?"attack_surface_policy_held":"attack_surface_admission_unavailable");
    return admission;
  }
  if(!cfg->attack_surface.enabled || strcmp(scope.tenant_id,cfg->agent.tenant_id) || strcmp(scope.endpoint_id,cfg->agent.endpoint_id)) {
    snprintf(detail,detail_cap,"attack_surface_config_or_identity_denied");return EDR_EGRESS_REQUEST_DENIED;
  }
  EdrConfig effective=*cfg;
  uint32_t actual_mask=0;
  effective.attack_surface.listeners_enabled=cfg->attack_surface.listeners_enabled && (scope.collection_mask&(1u<<0));
  if(effective.attack_surface.listeners_enabled)actual_mask|=1u<<0;
  effective.attack_surface.public_service_enabled=cfg->attack_surface.public_service_enabled && (scope.collection_mask&(1u<<1));
  if(effective.attack_surface.public_service_enabled)actual_mask|=1u<<1;
  effective.attack_surface.local_admins_enabled=cfg->attack_surface.local_admins_enabled && (scope.collection_mask&(1u<<2));
  if(effective.attack_surface.local_admins_enabled)actual_mask|=1u<<2;
  effective.attack_surface.services_enabled=cfg->attack_surface.services_enabled && (scope.collection_mask&(1u<<3));
  if(effective.attack_surface.services_enabled)actual_mask|=1u<<3;
  effective.attack_surface.shares_enabled=cfg->attack_surface.shares_enabled && (scope.collection_mask&(1u<<4));
  if(effective.attack_surface.shares_enabled)actual_mask|=1u<<4;
  effective.attack_surface.browser_enabled=cfg->attack_surface.browser_enabled && (scope.collection_mask&(1u<<5));
  if(effective.attack_surface.browser_enabled)actual_mask|=1u<<5;
  effective.attack_surface.software_enabled=cfg->attack_surface.software_enabled && (scope.collection_mask&(1u<<6));
  if(effective.attack_surface.software_enabled)actual_mask|=1u<<6;
  effective.attack_surface.defender_enabled=cfg->attack_surface.defender_enabled && (scope.collection_mask&(1u<<7));
  if(effective.attack_surface.defender_enabled)actual_mask|=1u<<7;
  effective.attack_surface.egress_enabled=cfg->attack_surface.egress_enabled && (scope.collection_mask&(1u<<8));
  if(effective.attack_surface.egress_enabled)actual_mask|=1u<<8;
  cfg=&effective;
  uint64_t started_ms = asurf_monotonic_ms();
  AsListener L[EDR_ASURF_LISTENERS_MAX];
  int truncated = 0;
  EdrAttackSurfaceMode mode = edr_asurf_periodic_payload_mode(command_id, payload, payload_len);
  if (asurf_listeners_only_mode(command_id, payload, payload_len)) mode = EDR_ASURF_LISTENERS;
  int nL = edr_asurf_samples_listeners(mode) &&
           (cfg->attack_surface.listeners_enabled || cfg->attack_surface.public_service_enabled)
             ? collect_listeners_platform(L, EDR_ASURF_LISTENERS_MAX, &truncated) : 0;
  uint64_t listeners_done_ms = asurf_monotonic_ms();


  char jsonpath[512];
#ifndef _WIN32
  char private_dir[] = "/tmp/edr_asurf_XXXXXX";
  if (!mkdtemp(private_dir)) {
    snprintf(detail, detail_cap, "private_temp_directory_failed");
    return 3;
  }
  snprintf(jsonpath, sizeof(jsonpath), "%s/snapshot.json", private_dir);
#endif
#ifdef _WIN32
  {
    char td[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(td), td);
    if (n == 0 || n >= sizeof(td)) {
      snprintf(td, sizeof(td), ".\\");
    }
    win_path_fwd_slashes(td);
    snprintf(jsonpath, sizeof(jsonpath), "%sedr_asurf_%d_%lld.json", td, EDR_GETPID(),
             (long long)time(NULL) * 1000LL);
    win_path_fwd_slashes(jsonpath);
  }
#endif
  if (write_snapshot_json(jsonpath, cfg, L, nL, truncated, mode) != 0) {
    char inv_cleanup[1100];
    snprintf(inv_cleanup, sizeof(inv_cleanup), "%s.inv", jsonpath);
    asurf_remove_temp_file(inv_cleanup);
    asurf_remove_temp_file(jsonpath);
#ifndef _WIN32
    (void)rmdir(private_dir);
#endif
    snprintf(detail, detail_cap, "write_json_failed");
    return 3;
  }

  size_t body_len = 0u;
  char *body = read_text_file_alloc(jsonpath, 4u * 1024u * 1024u, &body_len);
  {
    char inv_cleanup[1100];
    snprintf(inv_cleanup, sizeof(inv_cleanup), "%s.inv", jsonpath);
    asurf_remove_temp_file(inv_cleanup);
  }
  asurf_remove_temp_file(jsonpath);
#ifndef _WIN32
  (void)rmdir(private_dir);
#endif
  if (!body || body_len == 0u) {
    free(body);
    snprintf(detail, detail_cap, "read_json_failed");
    return 3;
  }
  cJSON *projected = cJSON_ParseWithLength(body, body_len);
  if (edr_asurf_project_sampled_groups(projected, mode) != 0) {
    cJSON_Delete(projected);
    free(body);
    snprintf(detail, detail_cap, "partial_snapshot_projection_failed");
    return 3;
  }
  /* Hash the projected content before adding volatile commandId/groupTTLSeconds
   * so scheduled refreshes skip redundant HTTP uploads when nothing changed. */
  uint64_t content_hash = UINT64_C(14695981039346656037);
  {
    char *hash_json = cJSON_PrintUnformatted(projected);
    if (hash_json) {
      for (const char *p = hash_json; *p; ++p) {
        content_hash ^= (uint64_t)(unsigned char)*p;
        content_hash *= UINT64_C(1099511628211);
      }
      free(hash_json);
    }
  }
  uint32_t intervals[4];
  edr_attack_surface_periodic_intervals(cfg, intervals);
  const int allow_hash_skip = (!command_id || !command_id[0] ||
                               strncmp(command_id, "auto-", 5u) == 0 ||
                               strncmp(command_id, "sched-", 6u) == 0);
  const uint64_t refresh_max_ms = (uint64_t)(intervals[0] ? intervals[0] : 21600u) * 1000ULL;
  static struct { int mode; int valid; uint64_t hash; uint64_t uploaded_ms; } s_asurf_dedup[8];
  size_t dedup_slot = (size_t)mode % 8u;
  uint64_t now_dedup_ms = asurf_monotonic_ms();
  if (allow_hash_skip && s_asurf_dedup[dedup_slot].valid &&
      s_asurf_dedup[dedup_slot].mode == (int)mode &&
      s_asurf_dedup[dedup_slot].hash == content_hash &&
      now_dedup_ms >= s_asurf_dedup[dedup_slot].uploaded_ms &&
      (now_dedup_ms - s_asurf_dedup[dedup_slot].uploaded_ms) < refresh_max_ms) {
    cJSON_Delete(projected);
    free(body);
    snprintf(detail, detail_cap, "skipped_unchanged_hash mode=%s hash=%016llx",
             edr_asurf_mode_name(mode), (unsigned long long)content_hash);
    return 0;
  }
  cJSON *group_ttl = cJSON_AddObjectToObject(projected, "groupTTLSeconds");
  if (!group_ttl) {
    cJSON_Delete(projected); free(body);
    snprintf(detail, detail_cap, "group_ttl_serialization_failed");
    return 3;
  }
  uint32_t full_s = intervals[0];
  uint32_t periods[] = {intervals[1], intervals[2], intervals[3], intervals[1]};
  const char *groups[] = {"listeners", "inventory", "policy", "egress"};
  int sampled[] = {edr_asurf_samples_listeners(mode), edr_asurf_samples_inventory(mode),
                    edr_asurf_samples_policy(mode), edr_asurf_samples_egress(mode)};
  for (size_t i = 0u; i < 4u; ++i) {
    if (!sampled[i]) continue;
    uint32_t period = periods[i] < 60u ? 60u : periods[i];
    if (full_s < period) period = full_s;
    uint64_t ttl = (uint64_t)period * 3u;
    if (ttl < 300u) ttl = 300u;
    if (ttl > 86400u) ttl = 86400u;
    if (!cJSON_AddNumberToObject(group_ttl, groups[i], (double)ttl)) {
      cJSON_Delete(projected); free(body);
      snprintf(detail, detail_cap, "group_ttl_serialization_failed");
      return 3;
    }
  }
  if(!cJSON_AddStringToObject(projected,"commandId",command_id) || !cJSON_AddNumberToObject(projected,"collectionMask",actual_mask)) {
    cJSON_Delete(projected);free(body);snprintf(detail,detail_cap,"task_binding_serialization_failed");return 3;
  }
  if(!cfg->attack_surface.listeners_enabled) {
    cJSON *bucket=cJSON_GetObjectItemCaseSensitive(projected,"listeners");
    cJSON_ReplaceItemInObjectCaseSensitive(bucket,"items",cJSON_CreateArray());
    cJSON_ReplaceItemInObjectCaseSensitive(projected,"webServices",cJSON_CreateArray());
    cJSON_ReplaceItemInObjectCaseSensitive(projected,"processHighlights",cJSON_CreateArray());
    cJSON *summary=cJSON_GetObjectItemCaseSensitive(projected,"summary");
    cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(summary,"listenerCount"),0);
    cJSON_SetNumberValue(cJSON_GetObjectItemCaseSensitive(summary,"webInstanceCount"),0);
  }
  if(!cfg->attack_surface.defender_enabled) {
    cJSON_ReplaceItemInObjectCaseSensitive(projected,"securityPolicy",cJSON_CreateObject());
    cJSON_ReplaceItemInObjectCaseSensitive(projected,"firewall",cJSON_CreateObject());
  }
  char *sampled_body = cJSON_PrintUnformatted(projected);
  cJSON_Delete(projected);
  free(body);
  if (!sampled_body) {
    snprintf(detail, detail_cap, "partial_snapshot_serialization_failed");
    return 3;
  }
  body = sampled_body;
  uint64_t snapshot_done_ms = asurf_monotonic_ms();

  char suffix[512];
  const size_t id_size = strlen(cfg->agent.endpoint_id);
  if (id_size >= sizeof(suffix) - sizeof("endpoints//attack-surface")) {
    free(body);
    snprintf(detail, detail_cap, "endpoint_route_too_long");
    return 3;
  }
  snprintf(suffix, sizeof(suffix), "endpoints/%.*s/attack-surface", (int)id_size, cfg->agent.endpoint_id);
  int ur = edr_ingest_http_post_json_suffix(suffix, body, NULL, 0u);
  free(body);
  if (ur != 0) {
    snprintf(detail, detail_cap, "http_post_failed");
    return 3;
  }
  uint64_t uploaded_ms = asurf_monotonic_ms();
  s_asurf_dedup[dedup_slot].mode = (int)mode;
  s_asurf_dedup[dedup_slot].valid = 1;
  s_asurf_dedup[dedup_slot].hash = content_hash;
  s_asurf_dedup[dedup_slot].uploaded_ms = uploaded_ms;
  snprintf(detail, detail_cap,
           "uploaded_http_ok mode=%s listeners_ms=%llu snapshot_ms=%llu upload_ms=%llu total_ms=%llu",
           edr_asurf_mode_name(mode),
           (unsigned long long)(listeners_done_ms - started_ms),
           (unsigned long long)(snapshot_done_ms - listeners_done_ms),
           (unsigned long long)(uploaded_ms - snapshot_done_ms),
           (unsigned long long)(uploaded_ms - started_ms));
  return 0;
}

int edr_attack_surface_collection_running(void) {
#ifdef _WIN32
  return InterlockedCompareExchange(&s_asurf_execute_running, 0, 0) != 0;
#else
  return __atomic_load_n(&s_asurf_execute_running, __ATOMIC_ACQUIRE) != 0u;
#endif
}

int edr_attack_surface_execute(const char *command_id, const uint8_t *payload,
                               size_t payload_len, const EdrConfig *cfg,
                               char *detail, size_t detail_cap) {
  if (!detail || detail_cap == 0u) return 3;
  if (!asurf_execute_try_lock()) {
    snprintf(detail, detail_cap, "%s", "collection_busy_retry");
    return 3;
  }
  int rc = edr_attack_surface_execute_impl(command_id, payload, payload_len,
                                           cfg, detail, detail_cap);
  asurf_execute_unlock();
  return rc;
}

/* §19.10 ETW → 攻击面增量：预处理线程 signal，主线程 take + execute（去抖） */
#ifdef _WIN32
static volatile LONG s_asurf_etw_pending;
#else
static volatile unsigned s_asurf_etw_pending;
#endif
static uint64_t s_asurf_etw_last_flush_ns;

void edr_attack_surface_etw_signal(void) {
#ifdef _WIN32
  InterlockedExchange(&s_asurf_etw_pending, 1);
#else
  __atomic_store_n(&s_asurf_etw_pending, 1u, __ATOMIC_RELEASE);
#endif
}

int edr_attack_surface_take_etw_flush(uint64_t now_monotonic_ns, uint64_t debounce_ns) {
#ifdef _WIN32
  if (InterlockedCompareExchange(&s_asurf_etw_pending, 0, 0) == 0) {
#else
  if (__atomic_load_n(&s_asurf_etw_pending, __ATOMIC_ACQUIRE) == 0u) {
#endif
    return 0;
  }
  if (s_asurf_etw_last_flush_ns != 0u &&
      (now_monotonic_ns - s_asurf_etw_last_flush_ns) < debounce_ns) {
    return 0;
  }
#ifdef _WIN32
  InterlockedExchange(&s_asurf_etw_pending, 0);
#else
  __atomic_store_n(&s_asurf_etw_pending, 0u, __ATOMIC_RELEASE);
#endif
  s_asurf_etw_last_flush_ns = now_monotonic_ns;
  return 1;
}
