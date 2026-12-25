#include "edr/deep_collector.h"

#include "edr/ingest_http.h"
#include "edr/egress_request_policy.h"
#include "edr/sha256.h"
#include "edr/forensic_limits.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

/* 平台头(供下方共享段的 dc_download 直起 curl 用;平台分支后会重复 include,有头文件 guard 无碍)。 */
#ifdef _WIN32
#include <windows.h>
#include "edr/windows_spawn_lock.h"
#else
#include <pthread.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

/* Enforce wall time in the parent; --timeout is only advisory to a child. */
static uint64_t g_collector_deadline_ms;
static uint64_t dc_monotonic_ms(void) {
#ifdef _WIN32
  return GetTickCount64();
#else
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
#endif
}

/* Child collectors share the local-only forensic contract.  Validate before
 * resolving/downloading binaries, and use the same bounded tokens on POSIX. */
typedef struct DcLocalArgs {
  char text[2048];
  char *tokens[16];
  size_t count;
} DcLocalArgs;

static int dc_baseline_collection_scope(const char *scope) {
  return scope && (!strcmp(scope,"collect_forensic") || !strcmp(scope,"triage") ||
      !strcmp(scope,"standard") || !strcmp(scope,"full") || !strcmp(scope,"all") ||
      !strcmp(scope,"collector") || !strcmp(scope,"deep_forensic") || !strcmp(scope,"collector:start"));
}

static int dc_local_path(const char *path) {
  if (!path || !path[0] || strlen(path) >= 1024u || strstr(path, "://") ||
      !strncmp(path, "//", 2u) || !strncmp(path, "\\\\", 2u)) return 0;
  for (const unsigned char *p = (const unsigned char *)path; *p; ++p)
    if (*p < 0x20u || *p == 0x7fu || *p == '"') return 0;
#ifdef _WIN32
  /* A trailing backslash would escape the enclosing command-line quote. */
  if (path[strlen(path) - 1u] == '\\') return 0;
#endif
  return 1;
}

static int dc_positive_number(const char *s, unsigned long maximum) {
  unsigned long n = 0;
  if (!s || !*s) return 0;
  for (; *s; ++s) {
    if (*s < '0' || *s > '9' || n > (maximum - (unsigned)(*s - '0')) / 10u) return 0;
    n = n * 10u + (unsigned)(*s - '0');
  }
  return n > 0 && n <= maximum;
}

static int dc_local_arguments(const char *scope, const char *output_dir,
                              const char *extra, DcLocalArgs *args,
                              char *detail, size_t detail_cap) {
  unsigned seen = 0;
  memset(args, 0, sizeof(*args));
  if (!scope || !scope[0] || strlen(scope) >= 80u ||
      !dc_local_path(output_dir ? output_dir : ".")) goto denied;
  for (const unsigned char *p = (const unsigned char *)scope; *p; ++p)
    if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') ||
          (*p >= '0' && *p <= '9') || *p == '-' || *p == '_')) goto denied;
  if (!extra || !*extra) goto parsed;
  if (strlen(extra) >= sizeof(args->text)) goto denied;
  char *out = args->text;
  const char *in = extra;
  while (*in) {
    while (*in == ' ' || *in == '\t') ++in;
    if (!*in) break;
    if (args->count >= sizeof(args->tokens) / sizeof(args->tokens[0])) goto denied;
    args->tokens[args->count++] = out;
    int quoted = 0;
    while (*in && (quoted || (*in != ' ' && *in != '\t'))) {
      if (*in == '"') {
        if (in > extra && in[-1] == '\\') goto denied;
        quoted = !quoted; ++in; continue;
      }
      if ((unsigned char)*in < 0x20u || (unsigned char)*in == 0x7fu) goto denied;
      *out++ = *in++;
    }
    if (quoted) goto denied;
    *out++ = '\0';
    const char *token = args->tokens[args->count - 1u];
    unsigned bit = 0;
    if (!strcmp(token, "--mode=query")) bit = 1u;
    else if (!strncmp(token, "--request=", 10u) && dc_local_path(token + 10u)) bit = 2u;
    else if (!strncmp(token, "--out-file=", 11u) && dc_local_path(token + 11u)) bit = 4u;
    else if (!strncmp(token, "--limit=", 8u) && dc_positive_number(token + 8u, 5000u)) bit = 8u;
    else if (!strncmp(token, "--pid=", 6u) && dc_positive_number(token + 6u, 0xfffffffful)) bit = 16u;
    else if (!strcmp(token, "--full")) bit = 32u;
    if (!bit || (seen & bit)) goto denied;
    seen |= bit;
  }
parsed:
  /* Neither the pinned unmodified Velociraptor nor the old external builtin
   * has a write-time archive ceiling. Reject before resolving/downloading or
   * spawning either helper; the command owner may use its bounded in-process
   * baseline, while strict external requests remain failed. Query purposes
   * and explicit memory/targeted commands retain their existing contracts. */
  if (!(seen & 1u) && dc_baseline_collection_scope(scope)) {
    if (detail && detail_cap) snprintf(detail, detail_cap,
        "baseline_output_limit_unsupported: external helper cannot enforce %u bytes",
        (unsigned)EDR_FORENSIC_BASELINE_MAX_BYTES);
    return 0;
  }
  return 1;
denied:
  if (detail && detail_cap) snprintf(detail, detail_cap, "collector_arguments_purpose_denied");
  return 0;
}

/* P3:下载 + SHA256 验签的平台无关辅助(放在平台分支之前,两端共用)。 */

/* 计算文件 SHA256(十六进制,小写)。成功返回 0。大文件分块读。 */
static int dc_sha256_file(const char *path, char out65[65]) {
  out65[0] = '\0';
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  /* edr_sha256_hex 作用于完整缓冲;此处读全文件(collector 二进制,一次性验证)。 */
  if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
  long sz = ftell(f);
  if (sz < 0 || fseek(f, 0, SEEK_SET) != 0) { fclose(f); return -1; }
  uint8_t *buf = (uint8_t *)malloc((size_t)sz ? (size_t)sz : 1u);
  if (!buf) { fclose(f); return -1; }
  size_t rd = fread(buf, 1, (size_t)sz, f);
  fclose(f);
  if (rd != (size_t)sz) { free(buf); return -1; }
  int rc = edr_sha256_hex(buf, rd, out65);
  free(buf);
  return rc;
}

/* 文件大小(字节);不存在/不可读返回 -1。可移植(fseek/ftell),无平台分支。 */
static long dc_file_size(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return -1; }
  long sz = ftell(f);
  fclose(f);
  return sz;
}

/* 非空文件视为"就绪"。下载失败/中断常留 0 字节坏件,仅检查存在会使其被当成已装而永不自愈。 */
static int dc_file_nonempty(const char *path) { return dc_file_size(path) > 0; }

/* url 基本合法性:必须 http(s):// 开头,且不含控制字符/引号/shell 元字符(纵深防御)。 */
static int dc_url_ok(const char *url) {
  if (!url || !url[0]) return 0;
  if (strncmp(url, "http://", 7) != 0 && strncmp(url, "https://", 8) != 0) return 0;
  /* 注:dc_download 在 Win 走 CreateProcessA(无 cmd.exe)、*nix 走 execlp(argv),URL 不经 shell 解释，
   * 故查询串里的 '&' 是合法的(manifest URL 形如 ?kind=...&os=...&arch=...);只需拦真正会破坏
   * 引号包裹/参数切分的字符:引号、空格、反引号、控制字符、重定向符。 */
  for (const unsigned char *p = (const unsigned char *)url; *p; p++) {
    if (*p < 0x20 || *p == '"' || *p == '\'' || *p == '`' ||
        *p == '\\' || *p == ' ' || *p == '<' || *p == '>') {
      return 0;
    }
  }
  return 1;
}

/* dest 路径不得含引号/控制字符(Windows 命令行引号安全;路径可含空格故只禁引号与控制符)。 */
static int dc_path_ok(const char *p) {
  if (!p || !p[0]) return 0;
  for (const unsigned char *c = (const unsigned char *)p; *c; c++) {
    if (*c < 0x20 || *c == '"') return 0;
  }
  return 1;
}

static char g_dc_download_detail[192];

static void dc_set_download_detail(const char *fmt, const char *a, unsigned long b) {
  if (!fmt) {
    g_dc_download_detail[0] = '\0';
    return;
  }
  if (a) {
    snprintf(g_dc_download_detail, sizeof(g_dc_download_detail), fmt, a, b);
  } else {
    snprintf(g_dc_download_detail, sizeof(g_dc_download_detail), fmt, b);
  }
}

/* The download detail is audit evidence.  Preserve an exit status even when
 * the preceding diagnostic fills the bounded field; a labelled digest is
 * preferable to silently dropping or prefix-truncating that diagnostic. */
static void dc_note_curl_exit(unsigned long exit_code) {
  const char *end = (const char *)memchr(g_dc_download_detail, '\0',
                                         sizeof(g_dc_download_detail));
  size_t previous_len = end ? (size_t)(end - g_dc_download_detail)
                            : sizeof(g_dc_download_detail);
  char suffix[32];
  int suffix_len = snprintf(suffix, sizeof(suffix), "; curl exit=%lu", exit_code);
  if (suffix_len <= 0 || (size_t)suffix_len >= sizeof(suffix)) {
    dc_set_download_detail("curl exit=%lu", NULL, exit_code);
    return;
  }
  if (previous_len == 0u) {
    dc_set_download_detail("curl exit=%lu", NULL, exit_code);
    return;
  }
  if (end && previous_len + (size_t)suffix_len < sizeof(g_dc_download_detail)) {
    memcpy(g_dc_download_detail + previous_len, suffix, (size_t)suffix_len + 1u);
    return;
  }
  {
    char digest[65];
    if (edr_sha256_hex((const uint8_t *)g_dc_download_detail, previous_len, digest) == 0) {
      int n = snprintf(g_dc_download_detail, sizeof(g_dc_download_detail),
                       "previous_download_detail_sha256=%s; curl exit=%lu", digest, exit_code);
      if (n > 0 && (size_t)n < sizeof(g_dc_download_detail)) {
        return;
      }
    }
  }
  dc_set_download_detail("curl exit=%lu", NULL, exit_code);
}

static const char *dc_last_download_detail(void) {
  return g_dc_download_detail[0] ? g_dc_download_detail : "download failed";
}

static int dc_native_http_client_error(void) {
  return strstr(g_dc_download_detail, "http get status: HTTP/1.1 4") != NULL ||
         strstr(g_dc_download_detail, "http get status: HTTP/1.0 4") != NULL;
}

static void dc_note_native_http_failure(void) {
  EdrIngestHttpRuntime rt;
  memset(&rt, 0, sizeof(rt));
  edr_ingest_http_get_runtime(&rt);
  if (rt.last_error[0]) {
    dc_set_download_detail("native http: %s", rt.last_error, 0);
  }
}

/* manifest 已经从可达平台地址取到；若 manifest 内 url 指向不可达 PublicBaseURL，
 * 用 manifest 同源的 download 固定地址兜底，避免配置漂移让 Agent 卡在 .part。 */
static int dc_manifest_sibling_download_url(const char *manifest_url, char *out, size_t cap) {
  static const char marker[] = "/agent/forensic-collector/manifest";
  if (!manifest_url || !out || cap == 0u) return -1;
  out[0] = '\0';
  const char *q = strchr(manifest_url, '?');
  const char *m = strstr(manifest_url, marker);
  if (!m || (q && m > q)) return -1;
  size_t prefix_len = (size_t)(m - manifest_url);
  const char *query = q ? q : "";
  int n = snprintf(out, cap, "%.*s/agent/forensic-collector/download%s",
                   (int)prefix_len, manifest_url, query);
  return (n > 0 && (size_t)n < cap && dc_url_ok(out)) ? 0 : -1;
}

static const char *dc_current_os_token(void) {
#if defined(_WIN32)
  return "windows";
#elif defined(__APPLE__)
  return "darwin";
#else
  return "linux";
#endif
}

static const char *dc_current_arch_token(void) {
#if defined(_M_ARM64) || defined(__aarch64__) || defined(_M_ARM)
  return "arm64";
#else
  return "amd64";
#endif
}

/* 取证下载地址运行时兜底:优先使用显式 env;未配置/空字符串时,从当前 REST base 自动推导。
 * 这层放在 deep_collector 内,覆盖测试工具、手动调用或旧安装包未执行 agent.c 启动推导的场景。 */
static const char *dc_effective_manifest_url(const char *env_name, const char *kind,
                                             char *derived, size_t derived_cap) {
  const char *mf = getenv(env_name);
  if (mf && mf[0]) return mf;
  if (!derived || derived_cap == 0u || !kind || !kind[0]) return NULL;
  derived[0] = '\0';
  char base[768];
  base[0] = '\0';
  edr_ingest_http_get_rest_base(base, sizeof(base));
  size_t n = strlen(base);
  while (n > 0 && base[n - 1] == '/') {
    base[--n] = '\0';
  }
  if (!base[0]) return NULL;
  int rc = snprintf(derived, derived_cap,
                    "%s/agent/forensic-collector/manifest?kind=%s&os=%s&arch=%s",
                    base, kind, dc_current_os_token(), dc_current_arch_token());
  if (rc <= 0 || (size_t)rc >= derived_cap || !dc_url_ok(derived)) {
    derived[0] = '\0';
    return NULL;
  }
  return derived;
}

static int dc_same_cstr(const char *a, const char *b) {
  return a && b && strcmp(a, b) == 0;
}

/* 经 curl 下载 url 到 dest(本地)。成功返回 0。**不经 shell**(消除命令注入):
 * POSIX 用 fork+execlp 直传 argv;Windows 用 CreateProcess 直起 curl.exe(不经 cmd.exe)。 */
/* TLS 信任:平台多为私有 CA(企业自签/mkcert),裸 curl 默认只认系统信任库 → 校验失败。
 * 取 agent 配置导出的 EDR_FORENSIC_CA_CERT 作 --cacert;EDR_FORENSIC_COLLECTOR_INSECURE_TLS=1 时 -k(逃生口)。
 * ca 路径来源可信(agent 自身配置),仅做基本字符护栏避免破坏引号/参数切分。 */
static int dc_tls_ca_ok(const char *p) {
  if (!p || !p[0]) return 0;
  for (const unsigned char *c = (const unsigned char *)p; *c; c++) {
    if (*c < 0x20 || *c == '"' || *c == '`' || *c == '<' || *c == '>') return 0;
  }
  return 1;
}

static int dc_download(const char *url, const char *dest) {
  g_dc_download_detail[0] = '\0';
  char admission_reason[128];
  if (edr_egress_request_validate("GET", url, NULL, NULL, 0u,
      admission_reason, sizeof(admission_reason)) != 0) {
    dc_set_download_detail("egress purpose denied: %s", admission_reason, 0);
    return EDR_EGRESS_REQUEST_DENIED;
  }
  if (!dc_url_ok(url) || !dc_path_ok(dest)) {
    dc_set_download_detail("invalid url or destination", NULL, 0);
    return -1;
  }
  /* 首选 Agent 自带的 OpenSSL HTTP 客户端:认 ca.pem(私有 CA 无碍)、带鉴权头、无 Schannel 吊销/
   * curl.exe PATH 依赖。256MiB 上限覆盖 velo(~80MB),客户端流式写文件内存安全。
   * 仅当它失败(如下载源在不同主机/未配置)时回退到 curl。EDR_FORENSIC_DOWNLOAD_NO_INPROC=1 可禁用此首选。 */
  {
    const char *noinproc = getenv("EDR_FORENSIC_DOWNLOAD_NO_INPROC");
    if (!(noinproc && noinproc[0] == '1')) {
      if (edr_ingest_http_get_url_to_file(url, dest, 256u * 1024u * 1024u) == 0 && dc_file_nonempty(dest)) {
        return 0;
      }
      dc_note_native_http_failure();
      (void)remove(dest); /* 客户端可能留半截/0 字节,清掉再让 curl 兜底重试 */
      /* 平台 4xx 是确定性的身份/制品状态响应。curl 不携带 Agent 客户端证书，
       * 对同一安全端点重试只会把原始 404 放大成额外 401。 */
      if (dc_native_http_client_error()) {
        return -1;
      }
    }
  }
  {
    const char *nocurl = getenv("EDR_FORENSIC_DOWNLOAD_NO_CURL");
    if (nocurl && nocurl[0] == '1') {
      if (!g_dc_download_detail[0]) {
        dc_set_download_detail("curl fallback disabled", NULL, 0);
      }
      return -1;
    }
  }
  const char *ca = getenv("EDR_FORENSIC_CA_CERT");
  const char *insec = getenv("EDR_FORENSIC_COLLECTOR_INSECURE_TLS");
  if (insec && insec[0] == '1') {
    dc_set_download_detail("TLS verification required by egress policy", NULL, 0);
    return -1;
  }
  int use_ca = dc_tls_ca_ok(ca);
#ifdef _WIN32
  char cmd[4096];
  char tlsopt[1200];
  tlsopt[0] = '\0';
  if (use_ca) {
    snprintf(tlsopt, sizeof(tlsopt), " --cacert \"%s\"", ca);
  }
  /* 直起 curl.exe(lpApplicationName=NULL → 按 PATH 解析首 token);不走 cmd.exe,故无 shell 解释。
   * url/dest/ca 已过字符护栏,引号包裹安全。保留正常证书链、身份及吊销校验。 */
  snprintf(cmd, sizeof(cmd), "curl.exe -fsS%s \"%s\" -o \"%s\"", tlsopt, url, dest);
  STARTUPINFOA si = { sizeof(si) };
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  PROCESS_INFORMATION pi = {0};
  if (!CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
    dc_set_download_detail("curl spawn failed", NULL, 0);
    return -1;
  }
  DWORD wait = WaitForSingleObject(pi.hProcess, 600000); /* 10min 上限 */
  if (wait == WAIT_TIMEOUT) {
    TerminateProcess(pi.hProcess, 124);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    dc_set_download_detail("curl timeout", NULL, 0);
    return -1;
  }
  if (wait != WAIT_OBJECT_0) {
    TerminateProcess(pi.hProcess, 125);
    WaitForSingleObject(pi.hProcess, 5000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    dc_set_download_detail("curl wait failed", NULL, 0);
    return -1;
  }
  DWORD ec = 1;
  GetExitCodeProcess(pi.hProcess, &ec);
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  if (ec != 0) {
    dc_note_curl_exit((unsigned long)ec);
  }
  return ec == 0 ? 0 : -1;
#else
  pid_t pid = fork();
  if (pid < 0) {
    dc_set_download_detail("curl fork failed", NULL, 0);
    return -1;
  }
  if (pid == 0) {
    /* 子进程:argv 直传,curl 永不经 shell 解释;`--` 阻断选项注入。 */
    const char *argv[12];
    int n = 0;
    argv[n++] = "curl";
    argv[n++] = "-fsS";
    if (use_ca) {
      argv[n++] = "--cacert";
      argv[n++] = ca;
    }
    argv[n++] = "-o";
    argv[n++] = dest;
    argv[n++] = "--";
    argv[n++] = url;
    argv[n] = NULL;
    execvp("curl", (char *const *)argv);
    _exit(127);
  }
  int st = 0;
  if (waitpid(pid, &st, 0) != pid) {
    dc_set_download_detail("curl wait failed", NULL, 0);
    return -1;
  }
  if (WIFEXITED(st) && WEXITSTATUS(st) == 0) {
    return 0;
  }
  if (WIFEXITED(st)) {
    dc_note_curl_exit((unsigned long)WEXITSTATUS(st));
  } else if (WIFSIGNALED(st)) {
    dc_set_download_detail("curl signal=%lu", NULL, (unsigned long)WTERMSIG(st));
  }
  return -1;
#endif
}

static int dc_hex64_ieq(const char *a, const char *b);

/* 从小型 manifest JSON 中提取字符串字段 "key":"value"，并做标准 JSON 反转义。成功返回 0。
 * 关键:Go 的 json 编码默认把 URL 里的 '&' 转义成 &(还有 </>),
 * 若按字面照抄会得到含反斜杠的坏 URL(下载失败)。这里解码 \"、\\、\/、\n\t\r\b\f 及 \uXXXX(ASCII 直出/UTF-8)。 */
static int dc_json_append(char *out, size_t cap, size_t *used, const char *data, size_t data_len) {
  if (!out || !used || !data || *used >= cap || data_len >= cap - *used) {
    return -1;
  }
  memcpy(out + *used, data, data_len);
  *used += data_len;
  return 0;
}

static int dc_json_str(const char *json, const char *key, char *out, size_t cap) {
  if (!json || !key || !out || cap == 0) return -1;
  out[0] = '\0';
  char needle[64];
  int needle_len = snprintf(needle, sizeof(needle), "\"%s\"", key);
  if (needle_len <= 0 || (size_t)needle_len >= sizeof(needle)) goto invalid;
  const char *p = strstr(json, needle);
  if (!p) goto invalid;
  p += strlen(needle);
  while (*p == ' ' || *p == ':' || *p == '\t') p++;
  if (*p != '"') goto invalid; /* 仅取字符串值 */
  p++;
  size_t i = 0;
  while (*p && *p != '"') {
    if (*p != '\\') {
      if (dc_json_append(out, cap, &i, p, 1u) != 0) goto invalid;
      p++;
      continue;
    }
    /* 转义序列 */
    p++;
    char e = *p;
    if (e == '\0') goto invalid;
    switch (e) {
      case '"':
        if (dc_json_append(out, cap, &i, "\"", 1u) != 0) goto invalid;
        p++;
        break;
      case '\\':
        if (dc_json_append(out, cap, &i, "\\", 1u) != 0) goto invalid;
        p++;
        break;
      case '/':
        if (dc_json_append(out, cap, &i, "/", 1u) != 0) goto invalid;
        p++;
        break;
      case 'n':
        if (dc_json_append(out, cap, &i, "\n", 1u) != 0) goto invalid;
        p++;
        break;
      case 't':
        if (dc_json_append(out, cap, &i, "\t", 1u) != 0) goto invalid;
        p++;
        break;
      case 'r':
        if (dc_json_append(out, cap, &i, "\r", 1u) != 0) goto invalid;
        p++;
        break;
      case 'b':
        if (dc_json_append(out, cap, &i, "\b", 1u) != 0) goto invalid;
        p++;
        break;
      case 'f':
        if (dc_json_append(out, cap, &i, "\f", 1u) != 0) goto invalid;
        p++;
        break;
      case 'u': {
        p++; /* 跳过 'u' */
        int v = 0, ok = 1;
        for (int k = 0; k < 4; k++) {
          char h = p[k];
          int d;
          if (h == '\0') { ok = 0; break; }
          if (h >= '0' && h <= '9') d = h - '0';
          else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
          else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
          else { ok = 0; break; }
          v = v * 16 + d;
        }
        if (!ok || v == 0 || (v >= 0xD800 && v <= 0xDFFF)) goto invalid;
        p += 4;
        if (v < 0x80) {
          char byte = (char)v;
          if (dc_json_append(out, cap, &i, &byte, 1u) != 0) goto invalid;
        } else if (v < 0x800) {
          char bytes[2] = {(char)(0xC0 | (v >> 6)), (char)(0x80 | (v & 0x3F))};
          if (dc_json_append(out, cap, &i, bytes, sizeof(bytes)) != 0) goto invalid;
        } else {
          char bytes[3] = {(char)(0xE0 | (v >> 12)),
                           (char)(0x80 | ((v >> 6) & 0x3F)), (char)(0x80 | (v & 0x3F))};
          if (dc_json_append(out, cap, &i, bytes, sizeof(bytes)) != 0) goto invalid;
        }
        break;
      }
      default:
        goto invalid;
    }
  }
  if (*p != '"') goto invalid;
  out[i] = '\0';
  if (out[0]) return 0;

invalid:
  out[0] = '\0';
  return -1;
}

/* manifest 是否标记 enabled:true(粗匹配,容忍空格)。 */
static int dc_json_enabled(const char *json) {
  if (!json) return 0;
  const char *p = strstr(json, "\"enabled\"");
  if (!p) return 0;
  p += 9;
  while (*p == ' ' || *p == ':' || *p == '\t') p++;
  return strncmp(p, "true", 4) == 0 ? 1 : 0;
}

#ifdef _WIN32
enum {
  DC_IMAGE_FILE_MACHINE_I386 = 0x014c,
  DC_IMAGE_FILE_MACHINE_AMD64 = 0x8664,
  DC_IMAGE_FILE_MACHINE_ARM64 = 0xaa64,
  DC_MACHINE_ATTRIBUTE_USER_ENABLED = 0x00000001
};

static int dc_windows_pe_machine(const char *path, unsigned short *machine) {
  if (machine) *machine = 0;
  if (!path || !path[0]) return -1;
  FILE *f = fopen(path, "rb");
  if (!f) return -1;
  unsigned char dos[64];
  if (fread(dos, 1, sizeof(dos), f) != sizeof(dos) || dos[0] != 'M' || dos[1] != 'Z') {
    fclose(f);
    return -1;
  }
  unsigned long pe_offset = (unsigned long)dos[0x3c] |
                            ((unsigned long)dos[0x3d] << 8) |
                            ((unsigned long)dos[0x3e] << 16) |
                            ((unsigned long)dos[0x3f] << 24);
  if (pe_offset > 16u * 1024u * 1024u || fseek(f, (long)pe_offset, SEEK_SET) != 0) {
    fclose(f);
    return -1;
  }
  unsigned char pe[6];
  size_t n = fread(pe, 1, sizeof(pe), f);
  fclose(f);
  if (n != sizeof(pe) || pe[0] != 'P' || pe[1] != 'E' || pe[2] != 0 || pe[3] != 0) return -1;
  if (machine) *machine = (unsigned short)(pe[4] | ((unsigned short)pe[5] << 8));
  return 0;
}

static const char *dc_windows_machine_arch(unsigned short machine) {
  switch (machine) {
    case DC_IMAGE_FILE_MACHINE_AMD64: return "amd64";
    case DC_IMAGE_FILE_MACHINE_ARM64: return "arm64";
    case DC_IMAGE_FILE_MACHINE_I386: return "x86";
    default: return "unknown";
  }
}

static unsigned short dc_windows_native_machine(void) {
  SYSTEM_INFO info;
  memset(&info, 0, sizeof(info));
  GetNativeSystemInfo(&info);
  switch (info.wProcessorArchitecture) {
    case PROCESSOR_ARCHITECTURE_AMD64: return DC_IMAGE_FILE_MACHINE_AMD64;
    case PROCESSOR_ARCHITECTURE_ARM64: return DC_IMAGE_FILE_MACHINE_ARM64;
    case PROCESSOR_ARCHITECTURE_INTEL: return DC_IMAGE_FILE_MACHINE_I386;
    default: return 0;
  }
}

static int dc_windows_amd64_guest_supported(void) {
  unsigned short native_machine = dc_windows_native_machine();
  if (native_machine == DC_IMAGE_FILE_MACHINE_AMD64) return 1;
  if (native_machine != DC_IMAGE_FILE_MACHINE_ARM64) return 0;
  HMODULE kernel = GetModuleHandleW(L"kernel32.dll");
  if (!kernel) return 0;

  /* Windows 11 exposes the preferred component-level machine capability API.
   * Resolve it dynamically so the native ARM64 Agent still starts on an older
   * OS; an unavailable API fails closed and the collector falls back builtin. */
  typedef LONG(WINAPI *PFN_GetMachineTypeAttributes)(USHORT, DWORD *);
  PFN_GetMachineTypeAttributes get_attributes =
      (PFN_GetMachineTypeAttributes)GetProcAddress(kernel, "GetMachineTypeAttributes");
  if (get_attributes) {
    DWORD attributes = 0;
    LONG hr = get_attributes(DC_IMAGE_FILE_MACHINE_AMD64, &attributes);
    if (hr >= 0) return (attributes & DC_MACHINE_ATTRIBUTE_USER_ENABLED) != 0;
  }

  typedef LONG(WINAPI *PFN_IsWow64GuestMachineSupported)(USHORT, PBOOL);
  PFN_IsWow64GuestMachineSupported is_supported =
      (PFN_IsWow64GuestMachineSupported)GetProcAddress(kernel, "IsWow64GuestMachineSupported");
  if (is_supported) {
    BOOL supported = FALSE;
    LONG hr = is_supported(DC_IMAGE_FILE_MACHINE_AMD64, &supported);
    if (hr >= 0) return supported ? 1 : 0;
  }
  return 0;
}

static int dc_validate_windows_runtime_manifest(const char *manifest_json, const char *path,
                                                char *detail, size_t detail_cap) {
  char binary_arch[32];
  char execution_mode[64];
  binary_arch[0] = '\0';
  execution_mode[0] = '\0';
  if (dc_json_str(manifest_json, "binaryArch", binary_arch, sizeof(binary_arch)) != 0 ||
      dc_json_str(manifest_json, "executionMode", execution_mode, sizeof(execution_mode)) != 0) {
    return EDR_DC_OK; /* immutable legacy manifests remain readable */
  }
  unsigned short machine = 0;
  if (dc_windows_pe_machine(path, &machine) != 0) {
    if (detail) snprintf(detail, detail_cap, "downloaded collector is not a valid Windows PE");
    return EDR_DC_ERR_SIGNATURE;
  }
  const char *actual_arch = dc_windows_machine_arch(machine);
  if (strcmp(binary_arch, actual_arch) != 0) {
    if (detail) snprintf(detail, detail_cap, "collector PE architecture mismatch declared=%s actual=%s", binary_arch, actual_arch);
    return EDR_DC_ERR_SIGNATURE;
  }
  unsigned short native_machine = dc_windows_native_machine();
  if (strcmp(execution_mode, "native") == 0) {
    if (machine != native_machine) {
      if (detail) snprintf(detail, detail_cap, "native collector does not match host architecture");
      return EDR_DC_ERR_SIGNATURE;
    }
    return EDR_DC_OK;
  }
  if (strcmp(execution_mode, "windows_x64_emulation") == 0) {
    if (machine != DC_IMAGE_FILE_MACHINE_AMD64 || native_machine != DC_IMAGE_FILE_MACHINE_ARM64) {
      if (detail) snprintf(detail, detail_cap, "x64 emulation contract requires ARM64 host and AMD64 PE");
      return EDR_DC_ERR_SIGNATURE;
    }
    if (strstr(manifest_json, "\"networkPacketCapture\":true") != NULL) {
      if (detail) snprintf(detail, detail_cap, "emulated collector cannot declare network packet capture");
      return EDR_DC_ERR_SIGNATURE;
    }
    if (!dc_windows_amd64_guest_supported()) {
      if (detail) snprintf(detail, detail_cap, "Windows x64 emulation is unavailable on this ARM64 host");
      return EDR_DC_ERR_DISABLED;
    }
    return EDR_DC_OK;
  }
  if (detail) snprintf(detail, detail_cap, "unsupported collector execution mode: %.48s", execution_mode);
  return EDR_DC_ERR_SIGNATURE;
}
#endif

static int dc_replace_file(const char *tmp, const char *dest) {
  if (!tmp || !tmp[0] || !dest || !dest[0]) return -1;
#ifdef _WIN32
  return MoveFileExA(tmp, dest, MOVEFILE_REPLACE_EXISTING | MOVEFILE_COPY_ALLOWED) ? 0 : -1;
#else
  return rename(tmp, dest) == 0 ? 0 : -1;
#endif
}

/* 从平台固定地址拉取 manifest,解析出下载 url 与 sha256,下载到 dest.part,验签后原子替换 dest。
 * 失败只清理 .part/manifest,不删除已有可用 dest,避免瞬时网络/平台错误破坏本地好件。
 * pin_sha 非空时优先生效;否则使用 manifest sha256。 */
static int dc_autofetch_via_manifest(const char *manifest_url, const char *dest,
                                     const char *pin_sha, char *detail, size_t detail_cap) {
  if (!manifest_url || !manifest_url[0] || !dest || !dest[0]) return -1;
  char mf_path[1100];
  char part_path[1100];
  if (snprintf(mf_path, sizeof(mf_path), "%s.mf.json", dest) >= (int)sizeof(mf_path) ||
      snprintf(part_path, sizeof(part_path), "%s.part", dest) >= (int)sizeof(part_path)) {
    if (detail) snprintf(detail, detail_cap, "collector path too long");
    return EDR_DC_ERR_DOWNLOAD;
  }
  if (dc_download(manifest_url, mf_path) != 0) {
    const char *download_detail = dc_last_download_detail();
    (void)remove(mf_path); /* 失败可能留 0 字节坏件,清掉避免下次误读 */
    if (detail) {
      snprintf(detail, detail_cap, "manifest fetch failed (%.180s)",
               download_detail ? download_detail : "unknown");
    }
    return EDR_DC_ERR_DOWNLOAD;
  }
  FILE *f = fopen(mf_path, "rb");
  if (!f) {
    (void)remove(mf_path);
    if (detail) snprintf(detail, detail_cap, "manifest read failed");
    return EDR_DC_ERR_DOWNLOAD;
  }
  char buf[4096];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  remove(mf_path);
  buf[n] = '\0';

  if (!dc_json_enabled(buf)) {
    if (detail) snprintf(detail, detail_cap, "manifest disabled (no active collector)");
    return EDR_DC_ERR_DISABLED;
  }
  char url[1024];
  if (dc_json_str(buf, "url", url, sizeof(url)) != 0) {
    if (detail) snprintf(detail, detail_cap, "manifest missing url");
    return EDR_DC_ERR_DOWNLOAD;
  }
  char manifest_sha[65];
  manifest_sha[0] = '\0';
  (void)dc_json_str(buf, "sha256", manifest_sha, sizeof(manifest_sha));
  const char *want = (pin_sha && pin_sha[0]) ? pin_sha : (manifest_sha[0] ? manifest_sha : NULL);

  (void)remove(part_path); /* 只清旧临时件,不碰已有最终 exe */
  if (dc_download(url, part_path) != 0) {
    char primary[192];
    char fallback_url[1024];
    snprintf(primary, sizeof(primary), "%s", dc_last_download_detail());
    (void)remove(part_path);
    if (dc_manifest_sibling_download_url(manifest_url, fallback_url, sizeof(fallback_url)) == 0 &&
        !dc_same_cstr(fallback_url, url)) {
      if (dc_download(fallback_url, part_path) != 0) {
        const char *fb = dc_last_download_detail();
        (void)remove(part_path);
        if (detail) {
          snprintf(detail, detail_cap, "artifact download failed (primary: %.90s; fallback: %.90s)",
                   primary, fb);
        }
        return EDR_DC_ERR_DOWNLOAD;
      }
    } else {
      if (detail) snprintf(detail, detail_cap, "artifact download failed (%.160s)", primary);
      return EDR_DC_ERR_DOWNLOAD;
    }
  }
  if (!dc_file_nonempty(part_path)) {
    (void)remove(part_path); /* 成功但 0 字节(代理/截断) → 视为失败,不替换最终件 */
    if (detail) snprintf(detail, detail_cap, "downloaded artifact is empty");
    return EDR_DC_ERR_DOWNLOAD;
  }
  if (want && want[0]) {
    char got[65];
    if (dc_sha256_file(part_path, got) != 0 || !dc_hex64_ieq(got, want)) {
      (void)remove(part_path);
      if (detail) snprintf(detail, detail_cap, "artifact sha256 mismatch/read fail");
      return EDR_DC_ERR_SIGNATURE;
    }
  }
#ifdef _WIN32
  {
    int runtime_rc = dc_validate_windows_runtime_manifest(buf, part_path, detail, detail_cap);
    if (runtime_rc != EDR_DC_OK) {
      (void)remove(part_path);
      return runtime_rc;
    }
  }
#endif
  if (dc_replace_file(part_path, dest) != 0) {
    (void)remove(part_path);
    if (detail) snprintf(detail, detail_cap, "artifact install failed");
    return EDR_DC_ERR_DOWNLOAD;
  }
  return EDR_DC_OK;
}

/* 64 位 hex 不区分大小写相等。 */
static int dc_hex64_ieq(const char *a, const char *b) {
  for (int i = 0; i < 64; i++) {
    char x = a[i], y = b[i];
    if (x >= 'A' && x <= 'F') x = (char)(x - 'A' + 'a');
    if (y >= 'A' && y <= 'F') y = (char)(y - 'A' + 'a');
    if (x != y || x == '\0') return 0;
  }
  return 1;
}

static void dc_make_dir_recursive(const char *dir) {
  if (!dir || !dir[0]) return;
  char tmp[1024];
  snprintf(tmp, sizeof(tmp), "%s", dir);
  size_t len = strlen(tmp);
  while (len > 1 && (tmp[len - 1] == '/' || tmp[len - 1] == '\\')) {
    tmp[--len] = '\0';
  }
  if (!tmp[0]) return;
  for (size_t i = 1; tmp[i]; i++) {
    if (tmp[i] != '/' && tmp[i] != '\\') continue;
#ifdef _WIN32
    if (i == 2 && tmp[1] == ':') continue; /* C:\ */
#endif
    char saved = tmp[i];
    tmp[i] = '\0';
    if (tmp[0]) {
#ifdef _WIN32
      (void)CreateDirectoryA(tmp, NULL);
#else
      (void)mkdir(tmp, 0755);
#endif
    }
    tmp[i] = saved;
  }
#ifdef _WIN32
  (void)CreateDirectoryA(tmp, NULL);
#else
  (void)mkdir(tmp, 0755);
#endif
}

/* 尽力创建 path 的父目录(支持多层,覆盖 macOS ~/.edr/collector 等首次下载场景)。 */
static void dc_make_parent_dir(const char *path) {
  char dir[1024];
  snprintf(dir, sizeof(dir), "%s", path ? path : "");
  size_t n = strlen(dir);
  while (n > 0 && dir[n - 1] != '/' && dir[n - 1] != '\\') {
    dir[--n] = '\0';
  }
  if (n == 0) return;
  dir[--n] = '\0'; /* 去掉尾部分隔符 */
  if (!dir[0]) return;
  dc_make_dir_recursive(dir);
}

/* 读取 adapter stderr 临时文件的尾部若干可打印字符,清洗换行/引号后拼进 detail。
 * collector 退出非 0 时,velociraptor 的真实报错(如字段/VQL 错误)只在 adapter stderr;
 * 不回捞就只剩 "collector exit=N",无法定位。best-effort:失败静默。 */
static void dc_append_stderr_tail(const char *err_path, char *out_detail, size_t detail_cap) {
  if (!err_path || !out_detail || detail_cap == 0) return;
  long sz = dc_file_size(err_path);
  if (sz <= 0) return;
  /* 只取尾部最多 240 字节,避免撑爆 detail。 */
  long want = sz > 240 ? 240 : sz;
  FILE *f = fopen(err_path, "rb");
  if (!f) return;
  if (fseek(f, sz - want, SEEK_SET) != 0) { fclose(f); return; }
  char buf[256];
  size_t rd = fread(buf, 1, (size_t)want, f);
  fclose(f);
  if (rd == 0) return;
  buf[rd] = '\0';
  /* 清洗:控制字符/引号/反斜杠 → 空格,压缩连续空白,便于塞进 JSON 回执文本。 */
  char clean[256];
  size_t ci = 0;
  int prev_space = 0;
  for (size_t i = 0; i < rd && ci + 1 < sizeof(clean); i++) {
    unsigned char c = (unsigned char)buf[i];
    if (c < 0x20 || c == '"' || c == '\\') c = ' ';
    if (c == ' ') {
      if (prev_space) continue;
      prev_space = 1;
    } else {
      prev_space = 0;
    }
    clean[ci++] = (char)c;
  }
  clean[ci] = '\0';
  /* 去掉首尾空格 */
  char *s = clean;
  while (*s == ' ') s++;
  size_t sl = strlen(s);
  while (sl > 0 && s[sl - 1] == ' ') s[--sl] = '\0';
  if (!s[0]) return;
  size_t cur = strlen(out_detail);
  if (cur + 3 >= detail_cap) return;
  snprintf(out_detail + cur, detail_cap - cur, " | %s", s);
}

/* 版本感知刷新:本地件已存在时,按间隔拉 manifest 比对 sha256,不一致则原子替换(dest.part → dest)。
 * 平台激活新版后无需人工删旧件即可自动滚更。间隔由 EDR_FORENSIC_VERSION_CHECK_SEC 控制
 * (默认 900s;<=0 禁用,回到“仅缺失时重拉”的旧行为)。*last_check 为每槽位静态计时,限流 manifest 拉取。
 * 保守:manifest 不可达 / 平台停用 / sha 缺失 / 本地读不了 → 返回 EDR_DC_OK 保留现有件,绝不因瞬时问题破坏在用件。 */
static int dc_maybe_refresh(const char *dest, const char *manifest_url, const char *pin_sha,
                            time_t *last_check, char *detail, size_t detail_cap) {
  if (!dest || !dest[0] || !manifest_url || !manifest_url[0] || !last_check) return EDR_DC_OK;
  const char *iv = getenv("EDR_FORENSIC_VERSION_CHECK_SEC");
  long interval = 900;
  if (iv && iv[0]) interval = atol(iv);
  if (interval <= 0) return EDR_DC_OK; /* 版本检查禁用 */
  time_t now = time(NULL);
  if (*last_check != 0 && (now - *last_check) < interval) return EDR_DC_OK; /* 限流:未到检查间隔 */
  *last_check = now;

  char mfpath[1120];
  if (snprintf(mfpath, sizeof(mfpath), "%s.vermf.json", dest) >= (int)sizeof(mfpath)) return EDR_DC_OK;
  if (dc_download(manifest_url, mfpath) != 0) { (void)remove(mfpath); return EDR_DC_OK; }
  FILE *f = fopen(mfpath, "rb");
  if (!f) { (void)remove(mfpath); return EDR_DC_OK; }
  char buf[4096];
  size_t n = fread(buf, 1, sizeof(buf) - 1, f);
  fclose(f);
  remove(mfpath);
  buf[n] = '\0';
  if (!dc_json_enabled(buf)) return EDR_DC_OK; /* 平台停用了 active 制品 → 保守保留本地件 */
  char mfsha[65];
  mfsha[0] = '\0';
  (void)dc_json_str(buf, "sha256", mfsha, sizeof(mfsha));
  const char *want = (pin_sha && pin_sha[0]) ? pin_sha : (mfsha[0] ? mfsha : NULL);
  if (!want) return EDR_DC_OK; /* 无 sha 可比 */
  char got[65];
  if (dc_sha256_file(dest, got) != 0) return EDR_DC_OK; /* 本地读不了 → 不乱动 */
  if (dc_hex64_ieq(got, want)) return EDR_DC_OK; /* 已是最新 */
  /* 版本/内容变更 → 原子替换(dc_autofetch_via_manifest 重新拉 manifest+artifact,.part 替换,失败不碰旧件)。 */
  return dc_autofetch_via_manifest(manifest_url, dest, pin_sha, detail, detail_cap);
}

#ifdef _WIN32
static SRWLOCK s_dc_runtime_refresh_lock = SRWLOCK_INIT;
static volatile LONG s_dc_runtime_refresh_running;
static void dc_runtime_refresh_lock(void) { AcquireSRWLockExclusive(&s_dc_runtime_refresh_lock); }
static void dc_runtime_refresh_unlock(void) { ReleaseSRWLockExclusive(&s_dc_runtime_refresh_lock); }
#else
static pthread_mutex_t s_dc_runtime_refresh_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile unsigned s_dc_runtime_refresh_running;
static void dc_runtime_refresh_lock(void) { (void)pthread_mutex_lock(&s_dc_runtime_refresh_lock); }
static void dc_runtime_refresh_unlock(void) { (void)pthread_mutex_unlock(&s_dc_runtime_refresh_lock); }
#endif

/* 确保适配器(forensic_collector)就绪到 dest:缺失且 autofetch 开启时,
 * 经平台 manifest 固定地址(EDR_FORENSIC_ADAPTER_MANIFEST_URL, kind=adapter)下载 + SHA256 校验
 * (EDR_FORENSIC_ADAPTER_SHA256 > legacy EDR_FORENSIC_COLLECTOR_SHA256 > manifest sha)。best-effort:失败返回非 0,调用方据此回退 builtin。
 * 与 dc_ensure_velociraptor 同构,但目标是适配器自身(小体积),走独立 manifest(kind=adapter)。 */
static int dc_ensure_adapter_unlocked(const char *dest, char *detail, size_t detail_cap) {
  if (!dest || !dest[0]) return EDR_DC_ERR_DOWNLOAD;
  const char *af = getenv("EDR_FORENSIC_COLLECTOR_AUTOFETCH");
  int autofetch = !(af && af[0] == '0');
  char mfbuf[1024];
  const char *mf = dc_effective_manifest_url("EDR_FORENSIC_ADAPTER_MANIFEST_URL",
                                             "adapter", mfbuf, sizeof(mfbuf));
  const char *want = getenv("EDR_FORENSIC_ADAPTER_SHA256");
  if (!want || !want[0]) want = getenv("EDR_FORENSIC_COLLECTOR_SHA256"); /* legacy adapter pin */
  if (dc_file_nonempty(dest)) {
    /* 已存在:按间隔比对平台 active sha,变更则原子替换(平台激活新版自动滚更);失败/不可判则保留旧件。 */
    if (autofetch && mf && mf[0]) {
      static time_t s_adapter_last_check = 0;
      (void)dc_maybe_refresh(dest, mf, want, &s_adapter_last_check, detail, detail_cap);
    }
    return EDR_DC_OK;
  }
  if (!autofetch || !mf || !mf[0]) {
    if (detail) {
      snprintf(detail, detail_cap,
               "adapter missing; autofetch/manifest unavailable (no env or rest_base_url)");
    }
    return EDR_DC_ERR_DOWNLOAD;
  }
  dc_make_parent_dir(dest);
  int rc = dc_autofetch_via_manifest(mf, dest, want, detail, detail_cap);
  if (rc != EDR_DC_OK) return rc;
#ifndef _WIN32
  (void)chmod(dest, 0755); /* 下载件需可执行位 */
#endif
  return EDR_DC_OK;
}

static int dc_ensure_adapter(const char *dest, char *detail, size_t detail_cap) {
  dc_runtime_refresh_lock();
  int rc = dc_ensure_adapter_unlocked(dest, detail, detail_cap);
  dc_runtime_refresh_unlock();
  return rc;
}

#ifndef _WIN32
static const char *dc_posix_collector_dir(void) {
  const char *configured = getenv("EDR_FORENSIC_COLLECTOR_DIR");
  if (configured && configured[0]) return configured;
#ifdef __APPLE__
  const char *home = getenv("HOME");
  static char mac_dir[1024];
  snprintf(mac_dir, sizeof(mac_dir), "%s/.edr/collector", home && home[0] ? home : "/tmp");
  return mac_dir;
#else
  return "/usr/local/lib/edr-agent/collector";
#endif
}

static const char *dc_posix_default_collector_path(void) {
  static char path[1024];
  snprintf(path, sizeof(path), "%s/forensic_collector", dc_posix_collector_dir());
  return path;
}

static const char *dc_posix_default_velociraptor_path(void) {
  static char path[1024];
  snprintf(path, sizeof(path), "%s/velociraptor", dc_posix_collector_dir());
  return path;
}
#endif

/* 解析 collector 路径并校验。返回 0 可执行;否则 <0。
 * 路径来源:spec_bin > EDR_FORENSIC_COLLECTOR_BIN > platform_default(由调用方传入)。
 * fixed_local_binary 只接受已存在的显式路径，不访问 adapter manifest、不继承 adapter pin。
 * 适配器为小体积件,随安装包内置:缺失即返回 EDR_DC_ERR_DOWNLOAD(调用方回退 builtin),
 *   **不**经 velo manifest 误下载(velo 由 dc_ensure_velociraptor 拉到独立槽位)。
 * 验签:EDR_FORENSIC_ADAPTER_SHA256 或 legacy EDR_FORENSIC_COLLECTOR_SHA256(env pin)配置时校验,不匹配拒绝执行。 */
static int dc_resolve_verify(const char *spec_bin, const char *platform_default,
                             int fixed_local_binary, char *out_path,
                             size_t cap, char *detail, size_t detail_cap) {
  const char *bin = (spec_bin && spec_bin[0]) ? spec_bin : NULL;
  if (!bin) {
    const char *envb = getenv("EDR_FORENSIC_COLLECTOR_BIN");
    if (envb && envb[0]) bin = envb;
  }
  if (!bin) bin = platform_default;
  snprintf(out_path, cap, "%s", bin ? bin : "");

  if (fixed_local_binary) {
    if (!spec_bin || !spec_bin[0]) {
      if (detail) {
        snprintf(detail, detail_cap, "fixed local collector missing: %.300s", out_path);
      }
      return EDR_DC_ERR_DOWNLOAD;
    }
    if (!dc_file_nonempty(out_path)) {
#ifndef _WIN32
      if (!strchr(spec_bin, '/') && !strchr(spec_bin, '\\')) {
        static const char *const kPrefixes[] = {
            "collector",
            "/usr/local/lib/edr-agent/collector",
        };
        for (size_t i = 0; i < sizeof(kPrefixes) / sizeof(kPrefixes[0]); ++i) {
          char candidate[1024];
          int n = snprintf(candidate, sizeof(candidate), "%s/%s", kPrefixes[i], spec_bin);
          if (n > 0 && (size_t)n < sizeof(candidate) && dc_file_nonempty(candidate)) {
            snprintf(out_path, cap, "%s", candidate);
            return EDR_DC_OK;
          }
        }
      }
#endif
      if (detail) {
        snprintf(detail, detail_cap, "fixed local collector missing: %.300s", out_path);
      }
      return EDR_DC_ERR_DOWNLOAD;
    }
    return EDR_DC_OK;
  }

  if (!dc_file_nonempty(out_path)) {
    /* 适配器缺失/0 字节坏件 → 经平台 manifest(kind=adapter)按需自动下发到该路径,再复检。 */
    char ad[256];
    ad[0] = '\0';
    (void)dc_ensure_adapter(out_path, ad, sizeof(ad));
    if (!dc_file_nonempty(out_path)) {
      if (detail) {
        snprintf(detail, detail_cap, "collector adapter missing: %.300s (%s)", out_path,
                 ad[0] ? ad : "平台未激活适配器制品或终端无法访问固定地址");
      }
      return EDR_DC_ERR_DOWNLOAD; /* 调用方据此回退 builtin */
    }
  } else {
    /* 已存在时版本检查交给后台，不在 RTQ/RTR/取证命令热路径持有 HTTP 锁。 */
    edr_deep_collector_schedule_runtime_refresh();
  }
  const char *want = getenv("EDR_FORENSIC_ADAPTER_SHA256");
  if (!want || !want[0]) want = getenv("EDR_FORENSIC_COLLECTOR_SHA256"); /* legacy adapter pin */
  if (want && want[0]) {
    char got[65];
    if (dc_sha256_file(out_path, got) != 0) {
      if (detail) snprintf(detail, detail_cap, "collector sha256 read failed");
      return EDR_DC_ERR_SIGNATURE;
    }
    if (!dc_hex64_ieq(got, want)) {
      if (detail) snprintf(detail, detail_cap, "collector sha256 mismatch (got %.16s...)", got);
      return EDR_DC_ERR_SIGNATURE;
    }
  }
  return EDR_DC_OK;
}

/* 确保 velociraptor 就绪到**它自己的槽位**(EDR_VELOCIRAPTOR_BIN,适配器经此定位 velo)。
 * 缺失且 autofetch 开启时,经平台 manifest 固定地址(EDR_FORENSIC_COLLECTOR_MANIFEST_URL,
 * kind=velociraptor)下载到该路径 + SHA256 校验(EDR_VELOCIRAPTOR_SHA256 > manifest sha)。
 * best-effort:返回非 0 时调用方不应中止(适配器找不到 velo 会 exit 5 → 由上层回退 builtin)。 */
static int dc_ensure_velociraptor_unlocked(int refresh_existing, char *detail, size_t detail_cap) {
  char path[1024];
  const char *velo = getenv("EDR_VELOCIRAPTOR_BIN");
  if (velo && velo[0]) {
    snprintf(path, sizeof(path), "%s", velo);
  } else {
#ifdef _WIN32
    snprintf(path, sizeof(path), "%s", "C:\\Program Files\\FDSecurity\\collector\\velociraptor.exe");
#else
    snprintf(path, sizeof(path), "%s", dc_posix_default_velociraptor_path());
#endif
  }
  const char *af = getenv("EDR_FORENSIC_COLLECTOR_AUTOFETCH");
  int autofetch = !(af && af[0] == '0');
  char mfbuf[1024];
  const char *mf = dc_effective_manifest_url("EDR_FORENSIC_COLLECTOR_MANIFEST_URL",
                                             "velociraptor", mfbuf, sizeof(mfbuf));
  const char *want = getenv("EDR_VELOCIRAPTOR_SHA256");
  if (dc_file_nonempty(path)) {
    /* 已就绪:按间隔比对平台 active sha,变更则原子替换(平台升级 velo 版本自动滚更);失败/不可判则保留旧件。 */
    if (refresh_existing && autofetch && mf && mf[0]) {
      static time_t s_velo_last_check = 0;
      (void)dc_maybe_refresh(path, mf, want, &s_velo_last_check, detail, detail_cap);
    }
    EdrVelociraptorRuntime runtime;
    edr_deep_collector_get_velociraptor_runtime(&runtime);
    if (!runtime.ready) {
      if (detail) snprintf(detail, detail_cap, "velociraptor runtime unavailable: %.96s", runtime.detail);
      return EDR_DC_ERR_DISABLED;
    }
    return EDR_DC_OK;
  }

  if (!autofetch || !mf || !mf[0]) {
    if (detail) {
      snprintf(detail, detail_cap,
               "velociraptor missing; autofetch/manifest unavailable (no env or rest_base_url)");
    }
    return EDR_DC_ERR_DOWNLOAD;
  }
  dc_make_parent_dir(path);
  int rc = dc_autofetch_via_manifest(mf, path, want, detail, detail_cap);
  if (rc != EDR_DC_OK) return rc;
  return EDR_DC_OK;
}

static int dc_ensure_velociraptor(int refresh_existing, char *detail, size_t detail_cap) {
  dc_runtime_refresh_lock();
  int rc = dc_ensure_velociraptor_unlocked(refresh_existing, detail, detail_cap);
  dc_runtime_refresh_unlock();
  return rc;
}

static int dc_velociraptor_ready(void) {
  EdrVelociraptorRuntime runtime;
  edr_deep_collector_get_velociraptor_runtime(&runtime);
  return runtime.ready;
}

void edr_deep_collector_get_velociraptor_runtime(EdrVelociraptorRuntime *out) {
  if (!out) return;
  memset(out, 0, sizeof(*out));
  snprintf(out->binary_arch, sizeof(out->binary_arch), "%s", "unavailable");
  snprintf(out->execution_mode, sizeof(out->execution_mode), "%s", "unavailable");
  char path[1024];
  const char *configured = getenv("EDR_VELOCIRAPTOR_BIN");
  if (configured && configured[0]) {
    snprintf(path, sizeof(path), "%s", configured);
  } else {
#ifdef _WIN32
    snprintf(path, sizeof(path), "%s", "C:\\Program Files\\FDSecurity\\collector\\velociraptor.exe");
#else
    snprintf(path, sizeof(path), "%s", dc_posix_default_velociraptor_path());
#endif
  }
  if (!dc_file_nonempty(path)) {
    snprintf(out->detail, sizeof(out->detail), "%s", "binary_missing");
    return;
  }
#ifdef _WIN32
  unsigned short machine = 0;
  if (dc_windows_pe_machine(path, &machine) != 0) {
    snprintf(out->detail, sizeof(out->detail), "%s", "invalid_pe");
    return;
  }
  snprintf(out->binary_arch, sizeof(out->binary_arch), "%s", dc_windows_machine_arch(machine));
  unsigned short native_machine = dc_windows_native_machine();
  if (machine == native_machine) {
    snprintf(out->execution_mode, sizeof(out->execution_mode), "%s", "native");
    out->emulation_supported = 1;
    out->ready = 1;
    snprintf(out->detail, sizeof(out->detail), "%s", "ready");
    return;
  }
  if (native_machine == DC_IMAGE_FILE_MACHINE_ARM64 && machine == DC_IMAGE_FILE_MACHINE_AMD64) {
    snprintf(out->execution_mode, sizeof(out->execution_mode), "%s", "windows_x64_emulation");
    out->emulation_supported = dc_windows_amd64_guest_supported();
    out->ready = out->emulation_supported;
    snprintf(out->detail, sizeof(out->detail), "%s",
             out->ready ? "ready" : "x64_emulation_unavailable");
    return;
  }
  snprintf(out->detail, sizeof(out->detail), "%s", "host_binary_arch_mismatch");
#else
  snprintf(out->binary_arch, sizeof(out->binary_arch), "%s", "native");
  snprintf(out->execution_mode, sizeof(out->execution_mode), "%s", "native");
  out->emulation_supported = 1;
  out->ready = 1;
  snprintf(out->detail, sizeof(out->detail), "%s", "ready");
#endif
}

static int dc_prepare_velociraptor(char *detail, size_t detail_cap) {
  if (dc_velociraptor_ready()) {
    edr_deep_collector_schedule_runtime_refresh();
    return EDR_DC_OK;
  }
  return dc_ensure_velociraptor(0, detail, detail_cap);
}

static void dc_default_adapter_path(char *path, size_t cap) {
  const char *configured = getenv("EDR_FORENSIC_COLLECTOR_BIN");
  if (configured && configured[0]) {
    snprintf(path, cap, "%s", configured);
    return;
  }
#ifdef _WIN32
  snprintf(path, cap, "%s", "C:\\Program Files\\FDSecurity\\collector\\forensic_collector.exe");
#else
  snprintf(path, cap, "%s", dc_posix_default_collector_path());
#endif
}

static void dc_runtime_refresh_worker_body(void) {
  char detail[256];
  char adapter[1024];
  detail[0] = '\0';
  dc_default_adapter_path(adapter, sizeof(adapter));
  int adapter_rc = dc_ensure_adapter(adapter, detail, sizeof(detail));
  if (adapter_rc != EDR_DC_OK) {
    fprintf(stderr, "[forensic] adapter background refresh: %s\n",
            detail[0] ? detail : "unavailable");
  }
  detail[0] = '\0';
  int velo_rc = dc_ensure_velociraptor(1, detail, sizeof(detail));
  if (velo_rc != EDR_DC_OK) {
    fprintf(stderr, "[forensic] velociraptor background refresh: %s\n",
            detail[0] ? detail : "unavailable");
  }
}

#ifdef _WIN32
static DWORD WINAPI dc_runtime_refresh_worker(LPVOID unused) {
  (void)unused;
  dc_runtime_refresh_worker_body();
  InterlockedExchange(&s_dc_runtime_refresh_running, 0);
  return 0u;
}
#else
static void *dc_runtime_refresh_worker(void *unused) {
  (void)unused;
  dc_runtime_refresh_worker_body();
  __atomic_store_n(&s_dc_runtime_refresh_running, 0u, __ATOMIC_RELEASE);
  return NULL;
}
#endif

void edr_deep_collector_schedule_runtime_refresh(void) {
#ifdef _WIN32
  if (InterlockedCompareExchange(&s_dc_runtime_refresh_running, 1, 0) != 0) return;
  HANDLE thread = CreateThread(NULL, 0, dc_runtime_refresh_worker, NULL, 0, NULL);
  if (!thread) {
    InterlockedExchange(&s_dc_runtime_refresh_running, 0);
    return;
  }
  CloseHandle(thread);
#else
  unsigned expected = 0u;
  if (!__atomic_compare_exchange_n(&s_dc_runtime_refresh_running, &expected, 1u, 0,
                                   __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) return;
  pthread_t thread;
  if (pthread_create(&thread, NULL, dc_runtime_refresh_worker, NULL) != 0) {
    __atomic_store_n(&s_dc_runtime_refresh_running, 0u, __ATOMIC_RELEASE);
    return;
  }
  (void)pthread_detach(thread);
#endif
}

#ifdef _WIN32
#include <windows.h>

static HANDLE g_collector_process = NULL;
static HANDLE g_collector_job = NULL;
static int g_running = 0;
static char g_detail[512];
static char g_collector_stderr_path[1100];

static void dc_async_stderr_cleanup(void) {
  if (g_collector_stderr_path[0]) {
    (void)remove(g_collector_stderr_path);
    g_collector_stderr_path[0] = '\0';
  }
}

int edr_deep_collector_launch(const EdrDeepCollectorParams *params) {
  if (!params) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if ((params->upload_url && params->upload_url[0]) ||
      !dc_local_arguments(params->scope ? params->scope : "standard",
                          params->output_dir ? params->output_dir : ".",
                          NULL, &local_args, NULL, 0u)) return EDR_DC_ERR_DISABLED;

  if (g_collector_process) {
    DWORD ec = 0;
    if (GetExitCodeProcess(g_collector_process, &ec) && ec == STILL_ACTIVE) {
      return EDR_DC_ERR_SPAWN;
    }
    CloseHandle(g_collector_process);
    g_collector_process = NULL;
  }
  if (g_collector_job) {
    CloseHandle(g_collector_job);
    g_collector_job = NULL;
  }
  g_running = 0;
  g_detail[0] = '\0';

  char collector_path[MAX_PATH];
  snprintf(collector_path, sizeof(collector_path),
           "%s", "C:\\Program Files\\FDSecurity\\collector\\forensic_collector.exe");

  HANDLE job = CreateJobObject(NULL, NULL);
  if (!job) return EDR_DC_ERR_SPAWN;
  if (job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    jeli.BasicLimitInformation.PerProcessUserTimeLimit.QuadPart =
        (int64_t)params->timeout_s * 10000000LL;
    if (!SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                 &jeli, sizeof(jeli))) {
      CloseHandle(job);
      return EDR_DC_ERR_SPAWN;
    }

    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu = {0};
    cpu.ControlFlags =
        JOB_OBJECT_CPU_RATE_CONTROL_ENABLE |
        JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    cpu.CpuRate = 1000;
    SetInformationJobObject(job, JobObjectCpuRateControlInformation,
                            &cpu, sizeof(cpu));
  }

  char cmdline[2048];
  /* 通信硬约束:不再传 --upload-url;产物只写本地 output-dir,上传由 agent 通道负责。 */
  snprintf(cmdline, sizeof(cmdline),
           "\"%s\" --output-dir=\"%s\" --scope=\"%s\"",
           collector_path,
           params->output_dir ? params->output_dir : "",
           params->scope ? params->scope : "standard");

  STARTUPINFO si = { sizeof(si) };
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;

  PROCESS_INFORMATION pi = {0};
  BOOL cr = CreateProcess(collector_path, cmdline,
                          NULL, NULL, FALSE,
                          CREATE_NEW_CONSOLE | CREATE_SUSPENDED,
                          NULL, NULL, &si, &pi);
  if (!cr) {
    snprintf(g_detail, sizeof(g_detail), "CreateProcess failed: %lu",
             (unsigned long)GetLastError());
    if (job) CloseHandle(job);
    return EDR_DC_ERR_SPAWN;
  }

  if (!AssignProcessToJobObject(job, pi.hProcess)) {
    TerminateProcess(pi.hProcess, 1u);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(job);
    return EDR_DC_ERR_SPAWN;
  }

  SetPriorityClass(pi.hProcess, IDLE_PRIORITY_CLASS);

  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);

  g_collector_process = pi.hProcess;
  g_collector_job = job;
  g_collector_deadline_ms = dc_monotonic_ms() + (uint64_t)(params->timeout_s ? params->timeout_s : 300u) * 1000u;
  g_running = 1;
  return EDR_DC_OK;
}

int edr_deep_collector_poll(int *out_exit_code, char *out_detail,
                            size_t detail_cap) {
  if (!g_collector_process || !g_running) return 0;
  if (g_collector_deadline_ms && dc_monotonic_ms() >= g_collector_deadline_ms) {
    edr_deep_collector_kill();
    if (out_exit_code) *out_exit_code = EDR_DC_ERR_TIMEOUT;
    if (out_detail) snprintf(out_detail, detail_cap, "collector wall-time limit exceeded; process tree terminated");
    return EDR_DC_ERR_TIMEOUT;
  }

  DWORD ec = 0;
  if (!GetExitCodeProcess(g_collector_process, &ec)) {
    if (out_exit_code) *out_exit_code = -1;
    if (out_detail) {
      snprintf(out_detail, detail_cap, "GetExitCodeProcess failed");
    }
    CloseHandle(g_collector_process);
    g_collector_process = NULL;
    g_running = 0;
    if (g_collector_job) { CloseHandle(g_collector_job); g_collector_job = NULL; }
    dc_async_stderr_cleanup();
    return EDR_DC_ERR_CRASH;
  }

  if (ec != STILL_ACTIVE) {
    if (out_exit_code) *out_exit_code = (int)ec;
    if (out_detail) {
      snprintf(out_detail, detail_cap, "collector exit=%lu", (unsigned long)ec);
      if (ec != 0) {
        dc_append_stderr_tail(g_collector_stderr_path, out_detail, detail_cap);
      }
    }
    CloseHandle(g_collector_process);
    g_collector_process = NULL;
    g_running = 0;
    if (g_collector_job) { CloseHandle(g_collector_job); g_collector_job = NULL; }
    dc_async_stderr_cleanup();
    return 0;
  }
  return 1;
}

void edr_deep_collector_kill(void) {
  if (g_collector_job) TerminateJobObject(g_collector_job, 9u);
  if (g_collector_process) {
    TerminateProcess(g_collector_process, 9);
    (void)WaitForSingleObject(g_collector_process, 5000u);
    CloseHandle(g_collector_process);
    g_collector_process = NULL;
  }
  if (g_collector_job) {
    CloseHandle(g_collector_job);
    g_collector_job = NULL;
  }
  g_running = 0;
  dc_async_stderr_cleanup();
}

int edr_deep_collector_is_running(void) {
  return g_running ? 1 : 0;
}

int edr_deep_collector_run_blocking(const EdrCollectorRunSpec *spec, char *out_detail,
                                    size_t detail_cap) {
  if (out_detail && detail_cap) out_detail[0] = '\0';
  if (!spec || !spec->scope || !spec->scope[0]) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if (!dc_local_arguments(spec->scope, spec->output_dir, spec->extra_args,
                          &local_args, out_detail, detail_cap)) return EDR_DC_ERR_DISABLED;
  char binpath[1024];
  int vr = dc_resolve_verify(spec->collector_bin,
                             "C:\\Program Files\\FDSecurity\\collector\\forensic_collector.exe",
                             spec->fixed_local_binary, binpath, sizeof(binpath),
                             out_detail, detail_cap);
  if (vr != EDR_DC_OK) return vr;
  if (spec->needs_velociraptor) {
    char vd[256]; vd[0] = '\0';
    if (dc_prepare_velociraptor(vd, sizeof(vd)) != EDR_DC_OK) {
      fprintf(stderr, "[forensic] velociraptor ensure: %s\n", vd[0] ? vd : "unavailable");
    }
  }
  const char *bin = binpath;
  uint32_t to = spec->timeout_s ? spec->timeout_s : 300u;
  EdrWindowsSpawnLock spawn_lock = { 0 };

  /* NOTE: 通信硬约束 — 不拼 --upload-url;collector 只写本地 output-dir。 */
  char cmdline[2048];
  int cmdline_len = snprintf(cmdline, sizeof(cmdline),
           "\"%s\" --scope=\"%s\" --output-dir=\"%s\" --timeout=%u %s", bin, spec->scope,
           spec->output_dir ? spec->output_dir : ".", to, spec->extra_args ? spec->extra_args : "");
  if (cmdline_len < 0 || (size_t)cmdline_len >= sizeof(cmdline)) {
    if (out_detail && detail_cap) snprintf(out_detail, detail_cap, "collector command line exceeds limit");
    return EDR_DC_ERR_SPAWN;
  }

  HANDLE job = CreateJobObject(NULL, NULL);
  if (!job) {
    if (out_detail) {
      snprintf(out_detail, detail_cap, "collector CPU quota job creation failed: %lu",
               (unsigned long)GetLastError());
    }
    return EDR_DC_ERR_SPAWN;
  }
  if (job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    BOOL limits_ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                             &jeli, sizeof(jeli));
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu = {0};
    cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    uint32_t cpu_percent = spec->cpu_limit_percent ? spec->cpu_limit_percent : 10u;
    if (cpu_percent > 100u) cpu_percent = 100u;
    cpu.CpuRate = cpu_percent * 100u;
    BOOL cpu_ok = SetInformationJobObject(job, JobObjectCpuRateControlInformation,
                                         &cpu, sizeof(cpu));
    if (!limits_ok || (spec->cpu_limit_percent && !cpu_ok)) {
      DWORD error = GetLastError();
      CloseHandle(job);
      if (out_detail) {
        snprintf(out_detail, detail_cap,
                 "collector CPU quota setup failed percent=%u win32=%lu",
                 cpu_percent, (unsigned long)error);
      }
      return EDR_DC_ERR_SPAWN;
    }
  }

  STARTUPINFO si = {sizeof(si)};
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  /* 把 adapter stdout/stderr 重定向到临时文件,便于退出非 0 时回捞真实报错(velo 字段/VQL 错)。
   * 用 CREATE_NO_WINDOW(而非 CREATE_NEW_CONSOLE),使 STARTF_USESTDHANDLES 生效。 */
  char errpath[1100];
  snprintf(errpath, sizeof(errpath), "%s\\fc_stderr_%lu.log",
           spec->output_dir ? spec->output_dir : ".", (unsigned long)GetCurrentProcessId());
  SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
  if (!edr_windows_spawn_lock_acquire(&spawn_lock)) {
    if (job) CloseHandle(job);
    if (out_detail) snprintf(out_detail, detail_cap, "child launch lock unavailable");
    return EDR_DC_ERR_SPAWN;
  }
  HANDLE herr = CreateFileA(errpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  BOOL inherit = FALSE;
  DWORD flags = CREATE_NEW_CONSOLE | CREATE_SUSPENDED;
  if (herr != INVALID_HANDLE_VALUE) {
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdOutput = herr;
    si.hStdError = herr;
    si.hStdInput = NULL;
    inherit = TRUE;
    flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
  }
  PROCESS_INFORMATION pi = {0};
  BOOL cr = CreateProcess(bin, cmdline, NULL, NULL, inherit, flags, NULL, NULL, &si, &pi);
  if (cr && inherit && !SetHandleInformation(herr, HANDLE_FLAG_INHERIT, 0)) {
    TerminateProcess(pi.hProcess, ERROR_CANCELLED);
    cr = FALSE;
  }
  edr_windows_spawn_lock_release(&spawn_lock);
  if (!cr) {
    if (out_detail) {
      snprintf(out_detail, detail_cap, "CreateProcess failed: %lu", (unsigned long)GetLastError());
    }
    if (herr != INVALID_HANDLE_VALUE) { CloseHandle(herr); (void)remove(errpath); }
    if (job) CloseHandle(job);
    return EDR_DC_ERR_SPAWN;
  }
  if (job && !AssignProcessToJobObject(job, pi.hProcess)) {
    DWORD error = GetLastError();
    TerminateProcess(pi.hProcess, 1u);
    (void)WaitForSingleObject(pi.hProcess, 5000u);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    if (herr != INVALID_HANDLE_VALUE) { CloseHandle(herr); (void)remove(errpath); }
    CloseHandle(job);
    if (out_detail) {
      snprintf(out_detail, detail_cap,
               "collector CPU quota assignment failed percent=%u win32=%lu",
               spec->cpu_limit_percent, (unsigned long)error);
    }
    return EDR_DC_ERR_SPAWN;
  }
  SetPriorityClass(pi.hProcess, IDLE_PRIORITY_CLASS);
  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);

  DWORD wr = WAIT_TIMEOUT;
  uint64_t waited_ms = 0u;
  while (waited_ms < (uint64_t)to * 1000u) {
    wr = WaitForSingleObject(pi.hProcess, 100u);
    if (wr != WAIT_TIMEOUT) break;
    waited_ms += 100u;
    if (spec->cancel_requested && spec->cancel_requested(spec->cancel_user)) {
      if (job) TerminateJobObject(job, 130u);
      else TerminateProcess(pi.hProcess, 130u);
      (void)WaitForSingleObject(pi.hProcess, 5000u);
      if (out_detail) snprintf(out_detail, detail_cap, "collector cancelled by operator");
      CloseHandle(pi.hProcess);
      if (herr != INVALID_HANDLE_VALUE) { CloseHandle(herr); (void)remove(errpath); }
      if (job) CloseHandle(job);
      return EDR_DC_ERR_CANCELLED;
    }
  }
  if (wr == WAIT_TIMEOUT) {
    if (job) {
      TerminateJobObject(job, 1);
    } else {
      TerminateProcess(pi.hProcess, 1);
    }
    if (out_detail) snprintf(out_detail, detail_cap, "collector timeout after %us", to);
    CloseHandle(pi.hProcess);
    if (herr != INVALID_HANDLE_VALUE) { CloseHandle(herr); (void)remove(errpath); }
    if (job) CloseHandle(job);
    return EDR_DC_ERR_TIMEOUT;
  }
  DWORD ec = 0;
  GetExitCodeProcess(pi.hProcess, &ec);
  CloseHandle(pi.hProcess);
  if (job) CloseHandle(job);
  if (herr != INVALID_HANDLE_VALUE) CloseHandle(herr);
  if (out_detail) {
    snprintf(out_detail, detail_cap, "collector exit=%lu", (unsigned long)ec);
    if (ec != 0 && herr != INVALID_HANDLE_VALUE) {
      dc_append_stderr_tail(errpath, out_detail, detail_cap);
    }
  }
  if (herr != INVALID_HANDLE_VALUE) (void)remove(errpath);
  return (int)ec; /* 0=成功;>0=collector 非0退出码 */
}

/* 异步 spawn(Windows):同 run_blocking 的解析/Job/CreateProcess,但不等待——登记到单例后立即返回。 */
int edr_deep_collector_spawn(const EdrCollectorRunSpec *spec, char *out_detail, size_t detail_cap) {
  if (out_detail && detail_cap) out_detail[0] = '\0';
  if (!spec || !spec->scope || !spec->scope[0]) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if (!dc_local_arguments(spec->scope, spec->output_dir, spec->extra_args,
                          &local_args, out_detail, detail_cap)) return EDR_DC_ERR_DISABLED;

  /* 单槽:已有采集在跑则忙。 */
  if (g_collector_process) {
    DWORD ec = 0;
    if (GetExitCodeProcess(g_collector_process, &ec) && ec == STILL_ACTIVE) {
      if (out_detail) snprintf(out_detail, detail_cap, "collector busy");
      return EDR_DC_ERR_SPAWN;
    }
    CloseHandle(g_collector_process);
    g_collector_process = NULL;
  }
  if (g_collector_job) { CloseHandle(g_collector_job); g_collector_job = NULL; }
  g_running = 0;
  g_detail[0] = '\0';
  dc_async_stderr_cleanup();

  char binpath[1024];
  int vr = dc_resolve_verify(spec->collector_bin,
                             "C:\\Program Files\\FDSecurity\\collector\\forensic_collector.exe",
                             spec->fixed_local_binary, binpath, sizeof(binpath),
                             out_detail, detail_cap);
  if (vr != EDR_DC_OK) return vr;
  if (spec->needs_velociraptor) {
    char vd[256]; vd[0] = '\0';
    if (dc_prepare_velociraptor(vd, sizeof(vd)) != EDR_DC_OK) {
      fprintf(stderr, "[forensic] velociraptor ensure: %s\n", vd[0] ? vd : "unavailable");
    }
  }
  uint32_t to = spec->timeout_s ? spec->timeout_s : 300u;
  EdrWindowsSpawnLock spawn_lock = {0};

  char cmdline[2048];
  int cmdline_len = snprintf(
      cmdline, sizeof(cmdline),
      "\"%s\" --scope=\"%s\" --output-dir=\"%s\" --timeout=%u %s", binpath, spec->scope,
      spec->output_dir ? spec->output_dir : ".", to, spec->extra_args ? spec->extra_args : "");
  if (cmdline_len < 0 || (size_t)cmdline_len >= sizeof(cmdline)) {
    if (out_detail) snprintf(out_detail, detail_cap, "collector command line exceeds limit");
    return EDR_DC_ERR_SPAWN;
  }

  HANDLE job = CreateJobObject(NULL, NULL);
  if (!job) {
    if (out_detail) {
      snprintf(out_detail, detail_cap, "collector CPU quota job creation failed: %lu",
               (unsigned long)GetLastError());
    }
    return EDR_DC_ERR_SPAWN;
  }
  if (job) {
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli = {0};
    jeli.BasicLimitInformation.LimitFlags =
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    BOOL limits_ok = SetInformationJobObject(job, JobObjectExtendedLimitInformation,
                                             &jeli, sizeof(jeli));
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION cpu = {0};
    cpu.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
    uint32_t cpu_percent = spec->cpu_limit_percent ? spec->cpu_limit_percent : 10u;
    if (cpu_percent > 100u) cpu_percent = 100u;
    cpu.CpuRate = cpu_percent * 100u;
    BOOL cpu_ok = SetInformationJobObject(job, JobObjectCpuRateControlInformation,
                                         &cpu, sizeof(cpu));
    if (!limits_ok || (spec->cpu_limit_percent && !cpu_ok)) {
      DWORD error = GetLastError();
      CloseHandle(job);
      if (out_detail) {
        snprintf(out_detail, detail_cap,
                 "collector CPU quota setup failed percent=%u win32=%lu",
                 cpu_percent, (unsigned long)error);
      }
      return EDR_DC_ERR_SPAWN;
    }
  }
  STARTUPINFO si = {sizeof(si)};
  si.dwFlags = STARTF_USESHOWWINDOW;
  si.wShowWindow = SW_HIDE;
  char errpath[1100];
  int errpath_len = snprintf(errpath, sizeof(errpath), "%s\\fc_async_stderr_%lu.log",
                             spec->output_dir ? spec->output_dir : ".",
                             (unsigned long)GetCurrentProcessId());
  if (errpath_len < 0 || (size_t)errpath_len >= sizeof(errpath)) {
    if (job) CloseHandle(job);
    if (out_detail) snprintf(out_detail, detail_cap, "collector stderr path exceeds limit");
    return EDR_DC_ERR_SPAWN;
  }
  SECURITY_ATTRIBUTES sa = {sizeof(sa), NULL, TRUE};
  if (!edr_windows_spawn_lock_acquire(&spawn_lock)) {
    if (job) CloseHandle(job);
    if (out_detail) snprintf(out_detail, detail_cap, "child launch lock unavailable");
    return EDR_DC_ERR_SPAWN;
  }
  HANDLE herr = CreateFileA(errpath, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  BOOL inherit = FALSE;
  DWORD flags = CREATE_NEW_CONSOLE | CREATE_SUSPENDED;
  if (herr != INVALID_HANDLE_VALUE) {
    si.dwFlags |= STARTF_USESTDHANDLES;
    si.hStdOutput = herr;
    si.hStdError = herr;
    si.hStdInput = NULL;
    inherit = TRUE;
    flags = CREATE_NO_WINDOW | CREATE_SUSPENDED;
  }
  PROCESS_INFORMATION pi = {0};
  BOOL cr = CreateProcess(binpath, cmdline, NULL, NULL, inherit, flags, NULL, NULL, &si, &pi);
  DWORD create_error = cr ? ERROR_SUCCESS : GetLastError();
  if (cr && inherit && !SetHandleInformation(herr, HANDLE_FLAG_INHERIT, 0)) {
    create_error = GetLastError();
    TerminateProcess(pi.hProcess, ERROR_CANCELLED);
    (void)WaitForSingleObject(pi.hProcess, 5000u);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    cr = FALSE;
  }
  edr_windows_spawn_lock_release(&spawn_lock);
  if (!cr) {
    if (out_detail) snprintf(out_detail, detail_cap, "CreateProcess failed: %lu",
                             (unsigned long)create_error);
    if (herr != INVALID_HANDLE_VALUE) CloseHandle(herr);
    (void)remove(errpath);
    if (job) CloseHandle(job);
    return EDR_DC_ERR_SPAWN;
  }
  if (herr != INVALID_HANDLE_VALUE) CloseHandle(herr);
  if (job && !AssignProcessToJobObject(job, pi.hProcess)) {
    DWORD error = GetLastError();
    TerminateProcess(pi.hProcess, 1u);
    (void)WaitForSingleObject(pi.hProcess, 5000u);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    (void)remove(errpath);
    CloseHandle(job);
    if (out_detail) {
      snprintf(out_detail, detail_cap,
               "collector CPU quota assignment failed percent=%u win32=%lu",
               spec->cpu_limit_percent, (unsigned long)error);
    }
    return EDR_DC_ERR_SPAWN;
  }
  SetPriorityClass(pi.hProcess, IDLE_PRIORITY_CLASS);
  ResumeThread(pi.hThread);
  CloseHandle(pi.hThread);
  g_collector_process = pi.hProcess;
  g_collector_job = job;
  g_collector_deadline_ms = dc_monotonic_ms() + (uint64_t)to * 1000u;
  if (herr != INVALID_HANDLE_VALUE) {
    snprintf(g_collector_stderr_path, sizeof(g_collector_stderr_path), "%s", errpath);
  }
  g_running = 1;
  return EDR_DC_OK;
}

#else /* POSIX */

#include <fcntl.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <stdlib.h>
#include <unistd.h>

static pid_t g_collector_pid = 0;
static int g_running = 0;
static char g_detail[512];

static const char *find_collector_bin(void) {
  const char *configured = getenv("EDR_FORENSIC_COLLECTOR_BIN");
  if (configured && configured[0]) return configured;
  if (access("./forensic_collector", X_OK) == 0) return "./forensic_collector";
  return dc_posix_default_collector_path();
}

int edr_deep_collector_launch(const EdrDeepCollectorParams *params) {
  if (!params) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if ((params->upload_url && params->upload_url[0]) ||
      !dc_local_arguments(params->scope ? params->scope : "standard",
                          params->output_dir ? params->output_dir : ".",
                          NULL, &local_args, NULL, 0u)) return EDR_DC_ERR_DISABLED;

  if (g_collector_pid && g_running) {
    int st = 0;
    pid_t w = waitpid(g_collector_pid, &st, WNOHANG);
    if (w == 0) return EDR_DC_ERR_SPAWN;
    g_collector_pid = 0;
  }
  g_running = 0;
  g_detail[0] = '\0';

  const char *bin = find_collector_bin();

  pid_t pid = fork();
  if (pid < 0) {
    snprintf(g_detail, sizeof(g_detail), "fork failed");
    return EDR_DC_ERR_SPAWN;
  }

  if (pid == 0) {
    char scope_str[80];
    snprintf(scope_str, sizeof(scope_str), "%s", params->scope ? params->scope : "standard");

    char timeout_str[32];
    snprintf(timeout_str, sizeof(timeout_str), "%u",
             params->timeout_s > 0 ? (unsigned)params->timeout_s : 300u);

    const char *output_dir = params->output_dir ? params->output_dir : "/tmp/edr_forensic";

    execl(bin, bin,
          "--scope", scope_str,
          "--timeout", timeout_str,
          "--output-dir", output_dir,
          (char *)NULL);

    _exit(127);
  }

  (void)setpgid(pid, pid);
  g_collector_pid = pid;
  g_collector_deadline_ms = dc_monotonic_ms() + (uint64_t)(params->timeout_s ? params->timeout_s : 300u) * 1000u;
  g_running = 1;
  snprintf(g_detail, sizeof(g_detail), "collector pid=%d started", (int)pid);
  return EDR_DC_OK;
}

int edr_deep_collector_poll(int *out_exit_code, char *out_detail,
                            size_t detail_cap) {
  if (!g_collector_pid || !g_running) return 0;
  if (g_collector_deadline_ms && dc_monotonic_ms() >= g_collector_deadline_ms) {
    edr_deep_collector_kill();
    if (out_exit_code) *out_exit_code = EDR_DC_ERR_TIMEOUT;
    if (out_detail) snprintf(out_detail, detail_cap, "collector wall-time limit exceeded; process tree terminated");
    return EDR_DC_ERR_TIMEOUT;
  }

  int st = 0;
  pid_t w = waitpid(g_collector_pid, &st, WNOHANG);
  if (w == 0) return 1;
  if (w < 0) {
    if (out_exit_code) *out_exit_code = -1;
    if (out_detail) snprintf(out_detail, detail_cap, "waitpid error");
    g_collector_pid = 0;
    g_running = 0;
    return EDR_DC_ERR_CRASH;
  }

  int ec = 0;
  if (WIFEXITED(st)) ec = WEXITSTATUS(st);
  else if (WIFSIGNALED(st)) ec = 128 + WTERMSIG(st);

  if (out_exit_code) *out_exit_code = ec;
  if (out_detail) snprintf(out_detail, detail_cap, "%s",
                            ec == 0 ? "completed" : "exited with error");

  g_collector_pid = 0;
  g_running = 0;
  return 0;
}

static void dc_child_prepare_limits(void) {
  (void)setpgid(0, 0);
#ifdef PRIO_PROCESS
  (void)setpriority(PRIO_PROCESS, 0, 10);
#endif
}

static void dc_kill_process_group(pid_t pid) {
  if (pid <= 0) return;
  if (kill(-pid, SIGKILL) != 0) {
    (void)kill(pid, SIGKILL);
  }
}

void edr_deep_collector_kill(void) {
  if (g_collector_pid && g_running) {
    dc_kill_process_group(g_collector_pid);
    waitpid(g_collector_pid, NULL, 0);
  }
  g_collector_pid = 0;
  g_running = 0;
}

int edr_deep_collector_is_running(void) {
  return g_running ? 1 : 0;
}

int edr_deep_collector_run_blocking(const EdrCollectorRunSpec *spec, char *out_detail,
                                    size_t detail_cap) {
  if (out_detail && detail_cap) out_detail[0] = '\0';
  if (!spec || !spec->scope || !spec->scope[0]) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if (!dc_local_arguments(spec->scope, spec->output_dir, spec->extra_args,
                          &local_args, out_detail, detail_cap)) return EDR_DC_ERR_DISABLED;
  char binpath[1024];
  int vr = dc_resolve_verify(spec->collector_bin, find_collector_bin(),
                             spec->fixed_local_binary, binpath, sizeof(binpath),
                             out_detail, detail_cap);
  if (vr != EDR_DC_OK) return vr;
  if (spec->needs_velociraptor) {
    char vd[256]; vd[0] = '\0';
    if (dc_prepare_velociraptor(vd, sizeof(vd)) != EDR_DC_OK) {
      fprintf(stderr, "[forensic] velociraptor ensure: %s\n", vd[0] ? vd : "unavailable");
    }
  }
  const char *bin = binpath;
  uint32_t to = spec->timeout_s ? spec->timeout_s : 300u;

  /* adapter stdout/stderr → 临时文件,退出非 0 时回捞真实报错(velo 字段/VQL 错)。 */
  char errpath[1100];
  snprintf(errpath, sizeof(errpath), "%s/fc_stderr_%d.log",
           spec->output_dir ? spec->output_dir : ".", (int)getpid());

  pid_t pid = fork();
  if (pid < 0) {
    if (out_detail) snprintf(out_detail, detail_cap, "fork failed");
    return EDR_DC_ERR_SPAWN;
  }
  if (pid == 0) {
    dc_child_prepare_limits();
    /* Only validated local tokens reach execv; quoted paths remain intact. */
    int efd = open(errpath, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (efd >= 0) {
      dup2(efd, 1);
      dup2(efd, 2);
      if (efd > 2) close(efd);
    }
    char scope_buf[80], out_buf[1100], to_buf[40];
    snprintf(scope_buf, sizeof(scope_buf), "--scope=%s", spec->scope);
    snprintf(out_buf, sizeof(out_buf), "--output-dir=%s", spec->output_dir ? spec->output_dir : ".");
    snprintf(to_buf, sizeof(to_buf), "--timeout=%u", to);
    char *argv[32];
    int ai = 0;
    argv[ai++] = (char *)bin;
    argv[ai++] = scope_buf;
    argv[ai++] = out_buf;
    argv[ai++] = to_buf;
    for (size_t i = 0; i < local_args.count; ++i) argv[ai++] = local_args.tokens[i];
    argv[ai] = NULL;
    execv(bin, argv);
    _exit(127);
  }

  (void)setpgid(pid, pid);

  /* parent:带超时等待 */
  uint32_t waited_ms = 0;
  const uint32_t step_ms = 100;
  for (;;) {
    int st = 0;
    pid_t w = waitpid(pid, &st, WNOHANG);
    if (w == pid) {
      int ec = WIFEXITED(st) ? WEXITSTATUS(st) : (WIFSIGNALED(st) ? 128 + WTERMSIG(st) : -1);
      if (out_detail) {
        snprintf(out_detail, detail_cap, "collector exit=%d", ec);
        if (ec != 0) dc_append_stderr_tail(errpath, out_detail, detail_cap);
      }
      (void)remove(errpath);
      return ec; /* 0=成功;>0=collector 失败/被信号 */
    }
    if (w < 0) {
      if (out_detail) snprintf(out_detail, detail_cap, "waitpid error");
      (void)remove(errpath);
      return EDR_DC_ERR_CRASH;
    }
    if (waited_ms >= to * 1000u) {
      dc_kill_process_group(pid);
      waitpid(pid, NULL, 0);
      if (out_detail) snprintf(out_detail, detail_cap, "collector timeout after %us", to);
      (void)remove(errpath);
      return EDR_DC_ERR_TIMEOUT;
    }
    if (spec->cancel_requested && spec->cancel_requested(spec->cancel_user)) {
      dc_kill_process_group(pid);
      waitpid(pid, NULL, 0);
      if (out_detail) snprintf(out_detail, detail_cap, "collector cancelled by operator");
      (void)remove(errpath);
      return EDR_DC_ERR_CANCELLED;
    }
    usleep(step_ms * 1000u);
    waited_ms += step_ms;
  }
}

/* 异步 spawn(POSIX):同 run_blocking 的解析/fork/execv,但不等待——登记到单例后立即返回。 */
int edr_deep_collector_spawn(const EdrCollectorRunSpec *spec, char *out_detail, size_t detail_cap) {
  if (out_detail && detail_cap) out_detail[0] = '\0';
  if (!spec || !spec->scope || !spec->scope[0]) return EDR_DC_ERR_DISABLED;
  DcLocalArgs local_args;
  if (!dc_local_arguments(spec->scope, spec->output_dir, spec->extra_args,
                          &local_args, out_detail, detail_cap)) return EDR_DC_ERR_DISABLED;

  /* 单槽:已有采集在跑则忙。 */
  if (g_collector_pid && g_running) {
    int st = 0;
    pid_t w = waitpid(g_collector_pid, &st, WNOHANG);
    if (w == 0) {
      if (out_detail) snprintf(out_detail, detail_cap, "collector busy");
      return EDR_DC_ERR_SPAWN;
    }
    g_collector_pid = 0;
  }
  g_running = 0;
  g_detail[0] = '\0';

  char binpath[1024];
  int vr = dc_resolve_verify(spec->collector_bin, find_collector_bin(),
                             spec->fixed_local_binary, binpath, sizeof(binpath),
                             out_detail, detail_cap);
  if (vr != EDR_DC_OK) return vr;
  if (spec->needs_velociraptor) {
    char vd[256]; vd[0] = '\0';
    if (dc_prepare_velociraptor(vd, sizeof(vd)) != EDR_DC_OK) {
      fprintf(stderr, "[forensic] velociraptor ensure: %s\n", vd[0] ? vd : "unavailable");
    }
  }
  uint32_t to = spec->timeout_s ? spec->timeout_s : 300u;

  pid_t pid = fork();
  if (pid < 0) {
    if (out_detail) snprintf(out_detail, detail_cap, "fork failed");
    return EDR_DC_ERR_SPAWN;
  }
  if (pid == 0) {
    dc_child_prepare_limits();
    char scope_buf[80], out_buf[1100], to_buf[40];
    snprintf(scope_buf, sizeof(scope_buf), "--scope=%s", spec->scope);
    snprintf(out_buf, sizeof(out_buf), "--output-dir=%s", spec->output_dir ? spec->output_dir : ".");
    snprintf(to_buf, sizeof(to_buf), "--timeout=%u", to);
    char *argv[32];
    int ai = 0;
    argv[ai++] = (char *)binpath;
    argv[ai++] = scope_buf;
    argv[ai++] = out_buf;
    argv[ai++] = to_buf;
    for (size_t i = 0; i < local_args.count; ++i) argv[ai++] = local_args.tokens[i];
    argv[ai] = NULL;
    execv(binpath, argv);
    _exit(127);
  }
  (void)setpgid(pid, pid);
  g_collector_pid = pid;
  g_collector_deadline_ms = dc_monotonic_ms() + (uint64_t)to * 1000u;
  g_running = 1;
  snprintf(g_detail, sizeof(g_detail), "collector pid=%d started(async)", (int)pid);
  return EDR_DC_OK;
}

#endif
