#include "edr/validation_trace.h"
#include "edr/report_events_ack.h"
#include "edr/health_upload.h"
#include "edr/time_util.h"
#include "edr/ingest_http.h"
#include "edr/command_util.h"
#include "edr/egress_request_policy.h"
#include "edr/egress_batch_policy.h"
#include "http_budget.h"

#include "edr/command.h"
#include "edr/config.h"
#include "edr/command_executor.h"
#include "edr/command_result_json.h"

#include "cJSON.h"
#include "edr/command_state.h"
#include "edr/command_util.h"
#include "edr/agent_update_command.h"
#include "edr/command_util.h"
#include "edr/event_batch.h"
#include "edr/http_retry.h"
#include "edr/http_backoff.h"
#include "edr/proxy_discovery.h"
#include "edr/spki_pinning.h"
#include "edr/tuf_verify.h"
#include "edr/detection_decision.h"
#include "edr/preprocess.h"
#include "edr/p0_rule_ir.h"
#include "edr/sha256.h"
#include "edr/transport_v2.h"

#include <ctype.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int json_get_bool(const char *obj, const char *key, int *out);
static void control_ack_mark_pending_snapshot_stale(void);

#ifdef _WIN32
#include <io.h>
#include <process.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winreg.h>
#include <wincrypt.h>
#ifdef X509_NAME
#undef X509_NAME
#endif
#ifdef X509_CERT_PAIR
#undef X509_CERT_PAIR
#endif
#ifdef X509_EXTENSIONS
#undef X509_EXTENSIONS
#endif
#ifdef OCSP_REQUEST
#undef OCSP_REQUEST
#endif
#ifdef OCSP_RESPONSE
#undef OCSP_RESPONSE
#endif
#ifdef EDR_HAVE_CURL_HTTP2
#ifndef SECURITY_WIN32
#define SECURITY_WIN32
#endif
#include <sspi.h>
#endif
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#endif

#ifdef EDR_HAVE_OPENSSL_HTTP
#include <openssl/ssl.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#endif

#ifdef EDR_HAVE_CURL_HTTP2
#include <curl/curl.h>
#if defined(LIBCURL_VERSION_NUM) && LIBCURL_VERSION_NUM >= 0x071900
#define EDR_CURL_HAS_SSL_OPTIONS 1
#endif
#endif

#ifdef EDR_HAVE_ZSTD
#include <zstd.h>
#endif

#include "socket_connect.h"

#ifndef EDR_AGENT_VERSION_STRING
#define EDR_AGENT_VERSION_STRING "unknown"
#endif

static char s_rest[512];
static char s_tenant[128];
static char s_user[128];
static char s_bearer[512];
static char s_endpoint[128];
static char s_agent_ver[64];
static char s_policy_version[128];
static char s_ca_file[1024];
static char s_client_cert_file[1024];
static char s_client_key_file[1024];
static char s_client_key_provider[32];
static char s_client_cert_store[256];
static char s_client_cert_thumbprint[128];
static char s_mtls_status[96];
static char s_relay_url[512];
static char s_proxy_mode[32];
static char s_proxy_url_cfg[512];
static char s_discovered_proxy_url[512];
static int s_discovered_proxy_auth_scheme = 0;
static char s_spki_curl_pins[256];
static EdrTufRollbackGuard s_tuf_rollback_guard = { 1ULL, "", 0ULL, "", 0ULL, false, 0u };
static uint64_t s_last_cert_renew_attempt_sec = 0ULL;
void edr_ingest_http_record_retry_after(const char *header_val);
void edr_ingest_http_control_probe_begin(void);
void edr_ingest_http_control_probe_on_frame(void);
void edr_ingest_http_backoff_on_success(void);
static char s_proxy_url_active[512];
static char s_proxy_status[96];
static char s_connection_mode[32];
static char s_control_dict_ver[64];
static char s_control_schema_ver[64];
static char s_control_profile_id[64];
static char s_control_qos_dscp[32];
static char s_control_threshold[32];
static char s_data_plane_encoding[32] = "protobuf";
static char s_data_plane_compression[32] = "identity";
/* Accessed only while the HTTP connection lock is held. */
static int s_http_request_timeout_override_ms;
static EdrRequestSigningConfig s_request_signing;
static int s_request_signing_configured;
static unsigned s_control_sampling_pct;
static unsigned s_effective_sampling_pct;
static int s_control_backpressure_enabled;
static int s_http2_enabled_cfg = 0;
static int s_http2_required_cfg;
static int s_control_http2_enabled_cfg;
static int s_control_http2_required_cfg;
static int s_control_http1_fallback_cfg = 1;
static int s_control_stream_enabled_cfg = 1;
static int s_long_poll_fallback_cfg = 1;
static int s_report_events_v2_enabled_cfg = 1;
static unsigned long s_report_events_v2_ok;
static unsigned long s_report_events_v2_fail;
static unsigned long s_report_events_post_ok;
static uint64_t s_report_events_post_ok_body_bytes;
static uint64_t s_report_events_post_attempt_body_bytes;
static unsigned long s_egress_denied_count;
static char s_egress_last_reason[128];

static int ascii_eq_ci(const char *a, const char *b);
#ifdef EDR_HAVE_CURL_HTTP2
static int ascii_contains_ci(const char *s, const char *needle);
#endif

static unsigned long s_zstd_compress_ok;
static unsigned long s_zstd_compress_fail;
static uint64_t s_zstd_raw_bytes;
static uint64_t s_zstd_wire_bytes;
static uint64_t s_zstd_dict_bytes;
static volatile int s_zstd_dict_loaded;
static char s_zstd_dict_path[512];
#ifdef EDR_HAVE_ZSTD
static uint8_t *s_zstd_dict;
static size_t s_zstd_dict_len;
static int s_zstd_dict_load_attempted;
#endif
static char s_control_stream_status[32] = "idle";
static char s_upload_status[32] = "idle";
static unsigned long s_http_ok;
static unsigned long s_http_fail;
static unsigned long s_http_request_ok;
static unsigned long s_http_request_fail;
static unsigned long s_ws_message_ok;
static unsigned long s_ws_message_fail;
static unsigned long s_ws_pong;
static unsigned long s_command_result_ok;
static unsigned long s_command_result_fail;
static int64_t s_command_result_last_success_ms;
static int64_t s_command_result_last_failure_ms;
static unsigned long s_upload_ok;
static unsigned long s_upload_fail;
static unsigned long s_long_poll_ok;
static unsigned long s_long_poll_fail;
static volatile int64_t s_long_poll_last_success_ms;
static volatile int64_t s_long_poll_last_failure_ms;
static int64_t s_long_poll_last_success_mono_ms;
static unsigned long s_control_stream_ok;
static unsigned long s_control_stream_fail;
static unsigned long s_control_stream_heartbeat;
static unsigned long s_control_stream_lease_expired;
static volatile int64_t s_control_stream_last_activity_ms;
static int64_t s_control_stream_last_activity_mono_ms;
static unsigned long s_control_ack_ok;
static unsigned long s_control_ack_fail;
static unsigned long s_control_ack_retry_attempt;
static unsigned long s_control_ack_retry_ok;
static unsigned long s_control_ack_retry_fail;
static unsigned long s_control_ack_outbox_persist_fail;
static unsigned long s_control_ack_pending;
static int s_control_ack_pending_complete;
static int64_t s_last_command_ack_ms;
static int64_t s_last_command_ack_failure_ms;
static int64_t s_next_control_ack_retry_ms;
static char s_last_command_ack_id[160];
static char s_last_command_ack_failure_id[160];
static unsigned long s_http2_request_ok;
static unsigned long s_http2_request_fail;
static unsigned long s_http2_negotiated_count;
static unsigned long s_http2_fallback_count;
static unsigned long s_http2_cert_error_count;
static unsigned long s_http2_multiplex_ok;
static unsigned long s_http2_multiplex_fail;
static volatile int s_http2_multiplex_active;
static volatile int s_http2_negotiated;
#ifdef EDR_HAVE_CURL_HTTP2
static int64_t s_http2_cert_problem_retry_after_mono_ms;
static int s_http2_cert_problem_warned;
static int s_schannel_pem_warned;
#ifdef _WIN32
static volatile LONG s_schannel_ssl_options_logged;
#else
static volatile int s_schannel_ssl_options_logged;
#endif
static int s_alpn_log_state;
#endif
static char s_negotiated_protocol[16];
static int s_transport_capability_logged;
static int64_t s_native_post_fail_log_until_mono_ms;
static unsigned long s_native_post_fail_log_suppressed;
static int64_t s_last_success_ms;
static int64_t s_last_failure_ms;
static char s_last_error[160];
static char s_last_command_result_error[160];
static int s_last_command_result_retryable = 1;
static char s_http2_last_error[160];
static int s_insecure_http;
static volatile int s_circuit_open;
static int64_t s_circuit_until_mono_ms;
static char s_circuit_reason[128];
static unsigned s_consecutive_failures;
static unsigned long s_budget_drop_count;
static EdrHttpBudget s_http_budget;
static volatile int s_poll_backoff_ms;
static volatile int s_ws_backoff_ms;
static volatile int s_poll_run;
#ifdef _WIN32
static volatile LONG s_transfer_shutdown;
#else
static volatile int s_transfer_shutdown;
#endif
static int s_poll_started;
static int s_poll_thread_created;
static volatile int s_stream_ready;
static volatile int s_stream_verified;
static int s_ws_started;
static volatile int s_poll_thread_exited = 1;
static volatile int s_ws_thread_exited = 1;
static volatile int s_control_hello_ok;
static int64_t s_control_hello_last_mono_ms;
#ifdef EDR_HAVE_CURL_HTTP2
static int64_t s_h2_stream_retry_after_mono_ms;
#endif
static int s_control_h2;
static int s_control_zstd;
static char s_route_bases[8][512];
static int s_route_count;
static int s_route_active;
static int s_route_failures;
static int s_route_failover_after = 2;
static int64_t s_route_failover_cooldown_ms = 30000;
static int64_t s_route_last_failover_mono_ms;
static int64_t s_route_profile_last_mono_ms;
static char s_route_profile_version[96];
static unsigned long s_route_failover_count;
#ifdef _WIN32
static HANDLE s_poll_thread;
static HANDLE s_ws_thread;
#else
static pthread_t s_poll_thread;
static pthread_t s_ws_thread;
#endif

static int edr_ingest_http_refresh_route_profile(int force);
static void http_conn_close_locked(void);
static void apply_effective_preprocess_sampling(void);
static int append_signature_headers(char *req, size_t cap, size_t used,
                                    const char *method, const char *path,
                                    const char *body, size_t body_len);
#ifdef EDR_HAVE_CURL_HTTP2
static int curl_h2_multiplex_enabled(void);
#endif

typedef struct EdrWsConn {
  EdrSocket fd;
#ifdef EDR_HAVE_OPENSSL_HTTP
  SSL_CTX *ctx;
  SSL *ssl;
#endif
} EdrWsConn;

typedef struct EdrHttpConn {
  int active;
  int https;
  int port;
  char host[256];
  EdrSocket fd;
#ifdef EDR_HAVE_OPENSSL_HTTP
  SSL_CTX *ctx;
  SSL *ssl;
#endif
  int64_t last_used_mono_ms;
} EdrHttpConn;

static EdrHttpConn s_http_conn = {.fd = EDR_SOCKET_INVALID};
#ifdef _WIN32
static CRITICAL_SECTION s_http_mu;
static int s_http_mu_init;
static CRITICAL_SECTION s_runtime_mu;
static volatile LONG s_runtime_mu_state;
#else
static pthread_mutex_t s_http_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t s_runtime_mu;
static pthread_once_t s_runtime_mu_once = PTHREAD_ONCE_INIT;

static void runtime_state_init(void) {
  pthread_mutexattr_t attr;
  (void)pthread_mutexattr_init(&attr);
  (void)pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
  (void)pthread_mutex_init(&s_runtime_mu, &attr);
  (void)pthread_mutexattr_destroy(&attr);
}
#endif

static void runtime_state_lock(void) {
#ifdef _WIN32
  LONG state = InterlockedCompareExchange(&s_runtime_mu_state, 1, 0);
  if (state == 0) {
    InitializeCriticalSection(&s_runtime_mu);
    InterlockedExchange(&s_runtime_mu_state, 2);
  } else {
    while (InterlockedCompareExchange(&s_runtime_mu_state, 0, 0) == 1) {
      Sleep(0);
    }
  }
  EnterCriticalSection(&s_runtime_mu);
#else
  (void)pthread_once(&s_runtime_mu_once, runtime_state_init);
  pthread_mutex_lock(&s_runtime_mu);
#endif
}

static void runtime_state_unlock(void) {
#ifdef _WIN32
  LeaveCriticalSection(&s_runtime_mu);
#else
  pthread_mutex_unlock(&s_runtime_mu);
#endif
}

static int copy_text_exact(char *dst, size_t cap, const char *value) {
  if (!dst || cap == 0u) {
    return 0;
  }
  const char *src = value ? value : "";
  size_t len = strlen(src);
  if (len >= cap) {
    dst[0] = '\0';
    return 0;
  }
  memcpy(dst, src, len + 1u);
  return 1;
}

static int runtime_string_set(char *dst, size_t cap, const char *value) {
  int copied;
  if (!dst || cap == 0u) {
    return 0;
  }
  runtime_state_lock();
  copied = copy_text_exact(dst, cap, value);
  runtime_state_unlock();
  return copied;
}

static int runtime_string_empty(const char *src) {
  int empty;
  runtime_state_lock();
  empty = !src || src[0] == '\0';
  runtime_state_unlock();
  return empty;
}

static int runtime_string_copy(char *dst, size_t cap, const char *src) {
  int copied;
  if (!dst || cap == 0u) {
    return 0;
  }
  runtime_state_lock();
  copied = copy_text_exact(dst, cap, src);
  runtime_state_unlock();
  return copied;
}

static void runtime_int_set(volatile int *dst, int value) {
  if (!dst) {
    return;
  }
  runtime_state_lock();
  *dst = value;
  runtime_state_unlock();
}

static int runtime_int_get(const volatile int *src) {
  int value;
  runtime_state_lock();
  value = src ? *src : 0;
  runtime_state_unlock();
  return value;
}

static void runtime_stream_state_set(int verified, int ready) {
  runtime_state_lock();
  s_stream_verified = verified ? 1 : 0;
  s_stream_ready = ready ? 1 : 0;
  runtime_state_unlock();
}

static int64_t unix_ms_now(void) {
  return (int64_t)time(NULL) * 1000LL;
}

static int64_t monotonic_ms_now(void) {
#ifdef _WIN32
  return (int64_t)GetTickCount64();
#else
  return (int64_t)(edr_monotonic_ns() / 1000000ULL);
#endif
}

/* Project local deadlines onto the wall clock only for the runtime report. */
static int64_t deadline_unix_ms(int64_t deadline_mono_ms, int64_t now_mono_ms,
                                int64_t now_unix_ms) {
  if (deadline_mono_ms <= 0 || now_mono_ms <= 0 || now_unix_ms <= 0) return 0;
  int64_t offset_ms = deadline_mono_ms - now_mono_ms;
  if (offset_ms > 0 && now_unix_ms > INT64_MAX - offset_ms) return INT64_MAX;
  int64_t projected_ms = now_unix_ms + offset_ms;
  return projected_ms > 0 ? projected_ms : 0;
}

static unsigned long env_ul_clamped(const char *name, unsigned long fallback,
                                    unsigned long min_v, unsigned long max_v) {
  const char *e = getenv(name);
  unsigned long v = fallback;
  if (e && e[0]) {
    char *endp = NULL;
    v = strtoul(e, &endp, 10);
    if (!endp || endp == e) {
      v = fallback;
    }
  }
  if (v < min_v) v = min_v;
  if (v > max_v) v = max_v;
  return v;
}

static int env_bool_default(const char *name, int fallback) {
  const char *e = getenv(name);
  if (!e || !e[0]) {
    return fallback ? 1 : 0;
  }
  if (strcmp(e, "1") == 0 || strcmp(e, "true") == 0 || strcmp(e, "TRUE") == 0 ||
      strcmp(e, "yes") == 0 || strcmp(e, "YES") == 0 || strcmp(e, "on") == 0 ||
      strcmp(e, "ON") == 0) {
    return 1;
  }
  if (strcmp(e, "0") == 0 || strcmp(e, "false") == 0 || strcmp(e, "FALSE") == 0 ||
      strcmp(e, "no") == 0 || strcmp(e, "NO") == 0 || strcmp(e, "off") == 0 ||
      strcmp(e, "OFF") == 0) {
    return 0;
  }
  return fallback ? 1 : 0;
}

#ifdef EDR_HAVE_CURL_HTTP2
static long http_socket_timeout_s(void) {
  unsigned long ms = env_ul_clamped("EDR_HTTP_SOCKET_TIMEOUT_MS", 10000ul, 1000ul, 120000ul);
  return (long)((ms + 999ul) / 1000ul);
}
#endif

static long command_poll_timeout_s(int wait_s) {
  unsigned long wait = wait_s > 0 ? (unsigned long)wait_s : 25ul;
  unsigned long min_s = wait + 5ul;
  unsigned long fallback_s = wait + 10ul;
  unsigned long v = env_ul_clamped("EDR_HTTP_COMMAND_POLL_TIMEOUT_S", fallback_s, 5ul, 120ul);
  if (v < min_s) {
    v = min_s;
  }
  if (v > 120ul) {
    v = 120ul;
  }
  return (long)v;
}

#ifdef EDR_HAVE_CURL_HTTP2
static int schannel_ssl_options_log_once(void) {
#ifdef _WIN32
  return InterlockedCompareExchange(&s_schannel_ssl_options_logged, 1, 0) == 0;
#elif defined(__GNUC__) || defined(__clang__)
  return __sync_bool_compare_and_swap(&s_schannel_ssl_options_logged, 0, 1) ? 1 : 0;
#else
  if (s_schannel_ssl_options_logged) {
    return 0;
  }
  s_schannel_ssl_options_logged = 1;
  return 1;
#endif
}
#endif

static int env_present(const char *name) {
  const char *e = getenv(name);
  return (e && e[0]) ? 1 : 0;
}

#ifdef EDR_HAVE_CURL_HTTP2
static int curl_runtime_supports_http2(void) {
  curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
#ifdef CURL_VERSION_HTTP2
  return info && (((long)info->features & (long)CURL_VERSION_HTTP2) != 0L);
#else
  (void)info;
  return 0;
#endif
}
#endif

static const char *env_str_default(const char *name, const char *fallback) {
  const char *e = getenv(name);
  return (e && e[0]) ? e : fallback;
}

static int http2_client_enabled(void) {
#ifdef EDR_HAVE_CURL_HTTP2
  runtime_state_lock();
  int enabled = (s_http2_enabled_cfg || s_http2_required_cfg) ? 1 : 0;
  runtime_state_unlock();
  if (env_present("EDR_DATA_PLANE_HTTP2")) {
    enabled = env_bool_default("EDR_DATA_PLANE_HTTP2", enabled);
  }
  if (env_present("EDR_HTTP2_CLIENT")) {
    enabled = env_bool_default("EDR_HTTP2_CLIENT", enabled);
  }
  if (env_bool_default("EDR_HTTP2_REQUIRE", 0)) {
    enabled = 1;
  }
  return enabled && curl_runtime_supports_http2();
#else
  return 0;
#endif
}

static int http2_required(void) {
  runtime_state_lock();
  int required = s_http2_required_cfg || env_bool_default("EDR_HTTP2_REQUIRE", 0);
  runtime_state_unlock();
  return required;
}

static int control_http2_client_enabled(void) {
#ifdef EDR_HAVE_CURL_HTTP2
  runtime_state_lock();
  int enabled = (s_control_http2_enabled_cfg || s_control_http2_required_cfg) ? 1 : 0;
  runtime_state_unlock();
  if (env_present("EDR_CONTROL_HTTP2_ENABLED")) {
    enabled = env_bool_default("EDR_CONTROL_HTTP2_ENABLED", enabled);
  }
  if (env_bool_default("EDR_CONTROL_HTTP2_REQUIRE", 0)) {
    enabled = 1;
  }
  return enabled && curl_runtime_supports_http2();
#else
  return 0;
#endif
}

static int control_http2_required(void) {
  runtime_state_lock();
  int required = s_control_http2_required_cfg || env_bool_default("EDR_CONTROL_HTTP2_REQUIRE", 0);
  runtime_state_unlock();
  return required;
}

static int control_http1_fallback_enabled(void) {
  runtime_state_lock();
  int enabled = s_control_http1_fallback_cfg;
  runtime_state_unlock();
  if (env_present("EDR_CONTROL_HTTP1_FALLBACK")) {
    enabled = env_bool_default("EDR_CONTROL_HTTP1_FALLBACK", enabled);
  }
  return control_http2_required() ? 0 : enabled;
}

static int url_uses_control_http2_policy(const char *url) {
  if (!url) {
    return 0;
  }
  return strstr(url, "/ingest/control/") != NULL ||
         strstr(url, "/ingest/poll-commands") != NULL ||
         strstr(url, "/ingest/report-command-result") != NULL ||
         strstr(url, "/" EDR_ALERT_WINDOW_RESULT_SUFFIX) != NULL ||
         strstr(url, "/" EDR_ALERT_FILE_METADATA_RESULT_SUFFIX) != NULL;
}

static int http2_enabled_for_url(const char *url) {
  return url_uses_control_http2_policy(url) ? control_http2_client_enabled() : http2_client_enabled();
}

static int http2_required_for_url(const char *url) {
  return url_uses_control_http2_policy(url) ? control_http2_required() : http2_required();
}

#ifdef EDR_HAVE_CURL_HTTP2
static int curl_ssl_backend_is_schannel(void) {
  curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
  const char *ssl = (info && info->ssl_version) ? info->ssl_version : "";
  return ascii_contains_ci(ssl, "schannel");
}
#endif

#ifdef EDR_HAVE_CURL_HTTP2
static int str_ends_with_ci(const char *s, const char *suffix) {
  size_t slen, tlen;
  if (!s || !suffix) {
    return 0;
  }
  slen = strlen(s);
  tlen = strlen(suffix);
  if (tlen > slen) {
    return 0;
  }
  return ascii_eq_ci(s + slen - tlen, suffix);
}
#endif

static void compact_thumbprint(char *dst, size_t cap, const char *src) {
  size_t n = 0u;
  if (!dst || cap == 0u) {
    return;
  }
  dst[0] = '\0';
  if (!src) {
    return;
  }
  for (; *src && n + 1u < cap; ++src) {
    if (isxdigit((unsigned char)*src)) {
      dst[n++] = (char)toupper((unsigned char)*src);
    }
  }
  dst[n] = '\0';
}

static void normalize_cert_store_path(char *s) {
  char out[256];
  size_t n = 0u;
  int last_slash = 0;
  const char *p;
  if (!s || !s[0]) {
    return;
  }
  for (p = s; *p && n + 1u < sizeof(out); ++p) {
    char c = *p == '/' ? '\\' : *p;
    if (c == '\\') {
      if (last_slash) {
        continue;
      }
      last_slash = 1;
    } else {
      last_slash = 0;
    }
    out[n++] = c;
  }
  while (n > 0u && out[n - 1u] == '\\') {
    n--;
  }
  out[n] = '\0';
  snprintf(s, 256, "%s", out);
}

#ifdef EDR_HAVE_CURL_HTTP2
static int build_schannel_cert_selector(char *dst, size_t cap) {
  char thumb[128];
  char store_buf[256];
  const char *store = s_client_cert_store[0] ? s_client_cert_store : "CurrentUser\\MY";
  compact_thumbprint(thumb, sizeof(thumb), s_client_cert_thumbprint);
  if (!dst || cap == 0u || !thumb[0]) {
    return 0;
  }
  snprintf(store_buf, sizeof(store_buf), "%s", store);
  normalize_cert_store_path(store_buf);
  store = store_buf;
  if (str_ends_with_ci(store, thumb)) {
    snprintf(dst, cap, "%s", store);
  } else {
    snprintf(dst, cap, "%s\\%s", store, thumb);
  }
  return dst[0] != '\0';
}
#endif

static int schannel_store_mtls_configured(void) {
  return s_client_cert_thumbprint[0] != '\0';
}

#ifdef EDR_HAVE_CURL_HTTP2
static int curl_schannel_store_mtls_needs_libcurl_http1(const char *url) {
  if (!url || strncmp(url, "https://", 8u) != 0) {
    return 0;
  }
  if (!curl_ssl_backend_is_schannel() || !schannel_store_mtls_configured()) {
    return 0;
  }
  return !env_bool_default("EDR_SCHANNEL_MTLS_OPENSSL_FALLBACK", 0);
}

static int curl_result_is_tls_cert_problem(CURLcode result) {
  return result == CURLE_SSL_CERTPROBLEM ||
         result == CURLE_PEER_FAILED_VERIFICATION ||
         result == CURLE_SSL_CACERT_BADFILE;
}

#ifdef EDR_CURL_HAS_SSL_OPTIONS
static long curl_schannel_ssl_options(void) {
  long opts = 0L;
  const char *mode;
  if (!curl_ssl_backend_is_schannel()) {
    return 0L;
  }
  mode = getenv("EDR_SCHANNEL_REVOCATION_MODE");
  if (mode && mode[0]) {
    if (ascii_eq_ci(mode, "strict")) {
      return 0L;
    }
#ifdef CURLSSLOPT_NO_REVOKE
    if (ascii_eq_ci(mode, "off") || ascii_eq_ci(mode, "none") ||
        ascii_eq_ci(mode, "disabled") || ascii_eq_ci(mode, "disable")) {
      opts |= (long)CURLSSLOPT_NO_REVOKE;
      return opts;
    }
#endif
  }
#ifdef CURLSSLOPT_REVOKE_BEST_EFFORT
  if (env_bool_default("EDR_SCHANNEL_REVOCATION_BEST_EFFORT",
                       (s_ca_file[0] || schannel_store_mtls_configured()) ? 1 : 0)) {
    opts |= (long)CURLSSLOPT_REVOKE_BEST_EFFORT;
  }
#elif defined(CURLSSLOPT_NO_REVOKE)
  if (env_bool_default("EDR_SCHANNEL_REVOCATION_BEST_EFFORT",
                       (s_ca_file[0] || schannel_store_mtls_configured()) ? 1 : 0)) {
    opts |= (long)CURLSSLOPT_NO_REVOKE;
  }
#endif
  return opts;
}
#endif
#endif

static void log_transport_capabilities_once(void) {
  if (s_transport_capability_logged) {
    return;
  }
  s_transport_capability_logged = 1;
#ifdef EDR_HAVE_CURL_HTTP2
  {
    curl_version_info_data *info = curl_version_info(CURLVERSION_NOW);
    long features = info ? (long)info->features : 0L;
    int feature_http2 = 0;
#ifdef CURL_VERSION_HTTP2
    feature_http2 = (features & CURL_VERSION_HTTP2) ? 1 : 0;
#endif
    fprintf(stderr,
            "[transport] EDR_HAVE_CURL_HTTP2=1 libcurl=%s ssl=%s features_http2=%d "
            "http2_enabled=%d http2_required=%d control_http2_enabled=%d "
            "control_http2_required=%d control_http1_fallback=%d "
            "control_stream_enabled=%d long_poll_fallback=%d "
            "data_encoding=%s data_compression=%s mtls_status=%s cert_store=%s thumbprint=%s\n",
            info && info->version ? info->version : "unknown",
            info && info->ssl_version ? info->ssl_version : "unknown",
            feature_http2,
            http2_client_enabled(),
            http2_required(),
            control_http2_client_enabled(),
            control_http2_required(),
            control_http1_fallback_enabled(),
            s_control_stream_enabled_cfg,
            s_long_poll_fallback_cfg,
            s_data_plane_encoding[0] ? s_data_plane_encoding : "protobuf",
            s_data_plane_compression[0] ? s_data_plane_compression : "identity",
            s_mtls_status[0] ? s_mtls_status : "not_configured",
            s_client_cert_store[0] ? s_client_cert_store : "-",
            s_client_cert_thumbprint[0] ? s_client_cert_thumbprint : "-");
    if (!feature_http2) {
      fprintf(stderr,
              "[transport] warning: EDR_HAVE_CURL_HTTP2=1 but runtime libcurl does not advertise "
              "CURL_VERSION_HTTP2; install libcurl built with nghttp2\n");
    }
  }
#else
  fprintf(stderr,
          "[transport] EDR_HAVE_CURL_HTTP2=0 http2_enabled=0 http2_required=%d "
          "control_stream_enabled=%d long_poll_fallback=%d data_encoding=%s data_compression=%s mtls_status=%s\n",
          http2_required(),
          s_control_stream_enabled_cfg,
          s_long_poll_fallback_cfg,
          s_data_plane_encoding[0] ? s_data_plane_encoding : "protobuf",
          s_data_plane_compression[0] ? s_data_plane_compression : "identity",
          s_mtls_status[0] ? s_mtls_status : "not_configured");
#endif
}

static unsigned long request_limit_per_minute(void) {
  return env_ul_clamped("EDR_HTTP_REQUEST_BUDGET_PER_MIN", 600ul, 30ul, 60000ul);
}

static uint64_t byte_limit_per_minute(void) {
  unsigned long mb = env_ul_clamped("EDR_HTTP_BYTE_BUDGET_MB_PER_MIN", 64ul, 1ul, 4096ul);
  return (uint64_t)mb * 1024ULL * 1024ULL;
}

static unsigned long tls_handshake_limit_per_minute(void) {
  return env_ul_clamped("EDR_HTTP_TLS_HANDSHAKE_BUDGET_PER_MIN", 120ul, 5ul, 60000ul);
}

static void comm_open_circuit(const char *reason);

static unsigned backpressure_sampling_cap_pct(void) {
  return (unsigned)env_ul_clamped("EDR_BACKPRESSURE_SAMPLING_CAP", 25ul, 1ul, 100ul);
}

static void apply_effective_preprocess_sampling(void) {
  unsigned effective;
  runtime_state_lock();
  unsigned requested = s_control_sampling_pct;
  if (requested > 100u) {
    requested = 100u;
  }
  if (requested == 0u) {
    requested = 1u;
  }
  effective = requested;
  if (s_control_backpressure_enabled && s_circuit_open) {
    unsigned cap = backpressure_sampling_cap_pct();
    if (effective > cap) {
      effective = cap;
    }
  }
  s_effective_sampling_pct = effective;
  runtime_state_unlock();
  edr_preprocess_apply_sampling_pct(effective);
}

static int comm_budget_try(size_t bytes, int request, int tls_handshake, int telemetry) {
  EdrHttpBudgetLimits limits;
  int result;
  runtime_state_lock();
  limits.requests = request_limit_per_minute();
  limits.bytes = byte_limit_per_minute();
  limits.tls_handshakes = tls_handshake_limit_per_minute();
  result = edr_http_budget_admit(&s_http_budget, monotonic_ms_now(), limits, bytes,
                                 request, tls_handshake, telemetry);
  if (result != EDR_HTTP_BUDGET_ADMITTED) {
    s_budget_drop_count++;
    snprintf(s_last_error, sizeof(s_last_error), "%s",
             result == EDR_HTTP_BUDGET_DEFERRED
                 ? "telemetry budget deferred; control reserve retained"
                 : "communication budget exceeded");
    s_last_failure_ms = unix_ms_now();
  }
  runtime_state_unlock();
  if (result == EDR_HTTP_BUDGET_EXHAUSTED) {
    comm_open_circuit("communication budget exceeded");
  }
  return result == EDR_HTTP_BUDGET_ADMITTED;
}

int edr_ingest_http_telemetry_deferred(void) {
  int deferred;
  runtime_state_lock();
  deferred = monotonic_ms_now() < s_http_budget.telemetry_deferred_until_mono_ms;
  runtime_state_unlock();
  return deferred;
}

static int failure_should_open_circuit(const char *msg) {
  if (!msg || !msg[0]) {
    return 0;
  }
  return strstr(msg, "tls verify") || strstr(msg, "certificate") ||
         strstr(msg, "proxy") || strstr(msg, "connect failed") ||
         strstr(msg, "tcp connect") || strstr(msg, "network init") ||
         strstr(msg, "OpenSSL disabled") || strstr(msg, "ca load failed");
}

static void comm_open_circuit(const char *reason) {
  int sec = (int)env_ul_clamped("EDR_HTTP_CIRCUIT_OPEN_S", 60ul, 10ul, 3600ul);
  runtime_state_lock();
  s_circuit_open = 1;
  s_circuit_until_mono_ms = monotonic_ms_now() + (int64_t)sec * 1000LL;
  snprintf(s_circuit_reason, sizeof(s_circuit_reason), "%s", reason ? reason : "transport failures");
  runtime_state_unlock();
  apply_effective_preprocess_sampling();
}

int edr_ingest_http_circuit_open(void) {
  int64_t now;
  int closed = 0;
  runtime_state_lock();
  if (!s_circuit_open) {
    runtime_state_unlock();
    return 0;
  }
  now = monotonic_ms_now();
  if (now >= s_circuit_until_mono_ms) {
    s_circuit_open = 0;
    s_circuit_until_mono_ms = 0;
    s_circuit_reason[0] = '\0';
    s_consecutive_failures = 0;
    closed = 1;
  }
  int open = s_circuit_open ? 1 : 0;
  runtime_state_unlock();
  if (closed) {
    apply_effective_preprocess_sampling();
  }
  return open;
}

static int comm_circuit_allows(void) {
  int64_t now;
  if (!edr_ingest_http_circuit_open()) {
    return 1;
  }
  now = unix_ms_now();
  runtime_state_lock();
  snprintf(s_last_error, sizeof(s_last_error), "circuit open: %s", s_circuit_reason);
  s_last_failure_ms = now;
  runtime_state_unlock();
  return 0;
}

static void runtime_success(void) {
  runtime_state_lock();
  s_http_ok++;
  s_last_success_ms = unix_ms_now();
  s_last_error[0] = '\0';
  s_consecutive_failures = 0;
  s_circuit_open = 0;
  s_circuit_until_mono_ms = 0;
  s_circuit_reason[0] = '\0';
  runtime_state_unlock();
  apply_effective_preprocess_sampling();
}

static void runtime_failure(const char *msg) {
  unsigned threshold;
  int open_circuit = 0;
  runtime_state_lock();
  s_http_fail++;
  s_last_failure_ms = unix_ms_now();
  snprintf(s_last_error, sizeof(s_last_error), "%s", msg ? msg : "");
  s_consecutive_failures++;
  threshold = (unsigned)env_ul_clamped("EDR_HTTP_CIRCUIT_FAILURES", 3ul, 1ul, 100ul);
  if (!s_circuit_open && s_consecutive_failures >= threshold && failure_should_open_circuit(msg)) {
    open_circuit = 1;
  }
  runtime_state_unlock();
  if (open_circuit) {
    comm_open_circuit(msg);
  }
}

static void note_http_request_success(void) {
  runtime_state_lock();
  s_http_request_ok++;
  runtime_state_unlock();
  runtime_success();
}

static void note_http_request_failure(void) {
  runtime_state_lock();
  s_http_request_fail++;
  runtime_state_unlock();
}

static void note_command_result_success(void) {
  runtime_state_lock();
  s_command_result_ok++;
  s_command_result_last_success_ms = unix_ms_now();
  runtime_state_unlock();
}

static void note_command_result_failure(void) {
  runtime_state_lock();
  s_command_result_fail++;
  s_command_result_last_failure_ms = unix_ms_now();
  runtime_state_unlock();
}

static void note_upload_success(void) {
  runtime_state_lock();
  s_upload_ok++;
  runtime_state_unlock();
}

static void note_upload_failure(void) {
  runtime_state_lock();
  s_upload_fail++;
  runtime_state_unlock();
}

static void note_long_poll_success(void) {
  runtime_state_lock();
  s_long_poll_ok++;
  s_long_poll_last_success_ms = unix_ms_now();
  s_long_poll_last_success_mono_ms = monotonic_ms_now();
  runtime_state_unlock();
}

static void note_long_poll_failure(void) {
  runtime_state_lock();
  s_long_poll_fail++;
  s_long_poll_last_failure_ms = unix_ms_now();
  s_long_poll_last_success_mono_ms = 0;
  runtime_state_unlock();
}

static void note_control_stream_success(void) {
  runtime_state_lock();
  s_control_stream_ok++;
  runtime_state_unlock();
}

static void note_control_stream_failure(void) {
  runtime_state_lock();
  s_control_stream_fail++;
  runtime_state_unlock();
}

static void note_control_stream_heartbeat(void) {
  runtime_state_lock();
  s_control_stream_heartbeat++;
  runtime_state_unlock();
}

static int64_t control_stream_lease_ms(void) {
  return (int64_t)env_ul_clamped("EDR_CONTROL_STREAM_LEASE_MS", 90000ul, 10000ul, 3600000ul);
}

static void note_control_stream_activity(void) {
  int restored = 0;
  runtime_state_lock();
  s_control_stream_last_activity_ms = unix_ms_now();
  s_control_stream_last_activity_mono_ms = monotonic_ms_now();
  if (s_stream_verified && !s_stream_ready) {
    s_stream_ready = 1;
    snprintf(s_control_stream_status, sizeof(s_control_stream_status), "%s", "connected");
    restored = 1;
  }
  runtime_state_unlock();
  if (restored) {
    fprintf(stderr, "[ingest-stream] control stream lease restored endpoint=%s\n", s_endpoint);
  }
}

static int control_stream_ready_lease_valid(void) {
  runtime_state_lock();
  if (!s_stream_ready) {
    runtime_state_unlock();
    return 0;
  }
  int64_t now = monotonic_ms_now();
  int64_t last = s_control_stream_last_activity_mono_ms;
  int64_t lease_ms = control_stream_lease_ms();
  if (last > 0 && now >= last && now - last <= lease_ms) {
    runtime_state_unlock();
    return 1;
  }
  s_stream_ready = 0;
  s_control_stream_lease_expired++;
  int64_t last_unix_ms = s_control_stream_last_activity_ms;
  snprintf(s_control_stream_status, sizeof(s_control_stream_status), "%s", "lease_expired");
  runtime_state_unlock();
  fprintf(stderr,
          "[ingest-stream] control stream lease expired endpoint=%s last_activity=%lld lease_ms=%lld; "
          "long-poll fallback may resume\n",
          s_endpoint, (long long)last_unix_ms, (long long)lease_ms);
  return 0;
}

static void note_control_ack_success(const char *command_id) {
  runtime_state_lock();
  s_control_ack_ok++;
  s_last_command_ack_ms = unix_ms_now();
  snprintf(s_last_command_ack_id, sizeof(s_last_command_ack_id), "%s", command_id ? command_id : "");
  runtime_state_unlock();
}

static void note_control_ack_failure(const char *command_id) {
  runtime_state_lock();
  s_control_ack_fail++;
  s_last_command_ack_failure_ms = unix_ms_now();
  snprintf(s_last_command_ack_failure_id, sizeof(s_last_command_ack_failure_id), "%s",
           command_id ? command_id : "");
  runtime_state_unlock();
}

static void log_native_post_failure(const char *label, int rc) {
  char rest[sizeof(s_rest)];
  char error[sizeof(s_last_error)];
  runtime_state_lock();
  int64_t now_mono_ms = monotonic_ms_now();
  if (s_native_post_fail_log_until_mono_ms > now_mono_ms) {
    s_native_post_fail_log_suppressed++;
    runtime_state_unlock();
    return;
  }
  unsigned long suppressed = s_native_post_fail_log_suppressed;
  s_native_post_fail_log_suppressed = 0;
  s_native_post_fail_log_until_mono_ms =
      now_mono_ms + (int64_t)env_ul_clamped("EDR_HTTP_FAILURE_LOG_INTERVAL_MS", 60000ul, 1000ul, 600000ul);
  int64_t now_unix_ms = unix_ms_now();
  snprintf(rest, sizeof(rest), "%s", s_rest);
  snprintf(error, sizeof(error), "%s", s_last_error);
  runtime_state_unlock();
  fprintf(stderr,
          "[ingest-http] %s native post failed rc=%d (rest=%s err=%s suppressed=%lu) ts_unix_ms=%lld mono_ms=%lld\n",
          label ? label : "request", rc, rest, error, suppressed,
          (long long)now_unix_ms, (long long)now_mono_ms);
}

static void http_mu_init_once(void) {
#ifdef _WIN32
  if (!s_http_mu_init) {
    InitializeCriticalSection(&s_http_mu);
    s_http_mu_init = 1;
  }
#endif
}

static void http_lock(void) {
  http_mu_init_once();
#ifdef _WIN32
  EnterCriticalSection(&s_http_mu);
#else
  pthread_mutex_lock(&s_http_mu);
#endif
}

static void http_unlock(void) {
#ifdef _WIN32
  LeaveCriticalSection(&s_http_mu);
#else
  pthread_mutex_unlock(&s_http_mu);
#endif
}

static int http_keepalive_enabled(void) {
  const char *e = getenv("EDR_HTTP_KEEPALIVE");
  return !(e && e[0] == '0');
}

#ifdef EDR_HAVE_OPENSSL_HTTP
static void runtime_failure_openssl(const char *prefix) {
  unsigned long err = ERR_get_error();
  char msg[160];
  if (err != 0ul) {
    char detail[96];
    ERR_error_string_n(err, detail, sizeof(detail));
    snprintf(msg, sizeof(msg), "%s: %s", prefix ? prefix : "openssl failed", detail);
  } else {
    snprintf(msg, sizeof(msg), "%s", prefix ? prefix : "openssl failed");
  }
  runtime_failure(msg);
}
#endif

static void copy_base_url(char *dst, size_t cap, const char *url) {
  size_t n;
  if (!dst || cap == 0u) {
    return;
  }
  dst[0] = '\0';
  if (!url || !url[0]) {
    return;
  }
  snprintf(dst, cap, "%s", url);
  n = strlen(dst);
  while (n > 1u && dst[n - 1u] == '/') {
    dst[n - 1u] = '\0';
    n--;
  }
}

static void route_seed_initial(const char *base) {
  runtime_state_lock();
  memset(s_route_bases, 0, sizeof(s_route_bases));
  s_route_count = 0;
  s_route_active = 0;
  s_route_failures = 0;
  s_route_last_failover_mono_ms = 0;
  s_route_profile_last_mono_ms = 0;
  s_route_profile_version[0] = '\0';
  if (base && base[0]) {
    copy_base_url(s_route_bases[0], sizeof(s_route_bases[0]), base);
    s_route_count = s_route_bases[0][0] ? 1 : 0;
  }
  runtime_state_unlock();
}

static int route_base_exists(const char *base) {
  int i;
  runtime_state_lock();
  if (!base || !base[0]) {
    runtime_state_unlock();
    return 1;
  }
  for (i = 0; i < s_route_count; i++) {
    if (strcmp(s_route_bases[i], base) == 0) {
      runtime_state_unlock();
      return 1;
    }
  }
  runtime_state_unlock();
  return 0;
}

static void route_add_base(const char *base) {
  char normalized[512];
  runtime_state_lock();
  if (s_route_count >= (int)(sizeof(s_route_bases) / sizeof(s_route_bases[0]))) {
    runtime_state_unlock();
    return;
  }
  copy_base_url(normalized, sizeof(normalized), base);
  if (!normalized[0] || route_base_exists(normalized)) {
    runtime_state_unlock();
    return;
  }
  snprintf(s_route_bases[s_route_count], sizeof(s_route_bases[s_route_count]), "%s", normalized);
  s_route_count++;
  runtime_state_unlock();
}

static void route_apply_active(void) {
  runtime_state_lock();
  if (s_route_count <= 0) {
    runtime_state_unlock();
    return;
  }
  if (s_route_active < 0 || s_route_active >= s_route_count) {
    s_route_active = 0;
  }
  if (s_route_bases[s_route_active][0]) {
    copy_base_url(s_rest, sizeof(s_rest), s_route_bases[s_route_active]);
  }
  runtime_state_unlock();
}

static int route_failover_next(const char *reason) {
  int64_t now;
  int route_active;
  int route_count;
  char rest[sizeof(s_rest)];
  runtime_state_lock();
  if (s_route_count <= 1) {
    runtime_state_unlock();
    return 0;
  }
  now = monotonic_ms_now();
  if (s_route_last_failover_mono_ms > 0 &&
      now - s_route_last_failover_mono_ms < s_route_failover_cooldown_ms) {
    runtime_state_unlock();
    return 0;
  }
  int was_circuit_open;
  s_route_active = (s_route_active + 1) % s_route_count;
  route_apply_active();
  s_route_failures = 0;
  s_route_last_failover_mono_ms = now;
  s_route_failover_count++;
  s_control_hello_ok = 0;
  /* Clear the previous route's open circuit so the newly selected route is probed
   * immediately instead of waiting out EDR_HTTP_CIRCUIT_OPEN_S (default 60s).
   * s_route_failover_cooldown_ms still bounds route switching frequency. */
  was_circuit_open = s_circuit_open ? 1 : 0;
  s_circuit_open = 0;
  s_circuit_until_mono_ms = 0;
  s_circuit_reason[0] = '\0';
  s_consecutive_failures = 0;
  route_active = s_route_active;
  route_count = s_route_count;
  snprintf(rest, sizeof(rest), "%s", s_rest);
  runtime_state_unlock();
  if (was_circuit_open) {
    apply_effective_preprocess_sampling();
  }
  http_lock();
  http_conn_close_locked();
  http_unlock();
  fprintf(stderr, "[route] switched active region route=%d/%d base=%s reason=%s\n",
          route_active + 1, route_count, rest, reason ? reason : "failover");
  return 1;
}

static int route_note_failure(const char *reason) {
  int should_failover;
  runtime_state_lock();
  s_route_failures++;
  should_failover = s_route_failures >= s_route_failover_after;
  runtime_state_unlock();
  if (should_failover) {
    return route_failover_next(reason);
  }
  return 0;
}

static void route_note_success(void) {
  runtime_state_lock();
  s_route_failures = 0;
  runtime_state_unlock();
}

void edr_ingest_http_configure_request_signing(const EdrRequestSigningConfig *cfg) {
  runtime_state_lock();
  memset(&s_request_signing, 0, sizeof(s_request_signing));
  s_request_signing_configured = 0;
  if (cfg) {
    s_request_signing.enabled = cfg->enabled ? 1 : 0;
    snprintf(s_request_signing.key_id, sizeof(s_request_signing.key_id), "%s", cfg->key_id);
    snprintf(s_request_signing.secret, sizeof(s_request_signing.secret), "%s", cfg->secret);
    if (s_request_signing.enabled && s_request_signing.key_id[0]) {
      /* Same decoder and bound as the actual request signer. Recompute only
       * on configuration changes, and retain no second copy of key material. */
      uint8_t decoded[128];
      size_t n = 0;
      s_request_signing_configured =
          edr_reqsig_secret_decode(s_request_signing.secret, decoded, sizeof(decoded), &n) == 0 && n > 0;
      for (size_t i = 0; i < sizeof(decoded); ++i) ((volatile uint8_t *)decoded)[i] = 0;
    }
  }
  runtime_state_unlock();
}

static int current_task_scope(const char *command_id, EdrEgressTaskScope *out) {
  int rc = edr_command_state_task_scope(command_id, out);
  if (rc) {
    fprintf(stderr, "[attack_surface] scope_owner_denied rc=%d\n", rc);
    return rc;
  }
  if (!strcmp(out->operation, "case_original"))
    return edr_command_dangerous_enabled() ? 0 : EDR_EGRESS_REQUEST_DENIED;
  if (strcmp(out->operation, "attack_surface")) return rc;
  const EdrConfig *cfg = edr_command_get_config();
  if (!cfg || !cfg->attack_surface.enabled) {
    fprintf(stderr, "[attack_surface] current_config_denied present=%d enabled=%d\n",
            cfg != NULL, cfg ? cfg->attack_surface.enabled : 0);
    return EDR_EGRESS_REQUEST_DENIED;
  }
  const int enabled[] = {
    cfg->attack_surface.listeners_enabled, cfg->attack_surface.public_service_enabled,
    cfg->attack_surface.local_admins_enabled, cfg->attack_surface.services_enabled,
    cfg->attack_surface.shares_enabled, cfg->attack_surface.browser_enabled,
    cfg->attack_surface.software_enabled, cfg->attack_surface.defender_enabled,
    cfg->attack_surface.egress_enabled
  };
  for (unsigned bit = 0; bit < 9; ++bit) {
    if (!enabled[bit]) out->collection_mask &= ~(1u << bit);
  }
  return 0;
}

void edr_ingest_http_configure(const char *rest_base, const char *tenant_id, const char *user_id,
                                const char *bearer, const char *endpoint_id, const char *agent_version,
                                const char *ca_file, const char *client_cert_file,
                                const char *client_key_file, const char *client_key_provider,
                                const char *client_cert_store,
                                const char *client_cert_thumbprint,
                                const char *proxy_mode,
                                const char *proxy_url, const char *relay_url) {
  edr_egress_set_command_result_validator(edr_command_state_result_authorized);
  edr_egress_set_task_scope_lookup(current_task_scope);
  edr_egress_set_upgrade_log_validator(edr_agent_update_log_authorized);
  const char *relay_effective = getenv("EDR_RELAY_URL");
  const char *proxy_mode_effective = getenv("EDR_PROXY_MODE");
  const char *proxy_url_effective = getenv("EDR_PROXY_URL");
  runtime_state_lock();
  memset(s_rest, 0, sizeof(s_rest));
  memset(s_tenant, 0, sizeof(s_tenant));
  memset(s_user, 0, sizeof(s_user));
  memset(s_bearer, 0, sizeof(s_bearer));
  memset(s_endpoint, 0, sizeof(s_endpoint));
  memset(s_agent_ver, 0, sizeof(s_agent_ver));
  memset(s_ca_file, 0, sizeof(s_ca_file));
  memset(s_client_cert_file, 0, sizeof(s_client_cert_file));
  memset(s_client_key_file, 0, sizeof(s_client_key_file));
  memset(s_client_key_provider, 0, sizeof(s_client_key_provider));
  memset(s_client_cert_store, 0, sizeof(s_client_cert_store));
  memset(s_client_cert_thumbprint, 0, sizeof(s_client_cert_thumbprint));
  memset(s_mtls_status, 0, sizeof(s_mtls_status));
  memset(s_relay_url, 0, sizeof(s_relay_url));
  memset(s_proxy_mode, 0, sizeof(s_proxy_mode));
  memset(s_proxy_url_cfg, 0, sizeof(s_proxy_url_cfg));
  memset(s_proxy_url_active, 0, sizeof(s_proxy_url_active));
  memset(s_proxy_status, 0, sizeof(s_proxy_status));
  memset(s_connection_mode, 0, sizeof(s_connection_mode));
  memset(s_control_dict_ver, 0, sizeof(s_control_dict_ver));
  memset(s_control_schema_ver, 0, sizeof(s_control_schema_ver));
  memset(s_control_profile_id, 0, sizeof(s_control_profile_id));
  memset(s_control_qos_dscp, 0, sizeof(s_control_qos_dscp));
  memset(s_control_threshold, 0, sizeof(s_control_threshold));
  memset(&s_request_signing, 0, sizeof(s_request_signing));
  s_request_signing_configured = 0;
  snprintf(s_data_plane_encoding, sizeof(s_data_plane_encoding), "%s",
           env_str_default("EDR_DATA_PLANE_ENCODING", "protobuf"));
  snprintf(s_data_plane_compression, sizeof(s_data_plane_compression), "%s",
           env_str_default("EDR_DATA_PLANE_COMPRESSION", "identity"));
  s_circuit_open = 0;
  s_circuit_until_mono_ms = 0;
  s_circuit_reason[0] = '\0';
  s_consecutive_failures = 0;
  s_control_hello_ok = 0;
  s_control_hello_last_mono_ms = 0;
  if (!relay_effective || !relay_effective[0]) {
    relay_effective = relay_url;
  }
  if (!proxy_mode_effective || !proxy_mode_effective[0]) {
    proxy_mode_effective = proxy_mode;
  }
  if (!proxy_url_effective || !proxy_url_effective[0]) {
    proxy_url_effective = proxy_url;
  }
  copy_base_url(s_relay_url, sizeof(s_relay_url), relay_effective);
  copy_base_url(s_rest, sizeof(s_rest), s_relay_url[0] ? s_relay_url : rest_base);
  route_seed_initial(s_rest);
  snprintf(s_connection_mode, sizeof(s_connection_mode), "%s", s_relay_url[0] ? "relay" : "direct");
  if (tenant_id && tenant_id[0]) {
    snprintf(s_tenant, sizeof(s_tenant), "%s", tenant_id);
  }
  if (user_id && user_id[0]) {
    snprintf(s_user, sizeof(s_user), "%s", user_id);
  }
  if (bearer && bearer[0]) {
    snprintf(s_bearer, sizeof(s_bearer), "%s", bearer);
  }
  if (endpoint_id && endpoint_id[0]) {
    snprintf(s_endpoint, sizeof(s_endpoint), "%s", endpoint_id);
  }
  if (agent_version && agent_version[0]) {
    snprintf(s_agent_ver, sizeof(s_agent_ver), "%s", agent_version);
  } else {
    snprintf(s_agent_ver, sizeof(s_agent_ver), "%s", EDR_AGENT_VERSION_STRING);
  }
  if (ca_file && ca_file[0]) {
    snprintf(s_ca_file, sizeof(s_ca_file), "%s", ca_file);
  }
  if (client_cert_file && client_cert_file[0]) {
    snprintf(s_client_cert_file, sizeof(s_client_cert_file), "%s", client_cert_file);
  }
  if (client_key_file && client_key_file[0]) {
    snprintf(s_client_key_file, sizeof(s_client_key_file), "%s", client_key_file);
  }
  if (client_cert_store && client_cert_store[0]) {
    snprintf(s_client_cert_store, sizeof(s_client_cert_store), "%s", client_cert_store);
    normalize_cert_store_path(s_client_cert_store);
  }
  if (client_cert_thumbprint && client_cert_thumbprint[0]) {
    compact_thumbprint(s_client_cert_thumbprint, sizeof(s_client_cert_thumbprint),
                       client_cert_thumbprint);
  }
  {
    const char *kp = getenv("EDR_CLIENT_KEY_PROVIDER");
    if (!kp || !kp[0]) {
      kp = client_key_provider;
    }
    snprintf(s_client_key_provider, sizeof(s_client_key_provider), "%s",
             (kp && kp[0]) ? kp : "pem");
  }
  if (s_client_cert_thumbprint[0]) {
    snprintf(s_mtls_status, sizeof(s_mtls_status), "%s", "schannel_store_ready");
  } else if (s_client_cert_file[0] && s_client_key_file[0]) {
    snprintf(s_mtls_status, sizeof(s_mtls_status), "%s", "pem_ready");
  } else if (s_client_cert_file[0] && strcmp(s_client_key_provider, "pem") != 0) {
    snprintf(s_mtls_status, sizeof(s_mtls_status), "native_http_%s_pending_adapter",
             s_client_key_provider);
  } else {
    snprintf(s_mtls_status, sizeof(s_mtls_status), "%s", "not_configured");
  }
  snprintf(s_proxy_mode, sizeof(s_proxy_mode), "%s",
           (proxy_mode_effective && proxy_mode_effective[0]) ? proxy_mode_effective : "auto");
  copy_base_url(s_proxy_url_cfg, sizeof(s_proxy_url_cfg), proxy_url_effective);
  snprintf(s_proxy_status, sizeof(s_proxy_status), "%s", "not_used");
  snprintf(s_control_dict_ver, sizeof(s_control_dict_ver), "%s",
           env_str_default("EDR_CONTROL_DICT_VERSION", "edr-zstd-dict-v1"));
  snprintf(s_control_schema_ver, sizeof(s_control_schema_ver), "%s",
           env_str_default("EDR_CONTROL_SCHEMA_VERSION", "edr-control-schema-v1"));
  snprintf(s_control_profile_id, sizeof(s_control_profile_id), "%s",
           env_str_default("EDR_CONTROL_PROFILE_ID", "default-http1-protobuf"));
  snprintf(s_control_qos_dscp, sizeof(s_control_qos_dscp), "%s",
           env_str_default("EDR_NET_QOS_DSCP", "AF21"));
  snprintf(s_control_threshold, sizeof(s_control_threshold), "%s",
           env_str_default("EDR_TELEMETRY_PROFILE_THRESHOLD", "medium"));
  s_control_sampling_pct = (unsigned)env_ul_clamped("EDR_TELEMETRY_PROFILE_SAMPLING_PCT", 100ul, 1ul, 100ul);
  s_effective_sampling_pct = s_control_sampling_pct;
  s_control_backpressure_enabled = env_bool_default("EDR_BACKPRESSURE_PUSH_PROFILE_THROTTLE", 1);
  apply_effective_preprocess_sampling();
  s_control_zstd = env_bool_default("EDR_CONTROL_CAP_ZSTD", 0);
  s_http2_enabled_cfg = env_bool_default("EDR_DATA_PLANE_HTTP2", 0);
  s_http2_required_cfg = env_bool_default("EDR_HTTP2_REQUIRE", 0);
  s_control_http2_enabled_cfg = env_bool_default("EDR_CONTROL_HTTP2_ENABLED", s_http2_enabled_cfg);
  s_control_http2_required_cfg = env_bool_default("EDR_CONTROL_HTTP2_REQUIRE", s_http2_required_cfg);
  s_control_http1_fallback_cfg = env_bool_default("EDR_CONTROL_HTTP1_FALLBACK",
                                                  s_control_http2_required_cfg ? 0 : 1);
  s_control_h2 = (s_control_http2_enabled_cfg || s_control_http2_required_cfg) ? 1 : 0;
  s_control_stream_enabled_cfg = env_bool_default("EDR_HTTP_CONTROL_STREAM", 1);
  s_long_poll_fallback_cfg = env_bool_default("EDR_CONTROL_LONG_POLL_FALLBACK", 1);
  s_report_events_v2_enabled_cfg = env_bool_default("EDR_REPORT_EVENTS_V2", 1);
  s_insecure_http = (strncmp(s_rest, "http://", 7u) == 0) ? 1 : 0;
  char rest_copy[512];
  snprintf(rest_copy, sizeof(rest_copy), "%s", s_rest);
  runtime_state_unlock();

  if (rest_copy[0]) {
    EdrProxyPolicy pol;
    EdrProxyResolution pres;
    memset(&pol, 0, sizeof(pol));
    pol.gpo_static_proxy = (proxy_url_effective && proxy_url_effective[0]) ? proxy_url_effective : NULL;
    pol.allow_wpad = env_bool_default("EDR_PROXY_ALLOW_WPAD", 0) != 0;
    pol.prefer_kerberos_spnego = true;
    if (edr_proxy_discover(rest_copy, &pol, &pres) == 0) {
      runtime_state_lock();
      if (!pres.use_direct && pres.proxy_url[0]) {
        snprintf(s_discovered_proxy_url, sizeof(s_discovered_proxy_url), "%s", pres.proxy_url);
        s_discovered_proxy_auth_scheme = (int)pres.auth_scheme;
      } else {
        s_discovered_proxy_url[0] = '\0';
        s_discovered_proxy_auth_scheme = 0;
      }
      runtime_state_unlock();
      fprintf(stderr, "[proxy_discovery] tier=%s direct=%d auth=%d\n",
              edr_proxy_tier_name(pres.tier), pres.use_direct ? 1 : 0, (int)pres.auth_scheme);
    }

    char tpm_backend[64] = {0};
    (void)edr_tpm_cng_probe_backend(tpm_backend, sizeof(tpm_backend));
    const char *p1 = getenv("EDR_SPKI_PRIMARY_SHA256");
    const char *p2 = getenv("EDR_SPKI_BACKUP_SHA256");
    const char *p3 = getenv("EDR_SPKI_EMERGENCY_SHA256");
    EdrSpkiPinSet pset;
    int pin_ok = (p1 && p2 && edr_spki_pinset_init(&pset, p1, p2, 1ULL) == 0) ? 1 : 0;
    if (pin_ok && p3 && p3[0]) {
      (void)edr_spki_pinset_set_emergency(&pset, p3);
    }
    runtime_state_lock();
    if (pin_ok && edr_spki_format_curl_pins(&pset, s_spki_curl_pins, sizeof(s_spki_curl_pins)) == 0) {
      /* Dual-pin string active for CURLOPT_PINNEDPUBLICKEY */
    } else {
      s_spki_curl_pins[0] = '\0';
    }
    runtime_state_unlock();
    fprintf(stderr, "[spki_pinning] tpm_cng_backend=%s dual_pin_configured=%d\n",
            tpm_backend[0] ? tpm_backend : "unknown", pin_ok);

    runtime_state_lock();
    edr_tuf_rollback_init(&s_tuf_rollback_guard, 1ULL, "");
    runtime_state_unlock();
  }
}

/* Called with the runtime lock. These are configuration facts, not a
 * round-trip or authority to read a window. The receiver authenticates each POST. */
static int alert_window_transport_configured(void) {
  return !strncmp(s_rest, "https://", 8) && s_endpoint[0] && s_bearer[0] &&
         s_request_signing.enabled && s_request_signing.secret[0] && s_request_signing.key_id[0] &&
         (!strcmp(s_mtls_status, "schannel_store_ready") || !strcmp(s_mtls_status, "pem_ready"));
}

static int alert_file_metadata_delivery_header(const char *method, const char *target) {
#ifdef __linux__
  if (!method || strcmp(method, "GET") || !target) return 0;
  const char *path = target;
  if (!strncmp(target, "https://", 8)) path = strchr(target + 8, '/');
  if (!path) return 0;
  const char *query = strchr(path, '?');
  size_t length = query ? (size_t)(query - path) : strlen(path);
  static const char poll[] = "/api/v1/ingest/poll-commands";
  static const char stream[] = "/api/v1/ingest/control/stream";
  if (!((length == sizeof(poll) - 1 && !memcmp(path, poll, length)) ||
        (length == sizeof(stream) - 1 && !memcmp(path, stream, length)))) return 0;
  const EdrConfig *cfg = edr_command_get_config();
  const char *allow_unsigned = getenv("EDR_COMMAND_ALLOW_UNSIGNED");
  return cfg && (!allow_unsigned || allow_unsigned[0] != '1') &&
      (cfg->command.signing_public_key_pem[0] || cfg->command.signing_public_key_path[0]) &&
      alert_window_transport_configured();
#else
  (void)method;
  (void)target;
  return 0;
#endif
}

static int evidence_cache_policy_header(const char *method, const char *target) {
#if defined(EDR_HAVE_OPENSSL_HTTP) && defined(EDR_HAVE_SQLITE)
  if (!method || !target) return 0;
  const char *path = !strncmp(target, "https://", 8) ? strchr(target + 8, '/') : target;
  return path && ((!strcmp(method, "GET") && !strcmp(path, "/api/v1/agent/runtime-policy.toml")) ||
                  (!strcmp(method, "POST") && !strcmp(path, "/api/v1/ingest/config-status")));
#else
  (void)method;
  (void)target;
  return 0;
#endif
}

int edr_ingest_http_configured(void) {
  runtime_state_lock();
  int configured = s_rest[0] != 0 && s_endpoint[0] != 0;
  runtime_state_unlock();
  return configured;
}

void edr_ingest_http_get_rest_base(char *out, size_t cap) {
  if (!out || cap == 0) {
    return;
  }
  if (!runtime_string_copy(out, cap, s_rest)) {
    runtime_state_lock();
    (void)copy_text_exact(s_last_error, sizeof(s_last_error),
                          "rest base exceeds caller output capacity");
    runtime_state_unlock();
  }
}

void edr_ingest_http_configure_transport_options(int http2_enabled, int http2_required,
                                                 int control_stream_enabled,
                                                 int long_poll_fallback,
                                                 int report_events_v2_enabled,
                                                 const char *data_plane_encoding,
                                                 const char *data_plane_compression) {
  runtime_state_lock();
  s_http2_enabled_cfg = http2_enabled ? 1 : 0;
  s_http2_required_cfg = http2_required ? 1 : 0;
  s_control_stream_enabled_cfg = control_stream_enabled ? 1 : 0;
  s_long_poll_fallback_cfg = long_poll_fallback ? 1 : 0;
  s_report_events_v2_enabled_cfg = report_events_v2_enabled ? 1 : 0;
  s_control_h2 = (s_control_http2_enabled_cfg || s_control_http2_required_cfg) ? 1 : 0;
  if (data_plane_encoding && data_plane_encoding[0]) {
    snprintf(s_data_plane_encoding, sizeof(s_data_plane_encoding), "%s", data_plane_encoding);
  }
  if (data_plane_compression && data_plane_compression[0]) {
    snprintf(s_data_plane_compression, sizeof(s_data_plane_compression), "%s", data_plane_compression);
  }
  s_control_zstd = strcmp(s_data_plane_compression, "zstd") == 0 ? 1 : s_control_zstd;
  runtime_state_unlock();
  log_transport_capabilities_once();
}

void edr_ingest_http_configure_control_transport_options(int http2_enabled, int http2_required,
                                                         int http1_fallback) {
  runtime_state_lock();
  s_control_http2_enabled_cfg = (http2_enabled || http2_required) ? 1 : 0;
  s_control_http2_required_cfg = http2_required ? 1 : 0;
  s_control_http1_fallback_cfg = http2_required ? 0 : (http1_fallback ? 1 : 0);
  s_control_h2 = s_control_http2_enabled_cfg;
  runtime_state_unlock();
}

void edr_ingest_http_apply_transport_flags(int http2_enabled, int http2_required,
                                           int control_stream_enabled,
                                           int long_poll_fallback,
                                           int report_events_v2_enabled) {
  runtime_state_lock();
  if (http2_enabled >= 0) {
    s_http2_enabled_cfg = http2_enabled ? 1 : 0;
  }
  if (http2_required >= 0) {
    s_http2_required_cfg = http2_required ? 1 : 0;
  }
  if (control_stream_enabled >= 0) {
    s_control_stream_enabled_cfg = control_stream_enabled ? 1 : 0;
  }
  if (long_poll_fallback >= 0) {
    s_long_poll_fallback_cfg = long_poll_fallback ? 1 : 0;
  }
  if (report_events_v2_enabled >= 0) {
    s_report_events_v2_enabled_cfg = report_events_v2_enabled ? 1 : 0;
  }
  s_control_h2 = (s_control_http2_enabled_cfg || s_control_http2_required_cfg) ? 1 : 0;
  runtime_state_unlock();
}

void edr_ingest_http_apply_control_transport_flags(int http2_enabled, int http2_required,
                                                   int http1_fallback) {
  runtime_state_lock();
  if (http2_enabled >= 0) {
    s_control_http2_enabled_cfg = http2_enabled ? 1 : 0;
  }
  if (http2_required >= 0) {
    s_control_http2_required_cfg = http2_required ? 1 : 0;
  }
  if (http1_fallback >= 0) {
    s_control_http1_fallback_cfg = http1_fallback ? 1 : 0;
  }
  if (s_control_http2_required_cfg) {
    s_control_http2_enabled_cfg = 1;
    s_control_http1_fallback_cfg = 0;
  }
  s_control_h2 = s_control_http2_enabled_cfg;
  runtime_state_unlock();
}

static int forensic_upload_transport_ready(int require_h2);

void edr_ingest_http_get_runtime(EdrIngestHttpRuntime *out) {
  if (!out) {
    return;
  }
  (void)edr_ingest_http_circuit_open();
  int stream_lease_valid = control_stream_ready_lease_valid();
  int data_http2_enabled = http2_client_enabled();
  int data_http2_required = http2_required();
  int control_h2_enabled = control_http2_client_enabled();
  int control_h2_required = control_http2_required();
  int control_h1_fallback = control_http1_fallback_enabled();
  runtime_state_lock();
  int64_t now_mono_ms = monotonic_ms_now();
  int64_t now_unix_ms = unix_ms_now();
  int64_t stream_last_activity_ms = s_control_stream_last_activity_ms;
  memset(out, 0, sizeof(*out));
  out->configured = edr_ingest_http_configured();
  out->http_fallback_available = out->configured;
  out->insecure_http = s_insecure_http;
  out->alert_window_transport_ready = alert_window_transport_configured();
  out->request_signing_configured = s_request_signing_configured;
  out->mtls_configured = (schannel_store_mtls_configured() ||
                          (s_client_cert_file[0] && s_client_key_file[0])) ? 1 : 0;
  out->websocket_ready = stream_lease_valid ? 1 : 0;
  out->http2_enabled = data_http2_enabled;
  out->http2_required = data_http2_required;
  out->http2_negotiated = s_http2_negotiated ? 1 : 0;
  out->control_http2_enabled = control_h2_enabled;
  out->control_http2_required = control_h2_required;
  out->control_http1_fallback = control_h1_fallback;
  out->control_stream_enabled = s_control_stream_enabled_cfg;
  out->control_stream_ready = stream_lease_valid;
  out->control_stream_lease_valid = stream_lease_valid;
  out->long_poll_fallback = s_long_poll_fallback_cfg;
  out->long_poll_last_success_unix_ms = s_long_poll_last_success_ms;
  out->long_poll_last_failure_unix_ms = s_long_poll_last_failure_ms;
  {
    int64_t freshness_ms = (int64_t)(s_poll_backoff_ms > 60000 ? s_poll_backoff_ms : 60000) * 2;
    int64_t age_ms = now_mono_ms - s_long_poll_last_success_mono_ms;
    out->long_poll_ready = s_long_poll_fallback_cfg &&
                           s_long_poll_last_success_mono_ms > 0 &&
                           age_ms >= 0 && age_ms <= freshness_ms;
  }
  out->report_events_v2_enabled = s_report_events_v2_enabled_cfg;
  out->zstd_requested = strcmp(s_data_plane_compression, "zstd") == 0 || s_control_zstd;
  out->backpressure_enabled = s_control_backpressure_enabled;
#ifdef EDR_HAVE_ZSTD
  out->zstd_available = 1;
#else
  out->zstd_available = 0;
#endif
  out->zstd_dict_loaded = s_zstd_dict_loaded ? 1 : 0;
#ifdef EDR_HAVE_CURL_HTTP2
  out->http2_multiplex_enabled = curl_h2_multiplex_enabled();
#else
  out->http2_multiplex_enabled = 0;
#endif
  out->http2_multiplex_active = s_http2_multiplex_active ? 1 : 0;
  out->poll_backoff_ms = s_poll_backoff_ms;
  out->ws_backoff_ms = s_ws_backoff_ms;
  out->circuit_open = s_circuit_open ? 1 : 0;
  out->circuit_until_unix_ms = deadline_unix_ms(s_circuit_until_mono_ms, now_mono_ms, now_unix_ms);
  out->ok_count = s_http_ok;
  out->fail_count = s_http_fail;
  out->http_request_ok_count = s_http_request_ok;
  out->http_request_fail_count = s_http_request_fail;
  out->ws_message_ok_count = s_ws_message_ok;
  out->ws_message_fail_count = s_ws_message_fail;
  out->ws_pong_count = s_ws_pong;
  out->command_result_ok_count = s_command_result_ok;
  out->command_result_fail_count = s_command_result_fail;
  out->command_result_last_success_unix_ms = s_command_result_last_success_ms;
  out->command_result_last_failure_unix_ms = s_command_result_last_failure_ms;
  out->command_result_last_error_retryable = s_last_command_result_retryable;
  snprintf(out->command_result_last_error, sizeof(out->command_result_last_error), "%s",
           s_last_command_result_error);
  out->upload_ok_count = s_upload_ok;
  out->upload_fail_count = s_upload_fail;
  out->long_poll_ok_count = s_long_poll_ok;
  out->long_poll_fail_count = s_long_poll_fail;
  out->control_stream_ok_count = s_control_stream_ok;
  out->control_stream_fail_count = s_control_stream_fail;
  out->control_stream_heartbeat_count = s_control_stream_heartbeat;
  out->control_stream_lease_expired_count = s_control_stream_lease_expired;
  out->control_stream_last_activity_unix_ms = stream_last_activity_ms;
  out->control_stream_lease_deadline_unix_ms =
      s_control_stream_last_activity_mono_ms > 0
          ? deadline_unix_ms(s_control_stream_last_activity_mono_ms + control_stream_lease_ms(),
                             now_mono_ms, now_unix_ms)
          : 0;
  out->control_ack_ok_count = s_control_ack_ok;
  out->control_ack_fail_count = s_control_ack_fail;
  out->control_ack_retry_attempt_count = s_control_ack_retry_attempt;
  out->control_ack_retry_ok_count = s_control_ack_retry_ok;
  out->control_ack_retry_fail_count = s_control_ack_retry_fail;
  out->control_ack_outbox_persist_fail_count = s_control_ack_outbox_persist_fail;
  out->control_ack_pending_count = s_control_ack_pending;
  out->control_ack_pending_count_complete = s_control_ack_pending_complete;
  out->last_command_ack_unix_ms = s_last_command_ack_ms;
  out->last_command_ack_failure_unix_ms = s_last_command_ack_failure_ms;
  out->next_control_ack_retry_unix_ms = s_next_control_ack_retry_ms;
  snprintf(out->last_command_ack_id, sizeof(out->last_command_ack_id), "%s", s_last_command_ack_id);
  snprintf(out->last_command_ack_failure_id, sizeof(out->last_command_ack_failure_id), "%s",
           s_last_command_ack_failure_id);
  out->http2_request_ok_count = s_http2_request_ok;
  out->http2_request_fail_count = s_http2_request_fail;
  out->http2_negotiated_count = s_http2_negotiated_count;
  out->http2_fallback_count = s_http2_fallback_count;
  out->http2_cert_error_count = s_http2_cert_error_count;
  out->report_events_v2_ok_count = s_report_events_v2_ok;
  out->report_events_v2_fail_count = s_report_events_v2_fail;
  out->report_events_post_ok_count = s_report_events_post_ok;
  out->report_events_post_ok_body_bytes = s_report_events_post_ok_body_bytes;
  out->report_events_post_attempt_body_bytes = s_report_events_post_attempt_body_bytes;
  out->egress_denied_count = s_egress_denied_count;
  snprintf(out->egress_last_reason, sizeof(out->egress_last_reason), "%s", s_egress_last_reason);
  out->zstd_compress_ok_count = s_zstd_compress_ok;
  out->zstd_compress_fail_count = s_zstd_compress_fail;
  out->http2_multiplex_ok_count = s_http2_multiplex_ok;
  out->http2_multiplex_fail_count = s_http2_multiplex_fail;
  out->budget_drop_count = s_budget_drop_count;
  out->last_success_unix_ms = s_last_success_ms;
  out->last_failure_unix_ms = s_last_failure_ms;
  snprintf(out->last_error, sizeof(out->last_error), "%s", s_last_error);
  snprintf(out->circuit_reason, sizeof(out->circuit_reason), "%s", s_circuit_reason);
  snprintf(out->connection_mode, sizeof(out->connection_mode), "%s",
           s_connection_mode[0] ? s_connection_mode : "direct");
  snprintf(out->effective_base_url, sizeof(out->effective_base_url), "%s", s_rest);
  snprintf(out->route_profile_version, sizeof(out->route_profile_version), "%s",
           s_route_profile_version[0] ? s_route_profile_version : "local");
  snprintf(out->active_route_url, sizeof(out->active_route_url), "%s", s_rest);
  out->route_count = s_route_count;
  out->active_route_index = s_route_active;
  out->route_failover_count = s_route_failover_count;
  snprintf(out->relay_url, sizeof(out->relay_url), "%s", s_relay_url);
  snprintf(out->proxy_mode, sizeof(out->proxy_mode), "%s", s_proxy_mode[0] ? s_proxy_mode : "auto");
  snprintf(out->proxy_url, sizeof(out->proxy_url), "%s", s_proxy_url_active);
  snprintf(out->proxy_status, sizeof(out->proxy_status), "%s",
           s_proxy_status[0] ? s_proxy_status : "not_used");
  snprintf(out->client_key_provider, sizeof(out->client_key_provider), "%s",
           s_client_key_provider[0] ? s_client_key_provider : "pem");
  snprintf(out->mtls_status, sizeof(out->mtls_status), "%s",
           s_mtls_status[0] ? s_mtls_status : "not_configured");
  snprintf(out->negotiated_protocol, sizeof(out->negotiated_protocol), "%s",
           s_negotiated_protocol[0] ? s_negotiated_protocol : (s_http2_negotiated ? "h2" : "http/1.1"));
  snprintf(out->http2_last_error, sizeof(out->http2_last_error), "%s", s_http2_last_error);
  snprintf(out->control_stream_status, sizeof(out->control_stream_status), "%s",
           s_control_stream_status[0] ? s_control_stream_status : "idle");
  snprintf(out->upload_status, sizeof(out->upload_status), "%s",
           s_upload_status[0] ? s_upload_status : "idle");
  snprintf(out->data_plane_encoding, sizeof(out->data_plane_encoding), "%s",
           s_data_plane_encoding[0] ? s_data_plane_encoding : "protobuf");
  snprintf(out->data_plane_compression, sizeof(out->data_plane_compression), "%s",
           s_data_plane_compression[0] ? s_data_plane_compression : "identity");
  snprintf(out->envelope_format, sizeof(out->envelope_format), "%s",
           s_report_events_v2_enabled_cfg ? "protobuf:edr.transport.envelope.v1" : "legacy_json_b64");
  snprintf(out->dict_ver, sizeof(out->dict_ver), "%s",
           s_control_dict_ver[0] ? s_control_dict_ver : "edr-zstd-dict-v1");
  snprintf(out->schema_ver, sizeof(out->schema_ver), "%s",
           s_control_schema_ver[0] ? s_control_schema_ver : "edr-control-schema-v1");
  snprintf(out->profile_id, sizeof(out->profile_id), "%s",
           s_control_profile_id[0] ? s_control_profile_id : "default-http1-protobuf");
  snprintf(out->zstd_dict_path, sizeof(out->zstd_dict_path), "%s", s_zstd_dict_path);
  snprintf(out->qos_dscp, sizeof(out->qos_dscp), "%s",
           s_control_qos_dscp[0] ? s_control_qos_dscp : "AF21");
  snprintf(out->telemetry_threshold, sizeof(out->telemetry_threshold), "%s",
           s_control_threshold[0] ? s_control_threshold : "medium");
  out->telemetry_sampling_pct = s_control_sampling_pct;
  out->effective_sampling_pct = s_effective_sampling_pct;
  out->zstd_raw_bytes = s_zstd_raw_bytes;
  out->zstd_wire_bytes = s_zstd_wire_bytes;
  out->zstd_dict_bytes = s_zstd_dict_bytes;
  edr_http_budget_refresh(&s_http_budget, now_mono_ms);
  out->requests_this_minute = (unsigned long)s_http_budget.requests;
  out->request_limit_per_minute = request_limit_per_minute();
  out->bytes_this_minute = s_http_budget.bytes;
  out->byte_limit_per_minute = byte_limit_per_minute();
  out->tls_handshakes_this_minute = (unsigned long)s_http_budget.tls_handshakes;
  out->tls_handshake_limit_per_minute = tls_handshake_limit_per_minute();
  {
    unsigned long total = s_http_ok + s_http_fail;
    out->slo_success_rate_pct = total ? (unsigned int)((s_http_ok * 100ul) / total) : 100u;
  }
  runtime_state_unlock();
  out->artifact_upload_transport_ready = forensic_upload_transport_ready(data_http2_required);
}

void edr_ingest_http_set_policy_version(const char *policy_version) {
  runtime_state_lock();
  memset(s_policy_version, 0, sizeof(s_policy_version));
  if (policy_version && policy_version[0]) {
    snprintf(s_policy_version, sizeof(s_policy_version), "%s", policy_version);
  }
  runtime_state_unlock();
}

void edr_ingest_http_copy_policy_version(char *out, size_t out_cap) {
  if (!out || out_cap == 0u) {
    return;
  }
  runtime_state_lock();
  snprintf(out, out_cap, "%s", s_policy_version[0] ? s_policy_version : "local");
  runtime_state_unlock();
}

void edr_ingest_http_apply_telemetry_profile(const char *dict_ver, const char *schema_ver,
                                             const char *profile_id, int h2, int zstd,
                                             const char *qos_dscp, unsigned sampling_pct,
                                             const char *threshold, int backpressure_enabled) {
  unsigned applied_sampling;
  runtime_state_lock();
  if (dict_ver && dict_ver[0]) {
    snprintf(s_control_dict_ver, sizeof(s_control_dict_ver), "%s", dict_ver);
  }
  if (schema_ver && schema_ver[0]) {
    snprintf(s_control_schema_ver, sizeof(s_control_schema_ver), "%s", schema_ver);
  }
  if (profile_id && profile_id[0]) {
    snprintf(s_control_profile_id, sizeof(s_control_profile_id), "%s", profile_id);
  }
  if (qos_dscp && qos_dscp[0]) {
    snprintf(s_control_qos_dscp, sizeof(s_control_qos_dscp), "%s", qos_dscp);
  }
  if (threshold && threshold[0]) {
    snprintf(s_control_threshold, sizeof(s_control_threshold), "%s", threshold);
  }
  if (sampling_pct > 0u) {
    if (sampling_pct > 100u) {
      sampling_pct = 100u;
    }
    s_control_sampling_pct = sampling_pct;
  }
  if (h2 >= 0) {
    s_control_h2 = h2 ? 1 : 0;
  }
  if (zstd >= 0) {
    s_control_zstd = zstd ? 1 : 0;
  }
  if (backpressure_enabled >= 0) {
    s_control_backpressure_enabled = backpressure_enabled ? 1 : 0;
  }
  s_control_hello_ok = 1;
  s_control_hello_last_mono_ms = monotonic_ms_now();
  applied_sampling = s_control_sampling_pct;
  runtime_state_unlock();
  edr_transport_v2_apply_profile(dict_ver, schema_ver, profile_id, h2, zstd, qos_dscp,
                                 applied_sampling, threshold, backpressure_enabled);
  apply_effective_preprocess_sampling();
}

static int b64_encode(const uint8_t *in, size_t len, char *out, size_t cap) {
  static const char tbl[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  size_t o = 0;
  for (size_t i = 0; i < len; i += 3u) {
    size_t rem = len - i;
    uint32_t b = (uint32_t)in[i] << 16;
    if (rem >= 2u) {
      b |= (uint32_t)in[i + 1u] << 8;
    }
    if (rem >= 3u) {
      b |= (uint32_t)in[i + 2u];
    }
    if (o + 4u >= cap) {
      return -1;
    }
    out[o++] = tbl[(b >> 18) & 63u];
    out[o++] = tbl[(b >> 12) & 63u];
    if (rem >= 2u) {
      out[o++] = tbl[(b >> 6) & 63u];
    } else {
      out[o++] = '=';
    }
    if (rem >= 3u) {
      out[o++] = tbl[b & 63u];
    } else {
      out[o++] = '=';
    }
  }
  if (o >= cap) {
    return -1;
  }
  out[o] = 0;
  return (int)o;
}

static void proxy_auth_b64_from_config(const char *url_userinfo, size_t url_userinfo_len,
                                       char *out, size_t out_cap) {
  const char *auth_b64 = getenv("EDR_PROXY_AUTH_B64");
  const char *auth = getenv("EDR_PROXY_AUTH_BASIC");
  if (!out || out_cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (auth_b64 && auth_b64[0]) {
    snprintf(out, out_cap, "%s", auth_b64);
    return;
  }
  if (auth && auth[0]) {
    (void)b64_encode((const uint8_t *)auth, strlen(auth), out, out_cap);
    return;
  }
  if (url_userinfo && url_userinfo_len > 0u && url_userinfo_len < 192u) {
    (void)b64_encode((const uint8_t *)url_userinfo, url_userinfo_len, out, out_cap);
  }
}

static int b64_value(unsigned char c) {
  if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
  if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
  if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
  if (c == '+') return 62;
  if (c == '/') return 63;
  if (c == '=') return -2;
  return -1;
}

static int b64_decode_alloc(const char *in, uint8_t **out, size_t *out_len) {
  size_t len;
  size_t cap;
  uint8_t *buf;
  size_t o = 0;
  int vals[4];
  int vi = 0;
  if (!in || !out || !out_len) {
    return -1;
  }
  *out = NULL;
  *out_len = 0;
  len = strlen(in);
  cap = (len / 4u + 1u) * 3u + 8u;
  buf = (uint8_t *)malloc(cap);
  if (!buf) {
    return -1;
  }
  for (size_t i = 0; i < len; i++) {
    int v;
    unsigned char c = (unsigned char)in[i];
    if (c == '\r' || c == '\n' || c == ' ' || c == '\t') {
      continue;
    }
    v = b64_value(c);
    if (v < -1) {
      vals[vi++] = v;
    } else if (v >= 0) {
      vals[vi++] = v;
    } else {
      free(buf);
      return -1;
    }
    if (vi == 4) {
      if (o + 3u > cap) {
        free(buf);
        return -1;
      }
      buf[o++] = (uint8_t)((vals[0] << 2) | ((vals[1] & 0x30) >> 4));
      if (vals[2] != -2) {
        buf[o++] = (uint8_t)(((vals[1] & 0x0f) << 4) | ((vals[2] & 0x3c) >> 2));
      }
      if (vals[3] != -2) {
        buf[o++] = (uint8_t)(((vals[2] & 0x03) << 6) | vals[3]);
      }
      vi = 0;
    }
  }
  if (vi != 0) {
    free(buf);
    return -1;
  }
  *out = buf;
  *out_len = o;
  return 0;
}

static size_t pb_varint_len(uint64_t v) {
  size_t n = 1u;
  while (v >= 0x80u) {
    v >>= 7;
    n++;
  }
  return n;
}

static size_t pb_write_varint(uint8_t *out, uint64_t v) {
  size_t n = 0u;
  while (v >= 0x80u) {
    out[n++] = (uint8_t)(v | 0x80u);
    v >>= 7;
  }
  out[n++] = (uint8_t)v;
  return n;
}

static size_t pb_field_len(int field_no, size_t len) {
  return pb_varint_len((uint64_t)((field_no << 3) | 2)) + pb_varint_len((uint64_t)len) + len;
}

static size_t pb_write_bytes(uint8_t *out, int field_no, const void *data, size_t len) {
  size_t n = 0u;
  n += pb_write_varint(out + n, (uint64_t)((field_no << 3) | 2));
  n += pb_write_varint(out + n, (uint64_t)len);
  if (len > 0u && data) {
    memcpy(out + n, data, len);
    n += len;
  }
  return n;
}

static int ci_equals(const char *a, const char *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == '\0' && *b == '\0';
}

static int report_events_v2_should_use(void) {
  runtime_state_lock();
  if (!s_report_events_v2_enabled_cfg) {
    runtime_state_unlock();
    return 0;
  }
  if (ci_equals(s_data_plane_encoding, "json")) {
    runtime_state_unlock();
    return 0;
  }
  runtime_state_unlock();
  return 1;
}

#ifdef EDR_HAVE_ZSTD
static int zstd_read_dict_file(const char *path, uint8_t **out, size_t *out_len) {
  FILE *f;
  long sz;
  uint8_t *buf;
  if (!path || !path[0] || !out || !out_len) {
    return -1;
  }
  *out = NULL;
  *out_len = 0u;
  f = fopen(path, "rb");
  if (!f) {
    return -1;
  }
  if (fseek(f, 0L, SEEK_END) != 0) {
    fclose(f);
    return -1;
  }
  sz = ftell(f);
  if (sz <= 0L || sz > 4L * 1024L * 1024L) {
    fclose(f);
    return -1;
  }
  if (fseek(f, 0L, SEEK_SET) != 0) {
    fclose(f);
    return -1;
  }
  buf = (uint8_t *)malloc((size_t)sz);
  if (!buf) {
    fclose(f);
    return -1;
  }
  if (fread(buf, 1u, (size_t)sz, f) != (size_t)sz) {
    free(buf);
    fclose(f);
    return -1;
  }
  fclose(f);
  *out = buf;
  *out_len = (size_t)sz;
  return 0;
}

static void zstd_load_dict_once(void) {
  const char *path;
  runtime_state_lock();
  if (s_zstd_dict_load_attempted) {
    runtime_state_unlock();
    return;
  }
  s_zstd_dict_load_attempted = 1;
  path = getenv("EDR_ZSTD_DICT_PATH");
  if (!path || !path[0]) {
    path = getenv("EDR_CONTROL_DICT_PATH");
  }
  if (!path || !path[0]) {
    runtime_state_unlock();
    return;
  }
  snprintf(s_zstd_dict_path, sizeof(s_zstd_dict_path), "%s", path);
  if (zstd_read_dict_file(path, &s_zstd_dict, &s_zstd_dict_len) == 0) {
    s_zstd_dict_loaded = 1;
    s_zstd_dict_bytes = (uint64_t)s_zstd_dict_len;
  }
  runtime_state_unlock();
}
#endif

static int zstd_requested_for_data_plane(void) {
  runtime_state_lock();
  int requested = ci_equals(s_data_plane_compression, "zstd") || s_control_zstd;
  runtime_state_unlock();
  return requested;
}

static int maybe_zstd_compress_payload(const uint8_t *raw, size_t raw_len,
                                       uint8_t **out, size_t *out_len,
                                       const char **codec) {
  if (!out || !out_len || !codec) {
    return -1;
  }
  *out = NULL;
  *out_len = 0u;
  *codec = "identity";
  if (!zstd_requested_for_data_plane()) {
    return 0;
  }
#ifdef EDR_HAVE_ZSTD
  {
    size_t bound;
    uint8_t *dst;
    size_t n;
    int level = (int)env_ul_clamped("EDR_ZSTD_LEVEL", 3ul, 1ul, 19ul);
    ZSTD_CCtx *cctx;
    zstd_load_dict_once();
    if (s_zstd_dict && s_zstd_dict_len > 0u) {
      /* Compression is optional. Preserve proven alert delivery using the
       * existing identity codec until the immutable envelope validator owns
       * the configured dictionary. Never weaken inspection or reject an
       * otherwise valid alert merely because this optimization is enabled. */
      return 0;
    }
    bound = ZSTD_compressBound(raw_len);
    dst = (uint8_t *)malloc(bound);
    if (!dst) {
      runtime_state_lock();
      s_zstd_compress_fail++;
      runtime_state_unlock();
      return 0;
    }
    cctx = ZSTD_createCCtx();
    if (!cctx) {
      free(dst);
      runtime_state_lock();
      s_zstd_compress_fail++;
      runtime_state_unlock();
      return 0;
    }
    n = ZSTD_compressCCtx(cctx, dst, bound, raw, raw_len, level);
    ZSTD_freeCCtx(cctx);
    if (ZSTD_isError(n)) {
      free(dst);
      runtime_state_lock();
      s_zstd_compress_fail++;
      runtime_state_unlock();
      return 0;
    }
    *out = dst;
    *out_len = n;
    *codec = "zstd";
    runtime_state_lock();
    s_zstd_compress_ok++;
    s_zstd_raw_bytes += (uint64_t)raw_len;
    s_zstd_wire_bytes += (uint64_t)n;
    runtime_state_unlock();
    return 0;
  }
#else
  runtime_state_lock();
  s_zstd_compress_fail++;
  runtime_state_unlock();
  return 0;
#endif
}

static int build_report_events_v2_envelope(const char *batch_id,
                                           const uint8_t *header12, size_t header_len,
                                           const uint8_t *payload, size_t payload_len,
                                           uint8_t **out, size_t *out_len) {
  const char *version = "edr.transport.envelope.v1";
  const char *codec = "identity";
  size_t raw_len = header_len + payload_len;
  const uint8_t *wire_payload;
  size_t wire_payload_len;
  uint8_t *compressed = NULL;
  size_t compressed_len = 0u;
  size_t cap;
  uint8_t *buf;
  uint8_t *raw;
  size_t n = 0u;
  if (!out || !out_len || !batch_id || !header12 || header_len == 0u || !payload || payload_len == 0u) {
    return -1;
  }
  raw = (uint8_t *)malloc(raw_len);
  if (!raw) {
    return -1;
  }
  memcpy(raw, header12, header_len);
  memcpy(raw + header_len, payload, payload_len);
  if (maybe_zstd_compress_payload(raw, raw_len, &compressed, &compressed_len, &codec) != 0) {
    free(raw);
    return -1;
  }
  wire_payload = compressed ? compressed : raw;
  wire_payload_len = compressed ? compressed_len : raw_len;
  cap = pb_field_len(1, strlen(version)) +
        pb_field_len(2, strlen(s_endpoint)) +
        pb_field_len(3, strlen(batch_id)) +
        pb_field_len(4, strlen(s_agent_ver)) +
        pb_field_len(5, strlen(s_control_dict_ver)) +
        pb_field_len(6, strlen(s_control_schema_ver)) +
        pb_field_len(7, strlen(s_control_profile_id)) +
        pb_field_len(8, strlen(codec)) +
        pb_field_len(9, wire_payload_len) + 32u;
  buf = (uint8_t *)malloc(cap);
  if (!buf) {
    free(compressed);
    free(raw);
    return -1;
  }
  n += pb_write_bytes(buf + n, 1, version, strlen(version));
  n += pb_write_bytes(buf + n, 2, s_endpoint, strlen(s_endpoint));
  n += pb_write_bytes(buf + n, 3, batch_id, strlen(batch_id));
  n += pb_write_bytes(buf + n, 4, s_agent_ver, strlen(s_agent_ver));
  n += pb_write_bytes(buf + n, 5, s_control_dict_ver, strlen(s_control_dict_ver));
  n += pb_write_bytes(buf + n, 6, s_control_schema_ver, strlen(s_control_schema_ver));
  n += pb_write_bytes(buf + n, 7, s_control_profile_id, strlen(s_control_profile_id));
  n += pb_write_bytes(buf + n, 8, codec, strlen(codec));
  n += pb_write_bytes(buf + n, 9, wire_payload, wire_payload_len);
  free(compressed);
  free(raw);
  *out = buf;
  *out_len = n;
  return 0;
}

static void json_escape_buf(char *dst, size_t cap, const char *s) {
  size_t o = 0;
  if (!dst || cap == 0u) {
    return;
  }
  if (!s) {
    s = "";
  }
  for (; *s && o + 2u < cap; s++) {
    unsigned char c = (unsigned char)*s;
    if (c == '"' || c == '\\') {
      dst[o++] = '\\';
      dst[o++] = (char)c;
    } else if (c == '\n') {
      dst[o++] = '\\';
      dst[o++] = 'n';
    } else if (c == '\r') {
      dst[o++] = '\\';
      dst[o++] = 'r';
    } else if (c == '\t') {
      dst[o++] = '\\';
      dst[o++] = 't';
    } else if (c < 0x20u) {
      dst[o++] = ' ';
    } else {
      dst[o++] = (char)c;
    }
  }
  dst[o < cap ? o : cap - 1u] = '\0';
}

static char *json_escape_alloc(const char *s) {
  size_t len = s ? strlen(s) : 0u;
  size_t cap = len * 2u + 32u;
  char *out = (char *)malloc(cap);
  if (!out) {
    return NULL;
  }
  json_escape_buf(out, cap, s ? s : "");
  return out;
}

static int json_get_string(const char *obj, const char *key, char *out, size_t cap) {
  char needle[96];
  const char *p;
  const char *q;
  size_t o = 0;
  if (!obj || !key || !out || cap == 0u) {
    return -1;
  }
  out[0] = '\0';
  snprintf(needle, sizeof(needle), "\"%s\"", key);
  p = strstr(obj, needle);
  if (!p) {
    return -1;
  }
  p += strlen(needle);
  while (*p && isspace((unsigned char)*p)) p++;
  if (*p != ':') {
    return -1;
  }
  p++;
  while (*p && isspace((unsigned char)*p)) p++;
  if (*p != '"') {
    return -1;
  }
  q = p + 1;
  while (*q && o + 1u < cap) {
    char c = *q++;
    if (c == '\\' && *q) {
      char e = *q++;
      if (e == 'n') c = '\n';
      else if (e == 'r') c = '\r';
      else if (e == 't') c = '\t';
      else c = e;
    } else if (c == '"') {
      out[o] = '\0';
      return 0;
    }
    out[o++] = c;
  }
  out[o] = '\0';
  return (*q == '"') ? 0 : -1;
}

static int json_get_bool(const char *obj, const char *key, int *out) {
  char needle[96];
  const char *p;
  if (!obj || !key || !out) {
    return -1;
  }
  snprintf(needle, sizeof(needle), "\"%s\"", key);
  p = strstr(obj, needle);
  if (!p) {
    return -1;
  }
  p += strlen(needle);
  while (*p && isspace((unsigned char)*p)) p++;
  if (*p != ':') {
    return -1;
  }
  p++;
  while (*p && isspace((unsigned char)*p)) p++;
  if (strncmp(p, "true", 4u) == 0) {
    *out = 1;
    return 0;
  }
  if (strncmp(p, "false", 5u) == 0) {
    *out = 0;
    return 0;
  }
  return -1;
}

static int json_get_int64(const char *obj, const char *key, int64_t *out) {
  char needle[96];
  const char *p;
  char *endp = NULL;
  if (!obj || !key || !out) {
    return -1;
  }
  snprintf(needle, sizeof(needle), "\"%s\"", key);
  p = strstr(obj, needle);
  if (!p) {
    return -1;
  }
  p += strlen(needle);
  while (*p && isspace((unsigned char)*p)) p++;
  if (*p != ':') {
    return -1;
  }
  p++;
  while (*p && (isspace((unsigned char)*p) || *p == '"')) p++;
  *out = (int64_t)strtoll(p, &endp, 10);
  return (endp && endp != p) ? 0 : -1;
}

static int is_local_or_private_host(const char *host) {
  if (!host || !host[0]) {
    return 0;
  }
  if (strcmp(host, "localhost") == 0 || strcmp(host, "127.0.0.1") == 0 || strcmp(host, "::1") == 0) {
    return 1;
  }
  if (strncmp(host, "10.", 3u) == 0 || strncmp(host, "192.168.", 8u) == 0) {
    return 1;
  }
  if (strncmp(host, "172.", 4u) == 0) {
    int b = atoi(host + 4);
    if (b >= 16 && b <= 31) {
      return 1;
    }
  }
  return 0;
}

static int parse_url(const char *url, char *host, size_t host_cap, char *path, size_t path_cap,
                     int *out_port, int *out_https) {
  const char *p = NULL;
  const char *slash = NULL;
  const char *colon = NULL;
  size_t host_len = 0;
  if (!url || !host || !path || !out_port || !out_https) {
    return -1;
  }
  *out_https = 0;
  *out_port = 80;
  if (strncmp(url, "https://", 8u) == 0) {
    p = url + 8u;
    *out_https = 1;
    *out_port = 443;
  } else if (strncmp(url, "http://", 7u) == 0) {
    p = url + 7u;
  } else {
    return -1;
  }
  slash = strchr(p, '/');
  colon = strchr(p, ':');
  if (colon && (!slash || colon < slash)) {
    host_len = (size_t)(colon - p);
    if (host_len == 0u || host_len >= host_cap) {
      return -1;
    }
    memcpy(host, p, host_len);
    host[host_len] = '\0';
    *out_port = atoi(colon + 1);
  } else {
    host_len = slash ? (size_t)(slash - p) : strlen(p);
    if (host_len == 0u || host_len >= host_cap) {
      return -1;
    }
    memcpy(host, p, host_len);
    host[host_len] = '\0';
  }
  snprintf(path, path_cap, "%s", slash ? slash : "/");
  if (*out_port <= 0 || *out_port > 65535) {
    return -1;
  }
  return 0;
}

typedef struct {
  int active;
  char url[512];
  char host[256];
  char auth_b64[256];
  int port;
} EdrProxyRoute;

static int ascii_eq_ci(const char *a, const char *b) {
  if (!a || !b) {
    return 0;
  }
  while (*a && *b) {
    if (tolower((unsigned char)*a) != tolower((unsigned char)*b)) {
      return 0;
    }
    a++;
    b++;
  }
  return *a == 0 && *b == 0;
}

#ifdef EDR_HAVE_CURL_HTTP2
static int ascii_contains_ci(const char *s, const char *needle) {
  size_t nlen;
  if (!s || !needle) {
    return 0;
  }
  nlen = strlen(needle);
  if (nlen == 0u) {
    return 1;
  }
  for (; *s; ++s) {
    size_t i;
    for (i = 0u; i < nlen; ++i) {
      if (!s[i] || tolower((unsigned char)s[i]) != tolower((unsigned char)needle[i])) {
        break;
      }
    }
    if (i == nlen) {
      return 1;
    }
  }
  return 0;
}
#endif

static void set_proxy_status(const char *status, const char *active_url) {
  runtime_state_lock();
  snprintf(s_proxy_status, sizeof(s_proxy_status), "%s", status ? status : "");
  if (active_url && active_url[0]) {
    snprintf(s_proxy_url_active, sizeof(s_proxy_url_active), "%s", active_url);
  } else {
    s_proxy_url_active[0] = '\0';
  }
  runtime_state_unlock();
}

static int host_suffix_match_ci(const char *host, const char *suffix) {
  size_t hl;
  size_t sl;
  if (!host || !suffix || !host[0] || !suffix[0]) {
    return 0;
  }
  while (*suffix == '.') {
    suffix++;
  }
  hl = strlen(host);
  sl = strlen(suffix);
  if (sl == 0u || sl > hl) {
    return 0;
  }
  if (!ascii_eq_ci(host + hl - sl, suffix)) {
    return 0;
  }
  return hl == sl || host[hl - sl - 1u] == '.';
}

static int no_proxy_matches(const char *host) {
  const char *np = getenv("NO_PROXY");
  char buf[1024];
  char *p;
  if (!np || !np[0]) {
    np = getenv("no_proxy");
  }
  if (!np || !np[0] || !host || !host[0]) {
    return 0;
  }
  snprintf(buf, sizeof(buf), "%s", np);
  p = buf;
  while (*p) {
    char *tok = p;
    char *end;
    while (*p && *p != ',') {
      p++;
    }
    if (*p == ',') {
      *p++ = '\0';
    }
    while (*tok && isspace((unsigned char)*tok)) {
      tok++;
    }
    end = tok + strlen(tok);
    {
      while (end > tok && isspace((unsigned char)end[-1])) {
        *--end = '\0';
      }
    }
    if (strcmp(tok, "*") == 0 || ascii_eq_ci(tok, host) || host_suffix_match_ci(host, tok)) {
      return 1;
    }
  }
  return 0;
}

static const char *proxy_env_for_scheme(int https) {
  const char *v = NULL;
  if (https) {
    v = getenv("EDR_HTTPS_PROXY");
    if (!v || !v[0]) v = getenv("HTTPS_PROXY");
    if (!v || !v[0]) v = getenv("https_proxy");
  }
  if (!v || !v[0]) v = getenv("EDR_HTTP_PROXY");
  if (!v || !v[0]) v = getenv("HTTP_PROXY");
  if (!v || !v[0]) v = getenv("http_proxy");
  if (!v || !v[0]) v = getenv("ALL_PROXY");
  if (!v || !v[0]) v = getenv("all_proxy");
  return (v && v[0]) ? v : NULL;
}

#ifdef _WIN32
static int proxy_server_pick(const char *server, int https, char *out, size_t cap) {
  char buf[1024];
  char *p;
  const char *want = https ? "https=" : "http=";
  if (!server || !server[0] || !out || cap == 0u) {
    return -1;
  }
  snprintf(buf, sizeof(buf), "%s", server);
  p = buf;
  while (*p) {
    char *tok = p;
    char *end;
    while (*p && *p != ';') p++;
    if (*p == ';') *p++ = '\0';
    while (*tok && isspace((unsigned char)*tok)) tok++;
    end = tok + strlen(tok);
    while (end > tok && isspace((unsigned char)end[-1])) *--end = '\0';
    if (strncmp(tok, want, strlen(want)) == 0) {
      tok += strlen(want);
      snprintf(out, cap, "%s%s", strstr(tok, "://") ? "" : "http://", tok);
      return 0;
    }
  }
  if (!strchr(server, '=')) {
    snprintf(out, cap, "%s%s", strstr(server, "://") ? "" : "http://", server);
    return 0;
  }
  return -1;
}

static int wininet_proxy_for_scheme(int https, char *out, size_t cap) {
  DWORD enable = 0;
  DWORD enable_sz = sizeof(enable);
  char proxy_server[1024];
  DWORD proxy_sz = sizeof(proxy_server);
  char auto_config[1024];
  DWORD auto_sz = sizeof(auto_config);
  if (!out || cap == 0u) {
    return -1;
  }
  out[0] = '\0';
  proxy_server[0] = '\0';
  auto_config[0] = '\0';
  if (RegGetValueA(HKEY_CURRENT_USER,
                   "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                   "ProxyEnable", RRF_RT_REG_DWORD, NULL, &enable, &enable_sz) != ERROR_SUCCESS ||
      enable == 0) {
    if (RegGetValueA(HKEY_CURRENT_USER,
                     "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                     "AutoConfigURL", RRF_RT_REG_SZ, NULL, auto_config, &auto_sz) == ERROR_SUCCESS &&
        auto_config[0]) {
      return -2;
    }
    return -1;
  }
  if (RegGetValueA(HKEY_CURRENT_USER,
                   "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings",
                   "ProxyServer", RRF_RT_REG_SZ, NULL, proxy_server, &proxy_sz) != ERROR_SUCCESS ||
      !proxy_server[0]) {
    return -1;
  }
  return proxy_server_pick(proxy_server, https, out, cap);
}
#endif

static int parse_proxy_url(const char *url, EdrProxyRoute *out) {
  const char *p;
  const char *slash;
  const char *at;
  const char *colon;
  size_t host_len;
  if (!url || !url[0] || !out) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  if (strncmp(url, "http://", 7u) == 0) {
    p = url + 7u;
    out->port = 80;
  } else {
    return -1;
  }
  slash = strchr(p, '/');
  at = strchr(p, '@');
  if (at && (!slash || at < slash)) {
    size_t cred_len = (size_t)(at - p);
    proxy_auth_b64_from_config(p, cred_len, out->auth_b64, sizeof(out->auth_b64));
    p = at + 1;
  } else {
    proxy_auth_b64_from_config(NULL, 0u, out->auth_b64, sizeof(out->auth_b64));
  }
  slash = strchr(p, '/');
  colon = strchr(p, ':');
  if (colon && (!slash || colon < slash)) {
    host_len = (size_t)(colon - p);
    out->port = atoi(colon + 1);
  } else {
    host_len = slash ? (size_t)(slash - p) : strlen(p);
  }
  if (host_len == 0u || host_len >= sizeof(out->host) || out->port <= 0 || out->port > 65535) {
    return -1;
  }
  memcpy(out->host, p, host_len);
  out->host[host_len] = '\0';
  snprintf(out->url, sizeof(out->url), "http://%s:%d", out->host, out->port);
  out->active = 1;
  return 0;
}

static int resolve_proxy_route(int https, const char *host, EdrProxyRoute *out) {
  const char *mode = s_proxy_mode[0] ? s_proxy_mode : "auto";
  const char *url = NULL;
  if (!out) {
    return 0;
  }
  memset(out, 0, sizeof(*out));
  if (ascii_eq_ci(mode, "off") || ascii_eq_ci(mode, "none") || ascii_eq_ci(mode, "direct")) {
    set_proxy_status("disabled", NULL);
    return 0;
  }
  if (host && no_proxy_matches(host)) {
    set_proxy_status("bypass:no_proxy", NULL);
    return 0;
  }
  if (s_proxy_url_cfg[0]) {
    url = s_proxy_url_cfg;
  } else if (ascii_eq_ci(mode, "auto") || ascii_eq_ci(mode, "wpad")) {
    url = proxy_env_for_scheme(https);
#ifdef _WIN32
    if (!url || !url[0]) {
      static char win_proxy_url[512];
      int wr = wininet_proxy_for_scheme(https, win_proxy_url, sizeof(win_proxy_url));
      if (wr == 0) {
        url = win_proxy_url;
      } else if (wr == -2) {
        set_proxy_status("auto:pac_unsupported", NULL);
        return 0;
      }
    }
#endif
  }
  if (!url || !url[0]) {
    set_proxy_status(ascii_eq_ci(mode, "explicit") ? "explicit:missing" : "auto:none", NULL);
    return 0;
  }
  if (parse_proxy_url(url, out) != 0) {
    set_proxy_status("invalid", NULL);
    return ascii_eq_ci(mode, "explicit") ? -1 : 0;
  }
  set_proxy_status(s_proxy_url_cfg[0] ? "explicit" :
#ifdef _WIN32
                   (url && strstr(url, "://") ? "auto" : "auto:wininet"),
#else
                   "auto:env",
#endif
                   out->url);
  return 0;
}

static int net_init(void) {
#ifdef _WIN32
  static int started = 0;
  WSADATA w;
  if (started) {
    return 0;
  }
  {
    int rc = WSAStartup(MAKEWORD(2, 2), &w);
    if (rc == 0) {
      started = 1;
    }
    return rc;
  }
#else
  return 0;
#endif
}

static void net_done(void) {
#ifdef _WIN32
  /* Keep Winsock initialized for persistent HTTP/WebSocket connections. */
#endif
}

static void close_fd(EdrSocket fd) {
#ifdef _WIN32
  closesocket(fd);
#else
  close(fd);
#endif
}

static void socket_enable_keepalive(EdrSocket fd);

static int tcp_connect_host(const char *host, int port, EdrSocket *out_fd) {
  struct addrinfo hints;
  struct addrinfo *res = NULL;
  struct addrinfo *rp = NULL;
  char portstr[16];
  EdrSocket fd = EDR_SOCKET_INVALID;
  int timeout_ms = (int)env_ul_clamped("EDR_HTTP_CONNECT_TIMEOUT_MS", 3000ul,
                                      500ul, 30000ul);
  memset(&hints, 0, sizeof(hints));
  hints.ai_socktype = SOCK_STREAM;
  hints.ai_family = AF_UNSPEC;
  snprintf(portstr, sizeof(portstr), "%d", port);
  if (getaddrinfo(host, portstr, &hints, &res) != 0 || !res) {
    return -1;
  }
  for (rp = res; rp; rp = rp->ai_next) {
#ifdef _WIN32
    fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
#else
    fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
#endif
    if (fd == EDR_SOCKET_INVALID) {
      continue;
    }
    if (socket_connect_with_timeout(fd, rp->ai_addr, (int)rp->ai_addrlen,
                                    timeout_ms) == 0) {
      break;
    }
    close_fd(fd);
    fd = EDR_SOCKET_INVALID;
  }
  freeaddrinfo(res);
  if (fd == EDR_SOCKET_INVALID) {
    return -1;
  }
  socket_enable_keepalive(fd);
  *out_fd = fd;
  return 0;
}

static void socket_set_timeout_ms(EdrSocket fd, int ms) {
  if (fd == EDR_SOCKET_INVALID || ms <= 0) {
    return;
  }
#ifdef _WIN32
  DWORD tv = (DWORD)ms;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof(tv));
#else
  struct timeval tv;
  tv.tv_sec = ms / 1000;
  tv.tv_usec = (ms % 1000) * 1000;
  (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
  (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

static void socket_enable_keepalive(EdrSocket fd) {
  if (fd == EDR_SOCKET_INVALID) {
    return;
  }
#ifdef _WIN32
  {
    BOOL on = TRUE;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, (const char *)&on, sizeof(on));
  }
#else
  {
    int on = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
  }
#endif
}

static int write_all_plain(EdrSocket fd, const char *p, size_t n) {
  size_t off = 0;
  while (off < n) {
#ifdef _WIN32
    int w = send(fd, p + off, (int)(n - off), 0);
#else
    ssize_t w = send(fd, p + off, n - off, 0);
#endif
    if (w <= 0) {
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

static int read_status_plain(EdrSocket fd) {
  char buf[256];
#ifdef _WIN32
  int n = recv(fd, buf, (int)sizeof(buf) - 1, 0);
#else
  ssize_t n = recv(fd, buf, sizeof(buf) - 1, 0);
#endif
  if (n <= 0) {
    return -1;
  }
  buf[n] = '\0';
  return (strncmp(buf, "HTTP/1.1 2", 10u) == 0 || strncmp(buf, "HTTP/1.0 2", 10u) == 0) ? 0 : -1;
}

static int tcp_connect_http_route(const char *host, int port, int https, EdrSocket *out_fd) {
  EdrProxyRoute proxy;
  char req[512];
  int rn;
  if (!out_fd) {
    return -1;
  }
  *out_fd = EDR_SOCKET_INVALID;
  if (resolve_proxy_route(https, host, &proxy) != 0) {
    runtime_failure("proxy configuration invalid");
    return -1;
  }
  if (!proxy.active) {
    return tcp_connect_host(host, port, out_fd);
  }
  if (!https) {
    runtime_failure("http proxy only supports HTTPS CONNECT in this build");
    return -1;
  }
  if (tcp_connect_host(proxy.host, proxy.port, out_fd) != 0) {
    runtime_failure("proxy tcp connect failed");
    return -1;
  }
  rn = snprintf(req, sizeof(req),
                "CONNECT %s:%d HTTP/1.1\r\n"
                "Host: %s:%d\r\n"
                "Proxy-Connection: Keep-Alive\r\n",
                host, port, host, port);
  if (rn <= 0 || (size_t)rn >= sizeof(req)) {
    runtime_failure("proxy CONNECT request build failed");
    close_fd(*out_fd);
    *out_fd = EDR_SOCKET_INVALID;
    return -1;
  }
  if (proxy.auth_b64[0]) {
    size_t used = (size_t)rn;
    int an = snprintf(req + used, sizeof(req) - used,
                      "Proxy-Authorization: Basic %s\r\n", proxy.auth_b64);
    if (an <= 0 || (size_t)an >= sizeof(req) - used) {
      runtime_failure("proxy auth header build failed");
      close_fd(*out_fd);
      *out_fd = EDR_SOCKET_INVALID;
      return -1;
    }
    rn += an;
  }
  {
    size_t used = (size_t)rn;
    int en = snprintf(req + used, sizeof(req) - used, "\r\n");
    if (en <= 0 || (size_t)en >= sizeof(req) - used) {
      runtime_failure("proxy CONNECT request build failed");
      close_fd(*out_fd);
      *out_fd = EDR_SOCKET_INVALID;
      return -1;
    }
    rn += en;
  }
  if (write_all_plain(*out_fd, req, (size_t)rn) != 0 ||
      read_status_plain(*out_fd) != 0) {
    runtime_failure("proxy CONNECT failed");
    close_fd(*out_fd);
    *out_fd = EDR_SOCKET_INVALID;
    return -1;
  }
  return 0;
}

static int append_signature_headers(char *req, size_t cap, size_t used,
                                    const char *method, const char *path,
                                    const char *body, size_t body_len) {
  char sig_headers[1024];
  int n;
  if (used >= cap) {
    return -1;
  }
  if (body_len > 0u && !body) {
    return (int)used;
  }
  if (edr_reqsig_build_headers(&s_request_signing, method, path, s_endpoint,
                                (const uint8_t *)(body ? body : ""), body ? body_len : 0u,
                                unix_ms_now(), sig_headers, sizeof(sig_headers)) != 0) {
    return -1;
  }
  if (!sig_headers[0]) {
    return (int)used;
  }
  n = snprintf(req + used, cap - used, "%s", sig_headers);
  if (n <= 0 || (size_t)n >= cap - used) {
    return -1;
  }
  return (int)(used + (size_t)n);
}

static int append_common_headers(char *req, size_t cap, size_t used) {
  int n;
  if (used >= cap) {
    return -1;
  }
  n = snprintf(req + used, cap - used,
		               "X-Tenant-ID: %s\r\n"
		               "X-Endpoint-ID: %s\r\n"
		               "X-EDR-Suppression-Contract: " EDR_DETECTION_SUPPRESSION_CONTRACT "\r\n"
                       "X-EDR-P0-IR-Schema: %u\r\n"
		               "X-User-ID: %s\r\n"
		               "X-Permission-Set: telemetry:write,endpoint:attack_surface_report\r\n",
	               s_tenant[0] ? s_tenant : "demo-tenant",
	               s_endpoint[0] ? s_endpoint : "",
                       (unsigned)EDR_P0_RULE_IR_SCHEMA_VERSION,
	               s_user[0] ? s_user : "edr-agent");
  if (n <= 0 || (size_t)n >= cap - used) {
    return -1;
  }
  used += (size_t)n;
  if (s_bearer[0]) {
    n = snprintf(req + used, cap - used, "Authorization: Bearer %s\r\n", s_bearer);
    if (n <= 0 || (size_t)n >= cap - used) {
      return -1;
    }
    used += (size_t)n;
  }
  return (int)used;
}

static int append_request_headers(char *req, size_t cap, const char *method, const char *path,
                                  const char *host, const char *content_type,
                                  const char *body, size_t body_len) {
  EdrHttpRequestAttemptSpec spec;
  memset(&spec, 0, sizeof(spec));
  spec.signing = &s_request_signing;
  spec.method = method;
  spec.path = path;
  spec.host = host;
  spec.content_type = content_type;
  spec.body = body;
  spec.body_len = body_len;
  spec.tenant_id = s_tenant;
  spec.endpoint_id = s_endpoint;
  spec.user_id = s_user;
  spec.bearer_token = s_bearer;
  spec.permission_set = "telemetry:write,endpoint:attack_surface_report";
  spec.keepalive = http_keepalive_enabled();
  spec.alert_file_metadata = alert_file_metadata_delivery_header(method, path);
  spec.evidence_cache_policy = evidence_cache_policy_header(method, path);
  return edr_http_build_request_headers(&spec, unix_ms_now(), req, cap);
}

static int append_request_headers_hash(char *req, size_t cap, const char *method,
                                       const char *path, const char *host,
                                       const char *content_type, size_t body_len,
                                       const char *content_sha256_hex) {
  char sig_headers[1024];
  int n = snprintf(req, cap, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, path, host);
  if (n <= 0 || (size_t)n >= cap) return -1;
  size_t used = (size_t)n;
  if (content_type && content_type[0]) {
    n = snprintf(req + used, cap - used, "Content-Type: %s\r\n", content_type);
    if (n <= 0 || (size_t)n >= cap - used) return -1;
    used += (size_t)n;
  }
  n = snprintf(req + used, cap - used, "Content-Length: %zu\r\n", body_len);
  if (n <= 0 || (size_t)n >= cap - used) return -1;
  used += (size_t)n;
  n = append_common_headers(req, cap, used);
  if (n <= 0) return -1;
  used = (size_t)n;
  if (edr_reqsig_build_headers_from_hash(&s_request_signing, method, path, s_endpoint,
                                         content_sha256_hex, unix_ms_now(),
                                         sig_headers, sizeof(sig_headers)) != 0) {
    return -1;
  }
  if (sig_headers[0]) {
    n = snprintf(req + used, cap - used, "%s", sig_headers);
    if (n <= 0 || (size_t)n >= cap - used) return -1;
    used += (size_t)n;
  }
  n = snprintf(req + used, cap - used, "Connection: close\r\n\r\n");
  if (n <= 0 || (size_t)n >= cap - used) return -1;
  return (int)(used + (size_t)n);
}

static int ascii_starts_ci(const char *s, const char *prefix) {
  if (!s || !prefix) return 0;
  while (*prefix) {
    if (tolower((unsigned char)*s) != tolower((unsigned char)*prefix)) return 0;
    s++;
    prefix++;
  }
  return 1;
}

static const char *ascii_find_ci(const char *hay, const char *needle) {
  size_t nl;
  if (!hay || !needle || !needle[0]) return NULL;
  nl = strlen(needle);
  for (const char *p = hay; *p; p++) {
    size_t i;
    for (i = 0; i < nl; i++) {
      if (!p[i] || tolower((unsigned char)p[i]) != tolower((unsigned char)needle[i])) break;
    }
    if (i == nl) return p;
  }
  return NULL;
}

static long parse_content_length_header(const char *headers) {
  const char *p = ascii_find_ci(headers, "\r\ncontent-length:");
  char *endp = NULL;
  if (!p && ascii_starts_ci(headers, "content-length:")) {
    p = headers;
  }
  if (!p) return -1;
  p = strchr(p, ':');
  if (!p) return -1;
  p++;
  while (*p && isspace((unsigned char)*p)) p++;
  {
    long v = strtol(p, &endp, 10);
    return (endp && endp != p && v >= 0) ? v : -1;
  }
}

static int headers_connection_close(const char *headers) {
  /* HTTP/1.0 responses do not participate in the native keepalive pool. */
  if (ascii_starts_ci(headers, "HTTP/1.0 ")) return 1;
  const char *p = ascii_find_ci(headers, "\r\nconnection:");
  if (!p && ascii_starts_ci(headers, "connection:")) p = headers;
  if (!p) return 0;
  return ascii_find_ci(p, "close") != NULL;
}

static int headers_chunked(const char *headers) {
  const char *p = ascii_find_ci(headers, "\r\ntransfer-encoding:");
  if (!p && ascii_starts_ci(headers, "transfer-encoding:")) p = headers;
  if (!p) return 0;
  return ascii_find_ci(p, "chunked") != NULL;
}

static void copy_header_value(const char *headers, const char *name, char *out, size_t cap) {
  char needle[128];
  const char *p;
  size_t name_len;
  if (!headers || !name || !out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  name_len = strlen(name);
  if (name_len == 0u || name_len + 4u >= sizeof(needle)) {
    return;
  }
  snprintf(needle, sizeof(needle), "\r\n%s:", name);
  p = ascii_find_ci(headers, needle);
  if (p) {
    p += 2u + name_len + 1u;
  } else if (ascii_starts_ci(headers, name) && headers[name_len] == ':') {
    p = headers + name_len + 1u;
  } else {
    return;
  }
  while (*p == ' ' || *p == '\t') {
    p++;
  }
  size_t n = 0;
  while (p[n] && p[n] != '\r' && p[n] != '\n' && n + 1u < cap) {
    out[n] = p[n];
    n++;
  }
  out[n] = '\0';
}

static void copy_status_line(const char *headers, char *out, size_t cap) {
  size_t n = 0u;
  if (!out || cap == 0u) {
    return;
  }
  out[0] = '\0';
  if (!headers) {
    return;
  }
  while (headers[n] && headers[n] != '\r' && headers[n] != '\n' && n + 1u < cap) {
    out[n] = headers[n];
    n++;
  }
  out[n] = '\0';
}

static void parse_agent_config_headers(const char *headers, EdrAgentConfigHeaders *out) {
  if (!out) {
    return;
  }
  memset(out, 0, sizeof(*out));
  copy_header_value(headers, "X-Rules-Version", out->policy_version, sizeof(out->policy_version));
  copy_header_value(headers, "X-Agent-Config-Hash", out->config_hash, sizeof(out->config_hash));
  copy_header_value(headers, "X-Agent-Config-Sequence", out->sequence, sizeof(out->sequence));
  copy_header_value(headers, "X-Agent-Config-Previous-Hash", out->previous_hash, sizeof(out->previous_hash));
  copy_header_value(headers, "X-Agent-Config-Signing-Key", out->signing_key_id, sizeof(out->signing_key_id));
  copy_header_value(headers, "X-Agent-Config-Signature", out->signature, sizeof(out->signature));
  copy_header_value(headers, "X-Agent-Config-Nonce", out->nonce, sizeof(out->nonce));
  copy_header_value(headers, "X-Agent-Config-Expires-At", out->expires_at, sizeof(out->expires_at));
  copy_header_value(headers, "X-Agent-Config-Signed-Payload", out->signed_payload_b64, sizeof(out->signed_payload_b64));
  copy_header_value(headers, "X-Agent-Config-Rollout-ID", out->rollout_id, sizeof(out->rollout_id));
  copy_header_value(headers, "X-Agent-Config-Rollout-Stage", out->rollout_stage, sizeof(out->rollout_stage));
  copy_header_value(headers, "X-Agent-Config-Rollout-Bucket", out->rollout_bucket, sizeof(out->rollout_bucket));
  copy_header_value(headers, "X-Agent-Config-Rollout-Percent", out->rollout_percent, sizeof(out->rollout_percent));
}

static void append_body_copy(char *body, size_t body_cap, size_t *body_used,
                             const char *src, size_t src_len) {
  size_t copy;
  if (!body || body_cap == 0u || !body_used || !src || src_len == 0u) return;
  if (*body_used >= body_cap - 1u) return;
  copy = src_len;
  if (copy > body_cap - 1u - *body_used) copy = body_cap - 1u - *body_used;
  memcpy(body + *body_used, src, copy);
  *body_used += copy;
  body[*body_used] = '\0';
}

static EdrHttpAttemptOutcome read_http_response_from_recv(
    int (*recvfn)(void *ctx, char *buf, int cap), void *ctx,
    char *body, size_t body_cap, int *out_reusable) {
  char buf[8192];
  size_t used = 0;
  size_t header_len = 0;
  size_t body_used = 0;
  long content_len = -1;
  int status_code = 0;
  int reusable = 0;
  if (body && body_cap > 0u) body[0] = '\0';
  if (out_reusable) *out_reusable = 0;
  for (;;) {
    int n;
    if (used >= sizeof(buf) - 1u) return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    n = recvfn(ctx, buf + used, (int)(sizeof(buf) - 1u - used));
    if (n <= 0) return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    used += (size_t)n;
    buf[used] = '\0';
    {
      char *hdr = strstr(buf, "\r\n\r\n");
      if (!hdr) continue;
      header_len = (size_t)(hdr + 4 - buf);
      status_code = edr_http_status_code_from_line(buf);
      /* Bind retry classification to this response, even if its body is
       * interrupted. Never carry a previous local denial into a new reply. */
      if (status_code > 0 && (status_code < 200 || status_code >= 300)) {
        char status_message[48];
        snprintf(status_message, sizeof(status_message),
                 "http request failed status=%d", status_code);
        /* Preserve native_request_ex's once-per-failure-streak accounting.
         * Reclassifying a reply must not accelerate the circuit breaker. */
        runtime_state_lock();
        int first_error = !s_last_error[0];
        if (!first_error)
          snprintf(s_last_error, sizeof(s_last_error), "%s", status_message);
        runtime_state_unlock();
        if (first_error) runtime_failure(status_message);
      }
      content_len = parse_content_length_header(buf);
      reusable = status_code >= 200 && status_code < 300 && content_len >= 0 &&
                 !headers_connection_close(buf) && !headers_chunked(buf);
      if (used > header_len) {
        append_body_copy(body, body_cap, &body_used, buf + header_len, used - header_len);
      }
      break;
    }
  }
  if (content_len >= 0) {
    while ((long)(used - header_len) < content_len) {
      char tmp[4096];
      size_t got = used - header_len;
      long remain = content_len - (long)got;
      int want = remain > (long)sizeof(tmp) ? (int)sizeof(tmp) : (int)remain;
      int n = recvfn(ctx, tmp, want);
      if (n <= 0) {
        return edr_http_classify_response(status_code, 0);
      }
      used += (size_t)n;
      append_body_copy(body, body_cap, &body_used, tmp, (size_t)n);
    }
  } else {
    reusable = 0;
  }
  if (out_reusable) *out_reusable = reusable;
  return edr_http_classify_response(status_code, 1);
}

static int write_response_chunk_to_file(FILE *f, size_t *written, size_t max_bytes,
                                        const char *src, size_t src_len) {
  if (!f || !written || !src || src_len == 0u) {
    return 0;
  }
  if (*written > max_bytes || src_len > max_bytes - *written) {
    runtime_failure("http get response too large");
    return -1;
  }
  if (fwrite(src, 1u, src_len, f) != src_len) {
    runtime_failure("http get output write failed");
    return -1;
  }
  *written += src_len;
  return 0;
}

static EdrHttpAttemptOutcome read_http_response_to_file_from_recv(
    int (*recvfn)(void *ctx, char *buf, int cap), void *ctx,
    FILE *out, size_t max_bytes, int *out_reusable,
    EdrAgentConfigHeaders *out_agent_config, int allow_not_modified,
    int *out_not_modified) {
  char buf[8192];
  size_t used = 0;
  size_t header_len = 0;
  size_t written = 0;
  long content_len = -1;
  int status_code = 0;
  int reusable = 0;
  if (out_reusable) *out_reusable = 0;
  if (out_not_modified) *out_not_modified = 0;
  if (!out || max_bytes == 0u) return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
  for (;;) {
    int n;
    if (used >= sizeof(buf) - 1u) return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    n = recvfn(ctx, buf + used, (int)(sizeof(buf) - 1u - used));
    if (n <= 0) return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    used += (size_t)n;
    buf[used] = '\0';
    {
      char *hdr = strstr(buf, "\r\n\r\n");
      if (!hdr) continue;
      header_len = (size_t)(hdr + 4 - buf);
      status_code = edr_http_status_code_from_line(buf);
      content_len = parse_content_length_header(buf);
      reusable = status_code >= 200 && status_code < 300 && content_len >= 0 &&
                 !headers_connection_close(buf) && !headers_chunked(buf);
      if (status_code == 304 && allow_not_modified && out_agent_config && out_not_modified) {
        parse_agent_config_headers(buf, out_agent_config);
        *out_not_modified = 1;
        /* 304 has no message body, even when Content-Length describes the
         * selected representation. Do not read it or poison a reused socket. */
        if (out_reusable) *out_reusable = !headers_connection_close(buf);
        return EDR_HTTP_ATTEMPT_SUCCESS;
      }
      if (status_code >= 200 && status_code < 300) {
        parse_agent_config_headers(buf, out_agent_config);
      }
      if (status_code < 200 || status_code >= 300) {
        char line[96];
        char msg[140];
        copy_status_line(buf, line, sizeof(line));
        snprintf(msg, sizeof(msg), "http get status: %s", line[0] ? line : "non-2xx");
        runtime_failure(msg);
        return status_code > 0
                   ? EDR_HTTP_ATTEMPT_RESPONSE_FAILURE
                   : EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
      }
      if (headers_chunked(buf)) {
        runtime_failure("http get chunked response unsupported");
        return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
      }
      if (content_len < 0) {
        runtime_failure("http get missing content-length");
        return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
      }
      if ((unsigned long)content_len > (unsigned long)max_bytes) {
        runtime_failure("http get response too large");
        return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
      }
      if (used > header_len &&
          write_response_chunk_to_file(out, &written, max_bytes, buf + header_len, used - header_len) != 0) {
        return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
      }
      break;
    }
  }
  while ((long)written < content_len) {
    char tmp[4096];
    long remain = content_len - (long)written;
    int want = remain > (long)sizeof(tmp) ? (int)sizeof(tmp) : (int)remain;
    int n = recvfn(ctx, tmp, want);
    if (n <= 0) return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    if (write_response_chunk_to_file(out, &written, max_bytes, tmp, (size_t)n) != 0) {
      return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
    }
  }
  if (out_reusable) *out_reusable = reusable;
  return EDR_HTTP_ATTEMPT_SUCCESS;
}

#ifdef EDR_HAVE_OPENSSL_HTTP
static int write_all_ssl(SSL *ssl, const char *p, size_t n) {
  size_t off = 0;
  while (off < n) {
    int w = SSL_write(ssl, p + off, (int)(n - off));
    if (w <= 0) {
      return -1;
    }
    off += (size_t)w;
  }
  return 0;
}

static SSL_CTX *new_https_ctx(void) {
  SSL_CTX *ctx;
  OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS | OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);
  ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx) {
    runtime_failure_openssl("https ssl ctx failed");
    return NULL;
  }
  {
    const char *cafile = getenv("EDR_INGEST_HTTPS_CA_FILE");
    if (!cafile || !cafile[0]) {
      cafile = s_ca_file;
    }
    if (cafile && cafile[0]) {
      if (SSL_CTX_load_verify_locations(ctx, cafile, NULL) != 1) {
        runtime_failure_openssl("https ca load failed");
        SSL_CTX_free(ctx);
        return NULL;
      }
    } else {
#ifdef _WIN32
      int loaded = 0;
      X509_STORE *store = SSL_CTX_get_cert_store(ctx);
      if (store) {
        static const DWORD kStoreLocations[2] = {
          CERT_SYSTEM_STORE_LOCAL_MACHINE,
          CERT_SYSTEM_STORE_CURRENT_USER
        };
        for (size_t i = 0; i < 2; ++i) {
          HCERTSTORE win_store = CertOpenStore(
              CERT_STORE_PROV_SYSTEM_W, 0, 0, kStoreLocations[i], L"ROOT");
          if (!win_store) continue;
          PCCERT_CONTEXT cert_ctx = NULL;
          while ((cert_ctx = CertEnumCertificatesInStore(win_store, cert_ctx)) != NULL) {
            const unsigned char *p = cert_ctx->pbCertEncoded;
            X509 *x509 = d2i_X509(NULL, &p, (long)cert_ctx->cbCertEncoded);
            if (!x509) continue;
            if (X509_STORE_add_cert(store, x509) == 1) {
              loaded++;
            } else {
              unsigned long err = ERR_peek_last_error();
              if (ERR_GET_REASON(err) == X509_R_CERT_ALREADY_IN_HASH_TABLE) {
                ERR_clear_error();
              }
            }
            X509_free(x509);
          }
          CertCloseStore(win_store, 0);
        }
      }
      if (loaded == 0 && SSL_CTX_set_default_verify_paths(ctx) != 1) {
        runtime_failure_openssl("https default ca load failed");
        SSL_CTX_free(ctx);
        return NULL;
      }
#else
      if (SSL_CTX_set_default_verify_paths(ctx) != 1) {
        runtime_failure_openssl("https default ca load failed");
        SSL_CTX_free(ctx);
        return NULL;
      }
#endif
    }
  }
  if (s_client_cert_file[0] && s_client_key_file[0]) {
    if (SSL_CTX_use_certificate_file(ctx, s_client_cert_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, s_client_key_file, SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
      runtime_failure("https client certificate load failed");
      SSL_CTX_free(ctx);
      return NULL;
    }
  }
  SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
  return ctx;
}

static int https_set_peer_identity(SSL *ssl, const char *host) {
  unsigned char address[16];
  int literal = inet_pton(AF_INET, host, address) == 1 || inet_pton(AF_INET6, host, address) == 1;
  int ok = literal ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), host) : SSL_set1_host(ssl, host);
  if (ok != 1) {
    runtime_failure("https certificate peer identity configuration failed");
    return 0;
  }
  return 1;
}
#endif

static int http_socket_recv_adapter(void *ctx, char *buf, int cap) {
  EdrHttpConn *c = (EdrHttpConn *)ctx;
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (c && c->ssl) {
    return SSL_read(c->ssl, buf, cap);
  }
#endif
  if (!c) return -1;
#ifdef _WIN32
  return recv(c->fd, buf, cap, 0);
#else
  return (int)recv(c->fd, buf, (size_t)cap, 0);
#endif
}

static int http_conn_write_all(EdrHttpConn *c, const char *p, size_t n) {
  if (!c || !c->active || !p) return -1;
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (c->ssl) {
    return write_all_ssl(c->ssl, p, n);
  }
#endif
  return write_all_plain(c->fd, p, n);
}

static void http_conn_close(EdrHttpConn *conn) {
  if (!conn) return;
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (conn->ssl) {
    SSL_shutdown(conn->ssl);
    SSL_free(conn->ssl);
    conn->ssl = NULL;
  }
  if (conn->ctx) {
    SSL_CTX_free(conn->ctx);
    conn->ctx = NULL;
  }
#endif
  if (conn->fd != EDR_SOCKET_INVALID) {
    close_fd(conn->fd);
  }
  memset(conn, 0, sizeof(*conn));
  conn->fd = EDR_SOCKET_INVALID;
}

static void http_conn_close_locked(void) {
  http_conn_close(&s_http_conn);
}

static int http_conn_matches_locked(const char *host, int port, int https) {
  int64_t idle_ms;
  if (!http_keepalive_enabled()) {
    http_conn_close_locked();
    return 0;
  }
  if (!s_http_conn.active || s_http_conn.fd == EDR_SOCKET_INVALID) return 0;
  idle_ms = monotonic_ms_now() - s_http_conn.last_used_mono_ms;
  if (idle_ms < 0 || idle_ms > (int64_t)env_ul_clamped("EDR_HTTP_KEEPALIVE_IDLE_MS", 30000ul, 1000ul, 300000ul)) {
    http_conn_close_locked();
    return 0;
  }
  return s_http_conn.https == https && s_http_conn.port == port &&
         strcmp(s_http_conn.host, host ? host : "") == 0;
}

static int http_conn_open_new(EdrHttpConn *conn, const char *host, int port, int https, int telemetry) {
  if (!conn) return -1;
  memset(conn, 0, sizeof(*conn));
  conn->fd = EDR_SOCKET_INVALID;
  if (https && !comm_budget_try(0u, 0, 1, telemetry)) {
    return -1;
  }
  if (tcp_connect_http_route(host, port, https, &conn->fd) != 0) {
    runtime_failure(https ? "https tcp connect failed" : "http connect failed");
    return -1;
  }
  socket_set_timeout_ms(conn->fd, s_http_request_timeout_override_ms > 0
                                      ? s_http_request_timeout_override_ms
                                      : (int)env_ul_clamped("EDR_HTTP_SOCKET_TIMEOUT_MS", 10000ul, 1000ul, 120000ul));
  snprintf(conn->host, sizeof(conn->host), "%s", host ? host : "");
  conn->port = port;
  conn->https = https;
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (https) {
    conn->ctx = new_https_ctx();
    if (!conn->ctx) {
      http_conn_close(conn);
      return -1;
    }
    conn->ssl = SSL_new(conn->ctx);
    if (!conn->ssl) {
      runtime_failure_openssl("https ssl new failed");
      http_conn_close(conn);
      return -1;
    }
#ifdef _WIN32
    SSL_set_fd(conn->ssl, (int)conn->fd);
#else
    SSL_set_fd(conn->ssl, conn->fd);
#endif
    (void)SSL_set_tlsext_host_name(conn->ssl, host);
    if (!https_set_peer_identity(conn->ssl, host)) {
      http_conn_close(conn);
      return -1;
    }
    if (SSL_connect(conn->ssl) != 1) {
      long verify = SSL_get_verify_result(conn->ssl);
      if (verify != X509_V_OK) {
        char verify_reason[96];
        char msg[160];
        if (!copy_text_exact(verify_reason, sizeof(verify_reason),
                             X509_verify_cert_error_string(verify))) {
          (void)copy_text_exact(verify_reason, sizeof(verify_reason), "verify reason unavailable");
        }
        if (snprintf(msg, sizeof(msg), "https tls verify failed: %s", verify_reason) < 0) {
          runtime_failure("https tls verify failed");
        } else {
          runtime_failure(msg);
        }
      } else {
        runtime_failure_openssl("https tls connect failed");
      }
      http_conn_close(conn);
      return -1;
    }
  }
#else
  if (https) {
    runtime_failure("https requested but OpenSSL disabled");
    http_conn_close(conn);
    return -1;
  }
#endif
  conn->active = 1;
  conn->last_used_mono_ms = monotonic_ms_now();
  return 0;
}

static EdrHttpConn *http_conn_get_locked(const char *host, int port, int https, int telemetry) {
  if (http_conn_matches_locked(host, port, https)) {
    return &s_http_conn;
  }
  http_conn_close_locked();
  if (http_conn_open_new(&s_http_conn, host, port, https, telemetry) != 0) {
    return NULL;
  }
  return &s_http_conn;
}

static int native_request(const char *method, const char *url, const char *content_type,
                          const char *body, size_t body_len, char *resp_body,
                          size_t resp_body_cap);
static int stream_consume_bytes(char *line, size_t line_cap, size_t *line_len,
                                const char *buf, size_t len);
static const char *base_name_ptr(const char *path);

static int native_post_json(const char *url, const char *body, size_t body_len) {
  return native_request("POST", url, "application/json", body, body_len, NULL, 0u);
}

static int record_egress_decision(int rc, const char *reason) {
  if (rc != 0) {
    /* Policy refusal is local. It must not trigger route failover, a circuit
     * penalty, or a receipt. Reasons contain schema codes, never payloads. */
    char message[160];
    snprintf(message, sizeof(message), "egress_denied:%s", reason);
    runtime_string_set(s_last_error, sizeof(s_last_error), message);
    runtime_state_lock();
    s_egress_denied_count++;
    snprintf(s_egress_last_reason, sizeof(s_egress_last_reason), "%s", reason);
    runtime_state_unlock();
  }
  return rc;
}

static int egress_request_allowed(const char *method, const char *url,
                                   const char *content_type, const void *body, size_t len) {
  char reason[128];
  int rc = edr_egress_request_validate_for_scope(method, url, content_type, body, len,
                                                  s_tenant, s_endpoint, reason, sizeof(reason));
  return record_egress_decision(rc, reason);
}

static int egress_upgrade_download_allowed(const char *command_id, const char *url) {
  char reason[128];
  int rc = edr_egress_upgrade_download_validate(command_id, url, s_tenant, s_endpoint,
                                                reason, sizeof(reason));
  return record_egress_decision(rc, reason);
}

#ifdef EDR_HAVE_CURL_HTTP2
static int curl_transfer_cancelled(void) {
#ifdef _WIN32
  return InterlockedCompareExchange(&s_transfer_shutdown, 0, 0) != 0;
#elif defined(__GNUC__) || defined(__clang__)
  return __atomic_load_n(&s_transfer_shutdown, __ATOMIC_ACQUIRE) != 0;
#else
  return s_transfer_shutdown != 0;
#endif
}

#if LIBCURL_VERSION_NUM >= 0x072000
static int curl_transfer_progress(void *unused, curl_off_t download_total,
                                  curl_off_t download_now, curl_off_t upload_total,
                                  curl_off_t upload_now) {
  (void)unused;
  (void)download_total;
  (void)download_now;
  (void)upload_total;
  (void)upload_now;
  return curl_transfer_cancelled();
}
#else
static int curl_transfer_progress(void *unused, double download_total,
                                  double download_now, double upload_total,
                                  double upload_now) {
  (void)unused;
  (void)download_total;
  (void)download_now;
  (void)upload_total;
  (void)upload_now;
  return curl_transfer_cancelled();
}
#endif

typedef struct {
  char *buf;
  size_t cap;
  size_t len;
} EdrCurlBuffer;

typedef struct {
  char line[262144];
  size_t line_len;
  int failed;
  int require_h2;
  int protocol_checked;
} EdrCurlStreamCtx;

typedef struct EdrCurlMultiJob {
  CURL *easy;
  int done;
  int status;
  CURLcode result;
  long response_code;
  int h2;
  struct EdrCurlMultiJob *next;
} EdrCurlMultiJob;

static int curl_note_http_version(CURL *curl);

#ifdef _WIN32
static CRITICAL_SECTION s_curl_multi_mu;
static CONDITION_VARIABLE s_curl_multi_cv;
static HANDLE s_curl_multi_thread;
static int s_curl_multi_mu_init;
#else
static pthread_mutex_t s_curl_multi_mu = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t s_curl_multi_cv = PTHREAD_COND_INITIALIZER;
static pthread_t s_curl_multi_thread;
#endif
static int s_curl_multi_started;
static CURLM *s_curl_multi;
static EdrCurlMultiJob *s_curl_multi_pending_head;
static EdrCurlMultiJob *s_curl_multi_pending_tail;
static unsigned s_curl_multi_active_count;

static int curl_global_ready(void) {
  static int ready = 0;
  if (ready) {
    return 1;
  }
  if (curl_global_init(CURL_GLOBAL_DEFAULT) == 0) {
    ready = 1;
  }
  return ready;
}

static int curl_h2_multiplex_enabled(void) {
  int fallback = 1;
  if (curl_ssl_backend_is_schannel() && schannel_store_mtls_configured()) {
    fallback = 0;
  }
  return env_bool_default("EDR_HTTP2_MULTIPLEX", fallback);
}

static int h2_stream_retry_cooldown_ms(void) {
  return (int)env_ul_clamped("EDR_HTTP2_STREAM_RETRY_MS", 300000ul, 30000ul, 3600000ul);
}

static int h2_cert_problem_retry_cooldown_ms(void) {
  return (int)env_ul_clamped("EDR_HTTP2_CERT_PROBLEM_RETRY_MS", 1800000ul, 30000ul, 3600000ul);
}

static void note_http2_cert_problem(int required) {
  int cooldown = h2_cert_problem_retry_cooldown_ms();
  int should_warn = 0;
  runtime_state_lock();
  s_http2_cert_error_count++;
  s_http2_cert_problem_retry_after_mono_ms = monotonic_ms_now() + (int64_t)cooldown;
  if (!s_http2_cert_problem_warned) {
    s_http2_cert_problem_warned = 1;
    should_warn = 1;
  }
  runtime_state_unlock();
  if (should_warn) {
    if (required) {
      fprintf(stderr,
              "[transport] HTTP/2 TLS certificate verification failed; "
              "suppressing h2 attempts for %dms; HTTP/2 is required so communication will fail "
              "until certificate trust/revocation/client certificate settings are fixed\n",
              cooldown);
    } else {
      fprintf(stderr,
              "[transport] HTTP/2 TLS certificate verification failed; "
              "suppressing h2 attempts for %dms and using HTTP/1.1 fallback "
              "(check server CA/revocation/client certificate settings)\n",
              cooldown);
    }
  }
}

static void note_http2_failure_reason(const char *op, CURLcode result, long http_status,
                                      int h2, const char *err) {
  runtime_state_lock();
  s_last_failure_ms = unix_ms_now();
  snprintf(s_http2_last_error, sizeof(s_http2_last_error),
           "http2 %s failed: curl=%d(%s) status=%ld negotiated_h2=%d err=%s",
           op && op[0] ? op : "request",
           (int)result,
           curl_easy_strerror(result),
           http_status,
           h2 ? 1 : 0,
           err && err[0] ? err : "-");
  runtime_state_unlock();
}

static void curl_multi_sync_init(void) {
#ifdef _WIN32
  if (!s_curl_multi_mu_init) {
    InitializeCriticalSection(&s_curl_multi_mu);
    InitializeConditionVariable(&s_curl_multi_cv);
    s_curl_multi_mu_init = 1;
  }
#endif
}

static void curl_multi_lock(void) {
  curl_multi_sync_init();
#ifdef _WIN32
  EnterCriticalSection(&s_curl_multi_mu);
#else
  pthread_mutex_lock(&s_curl_multi_mu);
#endif
}

static void curl_multi_unlock(void) {
#ifdef _WIN32
  LeaveCriticalSection(&s_curl_multi_mu);
#else
  pthread_mutex_unlock(&s_curl_multi_mu);
#endif
}

static void curl_multi_signal(void) {
#ifdef _WIN32
  WakeAllConditionVariable(&s_curl_multi_cv);
#else
  pthread_cond_broadcast(&s_curl_multi_cv);
#endif
}

static void curl_multi_wait_cv(void) {
#ifdef _WIN32
  SleepConditionVariableCS(&s_curl_multi_cv, &s_curl_multi_mu, INFINITE);
#else
  pthread_cond_wait(&s_curl_multi_cv, &s_curl_multi_mu);
#endif
}

static void curl_multi_complete_job(CURLM *multi, EdrCurlMultiJob *job, CURLcode result) {
  int ok = 0;
  int required = 0;
  char *effective_url = NULL;
  if (!job) {
    return;
  }
  if (multi && job->easy) {
    curl_multi_remove_handle(multi, job->easy);
  }
  job->result = result;
  job->h2 = job->easy ? curl_note_http_version(job->easy) : 0;
  if (job->easy) {
    (void)curl_easy_getinfo(job->easy, CURLINFO_RESPONSE_CODE, &job->response_code);
    (void)curl_easy_getinfo(job->easy, CURLINFO_EFFECTIVE_URL, &effective_url);
    required = http2_required_for_url(effective_url);
  }
  /* This worker is the HTTP/2 attempt. A successful HTTP/1.1 response must
   * return to the caller as a downgrade so fallback and health stay honest. */
  ok = result == CURLE_OK && job->response_code >= 200 && job->response_code < 300 && job->h2;
  job->status = ok ? 0 : -1;
  runtime_state_lock();
  if (ok) {
    s_http2_request_ok++;
    s_http2_multiplex_ok++;
  } else {
    s_http2_request_fail++;
    s_http2_multiplex_fail++;
  }
  runtime_state_unlock();
  if (!ok) {
    note_http2_failure_reason("request-multiplex",
                              result, job->response_code, job->h2, NULL);
    if (curl_result_is_tls_cert_problem(result)) {
      note_http2_cert_problem(required);
    }
    fprintf(stderr,
            "[transport] HTTP/2 request failed result=%d(%s) http_status=%ld h2=%d "
            "http2_required=%d\n",
            (int)result, curl_easy_strerror(result), job->response_code, job->h2,
            required);
  }
  curl_multi_lock();
  if (s_curl_multi_active_count > 0u) {
    s_curl_multi_active_count--;
  }
  runtime_state_lock();
  s_http2_multiplex_active = s_curl_multi_active_count > 0u ? 1 : 0;
  runtime_state_unlock();
  job->done = 1;
  curl_multi_signal();
  curl_multi_unlock();
}

#ifdef _WIN32
static DWORD WINAPI curl_multi_worker_main(LPVOID arg)
#else
static void *curl_multi_worker_main(void *arg)
#endif
{
  int running = 0;
  (void)arg;
  for (;;) {
    EdrCurlMultiJob *pending;
    curl_multi_lock();
    while (!s_curl_multi_pending_head && s_curl_multi_active_count == 0u) {
      runtime_state_lock();
      s_http2_multiplex_active = 0;
      runtime_state_unlock();
      curl_multi_wait_cv();
    }
    pending = s_curl_multi_pending_head;
    s_curl_multi_pending_head = NULL;
    s_curl_multi_pending_tail = NULL;
    curl_multi_unlock();

    while (pending) {
      EdrCurlMultiJob *next = pending->next;
      pending->next = NULL;
      if (curl_multi_add_handle(s_curl_multi, pending->easy) == CURLM_OK) {
        curl_multi_lock();
        s_curl_multi_active_count++;
        runtime_state_lock();
        s_http2_multiplex_active = 1;
        runtime_state_unlock();
        curl_multi_unlock();
      } else {
        curl_multi_complete_job(NULL, pending, CURLE_FAILED_INIT);
      }
      pending = next;
    }

    (void)curl_multi_perform(s_curl_multi, &running);

    for (;;) {
      int msgs_left = 0;
      CURLMsg *msg = curl_multi_info_read(s_curl_multi, &msgs_left);
      if (!msg) {
        break;
      }
      if (msg->msg == CURLMSG_DONE) {
        EdrCurlMultiJob *job = NULL;
        (void)curl_easy_getinfo(msg->easy_handle, CURLINFO_PRIVATE, &job);
        curl_multi_complete_job(s_curl_multi, job, msg->data.result);
      }
    }

    if (s_curl_multi_active_count > 0u || s_curl_multi_pending_head) {
      int numfds = 0;
      (void)curl_multi_wait(s_curl_multi, NULL, 0u, 250, &numfds);
    }
  }
#ifdef _WIN32
  return 0;
#else
  return NULL;
#endif
}

static int curl_multi_worker_start(void) {
  if (!curl_h2_multiplex_enabled() || !curl_global_ready()) {
    return 0;
  }
  curl_multi_sync_init();
  curl_multi_lock();
  if (s_curl_multi_started) {
    curl_multi_unlock();
    return 1;
  }
  s_curl_multi = curl_multi_init();
  if (!s_curl_multi) {
    curl_multi_unlock();
    return 0;
  }
#if LIBCURL_VERSION_NUM >= 0x072b00
  curl_multi_setopt(s_curl_multi, CURLMOPT_PIPELINING, (long)CURLPIPE_MULTIPLEX);
#endif
#if LIBCURL_VERSION_NUM >= 0x071e00
  curl_multi_setopt(s_curl_multi, CURLMOPT_MAX_HOST_CONNECTIONS, 1L);
  curl_multi_setopt(s_curl_multi, CURLMOPT_MAX_TOTAL_CONNECTIONS, 1L);
#endif
#ifdef _WIN32
  s_curl_multi_thread = CreateThread(NULL, 0, curl_multi_worker_main, NULL, 0, NULL);
  if (!s_curl_multi_thread) {
    curl_multi_cleanup(s_curl_multi);
    s_curl_multi = NULL;
    curl_multi_unlock();
    return 0;
  }
  CloseHandle(s_curl_multi_thread);
#else
  if (pthread_create(&s_curl_multi_thread, NULL, curl_multi_worker_main, NULL) != 0) {
    curl_multi_cleanup(s_curl_multi);
    s_curl_multi = NULL;
    curl_multi_unlock();
    return 0;
  }
  pthread_detach(s_curl_multi_thread);
#endif
  s_curl_multi_started = 1;
  curl_multi_unlock();
  return 1;
}

static int curl_h2_multi_perform(CURL *curl) {
  EdrCurlMultiJob job;
  if (!curl || !curl_h2_multiplex_enabled() || !curl_multi_worker_start()) {
    return -2;
  }
  memset(&job, 0, sizeof(job));
  job.easy = curl;
  curl_easy_setopt(curl, CURLOPT_PRIVATE, &job);
  curl_multi_lock();
  if (s_curl_multi_pending_tail) {
    s_curl_multi_pending_tail->next = &job;
  } else {
    s_curl_multi_pending_head = &job;
  }
  s_curl_multi_pending_tail = &job;
  curl_multi_signal();
  while (!job.done) {
    curl_multi_wait_cv();
  }
  curl_multi_unlock();
  return job.status;
}

static size_t curl_write_buffer_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  size_t n = size * nmemb;
  EdrCurlBuffer *b = (EdrCurlBuffer *)userdata;
  if (!b || !b->buf || b->cap == 0u || !ptr || n == 0u) {
    return n;
  }
  if (b->len < b->cap - 1u) {
    size_t copy = n;
    if (copy > b->cap - 1u - b->len) {
      copy = b->cap - 1u - b->len;
    }
    memcpy(b->buf + b->len, ptr, copy);
    b->len += copy;
    b->buf[b->len] = '\0';
  }
  return n;
}

static size_t curl_stream_write_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  size_t n = size * nmemb;
  EdrCurlStreamCtx *ctx = (EdrCurlStreamCtx *)userdata;
  if (!ctx || !ptr || n == 0u) {
    return n;
  }
  if (stream_consume_bytes(ctx->line, sizeof(ctx->line), &ctx->line_len, ptr, n) != 0) {
    ctx->failed = 1;
    return 0;
  }
  return n;
}

static int curl_header_contains(const char *buf, size_t len, const char *needle, size_t needle_len) {
  if (!buf || !needle || needle_len == 0u || len < needle_len) {
    return 0;
  }
  for (size_t i = 0u; i + needle_len <= len; i++) {
    if (memcmp(buf + i, needle, needle_len) == 0) {
      return 1;
    }
  }
  return 0;
}

static size_t curl_stream_header_cb(char *ptr, size_t size, size_t nmemb, void *userdata) {
  size_t n = size * nmemb;
  EdrCurlStreamCtx *ctx = (EdrCurlStreamCtx *)userdata;
  if (!ptr || n == 0u) {
    return n;
  }
  if (n > 12u && curl_header_contains(ptr, n, "Retry-After:", 12u)) {
    char ra_buf[64];
    const char *colon = (const char *)memchr(ptr, ':', n);
    if (colon) {
      size_t rem = n - (size_t)(colon + 1 - ptr);
      size_t copy_len = rem < sizeof(ra_buf) - 1u ? rem : sizeof(ra_buf) - 1u;
      memcpy(ra_buf, colon + 1, copy_len);
      ra_buf[copy_len] = '\0';
      edr_ingest_http_record_retry_after(ra_buf);
    }
  }
  if (!ctx || !ctx->require_h2 || ctx->protocol_checked) {
    return n;
  }
  if (n >= 5u && memcmp(ptr, "HTTP/", 5u) == 0) {
    if (curl_header_contains(ptr, n, "Connection established", 22u)) {
      return n;
    }
    ctx->protocol_checked = 1;
    if (n < 6u || ptr[5] != '2') {
      ctx->failed = 1;
      return 0u;
    }
  }
  return n;
}

static struct curl_slist *curl_append_signature_headers(struct curl_slist *headers,
                                                        const char *method, const char *url,
                                                        const char *body, size_t body_len) {
  char host[256];
  char path[1024];
  int port = 0;
  int https = 0;
  char signed_headers[1024];
  char line[256];
  const char *p;
  if (!s_request_signing.enabled || !url || parse_url(url, host, sizeof(host), path, sizeof(path), &port, &https) != 0) {
    return headers;
  }
  (void)host;
  (void)port;
  (void)https;
  if (edr_reqsig_build_headers(&s_request_signing, method, path, s_endpoint,
                                (const uint8_t *)(body ? body : ""), body ? body_len : 0u,
                                unix_ms_now(), signed_headers, sizeof(signed_headers)) != 0) {
    return headers;
  }
  p = signed_headers;
  while (*p) {
    const char *e = strstr(p, "\r\n");
    size_t len = e ? (size_t)(e - p) : strlen(p);
    if (len > 0u) {
      if (len >= sizeof(line)) {
        len = sizeof(line) - 1u;
      }
      memcpy(line, p, len);
      line[len] = '\0';
      headers = curl_slist_append(headers, line);
    }
    if (!e) {
      break;
    }
    p = e + 2;
  }
  return headers;
}

/* libcurl does not enforce application request signatures. Require all
 * generated fields before sending this protected body on either HTTP version. */
static int window_curl_headers_ready(const char *url, const struct curl_slist *headers) {
  if (!strstr(url, "/" EDR_ALERT_WINDOW_RESULT_SUFFIX) &&
      !strstr(url, "/" EDR_ALERT_FILE_METADATA_RESULT_SUFFIX) &&
      !strstr(url, "/ingest/upload-case-original") &&
      !strstr(url, "/ingest/upload-file")) return 1;
  static const char *const keys[] = {"Authorization: Bearer ", "X-EDR-Signature-Version: ", "X-EDR-Key-ID: ",
     "X-EDR-Timestamp-Ms: ", "X-EDR-Nonce: ", "X-EDR-Content-SHA256: ", "X-EDR-Signature: "};
  for (size_t i = 0; i < sizeof(keys)/sizeof(keys[0]); i++) {
    const struct curl_slist *header = headers;
    size_t n = strlen(keys[i]);
    while (header && (strncmp(header->data, keys[i], n) || !header->data[n])) header = header->next;
    if (!header) return 0;
  }
  return 1;
}

static struct curl_slist *curl_common_headers(const char *content_type) {
  char h[1024];
  struct curl_slist *headers = NULL;
  snprintf(h, sizeof(h), "X-Tenant-ID: %s", s_tenant[0] ? s_tenant : "demo-tenant");
  headers = curl_slist_append(headers, h);
  snprintf(h, sizeof(h), "X-Endpoint-ID: %s", s_endpoint[0] ? s_endpoint : "");
  headers = curl_slist_append(headers, h);
  headers = curl_slist_append(headers, "X-EDR-Suppression-Contract: " EDR_DETECTION_SUPPRESSION_CONTRACT);
  snprintf(h, sizeof(h), "X-EDR-P0-IR-Schema: %u", (unsigned)EDR_P0_RULE_IR_SCHEMA_VERSION);
  headers = curl_slist_append(headers, h);
  snprintf(h, sizeof(h), "X-User-ID: %s", s_user[0] ? s_user : "edr-agent");
  headers = curl_slist_append(headers, h);
  headers = curl_slist_append(headers, "X-Permission-Set: telemetry:write,endpoint:attack_surface_report");
  if (content_type && content_type[0]) {
    snprintf(h, sizeof(h), "Content-Type: %s", content_type);
    headers = curl_slist_append(headers, h);
  }
  if (s_bearer[0]) {
    snprintf(h, sizeof(h), "Authorization: Bearer %s", s_bearer);
    headers = curl_slist_append(headers, h);
  }
  return headers;
}

static void curl_apply_common_options_ex(CURL *curl, const char *url, struct curl_slist *headers,
                                         long timeout_s, long http_version) {
  curl_easy_setopt(curl, CURLOPT_URL, url);
  curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
  if (http_version > 0) {
    curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, http_version);
  } else {
    if (http2_required_for_url(url)) {
#if LIBCURL_VERSION_NUM >= 0x072f00
      /* HTTPS must negotiate h2 with ALPN. PRIOR_KNOWLEDGE can make a TLS
       * peer's HTTP/1.1 response look like a broken h2 SETTINGS frame. The
       * h2-only callers verify CURLINFO_HTTP_VERSION and reject downgrades. */
      curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2TLS);
#else
      curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2_0);
#endif
    } else {
#if LIBCURL_VERSION_NUM >= 0x072f00
      curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2TLS);
#else
      curl_easy_setopt(curl, CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2_0);
#endif
    }
  }
#if LIBCURL_VERSION_NUM >= 0x072400
  curl_easy_setopt(curl, CURLOPT_SSL_ENABLE_ALPN, 1L);
#endif
#if LIBCURL_VERSION_NUM >= 0x072b00
  curl_easy_setopt(curl, CURLOPT_PIPEWAIT, 1L);
#endif
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, 2L);
  curl_easy_setopt(curl, CURLOPT_TCP_KEEPALIVE, 1L);
  curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
  curl_easy_setopt(curl, CURLOPT_NOPROGRESS, 0L);
#if LIBCURL_VERSION_NUM >= 0x072000
  curl_easy_setopt(curl, CURLOPT_XFERINFOFUNCTION, curl_transfer_progress);
  curl_easy_setopt(curl, CURLOPT_XFERINFODATA, NULL);
#else
  curl_easy_setopt(curl, CURLOPT_PROGRESSFUNCTION, curl_transfer_progress);
  curl_easy_setopt(curl, CURLOPT_PROGRESSDATA, NULL);
#endif
  if (timeout_s > 0) {
    curl_easy_setopt(curl, CURLOPT_TIMEOUT, timeout_s);
  }
  if (s_ca_file[0]) {
    curl_easy_setopt(curl, CURLOPT_CAINFO, s_ca_file);
  }
#if defined(CURLOPT_PINNEDPUBLICKEY)
  if (s_spki_curl_pins[0]) {
    curl_easy_setopt(curl, CURLOPT_PINNEDPUBLICKEY, s_spki_curl_pins);
  }
#endif
  if (curl_ssl_backend_is_schannel()) {
#ifdef EDR_CURL_HAS_SSL_OPTIONS
    long ssl_opts = curl_schannel_ssl_options();
    if (ssl_opts != 0L) {
      curl_easy_setopt(curl, CURLOPT_SSL_OPTIONS, ssl_opts);
      if (schannel_ssl_options_log_once()) {
        const char *mode = getenv("EDR_SCHANNEL_REVOCATION_MODE");
        fprintf(stderr, "[transport] Schannel TLS revocation mode=%s ssl_options=0x%lx\n",
                (mode && mode[0]) ? mode : "best_effort", ssl_opts);
      }
    }
#endif
    char selector[512];
    if (build_schannel_cert_selector(selector, sizeof(selector))) {
      curl_easy_setopt(curl, CURLOPT_SSLCERT, selector);
    } else if (s_client_cert_file[0] && s_client_key_file[0]) {
      int warn = 0;
      runtime_state_lock();
      if (!s_schannel_pem_warned) {
        s_schannel_pem_warned = 1;
        snprintf(s_mtls_status, sizeof(s_mtls_status), "%s", "schannel_needs_store_cert");
        warn = 1;
      }
      runtime_state_unlock();
      if (warn) {
        fprintf(stderr,
                "[transport] Schannel libcurl cannot use PEM client_cert/client_key reliably; "
                "import client cert with private key into Windows cert store and set "
                "client_cert_thumbprint/client_cert_store, or use OpenSSL libcurl\n");
      }
    }
  } else if (s_client_cert_file[0] && s_client_key_file[0]) {
    curl_easy_setopt(curl, CURLOPT_SSLCERT, s_client_cert_file);
    curl_easy_setopt(curl, CURLOPT_SSLKEY, s_client_key_file);
  }
  if (ascii_eq_ci(s_proxy_mode, "off") || ascii_eq_ci(s_proxy_mode, "none") ||
      ascii_eq_ci(s_proxy_mode, "direct")) {
    curl_easy_setopt(curl, CURLOPT_NOPROXY, "*");
  } else if (s_proxy_url_cfg[0]) {
    curl_easy_setopt(curl, CURLOPT_PROXY, s_proxy_url_cfg);
  } else if (s_discovered_proxy_url[0]) {
    curl_easy_setopt(curl, CURLOPT_PROXY, s_discovered_proxy_url);
#if defined(CURLOPT_PROXYAUTH)
    if (s_discovered_proxy_auth_scheme == EDR_PROXY_AUTH_NEGOTIATE) {
      curl_easy_setopt(curl, CURLOPT_PROXYAUTH, CURLAUTH_NEGOTIATE | CURLAUTH_NTLM);
    } else if (s_discovered_proxy_auth_scheme == EDR_PROXY_AUTH_NTLM) {
      curl_easy_setopt(curl, CURLOPT_PROXYAUTH, CURLAUTH_NTLM);
    }
#endif
  }
}

static void curl_apply_common_options(CURL *curl, const char *url, struct curl_slist *headers,
                                      long timeout_s) {
  curl_apply_common_options_ex(curl, url, headers, timeout_s, 0L);
}

static int note_negotiated_protocol_name(const char *value, int authoritative) {
  int h2 = value && (ascii_eq_ci(value, "h2") || ascii_contains_ci(value, "http/2"));
  int log_protocol = 0;
  unsigned long fallback_count = 0;
  char stream_status[sizeof(s_control_stream_status)];
  char endpoint[sizeof(s_endpoint)];
  runtime_state_lock();
  if (h2) {
    s_http2_negotiated = 1;
    s_http2_negotiated_count++;
    s_http2_last_error[0] = '\0';
    snprintf(s_negotiated_protocol, sizeof(s_negotiated_protocol), "%s", "h2");
    if (s_alpn_log_state != 1) {
      s_alpn_log_state = 1;
      log_protocol = 1;
    }
  } else {
    s_http2_fallback_count++;
    fallback_count = s_http2_fallback_count;
    if (authoritative || !s_negotiated_protocol[0]) {
      s_http2_negotiated = 0;
      snprintf(s_negotiated_protocol, sizeof(s_negotiated_protocol), "%s", "http/1.1");
    }
    if (s_alpn_log_state != 2) {
      s_alpn_log_state = 2;
      log_protocol = 1;
    }
  }
  snprintf(stream_status, sizeof(stream_status), "%s",
           s_control_stream_status[0] ? s_control_stream_status : "idle");
  snprintf(endpoint, sizeof(endpoint), "%s", s_endpoint[0] ? s_endpoint : "-");
  runtime_state_unlock();
  if (log_protocol) {
    if (h2) {
      fprintf(stderr, "[transport] ALPN negotiated h2 control_stream_status=%s endpoint=%s\n",
              stream_status, endpoint);
    } else {
      fprintf(stderr,
              "[transport] ALPN did not negotiate h2; negotiated_protocol=http/1.1 "
              "http2_required=%d control_stream_status=%s fallback_count=%lu\n",
              control_http2_required(), stream_status, fallback_count);
    }
  }
  return h2;
}

static int curl_note_http_version(CURL *curl) {
#if LIBCURL_VERSION_NUM >= 0x073200
  long version = 0;
  if (curl_easy_getinfo(curl, CURLINFO_HTTP_VERSION, &version) == CURLE_OK) {
    if (version == CURL_HTTP_VERSION_2_0) {
      return note_negotiated_protocol_name("h2", 0);
    }
    if (version == CURL_HTTP_VERSION_1_0 || version == CURL_HTTP_VERSION_1_1) {
      return note_negotiated_protocol_name("http/1.1", 0);
    }
    /* version == 0 means no HTTP response/protocol was negotiated (e.g. connect or
     * read timeout); do not record a spurious ALPN downgrade to http/1.1. */
    return 0;
  }
#else
  (void)curl;
#endif
  return 0;
}

static int curl_h2_allowed_for_url(const char *url) {
  if (!http2_enabled_for_url(url) || !url || strncmp(url, "https://", 8u) != 0) {
    return 0;
  }
  if (curl_ssl_backend_is_schannel() && schannel_store_mtls_configured() &&
      env_present("EDR_SCHANNEL_MTLS_HTTP2") &&
      !env_bool_default("EDR_SCHANNEL_MTLS_HTTP2", 1)) {
    if (!s_http2_cert_problem_warned) {
      s_http2_cert_problem_warned = 1;
      s_http2_cert_problem_retry_after_mono_ms = monotonic_ms_now() + (int64_t)h2_cert_problem_retry_cooldown_ms();
      fprintf(stderr,
              "[transport] Schannel store-backed mTLS HTTP/2 disabled by "
              "EDR_SCHANNEL_MTLS_HTTP2=0; using HTTP/1.1 fallback\n");
    }
    return 0;
  }
  if (!http2_required_for_url(url) && s_http2_cert_problem_retry_after_mono_ms > 0 &&
      monotonic_ms_now() < s_http2_cert_problem_retry_after_mono_ms) {
    return 0;
  }
  return 1;
}

/* Validate the negotiated protocol before sending any scoped upload data.
 * Schannel may send the HTTP/2 preface without ALPN under PRIOR_KNOWLEDGE.
 * Older Linux curl may offer HTTP/1.1 even with that option. */
#if LIBCURL_VERSION_NUM >= 0x075000 && \
    ((defined(__linux__) && defined(EDR_HAVE_OPENSSL_HTTP)) || \
     (defined(_WIN32) && defined(SECPKG_ATTR_APPLICATION_PROTOCOL)))
#define EDR_HAVE_UPLOAD_ALPN_CHECK 1
static int upload_check_h2(void *handle, char *peer, char *local, int port, int local_port) {
  (void)peer; (void)local; (void)port; (void)local_port;
  struct curl_tlssessioninfo *tls = NULL;
  if (curl_easy_getinfo((CURL *)handle, CURLINFO_TLS_SSL_PTR, &tls) != CURLE_OK ||
      !tls || !tls->internals) return CURL_PREREQFUNC_ABORT;
#ifdef _WIN32
  SecPkgContext_ApplicationProtocol selected = {0};
  if (tls->backend != CURLSSLBACKEND_SCHANNEL ||
      QueryContextAttributesW((CtxtHandle *)tls->internals, SECPKG_ATTR_APPLICATION_PROTOCOL,
                              &selected) != SEC_E_OK ||
      selected.ProtoNegoStatus != SecApplicationProtocolNegotiationStatus_Success ||
      selected.ProtoNegoExt != SecApplicationProtocolNegotiationExt_ALPN)
    return CURL_PREREQFUNC_ABORT;
  const unsigned char *protocol = selected.ProtocolId;
  unsigned int len = selected.ProtocolIdSize;
#else
  if (tls->backend != CURLSSLBACKEND_OPENSSL) return CURL_PREREQFUNC_ABORT;
  const unsigned char *protocol = NULL;
  unsigned int len = 0;
  SSL_get0_alpn_selected((SSL *)tls->internals, &protocol, &len);
#endif
  return protocol && len == 2 && !memcmp(protocol, "h2", 2) ? CURL_PREREQFUNC_OK : CURL_PREREQFUNC_ABORT;
}
#endif

static int forensic_h2_supported(const curl_version_info_data *version) {
  if (!version) return 0;
#if defined(_WIN32) && !defined(EDR_HAVE_UPLOAD_ALPN_CHECK)
  if (curl_ssl_backend_is_schannel()) return 0;
#endif
  if (version->version_num >= 0x080a00) return 1;
#if defined(__linux__) && defined(EDR_HAVE_UPLOAD_ALPN_CHECK)
  return version->version_num >= 0x075000 && version->ssl_version &&
         !strncmp(version->ssl_version, "OpenSSL/", 8);
#else
  return 0;
#endif
}

static int require_upload_h2(CURL *curl, const char *url) {
  const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
  if (!forensic_h2_supported(version)) return 0;
  if (version->version_num >= 0x080a00) {
    /* Keep the h2-only offer. Schannel must also confirm that the peer
     * selected it, even when the peer omitted ALPN altogether. */
    if (curl_easy_setopt(curl, CURLOPT_HTTP_VERSION,
                         (long)CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE) != CURLE_OK) return 0;
    if (!curl_ssl_backend_is_schannel()) return 1;
  } else if (!str_ends_with_ci(url, "/ingest/upload-file")) {
    return 0;
  }
#ifdef EDR_HAVE_UPLOAD_ALPN_CHECK
  return curl_easy_setopt(curl, CURLOPT_PREREQFUNCTION, upload_check_h2) == CURLE_OK &&
         curl_easy_setopt(curl, CURLOPT_PREREQDATA, curl) == CURLE_OK;
#else
  return 0;
#endif
}

typedef struct ScopedUploadBody {
  const char *bytes;
  size_t remaining;
  int64_t expires_ms;
} ScopedUploadBody;

static size_t curl_read_scoped_upload(char *out, size_t size, size_t count, void *ctx) {
  ScopedUploadBody *body = ctx;
  if (unix_ms_now() >= body->expires_ms || (count && size > SIZE_MAX / count))
    return CURL_READFUNC_ABORT;
  size_t take = size * count;
  if (take > body->remaining) take = body->remaining;
  memcpy(out, body->bytes, take);
  body->bytes += take;
  body->remaining -= take;
  return take;
}

static int curl_h2_request(const char *method, const char *url, const char *content_type,
                           const char *body, size_t body_len, char *resp_body,
                           size_t resp_body_cap, long timeout_s, int64_t upload_expiry_ms) {
  CURL *curl = NULL;
  struct curl_slist *headers = NULL;
  EdrCurlBuffer rb;
  long code = 0;
  CURLcode cc;
  int h2;
  char errbuf[CURL_ERROR_SIZE];
  if (!curl_h2_allowed_for_url(url) || !curl_global_ready()) {
    return -2;
  }
  if (!comm_circuit_allows() || !comm_budget_try(body_len + 512u, 1, 1, edr_http_budget_is_telemetry(url))) {
    return -1;
  }
  curl = curl_easy_init();
  if (!curl) {
    return -2;
  }
  if (resp_body && resp_body_cap > 0u) {
    resp_body[0] = '\0';
  }
  errbuf[0] = '\0';
  memset(&rb, 0, sizeof(rb));
  rb.buf = resp_body;
  rb.cap = resp_body_cap;
  headers = curl_common_headers(content_type);
  headers = curl_append_signature_headers(headers, method, url, body, body_len);
  if (evidence_cache_policy_header(method, url))
    headers = curl_slist_append(headers, EDR_CACHE_POLICY_HEADER);
  if (alert_file_metadata_delivery_header(method, url))
    headers = curl_slist_append(headers, "X-EDR-Alert-File-Metadata-V1: 1");
  if (!window_curl_headers_ready(url,headers)) {
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return record_egress_decision(EDR_EGRESS_REQUEST_DENIED, "alert_window_request_signature_required");
  }
  curl_apply_common_options(curl, url, headers, timeout_s > 0 ? timeout_s : http_socket_timeout_s());
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  if (upload_expiry_ms) {
    int64_t remaining_ms = upload_expiry_ms - unix_ms_now();
    if (remaining_ms <= 0 || remaining_ms > 120000 || !require_upload_h2(curl, url) ||
        curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, (long)remaining_ms) != CURLE_OK) {
      curl_slist_free_all(headers);
      curl_easy_cleanup(curl);
      return EDR_EGRESS_REQUEST_DENIED;
    }
  }
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_buffer_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
  ScopedUploadBody exact = {body, body_len, upload_expiry_ms};
  if (upload_expiry_ms) {
    if (strcmp(method, "POST") || !body || !body_len ||
        curl_easy_setopt(curl, CURLOPT_POST, 1L) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_READFUNCTION, curl_read_scoped_upload) != CURLE_OK ||
        curl_easy_setopt(curl, CURLOPT_READDATA, &exact) != CURLE_OK) {
      curl_slist_free_all(headers);
      curl_easy_cleanup(curl);
      return EDR_EGRESS_REQUEST_DENIED;
    }
  } else if (strcmp(method, "GET") == 0) {
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
  } else if (strcmp(method, "POST") == 0) {
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
  } else {
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    if (body_len > 0u) {
      curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
      curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
    }
  }
  if (!upload_expiry_ms) {
    int mrc = curl_h2_multi_perform(curl);
    if (mrc != -2) {
      curl_slist_free_all(headers);
      curl_easy_cleanup(curl);
      return mrc;
    }
  }
  cc = curl_easy_perform(curl);
  h2 = curl_note_http_version(curl);
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
  if (cc == CURLE_OK && code >= 200 && code < 300 && h2) {
    runtime_state_lock();
    s_http2_request_ok++;
    runtime_state_unlock();
    return 0;
  }
  runtime_state_lock();
  s_http2_request_fail++;
  runtime_state_unlock();
  note_http2_failure_reason(method ? method : "request", cc, code, h2, errbuf);
  if (curl_result_is_tls_cert_problem(cc)) {
    note_http2_cert_problem(http2_required_for_url(url));
  }
  fprintf(stderr,
          "[transport] HTTP/2 request failed method=%s result=%d(%s) http_status=%ld h2=%d "
          "http2_required=%d err=%s\n",
          method ? method : "-", (int)cc, curl_easy_strerror(cc), code, h2,
          http2_required_for_url(url), errbuf[0] ? errbuf : "-");
  return -1;
}

static int curl_h1_request(const char *method, const char *url, const char *content_type,
                           const char *body, size_t body_len, char *resp_body,
                           size_t resp_body_cap, long timeout_s) {
  CURL *curl = NULL;
  struct curl_slist *headers = NULL;
  EdrCurlBuffer rb;
  long code = 0;
  CURLcode cc;
  char errbuf[CURL_ERROR_SIZE];
  long http_version = 0L;
  if (!curl_global_ready()) {
    runtime_failure("libcurl not initialized");
    return -1;
  }
  if (!comm_circuit_allows() || !comm_budget_try(body_len + 512u, 1, strncmp(url, "https://", 8u) == 0,
                                               edr_http_budget_is_telemetry(url))) {
    return -1;
  }
  curl = curl_easy_init();
  if (!curl) {
    runtime_failure("libcurl easy init failed");
    return -1;
  }
  if (resp_body && resp_body_cap > 0u) {
    resp_body[0] = '\0';
  }
  errbuf[0] = '\0';
  memset(&rb, 0, sizeof(rb));
  rb.buf = resp_body;
  rb.cap = resp_body_cap;
  headers = curl_common_headers(content_type);
  headers = curl_append_signature_headers(headers, method, url, body, body_len);
  if (evidence_cache_policy_header(method, url))
    headers = curl_slist_append(headers, EDR_CACHE_POLICY_HEADER);
  if (alert_file_metadata_delivery_header(method, url))
    headers = curl_slist_append(headers, "X-EDR-Alert-File-Metadata-V1: 1");
  if (!window_curl_headers_ready(url,headers)) {
    curl_slist_free_all(headers);
    curl_easy_cleanup(curl);
    return record_egress_decision(EDR_EGRESS_REQUEST_DENIED, "alert_window_request_signature_required");
  }
  http_version = (long)CURL_HTTP_VERSION_1_1;
  curl_apply_common_options_ex(curl, url, headers,
                               timeout_s > 0 ? timeout_s : http_socket_timeout_s(),
                               http_version);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_buffer_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &rb);
  if (strcmp(method, "GET") == 0) {
    curl_easy_setopt(curl, CURLOPT_HTTPGET, 1L);
  } else if (strcmp(method, "POST") == 0) {
    curl_easy_setopt(curl, CURLOPT_POST, 1L);
    curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
    curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
  } else {
    curl_easy_setopt(curl, CURLOPT_CUSTOMREQUEST, method);
    if (body_len > 0u) {
      curl_easy_setopt(curl, CURLOPT_POSTFIELDS, body ? body : "");
      curl_easy_setopt(curl, CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)body_len);
    }
  }
  cc = curl_easy_perform(curl);
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
  if (cc == CURLE_OK && code >= 200 && code < 300) {
    return 0;
  }
  if (code > 0) {
    char msg[160];
    snprintf(msg, sizeof(msg), "https http status: HTTP/1.1 %ld", code);
    runtime_failure(msg);
  } else {
    char msg[160];
    snprintf(msg, sizeof(msg), "https curl http1 failed: %s",
             errbuf[0] ? errbuf : curl_easy_strerror(cc));
    runtime_failure(msg);
  }
  fprintf(stderr,
          "[transport] HTTP/1.1 request failed method=%s result=%d(%s) http_status=%ld err=%s\n",
          method ? method : "-", (int)cc, curl_easy_strerror(cc), code,
          errbuf[0] ? errbuf : "-");
  return -1;
}

static int curl_h2_stream_loop(const char *url) {
  CURL *curl = NULL;
  struct curl_slist *headers = NULL;
  EdrCurlStreamCtx ctx;
  long code = 0;
  CURLcode cc;
  int h2;
  char errbuf[CURL_ERROR_SIZE];
  if (egress_request_allowed("GET", url, NULL, NULL, 0u) != 0) return EDR_EGRESS_REQUEST_DENIED;
  if (!curl_h2_allowed_for_url(url) || !curl_global_ready()) {
    return -2;
  }
  if (!comm_circuit_allows() || !comm_budget_try(2048u, 1, 1, 0)) {
    return -1;
  }
  memset(&ctx, 0, sizeof(ctx));
  ctx.require_h2 = 1;
  curl = curl_easy_init();
  if (!curl) {
    return -2;
  }
  errbuf[0] = '\0';
  headers = curl_common_headers(NULL);
  headers = curl_append_signature_headers(headers, "GET", url, NULL, 0u);
  headers = curl_slist_append(headers, "Accept: application/x-ndjson");
  if (alert_file_metadata_delivery_header("GET", url))
    headers = curl_slist_append(headers, "X-EDR-Alert-File-Metadata-V1: 1");
  headers = curl_slist_append(headers, "Cache-Control: no-cache");
  curl_apply_common_options(curl, url, headers, 0L);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_stream_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, curl_stream_header_cb);
  curl_easy_setopt(curl, CURLOPT_HEADERDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, (long)env_ul_clamped("EDR_HTTP2_STREAM_LOW_SPEED_S", 120ul, 30ul, 3600ul));
  /* Dispatch runs in the stream callback and synchronously posts command ACKs.
   * Keep the stream on its control thread so the shared worker can send them. */
  edr_ingest_http_control_probe_begin();
  cc = curl_easy_perform(curl);
  h2 = curl_note_http_version(curl);
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
  if (cc == CURLE_OK && code >= 200 && code < 300 && !ctx.failed && h2) {
    runtime_state_lock();
    s_http2_request_ok++;
    runtime_state_unlock();
    return 0;
  }
  runtime_state_lock();
  s_http2_request_fail++;
  runtime_state_unlock();
  note_http2_failure_reason("control-stream", cc, code, h2, errbuf);
  if (curl_result_is_tls_cert_problem(cc)) {
    note_http2_cert_problem(control_http2_required());
  }
  fprintf(stderr,
          "[ingest-stream] HTTP/2 control stream failed result=%d(%s) http_status=%ld "
          "h2=%d http2_required=%d parser_failed=%d err=%s\n",
          (int)cc, curl_easy_strerror(cc), code, h2, control_http2_required(), ctx.failed,
          errbuf[0] ? errbuf : "-");
  return -1;
}

static int curl_h1_stream_loop(const char *url) {
  CURL *curl = NULL;
  struct curl_slist *headers = NULL;
  EdrCurlStreamCtx ctx;
  long code = 0;
  CURLcode cc;
  char errbuf[CURL_ERROR_SIZE];
  long http_version = 0L;
  if (egress_request_allowed("GET", url, NULL, NULL, 0u) != 0) return EDR_EGRESS_REQUEST_DENIED;
  if (!url || strncmp(url, "https://", 8u) != 0 || !curl_global_ready()) {
    return -2;
  }
  if (!comm_circuit_allows() || !comm_budget_try(2048u, 1, 1, 0)) {
    return -1;
  }
  memset(&ctx, 0, sizeof(ctx));
  curl = curl_easy_init();
  if (!curl) {
    runtime_failure("libcurl easy init failed");
    return -1;
  }
  errbuf[0] = '\0';
  headers = curl_common_headers(NULL);
  headers = curl_append_signature_headers(headers, "GET", url, NULL, 0u);
  headers = curl_slist_append(headers, "Accept: application/x-ndjson");
  if (alert_file_metadata_delivery_header("GET", url))
    headers = curl_slist_append(headers, "X-EDR-Alert-File-Metadata-V1: 1");
  headers = curl_slist_append(headers, "Cache-Control: no-cache");
  http_version = (long)CURL_HTTP_VERSION_1_1;
  curl_apply_common_options_ex(curl, url, headers, 0L, http_version);
  curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errbuf);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_stream_write_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &ctx);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_LIMIT, 1L);
  curl_easy_setopt(curl, CURLOPT_LOW_SPEED_TIME, (long)env_ul_clamped("EDR_HTTP1_STREAM_LOW_SPEED_S", 120ul, 30ul, 3600ul));
  cc = curl_easy_perform(curl);
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_slist_free_all(headers);
  curl_easy_cleanup(curl);
  if (cc == CURLE_OK && code >= 200 && code < 300 && !ctx.failed) {
    return 0;
  }
  if (code > 0) {
    char msg[160];
    snprintf(msg, sizeof(msg), "control stream http status: HTTP/1.1 %ld", code);
    runtime_failure(msg);
  } else {
    char msg[160];
    snprintf(msg, sizeof(msg), "control stream curl http1 failed: %s",
             errbuf[0] ? errbuf : curl_easy_strerror(cc));
    runtime_failure(msg);
  }
  fprintf(stderr,
          "[ingest-stream] HTTP/1.1 control stream failed result=%d(%s) http_status=%ld "
          "parser_failed=%d err=%s\n",
          (int)cc, curl_easy_strerror(cc), code, ctx.failed,
          errbuf[0] ? errbuf : "-");
  return -1;
}
#endif

typedef struct EdrNativeRequestAttemptContext {
  char *resp_body;
  size_t resp_body_cap;
  const char *host;
  int port;
  int https;
  int telemetry;
} EdrNativeRequestAttemptContext;

static int64_t native_request_now_ms(void *opaque) {
  (void)opaque;
  return unix_ms_now();
}

static EdrHttpAttemptOutcome native_request_transmit(
    void *opaque, const char *request_headers, size_t request_headers_len,
    const char *body, size_t body_len) {
  EdrNativeRequestAttemptContext *ctx = (EdrNativeRequestAttemptContext *)opaque;
  EdrHttpConn *conn;
  EdrHttpAttemptOutcome outcome;
  int reusable = 0;
  if (!ctx) {
    return EDR_HTTP_ATTEMPT_LOCAL_FAILURE;
  }
  conn = http_conn_get_locked(ctx->host, ctx->port, ctx->https, ctx->telemetry);
  if (!conn) {
    return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
  }
  if (http_conn_write_all(conn, request_headers, request_headers_len) != 0 ||
      (body_len > 0u && (!body || http_conn_write_all(conn, body, body_len) != 0))) {
    http_conn_close_locked();
    return EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
  }
  outcome = read_http_response_from_recv(http_socket_recv_adapter, conn,
                                         ctx->resp_body, ctx->resp_body_cap,
                                         &reusable);
  if (outcome == EDR_HTTP_ATTEMPT_SUCCESS) {
    conn->last_used_mono_ms = monotonic_ms_now();
    if (!reusable || !http_keepalive_enabled()) {
      http_conn_close_locked();
    }
    return outcome;
  }
  http_conn_close_locked();
  return outcome;
}

static int native_request_ex(const char *method, const char *url, const char *content_type,
                             const char *body, size_t body_len, char *resp_body,
                             size_t resp_body_cap, long timeout_s) {
  char host[256];
  char path[1024];
  int port = 0;
  int https = 0;
  int rc = -1;
  int admission = egress_request_allowed(method, url, content_type, body, body_len);
  if (admission != 0) return admission;
  if (parse_url(url, host, sizeof(host), path, sizeof(path), &port, &https) != 0) {
    runtime_failure("invalid ingest url");
    return -1;
  }
  if (!strcmp(path, "/api/v1/" EDR_ALERT_WINDOW_RESULT_SUFFIX) || !strcmp(path, "/" EDR_ALERT_WINDOW_RESULT_SUFFIX)) {
    runtime_state_lock();
    int ready = https && !strcmp(path, "/api/v1/" EDR_ALERT_WINDOW_RESULT_SUFFIX) && alert_window_transport_configured();
    runtime_state_unlock();
    if (!ready) return record_egress_decision(EDR_EGRESS_REQUEST_DENIED, "alert_window_secure_transport_required");
  }
  if (!strcmp(path, "/api/v1/" EDR_ALERT_FILE_METADATA_RESULT_SUFFIX) ||
      !strcmp(path, "/" EDR_ALERT_FILE_METADATA_RESULT_SUFFIX)) {
    runtime_state_lock();
    int ready = https && !strcmp(path, "/api/v1/" EDR_ALERT_FILE_METADATA_RESULT_SUFFIX) &&
        alert_window_transport_configured();
    runtime_state_unlock();
    if (!ready) return record_egress_decision(EDR_EGRESS_REQUEST_DENIED, "file_metadata_secure_transport_required");
  }
  if (https && http2_enabled_for_url(url)) {
#ifdef EDR_HAVE_CURL_HTTP2
    int h2rc = curl_h2_request(method, url, content_type, body, body_len, resp_body, resp_body_cap, timeout_s, 0);
    if (h2rc == EDR_EGRESS_REQUEST_DENIED) return h2rc;
    if (h2rc == 0) {
      return 0;
    }
    if (edr_http_budget_is_telemetry(url) && edr_ingest_http_telemetry_deferred()) {
      return -1;
    }
    if (h2rc != -2) {
      if (http2_required_for_url(url)) {
        char reason[320];
        runtime_state_lock();
        if (s_http2_last_error[0]) {
          snprintf(reason, sizeof(reason), "HTTP/2 required: %s", s_http2_last_error);
        } else {
          snprintf(reason, sizeof(reason), "%s", "HTTP/2 required but h2 request failed");
        }
        runtime_state_unlock();
        runtime_failure(reason);
        return -1;
      }
    }
#endif
  }
  if (https && http2_required_for_url(url)) {
    runtime_failure("HTTP/2 required but h2 transport unavailable");
    return -1;
  }
  if (https && url_uses_control_http2_policy(url) && !control_http1_fallback_enabled()) {
    runtime_failure("control HTTP/1.1 fallback disabled and h2 transport unavailable");
    return -1;
  }
#ifdef EDR_HAVE_CURL_HTTP2
  if (https && curl_schannel_store_mtls_needs_libcurl_http1(url)) {
    return curl_h1_request(method, url, content_type, body, body_len, resp_body, resp_body_cap, timeout_s);
  }
#endif
  if (!https) {
    const char *allow = getenv("EDR_ALLOW_INSECURE_HTTP");
    if ((!allow || allow[0] != '1') && !is_local_or_private_host(host)) {
      runtime_failure("plain http denied for non-local host");
      return -1;
    }
  }
  if (!comm_circuit_allows()) {
    return -1;
  }
  /* The native keepalive pool charges TLS only when opening a connection. */
  if (!comm_budget_try(body_len + 512u, 1, 0, edr_http_budget_is_telemetry(url))) {
    return -1;
  }
  if (net_init() != 0) {
    runtime_failure("network init failed");
    return -1;
  }
  EdrNativeRequestAttemptContext attempt_ctx;
  memset(&attempt_ctx, 0, sizeof(attempt_ctx));
  attempt_ctx.resp_body = resp_body;
  attempt_ctx.resp_body_cap = resp_body_cap;
  attempt_ctx.host = host;
  attempt_ctx.port = port;
  attempt_ctx.https = https;
  attempt_ctx.telemetry = edr_http_budget_is_telemetry(url);
  EdrHttpRequestAttemptSpec request_spec;
  memset(&request_spec, 0, sizeof(request_spec));
  request_spec.signing = &s_request_signing;
  request_spec.method = method;
  request_spec.path = path;
  request_spec.host = host;
  request_spec.content_type = content_type;
  request_spec.body = body;
  request_spec.body_len = body_len;
  request_spec.tenant_id = s_tenant;
  request_spec.endpoint_id = s_endpoint;
  request_spec.user_id = s_user;
  request_spec.bearer_token = s_bearer;
  request_spec.permission_set = "telemetry:write,endpoint:attack_surface_report";
  request_spec.keepalive = http_keepalive_enabled();
  request_spec.alert_file_metadata = https && alert_file_metadata_delivery_header(method, path);
  request_spec.evidence_cache_policy = https && evidence_cache_policy_header(method, path);
  http_lock();
  EdrHttpAttemptOutcome outcome =
      edr_http_execute_request_attempts(&request_spec, 2u,
                                        native_request_now_ms, NULL,
                                        native_request_transmit, &attempt_ctx,
                                        NULL);
  http_unlock();
  if (outcome == EDR_HTTP_ATTEMPT_SUCCESS) {
    rc = 0;
  } else if (outcome == EDR_HTTP_ATTEMPT_RESPONSE_FAILURE) {
    rc = -2;
  }
  if (rc != 0 && runtime_string_empty(s_last_error)) {
    runtime_failure(https ? "https request failed" : "http request failed");
  }
  return rc;
}

static int native_request(const char *method, const char *url, const char *content_type,
                          const char *body, size_t body_len, char *resp_body,
                          size_t resp_body_cap) {
  return native_request_ex(method, url, content_type, body, body_len, resp_body, resp_body_cap, 0L);
}

static int build_suffix_url(char *url, size_t cap, const char *suffix) {
  char rest[sizeof(s_rest)];
  const char *tail = suffix ? suffix : "";
  size_t rest_len;
  size_t tail_len;
  size_t used;
  int add_separator;
  if (!url || cap == 0u || !runtime_string_copy(rest, sizeof(rest), s_rest)) {
    if (url && cap > 0u) {
      url[0] = '\0';
    }
    return 0;
  }
  rest_len = strlen(rest);
  tail_len = strlen(tail);
  if (rest_len >= cap) {
    url[0] = '\0';
    return 0;
  }
  memcpy(url, rest, rest_len);
  used = rest_len;
  add_separator = rest_len == 0u || rest[rest_len - 1u] != '/';
  if (add_separator) {
    if (used + 1u >= cap) {
      url[0] = '\0';
      return 0;
    }
    url[used++] = '/';
  }
  if (tail_len >= cap - used) {
    url[0] = '\0';
    return 0;
  }
  memcpy(url + used, tail, tail_len + 1u);
  return 1;
}

static int request_to_suffix_ex(const char *method, const char *suffix, const char *content_type,
                                const char *body, size_t body_len, char *resp_body,
                                size_t resp_body_cap, long timeout_s) {
  char url[1400];
  char fail_resp[512];
  char *out_body = resp_body;
  size_t out_cap = resp_body_cap;
  int rc;
  if (!out_body || out_cap == 0u) {
    fail_resp[0] = '\0';
    out_body = fail_resp;
    out_cap = sizeof(fail_resp);
  }
  if (!build_suffix_url(url, sizeof(url), suffix)) {
    runtime_failure("request URL exceeds capacity");
    return -1;
  }
  rc = native_request_ex(method, url, content_type, body, body_len, out_body, out_cap, timeout_s);
  if (edr_egress_is_policy_hold(rc) || rc == EDR_EGRESS_LOCAL_STATE_FAILURE) return rc;
  if (rc == 0) {
    route_note_success();
    return 0;
  }
  /* Local admission refusal is not evidence of an unhealthy server route. */
  if (edr_http_budget_is_telemetry(url) && edr_ingest_http_telemetry_deferred()) {
    return rc;
  }
  char last_error[sizeof(s_last_error)];
  runtime_string_copy(last_error, sizeof(last_error), s_last_error);
  if (!strcmp(suffix, EDR_ALERT_WINDOW_RESULT_SUFFIX) ||
      !strcmp(suffix, EDR_ALERT_FILE_METADATA_RESULT_SUFFIX)) {
    /* A proxy may echo request bytes. Never copy its body to diagnostics. */
    if (out_body && out_cap) out_body[0] = 0;
  }
  fprintf(stderr, "[ingest-http] request failed method=%s suffix=%s rc=%d err=%s resp=%.240s\n",
          method ? method : "-", suffix ? suffix : "-", rc, last_error[0] ? last_error : "-",
          out_body && out_body[0] ? out_body : "-");
  /* A slow or gateway-dropped fallback long-poll must not tear down a healthy
   * active control stream by rotating routes. */
  int skip_route_failover =
      suffix && strncmp(suffix, "ingest/poll-commands", 20) == 0 &&
      runtime_int_get(&s_stream_ready) != 0;
  if (rc == -1 && !skip_route_failover &&
      route_note_failure(last_error[0] ? last_error : "request_failed") &&
      method && strcmp(method, "GET") == 0) {
    if (out_body && out_cap > 0u) out_body[0] = '\0';
    if (!build_suffix_url(url, sizeof(url), suffix)) {
      runtime_failure("retry request URL exceeds capacity");
      return -1;
    }
    rc = native_request_ex(method, url, content_type, body, body_len, out_body, out_cap, timeout_s);
    if (rc == 0) {
      route_note_success();
    }
  }
  return rc;
}

static int request_to_suffix(const char *method, const char *suffix, const char *content_type,
                             const char *body, size_t body_len, char *resp_body,
                             size_t resp_body_cap) {
  return request_to_suffix_ex(method, suffix, content_type, body, body_len, resp_body, resp_body_cap, 0L);
}

int edr_ingest_http_post_json_suffix(const char *suffix, const char *body_json,
                                     char *resp_body, size_t resp_body_cap) {
  if (!edr_ingest_http_configured() || !suffix || !suffix[0] || !body_json) {
    return -1;
  }
  int rc = request_to_suffix("POST", suffix, "application/json", body_json, strlen(body_json), resp_body, resp_body_cap);
  if (edr_egress_is_policy_hold(rc) || rc == EDR_EGRESS_LOCAL_STATE_FAILURE) return rc;
  if (rc == 0) {
    note_http_request_success();
    return 0;
  }
  note_http_request_failure();
  if (runtime_string_empty(s_last_error)) {
    runtime_failure("json suffix post failed");
  }
  return -1;
}

int edr_ingest_http_get_suffix(const char *suffix, char *resp_body, size_t resp_body_cap) {
  if (!edr_ingest_http_configured() || !suffix || !suffix[0]) {
    return -1;
  }
  int rc = request_to_suffix("GET", suffix, NULL, NULL, 0u, resp_body, resp_body_cap);
  if (rc == 0) {
    note_http_request_success();
    return 0;
  }
  note_http_request_failure();
  if (runtime_string_empty(s_last_error)) {
    runtime_failure("suffix get failed");
  }
  return -1;
}

static void route_apply_csv(const char *csv, const char *primary) {
  char buf[4096];
  char current[512];
  int old_active;
  char *start;
  char *p;
  if (!csv || !csv[0]) {
    return;
  }
  runtime_state_lock();
  old_active = s_route_active;
  snprintf(current, sizeof(current), "%s", s_rest);
  memset(s_route_bases, 0, sizeof(s_route_bases));
  s_route_count = 0;
  if (primary && primary[0]) {
    route_add_base(primary);
  }
  snprintf(buf, sizeof(buf), "%s", csv);
  start = buf;
  for (p = buf; ; p++) {
    if (*p == ',' || *p == '\0') {
      char saved = *p;
      char *end;
      *p = '\0';
      while (*start && isspace((unsigned char)*start)) start++;
      end = start + strlen(start);
      while (end > start && isspace((unsigned char)*(end - 1))) {
        *(--end) = '\0';
      }
      route_add_base(start);
      if (saved == '\0') {
        break;
      }
      start = p + 1;
    }
  }
  if (s_route_count <= 0 && current[0]) {
    route_add_base(current);
  }
  s_route_active = 0;
  if (current[0]) {
    int i;
    for (i = 0; i < s_route_count; i++) {
      if (strcmp(s_route_bases[i], current) == 0) {
        s_route_active = i;
        break;
      }
    }
  }
  if (old_active != s_route_active) {
    route_apply_active();
  }
  runtime_state_unlock();
}

static int route_url_is_loopback_http(const char *url) {
  if (!url) return 0;
  return strncmp(url, "http://127.0.0.1", 16) == 0 ||
         strncmp(url, "http://localhost", 16) == 0 ||
         strncmp(url, "http://[::1]", 12) == 0;
}

void edr_ingest_http_seed_routes_csv(const char *csv, const char *primary, int allow_insecure) {
  char filtered[4096];
  char buf[4096];
  size_t out_len = 0;
  char *start;
  char *p;
  if (!csv || !csv[0]) {
    return;
  }
  runtime_state_lock();
  if (s_relay_url[0]) {
    runtime_state_unlock();
    return;
  }
  runtime_state_unlock();
  filtered[0] = '\0';
  snprintf(buf, sizeof(buf), "%s", csv);
  start = buf;
  for (p = buf;; p++) {
    if (*p == ',' || *p == '\0') {
      char saved = *p;
      char *end;
      *p = '\0';
      while (*start && isspace((unsigned char)*start)) start++;
      end = start + strlen(start);
      while (end > start && isspace((unsigned char)*(end - 1))) *(--end) = '\0';
      if (start[0] &&
          (strncmp(start, "https://", 8) == 0 ||
           (strncmp(start, "http://", 7) == 0 && (allow_insecure || route_url_is_loopback_http(start))))) {
        int n = snprintf(filtered + out_len, sizeof(filtered) - out_len, "%s%s",
                         out_len > 0 ? "," : "", start);
        if (n > 0 && (size_t)n < sizeof(filtered) - out_len) {
          out_len += (size_t)n;
        }
      }
      if (saved == '\0') break;
      start = p + 1;
    }
  }
  if (filtered[0]) {
    route_apply_csv(filtered, primary);
  }
}

static int edr_ingest_http_refresh_route_profile(int force) {
  char suffix[512];
  char resp[32768];
  char csv[4096];
  char primary[512];
  char version[96];
  int64_t v = 0;
  int64_t now = monotonic_ms_now();
  int64_t interval_ms = (int64_t)env_ul_clamped("EDR_ROUTE_PROFILE_REFRESH_MS", 300000ul, 30000ul, 3600000ul);
  if (!edr_ingest_http_configured()) {
    return -1;
  }
  runtime_state_lock();
  if (s_relay_url[0]) {
    runtime_state_unlock();
    return -1;
  }
  if (!force && s_route_profile_last_mono_ms > 0 && now - s_route_profile_last_mono_ms < interval_ms) {
    runtime_state_unlock();
    return 0;
  }
  s_route_profile_last_mono_ms = now;
  snprintf(suffix, sizeof(suffix), "agent/comms-route-profile?endpoint_id=%s&tenant_id=%s",
           s_endpoint, s_tenant);
  runtime_state_unlock();
  resp[0] = '\0';
  if (request_to_suffix("GET", suffix, NULL, NULL, 0u, resp, sizeof(resp)) != 0) {
    return -1;
  }
  csv[0] = '\0';
  primary[0] = '\0';
  version[0] = '\0';
  (void)json_get_string(resp, "base_urls_csv", csv, sizeof(csv));
  (void)json_get_string(resp, "primary_base_url", primary, sizeof(primary));
  (void)json_get_string(resp, "profile_version", version, sizeof(version));
  runtime_state_lock();
  if (json_get_int64(resp, "failover_after_failures", &v) == 0 && v >= 1 && v <= 10) {
    s_route_failover_after = (int)v;
  }
  if (json_get_int64(resp, "failover_cooldown_ms", &v) == 0 && v >= 1000 && v <= 3600000) {
    s_route_failover_cooldown_ms = v;
  }
  if (csv[0] || primary[0]) {
    route_apply_csv(csv[0] ? csv : primary, primary);
    if (version[0]) {
      snprintf(s_route_profile_version, sizeof(s_route_profile_version), "%s", version);
    }
    char applied_version[sizeof(s_route_profile_version)];
    char active_base[sizeof(s_rest)];
    int route_count = s_route_count;
    int route_active = s_route_active;
    snprintf(applied_version, sizeof(applied_version), "%s",
             s_route_profile_version[0] ? s_route_profile_version : "unknown");
    snprintf(active_base, sizeof(active_base), "%s", s_rest);
    runtime_state_unlock();
    fprintf(stderr, "[route] profile applied version=%s routes=%d active=%d base=%s\n",
            applied_version, route_count, route_active + 1, active_base);
    return 0;
  }
  runtime_state_unlock();
  return 0;
}

static int native_get_to_file(const char *url, FILE *out, size_t max_bytes,
                              EdrAgentConfigHeaders *out_agent_config,
                              int io_timeout_ms, int max_attempts,
                              const char *cached_sha256, const char *update_command_id) {
  char host[256];
  char path[1024];
  int port = 0;
  int https = 0;
  int rc = -1;
  char req[8192];
  int admission = update_command_id ? egress_upgrade_download_allowed(update_command_id, url) :
                                     egress_request_allowed("GET", url, NULL, NULL, 0u);
  if (admission != 0) return admission;
  if (cached_sha256 && cached_sha256[0]) {
    if (strlen(cached_sha256) != 64u || !out_agent_config) return -1;
    for (size_t i = 0u; i < 64u; ++i) if (!isxdigit((unsigned char)cached_sha256[i])) return -1;
  }
  if (!out || parse_url(url, host, sizeof(host), path, sizeof(path), &port, &https) != 0) {
    runtime_failure("invalid ingest url");
    return -1;
  }
  if (!https) {
    const char *allow = getenv("EDR_ALLOW_INSECURE_HTTP");
    if ((!allow || allow[0] != '1') && !is_local_or_private_host(host)) {
      runtime_failure("plain http denied for non-local host");
      return -1;
    }
  }
  if (!comm_circuit_allows()) {
    return -1;
  }
  if (!comm_budget_try(512u, 1, 0, 0)) {
    return -1;
  }
  if (net_init() != 0) {
    runtime_failure("network init failed");
    return -1;
  }
  http_lock();
  if (io_timeout_ms <= 0) {
    io_timeout_ms = (int)env_ul_clamped("EDR_HTTP_SOCKET_TIMEOUT_MS", 10000ul,
                                       1000ul, 120000ul);
  }
  if (max_attempts < 1) max_attempts = 1;
  if (max_attempts > 3) max_attempts = 3;
  s_http_request_timeout_override_ms = io_timeout_ms;
  for (int attempt = 0; attempt < max_attempts; attempt++) {
    if (update_command_id) {
      admission = egress_upgrade_download_allowed(update_command_id, url);
      if (admission != 0) { rc = admission; break; }
    }
    int reusable = 0;
    int rn;
    EdrHttpConn *conn = http_conn_get_locked(host, port, https, 0);
    if (!conn) {
      continue;
    }
    socket_set_timeout_ms(conn->fd, io_timeout_ms);
    rn = append_request_headers(req, sizeof(req), "GET", path, host, NULL, NULL, 0u);
    if (rn <= 0) {
      runtime_failure("http request build failed");
      http_conn_close_locked();
      break;
    }
    if (cached_sha256 && cached_sha256[0]) {
      /* The existing signed builder ends with CRLF CRLF. Insert a validated
       * opaque content validator before the final empty line. */
      int extra = snprintf(req + rn - 2, sizeof(req) - (size_t)rn + 2u,
                           "If-None-Match: \"%s\"\r\n\r\n", cached_sha256);
      if (extra <= 0 || (size_t)extra >= sizeof(req) - (size_t)rn + 2u) {
        runtime_failure("conditional get header build failed");
        http_conn_close_locked();
        break;
      }
      rn = rn - 2 + extra;
    }
    int not_modified = 0;
    EdrHttpAttemptOutcome response_outcome = EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    if (http_conn_write_all(conn, req, (size_t)rn) == 0) {
      response_outcome = read_http_response_to_file_from_recv(
          http_socket_recv_adapter, conn, out, max_bytes, &reusable, out_agent_config,
          cached_sha256 && cached_sha256[0], &not_modified);
    }
    if (response_outcome == EDR_HTTP_ATTEMPT_SUCCESS) {
      rc = not_modified ? 1 : 0;
      conn->last_used_mono_ms = monotonic_ms_now();
      socket_set_timeout_ms(conn->fd, (int)env_ul_clamped(
          "EDR_HTTP_SOCKET_TIMEOUT_MS", 10000ul, 1000ul, 120000ul));
      if (!reusable || !http_keepalive_enabled()) {
        http_conn_close_locked();
      }
      break;
    }
    http_conn_close_locked();
    if (fseek(out, 0L, SEEK_SET) == 0) {
#if defined(_WIN32)
      if (_chsize(_fileno(out), 0) != 0) {
        runtime_failure("http get output truncate failed");
        break;
      }
#else
      if (ftruncate(fileno(out), 0) != 0) {
        runtime_failure("http get output truncate failed");
        break;
      }
#endif
    }
    if (response_outcome != EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE) {
      if (response_outcome == EDR_HTTP_ATTEMPT_RESPONSE_FAILURE) {
        rc = -2;
      }
      break;
    }
  }
  s_http_request_timeout_override_ms = 0;
  http_unlock();
  net_done();
  if (rc < 0 && runtime_string_empty(s_last_error)) {
    runtime_failure(https ? "https get failed" : "http get failed");
  }
  return rc;
}

static int get_url_to_file_conditional_owned(const char *url,
                                                 const char *file_path,
                                                 size_t max_bytes,
                                                 EdrAgentConfigHeaders *headers,
                                                 int timeout_ms,
                                                 int max_attempts,
                                                 const char *cached_sha256,
                                                 const char *update_command_id) {
	FILE *f;
	size_t cap;
	int rc;
  if (!url || !url[0] || !file_path || !file_path[0] || !edr_ingest_http_configured()) {
    return -1;
  }
  cap = max_bytes;
  if (cap < 4096u) {
    cap = 4096u;
  }
  /* 上限 256MiB：取证采集器(velociraptor ~80MB)经此通道下载;响应是流式写文件(逐块受 max_bytes 约束),
   * 内存不随文件增长。小请求(配置/规则/manifest)按各自传入的 max_bytes 生效,本上限只抬高天花板。 */
  if (cap > 256u * 1024u * 1024u) {
    cap = 256u * 1024u * 1024u;
  }
  f = fopen(file_path, "wb");
	if (!f) {
		runtime_failure("http get output open failed");
		return -1;
	}
	if (headers) {
		memset(headers, 0, sizeof(*headers));
	}
	rc = native_get_to_file(url, f, cap, headers, timeout_ms, max_attempts, cached_sha256,
                          update_command_id);
	if (fclose(f) != 0 && rc >= 0) rc = -1;
	if (rc < 0) {
		(void)remove(file_path);
    if (update_command_id && (edr_egress_is_policy_hold(rc) ||
        rc == EDR_EGRESS_LOCAL_STATE_FAILURE)) return rc;
    note_http_request_failure();
    return -1;
  }
	note_http_request_success();
	return rc;
}

int edr_ingest_http_get_url_to_file_conditional(const char *url,
    const char *file_path, size_t max_bytes, EdrAgentConfigHeaders *headers,
    int timeout_ms, int max_attempts, const char *cached_sha256) {
  return get_url_to_file_conditional_owned(url, file_path, max_bytes, headers,
      timeout_ms, max_attempts, cached_sha256, NULL);
}

int edr_ingest_http_get_agent_update_url_to_file(const char *command_id,
    const char *url, const char *file_path, size_t max_bytes) {
  /* Check durable authority before creating/truncating any staging file. */
  int admission = egress_upgrade_download_allowed(command_id, url);
  if (admission) return admission;
  return get_url_to_file_conditional_owned(url, file_path, max_bytes, NULL, 0, 2,
                                            NULL, command_id);
}

int edr_ingest_http_get_url_to_file_meta_bounded(const char *url, const char *file_path,
                                                 size_t max_bytes, EdrAgentConfigHeaders *headers,
                                                 int timeout_ms, int max_attempts) {
  return edr_ingest_http_get_url_to_file_conditional(url, file_path, max_bytes, headers,
                                                    timeout_ms, max_attempts, NULL);
}

int edr_ingest_http_get_url_to_file_meta(const char *url, const char *file_path,
                                         size_t max_bytes, EdrAgentConfigHeaders *headers) {
  return edr_ingest_http_get_url_to_file_meta_bounded(
      url, file_path, max_bytes, headers, 0, 2);
}

int edr_ingest_http_get_url_to_file(const char *url, const char *file_path, size_t max_bytes) {
  return edr_ingest_http_get_url_to_file_meta(url, file_path, max_bytes, NULL);
}

static void sleep_poll_ms(int ms);
static int poll_dispatch_one(const char *obj);

static int ws_recv_some(EdrWsConn *c, char *buf, int cap) {
  if (!c || cap <= 0) {
    return -1;
  }
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (c->ssl) {
    int n = SSL_read(c->ssl, buf, cap);
    if (n > 0) {
      return n;
    }
    {
      int e = SSL_get_error(c->ssl, n);
      if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
        return -2;
      }
#ifdef _WIN32
      if (e == SSL_ERROR_SYSCALL) {
        int se = WSAGetLastError();
        if (se == WSAETIMEDOUT || se == WSAEWOULDBLOCK) {
          return -2;
        }
        if (n < 0 && se == 0 && ERR_peek_error() == 0) {
          return -2;
        }
      }
#else
      if (e == SSL_ERROR_SYSCALL && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        return -2;
      }
      if (e == SSL_ERROR_SYSCALL && n < 0 && errno == 0 && ERR_peek_error() == 0) {
        return -2;
      }
#endif
    }
    return -1;
  }
#endif
#ifdef _WIN32
  {
    int n = recv(c->fd, buf, cap, 0);
    if (n < 0) {
      int e = WSAGetLastError();
      if (e == WSAETIMEDOUT || e == WSAEWOULDBLOCK) {
        return -2;
      }
    }
    return n;
  }
#else
  {
    ssize_t n = recv(c->fd, buf, (size_t)cap, 0);
    if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
      return -2;
    }
    return (int)n;
  }
#endif
}

static int ws_write_all(EdrWsConn *c, const uint8_t *buf, size_t len) {
  size_t off = 0;
  if (!c || !buf) {
    return -1;
  }
  while (off < len && runtime_int_get(&s_poll_run)) {
#ifdef EDR_HAVE_OPENSSL_HTTP
    if (c->ssl) {
      int n = SSL_write(c->ssl, buf + off, (int)(len - off));
      if (n <= 0) {
        int e = SSL_get_error(c->ssl, n);
        if (e == SSL_ERROR_WANT_READ || e == SSL_ERROR_WANT_WRITE) {
          sleep_poll_ms(10);
          continue;
        }
        return -1;
      }
      off += (size_t)n;
      continue;
    }
#endif
#ifdef _WIN32
    {
      int n = send(c->fd, (const char *)buf + off, (int)(len - off), 0);
      if (n <= 0) {
        return -1;
      }
      off += (size_t)n;
    }
#else
    {
      ssize_t n = send(c->fd, (const char *)buf + off, len - off, 0);
      if (n <= 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
          sleep_poll_ms(10);
          continue;
        }
        return -1;
      }
      off += (size_t)n;
    }
#endif
  }
  return off == len ? 0 : -1;
}

static void ws_close_conn(EdrWsConn *c) {
  if (!c) {
    return;
  }
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (c->ssl) {
    SSL_shutdown(c->ssl);
    SSL_free(c->ssl);
    c->ssl = NULL;
  }
  if (c->ctx) {
    SSL_CTX_free(c->ctx);
    c->ctx = NULL;
  }
#endif
  if (c->fd != EDR_SOCKET_INVALID) {
    close_fd(c->fd);
    c->fd = EDR_SOCKET_INVALID;
  }
}

static int build_control_stream_url(char *url, size_t cap) {
  char suffix[1200];
  int h2_cap;
  int n;
  if (!url || cap == 0u) {
    return 0;
  }
  h2_cap = control_http2_client_enabled();
  runtime_state_lock();
  n = snprintf(suffix, sizeof(suffix),
               "ingest/control/stream?endpoint_id=%s&agent_version=%s&policy_version=%s&dict_ver=%s&schema_ver=%s&profile_id=%s&h2=%d&zstd=%d",
               s_endpoint,
               s_agent_ver, s_policy_version[0] ? s_policy_version : "local",
               s_control_dict_ver, s_control_schema_ver, s_control_profile_id,
               h2_cap ? 1 : 0, s_control_zstd ? 1 : 0);
  runtime_state_unlock();
  if (n < 0 || (size_t)n >= sizeof(suffix) || !build_suffix_url(url, cap, suffix)) {
    url[0] = '\0';
    runtime_failure("control stream URL exceeds capacity");
    return 0;
  }
  return 1;
}

static int stream_connect_once(EdrWsConn *out) {
  char url[1400];
  char host[256];
  char path[1024];
  char req[4096];
  int port = 0;
  int https = 0;
  int rn;
  if (!out || !edr_ingest_http_configured()) {
    return -1;
  }
  memset(out, 0, sizeof(*out));
  out->fd = EDR_SOCKET_INVALID;
  if (!build_control_stream_url(url, sizeof(url))) {
    return -1;
  }
  if (egress_request_allowed("GET", url, NULL, NULL, 0u) != 0) return EDR_EGRESS_REQUEST_DENIED;
  if (parse_url(url, host, sizeof(host), path, sizeof(path), &port, &https) != 0) {
    return -1;
  }
  if (!comm_circuit_allows() || !comm_budget_try(2048u, 1, https, 0) || net_init() != 0) {
    return -1;
  }
  if (tcp_connect_http_route(host, port, https, &out->fd) != 0) {
    net_done();
    return -1;
  }
  socket_set_timeout_ms(out->fd, 1000);
  if (https) {
#ifdef EDR_HAVE_OPENSSL_HTTP
    out->ctx = new_https_ctx();
    if (!out->ctx) {
      ws_close_conn(out);
      net_done();
      return -1;
    }
    out->ssl = SSL_new(out->ctx);
    if (!out->ssl) {
      ws_close_conn(out);
      net_done();
      return -1;
    }
#ifdef _WIN32
    SSL_set_fd(out->ssl, (int)out->fd);
#else
    SSL_set_fd(out->ssl, out->fd);
#endif
    (void)SSL_set_tlsext_host_name(out->ssl, host);
    if (!https_set_peer_identity(out->ssl, host)) {
      ws_close_conn(out);
      net_done();
      return -1;
    }
    if (SSL_connect(out->ssl) != 1) {
      runtime_failure_openssl("control stream tls connect failed");
      ws_close_conn(out);
      net_done();
      return -1;
    }
#else
    runtime_failure("control stream https requested but OpenSSL disabled");
    ws_close_conn(out);
    net_done();
    return -1;
#endif
  }
  rn = snprintf(req, sizeof(req),
                "GET %s HTTP/1.1\r\n"
                "Host: %s\r\n"
                "Accept: application/x-ndjson\r\n"
                "Cache-Control: no-cache\r\n",
                path, host);
  if (rn <= 0 || (size_t)rn >= sizeof(req)) {
    ws_close_conn(out);
    net_done();
    return -1;
  }
  rn = append_common_headers(req, sizeof(req), (size_t)rn);
  if (rn <= 0) {
    ws_close_conn(out);
    net_done();
    return -1;
  }
  rn = append_signature_headers(req, sizeof(req), (size_t)rn, "GET", path, NULL, 0u);
  if (rn <= 0) {
    ws_close_conn(out);
    net_done();
    return -1;
  }
  {
    size_t used = (size_t)rn;
    int m = snprintf(req + used, sizeof(req) - used, "Connection: keep-alive\r\n\r\n");
    if (m <= 0 || (size_t)m >= sizeof(req) - used ||
        ws_write_all(out, (const uint8_t *)req, used + (size_t)m) != 0) {
      ws_close_conn(out);
      net_done();
      return -1;
    }
  }
  return 0;
}

static void stream_process_line(const char *line) {
  if (!line || !line[0]) {
    return;
  }
  if (!strchr(line, '{')) {
    return;
  }
  edr_ingest_http_control_probe_on_frame();
  edr_ingest_http_backoff_on_success();
  if (strstr(line, "\"type\":\"command_envelope\"") || strstr(line, "\"command_id\"")) {
    edr_transport_v2_on_control("command_envelope");
    if (poll_dispatch_one(line) == 0) {
      note_control_stream_activity();
    }
  } else if (strstr(line, "\"type\":\"server_hello\"")) {
    int64_t batch_events = 0;
    int64_t flush_s = 0;
    int64_t sampling_pct = 0;
    char dict_ver[sizeof(s_control_dict_ver)];
    char schema_ver[sizeof(s_control_schema_ver)];
    char profile_id[sizeof(s_control_profile_id)];
    char qos_dscp[sizeof(s_control_qos_dscp)];
    char threshold[sizeof(s_control_threshold)];
    char protocol[32];
    int h2;
    int zstd;
    int backpressure;
    int newly_verified = 0;
    runtime_state_lock();
    snprintf(dict_ver, sizeof(dict_ver), "%s", s_control_dict_ver);
    snprintf(schema_ver, sizeof(schema_ver), "%s", s_control_schema_ver);
    snprintf(profile_id, sizeof(profile_id), "%s", s_control_profile_id);
    snprintf(qos_dscp, sizeof(qos_dscp), "%s", s_control_qos_dscp);
    snprintf(threshold, sizeof(threshold), "%s", s_control_threshold);
    protocol[0] = '\0';
    h2 = s_control_h2;
    zstd = s_control_zstd;
    backpressure = s_control_backpressure_enabled;
    sampling_pct = (int64_t)s_control_sampling_pct;
    runtime_state_unlock();
    (void)json_get_string(line, "dict_ver", dict_ver, sizeof(dict_ver));
    (void)json_get_string(line, "schema_ver", schema_ver, sizeof(schema_ver));
    (void)json_get_string(line, "profile_id", profile_id, sizeof(profile_id));
    (void)json_get_string(line, "qos_dscp", qos_dscp, sizeof(qos_dscp));
    (void)json_get_string(line, "threshold", threshold, sizeof(threshold));
    (void)json_get_string(line, "protocol", protocol, sizeof(protocol));
    (void)json_get_bool(line, "h2", &h2);
    (void)json_get_bool(line, "zstd", &zstd);
    (void)json_get_bool(line, "backpressure_enabled", &backpressure);
    int have_batch = json_get_int64(line, "batch_events", &batch_events) == 0;
    int have_flush = json_get_int64(line, "flush_interval_s", &flush_s) == 0;
    if (have_batch || have_flush) {
      if (batch_events < 0) batch_events = 0;
      if (batch_events > 50000) batch_events = 50000;
      if (flush_s < 0) flush_s = 0;
      if (flush_s > 300) flush_s = 300;
      edr_event_batch_apply_profile((uint32_t)batch_events, (int)flush_s);
    }
    if (json_get_int64(line, "sampling_pct", &sampling_pct) == 0 && sampling_pct > 0) {
      if (sampling_pct > 100) sampling_pct = 100;
    }
    runtime_state_lock();
    if (!s_stream_verified) {
      s_stream_verified = 1;
      s_stream_ready = 1;
      snprintf(s_control_stream_status, sizeof(s_control_stream_status), "%s", "connected");
      newly_verified = 1;
    }
    runtime_state_unlock();
#ifdef EDR_HAVE_CURL_HTTP2
    if (protocol[0]) {
      (void)note_negotiated_protocol_name(protocol, 1);
    } else if (h2) {
      (void)note_negotiated_protocol_name("h2", 1);
    }
#endif
    if (newly_verified) {
      note_http_request_success();
      note_control_stream_success();
      route_note_success();
      fprintf(stderr, "[ingest-stream] control stream verified endpoint=%s\n", s_endpoint);
    }
    note_control_stream_activity();
    edr_ingest_http_apply_telemetry_profile(dict_ver, schema_ver, profile_id,
                                            h2, zstd, qos_dscp,
                                            (unsigned)sampling_pct, threshold,
                                            backpressure);
    edr_transport_v2_on_control("server_hello");
  } else if (strstr(line, "\"type\":\"server_drain\"")) {
    runtime_stream_state_set(0, 0);
    runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "draining");
    note_control_stream_activity();
    edr_transport_v2_on_control("server_drain");
  } else if (strstr(line, "\"type\":\"heartbeat\"")) {
    note_control_stream_heartbeat();
    note_control_stream_activity();
    edr_transport_v2_on_control("heartbeat");
  }
}

static int stream_consume_bytes(char *line, size_t line_cap, size_t *line_len,
                                const char *buf, size_t len) {
  size_t i;
  if (!line || !line_len || !buf || line_cap == 0u) {
    return -1;
  }
  for (i = 0; i < len; i++) {
    char c = buf[i];
    if (c == '\r') {
      continue;
    }
    if (c == '\n') {
      line[*line_len] = '\0';
      stream_process_line(line);
      *line_len = 0;
      continue;
    }
    if (*line_len + 1u < line_cap) {
      line[(*line_len)++] = c;
    } else {
      *line_len = 0;
      runtime_failure("control stream line too large");
      return -1;
    }
  }
  return 0;
}

static int stream_read_loop(EdrWsConn *conn) {
  char buf[8192];
  size_t used = 0;
  char line[262144];
  size_t line_len = 0;
  int status_ok = 0;
  if (!conn) {
    return -1;
  }
  for (;;) {
    int n;
    if (used >= sizeof(buf) - 1u) {
      return -1;
    }
    n = ws_recv_some(conn, buf + used, (int)(sizeof(buf) - 1u - used));
    if (n == -2) {
      if (!runtime_int_get(&s_poll_run)) {
        return -1;
      }
      continue;
    }
    if (n <= 0) {
      return -1;
    }
    used += (size_t)n;
    buf[used] = '\0';
    {
      char *hdr = strstr(buf, "\r\n\r\n");
      if (!hdr) {
        continue;
      }
      status_ok = (strncmp(buf, "HTTP/1.1 2", 10u) == 0 || strncmp(buf, "HTTP/1.0 2", 10u) == 0);
      if (!status_ok) {
        return -1;
      }
      if (used > (size_t)(hdr + 4 - buf)) {
        if (stream_consume_bytes(line, sizeof(line), &line_len, hdr + 4,
                                 used - (size_t)(hdr + 4 - buf)) != 0) {
          return -1;
        }
      }
      break;
    }
  }
  while (runtime_int_get(&s_poll_run)) {
    int n = ws_recv_some(conn, buf, (int)(sizeof(buf) - 1u));
    if (n == -2) {
      continue;
    }
    if (n <= 0) {
      return -1;
    }
    if (stream_consume_bytes(line, sizeof(line), &line_len, buf, (size_t)n) != 0) {
      return -1;
    }
  }
  return 0;
}

static int post_to_suffix(const char *suffix, const char *body) {
  char url[1024];
  if (!build_suffix_url(url, sizeof(url), suffix)) {
    runtime_failure("post URL exceeds capacity");
    note_http_request_failure();
    return -1;
  }
  int rc = native_post_json(url, body, strlen(body));
  if (rc == 0) {
    note_http_request_success();
  } else if (runtime_string_empty(s_last_error)) {
    note_http_request_failure();
    runtime_failure("native post failed");
  } else {
    note_http_request_failure();
  }
  return rc;
}

int edr_ingest_http_post_report_events(const char *batch_id, const uint8_t *header12, size_t header_len,
                                       const uint8_t *payload, size_t payload_len) {
  if (!edr_ingest_http_configured() || !batch_id || !header12 || header_len < 12u || !payload ||
      payload_len == 0u) {
    return -1;
  }
  char scope_reason[128];
  if (!edr_egress_batch_validate_scope(header12, header_len, payload, payload_len,
                                       s_tenant, s_endpoint, scope_reason, sizeof(scope_reason))) {
    runtime_failure(scope_reason);
    if (!strcmp(scope_reason,"rule_projection_authority_unavailable") ||
        !strcmp(scope_reason,"egress_validation_allocation_failed")) return EDR_EGRESS_LOCAL_STATE_FAILURE;
    return EDR_EGRESS_REQUEST_DENIED;
  }
  char receipt[8192];
  receipt[0] = '\0';
  if (report_events_v2_should_use()) {
    uint8_t *env = NULL;
    size_t env_len = 0u;
    int v2rc;
    if (build_report_events_v2_envelope(batch_id, header12, header_len, payload, payload_len,
                                        &env, &env_len) == 0) {
      runtime_state_lock();
      s_report_events_post_attempt_body_bytes += (uint64_t)env_len;
      runtime_state_unlock();
      edr_validation_trace_request(batch_id, env, env_len, "application/x-protobuf");
      v2rc = request_to_suffix("POST", "ingest/report-events", "application/x-protobuf",
                               (const char *)env, env_len, receipt, sizeof(receipt));
      free(env);
      if (edr_report_events_policy_held(receipt,s_tenant,s_endpoint,batch_id,
                                        header12,header_len,payload,payload_len)) {
        runtime_failure("server evidence projection policy held; immutable batch retained");
        return EDR_REPORT_EVENTS_POLICY_HELD;
      }
      if (v2rc == 0 && !edr_report_events_acknowledged(receipt, s_endpoint, batch_id,
                                                     header12, header_len, payload, payload_len)) {
        runtime_failure("report-events receipt missing, incomplete or mismatched");
        v2rc = -1;
      }
      if (v2rc == 0) {
        char owner_reason[128];
        if (edr_egress_batch_note_receipt(header12, header_len, payload, payload_len,
                                         owner_reason, sizeof(owner_reason)) != 1) {
          runtime_failure(owner_reason);
          note_http_request_failure();
          return -1; /* Keep immutable queue bytes until the cache ACK is durable. */
        }
        runtime_state_lock();
        s_report_events_v2_ok++;
        s_report_events_post_ok++;
        s_report_events_post_ok_body_bytes += (uint64_t)env_len;
        runtime_state_unlock();
        note_http_request_success();
        return 0;
      }
      runtime_state_lock();
      s_report_events_v2_fail++;
      runtime_state_unlock();
      note_http_request_failure();
      if (!env_bool_default("EDR_REPORT_EVENTS_V2_FALLBACK_JSON", 0)) {
        log_native_post_failure("report-events-v2", v2rc);
        return -1;
      }
    } else {
      runtime_state_lock();
      s_report_events_v2_fail++;
      runtime_state_unlock();
      if (!env_bool_default("EDR_REPORT_EVENTS_V2_FALLBACK_JSON", 0)) {
        runtime_failure("report-events-v2 envelope build failed");
        return -1;
      }
    }
  }
  size_t raw_len = header_len + payload_len;
  size_t b64_cap = (raw_len / 3u + 2u) * 4u + 16u;
  char *b64 = (char *)malloc(b64_cap);
  if (!b64) {
    return -1;
  }
  uint8_t *raw = (uint8_t *)malloc(raw_len);
  if (!raw) {
    free(b64);
    return -1;
  }
  memcpy(raw, header12, header_len);
  memcpy(raw + header_len, payload, payload_len);
  if (b64_encode(raw, raw_len, b64, b64_cap) < 0) {
    free(b64);
    free(raw);
    return -1;
  }
  free(raw);

  size_t body_cap = strlen(b64) + strlen(s_endpoint) + strlen(batch_id) + strlen(s_agent_ver) + 128u;
  char *body = (char *)malloc(body_cap);
  if (!body) {
    free(b64);
    return -1;
  }
  snprintf(body, body_cap,
           "{\"endpoint_id\":\"%s\",\"batch_id\":\"%s\",\"agent_version\":\"%s\",\"payload\":\"%s\"}",
           s_endpoint, batch_id, s_agent_ver, b64);
  free(b64);
  size_t body_len = strlen(body);
  runtime_state_lock();
  s_report_events_post_attempt_body_bytes += (uint64_t)body_len;
  runtime_state_unlock();
  edr_validation_trace_request(batch_id, body, body_len, "application/json");
  int rc = request_to_suffix("POST", "ingest/report-events", "application/json",
                             body, body_len, receipt, sizeof(receipt));
  free(body);
  if (edr_report_events_policy_held(receipt,s_tenant,s_endpoint,batch_id,
                                    header12,header_len,payload,payload_len)) {
    runtime_failure("server evidence projection policy held; immutable batch retained");
    return EDR_REPORT_EVENTS_POLICY_HELD;
  }
  if (rc == 0 && !edr_report_events_acknowledged(receipt, s_endpoint, batch_id,
                                               header12, header_len, payload, payload_len)) {
    runtime_failure("report-events receipt missing, incomplete or mismatched");
    rc = -1;
  }
  if (rc == 0) {
    char owner_reason[128];
    if (edr_egress_batch_note_receipt(header12, header_len, payload, payload_len,
                                     owner_reason, sizeof(owner_reason)) != 1) {
      runtime_failure(owner_reason);
      rc = -1;
    }
  }
  if (rc == 0) note_http_request_success();
  else note_http_request_failure();
  if (rc != 0) {
    log_native_post_failure("report-events", rc);
    return -1;
  }
  runtime_state_lock();
  s_report_events_post_ok++;
  s_report_events_post_ok_body_bytes += (uint64_t)body_len;
  runtime_state_unlock();
  return 0;
}

static EdrHealthUpload s_health_upload;
static int send_engine_health(const char *body, char *reply, size_t cap, void *ctx) {
  (void)ctx;
  cJSON *root = cJSON_Parse(body);
  if (!root) return -1;
  int delta = cJSON_GetObjectItemCaseSensitive(root, "engine_health_update") != NULL;
  cJSON_Delete(root);
  return edr_ingest_http_post_json_suffix(delta ? "ingest/engine-health/delta" :
      "ingest/engine-health", body, reply, cap);
}

int edr_ingest_http_post_engine_health_json(const char *body_json) {
  if (!edr_ingest_http_configured() || !body_json || !body_json[0]) {
    return -1;
  }

  char reason[128];
  char *minimal = edr_egress_health_project(body_json, reason, sizeof(reason));
  if (!minimal) {
    runtime_string_set(s_last_error, sizeof(s_last_error), reason);
    return EDR_EGRESS_REQUEST_DENIED;
  }
  int rc = edr_health_upload(&s_health_upload, minimal, edr_monotonic_ns(),
                             send_engine_health, NULL);
  free(minimal);
  if (rc != 0) {
    log_native_post_failure("engine_health", rc);
    return -1;
  }
  return 0;
}

int edr_ingest_http_control_stream_active(void) {
  return control_stream_ready_lease_valid();
}

int edr_ingest_http_post_heartbeat(void) {
  char *endpoint = NULL;
  char *agent = NULL;
  char *policy = NULL;
  char body[512];
  int n;
  int rc;
  if (!edr_ingest_http_configured() || !s_endpoint[0]) {
    return -1;
  }
  endpoint = json_escape_alloc(s_endpoint);
  agent = json_escape_alloc(s_agent_ver[0] ? s_agent_ver : EDR_AGENT_VERSION_STRING);
  policy = json_escape_alloc(s_policy_version[0] ? s_policy_version : "local");
  if (!endpoint || !agent || !policy) {
    free(endpoint);
    free(agent);
    free(policy);
    return -1;
  }
  n = snprintf(body, sizeof(body),
               "{\"endpoint_id\":\"%s\",\"agent_version\":\"%s\",\"policy_version\":\"%s\"}",
               endpoint, agent, policy);
  free(endpoint);
  free(agent);
  free(policy);
  if (n <= 0 || (size_t)n >= sizeof(body)) {
    return -1;
  }
  rc = post_to_suffix("ingest/heartbeat", body);
  if (rc != 0) {
    log_native_post_failure("heartbeat", rc);
    return -1;
  }
  return 0;
}

int edr_ingest_http_post_config_status(const char *tenant_id,
                                       const char *endpoint_id,
                                       const char *agent_version,
                                       const char *policy_version,
                                       const char *config_hash,
                                       const char *config_sequence,
                                       const char *config_nonce,
                                       const char *config_signature,
                                       const char *signing_key_id,
                                       int verified,
                                       const char *reject_reason,
                                       const char *desired_version,
                                       const char *desired_hash,
                                       const char *apply_status,
                                       int restart_required,
                                       const EdrEvidenceCachePolicyReceipt *cache) {
  char *tenant = NULL;
  char *endpoint = NULL;
  char *agent = NULL;
  char *policy = NULL;
  char *hash = NULL;
  char *nonce = NULL;
  char *sig = NULL;
  char *key_id = NULL;
  char *reject = NULL;
  char *desired_ver = NULL;
  char *desired_h = NULL;
  char *status = NULL;
  char cache_json[256] = "";
  if (cache) {
    if (!verified || !apply_status || strcmp(apply_status, "applied") || !cache->policy.configured ||
        !edr_evidence_cache_history_valid(cache->ordinary_history) ||
        !config_signature || !config_signature[0]) return -1;
    int len = snprintf(cache_json, sizeof(cache_json),
        ",\"evidence_cache_policy\":{\"include_runtime_writes\":%s,\"include_system_dll\":%s,"
        "\"ordinary_dedup\":%s,\"file_write_coalesce_ms\":%u,\"ordinary_history\":\"%s\"}",
        cache->policy.include_runtime_writes ? "true" : "false",
        cache->policy.include_system_dll ? "true" : "false",
        cache->policy.ordinary_dedup ? "true" : "false",
        cache->policy.file_write_coalesce_ms, cache->ordinary_history);
    if (len <= 0 || (size_t)len >= sizeof(cache_json)) return -1;
  }
  char body[4096];
  int rc;
  if (!edr_ingest_http_configured()) {
    return -1;
  }
  tenant = json_escape_alloc(tenant_id && tenant_id[0] ? tenant_id : s_tenant);
  endpoint = json_escape_alloc(endpoint_id && endpoint_id[0] ? endpoint_id : s_endpoint);
  agent = json_escape_alloc(agent_version && agent_version[0] ? agent_version : s_agent_ver);
  policy = json_escape_alloc(policy_version && policy_version[0] ? policy_version : (s_policy_version[0] ? s_policy_version : "local"));
  hash = json_escape_alloc(config_hash ? config_hash : "");
  nonce = json_escape_alloc(config_nonce ? config_nonce : "");
  sig = json_escape_alloc(config_signature ? config_signature : "");
  key_id = json_escape_alloc(signing_key_id ? signing_key_id : "");
  /* Full verification detail remains local. The control receipt needs only
   * whether validation failed, never downloaded content or a transport URL. */
  reject = json_escape_alloc(reject_reason && reject_reason[0] ? "config_validation_failed" : "");
  desired_ver = json_escape_alloc(desired_version && desired_version[0] ? desired_version : "");
  desired_h = json_escape_alloc(desired_hash && desired_hash[0] ? desired_hash : (config_hash ? config_hash : ""));
  status = json_escape_alloc(apply_status && apply_status[0] ? apply_status : "reported");
  if (!tenant || !endpoint || !agent || !policy || !hash || !nonce || !sig || !key_id || !reject || !desired_ver || !desired_h || !status) {
    free(tenant); free(endpoint); free(agent); free(policy); free(hash); free(nonce); free(sig); free(key_id); free(reject); free(desired_ver); free(desired_h); free(status);
    return -1;
  }
  int size = snprintf(body, sizeof(body),
           "{\"tenant_id\":\"%s\",\"endpoint_id\":\"%s\",\"agent_version\":\"%s\","
           "\"policy_version\":\"%s\",\"config_hash\":\"%s\",\"config_sequence\":%lld,"
           "\"config_nonce\":\"%s\",\"config_signature\":\"%s\",\"signing_key_id\":\"%s\","
           "\"verified\":%s,\"reject_reason\":\"%s\",\"desired_version\":\"%s\","
           "\"desired_hash\":\"%s\",\"apply_status\":\"%s\",\"restart_required\":%s,"
           "\"payload\":{\"source\":\"agent-runtime-policy\",\"verified\":%s%s}}",
           tenant, endpoint, agent, policy, hash,
           (long long)(config_sequence && config_sequence[0] ? atoll(config_sequence) : 0),
           nonce, sig, key_id, verified ? "true" : "false", reject, desired_ver, desired_h, status,
           restart_required ? "true" : "false",
           verified ? "true" : "false", cache_json);
  rc = size <= 0 || (size_t)size >= sizeof(body) ? -1 :
      request_to_suffix("POST", "ingest/config-status", "application/json", body, (size_t)size, NULL, 0u);
  free(tenant); free(endpoint); free(agent); free(policy); free(hash); free(nonce); free(sig); free(key_id); free(reject); free(desired_ver); free(desired_h); free(status);
  if (rc != 0) {
    log_native_post_failure("config_status", rc);
    return -1;
  }
  return 0;
}

static long command_result_http_status_from_error(const char *error) {
  if (!error || !error[0]) {
    return 0;
  }
  const char *status = strstr(error, "HTTP/1.1 ");
  if (status) {
    return strtol(status + strlen("HTTP/1.1 "), NULL, 10);
  }
  status = strstr(error, "status=");
  return status ? strtol(status + strlen("status="), NULL, 10) : 0;
}

static void command_result_note_delivery_failure(const char *response, int window, int file_metadata) {
  char transport_error[sizeof(s_last_error)];
  runtime_string_copy(transport_error, sizeof(transport_error), s_last_error);
  long status = command_result_http_status_from_error(transport_error);
  char code[64] = "";
  char message[96] = "";
  cJSON *root = response && response[0] ? cJSON_Parse(response) : NULL;
  if (root) {
    const cJSON *value = cJSON_GetObjectItemCaseSensitive(root, "code");
    if (cJSON_IsString(value) && value->valuestring) {
      snprintf(code, sizeof(code), "%s", value->valuestring);
    }
    value = cJSON_GetObjectItemCaseSensitive(root, "message");
    if (cJSON_IsString(value) && value->valuestring) {
      snprintf(message, sizeof(message), "%.80s", value->valuestring);
    }
    cJSON_Delete(root);
  }
  runtime_state_lock();
  s_last_command_result_retryable =
      strncmp(transport_error, "egress_denied:", 14u) != 0 &&
      !(status >= 400 && status < 500 && status != 408 && status != 429 &&
        !(window && (status == 404 || status == 405)) &&
        !(file_metadata && status == 404));
  if (status > 0 || code[0] || message[0]) {
    snprintf(s_last_command_result_error, sizeof(s_last_command_result_error),
             "HTTP %ld %s%s%s", status,
             code[0] ? code : "REQUEST_FAILED",
             message[0] ? ": " : "", message);
  } else {
    snprintf(s_last_command_result_error, sizeof(s_last_command_result_error), "%s",
             transport_error[0] ? transport_error : "command result transport failure");
  }
  runtime_state_unlock();
}

void edr_ingest_http_get_last_command_result_delivery_error(char *out, size_t cap,
                                                            int *retryable) {
  runtime_state_lock();
  if (out && cap > 0u) {
    snprintf(out, cap, "%s", s_last_command_result_error);
  }
  if (retryable) {
    *retryable = s_last_command_result_retryable;
  }
  runtime_state_unlock();
}

int edr_ingest_http_post_command_result_typed(const char *command_id, const char *command_type,
                                              const struct EdrSoarCommandMeta *meta,
                                              int execution_status, int exit_code,
                                              const char *detail_utf8) {
  char *body = NULL;
  char response[512];
  int rc;
  int application_ack_missing = 0;
  int window = edr_is_private_window_command(command_type);
  int file_metadata = command_type && !strcmp(command_type, "alert_file_metadata_v1");
  int scoped_receipt = window || file_metadata;
  const char *result_suffix = file_metadata ? EDR_ALERT_FILE_METADATA_RESULT_SUFFIX :
      window ? EDR_ALERT_WINDOW_RESULT_SUFFIX : "ingest/report-command-result";
  if (!edr_ingest_http_configured() || !command_id || !command_id[0]) {
    return -1;
  }
  /* HTTP 2xx is the authoritative application ACK: the server returns it only
   * after the terminal result has been durably stored. The WebSocket result
   * path remains disabled until it has an equivalent result_ack protocol. */
  body = edr_command_result_http_json(
      s_endpoint, s_agent_ver, command_id, command_type, execution_status,
      exit_code, detail_utf8, scoped_receipt && meta ? meta->result_finished_unix_ms : unix_ms_now(),
      meta ? meta->soar_correlation_id : "",
      meta ? meta->playbook_run_id : "",
      meta ? meta->playbook_step_id : "");
  if (!body) {
    return -1;
  }
  /* The transport bounds copies and appends NUL. A full buffer or an
   * embedded NUL must never turn a prefix into an authoritative ACK. */
  if (scoped_receipt) memset(response, 0xa5, sizeof(response));
  response[0] = '\0';
  rc = request_to_suffix("POST", result_suffix, "application/json",
                         body, strlen(body), response, sizeof(response));
  if (rc == 0) {
    int ack;
    if (scoped_receipt) {
      size_t end = strlen(response);
      int complete = end < sizeof(response) - 1;
      for (size_t i = end + 1; complete && i < sizeof(response); ++i)
        complete = (unsigned char)response[i] == 0xa5;
      ack = complete && edr_alert_window_result_acked(response, command_id, s_endpoint, detail_utf8);
    } else {
      ack = edr_command_result_http_response_acked(response);
    }
    if (!ack) {
      rc = -1;
      application_ack_missing = 1;
      runtime_state_lock();
      snprintf(s_last_command_result_error, sizeof(s_last_command_result_error), "%s",
               "command result response missing accepted complete application ack");
      s_last_command_result_retryable = 1;
      runtime_state_unlock();
      runtime_failure("command result application ack missing");
    }
  }
  if (rc == 0) {
    runtime_state_lock();
    s_last_command_result_error[0] = '\0';
    s_last_command_result_retryable = 0;
    runtime_state_unlock();
    note_http_request_success();
    note_command_result_success();
  } else if (runtime_string_empty(s_last_error)) {
    note_http_request_failure();
    note_command_result_failure();
    runtime_failure("command result http post failed");
  } else {
    note_http_request_failure();
    note_command_result_failure();
  }
  edr_command_result_json_free(body);
  if (rc == EDR_EGRESS_AUTHORIZATION_EXPIRED || rc == EDR_EGRESS_LOCAL_STATE_FAILURE) return rc;
  if (rc != 0) {
    if (!application_ack_missing) {
      command_result_note_delivery_failure(scoped_receipt ? NULL : response, window, file_metadata);
    }
    runtime_state_lock();
    int retryable = s_last_command_result_retryable;
    runtime_state_unlock();
    return retryable
               ? EDR_INGEST_COMMAND_RESULT_RETRYABLE_FAILURE
               : EDR_INGEST_COMMAND_RESULT_REJECTED;
  }
  return EDR_INGEST_COMMAND_RESULT_OK;
}

int edr_ingest_http_post_command_result(const char *command_id,
                                        const struct EdrSoarCommandMeta *meta,
                                        int execution_status, int exit_code,
                                        const char *detail_utf8) {
  return edr_ingest_http_post_command_result_typed(command_id, "", meta, execution_status, exit_code,
                                                   detail_utf8);
}

static uint32_t control_ack_retry_delay_ms(uint32_t attempts) {
  uint64_t delay = env_ul_clamped("EDR_CONTROL_ACK_RETRY_BASE_MS", 5000ul, 1000ul, 60000ul);
  uint64_t cap = env_ul_clamped("EDR_CONTROL_ACK_RETRY_MAX_MS", 300000ul, 5000ul, 3600000ul);
  for (uint32_t i = 1u; i < attempts && delay < cap; i++) {
    delay *= 2u;
    if (delay > cap) {
      delay = cap;
    }
  }
  return (uint32_t)delay;
}

static void control_ack_mark_pending_snapshot_stale(void) {
  runtime_state_lock();
  s_control_ack_pending_complete = 0;
  runtime_state_unlock();
}

static void control_ack_schedule_retry(const char *command_id, const char *transport, int64_t last_seq,
                                       uint32_t attempts, int64_t first_failure_unix_ms) {
  int64_t now = unix_ms_now();
  EdrControlAckRecord record;
  memset(&record, 0, sizeof(record));
  snprintf(record.command_id, sizeof(record.command_id), "%s", command_id ? command_id : "");
  snprintf(record.transport, sizeof(record.transport), "%s",
           (transport && transport[0]) ? transport : "https_control");
  record.last_seq = last_seq;
  record.attempts = attempts ? attempts : 1u;
  record.first_failure_unix_ms = first_failure_unix_ms > 0 ? first_failure_unix_ms : now;
  record.last_failure_unix_ms = now;
  record.next_retry_unix_ms = now + (int64_t)control_ack_retry_delay_ms(record.attempts);
  if (edr_command_state_upsert_pending_ack(&record) == 0) {
    control_ack_mark_pending_snapshot_stale();
    char audit[256];
    snprintf(audit, sizeof(audit),
             "control ACK failed; queued durable retry attempt=%u next_retry_unix_ms=%lld",
             (unsigned)record.attempts, (long long)record.next_retry_unix_ms);
    edr_command_audit_both(record.command_id, audit);
    return;
  }
  runtime_state_lock();
  s_control_ack_outbox_persist_fail++;
  runtime_state_unlock();
  edr_command_audit_both(command_id, "control ACK failed and durable ACK retry record could not be persisted");
}

static int edr_ingest_http_post_control_ack_with_status(const char *command_id, const char *transport,
                                                        int64_t last_seq, const char *status,
                                                        const char *reason) {
  char *cmd = NULL;
  char *tr = NULL;
  char *st = NULL;
  char *why = NULL;
  char *body = NULL;
  char response[512];
  size_t body_cap;
  int rc;
  if (!edr_ingest_http_configured() || !command_id || !command_id[0]) {
    return -1;
  }
  cmd = json_escape_alloc(command_id);
  tr = json_escape_alloc((transport && transport[0]) ? transport : "https_control");
  st = json_escape_alloc((status && status[0]) ? status : "received");
  why = json_escape_alloc(reason && reason[0] ?
      (!strcmp(reason, "command_id_conflict") ? "command_id_conflict" : "control_validation_failed") : "");
  if (!cmd || !tr || !st || !why) {
    free(cmd);
    free(tr);
    free(st);
    free(why);
    return -1;
  }
  body_cap = strlen(s_endpoint) + strlen(cmd) + strlen(tr) + strlen(st) + strlen(why) + 288u;
  body = (char *)malloc(body_cap);
  if (!body) {
    free(cmd);
    free(tr);
    free(st);
    free(why);
    return -1;
  }
  snprintf(body, body_cap,
           "{\"endpoint_id\":\"%s\",\"command_id\":\"%s\",\"status\":\"%s\","
           "\"reason\":\"%s\",\"transport\":\"%s\",\"last_seq\":%lld}",
           s_endpoint, cmd, st, why, tr, (long long)last_seq);
  response[0] = '\0';
  rc = request_to_suffix("POST", "ingest/control/ack", "application/json", body, strlen(body),
                         response, sizeof(response));
  if (rc == 0) {
    int acked = 0;
    if (json_get_bool(response, "acked", &acked) != 0 || !acked) {
      rc = -1;
      runtime_failure("control ack response was not accepted");
    }
  }
  if (rc == 0) {
    note_http_request_success();
    note_control_ack_success(command_id);
    edr_transport_v2_ack(command_id, 1);
    edr_command_state_delete_pending_ack(command_id);
    control_ack_mark_pending_snapshot_stale();
  } else {
    note_http_request_failure();
    note_control_ack_failure(command_id);
    edr_transport_v2_ack(command_id, 0);
    if (runtime_string_empty(s_last_error)) {
      runtime_failure("control ack http post failed");
    }
  }
  free(cmd);
  free(tr);
  free(st);
  free(why);
  free(body);
  return rc;
}

static int edr_ingest_http_post_control_ack(const char *command_id, const char *transport, int64_t last_seq) {
  return edr_ingest_http_post_control_ack_with_status(command_id, transport, last_seq, "received", NULL);
}

void edr_ingest_http_retry_pending_control_acks(void) {
  EdrControlAckRecord records[16];
  EdrControlAckScanStats scan_stats;
  memset(records, 0, sizeof(records));
  memset(&scan_stats, 0, sizeof(scan_stats));
  int64_t now = unix_ms_now();
  unsigned long max_attempts = env_ul_clamped("EDR_CONTROL_ACK_RETRY_PER_CYCLE", 4ul, 1ul, 16ul);
  unsigned long scan_budget = env_ul_clamped("EDR_CONTROL_ACK_SCAN_PER_CYCLE", 64ul, 16ul, 4096ul);
  int n = edr_command_state_collect_due_pending_acks(
      records, (size_t)max_attempts, now, (size_t)scan_budget, &scan_stats);
  runtime_state_lock();
  if (scan_stats.traversal_complete) {
    s_control_ack_pending = (unsigned long)scan_stats.pending_record_count_observed;
    s_control_ack_pending_complete = 1;
    s_next_control_ack_retry_ms = scan_stats.earliest_retry_unix_ms_observed;
  } else if (scan_stats.traversal_error) {
    s_control_ack_pending_complete = 0;
  } else if (scan_stats.earliest_retry_unix_ms_observed > 0 &&
             (s_next_control_ack_retry_ms == 0 ||
              scan_stats.earliest_retry_unix_ms_observed < s_next_control_ack_retry_ms)) {
    s_next_control_ack_retry_ms = scan_stats.earliest_retry_unix_ms_observed;
  }
  runtime_state_unlock();
  if (n <= 0 || !edr_ingest_http_configured()) {
    return;
  }
  for (int i = 0; i < n; i++) {
    runtime_state_lock();
    s_control_ack_retry_attempt++;
    runtime_state_unlock();
    if (edr_ingest_http_post_control_ack(records[i].command_id, records[i].transport,
                                         records[i].last_seq) == 0) {
      runtime_state_lock();
      s_control_ack_retry_ok++;
      runtime_state_unlock();
      edr_command_audit_both(records[i].command_id, "control ACK retry accepted by server");
      continue;
    }
    runtime_state_lock();
    s_control_ack_retry_fail++;
    runtime_state_unlock();
    control_ack_schedule_retry(records[i].command_id, records[i].transport, records[i].last_seq,
                               records[i].attempts + 1u, records[i].first_failure_unix_ms);
  }
}

static const char *base_name_ptr(const char *path) {
  const char *b1;
  const char *b2;
  if (!path || !path[0]) {
    return "upload.bin";
  }
  b1 = strrchr(path, '/');
  b2 = strrchr(path, '\\');
  if (b2 && (!b1 || b2 > b1)) {
    b1 = b2;
  }
  return b1 ? b1 + 1 : path;
}

static long upload_max_mb(void) {
  const char *max_mb_env = getenv("EDR_HTTP_UPLOAD_MAX_MB");
  long max_mb = max_mb_env && max_mb_env[0] ? strtol(max_mb_env, NULL, 10) : 256L;
  if (max_mb < 1) max_mb = 1;
  if (max_mb > 65536) max_mb = 65536;
  return max_mb;
}

#ifdef EDR_HAVE_CURL_HTTP2
static int curl_upload_multipart_file(const char *command_id, const char *upload_id, const char *file_path,
                                      const uint8_t *snapshot, size_t snapshot_len, const char *sha256_hex, char *resp_body,
                                      size_t resp_body_cap) {
  char url[1400];
  CURL *curl = NULL;
  curl_mime *mime = NULL;
  curl_mimepart *part = NULL;
  struct curl_slist *headers = NULL;
  EdrCurlBuffer out;
  long code = 0;
  CURLcode cc;
  int h2;
  int force_mtls_http1 = 0;
  const char *filename;
  if (!build_suffix_url(url, sizeof(url), "ingest/upload-file")) {
    runtime_failure("upload URL exceeds capacity");
    return -1;
  }
  if (!edr_ingest_http_configured() || !upload_id || !upload_id[0] || !file_path || !file_path[0] ||
      !http2_client_enabled() || strncmp(url, "https://", 8u) != 0 || !curl_global_ready()) {
    return -2;
  }
  if (!comm_circuit_allows() || !comm_budget_try(4096u, 1, 1, 0)) {
    return -1;
  }
  curl = curl_easy_init();
  if (!curl) {
    return -2;
  }
  if (resp_body && resp_body_cap > 0u) {
    resp_body[0] = '\0';
  }
  memset(&out, 0, sizeof(out));
  out.buf = resp_body;
  out.cap = resp_body_cap;
  force_mtls_http1 = !http2_required() && curl_schannel_store_mtls_needs_libcurl_http1(url);
  filename = base_name_ptr(file_path);
  mime = curl_mime_init(curl);
  if (!mime) {
    curl_easy_cleanup(curl);
    return -2;
  }
  part = curl_mime_addpart(mime);
	  curl_mime_name(part, "command_id");
	  curl_mime_data(part, command_id && command_id[0] ? command_id : upload_id, CURL_ZERO_TERMINATED);
	  part = curl_mime_addpart(mime);
  curl_mime_name(part, "upload_id");
  curl_mime_data(part, upload_id, CURL_ZERO_TERMINATED);
  if (s_endpoint[0]) {
    part = curl_mime_addpart(mime);
    curl_mime_name(part, "endpoint_id");
    curl_mime_data(part, s_endpoint, CURL_ZERO_TERMINATED);
  }
  part = curl_mime_addpart(mime);
  curl_mime_name(part, "sha256");
  curl_mime_data(part, sha256_hex ? sha256_hex : "", CURL_ZERO_TERMINATED);
  part = curl_mime_addpart(mime);
  curl_mime_name(part, "file_name");
  curl_mime_data(part, filename, CURL_ZERO_TERMINATED);
  part = curl_mime_addpart(mime);
  curl_mime_name(part, "file");
  curl_mime_filename(part, filename);
  curl_mime_type(part, "application/octet-stream");
  if (curl_mime_data(part, (const char *)snapshot, snapshot_len) != CURLE_OK) {
    curl_mime_free(mime);
    curl_easy_cleanup(curl);
    return -2;
  }
  headers = curl_common_headers(NULL);
  curl_apply_common_options_ex(
      curl, url, headers,
      (long)env_ul_clamped("EDR_HTTP_UPLOAD_TIMEOUT_S", 600ul, 30ul, 86400ul),
      force_mtls_http1 ? (long)CURL_HTTP_VERSION_1_1 : 0L
  );
  if (force_mtls_http1) {
    /* A TLS connection created without a client certificate cannot be upgraded to
     * store-backed mTLS. Keep uploads out of the shared HTTP/2 pool so Schannel
     * selects the configured certificate on a fresh handshake. */
    curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1L);
    curl_easy_setopt(curl, CURLOPT_FORBID_REUSE, 1L);
  }
  curl_easy_setopt(curl, CURLOPT_MIMEPOST, mime);
  curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, curl_write_buffer_cb);
  curl_easy_setopt(curl, CURLOPT_WRITEDATA, &out);
  if (!force_mtls_http1) {
    int mrc = curl_h2_multi_perform(curl);
    if (mrc != -2) {
      curl_slist_free_all(headers);
      curl_mime_free(mime);
      curl_easy_cleanup(curl);
      return mrc;
    }
  }
  cc = curl_easy_perform(curl);
  h2 = curl_note_http_version(curl);
  (void)curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &code);
  curl_slist_free_all(headers);
  curl_mime_free(mime);
  curl_easy_cleanup(curl);
  if (cc == CURLE_OK && code >= 200 && code < 300 &&
      (force_mtls_http1 || h2 || !http2_required())) {
    runtime_state_lock();
    if (h2) {
      s_http2_request_ok++;
    } else {
      s_http2_fallback_count++;
      snprintf(s_negotiated_protocol, sizeof(s_negotiated_protocol), "%s", "http/1.1");
    }
    runtime_state_unlock();
    return 0;
  }
  runtime_state_lock();
  s_http2_request_fail++;
  runtime_state_unlock();
  note_http2_failure_reason(force_mtls_http1 ? "upload-file-mtls-h1" : "upload-file",
                            cc, code, h2, resp_body);
  if (curl_result_is_tls_cert_problem(cc)) {
    note_http2_cert_problem(http2_required());
  }
  return -1;
}
#endif

static int multipart_body_sha256(const uint8_t *snapshot,size_t snapshot_len,
                                 const char *pre,size_t pre_len,const char *post,size_t post_len,char out65[65]) {
  EdrSha256Ctx ctx;uint8_t digest[EDR_SHA256_DIGEST_LEN];
  static const char hex[]="0123456789abcdef";
  if(!snapshot || !pre || !post || !out65)return -1;
  edr_sha256_init(&ctx);edr_sha256_update(&ctx,(const uint8_t *)pre,pre_len);
  edr_sha256_update(&ctx,snapshot,snapshot_len);edr_sha256_update(&ctx,(const uint8_t *)post,post_len);
  edr_sha256_final(&ctx,digest);
  for(size_t i=0;i<sizeof(digest);i++){out65[i*2u]=hex[digest[i]>>4u];out65[i*2u+1u]=hex[digest[i]&15u];}
  out65[64]=0;return 0;
}

static int request_to_suffix_multipart_file(const char *suffix, const char *content_type,
                                            const char *pre, size_t pre_len,
                                            const uint8_t *snapshot, size_t file_len,
                                            const char *post, size_t post_len,
                                            const char *content_sha256_hex,
                                            char *resp_body, size_t resp_body_cap) {
  char url[1400];
  char host[256];
  char path[1024];
  int port = 0;
  int https = 0;
  int rc = -1;
  char req[8192];
  size_t body_len = pre_len + file_len + post_len;
  if (!build_suffix_url(url, sizeof(url), suffix)) {
    runtime_failure("upload URL exceeds capacity");
    return -1;
  }
  if (parse_url(url, host, sizeof(host), path, sizeof(path), &port, &https) != 0) {
    runtime_failure("invalid upload url");
    return -1;
  }
  if (!https) {
    const char *allow = getenv("EDR_ALLOW_INSECURE_HTTP");
    if ((!allow || allow[0] != '1') && !is_local_or_private_host(host)) {
      runtime_failure("plain http denied for non-local host");
      return -1;
    }
  }
  if (!comm_circuit_allows()) {
    return -1;
  }
  if (!comm_budget_try(4096u, 1, 0, 0)) {
    return -1;
  }
  if (net_init() != 0) {
    runtime_failure("network init failed");
    return -1;
  }
  for (int attempt = 0; attempt < 2; attempt++) {
    int reusable = 0;
    int rn;
    EdrHttpConn local_conn;
    memset(&local_conn, 0, sizeof(local_conn));
    local_conn.fd = EDR_SOCKET_INVALID;
    if (http_conn_open_new(&local_conn, host, port, https, 0) != 0) {
      continue;
    }
    rn = append_request_headers_hash(req, sizeof(req), "POST", path, host, content_type,
                                     body_len, content_sha256_hex);
    if (rn <= 0) {
      runtime_failure("http upload request build failed");
      http_conn_close(&local_conn);
      break;
    }
    EdrHttpAttemptOutcome response_outcome = EDR_HTTP_ATTEMPT_TRANSPORT_FAILURE;
    if (http_conn_write_all(&local_conn, req, (size_t)rn) == 0 &&
        http_conn_write_all(&local_conn, pre, pre_len) == 0 &&
        http_conn_write_all(&local_conn, (const char *)snapshot, file_len) == 0 &&
        http_conn_write_all(&local_conn, post, post_len) == 0) {
      response_outcome = read_http_response_from_recv(
          http_socket_recv_adapter, &local_conn, resp_body, resp_body_cap, &reusable);
    }
    http_conn_close(&local_conn);
    if (response_outcome == EDR_HTTP_ATTEMPT_SUCCESS) {
      rc = 0;
      break;
    }
    if (response_outcome == EDR_HTTP_ATTEMPT_RESPONSE_FAILURE) {
      rc = -2;
      break;
    }
  }
  if (rc != 0 && runtime_string_empty(s_last_error)) {
    runtime_failure(https ? "https upload failed" : "http upload failed");
  }
  return rc;
}

/* Reuse the signed private transport checks. Certificate-store credentials
 * cannot be used by the native PEM writer. Never fall back on a failed POST. */
static int forensic_upload_transport_ready(int require_h2) {
  runtime_state_lock();
  int configured = s_tenant[0] && s_request_signing_configured && alert_window_transport_configured();
  int store = schannel_store_mtls_configured();
  int pem = s_client_cert_file[0] && s_client_key_file[0];
  runtime_state_unlock();
  if (!configured) return 0;
#ifdef EDR_HAVE_OPENSSL_HTTP
  if (!require_h2 && !store) return pem;
#endif
#ifdef EDR_HAVE_CURL_HTTP2
  char url[1400];
  return forensic_h2_supported(curl_version_info(CURLVERSION_NOW)) &&
      build_suffix_url(url, sizeof(url), "ingest/upload-file") && curl_h2_allowed_for_url(url) &&
      (curl_ssl_backend_is_schannel() ? store : !store && pem);
#else
  (void)require_h2; (void)store; (void)pem;
  return 0;
#endif
}

static int case_original_h2_ready(void) {
#ifdef EDR_HAVE_CURL_HTTP2
  char url[1400];
  const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
  return forensic_h2_supported(version) && version->version_num >= 0x080a00 &&
      build_suffix_url(url, sizeof(url), "ingest/upload-case-original") &&
      curl_h2_allowed_for_url(url) &&
      (curl_ssl_backend_is_schannel() ? schannel_store_mtls_configured()
                                     : s_client_cert_file[0] && s_client_key_file[0]);
#else
  return 0;
#endif
}

static int case_original_post(const char *content_type,
                              const char *pre, size_t pre_len,
                              const uint8_t *snapshot, size_t len,
                              const char *post, size_t post_len,
                              char *response, size_t cap, int64_t expiry_ms) {
#ifdef EDR_HAVE_CURL_HTTP2
  char url[1400];
  if (!case_original_h2_ready() ||
      !build_suffix_url(url, sizeof(url), "ingest/upload-case-original"))
    return EDR_EGRESS_REQUEST_DENIED;
  size_t total = pre_len + len + post_len;
  char *body = malloc(total);
  if (!body) return EDR_EGRESS_LOCAL_STATE_FAILURE;
  memcpy(body, pre, pre_len);
  memcpy(body + pre_len, snapshot, len);
  memcpy(body + pre_len + len, post, post_len);
  int rc = curl_h2_request("POST", url, content_type, body, total, response, cap, 0, expiry_ms);
  free(body);
  return rc;
#else
  (void)content_type; (void)pre; (void)pre_len; (void)snapshot; (void)len;
  (void)post; (void)post_len; (void)response; (void)cap; (void)expiry_ms;
  return EDR_EGRESS_REQUEST_DENIED;
#endif
}

#include "case_original_transport.inc"

static int upload_ack_matches(const char *response, const EdrEgressTaskScope *scope,
                            char *key, size_t cap, int allow_not_applicable) {
  cJSON *root = cJSON_Parse(response ? response : "");
  const cJSON *data = cJSON_GetObjectItemCaseSensitive(root, "data");
  if (!cJSON_IsObject(data)) data = root;
  const cJSON *success = cJSON_GetObjectItemCaseSensitive(data, "success");
  const cJSON *object = cJSON_GetObjectItemCaseSensitive(data, "minio_key");
  const cJSON *ev_status = cJSON_GetObjectItemCaseSensitive(data, "evidence_status");
  const char *names[] = {"tenant_id", "endpoint_id", "command_id"};
  const char *values[] = {scope->tenant_id, scope->endpoint_id, scope->command_id};
  int valid = cJSON_IsTrue(success) && cJSON_IsString(object) && object->valuestring[0] &&
              key && strlen(object->valuestring) < cap && cJSON_IsString(ev_status) &&
              (!strcmp(ev_status->valuestring, "linked") ||
               (allow_not_applicable && !strcmp(ev_status->valuestring, "not_applicable")));
  for (size_t i = 0; valid && i < 3u; i++) {
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(data, names[i]);
    valid = cJSON_IsString(v) && !strcmp(v->valuestring, values[i]);
  }
  if (valid) snprintf(key, cap, "%s", object->valuestring);
  cJSON_Delete(root);
  return valid;
}

static int upgrade_upload_acked(const char *response, const EdrEgressTaskScope *scope, char *key, size_t cap) {
  return upload_ack_matches(response, scope, key, cap, 0);
}

static int forensic_upload_acked(const char *response, const EdrEgressTaskScope *scope, char *key, size_t cap) {
  return upload_ack_matches(response, scope, key, cap, 1);
}

int edr_ingest_http_upload_file_multipart_for_command(const char *command_id,
                                                      const char *upload_id,
                                                      const char *file_path,
                                                      const char *sha256_hex,
                                                      char *out_minio_key,
                                                      size_t out_minio_key_cap) {
  const char *boundary = "----edr-agent-upload-boundary-v1";
  const char *filename;
  FILE *file = NULL;
  size_t file_len = 0;
  char *uid = NULL;
  char *cid = NULL;
  char *eid = NULL;
  char *sha = NULL;
  char *fname = NULL;
  char content_type[160];
  char resp[4096];
  char pre[2048];
  char post[96];
  char multipart_sha256[65];
  int rc;
  long sz;
  long max_mb;
  if (out_minio_key && out_minio_key_cap > 0u) {
    out_minio_key[0] = '\0';
  }
  if (!edr_ingest_http_configured() || !upload_id || !upload_id[0] || !file_path || !file_path[0]) {
    return -1;
  }
  uint64_t expected_size=0;
  int admission=edr_egress_upload_preflight(command_id,upload_id,file_path,sha256_hex,&expected_size);
  EdrEgressTaskScope scope;
  int is_upgrade_log = 0;
  if(!admission) {
    if (edr_egress_task_preflight(EDR_EGRESS_UPGRADE_LOG, command_id, &scope) == 0) {
      is_upgrade_log = 1;
    } else {
      admission = edr_egress_task_preflight(EDR_EGRESS_FORENSIC_ARTIFACT, command_id, &scope);
    }
  }
  if(!admission && (strcmp(scope.tenant_id,s_tenant) || strcmp(scope.endpoint_id,s_endpoint)))admission=EDR_EGRESS_REQUEST_DENIED;
  const int require_h2 = http2_required();
  const int forensic_h2 = !is_upgrade_log && (require_h2 || schannel_store_mtls_configured());
  if (!admission && !is_upgrade_log && !forensic_upload_transport_ready(require_h2))
    admission = EDR_EGRESS_REQUEST_DENIED;
  if(admission) {
    runtime_string_set(s_upload_status,sizeof(s_upload_status),"policy_held");
    return admission;
  }
  runtime_string_set(s_upload_status, sizeof(s_upload_status), "opening");
  file = fopen(file_path, "rb");
  if (!file) {
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_open");
    note_upload_failure();
    runtime_failure("http upload file read failed");
    return -1;
  }
  if (fseek(file, 0, SEEK_END) != 0) {
    fclose(file);
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_seek");
    note_upload_failure();
    runtime_failure("http upload file seek failed");
    return -1;
  }
  sz = ftell(file);
  max_mb = upload_max_mb();
  if (sz <= 0 || (uint64_t)sz != expected_size ||
      (is_upgrade_log && (uint64_t)sz > 1048576u) ||
      (unsigned long)sz > (unsigned long)max_mb * 1024ul * 1024ul) {
    fclose(file);
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_too_large");
    note_upload_failure();
    runtime_failure("http upload file too large");
    return -1;
  }
  file_len = (size_t)sz;
  if (fseek(file, 0, SEEK_SET) != 0) {
    fclose(file);
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_seek");
    note_upload_failure();
    runtime_failure("http upload file seek failed");
    return -1;
  }
  /* Reserve framing space up front. Hash and send the same bounded snapshot
   * without reopening a mutable source path or making a second file copy. */
  uint8_t *snapshot=malloc(file_len + (forensic_h2 ? sizeof(pre) + sizeof(post) : 0u));
  if(!snapshot){fclose(file);return EDR_EGRESS_LOCAL_STATE_FAILURE;}
  int snapshot_ok=fread(snapshot,1u,file_len,file)==file_len && !ferror(file);
  if(fclose(file))snapshot_ok=0;
  if(!snapshot_ok){free(snapshot);return EDR_EGRESS_LOCAL_STATE_FAILURE;}
  char actual_sha[65];
  if (edr_sha256_hex(snapshot, file_len, actual_sha) != 0) {
    free(snapshot);
    return EDR_EGRESS_LOCAL_STATE_FAILURE;
  }
  if (is_upgrade_log) {
    if (!sha256_hex || strcmp(actual_sha, sha256_hex) != 0) {
      free(snapshot);
      runtime_failure("authorized upgrade log hash mismatch");
      return EDR_EGRESS_REQUEST_DENIED;
    }
  } else if (sha256_hex && sha256_hex[0] && strcmp(actual_sha, sha256_hex) != 0) {
    free(snapshot);
    runtime_failure("forensic artifact hash mismatch");
    return EDR_EGRESS_REQUEST_DENIED;
  }
  admission=edr_egress_upload_preflight(command_id,upload_id,file_path,actual_sha,&expected_size);
  if(admission || expected_size!=file_len) {free(snapshot);return admission?admission:EDR_EGRESS_REQUEST_DENIED;}
#ifdef EDR_HAVE_CURL_HTTP2
  if (http2_client_enabled() && !s_request_signing.enabled) {
    int store_mtls_curl = curl_ssl_backend_is_schannel() && schannel_store_mtls_configured();
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "uploading_h2");
    resp[0] = '\0';
    rc = curl_upload_multipart_file(command_id, upload_id, file_path, snapshot, file_len,
	                                actual_sha, resp, sizeof(resp));
    if (rc == 0 && !(is_upgrade_log ? upgrade_upload_acked(resp, &scope, out_minio_key, out_minio_key_cap)
                                    : forensic_upload_acked(resp, &scope, out_minio_key, out_minio_key_cap))) {
      free(snapshot);runtime_failure("upload application ACK missing or mismatched");
      return EDR_EGRESS_OUTCOME_UNKNOWN;
    }
    if (rc == 0) {
      note_http_request_success();
      note_upload_success();
      runtime_string_set(s_upload_status, sizeof(s_upload_status), "ok_h2");
      free(snapshot);
      return 0;
    }
    if (rc != -2) {
      if (http2_required() || store_mtls_curl) {
        free(snapshot);
        runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_h2");
        note_upload_failure();
        runtime_failure(store_mtls_curl
                            ? "Schannel store-backed mTLS upload failed"
                            : "HTTP/2 required but h2 upload failed");
        return -1;
      }
    }
  }
#endif
  if (http2_required() && !s_request_signing.enabled) {
    free(snapshot);
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_h2_required");
    note_upload_failure();
    runtime_failure("HTTP/2 required but h2 upload transport unavailable");
    return -1;
  }
  filename = base_name_ptr(file_path);
  uid = json_escape_alloc(upload_id);
  cid = json_escape_alloc(command_id ? command_id : upload_id);
  eid = json_escape_alloc(s_endpoint);
  sha = json_escape_alloc(actual_sha);
  fname = json_escape_alloc(filename);
  if (!uid || !cid || !eid || !sha || !fname) {
    free(snapshot);
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed_build");
    note_upload_failure();
    free(uid);
    free(cid);
    free(eid);
    free(sha);
    free(fname);
    return -1;
  }
  int pre_written = snprintf(pre, sizeof(pre),
           "--%s\r\nContent-Disposition: form-data; name=\"command_id\"\r\n\r\n%s\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"upload_id\"\r\n\r\n%s\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"endpoint_id\"\r\n\r\n%s\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n%s\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"file_name\"\r\n\r\n%s\r\n"
           "--%s\r\nContent-Disposition: form-data; name=\"file\"; filename=\"%s\"\r\n"
           "Content-Type: application/octet-stream\r\n\r\n",
           boundary, cid, boundary, uid, boundary, eid, boundary, sha, boundary, fname, boundary, fname);
  snprintf(post, sizeof(post), "\r\n--%s--\r\n", boundary);
  snprintf(content_type, sizeof(content_type), "multipart/form-data; boundary=%s", boundary);
  resp[0] = '\0';
  if (pre_written <= 0 || (size_t)pre_written >= sizeof(pre)) {
    runtime_failure("multipart metadata exceeds capacity");
    rc = EDR_EGRESS_REQUEST_DENIED;
  } else if (forensic_h2) {
    rc = EDR_EGRESS_REQUEST_DENIED;
#ifdef EDR_HAVE_CURL_HTTP2
    char url[1400];
    int64_t now = unix_ms_now();
    int64_t expiry = scope.execution_expires_unix_ms;
    const int64_t deadline = now + http_socket_timeout_s() * 1000;
    if (expiry > deadline) expiry = deadline;
    if (now > 0 && expiry > now && build_suffix_url(url, sizeof(url), "ingest/upload-file")) {
      size_t prefix = (size_t)pre_written;
      size_t total = prefix + file_len + strlen(post);
      memmove(snapshot + prefix, snapshot, file_len);
      memcpy(snapshot, pre, prefix);
      memcpy(snapshot + prefix + file_len, post, strlen(post));
      runtime_string_set(s_upload_status, sizeof(s_upload_status), "uploading_h2");
      rc = curl_h2_request("POST", url, content_type, (const char *)snapshot, total,
                           resp, sizeof(resp), 0, expiry);
    }
#endif
  } else if (multipart_body_sha256(snapshot, file_len, pre, strlen(pre), post, strlen(post),
                                   multipart_sha256) != 0) {
    runtime_failure("http upload file hash failed");
    rc = EDR_EGRESS_LOCAL_STATE_FAILURE;
  } else {
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "uploading_http");
    rc = request_to_suffix_multipart_file("ingest/upload-file", content_type,
                                         pre, strlen(pre), snapshot, file_len,
                                         post, strlen(post), multipart_sha256,
                                         resp, sizeof(resp));
  }
  if (rc == 0 && !(is_upgrade_log ? upgrade_upload_acked(resp, &scope, out_minio_key, out_minio_key_cap)
                                  : forensic_upload_acked(resp, &scope, out_minio_key, out_minio_key_cap))) {
    runtime_failure("upload application ACK missing or mismatched");rc=EDR_EGRESS_OUTCOME_UNKNOWN;
  }
  if (rc == 0) {
    note_http_request_success();
    note_upload_success();
    runtime_string_set(s_upload_status, sizeof(s_upload_status), forensic_h2 ? "ok_h2" : "ok_http");
  } else if (runtime_string_empty(s_last_error)) {
    note_http_request_failure();
    note_upload_failure();
    runtime_failure("http upload failed");
  } else {
    note_http_request_failure();
    note_upload_failure();
    runtime_string_set(s_upload_status, sizeof(s_upload_status), "failed");
  }
  free(snapshot);
  free(uid);
  free(cid);
  free(eid);
  free(sha);
  free(fname);
  return rc;
}

int edr_ingest_http_upload_file_multipart(const char *upload_id, const char *file_path,
                                          const char *sha256_hex, char *out_minio_key,
                                          size_t out_minio_key_cap) {
  return edr_ingest_http_upload_file_multipart_for_command(upload_id, upload_id, file_path,
                                                           sha256_hex, out_minio_key,
                                                           out_minio_key_cap);
}

static int poll_dispatch_one(const char *obj) {
  char command_id[160];
  char command_type[96];
  char transport[96];
  char *payload_b64 = NULL;
  EdrSoarCommandMeta sm;
  uint8_t *payload = NULL;
  size_t payload_len = 0;
  int64_t v;
  int64_t seq = 0;
  memset(&sm, 0, sizeof(sm));
  if (json_get_string(obj, "command_id", command_id, sizeof(command_id)) != 0 ||
      json_get_string(obj, "command_type", command_type, sizeof(command_type)) != 0) {
    return -1;
  }
  payload_b64 = (char *)malloc(strlen(obj) + 1u);
  if (!payload_b64) {
    return -1;
  }
  if (json_get_string(obj, "payload_b64", payload_b64, strlen(obj) + 1u) == 0 && payload_b64[0]) {
    if (b64_decode_alloc(payload_b64, &payload, &payload_len) != 0) {
      free(payload_b64);
      return -1;
    }
  }
  (void)json_get_string(obj, "soar_correlation_id", sm.soar_correlation_id, sizeof(sm.soar_correlation_id));
  (void)json_get_string(obj, "playbook_run_id", sm.playbook_run_id, sizeof(sm.playbook_run_id));
  (void)json_get_string(obj, "playbook_step_id", sm.playbook_step_id, sizeof(sm.playbook_step_id));
  (void)json_get_string(obj, "idempotency_key", sm.idempotency_key, sizeof(sm.idempotency_key));
  /* 命令发起来源:取证 velo 仅允许 operator 人工下发(见 command_stub forensic gate)。 */
  (void)json_get_string(obj, "initiated_by", sm.initiated_by, sizeof(sm.initiated_by));
  if (json_get_int64(obj, "issued_at_unix_ms", &v) == 0) {
    sm.issued_at_unix_ms = v;
  }
  if (json_get_int64(obj, "seq", &seq) != 0) {
    seq = sm.issued_at_unix_ms;
  }
  if (json_get_string(obj, "transport", transport, sizeof(transport)) != 0 || !transport[0]) {
    snprintf(transport, sizeof(transport), "%s",
             control_stream_ready_lease_valid() ? "https_control_stream" : "https_long_poll");
  }
  if (json_get_int64(obj, "deadline_ms", &v) == 0 && v > 0 && v <= 0xffffffffLL) {
    sm.deadline_ms = (uint32_t)v;
  }
  int should_execute = edr_command_receive_envelope(command_id, command_type, payload, payload_len, &sm);
  if (should_execute < 0) {
    (void)edr_ingest_http_post_control_ack_with_status(
        command_id, transport, seq, "rejected", "agent could not durably receive command");
    edr_command_audit_both(command_id, "command receipt rejected to platform after local durable receive failure");
    free(payload_b64);
    free(payload);
    return -1;
  }
  if (edr_ingest_http_post_control_ack(command_id, transport, seq) != 0) {
    control_ack_schedule_retry(command_id, transport, seq, 1u, 0);
  }
  if (should_execute > 0) {
    edr_command_executor_wake();
  }
  free(payload_b64);
  free(payload);
  return 0;
}

static int poll_dispatch_commands(const char *resp) {
  const char *arr;
  int count = 0;
  if (!resp) {
    return -1;
  }
  arr = strstr(resp, "\"commands\"");
  if (!arr) {
    return 0;
  }
  arr = strchr(arr, '[');
  if (!arr) {
    return 0;
  }
  arr++;
  while (*arr) {
    const char *start;
    const char *p;
    int depth = 0;
    int in_string = 0;
    int esc = 0;
    while (*arr && *arr != '{' && *arr != ']') arr++;
    if (*arr == ']' || !*arr) {
      break;
    }
    start = arr;
    for (p = arr; *p; p++) {
      char c = *p;
      if (in_string) {
        if (esc) {
          esc = 0;
        } else if (c == '\\') {
          esc = 1;
        } else if (c == '"') {
          in_string = 0;
        }
        continue;
      }
      if (c == '"') {
        in_string = 1;
      } else if (c == '{') {
        depth++;
      } else if (c == '}') {
        depth--;
        if (depth == 0) {
          size_t n = (size_t)(p - start + 1);
          char *obj = (char *)malloc(n + 1u);
          if (obj) {
            memcpy(obj, start, n);
            obj[n] = '\0';
            if (poll_dispatch_one(obj) == 0) {
              count++;
            }
            free(obj);
          }
          arr = p + 1;
          break;
        }
      }
    }
    if (!*p) {
      break;
    }
  }
  return count;
}

static int edr_ingest_http_control_hello_once(void) {
  char resp[8192];
  char *endpoint = NULL;
  char *agent = NULL;
  char *policy = NULL;
  char *dict = NULL;
  char *schema = NULL;
  char *profile = NULL;
  char *body = NULL;
  char endpoint_raw[sizeof(s_endpoint)];
  char agent_raw[sizeof(s_agent_ver)];
  char policy_raw[sizeof(s_policy_version)];
  char dict_raw[sizeof(s_control_dict_ver)];
  char schema_raw[sizeof(s_control_schema_ver)];
  char profile_raw[sizeof(s_control_profile_id)];
  char qos_raw[sizeof(s_control_qos_dscp)];
  char threshold_raw[sizeof(s_control_threshold)];
  size_t body_cap;
  int rc = -1;
  int h2_cap = control_http2_client_enabled();
  int h2_profile;
  int zstd_profile;
  int backpressure_profile;
  unsigned sampling_profile;
  int64_t now = monotonic_ms_now();
  int retry_ms = (int)env_ul_clamped("EDR_CONTROL_HELLO_RETRY_MS", 30000ul, 5000ul, 300000ul);
  if (!edr_ingest_http_configured()) {
    return -1;
  }
  if (runtime_int_get(&s_control_hello_ok)) {
    return 0;
  }
  runtime_state_lock();
  if (s_control_hello_last_mono_ms > 0 && now - s_control_hello_last_mono_ms < (int64_t)retry_ms) {
    runtime_state_unlock();
    return -1;
  }
  s_control_hello_last_mono_ms = now;
  snprintf(endpoint_raw, sizeof(endpoint_raw), "%s", s_endpoint);
  snprintf(agent_raw, sizeof(agent_raw), "%s", s_agent_ver);
  snprintf(policy_raw, sizeof(policy_raw), "%s", s_policy_version[0] ? s_policy_version : "local");
  snprintf(dict_raw, sizeof(dict_raw), "%s",
           s_control_dict_ver[0] ? s_control_dict_ver : "edr-zstd-dict-v1");
  snprintf(schema_raw, sizeof(schema_raw), "%s",
           s_control_schema_ver[0] ? s_control_schema_ver : "edr-control-schema-v1");
  snprintf(profile_raw, sizeof(profile_raw), "%s",
           s_control_profile_id[0] ? s_control_profile_id : "default-http1-protobuf");
  snprintf(qos_raw, sizeof(qos_raw), "%s", s_control_qos_dscp);
  snprintf(threshold_raw, sizeof(threshold_raw), "%s", s_control_threshold);
  h2_profile = s_control_h2;
  zstd_profile = s_control_zstd;
  backpressure_profile = s_control_backpressure_enabled;
  sampling_profile = s_control_sampling_pct;
  runtime_state_unlock();
  endpoint = json_escape_alloc(endpoint_raw);
  agent = json_escape_alloc(agent_raw);
  policy = json_escape_alloc(policy_raw);
  dict = json_escape_alloc(dict_raw);
  schema = json_escape_alloc(schema_raw);
  profile = json_escape_alloc(profile_raw);
  if (!endpoint || !agent || !policy || !dict || !schema || !profile) {
    goto done;
  }
  body_cap = strlen(endpoint) + strlen(agent) + strlen(policy) + strlen(dict) +
             strlen(schema) + strlen(profile) + 1024u;
  body = (char *)malloc(body_cap);
  if (!body) {
    goto done;
  }
  snprintf(body, body_cap,
           "{\"type\":\"client_hello\",\"endpoint_id\":\"%s\",\"agent_version\":\"%s\","
           "\"policy_version\":\"%s\",\"h2\":%s,\"zstd\":%s,"
           "\"dict_ver\":\"%s\",\"schema_ver\":\"%s\",\"profile_id\":\"%s\","
           "\"capabilities\":{\"h2\":%s,\"zstd\":%s,\"dict_ver\":\"%s\","
           "\"schema_ver\":\"%s\",\"profile_id\":\"%s\""
#ifdef _WIN32
           ",\"agent_update_v1\":true"
#endif
           "},"
           "\"supported_schema\":[\"%s\"],\"supported_dicts\":[\"%s\"],\"profiles\":[\"%s\"]}",
           endpoint, agent, policy,
           h2_cap ? "true" : "false",
           zstd_profile ? "true" : "false",
           dict, schema, profile,
           h2_cap ? "true" : "false",
           zstd_profile ? "true" : "false",
           dict, schema, profile,
           schema, dict, profile);
  resp[0] = '\0';
  if (request_to_suffix("POST", "ingest/control/hello", "application/json",
                        body, strlen(body), resp, sizeof(resp)) != 0) {
    note_http_request_failure();
    goto done;
  }
  note_http_request_success();
  (void)json_get_string(resp, "dict_ver", dict_raw, sizeof(dict_raw));
  (void)json_get_string(resp, "schema_ver", schema_raw, sizeof(schema_raw));
  (void)json_get_string(resp, "profile_id", profile_raw, sizeof(profile_raw));
  (void)json_get_string(resp, "qos_dscp", qos_raw, sizeof(qos_raw));
  (void)json_get_string(resp, "threshold", threshold_raw, sizeof(threshold_raw));
  (void)json_get_bool(resp, "h2", &h2_profile);
  (void)json_get_bool(resp, "zstd", &zstd_profile);
  (void)json_get_bool(resp, "backpressure_enabled", &backpressure_profile);
  {
    int64_t batch_events = 0;
    int64_t flush_s = 0;
    int64_t sampling_pct = (int64_t)sampling_profile;
    int have_batch = json_get_int64(resp, "batch_events", &batch_events) == 0;
    int have_flush = json_get_int64(resp, "flush_interval_s", &flush_s) == 0;
    if (have_batch || have_flush) {
      if (batch_events < 0) batch_events = 0;
      if (batch_events > 50000) batch_events = 50000;
      if (flush_s < 0) flush_s = 0;
      if (flush_s > 300) flush_s = 300;
      edr_event_batch_apply_profile((uint32_t)batch_events, (int)flush_s);
    }
    if (json_get_int64(resp, "sampling_pct", &sampling_pct) == 0 && sampling_pct > 0) {
      if (sampling_pct > 100) sampling_pct = 100;
      sampling_profile = (unsigned)sampling_pct;
    }
  }
  edr_ingest_http_apply_telemetry_profile(dict_raw, schema_raw, profile_raw,
                                          h2_profile, zstd_profile, qos_raw,
                                          sampling_profile, threshold_raw,
                                          backpressure_profile);
  runtime_int_set(&s_control_hello_ok, 1);
  rc = 0;
done:
  free(endpoint);
  free(agent);
  free(policy);
  free(dict);
  free(schema);
  free(profile);
  free(body);
  return rc;
}

static void sleep_poll_ms(int ms);
static edr_backoff_state_t s_control_backoff_state = { 0xA5A55A5AF0F00F0FULL, 0u, false, 0ULL, 0u };
static edr_ctrl_stream_probe_t s_control_stream_probe = { EDR_CTRL_MODE_STREAM, 0ULL, 0ULL, 0u };
static volatile uint32_t s_last_retry_after_sec = 0u;

void edr_ingest_http_record_retry_after(const char *header_val) {
  uint32_t sec = edr_parse_retry_after_sec(header_val);
  if (sec > 0u) {
    s_last_retry_after_sec = sec;
  }
}

void edr_ingest_http_notify_isolation_transition(void) {
  edr_backoff_enter_isolation_fast_retry(&s_control_backoff_state, (uint64_t)monotonic_ms_now());
}

void edr_ingest_http_control_probe_begin(void) {
  edr_ctrl_probe_init(&s_control_stream_probe, (uint64_t)monotonic_ms_now());
}

void edr_ingest_http_control_probe_on_frame(void) {
  edr_ctrl_probe_on_first_frame(&s_control_stream_probe);
}

void edr_ingest_http_backoff_on_success(void) {
  edr_backoff_on_success(&s_control_backoff_state);
}

int edr_ingest_http_control_probe_should_long_poll(void) {
  return edr_ctrl_probe_tick(&s_control_stream_probe, (uint64_t)monotonic_ms_now()) == EDR_CTRL_MODE_LONG_POLL ? 1 : 0;
}

int edr_ingest_http_tuf_verify_and_stage(
    uint64_t last_accepted_ts_version,
    uint64_t ts_version, uint64_t ts_expires, const char *ts_snap_sha256,
    uint64_t snap_version, uint64_t snap_expires, const char *snap_targets_sha256,
    const uint8_t *snap_raw, size_t snap_raw_len,
    uint64_t tgt_version, uint64_t tgt_expires, size_t expected_len, const char *expected_sha256,
    const uint8_t *tgt_raw, size_t tgt_raw_len,
    const uint8_t *artifact, size_t artifact_len) {
  EdrTufTimestampMeta ts;
  EdrTufSnapshotMeta snap;
  EdrTufTargetMeta tgt;
  memset(&ts, 0, sizeof(ts));
  memset(&snap, 0, sizeof(snap));
  memset(&tgt, 0, sizeof(tgt));
  ts.version = ts_version;
  ts.expires_unix_sec = ts_expires;
  snprintf(ts.snapshot_sha256, sizeof(ts.snapshot_sha256), "%s", ts_snap_sha256 ? ts_snap_sha256 : "");
  snap.version = snap_version;
  snap.expires_unix_sec = snap_expires;
  snprintf(snap.targets_sha256, sizeof(snap.targets_sha256), "%s", snap_targets_sha256 ? snap_targets_sha256 : "");
  tgt.version = tgt_version;
  tgt.expires_unix_sec = tgt_expires;
  tgt.expected_length = expected_len;
  snprintf(tgt.expected_sha256, sizeof(tgt.expected_sha256), "%s", expected_sha256 ? expected_sha256 : "");

  uint64_t now_sec = (uint64_t)time(NULL);
  EdrTufStatus st = edr_tuf_verify_bundle(
      now_sec, last_accepted_ts_version, &ts, &snap, snap_raw, snap_raw_len,
      &tgt, tgt_raw, tgt_raw_len, artifact, artifact_len);
  if (st != EDR_TUF_OK) {
    fprintf(stderr, "[tuf_verify] rejected bundle status=%d version=%llu\n",
            (int)st, (unsigned long long)ts_version);
    return (int)st;
  }
  runtime_state_lock();
  edr_tuf_rollback_stage_new(&s_tuf_rollback_guard, ts_version, tgt.expected_sha256, now_sec);
  runtime_state_unlock();
  fprintf(stderr, "[tuf_verify] staged version=%llu probation=60s sha256=%s\n",
          (unsigned long long)ts_version, tgt.expected_sha256);
  return 0;
}

int edr_ingest_http_tuf_health_tick(int healthy) {
  uint64_t now_sec = (uint64_t)time(NULL);
  bool rolled_back = false;
  uint64_t active_ver = 0ULL;
  runtime_state_lock();
  rolled_back = edr_tuf_rollback_on_health_tick(&s_tuf_rollback_guard, now_sec, healthy != 0);
  active_ver = s_tuf_rollback_guard.active_version;
  runtime_state_unlock();
  if (rolled_back) {
    fprintf(stderr, "[tuf_rollback] unhealthy during 60s probation; reverted to version=%llu\n",
            (unsigned long long)active_ver);
    return 1;
  }
  return 0;
}

int edr_ingest_http_cert_renewal_tick(uint64_t issued_unix_sec, uint64_t expires_unix_sec) {
  if (issued_unix_sec == 0ULL || expires_unix_sec <= issued_unix_sec) {
    return 0;
  }
  uint64_t now_sec = (uint64_t)time(NULL);
  uint64_t seed = 0x517cc1b727220a95ULL;
  char ep_copy[128] = {0};
  runtime_state_lock();
  snprintf(ep_copy, sizeof(ep_copy), "%s", s_endpoint);
  if (s_last_cert_renew_attempt_sec != 0ULL &&
      now_sec > s_last_cert_renew_attempt_sec &&
      (now_sec - s_last_cert_renew_attempt_sec) < 3600ULL) {
    runtime_state_unlock();
    return 0;
  }
  runtime_state_unlock();
  for (size_t i = 0u; ep_copy[i]; ++i) {
    seed = (seed * 131ULL) + (unsigned char)ep_copy[i];
  }
  if (!edr_cert_renewal_is_due(issued_unix_sec, expires_unix_sec, now_sec, seed)) {
    return 0;
  }
  runtime_state_lock();
  s_last_cert_renew_attempt_sec = now_sec;
  runtime_state_unlock();

  char body[512];
  char resp[1024] = {0};
  snprintf(body, sizeof(body),
           "{\"endpoint_id\":\"%s\",\"issued_unix_sec\":%llu,\"expires_unix_sec\":%llu}",
           ep_copy, (unsigned long long)issued_unix_sec, (unsigned long long)expires_unix_sec);
  int rc = request_to_suffix("POST", "enroll/renew", "application/json",
                             body, strlen(body), resp, sizeof(resp));
  fprintf(stderr, "[cert_renewal] endpoint=%s rc=%d\n", ep_copy, rc);
  return rc == 0 ? 1 : -1;
}

int edr_ingest_http_presigned_upload_init_hint(const char *object_name, uint64_t total_bytes,
                                                const char *sha256_hex,
                                                char *out_upload_id, size_t out_cap) {
  if (out_upload_id && out_cap > 0u) {
    out_upload_id[0] = '\0';
  }
  if (env_bool_default("EDR_PRESIGNED_UPLOAD_ENABLED", 0) == 0 ||
      total_bytes < (4ULL * 1024ULL * 1024ULL) ||
      !object_name || !object_name[0] || !sha256_hex || !sha256_hex[0]) {
    return 1; /* Fall back to standard upload path */
  }
  if (!edr_ingest_http_configured()) {
    return -1;
  }
  char body[512];
  char resp[2048] = {0};
  snprintf(body, sizeof(body),
           "{\"object_name\":\"%s\",\"total_bytes\":%llu,\"sha256\":\"%s\"}",
           object_name, (unsigned long long)total_bytes, sha256_hex);
  if (request_to_suffix("POST", "aegisflow/uploads/presign/init", "application/json",
                        body, strlen(body), resp, sizeof(resp)) != 0) {
    return -1; /* Caller falls back safely to ingest/upload-file */
  }
  if (out_upload_id && out_cap > 0u) {
    (void)json_get_string(resp, "upload_id", out_upload_id, out_cap);
  }
  return 0;
}

static int control_stream_reconnect_sleep_ms(int base_ms) {
  unsigned long pct = env_ul_clamped("EDR_CONTROL_STREAM_RECONNECT_JITTER_PCT", 30ul, 0ul, 100ul);
  unsigned long spread;
  uint64_t h;
  const unsigned char *p;
  uint32_t retry_after = s_last_retry_after_sec;
  if (retry_after > 0u || s_control_backoff_state.isolation_fast_window_active ||
      env_bool_default("EDR_HTTP_FULL_JITTER", 1) != 0) {
    s_last_retry_after_sec = 0u;
    uint64_t jitter_ms = edr_backoff_next_delay_ms(
        &s_control_backoff_state, retry_after, (uint64_t)monotonic_ms_now());
    if (jitter_ms > 3600000ULL) {
      jitter_ms = 3600000ULL;
    }
    return (int)(jitter_ms < 500ULL ? 500ULL : jitter_ms);
  }
  if (base_ms < 1000) {
    base_ms = 1000;
  }
  spread = ((unsigned long)base_ms * pct) / 100ul;
  if (spread == 0ul) {
    return base_ms;
  }
  h = (uint64_t)unix_ms_now();
  for (p = (const unsigned char *)s_endpoint; p && *p; ++p) {
    h = (h * 131u) + (uint64_t)(*p);
  }
#ifdef _WIN32
  h ^= (uint64_t)_getpid();
#else
  h ^= (uint64_t)getpid();
#endif
  return base_ms + (int)(h % (spread + 1ul));
}

static int control_stream_next_backoff_ms(int current_ms) {
  int cap_ms = (int)env_ul_clamped("EDR_CONTROL_STREAM_RECONNECT_MAX_MS", 60000ul, 5000ul, 600000ul);
  if (current_ms < 5000) {
    current_ms = 5000;
  }
  if (current_ms < cap_ms) {
    current_ms *= 2;
    if (current_ms > cap_ms) {
      current_ms = cap_ms;
    }
  }
  return current_ms;
}

#ifdef EDR_HAVE_CURL_HTTP2
static int control_stream_try_schannel_http1(int *backoff_ms, const char *fallback_reason) {
  char stream_url[1400];
  int h1rc;
  int64_t connected_at_mono_ms;
  if (!backoff_ms || !control_http1_fallback_enabled()) {
    return 0;
  }
  if (!build_control_stream_url(stream_url, sizeof(stream_url))) {
    return 0;
  }
  if (!curl_schannel_store_mtls_needs_libcurl_http1(stream_url)) {
    return 0;
  }
  runtime_stream_state_set(0, 0);
  runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "connecting_http1");
  *backoff_ms = 5000;
  runtime_int_set(&s_ws_backoff_ms, 0);
  if (fallback_reason && fallback_reason[0]) {
    fprintf(stderr,
            "[ingest-stream] %s; falling back to HTTP/1.1 stream via Schannel "
            "(h2 retry cooldown=%dms)\n",
            fallback_reason, h2_stream_retry_cooldown_ms());
  } else {
    fprintf(stderr, "[ingest-stream] HTTP/1.1 control stream connecting endpoint=%s transport=schannel\n",
            s_endpoint);
  }
  connected_at_mono_ms = monotonic_ms_now();
  h1rc = curl_h1_stream_loop(stream_url);
  if (h1rc == 0) {
    int64_t connected_for_ms = monotonic_ms_now() - connected_at_mono_ms;
    int stable_ms = (int)env_ul_clamped("EDR_CONTROL_STREAM_STABLE_MS", 30000ul, 5000ul, 600000ul);
    int verified = runtime_int_get(&s_stream_verified);
    runtime_stream_state_set(0, 0);
    runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "disconnected");
    if (!verified) {
      note_control_stream_failure();
      (void)route_note_failure("http1_schannel_stream_no_server_hello");
    }
    fprintf(stderr,
            "[ingest-stream] HTTP/1.1 control stream disconnected; HTTP long-poll fallback remains %s\n",
            runtime_int_get(&s_long_poll_fallback_cfg) ? "active" : "disabled");
    runtime_int_set(&s_ws_backoff_ms, *backoff_ms);
    sleep_poll_ms(control_stream_reconnect_sleep_ms(*backoff_ms));
    if (verified && connected_for_ms >= (int64_t)stable_ms) {
      *backoff_ms = 5000;
    } else {
      *backoff_ms = control_stream_next_backoff_ms(*backoff_ms);
    }
    runtime_int_set(&s_ws_backoff_ms, *backoff_ms);
    return 1;
  }
  runtime_stream_state_set(0, 0);
  note_control_stream_failure();
  runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "http1_failed");
  (void)route_note_failure("http1_schannel_stream_failed");
  runtime_int_set(&s_ws_backoff_ms, *backoff_ms);
  sleep_poll_ms(control_stream_reconnect_sleep_ms(*backoff_ms));
  *backoff_ms = control_stream_next_backoff_ms(*backoff_ms);
  runtime_int_set(&s_ws_backoff_ms, *backoff_ms);
  return 1;
}
#endif

#ifdef _WIN32
static unsigned __stdcall control_ws_thread(void *arg)
#else
static void *control_ws_thread(void *arg)
#endif
{
  int backoff_ms = 5000;
  int64_t connected_at_mono_ms = 0;
  (void)arg;
  runtime_int_set(&s_ws_backoff_ms, backoff_ms);
  while (runtime_int_get(&s_poll_run)) {
    EdrWsConn conn;
    if (!edr_ingest_http_configured()) {
      sleep_poll_ms(5000);
      continue;
    }
    if (!runtime_int_get(&s_control_stream_enabled_cfg)) {
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "disabled");
      sleep_poll_ms(5000);
      continue;
    }
    if (control_stream_ready_lease_valid()) {
      sleep_poll_ms(5000);
      continue;
    }
    (void)edr_ingest_http_refresh_route_profile(0);
    (void)edr_ingest_http_control_hello_once();
#ifdef EDR_HAVE_CURL_HTTP2
    if (env_present("EDR_SCHANNEL_MTLS_HTTP2") &&
        !env_bool_default("EDR_SCHANNEL_MTLS_HTTP2", 1) &&
        control_http1_fallback_enabled()) {
      if (control_stream_try_schannel_http1(&backoff_ms, NULL)) {
        continue;
      }
    }
#endif
#ifdef EDR_HAVE_CURL_HTTP2
    if (control_http2_client_enabled() && monotonic_ms_now() >= s_h2_stream_retry_after_mono_ms) {
      char stream_url[1400];
      int h2rc;
      if (!build_control_stream_url(stream_url, sizeof(stream_url))) {
        runtime_stream_state_set(0, 0);
        runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "url_too_long");
        note_control_stream_failure();
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
        backoff_ms = control_stream_next_backoff_ms(backoff_ms);
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        continue;
      }
      runtime_stream_state_set(0, 0);
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "connecting_h2");
      backoff_ms = 5000;
      runtime_int_set(&s_ws_backoff_ms, 0);
      fprintf(stderr, "[ingest-stream] HTTP/2 control stream connecting endpoint=%s\n", s_endpoint);
      connected_at_mono_ms = monotonic_ms_now();
      h2rc = curl_h2_stream_loop(stream_url);
      if (h2rc == 0) {
        int64_t connected_for_ms = monotonic_ms_now() - connected_at_mono_ms;
        int stable_ms = (int)env_ul_clamped("EDR_CONTROL_STREAM_STABLE_MS", 30000ul, 5000ul, 600000ul);
        int verified = runtime_int_get(&s_stream_verified);
        runtime_stream_state_set(0, 0);
        runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "disconnected");
        if (!verified) {
          note_control_stream_failure();
          (void)route_note_failure("h2_stream_no_server_hello");
        }
        fprintf(stderr,
                "[ingest-stream] HTTP/2 control stream disconnected; HTTP long-poll fallback remains %s\n",
                runtime_int_get(&s_long_poll_fallback_cfg) ? "active" : "disabled");
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
        if (verified && connected_for_ms >= (int64_t)stable_ms) {
          backoff_ms = 5000;
        } else {
          backoff_ms = control_stream_next_backoff_ms(backoff_ms);
        }
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        continue;
      }
      runtime_stream_state_set(0, 0);
      note_control_stream_failure();
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "h2_failed");
      (void)route_note_failure("h2_stream_failed");
      s_h2_stream_retry_after_mono_ms = monotonic_ms_now() + (int64_t)h2_stream_retry_cooldown_ms();
      if (control_http2_required()) {
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
        backoff_ms = control_stream_next_backoff_ms(backoff_ms);
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        continue;
      }
      if (curl_schannel_store_mtls_needs_libcurl_http1(stream_url) &&
          control_http1_fallback_enabled() &&
          env_bool_default("EDR_HTTP2_STREAM_FALLBACK_HTTP1", 1)) {
        if (control_stream_try_schannel_http1(&backoff_ms, "HTTP/2 control stream unavailable")) {
          continue;
        }
      }
      if (h2rc != -2 && control_http1_fallback_enabled() &&
          env_bool_default("EDR_HTTP2_STREAM_FALLBACK_HTTP1", 1)) {
        fprintf(stderr,
                "[ingest-stream] HTTP/2 control stream unavailable; falling back to HTTP/1.1 stream "
                "(h2 retry cooldown=%dms)\n",
                h2_stream_retry_cooldown_ms());
      } else if (h2rc != -2) {
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
        backoff_ms = control_stream_next_backoff_ms(backoff_ms);
        runtime_int_set(&s_ws_backoff_ms, backoff_ms);
        continue;
      }
    }
#endif
    if (control_http2_required()) {
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "h2_unavailable");
      note_control_stream_failure();
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
      backoff_ms = control_stream_next_backoff_ms(backoff_ms);
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      continue;
    }
#ifdef EDR_HAVE_CURL_HTTP2
    if (!control_http2_client_enabled() && control_http1_fallback_enabled()) {
      if (control_stream_try_schannel_http1(&backoff_ms, NULL)) {
        continue;
      }
    }
#endif
    if (!control_http1_fallback_enabled()) {
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status),
                         "h2_unavailable_no_http1_fallback");
      note_control_stream_failure();
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
      backoff_ms = control_stream_next_backoff_ms(backoff_ms);
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      continue;
    }
    if (stream_connect_once(&conn) != 0) {
      note_control_stream_failure();
      (void)route_note_failure("http1_stream_connect_failed");
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
      backoff_ms = control_stream_next_backoff_ms(backoff_ms);
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      continue;
    }
    runtime_stream_state_set(0, 0);
    runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "connected_pending_hello");
    connected_at_mono_ms = monotonic_ms_now();
    backoff_ms = 5000;
    runtime_int_set(&s_ws_backoff_ms, 0);
    fprintf(stderr, "[ingest-stream] control stream connected endpoint=%s\n", s_endpoint);
    if (stream_read_loop(&conn) != 0) {
      note_control_stream_failure();
    }
    runtime_stream_state_set(0, 0);
    runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status), "disconnected");
    ws_close_conn(&conn);
    net_done();
    if (runtime_int_get(&s_poll_run)) {
      int64_t connected_for_ms = monotonic_ms_now() - connected_at_mono_ms;
      int stable_ms = (int)env_ul_clamped("EDR_CONTROL_STREAM_STABLE_MS", 30000ul, 5000ul, 600000ul);
      fprintf(stderr,
              "[ingest-stream] control stream disconnected; HTTP long-poll fallback remains %s\n",
              runtime_int_get(&s_long_poll_fallback_cfg) ? "active" : "disabled");
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
      sleep_poll_ms(control_stream_reconnect_sleep_ms(backoff_ms));
      if (connected_for_ms < (int64_t)stable_ms) {
        backoff_ms = control_stream_next_backoff_ms(backoff_ms);
      } else {
        backoff_ms = 5000;
      }
      runtime_int_set(&s_ws_backoff_ms, backoff_ms);
    }
  }
  runtime_int_set(&s_ws_thread_exited, 1);
#ifdef _WIN32
  return 0;
#else
  return NULL;
#endif
}

static int edr_ingest_http_poll_once(void) {
  char suffix[512];
  char resp[262144];
  int wait_s = 25;
  const char *w = getenv("EDR_HTTP_COMMAND_POLL_WAIT_S");
  int n;
  if (w && w[0]) {
    int v = atoi(w);
    if (v >= 1 && v <= 30) {
      wait_s = v;
    }
  }
  if (runtime_int_get(&s_control_stream_enabled_cfg) &&
      !runtime_int_get(&s_long_poll_fallback_cfg)) {
    if (runtime_string_empty(s_control_stream_status)) {
      runtime_string_set(s_control_stream_status, sizeof(s_control_stream_status),
                         "long_poll_disabled");
    }
    return -1;
  }
  (void)edr_ingest_http_control_hello_once();
  (void)edr_ingest_http_refresh_route_profile(0);
  snprintf(suffix, sizeof(suffix),
           "ingest/poll-commands?endpoint_id=%s&limit=8&wait_s=%d&agent_version=%s&dict_ver=%s&schema_ver=%s&profile_id=%s&h2=%d&zstd=%d",
           s_endpoint, wait_s, s_agent_ver, s_control_dict_ver, s_control_schema_ver,
           s_control_profile_id, control_http2_client_enabled() ? 1 : 0, s_control_zstd ? 1 : 0);
  resp[0] = '\0';
  if (request_to_suffix_ex("GET", suffix, NULL, NULL, 0u, resp, sizeof(resp),
                           command_poll_timeout_s(wait_s)) != 0) {
    note_http_request_failure();
    note_long_poll_failure();
    return -1;
  }
  note_http_request_success();
  note_long_poll_success();
  n = poll_dispatch_commands(resp);
  return n < 0 ? -1 : n;
}

static void sleep_poll_ms(int ms) {
  int step = 100;
  if (ms < step) {
    step = ms;
  }
  while (runtime_int_get(&s_poll_run) && ms > 0) {
#ifdef _WIN32
    Sleep((DWORD)step);
#else
    usleep((useconds_t)step * 1000u);
#endif
    ms -= step;
    if (ms < step) {
      step = ms;
    }
  }
}

static unsigned poll_jitter_ms(void) {
  unsigned h = 2166136261u;
  for (const char *p = s_endpoint; p && *p; p++) {
    h ^= (unsigned char)*p;
    h *= 16777619u;
  }
  h ^= (unsigned)time(NULL);
  return 2000u + (h % 3000u);
}

#ifdef _WIN32
static unsigned __stdcall command_poll_thread(void *arg)
#else
static void *command_poll_thread(void *arg)
#endif
{
  int backoff_ms = 5000;
  (void)arg;
  runtime_int_set(&s_poll_backoff_ms, backoff_ms);
  while (runtime_int_get(&s_poll_run)) {
    int rc;
    if (!edr_ingest_http_configured()) {
      sleep_poll_ms(5000);
      continue;
    }
    if (control_stream_ready_lease_valid()) {
      runtime_int_set(&s_poll_backoff_ms, 0);
      sleep_poll_ms(5000);
      continue;
    }
    rc = edr_ingest_http_poll_once();
    if (rc >= 0) {
      backoff_ms = 5000;
      runtime_int_set(&s_poll_backoff_ms, 0);
      if (rc == 0) {
        sleep_poll_ms((int)poll_jitter_ms());
      }
      continue;
    }
    sleep_poll_ms(backoff_ms);
    if (backoff_ms < 300000) {
      backoff_ms *= 2;
      if (backoff_ms > 300000) {
        backoff_ms = 300000;
      }
    }
    runtime_int_set(&s_poll_backoff_ms, backoff_ms);
  }
  runtime_int_set(&s_poll_thread_exited, 1);
#ifdef _WIN32
  return 0;
#else
  return NULL;
#endif
}

void edr_ingest_http_start_command_poll(void) {
  const char *off = getenv("EDR_HTTP_COMMAND_POLL");
  const char *streamoff = getenv("EDR_HTTP_CONTROL_STREAM");
  if (off && strcmp(off, "0") == 0) {
    return;
  }
  if (s_poll_started || !edr_ingest_http_configured()) {
    return;
  }
#ifdef _WIN32
  InterlockedExchange(&s_transfer_shutdown, 0);
#elif defined(__GNUC__) || defined(__clang__)
  __atomic_store_n(&s_transfer_shutdown, 0, __ATOMIC_RELEASE);
#else
  s_transfer_shutdown = 0;
#endif
  runtime_int_set(&s_poll_run, 1);
  runtime_int_set(&s_poll_thread_exited, 0);
  runtime_int_set(&s_ws_thread_exited, 1);
  s_poll_thread_created = 0;
  if (runtime_int_get(&s_control_stream_enabled_cfg) &&
      (!streamoff || strcmp(streamoff, "0") != 0)) {
    runtime_int_set(&s_ws_thread_exited, 0);
#ifdef _WIN32
    s_ws_thread = (HANDLE)_beginthreadex(NULL, 0, control_ws_thread, NULL, 0, NULL);
    if (s_ws_thread) {
      s_ws_started = 1;
    } else {
      runtime_int_set(&s_ws_thread_exited, 1);
      runtime_failure("control stream thread create failed");
    }
#else
    if (pthread_create(&s_ws_thread, NULL, control_ws_thread, NULL) == 0) {
      s_ws_started = 1;
    } else {
      runtime_int_set(&s_ws_thread_exited, 1);
      runtime_failure("control stream thread create failed");
    }
#endif
  }
#ifdef _WIN32
  s_poll_thread = (HANDLE)_beginthreadex(NULL, 0, command_poll_thread, NULL, 0, NULL);
  if (!s_poll_thread) {
    runtime_int_set(&s_poll_run, 0);
    runtime_int_set(&s_poll_thread_exited, 1);
    s_poll_started = s_ws_started ? 1 : 0;
    runtime_failure("http command poll thread create failed");
    return;
  }
  s_poll_thread_created = 1;
#else
  if (pthread_create(&s_poll_thread, NULL, command_poll_thread, NULL) != 0) {
    runtime_int_set(&s_poll_run, 0);
    runtime_int_set(&s_poll_thread_exited, 1);
    s_poll_started = s_ws_started ? 1 : 0;
    runtime_failure("http command poll thread create failed");
    return;
  }
  s_poll_thread_created = 1;
#endif
  s_poll_started = 1;
}

void edr_ingest_http_cancel_inflight(void) {
#ifdef _WIN32
  InterlockedExchange(&s_transfer_shutdown, 1);
#elif defined(__GNUC__) || defined(__clang__)
  __atomic_store_n(&s_transfer_shutdown, 1, __ATOMIC_RELEASE);
#else
  s_transfer_shutdown = 1;
#endif
}

static uint32_t ingest_stop_remaining_ms(uint64_t started_ms, uint32_t timeout_ms) {
  uint64_t now = (uint64_t)monotonic_ms_now();
  uint64_t elapsed = now >= started_ms ? now - started_ms : 0u;
  return elapsed >= timeout_ms ? 0u : timeout_ms - (uint32_t)elapsed;
}

int edr_ingest_http_stop_command_poll_timeout(uint32_t timeout_ms) {
  edr_ingest_http_cancel_inflight();
  if (!s_poll_started && !s_poll_thread_created && !s_ws_started) {
    return 1;
  }
  uint64_t started_ms = (uint64_t)monotonic_ms_now();
  runtime_int_set(&s_poll_run, 0);
  runtime_stream_state_set(0, 0);
#ifdef _WIN32
  if (s_poll_thread_created && s_poll_thread) {
    DWORD poll_wait = WaitForSingleObject(
        s_poll_thread, (DWORD)ingest_stop_remaining_ms(started_ms, timeout_ms));
    if (poll_wait != WAIT_OBJECT_0) {
      fprintf(stderr, "[transport] command poll thread did not stop after cancellation\n");
      return 0;
    }
    CloseHandle(s_poll_thread);
    s_poll_thread = NULL;
    s_poll_thread_created = 0;
  }
  if (s_ws_started) {
    DWORD ws_wait = WaitForSingleObject(
        s_ws_thread, (DWORD)ingest_stop_remaining_ms(started_ms, timeout_ms));
    if (ws_wait != WAIT_OBJECT_0) {
      fprintf(stderr, "[transport] websocket thread did not stop after cancellation\n");
      return 0;
    }
    CloseHandle(s_ws_thread);
    s_ws_thread = NULL;
    s_ws_started = 0;
  }
#else
  for (;;) {
    int poll_exited = !s_poll_thread_created || runtime_int_get(&s_poll_thread_exited);
    int ws_exited = !s_ws_started || runtime_int_get(&s_ws_thread_exited);
    if (poll_exited && ws_exited) break;
    if (ingest_stop_remaining_ms(started_ms, timeout_ms) == 0u) {
      fprintf(stderr, "[transport] command transport threads did not stop after cancellation\n");
      return 0;
    }
    usleep(10000u);
  }
  if (s_poll_thread_created) {
    if (pthread_join(s_poll_thread, NULL) != 0) return 0;
    s_poll_thread_created = 0;
  }
  if (s_ws_started) {
    if (pthread_join(s_ws_thread, NULL) != 0) return 0;
    s_ws_started = 0;
  }
#endif
  s_poll_started = 0;
  return 1;
}

void edr_ingest_http_stop_command_poll(void) {
  (void)edr_ingest_http_stop_command_poll_timeout(10000u);
}
