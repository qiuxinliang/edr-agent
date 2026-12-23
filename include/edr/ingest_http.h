/**
 * HTTPS/TLS ingest 主路径：ReportEvents / command result / artifact upload / control stream。
 */
#ifndef EDR_INGEST_HTTP_H
#define EDR_INGEST_HTTP_H

#include <stddef.h>
#include <stdint.h>

#include "edr/request_signing.h"
#include "edr/evidence_cache_policy.h"

struct EdrSoarCommandMeta;

enum {
  EDR_INGEST_COMMAND_RESULT_OK = 0,
  EDR_INGEST_COMMAND_RESULT_RETRYABLE_FAILURE = -1,
  EDR_INGEST_COMMAND_RESULT_REJECTED = 1,
};

/** 在 edr_transport_init_from_config 中调用；rest_base 形如 http://127.0.0.1:8080/api/v1 */
void edr_ingest_http_configure(const char *rest_base, const char *tenant_id, const char *user_id,
                                const char *bearer, const char *endpoint_id, const char *agent_version,
                                const char *ca_file, const char *client_cert_file,
                                const char *client_key_file, const char *client_key_provider,
                                const char *client_cert_store,
                                const char *client_cert_thumbprint,
                                const char *proxy_mode,
                                const char *proxy_url, const char *relay_url);

void edr_ingest_http_configure_transport_options(int http2_enabled, int http2_required,
                                                 int control_stream_enabled,
                                                 int long_poll_fallback,
                                                 int report_events_v2_enabled,
                                                 const char *data_plane_encoding,
                                                 const char *data_plane_compression);
void edr_ingest_http_configure_control_transport_options(int http2_enabled, int http2_required,
                                                         int http1_fallback);
void edr_ingest_http_configure_request_signing(const EdrRequestSigningConfig *cfg);
void edr_ingest_http_seed_routes_csv(const char *csv, const char *primary, int allow_insecure);

int edr_ingest_http_configured(void);

/** 拷贝当前 REST base(形如 http://host:port/api/v1)到 out;未配置时为空串。
 *  供主机隔离逻辑解析后端 host/port,以自动放行管理通道。 */
void edr_ingest_http_get_rest_base(char *out, size_t cap);

/** 当前 native HTTP circuit 是否仍处于打开状态；到期时自动复位。 */
int edr_ingest_http_circuit_open(void);

/** Telemetry budget wait only; does not disable heartbeat/control or discard queued evidence. */
int edr_ingest_http_telemetry_deferred(void);

typedef struct {
  int configured;
  int http_fallback_available;
  int insecure_http;
  int mtls_configured;
  int alert_window_transport_ready;
  int websocket_ready;
  int http2_enabled;
  int http2_required;
  int http2_negotiated;
  int control_http2_enabled;
  int control_http2_required;
  int control_http1_fallback;
  int control_stream_enabled;
  int control_stream_ready;
  int control_stream_lease_valid;
  int long_poll_fallback;
  int long_poll_ready;
  int64_t long_poll_last_success_unix_ms;
  int64_t long_poll_last_failure_unix_ms;
  int report_events_v2_enabled;
  int zstd_requested;
  int backpressure_enabled;
  int zstd_available;
  int zstd_dict_loaded;
  int http2_multiplex_enabled;
  int http2_multiplex_active;
  int poll_backoff_ms;
  int ws_backoff_ms;
  int circuit_open;
  int64_t circuit_until_unix_ms;
  unsigned long ok_count;
  unsigned long fail_count;
  unsigned long http_request_ok_count;
  unsigned long http_request_fail_count;
  unsigned long ws_message_ok_count;
  unsigned long ws_message_fail_count;
  unsigned long ws_pong_count;
  unsigned long command_result_ok_count;
  unsigned long command_result_fail_count;
  int64_t command_result_last_success_unix_ms;
  int64_t command_result_last_failure_unix_ms;
  int command_result_last_error_retryable;
  char command_result_last_error[160];
  unsigned long upload_ok_count;
  unsigned long upload_fail_count;
  unsigned long long_poll_ok_count;
  unsigned long long_poll_fail_count;
  unsigned long control_stream_ok_count;
  unsigned long control_stream_fail_count;
  unsigned long control_stream_heartbeat_count;
  unsigned long control_stream_lease_expired_count;
  int64_t control_stream_last_activity_unix_ms;
  int64_t control_stream_lease_deadline_unix_ms;
  unsigned long control_ack_ok_count;
  unsigned long control_ack_fail_count;
  unsigned long control_ack_retry_attempt_count;
  unsigned long control_ack_retry_ok_count;
  unsigned long control_ack_retry_fail_count;
  unsigned long control_ack_outbox_persist_fail_count;
  /* Last count from one fully observed traversal. It is not an atomic view
   * across concurrent ACK mutations; complete=false means stale/unknown. */
  unsigned long control_ack_pending_count;
  int control_ack_pending_count_complete;
  int64_t last_command_ack_unix_ms;
  int64_t last_command_ack_failure_unix_ms;
  int64_t next_control_ack_retry_unix_ms;
  char last_command_ack_id[160];
  char last_command_ack_failure_id[160];
  unsigned long http2_request_ok_count;
  unsigned long http2_request_fail_count;
  unsigned long http2_negotiated_count;
  unsigned long http2_fallback_count;
  unsigned long http2_cert_error_count;
  unsigned long report_events_v2_ok_count;
  unsigned long report_events_v2_fail_count;
  /* Process-lifetime HTTP request-body bytes. Attempts include requests
   * rejected before network I/O; successful bytes exclude TLS/header cost. */
  unsigned long report_events_post_ok_count;
  uint64_t report_events_post_ok_body_bytes;
  uint64_t report_events_post_attempt_body_bytes;
  unsigned long egress_denied_count;
  char egress_last_reason[128];
  unsigned long zstd_compress_ok_count;
  unsigned long zstd_compress_fail_count;
  unsigned long http2_multiplex_ok_count;
  unsigned long http2_multiplex_fail_count;
  unsigned long budget_drop_count;
  int64_t last_success_unix_ms;
  int64_t last_failure_unix_ms;
  char last_error[160];
  char circuit_reason[128];
  char connection_mode[32];
  char effective_base_url[512];
  char route_profile_version[96];
  char active_route_url[512];
  int route_count;
  int active_route_index;
  unsigned long route_failover_count;
  char relay_url[512];
  char proxy_mode[32];
  char proxy_url[512];
  char proxy_status[96];
  char client_key_provider[32];
  char mtls_status[96];
  char negotiated_protocol[16];
  char http2_last_error[160];
  char control_stream_status[32];
  char upload_status[32];
  char data_plane_encoding[32];
  char data_plane_compression[32];
  char envelope_format[48];
  char dict_ver[64];
  char schema_ver[64];
  char profile_id[64];
  char zstd_dict_path[512];
  char qos_dscp[32];
  char telemetry_threshold[32];
  unsigned int telemetry_sampling_pct;
  unsigned int effective_sampling_pct;
  uint64_t zstd_raw_bytes;
  uint64_t zstd_wire_bytes;
  uint64_t zstd_dict_bytes;
  unsigned long requests_this_minute;
  unsigned long request_limit_per_minute;
  uint64_t bytes_this_minute;
  uint64_t byte_limit_per_minute;
  unsigned long tls_handshakes_this_minute;
  unsigned long tls_handshake_limit_per_minute;
  unsigned int slo_success_rate_pct;
  int request_signing_configured;
  int artifact_upload_transport_ready;
} EdrIngestHttpRuntime;

void edr_ingest_http_get_runtime(EdrIngestHttpRuntime *out);

/* Retries persisted receipt ACKs. Command execution is intentionally
 * independent from this transport bookkeeping retry. */
void edr_ingest_http_retry_pending_control_acks(void);
void edr_ingest_http_record_retry_after(const char *header_val);
void edr_ingest_http_notify_isolation_transition(void);
void edr_ingest_http_control_probe_begin(void);
void edr_ingest_http_control_probe_on_frame(void);
int edr_ingest_http_control_probe_should_long_poll(void);

/** 缓存/读取当前策略版本，供行为告警补齐 policy_version 字段。 */
void edr_ingest_http_set_policy_version(const char *policy_version);
void edr_ingest_http_copy_policy_version(char *out, size_t out_cap);

/** 控制面热更新字典 / Schema / 上报画像 / QoS / 背压治理状态。 */
void edr_ingest_http_apply_telemetry_profile(const char *dict_ver, const char *schema_ver,
                                             const char *profile_id, int h2, int zstd,
                                             const char *qos_dscp, unsigned sampling_pct,
                                             const char *threshold, int backpressure_enabled);
void edr_ingest_http_apply_transport_flags(int http2_enabled, int http2_required,
                                           int control_stream_enabled,
                                           int long_poll_fallback,
                                           int report_events_v2_enabled);
void edr_ingest_http_apply_control_transport_flags(int http2_enabled, int http2_required,
                                                   int http1_fallback);

typedef struct {
  char policy_version[128];
  char config_hash[65];
  char sequence[32];
  char previous_hash[65];
  char signing_key_id[96];
  char signature[192];
  char nonce[96];
  char expires_at[64];
  char signed_payload_b64[2048];
  char rollout_id[96];
  char rollout_stage[48];
  char rollout_bucket[32];
  char rollout_percent[16];
} EdrAgentConfigHeaders;

/** Native HTTPS GET using the configured REST/mTLS/proxy stack; writes a binary-safe response to file. */
int edr_ingest_http_get_url_to_file(const char *url, const char *file_path, size_t max_bytes);
int edr_ingest_http_get_url_to_file_meta(const char *url, const char *file_path,
                                         size_t max_bytes, EdrAgentConfigHeaders *headers);
/** Bounded variant used by main-loop maintenance pulls. */
int edr_ingest_http_get_url_to_file_meta_bounded(const char *url,
                                                 const char *file_path,
                                                 size_t max_bytes,
                                                 EdrAgentConfigHeaders *headers,
                                                 int timeout_ms,
                                                 int max_attempts);

/** Conditional maintenance GET. Return 1 for a header-only 304, 0 for a
 * downloaded body, negative on failure. Only a SHA-256 hash is accepted as the
 * validator; callers must authenticate fresh response metadata against their
 * locally retained body before treating a 304 as accepted policy. */
int edr_ingest_http_get_url_to_file_conditional(const char *url,
                                                 const char *file_path,
                                                 size_t max_bytes,
                                                 EdrAgentConfigHeaders *headers,
                                                 int timeout_ms,
                                                 int max_attempts,
                                                 const char *cached_sha256);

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
                                       const EdrEvidenceCachePolicyReceipt *cache);

/**
 * 发送一批（12B BAT1/BLZ4 头 + payload）；成功返回 0。
 * JSON 体字段与平台 PostReportEvents 一致。
 */
int edr_ingest_http_post_report_events(const char *batch_id, const uint8_t *header12, size_t header_len,
                                       const uint8_t *payload, size_t payload_len);

/** 发送 Agent 引擎运行态 JSON；body 需为完整 JSON 对象。 */
int edr_ingest_http_post_engine_health_json(const char *body_json);

/** 复用当前 REST/mTLS/proxy 栈向 API suffix 发送 JSON；suffix 不带前导 /。 */
int edr_ingest_http_post_json_suffix(const char *suffix, const char *body_json,
                                     char *resp_body, size_t resp_body_cap);

/** 复用当前 REST/mTLS/proxy 栈读取 API suffix；suffix 不带前导 /。 */
int edr_ingest_http_get_suffix(const char *suffix, char *resp_body, size_t resp_body_cap);

/* Downloads only an exact artifact/runtime URL owned by this signed durable
 * agent_update command. Uses the existing bounded HTTPS/mTLS file transport. */
int edr_ingest_http_get_agent_update_url_to_file(const char *command_id,
    const char *url, const char *file_path, size_t max_bytes);

/** 发送轻量在线心跳；独立于详细健康监控开关。 */
int edr_ingest_http_post_heartbeat(void);
/** Returns 1 when the persistent HTTP/2 control stream lease is currently valid. */
int edr_ingest_http_control_stream_active(void);

/** 上报指令执行结果；与服务端 command result manifest 语义一致。 */
int edr_ingest_http_post_command_result(const char *command_id,
                                        const struct EdrSoarCommandMeta *meta,
                                        int execution_status,
                                        int exit_code,
                                        const char *detail_utf8);
int edr_ingest_http_post_command_result_typed(const char *command_id,
                                              const char *command_type,
                                              const struct EdrSoarCommandMeta *meta,
                                              int execution_status,
                                              int exit_code,
                                              const char *detail_utf8);
/* Copies the last command-result delivery error. `retryable` is false only
 * after a definitive 4xx rejection from the platform. */
void edr_ingest_http_get_last_command_result_delivery_error(char *out, size_t cap,
                                                            int *retryable);

/** 上传指令/取证产物；大结果落 object storage，command result 只保留 manifest。 */
int edr_ingest_http_upload_file_multipart(const char *upload_id, const char *file_path,
                                          const char *sha256_hex, char *out_minio_key,
                                          size_t out_minio_key_cap);
int edr_ingest_http_case_original_ready(void);
int edr_ingest_http_send_case_original(const char *command, const char *opened_path,
                                       const uint8_t *snapshot, size_t len);
int edr_ingest_http_upload_file_multipart_for_command(const char *command_id,
                                                      const char *upload_id,
                                                      const char *file_path,
                                                      const char *sha256_hex,
                                                      char *out_minio_key,
                                                      size_t out_minio_key_cap);

/** HTTPS h2 control stream 优先；stream 不可用时由 long-poll 接管命令面。 */
void edr_ingest_http_start_command_poll(void);
void edr_ingest_http_cancel_inflight(void);
void edr_ingest_http_stop_command_poll(void);
int edr_ingest_http_stop_command_poll_timeout(uint32_t timeout_ms);

/** TUF 四级元数据校验 + 60 秒安全回滚守卫；healthy=0 触发即时回滚至上一已知稳定版本。 */
int edr_ingest_http_tuf_verify_and_stage(
    uint64_t last_accepted_ts_version,
    uint64_t ts_version, uint64_t ts_expires, const char *ts_snap_sha256,
    uint64_t snap_version, uint64_t snap_expires, const char *snap_targets_sha256,
    const uint8_t *snap_raw, size_t snap_raw_len,
    uint64_t tgt_version, uint64_t tgt_expires, size_t expected_len, const char *expected_sha256,
    const uint8_t *tgt_raw, size_t tgt_raw_len,
    const uint8_t *artifact, size_t artifact_len);
int edr_ingest_http_tuf_health_tick(int healthy);

/** 30 天短期 mTLS 证书在第 20 天（±24h 确定性抖动）检查与自动 CSR 续期入口。 */
int edr_ingest_http_cert_renewal_tick(uint64_t issued_unix_sec, uint64_t expires_unix_sec);

/** S3/MinIO 预签名分片上传（>= 4 MiB 且显式开启 EDR_PRESIGNED_UPLOAD_ENABLED=1 时启用）。 */
int edr_ingest_http_presigned_upload_init_hint(const char *object_name, uint64_t total_bytes,
                                                const char *sha256_hex,
                                                char *out_upload_id, size_t out_cap);

#endif
