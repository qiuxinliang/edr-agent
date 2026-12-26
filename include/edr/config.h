/**
 * §11 配置管理 — 与《EDR 端点详细设计 v1.0》§11.1 字段对齐；
 * 使用 tomlc99（`toml_parse_file`）解析标准 TOML。
 */
#ifndef EDR_CONFIG_H
#define EDR_CONFIG_H

#include "edr/error.h"
#include "edr/emit_rules.h"
#include "edr/evidence_cache_policy.h"
#include "edr/managed_ransom_bait.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

typedef struct EdrConfig {
	  struct {
	    char address[256];
	    /** Legacy config compatibility only; current transport uses platform.rest_base_url. */
	    bool grpc_enabled;
	    /** Legacy config compatibility only; current transport ignores this flag. */
	    bool grpc_insecure;
    char ca_cert[1024];
    char client_cert[1024];
    char client_key[1024];
    char client_key_provider[32];
    char client_cert_store[256];
    char client_cert_thumbprint[128];
    char pkcs11_module[1024];
    char pkcs11_key_uri[512];
    char tpm_key_uri[512];
    int connect_timeout_s;
    int keepalive_interval_s;
  } server;

  struct {
    char endpoint_id[128];
    char tenant_id[128];
  } agent;

  struct {
    bool signature_required;
    char signing_key_id[96];
    char public_key_pem[4096];
  } config_signing;

  struct {
    bool etw_enabled;
    /** Optional Windows provider switches. Defaults preserve the historical collector posture. */
    bool etw_dns_client_provider;
    bool etw_powershell_provider;
    bool etw_amsi_provider;
    bool etw_schannel_provider;
    bool etw_security_audit_provider;
    bool etw_wmi_provider;
    /** Windows：订阅 Microsoft-Windows-TCPIP（§19.10）；失败时跳过不致命 */
    bool etw_tcpip_provider;
    /** Windows：订阅 WFAS 防火墙 ETW（§19.10）；失败时跳过不致命 */
    bool etw_firewall_provider;
    bool ebpf_enabled;
    bool auditd_enabled;
    char auditd_log_path[512];
    int poll_interval_s;
    uint32_t max_event_queue_size;
    bool adaptive_enabled;
    uint32_t adaptive_boost_seconds;
    uint32_t adaptive_min_severity;
    uint32_t adaptive_admit_budget_per_min;
    uint64_t boost_expires_at_unix_ms;
  } collection;

  /* -1 inherits the local collector settings, 0 stops, 1 starts. */
  struct {
    int inotify;
    int auditd;
    int ebpf;
  } linux_collectors;

  struct {
    bool enabled;
    char version[64];
    bool agent_internal_forensic;
    bool low_value_file_process;
    bool low_value_file_suffix;
    bool temp_xml;
    bool builtin_windows_noise;
    bool builtin_registry_noise;
    bool powershell_startup_cache_noise;
    char low_value_process_names[1024];
    char low_value_suffixes[1024];
    char temp_xml_patterns[1024];
    char agent_internal_patterns[1024];
    char low_value_noise_dirs[1024];
    char low_value_process_path_rules[2048];
    char low_value_registry_keys[1024];
    char noise_exclude_paths[1024];
    char noise_exclude_processes[1024];
  } event_filter;

  EdrEvidenceCachePolicy evidence_cache;

  struct {
    uint32_t dedup_window_s;
    uint32_t high_freq_threshold;
    double sampling_rate_whitelist;
    /** 与平台动态规则包版本对齐，如 `edr-dynamic-rules-v1` */
    char rules_version[64];
    /** [[preprocessing.rules]]，堆分配；见 docs/PREPROCESS_RULES.md；销毁 cfg 前调用 edr_config_free_heap */
    EdrEmitRule *rules;
    uint32_t rules_count;
  } preprocessing;

  struct {
    char source[32];
    char audit_id[128];
    char policy_version[64];
    char rollback_version[64];
    char fp_policy_version[64];
    char fp_rollback_version[64];
    char rmm_policy_version[64];
    char rmm_rollback_version[64];
    char allow_paths[2048];
    char script_dirs[2048];
    char management_tools[1024];
    char fp_feedback[2048];
    /* 二期条件化 suppression 规则的紧凑序列化串（控制符分隔），来自 [[detection_policy.suppression]]。
     * 规则间 \x1e，字段间 \x1f（target,process,action,reason,contains_all），contains_all token 间 \x1d。 */
    char suppression_rules[8192];
  } detection_policy;

  /** Product-level sensor modes from remote `[detection]` policy. */
  struct {
    bool auto_profile;
    int shellcode_mode; /* -1 adaptive, 0 off, 1 on */
    int webshell_mode;  /* -1 adaptive, 0 off, 1 on */
    int pmfe_mode;      /* -1 adaptive alert, 0 off, 1 reserved idle, 2 alert-triggered */
  } detection;

  /** Low-latency endpoint correlation. `configured` preserves legacy env-only deployments. */
  struct {
    bool configured;
    bool enabled;
    bool inject_feedback_enabled;
  } correlation;

  /** Endpoint policy schema v2. Modes: 0 off, 1 observe, 2 alert, 3 block. */
  struct {
    int credential_mode;
    int lateral_mode;
    int privilege_mode;
    int evasion_mode;
    int persistence_mode;
    int script_mode;
    int webshell_mode;
    int exfil_mode;
    int impact_mode;
    bool ransomware_behavior;
    bool ransomware_mass_write;
    bool ransomware_vss;
    bool ransomware_spread;
    bool ransomware_honey;
    bool ransomware_managed_bait;
    char ransomware_managed_bait_locations[EDR_BAIT_LOCATIONS_CAP];
    uint32_t ransomware_managed_bait_interval_s; /* zero uses the local baseline */
    char ransomware_auto_contain_mode[32];       /* "off" | "kill_tree" | "kill_tree_isolate" */
    bool ransomware_forensic;
  } policy_v2;

  struct {
    bool enabled;
    int scan_threads;
    int max_file_size_mb;
    char sensitivity[16];
    /** §08 签名白名单 Stage0：Windows 默认 true；见 `ave_sign_whitelist_*` */
    bool cert_whitelist_enabled;
    /** 可选 SQLite（`sign_blacklist` / `sign_whitelist` / `sign_cache` 等，见 08 设计文档） */
    char cert_whitelist_db_path[1024];
    /** L2：文件 SHA256 白名单（表 file_hash_whitelist）；与 IOC 并存时端上优先匹配 IOC（见 AVE_ENGINE_IMPLEMENTATION_PLAN） */
    char file_whitelist_db_path[1024];
    /** L3：已知恶意文件哈希 IOC（表 `ioc_file_hash`） */
    char ioc_db_path[1024];
    /** 为 true（默认）时先做 IOC 预检；为 false 时在规则阶段二次核对 IOC。 */
    bool ioc_precheck_enabled;
    /** L4：不可豁免文件哈希（表 `file_behavior_non_exempt`） */
    char behavior_policy_db_path[1024];
    /** `AVE_StartBehaviorMonitor` 是否拉起消费线程；生产默认关闭，按策略/应急触发开启。 */
    bool behavior_monitor_enabled;
    /**
     * Windows Authenticode：`WinVerifyTrust` 吊销检查（`WTD_REVOKE_WHOLECHAIN`）。
     * 可由环境变量 **`EDR_AVE_CERT_REVOCATION=0/1`** 覆盖（加载后于 clamp 中应用）。
     */
    bool cert_revocation_check;
    /** 若 `AVE_ScanFileWithSubject` 提供 `subject_pid`，且该 PID 行为异常分 ≥ 阈值，则叠加 L4 类覆盖。 */
    bool l4_realtime_behavior_link;
    /**
     * 与行为管线 **`anomaly`** 对齐；产品默认等于 **`EDR_AVE_BEH_SCORE_HIGH`**（《11》§7.3，见 `ave_behavior_gates.h`）。
     */
    float l4_realtime_anomaly_threshold;
  } ave;

  struct {
    uint32_t batch_max_events;
    uint32_t batch_max_size_mb;
    int batch_timeout_s;
    uint32_t max_upload_mbps;
  } upload;

  struct {
    char queue_db_path[1024];
    uint32_t max_queue_size_mb;
    uint32_t retention_hours;
    char evidence_cache_path[1024];
    uint32_t evidence_cache_max_size_mb;
    uint32_t evidence_cache_retention_hours;
    /* 0 derives selected from retention_hours, at least the recent window. */
    uint32_t evidence_cache_selected_retention_hours;
    /* Independent owner budget and volume free-space floor; 0 derives safely. */
    uint32_t command_state_owner_budget_mb;
    uint32_t storage_min_free_mb;
    /* Budget-driven adaptive retention for class=1 candidates (default off).
     * Kept under [offline] to preserve strict 5-field EvidenceCacheContractV1. */
    bool evidence_cache_adaptive_retention_enabled;
    uint32_t evidence_cache_adaptive_retention_min_hours;
    uint32_t evidence_cache_adaptive_retention_max_hours;
    uint32_t evidence_cache_adaptive_target_utilization_bps;
    /* Per-process per-minute ordinary telemetry flood threshold (0 disables). */
    uint32_t process_flood_per_min;
    /* Opt-in local cache & sidecar storage modes. Defaults remain legacy. */
    EdrOfflineStorageOptions storage;
  } offline;

  struct {
    uint32_t cpu_limit_percent;
    uint32_t memory_limit_mb;
    uint32_t emergency_cpu_limit;
    uint32_t pmfe_scans_per_min;
    uint32_t webshell_scan_mb_per_min;
    uint32_t shellcode_packets_per_sec;
    uint32_t low_priority_keep_percent_under_pressure;
  } resource_limit;

  /** Agent health monitor is opt-in and usually enabled per endpoint from the platform. */
  struct {
    bool enabled;
    char profile[32];
    uint32_t interval_s;
    uint64_t expires_at_unix_ms;
    char request_id[128];
    bool steady_backoff_enabled;
    uint32_t heartbeat_interval_s;
  } health_monitor;

  struct {
    char level[16];
    char log_dir[1024];
    uint32_t max_log_size_mb;
    uint32_t max_log_files; /* Total retained files, including active agent.log. */
  } logging;

  /** §8 远程指令策略（高危：kill / isolate / forensic） */
  struct {
    /**
     * 为 true 时允许执行 kill / isolate / forensic（与 `EDR_CMD_ENABLED=1` 等效，便于生产用 TOML 固定策略）。
     * 环境变量 `EDR_CMD_ENABLED` / `EDR_CMD_DANGEROUS` 仍为最高优先级。
     */
    bool allow_dangerous;
    /** Read-only RTQ is separated from RTR/response permissions. */
    bool allow_rtq_readonly;
    /**
     * Allows signed, operator-initiated lifecycle maintenance (restart,
     * offboard and uninstall). This is intentionally separate from broad
     * dangerous-response permissions: lifecycle commands retain their own
     * operator, signature, confirmation and uninstall-attestation gates.
     */
    bool allow_lifecycle_maintenance;
    char rtr_shell_allowlist[2048];
    uint32_t rtr_shell_max_timeout_sec;
    char signing_public_key_path[1024];
    char signing_public_key_pem[2048];
    /** 取证 YARA 扫描规则目录（yara_scan 命令使用）。空=用 EDR_YARA_RULES_DIR 或默认 rules/forensic。 */
    char forensic_yara_rules_dir[1024];
    /** 隔离态额外放行网段/IP 与端口（逗号分隔；控制面通道由端侧锁定放行，不可覆盖）。 */
    char isolate_allow_cidrs[512];
    char isolate_allow_ports[128];
  } command;

  /** 告警推荐取证自动派发。该开关独立于 [command].allow_dangerous，避免开启响应权限后自动风暴。 */
  struct {
    bool enabled;
    uint32_t cooldown_s;
    uint32_t per_pid_cooldown_s;
    uint32_t max_per_hour;
    bool trigger_on_p0;
    bool collect_process_tree;
  } forensic_auto;

  /**
   * §19 平台 REST（攻击面上报）。`rest_base_url` 形如 `http://127.0.0.1:8080/api/v1`（无尾斜杠）。
   * 可被环境变量 `EDR_PLATFORM_REST_BASE` 覆盖；可选 `EDR_PLATFORM_BEARER` 或 `rest_bearer_token`。
   */
  struct {
    char rest_base_url[512];
    char base_urls_csv[2048];
    char rest_user_id[128];
    char rest_bearer_token[512];
    /** HTTPS/TLS transport v2: HTTP/2 is the default, HTTP/1.1 remains an explicit fallback unless required. */
    bool http2_enabled;
    bool http2_require;
    /** Control-plane policy is independent from bulk telemetry HTTP/2. */
    bool control_http2_enabled;
    bool control_http2_require;
    bool control_http1_fallback;
    bool control_stream_enabled;
    bool long_poll_fallback;
    bool report_events_v2_enabled;
    char data_plane_encoding[32];
    char data_plane_compression[32];
    char control_dict_version[64];
    char control_schema_version[64];
    char control_profile_id[64];
    char qos_dscp[32];
    char telemetry_threshold[32];
    uint32_t telemetry_sampling_pct;
    bool backpressure_enabled;
    /** off | auto | explicit. auto 默认读取 HTTPS_PROXY/HTTP_PROXY/ALL_PROXY/NO_PROXY。 */
    char proxy_mode[32];
    /** 显式 HTTP CONNECT 代理，例如 http://proxy.corp:8080。 */
    char proxy_url[512];
    /** 本地 Relay/Gateway 地址；配置后 Agent 优先连接 relay_url，再由 Relay 转发到 Server。 */
    char relay_url[512];
    struct {
      bool enabled;
      char key_id[128];
      char secret[256];
    } request_signing;
  } platform;

  /**
   * §19.8 攻击面快照 — TOML `[attack_surface]`（与《EDR_端点详细设计》§19.8 对齐）。
   * `high_risk_immediate_ports` 为堆分配 `uint16_t` 数组，由 `edr_config_free_heap` 释放。
   * 周期调度与采集读参在后续迭代接入；当前仅解析与默认值/钳位。
   */
  struct {
    bool enabled;
    bool listeners_enabled;
    bool public_service_enabled;
    bool local_admins_enabled;
    bool services_enabled;
    bool shares_enabled;
    bool browser_enabled;
    bool software_enabled;
    bool defender_enabled;
    bool egress_enabled;
    bool host_profile_enabled;
    bool credential_exposure_enabled;
    uint32_t port_interval_s;
    uint32_t conn_interval_s;
    uint32_t service_interval_s;
    uint32_t policy_interval_s;
    uint32_t full_snapshot_interval_s;
    uint32_t outbound_top_n;
    /** §19 / §18.3.5.4 P2：`egressTop` 条数上限（与 `outbound_top_n` 监听裁剪独立） */
    uint32_t egress_top_n;
    bool outbound_exclude_loopback;
    char geoip_db_path[1024];
    uint32_t firewall_rule_detail_max;
    uint16_t *high_risk_immediate_ports;
    size_t high_risk_immediate_ports_count;
    /**
     * 为 true（默认）时，§19.10 ETW（tcpip/wf）经预处理去抖后触发一次 `edr_attack_surface_execute`（command_id `etw_tcpip_wf`）。
     */
    bool etw_refresh_triggers_snapshot;
    /** 上述 ETW 触发的攻击面 POST 最小间隔（秒），钳 1～300；防连接类 ETW 洪峰。 */
    uint32_t etw_refresh_debounce_s;
    /**
     * Windows：`edr_win_listen_collect_rows` 进程内快照缓存 TTL（毫秒）。`0` 表示关闭缓存（每次枚举打 API）。
     * 可被环境变量 **`EDR_WIN_LISTEN_CACHE_TTL_MS`** 覆盖；钳位见 `edr_config_clamp`。
     */
    uint32_t win_listen_cache_ttl_ms;
  } attack_surface;

  /** Phase 2 主机登录异常监测 (`[auth_monitor]`) */
  struct {
    bool logon_anomaly_enabled;
    uint32_t brute_force_threshold;
  } auth_monitor;

  /** §9 自保护 */
  struct {
    /** 周期性检测调试器附着（Windows: IsDebuggerPresent/CheckRemoteDebuggerPresent；Linux: TracerPid） */
    bool anti_debug;
    /** Windows：将当前进程纳入 Job Object（句柄保持至退出；失败仅打日志） */
    bool job_object_windows;
    /**
     * 主循环轮询侧日志间隔（秒），0 表示仅当 `EDR_SELF_PROTECT_WATCHDOG=1` 时保留原 tick 行为。
     */
    uint32_t watchdog_log_interval_s;
    /**
     * 事件总线占用 ≥ 该百分比时周期性 stderr 告警；0 表示关闭。
     */
    uint32_t event_bus_pressure_warn_pct;
    /**
     * §B1 进程内子系统心跳：某子系统（collector/preprocess/main_loop）距上次心跳
     * ≥ 该秒数时判定 hang 并周期性 WARN；0=关闭（默认）。
     */
    uint32_t subsystem_stale_timeout_s;
    /**
     * §B2 伴生 watchdog 进程：为 true 时 agent 启动一个独立 watchdog 子进程互守，
     * 任一被 kill 由另一方按原 argv/config 重新拉起。默认 false。
     * 环境变量 EDR_SELF_PROTECT_WATCHDOG_PROCESS=1 亦可开启（优先级高于配置）。
     */
    bool watchdog_process;
    /** watchdog 与 agent 写/读心跳文件的间隔（秒），默认 5。 */
    uint32_t watchdog_heartbeat_interval_s;
    /** agent 心跳文件超过该秒数视为僵死并由 watchdog 重启，默认 30。 */
    uint32_t watchdog_stale_timeout_s;
    /** 重启风暴防护：每分钟最多重启次数，默认 5；超限退避。 */
    uint32_t watchdog_max_restarts_per_min;
    /** 心跳文件路径；空则从 pidfile 旁派生或用默认临时路径。 */
    char watchdog_heartbeat_path[1024];
  } self_protect;

  /** §17 协议层 Shellcode 检测引擎（Windows；其它平台忽略 enabled） */
  struct {
    bool enabled;
    int windivert_priority;
    uint32_t max_payload_inspect;
    double alert_threshold;
    double auto_isolate_threshold;
    /**
     * 当分数 ≥ auto_isolate_threshold 且已启用高危策略时，是否执行与 `isolate` 指令相同的落盘 + EDR_ISOLATE_HOOK。
     * 另可用环境变量 **`EDR_SHELLCODE_AUTO_ISOLATE=1`**（优先）。
     * 默认 false；同一进程内最多成功触发一次，防抖动。
     */
    bool auto_isolate_execute;
    /** 启发式分数乘数（0.01–3.0），用于现场压误报/提灵敏度 */
    double heuristic_score_scale;
    /** 网络命中后的定向PMFE确认；启发式仅在达到独立高阈值时触发。 */
    bool pmfe_followup_enabled;
    double pmfe_heuristic_threshold;
    /**
     * P0 优化 #2：每条连接（4 元组）只深扫前 N 字节载荷；超过则跳过深扫（漏洞利用特征均在会话起始）。
     * 大幅降低大文件/长连接的逐包 entropy/YARA 开销。0=不限（旧行为，逐包全扫）。默认 65536。
     */
    uint32_t flow_scan_first_bytes;
    /** TCP方向流重组上限。总内存耗尽时优先淘汰最久未活动的流。 */
    uint32_t reassembly_max_flows;
    uint32_t reassembly_memory_limit_kb;
    uint32_t reassembly_idle_timeout_s;
    /**
     * P0 优化 #3：是否对 TLS 应用数据（密文）做 shellcode 深扫。
     * 默认 false：仅提取 ClientHello（JA3/SNI），跳过 CCS/alert/application_data 记录的熵/YARA 扫描，
     * 既省 CPU 又避免高熵密文误报。设 true 恢复对 TLS 载荷的深扫。
     */
    bool scan_tls_appdata;
    /**
     * 排除 Agent 自身到平台/中继/代理的流量（默认 true）。启动时解析 `[platform]` 的
     * rest_base_url / relay_url / proxy_url 主机 IP，在 WinDivert 过滤器内核层加 `and not (ip.*Addr==..)`，
     * 避免「EDR 自抓自」浪费与潜在自我误报。平台 IP 变更需重启重新解析；解析失败则本次不排除。
     */
    bool exclude_self_traffic;
    /** YARA 规则目录周期性重新编译间隔（秒）；0=仅启动时加载 */
    uint32_t yara_rules_reload_interval_s;
    bool monitor_smb;
    bool monitor_rdp;
    bool monitor_winrm;
    bool monitor_msrpc;
    bool monitor_ldap;
    bool monitor_tls;
    uint32_t detector_threads;
    /** 捕获线程到检测worker的有界队列容量。 */
    uint32_t scan_queue_capacity;
    char yara_rules_dir[1024];
    char forensic_dir[1024];
    /** 告警时写 PCAP（需 forensic_dir 非空；无环形时单包 raw LINKTYPE 228/229） */
    bool forensic_save_pcap;
    /** 告警 ETW1 中附加证据区 SHA256 后的十六进制预览长度（0=关闭，上限见 config clamp） */
    uint32_t evidence_preview_bytes;
    /** 环形缓冲槽位数（0=关闭，仅写告警触发单包 pcap）；>0 时告警导出最近 N 包为多包 pcap */
    uint32_t forensic_ring_slots;
    /** 环形缓冲单槽最大字节（截断过长 IP 包） */
    uint32_t forensic_ring_max_packet_bytes;
    /**
     * WinDivert 过滤 TCP 端口：逗号分隔，如 `80,443,445`。
     * 空字符串表示使用内置默认（SMB/RDP/WinRM/MSRPC/LDAP 等，与原先硬编码一致）。
     * 非空则完全按该列表生成过滤器，且 `monitor_*` 开关不再按端口类别过滤（仅按列表匹配）。
     */
    char windivert_tcp_ports[512];
    bool windivert_ports_is_custom;
    uint16_t windivert_tcp_ports_parsed[64];
    size_t windivert_tcp_ports_parsed_count;
    /**
     * P2 #8：WinDivert 内核队列参数（随机型可调；瘦终端可调小以约束非分页内存）。
     * 0=用内置默认。范围按 WinDivert 规范 clamp：length 32..16384、size 64..32768 KiB、time 100..16000 ms。
     */
    uint32_t windivert_queue_length;
    uint32_t windivert_queue_size_kb;
    uint32_t windivert_queue_time_ms;
  } shellcode_detector;

  /** §18 Webshell 检测引擎（站点目录增量监控） */
  struct {
    bool enabled;
    uint32_t discovery_interval_s;
    char iis_config_path[1024];
    /** 管理面正式下发的监听根目录，逗号或分号分隔；空值保留平台默认目录发现。 */
    char roots[4096];
    uint32_t max_watch_dirs;
    bool monitor_subdirs;
    char webshell_rules_dir[1024];
    uint32_t scan_threads;
    uint32_t max_file_size_mb;
    uint32_t defer_retry_ms;
    double alert_threshold;
    double l2_review_threshold;
    bool upload_webshell_files;
    uint32_t upload_timeout_s;
    uint32_t max_upload_size_mb;
  } webshell_detector;

  /** 端侧网络扇出/扫描检测（TOML `[net_fanout]`）。同进程同端口窗口内连大量不同 IP=扫描。 */
  struct {
    bool enabled;                   /* 默认 false */
    uint32_t window_s;              /* 默认 120 */
    uint32_t distinct_ip_threshold; /* 默认 50 */
    char ports[256];                /* 逗号分隔扫描敏感端口;空=内置默认 */
  } net_fanout;

  /** §21 PMFE 无文件与进程内存检测策略（TOML `[pmfe]`） */
  struct {
    bool idle_scan_enabled;
    uint32_t idle_scan_interval_min;
    uint32_t idle_scan_max_procs;
    double idle_cpu_threshold;
    bool idle_skip_on_battery;
    uint32_t stomp_bytes;
    bool yara_enabled;
    bool dns_scan_enabled;
    bool linux_anon_exec_only;
    bool target_outbound_hosts;
    bool target_linux_unbacked_exec;
    bool target_profile_browsers;
    bool target_profile_office;
    bool target_profile_lolbins;
    char target_custom_procs[512];
    uint32_t skip_idle_above_rss_mb;
  } pmfe;

  /** 本地持续行为基线引擎策略（TOML `[local_baseline]`） */
  struct {
    bool enabled;
    char cohort_tag[64];
    uint32_t staging_hours;
    uint32_t rollback_hours;
    int64_t maintenance_until_unix_ms;
    char trusted_publishers[1024];
  } local_baseline;

  /** Durable identity of the verified remote policy materialized in this file. */
  struct {
    char version[128];
    char hash[65];
    uint64_t sequence;
  } applied_remote_policy;

} EdrConfig;

/** 设计文档默认值（无文件或未指定键时使用） */
void edr_config_apply_defaults(EdrConfig *cfg);

enum {
  EDR_LINUX_COLLECT_INOTIFY = 1u,
  EDR_LINUX_COLLECT_AUDITD = 2u,
  EDR_LINUX_COLLECT_EBPF = 4u,
};
unsigned edr_config_linux_collector_mask(const EdrConfig *cfg);

/** 释放 preprocessing.rules、attack_surface.high_risk_immediate_ports 等堆内存；edr_config_load 内部会先调用 */
void edr_config_free_heap(EdrConfig *cfg);

/**
 * 从 path 加载 TOML（先 apply_defaults，再由解析结果覆盖）。
 * path 为 NULL 或空串：仅 apply_defaults。
 * 文件不可读或解析失败返回 EDR_ERR_CONFIG_PARSE。
 */
EdrError edr_config_load(const char *path, EdrConfig *cfg);

/**
 * Load only the standalone [preprocessing] rules document served by
 * /api/v1/agent/rules.toml.  The destination is replaced only after the TOML
 * parses and contains a versioned, non-empty rule set.
 */
EdrError edr_config_load_preprocessing_rules(const char *path, EdrConfig *cfg);

/**
 * §11.2 轻量热更新：若 path 可访问且 mtime 与 *mtime_cache 不同则重新加载并写回 mtime。
 * 初始化：在首次 `edr_config_load` 成功后对配置文件 `stat`，将 `st_mtime` 写入 *mtime_cache。
 * 若 out_reloaded 非空，本次是否发生重新加载写入 *out_reloaded（0/1）。
 */
EdrError edr_config_reload_if_modified(const char *path, EdrConfig *cfg, time_t *mtime_cache,
                                     int *out_reloaded);

/** Persist effective remote-owned fields, retaining every other parsed source
 * value. source must be a valid primary or LKG. Atomic replacement, restrictive
 * temporary file, checked writes and flush. Runtime secrets are never copied. */
int edr_config_save_effective_policy(const char *source, const char *path, const EdrConfig *cfg);
int edr_config_atomic_copy(const char *source, const char *path);

/** Merge remote-allowed fields present in remote_toml_path from remote into dst.
 * Local paths, certs, and signing settings are never modified.
 * Sets *out_restart_required = 1 if any RESTART_REQUIRED field changed value.
 * Returns bitmask of touched sections (0 on invalid input or no change). */
enum {
  EDR_CONFIG_MERGE_OFFLINE_ADAPTIVE = 1u << 0,
  EDR_CONFIG_MERGE_OFFLINE_FLOOD    = 1u << 1,
  EDR_CONFIG_MERGE_LOGGING          = 1u << 2,
  EDR_CONFIG_MERGE_NET_FANOUT       = 1u << 3,
  EDR_CONFIG_MERGE_HEALTH_MONITOR   = 1u << 4,
};
unsigned edr_config_merge_remote_fields(EdrConfig *dst, const EdrConfig *remote,
                                        const char *remote_toml_path,
                                        int *out_restart_required);

/** 配置文件内容 FNV-1a 指纹（十六进制，至少 17 字节缓冲）；不可读时 out_hex[0]='\0' */
/** Environment may require signing, but never disable a local signing requirement. */
int edr_config_signature_required(const EdrConfig *cfg);

void edr_config_fingerprint(const char *path, char *out_hex, size_t cap);

#endif
