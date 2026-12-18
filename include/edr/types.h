/**
 * 与《EDR 端点详细设计 v1.0》附录 16.1 对齐的核心类型。
 */
#ifndef EDR_TYPES_H
#define EDR_TYPES_H

#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#include "edr/registry_transition.h"
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
#include "edr/file_write_request.h"
#endif

/** 单条事件载荷上限（§2.3） */
#define EDR_MAX_EVENT_PAYLOAD 4096u
#define EDR_PS4104_ORIGINAL_MAX 65536u

/**
 * 环形槽位数量：设计文档 §2.3 为 65536（全量预分配约 256MB 量级载荷区）。
 * 默认先用较小值便于开发机调试；生产通过配置调回目标值或改为堆外缓冲池。
 */
#ifndef EDR_RING_SLOTS
#define EDR_RING_SLOTS 4096u
#endif

typedef enum {
  EDR_EVENT_PROCESS_CREATE = 1,
  EDR_EVENT_PROCESS_TERMINATE = 2,
  EDR_EVENT_PROCESS_INJECT = 3,
  EDR_EVENT_DLL_LOAD = 4,
  EDR_EVENT_THREAD_CREATE_REMOTE = 5,
  /** 文件读（与 `file_read` 动态规则对齐；采集路径可按需映射） */
  EDR_EVENT_FILE_READ = 6,
  EDR_EVENT_FILE_CREATE = 10,
  EDR_EVENT_FILE_WRITE = 11,
  EDR_EVENT_FILE_DELETE = 12,
  EDR_EVENT_FILE_RENAME = 13,
  EDR_EVENT_FILE_PERMISSION_CHANGE = 14,
  EDR_EVENT_NET_CONNECT = 20,
  EDR_EVENT_NET_LISTEN = 21,
  EDR_EVENT_NET_DNS_QUERY = 22,
  EDR_EVENT_NET_TLS_HANDSHAKE = 23,
  EDR_EVENT_REG_CREATE_KEY = 30,
  EDR_EVENT_REG_SET_VALUE = 31,
  EDR_EVENT_REG_DELETE_KEY = 32,
  EDR_EVENT_SCRIPT_POWERSHELL = 40,
  EDR_EVENT_SCRIPT_BASH = 41,
  EDR_EVENT_SCRIPT_PYTHON = 42,
  EDR_EVENT_SCRIPT_WMI = 43,
  EDR_EVENT_AUTH_LOGIN = 50,
  EDR_EVENT_AUTH_LOGOUT = 51,
  EDR_EVENT_AUTH_FAILED = 52,
  EDR_EVENT_AUTH_PRIVILEGE_ESC = 53,
  EDR_EVENT_SERVICE_CREATE = 60,
  EDR_EVENT_SCHEDULED_TASK_CREATE = 61,
  EDR_EVENT_DRIVER_LOAD = 62,
  /** §17 协议层可疑 shellcode（WinDivert 路径） */
  EDR_EVENT_PROTOCOL_SHELLCODE = 63,
  /** §18 Web 服务目录新增/修改脚本命中 webshell 规则 */
  EDR_EVENT_WEBSHELL_DETECTED = 64,
  /** §19.10 Microsoft-Windows-Windows Firewall With Advanced Security（规则增删改等） */
  EDR_EVENT_FIREWALL_RULE_CHANGE = 65,
  /** §21 PMFE 内存扫描结论（经预处理 → 统一 HTTP 行为批次，与 ETW 路径一致） */
  EDR_EVENT_PMFE_SCAN_RESULT = 66,
  /** 主机行为告警帧（protobuf `BehaviorEvent.behavior_alert`，P0/PMFE/脚本等可复用） */
  /* Legacy wire name retained for platform compatibility; emitted by the behavior heuristic. */
  EDR_EVENT_BEHAVIOR_ONNX_ALERT = 70,
  /** 行为簇摘要：端侧把被 coalesce 压制的同类低价值事件聚合成一条上报，替代重复明细。 */
  EDR_EVENT_BEHAVIOR_SUMMARY = 71,
  /* Non-rule source-only capability audit. Never matches P0 rules or
   * authorizes alerting/enforcement. */
  EDR_EVENT_CAPABILITY_AUDIT = 72,
  /* Windows EventLog audit-log cleared (Security 1102 / System 104). */
  EDR_EVENT_LOG_CLEARED = 73,
  /* Microsoft-Windows-Windows Defender/Operational alerts & tamper events. */
  EDR_EVENT_DEFENDER_ALERT = 74,
} EdrEventType;

/** 优先级：0=高 1=中 2=低（§2.3） */
typedef uint8_t EdrEventPriority;

/* Bounded content snapshot: small files use one region, large files use four
 * equally spaced regions. Geometry must match before comparing entropy. */
#define EDR_RANSOM_CONTENT_REGIONS 4u
typedef struct {
  uint64_t file_bytes;
  uint32_t region_bytes;
  float entropy[EDR_RANSOM_CONTENT_REGIONS];
  uint8_t region_count;
} EdrRansomContentSample;

enum {
  EDR_REG_NAME_UNKNOWN = 0,
  EDR_REG_NAME_OBSERVED = 1,
  EDR_REG_NAME_DEFAULT = 2,
  EDR_REG_NAME_CONFLICT = 3,
  EDR_REG_NAME_LOSS = 4
};
#ifdef __linux__
typedef struct {
  uint32_t pid, parent_pid;
  uint32_t effective_uid, login_uid, parent_effective_uid;
  bool has_effective_uid, has_login_uid, has_parent_effective_uid;
} EdrLinuxAuditUserObservation;
#endif
#define EDR_LINUX_FORK_CREATOR_NAME_CAP 256u
#define EDR_LINUX_FORK_CREATOR_SOURCE "linux_audit_fork_creator"
#define EDR_LINUX_FORK_CREATOR_RULE_ID "R-WS-LINUX-EXEC-001"

#define EDR_EVENT_ID_CAP 48u

typedef struct {
  uint8_t data[EDR_MAX_EVENT_PAYLOAD];
  uint32_t size;
  /* Collector-only registry SetValue observation; never parsed from ETW1. */
  uint8_t registry_name_observation;
#ifdef _WIN64
  /* Use existing alignment padding on Windows; keep the Linux slot layout. */
  uint8_t is_linux_inotify_object;
#endif
  /* Security 4657 value quality occupies existing slot padding. */
  uint8_t registry_old_value_data_incomplete;
  uint8_t registry_value_data_incomplete;
  uint64_t timestamp_ns;
  /* Collector-owned, in-memory snapshot captured before queueing a file
   * mutation. It is accepted only after preprocess proves the same immutable
   * ProcessStartKey generation; it is never parsed from producer payload. */
  uint64_t ransom_sample_process_start_key;
  EdrRansomContentSample ransom_content;
  /* Collector-owned binding for a token tuple captured from the validated
   * ProcessStart handle. Never accepted from an ETW1 payload or copied to
   * another process generation. The SID/LUID remain in the bounded payload. */
  uint64_t process_token_snapshot_start_key;
  uint64_t process_token_snapshot_creation_filetime_100ns;
  uint32_t process_token_snapshot_pid;
#ifdef __linux__
  /* Collector-attested Linux lifetimes, carried outside the text payload.
   * eBPF uses task start_boottime; auditd uses validated live /proc start
   * ticks converted to nanoseconds since this boot. */
  uint64_t linux_child_start_ns, linux_parent_start_ns, linux_boot_epoch_s;
  /* A stat-only observation at fork establishes lifetime, and has no
   * procfs observation of the executable installed by the later exec. */
  bool linux_audit_birth_only;
  EdrLinuxAuditUserObservation linux_audit_users;
  /* Executable basename in the uniquely associated successful fork audit.
   * This is creator evidence at birth and carries no process start key. */
  char linux_audit_fork_creator[EDR_LINUX_FORK_CREATOR_NAME_CAP];
  char linux_audit_fork_event_id[EDR_EVENT_ID_CAP];
  uint16_t linux_process_chain_depth;
  uint8_t linux_process_chain_depth_complete;
  uint8_t linux_process_chain_depth_present;
#endif
  EdrEventType type;
  uint8_t priority;
  /* Explicit admission class for the in-process event bus.  This is not a
   * wire priority: ordinary producers may never consume the bus capacity
   * reserved for a P0-capable record. */
  uint8_t p0_critical;
  uint8_t ransom_content_sampled : 1;
  /* Collector-only admission flag: bus priority=0 was granted solely for
   * ransomware burst admission (never parsed from ETW1 payloads). */
  uint8_t ransom_admission_promoted : 1;
  /* Collector-only admission flag: bus priority=0 was granted solely for
   * speculative P0-lane protection when IR is unready or file_read path
   * projection matched before rule evaluation (never parsed from ETW1 payloads). */
  uint8_t p0_admission_promoted : 1;
  /** §19.10：来自 Microsoft-Windows-TCPIP / WFAS 的 ETW，供攻击面增量刷新去抖联动 */
  uint8_t attack_surface_hint;
  uint8_t process_token_snapshot_truncated;
  bool consumed;
  /* Collector-owned loss at the Security 4657 XML-to-ETW1 boundary.
   * Keep the original bounded payload and its other facts intact. */
  uint8_t registry_key_incomplete;
  uint8_t registry_value_name_incomplete;
#ifndef _WIN64
  /* Collector-owned inotify object observation; never a writer identity. */
  uint8_t is_linux_inotify_object;
#endif
#ifdef __linux__
  /* Collector-owned successful mutation of a regular audit PATH object. */
  uint8_t linux_audit_mutation;
#endif
  /* Collector-private facts for mutually exclusive event types. The 4104
   * single-record fast path must not take space from the script preview. */
  union {
    EdrRegistryTransition registry_transition;
    struct {
      uint64_t timestamp_ns, start_key, creation_filetime_100ns;
      uint32_t pid;
      uint32_t original_ticket;
    } ps4104_single;
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
    EdrFileWriteRequest file_write_request;
#endif
  };
} EdrEventSlot;
#if defined(_WIN64) && !defined(__cplusplus)
_Static_assert(sizeof(EdrEventSlot) == 4216u, "event slot memory budget");
_Static_assert(offsetof(EdrEventSlot, registry_name_observation) == 4100u,
               "registry observation occupies existing slot padding");
_Static_assert(offsetof(EdrEventSlot, timestamp_ns) == 4104u, "slot ABI unchanged");
#endif

enum {
  EDR_LINUX_AUDIT_MUTATION_NONE,
  EDR_LINUX_AUDIT_MUTATION_TRUNCATE,
  EDR_LINUX_AUDIT_MUTATION_RENAME,
  EDR_LINUX_AUDIT_MUTATION_UNLINK
};

#endif
