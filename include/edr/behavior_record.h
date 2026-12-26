/**
 * 与《端点设计》§6.1 BehaviorEvent 对齐的内存表示（子集，供预处理 → 序列化）。
 */
#ifndef EDR_BEHAVIOR_RECORD_H
#define EDR_BEHAVIOR_RECORD_H

#include "types.h"
#include "evidence_projection.h"
#include "parent_pid.h"

#include <stdint.h>
#include <stddef.h>
#include <string.h>

#define EDR_BR_STR_SHORT 256u
#define EDR_BR_STR_LONG 4096u
#define EDR_BR_STR_CMDLINE 8192u
#define EDR_BR_STR_MID 512u
#define EDR_BR_ID_LEN EDR_EVENT_ID_CAP
#define EDR_BR_MAX_MITRE 8u
/* Existing omission-list contract. This capped walk proves a minimum only. */
#define EDR_LINUX_DEPTH_LIMIT_MARKER "source.process_chain_depth.limit128"
/* Source-side omissions are named explicitly before any protobuf projection.
 * Keep this below the wire field capacity so a complete bounded list can be
 * carried alongside independently detected transport clipping. */
#define EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN 384u

/* Owned separately from copied hot records. A deferred queue snapshot owns
 * these complete strings until its wire handoff; callers free both members. */
typedef struct EdrCommandFacts {
  char *subject;
  char *parent;
} EdrCommandFacts;

/* Internal proof binding, written only after a parent lifetime is validated.
 * This travels with hot-record copies; neither ETW decoding nor wire decoding
 * may manufacture it from display text or a RESOLVED label. */
typedef struct {
  uint32_t child_pid;
  uint32_t parent_pid;
  uint64_t child_start_key;
  uint64_t child_creation_filetime_100ns;
  uint64_t parent_start_key;
  uint64_t parent_creation_filetime_100ns;
} EdrParentContextBinding;

typedef struct {
  char event_id[EDR_BR_ID_LEN];
  char endpoint_id[EDR_BR_ID_LEN];
  char tenant_id[64];
  int64_t event_time_ns;
  uint32_t pid;
  uint32_t ppid;
  uint8_t parent_pid_state;
  char process_name[EDR_BR_STR_SHORT];
  /* Command lines are the only long fact whose authoritative Windows query
   * routinely exceeds the generic 4 KiB field.  Keep this capacity separate
   * from paths and other long fields so their memory/transport contracts do
   * not grow as a side effect. */
  char cmdline[EDR_BR_STR_CMDLINE];
  char exe_hash[65];
  char exe_path[EDR_BR_STR_LONG];
  /* Original Windows path and its resolution state are retained separately.
   * An unresolved device namespace path is not safe for path-rule evaluation. */
  char image_path_raw[EDR_BR_STR_LONG];
  char image_path_canonical[EDR_BR_STR_LONG];
  char image_path_namespace[32];
  char image_path_resolution_status[32];
  char image_path_resolution_source[32];
  char source_completeness[32];
  /* Comma-delimited `source.<field>` names withheld before rule evaluation.
   * This is source provenance, distinct from encoder-side clipping. */
  char source_truncated_fields[EDR_BR_SOURCE_TRUNCATED_FIELDS_LEN];
  /* Private collector observation, not a wire field. */
  uint8_t registry_name_observation;
  uint32_t evidence_revision;
  /* Producer-only authority copied from the detector's immutable decision.
   * Full local snapshots retain it; only the outbound encoder applies it. */
  uint32_t evidence_projection_version;
#ifdef _WIN64
  /* Keep the Windows record ABI: use the gap before the 64-bit field. */
  uint32_t process_chain_depth_lower_bound;
#endif
  uint64_t required_evidence_fields;
  uint8_t tactic_probability_state; /* 0 unknown, 1 owner did not compute, 2 computed. */
  char operation_evidence[512];
  char username[EDR_BR_STR_SHORT];
  /* effective process identity; username/domain retain their legacy meaning. */
  char user_sid[EDR_BR_STR_SHORT];
  char logon_id[64];
  char creator_username[EDR_BR_STR_SHORT];
  char creator_domain[EDR_BR_STR_SHORT];
  char creator_sid[EDR_BR_STR_SHORT];
  char creator_logon_id[64];
  /* target_4688 > token_sid > cache > creator_fallback > none */
  char identity_source[32];
  char identity_quality[32];
  uint32_t session_id;
  /** 自根向上的父链跳数（与平台 `process_chain_depth` / R-ANOM-001 对齐）；0=未算 */
  uint32_t process_chain_depth;
#ifndef _WIN64
  uint32_t process_chain_depth_lower_bound;
  uint8_t process_chain_depth_observed;
#endif
  EdrEventType type;
  /* Internal source provenance. Never serialized: Security EventLog 4688 must
   * not become authoritative process-tree lifecycle evidence. */
  uint8_t is_security_4688;
#ifdef _WIN64
  uint8_t process_chain_depth_observed;
#endif
  /* In-memory provenance only; not a process or action authority. */
  uint8_t is_linux_inotify_object;
  /* The two mutation kinds are bounded by EDR_LINUX_AUDIT_MUTATION_UNLINK.
   * Keep the three in-memory flags within existing Windows record padding. */
  uint8_t linux_audit_mutation : 2;
  uint8_t linux_canary_mutation : 2;
  uint8_t linux_canary_old_path : 1;
  uint8_t ransom_admission_promoted : 1;
  uint8_t p0_admission_promoted : 1;
#ifdef __linux__
  EdrLinuxAuditUserObservation linux_audit_users;
  uint64_t linux_audit_parent_start_key;
  char linux_audit_fork_creator[EDR_LINUX_FORK_CREATOR_NAME_CAP];
#endif
  uint32_t priority;

  /* Linux collector facts, kept separate from command/script text. Missing
   * outcome is unknown; a zero result is meaningful (for example fd 0). */
  char syscall_name[64];
  char syscall_sensor[16];
  int64_t syscall_result;
  uint32_t syscall_target_pid;
  uint8_t syscall_result_known;
  uint8_t syscall_success;
  uint8_t syscall_success_known;

  char parent_name[EDR_BR_STR_SHORT];
  char parent_path[EDR_BR_STR_MID];
  char parent_resolution_status[32];
  char parent_resolution_source[32];

  char file_op[32];
  /** 《11》§5.3 维 35：文件类事件 MOTW；上报 `FileDetail.target_has_motw` */
  uint8_t file_target_has_motw;
  char file_path[EDR_BR_STR_LONG];
  char file_old_path[EDR_BR_STR_LONG];
  /* Kernel-File FileKey is meaningful only with the event-time NameCreate
   * binding.  It is retained internally so a collector evidence gate can
   * report precisely which binding could not be held; it is not a rule
   * predicate. It is serialized in typed gate or FileWrite provenance only. */
  uint64_t file_key;
  /* Internal provenance: never accepted from an ETW1 key or serialized. */
  uint8_t kernel_file_write;
  uint8_t kernel_file_activity;
  uint8_t file_actor_generation_validated;
  uint8_t file_activity_enriched;
  /* Internal collector snapshot. The ransomware counter may consume it only
   * after exact process-generation validation succeeds. */
  uint64_t ransom_sample_process_start_key;
  EdrRansomContentSample ransom_content;
  /* Persisted schema 1-4 rows retain these legacy prefix measurements exactly
   * across upgrade/rollback. They are not a multi-region sample and must never
   * feed the ransomware counter. Deferred P0 replay only evaluates rule facts;
   * it does not replay live collector content measurements. */
  float ransom_content_entropy;
  uint32_t ransom_content_sample_bytes;
  uint8_t ransom_content_sampled;
  /* A collector capability gate is source-only metadata, never a rule hit.
   * The reason is constrained by p0_source_only_contract.h before it crosses
   * the durable queue. */
  char collector_evidence_gate[64];
  char collector_evidence_reason[96];
  char net_src[64];
  char net_dst[64];
  uint32_t net_sport;
  uint32_t net_dport;
  char net_proto[16];
  /** 少数 network 规则用 `file_path_regex_any` 时对 `NetworkAuxPath` 求值（与平台 payload 一致） */
  char network_aux_path[EDR_BR_STR_LONG];

  char dns_query[EDR_BR_STR_MID];
  /** 注册表（ETW Kernel-Registry → `RegistryDetail` / payload category=registry） */
  char reg_key_path[1024];
  char reg_value_name[512];
  char reg_value_data[8192];
  char reg_old_value_data[2048];
  char reg_op[32];
  char reg_source[48];
  char reg_attribution[32];
  char reg_detail_status[48];

  char script_snippet[EDR_BR_STR_LONG];
  /** 最近一次 PMFE 扫描摘要（JSON，`edr_pid_history_pmfe_fill_record`）；无则空 */
  char pmfe_snapshot[512];
  /** 轻量检测决策（JSON）：组合评分、降噪原因，供服务端/前端稳定消费。 */
  char detection_context[4096];

  /**
   * 《11》§5.5 维 56：证书链祖先吊销（0/1）。可由 ETW1 载荷键 **`cert_revoked_ancestor` / `cert_ra`** 注入，
   * 或由上游证书子系统写入；**`behavior_proto.c`** 填入 **`AveBehaviorEventFeed.cert_revoked_ancestor`**。
   */
  uint8_t cert_revoked_ancestor;

  char mitre_ttps[EDR_BR_MAX_MITRE][16];
  int mitre_ttp_count;

  /* 取证增强字段 */
  char hostname[EDR_BR_STR_SHORT];
  char domain[EDR_BR_STR_SHORT];
  char desktop_session[EDR_BR_STR_SHORT];
  uint32_t desktop_session_id;
  char current_directory[EDR_BR_STR_LONG];
  char logon_guid[64];
  uint64_t logon_time_ns;
  char integrity_level[32];
  uint32_t token_elevation;
  char process_path_hash[65];
  char parent_cmdline[EDR_BR_STR_CMDLINE];
  uint32_t grandparent_pid;
  char grandparent_name[EDR_BR_STR_SHORT];
  char grandparent_path[EDR_BR_STR_MID];
  char sibling_names[EDR_BR_STR_LONG];
  char child_pids[256];
  char network_isolation_level[32];
  char process_creation_time[64];
  /* Target process generation key. For Kernel-Process Start this comes from
   * the event payload; for actor events it may come from the ETW extended
   * header. The two sources are never interchangeable. */
  uint64_t process_start_key;
  /* Raw Windows FILETIME from the target process payload or a validated live
   * ProcessTelemetryIdInformation query. */
  uint64_t process_creation_filetime_100ns;
  /* Bound parent identity, not the current occupant of ppid. Carries the
   * command-fact reference through asynchronous record copies. */
  uint64_t parent_process_start_key;
  uint64_t parent_process_creation_filetime_100ns;
  EdrParentContextBinding parent_context_binding;
  char process_generation_source[64];
  char parent_creation_time[64];
  char command_line_origin[64];
  char encoded_command_type[32];
  char powershell_script_block[4096];
  char wmi_filter[512];
  char scheduled_task_path[1024];
  /* Local alert-window metadata, independent of general behavior wire fields. */
  union {
    EdrRegistryTransition registry_transition;
    uint32_t ps4104_ticket; /* Private, valid only while processing this 4104 slot. */
#ifdef EDR_ENABLE_FILE_WRITE_HISTORY_PILOT
    EdrFileWriteRequest file_write_request;
#endif
  };
#ifdef __linux__
  uint64_t linux_cgroup_id;
  uint32_t linux_mnt_ns;
  uint32_t linux_pid_ns;
  uint8_t linux_in_container;
#endif
} EdrBehaviorRecord;
#if defined(_WIN64) && !defined(__cplusplus)
_Static_assert(sizeof(EdrBehaviorRecord) == 82856u, "behavior record memory budget");
_Static_assert(offsetof(EdrBehaviorRecord, registry_name_observation) == 21490u,
               "registry observation occupies existing record padding");
_Static_assert(offsetof(EdrBehaviorRecord, evidence_revision) == 21492u,
               "record ABI unchanged");
#endif

uint32_t edr_behavior_stage_ps4104(uint32_t pid, uint64_t key, uint64_t birth,
                                   uint64_t first_ns, uint64_t last_ns,
                                   const char *text, size_t len);
/* The caller owns and must wipe/free the returned UTF-8 buffer. */
char *edr_behavior_copy_ps4104(const EdrBehaviorRecord *r, uint64_t *first_ns, size_t *len);
void edr_behavior_release_ps4104(uint32_t ticket);

/* Older PowerShell records can carry a 4104 text digest in exe_hash.
 * Their untyped value cannot attest to the interpreter image. Keep the
 * original record intact for snapshot identity and script evidence. */
static inline const char *edr_behavior_image_hash(const EdrBehaviorRecord *r) {
  return r->type == EDR_EVENT_SCRIPT_POWERSHELL ? "" : r->exe_hash;
}

/* A missing write target cannot be reconstructed from the writer's image.
 * Preserve any more specific source gap and leave the raw record intact. */
static inline const char *edr_behavior_event_path(const EdrBehaviorRecord *r) {
  return r->file_path[0] || r->type == EDR_EVENT_FILE_WRITE ? r->file_path : r->exe_path;
}

static inline const char *edr_behavior_event_quality(const EdrBehaviorRecord *r) {
  return !r->file_path[0] && r->type == EDR_EVENT_FILE_WRITE &&
      !strcmp(r->source_completeness, "COMPLETE") ? "NOT_EVALUABLE" : r->source_completeness;
}

static inline int edr_has_omission_span(const char *list, const char *item,
                                        size_t item_len) {
  const char *start;
  if (!list || !item || item_len == 0u) return 0;
  start = list;
  while (*start) {
    const char *end = strchr(start, ',');
    size_t len = end ? (size_t)(end - start) : strlen(start);
    if (len == item_len && memcmp(start, item, len) == 0) return 1;
    if (!end) break;
    start = end + 1u;
  }
  return 0;
}

/* All callers own NUL-terminated comma lists. Preserve unrelated omissions. */
static inline int edr_remove_omission(char *list, const char *item) {
  size_t len = strlen(item);
  char *entry = list;
  int removed = 0;
  while (*entry) {
    char *end = strchr(entry, ',');
    size_t size = end ? (size_t)(end - entry) : strlen(entry);
    if (size == len && !memcmp(entry, item, size)) {
      removed = 1;
      if (end) { memmove(entry, end + 1, strlen(end + 1) + 1); continue; }
      if (entry > list) --entry;
      *entry = 0;
      break;
    }
    if (!end) break;
    entry = end + 1;
  }
  return removed;
}

/* Relationship conflict/invalidity withholds borrowed parent facts, without
 * erasing the original PPID or the child's exact process identity. */
static inline void edr_behavior_clear_parent_context(EdrBehaviorRecord *r) {
  if (r->process_chain_depth_lower_bound &&
      edr_remove_omission(r->source_truncated_fields, EDR_LINUX_DEPTH_LIMIT_MARKER) &&
      !r->source_truncated_fields[0] && !strcmp(r->source_completeness, "TRUNCATED"))
    strcpy(r->source_completeness, "COALESCED");
  r->parent_name[0] = r->parent_path[0] = r->parent_cmdline[0] = '\0';
  r->parent_creation_time[0] = '\0';
  r->parent_process_start_key = r->parent_process_creation_filetime_100ns = 0u;
  r->parent_context_binding = (EdrParentContextBinding){0};
  r->grandparent_pid = r->process_chain_depth = r->process_chain_depth_lower_bound = 0u;
  r->grandparent_name[0] = r->grandparent_path[0] = '\0';
  r->sibling_names[0] = '\0';
  r->parent_resolution_status[0] = r->parent_resolution_source[0] = '\0';
}

static inline int edr_behavior_parent_pid_usable(const EdrBehaviorRecord *r) {
  return r && r->ppid != 0u &&
      edr_parent_pid_effective_state(r->ppid, r->parent_pid_state) == EDR_PARENT_PID_KNOWN;
}

#ifdef __linux__
/* A typed collector observation or the closed, hash-checked deferred
 * snapshot created for the same scoped rule. This grants no lifetime key. */
static inline const char *edr_behavior_audit_fork_parent_name(const EdrBehaviorRecord *r) {
  if (!r || r->type != EDR_EVENT_PROCESS_CREATE || !r->pid || r->pid == r->ppid ||
      !edr_behavior_parent_pid_usable(r) || strcmp(r->syscall_sensor, "auditd") ||
      !r->syscall_success_known || !r->syscall_success ||
      (strcmp(r->syscall_name, "execve") && strcmp(r->syscall_name, "execveat")) ||
      r->process_start_key || r->process_creation_filetime_100ns ||
      r->parent_process_start_key || r->parent_process_creation_filetime_100ns) return NULL;
  if (!r->linux_audit_fork_creator[0] ||
      !memchr(r->linux_audit_fork_creator, '\0', sizeof(r->linux_audit_fork_creator)) ||
      !strcmp(r->linux_audit_fork_creator, ".") || !strcmp(r->linux_audit_fork_creator, "..") ||
      strpbrk(r->linux_audit_fork_creator, "/\\\r\n")) return NULL;
  return r->linux_audit_fork_creator;
}
#endif

/* Call only at a verified parent adoption boundary, never on decoded labels. */
static inline void edr_behavior_bind_parent_context(EdrBehaviorRecord *r) {
  r->parent_context_binding = (EdrParentContextBinding){
      r->pid, r->ppid, r->process_start_key, r->process_creation_filetime_100ns,
      r->parent_process_start_key, r->parent_process_creation_filetime_100ns};
}

static inline int edr_behavior_parent_context_bound(const EdrBehaviorRecord *r) {
  return edr_behavior_parent_pid_usable(r) && r->pid != r->ppid &&
      r->pid && r->process_start_key && r->process_creation_filetime_100ns &&
      r->parent_process_start_key && r->parent_process_creation_filetime_100ns &&
      r->parent_process_creation_filetime_100ns <= r->process_creation_filetime_100ns &&
      r->parent_context_binding.child_pid == r->pid &&
      r->parent_context_binding.parent_pid == r->ppid &&
      r->parent_context_binding.child_start_key == r->process_start_key &&
      r->parent_context_binding.child_creation_filetime_100ns == r->process_creation_filetime_100ns &&
      r->parent_context_binding.parent_start_key == r->parent_process_start_key &&
      r->parent_context_binding.parent_creation_filetime_100ns == r->parent_process_creation_filetime_100ns &&
      strcmp(r->parent_resolution_status, "CONFLICT") != 0 &&
      (strcmp(r->parent_resolution_source, "live_parent_generation") == 0 ||
       strcmp(r->parent_resolution_source, "process_tree_cache_verified") == 0);
}

void edr_behavior_record_init(EdrBehaviorRecord *r);

int edr_behavior_source_field_truncated(const EdrBehaviorRecord *r, const char *field);
/* A source-quality status that cannot be projected onto individual IR
 * predicates remains source-only even when complete command facts exist. */
int edr_behavior_p0_source_quality_hard_reject(const EdrBehaviorRecord *r);
void edr_behavior_mark_source_truncated(EdrBehaviorRecord *r, const char *field);
/* Only after replacing this field from a verified complete fact. Does not
 * clear other loss markers, list overflow, or NOT_EVALUABLE. */
void edr_behavior_resolve_source_truncated(EdrBehaviorRecord *r, const char *field);

void edr_behavior_record_enrich_system_context(EdrBehaviorRecord *r);

/** Security EventLog process-create observations carry useful identity but are
 * not authoritative process lifecycle evidence for process_tree_cache. */
int edr_process_create_is_lifecycle_authoritative(const EdrBehaviorRecord *r);

/** Event families whose PID denotes the process actor. This selects context
 * work only; callers must independently validate the process generation. */
int edr_behavior_has_process_actor(const EdrBehaviorRecord *r);

/* Operation evidence, not a malware verdict. Linux syscall entry/failed calls,
 * read-only access and memfd creation cannot become successful injection. */
/* Exact Linux syscall outcomes consumed by the server detector. */
int edr_linux_syscall_reportable(EdrEventType type, const char *name,
                                 int64_t result, uint32_t actor, uint32_t target);
int edr_behavior_linux_syscall_reportable(const EdrBehaviorRecord *r);
int edr_behavior_is_injection_evidence(const EdrBehaviorRecord *r);

/** Preserve the nanosecond representation used by process-generation edges.
 * Output is empty when the input or destination cannot represent it. */
/** Return 1 strictly when path resolves under a volume-anchored Windows OS
 * DLL root (X:\Windows\{System32,SysWOW64,WinSxS}\ or Device\HarddiskVolumeN\...),
 * rejecting relative/UNC paths and ".." traversal components. */
int edr_path_is_os_system_dll(const char *path);

void edr_behavior_format_time_ns(int64_t ns, char *out, size_t cap);

#endif
