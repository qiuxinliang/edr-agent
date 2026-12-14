/**
 * 进程树缓存 — 线程安全 LRU 哈希表（PID→父链），供 P0 富化和告警发送快照。
 * 4096 条目。长命令行/路径由实现使用有界按需存储，避免将最大字段
 * 容量乘以整个哈希表常驻。跨线程调用必须使用复制型 API，禁止持有
 * 内部条目指针。
 */
#ifndef EDR_PROCESS_TREE_CACHE_H
#define EDR_PROCESS_TREE_CACHE_H

#include <stddef.h>
#include <stdint.h>
#include "parent_pid.h"

#define EDR_PTC_STR_SHORT 64u
#define EDR_PTC_STR_LONG  8192u
#define EDR_PTC_STR_PATH  4096u
#define EDR_PTC_EXIT_GRACE_NS (30ULL * 1000000000ULL)
#define EDR_PTC_PENDING_EXIT_CAPACITY 128u
#define EDR_PTC_PENDING_EXIT_TTL_NS (30ULL * 1000000000ULL)

typedef enum {
  EDR_PTC_EXIT_APPLIED = 0,
  EDR_PTC_EXIT_PENDING = 1,
  EDR_PTC_EXIT_INVALID = -1,
  EDR_PTC_EXIT_CONFLICT = -2,
  EDR_PTC_EXIT_CAPACITY = -3
} EdrProcessExitResult;

enum {
  EDR_PTC_SOURCE_TRUNC_CMDLINE = 1u << 0,
  EDR_PTC_SOURCE_TRUNC_EXE_PATH = 1u << 1
};

enum {
  EDR_PTC_RECORD_TRUNC_PARENT_CMDLINE = 1u << 0,
  EDR_PTC_RECORD_TRUNC_GRANDPARENT_PATH = 1u << 1
};

typedef struct {
  uint32_t pid;
  uint32_t ppid;
  uint8_t parent_pid_state;
  /* A parent may be selected only when these are captured from the same
   * lifecycle generation.  For exact generations `start_time_ns` is the
   * canonical Unix birth derived from creation_filetime_100ns; observation
   * time is tracked separately in last_seen_ns. */
  uint64_t process_start_key;
  uint64_t creation_filetime_100ns;
  uint64_t start_time_ns;
  uint64_t last_seen_ns;
  uint64_t exit_time_ns;
  /* Parent-text ownership needs a lifetime witness, not an interval inferred
   * from the next observed reuse of this PID. These values are local only. */
  uint64_t verified_alive_until_ns;
  uint8_t exit_time_observed;
  uint8_t generation_conflict;
  char process_name[EDR_PTC_STR_SHORT];
  char cmdline[EDR_PTC_STR_LONG];
  char exe_path[EDR_PTC_STR_PATH];
  char parent_name[EDR_PTC_STR_SHORT];
  /* Named-field provenance for clipping inside this cache.  Callers which
   * adopt a marked field must add source.cmdline/source.exe_path to the
   * BehaviorRecord source_truncated_fields and mark it TRUNCATED. */
  uint8_t source_truncation_mask;
} ProcessTreeEntry;

void edr_pt_cache_init(void);
void edr_pt_cache_shutdown(void);

/**
 * 插入/更新进程条目（进程创建时调用）。
 * 返回 0 成功，-1 满（淘汰最老条目继续插入）。
 */
int edr_pt_cache_put(uint32_t pid, uint32_t ppid,
                     const char *process_name, const char *cmdline,
                     const char *exe_path, const char *parent_name,
                     uint64_t start_time_ns);

/* Insert or update one exact process generation.  `observation_time_ns` says
 * when this metadata was observed and only advances last_seen_ns.  The
 * generation interval birth is canonicalized internally from
 * creation_filetime_100ns and is immutable on later observations, as is a
 * known exit.  Both generation values must be non-zero. */
int edr_pt_cache_put_generation(uint32_t pid, uint32_t ppid,
                                const char *process_name, const char *cmdline,
                                const char *exe_path, const char *parent_name,
                                uint64_t observation_time_ns,
                                uint64_t process_start_key,
                                uint64_t creation_filetime_100ns);

/* Exact-generation insertion with source provenance.  The mask describes
 * truncation which happened before this cache received the strings; it is
 * retained even when the supplied value fits the cache's 8192-byte field.
 * The legacy API above is equivalent to passing a zero mask. */
int edr_pt_cache_put_generation_with_provenance(
    uint32_t pid, uint32_t ppid,
    const char *process_name, const char *cmdline,
    const char *exe_path, const char *parent_name,
    uint64_t observation_time_ns,
    uint64_t process_start_key,
    uint64_t creation_filetime_100ns,
    uint8_t source_truncation_mask);

/* Source-aware insertion for the lifecycle owner. Existing wrappers retain
 * legacy semantics: zero means unknown, nonzero means known. */
int edr_pt_cache_put_generation_with_parent_state(
    uint32_t pid, uint32_t ppid,
    const char *process_name, const char *cmdline,
    const char *exe_path, const char *parent_name,
    uint64_t observation_time_ns, uint64_t process_start_key,
    uint64_t creation_filetime_100ns, uint8_t source_truncation_mask,
    uint8_t parent_pid_state);

/** 根据 PID 查找内部条目；仅可在缓存实现内部持锁调用。 */
const ProcessTreeEntry *edr_pt_cache_get(uint32_t pid);

/** 线程安全复制快照；命中返回 0，未命中/未初始化返回 -1。 */
int edr_pt_cache_snapshot(uint32_t pid, ProcessTreeEntry *out);

/**
 * 按源事件时间复制快照。命中返回 0；未命中返回 -1；事件不属于当前 PID
 * generation 或已超出退出宽限时返回 -2。
 */
int edr_pt_cache_snapshot_at(uint32_t pid, uint64_t event_time_ns, ProcessTreeEntry *out);

/* Select a unique exact generation with independent liveness or an exact
 * exit covering at_ns. Inferred PID intervals are insufficient. */
int edr_pt_cache_snapshot_verified_at(uint32_t pid, uint64_t at_ns, ProcessTreeEntry *out);

/* Same proof as the full snapshot. The 4104 callback needs only this pair,
 * never the process command line or executable path. Both are zero on miss. */
int edr_pt_cache_generation_verified_at(uint32_t pid, uint64_t at_ns,
                                         uint64_t *start_key, uint64_t *creation_filetime_100ns);

/* Single-fragment Windows 4104 fallback after a verified lookup misses.
 * This is only a candidate for independent proof of BOTH keys and liveness
 * on one native handle. Never attribute an event from this pair alone.
 * Read-only, without snapshot metrics. Failure clears both outputs. */
int edr_pt_cache_generation_candidate_at(uint32_t pid, uint64_t at_ns,
                                         uint64_t *start_key, uint64_t *creation_filetime_100ns);

/* Parent selector uses the same proof at the child's birth. */
int edr_pt_cache_snapshot_parent_at(uint32_t pid, uint64_t child_birth_ns,
                                    ProcessTreeEntry *out);

/* Called only after the same native handle proves this exact tuple alive.
 * Ordinary cache metadata observations must not call this function. */
int edr_pt_cache_mark_alive_generation(uint32_t pid, uint64_t process_start_key,
                                       uint64_t creation_filetime_100ns,
                                       uint64_t verified_alive_until_ns);

/* Select an already retained actor by its captured StartKey AND event-time
 * lifetime. Unlike PID/time-only inference, exact-key evidence does not expire
 * with wall-clock delay after exit. Does not extend retention or resurrect an
 * evicted entry. Both key and event time must be nonzero; no PID-only fallback. */
int edr_pt_cache_snapshot_generation_at(uint32_t pid, uint64_t process_start_key,
                                        uint64_t event_time_ns, ProcessTreeEntry *out);

/** 标记进程退出，保留短暂迟到告警宽限。返回 0 成功，-1 未找到。 */
int edr_pt_cache_mark_exit(uint32_t pid, uint64_t exit_time_ns);

/* Mark only the matching ProcessStartKey generation exited.  PID-only exit
 * notifications are intentionally not an authority to close a newer reuse. */
int edr_pt_cache_mark_exit_generation(uint32_t pid, uint64_t process_start_key,
                                      uint64_t exit_time_ns);

/* The caller must prove that PID, exact creation FILETIME and exit UTC time
 * belong to the provider's target, not its logger. A zero target StartKey is
 * permitted only as a PID+birth declaration: it becomes a lifetime witness
 * after matching one conflict-free native StartKey+birth from ProcessStart.
 * Early exits occupy at most 128 fixed slots for 30 monotonic seconds. Exact
 * repeats do not renew retention; full storage rejects new declarations.
 * No event is created, replayed or emitted. Zero/fabricated times are invalid. */
EdrProcessExitResult edr_pt_cache_observe_exit_generation(
    uint32_t pid, uint64_t target_process_start_key,
    uint64_t creation_filetime_100ns, uint64_t exit_time_ns);

/* Recheck negative evidence for a previously proved binding in one locked
 * scan. Zero includes cache absence and does NOT establish a new proof.
 * One means invalid input or a known generation/lifetime/PPID conflict. */
int edr_pt_cache_parent_binding_conflicts(
    uint32_t child_pid, uint64_t child_process_start_key,
    uint64_t child_creation_filetime_100ns, uint32_t parent_pid,
    uint64_t parent_process_start_key, uint64_t parent_creation_filetime_100ns);

#ifdef EDR_PTC_TESTING
/* Deterministic expiry tests only; absent from production builds. */
void edr_pt_cache_test_set_monotonic_ns(uint64_t now_ns);
#endif

/** 移除条目。返回 0 成功，-1 未找到。 */
int edr_pt_cache_remove(uint32_t pid);

/** 获取自 PID 向上的进程链深度。返回跳数（含自身）。 */
uint32_t edr_pt_cache_chain_depth(uint32_t pid);

/** 填充 BehaviorRecord 的祖父/父进程字段（P0 富化）。 */
void edr_pt_cache_fill_record(uint32_t pid,
                              char *grandparent_name, size_t gn_cap,
                              char *grandparent_path, size_t gp_cap,
                              uint32_t *out_grandparent_pid,
                              char *parent_cmdline,    size_t pc_cap,
                              uint32_t *out_chain_depth);

/* Event-time variant used by P0 enrichment.  It traverses the same historical
 * generation interval for every parent hop, so a delayed child cannot borrow
 * a later PID reuse's parent chain. */
void edr_pt_cache_fill_record_at(uint32_t pid, uint64_t event_time_ns,
                                 char *grandparent_name, size_t gn_cap,
                                 char *grandparent_path, size_t gp_cap,
                                 uint32_t *out_grandparent_pid,
                                 char *parent_cmdline, size_t pc_cap,
                                 uint32_t *out_chain_depth);

/* Same event-time projection with explicit intermediate clipping provenance.
 * The returned EDR_PTC_RECORD_TRUNC_* mask names only fields actually adopted
 * by this projection; callers map them to source.parent_cmdline and
 * source.grandparent_path. */
void edr_pt_cache_fill_record_at_with_provenance(
    uint32_t pid, uint64_t event_time_ns,
    char *grandparent_name, size_t gn_cap,
    char *grandparent_path, size_t gp_cap,
    uint32_t *out_grandparent_pid,
    char *parent_cmdline, size_t pc_cap,
    uint32_t *out_chain_depth,
    uint8_t *out_source_truncation_mask);

typedef struct {
  uint64_t puts;
  uint64_t updates;
  uint64_t put_time_rejects;
  uint64_t snapshot_hits;
  uint64_t snapshot_misses;
  uint64_t snapshot_time_rejects;
  uint64_t exits_marked;
  uint64_t exit_observations_invalid;
  uint64_t exit_observations_duplicate;
  uint64_t exit_observations_conflict;
  uint64_t pending_exits_stored;
  uint64_t pending_exits_applied;
  uint64_t pending_exits_expired;
  uint64_t pending_exits_capacity_rejected;
  uint32_t pending_exits;
  uint64_t evictions;
  uint32_t entries;
} EdrProcessTreeCacheMetrics;

void edr_pt_cache_get_metrics(EdrProcessTreeCacheMetrics *out);

#define EDR_KEY_PROC_MAX 12

typedef struct {
  uint32_t pid;
  uint32_t ppid;
  char name[EDR_PTC_STR_SHORT];
  int valid;
} EdrKeyProcSlot;

/**
 * 进程树缓存预热：Agent 启动时通过 CreateToolhelp32Snapshot 全量枚举当前运行进程，
 * 预填充 g_pt_table，减少冷启动阶段 PPID=0 事件。
 * 返回预热条目数；失败返回 -1。
 * 仅 Windows 有效；非 Windows 返回 0。
 */
int edr_pt_cache_warmup(void);

/**
 * 返回关键系统进程的 PID 信息填充到 `out`（长度 EDR_KEY_PROC_MAX）。
 * 包括：System, smss.exe, csrss.exe, wininit.exe, services.exe, lsass.exe,
 *       winlogon.exe, svchost.exe, explorer.exe 等。
 * 每次调用 edr_pt_cache_warmup 后自动刷新。
 */
void edr_pt_cache_get_key_procs(EdrKeyProcSlot *out, int max);

/**
 * 根据名称查找关键系统进程 PID；返回 0 成功（pid 有效），-1 未找到。
 */
int edr_pt_cache_find_key_proc(const char *name, uint32_t *out_pid);

/**
 * PPID 推断回退：通过进程树缓存中的时间信息推断 PPID（预案未实现）。
 * 返回 0 成功，-1 未实现或推断失败。
 */
int edr_pt_cache_infer_parent(uint32_t pid, uint64_t event_time_ns,
                              uint32_t *out_ppid, char *out_parent_name,
                              size_t name_cap);

#endif
