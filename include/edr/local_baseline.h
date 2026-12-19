/**
 * AegisFlow 端侧轻量化在线持续基线引擎（独立 Sidecar，零 ONNX 依赖）
 *
 * 定长内存预算 <= 1.97 MB：
 *   - Streaming Half-Space Trees (T=25, h=10, psi=256)
 *   - 有界 LRU 进程血缘马尔可夫转移矩阵 (8,192 边)
 *   - 6 通道 Count-Min Sketch + EWMA (含 DLL 侧加载与持久化/策略通道)
 *   - ADWIN + Page-Hinkley 双漂移检测器
 *   - 24h 延迟成熟度 Staging 队列 + 48h 告警回滚清空抗慢速投毒门控
 *
 * 严格隔离：绝不访问或争抢主证据库 local_evidence_cache.db 的互斥锁与写入配额。
 */
#ifndef EDR_LOCAL_BASELINE_H
#define EDR_LOCAL_BASELINE_H

#include <stddef.h>
#include <stdint.h>

#define EDR_BASELINE_HST_TREES      25u
#define EDR_BASELINE_HST_DEPTH      10u
#define EDR_BASELINE_HST_NODES      ((1u << (EDR_BASELINE_HST_DEPTH + 1u)) - 1u) /* 2047 */
#define EDR_BASELINE_HST_WINDOW     256u
#define EDR_BASELINE_FEAT_DIM       16u

#define EDR_BASELINE_CMS_CHANNELS   6u
#define EDR_BASELINE_CMS_DEPTH      4u
#define EDR_BASELINE_CMS_WIDTH      2048u

#define EDR_BASELINE_MARKOV_MAX_EDGES 8192u
#define EDR_BASELINE_STAGING_CAP      1024u

typedef enum {
  EDR_CMS_CH_PROCESS_PATH = 0,
  EDR_CMS_CH_PARENT_CHILD = 1,
  EDR_CMS_CH_EXT_DOMAIN   = 2,
  EDR_CMS_CH_SENSITIVE_WR = 3,
  EDR_CMS_CH_UNSIGNED_DLL = 4, /* 通道 5：非微软/未签名 ImageLoad DLL */
  EDR_CMS_CH_PERSIST_OBJ  = 5  /* 通道 6：Task / Service / RunKey / 防护策略 */
} EdrBaselineCmsChannel;

typedef enum {
  EDR_BASELINE_STATE_WARMING_UP = 0,
  EDR_BASELINE_STATE_ADAPTIVE_ACTIVE = 1,
  EDR_BASELINE_STATE_BENIGN_DRIFT_ADAPTING = 2,
  EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT = 3
} EdrBaselineState;

typedef struct {
  int64_t event_ns;
  uint64_t parent_family_hash;
  uint64_t child_family_hash;
  uint64_t cms_keys[EDR_BASELINE_CMS_CHANNELS];
  uint8_t cms_present[EDR_BASELINE_CMS_CHANNELS];
  float features[EDR_BASELINE_FEAT_DIM]; /* 归一化至 [0, 1]，含远程会话/命令行熵/敏感凭据读取 */
  float hard_ioa_score;                  /* 不可变核心 ATT&CK 硬先验得分 [0, 1] */
  float static_heur_score;               /* 轻量静态信誉/熵启发式 [0, 1] */
  uint8_t signer_trusted;                /* 1=可信代码签名链，0=未签名/不可信 */
  uint8_t maintenance_or_signed_update;  /* 1=24h 内合法软件更新或 IT 维护窗 */
  uint8_t parent_query_only; /* A subsequent action is not another process start. */
  uint8_t untrusted_reason;  /* Optional EdrBaselineUntrustedReason diagnostic cause. */
} EdrBaselineObservation;

typedef enum {
  EDR_BASELINE_UNTRUSTED_UNKNOWN = 0,
  EDR_BASELINE_UNTRUSTED_MISSING_PATH,
  EDR_BASELINE_UNTRUSTED_CERT_REVOKED,
  EDR_BASELINE_UNTRUSTED_EXPLICIT_UNSIGNED,
  EDR_BASELINE_UNTRUSTED_PENDING_OR_PATH
} EdrBaselineUntrustedReason;

#define EDR_BASELINE_SCORE_REASON_TOTAL 0x01u
#define EDR_BASELINE_SCORE_REASON_HST   0x02u
#define EDR_BASELINE_SCORE_REASON_HEUR  0x04u

/* First failed recovery condition, distinct from entering the frozen state. */
typedef enum {
  EDR_BASELINE_RESET_NONE = 0,
  EDR_BASELINE_RESET_HARD_IOA,
  EDR_BASELINE_RESET_UNTRUSTED,
  EDR_BASELINE_RESET_SCORE
} EdrBaselineReset;

typedef struct {
  float total_score;
  float hst_score;
  float markov_score;
  float markov_nll;
  float cms_score;
  EdrBaselineState state;
  uint8_t drift_triggered;
  uint8_t hard_prior_shortcircuit;
  uint8_t admitted_to_staging;
  uint8_t staging_full; /* Eligible but refused to preserve pending samples. */
  EdrBaselineReset recovery_reset;
  uint8_t reset_score_reason; /* Bitmask of EDR_BASELINE_SCORE_REASON_*. */
  uint8_t request_collection; /* Warm, corroborated shadow score. Never a verdict. */
} EdrBaselineVerdict;

typedef struct EdrLocalBaselineEngine EdrLocalBaselineEngine;

EdrLocalBaselineEngine *edr_local_baseline_create(uint64_t seed);
void edr_local_baseline_destroy(EdrLocalBaselineEngine *eng);

size_t edr_local_baseline_memory_bytes(void);
/* Only the learned prefix is restored; never revive staging or clear a freeze. */
size_t edr_local_baseline_weight_bytes(void);
void edr_local_baseline_freeze_learning(EdrLocalBaselineEngine *eng, int64_t now_ns);
int edr_local_baseline_restore_weights(EdrLocalBaselineEngine *eng, const void *data,
                                       size_t bytes, uint32_t samples);
size_t edr_local_baseline_v1_memory_bytes(void);
size_t edr_local_baseline_v2_memory_bytes(void);
/* Both checkpoint readers rebuild derived occupancy after integrity validation. */
void edr_local_baseline_recount_staging(EdrLocalBaselineEngine *eng);
uint64_t edr_local_baseline_hash_normalized(const char *s);
const char *edr_local_baseline_state_name(EdrBaselineState state);
float edr_local_baseline_last_adwin_delta(const EdrLocalBaselineEngine *eng);
float edr_local_baseline_adwin_threshold(const EdrLocalBaselineEngine *eng);
float edr_local_baseline_last_pht_stat(const EdrLocalBaselineEngine *eng);
const char *edr_local_baseline_last_drift_reason(const EdrLocalBaselineEngine *eng);

/* 评估一条行为观测并按抗投毒门控决定是否进入 Staging 队列 */
void edr_local_baseline_evaluate(EdrLocalBaselineEngine *eng,
                                 const EdrBaselineObservation *obs,
                                 EdrBaselineVerdict *out);
void edr_local_baseline_evaluate_with_delay(EdrLocalBaselineEngine *eng,
                                            const EdrBaselineObservation *obs,
                                            int64_t maturity_delay_ns,
                                            EdrBaselineVerdict *out);

/* 推进成熟度队列：将已满 Staging 成熟期的样本正式合入在线基线 */
size_t edr_local_baseline_mature_staging(EdrLocalBaselineEngine *eng, int64_t now_ns);

/* 清除回滚窗口内尚未成熟的样本。已即时学习的预热样本不在暂存队列内。 */
size_t edr_local_baseline_rollback_on_alert(EdrLocalBaselineEngine *eng, int64_t now_ns);
size_t edr_local_baseline_rollback_on_alert_window(EdrLocalBaselineEngine *eng,
                                                   int64_t now_ns,
                                                   int64_t rollback_window_ns);

EdrBaselineState edr_local_baseline_get_state(const EdrLocalBaselineEngine *eng);
uint32_t edr_local_baseline_frozen_streak(const EdrLocalBaselineEngine *eng, int64_t *since_ns);
uint32_t edr_local_baseline_matured_samples(const EdrLocalBaselineEngine *eng);

/* 独立 Sidecar 原子检查点持久化（临时文件 + rename，带 magic/version/FNV-64 完整性校验） */
int edr_local_baseline_save_file(const EdrLocalBaselineEngine *eng, const char *path);
int edr_local_baseline_load_file(EdrLocalBaselineEngine *eng, const char *path);

#endif
