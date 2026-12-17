#ifndef EDR_LOCAL_BASELINE_SIDECAR_H
#define EDR_LOCAL_BASELINE_SIDECAR_H

#include "edr/evidence_cache_policy.h"
#include "edr/local_baseline.h"

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Independent SQLite WAL Sidecar for local_baseline.db (16-32 MB budget).
 * Strictly isolated from local_evidence_cache.db: separate DB file, separate
 * connection handle, zero shared mutexes or quota contention.
 */
typedef struct EdrLocalBaselineSidecar EdrLocalBaselineSidecar;

EdrLocalBaselineSidecar *edr_baseline_sidecar_open(const char *db_path);
void edr_baseline_sidecar_close(EdrLocalBaselineSidecar *sc);
/* Read-only preflight. Zero only for absent state or a legacy-readable checkpoint. */
int edr_baseline_legacy_preflight(const char *evidence_cache_path);
int edr_baseline_legacy_preflight_with_options(const char *evidence_cache_path,
                                               const EdrOfflineStorageOptions *opts);

/* Saves or loads engine state atomically in baseline_checkpoint (id=1) with integrity check. */
int edr_baseline_sidecar_save_checkpoint(EdrLocalBaselineSidecar *sc,
                                         const char *cohort_tag,
                                         const EdrLocalBaselineEngine *eng,
                                         int64_t now_ns);
int edr_baseline_sidecar_load_checkpoint(EdrLocalBaselineSidecar *sc,
                                         EdrLocalBaselineEngine *eng,
                                         char *out_cohort_tag,
                                         size_t out_cohort_cap);

/* Staging maturity queue (24h delay) and 48h alert rollback purge. */
int edr_baseline_sidecar_enqueue_staging(EdrLocalBaselineSidecar *sc,
                                         int64_t event_ns,
                                         int64_t mature_at_ns,
                                         const char *process_family,
                                         const char *signer_thumbprint,
                                         const void *sample_blob,
                                         size_t sample_len);
int edr_baseline_sidecar_purge_staging_since(EdrLocalBaselineSidecar *sc,
                                             int64_t cutoff_ns,
                                             int *out_deleted);

/* Cohort prior upsert & version query. */
int edr_baseline_sidecar_upsert_cohort_prior(EdrLocalBaselineSidecar *sc,
                                             const char *cohort_tag,
                                             int64_t prior_version,
                                             const void *prior_blob,
                                             size_t prior_len,
                                             int64_t now_ns);
int edr_baseline_sidecar_get_cohort_prior_version(EdrLocalBaselineSidecar *sc,
                                                  const char *cohort_tag,
                                                  int64_t *out_version);

#define EDR_BASELINE_TOP_ANOMALIES_CAP 16u
#define EDR_BASELINE_ALERT_EVALUATIONS_CAP 1024

/* Bounded deduplicated anomaly entry retained for Top-K forensics & /pull-ml. */
typedef struct {
  int64_t event_ns;
  uint32_t event_type;
  uint32_t hit_count;
  char parent_proc[48];
  char child_proc[48];
  char detail[128];
  char actor_signer[64];
  float total_score;
  float hst_score;
  float markov_score;
  float cms_score;
  uint8_t signer_trusted;
} EdrLocalBaselineAnomaly;

/* Live runtime snapshot statistics for pull_local_baseline telemetry. */
typedef struct {
  uint64_t evaluated_count;
  uint64_t benign_evaluated_count;
  uint64_t alert_evaluated_count;
  uint64_t staging_admitted_count;
  uint64_t matured_count;
  uint64_t rollback_count;
  uint64_t weight_restores;
  uint64_t weight_gaps;
  /* Counts since runtime init. The streak and its origin survive checkpoints. */
  uint64_t reset_hard_ioa;
  uint64_t reset_untrusted;
  uint64_t reset_score;
  uint64_t reset_alert;
  uint32_t frozen_clean_streak;
  int64_t frozen_since_ns;
  uint64_t checkpoint_saves;
  uint64_t anomaly_count;
  int64_t last_event_ns;
  int64_t last_checkpoint_ns;
  int64_t peak_event_ns;
  float last_total_score;
  float last_hst_score;
  float last_markov_score;
  float last_cms_score;
  float peak_total_score;
  float peak_hst_score;
  float peak_markov_score;
  float peak_cms_score;
  char peak_process[64];
  uint8_t last_drift_triggered;
  uint8_t sidecar_open;
  uint8_t sidecar_encrypted;
  uint8_t warmup_ready;
  uint32_t top_anomaly_count;
  float last_adwin_delta;
  float adwin_threshold;
  float last_pht_stat;
  char last_drift_reason[32];
  EdrBaselineState state;
} EdrLocalBaselineRuntimeStats;

struct EdrConfig;

/* Thread-safe process-lifetime runtime facade (strictly independent lock & DB). */
int edr_local_baseline_runtime_init(const char *evidence_cache_path,
                                    const char *cohort_tag);
void edr_local_baseline_runtime_apply_config(const struct EdrConfig *cfg);
int edr_local_baseline_runtime_in_maintenance(int64_t now_unix_ms);
void edr_local_baseline_runtime_record_signed_change(int64_t now_unix_ms, const char *source_tag);
int edr_local_baseline_runtime_has_recent_signed_change(int64_t now_unix_ms);
int edr_local_baseline_runtime_drift_authorized(int64_t now_unix_ms);
int edr_local_baseline_runtime_match_trusted_publisher(const char *signer_or_path);
int edr_local_baseline_runtime_evaluate(const EdrBaselineObservation *obs,
                                        EdrBaselineVerdict *out);
int edr_local_baseline_runtime_evaluate_named(const EdrBaselineObservation *obs,
                                              const char *process_name,
                                              EdrBaselineVerdict *out);
int edr_local_baseline_runtime_evaluate_ctx(const EdrBaselineObservation *obs,
                                            uint32_t event_type,
                                            const char *parent_proc,
                                            const char *child_proc,
                                            EdrBaselineVerdict *out);
int edr_local_baseline_runtime_evaluate_detail(const EdrBaselineObservation *obs,
                                               uint32_t event_type,
                                               const char *parent_proc,
                                               const char *child_proc,
                                               const char *detail_text,
                                               const char *actor_signer,
                                               EdrBaselineVerdict *out);
/* Optional SHA-256 digest only for a successfully emitted, generation-bound P0. */
int edr_local_baseline_runtime_evaluate_detail_with_ref(
    const EdrBaselineObservation *obs, uint32_t event_type,
    const char *parent_proc, const char *child_proc, const char *detail_text,
    const char *actor_signer, const uint8_t alert_ref[32], EdrBaselineVerdict *out);
void edr_local_baseline_runtime_on_alert(int64_t now_ns);
size_t edr_local_baseline_runtime_tick(int64_t now_ns);
int edr_local_baseline_runtime_get_stats(EdrLocalBaselineRuntimeStats *out);
int edr_local_baseline_runtime_snapshot_json(char *out, size_t out_cap);
int edr_local_baseline_runtime_alert_snapshot_json(const char *alert_ref, char *out, size_t cap);
void edr_local_baseline_runtime_shutdown(void);

#ifdef __cplusplus
}
#endif

#endif /* EDR_LOCAL_BASELINE_SIDECAR_H */
