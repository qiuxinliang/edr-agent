#include "edr/local_baseline.h"

#include <ctype.h>
#include <math.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MATURITY_DELAY_NS  (24LL * 3600LL * 1000000000LL)
#define ROLLBACK_WINDOW_NS (48LL * 3600LL * 1000000000LL)
#define FROZEN_RECOVERY_COOLDOWN_NS (30LL * 60LL * 1000000000LL)
#define FROZEN_RECOVERY_MIN_CLEAN_STREAK 64u
#define MAX_FAMILY_CONTRIB_PER_WINDOW 12u /* <= 5% of 256 */

typedef struct {
  uint8_t split_dim;
  uint8_t pad[3];
  float split_val;
  uint32_t ref_mass;
  uint32_t latest_mass;
} HstNode; /* 16 bytes */

typedef struct {
  float decayed_count;
  uint32_t last_ts_sec;
} CmsCell; /* 8 bytes */

typedef struct {
  uint64_t parent_hash;
  uint64_t child_hash;
  uint32_t count;
  uint32_t last_seen_sec;
  float cohort_prior;
} MarkovEdge;

typedef struct {
  int64_t event_ns;
  int64_t mature_at_ns;
  uint64_t parent_hash;
  uint64_t child_hash;
  uint64_t cms_keys[EDR_BASELINE_CMS_CHANNELS];
  uint8_t cms_present[EDR_BASELINE_CMS_CHANNELS];
  float features[EDR_BASELINE_FEAT_DIM];
  uint8_t active;
} StagingEntry;

#define EDR_BASELINE_ADWIN_CAP 64u

struct EdrLocalBaselineEngine {
  HstNode hst[EDR_BASELINE_HST_TREES][EDR_BASELINE_HST_NODES];
  uint32_t hst_latest_count;

  CmsCell cms[EDR_BASELINE_CMS_CHANNELS][EDR_BASELINE_CMS_DEPTH][EDR_BASELINE_CMS_WIDTH];

  MarkovEdge markov[EDR_BASELINE_MARKOV_MAX_EDGES];
  uint32_t markov_used;

  /* ADWIN / Page-Hinkley lightweight state */
  double pht_mean;
  double pht_cum;
  double pht_min;
  uint64_t pht_n;

  EdrBaselineState state;
  StagingEntry staging[EDR_BASELINE_STAGING_CAP];
  uint32_t staging_head;

  /* Per-window contribution cap (anti-flooding poisoning) */
  uint64_t last_family_hash;
  uint32_t last_family_window_cnt;
  uint32_t matured_samples;

  /* Bounded attack-safe recovery tracking for FROZEN_SUSPICIOUS_DRIFT */
  int64_t frozen_since_ns;
  uint32_t frozen_clean_streak;
  uint32_t staging_count; /* Previously reserved in v2/v3. Derived from active slots. */

  /* True two-subwindow ADWIN sliding telemetry (v3 checkpoint extension) */
  float adwin_window[EDR_BASELINE_ADWIN_CAP];
  uint32_t adwin_count;
  uint32_t adwin_head;
  float last_adwin_delta;
  float adwin_threshold;
  float last_pht_stat;
  char last_drift_reason[32];
};

#define EDR_BASELINE_ENGINE_V1_BYTES \
  offsetof(struct EdrLocalBaselineEngine, frozen_since_ns)
#define EDR_BASELINE_ENGINE_V2_BYTES \
  offsetof(struct EdrLocalBaselineEngine, adwin_window)

static uint64_t splitmix64(uint64_t *state) {
  uint64_t z = (*state += UINT64_C(0x9e3779b97f4a7c15));
  z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
  z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
  return z ^ (z >> 31);
}

static uint32_t cms_hash(uint64_t key, uint32_t row) {
  uint64_t x = key ^ (UINT64_C(0x517cc1b727220a95) * (uint64_t)(row + 1u));
  x ^= x >> 33;
  x *= UINT64_C(0xff51afd7ed558ccd);
  x ^= x >> 33;
  return (uint32_t)(x & (EDR_BASELINE_CMS_WIDTH - 1u));
}

size_t edr_local_baseline_memory_bytes(void) {
  return sizeof(struct EdrLocalBaselineEngine);
}

void edr_local_baseline_freeze_learning(EdrLocalBaselineEngine *eng, int64_t now_ns) {
  if (!eng) return;
  eng->state = EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT;
  eng->frozen_clean_streak = 0;
  eng->frozen_since_ns = now_ns;
}

size_t edr_local_baseline_weight_bytes(void) {
  return offsetof(EdrLocalBaselineEngine, pht_mean);
}

int edr_local_baseline_restore_weights(EdrLocalBaselineEngine *eng, const void *data,
                                       size_t bytes, uint32_t samples) {
  if (!eng || !data || bytes != edr_local_baseline_weight_bytes() ||
      samples > eng->matured_samples) return -1;
  const uint8_t *raw = (const uint8_t *)data;
  uint32_t edges, latest;
  memcpy(&edges, raw + offsetof(EdrLocalBaselineEngine, markov_used), sizeof(edges));
  memcpy(&latest, raw + offsetof(EdrLocalBaselineEngine, hst_latest_count), sizeof(latest));
  if (edges > EDR_BASELINE_MARKOV_MAX_EDGES || latest >= EDR_BASELINE_HST_WINDOW) return -1;
  for (size_t i = 0; i < sizeof(eng->hst); i += sizeof(HstNode)) {
    if (raw[i + offsetof(HstNode, split_dim)] >= EDR_BASELINE_FEAT_DIM) return -1;
  }
  memcpy(eng, data, bytes);
  eng->matured_samples = samples;
  return 0;
}

size_t edr_local_baseline_v1_memory_bytes(void) {
  return EDR_BASELINE_ENGINE_V1_BYTES;
}

size_t edr_local_baseline_v2_memory_bytes(void) {
  return EDR_BASELINE_ENGINE_V2_BYTES;
}

void edr_local_baseline_recount_staging(EdrLocalBaselineEngine *eng) {
  if (!eng) return;
  /* An older writer may have changed the queue while preserving the padding. */
  eng->staging_count = 0u;
  for (uint32_t i = 0; i < EDR_BASELINE_STAGING_CAP; ++i) {
    if (eng->staging[i].active) eng->staging_count++;
  }
}

static int baseline_is_hex_char(unsigned char c) {
  return (c >= '0' && c <= '9') ||
         (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F');
}

static int baseline_match_guid_at(const char *s, size_t i) {
  static const size_t kGroups[5] = {8u, 4u, 4u, 4u, 12u};
  size_t pos = i;
  for (size_t g = 0u; g < 5u; ++g) {
    if (g > 0u) {
      if (s[pos] != '-') return 0;
      pos++;
    }
    for (size_t k = 0u; k < kGroups[g]; ++k) {
      if (!s[pos] || !baseline_is_hex_char((unsigned char)s[pos])) return 0;
      pos++;
    }
  }
  return !s[pos] || !baseline_is_hex_char((unsigned char)s[pos]);
}

static void baseline_fnv1a_feed_bytes(uint64_t *h, const char *lit) {
  for (const unsigned char *p = (const unsigned char *)lit; *p; ++p) {
    *h ^= (uint64_t)(*p);
    *h *= 1099511628211ULL;
  }
}

uint64_t edr_local_baseline_hash_normalized(const char *s) {
  if (!s || !s[0]) {
    return 0ULL;
  }
  uint64_t h = 14695981039346656037ULL;
  size_t i = 0u;
  while (s[i]) {
    int left_bound = (i == 0u) || !baseline_is_hex_char((unsigned char)s[i - 1u]);
    if (left_bound && baseline_is_hex_char((unsigned char)s[i])) {
      if (baseline_match_guid_at(s, i)) {
        baseline_fnv1a_feed_bytes(&h, "<guid>");
        i += 36u;
        continue;
      }
      size_t j = i;
      while (s[j] && baseline_is_hex_char((unsigned char)s[j])) {
        j++;
      }
      if (j - i >= 16u) {
        baseline_fnv1a_feed_bytes(&h, "<hex>");
        i = j;
        continue;
      }
    }
    unsigned char c = (unsigned char)s[i];
    if (c >= 'A' && c <= 'Z') {
      c = (unsigned char)(c + ('a' - 'A'));
    }
    h ^= (uint64_t)c;
    h *= 1099511628211ULL;
    i++;
  }
  return h;
}

const char *edr_local_baseline_state_name(EdrBaselineState state) {
  switch (state) {
    case EDR_BASELINE_STATE_WARMING_UP:
      return "WARMING_UP";
    case EDR_BASELINE_STATE_ADAPTIVE_ACTIVE:
      return "ADAPTIVE_ACTIVE";
    case EDR_BASELINE_STATE_BENIGN_DRIFT_ADAPTING:
      return "BENIGN_DRIFT_ADAPTING";
    case EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT:
      return "FROZEN_SUSPICIOUS_DRIFT";
    default:
      return "WARMING_UP";
  }
}

EdrLocalBaselineEngine *edr_local_baseline_create(uint64_t seed) {
  EdrLocalBaselineEngine *eng = (EdrLocalBaselineEngine *)calloc(1, sizeof(*eng));
  if (!eng) return NULL;
  uint64_t st = seed ? seed : UINT64_C(0x20261209);
  for (uint32_t t = 0; t < EDR_BASELINE_HST_TREES; t++) {
    for (uint32_t n = 0; n < EDR_BASELINE_HST_NODES; n++) {
      uint64_t r = splitmix64(&st);
      eng->hst[t][n].split_dim = (uint8_t)(r % EDR_BASELINE_FEAT_DIM);
      eng->hst[t][n].split_val = 0.1f + 0.8f * ((float)((r >> 8) & 0xFFFFu) / 65535.0f);
      eng->hst[t][n].ref_mass = 1u;
      eng->hst[t][n].latest_mass = 0u;
    }
  }
  eng->state = EDR_BASELINE_STATE_ADAPTIVE_ACTIVE;
  return eng;
}

void edr_local_baseline_destroy(EdrLocalBaselineEngine *eng) {
  free(eng);
}

static float hst_score_and_optionally_update(EdrLocalBaselineEngine *eng,
                                             const float feat[EDR_BASELINE_FEAT_DIM],
                                             int update) {
  double mass_sum = 0.0;
  for (uint32_t t = 0; t < EDR_BASELINE_HST_TREES; t++) {
    uint32_t idx = 0;
    uint32_t depth = 0;
    while (depth < EDR_BASELINE_HST_DEPTH) {
      HstNode *node = &eng->hst[t][idx];
      if (update) node->latest_mass++;
      uint32_t left = idx * 2u + 1u;
      uint32_t right = idx * 2u + 2u;
      if (right >= EDR_BASELINE_HST_NODES) break;
      float v = feat[node->split_dim];
      idx = (v < node->split_val) ? left : right;
      depth++;
    }
    if (update) eng->hst[t][idx].latest_mass++;
    mass_sum += (double)eng->hst[t][idx].ref_mass * (double)(1u << depth);
  }
  if (update) {
    eng->hst_latest_count++;
    if (eng->hst_latest_count >= EDR_BASELINE_HST_WINDOW) {
      for (uint32_t t = 0; t < EDR_BASELINE_HST_TREES; t++) {
        for (uint32_t n = 0; n < EDR_BASELINE_HST_NODES; n++) {
          eng->hst[t][n].ref_mass = eng->hst[t][n].latest_mass;
          eng->hst[t][n].latest_mass = 0u;
        }
      }
      eng->hst_latest_count = 0u;
      eng->last_family_window_cnt = 0u;
    }
  }
  double max_mass = (double)EDR_BASELINE_HST_TREES * (double)EDR_BASELINE_HST_WINDOW *
                    (double)(1u << EDR_BASELINE_HST_DEPTH);
  double s = 1.0 - (log(1.0 + mass_sum) / log(1.0 + max_mass));
  if (s < 0.0) s = 0.0;
  if (s > 1.0) s = 1.0;
  return (float)s;
}

static float cms_query_rarity(const EdrLocalBaselineEngine *eng,
                              const uint64_t keys[EDR_BASELINE_CMS_CHANNELS],
                              const uint8_t present[EDR_BASELINE_CMS_CHANNELS],
                              uint32_t now_sec) {
  float max_rarity = 0.0f;
  const float lambda = 0.00001f;
  for (uint32_t ch = 0; ch < EDR_BASELINE_CMS_CHANNELS; ch++) {
    if (!present[ch]) continue;
    float min_est = 1e9f;
    for (uint32_t d = 0; d < EDR_BASELINE_CMS_DEPTH; d++) {
      uint32_t col = cms_hash(keys[ch], d);
      const CmsCell *cell = &eng->cms[ch][d][col];
      float dt = (now_sec > cell->last_ts_sec) ? (float)(now_sec - cell->last_ts_sec) : 0.0f;
      float est = cell->decayed_count * expf(-lambda * dt);
      if (est < min_est) min_est = est;
    }
    float rarity = expf(-0.35f * min_est);
    if (rarity > max_rarity) max_rarity = rarity;
  }
  return max_rarity;
}

static void cms_update(EdrLocalBaselineEngine *eng,
                       const uint64_t keys[EDR_BASELINE_CMS_CHANNELS],
                       const uint8_t present[EDR_BASELINE_CMS_CHANNELS],
                       uint32_t now_sec) {
  const float lambda = 0.00001f;
  for (uint32_t ch = 0; ch < EDR_BASELINE_CMS_CHANNELS; ch++) {
    if (!present[ch]) continue;
    for (uint32_t d = 0; d < EDR_BASELINE_CMS_DEPTH; d++) {
      uint32_t col = cms_hash(keys[ch], d);
      CmsCell *cell = &eng->cms[ch][d][col];
      float dt = (now_sec > cell->last_ts_sec) ? (float)(now_sec - cell->last_ts_sec) : 0.0f;
      cell->decayed_count = cell->decayed_count * expf(-lambda * dt) + 1.0f;
      cell->last_ts_sec = now_sec;
    }
  }
}

static float markov_query(const EdrLocalBaselineEngine *eng, uint64_t parent, uint64_t child,
                          float *nll_out) {
  uint32_t total_parent = 0;
  uint32_t edge_cnt = 0;
  float prior = 0.01f;
  for (uint32_t i = 0; i < eng->markov_used; i++) {
    if (eng->markov[i].parent_hash == parent) {
      total_parent += eng->markov[i].count;
      if (eng->markov[i].child_hash == child) {
        edge_cnt = eng->markov[i].count;
        if (eng->markov[i].cohort_prior > 0.0f) prior = eng->markov[i].cohort_prior;
      }
    }
  }
  const float kappa = 5.0f;
  float p = ((float)edge_cnt + kappa * prior) / ((float)total_parent + kappa);
  if (p < 1e-6f) p = 1e-6f;
  float nll = -logf(p);
  if (nll_out) *nll_out = nll;
  float s = nll / 10.0f;
  return (s > 1.0f) ? 1.0f : s;
}

static void markov_update(EdrLocalBaselineEngine *eng, uint64_t parent, uint64_t child,
                          uint32_t now_sec) {
  uint32_t oldest_idx = 0;
  uint32_t oldest_ts = UINT32_MAX;
  for (uint32_t i = 0; i < eng->markov_used; i++) {
    if (eng->markov[i].parent_hash == parent && eng->markov[i].child_hash == child) {
      eng->markov[i].count++;
      eng->markov[i].last_seen_sec = now_sec;
      return;
    }
    if (eng->markov[i].last_seen_sec < oldest_ts) {
      oldest_ts = eng->markov[i].last_seen_sec;
      oldest_idx = i;
    }
  }
  uint32_t slot = eng->markov_used;
  if (slot >= EDR_BASELINE_MARKOV_MAX_EDGES) {
    slot = oldest_idx;
  } else {
    eng->markov_used++;
  }
  eng->markov[slot].parent_hash = parent;
  eng->markov[slot].child_hash = child;
  eng->markov[slot].count = 1u;
  eng->markov[slot].last_seen_sec = now_sec;
  eng->markov[slot].cohort_prior = 0.01f;
}

static int adwin_and_pht_check_drift(EdrLocalBaselineEngine *eng, double z) {
  eng->pht_n++;
  eng->pht_mean += (z - eng->pht_mean) / (double)eng->pht_n;
  eng->pht_cum += (z - eng->pht_mean - 0.05);
  if (eng->pht_cum < eng->pht_min) eng->pht_min = eng->pht_cum;
  double pht_stat = eng->pht_cum - eng->pht_min;
  eng->last_pht_stat = (float)pht_stat;

  /* Update bounded ADWIN ring buffer and evaluate all valid two-subwindow splits. */
  eng->adwin_window[eng->adwin_head % EDR_BASELINE_ADWIN_CAP] = (float)z;
  eng->adwin_head++;
  if (eng->adwin_count < EDR_BASELINE_ADWIN_CAP) {
    eng->adwin_count++;
  }

  float max_diff = 0.0f;
  float best_cut = 0.35f;
  int adwin_hit = 0;
  uint32_t n = eng->adwin_count;
  if (n >= 16u) {
    const double ln_4_over_delta = 7.600902459542082; /* ln(4 / 0.002) */
    uint32_t oldest = (eng->adwin_head >= n) ? (eng->adwin_head - n) : 0u;
    for (uint32_t n0 = 8u; n0 <= n - 8u; n0++) {
      uint32_t n1 = n - n0;
      double s0 = 0.0, s1 = 0.0;
      for (uint32_t i = 0u; i < n0; i++) {
        s0 += (double)eng->adwin_window[(oldest + i) % EDR_BASELINE_ADWIN_CAP];
      }
      for (uint32_t i = n0; i < n; i++) {
        s1 += (double)eng->adwin_window[(oldest + i) % EDR_BASELINE_ADWIN_CAP];
      }
      double mu0 = s0 / (double)n0;
      double mu1 = s1 / (double)n1;
      double diff = fabs(mu1 - mu0);
      double inv_m = (1.0 / (double)n0) + (1.0 / (double)n1);
      double eps_cut = sqrt(0.5 * inv_m * ln_4_over_delta);
      if ((float)diff > max_diff) {
        max_diff = (float)diff;
        best_cut = (float)eps_cut;
      }
      if (diff > eps_cut) {
        adwin_hit = 1;
        /* Shrink older window half upon confirmed ADWIN change cut. */
        eng->adwin_count = n1;
        break;
      }
    }
  }
  eng->last_adwin_delta = max_diff;
  eng->adwin_threshold = best_cut;

  /* Require sustained positive shift (40 obs, stat > 4.0) so a short burst
   * of ~15 newly-seen signed benign processes post-warmup does not falsely
   * freeze learning, while hard-IOA bursts still trip within ~6 events once active. */
  int pht_hit = (eng->pht_n >= 40u && pht_stat > 4.0) ? 1 : 0;
  if (adwin_hit && pht_hit) {
    snprintf(eng->last_drift_reason, sizeof(eng->last_drift_reason), "%s", "adwin+pht");
  } else if (adwin_hit) {
    snprintf(eng->last_drift_reason, sizeof(eng->last_drift_reason), "%s", "adwin_hoeffding_cut");
  } else if (pht_hit) {
    snprintf(eng->last_drift_reason, sizeof(eng->last_drift_reason), "%s", "page_hinkley");
  } else {
    snprintf(eng->last_drift_reason, sizeof(eng->last_drift_reason), "%s", "none");
  }
  return (adwin_hit || pht_hit) ? 1 : 0;
}

void edr_local_baseline_evaluate_with_delay(EdrLocalBaselineEngine *eng,
                                            const EdrBaselineObservation *obs,
                                            int64_t maturity_delay_ns,
                                            EdrBaselineVerdict *out) {
  if (!eng || !obs || !out) return;
  if (maturity_delay_ns <= 0) maturity_delay_ns = MATURITY_DELAY_NS;
  memset(out, 0, sizeof(*out));
  uint32_t now_sec = (uint32_t)(obs->event_ns / 1000000000LL);

  out->hst_score = hst_score_and_optionally_update(eng, obs->features, 0);
  if (obs->parent_family_hash == 0ULL) {
    out->markov_score = 0.0f;
    out->markov_nll = 0.0f;
  } else {
    out->markov_score = markov_query(eng, obs->parent_family_hash, obs->child_family_hash, &out->markov_nll);
  }
  out->cms_score = cms_query_rarity(eng, obs->cms_keys, obs->cms_present, now_sec);

  float fused = 0.35f * out->hst_score + 0.30f * out->markov_score +
                0.25f * out->cms_score + 0.10f * obs->static_heur_score;
  if (obs->hard_ioa_score >= fused && obs->hard_ioa_score > 0.0f) {
    out->total_score = obs->hard_ioa_score;
    out->hard_prior_shortcircuit = 1u;
  } else {
    out->total_score = fused;
  }

  /* Page-Hinkley drift detection & benign vs suspicious discrimination.
   * Only freeze on drift once the baseline has warmed up (>= 512 matured
   * samples) or when an immutable hard IOA prior is firing.
   * While FROZEN_SUSPICIOUS_DRIFT, require sustained trusted clean traffic
   * across a bounded cooldown before resetting PHT and resuming adaptation. */
  if (eng->state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT) {
    /* Allow legitimate newly-seen signed benign traffic to break the freeze
     * deadlock while keeping hard_ioa / high-heur / untrusted / anomalous HST
     * blocked. Before warmup (<512 matured samples), uniform HST (~0.3533),
     * unseen Markov (~0.4605) and CMS (1.0) fuse to ~0.5148 even when
     * static_heur <= 0.03, so enforce total_score >= 0.50 only post-warmup. */
    int skip_recovery_update = 0;
    if (obs->hard_ioa_score > 0.0f) out->recovery_reset = EDR_BASELINE_RESET_HARD_IOA;
    else if (!obs->signer_trusted) {
      if (obs->untrusted_reason == EDR_BASELINE_UNTRUSTED_PENDING_OR_PATH) {
        /* Signature check is still pending; do not credit recovery OR wipe the
         * already-accumulated clean streak on benign async-verification lag. */
        skip_recovery_update = 1;
      } else {
        out->recovery_reset = EDR_BASELINE_RESET_UNTRUSTED;
      }
    }
    else {
      uint8_t score_mask = 0u;
      if (eng->matured_samples >= 512u && out->total_score >= 0.50f) score_mask |= EDR_BASELINE_SCORE_REASON_TOTAL;
      if (out->hst_score >= 0.45f) score_mask |= EDR_BASELINE_SCORE_REASON_HST;
      if (obs->static_heur_score >= 0.20f) score_mask |= EDR_BASELINE_SCORE_REASON_HEUR;
      if (score_mask) {
        out->recovery_reset = EDR_BASELINE_RESET_SCORE;
        out->reset_score_reason = score_mask;
      }
    }
    if (skip_recovery_update) {
      /* Preserve frozen_clean_streak and frozen_since_ns unchanged. */
    } else if (out->recovery_reset != EDR_BASELINE_RESET_NONE) {
      eng->frozen_clean_streak = 0u;
      eng->frozen_since_ns = obs->event_ns;
    } else {
      if (eng->frozen_since_ns <= 0) {
        eng->frozen_since_ns = obs->event_ns;
      }
      eng->frozen_clean_streak++;
      if (eng->frozen_clean_streak >= FROZEN_RECOVERY_MIN_CLEAN_STREAK &&
          obs->event_ns > eng->frozen_since_ns &&
          (obs->event_ns - eng->frozen_since_ns) >= FROZEN_RECOVERY_COOLDOWN_NS) {
        eng->pht_mean = 0.0;
        eng->pht_cum = 0.0;
        eng->pht_min = 0.0;
        eng->pht_n = 0u;
        eng->adwin_count = 0u;
        eng->adwin_head = 0u;
        eng->last_adwin_delta = 0.0f;
        eng->last_pht_stat = 0.0f;
        snprintf(eng->last_drift_reason, sizeof(eng->last_drift_reason), "%s", "recovered");
        eng->frozen_since_ns = 0;
        eng->frozen_clean_streak = 0u;
        eng->state = EDR_BASELINE_STATE_ADAPTIVE_ACTIVE;
      }
    }
  } else if ((eng->matured_samples >= 512u || obs->hard_ioa_score > 0.0f) &&
             adwin_and_pht_check_drift(eng, (double)out->total_score)) {
    out->drift_triggered = 1u;
    if (obs->maintenance_or_signed_update) {
      eng->state = EDR_BASELINE_STATE_BENIGN_DRIFT_ADAPTING;
    } else {
      eng->state = EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT;
      eng->frozen_since_ns = obs->event_ns;
      eng->frozen_clean_streak = 0u;
    }
  }
  out->state = eng->state;

  /* Anti-poisoning admission gating:
     1) Never admit if baseline is frozen due to suspicious drift
     2) Never admit if hard ATT&CK prior triggered
     3) Require trusted code signature and either:
        - steady state trusted nominal: low HST (<0.35), low heuristics (<=0.10), total < 0.50
          so newly installed trusted binaries/tasks with cms=1.0 can still enter 24h Staging
        - cold-start bootstrap (matured_samples < 512): zero hard IOA and static_heur <= 0.08
     4) Enforce per-family contribution cap per window */
  int cold_bootstrap = (eng->matured_samples < 512u &&
                        obs->hard_ioa_score == 0.0f &&
                        obs->static_heur_score <= 0.08f);
  int trusted_nominal = (obs->signer_trusted &&
                         obs->hard_ioa_score == 0.0f &&
                         obs->static_heur_score <= 0.10f &&
                         out->hst_score < 0.35f &&
                         out->total_score < 0.50f);
  if (eng->state != EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT &&
      !out->hard_prior_shortcircuit &&
      obs->signer_trusted &&
      (trusted_nominal || cold_bootstrap)) {
    if (obs->child_family_hash == eng->last_family_hash &&
        eng->last_family_window_cnt >= MAX_FAMILY_CONTRIB_PER_WINDOW) return;
    StagingEntry *slot = NULL;
    if (!cold_bootstrap) {
      /* A partial rollback can leave holes away from the insertion cursor.
       * At capacity reject in O(1) without spending the family allowance. */
      if (eng->staging_count < EDR_BASELINE_STAGING_CAP) {
        for (uint32_t i = 0; i < EDR_BASELINE_STAGING_CAP; ++i) {
          StagingEntry *next = &eng->staging[eng->staging_head++ % EDR_BASELINE_STAGING_CAP];
          if (!next->active) {
            slot = next;
            break;
          }
        }
      }
      if (!slot) {
        out->staging_full = 1u;
        return;
      }
    }
    if (obs->child_family_hash == eng->last_family_hash) {
      eng->last_family_window_cnt++;
    } else {
      eng->last_family_hash = obs->child_family_hash;
      eng->last_family_window_cnt = 1u;
    }

    if (cold_bootstrap) {
      (void)hst_score_and_optionally_update(eng, obs->features, 1);
      cms_update(eng, obs->cms_keys, obs->cms_present, now_sec);
      if (!obs->parent_query_only && obs->parent_family_hash && obs->child_family_hash) {
        markov_update(eng, obs->parent_family_hash, obs->child_family_hash, now_sec);
      }
      eng->matured_samples++;
      return; /* Already learned. Never apply this observation again at maturity. */
    }

    slot->event_ns = obs->event_ns;
    slot->mature_at_ns = obs->event_ns + maturity_delay_ns;
    slot->parent_hash = obs->parent_query_only ? 0ULL : obs->parent_family_hash;
    slot->child_hash = obs->child_family_hash;
    memcpy(slot->cms_keys, obs->cms_keys, sizeof(slot->cms_keys));
    memcpy(slot->cms_present, obs->cms_present, sizeof(slot->cms_present));
    memcpy(slot->features, obs->features, sizeof(slot->features));
    slot->active = 1u;
    eng->staging_count++;
    out->admitted_to_staging = 1u;
  }
}

void edr_local_baseline_evaluate(EdrLocalBaselineEngine *eng,
                                 const EdrBaselineObservation *obs,
                                 EdrBaselineVerdict *out) {
  edr_local_baseline_evaluate_with_delay(eng, obs, MATURITY_DELAY_NS, out);
}

size_t edr_local_baseline_mature_staging(EdrLocalBaselineEngine *eng, int64_t now_ns) {
  if (!eng || eng->state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT) return 0;
  size_t matured = 0;
  uint32_t now_sec = (uint32_t)(now_ns / 1000000000LL);
  for (uint32_t i = 0; i < EDR_BASELINE_STAGING_CAP; i++) {
    StagingEntry *e = &eng->staging[i];
    if (!e->active || now_ns < e->mature_at_ns) continue;
    (void)hst_score_and_optionally_update(eng, e->features, 1);
    cms_update(eng, e->cms_keys, e->cms_present, now_sec);
    if (e->parent_hash != 0ULL && e->child_hash != 0ULL) {
      markov_update(eng, e->parent_hash, e->child_hash, now_sec);
    }
    e->active = 0u;
    eng->staging_count--;
    eng->matured_samples++;
    matured++;
  }
  return matured;
}

size_t edr_local_baseline_rollback_on_alert_window(EdrLocalBaselineEngine *eng,
                                                   int64_t now_ns,
                                                   int64_t rollback_window_ns) {
  if (!eng) return 0;
  if (rollback_window_ns <= 0) rollback_window_ns = ROLLBACK_WINDOW_NS;
  size_t cleared = 0;
  int64_t cutoff = now_ns - rollback_window_ns;
  for (uint32_t i = 0; i < EDR_BASELINE_STAGING_CAP; i++) {
    if (eng->staging[i].active && eng->staging[i].event_ns >= cutoff) {
      eng->staging[i].active = 0u;
      eng->staging_count--;
      cleared++;
    }
  }
  if (eng->state == EDR_BASELINE_STATE_FROZEN_SUSPICIOUS_DRIFT) {
    eng->frozen_clean_streak = 0u;
    eng->frozen_since_ns = now_ns;
  }
  return cleared;
}

size_t edr_local_baseline_rollback_on_alert(EdrLocalBaselineEngine *eng, int64_t now_ns) {
  return edr_local_baseline_rollback_on_alert_window(eng, now_ns, ROLLBACK_WINDOW_NS);
}

EdrBaselineState edr_local_baseline_get_state(const EdrLocalBaselineEngine *eng) {
  return eng ? eng->state : EDR_BASELINE_STATE_WARMING_UP;
}

uint32_t edr_local_baseline_frozen_streak(const EdrLocalBaselineEngine *eng, int64_t *since_ns) {
  if (since_ns) *since_ns = eng ? eng->frozen_since_ns : 0;
  return eng ? eng->frozen_clean_streak : 0u;
}

uint32_t edr_local_baseline_matured_samples(const EdrLocalBaselineEngine *eng) {
  return eng ? eng->matured_samples : 0u;
}

float edr_local_baseline_last_adwin_delta(const EdrLocalBaselineEngine *eng) {
  return eng ? eng->last_adwin_delta : 0.0f;
}

float edr_local_baseline_adwin_threshold(const EdrLocalBaselineEngine *eng) {
  return (eng && eng->adwin_threshold > 0.0f) ? eng->adwin_threshold : 0.35f;
}

float edr_local_baseline_last_pht_stat(const EdrLocalBaselineEngine *eng) {
  return eng ? eng->last_pht_stat : 0.0f;
}

const char *edr_local_baseline_last_drift_reason(const EdrLocalBaselineEngine *eng) {
  return (eng && eng->last_drift_reason[0]) ? eng->last_drift_reason : "none";
}

#define EDR_BASELINE_CKPT_MAGIC   0x45445242u /* "EDRB" */
#define EDR_BASELINE_CKPT_VERSION 1u

typedef struct {
  uint32_t magic;
  uint32_t version;
  uint64_t payload_bytes;
  uint64_t payload_fnv64;
} EdrBaselineCheckpointHeader;

static uint64_t fnv1a_64(const void *data, size_t len) {
  const uint8_t *p = (const uint8_t *)data;
  uint64_t h = 14695981039346656037ULL;
  for (size_t i = 0; i < len; i++) {
    h ^= (uint64_t)p[i];
    h *= 1099511628211ULL;
  }
  return h;
}

int edr_local_baseline_save_file(const EdrLocalBaselineEngine *eng, const char *path) {
  if (!eng || !path || path[0] == '\0') return -1;
  size_t path_len = strlen(path);
  char *tmp_path = (char *)malloc(path_len + 5u);
  if (!tmp_path) return -2;
  memcpy(tmp_path, path, path_len);
  memcpy(tmp_path + path_len, ".tmp", 5u);

  FILE *fp = fopen(tmp_path, "wb");
  if (!fp) {
    free(tmp_path);
    return -3;
  }

  EdrBaselineCheckpointHeader hdr;
  hdr.magic = EDR_BASELINE_CKPT_MAGIC;
  hdr.version = EDR_BASELINE_CKPT_VERSION;
  hdr.payload_bytes = (uint64_t)sizeof(EdrLocalBaselineEngine);
  hdr.payload_fnv64 = fnv1a_64(eng, sizeof(EdrLocalBaselineEngine));

  int rc = 0;
  if (fwrite(&hdr, sizeof(hdr), 1u, fp) != 1u ||
      fwrite(eng, sizeof(EdrLocalBaselineEngine), 1u, fp) != 1u ||
      fflush(fp) != 0) {
    rc = -4;
  }
  if (fclose(fp) != 0 && rc == 0) {
    rc = -5;
  }
  if (rc != 0) {
    (void)remove(tmp_path);
    free(tmp_path);
    return rc;
  }
  if (rename(tmp_path, path) != 0) {
    (void)remove(tmp_path);
    free(tmp_path);
    return -6;
  }
  free(tmp_path);
  return 0;
}

int edr_local_baseline_load_file(EdrLocalBaselineEngine *eng, const char *path) {
  if (!eng || !path || path[0] == '\0') return -1;
  FILE *fp = fopen(path, "rb");
  if (!fp) return -2;

  EdrBaselineCheckpointHeader hdr;
  if (fread(&hdr, sizeof(hdr), 1u, fp) != 1u) {
    fclose(fp);
    return -3;
  }
  size_t cur_sz = sizeof(EdrLocalBaselineEngine);
  size_t v1_sz = EDR_BASELINE_ENGINE_V1_BYTES;
  size_t v2_sz = EDR_BASELINE_ENGINE_V2_BYTES;
  if (hdr.magic != EDR_BASELINE_CKPT_MAGIC ||
      hdr.version != EDR_BASELINE_CKPT_VERSION ||
      (hdr.payload_bytes != (uint64_t)cur_sz &&
       hdr.payload_bytes != (uint64_t)v2_sz &&
       hdr.payload_bytes != (uint64_t)v1_sz)) {
    fclose(fp);
    return -4;
  }

  size_t load_sz = (size_t)hdr.payload_bytes;
  EdrLocalBaselineEngine *tmp = (EdrLocalBaselineEngine *)calloc(1, cur_sz);
  if (!tmp) {
    fclose(fp);
    return -5;
  }
  if (fread(tmp, load_sz, 1u, fp) != 1u) {
    free(tmp);
    fclose(fp);
    return -6;
  }
  fclose(fp);

  if (fnv1a_64(tmp, load_sz) != hdr.payload_fnv64) {
    free(tmp);
    return -7; /* checksum mismatch / tampered checkpoint */
  }

  memcpy(eng, tmp, cur_sz);
  edr_local_baseline_recount_staging(eng);
  free(tmp);
  return 0;
}
