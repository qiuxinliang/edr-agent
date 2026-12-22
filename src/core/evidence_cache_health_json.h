#ifndef EDR_CORE_EVIDENCE_CACHE_HEALTH_JSON_H
#define EDR_CORE_EVIDENCE_CACHE_HEALTH_JSON_H

#include "edr/local_evidence_cache.h"
#include <stdio.h>

#define EDR_EVIDENCE_HEALTH_JSON_BYTES 16384u

/* One canonical cache block for basic and diagnostic health. Accounting and
 * context sources are bounded JSON fragments from their existing owners. */
static inline int edr_evidence_cache_health_json(const EdrEvidenceCacheStatus *st,
    const char *accounting, const char *context_sources, char *out, size_t cap) {
  if (!out || !cap) return -1;
  out[0] = '\0';
  if (!st || !accounting || !context_sources) return -1;
  int written = snprintf(out, cap,
        "{\"db_open\":%s,\"capacity_pressure\":%s,\"storage_format\":%u,\"utilization_bps\":%u,"
        "\"accounting_generation\":%llu,\"candidate_requests\":%llu,\"candidate_reused\":%llu,"
        "\"candidate_admitted\":%llu,\"candidate_rejected\":%llu,"
        "\"context_facts_written\":%llu,\"context_refs_written\":%llu,"
		"\"write_budget\":{\"used\":%u,\"limit\":%u,\"base_limit\":%u,"
		"\"scope\":\"context_only\",\"dropped\":%llu,"
		"\"candidate\":{\"mode\":\"exempt\",\"dropped\":%llu},"
		"\"critical_context\":{\"mode\":\"capacity_bound\",\"used\":%u,\"limit\":%u,\"dropped\":%llu},"
		"\"ordinary_context\":{\"used\":%u,\"limit\":%u,\"dropped\":%llu},"
		"\"context_dropped\":%llu},"
        "\"p0_candidate_rows\":%llu,\"db_bytes\":%llu,\"wal_bytes\":%llu,\"shm_bytes\":%llu,\"physical_bytes\":%llu,"
        "\"max_db_mb\":%u,\"maintenance\":{\"state\":%u,\"pending\":%s,\"runs\":%llu,"
        "\"retention_evicted\":%llu,\"capacity_evicted\":%llu,\"metric_write_failures\":%llu,\"metric_unrecorded\":%llu},"
        "\"context_window_evictions\":%llu,"
        "\"context_window_nominal_ended_replacements\":%llu,"
        "\"context_window_protected_replacements\":%llu,\"context_ref_write_sources\":%s,\"accounting\":%s,"
        "\"heavy_hitter\":{\"tracked_slots\":%u,\"session_bytes\":%llu,\"session_active_ms\":%llu,"
        "\"ingest_bytes_per_active_hour\":%llu,\"fill_eta_hours\":%u,"
        "\"top1_share_bps\":%u,\"top5_share_bps\":%u},"
        "\"adaptive_retention\":{\"enabled\":%s,\"effective_recent_hours\":%u,\"min_hours\":%u,"
        "\"max_hours\":%u,\"net_live_bytes\":%llu,\"freelist_bytes\":%llu,"
        "\"reclaimable_bytes\":%llu,\"ewma_ingest_bph\":%llu,"
        "\"last_action\":\"%s\",\"last_reason\":\"%s\"}}",
        st->db_open ? "true" : "false", st->capacity_pressure ? "true" : "false",
        st->storage_format, st->db_utilization_bps,
        (unsigned long long)st->accounting_generation,
        (unsigned long long)st->candidate_requests,
        (unsigned long long)st->candidate_reused,
        (unsigned long long)st->candidate_admitted,
        (unsigned long long)st->candidate_rejected,
        (unsigned long long)st->context_facts_written,
        (unsigned long long)st->context_refs_written,
		st->write_budget_used, st->write_budget_limit,
		st->write_budget_base_limit,
		(unsigned long long)st->write_budget_dropped,
		(unsigned long long)st->write_budget_candidate_dropped,
		st->write_budget_critical_context_used,
		st->write_budget_critical_context_limit,
		(unsigned long long)st->write_budget_critical_context_dropped,
		st->write_budget_ordinary_context_used,
		st->write_budget_ordinary_context_limit,
		(unsigned long long)st->write_budget_ordinary_context_dropped,
		(unsigned long long)st->write_budget_context_dropped,
        (unsigned long long)st->p0_candidate_rows,
        (unsigned long long)st->db_bytes,
        (unsigned long long)st->wal_bytes,
        (unsigned long long)st->shm_bytes,
        (unsigned long long)st->physical_bytes, st->max_db_mb,
        st->maintenance_state, st->maintenance_pending ? "true" : "false",
        (unsigned long long)st->maintenance_runs,
        (unsigned long long)st->db_retention_evicted,
        (unsigned long long)st->db_capacity_evicted,
        (unsigned long long)st->metric_write_failures,
        (unsigned long long)st->metric_unrecorded,
        (unsigned long long)st->context_window_evictions,
        (unsigned long long)st->context_window_nominal_ended_replacements,
        (unsigned long long)st->context_window_protected_replacements,
        context_sources, accounting,
        st->hh_tracked_slots,
        (unsigned long long)st->hh_session_bytes,
        (unsigned long long)st->hh_session_active_ms,
        (unsigned long long)st->hh_ingest_bytes_per_active_hour,
        st->hh_fill_eta_hours,
        st->hh_top1_share_bps,
        st->hh_top5_share_bps,
        st->ar_enabled ? "true" : "false",
        st->ar_effective_recent_hours,
        st->ar_min_hours,
        st->ar_max_hours,
        (unsigned long long)st->ar_net_live_bytes,
        (unsigned long long)st->ar_freelist_bytes,
        (unsigned long long)st->ar_reclaimable_bytes,
        (unsigned long long)st->ar_ewma_ingest_bph,
        st->ar_last_action[0] ? st->ar_last_action : "none",
        st->ar_last_reason[0] ? st->ar_last_reason : "disabled");
  if (written < 0 || (size_t)written >= cap) { out[0] = '\0'; return -1; }
  return 0;
}

#endif
