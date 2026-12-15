#!/usr/bin/env python3
"""Replay FILE_READ storage demand on a closed backup, never on the live cache.

This shadow policy groups repeated runtime-configuration and module-metadata
reads for investigation. A group is not a trust decision. All actions,
pre-windows, delivery obligations and owner deadlines remain independent.
Neither a saved event nor a session file key proves a safe event-level drop.
"""

import argparse
from collections import Counter
from contextlib import closing
from itertools import groupby
import json
from pathlib import Path
import sqlite3
from typing import NamedTuple

from probe_evidence_owner_ranges import RANGE_SIZE, closed_identity, run_key


# Reconstruct the visible sequence, including barriers between reads. SQLite
# assigns local equality tokens. No command, script or path leaves the query.
OBSERVATIONS = r"""
WITH events AS (
    SELECT p.tenant_id tenant, p.endpoint_id ep, p.pid actor, p.process_start_key sk,
           p.process_creation_filetime_100ns birth, p.event_time_ns ns, p.type kind,
           p.process_generation_source origin, p.source_completeness quality,
           p.source_truncated_fields omissions,
           CASE WHEN p.type=6 THEN p.file_path END path,
           CASE WHEN p.type=6 THEN json_extract(a.manifest_json,'$.source_event_id') END sid,
           NULL file_key, p.id candidate, c.id owner,
           p.context_window_state state, p.context_window_gap_reason gap, p.ppid parent,
           p.context_post_until_ns-p.event_time_ns duration,
           p.context_window_protect_until_active_ms deadline,
           p.alert_context_protect_until_active_ms=0 AND p.local_retention_state='retained'
             AND p.context_window_protect_until_active_ms>0 AND p.context_post_until_ns>p.event_time_ns
             AND p.detection_context='' AND a.upload_status='local_manifest' AND a.minio_key=''
             AND p.tenant_id<>'' AND p.endpoint_id<>'' AND p.pid>0 AND p.event_time_ns>0
             AND p.process_start_key NOT IN ('','0') AND p.process_creation_filetime_100ns NOT IN ('','0')
             AND p.source_completeness IN ('','COMPLETE') AND p.source_truncated_fields=''
             AND p.process_generation_source IN ('etw_start_key_live_telemetry',
                 'file_read_pid_event_time_live_telemetry','file_read_process_tree_cache_generation') eligible
    FROM p0_candidates p LEFT JOIN context_candidates c ON c.candidate_id=p.candidate_id
    LEFT JOIN artifacts a ON a.candidate_id=p.candidate_id AND a.tenant_id=p.tenant_id
        AND a.endpoint_id=p.endpoint_id AND a.artifact_type='p0_context_bundle' AND p.type=6
    UNION ALL
    SELECT tenant_id,endpoint_id,json_extract(m,'$.pid'),
           CAST(json_extract(m,'$.process_start_key') AS TEXT),
           CAST(json_extract(m,'$.process_creation_filetime_100ns') AS TEXT),
           json_extract(m,'$.event_time_ns'), json_extract(m,'$.type'),
           json_extract(m,'$.process_generation_source'), json_extract(m,'$.source_completeness'),
           json_extract(m,'$.source_truncated_fields'),
           CASE WHEN json_extract(m,'$.type')=6 THEN json_extract(m,'$.path') END,
           CASE WHEN json_extract(m,'$.type')=6 THEN json_extract(m,'$.source_event_id') END,
           CASE WHEN json_extract(m,'$.type')=6 AND json_extract(m,'$.file_identity_quality')='session_key_only'
                THEN CAST(json_extract(m,'$.file_key') AS TEXT) END,
           NULL,NULL,NULL,NULL,NULL,NULL,NULL,0
    FROM (SELECT tenant_id,endpoint_id,manifest_template_json m FROM context_facts)
    WHERE json_extract(m,'$.schema')='p0_post_context_event.v1'
)
SELECT dense_rank() OVER(ORDER BY tenant,ep,actor,sk,birth) generation,
       ns,kind,candidate,owner,eligible,
       CASE WHEN sid<>'' THEN dense_rank() OVER(ORDER BY tenant,ep,sid) END source,
       CASE WHEN file_key NOT IN ('','0') THEN dense_rank() OVER(ORDER BY file_key) END object_key,
       CASE WHEN path<>'' THEN dense_rank() OVER(ORDER BY path COLLATE BINARY) END path_token,
       dense_rank() OVER(ORDER BY origin,quality,omissions) provenance,
       dense_rank() OVER(ORDER BY state,gap,parent,duration) window_state,
       deadline,
       CASE
         WHEN instr(path,'\..\') OR instr(substr(path,3),':') THEN 'other'
         WHEN lower(path) GLOB '[a-z]:\windows\system32\windowspowershell\v1.0\modules\*'
              AND (lower(path) GLOB '*.cdxml' OR lower(path) GLOB '*.psd1'
                   OR lower(path) GLOB '*.ps1xml') THEN 'module_metadata'
         WHEN lower(path) GLOB '[a-z]:\windows\system32\windowspowershell\v1.0\*.config'
              OR lower(path) GLOB '[a-z]:\windows\microsoft.net\framework*\config\*.config'
              THEN 'runtime_config'
         ELSE 'other' END purpose
FROM events ORDER BY generation,ns,candidate DESC
"""


class Observation(NamedTuple):
    generation: int
    ns: int
    kind: int
    candidate: int
    owner: int
    eligible: int
    source: int
    object_key: int
    path_token: int
    provenance: int
    window_state: int
    deadline: int
    purpose: str


def joined_read(rows):
    # A candidate alone lacks a file identity. Same-time ambiguity breaks a run.
    if len(rows) != 2:
        return None
    candidate, fact = rows
    if (candidate.kind != 6 or fact.kind != 6 or not candidate.candidate or fact.candidate
            or not candidate.eligible or not candidate.source or not candidate.path_token
            or not fact.object_key or candidate.source != fact.source
            or candidate.path_token != fact.path_token or candidate.provenance != fact.provenance):
        return None
    return candidate._replace(object_key=fact.object_key)


def select_requests(observations, interval_ns):
    """Choose shared work before looking at reference counts or future owner sets."""
    counters = Counter()
    parents = {}
    previous = None
    first_ns = 0
    for _, same_time in groupby(observations, key=lambda r: (r.generation, r.ns)):
        rows = list(same_time)
        counters['reads'] += sum(1 for r in rows if r.kind == 6 and r.candidate)
        current = joined_read(rows)
        if not current or not current.owner or current.purpose == 'other':
            previous = None
            continue
        counters['identity_and_scope'] += 1
        if (previous and previous.generation == current.generation
                and previous.path_token == current.path_token and previous.object_key == current.object_key
                and previous.provenance == current.provenance and previous.source != current.source
                and previous.window_state == current.window_state and previous.candidate < current.candidate
                and 0 < current.ns - first_ns <= interval_ns):
            counters[current.purpose] += 1
            counters['different_deadlines'] += int(previous.deadline != current.deadline)
            parents[current.owner] = previous.owner
        else:
            first_ns = current.ns
        previous = current
    counters['shared_requests'] = counters['runtime_config'] + counters['module_metadata']
    counters['standalone_requests'] = counters['reads'] - counters['shared_requests']
    return parents, counters


# Post-selection validation only. Every emitted range requires all original
# per-owner acknowledgements, in order. Do not infer hits from the first owner.
READ_REFS = """
SELECT r.id,r.candidate_key,r.fact_key,r.source_identity,
       CASE WHEN r.artifact_override IS NOT NULL THEN 1 END,
       CASE WHEN r.candidate_json_override IS NOT NULL THEN 1 END,r.created_ns,
       CASE WHEN r.upload_status='local_manifest' THEN 'local_manifest' END,
       CASE WHEN r.minio_key='' THEN '' END
FROM compact_context_refs r
JOIN context_candidates c ON c.id=r.candidate_key
JOIN p0_candidates p ON p.candidate_id=c.candidate_id
WHERE p.type=6 ORDER BY r.id
"""


def dispatch(parents, refs):
    """Yield a single local write request for an uninterrupted set of proven hits."""
    first = previous = None
    count = 0
    for row in refs:
        if (previous and count < RANGE_SIZE and parents.get(row[1]) == previous[1]
                and row[0] == previous[0] + 1 and run_key(row) is not None
                and run_key(row) == run_key(previous)):
            count += 1
        else:
            if first:
                yield first, count
            first, count = row, 1
        previous = row
    if first:
        yield first, count


def check_dispatch(parents, refs):
    counts = Counter()
    at_risk = set()
    for first, count in dispatch(parents, refs):
        counts['original_links'] += count
        counts['independent_full_writes'] += 1
        for offset in range(count):
            owner = first[1] + offset
            if owner in parents:
                at_risk.add(owner)
                counts['links_at_risk_if_deleted'] += 1
    counts['owners_at_risk_if_deleted'] = len(at_risk)
    counts['shared_full_writes'] = counts['original_links'] - counts['independent_full_writes']
    return counts


def replay(path, interval_ms=250):
    if interval_ms <= 0:
        raise ValueError("trial interval must be positive")
    path = path.resolve(strict=True)
    identity = closed_identity(path)
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('PRAGMA query_only=ON')
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError("inconsistent cache backup")
        if db.execute("""SELECT 1 FROM compact_context_refs r
                         LEFT JOIN context_candidates k ON k.id=r.candidate_key
                         LEFT JOIN p0_candidates p ON p.candidate_id=k.candidate_id
                         LEFT JOIN context_fact_keys f ON f.id=r.fact_key
                         LEFT JOIN context_facts v ON v.fact_id=f.fact_id
                              AND v.tenant_id=p.tenant_id AND v.endpoint_id=p.endpoint_id
                         WHERE p.id IS NULL OR v.fact_id IS NULL LIMIT 1""").fetchone():
            raise ValueError("unresolved candidate or fact ownership")
        stream = (Observation(*row) for row in db.execute(OBSERVATIONS))
        parents, requests = select_requests(stream, interval_ms * 1_000_000)
        if requests['reads'] != db.execute('SELECT count(*) FROM p0_candidates WHERE type=6').fetchone()[0]:
            raise ValueError("ambiguous candidate bundles")
        if db.execute("SELECT 1 FROM candidate_context_refs LIMIT 1").fetchone():
            raise ValueError("legacy references present, compact-only comparison unavailable")
        work = check_dispatch(parents, db.execute(READ_REFS))
    if closed_identity(path) != identity:
        raise ValueError("backup changed during replay")
    return dict(scope='closed_snapshot_shadow_only', interval_ms=interval_ms,
                requests=dict(requests), dispatch=dict(work), discarded_actions=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('closed_backup', type=Path)
    parser.add_argument('--interval-ms', type=int, default=250, help='experimental grouping horizon')
    args = parser.parse_args()
    print(json.dumps(replay(args.closed_backup, args.interval_ms), indent=2))
