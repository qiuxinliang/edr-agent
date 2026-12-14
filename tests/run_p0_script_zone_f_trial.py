"""Evaluate a bounded overflow ring on the charges of real synthetic P0 rows.

Only hold integer positions and lengths in the model. No new production writer
or copy of a refused script is introduced. Each native run owns a fresh cache.
"""
from collections import deque
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile

LIMIT = 2 * 1024 * 1024


def closed_allocation(path):
    # Optional filesystem observation, separate from logical quota charges.
    try:
        files = [path, path.with_name(path.name + "-wal"), path.with_name(path.name + "-shm")]
        return sum(f.stat().st_blocks * 512 for f in files if f.exists())
    except (AttributeError, OSError):
        return None


def parent_result(db, children, charges, verified, allocated):
    """Check the persisted synthetic edges. Candidates alone only retain PPID."""
    parent = (41, "10233", "133000000000000110")
    groups = [dict(pid=42 + i, start_key=str(10234 + i), creation=str(133000000000000111 + i),
                   alerts=0, protected=0, logical_bytes=0,
                   reads_after_reopen=verified["reads"][i]) for i in range(children)]
    seen = set()
    for i, row in enumerate(db.execute("""
        SELECT p.event_time_ns,p.pid,p.ppid,p.process_start_key,p.process_creation_filetime_100ns,
               f.manifest_template_json,a.manifest_json
        FROM p0_candidates p JOIN context_candidates c USING(candidate_id)
        JOIN compact_context_refs r ON r.candidate_key=c.id JOIN context_fact_keys k ON k.id=r.fact_key
        JOIN context_facts f ON f.fact_id=k.fact_id JOIN artifacts a ON a.candidate_id=p.candidate_id
        WHERE p.endpoint_id='endpoint' AND p.tenant_id='tenant' AND a.artifact_type='p0_context_bundle'
        ORDER BY p.event_time_ns
    """)):
        t, pid, ppid, start, birth, fact, bundle = row
        assert t == 1797195603874472001 + i and t in charges and t not in seen
        seen.add(t)
        group = groups[i % children]
        child = (group["pid"], group["start_key"], group["creation"])
        assert (pid, start, birth) == child and ppid == parent[0]
        context, snapshot = json.loads(fact), json.loads(bundle)
        assert context["source_event_id"] == snapshot["source_event_id"] == f"fixture-{i:04d}"
        assert context["event_time_ns"] == str(t) and snapshot["event_time_ns"] == t
        assert context["parent_generation_conflict"] is False and context["parent_pid"] == ppid
        assert context["parent_pid_state"] == snapshot["parent_pid_state"] == 1
        assert snapshot["parent_process_generation_source"] == "verified_child_birth_parent_snapshot"
        assert snapshot["process_generation_source"] == "process_tree_cache_verified"
        for obj, identity in ((context["parent"], parent), (context["child"], child), (snapshot, child)):
            assert (obj["pid"], obj["process_start_key"], obj["process_creation_filetime_100ns"]) == identity
        assert (snapshot["ppid"], snapshot["parent_process_start_key"],
                snapshot["parent_creation_filetime_100ns"]) == parent
        group["alerts"] += 1
        if charges[t]:
            group["protected"] += 1
            group["logical_bytes"] += charges[t]
    assert seen == charges.keys()
    for group in groups:
        group["refused"] = group["alerts"] - group["protected"]
        assert group["protected"] == group["reads_after_reopen"]
        assert 0 < group["logical_bytes"] <= LIMIT
    assert sum(g["refused"] for g in groups) == verified["refused"]
    # The parent total is a measurement, not an expectation of exceeding LIMIT.
    return dict(synthetic_parent=parent, verified_edges=len(seen), children=groups,
                logical_bytes=sum(g["logical_bytes"] for g in groups),
                closed_db_wal_shm_allocated_bytes=allocated)


def capture(writer, tail=False, children=0):
    with tempfile.TemporaryDirectory(prefix="p0-flood-") as path:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        args = (["--p0-script-parent-flood", str(children)] if children else
                ["--p0-script-tail-sample" if tail else "--p0-script-flood"])
        run = subprocess.run([writer, *args], cwd=path, env=env, stdout=subprocess.PIPE, check=True, timeout=120)
        db_path = Path(path) / "ps4104-cache.db"
        allocated = closed_allocation(db_path) if children else None
        with closing(sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            objects = {}
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='p0_script_cas'").fetchone():
                objects = dict(db.execute("SELECT key_id,length(key_id)+length(body) FROM p0_script_cas"))
            charges = {}
            for t, k, size in db.execute("""
                SELECT p.event_time_ns,CASE WHEN substr(e.body,1,12)=? THEN substr(e.body,13,32) END,
                       length(e.body)+length(e.candidate_id)+length(e.fact_id)
                FROM p0_candidates p LEFT JOIN p0_script_evidence e USING(candidate_id)
                WHERE ? OR p.process_creation_filetime_100ns='133000000000000111' ORDER BY p.event_time_ns
            """, (b"EDR:P0:CAS:1", children)):
                assert t not in charges
                # The profile deliberately uses distinct payloads. A shared
                # object in this workload would invalidate additive costing.
                charges[t] = size + objects.pop(k) if k is not None else size
            assert len(charges) == (256 if tail else 1056)
            if children:
                return parent_result(db, children, charges, json.loads(run.stdout.splitlines()[-1]), allocated)
            assert db.execute("SELECT count(*) FROM p0_script_evidence e JOIN p0_candidates p USING(candidate_id) "
                              "WHERE p.process_creation_filetime_100ns='133000000000000112'").fetchone() == (1,)
            return charges


def partition(costs, reserve):
    frozen, ring = set(), deque()
    front = recent = 0
    for event, size in costs.items():
        if not ring and front + size <= LIMIT - reserve:
            front += size
            frozen.add(event)
        else:
            assert 0 < size <= reserve
            while recent + size > reserve:
                recent -= costs[ring.popleft()]
            ring.append(event)
            recent += size
        assert front + recent <= LIMIT
    return frozen | set(ring), len(frozen), len(ring), front + recent


def compare(writer):
    if not __debug__:
        raise RuntimeError("Assertions are required")
    all_rows = capture(writer, False)
    tail = capture(writer, True)
    protected = {k for k, v in all_rows.items() if v}
    assert list(all_rows)[-256:] == list(tail) and all(tail.values())
    assert all(v == tail[k] for k, v in all_rows.items() if k in tail and v)
    costs = {k: v or tail[k] for k, v in all_rows.items()}
    used = sum(costs[k] for k in protected)
    assert 0 < used <= LIMIT and all(used + costs[k] > LIMIT for k in costs if k not in protected)
    result = dict(alerts=len(costs), protected=len(protected), refused=len(costs) - len(protected),
                  logical_bytes=used, same_pid_new_birth_reads=1, simulated=[],
                  parent_trials=[capture(writer, children=n) for n in (1, 2)])
    for reserve in (64, 128, 256):
        kept, first, last, size = partition(costs, reserve * 1024)
        result["simulated"].append(dict(reserve_KiB=reserve, frozen=first, recent=last,
                                        logical_bytes=size, previously_protected_lost=len(protected - kept),
                                        previously_refused_gained=len(kept - protected)))
    return result


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1]).resolve()), indent=2))
