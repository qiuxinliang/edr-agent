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


def capture(writer, tail):
    with tempfile.TemporaryDirectory(prefix="p0-flood-") as path:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        command = "--p0-script-tail-sample" if tail else "--p0-script-flood"
        subprocess.run([writer, command], cwd=path, env=env, stdout=subprocess.PIPE, check=True, timeout=120)
        db_path = Path(path) / "ps4104-cache.db"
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
                WHERE p.process_creation_filetime_100ns='133000000000000111' ORDER BY p.event_time_ns
            """, (b"EDR:P0:CAS:1",)):
                assert t not in charges
                # The profile deliberately uses distinct payloads. A shared
                # object in this workload would invalidate additive costing.
                charges[t] = size + objects.pop(k) if k is not None else size
            assert len(charges) == (256 if tail else 1056)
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
                  logical_bytes=used, same_pid_new_birth_reads=1, simulated=[])
    for reserve in (64, 128, 256):
        kept, first, last, size = partition(costs, reserve * 1024)
        result["simulated"].append(dict(reserve_KiB=reserve, frozen=first, recent=last,
                                        logical_bytes=size, previously_protected_lost=len(protected - kept),
                                        previously_refused_gained=len(kept - protected)))
    return result


if __name__ == "__main__":
    print(json.dumps(compare(Path(sys.argv[1]).resolve()), indent=2))
