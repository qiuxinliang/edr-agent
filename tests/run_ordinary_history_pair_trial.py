"""T22: compare two committed script owners with independently signed history.

The Agent retires its real P0 owners. Compare native cleanup separately from
two SQL sweeps on matched inputs. No production storage or grants are changed.
"""
import argparse
import json
import multiprocessing
import os
from pathlib import Path
import subprocess
import tempfile
import time

from run_ordinary_history_hold_trial import (
    CLAIM_TABLE, EXCLUDE_CLAIMS, NS, SUBJECT, candidate_id, claimed, database, measure,
)


BASE = "pair.db"
HISTORY = BASE + ".ordinary-history"
ANCHOR = {"a": 0, "b": 15}
CANDIDATE = {k: candidate_id("source-" + k) for k in ANCHOR}
EVENTS = ["a-only", "both-pre", "source-a", "between", "source-b", "shared", "b-only"]
SCOPE = {"a": EVENTS[:-1], "b": EVENTS[1:]}
PRE = {"a": [-10, -20], "b": [10, 0, -10]}
POST = {"a": ["between", "source-b", "shared"], "b": ["shared", "b-only"]}
POST_OFFSET = {"between": 10, "source-b": 15, "shared": 20, "b-only": 35}
INTERRUPTED = 81


def phase(exe, work, name, t):
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    env["EDR_TEST_HISTORY_SEGMENTS"] = "0"
    result = subprocess.run([exe, "--history-trial-pair", name, str(t)], cwd=work,
                            env=env, capture_output=True, text=True, timeout=15)
    if result.returncode:
        raise RuntimeError(f"{work.name}/{name} failed ({result.returncode}): {result.stderr[-420:]}")
    tag = "retire" if name.startswith("retire_") else {"read_pending": "read", "seed_prepared": "seed"}.get(name, name)
    return [dict(field.split("=", 1) for field in line.split()[1:])
            for line in result.stdout.splitlines() if line.startswith("pair_" + tag + " ")]


def owners(work, t, active):
    """Check the original case identity, cutoff, pre-timeline and shared post fact."""
    with database(work, BASE) as db:
        rows = db.execute("""
            SELECT c.candidate_id,c.event_time_ns,c.context_window_protect_until_active_ms,
                   c.alert_context_protect_until_active_ms,c.context_post_until_ns,a.manifest_json
            FROM p0_candidates c JOIN artifacts a USING(candidate_id,tenant_id,endpoint_id)
            WHERE c.tenant_id=? AND c.endpoint_id=? AND c.pid=? AND c.process_start_key=?
              AND c.process_creation_filetime_100ns=? AND c.local_retention_state='retained'
              AND c.type=40 AND a.artifact_type='p0_context_bundle' AND a.upload_status='local_manifest'
              AND a.artifact_id=c.candidate_id||':p0_context_bundle:candidate'
            ORDER BY c.event_time_ns""", SUBJECT).fetchall()
        assert [row[0] for row in rows] == [CANDIDATE[k] for k in active]
        shared = set()
        for k, (candidate, at, floor, protect, end, raw) in zip(active, rows):
            bundle = json.loads(raw)
            assert at == t + ANCHOR[k] * NS and end == at + 30 * NS
            assert (floor, protect) == (30000 + ANCHOR[k] * 1000, 90000000 + ANCHOR[k] * 1000)
            assert bundle["candidate_id"] == candidate and bundle["source_event_id"] == "source-" + k
            assert bundle["event_time_ns"] == at and bundle["pre_window_s"] == 30
            assert [e["event_time_ns"] for e in bundle["context"]] == [t + s * NS for s in PRE[k]]
            assert all((e["type"], e["pid"], e["process_start_key"], e["process_creation_filetime_100ns"])
                       == (40, *SUBJECT[2:]) for e in bundle["context"])
            facts = db.execute("""
                SELECT f.fact_id,f.manifest_template_json
                FROM context_reference_projection r JOIN context_facts f USING(fact_id)
                WHERE r.candidate_id=? AND json_extract(f.manifest_template_json,'$.schema')='p0_post_context_event.v1'
                ORDER BY json_extract(f.manifest_template_json,'$.event_time_ns')""", (candidate,)).fetchall()
            assert len(facts) == len(POST[k])
            for (fact_id, template), event in zip(facts, POST[k]):
                item = json.loads(template)
                assert item["source_event_id"] == event and item["event_time_ns"] == t + POST_OFFSET[event] * NS
                assert (item["type"], item["pid"], item["process_start_key"],
                        item["process_creation_filetime_100ns"]) == (40, *SUBJECT[2:])
                if event == "shared":
                    shared.add(fact_id)
        assert len(shared) == bool(active)
        if not active:
            for table in ("p0_candidates", "artifacts", "context_facts",
                          "context_reference_projection", "context_retirement_progress"):
                assert db.execute("SELECT count(*) FROM " + table).fetchone() == (0,), table
    return shared


def claim_both(work, t):
    # Exact row membership is taken after both commits. No key or preview
    # leaves ordinary storage. Test the cost of references and shared rows.
    with database(work, HISTORY, "rw") as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute(CLAIM_TABLE)
        for k, candidate in CANDIDATE.items():
            at = t + ANCHOR[k] * NS
            count = db.execute("""
                INSERT INTO trial_claim
                SELECT e.id,?,e.host_seq FROM ordinary_events source JOIN ordinary_events e
                  USING(tenant_id,endpoint_id,pid,process_start_key,process_creation_filetime_100ns,boot_id,agent_epoch)
                WHERE source.tenant_id=? AND source.endpoint_id=? AND source.pid=?
                  AND source.process_start_key=? AND source.process_creation_filetime_100ns=?
                  AND source.first_ns=? AND source.source_event_id=? AND source.event_type=40
                  AND e.event_type=40 AND e.coalesce_count=1 AND e.first_ns BETWEEN ? AND ?
                """, (candidate, *SUBJECT, at, "source-" + k, at - 30 * NS, at + 30 * NS)).rowcount
            assert count == 6 and claimed(db, candidate) == SCOPE[k]
        assert db.execute("SELECT count(*),count(DISTINCT row_id) FROM trial_claim").fetchone() == (12, 7)


def check_members(work, active, expected, identities=CANDIDATE):
    with database(work, HISTORY) as db:
        count, = db.execute("SELECT count(*) FROM trial_claim").fetchone()
        assert count == 6 * len(active)
        for k, candidate in identities.items():
            assert claimed(db, candidate) == (SCOPE[k] if k in active else [])
        events = db.execute("SELECT source_event_id FROM ordinary_events ORDER BY host_seq")
        assert [row[0] for row in events] == expected


def sweep_model(work, t, retire=None, stop=None):
    # Stop between deletion and commit to ensure the original rows and
    # memberships are recovered together in this one test database.
    with database(work, HISTORY, "rw") as db, db:
        db.execute("BEGIN IMMEDIATE")
        if retire:
            count = db.execute("DELETE FROM trial_claim WHERE owner=?", (CANDIDATE[retire],)).rowcount
            assert count == 6
        guard = EXCLUDE_CLAIMS if work.name == "claims" else ""
        removed = db.execute("DELETE FROM ordinary_events WHERE last_ns<?" + guard, (t + 46 * NS,)).rowcount
        expected = 6 if retire == "b" else 1
        assert removed == (expected if guard else 8)
        if stop == "rollback":
            db.rollback()
        elif stop == "interrupt":
            # Exit only the spawned test writer, without rollback or close.
            assert multiprocessing.parent_process() is not None and db.in_transaction
            assert retire == "a" and not claimed(db, CANDIDATE["a"])
            assert claimed(db, CANDIDATE["b"]) == SCOPE["b"]
            assert db.execute("SELECT count(*) FROM ordinary_events").fetchone() == (6,)
            os._exit(INTERRUPTED)


def interrupt_writer(target, *args):
    writer = multiprocessing.get_context("spawn").Process(target=target, args=args)
    writer.start()
    writer.join(timeout=10)
    if writer.is_alive():
        writer.kill()
        writer.join(timeout=3)
        raise TimeoutError("temporary claim writer did not reach the requested interruption")
    assert writer.exitcode == INTERRUPTED, writer.exitcode
    writer.close()


def read(exe, work, t, active, expected, stage, pending=False, **metrics):
    results = phase(exe, work, "read_pending" if pending else "read", t)
    windows, ordinary = results[::2], results[1::2]
    scopes = "a" if pending else "ab"
    assert len(windows) == len(ordinary) == len(scopes)
    for k, window, r in zip(scopes, windows, ordinary):
        assert window["owner"] == r["owner"] == "alert-" + k
        assert window["alert_window_coverage"] == ("retained_window" if k in active else "owner_unavailable")
        ids = [] if r["ids"] == "-" else r["ids"].split(",")
        assert int(r["rows"]) == len(ids) and ids == [x for x in SCOPE[k] if x in expected], r
        r["result_bytes"] = int(r["result_bytes"])
        r["absence_is_evidence"] = False  # asserted on the actual receipt by history_v2_run
    print(json.dumps(dict(arm=work.name, stage=stage, active=list(active),
                          network_windows=windows, ordinary=ordinary, space=measure(work, BASE), **metrics)), flush=True)


def run(exe, root):
    # Keep grant times real. Only the synthetic event, recovery and owner
    # clocks move. A and B start 15 s apart with independent 30 s windows.
    t = time.time_ns() - 26 * 3600 * NS
    arms = [root / name for name in ("native", "control", "claims")]
    shared = {}
    for work in arms:
        work.mkdir()
        assert phase(exe, work, "seed", t) == [dict(stored="8", owners="2")]
        shared[work] = owners(work, t, "ab")
    ready = time.monotonic() + 30.1
    for work in arms:
        read(exe, work, t, "ab", EVENTS, "seed")
        if work.name == "native":
            assert phase(exe, work, "sweep", t) == [dict(before="8", kept="0", added="64")]
            expected = []
        elif work.name == "control":
            sweep_model(work, t)
            expected = []
        else:
            claim_both(work, t)
            sweep_model(work, t)
            check_members(work, "ab", EVENTS)
            expected = EVENTS
        assert owners(work, t, "ab") == shared[work]
        read(exe, work, t, "ab", expected, "expired")
    # Window age also uses actual monotonic time. Share the wait across arms.
    time.sleep(max(0, ready - time.monotonic()))
    for k, active in (("a", "b"), ("b", "")):
        for work in arms:
            assert phase(exe, work, "retire_" + k, t) == [dict(owner=k, remaining=str(len(active)))]
            assert owners(work, t, active) == (shared[work] if active else set())
            expected = []
            if work.name == "claims":
                if k == "a":
                    sweep_model(work, t, k, stop="rollback")
                    check_members(work, "ab", EVENTS)
                    read(exe, work, t, active, EVENTS, "rollback")
                    interrupt_writer(sweep_model, work, t, "a", "interrupt")
                    check_members(work, "ab", EVENTS)
                    read(exe, work, t, active, EVENTS, "interrupted")
                sweep_model(work, t, k)
                expected = SCOPE["b"] if active else []
                check_members(work, active, expected)
            read(exe, work, t, active, expected, "released_" + k)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="script-pair-") as directory:
        run(args.exe.resolve(strict=True), Path(directory))
