"""P04: distinguish a case reference, a retained preview and a case-only read.

All databases are created by the fixture in private temporary directories.
Only sweep0/sweep exercise the Agent's real 24 h event-time cleanup. The SQL
comparison below models excluding exact committed rows without copying text.
It is not a production cleanup hook or a new authorization mechanism.
"""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

from run_ordinary_history_scope_trial import fields


NS = 10**9
SUBJECT = ("t", "ep", 42, str(2**64 - 1), "133700000000000001")
BASE = "ingress.db"
HISTORY = BASE + ".ordinary-history"
PRE = [f"history-{i:03}" for i in range(52, 112)]
POST = ["history-700", "protected", "protected"]
SUPPLEMENTED = PRE + ["e"] + POST + ["late-script"]
CLAIM_TABLE = """CREATE TABLE trial_claim(
    row_id INTEGER, owner TEXT, seq INTEGER, PRIMARY KEY(row_id,owner)) WITHOUT ROWID"""
EXCLUDE_CLAIMS = """ AND NOT EXISTS (
    SELECT 1 FROM trial_claim h WHERE h.row_id=ordinary_events.id AND h.seq=ordinary_events.host_seq)"""


def phase(exe, work, name, t):
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_")}
    env.update(EDR_EVIDENCE_CONTEXT_WINDOW_S="60", EDR_TEST_HISTORY_SEGMENTS="0")
    result = subprocess.run([exe, "--history-trial-hold", name, str(t)], cwd=work,
                            env=env, capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"{name} failed ({result.returncode}): {result.stderr[-450:]}")
    prefix = "hold_" + {"sweep0": "sweep", "post_late": "post", "post_unverified": "post"}.get(name, name)
    line, = [s for s in result.stdout.splitlines() if s.startswith(prefix + " ")]
    return fields(line)


def database(work, name, mode="ro"):
    return closing(sqlite3.connect((work / name).as_uri() + "?mode=" + mode, uri=True, timeout=2))


def candidate_id(source):
    # Canonical P0 ID for this fixture's endpoint, tenant and source event.
    parts = (b"edr-local-evidence-candidate-v3", b"ep", b"t", b"source-event", source.encode("ascii"))
    digest = hashlib.sha256(b"".join(len(p).to_bytes(4, "little") + p for p in parts)).hexdigest()
    return "p0-ep-e-" + digest


def owner(work, t):
    candidate = candidate_id("e")
    with database(work, BASE) as db:
        row, = db.execute("""
            SELECT c.context_post_until_ns,c.context_window_protect_until_active_ms,
                   c.alert_context_protect_until_active_ms,a.manifest_json
            FROM p0_candidates c JOIN artifacts a USING(candidate_id,endpoint_id,tenant_id)
            WHERE c.candidate_id=? AND c.tenant_id=? AND c.endpoint_id=? AND c.pid=?
              AND c.process_start_key=? AND c.process_creation_filetime_100ns=?
              AND c.event_time_ns=? AND c.local_retention_state='retained'
              AND a.artifact_type='p0_context_bundle' AND a.upload_status='local_manifest'
              AND a.artifact_id=c.candidate_id||':p0_context_bundle:candidate'
            """, (candidate, *SUBJECT, t))
    bundle = json.loads(row[3])
    assert bundle["schema"] == "p0_context_bundle.v1" and bundle["candidate_id"] == candidate
    assert (bundle["endpoint_id"], bundle["pid"], bundle["process_start_key"],
            bundle["process_creation_filetime_100ns"]) == SUBJECT[1:]
    assert (bundle["source_event_id"], bundle["event_time_ns"], bundle["pre_window_s"]) == ("e", t, 60)
    assert bundle["post_until_ns"] == row[0] == t + 60 * NS and min(row[1:3]) > 0
    return candidate, row[:3], len(bundle["context"])


def post_facts(work, t, candidate, verified):
    with database(work, BASE) as db:
        state, reason = db.execute("""
            SELECT context_window_state,context_window_gap_reason
            FROM p0_candidates WHERE candidate_id=?""", (candidate,)).fetchone()
        facts = db.execute("""
            SELECT json_extract(f.manifest_template_json,'$.source_event_id'),
                   json_extract(f.manifest_template_json,'$.event_time_ns')-?
            FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key
            JOIN context_fact_keys k ON k.id=r.fact_key JOIN context_facts f ON f.fact_id=k.fact_id
            WHERE c.candidate_id=? AND json_extract(f.manifest_template_json,'$.schema')='p0_post_context_event.v1'
            ORDER BY 2""", (t, candidate)).fetchall()
    if verified:
        assert facts == [("history-700", NS), ("protected", 2 * NS)], facts
    else:
        assert not facts and state == "interrupted" and reason == "live_generation_unverified", (state, reason, facts)
    return dict(state=state, reason=reason, facts=len(facts))


def measure(work, base=BASE):
    history = base + ".ordinary-history"
    with database(work, history) as db:
        pages, free, size = (db.execute("PRAGMA " + k).fetchone()[0]
                             for k in ("page_count", "freelist_count", "page_size"))
        rows, = db.execute("SELECT count(*) FROM ordinary_events").fetchone()
    # Count allocated blocks after close, including auxiliary files if present.
    files = {p.name: p.stat().st_blocks * 512 for p in work.glob(base + "*")}
    return dict(rows=rows, allocated=sum(files.values()), live_pages=pages - free,
                page_bytes=size, reusable=free * size,
                wal_shm=sum(v for k, v in files.items() if k.endswith(("-wal", "-shm"))),
                history=sum(v for k, v in files.items() if k.startswith(history)))


def mark(work, t, candidate, post=False, late=False):
    # Record exact membership once, after the corresponding native commit.
    # The early set cannot grow when an event with a backdated time arrives.
    with database(work, HISTORY, "rw") as db, db:
        db.execute("BEGIN IMMEDIATE")
        if not post:
            db.execute(CLAIM_TABLE)
        trigger, = db.execute("""
            SELECT boot_id,agent_epoch,host_seq FROM ordinary_events
            WHERE tenant_id=? AND endpoint_id=? AND pid=? AND process_start_key=?
              AND process_creation_filetime_100ns=? AND source_event_id='e'
              AND first_ns=? AND last_ns=? AND event_type=11""", (*SUBJECT, t, t))
        assert trigger[2] == 897
        # The second pass includes late arrivals but never revises the
        # original set. Host sequence, not event time, separates the passes.
        predicate = "host_seq>?" if post else "host_seq<=?"
        times = (t - 60 * NS, t + 60 * NS if post else t)
        count = db.execute("""
            INSERT INTO trial_claim SELECT id,?,host_seq FROM ordinary_events
            WHERE tenant_id=? AND endpoint_id=? AND pid=? AND process_start_key=?
              AND process_creation_filetime_100ns=? AND boot_id=? AND agent_epoch=?
              AND coalesce_count=1 AND first_ns>=? AND last_ns<=? AND """ + predicate,
                           (candidate, *SUBJECT, *trigger[:2], *times, trigger[2])).rowcount
        assert count == (3 + late if post else 61)
        expected = SUPPLEMENTED if late else PRE + ["e"] + (POST if post else [])
        assert claimed(db, candidate) == expected, "wrong scope or lost a committed delivery"


def claimed(db, candidate):
    return [r[0] for r in db.execute("""
        SELECT e.source_event_id FROM trial_claim h
        JOIN ordinary_events e ON h.row_id=e.id AND h.seq=e.host_seq
        WHERE h.owner=? ORDER BY e.host_seq""", (candidate,))]


def model_sweep(work, cutoff, candidate, release=False):
    # Same strict last_ns boundary on both model arms. No clock, disk pressure,
    # anchor update or native retention receipt is simulated here.
    with database(work, HISTORY, "rw") as db, db:
        db.execute("BEGIN IMMEDIATE")
        if release:
            count = db.execute("DELETE FROM trial_claim WHERE owner=?", (candidate,)).rowcount
            assert count == len(SUPPLEMENTED)
        guard = EXCLUDE_CLAIMS if candidate else ""
        removed = db.execute("DELETE FROM ordinary_events WHERE last_ns<?" + guard, (cutoff,)).rowcount
        if candidate:
            assert claimed(db, candidate) == ([] if release else SUPPLEMENTED)
        return removed


def checked_read(exe, work, t, expected, verified=True, late=False):
    row = phase(exe, work, "read", t)
    assert (row["scripts"], row["source"]) == expected, (row, expected)
    assert row["pages"] >= 1
    assert row["late"] == late and row["post"] == 4 * expected[1] and row["unknown"] == 1
    assert (row["network"], row["port"]) == ((1, 51700) if verified else (0, 0))
    return row


def run(exe, mode, t):
    with tempfile.TemporaryDirectory(prefix="p04-hold-") as tmp:
        work = Path(tmp)
        seed = phase(exe, work, "seed", t)
        assert (seed["stored"], seed["target"]) == (896, 112)
        initial = owner(work, t)
        candidate, _, frozen = initial
        hold = mode in ("references", "held")
        if hold:
            mark(work, t, candidate)
        model = mode in ("unheld", "held")
        verified = mode != "unverified"
        post = "post_late" if model else "post"
        phase(exe, work, post if verified else "post_unverified", t)
        assert initial == owner(work, t), "owner or protection deadline changed after restart"
        captured = post_facts(work, t, candidate, verified)
        if hold:
            mark(work, t, candidate, post=True, late=model)
        before = measure(work)
        assert before["rows"] == 900 + model
        report = dict(mode=mode, frozen=frozen, before=before, captured=captured)
        expected = (60, 1)
        if model:
            with database(work, HISTORY) as db:
                late, = db.execute("SELECT host_seq,first_ns FROM ordinary_events WHERE source_event_id='late-script'")
                assert late == (901, t - NS)
            report["removed"] = model_sweep(work, t + 4 * NS, candidate if hold else None)
            assert report["removed"] == before["rows"] - (len(SUPPLEMENTED) if hold else 0)
            expected = (60, 1) if hold else (0, 0)
        elif mode not in ("fresh", "unverified"):
            edge = mode == "edge"
            sweep = phase(exe, work, "sweep0" if edge else "sweep", t)
            assert sweep["added"] == 64 and sweep["kept"] == (4 if edge else 0)
            report["native_sweep"] = sweep
            expected = (0, int(edge))
            if hold:
                with database(work, HISTORY) as db:
                    report["dangling"] = db.execute("SELECT count(*) FROM trial_claim").fetchone()[0]
                    assert report["dangling"] == 64 and not claimed(db, candidate)
        report["after"] = measure(work)
        report["read"] = checked_read(exe, work, t, expected, verified=verified, late=model and hold)
        report["unreported_loss"] = frozen < 60 and not report["read"]["truncated"]
        if mode == "held":
            # A second independently signed ordinary grant can have the same
            # generation and time range. Report visibility; do not require it.
            peer = phase(exe, work, "peer", t)
            assert (peer["scripts"], peer["late"], peer["source"]) in ((60, 1, 1), (0, 0, 0))
            report.update(peer=peer, visible_to_other_grant=bool(peer["scripts"]))
            assert model_sweep(work, t + 4 * NS, candidate, release=True) == len(SUPPLEMENTED)
            report["released"] = measure(work)
            assert report["released"]["rows"] == 0
            report["after_release"] = checked_read(exe, work, t, (0, 0))
        assert initial == owner(work, t), "read or cleanup changed P0 ownership"
        assert captured == post_facts(work, t, candidate, verified), "lost original alert evidence"
        return report


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    binary = args.exe.resolve(strict=True)
    trigger = time.time_ns()
    for case in ("fresh", "unverified", "edge", "expired", "references", "unheld", "held"):
        print(json.dumps(run(binary, case, trigger)), flush=True)
