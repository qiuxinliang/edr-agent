"""T22: model durable handoff with a real Agent writer in disposable databases.

Only this harness installs triggers and runs the recovery barrier. Native
ordinary cleanup, pressure eviction and platform grants are unchanged.
"""
import argparse
import json
import multiprocessing
import os
from pathlib import Path
import sqlite3
import tempfile
import time

from run_ordinary_history_hold_trial import CLAIM_TABLE, EXCLUDE_CLAIMS, NS, candidate_id, database
from run_ordinary_history_pair_trial import (
    BASE, CANDIDATE, EVENTS, HISTORY, INTERRUPTED, SCOPE, check_members,
    interrupt_writer, owners, phase, read,
)


# Record only the local incarnation and owner. The native freeze and final
# retirement transactions determine the obligation, never an external clock.
JOURNAL = """
CREATE TABLE trial_duty(slot INTEGER PRIMARY KEY, candidate TEXT NOT NULL, retired INTEGER NOT NULL CHECK(retired IN (0,1)));
CREATE TRIGGER trial_freeze AFTER UPDATE OF alert_context_protect_until_active_ms ON p0_candidates
WHEN NEW.type=40 AND OLD.alert_context_protect_until_active_ms=0 AND NEW.alert_context_protect_until_active_ms>0
BEGIN INSERT INTO trial_duty VALUES(NEW.id,NEW.candidate_id,0); END;
CREATE TRIGGER trial_release AFTER DELETE ON p0_candidates
WHEN OLD.type=40 AND OLD.local_retention_state='retirement_eligible'
BEGIN UPDATE trial_duty SET retired=1 WHERE slot=OLD.id AND candidate=OLD.candidate_id; END;
"""
PAIRING = "CREATE TABLE trial_pair(tag BLOB PRIMARY KEY) WITHOUT ROWID"


class Uncertain(Exception):
    """Preserve the original rows if the two stores cannot be reconciled."""


def seed(exe, work, t, model, pending=False):
    work.mkdir()
    assert phase(exe, work, "init", t) == [dict(owners="0")]
    if model:
        with database(work, BASE, "rw") as main:
            main.executescript(JOURNAL)
    stage = "seed_pending" if pending else "seed_prepared"
    result = dict(stored="3", owners="1") if pending else dict(stored="8", owners="2")
    assert phase(exe, work, stage, t) == [result]
    if model:
        # Pair only newly created files. A subsequent open must never create
        # missing storage or enroll a replacement database by name.
        tag = os.urandom(16)
        for name in (BASE, HISTORY):
            with database(work, name, "rw") as db, db:
                db.execute("BEGIN IMMEDIATE")
                db.execute(PAIRING)
                db.execute("INSERT INTO trial_pair VALUES(?)", (tag,))
                if name == HISTORY:
                    db.execute(CLAIM_TABLE)


def apply_duties(main, history, cutoff, hold_pending=False):
    left, right = (db.execute("SELECT tag FROM trial_pair").fetchall() for db in (main, history))
    if len(left) != 1 or left != right:
        raise Uncertain("wrong_pair")
    duties = main.execute("SELECT slot,candidate,retired FROM trial_duty").fetchall()
    live = main.execute("""
        SELECT p.id,p.candidate_id,p.tenant_id,p.endpoint_id,p.pid,p.process_start_key,
               p.process_creation_filetime_100ns,p.event_time_ns,p.context_post_until_ns,a.manifest_json
        FROM p0_candidates p LEFT JOIN artifacts a ON a.candidate_id=p.candidate_id AND
          a.tenant_id=p.tenant_id AND a.endpoint_id=p.endpoint_id AND a.artifact_type='p0_context_bundle'
          AND a.upload_status='local_manifest' AND a.artifact_id=p.candidate_id||':p0_context_bundle:candidate'
        WHERE p.type=40 AND p.alert_context_protect_until_active_ms>0 AND p.local_retention_state='retained'
        ORDER BY p.id""").fetchall()
    if sorted(row[:2] for row in live) != sorted((i, c) for i, c, retired in duties if not retired):
        raise Uncertain("owner_mismatch")
    # Slot is the AUTOINCREMENT id in this database, not a reusable source ID.
    authorized = {f"{i}:{candidate}" for i, candidate, _ in duties}
    if any(key not in authorized for key, in history.execute("SELECT DISTINCT owner FROM trial_claim")):
        raise Uncertain("release_unproven")
    pending = 0
    for slot, candidate, tenant, endpoint, pid, start, birth, at, end, raw in live:
        bundle = json.loads(raw) if raw else {}
        source, pre = bundle.get("source_event_id"), bundle.get("pre_window_s")
        if (bundle.get("schema") != "p0_context_bundle.v1" or bundle.get("type") != 40
                or not isinstance(source, str) or not source or candidate_id(source) != candidate
                or type(pre) is not int or not 30 <= pre <= 120 or not 0 < end - at <= 120 * NS
                or at <= pre * NS or not pid or not start or not birth or "0" in (start, birth)):
            raise Uncertain("invalid_scope")
        identity = ("candidate_id", "event_time_ns", "post_until_ns", "endpoint_id",
                    "pid", "process_start_key", "process_creation_filetime_100ns")
        if tuple(bundle.get(k) for k in identity) != (candidate, at, end, endpoint, pid, start, birth):
            raise Uncertain("bundle_mismatch")
        subject = tenant, endpoint, pid, start, birth
        begin = at - pre * NS
        anchors = history.execute("""
            SELECT boot_id,agent_epoch FROM ordinary_events
            WHERE tenant_id=? AND endpoint_id=? AND pid=? AND process_start_key=?
              AND process_creation_filetime_100ns=? AND source_event_id=? AND first_ns=? AND last_ns=?
              AND event_type=40 AND coalesce_count=1""", (*subject, source, at, at)).fetchall()
        if len(anchors) > 1:
            raise Uncertain("ambiguous_source")
        # A late ordinary delivery may carry a new boot or agent epoch. It
        # alone cannot disprove earlier evidence or establish a cross-boot link.
        possible = """SELECT id FROM ordinary_events
            WHERE tenant_id=? AND endpoint_id=? AND pid=? AND process_start_key=?
              AND process_creation_filetime_100ns=? AND event_type=40 AND last_ns>=? AND first_ns<=?"""
        bounds = (*subject, begin, end)
        mismatch = anchors and history.execute(
            possible + " AND (boot_id<>? OR agent_epoch<>?) LIMIT 1", (*bounds, *anchors[0])).fetchone()
        if not anchors or mismatch:
            if not hold_pending:
                raise Uncertain("scope_conflict" if mismatch else "source_missing")
            # Exempt possible rows only for this sweep. They acquire neither
            # new case membership nor an independent protection deadline.
            history.execute("CREATE TEMP TABLE IF NOT EXISTS pending(id INTEGER PRIMARY KEY)")
            history.execute("INSERT INTO pending " + possible + " ON CONFLICT(id) DO NOTHING", bounds)
            pending += 1
            continue
        history.execute("""
            INSERT INTO trial_claim SELECT id,?,host_seq FROM ordinary_events
            WHERE tenant_id=? AND endpoint_id=? AND pid=? AND process_start_key=?
              AND process_creation_filetime_100ns=? AND boot_id=? AND agent_epoch=?
              AND event_type=40 AND coalesce_count=1 AND first_ns>=? AND last_ns<=?
            ON CONFLICT(row_id,owner) DO NOTHING""",
                        (f"{slot}:{candidate}", *subject, *anchors[0], begin, end))
    if history.execute("""SELECT 1 FROM trial_claim c LEFT JOIN ordinary_events e
            ON e.id=c.row_id AND e.host_seq=c.seq WHERE e.id IS NULL LIMIT 1""").fetchone():
        raise Uncertain("broken_reference")
    for slot, candidate, retired in duties:
        if retired:
            history.execute("DELETE FROM trial_claim WHERE owner=?", (f"{slot}:{candidate}",))
    guard = EXCLUDE_CLAIMS + (" AND id NOT IN (SELECT id FROM pending)" if pending else "")
    removed = history.execute("DELETE FROM ordinary_events WHERE last_ns<?" + guard, (cutoff,)).rowcount
    return removed, pending


def recover(work, cutoff, stop=None, hold_pending=False):
    # Serialize both writers in one order. Commit the ordinary changes first,
    # acknowledge completed releases second. Replays require no caller-supplied
    # case list, expiry decision, query results or attempt counter.
    start = time.perf_counter_ns()
    cpu = time.process_time_ns()
    with database(work, BASE, "rw") as main, main, database(work, HISTORY, "rw") as history, history:
        main.execute("BEGIN IMMEDIATE")
        history.execute("BEGIN IMMEDIATE")
        removed, pending = apply_duties(main, history, cutoff, hold_pending)
        if stop == "before":
            assert multiprocessing.parent_process() and history.in_transaction and removed > 0
            os._exit(INTERRUPTED)
        history.commit()
        if stop == "after":
            assert multiprocessing.parent_process() and not history.in_transaction and removed > 0
            os._exit(INTERRUPTED)
        main.execute("DELETE FROM trial_duty WHERE retired=1")
        changes = main.total_changes + history.total_changes
    return dict(removed=removed, pending=pending, changes=changes, cpu_us=(time.process_time_ns() - cpu) // 1000,
                elapsed_us=(time.perf_counter_ns() - start) // 1000)


def rejected(reason, operation):
    try:
        operation()
    except Uncertain as error:
        assert str(error) == reason, error
    else:
        raise AssertionError(f"unverified cleanup proceeded: {reason}")


def fault_checks(work, cutoff, faults):
    # Each fault exists for one uncommitted transaction on this private copy.
    for reason, fault in faults:
        with database(work, BASE, "rw") as main, database(work, HISTORY, "rw") as history:
            main.execute("BEGIN IMMEDIATE")
            history.execute("BEGIN IMMEDIATE")
            assert main.execute(fault).rowcount == 1
            rejected(reason, lambda: apply_duties(main, history, cutoff, hold_pending=True))
            assert history.total_changes == 0
            main.rollback()
            history.rollback()


def pending_source(exe, root, t, cutoff):
    # The native alert has committed but the ordinary trigger has not arrived.
    # Compare unguarded TTL, stopping the entire sweep and deferring only
    # plausible rows. None may manufacture a trigger or issue case membership.
    for mode in ("control", "paused", "scoped"):
        work = root / ("pending_" + mode)
        model = mode != "control"
        seed(exe, work, t, model, pending=True)
        if mode == "scoped":
            result = recover(work, cutoff, hold_pending=True)
            assert (result["pending"], result["removed"]) == (1, 1)
            retry = recover(work, cutoff, hold_pending=True)
            assert (retry["pending"], retry["removed"]) == (1, 0)
        elif mode == "paused":
            rejected("source_missing", lambda: recover(work, cutoff))
        else:
            with database(work, HISTORY, "rw") as history, history:
                assert history.execute("DELETE FROM ordinary_events WHERE last_ns<?", (cutoff,)).rowcount == 3
        if model:
            rows = EVENTS[:2] + (["wrong-birth"] if mode == "paused" else [])
            check_members(work, "", rows)
        read(exe, work, t, "a", EVENTS[:2] if model else [], "pending", pending=True, cleanup=mode)
        if mode == "scoped":
            # The fixture advances wall time by 66 s between processes, so
            # their derived boot labels differ. This is not a machine reboot.
            assert phase(exe, work, "deliver", t) == [dict(stored="3", owners="1")]
            with database(work, HISTORY) as history:
                assert history.execute("SELECT COUNT(DISTINCT boot_id) FROM ordinary_events").fetchone() == (2,)
            rejected("scope_conflict", lambda: recover(work, cutoff))
            late = recover(work, cutoff, hold_pending=True)
            assert (late["pending"], late["removed"]) == (1, 0)
            check_members(work, "", EVENTS[:3])
            read(exe, work, t, "a", EVENTS[:3], "late_conflict", pending=True, recovery=late)


def run(exe, root):
    t = time.time_ns() - 26 * 3600 * NS
    cutoff = t + 46 * NS
    control, work = root / "control", root / "recovery"
    shared = {}
    for arm in (control, work):
        seed(exe, arm, t, arm == work)
        shared[arm] = owners(arm, t, "ab")
        read(exe, arm, t, "ab", EVENTS, "seed")
    with database(work, BASE) as main:
        slots = dict(main.execute("SELECT candidate,slot FROM trial_duty WHERE retired=0"))
        assert set(slots) == set(CANDIDATE.values())
        identities = {k: f"{slots[v]}:{v}" for k, v in CANDIDATE.items()}

    with database(control, HISTORY, "rw") as history, history:
        assert history.execute("DELETE FROM ordinary_events WHERE last_ns<?", (cutoff,)).rowcount == 8

    fault_checks(work, cutoff, [
        ("wrong_pair", "UPDATE trial_pair SET tag=randomblob(16)"),
        ("invalid_scope", """UPDATE artifacts SET manifest_json=json_set(manifest_json,'$.pre_window_s',1)
                             WHERE json_extract(manifest_json,'$.source_event_id')='source-a'"""),
    ])
    with database(work, BASE, "rw") as busy:
        busy.execute("BEGIN IMMEDIATE")
        try:
            recover(work, cutoff)
        except sqlite3.OperationalError as error:
            assert "locked" in str(error), error
        else:
            raise AssertionError("recovery proceeded without exclusive writer access")
    initial = EVENTS[:-1] + ["wrong-birth", "b-only"]
    check_members(work, "", initial, identities)
    # The first recovery interrupted before its commit must preserve even
    # the unrelated row. No half-written membership may survive.
    interrupt_writer(recover, work, cutoff, "before")
    check_members(work, "", initial, identities)
    pending_source(exe, root, t, cutoff)
    # The pending owner is created later than the main pair, after the busy
    # probe. Age the real monotonic window from the last fixture, not the first.
    ready = time.monotonic() + 30.1

    for stage, key, active, expected, removed in (
        ("first_open", None, "ab", EVENTS, 1),
        ("after_a", "a", "b", SCOPE["b"], 1),
        ("after_b", "b", "", [], 0),
    ):
        if key:
            time.sleep(max(0, ready - time.monotonic()))
            for arm in (control, work):
                assert phase(exe, arm, "retire_" + key, t) == [dict(owner=key, remaining=str(len(active)))]
            with database(work, BASE) as main:
                assert main.execute("SELECT candidate FROM trial_duty WHERE retired=1").fetchall() == [(CANDIDATE[key],)]
            if key == "a":
                fault_checks(work, cutoff, [
                    ("owner_mismatch", "UPDATE trial_duty SET retired=1 WHERE retired=0"),
                    ("release_unproven", "DELETE FROM trial_duty WHERE retired=1"),
                    ("release_unproven", "UPDATE trial_duty SET candidate='other' WHERE retired=1"),
                ])
                interrupt_writer(recover, work, cutoff, "before")
                check_members(work, "ab", EVENTS, identities)
            else:
                interrupt_writer(recover, work, cutoff, "after")
                check_members(work, "", [], identities)
                with database(work, BASE) as main:
                    assert main.execute("SELECT candidate,retired FROM trial_duty").fetchall() == [(CANDIDATE[key], 1)]

        # This is the first normal entry after each abrupt exit. It receives
        # only the database directory and the ordinary event cutoff.
        first = recover(work, cutoff)
        assert first["removed"] == removed
        assert first["changes"] == {"first_open": 13, "after_a": 8, "after_b": 1}[stage]
        check_members(work, active, expected, identities)
        with database(work, BASE) as main:
            assert main.execute("SELECT candidate,retired FROM trial_duty ORDER BY slot").fetchall() == [
                (CANDIDATE[k], 0) for k in active]
        for arm in (control, work):
            assert owners(arm, t, active) == (shared[arm] if active else set())
        read(exe, control, t, active, [], stage)
        read(exe, work, t, active, expected, stage, recovery=first)
        retry = recover(work, cutoff)
        assert retry["changes"] == retry["removed"] == 0
        check_members(work, active, expected, identities)
        assert owners(work, t, active) == (shared[work] if active else set())
        read(exe, work, t, active, expected, stage + "_reopen", recovery=retry)

    # A missing or conflicting source cannot create a perpetual hold. Exercise
    # the actual end of the sole owner's protection before sweeping again.
    stale = root / "pending_scoped"
    assert phase(exe, stale, "retire_pending", t) == [dict(owner="a", remaining="0")]
    assert not owners(stale, t, "")
    release = recover(stale, cutoff, hold_pending=True)
    assert (release["removed"], release["pending"]) == (3, 0)
    check_members(stale, "", [])
    assert recover(stale, cutoff, hold_pending=True)["changes"] == 0
    read(exe, stale, t, "", [], "late_released", recovery=release)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="script-recovery-") as directory:
        run(args.exe.resolve(strict=True), Path(directory))
