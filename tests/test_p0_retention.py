"""T19 cutoff probe. Only the --require-* modes assert recovery.

The default and --replay-counterexample reproduce b4bf4b5d's lost bound.
--page-cap uses a long image path and a one-page margin, without a trigger.
--compare-frames compares the same committed owner and actual consumer output
with and without a checked Zstd frame, including the 1-page pressure case.
--framed runs the forced failure and control with the test frame writer.
--require-burst-recovery compares all six facts to a successful TEXT run after
the first TEXT owner fails. Use a Zstd-capable executable to hash the owners.
--require-stress-recovery checks two overlapping failures, exact replays and
33 distinct post facts. It stops before delivery and uses targeted port reads.
Recovery must retain both original facts before promotion or replay. Each process
uses a real encrypted rule bundle, queue and cache. Only the external receiver,
clock and generation check are test inputs. No platform ACK is claimed.
"""
from contextlib import closing
from pathlib import Path
import argparse
from copy import copy
import hashlib
import json
import os
import sqlite3
import subprocess
import tempfile
import time


def probe(args, directory, deferred, tight, t, alternate=False, *,
          profile=None, framed=False, burst_pages=None):
    frozen = pending = None
    first_tick = None
    port = 51841 if alternate else 51741
    original = [(port, "pre", -1), (port + 1, "post", 2)]
    missing_tail = burst_pages and not tight and not deferred and burst_pages < (3 if framed else 4)
    if burst_pages:
        original = original[:1] + [(51900 + i, "post", i) for i in range(4 if missing_tail else 5)]
    full = tight and not (args.page_cap and framed)
    receipts, manifests, stored, pages = [], [], [], []
    lost = full and not args.require_recovery
    cutoff = 120 if lost else 30
    for step in ("start", "promote", "finish"):
        start, finish = step == "start", step == "finish"
        env = dict(os.environ, EDR_P0_PURPOSE_ARCHIVE_BASE=str(directory / "rules"),
                   EDR_EVIDENCE_CONTEXT_WINDOW_S="30" if start else "120")
        env.pop("EDR_TEST_T19_STRESS", None)
        env.pop("EDR_TEST_T19_PROFILE", None)
        if profile:
            env["EDR_TEST_T19_PROFILE"] = profile
        env.pop("EDR_TEST_T19_BURST_PAGES", None)
        if burst_pages:
            env["EDR_TEST_T19_BURST_PAGES"] = str(burst_pages)
        for key, enabled in (("EDR_TEST_T19_PAGE_CAP", args.page_cap),
                             ("EDR_TEST_T19_FRAME", framed),
                             ("EDR_TEST_T19_OTHER_PORTS", start and alternate)):
            env.pop(key, None)
            if enabled:
                env[key] = "1"
        process = subprocess.run(
            [args.exe, "--p0-retention", step, str(deferred), str(tight), str(t)],
            cwd=directory, env=env,
            check=True, timeout=15, stdout=subprocess.PIPE, text=True)
        phases = []
        reopened_floors = None
        for line in process.stdout.splitlines():
            if line.startswith("FIRST_TICK "):
                assert start
                first_tick = int(line.split()[1])
                continue
            if line.startswith("FLOORS "):
                assert step == "promote"
                reopened_floors = tuple(map(int, line.split()[1:]))
                continue
            if line.startswith("OWNER "):
                _, size, length, digest = line.split()
                manifests.append((int(length), digest))
                stored.append(int(size))
                continue
            if not line.startswith("WINDOW "):
                continue
            _, name, raw = line.split(" ", 2)
            phases.append(name)
            result = json.loads(raw)
            receipts.append((name, result))
            assert not result["output_truncated"] and not result["scan_limited"]
            assert all(all(row[key] == result["scope"][key] for key in
                           ("pid", "process_start_key", "process_creation_filetime_100ns"))
                       for row in result["rows"])
            rows = [(row["remote_port"], row["phase"], int(row["event_time_ns"]) - t)
                    for row in result["rows"]]
            if (full and start) or (lost and name in ("reopened", "poll")):
                assert not rows and result["coverage"] == "owner_unavailable"
                assert "owner_unavailable" in result["gap_reasons"]
                continue
            assert result["coverage"] == "retained_window" and "unknown" in result["gap_reasons"], (
                name, deferred, full, result["coverage"], result["gap_reasons"])
            expected = original if not lost else [] if name == "redelivery" else [(51744, "post", 46)]
            want = [(p, phase, seconds * 10**9) for p, phase, seconds in expected]
            if burst_pages:
                # Post references are returned in artifact-ID order. The full
                # frame-vs-text comparison also checks the original order.
                assert sorted(rows) == sorted(want), (name, rows)
            else:
                assert rows == want, (name, rows)
            span = cutoff * 10**9
            assert int(result["window_from_ns"]) == t - span
            assert int(result["window_until_ns"]) == t + span
            if not start:
                detail = "live_generation_unverified" if finish else "activation_gap" if lost else "service_restart_gap"
                allowed = {detail, "restart_after_window"} if full and args.require_recovery else {detail}
                assert result["window_gap_detail"] in allowed, (name, result["window_gap_detail"])
        if step == "promote":
            # The original b4bf4b5d executable has no before-poll observation.
            if args.require_recovery or args.page_cap or framed or "reopened" in phases:
                assert phases == ["reopened", "poll", "redelivery", step]
                assert first_tick == 1750
                original_floors = (first_tick + 30000, 0 if deferred else first_tick + 86400000)
                assert reopened_floors == ((0, 0) if lost else original_floors), reopened_floors
            else:
                assert phases == ["poll", "redelivery", step]
        else:
            assert phases == [step]
        with closing(sqlite3.connect(directory / "t19-queue.db")) as db:
            frames = db.execute("SELECT payload FROM event_queue WHERE status='pending'").fetchall()
            assert db.execute("SELECT count(*) FROM event_queue").fetchone()[0] == len(frames)
            assert len(frames) == int(not finish and not (start and deferred))
            if frames:
                assert not pending or pending == frames[0][0]
                pending = frames[0][0]
            states = db.execute("SELECT state FROM p0_deferred_match").fetchall()
            assert states == ([("pending" if start else "completed",)] if deferred else [])
            assert not db.execute("SELECT count(*) FROM enforcement_terminal_journal").fetchone()[0]
        with closing(sqlite3.connect(directory / "t19-cache.db")) as db:
            pages.append(db.execute("PRAGMA page_count").fetchone()[0])
            if burst_pages and not (start and full):
                for table in ("context_facts", "context_reference_projection"):
                    assert db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == len(original) - deferred
            owners = db.execute("SELECT candidate_id,context_window_protect_until_active_ms,"
                                "alert_context_protect_until_active_ms FROM p0_candidates").fetchall()
            if start and full:
                assert not owners
                for table in ("artifacts", "context_candidates", "context_facts",
                              "context_reference_projection"):
                    assert not db.execute(f"SELECT count(*) FROM {table}").fetchone()[0], table
                if db.execute("SELECT 1 FROM sqlite_master WHERE name='evidence_anchor'").fetchone():
                    assert not db.execute("SELECT count(*) FROM evidence_anchor").fetchone()[0]
                continue
            owner, = owners
            if first_tick is not None:
                # Opening the case alone did not prove that its chain survived.
                epoch, seq, chain = db.execute("SELECT agent_epoch,committed_seq,chain_sha256 "
                                               "FROM evidence_anchor WHERE id=1").fetchone()
                step_input = f"{'0' * 64}:{epoch}:1:{owner[0]}".encode()
                assert seq == 1 and chain == hashlib.sha256(step_input).hexdigest(), step
            assert not frozen or frozen == owner
            frozen = owner
            _, window, parent = owner
            assert window > 0
            if first_tick is not None and not lost:
                assert window == first_tick + 30000, (step, window)
                assert parent == (0 if deferred else first_tick + 86400000), (step, parent)
            if deferred:
                assert parent == 0
            else:
                # Both floors start at the same durable active clock reading.
                assert parent - window == (86400 - cutoff) * 1000
    if framed:
        assert len(manifests) == (2 if full else 3)
    inputs = f"{port}/51900..51904" if burst_pages else f"{port}/{port+1}"
    print(f"T19 deferred={deferred} full={int(full)} first_errors={full*(2-deferred)} "
          f"poll_owner={int(not lost)} cutoff={cutoff}s T+46={int(lost)} "
          f"inputs={inputs} delivery=1 action=0 "
          f"{'BLOCK missing T+4 ' if missing_tail else ''}"
          f"{'BLOCK original cutoff lost' if lost else 'original cutoff retained'}", flush=True)
    return pending, receipts, manifests, stored, pages


def require_repeated_full(exe):
    """A second FULL on startup cannot silence observation until a third open."""
    for deferred, gap in ((0, None), (1, None), (0, "parent"), (1, "script")):
        with tempfile.TemporaryDirectory() as case:
            root = Path(case)
            cache = root / "t19-cache.db"
            t = time.time_ns()
            env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_TEST_T19_")}
            env.update(EDR_P0_PURPOSE_ARCHIVE_BASE=str(root / "rules"),
                       EDR_TEST_T19_PAGE_CAP="1", EDR_EVIDENCE_CONTEXT_WINDOW_S="30")

            def phase(step):
                p = subprocess.run([exe, "--p0-retention", step, str(deferred), "1", str(t)],
                                   cwd=root, check=True, timeout=15, env=env,
                                   text=True, stdout=subprocess.PIPE)
                return {line.split()[1]: json.loads(line.split(" ", 2)[2])
                        for line in p.stdout.splitlines() if line.startswith("WINDOW ")}

            assert phase("start")["start"]["coverage"] == "owner_unavailable"
            with closing(sqlite3.connect(cache)) as db:
                # The second process retains the ordinary 16 MiB startup ceiling.
                db.executescript("CREATE TABLE retry_growth(payload BLOB);"
                                 "CREATE TRIGGER retry_full BEFORE INSERT ON artifacts "
                                 "WHEN NEW.artifact_type='p0_context_bundle' BEGIN "
                                 "INSERT INTO retry_growth VALUES(zeroblob(17825792)); END;")
            env["EDR_EVIDENCE_CONTEXT_WINDOW_S"] = "120"
            if gap:
                env["EDR_TEST_T19_RETRY_GAP"] = gap
            assert phase("retry")["blocked"]["coverage"] == "owner_unavailable"
            with closing(sqlite3.connect(cache)) as db:
                assert not db.execute("SELECT * FROM retry_growth").fetchall()
                assert db.execute("SELECT missing FROM p0_pending_owner_v1").fetchall() == [(int(bool(gap)),)]
                assert not db.execute("SELECT count(*) FROM evidence_anchor").fetchone()[0]
                db.executescript("DROP TRIGGER retry_full; DROP TABLE retry_growth;")
            views = phase("promote")
            assert list(views) == ["reopened", "poll", "redelivery", "promote"]
            for name, view in views.items():
                assert view["coverage"] == "retained_window" and not view["output_truncated"]
                assert not view["scan_limited"] and int(view["window_until_ns"]) == t + 30 * 10**9
                assert "window_interrupted" in view["gap_reasons"]
                actual = [(row["remote_port"], int(row["event_time_ns"]) - t) for row in view["rows"]]
                assert sorted(actual) == [(51741, -10**9), (51742, 2 * 10**9),
                                          (51743, 3 * 10**9)], (name, actual)
            with closing(sqlite3.connect(cache)) as db:
                assert db.execute("SELECT committed_seq FROM evidence_anchor").fetchall() == [(1,)]
                assert db.execute("SELECT context_window_protect_until_active_ms, "
                                  "alert_context_protect_until_active_ms FROM p0_candidates").fetchall() == [
                                      (31750, 0 if deferred else 86401750)]
                reason, = db.execute("SELECT context_window_gap_reason FROM p0_candidates").fetchone()
                assert reason.startswith("activation_gap+") == bool(gap), reason
            print(f"T19 repeated FULL deferred={deferred} gap={gap} T+3 retained, other generation and T+46 excluded")


def require_pending_integrity(exe):
    """Tampering cannot create a fresh, wider window or destroy the first copy."""
    with tempfile.TemporaryDirectory() as case:
        root = Path(case)
        cache = root / "t19-cache.db"
        t = time.time_ns()
        env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_TEST_T19_")}
        env.update(EDR_P0_PURPOSE_ARCHIVE_BASE=str(root / "rules"),
                   EDR_EVIDENCE_CONTEXT_WINDOW_S="30")
        command = [exe, "--p0-retention", "start", "0", "1", str(t)]
        subprocess.run(command, cwd=root, check=True, timeout=15, env=env, stdout=subprocess.PIPE)
        with closing(sqlite3.connect(cache)) as db:
            owner, packet = db.execute("SELECT owner,packet FROM p0_pending_owner_v1").fetchone()
            assert 28 < len(packet) <= 4096
            assert b"inert.exe" not in packet and b"t19-trigger" not in packet
            damaged = packet[:-1] + bytes([packet[-1] ^ 1])
            db.execute("UPDATE p0_pending_owner_v1 SET packet=?", (damaged,))
            db.commit()
        # The targeted reader stops before opening the alert delivery queue.
        command[2] = "promote"
        env.update(EDR_TEST_T19_PAGE_CAP="1", EDR_TEST_T19_STRESS="replay",
                   EDR_EVIDENCE_CONTEXT_WINDOW_S="120")
        def read():
            p = subprocess.run(command, cwd=root, check=True, timeout=15, env=env,
                               text=True, stdout=subprocess.PIPE)
            return next(json.loads(line.split(" ", 2)[2]) for line in p.stdout.splitlines()
                        if line.startswith("WINDOW reopened "))
        failed = read()
        assert failed["coverage"] == "owner_unavailable" and not failed["rows"]
        with closing(sqlite3.connect(cache)) as db:
            assert db.execute("SELECT packet FROM p0_pending_owner_v1").fetchall() == [(damaged,)]
            assert not db.execute("SELECT count(*) FROM p0_candidates").fetchone()[0]
            assert not db.execute("SELECT count(*) FROM evidence_anchor").fetchone()[0]
            try:
                db.execute("INSERT INTO p0_candidates(candidate_id) VALUES(?)", (owner,))
            except sqlite3.IntegrityError as error:
                assert "first retention pending" in str(error)
            else:
                raise AssertionError("pending owner allowed a replacement")
            db.execute("UPDATE p0_pending_owner_v1 SET packet=?", (packet,))
            db.commit()
        restored = read()
        assert restored["coverage"] == "retained_window"
        assert [row["remote_port"] for row in restored["rows"]] == [51741, 51742]
        assert int(restored["window_until_ns"]) == t + 30 * 10**9
        with closing(sqlite3.connect(cache)) as db:
            assert not db.execute("SELECT 1 FROM sqlite_master WHERE name IN "
                                  "('p0_pending_owner_v1','p0_pending_owner_fence_v1')").fetchall()
        print("T19 tamper refused, original packet recovered, temporary schema released")


def require_burst_recovery(args):
    failures = []
    for deferred in (0, 1):
        for profile in ("repeated", "mixed", "varied"):
            timestamp = time.time_ns()
            with tempfile.TemporaryDirectory() as case:
                baseline = probe(args, Path(case), deferred, 0, timestamp, profile=profile, burst_pages=5)
            assert len(baseline[2]) == 3 and len(baseline[1]) == 6
            try:
                with tempfile.TemporaryDirectory() as case:
                    current = probe(args, Path(case), deferred, 1, timestamp, profile=profile, burst_pages=1)
                assert current[0] == baseline[0], "changed pending alert"
                assert current[1][1:] == baseline[1][1:], "changed post-reopen receipts"
                assert current[2] == baseline[2][1:], "changed owner manifest"
                print(f"burst recovered deferred={deferred} profile={profile} "
                      f"pages={baseline[4]}/{current[4]} facts=6 receipts=5", flush=True)
            except AssertionError as error:
                failures.append((deferred, profile, str(error)))
    if failures:
        raise AssertionError(f"burst recovery failed (deferred, profile, cause): {failures}")


def stress_case(exe, kind, deferred, tight, t):
    with tempfile.TemporaryDirectory() as temp:
        directory = Path(temp)
        env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_TEST_T19_")}
        env.update(EDR_TEST_T19_STRESS=kind, EDR_TEST_T19_PAGE_CAP="1",
                   EDR_P0_PURPOSE_ARCHIVE_BASE=str(directory / "rules"))
        queue = []
        for step, seconds in (("start", "30"), ("promote", "120")):
            env["EDR_EVIDENCE_CONTEXT_WINDOW_S"] = seconds
            result = subprocess.run([exe, "--p0-retention", step, str(deferred), str(tight), str(t)],
                                    cwd=directory, env=env, check=True, timeout=15,
                                    stdout=subprocess.PIPE, text=True)
            with closing(sqlite3.connect(directory / "t19-queue.db")) as db:
                pending = db.execute("SELECT payload FROM event_queue WHERE status='pending' "
                                     "ORDER BY payload").fetchall()
                states = db.execute("SELECT state FROM p0_deferred_match ORDER BY state").fetchall()
                assert not db.execute("SELECT count(*) FROM enforcement_terminal_journal").fetchone()[0]
                assert db.execute("SELECT count(*) FROM event_queue").fetchone()[0] == len(pending)
                count = 2 if kind == "pair" else 1
                promoted = int(deferred and kind == "pair" and step == "promote")
                assert len(pending) == (promoted if deferred else count)
                assert states == [("completed",)] * promoted + [("pending",)] * (deferred * count - promoted)
                queue.append((pending, states))
        with closing(sqlite3.connect(directory / "t19-cache.db")) as db:
            owners = db.execute("SELECT candidate_id,context_window_protect_until_active_ms,"
                                "alert_context_protect_until_active_ms FROM p0_candidates "
                                "ORDER BY candidate_id").fetchall()
            anchors = db.execute("SELECT committed_seq,chain_sha256 FROM evidence_anchor").fetchall()
        views = []
        for line in result.stdout.splitlines():
            if line.startswith("WINDOW "):
                _, name, raw = line.split(" ", 2)
                views.append((name, json.loads(raw)))
        return views, queue, owners, anchors


def verify_stress_views(kind, views, t):
    second = 10**9
    if kind == "pair":
        a = [(51741, -1), (51742, 2)]
        b = [(51751, -1), (51752, 2)]
        expected = [("reopened", a), ("other_before", b), ("other_after", b), ("promote", a)]
    else:
        # General reads can run out of bytes. Require the narrow replies even
        # if the general read has returned exactly the expected row count.
        assert views and views[0][0] == "reopened"
        views = views[1:]
        indices = (0, 32) if kind == "replay" else range(33)
        expected = [("pre", [(51741, -1)])] + [("post", [(51900 + i, i // 2)]) for i in indices]
    assert [name for name, _ in views] == [name for name, _ in expected]
    for (phase, view), (_, facts) in zip(views, expected):
        scope = view["scope"]
        other = phase.startswith("other_")
        assert scope["pid"] == 9000 + int(other)
        assert scope["source_event_id"] == ("t19-other" if other else "t19-trigger")
        if kind != "pair":
            assert scope["remote_port"] == facts[0][0]
        assert not view["output_truncated"] and not view["scan_limited"]
        actual = [(row["remote_port"], row["phase"], int(row["event_time_ns"]) - t) for row in view["rows"]]
        want = [(p, "pre" if offset < 0 else "post", offset * second) for p, offset in facts]
        assert actual == want, (phase, view["coverage"], actual, want)
        assert all(row[k] == scope[k] for row in view["rows"] for k in
                   ("pid", "process_start_key", "process_creation_filetime_100ns"))
        assert view["coverage"] == "retained_window"
        assert int(view["window_from_ns"]) == t - 30 * second
        assert int(view["window_until_ns"]) == t + 30 * second


def require_stress_recovery(exe):
    failures = []
    for kind in ("pair", "replay", "distinct"):
        for deferred in (0, 1):
            t = time.time_ns()
            control = stress_case(exe, kind, deferred, 0, t)
            verify_stress_views(kind, control[0], t)
            expected = 2 if kind == "pair" else 1
            assert len(control[2]) == expected and len(control[3]) == 1 and control[3][0][0] == expected
            assert all(row[1:] == (31750, 0 if deferred else 86401750) for row in control[2])
            print("control passed", kind, deferred, flush=True)
            try:
                sample = stress_case(exe, kind, deferred, 1, t)
                if kind == "pair":
                    for name, view in sample[0]:
                        until = view.get("window_until_ns")
                        cutoff = (int(until) - t) // 10**9 if until else None
                        ports = [row["remote_port"] for row in view["rows"]]
                        print("pair", deferred, name, view["coverage"], cutoff, ports, flush=True)
                assert sample[1] == control[1], "queued alert changed"
                verify_stress_views(kind, sample[0], t)
                assert sample[0] == control[0], "changed consumer-visible facts or gaps"
                assert sample[2:] == control[2:], "changed owner, protection floor or chain"
                print("recovered", kind, deferred, flush=True)
            except AssertionError as error:
                failures.append((kind, deferred, str(error)))
    if failures:
        raise AssertionError(f"stress recovery failed (case, deferred, cause): {failures}")


def compare_frames(args):
    for delayed in (0, 1):
        for profile in ("repeated", "mixed", "varied"):
            timestamp = time.time_ns()
            def sample(tight, framed, burst_pages=None):
                with tempfile.TemporaryDirectory() as case:
                    return probe(args, Path(case), delayed, tight, timestamp,
                                 profile=profile, framed=framed, burst_pages=burst_pages)

            text = sample(0, False)
            lost = sample(1, False)
            small = sample(1, True)
            assert text[0] == lost[0]
            assert len(text[2]) == len(small[2]) == 3
            assert text[:3] == small[:3], (profile, delayed, "delivery, receipt or manifest changed")
            assert all(b < a for a, b in zip(text[3], small[3]))
            assert small[4][0] < text[4][0], (profile, delayed, text[4], small[4])
            print(f"owner profile={profile} deferred={delayed} plain={text[3][0]} "
                  f"frame={small[3][0]} pages={text[4]}/{small[4]} receipts={len(small[1])}")
            if profile == "repeated":
                # A full first manifest and a full context fact are different failures.
                # Compare the same six source events at matched SQLite limits.
                reference = sample(0, False, 5)
                for margin in (2, 3, 4, 5):
                    plain = reference if margin == 5 else sample(0, False, margin)
                    packed = sample(0, True, margin)
                    assert plain[0] == packed[0] == reference[0]
                    assert plain[2] == packed[2] == reference[2]
                    assert packed[1] == (reference[1] if margin >= 3 else plain[1])
                    counts = [len(case[1][-1][1]["rows"]) for case in (plain, packed)]
                    assert counts == [5 + (delayed or margin >= 4), 5 + (delayed or margin >= 3)]
                    print(f"burst deferred={delayed} margin={margin} "
                          f"pages={plain[4]}/{packed[4]} returned={counts} expected=6")

        # Even the framed writer must expose the original rollback under a
        # forced SQLITE_FULL. Passing this probe reproduces the defect.
        with tempfile.TemporaryDirectory() as case:
            forced = copy(args)
            forced.page_cap = False
            probe(forced, Path(case), delayed, 1, time.time_ns(), framed=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("T19 requires Python assertions")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=lambda path: Path(path).resolve())
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--require-recovery", action="store_true")
    mode.add_argument("--require-burst-recovery", action="store_true")
    mode.add_argument("--require-stress-recovery", action="store_true")
    mode.add_argument("--replay-counterexample", action="store_true")
    mode.add_argument("--compare-frames", action="store_true")
    parser.add_argument("--page-cap", action="store_true")
    parser.add_argument("--framed", action="store_true")
    args = parser.parse_args()
    if args.framed and (args.page_cap or args.compare_frames or args.require_burst_recovery or args.require_stress_recovery):
        parser.error("--framed requires the forced SQLITE_FULL fixture")
    if args.require_stress_recovery:
        require_stress_recovery(args.exe)
        raise SystemExit(0)
    if args.require_burst_recovery:
        args.page_cap = args.require_recovery = True
        require_burst_recovery(args)
        raise SystemExit(0)
    if args.compare_frames:
        args.page_cap = True
        compare_frames(args)
        raise SystemExit(0)
    failures = []
    for delayed in (0, 1):
        timestamp = time.time_ns()
        with tempfile.TemporaryDirectory() as case:
            probe(args, Path(case), delayed, 0, timestamp, framed=args.framed)
        try:
            with tempfile.TemporaryDirectory() as case:
                frame = probe(args, Path(case), delayed, 1, timestamp, framed=args.framed)
        except AssertionError as error:
            if not args.require_recovery:
                raise
            failures.append((delayed, str(error)))
            continue
        if args.require_recovery:
            # Only the first process knows these input ports. The source and
            # delivered frame are identical, but both recovered facts differ.
            with tempfile.TemporaryDirectory() as case:
                other = probe(args, Path(case), delayed, 1, timestamp, alternate=True, framed=args.framed)
            assert frame[0] and frame[0] == other[0], "port control changed the alert frame"
    if failures:
        raise AssertionError(f"recovery failed (deferred, cause): {failures}")
    if args.require_recovery and not args.page_cap and not args.framed:
        require_pending_integrity(args.exe)
        require_repeated_full(args.exe)
