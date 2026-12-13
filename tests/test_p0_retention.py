"""T19 counterexample. A passing probe reproduces the lost original cutoff.

The desired condition is that a replay cannot add T+46 to the original 30 s
case. An unsuccessful first freeze currently loses that bound. Each process
uses a real encrypted rule bundle, queue and cache. Only the external receiver,
clock and generation check are test inputs. No platform ACK is claimed.
"""
from contextlib import closing
from pathlib import Path
import json
import os
import sqlite3
import subprocess
import sys
import tempfile
import time


def probe(exe, directory, deferred, full):
    t = time.time_ns()
    frozen = pending = None
    original = [(51741, "pre", -1), (51742, "post", 2)]
    for step in ("start", "promote", "finish"):
        start, finish = step == "start", step == "finish"
        process = subprocess.run(
            [exe, "--p0-retention", step, str(deferred), str(full), str(t)],
            cwd=directory, env=dict(os.environ, EDR_P0_PURPOSE_ARCHIVE_BASE=str(directory / "rules"),
                                    EDR_EVIDENCE_CONTEXT_WINDOW_S="30" if start else "120"),
            check=True, timeout=15, stdout=subprocess.PIPE, text=True)
        phases = []
        for line in process.stdout.splitlines():
            if not line.startswith("WINDOW "):
                continue
            _, name, raw = line.split(" ", 2)
            phases.append(name)
            result = json.loads(raw)
            assert not result["output_truncated"] and not result["scan_limited"]
            assert all(all(row[key] == result["scope"][key] for key in
                           ("pid", "process_start_key", "process_creation_filetime_100ns"))
                       for row in result["rows"])
            rows = [(row["remote_port"], row["phase"], int(row["event_time_ns"]) - t)
                    for row in result["rows"]]
            if full and name in ("start", "poll"):
                assert not rows and result["coverage"] == "owner_unavailable"
                assert "owner_unavailable" in result["gap_reasons"]
                continue
            assert result["coverage"] == "retained_window" and "unknown" in result["gap_reasons"]
            expected = original if not full else [] if name == "redelivery" else [(51744, "post", 46)]
            assert rows == [(port, phase, seconds * 10**9) for port, phase, seconds in expected], (name, rows)
            span = (120 if full else 30) * 10**9
            assert int(result["window_from_ns"]) == t - span
            assert int(result["window_until_ns"]) == t + span
            if not start:
                detail = "live_generation_unverified" if finish else "activation_gap" if full else "service_restart_gap"
                assert result["window_gap_detail"] == detail
        assert phases == (["poll", "redelivery", step] if step == "promote" else [step])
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
            owners = db.execute("SELECT candidate_id,context_window_protect_until_active_ms,"
                                "alert_context_protect_until_active_ms FROM p0_candidates").fetchall()
            if start and full:
                assert not owners
                continue
            owner, = owners
            assert not frozen or frozen == owner
            frozen = owner
            _, window, parent = owner
            assert window > 0
            if deferred:
                assert parent == 0
            else:
                # Both floors start at the same durable active clock reading.
                assert parent - window == (86400 - (120 if full else 30)) * 1000
    print(f"T19 deferred={deferred} full={full} first_errors={full*(2-deferred)} "
          f"poll_owner={1-full} cutoff={120 if full else 30}s T+46={full} "
          f"delivery=1 action=0 {'BLOCK original cutoff lost' if full else 'original cutoff retained'}")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("T19 requires Python assertions")
    for delayed in (0, 1):
        for failed in (0, 1):
            with tempfile.TemporaryDirectory() as case:
                probe(Path(sys.argv[1]).resolve(), Path(case), delayed, failed)
