"""Emit two synthetic T19 cases as JSON Lines for independent storage replay.

Only the five network inputs in this fixture are exported. Compare every one to
ordinary history, including the previous PID lifetime and two late events. The
trigger and its replay are not network events. No command or wire bytes leave
the temporary directory. Delivery uses the test receiver, not a platform ACK.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import tempfile
import time

NS = 10**9
NETWORK = ((-6, 51740), (-1, 51741), (2, 51742), (44, 51743), (46, 51744))
PHASES = {"start": ("initial", "start"),
          "promote": ("reopened", "poll", "redelivery", "promote"), "finish": ("finish",)}


def database(directory, suffix):
    return closing(sqlite3.connect((directory / ("t19-cache.db" + suffix)).as_uri() + "?mode=ro", uri=True))


def network_events(directory, t, scope):
    with database(directory, ".ordinary-history") as db:
        retained = db.execute(
            "SELECT source_event_id,first_ns,tenant_id,endpoint_id,pid,process_start_key,"
            "process_creation_filetime_100ns,net_dport,net_dst FROM ordinary_events "
            "WHERE net_dport<>0 ORDER BY host_seq").fetchall()
    assert len(retained) == len(NETWORK), "ordinary network input count changed"
    events = []
    for row, (offset, port) in zip(retained, NETWORK):
        expected = scope.copy()
        if offset == -6:
            expected[3] -= 1
            expected[4] -= 100000000
        actual = [*row[2:5], int(row[5]), int(row[6])]
        assert actual == expected and row[0] == f"t19-net-{port}"
        assert row[1] == (t + offset) * NS and row[7:] == (port, "192.0.2.74")
        events.append(dict(id=row[0], t=row[1] // NS, scope=actual, kind="network",
                           value=dict(remote_ip=row[8], remote_port=row[7])))
    return events


def run_case(exe, directory, t, deferred, rules):
    env = {k: v for k, v in os.environ.items() if not k.startswith("EDR_TEST_T19_")}
    env.update(EDR_P0_IR_PATH=str(rules), EDR_P0_PURPOSE_ARCHIVE_BASE=str(directory / "rules"),
               EDR_ORDINARY_HISTORY="1", EDR_TEST_T19_DUAL_FLOW="1")
    receipts = {}
    owner = None
    delivery_count = None
    for step, phases in PHASES.items():
        env["EDR_EVIDENCE_CONTEXT_WINDOW_S"] = "30" if step == "start" else "120"
        result = subprocess.run([exe, "--p0-retention", step, str(deferred), "0", str(t * NS)],
                                cwd=directory, env=env, capture_output=True, text=True, timeout=15)
        if result.returncode:
            raise RuntimeError(f"T19 phase {step} deferred={deferred} exit={result.returncode}")
        observed = []
        for line in result.stdout.splitlines():
            if line.startswith("WINDOW "):
                _, phase, raw = line.split(" ", 2)
                observed.append(phase)
                receipts[phase] = json.loads(raw)
            elif line.startswith("T19_DELIVERED "):
                assert step == "finish" and delivery_count is None
                delivery_count = int(line.split()[1])
        assert tuple(observed) == phases, (step, "unexpected query phases")
        with database(directory, "") as db:
            current, = db.execute(
                "SELECT candidate_id,context_window_protect_until_active_ms,"
                "alert_context_protect_until_active_ms,context_post_until_ns FROM p0_candidates").fetchall()
            assert owner is None or current == owner, "protection changed after restart or replay"
            owner = current
        with closing(sqlite3.connect((directory / "t19-queue.db").as_uri() + "?mode=ro", uri=True)) as db:
            states = db.execute("SELECT state FROM p0_deferred_match").fetchall()
            assert states == ([("pending" if step == "start" else "completed",)] if deferred else [])
            pending = step != "finish" and (step != "start" or not deferred)
            assert db.execute("SELECT status FROM event_queue").fetchall() == ([("pending",)] if pending else [])
            assert not db.execute("SELECT count(*) FROM enforcement_terminal_journal").fetchone()[0]

    assert delivery_count == 1 and re.fullmatch(r"p0-ep-command-fact-e-[0-9a-f]{64}", owner[0])
    assert owner[1:] == (31750, 0 if deferred else 86401750, (t + 30) * NS)
    scope = ["tenant-command-fact", "ep-command-fact", 9000, 15481123719104963,
             116444736000000000 + t * 10000000 - 50000000]
    events = network_events(directory, t, scope)
    projected = {}
    gaps = {}
    for name, response in receipts.items():
        gaps[name] = dict(primary=response["gap_reason"], reasons=response["gap_reasons"],
                          detail=response.get("window_gap_detail"))
        reasons = ["unknown"] if name in PHASES["start"] else ["window_interrupted", "unknown"]
        detail = None if name in PHASES["start"] else (
            "live_generation_unverified" if name == "finish" else "service_restart_gap")
        assert response["coverage"] == "retained_window"
        assert gaps[name] == dict(primary=reasons[0], reasons=reasons, detail=detail), (name, "coverage changed")
        assert not response["output_truncated"] and not response["scan_limited"]
        start, end = int(response["window_from_ns"]), int(response["window_until_ns"])
        assert (start, end) == ((t - 30) * NS, (t + 30) * NS)
        q = response["scope"]
        assert q["alert_id"] == "alert-t19" and q["source_event_id"] == "t19-trigger" and q["kind"] == "network"
        assert int(q["source_time_ns"]) == t * NS
        assert (int(q["from_ns"]), int(q["until_ns"])) == ((t - 120) * NS, (t + 120) * NS)
        assert q["limit"] == 50 and q["max_bytes"] == 8192 and q["include_gap_detail"] is True
        assert [q["tenant_id"], q["endpoint_id"], q["pid"], int(q["process_start_key"]),
                int(q["process_creation_filetime_100ns"])] == scope
        rows = []
        # The local network projection has no source ID. Require a unique
        # matching historical input by exact actor, event time and destination.
        for row in response["rows"]:
            actor = [*scope[:2], row["pid"], int(row["process_start_key"]),
                     int(row["process_creation_filetime_100ns"])]
            match, = [e for e in events if e["scope"] == actor and e["t"] * NS == int(row["event_time_ns"])
                      and e["value"] == dict(remote_ip=row["remote_ip"], remote_port=row["remote_port"])]
            assert row["phase"] == ("pre" if match["t"] < t else "post")
            rows.append(match)
        expected = events[1:2] if name == "initial" else events[1:3]
        assert rows == expected, (name, "wrong generation or window")
        projected[name] = rows

    query_ids = {name: [row["id"] for row in rows] for name, rows in projected.items()}
    initial = receipts["initial"]
    alert = dict(id=initial["scope"]["alert_id"], scope=scope, t=t,
                 pre=t - int(initial["window_from_ns"]) // NS, post=int(initial["window_until_ns"]) // NS - t)
    return dict(mode="deferred" if deferred else "direct", events=events,
                alert=alert, source_event_id=initial["scope"]["source_event_id"],
                gaps=gaps,
                protection=dict(candidate_id=owner[0], window_until_active_ms=owner[1],
                                alert_until_active_ms=owner[2]),
                rows=projected["finish"], query_ids=query_ids, delivery_count=delivery_count)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    options = parser.parse_args()
    bundle = Path(os.environ["EDR_P0_IR_PATH"]).resolve(strict=True)
    timestamp = int(time.time())
    cases = []
    for delayed in (0, 1):
        with tempfile.TemporaryDirectory(prefix="t19-flow-") as case:
            cases.append(run_case(options.exe.resolve(), Path(case), timestamp, delayed, bundle))
    for output in cases:
        print(json.dumps(output, separators=(",", ":")))
