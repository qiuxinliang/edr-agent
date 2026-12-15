"""Exercise the installed CLI and offline handoff on disposable, inert 4104 fixtures."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time

from test_p0_script_markers import check_post_context, observation, script_snippet, signed_page

CACHE = "ps4104-cache.db"


def invoke(work, *args, expected=0, records=None, **settings):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
    env.update(EDR_P0_PURPOSE_ARCHIVE_BASE=str(work / "rules"), EDR_EVIDENCE_FIELD_ENCRYPT="1",
               EDR_EVIDENCE_CONTEXT_WINDOW_S="60")
    env.update(settings)
    result = subprocess.run(args, cwd=work, env=env, capture_output=True, timeout=25,
                            input=json.dumps(records).encode() if records else None)
    assert result.returncode == expected, (args[1:], expected, result.returncode)
    return result


def probe(work, agent, expected, override=False, *, target_reads_cas=False, cache=CACHE):
    db, config, output = work / cache, work / "agent.toml", work / "probe.result"
    config.write_text('[offline]\nevidence_cache_path=' + json.dumps(str(work / "unused" if override else db)) + '\n')
    wal = work / (cache + "-wal")
    env = {"EDR_EVIDENCE_CACHE_PATH": str(db)} if override else {}

    def fingerprints():
        return {p.name: (p.stat().st_size, hashlib.sha256(p.read_bytes()).digest())
                for p in (db, wal) if p.exists()}

    def check_receipt():
        flag = "--p0-post-rollback-preflight" if target_reads_cas else "--p0-script-rollback-preflight"
        invoke(work, agent, flag, "--config", config, "--output", output,
               expected=expected, **env)
        if expected:
            assert not output.exists()
        else:
            assert output.read_bytes() == b"0"
            output.unlink()
        return fingerprints()

    before = fingerprints()
    after = check_receipt()
    if db.name in before and wal.name not in before and wal.name in after:
        # Stock SQLite can create an empty WAL on the first read-only open
        # after the last writer closes. Require a stable second cold open.
        assert wal.is_file() and not wal.is_symlink()
        with db.open("rb") as f:
            header = f.read(20)
        assert header[:16] == b"SQLite format 3\0" and header[18:20] == b"\x02\x02"
        assert after == {**before, wal.name: (0, hashlib.sha256(b"").digest())}, (before, after)
        print("P0 rollback probe: read-only open created an empty WAL; checking stable reopen", flush=True)
        before, after = after, check_receipt()
    assert before == after, (before, after)


def snapshot(work):
    with closing(sqlite3.connect((work / CACHE).as_uri() + "?mode=ro", uri=True)) as db:
        assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
        digest = hashlib.sha256()
        for line in db.iterdump():
            digest.update(line.encode())
        return digest.digest()


def clone(work, name):
    target = work / name
    target.mkdir()
    for path in work.glob(CACHE + "*"):
        if path.is_file() and not path.name.endswith("-shm"):
            shutil.copy2(path, target / path.name)
    return target


def reject(work, writer):
    before = snapshot(work)
    failure = invoke(work, writer, "--p0-script-restore", expected=1)
    assert failure.stderr and snapshot(work) == before


def failures(work, writer, agent):
    before = snapshot(work)
    invoke(work, writer, "--p0-script-restore", expected=73, EDR_TEST_P0_RESTORE_EXIT_BEFORE_COMMIT="1")
    probe(work, agent, 15)
    assert snapshot(work) == before
    copy = clone(work, "missing-key")
    key, = copy.glob(CACHE + ".key*")
    key.rename(copy / "held")
    reject(copy, writer)
    assert not key.exists()
    with closing(sqlite3.connect(work / CACHE)) as db:
        db.execute("BEGIN IMMEDIATE")
        reject(work, writer)
        db.rollback()
    for case, sql in {
        "corrupt": "UPDATE p0_script_cas SET body=zeroblob(length(body))",
        "missing": "DELETE FROM p0_script_cas",
        "orphan": "INSERT INTO p0_script_cas VALUES(zeroblob(32),zeroblob(100))",
        "hidden": "INSERT INTO p0_script_evidence SELECT candidate_id,'other',body,0 FROM p0_script_evidence LIMIT 1",
        "conflict": "UPDATE p0_script_evidence SET conflict=1",
        "budget": "CREATE TABLE extra AS SELECT zeroblob(16777216) AS data",
        "side-effect": """CREATE TABLE audit(flag INTEGER);
            CREATE TRIGGER side_effect AFTER UPDATE ON p0_script_evidence BEGIN
            INSERT INTO audit VALUES(1); END;""",
        "late-write": """CREATE TRIGGER last_write BEFORE UPDATE ON p0_script_evidence
            WHEN (SELECT count(*) FROM p0_script_cas)=1 BEGIN SELECT raise(ABORT,'synthetic second update'); END;""",
    }.items():
        copy = clone(work, case)
        with closing(sqlite3.connect(copy / CACHE)) as db:
            db.executescript(sql)
        if case == "missing":
            probe(copy, agent, 15)  # A dangling reference alone blocks downgrade.
        reject(copy, writer)


def grants(work, reader, records, end, owner=None):
    multiple = owner is not None
    if not multiple:
        owner = check_post_context(work, *records, end)
    tasks = set()
    expected = [r for r in records if int(r["event_time_ns"]) <= end]
    pages = []
    for label in ("lab-4104-A", "lab-4104-B"):
        if multiple:
            invoke(work, reader, "--history-v2-native-script-at", "p0-" + label, records[0]["event_time_ns"])
        else:
            invoke(work, reader, "--history-v2-native-script", "p0-" + label)
        _, receipt = signed_page(work, tasks, 1)
        scope, rows = receipt["scope"], receipt["rows"]
        assert not receipt["output_truncated"] and scope["alert_id"] == label
        assert (scope["tenant_id"], scope["endpoint_id"]) == owner
        assert scope["history_page"]["selection"] == "p0_script_v1"
        assert scope["source_event_id"] == records[0]["event_id"]
        assert len(rows) == len(expected)
        for i, (event, row) in enumerate(zip(expected, rows), 1):
            assert row["source_event_id"] == event["event_id"] and row["host_seq"] == str(i)
            assert row["type"] == 40 and row["first_ns"] == row["last_ns"] == event["event_time_ns"]
            assert row["cmdline"] == event["script_snippet"]
        pages.append(rows)
    assert len(tasks) == 2 and pages[0] == pages[1]
    return pages[0]


def new_events(work, writer, reader, agent, old_writer, old_reader, records, end, original, legacy_pool):
    write = ("--p0-4104-sequence", "lab-start")
    owner = check_post_context(work, *records, end)
    # A restart cannot prove that our synthetic PID still denotes the same
    # process. Replaying its trigger must not rearm the interrupted window.
    replay = clone(work, "unverified")
    invoke(replay, old_writer, *write, records=[records[0], observation(end - 10**9, 2, 64)])
    with closing(sqlite3.connect(replay / CACHE)) as db:
        assert db.execute("SELECT context_window_state,context_window_gap_reason FROM p0_candidates").fetchall() == [
            ("interrupted", "live_generation_unverified")]
    assert grants(replay, old_reader, records, end) == original

    # Append new alerts without discarding the existing owner. The original
    # 796 fixture accepts a single owner only, so select each signed grant
    # with the current reader after the old writer has added the second.
    cases = [(records, end)]
    for generation, exe in enumerate((old_writer, writer), 1):
        work = clone(work, f"generation-{generation}")
        start = end + generation * 61 * 10**9
        pair = [observation(start, 1, 64), observation(start + 10**9, 2, 64)]
        for event in pair:
            event["process_start_key"] = str(int(event["process_start_key"]) + generation)
            event["process_creation_filetime_100ns"] = str(int(event["process_creation_filetime_100ns"]) + generation)
        invoke(work, exe, *write, records=pair, EDR_P0_SCRIPT_CAS=str(generation - 1),
               EDR_TEST_P0_FIXTURE_LEGACY_POOL=str(int(legacy_pool and generation == 2)))
        probe(work, agent, 0 if generation == 1 else 15)
        cases.append((pair, start + 60 * 10**9))
        with closing(sqlite3.connect(work / CACHE)) as db:
            assert db.execute("SELECT count(*) FROM p0_candidates").fetchone() == (len(cases),)
            assert db.execute("SELECT count(*),sum(conflict) FROM p0_script_evidence").fetchone() == (1 + 2 * generation, 0)
        pages = [grants(work, reader, events, until, owner) for events, until in cases]
        assert pages[0] == original
    invoke(work, writer, "--p0-script-restore")
    probe(work, agent, 0)
    assert [grants(work, reader, events, until, owner) for events, until in cases] == pages
    print("restarted window interrupted, independent alerts=3 rows=5 grants_per_alert=2")


def handoff(writer, reader, agent, old_writer=None, old_reader=None, *, legacy_pool=False):
    if not __debug__:
        raise RuntimeError("Assertions are required")
    with tempfile.TemporaryDirectory(prefix="p0-admit-") as directory:
        work = Path(directory)
        probe(work, agent, 0)
        assert not (work / CACHE).exists()
        (work / "agent.toml").write_text('[offline]\nevidence_cache_path="relative.db"\n')
        invoke(work, agent, "--p0-script-rollback-preflight", "--config", work / "agent.toml",
               "--output", work / "probe.result", expected=16)
        assert not (work / "probe.result").exists() and not (work / "relative.db").exists()
        for ext in ("-wal", "-journal"):
            detached = work / (CACHE + ext)
            detached.write_bytes(b"detached")
            probe(work, agent, 16)
            detached.unlink()
        with closing(sqlite3.connect(work / CACHE)) as db:
            assert db.execute("PRAGMA journal_mode=WAL").fetchone() == ("wal",)
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE p0_script_cas(key_id BLOB PRIMARY KEY,body BLOB)")
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            probe(work, agent, 0)
            db.execute("INSERT INTO p0_script_cas VALUES(zeroblob(32),zeroblob(100))")
            db.commit()
            assert (work / (CACHE + "-wal")).stat().st_size > 0
            probe(work, agent, 15, override=True)
            probe(work, agent, 0, target_reads_cas=True)
            db.execute("CREATE TABLE p0_script_evidence(candidate_id,fact_id,body,conflict)")
            for length in (1, 29096):
                db.execute("INSERT INTO p0_script_evidence VALUES('process','post',?,0)",
                           (b"EDR:P0:4104:1" + bytes(36 + length),))
                db.commit()
                probe(work, agent, 15, target_reads_cas=True)
                db.execute("DELETE FROM p0_script_evidence")
            db.execute("DROP TABLE p0_script_evidence")
            db.executescript("DROP TABLE p0_script_cas; CREATE VIEW p0_script_cas AS SELECT 1;")
            probe(work, agent, 16)
            db.executescript("DROP VIEW p0_script_cas; CREATE TABLE p0_script_evidence(body);")
            probe(work, agent, 16)
            db.executescript("DROP TABLE p0_script_evidence; PRAGMA user_version=99;")
            probe(work, agent, 16)

    end = time.time_ns() - 130 * 10**9
    # A short trigger with a changing 4104 trailer must remain available
    # to an inline-only reader without any restoration step.
    with tempfile.TemporaryDirectory(prefix="p0-inline-") as directory:
        work = Path(directory)
        trigger = observation(end - 60 * 10**9, 1, 64)
        trigger["script_snippet"] = script_snippet(trigger["script_snippet"][:256], 2)
        post = observation(end, 2, 64)
        records = [trigger, post]
        invoke(work, writer, "--p0-4104-sequence", "lab-start", records=records, EDR_P0_SCRIPT_CAS="1")
        probe(work, agent, 0)
        assert grants(work, old_reader or reader, records, end) == grants(work, reader, records, end)
        print(f"inline handoff rows=2 grants=2 old_binary={bool(old_reader)} conversion=none")

    for case in ("boundary", "outside", "mixed"):
        with tempfile.TemporaryDirectory(prefix="p0-handoff-") as directory:
            work = Path(directory)
            post = observation(end + int(case == "outside"), 2, 64)
            if case != "mixed":
                post["script_snippet"] = script_snippet("# maintenance".ljust(2048, "x") + " job=bravo", 3)
            records = [observation(end - 60 * 10**9, 1, 64), post]
            write = ("--p0-4104-sequence", "lab-start")
            invoke(work, writer, *write, records=records, EDR_P0_SCRIPT_CAS="1",
                   EDR_TEST_P0_FIXTURE_LEGACY_POOL=str(int(legacy_pool)))
            probe(work, agent, 15)
            probe(work, agent, 0, target_reads_cas=True)
            original = grants(clone(work, "original"), reader, records, end)
            if case == "boundary":
                failures(work, writer, agent)
            if case == "mixed":
                with closing(sqlite3.connect(work / CACHE)) as db:
                    inline, = db.execute("SELECT fact_id,body FROM p0_script_evidence WHERE substr(body,1,12)<>?",
                                         (b"EDR:P0:CAS:1",))
            invoke(work, writer, "--p0-script-restore")
            probe(work, agent, 0)
            before = snapshot(work)
            invoke(work, writer, "--p0-script-restore")
            assert before == snapshot(work)
            assert grants(work, old_reader or reader, records, end) == original
            if case == "outside":
                new_events(work, writer, reader, agent, old_writer or writer, old_reader or reader, records, end, original, legacy_pool)
            if case == "boundary":
                damaged = clone(work, "lost-pool")
                with closing(sqlite3.connect(damaged / CACHE)) as db:
                    db.execute("DROP TABLE p0_script_cas")
                    assert db.execute("SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas_retire'").fetchone() == (1,)
                probe(damaged, agent, 16)
                reject(damaged, writer)
            for step, exe, policy in (("replay", old_writer or writer, {}), ("reopen", writer, {"EDR_P0_SCRIPT_CAS": "1"})):
                work = clone(work, step)
                invoke(work, exe, *write, records=records, **policy)
                with closing(sqlite3.connect(work / CACHE)) as db:
                    assert db.execute("SELECT count(*),sum(conflict) FROM p0_script_evidence").fetchone() == (len(original), 0)
                    assert db.execute("SELECT count(*) FROM p0_script_cas").fetchone() == (0,)
                    if case == "mixed":
                        assert db.execute("SELECT body FROM p0_script_evidence WHERE fact_id=?", (inline[0],)).fetchone() == (inline[1],)
                assert grants(work, reader, records, end) == original
            print(f"script handoff {case} rows={len(original)} grants=2 old_binary={bool(old_reader)} conflicts=0")


if __name__ == "__main__":
    handoff(*sys.argv[1:])
