"""Compare the actual P0 reader on identical inert inputs, without a live endpoint."""
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time
from xml.sax.saxutils import escape

from test_p0_script_rollback import grants, handoff, invoke as run_copy, probe, snapshot
from test_p0_script_markers import check_post_context, cold_sequence, observation, script_snippet, signed_page


def invoke(writer, *args, cas=False, agent=None):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
    if cas:
        env["EDR_P0_SCRIPT_CAS"] = "1"
    with tempfile.TemporaryDirectory(prefix="script-cas-") as directory:
        work = Path(directory)
        run = subprocess.run([writer, *args], cwd=work, env=env, check=True, timeout=35,
                             stdout=subprocess.PIPE, text=True)
        if args[0] != "--p0-script-profile":
            print(run.stdout, end="")
            return
        lines = run.stdout.splitlines()
        assert lines.count("zstd=0") + lines.count("zstd=1") == 1
        zstd = "zstd=1" in lines
        path = work / "ps4104-cache.db"
        with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("PRAGMA quick_check").fetchall() == [("ok",)]
            count, references = db.execute(
                "SELECT count(*),sum(length(body)) FROM p0_script_evidence WHERE conflict=0").fetchone()
            assert count == 32 and db.execute("SELECT count(*) FROM p0_candidates").fetchone() == (32,)
            pool = db.execute("SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'").fetchone()[0]
            objects, contents = db.execute(
                "SELECT count(*),coalesce(sum(length(body)+length(key_id)),0) FROM p0_script_cas"
            ).fetchone() if pool else (0, 0)
            page_size = db.execute("PRAGMA page_size").fetchone()[0]
            expected = {"repeat": 1, "unique": count if zstd else 0, "noisy-repeat": 1,
                        "noisy-unique": count if zstd and page_size == 4096 else 0}.get(args[1], 0) if cas else 0
            assert objects == expected and bool(pool) == bool(expected), (args, objects, expected)
            pooled = db.execute("SELECT count(*) FROM p0_script_evidence WHERE substr(body,1,12)=?",
                                (b"EDR:P0:CAS:1",)).fetchone()[0]
            first_inline = not zstd or (args[1] == "noisy-repeat" and page_size != 4096)
            assert pooled == (count - int(first_inline) if expected else 0)
            free = db.execute("PRAGMA freelist_count").fetchone()[0] * page_size
        files = list(work.glob("ps4104-cache.db*"))
        stats = [f.stat() for f in files if f.is_file()]
        totals = dict(profile=args[1], cas=cas, zstd=zstd, protected_reads=count, shared_objects=objects,
                      pooled=pooled, free_page_bytes=free,
                      payload_bytes=references + contents, db_bytes=path.stat().st_size,
                      closed_files_bytes=sum(s.st_size for s in stats))
        if all(hasattr(s, "st_blocks") for s in stats):
            totals["allocated_bytes"] = sum(s.st_blocks * 512 for s in stats)
        for op in ("write", "read"):
            timings = sorted(int(line.split("=")[1]) for line in lines if line.startswith(op + "_ns="))
            assert len(timings) == count
            totals[op + "_p95_ns"] = timings[(count * 95 + 99) // 100 - 1]
        print("P0 storage comparison " + json.dumps(totals, sort_keys=True), flush=True)
        if cas and args[1] in ("repeat", "unique", "short", "noisy-repeat"):
            probe(work, agent, 15 if objects else 0)
            before = snapshot(work)
            run_copy(work, writer, "--p0-script-restore")
            probe(work, agent, 0)
            if not objects:
                assert snapshot(work) == before
            run_copy(work, writer, "--p0-verify-restored", args[1])
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
                assert db.execute("SELECT count(*) FROM p0_script_evidence WHERE conflict=0").fetchone() == (32,)
                if pool:
                    assert db.execute("SELECT count(*) FROM p0_script_cas").fetchone() == (0,)
            restored = [f.stat() for f in work.glob("ps4104-cache.db*") if f.is_file()]
            cost = dict(profile=args[1], restored_reads=32, db_bytes=path.stat().st_size,
                        closed_files_bytes=sum(s.st_size for s in restored))
            if "allocated_bytes" in totals:
                cost["allocated_bytes"] = sum(s.st_blocks * 512 for s in restored)
            print("P0 restored comparison " + json.dumps(cost, sort_keys=True), flush=True)
        return totals


def xml_input(stamp, block, body, paths, reverse):
    parts = []
    for i, filename in enumerate(paths):
        text = body[len(body) * i // len(paths):len(body) * (i + 1) // len(paths)]
        field = f"<Data Name='Path'>{escape(filename)}</Data>" if filename else ""
        parts.append("<Event><System><Channel>Microsoft-Windows-PowerShell/Operational</Channel>"
                     "<EventID>4104</EventID><Execution ProcessID='42'/></System><EventData>"
                     f"<Data Name='MessageNumber'>{i + 1}</Data><Data Name='MessageTotal'>{len(paths)}</Data>"
                     f"<Data Name='ScriptBlockId'>00000000-0000-4000-8000-{block:012d}</Data>"
                     f"<Data Name='ScriptBlockText'>{escape(text)}</Data>{field}</EventData></Event>")
    return dict(event_time_ns=str(stamp), xml_parts=parts[::-1] if reverse else parts,
                expected_path=paths[0] if paths[0] and len(set(paths)) == 1 else "")


def xml_recall(writer, reader, stamp, zstd):
    """Real XML reassembly, normalization, two isolated rules and signed recall."""
    path = r"C:\lab\inert & notes.txt"
    variants = ((path,), (path, path), (None, None), (path, None), (path, r"C:\lab\other.txt"))
    cases = [(paths, reverse, 0) for paths in variants for reverse in range(len(paths))]
    cases.extend([((None, None), True, n * 1024) for n in (16, 64, 128)])
    for paths, reverse, long_bytes in cases:
        records = [observation(stamp, 1, 64), observation(stamp + 10**9, 2, 64)]
        inputs = []
        for block, record in enumerate(records, 2):
            body = record["script_snippet"].split(" source=", 1)[0]
            if long_bytes and block == 3:
                body = "# after".ljust(long_bytes - 5, "x") + "-TAIL"
            inputs.append(xml_input(record["event_time_ns"], block, body, paths, reverse))
        if long_bytes:
            scope = "full" if long_bytes <= 65536 else "retained"
            digest = hashlib.sha256(body.encode()[:65536]).hexdigest()
            inputs[-1]["expected_digest"] = f"script_hash={digest} script_hash_scope={scope}"
        with tempfile.TemporaryDirectory(prefix="script-xml-") as directory:
            work = Path(directory)
            # No normalized records or preassigned event IDs go to the writer.
            sharing = len(paths) > 1
            run = run_copy(work, writer, "--p0-4104-sequence", "lab-start", records=inputs,
                           EDR_EVIDENCE_CONTEXT_WINDOW_S="60", EDR_P0_SCRIPT_CAS=str(int(sharing)))
            steps = json.loads(run.stdout)
            assert [s["delivered"] for s in steps] == [2, 0] and [s["candidates"] for s in steps] == [1, 1]
            assert sorted(f["wire_rule_id"] for f in steps[0]["batches"]) == ["R-LAB-4104", "R-LAB-4104-B"]
            assert all(f["wire_script_exact"] and f["wire_event_id"] == steps[0]["event_id"]
                       for f in steps[0]["batches"])
            assert len({s["event_id"] for s in steps}) == 2
            for record, step in zip(records, steps):
                record["event_id"] = step["event_id"]
            with closing(sqlite3.connect((work / "ps4104-cache.db").as_uri() + "?mode=ro", uri=True)) as db:
                assert db.execute("SELECT count(*) FROM p0_script_evidence WHERE conflict=0").fetchone() == (
                    1 if long_bytes else 2,)
                pooled = db.execute("SELECT count(*) FROM sqlite_master WHERE name='p0_script_cas'").fetchone()[0]
                assert pooled == int(sharing and zstd)
            end = stamp + 60 * 10**9
            if not long_bytes:
                grants(work, reader, records, end)
                continue
            # A partial follow-up must not masquerade as complete or prevent
            # an independently scoped grant for the original trigger.
            check_post_context(work, *records, end)
            run_copy(work, reader, "--history-v2-native-script", "p0-incomplete")
            assert not list(work.glob("history-page-*.json"))
            run_copy(work, reader, "--history-v2-native-script", "p0-trigger-lab-4104-A")
            _, receipt = signed_page(work, set(), 1)
            scope = receipt["scope"]
            assert scope["from_ns"] == scope["until_ns"] == str(stamp)
            assert scope["history_page"]["selection"] == "p0_script_v1"
            row, = receipt["rows"]
            assert row["source_event_id"] == records[0]["event_id"] and row["cmdline"] == records[0]["script_snippet"]
    print("4104 XML through signed recall: 9 path/order cases and 3 partial-window refusals with intact triggers")


def install_profile(writer, reader, stamp):
    """No history, encryption or CAS overrides in the two fresh processes."""
    records = [observation(stamp - 10**9, 0, None), observation(stamp, 1, 64),
               observation(stamp + 10**9, 2, None)]
    with tempfile.TemporaryDirectory(prefix="p0-install-") as directory:
        work = Path(directory)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        env.update(EDR_TEST_P0_INSTALL_PROFILE="1", EDR_P0_PURPOSE_ARCHIVE_BASE=str(work / "rules"))
        result = subprocess.run([writer, "--p0-4104-sequence", "lab-start"], cwd=work, env=env,
                                input=json.dumps(records).encode(), stdout=subprocess.PIPE, check=True, timeout=25)
        assert [s["delivered"] for s in json.loads(result.stdout)] == [0, 2, 0]
        cache = work / "ps4104-cache.db"
        with closing(sqlite3.connect(cache.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(*) FROM p0_candidates").fetchone() == (1,)
            assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='p0_script_cas'").fetchone()
            if sys.platform != "win32":
                assert not db.execute("SELECT 1 FROM sqlite_master WHERE name='p0_script_evidence'").fetchone()
                return
            rows = db.execute("SELECT body FROM p0_script_evidence WHERE conflict=0").fetchall()
            assert len(rows) == 2 and all(record["script_snippet"].encode() not in body
                                          for body, in rows for record in records)
        assert (work / "ps4104-cache.db.key.dpapi").stat().st_size > 0
        for mode, override in (("p0-lab-4104-A", {}), ("unavailable", {}),
                               ("p0-unavailable", {"EDR_ORDINARY_HISTORY": "0"}),
                               ("p0-unavailable", {"EDR_EVIDENCE_FIELD_ENCRYPT": "0"})):
            subprocess.run([reader, "--history-v2-native-script", mode], cwd=work,
                           env=dict(env, **override), check=True, timeout=25)
            if mode == "p0-lab-4104-A":
                _, page = signed_page(work, set(), 1)
                assert [(r["source_event_id"], r["cmdline"]) for r in page["rows"]] == [
                    (r["event_id"], r["script_snippet"]) for r in records[1:]]
            assert not (work / "history-page-1.json").exists()
        assert not list(work.glob("ps4104-cache.db.ordinary-history*"))
        print("Windows default: protected trigger+post reopened, ordinary and disabled queries refused")


def main(writer, reader, agent):
    if not __debug__:
        raise RuntimeError("Assertions are required")
    invoke(writer, "--p0-script-cas")
    invoke(writer, "--p0-script-quota")
    invoke(writer, "--p0-script-quota", cas=True)
    for profile in ("repeat", "unique", "short", "edge128", "edge255", "edge256", "edge512",
                    "noisy-unique", "noisy-repeat"):
        old, new = [invoke(writer, "--p0-script-profile", profile, cas=cas, agent=agent) for cas in (False, True)]
        assert old["zstd"] == new["zstd"]
        if new["shared_objects"]:
            assert new["payload_bytes"] < old["payload_bytes"]
        else:
            assert new["payload_bytes"] == old["payload_bytes"] and new["db_bytes"] == old["db_bytes"]
    # A no-codec build needs a raw 798 pool to exercise the original signed
    # compatibility and damage cases. Profiles above always use the real policy.
    legacy_pool = not new["zstd"]
    t = time.time_ns() - 65 * 10**9
    end = t + 60 * 10**9
    install_profile(writer, reader, t)
    with tempfile.TemporaryDirectory(prefix="p0-process-post-") as directory:
        work = Path(directory)
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        env["EDR_P0_PURPOSE_ARCHIVE_BASE"] = str(work / "rules")
        if sys.platform == "win32":
            env["EDR_TEST_P0_INSTALL_PROFILE"] = "1"
        subprocess.run([reader, "--history-v2-process-post"], cwd=work, env=env, check=True, timeout=25)
        cache = "signed-post.db"
        with closing(sqlite3.connect((work / cache).as_uri() + "?mode=ro", uri=True)) as db:
            rows = db.execute("SELECT body FROM p0_script_evidence WHERE conflict=0").fetchall()
            assert len(rows) == 2 and all(body.startswith(b"EDR:P0:4104:1") for body, in rows)
            assert all(b"BBBBBBBBBBBBBBBB" not in body and b"# lab &" not in body for body, in rows)
        if sys.platform == "win32":
            assert (work / (cache + ".key.dpapi")).stat().st_size > 0
            assert not list(work.glob(cache + ".ordinary-history*"))
        for cas in (False, True):
            probe(work, agent, 15, target_reads_cas=cas, cache=cache)
    xml_recall(writer, reader, t, new["zstd"])
    trigger = observation(t, 1, 64)
    for delta in (0, 1):
        post = observation(end + delta, 2, 64)
        post["script_snippet"] = script_snippet("# maintenance".ljust(2048, "x") + " job=bravo", 3)
        # Both grants must recover the same bytes at the boundary, neither
        # may recover a follow-up outside the owner's original deadline.
        old, new = [cold_sequence(writer, reader, [trigger, post], "lab-start",
                                  protected=True, until=end, cas=cas, legacy_pool=legacy_pool)
                    for cas in (False, True)]
        assert old[1:] == new[1:] and len(new[2]) == (2 if delta == 0 else 1)

    handoff(writer, reader, agent, legacy_pool=legacy_pool)


if __name__ == "__main__":
    main(*sys.argv[1:])
