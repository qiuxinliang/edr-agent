"""Compare the actual P0 reader on identical inert inputs, without a live endpoint."""
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import time

from test_p0_script_rollback import handoff, invoke as run_copy, probe, snapshot
from test_p0_script_markers import cold_sequence, observation, script_snippet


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


def main(writer, reader, agent):
    if not __debug__:
        raise RuntimeError("Assertions are required")
    invoke(writer, "--p0-script-cas")
    invoke(writer, "--p0-script-quota")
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
