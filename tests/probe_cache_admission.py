"""Replay a closed ordinary-history copy's numeric shape, with synthetic content only.

The snapshot has no pre-insert priority or active-window status. Never treat the
modeled merge counts or allocated bytes as savings on the original endpoint.
"""
import argparse
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile

from probe_evidence_owner_ranges import closed_identity


# Exact Windows startup-cache object used by the product. No command, path,
# source ID or actor identifier leaves SQLite. Do not expand prior intervals.
OBJECT = r"""event_type=11 AND path GLOB '[A-Za-z]:*'
 AND lower(substr(replace(path,'/','\'),3)) =
 '\windows\system32\config\systemprofile\appdata\local\microsoft\windows\powershell\startupprofiledata-noninteractive'"""
SINGLETONS = """
WITH s AS (
 SELECT id,host_seq,first_ns, length(cmdline) AS cmd,length(source_event_id) AS sid,
   dense_rank() OVER (ORDER BY tenant_id,endpoint_id,boot_id,agent_epoch,pid,
                      process_start_key,process_creation_filetime_100ns) AS actor,
   pid>0 AND tenant_id<>'' AND endpoint_id<>'' AND boot_id<>'' AND agent_epoch>0
   AND process_start_key NOT IN ('','0') AND process_creation_filetime_100ns NOT IN ('','0')
   AND file_key NOT IN ('','0') AND first_ns>0 AND first_ns=last_ns AND old_path=''
   AND net_dst='' AND net_dport=0 AND dns_query='' AND reg_key='' AND reg_op='' AND task_path=''
   AND completeness IN ('','COMPLETE') AND substr(cmdline,1,7)='enc:v1:' AS usable,
   dense_rank() OVER (ORDER BY file_key,parent_pid,path,completeness,logon_id) AS projection
 FROM ordinary_events WHERE coalesce_count=1 AND """ + OBJECT + """
), runs AS (
 SELECT *, id=lag(id) OVER seq+1 AND host_seq=lag(host_seq) OVER seq+1
 AND actor=lag(actor) OVER seq AND projection=lag(projection) OVER seq AS adjacent
 FROM s WINDOW seq AS (ORDER BY id)
)
SELECT actor, sum(CASE WHEN adjacent THEN 0 ELSE 1 END) OVER (ORDER BY id),
       first_ns-min(first_ns) OVER (),cmd,sid,usable FROM runs ORDER BY id LIMIT 4097
"""


def trace(path):
    before = closed_identity(path)
    with closing(sqlite3.connect(path.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
        db.executescript("PRAGMA query_only=ON; PRAGMA temp_store=MEMORY; PRAGMA trusted_schema=OFF;")
        rows, actions, ids = db.execute(
            "SELECT count(*),sum(coalesce_count),count(distinct nullif(source_event_id,''))"
            " FROM ordinary_events WHERE " + OBJECT).fetchone()
        if rows != ids or not rows:
            raise ValueError("requires stored writes with distinct source IDs")
        data = db.execute(SINGLETONS).fetchall()
    if before != closed_identity(path) or not 0 < len(data) <= 4096:
        raise ValueError("changed copy or unsupported number of singleton writes")
    shape = []
    for actor, run, delta, cmd, sid, usable in data:
        if (usable != 1 or not 81 <= cmd <= 4161 or not cmd % 2 or not 8 <= sid < 64 or
                delta > 1800 * 10**9 or (shape and delta <= shape[-1][2])):
            raise ValueError("unsupported shape, incomplete identity or non-increasing time")
        shape.append((actor, run, delta, (cmd - 65) // 2, sid))
    return shape, dict(source_rows=rows, represented_actions=actions, distinct_sources=ids,
                       excluded_interval_rows=rows-len(data))


def run(exe, mode, buf, dual=False):
    with tempfile.TemporaryDirectory() as tmp:
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        if dual:
            env["EDR_ORDINARY_HISTORY_ENGINE"] = "dual"
        result = subprocess.run([exe, "--history-admission", mode], cwd=tmp, input=buf, text=True,
                                env=env,
                                timeout=30, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if result.returncode:
            detail = [line for line in result.stderr.splitlines()
                      if line.startswith(("checks mode=", "incomplete-source", "Assertion failed"))]
            raise RuntimeError(f"failed {mode} ({result.returncode}): " + " ".join(detail))
        counts = json.loads(result.stdout.splitlines()[-1])
        history = Path(tmp) / "admission.db.ordinary-history"
        segments = Path(str(history) + ".segments")
        active = mode != "optional" or buf.split()[1] == "1"
        if active:
            with history.open("rb") as source:
                header = source.read(16)
            if len(header) != 16 or (header == b"SQLite format 3\0") == dual:
                raise ValueError("history index format does not match selected mode")
        if segments.exists() != (dual and active):
            raise ValueError("unexpected segment state")
        if mode != "optional":
            files = list(Path(tmp).glob("admission.db*"))
            if dual and not (0 < counts["segment_used"] <= counts["segment_reserved"] == segments.stat().st_size):
                raise ValueError("missing or inconsistent committed segment data")
            if hasattr(history.stat(), "st_blocks"):
                counts["history_reopened_allocated"] = sum(
                    p.stat().st_blocks * 512 for p in files if p.name.startswith(history.name))
                if sum(p.stat().st_blocks * 512 for p in files) != counts["cache_reopened_allocated"]:
                    raise ValueError("host and client disagree on allocation after reopen")
                shm = Path(str(history) + "-shm")
                if counts["history_shm_reopened"] != (shm.stat().st_blocks * 512 if shm.exists() else 0):
                    raise ValueError("history shared memory not accounted for")
                counts["history_closed_allocated"] = (counts["history_reopened_allocated"]
                    - counts["history_shm_reopened"] + counts["history_shm_closed"])
    return counts


def replay(exe, shape, mode, ms, allow, dual=False):
    buf = f"{ms} {allow} {len(shape)}\n" + "".join("%d %d %d %d %d\n" % row for row in shape)
    return run(exe, mode, buf, dual)


def measure(exe, backup=None, dual=False):
    if backup:
        shape, report = trace(backup)
        report["input"] = "archived_timing_synthetic_fields"
    else:
        shape = [(1, 1, ms*10**6, 79, 36) for ms in (0, 75, 76, 250, 251)]
        shape += [(2, 2, (260+i)*10**6, 140, 36) for i in range(59)]
        report = dict(input="synthetic")
    report.update(engine="dual" if dual else "sqlite", singletons=len(shape),
                  generations=len({x[0] for x in shape}), runs=shape[-1][1])
    cases = report["cases"] = {}
    for mode, ms, allow in [("ordinary", 0, 0), ("ordinary", 75, 0), ("ordinary", 250, 0),
                            ("ordinary", 250, 1), ("replay", 0, 0), ("changed", 250, 0),
                            ("no-key", 250, 0), ("truncated", 250, 0), ("active", 250, 1)]:
        case = cases[f"{mode}-{ms}-{allow}"] = replay(exe, shape, mode, ms, allow, dual)
        if case["ordinary_actions"] != len(shape) or case["signed_before"] != 1 or case["signed_after"] != 1:
            raise ValueError("missing evidence")
        if (not ms or mode not in ("ordinary", "active", "truncated")) and case["ordinary_rows"] != len(shape):
            raise ValueError("mandatory split or retransmission failed")
    if not backup and (cases["ordinary-75-0"]["ordinary_rows"] != 4 or
                       cases["ordinary-250-0"]["ordinary_rows"] != 3):
        raise ValueError("interval boundary regression")
    report["optional_retry"] = {
        f"{n}-{history}-{dedup}": run(exe, "optional", f"{n} {history} {dedup}\n", dual)
        for n, history, dedup in [(1, 1, 1), (2, 1, 1), (31, 1, 1), (32, 1, 1), (96, 1, 1),
                                  (32, 0, 0), (32, 0, 1), (32, 1, 0)]
    }
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("--closed-history", type=Path)
    parser.add_argument("--dual", action="store_true", help="require actual SQLCipher and committed segments")
    parser.add_argument("--stress-truncation", action="store_true",
                        help="standalone negative control: mark all archived writes truncated")
    args = parser.parse_args()
    exe = args.exe.resolve()
    backup = args.closed_history and args.closed_history.resolve()
    if args.stress_truncation:
        if not backup:
            parser.error("the incomplete-source stress control requires --closed-history")
        output = replay(exe, trace(backup)[0], "all-truncated", 250, 0, args.dual)
    else:
        output = measure(exe, backup, args.dual)
    print(json.dumps(output, indent=2))
