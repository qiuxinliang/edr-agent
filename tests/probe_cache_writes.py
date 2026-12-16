"""Measure native SQLite xWrite and check cold signed recall, using only synthetic fixtures.

The labels follow files opened by SQLite. Writes to external segments, the
OS page cache, event producers and disk amplification are outside this VFS.
The closed image assigns page numbers to their final b-trees, so attribution
across page reuse is approximate. Total VFS bytes do not use that estimate.
"""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time

FILES = ("main", "main_wal", "main_journal", "history", "history_wal", "history_journal", "other")
PROFILES = ("ordinary", "single", "priority", "dense", "budget", "feedback")


def check(ok, cause):
    if not ok:
        raise ValueError(cause)


def run(exe, work, profile, engine, base, recall=False, owner_ranges=False):
    command = [exe, "--history-vfs-read" if recall else "--history-vfs", profile, engine, str(base)]
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
    # Fresh dual pairs opt into ranges by default. Pin both sides of the comparison.
    env["EDR_EVIDENCE_OWNER_RANGES"] = "1" if owner_ranges else "0"
    result = subprocess.run(command, env=env, cwd=work, capture_output=True, timeout=180,
                            text=True, errors="replace")
    if result.returncode:
        cause = [s for s in result.stderr.splitlines() if "Assertion" in s or "assertion" in s]
        raise RuntimeError(f"{profile} {engine} exit={result.returncode}: " + " ".join(cause)[-250:])
    reports = [json.loads(line) for line in result.stdout.splitlines() if line.startswith('{"stage":')]
    stages = ("open", "seed", "work", "page_counts", "close") if not recall else (("recalled",) if profile == "ordinary" else ("recalled", "alert"))
    check([r["stage"] for r in reports] == list(stages), "missing or duplicate stage")
    return {r["stage"]: r for r in reports}


def counters(previous, current):
    def delta(field):
        return current[field] - (previous[field] if previous else 0)
    files = {}
    check(len(current["files"]) == len(FILES), "incomplete VFS attribution")
    for i, key in enumerate(FILES):
        old = previous["files"][i] if previous else (0, 0, 0)
        values = [v - p for v, p in zip(current["files"][i], old)]
        check(len(values) == 3 and min(values) >= 0, "invalid VFS counter")
        files[key] = dict(zip(("bytes", "calls", "commit_frames"), values))
    check(sum(v["bytes"] for v in files.values()) == delta("vfs_bytes"), "VFS byte mismatch")
    return {"vfs_bytes": delta("vfs_bytes"), "syncs": delta("syncs"), "files": files}


def closed(work):
    main = work / "write-case.db"
    wal = work / "write-case.db-wal"
    check(not wal.exists() or not wal.stat().st_size, "uncheckpointed owner evidence")
    db = sqlite3.connect(main.as_uri() + "?mode=ro&immutable=1", uri=True)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA temp_store=MEMORY")
    return db


def prior_membership(db, high, range_high):
    # Never accept an equal row count with a different member or deadline.
    digest = hashlib.sha256()
    has_ranges = bool(db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='compact_context_owner_ranges'").fetchone())
    queries = [
        ("SELECT id,candidate_id,tenant_id,endpoint_id,pid,process_start_key,"
         "process_creation_filetime_100ns,event_time_ns,context_post_until_ns "
         "FROM p0_candidates ORDER BY id", ()),
        ("SELECT r.*,c.candidate_id,f.fact_id FROM compact_context_refs r "
         "JOIN context_candidates c ON c.id=r.candidate_key "
         "JOIN context_fact_keys f ON f.id=r.fact_key WHERE r.id<=? ORDER BY r.id", (high,)),
    ]
    if has_ranges:
        queries.append((
            "SELECT g.id,g.first_candidate_key,g.last_candidate_key,f.fact_id,hex(g.source_identity),g.created_ns "
            "FROM compact_context_owner_ranges g JOIN context_fact_keys f ON f.id=g.fact_key "
            "WHERE g.id<=? ORDER BY g.id", (range_high,)))
    for sql, args in queries:
        for row in db.execute(sql, args):
            digest.update(repr(row).encode("utf-8"))
    return digest.digest()


def projection_snapshot(db):
    return set(db.execute(
        "SELECT artifact_id,candidate_id,fact_id,created_ns FROM context_reference_projection"))


def attribute(work, data, work_wal, pages):
    with closing(closed(work)) as db:
        check(db.execute("PRAGMA quick_check").fetchall() == [("ok",)], "invalid closed database")
        size, = db.execute("PRAGMA page_size").fetchone()
        user_version, = db.execute("PRAGMA user_version").fetchone()
        page_count, = db.execute("PRAGMA page_count").fetchone()
        freelist_count, = db.execute("PRAGMA freelist_count").fetchone()
        check(size == data["page_counts"]["wal_page_size"], "database/WAL page size mismatch")
        mapping = dict(db.execute("SELECT pageno,name FROM dbstat")) if pages else None
        index = [r[0] for r in db.execute("SELECT name FROM pragma_index_info("
                                          "'sqlite_autoindex_compact_context_refs_2') ORDER BY seqno")]
        check(index == ["candidate_key", "fact_key"], "owner index not recognized")
        has_ranges = bool(db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='compact_context_owner_ranges'").fetchone())
        high = db.execute("SELECT coalesce(max(id),0) FROM compact_context_refs").fetchone()[0]
        range_high = db.execute("SELECT coalesce(max(id),0) FROM compact_context_owner_ranges").fetchone()[0] if has_ranges else 0
        owner_ranges_count = db.execute("SELECT COUNT(*) FROM compact_context_owner_ranges").fetchone()[0] if has_ranges else 0
        compact_refs_count = db.execute("SELECT COUNT(*) FROM compact_context_refs").fetchone()[0]
        before = prior_membership(db, high, range_high)
        before_projection = projection_snapshot(db)
        refused = 0
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='coverage_gaps'").fetchone():
            refused = db.execute("SELECT coalesce(sum(count),0) FROM coverage_gaps "
                                 "WHERE source='cache_capacity' AND reason='policy_write_budget'").fetchone()[0]
        check(refused == data["work"]["refusals"], "unaccounted write refusal")
        facts, refs = db.execute("SELECT (SELECT COUNT(*) FROM context_facts),"
                                "(SELECT COUNT(*) FROM context_reference_projection)").fetchone()
        check((facts, refs) == (data["work"]["facts"], data["work"]["refs"]),
              "stored facts or ownership did not match acknowledged writes")
    frames = data["page_counts"]["frames"]
    total = sum(frames.values())
    grouped = Counter()
    if mapping is not None:
        for page, count in frames.items():
            grouped[mapping.get(int(page), "unmapped")] += count
        check(grouped["unmapped"] < total, "no WAL frame could be attributed")
    headers = work_wal["bytes"] - total * (size + 24)
    check(total > 0 and headers >= 0 and headers % 32 == 0 and
          total <= work_wal["calls"] - headers // 32 <= total * 2,
          "unrecognized SQLite WAL frame split")
    return high, range_high, before, before_projection, dict(
        closed_main_bytes=(work / "write-case.db").stat().st_size,
        storage_format=user_version,
        owner_ranges_count=owner_ranges_count,
        compact_refs_count=compact_refs_count,
        page_count=page_count,
        freelist_count=freelist_count,
        allocated_bytes=page_count * size,
        reusable_freelist_bytes=freelist_count * size,
        net_live_bytes=(page_count - freelist_count) * size,
        wal_headers_bytes=headers, work_frames=total,
        page_size=size, budget_gap_count=refused,
        page_attribution="closed_dbstat" if pages else "not_measured",
        final_page_attribution=dict(grouped.most_common()) if pages else None)


def check_layout(db, owner_ranges):
    version, = db.execute("PRAGMA user_version").fetchone()
    tables = {name for name, in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name IN "
        "('compact_context_refs','compact_context_owner_ranges')")}
    expected = {"compact_context_refs"}
    if owner_ranges:
        expected.add("compact_context_owner_ranges")
    check(version == (6 if owner_ranges else 1) and tables == expected,
          f"unexpected fresh layout for owner_ranges={owner_ranges}: version={version}, tables={tables}")


def measure(exe, profile, engine, base, pages=True, owner_ranges=False):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp).resolve()
        raw = run(exe, root, profile, engine, base, owner_ranges=owner_ranges)
        stages = {}
        previous = None
        for name in ("open", "seed", "work", "close"):
            stages[name] = counters(previous, raw[name])
            previous = raw[name]
        observed = {k: raw["work"][k] - raw["seed"][k] for k in ("candidates", "facts", "refs", "refusals")}
        result = dict(stages=stages, observed=observed, work_cpu_seconds=raw["page_counts"]["cpu_seconds"])
        high, range_high, before, before_projection, inventory = attribute(
            root, raw, stages["work"]["files"]["main_wal"], pages)
        result.update(inventory)
        with closing(closed(root)) as db:
            check_layout(db, owner_ranges)
        segment = root / "write-case.db.ordinary-history.segments"
        result["reserved_at_close"] = raw["close"]["segments_reserved"]
        result["committed_at_close"] = raw["close"]["segments_committed"]
        expects_segment = engine == "dual" and profile != "budget"
        check(expects_segment == segment.exists(), "wrong history selection")
        if expects_segment:
            check(0 < result["committed_at_close"] <= result["reserved_at_close"] == segment.stat().st_size,
                  "no committed segments")
        if profile == "budget":
            check((observed["facts"], observed["refs"], observed["refusals"]) == (40, 40, 60),
                  "unexpected budget accounting; check for a minute boundary before repeating")
        elif profile == "feedback":
            check(observed["candidates"] == 0 and observed["refs"] == 0, "self-write became a candidate")
        else:
            expected = {"ordinary": (0, 0, 0), "single": (0, 476, 476),
                        "priority": (460, 444, 8436), "dense": (0, 513, 65664)}
            check(tuple(observed.values()) == expected[profile] + (0,), "scope, fanout or budget changed")
            start = time.monotonic()
            receipts = run(exe, root, profile, engine, base, recall=True, owner_ranges=owner_ranges)
            result["cold_process_seconds"] = round(time.monotonic() - start, 6)
            result["signed_readback"] = receipts
            with closing(closed(root)) as db:
                check_layout(db, owner_ranges)
                check(before == prior_membership(db, high, range_high), "prior membership or deadlines changed")
                check(before_projection <= projection_snapshot(db), "projection lost prior ownership")
                if profile != "ordinary":
                    stamp = base + 1 if profile == "priority" else base - 10**9 + (630000 if profile == "dense" else 0)
                    promoted = db.execute("SELECT count(*) FROM p0_candidates WHERE pid=42 AND event_time_ns=? "
                                          "AND alert_context_protect_until_active_ms>0", (stamp,)).fetchone()[0]
                    check(promoted == 1, "original measured owner not promoted")
                    result["prior_ownership_verified"] = raw["work"]["refs"]
            if profile != "ordinary":
                check(receipts["alert"]["before"] == 1 and receipts["alert"]["after"] == 3,
                      "missing required signed alert evidence")
        return result


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("exe", type=Path)
    ap.add_argument("--engine", choices=("sqlite", "dual"), default="sqlite")
    ap.add_argument("--profiles", nargs="+", choices=PROFILES, default=PROFILES)
    ap.add_argument("--base-ns", type=int, default=time.time_ns() - 45_000_000_000)
    ap.add_argument("--without-dbstat", action="store_true",
                    help="verify VFS and signed recall on systems without dbstat; omit object attribution")
    ap.add_argument("--owner-ranges", action="store_true",
                    help="enable EDR_EVIDENCE_OWNER_RANGES=1 (format 3) during measurement and recall")
    args = ap.parse_args()
    output = {p: measure(args.exe.resolve(strict=True), p, args.engine, args.base_ns,
                         not args.without_dbstat, args.owner_ranges) for p in args.profiles}
    print(json.dumps({"scope": "synthetic SQLite VFS, not physical disk", "engine": args.engine,
                      "owner_ranges": args.owner_ranges,
                      "base_ns": args.base_ns, "profiles": output}, indent=2))
