"""Run the isolated cache owner and signed consumer in distinct OS processes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import struct
import subprocess
import tempfile
import time
from contextlib import closing

from sign_file_write_history_pilot import signed_grant


def execute(client, root, args, env, expected=0):
    result = subprocess.run([str(client), *map(str, args)], cwd=root, env=env,
                            capture_output=True, timeout=20, text=True)
    if result.returncode != expected:
        raise RuntimeError(f"{args[0]} returned {result.returncode}, expected {expected}: "
                           f"diagnostic sha256 {hashlib.sha256(result.stderr.encode()).hexdigest()}")
    return result.stdout


def evidence_digest(*fields):
    return hashlib.sha256(b"".join(struct.pack("<I", len(b)) + b for b in
                                  (f.encode("utf-8") for f in fields))).hexdigest()


def run_linked(client, root, env, sign, scope, stamp):
    work = root / "linked"
    work.mkdir(mode=0o700)
    database = work / "evidence.db"
    sidecar = Path(str(database) + ".file-write-history-pilot")
    receipt = Path(str(database) + ".file-write-history-receipt.json")
    env = dict(env, EDR_COMMAND_STATE_DIR=str(work / "commands"))
    env.pop("EDR_FILE_WRITE_HISTORY_PILOT_ROOT", None)
    execute(client, work, ("seed", database, stamp), env)
    env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData"
    assert not sidecar.exists()
    endpoint, tenant = scope["endpoint_id"], scope["tenant_id"]
    pid, key, birth = (scope[k] for k in ("pid", "process_start_key", "process_creation_filetime_100ns"))
    own = (tenant, endpoint, pid, key, birth)
    targets = ("linked-a", "linked-b", "linked-c")
    times = (stamp + 1, stamp + 101, stamp + 101)
    paths = (r"C:\UserData\early.bin", r"C:\UserData\post.bin", r"C:\UserData\post.bin")
    expected = [{"source_event_id": target, "event_time_ns": str(ns), "file_path": path,
                 "file_path_quality": "unconfirmed"} for target, ns, path in zip(targets, times, paths)]
    generation = "etw_start_key_live_telemetry"

    def context(db, ident, path, ns, written, actor=own, links=("alert-a", "alert-b"),
                override=False, **other):
        t, e, who, start, creation = actor
        doc = {"schema": "p0_post_context_event.v1", "candidate_id": None, "source_event_id": ident,
               "event_time_ns": ns, "type": 11, "pid": who, "ppid": 97200, "parent_pid_state": 1,
               "process_start_key": start, "process_creation_filetime_100ns": creation,
               "process_generation_source": generation, "source_completeness": "COMPLETE",
               "source_truncated_fields": "", "process_name": "validation.exe", "path": path, **other}
        raw = json.dumps(doc, ensure_ascii=False, separators=(",", ":"))
        origin = evidence_digest("edr-local-evidence-artifact-source-id-v1", ident)
        fid = evidence_digest("edr-local-evidence-context-fact-v1", e, t, origin, raw)
        db.execute("INSERT INTO context_facts VALUES(?,?,?,?,?,?)", (fid, e, t, raw, written, written))
        for owner in links:
            cid = f"{owner}-{e}-{t}"
            db.execute("INSERT OR IGNORE INTO p0_candidates(candidate_id,endpoint_id,tenant_id,pid,"
                       "event_time_ns,context_post_until_ns,process_start_key,process_creation_filetime_100ns,"
                       "context_window_state,local_retention_state) VALUES(?,?,?,?,?,?,?,?,'interrupted','retained')",
                       (cid, e, t, 97200, stamp - 1_000_000_000, stamp + 40_000_000_000,
                        "97200", str(int(birth) - 100)))
            if owner == "alert-b" or override:
                # Exercise the same view across the old reference layout and
                # its compact representation. Neither edge owns the actor.
                db.execute("INSERT OR IGNORE INTO context_candidates(candidate_id,candidate_id_json) VALUES(?,?)",
                           (cid, json.dumps(cid)))
                db.execute("INSERT OR IGNORE INTO context_fact_keys(fact_id) VALUES(?)", (fid,))
                db.execute("INSERT INTO compact_context_refs(candidate_key,fact_key,source_identity,artifact_override,"
                           "created_ns,upload_status) SELECT c.id,f.id,?,?,?,'local_manifest' "
                           "FROM context_candidates c,context_fact_keys f WHERE c.candidate_id=? AND f.fact_id=?",
                           (None if override else bytes.fromhex(origin),
                            cid + ":post_context:" + origin if override else None, written, cid, fid))
            else:
                db.execute("INSERT INTO candidate_context_refs(artifact_id,candidate_id,fact_id,candidate_id_json,"
                           "created_ns,upload_status) VALUES(?,?,?,?,?,'local_manifest')",
                           (cid + ":post_context:" + origin, cid, fid, json.dumps(cid), written))
        return fid

    min_ns, max_ns = str(stamp), str(stamp + 500)
    narrow = dict(scope, from_ns=min_ns, until_ns=max_ns)

    query_receipts = []

    def read(request=narrow, expected_rc=0, action="read"):
        wire = sign(request)
        env["EDR_FILE_WRITE_HISTORY_PILOT_GRANT"] = wire
        execute(client, work, (action, database, 0), env, expected_rc)
        if expected_rc:
            assert not receipt.exists()
            query_receipts.append({"scope": request, "status": "refused"})
            return None
        raw = receipt.read_bytes()
        receipt.unlink()
        doc = json.loads(raw)
        assert doc["command_id"] == json.loads(wire)["command_id"]
        detail = doc["receipt"]
        assert detail["scope"] == request and detail["absence_is_evidence"] is False
        assert len(json.dumps(detail, ensure_ascii=False, separators=(",", ":")).encode()) <= request["max_bytes"]
        query_receipts.append({"scope": request, "sha256": hashlib.sha256(raw).hexdigest(), "detail": detail})
        return detail

    with closing(sqlite3.connect(database)) as db, db:
        actual = [context(db, target, path, ns, written, override=target == targets[0])
                  for target, path, ns, written in
                  zip(targets, paths, times, (stamp + 25_000_000_000, stamp - 3, stamp + 17))]
        assert [db.execute("SELECT count(*) FROM context_reference_projection WHERE fact_id=?", (f,)).fetchone()[0]
                for f in actual] == [2, 2, 2]
        context(db, "wrong-tenant", paths[0], times[0], stamp + 1, ("other", *own[1:]))
        context(db, "wrong-endpoint", paths[0], times[0], stamp + 2, (tenant, "other", *own[2:]))
        context(db, "wrong-pid", paths[0], times[0], stamp + 3, (tenant, endpoint, pid + 1, key, birth))
        context(db, "wrong-start", paths[0], times[0], stamp + 4, (tenant, endpoint, pid, "555", birth))
        context(db, "wrong-birth", paths[0], times[0], stamp + 5, (tenant, endpoint, pid, key, str(int(birth) + 1)))
        context(db, "wrong-prefix", r"C:\UserData-other\write.bin", times[0], stamp + 6)
        context(db, "dot-path", r"C:\UserData\..\write.bin", times[0], stamp + 7)
        context(db, "outside-window", paths[0], stamp + 501, stamp + 8)
        context(db, "file-create", paths[0], times[0], stamp + 9, type=10)
        context(db, "unbound", paths[0], times[0], stamp + 10, process_generation_source="process_tree_snapshot")
        context(db, "unknown-target", paths[0], times[0], stamp + 11, source_completeness="NOT_EVALUABLE")
        context(db, "removed-owner", paths[0], times[0], stamp + 12, links=())
        context(db, "truncated-path", paths[0], stamp + 700, stamp + 13, source_truncated_fields="source.file_path")
        cid = f"p0-{endpoint}-e-" + evidence_digest("edr-local-evidence-candidate-v3", endpoint, tenant,
                                                    "source-event", targets[0])
        db.execute("INSERT INTO p0_candidates(candidate_id,endpoint_id,tenant_id,pid,event_time_ns,"
                   "process_start_key,process_creation_filetime_100ns,context_window_state) "
                   "VALUES(?,?,?,?,?,?,?,'interrupted')", (cid, endpoint, tenant, pid+1, times[0], "555", birth))
    detail = read()
    assert detail["rows"] == expected and not detail["output_truncated"] and detail["coverage_status"] == "unknown"
    assert not sidecar.exists(), "the signed query must not create a sidecar"
    with closing(sqlite3.connect(database)) as db, db:
        original, = db.execute("SELECT manifest_template_json FROM context_facts WHERE fact_id=?", (actual[0],)).fetchone()
        altered = original.replace("early.bin", "other.bin")
        assert altered != original
        db.execute("UPDATE context_facts SET manifest_template_json=? WHERE fact_id=?", (altered, actual[0]))
    assert read()["rows"] == expected[1:], "a path with a broken durable commitment was read"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE context_facts SET manifest_template_json=? WHERE fact_id=?", (original, actual[0]))
    assert read(dict(narrow, pid=97200, process_start_key="97200",
                     process_creation_filetime_100ns=str(int(birth) - 100)))["rows"] == []
    assert read(dict(narrow, process_start_key="556"))["rows"] == []
    assert read(dict(narrow, process_creation_filetime_100ns=str(int(birth) + 2)))["rows"] == []
    read(dict(narrow, tenant_id="other"), 4)
    read(dict(narrow, endpoint_id="other"), 4)
    assert read(dict(narrow, from_ns=str(times[1]), until_ns=str(times[1])))["rows"] == expected[1:]
    truncated_at = str(stamp + 700)
    assert read(dict(narrow, from_ns=truncated_at, until_ns=truncated_at))["rows"] == [
        dict(source_event_id="truncated-path", event_time_ns=truncated_at, file_path=paths[0],
             file_path_quality="truncated")]
    expired = str(stamp - 14_400_000_000_000 - 1)
    assert read(dict(narrow, from_ns=expired, until_ns=expired))["rows"] == []
    limited = read(dict(narrow, limit=1))
    assert limited["rows"] == expected[:1] and limited["output_truncated"]
    limited = read(dict(narrow, max_bytes=512))
    assert limited["rows"] == expected[:len(limited["rows"])] and limited["output_truncated"]
    env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData\different"
    assert read()["rows"] == []
    env.pop("EDR_FILE_WRITE_HISTORY_PILOT_ROOT")
    read(narrow, 4)
    env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData"

    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE p0_candidates SET pid=?,process_start_key=? WHERE candidate_id=?", (pid, key, cid))
    assert read()["rows"] == expected[1:], "a candidate for the exact source event is separate from ordinary history"
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("UPDATE p0_candidates SET pid=?,process_start_key='555' WHERE candidate_id=?", (pid+1, cid))

    execute(client, work, ("seed", database, stamp), env)
    assert sidecar.exists()
    with closing(sqlite3.connect(sidecar)) as db, db:
        db.execute("INSERT INTO file_write_history VALUES(?,?,?,?,?,?,?,?,?)",
                   (*own[:2], targets[0], *own[2:], times[0], paths[0], "observed"))
        db.execute("INSERT INTO file_write_history VALUES(?,?,?,?,?,?,?,?,?)",
                   (*own[:2], "side-only", *own[2:], stamp + 50, paths[1], "observed"))
    both = read()
    side_only = dict(source_event_id="side-only", event_time_ns=str(stamp + 50), file_path=paths[1],
                     file_path_quality="observed")
    assert both["rows"] == [expected[0], side_only, *expected[1:]] and not both["output_truncated"]
    with closing(sqlite3.connect(sidecar)) as db, db:
        db.execute("UPDATE file_write_history SET process_start_key='555',event_time_ns=? WHERE source_event_id=?",
                   (stamp + 300, targets[0]))
    assert read()["rows"] == [expected[0], side_only, *expected[1:]], "cross-generation sidecar row influenced result"
    with closing(sqlite3.connect(sidecar)) as db, db:
        db.execute("UPDATE file_write_history SET process_start_key=?,event_time_ns=? WHERE source_event_id=?",
                   (key, stamp + 300, targets[0]))
    conflict = read(dict(narrow, limit=1))
    assert conflict["rows"] == [side_only] and conflict["output_truncated"] and conflict["coverage_status"] == "partial"
    failed_recheck = read(narrow, action="read-recheck-fault")
    assert failed_recheck["rows"] == [side_only] and failed_recheck["output_truncated"]

    # Unrelated subjects and the write clock cannot turn a bounded read into a
    # false empty result. This volume is just over one indexed scan's limit.
    with closing(sqlite3.connect(database)) as db, db:
        doc = json.dumps({"type": 11, "pid": pid+3, "event_time_ns": stamp + 12})
        db.executemany("INSERT INTO context_facts VALUES(?,?,?,?,?,?)",
                       ((f"unrelated-{i}", endpoint, tenant, doc, stamp + 1000 + i, stamp + 1000 + i)
                        for i in range(1050)))
    dense = read()
    assert dense["output_truncated"] and dense["coverage_status"] == "partial"
    assert side_only in dense["rows"] and not any(row["source_event_id"].startswith("unrelated") for row in dense["rows"])
    assert not any(row["source_event_id"] == targets[0] for row in dense["rows"]), \
        "an unrelated fact backlog made a previously suppressed conflicting source visible"

    return {"primary_only_rows": len(expected), "cross_store_rows": len(both["rows"]),
            "off_prefix_conflicts_hidden": True, "checked_conflicts_hidden_on_recheck_error": True,
            "dense_incomplete": True, "queries": query_receipts}


def run(client, root, openssl, original=None, previous_pilot=None):
    key, pub = root / "test.key", root / "test.pub"
    subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(key)],
                   check=True, capture_output=True, timeout=10)
    subprocess.run([openssl, "pkey", "-in", str(key), "-pubout", "-out", str(pub)],
                   check=True, capture_output=True, timeout=10)
    stamp = time.time_ns() - 3_000_000_000
    scope = dict(tenant_id="demand-tenant", endpoint_id="demand-endpoint", pid=97000,
                 process_start_key="97000", process_creation_filetime_100ns="133700000000097000",
                 from_ns=str(stamp - 2_000_000_000), until_ns=str(stamp + 2_000_000_000),
                 limit=50, max_bytes=8192)
    env = os.environ.copy()
    for name in ("EDR_FILE_WRITE_HISTORY_PILOT_GRANT", "EDR_FILE_WRITE_HISTORY_PILOT_ROOT",
                 "EDR_COMMAND_SIGNING_PUBLIC_KEY", "EDR_COMMAND_STATE_DB", "EDR_COMMAND_INBOX_DIR",
                 "EDR_COMMAND_ACK_DIR", "EDR_CMD_AUDIT_PATH"):
        env.pop(name, None)
    env.update(EDR_COMMAND_SIGNING_PUBLIC_KEY_PATH=str(pub))
    before = None
    arms = ([("original", original)] if original else []) + [("disabled", client), ("enabled", client)]
    for name, writer in arms:
        work = root / name
        work.mkdir(mode=0o700)
        database = work / "evidence.db"
        env["EDR_COMMAND_STATE_DIR"] = str(work / "commands")
        if name == "enabled":
            env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData"
        output = execute(writer, work, ("seed", database, stamp), env)
        encoded = [json.loads(line) for line in output.splitlines() if line.startswith('{"id":')]
        assert [r["id"] for r in encoded] == ["pre", "post-one", "post-two"]
        assert all(r["candidate"] == 0 and r["encoded_bytes"] > 0 for r in encoded)
        if before is not None:
            assert before == encoded, "per-event upload disposition, time or protobuf changed"
        before = encoded
        with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True)) as db:
            assert all(db.execute("SELECT count(*) FROM " + table).fetchone()[0] == 0
                       for table in ("p0_candidates", "context_facts"))
        assert Path(str(database) + ".file-write-history-pilot").exists() == (name == "enabled")

    receipt = Path(str(database) + ".file-write-history-receipt.json")
    def query(wire, expected):
        env["EDR_FILE_WRITE_HISTORY_PILOT_GRANT"] = wire
        execute(client, work, ("read", database, 0), env, expected)

    def sign(request, **params):
        return signed_grant(key, request, openssl=openssl, **params)

    good = sign(scope)
    tampered = json.loads(good)
    tampered["payload"] = tampered["payload"].replace('"limit":50', '"limit":49')
    negatives = [json.dumps(tampered), sign(scope, kind="alert_window_query_v2"),
                 sign(scope, issued_ms=time.time_ns() // 1_000_000 - 120_000),
                 sign(dict(scope, tenant_id="other")), sign(dict(scope, endpoint_id="other")),
                 sign(dict(scope, pid=0)), sign(dict(scope, extra_field="forbidden"))]
    for wire in negatives:
        query(wire, 4)
        assert not receipt.exists(), "invalid grant produced a receipt"
    query(good, 0)
    result = json.loads(receipt.read_bytes())
    assert result["command_id"] == json.loads(good)["command_id"]
    detail = result["receipt"]
    assert detail["scope"] == scope and detail["absence_is_evidence"] is False
    assert detail["output_truncated"] is False
    truth = list(zip(("pre", "post-one", "post-two"),
                     (r"C:\UserData\required-pre.bin", r"C:\UserData\required-post.bin", r"C:\UserData\required-post.bin"),
                     (stamp-1_000_000_000, stamp+1_000_000_000, stamp+1_001_000_000)))
    observed = [(x["source_event_id"], x["file_path"], int(x["event_time_ns"])) for x in detail["rows"]]
    assert observed == truth
    receipt.rename(work / "verified-receipt.json")
    query(good, 4)
    assert not receipt.exists(), "read replay was accepted after another process restart"
    other = sign(dict(scope, process_creation_filetime_100ns="133700000000097001"))
    query(other, 0)
    assert json.loads(receipt.read_bytes())["receipt"]["rows"] == []
    receipt.rename(work / "wrong-generation.json")
    # Recreate the exact durable prefix of an interrupted read in this private
    # fixture. A fresh process must reject an already started grant even when
    # the previous process could not append its terminal record.
    ledger = work / "commands" / "command_state.jsonl"
    command_id = result["command_id"]
    lines = ledger.read_bytes().splitlines(keepends=True)
    started = next(i for i, line in enumerate(lines) if
                   json.loads(line).get("command_id") == command_id and json.loads(line).get("final") == 0)
    ledger.write_bytes(b"".join(lines[:started + 1]))
    query(good, 4)
    assert not receipt.exists(), "interrupted grant was used twice"

    # Seed an independent full buffer, then exercise the same signature and
    # process-restart boundary for a scoped refusal with no fact at that time.
    work = root / "overflow"
    work.mkdir(mode=0o700)
    database = work / "evidence.db"
    receipt = Path(str(database) + ".file-write-history-receipt.json")
    env["EDR_COMMAND_STATE_DIR"] = str(work / "commands")
    execute(client, work, ("seed-overflow", database, stamp), env)

    def read_detail(request, reader=client):
        env["EDR_FILE_WRITE_HISTORY_PILOT_GRANT"] = sign(request)
        execute(reader, work, ("read", database, 0), env)
        detail = json.loads(receipt.read_bytes())["receipt"]
        receipt.unlink()
        assert detail["scope"] == request and detail["absence_is_evidence"] is False
        return detail

    overflow = read_detail(scope)
    assert [row["source_event_id"] for row in overflow["rows"]] == [
        f"overflow-{i:02d}" for i in range(16)]
    assert not overflow["output_truncated"] and overflow["coverage_status"] == "unknown"
    assert overflow["observed_refusals"] == {"pending_buffer_full": 1}
    if previous_pilot is not None:
        old_detail = read_detail(scope, previous_pilot)
        assert old_detail == {k: v for k, v in overflow.items() if k != "observed_refusals"}
    refused_at = str(stamp + 16_000_000)
    refused_only = dict(scope, from_ns=refused_at, until_ns=refused_at, max_bytes=512)
    detail = read_detail(refused_only)
    assert detail["rows"] == [] and not detail["output_truncated"]
    assert detail["observed_refusals"] == {"pending_buffer_full": 1}
    for request in (dict(refused_only, from_ns=str(int(refused_at) + 1),
                         until_ns=str(int(refused_at) + 1)),
                    dict(refused_only, process_creation_filetime_100ns="133700000000097001")):
        detail = read_detail(request)
        assert detail["rows"] == [] and "observed_refusals" not in detail
    env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData\separate"
    detail = read_detail(refused_only)
    assert detail["rows"] == [] and "observed_refusals" not in detail
    query(sign(scope), 4)
    assert not receipt.exists(), "old-directory facts crossed the directory boundary"
    linked = run_linked(client, root, env, sign, scope, stamp)
    return dict(arms=[n for n, _ in arms], source_rows=encoded, signed_rows=len(observed),
                unchanged_legacy_candidates=0, wrong_generation_rows=0, denied_grants=len(negatives),
                replay_denied_after_restart=True, interrupted_grant_replay_denied=True,
                signed_overflow_rows=len(overflow["rows"]), signed_refusals=overflow["observed_refusals"],
                previous_pilot_reader_checked=previous_pilot is not None, linked=linked,
                verified_receipt=result, receipt_sha256=hashlib.sha256(
                    (root / "enabled" / "verified-receipt.json").read_bytes()).hexdigest())


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("client", type=Path)
    p.add_argument("--original", type=Path, help="same fixture linked to the unmodified original runtime")
    p.add_argument("--previous-pilot", type=Path, help="previous pilot for an additive-schema read check")
    p.add_argument("--openssl", default=shutil.which("openssl"))
    p.add_argument("--report", type=Path)
    args = p.parse_args()
    with tempfile.TemporaryDirectory(prefix="edr-history-contract-") as temp:
        report = run(args.client.resolve(), Path(temp).resolve(), args.openssl,
                     args.original.resolve() if args.original else None,
                     args.previous_pilot.resolve() if args.previous_pilot else None)
    summary = json.dumps(report, indent=2)
    if args.report:
        with args.report.open("x", encoding="ascii") as stream:
            stream.write(summary + "\n")
    print(summary)
