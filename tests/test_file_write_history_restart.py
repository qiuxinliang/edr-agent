"""Run the isolated cache owner and signed consumer in distinct OS processes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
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
    return dict(arms=[n for n, _ in arms], source_rows=encoded, signed_rows=len(observed),
                unchanged_legacy_candidates=0, wrong_generation_rows=0, denied_grants=len(negatives),
                replay_denied_after_restart=True, interrupted_grant_replay_denied=True,
                signed_overflow_rows=len(overflow["rows"]), signed_refusals=overflow["observed_refusals"],
                previous_pilot_reader_checked=previous_pilot is not None,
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
