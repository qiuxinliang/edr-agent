"""Compare original facts with the independently authorized write-request projection."""
import argparse
import json
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import shutil
import subprocess
import tempfile
import time

from sign_file_write_history_pilot import signed_grant
from test_file_write_history_restart import execute


def run(client, root, key, stamp, arm, openssl):
    workspace = root / arm
    workspace.mkdir()
    path = workspace / "cache.db"
    sidecar = Path(f"{path}.file-write-history-pilot")
    receipt = Path(f"{path}.file-write-source-receipt.json")
    legacy_receipt = Path(f"{path}.file-write-history-receipt.json")
    env = dict(os.environ, EDR_FILE_WRITE_HISTORY_PILOT_ROOT=r"C:\UserData",
               EDR_COMMAND_STATE_DIR=str(workspace / "commands"),
               EDR_COMMAND_SIGNING_PUBLIC_KEY=(root / "public.pem").read_text())
    scope = dict(tenant_id="demand-tenant", endpoint_id="demand-endpoint", pid=97000,
                 process_start_key="97000", process_creation_filetime_100ns="133700000000097000",
                 from_ns=str(stamp), until_ns=str(stamp + 20_000_000), limit=50, max_bytes=8192)

    execute(client, workspace, (arm, path, stamp), env)
    with closing(sqlite3.connect(sidecar)) as db:
        assert db.execute("SELECT source_event_id FROM file_write_history").fetchall() == [("request-off-zero",)]
        extra_table = db.execute("SELECT count(*) FROM sqlite_master WHERE name='file_write_requests'").fetchone()[0]
        assert extra_table == (arm == "seed-requests")
        if extra_table:
            assert db.execute("SELECT count(*) FROM file_write_requests").fetchone()[0] == 3
    with closing(sqlite3.connect(path)) as db:
        main_facts = db.execute("SELECT manifest_template_json FROM context_facts").fetchall()
        assert main_facts
    base_facts, retained_requests = [], {}
    for (raw,) in main_facts:
        manifest = json.loads(raw)
        if "write_request" in manifest:
            retained_requests[manifest["source_event_id"]] = manifest["write_request"]
            raw = raw.rsplit(',"write_request":', 1)[0] + '}'
        base_facts.append(raw)
    # Only existing post-window facts gain the field. The pre-window write
    # still uses the independent pilot path, with no new unanchored main row.
    assert set(retained_requests) == ({"request-off-64", "request-reused-path"} if extra_table else set())

    env["EDR_FILE_WRITE_HISTORY_PILOT_GRANT"] = signed_grant(key, scope, openssl=openssl)
    execute(client, workspace, ("read", path, 0), env)
    legacy = json.loads(legacy_receipt.read_text())["receipt"]
    assert legacy["schema"] == "edr.file-write-history.v1"
    assert len(legacy["rows"]) == 3 and all("write_request" not in row for row in legacy["rows"])

    env["EDR_FILE_WRITE_SOURCE_PILOT_GRANT"] = signed_grant(key, scope, openssl=openssl)
    execute(client, workspace, ("read-requests", path, 0), env, expected=4)
    assert not receipt.exists()
    env["EDR_FILE_WRITE_SOURCE_PILOT_GRANT"] = signed_grant(
        key, dict(scope, process_creation_filetime_100ns="133700000000097001"), kind="file_write_source_v1", openssl=openssl)
    execute(client, workspace, ("read-requests", path, 0), env)
    assert not json.loads(receipt.read_text())["receipt"]["rows"]
    receipt.unlink()
    env["EDR_FILE_WRITE_SOURCE_PILOT_GRANT"] = signed_grant(key, scope, kind="file_write_source_v1", openssl=openssl)
    execute(client, workspace, ("read-requests", path, 0), env)
    result = json.loads(receipt.read_text())["receipt"]
    assert result["schema"] == "edr.file-write-source.v1"
    found = []
    assert len(result["rows"]) == len(legacy["rows"])
    for row, original in zip(result["rows"], legacy["rows"]):
        assert row.pop("file_identity") is None and row.pop("completed_bytes") is None
        detail = row.pop("write_request")
        found.append(detail)
        assert row == original
    if arm == "seed-requests":
        values = [(d["provider_byte_offset"], d["requested_bytes"], d["io_flags"]) for d in found]
        assert values == [("0", 17, 0), ("4294967327", 89, 0x80000002), ("18446744073709551615", 0, 0)]
        assert [d["event_version"] for d in found] == [0, 1, 1]
        assert all(d["event_id"] == 16 for d in found)
        assert retained_requests == dict(zip((row["source_event_id"] for row in legacy["rows"][1:]), found[1:]))
    else:
        assert found == [None, None, None]
    print(f"{arm} original_rows=3 request_rows={sum(value is not None for value in found)} "
          f"sidecar_bytes={sidecar.stat().st_size}")
    return legacy, sorted(base_facts)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("client", type=Path)
    parser.add_argument("--openssl", default=shutil.which("openssl"))
    args = parser.parse_args()
    client = args.client.resolve()
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp).resolve()
        key = root / "key.pem"
        subprocess.run([args.openssl, "genpkey", "-algorithm", "ED25519", "-out", str(key)], check=True)
        subprocess.run([args.openssl, "pkey", "-in", str(key), "-pubout", "-out", str(root / "public.pem")], check=True)
        stamp = time.time_ns() - 1_000_000_000
        assert run(client, root, key, stamp, "seed-requests-legacy", args.openssl) == run(
            client, root, key, stamp, "seed-requests", args.openssl)
