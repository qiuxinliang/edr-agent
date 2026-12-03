"""Compare identical pilot writes and a real alert across a disconnected receiver and process restart."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import socket
import sqlite3
import subprocess
import tempfile
import time

from test_egress_tls_receiver import Receiver, openssl_certificates


def rows(queue):
    with closing(sqlite3.connect(queue.as_uri() + "?mode=ro", uri=True)) as db:
        return {batch: dict(sha256=hashlib.sha256(payload).hexdigest(), bytes=len(payload),
                            status=status, retries=retry)
                for batch, payload, status, retry in db.execute(
                    "SELECT batch_id,payload,status,retry_count FROM event_queue")}


def arm(client, root, certs, stamp, enabled):
    root.mkdir(mode=0o700)
    cache, queue = root / "evidence.db", root / "queue.db"
    env = os.environ.copy()
    env.pop("EDR_FILE_WRITE_HISTORY_PILOT_ROOT", None)
    env.pop("EDR_FILE_WRITE_HISTORY_PILOT_GRANT", None)
    env.update(EDR_COMMAND_STATE_DIR=str(root / "cmd"), EDR_EVIDENCE_CACHE_PATH=str(cache),
               EDR_TEST_FILE_HISTORY_NS=str(stamp))
    if enabled:
        env["EDR_FILE_WRITE_HISTORY_PILOT_ROOT"] = r"C:\UserData"
    with socket.socket() as offline:
        # Reserve the exact receiver address without listening. TCP connects fail
        # during this phase. Restore a verified mTLS receiver on the same port.
        offline.bind(("127.0.0.1", 0))
        port = offline.getsockname()[1]
        args = [str(client), f"https://127.0.0.1:{port}/api/v1", str(certs / "ca.pem"),
                str(certs / "client.pem"), str(certs / "client.key"), str(queue)]
        stage = subprocess.run(args + ["file-history-offline"], cwd=root, env=env,
                               capture_output=True, text=True, check=True, timeout=20)
    metrics = [json.loads(line) for line in stage.stdout.splitlines() if line.startswith("{")]
    assert metrics[-1] == {"detected": 1, "failed_checks": 0}
    pending = rows(queue)
    assert set(pending) == {"tls-ordinary", "tls-ack-lost"}
    ordinary, alert = pending["tls-ordinary"], pending["tls-ack-lost"]
    assert ordinary["status"] == "policy_held" and alert["status"] == "pending" and alert["retries"] >= 1
    sidecar = Path(str(cache) + ".file-write-history-pilot")
    assert sidecar.exists() == enabled
    if enabled:
        with closing(sqlite3.connect(sidecar.as_uri() + "?mode=ro", uri=True)) as db:
            assert db.execute("SELECT count(*) FROM file_write_history").fetchone() == (3,)
    sink = Receiver(certs, "server", root / "receiver.db", port=port)
    try:
        # Existing resume path reopens the original queue. The receiver commits,
        # withholds its first ACK, then acknowledges the exact original payload.
        resumed = subprocess.run(args + ["resume-after-crash"], cwd=root, env=env,
                                 check=True, capture_output=True, text=True, timeout=25)
        assert json.loads(resumed.stdout.strip().splitlines()[-1])["enqueued"] == 0
        with closing(sqlite3.connect(sink.database)) as db:
            assert db.execute("SELECT batch_id,sha,observations FROM receipt").fetchall() == [
                ("tls-ack-lost", alert["sha256"], 2)]
        assert rows(queue) == {"tls-ordinary": ordinary} and not sink.errors
    finally:
        sink.finish()
    return {"inputs": metrics[:-1], "offline_queue": pending, "durable_alerts": 1,
            "receive_count": 2, "ordinary_held_after_restart": True}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", type=Path)
    parser.add_argument("--original", type=Path, help="same TLS client harness linked to original sources")
    parser.add_argument("--report", type=Path)
    parser.add_argument("--openssl", help="OpenSSL CLI for the isolated fixture certificates")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="edr-history-offline-") as work:
        root = Path(work).resolve()
        stamp = time.time_ns() - 3_000_000_000
        openssl_certificates(root, args.openssl)
        results = {}
        for label, client, enabled in ([("original", args.original, False)] if args.original else []) + [
                ("disabled", args.candidate, False), ("enabled", args.candidate, True)]:
            results[label] = arm(client.resolve(), root / label, root, stamp, enabled)
        assert all(results[k] == results["enabled"] for k in results)
    summary = json.dumps(results, indent=2)
    if args.report:
        with args.report.open("x", encoding="ascii") as output:
            output.write(summary + "\n")
    print(summary)
