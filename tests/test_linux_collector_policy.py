"""Loopback mTLS policy and health exchange with isolated Linux sensor inputs."""
import argparse
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import ssl
import subprocess
import tempfile
import threading

from test_conditional_policy import SECRET, b64
from test_egress_tls_receiver import openssl_certificates


SOURCES = ("inotify", "auditd", "ebpf")
# None restores the local baseline. Step 4 attempts unsigned removal.
OVERRIDES = (7, 6, 5, 3, None, 0, 7, None, 7, 1, 1, 1, 1)
RUNNING = (7, 6, 5, 3, 3, 0, 7, 1, 1, 1, 1, 1, 1)
UNSIGNED = {4: 3, 11: 10}


class Receiver(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    calls = []
    receipts = []
    health = []
    bait = []

    def log_message(self, *_):
        pass

    def reply(self, response, headers=()):
        self.send_response(200)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)
        self.wfile.flush()

    def do_GET(self):
        assert self.path == "/api/v1/agent/runtime-policy.toml"
        assert self.connection.getpeercert()
        index = len(self.calls)
        mode = OVERRIDES[index]
        text = "[collection]\netw_enabled = " + ("true\n" if mode is None else "false\n")
        if mode is not None:
            text += "\n[linux_collectors]\n"
            for bit, source in enumerate(SOURCES):
                text += f"{source}_enabled = {str(bool(mode & (1 << bit))).lower()}\n"
        if index in (2, 3, 9, 10, 12):
            text += "\n[policy_v2]\nransomware_managed_bait = true\n"
        if index in (9, 10):
            text += 'ransomware_managed_bait_locations = "docs,projects"\n'
            text += f"ransomware_managed_bait_interval_s = {5 if index == 9 else 30}\n"
        text += f"\n# policy iteration {index}\n"
        body = text.encode()
        digest = hashlib.sha256(body).hexdigest()
        self.calls.append(digest)
        if index in UNSIGNED:
            self.reply(body)
            return
        identity = dict(schema="agent-config-signature-v1", version=f"collector-test-{index}", sequence=index + 1,
                        configHash=digest, previousHash="", nonce=f"collector-test-{index}",
                        expiresAt="2099-01-01T00:00:00Z", signingKeyId="synthetic-key")
        payload = json.dumps(identity, separators=(",", ":")).encode()
        self.reply(body, {
            "X-Rules-Version": identity["version"], "X-Agent-Config-Hash": digest,
            "X-Agent-Config-Sequence": str(identity["sequence"]), "X-Agent-Config-Previous-Hash": "",
            "X-Agent-Config-Nonce": identity["nonce"], "X-Agent-Config-Expires-At": identity["expiresAt"],
            "X-Agent-Config-Signing-Key": identity["signingKeyId"], "X-Agent-Config-Signed-Payload": b64(payload),
            "X-Agent-Config-Signature": b64(hmac.digest(SECRET.encode(), payload, "sha256")),
        }.items())

    def do_POST(self):
        assert self.connection.getpeercert()
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/api/v1/ingest/config-status":
            self.receipts.append(data)
        elif self.path == "/api/v1/ingest/engine-health":
            self.health.append(data["engine_health"]["sensor_health"]["linux_collectors"])
            self.bait.append(data["engine_health"]["managed_ransom_bait"])
        else:
            raise AssertionError(self.path)
        self.reply(b'{"data":{"accepted":true}}')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", required=True)
    args = parser.parse_args()
    if os.geteuid() != 0:
        print("Requires root-owned sensor inputs. Run in an isolated Linux container.")
        return 77
    with tempfile.TemporaryDirectory(prefix="edr-collector-policy-") as temp:
        root = Path(temp)
        openssl_certificates(root)
        (root / "watch").mkdir()
        (root / "shares").mkdir()
        (root / "backups").mkdir()
        (root / "audit.log").touch(mode=0o600)
        os.mkfifo(root / "probe.fifo", 0o600)
        config = root / "agent.toml"
        config.write_text('[agent]\ntenant_id="synthetic-tenant"\nendpoint_id="synthetic-endpoint"\n'
                          '[config_signing]\nsigning_key_id="synthetic-key"\nsignature_required=false\n'
                          '[collection]\netw_enabled=true\nauditd_enabled=false\nebpf_enabled=false\n')
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "server.pem", root / "server.key")
            context.load_verify_locations(root / "ca.pem")
            context.verify_mode = ssl.CERT_REQUIRED
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"https://127.0.0.1:{server.server_port}/api/v1"
            env = dict(os.environ, EDR_AGENT_CONFIG_SIGNING_SECRET=SECRET, EDR_REMOTE_CONFIG_AUTO_PULL="1",
                       EDR_REMOTE_CONFIG_URL=f"{base}/agent/runtime-policy.toml", EDR_REMOTE_CONFIG_POLL_S="60",
                       EDR_AGENT_CONFIG_SIGNATURE_REQUIRED="0", EDR_LINUX_AUDITD="0", EDR_LINUX_EBPF_TRACE_PIPE="1",
                       EDR_INOTIFY_PATHS=str(root / "watch"), EDR_LINUX_AUDITD_LOG=str(root / "audit.log"),
                       EDR_MANAGED_RANSOM_BAIT_PATH=str(root / "independent-test-document.txt"),
                       EDR_MANAGED_RANSOM_BAIT_LOCATIONS=f"docs={root / 'shares' / 'docs.txt'};"
                                                       f"projects={root / 'backups' / 'projects.txt'}",
                       EDR_LINUX_EBPF_TRACE_PIPE_PATH=str(root / "probe.fifo"))
            try:
                subprocess.run([args.client, base, str(root / "ca.pem"), str(root / "client.pem"),
                                str(root / "client.key"), str(root / "queue.db"), str(config)],
                               env=env, check=True, timeout=43)
            finally:
                server.shutdown()
                thread.join(timeout=2)

        assert len(Receiver.calls) == len(OVERRIDES)
        assert len(Receiver.receipts) == len(OVERRIDES)
        assert len(Receiver.health) == len(OVERRIDES)
        assert len(Receiver.bait) == len(OVERRIDES)
        for index, (receipt, payload) in enumerate(zip(Receiver.receipts, Receiver.health)):
            digest = Receiver.calls[UNSIGNED.get(index, index)]
            assert payload["policy_hash"] == digest
            bait = Receiver.bait[index]
            assert bait["policy_hash"] == digest
            assert bait["status"] == {2: "monitoring", 3: "modified", 4: "modified", 12: "modified"}.get(index, "disabled"), bait
            assert bait["check_interval_s"] == {2: 10, 3: 10, 4: 10, 9: 5, 10: 30, 11: 30, 12: 10}.get(index, 0), bait
            assert (bait["last_trigger_unix_ms"] > 0) == (index in (3, 4, 12))
            if index in (4, 12):
                assert bait["last_trigger_unix_ms"] == Receiver.bait[3]["last_trigger_unix_ms"]
            if index in (9, 10, 11):
                placements = {entry["location_id"]: entry for entry in bait["locations"]}
                assert set(placements) == {"docs", "projects"}
                assert placements["docs"]["status"] == ("monitoring" if index == 9 else "modified")
                assert placements["projects"]["status"] == ("monitoring" if index == 9 else "missing")
                if index == 11:
                    assert bait["locations"] == Receiver.bait[10]["locations"]
            else:
                assert "locations" not in bait
            if index in UNSIGNED:
                assert receipt["apply_status"] == "failed"
                assert receipt["reject_reason"] == "config_validation_failed" and not receipt["verified"]
            else:
                assert receipt["apply_status"] == "applied" and receipt["config_hash"] == digest and receipt["verified"]
            for bit, source in enumerate(SOURCES):
                sensor = payload["sources"][source]
                running = bool(RUNNING[index] & (1 << bit))
                enabled = running or index == 8
                assert sensor["enabled"] == enabled and sensor["running"] == running, (index, source, sensor)
                assert (sensor["events"] > 0) == running, (index, source, sensor)
            if index == 8:
                assert payload["sources"]["auditd"]["reason"] == "open_failed"
                assert payload["sources"]["ebpf"]["reason"] == "trace_pipe_open_failed"
        assert (root / "shares" / "docs.txt").read_text() == "dedicated bait mutation\n"
        assert not (root / "backups" / "projects.txt").exists()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
