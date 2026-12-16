"""Signed cache settings, typed ACK, withdrawal and cold restart over loopback mTLS."""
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

CAPABILITY = "X-EDR-Evidence-Cache-Policy"
DEFAULT = dict(include_runtime_writes=False, include_system_dll=False, ordinary_dedup=True,
               file_write_coalesce_ms=250, ordinary_history="disabled")
FULL = dict(DEFAULT, include_runtime_writes=True, include_system_dll=True,
            ordinary_dedup=False, file_write_coalesce_ms=0)
PARTIAL = dict(DEFAULT, include_system_dll=True)
OVERRIDE = ("[evidence_cache]\ninclude_runtime_writes=true\ninclude_system_dll=true\n"
            "ordinary_dedup=false\nfile_write_coalesce_ms=0\n")
OMISSION = "[synthetic]\nversion=1\n"
PART = "[evidence_cache]\ninclude_system_dll=true\nfile_write_coalesce_ms=250\n"


class Receiver(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    plan = []
    receipts = {}
    calls = 0
    unchanged_files = []

    def log_message(self, *_):
        pass

    def reply(self, body, headers=None, status=200):
        self.send_response(status)
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def do_GET(self):
        assert self.path == "/api/v1/agent/runtime-policy.toml" and self.connection.getpeercert()
        assert self.headers.get_all(CAPABILITY) == ["1"]
        sequence, text, mode = self.plan[self.calls]
        type(self).calls += 1
        body = text.encode()
        if mode == "unsigned":
            self.reply(body)
            return
        identity = dict(schema="agent-config-signature-v1", version=f"cache-test-{sequence}",
                        sequence=sequence, configHash=hashlib.sha256(body).hexdigest(),
                        previousHash="", nonce=f"cache-{self.calls}",
                        expiresAt="2099-01-01T00:00:00Z", signingKeyId="synthetic-key")
        payload = json.dumps(identity, separators=(",", ":")).encode()
        signature = hmac.digest(SECRET.encode(), payload, "sha256")
        conditional = mode in ("unchanged", "duplicate")
        if conditional:
            assert identity["configHash"] in self.headers["If-None-Match"]
            self.unchanged_files.append(durable_state(self.server.config))
        self.reply(b"" if conditional else body, {
            "X-Rules-Version": identity["version"], "X-Agent-Config-Hash": identity["configHash"],
            "X-Agent-Config-Sequence": str(sequence), "X-Agent-Config-Previous-Hash": "",
            "X-Agent-Config-Nonce": identity["nonce"], "X-Agent-Config-Expires-At": identity["expiresAt"],
            "X-Agent-Config-Signing-Key": identity["signingKeyId"], "X-Agent-Config-Signed-Payload": b64(payload),
            "X-Agent-Config-Signature": b64(signature),
        }, 304 if conditional else 200)

    def do_POST(self):
        assert self.path == "/api/v1/ingest/config-status" and self.connection.getpeercert()
        assert self.headers.get_all(CAPABILITY) == ["1"]
        data = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.receipts[self.calls] = data
        self.reply(b'{"data":{"accepted":true}}')


def durable_state(config):
    result = []
    for path in (config, config.parent / "state" / "last_good_agent.toml"):
        stat = path.stat()
        result.append((stat.st_ino, stat.st_mtime_ns, hashlib.sha256(path.read_bytes()).digest()))
    return result


def exercise(client, root, base, server):
    config = root / "agent.toml"
    server.config = config
    config.write_text('[agent]\ntenant_id="synthetic-tenant"\nendpoint_id="synthetic-endpoint"\n'
                      '[config_signing]\nsigning_key_id="synthetic-key"\nsignature_required=false\n')
    env = dict(os.environ, EDR_AGENT_CONFIG_SIGNING_SECRET=SECRET, EDR_REMOTE_CONFIG_AUTO_PULL="1",
               EDR_REMOTE_CONFIG_URL=f"{base}/agent/runtime-policy.toml", EDR_REMOTE_CONFIG_POLL_S="60",
               EDR_AGENT_CONFIG_SIGNATURE_REQUIRED="0", EDR_ORDINARY_HISTORY="0")
    args = [client, base, str(root / "ca.pem"), str(root / "client.pem"), str(root / "client.key"),
            str(root / "queue.db"), str(config)]

    def run(initial, plans):
        offset = Receiver.calls
        Receiver.plan.extend(entry[:3] for entry in plans)
        result = subprocess.run(args + [str(len(plans))], env=env, check=True, timeout=15,
                                stdout=subprocess.PIPE, text=True)
        snapshots = [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")]
        assert len(snapshots) == len(plans) + 1 and Receiver.calls == len(Receiver.plan)
        for pull, expected in enumerate([initial] + [entry[3] for entry in plans]):
            state = expected or DEFAULT
            assert snapshots[pull] == dict(state, configured=bool(expected), pull=pull), snapshots[pull]
            if not pull:
                continue
            mode = plans[pull - 1][2]
            receipt = Receiver.receipts.get(offset + pull)
            if mode == "duplicate":
                assert receipt is None
                continue
            # Identical consecutive parse failures share one rate-limited receipt.
            if mode == "repeat" and receipt is None:
                continue
            assert receipt is not None, (offset + pull, mode)
            accepted = mode in ("signed", "unchanged")
            assert receipt["verified"] is accepted and receipt["apply_status"] == ("applied" if accepted else "failed")
            expected_payload = dict(source="agent-runtime-policy", verified=accepted)
            if accepted and expected:
                expected_payload["evidence_cache_policy"] = expected
            assert receipt["payload"] == expected_payload
            print(json.dumps(dict(step=offset + pull, mode=mode, payload=receipt["payload"])))

    # Missing signature in legacy optional mode, last-good write failure, and bounded retry.
    blocked = root / "state" / "last_good_agent.toml"
    blocked.mkdir(parents=True)
    run(None, [(1, OVERRIDE, "unsigned", None), (2, OVERRIDE, "failed", None)])
    blocked.rmdir()
    run(None, [(2, OVERRIDE, "signed", FULL), (3, OVERRIDE, "unchanged", FULL),
               (3, OVERRIDE, "duplicate", FULL), (4, OMISSION, "unsigned", FULL)])
    assert len(Receiver.unchanged_files) == 2
    assert all(state == durable_state(config) for state in Receiver.unchanged_files)
    malformed = ["ordinary_dedup=1", "file_write_coalesce_ms=-1", "file_write_coalesce_ms=251",
                 "file_write_coalesce_ms=0.5", "unknown=true", "", "include_system_dll=true\ninclude_system_dll=false"]
    run(FULL, [(1, OMISSION, "rollback", FULL)] +
        [(4 + i, "[evidence_cache]\n" + bad + "\n", "repeat" if i else "invalid", FULL)
         for i, bad in enumerate(malformed)] + [(12, PART, "signed", PARTIAL)])
    run(PARTIAL, [(13, OMISSION, "signed", None)])
    run(None, [])
    assert "[evidence_cache]" not in config.read_text()
    print(f"{Receiver.calls} authenticated transport pulls, {len(Receiver.receipts)} receipts; "
          "live, persisted and restarted cache policies agree")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="edr-cache-policy-") as temp:
        root = Path(temp)
        openssl_certificates(root)
        with http.server.ThreadingHTTPServer(("127.0.0.1", 0), Receiver) as server:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(root / "server.pem", root / "server.key")
            context.load_verify_locations(root / "ca.pem")
            context.verify_mode = ssl.CERT_REQUIRED
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                exercise(args.client, root, f"https://127.0.0.1:{server.server_port}/api/v1", server)
            finally:
                server.shutdown()
                thread.join(timeout=5)


if __name__ == "__main__":
    main()
