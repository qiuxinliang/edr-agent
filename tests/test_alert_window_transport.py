"""Exercise the production signed sender against one mutually authenticated loopback receiver."""
import hashlib
import hmac
import json
import ssl
import subprocess
import sys
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from retention_comparison_support import runtime_environment
from test_egress_tls_receiver import openssl_certificates


class ReceiptHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass  # The test records routes, lengths and identities without logging evidence.

    def do_POST(self):
        self.server.paths.append(self.path)
        wire = self.rfile.read(int(self.headers["Content-Length"]))
        digest = hashlib.sha256(wire).hexdigest()
        assert self.connection.getpeercert()
        assert self.path == "/api/v1/ingest/alert-window-result"
        assert self.headers["Authorization"] == "Bearer synthetic-token"
        assert self.headers["X-EDR-Key-ID"] == "synthetic-key"
        assert self.headers["X-EDR-Content-SHA256"] == digest
        canonical = "\n".join(("REQSIG-V1", "POST", self.path, self.headers["X-EDR-Timestamp-Ms"],
                               self.headers["X-EDR-Nonce"], digest, "ep")).encode()
        assert hmac.compare_digest(self.headers["X-EDR-Signature"], hmac.new(b"synthetic", canonical, "sha256").hexdigest())
        record = json.loads(wire)["result"]
        assert record["command_type"] == self.server.command_type and record["endpoint_id"] == "ep"
        assert record["soar_correlation_id"] == record["command_id"]
        detail = json.loads(record["detail_utf8"])
        if self.server.command_type == "ordinary_history_v2":
            assert detail["schema"] == "edr.ordinary-history.v2"
            assert detail["scope"]["kind"] == self.server.command_type
            assert detail["absence_is_evidence"] is False and detail["rows"]
            assert len(record["detail_utf8"].encode()) <= detail["scope"]["max_bytes"] <= 8192
        else:
            assert detail["rows"][0]["remote_port"] == 51742
        self.server.digests.append(digest)
        exact = hashlib.sha256(record["detail_utf8"].encode()).hexdigest()
        count = len(self.server.digests)
        body = {"data": {"accepted": True, "complete": True, "command_id": record["command_id"],
                         "endpoint_id": "ep", "result_sha256": exact if count == 3 else "0" * 64}}
        if count == 1:
            body = {"message": "synthetic-proxy-reflection-must-not-be-logged"}
        response = json.dumps(body).encode()
        self.send_response(self.server.first_status if count == 1 else 200)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)


def exercise(option, command_type, first_status=404):
    with tempfile.TemporaryDirectory(prefix="edr-window-mtls-") as tmp:
        root = Path(tmp)
        openssl_certificates(root)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(root / "server.pem", root / "server.key")
        tls.load_verify_locations(root / "ca.pem")
        tls.verify_mode = ssl.CERT_REQUIRED
        with ThreadingHTTPServer(("127.0.0.1", 0), ReceiptHandler) as server:
            server.socket = tls.wrap_socket(server.socket, server_side=True)
            server.command_type = command_type
            server.first_status = first_status
            server.paths, server.digests = [], []
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                base = f"https://127.0.0.1:{server.server_port}/api/v1"
                env = runtime_environment(root)
                env.update(EDR_CONTROL_HTTP2_ENABLED="0", EDR_CONTROL_HTTP2_REQUIRE="0", EDR_CONTROL_HTTP1_FALLBACK="1")
                if first_status in (401, 403):
                    env["EDR_TEST_HISTORY_DENIAL_STATUS"] = str(first_status)
                result = subprocess.run([sys.argv[1], option, base], cwd=tmp, capture_output=True,
                                        timeout=25, env=env)
                assert b"synthetic-proxy-reflection-must-not-be-logged" not in result.stderr
                if result.returncode:
                    raise RuntimeError(f"{command_type} HTTP {first_status} received {len(server.paths)} requests, "
                                       f"validated {len(server.digests)}\n" + result.stderr.decode(errors="replace")[-2400:])
                expected = 3 if first_status == 404 else 1
                assert server.paths == ["/api/v1/ingest/alert-window-result"] * expected
                assert len(set(server.digests)) == 1 and len(server.digests) == expected
                print(f"{command_type} HTTP {first_status} validated {len(server.digests)} private requests")
            finally:
                server.shutdown()
                thread.join()


if __name__ == "__main__":
    exercise("--private-transport", "alert_window_query_v2")
    for status in (404, 401, 403):
        exercise("--private-history-transport", "ordinary_history_v2", status)
