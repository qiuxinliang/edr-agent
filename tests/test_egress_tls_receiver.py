#!/usr/bin/env python3
"""Repeatable loopback mTLS receiver; no production URL, credentials or queue.

Run with --client PATH. OpenSSL generates temporary CA/server/client keys;
normal certificate chain and DNS verification remain enabled. SQLite FULL
commits precede receipts. Only synthetic counters/hashes appear in the report.
"""
import argparse
from contextlib import closing
import base64
import errno
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import re
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time


def current_p0_ir_schema():
    """Use the same single matcher authority as the compiled HTTP owners."""
    header = Path(__file__).resolve().parents[1] / "include/edr/p0_rule_ir.h"
    definitions = re.findall(
        r"^\s*#\s*define\s+EDR_P0_RULE_IR_SCHEMA_VERSION\b([^\r\n]*)$",
        header.read_text(encoding="utf-8"), re.MULTILINE)
    value = re.fullmatch(r"\s*([1-9][0-9]*)[uU]?\s*", definitions[0]) if len(definitions) == 1 else None
    if value is None:
        raise RuntimeError("exactly one literal positive Agent P0 IR schema is required")
    return value[1]


def openssl_certificates(root: Path, executable=None):
    executable = executable or shutil.which("openssl")
    if not executable:
        raise RuntimeError("OpenSSL executable is required for isolated TLS fixtures")

    def run(*args):
        subprocess.run([executable, *args], cwd=root, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # Own the CA extensions so distro openssl.cnf cannot add a second
    # basicConstraints extension and invalidate the certificate.
    (root / "fixture-ca.cnf").write_text(
        "[req]\ndistinguished_name=dn\n[dn]\n[ca]\n"
        "basicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n", encoding="ascii")
    for name in ("ca", "other-ca"):
        run("req", "-config", "fixture-ca.cnf", "-extensions", "ca", "-x509",
            "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", f"/CN=Synthetic-{name}", "-keyout", f"{name}.key", "-out", f"{name}.pem")
    for name, usage, san in (("server", "serverAuth", "DNS:localhost,IP:127.0.0.1"),
                             ("wrong-host", "serverAuth", "DNS:wrong.invalid"),
                             ("client", "clientAuth", "DNS:synthetic-endpoint")):
        run("req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN=Synthetic-{name}",
            "-keyout", f"{name}.key", "-out", f"{name}.csr")
        (root / f"{name}.ext").write_text(f"subjectAltName={san}\nextendedKeyUsage={usage}\n", encoding="ascii")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", f"{name}.ext", "-out", f"{name}.pem")


def protobuf(data: bytes):
    fields = {}
    position = 0

    def varint():
        nonlocal position
        value = 0
        for shift in range(0, 70, 7):
            if position >= len(data):
                raise ValueError("truncated protobuf")
            byte = data[position]
            position += 1
            value |= (byte & 127) << shift
            if not byte & 128:
                return value
        raise ValueError("protobuf varint overflow")

    while position < len(data):
        key = varint()
        tag, wire = key >> 3, key & 7
        if wire == 0:
            value = varint()
        elif wire == 2:
            size = varint()
            value = data[position:position + size]
            if len(value) != size:
                raise ValueError("truncated protobuf field")
            position += size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            value = data[position:position + size]
            position += size
        else:
            raise ValueError("unsupported protobuf wire type")
        fields.setdefault(tag, []).append(value)
    return fields


def decode_frames(raw: bytes):
    if len(raw) < 12:
        raise ValueError("short batch")
    magic, count, length = struct.unpack("<III", raw[:12])
    if magic != 0x31544142 or length != len(raw) - 12:
        raise ValueError("receiver fixture expects canonical BAT1")
    frames, offset = [], 12
    for _ in range(count):
        size = struct.unpack_from("<I", raw, offset)[0]
        offset += 4
        frames.append(protobuf(raw[offset:offset + size]))
        offset += size
    if offset != len(raw):
        raise ValueError("unaccounted batch bytes")
    return frames


def is_proven_alert(frame):
    try:
        alert = protobuf(frame[40][0])
        subject = json.loads(alert[11][0])
        if alert[7][0] != frame[6][0]:
            return False
        if subject["subject_type"] == "edr_dynamic_rule":
            # The initial fixed-proof fixture remains independently checkable
            # for the exact-before-source comparison; current fixtures use the
            # actual AVE callback path below.
            return frame[9][0] == b"synthetic.exe --required-alert-context" and \
                subject["rule_id"] == "synthetic-rule" and \
                subject["context"]["source_event_id"] == "synthetic-source" and \
                subject["context"]["pid"] == alert[7][0]
        if subject["subject_type"] != "detection_context" or frame[4][0] != 70:
            return False
        # Both declared AVE projections retain predicate facts and owner.
        # v3 also carries the minimal parent fact independently of parent text.
        version = frame.get(69)
        if version not in ([2], [3]) or 9 in frame or 2 in alert:
            return False
        basis = subject["evaluation_basis"]
        context = subject["detection_context"]
        process_keys = set(context["process"])
        if (version == [2] and process_keys != {"pid", "parent_pid"}) or \
                (version == [3] and ("pid" not in process_keys or not process_keys <= {"pid", "parent_pid"})) or \
                basis["tactic_probs_computed"] is not False:
            return False
        if version == [2]:
            if 73 in frame:
                return False  # Frozen v2 never declared a parent-state field.
        else:
            state = frame.get(73)
            parent = frame.get(7, [0])
            json_parent = context["process"].get("parent_pid")
            if len(parent) != 1 or type(parent[0]) is not int or not 0 <= parent[0] <= 0xffffffff or \
                    not isinstance(state, list) or len(state) != 1 or type(state[0]) is not int or \
                    state not in ([0], [1], [2], [3], [4]):
                return False
            if alert.get(12, [0]) != [0]:
                return False
            if (state == [1] and parent == [0]) or \
                    (state in ([0], [2], [3]) and parent != [0]):
                return False
            if "parent_pid" in context["process"]:
                if type(json_parent) not in (int, float) or not 0 <= json_parent <= 0xffffffff or \
                        json_parent % 1 != 0 or json_parent != parent[0]:
                    return False
        score = struct.unpack("<f", alert[1][0])[0]
        threshold = basis["threshold"]
        return basis["schema"] == "agent_detection_basis_v1" and \
            basis["owner"] == "ave_behavior_pipeline" and \
            basis["predicate_matched"] is True and basis["threshold_met"] is True and \
            basis["pid"] == context["process"]["pid"] == frame[6][0] and \
            int(basis["timestamp_ns"]) == frame[5][0] == alert[6][0] and \
            basis["event_count"] == 1 and basis["last_event_type"] == 9 and \
            basis["behavior_flags"] == 4294967295 and 0 < threshold <= score <= 1 and \
            context["engine"] == "ave" and context["rule_id"] == "behavior_anomaly"
    except (KeyError, IndexError, ValueError, TypeError, struct.error):
        return False


def is_bound_pmfe(frame, db):
    """Independent synthetic receiver oracle: durable original ownership must
    precede a nonpositive follow-up; tags alone cannot establish association."""
    try:
        if frame[2][0] != b"synthetic-endpoint" or frame[3][0] != b"synthetic-tenant" or 40 in frame:
            return False
        context = json.loads(frame[30][0])
        engine = context["engine_evidence"]
        generation = (str(frame[51][0]), str(frame[52][0]))
        if frame[6][0] != 4242 or generation != (str(0xfedcba9876543210), str(133444000000000000)):
            return False
        if frame[4][0] == 63:
            valid = engine["schema"] == "shellcode_result_v1" and engine["alert_id"] == "sc-local-1" and \
                engine["owner"]["pid"] == frame[6][0] and engine["detection"]["score"] == 0.9 and \
                engine["detection"]["rule"] == "synthetic-payload-signature" and \
                engine["payload"]["sha256"] == "a" * 64
            if valid:
                db.execute("INSERT INTO followup_owner VALUES(?,?,?,?,?) ON CONFLICT(alert_id) DO NOTHING",
                           (engine["alert_id"], frame[6][0], *generation, frame[5][0]))
            return valid
        if frame[4][0] != 66 or engine["schema"] != "pmfe_result_v1" or \
            engine["detector"] != "pmfe" or engine["followup_only"] is not True or \
            engine["verdict"] != "inconclusive" or engine["status"] != "failed":
            return False
        owner = db.execute("SELECT pid,start_key,birth,time_ns FROM followup_owner WHERE alert_id=?",
                           (engine["source_alert_id"],)).fetchone()
        return owner is not None and owner[:3] == (frame[6][0], *generation) and \
            owner[3] <= frame[5][0] <= owner[3] + 3600 * 10**9 and \
            not frame.get(9) and b"pmfe_association_id=" not in frame[30][0]
    except (KeyError, IndexError, TypeError, ValueError):
        return False


def is_paired_p0(frame, db, digest):
    """Synthetic business consumer: a receipt for combined alone cannot create
    the action alert. A matching independently received intent is required."""
    try:
        context = json.loads(frame[30][0])
        terminal = context["enforcement_terminal"]
        process = terminal["process"]
        tenant, endpoint, event = (frame[tag][0].decode() for tag in (3, 2, 1))
        pid, start, birth = (frame[tag][0] for tag in (6, 51, 52))
        path, file_id = process["canonical_image_path"], process["file_identity"]
        if (tenant, endpoint) != ("synthetic-tenant", "synthetic-endpoint") or \
            terminal["source_event_key"] != event or terminal["source_event_id"] != event or \
            terminal["process_pid"] != pid or process["generation_key"] != f"startkey-{start:016x}" or \
            process["creation_filetime_100ns"] != birth or process["file_identity_available"] is not True or \
            terminal["planned_action"] != "terminate_process" or \
            context["evidence"]["file_identity"] != file_id or \
            context["evidence"]["artifact"]["source"] != "process_image_section" or \
            context["evidence"]["artifact"]["quality"] != "action_authoritative":
            return False
        commitment = hashlib.sha256()
        for value in ("edr-p0-enforcement-terminal-v1", tenant, endpoint, terminal["rule_id"],
                      event, str(pid), f"{start:016x}", f"{birth:016x}", path, file_id):
            encoded = value.encode()
            commitment.update(struct.pack("<I", len(encoded)) + encoded + b"\0")
        key = "p0-enforcement-" + commitment.hexdigest()
        if terminal["terminal_key"] != key:
            return False
        phase = terminal["phase"]
        if phase == "intent":
            if 40 in frame or terminal["requested"] is not True or any(name in terminal for name in ("attempted", "succeeded", "action", "error_code")):
                return False
        elif phase == "result" and 40 in frame:
            alert = protobuf(frame[40][0])
            subject = json.loads(alert[11][0])
            source = subject["context"]
            if subject["subject_type"] != "edr_dynamic_rule" or alert[7][0] != pid or \
                alert[9][0].decode() != path or source["process_path"] != path or \
                source["canonical_image_path"] != path or source["file_identity"] != file_id or \
                source["source_event_id"] != event or source["pid"] != pid or \
                source["process_start_key"] != str(start) or \
                source["process_creation_filetime_100ns"] != str(birth) or \
                subject["enforcement"]["requested"] is not True or \
                any(subject[name] != terminal[name] for name in ("rule_id", "rules_bundle_version", "rules_bundle_sha256")) or \
                any(subject["enforcement"][name] != terminal[name]
                    for name in ("attempted", "succeeded", "action", "error_code")):
                return False
            phase = "combined"
        else:
            return False  # A source-only result is not another alert receipt.
        lineage = json.dumps({name: terminal[name] for name in
                              ("rule_id", "rules_bundle_version", "rules_bundle_sha256")}, sort_keys=True)
        previous = db.execute("SELECT lineage,intent_sha,combined_sha FROM p0_association WHERE terminal_key=?", (key,)).fetchone()
        slot = 1 if phase == "intent" else 2
        if previous and (previous[0] != lineage or (previous[slot] and previous[slot] != digest)):
            return False
        db.execute("INSERT INTO p0_association(terminal_key,lineage) VALUES(?,?) ON CONFLICT(terminal_key) DO NOTHING", (key, lineage))
        column = "intent_sha" if phase == "intent" else "combined_sha"
        db.execute(f"UPDATE p0_association SET {column}=? WHERE terminal_key=?", (digest, key))
        db.execute("UPDATE p0_association SET alert_created=1 WHERE terminal_key=? AND intent_sha IS NOT NULL AND combined_sha IS NOT NULL", (key,))
        return True
    except (KeyError, IndexError, TypeError, ValueError, struct.error):
        return False


class Receiver(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def _bind_loopback(self, port, client_host):
        # Match tcp_connect_host's first address for DNS scenarios. On Windows
        # a refused ::1 attempt before every IPv4 request costs about 2 s.
        # Keep literal-IP clients and existing fixed-port callers on IPv4.
        if client_host == "localhost" and socket.has_ipv6:
            addresses = socket.getaddrinfo("localhost", port, socket.AF_UNSPEC, socket.SOCK_STREAM)
            if addresses[0][0] == socket.AF_INET6 and addresses[0][4][0] == "::1":
                self.address_family = socket.AF_INET6
                try:
                    return super().__init__(("::1", port), Handler)
                except OSError as exc:
                    # IPv6 can be compiled in but disabled on this machine.
                    # Winsock reports the corresponding WSA codes in winerror.
                    if (exc.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT)
                            and getattr(exc, "winerror", None) not in (10047, 10049, 10043)):
                        raise
                    print("mTLS fixture: IPv6 loopback unavailable, using IPv4", file=sys.stderr)
        self.address_family = socket.AF_INET
        super().__init__(("127.0.0.1", port), Handler)

    def __init__(self, certificate_root: Path, certificate: str, database: Path, port=0, *, client_host="127.0.0.1"):
        self.rule_ir_schema = current_p0_ir_schema()
        self._bind_loopback(port, client_host)
        self.database = database
        self.observations = []
        self.errors = []
        self.config_receipts = []
        self.download_paths = set()
        self.download_requests = 0
        self.rule_downloads_enabled = False
        self.rule_download_receipts = []
        self.command_delivery_mode = False
        self.command_delivery_attempts = {}
        self.command_delivery_hashes = {}
        self.lock = threading.Lock()
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA synchronous=FULL")
            db.execute("CREATE TABLE receipt(batch_id TEXT PRIMARY KEY,sha TEXT NOT NULL,observations INTEGER NOT NULL)")
            db.execute("CREATE TABLE health(id INTEGER PRIMARY KEY,revision INTEGER NOT NULL,payload TEXT NOT NULL)")
            db.execute("CREATE TABLE followup_owner(alert_id TEXT PRIMARY KEY,pid INTEGER,start_key TEXT,birth TEXT,time_ns INTEGER)")
            db.execute("CREATE TABLE p0_association(terminal_key TEXT PRIMARY KEY,lineage TEXT NOT NULL,intent_sha TEXT,combined_sha TEXT,alert_created INTEGER NOT NULL DEFAULT 0)")
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certificate_root / f"{certificate}.pem", certificate_root / f"{certificate}.key")
        context.load_verify_locations(certificate_root / "ca.pem")
        context.verify_mode = ssl.CERT_REQUIRED
        self.socket = context.wrap_socket(self.socket, server_side=True)
        self.thread = threading.Thread(target=self.serve_forever, daemon=True)
        self.thread.start()

    def finish(self):
        self.shutdown()
        self.server_close()
        self.thread.join(timeout=5)


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_):
        pass

    def reply(self, data, status=200):
        body = json.dumps(data, separators=(",", ":")).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass

    def do_GET(self):
        if self.server.rule_downloads_enabled and self.path in (
                "/api/v1/agent/p0-bundle.enc", "/api/v1/agent/sensor-interest.json"):
            # Require exactly the current compiled-client capability claim.
            # This synthetic oracle never handles real IR bytes/activation;
            # production max9/max10 can both fetch IR9. Historical bundle
            # compatibility has its own backend matrix, not this strict claim.
            schema = self.headers.get_all("X-EDR-P0-IR-Schema") or []
            exact_single_schema = schema == [self.server.rule_ir_schema]
            status = 200 if exact_single_schema and self.connection.getpeercert() else 412
            with self.server.lock:
                self.server.rule_download_receipts.append({"path": self.path, "status": status,
                                                          "exact_single_schema": exact_single_schema})
            if status != 200:
                self.reply({"code": "P0_IR_SCHEMA_UNSUPPORTED"}, 412)
                return
            body = b"synthetic-rule-artifact"
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
            return
        # Exact synthetic QueueCommand URLs only. The socket already requires
        # a client certificate; no production endpoint or input is contacted.
        with self.server.lock:
            self.server.download_requests += 1
            index = self.server.download_requests
            self.server.observations.append({"path": self.path, "bytes": 0,
                                             "sha256": hashlib.sha256(b"").hexdigest()})
        if self.path not in self.server.download_paths or not self.connection.getpeercert():
            self.server.errors.append("unexpected synthetic download")
            self.reply({"code": "UNEXPECTED_DOWNLOAD"}, 403)
            return
        if index > 2:
            # Exercise actual transport retry and subsequent authority expiry.
            self.close_connection = True
            return
        body = b"synthetic-update"
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 < length <= 8 * 1024 * 1024:
            self.reply({"code": "INVALID_SIZE"}, 400)
            return
        wire = self.rfile.read(length)
        with self.server.lock:
            self.server.observations.append({"path": self.path, "bytes": len(wire), "sha256": hashlib.sha256(wire).hexdigest()})
        try:
            if self.headers.get("Content-Type") == "application/x-protobuf":
                envelope = protobuf(wire)
                if envelope[1][0] != b"edr.transport.envelope.v1" or envelope[8][0] != b"identity":
                    raise ValueError("dictionary profile must retain inspectable identity codec")
                body = {"endpoint_id": envelope[2][0].decode(), "batch_id": envelope[3][0].decode()}
                envelope_raw = envelope[9][0]
            else:
                body = json.loads(wire)
                envelope_raw = None
            if self.path == "/api/v1/ingest/report-events":
                raw = envelope_raw if envelope_raw is not None else base64.b64decode(body["payload"], validate=True)
                frames = decode_frames(raw)
                if not frames:
                    raise ValueError("empty raw event batch reached synthetic receiver")
                digest = hashlib.sha256(raw).hexdigest()
                batch = body["batch_id"]
                with closing(sqlite3.connect(self.server.database)) as db, db:
                    db.execute("PRAGMA synchronous=FULL")
                    if not all(is_proven_alert(frame) or is_bound_pmfe(frame, db) or is_paired_p0(frame, db, digest) for frame in frames):
                        raise ValueError("unproven alert or follow-up reached synthetic receiver")
                    previous = db.execute("SELECT sha,observations FROM receipt WHERE batch_id=?", (batch,)).fetchone()
                    if previous and previous[0] != digest:
                        raise ValueError("batch ID reused with changed payload")
                    count = previous[1] + 1 if previous else 1
                    db.execute("INSERT INTO receipt VALUES(?,?,?) ON CONFLICT(batch_id) DO UPDATE SET observations=excluded.observations",
                               (batch, digest, count))
                    db.commit()
                if (batch in ("tls-ack-lost", "tls-p0-intent") or frames[0][4][0] == 66) and count == 1:
                    self.reply({"code": "OK", "data": {"accepted": True}})
                    return
                ack = {"version": 1, "state": "durable", "endpoint_id": body["endpoint_id"],
                       "batch_id": batch, "payload_sha256": digest}
                if batch == "tls-ack-mismatch":
                    ack["payload_sha256"] = "0" * 64
                self.reply({"code": "OK", "data": {"accepted": True, "invalid_frames": 0, "ack": ack}})
            elif self.path == "/api/v1/ingest/report-command-result":
                result = body["result"]
                if self.server.command_delivery_mode is True:
                    command_id = result["command_id"]
                    if body["endpoint_id"] != "synthetic-endpoint" or \
                            result["endpoint_id"] != "synthetic-endpoint" or \
                            not command_id.startswith("cmd_delivery_") or \
                            result["command_type"] != "rtq_execute" or result["status"] != 1 or \
                            command_id in ("cmd_delivery_held", "cmd_delivery_acked"):
                        raise ValueError("unowned or suppressed delivery fixture reached receiver")
                    stable = dict(result)
                    stable.pop("finished_unix_ms")
                    digest = hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()
                    with self.server.lock:
                        previous_hash = self.server.command_delivery_hashes.get(command_id)
                        if previous_hash and previous_hash != digest:
                            raise ValueError("delivery retry changed terminal body")
                        self.server.command_delivery_hashes[command_id] = digest
                        attempt = self.server.command_delivery_attempts.get(command_id, 0) + 1
                        self.server.command_delivery_attempts[command_id] = attempt
                    # A slow successful ACK must not defer subsequently completed
                    # commands. Genuine 503/429 responses retain each owner's
                    # durable retry clock and do not create a receipt.
                    if command_id in ("cmd_delivery_slow", "cmd_delivery_retry") and attempt == 1:
                        time.sleep(0.2)
                    if command_id == "cmd_delivery_retry" and attempt == 1:
                        self.reply({"code": "SYNTHETIC_RETRYABLE_FAILURE"}, 503)
                        return
                    if command_id == "cmd_delivery_rate_limited" and attempt == 1:
                        self.reply({"code": "SYNTHETIC_RATE_LIMIT"}, 429)
                        return
                    with closing(sqlite3.connect(self.server.database)) as db, db:
                        db.execute("PRAGMA synchronous=FULL")
                        previous = db.execute("SELECT sha,observations FROM receipt WHERE batch_id=?", (command_id,)).fetchone()
                        if previous and previous[0] != digest:
                            raise ValueError("delivery retry changed terminal body")
                        count = previous[1] + 1 if previous else 1
                        db.execute("INSERT INTO receipt VALUES(?,?,?) ON CONFLICT(batch_id) DO UPDATE SET observations=excluded.observations",
                                   (command_id, digest, count))
                    self.reply({"code": "OK", "data": {"accepted": True, "complete": True}})
                    return
                upgrade_denial = result["command_id"] == "agent_update_synthetic_denied"
                if upgrade_denial:
                    if body["endpoint_id"] != "synthetic-endpoint" or result["command_type"] != "agent_update" or result["status"] != 2 or result["exit_code"] != 19:
                        raise ValueError("invalid upgrade denial reached receiver")
                    detail = json.loads(result["detail_utf8"])
                    if detail != {"schema":"edr.command.status.v1", "status":2, "exit_code":19,
                                  "diagnostic":"agent_update_publisher_subject_length_invalid"}:
                        raise ValueError("upgrade denial lost its bounded diagnostic")
                elif body["endpoint_id"] != "synthetic-endpoint" or result["command_id"] != "cmd_synthetic_noop" or result["command_type"] != "noop" or result["status"] != 1:
                    raise ValueError("unowned command result reached receiver")
                stable = dict(result)
                stable.pop("finished_unix_ms")
                digest = hashlib.sha256(json.dumps(stable, sort_keys=True).encode()).hexdigest()
                with closing(sqlite3.connect(self.server.database)) as db, db:
                    db.execute("PRAGMA synchronous=FULL")
                    previous = db.execute("SELECT sha,observations FROM receipt WHERE batch_id=?", (result["command_id"],)).fetchone()
                    if previous and previous[0] != digest:
                        raise ValueError("command retry changed terminal body")
                    count = previous[1] + 1 if previous else 1
                    db.execute("INSERT INTO receipt VALUES(?,?,?) ON CONFLICT(batch_id) DO UPDATE SET observations=excluded.observations", (result["command_id"], digest, count))
                self.reply({"code": "OK", "data": {"accepted": True, "complete": count > 1}})
            elif self.path == "/api/v1/ingest/heartbeat":
                if set(body) != {"endpoint_id", "agent_version", "policy_version"}:
                    raise ValueError("heartbeat raw field reached receiver")
                self.reply({"code": "OK"})
            elif self.path == "/api/v1/ingest/config-status":
                fields = {"tenant_id", "endpoint_id", "agent_version", "policy_version",
                          "config_hash", "config_sequence", "config_nonce", "config_signature",
                          "signing_key_id", "verified", "reject_reason", "desired_version",
                          "desired_hash", "apply_status", "restart_required", "payload"}
                contract = self.headers.get("X-EDR-Suppression-Contract")
                if set(body) != fields or body["tenant_id"] != "synthetic-tenant" or \
                        body["endpoint_id"] != "synthetic-endpoint" or contract != "2" or \
                        body["payload"] != {"source": "agent-runtime-policy", "verified": body["verified"]} or \
                        b"synthetic-secret" in wire:
                    raise ValueError("invalid config receipt reached receiver")
                with self.server.lock:
                    self.server.config_receipts.append({"status": body["apply_status"],
                                                       "verified": body["verified"],
                                                       "reason": body["reject_reason"],
                                                       "contract": contract})
                self.reply({"code": "OK"})
            elif self.path in ("/api/v1/ingest/engine-health", "/api/v1/ingest/engine-health/delta"):
                if b"synthetic-secret" in wire or b"raw_event" in wire:
                    raise ValueError("private diagnostic evidence reached health receiver")
                with closing(sqlite3.connect(self.server.database)) as db, db:
                    db.execute("PRAGMA synchronous=FULL")
                    previous = db.execute("SELECT revision,payload FROM health WHERE id=1").fetchone()
                    update = body.get("engine_health_update")
                    if update:
                        if not previous or update["base"] != f"r{previous[0]}":
                            self.reply({"code": "ENGINE_HEALTH_BASE_MISMATCH"}, 409)
                            return
                        merged = json.loads(previous[1])
                        for key in update["removed"]:
                            merged.pop(key, None)
                        merged.update(body["engine_health"])
                    else:
                        merged = body["engine_health"]
                    revision = previous[0] + 1 if previous else 1
                    db.execute("INSERT INTO health VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET revision=excluded.revision,payload=excluded.payload",
                               (revision, json.dumps(merged, sort_keys=True)))
                    db.commit()
                self.reply({"code": "OK", "data": {"accepted": True, "health_delta_version": 1, "health_revision": f"r{revision}"}})
            else:
                raise ValueError("unsupported data channel reached receiver")
        except (ValueError, KeyError, IndexError, sqlite3.Error) as error:
            with self.server.lock:
                self.server.errors.append(type(error).__name__)
            self.reply({"code": "SYNTHETIC_BUSINESS_REJECTED"}, 400)


def synthetic_child_diagnostics(stderr):
    """Report fixed assertion names and a hash, never child log contents."""
    known = {
        "detect_synthetic_input(r, &capture)": "detector_input",
        "ordinary_len && alert_len": "fixture_encoding",
        "edr_storage_queue_open(argv[5]) == EDR_OK": "queue_open",
        "queue_result == EDR_OK": "queue_enqueue",
        'row_count(argv[5], "tls-ordinary", "policy_held") == 1': "ordinary_policy_held",
        'row_count(argv[5], "tls-alert", NULL) == 0': "alert_receipt",
        "edr_ingest_http_post_heartbeat() == 0": "heartbeat_receipt",
        'row_count(argv[5], "tls-ack-lost", "pending") == 1': "lost_ack_pending",
    }
    names, unknown = set(), 0
    prefix = "synthetic TLS check failed: "
    for line in stderr.decode("utf-8", errors="replace").splitlines():
        if line.startswith(prefix):
            expression = line[len(prefix):]
            if expression in known:
                names.add(known[expression])
            else:
                unknown += 1
    return {"stderr_bytes": len(stderr), "stderr_sha256": hashlib.sha256(stderr).hexdigest(),
            "failed_assertions": sorted(names), "unknown_assertions": unknown}


def crash_restart_scenario(client, root):
    """Kill only the child created here, after an independently durable receipt
    whose ACK is missing. Verify the pending original bytes before reopening."""
    server = Receiver(root, "server", root / "receiver-crash.db")
    database = root / "agent-crash.db"
    environment = os.environ.copy()
    for name in ("EDR_ZSTD_DICT_PATH", "EDR_CONTROL_DICT_PATH"):
        environment.pop(name, None)
    environment["EDR_TEST_CRASH_AFTER_LOST_ACK"] = "1"
    # This receiver binds IPv4 only. The crash deadline measures durable owner
    # recovery; DNS/TLS hostname paths remain exercised by the other scenarios.
    arguments = [client, f"https://127.0.0.1:{server.server_port}/api/v1", str(root / "ca.pem"),
                 str(root / "client.pem"), str(root / "client.key"), str(database)]
    checkpoint = root / "crash-checkpoint.json"
    stderr_path = root / "crash-child.stderr"
    child = None
    stage = "checkpoint"
    started = time.monotonic()
    failure = None
    try:
        with checkpoint.open("w", encoding="utf-8") as output, stderr_path.open("wb") as errors:
            child = subprocess.Popen(arguments + ["positive"], stdout=output,
                                     stderr=errors, env=environment, cwd=root)
            deadline = time.monotonic() + 10
            metrics = None
            while time.monotonic() < deadline and child.poll() is None:
                for line in checkpoint.read_text(encoding="utf-8").splitlines():
                    if line.startswith('{"crash_checkpoint"'):
                        metrics = json.loads(line)
                if metrics:
                    break
                time.sleep(0.05)
            if not metrics:
                raise RuntimeError("synthetic crash checkpoint not established")
            stage = "checkpoint_counters"
            assert metrics["detector_inputs"] == metrics["detected"] == 1 and metrics["enqueued"] == 3
            stage = "pending_original"
            with closing(sqlite3.connect(database)) as db, db:
                before = db.execute("SELECT payload,status FROM event_queue WHERE batch_id='tls-ack-lost'").fetchone()
                assert before and before[1] == "pending"
                original_hash = hashlib.sha256(before[0]).hexdigest()
            child.kill()
            killed = child.wait(timeout=5)
        stage = "killed_original"
        with closing(sqlite3.connect(database)) as db, db:
            after = db.execute("SELECT payload,status FROM event_queue WHERE batch_id='tls-ack-lost'").fetchone()
            assert after == before
        environment.pop("EDR_TEST_CRASH_AFTER_LOST_ACK", None)
        stage = "resume_receipt"
        result = subprocess.run(arguments + ["resume-after-crash"], capture_output=True,
                                text=True, timeout=15, env=environment, cwd=root)
        assert result.returncode == 0, "crashed owner did not recover its genuine receipt"
        stage = "durable_receipt"
        with closing(sqlite3.connect(server.database)) as db, db:
            receipt = db.execute("SELECT sha,observations FROM receipt WHERE batch_id='tls-ack-lost'").fetchone()
            assert receipt == (original_hash, 2)
            durable = db.execute("SELECT COUNT(*) FROM receipt").fetchone()[0]
        return {"mode": "positive-crash-restart", "client_exit": result.returncode,
                "client_metrics": [metrics] + [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")],
                "killed_child_exit": killed, "original_pending_hash_preserved": True,
                "received_requests": len(server.observations),
                "received_body_bytes": sum(item["bytes"] for item in server.observations),
                "receiver_business_failures": len(server.errors), "durable_batches": durable,
                "duplicate_observations": 1, "distinct_queue_acks": 2}
    except (AssertionError, RuntimeError, OSError, sqlite3.Error, ValueError, KeyError,
            subprocess.SubprocessError) as error:
        failure = {"mode": "positive-crash-restart", "client_exit": 1,
                   "receiver_business_failures": len(server.errors),
                   "received_requests": len(server.observations),
                   "received_body_bytes": sum(item["bytes"] for item in server.observations),
                   "classes": {path: sum(item["path"] == path for item in server.observations)
                               for path in sorted({item["path"] for item in server.observations})},
                   "diagnostic": {"stage": stage, "error_type": type(error).__name__,
                                  "elapsed_ms": round((time.monotonic() - started) * 1000),
                                  "child_running_at_failure": bool(child and child.poll() is None),
                                  "child_exit_at_failure": child.poll() if child else None}}
    finally:
        if child and child.poll() is None:
            child.kill()
            child.wait(timeout=5)
        server.finish()
    # Failure stays failure, including checkpoint/read errors. The parent still
    # reports completed scenarios before this one instead of losing their data.
    failure["diagnostic"].update(synthetic_child_diagnostics(stderr_path.read_bytes()))
    failure["diagnostic"]["child_exit_after_cleanup"] = child.poll() if child else None
    return failure


def reject_rule_schema_probes(root, server):
    """Two bounded loopback mTLS negatives, outside the Agent product API.

    The full malformed-header matrix has its own real-TLS receiver test, so
    these original client scenarios retain their finite execution budget.
    """
    context = ssl.create_default_context(cafile=str(root / "ca.pem"))
    context.load_cert_chain(root / "client.pem", root / "client.key")
    for path, values in (("/api/v1/agent/p0-bundle.enc", ()),
                         ("/api/v1/agent/sensor-interest.json", ("7",))):
        connection = http.client.HTTPSConnection("localhost", server.server_port, context=context, timeout=2)
        try:
            connection.putrequest("GET", path)
            for value in values:
                connection.putheader("X-EDR-P0-IR-Schema", value)
            connection.endheaders()
            response = connection.getresponse()
            response.read(4096)
            if response.status != 412:
                raise RuntimeError("synthetic unsupported rule schema must return 412")
        finally:
            connection.close()


def command_delivery_failure_diagnostic(mode, result, metrics):
    # Child assertions are static source expressions. Select only their fixed
    # prefix and the delivery scenario's numeric/boolean metrics; never copy
    # arbitrary child logs, request bodies or inherited endpoint configuration.
    selected = {"mode": mode, "client_exit": result.returncode}
    for metric in metrics:
        if metric.get("mode") == mode:
            for name in ("real_delivery_thread", "historical_replay", "elapsed_ms", "failed_checks"):
                value = metric.get(name)
                if isinstance(value, (bool, int)):
                    selected[name] = value
    print("mTLS command delivery failure: " + json.dumps(selected, sort_keys=True),
          file=sys.stderr, flush=True)
    for line in result.stderr.splitlines():
        if line.startswith("synthetic TLS check failed: ") and len(line) <= 512:
            print(line, file=sys.stderr, flush=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--client", required=True)
    parser.add_argument("--baseline", action="store_true", help="run historical implementation; regression is expected to fail")
    parser.add_argument("--command-only", action="store_true", help="focus real signed result/renewal delivery without detector fixtures")
    parser.add_argument("--command-delivery-only", action="store_true", help="focus the real result-delivery thread, pressure recovery and per-record retry")
    parser.add_argument("--update-download-only", action="store_true", help="focus signed updater downloads through real mTLS transport")
    parser.add_argument("--exclude-update-download", action="store_true", help="run the original mTLS contracts separately from the updater download contracts")
    args = parser.parse_args()
    if args.exclude_update_download and args.update_download_only:
        parser.error("--exclude-update-download and --update-download-only are mutually exclusive")
    with tempfile.TemporaryDirectory(prefix="edr-egress-mtls-") as temporary:
        root = Path(temporary)
        openssl_certificates(root)
        # An existing dictionary is an optional optimization. The production
        # policy must preserve alert delivery using the existing identity codec.
        (root / "synthetic.dict").write_bytes(b"synthetic-dictionary-content-" * 40)
        reports = []
        modes = ("positive", "positive-ip", "positive-v2", "wrong-ca", "wrong-host")
        if not args.baseline:
            modes += ("positive-pmfe", "positive-journal", "positive-p0-journal", "positive-command", "positive-upgrade-denial", "positive-update-download-x64", "positive-update-download-arm64",
                      "wrong-update-download-ca", "wrong-update-download-host")
        if args.command_only:
            modes = ("positive-command", "positive-upgrade-denial")
        if args.command_delivery_only:
            modes = ("positive-command-delivery-pressure", "positive-command-delivery-recovered",
                     "positive-command-delivery-invariants", "positive-command-delivery-batch")
        if args.update_download_only:
            modes = ("positive-update-download-x64", "positive-update-download-arm64",
                     "wrong-update-download-ca", "wrong-update-download-host")
        if args.exclude_update_download:
            modes = tuple(mode for mode in modes if "update-download" not in mode)
        for mode in modes:
            started = time.monotonic()
            print(f"mTLS scenario begin: {mode}", file=sys.stderr, flush=True)
            delivery = mode.startswith("positive-command-delivery-")
            host = "127.0.0.1" if mode == "positive-ip" or delivery else "localhost"
            server = Receiver(root, "wrong-host" if mode in ("wrong-host", "wrong-update-download-host") else "server",
                              root / f"receiver-{mode}.db", client_host=host)
            try:
                server.rule_downloads_enabled = mode == "positive" and not args.baseline
                server.command_delivery_mode = delivery
                environment = os.environ.copy()
                environment.pop("EDR_ZSTD_DICT_PATH", None)
                environment.pop("EDR_CONTROL_DICT_PATH", None)
                if mode == "positive-v2":
                    environment["EDR_ZSTD_DICT_PATH"] = str(root / "synthetic.dict")
                if mode in ("positive-command", "positive-upgrade-denial"):
                    executable = shutil.which("openssl")
                    for command in (
                        ["genpkey", "-algorithm", "ED25519", "-out", "command.key"],
                        ["pkey", "-in", "command.key", "-pubout", "-out", "command.pub"],
                    ):
                        subprocess.run([executable, *command], cwd=root, check=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                    environment["EDR_COMMAND_SIGNING_PUBLIC_KEY"] = (root / "command.pub").read_text()
                    for label, command_id, command_type, age in (
                        ("COMMAND", "cmd_synthetic_noop", "noop", 0),
                        ("EXPIRED", "cmd_synthetic_expired", "noop", 60000),
                        ("INVALID", "cmd_synthetic_invalid", "rtq_execute", 0),
                    ):
                        issued = str(int(time.time() * 1000) - age)
                        canonical = "\n".join((command_id, command_type, command_id, issued,
                                                 "30000", hashlib.sha256(b"{}").hexdigest())).encode()
                        (root / "command.txt").write_bytes(canonical)
                        subprocess.run([executable, "pkeyutl", "-sign", "-rawin", "-inkey", "command.key",
                                        "-in", "command.txt", "-out", "command.sig"], cwd=root, check=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                        signature = base64.urlsafe_b64encode((root / "command.sig").read_bytes()).decode().rstrip("=")
                        environment[f"EDR_TEST_{label}_SIGNATURE"] = command_id + "|sigv2|ed25519|synthetic-key|" + signature
                        environment[f"EDR_TEST_{label}_ISSUED"] = issued
                    issued = str(int(time.time() * 1000))
                    upgrade_payload = json.dumps({"schema":"edr.agent_update.v1", "task_id":"synthetic-upgrade",
                        "operation":"upgrade", "initiated_by":"operator", "artifact_id":"synthetic-artifact",
                        "artifact_url":"https://localhost/unused", "hash":"a"*64, "version":"3.2.735",
                        "arch":"arm64", "internal_name":"FDSensor", "publisher_thumbprint":"b"*40,
                        "publisher_subject":"X" * 2049, "issued_at_unix_ms":int(issued),
                        "deadline_unix_ms":int(issued)+30000}, separators=(",", ":"))
                    command_id = "agent_update_synthetic_denied"
                    canonical = "\n".join((command_id, "agent_update", command_id, issued,
                        "30000", hashlib.sha256(upgrade_payload.encode()).hexdigest())).encode()
                    (root / "command.txt").write_bytes(canonical)
                    subprocess.run([executable, "pkeyutl", "-sign", "-rawin", "-inkey", "command.key",
                        "-in", "command.txt", "-out", "command.sig"], cwd=root, check=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                    signature = base64.urlsafe_b64encode((root / "command.sig").read_bytes()).decode().rstrip("=")
                    environment["EDR_TEST_UPGRADE_SIGNATURE"] = command_id + "|sigv2|ed25519|synthetic-key|" + signature
                    environment["EDR_TEST_UPGRADE_ISSUED"] = issued
                    environment["EDR_TEST_UPGRADE_PAYLOAD"] = upgrade_payload
                    original = {"schema":"edr.command.status.v1","status":1,"exit_code":0,
                                "diagnostic":"command_completed"}
                    exact_detail = json.dumps(original,separators=(",",":"))
                    renewal = {"schema":"edr.result_delivery_renewal.v1","tenant_id":"synthetic-tenant",
                               "endpoint_id":"synthetic-endpoint","target_command_id":"cmd_synthetic_noop",
                               "target_command_type":"noop","target_kind":"result",
                               "target_sha256":hashlib.sha256(exact_detail.encode()).hexdigest(),
                               "expires_unix_ms":int(issued)+120000,"initiated_by":"operator"}
                    payload = json.dumps(renewal,separators=(",",":"))
                    canonical = "\n".join(("cmd_synthetic_renewal","result_delivery_renewal","cmd_synthetic_renewal",
                                              issued,"30000",hashlib.sha256(payload.encode()).hexdigest())).encode()
                    (root / "command.txt").write_bytes(canonical)
                    subprocess.run([executable,"pkeyutl","-sign","-rawin","-inkey","command.key",
                                    "-in","command.txt","-out","command.sig"],cwd=root,check=True,
                                   stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,timeout=15)
                    signature=base64.urlsafe_b64encode((root/"command.sig").read_bytes()).decode().rstrip("=")
                    environment["EDR_TEST_RENEWAL_SIGNATURE"]="cmd_synthetic_renewal|sigv2|ed25519|synthetic-key|"+signature
                    environment["EDR_TEST_RENEWAL_ISSUED"]=issued
                    environment["EDR_TEST_RENEWAL_PAYLOAD"]=payload
                if "update-download" in mode:
                    executable = shutil.which("openssl")
                    for command in (
                        ["genpkey", "-algorithm", "ED25519", "-out", "update.key"],
                        ["pkey", "-in", "update.key", "-pubout", "-out", "update.pub"],
                    ):
                        subprocess.run([executable, *command], cwd=root, check=True,
                                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                    architecture = "x64" if mode.endswith("x64") else "arm64"
                    query_arch = "amd64" if architecture == "x64" else "arm64"
                    raw_path = "/api/v1/agent/download/3.2.654?platform=windows&arch=" + query_arch + "&task_id=task-654&artifact_id=artifact-654"
                    runtime_path = raw_path.replace("/download/", "/runtime/") + "&package_id=7"
                    origin = f"https://localhost:{server.server_port}"
                    issued = str(int(time.time() * 1000))
                    payload = json.dumps({"schema": "edr.agent_update.v1", "task_id": "task-654",
                        "operation": "upgrade", "initiated_by": "operator", "artifact_id": "artifact-654",
                        "artifact_url": origin + raw_path, "hash": "a" * 64, "version": "3.2.654",
                        "arch": architecture, "internal_name": "FDSensor", "publisher_thumbprint": "b" * 40,
                        "publisher_subject": "Synthetic Publisher", "runtime_manifest_url": origin + runtime_path,
                        "runtime_manifest_sha256": "c" * 64, "upgrade_class": "installer_required",
                        "issued_at_unix_ms": int(issued), "deadline_unix_ms": int(issued) + 30000,
                        "health_observe_ms": 300000}, separators=(",", ":"))
                    canonical = "\n".join(("cmd_synthetic_update", "agent_update", "cmd_synthetic_update",
                        issued, "30000", hashlib.sha256(payload.encode()).hexdigest())).encode()
                    (root / "update.txt").write_bytes(canonical)
                    subprocess.run([executable, "pkeyutl", "-sign", "-rawin", "-inkey", "update.key",
                        "-in", "update.txt", "-out", "update.sig"], cwd=root, check=True,
                        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=15)
                    signature = base64.urlsafe_b64encode((root / "update.sig").read_bytes()).decode().rstrip("=")
                    environment["EDR_COMMAND_SIGNING_PUBLIC_KEY"] = (root / "update.pub").read_text()
                    environment["EDR_TEST_UPDATE_SIGNATURE"] = "cmd_synthetic_update|sigv2|ed25519|synthetic-key|" + signature
                    environment["EDR_TEST_UPDATE_PAYLOAD"] = payload
                    environment["EDR_TEST_UPDATE_ISSUED"] = issued
                    server.download_paths = {raw_path, runtime_path}
                result = subprocess.run([args.client, f"https://{host}:{server.server_port}/api/v1",
                                         str(root / ("other-ca.pem" if mode in ("wrong-ca", "wrong-update-download-ca") else "ca.pem")),
                                         str(root / "client.pem"), str(root / "client.key"),
                                         str(root / f"agent-{mode}.db"), mode],
                                        capture_output=True, text=True, timeout=45, env=environment, cwd=root)
                if mode == "positive" and not args.baseline and result.returncode == 0:
                    reject_rule_schema_probes(root, server)
            finally:
                server.finish()
            reports.append({"mode": mode, "client_exit": result.returncode,
                            "client_metrics": [json.loads(line) for line in result.stdout.splitlines() if line.startswith("{")],
                            "received_requests": len(server.observations),
                            "received_body_bytes": sum(item["bytes"] for item in server.observations),
                            "receiver_business_failures": len(server.errors),
                            "classes": {path: sum(item["path"] == path for item in server.observations)
                                        for path in sorted({item["path"] for item in server.observations})}})
            if server.command_delivery_mode is True and result.returncode:
                command_delivery_failure_diagnostic(mode, result, reports[-1]["client_metrics"])
            if mode.startswith("positive"):
                with closing(sqlite3.connect(server.database)) as db, db:
                    reports[-1]["durable_batches"] = db.execute("SELECT COUNT(*) FROM receipt").fetchone()[0]
                    if mode in ("positive", "positive-ip", "positive-v2"):
                        reports[-1]["batch_receipts"] = [
                            {"batch_id": batch, "sha256": sha, "observations": count}
                            for batch, sha, count in db.execute(
                                "SELECT batch_id,sha,observations FROM receipt ORDER BY batch_id")]
                    reports[-1]["duplicate_observations"] = db.execute("SELECT COALESCE(SUM(observations-1),0) FROM receipt").fetchone()[0]
                    if mode == "positive-p0-journal":
                        reports[-1]["business_alerts"] = db.execute("SELECT COALESCE(SUM(alert_created),0) FROM p0_association").fetchone()[0]
                        if reports[-1]["business_alerts"] != 1:
                            reports[-1]["receiver_business_failures"] += 1
                if "update-download" in mode and len(server.observations) != 5:
                    reports[-1]["receiver_business_failures"] += 1
                if mode in ("positive-command", "positive-upgrade-denial"):
                    if len(server.observations) != 2 or reports[-1]["durable_batches"] != 1 or reports[-1]["duplicate_observations"] != 1:
                        reports[-1]["receiver_business_failures"] += 1
                if server.command_delivery_mode is True:
                    expected = {"cmd_delivery_slow": 1, "cmd_delivery_fresh": 1}
                    if mode.endswith("invariants"):
                        expected = {"cmd_delivery_retry": 2,
                                    "cmd_delivery_rate_limited": 2,
                                    "cmd_delivery_fresh": 1}
                        if reports[-1]["durable_batches"] != 3 or reports[-1]["duplicate_observations"] != 0:
                            reports[-1]["receiver_business_failures"] += 1
                    elif mode.endswith("batch"):
                        expected = {f"cmd_delivery_batch_{index:02d}": 1 for index in range(18)}
                    reports[-1]["command_delivery_attempts"] = server.command_delivery_attempts
                    if server.command_delivery_attempts != expected:
                        reports[-1]["receiver_business_failures"] += 1
                if mode in ("positive", "positive-ip", "positive-v2"):
                    reports[-1]["config_receipts"] = server.config_receipts
                    expected = [{"status": "applied", "verified": True, "reason": "", "contract": "2"},
                                {"status": "failed", "verified": False,
                                 "reason": "config_validation_failed", "contract": "2"}]
                    if server.config_receipts != expected:
                        reports[-1]["receiver_business_failures"] += 1
                if mode == "positive" and not args.baseline:
                    reports[-1]["rule_file_downloads"] = getattr(server, "rule_download_receipts", [])
                    expected = [
                        {"path": "/api/v1/agent/p0-bundle.enc", "status": 200, "exact_single_schema": True},
                        {"path": "/api/v1/agent/sensor-interest.json", "status": 200, "exact_single_schema": True},
                        {"path": "/api/v1/agent/p0-bundle.enc", "status": 412, "exact_single_schema": False},
                        {"path": "/api/v1/agent/sensor-interest.json", "status": 412, "exact_single_schema": False},
                    ]
                    if reports[-1]["rule_file_downloads"] != expected:
                        reports[-1]["receiver_business_failures"] += 1
            if result.returncode and not args.baseline and server.command_delivery_mode is not True:
                # Safe synthetic assertion names only; no body or credentials.
                print(result.stderr[-4000:])
            print(f"mTLS scenario end: {mode} elapsed_ms={round((time.monotonic() - started) * 1000)} client_exit={result.returncode}",
                  file=sys.stderr, flush=True)
        if not args.baseline and not args.command_only and not args.command_delivery_only and not args.update_download_only:
            started = time.monotonic()
            print("mTLS scenario begin: positive-crash-restart", file=sys.stderr, flush=True)
            try:
                reports.append(crash_restart_scenario(args.client, root))
            except (AssertionError, RuntimeError, OSError, sqlite3.Error, ValueError, KeyError,
                    subprocess.SubprocessError) as error:
                reports.append({"mode": "positive-crash-restart", "client_exit": 1,
                                "received_requests": None, "receiver_business_failures": 0,
                                "diagnostic": {"stage": "crash_owner_cleanup",
                                               "error_type": type(error).__name__}})
            print(f"mTLS scenario end: positive-crash-restart elapsed_ms={round((time.monotonic() - started) * 1000)} client_exit={reports[-1]['client_exit']}",
                  file=sys.stderr, flush=True)
        failed = any(report["client_exit"] or report["receiver_business_failures"] for report in reports)
        failed |= any(report["received_requests"] for report in reports if not report["mode"].startswith("positive"))
        print(json.dumps({"synthetic_only": True, "production_connections": 0,
                          "baseline_expected_failure": args.baseline, "passed": not failed,
                          "scenarios": reports}, indent=2, sort_keys=True))
        return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
