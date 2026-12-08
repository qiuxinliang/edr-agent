"""Sign a short-lived, local pilot read using a laboratory Ed25519 key."""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import secrets
import subprocess
import tempfile
import time


def signed_grant(key, scope, *, openssl="openssl", issued_ms=None, nonce=None,
                 deadline_ms=60000, kind="file_write_history_v1"):
    identifier = nonce if nonce is not None else "history-" + secrets.token_hex(16)
    issued = issued_ms if issued_ms is not None else time.time_ns() // 1_000_000
    payload = json.dumps(scope, ensure_ascii=True, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode()).hexdigest()
    canonical = f"{identifier}\n{kind}\n{identifier}\n{issued}\n{deadline_ms}\n{digest}"
    # Ed25519 pkeyutl is a one-shot operation and needs a seekable input.
    with tempfile.TemporaryDirectory() as temp:
        message = Path(temp) / "message"
        message.write_bytes(canonical.encode())
        signature = subprocess.run([openssl, "pkeyutl", "-sign", "-rawin", "-inkey",
                                    str(key), "-in", str(message)], check=True,
                                   capture_output=True, timeout=10).stdout
    if len(signature) != 64:
        raise ValueError("Expected a 64-byte Ed25519 signature")
    return json.dumps(dict(command_id=identifier, issued_ms=str(issued), deadline_ms=deadline_ms,
                           signature=base64.urlsafe_b64encode(signature).decode().rstrip("="),
                           payload=payload), separators=(",", ":"))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--key", type=Path, required=True)
    parser.add_argument("--scope", type=Path, required=True, help="JSON object with the signed scope fields")
    parser.add_argument("--output", type=Path, required=True, help="new file for the signed grant")
    parser.add_argument("--openssl", default="openssl")
    parser.add_argument("--kind", choices=("file_write_history_v1", "file_write_source_v1", "registry_transition_content_v1", "ordinary_history_v1"),
                        default="file_write_history_v1")
    args = parser.parse_args()
    wire = signed_grant(args.key, json.loads(args.scope.read_text(encoding="utf-8-sig")), openssl=args.openssl, kind=args.kind)
    with args.output.open("x", encoding="ascii") as out:
        out.write(wire)
