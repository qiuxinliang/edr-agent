from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile

SCRIPTS_DIR = Path(__file__).resolve().parents[1] / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import sign_linux_release_via_utm as sut


SIGNING_REPO = Path(__file__).resolve().parents[2] / "edr-agent-signing"
sys.path.insert(0, str(SIGNING_REPO / "scripts"))
import linux_release_signing as lrs  # noqa: E402


def _der_tlv(tag: int, body: bytes) -> bytes:
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b


def make_cms_bytes() -> bytes:
    algo = _der_tlv(0x30, _der_tlv(0x06, lrs.OID_SHA256) + _der_tlv(0x05, b""))
    eci = _der_tlv(0x30, _der_tlv(0x06, lrs.OID_DATA))
    signer = _der_tlv(0x30, _der_tlv(0x02, b"\x01"))
    sd = _der_tlv(0x30, _der_tlv(0x02, b"\x01") + _der_tlv(0x31, algo) + eci + _der_tlv(0x31, signer))
    return _der_tlv(0x30, _der_tlv(0x06, lrs.OID_SIGNED_DATA) + _der_tlv(0xA0, sd))


def make_unsigned_bundle(root: Path, version: str, arch: str) -> None:
    d = root / arch
    d.mkdir(parents=True, exist_ok=True)
    header = bytearray(64)
    header[0:6] = b"\x7fELF\x02\x01"
    header[6] = 1
    struct.pack_into("<HH", header, 16, 3, 62 if arch == "amd64" else 183)
    elf = bytes(header) + f"payload-{arch}".encode("utf-8")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("edr_agent")
        info.external_attr = (0o100755) << 16
        zf.writestr(info, elf)
    zbytes = buf.getvalue()
    pkg = f"edr-agent-linux-{arch}-{version}.zip"
    (d / "edr_agent").write_bytes(elf)
    (d / pkg).write_bytes(zbytes)
    manifest = {
        "schema_version": 1,
        "version": version,
        "signature": {
            "format": "none",
            "status": "unsigned",
            "signer_thumbprint": "",
            "signer_subject": "",
        },
        "artifacts": [
            {
                "name": "edr_agent",
                "size": len(elf),
                "sha256": hashlib.sha256(elf).hexdigest(),
                "version": version,
                "platform": "linux",
                "arch": arch,
                "update": {
                    "internal_name": "edr_agent",
                    "internal_version": version,
                    "deployment_mode": "service",
                    "service_name": "edr-agent",
                    "min_current_version": version,
                    "max_current_version": version,
                    "min_free_bytes": 268435456,
                    "upgrade_class": "installer_required",
                    "runtime_identity_sha256": hashlib.sha256(zbytes).hexdigest(),
                },
            },
            {
                "name": pkg,
                "size": len(zbytes),
                "sha256": hashlib.sha256(zbytes).hexdigest(),
            },
        ],
    }
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")


class FakeUtmClient:
    def __init__(self, *, mode: str = "ok") -> None:
        self.mode = mode
        self.exec_calls: list[list[str]] = []
        self.pushed: dict[str, bytes] = {}
        self.cms = make_cms_bytes()

    def exec_cmd(self, args: list[str], timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
        self.exec_calls.append(args)
        return subprocess.CompletedProcess(args, 0, b"", b"")

    def push_bytes(self, guest_path: str, data: bytes, timeout: int = 60) -> None:
        self.pushed[guest_path] = data

    def pull_bytes(self, guest_path: str, timeout: int = 60) -> bytes | None:
        if guest_path.endswith("\\result.json"):
            if self.mode == "failed":
                return json.dumps(
                    {"status": "failed", "stage": "sign_amd64", "error": "USB token locked"}
                ).encode("utf-8")
            artifacts = {}
            for path, data in self.pushed.items():
                if path.endswith("\\manifest.json"):
                    arch = path.split("\\")[-2]
                    sig_sha = hashlib.sha256(self.cms).hexdigest()
                    if self.mode == "sig_mismatch":
                        sig_sha = "0" * 64
                    man_sha = hashlib.sha256(data).hexdigest()
                    if self.mode == "manifest_mismatch":
                        man_sha = "f" * 64
                    artifacts[arch] = {
                        "manifest_sha256": man_sha,
                        "manifest_size": len(data),
                        "signature_sha256": sig_sha,
                        "signature_size": len(self.cms),
                        "signer_thumbprint": sut.DEFAULT_THUMBPRINT,
                        "signer_subject": sut.DEFAULT_SUBJECT,
                        "tamper_rejected": True,
                    }
            return json.dumps(
                {
                    "status": "succeeded",
                    "version": "3.2.769",
                    "session_id": 0 if self.mode == "session0" else 1,
                    "windows_user": "WIN\\testpc",
                    "signer_thumbprint": sut.DEFAULT_THUMBPRINT,
                    "signer_subject": sut.DEFAULT_SUBJECT,
                    "artifacts": artifacts,
                }
            ).encode("utf-8")
        if guest_path.endswith("manifest.json.p7s"):
            return self.cms
        return None


class SignLinuxReleaseViaUtmTests(unittest.TestCase):
    def _run_with_mode(self, mode: str) -> tuple[Path, FakeUtmClient, dict]:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        in_root = root / "in"
        out_root = root / "signed"
        for arch in ("amd64", "arm64"):
            make_unsigned_bundle(in_root, "3.2.769", arch)
        fake = FakeUtmClient(mode=mode)
        summary = sut.sign_via_utm(
            input_root=in_root,
            output_root=out_root,
            version="3.2.769",
            arches=["amd64", "arm64"],
            signing_repo=SIGNING_REPO,
            utm_uuid=sut.DEFAULT_UTM_UUID,
            signing_user=sut.DEFAULT_SIGNING_USER,
            thumbprint=sut.DEFAULT_THUMBPRINT,
            subject=sut.DEFAULT_SUBJECT,
            signtool=sut.DEFAULT_SIGNTOOL,
            utmctl=sut.DEFAULT_UTMCTL,
            timeout_seconds=30,
            poll_interval_seconds=0.01,
            client=fake,
        )
        return out_root, fake, summary

    def test_success_pushes_only_manifests_and_scripts_and_cleans_up(self) -> None:
        out_root, fake, summary = self._run_with_mode("ok")
        self.assertEqual(summary["status"], "signed_and_verified_structural")
        self.assertEqual(summary["guest_cleanup"], "ok")
        self.assertEqual(summary["session_id"], 1)
        for path in fake.pushed:
            self.assertFalse(path.endswith("edr_agent"))
            self.assertFalse(path.endswith(".zip"))
        # mkdir + launch + cleanup
        self.assertEqual(len(fake.exec_calls), 3)
        self.assertTrue(any(p.endswith("cleanup.ps1") for p in fake.pushed))
        for arch in ("amd64", "arm64"):
            names = sorted(p.name for p in (out_root / arch).iterdir())
            self.assertEqual(
                names,
                [f"edr-agent-linux-{arch}-3.2.769.zip", "edr_agent", "manifest.json", "manifest.json.p7s"],
            )

    def test_fails_closed_on_signing_error_and_retains_guest_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            in_root = root / "in"
            out_root = root / "signed"
            make_unsigned_bundle(in_root, "3.2.769", "amd64")
            fake = FakeUtmClient(mode="failed")
            with self.assertRaisesRegex(RuntimeError, "USB token locked"):
                sut.sign_via_utm(
                    input_root=in_root,
                    output_root=out_root,
                    version="3.2.769",
                    arches=["amd64"],
                    signing_repo=SIGNING_REPO,
                    utm_uuid=sut.DEFAULT_UTM_UUID,
                    signing_user=sut.DEFAULT_SIGNING_USER,
                    thumbprint=sut.DEFAULT_THUMBPRINT,
                    subject=sut.DEFAULT_SUBJECT,
                    signtool=sut.DEFAULT_SIGNTOOL,
                    utmctl=sut.DEFAULT_UTMCTL,
                    timeout_seconds=30,
                    poll_interval_seconds=0.01,
                    client=fake,
                )
            self.assertFalse(out_root.exists())
            # No retry and no cleanup on failure (only mkdir + launch).
            self.assertEqual(len(fake.exec_calls), 2)
            self.assertFalse(any(p.endswith("cleanup.ps1") for p in fake.pushed))

    def test_fails_closed_on_signature_hash_mismatch(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "digest/size mismatch"):
            self._run_with_mode("sig_mismatch")

    def test_fails_closed_on_manifest_hash_mismatch(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "manifest SHA-256 mismatch"):
            self._run_with_mode("manifest_mismatch")

    def test_fails_closed_on_session_zero(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "non-interactive session_id"):
            self._run_with_mode("session0")


if __name__ == "__main__":
    unittest.main()
