#!/usr/bin/env python3
"""Orchestrate detached CMS signing of Linux Agent release bundles via a Windows UTM VM.

Pushes only the signing scripts and prepared manifest.json files (never the ELF
or ZIP payloads) into a fresh per-attempt guest directory, runs signing inside
the interactive USB certificate owner's session (Session != 0, RunLevel Limited)
with zero automatic retry, pulls and verifies manifest.json.p7s, and atomically
publishes the verified signed bundle locally.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import tempfile
import time


DEFAULT_UTM_UUID = "AFDDE204-EA75-4D94-8517-ED297198B06A"
DEFAULT_SIGNING_USER = "testpc"
DEFAULT_THUMBPRINT = "01BB4E940A8E9CD5C09DEE81F17B5FB016750C3F"
DEFAULT_SUBJECT = (
    "SERIALNUMBER=91440300MAETBWE99F,"
    "CN=Shenzhen Funde Artificial Intelligence Co.\\, Ltd.,"
    "O=Shenzhen Funde Artificial Intelligence Co.\\, Ltd.,"
    "L=Shenzhen,ST=Guangdong Province,C=CN,"
    "2.5.4.15=#131450726976617465204f7267616e697a6174696f6e,"
    "1.3.6.1.4.1.311.60.2.1.1=#13085368656e7a68656e,"
    "1.3.6.1.4.1.311.60.2.1.2=#13124775616e67646f6e672050726f76696e6365,"
    "1.3.6.1.4.1.311.60.2.1.3=#1302434e"
)
DEFAULT_SIGNTOOL = r"C:\Program Files (x86)\Windows Kits\10\bin\10.0.26100.0\x86\signtool.exe"
DEFAULT_UTMCTL = "/Applications/UTM.app/Contents/MacOS/utmctl"
DEFAULT_GUEST_BASE = r"C:\EDRSigning"
UTM_UUID_RE = re.compile(r"^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$")


def load_linux_release_signing(signing_repo: Path):
    script_path = signing_repo / "scripts" / "linux_release_signing.py"
    if not script_path.is_file():
        raise FileNotFoundError(f"linux_release_signing.py not found in signing repo: {script_path}")
    spec = importlib.util.spec_from_file_location("linux_release_signing", script_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"unable to load {script_path}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def ps_quote(value: str) -> str:
    if "\r" in value or "\n" in value or "\x00" in value:
        raise ValueError(f"control character not allowed in PowerShell literal: {value!r}")
    return "'" + value.replace("'", "''") + "'"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_run_ps1(
    *,
    guest_dir: str,
    version: str,
    arches: list[str],
    thumbprint: str,
    subject: str,
    signtool: str,
) -> bytes:
    arch_expr = "@(" + ", ".join(ps_quote(a) for a in arches) + ")"
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$resultPath = {ps_quote(guest_dir + chr(92) + 'result.json')}",
        "$logPath = " + ps_quote(guest_dir + "\\run.log"),
        "try {",
        "  $script = " + ps_quote(guest_dir + "\\scripts\\Sign-LinuxUsbRelease.ps1"),
        "  & $script `",
        "    -InputRoot " + ps_quote(guest_dir + "\\input") + " `",
        "    -WorkRoot " + ps_quote(guest_dir + "\\work") + " `",
        "    -OutputRoot " + ps_quote(guest_dir + "\\output") + " `",
        "    -Version " + ps_quote(version) + " `",
        "    -Architectures " + arch_expr + " `",
        "    -Thumbprint " + ps_quote(thumbprint) + " `",
        "    -Subject " + ps_quote(subject) + " `",
        "    -SignTool " + ps_quote(signtool) + " `",
        "    -ResultPath $resultPath `",
        "    -PrepreparedManifests *>&1 | Out-File -FilePath $logPath -Encoding utf8",
        "  $code = $LASTEXITCODE",
        "  if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) {",
        "    $fallback = [ordered]@{ schema='edr.linux-usb-signing-result.v1'; status='failed'; stage='run_wrapper'; error=\"Sign-LinuxUsbRelease.ps1 exited $code without writing result.json\"; completed_at=[DateTime]::UtcNow.ToString('o') }",
        "    [IO.File]::WriteAllText($resultPath, ($fallback | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))",
        "  }",
        "  exit $code",
        "} catch {",
        "  $msg = $_.Exception.Message",
        "  Add-Content -LiteralPath $logPath -Value (\"WRAPPER ERROR: \" + $msg) -Encoding utf8",
        "  if (-not (Test-Path -LiteralPath $resultPath -PathType Leaf)) {",
        "    $fallback = [ordered]@{ schema='edr.linux-usb-signing-result.v1'; status='failed'; stage='run_wrapper'; error=$msg; completed_at=[DateTime]::UtcNow.ToString('o') }",
        "    [IO.File]::WriteAllText($resultPath, ($fallback | ConvertTo-Json -Depth 5), [Text.UTF8Encoding]::new($false))",
        "  }",
        "  exit 1",
        "}",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def build_launch_ps1(*, task_name: str, signing_user: str, run_ps1_path: str, timeout_minutes: int) -> bytes:
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"$name = {ps_quote(task_name)}",
        "if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {",
        "  throw \"Signing task already exists: $name\"",
        "}",
        f"$principal = New-ScheduledTaskPrincipal -UserId {ps_quote(signing_user)} -LogonType Interactive -RunLevel Limited",
        "$action = New-ScheduledTaskAction -Execute 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe' -Argument "
        + ps_quote(f"-NoProfile -ExecutionPolicy Bypass -File {run_ps1_path}"),
        f"$settings = New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes {timeout_minutes}) -MultipleInstances IgnoreNew",
        "Register-ScheduledTask -TaskName $name -Principal $principal -Action $action -Settings $settings | Out-Null",
        "Start-ScheduledTask -TaskName $name",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


def build_cleanup_ps1(*, task_name: str, guest_dir: str) -> bytes:
    lines = [
        "$ErrorActionPreference = 'Continue'",
        f"Unregister-ScheduledTask -TaskName {ps_quote(task_name)} -Confirm:$false -ErrorAction SilentlyContinue",
        f"if (Test-Path -LiteralPath {ps_quote(guest_dir)}) {{ Remove-Item -LiteralPath {ps_quote(guest_dir)} -Recurse -Force -ErrorAction SilentlyContinue }}",
    ]
    return ("\r\n".join(lines) + "\r\n").encode("utf-8")


class UtmClient:
    def __init__(self, utmctl: str, uuid: str) -> None:
        self.utmctl = utmctl
        self.uuid = uuid

    def exec_cmd(self, args: list[str], timeout: int = 60) -> subprocess.CompletedProcess[bytes]:
        return subprocess.run(
            [self.utmctl, "exec", self.uuid, "--cmd", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )

    def push_bytes(self, guest_path: str, data: bytes, timeout: int = 60) -> None:
        proc = subprocess.run(
            [self.utmctl, "file", "push", self.uuid, guest_path],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"utmctl file push failed for {guest_path}: exit={proc.returncode} {detail}")

    def pull_bytes(self, guest_path: str, timeout: int = 60) -> bytes | None:
        proc = subprocess.run(
            [self.utmctl, "file", "pull", self.uuid, guest_path],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return None
        return proc.stdout


def sign_via_utm(
    *,
    input_root: Path,
    output_root: Path,
    version: str,
    arches: list[str],
    signing_repo: Path,
    utm_uuid: str,
    signing_user: str,
    thumbprint: str,
    subject: str,
    signtool: str,
    utmctl: str,
    timeout_seconds: int,
    poll_interval_seconds: float,
    client: UtmClient | None = None,
) -> dict:
    if not UTM_UUID_RE.fullmatch(utm_uuid):
        raise ValueError(f"invalid UTM VM UUID: {utm_uuid!r}")
    if output_root.exists():
        raise ValueError(f"output directory already exists; use a fresh path: {output_root}")
    if timeout_seconds < 10 or timeout_seconds > 900:
        raise ValueError("timeout_seconds must be between 10 and 900")

    lrs = load_linux_release_signing(signing_repo)
    version = lrs.validate_version(version)
    thumbprint = lrs.normalize_thumbprint(thumbprint)
    subject = lrs.validate_subject(subject)

    store_ps1_path = signing_repo / "scripts" / "WindowsStoreSigning.ps1"
    sign_ps1_path = signing_repo / "scripts" / "Sign-LinuxUsbRelease.ps1"
    for req_path in (store_ps1_path, sign_ps1_path):
        if not req_path.is_file():
            raise FileNotFoundError(f"required signing script missing: {req_path}")

    utm = client or UtmClient(utmctl, utm_uuid)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    guest_dir = f"{DEFAULT_GUEST_BASE}\\linux-{version}-{run_id}"
    task_name = f"EDR-Linux-Sign-{version}-{run_id}"

    output_root.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".linux-utm-sign-", dir=output_root.parent) as tmp:
        staged = Path(tmp) / "signed"
        prep = lrs.prepare_release(
            input_root=input_root,
            output_root=staged,
            version=version,
            arches=arches,
            thumbprint=thumbprint,
            subject=subject,
            manifest_only=False,
        )

        # Create only the clean directory skeleton; WorkRoot is created by Sign-LinuxUsbRelease.ps1.
        dirs_to_create = [
            guest_dir,
            f"{guest_dir}\\scripts",
            f"{guest_dir}\\input",
            *[f"{guest_dir}\\input\\{arch}" for arch in arches],
        ]
        mkdir_cmd = ["cmd.exe", "/c", "mkdir", *dirs_to_create]
        res = utm.exec_cmd(mkdir_cmd, timeout=30)
        if res.returncode != 0:
            stderr = res.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"failed to create guest directory {guest_dir}: exit={res.returncode} {stderr}")

        # Push ONLY signing scripts and tiny prepared manifest.json files (never ELF/ZIP payloads).
        utm.push_bytes(f"{guest_dir}\\scripts\\WindowsStoreSigning.ps1", store_ps1_path.read_bytes())
        utm.push_bytes(f"{guest_dir}\\scripts\\Sign-LinuxUsbRelease.ps1", sign_ps1_path.read_bytes())
        for arch in arches:
            manifest_bytes = (staged / arch / "manifest.json").read_bytes()
            utm.push_bytes(f"{guest_dir}\\input\\{arch}\\manifest.json", manifest_bytes)

        run_ps1_bytes = build_run_ps1(
            guest_dir=guest_dir,
            version=version,
            arches=arches,
            thumbprint=thumbprint,
            subject=subject,
            signtool=signtool,
        )
        task_timeout_minutes = max(2, (timeout_seconds + 59) // 60 + 1)
        launch_ps1_bytes = build_launch_ps1(
            task_name=task_name,
            signing_user=signing_user,
            run_ps1_path=f"{guest_dir}\\run.ps1",
            timeout_minutes=task_timeout_minutes,
        )
        utm.push_bytes(f"{guest_dir}\\run.ps1", run_ps1_bytes)
        utm.push_bytes(f"{guest_dir}\\launch.ps1", launch_ps1_bytes)

        # Single launch attempt — NO automatic signing retry.
        launch = utm.exec_cmd(
            [
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                f"{guest_dir}\\launch.ps1",
            ],
            timeout=60,
        )
        if launch.returncode != 0:
            stderr = launch.stderr.decode("utf-8", errors="replace").strip()
            raise RuntimeError(
                f"failed to launch interactive signing task {task_name} (guest dir retained: {guest_dir}): "
                f"exit={launch.returncode} {stderr}"
            )

        # Poll for result.json without re-running signing.
        deadline = time.monotonic() + timeout_seconds
        result_raw: bytes | None = None
        result_path_guest = f"{guest_dir}\\result.json"
        while time.monotonic() < deadline:
            data = utm.pull_bytes(result_path_guest, timeout=30)
            if data:
                result_raw = data
                break
            time.sleep(poll_interval_seconds)

        if result_raw is None:
            raise RuntimeError(
                f"timed out after {timeout_seconds}s waiting for {result_path_guest}; "
                f"inspect Windows UTM session and retained directory {guest_dir} (task: {task_name}). "
                "Do not retry blindly."
            )

        try:
            result = json.loads(result_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"invalid JSON in {result_path_guest} (guest dir retained: {guest_dir}): {exc}"
            ) from exc

        if result.get("status") != "succeeded":
            ctx_note = ""
            ctx_raw = utm.pull_bytes(f"{guest_dir}\\work\\diagnostics\\context.json", timeout=15)
            if ctx_raw:
                ctx_note = f"; diagnostics={ctx_raw.decode('utf-8', errors='replace').strip()}"
            raise RuntimeError(
                f"USB signing failed at stage={result.get('stage')!r}: {result.get('error')!r} "
                f"(guest dir retained: {guest_dir}, task: {task_name}){ctx_note}"
            )

        session_id = result.get("session_id")
        if not isinstance(session_id, int) or isinstance(session_id, bool) or session_id == 0:
            raise RuntimeError(
                f"refusing signing result from invalid/non-interactive session_id={session_id!r} "
                f"(guest dir retained: {guest_dir})"
            )
        if result.get("version") != version:
            raise RuntimeError(f"signing result version mismatch: {result.get('version')!r} != {version!r}")
        if result.get("signer_thumbprint") != thumbprint:
            raise RuntimeError("signing result signer_thumbprint mismatch")
        if result.get("signer_subject") != subject:
            raise RuntimeError("signing result signer_subject mismatch")

        artifacts_meta = result.get("artifacts")
        if not isinstance(artifacts_meta, dict) or set(artifacts_meta.keys()) != set(arches):
            raise RuntimeError(f"signing result architectures mismatch: {artifacts_meta!r}")

        for arch in arches:
            meta = artifacts_meta[arch]
            if meta.get("tamper_rejected") is not True:
                raise RuntimeError(f"signing result did not confirm tamper rejection for {arch}")
            expected_manifest_sha = prep["architectures"][arch]["manifest_sha256"]
            if meta.get("manifest_sha256") != expected_manifest_sha:
                raise RuntimeError(
                    f"signed manifest SHA-256 mismatch for {arch}: "
                    f"{meta.get('manifest_sha256')!r} != {expected_manifest_sha!r}"
                )
            guest_sig_path = f"{guest_dir}\\output\\{arch}\\manifest.json.p7s"
            sig_bytes = utm.pull_bytes(guest_sig_path, timeout=30)
            if sig_bytes is None:
                raise RuntimeError(f"failed to pull {guest_sig_path} (guest dir retained: {guest_dir})")
            actual_sig_sha = sha256_bytes(sig_bytes)
            if len(sig_bytes) != meta.get("signature_size") or actual_sig_sha != meta.get("signature_sha256"):
                raise RuntimeError(
                    f"pulled signature digest/size mismatch for {arch} "
                    f"(got size={len(sig_bytes)} sha256={actual_sig_sha}; "
                    f"expected size={meta.get('signature_size')} sha256={meta.get('signature_sha256')})"
                )
            (staged / arch / "manifest.json.p7s").write_bytes(sig_bytes)

        verified = lrs.verify_signed_release(
            input_root=input_root,
            signed_root=staged,
            version=version,
            arches=arches,
            thumbprint=thumbprint,
            subject=subject,
        )
        staged.rename(output_root)

    # Clean up guest directory and scheduled task ONLY after verified local publication.
    cleanup_warning: str | None = None
    try:
        cleanup_ps1_path = f"{guest_dir}\\cleanup.ps1"
        utm.push_bytes(cleanup_ps1_path, build_cleanup_ps1(task_name=task_name, guest_dir=guest_dir), timeout=30)
        cleanup = utm.exec_cmd(
            [
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                cleanup_ps1_path,
            ],
            timeout=30,
        )
        if cleanup.returncode != 0:
            cleanup_warning = f"guest cleanup returned exit={cleanup.returncode} for {guest_dir}"
    except Exception as exc:  # noqa: BLE001 — verified signed output is already published
        cleanup_warning = f"guest cleanup error for {guest_dir}: {exc}"

    verified["status"] = "signed_and_verified_structural"
    verified["signed_root"] = str(output_root)
    verified["windows_user"] = result.get("windows_user")
    verified["session_id"] = result.get("session_id")
    verified["guest_cleanup"] = "ok" if cleanup_warning is None else cleanup_warning
    return verified


def main(argv: list[str] | None = None) -> int:
    default_signing_repo = Path(__file__).resolve().parents[2] / "edr-agent-signing"
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-root", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--version", required=True)
    parser.add_argument("--arch", default="amd64,arm64")
    parser.add_argument("--signing-repo", type=Path, default=default_signing_repo)
    parser.add_argument("--utm-uuid", default=os.environ.get("EDR_SIGNING_UTM_UUID", DEFAULT_UTM_UUID))
    parser.add_argument("--signing-user", default=os.environ.get("EDR_SIGNING_WINDOWS_USER", DEFAULT_SIGNING_USER))
    parser.add_argument("--thumbprint", default=os.environ.get("EDR_SIGNING_THUMBPRINT", DEFAULT_THUMBPRINT))
    parser.add_argument("--subject", default=os.environ.get("EDR_SIGNING_SUBJECT", DEFAULT_SUBJECT))
    parser.add_argument("--signtool", default=os.environ.get("EDR_SIGNING_SIGNTOOL", DEFAULT_SIGNTOOL))
    parser.add_argument("--utmctl", default=os.environ.get("EDR_UTMCTL", DEFAULT_UTMCTL))
    parser.add_argument("--timeout-seconds", type=int, default=240)
    parser.add_argument("--poll-interval-seconds", type=float, default=2.0)
    args = parser.parse_args(argv)

    try:
        lrs = load_linux_release_signing(args.signing_repo)
        arches = lrs.parse_arches(args.arch)
        summary = sign_via_utm(
            input_root=args.input_root,
            output_root=args.output_root,
            version=args.version,
            arches=arches,
            signing_repo=args.signing_repo,
            utm_uuid=args.utm_uuid,
            signing_user=args.signing_user,
            thumbprint=args.thumbprint,
            subject=args.subject,
            signtool=args.signtool,
            utmctl=args.utmctl,
            timeout_seconds=args.timeout_seconds,
            poll_interval_seconds=args.poll_interval_seconds,
        )
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"status": "failed", "error": str(exc)}), file=sys.stderr)
        return 1

    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
