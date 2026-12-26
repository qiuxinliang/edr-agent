#!/usr/bin/env python3
"""Prepare one architecture's native ZIP for the managed Release Bundle form.

This produces an explicitly unsigned integrity manifest. It never changes the
server's signature policy. Deployments requiring CMS must use their trusted
release-signing process to generate the signed envelope (format/status/signer
identity) and sign those final manifest bytes before submission.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
from pathlib import Path
import re
import stat
import tempfile
import zipfile

from package_linux_native import native_members, runtime_member_role, runtime_profile, validate_elf


MAX_PACKAGE_BYTES = 256 * 1024 * 1024
MAX_MEMBER_BYTES = 128 * 1024 * 1024
MAX_EXPANDED_BYTES = 512 * 1024 * 1024
ELF_MEMBERS = ("edr_agent", "edr_linux_file_write", "edr_linux_ebpf_probe",
               "edr_linux_fanotify_writer",
               "collector/forensic_collector_builtin",
               "edr-linux-file-write.bpf.o", "edr-linux-ebpf-probe.bpf.o")
EXECUTABLE_MEMBERS = ("edr_agent", "edr_linux_file_write", "edr_linux_ebpf_probe",
                      "edr_linux_fanotify_writer",
                      "collector/forensic_collector_builtin",
                      "install.sh", "linux_isolate_host.sh", "linux_isolate_iptables.sh")


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def source_version(source: Path) -> str:
    match = re.search(r"project\(edr_agent\s+VERSION\s+(\d+\.\d+\.\d+)\b",
                      (source / "CMakeLists.txt").read_text(encoding="utf-8"))
    if not match:
        raise ValueError("cannot identify version from source CMakeLists.txt")
    return match[1]


def prepare(
    native_zip: Path,
    arch: str,
    output: Path,
    source: Path,
    version: str | None = None,
) -> dict:
    if version:
        if not re.fullmatch(r"\d+\.\d+\.\d+", version):
            raise ValueError(f"version must match X.Y.Z: {version!r}")
    else:
        version = source_version(source)
    if arch not in ("amd64", "arm64"):
        raise ValueError("arch must be amd64 or arm64")
    if output.exists():
        raise ValueError("output directory already exists; use a new release directory")
    if not native_zip.is_file() or native_zip.is_symlink():
        raise ValueError("native ZIP must be a regular file")
    if not 0 < native_zip.stat().st_size <= MAX_PACKAGE_BYTES:
        raise ValueError("native ZIP exceeds the release size limit")
    required = set(native_members(Path(), Path()))
    with zipfile.ZipFile(native_zip) as zipped:
        infos = zipped.infolist()
        names = [info.filename for info in infos]
        all_names = set(names)
        extras = all_names - required - {"agent.toml"}
        if len(names) != len(all_names) or not required <= all_names or any(
            not name.startswith("runtime/") for name in extras
        ):
            raise ValueError("native ZIP must contain exactly the native Linux release assets")
        runtime_profile(extras)
        total = 0
        for info in infos:
            mode = info.external_attr >> 16
            role = runtime_member_role(info.filename)
            if info.is_dir() or stat.S_ISLNK(mode) or (stat.S_IFMT(mode) not in (0, stat.S_IFREG)):
                raise ValueError(f"non-regular native ZIP member: {info.filename}")
            if mode & 0o7000:
                raise ValueError(f"special permission bits on native ZIP member: {info.filename}")
            if info.flag_bits & 1 or info.file_size > MAX_MEMBER_BYTES or (role != "data" and info.file_size == 0):
                raise ValueError(f"empty, encrypted or oversized native ZIP member: {info.filename}")
            total += info.file_size
            if total > MAX_EXPANDED_BYTES:
                raise ValueError("native ZIP exceeds expanded release size limit")
            if role is not None and mode & 0o022:
                raise ValueError(f"unsafe portable runtime member mode: {info.filename}")
            if role in ("library", "native"):
                with zipped.open(info) as member:
                    validate_elf(member.read(20), info.filename, arch)
            if role == "native" and not mode & 0o100:
                raise ValueError(f"native executable has no owner execute permission: {info.filename}")
        contents = {info.filename: zipped.read(info) for info in infos}
    for name in ELF_MEMBERS:
        validate_elf(contents[name][:20], name, arch)
    for name in EXECUTABLE_MEMBERS:
        info = next(info for info in infos if info.filename == name)
        if not (info.external_attr >> 16) & 0o100:
            raise ValueError(f"native executable has no owner execute permission: {name}")
    # An existing tenant configuration must never become a reusable base package.
    example = contents["agent.toml.example"]
    if "agent.toml" in contents and contents["agent.toml"] != example:
        raise ValueError("agent.toml must equal the source example before tenant injection")
    if example != (source / "agent.toml.example").read_bytes():
        raise ValueError("native ZIP configuration does not match the selected source")

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".linux-release-", dir=output.parent) as temp:
        staging = Path(temp) / "release"
        staging.mkdir()
        package_name = f"edr-agent-linux-{arch}-{version}.zip"
        package = staging / package_name
        with zipfile.ZipFile(package, "w", compression=zipfile.ZIP_DEFLATED) as target:
            for info in infos:
                member = copy.copy(info)
                if member.filename == "agent.toml":
                    member.external_attr = (stat.S_IFREG | 0o600) << 16
                target.writestr(member, contents[info.filename])
            if "agent.toml" not in contents:
                config = zipfile.ZipInfo("agent.toml", date_time=(1980, 1, 1, 0, 0, 0))
                config.create_system = 3
                config.external_attr = (stat.S_IFREG | 0o600) << 16
                target.writestr(config, example)
        raw = contents["edr_agent"]
        (staging / "edr_agent").write_bytes(raw)
        (staging / "edr_agent").chmod(0o755)
        package_bytes = package.read_bytes()
        if len(package_bytes) > MAX_PACKAGE_BYTES:
            raise ValueError("managed ZIP exceeds the upload size limit")
        entry = dict(name="edr_agent", size=len(raw), sha256=digest(raw), version=version,
                     platform="linux", arch=arch,
                     update=dict(internal_name="edr_agent", internal_version=version,
                                 deployment_mode="service", service_name="edr-agent",
                                 min_current_version=version, max_current_version=version,
                                 min_free_bytes=max(256 * 1024 * 1024, total * 3),
                                 upgrade_class="installer_required",
                                 runtime_identity_sha256=digest(package_bytes)))
        manifest = dict(schema_version=1, version=version,
                        signature=dict(format="none", status="unsigned",
                                       signer_thumbprint="", signer_subject=""),
                        artifacts=[entry, dict(name=package_name, size=len(package_bytes),
                                               sha256=digest(package_bytes))])
        (staging / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        staging.rename(output)
    return manifest


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("native_zip", type=Path)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", type=Path, default=Path(__file__).resolve().parents[1],
                        help="source snapshot used to build the native ZIP")
    parser.add_argument("--version", default=None,
                        help="override release version (X.Y.Z); defaults to CMakeLists.txt")
    args = parser.parse_args()
    try:
        result = prepare(args.native_zip, args.arch, args.output, args.source, version=args.version)
    except (OSError, ValueError, zipfile.BadZipFile, RuntimeError) as error:
        parser.exit(1, f"Linux managed release rejected: {error}\n")
    print(json.dumps(dict(version=result["version"], platform="linux", arch=args.arch,
                          output=str(args.output), signature_mode="unsigned_integrity")))
