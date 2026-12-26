"""Assemble the native Linux release ZIP consumed by the platform installer."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import zipfile


RUNTIME_BINARIES = ("runtime/bin/python3", "runtime/bin/openssl")
MAX_RUNTIME_MEMBERS = 4096
_COMPONENT = re.compile(r"[A-Za-z0-9_+.-]+\Z")
_LIBRARY = re.compile(r"lib[A-Za-z0-9_+.-]+\.so(?:\.[0-9]+)*\Z")
_PYTHON = re.compile(r"python3\.[0-9]+\Z")
_HOST_LIBRARIES = {"libc.so.6", "libdl.so.2", "libm.so.6", "libpthread.so.0", "librt.so.1",
                   "libresolv.so.2", "libutil.so.1", "libanl.so.1", "libcrypt.so.1"}


def runtime_member_role(name: str) -> str | None:
    parts = name.split("/")
    if len(name) > 240 or len(parts) < 3 or parts[0] != "runtime" or any(
        p in (".", "..") or not _COMPONENT.fullmatch(p) for p in parts
    ):
        return None
    if name in RUNTIME_BINARIES:
        return "native"
    if parts[1] == "licenses":
        return "data"
    if parts[1] != "lib":
        return None
    if len(parts) == 3 and _LIBRARY.fullmatch(parts[2]) and \
        parts[2] not in _HOST_LIBRARIES and not parts[2].startswith("libnss_"):
        return "library"
    if len(parts) > 3 and _PYTHON.fullmatch(parts[2]):
        return "library" if parts[-1].endswith(".so") else "data"
    return None


def runtime_profile(names: set[str]) -> bool:
    runtime = {name for name in names if name.startswith("runtime/")}
    if not runtime:
        return False
    if len(runtime) > MAX_RUNTIME_MEMBERS or any(runtime_member_role(name) is None for name in runtime):
        raise ValueError("invalid portable Linux runtime inventory")
    stdlib = {name.split("/")[2] for name in runtime if name.startswith("runtime/lib/")
              and _PYTHON.fullmatch(name.split("/")[2])}
    if not set(RUNTIME_BINARIES) <= runtime or len(stdlib) != 1 or not {
        f"runtime/lib/{version}/encodings/__init__.py" for version in stdlib
    } <= runtime:
        raise ValueError("portable Linux runtime requires Python, its standard library and OpenSSL")
    if any(str(parent) in runtime for name in runtime for parent in Path(name).parents):
        raise ValueError("portable Linux runtime paths conflict")
    return True


def native_members(build: Path, copyright_file: Path) -> dict[str, Path]:
    """The asset contract shared by native ZIP and managed-release producers."""
    root = Path(__file__).resolve().parents[1]
    assets = root / "install" / "linux"
    members = {
        "edr_agent": build / "edr_agent",
        "edr_linux_file_write": build / "edr_linux_file_write",
        "edr-linux-file-write.bpf.o": build / "edr-linux-file-write.bpf.o",
        "edr_linux_ebpf_probe": build / "edr_linux_ebpf_probe",
        "edr-linux-ebpf-probe.bpf.o": build / "edr-linux-ebpf-probe.bpf.o",
        "edr_linux_fanotify_writer": build / "edr_linux_fanotify_writer",
        "collector/forensic_collector_builtin": build / "forensic_collector_builtin",
        "licenses/libbpf.txt": copyright_file,
        "agent.toml.example": root / "agent.toml.example",
        "linux_detection_strong.toml": root / "config/profiles/linux_detection_strong.toml",
    }
    for name in ("install.sh", "edr-agent.rules", "edr-linux.bt", "edr-ebpf-trace.sh",
                 "edr-agent-ebpf.service", "RUNTIME_REQUIREMENTS.md"):
        members[name] = assets / name
    for name in ("linux_isolate_host.sh", "linux_isolate_iptables.sh"):
        members[name] = root / "scripts" / name
    return members


def validate_elf(header: bytes, name: str, arch: str) -> None:
    machine = 247 if name.endswith(".bpf.o") else {"amd64": 62, "arm64": 183}[arch]
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
        raise ValueError(f"{name} is not the expected {arch} ELF or BPF object")


def portable_members(runtime: Path) -> dict[str, Path]:
    if not runtime.is_dir() or runtime.is_symlink():
        raise ValueError("portable runtime must be a regular directory")
    members = {}
    for source in sorted(runtime.rglob("*")):
        if source.is_symlink():
            raise ValueError(f"portable runtime requires regular files: {source}")
        if not source.is_dir():
            mode = source.stat().st_mode
            if not stat.S_ISREG(mode) or mode & 0o7022:
                raise ValueError(f"unsafe portable runtime member mode: {source}")
            members[f"runtime/{source.relative_to(runtime).as_posix()}"] = source
    if not runtime_profile(set(members)):
        raise ValueError("portable runtime directory is empty")
    return members


def relocate_elf(source: Path, destination: Path, library_dir: Path, libraries: set[str],
                 extra_rpaths: tuple[str, ...] = ()) -> Path:
    elf_info = subprocess.check_output(["readelf", "-dVW", source], text=True, timeout=60)
    for major, minor in re.findall(r"\bGLIBC_([0-9]+)\.([0-9]+)\b", elf_info):
        if (int(major), int(minor)) > (2, 17):
            raise ValueError(f"{source.name} requires glibc {major}.{minor}; the portable Linux baseline is 2.17")
    needed = set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", elf_info))
    missing = needed - libraries - _HOST_LIBRARIES - {"ld-linux-x86-64.so.2", "ld-linux-aarch64.so.1"}
    if missing:
        raise ValueError(f"{source.name} requires missing portable libraries: {', '.join(sorted(missing))}")
    if not needed:
        return source
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    relative = Path(os.path.relpath(library_dir, destination.parent)).as_posix()
    primary = "$ORIGIN" if relative == "." else f"$ORIGIN/{relative}"
    runpath = ":".join((primary, *extra_rpaths))
    subprocess.run(["patchelf", "--set-rpath", runpath, destination], check=True, timeout=60)
    return destination


def package(build: Path, arch: str, copyright_file: Path, runtime: Path | None = None) -> Path:
    members = native_members(build, copyright_file)
    libraries: set[str] = set()
    if runtime is not None:
        members.update(portable_members(runtime))
        libraries = {Path(name).name for name in members if name.startswith("runtime/lib/")
                     and name.count("/") == 2 and runtime_member_role(name) == "library"}

    for name in ("edr_agent", "edr_linux_file_write", "edr_linux_ebpf_probe",
                 "edr_linux_fanotify_writer",
                 "collector/forensic_collector_builtin", "edr-linux-file-write.bpf.o",
                 "edr-linux-ebpf-probe.bpf.o"):
        with members[name].open("rb") as binary:
            validate_elf(binary.read(20), name, arch)

    archive = build / f"edr-agent-linux-{arch}.zip"
    with tempfile.TemporaryDirectory(dir=build) as staging:
        staging = Path(staging)
        candidate = staging / archive.name
        with zipfile.ZipFile(candidate, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for name, source in members.items():
                role = runtime_member_role(name)
                if not source.is_file() or (role != "data" and not source.stat().st_size):
                    raise ValueError(f"missing Linux release asset: {source}")
                if runtime is not None and (name in ("edr_agent", "edr_linux_file_write",
                                                     "edr_linux_ebpf_probe",
                                                     "edr_linux_fanotify_writer",
                                                     "collector/forensic_collector_builtin") or
                                            role in ("library", "native")):
                    with source.open("rb") as binary:
                        validate_elf(binary.read(20), name, arch)
                    if name == "edr_agent":
                        extra = ("$ORIGIN/../edr-agent/runtime/lib",)
                    elif name in ("edr_linux_file_write", "edr_linux_ebpf_probe", "edr_linux_fanotify_writer"):
                        extra = ("$ORIGIN/../../edr-agent/runtime/lib",)
                    elif name == "collector/forensic_collector_builtin":
                        extra = ("$ORIGIN/../../../edr-agent/runtime/lib",)
                    else:
                        extra = ()
                    source = relocate_elf(source, staging / name, staging / "runtime/lib",
                                          libraries, extra_rpaths=extra)
                output.write(source, name)
        with zipfile.ZipFile(candidate) as zipped:
            damaged = zipped.testzip()
            if damaged:
                raise ValueError(f"invalid ZIP member: {damaged}")
        candidate.replace(archive)
    return archive


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("build", type=Path)
    parser.add_argument("arch", choices=("amd64", "arm64"))
    parser.add_argument("libbpf_copyright", type=Path)
    parser.add_argument("--portable-runtime", type=Path, help="EL7-compatible bin/, lib/ and licenses/ inputs")
    args = parser.parse_args()
    print(package(args.build, args.arch, args.libbpf_copyright, args.portable_runtime))
