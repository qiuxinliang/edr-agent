"""Assemble the native Linux release ZIP consumed by the platform installer."""

import argparse
from pathlib import Path
import tempfile
import zipfile


def native_members(build: Path, copyright_file: Path) -> dict[str, Path]:
    """The asset contract shared by native ZIP and managed-release producers."""
    root = Path(__file__).resolve().parents[1]
    assets = root / "install" / "linux"
    members = {
        "edr_agent": build / "edr_agent",
        "edr_linux_file_write": build / "edr_linux_file_write",
        "edr-linux-file-write.bpf.o": build / "edr-linux-file-write.bpf.o",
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
    machine = 247 if name == "edr-linux-file-write.bpf.o" else {"amd64": 62, "arm64": 183}[arch]
    if header[:6] != b"\x7fELF\x02\x01" or int.from_bytes(header[18:20], "little") != machine:
        raise ValueError(f"{name} is not the expected {arch} ELF or BPF object")


def package(build: Path, arch: str, copyright_file: Path) -> Path:
    members = native_members(build, copyright_file)

    for name in ("edr_agent", "edr_linux_file_write", "collector/forensic_collector_builtin",
                 "edr-linux-file-write.bpf.o"):
        with members[name].open("rb") as binary:
            validate_elf(binary.read(20), name, arch)

    archive = build / f"edr-agent-linux-{arch}.zip"
    with tempfile.TemporaryDirectory(dir=build) as staging:
        candidate = Path(staging) / archive.name
        with zipfile.ZipFile(candidate, "w", compression=zipfile.ZIP_DEFLATED) as output:
            for name, source in members.items():
                if not source.is_file() or not source.stat().st_size:
                    raise ValueError(f"missing Linux release asset: {source}")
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
    args = parser.parse_args()
    print(package(args.build, args.arch, args.libbpf_copyright))
