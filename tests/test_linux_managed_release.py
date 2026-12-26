#!/usr/bin/env python3
"""Managed Linux producer regression checks; no target executable is run."""

import hashlib
import json
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
from package_linux_native import native_members, package as package_native, relocate_elf
from prepare_linux_managed_release import EXECUTABLE_MEMBERS, prepare
import prepare_linux_managed_release as producer


class ManagedLinuxReleaseTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "source"
        self.source.mkdir()
        (self.source / "CMakeLists.txt").write_text("project(edr_agent\n VERSION 3.2.642\n LANGUAGES C)\n")
        (self.source / "agent.toml.example").write_bytes(b"# source template\n")

    def fixture(self, arch, changes=None):
        machine = {"amd64": 62, "arm64": 183}[arch]
        payloads = {name: b"asset\n" for name in native_members(Path(), Path())}
        for name in ("edr_agent", "edr_linux_file_write", "edr_linux_ebpf_probe",
                     "edr_linux_fanotify_writer",
                     "collector/forensic_collector_builtin", "edr-linux-file-write.bpf.o",
                     "edr-linux-ebpf-probe.bpf.o"):
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            header[18:20] = (247 if name.endswith(".bpf.o") else machine).to_bytes(2, "little")
            payloads[name] = bytes(header)
        payloads["agent.toml.example"] = (self.source / "agent.toml.example").read_bytes()
        modes = {name: stat.S_IFREG | (0o755 if name in EXECUTABLE_MEMBERS else 0o644) for name in payloads}
        if changes:
            changes(payloads, modes)
        path = self.root / f"native-{arch}.zip"
        with zipfile.ZipFile(path, "w") as target:
            for name, data in payloads.items():
                info = zipfile.ZipInfo(name)
                info.create_system = 3
                info.external_attr = modes.get(name, stat.S_IFREG | 0o644) << 16
                target.writestr(info, data)
        return path

    def test_both_architectures_bind_raw_and_whole_package_and_keep_modes(self):
        for arch in ("amd64", "arm64"):
            with self.subTest(arch=arch):
                native = self.fixture(arch)
                output = self.root / arch
                manifest = prepare(native, arch, output, self.source)
                self.assertEqual(manifest, json.loads((output / "manifest.json").read_text()))
                raw = manifest["artifacts"][0]
                archive = output / manifest["artifacts"][1]["name"]
                self.assertEqual(hashlib.sha256((output / "edr_agent").read_bytes()).hexdigest(), raw["sha256"])
                self.assertEqual(hashlib.sha256(archive.read_bytes()).hexdigest(), raw["update"]["runtime_identity_sha256"])
                self.assertEqual("installer_required", raw["update"]["upgrade_class"])
                self.assertEqual("none", manifest["signature"]["format"])
                with zipfile.ZipFile(native) as original, zipfile.ZipFile(archive) as managed:
                    for item in original.infolist():
                        self.assertEqual(item.external_attr, managed.getinfo(item.filename).external_attr)
                        self.assertEqual(original.read(item), managed.read(item.filename))
                    self.assertEqual(original.read("agent.toml.example"), managed.read("agent.toml"))
                    self.assertEqual(0o600, stat.S_IMODE(managed.getinfo("agent.toml").external_attr >> 16))

    def test_rejects_wrong_arch_or_incomplete_asset_before_creating_output(self):
        native = self.fixture("arm64")
        with self.assertRaisesRegex(ValueError, "expected amd64 ELF"):
            prepare(native, "amd64", self.root / "wrong", self.source)
        self.assertFalse((self.root / "wrong").exists())
        native = self.fixture("arm64", lambda data, modes: data.pop("edr_linux_file_write"))
        with self.assertRaisesRegex(ValueError, "exactly"):
            prepare(native, "arm64", self.root / "missing", self.source)

    def test_portable_runtime_is_bound_to_the_package(self):
        python = "runtime/bin/python3"
        openssl = "runtime/bin/openssl"
        stdlib = "runtime/lib/python3.11/encodings/__init__.py"
        empty_module = "runtime/lib/python3.11/email/mime/__init__.py"

        def add_runtime(data, modes):
            for name in (python, openssl):
                data[name] = data["edr_agent"]
                modes[name] = stat.S_IFREG | 0o755
            data[stdlib] = b"# fixture\n"
            data[empty_module] = b""

        output = self.root / "portable"
        manifest = prepare(self.fixture("amd64", add_runtime), "amd64", output, self.source)
        package = output / manifest["artifacts"][1]["name"]
        with zipfile.ZipFile(package) as archive:
            self.assertTrue({python, openssl, stdlib} <= set(archive.namelist()))
            self.assertEqual(b"", archive.read(empty_module))
        self.assertEqual(hashlib.sha256(package.read_bytes()).hexdigest(),
                         manifest["artifacts"][0]["update"]["runtime_identity_sha256"])

        cases = (
            lambda data, modes: data.pop(openssl),
            lambda data, modes: data.update({"runtime/lib/../bin/openssl": b"x"}),
            lambda data, modes: modes.update({python: stat.S_IFREG | 0o777}),
            lambda data, modes: data.update({"runtime/lib/libc.so.6": data[python]}),
            lambda data, modes: data.update({"runtime/lib/python3.11/encodings": b"x"}),
        )
        for index, edit in enumerate(cases):
            def bad_runtime(data, modes):
                add_runtime(data, modes)
                edit(data, modes)

            with self.subTest(index=index), self.assertRaises(ValueError):
                prepare(self.fixture("amd64", bad_runtime), "amd64", self.root / f"bad-{index}", self.source)

    def test_explicit_version_override_and_validation(self):
        native = self.fixture("amd64")
        output = self.root / "override"
        manifest = prepare(native, "amd64", output, self.source, version="3.2.854")
        self.assertEqual("3.2.854", manifest["version"])
        raw, archive = manifest["artifacts"]
        self.assertEqual("edr-agent-linux-amd64-3.2.854.zip", archive["name"])
        self.assertEqual("3.2.854", raw["version"])
        self.assertEqual("3.2.854", raw["update"]["internal_version"])
        self.assertEqual("3.2.854", raw["update"]["min_current_version"])
        self.assertEqual("3.2.854", raw["update"]["max_current_version"])
        self.assertTrue((output / "edr-agent-linux-amd64-3.2.854.zip").is_file())
        for bad_version in ("3.2.854-bad", "not-a-version"):
            with self.subTest(bad_version=bad_version), self.assertRaisesRegex(ValueError, "X.Y.Z"):
                prepare(native, "amd64", self.root / f"bad-{bad_version}", self.source, version=bad_version)

    def test_rejects_path_symlink_nonexecutable_and_tenant_config(self):
        cases = (
            (lambda data, modes: data.update({"../outside": b"x"}), "exactly"),
            (lambda data, modes: modes.update({"edr_agent": stat.S_IFLNK | 0o755}), "non-regular"),
            (lambda data, modes: modes.update({"edr_agent": stat.S_IFREG | 0o4755}), "special permission"),
            (lambda data, modes: modes.update({"edr_agent": stat.S_IFREG | 0o644}), "execute permission"),
            (lambda data, modes: modes.update({"install.sh": stat.S_IFREG | 0o641}), "owner execute permission"),
            (lambda data, modes: data.update({"agent.toml": b"tenant secret"}), "source example"),
            (lambda data, modes: data.update({"agent.toml.example": b"wrong source"}), "selected source"),
        )
        for i, (change, message) in enumerate(cases):
            with self.subTest(i=i):
                native = self.fixture("amd64", change)
                with self.assertRaisesRegex(ValueError, message):
                    prepare(native, "amd64", self.root / f"rejected-{i}", self.source)

    def test_rejects_duplicate_entries_and_existing_output(self):
        native = self.fixture("amd64")
        with zipfile.ZipFile(native, "a") as target:
            import warnings
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                target.writestr("edr_agent", b"duplicate")
        with self.assertRaisesRegex(ValueError, "exactly"):
            prepare(native, "amd64", self.root / "duplicate", self.source)
        native = self.fixture("amd64")
        output = self.root / "existing"
        output.mkdir()
        (output / "keep").write_text("original")
        with self.assertRaisesRegex(ValueError, "already exists"):
            prepare(native, "amd64", output, self.source)
        self.assertEqual("original", (output / "keep").read_text())

    def test_existing_example_config_is_secured_and_limits_fail_atomically(self):
        native = self.fixture("arm64", lambda data, modes: data.update({
            "agent.toml": (self.source / "agent.toml.example").read_bytes()}))
        output = self.root / "existing-config"
        manifest = prepare(native, "arm64", output, self.source)
        with zipfile.ZipFile(output / manifest["artifacts"][1]["name"]) as zipped:
            self.assertEqual(0o600, stat.S_IMODE(zipped.getinfo("agent.toml").external_attr >> 16))
        for field in ("MAX_MEMBER_BYTES", "MAX_EXPANDED_BYTES", "MAX_PACKAGE_BYTES"):
            with self.subTest(field=field), mock.patch.object(producer, field, 1):
                rejected = self.root / field
                with self.assertRaises(ValueError):
                    prepare(native, "arm64", rejected, self.source)
                self.assertFalse(rejected.exists())

    def test_portable_package_relocates_native_probes_with_both_rpaths(self):
        build = self.root / "build"
        build.mkdir()
        header = bytearray(64)
        header[:6] = b"\x7fELF\x02\x01"
        header[18:20] = (62).to_bytes(2, "little")
        bpf_header = bytearray(64)
        bpf_header[:6] = b"\x7fELF\x02\x01"
        bpf_header[18:20] = (247).to_bytes(2, "little")
        for name in ("edr_agent", "edr_linux_file_write", "edr_linux_ebpf_probe",
                     "edr_linux_fanotify_writer",
                     "forensic_collector_builtin"):
            (build / name).write_bytes(bytes(header))
        for name in ("edr-linux-file-write.bpf.o", "edr-linux-ebpf-probe.bpf.o"):
            (build / name).write_bytes(bytes(bpf_header))
        copyright_file = self.root / "libbpf.txt"
        copyright_file.write_text("license")
        runtime = self.root / "runtime"
        (runtime / "bin").mkdir(parents=True)
        (runtime / "lib/python3.11/encodings").mkdir(parents=True)
        (runtime / "bin/python3").write_bytes(bytes(header))
        (runtime / "bin/python3").chmod(0o755)
        (runtime / "bin/openssl").write_bytes(bytes(header))
        (runtime / "bin/openssl").chmod(0o755)
        (runtime / "lib/libelf.so.1").write_bytes(bytes(header))
        (runtime / "lib/libelf.so.1").chmod(0o755)
        (runtime / "lib/python3.11/encodings/__init__.py").write_text("# ok\n")

        patchelf_calls = []

        def fake_check_output(cmd, **kwargs):
            return " (NEEDED) Shared library: [libelf.so.1]\n"

        def fake_run(cmd, **kwargs):
            patchelf_calls.append(cmd)
            return mock.Mock(returncode=0)

        with mock.patch("package_linux_native.subprocess.check_output", side_effect=fake_check_output), \
                mock.patch("package_linux_native.subprocess.run", side_effect=fake_run):
            archive = package_native(build, "amd64", copyright_file, runtime=runtime)
        self.assertTrue(archive.is_file())
        rpaths = {Path(cmd[3]).name: cmd[2] for cmd in patchelf_calls}
        self.assertEqual(rpaths["edr_linux_file_write"], "$ORIGIN/runtime/lib:$ORIGIN/../../edr-agent/runtime/lib")
        self.assertEqual(rpaths["edr_linux_ebpf_probe"], "$ORIGIN/runtime/lib:$ORIGIN/../../edr-agent/runtime/lib")
        self.assertEqual(rpaths["edr_linux_fanotify_writer"], "$ORIGIN/runtime/lib:$ORIGIN/../../edr-agent/runtime/lib")
        self.assertEqual(rpaths["edr_agent"], "$ORIGIN/runtime/lib:$ORIGIN/../edr-agent/runtime/lib")
        self.assertEqual(rpaths["forensic_collector_builtin"], "$ORIGIN/../runtime/lib:$ORIGIN/../../../edr-agent/runtime/lib")


if __name__ == "__main__":
    unittest.main()
