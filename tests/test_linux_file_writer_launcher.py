#!/usr/bin/env python3
"""Root-only isolated launcher regression; no kernel probes or services run."""
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

PYTHON_SHEBANG = "#!" + sys.executable + "\n"


# Simulate a bpftrace buffer whose four-byte header shares the configured limit.
HEX_PROBE = r'''
if '-e' in sys.argv:
    import re
    match = re.search(r'buf\("([A-Z]+)", (\d+)\)', sys.argv[sys.argv.index('-e') + 1])
    data = match.group(1).encode()
    capacity = int(os.environ['BPFTRACE_MAX_STRLEN']) - 4
    print(data[:min(int(match.group(2)), capacity)].hex(' '), end='')
    sys.exit(0)
'''


@unittest.skipUnless(sys.platform == "linux" and os.geteuid() == 0, "Linux root fixture")
class WriterLauncherTest(unittest.TestCase):
    def run_case(self, writer):
        with tempfile.TemporaryDirectory(prefix="edr-writer-launch-") as directory:
            root = Path(directory)
            (root / "bin").mkdir()
            (root / "program").write_text("fixture")
            core = root / "bin/bpftrace"
            core.write_text(PYTHON_SHEBANG + "import sys,fcntl,os,time,json\n" + HEX_PROBE + """
if '--help' in sys.argv: print('-d STAGE');sys.exit(0)
time.sleep(.3)
print(json.dumps({'core_nonblocking':bool(fcntl.fcntl(1,fcntl.F_GETFL)&os.O_NONBLOCK)}),flush=True)
time.sleep(20)
""")
            core.chmod(0o755)
            if writer is not None:
                (root / "writer").write_text(writer)
                (root / "writer").chmod(0o755)
            launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
            # Isolate the installed absolute helper path, without adding a
            # production option to select arbitrary privileged executables.
            script = launcher.read_text().replace(
                "WRITER=/usr/local/lib/edr-agent/edr_linux_file_write",
                "WRITER=" + str(root / "writer"),
            )
            (root / "launch").write_text(script)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            env = dict(os.environ, PATH=str(root / "bin") + ":" + os.environ["PATH"],
                       EDR_EBPF_PROGRAM=str(root / "program"),
                       EDR_LINUX_EBPF_TRACE_PIPE_PATH=str(fifo))
            process = subprocess.Popen(["bash", str(root / "launch")], env=env,
                                       start_new_session=True)
            try:
                rows, deadline = [], time.monotonic() + 5
                while time.monotonic() < deadline:
                    try:
                        data = os.read(reader, 8192)
                    except BlockingIOError:
                        data = b""
                    if data:
                        rows.extend(json.loads(line) for line in data.decode().splitlines())
                    if len(rows) >= 2:
                        break
                    time.sleep(.05)
                self.assertIsNone(process.poll(), "optional helper terminated core")
                self.assertIn({"core_nonblocking": False}, rows)
                return rows
            finally:
                os.killpg(process.pid, signal.SIGTERM)
                process.wait(timeout=5)
                os.close(reader)

    def test_full_compile_preflight(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        for modern in (False, True):
            for code in (0, 134, 124, 99):
                with self.subTest(modern=modern, code=code), tempfile.TemporaryDirectory() as directory:
                    root = Path(directory)
                    fake = root / "bpftrace"
                    fake.write_text(PYTHON_SHEBANG + "import sys,os\n"
                        + HEX_PROBE
                        + "if '--help' in sys.argv: print(" + repr('--emit-elf FILE -d STAGE' if modern else '--emit-elf FILE -d debug') + ");sys.exit(0)\n"
                        + "expected='--emit-elf'\n"
                        + "assert sys.argv[1]==expected and len(sys.argv)==4,sys.argv\n"
                        + "assert os.path.isfile(sys.argv[-1])\n"
                        + ("open(sys.argv[2],'wb').write(bytes.fromhex('7f454c460001'))\n" if code==0 else "")
                        + "sys.exit(" + str(0 if code==99 else code) + ")\n")
                    fake.chmod(0o755)
                    program = root / "probe.bt"
                    program.write_text("BEGIN { exit(); }")
                    env = dict(os.environ, PATH=str(root)+":"+os.environ['PATH'], EDR_EBPF_PROGRAM=str(program))
                    result = subprocess.run(['bash', str(launcher), '--check'], env=env, capture_output=True, timeout=10)
                    self.assertEqual(result.returncode, 0 if code==0 else 1, result.stderr)
                    if code: self.assertIn(b'full Linux probe compile preflight', result.stderr)

    def test_truncated_hex_probe_rejected(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            fake = root / "bpftrace"
            fake.write_text(PYTHON_SHEBANG + "print((b'AZ' * 30).hex(' '), end='')\n")
            fake.chmod(0o755)
            env = dict(os.environ, PATH=str(root) + ":" + os.environ['PATH'], EDR_EBPF_PROGRAM=str(fake))
            result = subprocess.run(['bash', str(launcher), '--check'], env=env, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b'64 bytes', result.stderr)

    def test_native_install_rejects_before_overwrite_and_skips_probe_for_audit(self):
        source = Path(__file__).resolve().parents[1] / "install/linux/install.sh"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            etc = root / 'etc'
            etc.mkdir()
            config = etc / 'agent.toml'
            config.write_text('preserved enrollment')
            installed = root / 'installed-agent'
            installed.write_text('old executable')
            candidate = root / 'edr_agent'
            candidate.write_text('#!/bin/sh\nprintf "%s\\n" "$TEST_COLLECTION_REPORT"\n')
            candidate.chmod(0o755)
            (root/'edr-linux.bt').write_text('candidate probe')
            marker = root / 'probe-called'
            (root/'edr-ebpf-trace.sh').write_text('#!/bin/sh\ntouch "'+str(marker)+'"\nexit 23\n')
            script = source.read_text().replace('ETC_DIR="/etc/edr-agent"', 'ETC_DIR="'+str(etc)+'"').replace('INSTALL_BIN="/usr/local/bin/edr_agent"', 'INSTALL_BIN="'+str(installed)+'"')
            (root/'install.sh').write_text(script)
            env = dict(os.environ, EDR_ENABLE_STRONG_LINUX='1', TEST_COLLECTION_REPORT='linux_collection inotify=1 auditd=1 ebpf=1')
            result = subprocess.run(['bash', str(root/'install.sh')], env=env, capture_output=True, timeout=10)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue(marker.exists())
            self.assertEqual(installed.read_text(), 'old executable')
            self.assertEqual(config.read_text(), 'preserved enrollment')
            marker.unlink()
            env['TEST_COLLECTION_REPORT']='linux_collection inotify=1 auditd=1 ebpf=0'
            result = subprocess.run(['bash', str(root/'install.sh'), '--collector-preflight', str(candidate), str(config)], env=env, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(marker.exists())

    def test_unvalidated_repair_preserves_managed_source_assets(self):
        source = Path(__file__).resolve().parents[1] / "install/linux/install.sh"
        for state, audit_only in (('active',False),('enabled',False),('none',False),('active',True),('enabled',True)):
            with self.subTest(state=state,audit_only=audit_only), tempfile.TemporaryDirectory() as directory:
                root=Path(directory); etc=root/'etc'; etc.mkdir(); lib=root/'lib'; lib.mkdir(); tools=root/'tools';tools.mkdir()
                (etc/'agent.toml').write_text('existing enrollment')
                (root/'edr_agent').write_text('#!/bin/sh\necho linux_collection inotify=1 auditd=1 ebpf=0\n')
                (root/'edr_agent').chmod(0o755)
                (root/'edr-agent.rules').write_text('# isolated audit fixture\n')
                (tools/'augenrules').write_text('#!/bin/sh\nexit 0\n')
                (tools/'augenrules').chmod(0o755)
                assets=('edr-linux.bt','edr-ebpf-trace.sh','edr_linux_file_write','edr-linux-file-write.bpf.o')
                for asset in assets:
                    (root/asset).write_text('candidate '+asset)
                    (lib/asset).write_text('old '+asset)
                (tools/'systemctl').write_text('#!/bin/sh\n[ "$1" = "is-'+state+'" ]\n')
                (tools/'systemctl').chmod(0o755)
                script=source.read_text().replace('ETC_DIR="/etc/edr-agent"','ETC_DIR="'+str(etc)+'"').replace('LIB_DIR="/usr/local/lib/edr-agent"','LIB_DIR="'+str(lib)+'"').replace('INSTALL_BIN="/usr/local/bin/edr_agent"','INSTALL_BIN="'+str(root/'installed')+'"')
                script=script.replace('/etc/audit/rules.d',str(root/'audit-rules'))
                (root/'install.sh').write_text(script)
                env=dict(os.environ, PATH=str(tools)+':'+os.environ['PATH'], EDR_ENABLE_STRONG_LINUX='1' if audit_only else '0')
                result=subprocess.run(['bash',str(root/'install.sh')],env=env,capture_output=True,timeout=10)
                self.assertEqual(result.returncode,0,result.stderr)
                for asset in assets:
                    self.assertEqual((lib/asset).read_text(),('candidate ' if state=='none' else 'old ')+asset)
                self.assertEqual((etc/'agent.toml').read_text(),'existing enrollment')

    def test_missing_helper_keeps_core(self):
        rows = self.run_case(None)
        self.assertTrue(any(row.get("cause") == "helper_missing" for row in rows))

    def test_failed_helper_keeps_core_and_separate_output_description(self):
        rows = self.run_case(PYTHON_SHEBANG + """import fcntl,os,json
fcntl.fcntl(1,fcntl.F_SETFL,fcntl.fcntl(1,fcntl.F_GETFL)|os.O_NONBLOCK)
print(json.dumps({'writer_nonblocking':True}),flush=True)
raise SystemExit(77)
""")
        self.assertIn({"writer_nonblocking": True}, rows)

    def test_native_core_probe_preferred_without_bpftrace(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory(prefix="edr-native-core-") as directory:
            root = Path(directory)
            core = root / "edr_linux_ebpf_probe"
            obj = root / "edr-linux-ebpf-probe.bpf.o"
            core.write_text(PYTHON_SHEBANG + "import sys\n"
                "if '--check' in sys.argv: raise SystemExit(0)\n"
                "print('edr syscall=module_load pid=1 comm_hex=\"696e\"', flush=True)\n")
            core.chmod(0o755)
            obj.write_bytes(b"\x7fELF")
            obj.chmod(0o644)
            # No bpftrace on PATH at all for --check.
            empty_bin = root / "empty"
            empty_bin.mkdir()
            env = dict(os.environ, PATH=str(empty_bin) + ":/usr/bin:/bin",
                       EDR_EBPF_CORE_BIN=str(core),
                       EDR_EBPF_CORE_OBJECT=str(obj),
                       EDR_EBPF_PROGRAM=str(root / "missing.bt"))
            res = subprocess.run(["bash", str(launcher), "--check"], env=env, capture_output=True, timeout=10)
            self.assertEqual(res.returncode, 0, res.stderr)
            # Runtime emits from native core without bpftrace.
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            env["EDR_LINUX_EBPF_TRACE_PIPE_PATH"] = str(fifo)
            script = launcher.read_text().replace(
                "WRITER=/usr/local/lib/edr-agent/edr_linux_file_write",
                "WRITER=" + str(root / "missing-writer"),
            )
            (root / "launch").write_text(script)
            proc = subprocess.Popen(["bash", str(root / "launch")], env=env, start_new_session=True)
            try:
                buf, deadline = b"", time.monotonic() + 5
                while time.monotonic() < deadline and b"syscall=module_load" not in buf:
                    try:
                        buf += os.read(reader, 4096)
                    except BlockingIOError:
                        time.sleep(0.05)
                self.assertIn(b"syscall=module_load", buf)
            finally:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
                os.close(reader)

    def test_native_core_check_failure_without_bpftrace_fails_closed(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory(prefix="edr-native-core-fail-") as directory:
            root = Path(directory)
            core = root / "edr_linux_ebpf_probe"
            obj = root / "edr-linux-ebpf-probe.bpf.o"
            core.write_text(PYTHON_SHEBANG + "raise SystemExit(77)\n")
            core.chmod(0o755)
            obj.write_bytes(b"\x7fELF")
            obj.chmod(0o644)
            env = dict(os.environ, PATH="/usr/bin:/bin",
                       EDR_EBPF_CORE_BIN=str(core),
                       EDR_EBPF_CORE_OBJECT=str(obj),
                       EDR_EBPF_PROGRAM=str(root / "missing.bt"))
            res = subprocess.run(["bash", str(launcher), "--check"], env=env, capture_output=True, timeout=10)
            self.assertNotEqual(res.returncode, 0)
            self.assertIn(b"native CO-RE core probe preflight failed", res.stderr)

    def test_fanotify_writer_fallback_when_ebpf_writer_unsupported(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory(prefix="edr-fanotify-fb-") as directory:
            root = Path(directory)
            core = root / "edr_linux_ebpf_probe"
            obj = root / "edr-linux-ebpf-probe.bpf.o"
            writer = root / "edr_linux_file_write"
            fan = root / "edr_linux_fanotify_writer"
            core.write_text(PYTHON_SHEBANG + "import time; time.sleep(20)\n")
            core.chmod(0o755)
            obj.write_bytes(b"\x7fELF")
            obj.chmod(0o644)
            writer.write_text(PYTHON_SHEBANG + "raise SystemExit(77)\n")
            writer.chmod(0o755)
            fan.write_text(PYTHON_SHEBANG + 'print(\'{"schema":"edr.linux.file_write.status.v1","state":"ready","cause":"ok","events":0,"dropped":0,"scope_count":1}\', flush=True)\n')
            fan.chmod(0o755)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            script = launcher.read_text().replace(
                "WRITER=/usr/local/lib/edr-agent/edr_linux_file_write",
                "WRITER=" + str(writer),
            )
            (root / "launch").write_text(script)
            env = dict(os.environ,
                       EDR_EBPF_CORE_BIN=str(core),
                       EDR_EBPF_CORE_OBJECT=str(obj),
                       EDR_EBPF_FANOTIFY_WRITER=str(fan),
                       EDR_LINUX_EBPF_TRACE_PIPE_PATH=str(fifo))
            proc = subprocess.Popen(["bash", str(root / "launch")], env=env, start_new_session=True)
            try:
                buf, deadline = b"", time.monotonic() + 5
                while time.monotonic() < deadline and b'"state":"ready"' not in buf:
                    try:
                        buf += os.read(reader, 4096)
                    except BlockingIOError:
                        time.sleep(0.05)
                self.assertIn(b'"state":"ready"', buf)
            finally:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
                os.close(reader)

    def test_fanotify_only_when_native_core_exits_unsupported(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory(prefix="edr-fanotify-core77-") as directory:
            root = Path(directory)
            core = root / "edr_linux_ebpf_probe"
            obj = root / "edr-linux-ebpf-probe.bpf.o"
            writer = root / "edr_linux_file_write"
            fan = root / "edr_linux_fanotify_writer"
            scopes = root / "file-write.scopes"
            core.write_text(PYTHON_SHEBANG + "raise SystemExit(77)\n")
            core.chmod(0o755)
            obj.write_bytes(b"\x7fELF")
            obj.chmod(0o644)
            writer.write_text(PYTHON_SHEBANG + "raise SystemExit(77)\n")
            writer.chmod(0o755)
            fan.write_text(
                PYTHON_SHEBANG
                + "import time\n"
                + 'print(\'{"schema":"edr.linux.file_write.status.v1","state":"ready","cause":"ok","events":0,"dropped":0,"scope_count":1}\', flush=True)\n'
                + "time.sleep(20)\n"
            )
            fan.chmod(0o755)
            scopes.write_text("/data1\n")
            scopes.chmod(0o600)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            script = launcher.read_text().replace(
                "WRITER=/usr/local/lib/edr-agent/edr_linux_file_write",
                "WRITER=" + str(writer),
            )
            (root / "launch").write_text(script)
            env = dict(os.environ,
                       EDR_EBPF_CORE_BIN=str(core),
                       EDR_EBPF_CORE_OBJECT=str(obj),
                       EDR_EBPF_FANOTIFY_WRITER=str(fan),
                       EDR_EBPF_WRITER_SCOPES=str(scopes),
                       EDR_LINUX_EBPF_TRACE_PIPE_PATH=str(fifo))
            proc = subprocess.Popen(["bash", str(root / "launch")], env=env, start_new_session=True)
            try:
                buf, deadline = b"", time.monotonic() + 5
                while time.monotonic() < deadline and b'"state":"ready"' not in buf:
                    try:
                        buf += os.read(reader, 4096)
                    except BlockingIOError:
                        time.sleep(0.05)
                self.assertIn(b'"state":"ready"', buf)
                time.sleep(0.5)
                self.assertIsNone(proc.poll(), "launcher exited instead of keeping fanotify writer alive")
            finally:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
                os.close(reader)

    def test_fanotify_only_without_core_or_bpftrace(self):
        launcher = Path(__file__).resolve().parents[1] / "install/linux/edr-ebpf-trace.sh"
        with tempfile.TemporaryDirectory(prefix="edr-fanotify-only-") as directory:
            root = Path(directory)
            empty_bin = root / "empty"
            empty_bin.mkdir()
            fan = root / "edr_linux_fanotify_writer"
            scopes = root / "file-write.scopes"
            fan.write_text(
                PYTHON_SHEBANG
                + "import time\n"
                + 'print(\'{"schema":"edr.linux.file_write.status.v1","state":"ready","cause":"ok","events":0,"dropped":0,"scope_count":1}\', flush=True)\n'
                + "time.sleep(20)\n"
            )
            fan.chmod(0o755)
            scopes.write_text("/data1\n")
            scopes.chmod(0o600)
            fifo = root / "fifo"
            os.mkfifo(fifo, 0o600)
            reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
            script = launcher.read_text().replace(
                "WRITER=/usr/local/lib/edr-agent/edr_linux_file_write",
                "WRITER=" + str(root / "missing-writer"),
            )
            (root / "launch").write_text(script)
            env = dict(os.environ,
                       PATH=str(empty_bin) + ":/usr/bin:/bin",
                       EDR_EBPF_CORE_BIN=str(root / "missing-core"),
                       EDR_EBPF_CORE_OBJECT=str(root / "missing.bpf.o"),
                       EDR_EBPF_PROGRAM=str(root / "missing.bt"),
                       EDR_EBPF_FANOTIFY_WRITER=str(fan),
                       EDR_EBPF_WRITER_SCOPES=str(scopes),
                       EDR_LINUX_EBPF_TRACE_PIPE_PATH=str(fifo))
            proc = subprocess.Popen(["bash", str(root / "launch")], env=env, start_new_session=True)
            try:
                buf, deadline = b"", time.monotonic() + 5
                while time.monotonic() < deadline and b'"state":"ready"' not in buf:
                    try:
                        buf += os.read(reader, 4096)
                    except BlockingIOError:
                        time.sleep(0.05)
                self.assertIn(b'"state":"ready"', buf)
                time.sleep(0.5)
                self.assertIsNone(proc.poll(), "launcher exited instead of keeping fanotify writer alive")
            finally:
                os.killpg(proc.pid, signal.SIGTERM)
                proc.wait(timeout=5)
                os.close(reader)


if __name__ == "__main__":
    unittest.main()
