#!/usr/bin/env python3
"""Manual root test in a disposable VM, with an already built helper/object.

EDR_WRITER_TEST_ISOLATED_VM=1 python3 tests/test_linux_file_write_kernel.py \
    --helper /path/edr_linux_file_write --object /path/edr-linux-file-write.bpf.o \
    --fixture /path/linux_file_write_kernel_fixture --output /tmp/writer-result
Compile the fixture with cc tests/linux_file_write_kernel_fixture.c -o fixture.
No host/production execution: this intentionally mounts over test-only files.
The helper/object integrity checks remain enabled. No package/download needed.
"""
import argparse
import json
import os
from pathlib import Path
import shutil
import signal
import subprocess
import tempfile
import threading
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("helper", "object", "fixture", "output"):
        parser.add_argument("--" + name, required=True)
    args = parser.parse_args()
    if os.geteuid() != 0 or os.environ.get("EDR_WRITER_TEST_ISOLATED_VM") != "1":
        parser.error("requires root in an explicitly acknowledged disposable VM")
    output = Path(args.output)
    output.mkdir(parents=True, exist_ok=False)
    root = Path(tempfile.mkdtemp(prefix="edr-writer-test-", dir="/var/www"))
    private = Path(tempfile.mkdtemp(prefix="edr-writer-control-", dir="/run"))
    records, truth = [], []
    ready = threading.Event()
    fifo = private / "events"
    os.mkfifo(fifo, 0o600)
    scope = private / "scopes"
    scope.write_text(str(root) + "\n")
    scope.chmod(0o600)
    # RDWR anchor makes startup bounded, and the reader preserves each raw line.
    anchor = os.open(fifo, os.O_RDWR | os.O_NONBLOCK)
    stop = threading.Event()
    def read_events():
        with fifo.open() as stream, (output / "events.jsonl").open("w") as raw:
            while not stop.is_set():
                line = stream.readline()
                if not line:
                    break
                raw.write(line)
                raw.flush()
                item = json.loads(line)
                records.append(item)
                if item.get("state") == "ready":
                    ready.set()
    reader = threading.Thread(target=read_events, daemon=True)
    reader.start()
    writer = None
    try:
        with fifo.open("w") as destination, (output / "helper.stderr").open("w") as errors:
            writer = subprocess.Popen([args.helper, "--object", args.object, "--scopes", str(scope)],
                                      stdout=destination, stderr=errors)
        if not ready.wait(30):
            raise RuntimeError("helper did not report ready; inspect helper.stderr/events.jsonl")
        cases = [("inherited", "inherited.php", True), ("writev", "vectored.php", True),
                 ("private-write", "private.php", True),
                 ("private-stacked", "private-stacked.php", True),
                 ("private-covered-root", "private-covered-root.php", False),
                 ("private-inherited", "private-inherited.php", False),
                 ("private-user", "private-user.php", False),
                 ("private-pid", "private-pid.php", False),
                 ("host-covered-file", "host-covered.php", False),
                 ("private-covered-file", "private-covered.php", False),
                 ("zero", "zero.php", False), ("failed", "failed.php", False),
                 ("covered-dir", "covered/a.php", False),
                 ("covered-file", "covered.php", False),
                 ("write", "covered/a.php", True), ("write", "covered.php", True)]
        replacement = root / "replacement.php"
        replacement.touch()
        for mode, name, expected in cases:
            path = root / name
            path.parent.mkdir(exist_ok=True)
            path.touch()
            command = [args.fixture, mode, str(path)]
            if mode in ("covered-file", "private-covered-file", "host-covered-file"):
                command.append(str(replacement))
            run = subprocess.run(command, capture_output=True, text=True, timeout=15)
            (output / (mode + "-" + name.replace("/", "_") + ".json")).write_text(
                json.dumps(dict(case=mode, returncode=run.returncode,
                                stdout=run.stdout, stderr=run.stderr), indent=2) + "\n")
            if run.returncode:
                raise RuntimeError("fixture %s failed (%d): %s" %
                                   (mode, run.returncode, run.stderr.strip()))
            item = json.loads(run.stdout)
            item.update(path=str(path), expected=expected)
            truth.append(item)
        time.sleep(2)
        checks = []
        for case in truth:
            found = [e for e in records if e.get("schema") == "edr.linux.file_write.v1"
                     and e.get("pid") == case["pid"]
                     and (not case["expected"] or
                          bytes.fromhex(e["path_hex"]).rstrip(b"\0").decode() == case["path"])]
            good = bool(found) == case["expected"]
            if case["expected"] and found:
                good &= len(found) == 1 and found[0]["bytes"] == case["result"]
                good &= int(found[0]["inode"]) == case["inode"]
                good &= bytes.fromhex(found[0]["exe_name_hex"]).rstrip(b"\0").decode() == Path(args.fixture).name
                if case["case"] == "inherited":
                    good &= case["pid"] != case["parent"]
            checks.append(dict(case=case["case"], path=case["path"], passed=good, observed=len(found)))
        (output / "truth.json").write_text(json.dumps(truth, indent=2) + "\n")
        (output / "report.json").write_text(json.dumps(checks, indent=2) + "\n")
        if not all(c["passed"] for c in checks):
            raise RuntimeError("kernel contract failed; inspect report.json and raw events")
        print(json.dumps(checks))
    finally:
        if writer and writer.poll() is None:
            writer.send_signal(signal.SIGTERM)
            try:
                writer.wait(5)
            except subprocess.TimeoutExpired:
                writer.kill()
                writer.wait()
        stop.set()
        os.close(anchor)
        reader.join(timeout=2)
        shutil.rmtree(private)
        shutil.rmtree(root)


if __name__ == "__main__":
    main()
