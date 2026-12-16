"""Native opt-in history switch, in fresh private directories with synthetic input only."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import time


MAIN = "ordinary-dual.db"
INDEX = MAIN + ".ordinary-history"
SEGMENTS = INDEX + ".segments"
KEY = MAIN + (".key.dpapi" if os.name == "nt" else ".key")


def exercise(exe, work, stamp, mode, engine="dual", encrypt=True):
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
    env.update(EDR_ORDINARY_HISTORY="1", EDR_EVIDENCE_FIELD_ENCRYPT=str(int(encrypt)),
               EDR_ORDINARY_HISTORY_ENGINE=engine)
    process = subprocess.run([exe, "--history-dual", mode, str(stamp)], cwd=work, env=env,
                             timeout=16, capture_output=True, text=True, errors="replace")
    expected = "blocked" if mode in ("blocked", "damaged") else engine
    receipt = f"dual-check engine={expected} signed={int(expected != 'blocked')} "
    if process.returncode or process.stdout.count(receipt) != 1:
        errors = [line for line in process.stderr.splitlines()
                  if line.startswith(("Assertion failed", "history status=", "Assertion "))]
        raise ValueError(f"{work.name} {mode} failed ({process.returncode}): " + " ".join(errors))
    print(next(s for s in process.stdout.splitlines() if s.startswith(receipt)))


def check(condition, message):
    if not condition:
        raise ValueError(message)


def preserve(work):
    return {file.name: sha256(file.read_bytes()).digest()
            for file in (work / INDEX, work / SEGMENTS, work / KEY) if file.is_file()}


def main(exe):
    stamp = time.time_ns() - 3_000_000_000
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        for name in ("sqlite", "dual"):
            d = root / name
            d.mkdir()
            exercise(exe, d, stamp, "write", name)
            header = (d / INDEX).read_bytes()[:16]
            check(len(header) == 16 and (header == b"SQLite format 3\0") == (name == "sqlite"), "index format")
            check((d / SEGMENTS).exists() == (name == "dual"), "incorrect segment selection")
            check((d / KEY).is_file(), "missing managed field key")
            exercise(exe, d, stamp, "read", name)
            before = preserve(d)
            exercise(exe, d, stamp, "blocked", "sqlite" if name == "dual" else "dual")
            check(before == preserve(d), "incompatible writer changed the previous store")
        # An older plaintext-only database may never have used a key.
        plain = root / "plaintext"
        plain.mkdir()
        exercise(exe, plain, stamp, "write", "sqlite", encrypt=False)
        check(not (plain / KEY).exists(), "cleartext fixture unexpectedly created a key")
        exercise(exe, plain, stamp, "append", "sqlite")
        check((plain / KEY).is_file(), "failed to provision the first protected field")
        initial = root / "dual"
        body = (initial / SEGMENTS).read_bytes()
        check(len(body) == 131072 and any(body[24:]), "no reserved nonempty segment")
        for field in (b"dual-private-file", b"dual-preview-private", b"dual-reg-private",
                      b"dual-command-private", b"dual-query.example.test"):
            check(field not in body and field not in (initial / INDEX).read_bytes(), "unsealed detail")
        for name in ("missing-key", "wrong-key", "lost-segment", "truncated", "tamper",
                     "no-crypto", "lost-index"):
            work = root / name
            work.mkdir()
            for item in (MAIN, INDEX, SEGMENTS, KEY):
                shutil.copy2(initial / item, work / item)
            # Only the synthetic copy's files are manipulated. One mode per restart.
            if name == "missing-key":
                (work / KEY).unlink()
            elif name == "wrong-key":
                shutil.copy2(root / "sqlite" / KEY, work / KEY)
            elif name == "lost-segment":
                (work / SEGMENTS).unlink()
            elif name == "lost-index":
                (work / INDEX).unlink()
            elif name == "truncated":
                (work / SEGMENTS).write_bytes(body[:107])
            elif name == "tamper":
                write = bytearray(body)
                write[44] ^= 1
                (work / SEGMENTS).write_bytes(write)
            before = preserve(work)
            exercise(exe, work, stamp, "damaged" if name == "tamper" else "blocked", encrypt=name != "no-crypto")
            check(before == preserve(work), "failure path rewrote the affected files")
        # Simulate interruption in the next reservation. A complete earlier
        # frame stays readable. Only the next writer may grow the short tail.
        orphan = root / "orphan-tail"
        orphan.mkdir()
        for item in (MAIN, KEY, INDEX, SEGMENTS):
            shutil.copy2(initial / item, orphan / item)
        with (orphan / SEGMENTS).open("ab") as stream:
            stream.write(bytes(16384))
        before = preserve(orphan)
        exercise(exe, orphan, stamp, "read")
        check(before == preserve(orphan), "cold read modified a partial reservation")
        exercise(exe, orphan, stamp, "append")
        check((orphan / SEGMENTS).stat().st_size == 2 * 131072, "next reservation incomplete")
        exercise(exe, initial, stamp, "append")
    print("dual history: encrypted file records, signed restart and failure controls passed")


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(strict=True))
