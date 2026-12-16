"""Native opt-in history switch, in fresh private directories with synthetic input only."""

from hashlib import sha256
import os
from pathlib import Path
import shutil
import sqlite3
from contextlib import closing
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


def page_size(work):
    with closing(sqlite3.connect((work / MAIN).as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("PRAGMA page_size").fetchone()[0]


def test_main_pages(exe, root):
    def start(work, mode, **values):
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        env.update(EDR_ORDINARY_HISTORY="1", EDR_ORDINARY_HISTORY_ENGINE="dual",
                   EDR_EVIDENCE_FIELD_ENCRYPT="1")
        env.update(values)
        return subprocess.run([exe, "--history-dual", mode, "0"], cwd=work, env=env, check=True,
                              timeout=20, text=True, stdout=subprocess.PIPE).stdout

    for name, options in (("small", {}), ("plain", {"EDR_ORDINARY_HISTORY_ENGINE": "sqlite"}),
                          ("off", {"EDR_ORDINARY_HISTORY": "0"}),
                          ("no-crypto", {"EDR_EVIDENCE_FIELD_ENCRYPT": "0"})):
        work = root / ("pages-" + name)
        work.mkdir()
        start(work, "idle", **options)
        expected = 2048 if name == "small" else 4096
        check(page_size(work) == expected, "wrong page size for " + name)
        # Reversing the runtime profile must not rearrange an installed file.
        start(work, "idle", EDR_ORDINARY_HISTORY_ENGINE="sqlite" if name == "small" else "dual")
        check(page_size(work) == expected, "existing page size changed")
        check(not (work / INDEX).exists() and not (work / SEGMENTS).exists() and
              not (work / KEY).exists(), "idle selection created history or keys")

    # Existing sidecars or unverified files never authorize fresh geometry.
    for name in (INDEX, SEGMENTS, KEY):
        work = root / ("old-" + name)
        work.mkdir()
        marker = work / name
        marker.write_bytes(b"unverified")
        start(work, "idle")
        check(page_size(work) == 4096 and marker.read_bytes() == b"unverified",
              "existing state was changed")

    for name, pg in (("small", 2048), ("plain", 4096)):
        work = root / ("pages-" + name)
        with closing(sqlite3.connect(work / MAIN)) as db:
            db.executescript("CREATE TABLE fill(b BLOB); INSERT INTO fill VALUES(zeroblob(33554432));"
                             "DROP TABLE fill; PRAGMA wal_checkpoint(TRUNCATE);")
        for _ in range(2):
            result = start(work, "shrink", EDR_ORDINARY_HISTORY_ENGINE="dual" if pg == 2048 else "sqlite")
            [count] = [int(line.split("=")[1]) for line in result.splitlines() if line.startswith("reclaim-pages=")]
            check(count * pg <= 16 << 20, "cycle exceeded 16 MiB")
        main, wal = work / MAIN, work / (MAIN + "-wal")
        check(main.stat().st_size + (wal.stat().st_size if wal.exists() else 0) <= 1 << 20,
              "idle recovery missed the original 1 MiB target")
        with closing(sqlite3.connect(main.as_uri() + "?mode=ro", uri=True)) as db:
            check(db.execute("SELECT command_id,detail FROM command_results").fetchall() == [("keep", "retained")],
                  "reclaim lost evidence or admitted an over-budget write")
        check(page_size(work) == pg and not (work / INDEX).exists(), "pressure activated ordinary storage")


def main(exe):
    stamp = time.time_ns() - 3_000_000_000
    with TemporaryDirectory() as tmp:
        root = Path(tmp)
        test_main_pages(exe, root)
        for name in ("sqlite", "dual"):
            d = root / name
            d.mkdir()
            exercise(exe, d, stamp, "write", name)
            check(page_size(d) == (2048 if name == "dual" else 4096), "active main geometry")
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
