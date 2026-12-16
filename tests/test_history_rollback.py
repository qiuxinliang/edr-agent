"""Exercise the installed Agent's read-only ordinary-history downgrade check."""
from contextlib import closing
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory


def run(agent):
    with TemporaryDirectory(prefix="history rollback ") as directory:
        root = Path(directory).resolve()
        base = root / "main.db"
        history = Path(str(base) + ".ordinary-history")
        segment = Path(str(history) + ".segments")
        config, out = root / "agent.toml", root / "result"
        base.write_bytes(b"unrelated primary content")
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("EDR_")}
        probes = 0

        def snapshot():
            return {f.name: (f.stat().st_size, sha256(f.read_bytes()).digest()) for f in root.iterdir()
                    if f.is_file()}

        def check(expected, path=base, **overrides):
            nonlocal probes
            config.write_text("[offline]\nevidence_cache_path=" + json.dumps(str(path)) + "\n")
            before = snapshot()
            result = subprocess.run([agent, "--history-rollback-preflight", "--config", config,
                                     "--output", out], cwd=root, capture_output=True,
                                    env=dict(env, **overrides), timeout=20)
            if result.returncode != expected:
                raise AssertionError((probes, result.returncode, expected))
            if expected == 0:
                if out.read_bytes() != b"0":
                    raise AssertionError("bad compatibility receipt")
                out.unlink()
            if snapshot() != before or out.exists():
                raise AssertionError("changed an input or left a success receipt")
            probes += 1

        check(0)
        check(18, "relative.db")
        check(17, EDR_ORDINARY_HISTORY="1", EDR_ORDINARY_HISTORY_ENGINE="dual")
        for ext in ("-wal", "-journal", "-shm"):
            detached = Path(str(history) + ext)
            detached.write_bytes(b"orphan")
            check(18)
            detached.unlink()
        segment.write_bytes(b"retained")
        check(17)
        segment.unlink()
        history.write_bytes(b"short")
        check(18)
        history.write_bytes(os.urandom(4096))
        check(17)
        check(17, root / "another.db", EDR_EVIDENCE_CACHE_PATH=str(base))
        history.unlink()
        with closing(sqlite3.connect(history)) as db:
            db.execute("CREATE TABLE ordinary_events(id INTEGER PRIMARY KEY)")
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("INSERT INTO ordinary_events VALUES (1)")
            db.commit()
            check(0)
        check(0)
        segment.write_bytes(b"")
        check(17)
        segment.unlink()
        with closing(sqlite3.connect(history)) as db:
            db.execute("PRAGMA application_id=0x45444831")
        check(17)
        print(f"ordinary history: {probes} checks, original inputs unchanged", flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
