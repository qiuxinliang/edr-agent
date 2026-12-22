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

        def check(expected, path=base, flag="--history-rollback-preflight", extra_offline="", **overrides):
            nonlocal probes
            config.write_text("[offline]\nevidence_cache_path=" + json.dumps(str(path)) + "\n" + extra_offline)
            before = snapshot()
            result = subprocess.run([agent, flag, "--config", config,
                                     "--output", out], cwd=root, capture_output=True,
                                    env=dict(env, **overrides), timeout=20)
            if result.returncode != expected:
                raise AssertionError((probes, flag, result.returncode, expected))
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
        check(17, EDR_EVIDENCE_OWNER_RANGES="1")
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

        # Uncheckpointed format-3 upgrade: main file header has user_version=0 on disk,
        # while a committed WAL frame holds pgno=1 user_version=6 without any EDR_* env vars.
        import struct
        main3 = root / "main-format3.db"
        wal3 = Path(str(main3) + "-wal")
        with closing(sqlite3.connect(main3)) as db:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA wal_autocheckpoint=0")
            db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            db.execute("PRAGMA user_version=0")
            db.commit()
            db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        with closing(sqlite3.connect(main3)) as rconn:
            rconn.execute("BEGIN")
            rconn.execute("SELECT id FROM t").fetchall()
            with closing(sqlite3.connect(main3)) as wconn:
                wconn.execute("PRAGMA wal_autocheckpoint=0")
                wconn.execute("BEGIN IMMEDIATE")
                wconn.execute("INSERT INTO t VALUES (1)")
                wconn.execute("PRAGMA user_version=6")
                wconn.commit()
            assert struct.unpack(">I", main3.read_bytes()[60:64])[0] == 0
            assert wal3.exists() and wal3.stat().st_size > 32
            check(17, main3)
            rconn.rollback()
        wal3.write_bytes(b"bad")
        check(18, main3)
        wal3.write_bytes(b"\x37\x7f\x06\x82" + b"\x00" * 28)
        check(18, main3)

        # Zero-byte main DB with leftover -wal/-journal must fail closed (exit 18).
        main_empty = root / "empty-main.db"
        main_empty.write_bytes(b"")
        wal_empty = Path(str(main_empty) + "-wal")
        wal_empty.write_bytes(b"uncheckpointed")
        check(18, main_empty)
        wal_empty.unlink()

        # Valid main DB (uv=0) with active rollback -journal must fail closed (exit 18).
        main_jrn = root / "journal-main.db"
        with closing(sqlite3.connect(main_jrn)) as db:
            db.execute("CREATE TABLE t(id INTEGER PRIMARY KEY)")
            db.execute("PRAGMA user_version=0")
            db.commit()
        jrn = Path(str(main_jrn) + "-journal")
        jrn.write_bytes(b"rollback-journal")
        check(18, main_jrn)
        jrn.unlink()

        # Zero-env [offline] TOML options must enforce rollback gates across all preflights.
        toml_clean = root / "toml-clean.db"
        check(0, toml_clean)
        check(17, toml_clean, extra_offline="evidence_owner_ranges = true\n")
        check(17, toml_clean, extra_offline='ordinary_history = true\nordinary_history_engine = "dual"\n')
        check(0, toml_clean, flag="--p0-post-rollback-preflight")
        check(15, toml_clean, flag="--p0-post-rollback-preflight", extra_offline="p0_post_script_cas = true\n")
        check(0, toml_clean, flag="--baseline-rollback-preflight")
        check(13, toml_clean, flag="--baseline-rollback-preflight", extra_offline="baseline_sidecar_encrypt = true\n")
        check(14, "relative.db", flag="--baseline-rollback-preflight")
        check(19, toml_clean, flag="--owner-manifest-rollback-preflight")
        check(0, toml_clean, flag="--owner-manifest-rollback-preflight",
              extra_offline="evidence_cache_compress_owner_manifests = false\n")
        check(0, toml_clean, flag="--owner-manifest-rollback-preflight",
              EDR_EVIDENCE_COMPRESS_OWNER_MANIFESTS="0")

        # Baseline preflight adversarial cases: alert-only EDRBENC1, .key.dpapi, orphan -wal.
        bl_db = root / "local_baseline.db"
        with closing(sqlite3.connect(bl_db)) as db:
            db.execute("CREATE TABLE baseline_checkpoint(id INTEGER PRIMARY KEY, engine_blob BLOB, anchor_hash TEXT)")
            db.execute("CREATE TABLE baseline_alert_v1(id INTEGER PRIMARY KEY, evaluation BLOB)")
            db.execute("INSERT INTO baseline_alert_v1 VALUES (1, ?)", (b"EDRBENC1" + b"\x00" * 16,))
            db.commit()
        check(13, toml_clean, flag="--baseline-rollback-preflight")
        bl_db.unlink()
        dpapi_key = root / "local_baseline.db.key.dpapi"
        dpapi_key.write_bytes(b"dpapi")
        check(13, toml_clean, flag="--baseline-rollback-preflight")
        dpapi_key.unlink()
        bl_wal = root / "local_baseline.db-wal"
        bl_wal.write_bytes(b"orphan")
        check(14, toml_clean, flag="--baseline-rollback-preflight")
        bl_wal.unlink()
        print(f"ordinary history: {probes} checks, original inputs unchanged", flush=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
