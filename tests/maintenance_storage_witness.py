"""Read-only custody of exact sampled rows in a disposable lifecycle installation."""
import argparse
import hashlib
import json
from pathlib import Path
import sqlite3

TABLES = {
    "evidence_cache_path": ("p0_candidates", "1",
        "id, candidate_id, event_time_ns, type, process_start_key, process_creation_filetime_100ns, normalized_command"),
    "queue_db_path": ("event_queue", "status='pending' AND length(payload)<=262144",
        "id, batch_id, hex(payload), created_at, compressed, severity"),
}


def row_hash(row):
    return hashlib.sha256(json.dumps(row, ensure_ascii=True, separators=(",", ":")).encode()).hexdigest()


def one_snapshot(db_path, spec, prior):
    table, predicate, fields = spec
    with sqlite3.connect(db_path.as_uri() + "?mode=ro", uri=True, timeout=5) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("BEGIN")
        columns = list(db.execute(f"SELECT {fields} FROM {table} WHERE {predicate} AND id>? "
                                  "ORDER BY id DESC LIMIT 8", (max((item["max_id"] for item in prior), default=0),)))
        maximum = db.execute(f"SELECT COALESCE(MAX(id),0) FROM {table}").fetchone()[0]
        checked = 0
        for generation in prior:
            for item in generation["rows"]:
                row = db.execute(f"SELECT {fields} FROM {table} WHERE id=?", (item["id"],)).fetchone()
                if row is None or row_hash(row) != item["sha256"]:
                    raise ValueError(f"{table} lost or changed a previously bound row")
                checked += 1
        return dict(max_id=maximum, prior_rows_checked=checked,
                    wal_file_exists=Path(str(db_path)+"-wal").is_file(),
                    rows=[dict(id=row[0], sha256=row_hash(row)) for row in columns])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("install", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--previous", type=Path, action="append", default=[])
    parser.add_argument("--expect-new", action="store_true")
    args = parser.parse_args()
    # Python on this runner is pinned to 3.12 by the workflow.
    import tomllib
    install = args.install.resolve(strict=True)
    config = (install / "agent.toml").read_bytes()
    config_sha = hashlib.sha256(config).hexdigest()
    storage = tomllib.loads(config.decode("utf-8-sig"))["offline"]
    earlier = [json.loads(path.read_text()) for path in args.previous]
    if any(row["config_sha256"] != config_sha for row in earlier):
        raise ValueError("maintenance changed the installed config")
    samples = {}
    for key, spec in TABLES.items():
        source = Path(storage[key]).resolve(strict=True)
        if install not in source.parents:
            raise ValueError("configured database escaped the isolated install directory")
        samples[key] = one_snapshot(source, spec, [row["samples"][key] for row in earlier])
    if args.expect_new and not all(row["rows"] for row in samples.values()):
        raise ValueError("no actual new cache or pending row for the installed generation")
    with args.output.open("x", encoding="utf-8") as file:
        json.dump(dict(config_sha256=config_sha, samples=samples), file, indent=2)
        file.write("\n")


if __name__ == "__main__":
    main()
