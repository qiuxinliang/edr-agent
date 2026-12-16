from contextlib import closing
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from probe_evidence_owner_ranges import (
    _release_read, check_decoded, checked_schema, compare, owner_references, read_snapshot, write_ledger,
)


class ReferenceRangeProbeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.closed = self.root / "closed.sqlite"

    def fixture(self, rows):
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.executescript("""
                CREATE TABLE context_candidates(id INTEGER PRIMARY KEY);
                CREATE TABLE context_facts(fact_id TEXT PRIMARY KEY);
                CREATE TABLE context_fact_keys(id INTEGER PRIMARY KEY,fact_id TEXT);
                CREATE TABLE compact_context_refs (
                    id INTEGER PRIMARY KEY,candidate_key INTEGER,fact_key INTEGER,
                    source_identity BLOB,artifact_override TEXT,
                    candidate_json_override TEXT,created_ns,
                    upload_status TEXT,minio_key TEXT
                );
                CREATE UNIQUE INDEX compact_context_ref_source
                    ON compact_context_refs(candidate_key,source_identity);
            """)
            db.executemany("INSERT INTO context_candidates VALUES (?)",
                           ((key,) for key in {row[1] for row in rows}))
            db.execute("INSERT INTO context_facts VALUES ('test-fact')")
            db.execute("INSERT INTO context_fact_keys VALUES (1,'test-fact')")
            db.executemany("INSERT INTO compact_context_refs VALUES (?,?,?,?,?,?,?,?,?)", rows)

    @staticmethod
    def row(ref, owner, *, stamp=3, status="local_manifest", object_key="",
            source=b"s" * 32, artifact=None, owner_json=None):
        return ref, owner, 1, source, artifact, owner_json, stamp, status, object_key

    def test_gaps_and_exceptions_are_never_inferred(self):
        self.fixture([
            self.row(1, 100), self.row(2, 101),
            self.row(4, 103), self.row(5, 104, stamp=4), self.row(6, 105, stamp=4),
            self.row(7, 106, status="queued", object_key="test-object"),
            self.row(8, 107, object_key=None),
            self.row(9, 108, source=None, artifact="legacy-test", owner_json='""'),
            self.row(10, 109), self.row(11, 111),
        ])
        before = self.closed.read_bytes()
        result = compare(self.closed, self.root / "output")
        self.assertEqual((result["references"], result["ranges"], result["singletons"]),
                         (10, 2, 6))
        self.assertEqual(self.closed.read_bytes(), before)

    def test_range_length_is_bounded(self):
        self.fixture([self.row(i, i) for i in range(1, 259)])
        result = compare(self.closed, self.root / "output")
        self.assertEqual((result["references"], result["ranges"], result["singletons"]),
                         (258, 2, 0))
        with closing(read_snapshot(self.root / "output/ranges.sqlite")) as db:
            for key in [1, 256, 257, 258]:
                self.assertEqual(list(owner_references(db, key)), [self.row(key, key)])
            self.assertEqual(list(owner_references(db, 259)), [])

    def investigation_fixture(self):
        rows = [self.row(i, 99 + i) for i in range(1, 7)]
        # The next two adjacent members belong to different generations.
        rows += [self.row(7, 106, stamp=5), self.row(8, 107, stamp=5),
                 self.row(10, 109, source=None, artifact="custom", owner_json='"custom"'),
                 self.row(11, 110, status="queued", object_key="pending")]
        self.fixture(rows)
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.executescript("""
                ALTER TABLE context_candidates ADD COLUMN candidate_id TEXT;
                ALTER TABLE context_candidates ADD COLUMN candidate_id_json TEXT;
                UPDATE context_candidates SET candidate_id='c'||id, candidate_id_json='"c'||id||'"';
                ALTER TABLE context_facts ADD COLUMN tenant_id TEXT DEFAULT 'tenant';
                ALTER TABLE context_facts ADD COLUMN endpoint_id TEXT DEFAULT 'endpoint';
                CREATE TABLE candidate_context_refs(artifact_id TEXT);
                CREATE TABLE p0_candidates AS
                  SELECT id,candidate_id,'tenant' tenant_id,'endpoint' endpoint_id,
                         CASE WHEN id=109 THEN 1 ELSE 6 END type,
                         CASE WHEN id=109 THEN 800 ELSE 0 END alert_context_protect_until_active_ms,
                         10+id context_window_protect_until_active_ms,11 pid,
                         CASE WHEN id=107 THEN '2' ELSE '1' END process_start_key,
                         '123' process_creation_filetime_100ns, 'COMPLETE' source_completeness,
                         '' source_truncated_fields, 'retained' local_retention_state,'' detection_context
                    FROM context_candidates;
                INSERT INTO p0_candidates SELECT 108,'empty','tenant','endpoint',6,0,500,11,
                    '1','123','COMPLETE','','retained','';
                CREATE VIEW context_reference_projection AS
                  SELECT coalesce(r.artifact_override,c.candidate_id||':post_context:'||lower(hex(r.source_identity))) artifact_id,
                         c.candidate_id,f.fact_id,coalesce(r.candidate_json_override,c.candidate_id_json),
                         r.created_ns,r.upload_status,r.minio_key
                    FROM compact_context_refs r JOIN context_candidates c ON c.id=r.candidate_key
                    JOIN context_fact_keys f ON f.id=r.fact_key;
            """)
        return rows

    def test_direct_owner_projection_including_empty_owners_and_an_independent_expiry(self):
        rows = self.investigation_fixture()
        before = self.closed.read_bytes()
        report = compare(self.closed, self.root / "output", verify_owners=True)["investigation"]
        self.assertEqual(report["all"], dict(candidates=11, with_references=10, references=10))
        self.assertEqual(report["file_read"], dict(candidates=10, with_references=9, references=9))
        self.assertEqual(report["protected"], dict(candidates=1, with_references=1, references=1))
        self.assertEqual(report["lookup"]["queries_per_layout"], 10)
        self.assertEqual(report["expiry_trial"], dict(tested=True, run_members=6, distinct_deadlines=6,
                         left=2, right=3, references_removed=1, references_verified_after_reopen=9))
        self.assertEqual(self.closed.read_bytes(), before)
        with closing(read_snapshot(self.root / "output/ranges.sqlite")) as db:
            for key in range(99, 112):
                self.assertEqual(list(owner_references(db, key)), [r for r in rows if r[1] == key])
        with closing(read_snapshot(self.root / "output/baseline.sqlite")) as old:
            with self.assertRaisesRegex(ValueError, "marker"):
                owner_references(old, 101)

    def test_read_hold_and_pending_upload_block_the_entire_member_until_release(self):
        rows = [self.row(i, i) for i in (1, 2, 3)] + [
            self.row(4, 2, source=b"x" * 32, status="queued", object_key="pending")]
        self.fixture(rows)
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("INSERT INTO context_facts VALUES ('second-fact')")
            db.execute("INSERT INTO context_fact_keys VALUES (2,'second-fact')")
            db.execute("UPDATE compact_context_refs SET fact_key=2 WHERE id=4")
        output = self.root / "output"
        compare(self.closed, output)
        path = output / "ranges.sqlite"
        with closing(sqlite3.connect(path)) as db:
            def members():
                return [list(owner_references(db, key)) for key in (1, 2, 3)]

            before = members()
            self.assertEqual(_release_read(db, 2, 100, 0, 100), 0)
            self.assertEqual(members(), before)
            with db:
                db.execute("UPDATE compact_context_refs SET upload_status='local_manifest',minio_key=''")
            before = members()
            self.assertEqual(_release_read(db, 2, 100, 0, 99), 0)
            self.assertEqual(members(), before)
            self.assertEqual(_release_read(db, 2, 100, 120, 100), 0)
            self.assertEqual(members(), before)
            self.assertEqual(_release_read(db, 2, 100, 0, 100), 2)
        with closing(read_snapshot(path)) as db:
            self.assertEqual(list(owner_references(db, 2)), [])
            for key in (1, 3):
                self.assertEqual(list(owner_references(db, key)), [self.row(key, key)])

    def test_investigation_rejects_wrong_fact_scope_and_mixed_legacy_data(self):
        self.investigation_fixture()
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("UPDATE context_facts SET tenant_id='other'")
        with self.assertRaisesRegex(ValueError, "scope"):
            compare(self.closed, self.root / "scope", verify_owners=True)
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("INSERT INTO candidate_context_refs VALUES ('legacy')")
        with self.assertRaisesRegex(ValueError, "mixed legacy"):
            compare(self.closed, self.root / "legacy", verify_owners=True)

    def test_range_ledger_has_its_own_format_even_when_all_rows_are_literal(self):
        self.fixture([self.row(1, 1)])
        output = self.root / "output"
        compare(self.closed, output)
        for name, expected in (("baseline.sqlite", 0), ("ranges.sqlite", 6)):
            with closing(read_snapshot(output / name)) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (expected,))

    def test_failed_write_rolls_back_layout_marker_and_first_range_together(self):
        self.fixture([self.row(1, 1), self.row(2, 2)])
        output = self.root / "range-failure.sqlite"
        outside = []

        def interrupt_after_first_range(rows):
            first = next(iter(rows))
            yield first, 2
            with closing(sqlite3.connect(output, timeout=0)) as observer:
                outside.append(observer.execute("PRAGMA user_version").fetchone())
                outside.append(observer.execute("SELECT name FROM sqlite_schema").fetchall())
            raise RuntimeError("injected interruption after first range")

        with closing(read_snapshot(self.closed)) as source:
            ddl = checked_schema(source)
            with patch("probe_evidence_owner_ranges.runs", side_effect=interrupt_after_first_range) as packed:
                with self.assertRaisesRegex(RuntimeError, "injected interruption"):
                    write_ledger(source, output, ddl, True)
            # Keep the partly consumed cursor alive and check it before the
            # connection closes. Windows cannot remove its database otherwise.
            cursor, = packed.call_args.args
            with self.assertRaisesRegex(sqlite3.ProgrammingError, "closed cursor"):
                cursor.fetchone()

        self.assertEqual(outside, [(0,), []])
        with closing(read_snapshot(output)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone(), (0,))
            self.assertEqual(db.execute("SELECT name FROM sqlite_schema").fetchall(), [])

    def test_compare_rejects_packaged_or_untagged_range_input(self):
        self.fixture([self.row(1, 1)])
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("PRAGMA user_version=6")
        with self.assertRaisesRegex(ValueError, "unsupported source evidence cache format 6"):
            compare(self.closed, self.root / "versioned")
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("PRAGMA user_version=1")
            db.execute("CREATE TABLE probe_owner_ranges(first_ref_id INTEGER PRIMARY KEY)")
        with self.assertRaisesRegex(ValueError, "source contains an experimental owner-range layout"):
            compare(self.closed, self.root / "untagged")

    def test_unresolved_owner_stops_projection(self):
        self.fixture([self.row(1, 1)])
        with closing(sqlite3.connect(self.closed)) as db, db:
            db.execute("DELETE FROM context_candidates")
        with self.assertRaisesRegex(ValueError, "unresolved compact candidate"):
            compare(self.closed, self.root / "output")
        self.assertFalse((self.root / "output" / "ranges.sqlite").exists())

    def test_nonempty_wal_cannot_be_ignored(self):
        self.fixture([self.row(1, 1)])
        Path(f"{self.closed}-wal").write_bytes(b"test side file")
        with self.assertRaisesRegex(ValueError, "nonempty WAL"):
            compare(self.closed, self.root / "output")
        self.assertFalse((self.root / "output" / "ranges.sqlite").exists())

    def test_storage_class_difference_is_a_mismatch(self):
        self.fixture([self.row(1, 1)])
        output = self.root / "output"
        compare(self.closed, output)
        with closing(sqlite3.connect(output / "ranges.sqlite")) as candidate, closing(
            sqlite3.connect(output / "baseline.sqlite")
        ) as baseline:
            candidate.execute("UPDATE compact_context_refs SET created_ns=cast(3 AS REAL)")
            self.assertEqual(candidate.execute(
                "SELECT typeof(created_ns) FROM compact_context_refs").fetchone(), ("real",))
            with self.assertRaisesRegex(ValueError, "reference mismatch"):
                check_decoded(baseline, baseline, candidate)

    def test_external_wal_commit_is_rejected_even_when_main_file_stays_identical(self):
        self.fixture([self.row(1, 1)])
        with closing(sqlite3.connect(self.closed)) as writer:
            self.assertEqual(writer.execute("PRAGMA journal_mode=wal").fetchone(), ("wal",))
            writer.execute("SELECT count(*) FROM compact_context_refs").fetchone()
            before = self.closed.read_bytes()

            def inject_commit(source, path, ddl, candidate):
                if candidate:
                    writer.execute("UPDATE compact_context_refs SET created_ns=4")
                    writer.commit()
                    self.assertEqual(self.closed.read_bytes(), before)
                write_ledger(source, path, ddl, candidate)

            with patch("probe_evidence_owner_ranges.write_ledger", side_effect=inject_commit):
                with self.assertRaisesRegex(ValueError, "nonempty WAL"):
                    compare(self.closed, self.root / "output")


if __name__ == "__main__":
    unittest.main()
