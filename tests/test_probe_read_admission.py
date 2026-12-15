from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from probe_read_admission import Observation, dispatch, replay, select_requests


class ReadAdmissionTests(unittest.TestCase):
    def hit(self, n, ms, **changes):
        item = Observation(1, (ms + 1) * 1_000_000, 6, n, n, 1, n, 7, 10, 3, 8,
                           3600 + n, 'runtime_config')._replace(**changes)
        return [item._replace(object_key=None), item._replace(candidate=None, owner=None)]

    def test_anchor_limits_and_independent_expirations(self):
        stream = self.hit(1, 0) + self.hit(2, 249) + self.hit(3, 250) + self.hit(4, 251)
        parents, counts = select_requests(stream, 250_000_000)
        self.assertEqual(parents, {2: 1, 3: 2})
        self.assertEqual((counts['shared_requests'], counts['standalone_requests']), (2, 2))
        self.assertEqual(counts['different_deadlines'], 2)

    def test_missing_ambiguous_and_changed_evidence(self):
        a = self.hit(1, 0)
        b = self.hit(2, 10)
        for change in (dict(object_key=None), dict(object_key=8), dict(path_token=11),
                       dict(provenance=4), dict(generation=2), dict(eligible=0),
                       dict(window_state=9), dict(source=1), dict(purpose='other')):
            with self.subTest(change=change):
                self.assertFalse(select_requests(a + self.hit(2, 10, **change), 250_000_000)[0])
        for segment in (b[:1], b + [b[1]], [b[0], b[1]._replace(source=3)],
                        self.hit(3, 5, kind=11) + b, self.hit(3, 5, kind=1) + b):
            self.assertFalse(select_requests(a + segment, 250_000_000)[0])

    def test_missing_owner_breaks_a_group_even_if_the_event_has_a_key(self):
        for missing in (1, 2, 3):
            with self.subTest(missing=missing):
                events = [r for i in (1, 2, 3)
                          for r in self.hit(i, i, owner=None if i == missing else i)]
                parents, requests = select_requests(events, 250_000_000)
                self.assertEqual(requests['shared_requests'], len(parents))
                self.assertEqual(requests['standalone_requests'], 3 - len(parents))
                self.assertEqual(len(parents), 0 if missing == 2 else 1)

    def test_write_filter_cannot_invent_an_owner_or_hide_upload_obligations(self):
        def edge(i, owner, status='local_manifest', fact=9, stamp=3):
            return (i, owner, fact, b'x' * 32, None, None, stamp, status, '')

        links = {i: i - 1 for i in range(2, 270)}
        values = [edge(1, 1), edge(2, 2), edge(4, 4), edge(5, 5, 'queued'),
                  edge(6, 6), edge(7, 7, fact=10), edge(8, 8, stamp=4), edge(9, 10)]
        self.assertEqual([n for _, n in dispatch(links, values)], [2, 1, 1, 1, 1, 1, 1])
        # An independent last fact must survive even when the previous block is full.
        for rows in (values, [edge(i, i) for i in range(1, 260)] + [edge(260, 259, fact=12)]):
            expanded = [(row[0] + j, row[1] + j, *row[2:])
                        for row, count in dispatch(links, rows) for j in range(count)]
            self.assertEqual(rows, expanded)

    def test_closed_snapshot_replay_and_wal_refusal(self):
        with tempfile.TemporaryDirectory() as td:
            db = Path(td) / "sample.sqlite"
            with closing(sqlite3.connect(db)) as c, c:
                c.executescript("""
                    CREATE TABLE p0_candidates(tenant_id, endpoint_id, pid, process_start_key,
                        process_creation_filetime_100ns, event_time_ns, type, process_generation_source,
                        source_completeness, source_truncated_fields, file_path, id, candidate_id,
                        context_window_state, context_window_gap_reason, ppid, context_post_until_ns,
                        context_window_protect_until_active_ms, alert_context_protect_until_active_ms,
                        local_retention_state, detection_context);
                    CREATE TABLE context_candidates(candidate_id,id);
                    CREATE TABLE artifacts(candidate_id,tenant_id,endpoint_id,artifact_type,
                        manifest_json,upload_status,minio_key);
                    CREATE TABLE context_facts(tenant_id,endpoint_id,manifest_template_json,fact_id);
                    CREATE TABLE context_fact_keys(id,fact_id);
                    INSERT INTO context_fact_keys VALUES(8,'sample-fact-3');
                    CREATE TABLE candidate_context_refs(id);
                    CREATE TABLE compact_context_refs(id INTEGER PRIMARY KEY,candidate_key,fact_key,
                        source_identity,artifact_override,candidate_json_override,created_ns,
                        upload_status,minio_key);
                """)
                name = r"C:\Windows\System32\WindowsPowerShell\v1.0\Modules\Demo\module.psd1"
                for i in range(1, 4):
                    t = i * 10000000
                    src = 'synthetic-' + str(i)
                    gen = 'file_read_process_tree_cache_generation'
                    c.execute("""INSERT INTO p0_candidates VALUES
                              ('t','e',4,'88','101',?,6,?,'','',?, ?,?,'active','',2,?,?,?,'retained','')""",
                              (t, gen, name, i, i, t + 60000000000, 50 + i, int(i == 3)))
                    c.execute("INSERT INTO context_candidates VALUES(?,?)", (i, i))
                    c.execute("""INSERT INTO artifacts VALUES(?,'t','e','p0_context_bundle',?,
                              'local_manifest','')""", (i, json.dumps({'source_event_id': src})))
                    body = dict(schema='p0_post_context_event.v1', type=6, pid=4, process_start_key='88',
                                process_creation_filetime_100ns='101', event_time_ns=t, path=name,
                                process_generation_source=gen, source_event_id=src,
                                source_completeness='', source_truncated_fields='',
                                file_identity_quality='session_key_only', file_key='100')
                    c.execute("INSERT INTO context_facts VALUES('t','e',?,?)",
                              (json.dumps(body), 'sample-fact-' + str(i)))
                    c.execute("""INSERT INTO compact_context_refs VALUES(?,?,8,?,NULL,NULL,4,
                              'local_manifest','')""", (i, i, b's' * 32))
            before = db.read_bytes()
            res = replay(db)
            self.assertEqual(res['requests']['module_metadata'], 1)
            self.assertEqual(res['dispatch']['independent_full_writes'], 2)
            self.assertEqual(res['discarded_actions'], 0)
            self.assertNotIn('synthetic-', json.dumps(res))
            self.assertNotIn('module.psd1', json.dumps(res))
            self.assertEqual(db.read_bytes(), before)
            self.assertEqual(list(db.parent.iterdir()), [db])
            with closing(sqlite3.connect(db)) as c, c:
                c.execute("UPDATE context_facts SET tenant_id='other' WHERE fact_id='sample-fact-3'")
            with self.assertRaisesRegex(ValueError, 'ownership'):
                replay(db)
            Path(str(db) + '-wal').write_bytes(b'not a closed backup')
            with self.assertRaisesRegex(ValueError, 'WAL'):
                replay(db)


if __name__ == '__main__':
    unittest.main()
