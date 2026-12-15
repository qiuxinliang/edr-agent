from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from probe_read_details import CELL, MEMBER, REF, Owner, decode, encode, group, replay


class ReadDetailTests(unittest.TestCase):
    def setUp(self):
        self.first = Owner(1, 7, 100, 6, 2, 1, ((0, b'one'), (2, b'two'), (5, b'one')))
        self.late = Owner(2, 7, 140, 4, 0, 0, ((1, b'one'), (3, b'two!')))
        self.empty = Owner(3, 7, 120, 2, 1, 1, ())

    def test_keep_every_absolute_slot_and_reencode_when_first_expires(self):
        batch = [self.first, self.late, self.empty]
        control, _ = encode(batch, False)
        payload, counts = encode(batch, True)
        self.assertEqual(counts, (3, 2, 6))
        self.assertEqual(len(control) - len(payload), 6)
        restored = decode(payload, 3, 7, True)
        self.assertEqual(restored, batch)
        remaining = [o for o in restored if o.deadline > 100]
        after, counts = encode(remaining, True)
        self.assertEqual(counts, (2, 0, 0))
        self.assertEqual(decode(after, 2, 7, True), [self.late, self.empty])

    def test_group_scope_counts_empty_owners_and_resets_the_dictionary(self):
        other = self.first._replace(key=4, gen=8)
        groups = list(group([self.first, self.empty, self.late, other], 2))
        self.assertEqual(groups, [[self.first, self.empty], [self.late], [other]])
        self.assertEqual(encode(groups[1], True)[1], (2, 0, 0))
        with self.assertRaises(ValueError):
            encode([self.first, other], True)
        with self.assertRaises(ValueError):
            list(group([], 0))

    def test_unknown_ref_and_damaged_positions_do_not_fall_back_to_empty(self):
        good, _ = encode([self.first], True)
        missing = bytearray(good)
        CELL.pack_into(missing, MEMBER.size, 0, REF)
        wrong_slot = bytearray(good)
        CELL.pack_into(wrong_slot, MEMBER.size + CELL.size + 3, 0, 3)
        for bad in (missing, wrong_slot, good[:-1], good + b'!', good[:2]):
            with self.assertRaises(ValueError):
                decode(bytes(bad), 1, 7, True)

    def test_bad_omission_marker_rejected_after_reopen(self):
        raw, _ = encode([self.first._replace(truncated=0)], True)
        with self.assertRaises(ValueError):
            decode(raw, 1, 7, True)

    def fixture(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        path = Path(temp.name) / 'cache.sqlite'
        with closing(sqlite3.connect(path)) as db, db:
            db.executescript("""
                CREATE TABLE p0_candidates(id,candidate_id,tenant_id,endpoint_id,pid,
                    process_start_key,process_creation_filetime_100ns,type,local_retention_state,
                    alert_context_protect_until_active_ms,context_window_protect_until_active_ms,
                    detection_context,event_time_ns,context_post_until_ns,context_pre_count);
                CREATE TABLE artifacts(candidate_id,tenant_id,endpoint_id,artifact_type,
                    manifest_json,upload_status,minio_key);
            """)
            read = dict(type=6, endpoint_id='e', pid=3, process_start_key='8',
                        process_creation_filetime_100ns='7', event_time_ns=11, file_path='sample-name')
            for i in range(1, 5):
                cid = 'case-' + str(i)
                body = dict(schema='p0_context_bundle.v1', type=6, candidate_id=cid,
                            source_event_id=cid, source_event_ids=['earlier', cid],
                            endpoint_id='e', pid=3, process_start_key='8', process_creation_filetime_100ns='7',
                            event_time_ns=15+i, pre_window_s=60, post_window_s=60, post_until_ns=60000000015+i,
                            context=[dict(type=10), read], pre_context_count=3, serialized_context_count=2,
                            omitted_context_count=1, context_truncated=True)
                db.execute("""INSERT INTO p0_candidates VALUES(?,?,'t','e',3,'8','7',6,
                            'retained',?,?,'',?,?,3)""", (i, cid, int(i == 3), 500+i, 15+i, 60000000015+i))
                db.execute("""INSERT INTO artifacts VALUES(?,'t','e','p0_context_bundle',?,?,'')""",
                           (cid, json.dumps(body, separators=(',', ':')), 'queued' if i == 4 else 'local_manifest'))
        return path

    def test_inconsistent_manifest_or_counter_cannot_supply_a_copy(self):
        path = self.fixture()
        with closing(sqlite3.connect(path)) as db:
            original = db.execute("SELECT manifest_json FROM artifacts WHERE candidate_id='case-1'").fetchone()[0]
            for field, value in (('schema', 'other'), ('candidate_id', 'another-case'), ('endpoint_id', 'other'),
                                 ('source_event_id', 'unknown'), ('process_start_key', '9'), ('pre_context_count', 4),
                                 ('event_time_ns', 10), ('omitted_context_count', 0),
                                 ('context_truncated', False), ('context_truncated', 1)):
                with self.subTest(field=field, value=value):
                    body = json.loads(original)
                    body[field] = value
                    with db:
                        db.execute("UPDATE artifacts SET manifest_json=? WHERE candidate_id='case-1'",
                                   (json.dumps(body, separators=(',', ':')),))
                    with self.assertRaises(ValueError):
                        replay(path)

    def test_read_only_replay_excludes_alert_pending_and_non_read_details(self):
        path = self.fixture()
        before = path.read_bytes()
        result = replay(path)
        self.assertEqual((result['read_candidates'], result['included']), (4, 2))
        self.assertEqual((result['positions'], result['copies'], result['reused']), (2, 1, 1))
        self.assertEqual(replay(path, 1)['reused'], 0)
        self.assertNotIn('sample-name', json.dumps(result))
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(list(path.parent.iterdir()), [path])
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("UPDATE p0_candidates SET process_start_key='9' WHERE id=2")
        with self.assertRaisesRegex(ValueError, 'identity'):
            replay(path)
        Path(str(path) + '-wal').write_bytes(b'nonempty')
        with self.assertRaisesRegex(ValueError, 'WAL'):
            replay(path)


if __name__ == '__main__':
    unittest.main()
