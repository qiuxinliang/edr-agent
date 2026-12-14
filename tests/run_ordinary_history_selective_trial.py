#!/usr/bin/env python3
"""D11 synthetic block reader trial on the pinned ordinary history writer."""
import ctypes as c
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys
import tempfile

from run_ordinary_history_codec_trial import (BASE, PROFILES, ROWS, MODES, blocks, build,
    checked, decode, digest, encode, fixture, load_zstd, measure_zstd, runtime_environment)

# Fixed-size time index at EOF. The initial four bytes per frame are already
# charged by the codec trial. A checksum detects accidental damage only.
BATCH = 512
COUNT = ROWS // BATCH
MAX_RAW = 128 * 1024
ENTRY = struct.Struct('<qqI32s')
INDEX_BYTES = 4 + COUNT * ENTRY.size + 32
IDENTITY = ('tenant_id', 'endpoint_id', 'pid', 'process_start_key', 'process_creation_filetime_100ns')


def sha(blob):
    return hashlib.sha256(blob).digest()


def add_index(path, schema, groups):
    first = schema.index(('first_ns', 'INTEGER'))
    last = schema.index(('last_ns', 'INTEGER'))
    index = bytearray(b'IDX1')
    with path.open('r+b') as stream:
        for group in groups:
            length, = struct.unpack('<I', stream.read(4))
            frame = stream.read(length)
            if len(frame) != length:
                raise ValueError('Partial frame during index build')
            index.extend(ENTRY.pack(min(r[first] for r in group), max(r[last] for r in group),
                                    length, sha(frame)))
        if stream.read(1) or len(index) + 32 != INDEX_BYTES:
            raise ValueError('Unexpected frame count')
        stream.write(index + sha(index))


def read_index(stream):
    size = stream.seek(0, 2)
    if size < INDEX_BYTES:
        raise ValueError('short_index')
    stream.seek(-INDEX_BYTES, 2)
    index = stream.read(INDEX_BYTES - 32)
    if index[:4] != b'IDX1':
        raise ValueError('index_marker_missing')
    if sha(index) != stream.read(32):
        raise ValueError('index_checksum_mismatch')
    entries = list(ENTRY.iter_unpack(index[4:]))
    if sum(length + 4 for _, _, length, _ in entries) != size - INDEX_BYTES:
        raise ValueError('length_mismatch')
    return entries


def scan(z, path, schema, start, end, full=False):
    # Never read another frame to reconstruct a selected block. A successful
    # narrow query cannot attest to the integrity of skipped blocks.
    stats = {'blocks': 0, 'bytes_read': INDEX_BYTES, 'bytes_inflated': 0}
    decoded = []
    with path.open('rb') as stream:
        entries = read_index(stream)
        offset = 0
        buf = c.create_string_buffer(MAX_RAW)
        dc = z.ZSTD_createDCtx()
        if not dc:
            raise MemoryError('zstd context')
        try:
            for first, last, length, checksum in entries:
                if full or (first <= end and last >= start):
                    if length > z.ZSTD_compressBound(MAX_RAW):
                        raise ValueError('oversize_frame')
                    stream.seek(offset)
                    if stream.read(4) != struct.pack('<I', length):
                        raise ValueError('invalid_frame_length')
                    frame = stream.read(length)
                    if sha(frame) != checksum:
                        raise ValueError('invalid_frame')
                    n = checked(z, z.ZSTD_decompress_usingDict(
                        dc, buf, MAX_RAW, frame, length, None, 0))
                    rows = decode(schema, buf[:n])
                    if len(rows) != BATCH:
                        raise ValueError('wrong_row_count')
                    decoded.extend(rows)
                    stats['blocks'] += 1
                    stats['bytes_read'] += length + 4
                    stats['bytes_inflated'] += n
                offset += 4 + length
        finally:
            z.ZSTD_freeDCtx(dc)
    return decoded, stats


def probe(database, path, cases):
    z = load_zstd()
    wal = database.with_name(database.name + '-wal')
    if wal.exists() and wal.stat().st_size:
        raise ValueError('Cannot compare a fixture containing a nonempty WAL')
    db = sqlite3.connect(database.resolve().as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        schema = [(name, kind) for _, name, kind, *_ in db.execute('PRAGMA table_info(ordinary_events)')]
        names = [name for name, _ in schema]
        db.text_factory = bytes
        start_col, end_col = names.index('first_ns'), names.index('last_ns')
        columns = [names.index(name) for name in IDENTITY]
        sql = ('SELECT * FROM ordinary_events WHERE ' + ' AND '.join(name + '=?' for name in IDENTITY)
               + ' AND last_ns>=? AND first_ns<=? ORDER BY id')
        report = {}
        for label, (key, start, end, expected_blocks, expected_matches) in cases.items():
            expected = db.execute(sql, [*key, start, end]).fetchall()
            match = [x.encode() if isinstance(x, str) else x for x in key]
            verdict = {}
            for mode in ('indexed', 'full'):
                rows, stats = scan(z, path, schema, start, end, mode == 'full')
                actual = [r for r in rows if r[end_col] >= start and r[start_col] <= end
                          and [r[i] for i in columns] == match]
                if actual != expected or len(actual) != expected_matches:
                    raise ValueError('Unexpected rows for ' + label)
                if stats['blocks'] != (COUNT if mode == 'full' else expected_blocks):
                    raise ValueError('Unexpected scan scope for ' + label)
                verdict[mode] = stats
            report[label] = dict(verdict, rows=len(expected))
        return report
    finally:
        db.close()


def cases_for(schema, rows, profile):
    names = [name for name, _ in schema]

    def key(index):
        values = [rows[index][names.index(name)] for name in IDENTITY]
        return [value.decode() if isinstance(value, bytes) else value for value in values]

    def ts(index):
        return rows[index][names.index('first_ns')]

    wrong = key(16)
    wrong[-1] = '0'
    return {'point': [key(16), ts(16), ts(16), 1, 1],
            'cross_block': [key(512), ts(504), ts(520), 2, 3 if profile == 'repeat' else 1],
            'five_minutes': [key(0), ts(1), ts(1) + 300000000000, 2, 125 if profile == 'repeat' else 1],
            'wrong_birth': [wrong, ts(16), ts(16), 1, 0]}


def reopened(target, cases):
    output = subprocess.check_output([sys.executable, '-B', str(Path(__file__).resolve()), '--probe'],
        input=json.dumps(cases), text=True, cwd=target, env=runtime_environment(target), timeout=30)
    return json.loads(output)


def trial(root):
    binary = build(root)
    z = load_zstd()
    result = {'agent': BASE, 'libzstd': z.ZSTD_versionString().decode(), 'rows': ROWS,
              'batch': BATCH, 'index_bytes': INDEX_BYTES, 'max_raw_per_frame': MAX_RAW,
              'test_sha256': digest(__file__), 'profiles': {}}
    for profile in PROFILES:
        schema, rows, stats = fixture(root, binary, 'holdout', profile)
        target = root / ('holdout-' + profile)
        path = target / 'candidate.bin'
        groups = blocks(rows, BATCH)
        frames = [encode(schema, group, MODES['delta_varint'])[0] for group in groups]
        _, measurement = measure_zstd(z, frames, 1, b'', None, path)
        add_index(path, schema, groups)
        stats.update(raw_sha256=hashlib.sha256(b''.join(frames)).hexdigest(),
                     compressed_bytes=measurement['compressed_bytes'], copy_bytes=path.stat().st_size,
                     copy_allocated_bytes=path.stat().st_blocks * 512)
        stats['both_allocated_bytes'] = stats['closed_sqlite_allocated_bytes'] + stats['copy_allocated_bytes']
        cases = cases_for(schema, rows, profile)
        stats['queries'] = reopened(target, cases)
        if set(stats['queries']) != set(cases):
            raise ValueError('Incomplete successful probe')
        # Mutate only this disposable copy. No additional backup is written.
        original = path.read_bytes()
        faults = {'frame': (original[:8] + bytes([original[8] ^ 1]) + original[9:], 'invalid_frame'),
                  'index': (original[:-1] + bytes([original[-1] ^ 1]), 'index_checksum_mismatch'),
                  'truncated': (original[:-1], 'index_marker_missing')}
        stats['rejections'] = {}
        for fault, (damaged, reason) in faults.items():
            path.write_bytes(damaged)
            verdict = reopened(target, {'point': cases['point']})
            if verdict != {'rejected': reason}:
                raise ValueError('Unexpected corruption result for ' + fault)
            stats['rejections'][fault] = reason
        path.write_bytes(original)
        if reopened(target, cases) != stats['queries']:
            raise ValueError('Recovery changed query result')
        measured = sum(p.stat().st_blocks * 512 for p in target.glob('fixture.db.ordinary-history*'))
        if measured + path.stat().st_blocks * 512 != stats['both_allocated_bytes']:
            raise ValueError('Changed allocation after reopen and recovery')
        result['profiles'][profile] = stats
    return result


if __name__ == '__main__':
    if sys.argv[1:] == ['--probe']:
        try:
            print(json.dumps(probe(Path('fixture.db.ordinary-history'), Path('candidate.bin'),
                                   json.load(sys.stdin))))
        except ValueError as exc:
            if str(exc) not in ('index_marker_missing', 'index_checksum_mismatch', 'invalid_frame'):
                raise
            print(json.dumps({'rejected': str(exc)}))
    else:
        with tempfile.TemporaryDirectory(prefix='ordinary-selective-') as directory:
            print(json.dumps(trial(Path(directory)), indent=2))
