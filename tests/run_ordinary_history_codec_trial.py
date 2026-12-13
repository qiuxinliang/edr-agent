#!/usr/bin/env python3
"""Isolated ordinary_events codec trial. Run with Python 3, cc, SQLite and libzstd.

Only the pinned Agent test writer can produce inputs. Measures stored columns
including IDs, quality and time precision. The frame format is an experiment,
without production indexing, authentication, append or durability semantics.
"""
import ctypes as c
from ctypes.util import find_library
import hashlib
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import tempfile
import time

from retention_comparison_support import (SOURCES, QUEUE_SOURCES, compile_command,
    compiler_flags, dependencies, digest, export_git_snapshot, includes,
    runtime_environment, storage_reservation_sources)

BASE = '18945f1ddc7dab4f43c5cfa3a02a91129c53eb7d'
TESTS = Path(__file__).resolve().parent
PROFILES = ('unique', 'repeat')
ROWS = 4096


def build(root):
    source = root / 'source'
    source.mkdir()
    export_git_snapshot(TESTS.parent, BASE, source, ('src', 'include', 'third_party',
        'tests/evidence_retention_comparison.c', 'tests/retention_benchmark_support.h'),
        root / 'binding.json')
    dep_include, libs, _ = dependencies()
    defines = ['EDR_AGENT_VERSION_STRING="codec-trial"', 'EDR_HAVE_LZ4=1',
        'EDR_HAVE_ZSTD=1', 'EDR_HAVE_NANOPB=1', 'EDR_HAVE_SQLITE=1',
        'EDR_LOCAL_EVIDENCE_CACHE_TESTING=1', 'PB_FIELD_32BIT=1',
        'BENCH_REAL_QUEUE=1', 'BENCH_HAS_PARENT_CONTEXT_BINDING=1']
    flags = compiler_flags(defines, [source / 'tests', *includes(source), *dep_include])
    binary = root / 'writer'
    harness = root / 'ordinary_history_codec_input.c'
    harness.write_bytes((TESTS / harness.name).read_bytes())
    sources = SOURCES + QUEUE_SOURCES + storage_reservation_sources(source)
    command = compile_command('cc', [*flags, '-O2'], [harness, *[source / p for p in sources]],
                              binary, libs)
    subprocess.run(command, cwd=root, check=True, timeout=180)
    return binary


def fixture(root, binary, split, profile):
    target = root / (split + '-' + profile)
    target.mkdir()
    subprocess.run([binary, split, profile], cwd=target, env=runtime_environment(target),
                   check=True, timeout=60)
    path = target / 'fixture.db.ordinary-history'
    wal = path.with_name(path.name + '-wal')
    if wal.exists() and wal.stat().st_size:
        raise ValueError('Cannot take immutable fixture snapshot while a nonempty WAL remains')
    db = sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)
    try:
        if db.execute('PRAGMA quick_check').fetchone() != ('ok',):
            raise ValueError('SQLite fixture failed integrity check')
        schema = [(name, kind) for _, name, kind, *_ in db.execute('PRAGMA table_info(ordinary_events)')]
        db.text_factory = bytes
        rows = db.execute('SELECT * FROM ordinary_events ORDER BY id').fetchall()
    finally:
        db.close()
    names = [name for name, _ in schema]
    cardinality = ROWS if profile == 'unique' else 8
    for column, expected in [('source_event_id', ROWS), ('path', cardinality),
                             ('process_start_key', cardinality), ('file_key', cardinality)]:
        if len({row[names.index(column)] for row in rows}) != expected:
            raise ValueError(f'{target.name} unexpected cardinality for {column}')
    if len(rows) != ROWS or any(row[names.index('coalesce_count')] != 1 for row in rows):
        raise ValueError(f'{target.name} unexpected merge or row loss')
    files = list(target.glob(path.name + '*'))
    stats = {'closed_sqlite_bytes': sum(f.stat().st_size for f in files),
             'closed_sqlite_allocated_bytes': sum(f.stat().st_blocks * 512 for f in files)}
    return schema, rows, stats


# One schema version, block-local state only. Integer bits can be measured
# independently of the text table. A text token is length*2 or index*2+1.
VARINT, DELTA, INTERN = 1, 2, 4
MODES = {'fixed': 0, 'delta': DELTA, 'varint': VARINT,
         'delta_varint': DELTA | VARINT, 'interned': DELTA | VARINT | INTERN}
HEADER = struct.Struct('<4sBH')
TIMES = ('first_ns', 'last_ns')


def uint(out, number):
    while number >= 128:
        out.append(128 | (number & 127))
        number >>= 7
    out.append(number)


def read_uint(blob, pos):
    value = 0
    for shift in range(0, 70, 7):
        byte = blob[pos]
        pos += 1
        value |= (byte & 127) << shift
        if byte < 128:
            return value, pos
    raise ValueError('Oversize integer')


def encode(schema, rows, mode):
    out = bytearray(HEADER.pack(b'ORD1', mode, len(rows)))
    previous, table = {}, {}
    hits = 0
    for row in rows:
        for (name, kind), value in zip(schema, row):
            if kind == 'INTEGER':
                n = value
                if mode & DELTA and name in TIMES:
                    n -= previous.get(name, 0)
                    previous[name] = value
                if mode & VARINT:
                    uint(out, 2 * n if n >= 0 else -2 * n - 1)
                else:
                    out.extend(struct.pack('<q', n))
            elif kind == 'TEXT':
                if mode & INTERN and value:
                    if value in table:
                        uint(out, 2 * table[value] + 1)
                        hits += 1
                        continue
                    table[value] = len(table)
                uint(out, 2 * len(value))
                out.extend(value)
            else:
                raise ValueError(f'Unsupported ordinary_events column {name}')
    return bytes(out), hits


def decode(schema, blob):
    magic, mode, count = HEADER.unpack_from(blob)
    if magic != b'ORD1' or mode not in MODES.values():
        raise ValueError('Unknown block version or mode')
    pos = HEADER.size
    previous, table, rows = {}, [], []
    for _ in range(count):
        row = []
        for name, kind in schema:
            if kind == 'INTEGER':
                if mode & VARINT:
                    n, pos = read_uint(blob, pos)
                    value = (n >> 1) ^ -(n & 1)
                else:
                    value, = struct.unpack_from('<q', blob, pos)
                    pos += 8
                if mode & DELTA and name in TIMES:
                    value += previous.get(name, 0)
                    previous[name] = value
            else:
                token, pos = read_uint(blob, pos)
                if token & 1:
                    value = table[token >> 1]
                else:
                    size = token >> 1
                    value = blob[pos:pos+size]
                    pos += size
                    if mode & INTERN and value:
                        table.append(value)
            row.append(value)
        rows.append(tuple(row))
    if pos != len(blob):
        raise ValueError('Block length mismatch')
    return rows


def blocks(rows, size):
    return [rows[i:i+size] for i in range(0, len(rows), size)]


def timed(function, *args):
    start = time.process_time_ns()
    result = function(*args)
    return result, round((time.process_time_ns() - start) / 1e6, 3)


def measure_encoding(schema, groups, mode):
    encoded, encode_ms = timed(lambda: [encode(schema, group, mode) for group in groups])
    frames = [blob for blob, _ in encoded]
    decoded, decode_ms = timed(lambda: [decode(schema, blob) for blob in reversed(frames)])
    if decoded != groups[::-1]:
        raise ValueError('Independent block decode changed stored rows')
    return frames, {'bytes': sum(map(len, frames)), 'encode_cpu_ms': encode_ms,
                    'decode_cpu_ms': decode_ms, 'text_references': sum(hits for _, hits in encoded),
                    'sha256': hashlib.sha256(b''.join(frames)).hexdigest()}


def load_zstd():
    # Use the existing native library. No Python package or production changes.
    z = c.CDLL(find_library('zstd') or '/opt/homebrew/lib/libzstd.dylib')
    ptr, size = c.c_void_p, c.c_size_t
    for name, result, args in [
        ('ZSTD_versionString', c.c_char_p, []),
        ('ZDICT_trainFromBuffer', size, [ptr, size, ptr, c.POINTER(size), c.c_uint]),
        ('ZSTD_compressBound', size, [size]),
        ('ZSTD_isError', c.c_uint, [size]),
        ('ZSTD_getErrorName', c.c_char_p, [size]),
        ('ZSTD_createCCtx', ptr, []), ('ZSTD_freeCCtx', size, [ptr]),
        ('ZSTD_createDCtx', ptr, []), ('ZSTD_freeDCtx', size, [ptr]),
        ('ZSTD_compress_usingDict', size, [ptr, ptr, size, ptr, size, ptr, size, c.c_int]),
        ('ZSTD_decompress_usingDict', size, [ptr, ptr, size, ptr, size, ptr, size]),
    ]:
        function = getattr(z, name)
        function.argtypes, function.restype = args, result
    return z


def checked(z, result):
    if z.ZSTD_isError(result):
        raise ValueError(z.ZSTD_getErrorName(result).decode())
    return result


def train(z, samples):
    buf = c.create_string_buffer(8192)
    sizes = (c.c_size_t * len(samples))(*map(len, samples))
    size = checked(z, z.ZDICT_trainFromBuffer(buf, len(buf), b''.join(samples), sizes, len(samples)))
    return buf[:size]


def measure_zstd(z, frames, level, dictionary, other, payload=None):
    capacity = max(map(len, frames))
    buf = c.create_string_buffer(z.ZSTD_compressBound(capacity))
    cc, dc = z.ZSTD_createCCtx(), z.ZSTD_createDCtx()
    try:
        if not cc or not dc:
            raise MemoryError('zstd context')
        def compress(blob):
            length = checked(z, z.ZSTD_compress_usingDict(cc, buf, len(buf), blob, len(blob),
                                                         dictionary, len(dictionary), level))
            return buf[:length]

        def decompress(blob, source):
            length = checked(z, z.ZSTD_decompress_usingDict(dc, buf, capacity, blob, len(blob),
                                                           source, len(source)))
            return buf[:length]

        packed, encode_ms = timed(lambda: [compress(blob) for blob in frames])
        if payload:
            with payload.open('xb') as stream:
                for frame in packed:
                    stream.write(struct.pack('<I', len(frame)))
                    stream.write(frame)
            with payload.open('rb') as stream:
                packed = [stream.read(struct.unpack('<I', stream.read(4))[0]) for _ in frames]
                if stream.read(1):
                    raise ValueError('Unexpected payload tail')
        restored, decode_ms = timed(lambda: [decompress(blob, dictionary) for blob in packed])
        if restored != frames:
            raise ValueError('Zstd changed encoded bytes')
        failures = [('truncated', packed[0][:-1], dictionary)]
        if dictionary:
            failures.extend([('missing', packed[0], b''), ('wrong', packed[0], other)])
        rejected = {}
        for fault, blob, source in failures:
            try:
                decompress(blob, source)
            except ValueError as exc:
                rejected[fault] = str(exc)
            else:
                raise ValueError('Unexpected successful decode for ' + fault)
        if decompress(packed[0], dictionary) != frames[0]:
            raise ValueError('Restore after dictionary or truncation error failed')
        total = sum(map(len, packed))
        return restored, {'level': level, 'compressed_bytes': total, 'dictionary_bytes': len(dictionary),
                'total_one_copy_bytes': total + len(dictionary), 'encode_cpu_ms': encode_ms,
                'decode_cpu_ms': decode_ms, 'rejected': rejected, 'largest_raw_block_bytes': capacity}
    finally:
        z.ZSTD_freeCCtx(cc)
        z.ZSTD_freeDCtx(dc)


def query(binary, directory, profile):
    result = subprocess.check_output([binary, 'query', profile], cwd=directory,
                                     env=runtime_environment(directory), timeout=30)
    data = json.loads(result)
    if data['output_truncated'] or data['integrity_errors'] or data['absence_is_evidence']:
        raise ValueError('Incomplete ordinary history result')
    return data


def recall(binary, root, profile, schema, frames, payload):
    # New database from decoded rows only. Reopen via the original reader,
    # checking the first five minutes for a PID with many different births.
    original = root / ('holdout-' + profile)
    restored = root / ('restored-' + payload.stem)
    restored.mkdir()
    dbname = 'fixture.db.ordinary-history'
    db = sqlite3.connect((original / dbname).as_uri() + '?mode=ro', uri=True)
    try:
        ddl, = db.execute("SELECT sql FROM sqlite_master WHERE name='ordinary_events'").fetchone()
    finally:
        db.close()
    rows = [tuple(value.decode() if isinstance(value, bytes) else value for value in row)
            for frame in frames for row in decode(schema, frame)]
    db = sqlite3.connect(restored / dbname)
    try:
        db.execute(ddl)
        db.executemany('INSERT INTO ordinary_events VALUES (' + ','.join('?' * len(schema)) + ')', rows)
        db.commit()
    finally:
        db.close()
    before = query(binary, original, profile)
    after = query(binary, restored, profile)
    expected = (['codec-100000'] if profile == 'unique' else
                [f'codec-{300000 + i}' for i in range(0, 1000, 8)])
    if before != after or [r['source_event_id'] for r in after['rows']] != expected:
        raise ValueError('Five-minute generation query changed or omitted required evidence')
    return {'rows_before_and_after': len(expected), 'framed_payload_bytes': payload.stat().st_size,
            'framed_payload_allocated_bytes': payload.stat().st_blocks * 512,
            'response_sha256': hashlib.sha256(json.dumps(after, sort_keys=True).encode()).hexdigest()}


def trial(root):
    binary = build(root)
    z = load_zstd()
    records = {(s, p): fixture(root, binary, s, p)
               for s in ('train', 'holdout') for p in PROFILES}
    schema = records['train', 'unique'][0]
    if any(fields != schema for fields, _, _ in records.values()):
        raise ValueError('Fixture schemas differ')
    id_column = schema.index(('source_event_id', 'TEXT'))
    if len({r[id_column] for _, rows, _ in records.values() for r in rows}) != ROWS * len(records):
        raise ValueError('Duplicate event across train or holdout sets')
    result = {'agent': BASE, 'libzstd': z.ZSTD_versionString().decode(), 'rows_per_profile': ROWS,
              'columns': len(schema), 'profiles': {}, 'training': {},
              'test_sha256': {f.name: digest(f) for f in [Path(__file__),
                              TESTS / 'ordinary_history_codec_input.c',
                              TESTS / 'retention_comparison_support.py']}}
    dictionaries = {}
    for name in ('delta_varint', 'interned'):
        samples = {p: [encode(schema, group, MODES[name])[0]
                       for group in blocks(records['train', p][1], 16)] for p in PROFILES}
        samples['mixed'] = samples['repeat'][::2] + samples['unique'][::2]
        for label, corpus in samples.items():
            dictionary, cpu = timed(train, z, corpus)
            dictionaries[name, label] = dictionary
            result['training'][name + '_' + label] = {
                'dictionary_sha256': hashlib.sha256(dictionary).hexdigest(),
                'dictionary_bytes': len(dictionary), 'train_cpu_ms': cpu,
                'samples': len(corpus), 'input_bytes': sum(map(len, corpus))}
    for profile in PROFILES:
        _, rows, stats = records['holdout', profile]
        result['profiles'][profile] = stats
        for batch in (32, 512):
            groups = blocks(rows, batch)
            summary = stats[str(batch)] = {'blocks': len(groups), 'encoding': {}, 'zstd': {}}
            for name, mode in MODES.items():
                frames, summary['encoding'][name] = measure_encoding(schema, groups, mode)
                if (name, profile) not in dictionaries:
                    continue
                for label, other in [('none', None), ('mixed', profile), (profile, 'mixed')]:
                    results = summary['zstd'][name + '_' + label] = []
                    for level in (1, 3, 5):
                        payload = (root / f'{profile}-{batch}.bin'
                                   if (name, label, level) == ('delta_varint', 'none', 1) else None)
                        restored, measurement = measure_zstd(
                            z, frames, level, dictionaries.get((name, label), b''),
                            dictionaries.get((name, other)), payload)
                        results.append(measurement)
                        if payload:
                            summary['recall_delta_varint_l1'] = recall(
                                binary, root, profile, schema, restored, payload)
    return result


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='ordinary-codec-') as directory:
        print(json.dumps(trial(Path(directory)), indent=2))
