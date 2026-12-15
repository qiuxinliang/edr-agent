#!/usr/bin/env python3
"""Measure repeated FILE_READ details in local, non-alert FILE_READ manifests.

The unit of reuse is an exact displayed object, never an inferred event.
Keep every candidate and absolute array position, including gaps and repeats.
The binary layout is for this in-memory test only. No plaintext is exported.
"""

import argparse
from contextlib import closing
from itertools import groupby
import json
from pathlib import Path
import sqlite3
import struct
from typing import NamedTuple

from probe_evidence_owner_ranges import closed_identity


# Only select file-read projections. Empty manifests still consume a block slot.
BASE = """
WITH local AS (
    SELECT p.id owner,
           dense_rank() OVER(ORDER BY p.tenant_id,p.endpoint_id,p.pid,p.process_start_key,
                                       p.process_creation_filetime_100ns) gen,
           p.context_window_protect_until_active_ms deadline, p.endpoint_id ep,
           p.pid actor, p.process_start_key sk, p.process_creation_filetime_100ns birth,
           p.candidate_id cid, p.event_time_ns started, p.context_post_until_ns until_ns,
           p.context_pre_count pre_count, a.manifest_json m
    FROM p0_candidates p JOIN artifacts a
      ON a.tenant_id=p.tenant_id AND a.endpoint_id=p.endpoint_id AND a.candidate_id=p.candidate_id
    WHERE p.type=6 AND p.local_retention_state='retained' AND p.alert_context_protect_until_active_ms=0
      AND p.detection_context='' AND a.artifact_type='p0_context_bundle'
      AND a.upload_status='local_manifest' AND a.minio_key=''
      AND p.context_window_protect_until_active_ms>0 AND p.pid>0
      AND p.process_start_key NOT IN ('','0') AND p.process_creation_filetime_100ns NOT IN ('','0')
      AND p.tenant_id<>'' AND p.endpoint_id<>''
)
"""
OWNERS = BASE + """
SELECT owner,gen,deadline,json_extract(m,'$.serialized_context_count'),
       json_extract(m,'$.omitted_context_count'),json_extract(m,'$.context_truncated'),
       json_array_length(m,'$.context'),
       json_extract(m,'$.schema')='p0_context_bundle.v1'
       AND json_extract(m,'$.candidate_id')=cid AND json_extract(m,'$.endpoint_id')=ep
       AND json_extract(m,'$.type')=6 AND json_extract(m,'$.pid')=actor
       AND json_extract(m,'$.process_start_key')=sk
       AND json_extract(m,'$.process_creation_filetime_100ns')=birth
       AND json_type(m,'$.source_event_id')='text' AND json_extract(m,'$.source_event_id')<>''
       AND json_type(m,'$.source_event_ids')='array'
       AND EXISTS(SELECT 1 FROM json_each(m,'$.source_event_ids') s
                  WHERE s.type='text' AND s.value=json_extract(m,'$.source_event_id'))
       AND json_type(m,'$.event_time_ns')='integer' AND json_extract(m,'$.event_time_ns')=started
       AND json_extract(m,'$.pre_window_s') BETWEEN 30 AND 120
       AND json_extract(m,'$.post_window_s') BETWEEN 30 AND 120
       AND json_extract(m,'$.post_until_ns')=until_ns AND until_ns>started
       AND json_type(m,'$.context')='array'
       AND instr(CAST(m AS BLOB),CAST('"context":'||json_extract(m,'$.context') AS BLOB))>0
       AND json_type(m,'$.pre_context_count')='integer' AND json_extract(m,'$.pre_context_count')=pre_count
       AND json_type(m,'$.serialized_context_count')='integer'
       AND json_type(m,'$.omitted_context_count')='integer'
       AND json_extract(m,'$.serialized_context_count')+json_extract(m,'$.omitted_context_count')=pre_count
       AND json_type(m,'$.context_truncated') IN ('true','false')
FROM local ORDER BY gen,owner
"""
SLOTS = BASE + """
SELECT owner,j.key,CAST(j.value AS BLOB),
       CAST(j.value AS BLOB)=CAST(json_extract(m,'$.context['||j.key||']') AS BLOB)
       AND json_extract(j.value,'$.endpoint_id')=ep AND json_extract(j.value,'$.pid')=actor
       AND json_extract(j.value,'$.process_start_key')=sk
       AND json_extract(j.value,'$.process_creation_filetime_100ns')=birth
       AND json_type(j.value,'$.event_time_ns')='integer'
       AND json_extract(j.value,'$.event_time_ns') BETWEEN 1 AND started
FROM local,json_each(m,'$.context') j
WHERE j.type='object' AND json_extract(j.value,'$.type')=6 ORDER BY owner,j.key
"""


class Owner(NamedTuple):
    key: int
    gen: int
    deadline: int
    total: int
    omitted: int
    truncated: int
    cells: tuple


def read_owners(db):
    rows = db.execute(OWNERS).fetchall()
    by_owner = {row[0]: [] for row in rows}
    if len(rows) != len(by_owner):
        raise ValueError("ambiguous local read manifests")
    for key, slot, value, verified in db.execute(SLOTS):
        if verified != 1:
            raise ValueError("read projection has a different identity or ordinal")
        by_owner[key].append((slot, value))
    owners = []
    for key, gen, deadline, total, omitted, truncated, n, exact in rows:
        if not (exact == 1 and n == total and 0 <= total <= 32 and omitted >= 0
                and truncated == (omitted > 0)):
            raise ValueError("inconsistent read manifest identity, window or counters")
        owners.append(Owner(key, gen, deadline, total, omitted, truncated, tuple(by_owner[key])))
    return owners


def group(owners, width):
    if not 1 <= width <= 16:
        raise ValueError("trial block width must be 1 to 16")
    for _, subset in groupby(owners, key=lambda r: r.gen):
        members = list(subset)
        for pos in range(0, len(members), width):
            yield members[pos:pos + width]


# First position emits its literal. The high bit marks a back reference in this
# block only. Releasing the first owner requires re-encoding the survivors.
MEMBER = struct.Struct('<QQBQBB')
CELL = struct.Struct('<BH')
REF = 0x8000


def encode(owners, filtered):
    if not 1 <= len(owners) <= 16 or any(r.gen != owners[0].gen for r in owners):
        raise ValueError("block size or generation boundary")
    table = {}
    raw = bytearray()
    literals = duplicate_bytes = copies = 0
    for r in owners:
        raw += MEMBER.pack(r.key, r.deadline, r.total, r.omitted, r.truncated, len(r.cells))
        for i, value in r.cells:
            code = table.get(value) if filtered else None
            if code is not None:
                raw += CELL.pack(i, code | REF)
                duplicate_bytes += len(value)
                copies += 1
            else:
                if not 0 < len(value) < REF:
                    raise ValueError("unsupported read detail size")
                if filtered:
                    table[value] = literals
                literals += 1
                raw += CELL.pack(i, len(value))
                raw += value
    return bytes(raw), (literals, copies, duplicate_bytes)


def decode(raw, n, gen, filtered):
    if not 1 <= n <= 16 or gen <= 0:
        raise ValueError("invalid block header")
    used = set()
    table = []
    pos = 0
    result = []
    for _ in range(n):
        if pos + MEMBER.size > len(raw):
            raise ValueError("incomplete owner metadata")
        key, deadline, total, omitted, trunc, count = MEMBER.unpack_from(raw, pos)
        pos += MEMBER.size
        if (not key or key in used or not deadline or trunc != (omitted > 0)
                or not count <= total <= 32):
            raise ValueError("invalid owner metadata")
        used.add(key)
        cells = []
        for _ in range(count):
            if pos + CELL.size > len(raw):
                raise ValueError("incomplete position")
            i, code = CELL.unpack_from(raw, pos)
            pos += CELL.size
            if i >= total or (cells and i <= cells[-1][0]):
                raise ValueError("invalid absolute ordinal")
            if code & REF:
                ref = code - REF
                if not filtered or ref >= len(table):
                    raise ValueError("absent detail")
                value = table[ref]
            else:
                if not code or pos + code > len(raw):
                    raise ValueError("incomplete detail")
                value = raw[pos:pos + code]
                pos += code
                table.append(value)
            cells.append((i, value))
        result.append(Owner(key, gen, deadline, total, omitted, trunc, tuple(cells)))
    if pos != len(raw):
        raise ValueError("excess bytes")
    return result


def replay(path, width=16):
    path = path.resolve(strict=True)
    identity = closed_identity(path)
    with closing(sqlite3.connect(path.as_uri() + '?mode=ro&immutable=1', uri=True)) as db:
        db.execute('PRAGMA query_only=ON')
        db.execute('PRAGMA temp_store=MEMORY')
        db.execute('PRAGMA trusted_schema=OFF')
        if db.execute('PRAGMA quick_check').fetchall() != [('ok',)]:
            raise ValueError("inconsistent cache backup")
        all_reads = db.execute('SELECT count(*) FROM p0_candidates WHERE type=6').fetchone()[0]
        owners = read_owners(db)
    if closed_identity(path) != identity:
        raise ValueError("backup changed during replay")
    copies = aliases = avoided = size = blocks = 0
    for members in group(owners, width):
        raw, (stored, reused, skipped) = encode(members, True)
        if decode(raw, len(members), members[0].gen, True) != members:
            raise ValueError("read position or content mismatch")
        copies += stored
        aliases += reused
        avoided += skipped
        size += len(raw)
        blocks += 1
    return dict(scope='local_read_projections_only', read_candidates=all_reads,
                included=len(owners), empty=sum(not r.cells for r in owners),
                block_limit=width, blocks=blocks, positions=copies + aliases, copies=copies,
                reused=aliases, bytes_avoided_before_compression=avoided,
                encoded_bytes_before_compression=size, discarded_actions=0)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('closed_backup', type=Path)
    parser.add_argument('--owners-per-block', type=int, default=16, choices=range(1, 17))
    args = parser.parse_args()
    print(json.dumps(replay(args.closed_backup, args.owners_per_block), indent=2))
