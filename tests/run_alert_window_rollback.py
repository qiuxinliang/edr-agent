#!/usr/bin/env python3
"""T18 offline rollback counterexample. Run python3 -B tests/run_alert_window_rollback.py
[--candidate FULL_SHA] [--maintenance-795] with local Git objects, tar, CMake/Ninja, a Debug
toolchain, SQLite and OpenSSL. Exit 0 confirms the counterexample, never release
acceptance. 'read' means no owner delivery: opening a cache still interrupts its
active window. This tests TEXT owners, not installation or compressed frames.
"""
import argparse
from contextlib import closing
import hashlib
import json
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time

from retention_comparison_support import runtime_environment

TESTS = Path(__file__).resolve().parent
NEW = '80125b5224a2a51277bc3affb853a832461980f3'
OLD = '185cf55311bf8357570d745cf096ade630d6325f'
TARGET = 'test_alert_window_signed_replay'
GAP = 'pre_window_truncated'


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(directory, args, timeout=30):
    env = runtime_environment(directory)
    env['GIT_NO_LAZY_FETCH'] = '1'
    result = subprocess.run(args, cwd=directory, env=env, text=True, capture_output=True, timeout=timeout)
    require(not result.returncode, f'{args[0]} failed: {(result.stdout + result.stderr)[-1400:]}')
    return result.stdout


def build(root, commit):
    require(re.fullmatch('[0-9a-f]{40}', commit), 'Expected a full lowercase commit SHA')
    require(run(root, ['git', '-C', TESTS.parent, 'cat-file', '-t', commit]).strip() == 'commit',
            'Expected a local Git commit')
    source = root / commit
    source.mkdir()
    run(source, ['git', '-C', TESTS.parent, 'archive', '--output', source / 'revision.tar', commit])
    run(source, ['tar', '-xf', 'revision.tar'])
    # Overlay only the isolated CTest entry point. Source and headers of the
    # cache, command verifier, and replay fixture come from this revision.
    main = source / 'tests' / (TARGET + '.c')
    main.rename(main.with_name('original_signed_replay.c'))
    shutil.copyfile(TESTS / 'alert_window_rollback_probe.c', main)
    run(source, ['cmake', '-G', 'Ninja', '-S', '.', '-B', 'build', '-DCMAKE_BUILD_TYPE=Debug',
                 '-DFETCHCONTENT_FULLY_DISCONNECTED=ON', '-DEDR_BUILD_TESTS=ON',
                 '-DEDR_P0_RULE_IR_ALLOW_TEST_STUB=ON', '-DEDR_REQUIRE_PCRE2=OFF',
                 '-DEDR_REQUIRE_SQLITE=ON', '-DEDR_REQUIRE_YARA=OFF', '-DEDR_WITH_YARA=OFF',
                 '-DEDR_WITH_ZSTD=OFF'], 90)
    run(source, ['cmake', '--build', 'build', '--target', TARGET, '-j4'], 300)
    return source / 'build' / 'tests' / TARGET


def probe(root, new, old):
    t = str(time.time_ns() // 1000000 * 1000000)
    identities, rows, empty = set(), [], {}

    def step(binary, action, name='roundtrip'):
        work = root / str(len(rows))
        work.mkdir()
        database = root / (name + '.db')
        output = run(work, [binary, action, database, t])
        lines = [s[8:] for s in output.splitlines() if s.startswith('RECEIPT ')]
        require(len(lines) == 1, 'Expected one signed command result')
        answer = json.loads(lines[0])
        gaps = answer['gap_reasons']
        require(answer['coverage'] == 'retained_window' and 'unknown' in gaps and
                answer['output_truncated'] is False, 'Unexpected scope or truncation')
        rows.append(answer['rows'])
        retained = 0 if name in ('sole', 'unrelated') else 5
        if retained:
            require(sorted(row['remote_port'] for row in rows[-1]) == list(range(51252, 51257))
                    and rows[-1] == rows[0], 'The five readable rows changed')
        else:
            require(rows[-1] == [], 'Unexpected rows in the empty-window pair')
            empty[name, action] = answer
        with closing(sqlite3.connect(database.as_uri() + '?mode=ro', uri=True)) as db:
            (owner_id, raw), = db.execute("SELECT candidate_id,manifest_json FROM artifacts "
                                          "WHERE artifact_type='p0_context_bundle'")
        identities.add(owner_id)
        owner = json.loads(raw)
        require(len(identities) == 1 and owner['candidate_id'] == owner_id and
                owner['source_event_id'] == 'e' and owner['schema'] == 'p0_context_bundle.v1',
                'The original owner changed')
        require([owner[k] for k in ('pre_context_count', 'serialized_context_count',
                                    'omitted_context_count', 'context_truncated')] == [retained, retained, 0, False],
                'Frozen counts changed')
        witness = 'pre_subject_evicted' in owner
        require(not witness or owner['pre_subject_evicted'] is True, 'Unexpected witness encoding')
        if action == 'rewrite':
            require(owner['process_name'] == 'compat-enriched.exe', 'Legacy rewrite did not execute')
        digest = hashlib.sha256(raw.encode()).hexdigest()
        print(name, 'new' if binary == new else 'old', action, f'owner_sha256={digest[:12]}',
              f'witness={witness}', f'rows={retained}', 'gaps=' + ','.join(gaps))
        return digest, witness, GAP in gaps

    frozen, witness, disclosed = step(new, 'freeze')
    require(witness and disclosed, 'Missing initial evidence of subject eviction')
    require(step(old, 'read') == (frozen, True, False), 'Old read changed the owner')
    require(step(new, 'read') == (frozen, True, True), 'New read lost the witness after old read')
    rewritten, witness, disclosed = step(old, 'rewrite')
    require(rewritten != frozen and not witness and not disclosed, 'Expected loss on old rewrite did not reproduce')
    require(step(new, 'read') == (rewritten, False, False), 'Unexpected result after old rewrite')
    legacy, witness, disclosed = step(old, 'freeze', 'legacy')
    require(not witness and not disclosed and step(new, 'read', 'legacy') == (legacy, False, False),
            'New reader changed or invented evidence for an original legacy owner')
    # Isolate the only relevant eviction. The paired inputs differ solely in
    # the oldest fact's actor. Prove that an unrelated eviction must not be
    # reported and compare the *entire* authorized response after rewrite.
    positive = step(new, 'freeze-sole', 'sole')
    negative = step(new, 'freeze-unrelated', 'unrelated')
    require(positive[1:] == (True, True) and negative[1:] == (False, False)
            and positive[0] != negative[0], 'Missing separation before rewrite')
    lost = step(old, 'rewrite', 'sole')
    control = step(old, 'rewrite', 'unrelated')
    require(lost == control and lost[1:] == (False, False) and
            empty['sole', 'rewrite'] == empty['unrelated', 'rewrite'],
            'Old writer did not collapse the two different histories as expected')
    require(step(new, 'read', 'sole') == step(new, 'read', 'unrelated') == lost and
            empty['sole', 'read'] == empty['unrelated', 'read'],
            'Reopened owners or signed responses differ after legacy rewrite')
    print('COUNTEREXAMPLE REPRODUCED | ROLLBACK REJECTED: old rewrite loses the eviction witness')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate', default=NEW, metavar='FULL_SHA',
                        help='Exact local candidate commit, default %(default)s')
    parser.add_argument('--maintenance-795', action='store_true',
                        help='Also test the win_3.2.795 maintenance storage source pin')
    args = parser.parse_args()
    revisions = [OLD]
    if args.maintenance_795:
        from storage_compat.prepare import PROFILES
        revisions.append(PROFILES['maintenance-795']['candidate'])
    with tempfile.TemporaryDirectory(prefix='alert-rollback-') as directory:
        root = Path(directory).resolve()
        new = build(root, args.candidate)
        for revision in revisions:
            print('new=' + args.candidate, 'old=' + revision, flush=True)
            case = root / ('case-' + revision)
            case.mkdir()
            probe(case, new, build(root, revision))


if __name__ == '__main__':
    main()
