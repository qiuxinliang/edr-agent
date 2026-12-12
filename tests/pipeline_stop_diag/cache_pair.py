"""Isolated Windows synthetic cache comparison. No services or endpoint inputs."""
import hashlib
import json
import shutil
import sqlite3
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
BASE = '73e31a21dff9aa6c85829cd61dec8bd12b4579a6'


def check(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def edit(text, old, new):
    check(text.count(old) == 1, 'unexpected source layout ' + old[:50])
    return text.replace(old, new)


def generate(folder, arm):
    check(arm in ('A', 'B'), 'unknown arm')
    subprocess.run([sys.executable, '-B', HERE / 'generate_diagnostic_source.py', ROOT, folder],
                   check=True, timeout=60)
    shutil.copyfile(HERE / 'cache_feed.inc', folder / 'cache_feed.inc')
    # Retain real SQLite/VFS operations and errors. Measure the latencies
    # separately, outside the regular diagnostic and release binaries.
    h = (ROOT / 'tests/retention_benchmark_support.h').read_text(encoding='utf8')
    h = edit(h, 'sqlite3_file *real; } RetentionBenchFile;', '''sqlite3_file *real; int sub; } RetentionBenchFile;
static uint64_t pair_subjournal, pair_sync[65536];
static unsigned pair_sync_count;
static int pair_record;''')
    h = edit(h, '  f->real=', '  f->sub = (flags & SQLITE_OPEN_SUBJOURNAL)!=0;\n  f->real=')
    key = 'retention_bench_writes+=(unsigned)n;'
    h = edit(h, key, key + ' if (pair_record && ((RetentionBenchFile *)f)->sub) pair_subjournal+=(unsigned)n;')
    h = edit(h, 'return BENCH_FILE(f)->pMethods->xSync(BENCH_FILE(f),flags);', '''
  uint64_t start = edr_monotonic_ns();
  int rc = BENCH_FILE(f)->pMethods->xSync(BENCH_FILE(f),flags);
  if (pair_record) {
    assert(pair_sync_count < 65536 && rc == SQLITE_OK);
    pair_sync[pair_sync_count++] = edr_monotonic_ns()-start;
  }
  return rc;''')
    (folder / 'retention_benchmark_support.h').write_text(h, encoding='utf8')
    owner = 'src/storage/local_evidence_cache.c'
    c = (subprocess.check_output(['git', 'show', BASE + ':' + owner], cwd=ROOT, timeout=30)
         .decode('utf8') if arm == 'A' else (ROOT / owner).read_text(encoding='utf8'))
    key = '  rc = exec_sql("COMMIT;");\n#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING'
    c = edit(c, key, '''  uint64_t start_pair = edr_monotonic_ns();
  rc = exec_sql("COMMIT;");
  assert(pair_count < 24000);
  pair_commit[pair_count++] = edr_monotonic_ns()-start_pair;
#ifdef EDR_LOCAL_EVIDENCE_CACHE_TESTING''')
    c = '''#include <assert.h>
#include <stdio.h>
#include <stdint.h>
static uint64_t pair_commit[24000];
static unsigned pair_count;
void pair_commit_dump(void) {
  FILE *f=fopen("commit.ns","wx");
  assert(f && pair_count);
  for (unsigned i=0;i<pair_count;++i) fprintf(f,"%llu\\n",(unsigned long long)pair_commit[i]);
  assert(!fclose(f));
}
''' + c
    (folder / 'cache.c').write_text(c, encoding='utf8')
    b = (ROOT / 'src/preprocess/behavior_from_slot.c').read_text(encoding='utf8')
    b = edit(b, 'uint64_t nonce = atomic_load_explicit(&g_event_boot_nonce, memory_order_acquire);',
             'uint64_t nonce = UINT64_C(0x7229b033e228);')
    (folder / 'fixed.c').write_text(b, encoding='utf8')
    p = folder / 'pipeline.instrumented.c'
    loop = '  (void)arg;\n  for (;;) {'
    s = edit(p.read_text(encoding='utf8'), loop, loop + '''
    if (atomic_load(&pair_done) && atomic_load(&s_worker_completed_slots)==edr_event_bus_pushed_total(s_bus))
      atomic_store(&s_stop_preprocess,1);''')
    key = '    edr_p0_rule_observe_validation_stage(&br, actor_stage, "complete");'
    s = edit(s, key, '    assert(!strcmp(br.process_generation_source,"file_activity_process_tree_cache_generation"));\n' + key)
    p.write_text('#include <stdatomic.h>\nstatic atomic_int pair_done;\n' + s, encoding='utf8')
    parent = (HERE / 'windows_parent.inc').read_text(encoding='utf8')
    # Only these separate 512 MiB fixtures need a larger per-job file guard
    # and deadline. The original mixed-event stop profiles keep their limits.
    parent = edit(parent, 'UINT64_C(256) * 1024u', 'UINT64_C(600) * 1024u')
    parent = edit(parent, 'started + 85000u, final_until = started + 90000u',
                  'started + 300000u, final_until = started + 305000u')
    (folder / 'windows_parent.inc').write_text(parent, encoding='utf8')
    p = folder / 'fixture-main.inc'
    v = p.read_text(encoding='utf8')
    key = 'static int diag_worker16(void){'
    v = edit(v, key, '#include "cache_feed.inc"\n' + key)
    v = edit(v, 'diag_input_slots==16u?16u:512u', 'diag_input_slots==896u?28u:512u')
    v = edit(v, 'diag_input_slots==16u?32u:diag_input_slots', '8192u')
    a = v.index('#ifdef _WIN32\n EdrLiveProcessGeneration live;')
    b = v.index(' /* One true local-v3', a)
    v = v[:a] + ''' const uint64_t birth=EDR_DIAG_PUBLIC_UNIX_NS;
 ppid=424240u;
 EdrSha256Ctx offered;
 edr_sha256_init(&offered);
 pair_inputs(&offered,pid,ppid,image,key,ft,birth);
''' + v[b:]
    v = edit(v, 'mixed_type_count_each', 'create_count')
    v = edit(v, 'diag_input_slots/4u,offered_sha', 'diag_input_slots==896u?448u:3315u,offered_sha')
    v = edit(v, 'uint64_t started=edr_monotonic_ns();atomic_store(&s_stop_preprocess,1);', '''
 HANDLE feeder=CreateThread(NULL,0,pair_produce,bus,0,NULL);
 assert(feeder);
 atomic_store(&s_stop_preprocess,0);
 pair_record=1;
 uint64_t started=pair_start=edr_monotonic_ns();
 atomic_store(&pair_go,1);''')
    key = 'diag_enabled=0;uint64_t elapsed=edr_monotonic_ns()-started;'
    v = edit(v, key, key + 'pair_record=0; pair_finish(feeder,bus,elapsed);')
    v = edit(v, r'stop_set_before_worker\":true', r'stop_set_before_worker\":false')
    v = edit(v, 'UINT64_C(90000000000)', 'UINT64_C(300000000000)')
    config = 'sqlite3_config(SQLITE_CONFIG_STMTJRNL_SPILL, 120 * 1024)'
    check(config in (ROOT / 'src/main.c').read_text(encoding='utf8'), 'startup policy drift')
    setup = 'assert(' + config + '==SQLITE_OK);' if arm == 'B' else ''
    key = 'int main(int argc,char **argv){'
    p.write_text(v[:v.index(key)] + key + '''
 if(argc!=2) return 2;
 if(!strcmp(argv[1],"--normal")) return diag_windows_supervise_case("ready",GetTickCount64(),6863u);
 if(!strcmp(argv[1],"--pressure")) return diag_windows_supervise_case("ready",GetTickCount64(),896u);
 if(!strcmp(argv[1],"--worker6863-ready")) diag_input_slots=6863u;
 else if(!strcmp(argv[1],"--worker896-ready")) diag_input_slots=896u;
 else return 2;
 ''' + setup + '''
 return diag_worker16();
}
''', encoding='utf8')


def project(d):
    """Check every edge, source digest, protected candidate and chain entry after close."""
    with sqlite3.connect((d / 'evidence.db').as_uri() + '?mode=ro', uri=True) as db:
        check(db.execute('pragma quick_check').fetchall() == [('ok',)], 'quick_check')
        check(db.execute('pragma foreign_key_check').fetchone() is None, 'foreign keys')
        epoch, seq, chain = db.execute('SELECT agent_epoch,committed_seq,chain_sha256 FROM evidence_anchor').fetchone()
        prev = '0' * 64
        epoch %= 2**64
        owners = {}
        facts = {}
        h = hashlib.sha256()
        count = refs = 0
        for count, (cid, floor) in enumerate(db.execute(
                'SELECT candidate_id,context_window_protect_until_active_ms FROM p0_candidates ORDER BY rowid'), 1):
            check(floor > 0, 'retention floor')
            prev = hashlib.sha256(f'{prev}:{epoch}:{count}:{cid}'.encode()).hexdigest()
        check(count and count == seq and prev == chain, 'anchor')
        seen = 0
        for oid, cid, ts, path, det, gap, state, n, until, raw in db.execute(
                'SELECT c.id,p.candidate_id,p.event_time_ns,p.file_path,p.detection_context,'
                'p.context_window_gap_reason,p.context_window_state,p.context_pre_count,p.context_post_until_ns,'
                'a.manifest_json FROM p0_candidates p LEFT JOIN context_candidates c USING(candidate_id) '
                'JOIN artifacts a USING(candidate_id) WHERE a.artifact_type=? ORDER BY p.event_time_ns',
                ('p0_context_bundle',)):
            o = json.loads(raw)
            check(o.pop('candidate_id') == cid and len(o['context']) == o['serialized_context_count'], 'bundle')
            h.update(json.dumps([ts,path,det,gap,state,n,until,o],sort_keys=True).encode())
            if oid is not None:
                owners[oid] = ts
            seen += 1
        check(seen == count, 'bundle count')

        def digest(*parts):
            ch = hashlib.sha256()
            for part in parts:
                data = part.encode()
                ch.update(struct.pack('<I', len(data)) + data)
            return ch.digest()

        for k, fid, ep, tenant, payload in db.execute(
                'SELECT z.id,z.fact_id,m.endpoint_id,m.tenant_id,m.manifest_template_json '
                'FROM context_fact_keys z JOIN context_facts m USING(fact_id) ORDER BY z.id'):
            obj = json.loads(payload)
            key = digest('edr-local-evidence-artifact-source-id-v1', obj['source_event_id'])
            check(fid == digest('edr-local-evidence-context-fact-v1',ep,tenant,key.hex(),payload).hex(), 'fact digest')
            facts[k] = obj['event_time_ns'], key
            h.update(payload.encode())
        check(len(facts) == db.execute('SELECT count(*) FROM context_facts').fetchone()[0], 'unmapped facts')
        for oid, k, key, artifact, override, status, remote in db.execute(
                'SELECT candidate_key,fact_key,source_identity,artifact_override,candidate_json_override,'
                'upload_status,minio_key FROM compact_context_refs ORDER BY id'):
            ts, expected = facts[k]
            check(expected == key and not artifact and not override and not remote, 'edge')
            h.update(struct.pack('<QQ',owners[oid],ts) + key + str(status).encode())
            refs += 1
        return dict(owners=count, facts=len(facts), refs=refs, projection=h.hexdigest())


def timing(f):
    samples = sorted(map(int, f.read_text().splitlines()))
    n = len(samples)
    check(n > 0 and samples[0] >= 0, 'missing latency')
    return dict(n=n,total=sum(samples),p50=samples[(n-1)//2],p99=samples[(99*n-1)//100],maximum=samples[-1],
                samples_ns=samples)


def measure(build, work):
    work.mkdir(exist_ok=False)
    normal = []
    for index, arm in enumerate('ABBA' * 2):
        slots = 6863 if index < 4 else 896
        mode = '--normal' if slots == 6863 else '--pressure'
        case = work / str(index)
        case.mkdir()
        d = case / f'pipeline-stop-{slots}-ready'
        exe = build / f'test_bus_pair_{arm}.exe'
        r = subprocess.run([exe, mode], capture_output=True, cwd=case, timeout=315)
        print('native cache', index, arm, r.returncode, r.stdout[-900:], flush=True)
        if r.returncode:
            err = d / 'worker.stderr.log'
            if err.exists():
                for line in err.read_bytes().splitlines():
                    if b'Assertion' in line or b'assertion' in line:
                        print(line[:250])
        check(r.returncode == 0 and not r.stderr, 'bounded job failed')
        parent = json.loads(r.stdout)
        check(parent['accepted'] and parent['job_natural_zero'] and parent['cleanup_verified']
              and parent['child_exit_code']==0 and not parent['termination_attempted'], 'worker incomplete')
        check(hashlib.sha256((d / 'rule.enc').read_bytes()).hexdigest() ==
              'aefcf8d21bc3d66fe08b7ae3ccd1e8dbd48386430c6f8041e409898d21cacef9', 'r289 input')
        rows = [json.loads(x) for x in (d / 'worker.stdout.log').read_bytes().splitlines() if x.startswith(b'{"kind":')]

        def one(kind):
            val, = [row for row in rows if row['kind']==kind]
            return val

        end = one('pipeline_diag_drain_end')
        check(end['real_ir_ready'] and end['necessary_source_bytes_unchanged'] and not end['actions_observed']
              and not end['network_transport_initialized'] and end['completed_slots']==slots
              and end['loop_returned'] and not end['stop_set_before_worker']
              and not one('pipeline_diag_backlog_source_state')['required_owner_unresolved']
              and one('pipeline_diag_worker_complete')['cleanup_returned'], 'drain failed')
        feed = one('cache_feed')
        sync = timing(d / 'sync.ns')
        check(sync['n'] == end['vfs_syncs'] and feed['drain_ns'] + feed['feed_ns'] == end['elapsed_ns'], 'timing')
        print('timing',feed,'sync_count',sync['n'],flush=True)
        evidence = project(d)
        receipt = dict(index=index,arm=arm,slots=slots,feed=feed,commit=timing(d / 'commit.ns'),sync=sync,
                       evidence=evidence,drain=end)
        with (work / 'paired.jsonl').open('a',encoding='ascii') as out:
            out.write(json.dumps(receipt, sort_keys=True) + '\n')
        print('evidence', evidence, 'drain_ns', feed['drain_ns'], flush=True)
        if slots == 6863:
            normal.append((end['input_sha256'],evidence))
    check(all(x == normal[0] for x in normal), 'normal evidence drift')
    check(all(normal[0][1][k] == n for k,n in [('owners',3529),('facts',6823),('refs',857088)]),
          'investigate native coverage vs portable reference')


if __name__ == '__main__':
    check(not sys.flags.optimize, 'assertions required')
    if sys.argv[1]=='generate':
        generate(Path(sys.argv[2]).resolve(),sys.argv[3])
    elif sys.argv[1]=='measure':
        measure(Path(sys.argv[2]).resolve(),Path(sys.argv[3]).resolve())
    else:
        raise SystemExit('expected generate or measure')
