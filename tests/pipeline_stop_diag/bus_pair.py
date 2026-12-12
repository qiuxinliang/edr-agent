"""Validation branch only. Same native machine, separate Job-owned synthetic trials."""
from pathlib import Path
import hashlib
import json
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
REVISIONS = {
    'A': 'd29609746b4be1d28e49f29356d1f4cbb3327715',
    'B': 'c566b04619728941c43ebe3c5240ab3ea2a1072b',
}


def checked(condition, name):
    if not condition:
        raise RuntimeError(name)


def edit(text, old, new):
    checked(text.count(old) == 1, 'unexpected source layout: ' + old[:32])
    return text.replace(old, new)


def generate(folder, variant):
    # Only decision and evidence code vary. The fixture, P0 and event
    # bus objects are common. No service, policy action or network startup.
    tree = folder / 'inputs'
    for rel in ('src/preprocess/preprocess_pipeline.c', 'src/preprocess/p0_rule_direct_emit.c',
                'src/collector/etw_slot_text.h', 'src/preprocess/detection_decision.c',
                'src/storage/local_evidence_cache.c'):
        raw = subprocess.check_output(['git', 'show', REVISIONS[variant] + ':' + rel],
                                      cwd=ROOT, timeout=30)
        (tree / rel).parent.mkdir(exist_ok=True, parents=True)
        (tree / rel).write_bytes(raw)
    subprocess.run([sys.executable, '-B', HERE / 'generate_diagnostic_source.py', tree, folder],
                   check=True, timeout=60)
    shutil.copyfile(tree / 'src/collector/etw_slot_text.h', folder / 'pair_slot.h')
    shutil.copyfile(HERE / 'bus_producer.inc', folder / 'bus_producer.inc')
    p = folder / 'pipeline.instrumented.c'
    text = 'static int pair_live;\n' + p.read_text(encoding='utf-8')
    marker = '      atomic_fetch_add_explicit(&s_worker_completed_loops, 1u, memory_order_relaxed);'
    text = edit(text, marker, marker + '''
      if (pair_live && atomic_load(&s_worker_completed_slots) == 1024u)
        atomic_store(&s_stop_preprocess, 1);''')
    p.write_text(text, encoding='utf-8')
    parent = (HERE / 'windows_parent.inc').read_text(encoding='utf-8')
    parent = edit(parent, '--worker%u-%ls", executable, input_slots, wide_profile',
                  '--%ls%u-%ls", executable, pair_live ? L"live" : L"worker", input_slots, wide_profile')
    (folder / 'windows_parent.inc').write_text(parent, encoding='utf-8')
    p = folder / 'fixture-main.inc'
    text = edit(p.read_text(encoding='utf-8'), 'static int diag_worker16(void){',
                '#include "bus_producer.inc"\nstatic int diag_worker16(void){\n pair_producer();')
    text = edit(text, 'atomic_store(&s_stop_preprocess,1);', 'atomic_store(&s_stop_preprocess,!pair_live);')
    text = edit(text, r'stop_set_before_worker\":true', r'stop_set_before_worker\":%s')
    marker = 'diag_input_slots,offered_sha,(unsigned long long)atomic_load'
    text = edit(text, marker, 'diag_input_slots,offered_sha,pair_live?"false":"true",(unsigned long long)atomic_load')
    marker = ' if(argc==1)return diag_windows_supervise();'
    text = edit(text, marker, '''
 if(argc==2 && !strcmp(argv[1],"--live1024")) {
   pair_live=1; return diag_windows_supervise_backlog(1024u);
 }
 if(argc==2 && (!strcmp(argv[1],"--live1024-ready") || !strcmp(argv[1],"--live1024-missing"))) {
   pair_live=1; diag_input_slots=1024u; diag_missing_ir=!strcmp(argv[1],"--live1024-missing");
   return diag_worker16();
 }
''' + marker)
    p.write_text(text, encoding='utf-8')


def one(records, kind):
    rows = [x for x in records if x['kind'] == kind]
    checked(len(rows) == 1, kind)
    return rows[0]


def measure(exe_dir, work):
    work.mkdir(exist_ok=False)
    report = work / 'paired.jsonl'
    for index, variant in enumerate('ABBAABBA' * 2 + 'ABBA'):
        # Four pairs per mode, then two additional 8192-slot stop pairs.
        slots = 1024 if index < 16 else 8192
        live = slots == 1024 and index % 8 in (0, 1, 6, 7)
        exe = exe_dir / ('test_bus_pair_' + variant + '.exe')
        case = work / str(index)
        case.mkdir()
        result = subprocess.run([exe, '--live1024' if live else f'--backlog{slots}'],
                                capture_output=True, cwd=case, timeout=98)
        checked(result.returncode == 0 and not result.stderr, 'bounded pair failed: ' + str(result.returncode))
        rows = [json.loads(s) for s in result.stdout.splitlines()]
        checked(len(rows) == 2, 'parent count')
        for profile, row in zip(('ready', 'missing'), rows):
            checked(row['profile'] == profile and row['accepted'] and row['job_natural_zero'] and
                    row['cleanup_verified'] and row['child_exit_code'] == 0 and not row['termination_attempted'],
                    'unconfirmed worker')
            raw = (case / (f'pipeline-stop-{slots}-' + profile) / 'worker.stdout.log').read_bytes()
            records = [json.loads(s) for s in raw.splitlines()]
            p = one(records, 'pair_producer')
            d = one(records, 'pipeline_diag_drain_end')
            c = one(records, 'pipeline_diag_backlog_cost')
            e = one(records, 'pipeline_diag_evidence_stop')
            checked(d['stop_set_before_worker'] is not live and d['completed_slots'] == slots
                    and d['real_ir_ready'] == (profile == 'ready') and d['real_sqlite']
                    and d['necessary_source_bytes_unchanged'] and not d['network_transport_initialized']
                    and not d['actions_observed'] and c['thread_cpu_known'] and not c['cpu_counter_regressed']
                    and not any(e[k] for k in ('shutdown_timeouts','terminal_unhealthy','slots_used')),
                    'invalid worker')
            stage = {s['stage']:s for s in records if s['kind'] == 'pipeline_diag_stage'}
            checked(stage[1]['calls'] == slots and len(stage) == 39 and p['events'] == 32768, 'coverage')
            receipt = dict(index=index, variant=variant, revision=REVISIONS[variant], live=live, ir=profile,
                           slots=d['completed_slots'], ns=d['elapsed_ns'], producer_ns=p['push_ns'],
                           checksum=p['checksum'], producer_count=p['events'], syncs=d['vfs_syncs'],
                           cpu_100ns=c['thread_user_100ns']+c['thread_kernel_100ns'],
                           polls=stage[25]['calls'], poll_ns=stage[25]['inclusive_total_ns'],
                           ready_record_ns=stage[32]['inclusive_total_ns'], worker_sha256=hashlib.sha256(raw).hexdigest())
            with report.open('a',encoding='ascii') as f:
                f.write(json.dumps(receipt, sort_keys=True)+'\n')
            print('bus-pair', index, variant, live, profile, receipt['ns'], receipt['polls'], flush=True)
    checked(len({json.loads(s)['checksum'] for s in report.read_text().splitlines()}) == 1, 'producer drift')


if __name__ == '__main__':
    if sys.argv[1] == 'generate':
        generate(Path(sys.argv[2]).resolve(), sys.argv[3])
    elif sys.argv[1] == 'measure':
        measure(Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve())
    else:
        raise SystemExit('expected generate or measure')
