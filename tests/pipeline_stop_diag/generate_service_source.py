"""Generate an opt-in real-Service pipeline/cache diagnostic; never edit product source.

Use: generate_service_source.py AGENT_SOURCE_ROOT OUTPUT_DIRECTORY
The source is read once as raw UTF-8 and every output is written as bytes, so
Windows newline conversion cannot invalidate the recorded inverse/hash proof.
"""
from pathlib import Path
import re, json, hashlib, sys
if len(sys.argv) != 3:
    raise SystemExit('usage: generate_service_source.py AGENT_SOURCE_ROOT OUTPUT_DIRECTORY')
template_base = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
output = Path(sys.argv[2]).resolve()
# This temporary mapping is reviewed only for the fixed 755 source. A matching
# call count is not a source closure: reject any other edit, including outside
# the instrumented bodies, before creating output. LF/CRLF are the sole allowed
# representation difference; all inverse proofs below still use the raw bytes.
reviewed_source_commit = '141e9d53b3673a730cc8fd7b579b762639f8d42b'
reviewed_sources = {
 'src/preprocess/preprocess_pipeline.c':'f986bd07585e320d8bcdc601073e8c40d39dc50d32b78d33e2f5fb0b7565ae26',
 'src/storage/local_evidence_cache.c':'e537355933c668736cf47c5e70aeb08efe1d506035716fbf74d1e469d0a85b7e'}
source = root/'src/preprocess/preprocess_pipeline.c'
cache_source = root/'src/storage/local_evidence_cache.c'
raw = source.read_bytes()
cache_raw = cache_source.read_bytes()
for relative, content in zip(reviewed_sources, (raw, cache_raw)):
 normalized = content.replace(b'\r\n', b'\n')
 assert b'\r' not in normalized, 'unsupported bare CR: '+relative
 assert b'\r\n' not in content or content.count(b'\n') == content.count(b'\r\n'), 'unsupported mixed line endings: '+relative
 observed = hashlib.sha256(normalized).hexdigest()
 if observed != reviewed_sources[relative]:
  raise SystemExit('unreviewed service diagnostic source: '+relative+
                   '; expected LF SHA256 '+reviewed_sources[relative]+'; observed '+observed+
                   '; review the complete source and call inventory before changing this gate')
s = raw.decode('utf-8')
source_newline = '\r\n' if '\r\n' in s else '\n'
assert '\r' not in s.replace('\r\n', ''), 'unsupported bare carriage return in source'
assert not ('\r\n' in s and s.count('\n') != s.count('\r\n')), 'unsupported mixed source line endings'
def source_marker(text):
    return text.replace('\n', source_newline)
output.mkdir(parents=True, exist_ok=True)
# String/comment masking leaves every source byte offset and newline in place.
def mask_c(text):
 return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',lambda m:''.join('\n' if c=='\n' else ' ' for c in m[0]),text,flags=re.S)
masked=mask_c(s)
functions=[]
for m in re.finditer(r'(?m)^static\s+[A-Za-z_][A-Za-z0-9_ \t*]*?\b([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{',masked):
 name=m[1]
 if name=='preprocess_main':continue # Its #ifdef alternative headers share one body.
 opened=m.end()-1;depth=1;i=opened+1
 while depth:
  depth+=(masked[i]=='{')-(masked[i]=='}');i+=1
 functions.append({'name':name,'start':m.start(),'open':opened,'end':i,'calls':[]})
mapping={}
def add(stage,kind,names):
 for name in names.split():assert name not in mapping;mapping[name]=(stage,kind)
add(1,'VOID','edr_behavior_from_slot')
add(2,'VOID','enrich_process_integrity_context')
add(2,'INT','p0_bind_process_generation p0_bind_file_read_cached_generation edr_process_generation_query_live edr_process_generation_validate_live edr_process_parent_pid_query_live')
add(3,'INT','enrich_process_token_identity')
add(4,'VOID','edr_local_evidence_cache_observe_process edr_local_evidence_cache_enrich_behavior edr_local_evidence_cache_resolve_commands')
add(4,'INT','edr_local_evidence_cache_save_command_fact edr_local_evidence_cache_pmfe_apply_scope edr_local_evidence_cache_is_candidate edr_local_evidence_cache_pmfe_result_pending')
add(5,'INT','apply_process_evidence edr_process_evidence_request edr_process_evidence_pending_take edr_process_evidence_pending_add edr_process_evidence_poll')
add(5,'VOID','apply_process_evidence_result')
add(6,'INT','p0_process_collector_evidence_gate p0_process_evidence_candidate p0_process_create_candidate edr_p0_rule_try_emit_status edr_p0_rule_try_emit_with_command_facts_status edr_p0_rule_try_emit edr_p0_rule_emit_ruleset_evaluation_gate edr_p0_rule_emit_pre_evaluation_gate edr_p0_rule_emit_collector_evidence_gate edr_p0_rule_ir_evaluate_record edr_p0_rule_ir_br_matches_any edr_p0_rule_ir_file_read_path_may_match edr_p0_rule_ir_process_create_command_pending')
add(6,'VOID','edr_p0_rule_ir_evaluation_free')
add(7,'VOID','edr_correlation_evaluate edr_net_fanout_on_event')
add(8,'VOID','process_one_record process_enriched_record process_ready_record edr_local_evidence_cache_record_behavior edr_detection_decision_evaluate_after_p0')
add(8,'INT','edr_preprocess_admit_telemetry')
changes=[]
for name,(stage,kind) in mapping.items():
 for m in re.finditer(r'\b'+name+r'\s*\(',masked):
  owner=next((f for f in functions if f['open']<m.start()<f['end']),None)
  if owner is None:continue
  depth=1;i=m.end()
  while depth:
   depth+=(masked[i]=='(')-(masked[i]==')');i+=1
  index=len(owner['calls']);prior=f'substage_previous[{index}]';old=s[m.start():i]
  c={'start':m.start(),'end':i,'old':old,'previous':prior,'stage':stage,'kind':kind,'owner':owner['name'],'line':s.count('\n',0,m.start())+1}
  owner['calls'].append(c);changes.append(c)
changes.sort(key=lambda c:c['start']);assert all(a['end']<=c['start'] for a,c in zip(changes,changes[1:]))
assert len(changes) == 79, 'review fixed pipeline IDs 1..79 before changing probes'
for callsite_id,c in enumerate(changes,1):
 c['callsite_id']=callsite_id
 c['new']=f"PREPROCESS_SUBSTAGE_{c['kind']}({c['stage']}u, {callsite_id}u, {c['previous']}, {c['old']})"
insertions=[]
for f in functions:
 if f['calls']:
  text='\n  /* Each callsite owns its previous frontiers on this worker stack. */\n  uint64_t substage_previous['+str(len(f['calls']))+'];'
  changes.append({'start':f['open']+1,'end':f['open']+1,'old':'','new':text,'declaration':True,'owner':f['name']});insertions.append(text)
changed=s
for c in sorted(changes,key=lambda c:c['start'],reverse=True):changed=changed[:c['start']]+c['new']+changed[c['end']:]
header=(template_base/'service_substage_frontier.inc').read_bytes().decode('utf-8')
needle=source_marker('static atomic_uint s_worker_phase;');assert changed.count(needle)==1;changed=changed.replace(needle,needle+'\n'+header)
old='static void process_one_slot(const EdrEventSlot *slot) {';new='static void process_one_slot_impl(const EdrEventSlot *slot) {';assert changed.count(old)==1;changed=changed.replace(old,new)
wrapper='''/* Preserve every early-return path in the slot body, and clear its frontier
 * only after that exact invocation returns. No stop or dispatch rule changes. */
static void process_one_slot(const EdrEventSlot *slot) {
  preprocess_substage_clear();
  process_one_slot_impl(slot);
  preprocess_substage_clear();
}

'''
needle=source_marker('#ifdef _WIN32\nstatic DWORD WINAPI preprocess_main(void *arg) {');assert changed.count(needle)==1;changed=changed.replace(needle,wrapper+needle)
entry='#ifdef _WIN32\n  preprocess_substage_worker_enter();\n#endif\n'
needle=source_marker('  (void)arg;\n  for (;;) {');assert changed.count(needle)==1;changed=changed.replace(needle,entry+needle)
exit_hook='  preprocess_substage_worker_exit();\n'
needle=source_marker('  atomic_store(&s_preprocess_exited, 1);\n  return 0;');assert changed.count(needle)==1;changed=changed.replace(needle,exit_hook+needle)
wait_original=source_marker('    const DWORD wait_result = WaitForSingleObject(s_thread, 60000);')
wait_generated='''    PreprocessJoinSamples join_samples;
    ServiceCostSnapshot cost_before, cost_after;
    DWORD sampled_wait_error;
    service_cost_snapshot(&cost_before);
    const DWORD wait_result = preprocess_join_sampled_wait(s_thread, &sampled_wait_error, &join_samples);
    service_cost_snapshot(&cost_after);
    service_cost_print(&cost_before, &cost_after);
    preprocess_join_samples_print(&join_samples);'''
assert changed.count(wait_original)==1;changed=changed.replace(wait_original,wait_generated)
error_original='const DWORD wait_error = wait_result == WAIT_FAILED ? GetLastError() : 0u;'
error_generated='const DWORD wait_error = sampled_wait_error;'
assert changed.count(error_original)==1;changed=changed.replace(error_original,error_generated)
before='  const unsigned substage_before = atomic_load_explicit(&s_worker_substage, memory_order_relaxed);\n'
needle=source_marker('  const unsigned phase_before = atomic_load_explicit(&s_worker_phase, memory_order_relaxed);\n');assert changed.count(needle)==1;changed=changed.replace(needle,needle+before)
after='      const unsigned substage_after = atomic_load_explicit(&s_worker_substage, memory_order_relaxed);\n'
needle='      '+error_generated+source_newline;assert changed.count(needle)==1;changed=changed.replace(needle,needle+after)
log='''      /* Separate versioned closed-set projection; old join/queue lines stay exact. */
      fprintf(stderr, "[preprocess] worker substage diagnostic version=1 substage_before=%u substage_after=%u\\n",
              substage_before, substage_after);
'''
needle=source_marker('      /* Diagnostic reads only: busy bus snapshots are unknown, PMFE queue\n');assert changed.count(needle)==1;changed=changed.replace(needle,log+needle)
# Prove all wrapped calls can be stripped to the original byte-exact source.
restored=changed.replace(log,'',1).replace(before,'',1).replace(after,'',1).replace(wrapper,'',1).replace(new,old,1).replace('\n'+header,'',1)
restored=restored.replace(entry,'',1).replace(exit_hook,'',1).replace(wait_generated,wait_original,1).replace(error_generated,error_original,1)
for text in insertions:assert text in restored;restored=restored.replace(text,'',1)
for c in reversed(sorted((c for c in changes if not c.get('declaration')),key=lambda c:c['start'])):
 assert c['new'] in restored;restored=restored.replace(c['new'],c['old'],1)
assert restored==s

encoded = changed.encode('utf-8')
reversed_raw = restored.encode('utf-8')
assert reversed_raw == raw
assert source.read_bytes() == raw, 'pipeline source changed during generation'
target = output/'pipeline.service.instrumented.c'
target.write_bytes(encoded)
actual = target.read_bytes()
assert actual == encoded
manifest = {
    'schema': 'edr.test.service-substage-source.v2',
    'source': str(source), 'output': str(target),
    'source_sha256': hashlib.sha256(raw).hexdigest(),
    'generated_sha256': hashlib.sha256(actual).hexdigest(),
    'reversed_sha256': hashlib.sha256(reversed_raw).hexdigest(),
    'inverse_raw_exact': reversed_raw == raw,
    'generator_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
    'template_sha256': hashlib.sha256((template_base/'service_substage_frontier.inc').read_bytes()).hexdigest(),
    'closed_set': {'0':'unknown','1':'decode','2':'generation','3':'token',
                   '4':'cache','5':'evidence','6':'P0','7':'correlation','8':'record'},
    'callsite_inventory': {'unknown':0,'count':79,'order':'ascending raw decoded source offset',
                          'phase_bins':13,'callsite_bins':138},
    'join_sampling': {'version':4,'interval_ms':10,'sample_cap':6001,'absolute_deadline_ns':60000000000,
                      'clock_owner':'stop observer only','new_threads':0,
                      'deadline_boundary':'post-wait now >= deadline returns WAIT_TIMEOUT; WAIT_FAILED preserves original error',
                      'line_prefix':'[preprocess] worker join samples version=4',
                      'writer_gate':'preprocess_main registered Windows thread ID'},
    'changes': [c for c in changes if not c.get('declaration')],
    'local_previous_arrays': [{'owner': f['name'], 'size':len(f['calls'])}
                              for f in functions if f['calls']],
    'raw_reversal': {'remove_header': '\n'+header, 'remove_wrapper':wrapper,
                     'rename_header_from':new, 'rename_header_to':old,
                     'remove_local_declarations':insertions,
                     'remove_observer_before':before,'remove_observer_after':after,
                     'remove_timeout_log':log,'remove_worker_entry':entry,'remove_worker_exit':exit_hook,
                     'wait_generated':wait_generated,'wait_original':wait_original,
                     'error_generated':error_generated,'error_original':error_original},
    'offset_unit': 'Python Unicode code point in exact decoded source, not UTF-8 byte offset',
    'limitations': ['only for EXCLUDE_FROM_ALL diagnostic target; not a release source',
                    'independent relaxed frontier loads, not atomic stack or timing',
                    'business calls and timeout unchanged; observer uses bounded sampling waits',
                    'frontier writes require the registered preprocess worker thread',
                    'only a normal slot-body return guarantees the wrapper clears zero',
                    'nominal wait samples, not exact durations or an atomic phase/callsite stack',
                    'observer scheduling after the deadline can conservatively reject an earlier worker exit',
                    'unwrapped external calls retain their nearest wrapped caller ID',
                    'non-Windows generated code does not publish Windows callsite frontiers']}
# The second owner is generated independently. Only this public void body is
# renamed; the original ABI wrapper restores every return/goto through one scope.
cache_text = cache_raw.decode('utf-8')
assert '\r' not in cache_text.replace('\r\n', ''), 'unsupported cache bare CR'
assert not ('\r\n' in cache_text and cache_text.count('\n') != cache_text.count('\r\n')), 'unsupported mixed cache line endings'
cache_masked = mask_c(cache_text)
cache_old_header = 'void edr_local_evidence_cache_record_behavior(const EdrBehaviorRecord *r) {'
cache_new_header = 'static void service_diag_record_behavior_impl(const EdrBehaviorRecord *r) {'
assert cache_text.count(cache_old_header) == 1
cache_start = cache_text.index(cache_old_header)
cache_open = cache_start + len(cache_old_header) - 1
cache_depth, cache_end = 1, cache_open + 1
while cache_depth:
 cache_depth += (cache_masked[cache_end] == '{') - (cache_masked[cache_end] == '}');cache_end += 1
cache_mapping = {}
def cache_add(kind, semantic, names):
 for name in names.split():
  assert name not in cache_mapping
  cache_mapping[name] = (kind, semantic)
cache_add('VOID', 'lock_acquire', 'evidence_cache_lock')
cache_add('VOID', 'lock_release', 'evidence_cache_unlock')
cache_add('INT', 'value_classify', 'evidence_should_store_record evidence_is_low_value_file_noise candidate_dedupe_reuse evidence_cache_pressure_active')
cache_add('U32', 'context_match', 'context_window_matches context_before_count')
cache_add('INT', 'ordinary_coalesce', 'ordinary_aggregate_should_coalesce')
cache_add('VOID', 'hot_ring_copy', 'context_ring_capture ring_record')
cache_add('VOID', 'metric_or_failure_may_flush_sql', 'record_metric_drop record_persistence_failure')
cache_add('INT', 'candidate_lookup_or_budget_may_maintain', 'sqlite_candidate_exists sqlite_size_budget_allow_mode')
cache_add('INT', 'candidate_transaction', 'sqlite_record_candidate')
cache_add('VOID', 'candidate_post_commit', 'promote_context_before_window mark_context_window candidate_dedupe_admit')
cache_add('INT', 'context_prepare_budget_transaction', 'sqlite_record_budgeted_context_artifacts')
cache_changes = []
for name, (kind, semantic) in cache_mapping.items():
 for m in re.finditer(r'\b'+name+r'\s*\(', cache_masked):
  if not cache_open < m.start() < cache_end: continue
  depth, end = 1, m.end()
  while depth:
   depth += (cache_masked[end] == '(') - (cache_masked[end] == ')');end += 1
  cache_changes.append({'start':m.start(), 'end':end, 'old':cache_text[m.start():end],
                        'kind':kind, 'semantic':semantic, 'owner':'edr_local_evidence_cache_record_behavior',
                        'line':cache_text.count('\n', 0, m.start())+1})
cache_changes.sort(key=lambda c:c['start'])
# Explicit semantic IDs, NOT 81 + physical offset. The 9169292 inventory had
# 44 expressions. 755 moves 84 after 98, extends 86/102's arguments, replaces
# direct 103 by an envelope-only helper, and removes 106. Never recycle holes.
cache_direct_review = [
 (81, 'evidence_cache_lock()'),
 (82, 'evidence_should_store_record(r)'),
 (83, 'evidence_is_low_value_file_noise(r)'),
 (85, 'context_window_matches(r, ts, context_candidate_ids, EDR_EVIDENCE_CONTEXT_WINDOWS)'),
 (86, 'context_before_count(r, ts, post_until_ns, &activation_gap)'),
 (87, 'record_metric_drop(r, ts, EDR_EVIDENCE_POLICY_FILTERED)'),
 (88, 'evidence_cache_pressure_active()'),
 (89, 'record_metric_drop(r, ts, EDR_EVIDENCE_PRESSURE_SKIPPED)'),
 (90, 'ordinary_aggregate_should_coalesce(r, ts)'),
 (91, 'record_metric_drop(r, ts, EDR_EVIDENCE_COALESCED)'),
 (92, 'context_ring_capture(r)'),
 (93, 'record_metric_drop(r, ts, EDR_EVIDENCE_HOT_RING_ONLY)'),
 (94, 'record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_NO_DATABASE)'),
 (95, 'context_ring_capture(r)'),
 (96, 'sqlite_candidate_exists(candidate_id)'),
 (97, 'record_persistence_failure(r, ts, 1, s_persistence_failure)'),
 (98, 'context_ring_capture(r)'),
 (84, 'candidate_dedupe_reuse(r, ts, candidate_id, sizeof(candidate_id))'),
 (99, 'sqlite_size_budget_allow_mode(!candidate_existing)'),
 (100, 'record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_CAPACITY)'),
 (101, 'context_ring_capture(r)'),
 (102, 'sqlite_record_candidate(r, candidate_id, pre_count, post_until_ns, activation_gap, NULL)'),
 (104, 'context_ring_capture(r)'),
 (105, 'promote_context_before_window(r, ts)'),
 (107, 'candidate_dedupe_admit(r, ts, candidate_id)'),
 (108, 'context_ring_capture(r)'),
 (109, 'ring_record(r)'),
 (110, 'sqlite_record_budgeted_context_artifacts( r, context_candidate_ids, context_candidate_count, ts, context_write_class, &context_artifacts_written)'),
 (111, 'record_persistence_failure(r, ts, 0, s_persistence_failure)'),
 (112, 'context_ring_capture(r)'),
 (113, 'ring_record(r)'),
 (114, 'sqlite_record_budgeted_context_artifacts( r, context_candidate_ids, context_candidate_count, ts, context_write_class, &context_artifacts_written)'),
 (115, 'record_persistence_failure(r, ts, 0, s_persistence_failure)'),
 (116, 'record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_NO_DATABASE)'),
 (117, 'context_ring_capture(r)'),
 (118, 'ring_record(r)'),
 (119, 'record_persistence_failure(r, ts, 1, EDR_EVIDENCE_FAILURE_NO_DATABASE)'),
 (120, 'context_ring_capture(r)'),
 (121, 'record_persistence_failure(r, ts, 0, EDR_EVIDENCE_FAILURE_NO_DATABASE)'),
 (122, 'context_ring_capture(r)'),
 (123, 'ring_record(r)'),
 (124, 'evidence_cache_unlock()')]
retired_cache_calls = {
 103:'record_persistence_failure(r, ts, 1, s_persistence_failure)',
 106:'mark_context_window(r, post_until_ns, candidate_id)'}
# These are real direct expressions too. They deliberately inherit envelope80,
# not a recycled old ID or an invented measurement. Keep every occurrence, in
# source order, including new owner filtering and the failure-preserving helper.
cache_envelope_review = [
 'record_time_ns(r)',
 'candidate_id_for(r, candidate_id, sizeof(candidate_id))',
 'candidate_id_for(r, candidate_id, sizeof(candidate_id))',
 'context_exclude_trigger_owner( context_candidate_ids, context_candidate_count, candidate_id)',
 'evidence_context_write_class(r)',
 'context_window_until(ts)',
 'engine_from_context(r->detection_context)',
 'copy_s(s_status.last_engine, sizeof(s_status.last_engine), eng)',
 'context_exclude_trigger_owner( context_candidate_ids, context_candidate_count, candidate_id)',
 'record_candidate_write_failure(r, ts, candidate_result)',
 'edr_validation_trace_event(r, "local_retention", "candidate_committed")',
 'edr_validation_trace_event(r, "local_retention", "context_committed")',
 'edr_validation_trace_event(r, "local_retention", "context_committed")']
normalize_call = lambda text: re.sub(r'\s+', ' ', text)
assert len(cache_changes) == len(cache_direct_review) == 42, 'review the fixed direct-call cache inventory'
assert [normalize_call(c['old']) for c in cache_changes] == [text for _,text in cache_direct_review], 'cache direct expression/order changed'
assert sorted(site for site,_ in cache_direct_review) == [site for site in range(81,125) if site not in retired_cache_calls]
assert all(a['end'] <= c['start'] for a,c in zip(cache_changes, cache_changes[1:]))
for index,(c,(site,_)) in enumerate(zip(cache_changes, cache_direct_review)):
 assert site < 125, 'fixed direct namespace exhausted; stop instead of growing it'
 c.update(callsite_id=site, stage=8, previous=f'cache_previous[{index}]')
 c['new'] = f"SERVICE_CACHE_{c['kind']}({site}u, {c['previous']}, {c['old']})"
# Exhaustive expression closure, independent of the eligible-name selector:
# control keywords/preprocessor defined/sizeof are not runtime function calls.
cache_direct_coverage = []
wrapped_by_offset = {c['start']:c for c in cache_changes}
for match in re.finditer(r'\b([A-Za-z_]\w*)\s*\(', cache_masked):
 if not cache_open < match.start() < cache_end: continue
 if match[1] in {'if','else','for','while','switch','return','sizeof','defined','_Alignof'}: continue
 depth, end = 1, match.end()
 while depth:
  depth += (cache_masked[end] == '(') - (cache_masked[end] == ')');end += 1
 wrapped = wrapped_by_offset.get(match.start())
 cache_direct_coverage.append({'start':match.start(), 'end':end,
     'old':cache_text[match.start():end], 'line':cache_text.count('\n',0,match.start())+1,
     'callsite_id':wrapped['callsite_id'] if wrapped else 80, 'transformed':wrapped is not None})
assert len(cache_direct_coverage) == 55, 'review every direct runtime cache expression'
assert [c['start'] for c in cache_direct_coverage if c['transformed']] == [c['start'] for c in cache_changes]
assert [normalize_call(c['old']) for c in cache_direct_coverage if not c['transformed']] == cache_envelope_review, 'unreviewed envelope-only cache call'
cache_declaration = '\n  uint64_t cache_previous[42];'
# Derive only the diagnostic provider from the existing checked cache clock
# owner. The original business clock definition/calls remain byte-identical.
clock_begin = cache_text.index('static uint64_t evidence_cache_clock_ns(void) {')
clock_end = clock_begin + re.search(r'\r?\n}', cache_text[clock_begin:]).end()
clock_original = cache_text[clock_begin:clock_end]
clock_adapter = clock_original.replace('static uint64_t evidence_cache_clock_ns', 'uint64_t service_diag_cache_clock_ns', 1)
clock_return = '''  return (uint64_t)(((long double)counter.QuadPart * 1000000000.0L) /
                    (long double)frequency.QuadPart);'''
clock_return = clock_return.replace('\n', '\r\n') if '\r\n' in clock_original else clock_return
assert clock_adapter.count(clock_return) == 1
clock_checked_return = '''  /* Checked integer conversion, diagnostic only. No saturating/fallback
   * timestamp that could silently hide a long call. Zero is invalid. */
  const uint64_t hz = (uint64_t)frequency.QuadPart;
  const uint64_t ticks = (uint64_t)counter.QuadPart;
  const uint64_t seconds = ticks / hz, remainder = ticks % hz;
  if (seconds > UINT64_MAX / UINT64_C(1000000000) ||
      remainder > UINT64_MAX / UINT64_C(1000000000)) return 0u;
  const uint64_t base = seconds * UINT64_C(1000000000);
  const uint64_t fraction = remainder * UINT64_C(1000000000) / hz;
  if (UINT64_MAX - base < fraction) return 0u;
  return base + fraction;'''
clock_adapter = clock_adapter.replace(clock_return, clock_checked_return, 1)
# This target is Windows-only. Do not add a second backend or fallback.
clock_adapter = clock_adapter[:clock_adapter.index('#else')] + '#else\n  return 0u;\n#endif\n}'
clock_adapter = '\n/* Diagnostic checked entry derived from evidence_cache_clock_ns; business owner unchanged. */\n'+clock_adapter+'\n'
cache_bridge = clock_adapter + '''/* Test-only cross-TU bridge: the pipeline owns the sole frontier state. */
extern uint64_t preprocess_substage_enter(unsigned substage, unsigned callsite);
extern void preprocess_substage_leave(uint64_t previous);
static int service_cache_int_leave(uint64_t previous, int result) {
  preprocess_substage_leave(previous); return result;
}
static uint32_t service_cache_u32_leave(uint64_t previous, uint32_t result) {
  preprocess_substage_leave(previous); return result;
}
#define SERVICE_CACHE_VOID(site, previous, call) \\
  ((previous) = preprocess_substage_enter(8u, site), (call), preprocess_substage_leave(previous))
#define SERVICE_CACHE_INT(site, previous, call) \\
  ((previous) = preprocess_substage_enter(8u, site), service_cache_int_leave((previous), (call)))
#define SERVICE_CACHE_U32(site, previous, call) \\
  ((previous) = preprocess_substage_enter(8u, site), service_cache_u32_leave((previous), (call)))
'''
cache_wrapper = '''
/* One envelope covers NULL/early returns and every original goto-done path. */
void edr_local_evidence_cache_record_behavior(const EdrBehaviorRecord *r) {
  const uint64_t previous = preprocess_substage_enter(8u, 80u);
  service_diag_record_behavior_impl(r);
  preprocess_substage_leave(previous);
}
'''
# These three function envelopes deliberately cover all invocations, not just
# record_behavior's direct callsites. Their original conditional-compilation
# scope and complete return paths remain inside the renamed implementation.
nested_envelopes = []
for site, name, semantic, arguments in [
 (125, 'sqlite_prepare_context_artifacts', 'context_prepare_reads', 'r, candidate_ids, candidate_count, prepared'),
 (126, 'sqlite_size_budget_allow', 'capacity_admission_may_maintain', ''),
 (127, 'sqlite_record_context_artifacts', 'context_transaction', 'r, candidate_ids, prepared')]:
 matches = list(re.finditer(r'(?m)^static int '+name+r'\s*\([^;{}]*\)\s*\{', cache_masked))
 assert len(matches) == 1, 'nested helper definition must be unique: '+name
 match = matches[0]
 opened, end, depth = match.end()-1, match.end(), 1
 while depth:
  depth += (cache_masked[end] == '{') - (cache_masked[end] == '}');end += 1
 original_header = cache_text[match.start():match.end()]
 generated_header = original_header.replace(name, 'service_diag_'+name+'_impl', 1)
 wrapper = ('\n/* Nested helper envelope; every original return restores its caller. */\n'+
            original_header+'\n'+
            f'  const uint64_t previous = preprocess_substage_enter(8u, {site}u);\n'+
            f'  const int result = service_diag_{name}_impl({arguments});\n'+
            '  preprocess_substage_leave(previous);\n  return result;\n}\n')
 nested_envelopes.append({'callsite_id':site, 'name':name, 'owner':name, 'kind':'INT',
                          'semantic':semantic, 'line':cache_text.count('\n',0,match.start())+1,
                          'start':match.start(), 'end':end, 'header_end':match.end(),
                          'original_header':original_header, 'generated_header':generated_header,
                          'wrapper':wrapper, 'arguments':arguments})
# Split only existing transaction call expressions into seven fixed categories.
# Category IDs can recur; each literal call owns its own previous stack value.
transaction_owner = next(c for c in nested_envelopes if c['callsite_id'] == 127)
transaction_open = transaction_owner['header_end'] - 1
transaction_end = transaction_owner['end']
owner_begin = cache_text.index('  sqlite3_stmt *owner = NULL;', transaction_open, transaction_end)
fact_begin = cache_text.index('  if (prepared->fact_insert) {', owner_begin, transaction_end)
writer_begin = cache_text.index('  EdrContextWriter writer;', fact_begin, transaction_end)
owner_failure_begin = cache_text.index('\nowner_prepare_failed:', writer_begin, transaction_end)
assert cache_text[owner_failure_begin:transaction_end].count('sqlite3_finalize(owner)') == 1
transaction_changes = []
transaction_names = {
 'exec_sql':('INT',128,'begin_immediate'),
 'sqlite3_prepare_v2':('INT',None,'sql'), 'sqlite3_bind_text':('INT',None,'sql'),
 'sqlite3_step':('INT',None,'sql'), 'sqlite3_reset':('INT',None,'sql'),
 'sqlite3_clear_bindings':('INT',None,'sql'), 'sqlite3_finalize':('INT',None,'sql'),
 'bind_text':('VOID',130,'fact_sql'), 'sqlite3_bind_int64':('INT',130,'fact_sql'),
 'edr_context_writer_open':('INT',131,'writer_open_prepare'),
 'edr_context_writer_put':('INT',132,'writer_put_refs'),
 'edr_context_writer_close':('VOID',133,'writer_close_finalize'),
 'sqlite_commit_candidate_transaction':('INT',134,'commit_may_autocheckpoint')}
for name,(kind,site,semantic) in transaction_names.items():
 for match in re.finditer(r'\b'+name+r'\s*\(', cache_masked):
  if not transaction_open < match.start() < transaction_end: continue
  depth, end = 1, match.end()
  while depth:
   depth += (cache_masked[end] == '(') - (cache_masked[end] == ')');end += 1
  if site is None:
   if owner_failure_begin <= match.start() < transaction_end:
    assert name == 'sqlite3_finalize' and cache_text[match.start():end] == 'sqlite3_finalize(owner)', 'unreviewed owner failure-tail SQL expression'
    actual_site, actual_semantic = 129, 'retained_owner_sql'
   else:
    assert owner_begin <= match.start() < writer_begin
    actual_site = 129 if match.start() < fact_begin else 130
    actual_semantic = 'retained_owner_sql' if actual_site == 129 else 'fact_sql'
  else:
   actual_site, actual_semantic = site, semantic
  old = cache_text[match.start():end]
  if actual_site == 128: assert old == 'exec_sql("BEGIN IMMEDIATE;")'
  transaction_changes.append({'start':match.start(),'end':end,'old':old,'kind':kind,
      'semantic':actual_semantic,'owner':'sqlite_record_context_artifacts',
      'line':cache_text.count('\n',0,match.start())+1,'callsite_id':actual_site,'stage':8})
transaction_changes.sort(key=lambda c:c['start'])
assert len(transaction_changes) == 27
assert all(a['end'] <= c['start'] for a,c in zip(transaction_changes,transaction_changes[1:]))
assert {site:sum(c['callsite_id']==site for c in transaction_changes) for site in range(128,135)} == {128:1,129:11,130:10,131:1,132:1,133:2,134:1}
for index,c in enumerate(transaction_changes):
 c['previous'] = f'transaction_previous[{index}]'
 c['new'] = (f"SERVICE_SITE_COST_INT(132u, {c['previous']}, transaction_cost_start, {c['old']})"
             if c['callsite_id'] == 132 else
             f"SERVICE_TRANSACTION_{c['kind']}({c['callsite_id']}u, {c['previous']}, {c['old']})")
transaction_declaration = '\n  uint64_t transaction_previous[27];\n  uint64_t transaction_cost_start;'
transaction_bridge = '''
/* Existing int-leave implementation is below; this exact prototype remains
 * in the original SQLite branch. No new frontier state or function body. */
static int service_cache_int_leave(uint64_t previous, int result);
extern uint64_t preprocess_site_cost_begin(unsigned site);
extern int preprocess_site_cost_leave(unsigned site, uint64_t started, int result);
#define SERVICE_SITE_COST_INT(site, previous, started, call) \\
  ((previous) = preprocess_substage_enter(8u, site), (started) = preprocess_site_cost_begin(site), \\
   service_cache_int_leave((previous), preprocess_site_cost_leave(site, (started), (call))))
#define SERVICE_TRANSACTION_VOID(site, previous, call) \\
  ((previous) = preprocess_substage_enter(8u, site), (call), preprocess_substage_leave(previous))
#define SERVICE_TRANSACTION_INT(site, previous, call) \\
  ((previous) = preprocess_substage_enter(8u, site), service_cache_int_leave((previous), (call)))
'''
# Wrap the original WAL callback, not a replacement VFS or checkpoint policy.
wal_name = 'sqlite_guarded_autocheckpoint'
wal_matches = list(re.finditer(r'(?m)^static int '+wal_name+r'\s*\([^;{}]*\)\s*\{', cache_masked))
assert len(wal_matches) == 1
wal_match = wal_matches[0]
wal_open, wal_end, wal_depth = wal_match.end()-1, wal_match.end(), 1
while wal_depth:
 wal_depth += (cache_masked[wal_end] == '{') - (cache_masked[wal_end] == '}');wal_end += 1
wal_header = cache_text[wal_match.start():wal_match.end()]
wal_generated_header = wal_header.replace(wal_name, 'service_diag_'+wal_name+'_impl', 1)
wal_wrapper = ('\n/* WAL callback envelope restores its caller on every original return. */\n'+
               wal_header+'\n'+
               '  const uint64_t previous = preprocess_substage_enter(8u, 135u);\n'+
               '  const int result = service_diag_sqlite_guarded_autocheckpoint_impl(unused, db, name, pages);\n'+
               '  preprocess_substage_leave(previous);\n  return result;\n}\n')
wal_envelope = {'callsite_id':135, 'name':wal_name, 'owner':wal_name, 'kind':'INT',
                'semantic':'post_commit_wal_callback_all_registered_worker_invocations',
                'line':cache_text.count('\n',0,wal_match.start())+1,
                'start':wal_match.start(), 'end':wal_end, 'header_end':wal_match.end(),
                'original_header':wal_header, 'generated_header':wal_generated_header,
                'wrapper':wal_wrapper, 'arguments':'unused, db, name, pages'}
wal_changes = []
for site,name,semantic in [(136,'sqlite_physical_write_allow','wal_physical_volume_guard'),
                            (137,'sqlite3_wal_checkpoint_v2','wal_passive_checkpoint')]:
 matches = [m for m in re.finditer(r'\b'+name+r'\s*\(', cache_masked)
            if wal_open < m.start() < wal_end]
 assert len(matches) == 1
 match = matches[0];depth,end = 1,match.end()
 while depth:
  depth += (cache_masked[end] == '(') - (cache_masked[end] == ')');end += 1
 index = len(wal_changes)
 old = cache_text[match.start():end]
 previous = f'wal_previous[{index}]'
 wal_changes.append({'start':match.start(),'end':end,'old':old,'kind':'INT',
     'semantic':semantic,'owner':wal_name,'line':cache_text.count('\n',0,match.start())+1,
     'callsite_id':site,'stage':8,'previous':previous,
     'new':(f'SERVICE_SITE_COST_INT(137u, {previous}, wal_cost_start, {old})' if site == 137 else
            f'SERVICE_WAL_INT({site}u, {previous}, {old})')})
assert [c['callsite_id'] for c in sorted(wal_changes,key=lambda c:c['start'])] == [136,137]
wal_declaration = '\n  uint64_t wal_previous[2];\n  uint64_t wal_cost_start;'
# This same bridge must precede the WAL callback and the three older SQLite
# helpers. Macro aliasing reuses the existing typed int-leave implementation.
nested_bridge = ('/* Test-only nested helpers share the pipeline-owned frontier. */\n'
                 'extern uint64_t preprocess_substage_enter(unsigned substage, unsigned callsite);\n'
                 'extern void preprocess_substage_leave(uint64_t previous);\n')
nested_bridge += transaction_bridge
nested_bridge += '#define SERVICE_WAL_INT SERVICE_TRANSACTION_INT\n'
first_nested = min(wal_envelope['start'], min(c['start'] for c in nested_envelopes))
cache_changed = cache_text
cache_edits = cache_changes + [
 {'start':cache_open+1,'end':cache_open+1,'old':'','new':cache_declaration},
 {'start':cache_start,'end':cache_start+len(cache_old_header),'old':cache_old_header,'new':cache_bridge+cache_new_header},
 {'start':cache_end,'end':cache_end,'old':'','new':cache_wrapper}]
cache_edits += transaction_changes + [{'start':transaction_open+1,'end':transaction_open+1,'old':'','new':transaction_declaration}]
cache_edits += wal_changes + [
 {'start':wal_open+1,'end':wal_open+1,'old':'','new':wal_declaration},
 {'start':wal_envelope['start'],'end':wal_envelope['header_end'],'old':wal_header,
  'new':(nested_bridge if wal_envelope['start']==first_nested else '')+wal_generated_header},
 {'start':wal_end,'end':wal_end,'old':'','new':wal_wrapper}]
for c in nested_envelopes:
 cache_edits += [
  {'start':c['start'], 'end':c['header_end'], 'old':c['original_header'],
   'new':(nested_bridge if c['start'] == first_nested else '')+c['generated_header']},
  {'start':c['end'], 'end':c['end'], 'old':'', 'new':c['wrapper']}]
for c in sorted(cache_edits, key=lambda c:c['start'], reverse=True):
 cache_changed = cache_changed[:c['start']] + c['new'] + cache_changed[c['end']:]
cache_restored = cache_changed
assert cache_restored.count(wal_declaration) == 1
cache_restored = cache_restored.replace(wal_declaration, '', 1)
for c in reversed(wal_changes):
 assert cache_restored.count(c['new']) == 1
 cache_restored = cache_restored.replace(c['new'],c['old'],1)
assert cache_restored.count(transaction_declaration) == 1
cache_restored = cache_restored.replace(transaction_declaration, '', 1)
for c in reversed(transaction_changes):
 assert cache_restored.count(c['new']) == 1
 cache_restored = cache_restored.replace(c['new'],c['old'],1)
cache_restored = cache_restored.replace(cache_wrapper, '', 1).replace(cache_bridge+cache_new_header, cache_old_header, 1).replace(cache_declaration, '', 1)
assert cache_restored.count(nested_bridge) == 1
cache_restored = cache_restored.replace(nested_bridge, '', 1)
assert cache_restored.count(wal_wrapper) == cache_restored.count(wal_generated_header) == 1
cache_restored = cache_restored.replace(wal_wrapper,'',1).replace(wal_generated_header,wal_header,1)
for c in nested_envelopes:
 assert cache_restored.count(c['wrapper']) == 1
 cache_restored = cache_restored.replace(c['wrapper'], '', 1)
 assert cache_restored.count(c['generated_header']) == 1
 cache_restored = cache_restored.replace(c['generated_header'], c['original_header'], 1)
for c in reversed(cache_changes):
 assert cache_restored.count(c['new']) == 1
 cache_restored = cache_restored.replace(c['new'], c['old'], 1)
assert cache_restored.encode('utf-8') == cache_raw
assert cache_source.read_bytes() == cache_raw, 'cache source changed during generation'
cache_target = output/'cache.service.instrumented.c'
cache_target.write_bytes(cache_changed.encode('utf-8'))
assert cache_target.read_bytes() == cache_changed.encode('utf-8')
namespace = {'phase_bins':13, 'callsite_bins':138, 'unknown':0,
             'pipeline_range':[1,79], 'cache_envelope':80, 'cache_direct_range':[81,124],
             'cache_nested_range':[125,127], 'cache_transaction_range':[128,134],
             'cache_wal_envelope':135, 'cache_wal_range':[136,137], 'max_assigned_id':137, 'unassigned_range':[],
             'retired_ids':sorted(retired_cache_calls),
             'single_frontier_owner':'generated pipeline registered preprocess worker',
             'sampling_version':4}
manifest['namespace'] = namespace
source_review = {'source_commit':reviewed_source_commit,
                 'normalization':'CRLF to LF only; raw-byte inverse/hash remains authoritative for each invocation',
                 'lf_sha256':reviewed_sources}
manifest['source_inventory_review'] = source_review
historical_cache_review = dict(cache_direct_review)
historical_cache_review.update(retired_cache_calls)
historical_cache_review[86] = 'context_before_count(r, ts)'
historical_cache_review[102] = 'sqlite_record_candidate(r, candidate_id, pre_count, post_until_ns, NULL)'
assert sorted(historical_cache_review) == list(range(81,125))
cache_manifest = {
 'schema':'edr.test.service-cache-source.v2', 'source':str(cache_source), 'output':str(cache_target),
 'source_sha256':hashlib.sha256(cache_raw).hexdigest(),
 'generated_sha256':hashlib.sha256(cache_target.read_bytes()).hexdigest(),
 'reversed_sha256':hashlib.sha256(cache_restored.encode('utf-8')).hexdigest(),
 'inverse_raw_exact':True, 'generator_sha256':manifest['generator_sha256'],
 'template_sha256':manifest['template_sha256'], 'namespace':namespace,
 'source_inventory_review':source_review,
 'direct_call_review':{'historical_source_commit':'9169292100dffd2fde944943f1a797cda3b3ac4d',
     'historical_cache_lf_sha256':'f21536e014e889a917c9fa046f42328ddb957a9d42626a10af3ea7c566a175dc',
     'historical_calls':[{'callsite_id':site,'expression':text} for site,text in sorted(historical_cache_review.items())],
     'retired_calls':[{'callsite_id':site,'expression':text} for site,text in sorted(retired_cache_calls.items())],
     'moved_ids':[84], 'changed_argument_ids':[86,102],
     'coverage':cache_direct_coverage},
 'changes':cache_changes,
 'nested_envelopes':nested_envelopes, 'transaction_changes':transaction_changes,
 'wal_envelope':wal_envelope, 'wal_changes':wal_changes,
 'raw_reversal':{'remove_wrapper':cache_wrapper, 'generated_header':cache_bridge+cache_new_header,
                 'original_header':cache_old_header, 'remove_local_declaration':cache_declaration,
                 'remove_nested_bridge':nested_bridge, 'nested_envelopes':nested_envelopes,
                 'remove_transaction_declaration':transaction_declaration,
                 'remove_wal_declaration':wal_declaration, 'wal_envelope':wal_envelope},
 'offset_unit':manifest['offset_unit'],
 'limitations':['unshipped diagnostic only; production cache source and API unchanged',
                'same pipeline thread gate and state; non-owner calls publish nothing',
                'envelope80 means cache-internal work not covered by a direct-call probe',
                'retired103/106 are never published; 13 reviewed direct calls inherit80, including record_candidate_write_failure',
                'IDs retain boundary labels, not historical helper behavior or timing equivalence;84 moved and86/102 arguments changed',
                'site54 also covers work after record_behavior, including should_emit',
                'metric/failure helpers may flush SQL; budget may run maintenance',
                'context helper includes reads/budget/transaction and exact replay may not write',
                'nested125/126/127 cover preparation/capacity/transaction helpers, not individual SQL or fsync',
                'function envelopes cover every registered-worker call, including record_alert_context; not only site114',
                'one frontier identifies the innermost wrapped helper, not its complete caller stack; do not add nested populations',
                'lock-acquire probe includes existing production lock timing work',
                'nominal samples are not exact time, SQL attribution or additive nested costs',
                'transaction128..134 group direct expressions; rollback/error/clock gaps remain127',
                'multiple owner/fact SQL expressions share category IDs, not unique physical callsite IDs',
                'wal135 covers all registered-worker callback invocations, not a joint subset of134',
                'wal136/137 distinguish the existing physical guard and PASSIVE checkpoint only; not fsync attribution']}
# Private prototype: a single positive cache snapshot at the normal worker tail.
# Keep this delta separate from all existing frontier transformations.
proof_template = (template_base/'service_cache_positive_proof.inc').read_bytes()
proof_append = proof_template.decode('utf-8').replace('@PIPELINE_SOURCE_SHA256@', manifest['source_sha256']).replace('@CACHE_SOURCE_SHA256@', cache_manifest['source_sha256'])
proof_bridge = '#ifdef _WIN32\nextern void service_diag_emit_cache_positive_proof(void);\n#endif\n'
proof_call = '  if (preprocess_substage_is_worker()) service_diag_emit_cache_positive_proof();\n'
pipeline_before_proof = target.read_bytes()
cache_before_proof = cache_target.read_bytes()
proof_pipeline = pipeline_before_proof.decode('utf-8')
proof_anchor = source_marker('#ifdef _WIN32\nstatic DWORD WINAPI preprocess_main(void *arg) {')
assert proof_pipeline.count(proof_anchor) == 1
assert proof_pipeline.count(exit_hook) == 1
proof_pipeline = proof_pipeline.replace(proof_anchor, proof_bridge+proof_anchor, 1).replace(exit_hook, proof_call+exit_hook, 1)
proof_cache = cache_before_proof.decode('utf-8')+proof_append
assert proof_pipeline.replace(proof_bridge, '', 1).replace(proof_call, '', 1).encode('utf-8') == pipeline_before_proof
assert proof_cache.removesuffix(proof_append).encode('utf-8') == cache_before_proof
assert manifest['namespace'] == cache_manifest['namespace'] == namespace
assert namespace['max_assigned_id'] == 137
assert source.read_bytes() == raw and cache_source.read_bytes() == cache_raw
target.write_bytes(proof_pipeline.encode('utf-8'))
cache_target.write_bytes(proof_cache.encode('utf-8'))
manifest['generated_sha256'] = hashlib.sha256(target.read_bytes()).hexdigest()
cache_manifest['generated_sha256'] = hashlib.sha256(cache_target.read_bytes()).hexdigest()
proof_contract = {'schema':'edr.test.service-cache-positive-proof.v1',
                  'template_sha256':hashlib.sha256(proof_template).hexdigest(),
                  'injection':'Windows normal worker tail after final P0 retry/WORKER_EXIT and before unregister/exited',
                  'status_getter_calls_per_tail':1, 'requires_registered_worker':True,
                  'path_binding':'SHA256 of exact bounded status.path UTF8 bytes, excluding NUL; reader matches fixture path',
                  'counter_scope':'process-local successful commit counters, not crash/reopen durability',
                  'observer_get_status_calls':0, 'frontier_namespace_unchanged':True}
manifest['positive_cache_proof'] = dict(proof_contract, remove_bridge=proof_bridge,
    remove_call=proof_call, pre_proof_generated_sha256=hashlib.sha256(pipeline_before_proof).hexdigest(),
    proof_delta_inverse_raw_exact=True)
cache_manifest['positive_cache_proof'] = dict(proof_contract, remove_append=proof_append,
    pre_proof_generated_sha256=hashlib.sha256(cache_before_proof).hexdigest(),
    proof_delta_inverse_raw_exact=True)
assert proof_cache.count(clock_original) == 1, 'business cache clock definition must stay exact'
site_cost_contract = dict(schema='edr.test.service-site-cost.v1', diagnostic_identity='755-site-cost-20261203-unshipped-v1',
    product_source_commit=reviewed_source_commit, previous_qa_commit='201871f287b73f6d094ed5d7f431eda41ee26e10',
    sites=[132,137], unit='nanoseconds', scope=1,
    snapshot_scope='process-lifetime registered-worker cumulative; no reset at registration/stop; snapshots immediately before and after existing sampled join, not SCM STOP window',
    snapshot_tries=3, sequence='seq_cst atomic payload and sequence; odd only during entry/exit accounting, never across call',
    fields=['flags','started','completed','inflight','timed','invalid','total_ns','max_ns',
            'rc0','rc_minus1','rc5','rc6','rc_other','rc_unknown','inflight_age_valid','inflight_age_ns'],
    flags={'1':'counter saturation','2':'duration sum saturation','4':'same-site nesting'},
    clock_owner='diagnostic checked entry derived from cache evidence_cache_clock_ns Windows QPC owner; no business-clock change',
    clock_original_sha256=hashlib.sha256(clock_original.encode()).hexdigest(),
    clock_adapter=clock_adapter, business_clock_exact=True,
    line_prefix='[preprocess] worker site costs version=1 scope=1', max_line_bytes=2048,
    new_threads=0, per_call_logs=0,
    limitations=['totals/max are completed valid calls only; invalid counts and inflight must never be discarded',
                 'carry-in completions include pre-join time; lifetime maxima cannot be subtracted for interval maxima',
                 '137 can nest inside COMMIT and is not device IO; do not add to COMMIT or independent sample buckets'])
manifest['site_cost'] = site_cost_contract
cache_manifest['site_cost'] = site_cost_contract
for filename, proof in [('SERVICE-SOURCE-TRANSFORM-v2.json',manifest),
                        ('SERVICE-CACHE-SOURCE-TRANSFORM-v2.json',cache_manifest)]:
 (output/filename).write_bytes((json.dumps(proof, indent=2)+'\n').encode('utf-8'))
print(json.dumps({'source_count':2,'pipeline_call_transforms':79,'cache_call_transforms':42,
                  'cache_nested_envelopes':3, 'cache_transaction_calls':27,
                  'cache_wal_envelopes':1, 'cache_wal_calls':2,
                  'inverse_raw_exact':True, 'max_assigned_id':137, 'callsite_bins':138,
                  'generated_sha256':manifest['generated_sha256'],
                  'cache_generated_sha256':cache_manifest['generated_sha256']}))
