# Bounded preprocessing stop diagnostic

## Temporary fixed-755 atomic capability measurement

Owner: `client_cache_developer`, with independent `client_cache_architect`
acceptance. The registered `evidence-retention-comparison.yml` manual input
`diagnose_atomic_capability_only` defaults to **false**. False/absent preserves
all comparison matrices, gates and steps. True skips that compare job and runs
only one `windows-11-vs2026-arm` standalone probe job (10-minute outer limit).
All four other diagnosis flags must be false; conflicting flags fail before
compiler initialization. No private P0 checkout, vcpkg installation, Agent build,
SCM, endpoint, retry, release or package is involved. The flag is QA-branch-only;
remove it and these probe files after this one measured toolchain/layout question
has an accepted receipt, or if the experiment is cancelled. Do not merge the
probe mode as a supported product feature.

`diagnose_atomic_capability.ps1` reuses the workflow's unmodified
`Initialize-VSEnvironment.ps1` owner, then additionally requires native ARM64
Windows/PowerShell, Hostarm64/arm64 paths and VCToolsVersion **14.52.37025**.
Nonempty `CL`/`_CL_` arguments are rejected, not cleared. Compilation uses
`/std:c11 /experimental:c11atomics /O2 /Ob2 /MD /DNDEBUG`, with no LTO or
provider substitution. The fixed source at failed baseline `feb93f36` remains
unchanged: the complete LF-normalized `service_substage_frontier.inc` pin is
`65b0930ed080304c0e3f582ccd51f7418cd3e2eaa173112f08f7d31f9ed535d3`.
`atomic_capability.py` accepts only those bytes (LF/CRLF representation allowed),
records raw and normalized hashes/counts and extraction spans, and extracts only
the existing fields/sites definitions, `ServiceCostSite`, two-element static
array and separate sequence declaration. It never extracts the failed guard or
business functions, nor includes `atomic_uint s_service_cost_disabled` among the
35 `atomic_ullong` objects. There is no second maintained layout definition.

The C measurement reports the actual macro, size/alignment, site stride/offsets,
array/sequence layout and all 35 per-object `atomic_is_lock_free` values. Object
addresses are not emitted. Any non-lock-free object prevents **all** data
operations and reports `negative_ineligible`. Otherwise each object receives
one store/load/fetch-or/fetch-add semantic check (default seq_cst, externally
visible noinline wrappers); no thread, spin loop or wait is created by the C
probe. The original `ATOMIC_LLONG_LOCK_FREE == 2` is only a reported condition.
Neither a macro nor an object result establishes the other. Nothing in this
experiment promotes Service eligibility or removes its existing guard.

The same tool paths generate `/Bv`/include identities, preprocessed C, assembly,
object disassembly/symbols and executable imports. The manifest records compiler
path/hash/file version, actual included `stdatomic.h` path/hash, selected SDK and
flags. Historical header bytes were not captured, so matching the compiler
version does **not** independently prove matching historical headers. All
undefined symbols are retained; helper resolution is **unresolved** and actual
implementation locking remains **unknown**, including apparently familiar
helper names. This tool does not crawl CRT code or infer lock behavior from
names. Even macro 2 + 35 true objects + passing semantics remains `unknown`
until generated paths and any helper implementations are independently reviewed.
A negative result is valid measurement evidence, not a failed measurement;
a successful job means **measurement complete**, never "capability passed".

The driver has a 180-second operation-start deadline, <=25 seconds per compiler/
collector tool and 5 seconds for the C program, no retry, <=4 active processes
per Windows Job (created suspended, assigned before resume through bounded
Toolhelp thread lookup), kill-on-close, <=32 work-directory entries, <=1 MiB
captured per stream, <=4 MiB per generated file and <=32 MiB/
15 published files. Stream/file sizes are sampled while running and checked at
completion, not an OS disk quota. First tool/compile/run cause is retained
separately from collector/publication failure. Incomplete, malformed, nonzero,
unknown terminal state and exceeded limits cannot become successful measurement.
`work/` contains local-only objects/executable; the `always()` upload enumerates
only allowed public JSON and necessary source/preprocess/assembly/disassembly/
symbol/import text. No binaries, original environment or credentials are uploaded.

`python -I tests/pipeline_stop_diag/test_atomic_capability.py -v` checks pins,
LF/CRLF, schema/35-object negatives, real process failure/timeout/bounds and the
unchanged default compare block. A real clang host semantic test and public
PowerShell argument/function contracts are explicitly **not** native MSVC
acceptance. Set `ATOMIC_TEST_PWSH` only to an already verified PowerShell runtime
if it is not on PATH. No test downloads or installs tools.

`test_preprocess_stop_boundary` measures the current real preprocessing loop,
P0 emitter, IR loader and SQLite owners. The native comparison workflow builds
this opt-in target explicitly; it is not part of ALL or the release CTest count.
Production sources and shipped binaries are unchanged by this fixture.

The generator wraps calls once, retaining evaluation order and return values,
and verifies that removing the probes reproduces both original sources exactly.
The target reuses the runtime test objects, replacing only pipeline, P0 emitter
and the original policy owner with its existing deny-action test hook.

On Windows, one parent launches two fresh, Job-owned child processes, once each:
canonical authenticated IR ready, then genuinely missing IR. Together they have
85 seconds of work plus five seconds of terminal cleanup, a sampled cumulative
256 MiB fixture file-length guard and a combined 1 MiB worker-log guard. These
are sampled limits, not an OS disk quota. Unknown exit, forced termination,
missing completion receipts or failed cleanup fail the diagnostic. The Windows
evidence worker must also report zero shutdown timeouts, terminal-unhealthy
state and remaining slots; a void stop returning alone is insufficient. Artifacts
contain fixed numeric logs, hashes and source closure, never SQLite or rules.

Each child offers 16 synthetic process/network/file slots for its own live
process generation, sets the stop flag, and directly enters the real worker
loop. Windows child identities and observation times differ across variants;
compare their normalized input shape, not equality of raw input hashes.
The test separately reports a cold process-evidence request and seed creation,
then resets counters before measuring the loop. Stage timings are inclusive:
never add parent and child totals. The parent callback has no direct wrapper;
zero calls at stage 29 do not establish that it was not executed.

The fixture verifies one pre-existing necessary source owner's frozen bytes.
It does not verify every new input's durable disposition, SCM behavior, the
public start/join path, a running Agent, collectors, AVE, transport, or crash
recovery. Passing it is diagnostic evidence, not Service rollback acceptance.
No external action or network transport is initialized. Remove these probes
when the slow boundary is resolved and its focused regression owns coverage.

The shutdown path groups at most the existing eight RAM retry owners when the
IR is unavailable. Only typed pre-evaluation/ruleset local diagnostics qualify;
the first owner still prepares a durable latch and each wire is frozen when
accepted. A full group or partial tail commits with FULL synchronization, exact
owner checks, per-row capacity charges and one atomic latch transition. The
group API is stage 39 in this diagnostic. Timings remain inclusive.

`test_p0_source_only_capacity_recovery` exercises real producer/codec/SQLite
behavior, including mixed producers, frozen command bytes, failed and
unconfirmed commits, busy/full storage, and process exit before/after commit.
`test_queue_recovery` checks whole-group rollback, replay without retirement,
and rejection of legacy/recovery owners. The command resolver in the former
test is an explicit adapter. Neither test proves Windows Service timing.
Accepted RAM owners survive a failed flush; preprocessing reports failed
shutdown before cleaning dependencies. No new queue, budget, upload permission
or stop timeout is introduced.

The comparison workflow also has a manual `diagnose_service_stop` input, false
by default. Only its ARM64 job runs this second diagnosis. It builds
`test_service_stop_agent` explicitly from the production Agent source list and
compile/link properties, replacing exactly the pipeline and local evidence cache
translation units with reversible numeric frontiers generated by `generate_service_source.py`.
This is an unshipped diagnostic executable with the real main, SCM, collectors
and durable owners. It is not a candidate package or a rollback acceptance test.

Its generated 60-second worker join observes the registered preprocess worker
at a nominal 10 ms cadence, using an absolute monotonic 60-second deadline and at
most 6001 samples. It adds no thread or event logging. A single bounded numeric
version-4 line contains 13 phase buckets and 138 callsite buckets, including
unknown zero. Two raw-byte source proofs bind the unchanged pipeline IDs 1..79,
cache envelope 80, and the fixed 755 mapping's 42 direct cache expressions in
reserved range 81..124. Retired IDs 103/106 are never reassigned; direct IDs are
not computed from source offsets. IDs 125, 126 and 127
are nested function envelopes for `sqlite_prepare_context_artifacts`,
`sqlite_size_budget_allow` and `sqlite_record_context_artifacts`, respectively.
They restore their caller ID after every normal return, including error returns,
and retain the original SQLite conditional-compilation scope. These envelopes
cover all calls on the registered worker, including callers such as
`record_alert_context`, rather than only site 114. One frontier identifies the
innermost wrapped helper, not its complete caller stack; nested populations must
not be added together or attributed exclusively to site 114.
Only the generated cache copy renames the public void body to a private
implementation and adds a thin ABI-preserving wrapper, so NULL, early return
and goto-done paths all restore the caller frontier. Its bridge uses the
pipeline's existing atomics and worker-thread gate, with no second cache state.
Only the registered worker publishes callsite frontiers. Cache calls from other threads publish
nothing. Exact int and uint32_t wrappers preserve return values; pointer,
int64_t and enum results remain within envelope 80. Site 54 also covers the
admission code after the cache call, including should_emit; only active cache
work switches to 80 or an inner site. Unwrapped callees inherit their caller ID,
and phase/callsite loads are independent. Counts are sample populations, not
exact durations, an atomic stack, or additive nested call timings. A capped
histogram is explicit. Observer overhead and low-power/suspension equivalence
to the original single wait are not validated. A signal first observed when
the observer resumes at or after its deadline remains a timeout; this can
conservatively reject a timely worker exit after observer scheduling delay.
It does not measure the worker's exact exit time. The selected consumer accepts only the version-2/128, version-3/135 or version-4/138 callsite tuple with 13 phase buckets, and checks each bucket and both sums; duplicate histogram lines fail instead of expanding
metadata. The original 45-second SCM verdict cannot be promoted by these samples.

### Fixed 755 QA mapping review

This temporary generator accepts only source commit
`141e9d53b3673a730cc8fd7b579b762639f8d42b`'s two complete translation units,
allowing only LF/CRLF representation differences. Before creating output it checks
the complete LF-normalized SHA-256, not merely the wrapped function or call count:

- pipeline: `f986bd07585e320d8bcdc601073e8c40d39dc50d32b78d33e2f5fb0b7565ae26`
- cache: `e537355933c668736cf47c5e70aeb08efe1d506035716fbf74d1e469d0a85b7e`

Every invocation still records its actual raw input/generated/reversed hashes
and independently reverses every probe, envelope and positive-proof delta to
byte-identical input. These pins close the two replaced owners, not every Agent
source, header, dependency or binary. Product/workflow byte preservation must
also be checked against the fixed checkout; this is not a product source review
or an attestation of an entire executable. Any further source change is rejected
until explicitly reviewed, including changes outside instrumented bodies.

The old 44 expressions were checked against historical source
`9169292100dffd2fde944943f1a797cda3b3ac4d` (cache LF SHA-256
`f21536e014e889a917c9fa046f42328ddb957a9d42626a10af3ea7c566a175dc`).
The cache manifest's `direct_call_review` records all 44 old expressions and
all 55 actual runtime direct-call expressions in the 755 `record_behavior`
body, each with its exact source slice and disposition. Of these, 42 retain a
direct probe and 13 explicitly inherit envelope 80. Control keywords,
preprocessor `defined` and `sizeof` are not function calls. Both the eligible
expression sequence and the remaining envelope-only sequence are closed lists;
an added, missing, changed, duplicated or reordered eligible expression cannot
pass on count alone. The migration is:

| Old ID(s) | 755 disposition |
| --- | --- |
| 81..83, 85, 87..101, 104..105, 107..124 | Same direct expression and ID; no offset-based renumbering. Repeated helper occurrences remain distinct. |
| 84 | Same dedupe expression and ID, now after 98, inside the SQLite branch after exact durable-owner lookup. Invocation conditions are not equivalent to the old source. |
| 86 | Same context-before-count boundary and ID, now with `post_until_ns` and `&activation_gap` arguments. |
| 102 | Same candidate-transaction boundary and ID, now with the `activation_gap` argument and a saved `candidate_result`. |
| 103 | Retired direct `record_persistence_failure(r, ts, 1, s_persistence_failure)`. Its replacement `record_candidate_write_failure(r, ts, candidate_result)` inherits 80, preserving the original failure-handling body in the generated copy; it is not called 103. |
| 106 | Retired `mark_context_window(r, post_until_ns, candidate_id)`; no such direct call exists in 755. No synthetic window publication is inserted. |

In physical source order the 42 published direct IDs are
`81,82,83,85..98,84,99..102,104,105,107..124`.
The other 13 direct expressions are: `record_time_ns`; two `candidate_id_for`;
two `context_exclude_trigger_owner`; `evidence_context_write_class`;
`context_window_until`; `engine_from_context`; `copy_s`;
`record_candidate_write_failure`; and three `edr_validation_trace_event` calls.
They are explicitly envelope-only, not separately timed or silently omitted from
coverage. Failure recording can flush SQL; envelope 80 is not necessarily cheap.
IDs 1..79 and 125..137, 13 phase bins, 138 callsite bins and sampling version 4
remain unchanged. Manifest review metadata is not a new log/parser protocol.
The reserved direct range still includes the two retired holes;
`retired_ids=[103,106]` distinguishes them from an unallocated trailing range.

The historical run 39426352395/1 is not 755 sampling, a matching-input replay,
or evidence that these changed helper bodies have the same cost. The mapping
review makes no new runtime result. Run 46918039107 was cancelled during
dependency builds; it supplied no Service samples. This QA-only correction
changes no product SQL, synchronization, budgets, stop behavior or workflow.

Phase 2 covers the interval from PMFE recovery through pending process expiry
and the next dequeue attempt. During shutdown with an empty bus it also covers
the partial-tail flush before the batch phase is recorded. The phase is the
last stored marker and cannot identify the active call or prove the worker ran.

Version 3 adds only 27 wrapped existing expressions within the context
transaction: 128 BEGIN IMMEDIATE; 129 retained-owner SQL (11 expressions);
130 fact SQL (10); 131 writer statement preparation; 132 reference puts;
133 writer finalization (two paths); 134 COMMIT, which may include SQLite
WAL auto-checkpoint work. Each literal has its own saved frontier. Error,
rollback, clock and other unwrapped gaps still inherit 127. These categories
are not complete block durations or individual SQL/fsync timing. Existing
IDs 1..127, SQL, transaction boundaries, synchronous/checkpoint settings,
sample cadence, sample cap and stop budgets remain unchanged.

Version 4 splits the existing guarded WAL callback without changing its work:
135 wraps `sqlite_guarded_autocheckpoint`; 136 wraps its existing physical-write
admission expression; 137 wraps its existing PASSIVE checkpoint expression.
The callback can run synchronously inside COMMIT. Each expression restores its
own saved frontier, and the callback restores its original caller on every
normal return. The original 1000-page trigger, overflow/short-circuit checks,
checkpoint mode, return handling, SQL and synchronization settings are unchanged.
No second frontier, VFS, connection probe, thread or product path is introduced.

Actual isolated source 9169292, run 39426352395/1, failed the frozen
45-second stop (45,269ms); later natural exit 1 and successful cleanup do not
promote it. The worker advanced only 163 slots during the join. Of 3,783 samples,
3,541 fell within COMMIT helper 134 (93.603%); writer preparation 131 held only
one. This does not distinguish SQLite commit, its synchronous WAL callback,
physical admission or checkpoint cost, and does not justify a writer or
synchronization-policy change. The missing normal-tail cache frame remains
unknown, not evidence of a closed database. Natural ETW cohorts differ, so this
is no equal-input A/B. Version 4 isolates these existing boundaries before a
production change; it is not a fix or Service rollback acceptance.

Before dependency builds, the manual ARM64 path runs the pure failure contracts,
the original source-pinned recovery reader contracts, and
`test_service_preparation.ps1`. Reader contracts use one public file-writer
PowerShell child, with no SCM or Agent. The preparation test executes the original main
try-prefix, then the same source-owned preflight in a bounded Core7 child from
the existing `$PSHOME/pwsh.exe`: read-only service/process, machine EDR-key presence and
active firewall-profile queries. Directory ACLs and pinned QA definitions use
public unbound Agent inputs and a fresh test-local temporary root. It starts
no Agent and performs no SCM mutation. The diagnostic preflight worker remains
bounded to 20 seconds. Its all-service enumeration uses the existing QA owner
pattern without a separate one-second CIM operation timeout; the process query
and later Snapshot query parameters remain unchanged. This single-variable
experiment follows an observed generic MI failure at operation 1, not proof
that the one-second parameter caused it. The same Core7 source previously
succeeded and failed; a successful experiment cannot establish that cause.
Service enumeration requests only
Name and PathName, the two fields consumed by the existing alias/path guard;
all services and the same guard remain covered. This reduces requested fields
and makes no claim that it resolves the historical stop or provider timeout.
Exit zero is accepted only with
the exact success schema, original three safety conditions, operation 5 and
observed PowerShell major 7 / Core edition; structured failure is nonzero.
The firewall precondition still reads effective `ActiveStore` profiles. In the
same child and shared 20-second budget it explicitly imports `NetSecurity` with
`ErrorAction Stop`, then runs the original profile query. A source-owned pure
validator requires exactly three unique names, `Domain`, `Private` and `Public`,
and each `Enabled` value's representation strictly `True`. Empty, duplicate,
missing, unknown or disabled profiles fail; local COM policy is not a substitute
for effective policy. Pure fixtures invoke this actual validator without
importing a module, querying a provider or modifying firewall state.
A failure reports fixed types, numeric positions and a closed stage/cause;
exception text is excluded. Unknown child identity, terminal state or stream
EOF fails cleanup and retains the public directory instead of claiming success.
The earlier WinPS5.1 eight- and twenty-second preflight failures remain failures;
their CIM/provider mechanism remains unknown. Generic query and environment
control workers use the already-required Core7 executable, without a fallback
or download. Actual SCM stop and sampler workers retain their explicit
System32 WinPS5.1 owner. Changing the query host is not proof of a provider or
Service rollback fix. The temporary
20-second preflight budget is for observing the local provider/host response,
not a change to the 45-second Service stop verdict. The 270-second experiment
budget checks and existing remaining-budget gates before Service creation
and stop still apply.
The intent file records declared inputs before preparation, not verified facts.
The preparation test also reproduces an extra explicit public-fixture ACE left
by incremental grants, then exercises the actual Access-only DACL replacement
twice and checks private child inheritance and a public marker round trip.
Only SYSTEM and Administrators receive explicit inheritable FullControl;
the existing owner, group and SACL are preserved.

PowerShell worker failures use the strict eight-field
`edr.ci-owned-failure.v2` schema. Operation IDs are 0 (not entered), 1 (service
query), 2 (process query and alias guard), 3 (machine environment presence),
4 (firewall query) and 5 (done); the private diagnostic adds 6 (before explicit
NetSecurity import) and 7 (import returned). Original 1..5 meanings are unchanged.
The actual order is 1,2,3,6,7,4,5, not a monotone progress counter. Up to eight
real exception nodes are inspected.
For real `CimException` nodes, `cim_native_error` preserves an Int32 getter or
the Int32-backed MI `NativeErrorCode` enum value; `cim_status_code` accepts only
the actual UInt32 `StatusCode` getter. Missing, other-type or throwing getters
remain null. They are separate from the outer exception's HResult. No error
message, ErrorData, arbitrary ID or stack is exported. Python stage failures
retain their strict v1 five-field schema; the unified v2 consumer projection
leaves its operation/CIM fields null. Extra, duplicate and mistyped fields are
rejected. Pure contracts use a real MI exception and only load the generated
projection function definition, without running a worker body or its exit.
These checks distinguish provider/host failures; they do not establish the
historical failure's CIM status, timeout cause or Service rollback acceptance.

The preflight also publishes one binary operation byte in its own fresh case.
The parent creates exactly one byte initialized to zero; before each operation
1..7 the worker overwrites that byte without growing the file. This is a private
diagnostic file write, not a system-state modification. The same bounded query
and 20-second preflight worker limits remain in force. The parent reads the
fixed file
only after confirming this invocation's held preflight process is terminal; the
early contract projects it after its exact-child cleanup. Only `status` and
`last_operation_id` are exported. Zero means no child progress was observed,
and says nothing about body entry; bad length/value, missing data or unknown terminal
state yields unknown/null. This last published operation is not a stack, elapsed
time, proof that a query is still running, or a timeout cause. Parent post-terminal
projection does not replace an earlier failure or promote its result. Checkpoint
I/O can itself fail before a query or consume time within the unchanged limits; a nonzero byte proves
publication only, not entry into or blockage in that query. Pure contracts load only
the byte-writer definition from the real preflight source, overwrite an existing
public one-byte fixture through operations 1..7, and verify that invalid values
or lengths fail without changing or expanding it. No preflight query or worker
body runs in that pure test.
The entire 20-second window includes service/process/environment operations as
well as module import and the profile query. A last-published 4 does not establish
that the query used all 20 seconds; 6/7 only separate import boundaries and do
not prove that cold module loading caused a historical timeout. No prewarming,
fallback, retry, new output field or increased limit is introduced.

The SCM harness requires a clean hosted runner and unique paths/service name.
It stages and verifies the complete static/delay-import DLL closure beside the
executable, rejects machine EDR overrides, blocks this exact program's outbound
traffic, and uses a closed loopback endpoint. No installer, updater, endpoint,
model request or real cache is involved. The preserved 692/701 template supplies
512 MiB queue and cache budgets and 8192 event slots. The original two-second
synthetic seed entry is reused; newly collected ETW input is not a replay of the
historical failure. Policy actions are alert-only and automatic forensics is off.

The harness freezes the original 45-second stop result before a separate
maximum 60-second observation. Its cooperative work limit is 240 seconds with
30 seconds for cleanup. File lengths are sampled against 256 MiB, live Agent
logs against 1 MiB, and free volume space against a 256 MiB floor. These are not
atomic disk quotas or measurements of allocated/physical device bytes.
Command-state, collector and temporary paths may be outside this sampled tree;
their existing owner budgets and free-space checks are not a global I/O quota.
SCM processes are not descendants of the harness Job: a held PID/birth/executable
identity is checked and cleaned separately. Forced cleanup cannot turn an
unsuccessful stop into a pass.

Substages 0..8 mean unknown, decode, generation, token, cache, evidence, P0,
correlation and record. Only a timeout emits their independent before/after
loads. They are neither an atomic stack nor per-call timing; P0 still contains
storage work and zero includes unwrapped gaps. The QA log reader accepts only
the versioned numeric vocabulary under its existing limits. Source manifests
prove each owner's raw-byte reversal, including CRLF input. Lock acquisition
includes the production lock-timing helper; metric/failure recording can flush
SQLite; candidate budget checks can run maintenance. Context artifact probes
include preparation, reads and budget checks as well as any transaction; exact
replay may not write. The three nested envelopes distinguish preparation reads,
capacity admission (which may maintain the cache), and the context transaction;
they do not measure individual SQL statements or fsync. These boundaries locate
the next owner, not a SQLite root cause or SQL duration.

`python -B tests/pipeline_stop_diag/test_service_source_sampling.py` checks both
source inverses and the shared namespace on LF/CRLF inputs, then compiles two
real C translation units for bridge, non-owner, nested restore and error-code
contracts, with and without SQLite. The three nested wrappers and signatures
come from the generated proof; their test algorithm bodies and WinAPI calls
are explicit unit seams, not
Agent or SQLite execution. An available MinGW provides a separate header
syntax check; no tool is installed and missing compilers are reported as skips. Remove this diagnostic target,
manual workflow path and generator after a focused regression owns the fix.

`collect_service_diagnostic.py` exports only six named metadata JSON files.
Agent logs, databases, event bodies, full commands and the runtime directory
are excluded. Its offline tests use metadata fixtures and make no native or
Service execution claim. The earlier passed-tools artifact continues to attest
only its original native gates, even if the later Service diagnosis fails.


### Site-cost experiment: fixed 755 product, new unshipped QA identity

`755-site-cost-20261203-unshipped-v1` is a diagnostic identity, not a product
version or shipped 755 binary. It extends QA `201871f287b73f6d094ed5d7f431eda41ee26e10`
only. The two full-source pins above, product commit `141e9d53...`, workflow,
SQL, synchronization/checkpoint policy, input/configuration, threads, all stop
budgets and all reader limits are unchanged. Only the existing expression
probes 132 (`edr_context_writer_put`, once per reference expression) and 137
(the **raw** `sqlite3_wal_checkpoint_v2` PASSIVE expression, not the callback's
always-OK return) gain cost accounting. Parameter expressions are still evaluated
once; int results, `errno` and Windows LastError survive entry/exit observation.
Other threads do not consult the diagnostic clock or update these counters.

The existing sampled-join owner takes one bounded snapshot immediately before
its wait and one immediately after it returns, **including WAIT_TIMEOUT and
WAIT_FAILED**, then emits one line, before the unchanged v4 histogram:

```
[preprocess] worker site costs version=1 scope=1 before_known=K before=V... after_known=K after=V...
```

This is not a normal-worker-tail-only frame and does not wait for a return of
an outstanding call. `scope=1` means process-lifetime registered-worker cumulative (since the diagnostic process
initialized; no reset at stop, worker exit or a later worker registration), NOT
SCM STOP-window cost. Each
side contains exactly 32 unsigned decimal uint64 values: the following 16 fields
for site 132, then the same 16 for site 137. There are no variable strings,
paths, SQL, scope IDs, per-call logs, dynamic buckets or event records.

| Field (zero-based within site) | Meaning / unit |
| --- | --- |
| 0 `flags` | Sticky bits: 1 counter saturation, 2 duration-sum saturation, 4 same-site nesting. Any flag invalidates ordinary aggregate interpretation. No wraparound. |
| 1 `started`, 2 `completed`, 3 `inflight` | Calls accounted at entry / return / not yet return-accounted. Unless saturated, started = completed + inflight. Return accounting follows the actual expression return; a snapshot may still see it inflight during this small observer gap. |
| 4 `timed`, 5 `invalid` | Completed calls with a valid duration / invalid clock edges. completed = timed + invalid unless saturated. Invalid is NOT a successful zero-duration call. |
| 6 `total_ns`, 7 `max_ns` | Cumulative sum / largest single duration among valid completed calls, in monotonic nanoseconds. Sum saturates with flag 2; any invalid/inflight calls mean this is not a complete cost total. |
| 8 `rc0`, 9 `rc_minus1`, 10 `rc5`, 11 `rc6`, 12 `rc_other` | Exact raw int return-code buckets 0, -1, 5, 6, all other ints. No SQLite primary-code masking. For writer132, 0/-1 are the supported writer contract, not SQLite success/error codes. For checkpoint137, 5/6 are BUSY/LOCKED; extended or unexpected codes are other. Sum = completed unless saturated, even when timing is invalid. |
| 13 `rc_unknown` | Exactly inflight: a return code is not yet known, not an invented completed rc. |
| 14 `inflight_age_valid`, 15 `inflight_age_ns` | Whether the oldest same-site active invocation has a valid monotonic age at this snapshot / that age in ns. It is a lower-bound observation of an unreturned call, never included in completed total/max. Absent or invalid age has valid=0, ns=0; inspect inflight to distinguish no call from unknown duration. |

`K=0` is an inconsistent/unavailable snapshot, with all 32 placeholders zero;
these zeros are **unknown**, not zero work. Payload and sequence are lock-free
64-bit seq_cst atomics, single registered writer. Entry/exit update transactions
are short; the sequence is never odd across the measured business call. The
reader tries at most three immediate snapshots, without waiting/yielding for the
worker, extending join or adding another thread. Sequence exhaustion is sticky
unknown, not ABA wraparound. Statistics use two fixed 17-atomic site records;
there are two fixed-size join snapshots and a 2048-byte formatting buffer. A
build rejects non-lock-free 64-bit atomics. No unbounded storage or cleanup job.

The diagnostic clock adapter is derived by the generator from the existing
cache `evidence_cache_clock_ns` Windows QPC owner. It has explicit QPF/QPC,
positive-frequency/nonnegative-counter checks and checked integer ns conversion.
It has no alternate clock or cached independent frequency. Failed calls,
conversion overflow, unavailable/zero timestamps and regressed worker clock
values invalidate timing while retaining the actual return code. A valid equal
counter pair can report zero ns (sub-resolution elapsed), not failure. The
original `evidence_cache_clock_ns` definition and all business uses of that owner
and `edr_monotonic_ns` remain byte-exact in generated code; the adapter is only
called by these new statistics/snapshots and is included in the inverse proof.

**Interpretation limits:** the entry snapshot explicitly exposes carry-in.
A completion between snapshots may include time before join entry; the after
snapshot can still contain a long unreturned invocation. Never discard it,
subtract lifetime maxima for an interval maximum, subtract unknown/invalid
snapshots, or call lifetime totals STOP-only costs. Valid monotone counter deltas
can count entries/returns between join snapshots, but duration subtraction is
not exact interval elapsed with carry-in. No derived interval quantities are
exported. The two sites may nest inside other probes (137 can run inside
COMMIT134); do not add nested durations, phase/sample buckets or site totals
into a device-I/O or fsync claim. New ETW cohorts are not a historical replay.

**Observer cost:** each measured worker expression adds gate/atomic publication,
two checked QPF/QPC+conversion reads, fixed counter/rc updates and error-state
save/restore. The timed envelope includes parameter evaluation and small wrapper
entry/return overhead; it is not pure SQLite/device time. Each join snapshot
adds bounded atomic reads and at most three diagnostic clock reads. Single-line
formatting/output can affect scheduling and consumes existing log budgets.
Native perturbation/resolution and Windows/MSVC ARM64 behavior are not established
by host seam tests. No product fast-path performance claim is made.

The original `diagnose_service_once.ps1` still imports the fixed, hash-bound
`ReadStopLogSlice` owner from `tests/cache-recovery/windows_cache_recovery_ci.ps1`.
That same held-log/FileID/config/PID-generation path now validates/projects at
most one complete site-cost line under its existing 65536-byte shared read,
4096-byte line, 64-match, 128KiB result-file and original observation deadline
bounds. Malformed/duplicate cost frames fail, not silently become success. The
summary is carried in `result.json.shutdown_log_observation.matches` with kind
`preprocess_worker_site_costs`, version/scope, before_known/before,
after_known/after, and read_started_elapsed_ms. The latter is the log reader's
relative observation time, NOT the time of either in-process snapshot. The
six-file offline collector validates this optional closed numeric frame before
exporting the **original bytes** and records missing/unknown/observed/invalid
status in its manifest. Legacy v4 results without this new frame remain readable.
There is no raw-log/DB export, second allowance, larger tail, or retry. Existing
frozen-first-failure, cleanup, positive-cache-proof AND gate and overall acceptance
are unchanged; even a perfect cost summary cannot promote a failed stop.

Host tests cover raw LF/CRLF/mixed-owner reversal, pinned-source refusal, the
actual cross-TU macros and WAL callback (including raw nonzero rc hidden by the
outer callback), many-short versus one-long calls, unfinished/carry-in calls,
non-owner exclusion, error state/argument-once semantics, invalid/frozen/regressed
clocks, checked-conversion/count/sum/sequence overflow and bounded unknown
snapshots. The offline collector tests cover schema/domain/count rejection,
unknown/invalid frames, original-byte preservation, old v4 compatibility and
frozen-failure nonpromotion. PowerShell public-file reader fixtures cover the
new frame through the actual bounded consumer; run them only with an existing
PowerShell installation. Unrun PowerShell/native tests must be reported, not
counted as passes. Remove this QA-only extension together with the temporary
service diagnostic when this one experiment has distinguished frequent normal
calls from long tails and a focused regression owns the eventual correction;
it is not a root-cause fix, installation qualification or release permission.

### Diagnostic cache positive proof (private consumer candidate)

The generated diagnostic Agent emits one fixed `worker cache proof` JSON frame
from the still-registered preprocessing worker's normal exit tail. The consumer
only observes it after the original held target process has a known natural
terminal state, after firewall/control-worker cleanup and before closing the
original held log context. It uses only the remaining original cleanup deadline;
insufficient time yields an unknown proof. It adds an AND
condition to diagnostic acceptance. It does not rewrite `stop-result-frozen.json`,
45-second status, primary failure, or cleanup receipts. A late positive frame
cannot promote a failed stop. No frame is invented when observation is unavailable.

`PipelineSourceSha256` and `CacheSourceSha256` are mandatory raw-source SHA-256
arguments. The existing workflow can pass its `Pin` of the exact checkout files
`src/preprocess/preprocess_pipeline.c` and `src/storage/local_evidence_cache.c`.
Use the actual LF/CRLF bytes, matching the generator and transform manifests;
Git commit SHA is not a substitute. Both values are recorded in intent. The
preparation contract's isolated public prefix uses explicit dummy zero hashes;
it does not claim those inputs identify a compiled Agent.

The reader retains the original log stream/FileID, configuration hash, initial
EOF offset and anchor, and the exact held PID/birth/EXE-bound process object. It
uses the existing low-level guards, then reads the initial bound offset through
one stable EOF snapshot once. This is a separate consumer, not another call to
`ReadStopLogSlice` after that owner's final tail has sealed. Original offsets,
pending data, hash state and stream position are preserved. A one-attempt flag
is added. Before payload I/O, the fixed window length is reserved once in the
original `Context.readAttemptBytes` and diagnostic `read_attempt_bytes` ledger.
The proof `read_attempt_bytes` is that reservation; `bytes_read` separately counts
successfully returned bytes. A failed Read retains its charge and is not retried.
Short reads continue within the one reserved window. The original prior charge
plus this reservation must stay within the same 65536-byte allowance. Existing
config/anchor guard reads retain their separate original bounds. There is no second allowance,
retry, tail enlargement or added wait. Synchronous file operations are cooperative
with the original cleanup deadline; this is not an interruptible I/O quota.

Only one complete exact-prefix frame is accepted. The parser rejects duplicate,
missing, unknown or malformed keys, incomplete frame lines, wrong numeric types,
overflow, mismatched PID, path hash or source hashes. It exports only the closed
15-field frame plus finite read/provenance metadata and fixed causes. The
independently computed expected path digest is exported as
`expected_cache_path_sha256`, enabling the artifact reader to compare it again
with the validated frame without path text. No raw log,
path, base64, exception message, command, or unrelated line is exported. It keeps
the existing 4096-byte line and 128KiB metadata-file bounds.

A structurally valid format0 frame is observed but not positive, with
`compact_not_enabled`; positive requires format1 or2, db_open1, valid expected
path hash, retention clock valid, and nonzero committed context-fact/reference
counters. Candidate count may be zero. Those process-local counters include
candidate parent facts/references; they do not prove a new candidate, a completed
post-context drain, a reopen/crash durability check, or per-thread attribution.
The file/ACL and held-target binding does not supply cryptographic per-line
writer attribution. They exclude the false inference that Running or a faster
stop alone proves a healthy cache. Already-format2 performance is not inferred from format0 activation.

The extended `test_prepared_service_contracts.ps1` AST-loads the actual new reader
and projector definitions, uses real bounded public-file reads/hash/anchor bytes,
and declares native process/FileID guards as test seams. It covers fixed-frame
types, source/PID binding (including Core7 Int64 PIDs), format0 refusal, negative
cache/clock/counters, missing/duplicate/partial frames, shared-cap boundaries,
no-reread, short reads, charged I/O failures, position-restoration failures,
natural-terminal requirements, deadline, config/identity/anchor refusal,
private-text exclusion, frozen-result preservation, and a synthetic maximum
1-histogram/1-cost-summary/62-queue projection serialization bound with16KiB headroom. That
size fixture is not a replacement for the original QA parser tests. PowerShell
and true Windows held-object behavior remain unrun on this host.
