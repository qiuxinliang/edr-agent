# P0 script rollback compatibility

## Decision on 2026-12-14

Keep shared script writes opt-in. Keep the recovery writer out of the shipped
Agent and updater. This change protects an explicit rollback initiated by the
updated Windows updater. The previously packaged 3.2.798 and the original
3.2.796 updater do not gain this check.

3.2.798 introduced encrypted shared bodies while retaining the existing SQLite
layout version. An inline-only writer from 3.2.796 replayed a synthetic trigger
against an unconverted copy, exited successfully and marked one row conflicted.
Disabling shared writes leaves existing references in place.

## Explicit rollback

For a target below 3.2.798, the updater runs the installed Agent's
`--p0-script-rollback-preflight` before staging, before stop intent and after
the runtime has stopped. The last probe precedes replacement or installer
launch. The separate learning checkpoint check through 3.2.795 is unchanged.

The CLI uses the effective absolute cache path, including the usual environment
override. It inspects a read-only SQLite snapshot including committed WAL
frames. It does not initialize the cache, acquire field keys or run retention.
The only admission receipt is exit 0 with a newly written file containing
exactly `0`. Exit 15 indicates an incompatible object or reference. Exit 16
indicates an unverifiable store or path. Missing receipts, other errors and
timeouts block the rollback. A pre-stop refusal leaves the current runtime
running. A late refusal uses the existing recovery path for that deployment.

This is a format check. It does not authenticate every inline row. A coincidental
match between a random inline IV and the shared marker also blocks rollback.
Preserve the store and use a compatible reader on refusal. Do not delete the
pool or clear the reference table. The cleanup trigger can remain on its owner
after a table is lost. A regression fixture reproduced an incorrect admission
in that state and now requires refusal from both the probe and the test writer.

## Offline test and evidence

The existing `p0_script_cas` CTest uses temporary directories, inert observations
and two independent signed grants per alert. The additional cross-version run
uses `tests/test_p0_script_rollback.py` with the current writer, current reader,
Agent CLI, archived writer and archived reader as positional arguments.
The archived harnesses use the source from the 3.2.796 validation build
`28eb3586`. The local development base was `f8bdd543`. These were macOS builds.
The collectors used the real PCRE2 matcher. The separate CLI build allowed
the project's test matcher and ran only preflight.

The test-only writer opens an existing offline copy exclusively, verifies the
original owners, frozen post windows, links and ciphertext, and reseals pooled
references under the inline format with fresh IVs. It checks every replacement
through the inline decoder and retires a shared body only after the last
reference. It refuses an unverified owner, missing key, conflicting or damaged
evidence, orphaned data, unapproved trigger writes, insufficient space or a busy
database. Unchanged inline ciphertext and repeat conversion are covered.

- The old single-alert reader returned 2 rows at the deadline, 1 at +1 ns and
  2 for mixed formats. Both grants matched the original rows. Replay by both
  writers left no conflicts. No pre-trigger scripts were retrieved.
- A restart without a verifiable live generation left the old window interrupted
  with `live_generation_unverified` on both the original and converted stores.
  Replay did not rearm it. The old and current writers each added an independent
  alert and follow-up. The current reader recovered all 5 rows across 3 alerts,
  twice per alert, before and after a second conversion.
- A test process exited before commit. Reopening still required a compatible
  reader and retry succeeded. A second-update failure rolled back earlier writes.
  Refusal checks compare SQLite integrity and logical dumps. Only the read-only
  probe compares database and WAL file digests. A closing write connection can
  checkpoint existing WAL frames.
- The updater tests used PowerShell with isolated lifecycle calls. A separate
  run invoked the real preflight subprocess on fresh, pooled, restored and
  ambiguous-path inputs. Windows SCM, Task Scheduler and Setup were not run.

On the same 32 synthetic inputs per group, the current reader recovered 32 of
32 after restoration for each group. The figures count allocated file blocks
for the cache and its sidecars after close on this host.

| Input | Inline | Sharing allowed | Restored inline |
| --- | ---: | ---: | ---: |
| Repeated long text | 620 KiB | 508 KiB | 632 KiB |
| Distinct compressible long text | 620 KiB | 572 KiB | 632 KiB |
| Short text | 488 KiB | 488 KiB | 488 KiB |

The separate 256-byte distinct input grew from 492 to 516 KiB with sharing.
These observations do not establish peak WAL, temporary-copy headroom, CPU
cost, tail latency or production savings.

## Release boundary

Keep rollout blocked pending verification on native Windows with the original
installed updaters, supported source versions and real deployment modes. Cover
both explicit downgrade and a failed first upgrade that invokes automatic
recovery, including restart and another upgrade. A candidate-side check cannot
protect that first automatic rollback. The offline test writer is not an
operator migration tool. No production conversion or default change is approved.
