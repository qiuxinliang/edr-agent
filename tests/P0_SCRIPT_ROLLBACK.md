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

## 3.2.801 process-triggered evidence

The post-only reader binds the first fragment time and original text to the
process alert. These inline records carry the `EDR:P0:4104:1` marker even
when shared writes are disabled. The SQLite user version does not distinguish
this format. A script-triggered alert keeps its original read contract.

| Explicit rollback target | Installed 3.2.801 check | Incompatible records |
| --- | --- | --- |
| Earlier than 3.2.798 | `--p0-script-rollback-preflight` | Shared records, references or post-only originals |
| 3.2.798 through 3.2.800 | `--p0-post-rollback-preflight` | Post-only originals |
| At least 3.2.801 | No legacy script probe | Other admission checks still apply |

Both legacy probes use the same read-only receipt and stop boundaries below.
An unknown or damaged layout must fail admission. Opening an existing WAL
database read-only can create an empty WAL file. The test permits only this
new empty file and still checks the main database and existing WAL bytes.
The offline CAS converter rejects mixed formats. Preserve the original
database, WAL and protected key material on refusal.

On 2026-12-15, six disposable macOS copies exercised the 3.2.801 Debug CLI
with the common probe for 3.2.799 and 3.2.800. Each target covered a closed
cache, three originals committed only in the WAL, and two short originals
committed only in the WAL. All six probes returned 15 without a success
receipt. The main file and existing WAL hashes stayed unchanged. The current
reader recovered the 16, 35 and 29,096 byte inputs in seven pages and the
short pair in one page. No old reader opened a refused copy.

Separate script-triggered fixtures used the original test readers from
`07a14760` and `5dbfe47f`. Both inline and shared formats passed eight
admission checks before old reads. Across 32 signed local queries all
64 returned records matched the expected text and retained their ciphertext
and ownership. These tests exercised storage compatibility on macOS. They
did not launch the installed Windows updaters.

A successful clean lifecycle test or a pass using the new probe leaves the
first upgrade from an older installed updater unverified. That original
updater owns automatic recovery. Exercise its failed upgrade after a real
post-only write, re-open the same cache with the recovery build, then upgrade
again and check pending obligations and the signed text against the input.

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
operator migration tool. Production conversion and default shared writes
remain unapproved.
