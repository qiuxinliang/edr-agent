# Ordinary history codec trial

From the Agent repository, run `python3 -B tests/run_ordinary_history_codec_trial.py`.
It prints one JSON report after all checks have passed. Use a POSIX host with
Python 3, Git, a C11 compiler named `cc`, SQLite and the native Zstd library
including dictionary training. The test exports Agent commit
`18945f1ddc7dab4f43c5cfa3a02a91129c53eb7d` from local Git history. No download,
running Agent, customer data or production path is needed. All synthetic
databases and test executables live in a temporary directory.

The writer creates separate train and holdout days with different endpoints,
event IDs, paths and process generations. Each contains two 4,096-row file
write profiles. Both cycle through eight PIDs. The unique profile changes
birth and file on every row, while the repeat profile reuses eight pairs.
A few reversed timestamps exercise negative deltas. Queries use the original
reader and the first five minutes of one generation, including PID reuse.

* `encoding` reports test serialization bytes for all stored columns. Fixed
  uses signed 64-bit integers and length-tagged text. Delta changes only the
  timestamps. Varint uses ZigZag, and interned adds a block-local table for
  nonempty text on top of delta and Varint. All blocks must decode in reverse
  block order to exactly the same rows. Fixed is a test control. Actual SQLite
  space, including its indexes, is reported separately.
* `zstd` compares native levels 1, 3 and 5 on the same encoded inputs. Each
  training set contains 256 samples of 16 rows. Mixed uses equal numbers of
  samples per profile. The profile-specific dictionaries test repetition,
  with only file writes in scope. Each `total_one_copy_bytes` charges one
  complete dictionary. Combining two profiles sharing a mixed dictionary
  would require charging it only once. Every combination checks truncation,
  every trained combination also checks missing and wrong dictionaries,
  and all verify exact recovery after the fault.
* `recall_delta_varint_l1` reopens a length-framed, dictionary-free payload,
  rebuilds the table in a new database and compares the complete JSON result
  and expected event IDs. This internal reader uses a 131,072-byte buffer.
  Its 125-row repeat result does not qualify the signed 8 KiB request or
  count towards GP. File allocation uses POSIX `st_blocks * 512`.
  The payload omits indexes, encryption, integrity metadata and recovery space.
  The original database remains intact. These sizes cannot establish a safe
  retention gain or an upgrade path.
* CPU milliseconds cover one process-time observation over the indicated
  rows, including Python calls and buffer copies. Zstd measurements exclude
  encoding and disk I/O. Multiply by 10,000 / 4,096 for a per-10k estimate.
  No throughput guarantee, live collector, Windows runtime, peak memory,
  per-device writes, or crash-safe segment behavior is tested.

## Selective read and duplicate storage

Run `python3 -B tests/run_ordinary_history_selective_trial.py` for the D11
test. It uses the same held-out writer, dictionary-free level 1 compression
and 512-row delta-Varint blocks. Compare `raw_sha256` with the codec run's
`profiles.<profile>.512.encoding.delta_varint.sha256`. The copy adds four
bytes per frame for length and a fixed 452-byte time index with SHA-256
checksums. The original closed SQLite store stays on disk. The reported
combined allocation covers that store (including its sidecars) and this
single indexed copy. The runner rechecks the sum after fault recovery.

A fresh process compares an indexed read and a full scan with every column
from the original SQLite query, including process birth. Cases cover a point,
a two-block interval, a five-minute interval and a mismatched birth.
`bytes_read` counts requested bytes including the index. OS buffering,
latency and device transfers are outside the measurement. Each raw Zstd
buffer is bounded at 128 KiB. Full scans retain all eight decoded blocks
for comparison, so this bound does not describe process memory.

The test flips a selected frame byte, flips an index digest byte, then
truncates the copy by one byte. Each fault must cause a specific rejection
in a new reader. The last fault shifts the expected index marker, which is
detectable but does not identify the unique cause of marker loss. Restoring
the known-good bytes from test memory must restore the original results.
Skipped frames are checked only when read. The checksums provide no
authentication. This trial does not implement crash recovery, a durable
segment format, a signed command reader or a production migration.
