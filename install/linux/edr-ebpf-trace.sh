#!/usr/bin/env bash
set -euo pipefail

PROGRAM="${EDR_EBPF_PROGRAM:-/usr/local/lib/edr-agent/edr-linux.bt}"
PIPE="${EDR_LINUX_EBPF_TRACE_PIPE_PATH:-/run/edr-agent/ebpf-events.pipe}"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "edr eBPF loader must run as root" >&2
  exit 1
fi
if ! command -v bpftrace >/dev/null 2>&1; then
  echo "bpftrace is required for the managed Linux eBPF source" >&2
  exit 1
fi
if [[ ! -f "$PROGRAM" ]]; then
  echo "missing bpftrace program: $PROGRAM" >&2
  exit 1
fi

# Older bpftrace accepts "%rh" but renders printable bytes verbatim. Such
# output is ambiguous for filenames containing quotes and record separators.
export BPFTRACE_MAX_STRLEN=64
check=$(bpftrace -q -e 'BEGIN { printf("%rh", buf("AZ", 2)); exit(); }')
if [[ "$check" != "41 5a" ]]; then
  echo "bpftrace must support %rh hex bytes (validated with 0.20.2); auditd is independently configurable" >&2
  exit 1
fi
if [[ "${1:-}" == "--check" ]]; then exit 0; fi

install -d -m 0750 "$(dirname "$PIPE")"
if [[ -e "$PIPE" && ! -p "$PIPE" ]]; then
  echo "refusing to replace non-FIFO path: $PIPE" >&2
  exit 1
fi
if [[ ! -p "$PIPE" ]]; then
  mkfifo -m 0600 "$PIPE"
fi

exec bpftrace -B line "$PROGRAM" >"$PIPE"
