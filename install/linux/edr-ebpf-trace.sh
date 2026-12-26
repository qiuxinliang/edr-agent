#!/usr/bin/env bash
set -euo pipefail

PROGRAM="${EDR_EBPF_PROGRAM:-/usr/local/lib/edr-agent/edr-linux.bt}"
PIPE="${EDR_LINUX_EBPF_TRACE_PIPE_PATH:-/run/edr-agent/ebpf-events.pipe}"
CORE_NATIVE="${EDR_EBPF_CORE_BIN:-/usr/local/lib/edr-agent/edr_linux_ebpf_probe}"
CORE_OBJECT="${EDR_EBPF_CORE_OBJECT:-/usr/local/lib/edr-agent/edr-linux-ebpf-probe.bpf.o}"
WRITER=/usr/local/lib/edr-agent/edr_linux_file_write
WRITER_OBJECT=/usr/local/lib/edr-agent/edr-linux-file-write.bpf.o
WRITER_SCOPES=/etc/edr-agent/file-write.scopes

if [[ "$(id -u)" -ne 0 ]]; then
  echo "edr eBPF loader must run as root" >&2
  exit 1
fi

native_core_available() {
  [[ "${EDR_EBPF_FORCE_BPFTRACE:-0}" != "1" ]] &&
  [[ -f "$CORE_NATIVE" && ! -L "$CORE_NATIVE" && -x "$CORE_NATIVE" && "$(stat -c %u "$CORE_NATIVE")" == 0 && -z "$(find "$CORE_NATIVE" -prune -perm /022 -print)" ]] &&
  [[ -f "$CORE_OBJECT" && ! -L "$CORE_OBJECT" && "$(stat -c %u "$CORE_OBJECT")" == 0 && -z "$(find "$CORE_OBJECT" -prune -perm /022 -print)" ]]
}

use_native_core=0
if native_core_available; then
  use_native_core=1
fi

if [[ "${1:-}" == "--check" && "$use_native_core" == 1 ]]; then
  check_cmd=("$CORE_NATIVE" --object "$CORE_OBJECT" --check)
  if command -v timeout >/dev/null 2>&1; then
    check_cmd=(timeout --kill-after=5s 30s "${check_cmd[@]}")
  fi
  if "${check_cmd[@]}"; then
    exit 0
  else
    native_rc=$?
    echo "native CO-RE core probe preflight failed (exit=$native_rc)" >&2
    if ! command -v bpftrace >/dev/null 2>&1 || [[ ! -f "$PROGRAM" ]]; then
      exit 1
    fi
    echo "falling back to legacy bpftrace preflight" >&2
    use_native_core=0
  fi
fi

if [[ "$use_native_core" == 0 ]]; then
  if ! command -v bpftrace >/dev/null 2>&1; then
    echo "bpftrace is required when native CO-RE probe ($CORE_NATIVE) is unavailable" >&2
    exit 1
  fi
  if [[ ! -f "$PROGRAM" ]]; then
    echo "missing bpftrace program: $PROGRAM" >&2
    exit 1
  fi

  # Some bpftrace releases include the four-byte buffer header in this limit.
  # Each of the two exec argument chunks needs 64 usable bytes.
  export BPFTRACE_MAX_STRLEN=68
  hex_command=(bpftrace)
  if [[ "${1:-}" == "--check" ]]; then
    command -v timeout >/dev/null 2>&1 || { echo "full probe preflight requires timeout (coreutils)" >&2; exit 1; }
    hex_command=(timeout --kill-after=5s 60s bpftrace)
  fi
  printf -v probe_text 'AZ%.0s' {1..32}
  printf -v expected_hex '41 5a %.0s' {1..32}
  if check=$("${hex_command[@]}" -q -e "BEGIN { printf(\"%rh\", buf(\"$probe_text\", 64)); exit(); }"); then
    :
  else
    result=$?
    echo "Linux probe hex-format preflight failed (exit=$result); check tool/kernel compatibility or timeout" >&2
    exit 1
  fi
  if [[ "$check" != "${expected_hex% }" ]]; then
    echo "bpftrace must emit all 64 bytes of a %rh buffer as hex; check its buffer limit and version" >&2
    exit 1
  fi
  if [[ "${1:-}" == "--check" ]]; then
    # Both supported tool generations export ELF and return before attachment.
    # Modern -d stages may continue into run_bpftrace; never use them here.
    help=$(timeout --kill-after=5s 60s bpftrace --help 2>&1) || { echo "cannot inspect bpftrace compile mode" >&2; exit 1; }
    [[ "$help" == *"--emit-elf FILE"* ]] || { echo "bpftrace requires non-attaching --emit-elf compilation support" >&2; exit 1; }
    check_dir=$(mktemp -d)
    check_elf="$check_dir/probe.o"
    check_log=$(mktemp)
    trap 'rm -f -- "$check_log"; rm -rf -- "$check_dir"' EXIT
    if timeout --kill-after=5s 60s bpftrace --emit-elf "$check_elf" "$PROGRAM" >"$check_log" 2>&1; then
      if [[ ! -s "$check_elf" || "$(od -An -tx1 -N4 "$check_elf")" != *"7f 45 4c 46"* ]]; then
        echo "full Linux probe compile preflight produced no valid ELF output" >&2
        exit 1
      fi
      rm -f -- "$check_log"
      rm -rf -- "$check_dir"
      trap - EXIT
      exit 0
    else
      result=$?
      echo "full Linux probe compile preflight failed (exit=$result); check bpftrace/kernel BTF compatibility" >&2
      # Compiler output can be large. Keep the first useful diagnostics bounded.
      diagnostic=$(grep -m1 -E 'Assertion|ERROR|Error|error:|failed|FATAL' "$check_log" || true)
      if [[ -n "$diagnostic" ]]; then printf '%s\n' "${diagnostic:0:2048}" >&2; else head -c 4096 "$check_log" >&2; fi
      exit 1
    fi
  fi
fi

install -d -m 0750 "$(dirname "$PIPE")"
if [[ -e "$PIPE" && ! -p "$PIPE" ]]; then
  echo "refusing to replace non-FIFO path: $PIPE" >&2
  exit 1
fi
if [[ ! -p "$PIPE" ]]; then
  mkfifo -m 0600 "$PIPE"
fi

# Keep the core FIFO description blocking. The native producer opens its own
# description so its nonblocking flag cannot change core backpressure.
if [[ -L "$PIPE" || "$(stat -c %u "$PIPE")" != 0 || "$(stat -c %a "$PIPE")" != 600 ]]; then
  echo "untrusted eBPF FIFO" >&2
  exit 1
fi
exec 3>"$PIPE"
core_pid= writer_pid=
terminate_job() {
  local child="$1" running
  # An optional child may have exited hours earlier. Never signal its stale PID.
  for running in $(jobs -pr); do
    if [[ "$running" == "$child" ]]; then kill -TERM "$child" 2>/dev/null || true; fi
  done
}
cleanup() {
  trap - EXIT TERM INT
  if [[ -n "$writer_pid" ]]; then terminate_job "$writer_pid"; fi
  if [[ -n "$core_pid" ]]; then terminate_job "$core_pid"; fi
  if [[ -n "$writer_pid" ]]; then wait "$writer_pid" 2>/dev/null || true; fi
  if [[ -n "$core_pid" ]]; then wait "$core_pid" 2>/dev/null || true; fi
}
trap cleanup EXIT
trap 'exit 0' TERM INT
if [[ "$use_native_core" == 1 ]]; then
  "$CORE_NATIVE" --object "$CORE_OBJECT" >&3 &
else
  bpftrace -B line "$PROGRAM" >&3 &
fi
core_pid=$!
# Require a root-owned executable before launching a privileged optional child.
if [[ -f "$WRITER" && ! -L "$WRITER" && -x "$WRITER" && "$(stat -c %u "$WRITER")" == 0 && -z "$(find "$WRITER" -prune -perm /022 -print)" ]]; then
  "$WRITER" --object "$WRITER_OBJECT" --scopes "$WRITER_SCOPES" >"$PIPE" 3>&- &
  writer_pid=$!
else
  printf '%s\n' '{"schema":"edr.linux.file_write.status.v1","state":"unsupported","cause":"helper_missing","events":0,"dropped":null,"scope_count":0}' >&3
fi
# The native helper's terminal status remains visible; it cannot take down core.
set +e
wait "$core_pid"
core_result=$?
set -e
core_pid=
exit "$core_result"
