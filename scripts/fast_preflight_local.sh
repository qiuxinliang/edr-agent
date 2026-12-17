#!/usr/bin/env bash
# Fast local preflight targeting recurring historical Windows/MSVC build errors
# before pushing to CI:
#   1. Static MSVC/Windows pitfall & A-class link-drift scanner (<0.3s):
#      - C2095 chained assignments on atomic_* variables
#      - C2011 <windows.h> included before <winsock2.h>
#      - Hardcoded "/tmp/" paths in Windows-reachable tests/*.c
#      - Unguarded POSIX-only st_blocks / setenv( / unsetenv( in Windows-reachable .c files
#      - Unregistered src/**/*.c files missing from CMakeLists.txt / *.cmake
#      - Impacted CMake test targets & tests/*stub*.c impact summary
#   2. MinGW-w64 -fsyntax-only check (-D_WIN32 -Werror=implicit-function-declaration)
#   3. git diff --check
#   4. Optional --link-check: incremental host Ninja configure+link of edr_agent & impacted tests
#   5. Optional --mingw-link: incremental MinGW link when EDR_MINGW_DEPS_PREFIX is configured
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="changed"
LINK_CHECK=0
MINGW_LINK=0
BUILD_DIR="${EDR_PREFLIGHT_BUILD_DIR:-/tmp/edr-agent-preflight-build}"
MINGW_BUILD_DIR="${EDR_PREFLIGHT_MINGW_BUILD_DIR:-/tmp/edr-agent-preflight-mingw-build}"
FILES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all-changed)
      MODE="changed"
      shift
      ;;
    --link-check)
      LINK_CHECK=1
      shift
      ;;
    --mingw-link)
      MINGW_LINK=1
      shift
      ;;
    --build-dir)
      [[ $# -lt 2 ]] && { echo "ERROR: --build-dir requires a path argument" >&2; exit 2; }
      BUILD_DIR="$2"
      shift 2
      ;;
    --files)
      MODE="explicit"
      shift
      while [[ $# -gt 0 && "$1" != --* ]]; do
        FILES+=("$1")
        shift
      done
      ;;
    -h|--help)
      cat <<'EOF'
Usage: fast_preflight_local.sh [--all-changed] [--files <path> ...]
                               [--link-check] [--build-dir <dir>]
                               [--mingw-link]

Runs fast static MSVC/Windows pitfall checks, A-class link-drift audit
(unregistered src/*.c detection + impacted test/stub analysis), optional
MinGW-w64 Windows syntax checks (when x86_64-w64-mingw32-gcc is available),
and git diff --check.

Options:
  --all-changed     Scan modified/untracked .c/.h/.inc files (default)
  --files <p...>    Scan explicit repo-relative or absolute paths
  --link-check      Incrementally configure/link edr_agent and impacted host
                    test targets in an external Ninja build directory
  --build-dir <dir> External build dir for --link-check
                    (default: $EDR_PREFLIGHT_BUILD_DIR or /tmp/edr-agent-preflight-build)
  --mingw-link      Incrementally link edr_agent and impacted Windows targets
                    using x86_64-w64-mingw32-gcc and EDR_MINGW_DEPS_PREFIX
EOF
      exit 0
      ;;
    *)
      MODE="explicit"
      FILES+=("$1")
      shift
      ;;
  esac
done

IMPACTED_TARGETS_FILE="$(mktemp -t edr-preflight-targets.XXXXXX)"
trap 'rm -f "$IMPACTED_TARGETS_FILE"' EXIT

if [[ "$MODE" == "changed" ]]; then
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    rel="${line:3}"
    if [[ "$rel" == *" -> "* ]]; then
      rel="${rel##* -> }"
    fi
    case "$rel" in
      *.c|*.h|*.inc)
        [[ -f "$ROOT/$rel" ]] && FILES+=("$rel")
        ;;
    esac
  done < <(git -C "$ROOT" status --porcelain --untracked-files=all)
fi

RESOLVED_FILES=()
for item in "${FILES[@]+"${FILES[@]}"}"; do
  if [[ "$item" = /* ]]; then
    RESOLVED_FILES+=("$item")
  else
    RESOLVED_FILES+=("$ROOT/$item")
  fi
done

run_host_link_check() {
  local targets_file="$1"
  command -v cmake >/dev/null 2>&1 || { echo "ERROR: cmake is required for --link-check" >&2; exit 1; }
  command -v ninja >/dev/null 2>&1 || { echo "ERROR: ninja is required for --link-check" >&2; exit 1; }

  local host_os
  host_os="$(uname -s)"
  local extra_cmake_args=()
  if [[ "$host_os" == "Darwin" ]]; then
    if [[ -z "${SDKROOT:-}" ]] && command -v xcrun >/dev/null 2>&1; then
      SDKROOT="$(xcrun --show-sdk-path 2>/dev/null || true)"
      if [[ -n "$SDKROOT" ]]; then
        export SDKROOT
        echo "[preflight]   macOS SDKROOT=$SDKROOT"
      fi
    fi
    if [[ -f /opt/homebrew/lib/cmake/zstd/zstdConfig.cmake || -f /usr/local/lib/cmake/zstd/zstdConfig.cmake ]]; then
      extra_cmake_args+=("-DCMAKE_DISABLE_FIND_PACKAGE_zstd=ON")
    fi
  fi

  if [[ ! -f "$BUILD_DIR/build.ninja" ]]; then
    echo "[preflight] Stage 4: Configuring local non-production Ninja build at $BUILD_DIR..."
    cmake -S "$ROOT" -B "$BUILD_DIR" -G Ninja \
      -DCMAKE_BUILD_TYPE=Debug \
      -DEDR_BUILD_TESTS=ON \
      -DEDR_ENABLE_COMPILER_CACHE=ON \
      -DEDR_WITH_YARA=OFF \
      -DEDR_REQUIRE_PCRE2=OFF \
      -DEDR_P0_RULE_IR_ALLOW_TEST_STUB=ON \
      "${extra_cmake_args[@]}"
  else
    echo "[preflight] Stage 4: Reusing existing Ninja build at $BUILD_DIR..."
  fi

  local available_file
  available_file="$(mktemp -t edr-preflight-ninja.XXXXXX)"
  ninja -C "$BUILD_DIR" -t targets all >"$available_file"

  local build_targets=("edr_agent")
  local skipped_win=()
  while IFS= read -r tgt; do
    [[ -z "$tgt" ]] && continue
    if grep -qE "^${tgt}:" "$available_file"; then
      build_targets+=("$tgt")
    else
      skipped_win+=("$tgt")
    fi
  done < "$targets_file"
  rm -f "$available_file"

  local jobs
  jobs="$(python3 -c 'import os; print(max(2, os.cpu_count() or 4))')"
  echo "[preflight]   Linking ${#build_targets[@]} host target(s): ${build_targets[*]}"
  cmake --build "$BUILD_DIR" --parallel "$jobs" --target "${build_targets[@]}"
  if [[ ${#skipped_win[@]} -gt 0 ]]; then
    echo "[preflight]   Note: ${#skipped_win[@]} impacted target(s) not enabled on $host_os host: ${skipped_win[*]}"
  fi
  echo "[preflight] Stage 4 PASS (host link check)"
}

run_mingw_link_check() {
  local targets_file="$1"
  local mingw_gcc="${2:-}"
  local deps_prefix="${EDR_MINGW_DEPS_PREFIX:-}"
  if [[ -z "$mingw_gcc" ]]; then
    echo "ERROR: --mingw-link requires x86_64-w64-mingw32-gcc in PATH or MINGW_PREFIX" >&2
    exit 1
  fi
  if [[ -z "$deps_prefix" || ! -d "$deps_prefix" ]]; then
    echo "ERROR: --mingw-link requires EDR_MINGW_DEPS_PREFIX pointing to prebuilt MinGW dependencies (OpenSSL/curl/SQLite/cJSON/PCRE2)" >&2
    exit 1
  fi
  command -v cmake >/dev/null 2>&1 || { echo "ERROR: cmake is required for --mingw-link" >&2; exit 1; }
  command -v ninja >/dev/null 2>&1 || { echo "ERROR: ninja is required for --mingw-link" >&2; exit 1; }

  local mingw_gxx="${mingw_gcc%-gcc}-g++"
  local mingw_rc="${mingw_gcc%-gcc}-windres"
  if [[ ! -f "$MINGW_BUILD_DIR/build.ninja" ]]; then
    echo "[preflight] Stage 5: Configuring MinGW Ninja build at $MINGW_BUILD_DIR..."
    cmake -S "$ROOT" -B "$MINGW_BUILD_DIR" -G Ninja \
      -DCMAKE_SYSTEM_NAME=Windows \
      -DCMAKE_SYSTEM_PROCESSOR=AMD64 \
      -DCMAKE_C_COMPILER="$mingw_gcc" \
      -DCMAKE_CXX_COMPILER="$mingw_gxx" \
      -DCMAKE_RC_COMPILER="$mingw_rc" \
      -DCMAKE_PREFIX_PATH="$deps_prefix" \
      -DCMAKE_BUILD_TYPE=Debug \
      -DEDR_BUILD_TESTS=ON \
      -DEDR_WITH_YARA=OFF \
      -DEDR_REQUIRE_PCRE2=OFF \
      -DEDR_P0_RULE_IR_ALLOW_TEST_STUB=ON
  else
    echo "[preflight] Stage 5: Reusing existing MinGW Ninja build at $MINGW_BUILD_DIR..."
  fi

  local available_file
  available_file="$(mktemp -t edr-preflight-mingw.XXXXXX)"
  ninja -C "$MINGW_BUILD_DIR" -t targets all >"$available_file"
  local build_targets=("edr_agent")
  while IFS= read -r tgt; do
    [[ -z "$tgt" ]] && continue
    if grep -qE "^${tgt}:" "$available_file"; then
      build_targets+=("$tgt")
    fi
  done < "$targets_file"
  rm -f "$available_file"

  local jobs
  jobs="$(python3 -c 'import os; print(max(2, os.cpu_count() or 4))')"
  echo "[preflight]   MinGW linking ${#build_targets[@]} target(s): ${build_targets[*]}"
  cmake --build "$MINGW_BUILD_DIR" --parallel "$jobs" --target "${build_targets[@]}"
  echo "[preflight] Stage 5 PASS (MinGW link check)"
}

if [[ ${#RESOLVED_FILES[@]} -eq 0 ]]; then
  echo "[preflight] No changed .c/.h/.inc files to scan; running git diff --check..."
  git -C "$ROOT" diff --check
  if [[ "$LINK_CHECK" -eq 1 ]]; then
    run_host_link_check "$IMPACTED_TARGETS_FILE"
  fi
  if [[ "$MINGW_LINK" -eq 1 ]]; then
    MINGW_GCC_PATH="$(command -v x86_64-w64-mingw32-gcc || true)"
    run_mingw_link_check "$IMPACTED_TARGETS_FILE" "$MINGW_GCC_PATH"
  fi
  echo "[preflight] PASS (0 source files)"
  exit 0
fi

echo "[preflight] Stage 1: Static MSVC/Windows pitfall & link-drift scan (${#RESOLVED_FILES[@]} file(s))..."
python3 - "$ROOT" "$IMPACTED_TARGETS_FILE" "${RESOLVED_FILES[@]}" <<'PY'
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(sys.argv[1]).resolve()
targets_out = pathlib.Path(sys.argv[2])
paths = [pathlib.Path(p) for p in sys.argv[3:]]
errors = []

WIN32_ONLY_RE = re.compile(r"^\s*#\s*(?:ifdef\s+_WIN32\b|if\s+defined\s*\(\s*_WIN32\s*\)|if\s+_WIN32\b)")
NON_WIN32_RE = re.compile(r"^\s*#\s*(?:ifndef\s+_WIN32\b|if\s+!\s*defined\s*\(\s*_WIN32\s*\))")
IF_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef)\b")
ELSE_RE = re.compile(r"^\s*#\s*(?:else|elif)\b")
ENDIF_RE = re.compile(r"^\s*#\s*endif\b")

# Known intentionally dormant or standalone src/*.c files not compiled by default
DORMANT_SRC_ALLOWLIST = {
    "src/ave/ave_stats.c",
    "src/command/eventlog.c",
    "src/core/agent_update.c",
    "src/forensic/forensic_trigger.c",
    "src/preprocess/p0_rule_golden_test.c",
}

cmake_files = [
    p for p in (
        list(root.glob("CMakeLists.txt"))
        + list((root / "src").rglob("CMakeLists.txt"))
        + list((root / "tests").glob("CMakeLists.txt"))
        + list((root / "cmake").glob("*.cmake"))
        + list((root / "tests").glob("*.cmake"))
    )
    if p.is_file()
]
cmake_corpus = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in cmake_files)

# Parse test targets and libraries for link-drift impact analysis
tests_cmake_text = (root / "tests" / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
cmake_vars = {}
for var_name, var_body in re.findall(r"set\s*\(\s*([A-Za-z0-9_]+)\s+(.*?)\)", tests_cmake_text, re.S):
    if not var_name.startswith(("CMAKE_", "EDR_")):
        cmake_vars[var_name] = var_body

def expand_tokens(body):
    out = body
    for _ in range(2):
        out = re.sub(r"\$\{([A-Za-z0-9_]+)\}", lambda m: cmake_vars.get(m.group(1), m.group(0)), out)
    return out

lib_sources = {}
for lib_name, lib_body in re.findall(r"add_library\s*\(\s*([A-Za-z0-9_]+)\s+(.*?)\)", tests_cmake_text, re.S):
    lib_sources[lib_name] = expand_tokens(lib_body)

exe_sources = {}
for exe_name, exe_body in re.findall(r"add_executable\s*\(\s*([A-Za-z0-9_]+)\s+(.*?)\)", tests_cmake_text, re.S):
    exe_sources[exe_name] = expand_tokens(exe_body)

exe_links = {}
for tgt_name, link_body in re.findall(r"target_link_libraries\s*\(\s*([A-Za-z0-9_]+)\s+(.*?)\)", tests_cmake_text, re.S):
    exe_links.setdefault(tgt_name, "")
    exe_links[tgt_name] += " " + link_body

def is_tracked(rel_path):
    res = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--error-unmatch", rel_path],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    return res.returncode == 0

impacted_exes = set()
impacted_stubs = set()
stub_files = sorted((root / "tests").rglob("*stub*.c"))
stub_texts = {
    p.relative_to(root).as_posix(): p.read_text(encoding="utf-8", errors="replace")
    for p in stub_files
}

changed_src_rels = []
changed_headers = []

for path in paths:
    if not path.is_file():
        errors.append(f"{path}: file not found")
        continue
    try:
        rel = path.resolve().relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    is_linux_only = rel.endswith(("_linux.c", "_linux.h")) or "/linux_" in rel
    is_test_c = (rel.startswith("tests/") or "/tests/" in f"/{rel}") and path.suffix == ".c"
    text = path.read_text(encoding="utf-8", errors="replace")
    lines = text.splitlines()

    if rel.startswith("src/") and path.suffix == ".c":
        changed_src_rels.append(rel)
        if not rel.endswith(("_linux.c", "_stub.c", "_none.c")):
            in_cmake = (rel in cmake_corpus) or (path.name in cmake_corpus)
            if not in_cmake and (rel not in DORMANT_SRC_ALLOWLIST or not is_tracked(rel)):
                errors.append(
                    f"{rel}: src/*.c file is not referenced in CMakeLists.txt / tests/CMakeLists.txt / *.cmake (link-drift risk)"
                )
    elif path.suffix in (".h", ".inc"):
        changed_headers.append(rel)

    # 1. C2095: chained assignment on atomic_* variables
    atomic_vars = set(
        re.findall(
            r"\b(?:atomic_(?:bool|char|schar|uchar|short|ushort|int|uint|long|ulong|llong|ullong|size_t|uintptr_t|intptr_t|int_least\w+|uint_least\w+|int_fast\w+|uint_fast\w+|flag)|_Atomic\s*\([^)]+\)|_Atomic\s+\w+)\s+(?:\*\s*)?([A-Za-z_]\w*)\b",
            text,
        )
    )
    if atomic_vars:
        for idx, line in enumerate(lines, 1):
            code = line.split("//", 1)[0]
            m = re.match(r"^\s*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*=", code)
            if m and (m.group(1) in atomic_vars or m.group(2) in atomic_vars):
                errors.append(f"{rel}:{idx}: chained assignment on atomic variable ({m.group(1)} = {m.group(2)} = ...) triggers MSVC C2095; use separate atomic_store() calls")

    # 2. C2011: <windows.h> included before <winsock2.h>
    win_line = None
    ws2_line = None
    for idx, line in enumerate(lines, 1):
        if re.match(r'^\s*#\s*include\s*[<"]windows\.h[>"]', line, re.IGNORECASE):
            if win_line is None:
                win_line = idx
        elif re.match(r'^\s*#\s*include\s*[<"]winsock2\.h[>"]', line, re.IGNORECASE):
            if ws2_line is None:
                ws2_line = idx
    if win_line is not None and ws2_line is not None and win_line < ws2_line:
        errors.append(f"{rel}:{win_line}: <windows.h> included before <winsock2.h> (line {ws2_line}); triggers MSVC C2011 winsock redefinition")

    # Track _WIN32 / !_WIN32 preprocessor guards for Windows-reachable checks
    stack = []  # "win32", "non_win32", "other"
    for idx, line in enumerate(lines, 1):
        if WIN32_ONLY_RE.match(line):
            stack.append("win32")
            continue
        if NON_WIN32_RE.match(line):
            stack.append("non_win32")
            continue
        if IF_RE.match(line):
            stack.append("other")
            continue
        if ELSE_RE.match(line):
            if stack:
                if stack[-1] == "win32":
                    stack[-1] = "non_win32"
                elif stack[-1] == "non_win32":
                    stack[-1] = "win32"
            continue
        if ENDIF_RE.match(line):
            if stack:
                stack.pop()
            continue

        in_non_win32 = "non_win32" in stack
        code = line.split("//", 1)[0]

        # 3. Hardcoded "/tmp/" in Windows-reachable tests/*.c (excluding synthetic event metadata fields)
        prev_code = lines[idx - 2].split("//", 1)[0] if idx >= 2 else ""
        if (is_test_c and not in_non_win32 and '"/tmp/' in code and
                not re.search(r'\b(?:file_path|exe_path|script_path|parent_path)\b', prev_code + " " + code)):
            errors.append(f"{rel}:{idx}: hardcoded \"/tmp/...\" path in Windows-reachable test (fails on Windows runners; use GetTempPathA/CreateDirectoryA or #ifndef _WIN32)")

        # 4. Unguarded POSIX-only APIs/fields in non-Linux-only .c files
        if path.suffix == ".c" and not is_linux_only and not in_non_win32:
            if re.search(r"(?:\.|->)st_blocks\b", code):
                errors.append(f"{rel}:{idx}: struct stat.st_blocks is POSIX-only (not present on MSVC struct _stat)")
            if re.search(r"\b(?:setenv|unsetenv)\s*\(", code):
                errors.append(f"{rel}:{idx}: setenv/unsetenv are POSIX-only (use _putenv_s on Windows or guard with #ifndef _WIN32)")

# Identify impacted test executables and stub files
search_needles = set()
for rel in changed_src_rels + changed_headers:
    search_needles.add(rel)
    search_needles.add(pathlib.Path(rel).name)

# Include sources under src/ that include modified headers
if changed_headers:
    header_names = [pathlib.Path(h).name for h in changed_headers]
    for src_c in (root / "src").rglob("*.c"):
        src_text = src_c.read_text(encoding="utf-8", errors="replace")
        if any(f'#include "{hn}"' in src_text or f"/{hn}" in src_text for hn in header_names):
            search_needles.add(src_c.relative_to(root).as_posix())
            search_needles.add(src_c.name)

# Identify directly edited tests/*.c
for path in paths:
    try:
        rel = path.resolve().relative_to(root).as_posix()
    except ValueError:
        rel = path.as_posix()
    if rel.startswith("tests/") and path.suffix == ".c":
        search_needles.add(rel)
        search_needles.add(path.name)

impacted_libs = {
    lib for lib, body in lib_sources.items()
    if any(needle in body for needle in search_needles)
}
for exe, body in exe_sources.items():
    links = exe_links.get(exe, "")
    if any(needle in body for needle in search_needles) or any(lib in body or lib in links for lib in impacted_libs):
        impacted_exes.add(exe)
    # Also scan test .c file inclusions if header changed
    if changed_headers:
        test_c = root / "tests" / f"{exe}.c"
        if test_c.is_file():
            ttext = test_c.read_text(encoding="utf-8", errors="replace")
            if any(pathlib.Path(h).name in ttext for h in changed_headers):
                impacted_exes.add(exe)

# Check stub files referencing changed symbols/headers
exported_syms = set()
for p in paths:
    if p.is_file():
        ptext = p.read_text(encoding="utf-8", errors="replace")
        exported_syms.update(re.findall(r"\b(edr_[A-Za-z0-9_]+)\s*\(", ptext))
for stub_rel, stext in stub_texts.items():
    if any(pathlib.Path(h).name in stext for h in changed_headers) or any(sym in stext for sym in exported_syms):
        impacted_stubs.add(stub_rel)

if impacted_exes:
    sorted_exes = sorted(impacted_exes)
    print(f"[preflight]   Impacted test targets ({len(sorted_exes)}): {' '.join(sorted_exes)}")
    targets_out.write_text("\n".join(sorted_exes) + "\n", encoding="utf-8")
if impacted_stubs:
    print(f"[preflight]   Check companion stub file(s): {' '.join(sorted(impacted_stubs))}")

if errors:
    for err in errors:
        print(f"ERROR: {err}", file=sys.stderr)
    sys.exit(1)
print("[preflight] Stage 1 PASS")
PY

MINGW_GCC=""
if [[ -n "${MINGW_PREFIX:-}" && -x "${MINGW_PREFIX%/}/bin/x86_64-w64-mingw32-gcc" ]]; then
  MINGW_GCC="${MINGW_PREFIX%/}/bin/x86_64-w64-mingw32-gcc"
elif command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1; then
  MINGW_GCC="$(command -v x86_64-w64-mingw32-gcc)"
fi

DEPS_PREFIX="${EDR_MINGW_DEPS_PREFIX:-}"

if [[ -n "$MINGW_GCC" ]]; then
  echo "[preflight] Stage 2: MinGW-w64 Windows syntax check ($MINGW_GCC)..."
  INC_FLAGS=(
    "-I$ROOT/include"
    "-I$ROOT/src/ave"
    "-I$ROOT/src/collector"
    "-I$ROOT/src/pmfe"
    "-I$ROOT/third_party/tomlc99"
    "-I$ROOT/third_party/cjson"
    "-I$ROOT/third_party/nanopb"
    "-I$ROOT/third_party/windivert"
    "-I$ROOT/src/proto"
    "-I$ROOT/third_party/lz4"
  )
  if [[ -n "$DEPS_PREFIX" && -d "$DEPS_PREFIX/include" ]]; then
    INC_FLAGS+=("-I$DEPS_PREFIX/include")
  fi
  for f in "${RESOLVED_FILES[@]}"; do
    [[ "$f" != *.c ]] && continue
    base="$(basename "$f")"
    case "$base" in
      *_linux.c|*_stub.c|*_none.c)
        echo "[preflight]   SKIP (non-Windows TU): $f"
        continue
        ;;
    esac
    if [[ -z "$DEPS_PREFIX" ]] && grep -qE '^\s*#\s*include\s*[<"](sqlite3\.h|openssl/|curl/|yara(\.h|/)|pcre2\.h|zstd\.h)' "$f"; then
      echo "[preflight]   SKIP (needs EDR_MINGW_DEPS_PREFIX for external headers): $f"
      continue
    fi
    "$MINGW_GCC" -std=c11 -fsyntax-only -Wall -Wextra -Werror=implicit-function-declaration -Wno-unused-parameter \
      -D_WIN32 -D_CRT_SECURE_NO_WARNINGS -D_CRT_NONSTDC_NO_WARNINGS \
      -DEDR_OS_WINDOWS=1 -DEDR_HAVE_NANOPB=1 -DPB_FIELD_32BIT=1 \
      "${INC_FLAGS[@]}" "$f"
    echo "[preflight]   OK (MinGW -D_WIN32): $f"
  done
else
  echo "[preflight] Stage 2 SKIP: x86_64-w64-mingw32-gcc not found"
fi

echo "[preflight] Stage 3: git diff --check..."
git -C "$ROOT" diff --check

if [[ "$LINK_CHECK" -eq 1 ]]; then
  run_host_link_check "$IMPACTED_TARGETS_FILE"
fi
if [[ "$MINGW_LINK" -eq 1 ]]; then
  run_mingw_link_check "$IMPACTED_TARGETS_FILE" "$MINGW_GCC"
fi

echo "[preflight] ALL PASSED"
