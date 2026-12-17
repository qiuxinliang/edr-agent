#!/usr/bin/env bash
# Fast local preflight targeting recurring historical Windows/MSVC build errors
# before pushing to CI:
#   1. Static MSVC/Windows pitfall scanner (<0.2s):
#      - C2095 chained assignments on atomic_* variables
#      - C2011 <windows.h> included before <winsock2.h>
#      - Hardcoded "/tmp/" paths in Windows-reachable tests/*.c
#      - Unguarded POSIX-only st_blocks / setenv( / unsetenv( in Windows-reachable .c files
#   2. MinGW-w64 -fsyntax-only check (-D_WIN32 -Werror=implicit-function-declaration)
#   3. git diff --check
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
MODE="changed"
FILES=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all-changed)
      MODE="changed"
      shift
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

Runs fast static MSVC/Windows pitfall checks, optional MinGW-w64 Windows
syntax checks (when x86_64-w64-mingw32-gcc is available), and git diff --check.
Defaults to modified/untracked .c/.h files in the edr-agent working tree.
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

if [[ ${#RESOLVED_FILES[@]} -eq 0 ]]; then
  echo "[preflight] No changed .c/.h/.inc files to scan; running git diff --check..."
  git -C "$ROOT" diff --check
  echo "[preflight] PASS (0 source files)"
  exit 0
fi

echo "[preflight] Stage 1: Static MSVC/Windows pitfall scan (${#RESOLVED_FILES[@]} file(s))..."
python3 - "$ROOT" "${RESOLVED_FILES[@]}" <<'PY'
import pathlib
import re
import sys

root = pathlib.Path(sys.argv[1]).resolve()
paths = [pathlib.Path(p) for p in sys.argv[2:]]
errors: list[str] = []

WIN32_ONLY_RE = re.compile(r"^\s*#\s*(?:ifdef\s+_WIN32\b|if\s+defined\s*\(\s*_WIN32\s*\)|if\s+_WIN32\b)")
NON_WIN32_RE = re.compile(r"^\s*#\s*(?:ifndef\s+_WIN32\b|if\s+!\s*defined\s*\(\s*_WIN32\s*\))")
IF_RE = re.compile(r"^\s*#\s*(?:if|ifdef|ifndef)\b")
ELSE_RE = re.compile(r"^\s*#\s*(?:else|elif)\b")
ENDIF_RE = re.compile(r"^\s*#\s*endif\b")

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
    stack: list[str] = []  # "win32", "non_win32", "other"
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

        # 3. Hardcoded "/tmp/" in Windows-reachable tests/*.c
        if is_test_c and not in_non_win32 and '"/tmp/' in code:
            errors.append(f"{rel}:{idx}: hardcoded \"/tmp/...\" path in Windows-reachable test (fails on Windows runners; use GetTempPathA/CreateDirectoryA or #ifndef _WIN32)")

        # 4. Unguarded POSIX-only APIs/fields in non-Linux-only .c files
        if path.suffix == ".c" and not is_linux_only and not in_non_win32:
            if re.search(r"(?:\.|->)st_blocks\b", code):
                errors.append(f"{rel}:{idx}: struct stat.st_blocks is POSIX-only (not present on MSVC struct _stat)")
            if re.search(r"\b(?:setenv|unsetenv)\s*\(", code):
                errors.append(f"{rel}:{idx}: setenv/unsetenv are POSIX-only (use _putenv_s on Windows or guard with #ifndef _WIN32)")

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
echo "[preflight] ALL PASSED"
