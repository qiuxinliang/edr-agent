#!/usr/bin/env bash
# Build an EL7 (glibc 2.17) x86_64 Linux Agent package inside manylinux2014.
#
# Modes:
#   1. Production portable release (default):
#      EDR_PCRE2_VCPKG_ROOT=/abs/vcpkg EDR_EL7_PORTABLE_RUNTIME=/abs/el7-runtime \
#        ./scripts/build_linux_el7_portable_docker.sh
#      Optionally set EDR_RELEASE_DIR=/abs/release-out to invoke prepare_linux_managed_release.py.
#
#   2. Explicit non-production verification build (for lab/host fanotify verification):
#      EDR_EL7_VERIFY_STUB=1 ./scripts/build_linux_el7_portable_docker.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
IMAGE="${EDR_EL7_DOCKER_IMAGE:-quay.io/pypa/manylinux2014_x86_64:latest}"
BUILD_DIR="${EDR_EL7_BUILD_DIR:-/tmp/edr-el7-portable-build}"
VERIFY_STUB="${EDR_EL7_VERIFY_STUB:-0}"
VCPKG_ROOT="${EDR_PCRE2_VCPKG_ROOT:-}"
RUNTIME_DIR="${EDR_EL7_PORTABLE_RUNTIME:-}"
RELEASE_DIR="${EDR_RELEASE_DIR:-}"
AGENT_VERSION="${EDR_AGENT_VERSION:-}"

ENGINE="${EDR_CONTAINER:-}"
if [[ -z "$ENGINE" ]]; then
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    ENGINE=docker
  elif command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
    ENGINE=podman
  fi
fi
if [[ -z "$ENGINE" ]]; then
  echo "ERROR: docker or podman is required" >&2
  exit 1
fi

mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd -P)"
if [[ "$VERIFY_STUB" != "1" ]]; then
  if [[ -z "$VCPKG_ROOT" || ! -d "$VCPKG_ROOT/.git" ]]; then
    echo "ERROR: production EL7 build requires EDR_PCRE2_VCPKG_ROOT pointing to clean locked vcpkg checkout" >&2
    exit 2
  fi
  if [[ -z "$RUNTIME_DIR" || ! -d "$RUNTIME_DIR" ]]; then
    echo "ERROR: production EL7 build requires EDR_EL7_PORTABLE_RUNTIME pointing to EL7 runtime dir" >&2
    exit 2
  fi
  VCPKG_ROOT="$(cd "$VCPKG_ROOT" && pwd -P)"
  RUNTIME_DIR="$(cd "$RUNTIME_DIR" && pwd -P)"
fi

MOUNTS=(-v "$ROOT:/src:ro" -v "$BUILD_DIR:/build")
if [[ -n "$VCPKG_ROOT" ]]; then MOUNTS+=(-v "$VCPKG_ROOT:/vcpkg-source:ro"); fi
if [[ -n "$RUNTIME_DIR" ]]; then MOUNTS+=(-v "$RUNTIME_DIR:/el7-runtime:ro"); fi

# Optional yum cache/local repo override for mirrors where vault.centos.org throttles.
"$ENGINE" run --rm "${MOUNTS[@]}" \
  -e "EDR_EL7_VERIFY_STUB=$VERIFY_STUB" \
  -e "EDR_AGENT_VERSION=$AGENT_VERSION" \
  "$IMAGE" \
  bash -ec '
set -euo pipefail
PY=/opt/python/cp310-cp310/bin/python3
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3 || true)"
fi
[[ -x "$PY" ]] || { echo "ERROR: python3 missing in container" >&2; exit 2; }

if [[ ! -f /usr/include/auparse.h || ! -f /usr/lib64/libauparse.a ]]; then
  yum install -y -q audit-libs-devel audit-libs-static libcap-ng-devel
fi

check_glibc_217() {
  local bin="$1"
  local bad
  bad="$(readelf -V "$bin" | grep -oE "GLIBC_[0-9]+\.[0-9]+" | sort -u | awk -F"[._]" "{if (\$2>2 || (\$2==2 && \$3>17)) print}" || true)"
  if [[ -n "$bad" ]]; then
    echo "ERROR: $bin requires glibc > 2.17: $bad" >&2
    exit 1
  fi
}

VERSION_ARGS=()
if [[ -n "${EDR_AGENT_VERSION:-}" ]]; then
  VERSION_ARGS+=("-DEDR_AGENT_VERSION_STRING=${EDR_AGENT_VERSION}")
fi

if [[ "$EDR_EL7_VERIFY_STUB" == "1" ]]; then
  cmake -B /build -S /src \
    -DCMAKE_BUILD_TYPE=Debug \
    -DEDR_WITH_LINUX_COLLECTOR=ON \
    -DEDR_WITH_LINUX_FILE_WRITE=OFF \
    -DEDR_BUILD_TESTS=ON \
    -DEDR_REQUIRE_PCRE2=OFF \
    -DEDR_P0_RULE_IR_ALLOW_TEST_STUB=ON \
    -DEDR_WITH_INGEST_HTTPS_OPENSSL=OFF \
    -DEDR_WITH_P0_RULES_OPENSSL=OFF \
    -DEDR_WITH_YARA=OFF \
    -DEDR_WITH_ZSTD=OFF \
    -DEDR_REQUIRE_SQLITE=OFF \
    -DEDR_WITH_FORENSIC_COLLECTOR=OFF \
    -DEDR_CAPNG_ARCHIVE=/usr/lib64/libcap-ng.so \
    -DPython3_EXECUTABLE="$PY" \
    "${VERSION_ARGS[@]+"${VERSION_ARGS[@]}"}"
  cmake --build /build --target edr_agent edr_linux_fanotify_writer -j"$(nproc 2>/dev/null || echo 4)"
  check_glibc_217 /build/edr_agent
  check_glibc_217 /build/edr_linux_fanotify_writer

  STAGE=/tmp/edr-el7-verify-pkg
  rm -rf "$STAGE"
  mkdir -p "$STAGE"
  cp /build/edr_agent "$STAGE/edr_agent"
  cp /build/edr_linux_fanotify_writer "$STAGE/edr_linux_fanotify_writer"
  if readelf -d "$STAGE/edr_agent" | grep -q "/opt/_internal/sqlite3/lib/libsqlite3.so"; then
    cp -L /opt/_internal/sqlite3/lib/libsqlite3.so "$STAGE/libsqlite3.so"
    check_glibc_217 "$STAGE/libsqlite3.so"
    patchelf --replace-needed /opt/_internal/sqlite3/lib/libsqlite3.so libsqlite3.so "$STAGE/edr_agent"
    patchelf --set-rpath "\$ORIGIN/../lib/edr-agent" "$STAGE/edr_agent"
  fi
  cp /src/install/linux/install.sh /src/install/linux/edr-ebpf-trace.sh \
     /src/install/linux/edr-agent-ebpf.service /src/install/linux/edr-agent.rules \
     /src/install/linux/edr-linux.bt /src/agent.toml.example \
     /src/config/profiles/linux_detection_strong.toml \
     /src/scripts/linux_isolate_host.sh /src/scripts/linux_isolate_iptables.sh \
     /src/install/linux/RUNTIME_REQUIREMENTS.md "$STAGE/"
  chmod 0755 "$STAGE/edr_agent" "$STAGE/edr_linux_fanotify_writer" \
    "$STAGE/install.sh" "$STAGE/edr-ebpf-trace.sh" \
    "$STAGE/linux_isolate_host.sh" "$STAGE/linux_isolate_iptables.sh"
  tar -czf /build/edr-agent-el7-verify-amd64.tar.gz -C "$STAGE" .
  echo "OK: /build/edr-agent-el7-verify-amd64.tar.gz"
else
  git config --global --add safe.directory /vcpkg-source
  PYTHONPATH=/src/scripts "$PY" -c "
from pathlib import Path
from produce_pcre2_matcher_contract import load_authority, verify_clean_pinned_vcpkg
verify_clean_pinned_vcpkg(Path(\"/vcpkg-source\"), load_authority()[0])
"
  git clone --quiet --no-hardlinks /vcpkg-source /tmp/edr-pcre2-vcpkg
  git -C /tmp/edr-pcre2-vcpkg remote set-url origin https://github.com/microsoft/vcpkg.git
  /tmp/edr-pcre2-vcpkg/bootstrap-vcpkg.sh -disableMetrics
  /tmp/edr-pcre2-vcpkg/vcpkg install pkgconf --classic --triplet x64-linux --x-install-root=/tmp/edr-file-write-libs
  VCPKG_KEEP_ENV_VARS=PKG_CONFIG PKG_CONFIG="/tmp/edr-file-write-libs/x64-linux/tools/pkgconf/pkgconf" \
    /tmp/edr-pcre2-vcpkg/vcpkg install libbpf --classic --triplet x64-linux --x-install-root=/tmp/edr-file-write-libs
  export PKG_CONFIG_PATH="/tmp/edr-file-write-libs/x64-linux/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

  cmake -B /build -S /src \
    -DCMAKE_BUILD_TYPE=Release \
    -DEDR_WITH_LINUX_COLLECTOR=ON \
    -DEDR_WITH_LINUX_FILE_WRITE=ON \
    -DEDR_REQUIRE_PCRE2=ON \
    -DEDR_WITH_INGEST_HTTPS_OPENSSL=ON \
    -DEDR_REQUIRE_HTTPS_REST=ON \
    -DEDR_BUILD_TESTS=OFF \
    -DEDR_PCRE2_PRODUCER_TARGET=linux/amd64 \
    -DEDR_PCRE2_VCPKG_ROOT=/tmp/edr-pcre2-vcpkg \
    -DEDR_CAPNG_ARCHIVE=/usr/lib64/libcap-ng.so \
    -DPython3_EXECUTABLE="$PY" \
    "${VERSION_ARGS[@]+"${VERSION_ARGS[@]}"}"
  cmake --build /build --target edr_agent forensic_collector -j"$(nproc 2>/dev/null || echo 4)"
  for b in /build/edr_agent /build/edr_linux_file_write /build/edr_linux_ebpf_probe /build/edr_linux_fanotify_writer; do
    check_glibc_217 "$b"
  done
  "$PY" /src/scripts/package_linux_native.py /build amd64 \
    "/tmp/edr-file-write-libs/x64-linux/share/libbpf/copyright" \
    --portable-runtime /el7-runtime
fi
'

if [[ "$VERIFY_STUB" != "1" && -n "$RELEASE_DIR" ]]; then
  python3 "$ROOT/scripts/prepare_linux_managed_release.py" \
    "$BUILD_DIR/edr-agent-linux-amd64.zip" amd64 "$RELEASE_DIR"
fi
