#!/usr/bin/env bash
# Build an EL7 (glibc 2.17) Linux Agent package (amd64 or arm64) inside manylinux2014.
#
# Modes:
#   1. Production portable release (default):
#      EDR_EL7_ARCH=amd64 EDR_PCRE2_VCPKG_ROOT=/abs/vcpkg \
#        ./scripts/build_linux_el7_portable_docker.sh
#      Optionally set:
#        EDR_EL7_ARCH=arm64                 (default: amd64)
#        EDR_EL7_PORTABLE_RUNTIME=/abs/rt   (auto-assembled inside container if omitted)
#        EDR_VCPKG_DOWNLOADS=/abs/dl-cache  (shared tarball cache for non-PCRE2 deps)
#        EDR_RELEASE_DIR=/abs/release-out   (invokes prepare_linux_managed_release.py)
#        EDR_AGENT_VERSION=x.y.z            (overrides CMakeLists.txt version)
#
#   2. Explicit non-production verification build (for lab/host fanotify verification):
#      EDR_EL7_VERIFY_STUB=1 ./scripts/build_linux_el7_portable_docker.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${EDR_EL7_ARCH:-amd64}"
case "$ARCH" in
  amd64|x86_64)
    ARCH=amd64
    PLATFORM="linux/amd64"
    ARCH_TAG="x86_64"
    TRIPLET="x64-linux"
    PCRE2_TARGET="linux/amd64"
    ;;
  arm64|aarch64)
    ARCH=arm64
    PLATFORM="linux/arm64"
    ARCH_TAG="aarch64"
    TRIPLET="arm64-linux"
    PCRE2_TARGET="linux/arm64"
    ;;
  *)
    echo "ERROR: unsupported EDR_EL7_ARCH=$ARCH (expected amd64 or arm64)" >&2
    exit 2
    ;;
esac

BUILD_DIR="${EDR_EL7_BUILD_DIR:-/tmp/edr-el7-portable-build-${ARCH}}"
VERIFY_STUB="${EDR_EL7_VERIFY_STUB:-0}"
VCPKG_ROOT="${EDR_PCRE2_VCPKG_ROOT:-}"
VCPKG_DOWNLOADS_DIR="${EDR_VCPKG_DOWNLOADS:-}"
VCPKG_BINCACHE_DIR="${EDR_VCPKG_BINCACHE:-}"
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

if [[ "$VERIFY_STUB" == "1" ]]; then
  IMAGE="${EDR_EL7_DOCKER_IMAGE:-quay.io/pypa/manylinux2014_${ARCH_TAG}:latest}"
else
  if [[ -n "${EDR_EL7_DOCKER_IMAGE:-}" ]]; then
    IMAGE="$EDR_EL7_DOCKER_IMAGE"
  else
    IMAGE="edr-el7-portable-builder:${ARCH_TAG}"
    if ! "$ENGINE" image inspect "$IMAGE" >/dev/null 2>&1; then
      echo "Building ${IMAGE} (${PLATFORM}) from scripts/Dockerfile.el7-portable-builder..."
      "$ENGINE" build --platform "$PLATFORM" \
        --build-arg "ARCH_TAG=${ARCH_TAG}" \
        -t "$IMAGE" \
        -f "$ROOT/scripts/Dockerfile.el7-portable-builder" \
        "$ROOT/scripts"
    fi
  fi
fi

mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd -P)"
if [[ "$VERIFY_STUB" != "1" ]]; then
  if [[ -z "$VCPKG_ROOT" || ! -d "$VCPKG_ROOT/.git" ]]; then
    echo "ERROR: production EL7 build requires EDR_PCRE2_VCPKG_ROOT pointing to clean locked vcpkg checkout" >&2
    exit 2
  fi
  VCPKG_ROOT="$(cd "$VCPKG_ROOT" && pwd -P)"
  if [[ -n "$RUNTIME_DIR" ]]; then
    if [[ ! -d "$RUNTIME_DIR" ]]; then
      echo "ERROR: EDR_EL7_PORTABLE_RUNTIME directory not found: $RUNTIME_DIR" >&2
      exit 2
    fi
    RUNTIME_DIR="$(cd "$RUNTIME_DIR" && pwd -P)"
  fi
fi

MOUNTS=(-v "$ROOT:/src:ro" -v "$BUILD_DIR:/build")
if [[ -n "$VCPKG_ROOT" ]]; then MOUNTS+=(-v "$VCPKG_ROOT:/vcpkg-source:ro"); fi
if [[ -n "$RUNTIME_DIR" ]]; then MOUNTS+=(-v "$RUNTIME_DIR:/el7-runtime:ro"); fi
if [[ -n "$VCPKG_DOWNLOADS_DIR" ]]; then
  mkdir -p "$VCPKG_DOWNLOADS_DIR"
  VCPKG_DOWNLOADS_DIR="$(cd "$VCPKG_DOWNLOADS_DIR" && pwd -P)"
  MOUNTS+=(-v "$VCPKG_DOWNLOADS_DIR:/vcpkg-downloads")
fi
if [[ -n "$VCPKG_BINCACHE_DIR" ]]; then
  mkdir -p "$VCPKG_BINCACHE_DIR"
  VCPKG_BINCACHE_DIR="$(cd "$VCPKG_BINCACHE_DIR" && pwd -P)"
  MOUNTS+=(-v "$VCPKG_BINCACHE_DIR:/vcpkg-bincache")
fi

HAS_EXTERNAL_RUNTIME=0
if [[ -n "$RUNTIME_DIR" ]]; then HAS_EXTERNAL_RUNTIME=1; fi

"$ENGINE" run --rm --platform "$PLATFORM" "${MOUNTS[@]}" \
  -e "EDR_EL7_VERIFY_STUB=$VERIFY_STUB" \
  -e "EDR_AGENT_VERSION=$AGENT_VERSION" \
  -e "EDR_TARGET_ARCH=$ARCH" \
  -e "EDR_TRIPLET=$TRIPLET" \
  -e "EDR_PCRE2_TARGET=$PCRE2_TARGET" \
  -e "EDR_HAS_EXTERNAL_RUNTIME=$HAS_EXTERNAL_RUNTIME" \
  "$IMAGE" \
  bash -ec '
set -euo pipefail
PY=/opt/python/cp310-cp310/bin/python3
if [[ ! -x "$PY" ]]; then
  PY="$(command -v python3 || true)"
fi
[[ -x "$PY" ]] || { echo "ERROR: python3 missing in container" >&2; exit 2; }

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
  if [[ ! -f /usr/include/auparse.h || ! -f /usr/lib64/libauparse.a ]]; then
    yum install -y -q audit-libs-devel audit-libs-static libcap-ng-devel
  fi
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
  tar -czf "/build/edr-agent-el7-verify-${EDR_TARGET_ARCH}.tar.gz" -C "$STAGE" .
  echo "OK: /build/edr-agent-el7-verify-${EDR_TARGET_ARCH}.tar.gz"
else
  git config --global --add safe.directory /vcpkg-source
  PYTHONPATH=/src/scripts "$PY" -c "
from pathlib import Path
from produce_pcre2_matcher_contract import load_authority, verify_clean_pinned_vcpkg
verify_clean_pinned_vcpkg(Path(\"/vcpkg-source\"), load_authority()[0])
"
  git clone --quiet --no-hardlinks /vcpkg-source /tmp/edr-pcre2-vcpkg
  git -C /tmp/edr-pcre2-vcpkg remote set-url origin https://github.com/microsoft/vcpkg.git

  # Use devtoolset-10 GCC 10 for C11/C++17 (e.g. stdatomic.h in elfutils) while targeting EL7 glibc 2.17.
  if [[ -x /opt/rh/devtoolset-10/root/usr/bin/gcc ]]; then
    export CC=/opt/rh/devtoolset-10/root/usr/bin/gcc
    export CXX=/opt/rh/devtoolset-10/root/usr/bin/g++
  fi

  # Use container native cmake, ninja, and python3 (CentOS 7 libstdc++
  # cannot run vcpkg prebuilt Linux ninja binary, and arm64 has no x64 tools).
  export VCPKG_FORCE_SYSTEM_BINARIES=1
  /tmp/edr-pcre2-vcpkg/bootstrap-vcpkg.sh -disableMetrics

  if [[ -d /vcpkg-downloads ]]; then
    export VCPKG_DOWNLOADS=/vcpkg-downloads
  fi
  if [[ -d /vcpkg-bincache ]]; then
    export VCPKG_DEFAULT_BINARY_CACHE=/vcpkg-bincache
  fi

  DEPS_ROOT=/tmp/edr-deps
  DEPS_PREFIX="${DEPS_ROOT}/${EDR_TRIPLET}"
  VCPKG_KEEP_ENV_VARS="CC;CXX" \
    /tmp/edr-pcre2-vcpkg/vcpkg install pkgconf --classic --triplet "$EDR_TRIPLET" --x-install-root="$DEPS_ROOT"
  VCPKG_KEEP_ENV_VARS="PKG_CONFIG;CC;CXX" PKG_CONFIG="${DEPS_PREFIX}/tools/pkgconf/pkgconf" \
    /tmp/edr-pcre2-vcpkg/vcpkg install \
      libbpf \
      "openssl[tools]" \
      "curl[http2]" \
      sqlite3 \
      zstd \
      yara \
      --classic --triplet "$EDR_TRIPLET" --x-install-root="$DEPS_ROOT"

  export PKG_CONFIG_PATH="${DEPS_PREFIX}/lib/pkgconfig:${DEPS_PREFIX}/share/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"

  # Keep PCRE2 producer isolated from shared download/binary cache overrides per its contract.
  unset VCPKG_DOWNLOADS VCPKG_DEFAULT_BINARY_CACHE

  # Provide official UAPI BPF/BTF headers bundled in libbpf source tarball for older EL7 x86_64 kernels.
  LIBBPF_UAPI_FLAGS=()
  if [[ ! -f /usr/include/linux/btf.h ]]; then
    LIBBPF_TAR=""
    for cand in /vcpkg-downloads/libbpf-libbpf-v*.tar.gz /tmp/edr-pcre2-vcpkg/downloads/libbpf-libbpf-v*.tar.gz; do
      if [[ -f "$cand" ]]; then LIBBPF_TAR="$cand"; break; fi
    done
    if [[ -n "$LIBBPF_TAR" ]]; then
      rm -rf /tmp/edr-libbpf-uapi
      mkdir -p /tmp/edr-libbpf-uapi/linux
      for hdr in bpf.h bpf_common.h btf.h; do
        tar -xzf "$LIBBPF_TAR" --wildcards --strip-components=4 -C /tmp/edr-libbpf-uapi/linux "libbpf-*/include/uapi/linux/${hdr}"
      done
      LIBBPF_UAPI_FLAGS+=("-DCMAKE_C_FLAGS=-I/tmp/edr-libbpf-uapi")
    fi
  fi

  # Clean any prior partial CMake cache before configuring.
  rm -rf /build/CMakeCache.txt /build/CMakeFiles

  cmake -B /build -S /src \
    -DCMAKE_BUILD_TYPE=Release \
    -DCMAKE_TOOLCHAIN_FILE=/tmp/edr-pcre2-vcpkg/scripts/buildsystems/vcpkg.cmake \
    -DVCPKG_MANIFEST_MODE=OFF \
    -DVCPKG_INSTALLED_DIR="$DEPS_ROOT" \
    -DVCPKG_TARGET_TRIPLET="$EDR_TRIPLET" \
    -DCMAKE_C_COMPILER="$CC" \
    -DCMAKE_CXX_COMPILER="$CXX" \
    "${LIBBPF_UAPI_FLAGS[@]+"${LIBBPF_UAPI_FLAGS[@]}"}" \
    -DCMAKE_PREFIX_PATH="$DEPS_PREFIX" \
    -DOPENSSL_ROOT_DIR="$DEPS_PREFIX" \
    -DOPENSSL_USE_STATIC_LIBS=ON \
    -DSQLite3_INCLUDE_DIR="${DEPS_PREFIX}/include" \
    -DSQLite3_LIBRARY="${DEPS_PREFIX}/lib/libsqlite3.a" \
    -DEDR_WITH_LINUX_COLLECTOR=ON \
    -DEDR_WITH_LINUX_FILE_WRITE=ON \
    -DEDR_REQUIRE_PCRE2=ON \
    -DEDR_WITH_INGEST_HTTPS_OPENSSL=ON \
    -DEDR_REQUIRE_HTTPS_REST=ON \
    -DEDR_WITH_HTTP2_CURL=ON \
    -DEDR_WITH_ZSTD=ON \
    -DEDR_WITH_YARA=ON \
    -DEDR_REQUIRE_YARA=ON \
    -DEDR_REQUIRE_SQLITE=ON \
    -DEDR_WITH_FORENSIC_COLLECTOR=ON \
    -DEDR_BUILD_TESTS=OFF \
    -DEDR_PCRE2_PRODUCER_TARGET="$EDR_PCRE2_TARGET" \
    -DEDR_PCRE2_VCPKG_ROOT=/tmp/edr-pcre2-vcpkg \
    -DEDR_CAPNG_ARCHIVE=/usr/lib64/libcap-ng.so \
    -DPython3_EXECUTABLE="$PY" \
    "${VERSION_ARGS[@]+"${VERSION_ARGS[@]}"}" 2>&1 | tee /build/configure.log

  cmake --build /build --target edr_agent forensic_collector -j"$(nproc 2>/dev/null || echo 4)" 2>&1 | tee /build/build.log

  for b in /build/edr_agent /build/edr_linux_file_write /build/edr_linux_ebpf_probe /build/edr_linux_fanotify_writer /build/forensic_collector_builtin; do
    check_glibc_217 "$b"
  done

  if [[ "$EDR_HAS_EXTERNAL_RUNTIME" == "1" ]]; then
    RUNTIME_PATH=/el7-runtime
  else
    RUNTIME_PATH=/tmp/edr-el7-runtime
    PYTHONPATH=/src/scripts "$PY" /src/scripts/assemble_el7_portable_runtime.py \
      --output "$RUNTIME_PATH" \
      --build-dir /build \
      --deps-prefix "$DEPS_PREFIX"
  fi

  "$PY" /src/scripts/package_linux_native.py /build "$EDR_TARGET_ARCH" \
    "${DEPS_PREFIX}/share/libbpf/copyright" \
    --portable-runtime "$RUNTIME_PATH"
fi
'

if [[ "$VERIFY_STUB" != "1" && -n "$RELEASE_DIR" ]]; then
  PREP_VERSION_ARGS=()
  if [[ -n "$AGENT_VERSION" ]]; then
    PREP_VERSION_ARGS+=(--version "$AGENT_VERSION")
  fi
  python3 "$ROOT/scripts/prepare_linux_managed_release.py" \
    "$BUILD_DIR/edr-agent-linux-${ARCH}.zip" "$ARCH" "$RELEASE_DIR" \
    "${PREP_VERSION_ARGS[@]+"${PREP_VERSION_ARGS[@]}"}"

  if [[ "${EDR_SIGN_VIA_UTM:-0}" == "1" ]]; then
    RESOLVED_VERSION="${AGENT_VERSION}"
    if [[ -z "$RESOLVED_VERSION" ]]; then
      RESOLVED_VERSION="$(python3 -c 'import re, sys; from pathlib import Path; m = re.search(r"project\(edr_agent\s+VERSION\s+(\d+\.\d+\.\d+)\b", Path(sys.argv[1]).read_text(encoding="utf-8")); assert m; print(m[1])' "$ROOT/CMakeLists.txt")"
    fi
    RELEASE_PARENT="$(dirname "$RELEASE_DIR")"
    SIGNED_OUT="${EDR_SIGNED_RELEASE_DIR:-${RELEASE_DIR}-signed}"
    python3 "$ROOT/scripts/sign_linux_release_via_utm.py" \
      --input-root "$RELEASE_PARENT" \
      --output-root "$SIGNED_OUT" \
      --version "$RESOLVED_VERSION" \
      --arch "$ARCH"
  fi
fi
