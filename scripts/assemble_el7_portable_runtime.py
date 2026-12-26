#!/usr/bin/env python3
"""Assemble a compliant EL7 (glibc <= 2.17) portable runtime directory.

Produces bin/, lib/, and licenses/ matching BOTH:
  - edr-agent/scripts/package_linux_native.py
  - edr-backend/platform/internal/service/linux_release_package.go
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile

from package_linux_native import _HOST_LIBRARIES, runtime_member_role, runtime_profile

MAX_RUNTIME_MEMBERS = 4096
_COMPONENT = re.compile(r"^[A-Za-z0-9_+.-]+$")
_SKIP_STDLIB_DIRS = {
    "__pycache__",
    "test",
    "tests",
    "idlelib",
    "tkinter",
    "turtledemo",
    "ensurepip",
    "site-packages",
    "lib2to3",
    "distutils",
    "pydoc_data",
    "venv",
    "wsgiref",
    "unittest",
    "xmlrpc",
}
_SKIP_DYNLOAD_PREFIXES = (
    "_tkinter",
    "_curses",
    "_curses_panel",
    "_dbm",
    "_gdbm",
    "readline",
    "nis",
    "ossaudiodev",
    "audioop",
    "_test",
    "xxlimited",
    "_xx",
)
_DYNAMIC_LINKERS = {
    "ld-linux-x86-64.so.2",
    "ld-linux-aarch64.so.1",
}


def check_glibc_217(path: Path) -> None:
    out = subprocess.check_output(["readelf", "-V", str(path)], text=True, stderr=subprocess.DEVNULL)
    bad = sorted({
        f"{maj}.{min_}"
        for maj, min_ in re.findall(r"\bGLIBC_([0-9]+)\.([0-9]+)\b", out)
        if (int(maj), int(min_)) > (2, 17)
    })
    if bad:
        raise ValueError(f"{path} requires glibc > 2.17: {', '.join(bad)}")


def readelf_needed(path: Path) -> list[str]:
    out = subprocess.check_output(["readelf", "-d", str(path)], text=True, stderr=subprocess.DEVNULL)
    return re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", out)


def resolve_library(soname: str, search_dirs: list[Path], context_bin: Path | None = None) -> Path:
    for directory in search_dirs:
        candidate = directory / soname
        if candidate.is_file() or candidate.is_symlink():
            resolved = candidate.resolve(strict=True)
            if resolved.is_file():
                return resolved
    # Fallback: ask ldd on the context binary for its resolution.
    if context_bin is not None:
        env = os.environ.copy()
        env["LD_LIBRARY_PATH"] = ":".join(str(d) for d in search_dirs if d.is_dir())
        out = subprocess.check_output(["ldd", str(context_bin)], text=True, env=env, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            m = re.match(rf"^\s*{re.escape(soname)}\s*=>\s*(\S+)", line)
            if m and m.group(1) != "not":
                resolved = Path(m.group(1)).resolve(strict=True)
                if resolved.is_file():
                    return resolved
    raise FileNotFoundError(f"cannot locate shared library {soname} in container")


def sanitize_component(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_+.-]", "_", name).strip(".")
    return cleaned or "license"


def is_valid_runtime_path(rel_posix: str) -> bool:
    if len(rel_posix) > 240:
        return False
    parts = rel_posix.split("/")
    return len(parts) >= 3 and parts[0] == "runtime" and all(
        p not in (".", "..") and _COMPONENT.fullmatch(p) for p in parts
    )


def copy_regular(src: Path, dst: Path, mode: int) -> None:
    resolved = src.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"not a regular file: {src}")
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(resolved, dst)
    os.chmod(dst, mode)


def detect_python_home(explicit: Path | None) -> tuple[Path, str]:
    candidates = []
    if explicit is not None:
        candidates.append(explicit)
    candidates.extend([
        Path("/opt/python/cp310-cp310"),
        Path("/opt/python/cp311-cp311"),
        Path("/opt/python/cp312-cp312"),
    ])
    for root in candidates:
        if not root.is_dir():
            continue
        lib_dir = root / "lib"
        if not lib_dir.is_dir():
            continue
        for child in sorted(lib_dir.iterdir()):
            if re.fullmatch(r"python3\.[0-9]+", child.name) and (child / "encodings" / "__init__.py").is_file():
                bin_py = root / "bin" / child.name
                if not bin_py.exists():
                    bin_py = root / "bin" / "python3"
                if bin_py.exists():
                    return root.resolve(), child.name
    raise FileNotFoundError("cannot locate manylinux Python 3 installation")


def assemble(
    output: Path,
    build_dir: Path,
    deps_prefix: Path,
    python_home_arg: Path | None = None,
) -> dict[str, int]:
    python_home, py_ver = detect_python_home(python_home_arg)
    py_bin_src = python_home / "bin" / py_ver
    if not py_bin_src.exists():
        py_bin_src = python_home / "bin" / "python3"
    openssl_bin_src = deps_prefix / "tools" / "openssl" / "openssl"
    if not openssl_bin_src.is_file():
        raise FileNotFoundError(f"missing vcpkg openssl binary: {openssl_bin_src}")

    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True, exist_ok=True)
    (output / "bin").mkdir(parents=True, exist_ok=True)
    (output / "lib").mkdir(parents=True, exist_ok=True)
    (output / "licenses").mkdir(parents=True, exist_ok=True)

    # 1. Core runtime executables.
    py_dst = output / "bin" / "python3"
    ossl_dst = output / "bin" / "openssl"
    copy_regular(py_bin_src, py_dst, 0o755)
    copy_regular(openssl_bin_src, ossl_dst, 0o755)
    check_glibc_217(py_dst)
    check_glibc_217(ossl_dst)

    # 2. Pruned Python standard library (regular files only, <= 4096 members).
    stdlib_src = python_home / "lib" / py_ver
    stdlib_dst = output / "lib" / py_ver
    stdlib_files = 0
    for dirpath, dirnames, filenames in os.walk(stdlib_src, followlinks=False):
        rel_dir = Path(dirpath).relative_to(stdlib_src)
        top_part = rel_dir.parts[0] if rel_dir.parts else ""
        if top_part in _SKIP_STDLIB_DIRS or top_part.startswith("config-3."):
            dirnames[:] = []
            continue
        dirnames[:] = sorted(
            d for d in dirnames
            if d not in _SKIP_STDLIB_DIRS and not d.startswith("config-3.") and not (Path(dirpath) / d).is_symlink()
        )
        for fname in sorted(filenames):
            if fname.endswith((".pyc", ".pyo", ".a", ".o")):
                continue
            if rel_dir.parts == ("lib-dynload",) and fname.startswith(_SKIP_DYNLOAD_PREFIXES):
                continue
            src_file = Path(dirpath) / fname
            if src_file.is_symlink() or not src_file.is_file():
                continue
            rel_posix = f"runtime/lib/{py_ver}/{(rel_dir / fname).as_posix()}"
            if not is_valid_runtime_path(rel_posix):
                continue
            dst_file = stdlib_dst / rel_dir / fname
            is_so = fname.endswith(".so")
            copy_regular(src_file, dst_file, 0o755 if is_so else 0o644)
            if is_so:
                check_glibc_217(dst_file)
            stdlib_files += 1

    # 3. Collect all ELF roots for shared library BFS.
    search_dirs: list[Path] = [
        python_home / "lib",
        deps_prefix / "lib",
    ]
    internal_dir = Path("/opt/_internal")
    if internal_dir.is_dir():
        for lib_candidate in sorted(internal_dir.rglob("lib")):
            if lib_candidate.is_dir():
                search_dirs.append(lib_candidate)
    for sys_dir in ("/usr/lib64", "/lib64", "/usr/lib", "/lib"):
        p = Path(sys_dir)
        if p.is_dir():
            search_dirs.append(p)

    roots: list[Path] = [py_dst, ossl_dst]
    for name in (
        "edr_agent",
        "edr_linux_file_write",
        "edr_linux_ebpf_probe",
        "edr_linux_fanotify_writer",
        "forensic_collector_builtin",
    ):
        candidate = build_dir / name
        if candidate.is_file():
            roots.append(candidate)
    dynload_dst = stdlib_dst / "lib-dynload"
    if dynload_dst.is_dir():
        for so_file in sorted(dynload_dst.glob("*.so")):
            roots.append(so_file)

    copied_libs: dict[str, Path] = {}
    queue: list[tuple[str, Path]] = []
    seen_needed: set[str] = set()

    for elf_path in roots:
        for soname in readelf_needed(elf_path):
            if soname not in seen_needed:
                seen_needed.add(soname)
                queue.append((soname, elf_path))

    while queue:
        soname, ctx = queue.pop(0)
        if soname in _HOST_LIBRARIES or soname in _DYNAMIC_LINKERS or soname.startswith("libnss_"):
            continue
        if soname in copied_libs:
            continue
        rel_posix = f"runtime/lib/{soname}"
        if runtime_member_role(rel_posix) != "library":
            raise ValueError(f"required library name violates runtime contract: {soname}")
        src_lib = resolve_library(soname, search_dirs, context_bin=ctx)
        dst_lib = output / "lib" / soname
        copy_regular(src_lib, dst_lib, 0o755)
        check_glibc_217(dst_lib)
        copied_libs[soname] = dst_lib
        for sub_needed in readelf_needed(dst_lib):
            if sub_needed not in seen_needed:
                seen_needed.add(sub_needed)
                queue.append((sub_needed, dst_lib))

    # 4. Licenses.
    license_count = 0
    share_dir = deps_prefix / "share"
    if share_dir.is_dir():
        for pkg_dir in sorted(share_dir.iterdir()):
            cr = pkg_dir / "copyright"
            if cr.is_file() and cr.stat().st_size > 0:
                lname = f"{sanitize_component(pkg_dir.name)}.txt"
                rel_posix = f"runtime/licenses/{lname}"
                if is_valid_runtime_path(rel_posix):
                    copy_regular(cr, output / "licenses" / lname, 0o644)
                    license_count += 1
    py_license = stdlib_src / "LICENSE.txt"
    if not py_license.is_file():
        py_license = python_home / "share" / "doc" / "python" / "LICENSE"
    if py_license.is_file() and py_license.stat().st_size > 0:
        copy_regular(py_license, output / "licenses" / "python.txt", 0o644)
        license_count += 1
    if license_count == 0:
        fallback = output / "licenses" / "notice.txt"
        fallback.write_text("Portable EL7 runtime bundled with EDR Agent.\n", encoding="utf-8")
        os.chmod(fallback, 0o644)
        license_count = 1

    # 5. Validate full runtime inventory against package_linux_native rules.
    runtime_names = set()
    for path in sorted(output.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"symlink emitted in runtime: {path}")
        if path.is_file():
            mode = path.stat().st_mode
            if not stat.S_ISREG(mode) or mode & 0o7022:
                raise ValueError(f"invalid mode on runtime file {path}: {oct(mode)}")
            runtime_names.add(f"runtime/{path.relative_to(output).as_posix()}")
    if len(runtime_names) > MAX_RUNTIME_MEMBERS:
        raise ValueError(f"runtime exceeds member limit: {len(runtime_names)} > {MAX_RUNTIME_MEMBERS}")
    runtime_profile(runtime_names)

    # 6. Smoke-test bundled python3 (-I -S) and openssl with isolated OPENSSL_CONF.
    with tempfile.NamedTemporaryFile("w", suffix=".cnf", delete=False) as cnf:
        cnf.write("[req]\ndistinguished_name = edr_dn\n[edr_dn]\n")
        cnf_path = cnf.name
    try:
        env = {
            "PATH": f"{output / 'bin'}:/usr/bin:/bin",
            "LD_LIBRARY_PATH": str(output / "lib"),
            "OPENSSL_CONF": cnf_path,
        }
        subprocess.run(
            [str(py_dst), "-I", "-S", "-c", "import ssl, subprocess, urllib.request, json, hashlib; print('py-ok')"],
            env=env,
            check=True,
        )
        subprocess.run([str(ossl_dst), "version"], env=env, check=True)
    finally:
        os.unlink(cnf_path)

    return {
        "python_version": py_ver,
        "stdlib_files": stdlib_files,
        "shared_libs": len(copied_libs),
        "licenses": license_count,
        "total_members": len(runtime_names),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--build-dir", type=Path, required=True)
    parser.add_argument("--deps-prefix", type=Path, required=True)
    parser.add_argument("--python-home", type=Path, default=None)
    args = parser.parse_args()
    summary = assemble(args.output, args.build_dir, args.deps_prefix, args.python_home)
    print(f"OK: assembled EL7 portable runtime: {summary}")


if __name__ == "__main__":
    main()
