"""Temporary fixed-755 standalone probe; standard library only, no Agent consumers."""
import argparse
import ctypes
import hashlib
import json
import ntpath
import os
from pathlib import Path
import re
import shutil
import subprocess
import threading
import time

PIN = "65b0930ed080304c0e3f582ccd51f7418cd3e2eaa173112f08f7d31f9ed535d3"
FLAGS = ["/nologo", "/std:c11", "/experimental:c11atomics", "/O2", "/Ob2", "/MD", "/DNDEBUG"]
FILE_CAP = 4 * 1024 * 1024
TOTAL_CAP = 32 * 1024 * 1024
OUTPUT_CAP = 1024 * 1024
ROW_CAP = 16384
ALLOW = {"probe.c", "atomic-layout.inc", "layout.json", "identity.json", "measurement.json",
         "receipt.json", "probe.i", "probe.asm", "compile.txt", "preprocess.txt", "link.txt",
         "disasm.txt", "symbols.txt", "imports.txt", "run.txt"}


def need(ok, cause):
    if not ok:
        raise ValueError(cause)


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


def read_bound(path, cap=FILE_CAP):
    path = Path(path)
    need(path.is_file() and not path.is_symlink(), "file_type")
    before = path.stat()
    need(before.st_size <= cap, "file_bound")
    with path.open("rb") as stream:
        raw = stream.read(cap + 1)
    after = path.stat()
    need((before.st_size, before.st_mtime_ns, before.st_ino) ==
         (after.st_size, after.st_mtime_ns, after.st_ino) and len(raw) == after.st_size <= cap,
         "file_changed_or_bound")
    return raw


def save(path, value):
    raw = (json.dumps(value, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")
    need(len(raw) <= FILE_CAP, "json_bound")
    Path(path).write_bytes(raw)


def generate(source, output):
    raw = read_bound(source, 32768)
    lf = raw.replace(b"\r\n", b"\n")
    need(b"\r" not in lf and digest(lf) == PIN, "layout_source_pin_mismatch")
    text = lf.decode("ascii")
    patterns = [r"^#define SERVICE_COST_FIELDS 16u$", r"^#define SERVICE_COST_SITES 2u$",
                r"^typedef struct \{\n  atomic_ullong value\[SERVICE_COST_FIELDS\];\n  atomic_ullong active_start;\n\} ServiceCostSite;$",
                r"^static ServiceCostSite s_service_cost\[SERVICE_COST_SITES\];$",
                r"^static atomic_ullong s_service_cost_sequence;$"]
    sections = []
    spans = []
    for pattern in patterns:
        matches = list(re.finditer(pattern, text, re.MULTILINE))
        need(len(matches) == 1, "layout_declaration_not_unique")
        sections.append(matches[0].group())
        spans.append([matches[0].start(), matches[0].end()])
    generated = ("/* Extracted declarations only; source guard remains unchanged. */\n" +
                 "\n".join(sections) + "\n").encode("ascii")
    out = Path(output)
    out.mkdir(exist_ok=False)
    (out / "atomic-layout.inc").write_bytes(generated)
    metadata = dict(schema="edr.public.atomic-layout.v1", source_raw_sha256=digest(raw),
                    source_lf_sha256=digest(lf), source_raw_bytes=len(raw), source_lf_bytes=len(lf),
                    crlf_count=raw.count(b"\r\n"), lf_count=raw.count(b"\n"),
                    lone_cr_count=lf.count(b"\r"), normalized_spans=spans,
                    generated_sha256=digest(generated), source_pin=PIN,
                    declaration_count=5, object_count=35, source_guard_extracted=False)
    save(out / "layout.json", metadata)
    return metadata


def unique(pairs):
    result = {}
    for key, value in pairs:
        need(key not in result, "duplicate_json_key")
        result[key] = value
    return result


def select_stdatomic_header(compile_text):
    # /showIncludes names the wrapper and its implementation. Windows basename
    # semantics must not treat vcruntime_c11_stdatomic.h as stdatomic.h.
    paths = {}
    for line in compile_text.decode("utf-8", "replace").splitlines():
        match = re.fullmatch(r"Note: including file:[ \t]+(.+)", line, re.I)
        if not match:
            continue
        path = match.group(1).strip(" \t")
        if ntpath.basename(path).casefold() != "stdatomic.h":
            continue
        need(ntpath.isabs(path) and bool(ntpath.splitdrive(path)[0]) and
             not any(ord(c) < 32 or ord(c) == 127 for c in path), "actual_stdatomic_header_path_invalid")
        normalized = ntpath.normpath(path)
        paths.setdefault(ntpath.normcase(normalized), normalized)
    need(len(paths) == 1, "actual_stdatomic_header_not_unique")
    (selected,) = paths.values()
    return selected


def validate(raw):
    need(len(raw) <= ROW_CAP and len(raw.splitlines()) == 1, "measurement_output_bound_or_rows")
    row = json.loads(raw.decode("ascii"), object_pairs_hook=unique,
                     parse_constant=lambda _: (_ for _ in ()).throw(ValueError("nonfinite")))
    expected = {"schema", "macro", "atomic_size", "atomic_alignment", "site_size", "site_alignment",
                "array_size", "array_alignment", "value_offset", "active_start_offset", "site_stride",
                "sequence_size", "sequence_alignment", "fields", "sites", "object_count", "guard_satisfied", "all_objects_lock_free",
                "service_eligible", "operations_checked", "operations_status", "objects"}
    need(type(row) is dict and set(row) == expected and row["schema"] == "edr.public.atomic-capability.v1",
         "measurement_schema")
    for key in ("macro", "atomic_size", "atomic_alignment", "site_size", "site_alignment", "array_size",
                "array_alignment", "value_offset", "active_start_offset", "site_stride", "sequence_size", "sequence_alignment",
                "fields", "sites", "object_count", "operations_checked"):
        need(type(row[key]) is int and 0 <= row[key] <= 65536, "measurement_numeric")
    need(row["macro"] in (0, 1, 2) and row["fields"] == 16 and row["sites"] == 2 and
         row["object_count"] == 35, "measurement_inventory")
    size, align, stride = row["atomic_size"], row["atomic_alignment"], row["site_size"]
    need(0 < size <= 256 and 0 < align <= 256 and size % align == 0 and
         row["site_alignment"] >= align and stride >= 17 * size and stride % row["site_alignment"] == 0 and
         row["array_size"] == stride * 2 and row["array_alignment"] == row["site_alignment"] and
         row["site_stride"] == stride and row["value_offset"] == 0 and row["active_start_offset"] == 16 * size and
         row["sequence_size"] == size and row["sequence_alignment"] == align, "measurement_layout")
    need(type(row["objects"]) is list and len(row["objects"]) == 35, "measurement_objects")
    for i, obj in enumerate(row["objects"]):
        need(type(obj) is dict and set(obj) == {"index", "site", "field", "offset", "alignment_remainder", "lock_free"},
             "object_schema")
        for key in ("index", "site", "field", "offset", "alignment_remainder"):
            need(type(obj[key]) is int and 0 <= obj[key] <= 65536, "object_numeric")
        need(obj["index"] == i and obj["site"] == i // 17 and obj["field"] == i % 17 and
             obj["offset"] == (0 if i == 34 else (i // 17) * stride + (i % 17) * size) and
             obj["alignment_remainder"] < align and type(obj["lock_free"]) is bool, "object_layout")
    all_free = all(obj["lock_free"] for obj in row["objects"])
    for key in ("guard_satisfied", "all_objects_lock_free", "service_eligible"):
        need(type(row[key]) is bool, "measurement_boolean")
    need(row["guard_satisfied"] == (row["macro"] == 2) and row["all_objects_lock_free"] == all_free and
         row["service_eligible"] is False, "measurement_qualification")
    need((not all_free and row["operations_checked"] == 0 and row["operations_status"] == "negative_ineligible") or
         (all_free and row["operations_checked"] == 35 and row["operations_status"] == "semantic_pass_only"),
         "measurement_operation_semantics")
    return row


class ToolFailure(RuntimeError):
    def __init__(self, receipt):
        super().__init__(receipt["failure"])
        self.receipt = receipt


class WindowsJob:
    """Bound trusted compiler descendants; never run arbitrary downloaded tools."""
    def __init__(self, process):
        self.handle = None
        if os.name != "nt":
            return
        from ctypes import wintypes as w
        class Basic(ctypes.Structure):
            _fields_ = [("ProcessTime", ctypes.c_int64), ("JobTime", ctypes.c_int64),
                        ("Flags", w.DWORD), ("MinWS", ctypes.c_size_t), ("MaxWS", ctypes.c_size_t),
                        ("Active", w.DWORD), ("Affinity", ctypes.c_size_t), ("Priority", w.DWORD), ("Scheduling", w.DWORD)]
        class Info(ctypes.Structure):
            _fields_ = [("Basic", Basic), ("IO", ctypes.c_uint64 * 6),
                        ("ProcessMemory", ctypes.c_size_t), ("JobMemory", ctypes.c_size_t),
                        ("PeakProcess", ctypes.c_size_t), ("PeakJob", ctypes.c_size_t)]
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.argtypes = [w.LPVOID, w.LPCWSTR]; k.CreateJobObjectW.restype = w.HANDLE
        k.SetInformationJobObject.argtypes = [w.HANDLE, ctypes.c_int, w.LPVOID, w.DWORD]
        k.AssignProcessToJobObject.argtypes = [w.HANDLE, w.HANDLE]
        k.TerminateJobObject.argtypes = [w.HANDLE, w.UINT]
        k.CloseHandle.argtypes = [w.HANDLE]
        self.k = k
        handle = k.CreateJobObjectW(None, None)
        need(bool(handle), "job_create")
        self.handle = handle
        info = Info()
        info.Basic.Flags = 0x2000 | 0x8  # kill on close, at most four active descendants
        info.Basic.Active = 4
        if not k.SetInformationJobObject(handle, 9, ctypes.byref(info), ctypes.sizeof(info)) or not k.AssignProcessToJobObject(handle, w.HANDLE(int(process._handle))):
            self.close()
            raise ValueError("job_assign_or_limit")

    def resume(self, process):
        if not self.handle:
            return
        # Popen closes its primary-thread handle. Reopen the sole suspended
        # thread through documented Toolhelp APIs, after Job assignment and
        # before any compiler/loader code can spawn children. No NT API hook.
        from ctypes import wintypes as w
        class ThreadEntry(ctypes.Structure):
            _fields_ = [("size", w.DWORD), ("usage", w.DWORD), ("thread_id", w.DWORD),
                        ("owner_pid", w.DWORD), ("base_priority", w.LONG),
                        ("delta_priority", w.LONG), ("flags", w.DWORD)]
        k = self.k
        k.CreateToolhelp32Snapshot.argtypes = [w.DWORD, w.DWORD]
        k.CreateToolhelp32Snapshot.restype = w.HANDLE
        k.Thread32First.argtypes = [w.HANDLE, ctypes.POINTER(ThreadEntry)]
        k.Thread32Next.argtypes = [w.HANDLE, ctypes.POINTER(ThreadEntry)]
        k.OpenThread.argtypes = [w.DWORD, w.BOOL, w.DWORD]; k.OpenThread.restype = w.HANDLE
        k.ResumeThread.argtypes = [w.HANDLE]; k.ResumeThread.restype = w.DWORD
        snapshot = k.CreateToolhelp32Snapshot(4, 0)
        need(snapshot not in (None, ctypes.c_void_p(-1).value), "thread_snapshot")
        thread = None
        began = time.monotonic()
        try:
            entry = ThreadEntry(); entry.size = ctypes.sizeof(entry)
            exists = k.Thread32First(snapshot, ctypes.byref(entry))
            for _ in range(65536):
                if not exists or time.monotonic() - began >= 1:
                    break
                if entry.owner_pid == process.pid:
                    thread = k.OpenThread(2, False, entry.thread_id)
                    need(bool(thread), "primary_thread_open")
                    need(k.ResumeThread(thread) == 1, "primary_thread_resume")
                    return
                exists = k.Thread32Next(snapshot, ctypes.byref(entry))
            raise ValueError("primary_thread_not_found_or_bound")
        finally:
            if thread:
                k.CloseHandle(thread)
            k.CloseHandle(snapshot)

    def close(self):
        if self.handle:
            self.k.CloseHandle(self.handle)
            self.handle = None


def run_tool(argv, cwd, seconds=25, cap=OUTPUT_CAP, file_caps=(), bound_directory=False):
    began = time.monotonic()
    receipt = dict(argv=[str(a) for a in argv], timeout_seconds=seconds, output_cap=cap,
                   returncode=None, failure=None, terminal_known=False)
    chunks = [bytearray(), bytearray()]
    exceeded = threading.Event()
    process = job = None
    threads = []
    def files_exceeded():
        if any(p.exists() and p.stat().st_size > limit for p, limit in file_caps):
            return True
        if bound_directory:
            # Fixed compiler work directory, not a filesystem/disassembly crawler.
            entries = list(Path(cwd).iterdir())
            if len(entries) > 32:
                return True
            sizes = [p.stat().st_size for p in entries if p.is_file()]
            return any(n > FILE_CAP for n in sizes) or sum(sizes) > TOTAL_CAP
        return False
    def drain(stream, bucket):
        try:
            while True:
                block = stream.read(4096)
                if not block:
                    break
                remaining = cap - len(bucket)
                bucket.extend(block[:max(0, remaining)])
                if len(block) > remaining:
                    exceeded.set()
        finally:
            stream.close()
    try:
        environment = dict(os.environ, VSLANG="1033")
        if bound_directory:
            environment.update(TMP=str(Path(cwd).resolve()), TEMP=str(Path(cwd).resolve()))
        # Only selected paths/identities are recorded, never this environment.
        process = subprocess.Popen([str(a) for a in argv], cwd=cwd, env=environment,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                   creationflags=4 if os.name == "nt" else 0)  # CREATE_SUSPENDED
        job = WindowsJob(process)
        job.resume(process)
        for stream, bucket in zip((process.stdout, process.stderr), chunks):
            thread = threading.Thread(target=drain, args=(stream, bucket), daemon=True)
            thread.start(); threads.append(thread)
        while process.poll() is None:
            if exceeded.is_set():
                receipt["failure"] = "tool_output_bound"; break
            if time.monotonic() - began >= seconds:
                receipt["failure"] = "tool_timeout"; break
            if files_exceeded():
                receipt["failure"] = "tool_file_bound"; break
            time.sleep(.02)
    except Exception as problem:
        receipt["failure"] = receipt["failure"] or type(problem).__name__ + ":" + str(problem)
    finally:
        if job:
            job.close()  # also terminates a still-running compiler child
        if process:
            if process.poll() is None:
                process.kill()
            try:
                receipt["returncode"] = process.wait(timeout=3)
                receipt["terminal_known"] = True
            except subprocess.TimeoutExpired:
                receipt["failure"] = receipt["failure"] or "tool_terminal_unknown"
        for thread in threads:
            thread.join(timeout=3)
        if any(t.is_alive() for t in threads):
            receipt["failure"] = receipt["failure"] or "tool_pipe_terminal_unknown"
    if exceeded.is_set():
        receipt["failure"] = receipt["failure"] or "tool_output_bound"
    if files_exceeded():
        receipt["failure"] = receipt["failure"] or "tool_file_bound"
    if receipt["returncode"] != 0:
        receipt["failure"] = receipt["failure"] or "tool_exit_nonzero_or_unknown"
    receipt.update(elapsed_seconds=round(time.monotonic()-began, 3),
                   stdout_bytes=len(chunks[0]), stderr_bytes=len(chunks[1]))
    receipt["text"] = bytes(chunks[0]) + bytes(chunks[1])
    return receipt


def native(args):
    output = Path(args.output)
    need(re.fullmatch(r"[0-9a-f]{32}", args.token) and re.fullmatch(r"[0-9a-f]{40}", args.source_sha), "identity_token")
    output.mkdir(exist_ok=False)
    work = output / "work"
    public = output / "public"
    work.mkdir(); public.mkdir()
    result = dict(schema="edr.public.atomic-probe-receipt.v1", token=args.token, source_sha=args.source_sha,
                  measurement_complete=False, service_eligible=False, helper_resolution="unresolved",
                  implementation_locking="unknown", capability="unknown", automatic_retry=False,
                  first_failure=None, compile_failure=None, run_failure=None, collector_failure=None,
                  tools=[], historical_header_identity="unknown_gap")
    stage = "preflight"
    began = time.monotonic()
    try:
        need(not os.environ.get("CL") and not os.environ.get("_CL_"), "implicit_cl_arguments")
        need(os.name == "nt" and args.native_arch == "arm64" and args.vc_version == "14.52.37025", "native_contract")
        need(re.fullmatch(r"10\.0\.\d+\.0", args.sdk_version), "sdk_version")
        compiler, dumpbin, linker = [Path(p).resolve() for p in (args.compiler, args.dumpbin, args.linker)]
        need(re.search(r"[\\/]VC[\\/]Tools[\\/]MSVC[\\/]14\.52\.37025[\\/]bin[\\/]Hostarm64[\\/]arm64[\\/]cl\.exe$", str(compiler), re.I), "compiler_host_target_version")
        need(dumpbin.parent == compiler.parent == linker.parent and dumpbin.name.lower() == "dumpbin.exe" and linker.name.lower() == "link.exe", "same_toolchain_tools")
        repo = Path(args.repo).resolve()
        source_dir = repo / "tests/pipeline_stop_diag"
        stage = "generation"
        generate(source_dir / "service_substage_frontier.inc", work / "generated")
        shutil.copyfile(work / "generated/atomic-layout.inc", work / "atomic-layout.inc")
        shutil.copyfile(work / "generated/layout.json", public / "layout.json")
        shutil.copyfile(source_dir / "atomic_capability.c", work / "probe.c")
        for name in ("probe.c", "atomic-layout.inc"):
            shutil.copyfile(work / name, public / name)
        identity = dict(compiler_path=str(compiler), compiler_sha256=digest(read_bound(compiler, 128*1024*1024)),
                        compiler_file_version=args.compiler_file_version, vc_tools_version=args.vc_version,
                        sdk_version=args.sdk_version, native_arch=args.native_arch, flags=FLAGS,
                        header_history="unknown: historical stdatomic.h bytes not captured",
                        source_sha=args.source_sha, token=args.token)
        save(public / "identity.json", identity)
        def tool(label, argv, seconds=25):
            nonlocal stage
            stage = label
            need(time.monotonic()-began < 180, "driver_deadline")
            r = run_tool(argv, work, seconds, bound_directory=True,
                         file_caps=[(work / n, FILE_CAP) for n in ("probe.i", "probe.asm", "probe.obj", "probe.exe")])
            text = r.pop("text")
            result["tools"].append(r)
            if label + ".txt" in ALLOW:
                (public / (label + ".txt")).write_bytes(text)
            if r["failure"]:
                raise ToolFailure(r)
            return text
        # /Bv reports actual compiler-pass versions; same compile emits source/assembly.
        compile_text = tool("compile", [compiler, *FLAGS, "/Bv", "/showIncludes", "/c", "/FAs", "/Faprobe.asm", "/Foprobe.obj", "probe.c"])
        stage = "header_identity"
        header = Path(select_stdatomic_header(compile_text)).resolve()
        identity.update(actual_stdatomic_path=str(header), actual_stdatomic_sha256=digest(read_bound(header)),
                        actual_stdatomic_bytes=header.stat().st_size,
                        dumpbin_sha256=digest(read_bound(dumpbin, 128*1024*1024)),
                        linker_sha256=digest(read_bound(linker, 128*1024*1024)))
        save(public / "identity.json", identity)
        tool("preprocess", [compiler, *FLAGS, "/P", "/Fiprobe.i", "probe.c"])
        for name in ("probe.i", "probe.asm"):
            (public / name).write_bytes(read_bound(work / name))
        tool("link", [linker, "/nologo", "/machine:arm64", "/out:probe.exe", "probe.obj"])
        identity.update(object_sha256=digest(read_bound(work / "probe.obj")),
                        executable_sha256=digest(read_bound(work / "probe.exe")),
                        generator_sha256=digest(read_bound(source_dir / "atomic_capability.py")),
                        driver_sha256=digest(read_bound(source_dir / "diagnose_atomic_capability.ps1")))
        save(public / "identity.json", identity)
        tool("disasm", [dumpbin, "/nologo", "/disasm", "probe.obj"])
        symbols = tool("symbols", [dumpbin, "/nologo", "/symbols", "probe.obj"])
        tool("imports", [dumpbin, "/nologo", "/imports", "probe.exe"])
        # Preserve every undefined symbol without classifying a name as a lock.
        result["undefined_symbols"] = [line.strip() for line in symbols.decode("utf-8", "replace").splitlines() if "UNDEF" in line]
        need(len(result["undefined_symbols"]) <= 256, "symbol_bound")
        run = tool("run", [work / "probe.exe"], seconds=5)
        stage = "collector"
        need(result["tools"][-1]["stderr_bytes"] == 0, "unexpected_probe_stderr")
        row = validate(run)
        save(public / "measurement.json", row)
        result["measurement_complete"] = True
        result["capability"] = "negative_ineligible" if not row["guard_satisfied"] or not row["all_objects_lock_free"] else "unknown"
    except Exception as problem:
        failure = dict(stage=stage, cause=type(problem).__name__ + ":" + str(problem))
        result["first_failure"] = failure
        if stage in ("compile", "preprocess", "link"):
            result["compile_failure"] = failure
        elif stage == "run":
            result["run_failure"] = failure
        elif stage in ("collector", "disasm", "symbols", "imports", "header_identity"):
            result["collector_failure"] = failure
    finally:
        result["elapsed_seconds"] = round(time.monotonic()-began, 3)
        try:
            entries = list(public.iterdir())
            need(len(entries) <= len(ALLOW) and all(p.name in ALLOW for p in entries), "artifact_allowlist")
            need(sum(p.stat().st_size for p in entries) <= TOTAL_CAP, "artifact_total_bound")
            result["files"] = {p.name: dict(bytes=len(read_bound(p)), sha256=digest(read_bound(p))) for p in entries}
        except Exception as problem:
            result["collector_failure"] = result["collector_failure"] or dict(stage="publication", cause=str(problem))
            # Never publish oversize or non-allowlisted bytes on a failure path.
            for p in public.iterdir():
                if p.is_file() and (p.name not in ALLOW or p.stat().st_size > FILE_CAP):
                    p.unlink()
        save(public / "receipt.json", result)
    print(json.dumps({k: result[k] for k in ("measurement_complete", "capability", "first_failure", "collector_failure")}))
    return 0 if result["measurement_complete"] and not result["first_failure"] and not result["collector_failure"] else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    gen = sub.add_parser("generate")
    gen.add_argument("--source", required=True); gen.add_argument("--output", required=True)
    run = sub.add_parser("native")
    for name in ("repo", "output", "compiler", "dumpbin", "linker", "token", "source-sha", "sdk-version", "vc-version", "native-arch", "compiler-file-version"):
        run.add_argument("--"+name, required=True)
    args = parser.parse_args()
    if args.mode == "generate":
        generate(args.source, args.output); return 0
    return native(args)


if __name__ == "__main__":
    raise SystemExit(main())
