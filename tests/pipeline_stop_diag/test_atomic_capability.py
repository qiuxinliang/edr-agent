"""Targeted contracts; host execution is not MSVC/ARM64 acceptance."""
import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("atomic_probe", HERE / "atomic_capability.py")
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def fixture():
    return dict(schema="edr.public.atomic-capability.v1", macro=2, atomic_size=8, atomic_alignment=8,
                site_size=136, site_alignment=8, array_size=272, array_alignment=8,
                value_offset=0, active_start_offset=128, site_stride=136, sequence_size=8, sequence_alignment=8,
                fields=16, sites=2, object_count=35, guard_satisfied=True, all_objects_lock_free=True,
                service_eligible=False, operations_checked=35, operations_status="semantic_pass_only",
                objects=[dict(index=i, site=i//17, field=i%17, offset=0 if i == 34 else i*8,
                              alignment_remainder=0, lock_free=True) for i in range(35)])


def raw(row):
    return (json.dumps(row, separators=(",", ":"))+"\n").encode("ascii")


class AtomicContracts(unittest.TestCase):
    def test_layout_real_pin_lf_crlf_and_no_business(self):
        source = (HERE / "service_substage_frontier.inc").read_bytes().replace(b"\r\n", b"\n")
        self.assertNotIn(b"\r", source)
        # Exercise both actual byte representations, even on an LF host checkout.
        for checkout_eol, checkout_source in (("lf", source), ("crlf", source.replace(b"\n", b"\r\n"))):
            with self.subTest(checkout_eol=checkout_eol), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / "checkout.inc").write_bytes(checkout_source)
                checkout = probe.generate(root / "checkout.inc", root / "checkout")
                # Canonicalize before expanding LF; expanding raw CRLF makes CRCRLF.
                lf_source = (root / "checkout.inc").read_bytes().replace(b"\r\n", b"\n")
                (root / "lf.inc").write_bytes(lf_source)
                (root / "crlf.inc").write_bytes(lf_source.replace(b"\n", b"\r\n"))
                a = probe.generate(root / "lf.inc", root / "lf")
                b = probe.generate(root / "crlf.inc", root / "crlf")
                self.assertEqual(checkout["generated_sha256"], a["generated_sha256"])
                self.assertEqual(a["generated_sha256"], b["generated_sha256"])
                self.assertNotEqual(a["source_raw_sha256"], b["source_raw_sha256"])
                self.assertEqual(a["crlf_count"], 0)
                self.assertEqual(b["crlf_count"], lf_source.count(b"\n"))
                self.assertGreater(b["crlf_count"], 0)
                text = (root / "lf/atomic-layout.inc").read_text()
                self.assertNotIn("_Static_assert", text)
                self.assertNotIn("s_service_cost_disabled", text)
                self.assertNotIn("service_cost_clock", text)
                self.assertEqual(text.count("static "), 2)

    def test_layout_any_change_rejected_before_output(self):
        source = (HERE / "service_substage_frontier.inc").read_bytes().replace(b"\r\n", b"\n")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for i, raw_source in enumerate((source+b"\n", source.replace(b"16u", b"15u", 1),
                                           source.replace(b"\n", b"\r", 1),
                                           source.replace(b"\n", b"\r\r\n"))):
                (root / "changed.inc").write_bytes(raw_source)
                with self.assertRaisesRegex(ValueError, "pin_mismatch"):
                    probe.generate(root / "changed.inc", root / str(i))
                self.assertFalse((root / str(i)).exists())

    def test_stdatomic_header_exact_basename_selection(self):
        wrapper = r"C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\MSVC\14.52.37025\include\stdatomic.h"
        implementation = wrapper.replace("stdatomic.h", "vcruntime_c11_stdatomic.h")
        # The two actual /showIncludes lines from the failed native compile.
        wrapper_line = "Note: including file: " + wrapper
        implementation_line = "Note: including file:  " + implementation
        actual_pair = wrapper_line + "\n" + implementation_line + "\n"
        for text in (wrapper_line, actual_pair, implementation_line + "\n" + wrapper_line,
                     wrapper_line + "\n" + wrapper_line,
                     wrapper_line + "\nNote: including file: " + wrapper.upper().replace("\\", "/"),
                     "Note: including file:\t" + wrapper + "\t",
                     actual_pair + "Compiler Passes:\n " + wrapper + "\nwarning: " + wrapper):
            with self.subTest(valid=text):
                self.assertEqual(probe.select_stdatomic_header(text.encode("ascii")), wrapper)
        for text in ("", implementation_line, "warning: " + wrapper_line,
                     "Compiler Passes:\n " + wrapper, 'Note: including file: "' + wrapper + '"',
                     "Note: including file:" + wrapper,
                     wrapper_line.replace("stdatomic.h", "mystdatomic.h"),
                     wrapper_line + "\nNote: including file: D:\\other\\stdatomic.h"):
            with self.subTest(rejected=text), self.assertRaisesRegex(ValueError, "actual_stdatomic_header_not_unique"):
                probe.select_stdatomic_header(text.encode("ascii"))
        for path in ("stdatomic.h", r"C:relative\stdatomic.h", r"\include\stdatomic.h",
                     "C:\\bad\x00\\stdatomic.h"):
            with self.subTest(malformed=path), self.assertRaisesRegex(ValueError, "actual_stdatomic_header_path_invalid"):
                probe.select_stdatomic_header(("Note: including file: " + path).encode("ascii"))

    def test_positive_is_semantic_only(self):
        row = probe.validate(raw(fixture()))
        self.assertFalse(row["service_eligible"])
        self.assertEqual(row["operations_status"], "semantic_pass_only")

    def test_negative_and_macro_not_object_equivalence(self):
        row = fixture()
        row.update(macro=1, guard_satisfied=False)
        self.assertEqual(probe.validate(raw(row))["operations_checked"], 35)
        for i in range(35):
            negative = copy.deepcopy(row)
            negative["objects"][i]["lock_free"] = False
            negative.update(all_objects_lock_free=False, operations_checked=0, operations_status="negative_ineligible")
            self.assertEqual(probe.validate(raw(negative))["operations_checked"], 0)
            negative["operations_checked"] = 35
            with self.assertRaisesRegex(ValueError, "operation_semantics"):
                probe.validate(raw(negative))

    def test_schema_bounds_and_incomplete_rejected(self):
        for payload in (b"", raw(fixture()) * 2, raw(fixture())[:-3], b" "*(probe.ROW_CAP+1),
                        raw(fixture()).replace(b'"macro":2', b'"macro":2,"macro":2')):
            with self.assertRaises((ValueError, UnicodeError)):
                probe.validate(payload)
        mutations = [("object_count", 34), ("service_eligible", True), ("macro", True), ("site_stride", 8),
                     ("sequence_size", 4), ("operations_status", "all_pass"), ("atomic_alignment", 0)]
        for key, value in mutations:
            row = fixture(); row[key] = value
            with self.assertRaises(ValueError):
                probe.validate(raw(row))
        for change in (lambda r: r["objects"].pop(), lambda r: r["objects"][34].update(offset=272),
                       lambda r: r["objects"][0].update(address=123), lambda r: r["objects"][0].update(lock_free=1)):
            row = fixture(); change(row)
            with self.assertRaises(ValueError):
                probe.validate(raw(row))

    def test_real_process_failure_timeout_output_and_file_bound(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for program, kwargs, cause in (
                ("raise SystemExit(7)", {}, "tool_exit_nonzero_or_unknown"),
                ("import time; time.sleep(10)", {"seconds": .1}, "tool_timeout"),
                ("print('x'*4096)", {"cap": 32}, "tool_output_bound"),
                ("from pathlib import Path; Path('large').write_bytes(b'x'*4096)",
                 {"file_caps": [(root / "large", 32)]}, "tool_file_bound")):
                result = probe.run_tool([sys.executable, "-I", "-c", program], root, **kwargs)
                self.assertEqual(result["failure"], cause)
                self.assertTrue(result["terminal_known"])
                self.assertLessEqual(result["stdout_bytes"], kwargs.get("cap", probe.OUTPUT_CAP))

    def test_native_refuses_host_and_preserves_unknown_receipt(self):
        if os.name == "nt":
            self.skipTest("host-only native rejection; real Windows probe is a separate workflow step")
        with tempfile.TemporaryDirectory() as directory:
            class Args:
                output = str(Path(directory) / "case")
                token = "a"*32
                source_sha = "b"*40
                native_arch = "arm64"
                vc_version = "14.52.37025"
            self.assertEqual(probe.native(Args()), 1)
            receipt = json.loads((Path(Args.output) / "public/receipt.json").read_text())
            self.assertFalse(receipt["measurement_complete"])
            self.assertEqual(receipt["capability"], "unknown")
            self.assertEqual(receipt["helper_resolution"], "unresolved")
            self.assertEqual(receipt["implementation_locking"], "unknown")
            self.assertEqual(receipt["first_failure"]["stage"], "preflight")
            self.assertEqual(list((Path(Args.output)/"public").iterdir()), [Path(Args.output)/"public/receipt.json"])

    def test_real_host_c_semantics_only(self):
        if os.name == "nt":
            self.skipTest("non-Windows host semantics are separate from the native MSVC measurement")
        compiler = shutil.which("clang")
        if not compiler:
            self.skipTest("clang host semantic test unavailable, not MSVC acceptance")
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            probe.generate(HERE / "service_substage_frontier.inc", root / "generated")
            shutil.copyfile(HERE / "atomic_capability.c", root / "generated/probe.c")
            compiled = probe.run_tool([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                       "probe.c", "-o", "probe"], root / "generated")
            self.assertIsNone(compiled["failure"], compiled["text"])
            result = probe.run_tool([root / "generated/probe"], root / "generated", seconds=2)
            self.assertIsNone(result["failure"], result["text"])
            measured = probe.validate(result["text"])
            self.assertEqual(measured["object_count"], 35)
            self.assertEqual(measured["operations_checked"], 35)
            self.assertFalse(measured["service_eligible"])
            # Synthetic negative control of this C branch, not a lock-free finding:
            # force one measured result false without changing any provider/layout.
            source = (root / "generated/probe.c").read_text()
            original = "atomic_is_lock_free(objects[i]) ? 1 : 0"
            self.assertEqual(source.count(original), 1)
            (root / "generated/negative.c").write_text(source.replace(original,
                "i == 7u ? 0 : (atomic_is_lock_free(objects[i]) ? 1 : 0)"))
            compiled = probe.run_tool([compiler, "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                       "negative.c", "-o", "negative"], root / "generated")
            self.assertIsNone(compiled["failure"], compiled["text"])
            result = probe.run_tool([root / "generated/negative"], root / "generated", seconds=2)
            self.assertIsNone(result["failure"], result["text"])
            negative = probe.validate(result["text"])
            self.assertEqual(negative["operations_checked"], 0)
            self.assertEqual(negative["operations_status"], "negative_ineligible")

    def test_real_powershell_public_contract(self):
        pwsh = os.environ.get("ATOMIC_TEST_PWSH") or shutil.which("pwsh")
        if not pwsh:
            self.skipTest("public PowerShell contract runtime unavailable")
        with tempfile.TemporaryDirectory() as directory:
            base = [pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File",
                    str(HERE / "diagnose_atomic_capability.ps1"), "-PublicContractOnly",
                    "-Token", "a"*32, "-SourceSha", "b"*40, "-OutputDirectory", str(Path(directory) / "unused")]
            result = probe.run_tool(base, HERE, seconds=10)
            self.assertIsNone(result["failure"], result["text"])
            self.assertFalse(json.loads(result["text"])["native_executed"])
            for key, value in (("-Token", "INVALID"), ("-SourceSha", "b"*39), ("-OutputDirectory", "relative")):
                bad = list(base); bad[bad.index(key)+1] = value
                self.assertIsNotNone(probe.run_tool(bad, HERE, seconds=10)["failure"])
            # A public AST-only extraction tests boolean conflict without native execution
            # (PowerShell -File does not portably bind bool literals from process argv).
            for fixture_path in (
                    Path(directory)/"fixture tools/VC/Tools/MSVC/14.52.37025/bin/Hostarm64/arm64/cl.exe",
                    Path(directory)/"fixture tools/VC/Tools/MSVC/14.52.37025/bin/Hostarm64/arm64/dumpbin.exe",
                    Path(directory)/"fixture tools/VC/Tools/MSVC/14.52.37025/bin/Hostarm64/arm64/link.exe",
                    Path(directory)/"fixture tools/Git/usr/bin/link.exe"):
                fixture_path.parent.mkdir(parents=True, exist_ok=True)
                fixture_path.write_bytes(b"")
                fixture_path.chmod(0o755)  # discovery only; never execute fixture files
            collector = Path(directory)/"argv_collector.py"
            collector.write_text("import json,sys; print(json.dumps(sys.argv[1:]))\n")
            script = """
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$ast=[Management.Automation.Language.Parser]::ParseFile($args[0],[ref]$null,[ref]$null)
foreach($functionName in @('Assert-AtomicProbeContract','Resolve-AtomicProbeToolchain')) {
  $fn=$ast.Find({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $functionName},$true)
  . ([scriptblock]::Create($fn.Extent.Text))
}
foreach($name in @('Service','Backlog','Retention','Pressure')) {
  $p=@{Token=('a'*32);SourceSha=('b'*40);OutputDirectory=$args[1]};$p[$name]=$true
  try { Assert-AtomicProbeContract @p; throw 'conflict_accepted' } catch { if($_.Exception.Message -ne 'probe_conflicting_diagnosis'){throw} }
}
foreach($name in @('ImplicitBefore','ImplicitAfter')) {
  $p=@{Token=('a'*32);SourceSha=('b'*40);OutputDirectory=$args[1]};$p[$name]='/Od'
  try { Assert-AtomicProbeContract @p; throw 'implicit_accepted' } catch { if($_.Exception.Message -ne 'probe_implicit_cl_arguments'){throw} }
}
$toolRoot=Join-Path $args[2] 'fixture tools/VC/Tools/MSVC/14.52.37025'
$bin=Join-Path $toolRoot 'bin/Hostarm64/arm64'
$git=Join-Path $args[2] 'fixture tools/Git/usr/bin'
$python=$args[3];$collector=$args[4];$consumer=$args[5]
$originalPath=$env:PATH
try {
  foreach($order in @('msvc-first','git-first')) {
    $dirs=if($order -eq 'msvc-first') {@($bin,$git)} else {@($git,$bin)}
    $env:PATH=$dirs -join [IO.Path]::PathSeparator
    if(@((Get-Command link.exe -CommandType Application -ErrorAction Stop).Source).Count -ne 2) { throw 'fixture_requires_two_real_discovery_candidates' }
    $tools=Resolve-AtomicProbeToolchain -ToolRoot $toolRoot
    foreach($entry in @(@('Compiler','cl.exe'),@('Dumpbin','dumpbin.exe'),@('Linker','link.exe'))) {
      $path=$tools.($entry[0])
      if($path -isnot [string] -or $path -ne (Get-Item -LiteralPath (Join-Path $bin $entry[1])).FullName) { throw 'tool_not_single_bound_path' }
    }
    $argv=@(& $python -I $collector --compiler $tools.Compiler --dumpbin $tools.Dumpbin --linker $tools.Linker | ConvertFrom-Json)
    if($LASTEXITCODE -ne 0 -or $argv.Count -ne 6 -or $argv[1] -ne $tools.Compiler -or $argv[3] -ne $tools.Dumpbin -or $argv[5] -ne $tools.Linker) { throw 'tool_argv_not_single_complete_paths' }
    # Real argparse + real native preflight, deliberately ineligible before any
    # fixture executable could be opened/executed. No acceptance-rule stub.
    $out=Join-Path $args[2] ("public-parser-"+$order)
    & $python -I $consumer native --repo $args[2] --output $out --compiler $tools.Compiler `
      --dumpbin $tools.Dumpbin --linker $tools.Linker --token ('a'*32) --source-sha ('b'*40) `
      --sdk-version '10.0.26100.0' --vc-version 'public_contract_ineligible' --native-arch arm64 --compiler-file-version 'not_executed'
    if($LASTEXITCODE -ne 1) { throw 'real_parser_did_not_reach_expected_preflight' }
    $receipt=Get-Content -LiteralPath (Join-Path $out 'public/receipt.json') -Raw | ConvertFrom-Json
    if($receipt.first_failure.stage -ne 'preflight' -or $receipt.first_failure.cause -ne 'ValueError:native_contract' -or $receipt.tools.Count -ne 0) { throw 'fixture_tool_execution_not_prevented' }
  }
  foreach($name in @('cl.exe','dumpbin.exe','link.exe')) {
    $path=Join-Path $bin $name
    [IO.File]::Delete($path)
    try { Resolve-AtomicProbeToolchain -ToolRoot $toolRoot; throw 'missing_tool_accepted' }
    catch { if($_.Exception.Message -ne ('probe_required_tool_missing:'+$name)){throw} }
    finally { [IO.File]::WriteAllBytes($path,[byte[]]@()) }
  }
  foreach($badRoot in @('relative',$toolRoot.Replace('14.52.37025','14.52.37026'))) {
    try { Resolve-AtomicProbeToolchain -ToolRoot $badRoot; throw 'wrong_root_accepted' }
    catch { if($_.Exception.Message -ne 'probe_vctools_install_root'){throw} }
  }
} finally { $env:PATH=$originalPath }
'public_conflicts_implicit_arguments_bound_tool_paths_and_argv_verified'
"""
            path = Path(directory)/"contracts.ps1"; path.write_text(script)
            result = probe.run_tool([pwsh, "-NoLogo", "-NoProfile", "-NonInteractive", "-File", path,
                                     HERE / "diagnose_atomic_capability.ps1", str(Path(directory)/"unused"),
                                     directory, sys.executable, collector, HERE / "atomic_capability.py"], HERE, seconds=20)
            self.assertIsNone(result["failure"], result["text"])
            self.assertFalse((Path(directory)/"unused").exists())

    def test_workflow_default_compare_byte_preservation(self):
        repo = HERE.parent.parent
        workflow = repo / ".github/workflows/evidence-retention-comparison.yml"
        # LF-normalized compare block at fixed failed-source baseline feb93f36.
        # No historical checkout or network is required on the shallow CI checkout.
        baseline_compare_sha = "9899bff3612a5c26633616996e72ec5430182ca1a68fe84e9c910677855f9cae"
        after = workflow.read_text()
        current_compare = after[after.index("  compare:\n"):].replace(
            "    if: ${{ inputs.diagnose_atomic_capability_only != true }}\n", "", 1)
        self.assertEqual(probe.digest(current_compare.encode()), baseline_compare_sha)
        self.assertIn("default: false\n      diagnose_service_stop:", after)
        job = after[after.index("  atomic-capability:\n"):after.index("  compare:\n")]
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.diagnose_atomic_capability_only == true", job)
        self.assertIn("timeout-minutes: 10", job)
        self.assertNotIn("vcpkg", job)
        self.assertNotIn("private_p0", job)
        for forbidden in (".exe", ".obj", ".dll", "/work/", "**", "*.txt", "*.json"):
            self.assertNotIn(forbidden, job[job.index("          path: |\n"):].lower())
        listed = {line.strip().split("/public/")[1] for line in job.splitlines() if "/public/" in line}
        self.assertEqual(listed, probe.ALLOW)


if __name__ == "__main__":
    unittest.main()
