"""Guard the restored job graph and retained release integrity boundaries."""
from pathlib import Path
import json
import re
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/edr-agent-client-release.yml'


class WindowsReleaseWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding='utf-8')
        self.jobs = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                                   self.text.split('\njobs:\n', 1)[1], re.M | re.S))

    def test_installer_owner_is_rebuilt_before_release_mutation(self):
        prepare = self.jobs['prepare-release']
        build = prepare.index('scripts/installer_job/embed.py --dotnet-root')
        self.assertLess(prepare.index('sha256sum --check --status'), build)
        self.assertLess(build, prepare.index('windows_release_checkpoint.py prepare'))
        self.assertNotIn('--write', prepare[build:prepare.index('\n', build)])

    def assert_client_build_architecture_contract(self, source):
        jobs = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                               source.split('\njobs:\n', 1)[1], re.M | re.S))
        self.assertEqual(set(jobs), {'windows-build'})
        build = jobs['windows-build']
        self.assertNotIn('strategy:', build)  # Exactly one selected architecture.
        option = source.split('      architecture:\n', 1)[1].split('      agent_version:', 1)[0]
        self.assertIn('type: choice', option)
        self.assertIn('default: amd64', option)
        self.assertEqual(re.findall(r'^          - (\w+)$', option, re.M), ['amd64', 'arm64'])
        self.assertIn("EDR_RELEASE_ARCH: ${{ inputs.architecture || 'amd64' }}", build)
        guard = "if ($env:EDR_RELEASE_ARCH -cnotin @('amd64', 'arm64')) { throw"
        self.assertIn(guard, build)
        self.assertLess(build.index(guard), build.index('uses: actions/checkout'))
        fields = {'runner': 'runs-on', 'msvc_arch': 'EDR_MSVC_ARCH',
                  'triplet': 'EDR_VCPKG_TRIPLET', 'runtime_identifier': 'EDR_RUNTIME_IDENTIFIER',
                  'cmake_processor': 'EDR_CMAKE_PROCESSOR', 'include_windivert': 'EDR_INCLUDE_WINDIVERT'}
        for arch in ('amd64', 'arm64'):
            row = self.jobs['windows-build'].split(f'          - arch: {arch}\n', 1)[1].split('\n    env:', 1)[0].split('\n          - arch:', 1)[0]
            for release_field, build_field in fields.items():
                expected = re.search(r'^            ' + release_field + r': [\"]?([^\"\n]+)', row, re.M)[1]
                expression = re.search(r'^\s+' + build_field + r": \$\{\{ inputs.architecture == 'arm64' && '([^']+)' \|\| '([^']+)' \}\}$", build, re.M)
                self.assertIsNotNone(expression, build_field)
                self.assertEqual(expression[1 if arch == 'arm64' else 2], expected, (arch, build_field))
        self.assertIn("VCPKG_DEFAULT_TRIPLET: ${{ inputs.architecture == 'arm64' && 'arm64-windows' || 'x64-windows' }}", build)
        self.assertIn('timeout-minutes: 360', build)
        self.assertIn('permissions:\n  contents: read', source)
        for forbidden in ('contents: write', 'gh release create', 'gh release upload',
                          'vcpkg_release_cache.py publish', 'VCPKG_INSTALLED_X64'):
            self.assertNotIn(forbidden, source)
        python = build.split('- name: Set up pinned Python for release tools\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('architecture: x64', python)
        for consumer in ('Initialize-VSEnvironment.ps1 -Architecture $env:EDR_MSVC_ARCH',
                         'vcpkg_cache_key.py --triplet $env:EDR_VCPKG_TRIPLET',
                         '"vcpkg_installed\\$env:EDR_VCPKG_TRIPLET"',
                         '"-DCMAKE_PREFIX_PATH=$env:VCPKG_INSTALLED_ROOT"',
                         '"-DCMAKE_SYSTEM_PROCESSOR=$env:EDR_CMAKE_PROCESSOR"',
                         '"-DEDR_WINDOWS_TARGET_ARCH=$env:EDR_RELEASE_ARCH"',
                         '"-DEDR_PCRE2_PRODUCER_TARGET=windows/$env:EDR_RELEASE_ARCH"',
                         'Restore-SetupUiLocked.ps1 -RuntimeIdentifier $env:EDR_RUNTIME_IDENTIFIER',
                         'stage_msvc_runtime_dlls_build_release.ps1 -Architecture $env:EDR_RELEASE_ARCH',
                         '-TargetArch $env:EDR_RELEASE_ARCH',
                         '-RuntimeIdentifier $env:EDR_RUNTIME_IDENTIFIER -SetupTargetArch $env:EDR_RELEASE_ARCH',
                         '-MaxAttempts 6 -InitialBackoffSeconds 30'):
            self.assertIn(consumer, build)
        # Reuse the release owner's PE closure and architecture-dependent gates.
        for start, end in (
                ('$runtimePeFiles = @(Get-ChildItem -LiteralPath $outDir -File', '          foreach ($p in @(\n'),
                ('$requiredRuntimeDlls = @(', '            if (-not ($entries -match \'(^|/|\\\\)edr_agent_setup'),
                ("if ($env:EDR_INCLUDE_WINDIVERT -eq 'true') {\n              $requiredEntries", '            foreach ($required in $requiredEntries)')):
            release = self.jobs['windows-build'].split(start, 1)[1].split(end, 1)[0]
            actual = build.split(start, 1)[1].split(end, 1)[0]
            self.assertEqual(actual, release)
        stage = build.split('- name: Stage vcpkg + MSVC runtime DLLs\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn("if ($env:EDR_INCLUDE_WINDIVERT -eq 'true') {\n            ./scripts/stage_windivert_runtime.ps1", stage)
        self.assert_canonical_p0_test_inputs(build)

    def test_client_build_selects_one_release_architecture_without_publication(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        self.assert_client_build_architecture_contract(source)

    def test_client_build_rejects_architecture_and_gate_regressions(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        changes = (
            ("'windows-11-vs2026-arm'", "'windows-2022'"),
            ("'arm64-windows'", "'x64-windows'"),
            ("-cnotin @('amd64', 'arm64')", '-eq $null'),
            ('-TargetArch $env:EDR_RELEASE_ARCH', '-TargetArch amd64'),
            ('-Architecture $env:EDR_RELEASE_ARCH', '-Architecture amd64'),
            ("if ($env:EDR_INCLUDE_WINDIVERT -eq 'true')", 'if ($true)'),
            ("$requiredRuntimeDlls += 'vcruntime140_1.dll'", '$requiredRuntimeDlls += @()'),
            ('contents: read', 'contents: write'),
            ('    timeout-minutes: 360', '    strategy:\n      matrix: { arch: [amd64, arm64] }\n    timeout-minutes: 360'),
        )
        for before, after in changes:
            with self.subTest(boundary=before), self.assertRaises((AssertionError, IndexError)):
                self.assert_client_build_architecture_contract(source.replace(before, after, 1))

    def assert_client_build_retention_diagnostic_contract(self, source):
        option = source.split('      retention_cost_diagnostic_only:\n', 1)[1].split('\npermissions:', 1)[0]
        self.assertIn('type: boolean', option)
        self.assertIn('default: false', option)
        self.assertIn("EDR_RETENTION_COST_DIAGNOSTIC_ONLY: ${{ inputs.retention_cost_diagnostic_only && 'true' || 'false' }}", source)
        steps = {}
        for block in source.split('\n      - ')[1:]:
            first, _, rest = block.partition('\n')
            key = first.removeprefix('name: ').removeprefix('uses: ').strip('"')
            self.assertNotIn(key, steps)
            steps[key] = rest
        guard = "if ($env:EDR_RETENTION_COST_DIAGNOSTIC_ONLY -eq 'true' -and $env:EDR_RELEASE_ARCH -cne 'arm64') { throw"
        self.assertIn(guard, steps['Validate selected architecture'])
        self.assertLess(source.index(guard), source.index('uses: actions/checkout'))
        normal_only = (
            'actions/setup-dotnet@v5', 'Validate release scripts with Windows PowerShell 5.1',
            'Verify locked Setup UI NuGet closure and publish before native dependency build',
            'Verify release gate build dependencies', 'Build (Ninja)',
            'Verify native uninstall attestation capabilities', 'Verify HTTPS REST and SQLite compiled in',
            'Stage vcpkg + MSVC runtime DLLs', 'Test', 'Package (setup exe + runtime zip)',
            'Move artifact to workspace', 'actions/upload-artifact@v6')
        diagnostic_only = ('Build the fixed ARM64 retention diagnostic',
                           'Run the fixed ARM64 retention diagnostic once')
        # Evaluate the two supported dispatch routes from their actual step
        # predicates; mutations must not make product operations reachable.
        for diagnostic in (False, True):
            reached = set()
            for key in normal_only + diagnostic_only:
                condition = re.search(r'^        if: (.+)$', steps[key], re.M)
                self.assertIsNotNone(condition, key)
                expected = ('${{ !inputs.retention_cost_diagnostic_only }}' if key in normal_only
                            else '${{ inputs.retention_cost_diagnostic_only }}')
                self.assertEqual(condition[1], expected, key)
                if diagnostic == (key in diagnostic_only):
                    reached.add(key)
            self.assertEqual(reached, set(diagnostic_only if diagnostic else normal_only))
        for key in ('Initialize pinned Visual Studio environment', 'Bind canonical P0 test input directory',
                    'Identify vcpkg cache toolchain', 'vcpkg install (manifest)', 'Configure (Ninja, Release)'):
            self.assertNotRegex(steps[key], r'^        if:', key)
        tools = steps['Install build tools']
        self.assertIn("if ($env:EDR_RETENTION_COST_DIAGNOSTIC_ONLY -eq 'true') {\n            & .\\scripts\\Ensure-WindowsBuildTools.ps1 -NinjaOnly\n          } else {\n            & .\\scripts\\Ensure-WindowsBuildTools.ps1\n          }", tools)
        build = steps[diagnostic_only[0]]
        self.assertEqual(re.findall(r'--target (\S+)', build), ['test_retention_sync_attribution'])
        self.assertIn("if ($LASTEXITCODE -ne 0) { throw", build)
        normal_targets = steps['Build (Ninja)'].split('$buildTargets = @(', 1)[1].split(')', 1)[0]
        self.assertEqual(re.findall(r"'([^']+)'", normal_targets),
                         ['edr_agent', 'forensic_collector', 'fd_installer_worker',
                          'fd_headless_uninstaller', 'windows_release_gate_tests'])
        run = steps[diagnostic_only[1]]
        call = 'python -B tests/run_retention_cost_diagnostic.py --build-dir build --preserve-contract-volumes --sync-attribution --output "$env:RUNNER_TEMP/retention-cost-diagnosis"'
        self.assertEqual(source.count(call), 1)
        self.assertIn(call, run)
        self.assertIn('timeout-minutes: 3', run)
        self.assertIn('$env:PATH = "$runtimeBin;$env:PATH"', run)
        self.assertIn("Join-Path $env:VCPKG_INSTALLED_ROOT 'bin'", run)
        self.assertLess(run.index('Get-FileHash -LiteralPath $sqlite'), run.index(call))
        self.assertIn("if ($LASTEXITCODE -ne 0) { throw", run)
        for forbidden in ('continue-on-error:', 'ctest ', 'Build-SetupUi.ps1', 'Build-BundledInstaller.ps1',
                          'stage_retention_native_tools.py', '--timeout', '--runs', 'while (', 'for ('):
            self.assertNotIn(forbidden, build + run)
        upload = steps['Preserve only fixed retention diagnostic receipts']
        self.assertIn("if: ${{ always() && inputs.retention_cost_diagnostic_only && (steps.retention-cost.outcome == 'success' || steps.retention-cost.outcome == 'failure') }}", upload)
        self.assertEqual(re.findall(r'^            \$\{\{ runner.temp \}\}/retention-cost-diagnosis/(.+)$', upload, re.M),
                         ['binding.json', 'execution.json', 'stdout.log', 'stderr.log'])
        self.assertIn('if-no-files-found: error', upload)
        self.assertNotIn('continue-on-error:', source)

    def test_client_build_retention_diagnostic_is_isolated_and_opt_in(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        self.assert_client_build_retention_diagnostic_contract(source)

    def test_client_build_rejects_diagnostic_route_regressions(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        changes = (
            ('        default: false', '        default: true'),
            ("-and $env:EDR_RELEASE_ARCH -cne 'arm64'", "-and $env:EDR_RELEASE_ARCH -cne 'amd64'"),
            ('      - name: Test\n        if: ${{ !inputs.retention_cost_diagnostic_only }}', '      - name: Test'),
            ('      - name: Package (setup exe + runtime zip)\n        if: ${{ !inputs.retention_cost_diagnostic_only }}', '      - name: Package (setup exe + runtime zip)'),
            ('      - uses: actions/upload-artifact@v6\n        if: ${{ !inputs.retention_cost_diagnostic_only }}', '      - uses: actions/upload-artifact@v6'),
            ('--target test_retention_sync_attribution --parallel', '--target windows_release_gate_tests --parallel'),
            ('            & .\\scripts\\Ensure-WindowsBuildTools.ps1 -NinjaOnly', '            & .\\scripts\\Ensure-WindowsBuildTools.ps1'),
            ('run_retention_cost_diagnostic.py --build-dir build', 'run_retention_cost_diagnostic.py --runs 2 --build-dir build'),
            ('--preserve-contract-volumes --sync-attribution --output', '--output'),
            (' --sync-attribution --output', ' --output'),
            ("(steps.retention-cost.outcome == 'success' || steps.retention-cost.outcome == 'failure')", "steps.retention-cost.outcome == 'success'"),
            ('retention-cost-diagnosis/stderr.log', 'retention-cost-diagnosis/*'),
        )
        for before, after in changes:
            self.assertIn(before, source)
            with self.subTest(boundary=before), self.assertRaises((AssertionError, IndexError)):
                self.assert_client_build_retention_diagnostic_contract(source.replace(before, after, 1))

    def assert_client_build_version_and_identity_contract(self, source):
        option = source.split('      agent_version:\n', 1)[1].split('      p0_test_inputs_ref:', 1)[0]
        self.assertIn("default: ''", option)
        self.assertIn('type: string', option)
        version = source.split('- name: Resolve agent version\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('EDR_BUILD_AGENT_VERSION: ${{ inputs.agent_version }}', version)
        run = version.split('        run: |\n', 1)[1]
        self.assertNotIn('${{', run)  # Untrusted input is never interpolated into code.
        self.assertIn('$requestedVersion = [string]$env:EDR_BUILD_AGENT_VERSION', run)
        self.assertIn("if ($requestedVersion -ne '')", run)
        pattern = r'\A(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,4})\z'
        self.assertIn("$ver -cnotmatch '" + pattern + "'", run)
        self.assertIn('if ([int]$component -gt 65534) { throw', run)
        mutate = '& ./scripts/update-version.ps1 $ver'
        self.assertLess(run.index('$ver -cnotmatch'), run.index(mutate))
        self.assertLess(run.index('-gt 65534'), run.index(mutate))
        self.assertLess(run.index(mutate), run.index('} elseif ($ref -match'))
        self.assertIn("if (-not $?) { throw 'Test build version update failed' }", run)
        self.assertIn('$updatedCmake = [System.IO.File]::ReadAllText', run)
        self.assertIn('$Matches[1] -cne $ver', run)
        self.assertLess(run.index(mutate), run.index('$updatedCmake ='))
        self.assertLess(run.index('$Matches[1] -cne $ver'), run.index('"EDR_AGENT_VERSION=$ver"'))
        for consumer in ('"EDR_AGENT_VERSION=$ver"', '"VERSION"), $ver)',
                         '"-DEDR_AGENT_VERSION_STRING=$env:EDR_AGENT_VERSION"',
                         '-AppVersion $env:EDR_AGENT_VERSION'):
            self.assertIn(consumer, source)
        cmake = (ROOT / 'CMakeLists.txt').read_text(encoding='utf-8')
        self.assertIn('EDR_VERSION_MAJOR=${PROJECT_VERSION_MAJOR}', cmake)
        self.assertIn('EDR_VERSION_STRING=', cmake)
        package = source.split('- name: Package (setup exe + runtime zip)\n', 1)[1].split('\n      - ', 1)[0]
        hash_line = '$runtimeIdentitySha256 = (Get-FileHash -LiteralPath $nativeIntegrityPath -Algorithm SHA256).Hash.ToLowerInvariant()'
        self.assertIn(hash_line, package)
        self.assertLess(package.index('Set-Content -LiteralPath $nativeIntegrityPath'), package.index(hash_line))
        self.assertLess(package.index('Build-BundledInstaller.ps1'), package.index(hash_line))
        self.assertLess(package.index(hash_line), package.index('Build-SetupUi.ps1'))
        self.assertIn('-RuntimeIdentitySha256 $runtimeIdentitySha256', package)
        self.assertIn('runtime_identity_sha256 = $RuntimeIdentitySha256',
                      (ROOT / 'install/windows-setup-ui/Build-SetupUi.ps1').read_text(encoding='utf-8'))

    def test_client_build_version_and_identity_bind_existing_consumers(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        self.assert_client_build_version_and_identity_contract(source)

    def assert_client_build_native_dll_identity_contract(self, source):
        start = '          Get-ChildItem -LiteralPath $outDir -Filter "*.dll" -File -ErrorAction SilentlyContinue |'
        end = '          [object[]]$nativeIntegrityFileArray = $nativeIntegrityFiles.ToArray()'
        release = self.text.split(start, 1)[1].split('          # PowerShell 7', 1)[0]
        self.assertEqual(source.split(start, 1)[1].split(end, 1)[0], release)
        package = source.split('- name: Package (setup exe + runtime zip)\n', 1)[1].split('\n      - ', 1)[0]
        for name in ('FDSecurityInstallerWorker.exe', 'uninstall.exe',
                     'collector/forensic_collector_builtin.exe'):
            self.assertIn('name = "' + name + '"', package)
        self.assertLess(package.index(start), package.index('Set-Content -LiteralPath $nativeIntegrityPath'))
        self.assertLess(package.index('Set-Content -LiteralPath $nativeIntegrityPath'),
                        package.index('Build-BundledInstaller.ps1'))
        self.assert_client_build_version_and_identity_contract(source)

    def test_client_build_binds_root_dlls_before_building_installers(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        self.assert_client_build_native_dll_identity_contract(source)

    def test_client_build_rejects_missing_or_changed_dll_identity(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        start = '          Get-ChildItem -LiteralPath $outDir -Filter "*.dll" -File -ErrorAction SilentlyContinue |'
        end = '          [object[]]$nativeIntegrityFileArray = $nativeIntegrityFiles.ToArray()'
        block = source[source.index(start):source.index(end)]
        # The first mutation recreates d64d55d3: packaged DLLs with no identity entries.
        for changed in ('', block.replace('Sort-Object Name', 'Sort-Object Length'),
                        block.replace('name = $_.Name', 'name = $_.Name.ToLowerInvariant()'),
                        block.replace('-LiteralPath $_.FullName', '-LiteralPath $workerExe'),
                        block.replace('-File -ErrorAction', '-File -Recurse -ErrorAction')):
            with self.subTest(mutation=changed), self.assertRaises((AssertionError, IndexError)):
                self.assert_client_build_native_dll_identity_contract(source.replace(block, changed, 1))

    def test_client_build_rejects_version_and_identity_contract_regressions(self):
        source = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        for before, after in (
                ('$ref = $env:GITHUB_REF_NAME', "$ref = '${{ github.ref_name }}'"),
                ('[string]$env:EDR_BUILD_AGENT_VERSION', '$env:EDR_BUILD_AGENT_VERSION'),
                ('-gt 65534', '-gt 65535'),
                (r"\z'", "$'"),
                ('& ./scripts/update-version.ps1 $ver', 'Write-Host $ver'),
                ('$Matches[1] -cne $ver', '$false'),
                ('-RuntimeIdentitySha256 $runtimeIdentitySha256', '-RuntimeIdentitySha256 ""'),
                ('Get-FileHash -LiteralPath $nativeIntegrityPath', 'Get-FileHash -LiteralPath $agentExe')):
            with self.subTest(boundary=before):
                self.assertIn(before, source)
                with self.assertRaises((AssertionError, ValueError)):
                    self.assert_client_build_version_and_identity_contract(source.replace(before, after, 1))

    def test_single_usb_handoff_keeps_public_jobs_hosted(self):
        self.assertEqual(set(self.jobs), {'prepare-release', 'windows-build', 'usb-finalize', 'windows-lifecycle', 'publish-release'})
        for removed in ('usb-native', 'usb-installer', 'usb-manifest', 'self-hosted', 'build_purpose', 'unsigned-candidate-'):
            self.assertNotIn(removed, self.text)
        self.assertFalse(list((ROOT / '.github/workflows').glob('windows-usb-*.yml')))

    def test_usb_is_opt_in_and_unsigned_default_is_unchanged(self):
        modes = self.text.split('      release_mode:', 1)[1].split('      candidate:', 1)[0]
        self.assertEqual(re.findall(r'^          - (\w+)$', modes, re.M), ['unsigned', 'signed', 'usb'])
        self.assertIn('default: unsigned', modes)
        self.assertIn("vars.WINDOWS_RELEASE_MODE || 'unsigned'", self.text)
        self.assertIn('(UNSIGNED Windows AMD64 + ARM64)', self.jobs['publish-release'])

    def test_validation_only_preserves_all_gates_and_blocks_publication_and_cleanup(self):
        option = self.text.split('      validation_only:\n', 1)[1].split('      package_scope:', 1)[0]
        self.assertIn('default: false', option)
        self.assertIn('type: boolean', option)
        self.assertIn("EDR_RELEASE_VALIDATION_ONLY: ${{ github.event_name == 'workflow_dispatch' && inputs.validation_only || false }}", self.text)
        publish = self.jobs['publish-release']
        for name in ('Recheck release ownership before publication', 'Verify combined AMD64/ARM64 asset set'):
            step = publish.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]
            self.assertNotIn('if:', step)
        for name in ('Publish signed Windows release', 'Publish unsigned Windows release',
                     'Publish candidate without promoting latest', 'Retire published-run CI checkpoints'):
            step = publish.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]
            self.assertIn("if: env.EDR_RELEASE_VALIDATION_ONLY != 'true'", step)
        confirmation = publish.split('- name: Confirm validation candidate remains a draft\n', 1)[1]
        self.assertIn("if: env.EDR_RELEASE_VALIDATION_ONLY == 'true'", confirmation)
        self.assertIn('windows_release_checkpoint.py verify-owner', confirmation)
        for name in ('prepare-release', 'usb-finalize', 'windows-lifecycle'):
            self.assertNotIn('EDR_RELEASE_VALIDATION_ONLY', self.jobs[name])
        build = self.jobs['windows-build']
        fixture_steps = (
            'Bind ARM64 alert-window replay executable to validation run',
            'Retain the same-run ARM64 alert-window replay executable',
        )
        artifact_gate = (
            "if: steps.resume.outputs.restored != 'true' && matrix.arch == 'arm64'"
            " && github.event.repository.private == true && env.EDR_RELEASE_VALIDATION_ONLY == 'true'"
            " && env.EDR_AGENT_RELEASE_TAG == 'win_3.2.749' && github.ref_name == 'codex/utm-cache-recall-749'"
        )
        for name in fixture_steps:
            step = build.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]
            self.assertIn(artifact_gate, step)
            build = build.replace(step, '', 1)
        self.assertNotIn('EDR_RELEASE_VALIDATION_ONLY', build)

    def test_window_metadata_candidate_is_draft_only_and_runs_native_recall(self):
        matching_ref = "github.ref == 'refs/heads/codex/win-window-metadata-validation'"
        env = self.text.split('  EDR_REGISTRY_CONTENT_VALIDATION: >-\n', 1)[1].split('\njobs:', 1)[0]
        self.assertIn("github.event_name == 'workflow_dispatch'", env)
        self.assertIn(f"({matching_ref} && inputs.version == '3.2.767')", env)
        self.assertIn("inputs.release_mode == 'unsigned' && inputs.package_scope == 'headless' && inputs.candidate && inputs.validation_only", env)
        refusal = self.jobs['prepare-release'].split('- name: Reject non-draft use of registry-content candidates\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn(f"{matching_ref} || env.EDR_AGENT_RELEASE_TAG == 'win_3.2.767'", refusal)
        self.assertIn("env.EDR_REGISTRY_CONTENT_VALIDATION != 'true'", refusal)
        self.assertIn('exit 1', refusal)
        recall = self.jobs['windows-build'].split('- name: Verify native post-window file write request retention\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn("env.EDR_REGISTRY_CONTENT_VALIDATION == 'true'", recall)
        self.assertIn("env.EDR_AGENT_RELEASE_TAG == 'win_3.2.767'", recall)
        self.assertIn('EDR_ENABLE_FILE_WRITE_HISTORY_PILOT=1', recall)
        self.assertIn("--no-tests=error -R '^alert_window_recall$'", recall)
        manifest = (ROOT / 'cmake/WindowsReleaseGate.cmake').read_text(encoding='utf-8')
        self.assertIn('edr_windows_release_gate(validation_trace_contract test_validation_trace)', manifest)
        self.assertIn('edr_windows_release_gate(etw_process_payload_identity_native test_etw_process_payload_windows)', manifest)

    def test_cache_proof_candidate_requires_its_exact_installer_validation_draft(self):
        matching_ref = "github.ref == 'refs/heads/codex/win-cache-proof-continuation'"
        matching_tag = "env.EDR_AGENT_RELEASE_TAG == 'win_3.2.768'"
        admission = self.text.split('  EDR_REGISTRY_CONTENT_VALIDATION: >-\n', 1)[1].split('\njobs:', 1)[0]
        self.assertTrue(admission.lstrip().startswith("${{ github.event_name == 'workflow_dispatch' &&"))
        self.assertIn(f"({matching_ref} && inputs.version == '3.2.768' && inputs.upgrade_class == 'installer_required')) &&", admission)
        self.assertTrue(admission.rstrip().endswith("inputs.release_mode == 'unsigned' && inputs.package_scope == 'headless' && inputs.candidate && inputs.validation_only }}"))
        prepare = self.jobs['prepare-release']
        refusal = prepare.split('- name: Reject non-draft use of registry-content candidates\n', 1)[1].split('\n      - ', 1)[0]
        # Reserve either identity on its own so neither a wrong version on the
        # reserved branch nor a reserved-version dispatch elsewhere can publish.
        self.assertIn(f"{matching_ref} || {matching_tag}) &&", refusal)
        self.assertIn("env.EDR_REGISTRY_CONTENT_VALIDATION != 'true'", refusal)
        self.assertIn('exit 1', refusal)
        self.assertLess(prepare.index(refusal), prepare.index('windows_release_checkpoint.py prepare'))

    def test_cache_proof_candidate_runs_both_native_contracts_before_packaging(self):
        build = self.jobs['windows-build']
        recall = build.split('- name: Verify native post-window file write request retention\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn("env.EDR_AGENT_RELEASE_TAG == 'win_3.2.768'", recall)
        self.assertIn("--no-tests=error -R '^alert_window_recall$'", recall)
        self.assertIn('EDR_ENABLE_FILE_WRITE_HISTORY_PILOT=1', recall)
        gate = build.split('- name: Verify native pressure proof continuation\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn("if: env.EDR_REGISTRY_CONTENT_VALIDATION == 'true' && env.EDR_AGENT_RELEASE_TAG == 'win_3.2.768' && steps.resume.outputs.restored != 'true'\n", gate)
        self.assertIn('timeout-minutes: 10', gate)
        self.assertIn('test_local_evidence_cache_candidate.exe', gate)
        self.assertIn("$probes.Count -ne 1) { throw", gate)
        self.assertIn('Assert-WindowsPeArchitecture.ps1 -Path $probes[0].FullName -Architecture $env:EDR_RELEASE_ARCH', gate)
        self.assertIn("@('--pressure-phase1-scheduler', '--pressure-phase1-contract')", gate)
        self.assertIn('if ($LASTEXITCODE -ne 0) { throw', gate)
        self.assertNotIn('continue-on-error:', gate)
        self.assertLess(build.index('Stage vcpkg + MSVC runtime DLLs'), build.index(gate))
        self.assertLess(build.index(gate), build.index('Package (setup exe + runtime zip)'))

    def test_headless_scope_is_explicit_and_validated_before_release_operations(self):
        scope = self.text.split('      package_scope:', 1)[1].split('      upgrade_class:', 1)[0]
        self.assertEqual(re.findall(r'^          - (\w+)$', scope, re.M), ['full', 'headless'])
        self.assertIn('default: full', scope)
        self.assertIn("inputs.package_scope || 'full'", self.text)
        prepare = self.jobs['prepare-release']
        self.assertIn('run: python3 scripts/windows_release_checkpoint.py validate-scope', prepare)
        self.assertLess(prepare.index('validate-scope'), prepare.index('Freeze private P0'))
        self.assertLess(prepare.index('validate-scope'), prepare.index('windows_release_checkpoint.py prepare'))
        self.assertIn('python3 tests/test_windows_lifecycle_workflow.py', prepare)
        lifecycle = self.jobs['windows-lifecycle']
        self.assertIn('      package_scope:', lifecycle)
        self.assertIn("inputs.package_scope || 'full'", lifecycle)

    def test_headless_never_restores_or_builds_setup_ui(self):
        build = self.jobs['windows-build']
        for step_prefix in ('uses: actions/setup-dotnet@v5',
                            'name: Verify locked Setup UI NuGet closure and publish before native dependency build'):
            step = build.split('- ' + step_prefix + '\n', 1)[1].split('\n      - ', 1)[0]
            self.assertIn("if: steps.resume.outputs.restored != 'true' && env.EDR_RELEASE_PACKAGE_SCOPE == 'full'", step)
        regression = build.split('- name: Verify Headless installer manifest contract\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn("if: steps.resume.outputs.restored != 'true' && env.EDR_RELEASE_PACKAGE_SCOPE == 'headless'", regression)
        self.assertIn('shell: powershell', regression)
        self.assertIn(r'run: .\tests\test_headless_installer_manifest.ps1', regression)
        self.assertLess(build.index('name: Verify Headless installer manifest contract'),
                        build.index('name: Package (setup exe + runtime zip)'))
        package = build.split('- name: Package (setup exe + runtime zip)\n', 1)[1].split('\n      - ', 1)[0]
        headless, full = package.split("if ($env:EDR_RELEASE_PACKAGE_SCOPE -eq 'headless') {", 1)[1].split('          } else {', 1)
        for required in (r'& .\scripts\Write-HeadlessInstallerManifest.ps1', '-SetupExe $setupDest',
                         '-AppVersion $env:EDR_AGENT_VERSION', '-TargetArch $env:EDR_RELEASE_ARCH',
                         '-AgentBinarySha256 $agentBinarySha256', '-RuntimeIdentitySha256 $runtimeIdentitySha256',
                         '-PackageCapabilitiesPath $packageCapabilitiesPath', '-OutputPath $manifestDest',
                         '$null = $items.Add($manifestDest)'):
            self.assertIn(required, headless)
        self.assertNotIn('Build-SetupUi.ps1', headless)
        self.assertNotIn('setup-ui-manifest', headless)
        for standalone in ('$releasePackageDir = ', '$releaseSetup = ',
                           'Copy-Item -LiteralPath $setupDest -Destination $releaseSetup',
                           'Copy-Item -LiteralPath ($setupDest + ".arch") -Destination ($releaseSetup + ".arch")'):
            self.assertIn(standalone, full)
            self.assertEqual(package.count(standalone), 1)
            self.assertNotIn(standalone, headless)
        self.assertNotIn('Restore-SetupUiLocked.ps1', package)
        self.assertEqual(package.count('Build-SetupUi.ps1'), 1)
        self.assertIn('Build-SetupUi.ps1', full)
        self.assertIn('GetEntry("setup-ui-manifest.$extension")', full)
        self.assertLess(package.index('Build-BundledInstaller.ps1'), package.index("if ($env:EDR_RELEASE_PACKAGE_SCOPE -eq 'headless')"))
        self.assertIn('$null = $items.Add($setupDest)', package)
        self.assertIn('Headless runtime package contains a Setup UI component', package)
        self.assertIn("'full-installer-manifest\\.json'", package)

    def test_headless_assets_share_the_checkpoint_and_publication_owner(self):
        build = self.jobs['windows-build']
        assets = build.split('- name: Prepare release assets\n', 1)[1].split('\n      - ', 1)[0]
        full_assets = assets.split("if ($env:EDR_RELEASE_PACKAGE_SCOPE -eq 'full') {", 1)[1].split('          }', 1)[0]
        for required in ('$setupAsset = ', '$setupUiAsset = ',
                         'Copy-Item -LiteralPath "edr_agent_setup.exe" -Destination $setupAsset',
                         'Copy-Item -LiteralPath "edr_agent_setup_ui.zip" -Destination $setupUiAsset'):
            self.assertIn(required, full_assets)
            self.assertEqual(assets.count(required), 1)
        self.assertIn('Copy-Item -LiteralPath $src -Destination $runtimeAsset', assets)
        self.assertIn('Copy-Item -LiteralPath $agentBinary -Destination $agentAsset', assets)
        # Scope is release/checkpoint ownership metadata, outside the closed
        # build_provenance object consumed by the existing backend verifier.
        self.assertIn('build_provenance = ($provenance | ConvertFrom-Json)', assets)
        self.assertNotIn('$provenance.package_scope', assets)
        self.assertIn('windows_release_checkpoint.py seal --arch', build)
        self.assertIn('windows_release_checkpoint.py upload --arch', build)
        publish = self.jobs['publish-release']
        self.assertIn('windows_release_checkpoint.py verify-assets', publish)
        self.assertNotIn('for suffix in', publish)
        self.assertLess(publish.index('verify-assets'), publish.index('gh release edit'))
        self.assertIn('--draft=false --prerelease=true --latest=false', publish)

    def test_publication_still_requires_build_and_lifecycle_success(self):
        self.assertIn('needs: prepare-release', self.jobs['windows-build'])
        self.assertIn('needs: [prepare-release, usb-finalize]', self.jobs['windows-lifecycle'])
        publish = self.jobs['publish-release']
        needs = publish.split('    needs:\n', 1)[1].split('    runs-on:', 1)[0]
        self.assertEqual(re.findall(r'^      - ([\w-]+)$', needs, re.M), ['prepare-release', 'windows-build', 'windows-lifecycle', 'usb-finalize'])
        # No always() or job-level condition can bypass implicit successful needs.
        self.assertNotRegex(publish, r'(?m)^    if:')
        self.assertIn('windows-install-upgrade-rollback.yml', self.jobs['windows-lifecycle'])
        self.assertIn('windows_release_checkpoint.py prepare', self.jobs['prepare-release'])
        self.assertIn("needs.prepare-release.outputs.published != 'true'", self.jobs['windows-build'])

    def test_version_lock_and_checkpoint_gate(self):
        lock = self.text.split('\nconcurrency:\n', 1)[1].split('\nenv:', 1)[0]
        self.assertIn("format('win_{0}', inputs.version) || github.ref_name", lock)
        self.assertIn('cancel-in-progress: false', lock)
        build = self.jobs['windows-build']
        self.assertLess(build.index('name: Test\n'), build.index('name: Seal verified package checkpoint'))
        self.assertLess(build.index('name: Prepare release assets'), build.index('name: Seal verified package checkpoint'))
        self.assertLess(build.index('name: Retain verified package'), build.index('name: Upload ${{ matrix.arch }}'))
        for name in ('Build (Ninja)', 'Test', 'Package (setup exe + runtime zip)',
                     'Prepare release assets', 'Seal verified package checkpoint'):
            step = build.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]
            self.assertIn("if: steps.resume.outputs.restored != 'true'", step)
        self.assertIn("'restore-input' } else { 'restore' }", build)
        self.assertIn('windows_release_checkpoint.py $command --arch', build)
        self.assertIn("if: env.WINDOWS_RELEASE_MODE != 'usb'", build)
        self.assertIn('windows_release_checkpoint.py upload --arch', build)
        self.assertNotIn('gh release upload', build)
        self.assertNotIn('--notes-file', self.jobs['publish-release'])

    def test_private_test_inputs_are_frozen_verified_and_never_persist_credentials(self):
        prepare, build = self.jobs['prepare-release'], self.jobs['windows-build']
        self.assertIn("inputs.p0_test_inputs_ref || vars.P0_TEST_INPUTS_REF", self.text)
        self.assertIn("re.fullmatch('[0-9a-f]{40}', ref)", prepare)
        self.assertIn("P0_TEST_INPUTS_SSH_KEY read-only deploy key is required", prepare)
        self.assertLess(prepare.index('Freeze private P0'), prepare.index('Read fixed private P0'))
        self.assertLess(prepare.index('verify-p0-inputs'), prepare.index('windows_release_checkpoint.py prepare'))
        self.assertLess(build.index('verify-p0-inputs'), build.index('Restore verified same-run package checkpoint'))
        checkout = prepare.split('repository: qiuxinliang/EDRAI', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('ssh-key: ${{ secrets.P0_TEST_INPUTS_SSH_KEY }}', checkout)
        self.assertIn('path: .p0-test-inputs', checkout)
        self.assertIn('persist-credentials: false', checkout)
        self.assertIn('GIT_CONFIG_KEY_0: core.autocrlf', prepare)
        self.assertNotIn('USB_SIGNING_TOKEN', checkout)
        windows_checkout = build.split('- name: Read frozen private P0 test inputs\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('timeout-minutes: 5', windows_checkout)
        self.assertIn('P0_TEST_INPUTS_SSH_KEY: ${{ secrets.P0_TEST_INPUTS_SSH_KEY }}', windows_checkout)
        self.assertIn(r'& .\scripts\checkout_private_p0_inputs.ps1 -Directory .p0-test-inputs -Ref $env:P0_TEST_INPUTS_REF', windows_checkout)
        self.assertNotIn('uses: actions/checkout', windows_checkout)
        self.assertNotIn('RUNNER_TEMP:', windows_checkout)
        self.assertNotIn('USB_SIGNING_TOKEN', windows_checkout)
        regression = build.split('- name: Test private P0 checkout security and cleanup\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn(r'& .\tests\test_private_p0_checkout.ps1', regression)
        self.assertNotIn('secrets.', regression)
        self.assertNotIn('continue-on-error', regression)
        self.assertLess(build.index('Test private P0 checkout security'), build.index('Read frozen private P0 test inputs'))
        for name in ('windows-build', 'usb-finalize', 'publish-release'):
            job = self.jobs[name]
            self.assertIn('P0_TEST_INPUTS_REF: ${{ needs.prepare-release.outputs.p0_test_inputs_ref }}', job)
            self.assertIn('P0_TEST_INPUTS_SHA256: ${{ needs.prepare-release.outputs.p0_test_inputs_sha256 }}', job)
        self.assertIn('"-DEDR_P0_TEST_CONFIG_DIR=$env:EDR_BACKEND_CONFIG_DIR"', build)
        self.assertIn('platform-owned rule data must not be packaged', build)

    def test_private_checkout_owner_retains_bounded_strict_ssh_boundary(self):
        owner = (ROOT / 'scripts/checkout_private_p0_inputs.ps1').read_text(encoding='utf-8')
        for contract in ('SetAccessRuleProtection($true, $false)', 'Assert-P0PrivateAcl $temporary $owner',
                         'Assert-P0PrivateAcl $file $owner', 'IdentityReference.Value -ne $Owner.Value',
                         r'System32\OpenSSH\ssh.exe', 'ArgumentList.Add($argument)',
                         "Environment.Remove('P0_TEST_INPUTS_SSH_KEY')", 'IdentitiesOnly=yes',
                         'BatchMode=yes', 'StrictHostKeyChecking=yes', 'HostKeyAlgorithms=ssh-ed25519',
                         'GlobalKnownHostsFile=', 'UserKnownHostsFile=', '$attempt -le 3',
                         '-TimeoutSeconds 10', '-TimeoutSeconds 15', 'WaitForExit($TimeoutSeconds * 1000)',
                         'Remove-Item -LiteralPath $temporary -Recurse -Force'):
            self.assertIn(contract, owner)
        self.assertNotIn('core.sshCommand', owner)
        self.assertNotIn('StrictHostKeyChecking=no', owner)
        self.assertNotIn('Write-Host $errorText', owner)
        package = self.jobs['windows-build'].split('- name: Package (setup exe + runtime zip)\n', 1)[1].split('\n      - ', 1)[0]
        self.assertNotIn('checkout_private_p0_inputs.ps1', package)
        self.assertNotIn('.p0-test-inputs', package)
        self.assertNotIn('test_private_p0_checkout.ps1', package)

    def test_checkpoint_cleanup_follows_publication_with_scoped_permissions(self):
        publish = self.jobs['publish-release']
        cleanup = publish.index('windows_release_checkpoint.py cleanup-published')
        for step in ('Publish signed Windows release', 'Publish unsigned Windows release',
                     'Publish candidate without promoting latest'):
            self.assertLess(publish.index(step), cleanup)
        self.assertIn('      actions: write', publish)
        self.assertIn('  actions: read', self.text.split('\njobs:\n', 1)[0])
        checkpoint = self.jobs['windows-build'].split('- name: Retain verified package', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('retention-days: 1', checkpoint)
        final = self.jobs['usb-finalize'].split('- name: Retain final signed bundle', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('retention-days: 1', final)
        lifecycle = (ROOT / '.github/workflows/windows-install-upgrade-rollback.yml').read_text(encoding='utf-8')
        evidence = lifecycle.split('- name: Upload Windows lifecycle evidence', 1)[1]
        self.assertIn('retention-days: 7', evidence)

    def assert_lifecycle_reusable_permissions(self, caller_job, callee_text):
        # Named permission maps in these two source-owned workflow blocks.
        # A job map replaces workflow defaults; a skipped job still declares
        # the permissions the reusable workflow requests from its caller.
        ranks = {'none': 0, 'read': 1, 'write': 2}

        def permission_map(text, indent):
            match = re.search(r'^' + indent + r'permissions:\n'
                              r'((?:' + indent + r'  [^\n]*\n)+)', text, re.M)
            if match is None:
                return None
            pairs = []
            for line in match[1].splitlines():
                if not line.strip() or line.strip().startswith('#'):
                    continue
                item = re.fullmatch(indent + r'  ([\w-]+): ([\w]+)', line)
                self.assertIsNotNone(item, 'unsupported named permission declaration')
                pairs.append(item.groups())
            self.assertEqual(len(pairs), len(dict(pairs)), 'duplicate named permission')
            for _, level in pairs:
                self.assertIn(level, ranks)
            return dict(pairs)

        allowed = permission_map(caller_job, '    ')
        self.assertIsNotNone(allowed, 'lifecycle caller keeps explicit job permissions')
        defaults = permission_map(callee_text.split('\njobs:\n', 1)[0], '')
        self.assertIsNotNone(defaults, 'lifecycle callee declares workflow permissions')
        callee_jobs = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                                      callee_text.split('\njobs:\n', 1)[1], re.M | re.S))
        self.assertIn('native-lifecycle', callee_jobs)
        self.assertIn('recover-synthetic-owner', callee_jobs)
        for name, body in callee_jobs.items():
            required = permission_map(body, '    ')
            if required is None:
                required = defaults
            for scope, level in required.items():
                self.assertGreaterEqual(ranks[allowed.get(scope, 'none')], ranks[level],
                                        f'lifecycle caller cannot grant {name} {scope}:{level}')

    def test_reusable_lifecycle_permissions_cover_actual_callee_jobs(self):
        callee = (ROOT / '.github/workflows/windows-install-upgrade-rollback.yml').read_text(encoding='utf-8')
        self.assert_lifecycle_reusable_permissions(self.jobs['windows-lifecycle'], callee)

    def test_reusable_lifecycle_rejects_missing_actions_read_even_for_manual_job(self):
        callee = (ROOT / '.github/workflows/windows-install-upgrade-rollback.yml').read_text(encoding='utf-8')
        caller = self.jobs['windows-lifecycle']
        self.assertEqual(caller.count('      actions: read\n'), 1)
        # Keep the callee manual-only condition, and the caller workflow-level
        # actions:read: neither restores an omitted explicit job permission.
        self.assertIn("inputs.cache_recovery_subset == true", callee)
        self.assertIn('  actions: read', self.text.split('\njobs:\n', 1)[0])
        with self.assertRaisesRegex(AssertionError, 'recover-synthetic-owner actions:read'):
            self.assert_lifecycle_reusable_permissions(caller.replace('      actions: read\n', '', 1), callee)

    def test_source_packaging_contract_runs_before_native_build(self):
        prepare = self.jobs['prepare-release']
        self.assertIn('python3 tests/test_windows_release_workflow.py', prepare)
        self.assertIn('cc -std=c11 -Wall -Wextra -Werror tests/test_agent_update_assets.c', prepare)
        self.assertIn('EDR_SOURCE_DIR="$GITHUB_WORKSPACE" "$RUNNER_TEMP/test_agent_update_assets"', prepare)
        self.assertLess(prepare.index('tests/test_agent_update_assets.c'),
                        prepare.index('windows_release_checkpoint.py prepare'))
        self.assertIn('$telemetryArgs.IncludeReleaseGate = $true', self.jobs['windows-build'])

    def assert_canonical_p0_test_inputs(self, build, *, branch_ci=False):
        def step(name):
            return build.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]

        validation = step('Validate canonical P0 test input configuration')
        regression = step('Verify private P0 checkout ACL contract')
        checkout = step('Checkout canonical P0 test inputs')
        binding = step('Bind canonical P0 test input directory')
        def pinned_ref_binding(section):
            bindings = re.findall(r'^\s+P0_TEST_INPUTS_REF: (.+)$', section, re.M)
            self.assertEqual(len(bindings), 1)
            self.assertIn(bindings[0], ('${{ vars.P0_TEST_INPUTS_REF }}',
                                       '${{ inputs.p0_test_inputs_ref || vars.P0_TEST_INPUTS_REF }}'))
            return bindings[0]

        if branch_ci:
            job_config, steps = build.split('    steps:\n', 1)
            pins = re.findall(r"^      P0_TEST_INPUTS_REF: '([0-9a-f]{40})'$", job_config, re.M)
            self.assertEqual(len(pins), 1, 'CI must pin one immutable input at job scope')
            self.assertNotRegex(steps, r'(?m)^\s*P0_TEST_INPUTS_REF:', 'CI steps must inherit the job pin')
            comparison = (ROOT / '.github/workflows/evidence-retention-comparison.yml').read_text(encoding='utf-8')
            self.assertIn("inputs.p0_test_inputs_ref || '" + pins[0] + "'", comparison)
        else:
            ref_binding = pinned_ref_binding(validation)
            self.assertEqual(pinned_ref_binding(checkout), ref_binding)
            self.assertEqual(pinned_ref_binding(binding), ref_binding)
        self.assertIn("-cnotmatch '^[0-9a-f]{40}$'", validation)
        self.assertIn('IsNullOrWhiteSpace($env:P0_TEST_INPUTS_SSH_KEY)', validation)
        self.assertNotIn('Write-Host $env:P0_TEST_INPUTS_SSH_KEY', validation)
        self.assertIn('shell: pwsh', regression)
        self.assertIn('run: .\\tests\\test_private_p0_checkout.ps1', regression)
        self.assertNotIn('secrets.', regression)
        self.assertIn('shell: pwsh', checkout)
        self.assertIn('P0_TEST_INPUTS_SSH_KEY: ${{ secrets.P0_TEST_INPUTS_SSH_KEY }}', checkout)
        self.assertIn('run: .\\scripts\\checkout_private_p0_inputs.ps1 -Directory canonical-p0-test-inputs -Ref $env:P0_TEST_INPUTS_REF', checkout)
        self.assertNotIn('uses: actions/checkout', checkout)
        self.assertIn("Join-Path $env:GITHUB_WORKSPACE 'canonical-p0-test-inputs'", binding)
        self.assertIn('git -C $inputs rev-parse HEAD', binding)
        self.assertIn('$actualRef -cne $env:P0_TEST_INPUTS_REF', binding)
        for name in ('p0_rule_bundle_ir_v1.json', 'p0_rule_bundle_ir_v1.json.enc',
                     'sensor_interest_manifest.json'):
            self.assertIn(f"'{name}'", binding)
        self.assertIn('-PathType Leaf', binding)
        self.assertIn('"EDR_BACKEND_CONFIG_DIR=$inputs"', binding)
        self.assertIn('-FilePath $env:GITHUB_ENV -Append -Encoding utf8', binding)
        self.assertLess(build.index('name: Validate canonical P0'), build.index('name: Checkout canonical P0'))
        self.assertLess(build.index('name: Verify private P0'), build.index('name: Checkout canonical P0'))
        self.assertLess(build.index('name: Checkout canonical P0'), build.index('name: Bind canonical P0'))
        self.assertLess(build.index('name: Bind canonical P0'), build.index('name: Configure'))
        self.assertIn('"-DEDR_P0_TEST_CONFIG_DIR=$env:EDR_BACKEND_CONFIG_DIR"', build)
        # Private source inputs must never become a downloadable build artifact.
        for artifact in re.split(r'^      - ', build, flags=re.M):
            if 'uses: actions/upload-artifact@' not in artifact:
                continue
            paths = re.search(r'^          path:(.*?)(?=^          \S|\Z)',
                              artifact, re.M | re.S)[1]
            self.assertNotIn('canonical-p0-test-inputs', paths)
            self.assertNotRegex(paths, r'(?m)^\s*(?:\.|\$\{\{ github.workspace \}\})(?:/\*\*)?\s*$')

    def test_all_windows_build_owners_bind_private_immutable_test_inputs(self):
        for filename, job_name in (('edr-agent-ci.yml', 'build-windows'),
                                   ('edr-agent-client-build.yml', 'windows-build')):
            with self.subTest(workflow=filename):
                text = (ROOT / '.github/workflows' / filename).read_text(encoding='utf-8')
                jobs = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                                       text.split('\njobs:\n', 1)[1], re.M | re.S))
                self.assert_canonical_p0_test_inputs(jobs[job_name], branch_ci=(filename == 'edr-agent-ci.yml'))
        # The release owner freezes its input identity once in prepare, then
        # verifies the raw snapshot and pair before checkpoint reuse. Keep its
        # stronger contract distinct from branch CI's configured input checkout.
        self.test_private_test_inputs_are_frozen_verified_and_never_persist_credentials()
        for name in ('Validate canonical P0 test input configuration',
                     'Checkout canonical P0 test inputs', 'Bind canonical P0 test input directory'):
            self.assertNotIn(f'- name: {name}\n', self.jobs['windows-build'])

    def test_canonical_input_contract_rejects_mutable_refs_and_product_staging(self):
        text = (ROOT / '.github/workflows/edr-agent-client-build.yml').read_text(encoding='utf-8')
        build = dict(re.findall(r'^  ([\w-]+):\n(.*?)(?=^  [\w-]+:\n|\Z)',
                               text.split('\njobs:\n', 1)[1], re.M | re.S))['windows-build']
        changes = {
            'moving default input': ('inputs.p0_test_inputs_ref || vars.P0_TEST_INPUTS_REF', "inputs.p0_test_inputs_ref || 'main'"),
            'unbound input after validation': ('P0_TEST_INPUTS_REF: ${{ inputs.p0_test_inputs_ref || vars.P0_TEST_INPUTS_REF }}',
                                              'P0_TEST_INPUTS_REF: ${{ vars.P0_TEST_INPUTS_REF }}'),
            'mutable ref': ('-Ref $env:P0_TEST_INPUTS_REF', '-Ref main'),
            'missing immutable check': ("-cnotmatch '^[0-9a-f]{40}$'", '-eq $null'),
            'unverified checkout owner': ('run: .\\scripts\\checkout_private_p0_inputs.ps1', 'run: git clone'),
            'private inputs in product': ('-Directory canonical-p0-test-inputs', '-Directory dist'),
            'private inputs artifact': ('            edr-agent-win-exe.zip', '            canonical-p0-test-inputs/'),
            'unverified checkout': ('$actualRef -cne $env:P0_TEST_INPUTS_REF', '$false'),
            'missing native ACL regression': ('run: .\\tests\\test_private_p0_checkout.ps1', 'run: Write-Host skipped'),
        }
        for name, (before, after) in changes.items():
            with self.subTest(case=name):
                self.assertIn(before, build)
                with self.assertRaises(AssertionError):
                    self.assert_canonical_p0_test_inputs(build.replace(before, after, 1))

    def assert_private_p0_checkout_owner(self, source):
        self.assertIn("$env:OS -ne 'Windows_NT'", source)
        self.assertIn("$Ref -cnotmatch '^[0-9a-f]{40}$'", source)
        self.assertIn("'git@github.com:qiuxinliang/EDRAI.git'", source)
        self.assertIn('[Security.Principal.WindowsIdentity]::GetCurrent().User', source)
        self.assertIn('$acl.SetOwner($Owner)', source)
        self.assertIn('$acl.SetAccessRuleProtection($true, $false)', source)
        self.assertIn('$rule.IdentityReference.Value -ne $Owner.Value', source)
        self.assertIn('$rule.IsInherited', source)
        self.assertIn('Assert-P0PrivateAcl $temporary $owner', source)
        self.assertIn('Set-P0PrivateAcl $file $owner; Assert-P0PrivateAcl $file $owner', source)
        self.assertIn("'System32\\OpenSSH\\ssh.exe'", source)
        self.assertIn('github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl', source)
        for option in ('IdentitiesOnly=yes', 'IdentityAgent=none', 'StrictHostKeyChecking=yes',
                       'HostKeyAlgorithms=ssh-ed25519', 'UserKnownHostsFile=', 'GlobalKnownHostsFile=',
                       'ConnectTimeout=15', 'ConnectionAttempts=1'):
            self.assertIn(option, source)
        self.assertNotIn('StrictHostKeyChecking=no', source)
        self.assertNotRegex(source, r'(?m)^\s*[^#\n]*ssh-keyscan')
        self.assertIn(".Environment.Remove('P0_TEST_INPUTS_SSH_KEY')", source)
        self.assertIn('$process.WaitForExit($TimeoutSeconds * 1000)', source)
        self.assertIn('$process.Kill($true)', source)
        self.assertIn('for ($attempt = 1; $attempt -le 3; $attempt++)', source)
        self.assertIn("@('checkout', '--quiet', '--detach', 'FETCH_HEAD')", source)
        cleanup = source.rsplit('  } finally {', 1)[1]
        self.assertIn('Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction Stop', cleanup)
        self.assertIn('-not $succeeded -and $createdCheckout', cleanup)
        self.assertNotIn('Write-Host $env:P0_TEST_INPUTS_SSH_KEY', source)

    def test_private_p0_checkout_has_one_safe_windows_owner(self):
        source = (ROOT / 'scripts/checkout_private_p0_inputs.ps1').read_text(encoding='utf-8')
        self.assert_private_p0_checkout_owner(source)
        for before, after in (
                ('$acl.SetAccessRuleProtection($true, $false)', '$acl.SetAccessRuleProtection($false, $true)'),
                ('StrictHostKeyChecking=yes', 'StrictHostKeyChecking=no'),
                (".Environment.Remove('P0_TEST_INPUTS_SSH_KEY')", ".Environment.Remove('UNRELATED')"),
                ('Remove-Item -LiteralPath $temporary -Recurse -Force -ErrorAction Stop', 'Write-Host retained'),
                ('for ($attempt = 1; $attempt -le 3; $attempt++)', 'while ($true)')):
            with self.subTest(boundary=before), self.assertRaises(AssertionError):
                self.assert_private_p0_checkout_owner(source.replace(before, after, 1))

    def test_windows_gates_use_pinned_openssl_before_any_ctest(self):
        manifest = json.loads((ROOT / 'vcpkg.json').read_text(encoding='utf-8'))
        openssl = [dependency for dependency in manifest['dependencies']
                   if isinstance(dependency, dict) and dependency['name'] == 'openssl']
        self.assertEqual(len(openssl), 1)
        self.assertIn('tools', openssl[0]['features'])
        for filename in ('edr-agent-ci.yml', 'edr-agent-client-build.yml', 'edr-agent-client-release.yml'):
            with self.subTest(workflow=filename):
                source = (ROOT / '.github/workflows' / filename).read_text(encoding='utf-8')
                test = source.split('- name: Test\n', 1)[1].split('\n      - ', 1)[0]
                if filename in ('edr-agent-client-release.yml', 'edr-agent-client-build.yml'):
                    self.assertIn("Join-Path $env:VCPKG_INSTALLED_ROOT 'tools\\openssl'", test)
                else:
                    self.assertIn("Join-Path $env:GITHUB_WORKSPACE 'vcpkg_installed\\x64-windows\\tools\\openssl'", test)
                self.assertIn("-LiteralPath (Join-Path $opensslTools 'openssl.exe') -PathType Leaf", test)
                self.assertIn('$env:PATH = "$opensslTools;$env:PATH"', test)
                command = ('& .\\tests\\run_telemetry_windows_native.ps1' if filename == 'edr-agent-client-release.yml'
                           else '& ctest ')
                self.assertLess(test.index("'openssl.exe'"), test.index(command))
                self.assertLess(test.index('$env:PATH ='), test.index(command))

    def assert_native_telemetry_release_gate(self, build):
        step = build.split('- name: Test\n', 1)[1].split('\n      - ', 1)[0]
        self.assertNotIn('continue-on-error:', step)
        self.assertIn("if: steps.resume.outputs.restored != 'true'", step)
        call = '& .\\tests\\run_telemetry_windows_native.ps1 @telemetryArgs'
        self.assertIn(call, step)
        self.assertIn('$telemetryArgs.IncludeReleaseGate = $true', step)
        self.assertLess(step.index('$telemetryArgs.IncludeReleaseGate = $true'), step.index(call))
        self.assertNotIn('& ctest ', step)
        # PowerShell arrays splat positional values, including strings that
        # look like parameter names. A script's named parameters require a
        # hashtable; the old array bound Configuration='build' on native CI.
        self.assertIn("$telemetryArgs = @{ BuildDir = 'build'; Configuration = 'Release' }", step)
        self.assertNotRegex(step, r'\$telemetryArgs\s*(?:=|\+=)\s*@\(')
        self.assertIn("Join-Path $env:VCPKG_INSTALLED_ROOT 'tools\\openssl'", step)
        self.assertIn('$telemetryArgs.OpenSslBin = $opensslTools', step)
        self.assertRegex(step.split(call, 1)[1],
                         r'if\s*\(\$LASTEXITCODE -ne 0\)\s*\{\s*throw\b')
        self.assertLess(build.index(call), build.index('name: Package (setup exe + runtime zip)'))
        self.assertLess(build.index(call), build.index('name: Seal verified package checkpoint'))
        for name in ('Package (setup exe + runtime zip)', 'Seal verified package checkpoint'):
            later = build.split(f'- name: {name}\n', 1)[1].split('\n      - ', 1)[0]
            self.assertNotIn('continue-on-error:', later)
            self.assertNotIn('always()', later)
            self.assertNotIn('failure()', later)

    def test_native_telemetry_failures_block_packaging_and_publication(self):
        self.assert_native_telemetry_release_gate(self.jobs['windows-build'])
        runner = (ROOT / 'tests/run_telemetry_windows_native.ps1').read_text(encoding='utf-8')
        self.assertIn("$ErrorActionPreference = 'Stop'", runner)
        self.assertIn("$buildTargets = @('telemetry_minimization_tests')", runner)
        self.assertIn("$buildTargets += 'windows_release_gate_tests'", runner)
        self.assertIn('--target $buildTargets', runner)
        self.assertIn("'egress_command_delivery_mtls'", runner)
        tests = (ROOT / 'tests/CMakeLists.txt').read_text(encoding='utf-8')
        self.assertIn('add_test(NAME egress_command_delivery_mtls', tests)
        self.assertIn('--client $<TARGET_FILE:test_egress_tls_client> --command-delivery-only)', tests)
        self.assertIn('set_tests_properties(egress_command_delivery_mtls PROPERTIES TIMEOUT 150)', tests)
        self.assertIn('edr_minimization_test(egress_command_delivery_mtls test_egress_tls_client)', tests)
        command = "-L '^telemetry-minimization$'"
        self.assertIn(command, runner)
        self.assertRegex(runner.split(command, 1)[1],
                         r'if\s*\(\$LASTEXITCODE -ne 0\)\s*\{\s*throw\b')
        self.assertNotRegex(self.jobs['windows-build'], r'(?m)^    continue-on-error:')
        self.assertNotRegex(self.jobs['publish-release'], r'(?m)^    if:')
        self.assertIn('      - windows-build\n', self.jobs['publish-release'])

    def assert_native_release_test_deduplication(self, runner):
        release = "--no-tests=error --label-regex '^windows-release-gate$'"
        telemetry = "-L '^telemetry-minimization$' @telemetryExclusions"
        self.assertIn('[switch]$IncludeReleaseGate', runner)
        self.assertIn("$telemetryExclusions = @()", runner)
        self.assertIn("$telemetryExclusions = @('--label-exclude', '^windows-release-gate$')", runner)
        self.assertIn('if ($IncludeReleaseGate)', runner)
        self.assertIn("if ($releaseTests.Count -eq 0) { throw", runner)
        self.assertIn('$name -notin @($telemetryTests.name)', runner)
        self.assertLess(runner.index(release), runner.index(telemetry))
        self.assertRegex(runner.split(release, 1)[1],
                         r"\s*if \(\$LASTEXITCODE -ne 0\) \{ throw 'Native Windows release gate failed\.' \}")
        self.assertIn('--output-on-failure --no-tests=error --timeout 150', runner)
        self.assertIn('$remaining.Count -gt 0', runner)
        self.assertIn('$_.name -notin @($releaseTests.name)', runner)

    def test_native_release_deduplication_requires_successful_complete_first_gate(self):
        runner = (ROOT / 'tests/run_telemetry_windows_native.ps1').read_text(encoding='utf-8')
        self.assert_native_release_test_deduplication(runner)
        preflight = self.jobs['windows-build'].split('- name: Verify hosted release workflow contract\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('& .\\tests\\test_native_gate_runner.ps1', preflight)
        self.assertNotIn('continue-on-error', preflight)
        for before, after in (
            ("if ($LASTEXITCODE -ne 0) { throw 'Native Windows release gate failed.' }", '# ignored release failure'),
            ('$name -notin @($telemetryTests.name)', '$name -notin @($inventory.tests.name)'),
            ("if ($releaseTests.Count -eq 0) { throw", "if ($false) { throw"),
            ("$telemetryExclusions = @()", "$telemetryExclusions = @('--label-exclude', '^windows-release-gate$')"),
        ):
            with self.subTest(boundary=before), self.assertRaises(AssertionError):
                self.assert_native_release_test_deduplication(runner.replace(before, after, 1))

    def test_native_telemetry_gate_rejects_missing_call_and_failure_bypass(self):
        build = self.jobs['windows-build']
        self.assert_native_telemetry_release_gate(build)
        call = '& .\\tests\\run_telemetry_windows_native.ps1 @telemetryArgs'
        cases = {
            'missing release gate': build.replace('$telemetryArgs.IncludeReleaseGate = $true', '', 1),
            'missing runner': build.replace(call, '# runner omitted', 1),
            'ignored failure': build.replace('- name: Test\n', '- name: Test\n        continue-on-error: true\n', 1),
            'unchecked runner failure': build.replace("if ($LASTEXITCODE -ne 0) { throw 'Native telemetry release gate failed' }",
                                                     '# runner exit was ignored', 1),
            'packaging after failure': build.replace('- name: Package (setup exe + runtime zip)\n',
                                                    '- name: Package (setup exe + runtime zip)\n        if: always()\n', 1),
            'positional script arguments': build.replace(
                "$telemetryArgs = @{ BuildDir = 'build'; Configuration = 'Release' }",
                "$telemetryArgs = @('-BuildDir', 'build', '-Configuration', 'Release')", 1),
            'positional OpenSSL option': build.replace(
                '$telemetryArgs.OpenSslBin = $opensslTools',
                "$telemetryArgs += @('-OpenSslBin', $opensslTools)", 1),
        }
        for name, candidate in cases.items():
            with self.subTest(name=name), self.assertRaises(AssertionError):
                self.assert_native_telemetry_release_gate(candidate)

    def test_baseline_is_selected_once_and_shared_with_classification_and_lifecycle(self):
        prepare, build, lifecycle = (self.jobs[name] for name in
                                     ('prepare-release', 'windows-build', 'windows-lifecycle'))
        selection = prepare.split('- name: Select published baseline for this run\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('GH_TOKEN: ${{ github.token }}', selection)
        self.assertIn('set -euo pipefail', selection)
        self.assertIn('windows_release_checkpoint.py select-baseline --target-tag', selection)
        self.assertIn('baseline_tag: ${{ steps.baseline.outputs.baseline_tag }}', prepare)
        self.assertIn('EDR_PREVIOUS_RELEASE_TAG: ${{ needs.prepare-release.outputs.baseline_tag }}', build)
        classifier = build.split('- name: Classify supported upgrade path\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('--previous-ref $previousTag --current-ref HEAD', classifier)
        self.assertIn("if (-not $previousTag) { throw", classifier)
        self.assertNotIn('git tag --list', classifier)
        self.assertNotIn('select-baseline', classifier)
        self.assertIn('needs: [prepare-release, usb-finalize]', lifecycle)
        self.assertIn('baseline_tag: ${{ needs.prepare-release.outputs.baseline_tag }}', lifecycle)
        standalone = (ROOT / '.github/workflows/windows-install-upgrade-rollback.yml').read_text(encoding='utf-8')
        self.assertIn('python-tool-${{ runner.os }}-${{ runner.arch }}-3.12.10-x64-v1', standalone)
        setup = standalone.split('- name: Set up pinned Python for baseline selection\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('uses: actions/setup-python@v6', setup)
        self.assertIn("python-version: '3.12.10'", setup)
        self.assertIn('architecture: x64', setup)
        self.assertLess(standalone.index('- name: Set up pinned Python for baseline selection'),
                        standalone.index('- name: Resolve release tags'))
        resolution = standalone.split('- name: Resolve release tags\n', 1)[1].split('\n      - ', 1)[0]
        self.assertIn('windows_release_checkpoint.py @selectionArgs', resolution)
        self.assertIn("@('--baseline-tag', $requestedBaseline)", resolution)
        self.assertIn("if ($LASTEXITCODE -ne 0) { throw", resolution)
        self.assertIn('ConvertFrom-Json -ErrorAction Stop', resolution)
        self.assertNotIn('foreach ($release', resolution)

    def test_arm_python_cache_has_default_branch_producer(self):
        producer = (ROOT / '.github/workflows/edr-agent-prebuild-packages.yml').read_text(encoding='utf-8')
        for text in (self.text, producer):
            self.assertIn('python-tool-${{ runner.os }}-${{ runner.arch }}-3.12.10-x64-v1', text)
            self.assertIn('${{ runner.tool_cache }}/Python/3.12.10/x64.complete', text)
            self.assertIn("python-version: '3.12.10'", text)
        self.assertIn('branches:\n      - main', producer)

    def test_component_and_signed_manifest_checks_are_preserved(self):
        build = self.jobs['windows-build']
        for check in ('collector/forensic_collector_builtin.exe',
                      'packaged forensic builtin hash does not match native-package-integrity.json',
                      'CMS signer thumbprint does not match manifest trust binding',
                      'CMS signer subject does not match manifest trust binding',
                      'platform-owned rule data must not be packaged'):
            self.assertIn(check, build)
        for producer in (build.split('- name: Package (setup exe + runtime zip)\n', 1)[1],
                         build.split('- name: Prepare release assets\n', 1)[1]):
            boundary = producer.split('\n      - ', 1)[0]
            for forbidden in ("'(^|/)p0_rule_[^/]*$'", "'(^|/)sensor_interest_manifest\\.json$'",
                              "'(^|/)agent_preprocess_rules_v1[^/]*$'"):
                self.assertIn(forbidden, boundary)
            self.assertRegex(boundary, r"agent_preprocess_rules_v1\[\^/\]\*\$'\)\s*\{\s*throw\b")
        self.assertIn('windows_release_checkpoint.py verify-assets', self.jobs['publish-release'])
        checkpoint = (ROOT / 'scripts/windows_release_checkpoint.py').read_text(encoding='utf-8')
        self.assertIn('artifact-manifest.json.p7s', checkpoint)

    def test_usb_finalization_retains_both_retry_boundaries_and_signature_gate(self):
        build, finish = self.jobs['windows-build'], self.jobs['usb-finalize']
        self.assertIn('seal-input --arch', build)
        self.assertEqual(finish.count('private_signing_bridge.py dispatch'), 1)
        self.assertNotIn('--phase', finish)
        self.assertIn('restore-usb-final --directory finalized', finish)
        self.assertIn("steps.final-resume.outputs.restored != 'true'", finish)
        self.assertLess(finish.index('Verify-WindowsUsbSignatures.ps1'), finish.index('name: usb-verified-final'))
        self.assertLess(finish.index('name: usb-verified-final'), finish.index('windows_release_checkpoint.py upload'))
        self.assertIn("needs: [prepare-release, usb-finalize]", self.jobs['windows-lifecycle'])

    def test_candidate_never_promotes_latest(self):
        publish = self.jobs['publish-release']
        for name in ('Publish signed Windows release', 'Publish unsigned Windows release'):
            step = publish.split('- name: ' + name, 1)[1].split('\n      - ', 1)[0]
            self.assertIn("env.EDR_RELEASE_CANDIDATE != 'true'", step)
        candidate = publish.split('- name: Publish candidate without promoting latest', 1)[1]
        self.assertIn('--prerelease=true --latest=false', candidate)

    def test_syntax_validation_has_no_missing_or_retired_targets(self):
        validator = (ROOT / 'scripts/validate_windows_powershell_syntax.ps1').read_text(encoding='utf-8')
        targets = re.findall(r'^  "([^"\n]+\.ps1)"', validator, re.M)
        self.assertGreater(len(targets), 20)
        for target in targets:
            self.assertTrue((ROOT / target.replace('\\', '/')).is_file(), target)
        self.assertIn('tests\\test_windows_installer_acl.ps1', targets)


class WindowsReleaseWorkflowEncodingTests(unittest.TestCase):
    def test_contracts_under_windows_legacy_default_encoding(self):
        original_read_text = Path.read_text

        def legacy_read_text(path, encoding=None, errors=None):
            # Decode actual repository bytes; only simulate Windows's default
            # when a caller omits its encoding. Never replace/ignore bad bytes.
            return original_read_text(path, encoding=encoding or 'cp1252', errors=errors)

        suite = unittest.defaultTestLoader.loadTestsFromTestCase(WindowsReleaseWorkflowTests)
        result = unittest.TestResult()
        with patch.object(Path, 'read_text', legacy_read_text):
            suite.run(result)
        self.assertGreater(result.testsRun, 0)
        self.assertTrue(result.wasSuccessful(), result.errors + result.failures)


if __name__ == '__main__':
    unittest.main()
