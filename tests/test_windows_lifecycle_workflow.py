"""Keep Headless asset scope separate from the unchanged real lifecycle checks.

The package byte/ZIP contract is exercised by the checkpoint owner's tests. These
checks guard its workflow call sites and reject widening the network asset set.
"""
from pathlib import Path
import json
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/windows-install-upgrade-rollback.yml'
RELEASE_WORKFLOW = ROOT / '.github/workflows/edr-agent-client-release.yml'
EARLY_PREFLIGHT_STEP = 'Verify lifecycle preflight before native build'
DOWNLOAD_STEP = 'Download immutable runtime and Setup EXE release packages'
SETUP_STEP = 'Execute real Setup EXE install, upgrade, rollback, and uninstall'


def step(text, name):
    match = re.search(r'^      - name: ' + re.escape(name) + r'\n(.*?)(?=^      - |\Z)',
                      text, re.M | re.S)
    if not match:
        raise AssertionError(f'missing workflow step: {name}')
    return match[1]


def download_branches(text):
    body = step(text, DOWNLOAD_STEP)
    common, branches = body.split("          if ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'full') {\n", 1)
    full, remainder = branches.split("          } elseif ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'headless') {\n", 1)
    headless, denied = remainder.rsplit('          } else {\n', 1)
    if "throw 'package_scope must be full or headless'" not in denied:
        raise AssertionError('unknown package scope must fail closed')
    return common, full, headless


class WindowsLifecycleWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.text = WORKFLOW.read_text(encoding='utf-8')

    def assert_early_preflight(self, text):
        build = text.split('  windows-build:\n', 1)[1].split('\n  windows-', 1)[0]
        body = step(build, EARLY_PREFLIGHT_STEP)
        self.assertNotIn('if:', body)
        self.assertIn('timeout-minutes: 3', body)
        self.assertIn('shell: pwsh\n', body)
        self.assertEqual(re.findall(r'^          & (.+)$', body, re.M), [
            r'.\tests\test_windows_lifecycle_first_hop.ps1',
            r'.\tests\test_windows_immutable_download.ps1',
        ])
        # Run on the actual harness host before dependency/build work, including
        # same-run checkpoint resumes; standalone lifecycle keeps its own gates.
        self.assertLess(build.index('actions/checkout@'), build.index('- name: '+EARLY_PREFLIGHT_STEP))
        self.assertLess(build.index('- name: '+EARLY_PREFLIGHT_STEP),
                        build.index('- name: Restore pinned ARM64-host Python tool cache'))

    def test_release_checks_lifecycle_preflight_before_native_build(self):
        self.assert_early_preflight(RELEASE_WORKFLOW.read_text(encoding='utf-8'))

    def test_early_preflight_host_skip_and_late_execution_are_detected(self):
        text = RELEASE_WORKFLOW.read_text(encoding='utf-8')
        body = step(text, EARLY_PREFLIGHT_STEP)
        original = '      - name: '+EARLY_PREFLIGHT_STEP+'\n'+body
        mutations = [
            text.replace(original, original.replace('shell: pwsh', 'shell: powershell'), 1),
            text.replace(original, original.replace('        shell:', "        if: steps.resume.outputs.restored != 'true'\n        shell:"), 1),
            text.replace(original, original.replace('          & .\\tests\\test_windows_lifecycle_first_hop.ps1\n', ''), 1),
            text.replace(original, original.replace('          & .\\tests\\test_windows_immutable_download.ps1\n', ''), 1),
            text.replace(original, '', 1).replace('      - name: Verify hosted release workflow contract\n',
                                                original+'      - name: Verify hosted release workflow contract\n', 1),
        ]
        for mutated in mutations:
            with self.subTest(mutation=mutations.index(mutated)):
                self.assertNotEqual(mutated, text)
                with self.assertRaises(AssertionError):
                    self.assert_early_preflight(mutated)

    def assert_asset_scope(self, text):
        common, full, headless = download_branches(text)
        common_calls = re.findall(r'^          Download-ImmutableAsset (.+)$', common, re.M)
        self.assertEqual(common_calls, [
            '$env:TARGET_TAG $targetRuntime downloads\\target',
            '$env:BASELINE_TAG $baselineRuntime downloads\\baseline',
        ])
        self.assertIn('$targetRuntime = "edr-agent-$env:TARGET_TAG-windows-${{ matrix.arch }}-exe.zip"', common)
        self.assertIn('$baselineRuntime = "edr-agent-$env:BASELINE_TAG-windows-${{ matrix.arch }}-exe.zip"', common)
        self.assertEqual(len(re.findall(r'^            Download-ImmutableAsset ', full, re.M)), 3)
        self.assertIn('Download-ImmutableAsset $env:TARGET_TAG $targetSetup downloads\\target', full)
        self.assertIn('Download-ImmutableAsset $env:BASELINE_TAG $baselineSetup downloads\\baseline', full)
        self.assertIn('Download-ImmutableAsset $env:TARGET_TAG "edr-agent-$env:TARGET_TAG-windows-${{ matrix.arch }}-artifact-manifest.json" downloads\\target', full)
        self.assertEqual(re.findall(r'^            Download-ImmutableAsset (.+)$', headless, re.M), [
            '$env:TARGET_TAG "edr-agent-$env:TARGET_TAG-windows-${{ matrix.arch }}-artifact-manifest.json" downloads\\target',
            '$env:BASELINE_TAG "edr-agent-$env:BASELINE_TAG-windows-${{ matrix.arch }}-artifact-manifest.json" downloads\\baseline',
        ])
        for forbidden in ('-setup.exe', 'SetupUI', 'setup-ui', 'Expand-Archive',
                          'Invoke-WebRequest', 'gh api', 'SkipSetupRollback'):
            self.assertNotIn(forbidden, headless)
        self.assertNotIn('Expand-Archive', common)
        self.assertEqual(full.count('Expand-Archive'), 2)

    def test_scope_defaults_and_early_rejection(self):
        call, dispatch = self.text.split('  workflow_dispatch:\n', 1)
        self.assertIn('      package_scope:\n', call)
        self.assertIn('        default: full\n        type: string', call)
        scope = dispatch.split('      package_scope:\n', 1)[1].split('      architecture:\n', 1)[0]
        self.assertIn('default: full', scope)
        self.assertEqual(re.findall(r'^          - (\w+)$', scope, re.M), ['full', 'headless'])
        validation = step(self.text, 'Validate lifecycle inputs')
        self.assertIn("$env:LIFECYCLE_PACKAGE_SCOPE -cnotin @('full', 'headless')", validation)
        for later in ('Verify lifecycle package scope contract', 'Resolve release tags', DOWNLOAD_STEP):
            self.assertLess(self.text.index('- name: Validate lifecycle inputs'),
                            self.text.index('- name: ' + later))
        self.assertLess(self.text.index('- name: Verify lifecycle package scope contract'),
                        self.text.index('- name: Resolve release tags'))
        self.assertIn('run: python tests/test_windows_lifecycle_workflow.py', self.text)

    def test_headless_downloads_only_the_two_required_assets_per_release(self):
        self.assert_asset_scope(self.text)

    def test_widening_asset_scope_is_detected(self):
        mutations = [
            ("if ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'full')", "if ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'headless')"),
            ('            Download-ImmutableAsset $env:TARGET_TAG $targetSetup downloads\\target\n',
             '            Download-ImmutableAsset $env:TARGET_TAG $targetSetup downloads\\target\n'
             '            Download-ImmutableAsset $env:TARGET_TAG "SetupUI.exe" downloads\\target\n'),
            ('            # Only ZIP + artifact manifest',
             '            Download-ImmutableAsset $env:TARGET_TAG $targetSetup downloads\\target\n'
             '            # Only ZIP + artifact manifest'),
            ('            # Only ZIP + artifact manifest',
             '            Expand-Archive unchecked.zip packages\\target\n'
             '            # Only ZIP + artifact manifest'),
        ]
        for old, new in mutations:
            with self.subTest(mutation=new):
                self.assertIn(old, self.text)
                with self.assertRaises((AssertionError, ValueError)):
                    self.assert_asset_scope(self.text.replace(old, new, 1))

    def test_baseline_uses_the_shared_scope_and_requires_actual_rollback(self):
        resolution = step(self.text, 'Resolve release tags')
        self.assertIn("@('select-baseline', '--target-tag', $target, '--package-scope', $env:LIFECYCLE_PACKAGE_SCOPE)", resolution)
        self.assertIn("@('--baseline-tag', $requestedBaseline)", resolution)
        self.assertIn("if ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'headless' -and -not $baselineSetupRollbackSupported)", resolution)
        self.assertIn("throw 'Headless lifecycle requires a published baseline with real installer rollback support'", resolution)
        self.assertNotIn('${{ inputs.target_tag }}', resolution.split('run: |', 1)[1])
        self.assertNotIn('${{ inputs.baseline_tag }}', resolution.split('run: |', 1)[1])

    def test_target_and_baseline_stage_use_their_own_verified_provenance(self):
        _, _, body = download_branches(self.text)
        self.assertEqual(body.count('windows_release_checkpoint.py stage-headless'), 2)
        self.assertIn('$expectedSource = $env:GITHUB_SHA', body)
        self.assertIn('$expectedRun = $env:GITHUB_RUN_ID', body)
        manual = step(self.text, 'Verify original build for manual first-hop observation')
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.observe_first_hop == true && inputs.package_scope == 'headless'", manual)
        self.assertIn("$run.path -cne '.github/workflows/edr-agent-client-release.yml'", manual)
        self.assertIn('$run.head_repository.full_name -cne $env:GITHUB_REPOSITORY', manual)
        self.assertIn('$targetRelease.draft -ne $true', body)
        self.assertIn('$env:OBSERVED_BUILD_COMMIT -cne $targetCommit', body)
        target, baseline = body.split('$targetStageJson = ', 1)[1].split('$baselineStageJson = ', 1)
        for required in ("--tag $env:TARGET_TAG --arch '${{ matrix.arch }}'",
                         '--directory downloads\\target --destination packages\\target',
                         '--release-metadata release-metadata\\target.json --tag-commit $targetCommit',
                         '--expected-source-commit $expectedSource --expected-run-id $expectedRun'):
            self.assertIn(required, target)
        self.assertNotIn('--published-baseline', target)
        for required in ("--tag $env:BASELINE_TAG --arch '${{ matrix.arch }}'",
                         '--directory downloads\\baseline --destination packages\\baseline',
                         '--release-metadata release-metadata\\baseline.json --tag-commit $baselineCommit',
                         '--published-baseline --target-tag $env:TARGET_TAG'):
            self.assertIn(required, baseline)
        self.assertNotIn('--expected-source-commit', baseline)
        self.assertEqual(body.count("if ($LASTEXITCODE -ne 0) { throw '"), 2)
        for name in ('target', 'baseline'):
            self.assertIn(f"'release-metadata/{name}.json'", body)
            self.assertIn(f'"{name.upper()}_SETUP_EXE=$(${name}Stage.setup_exe)"', body)
        self.assertNotIn('Set-Content -LiteralPath downloads', body)

    def test_tag_resolution_never_treats_network_failure_as_absence(self):
        _, _, body = download_branches(self.text)
        self.assertIn('git -c http.lowSpeedLimit=1 -c http.lowSpeedTime=30 ls-remote --exit-code origin "refs/tags/$Tag" "refs/tags/$Tag^{}"', body)
        self.assertIn('$status -eq 2 -and $Release.draft -eq $true', body)
        self.assertIn('"$($Release.target_commitish)" -cmatch \'^[0-9a-f]{40}$\'', body)
        self.assertIn('if ($status -ne 0) { throw', body)
        self.assertIn('$direct.Count -ne 1 -or $peeled.Count -gt 1', body)
        self.assertIn('if ($peeled.Count -eq 1) { return $peeled[0] }', body)

    def test_same_download_owner_keeps_integrity_and_failure_regressions(self):
        common, _, _ = download_branches(self.text)
        self.assertIn('$script:immutableReleases[$Tag] = $release', common)
        self.assertIn('$release = Get-ImmutableRelease $Tag', common)
        self.assertIn('$attempt -le 4', common)
        self.assertIn('-ConnectionTimeoutSeconds 30 -OperationTimeoutSeconds 60 -ErrorAction Stop', common)
        self.assertIn("$retryable = $statusCode -in @(408, 429, 500, 502, 503, 504)", common)
        self.assertLess(common.index("SHA-256 mismatch"), common.index('Move-Item -LiteralPath $partialPath'))
        self.assertLess(self.text.index('- name: Verify immutable asset download failure handling'),
                        self.text.index('- name: ' + DOWNLOAD_STEP))
        self.assertIn('run: ./tests/test_windows_immutable_download.ps1', self.text)

    def test_embedded_installers_feed_the_original_real_setup_lifecycle(self):
        setup = step(self.text, SETUP_STEP)
        headless = setup.split("if ($env:LIFECYCLE_PACKAGE_SCOPE -ceq 'headless') {", 1)[1].split('          } else {', 1)[0]
        self.assertIn('$targetSetupPath = $env:TARGET_SETUP_EXE', headless)
        self.assertIn('$baselineSetupPath = $env:BASELINE_SETUP_EXE', headless)
        self.assertIn('BaselineSetupExe = $baselineSetupPath', setup)
        self.assertIn('TargetSetupExe = $targetSetupPath', setup)
        self.assertIn('& .\\scripts\\windows_setup_exe_lifecycle_smoke.ps1 @lifecycleParams', setup)
        # This is the existing compatibility branch; Headless rejects it before downloads.
        self.assertIn("if ($env:BASELINE_SETUP_ROLLBACK_SUPPORTED -ne 'true')", setup)
        self.assertNotIn('continue', setup)
        self.assertNotIn('exit 0', setup)

    def test_in_process_packaged_updater_uses_the_windows_powershell_host(self):
        runtime = step(self.text, 'Execute native runtime update lifecycle')
        self.assertRegex(runtime, r'(?m)^        shell: powershell$')
        smoke = (ROOT / 'scripts/windows_release_lifecycle_smoke.ps1').read_text(encoding='utf-8')
        self.assertRegex(smoke, r'(?im)^#Requires -PSEdition Desktop$')

    def test_original_native_update_rounds_and_evidence_remain_required(self):
        runtime = step(self.text, 'Execute native runtime update lifecycle')
        self.assertEqual(runtime.count('if:'), 1)
        self.assertIn("if: matrix.part != 'maintenance' && (github.event_name != 'workflow_dispatch' || (inputs.observe_maintenance_drain != true && inputs.complete_maintenance_lifecycle != true))", runtime)
        for required in ('$round -le $repeatCount', '.\\scripts\\windows_release_lifecycle_smoke.ps1',
                         '-BaselinePackageDir packages\\baseline', '-TargetPackageDir packages\\target',
                         '-BaselineVersion $env:BASELINE_VERSION', '-TargetVersion $env:TARGET_VERSION'):
            self.assertIn(required, runtime)
        upload = step(self.text, 'Upload Windows lifecycle evidence')
        self.assertIn('if: always()', upload)
        for required in ('setup-exe-evidence', 'runtime-evidence', 'release-metadata', 'retention-days: 7'):
            self.assertIn(required, upload)

    def test_old_updater_inputs_are_required_before_the_real_setup_lifecycle(self):
        name = 'Bind old updater transition to the target release manifest'
        binding = step(self.text, name)
        self.assertNotIn('if:', binding)
        for required in ('windows_release_checkpoint.py prepare-lifecycle-upgrade',
                         '--directory downloads\\target --baseline-directory downloads\\baseline',
                         '--tag $env:TARGET_TAG --baseline-tag $env:BASELINE_TAG',
                         '--destination release-metadata\\lifecycle-upgrade',
                         'CheckSignature($true)',
                         'subject_der_sha256',
                         '--publisher-verification',
                         "if ($LASTEXITCODE -ne 0) { throw"):
            self.assertIn(required, binding)
        self.assertLess(self.text.index('- name: '+DOWNLOAD_STEP),self.text.index('- name: '+name))
        self.assertLess(self.text.index('- name: '+name),self.text.index('- name: '+SETUP_STEP))
        self.assertIn("UpgradeInput = 'release-metadata\\lifecycle-upgrade\\transition.json'",step(self.text,SETUP_STEP))
        regression = step(self.text,'Verify old updater lifecycle orchestration')
        self.assertNotIn('if:',regression)
        self.assertIn('run: ./tests/test_windows_lifecycle_first_hop.ps1',regression)
        self.assertLess(self.text.index('- name: Verify old updater lifecycle orchestration'),self.text.index('- name: '+DOWNLOAD_STEP))

    def test_full_script_and_796_rebuild_uses_published_baseline_and_no_split(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        for branch in ("codex/win-3.2.796-validation-rebuild", "codex/win-3.2.798-script-cache", "codex/win-3.2.799-script-cache", "codex/win-3.2.800-cache-validation", "codex/win-3.2.801-p0-script-post", "codex/win-3.2.802-dual-engine", "codex/win-3.2.803-cache-write-filter", "codex/win-3.2.804-cache-ranges", "codex/win-3.2.806-hardening"):
            for key in ("EDR_VALIDATION_REBUILD:", "validation_rebuild:"):
                self.assertIn(branch, next(line for line in release.splitlines() if line.strip().startswith(key)))
            self.assertIn(branch, step(release, "Reject lifecycle benchmarking outside validation rebuilds"))
            self.assertIn(branch, step(release, "Select published baseline for this run"))
        _, full, _ = download_branches(self.text)
        self.assertIn("$draft.target_commitish -cne $env:GITHUB_SHA", full)
        self.assertIn("$targetManifestObj.build_provenance.run_id -cne $env:GITHUB_RUN_ID", full)
        self.assertIn("$oldAgent.digest -cne \"sha256:$oldHash\"", full)
        self.assertIn("EDR_LIFECYCLE_OBSERVED_BASELINE_SHA256=$oldHash", full)
        setup = step(self.text, SETUP_STEP)
        self.assertIn("if ($env:TARGET_TAG -cin @('win_3.2.796','win_3.2.798','win_3.2.799','win_3.2.800','win_3.2.801','win_3.2.802','win_3.2.803','win_3.2.804','win_3.2.806')) { 'full' }", setup)
        self.assertIn("$env:LIFECYCLE_PACKAGE_SCOPE -cne $expectedScope", setup)
        self.assertIn("if ($expectedScope -ceq 'headless')", setup)

    def test_802_requires_sqlcipher_and_dual_history_before_packaging(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        configure = step(release, "Configure (Ninja, Release, no-gRPC)")
        for check in ("dependencies.lock.json", "Get-FileHash", "EDR_WITH_SQLCIPHER=ON",
                      "EDR_SQLCIPHER_ARCHIVE=$source", "EDR_WITH_ZSTD=ON", "@provider"):
            self.assertIn(check, configure)
        self.assertIn("$releaseTargets += 'test_sqlcipher_provider'", step(release, "Build (Ninja)"))
        gate = step(release, "Verify dual history and rollback natively")
        self.assertIn("if: steps.resume.outputs.restored != 'true' && (github.ref_name == 'codex/win-3.2.802-dual-engine' || github.ref_name == 'codex/win-3.2.803-cache-write-filter' || github.ref_name == 'codex/win-3.2.804-cache-ranges' || github.ref_name == 'codex/win-3.2.806-hardening')", gate)
        for proof in ("sqlcipher_provider =", "evidence_history_dual =", "dual_history_rollback =",
                      "-V --no-tests=error", "Assert-WindowsPeArchitecture.ps1", "dumpbin /nologo /dependents",
                      "if ($LASTEXITCODE -ne 0)", "if ($proof.Count -ne 1 -or $passed.Count -ne 1)", "1[4-9]"):
            self.assertIn(proof, gate)
        self.assertNotIn("continue-on-error:", gate)
        self.assertLess(release.index(gate), release.index("name: Package (setup exe + runtime zip)"))

    def test_802_runs_native_signed_policy_and_synthetic_admission_before_packaging(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        gate = step(release, "Verify signed cache policy and synthetic admission")
        self.assertIn("if: steps.resume.outputs.restored != 'true' && (github.ref_name == 'codex/win-3.2.802-dual-engine' || github.ref_name == 'codex/win-3.2.803-cache-write-filter' || github.ref_name == 'codex/win-3.2.804-cache-ranges' || github.ref_name == 'codex/win-3.2.806-hardening')", gate)
        self.assertNotIn("continue-on-error:", gate)
        self.assertIn("$releaseTargets += 'test_evidence_cache_policy'", step(release, "Build (Ninja)"))
        self.assertIn("Assert-WindowsPeArchitecture.ps1", gate)
        self.assertIn("--no-tests=error --output-on-failure -R '^evidence_cache_signed_policy$'", gate)
        self.assertIn("& python -B ./tests/probe_cache_admission.py $native['test_alert_window_signed_replay']", gate)
        self.assertNotIn("--closed-history", gate)
        self.assertIn("& python -B ./tests/probe_cache_admission.py $native['test_alert_window_signed_replay'] --dual", gate)
        self.assertEqual(gate.count("& python -B ./tests/probe_cache_admission.py "), 2)
        self.assertEqual(gate.count("if ($LASTEXITCODE -ne 0) { throw"), 5)
        self.assertLess(release.index(gate), release.index("name: Package (setup exe + runtime zip)"))

    def test_803_and_804_require_synthetic_writes_on_full_rebuild(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        gate = step(release, "Verify signed cache policy and synthetic admission")
        rule = "if ($env:GITHUB_REF_NAME -ceq 'codex/win-3.2.803-cache-write-filter' -or $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.804-cache-ranges' -or $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.806-hardening') {"
        self.assertEqual(release.count("probe_cache_writes.py"), 1)
        self.assertLess(gate.index("Assert-WindowsPeArchitecture.ps1"), gate.index(rule))
        probe = gate.split(rule, 1)[1]
        for check in ("$layouts = @('sqlite','dual')", "foreach ($layout in $layouts)",
                      "probe_cache_writes.py $native['test_alert_window_signed_replay'] --engine $engine --base-ns $baseNs",
                      "if ($LASTEXITCODE -ne 0) { throw", "$report.base_ns -ne $baseNs",
                      "$ordinary.generations -ne 16", "$ordinary.files -ne 460", "$ordinary.foreign -ne 0",
                      "'ordinary','single','priority','dense','budget','feedback'", "$null -eq $row.stages.work.vfs_bytes"):
            self.assertIn(check, probe)
        self.assertNotIn("--profiles", probe)

    def test_804_preserves_reference_layouts_and_checks_native_ranges_and_script_consumers(self):
        release = RELEASE_WORKFLOW.read_text(encoding="utf-8")
        probe = step(release, "Verify signed cache policy and synthetic admission")
        self.assertIn("if ($env:GITHUB_REF_NAME -ceq 'codex/win-3.2.804-cache-ranges' -or $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.806-hardening') { $layouts += 'dual-ranges' }", probe)
        for check in ("if ($ranges) { $options += '--owner-ranges' }", "--without-dbstat @options",
                      "$report.owner_ranges -ne $ranges", "$dense.storage_format -ne 6",
                      "$dense.owner_ranges_count -ne 553", "$dense.prior_ownership_verified -ne 66547",
                      "--history-v2-process-post", "EDR_P0_POST_SCRIPT_CAS=", "EDR_EVIDENCE_OWNER_RANGES=",
                      "p0_script_post_cas", "refs != (2, 2)"):
            self.assertIn(check, probe)
        run = step(release, "Test")
        for proof in ("owner_ranges_adversarial", "owner_ranges_retire", "ps4104_reassembly ok",
                      "typed Stop target fields", "registry observation decoder", "evidence startup index cost manifest"):
            self.assertIn(proof, run)
        gate = step(release, "Verify dual history and rollback natively")
        for case in ("ordinary_history_dual_core", "script_preview", "p0_script_stage3"):
            self.assertIn("'test_" + case + "'", step(release, "Build (Ninja)"))
            self.assertIn("$receipts['" + case + "']", gate)
            self.assertIn("'test_" + case + "'", gate)
        self.assertLess(gate.index("$receipts['p0_script_stage3']"), gate.index("foreach ($case in $receipts.Keys)"))

    def test_rebuild_binds_storage_pair_to_the_target_version(self):
        release = RELEASE_WORKFLOW.read_text(encoding='utf-8')
        setup = step(self.text, 'Initialize native maintenance compiler and dependencies')
        compile_tools = step(self.text, 'Compile exact storage owners for the maintenance rehearsal')
        for version in ('795', '797'):
            branch = f'codex/win-3.2.{version}-validation-rebuild'
            for key in ('EDR_VALIDATION_REBUILD:', 'validation_rebuild:'):
                self.assertIn(branch, next(line for line in release.splitlines() if line.strip().startswith(key)))
            self.assertIn(f"'win_3.2.{version}' {{ 'maintenance-{version}' }}", setup)
            for line in self.text.splitlines():
                if 'inputs.validation_rebuild &&' in line:
                    self.assertIn(f"inputs.target_tag == 'win_3.2.{version}'", line)
        for command in ('prepare.py', 'stage_native.py stage', 'stage_native.py bind'):
            invocation = next(line for line in compile_tools.splitlines() if command in line)
            self.assertIn('--profile $env:EDR_MAINTENANCE_PROFILE', invocation)
        self.assertIn('EDR_MAINTENANCE_PROFILE=$storageProfile', setup)

    def test_split_validation_requires_both_clean_native_hosts_per_architecture(self):
        release = RELEASE_WORKFLOW.read_text(encoding='utf-8')
        reusable, standalone = self.text.split('  workflow_dispatch:\n', 1)
        for definition in (release, reusable):
            self.assertRegex(definition, r'(?m)^      parallel_lifecycle_benchmark:\n(?:        .*\n){0,3}        default: false$')
        self.assertNotIn('parallel_lifecycle_benchmark:', standalone.split('permissions:', 1)[0])
        self.assertIn("parallel_lifecycle_benchmark: ${{ github.event_name == 'workflow_dispatch' && inputs.parallel_lifecycle_benchmark || false }}", release)
        reject = step(release, 'Reject lifecycle benchmarking outside validation rebuilds')
        self.assertIn("inputs.parallel_lifecycle_benchmark && env.EDR_VALIDATION_REBUILD != 'true'", reject)
        self.assertIn("exit 1", reject)
        self.assertLess(release.index(reject), release.index("windows_release_checkpoint.py prepare"))
        self.assertIn("--baseline-tag win_3.2.788", step(release, 'Select published baseline for this run'))
        native, pairs = self.text.split('  verify-rebuild-pairs:\n', 1)
        matrix = ' '.join(native.split('        include: >-', 1)[1].split('    outputs:', 1)[0].split())
        split, jobs = matrix.removeprefix('${{ ').split(' && fromJSON(', 1)
        pair_guard = ' '.join(pairs.split('    if: >-', 1)[1].split('    runs-on:', 1)[0].split())
        self.assertEqual(pair_guard, split)
        self.assertEqual(split, "inputs.parallel_lifecycle_benchmark && inputs.baseline_tag == 'win_3.2.788' && "
                         "github.event_name == 'workflow_dispatch' && github.repository == 'qiuxinliang/edr-agent' && "
                         "inputs.validation_rebuild && (inputs.target_tag == 'win_3.2.795' || inputs.target_tag == 'win_3.2.797') && "
                         "inputs.architecture == 'all' && inputs.installer_timeout_recovery && inputs.package_scope == 'headless'")
        rows = json.loads(jobs.split("'", 2)[1])
        runners = {'amd64': 'windows-2022', 'arm64': 'windows-11-arm'}
        self.assertCountEqual(rows, [dict(arch=arch, runner=runner, part=part)
                                   for arch, runner in runners.items() for part in ('regular','maintenance')])
        self.assertIn('fail-fast: false', native)
        self.assertIn("EDR_REBUILD_PART: ${{ matrix.part || 'combined' }}", native)
        self.assertIn("$env:VALIDATION_RUNNER_ENVIRONMENT -cne 'github-hosted'", step(native, 'Record native runner identity'))
        self.assertIn('$lifecycleParams.RebuildPart = $env:EDR_REBUILD_PART', step(native, SETUP_STEP))
        self.assertIn("$env:EDR_REBUILD_PART -cne 'regular'", step(native, 'Initialize native maintenance compiler and dependencies'))
        self.assertIn("if: steps.maintenance.outputs.build == 'true'", step(native, 'Compile exact storage owners for the maintenance rehearsal'))
        self.assertIn("matrix.part == 'maintenance' && '-maintenance' || ''", step(native, 'Upload Windows lifecycle evidence'))
        for row in rows:
            key = row['part'] + '_' + row['arch']
            self.assertIn(key + ': ${{ steps.pair.outputs.' + key + ' }}', native)
        self.assertIn('needs: native-lifecycle', pairs)
        self.assertIn('toJSON(needs.native-lifecycle.outputs)', pairs)

    def test_old_agent_receives_offline_configuration_before_setup_starts_it(self):
        setup = step(self.text, SETUP_STEP)
        self.assertIn("BaselineConfigTemplate = 'packages\\baseline\\agent_windows_production.example.toml'", setup)
        owner = (ROOT / 'scripts/windows_setup_exe_lifecycle_smoke.ps1').read_text(encoding='utf-8')
        preparation = owner.index('  $offlineConfigHash = Initialize-LifecycleOfflineConfig $BaselineConfigTemplate')
        baseline = owner.index("  Invoke-Installer $BaselineSetupExe 'install-old-updater-baseline'")
        preservation = owner.index("    throw 'baseline Setup changed the prepared offline lifecycle configuration'")
        invocation = owner.index('  Invoke-BaselineUpdaterUpgrade $upgradeBinding')
        self.assertLess(owner.index('  Invoke-UninstallerAndAssertCleanup "uninstall-target-fresh"'), preparation)
        self.assertLess(preparation, baseline)
        self.assertLess(baseline, preservation)
        self.assertLess(preservation, invocation)
        self.assertIn('$clock.Elapsed.TotalSeconds -lt 60', owner)
        self.assertIn('Wait-LifecycleEmbeddedUpdater $BaselineVersion $InputBinding.baseline_updater_sha256', owner)

    def test_both_updater_invocations_use_the_same_windows_powershell_boundary(self):
        for name in ('scripts/windows_setup_exe_lifecycle_smoke.ps1',
                     'tests/Invoke-RealInstallerTimeoutRecovery.ps1'):
            with self.subTest(consumer=name):
                text = (ROOT / name).read_text(encoding='utf-8')
                self.assertIn('Start-LifecycleWindowsPowerShell.ps1', text)
                self.assertEqual(text.count('$process = Start-LifecycleWindowsPowerShell -EncodedCommand $encoded'), 1)
                self.assertNotIn("Start-Process -FilePath (Join-Path $env:WINDIR 'System32\\WindowsPowerShell\\v1.0\\powershell.exe')", text)
        parser = (ROOT / 'scripts/validate_windows_powershell_syntax.ps1').read_text(encoding='utf-8')
        self.assertIn('scripts\\Start-LifecycleWindowsPowerShell.ps1', parser)

    def test_real_installer_fault_is_opt_in_and_uses_installed_candidate_after_first_hop(self):
        call, dispatch = self.text.split('  workflow_dispatch:\n', 1)
        for inputs in (call, dispatch):
            option = re.split(r'\n {6}\S', inputs.split('      installer_timeout_recovery:\n', 1)[1], 1)[0]
            self.assertIn('default: false', option)
            self.assertIn('type: boolean', option)
        invocation = step(self.text, SETUP_STEP)
        self.assertIn('LIFECYCLE_INSTALLER_TIMEOUT: ${{ inputs.installer_timeout_recovery }}', invocation)
        self.assertIn("ExerciseInstallerTimeout = $env:LIFECYCLE_INSTALLER_TIMEOUT -ceq 'true'", invocation)
        owner = (ROOT / 'scripts/windows_setup_exe_lifecycle_smoke.ps1').read_text(encoding='utf-8')
        self.assertLess(owner.index('  Invoke-BaselineUpdaterUpgrade $upgradeBinding'),
                        owner.index("  if ($ExerciseInstallerTimeout) {"))
        self.assertIn('Wait-LifecycleEmbeddedUpdater $TargetVersion $upgradeBinding.target_updater_sha256', owner)
        self.assertIn('Get-LifecycleTrustedPublisher $upgradeBinding', owner)
        self.assertLess(owner.index("tests\\Invoke-RealInstallerTimeoutRecovery.ps1"),
                        owner.index("Invoke-UninstallerAndAssertCleanup 'uninstall-old-updater-target'"))
        fixture = (ROOT / 'tests/Invoke-RealInstallerTimeoutRecovery.ps1').read_text(encoding='utf-8')
        for required in ("$env:GITHUB_ACTIONS -cne 'true'", "Operation='repair'", "DeadlineUnixMs=$issued+120000",
                         '$InputBinding.target_updater_sha256', '$InputBinding.installer_sha256',
                         'IsProcessInJob', 'GetProcessTimes', 'QueryFullProcessImageNameW', 'NtSuspendProcess',
                         '[LifecycleInstallerFault]::Exited($oldRuntime)', 'original_process_handle_signaled=$true',
                         '$actualChildren.Count -lt 1', '$stopped = $true', '$delegatedRunning = $true',
                         "$report.error_code -cne 'INSTALL_TIMEOUT'", "$report.status -cne 'failed_rolled_back'",
                         "$report.rollback -cne 'succeeded'", '$journal.installer_quiesced -ne $true',
                         'Assert-RecoveryFiles $files', '$beforeOwner -cne $afterOwner'):
            self.assertIn(required, fixture)
        for forbidden in ('Invoke-Expression', 'Set-Content -LiteralPath $Updater', 'Stop-Service',
                          'Invoke-Uninstaller', 'Invoke-FullInstallerRuntimeMirror'):
            self.assertNotIn(forbidden, fixture)

    def test_native_runner_identity_and_manifest_hashes_are_retained(self):
        identity = step(self.text, 'Record native runner identity')
        for required in ('RuntimeInformation]::OSArchitecture', '$native -cne $expected',
                         'source_commit=$env:GITHUB_SHA', 'run_id=$env:GITHUB_RUN_ID',
                         'harness_powershell=', 'updater_powershell=', "'^5\\.1\\.'"):
            self.assertIn(required, identity)
        self.assertIn('runner-evidence', step(self.text, 'Upload Windows lifecycle evidence'))

    def test_signed_acceptance_covers_each_native_arch_and_deployment_mode(self):
        signed = self.text.split('  signed-publisher-lifecycle:\n', 1)[1]
        matrix = signed.split('        include:\n', 1)[1].split('    runs-on:', 1)[0]
        rows = re.findall(r'- arch: (\w+)\n\s+runtime_mode: (\w+)\n\s+runner: ([\w-]+)', matrix)
        self.assertCountEqual(rows, [
            ('amd64', 'service', 'windows-2022'),
            ('arm64', 'service', 'windows-11-vs2026-arm'),
            ('amd64', 'scheduled_task', 'windows-2022'),
            ('arm64', 'scheduled_task', 'windows-11-vs2026-arm'),
        ])
        self.assertIn('LIFECYCLE_RUNTIME_MODE: ${{ matrix.runtime_mode }}', signed)
        # GitHub resolves job env before a runner exists. Keep the host guard's
        # runner context at step scope so both dispatch and reusable calls parse.
        self.assertNotIn('${{ runner.', signed.split('    steps:\n', 1)[0])
        clean = step(signed, 'Require a clean native hosted machine for signed acceptance')
        self.assertIn('          VALIDATION_RUNNER_ENVIRONMENT: ${{ runner.environment }}', clean)
        self.assertIn("$env:VALIDATION_RUNNER_ENVIRONMENT -cne 'github-hosted'", clean)
        self.assertIn('Get-ScheduledTask -TaskName FDSecurityAgent,EdrAgent', clean)
        invoke = step(signed, 'Execute signed migration upgrade timeout rollback and uninstall')
        for binding in ('RuntimeMode=$env:LIFECYCLE_RUNTIME_MODE',
                        'LegacySetupExe=$stage.legacy_setup_exe',
                        'MigrationInput=$stage.migration_input',
                        'UpgradeInput=$stage.upgrade_input',
                        'SignedPublisherValidation=$true; ExerciseInstallerTimeout=$true'):
            self.assertIn(binding, invoke)
        evidence = step(signed, 'Retain signed lifecycle evidence in the private evidence owner')
        self.assertIn('--runtime-mode $env:LIFECYCLE_RUNTIME_MODE', evidence)
        self.assertIn('$env:NATIVE_ARCH-$env:LIFECYCLE_RUNTIME_MODE', evidence)
        self.assertIn('tests/test_windows_lifecycle_runtime_mode.ps1',
                      step(signed, 'Check native Windows publisher and old invocation boundaries'))

    def test_signed_storage_uses_actual_installation_chains_before_uninstall(self):
        owner = (ROOT / 'scripts/windows_setup_exe_lifecycle_smoke.ps1').read_text(encoding='utf-8')
        self.assertIn('-or -not $StorageToolsInput', owner)
        self.assertLess(owner.index('Import-LifecycleStorageTools $StorageToolsInput'),
                        owner.index('  Invoke-Installer $TargetSetupExe "install-target-fresh"'))
        first = owner.split("$chainStorage=New-LifecycleStorageChain $storageTools 'legacy-updater'", 1)[1]
        first = first.split("Invoke-UninstallerAndAssertCleanup 'uninstall-old-updater-target'", 1)[0]
        for hook in ("Write-LifecycleStorageFixture $chainStorage 'seed'",
                     "Test-LifecycleStorageReadback $chainStorage 'legacy-installed'",
                     "Test-LifecycleStorageReadback $chainStorage 'migrated-baseline'",
                     "Write-LifecycleStorageFixture $chainStorage 'append'",
                     "Test-LifecycleStorageReadback $chainStorage 'timeout-recovered'"):
            self.assertIn(hook, first)
        second = owner.split("$rollbackStorage=New-LifecycleStorageChain $storageTools 'setup-rollback'", 1)[1]
        second = second.split('Invoke-UninstallerAndAssertCleanup "uninstall-after-rollback"', 1)[0]
        self.assertNotIn('$chainStorage', second)
        for hook in ("Write-LifecycleStorageFixture $rollbackStorage 'seed'",
                     "Write-LifecycleStorageFixture $rollbackStorage 'append'",
                     "Test-LifecycleStorageReadback $rollbackStorage 'setup-rollback-completed'"):
            self.assertIn(hook, second)

    def test_signed_storage_uses_same_run_native_tools_from_frozen_sources(self):
        tools, signed = self.text.split('  storage-compat-native-tools:\n', 1)[1].split('  signed-publisher-lifecycle:\n', 1)
        self.assertIn('needs: storage-compat-native-tools', signed)
        self.assertNotIn('${{ runner.', tools.split('    steps:\n', 1)[0])
        self.assertIn("github.event_name == 'workflow_dispatch' && inputs.publisher_validation_request", tools)
        self.assertIn('fetch-depth: 0', tools)
        self.assertIn("P0_TEST_INPUTS_REF: '1190a89c39c0fcf675626afe040ed11b93670f09'", tools)
        inputs = step(tools, 'Read the existing frozen private P0 test inputs')
        self.assertIn('checkout_private_p0_inputs.ps1 -Directory .p0-test-inputs -Ref $env:P0_TEST_INPUTS_REF', inputs)
        self.assertIn('P0_TEST_INPUTS_SSH_KEY: ${{ secrets.P0_TEST_INPUTS_SSH_KEY }}', inputs)
        verification = step(tools, 'Verify the frozen P0 inputs using the existing release owner')
        self.assertIn('--only-binary=:all: --requirement ./requirements-release.txt', verification)
        self.assertIn('windows_release_checkpoint.py verify-p0-inputs --directory .p0-test-inputs', verification)
        self.assertLess(tools.index('- name: Verify the frozen P0 inputs'),
                        tools.index('- name: Compile the frozen original'))
        for arch, triplet in [('amd64', 'x64-windows'), ('arm64', 'arm64-windows')]:
            self.assertIn('- arch: '+arch, tools)
            self.assertIn('triplet: '+triplet, tools)
        compile_step = step(tools, 'Compile the frozen original and candidate storage consumers')
        for required in ("foreach($role in @('legacy','candidate'))", 'storage_compat/prepare.py',
                         '-DCMAKE_BUILD_TYPE:STRING=StorageCompat',
                         "'-DCMAKE_MAP_IMPORTED_CONFIG_STORAGECOMPAT:STRING=Release;'",
                         '-DCMAKE_MSVC_RUNTIME_LIBRARY:STRING=MultiThreadedDLL',
                         '-DEDR_REQUIRE_PCRE2=ON', '-DEDR_P0_RULE_IR_ALLOW_TEST_STUB=OFF',
                         "'-DEDR_PCRE2_PRODUCER_TARGET=windows/${{ matrix.arch }}'",
                         '"-DEDR_PCRE2_VCPKG_ROOT=$PWD/vcpkg"',
                         '"-DEDR_P0_TEST_CONFIG_DIR=$env:EDR_BACKEND_CONFIG_DIR"',
                         '--target storage_compat_cache storage_compat_queue',
                         'storage_compat/stage_native.py stage', '--harness-commit $env:GITHUB_SHA',
                         '--run-id $env:GITHUB_RUN_ID --run-attempt $env:GITHUB_RUN_ATTEMPT'):
            self.assertIn(required, compile_step)
        for forbidden in ('--target FDSensor', '-DCMAKE_BUILD_TYPE=Release', 'GH_TOKEN:',
                          '-DEDR_REQUIRE_PCRE2=OFF', '-DEDR_P0_RULE_IR_ALLOW_TEST_STUB=ON'):
            self.assertNotIn(forbidden, compile_step)
        download = step(signed, 'Bind exact same-run native storage tools')
        self.assertIn('storage_compat/transfer.py download', download)
        self.assertIn('storage_compat/stage_native.py bind', download)
        self.assertIn('GH_TOKEN: ${{ secrets.USB_SIGNING_RELEASE_TOKEN }}', download)
        invoke = step(signed, 'Execute signed migration upgrade timeout rollback and uninstall')
        self.assertIn("StorageToolsInput=(Join-Path $PWD 'storage-tools-input.json')", invoke)


if __name__ == '__main__':
    unittest.main()
