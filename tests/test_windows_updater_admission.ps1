#Requires -Version 5.1
# Production admission/failure statements only. No updater main, Task, Service,
# installer, process termination, or installed Agent files are executed here.
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$UpdaterPath)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$tokens=$null;$errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile($UpdaterPath,[ref]$tokens,[ref]$errors)
if($errors.Count){throw 'updater_parse_failed'}
$script:checks=0
function Check($Condition,[string]$Cause){$script:checks++;if(-not $Condition){throw $Cause}}
function Test-JournalClassAdmission {
  $guard=$ast.Find({param($n)
    $n -is [Management.Automation.Language.IfStatementAst] -and
    $n.Clauses[0].Item2.Statements.Count -eq 1 -and
    $n.Clauses[0].Item2.Statements[0].Extent.Text -ceq "throw 'recovered update journal identity does not match launch arguments'"
  },$true)
  Check ($null -ne $guard) 'journal_identity_owner'
  $statements=$guard.Parent.Statements | Where-Object {$_.Extent.EndOffset -le $guard.Extent.EndOffset}
  $admit=[scriptblock]::Create(($statements | ForEach-Object {$_.Extent.Text}) -join "`n")
  $journalPath=[IO.Path]::GetTempFileName()
  $TaskId='source-id';$CommandId='command-id';$Operation='upgrade';$ArtifactId='release';$TargetVersion='3.2.740';$expectedHash='a'*64
  try {
    foreach($case in @(
      @{stored='installer_required';launch='installer_required';ok=$true},
      @{stored='installer_required';launch='binary_hot';ok=$false},
      @{stored='runtime_bundle';launch='installer_required';ok=$false},
      @{stored=$null;launch='binary_hot';ok=$false},@{stored=7;launch='binary_hot';ok=$false},
      @{launch='binary_hot';ok=$true},@{launch='runtime_bundle';ok=$true},
      @{launch='installer_required';ok=$false},@{backup='old-backup';launch='binary_hot';ok=$false},
      @{backup=$null;launch='runtime_bundle';ok=$false}
    )){
      $UpgradeClass=$case.launch
      $j=@{schema_version=2;task_id=$TaskId;command_id=$CommandId;operation=$Operation;artifact_id=$ArtifactId;hash=$expectedHash;version=$TargetVersion}
      if($case.ContainsKey('stored')){$j.upgrade_class=$case.stored}
      if($case.ContainsKey('backup')){$j.full_installer_backup_path=$case.backup}
      $raw=$j|ConvertTo-Json -Compress
      [IO.File]::WriteAllText($journalPath,$raw)
      $accepted=$true
      try{& $admit}catch{
        if($_.Exception.Message -ne 'recovered update journal identity does not match launch arguments'){throw}
        $accepted=$false
      }
      Check ($accepted -eq $case.ok -and [IO.File]::ReadAllText($journalPath) -ceq $raw) 'class_bound_before_journal_mutation'
    }
  } finally {[IO.File]::Delete($journalPath)}
}
Test-JournalClassAdmission
foreach($name in @('Compare-SemVer','Convert-SemVer','Assert-UpdateStartDeadline','Add-UpdateEvent','Set-UpdateStage')) {
  $definition=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name},$true))
  Check ($definition.Count -eq 1) ('unique_owner_'+$name)
  Invoke-Expression $definition[0].Extent.Text
}
function Get-UnixTimeMilliseconds {return [UInt64]1000}
foreach($case in @(
  @{deadline=1001;provided=$true;recovering=$false;reject=$false},
  @{deadline=1000;provided=$true;recovering=$false;reject=$true},
  @{deadline=999;provided=$true;recovering=$false;reject=$true},
  @{deadline=2;provided=$false;recovering=$false;reject=$false},
  @{deadline=2;provided=$true;recovering=$true;reject=$false}
)) {
  $failure=$null
  try{Assert-UpdateStartDeadline -Deadline $case.deadline -Provided $case.provided -Recovering $case.recovering}catch{$failure=$_.Exception.Message}
  Check (($null -ne $failure) -eq $case.reject) 'deadline_admission_result'
  if($case.reject){Check ($failure -ceq 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started') 'fixed_deadline_cause'}
}

$main=@($ast.FindAll({param($n) $n -is [Management.Automation.Language.TryStatementAst] -and
  $n.Body.Extent.Text -like '*$DeadlineUnixMs -le $IssuedAtUnixMs*'},$true))
Check ($main.Count -eq 1) 'unique_transaction_owner'
$recovering=@($main[0].Body.FindAll({param($n) $n -is [Management.Automation.Language.IfStatementAst] -and
  $n.Clauses[0].Item1.Extent.Text -eq '$priorProperties -contains ''stop_intent'''},$true))
Check ($recovering.Count -eq 1) 'unique_recovery_classification'
$inherit=@($main[0].Body.FindAll({param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and
  $n.Left.Extent.Text -eq '$journal[''stop_intent'']' -and $n.Right.Extent.Text -eq '$recoveringUpdate'},$true))
Check ($inherit.Count -eq 1) 'unique_stop_intent_inheritance'
$recoveryStatement=[scriptblock]::Create($recovering[0].Extent.Text+"`n"+$inherit[0].Extent.Text)
$journalPath='synthetic-journal'
function Write-AtomicJson {param($Path,$Value);$script:persisted=$Value|ConvertTo-Json -Depth 10 -Compress}
foreach($stage in @('initialized','validate_identity','verified','stage_candidate','drain','full_installer_backup','unexpected')) {
  $prior=[pscustomobject]@{stage=$stage;stop_intent=$false};$priorProperties=@($prior.PSObject.Properties.Name);$journal=@{stop_intent=$false};. $recoveryStatement
  Check (-not $recoveringUpdate) ('prestop_journal_cannot_bypass_deadline_'+$stage)
  $failure=$null;try{Assert-UpdateStartDeadline -Deadline 2 -Provided $true -Recovering $recoveringUpdate}catch{$failure=$_.Exception.Message}
  Check ($failure -ceq 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started') 'explicit_no_stop_journal_expires'
}
foreach($stage in @('validate_identity','prepare_runtime','replacement_committed')) {
  $prior=[pscustomobject]@{stage=$stage};$priorProperties=@($prior.PSObject.Properties.Name);$journal=@{stop_intent=$false};. $recoveryStatement
  Check ($recoveringUpdate -and $journal.stop_intent) ('legacy_journal_keeps_recovery_'+$stage)
  Assert-UpdateStartDeadline -Deadline 2 -Provided $true -Recovering $recoveringUpdate
}
$prior=[pscustomobject]@{stage='validate_identity';stop_intent='false'};$priorProperties=@($prior.PSObject.Properties.Name);$journal=@{stop_intent=$false}
$failure=$null;try{. $recoveryStatement}catch{$failure=$_.Exception.Message}
Check ($failure -ceq 'recovered update journal stop intent is invalid') 'malformed_stop_intent_refused'

# Reopen the production journal twice, crashing after recovery rewrites its
# stage to validate_identity each time. Stop intent must never regress to false.
foreach($stage in @('prepare_runtime','full_installer_upgrade','replacement_committed')) {
  $prior=[pscustomobject]@{stage=$stage;stop_intent=$true}
  foreach($attempt in @(1,2)) {
    $priorProperties=@($prior.PSObject.Properties.Name);$journal=@{stop_intent=$false};$report=@{stage='initialized'}
    . $recoveryStatement
    Assert-UpdateStartDeadline -Deadline 2 -Provided $true -Recovering $recoveringUpdate
    Set-UpdateStage -Stage validate_identity
    $prior=ConvertFrom-Json $script:persisted
    Check ($recoveringUpdate -and $prior.stop_intent -and $prior.stage -ceq 'validate_identity') ('repeated_recovery_keeps_stop_intent_'+$stage+'_'+$attempt)
  }
}

# Execute the actual catch's cause capture before its recovery branch.
$captureStatements=@($main[0].CatchClauses[0].Body.Statements[0].Extent.Text)
$verifiedCatch=@($main[0].CatchClauses[0].Body.Statements|Where-Object {$_ -is [Management.Automation.Language.IfStatementAst] -and $_.Clauses[0].Item1.Extent.Text -eq '$journalRecoveryUnverified'})[0].ElseClause
foreach($statement in $verifiedCatch.Statements) {
  if($statement -is [Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -eq '$runtimeCommitted'){break}
  $captureStatements+=@($statement.Extent.Text)
}
Check ($captureStatements.Count -gt 0) 'failure_capture_available'
$capture=[scriptblock]::Create($captureStatements -join "`n")
$TaskId='';$CommandId=''
$journal=@{stage='full_installer_upgrade';last_event_seq=2;events=@();failed_stage=$null;error_code=$null;first_error=$null}
$report=@{stage='full_installer_upgrade';error_code=$null}
try{throw 'INSTALL_EXIT_NONZERO|installer_exit_code=7'}catch{. $capture}
Set-UpdateStage -Stage rollback_full_installer_started
Check ($journal.failed_stage -ceq 'full_installer_upgrade' -and $journal.error_code -ceq 'INSTALL_EXIT_NONZERO' -and $journal.first_error -ceq 'INSTALL_EXIT_NONZERO') 'initial_cause_recorded_before_rollback'
$saved=ConvertFrom-Json $script:persisted

# Reopen a current journal and a legacy one through the actual optional import.
$imports=@($main[0].Body.FindAll({param($n) $n -is [Management.Automation.Language.ForEachStatementAst] -and
  $n.Variable.Extent.Text -eq '$field' -and $n.Body.Extent.Text -like '*$priorProperties -contains $field*'},$true))
Check ($imports.Count -eq 1) 'unique_optional_journal_import'
$import=[scriptblock]::Create($imports[0].Extent.Text)
$prior=$saved;$priorProperties=@($prior.PSObject.Properties.Name)
$journal=@{failed_stage=$null;error_code=$null;first_error=$null};. $import
Check ($journal.failed_stage -ceq 'full_installer_upgrade' -and $journal.error_code -ceq 'INSTALL_EXIT_NONZERO') 'first_cause_survives_journal_reopen'
$report=@{stage='rollback_restore_binary';error_code=$null}
try{throw 'INSTALL_LOG_UNAVAILABLE|installer_exit_code=-1'}catch{. $capture}
Check ($report.failed_stage -ceq 'full_installer_upgrade' -and $report.error_code -ceq 'INSTALL_EXIT_NONZERO') 'recovery_failure_does_not_replace_first_cause'
$journal.last_event_seq=2;$journal.events=@()
Add-UpdateEvent -Status failed -Progress 100 -Detail @{stage='full_installer_rollback_failed';error='local_failure'}
$detail=$journal.events[0].detail
Check ($detail.stage -ceq 'full_installer_rollback_failed' -and -not $detail.ContainsKey('failed_stage') -and -not $detail.ContainsKey('error_code')) 'failure_wire_stays_compatible_with_old_reporter'

$prior=[pscustomobject]@{stage='health_observation';schema_version=2}
$priorProperties=@($prior.PSObject.Properties.Name);$journal=@{failed_stage=$null;error_code=$null;first_error=$null};. $import
Check ($null -eq $journal.failed_stage -and $null -eq $journal.error_code -and $null -eq $journal.first_error) 'legacy_journal_without_new_fields'
$journal.last_event_seq=2;$journal.events=@()
Add-UpdateEvent -Status failed -Progress 100 -Detail @{stage='rollback_failed'}
Check (-not $journal.events[0].detail.ContainsKey('failed_stage') -and -not $journal.events[0].detail.ContainsKey('error_code')) 'legacy_failure_payload_unchanged'

# Ordinary runtime exceptions have no INSTALL_* code. Preserve their original
# local message through restart while keeping the latest rollback error too.
$journal=@{failed_stage=$null;error_code=$null;first_error=$null};$report=@{stage='health_observation';error_code=$null}
try{throw 'synthetic original health observation failure'}catch{. $capture}
Set-UpdateStage -Stage rollback_started
$prior=ConvertFrom-Json $script:persisted;$priorProperties=@($prior.PSObject.Properties.Name)
$journal=@{failed_stage=$null;error_code=$null;first_error=$null};. $import
$report=@{stage='rollback_restore_runtime';error_code=$null}
try{throw 'synthetic later runtime restore failure'}catch{. $capture}
Check ($report.first_error -ceq 'synthetic original health observation failure' -and $report.error -ceq 'synthetic later runtime restore failure') 'plain_first_error_survives_reopen_and_second_failure'
Check ($report.failed_stage -ceq 'health_observation' -and $null -eq $journal.error_code) 'plain_first_error_keeps_original_stage_without_invented_code'

# Exercise the version decision before package staging with the real comparator.
function Test-StorageAdmission {
  $probeStatements=@()
  foreach($statement in $main[0].Body.Statements){
    if($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
       $statement.Left.Extent.Text -eq '$verifiedStatus'){break}
    if($probeStatements.Count -or ($statement -is [Management.Automation.Language.AssignmentStatementAst] -and
       $statement.Left.Extent.Text -in @('$legacyScriptRollback','$legacyLearningRollback'))){
      $probeStatements+=@($statement.Extent.Text)
    }
  }
  $admission=[scriptblock]::Create($probeStatements -join "`n")
  function Assert-AgentStorageStartup {
    param($ExecutablePath,[switch]$LegacyBaseline,[switch]$LegacyScripts,[switch]$TargetReadsCas,[switch]$LegacyHistory,[switch]$LegacyOwnerManifest)
    Check ($ExecutablePath -ceq 'installed.exe') 'installed_reader_owns_probe'
    if($LegacyHistory){'history'}
    if($LegacyBaseline){'learning'}
    if($LegacyScripts){if($TargetReadsCas){'post'}else{'script'}}
    if($LegacyOwnerManifest){'owner_manifest'}
  }
  $currentPath='installed.exe'
  $currentIdentity=[pscustomobject]@{ProductVersion='3.2.801'}
  foreach($case in @(
    @('rollback','3.2.795','learning,script'), @('rollback','3.2.796','script'),
    @('rollback','3.2.797','script'), @('rollback','3.2.798-rc.1','script'),
    @('rollback','3.2.798','post'), @('rollback','3.2.799','post'), @('rollback','3.2.800','post'),
    @('rollback','3.2.801-rc.1','post'), @('rollback','3.2.801',''),
    @('upgrade','3.2.796',''), @('repair','3.2.796','')
  )){
    $Operation,$TargetVersion,$expected=$case
    Check ((@(& $admission) -join ',') -ceq $expected) ('storage_admission_'+$Operation+'_'+$TargetVersion)
  }
  $currentIdentity.ProductVersion='3.2.802'
  foreach($case in @(
    @('rollback','3.2.795','learning,script,history'),@('rollback','3.2.800','post,history'),
    @('rollback','3.2.801','history'),@('rollback','3.2.802-rc.1','history'),
    @('rollback','3.2.802',''),@('upgrade','3.2.803',''),@('repair','3.2.802','')
  )){
    $Operation,$TargetVersion,$expected=$case
    Check ((@(& $admission) -join ',') -ceq $expected) ('history_admission_'+$Operation+'_'+$TargetVersion)
  }
  $currentIdentity.ProductVersion='3.2.836'
  foreach($case in @(
    @('rollback','3.2.787','learning,script,history,owner_manifest'),
    @('rollback','3.2.788-rc.1','learning,script,history,owner_manifest'),
    @('rollback','3.2.788','learning,script,history'),
    @('rollback','3.2.835',''),
    @('upgrade','3.2.787',''),
    @('repair','3.2.787','')
  )){
    $Operation,$TargetVersion,$expected=$case
    Check ((@(& $admission) -join ',') -ceq $expected) ('owner_manifest_admission_'+$Operation+'_'+$TargetVersion)
  }
}
Test-StorageAdmission

# Execute the runtime/binary branch from the end of drain through its stop
# boundary. An expired preparation must not invoke the existing stop owner.
$stopStatements=@();$collect=$false
foreach($statement in $main[0].Body.Statements) {
  if($statement -is [Management.Automation.Language.IfStatementAst] -and
      $statement.Clauses[0].Item1.Extent.Text -eq '$DrainDelaySeconds -gt 0'){$collect=$true;continue}
  if($collect) {
    if($statement -is [Management.Automation.Language.AssignmentStatementAst] -and $statement.Left.Extent.Text -eq '$report["runtime_preparation"]'){break}
    $stopStatements+=@($statement.Extent.Text)
  }
}
Check ($stopStatements.Count -gt 0) 'runtime_stop_boundary_available'
$stopBoundary=[scriptblock]::Create($stopStatements -join "`n")
function Assert-AgentStorageStartup {
  param($ExecutablePath,[switch]$LegacyBaseline,[switch]$LegacyScripts,[switch]$TargetReadsCas,[switch]$LegacyHistory,[switch]$LegacyOwnerManifest)
  if($LegacyOwnerManifest){
    $script:probes++
    if($script:probes -eq $failAt){throw 'fixture_legacy_owner_manifest_incompatible'}
    return
  }
  if($LegacyHistory){
    $script:probes++
    if($script:probes -eq $failAt){throw 'fixture_legacy_history_incompatible'}
    return
  }
  if($LegacyScripts){
    $script:probes++
    if($script:probes -eq $failAt){throw 'fixture_legacy_script_incompatible'}
    return
  }
  if($LegacyBaseline){throw 'fixture_legacy_learning_incompatible'}
  throw 'unexpected_storage_probe'
}
$legacyLearningRollback=$false
$legacyScriptRollback=$false
$legacyHistoryRollback=$false
$legacyOwnerManifestRollback=$false
function Stop-AgentRuntime {
  param($Mode,$TaskName,$TaskPath,$WindowsServiceName,$ExecutablePath)
  $script:stopCalls++
  Check ((ConvertFrom-Json $script:persisted).stop_intent -eq $true) 'stop_intent_durable_before_runtime_stop'
}
$resolvedDeploymentMode='service';$ScheduledTaskName='synthetic';$ScheduledTaskPath='\';$ServiceName='synthetic';$currentPath='synthetic.exe'
$updateDeadlineProvided=$true;$recoveringUpdate=$false
foreach($deadline in @(999,1001)) {
  $DeadlineUnixMs=[UInt64]$deadline;$script:stopCalls=0;$failure=$null
  $journal=@{stop_intent=$false};$report=@{stage='drain'}
  try{. $stopBoundary}catch{$failure=$_.Exception.Message}
  if($deadline -lt 1000){Check ($failure -ceq 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started' -and $script:stopCalls -eq 0) 'expired_runtime_branch_never_stops'}
  else{Check ($null -eq $failure -and $script:stopCalls -eq 1) 'admitted_runtime_branch_uses_existing_stop_owner'}
}

$legacyLearningRollback=$true
$script:stopCalls=0;$failure=$null;$DeadlineUnixMs=[UInt64]1001
$journal=@{stop_intent=$false};$report=@{stage='drain'}
try{. $stopBoundary}catch{$failure=$_.Exception.Message}
Check ($failure -ceq 'fixture_legacy_learning_incompatible' -and -not $journal.stop_intent -and $script:stopCalls -eq 0) 'incompatible_learning_keeps_runtime_running'
$legacyLearningRollback=$false

$scriptTargetReadsCas=$false
$legacyScriptRollback=$true
foreach($failAt in @(1,2,3)){
  $script:stopCalls=0;$script:probes=0;$failure=$null
  $journal=@{stop_intent=$false};$report=@{stage='drain'}
  try{. $stopBoundary}catch{$failure=$_.Exception.Message}
  Check ($script:stopCalls -eq [int]($failAt -gt 1) -and $journal.stop_intent -eq ($failAt -gt 1)) 'script_probe_stop_boundary'
  if($failAt -lt 3){Check ($failure -ceq 'fixture_legacy_script_incompatible') 'block_script_before_replace'}
  else{Check ($null -eq $failure -and $script:probes -eq 2) 'compatible_scripts_allow_rollback'}
}
$legacyScriptRollback=$false
$legacyHistoryRollback=$true
foreach($failAt in @(1,2,3)){
  $script:stopCalls=0;$script:probes=0;$failure=$null
  $journal=@{stop_intent=$false};$report=@{stage='drain'}
  try{. $stopBoundary}catch{$failure=$_.Exception.Message}
  Check ($script:stopCalls -eq [int]($failAt -gt 1) -and $journal.stop_intent -eq ($failAt -gt 1)) 'history_probe_stop_boundary'
  if($failAt -lt 3){Check ($failure -ceq 'fixture_legacy_history_incompatible') 'block_history_before_replace'}
  else{Check ($null -eq $failure -and $script:probes -eq 2) 'compatible_history_allows_rollback'}
}
$legacyHistoryRollback=$false
$legacyOwnerManifestRollback=$true
foreach($failAt in @(1,2,3)){
  $script:stopCalls=0;$script:probes=0;$failure=$null
  $journal=@{stop_intent=$false};$report=@{stage='drain'}
  try{. $stopBoundary}catch{$failure=$_.Exception.Message}
  Check ($script:stopCalls -eq [int]($failAt -gt 1) -and $journal.stop_intent -eq ($failAt -gt 1)) 'owner_manifest_probe_stop_boundary'
  if($failAt -lt 3){Check ($failure -ceq 'fixture_legacy_owner_manifest_incompatible') 'block_owner_manifest_before_replace'}
  else{Check ($null -eq $failure -and $script:probes -eq 2) 'compatible_owner_manifest_allows_rollback'}
}
$legacyOwnerManifestRollback=$false

# Run the actual whole recovery dispatch after an admission refusal. Any
# lifecycle I/O is a test failure, including the old generic restart branch.
$dispatch=@($verifiedCatch.Statements|Where-Object {$_ -is [Management.Automation.Language.IfStatementAst] -and
  $_.Clauses[0].Item1.Extent.Text -like '$UpgradeClass -eq *$fullInstallerStarted*fullInstallerBackupPath*'})
Check ($dispatch.Count -eq 1) 'unique_recovery_dispatch'
$dispatchBody=[scriptblock]::Create($dispatch[0].Extent.Text)
function Stop-AgentRuntime {throw 'unexpected_runtime_stop'}
function Start-AgentRuntime {throw 'unexpected_runtime_start'}
function Invoke-FullInstallerRuntimeMirror {throw 'unexpected_runtime_restore'}
function Test-Path {throw 'unexpected_runtime_probe'}
foreach($upgradeClass in @('binary_hot','runtime_bundle','installer_required')) {
  $UpgradeClass=$upgradeClass;$fullInstallerStarted=$false;$replacementCommitted=$false;$runtimeCommitted=$false;$resumeRollback=$false;$recoveringUpdate=$false
  $journal=@{last_event_seq=2;events=@();failed_stage=$null;error_code=$null;first_error=$null};$report=@{stage='drain';error_code=$null}
  $Operation='upgrade'
  try{throw 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started'}catch{. $capture}
  . $dispatchBody
  Check ($report.status -ceq 'failed' -and $report.stage -ceq 'failed_before_stop') ('deadline_refuses_without_lifecycle_'+$upgradeClass)
  Check ($journal.error_code -ceq 'UPDATE_DEADLINE_EXPIRED' -and $journal.failed_stage -ceq 'drain') 'deadline_cause_retained_locally'
  Check (-not $journal.events[0].detail.ContainsKey('failed_stage') -and -not $journal.events[0].detail.ContainsKey('error_code')) 'deadline_wire_keeps_legacy_shape'
  $Operation='rollback'
  $journal=@{stop_intent=$false;last_event_seq=2;events=@();failed_stage=$null;error_code=$null;first_error=$null}
  $report=@{stage='drain';error_code=$null}
  try{throw 'fixture_legacy_learning_incompatible'}catch{. $capture}
  . $dispatchBody
  Check ($report.status -ceq 'failed' -and $report.stage -ceq 'failed_before_stop' -and $journal.first_error -ceq 'fixture_legacy_learning_incompatible') ('legacy_refusal_no_restart_'+$upgradeClass)
  $Operation='upgrade'
}
# A failed Replace and a lost acknowledgement have opposite durable states.
# Both must leave the decision to the next journal reader.
function Test-UnconfirmedStopIntent {
  param($Tree)
  $handler=[scriptblock]::Create(($Tree.CatchClauses[0].Body.Statements | ForEach-Object {$_.Extent.Text}) -join "`n")
  $clean=@()
  foreach($s in $Tree.Finally.Statements){
    if($s -is [Management.Automation.Language.AssignmentStatementAst] -and $s.Left.Extent.Text -eq '$report["runtime_files"]'){break}
    $clean+=$s.Extent.Text
  }
  $cleanup=[scriptblock]::Create($clean -join "`n")
  function Remove-Item {throw 'unexpected_staging_cleanup'}
  function Stop-AgentRuntime {throw 'unexpected_runtime_stop'}
  function Start-AgentRuntime {throw 'unexpected_runtime_start'}
  function Write-AtomicJson {
    param($Path,$Value)
    if($Value.stage -ne $intentStage){throw 'unexpected_journal_rewrite'}
    if($replaceSucceeded){$disk.stage=$Value.stage;$disk.intent=$Value.stop_intent}
    throw 'fixture_intent_write_unconfirmed'
  }
  $DeadlineUnixMs=1001;$updateDeadlineProvided=$true;$recoveringUpdate=$false
  $runtimePlan=@([pscustomobject]@{Committed=$false;CandidatePath='candidate';BackupPath='backup'})
  $fullInstallerOwner=$null;$fullInstallerStarted=$false;$replacementCommitted=$false;$resumeRollback=$false
  $journalPath='synthetic';$candidatePath='candidate';$ScheduledTaskName='synthetic';$ScheduledTaskPath='\';$ServiceName='unused';$currentPath='old.exe';$resolvedDeploymentMode='scheduled_task'
  foreach($intentStage in @('full_installer_upgrade','prepare_runtime')){
    $UpgradeClass=if($intentStage -eq 'prepare_runtime'){'runtime_bundle'}else{'installer_required'}
    $nodes=@($Tree.Body.FindAll({param($n) $n -is [Management.Automation.Language.CommandAst] -and
      $n.GetCommandName() -eq 'Set-UpdateStage' -and $n.CommandElements[-1] -is [Management.Automation.Language.StringConstantExpressionAst] -and $n.CommandElements[-1].Value -eq $intentStage},$true))
    Check ($nodes.Count -eq 1) 'unique_intent_transition'
    $body=@();$copy=$false
    foreach($s in $nodes[0].Parent.Parent.Statements){
      if($s.Extent.Text -like 'Assert-UpdateStartDeadline *'){$body=@();$copy=$true}
      if($copy){$body+=$s.Extent.Text;if($s.Extent.Text -like 'Stop-AgentRuntime *'){break}}
    }
    Check ($body.Count -gt 2 -and $body[-1] -like 'Stop-AgentRuntime *') 'transition_reaches_runtime_stop'
    $transition=[scriptblock]::Create($body -join "`n")
    foreach($replaceSucceeded in @($false,$true)){
      $journal=@{stop_intent=$false;last_event_seq=2;events=@()};$report=@{stage='verified';error=$null;error_code=$null}
      $disk=@{stage='verified';intent=$false};$journalRecoveryUnverified=$false
      try{. $transition}catch{. $handler}
      . $cleanup
      Check ($report.stage -ceq 'journal_recovery_unverified' -and $report.error -ceq 'fixture_intent_write_unconfirmed') 'failed_write_preserves_cause'
      Check ($disk.intent -eq $replaceSucceeded -and $disk.stage -ceq $(if($replaceSucceeded){$intentStage}else{'verified'})) 'fresh_reader_owns_stop_decision'
    }
  }
}
Test-UnconfirmedStopIntent $main[0]
@{schema='edr.updater-admission-tests.v1';status='passed';checks=$script:checks;updater_main_executed=$false;runtime_effects='forbidden';journal_io='synthetic'}|ConvertTo-Json -Compress
