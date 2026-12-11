function Invoke-LifecycleMaintenanceUpgrade($Binding) {
  if ($env:GITHUB_ACTIONS -cne 'true' -or $SignedPublisherValidation -or
      $RuntimeMode -cne 'service' -or $SkipSetupRollback -or
      $BaselineVersion -cne '3.2.788' -or $TargetVersion -cne '3.2.795' -or
      $Binding.upgrade_class -cne 'installer_required' -or $Binding.signature_status -cne 'unsigned') {
    throw 'Full maintenance rehearsal requires the exact verified disposable native inputs'
  }
  foreach ($item in @(
    @{Path=$TargetSetupExe;Sha=$Binding.installer_sha256},
    @{Path=$BaselineSetupExe;Sha=$Binding.baseline_setup_sha256}
  )) {
    if ((Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash -ine $item.Sha) {
      throw 'Maintenance installer has changed since release verification'
    }
  }
  $oldHash=$env:EDR_LIFECYCLE_OBSERVED_BASELINE_SHA256
  $log=Join-Path $InstallDir 'logs\agent.log'
  $witness=Join-Path $repoRoot 'tests\maintenance_storage_witness.py'
  $baseline=Join-Path $EvidenceDir 'maintenance-baseline-rows.json'
  $candidate=Join-Path $EvidenceDir 'maintenance-candidate-rows.json'
  $rollback=Join-Path $EvidenceDir 'maintenance-rollback-rows.json'
  $owner=(Get-LifecycleRuntimeOwner | ConvertTo-Json -Depth 8 -Compress)

  function Confirm-MaintenanceRuntime([string]$Version,[string]$Stage,[string]$Sha) {
    Assert-InstalledRuntime $Version $Stage $true $true
    $image=Join-Path $InstallDir 'FDSensor.exe'
    if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ine $Sha -or
        (Get-LifecycleRuntimeOwner | ConvertTo-Json -Depth 8 -Compress) -cne $owner) {
      throw "Maintenance $Stage changed the runtime identity or service ownership"
    }
  }

  function Write-MaintenanceWitness([string]$Path,[string[]]$Options) {
    & python $witness $InstallDir $Path @Options
    if ($LASTEXITCODE -ne 0) { throw "Maintenance database witness failed at $(Split-Path $Path -Leaf)" }
  }

  function Confirm-MaintenanceStop([string]$Name,[string]$Version,[string]$UpdaterSha,[string]$BinarySha,[long]$Offset,[bool]$RequirePressure) {
    $options=@{ReceiptName=$Name;LogOffset=$Offset;RequirePressure=$RequirePressure;LeaveStopped=$true}
    Invoke-LifecycleMaintenanceDrainObservation $Version $UpdaterSha $BinarySha @options
    $proof=Get-Content -LiteralPath (Join-Path $EvidenceDir ($Name+'.json')) -Raw | ConvertFrom-Json
    if ($proof.verdict -cne 'clean_stop_verified') { throw "Maintenance $Name withheld the stop: $($proof.verdict)" }
  }

  Invoke-MaintenanceFixtureEvents
  Confirm-MaintenanceStop 'maintenance-original-stop' $BaselineVersion $Binding.baseline_updater_sha256 $oldHash 0 $true
  Write-MaintenanceWitness $baseline @('--expect-new')
  $offset=(Get-Item -LiteralPath $log).Length

  Invoke-Installer $TargetSetupExe 'maintenance-setup-upgrade' $true
  Confirm-MaintenanceRuntime $TargetVersion 'maintenance-target-running' $Binding.binary_sha256
  Invoke-MaintenanceFixtureEvents
  Confirm-MaintenanceStop 'maintenance-candidate-stop' $TargetVersion $Binding.target_updater_sha256 $Binding.binary_sha256 $offset $false
  Write-MaintenanceWitness $candidate @('--previous',$baseline,'--expect-new')

  Invoke-Installer $BaselineSetupExe 'maintenance-setup-rollback' $true
  Confirm-MaintenanceRuntime $BaselineVersion 'maintenance-restored-running' $oldHash
  Write-MaintenanceWitness $rollback @('--previous',$baseline,'--previous',$candidate)
  Add-Evidence 'maintenance-rollback-readback' 'verified' 'original service running; sampled original and candidate-written cache and queue rows matched'
}

function Invoke-MaintenanceFixtureEvents {
  $program=Join-Path $env:WINDIR 'System32\cmd.exe'
  for ($i=0;$i -lt 3;$i++) {
    & $program /d /c exit /b 0
    if ($LASTEXITCODE -ne 0) { throw 'Maintenance benign workload failed' }
  }
}
