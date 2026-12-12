function Invoke-LifecycleMaintenanceUpgrade($Binding) {
  if ($env:GITHUB_ACTIONS -cne 'true' -or $SignedPublisherValidation -or
      $RuntimeMode -cne 'service' -or $SkipSetupRollback -or
      $BaselineVersion -cne '3.2.788' -or $TargetVersion -cnotin @('3.2.795','3.2.797') -or
      $Binding.baseline_version -cne $BaselineVersion -or $Binding.target_version -cne $TargetVersion -or
      ($TargetVersion -ceq '3.2.797' -and $env:EDR_VALIDATION_REBUILD -cne 'true') -or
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
  $tools=Import-LifecycleStorageTools $env:EDR_MAINTENANCE_STORAGE_TOOLS $Architecture $archVerifier -MaintenanceVersion $TargetVersion
  $chain=New-LifecycleStorageChain $tools 'maintenance'
  $owner=(Get-LifecycleRuntimeOwner | ConvertTo-Json -Depth 8 -Compress)

  function Confirm-MaintenanceRuntime([string]$Version,[string]$Stage,[string]$Sha) {
    Assert-InstalledRuntime $Version $Stage $true $true
    $image=Join-Path $InstallDir 'FDSensor.exe'
    if ((Get-FileHash -LiteralPath $image -Algorithm SHA256).Hash -ine $Sha -or
        (Get-LifecycleRuntimeOwner | ConvertTo-Json -Depth 8 -Compress) -cne $owner) {
      throw "Maintenance $Stage changed the runtime identity or service ownership"
    }
  }

  function Confirm-MaintenanceStop([string]$Name,[string]$Version,[string]$UpdaterSha,[string]$BinarySha,[long]$Offset,[bool]$RequirePressure) {
    $options=@{ReceiptName=$Name;LogOffset=$Offset;RequirePressure=$RequirePressure;LeaveStopped=$true}
    Invoke-LifecycleMaintenanceDrainObservation $Version $UpdaterSha $BinarySha @options
    $proof=Get-Content -LiteralPath (Join-Path $EvidenceDir ($Name+'.json')) -Raw | ConvertFrom-Json
    if ($proof.verdict -cne 'clean_stop_verified') { throw "Maintenance $Name withheld the stop: $($proof.verdict)" }
  }

  function Stop-AndWriteMaintenanceGeneration(
      [string]$Name,[string]$Version,[string]$UpdaterSha,[string]$BinarySha,[long]$Offset,
      [bool]$RequirePressure,[string]$Role,[string]$Action,[int]$Generation) {
    $native=Get-LifecycleStorageNative
    try {
      Confirm-MaintenanceStop $Name $Version $UpdaterSha $BinarySha $Offset $RequirePressure
      foreach ($kind in @('cache','queue')) {
        Assert-LifecycleStorageQuiescent $native
        $receipt=Invoke-LifecycleStorageOwner $chain $Role $kind $Action $chain.binding.$kind.path $Generation ($Name+'-'+$kind)
        $chain.expected[$kind]=@($chain.expected[$kind])+@($receipt.records)
      }
      if ($chain.writer_uncertain) { throw 'Maintenance storage writer did not terminate' }
      $chain.generation=$Generation
    } finally { $native.process.Dispose() }
  }

  Invoke-MaintenanceFixtureEvents
  Stop-AndWriteMaintenanceGeneration 'maintenance-original-stop' $BaselineVersion $Binding.baseline_updater_sha256 $oldHash 0 $true 'legacy' 'seed' 1
  $offset=(Get-Item -LiteralPath $log).Length

  Invoke-Installer $TargetSetupExe 'maintenance-setup-upgrade' $true
  Confirm-MaintenanceRuntime $TargetVersion 'maintenance-target-running' $Binding.binary_sha256
  Test-LifecycleStorageReadback $chain 'maintenance-after-upgrade'
  Invoke-MaintenanceFixtureEvents
  Stop-AndWriteMaintenanceGeneration 'maintenance-candidate-stop' $TargetVersion $Binding.target_updater_sha256 $Binding.binary_sha256 $offset $false 'candidate' 'append' 2

  Invoke-Installer $BaselineSetupExe 'maintenance-setup-rollback' $true
  Confirm-MaintenanceRuntime $BaselineVersion 'maintenance-restored-running' $oldHash
  Test-LifecycleStorageReadback $chain 'maintenance-after-rollback'
  Add-Evidence 'maintenance-rollback-readback' 'verified' 'both exact storage readers recovered the original and candidate API-written cache and queue records'
}

function Invoke-MaintenanceFixtureEvents {
  $program=Join-Path $env:WINDIR 'System32\cmd.exe'
  for ($i=0;$i -lt 3;$i++) {
    & $program /d /c exit /b 0
    if ($LASTEXITCODE -ne 0) { throw 'Maintenance benign workload failed' }
  }
}
