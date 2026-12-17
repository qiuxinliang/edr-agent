#Requires -Version 5.1
# Disposable native CI only. Never patch a release or the installed updater.
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)] $InputBinding,
  [Parameter(Mandatory=$true)] [string] $InstallDir,
  [Parameter(Mandatory=$true)] [string] $EvidenceDir,
  [Parameter(Mandatory=$true)] [string] $Updater,
  [Parameter(Mandatory=$true)] $Publisher,
  [ValidateSet('service','scheduled_task')] [string] $RuntimeMode = 'service'
)
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -cne 'true' -or $env:OS -cne 'Windows_NT') {
  throw 'Real installer timeout recovery requires a disposable Windows Actions runner'
}
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'scripts\Start-LifecycleWindowsPowerShell.ps1')
if ($InputBinding.upgrade_class -cne 'installer_required' -or $InputBinding.deployment_mode -cne 'service') {
  throw 'Real installer timeout recovery requires the release-declared installer_required service path'
}
$InstallDir = [IO.Path]::GetFullPath($InstallDir)
if ($InstallDir -notmatch '^C:\\edr-agent-setup-lifecycle-[A-Za-z0-9._-]+$') { throw 'Unsafe installer fault-test directory' }
if ((Get-FileHash -LiteralPath $Updater -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InputBinding.target_updater_sha256) {
  throw 'Candidate embedded updater no longer matches the release'
}
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class LifecycleInstallerFault {
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr OpenJobObjectW(uint access, bool inherit, string name);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool QueryInformationJobObject(IntPtr job, int type, IntPtr data, uint length, out uint returned);
  [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool QueryFullProcessImageNameW(IntPtr process, uint flags, StringBuilder path, ref uint size);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetProcessTimes(IntPtr process, out long created, out long exited, out long kernel, out long user);
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool TerminateJobObject(IntPtr job, uint code);
  [DllImport("kernel32.dll", SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
  [DllImport("kernel32.dll")] public static extern bool CloseHandle(IntPtr value);
  [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr process);
  static void Check(bool result) { if (!result) throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static IntPtr OpenJob(string name) {
    IntPtr job = OpenJobObjectW(12, false, name); // QUERY | TERMINATE, scoped cleanup on test failure.
    if (job == IntPtr.Zero && Marshal.GetLastWin32Error()!=2) throw new Win32Exception(Marshal.GetLastWin32Error());
    return job;
  }
  public static uint[] Pids(IntPtr job) {
    const int size = 65536;
    IntPtr data = Marshal.AllocHGlobal(size);
    try {
      uint returned; Check(QueryInformationJobObject(job, 3, data, size, out returned));
      int assigned = Marshal.ReadInt32(data), count = Marshal.ReadInt32(data, 4);
      if (assigned != count || count < 0 || 8L + count * IntPtr.Size > size) throw new InvalidOperationException("Incomplete installer Job process inventory");
      uint[] pids = new uint[count];
      for (int i=0; i<count; i++) pids[i] = checked((uint)Marshal.ReadIntPtr(data, 8+i*IntPtr.Size).ToInt64());
      return pids;
    } finally { Marshal.FreeHGlobal(data); }
  }
  public static IntPtr Open(uint pid, bool suspend) {
    IntPtr process = OpenProcess(suspend ? 0x101800U : 0x101000U, false, pid); // QUERY | SYNCHRONIZE, plus SUSPEND_RESUME for injection only.
    if (process == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
    return process;
  }
  public static bool Member(IntPtr process, IntPtr job) { bool member; Check(IsProcessInJob(process, job, out member)); return member; }
  public static string Image(IntPtr process) { uint size=32768; var text=new StringBuilder((int)size); Check(QueryFullProcessImageNameW(process,0,text,ref size)); return text.ToString(); }
  public static long Created(IntPtr process) { long c,e,k,u; Check(GetProcessTimes(process,out c,out e,out k,out u)); return c; }
  public static bool Exited(IntPtr process) { uint result=WaitForSingleObject(process,0); if(result==0) return true; if(result==258) return false; throw new Win32Exception(Marshal.GetLastWin32Error()); }
  public static void Suspend(IntPtr process) { int status=NtSuspendProcess(process); if(status!=0) throw new InvalidOperationException("NtSuspendProcess failed: "+status); }
  public static void Terminate(IntPtr job) { Check(TerminateJobObject(job, 1460)); }
}
'@

function Get-RecoveryOwnerSnapshot {
  $owner=Get-LifecycleRuntimeOwner
  $uninstall = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*') |
    ForEach-Object { Get-ItemProperty -Path $_ -ErrorAction SilentlyContinue } |
    Where-Object { $_.InstallLocation -and ([string]$_.InstallLocation).TrimEnd('\') -ieq $InstallDir.TrimEnd('\') } |
    Sort-Object PSPath | ForEach-Object {
      [ordered]@{ key=$_.PSChildName; version=$_.DisplayVersion; location=$_.InstallLocation;
                  uninstall=$_.UninstallString; quiet_uninstall=$_.QuietUninstallString }
    }
  if (@($uninstall).Count -ne 1 -or @($uninstall)[0].version -cne $InputBinding.target_version) {
    throw 'Expected one actual Inno uninstall registration at the installed candidate version'
  }
  $snapshot=[ordered]@{ runtime_mode=$RuntimeMode; runtime_owner=$owner; uninstall=@($uninstall) }
  if($RuntimeMode -ceq 'service') {
    $snapshot.service=[ordered]@{path=$owner.path;start_mode=$owner.start_mode;account=$owner.account}
  }
  return $snapshot
}
function Read-RecoveryJournal([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
  # Atomic replacement can race the read; only its transient I/O error is retried.
  try { return [IO.File]::ReadAllText($Path) | ConvertFrom-Json }
  catch [IO.IOException] { return $null }
}
function Get-RecoveryFailureProcessSnapshot([object[]]$OwnedHandles) {
  # This later sample is diagnostic only. It cannot reconstruct a process that
  # exited before the failure handler or change any runtime acceptance decision.
  $matches=@(Get-LifecycleAgentProcesses | Sort-Object ProcessId)
  $items=New-Object System.Collections.Generic.List[object]
  foreach($candidate in @($matches | Select-Object -First 16)) {
    $items.Add([ordered]@{pid=[uint32]$candidate.ProcessId;parent_pid=[uint32]$candidate.ParentProcessId;
      created_filetime=([DateTime]$candidate.CreationDate).ToUniversalTime().ToFileTimeUtc();
      image=[string]$candidate.ExecutablePath;identity_source='cim_query'})
  }
  $handles=New-Object System.Collections.Generic.List[object]
  foreach($owned in @($OwnedHandles | Select-Object -First 4)) {
    if($owned.handle -eq [IntPtr]::Zero){continue}
    $item=[ordered]@{role=$owned.role;pid=$owned.pid;identity_source='held_process_handle'}
    try {
      $item.created_filetime=[LifecycleInstallerFault]::Created($owned.handle)
      $item.image=[LifecycleInstallerFault]::Image($owned.handle)
      $item.exited=[LifecycleInstallerFault]::Exited($owned.handle)
    } catch { $item.query_error_type=$_.Exception.GetType().FullName }
    $handles.Add($item)
  }
  return [ordered]@{scope='post_failure_sample';captured_at=[DateTime]::UtcNow.ToString('o');
    matching_process_count=$matches.Count;process_limit=16;truncated=($matches.Count -gt 16);
    processes=$items.ToArray();owned_handles=$handles.ToArray()}
}
function Assert-RecoveryFiles($Expected) {
  foreach ($entry in $Expected.GetEnumerator()) {
    $path = Join-Path $InstallDir $entry.Key
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -cne $entry.Value) {
      throw "Installer timeout recovery changed protected file: $($entry.Key)"
    }
  }
}
function Copy-RecoveryInstallerEvidence($Report, $Journal, [string]$CommandId, [string]$Destination) {
  # Retain the updater's existing bounded, redacted evidence before uninstall
  # removes ProgramData. Never substitute raw logs or regenerate their digest.
  $safe = (("$CommandId-$CommandId") -replace '[^A-Za-z0-9._-]', '_')
  if ($safe.Length -gt 120) { $safe = $safe.Substring(0,120) }
  $expectedName = "agent-update-$safe-installer.log.redacted"
  $hash = [string]$Report.installer_log_sha256
  if ([string]$Journal.installer_log_file -cne $expectedName -or
      $hash -cnotmatch '^[0-9a-f]{64}$' -or [string]$Journal.installer_log_sha256 -cne $hash -or
      $null -eq $Report.installer_log_size -or $null -eq $Journal.installer_log_size -or
      $Report.installer_log_size -lt 1 -or $Report.installer_log_size -gt 4096 -or
      $Report.installer_log_size -ne $Journal.installer_log_size -or
      $null -eq $Report.installer_log_original_size -or $null -eq $Journal.installer_log_original_size -or
      $Report.installer_log_original_size -lt 0 -or
      $Report.installer_log_original_size -ne $Journal.installer_log_original_size -or
      [string]$Report.installer_log_status -cnotin @('ready','missing','too_large')) {
    throw 'Installer failure evidence identity, bounds or report/journal agreement is invalid'
  }
  if (($Report.installer_log_status -ceq 'ready' -and ($Report.installer_log_original_size -lt 1 -or $Report.installer_log_original_size -gt 1MB)) -or
      ($Report.installer_log_status -ceq 'missing' -and $Report.installer_log_original_size -ne 0) -or
      ($Report.installer_log_status -ceq 'too_large' -and $Report.installer_log_original_size -le 1MB)) {
    throw 'Installer failure evidence status does not match its original size'
  }
  if ([string]::IsNullOrWhiteSpace([string]$Report.first_error) -or
      [string]$Report.first_error -cne [string]$Journal.first_error -or
      [string]$Report.error_code -cne [string]$Journal.error_code -or
      [string]$Report.failed_stage -cne [string]$Journal.failed_stage) {
    throw 'Installer first failure was not preserved separately from recovery'
  }
  $path = Join-Path (Join-Path $env:ProgramData 'FDSecurity\logs') $expectedName
  $item = Get-Item -LiteralPath $path -Force -ErrorAction Stop
  if ($item.PSIsContainer -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      $item.Length -ne $Report.installer_log_size) {
    throw 'Installer failure evidence is not a regular file of the reported size'
  }
  $copy = Join-Path $Destination 'installer.log.redacted'
  if (Test-Path -LiteralPath $copy) { throw 'Installer failure evidence destination already exists' }
  Copy-Item -LiteralPath $path -Destination $copy -ErrorAction Stop
  if ((Get-Item -LiteralPath $copy -Force).Length -ne $Report.installer_log_size -or
      (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash.ToLowerInvariant() -cne $hash) {
    throw 'Retained installer failure evidence differs from the updater report'
  }
  return [ordered]@{ file='installer.log.redacted'; source_file=$expectedName; status=$Report.installer_log_status;
    sha256=$hash; size=$Report.installer_log_size; original_size=$Report.installer_log_original_size }
}
$stage = Join-Path $EvidenceDir 'candidate-installer-timeout'
New-Item -ItemType Directory -Path $stage -ErrorAction Stop | Out-Null
$stage = [IO.Path]::GetFullPath($stage)
$files = [ordered]@{}
foreach ($name in @('FDSensor.exe','native-package-integrity.json','agent.toml')) {
  $files[$name] = (Get-FileHash -LiteralPath (Join-Path $InstallDir $name) -Algorithm SHA256).Hash.ToLowerInvariant()
}
$native = Get-Content -LiteralPath (Join-Path $InstallDir 'native-package-integrity.json') -Raw | ConvertFrom-Json
foreach ($file in $native.files) { $files[$file.name] = $file.sha256 }
$certs = Join-Path $InstallDir 'certs'
if (Test-Path -LiteralPath $certs -PathType Container) {
  foreach ($file in Get-ChildItem -LiteralPath $certs -File -Recurse) {
    $files[$file.FullName.Substring($InstallDir.Length + 1)] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
  }
}
# Markers establish file preservation only; they are not a database readability test.
foreach ($prefix in @('edr_queue.db','local_evidence_cache.db')) {
  # Reuse the lifecycle's legacy root-marker convention. The real queue and
  # evidence directories retain their protected ACLs; the runner cannot write them.
  $relative = $prefix + '.ci-installer-timeout-' + [Guid]::NewGuid().ToString('N')
  [IO.File]::WriteAllText((Join-Path $InstallDir $relative), [Guid]::NewGuid().ToString('N'))
  $files[$relative] = (Get-FileHash -LiteralPath (Join-Path $InstallDir $relative) -Algorithm SHA256).Hash.ToLowerInvariant()
}
Assert-RecoveryFiles $files
$beforeOwner = Get-RecoveryOwnerSnapshot | ConvertTo-Json -Depth 8 -Compress
$oldRuntimeProcess = Get-LifecycleRuntimeProcess
if($oldRuntimeProcess.State -cne 'Running' -or $oldRuntimeProcess.ProcessId -le 0) {
  throw 'Installer fault injection requires the running installed runtime owner'
}
$binary = Join-Path $stage 'FDSensor.next.exe'
$package = Join-Path $stage 'full-installer.zip'
Copy-Item -LiteralPath $InputBinding.binary_path -Destination $binary
Copy-Item -LiteralPath $InputBinding.runtime_package -Destination $package
if ((Get-FileHash $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InputBinding.binary_sha256 -or
    (Get-FileHash $package -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InputBinding.runtime_package_sha256) {
  throw 'Repair staging bytes differ from the immutable candidate'
}
$commandId = 'ci-installer-timeout-' + [Guid]::NewGuid().ToString('N')
$issued = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$parameters = [ordered]@{
  InstallDir=$InstallDir; StagedBinary=$binary; ExpectedSha256=$InputBinding.binary_sha256
  TargetVersion=$InputBinding.target_version; ExpectedArchitecture=$(if ($InputBinding.architecture -eq 'amd64') {'x64'} else {'arm64'})
  TrustedPublisherThumbprint=$Publisher.Thumbprint; TrustedPublisherSubject=$Publisher.Subject
  DeploymentMode=$(if($RuntimeMode -ceq 'scheduled_task'){'auto'}else{$InputBinding.deployment_mode}); ServiceName=$InputBinding.service_name
  CommandId=$commandId; TaskId=$commandId; ArtifactId=('ci-repair-' + $InputBinding.target_version)
  Operation='repair'; UpgradeClass=$InputBinding.upgrade_class
  IssuedAtUnixMs=$issued; DeadlineUnixMs=$issued+120000; HealthObserveMs=30000; StartupTimeoutSeconds=60
  MinFreeBytes=$InputBinding.min_free_bytes; RuntimeManifest=$package; RuntimeManifestSha256=$InputBinding.runtime_package_sha256
}
function Get-RepairBudget($InputBinding, $RuntimeMode, $parameters) {
  $recoverySeconds = 240
  $maintenanceStopSeconds = 0
  if ($env:EDR_VALIDATION_REBUILD -ceq 'true') {
    $fullRebuild = $env:LIFECYCLE_PACKAGE_SCOPE -ceq 'full' -and $InputBinding.upgrade_class -ceq 'installer_required' -and (
      ($InputBinding.target_version -ceq '3.2.796' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.796-validation-rebuild') -or
      ($InputBinding.target_version -ceq '3.2.798' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.798-script-cache') -or
      ($InputBinding.target_version -ceq '3.2.799' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.799-script-cache') -or
      ($InputBinding.target_version -ceq '3.2.800' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.800-cache-validation') -or
      ($InputBinding.target_version -ceq '3.2.801' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.801-p0-script-post') -or
      ($InputBinding.target_version -ceq '3.2.802' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.802-dual-engine') -or
      ($InputBinding.target_version -ceq '3.2.803' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.803-cache-write-filter') -or
      ($InputBinding.target_version -ceq '3.2.804' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.804-cache-ranges') -or
      ($InputBinding.target_version -ceq '3.2.806' -and $env:GITHUB_REF_NAME -ceq 'codex/win-3.2.806-hardening'))
    if ($RuntimeMode -cne 'service' -or $InputBinding.signature_status -cne 'unsigned' -or
        $InputBinding.baseline_version -cne '3.2.788' -or
        (-not $fullRebuild -and $InputBinding.target_version -cnotin @('3.2.790','3.2.795','3.2.797'))) {
      throw 'Maintenance fault injection requires the exact validation service transition'
    }
    # Start with the live owner and keep the actual job, hang and rollback checks.
    # Only the older repair script needs its supported maintenance override.
    $maintenanceStopSeconds = 300
    if ($InputBinding.target_version -ceq '3.2.790') {
      $maintenanceStopSeconds = 180
      $parameters.StopTimeoutSeconds = $maintenanceStopSeconds
    }
    # Stop and recovery each have a separate bounded wait around the Setup fault.
    $parameters.DeadlineUnixMs += $maintenanceStopSeconds * 1000
    $recoverySeconds += 2 * $maintenanceStopSeconds
  }
  return @{stop=$maintenanceStopSeconds; recovery=$recoverySeconds}
}
$budget = Get-RepairBudget $InputBinding $RuntimeMode $parameters
$recoverySeconds = $budget.recovery
$maintenanceStopSeconds = $budget.stop
if ($Publisher.SubjectDerSha256) {
  Assert-LifecyclePublisherProtocol $Updater $InputBinding.target_updater_sha256 $Publisher
  $parameters.TrustedPublisherSubjectDerSha256=$Publisher.SubjectDerSha256
}
$entries = @($parameters.GetEnumerator() | ForEach-Object { "'{0}'='{1}'" -f $_.Key, ([string]$_.Value).Replace("'", "''") })
# Use the Agent launcher's script-success contract, not a prior native exit.
$source = "`$ErrorActionPreference='Stop'; `$parameters=@{" + ($entries -join ';') + "}; & '" + $Updater.Replace("'", "''") + "' @parameters; `$updaterSucceeded=`$?; if (`$updaterSucceeded) { exit 0 }; if ((Test-Path variable:LASTEXITCODE) -and `$LASTEXITCODE -is [int] -and `$LASTEXITCODE -ne 0) { exit `$LASTEXITCODE }; exit 1"
$encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($source))
$journalPath = Join-Path $env:ProgramData ("FDSecurity\state\agent-update-{0}.journal.json" -f $commandId)
$reportPath = Join-Path $env:ProgramData ("FDSecurity\logs\agent-update-{0}-report.json" -f $commandId)
$expectedSetup = Join-Path $stage 'FDSecuritySetup.exe'
$job = [IntPtr]::Zero; $rootHandle = [IntPtr]::Zero; $oldRuntime = [IntPtr]::Zero
$delegatedRuntime = [IntPtr]::Zero; $process = $null
$suspended = $false; $stopped = $false; $delegatedRunning = $false; $passed = $false
$observations = New-Object System.Collections.Generic.List[object]
$preflightObservations = New-Object System.Collections.Generic.List[object]
$preflightIdentities = @{}
$receipt = [ordered]@{ schema='edr.windows.real-installer-timeout.v1'; command_id=$commandId; status='failed';
  architecture=$InputBinding.architecture; target_version=$InputBinding.target_version; runtime_mode=$RuntimeMode;
  maintenance_stop_seconds=$maintenanceStopSeconds; recovery_budget_seconds=$recoverySeconds;
  command_budget_ms=($parameters.DeadlineUnixMs-$issued);
  updater_sha256=$InputBinding.target_updater_sha256; installer_sha256=$InputBinding.installer_sha256;
  protected_files=$files; owner_before=($beforeOwner | ConvertFrom-Json); data_check='legacy root marker bytes only; protected databases not modified or validated' }
try {
  $oldRuntime = [LifecycleInstallerFault]::Open([uint32]$oldRuntimeProcess.ProcessId, $false)
  if ([LifecycleInstallerFault]::Image($oldRuntime) -ine (Join-Path $InstallDir 'FDSensor.exe')) {
    throw 'Initial installed runtime process is not the expected runtime'
  }
  $receipt.initial_runtime = [ordered]@{ pid=$oldRuntimeProcess.ProcessId; created_filetime=[LifecycleInstallerFault]::Created($oldRuntime) }
  if($RuntimeMode -ceq 'service') { $receipt.initial_service=$receipt.initial_runtime }
  $process = Start-LifecycleWindowsPowerShell -EncodedCommand $encoded `
    -StandardOutput (Join-Path $stage 'updater.stdout.log') -StandardError (Join-Path $stage 'updater.stderr.log')
  $null = $process.Handle
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $lastState = ''
  while (-not $process.HasExited -and $clock.Elapsed.TotalSeconds -lt $recoverySeconds) {
    $journal = Read-RecoveryJournal $journalPath
    $runtimeProcess = Get-LifecycleRuntimeProcess -UpdaterProcess $process
    foreach($probe in @($runtimeProcess.StoragePreflightProcesses)) {
      $identity=([string]$probe.pid)+':'+$probe.created_utc
      if(-not $preflightIdentities.ContainsKey($identity)) {
        if($preflightObservations.Count -lt 32) {
          $preflightIdentities[$identity]=$true
          $preflightObservations.Add($probe)
        } else {$receipt.storage_preflight_observations_truncated=$true}
      }
    }
    if ($journal -and $journal.stop_intent -and [LifecycleInstallerFault]::Exited($oldRuntime) -and -not $stopped) {
      $stopped = $true
      $receipt.runtime_stopped = [ordered]@{ at=[DateTime]::UtcNow.ToString('o'); state=$runtimeProcess.State;
        original_pid=$oldRuntimeProcess.ProcessId; original_process_handle_signaled=$true }
    }
    # Launch intent is durable before both Stop and CreateJobObject. Wait for
    # the actual stopped owner and original process, never mistake intent for execution.
    if ($journal -and $journal.installer_job_name -and $job -eq [IntPtr]::Zero -and
        $journal.stage -ceq 'full_installer_upgrade' -and $journal.stop_intent -and $stopped) {
      $job = [LifecycleInstallerFault]::OpenJob($journal.installer_job_name)
      if ($job -ne [IntPtr]::Zero) { $receipt.installer_job_name = $journal.installer_job_name }
    }
    if ($job -ne [IntPtr]::Zero) {
      $members = @([LifecycleInstallerFault]::Pids($job))
      $state = "{0}/{1}/{2}" -f $journal.stage, $journal.installer_quiesced, $members.Count
      if ($state -cne $lastState) {
        $observations.Add([ordered]@{ at=[DateTime]::UtcNow.ToString('o'); elapsed_ms=$clock.ElapsedMilliseconds;
          stage=$journal.stage; quiesced=$journal.installer_quiesced; active_processes=$members.Count })
        $lastState = $state
      }
      if (($journal.installer_quiesced -eq $true -or $journal.stage -like 'rollback*') -and $members.Count -ne 0) {
        throw 'Installer rollback began while its Job still had writers'
      }
      if (-not $suspended) {
        $children = @(Get-CimInstance Win32_Process | Where-Object { [uint32]$_.ProcessId -in $members })
        foreach ($candidate in $children) {
          if ([string]$candidate.ExecutablePath -ine $expectedSetup) { continue }
          $actualChildren = @($children | Where-Object { $_.ParentProcessId -eq $candidate.ProcessId })
          if ($actualChildren.Count -lt 1) { continue }
          $rootHandle = [LifecycleInstallerFault]::Open([uint32]$candidate.ProcessId, $true)
          $created = [LifecycleInstallerFault]::Created($rootHandle)
          if (-not [LifecycleInstallerFault]::Member($rootHandle, $job) -or
              [LifecycleInstallerFault]::Image($rootHandle) -ine $expectedSetup -or
              [Math]::Abs(([DateTime]::FromFileTimeUtc($created) - $candidate.CreationDate.ToUniversalTime()).Ticks) -gt 10 -or
              (Get-FileHash -LiteralPath $expectedSetup -Algorithm SHA256).Hash.ToLowerInvariant() -cne $InputBinding.installer_sha256) {
            throw 'Real Setup process generation, Job membership, image path or hash mismatch'
          }
          [LifecycleInstallerFault]::Suspend($rootHandle)
          $suspended = $true
          $receipt.fault = [ordered]@{ at=[DateTime]::UtcNow.ToString('o'); root_pid=$candidate.ProcessId;
            root_created_filetime=$created; image=$expectedSetup; child_pids=@($actualChildren.ProcessId);
            action='suspend_verified_original_setup_root_after_child_creation' }
          break
        }
      }
      if ($suspended -and -not $delegatedRunning -and $members.Count -gt 0 -and $runtimeProcess.State -eq 'Running' -and
          $runtimeProcess.ProcessId -gt 0) {
        $runtimeHandle = [LifecycleInstallerFault]::Open([uint32]$runtimeProcess.ProcessId, $false)
        try {
          if ([LifecycleInstallerFault]::Image($runtimeHandle) -ine (Join-Path $InstallDir 'FDSensor.exe') -or
              [LifecycleInstallerFault]::Member($runtimeHandle, $job)) { throw 'delegated runtime identity or external ownership mismatch' }
          if (-not $delegatedRunning -and $members.Count -gt 0) {
            $receipt.delegated_runtime = [ordered]@{ at=[DateTime]::UtcNow.ToString('o'); pid=$runtimeProcess.ProcessId;
              created_filetime=[LifecycleInstallerFault]::Created($runtimeHandle); outside_installer_job=$true }
            if($RuntimeMode -ceq 'service') { $receipt.delegated_service=$receipt.delegated_runtime }
            $delegatedRuntime = $runtimeHandle
            $runtimeHandle = [IntPtr]::Zero
            $delegatedRunning = $true
          }
        } finally { if ($runtimeHandle -ne [IntPtr]::Zero) { [void][LifecycleInstallerFault]::CloseHandle($runtimeHandle) } }
      }
    }
    Start-Sleep -Milliseconds 100
    $process.Refresh()
  }
  if (-not $process.HasExited) { throw "Candidate updater did not recover within the $recoverySeconds second CI budget" }
  $process.WaitForExit()
  $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
  $journal = Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json
  if (-not $suspended -or -not $delegatedRunning -or $process.ExitCode -eq 0 -or
      $report.operation -cne 'repair' -or $report.error_code -cne 'INSTALL_TIMEOUT' -or
      $report.failed_stage -cne 'full_installer_upgrade' -or $report.status -cne 'failed_rolled_back' -or
      $report.rollback -cne 'succeeded' -or $report.installed_sha256 -cne $InputBinding.binary_sha256 -or
      $journal.resolved_deployment_mode -cne $RuntimeMode -or $journal.installer_quiesced -ne $true -or @([LifecycleInstallerFault]::Pids($job)).Count -ne 0) {
    throw 'Actual installer hang did not produce the required timeout, zero-writer receipt and successful rollback'
  }
  Assert-RecoveryFiles $files
  if ([string]::IsNullOrWhiteSpace([string]$report.first_error) -or
      [string]$report.first_error -cne [string]$journal.first_error -or
      [string]$report.error_code -cne [string]$journal.error_code -or
      [string]$report.failed_stage -cne [string]$journal.failed_stage) {
    throw 'Installer first failure was not preserved separately from recovery'
  }
  $receipt.first_failure = [ordered]@{ error_code=$report.error_code; stage=$report.failed_stage; first_error=$report.first_error }
  $receipt.recovery = [ordered]@{ status=$report.status; rollback=$report.rollback; installed_sha256=$report.installed_sha256 }
  $afterOwner = Get-RecoveryOwnerSnapshot | ConvertTo-Json -Depth 8 -Compress
  $receipt.owner_after = ($afterOwner | ConvertFrom-Json)
  if ($beforeOwner -cne $afterOwner) { throw 'Recovery changed runtime owner identity or Inno uninstall registration' }
  $runtimeProcess = Get-LifecycleRuntimeProcess
  if ($runtimeProcess.State -cne 'Running' -or $runtimeProcess.ProcessId -le 0 -or -not [LifecycleInstallerFault]::Exited($delegatedRuntime)) {
    throw 'Recovery did not stop the installer-created runtime and start a healthy recovered owner'
  }
  $receipt.installer_evidence = Copy-RecoveryInstallerEvidence $report $journal $commandId $stage
  $receipt.status = 'succeeded'
  $receipt.recovered_runtime_pid = $runtimeProcess.ProcessId
  if($RuntimeMode -ceq 'service') {
    $receipt.recovered_service_pid=$receipt.recovered_runtime_pid
  }
  $receipt.installer_quiesced = $true
  $passed = $true
} catch {
  $failureRecord=$_
  $receipt.failure_at=[DateTime]::UtcNow.ToString('o')
  $receipt.failure = $failureRecord.Exception.Message
  try {
    $failureStack=[string]$failureRecord.ScriptStackTrace
    $receipt.failure_error=[ordered]@{type=$failureRecord.Exception.GetType().FullName;
      script=$failureRecord.InvocationInfo.ScriptName;line=$failureRecord.InvocationInfo.ScriptLineNumber;
      column=$failureRecord.InvocationInfo.OffsetInLine;
      script_stack=$failureStack.Substring(0,[Math]::Min(2048,$failureStack.Length))}
    $cause=$failureRecord.Exception
    for($depth=0;$cause -and $depth -lt 8;$depth++) {
      $frozen=[string]$cause.Data['lifecycle_process_snapshot']
      if($frozen) {
        if($frozen.Length -gt 16384){throw 'runtime failure snapshot exceeds diagnostic bound'}
        $parsedCandidates=$frozen|ConvertFrom-Json
        $receipt.failure_runtime_candidates=@($parsedCandidates)
        break
      }
      $cause=$cause.InnerException
    }
    $held=@(
      @{role='initial_runtime';pid=$receipt.initial_runtime.pid;handle=$oldRuntime},
      @{role='installer_root';pid=$receipt.fault.root_pid;handle=$rootHandle},
      @{role='delegated_runtime';pid=$receipt.delegated_runtime.pid;handle=$delegatedRuntime})
    if($process){$held+=@{role='candidate_updater';pid=$process.Id;handle=$process.Handle}}
    $receipt.failure_processes=Get-RecoveryFailureProcessSnapshot $held
  } catch { $receipt.failure_diagnostics_error_type=$_.Exception.GetType().FullName }
  throw $failureRecord
} finally {
  try {
    if (-not $passed -and $job -ne [IntPtr]::Zero) {
      # Failure does not continue into uninstall or RuntimeMirror. End only
      # this verified Job; preserve the original failure if cleanup also fails.
      try {
        if (@([LifecycleInstallerFault]::Pids($job)).Count -gt 0) { [LifecycleInstallerFault]::Terminate($job) }
        $cleanupClock = [Diagnostics.Stopwatch]::StartNew()
        while (@([LifecycleInstallerFault]::Pids($job)).Count -gt 0 -and $cleanupClock.Elapsed.TotalSeconds -lt 15) { Start-Sleep -Milliseconds 100 }
        $receipt.failure_cleanup_job_empty = @([LifecycleInstallerFault]::Pids($job)).Count -eq 0
      } catch {
        $receipt.failure_cleanup_job_empty = $false
        $receipt.failure_cleanup_error = $_.Exception.Message
      }
    }
    if ($process -and -not $process.HasExited -and -not $passed) {
      $receipt.failure_cleanup_updater_exited = $process.WaitForExit(90000)
    }
    foreach ($item in @(@{source=$reportPath;name='report.json'},@{source=$journalPath;name='journal.json'})) {
      try {
        if (Test-Path -LiteralPath $item.source -PathType Leaf) { Copy-Item -LiteralPath $item.source -Destination (Join-Path $stage $item.name) }
      } catch {
        $receipt.evidence_copy_error = $_.Exception.Message
        if ($passed) { throw }
      }
    }
  } finally {
    try {
      $receipt.observations = $observations.ToArray()
      $receipt.storage_preflight_observations = $preflightObservations.ToArray()
      [IO.File]::WriteAllText((Join-Path $stage 'receipt.json'), ($receipt | ConvertTo-Json -Depth 12), [Text.UTF8Encoding]::new($false))
    } finally {
      foreach ($handle in @($rootHandle, $oldRuntime, $delegatedRuntime, $job)) {
        if ($handle -ne [IntPtr]::Zero) { [void][LifecycleInstallerFault]::CloseHandle($handle) }
      }
      if ($process) { $process.Dispose() }
    }
  }
}
