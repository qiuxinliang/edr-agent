#Requires -Version 5.1
<#
.SYNOPSIS
  Install or manage FDSecurity as a native Windows service.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\scripts\windows_service_install.ps1 -Action Install `
    -ExePath "C:\Program Files\FDSecurity\FDSensor.exe" `
    -ConfigPath "C:\Program Files\FDSecurity\agent.toml" -EnableResponseActions
#>
param(
  [ValidateSet("Install", "Uninstall", "Start", "Stop", "Status")]
  [string]$Action = "Install",
  [string]$ServiceName = "FDSecurityAgent",
  [string]$DisplayName = "FDSecurity Endpoint Agent",
  [string]$ExePath = "C:\Program Files\FDSecurity\FDSensor.exe",
  [string]$ConfigPath = "C:\Program Files\FDSecurity\agent.toml",
  [string]$InstallDir = "C:\Program Files\FDSecurity",
  [string]$DataDir = "C:\Program Files\FDSecurity",
  [string]$Account = "LocalSystem",
  [string]$PlatformBaseUrl = "",
  [switch]$SkipPreflight,
  [switch]$KeepOfflineQueue,
  [switch]$KeepEvidenceCache,
  [switch]$NoStart,
  [switch]$EnableResponseActions,
  [switch]$HardenServiceDacl
)

$ErrorActionPreference = "Stop"

function Assert-Admin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $p = New-Object Security.Principal.WindowsPrincipal($id)
  if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Run this script from an elevated PowerShell session."
  }
}

function Ensure-Dir([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) {
    New-Item -ItemType Directory -Path $Path -Force | Out-Null
  }
}

function Set-MachineEnv([string]$Name, [string]$Value) {
  [Environment]::SetEnvironmentVariable($Name, $Value, "Machine")
  Write-Host "Machine env $Name=$Value"
}

function Remove-MachineEnv([string]$Name) {
  [Environment]::SetEnvironmentVariable($Name, $null, "Machine")
}

function ConvertTo-Win32QuotedArg {
  param([AllowEmptyString()][string]$Value)
  if ($null -eq $Value -or $Value.Length -eq 0) {
    return '""'
  }
  if ($Value -notmatch '[\s"]') {
    return $Value
  }
  $sb = New-Object System.Text.StringBuilder
  [void]$sb.Append('"')
  $backslashes = 0
  foreach ($ch in $Value.ToCharArray()) {
    if ($ch -eq '\') {
      $backslashes++
    } elseif ($ch -eq '"') {
      [void]$sb.Append('\', $backslashes * 2 + 1)
      [void]$sb.Append('"')
      $backslashes = 0
    } else {
      if ($backslashes -gt 0) {
        [void]$sb.Append('\', $backslashes)
        $backslashes = 0
      }
      [void]$sb.Append($ch)
    }
  }
  if ($backslashes -gt 0) {
    [void]$sb.Append('\', $backslashes * 2)
  }
  [void]$sb.Append('"')
  return $sb.ToString()
}

function Invoke-NativeExe {
  param(
    [Parameter(Mandatory = $true)]
    [string]$FilePath,
    [string[]]$Arguments = @(),
    [string]$WorkingDirectory = ""
  )
  $psi = New-Object System.Diagnostics.ProcessStartInfo
  $psi.FileName = $FilePath
  $psi.Arguments = (($Arguments | ForEach-Object { ConvertTo-Win32QuotedArg $_ }) -join ' ')
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  if ($WorkingDirectory -and (Test-Path -LiteralPath $WorkingDirectory)) {
    $psi.WorkingDirectory = $WorkingDirectory
  }
  $proc = New-Object System.Diagnostics.Process
  $proc.StartInfo = $psi
  try {
    if (-not $proc.Start()) {
      throw "Failed to start process: $FilePath"
    }
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $stdoutTask.GetAwaiter().GetResult()
    $stderr = $stderrTask.GetAwaiter().GetResult()
    if ($stdout) { Write-Host $stdout.TrimEnd("`r", "`n") }
    if ($stderr) { Write-Host $stderr.TrimEnd("`r", "`n") }
    return [int]$proc.ExitCode
  } finally {
    $proc.Dispose()
  }
}

function Find-InstallerWorkerExe {
  $candidates = @(
    (Join-Path $InstallDir "FDSecurityInstallerWorker.exe"),
    (Join-Path $PSScriptRoot "FDSecurityInstallerWorker.exe"),
    (Join-Path (Split-Path -Parent $ExePath) "FDSecurityInstallerWorker.exe")
  )
  foreach ($c in $candidates) {
    if ($c -and (Test-Path -LiteralPath $c -PathType Leaf)) {
      return $c
    }
  }
  return ""
}

function Invoke-ServiceControl {
  param(
    [Parameter(Mandatory = $true)]
    [string[]]$Arguments
  )
  $exitCode = Invoke-NativeExe -FilePath "sc.exe" -Arguments $Arguments
  if ($exitCode -ne 0) {
    throw "sc.exe $($Arguments[0]) failed with exit code $exitCode"
  }
}

function Read-AgentTomlScalar {
  param([string]$Path, [string]$Key)
  if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return "" }
  $pattern = '^\s*' + [regex]::Escape($Key) + '\s*=\s*"([^"]*)"'
  try {
    $reader = [System.IO.File]::OpenText(([System.IO.Path]::GetFullPath($Path)))
    try {
      while ($null -ne ($line = $reader.ReadLine())) {
        $m = [regex]::Match($line, $pattern)
        if ($m.Success) { return $m.Groups[1].Value }
      }
    } finally {
      $reader.Dispose()
    }
  } catch {}
  return ""
}

function Invoke-AgentEtwUninstallCleanup {
  $exe = $ExePath
  if (-not (Test-Path -LiteralPath $exe)) {
    $exe = Join-Path $InstallDir "FDSensor.exe"
  }
  if (-not (Test-Path -LiteralPath $exe)) {
    $exe = Join-Path $InstallDir "edr_agent.exe"
  }
  if (-not (Test-Path -LiteralPath $exe)) {
    Write-Host "ETW cleanup skipped: Agent executable not found"
    return
  }
  try {
    & $exe --etw-uninstall-cleanup | Out-Host
    $exitCode = $LASTEXITCODE
    if ($exitCode -ne 0) {
      Write-Warning "ETW cleanup returned exit code $exitCode; continuing uninstall"
    }
  } catch {
    Write-Warning ("ETW cleanup failed: " + $_.Exception.Message)
  }
}

function Remove-AgentClientCertificate {
  $thumbprint = (Read-AgentTomlScalar -Path $ConfigPath -Key "client_cert_thumbprint") -replace '\s+', ''
  $store = Read-AgentTomlScalar -Path $ConfigPath -Key "client_cert_store"
  $endpointID = Read-AgentTomlScalar -Path $ConfigPath -Key "endpoint_id"
  if ($endpointID) {
    Write-Host "Uninstall endpoint_id=$endpointID"
  }
  if (-not $thumbprint) {
    Write-Host "Client certificate cleanup skipped: thumbprint not found in agent.toml"
    return
  }
  $scope = if ($store -match "CurrentUser") { "CurrentUser" } else { "LocalMachine" }
  $certPath = "Cert:\$scope\My\$thumbprint"
  try {
    if (Test-Path -LiteralPath $certPath) {
      Remove-Item -LiteralPath $certPath -DeleteKey -Force -ErrorAction Stop
      Write-Host "Removed client certificate and private key: $scope\My\$thumbprint"
    } else {
      Write-Host "Client certificate not found: $scope\My\$thumbprint"
    }
  } catch {
    Write-Warning ("Client certificate cleanup failed: " + $_.Exception.Message)
  }
}

function Set-AgentAcl {
  Ensure-Dir $InstallDir
  Ensure-Dir $DataDir
  Ensure-Dir (Join-Path $DataDir "logs")
  Ensure-Dir (Join-Path $DataDir "queue")
  Ensure-Dir (Join-Path $DataDir "evidence")
  Ensure-Dir (Join-Path $DataDir "forensic")
  Ensure-Dir (Join-Path $DataDir "isolation")
  Ensure-Dir (Join-Path $DataDir "certs")

  & icacls.exe $InstallDir /grant "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /C | Out-Host

  foreach ($runtimeDir in @("logs", "queue", "evidence", "forensic", "isolation", "certs")) {
    $path = Join-Path $DataDir $runtimeDir
    if (Test-Path -LiteralPath $path) {
      & icacls.exe $path /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /T /C | Out-Host
    }
  }
  if ($Account -match "LocalService") {
    & icacls.exe $DataDir /grant "*S-1-5-19:(OI)(CI)M" /T | Out-Host
  } elseif ($Account -match "NetworkService") {
    & icacls.exe $DataDir /grant "*S-1-5-20:(OI)(CI)M" /T | Out-Host
  }

  foreach ($uninstaller in @(
    @{ Name = "unins000.exe"; Grant = "*S-1-5-32-545:RX" },
    @{ Name = "unins000.dat"; Grant = "*S-1-5-32-545:R" }
  )) {
    $path = Join-Path $InstallDir $uninstaller.Name
    if (Test-Path -LiteralPath $path) {
      & icacls.exe $path /grant:r "*S-1-5-18:F" "*S-1-5-32-544:F" $uninstaller.Grant /C | Out-Host
    }
  }
}

function Invoke-AgentPreflight {
  if ($SkipPreflight) {
    Write-Host "Preflight skipped"
    return
  }
  $preflight = Join-Path $InstallDir "edr_agent_preflight.ps1"
  if (-not (Test-Path -LiteralPath $preflight)) {
    $preflight = Join-Path $PSScriptRoot "edr_agent_preflight.ps1"
  }
  if (-not (Test-Path -LiteralPath $preflight)) {
    Write-Warning "edr_agent_preflight.ps1 not found; falling back to service stop only"
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    return
  }
  $args = @("-NoProfile", "-ExecutionPolicy", "Bypass", "-File", $preflight,
    "-InstallDir", $InstallDir, "-ServiceName", $ServiceName)
  if ($KeepOfflineQueue) { $args += "-KeepOfflineQueue" }
  if ($KeepEvidenceCache) { $args += "-KeepEvidenceCache" }
  & powershell.exe @args
  if ($LASTEXITCODE -ne 0) {
    throw "EDR preflight failed with exit code $LASTEXITCODE"
  }
}

function Get-FDWindowsArch {
  $raw = if ($env:EDR_BUNDLE_ARCH) { $env:EDR_BUNDLE_ARCH } elseif ($env:PROCESSOR_ARCHITEW6432) { $env:PROCESSOR_ARCHITEW6432 } else { $env:PROCESSOR_ARCHITECTURE }
  $v = if ($raw) { $raw.Trim().ToLowerInvariant() } else { "" }
  switch ($v) {
    "arm64" { return "arm64" }
    "aarch64" { return "arm64" }
    default { return "amd64" }
  }
}

$Script:EdrServiceHardenedSddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"
$Script:EdrServiceMaintenanceSddl = "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)"

function Test-ServiceDaclHardeningRequested {
  if ($HardenServiceDacl) { return $true }
  if ($env:EDR_HARDEN_SERVICE_DACL -and $env:EDR_HARDEN_SERVICE_DACL.Trim() -match '^(?i:1|true|yes|on)$') {
    return $true
  }
  return $false
}

function Harden-AgentServiceDacl([string]$Name) {
  try {
    & sc.exe sdset $Name $Script:EdrServiceHardenedSddl | Out-Null
    if ($LASTEXITCODE -eq 0) {
      Write-Host "Service DACL hardened: $Name"
    } else {
      Write-Warning ("Service DACL harden warning ($Name): exit=$LASTEXITCODE")
    }
  } catch {
    Write-Warning ("Service DACL harden warning ($Name): " + $_.Exception.Message)
  }
}

function Unlock-AgentServiceDaclForMaintenance([string]$Name) {
  try {
    & sc.exe sdset $Name $Script:EdrServiceMaintenanceSddl | Out-Null
  } catch {}
}

function Register-AgentSafeBoot([string]$Name) {
  foreach ($mode in @("Minimal", "Network")) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\$Name"
    try {
      if (-not (Test-Path -LiteralPath $regPath)) {
        New-Item -Path $regPath -Force -ErrorAction Stop | Out-Null
      }
      Set-Item -LiteralPath $regPath -Value "Service" -ErrorAction Stop
      Write-Host "SafeBoot registered: $mode\$Name"
    } catch {
      Write-Warning ("SafeBoot registration warning ($mode\$Name): " + $_.Exception.Message)
    }
  }
}

function Unregister-AgentSafeBoot([string]$Name) {
  foreach ($mode in @("Minimal", "Network")) {
    $regPath = "HKLM:\SYSTEM\CurrentControlSet\Control\SafeBoot\$mode\$Name"
    try {
      if (Test-Path -LiteralPath $regPath) {
        Remove-Item -LiteralPath $regPath -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host "SafeBoot removed: $mode\$Name"
      }
    } catch {
      Write-Warning ("SafeBoot removal warning ($mode\$Name): " + $_.Exception.Message)
    }
  }
}

function Install-AgentService {
  Assert-Admin
  if (-not (Test-Path -LiteralPath $ExePath)) {
    throw "FDSensor.exe not found: $ExePath"
  }
  if (-not (Test-Path -LiteralPath $ConfigPath)) {
    throw "agent.toml not found: $ConfigPath"
  }

  Invoke-AgentPreflight

  $workerExe = Find-InstallerWorkerExe
  if ($workerExe -and ($Account -ieq "LocalSystem" -or -not $Account)) {
    Write-Host "Using native installer worker for service install: $workerExe"
    if ($PlatformBaseUrl) {
      $base = $PlatformBaseUrl.TrimEnd('/')
      $arch = Get-FDWindowsArch
      Set-MachineEnv "EDR_FORENSIC_ADAPTER_MANIFEST_URL" "$base/api/v1/agent/forensic-collector/manifest?kind=adapter&os=windows&arch=$arch"
      Set-MachineEnv "EDR_FORENSIC_COLLECTOR_MANIFEST_URL" "$base/api/v1/agent/forensic-collector/manifest?kind=velociraptor&os=windows&arch=$arch"
    }
    $workerArgs = @(
      "--stage", "install-service",
      "--install-dir", $InstallDir,
      "--exe", $ExePath,
      "--config", $ConfigPath,
      "--service-name", $ServiceName,
      "--display-name", $DisplayName
    )
    if ($EnableResponseActions) {
      $workerArgs += "--enable-response-actions"
    }
    $workerRc = Invoke-NativeExe -FilePath $workerExe -Arguments $workerArgs -WorkingDirectory $InstallDir
    if ($workerRc -ne 0) {
      throw "FDSecurityInstallerWorker.exe install-service failed with exit code $workerRc"
    }
    if (-not $NoStart) {
      $startRc = Invoke-NativeExe -FilePath $workerExe -Arguments @(
        "--stage", "start-service",
        "--install-dir", $InstallDir,
        "--service-name", $ServiceName
      ) -WorkingDirectory $InstallDir
      if ($startRc -ne 0) {
        throw "FDSecurityInstallerWorker.exe start-service failed with exit code $startRc"
      }
    }
    Get-Service -Name $ServiceName
    return
  }

  Set-AgentAcl

  $hook = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$InstallDir\windows_isolate_host.ps1`" -Action Enable"
  Set-MachineEnv "EDR_GRPC_REQUIRE_MTLS" "1"
  Set-MachineEnv "EDR_UPLOAD_FILE_RETRIES" "3"
  Set-MachineEnv "EDR_UPLOAD_FILE_RETRY_BACKOFF_MS" "750"
  Set-MachineEnv "EDR_FORENSIC_OUT" (Join-Path $DataDir "forensic")
  # 启用外置取证采集器(forensic_collector.exe → Velociraptor;不可用时 agent 回退 C builtin,
  # 再回退 in-process)。不设 STRICT(保留兜底)。
  Set-MachineEnv "EDR_FORENSIC_COLLECTOR" "1"
  Set-MachineEnv "EDR_FORENSIC_COLLECTOR_BIN" (Join-Path $InstallDir "collector\forensic_collector.exe")
  Set-MachineEnv "EDR_FORENSIC_COLLECTOR_BUILTIN_BIN" (Join-Path $InstallDir "collector\forensic_collector_builtin.exe")
  Set-MachineEnv "EDR_VELOCIRAPTOR_BIN" (Join-Path $InstallDir "collector\velociraptor.exe")
  Set-MachineEnv "EDR_FORENSIC_VERSION_CHECK_SEC" "900"
  Set-MachineEnv "EDR_FORENSIC_PREFETCH_RETRY_SEC" "900"
  # 按需下载:agent 经平台「固定地址」manifest 分别刷新 Go adapter 与 Velociraptor。
  # 默认开启;manifest 地址由 -PlatformBaseUrl 推导(留空则仅用安装包内置/手动部署件)。
  Set-MachineEnv "EDR_FORENSIC_COLLECTOR_AUTOFETCH" "1"
  $effectivePlatformBase = $PlatformBaseUrl
  if (-not $effectivePlatformBase -and $ConfigPath -and (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
    try {
      $cfgText = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
      $mRest = [regex]::Match($cfgText, '(?m)^\s*rest_base_url\s*=\s*"([^"]+)"')
      if ($mRest.Success) { $effectivePlatformBase = $mRest.Groups[1].Value.Trim() }
    } catch {}
  }
  if ($effectivePlatformBase) {
    $base = $effectivePlatformBase.TrimEnd('/')
    if ($base -match '(?i)/api/v1$') {
      $base = $base.Substring(0, $base.Length - 7)
    }
    $arch = Get-FDWindowsArch
    Set-MachineEnv "EDR_FORENSIC_ADAPTER_MANIFEST_URL" "$base/api/v1/agent/forensic-collector/manifest?kind=adapter&os=windows&arch=$arch"
    Set-MachineEnv "EDR_FORENSIC_COLLECTOR_MANIFEST_URL" "$base/api/v1/agent/forensic-collector/manifest?kind=velociraptor&os=windows&arch=$arch"
  }
  Set-MachineEnv "EDR_CMD_AUDIT_PATH" (Join-Path $DataDir "logs\command_audit.log")
  Set-MachineEnv "EDR_SELF_PROTECT_PIDFILE" (Join-Path $DataDir "FDSensor.pid")
  Set-MachineEnv "EDR_ISOLATE_STAMP_PATH" (Join-Path $DataDir "isolation\isolated.stamp")
  Set-MachineEnv "EDR_ISOLATE_HOOK" $hook
  if ($EnableResponseActions) {
    Set-MachineEnv "EDR_CMD_ENABLED" "1"
  }

  $binPath = "`"$ExePath`" --service --service-name `"$ServiceName`" --config `"$ConfigPath`""
  $existing = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  if ($existing) {
    Write-Host "Service $ServiceName already exists; refreshing configuration"
    Unlock-AgentServiceDaclForMaintenance $ServiceName
    Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
    Invoke-ServiceControl -Arguments @(
      "config", $ServiceName,
      "binPath=", $binPath,
      "start=", "auto",
      "obj=", $Account,
      "DisplayName=", $DisplayName
    )
    Invoke-ServiceControl -Arguments @(
      "failure", $ServiceName,
      "actions=", "restart/60000/restart/60000",
      "reset=", "86400"
    )
    if (Test-ServiceDaclHardeningRequested) {
      Harden-AgentServiceDacl $ServiceName
    } else {
      Write-Host "Service DACL hardening skipped (rollback_compat_default_off): $ServiceName"
    }
    Register-AgentSafeBoot $ServiceName
    foreach ($taskName in @($ServiceName, "EdrAgent")) {
      try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
      try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
    }
    try {
      $launchers = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction SilentlyContinue |
        Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.IndexOf("FDSensorTaskLaunch.ps1", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
      foreach ($p in @($launchers)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    } catch {}
    if (-not $NoStart) {
      Start-Service -Name $ServiceName
    }
    Get-Service -Name $ServiceName
    return
  }

  Invoke-ServiceControl -Arguments @(
    "create", $ServiceName,
    "binPath=", $binPath,
    "start=", "auto",
    "obj=", $Account,
    "DisplayName=", $DisplayName
  )
  Invoke-ServiceControl -Arguments @(
    "description", $ServiceName,
    "FDSecurity endpoint sensor"
  )
  Invoke-ServiceControl -Arguments @(
    "failure", $ServiceName,
    "actions=", "restart/60000/restart/60000",
    "reset=", "86400"
  )
  if (Test-ServiceDaclHardeningRequested) {
    Harden-AgentServiceDacl $ServiceName
  } else {
    Write-Host "Service DACL hardening skipped (rollback_compat_default_off): $ServiceName"
  }
  Register-AgentSafeBoot $ServiceName
  foreach ($taskName in @($ServiceName, "EdrAgent")) {
    try { Stop-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue } catch {}
    try { Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue } catch {}
  }
  try {
    $launchers = Get-CimInstance Win32_Process -Filter "Name = 'powershell.exe' OR Name = 'pwsh.exe'" -ErrorAction SilentlyContinue |
      Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.IndexOf("FDSensorTaskLaunch.ps1", [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }
    foreach ($p in @($launchers)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
  } catch {}
  if (-not $NoStart) {
    Start-Service -Name $ServiceName
  }
  Get-Service -Name $ServiceName
}

function Uninstall-AgentService {
  Assert-Admin
  foreach ($name in @($ServiceName, "EdrAgent")) {
    $svc = Get-Service -Name $name -ErrorAction SilentlyContinue
    if ($svc) {
      Unlock-AgentServiceDaclForMaintenance $name
      if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $name -Force -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 2
      }
      Invoke-ServiceControl -Arguments @("delete", $name)
    }
    Unregister-AgentSafeBoot $name
  }
  Invoke-AgentEtwUninstallCleanup
  foreach ($procName in @("FDSensor", "edr_agent")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | ForEach-Object {
      Stop-Process -Id $_.Id -Force -ErrorAction SilentlyContinue
      Start-Sleep -Seconds 2
    }
  }
  Remove-AgentClientCertificate
  foreach ($name in @(
      "EDR_GRPC_REQUIRE_MTLS",
      "EDR_UPLOAD_FILE_RETRIES",
      "EDR_UPLOAD_FILE_RETRY_BACKOFF_MS",
      "EDR_FORENSIC_OUT",
      "EDR_FORENSIC_COLLECTOR",
      "EDR_FORENSIC_COLLECTOR_BIN",
      "EDR_FORENSIC_COLLECTOR_BUILTIN_BIN",
      "EDR_VELOCIRAPTOR_BIN",
      "EDR_FORENSIC_COLLECTOR_AUTOFETCH",
      "EDR_FORENSIC_VERSION_CHECK_SEC",
      "EDR_FORENSIC_PREFETCH_RETRY_SEC",
      "EDR_FORENSIC_ADAPTER_MANIFEST_URL",
      "EDR_FORENSIC_COLLECTOR_MANIFEST_URL",
      "EDR_CMD_AUDIT_PATH",
      "EDR_SELF_PROTECT_PIDFILE",
      "EDR_ISOLATE_STAMP_PATH",
      "EDR_ISOLATE_HOOK",
      "EDR_CMD_ENABLED",
      "EDR_ORDINARY_HISTORY",
      "EDR_ORDINARY_HISTORY_ENGINE",
      "EDR_EVIDENCE_OWNER_RANGES",
      "EDR_EVIDENCE_FIELD_ENCRYPT",
      "EDR_P0_POST_SCRIPT_CAS",
      "EDR_BASELINE_SIDECAR_ENCRYPT"
    )) {
    Remove-MachineEnv $name
  }
}

switch ($Action) {
  "Install" { Install-AgentService }
  "Uninstall" { Uninstall-AgentService }
  "Start" { Start-Service -Name $ServiceName; Get-Service -Name $ServiceName }
  "Stop" { Stop-Service -Name $ServiceName; Get-Service -Name $ServiceName }
  "Status" { Get-Service -Name $ServiceName }
}
