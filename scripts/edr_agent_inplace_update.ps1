#Requires -Version 5.1
<#
.SYNOPSIS
  Upgrade, roll back, or repair a Windows Agent with hash, architecture, and rollback checks.

.DESCRIPTION
  Run this script from a separate elevated process or scheduled task. It preserves
  enrollment, policy, queue, evidence, and configuration data under InstallDir.
  Repair is restricted to a same-version, task-pinned full installer package.
#>
[CmdletBinding()]
param(
  [string]$InstallDir = "C:\Program Files\FDSecurity",
  [string]$StagedBinary = "FDSensor.next.exe",
  [string]$RuntimeManifest = "",
  [ValidateSet("binary_hot", "runtime_bundle", "installer_required")]
  [string]$UpgradeClass = "runtime_bundle",
  [Parameter(Mandatory = $true)]
  [ValidatePattern("^[0-9A-Fa-f]{64}$")]
  [string]$ExpectedSha256,
  [Parameter(Mandatory = $true)]
  [string]$TargetVersion,
  [ValidateSet("x64", "arm64")]
  [string]$ExpectedArchitecture = "x64",
  [string]$ExpectedInternalName = "FDSensor",
  [Parameter(Mandatory = $true)]
  [string]$TrustedPublisherThumbprint,
  [Parameter(Mandatory = $true)]
  [string]$TrustedPublisherSubject,
  [string]$TrustedPublisherSubjectDerSha256 = "",
  [string]$MinCurrentVersion = "",
  [string]$MaxCurrentVersion = "",
  [ValidateSet("auto", "scheduled_task", "service")]
  [string]$DeploymentMode = "auto",
  [string]$ScheduledTaskName = "FDSecurityAgent",
  [string]$ScheduledTaskPath = "\",
  [string]$ServiceName = "FDSecurityAgent",
  [string]$UpdaterTaskName = "",
  [string]$StagingDirectory = "",
  # The signed request retains its 1 TiB limit in the Agent parser. This
  # parameter also carries a larger locally derived completion safety floor.
  [ValidateRange(0, 9007199254740991)]
  [UInt64]$MinFreeBytes = 0,
  [string]$CommandId = "manual",
  [Parameter(Mandatory = $true)]
  [string]$TaskId,
  [string]$CampaignId = "",
  [ValidateSet("upgrade", "rollback", "repair")]
  [string]$Operation = "upgrade",
  [Parameter(Mandatory = $true)]
  [string]$ArtifactId,
  [ValidateRange(1, 9007199254740991)]
  [UInt64]$IssuedAtUnixMs = 1,
  [ValidateRange(1, 9007199254740991)]
  [UInt64]$DeadlineUnixMs = 2,
  [ValidateRange(1, 86400000)]
  [UInt64]$HealthObserveMs = 30000,
  [string]$RuntimeManifestSha256 = "",
  [ValidateRange(0, 60)]
  [int]$DrainDelaySeconds = 5,
  [ValidateRange(10, 300)]
  [int]$StartupTimeoutSeconds = 60,
  [ValidateRange(30, 300)]
  [int]$StopTimeoutSeconds = 300
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
$AgentUpdateUpdaterProtocolVersion = 6
$updateDeadlineProvided = $PSBoundParameters.ContainsKey('DeadlineUnixMs')

function Assert-UpdateStartDeadline {
  param([UInt64]$Deadline, [bool]$Provided, [bool]$Recovering)
  # Legacy manual invocations did not supply a deadline. A journal recovery
  # must finish restoring its runtime even after the original task expires.
  if ($Provided -and -not $Recovering -and (Get-UnixTimeMilliseconds) -ge $Deadline) {
    throw 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started'
  }
}

# MinFreeBytes is the Agent's independently configured volume safety floor.
# Growth includes temporary copies; it must remain available in addition to the floor.
function Assert-UpdateFreeSpace {
  param([Parameter(Mandatory = $true)][string]$Path, [UInt64]$GrowthBytes)
  if ($GrowthBytes -gt ([UInt64]::MaxValue - $MinFreeBytes)) { throw 'update space arithmetic overflow' }
  $required = [UInt64]($GrowthBytes + $MinFreeBytes)
  if (-not ('FDSecurityUpdateDiskSpace' -as [type])) {
    # Bind the same Windows API in memory. Add-Type starts a compiler whose
    # commit charge is shared with the updater under a constrained Windows Job.
    $assembly = [AppDomain]::CurrentDomain.DefineDynamicAssembly(
      [Reflection.AssemblyName]::new('FDSecurity.UpdateDiskSpace'), [Reflection.Emit.AssemblyBuilderAccess]::Run)
    $module = $assembly.DefineDynamicModule('DiskSpace')
    $type = $module.DefineType('FDSecurityUpdateDiskSpace', 'Public, Abstract, Sealed')
    $outSize = [UInt64].MakeByRefType()
    $method = $type.DefineMethod('GetDiskFreeSpaceExW', 'Public, Static, PinvokeImpl',
      [int], [type[]]@([string], $outSize, $outSize, $outSize))
    $import = [Runtime.InteropServices.DllImportAttribute]
    $fields = [Reflection.FieldInfo[]]@($import.GetField('CharSet'), $import.GetField('ExactSpelling'), $import.GetField('SetLastError'))
    $method.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new(
      $import.GetConstructor([type[]]@([string])), [object[]]@('kernel32.dll'),
      $fields, [object[]]@([Runtime.InteropServices.CharSet]::Unicode, $true, $true)))
    [void]$type.CreateType()
  }
  $directory = [System.IO.Path]::GetFullPath($Path)
  $depth = 0
  while (-not [System.IO.Directory]::Exists($directory)) {
    if (++$depth -gt 64) { throw 'update volume lookup exceeded parent limit' }
    $parent = [System.IO.Path]::GetDirectoryName($directory)
    if (-not $parent -or $parent -eq $directory) { throw 'update volume directory unavailable' }
    $directory = $parent
  }
  [UInt64]$available = 0; [UInt64]$total = 0; [UInt64]$free = 0
  # Use the actual directory, including mounted volumes; the drive-letter root
  # can refer to a different filesystem from the installation/staging path.
  if (-not [FDSecurityUpdateDiskSpace]::GetDiskFreeSpaceExW($directory, [ref]$available, [ref]$total, [ref]$free)) {
    throw (New-Object System.ComponentModel.Win32Exception([Runtime.InteropServices.Marshal]::GetLastWin32Error()))
  }
  if ($available -lt $required) { throw "insufficient disk space: required=$required available=$available" }
}

function Get-SetupInstallerFromPackage {
  param(
    [Parameter(Mandatory = $true)][string]$PackagePath,
    [Parameter(Mandatory = $true)][string]$DestinationDirectory,
    [Parameter(Mandatory = $true)][string]$ExpectedAgentSha256,
    [Parameter(Mandatory = $true)][string]$ExpectedVersion
  )
  Add-Type -AssemblyName System.IO.Compression.FileSystem
  $archive = [System.IO.Compression.ZipFile]::OpenRead($PackagePath)
  try {
    $entries = @{}
    foreach ($entry in @($archive.Entries)) {
      $name = ([string]$entry.FullName).Replace('\\', '/')
      if ($name -match '(^|/)\.\.(/|$)' -or $name.StartsWith('/')) { throw "full installer package contains unsafe entry: $name" }
      if ([string]::IsNullOrWhiteSpace($name) -or $name.EndsWith('/') -or $name.Contains('/')) { continue }
      $key = $name.ToLowerInvariant()
      if ($entries.ContainsKey($key)) { throw "full installer package contains duplicate entry: $name" }
      $entries[$key] = $entry
    }
    $manifestEntry = $entries['setup-ui-manifest.json']
    $setupEntry = $entries['fdsecuritysetup.exe']
    if (-not $manifestEntry -or -not $setupEntry) { throw 'full installer package must contain setup-ui-manifest.json and FDSecuritySetup.exe' }
    if ($manifestEntry.Length -gt 1MB -or $setupEntry.Length -le 0 -or $setupEntry.Length -gt 256MB) {
      throw 'full installer package exceeds bounded manifest or setup size'
    }
    Assert-UpdateFreeSpace -Path $DestinationDirectory -GrowthBytes ([UInt64]$setupEntry.Length)
    $reader = New-Object System.IO.StreamReader($manifestEntry.Open(), [System.Text.UTF8Encoding]::new($false), $true)
    try { $manifest = $reader.ReadToEnd() | ConvertFrom-Json } finally { $reader.Dispose() }
    if ([string]$manifest.version -ne $ExpectedVersion -or ([string]$manifest.agent_binary_sha256).ToLowerInvariant() -ne $ExpectedAgentSha256) {
      throw 'full installer manifest does not match the task-pinned Agent release'
    }
    if ([string]$manifest.upgrade_protocol -ne 'edr.windows.full-installer-upgrade.v1' -or
        -not [bool]$manifest.preserves_existing_identity -or -not [bool]$manifest.preserves_offline_queue -or
        -not [bool]$manifest.preserves_evidence_cache) {
      throw 'full installer package does not declare the required preservation contract'
    }
    $setupHash = ([string]$manifest.setup_exe_sha256).ToLowerInvariant()
    if ($setupHash -notmatch '^[0-9a-f]{64}$') { throw 'full installer manifest setup_exe_sha256 is invalid' }
    $runtimeIdentityProperty = $manifest.PSObject.Properties['runtime_identity_sha256']
    $runtimeIdentityHash = if ($runtimeIdentityProperty) { ([string]$runtimeIdentityProperty.Value).ToLowerInvariant() } else { '' }
    if ((Compare-SemVer $ExpectedVersion '3.2.320') -ge 0 -and $runtimeIdentityHash -notmatch '^[0-9a-f]{64}$') {
      throw 'full installer manifest runtime_identity_sha256 is required for protocol-5 releases'
    }
    $setupPath = Join-Path $DestinationDirectory 'FDSecuritySetup.exe'
    $input = $setupEntry.Open()
    try {
      $output = [System.IO.File]::Open($setupPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
      try { $input.CopyTo($output) } finally { $output.Dispose() }
    } finally { $input.Dispose() }
    if ((Get-Sha256 -Path $setupPath) -ne $setupHash) { throw 'extracted full installer SHA256 does not match its signed companion manifest' }
    return [pscustomobject]@{ SetupPath = $setupPath; RuntimeIdentitySha256 = $runtimeIdentityHash }
  } finally { $archive.Dispose() }
}

function Get-InstallerLogPath {
  param([Parameter(Mandatory=$true)][string]$TaskId, [Parameter(Mandatory=$true)][string]$CommandId)
  $safe = (("$TaskId-$CommandId") -replace '[^A-Za-z0-9._-]', '_')
  if ($safe.Length -gt 120) { $safe = $safe.Substring(0,120) }
  $root = Join-Path ${env:ProgramData} 'FDSecurity\logs'
  New-Item -ItemType Directory -Force -Path $root | Out-Null
  return (Join-Path $root ("agent-update-{0}-installer.log" -f $safe))
}

function Get-InstallerLogEvidence {
  param([Parameter(Mandatory=$true)][string]$Path)
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return [pscustomobject]@{ Status='missing'; Size=0; Sha256=''; Summary='' } }
  $item = Get-Item -LiteralPath $Path -Force
	if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'INSTALL_LOG_UNSAFE_PATH' }
  if ($item.Length -gt 1MB) { return [pscustomobject]@{ Status='too_large'; Size=[UInt64]$item.Length; Sha256=(Get-Sha256 -Path $Path); Summary='installer log exceeded 1 MiB' } }
  $raw = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop
  # Redact complete values before selecting the bounded tail. In particular,
  # whitespace inside quotes or folded header values is still sensitive data.
  $safe = [regex]::Replace($raw, '(?im)^[ \t]*Authorization[ \t]*:[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*', 'Authorization: [REDACTED]')
  $safe = [regex]::Replace($safe, '(?is)-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----', '[PRIVATE_KEY_REDACTED]')
  $secretValuePattern = @'
(?is)["']?\b([a-z0-9_.-]*(?:token|password|passwd|secret|api[_-]?key|private.?key|certificate|thumbprint))["']?[ \t]*[:=][ \t]*(?:"(?:\\.|`.|""|[^"\\`])*(?:"|\z)|'(?:\\.|''|[^'\\])*(?:'|\z)|[^\r\n]*(?:\r?\n[ \t]+[^\r\n]*)*)
'@
  $safe = [regex]::Replace($safe, $secretValuePattern, '$1=[REDACTED]')
  $safe = [regex]::Replace($safe, '(?i)\bBearer[ \t]+[^\s"''<>]+', 'Bearer [REDACTED]')
  $safe = [regex]::Replace($safe, '(?i)\b[a-z][a-z0-9+.-]*://[^\s"''<>]+', '[URL_REDACTED]')
  # Profile paths can contain spaces. A quoted path has an explicit end; an
  # unquoted path conservatively consumes the rest of that diagnostic line.
  $profilePathPattern = @'
(?i)(?:"(?:[a-z]:[\\/](?:Users|Documents and Settings)[\\/]|/(?:Users|home)/)[^"\r\n]*(?:"|$)|'(?:[a-z]:[\\/](?:Users|Documents and Settings)[\\/]|/(?:Users|home)/)[^'\r\n]*(?:'|$)|(?:[a-z]:[\\/](?:Users|Documents and Settings)[\\/]|/(?:Users|home)/)[^\r\n]*)
'@
  $safe = [regex]::Replace($safe, $profilePathPattern, '[USER_PATH_REDACTED]')
  $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
  $bytes = $utf8.GetBytes($safe)
  $offset = [Math]::Max(0, $bytes.Length - 4096)
  # Advance past a partial UTF-8 scalar, including supplementary characters.
  while ($offset -lt $bytes.Length -and ($bytes[$offset] -band 0xC0) -eq 0x80) { $offset++ }
  $tail = $utf8.GetString($bytes, $offset, $bytes.Length - $offset)
  $bytes = $utf8.GetBytes($tail)
  $snapshotPath = "$Path.redacted"
	if (Test-Path -LiteralPath $snapshotPath) {
		$snapshotExisting = Get-Item -LiteralPath $snapshotPath -Force
		if (($snapshotExisting.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $snapshotExisting.PSIsContainer) { throw 'INSTALL_LOG_UNSAFE_PATH' }
	}
  $tmp = Join-Path (Split-Path -Parent $snapshotPath) ('.installer-redacted-' + [Guid]::NewGuid().ToString('N') + '.tmp')
  $handle = [System.IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  try { $handle.Write($bytes, 0, $bytes.Length); $handle.Flush($true) } finally { $handle.Dispose() }
  if (Test-Path -LiteralPath $snapshotPath) { [System.IO.File]::Replace($tmp, $snapshotPath, [NullString]::Value, $true) } else { Move-Item -LiteralPath $tmp -Destination $snapshotPath -Force }
  $snapshot = Get-Item -LiteralPath $snapshotPath -Force
	if (($snapshot.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0 -or $snapshot.PSIsContainer) { throw 'INSTALL_LOG_UNSAFE_PATH' }
  [pscustomobject]@{ Status='ready'; Path=$snapshotPath; Size=[UInt64]$snapshot.Length; OriginalSize=[UInt64]$item.Length; Sha256=(Get-Sha256 -Path $snapshotPath); Summary=$tail }
}

function Get-InstallerEvidenceId {
  param([Parameter(Mandatory=$true)][string]$TaskId, [Parameter(Mandatory=$true)][string]$CommandId)
  $bytes = [System.Text.Encoding]::UTF8.GetBytes("$TaskId`n$CommandId`ninstaller-log-v1")
  $hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
  return 'ev_installer_' + (($hash | ForEach-Object { $_.ToString('x2') }) -join '')
}

function New-InstallerDiagnosticEvidence {
  param([Parameter(Mandatory=$true)][string]$Path, [Parameter(Mandatory=$true)][string]$Status,
        [Parameter(Mandatory=$true)][UInt64]$OriginalSize)
  $snapshotPath = "$Path.redacted"
  $diagnostic = [ordered]@{
    schema = 'edr.agent-upgrade.installer-log-diagnostic.v1'
    status = $Status
    original_size = $OriginalSize
	message = switch ($Status) { 'missing' { 'installer log was not produced' } 'too_large' { 'installer log exceeded the bounded capture limit' } default { 'installer process did not produce a readable log' } }
  } | ConvertTo-Json -Compress
  $existing = Get-Item -LiteralPath $snapshotPath -Force -ErrorAction SilentlyContinue
  if ($existing -and (($existing.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $existing.PSIsContainer)) { throw 'INSTALL_LOG_UNSAFE_PATH' }
  $tmp = Join-Path (Split-Path -Parent $snapshotPath) ('.installer-diagnostic-' + [Guid]::NewGuid().ToString('N') + '.tmp')
  $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes($diagnostic)
  $handle = [System.IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
  try { $handle.Write($bytes, 0, $bytes.Length); $handle.Flush($true) } finally { $handle.Dispose() }
  if ($existing) { [System.IO.File]::Replace($tmp, $snapshotPath, [NullString]::Value, $true) } else { Move-Item -LiteralPath $tmp -Destination $snapshotPath -Force }
  $snapshot = Get-Item -LiteralPath $snapshotPath -Force
	if (($snapshot.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $snapshot.PSIsContainer) { throw 'INSTALL_LOG_UNSAFE_PATH' }
  return [pscustomobject]@{ Path=$snapshotPath; Size=[UInt64]$snapshot.Length; Sha256=(Get-Sha256 -Path $snapshotPath) }
}

function Initialize-InstallerJobType {
  $existing = 'FDSecurity.InstallerJob' -as [type]
  if ($existing) {
    $cached = Get-Variable -Scope Script -Name VerifiedInstallerJobType -ValueOnly -ErrorAction SilentlyContinue
    if ($existing -ne $cached) { throw 'installer_job_type_conflict' }
    return
  }
  # InstallerJob.cs SHA-256: 5fbdbba734c8c254c9c7e21355da0ff303d16a583b985404523cc212b5376769
  $packed = [Convert]::FromBase64String('7TlrbBzncbOP2707SjTvKJJHWZHOkhidXjQtUokluZb4lM/mq7zTy01AL+9W5Jp7u+fdPYq0JOdh2YmTNKmRh9M2bvOA28RACht1azVIAtsB0sawCqWIg6JJAwONjQIJkAZGDTQN5M7Mt3t3pGTZbX7WK918M/PNN9+8vsdyJ+7+I1AAQMXfm28CXATxHIG3fz6Mv9Yt32qFZxKXbroojV+6qbhg+dmq5857RiVbMhzHDbJzZtarOVnLyY5MFbIVt2z2rl+f3B7qmB4FGJcUWPxe/NeR3ldga7ZF6gPYhIQmeN8/iCBbN6yNcVnYDdBo2ShZoAoceYhE6X+jrTf8BKh3KnT4FfkaTt4DsA6bkweFOe/4QfviTWQc6Tua6N7AXA6wfWlj6Nemht1NKu7p9XyvBKFtR0JHN6+WQ/aRXs+03ZKwlWxmXVuvkhtaa+bXD4r2Dh4Sgy/1AHx7A4AE/7dns3wWM6bu2ior5xnZLOdiAMld+3JIJmVfR3g/wI19Orwg8TwpP41pTmqym8L2AYxassVDfrUrLaXlHGLa3qR3ABm5dsTT+pUOrFg5rV+mJpdA+VwSwXlUraZ1/TxqUFP6ei2tyDkU0c6jCpWnb1e1s0TwJLkWBHvWp1Tvg6hbGJZSs8+iF/0t3seIt4546diVDo0mjJ3rxrFZyst57Al1bUmkY5e1VZaQx2Tz85HNPF+7aLo60xqJau9NaU12JL1fRNJaSsutJ4cUnoRgfRBq7ZEiua7zMZLItZKWG2iEyiPUunE5rPWkUNGZXY8Z9lPMIAkexjSbIWxJijlO1Odoj/9s83s1F8tTu7JRF0JpMljXczJ58dNUfBfA4IDIP46BT+PMX8Ef2osVBZIc8h9D3pP46whrpb1PgWFRqqkt6zrlnMp10BSUDGetRc/0yxt26d5fSlGeuGR6RGZ7ROHsQn1JeIrXPaTks3I9z2Tu3rh8loK1t8W7JNUzC1c6EpRZOIflpV5OrK6nHVRPIHP0zuM6URVPkaGqeDpClcKT9DesCl8nr3pGY2lIS7l1Ipzr5TCcsn72EGkj4/Szt1EW4hTEXe19MdgvljfaTm51peGyvsog4Y0mVL4/Uqmd7aF19mKzxxw8uWuX4HVSNWk9Hf1JbzYa1XlFwjll2CNylMphUpJJOdfF2uVcBlvSoLmd2KHskzt3bdlHvcnd/0LjhsMchiMS4QhplzA++wwqzenC1I/VvVfuzXUTr8V7Fnl+hpJAeZN5a9PW5K1F5I0145D/lqO8CaE0UAXTBDcrUSzYp+9EtnHG96RFBkmdJnfykhGcpmLuDGW6aY9iPi8+mRfKajl1jZzKcqurbU+X4IjkhoIyC0pXCUprBYmBSwqGCncOSeFOTPv60kBvX29/X/8tB4CzZiNcxhhvewDg59j+M+GFwLOceZ8kvo1bQhnd2HasANl2ce5tO3osP4JtH9KfQtXbhmx3LooXrtUTXV/tSNCC/Y3UD53iHKC1i/UHt4fHFE1P/O7weNZCWgqPHfrd0ESLc3BaEZ5o0Cv/p6rBJMON8ifUG6CDNkw4rd2naDAhEXxTot5WdYeehJ+gjAYvMT+m/FhNwjeUdsQfVInzQ+aXGV5UCF6SGcLTsgb/hJzGmU/RlKQ2+Bo8pncw1YIUxWMn6PAepspMJUPqJFPtIVVlqjukupnawlQKbmVqR9j3IaYOhNR2pg4hJeEOtRvh92MEDzO8pBH8LXwOYVp6DCPxqvwnCBfU3Qgf1wh/Tnoc4UWGy7EvI6xoX0P4IYaPasR5SCf80zrhL8gEL8T+AuGnGH6e4Z0M5xhWGD4D30D4b8o3ERZYwyjDKYaDDLeqNO/NCsFNjO9k/GW2ZL1C8BzP+K9A8Mts/+tAvryhEPxT9uuT3PuHDB9k+UcY/h3b/xxDm7UJH2/Tn0b4RZlgMUbR2KgTzDLs5/hcUZ5BOMC932V4CQh+j2f5FkJxLXw0e1i9GK4mooalMdr5QuqN2AvhVZOobu3FsGqJ2qH9EFoaWrSfcHULStNegw11akn6JS2akHpd+zV01alXpd/AjXXqZe3h8HpG1MVYTNpWp05pGWlvnXoitlm6OaS+kJWgR7oFpunGCA/HvyLtROokUx+JPykNwi1gCCpzANfMPrCYehRjtVfaB8tMfQF+Ju3D5X1uq6CWlX3SALzE1MPwI/lWaT98fJugtscOS7fCD5j6CPw7DCP127DvRf0oUgPbBXUe1/cBuBBS+6Vx6SBcZuo16ceSBgd5/S3JtCd8As9RBXxVxvPuCTniS/A8HXjw13wv/LMY4U9odJ4LzlO8n/RJxPlH2sbDsRGfdL6mRPwY/Agavbezhs8x7OBZ/p41P9CkR/CJo4DN7xZLrId6NXgN+XqokyQl+CzdPyHH9jxNl0/4qs7ydESzHh2+qdH+Z+h0G9LQ3ySu/MgSGX6gAu8Fct1CEYc/VwgKrwU8xfI/ZdsMnv1vVAFl3IcScECVIAWU826EScwE4TsZnoIdahsYiG8AC36h7Ib74KNSL/KflPcjZ1E/hLk9oA4i55fyGHI+I7cxfhfCB9Rp5JB+C86g5CPwq9gcDLJ8Hvr1AOHj6grW2H8o5+GPQz3/JT8MvbhqijhPO3wQ4Y1wTnoetsFDEsgEsww3wnH4A7gXXPgo+ker86+kacxkG/pJHinwPmVYGcE3xMMqBSKGFSjDiKTDGzFqE9Ct4e1BaoEd3K6Hw9zegJcBalOwJFHbDq8z3QGv0n1U6oKXNRrfDRdjxL8RTnH/e+CJGPVvwdmxOj+89v3mi83vmvh8Ej6z+v2TeeLMUUgDv1XJWA8yVoOMtSBjtqgOwpe9o2ZQtEqLw27NCd43ALdNuOWabd4Og8PDU8cmi/nJozA9MzU8WijM5ifHpmYmBov5qUkoFAdnisemiQWF0eFjM/niqdnBYnEmP3SsOFqA/NQsjx+dKcDQYCE/PDuen8gXYfRkcXRyZHQkJJvUjJ7EtFX8kuvZ1hyMjRTMUs2zgpXevOMHhm2b3p14U7gXf0OGb5WguOCZRjlfhmnPLZm+j5hggWcGNc8xkTa9iuUYAaIzrhuMLluMmr7pLSFiBHhXmasFpp93rMAybOt+5N42aVTM2xdnZ4eM0iJeZcYs0y5Dya1UDKcMyCkDKRp2yyZyEYy7JcMe80wT8iOWX3V9Y842wVxG+wNGZzC0VsUsrlTNO1AHcoZt149wSgD2jHluJeQsiKZoBQjnzWCWLAI/QhwCGIsi6oycZ/y4Ydd4FhB24DwYj8CEY9UyNiQqIjQYOQ7DbqVqYWiPmo7pUaAaXSPmXG1+nhxYK24EluvMmLaxzJjf6A89JTHsmrNszF+jtx5vWCJLYbAUWEsmnCxg3OEUQ/KWkShJTPgECJs6DYUVPzArvcIRTA8USgsmliyjfPeEcaPmlBaQcqtnjACxcdOZDxZg0Lbd0h1H8cJp2EAJi/AJw/MXsC26WGjRDOSE65hOgCvCtGHa9Cy3fJeJhWWDUV4yqlb/vt6ybcMi80LiLepW9Fl2pB2mqqbDFg465RHPsBys2iXLx3CCUa3aVolDC26V0kLYCcvp3ze6XDKrTOYdjKFVnor6Gz1UCm4taBJ1wXJOu3C36blQsE2zirn1F3FuNMDwgloV/LAVARyqWXbZ9EKXj2EiqEjHDT8QRnie60FvKUA47DpLpheIcZHnqL3kWVXsL7pX86DcQE9gl5l3gunAi8I+YhnzjusHVsnnahi1japvlicwdpZvllyn7EMgXFzFqzQToa6wHDETAfpeLWBFWbha1nZHi6DeL0ofPaLU+2GdhiuN6Pq+0bSFYMUa5aEVgYnaFRT7KNCpYMH0BDpmG/iSdJohjZyqhpKEsBwhRommpOhHW05oRbiyI6oatrZVsQJUbtRsbAxvvlbBAqZ+LC635lO+sLLC0ViXU3P3mqWgsVE2WFSgDapgBnmsIa/Cxdbg/37N9Fau2XPCsIIx1ytgFG0z5E1YjlWpVU643iKXC3KM5TUcEexxcgSLHOOArRW2prNkea5DPsFJPrHglGhKDPFwGLf8APNnm9fc77i3sdm/lYQtxKo1DEMtoCbadeiPprxoJs0zUFhwz+AiMRbR6wmz4norTIVJCTllyzNpqazgWp4dva9m0J5IeN4xI2rw9GmMDCLTuOBotTRtIxCwgXUyTHWd9iMkDPhopYoEwPtH8MY7DTm8KR3Cf0fD9hAU8JjdeQ3+EGI78YXcAgdwieF9zcZ/Jngwy/ejOWwNKNFb/87ryZSQwr0ee018Vb+eJG51UEEejXG530JZC3HnbeYgyQr+ApS4/hxkR4AcC6ka2zTLc9xP1t3yvxuJc0293QiX7SqxjQaOcxBfQKrG42r4Bl9FGY/14Zt+z/X0uShrUiz2Xz8WzfMIKY69gi9Usa301+Kd73Q87Lie5H0oR5yVt5DzUM5F3iycQT5lB26+nr6AaYqXE9k8fD35M5wNMcoPY1riajmNfI9rCWPaf33bnLA1YTnUVn6LSmiMiWRFpZbJUnwefOHCxO4P3J1/bHf3QPa7d50GNStJcSWLbwmIpFJ4CY/HsrIUb23TE+l4JpFaF09lMql16bisZTSQ0gdSvxcDKZ4+gFd0OZOh8a0qSIghiCOTUF3OxDVdTm1P5XRQW+lRdSm1CUG6B+/96R6cMokjcG5dShCSiT97/weOdw+88oisybLWKms4Y1LWErLWLWstipZqw98GWdOxySZAlVsTbZm2BL4hZNpS61o1UDIJ5GFHJt6WyiSSEGNsUyLDptIsyOB+HJkENDKRoScNSbk1fVMmIycyrW2p7W2pHI5IZBIajWtLYFBa0F5yU2pF59PxVi2rSOgUchP4kzEKchKRuJKD1rgU/iFkM/21rCh3nvCM6mTTfQf3b/eML8Wl8IVGvfrLUdsa+ksHG/jfRt/1rvF8/WAzNTvseiO2PUF3NX5NMU2+1dHzZg/qaIN3n9/xkTiIGfEVdRWfstp3DX707fDkEYALTd8vL8j0Qeg4nnazCEdhBrE8TMEk0nmEY+KrK3xH/dWVa31tPNz0XXftZ9kRnvk47hUe0F8raL/I8y7kcv92HlXEXoN3FZt3t/Bc4+cp9ef8V5VCeMI4MH8NTc+xTF/93wDughgD2MN/qYjkR/hkKrGe6qp5shyzeJPs8XDvbMj0QW/TD+MIm1CebBD7rMM74mR4UgNqGkGr8c0Xd1+xG6/gyPxVu+edvGf34l5p83eCHNs8jn3zLDXMp9sK65jHkycI7b2H558K+VY4f2S/8zvbMcDxmOa9vYxjSyi9NiprY3IrjxlECR8lK6jPxtmybzvu3ecdPH3i29I/HHw3FP8fn/8B')
  $hash = [Security.Cryptography.SHA256]::Create()
  try { $actual = [BitConverter]::ToString($hash.ComputeHash($packed)).Replace('-', '').ToLowerInvariant() }
  finally { $hash.Dispose() }
  if ($actual -cne '2b6c8cd3fd4238815a8070db980c5f5e89fa9ab687b38e920aae5ca61f4d2716') { throw 'installer_job_image_digest_mismatch' }
  $image = [byte[]]::new(9216)
  $inputStream = [IO.MemoryStream]::new($packed, $false)
  try {
    $inflater = [IO.Compression.DeflateStream]::new($inputStream, [IO.Compression.CompressionMode]::Decompress)
    try {
      $offset = 0
      while ($offset -lt $image.Length) {
        $read = $inflater.Read($image, $offset, $image.Length - $offset)
        if ($read -eq 0) { throw 'installer_job_image_length_mismatch' }
        $offset += $read
      }
      if ($inflater.ReadByte() -ne -1) { throw 'installer_job_image_length_mismatch' }
    } finally { $inflater.Dispose() }
  } finally { $inputStream.Dispose() }
  $type = [Reflection.Assembly]::Load($image).GetType('FDSecurity.InstallerJob', $true)
  if (('FDSecurity.InstallerJob' -as [type]) -ne $type) { throw 'installer_job_type_conflict' }
  $script:VerifiedInstallerJobType = $type
}

function Get-InstallerUptimeMilliseconds {
  Initialize-InstallerJobType
  return [FDSecurity.InstallerJob]::GetTickCount64()
}

function Test-InstallerOwnerBeforeBoot {
  param($RecordedUptime, [UInt64]$CurrentUptime)
  if ($null -eq $RecordedUptime) { return $false }
  if ($RecordedUptime.GetType().FullName -notin @('System.Int32','System.Int64','System.UInt32','System.UInt64') -or $RecordedUptime -lt 0) {
    throw 'INSTALL_OWNER_GENERATION_INVALID'
  }
  # A strict monotonic counter decrease is sufficient evidence of a reboot.
  # UTC/LastBootUpTime can move with wall-clock corrections and prove nothing.
  # A later boot with an already larger uptime remains conservatively blocked.
  return $CurrentUptime -lt [UInt64]$RecordedUptime
}

function Confirm-FullInstallerQuiesced {
  # This is the mandatory barrier before touching runtime files or SCM/task.
  # A missing job name is insufficient: Windows can remove the name while
  # process references still exist. Only a live zero count, its durable receipt,
  # or an intervening OS boot proves this installation cannot keep writing.
  if ($journal['installer_quiesced'] -isnot [bool]) { throw 'INSTALL_OWNER_RECEIPT_INVALID' }
  $name = [string]$journal['installer_job_name']
  if ($name -and $name -cnotmatch '^Global\\FDSecurity\.Installer\.[0-9a-f]{32}$') { throw 'INSTALL_OWNER_IDENTITY_INVALID' }
  if ($journal['installer_quiesced']) {
    if (-not $name) { throw 'INSTALL_OWNER_RECEIPT_UNBOUND' }
    return
  }
  if ($fullInstallerLegacyWaitCompleted) { return }
  $recoveredOwner = $null
  try {
    $owner = $fullInstallerOwner
    if ($owner -and $owner.Name -cne $name) { throw 'INSTALL_OWNER_IDENTITY_MISMATCH' }
    if (-not $owner -and $name) {
      Initialize-InstallerJobType
      $recoveredOwner = [FDSecurity.InstallerJob]::Open($name)
      $owner = $recoveredOwner
    }
    if ($owner) { $owner.StopAndDrain(30000) }
    else {
      $uptime = Get-InstallerUptimeMilliseconds
      if (-not (Test-InstallerOwnerBeforeBoot -RecordedUptime $journal['installer_owner_uptime_ms'] -CurrentUptime $uptime)) {
        # Old journals have no monotonic generation. Checkpoint the uncertainty
        # now so the existing AtStartup task can prove a later reboot. Updating
        # this checkpoint never launches another installer or blesses absence.
        if ($null -eq $journal['installer_owner_uptime_ms']) {
          $journal['installer_owner_uptime_ms'] = $uptime
          Write-AtomicJson -Path $journalPath -Value $journal
        }
        throw 'INSTALL_WRITERS_UNCONFIRMED|restart_windows_then_resume_update'
      }
    }
    if ($name) {
      $journal['installer_quiesced'] = $true
      Write-AtomicJson -Path $journalPath -Value $journal
    }
  } finally { if ($recoveredOwner) { $recoveredOwner.Dispose() } }
}

function Save-FullInstallerFailureLog {
  # Called only after the writer barrier. Diagnostic I/O must not prevent a
  # safe rollback or replace its first cause when the installer timed out.
  try {
    $path = Get-InstallerLogPath -TaskId $TaskId -CommandId $CommandId
    $evidence = Get-InstallerLogEvidence -Path $path
    $status = $evidence.Status
    [UInt64]$originalSize = if ($status -eq 'ready') { $evidence.OriginalSize } else { $evidence.Size }
    if ($status -ne 'ready') { $evidence = New-InstallerDiagnosticEvidence -Path $path -Status $status -OriginalSize $originalSize }
    $id = Get-InstallerEvidenceId -TaskId $TaskId -CommandId $CommandId
    $key = "evidence/$id/$($evidence.Sha256).log"
    $report['installer_log_sha256'] = $evidence.Sha256
    $report['installer_log_size'] = $evidence.Size
    $report['installer_log_original_size'] = $originalSize
    $report['installer_log_status'] = $status
    $report['installer_log_evidence_id'] = $id
    $report['installer_log_storage_key'] = $key
    $journal['installer_log_file'] = Split-Path -Leaf $evidence.Path
    $journal['installer_log_sha256'] = $evidence.Sha256
    $journal['installer_log_size'] = [UInt64]$evidence.Size
    $journal['installer_log_original_size'] = $originalSize
    $journal['installer_log_evidence_id'] = $id
    $journal['installer_log_storage_key'] = $key
    $journal['installer_evidence_status'] = 'pending_upload'
    Write-AtomicJson -Path $journalPath -Value $journal
  } catch {
    $report['installer_log_status'] = 'collection_failed'
    Write-Warning ('installer failure log collection failed: ' + $_.Exception.GetType().Name)
  }
}

function Invoke-FullInstallerUpgrade {
  param([Parameter(Mandatory = $true)][string]$SetupPath,
        [Parameter(Mandatory = $true)][string]$Mode,
        [Parameter(Mandatory = $true)][string]$RuntimeBackupPath)
  if (-not (Test-Path -LiteralPath (Join-Path $InstallDir 'agent.toml') -PathType Leaf)) {
    throw 'existing protected agent.toml is required for a full installer upgrade'
  }
  if ($Mode -notin @('service','scheduled_task')) { throw "full installer upgrade cannot preserve unsupported deployment mode: $Mode" }
  $runtimeTask = if ($Mode -eq 'service') { 'windowsservice' } else { 'windowsautorun' }
  $logPath = Get-InstallerLogPath -TaskId $TaskId -CommandId $CommandId
  $arguments = @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-','/CLOSEAPPLICATIONS',
    (('/TASKS="{0}"' -f $runtimeTask)),
    ('/EDR_MIN_FREE_BYTES=' + $MinFreeBytes.ToString([Globalization.CultureInfo]::InvariantCulture)),
    '/EDR_KEEP_OFFLINE_QUEUE=1','/EDR_KEEP_EVIDENCE_CACHE=1',("/LOG=`"$logPath`""))
  $uninstallerExe = Join-Path $InstallDir 'unins000.exe'
  $uninstallerData = Join-Path $InstallDir 'unins000.dat'
  $hasUninstallerExe = Test-Path -LiteralPath $uninstallerExe -PathType Leaf
  $hasUninstallerData = Test-Path -LiteralPath $uninstallerData -PathType Leaf
  $baselineMode = 'upgrade_existing'
  if ($hasUninstallerExe -xor $hasUninstallerData) {
    throw 'INSTALL_BASELINE_CORRUPT|Inno uninstaller files are incomplete'
  }
  if ($hasUninstallerExe) {
    $arguments += '/EDR_UPGRADE_EXISTING=1'
  } else {
    foreach ($required in @('FDSensor.exe','agent.toml')) {
      if (-not (Test-Path -LiteralPath (Join-Path $RuntimeBackupPath $required) -PathType Leaf)) {
        throw "INSTALL_REPAIR_BACKUP_INCOMPLETE|missing=$required"
      }
    }
    $baselineMode = 'repair_baseline'
    $arguments += '/EDR_REPAIR_BASELINE=1'
    $arguments += ("/EDR_REPAIR_BACKUP_DIR=`"$RuntimeBackupPath`"")
  }
  # The signed deadline supplies the execution budget; manual legacy callers
  # retain the former recovery wait's 300 second bound. Recovery has a separate
  # drain bound and must not abandon restoration because this budget expired.
  [long]$budget = 300000
  if ($updateDeadlineProvided) { $budget = [long]$DeadlineUnixMs - [long](Get-UnixTimeMilliseconds) }
  if ($budget -le 0) { throw 'INSTALL_TIMEOUT|installer_not_started' }
  try { $fullInstallerOwner.Launch($SetupPath, ($arguments -join ' '), $InstallDir) }
  catch {
    $diagnostic = New-InstallerDiagnosticEvidence -Path $logPath -Status 'start_failed' -OriginalSize 0
    $cause = $_.Exception.GetBaseException()
    $nativeCode = if ($cause -is [ComponentModel.Win32Exception]) { $cause.NativeErrorCode } else { -1 }
    throw "INSTALL_START_FAILED|native_error=$nativeCode|installer_exit_code=-1|log_sha256=$($diagnostic.Sha256)|log_size=$($diagnostic.Size)|original_size=0"
  }
  if (-not $fullInstallerOwner.WaitForEmpty($budget)) {
    # The catch path passes the same mandatory quiescence barrier as every
    # other installer failure. Never restore while termination is in flight.
    throw 'INSTALL_TIMEOUT|execution_deadline_exceeded'
  }
  $process = [pscustomobject]@{ ExitCode=$fullInstallerOwner.ExitCode() }
  Confirm-FullInstallerQuiesced
  $evidence = Get-InstallerLogEvidence -Path $logPath
  if ($evidence.Status -eq 'missing') {
    $diagnostic = New-InstallerDiagnosticEvidence -Path $logPath -Status 'missing' -OriginalSize 0
    throw "INSTALL_LOG_UNAVAILABLE|installer_exit_code=$($process.ExitCode)|log_sha256=$($diagnostic.Sha256)|log_size=$($diagnostic.Size)|original_size=0"
  }
  if ($evidence.Status -eq 'too_large') {
    $diagnostic = New-InstallerDiagnosticEvidence -Path $logPath -Status 'too_large' -OriginalSize $evidence.Size
    throw "INSTALL_LOG_TOO_LARGE|installer_exit_code=$($process.ExitCode)|log_sha256=$($diagnostic.Sha256)|log_size=$($diagnostic.Size)|original_size=$($evidence.Size)"
  }
  if ($process.ExitCode -ne 0) {
    $code = if ($process.ExitCode -eq 7 -and $evidence.Summary -match '(?i)EDR: (?:/EDR_UPGRADE_EXISTING requires|baseline repair)') { 'INSTALL_BASELINE_UNSUPPORTED' } else { 'INSTALL_EXIT_NONZERO' }
    # Keep exception text machine-readable and deliberately free of paths/log content.
    throw "$code|installer_exit_code=$($process.ExitCode)|log_sha256=$($evidence.Sha256)|log_size=$($evidence.Size)"
  }
  if (-not (Test-Path -LiteralPath $uninstallerExe -PathType Leaf) -or
      -not (Test-Path -LiteralPath $uninstallerData -PathType Leaf)) {
    throw "INSTALL_BASELINE_REPAIR_INCOMPLETE|installer_exit_code=$($process.ExitCode)|log_sha256=$($evidence.Sha256)|log_size=$($evidence.Size)"
  }
  return [pscustomobject]@{ ExitCode=$process.ExitCode; LogPath=$logPath; Evidence=$evidence; ErrorCode=''; BaselineMode=$baselineMode; EvidenceId=(Get-InstallerEvidenceId -TaskId $TaskId -CommandId $CommandId); StorageKey=("evidence/{0}/{1}.log" -f (Get-InstallerEvidenceId -TaskId $TaskId -CommandId $CommandId), $evidence.Sha256) }
}

function Invoke-FullInstallerRuntimeMirror {
  param(
    [Parameter(Mandatory = $true)][string]$Source,
    [Parameter(Mandatory = $true)][string]$Destination,
    [Parameter(Mandatory = $true)][string]$Stage
  )
  New-Item -ItemType Directory -Force -Path $Destination | Out-Null
  $mutableDirectories = @('certs','queue','evidence','state','logs','diagnostics','forensic','isolation','upload_outbox','edr_config')
  if ($Stage -eq 'backup') {
    # Count only the runtime tree mirrored below; mutable evidence is excluded.
    [UInt64]$runtimeBytes = 0
    $pendingDirectories = New-Object 'System.Collections.Generic.Stack[string]'
    $pendingDirectories.Push($Source)
    while ($pendingDirectories.Count -gt 0) {
      $directory = $pendingDirectories.Pop()
      foreach ($entry in Get-ChildItem -LiteralPath $directory -Force -ErrorAction Stop) {
        if ($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) { continue }
        if ($entry.PSIsContainer) {
          if ($mutableDirectories -notcontains $entry.Name) { $pendingDirectories.Push($entry.FullName) }
        } elseif ($entry.Name -ne 'agent.toml' -and $entry.Extension -ne '.pid') {
          if ([UInt64]$entry.Length -gt ([UInt64]::MaxValue - $runtimeBytes)) { throw 'runtime backup size overflow' }
          $runtimeBytes += [UInt64]$entry.Length
        }
      }
    }
    # Preserve room for the backup and the installer's replacement work.
    if ($runtimeBytes -gt [UInt64]::MaxValue / 2) { throw 'runtime backup peak overflow' }
    Assert-UpdateFreeSpace -Path $Destination -GrowthBytes ($runtimeBytes * 2)
  }
  $arguments = @($Source, $Destination, '/MIR', '/XJ', '/R:2', '/W:1', '/NFL', '/NDL', '/NJH', '/NJS', '/NP', '/XD') +
    $mutableDirectories + @('/XF', 'agent.toml', '*.pid')
  & robocopy.exe @arguments | Out-Null
  $code = $LASTEXITCODE
  if ($code -ge 8) { throw "$Stage runtime mirror failed with robocopy exit code $code" }
}

function Get-Sha256 {
  param([Parameter(Mandatory = $true)][string]$Path)
  return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Test-SupportedNativeRuntimeComponent {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string[]]$RequiredRootComponents
  )
  if ($Name -ceq 'collector/forensic_collector_builtin.exe') {
    return $true
  }
  $normalized = $Name.Replace('\', '/')
  return $normalized -match '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?:\.dll|\.exe)$' -and
    [System.IO.Path]::GetFileName($normalized) -eq $normalized -and
    ($normalized -in $RequiredRootComponents -or [System.IO.Path]::GetExtension($normalized) -ieq '.dll')
}

function Assert-InstalledRuntimeIdentity {
  param(
    [Parameter(Mandatory = $true)][string]$InstallDirectory,
    [Parameter(Mandatory = $true)][string]$ExpectedIdentitySha256
  )
  $manifestPath = Join-Path $InstallDirectory 'native-package-integrity.json'
  if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf) -or
      (Get-Sha256 -Path $manifestPath) -ne $ExpectedIdentitySha256.ToLowerInvariant()) {
    throw 'full installer completed but installed Runtime component identity does not match the task-pinned release'
  }
  $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
  if ([string]$manifest.schema -ne 'edr.windows.native-package-integrity.v1') {
    throw 'installed Runtime component identity schema is invalid'
  }
  $files = @($manifest.files)
  $requiredRoot = @('FDSecurityInstallerWorker.exe','uninstall.exe')
  $required = $requiredRoot
  if ($files.Count -lt $required.Count -or $files.Count -gt 64) {
    throw 'installed Runtime component identity file count is invalid'
  }
  $seen = @{}
  foreach ($componentSpec in $files) {
    $component = [string]$componentSpec.name
    $hash = ([string]$componentSpec.sha256).ToLowerInvariant()
    if (-not (Test-SupportedNativeRuntimeComponent -Name $component -RequiredRootComponents $requiredRoot) -or
        $hash -notmatch '^[0-9a-f]{64}$') {
      throw "installed Runtime component identity entry is invalid: $component"
    }
    $key = $component.ToLowerInvariant()
    if ($seen.ContainsKey($key)) { throw "installed Runtime component identity contains a duplicate: $component" }
    $seen[$key] = $true
    $path = Join-Path $InstallDirectory $component
    if (-not (Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Sha256 -Path $path) -ne $hash) {
      throw "installed Runtime component hash mismatch: $component"
    }
  }
  foreach ($component in $required) {
    if (-not $seen.ContainsKey($component.ToLowerInvariant())) {
      throw "installed Runtime component identity is missing required component: $component"
    }
  }
}

function Assert-RollbackRuntimeIdentity {
  param([string]$Directory, [hashtable]$Journal)
  if ([string]$Journal['previous_sha256'] -notmatch '^[0-9a-f]{64}$' -or
      [string]$Journal['previous_runtime_identity_sha256'] -notmatch '^[0-9a-f]{64}$') {
    throw 'full installer rollback requires the pre-update Agent and component manifest digests'
  }
  if ((Get-Sha256 -Path (Join-Path $Directory 'FDSensor.exe')) -ne $Journal.previous_sha256) {
    throw 'full installer rollback Agent hash differs from the pre-update Agent'
  }
  Assert-InstalledRuntimeIdentity -InstallDirectory $Directory -ExpectedIdentitySha256 $Journal.previous_runtime_identity_sha256
}

function Convert-SemVer {
  param([Parameter(Mandatory = $true)][string]$Version)
  if ($Version -notmatch '^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$') {
    throw "invalid semantic version: $Version"
  }
  return [pscustomobject]@{ Major=[UInt64]$Matches[1]; Minor=[UInt64]$Matches[2]; Patch=[UInt64]$Matches[3]; Pre=[string]$Matches[4] }
}

function Compare-SemVer {
  param([string]$Left, [string]$Right)
  $a = Convert-SemVer $Left; $b = Convert-SemVer $Right
  foreach ($field in @('Major','Minor','Patch')) {
    if ($a.$field -lt $b.$field) { return -1 }
    if ($a.$field -gt $b.$field) { return 1 }
  }
  if ([string]::IsNullOrEmpty($a.Pre) -and -not [string]::IsNullOrEmpty($b.Pre)) { return 1 }
  if (-not [string]::IsNullOrEmpty($a.Pre) -and [string]::IsNullOrEmpty($b.Pre)) { return -1 }
  return [string]::CompareOrdinal($a.Pre, $b.Pre)
}

function Normalize-ProductVersion {
  param([Parameter(Mandatory = $true)][string]$Version)
  $value = ($Version -split '[ +]')[0].Trim()
  if ($value -match '^((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))(?:\.0)?$') {
    return [string]$Matches[1]
  }
  throw "invalid Windows ProductVersion: $Version"
}

function Get-VersionIdentity {
  param([Parameter(Mandatory = $true)][string]$Path)
  $info = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($Path)
  $version = [string]$info.ProductVersion
  if ($version) { $version = Normalize-ProductVersion $version }
  return [pscustomobject]@{ InternalName=[string]$info.InternalName; ProductVersion=$version }
}

function Assert-AuthenticodePublisher {
  param([string]$Path, [string]$Thumbprint, [string]$Subject, [string]$SubjectDerSha256 = "")
  if ($SubjectDerSha256 -and $SubjectDerSha256 -cnotmatch '\A[0-9A-Fa-f]{64}\z') {
    throw 'publisher subject DER SHA-256 must contain 64 hexadecimal characters'
  }
  if ($Thumbprint -eq 'SHA256_ONLY_UNSIGNED') {
    if ($Subject -ne 'Unsigned release; SHA-256 integrity only' -or $SubjectDerSha256) {
      throw "unsigned release publisher marker is inconsistent"
    }
    Write-Warning "Agent candidate is unsigned; accepting the already verified task-pinned SHA-256 because the platform explicitly published this release in optional-signing mode."
    return
  }
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  if ($signature.Status -ne [System.Management.Automation.SignatureStatus]::Valid -or -not $signature.SignerCertificate) {
    throw "candidate Authenticode signature is not Valid: $($signature.Status) $($signature.StatusMessage)"
  }
  $actualThumbprint = ($signature.SignerCertificate.Thumbprint -replace '\s','').ToUpperInvariant()
  $expectedThumbprint = ($Thumbprint -replace '\s','').ToUpperInvariant()
  if ($actualThumbprint -ne $expectedThumbprint) { throw "candidate publisher thumbprint is not trusted" }
  if ($SubjectDerSha256) {
    # The platform binds the verified CMS signer's original ASN.1 subject bytes.
    # Display names vary across Go and Windows; never fall back to display text
    # after a supplied identity digest fails. Signature and thumbprint checks
    # above remain mandatory for both raw Agent and full Setup candidates.
    [byte[]]$subjectDer = $signature.SignerCertificate.SubjectName.RawData
    if (-not $subjectDer -or $subjectDer.Length -eq 0) { throw 'candidate publisher subject DER is unavailable' }
    $hasher = [Security.Cryptography.SHA256]::Create()
    try { $actualSubjectHash = ([BitConverter]::ToString($hasher.ComputeHash($subjectDer))).Replace('-', '').ToLowerInvariant() }
    finally { $hasher.Dispose() }
    if ($actualSubjectHash -cne $SubjectDerSha256.ToLowerInvariant()) { throw 'candidate publisher subject DER SHA-256 is not trusted' }
  } elseif ($signature.SignerCertificate.Subject -ne $Subject) {
    # Older producers and manual invocations retain their original contract.
    throw "candidate publisher subject is not trusted"
  }
}

function Write-AtomicJson {
  param([string]$Path, [object]$Value)
  $Path = [System.IO.Path]::GetFullPath($Path)
  $directory = Split-Path -Parent $Path
  New-Item -ItemType Directory -Path $directory -Force | Out-Null
  $temporary = "$Path.tmp-$PID"
  [System.IO.File]::WriteAllText([System.IO.Path]::GetFullPath($temporary),
    ($Value | ConvertTo-Json -Depth 10), (New-Object System.Text.UTF8Encoding($false)))
  # Move-Item -Force can delete the old journal before a locked source fails
  # to move. Keep the previous state until the replacement actually succeeds.
  # File inspection can briefly deny delete sharing; retry only that error.
  # Six attempts add at most 750ms of backoff, then preserve the temp and fail.
  for ($attempt = 0; $attempt -lt 6; $attempt++) {
    try {
      if ([System.IO.File]::Exists($Path)) {
        [System.IO.File]::Replace($temporary, $Path, [NullString]::Value)
      } else {
        [System.IO.File]::Move($temporary, $Path)
      }
      return
    } catch {
      $cause = $_.Exception
      while ($cause.InnerException) { $cause = $cause.InnerException }
      if ($cause -isnot [System.IO.IOException] -or
          ($cause.HResult -band 0xffff) -ne 32 -or $attempt -eq 5) { throw }
      Start-Sleep -Milliseconds ([int][Math]::Min(200, 50 * [Math]::Pow(2, $attempt)))
    }
  }
}

function Get-PeMachine {
  param([Parameter(Mandatory = $true)][string]$Path)

  $stream = [System.IO.File]::Open($Path, [System.IO.FileMode]::Open,
    [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
  try {
    $reader = New-Object System.IO.BinaryReader($stream)
    if ($reader.ReadUInt16() -ne 0x5A4D) {
      throw "staged binary is not a PE file"
    }
    $stream.Position = 0x3C
    $peOffset = $reader.ReadInt32()
    if ($peOffset -lt 0x40 -or $peOffset -gt ($stream.Length - 6)) {
      throw "staged binary has an invalid PE header offset"
    }
    $stream.Position = $peOffset
    if ($reader.ReadUInt32() -ne 0x00004550) {
      throw "staged binary has an invalid PE signature"
    }
    return $reader.ReadUInt16()
  } finally {
    $stream.Dispose()
  }
}

function Get-RuntimeUpdatePlan {
  param(
    [Parameter(Mandatory = $true)][string]$StagedBinaryPath,
    [Parameter(Mandatory = $true)][string]$InstallDirectory,
    [string]$ManifestPath,
    [Parameter(Mandatory = $true)][string]$Version,
    [Parameter(Mandatory = $true)][string]$Timestamp
  )

  if ([string]::IsNullOrWhiteSpace($ManifestPath)) {
    return @()
  }

  $stagingDirectory = Split-Path -Parent $StagedBinaryPath
  $resolvedManifest = if ([System.IO.Path]::IsPathRooted($ManifestPath)) {
    [System.IO.Path]::GetFullPath($ManifestPath)
  } else {
    [System.IO.Path]::GetFullPath((Join-Path $stagingDirectory $ManifestPath))
  }
  if (-not (Test-Path -LiteralPath $resolvedManifest -PathType Leaf)) {
    throw "runtime manifest not found: $resolvedManifest"
  }

  $manifestDirectory = Split-Path -Parent $resolvedManifest
  $files = @()
  $sourceRoot = $manifestDirectory
  if ([string]::Equals([System.IO.Path]::GetExtension($resolvedManifest), '.zip', [StringComparison]::OrdinalIgnoreCase)) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [System.IO.Compression.ZipFile]::OpenRead($resolvedManifest)
    try {
      $entries = @{}
      foreach ($entry in @($archive.Entries)) {
        $name = ([string]$entry.FullName).Replace('\\', '/')
        if ($name -match '(^|/)\.\.(/|$)' -or $name.StartsWith('/')) {
          throw "runtime package contains unsafe entry: $name"
        }
        # A Headless base package can contain optional rules and third-party
        # directories. Only root lifecycle components and the fixed native
        # forensic fallback path can enter the transactional runtime plan.
        $isBuiltinCollector = $name -ceq 'collector/forensic_collector_builtin.exe'
        if ([string]::IsNullOrWhiteSpace($name) -or $name.EndsWith('/') -or
            ($name.Contains('/') -and -not $isBuiltinCollector)) {
          continue
        }
        $key = $name.ToLowerInvariant()
        if ($entries.ContainsKey($key)) { throw "runtime package contains duplicate entry: $name" }
        $entries[$key] = $entry
      }
      $integrityEntry = $entries['native-package-integrity.json']
      if (-not $integrityEntry) { throw 'runtime package is missing native-package-integrity.json' }
      $reader = New-Object System.IO.StreamReader($integrityEntry.Open(), [System.Text.UTF8Encoding]::new($false), $true)
      try {
        $integrityText = $reader.ReadToEnd()
        $integrity = $integrityText | ConvertFrom-Json
      } finally { $reader.Dispose() }
      if ([string]$integrity.schema -ne 'edr.windows.native-package-integrity.v1') {
        throw "unsupported runtime package integrity schema: $($integrity.schema)"
      }
      $files = @($integrity.files)
      $requiredRoot = @('FDSecurityInstallerWorker.exe','uninstall.exe')
      $required = $requiredRoot
      if ($files.Count -lt $required.Count -or $files.Count -gt 64) {
        throw 'runtime package integrity manifest must contain the native uninstall chain and at most 61 app-local DLLs or the fixed forensic fallback'
      }
      [UInt64]$expandedBytes = 0
      foreach ($componentSpec in $files) {
        $entry = $entries[([string]$componentSpec.name).ToLowerInvariant()]
        if (-not $entry -or $entry.Length -le 0 -or $entry.Length -gt 256MB) { throw 'runtime package component size is invalid' }
        $expandedBytes += [UInt64]$entry.Length
      }
      Assert-UpdateFreeSpace -Path $manifestDirectory -GrowthBytes ($expandedBytes + 1MB)
      $sourceRoot = Join-Path $manifestDirectory 'runtime-components'
      New-Item -ItemType Directory -Force -Path $sourceRoot | Out-Null
      $declared = @{}
      foreach ($componentSpec in $files) {
        $component = [string]$componentSpec.name
        if (-not (Test-SupportedNativeRuntimeComponent -Name $component -RequiredRootComponents $requiredRoot)) {
          throw "runtime package integrity manifest contains an unsupported component: $component"
        }
        $componentKey = $component.ToLowerInvariant()
        if ($declared.ContainsKey($componentKey)) { throw "runtime package integrity manifest contains a duplicate component: $component" }
        $declared[$componentKey] = $true
        $entry = $entries[$componentKey]
        if (-not $entry -or $entry.Length -le 0 -or $entry.Length -gt (256MB)) {
          throw "runtime package component is missing or invalid: $component"
        }
        $destination = Join-Path $sourceRoot $component
        New-Item -ItemType Directory -Force -Path (Split-Path -Parent $destination) | Out-Null
        $input = $entry.Open()
        try {
          $output = [System.IO.File]::Open($destination, [System.IO.FileMode]::Create, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
          try { $input.CopyTo($output) } finally { $output.Dispose() }
        } finally { $input.Dispose() }
      }
      # The lifecycle capability gate validates these helpers against the
      # installed copy of native-package-integrity.json.  Replacing helpers
      # without replacing the manifest creates a mixed runtime that reports
      # degraded even though every downloaded byte was valid.  The archive
      # itself is task-pinned by SHA-256, so preserve the exact archive bytes
      # as a fourth transactional runtime component.
      $integrityDestination = Join-Path $sourceRoot 'native-package-integrity.json'
      $integrityInput = $integrityEntry.Open()
      try {
        $integrityOutput = [System.IO.File]::Open($integrityDestination, [System.IO.FileMode]::Create,
          [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
        try { $integrityInput.CopyTo($integrityOutput) } finally { $integrityOutput.Dispose() }
      } finally { $integrityInput.Dispose() }
      $files += [pscustomobject]@{
        name = 'native-package-integrity.json'
        sha256 = (Get-Sha256 -Path $integrityDestination)
      }
    } finally {
      $archive.Dispose()
    }
  } else {
    $manifest = Get-Content -LiteralPath $resolvedManifest -Raw | ConvertFrom-Json
    if ([int]$manifest.schema_version -ne 1) {
      throw "unsupported runtime manifest schema_version: $($manifest.schema_version)"
    }
    $files = @($manifest.files)
  }
  if ($files.Count -lt 1 -or $files.Count -gt 64) {
    throw "runtime manifest must contain between 1 and 64 files"
  }

  $seen = @{}
  $plan = @()
  foreach ($entry in $files) {
    $name = [string]$entry.name
    $hash = ([string]$entry.sha256).ToLowerInvariant()
    $isBuiltinCollector = $name -ceq 'collector/forensic_collector_builtin.exe'
    if ((-not $isBuiltinCollector) -and
        ($name -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}(?:\.dll|\.exe|\.ps1|\.json)$' -or
         [System.IO.Path]::GetFileName($name) -ne $name)) {
      throw "invalid runtime component name in manifest: $name"
    }
    if ([System.IO.Path]::GetExtension($name) -ieq '.json' -and $name -ine 'native-package-integrity.json') {
      throw "runtime manifest may only replace the native package integrity JSON: $name"
    }
    $key = $name.ToLowerInvariant()
    if ($seen.ContainsKey($key)) {
      throw "duplicate runtime component in manifest: $name"
    }
    $seen[$key] = $true
    if ($hash -notmatch '^[0-9a-f]{64}$') {
      throw "invalid SHA256 for runtime component: $name"
    }

    $sourcePath = [System.IO.Path]::GetFullPath((Join-Path $sourceRoot $name))
    if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) {
      throw "staged runtime component not found: $sourcePath"
    }
    $actualHash = Get-Sha256 -Path $sourcePath
    if ($actualHash -ne $hash) {
      throw "staged runtime component hash mismatch: name=$name expected=$hash actual=$actualHash"
    }

    $targetPath = Join-Path $InstallDirectory $name
    $plan += [pscustomobject]@{
      Name = $name
      ExpectedSha256 = $hash
      SourcePath = $sourcePath
      TargetPath = $targetPath
      CandidatePath = "$targetPath.candidate-$Version"
      BackupPath = "$targetPath.rollback-$Version-$Timestamp"
      FailedPath = "$targetPath.failed-$Version-$Timestamp"
      TargetExisted = (Test-Path -LiteralPath $targetPath -PathType Leaf)
      Committed = $false
      Status = "validated"
    }
  }
  if ([string]::Equals([System.IO.Path]::GetExtension($resolvedManifest), '.zip', [StringComparison]::OrdinalIgnoreCase)) {
    foreach ($required in @('FDSecurityInstallerWorker.exe','uninstall.exe','native-package-integrity.json')) {
      if (-not $seen.ContainsKey($required.ToLowerInvariant())) {
        throw "runtime package integrity manifest is missing required component: $required"
      }
    }
  }
  return $plan
}

function Invoke-PruneOldRollbackSnapshots {
  param(
    [Parameter(Mandatory = $true)][string]$InstallDirectory,
    [int]$KeepRollbackSnapshots = 2,
    [int]$KeepFailedSnapshots = 1,
    [string[]]$PreserveTags = @()
  )
  try {
    if (-not $InstallDirectory -or -not (Test-Path -LiteralPath $InstallDirectory -PathType Container)) {
      return
    }
    $preserve = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($tag in @($PreserveTags)) {
      if (-not [string]::IsNullOrWhiteSpace($tag)) { [void]$preserve.Add($tag.Trim()) }
    }
    $dirs = New-Object System.Collections.Generic.List[string]
    [void]$dirs.Add($InstallDirectory)
    $collectorDir = Join-Path $InstallDirectory 'collector'
    if (Test-Path -LiteralPath $collectorDir -PathType Container) {
      [void]$dirs.Add($collectorDir)
    }
    $pattern = '\.(rollback|failed)-([^-]+-\d{8}T\d{6}Z)$'
    $groups = @{
      rollback = @{}
      failed = @{}
    }
    foreach ($dir in $dirs) {
      $items = Get-ChildItem -LiteralPath $dir -File -ErrorAction SilentlyContinue
      foreach ($item in $items) {
        if ($item.Name -match $pattern) {
          $kind = $Matches[1].ToLowerInvariant()
          $tag = $Matches[2]
          if (-not $groups[$kind].ContainsKey($tag)) {
            $groups[$kind][$tag] = @{
              Tag = $tag
              LatestUtc = $item.LastWriteTimeUtc
              Files = New-Object System.Collections.Generic.List[string]
            }
          }
          $entry = $groups[$kind][$tag]
          if ($item.LastWriteTimeUtc -gt $entry.LatestUtc) {
            $entry.LatestUtc = $item.LastWriteTimeUtc
          }
          [void]$entry.Files.Add($item.FullName)
        }
      }
    }
    foreach ($kind in @('rollback', 'failed')) {
      $keep = if ($kind -eq 'rollback') { [Math]::Max(0, $KeepRollbackSnapshots) } else { [Math]::Max(0, $KeepFailedSnapshots) }
      $ordered = @($groups[$kind].Values | Sort-Object -Property @{ Expression = { $_.LatestUtc }; Descending = $true }, @{ Expression = { $_.Tag }; Descending = $true })
      for ($i = 0; $i -lt $ordered.Count; $i++) {
        $entry = $ordered[$i]
        if ($i -lt $keep -or $preserve.Contains($entry.Tag)) { continue }
        foreach ($path in $entry.Files) {
          Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
        }
      }
    }
  } catch {
    # Best-effort housekeeping only; never fail a completed update.
  }
}

function Get-SnapshotTagsFromPaths {
  param([string[]]$Paths)
  $tags = New-Object System.Collections.Generic.List[string]
  $pattern = '\.(rollback|failed)-([^-]+-\d{8}T\d{6}Z)$'
  foreach ($p in @($Paths)) {
    if ([string]::IsNullOrWhiteSpace($p)) { continue }
    $leaf = Split-Path -Leaf $p
    if ($leaf -match $pattern) {
      [void]$tags.Add($Matches[2])
    }
  }
  return $tags.ToArray()
}

function Stage-RuntimeUpdatePlan {
  param([object[]]$Plan)

  foreach ($item in @($Plan)) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $item.CandidatePath) | Out-Null
    Copy-Item -LiteralPath $item.SourcePath -Destination $item.CandidatePath -Force
    $actualHash = Get-Sha256 -Path $item.CandidatePath
    if ($actualHash -ne $item.ExpectedSha256) {
      throw "runtime component hash changed after local staging: name=$($item.Name)"
    }
    $item.Status = "staged"
  }
}

function Commit-RuntimeUpdatePlan {
  param([object[]]$Plan)

  foreach ($item in @($Plan)) {
    if ($item.TargetExisted) {
      [System.IO.File]::Replace($item.CandidatePath, $item.TargetPath, $item.BackupPath, $true)
    } else {
      Move-Item -LiteralPath $item.CandidatePath -Destination $item.TargetPath -Force
    }
    $item.Committed = $true
    $item.Status = "committed"
    Sync-RuntimePlanJournal
    $actualHash = Get-Sha256 -Path $item.TargetPath
    if ($actualHash -ne $item.ExpectedSha256) {
      throw "installed runtime DLL hash mismatch: name=$($item.Name)"
    }
  }
}

function Rollback-RuntimeUpdatePlan {
  param([object[]]$Plan)

  for ($index = @($Plan).Count - 1; $index -ge 0; $index--) {
    $item = @($Plan)[$index]
    if (-not $item.Committed) {
      continue
    }
    if ($item.TargetExisted) {
      if (-not (Test-Path -LiteralPath $item.BackupPath -PathType Leaf)) {
        throw "runtime DLL rollback backup missing: name=$($item.Name)"
      }
      $restoreCandidate = "$($item.BackupPath).restore"
      Copy-Item -LiteralPath $item.BackupPath -Destination $restoreCandidate -Force
      if (Test-Path -LiteralPath $item.TargetPath -PathType Leaf) {
        [System.IO.File]::Replace($restoreCandidate, $item.TargetPath, $item.FailedPath, $true)
      } else {
        Move-Item -LiteralPath $restoreCandidate -Destination $item.TargetPath -Force
      }
    } elseif (Test-Path -LiteralPath $item.TargetPath -PathType Leaf) {
      Move-Item -LiteralPath $item.TargetPath -Destination $item.FailedPath -Force
    }
    $item.Committed = $false
    $item.Status = "rolled_back"
    Sync-RuntimePlanJournal
  }
}

function Get-AgentProcesses {
  param([Parameter(Mandatory = $true)][string]$ExecutablePath, [switch]$RequireKnown)

  $expected = [System.IO.Path]::GetFullPath($ExecutablePath)
  $queryErrors = if ($RequireKnown) { 'Stop' } else { 'SilentlyContinue' }
  return @(Get-CimInstance Win32_Process -Filter "Name='FDSensor.exe'" -ErrorAction $queryErrors |
    Where-Object {
      $actual = [string]$_.ExecutablePath
      if (-not $actual) {
        if ($RequireKnown) { throw 'cannot confirm Agent exit: FDSensor.exe process path is unavailable' }
        return $false
      }
      try { return [System.IO.Path]::GetFullPath($actual) -ieq $expected } catch {
        if ($RequireKnown) { throw }
        return $false
      }
    })
}

function Wait-AgentProcess {
  param(
    [Parameter(Mandatory = $true)][string]$ExecutablePath,
    [Parameter(Mandatory = $true)][bool]$Running,
    [Parameter(Mandatory = $true)][int]$TimeoutSeconds
  )

  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  do {
    $count = @(Get-AgentProcesses -ExecutablePath $ExecutablePath).Count
    if (($Running -and $count -gt 0) -or ((-not $Running) -and $count -eq 0)) {
      return
    }
    Start-Sleep -Milliseconds 500
  } while ((Get-Date) -lt $deadline)

  $wanted = if ($Running) { "start" } else { "stop" }
  throw "timed out waiting for FDSensor.exe to $wanted"
}

function Stop-AgentTask {
  param([string]$TaskName, [string]$TaskPath, [string]$ExecutablePath)

  Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
  foreach ($process in @(Get-AgentProcesses -ExecutablePath $ExecutablePath)) {
    Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction SilentlyContinue
  }
  Wait-AgentProcess -ExecutablePath $ExecutablePath -Running $false -TimeoutSeconds 30
}

function Prepare-AgentRuntimeForUpdate {
  param(
    [string]$InstallDirectory,
    [string]$TaskName,
    [string]$TaskPath,
    [string]$ExecutablePath
  )

  $autorun = Join-Path $InstallDirectory "edr_windows_autorun.ps1"
  if (Test-Path -LiteralPath $autorun -PathType Leaf) {
    $powershell = Join-Path $env:WINDIR "System32\WindowsPowerShell\v1.0\powershell.exe"
    if (-not (Test-Path -LiteralPath $powershell -PathType Leaf)) {
      $powershell = "powershell.exe"
    }
    & $powershell -NoProfile -ExecutionPolicy Bypass -File $autorun -Action Install -NoStart | Out-Null
    if ($LASTEXITCODE -ne 0) {
      throw "Agent autorun preflight failed with exit code $LASTEXITCODE"
    }
    Wait-AgentProcess -ExecutablePath $ExecutablePath -Running $false -TimeoutSeconds 30
    return "autorun_rebuilt"
  }

  Stop-AgentTask -TaskName $TaskName -TaskPath $TaskPath -ExecutablePath $ExecutablePath
  return "existing_task_stopped"
}

function Resolve-DeploymentMode {
  param([string]$Mode, [string]$TaskName, [string]$TaskPath, [string]$WindowsServiceName)
  if ($Mode -ne 'auto') { return $Mode }
  if (Get-Service -Name $WindowsServiceName -ErrorAction SilentlyContinue) { return 'service' }
  if (Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue) { return 'scheduled_task' }
  throw 'auto deployment mode could not find the configured service or scheduled task'
}

function Stop-AgentRuntime {
  param([string]$Mode, [string]$TaskName, [string]$TaskPath, [string]$WindowsServiceName, [string]$ExecutablePath)
  if ($Mode -eq 'service') {
    $stopBudgetMs = $script:StopTimeoutSeconds * 1000
    # A health failure may be observed while another owner is already stopping
    # this service. Do not send a second STOP during StopPending. Stop-Service
    # also waits internally without our deadline, so use the controller's
    # asynchronous request and one monotonic budget for SCM and process exit.
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $service = Get-Service -Name $WindowsServiceName -ErrorAction Stop
    $stopRequested = $false
    $unknownPathAttempts = 0
    try {
      do {
        $service.Refresh()
        $state = [string]$service.Status
        if ($watch.ElapsedMilliseconds -ge $stopBudgetMs) { break }
        if ($state -eq 'StopPending' -or $state -eq 'Stopped') {
          $stopRequested = $true
        } elseif (-not $stopRequested -and $state -in @('Running', 'Paused')) {
          $stopRequested = $true
          try {
            $service.Stop()
          } catch {
            $requestFailure = $_
            # Another owner can win between Refresh and Stop. Only an observed
            # stop transition makes that race safe to join; other errors stand.
            $service.Refresh()
            if ([string]$service.Status -notin @('StopPending', 'Stopped')) {
              throw $requestFailure
            }
          }
          $service.Refresh()
          $state = [string]$service.Status
        }
        if ($state -eq 'Stopped') {
          try {
            $remainingProcs = @(Get-AgentProcesses -ExecutablePath $ExecutablePath -RequireKnown)
            $unknownPathAttempts = 0
          } catch {
            $msg = [string]$_.Exception.Message
            if ($msg -eq 'cannot confirm Agent exit: FDSensor.exe process path is unavailable' -and
                $unknownPathAttempts -lt 8 -and
                $watch.ElapsedMilliseconds -lt $stopBudgetMs) {
              $unknownPathAttempts++
              $remainingProcs = $null
            } else {
              throw
            }
          }
          if ($null -ne $remainingProcs -and
              $remainingProcs.Count -eq 0 -and
              $watch.ElapsedMilliseconds -lt $stopBudgetMs) {
            return
          }
        }
        $remainingMs = $stopBudgetMs - $watch.ElapsedMilliseconds
        if ($remainingMs -le 0) { break }
        Start-Sleep -Milliseconds ([int][Math]::Min(250, $remainingMs))
      } while ($watch.ElapsedMilliseconds -lt $stopBudgetMs)
      throw "timed out waiting for Agent service and process to stop: service=$WindowsServiceName state=$state; runtime files were not restored"
    } finally {
      $service.Dispose()
    }
  }
  Stop-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
  foreach ($process in @(Get-AgentProcesses -ExecutablePath $ExecutablePath)) {
    Stop-Process -Id ([int]$process.ProcessId) -Force -ErrorAction SilentlyContinue
  }
  Wait-AgentProcess -ExecutablePath $ExecutablePath -Running $false -TimeoutSeconds 30
}

function Get-AgentTaskFolder {
  param([string]$TaskPath)
  $scheduler = New-Object -ComObject 'Schedule.Service'
  $scheduler.Connect()
  return $scheduler.GetFolder($TaskPath)
}

function Save-AgentTaskDefinition {
  param([string]$TaskName, [string]$TaskPath, [string]$Path, [switch]$AllowMissing)
  $folder = Get-AgentTaskFolder -TaskPath $TaskPath
  try { $task = $folder.GetTask($TaskName) } catch {
    $cause = $_.Exception
    while ($cause.InnerException) { $cause = $cause.InnerException }
    # A same-version repair may start with a missing owner. Record absence;
    # query/access errors must never be mistaken for a missing Task.
    if (-not $AllowMissing -or $cause.HResult -ne -2147024894) { throw }
    Write-AtomicJson -Path $Path -Value @{task_name=$TaskName; task_path=$TaskPath; present=$false}
    return Get-Sha256 -Path $Path
  }
  # The supported startup owner is SYSTEM with no password to recover.
  $principal = $task.Definition.Principal
  if ([int]$principal.LogonType -ne 5 -or
      [string]$principal.UserId -notin @('SYSTEM','NT AUTHORITY\SYSTEM','S-1-5-18')) {
    throw 'cannot preserve unsupported Agent Task principal'
  }
  $snapshot = [ordered]@{
    task_name = $TaskName; task_path = $TaskPath; present = $true
    xml = [string]$task.Xml; sddl = [string]$task.GetSecurityDescriptor(7)
  }
  if ($snapshot.xml.Length -eq 0 -or $snapshot.xml.Length -gt 262144 -or
      $snapshot.sddl.Length -eq 0 -or $snapshot.sddl.Length -gt 65536) {
    throw 'Agent Task definition exceeds recovery snapshot limits'
  }
  Write-AtomicJson -Path $Path -Value $snapshot
  return Get-Sha256 -Path $Path
}

function Test-AgentTaskSecurityDescriptor {
  param([string]$Expected, [string]$Actual)
  # Task Scheduler reorders allow ACEs and marks DACL_AUTO_INHERITED. Allow
  # grants commute; with deny/other ACEs require the original exact order.
  # Keep SID, rights, ACE flags, owner/group and DACL protection significant.
  $left = [Security.AccessControl.RawSecurityDescriptor]::new($Expected)
  $right = [Security.AccessControl.RawSecurityDescriptor]::new($Actual)
  if ($null -eq $left.DiscretionaryAcl -or $null -eq $right.DiscretionaryAcl -or
      $left.Owner -ne $right.Owner -or $left.Group -ne $right.Group -or
      (($left.ControlFlags -bxor $right.ControlFlags) -band [Security.AccessControl.ControlFlags]::DiscretionaryAclProtected)) {
    return $false
  }
  $permissions = {
    param($Acl)
    $rules = New-Object 'System.Collections.Generic.List[string]'
    $allowOnly = $true
    foreach ($ace in $Acl) {
      if ($ace.AceType -ne [Security.AccessControl.AceType]::AccessAllowed) { $allowOnly = $false }
      $bytes = New-Object byte[] $ace.BinaryLength
      $ace.GetBinaryForm($bytes, 0)
      $rules.Add([Convert]::ToBase64String($bytes))
    }
    if ($allowOnly) { $rules.Sort([StringComparer]::Ordinal) }
    return $rules -join ';'
  }
  return (& $permissions $left.DiscretionaryAcl) -ceq (& $permissions $right.DiscretionaryAcl)
}

function Restore-AgentTaskDefinition {
  param([string]$TaskName, [string]$TaskPath, [string]$Path, [string]$ExpectedSha256)
  # Old journals without a snapshot cannot prove a missing/replaced Task's
  # original owner. Fail explicitly rather than inventing a launch definition.
  if ($ExpectedSha256 -notmatch '^[a-f0-9]{64}$') {
    throw 'original Agent Task recovery snapshot is unavailable'
  }
  $file = Get-Item -LiteralPath $Path -ErrorAction Stop
  if ($file.Length -gt 2MB -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
      (Get-Sha256 -Path $Path) -cne $ExpectedSha256) {
    throw 'Agent Task recovery snapshot integrity check failed'
  }
  $snapshot = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
  if ([string]$snapshot.task_name -cne $TaskName -or [string]$snapshot.task_path -cne $TaskPath) {
    throw 'Agent Task recovery snapshot identity mismatch'
  }
  if (-not $snapshot.present) { throw 'original Agent Task was absent; no verified startup owner to restore' }
  $folder = Get-AgentTaskFolder -TaskPath $TaskPath
  # CREATE_OR_UPDATE | DONT_ADD_PRINCIPAL_ACE | IGNORE_REGISTRATION_TRIGGERS:
  # restore the original ACL and never start before explicit health observation.
  $restored = $folder.RegisterTask($TaskName, [string]$snapshot.xml, 54,
    'SYSTEM', $null, 5, [string]$snapshot.sddl)
  if (-not (Test-AgentTaskSecurityDescriptor -Expected $snapshot.sddl -Actual $restored.GetSecurityDescriptor(7))) {
    throw 'restored Agent Task permissions do not match the recovery snapshot'
  }
}

function Assert-AgentStorageStartup {
  param([Parameter(Mandatory=$true)][string]$ExecutablePath, [switch]$LegacyBaseline, [switch]$LegacyScripts, [switch]$TargetReadsCas, [switch]$LegacyHistory, [switch]$LegacyOwnerManifest)
  if (($LegacyBaseline -and $LegacyScripts) -or ($LegacyHistory -and ($LegacyScripts -or $LegacyBaseline)) -or ($LegacyOwnerManifest -and ($LegacyHistory -or $LegacyScripts -or $LegacyBaseline))) { throw 'select one compatibility probe per call' }
  # The restored binary's existing read-only CLI rejects unsupported storage
  # before Agent initialization can replace views. Never repair the cache here.
  $directory = Split-Path -Parent ([IO.Path]::GetFullPath($ExecutablePath))
  $config = Join-Path $directory 'agent.toml'
  if (-not (Test-Path -LiteralPath $config -PathType Leaf)) { throw 'storage startup configuration missing' }
  $probeDirectory = Join-Path $directory ('.storage-preflight-' + [Guid]::NewGuid().ToString('N'))
  [void][IO.Directory]::CreateDirectory($probeDirectory)
  $output = Join-Path $probeDirectory 'floor'
  $process = $null
  try {
    $info = New-Object Diagnostics.ProcessStartInfo
    $info.FileName = $ExecutablePath
    $info.WorkingDirectory = $directory
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $probe = if ($LegacyOwnerManifest) { '--owner-manifest-rollback-preflight' }
             elseif ($LegacyHistory) { '--history-rollback-preflight' }
             elseif ($LegacyScripts -and $TargetReadsCas) { '--p0-post-rollback-preflight' }
             elseif ($LegacyScripts) { '--p0-script-rollback-preflight' }
             elseif ($LegacyBaseline) { '--baseline-rollback-preflight' }
             else { '--storage-space-preflight' }
    $info.Arguments = $probe + ' --config "' + $config + '" --output "' + $output + '"'
    $process = [Diagnostics.Process]::Start($info)
    if (-not $process.WaitForExit(20000)) {
      $process.Kill()
      if (-not $process.WaitForExit(5000)) { throw 'storage startup preflight termination unconfirmed' }
      if ($LegacyOwnerManifest) { throw 'Compressed owner manifest preflight timed out. Rollback blocked.' }
      if ($LegacyHistory) { throw 'Ordinary history preflight timed out. Rollback blocked.' }
      if ($LegacyScripts) { throw 'P0 script preflight timed out. Rollback blocked.' }
      if ($LegacyBaseline) { throw 'legacy learning preflight timed out; rollback blocked' }
      throw 'storage startup preflight timed out; runtime remains stopped'
    }
    if ($process.ExitCode -ne 0) {
      if ($LegacyOwnerManifest) {
        if ($process.ExitCode -eq 19) { throw 'Rollback blocked. Compressed p0_context_bundle rows require a reader >= 3.2.788.' }
        throw "Rollback blocked. Compressed p0_context_bundle compatibility could not be verified (exit=$($process.ExitCode))."
      }
      if ($LegacyHistory) {
        if ($process.ExitCode -eq 17) { throw 'Rollback blocked. Keep the dual-engine reader and preserve the ordinary history index and segments.' }
        throw "Rollback blocked. Ordinary history compatibility could not be verified (exit=$($process.ExitCode))."
      }
      if ($LegacyScripts) {
        if ($process.ExitCode -eq 15) { throw 'Rollback blocked. Preserve the P0 script cache and use a compatible reader.' }
        throw "Rollback blocked. P0 script compatibility could not be verified (exit=$($process.ExitCode))."
      }
      if ($LegacyBaseline) {
        throw "rollback blocked: learning checkpoint unreadable by legacy Agent or verification failed (exit=$($process.ExitCode)); preserve state and use a compatible reader"
      }
      throw "storage startup preflight failed: exit=$($process.ExitCode); preserve cache and use a compatible runtime"
    }
    $file = Get-Item -LiteralPath $output -ErrorAction Stop
    if ($file.Length -lt 1 -or $file.Length -gt 16 -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'storage startup preflight output invalid' }
    $raw = [IO.File]::ReadAllText($output)
    if ($LegacyOwnerManifest -and $raw -cne '0') { throw 'compressed owner manifest preflight receipt invalid' }
    if ($LegacyHistory -and $raw -cne '0') { throw 'ordinary history preflight receipt invalid' }
    if ($LegacyScripts -and $raw -cne '0') { throw 'P0 script preflight receipt invalid' }
    if ($LegacyBaseline -and $raw -cne '0') { throw 'legacy learning preflight receipt invalid' }
    [UInt64]$floor = 0
    if ($raw -cnotmatch '^(0|[1-9][0-9]*)$' -or -not [UInt64]::TryParse($raw,[ref]$floor) -or
        $floor -gt 9007199254740991) { throw 'storage startup preflight output invalid' }
  } finally {
    if ($process) { $process.Dispose() }
    if (Test-Path -LiteralPath $output) { Remove-Item -LiteralPath $output -Force -ErrorAction Stop }
    Remove-Item -LiteralPath $probeDirectory -Force -ErrorAction Stop
  }
}

function Start-AgentRuntime {
  param([string]$Mode, [string]$TaskName, [string]$TaskPath, [string]$WindowsServiceName,
    [string]$ExecutablePath, [int]$TimeoutSeconds)
  Assert-AgentStorageStartup -ExecutablePath $ExecutablePath
  if ($Mode -eq 'service') {
    Start-Service -Name $WindowsServiceName -ErrorAction Stop
  } else {
    Start-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath
  }
  Wait-AgentProcess -ExecutablePath $ExecutablePath -Running $true -TimeoutSeconds $TimeoutSeconds
  for ($stableCheck = 0; $stableCheck -lt 3; $stableCheck++) {
    Start-Sleep -Seconds 1
    if (@(Get-AgentProcesses -ExecutablePath $ExecutablePath).Count -eq 0) {
      throw "FDSensor.exe exited during the startup stability check"
    }
    if ($Mode -eq 'service') {
      $service = Get-Service -Name $WindowsServiceName -ErrorAction SilentlyContinue
      if (-not $service -or $service.Status -ne 'Running') {
        throw "Agent service exited during the startup stability check"
      }
    } else {
      $task = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
      if (-not $task -or [string]$task.State -ne 'Running') {
        throw "Agent scheduled task exited during the startup stability check"
      }
    }
  }
}

function Get-UnixTimeMilliseconds {
  return [UInt64][DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
}

function Wait-AgentHealthObservation {
  param(
    [string]$Mode,
    [string]$TaskName,
    [string]$TaskPath,
    [string]$WindowsServiceName,
    [string]$ExecutablePath,
    [UInt64]$ObserveForMs
  )

  if ($ObserveForMs -gt [UInt64][Int64]::MaxValue) {
    throw 'health observation duration exceeds supported elapsed range'
  }
  # Covers recovered observations and full-installer starts as well as the
  # normal Start-AgentRuntime path. A live process alone is not storage health.
  Assert-AgentStorageStartup -ExecutablePath $ExecutablePath
  # UTC fields are durable diagnostics, never elapsed-time authority. A new
  # process cannot recover Stopwatch credit, so every interrupted observation
  # starts a complete conservative window, including legacy unversioned epochs.
  $started = Get-UnixTimeMilliseconds
  $journal['health_observation_clock_version'] = 1
  $journal['health_observation_started_at_unix_ms'] = $started
  # Legacy updaters only trust a positive value here. Zero intentionally
  # requests their existing fresh-window path after a downgrade/restart.
  $journal['health_observation_deadline_unix_ms'] = 0
  $journal['health_observation_utc_deadline_unix_ms'] = $started + $ObserveForMs
  $journal['health_last_checked_unix_ms'] = $started
  Set-UpdateStage -Stage 'health_observation'
  $watch = [Diagnostics.Stopwatch]::StartNew()
  [Int64]$nextCheckpoint = 0
  while ($watch.ElapsedMilliseconds -lt $ObserveForMs) {
    if (@(Get-AgentProcesses -ExecutablePath $ExecutablePath).Count -eq 0) {
      throw 'FDSensor.exe exited during the local health observation window'
    }
    if ($Mode -eq 'service') {
      $service = Get-Service -Name $WindowsServiceName -ErrorAction SilentlyContinue
      if (-not $service -or $service.Status -ne 'Running') {
        throw 'Agent service stopped during the local health observation window'
      }
    } else {
      $task = Get-ScheduledTask -TaskName $TaskName -TaskPath $TaskPath -ErrorAction SilentlyContinue
      if (-not $task -or [string]$task.State -ne 'Running') {
        throw 'Agent scheduled task stopped during the local health observation window'
      }
    }
    $elapsed = $watch.ElapsedMilliseconds
    if ($elapsed -ge $nextCheckpoint) {
      $journal['health_last_checked_unix_ms'] = Get-UnixTimeMilliseconds
      Set-UpdateStage -Stage 'health_observation'
      $nextCheckpoint = $elapsed + 10000
    }
    $remainingMs = [Int64]$ObserveForMs - $watch.ElapsedMilliseconds
    if ($remainingMs -gt 0) {
      $sleepMs = [int][Math]::Min(1000, [Math]::Max(100, $remainingMs))
      Start-Sleep -Milliseconds $sleepMs
    }
  }
  if (@(Get-AgentProcesses -ExecutablePath $ExecutablePath).Count -eq 0) {
    throw 'FDSensor.exe exited at the end of the local health observation window'
  }
}

function Write-UpdateReport {
  param([string]$Path, [object]$Report)

  $directory = Split-Path -Parent $Path
  New-Item -ItemType Directory -Path $directory -Force | Out-Null
  Write-AtomicJson -Path $Path -Value $Report
}

function Clear-StaleUpdateWork {
  param([string]$CurrentStagingDirectory)

  $workRoot = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) 'FDSecurity\agent-update'))
  if (-not (Test-Path -LiteralPath $workRoot -PathType Container)) { return }
  $current = if ([string]::IsNullOrWhiteSpace($CurrentStagingDirectory)) { '' } else {
    [System.IO.Path]::GetFullPath($CurrentStagingDirectory)
  }
  $cutoff = (Get-Date).ToUniversalTime().AddHours(-24)
  foreach ($directory in @(Get-ChildItem -LiteralPath $workRoot -Directory -ErrorAction SilentlyContinue)) {
    if ($current -and [string]::Equals($directory.FullName, $current, [StringComparison]::OrdinalIgnoreCase)) { continue }
    if ($directory.LastWriteTimeUtc -ge $cutoff) { continue }
    $taskName = 'FDSecurityAgentUpdate-' + $directory.Name
    try {
      $task = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
      if ($task) {
        if ([string]$task.State -eq 'Running') { continue }
        $taskInfo = Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction SilentlyContinue
        if ($taskInfo -and $taskInfo.LastRunTime -and $taskInfo.LastRunTime.ToUniversalTime() -ge $cutoff) { continue }
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction Stop
      }
      Remove-Item -LiteralPath $directory.FullName -Recurse -Force -ErrorAction Stop
    } catch {
      Write-Warning ("failed to clean stale Agent update work {0}: {1}" -f $directory.FullName, $_.Exception.Message)
    }
  }
}

function Remove-CurrentUpdateWork {
  param([string]$Directory, [string]$StagedPath, [string]$SafeCommandId)

  if ([string]::IsNullOrWhiteSpace($Directory)) { return }
  try {
    $full = [System.IO.Path]::GetFullPath($Directory)
    $stagedParent = [System.IO.Path]::GetFullPath((Split-Path -Parent $StagedPath))
    $workRoot = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) 'FDSecurity\agent-update'))
    $prefix = $workRoot.TrimEnd('\') + '\'
    if (-not [string]::Equals($full, $stagedParent, [StringComparison]::OrdinalIgnoreCase) -or
        -not $full.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
        -not [string]::Equals((Split-Path -Leaf $full), $SafeCommandId, [StringComparison]::OrdinalIgnoreCase)) {
      Write-Warning ("refusing unsafe Agent update staging cleanup: " + $full)
      return
    }
    Remove-Item -LiteralPath $full -Recurse -Force -ErrorAction Stop
  } catch {
    Write-Warning ("failed to clean current Agent update work: " + $_.Exception.Message)
  }
}

$installFull = [System.IO.Path]::GetFullPath($InstallDir)
$stateRoot = Join-Path $env:ProgramData 'FDSecurity\state'
$logRoot = Join-Path $env:ProgramData 'FDSecurity\logs'
$currentPath = Join-Path $installFull "FDSensor.exe"
$stagedPath = if ([System.IO.Path]::IsPathRooted($StagedBinary)) {
  [System.IO.Path]::GetFullPath($StagedBinary)
} else {
  Join-Path $installFull $StagedBinary
}
$safeCommandId = $CommandId -replace '[^A-Za-z0-9._-]', '_'
$reportPath = Join-Path $logRoot ("agent-update-{0}-report.json" -f $safeCommandId)
$journalPath = Join-Path $stateRoot ("agent-update-{0}.journal.json" -f $safeCommandId)
$expectedHash = $ExpectedSha256.ToLowerInvariant()
$machineExpected = if ($ExpectedArchitecture -eq "arm64") { 0xAA64 } else { 0x8664 }
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
$backupPath = Join-Path $installFull ("FDSensor.exe.rollback-{0}-{1}" -f $TargetVersion, $stamp)
$candidatePath = Join-Path $installFull ("FDSensor.exe.candidate-{0}" -f $TargetVersion)
$failedPath = Join-Path $installFull ("FDSensor.exe.failed-{0}-{1}" -f $TargetVersion, $stamp)
$fullInstallerBackupPath = Join-Path (Split-Path -Parent $stagedPath) 'full-installer-runtime-backup'
$fullInstallerConfigBackupPath = Join-Path (Split-Path -Parent $stagedPath) 'full-installer-agent.toml.backup'
$fullInstallerTaskBackupPath = Join-Path (Split-Path -Parent $stagedPath) 'full-installer-task.backup.json'
$fullInstallerStarted = $false
$fullInstallerOwner = $null
$fullInstallerRecoveryBlocked = $false
$fullInstallerLegacyWaitCompleted = $false
$fullInstallerExpectedRuntimeIdentity = ''
$replacementCommitted = $false
$failureMessage = ""
$runtimePlan = @()
$resolvedDeploymentMode = $null
Clear-StaleUpdateWork -CurrentStagingDirectory $StagingDirectory
$journal = [ordered]@{
  schema_version = 2
  task_id = $TaskId
  command_id = $CommandId
  operation = $Operation
  upgrade_class = $UpgradeClass
  artifact_id = $ArtifactId
  hash = $expectedHash
  version = $TargetVersion
  issued_at_unix_ms = $IssuedAtUnixMs
  deadline_unix_ms = $DeadlineUnixMs
  health_observe_ms = $HealthObserveMs
  status = 'running'
  stage = 'initialized'
  replacement_committed = $false
  stop_intent = $false
  backup_path = $backupPath
  failed_path = $failedPath
  resolved_deployment_mode = $null
  previous_sha256 = $null
  health_observation_clock_version = 0
  health_observation_started_at_unix_ms = 0
  health_observation_deadline_unix_ms = 0
  health_observation_utc_deadline_unix_ms = 0
  health_last_checked_unix_ms = 0
  runtime_files = @()
  full_installer_backup_path = if ($UpgradeClass -eq 'installer_required') { $fullInstallerBackupPath } else { $null }
  full_installer_config_backup_path = if ($UpgradeClass -eq 'installer_required') { $fullInstallerConfigBackupPath } else { $null }
  full_installer_task_backup_sha256 = ''
  previous_runtime_identity_sha256 = $null
  expected_runtime_identity_sha256 = $null
  installer_log_file = $null
  installer_log_sha256 = $null
  installer_log_size = 0
  installer_log_original_size = 0
  installer_log_evidence_id = $null
  installer_log_storage_key = $null
  installer_evidence_status = $null
  installer_job_name = $null
  installer_owner_started_at = $null
  installer_owner_uptime_ms = $null
  installer_quiesced = $false
  last_event_seq = 2
  events = @()
  error = $null
  failed_stage = $null
  error_code = $null
  first_error = $null
  updated_at = (Get-Date).ToUniversalTime().ToString('o')
}
function Add-UpdateEvent {
  param([string]$Status, [int]$Progress, [hashtable]$Detail)
  $nextSequence = [UInt64]$journal['last_event_seq'] + 1
  $journal['last_event_seq'] = $nextSequence
  $journal['events'] = @($journal['events']) + [ordered]@{
    event_seq = $nextSequence
    status = $Status
    progress = $Progress
    detail = $Detail
    reported_at = (Get-Date).ToUniversalTime().ToString('o')
  }
}
function Set-UpdateStage {
  param([string]$Stage, [string]$Status = 'running')
  $journal['stage'] = $Stage; $journal['status'] = $Status
  if ($Status -ne 'running' -and $report -and $report['error']) { $journal['error'] = $report['error'] }
  $journal['updated_at'] = (Get-Date).ToUniversalTime().ToString('o')
  Write-AtomicJson -Path $journalPath -Value $journal
  if ($report) { $report['stage'] = $Stage }
}

function Sync-RuntimePlanJournal {
  $journal['runtime_files'] = @($runtimePlan | ForEach-Object {
    [ordered]@{
      name = $_.Name
      expected_sha256 = $_.ExpectedSha256
      target_path = $_.TargetPath
      candidate_path = $_.CandidatePath
      backup_path = $_.BackupPath
      failed_path = $_.FailedPath
      target_existed = [bool]$_.TargetExisted
      committed = [bool]$_.Committed
      status = [string]$_.Status
    }
  })
  $journal['updated_at'] = (Get-Date).ToUniversalTime().ToString('o')
  Write-AtomicJson -Path $journalPath -Value $journal
}

function Restore-RuntimePlanFromJournal {
  param([object[]]$Entries)
  $restored = @()
  foreach ($entry in @($Entries)) {
    if (-not $entry) { continue }
    $committed = [bool]$entry.committed
    $targetPath = [string]$entry.target_path
    $candidatePath = [string]$entry.candidate_path
    $backupPath = [string]$entry.backup_path
    $expected = ([string]$entry.expected_sha256).ToLowerInvariant()
    $status = [string]$entry.status
    $targetExists = $targetPath -and (Test-Path -LiteralPath $targetPath -PathType Leaf)
    $targetHash = if ($targetExists) { Get-Sha256 -Path $targetPath } else { '' }
    $backupExists = $backupPath -and (Test-Path -LiteralPath $backupPath -PathType Leaf)
    if ($status -eq 'rolled_back') {
      $committed = $false
    } elseif ($committed -and [bool]$entry.target_existed -and $backupExists -and
        $targetHash -eq (Get-Sha256 -Path $backupPath)) {
      # The restore moved the original bytes back before the journal checkpoint.
      $committed = $false
      $status = 'rolled_back'
    } elseif ($committed -and -not [bool]$entry.target_existed -and -not $targetExists) {
      # A newly added runtime file was already removed by rollback.
      $committed = $false
      $status = 'rolled_back'
    } elseif (-not $committed -and $targetHash -eq $expected -and
        (($entry.target_existed -and $backupExists) -or
         (-not $entry.target_existed -and -not (Test-Path -LiteralPath $candidatePath -PathType Leaf)))) {
      # The commit completed before its durable checkpoint.
      $committed = $true
      $status = 'committed'
    }
    $restored += [pscustomobject]@{
      Name = [string]$entry.name
      ExpectedSha256 = $expected
      SourcePath = ''
      TargetPath = $targetPath
      CandidatePath = $candidatePath
      BackupPath = $backupPath
      FailedPath = [string]$entry.failed_path
      TargetExisted = [bool]$entry.target_existed
      Committed = $committed
      Status = $status
    }
  }
  return @($restored)
}

$report = [ordered]@{
  created_at = (Get-Date).ToUniversalTime().ToString("o")
  completed_at = $null
  status = "running"
  stage = "initialized"
  failed_stage = $null
  first_error = $null
  target_version = $TargetVersion
  operation = $Operation
  upgrade_class = $UpgradeClass
  expected_architecture = $ExpectedArchitecture
  expected_sha256 = $expectedHash
  previous_sha256 = $null
  installed_sha256 = $null
  backup_path = $backupPath
  runtime_preparation = $null
  runtime_manifest = $RuntimeManifest
  runtime_files = @()
  rollback = "not_required"
  error = $null
  error_type = $null
  error_position = $null
  error_stack = $null
}
$resumeCommitted = $false
$resumeRollback = $false
$resumeHealthObservation = $false
$resumeHealthObservationPassed = $false
$priorLastStatus = ''
$recoveringUpdate = $false
$journalRecoveryUnverified = $true

try {
  # Until an existing journal's identity is read and verified, none of its
  # recovery obligations can be replaced by the new in-memory defaults.
  $journalRecoveryUnverified = Test-Path -LiteralPath $journalPath -PathType Leaf -ErrorAction Stop
  if ($DeadlineUnixMs -le $IssuedAtUnixMs) {
    throw 'deadline_unix_ms must be after issued_at_unix_ms'
  }
  if ($journalRecoveryUnverified) {
    $prior = Get-Content -LiteralPath $journalPath -Raw | ConvertFrom-Json
    # Pre-class journals predate full installers. Only their original binary
    # and runtime-package recovery paths can consume a journal without a class.
    $storedClass = $prior.PSObject.Properties['upgrade_class']
    $installerBackup = $prior.PSObject.Properties['full_installer_backup_path']
    if ([int]$prior.schema_version -ne 2 -or [string]$prior.task_id -ne $TaskId -or
        [string]$prior.command_id -ne $CommandId -or [string]$prior.operation -ne $Operation -or
        [string]$prior.artifact_id -ne $ArtifactId -or
        ([string]$prior.hash).ToLowerInvariant() -ne $expectedHash -or
        [string]$prior.version -ne $TargetVersion -or
        ($storedClass -and ($storedClass.Value -isnot [string] -or $storedClass.Value -ne $UpgradeClass)) -or
        (-not $storedClass -and ($UpgradeClass -eq 'installer_required' -or $null -ne $installerBackup))) {
      throw 'recovered update journal identity does not match launch arguments'
    }
    if ($prior.status -isnot [string] -or $prior.status -notin @('running','succeeded','failed_rolled_back','failed_recovered','failed')) {
      throw 'recovered update journal status is invalid'
    }
    $priorStatus = [string]$prior.status
    $journalRecoveryUnverified = $false
    if ($priorStatus -in @('succeeded','failed_rolled_back','failed_recovered','failed')) {
      $prior | ConvertTo-Json -Depth 10 -Compress
      if ([string]$prior.status -eq 'succeeded') { exit 0 }
      exit 1
    }
    $priorProperties = @($prior.PSObject.Properties.Name)
    if ($UpgradeClass -eq 'installer_required' -and
        ($priorProperties -notcontains 'stop_intent' -or $prior.stop_intent -isnot [bool] -or $prior.stop_intent)) {
      # Establish the rollback barrier before parsing any other recovered
      # fields or hashing a file that an interrupted installer may be writing.
      # Even corrupt optional metadata must never fall into generic Start.
      $fullInstallerStarted = $true
      $journal['stop_intent'] = $true
      foreach ($ownerField in @('installer_job_name','installer_quiesced','installer_owner_started_at','installer_owner_uptime_ms','resolved_deployment_mode')) {
        if ($priorProperties -contains $ownerField) { $journal[$ownerField] = $prior.$ownerField }
      }
      if (-not $journal['installer_owner_started_at']) { $journal['installer_owner_started_at'] = [string]$prior.updated_at }
      $resolvedDeploymentMode = [string]$journal['resolved_deployment_mode']
    }
    # Recovery itself rewrites stage, so stage cannot prove that the runtime
    # was never stopped. Preserve stop intent through every subsequent write.
    # Legacy journals lack that proof: retain their original recovery behavior.
    if ($priorProperties -contains 'stop_intent') {
      if ($prior.stop_intent -isnot [bool]) { throw 'recovered update journal stop intent is invalid' }
      $recoveringUpdate = $prior.stop_intent
    } else {
      $recoveringUpdate = $true
    }
    $journal['stop_intent'] = $recoveringUpdate
    $journal['last_event_seq'] = [UInt64]$prior.last_event_seq
    $journal['events'] = @($prior.events)
    $journal['status'] = [string]$prior.status
    $journal['stage'] = [string]$prior.stage
    $journal['replacement_committed'] = [bool]$prior.replacement_committed
    $journal['error'] = $prior.error
    foreach ($field in @('backup_path','failed_path','resolved_deployment_mode','previous_sha256',
        'health_observation_clock_version','health_observation_started_at_unix_ms','health_observation_deadline_unix_ms',
        'health_observation_utc_deadline_unix_ms','health_last_checked_unix_ms',
        'expected_runtime_identity_sha256','previous_runtime_identity_sha256','full_installer_task_backup_sha256','failed_stage','error_code','first_error',
        'installer_job_name','installer_owner_started_at','installer_owner_uptime_ms','installer_quiesced')) {
      if ($priorProperties -contains $field) { $journal[$field] = $prior.$field }
    }
    if ($journal['installer_quiesced'] -isnot [bool]) { throw 'recovered installer quiescence receipt is invalid' }
	if ($priorProperties -contains 'expected_runtime_identity_sha256') {
	  $fullInstallerExpectedRuntimeIdentity = ([string]$prior.expected_runtime_identity_sha256).ToLowerInvariant()
	}
    if ($priorProperties -contains 'backup_path' -and -not [string]::IsNullOrWhiteSpace([string]$prior.backup_path)) {
      $backupPath = [string]$prior.backup_path
    }
    if ($priorProperties -contains 'failed_path' -and -not [string]::IsNullOrWhiteSpace([string]$prior.failed_path)) {
      $failedPath = [string]$prior.failed_path
    }
    if ($priorProperties -contains 'runtime_files') {
      $runtimePlan = @(Restore-RuntimePlanFromJournal -Entries @($prior.runtime_files))
      Sync-RuntimePlanJournal
    }
    if (@($journal['events']).Count -gt 0) {
      $priorLastStatus = [string]@($journal['events'])[-1].status
    }
    $runtimeCommitDetected = @($runtimePlan | Where-Object { $_.Committed }).Count -gt 0
    # Only these legacy checkpoints establish the old synchronous Wait already
    # completed. A recovery-written validate_identity is not such evidence,
    # even when FDSensor already happens to match the candidate hash.
    $fullInstallerLegacyWaitCompleted = $UpgradeClass -eq 'installer_required' -and
      $priorProperties -notcontains 'installer_quiesced' -and -not $journal['installer_job_name'] -and
      [string]$prior.stage -in @('health_observation','resume_after_commit')
    $interruptedFullInstaller = $UpgradeClass -eq 'installer_required' -and $recoveringUpdate -and -not $fullInstallerLegacyWaitCompleted
	if ($interruptedFullInstaller) {
	  $fullInstallerStarted = $true
      # Preserve the original local diagnostic timestamp across recovery.
      if (-not $journal['installer_owner_started_at']) { $journal['installer_owner_started_at'] = [string]$prior.updated_at }
	  $resolvedDeploymentMode = [string]$journal['resolved_deployment_mode']
	  if ([string]::IsNullOrWhiteSpace($resolvedDeploymentMode)) {
		$resolvedDeploymentMode = Resolve-DeploymentMode -Mode $DeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName
		$journal['resolved_deployment_mode'] = $resolvedDeploymentMode
	  }
	  Set-UpdateStage -Stage 'full_installer_recovery'
      Confirm-FullInstallerQuiesced
      if ([string]$prior.stage -eq 'full_installer_recovery_blocked' -or
          $priorProperties -notcontains 'installer_quiesced' -or -not [bool]$prior.installer_quiesced) {
        throw 'INSTALL_INTERRUPTED|resuming_full_installer_rollback'
      }
	  $currentHash = if (Test-Path -LiteralPath $currentPath -PathType Leaf) { Get-Sha256 -Path $currentPath } else { '' }
	  if ($currentHash -ne $expectedHash) {
		throw 'recovered full installer did not complete the task-pinned Agent replacement'
	  }
	  if ($fullInstallerExpectedRuntimeIdentity) {
		Assert-InstalledRuntimeIdentity -InstallDirectory $installFull -ExpectedIdentitySha256 $fullInstallerExpectedRuntimeIdentity
	  }
	}
    $currentHash = if (Test-Path -LiteralPath $currentPath -PathType Leaf) { Get-Sha256 -Path $currentPath } else { '' }
    $currentMatchesCandidate = $currentHash -eq $expectedHash
	if ($UpgradeClass -eq 'installer_required' -and
        (($currentMatchesCandidate -and [string]$prior.stage -in @('full_installer_upgrade','full_installer_recovery','health_observation','resume_after_commit')) -or
         [string]$prior.stage -like 'rollback_*')) {
	  $fullInstallerStarted = $true
	  if (-not $journal['installer_owner_started_at']) { $journal['installer_owner_started_at'] = [string]$prior.updated_at }
	}
    $replacementMayHaveStarted = [bool]$prior.replacement_committed -or $currentMatchesCandidate -or
      [string]$prior.stage -in @('replace_binary','replacement_committed','start_new_runtime','health_observation','resume_after_commit') -or
      [string]$prior.stage -like 'rollback_*'
    if ($replacementMayHaveStarted -and -not (Test-Path -LiteralPath $backupPath -PathType Leaf)) {
      $fallbackBackup = Get-ChildItem -LiteralPath $installFull -Filter ("FDSensor.exe.rollback-{0}-*" -f $TargetVersion) -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1
      if ($fallbackBackup) {
        $backupPath = $fallbackBackup.FullName
        $journal['backup_path'] = $backupPath
      }
    }
    $currentMatchesBackup = (Test-Path -LiteralPath $backupPath -PathType Leaf) -and
      $currentHash -eq (Get-Sha256 -Path $backupPath)
    $binaryCommitDetected = $currentMatchesCandidate -or ([bool]$prior.replacement_committed -and -not $currentMatchesBackup)
    $resumeHealthObservation = [string]$prior.stage -eq 'health_observation'
    $expectedRecoveredHealthStatus = if ($Operation -eq 'rollback') {
      'rollback_health_check'
    } else {
      'health_check'
    }
    $resumeHealthObservationPassed = $priorLastStatus -eq $expectedRecoveredHealthStatus
    $resumeRollback = [string]$prior.stage -like 'rollback_*' -or
      ($currentMatchesBackup -and $replacementMayHaveStarted) -or
      ($runtimeCommitDetected -and -not $binaryCommitDetected)
    $resumeCommitted = $binaryCommitDetected -or [string]$prior.stage -in @(
      'replacement_committed','start_new_runtime','health_observation','completed','resume_after_commit') -or $resumeRollback
  }
  Assert-UpdateStartDeadline -Deadline $DeadlineUnixMs -Provided $updateDeadlineProvided -Recovering $recoveringUpdate
  Set-UpdateStage -Stage "validate_identity"
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "Agent update requires an elevated Administrator or SYSTEM context"
  }
  if (-not (Test-Path -LiteralPath $currentPath -PathType Leaf)) {
    throw "current Agent binary not found: $currentPath"
  }
  if ($resumeCommitted) {
    $replacementCommitted = $binaryCommitDetected
    $journal['replacement_committed'] = $replacementCommitted
    $report['backup_path'] = $backupPath
    $report['previous_sha256'] = $journal['previous_sha256']
    $resolvedDeploymentMode = [string]$journal['resolved_deployment_mode']
    if ([string]::IsNullOrWhiteSpace($resolvedDeploymentMode)) {
      $resolvedDeploymentMode = Resolve-DeploymentMode -Mode $DeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName
      $journal['resolved_deployment_mode'] = $resolvedDeploymentMode
    }
    if ($resumeRollback) {
      throw 'resuming interrupted local rollback from durable journal'
    }
    if (-not $replacementCommitted -or (Get-Sha256 -Path $currentPath) -ne $expectedHash) {
      throw 'committed Agent binary no longer matches the task-pinned candidate hash'
    }
    foreach ($item in @($runtimePlan | Where-Object { $_.Committed })) {
      if (-not (Test-Path -LiteralPath $item.TargetPath -PathType Leaf) -or
          (Get-Sha256 -Path $item.TargetPath) -ne $item.ExpectedSha256) {
        throw "committed runtime DLL is missing or corrupt: name=$($item.Name)"
      }
    }
	if ($UpgradeClass -eq 'installer_required' -and $fullInstallerExpectedRuntimeIdentity) {
	  Assert-InstalledRuntimeIdentity -InstallDirectory $installFull -ExpectedIdentitySha256 $fullInstallerExpectedRuntimeIdentity
	}
    Set-UpdateStage -Stage 'resume_after_commit'
    $running = @(Get-AgentProcesses -ExecutablePath $currentPath).Count -gt 0
    if ($resumeHealthObservationPassed) {
      if (-not $running) {
        throw 'Agent exited after the durable local health observation passed'
      }
      Assert-AgentStorageStartup -ExecutablePath $currentPath
      # health_check is a durable terminal platform transition.  A crash
      # between that event and the local completed checkpoint must finish
      # idempotently; reopening observation would emit restarting after
      # health_check and create an invalid backward state transition.
      $report['installed_sha256'] = Get-Sha256 -Path $currentPath
      $report['status'] = 'succeeded'
      Set-UpdateStage -Stage 'completed' -Status 'succeeded'
      Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
      $snapshotPaths = @($backupPath) + @($runtimePlan | ForEach-Object { $_.BackupPath; $_.FailedPath })
      Invoke-PruneOldRollbackSnapshots -InstallDirectory $installFull -KeepRollbackSnapshots 2 -KeepFailedSnapshots 1 -PreserveTags (Get-SnapshotTagsFromPaths -Paths $snapshotPaths)
      return
    }
    if ($resumeHealthObservation -and -not $running) {
      throw 'Agent exited while recovering the local health observation window'
    }
    if (-not $resumeHealthObservation -and $priorLastStatus -notin @('restarting','rolling_back','health_check','rollback_health_check')) {
      $resumeStatus = if ($Operation -eq 'rollback') { 'rolling_back' } else { 'restarting' }
      Add-UpdateEvent -Status $resumeStatus -Progress 80 -Detail @{ stage = 'resume_start_new_runtime'; recovered = $true }
      Set-UpdateStage -Stage 'start_new_runtime'
    }
    if (-not $running) {
      Start-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
        -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName `
        -ExecutablePath $currentPath -TimeoutSeconds $StartupTimeoutSeconds
    }
    # No absolute timestamp, clock version or offline interval can supply
    # trustworthy elapsed credit after process restart. The durable passed
    # branch above remains idempotent and does not reopen health observation.
    $observingStatus = if ($Operation -eq 'rollback') { 'rolling_back' } else { 'restarting' }
    Add-UpdateEvent -Status $observingStatus -Progress 90 -Detail @{
      stage = 'local_health_observation'; health_observe_ms = $HealthObserveMs; local_watchdog = 'observing'; recovered = $true
    }
    Set-UpdateStage -Stage 'health_observation'
    Wait-AgentHealthObservation -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
      -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath `
      -ObserveForMs $HealthObserveMs
    $healthStatus = if ($Operation -eq 'rollback') { 'rollback_health_check' } else { 'health_check' }
    Add-UpdateEvent -Status $healthStatus -Progress 100 -Detail @{
      stage = 'local_health_observation_passed'; health_observe_ms = $HealthObserveMs; local_watchdog = 'passed'; recovered = $true
    }
    $report['installed_sha256'] = Get-Sha256 -Path $currentPath
    $report['status'] = 'succeeded'
    Set-UpdateStage -Stage 'completed' -Status 'succeeded'
    Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
    return
  }
  if (-not (Test-Path -LiteralPath $stagedPath -PathType Leaf)) {
    throw "staged Agent binary not found: $stagedPath"
  }

  Set-UpdateStage -Stage "validate_candidate"
  $candidateLength = (Get-Item -LiteralPath $stagedPath).Length
  Assert-UpdateFreeSpace -Path $installFull -GrowthBytes ([UInt64]($candidateLength * 3))
  $stagedHash = Get-Sha256 -Path $stagedPath
  if ($stagedHash -ne $expectedHash) {
    throw "staged Agent hash mismatch: expected=$expectedHash actual=$stagedHash"
  }
  $machineActual = Get-PeMachine -Path $stagedPath
  if ($machineActual -ne $machineExpected) {
    throw ("staged Agent architecture mismatch: expected={0} PE_machine=0x{1:X4}" -f
      $ExpectedArchitecture, $machineActual)
  }
  $currentIdentity = Get-VersionIdentity -Path $currentPath
  $candidateIdentity = Get-VersionIdentity -Path $stagedPath
  if ($candidateIdentity.InternalName -ne $ExpectedInternalName) { throw 'candidate InternalName mismatch' }
  if ($candidateIdentity.ProductVersion -ne $TargetVersion) { throw 'candidate ProductVersion does not match target_version' }
  $versionDirection = Compare-SemVer $TargetVersion $currentIdentity.ProductVersion
  if ($Operation -eq 'upgrade' -and $versionDirection -le 0) { throw 'candidate version is not an upgrade' }
  if ($Operation -eq 'rollback' -and $versionDirection -ge 0) { throw 'rollback target is not older than the current version' }
  if ($Operation -eq 'repair' -and $UpgradeClass -ne 'installer_required') { throw 'repair requires a task-pinned full installer package' }
  if ($Operation -eq 'repair' -and $versionDirection -ne 0) { throw 'repair target must match the installed version' }
  if ($Operation -eq 'upgrade' -and $MinCurrentVersion -and (Compare-SemVer $currentIdentity.ProductVersion $MinCurrentVersion) -lt 0) { throw 'current version is below update compatibility floor' }
  if ($Operation -eq 'upgrade' -and $MaxCurrentVersion -and (Compare-SemVer $currentIdentity.ProductVersion $MaxCurrentVersion) -gt 0) { throw 'current version is above update compatibility ceiling' }
  Assert-AuthenticodePublisher -Path $stagedPath -Thumbprint $TrustedPublisherThumbprint -Subject $TrustedPublisherSubject -SubjectDerSha256 $TrustedPublisherSubjectDerSha256
  $resolvedDeploymentMode = Resolve-DeploymentMode -Mode $DeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName
  $journal['resolved_deployment_mode'] = $resolvedDeploymentMode
  Set-UpdateStage -Stage 'deployment_resolved'

  Set-UpdateStage -Stage "validate_runtime_manifest"
  if ($UpgradeClass -eq 'binary_hot' -and $RuntimeManifest) { throw 'binary_hot must not include a runtime package' }
  if ($UpgradeClass -ne 'binary_hot' -and -not $RuntimeManifest) { throw "$UpgradeClass requires a task-pinned package" }
  if ($RuntimeManifest) {
    if ($RuntimeManifestSha256 -notmatch '^[0-9A-Fa-f]{64}$') { throw 'RuntimeManifestSha256 is required for runtime manifest' }
    if ((Get-Sha256 -Path $RuntimeManifest) -ne $RuntimeManifestSha256.ToLowerInvariant()) { throw 'runtime manifest SHA256 mismatch' }
  }
  # The installed reader owns the live database. 790 and 795 cannot
  # consume encrypted checkpoints. Check both before staging and at stop intent.
  # 3.2.798 reads shared bodies. Process-bound originals require 3.2.801.
  # Neither optional format changes the main SQLite user_version.
  # Probe persisted references even when sharing is now disabled. Repeat after
  # quiescence to catch writes between the last live probe and runtime stop.
  $legacyScriptRollback = $Operation -eq 'rollback' -and (Compare-SemVer $TargetVersion '3.2.801') -lt 0
  $scriptTargetReadsCas = $legacyScriptRollback -and (Compare-SemVer $TargetVersion '3.2.798') -ge 0
  $legacyLearningRollback = $Operation -eq 'rollback' -and (Compare-SemVer $TargetVersion '3.2.795') -le 0
  # An older reader cannot join encrypted ordinary-history segments. Check the
  # installed cache even if the writer is no longer enabled in this process.
  $legacyHistoryRollback = $Operation -eq 'rollback' -and (Compare-SemVer $TargetVersion '3.2.802') -lt 0 -and
    (Compare-SemVer $currentIdentity.ProductVersion '3.2.802') -ge 0
  # Compressed Zstd p0_context_bundle BLOBs require reader >= 3.2.788 (commit 252dbfff).
  $legacyOwnerManifestRollback = $Operation -eq 'rollback' -and (Compare-SemVer $TargetVersion '3.2.788') -lt 0 -and
    (Compare-SemVer $currentIdentity.ProductVersion '3.2.836') -ge 0
  if ($legacyLearningRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyBaseline }
  if ($legacyScriptRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyScripts -TargetReadsCas:$scriptTargetReadsCas }
  if ($legacyHistoryRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyHistory }
  if ($legacyOwnerManifestRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyOwnerManifest }
  $verifiedStatus = if ($Operation -eq 'rollback') { 'rolling_back' } else { 'verified' }
  if ($UpgradeClass -eq 'installer_required') {
    $setupPackage = Get-SetupInstallerFromPackage -PackagePath $RuntimeManifest -DestinationDirectory (Split-Path -Parent $stagedPath) `
      -ExpectedAgentSha256 $expectedHash -ExpectedVersion $TargetVersion
    $setupPath = [string]$setupPackage.SetupPath
	$fullInstallerExpectedRuntimeIdentity = ([string]$setupPackage.RuntimeIdentitySha256).ToLowerInvariant()
	$journal['expected_runtime_identity_sha256'] = $fullInstallerExpectedRuntimeIdentity
    Assert-AuthenticodePublisher -Path $setupPath -Thumbprint $TrustedPublisherThumbprint -Subject $TrustedPublisherSubject -SubjectDerSha256 $TrustedPublisherSubjectDerSha256
    # Capability failures are rejected before stopping the working runtime.
    # Do not fall back to a non-atomic launch on older Windows versions.
    Initialize-InstallerJobType
    $jobName = 'Global\FDSecurity.Installer.' + [Guid]::NewGuid().ToString('N')
    $fullInstallerOwner = [FDSecurity.InstallerJob]::Create($jobName)
    $journal['installer_job_name'] = $jobName
    $journal['installer_owner_started_at'] = (Get-Date).ToUniversalTime().ToString('o')
    $journal['installer_owner_uptime_ms'] = Get-InstallerUptimeMilliseconds
    $journal['installer_quiesced'] = $false
    Add-UpdateEvent -Status $verifiedStatus -Progress 35 -Detail @{ stage = 'full_installer_verified'; upgrade_class = $UpgradeClass }
    Set-UpdateStage -Stage 'full_installer_verified'
    Set-UpdateStage -Stage 'full_installer_backup'
    if ($resolvedDeploymentMode -eq 'scheduled_task') {
      # Replayed journal state and the backup mirror share the same process-tree budget.
      [GC]::Collect()
    }
    Invoke-FullInstallerRuntimeMirror -Source $installFull -Destination $fullInstallerBackupPath -Stage 'backup'
    # Bind to the still-installed source before stop intent is committed.
    # Taking these hashes after copying keeps hashing out of the mirror's peak.
    $journal['previous_sha256'] = Get-Sha256 -Path $currentPath
    $journal['previous_runtime_identity_sha256'] = Get-Sha256 -Path (Join-Path $installFull 'native-package-integrity.json')
    Assert-RollbackRuntimeIdentity -Directory $fullInstallerBackupPath -Journal $journal
    Copy-Item -LiteralPath (Join-Path $installFull 'agent.toml') -Destination (Join-Path $fullInstallerBackupPath 'agent.toml') -Force
    Copy-Item -LiteralPath (Join-Path $installFull 'agent.toml') -Destination $fullInstallerConfigBackupPath -Force
    if ($resolvedDeploymentMode -eq 'scheduled_task') {
      $journal['full_installer_task_backup_sha256'] = Save-AgentTaskDefinition `
        -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -Path $fullInstallerTaskBackupPath -AllowMissing:($Operation -eq 'repair')
    }
    if ($legacyLearningRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyBaseline }
    if ($legacyScriptRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyScripts -TargetReadsCas:$scriptTargetReadsCas }
    if ($legacyHistoryRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyHistory }
    if ($legacyOwnerManifestRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyOwnerManifest }
    Assert-UpdateStartDeadline -Deadline $DeadlineUnixMs -Provided $updateDeadlineProvided -Recovering $recoveringUpdate
    Add-UpdateEvent -Status 'installing' -Progress 50 -Detail @{ stage = 'full_installer_upgrade'; preserves_identity = $true; preserves_queue = $true; preserves_evidence = $true }
    # Until the write returns, only the on-disk journal can decide whether stop is owed.
    $journalRecoveryUnverified = $true
    $journal['stop_intent'] = $true
    Set-UpdateStage -Stage 'full_installer_upgrade'
    $journalRecoveryUnverified = $false
    $fullInstallerStarted = $true
    # The installer calibrates command-state commitments under the owner's
    # exclusive lock. Quiesce the existing runtime after its recovery backup
    # and durable stage are ready; do not race that inventory against live work.
    # This stage already recovers a crash before the installer replaces files.
    Stop-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
      -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath
    if ($legacyScriptRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyScripts -TargetReadsCas:$scriptTargetReadsCas }
    if ($legacyHistoryRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyHistory }
    if ($legacyOwnerManifestRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyOwnerManifest }
    $installerResult = Invoke-FullInstallerUpgrade -SetupPath $setupPath -Mode $resolvedDeploymentMode -RuntimeBackupPath $fullInstallerBackupPath
    $report['installer_exit_code'] = $installerResult.ExitCode
    $report['installer_log_sha256'] = $installerResult.Evidence.Sha256
    $report['installer_log_size'] = $installerResult.Evidence.Size
    $report['installer_log_original_size'] = $installerResult.Evidence.OriginalSize
    $report['installer_log_status'] = $installerResult.Evidence.Status
    $report['installer_log_path'] = Split-Path -Leaf $installerResult.Evidence.Path
    $report['installer_log_evidence_id'] = $installerResult.EvidenceId
    $report['installer_log_storage_key'] = $installerResult.StorageKey
    $report['installer_baseline_mode'] = $installerResult.BaselineMode
    $journal['installer_log_file'] = Split-Path -Leaf $installerResult.Evidence.Path
    $journal['installer_log_sha256'] = $installerResult.Evidence.Sha256
    $journal['installer_log_size'] = [UInt64]$installerResult.Evidence.Size
    $journal['installer_log_original_size'] = [UInt64]$installerResult.Evidence.OriginalSize
    $journal['installer_log_evidence_id'] = $installerResult.EvidenceId
    $journal['installer_log_storage_key'] = $installerResult.StorageKey
    $journal['installer_evidence_status'] = 'pending_upload'
    $journal['installer_baseline_mode'] = $installerResult.BaselineMode
    Write-AtomicJson -Path $journalPath -Value $journal
    if ((Get-Sha256 -Path (Join-Path $installFull 'agent.toml')) -ne (Get-Sha256 -Path $fullInstallerConfigBackupPath)) {
      throw 'full installer modified protected agent.toml identity configuration'
    }
    if (-not (Test-Path -LiteralPath $currentPath -PathType Leaf) -or (Get-Sha256 -Path $currentPath) -ne $expectedHash) {
      throw 'full installer completed but installed FDSensor does not match the task-pinned release hash'
    }
    if ([string]$setupPackage.RuntimeIdentitySha256) {
      Assert-InstalledRuntimeIdentity -InstallDirectory $installFull -ExpectedIdentitySha256 ([string]$setupPackage.RuntimeIdentitySha256)
    }
    $report['installed_sha256'] = Get-Sha256 -Path $currentPath
    Add-UpdateEvent -Status 'restarting' -Progress 90 -Detail @{ stage = 'full_installer_health_observation'; health_observe_ms = $HealthObserveMs }
    Set-UpdateStage -Stage 'health_observation'
    Wait-AgentHealthObservation -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
      -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath `
      -ObserveForMs $HealthObserveMs
    Add-UpdateEvent -Status 'health_check' -Progress 100 -Detail @{ stage = 'full_installer_health_passed'; upgrade_class = $UpgradeClass }
    $report['status'] = 'succeeded'
    Set-UpdateStage -Stage 'completed' -Status 'succeeded'
    Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
    return
  }
  $runtimePlan = @(Get-RuntimeUpdatePlan -StagedBinaryPath $stagedPath `
    -InstallDirectory $installFull -ManifestPath $RuntimeManifest `
    -Version $TargetVersion -Timestamp $stamp)
  Sync-RuntimePlanJournal
  if ($priorLastStatus -notin @('verified','installing','rolling_back')) {
    Add-UpdateEvent -Status $verifiedStatus -Progress 35 -Detail @{ stage = 'candidate_verified'; recovered = [bool]$priorLastStatus }
  }
  Set-UpdateStage -Stage "verified"

  $installingStatus = if ($Operation -eq 'rollback') { 'rolling_back' } else { 'installing' }
  if ($priorLastStatus -notin @('installing','rolling_back')) {
    Add-UpdateEvent -Status $installingStatus -Progress 50 -Detail @{ stage = 'stage_candidate'; recovered = [bool]$priorLastStatus }
  }
  Set-UpdateStage -Stage "stage_candidate"
  $report["previous_sha256"] = Get-Sha256 -Path $currentPath
  $journal['previous_sha256'] = $report['previous_sha256']
  $journal['backup_path'] = $backupPath
  $journal['failed_path'] = $failedPath
  Set-UpdateStage -Stage 'stage_candidate'
  Copy-Item -LiteralPath $stagedPath -Destination $candidatePath -Force
  if ((Get-Sha256 -Path $candidatePath) -ne $expectedHash) {
    throw "candidate Agent hash changed after local staging"
  }
  [UInt64]$runtimePeakBytes = 0
  foreach ($item in $runtimePlan) {
    # Source is already expanded; include staging, replacement and rollback copies.
    $runtimePeakBytes += [UInt64]((Get-Item -LiteralPath $item.SourcePath).Length * 3)
  }
  Assert-UpdateFreeSpace -Path $installFull -GrowthBytes $runtimePeakBytes
  Stage-RuntimeUpdatePlan -Plan $runtimePlan

  if ($DrainDelaySeconds -gt 0) {
    Set-UpdateStage -Stage "drain"
    Start-Sleep -Seconds $DrainDelaySeconds
  }
  if ($legacyLearningRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyBaseline }
  if ($legacyScriptRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyScripts -TargetReadsCas:$scriptTargetReadsCas }
  if ($legacyHistoryRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyHistory }
  if ($legacyOwnerManifestRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyOwnerManifest }
  Assert-UpdateStartDeadline -Deadline $DeadlineUnixMs -Provided $updateDeadlineProvided -Recovering $recoveringUpdate
  # Until the write returns, only the on-disk journal can decide whether stop is owed.
  $journalRecoveryUnverified = $true
  $journal['stop_intent'] = $true
  Set-UpdateStage -Stage "prepare_runtime"
  $journalRecoveryUnverified = $false
  Stop-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
    -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath
  if ($legacyScriptRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyScripts -TargetReadsCas:$scriptTargetReadsCas }
  if ($legacyHistoryRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyHistory }
  if ($legacyOwnerManifestRollback) { Assert-AgentStorageStartup -ExecutablePath $currentPath -LegacyOwnerManifest }
  $report["runtime_preparation"] = "$resolvedDeploymentMode-stopped"

  Set-UpdateStage -Stage "replace_runtime"
  Commit-RuntimeUpdatePlan -Plan $runtimePlan
  Set-UpdateStage -Stage "replace_binary"
  [System.IO.File]::Replace($candidatePath, $currentPath, $backupPath, $true)
  $replacementCommitted = $true
  $journal["replacement_committed"] = $true
  Set-UpdateStage -Stage "replacement_committed"
  if ((Get-Sha256 -Path $currentPath) -ne $expectedHash) {
    throw "installed Agent hash does not match the staged binary"
  }

  $restartingStatus = if ($Operation -eq 'rollback') { 'rolling_back' } else { 'restarting' }
  Add-UpdateEvent -Status $restartingStatus -Progress 80 -Detail @{ stage = 'start_new_runtime' }
  Set-UpdateStage -Stage "start_new_runtime"
  Start-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
    -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName `
    -ExecutablePath $currentPath -TimeoutSeconds $StartupTimeoutSeconds
  $report["installed_sha256"] = Get-Sha256 -Path $currentPath
  Add-UpdateEvent -Status $restartingStatus -Progress 90 -Detail @{
    stage = 'local_health_observation'; health_observe_ms = $HealthObserveMs; local_watchdog = 'observing'
  }
  Set-UpdateStage -Stage 'health_observation'
  Wait-AgentHealthObservation -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
    -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath `
    -ObserveForMs $HealthObserveMs
  $healthStatus = if ($Operation -eq 'rollback') { 'rollback_health_check' } else { 'health_check' }
  Add-UpdateEvent -Status $healthStatus -Progress 100 -Detail @{
    stage = 'local_health_observation_passed'; health_observe_ms = $HealthObserveMs; local_watchdog = 'passed'
  }
  $report["status"] = "succeeded"
  Set-UpdateStage -Stage "completed" -Status "succeeded"
  Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
  $snapshotPaths = @($backupPath) + @($runtimePlan | ForEach-Object { $_.BackupPath; $_.FailedPath })
  Invoke-PruneOldRollbackSnapshots -InstallDirectory $installFull -KeepRollbackSnapshots 2 -KeepFailedSnapshots 1 -PreserveTags (Get-SnapshotTagsFromPaths -Paths $snapshotPaths)
} catch {
  $failureMessage = $_.Exception.Message
  if ($journalRecoveryUnverified) {
    # Report separately. Do not overwrite unreadable/mismatched recovery
    # bytes, emit events into a guessed transaction, or touch its runtime.
    $report['status'] = 'failed'
    $report['rollback'] = 'recovery_blocked'
    $report['error'] = $failureMessage
    $report['error_type'] = $_.Exception.GetType().FullName
    $report['stage'] = 'journal_recovery_unverified'
  } else {
  if ($failureMessage -match '^(INSTALL_[A-Z_]+)\|') {
    $report['error_code'] = $Matches[1]
    if ($failureMessage -match 'installer_exit_code=([0-9-]+)') { $report['installer_exit_code'] = [int]$Matches[1] }
    if ($failureMessage -match 'log_sha256=([0-9a-fA-F]{64})') { $report['installer_log_sha256'] = $Matches[1].ToLowerInvariant() }
    if ($failureMessage -match 'log_size=([0-9]+)') { $report['installer_log_size'] = [UInt64]$Matches[1] }
    if ($failureMessage -match 'original_size=([0-9]+)') { $report['installer_log_original_size'] = [UInt64]$Matches[1] }
    $hasInstallerLogEvidence = [string]$report['installer_log_sha256'] -match '^[0-9a-f]{64}$' -and [UInt64]$report['installer_log_size'] -gt 0
    $report['installer_log_status'] = if ($report['error_code'] -eq 'INSTALL_LOG_UNAVAILABLE') { 'missing' } elseif ($report['error_code'] -eq 'INSTALL_LOG_TOO_LARGE') { 'too_large' } elseif ($hasInstallerLogEvidence) { 'ready' } else { 'not_produced' }
    if ($TaskId -and $CommandId -and $hasInstallerLogEvidence) {
      $report['installer_log_evidence_id'] = Get-InstallerEvidenceId -TaskId $TaskId -CommandId $CommandId
      if ($report['installer_log_sha256']) {
        $report['installer_log_storage_key'] = "evidence/$($report['installer_log_evidence_id'])/$($report['installer_log_sha256']).log"
      }
      $logLeaf = Split-Path -Leaf (Get-InstallerLogPath -TaskId $TaskId -CommandId $CommandId)
      $logLeaf = "$logLeaf.redacted"
      $journal['installer_log_file'] = $logLeaf
      $journal['installer_log_sha256'] = [string]$report['installer_log_sha256']
      $journal['installer_log_size'] = if ($report['installer_log_size']) { [UInt64]$report['installer_log_size'] } else { [UInt64]0 }
      $journal['installer_log_original_size'] = if ($report['installer_log_original_size']) { [UInt64]$report['installer_log_original_size'] } else { [UInt64]0 }
      $journal['installer_log_evidence_id'] = $report['installer_log_evidence_id']
      $journal['installer_log_storage_key'] = [string]$report['installer_log_storage_key']
      $journal['installer_evidence_status'] = [string]$report['installer_log_status']
    }
    $failureMessage = $report['error_code']
  } elseif ($failureMessage -ceq 'UPDATE_DEADLINE_EXPIRED|runtime_stop_not_started') {
    $report['error_code'] = 'UPDATE_DEADLINE_EXPIRED'
    $failureMessage = $report['error_code']
  }
  if (-not $journal['failed_stage']) {
    # Keep first-cause diagnostics local. Adding event-detail fields would
    # make an older restored Agent reject the pending event projection.
    $journal['failed_stage'] = $report['stage']
    $journal['error_code'] = $report['error_code']
    $journal['first_error'] = $failureMessage
  }
  $report['failed_stage'] = $journal['failed_stage']
  $report['first_error'] = $journal['first_error']
  if ($journal['error_code']) { $report['error_code'] = $journal['error_code'] }
  $report["error"] = $failureMessage
  $report["error_type"] = $_.Exception.GetType().FullName
  $report["error_position"] = $_.InvocationInfo.PositionMessage
  $report["error_stack"] = $_.ScriptStackTrace
  $report["status"] = "failed"

  $runtimeCommitted = @($runtimePlan | Where-Object { $_.Committed }).Count -gt 0
  if ($UpgradeClass -eq 'installer_required' -and $fullInstallerStarted -and (Test-Path -LiteralPath $fullInstallerBackupPath -PathType Container)) {
    try {
      # Installer descendants can start SCM/task runtimes. Seal that writer
      # tree first, then stop the managed runtime, then restore the mirror.
      $fullInstallerRecoveryBlocked = $true
      Confirm-FullInstallerQuiesced
      $fullInstallerRecoveryBlocked = $false
      if ($report['error_code'] -in @('INSTALL_TIMEOUT','INSTALL_INTERRUPTED')) { Save-FullInstallerFailureLog }
      Set-UpdateStage -Stage 'rollback_full_installer_started'
      Stop-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath
      if ($resolvedDeploymentMode -eq 'scheduled_task') {
        # Release temporary PowerShell objects before starting robocopy and restoring the scheduled task.
        [GC]::Collect()
      }
      Invoke-FullInstallerRuntimeMirror -Source $fullInstallerBackupPath -Destination $installFull -Stage 'restore'
      Assert-RollbackRuntimeIdentity -Directory $installFull -Journal $journal
      if (Test-Path -LiteralPath $fullInstallerConfigBackupPath -PathType Leaf) {
        Copy-Item -LiteralPath $fullInstallerConfigBackupPath -Destination (Join-Path $installFull 'agent.toml') -Force
      }
      if ($resolvedDeploymentMode -eq 'scheduled_task') {
        Restore-AgentTaskDefinition -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath `
          -Path $fullInstallerTaskBackupPath -ExpectedSha256 $journal['full_installer_task_backup_sha256']
      }
      Start-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath `
        -WindowsServiceName $ServiceName -ExecutablePath $currentPath -TimeoutSeconds $StartupTimeoutSeconds
      $rollbackObserveMs = [UInt64][Math]::Min([double]$HealthObserveMs, 60000.0)
      Wait-AgentHealthObservation -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath `
        -WindowsServiceName $ServiceName -ExecutablePath $currentPath -ObserveForMs $rollbackObserveMs
      $report['rollback'] = 'succeeded'
      $report['status'] = 'failed_rolled_back'
      $report['installed_sha256'] = Get-Sha256 -Path $currentPath
      Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{ stage = 'full_installer_rollback_completed'; rolled_back = $true; error = $report['error'] }
      Set-UpdateStage -Stage 'rollback_completed' -Status 'failed_rolled_back'
    } catch {
      $report['rollback'] = 'failed'
      $report['error'] = "$failureMessage; full installer rollback failed: $($_.Exception.Message)"
      Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{ stage = 'full_installer_rollback_failed'; rolled_back = $false; error = $report['error'] }
      if ($fullInstallerRecoveryBlocked) {
        # Keep the existing AtStartup recovery task and original work. This
        # remains reenterable after reboot; it is not a terminal rollback.
        $journal['error'] = $report['error']
        Set-UpdateStage -Stage 'full_installer_recovery_blocked'
      } else { Set-UpdateStage -Stage 'rollback_failed' -Status 'failed' }
    }
	} elseif ($UpgradeClass -eq 'installer_required' -and $fullInstallerStarted) {
	  $report['rollback'] = 'failed'
	  $report['error'] = "$failureMessage; full installer rollback backup is unavailable; refusing to start an unverified mixed Runtime"
	  Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
		stage = 'full_installer_rollback_backup_missing'; rolled_back = $false; runtime_restarted = $false; error = $report['error']
	  }
	  Set-UpdateStage -Stage 'rollback_failed' -Status 'failed'
	} elseif ($replacementCommitted -or $runtimeCommitted -or $resumeRollback) {
    try {
      Set-UpdateStage -Stage "rollback_started"
      Stop-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath
      if ($replacementCommitted) {
        Set-UpdateStage -Stage "rollback_restore_binary"
        if (-not (Test-Path -LiteralPath $backupPath -PathType Leaf)) {
          throw "Agent binary rollback backup missing: $backupPath"
        }
        $restoreCandidate = "$backupPath.restore"
        Copy-Item -LiteralPath $backupPath -Destination $restoreCandidate -Force
        if (Test-Path -LiteralPath $currentPath -PathType Leaf) {
          [System.IO.File]::Replace($restoreCandidate, $currentPath, $failedPath, $true)
        } else {
          Move-Item -LiteralPath $restoreCandidate -Destination $currentPath -Force
        }
        $replacementCommitted = $false
        $journal['replacement_committed'] = $false
        Set-UpdateStage -Stage 'rollback_binary_restored'
      }
      Set-UpdateStage -Stage "rollback_restore_runtime"
      Rollback-RuntimeUpdatePlan -Plan $runtimePlan
      Set-UpdateStage -Stage "rollback_start_runtime"
      Start-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
        -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName `
        -ExecutablePath $currentPath -TimeoutSeconds $StartupTimeoutSeconds
      $rollbackObserveMs = [UInt64][Math]::Min([double]$HealthObserveMs, 60000.0)
      Set-UpdateStage -Stage 'rollback_health_observation'
      Wait-AgentHealthObservation -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
        -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName -ExecutablePath $currentPath `
        -ObserveForMs $rollbackObserveMs
      $report["rollback"] = "succeeded"
      $report["status"] = "failed_rolled_back"
      $report["installed_sha256"] = Get-Sha256 -Path $currentPath
      if ($Operation -eq 'rollback') {
        Add-UpdateEvent -Status 'rollback_health_check' -Progress 100 -Detail @{
          stage = 'rollback_runtime_healthy'; health_observe_ms = $HealthObserveMs
        }
        Set-UpdateStage -Stage "rollback_health_check"
      } else {
        Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
          stage = 'rollback_completed'; rolled_back = $true; local_watchdog = $true; error = $report['error']
        }
      }
      Set-UpdateStage -Stage "rollback_completed" -Status "failed_rolled_back"
    } catch {
      $report["rollback"] = "failed"
      $report["error"] = "$failureMessage; rollback failed: $($_.Exception.Message)"
      Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
        stage = 'rollback_failed'; rolled_back = $false; error = $report['error']
      }
      Set-UpdateStage -Stage "rollback_failed" -Status "failed"
    }
  } elseif (($report['error_code'] -eq 'UPDATE_DEADLINE_EXPIRED' -and -not $recoveringUpdate) -or
      ($Operation -eq 'rollback' -and -not $recoveringUpdate -and -not $journal['stop_intent']) -or
      ($UpgradeClass -eq 'installer_required' -and -not $journal['stop_intent'])) {
    # An admission or learning compatibility refusal before stop intent must
    # not turn into a stop/start cycle through the generic recovery branch.
    Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{ stage = 'failed_before_stop'; error = $report['error'] }
    Set-UpdateStage -Stage 'failed_before_stop' -Status 'failed'
  } elseif (Test-Path -LiteralPath $currentPath -PathType Leaf) {
    try {
      Set-UpdateStage -Stage "recovery_start_runtime"
      Start-AgentRuntime -Mode $resolvedDeploymentMode -TaskName $ScheduledTaskName `
        -TaskPath $ScheduledTaskPath -WindowsServiceName $ServiceName `
        -ExecutablePath $currentPath -TimeoutSeconds $StartupTimeoutSeconds
      $report["rollback"] = "not_required_runtime_restarted"
      $report["status"] = "failed_recovered"
      $report["installed_sha256"] = Get-Sha256 -Path $currentPath
      Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
        stage = 'recovery_completed'; runtime_recovered = $true; error = $report['error']
      }
      Set-UpdateStage -Stage "recovery_completed" -Status "failed_recovered"
    } catch {
      $report["rollback"] = "failed"
      $report["error"] = "$failureMessage; runtime recovery failed: $($_.Exception.Message)"
      Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
        stage = 'recovery_failed'; runtime_recovered = $false; error = $report['error']
      }
      Set-UpdateStage -Stage "recovery_failed" -Status "failed"
    }
  } else {
    Add-UpdateEvent -Status 'failed' -Progress 100 -Detail @{
      stage = 'failed_before_stop'; error = $report['error']
    }
    Set-UpdateStage -Stage "failed_before_stop" -Status "failed"
  }
  }
} finally {
  if ($fullInstallerOwner) { $fullInstallerOwner.Dispose() }
  if (-not $journalRecoveryUnverified) {
    Remove-Item -LiteralPath $candidatePath -Force -ErrorAction SilentlyContinue
    foreach ($item in @($runtimePlan)) {
      Remove-Item -LiteralPath $item.CandidatePath -Force -ErrorAction SilentlyContinue
      Remove-Item -LiteralPath "$($item.BackupPath).restore" -Force -ErrorAction SilentlyContinue
    }
  }
  if ($report['status'] -in @('succeeded','failed_rolled_back')) {
    Remove-Item -LiteralPath $fullInstallerConfigBackupPath -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fullInstallerTaskBackupPath -Force -ErrorAction SilentlyContinue
  }
  $report["runtime_files"] = @($runtimePlan | ForEach-Object {
    [ordered]@{
      name = $_.Name
      expected_sha256 = $_.ExpectedSha256
      target_existed = $_.TargetExisted
      status = $_.Status
    }
  })
  $report["completed_at"] = (Get-Date).ToUniversalTime().ToString("o")
  try {
    Write-UpdateReport -Path $reportPath -Report $report
  } catch {
    Write-Error ("failed to persist Agent update report: " + $_.Exception.Message)
  }
  if (-not $journalRecoveryUnverified -and -not $fullInstallerRecoveryBlocked -and -not [string]::IsNullOrWhiteSpace($UpdaterTaskName)) {
    try {
      Unregister-ScheduledTask -TaskName $UpdaterTaskName -Confirm:$false -ErrorAction Stop
    } catch {
      Write-Warning ("failed to remove temporary Agent updater task: " + $_.Exception.Message)
    }
  }
  if ($report['status'] -in @('succeeded','failed_rolled_back')) {
    Remove-CurrentUpdateWork -Directory $StagingDirectory -StagedPath $stagedPath -SafeCommandId $safeCommandId
  } else {
    Write-Warning ("preserving Agent update work for recovery: " + (Split-Path -Parent $stagedPath))
  }
}

if ($report["status"] -ne "succeeded") {
  Write-Error ("Agent update failed: " + $report["error"])
  exit 1
}

Write-Output ($report | ConvertTo-Json -Depth 8 -Compress)
exit 0
