# Optional diagnostics. The original percentage and rejection checks below
# remain authoritative, including for older Agents without per-bus counters.
function Test-LifecycleLegacyWatchdog([string]$Line) {
  # 3.2.790 through 3.2.797 end at dropped. A process-times failure
  # also lacks tick_ms, but must not qualify as a legacy sample.
  return $Line -match ' hw_hits=\d+ dropped=\d+\s*$'
}

function Get-LifecycleBusSample([string]$Line, [long]$ProcessId, [long]$Born100ns,
    [int]$Percent, [long]$Dropped) {
  $fields = [ordered]@{}
  foreach ($pair in [regex]::Matches($Line, ' (tick_ms|pid|born_100ns|capacity|used|pushed|ordinary_rejected|p0_rejected|cpu_100ns|working_set|read_bytes|write_bytes)=(\d+)(?=\s|$)')) {
    $key = $pair.Groups[1].Value
    [long]$n = 0
    if ($fields.Contains($key) -or -not [long]::TryParse($pair.Groups[2].Value, [ref]$n)) { return }
    $fields[$key] = $n
  }
  foreach ($key in 'tick_ms','pid','born_100ns','capacity','used','pushed','ordinary_rejected','p0_rejected','cpu_100ns') {
    if (-not $fields.Contains($key)) { return }
  }
  if ($fields.pid -ne $ProcessId -or $fields.born_100ns -ne $Born100ns -or
      $fields.capacity -le 0 -or $fields.used -gt $fields.capacity -or $fields.used -gt $fields.pushed -or
      [Math]::Floor(100.0 * $fields.used / $fields.capacity) -ne $Percent -or
      $fields.ordinary_rejected + $fields.p0_rejected -ne $Dropped) { return }
  # Popped counts transfers from the bus, not completed analysis or uploads.
  $fields['popped'] = $fields.pushed - $fields.used
  [pscustomobject]$fields
}

function Invoke-LifecycleMaintenanceDrainObservation(
    [string]$Version, [string]$UpdaterSha256, [string]$BaselineBinarySha256,
    [switch]$ObserveOnly, [switch]$RequirePressure, [switch]$LeaveStopped, [long]$LogOffset = 0,
    [ValidatePattern('^[a-z-]+$')][string]$ReceiptName = 'maintenance-drain') {
  if ($env:GITHUB_ACTIONS -cne 'true' -or $RuntimeMode -cne 'service' -or $SignedPublisherValidation -or
      $Version -cnotin @($BaselineVersion,$TargetVersion) -or $BaselineBinarySha256 -cnotmatch '^[0-9a-f]{64}$') {
    throw 'Maintenance drain observation requires the verified disposable native service baseline'
  }
  if ($ObserveOnly -and ($LeaveStopped -or $RequirePressure -or $LogOffset -ne 0)) {
    throw 'Passive observation accepts only fresh log samples and cannot request a service stop'
  }
  $binary = Join-Path $InstallDir 'FDSensor.exe'
  if ((Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $BaselineBinarySha256) {
    throw 'Maintenance baseline installed binary digest mismatch'
  }
  $updater = Wait-LifecycleEmbeddedUpdater $Version $UpdaterSha256
  $filter = "Name='{0}'" -f $ServiceName.Replace("'","''")
  $original = Get-CimInstance Win32_Service -Filter $filter
  $proc = Get-Process -Id $original.ProcessId
  $null = $proc.Handle
  $oldBirth = $proc.StartTime.ToUniversalTime()
  if ($original.State -cne 'Running' -or $proc.Path -ine $binary) { throw 'Baseline service identity mismatch' }

  $path = Join-Path $InstallDir 'logs\agent.log'
  $receipt = [ordered]@{
    version=$Version; pid=$proc.Id; born_utc=$oldBirth.ToString('o')
    binary_sha256=$BaselineBinarySha256; updater_sha256=$UpdaterSha256
    verdict='observation_failed'; high_pressure_observed=$false; stop_requested=$false
  }
  $samples = [Collections.Generic.List[object]]::new()
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $stream = $null
  $tail = ''
  $ready = $false
  $caughtUp = $false
  $lastLow = $null
  try {
    $stream = [IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
    # Passive preflight must see new watchdog reports from this running service.
    # The prior installation can have written low-pressure samples to this log.
    if ($ObserveOnly) { $LogOffset = $stream.Length }
    if ($LogOffset -lt 0 -or $LogOffset -gt $stream.Length) { throw 'Agent log generation is unavailable' }
    $null = $stream.Seek($LogOffset,[IO.SeekOrigin]::Begin)
    $buffer = [byte[]]::new(65536)
    # The upgraded service first reported zero load at 852 s on AMD64.
    # Allow another ten minutes for backlog variance and a second fresh sample.
    # This observation does not extend any updater, service or installer deadline.
    $windowSeconds = if ($ObserveOnly -and $ReceiptName -ceq 'before-candidate-timeout') { 1500 } else { 900 }
    $receipt.observation_budget_seconds = $windowSeconds
    while ($clock.Elapsed.TotalSeconds -lt $windowSeconds) {
      if ($proc.HasExited) { throw 'Baseline process exited during maintenance observation' }
      $length = $stream.Read($buffer,0,$buffer.Length)
      if ($length -eq 0) {
        Start-Sleep -Seconds 2
        continue
      }
      if ($stream.Position - $LogOffset -gt 16777216) { throw 'Maintenance observation exceeded the log read budget' }
      $lines = ($tail + [Text.Encoding]::ASCII.GetString($buffer,0,$length)) -split "`n"
      $tail = $lines[-1]
      foreach ($line in $lines | Select-Object -SkipLast 1) {
        if ($line.StartsWith('[self_protect] watchdog bus_snapshot=unavailable')) {
          $lastLow = $null
          $ready = $false
          $samples.Add([pscustomobject]@{elapsed_ms=$clock.ElapsedMilliseconds; watchdog=$true; bus_known=$false})
          continue
        }
        if ($line -match '^\[self_protect\] (?:watchdog .*?bus_pct=|event bus usage )(?<used>\d+).*?dropped=(?<drops>\d+)') {
          $pct = [int]$Matches.used
          $drops = [long]$Matches.drops
          $watchdog = $line.StartsWith('[self_protect] watchdog ')
          $sample = [ordered]@{elapsed_ms=$clock.ElapsedMilliseconds; bus_pct=$pct; dropped=$drops; watchdog=$watchdog}
          if ($watchdog -and -not (Test-LifecycleLegacyWatchdog $line)) {
            $flow = Get-LifecycleBusSample $line $proc.Id $oldBirth.ToFileTimeUtc() $pct $drops
            if ($flow) { $sample['bus'] = $flow }
            else {
              # A partial or foreign new-format sample cannot confirm readiness.
              $sample['bus_known'] = $false
              $samples.Add([pscustomobject]$sample)
              $lastLow = $null
              $ready = $false
              continue
            }
          }
          $samples.Add([pscustomobject]$sample)
          if ($pct -ge 95) { $receipt.high_pressure_observed = $true }
          if ($pct -gt 0) { $lastLow = $null; $ready = $false }
          if ($watchdog -and $pct -eq 0) {
            $ready = (-not $RequirePressure -or $receipt.high_pressure_observed) -and $lastLow -and
                $lastLow.drops -eq $drops -and ($clock.ElapsedMilliseconds - $lastLow.at) -ge 50000
            $lastLow = @{drops=$drops;at=$clock.ElapsedMilliseconds}
          }
        }
      }
      if ($ready -and $stream.Position -eq $stream.Length) {
        $caughtUp = $true
        break
      }
    }
    if ($ObserveOnly) {
      if (-not $caughtUp) {
        $receipt.verdict = 'drain_not_observed'
        throw "Timed out waiting for a stable low-pressure window before $ReceiptName"
      }
      $current = Get-CimInstance Win32_Service -Filter $filter
      if ($proc.HasExited -or $current.ProcessId -ne $proc.Id -or $current.State -cne 'Running') {
        throw "Service generation changed during $ReceiptName"
      }
      $receipt.verdict = 'low_pressure_observed'
      return
    }
    if (-not $caughtUp) {
      $receipt.verdict = if ($receipt.high_pressure_observed -or -not $RequirePressure) {'drain_not_observed'} else {'comparable_pressure_not_observed'}
      return
    }

    # The rounded percentage is only a signal to attempt the existing stop on
    # this test host. The installed updater's own stop barrier still applies.
    $tokens=$null; $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile($updater,[ref]$tokens,[ref]$errors)
    $stopParameter=@($ast.ParamBlock.Parameters | Where-Object {$_.Name.VariablePath.UserPath -eq 'StopTimeoutSeconds'})
    $definitions=@($ast.FindAll({param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
        $node.Name -in @('Get-AgentProcesses','Stop-AgentRuntime')},$true))
    if ($errors.Count -or $stopParameter.Count -ne 1 -or $definitions.Count -ne 2) {
      throw 'Original updater stop boundary could not be verified'
    }
    $script:StopTimeoutSeconds=[int]$stopParameter[0].DefaultValue.SafeGetValue()
    foreach ($definition in $definitions) { Invoke-Expression $definition.Extent.Text }
    if ($proc.HasExited -or (Get-CimInstance Win32_Service -Filter $filter).ProcessId -ne $proc.Id) {
      throw 'Original service generation changed before maintenance stop'
    }
    $receipt.stop_requested=$true
    $receipt.stop_budget_seconds=$script:StopTimeoutSeconds
    $stopClock=[Diagnostics.Stopwatch]::StartNew()
    Stop-AgentRuntime -Mode service -TaskName '' -TaskPath '\' -WindowsServiceName $ServiceName -ExecutablePath $binary
    $receipt.stop_ms=$stopClock.ElapsedMilliseconds
    $stopped=Get-CimInstance Win32_Service -Filter $filter
    $receipt.scm_exit=$stopped.ExitCode
    $receipt.service_exit=$stopped.ServiceSpecificExitCode
    if ($stopped.State -cne 'Stopped' -or $stopped.ExitCode -ne 0 -or
        $stopped.ServiceSpecificExitCode -ne 0 -or -not $proc.HasExited) {
      throw 'Maintenance stop failed to establish a clean service exit'
    }
    if ($LeaveStopped) {
      $receipt.verdict = 'clean_stop_verified'
      return
    }
    Start-Service -Name $ServiceName
    Assert-InstalledRuntime $Version 'maintenance-original-restart' (-not $SkipSetupRollback)
    $restarted=Get-CimInstance Win32_Service -Filter $filter
    $newProcess=Get-Process -Id $restarted.ProcessId
    if ($newProcess.Path -ine $binary -or $newProcess.StartTime.ToUniversalTime() -le $oldBirth -or
        (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash.ToLowerInvariant() -cne $BaselineBinarySha256) {
      throw 'Maintenance recovery did not restart the verified original runtime'
    }
    $receipt.restarted_pid=$restarted.ProcessId
    $receipt.verdict='original_stop_restart_verified'
  } catch {
    $receipt.error=$_.Exception.Message
    throw
  } finally {
    if ($stream) { $stream.Dispose() }
    $proc.Dispose()
    $receipt.elapsed_ms=$clock.ElapsedMilliseconds
    $receipt.samples=$samples.ToArray()
    $receipt | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath (Join-Path $EvidenceDir ($ReceiptName+'.json')) -Encoding utf8
  }
}
