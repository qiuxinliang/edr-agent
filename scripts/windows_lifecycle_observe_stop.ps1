function Start-LifecycleStopObservation([string]$ServiceName, [string]$InstallDir, [string]$EvidenceDir) {
  $serviceFilter = "Name='{0}'" -f $ServiceName.Replace("'","''")
  $owner = Get-CimInstance Win32_Service -Filter $serviceFilter -ErrorAction Stop
  if ($owner.State -ne 'Running' -or $owner.ProcessId -eq 0) {
    throw 'First-hop observation requires the running baseline service'
  }
  $baseline = Get-Process -Id $owner.ProcessId -ErrorAction Stop
  $binary = Join-Path $InstallDir 'FDSensor.exe'
  if ($baseline.Path -ine $binary) { throw 'First-hop observation service path mismatch' }
  $birthTicks = $baseline.StartTime.ToUniversalTime().Ticks
  $samples = Join-Path $EvidenceDir 'old-updater-scm.jsonl'
  $agentLog = Join-Path $InstallDir 'logs\agent.log'
  $outputLog = Join-Path $EvidenceDir 'old-updater-agent-shutdown.log'
  $job = Start-Job -ArgumentList $serviceFilter,$baseline.Id,$birthTicks,$samples,$agentLog,$outputLog -ScriptBlock {
    param($serviceFilter,$baselineId,$birthTicks,$samples,$agentLog,$outputLog)
    $ErrorActionPreference = 'Stop'
    $timer = [Diagnostics.Stopwatch]::StartNew()
    try {
      do {
        $service = Get-CimInstance Win32_Service -Filter $serviceFilter -Property State,CheckPoint,WaitHint,ProcessId
        $current = Get-Process -Id $baselineId -ErrorAction SilentlyContinue
        $sameGeneration = $false
        if ($current) {
          try { $sameGeneration = $current.StartTime.ToUniversalTime().Ticks -eq $birthTicks }
          catch [InvalidOperationException] { if (-not $current.HasExited) { throw } }
        }
        [ordered]@{
          utc = [DateTime]::UtcNow.ToString('o'); elapsed_ms = $timer.ElapsedMilliseconds
          state = $service.State; checkpoint = $service.CheckPoint; wait_hint_ms = $service.WaitHint
          owner_pid = $service.ProcessId; baseline_pid = $baselineId
          baseline_born_utc = [DateTime]::new($birthTicks,[DateTimeKind]::Utc).ToString('o')
          baseline_alive = $sameGeneration
        } | ConvertTo-Json -Compress | Add-Content -LiteralPath $samples -Encoding utf8
        if (-not $sameGeneration) { break }
        Start-Sleep -Milliseconds 500
      } while ($timer.Elapsed.TotalSeconds -lt 125)
    } finally {
      if (Test-Path -LiteralPath $agentLog -PathType Leaf) {
        Get-Content -LiteralPath $agentLog -Tail 200 |
          Where-Object { $_ -match '\[(shutdown|collector|preprocess|process-evidence)\].{0,160}(shutdown|stop|join|drain|cleanup)' } |
          ForEach-Object { $_.Substring(0,[Math]::Min($_.Length,300)) } |
          Set-Content -LiteralPath $outputLog -Encoding utf8
      }
    }
  }
  $ready = [Diagnostics.Stopwatch]::StartNew()
  while (-not (Test-Path -LiteralPath $samples) -and $job.State -in @('NotStarted','Running') -and $ready.Elapsed.TotalSeconds -lt 15) {
    Start-Sleep -Milliseconds 100
  }
  if (-not (Test-Path -LiteralPath $samples)) {
    Complete-LifecycleStopObservation $job
    throw 'First-hop SCM sampler did not record the running baseline'
  }
  return $job
}

function Complete-LifecycleStopObservation($Job) {
  try {
    $null = Wait-Job -Job $Job -Timeout 135
    Receive-Job -Job $Job -ErrorAction Stop
  } catch {
    Write-Warning ("First-hop sampling error: " + $_.Exception.Message)
  } finally {
    Remove-Job -Job $Job -Force
  }
}
