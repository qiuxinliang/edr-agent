# Windows PowerShell lab only. Uses the existing event channels. Log no event bodies.
param([Parameter(Mandatory=$true)][string] $Executable)
$ErrorActionPreference = "Stop"
$exe = (Get-Item -LiteralPath $Executable).FullName
function ConvertTo-UnixNs([DateTime] $time) {
    return ($time.ToUniversalTime().Ticks - 621355968000000000L) * 100L
}
function Test-EventLogCapture([int] $size, [string] $mode) {
    $marker = "EDR4104" + [Guid]::NewGuid().ToString("N")
    $source = ("[void]0 #" + $marker).PadRight($size, [char]65)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $prefix = $source.Substring(0, [Math]::Min($size,65536))
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($prefix))).Replace("-", "").ToLowerInvariant()
    } finally { $sha.Dispose() }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exe
    $start.Arguments = "$PID $size $hash $mode"
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $receiver = [Diagnostics.Process]::Start($start)
    try {
        $ready = $receiver.StandardOutput.ReadLineAsync()
        if (!$ready.Wait(5000) -or $ready.Result -ne "ready") { throw "Subscription failed" }
        $start.RedirectStandardOutput = $false
        $start.Arguments = "--fixture-child"
        $child = [Diagnostics.Process]::Start($start)
        try {
            $childId = $child.Id
            if (!$child.WaitForExit(5000) -or $child.ExitCode -ne 0) { throw "Fixture child failed" }
        } finally {
            if (!$child.HasExited) { $child.Kill() }
            $child.Dispose()
        }
        & ([scriptblock]::Create($source))
        if (!$receiver.WaitForExit(15000)) { throw "Receiver timeout" }
        $out = $receiver.StandardOutput.ReadToEnd() -split "\r?\n"
        if ($receiver.ExitCode -ne 0) { throw "Receiver exit $($receiver.ExitCode)" }
    } finally {
        if (!$receiver.HasExited) { $receiver.Kill() }
        $receiver.Dispose()
    }
    $creator = "0x{0:x}" -f $PID
    $new = "0x{0:x}" -f $childId
    $x = "*[System[EventID=4688 and TimeCreated[timediff(@SystemTime) <= 30000]] and EventData[Data[@Name='NewProcessId']='$new' and Data[@Name='ProcessId']='$creator']]"
    $sec = @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 2)
    if ($sec.Count -ne 1 -or $out -notcontains "process=$childId time=$(ConvertTo-UnixNs $sec[0].TimeCreated)") { throw "4688 source mismatch" }
    $x = "*[System[EventID=4104 and Execution[@ProcessID=$PID] and TimeCreated[timediff(@SystemTime) <= 30000]]]"
    $events = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath $x -MaxEvents 32
    $first = $events | Where-Object { ([string]$_.Properties[2].Value).Contains($marker) } | Select-Object -First 1
    if (!$first) { throw "4104 marker missing" }
    $parts = @($events | Where-Object { $_.Properties[3].Value -eq $first.Properties[3].Value } | Sort-Object { [int]$_.Properties[0].Value })
    if ($parts.Count -ne [int]$first.Properties[1].Value -or ($parts.Count -gt 1) -ne ($size -gt 65536) -or
        (($parts | ForEach-Object { $_.Properties[2].Value }) -join "") -cne $source) { throw "4104 parts mismatch" }
    $times = @($parts | ForEach-Object { "script=$size time=$(ConvertTo-UnixNs $_.TimeCreated)" })
    if (!($times | Where-Object { $out -contains $_ })) { throw "4104 event time mismatch" }
    Write-Output "verified callbacks $($out[0]) 4688=1 4104=1 parts=$($parts.Count) bytes=$size source_time=exact tree=$mode"
}
foreach ($mode in @("stale","fresh")) {
    Test-EventLogCapture 6144 $mode
    Test-EventLogCapture 73728 $mode
}
