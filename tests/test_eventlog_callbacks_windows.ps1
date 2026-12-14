# Windows PowerShell lab only. Uses the existing event channels. Log no event bodies.
param([Parameter(Mandatory=$true)][string] $Executable, [switch] $Shadow, [switch] $NativeFlow)
$ErrorActionPreference = "Stop"
if ($NativeFlow) { $Shadow = $true }
$exe = (Get-Item -LiteralPath $Executable).FullName
function ConvertTo-UnixNs([DateTime] $time) {
    return ($time.ToUniversalTime().Ticks - 621355968000000000L) * 100L
}
function Get-ChildReceipt([Diagnostics.Process] $child, [string] $tag) {
    try {
        if (!$child.WaitForExit(5000) -or $child.ExitCode -ne 0) { throw "Fixture child failed" }
        return [ordered]@{pid=$child.Id; tag=$tag; created=(ConvertTo-UnixNs $child.StartTime); exited=(ConvertTo-UnixNs $child.ExitTime)}
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.Dispose()
    }
}
function Confirm-ChildReceipt($receipt, $lines) {
    $creator = "0x{0:x}" -f $PID
    $new = "0x{0:x}" -f $receipt.pid
    $x = "*[System[EventID=4688 and TimeCreated[timediff(@SystemTime) <= 30000]] and EventData[Data[@Name='NewProcessId']='$new' and Data[@Name='ProcessId']='$creator']]"
    $sec = @(Get-WinEvent -LogName Security -FilterXPath $x -MaxEvents 2)
    if ($sec.Count -ne 1) { throw "4688 source ambiguous" }
    $fields = @{}
    foreach ($item in ([xml]$sec[0].ToXml()).Event.EventData.Data) { $fields[$item.Name] = $item.'#text' }
    $receipt.record = $sec[0].RecordId
    $receipt.t = ConvertTo-UnixNs $sec[0].TimeCreated
    $expected = "process=$($receipt.pid) time=$($receipt.t)"
    if ($receipt.tag) {
        $expected += " tag=$($receipt.tag)"
        if (!$fields.CommandLine.EndsWith("--fixture-child $($receipt.tag)")) { throw "4688 action mismatch" }
    }
    if ($fields.NewProcessName -ne $exe -or $lines -notcontains $expected) { throw "4688 source mismatch" }
}
function Test-EventLogCapture([int] $size, [string] $mode) {
    $marker = "EDR4104" + [Guid]::NewGuid().ToString("N")
    $source = ("[void]0 #" + $marker).PadRight($size, [char]65)
    $siblingTag = ""
    if ($Shadow) {
        $siblingTag = [Guid]::NewGuid().ToString("N")
        $actionTag = [Guid]::NewGuid().ToString("N")
        $source = ('$start.Arguments = "--fixture-child ' + $actionTag + '"; [Diagnostics.Process]::Start($start) #' + $marker).PadRight($size, [char]65)
    }
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $prefix = $source.Substring(0, [Math]::Min($size,65536))
        $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($prefix))).Replace("-", "").ToLowerInvariant()
    } finally { $sha.Dispose() }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exe
    $start.Arguments = "$PID $size $hash $mode"
    if ($NativeFlow) { $start.Arguments += " --native-flow" }
    elseif ($Shadow) { $start.Arguments += " --shadow" }
    $start.UseShellExecute = $false
    $start.RedirectStandardOutput = $true
    $receiver = [Diagnostics.Process]::Start($start)
    try {
        $ready = $receiver.StandardOutput.ReadLineAsync()
        if (!$ready.Wait(5000) -or $ready.Result -ne "ready") { throw "Subscription failed" }
        $start.RedirectStandardOutput = $false
        $start.Arguments = "--fixture-child"
        if ($Shadow) { $start.Arguments += " $siblingTag" }
        $sibling = Get-ChildReceipt ([Diagnostics.Process]::Start($start)) $siblingTag
        if ($Shadow) {
            # UtcNow can still precede ExitTime after WaitForExit has succeeded.
            # Wait for an observable boundary before invoking the marked script.
            $watch = [Diagnostics.Stopwatch]::StartNew()
            do {
                $before = ConvertTo-UnixNs ([DateTime]::UtcNow)
                if ($before -gt $sibling.exited) { break }
                if ($watch.ElapsedMilliseconds -ge 500) { throw "Fixture clock did not advance past exit" }
                Start-Sleep -Milliseconds 1
            } while ($true)
        }
        $result = & ([scriptblock]::Create($source))
        if ($Shadow) { $action = Get-ChildReceipt $result $actionTag }
        if (!$receiver.WaitForExit(15000)) { throw "Receiver timeout" }
        $out = $receiver.StandardOutput.ReadToEnd() -split "\r?\n"
        if ($receiver.ExitCode -ne 0) { throw "Receiver exit $($receiver.ExitCode)" }
    } finally {
        if (!$receiver.HasExited) { $receiver.Kill() }
        $receiver.Dispose()
    }
    Confirm-ChildReceipt $sibling $out
    if ($Shadow) { Confirm-ChildReceipt $action $out }
    $x = "*[System[EventID=4104 and Execution[@ProcessID=$PID] and TimeCreated[timediff(@SystemTime) <= 30000]]]"
    $events = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath $x -MaxEvents 32
    $hits = @($events | Where-Object { ([string]$_.Properties[2].Value).Contains($marker) })
    if ($hits.Count -ne 1) { throw "4104 marker missing or ambiguous" }
    $first = $hits[0]
    $parts = @($events | Where-Object { $_.Properties[3].Value -eq $first.Properties[3].Value } | Sort-Object { [int]$_.Properties[0].Value })
    if ($parts.Count -ne [int]$first.Properties[1].Value -or ($parts.Count -gt 1) -ne ($size -gt 65536) -or
        (($parts | ForEach-Object { $_.Properties[2].Value }) -join "") -cne $source) { throw "4104 parts mismatch" }
    $times = @($parts | ForEach-Object { "script=$size time=$(ConvertTo-UnixNs $_.TimeCreated)" })
    if (!($times | Where-Object { $out -contains $_ })) { throw "4104 event time mismatch" }
    if ($Shadow) {
        if ($sibling.exited -ge $before -or $action.created -lt $before) {
            throw "Fixture order mismatch before_minus_exit_ns=$($before-$sibling.exited) created_minus_before_ns=$($action.created-$before)"
        }
        $block = [string]$first.Properties[3].Value
        if ($out -cnotcontains "block=$block") { throw "4104 behavior block mismatch" }
        if ($out[1] -notmatch "^actor=$PID key=(\d+) birth=(\d+)$") { throw "Actor not observed" }
        $key = [uint64]$Matches[1]
        $birth = [uint64]$Matches[2]
        if ($birth -ne (Get-Process -Id $PID).StartTime.ToFileTimeUtc()) { throw "Actor creation mismatch" }
        $generation = @($out -match '^generation=')
        if ($generation.Count -ne 1 -or $generation[0] -notmatch '^generation=(\d+) birth=(\d+)$') { throw "Generation missing" }
        $observed = @([uint64]$Matches[1], [uint64]$Matches[2])
        $scriptTime = @($out -match '^script=')
        if ($scriptTime.Count -ne 1 -or $scriptTime[0] -notmatch "^script=$size time=(\d+)$") { throw "Script missing" }
        $scriptNs = [long]$Matches[1]
        $report = [ordered]@{
            mode=$mode; bytes=$size; digest=$hash; marker=$marker; block=$block
            actor=@($PID,$key,$birth); observed=$observed; before=$before; t=$scriptNs
            records=@($parts | ForEach-Object { ,@($_.RecordId, (ConvertTo-UnixNs $_.TimeCreated)) })
            children=@($sibling,$action)
        }
        if ($NativeFlow) {
            $behavior = @($out -match '^behavior=')
            $pattern = '^behavior=(e-[0-9a-f]+-[0-9a-f]+-[0-9a-f]+) bytes=(\d+) sha=([0-9a-f]{64}) priority=(\d+) generation_source=([a-z0-9_]+) completeness=([A-Z_]*) omissions=([a-z_.,]*)$'
            if ($behavior.Count -ne 1 -or $behavior[0] -cnotmatch $pattern) { throw "4104 behavior receipt missing" }
            $report.behavior = [ordered]@{
                event_id=$Matches[1]; snippet_bytes=[int]$Matches[2]; snippet_sha256=$Matches[3]
                priority=[int]$Matches[4]; process_generation_source=$Matches[5]
                source_completeness=$Matches[6]; source_truncated_fields=$Matches[7]
            }
        }
        $report | ConvertTo-Json -Depth 6 -Compress
        return
    }
    Write-Output "verified callbacks $($out[0]) 4688=1 4104=1 parts=$($parts.Count) bytes=$size source_time=exact tree=$mode"
}
# Keep the two-mode offline replay contract. The callback-only prior cases
# exercise the same live parent without a fixture refresh at delivery.
$modes = @("stale","fresh")
if (!$Shadow) { $modes += "prior" }
foreach ($mode in $modes) {
    Test-EventLogCapture 6144 $mode
    # Keep one observed event on either side of the complete lab-rule input.
    if ($NativeFlow -or !$Shadow) { Test-EventLogCapture 512 $mode }
    Test-EventLogCapture 73728 $mode
}
