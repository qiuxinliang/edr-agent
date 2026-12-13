# Opt-in Windows PowerShell lab test. Requires script block logging to be
# enabled already. Never change policy or emit script bodies or event XML.
param([Parameter(Mandatory=$true)][string] $Executable)
$ErrorActionPreference = "Stop"
$utf8 = [Text.UTF8Encoding]::new($false)
$xpath = "*[System[(EventID=4104) and Execution[@ProcessID="+$PID+"] and TimeCreated[timediff(@SystemTime) <= 30000]]]"
foreach ($bytes in @(6144, 73728)) {
    $marker = "EDR4104" + [Guid]::NewGuid().ToString("N")
    $source = ("[void]0 #" + $marker).PadRight($bytes, [char]65)
    & ([scriptblock]::Create($source))
    $parts = @()
    $expected = 0
    for ($i = 0; $i -lt 12; $i++) {
        Start-Sleep -Milliseconds 250
        try {
            $events = Get-WinEvent -LogName "Microsoft-Windows-PowerShell/Operational" -FilterXPath $xpath -MaxEvents 32 -ErrorAction Stop
        } catch {
            if ($_.FullyQualifiedErrorId -like "NoMatchingEventsFound*") { continue }
            throw
        }
        $first = $events | Where-Object {
            $_.ProcessId -eq $PID -and ([string]$_.Properties[2].Value).Contains($marker)
        } | Select-Object -First 1
        if (!$first) { continue }
        $id = $first.Properties[3].Value
        $expected = [int]$first.Properties[1].Value
        $parts = @($events | Where-Object {
            $_.ProcessId -eq $PID -and $_.Properties[3].Value -eq $id
        } | Sort-Object { [int]$_.Properties[0].Value })
        if ($expected -gt 0 -and $parts.Count -eq $expected) { break }
    }
    if (!$expected -or $parts.Count -ne $expected) { throw "Incomplete own 4104 records. Check existing script block logging." }
    if (($bytes -gt 65536) -ne ($expected -gt 1)) { throw "Expected single and multipart records" }
    $text = ($parts | ForEach-Object { $_.Properties[2].Value }) -join ""
    if ($text -cne $source) { throw "The logged source does not match the fixture" }
    $n = [Math]::Min(65536, $bytes)
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        $hash = [BitConverter]::ToString($sha.ComputeHash($utf8.GetBytes($source.Substring(0, $n)))).Replace("-", "").ToLowerInvariant()
    } finally { $sha.Dispose() }
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = (Get-Item -LiteralPath $Executable).FullName
    $start.UseShellExecute = $false
    $start.RedirectStandardInput = $true
    $start.Arguments = "--native-xml $PID $expected $bytes $hash"
    $child = [Diagnostics.Process]::Start($start)
    try {
        $writer = [IO.BinaryWriter]::new($child.StandardInput.BaseStream)
        try {
            # Deliver complete XML records in reverse message order.
            for ($j = $parts.Count - 1; $j -ge 0; $j--) {
                $data = $utf8.GetBytes($parts[$j].ToXml())
                $writer.Write([uint32]$data.Length)
                $writer.Write($data)
            }
        } finally { $writer.Dispose() }
        if (!$child.WaitForExit(5000)) { throw "Native 4104 check timed out" }
        if ($child.ExitCode -ne 0) { throw "Native 4104 check failed, exit $($child.ExitCode)" }
        Write-Output "verified_4104 parts=$expected bytes=$bytes hash_input=$n"
    } finally {
        if (!$child.HasExited) { $child.Kill() }
        $child.Dispose()
    }
}
