#Requires -Version 5.1
# USB/HSM keys stay in the current user's Windows certificate provider.
# No key export, PIN storage, store auto-selection, or unsigned fallback.
# Hosted build steps can inherit PowerShell 7's PSModulePath when invoking
# Windows PowerShell 5.1. Load this host's certificate provider explicitly;
# never resolve a same-named module from a workspace or another PS edition.
Import-Module (Join-Path $PSHOME 'Modules\Microsoft.PowerShell.Security\Microsoft.PowerShell.Security.psd1') -ErrorAction Stop

function Invoke-EdRSignTool {
    param(
        [string]$SignTool, [string[]]$Arguments,
        [ValidateRange(1,180)][int]$TimeoutSeconds = 180,
        [ValidatePattern('^[a-z][a-z0-9_]*$')][string]$Stage = 'native',
        [string]$TargetPath = '',
        [string]$DiagnosticDirectory = $env:EDR_SIGNING_DIAGNOSTICS
    )
    if (-not $SignTool) { $SignTool = (Get-Command signtool.exe -ErrorAction Stop).Source }
    $quoted = @($Arguments | ForEach-Object {
        if ($_ -match '["\r\n]' -or $_.EndsWith('\')) { throw 'Invalid signing argument' }
        '"' + $_ + '"'
    })
    $start = New-Object Diagnostics.ProcessStartInfo
    $start.FileName = (Resolve-Path -LiteralPath $SignTool).Path
    $start.Arguments = $quoted -join ' '
    $start.UseShellExecute = $false
    $directory = $null; $stdout = $null; $stderr = $null; $process = $null
    $stdoutCopy = $null; $stderrCopy = $null
    $primaryError = $null
    $record = [ordered]@{
        stage=$Stage; status='failed'; started_at=[DateTime]::UtcNow.ToString('o')
        completed_at=$null; elapsed_ms=0; target=$TargetPath; pid=$null
        exit_code=$null; timed_out=$false; input_sha256=$null; output_sha256=$null; error=$null
    }
    $clock = [Diagnostics.Stopwatch]::StartNew()
    try {
        if ($DiagnosticDirectory) {
            $directory = Join-Path $DiagnosticDirectory ($Stage + '-' + [Guid]::NewGuid().ToString('N'))
            New-Item -ItemType Directory -Path $directory -ErrorAction Stop | Out-Null
            $stdout = [IO.File]::Open((Join-Path $directory 'stdout.log'), 'CreateNew', 'Write', 'Read')
            $stderr = [IO.File]::Open((Join-Path $directory 'stderr.log'), 'CreateNew', 'Write', 'Read')
            $start.RedirectStandardOutput = $true
            $start.RedirectStandardError = $true
        }
        if ($TargetPath) { $record.input_sha256 = (Get-FileHash -LiteralPath $TargetPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant() }
        Write-Host "[USB] stage=$Stage started; timeout=${TimeoutSeconds}s"
        $process = [Diagnostics.Process]::Start($start)
        $record.pid = $process.Id
        if ($directory) {
            # Drain both pipes concurrently; never wait for one pipe before the other.
            $stdoutCopy = $process.StandardOutput.BaseStream.CopyToAsync($stdout)
            $stderrCopy = $process.StandardError.BaseStream.CopyToAsync($stderr)
        }
        if (-not $process.WaitForExit($TimeoutSeconds * 1000)) {
            $record.timed_out = $true
            $process.Kill()
            if (-not $process.WaitForExit(5000)) { throw 'SignTool did not exit after termination; check USB middleware and storage before retrying' }
        }
        $record.exit_code = $process.ExitCode
        if ($record.timed_out) { throw "SignTool stage '$Stage' timed out after ${TimeoutSeconds}s; inspect this stage's retained logs and Windows signing session before retrying" }
        if ($process.ExitCode -ne 0) { throw "SignTool stage '$Stage' failed with exit $($process.ExitCode); inspect this stage's retained logs" }
        $record.status = 'succeeded'
    } catch {
        $primaryError = $_
        $record.error = $_.Exception.Message
    } finally {
        # A pipe setup/wait failure must not leave a signer running after failure.
        if ($process) {
            try {
                if (-not $process.HasExited) {
                    $process.Kill()
                    if (-not $process.WaitForExit(5000)) { throw 'This signing process did not exit after bounded termination' }
                }
                $record.exit_code = $process.ExitCode
            } catch {
                $record['termination_error'] = $_.Exception.Message
                if (-not $primaryError) { $primaryError = $_; $record.status='failed'; $record.error=$_.Exception.Message }
            }
        }
        try {
            if ($directory -and $stdoutCopy -and $stderrCopy) {
                if (-not [Threading.Tasks.Task]::WaitAll([Threading.Tasks.Task[]]@($stdoutCopy,$stderrCopy),5000)) {
                    throw 'SignTool output drain exceeded 5s; retained logs may be partial'
                }
            }
            if ($TargetPath -and (Test-Path -LiteralPath $TargetPath -PathType Leaf)) {
                $record.output_sha256 = (Get-FileHash -LiteralPath $TargetPath -Algorithm SHA256 -ErrorAction Stop).Hash.ToLowerInvariant()
            }
        } catch {
            $record['diagnostic_error'] = $_.Exception.Message
            if (-not $primaryError) { $primaryError = $_; $record.status = 'failed'; $record.error = $_.Exception.Message }
        }
        foreach ($resource in @($stdout,$stderr,$process)) {
            if ($resource) {
                try { $resource.Dispose() }
                catch {
                    $record['dispose_error'] = $_.Exception.Message
                    if (-not $primaryError) { $primaryError=$_; $record.status='failed'; $record.error=$_.Exception.Message }
                }
            }
        }
        $clock.Stop(); $record.elapsed_ms = $clock.ElapsedMilliseconds
        $record.completed_at = [DateTime]::UtcNow.ToString('o')
        if ($directory) {
            try { [IO.File]::WriteAllText((Join-Path $directory 'stage.json'),($record | ConvertTo-Json -Depth 5),[Text.UTF8Encoding]::new($false)) }
            catch { if (-not $primaryError) { $primaryError = $_ } else { Write-Warning "Cannot save stage receipt: $directory" } }
        }
    }
    if ($primaryError) { throw $primaryError }
    Write-Host "[USB] stage=$Stage succeeded; elapsed=$($record.elapsed_ms)ms"
}

function Get-EdRStoreSigningCertificate {
    param([Parameter(Mandatory=$true)][string]$Thumbprint)
    $normalized = ($Thumbprint -replace '\s', '').ToUpperInvariant()
    if ($normalized -cnotmatch '\A[0-9A-F]{40}\z') { throw 'Signing thumbprint must contain exactly 40 hexadecimal characters' }
    $certificate = Get-Item -LiteralPath "Cert:\CurrentUser\My\$normalized" -ErrorAction Stop
    if (-not $certificate.HasPrivateKey) { throw 'The selected signing certificate has no accessible private key; check USB connection and user session' }
    $now = Get-Date
    if ($now -lt $certificate.NotBefore -or $now -gt $certificate.NotAfter) { throw 'The selected signing certificate is outside its validity period' }
    $eku = @($certificate.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' })
    if ($eku.Count -ne 1 -or @($eku[0].EnhancedKeyUsages | Where-Object { $_.Value -eq '1.3.6.1.5.5.7.3.3' }).Count -eq 0) {
        throw 'The selected certificate is not a code-signing certificate'
    }
    return $certificate
}

function Invoke-EdRStoreAuthenticodeSign {
    param(
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Thumbprint,
        [string]$SignTool = $env:EDR_SIGNTOOL_PATH
    )
    $certificate = Get-EdRStoreSigningCertificate -Thumbprint $Thumbprint
    if (-not $SignTool) { $SignTool = (Get-Command signtool.exe -ErrorAction Stop).Source }
    $target = (Resolve-Path -LiteralPath $Path -ErrorAction Stop).Path
    Invoke-EdRSignTool -SignTool $SignTool -Stage usb_sign -TargetPath $target -Arguments @('sign','/v','/debug','/fd','SHA256','/s','My','/sha1',$certificate.Thumbprint,$target)
    Invoke-EdRSignTool -SignTool $SignTool -Stage rfc3161_timestamp -TargetPath $target -Arguments @('timestamp','/v','/debug','/tr','http://timestamp.digicert.com','/td','SHA256',$target)
    Invoke-EdRSignTool -SignTool $SignTool -Stage authenticode_verify -TargetPath $target -Arguments @('verify','/v','/debug','/pa','/all','/tw',$target)
    $publisherCheck = [ordered]@{stage='publisher_check'; target=$target; status='failed'; expected_thumbprint=$certificate.Thumbprint; actual_thumbprint=$null; signature_status=$null; timestamp_present=$false; error=$null}
    $primaryError = $null
    try {
        $signature = Get-AuthenticodeSignature -LiteralPath $target
        $publisherCheck.signature_status = [string]$signature.Status
        if ($signature.SignerCertificate) { $publisherCheck.actual_thumbprint = $signature.SignerCertificate.Thumbprint }
        $publisherCheck.timestamp_present = $null -ne $signature.TimeStamperCertificate
        if ($signature.Status -ne 'Valid' -or $publisherCheck.actual_thumbprint -ne $certificate.Thumbprint -or -not $publisherCheck.timestamp_present) {
            throw "Signed executable does not match the selected publisher or lacks a valid timestamp; retain stage logs and target for inspection: $target"
        }
        $publisherCheck.status = 'succeeded'
    } catch { $primaryError = $_; $publisherCheck.error = $_.Exception.Message }
    if ($env:EDR_SIGNING_DIAGNOSTICS) {
        $path = Join-Path $env:EDR_SIGNING_DIAGNOSTICS ('publisher-check-' + [Guid]::NewGuid().ToString('N') + '.json')
        try { [IO.File]::WriteAllText($path,($publisherCheck | ConvertTo-Json),[Text.UTF8Encoding]::new($false)) }
        catch { if (-not $primaryError) { $primaryError = $_ } else { Write-Warning 'Cannot save publisher check receipt' } }
    }
    if ($primaryError) { throw $primaryError }
}

function Write-EdRStoreDetachedCms {
    param(
        [Parameter(Mandatory=$true)][string]$ContentPath,
        [Parameter(Mandatory=$true)][string]$SignaturePath,
        [Parameter(Mandatory=$true)][string]$Thumbprint,
        [string]$SignTool = $env:EDR_SIGNTOOL_PATH
    )
    Add-Type -AssemblyName System.Security
    $certificate = Get-EdRStoreSigningCertificate -Thumbprint $Thumbprint
    $content = [System.Security.Cryptography.Pkcs.ContentInfo]::new([IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $ContentPath)))
    # SignTool supports hardware providers that cannot be accessed through
    # Framework SignedCms.ComputeSignature (notably emulated USB middleware).
    # Use standard id-data detached CMS, not Authenticode's indirect-data OID.
    $scratchRoot = if ($env:EDR_SIGNING_DIAGNOSTICS) { $env:EDR_SIGNING_DIAGNOSTICS } else { [IO.Path]::GetTempPath() }
    $scratch = Join-Path $scratchRoot ('edr-cms-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $scratch -ErrorAction Stop | Out-Null
    $completed = $false
    try {
        $inputFile = Join-Path $scratch 'manifest.json'
        [IO.File]::WriteAllBytes($inputFile, $content.Content)
        Invoke-EdRSignTool -SignTool $SignTool -Stage cms_sign -TargetPath $inputFile -Arguments @('sign','/v','/debug','/fd','SHA256','/s','My','/sha1',$certificate.Thumbprint,'/p7',$scratch,'/p7co','1.2.840.113549.1.7.1','/p7ce','DetachedSignedData',$inputFile)
        $signedData = [IO.File]::ReadAllBytes($inputFile + '.p7')
        # /p7ce DetachedSignedData emits bare SignedData, not ContentInfo.
        # Encapsulate without modifying the signed bytes or signed attributes.
        $encoded = Convert-EdRSignedDataToCms -SignedData $signedData
        $verify = [System.Security.Cryptography.Pkcs.SignedCms]::new($content, $true)
        $verify.Decode($encoded)
        $verify.CheckSignature($true)
        if ($verify.SignerInfos.Count -ne 1 -or $verify.SignerInfos[0].Certificate.Thumbprint -ne $certificate.Thumbprint -or
            $verify.SignerInfos[0].DigestAlgorithm.Value -ne '2.16.840.1.101.3.4.2.1') {
            throw 'Detached CMS does not match the SHA-256 publisher contract'
        }
        [IO.File]::WriteAllBytes($SignaturePath, $encoded)
        $completed = $true
    } finally {
        if ($completed -or -not $env:EDR_SIGNING_DIAGNOSTICS) { Remove-Item -LiteralPath $scratch -Recurse -Force -ErrorAction Stop }
        else { Write-Warning "Failed CMS input retained: $scratch" }
    }
}

function Convert-EdRSignedDataToCms {
    param([Parameter(Mandatory=$true)][byte[]]$SignedData)
    if ($SignedData.Length -lt 4 -or $SignedData[0] -ne 0x30) { throw 'SignTool returned an invalid SignedData sequence' }
    function New-EdRDerEnvelope([byte]$Tag, [byte[]]$Body) {
        $stream = New-Object IO.MemoryStream
        try {
            $stream.WriteByte($Tag)
            if ($Body.Length -lt 128) { $stream.WriteByte([byte]$Body.Length) }
            else {
                $lengthBytes = [BitConverter]::GetBytes([uint32]$Body.Length)
                [Array]::Reverse($lengthBytes)
                $offset = 0
                while ($lengthBytes[$offset] -eq 0) { $offset++ }
                $count = 4 - $offset
                $stream.WriteByte([byte](0x80 -bor $count))
                $stream.Write($lengthBytes, $offset, $count)
            }
            $stream.Write($Body, 0, $Body.Length)
            return ,$stream.ToArray()
        } finally { $stream.Dispose() }
    }
    [byte[]]$explicitContent = New-EdRDerEnvelope -Tag 0xA0 -Body $SignedData
    # id-signedData 1.2.840.113549.1.7.2
    [byte[]]$body = @(0x06,0x09,0x2A,0x86,0x48,0x86,0xF7,0x0D,0x01,0x07,0x02) + $explicitContent
    return ,(New-EdRDerEnvelope -Tag 0x30 -Body $body)
}
