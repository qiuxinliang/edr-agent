#Requires -Version 7.0
[CmdletBinding()]
param(
  [Parameter(Mandatory)][string]$Token,
  [Parameter(Mandatory)][string]$SourceSha,
  [Parameter(Mandatory)][string]$OutputDirectory,
  [bool]$DiagnoseServiceStop = $false,
  [bool]$DiagnosePipelineBacklog = $false,
  [bool]$DiagnoseRetentionCost = $false,
  [bool]$DiagnosePressureTemp = $false,
  [switch]$PublicContractOnly
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Assert-AtomicProbeContract {
  param([string]$Token, [string]$SourceSha, [string]$OutputDirectory,
        [bool]$Service, [bool]$Backlog, [bool]$Retention, [bool]$Pressure,
        [string]$ImplicitBefore, [string]$ImplicitAfter)
  if ($Token -cnotmatch '^[0-9a-f]{32}$') { throw 'probe_token' }
  if ($SourceSha -cnotmatch '^[0-9a-f]{40}$') { throw 'probe_source_sha' }
  if ([string]::IsNullOrWhiteSpace($OutputDirectory) -or -not [IO.Path]::IsPathFullyQualified($OutputDirectory)) { throw 'probe_output_absolute' }
  if ($Service -or $Backlog -or $Retention -or $Pressure) { throw 'probe_conflicting_diagnosis' }
  # Reject, do not erase implicit compiler arguments and then claim equal flags.
  if (-not [string]::IsNullOrEmpty($ImplicitBefore) -or -not [string]::IsNullOrEmpty($ImplicitAfter)) { throw 'probe_implicit_cl_arguments' }
}

function Resolve-AtomicProbeToolchain {
  param([string]$ToolRoot)
  # The initialized VS owner selects this root. PATH discovery can return every
  # matching application, including Git's unrelated link.exe, as an array.
  if ([string]::IsNullOrWhiteSpace($ToolRoot) -or -not [IO.Path]::IsPathFullyQualified($ToolRoot)) { throw 'probe_vctools_install_root' }
  $root = [IO.Path]::GetFullPath($ToolRoot).TrimEnd('\', '/')
  if ($root -inotmatch '[\\/]VC[\\/]Tools[\\/]MSVC[\\/]14\.52\.37025$') { throw 'probe_vctools_install_root' }
  if (-not (Test-Path -LiteralPath $root -PathType Container)) { throw 'probe_vctools_install_root_missing' }
  $bin = Join-Path $root 'bin/Hostarm64/arm64'
  $tools = [ordered]@{}
  foreach ($entry in @(@('Compiler', 'cl.exe'), @('Dumpbin', 'dumpbin.exe'), @('Linker', 'link.exe'))) {
    $path = Join-Path $bin $entry[1]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw ('probe_required_tool_missing:' + $entry[1]) }
    $tools[$entry[0]] = [string](Get-Item -LiteralPath $path -ErrorAction Stop).FullName
  }
  return [pscustomobject]$tools
}

try {
  Assert-AtomicProbeContract -Token $Token -SourceSha $SourceSha -OutputDirectory $OutputDirectory `
    -Service $DiagnoseServiceStop -Backlog $DiagnosePipelineBacklog -Retention $DiagnoseRetentionCost -Pressure $DiagnosePressureTemp `
    -ImplicitBefore $env:CL -ImplicitAfter $env:_CL_
  if ($PublicContractOnly) {
    # Pure public argument contract, no compiler, native owner, or child execution.
    '{"schema":"edr.public.atomic-driver-contract.v1","contract_valid":true,"native_executed":false}'
    exit 0
  }
  if (Test-Path -LiteralPath $OutputDirectory) { throw 'probe_output_must_be_new' }
  if (-not $IsWindows -or [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() -ne 'Arm64' -or
      [Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() -ne 'Arm64') { throw 'probe_requires_native_arm64_windows' }
  if ($env:VCToolsVersion.TrimEnd('\', '/') -cne '14.52.37025' -or
      $env:VSCMD_ARG_HOST_ARCH -ine 'arm64' -or $env:VSCMD_ARG_TGT_ARCH -ine 'arm64') { throw 'probe_vc_tools_version_or_architecture' }
  $tools = Resolve-AtomicProbeToolchain -ToolRoot $env:VCToolsInstallDir
  $compiler = $tools.Compiler
  $dumpbin = $tools.Dumpbin
  $linker = $tools.Linker
  if ($compiler -inotmatch '\\VC\\Tools\\MSVC\\14\.52\.37025\\bin\\Hostarm64\\arm64\\cl\.exe$') { throw 'probe_compiler_host_target_path' }
  $sdkVersion = $env:WindowsSDKVersion.TrimEnd('\', '/')
  if ($sdkVersion -notmatch '^10\.0\.\d+\.0$') { throw 'probe_selected_sdk_version' }
  $python = (Get-Command python.exe -CommandType Application -ErrorAction Stop).Source
  $repo = Split-Path -Parent (Split-Path -Parent $PSScriptRoot)
  & $python -I (Join-Path $PSScriptRoot 'atomic_capability.py') native `
    --repo $repo --output $OutputDirectory --compiler $compiler --dumpbin $dumpbin --linker $linker `
    --token $Token --source-sha $SourceSha --sdk-version $sdkVersion --vc-version '14.52.37025' `
    --native-arch arm64 --compiler-file-version ([Diagnostics.FileVersionInfo]::GetVersionInfo($compiler).FileVersion)
  if ($LASTEXITCODE -ne 0) { throw 'probe_native_measurement_or_collection_failed' }
} catch {
  # Do not overwrite a native receipt or an earlier run. Failed preflight also
  # has a fixed public receipt; no raw environment or exception stack is exported.
  if (-not $PublicContractOnly -and -not (Test-Path -LiteralPath $OutputDirectory)) {
    $public = Join-Path $OutputDirectory 'public'
    New-Item -ItemType Directory -Path $public -ErrorAction Stop | Out-Null
    [ordered]@{schema='edr.public.atomic-driver-failure.v1'; measurement_complete=$false;
      service_eligible=$false; first_failure_stage='driver_preflight';
      cause=$_.Exception.Message; automatic_retry=$false} | ConvertTo-Json -Depth 4 |
      Set-Content -LiteralPath (Join-Path $public 'receipt.json') -Encoding utf8
  }
  Write-Error $_.Exception.Message
  exit 1
}
