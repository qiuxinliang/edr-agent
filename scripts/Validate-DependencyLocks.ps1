#Requires -Version 5.1
[CmdletBinding()]
param(
  [string] $RepositoryRoot = ""
)

$ErrorActionPreference = "Stop"
if ([string]::IsNullOrWhiteSpace($RepositoryRoot)) {
  $RepositoryRoot = Split-Path -Parent $PSScriptRoot
}
$RepositoryRoot = [IO.Path]::GetFullPath($RepositoryRoot)

function Read-JsonFile([string] $RelativePath) {
  $path = Join-Path $RepositoryRoot $RelativePath
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw "Required dependency lock file is missing: $RelativePath"
  }
  return [IO.File]::ReadAllText($path) | ConvertFrom-Json
}

$dependencyLock = Read-JsonFile "dependencies.lock.json"
if ([string]$dependencyLock.schema -ne "edr.native-dependencies.lock.v1") {
  throw "Unsupported dependency lock schema: $($dependencyLock.schema)"
}
if (@($dependencyLock.visual_studio.PSObject.Properties).Count -ne 2 -or
    [string]$dependencyLock.visual_studio.x64.generation -ne "2022" -or
    [string]$dependencyLock.visual_studio.x64.version_range -ne "[17.0,18.0)" -or
    [string]$dependencyLock.visual_studio.arm64.generation -ne "2026" -or
    [string]$dependencyLock.visual_studio.arm64.version_range -ne "[18.0,19.0)") {
  throw "Visual Studio must be locked per host: x64=2022 [17.0,18.0), arm64=2026 [18.0,19.0)"
}

$globalJson = Read-JsonFile "global.json"
if ([string]$globalJson.sdk.version -ne [string]$dependencyLock.dotnet_sdk.version) {
  throw "global.json SDK version does not match dependencies.lock.json"
}
if ([string]$globalJson.sdk.rollForward -ne [string]$dependencyLock.dotnet_sdk.roll_forward -or
    [string]$globalJson.sdk.rollForward -ne "disable") {
  throw "The .NET SDK lock must disable roll-forward in both lock files"
}

$nugetConfigPath = Join-Path $RepositoryRoot "NuGet.Config"
if (-not (Test-Path -LiteralPath $nugetConfigPath -PathType Leaf)) {
  throw "Repository NuGet source policy is missing: $nugetConfigPath"
}
[xml]$nugetConfig = [IO.File]::ReadAllText($nugetConfigPath)
$packageSources = $nugetConfig.configuration.packageSources
$configuredSources = @($packageSources.add)
if ($null -eq $packageSources.clear -or $configuredSources.Count -ne 1 -or
    [string]$configuredSources[0].key -ne "nuget.org" -or
    [string]$configuredSources[0].value -ne "https://api.nuget.org/v3/index.json") {
  throw "NuGet source policy must clear runner-local feeds and use only https://api.nuget.org/v3/index.json"
}

$vcpkgManifest = Read-JsonFile "vcpkg.json"
$vcpkgBaseline = [string]$vcpkgManifest.'builtin-baseline'
if ($vcpkgBaseline -notmatch '^[0-9a-f]{40}$' -or
    $vcpkgBaseline -ne [string]$dependencyLock.vcpkg.builtin_baseline) {
  throw "vcpkg builtin-baseline is invalid or inconsistent with dependencies.lock.json"
}

$releaseRequirements = Join-Path $RepositoryRoot "requirements-release.txt"
if (-not (Test-Path -LiteralPath $releaseRequirements -PathType Leaf) -or
    -not ([IO.File]::ReadAllText($releaseRequirements) -match '(?m)^cryptography==44\.0\.3\s*$')) {
  throw "Release P0 encryption dependency must pin cryptography==44.0.3 in requirements-release.txt"
}

Write-Host "Dependency locks verified: VS2022/x64 and VS2026/arm64, .NET $($globalJson.sdk.version), vcpkg $vcpkgBaseline, NuGet source policy, P0 cryptography"
