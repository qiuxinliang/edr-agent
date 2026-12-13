#Requires -Version 5.1
[CmdletBinding()]
param([Parameter(Mandatory = $true)][string]$RepositoryRoot)

$ErrorActionPreference = 'Stop'
if ($PSVersionTable.PSEdition -ne 'Desktop') {
  throw 'Use Windows PowerShell 5.1 Desktop to exercise the Registry provider used by Setup.'
}

# Invoke the production ACL owner without enrolling or modifying monitored OS keys.
$tokens = $null
$errors = $null
$installer = Join-Path $RepositoryRoot 'scripts\edr_agent_install.ps1'
$ast = [Management.Automation.Language.Parser]::ParseFile($installer, [ref]$tokens, [ref]$errors)
if ($errors.Count) { throw 'Installer PowerShell parse errors' }
$helper = @($ast.FindAll({ param($node)
  $node -is [Management.Automation.Language.FunctionDefinitionAst] -and
    $node.Name -eq 'Add-RegistrySetValueAuditRule'
}, $true))
if ($helper.Count -ne 1) { throw 'Expected one production registry audit helper' }
. ([scriptblock]::Create($helper[0].Extent.Text))

$root = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\EDR-RegistryAuditTest-' + [guid]::NewGuid().ToString('N')
$key = "$root\entry[1]"
$sibling = "$root\entry1"
function Read-RegistryAcl([string]$LiteralPath) {
  $item = Get-Item -LiteralPath $LiteralPath
  try {
    return $item.GetAccessControl([Security.AccessControl.AccessControlSections]::All)
  } finally {
    $item.Dispose()
  }
}
$nonAudit = [Security.AccessControl.AccessControlSections]::Access -bor
  [Security.AccessControl.AccessControlSections]::Owner -bor
  [Security.AccessControl.AccessControlSections]::Group
$all = [Security.AccessControl.AccessControlSections]::All

New-Item -Path $root | Out-Null
try {
  New-Item -Path $root -Name 'entry[1]' | Out-Null
  New-Item -Path $root -Name 'entry1' | Out-Null
  if (-not (Test-Path -LiteralPath $key)) { throw 'Missing literal-bracket fixture key' }
  # A success audit inherited only by subkeys does not cover this key.
  $target = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey(
    $key.Substring('Registry::HKEY_LOCAL_MACHINE\'.Length),
    [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree,
    [Security.AccessControl.RegistryRights]'ReadPermissions, ChangePermissions')
  try {
    $seed = $target.GetAccessControl([Security.AccessControl.AccessControlSections]::Audit)
    $seed.AddAuditRule([Security.AccessControl.RegistryAuditRule]::new(
      [Security.Principal.SecurityIdentifier]::new('S-1-1-0'),
      [Security.AccessControl.RegistryRights]::WriteKey,
      [Security.AccessControl.InheritanceFlags]::ContainerInherit,
      [Security.AccessControl.PropagationFlags]::InheritOnly,
      [Security.AccessControl.AuditFlags]::Success))
    $target.SetAccessControl($seed)
  } finally {
    $target.Dispose()
  }
  function Assert-InheritOnlyRule($Acl) {
    $inheritable = @($Acl.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) |
      Where-Object {
        $_.IdentityReference.Value -eq 'S-1-1-0' -and
        $_.RegistryRights -eq [Security.AccessControl.RegistryRights]::WriteKey -and
        $_.AuditFlags -eq [Security.AccessControl.AuditFlags]::Success -and
        $_.InheritanceFlags -eq [Security.AccessControl.InheritanceFlags]::ContainerInherit -and
        $_.PropagationFlags -eq [Security.AccessControl.PropagationFlags]::InheritOnly
      })
    if ($inheritable.Count -ne 1) { throw 'Expected the original subkey-only audit rule' }
  }
  $before = Read-RegistryAcl $key
  Assert-InheritOnlyRule $before
  $targetBefore = $before.GetSecurityDescriptorSddlForm($nonAudit)
  $siblingBefore = (Read-RegistryAcl $sibling).GetSecurityDescriptorSddlForm($all)

  if (Add-RegistrySetValueAuditRule -LiteralPath "$root\absent") {
    throw 'Missing registry key must not be configured'
  }
  if (-not (Add-RegistrySetValueAuditRule -LiteralPath $key)) {
    throw 'Initial invocation did not add a success SetValue audit rule'
  }
  $after = Read-RegistryAcl $key
  Assert-InheritOnlyRule $after
  $matching = @($after.GetAuditRules($true, $false, [Security.Principal.SecurityIdentifier]) |
    Where-Object {
      $_.IdentityReference.Value -eq 'S-1-1-0' -and
      $_.RegistryRights -eq [Security.AccessControl.RegistryRights]::SetValue -and
      $_.AuditFlags -eq [Security.AccessControl.AuditFlags]::Success -and
      $_.InheritanceFlags -eq [Security.AccessControl.InheritanceFlags]::None
    })
  if ($matching.Count -ne 1) { throw 'Expected exactly one explicit, non-inheriting success SetValue audit rule' }
  if ($after.GetSecurityDescriptorSddlForm($nonAudit) -ne $targetBefore) {
    throw 'Adding the audit rule changed the owner, group or access control list'
  }
  if (Add-RegistrySetValueAuditRule -LiteralPath $key) { throw 'Second invocation was not idempotent' }
  if ((Read-RegistryAcl $key).GetSecurityDescriptorSddlForm($all) -ne $after.GetSecurityDescriptorSddlForm($all)) {
    throw 'Second invocation changed the registry security descriptor'
  }
  if ((Read-RegistryAcl $sibling).GetSecurityDescriptorSddlForm($all) -ne $siblingBefore) {
    throw 'Registry audit helper modified the wildcard-matching sibling'
  }
  Write-Host 'Registry audit test passed: scoped success SetValue SACL, unchanged access rules and sibling, idempotent repeat.'
} finally {
  Remove-Item -LiteralPath $root -Recurse -ErrorAction Stop
}
