#Requires -Version 7.0
#Requires -PSEdition Core
<#!
Disposable GitHub-hosted Windows only. Requires caller-verified immutable
Headless stages, a REAL backend-built protocol5 installer package and passed
same-source native tools. No download, signing, transport adapter or DB writer.
The library fixture prepares the new schema BEFORE either installed runtime.
This verifies a local full-installer rollback/repair subset, not remote delivery.
!#>
[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$InputJson,
  [Parameter(Mandatory=$true)][ValidatePattern('^[a-f0-9]{64}$')][string]$InputSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Need($Condition,[string]$Cause) { if (-not $Condition) { throw $Cause } }
function RecoveryScenario([object]$Binding,[string]$Mode) {
$scenario=if($Binding.PSObject.Properties['scenario']){[string]$Binding.scenario}else{'legacy692_upgrade'}
Need ($scenario -in @('legacy692_upgrade','installed_target_repair')) 'unknown_recovery_scenario'
Need ($Binding.cohort_id -in @('695','697','698','699','701','702','703','704')) 'unknown_recovery_cohort'
Need (($Binding.cohort_id -ceq '704') -eq ($scenario -ceq 'installed_target_repair')) 'cohort_scenario_mismatch'
Need ($scenario -cne 'installed_target_repair' -or $Mode -ceq 'service') 'installed_repair_service_only'
return $scenario
}
function Regular([string]$Path,[UInt64]$Cap) {
  $p=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
  Need (-not $p.PSIsContainer -and ($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and $p.Length -le $Cap) 'regular_bounded_file_required'
  return $p.FullName
}
function SHA([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
# Natural embedded-updater readiness, matching the existing lifecycle-smoke
# contract. Never copy the sidecar or invoke a resolver to create this file.
function Wait-EmbeddedUpdaterMaterialized {
  param([string]$Version,[string]$ExpectedScript,[int]$Seconds=45)
  Need ($Seconds -ge 1 -and $Seconds -le 45) 'embedded_updater_readiness_bound'
  $materialized=Join-Path $script:install ("edr_agent_inplace_update-{0}.ps1" -f $Version)
  $expectedHash=SHA (Regular $ExpectedScript 1048576)
  for($i=0;$i -lt $Seconds;$i++) {
    if(Test-Path -LiteralPath $materialized) {
      $actualHash=SHA (Regular $materialized 1048576)
      Need ($actualHash -ceq $expectedHash) 'embedded_updater_hash_mismatch'
      return $materialized
    }
    Start-Sleep -Seconds 1
  }
  throw 'embedded_updater_materialization_timeout'
}
function ReadBounded([string]$Path,[int]$Cap) {
  $path=Regular $Path $Cap;$before=Get-Item -LiteralPath $path -Force
  $s=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  try {
    $buffer=New-Object byte[] ($before.Length+1);$count=0
    while($count -lt $buffer.Length) {$n=$s.Read($buffer,$count,$buffer.Length-$count);if($n -eq 0){break};$count+=$n}
  } finally {$s.Dispose()}
  $after=Get-Item -LiteralPath $path -Force
  Need ($count -eq $before.Length -and $before.Length -eq $after.Length -and $before.LastWriteTimeUtc -eq $after.LastWriteTimeUtc -and ($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'input_changed_during_bounded_read'
  return [Text.UTF8Encoding]::new($false,$true).GetString($buffer,0,$count)
}
# QA only: strict byte snapshot is shared by live journal polling and final copy.
# It does not change ReadBounded/PinnedJson's immutable-input/terminal contract.
function ReadOwnedBytes([string]$Path,[int]$Cap=1048576) {
  Need ($Cap -gt 0 -and $Cap -le 1048576) 'owned_read_cap_invalid'
  $path=[IO.Path]::GetFullPath($Path);$before=Get-Item -LiteralPath $path -Force -ErrorAction Stop
  # FileSystemInfo's exact missing-cache sentinel is not a reparse point.
  if($before -is [IO.FileInfo] -and [int]$before.Attributes -eq -1){throw 'owned_source_changed'}
  Need (-not $before.PSIsContainer) 'owned_read_before_file_type_required'
  Need (($before.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'owned_read_before_reparse_forbidden'
  $beforeLength=[long]$before.Length
  Need ($beforeLength -ge 0) 'owned_read_before_length_negative'
  Need ($beforeLength -le $Cap) 'owned_read_before_cap_exceeded'
  $s=[IO.File]::Open($path,[IO.FileMode]::Open,[IO.FileAccess]::Read,([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
  try {
    Need ($s.Length -le $Cap) 'owned_read_cap_exceeded'
    $buffer=New-Object byte[] ([int]($beforeLength+1));$count=0
    while($count -lt $buffer.Length){$n=$s.Read($buffer,$count,$buffer.Length-$count);if($n -eq 0){break};$count+=$n}
    Need ($s.Length -le $Cap) 'owned_read_cap_exceeded'
    $streamLength=$s.Length
  } finally {$s.Dispose()}
  # Separate the hard shape/cap check from a legitimate replacement transient.
  $after=Get-Item -LiteralPath $path -Force -ErrorAction Stop
  # FileSystemInfo's exact missing-cache sentinel is not a reparse point.
  if($after -is [IO.FileInfo] -and [int]$after.Attributes -eq -1){throw 'owned_source_changed'}
  Need (-not $after.PSIsContainer) 'owned_read_after_file_type_required'
  Need (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'owned_read_after_reparse_forbidden'
  $afterLength=[long]$after.Length
  Need ($afterLength -ge 0) 'owned_read_after_length_negative'
  Need ($afterLength -le $Cap) 'owned_read_after_cap_exceeded'
  if($count -ne $beforeLength -or $streamLength -ne $beforeLength -or $beforeLength -ne $afterLength -or
     $before.LastWriteTimeUtc -ne $after.LastWriteTimeUtc -or $before.CreationTimeUtc -ne $after.CreationTimeUtc){throw 'owned_source_changed'}
  $bytes=New-Object byte[] $count
  if($count){[Buffer]::BlockCopy($buffer,0,$bytes,0,$count)}
  return @{bytes=$bytes;length=$count}
}
function ReadOwnedUpdateJson([ValidateSet('journal','report')][string]$Kind,[string]$Path,$Owner,[switch]$Live) {
  Need (-not $Live -or $Kind -ceq 'journal') 'live_read_only_owned_journal'
  try {$raw=ReadOwnedBytes $Path}
  catch {
    if($Live){
      $e=$_.Exception;$reason=$null
      if($e.Message -ceq 'owned_source_changed'){$reason='source_changed'}
      for($depth=0;$depth -lt 8 -and $null -ne $e;$depth++){
        if($e -is [Management.Automation.ItemNotFoundException] -or $e -is [IO.FileNotFoundException] -or $e -is [IO.DirectoryNotFoundException]){$reason='not_found';break}
        if($e -is [IO.IOException] -and ($e.HResult -band 65535) -in @(32,33)){$reason='sharing';break}
        $e=$e.InnerException
      }
      if($reason){return @{state='transient';reason=$reason}}
    }
    throw
  }
  # Decode/parse/identity failures are never transients or an empty success.
  $text=[Text.UTF8Encoding]::new($false,$true).GetString($raw.bytes)
  Need ($text.TrimStart().StartsWith('{',[StringComparison]::Ordinal)) 'owned_json_object_required'
  $value=$text | ConvertFrom-Json -ErrorAction Stop
  Need ($value -is [pscustomobject]) 'owned_json_object_required'
  if($Kind -ceq 'journal'){
    foreach($key in @('task_id','command_id','hash','version','operation','upgrade_class','artifact_id','stage')){Need ($value.$key -is [string]) 'owned_journal_field_type'}
    Need (($value.schema_version -is [int] -or $value.schema_version -is [long]) -and $value.schema_version -eq 2 -and $value.task_id -ceq $Owner.task_id -and $value.command_id -ceq $Owner.command_id -and
      $value.hash -ceq $Owner.hash -and $value.version -ceq $Owner.version -and $value.operation -ceq $Owner.operation -and
      $value.upgrade_class -ceq $Owner.class -and $value.artifact_id -ceq $Owner.artifact_id) 'owned_journal_identity'
  }else{
    foreach($key in @('target_version','operation','upgrade_class','expected_architecture','expected_sha256','runtime_manifest')){Need ($value.$key -is [string]) 'owned_report_field_type'}
    Need ($value.target_version -ceq $Owner.version -and $value.operation -ceq $Owner.operation -and
      $value.upgrade_class -ceq $Owner.class -and $value.expected_architecture -ceq $Owner.arch -and
      $value.expected_sha256 -ceq $Owner.hash -and [string]$value.runtime_manifest -ieq [string]$Owner.manifest) 'owned_report_identity'
  }
  return @{state='ready';value=$value;bytes=$raw.bytes;length=$raw.length}
}
function SaveOwnedOriginal([ValidateSet('journal','report')][string]$Kind,[string]$Path,$Owner,[string]$Label) {
  $read=ReadOwnedUpdateJson $Kind $Path $Owner
  $destination=Join-Path $script:root ($Label+'.original-'+$Kind+'.json')
  $s=[IO.File]::Open($destination,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try{$s.Write($read.bytes,0,$read.length);$s.Flush($true)}finally{$s.Dispose()}
  return @{status='captured';bytes=$read.length;original_bytes_preserved=$true;identity_verified=$true}
}
function SaveTransitionFinalEvidence($Child,$Diagnostic,$Owner,[string]$Label,[string]$Journal,[string]$Report) {
  $failed=$false
  $Diagnostic.terminal_known=$false;$Diagnostic.exit_known=$false;$Diagnostic.exit_code=$null
  if($null -ne $Child){
    try {
      $Child.Refresh()
      if($Child.HasExited){
        $Diagnostic.terminal_known=$true
        $exit=$Child.ExitCode
        if($null -ne $exit -and $exit -is [int]){$Diagnostic.exit_known=$true;$Diagnostic.exit_code=$exit}
      }
    }catch{$Diagnostic.child_status_exception_type=$_.Exception.GetType().FullName}
  }
  if($Diagnostic.terminal_known -and $Diagnostic.exit_known){
    foreach($kind in @('report','journal')){
      try {
        $path=if($kind -ceq 'report'){$Report}else{$Journal}
        $Diagnostic.originals[$kind]=SaveOwnedOriginal $kind $path $Owner $Label
      }catch{
        $failed=$true
        $Diagnostic.originals[$kind]=@{status='capture_failed';exception_type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}
      }
    }
  }else{
    $failed=$true
    foreach($kind in @('report','journal')){$Diagnostic.originals[$kind]=@{status='not_captured';reason='child_terminal_or_exit_unknown'}}
  }
  return $failed
}

function PinnedJson([string]$Path,[string]$Expected,[UInt64]$Cap=1048576) {
  $path=Regular $Path $Cap; Need ($Expected -cmatch '^[a-f0-9]{64}$' -and (SHA $path) -ceq $Expected) 'input_pin_mismatch'
  $text=ReadBounded $path $Cap
  Need ((SHA $path) -ceq $Expected) 'input_pin_changed'
  return ($text | ConvertFrom-Json -ErrorAction Stop)
}
function Save([string]$Name,$Value) {
  $path=Join-Path $script:root $Name
  $data=[Text.UTF8Encoding]::new($false).GetBytes(($Value | ConvertTo-Json -Depth 16)+"`n")
  $h=[IO.File]::Open($path,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
  try {$h.Write($data,0,$data.Length);$h.Flush($true)} finally {$h.Dispose()}
}
function SaveRecoverySummary($Value,[bool]$PrimaryFailure) {
  try {Save 'recovery-subset-summary.json' $Value;return @{saved=$true}}
  catch {
    if(-not $PrimaryFailure){throw}
    $failureType=$_.Exception.GetType().FullName
    # A secondary diagnostic write must not replace the original update error.
    Write-Warning -Message ('secondary_summary_capture_failed type='+$failureType) -WarningAction Continue
    return @{saved=$false;exception_type=$failureType}
  }
}
function StartWindowsPowerShellChild([string]$ScriptPath,[string]$StandardOutput,[string]$StandardError) {
  # pwsh's module path is not a Windows PowerShell module path. Match the
  # existing CTest startup owner: let PS5.1 rebuild its own default path.
  # This driver is sequential; only the current process value is changed,
  # just while Start-Process copies the child environment, then restored.
  $previousModulePath=[Environment]::GetEnvironmentVariable('PSModulePath',[EnvironmentVariableTarget]::Process)
  try {
    [Environment]::SetEnvironmentVariable('PSModulePath',$null,[EnvironmentVariableTarget]::Process)
    return (Start-Process -FilePath (Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe') -ArgumentList @('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"'+$ScriptPath+'"')) -PassThru -RedirectStandardOutput $StandardOutput -RedirectStandardError $StandardError)
  } finally {
    [Environment]::SetEnvironmentVariable('PSModulePath',$previousModulePath,[EnvironmentVariableTarget]::Process)
  }
}
function WaitProcess($Process,[int]$Seconds,[string]$Cause) {
  if (-not $Process.WaitForExit($Seconds*1000)) {
    # This object denotes only our own child; unknown update state is preserved.
    $cleanupType=$null
    try {
      $Process.Kill()
      if (-not $Process.WaitForExit(10000)) {$cleanupType='System.TimeoutException'}
    } catch {$cleanupType=$_.Exception.GetType().FullName}
    if ($cleanupType) {throw ($Cause+';cleanup_unknown_type='+$cleanupType)}
    throw $Cause
  }
  $Process.Refresh(); return $Process.ExitCode
}
# QA diagnostics only. The action and its existing 45/30 second limits are unchanged.
function ServiceObserverError($Record) {
  $e=$Record.Exception;$types=New-Object Collections.ArrayList;$native=$null
  $causeCode='unknown';$allowed=@('stop_log_anchor_changed','stop_log_anchor_read_changed','stop_log_changed_during_read','stop_log_config_bound','stop_log_config_changed','stop_log_config_hash_changed','stop_log_fixed_local_path','stop_log_fixture_logging_literal','stop_log_fixture_logging_section','stop_log_initial_offset_not_line_boundary','stop_log_line_bound','stop_log_matches_bound','stop_log_native_binding','stop_log_new_bytes_bound','stop_log_numeric_shape','stop_log_parent_reparse','stop_log_read_changed','stop_log_regular_identity','stop_log_resolved_path_changed','stop_log_rotation_or_replacement','stop_log_target_generation_not_live','stop_log_held_handle_changed','stop_log_target_exit_code_unknown','stop_log_target_exit_code_changed','stop_log_final_tail_already_attempted','stop_log_final_tail_changed_during_read','stop_log_truncated_or_changed','stop_log_site_cost_shape','stop_log_site_cost_number','stop_log_site_cost_unknown','stop_log_site_cost_domain','stop_log_site_cost_age','stop_log_site_cost_counts','stop_log_site_cost_overflow','stop_log_site_cost_time','stop_log_site_cost_regressed','stop_log_site_cost_duplicate','stop_log_window_bound','stop_log_window_deadline_after_io')
  for($depth=0;$null -ne $e -and $depth -lt 8;$depth++){
    $null=$types.Add($e.GetType().FullName)
    if($e -is [ComponentModel.Win32Exception]){$native=$e.NativeErrorCode}
    if($causeCode -ceq 'unknown'){
      $message=[string]$e.Message
      if($message -cin $allowed){$causeCode=$message}
      elseif($message -cmatch '\A(service_control_unknown_no_retry|task_control_unknown_no_retry)(?:;cleanup_unknown_type=[A-Za-z_][A-Za-z0-9_.+`]{0,255})?\z'){$causeCode=$Matches[1]}
    }
    $e=$e.InnerException
  }
  return @{exception_types=@($types);hresult=$Record.Exception.HResult;native_error_code=$native;cause_code=$causeCode}
}
function ServiceWorkerSource([ValidateSet('Stop','Start')][string]$Action) {
  $source=@'
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
function EventLine([string]$Phase,[string]$State='') {
  [Console]::Out.WriteLine((@{schema='edr.service-action.phase.v1';phase=$Phase;state=$State}|ConvertTo-Json -Compress));[Console]::Out.Flush()
}
try {
  EventLine 'query_initial'
  $s=Get-Service -Name FDSecurityAgent -ErrorAction Stop
  EventLine 'initial_state' ([string]$s.Status)
  EventLine 'request___ACTION__'
  __REQUEST__
  EventLine 'wait_status_30'
  $s.WaitForStatus('__STATUS__',[TimeSpan]::FromSeconds(30))
  EventLine 'completed'
  exit 0
}catch{
  $e=$_.Exception;$types=New-Object Collections.ArrayList;$native=$null
  for($depth=0;$null -ne $e -and $depth -lt 8;$depth++){
    $null=$types.Add($e.GetType().FullName)
    if($e -is [ComponentModel.Win32Exception]){$native=$e.NativeErrorCode};$e=$e.InnerException
  }
  [Console]::Error.WriteLine((@{schema='edr.service-action.exception.v1';exception_types=@($types);hresult=$_.Exception.HResult;native_error_code=$native}|ConvertTo-Json -Compress));[Console]::Error.Flush()
  exit 1
}
'@
  $request=if($Action -eq 'Stop'){'Stop-Service -InputObject $s -Force -ErrorAction Stop'}else{'Start-Service -InputObject $s -ErrorAction Stop'}
  $status=if($Action -eq 'Stop'){'Stopped'}else{'Running'}
  return $source.Replace('__ACTION__',$Action.ToLowerInvariant()).Replace('__REQUEST__',$request).Replace('__STATUS__',$status)
}
function ServiceSamplerSource {
  # A separate owned process is the only observer that calls SCM/CIM. A hung
  # read cannot extend the parent's original WaitProcess(45) control boundary.
  return @'
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$clock=[Diagnostics.Stopwatch]::StartNew();$written=0
for($i=0;$i -lt 46;$i++){
  $row=[ordered]@{schema='edr.service-scm-sample.v1';index=$i;elapsed_ms=$clock.ElapsedMilliseconds;state='Unknown';checkpoint=$null;wait_hint_ms=$null;service_pid=$null;win32_exit_code=$null;service_exit_code=$null;pid_birth_filetime=$null;exception_types=@();hresult=$null;native_error_code=$null;birth_exception_type=$null}
  try {
    $services=@(Get-CimInstance Win32_Service -Filter "Name='FDSecurityAgent'" -Property @('State','CheckPoint','WaitHint','ProcessId','ExitCode','ServiceSpecificExitCode') -ErrorAction Stop)
    if($services.Count -ne 1){throw [InvalidOperationException]::new('service_record_count')}
    $s=$services[0]
    if([string]$s.State -notin @('Stopped','Start Pending','Stop Pending','Running','Continue Pending','Pause Pending','Paused','Unknown')){throw [InvalidOperationException]::new('service_state_outside_contract')}
    $row.state=[string]$s.State
    foreach($field in @(@('checkpoint','CheckPoint'),@('wait_hint_ms','WaitHint'),@('service_pid','ProcessId'),@('win32_exit_code','ExitCode'),@('service_exit_code','ServiceSpecificExitCode'))){
      $number=$s.($field[1]);if($null -ne $number){$row[$field[0]]=[uint32]$number}
    }
    if($row.service_pid -gt 0){
      try{$p=[Diagnostics.Process]::GetProcessById([int]$row.service_pid);try{$row.pid_birth_filetime=$p.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()}finally{$p.Dispose()}}
      catch{$row.birth_exception_type=$_.Exception.GetType().FullName}
    }
  }catch{
    $e=$_.Exception;$types=New-Object Collections.ArrayList
    for($depth=0;$null -ne $e -and $depth -lt 8;$depth++){
      $null=$types.Add($e.GetType().FullName)
      if($e -is [ComponentModel.Win32Exception]){$row.native_error_code=$e.NativeErrorCode};$e=$e.InnerException
    }
    $row.exception_types=@($types);$row.hresult=$_.Exception.HResult
  }
  $line=$row|ConvertTo-Json -Depth 4 -Compress;$bytes=[Text.Encoding]::UTF8.GetByteCount($line)+2
  if($written+$bytes -gt 16384){exit 2}
  [Console]::Out.WriteLine($line);[Console]::Out.Flush();$written+=$bytes
  if($clock.ElapsedMilliseconds -ge 45000){break};Start-Sleep -Milliseconds 1000
}
exit 0
'@
}
function ServiceChildStatus($Child,$Value) {
  $Value.terminal_known=$false;$Value.exit_known=$false;$Value.exit_code=$null
  if($null -eq $Child){return $false}
  try{
    $Value.pid=$Child.Id
    if($null -eq $Value.birth_filetime){$Value.birth_filetime=$Child.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()}
    $Child.Refresh();$Value.terminal_known=[bool]$Child.HasExited
    if($Value.terminal_known){$code=$Child.ExitCode;if($null -ne $code -and $code -is [int]){$Value.exit_known=$true;$Value.exit_code=$code}}
  }catch{$Value.status_error=ServiceObserverError $_}
  return ($Value.terminal_known -and $Value.exit_known -and $null -ne $Value.birth_filetime)
}
function ServiceRaw([string]$Path,[int]$Cap) {
  # Reuse the existing stable, bounded byte owner; the digest is of these same
  # bytes, rather than a second path read. No original product log is selected.
  $raw=ReadOwnedBytes $Path $Cap
  $null=[Text.UTF8Encoding]::new($false,$true).GetString($raw.bytes)
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$digest=([BitConverter]::ToString($sha.ComputeHash($raw.bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
  return @{status='captured';bytes=$raw.length;sha256=$digest;base64=[Convert]::ToBase64String($raw.bytes);original_bytes_preserved=$true}
}
function FinishServiceObserver($Child,$Value,[string]$Stdout,[string]$Stderr,[int]$Cap,[switch]$Cancel,[switch]$Combined) {
  $failed=$false
  if($null -ne $Child -and $Cancel){
    try{$Child.Refresh();if(-not $Child.HasExited){$Value.cancel_requested=$true;$Child.Kill();Need ($Child.WaitForExit(1000)) 'service_sampler_reap_unknown'}}
    catch{$failed=$true;$Value.cleanup_error=ServiceObserverError $_}
  }
  if(-not (ServiceChildStatus $Child $Value)){$failed=$true}
  $remaining=$Cap
  foreach($stream in @('stdout','stderr')){
    if(-not $Value.terminal_known){$Value[$stream]=@{status='not_captured';reason='owned_child_terminal_unknown'};continue}
    try{
      $path=if($stream -ceq 'stdout'){$Stdout}else{$Stderr};$limit=if($Combined){[Math]::Max(1,$remaining)}else{$Cap}
      $capture=ServiceRaw $path $limit;Need (-not $Combined -or $capture.bytes -le $remaining) 'service_combined_raw_cap'
      $Value[$stream]=$capture;if($Combined){$remaining-=$capture.bytes}
    }
    catch{$failed=$true;$Value[$stream]=@{status='capture_failed';error=(ServiceObserverError $_)}}
  }
  return $failed
}
# QA-only selected log observer. Never changes an action/rollback result.
function StopLogNative {
  if($null -eq ('EdrRecoveryLogReadV1' -as [type])){
    Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class EdrRecoveryLogReadV1 {
 [StructLayout(LayoutKind.Sequential)] public struct Info {
  public uint Attributes,CreationLow,CreationHigh,AccessLow,AccessHigh,WriteLow,WriteHigh;
  public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
  public ulong Length { get { return ((ulong)SizeHigh << 32) | SizeLow; } }
  public string Identity { get { return Volume.ToString("x8")+":"+IndexHigh.ToString("x8")+IndexLow.ToString("x8")+":"+CreationHigh.ToString("x8")+CreationLow.ToString("x8"); } }
 }
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
 [DllImport("kernel32.dll",SetLastError=true)] [return:MarshalAs(UnmanagedType.Bool)] public static extern bool GetFileInformationByHandle(SafeFileHandle handle,out Info info);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] public static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder path,uint capacity,uint flags);
}
'@
  }
}
function StopLogInfo($Stream) {
  $v=New-Object EdrRecoveryLogReadV1+Info
  if(-not [EdrRecoveryLogReadV1]::GetFileInformationByHandle($Stream.SafeFileHandle,[ref]$v)){throw [ComponentModel.Win32Exception]::new([Runtime.InteropServices.Marshal]::GetLastWin32Error())}
  Need (($v.Attributes -band 0x410) -eq 0 -and $v.Links -eq 1 -and $v.Length -le [long]::MaxValue) 'stop_log_regular_identity'
  return $v
}
function StopLogOpen([string]$Path) {
  StopLogNative
  $full=[IO.Path]::GetFullPath($Path)
  Need ($full -cmatch '^[A-Za-z]:\\' -and $full -notmatch '[\r\n]') 'stop_log_fixed_local_path'
  $parent=Split-Path -Parent $full
  while($parent){
    $item=Get-Item -LiteralPath $parent -Force -ErrorAction Stop
    Need ($item.PSIsContainer -and ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) 'stop_log_parent_reparse'
    $next=Split-Path -Parent $parent;if($next -ceq $parent){break};$parent=$next
  }
  $handle=[EdrRecoveryLogReadV1]::CreateFileW($full,[uint32]2147483648,7,[IntPtr]::Zero,3,0x00200000,[IntPtr]::Zero)
  if($handle.IsInvalid){$code=[Runtime.InteropServices.Marshal]::GetLastWin32Error();$handle.Dispose();throw [ComponentModel.Win32Exception]::new($code)}
  $stream=$null
  try {
    # A one-byte buffer with only bulk Read calls avoids stale read-ahead
    # across deliberate Seek/revalidation boundaries on Windows PowerShell.
    $stream=[IO.FileStream]::new($handle,[IO.FileAccess]::Read,1,$false)
    $v=StopLogInfo $stream
    $name=New-Object Text.StringBuilder 1024
    $n=[EdrRecoveryLogReadV1]::GetFinalPathNameByHandleW($stream.SafeFileHandle,$name,1024,0)
    Need ($n -gt 0 -and $n -lt 1024 -and $name.ToString().StartsWith('\\?\',[StringComparison]::Ordinal) -and $name.ToString().Substring(4).Equals($full,[StringComparison]::OrdinalIgnoreCase)) 'stop_log_resolved_path_changed'
    return @{stream=$stream;info=$v}
  }catch{if($null -ne $stream){$stream.Dispose()}else{$handle.Dispose()};throw}
}
function StopLogConfig([string]$Path,[string]$Expected,[string]$ExpectedLog) {
  $f=StopLogOpen $Path
  try {
    Need ($f.info.Length -gt 0 -and $f.info.Length -le 131072) 'stop_log_config_bound'
    $buffer=New-Object byte[] ([int]$f.info.Length+1);$used=0
    while($used -lt $buffer.Length){$n=$f.stream.Read($buffer,$used,$buffer.Length-$used);if($n -eq 0){break};$used+=$n}
    $after=StopLogInfo $f.stream
    Need ($used -eq $f.info.Length -and $after.Identity -ceq $f.info.Identity -and $after.Length -eq $f.info.Length -and $after.WriteHigh -eq $f.info.WriteHigh -and $after.WriteLow -eq $f.info.WriteLow) 'stop_log_config_changed'
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$hash=([BitConverter]::ToString($sha.ComputeHash($buffer,0,$used))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
    Need ($hash -ceq $Expected) 'stop_log_config_hash_changed'
    $text=[Text.UTF8Encoding]::new($false,$true).GetString($buffer,0,$used)
    # Recognize only this public fixture's known literal, not a general TOML parser.
    $sections=[regex]::Matches($text,'(?ms)^\[logging\][^\r\n]*\r?\n(?<body>.*?)(?=^\[|\z)')
    Need ($sections.Count -eq 1) 'stop_log_fixture_logging_section'
    $body=$sections[0].Groups['body'].Value;$encoded=[regex]::Escape($ExpectedLog.Replace('\','\\'))
    Need ([regex]::Matches($text,'(?m)^log_dir\s*=').Count -eq 1 -and [regex]::Matches($body,('(?m)^log_dir\s*=\s*"'+$encoded+'"[^\S\r\n]*(?:#[^\r\n]*)?\r?$')).Count -eq 1) 'stop_log_fixture_logging_literal'
  }finally{$f.stream.Dispose()}
}
function StopLogTarget($Context,[switch]$AllowExited,[long]$ElapsedMs=0) {
  Need ($null -ne $Context.process -and $Context.processHandle -ne [IntPtr]::Zero -and $Context.process.Handle -eq $Context.processHandle) 'stop_log_held_handle_changed'
  $Context.diagnostic.held_process.live_identity_verified=$false
  $Context.process.Refresh()
  $exited=$Context.process.HasExited
  $Context.diagnostic.held_process.has_exited=$exited
  $Context.diagnostic.held_process.read_started_elapsed_ms=$ElapsedMs
  if($exited){
    # Never query a successor PID or exited object's Path/StartTime. Only the
    # Process object whose Handle was forced and live-bound before Stop is used.
    Need ($AllowExited -and $Context.ready) 'stop_log_target_generation_not_live'
    try{$code=$Context.process.ExitCode}catch{$Context.diagnostic.held_process.exit_code_error=ServiceObserverError $_;throw 'stop_log_target_exit_code_unknown'}
    Need ($null -ne $code -and $code -is [int]) 'stop_log_target_exit_code_unknown'
    Need (-not $Context.exitConfirmed -or $Context.diagnostic.held_process.exit_code -eq $code) 'stop_log_target_exit_code_changed'
    $Context.diagnostic.held_process.exit_code_known=$true;$Context.diagnostic.held_process.exit_code=$code
    $Context.exitConfirmed=$true
    return
  }
  Need (-not $Context.exitConfirmed -and $Context.process.Id -eq $Context.native.pid -and $Context.process.StartTime.ToUniversalTime().ToFileTimeUtc().ToString() -ceq $Context.native.birth_filetime -and $Context.process.Path -ieq $Context.agentPath) 'stop_log_target_generation_not_live'
  $Context.diagnostic.held_process.live_identity_verified=$true
}
function NewStopLogContext($Native,[string]$DriverSource) {
  $d=@{schema='edr.ci-selected-shutdown-log.v1';requested=$true;status='unknown';phase='prepare';cause='not_observed';driver_source_sha256=$null;target=@{pid=$Native.pid;birth_filetime=$Native.birth_filetime;exe_sha256=$Native.exe_sha256;config_sha256=$Native.config_sha256};observation_after_failed_action_only=$true;action_result_can_change=$false;max_observe_ms=60000;max_new_bytes=65536;max_line_bytes=4096;max_matches=64;bytes_read=0;read_attempt_bytes=0;matches=@();trailing_bytes=0;cleanup_error_types=@();held_process=@{source='original_pre_stop_process_handle';bound_live_before_stop=$false;has_exited=$null;exit_code_known=$false;exit_code=$null;live_identity_verified=$false};final_tail=@{attempted=$false;sealed=$false;meaning='bounded_snapshot_not_exclusive_writer_attribution'}}
  $c=@{diagnostic=$d;native=$Native;stream=$null;process=$null;hash=$null;agentPath=$script:agent;configPath=$script:configPath;logDirectory=(Join-Path $script:install 'logs');logPath=(Join-Path $script:install 'logs\agent.log');fileIdentity=$null;offset=[long]0;anchorOffset=[long]0;anchor=[byte[]]@();pending='';ready=$false;processHandle=[IntPtr]::Zero;exitConfirmed=$false;exitTailPending=$false;finalTailStarted=$false;finalTailSealed=$false;readAttemptBytes=[long]0}
  try {
    $d.phase='source';$d.driver_source_sha256=SHA (Regular $DriverSource 131072)
    Need ($Native.fixture_config_binding_verified -eq $true -and (($Native.ContainsKey('runtime_mode') -and $Native.runtime_mode -ceq 'scheduled_task' -and $Native.task_config_argv_verified -eq $true) -or ((-not $Native.ContainsKey('runtime_mode') -or $Native.runtime_mode -ceq 'service') -and $Native.service_config_argv_verified -eq $true)) -and $Native.config_sha256 -ceq $script:configSha256) 'stop_log_native_binding'
    $d.phase='config';StopLogConfig $c.configPath $Native.config_sha256 $c.logDirectory
    $d.phase='target';$c.process=Get-Process -Id $Native.pid -ErrorAction Stop;$c.processHandle=$c.process.Handle;StopLogTarget $c
    $d.phase='open_log';$f=StopLogOpen $c.logPath;$c.stream=$f.stream;$c.fileIdentity=$f.info.Identity;$c.offset=[long]$f.info.Length
    if($c.offset -gt 0){$last=New-Object byte[] 1;$null=$c.stream.Seek($c.offset-1,[IO.SeekOrigin]::Begin);Need ($c.stream.Read($last,0,1) -eq 1 -and $last[0] -eq 10) 'stop_log_initial_offset_not_line_boundary'}
    $anchorLength=[int][Math]::Min(64,$c.offset);$c.anchorOffset=$c.offset-$anchorLength;$c.anchor=New-Object byte[] $anchorLength
    $null=$c.stream.Seek($c.anchorOffset,[IO.SeekOrigin]::Begin);$got=0
    while($got -lt $anchorLength){$n=$c.stream.Read($c.anchor,$got,$anchorLength-$got);Need ($n -gt 0) 'stop_log_anchor_read_changed';$got+=$n}
    $null=$c.stream.Seek($c.offset,[IO.SeekOrigin]::Begin)
    $c.hash=[Security.Cryptography.SHA256]::Create()
    $d.file_identity=$c.fileIdentity;$d.start_offset=$c.offset;$d.end_offset=$c.offset;$d.phase='bound_before_stop';$c.ready=$true;$d.held_process.bound_live_before_stop=$true
  }catch{$d.cause='context_binding_unknown';$d.error=ServiceObserverError $_}
  return $c
}
function StopLogAnchor($Context) {
  $buffer=New-Object byte[] $Context.anchor.Length;$got=0
  $null=$Context.stream.Seek($Context.anchorOffset,[IO.SeekOrigin]::Begin)
  while($got -lt $buffer.Length){$n=$Context.stream.Read($buffer,$got,$buffer.Length-$got);Need ($n -gt 0) 'stop_log_anchor_changed';$got+=$n}
  for($i=0;$i -lt $buffer.Length;$i++){Need ($buffer[$i] -eq $Context.anchor[$i]) 'stop_log_anchor_changed'}
  $null=$Context.stream.Seek($Context.offset,[IO.SeekOrigin]::Begin)
}
function ReadStopLogSlice($Context,[long]$ElapsedMs) {
  Need (-not $Context.finalTailStarted) 'stop_log_final_tail_already_attempted'
  StopLogTarget $Context -AllowExited -ElapsedMs $ElapsedMs
  $finalTail=$Context.exitConfirmed
  if($finalTail){$Context.finalTailStarted=$true;$Context.diagnostic.final_tail.attempted=$true;$Context.diagnostic.final_tail.read_started_elapsed_ms=$ElapsedMs}
  StopLogConfig $Context.configPath $Context.native.config_sha256 $Context.logDirectory
  $path=StopLogOpen $Context.logPath
  try {Need ($path.info.Identity -ceq $Context.fileIdentity) 'stop_log_rotation_or_replacement'}finally{$path.stream.Dispose()}
  $before=StopLogInfo $Context.stream
  Need ($before.Identity -ceq $Context.fileIdentity -and $before.Length -ge $Context.offset) 'stop_log_truncated_or_changed'
  StopLogAnchor $Context
  $want=[long]$before.Length-$Context.offset
  Need ($want -le (65536-$Context.readAttemptBytes)) 'stop_log_new_bytes_bound'
  $buffer=New-Object byte[] ([int][Math]::Max(1,$want));$used=0
  while($used -lt $want){$n=$Context.stream.Read($buffer,$used,[int]$want-$used);Need ($n -gt 0) 'stop_log_read_changed';$used+=$n;$Context.readAttemptBytes+=$n;$Context.diagnostic.read_attempt_bytes=$Context.readAttemptBytes}
  $after=StopLogInfo $Context.stream
  StopLogTarget $Context -AllowExited -ElapsedMs $ElapsedMs
  StopLogConfig $Context.configPath $Context.native.config_sha256 $Context.logDirectory
  $path=StopLogOpen $Context.logPath
  try {Need ($path.info.Identity -ceq $Context.fileIdentity) 'stop_log_rotation_or_replacement';if($finalTail){Need ($path.info.Length -eq $before.Length) 'stop_log_final_tail_changed_during_read'}}finally{$path.stream.Dispose()}
  Need ($after.Identity -ceq $Context.fileIdentity -and $after.Length -ge $before.Length) 'stop_log_changed_during_read'
  StopLogAnchor $Context
  if($finalTail){Need ($after.Length -eq $before.Length) 'stop_log_final_tail_changed_during_read'}
  if(-not $finalTail -and $Context.exitConfirmed){
    # The live slice was not committed. Observe may perform the one final read
    # from the same offset only after checking its original remaining budget.
    $Context.exitTailPending=$true;return
  }
  if($used -gt 0){$null=$Context.hash.TransformBlock($buffer,0,$used,$buffer,0)}
  $Context.diagnostic.bytes_read+=$used;$Context.offset+=$used;$Context.diagnostic.end_offset=$Context.offset
  $text=[Text.UTF8Encoding]::new($false,$true).GetString($buffer,0,$used)
  $text=$Context.pending+$text;$parts=$text.Split([char]10);$Context.pending=$parts[$parts.Length-1]
  Need ([Text.Encoding]::UTF8.GetByteCount($Context.pending) -le 4096) 'stop_log_line_bound'
  for($i=0;$i -lt $parts.Length-1;$i++){
    $line=$parts[$i];if($line.EndsWith("`r",[StringComparison]::Ordinal)){$line=$line.Substring(0,$line.Length-1)}
    Need ([Text.Encoding]::UTF8.GetByteCount($line) -le 4096) 'stop_log_line_bound'
    $match=$null
    if($line -cmatch '^\[shutdown\] SCM stage publication failed stage=([0-9]{1,2}) error=([0-9]{1,10})$'){
      Need ([int]$Matches[1] -ge 2 -and [int]$Matches[1] -le 28 -and [uint64]$Matches[2] -le [uint32]::MaxValue) 'stop_log_numeric_shape'
      $match=@{kind='scm_stage_publication_failed';stage=[int]$Matches[1];error=[uint32]$Matches[2]}
    }elseif($line -cmatch '^\[shutdown\] SCM status publication failed error=([0-9]{1,10})$'){
      Need ([uint64]$Matches[1] -le [uint32]::MaxValue) 'stop_log_numeric_shape';$match=@{kind='scm_status_publication_failed';stage=$null;error=[uint32]$Matches[1]}
    }elseif($line -cmatch '^\[preprocess\] worker join samples version=([0-9]{1,10}) interval_ms=([0-9]{1,10}) samples=([0-9]{1,10}) capped=([0-9]{1,10}) phase_hits=([0-9,]{1,256}) callsite_hits=([0-9,]{1,1024})$'){
      $sampleFields=@();for($field=1;$field -le 6;$field++){$sampleFields+=,[string]$Matches[$field]}
      Need (([uint64]$sampleFields[0] -eq 2 -or [uint64]$sampleFields[0] -eq 3 -or [uint64]$sampleFields[0] -eq 4) -and [uint64]$sampleFields[1] -eq 10 -and [uint64]$sampleFields[2] -le 6001 -and [uint64]$sampleFields[3] -le 1) 'stop_log_numeric_shape'
      $sampleCount=[int]$sampleFields[2];$sampleCapped=([int]$sampleFields[3] -eq 1)
      Need (-not $sampleCapped -or $sampleCount -eq 6001) 'stop_log_numeric_shape'
      $samplePhaseTokens=$sampleFields[4].Split([char]44);$sampleCallsiteTokens=$sampleFields[5].Split([char]44)
      Need ($samplePhaseTokens.Count -eq 13 -and (([uint64]$sampleFields[0] -eq 2 -and $sampleCallsiteTokens.Count -eq 128) -or ([uint64]$sampleFields[0] -eq 3 -and $sampleCallsiteTokens.Count -eq 135) -or ([uint64]$sampleFields[0] -eq 4 -and $sampleCallsiteTokens.Count -eq 138))) 'stop_log_numeric_shape'
      $samplePhaseHits=@();$sampleCallsiteHits=@();$samplePhaseSum=[long]0;$sampleCallsiteSum=[long]0
      foreach($token in $samplePhaseTokens){$value=[uint32]0;Need ([uint32]::TryParse($token,[ref]$value) -and $value -le 6001) 'stop_log_numeric_shape';$samplePhaseHits+=,$value;$samplePhaseSum+=$value}
      foreach($token in $sampleCallsiteTokens){$value=[uint32]0;Need ([uint32]::TryParse($token,[ref]$value) -and $value -le 6001) 'stop_log_numeric_shape';$sampleCallsiteHits+=,$value;$sampleCallsiteSum+=$value}
      Need ($samplePhaseSum -eq $sampleCount -and $sampleCallsiteSum -eq $sampleCount) 'stop_log_numeric_shape'
      Need (@($Context.diagnostic.matches|Where-Object {$_.kind -ceq 'preprocess_worker_join_samples'}).Count -eq 0) 'stop_log_join_samples_duplicate'
      # Nominal sampling cadence is not precise duration; these are independent
      # phase/callsite populations, not a joint or atomic stack observation.
      $match=@{kind='preprocess_worker_join_samples';version=[int]$sampleFields[0];interval_ms=10;samples=$sampleCount;capped=$sampleCapped;phase_hits=$samplePhaseHits;callsite_hits=$sampleCallsiteHits}
    }elseif($line.StartsWith('[preprocess] worker site costs',[StringComparison]::Ordinal)){
      Need ($line.Length -lt 2048 -and $line -cmatch '^\[preprocess\] worker site costs version=1 scope=1 before_known=([01]) before=([0-9,]{1,671}) after_known=([01]) after=([0-9,]{1,671})$') 'stop_log_site_cost_shape'
      $costFields=@([string]$Matches[1],[string]$Matches[2],[string]$Matches[3],[string]$Matches[4]);$costSides=@()
      for($side=0;$side -lt 2;$side++){
        $known=[int]$costFields[$side*2];$tokens=$costFields[$side*2+1].Split([char]44);$values=@()
        Need ($tokens.Count -eq 32) 'stop_log_site_cost_shape'
        foreach($token in $tokens){$value=[uint64]0;Need ($token -cmatch '^(0|[1-9][0-9]{0,19})$' -and [uint64]::TryParse($token,[ref]$value)) 'stop_log_site_cost_number';$values+=,$value}
        if($known -eq 0){foreach($value in $values){Need ($value -eq 0) 'stop_log_site_cost_unknown'}}
        else{
          for($site=0;$site -lt 2;$site++){
            $v=@($values[($site*16)..($site*16+15)])
            Need ($v[0] -le 7 -and $v[14] -le 1 -and $v[7] -le $v[6]) 'stop_log_site_cost_domain'
            Need (($v[14] -ne 0 -or $v[15] -eq 0) -and ($v[3] -ne 0 -or ($v[14] -eq 0 -and $v[15] -eq 0))) 'stop_log_site_cost_age'
            if(($v[0] -band 1) -eq 0){
              # decimal arithmetic cannot wrap the sum of these fixed uint64 fields.
              Need ([decimal]$v[1] -eq [decimal]$v[2]+[decimal]$v[3] -and [decimal]$v[2] -eq [decimal]$v[4]+[decimal]$v[5] -and [decimal]$v[2] -eq [decimal]$v[8]+[decimal]$v[9]+[decimal]$v[10]+[decimal]$v[11]+[decimal]$v[12] -and $v[13] -eq $v[3]) 'stop_log_site_cost_counts'
            }
            if(($v[0] -band 2) -ne 0){Need ($v[6] -eq [uint64]::MaxValue) 'stop_log_site_cost_overflow'}
            if($v[4] -eq 0){Need ($v[6] -eq 0 -and $v[7] -eq 0) 'stop_log_site_cost_time'}
          }
        }
        $costSides+=,@{known=$known;numbers=$values}
      }
      if($costSides[0].known -eq 1 -and $costSides[1].known -eq 1){
        for($site=0;$site -lt 2;$site++){
          $base=$site*16;$a=$costSides[0].numbers;$b=$costSides[1].numbers
          Need (($b[$base] -band $a[$base]) -eq $a[$base]) 'stop_log_site_cost_regressed'
          foreach($field in @(1,2,4,5,6,7,8,9,10,11,12)){Need ($b[$base+$field] -ge $a[$base+$field]) 'stop_log_site_cost_regressed'}
        }
      }
      Need (@($Context.diagnostic.matches|Where-Object {$_.kind -ceq 'preprocess_worker_site_costs'}).Count -eq 0) 'stop_log_site_cost_duplicate'
      # scope=1 means worker lifetime cumulative; carry-in is explicit inflight.
      # Never subtract maxima or label these snapshots as a SCM STOP duration.
      $match=@{kind='preprocess_worker_site_costs';version=1;scope=1;before_known=$costSides[0].known;before=$costSides[0].numbers;after_known=$costSides[1].known;after=$costSides[1].numbers}
    }elseif($line -cmatch '^\[preprocess\] worker substage diagnostic version=([0-9]{1,10}) substage_before=([0-9]{1,10}) substage_after=([0-9]{1,10})$'){
      Need ([uint64]$Matches[1] -eq 1 -and [uint64]$Matches[2] -le 8 -and [uint64]$Matches[3] -le 8) 'stop_log_numeric_shape'
      # Closed diagnostic vocabulary; independent loads are not a causal trace.
      $match=@{kind='preprocess_worker_substage';version=1;substage=@([int]$Matches[2],[int]$Matches[3])}
    }elseif($line -cmatch '^\[preprocess\] worker join diagnostic wait_rc=([0-9]{1,10}) error=([0-9]{1,10}) phase_before=([0-9]{1,2}) phase_after=([0-9]{1,2}) loops_before=([0-9]{1,20}) loops_after=([0-9]{1,20}) slots_before=([0-9]{1,20}) slots_after=([0-9]{1,20}) stop=([01]) exited=([01])$'){
      $fields=@();for($field=1;$field -le 10;$field++){$fields+=,[string]$Matches[$field]}
      Need ([uint64]$fields[0] -in @([uint64]258,[uint64]4294967295) -and [uint64]$fields[1] -le [uint32]::MaxValue -and ([uint64]$fields[0] -eq 4294967295 -or [uint64]$fields[1] -eq 0) -and [int]$fields[2] -le 12 -and [int]$fields[3] -le 12) 'stop_log_numeric_shape'
      $counts=@();for($field=4;$field -le 7;$field++){$value=[uint64]0;Need ([uint64]::TryParse($fields[$field],[ref]$value)) 'stop_log_numeric_shape';$counts+=,$value}
      # Independent loads only; this numeric frontier is not an atomic stack.
      $match=@{kind='preprocess_worker_join';wait_rc=[uint32]$fields[0];error=[uint32]$fields[1];phase=@([int]$fields[2],[int]$fields[3]);loops=@($counts[0],$counts[1]);slots=@($counts[2],$counts[3]);stop=[int]$fields[8];exited=[int]$fields[9]}
    }elseif($line -cmatch '^\[preprocess\] stop queue diagnostic bus_before_known=([0-9]{1,20}) bus_after_known=([0-9]{1,20}) bus_before_used=([0-9]{1,20}) bus_after_used=([0-9]{1,20}) bus_before_pushed=([0-9]{1,20}) bus_after_pushed=([0-9]{1,20}) bus_before_dropped=([0-9]{1,20}) bus_after_dropped=([0-9]{1,20}) pmfe_before_running=([0-9]{1,20}) pmfe_after_running=([0-9]{1,20}) pmfe_before_active=([0-9]{1,20}) pmfe_after_active=([0-9]{1,20}) pmfe_before_submitted=([0-9]{1,20}) pmfe_after_submitted=([0-9]{1,20}) pmfe_before_completed=([0-9]{1,20}) pmfe_after_completed=([0-9]{1,20}) pmfe_before_dropped=([0-9]{1,20}) pmfe_after_dropped=([0-9]{1,20})$'){
      $fields=@();for($field=1;$field -le 18;$field++){$fields+=,[string]$Matches[$field]}
      $values=@();foreach($field in $fields){$value=[uint64]0;Need ([uint64]::TryParse($field,[ref]$value)) 'stop_log_numeric_shape';$values+=,$value}
      Need ($values[0] -le 1 -and $values[1] -le 1 -and $values[2] -le 65536 -and $values[3] -le 65536 -and $values[8] -le 1 -and $values[9] -le 1) 'stop_log_numeric_shape'
      for($field=10;$field -lt 18;$field++){Need ($values[$field] -le [uint32]::MaxValue) 'stop_log_numeric_shape'}
      $bus=@();for($side=0;$side -lt 2;$side++){
        $known=$values[$side] -eq 1
        if($known){$bus+=,@{known=$true;used=$values[2+$side];pushed=$values[4+$side];dropped=$values[6+$side]}}
        else{Need ($values[2+$side] -eq 0 -and $values[4+$side] -eq 0 -and $values[6+$side] -eq 0) 'stop_log_numeric_shape';$bus+=,@{known=$false;used=$null;pushed=$null;dropped=$null}}
      }
      # Independent stop-boundary loads; no inferred pending count or cause.
      $match=@{kind='preprocess_stop_queues';bus=$bus;pmfe=@{running=@($values[8],$values[9]);active=@($values[10],$values[11]);submitted=@($values[12],$values[13]);completed=@($values[14],$values[15]);dropped=@($values[16],$values[17]);pending_known=$false;pending=$null}}
    }elseif($line -ceq '[preprocess] shutdown timed out; retaining worker dependencies'){$match=@{kind='preprocess_thread_join_timeout'}}
    elseif($line -ceq '[preprocess] shutdown timed out: AVE still owns the batch sink'){$match=@{kind='preprocess_AVE_drain_timeout'}}
    elseif($line -ceq '[preprocess] shutdown failed: pending batch has no durable owner'){$match=@{kind='preprocess_batch_handoff_failed'}}
    if($null -ne $match){
      Need ($Context.diagnostic.matches.Count -lt 64) 'stop_log_matches_bound'
      $match.read_started_elapsed_ms=$ElapsedMs;$Context.diagnostic.matches+=,$match
    }
  }
  $Context.diagnostic.trailing_bytes=[Text.Encoding]::UTF8.GetByteCount($Context.pending)
  if($finalTail){$Context.finalTailSealed=$true;$Context.exitTailPending=$false;$Context.diagnostic.final_tail.sealed=$true;$Context.diagnostic.final_tail.end_offset=$Context.offset}
}
function ObserveStopLog($Context,[int]$MaxMilliseconds=60000) {
  if(-not $Context.ready){return}
  $clock=[Diagnostics.Stopwatch]::StartNew();$Context.diagnostic.phase='post_failure_observation';$Context.diagnostic.polls=0;$Context.diagnostic.requested_observe_ms=$MaxMilliseconds
  try {
    Need ($MaxMilliseconds -ge 0 -and $MaxMilliseconds -le 60000) 'stop_log_window_bound'
    while($clock.ElapsedMilliseconds -lt $MaxMilliseconds){
      $Context.diagnostic.polls++;ReadStopLogSlice $Context $clock.ElapsedMilliseconds
      Need ($clock.ElapsedMilliseconds -le $MaxMilliseconds) 'stop_log_window_deadline_after_io'
      if($Context.finalTailSealed){break}
      if($Context.exitTailPending){continue}
      $remaining=$MaxMilliseconds-$clock.ElapsedMilliseconds
      if($remaining -gt 0){Start-Sleep -Milliseconds ([int][Math]::Min(1000,$remaining))}
    }
    $Context.diagnostic.status=if($Context.diagnostic.matches.Count){'selected_fixed_lines_observed'}else{'unknown'}
    $Context.diagnostic.cause=if($Context.diagnostic.matches.Count){'fixed_matches_only_not_recovery_success'}else{'no_matching_line_observed_not_exclusion'}
    if($Context.finalTailSealed -and -not $Context.diagnostic.matches.Count){$Context.diagnostic.cause='held_process_exited_final_tail_no_match_not_exclusion'}
    if($Context.exitConfirmed -and -not $Context.finalTailSealed){$Context.diagnostic.status='unknown';$Context.diagnostic.cause='held_process_exit_final_tail_not_completed'}
  }catch{$Context.diagnostic.status='unknown';$Context.diagnostic.cause='bounded_log_observation_incomplete';$Context.diagnostic.error=ServiceObserverError $_}
  finally{$Context.diagnostic.elapsed_ms=$clock.ElapsedMilliseconds;$Context.diagnostic.within_observation_budget=($clock.ElapsedMilliseconds -le $MaxMilliseconds);if(-not $Context.diagnostic.within_observation_budget){$Context.diagnostic.status='unknown';$Context.diagnostic.cause='observation_deadline_exceeded'};$Context.diagnostic.phase='observation_finished'}
}
function CloseStopLogContext($Context) {
  if($null -ne $Context.hash){
    try{$null=$Context.hash.TransformFinalBlock([byte[]]@(),0,0);$Context.diagnostic.validated_new_bytes_sha256=([BitConverter]::ToString($Context.hash.Hash)).Replace('-','').ToLowerInvariant()}
    catch{$Context.diagnostic.cleanup_error_types+=,$_.Exception.GetType().FullName;$Context.diagnostic.status='unknown'}
    finally{try{$Context.hash.Dispose()}catch{$Context.diagnostic.cleanup_error_types+=,$_.Exception.GetType().FullName;$Context.diagnostic.status='unknown'};$Context.hash=$null}
  }
  foreach($name in @('stream','process')){
    if($null -ne $Context[$name]){try{$Context[$name].Dispose()}catch{$Context.diagnostic.cleanup_error_types+=,$_.Exception.GetType().FullName;$Context.diagnostic.status='unknown'};$Context[$name]=$null}
  }
}

function ServiceAction([ValidateSet('Stop','Start')][string]$Action,[string]$Label,$LogContext=$null) {
  $worker=Join-Path $script:root ($Label+'.service.ps1');$stdout=Join-Path $script:root ($Label+'.service.stdout.log');$stderr=Join-Path $script:root ($Label+'.service.stderr.log')
  $value=@{label=$Label;action=$Action;phase='prepare';started_at_utc=[DateTime]::UtcNow.ToString('o');worker_source_sha256=$null;primary_failure=$null;worker=@{pid=$null;birth_filetime=$null;terminal_known=$false;exit_known=$false;exit_code=$null};sampler=@{requested=$false;pid=$null;birth_filetime=$null;terminal_known=$false;exit_known=$false;exit_code=$null}}
  $null=$script:serviceActionDiagnostics.Add($value)
  if($null -ne $LogContext){$value.shutdown_log_observation=$LogContext.diagnostic}
  $owned=$null;$sampler=$null;$samplerOut=$null;$samplerErr=$null;$primary=$false;$observerFailed=$false;$clock=[Diagnostics.Stopwatch]::StartNew()
  try{
    Need (-not (Test-Path -LiteralPath $worker)) 'service_worker_exists'
    [IO.File]::WriteAllText($worker,(ServiceWorkerSource $Action),[Text.UTF8Encoding]::new($false));$value.worker_source_sha256=SHA $worker
    if($Action -eq 'Stop' -and $Label -cin @('health-failed-upgrade-health-stop','health-failed-repair-health-stop')){
      $value.sampler.requested=$true
      $samplerScript=Join-Path $script:root ($Label+'.service-sampler.ps1');$samplerOut=Join-Path $script:root ($Label+'.service-sampler.stdout.log');$samplerErr=Join-Path $script:root ($Label+'.service-sampler.stderr.log')
      try{
        Need (-not (Test-Path -LiteralPath $samplerScript)) 'service_sampler_exists'
        [IO.File]::WriteAllText($samplerScript,(ServiceSamplerSource),[Text.UTF8Encoding]::new($false));$value.sampler.source_sha256=SHA $samplerScript
        $sampler=StartWindowsPowerShellChild $samplerScript $samplerOut $samplerErr
        $null=ServiceChildStatus $sampler $value.sampler
      }catch{$observerFailed=$true;$value.sampler.launch_error=ServiceObserverError $_}
    }
    $value.phase='launch_action'
    $owned=StartWindowsPowerShellChild $worker $stdout $stderr
    $null=ServiceChildStatus $owned $value.worker
    $value.phase='wait_action_45';$value.wait_started_at_utc=[DateTime]::UtcNow.ToString('o');$waitClock=[Diagnostics.Stopwatch]::StartNew()
    try{$code=WaitProcess $owned 45 'service_control_unknown_no_retry'}finally{$value.wait_elapsed_ms=$waitClock.ElapsedMilliseconds;$value.wait_finished_at_utc=[DateTime]::UtcNow.ToString('o')}
    Need ($null -ne $code -and $code -is [int]) 'service_control_exit_unknown'
    Need ($code -eq 0) 'service_control_failed'
    $value.phase='action_returned'
  }catch{$primary=$true;$value.primary_failure=ServiceObserverError $_;throw}
  finally{
    if($value.sampler.requested){
      try{if(FinishServiceObserver $sampler $value.sampler $samplerOut $samplerErr 16384 -Cancel -Combined){$observerFailed=$true}}
      catch{$observerFailed=$true;$value.sampler.observer_error=ServiceObserverError $_}
    }
    try{if(FinishServiceObserver $owned $value.worker $stdout $stderr 4096){$observerFailed=$true}}
    catch{$observerFailed=$true;$value.worker.observer_error=ServiceObserverError $_}
    # The original action's decision/timing above is frozen before observation.
    $value.elapsed_ms=$clock.ElapsedMilliseconds;$value.finished_at_utc=[DateTime]::UtcNow.ToString('o');$value.observer_complete=(-not $observerFailed)
    if($null -ne $LogContext){
      try{if($primary -and $Action -eq 'Stop' -and $Label -cin @('health-failed-upgrade-health-stop','health-failed-repair-health-stop')){ObserveStopLog $LogContext 60000}}
      catch{$LogContext.diagnostic.status='unknown';$LogContext.diagnostic.cause='observer_exception';$LogContext.diagnostic.error=ServiceObserverError $_}
      finally{CloseStopLogContext $LogContext}
    }
    if(-not $primary -and $observerFailed){throw 'service_action_diagnostic_incomplete'}
  }
}

# QA runtime mode comes only from the SHA-bound input, never package reclassification.
function RecoveryMode($Value) {
  Need ($Value -is [string] -and $Value -cin @('service','scheduled_task')) 'closed_recovery_runtime_mode_required'
  return $Value
}
function TaskDefinition {
  param([string]$Install,[string]$Agent,[string]$Config)
  $tasks=@(Get-ScheduledTask -TaskPath '\' -TaskName 'FDSecurityAgent' -ErrorAction Stop)
  Need ($tasks.Count -eq 1) 'exact_task_count'
  $task=$tasks[0];$actions=@($task.Actions)
  Need ($task.TaskPath -ceq '\' -and $task.TaskName -ceq 'FDSecurityAgent' -and $task.Settings.Enabled -eq $true -and
    [string]$task.State -cin @('Ready','Queued','Running') -and $actions.Count -eq 1) 'exact_task_definition'
  Need ([string]$task.Principal.UserId -cin @('S-1-5-18','SYSTEM','NT AUTHORITY\SYSTEM') -and
    [string]$task.Principal.LogonType -ceq 'ServiceAccount' -and [string]$task.Principal.RunLevel -ceq 'Highest') 'task_system_principal'
  $launcher=Regular (Join-Path $Install 'FDSensorTaskLaunch.ps1') 131072
  $expectedPowerShell=Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
  $expectedArgs='-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "'+$launcher+'"'
  Need ($actions[0].Execute -ieq $expectedPowerShell -and $actions[0].Arguments -ceq $expectedArgs -and $actions[0].WorkingDirectory -ieq $Install) 'task_action_config_owner'
  $before=SHA $launcher;$tokens=$null;$errors=$null
  $ast=[Management.Automation.Language.Parser]::ParseFile($launcher,[ref]$tokens,[ref]$errors)
  Need (@($errors).Count -eq 0) 'task_launcher_parse'
  # Read only original launcher's three public top-level single-quoted literals.
  # The launcher is never dot-sourced/executed by this verifier.
  foreach($pair in @(@('exe',$Agent),@('cfg',$Config),@('wd',$Install))){
    $assign=@($ast.EndBlock.Statements | Where-Object {$_ -is [Management.Automation.Language.AssignmentStatementAst] -and $_.Left -is [Management.Automation.Language.VariableExpressionAst] -and $_.Left.VariablePath.UserPath -ceq $pair[0]})
    Need ($assign.Count -eq 1 -and $assign[0].Right.Extent.Text -cmatch "^'([^']|'')*'$") 'task_launcher_literal_required'
    $right=$assign[0].Right
    Need ($right -is [Management.Automation.Language.CommandExpressionAst] -and $right.Redirections.Count -eq 0 -and
      $right.Expression -is [Management.Automation.Language.StringConstantExpressionAst] -and
      $right.Expression.StringConstantType -eq [Management.Automation.Language.StringConstantType]::SingleQuoted) 'task_launcher_literal_required'
    Need ([string]$right.Expression.Value -ieq $pair[1]) 'task_launcher_config_binding'
  }
  Need ((SHA $launcher) -ceq $before) 'task_launcher_changed'
  $xml=Export-ScheduledTask -TaskPath '\' -TaskName 'FDSecurityAgent' -ErrorAction Stop
  $sha=[Security.Cryptography.SHA256]::Create()
  try{$xmlHash=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes([string]$xml)))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
  return @{state=[string]$task.State;launcher_sha256=$before;definition_sha256=$xmlHash;task_path='\';task_name='FDSecurityAgent';system_principal_verified=$true;action_config_verified=$true}
}
function TaskProcesses {
  param([string]$Agent,[string]$Config)
  $records=@(Get-CimInstance Win32_Process -Filter "Name='FDSensor.exe'" -ErrorAction Stop)
  $selected=@($records | Where-Object {$_.ExecutablePath -ieq $Agent})
  Need (-not @($records | Where-Object {[string]::IsNullOrWhiteSpace([string]$_.ExecutablePath)})) 'task_process_path_unknown'
  Need ($selected.Count -le 1) 'task_process_ambiguous'
  if(-not $selected.Count){return @()}
  $record=$selected[0];$expected='"'+$Agent+'" --config "'+$Config+'"'
  # WindowsPowerShell5.1 Start-Process may append horizontal argument padding.
  # Only terminal ASCII SP/TAB is insignificant; every other byte layout stays exact.
  Need (([string]$record.CommandLine).TrimEnd([char[]]@(' ',"`t")) -ieq $expected -and [regex]::Matches([string]$record.CommandLine,'(?i)(?<!\S)--config(?=\s)').Count -eq 1) 'task_process_config_argv_binding'
  $p=Get-Process -Id $record.ProcessId -ErrorAction Stop
  Need ($p.Path -ieq $Agent) 'task_process_path'
  $birth=$p.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()
  $again=Get-Process -Id $p.Id -ErrorAction Stop
  Need ($again.Path -ieq $Agent -and $again.StartTime.ToUniversalTime().ToFileTimeUtc().ToString() -ceq $birth) 'task_generation_changed'
  return @(@{pid=$p.Id;birth_filetime=$birth})
}
function InstalledTask {
  param([string]$ExpectedHash)
  Need (-not @(Get-CimInstance Win32_Service -Filter "Name='FDSecurityAgent'" -ErrorAction Stop)) 'task_mode_service_alias_present'
  $before=TaskDefinition $script:install $script:agent $script:configPath
  $rows=@(TaskProcesses $script:agent $script:configPath)
  Need ($before.state -ceq 'Running' -and $rows.Count -eq 1) 'exact_task_not_running'
  $after=TaskDefinition $script:install $script:agent $script:configPath
  Need ($after.state -ceq 'Running' -and $after.definition_sha256 -ceq $before.definition_sha256 -and $after.launcher_sha256 -ceq $before.launcher_sha256) 'task_definition_changed'
  ConfigBinding
  return @{pid=$rows[0].pid;birth_filetime=$rows[0].birth_filetime;exe_sha256=$ExpectedHash;config_sha256=$script:configSha256;fixture_config_binding_verified=$true;task_config_argv_verified=$true;runtime_mode='scheduled_task';task_definition_sha256=$before.definition_sha256;task_launcher_sha256=$before.launcher_sha256;task_system_principal_verified=$true}
}
function TaskNativeBinding($Native) {
  $keys=@('pid','birth_filetime','exe_sha256','config_sha256','fixture_config_binding_verified','task_config_argv_verified','runtime_mode','task_definition_sha256','task_launcher_sha256','task_system_principal_verified')
  Need ($Native -is [hashtable] -and $Native.Count -eq $keys.Count -and @($Native.Keys | Where-Object {$_ -cnotin $keys}).Count -eq 0) 'task_native_closed_fields'
  Need ($Native.pid -is [int] -and $Native.pid -gt 0 -and $Native.birth_filetime -is [string] -and $Native.birth_filetime -cmatch '^[1-9][0-9]{1,19}$' -and $Native.runtime_mode -ceq 'scheduled_task') 'task_native_identity_shape'
  foreach($name in @('exe_sha256','config_sha256','task_definition_sha256','task_launcher_sha256')){Need ($Native[$name] -is [string] -and $Native[$name] -cmatch '^[a-f0-9]{64}$') 'task_native_sha_shape'}
  foreach($name in @('fixture_config_binding_verified','task_config_argv_verified','task_system_principal_verified')){Need ($Native[$name] -is [bool] -and $Native[$name] -eq $true) 'task_native_proof_required'}
}
function TaskDefinitionMatches($Definition,$Expected) {
  Need ($Definition.definition_sha256 -ceq $Expected.task_definition_sha256 -and $Definition.launcher_sha256 -ceq $Expected.task_launcher_sha256) 'task_definition_or_launcher_changed'
}
function TaskChildPrelude {
  $driver=Regular $script:driverSourcePath 131072
  Need ($driver -notmatch "['\r\n]" -and $script:install -notmatch "['\r\n]" -and $script:agent -notmatch "['\r\n]" -and $script:configPath -notmatch "['\r\n]") 'task_child_literal_path'
  $source=@'
$ErrorActionPreference='Stop';Set-StrictMode -Version Latest
$driver='__DRIVER__';$file=Get-Item -LiteralPath $driver -Force -ErrorAction Stop
if($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or $file.Length -gt 131072 -or (Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash.ToLowerInvariant() -cne '__HASH__'){throw 'task_driver_pin'}
$tokens=$null;$errors=$null;$ast=[Management.Automation.Language.Parser]::ParseFile($driver,[ref]$tokens,[ref]$errors)
if(@($errors).Count -or (Get-FileHash -LiteralPath $driver -Algorithm SHA256).Hash.ToLowerInvariant() -cne '__HASH__'){throw 'task_driver_changed'}
$wanted=@('Need','Regular','SHA','TaskDefinition','TaskProcesses','TaskDefinitionMatches')
$functions=@($ast.FindAll({param($node)$node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -in $wanted},$false))
if($functions.Count -ne $wanted.Count){throw 'task_child_function_inventory'}
foreach($f in $functions){Invoke-Expression $f.Extent.Text}
$install='__INSTALL__';$agent='__AGENT__';$config='__CONFIG__'
'@
  return $source.Replace('__DRIVER__',$driver).Replace('__HASH__',(SHA $driver)).Replace('__INSTALL__',$script:install).Replace('__AGENT__',$script:agent).Replace('__CONFIG__',$script:configPath)
}
function TaskWorkerSource([ValidateSet('Stop','Start')][string]$Action,$Native) {
  TaskNativeBinding $Native
  $body=@'
try {
  $expected=@{task_definition_sha256='__DEFINITION__';task_launcher_sha256='__LAUNCHER__'}
  $definition=TaskDefinition $install $agent $config;TaskDefinitionMatches $definition $expected;$rows=@(TaskProcesses $agent $config)
  __BEFORE__
  [Console]::Out.WriteLine('{"schema":"edr.task-action.phase.v1","phase":"request___ACTION__"}');[Console]::Out.Flush()
  __REQUEST__
  $clock=[Diagnostics.Stopwatch]::StartNew();$done=$false
  while($clock.ElapsedMilliseconds -lt 30000){
    $definition=TaskDefinition $install $agent $config;TaskDefinitionMatches $definition $expected;$rows=@(TaskProcesses $agent $config)
    if(__DONE__){$done=$true;break}
    Start-Sleep -Milliseconds 100
  }
  Need $done 'task_status_wait_30_exhausted'
  [Console]::Out.WriteLine('{"schema":"edr.task-action.phase.v1","phase":"completed"}');[Console]::Out.Flush();exit 0
}catch{
  [Console]::Error.WriteLine((@{schema='edr.task-action.exception.v1';exception_type=$_.Exception.GetType().FullName;hresult=$_.Exception.HResult}|ConvertTo-Json -Compress));[Console]::Error.Flush();exit 1
}
'@
  if($Action -ceq 'Stop'){
    $before="Need (`$definition.state -ceq 'Running' -and `$rows.Count -eq 1 -and `$rows[0].pid -eq "+$Native.pid+" -and `$rows[0].birth_filetime -ceq '"+$Native.birth_filetime+"') 'task_stop_generation_changed'"
    $request="Stop-ScheduledTask -TaskPath '\' -TaskName 'FDSecurityAgent' -ErrorAction Stop"
    $done="`$definition.state -ceq 'Ready' -and `$rows.Count -eq 0"
  }else{
    $before="Need (`$definition.state -ceq 'Ready' -and `$rows.Count -eq 0) 'task_start_prior_owner_present'"
    $request="Start-ScheduledTask -TaskPath '\' -TaskName 'FDSecurityAgent' -ErrorAction Stop"
    $done="`$definition.state -ceq 'Running' -and `$rows.Count -eq 1"
  }
  return (TaskChildPrelude)+"`n"+$body.Replace('__DEFINITION__',$Native.task_definition_sha256).Replace('__LAUNCHER__',$Native.task_launcher_sha256).Replace('__BEFORE__',$before).Replace('__ACTION__',$Action.ToLowerInvariant()).Replace('__REQUEST__',$request).Replace('__DONE__',$done)
}
function TaskSamplerSource {
  return (TaskChildPrelude)+"`n"+@'
$clock=[Diagnostics.Stopwatch]::StartNew();$written=0
for($i=0;$i -lt 46;$i++){
  $row=[ordered]@{schema='edr.scheduled-task-sample.v1';index=$i;elapsed_ms=$clock.ElapsedMilliseconds;state='Unknown';agent_count=$null;pid=$null;birth_filetime=$null;system_principal_verified=$false;action_config_verified=$false;exception_type=$null}
  try{$d=TaskDefinition $install $agent $config;$rows=@(TaskProcesses $agent $config);$row.state=$d.state;$row.agent_count=$rows.Count;$row.system_principal_verified=$true;$row.action_config_verified=$true;if($rows.Count -eq 1){$row.pid=$rows[0].pid;$row.birth_filetime=$rows[0].birth_filetime}}
  catch{$row.exception_type=$_.Exception.GetType().FullName}
  $line=$row|ConvertTo-Json -Depth 4 -Compress;$bytes=[Text.Encoding]::UTF8.GetByteCount($line)+2
  if($written+$bytes -gt 16384){exit 2};[Console]::Out.WriteLine($line);[Console]::Out.Flush();$written+=$bytes
  if($clock.ElapsedMilliseconds -ge 45000){break};Start-Sleep -Milliseconds 1000
}
exit 0
'@
}

function TaskAction([ValidateSet('Stop','Start')][string]$Action,[string]$Label,$Native,$LogContext=$null) {
  TaskNativeBinding $Native
  $worker=Join-Path $script:root ($Label+'.task.ps1');$stdout=Join-Path $script:root ($Label+'.task.stdout.log');$stderr=Join-Path $script:root ($Label+'.task.stderr.log')
  $value=@{label=$Label;action=$Action;phase='prepare';started_at_utc=[DateTime]::UtcNow.ToString('o');worker_source_sha256=$null;primary_failure=$null;worker=@{pid=$null;birth_filetime=$null;terminal_known=$false;exit_known=$false;exit_code=$null};sampler=@{requested=$false;pid=$null;birth_filetime=$null;terminal_known=$false;exit_known=$false;exit_code=$null}}
  $null=$script:taskActionDiagnostics.Add($value)
  if($null -ne $LogContext){$value.shutdown_log_observation=$LogContext.diagnostic}
  $owned=$null;$sampler=$null;$samplerOut=$null;$samplerErr=$null;$primary=$false;$observerFailed=$false;$clock=[Diagnostics.Stopwatch]::StartNew()
  try{
    Need (-not (Test-Path -LiteralPath $worker)) 'task_worker_exists'
    [IO.File]::WriteAllText($worker,(TaskWorkerSource $Action $Native),[Text.UTF8Encoding]::new($false));$value.worker_source_sha256=SHA $worker
    if($Action -eq 'Stop' -and $Label -ceq 'health-failed-upgrade-health-stop'){
      $value.sampler.requested=$true
      $samplerScript=Join-Path $script:root ($Label+'.task-sampler.ps1');$samplerOut=Join-Path $script:root ($Label+'.task-sampler.stdout.log');$samplerErr=Join-Path $script:root ($Label+'.task-sampler.stderr.log')
      try{
        Need (-not (Test-Path -LiteralPath $samplerScript)) 'task_sampler_exists'
        [IO.File]::WriteAllText($samplerScript,(TaskSamplerSource),[Text.UTF8Encoding]::new($false));$value.sampler.source_sha256=SHA $samplerScript
        $sampler=StartWindowsPowerShellChild $samplerScript $samplerOut $samplerErr
        $null=ServiceChildStatus $sampler $value.sampler
      }catch{$observerFailed=$true;$value.sampler.launch_error=ServiceObserverError $_}
    }
    $value.phase='launch_action'
    $owned=StartWindowsPowerShellChild $worker $stdout $stderr
    $null=ServiceChildStatus $owned $value.worker
    $value.phase='wait_action_45';$value.wait_started_at_utc=[DateTime]::UtcNow.ToString('o');$waitClock=[Diagnostics.Stopwatch]::StartNew()
    try{$code=WaitProcess $owned 45 'task_control_unknown_no_retry'}finally{$value.wait_elapsed_ms=$waitClock.ElapsedMilliseconds;$value.wait_finished_at_utc=[DateTime]::UtcNow.ToString('o')}
    Need ($null -ne $code -and $code -is [int]) 'task_control_exit_unknown'
    Need ($code -eq 0) 'task_control_failed'
    $value.phase='action_returned'
  }catch{$primary=$true;$value.primary_failure=ServiceObserverError $_;throw}
  finally{
    if($value.sampler.requested){
      try{if(FinishServiceObserver $sampler $value.sampler $samplerOut $samplerErr 16384 -Cancel -Combined){$observerFailed=$true}}
      catch{$observerFailed=$true;$value.sampler.observer_error=ServiceObserverError $_}
    }
    try{if(FinishServiceObserver $owned $value.worker $stdout $stderr 4096){$observerFailed=$true}}
    catch{$observerFailed=$true;$value.worker.observer_error=ServiceObserverError $_}
    # The original action's decision/timing above is frozen before observation.
    $value.elapsed_ms=$clock.ElapsedMilliseconds;$value.finished_at_utc=[DateTime]::UtcNow.ToString('o');$value.observer_complete=(-not $observerFailed)
    if($null -ne $LogContext){
      try{if($primary -and $Action -eq 'Stop' -and $Label -ceq 'health-failed-upgrade-health-stop'){ObserveStopLog $LogContext 60000}}
      catch{$LogContext.diagnostic.status='unknown';$LogContext.diagnostic.cause='observer_exception';$LogContext.diagnostic.error=ServiceObserverError $_}
      finally{CloseStopLogContext $LogContext}
    }
    if(-not $primary -and $observerFailed){throw 'task_action_diagnostic_incomplete'}
  }
}

function RuntimeAction([ValidateSet('Stop','Start')][string]$Action,[string]$Label,$Native=$null,$LogContext=$null) {
  if($script:runtimeMode -ceq 'service'){ServiceAction $Action $Label $LogContext}
  else{TaskAction $Action $Label $Native $LogContext}
}

function ConfigBinding {
  $path=Regular $script:configPath 131072
  Need ((SHA $path) -ceq $script:configSha256) 'fixture_configuration_hash_changed'
  $text=ReadBounded $path 131072
  foreach ($pair in $script:expectedConfigPairs) {
    $key=[regex]::Escape($pair[0]);$encoded=[regex]::Escape($pair[1].Replace('\','\\'))
    Need ([regex]::Matches($text,('(?m)^'+$key+'\s*=')).Count -eq 1 -and [regex]::Matches($text,('(?m)^'+$key+'\s*=\s*"'+$encoded+'"[^\S\r\n]*(?:#[^\r\n]*)?\r?$')).Count -eq 1) 'fixture_configuration_scalar_binding'
  }
  Need ((SHA $path) -ceq $script:configSha256) 'fixture_configuration_changed_during_check'
}
function Installed([string]$ExpectedHash,[string]$Version) {
  ConfigBinding
  Need ((SHA $script:agent) -ceq $ExpectedHash) 'installed_agent_hash'
  $actualVersion=[Diagnostics.FileVersionInfo]::GetVersionInfo($script:agent).ProductVersion
  $versionMatch=[regex]::Match($actualVersion,'^([0-9]+\.[0-9]+\.[0-9]+)(?:\.0)?(?:[ +].*)?$')
  Need ($versionMatch.Success -and $versionMatch.Groups[1].Value -eq $Version) 'installed_agent_version'
  $stage=if($null -ne $script:baseline -and $ExpectedHash -ceq $script:baseline.agent_binary_sha256){$script:baseline}else{$script:target}
  $identity=PinnedJson (Join-Path $script:install 'native-package-integrity.json') $stage.runtime_identity_sha256
  Need ($identity.schema -eq 'edr.windows.native-package-integrity.v1' -and @($identity.files).Count -ge 1 -and @($identity.files).Count -le 64) 'installed_runtime_identity'
  foreach($component in $identity.files) {
    Need ($component.name -cmatch '^[A-Za-z0-9._-]+(?:/[A-Za-z0-9._-]+)?$' -and $component.name -notmatch '(^|/)\.\.(/|$)') 'runtime_component_path'
    $componentPath=Regular (Join-Path $script:install $component.name) 67108864
    Need ((SHA $componentPath) -ceq $component.sha256.ToLowerInvariant()) 'installed_runtime_component_hash'
  }
  if($script:runtimeMode -ceq 'scheduled_task'){return (InstalledTask $ExpectedHash)}
  $s=Get-CimInstance Win32_Service -Filter "Name='FDSecurityAgent'" -ErrorAction Stop
  Need ($s.State -eq 'Running' -and $s.ProcessId -gt 0) 'exact_service_not_running'
  $p=Get-Process -Id $s.ProcessId -ErrorAction Stop
  Need ($p.Path -ieq $script:agent) 'service_process_path'
  $process=Get-CimInstance Win32_Process -Filter ("ProcessId="+$p.Id) -ErrorAction Stop
  $expected='"'+$script:agent+'" --service --service-name "FDSecurityAgent" --config "'+$script:configPath+'"'
  Need ($process.ExecutablePath -ieq $script:agent -and [string]$process.CommandLine -ieq $expected -and [string]$s.PathName -ieq $expected -and [regex]::Matches([string]$process.CommandLine,'(?i)(?<!\S)--config(?=\s)').Count -eq 1) 'service_process_config_argv_binding'
  $again=Get-Process -Id $p.Id -ErrorAction Stop
  Need ($again.Path -ieq $script:agent -and $again.StartTime.ToUniversalTime().ToFileTimeUtc() -eq $p.StartTime.ToUniversalTime().ToFileTimeUtc()) 'service_generation_changed_during_configuration_check'
  ConfigBinding
  return @{pid=$p.Id;birth_filetime=$p.StartTime.ToUniversalTime().ToFileTimeUtc().ToString();exe_sha256=$ExpectedHash;config_sha256=$script:configSha256;fixture_config_binding_verified=$true;service_config_argv_verified=$true;runtime_mode='service'}
}
function Snapshot([string]$Name,[string]$Expected='') {
  $path=Join-Path $script:root ($Name+'.json')
  foreach($item in @($script:inspector,$script:db,$path,$Expected,$script:configPath)) {
    Need ($null -eq $item -or $item -notmatch '["\r\n]') 'snapshot_argument_path'
  }
  $snapshotArguments=@('-I','-B',('"'+$script:inspector+'"'),'--db',('"'+$script:db+'"'),'--output',('"'+$path+'"'))
  if ($Expected) {$snapshotArguments+=@('--expected',('"'+$Expected+'"'))}
  if ($script:configSha256) {
    ConfigBinding
    $snapshotArguments+=@('--config',('"'+$script:configPath+'"'),'--config-sha256',$script:configSha256)
  }
  $stdout=Join-Path $script:root ($Name+'.snapshot.stdout.log')
  $stderr=Join-Path $script:root ($Name+'.snapshot.stderr.log')
  $child=Start-Process -FilePath $script:python -ArgumentList $snapshotArguments -PassThru -RedirectStandardOutput $stdout -RedirectStandardError $stderr
  # Hold this owned short-lived child; a failed getter still takes the same
  # bounded wait/reap path and can never become a successful snapshot.
  $childHandle=[IntPtr]::Zero;$childHandleKnown=$false
  try {$childHandle=$child.Handle;$childHandleKnown=$true} catch {$childHandleKnown=$false}
  # SQLite's existing 8s progress deadline plus startup/teardown allowance;
  # WaitProcess retains its existing owned-child kill + at most 10s cleanup.
  $code=WaitProcess $child 20 'owner_snapshot_timeout_no_retry'
  Need ($childHandleKnown -and $childHandle -is [IntPtr] -and $childHandle -ne [IntPtr]::Zero) 'owner_snapshot_child_handle_required'
  if($code -isnot [int] -or $code -ne 0) {
    try {
      $errorFile=Get-Item -LiteralPath $stderr -Force -ErrorAction Stop
      if(-not $errorFile.PSIsContainer -and ($errorFile.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 -and $errorFile.Length -le 4096) {
        $text=(ReadBounded $stderr 4096).Trim()
        $closed='^snapshot_input_guard \{"role":"(?:db|config)","type":"(?:unavailable|symlink|not_regular|size|parameters|sha|changed|stdlib_tomllib_required|toml|budget_type|budget_range|db_path)","is_regular":(?:true|false|null),"is_symlink":(?:true|false|null),"bytes":(?:null|[0-9]{1,16}),"cap":[1-9][0-9]{0,15}\}$'
        if($text -cmatch $closed){Write-Output $text}
      }
    } catch {Write-Warning 'snapshot_guard_diagnostic_unavailable' -WarningAction Continue}
    throw ('owner_snapshot_failed_'+$Name)
  }
  if($script:configSha256){ConfigBinding}
  return $path
}
function Transition([string]$Operation,[string]$Label,[bool]$FailHealth,[string]$Updater,[object]$ExpectedPreviousStage=$script:baseline) {
  $id=[Guid]::NewGuid().ToString('N');$command='ci-cache-recovery-'+$id
  $journal=Join-Path $env:ProgramData ('FDSecurity\state\agent-update-'+$command+'.journal.json')
  $report=Join-Path $env:ProgramData ('FDSecurity\logs\agent-update-'+$command+'-report.json')
  $owner=@{task_id=$id;command_id=$command;hash=$script:target.agent_binary_sha256;version=$script:target.version;operation=$Operation;class=$script:actualClass;artifact_id=('ci-cache-recovery-'+$script:target.version);arch=$script:updateArch;manifest=$script:package}
  $diagnostic=@{label=$Label;task_id=$id;command_id=$command;phase='prepare';child_pid=$null;child_birth_filetime=$null;terminal_known=$false;exit_known=$false;exit_code=$null;poll_attempts=0;poll_transients=@{not_found=0;sharing=0;source_changed=0};primary_failure_type=$null;primary_failure_code=$null;originals=@{report=@{status='not_attempted'};journal=@{status='not_attempted'}}}
  $null=$script:transitionDiagnostics.Add($diagnostic)
  $child=$null;$primaryFailure=$false;$clock=[Diagnostics.Stopwatch]::StartNew()
  try {
    $work=Join-Path ([IO.Path]::GetTempPath()) ('FDSecurity\agent-update\'+$command)
    Need (-not (Test-Path -LiteralPath $work)) 'update_work_already_exists'
    New-Item -ItemType Directory -Path $work | Out-Null
    $staged=Join-Path $work 'FDSensor.next.exe';Copy-Item -LiteralPath $script:targetAgent -Destination $staged
    $issued=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $params=@{InstallDir=$script:install;StagedBinary=$staged;ExpectedSha256=$script:target.agent_binary_sha256;
      TargetVersion=$script:target.version;ExpectedArchitecture=$script:updateArch;
      TrustedPublisherThumbprint='SHA256_ONLY_UNSIGNED';TrustedPublisherSubject='Unsigned release; SHA-256 integrity only';
      DeploymentMode=$script:runtimeMode;ServiceName='FDSecurityAgent';CommandId=$command;TaskId=$id;
      Operation=$Operation;ArtifactId=('ci-cache-recovery-'+$script:target.version);
      UpgradeClass=$script:actualClass;RuntimeManifest=$script:package;RuntimeManifestSha256=$script:binding.protocol5_package.sha256;
      StagingDirectory=$work;IssuedAtUnixMs=$issued;DeadlineUnixMs=($issued+900000);HealthObserveMs=30000;
      MinFreeBytes=$script:effectiveMinFreeBytes;
      MinCurrentVersion=[string]$script:raw[0].update.min_current_version;
      MaxCurrentVersion=[string]$script:raw[0].update.max_current_version}
    if($script:runtimeMode -ceq 'scheduled_task'){$params.ScheduledTaskName='FDSecurityAgent';$params.ScheduledTaskPath='\'}
    $paramFile=Join-Path $script:root ($Label+'.parameters.xml');$params | Export-Clixml -LiteralPath $paramFile
    $invoke=Join-Path $script:root ($Label+'.invoke.ps1')
    Need ($Updater -notmatch "['\r\n]" -and $paramFile -notmatch "['\r\n]") 'invocation_path'
    [IO.File]::WriteAllText($invoke,("`$ErrorActionPreference='Stop';`$p=Import-Clixml -LiteralPath '"+$paramFile+"';& '"+$Updater+"' @p;`$updaterSucceeded=`$?;if(`$updaterSucceeded){exit 0};if((Test-Path variable:LASTEXITCODE) -and `$LASTEXITCODE -is [int] -and `$LASTEXITCODE -ne 0){exit `$LASTEXITCODE};exit 1"),[Text.UTF8Encoding]::new($false))
    $intent=@{task_id=$id;command_id=$command;operation=$Operation;class=$script:actualClass;runtime_mode=$script:runtimeMode;expected_hash=$script:target.agent_binary_sha256;health_failure_requested=$FailHealth;no_automatic_retry=$true}
    if($script:scenario -ceq 'installed_target_repair'){
      $intent.scenario=$script:scenario;$intent.updater_sha256=SHA (Regular $Updater 1048576)
      $intent.updater_version=$script:target.version;$intent.expected_previous_sha256=$ExpectedPreviousStage.agent_binary_sha256
      $intent.initial_runtime=Installed $ExpectedPreviousStage.agent_binary_sha256 $ExpectedPreviousStage.version
    }
    Save ($Label+'.intent.json') $intent
    $diagnostic.phase='launch'
    $child=StartWindowsPowerShellChild $invoke (Join-Path $script:root ($Label+'.stdout.log')) (Join-Path $script:root ($Label+'.stderr.log'))
    $diagnostic.child_pid=$child.Id
    try{$diagnostic.child_birth_filetime=$child.StartTime.ToUniversalTime().ToFileTimeUtc().ToString()}catch{$diagnostic.child_birth_exception_type=$_.Exception.GetType().FullName}
    $triggered=$false;$deadline=[DateTime]::UtcNow.AddSeconds(900)
    while (-not $child.HasExited -and [DateTime]::UtcNow -lt $deadline) {
      if ($FailHealth -and -not $triggered) {
        $diagnostic.phase='live_journal_read'
        $diagnostic.poll_attempts++
      $reading=ReadOwnedUpdateJson 'journal' $journal $owner -Live
        if($reading.state -ceq 'transient'){$diagnostic.poll_transients[$reading.reason]++}
        elseif($reading.state -ceq 'ready' -and $reading.value.stage -ceq 'health_observation') {
          $diagnostic.phase='health_observation_bind'
          $j=$reading.value
          Need ($j.resolved_deployment_mode -ceq $script:runtimeMode) 'health_journal_runtime_mode'
          $native=Installed $script:target.agent_binary_sha256 $script:target.version
          Snapshot ($Label+'-before-trigger') $script:seed | Out-Null
          $backup=Join-Path ([string]$j.full_installer_backup_path) 'FDSensor.exe'
          Need ((SHA (Regular $backup 16777216)) -ceq $ExpectedPreviousStage.agent_binary_sha256) 'actual_previous_backup_mismatch'
          $again=Installed $script:target.agent_binary_sha256 $script:target.version
          Need ($again.pid -eq $native.pid -and $again.birth_filetime -eq $native.birth_filetime) 'trigger_generation_changed'
          Save ($Label+'.health-trigger.json') @{native=$native;actual_previous_sha256=(SHA $backup);owner_snapshot_sha256=(SHA (Join-Path $script:root ($Label+'-before-trigger.json')));runtime_mode=$script:runtimeMode;action=$(if($script:runtimeMode -ceq 'service'){'stop_exact_owned_service'}else{'stop_exact_owned_task'});fixture_only=$true}
          $logContext=NewStopLogContext $native $PSCommandPath
          RuntimeAction 'Stop' ($Label+'-health-stop') $native $logContext
          $triggered=$true
        }
      }
      Start-Sleep -Milliseconds 100;$child.Refresh()
    }
    $diagnostic.phase='wait_terminal'
    $code=WaitProcess $child 1 'updater_terminal_unknown_no_retry'
    Need ($null -ne $code -and $code -is [int]) 'owned_child_exit_unavailable'
    $diagnostic.terminal_known=$true;$diagnostic.exit_known=$true;$diagnostic.exit_code=$code
    $diagnostic.phase='terminal_report_read'
    $result=(ReadOwnedUpdateJson 'report' $report $owner).value
    $diagnostic.phase='terminal_journal_read'
    $j=(ReadOwnedUpdateJson 'journal' $journal $owner).value
    Need ($j.resolved_deployment_mode -ceq $script:runtimeMode) 'terminal_journal_runtime_mode'
    Need ($j.task_id -eq $id -and $j.command_id -eq $command -and $j.hash -ceq $script:target.agent_binary_sha256) 'terminal_journal_binding'
    $diagnostic.phase='terminal_contract'
    if ($FailHealth) {
      Need ($triggered -and $code -ne 0 -and $result.status -eq 'failed_rolled_back' -and $result.rollback -eq 'succeeded' -and $j.status -eq 'failed_rolled_back') 'real_automatic_rollback_not_observed'
      $restored=Installed $ExpectedPreviousStage.agent_binary_sha256 $ExpectedPreviousStage.version
      if($script:scenario -ceq 'installed_target_repair'){
        Need ($restored.pid -ne $native.pid -or $restored.birth_filetime -cne $native.birth_filetime) 'rollback_requires_new_runtime_generation'
        $diagnostic.restored_runtime=$restored
      }
    } else {
      Need ($code -eq 0 -and $result.status -eq 'succeeded' -and $j.status -eq 'succeeded') 'normal_updater_not_succeeded'
      Installed $script:target.agent_binary_sha256 $script:target.version | Out-Null
      if ($Operation -eq 'repair') {Need ($result.installer_baseline_mode -eq 'repair_baseline') 'normal_missing_inno_repair_not_observed'}
    }
    $diagnostic.phase='after_snapshot'
    Snapshot ($Label+'-after') $script:seed | Out-Null
    $diagnostic.phase='completed'
  }catch{
    $primaryFailure=$true
    $diagnostic.primary_failure_phase=$diagnostic.phase
    $diagnostic.primary_failure_type=$_.Exception.GetType().FullName
    $diagnostic.primary_failure_hresult=$_.Exception.HResult
    $diagnostic.primary_failure_code=$null
    # Export only a source-owned closed identifier, never exception text.
    foreach($ownedReadFailureCode in @(
      'owned_read_before_file_type_required','owned_read_before_reparse_forbidden',
      'owned_read_before_length_negative','owned_read_before_cap_exceeded',
      'owned_read_after_file_type_required','owned_read_after_reparse_forbidden',
      'owned_read_after_length_negative','owned_read_after_cap_exceeded',
      'owned_read_cap_invalid','owned_read_cap_exceeded','owned_source_changed'
    )){
      if($_.Exception.Message -ceq $ownedReadFailureCode){$diagnostic.primary_failure_code=$ownedReadFailureCode;break}
    }
    throw
  }finally{
    try{$captureFailed=SaveTransitionFinalEvidence $child $diagnostic $owner $Label $journal $report}
    catch{$captureFailed=$true;$diagnostic.evidence_observer_exception_type=$_.Exception.GetType().FullName}
    $diagnostic.elapsed_ms=$clock.ElapsedMilliseconds
    if(-not $primaryFailure -and $captureFailed){
      $diagnostic.primary_failure_phase='terminal_evidence_capture'
      $diagnostic.primary_failure_type='System.InvalidOperationException'
      throw 'terminal_original_evidence_unavailable'
    }
  }
}
# Refuse missing immutable inputs before creating any machine or fixture state.
$script:driverSourcePath=$PSCommandPath
$binding=PinnedJson $InputJson $InputSha256
Need ($binding.schema -eq 'edr.ci-cache-recovery-input.v1' -and $binding.prepared_only -is [bool] -and $binding.prepared_only -eq $false) 'recovery_input_unbound'
Need ($env:OS -eq 'Windows_NT' -and $env:GITHUB_ACTIONS -eq 'true' -and $env:RUNNER_ENVIRONMENT -eq 'github-hosted') 'disposable_github_hosted_windows_only'
$principal=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
Need ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) 'existing_elevated_ci_owner_required'
Need ($binding.arch -in @('arm64','amd64')) 'native_arch_required'
$runtimeMode=RecoveryMode $binding.runtime_mode
$scenario=RecoveryScenario $binding $runtimeMode
Need ($scenario -cne 'installed_target_repair' -or $binding.arch -ceq 'arm64') 'installed_repair_arm64_only'
$target=PinnedJson $binding.target.stage_path $binding.target.stage_sha256
$baseline=$null
if($scenario -ceq 'legacy692_upgrade'){
  $baseline=PinnedJson $binding.baseline.stage_path $binding.baseline.stage_sha256
  Need ($baseline.version -eq '3.2.692' -and $baseline.source_commit -ceq 'a978ec83deacf7cd78c273d82630b457c5f39251' -and $baseline.target_arch -eq $binding.arch) 'exact692_stage_required'
}else{
  Need (-not $binding.PSObject.Properties['baseline'] -and $target.version -ceq '3.2.704') 'installed_repair_initial_owner'
}
$initialStage=if($scenario -ceq 'installed_target_repair'){$target}else{$baseline}
$initialTag='win_'+$initialStage.version
Need ($target.source_commit -ceq $binding.target.source_sha -and $target.source_commit -cmatch '^[a-f0-9]{40}$' -and [version]$target.version -gt [version]'3.2.692' -and $target.target_arch -eq $binding.arch) 'target_stage_required'
Need ($initialStage.package_scope -eq 'headless' -and $target.package_scope -eq 'headless' -and $initialStage.validation_scope -eq 'headless_subset' -and $target.validation_scope -eq 'headless_subset') 'verified_headless_stage_scope'
$manifest=PinnedJson $binding.target.artifact_manifest_path $binding.target.artifact_manifest_sha256
$raw=@($manifest.artifacts | Where-Object {$_.name -clike '*-FDSensor.exe'})
Need ($raw.Count -eq 1 -and $raw[0].sha256 -ceq $target.agent_binary_sha256 -and $manifest.build_provenance.commit -ceq $target.source_commit -and $manifest.version -eq $target.version -and $manifest.signature.status -eq 'unsigned') 'actual_headless_artifact_binding'
Need ($raw[0].update.internal_name -eq 'FDSensor' -and $raw[0].update.internal_version -eq $target.version -and $raw[0].update.deployment_mode -eq 'service' -and $raw[0].update.service_name -eq 'FDSecurityAgent' -and $raw[0].update.runtime_identity_sha256 -ceq $target.runtime_identity_sha256) 'actual_artifact_runtime_owner'
Need ([string]$binding.requested_min_free_bytes -cmatch '^(0|[1-9][0-9]{0,12})$' -and [UInt64]$binding.requested_min_free_bytes -le 1099511627776) 'optional_explicit_higher_disk_floor_required'
$actualClass=[string]$raw[0].update.upgrade_class
Need ($actualClass -eq 'installer_required') 'actual_installer_required_class_required'
Need ($binding.protocol5_package.builder_owner -ceq 'edr-backend/platform/internal/installer/full_installer.go' -and $binding.protocol5_package.builder_output_verified_by_caller -eq $true) 'original_backend_builder_input_required'
$package=Regular $binding.protocol5_package.path 268435456;Need ((SHA $package) -ceq $binding.protocol5_package.sha256) 'protocol5_package_pin'
$python=Regular $binding.python_path 16777216
Need ((SHA $python) -ceq $binding.python_sha256) 'existing_ci_python_pin'
$inspector=Regular (Join-Path $PSScriptRoot 'cache_recovery_snapshot.py') 65536
Need ((SHA $inspector) -ceq $binding.snapshot_helper_sha256) 'snapshot_helper_pin'
# Original packager remains authoritative for PE/hash/size/path verification.
# The strict consumer additionally requires one reachable TOOL and complete named dependency graph.
& $python -I -B $inspector --verify-native-tools --manifest $binding.native_tools.manifest_path --manifest-sha256 $binding.native_tools.manifest_sha256 --validation-owner $binding.native_tools.validation_owner_path --validation-owner-sha256 $binding.native_tools.validation_owner_sha256 --arch $binding.arch --source $target.source_commit --run-id $binding.native_tools.run_id | Out-Null
Need ($LASTEXITCODE -eq 0) 'same_source_passed_native_fixture_closure_required'
$toolRoot=Split-Path -Parent $binding.native_tools.manifest_path
$tool=Join-Path $toolRoot 'test_local_evidence_cache_candidate.exe'
$install='C:\Program Files\FDSecurity';$agent=Join-Path $install 'FDSensor.exe'
Need (-not (Test-Path -LiteralPath $install) -and -not (Test-Path -LiteralPath (Join-Path $env:ProgramData 'FDSecurity'))) 'clean_disposable_paths_required'
# Exact aliases touched by installer_worker_win.c stage_stop_runtime; no prior owner may exist.
$priorServices=@(Get-Service -ErrorAction Stop);$priorTasks=@(Get-ScheduledTask -ErrorAction Stop);$priorProcesses=@(Get-Process -ErrorAction Stop)
foreach ($alias in @('FDSecurityAgent','EdrAgent')) {
  Need (-not ($priorServices | Where-Object {$_.Name -ieq $alias}) -and -not ($priorTasks | Where-Object {$_.TaskName -ieq $alias})) 'clean_disposable_service_task_alias_required'
}
foreach ($alias in @('FDSensor','edr_agent')) {
  Need (-not ($priorProcesses | Where-Object {$_.ProcessName -ieq $alias})) 'clean_disposable_process_alias_required'
}
$token=[Guid]::NewGuid().ToString('N');$root=Join-Path $env:RUNNER_TEMP ('edr-cache-recovery-'+$token)
New-Item -ItemType Directory -Path $root | Out-Null
$db=Join-Path $root 'evidence\cache.db';$updateArch=if($binding.arch -eq 'arm64'){'arm64'}else{'x64'}
$targetAgent=Join-Path $target.runtime_dir 'FDSensor.exe'
foreach ($stage in @($initialStage,$target)) {
  Need ((SHA (Regular (Join-Path $stage.runtime_dir 'FDSensor.exe') 16777216)) -ceq $stage.agent_binary_sha256) 'staged_agent_hash'
  Need ((SHA (Regular $stage.setup_exe 268435456)) -ceq $stage.setup_exe_sha256) 'staged_headless_setup_hash'
}
$script:configPath=$null;$script:configSha256=$null
$completed=$false;$mainPrimaryFailure=$false
$transitionDiagnostics=New-Object Collections.ArrayList
$serviceActionDiagnostics=New-Object Collections.ArrayList
$taskActionDiagnostics=New-Object Collections.ArrayList
try {
  $temp=Join-Path $root 'seed-temp';New-Item -ItemType Directory -Path $temp | Out-Null
  $oldTemp=$env:TEMP;$oldTmp=$env:TMP
  try {
    $env:TEMP=$temp;$env:TMP=$temp
    $seedProcess=Start-Process -FilePath $tool -ArgumentList @('--alert-parent-soak','2') -PassThru -RedirectStandardOutput (Join-Path $root 'seed.stdout.log') -RedirectStandardError (Join-Path $root 'seed.stderr.log')
    Need ((WaitProcess $seedProcess 45 'synthetic_seed_timeout') -eq 0) 'synthetic_seed_failed'
  } finally {$env:TEMP=$oldTemp;$env:TMP=$oldTmp}
  Need ((Get-Item -LiteralPath (Join-Path $root 'seed.stderr.log')).Length -eq 0) 'seed_stderr_unclassified'
  $out=ReadBounded (Join-Path $root 'seed.stdout.log') 65536
  $begin=[regex]::Matches($out,'(?m)^parent_soak_begin .*native_machine=(\d+) process_machine=(\d+) io_available=1\r?$')
  $end=[regex]::Matches($out,'(?m)^parent_soak_end label=short_smoke .*requested_seconds=2 .*partial=0 .*db_preserved=1 directory=(\S+)\r?$')
  Need ($begin.Count -eq 1 -and $end.Count -eq 1 -and [int]$begin[0].Groups[1].Value -eq $(if($binding.arch -eq 'arm64'){43620}else{34404}) -and $begin[0].Groups[2].Value -eq '0') 'native_seed_receipt'
  $sourceDir=[IO.Path]::GetFullPath($end[0].Groups[1].Value)
  Need ($sourceDir.StartsWith($temp+'\',[StringComparison]::OrdinalIgnoreCase)) 'seed_directory_escape'
  New-Item -ItemType Directory -Path (Split-Path -Parent $db) | Out-Null
  foreach ($suffix in @('','-wal','-shm')) {
    $source=Join-Path $sourceDir ('cache.db'+$suffix)
    if (Test-Path -LiteralPath $source) {
      $source=Regular $source 67108864;Copy-Item -LiteralPath $source -Destination ($db+$suffix)
      Need ((SHA $source) -ceq (SHA ($db+$suffix))) 'synthetic_copy_hash'
    }
  }
  $seed=Snapshot 'seed-owner'
  New-Item -ItemType Directory -Path $install | Out-Null
  $template=Join-Path $initialStage.runtime_dir 'agent_windows_production.example.toml'
  $config=ReadBounded $template 131072
  $expectedConfigPairs=@(@('endpoint_id',('ci-cache-recovery-'+$token)),@('tenant_id','ci-cache-recovery'),@('rest_base_url','https://127.0.0.1:9/api/v1'),@('queue_db_path',(Join-Path $root 'queue\edr_queue.db')),@('evidence_cache_path',$db))
  foreach ($pair in $expectedConfigPairs) {
    $pattern='(?m)^'+[regex]::Escape($pair[0])+'\s*=\s*"[^"\r\n]*"'
    Need ([regex]::Matches($config,$pattern).Count -eq 1) 'single_config_owner_required'
    $value=$pair[1].Replace('\','\\');$config=[regex]::Replace($config,$pattern,($pair[0]+' = "'+$value+'"'))
  }
  $configPath=Join-Path $install 'agent.toml'
  [IO.File]::WriteAllText($configPath,$config,[Text.UTF8Encoding]::new($false))
  $configSha256=SHA $configPath;ConfigBinding
  # The real installer-only owner reads its normal local configuration and owner
  # inventory. It performs no Agent init, migration, maintenance or network.
  # Keep its production 15s watchdog; the parent gives process teardown 20s.
  $floorPath=Join-Path $root 'native-storage-space.floor'
  $floorProcess=Start-Process -FilePath $targetAgent -WorkingDirectory $target.runtime_dir -ArgumentList @('--storage-space-preflight','--config',('"'+$configPath+'"'),'--output',('"'+$floorPath+'"')) -PassThru -RedirectStandardOutput (Join-Path $root 'storage-space.stdout.log') -RedirectStandardError (Join-Path $root 'storage-space.stderr.log')
  Need ((WaitProcess $floorProcess 20 'native_storage_floor_unknown_no_retry') -eq 0) 'native_storage_floor_failed'
  Need ((Get-Item -LiteralPath (Join-Path $root 'storage-space.stdout.log')).Length -eq 0 -and (Get-Item -LiteralPath (Join-Path $root 'storage-space.stderr.log')).Length -eq 0) 'native_storage_floor_output_unclassified'
  $floorText=ReadBounded $floorPath 32
  Need ($floorText -cmatch '^[1-9][0-9]{0,15}$') 'native_storage_floor_decimal_required'
  $localFloor=[UInt64]$floorText
  $effectiveMinFreeBytes=$localFloor
  if ($effectiveMinFreeBytes -lt [UInt64]$raw[0].update.min_free_bytes) {$effectiveMinFreeBytes=[UInt64]$raw[0].update.min_free_bytes}
  if ($effectiveMinFreeBytes -lt [UInt64]$binding.requested_min_free_bytes) {$effectiveMinFreeBytes=[UInt64]$binding.requested_min_free_bytes}
  Save 'storage-floor-proof.json' @{schema='edr.ci-original-storage-floor.v1';native_owner='src/core/storage_space_preflight.h';agent_sha256=$target.agent_binary_sha256;config_sha256=$configSha256;native_output_sha256=(SHA $floorPath);native_floor_bytes=$localFloor;manifest_min_free_bytes=[UInt64]$raw[0].update.min_free_bytes;explicit_higher_override_bytes=[UInt64]$binding.requested_min_free_bytes;effective_min_free_bytes=$effectiveMinFreeBytes;formula='max(native_original_owner_floor,manifest_minimum,explicit_higher_override)';agent_initialized=$false;cache_migrated=$false}
  ConfigBinding
  $installTask=if($runtimeMode -ceq 'service'){'/TASKS="windowsservice"'}else{'/TASKS="windowsautorun"'}
  $setup=Start-Process -FilePath $initialStage.setup_exe -ArgumentList @('/VERYSILENT','/SUPPRESSMSGBOXES','/NORESTART','/SP-',('/DIR="'+$install+'"'),$installTask) -PassThru
  Need ((WaitProcess $setup 600 'baseline_setup_timeout') -eq 0) 'baseline_setup_failed'
  if($scenario -ceq 'installed_target_repair'){
    Installed $target.agent_binary_sha256 $target.version | Out-Null
    Snapshot '704-before-repair' $seed | Out-Null
    $newUpdater=Wait-EmbeddedUpdaterMaterialized -Version $target.version -ExpectedScript (Join-Path $target.runtime_dir 'edr_agent_inplace_update.ps1')
    Need ((SHA (Regular $newUpdater 1048576)) -ceq (SHA (Join-Path $target.runtime_dir 'edr_agent_inplace_update.ps1'))) 'actual_new_embedded_updater_required'
    Transition 'repair' 'health-failed-repair' $true $newUpdater $target
  }else{
  Installed $baseline.agent_binary_sha256 '3.2.692' | Out-Null
  Snapshot '692-before-upgrade' $seed | Out-Null
  $oldUpdater=Wait-EmbeddedUpdaterMaterialized -Version '3.2.692' -ExpectedScript (Join-Path $baseline.runtime_dir 'edr_agent_inplace_update.ps1')
  Need ((SHA (Regular $oldUpdater 1048576)) -ceq (SHA (Join-Path $baseline.runtime_dir 'edr_agent_inplace_update.ps1'))) 'actual692_embedded_updater_required'
  Transition 'upgrade' 'health-failed-upgrade' $true $oldUpdater
  # After automatic rollback the exact692 embedded owner is required again.
  $oldUpdater=Wait-EmbeddedUpdaterMaterialized -Version '3.2.692' -ExpectedScript (Join-Path $baseline.runtime_dir 'edr_agent_inplace_update.ps1')
  Need ((SHA (Regular $oldUpdater 1048576)) -ceq (SHA (Join-Path $baseline.runtime_dir 'edr_agent_inplace_update.ps1'))) 'restored692_updater_required'
  Transition 'upgrade' 'normal-recovery-upgrade' $false $oldUpdater
  $newUpdater=Wait-EmbeddedUpdaterMaterialized -Version $target.version -ExpectedScript (Join-Path $target.runtime_dir 'edr_agent_inplace_update.ps1')
  Need ((SHA (Regular $newUpdater 1048576)) -ceq (SHA (Join-Path $target.runtime_dir 'edr_agent_inplace_update.ps1'))) 'actual_new_embedded_updater_required'
  Installed $target.agent_binary_sha256 $target.version | Out-Null
  $repairNative=Installed $target.agent_binary_sha256 $target.version
  RuntimeAction 'Stop' 'repair-stop' $repairNative
  foreach ($name in @('unins000.exe','unins000.dat')) {Remove-Item -LiteralPath (Regular (Join-Path $install $name) 16777216) -Force}
  RuntimeAction 'Start' 'repair-start' $repairNative
  Transition 'repair' 'normal-headless-repair' $false $newUpdater
  }
  $completed=$true
} catch {$mainPrimaryFailure=$true;throw} finally {
  SaveRecoverySummary @{schema='edr.ci-cache-recovery-result.v1';status=$(if($completed){'local_subset_passed'}else{'failed_or_unknown'});scenario=$scenario;baseline=$initialTag;target_source=$target.source_commit;input_sha256=$InputSha256;install_dir=$install;fixture_root=$root;automatic_retry=$false;library_prepared_schema=$true;actual_agent_first_migration_proven=$false;actual_agent_alert_admission_proven=$false;signed_control_delivery_proven=$false;power_loss_proven=$false;real_data_touched=$false;transition_diagnostics=@($transitionDiagnostics);runtime_mode=$runtimeMode;service_action_diagnostics=@($serviceActionDiagnostics);task_action_diagnostics=@($taskActionDiagnostics)} $mainPrimaryFailure | Out-Null
}
Need $completed 'recovery_subset_incomplete'
