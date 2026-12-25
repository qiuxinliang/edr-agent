; FDSecurity — 完整/本地暂存版安装脚本（Inno 6, x64）
; 与 EDRAgentSetup.iss 行为一致（注册/开机任务等），但主程序与 DLL 来自**单独目录**（如 CI/本机
; 输出目录 monorepo\edr-agent-win_2-2），并打齐：脚本、data 说明。
;
; 默认 EDR_BIN_DIR=..\..\..\edr-agent-win_2-2（相对本 .iss 所在位置，即 monorepo 根下常见暂存名）
;
; 编译（在 Windows 上，路径按本机 monorepo 根调整）:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" /DMyAppVersion=2.2.0 EDRAgentSetup.bundled.iss
; 覆盖暂存目录（推荐绝对路径、无空格时亦可相对路径）:
;   ISCC.exe /DEDR_BIN_DIR=C:\staged\edr-bin /DMyAppVersion=2.2.0 EDRAgentSetup.bundled.iss
; 或运行:  .\Build-BundledInstaller.ps1
;
; 说明: 证书/IOC 等 SQLite 为可选，若 agent.toml 未指路径可不带库文件；{app}\data\README_OPTIONAL_DBS.txt 有说明。

#define MyAppName "FDSecurity"
#define MyAppPublisher "FDSecurity"
#define MyAppExeName "FDSensor.exe"
#define MyServiceName "FDSecurityAgent"
#define MyLegacyServiceName "EdrAgent"
#define MyLegacyProcessName "edr_agent"
; 与 build\Release\ 相对位置不同：指向 monorepo 根下 edr-agent-win_2-2
#ifndef EDR_BIN_DIR
  #define EDR_BIN_DIR "..\..\..\edr-agent-win_2-2"
#endif
#ifndef EDR_AGENT_TOML_EXAMPLE
  #define EDR_AGENT_TOML_EXAMPLE "..\..\agent.toml.example"
#endif
#ifndef EDR_VERSION_FILE
  #define EDR_VERSION_FILE EDR_BIN_DIR + "\VERSION"
#endif
#ifndef EDR_TARGET_ARCH
  #define EDR_TARGET_ARCH "amd64"
#endif
#ifdef EDR_TARGET_ARM64
  #define EDR_SETUP_ARCH "arm64"
#else
  ; v1 release policy is native-only. x64compatible would also admit AMD64
  ; emulation on Windows ARM64, bypassing the package capability contract.
  #define EDR_SETUP_ARCH "x64os"
  #define EDR_WINDIVERT_RUNTIME_DIR "..\..\third_party\windivert\runtime\amd64"
#endif
#define EDR_WINDIVERT_LICENSE "..\..\third_party\windivert\LICENSE"
#define EDR_WINDIVERT_SOURCE "..\..\third_party\windivert\SOURCE.json"
#ifndef MyAppVersion
  #define MyAppVersion "1.0.0"
#endif

#include "EvidenceSpaceMeasure.iss"

[Setup]
AppId={{A73C1E7F-8D94-4A2C-BF5D-1E2F3A4B5C6D}}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\{#MyAppName}
DisableProgramGroupPage=yes
LicenseFile=bundle_extra\EULA.txt
PrivilegesRequired=admin
ArchitecturesAllowed={#EDR_SETUP_ARCH}
ArchitecturesInstallIn64BitMode={#EDR_SETUP_ARCH}
OutputDir=Output
OutputBaseFilename=FDSecuritySetup-bundled
Compression=lzma2
SolidCompression=yes
WizardStyle=modern

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked
; The commercial path has one safe runtime default. Scheduled-task mode remains
; selectable only for legacy compatibility while old endpoints are migrated.
; ACL hardening, strict health validation, and upgrade data preservation are
; invariants implemented below, not operator choices.
Name: "windowsservice"; Description: "Run as the FDSecurity Windows service (recommended)"; GroupDescription: "Runtime:"; Flags: exclusive checkedonce
Name: "windowsautorun"; Description: "Legacy scheduled-task compatibility"; GroupDescription: "Runtime:"; Flags: exclusive unchecked

[InstallDelete]
; A verified full-package upgrade owns the root app-local DLL closure. Remove
; the previous closure after PrepareToInstall has stopped the runtime so DLLs
; removed by the new Release cannot remain loadable beside the new Agent.
Type: files; Name: "{app}\*.dll"; Check: ShouldReconcileRuntimeDlls

[Files]
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\" + MyAppExeName)}"; DestDir: "{app}"; Flags: ignoreversion
#ifdef EDR_ALLOW_POWERSHELL_FALLBACK
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\FDSecurityInstallerWorker.exe")}"; DestDir: "{app}"; Flags: ignoreversion skipifsourcedoesntexist
#else
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\FDSecurityInstallerWorker.exe")}"; DestDir: "{app}"; Flags: ignoreversion
#endif
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\uninstall.exe")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\native-package-integrity.json")}"; DestDir: "{app}"; Flags: ignoreversion
#define EdrBeforeDllBytes EdrExpandedBytes
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\*.dll", False, "WinDivert.dll")}"; DestDir: "{app}"; Excludes: "WinDivert.dll,*.pdb,*.ilk,*.exp,*.lib,*.xml"; Flags: ignoreversion skipifsourcedoesntexist
#ifndef EDR_TARGET_ARM64
Source: "{#EdrSizedSource(EDR_WINDIVERT_RUNTIME_DIR + "\WinDivert.dll")}"; DestDir: "{app}"; Flags: ignoreversion; Check: not IsArm64
Source: "{#EdrSizedSource(EDR_WINDIVERT_RUNTIME_DIR + "\WinDivert64.sys")}"; DestDir: "{app}"; Flags: ignoreversion; Check: not IsArm64
#endif
#expr EdrPreflightDllBytes = EdrExpandedBytes - EdrBeforeDllBytes
Source: "{#EdrSizedSource(EDR_WINDIVERT_LICENSE)}"; DestDir: "{app}\licenses"; DestName: "WinDivert-LICENSE.txt"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_WINDIVERT_SOURCE)}"; DestDir: "{app}\licenses"; DestName: "WinDivert-SOURCE.json"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_VERSION_FILE)}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\ARCH")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\package-capabilities.json")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_AGENT_TOML_EXAMPLE)}"; DestDir: "{app}"; DestName: "agent.toml.example"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#EdrSizedSource("..\..\config\agent_windows_production.example.toml")}"; DestDir: "{app}\config"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\rules\forensic\*", True)}"; DestDir: "{app}\rules\forensic"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "{#EdrSizedSource("..\..\src\shellcode_detector\rules\*", True)}"; DestDir: "{app}\rules\shellcode"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#EdrSizedSource("..\..\src\webshell_detector\rules\*", True)}"; DestDir: "{app}\rules\webshell"; Flags: ignoreversion recursesubdirs createallsubdirs skipifsourcedoesntexist
Source: "{#EdrSizedSource("..\..\scripts\edr_agent_install.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\scripts\edr_agent_preflight.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\scripts\edr_agent_inplace_update.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\scripts\edr_agent_postinstall_verify.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\scripts\windows_service_install.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("..\..\scripts\windows_isolate_host.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("edr_install_wizard_enroll.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("edr_windows_autorun.ps1")}"; DestDir: "{app}"; Flags: ignoreversion
Source: "{#EdrSizedSource("bundle_extra\README_OPTIONAL_DBS.txt")}"; DestDir: "{app}\data"; DestName: "README_OPTIONAL_DBS.txt"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#EdrSizedSource("bundle_extra\BUNDLE_README.txt")}"; DestDir: "{app}"; DestName: "BUNDLE_README.txt"; Flags: ignoreversion skipifsourcedoesntexist
; 取证采集器白名单: standard 包只允许小型 adapter/builtin 与许可说明进入安装包。
; velociraptor.exe 体积大，standard 包默认不写入 staging，由平台按需下发。
; offline/full 构建可显式写入 collector\velociraptor.exe；ARM64 包中该单一文件
; 为 AMD64 用户态子进程，由 Windows x64 仿真执行，不允许携带驱动。
; C baseline 是独立恢复边界，Build-BundledInstaller.ps1 已验证存在、架构匹配且不与 adapter 同体。
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\collector\forensic_collector.exe")}"; DestDir: "{app}\collector"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\collector\forensic_collector_builtin.exe")}"; DestDir: "{app}\collector"; Flags: ignoreversion
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\collector\velociraptor.exe")}"; DestDir: "{app}\collector"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\collector\*.LICENSE.txt")}"; DestDir: "{app}\collector"; Flags: ignoreversion skipifsourcedoesntexist
Source: "{#EdrSizedSource(EDR_BIN_DIR + "\collector\*.SOURCE.txt")}"; DestDir: "{app}\collector"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{autoprograms}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Parameters: "--config ""{app}\agent.toml"""
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; WorkingDir: "{app}"; Parameters: "--config ""{app}\agent.toml"""; Tasks: desktopicon

[UninstallRun]
Filename: "{app}\FDSecurityInstallerWorker.exe"; Parameters: "--stage uninstall-runtime --install-dir ""{app}"" --log ""{commonappdata}\FDSecurity\setup-ui\uninstall-worker.log"""; RunOnceId: "FDSecurityNativeRuntimeRemove"; Flags: runhidden waituntilterminated; Check: InstallerWorkerPresentForUninstall
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\windows_service_install.ps1"" -Action Uninstall -InstallDir ""{app}"" -DataDir ""{app}"" -ExePath ""{app}\FDSensor.exe"" -ConfigPath ""{app}\agent.toml"""; RunOnceId: "EdrServiceRemove"; Flags: runhidden waituntilterminated; Check: ServiceScriptPresentForUninstall
Filename: "{sys}\WindowsPowerShell\v1.0\powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\edr_windows_autorun.ps1"" -Action Remove"; RunOnceId: "EdrAutorunRemove"; Flags: runhidden waituntilterminated; Check: AutorunScriptPresentForUninstall

[UninstallDelete]
Type: files; Name: "{app}\*.pid"
; Embedded updater versions are materialized by the Agent, outside [Files].
Type: files; Name: "{app}\edr_agent_inplace_update-*.ps1"
Type: files; Name: "{app}\FDSensorTaskLaunch.ps1"
Type: files; Name: "{app}\edr_queue.db*"
Type: files; Name: "{app}\local_evidence_cache.db*"
Type: files; Name: "{app}\command_state.jsonl*"
Type: files; Name: "{app}\state\command_state.jsonl*"
Type: filesandordirs; Name: "{app}\agent.toml"
Type: filesandordirs; Name: "{app}\certs"
Type: filesandordirs; Name: "{app}\queue"
Type: filesandordirs; Name: "{app}\evidence"
Type: filesandordirs; Name: "{app}\state"
Type: filesandordirs; Name: "{app}\logs"
Type: filesandordirs; Name: "{app}\forensic"
; The native installer worker creates collector unconditionally, even when a
; standard package contains no optional collector binary.  In that case Inno
; never records the empty directory as an installed [Files] destination, so it
; must be removed explicitly or the app root remains with ERROR_DIR_NOT_EMPTY.
Type: filesandordirs; Name: "{app}\collector"
Type: filesandordirs; Name: "{app}\isolation"
Type: filesandordirs; Name: "{app}\diagnostics"
Type: filesandordirs; Name: "{app}\upload_outbox"
; Static package content can be owned by an earlier Setup generation after an
; in-place repair/upgrade/rollback sequence. The active uninstaller may remove
; every recorded file while leaving those now-empty directories behind, so
; make their final cleanup explicit. Runtime identity, queue, and evidence are
; handled separately above and are not part of this list.
Type: filesandordirs; Name: "{app}\config"
Type: filesandordirs; Name: "{app}\data"
Type: filesandordirs; Name: "{app}\edr_config"
Type: filesandordirs; Name: "{app}\licenses"
Type: filesandordirs; Name: "{app}\rules"
Type: filesandordirs; Name: "{commonappdata}\FDSecurity\setup-ui"
Type: dirifempty; Name: "{commonappdata}\FDSecurity"
Type: filesandordirs; Name: "{localappdata}\FDSecurity\setup-ui"
Type: dirifempty; Name: "{localappdata}\FDSecurity"
; Baseline repair deliberately installs over a pre-existing protected app
; root whose original Inno lifecycle files are missing. Inno therefore does
; not consider that outer directory one it created, even after every owned
; file and explicit subdirectory is removed. Remove only the empty root as the
; final step; never use filesandordirs here because unknown residue must remain
; visible and keep uninstall fail-closed.
Type: dirifempty; Name: "{app}"

[Code]
var
  EnrollPage: TInputQueryWizardPage;
  ReviewPage: TOutputMsgWizardPage;
  EdrProgressPage: TOutputProgressWizardPage;
  EdrCmdApiBase: string;
  EdrCmdToken: string;
  EdrCmdParamsFile: string;
  EdrCmdProxyMode: string;
  EdrCmdProxyUrl: string;
  EdrCmdRelayUrl: string;
  EdrCmdInsecureTls: Boolean;
  EdrCmdKeepOfflineQueue: Boolean;
  EdrCmdKeepEvidenceCache: Boolean;
  EdrCmdUpgradeExisting: Boolean;
  EdrCmdRepairBaseline: Boolean;
  EdrCmdRepairBackupDir: string;
  EdrInstallFailed: Boolean;
  EdrFailureReason: string;
  EdrDiagnosticsDir: string;
  EdrInstallationRunId: string;
  EdrPolicyVerifyOk: Boolean;
  EdrPresenceVerifyOk: Boolean;
  EdrDiagnosticsBundle: string;
  EdrStageLog: string;
  EdrCurrentStage: string;
  EdrHadExistingInstallation: Boolean;

#include "EvidenceSpaceGuard.iss"

function EdrCmdLineParamValue(const Flag: string): string;
var
  I, EqPos: Integer;
  S, Prefix: string;
begin
  Result := '';
  Prefix := UpperCase(Flag);
  for I := 1 to ParamCount do
  begin
    S := ParamStr(I);
    if UpperCase(Copy(S, 1, Length(Prefix))) <> Prefix then
      Continue;
    EqPos := Pos('=', S);
    if EqPos < 2 then
      Continue;
    Result := Copy(S, EqPos + 1, MaxInt);
    Result := Trim(Result);
    if (Length(Result) >= 2) and (Result[1] = '"') and (Result[Length(Result)] = '"') then
      Result := Copy(Result, 2, Length(Result) - 2);
    Exit;
  end;
end;

function EdrParseTruthyParam(const LongFlag, ShortFlag: string): Boolean;
var
  V: string;
begin
  V := UpperCase(Trim(EdrCmdLineParamValue(LongFlag)));
  if V = '' then
    V := UpperCase(Trim(EdrCmdLineParamValue(ShortFlag)));
  Result := (V = '1') or (V = 'TRUE') or (V = 'YES');
end;

function EdrBoolJson(B: Boolean): string;
begin
  if B then
    Result := 'true'
  else
    Result := 'false';
end;

function EdrPsBool(B: Boolean): string;
begin
  if B then
    Result := '$true'
  else
    Result := '$false';
end;

function EdrNormalizeProxyMode(const S: string): string;
var
  V: string;
begin
  V := UpperCase(Trim(S));
  if (V = '') or (V = 'AUTO') or (V = 'SYSTEM') or (V = 'WPAD') then
    Result := 'auto'
  else if (V = 'OFF') or (V = 'DIRECT') or (V = 'NONE') then
    Result := 'off'
  else if (V = 'EXPLICIT') or (V = 'MANUAL') or (V = 'PROXY') then
    Result := 'explicit'
  else
    Result := 'auto';
end;

function ShouldKeepOfflineQueue: Boolean;
begin
  Result := EdrHadExistingInstallation or EdrCmdUpgradeExisting or EdrCmdRepairBaseline or EdrCmdKeepOfflineQueue;
end;

function ShouldKeepEvidenceCache: Boolean;
begin
  Result := EdrHadExistingInstallation or EdrCmdUpgradeExisting or EdrCmdRepairBaseline or EdrCmdKeepEvidenceCache;
end;

procedure EdrLoadCmdlineEnroll;
begin
  EdrCmdApiBase := Trim(EdrCmdLineParamValue('/EDR_API_BASE'));
  if EdrCmdApiBase = '' then
    EdrCmdApiBase := Trim(EdrCmdLineParamValue('/API'));
  EdrCmdToken := Trim(EdrCmdLineParamValue('/EDR_ENROLL_TOKEN'));
  if EdrCmdToken = '' then
    EdrCmdToken := Trim(EdrCmdLineParamValue('/TOK'));
  EdrCmdParamsFile := Trim(EdrCmdLineParamValue('/EDR_ENROLL_PARAMS_FILE'));
  if EdrCmdParamsFile = '' then
    EdrCmdParamsFile := Trim(EdrCmdLineParamValue('/EDR_PARAMS_FILE'));
  EdrCmdProxyMode := EdrNormalizeProxyMode(EdrCmdLineParamValue('/EDR_PROXY_MODE'));
  EdrCmdProxyUrl := Trim(EdrCmdLineParamValue('/EDR_PROXY_URL'));
  EdrCmdRelayUrl := Trim(EdrCmdLineParamValue('/EDR_RELAY_URL'));
  EdrCmdInsecureTls := EdrParseTruthyParam('/EDR_INSECURE_TLS', '/TLS');
  EdrCmdKeepOfflineQueue := EdrParseTruthyParam('/EDR_KEEP_OFFLINE_QUEUE', '/KEEPQ');
  EdrCmdKeepEvidenceCache := EdrParseTruthyParam('/EDR_KEEP_EVIDENCE_CACHE', '/KEEPE');
  EdrCmdUpgradeExisting := EdrParseTruthyParam('/EDR_UPGRADE_EXISTING', '/UPGRADEEXISTING');
  EdrCmdRepairBaseline := EdrParseTruthyParam('/EDR_REPAIR_BASELINE', '/REPAIRBASELINE');
  EdrCmdRepairBackupDir := Trim(EdrCmdLineParamValue('/EDR_REPAIR_BACKUP_DIR'));
end;

function EdrHasCmdlineEnroll: Boolean;
begin
  Result := (EdrCmdParamsFile <> '') or ((EdrCmdApiBase <> '') and (EdrCmdToken <> ''));
end;

function ShouldReconcileRuntimeDlls: Boolean;
begin
  Result := EdrCmdUpgradeExisting or EdrCmdRepairBaseline;
end;

function InitializeSetup(): Boolean;
var
  A, T: string;
begin
  // Inno has not initialized {app} while InitializeSetup runs. Keep this hook
  // limited to command-line validation; install-path checks belong in
  // PrepareToInstall, where {app} is guaranteed to be available.
  EdrHadExistingInstallation := False;
  EdrCmdApiBase := '';
  EdrCmdToken := '';
  EdrCmdParamsFile := '';
  EdrCmdProxyMode := 'auto';
  EdrCmdProxyUrl := '';
  EdrCmdRelayUrl := '';
  EdrCmdInsecureTls := False;
  EdrCmdKeepOfflineQueue := False;
  EdrCmdKeepEvidenceCache := False;
  EdrCmdUpgradeExisting := False;
  EdrCmdRepairBaseline := False;
  EdrCmdRepairBackupDir := '';
  EdrLoadCmdlineEnroll;
  if EdrCmdUpgradeExisting and EdrCmdRepairBaseline then
  begin
    SuppressibleMsgBox('EDR: choose either existing-install upgrade or baseline repair, not both.', mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  if EdrCmdRepairBaseline and (EdrCmdRepairBackupDir = '') then
  begin
    SuppressibleMsgBox('EDR: baseline repair requires /EDR_REPAIR_BACKUP_DIR with the immutable updater backup.', mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  if EdrCmdUpgradeExisting or EdrCmdRepairBaseline then
  begin
    if EdrHasCmdlineEnroll then
    begin
      SuppressibleMsgBox('EDR: existing-install upgrade or repair preserves endpoint identity and must not include enrollment parameters.', mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
  end;
  A := EdrCmdApiBase;
  T := EdrCmdToken;
  if EdrCmdParamsFile <> '' then
  begin
    if (A <> '') or (T <> '') then
    begin
      SuppressibleMsgBox('EDR: use either /EDR_ENROLL_PARAMS_FILE or /EDR_API_BASE + /EDR_ENROLL_TOKEN, not both.', mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
    if not FileExists(EdrCmdParamsFile) then
    begin
      SuppressibleMsgBox('EDR: enroll params file not found: ' + EdrCmdParamsFile, mbError, MB_OK, IDOK);
      Result := False;
      Exit;
    end;
    Result := True;
    Exit;
  end;
  if ((A <> '') and (T = '')) or ((A = '') and (T <> '')) then
  begin
    SuppressibleMsgBox('EDR: provide both API base and enroll token (/EDR_API_BASE= + /EDR_ENROLL_TOKEN= or /API= + /TOK=), or omit both.', mbError, MB_OK, IDOK);
    Result := False;
    Exit;
  end;
  Result := True;
end;

function EdrPsSq(const S: string): string;
var
  V: string;
begin
  V := S;
  StringChange(V, '''', '''''');
  Result := '''' + V + '''';
end;

function JsonEscape(const S: string): string;
var
  I, L, C: Integer;
  Ch, BS, QU, Hex: string;
begin
  BS := '\';
  QU := '"';
  Hex := '0123456789abcdef';
  Result := QU;
  L := Length(S);
  for I := 1 to L do
  begin
    Ch := Copy(S, I, 1);
    C := Ord(S[I]);
    if Ch = BS then
      Result := Result + BS + BS
    else if Ch = QU then
      Result := Result + BS + QU
    else if (C < 32) or (C > 126) then
      Result := Result + BS + 'u'
        + Hex[((C shr 12) and $F) + 1]
        + Hex[((C shr 8) and $F) + 1]
        + Hex[((C shr 4) and $F) + 1]
        + Hex[(C and $F) + 1]
    else
      Result := Result + Ch;
  end;
  Result := Result + QU;
end;

function SaveEnrollParamsFileIfNeeded: Boolean;
var
  Path, U, T, ProxyMode, ProxyUrl, RelayUrl, Json: string;
  JsonFromFile: AnsiString;
  Insecure, KeepQueue, KeepEvidence, StrictHealth: Boolean;
begin
  Result := False;
  Path := ExpandConstant('{tmp}\edr_wizard_enroll.json');
  if EdrCmdParamsFile <> '' then
  begin
    if not LoadStringFromFile(EdrCmdParamsFile, JsonFromFile) then
    begin
      Log('SaveEnrollParamsFileIfNeeded: failed to read params file ' + EdrCmdParamsFile);
      Exit;
    end;
    Result := SaveStringToFile(Path, JsonFromFile, False);
    if not Result then
      Log('SaveEnrollParamsFileIfNeeded: failed to copy params file to ' + Path);
    Exit;
  end;

  if EdrHasCmdlineEnroll then
  begin
    U := EdrCmdApiBase;
    T := EdrCmdToken;
    ProxyMode := EdrCmdProxyMode;
    ProxyUrl := EdrCmdProxyUrl;
    RelayUrl := EdrCmdRelayUrl;
    KeepQueue := ShouldKeepOfflineQueue;
    KeepEvidence := ShouldKeepEvidenceCache;
  end
  else
  begin
    U := Trim(EnrollPage.Values[0]);
    T := Trim(EnrollPage.Values[1]);
    ProxyMode := EdrNormalizeProxyMode(EnrollPage.Values[2]);
    ProxyUrl := Trim(EnrollPage.Values[3]);
    RelayUrl := Trim(EnrollPage.Values[4]);
    KeepQueue := ShouldKeepOfflineQueue;
    KeepEvidence := ShouldKeepEvidenceCache;
  end;
  if (U = '') or (T = '') then
    Exit;
  // Lab builds may still opt into insecure enrollment explicitly on the command
  // line. The commercial wizard never exposes it as an install task.
  Insecure := EdrCmdInsecureTls;
  StrictHealth := True;

  Json := Chr(123)
    + Chr(34) + 'api_base' + Chr(34) + ':' + JsonEscape(U) + ','
    + Chr(34) + 'token' + Chr(34) + ':' + JsonEscape(T) + ','
    + Chr(34) + 'insecure_tls' + Chr(34) + ':' + EdrBoolJson(Insecure) + ','
    + Chr(34) + 'proxy_mode' + Chr(34) + ':' + JsonEscape(ProxyMode) + ','
    + Chr(34) + 'proxy_url' + Chr(34) + ':' + JsonEscape(ProxyUrl) + ','
    + Chr(34) + 'relay_url' + Chr(34) + ':' + JsonEscape(RelayUrl) + ','
    + Chr(34) + 'key_provider' + Chr(34) + ':' + JsonEscape('cng') + ','
    + Chr(34) + 'keep_offline_queue' + Chr(34) + ':' + EdrBoolJson(KeepQueue) + ','
    + Chr(34) + 'keep_evidence_cache' + Chr(34) + ':' + EdrBoolJson(KeepEvidence) + ','
    + Chr(34) + 'strict_health_check' + Chr(34) + ':' + EdrBoolJson(StrictHealth) + ','
    + Chr(34) + 'health_report' + Chr(34) + ':' + JsonEscape(ExpandConstant('{commonappdata}\FDSecurity\setup-ui\agent-diagnostics\install_health_report.json'))
    + Chr(125);

  Result := SaveStringToFile(Path, Json, False);
  if not Result then
    Log('SaveEnrollParamsFileIfNeeded: failed to write ' + Path);
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var
  Code: Integer;
  Cmd, AppDir: string;
begin
  Result := '';
  AppDir := ExpandConstant('{app}');
  // [Files] entries have not been copied yet. Only a prior Inno uninstaller
  // proves this is a completed GUI installation; a leftover directory without
  // unins000.exe is an incomplete install and remains eligible for cleanup.
  EdrHadExistingInstallation := FileExists(AppDir + '\unins000.exe');
  if EdrCmdRepairBaseline then
  begin
    if EdrHadExistingInstallation or FileExists(AppDir + '\unins000.dat') then
    begin
      Result := 'EDR: baseline repair only accepts an installation with both Inno uninstaller files absent.';
      Exit;
    end;
    if not FileExists(AppDir + '\agent.toml') or not FileExists(AppDir + '\FDSensor.exe') then
    begin
      Result := 'EDR: baseline repair requires the existing protected Agent and agent.toml.';
      Exit;
    end;
    if not FileExists(EdrCmdRepairBackupDir + '\agent.toml') or
       not FileExists(EdrCmdRepairBackupDir + '\FDSensor.exe') then
    begin
      Result := 'EDR: baseline repair backup is incomplete; refusing to modify the existing Agent.';
      Exit;
    end;
    // Treat the protected legacy installation as existing so a later workflow
    // failure never invokes the new-install destructive cleanup. The parent
    // updater owns restoration from EdrCmdRepairBackupDir.
    EdrHadExistingInstallation := True;
  end;
  if EdrCmdUpgradeExisting then
  begin
    if not EdrHadExistingInstallation then
    begin
      Result := 'EDR: /EDR_UPGRADE_EXISTING requires a completed existing Setup installation.';
      Exit;
    end;
    if not FileExists(AppDir + '\agent.toml') then
    begin
      Result := 'EDR: /EDR_UPGRADE_EXISTING requires an existing protected agent.toml.';
      Exit;
    end;
  end;
  Result := EdrCheckInstallSpace(AppDir, EdrHadExistingInstallation or EdrCmdUpgradeExisting or EdrCmdRepairBaseline);
  if Result <> '' then
    Exit;
  SaveEnrollParamsFileIfNeeded;
  Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$d=' + EdrPsSq(AppDir) + ';'
    + 'Stop-ScheduledTask -TaskName ''{#MyServiceName}'' -ErrorAction SilentlyContinue;'
    + 'Stop-ScheduledTask -TaskName ''{#MyLegacyServiceName}'' -ErrorAction SilentlyContinue;'
    + 'try { $lp = Get-CimInstance Win32_Process -Filter \"Name = ''powershell.exe'' OR Name = ''pwsh.exe''\" -ErrorAction Stop | Where-Object { $_.ProcessId -ne $PID -and $_.CommandLine -and $_.CommandLine.IndexOf(''FDSensorTaskLaunch.ps1'', [System.StringComparison]::OrdinalIgnoreCase) -ge 0 }; foreach ($p in @($lp)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } } catch {};'
    + 'Stop-Service -Name ''{#MyServiceName}'' -Force -ErrorAction SilentlyContinue;'
    + 'Stop-Service -Name ''{#MyLegacyServiceName}'' -Force -ErrorAction SilentlyContinue;'
    + 'Stop-Process -Name ''FDSensor'' -Force -ErrorAction SilentlyContinue;'
    + 'Stop-Process -Name ''{#MyLegacyProcessName}'' -Force -ErrorAction SilentlyContinue;'
    + '$dl=[DateTime]::UtcNow.AddSeconds(5);'
    + 'while([DateTime]::UtcNow -lt $dl){ if(-not (Get-Process -Name ''FDSensor'',''{#MyLegacyProcessName}'' -ErrorAction SilentlyContinue)){ break }; Start-Sleep -Milliseconds 200 };'
    + 'Remove-Item -LiteralPath (Join-Path $d ''FDSensor.pid'') -Force -ErrorAction SilentlyContinue;'
    + 'Remove-Item -LiteralPath (Join-Path $d ''edr_agent.pid'') -Force -ErrorAction SilentlyContinue;'
    + '"';
  if not Exec(ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe'), Cmd, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    Result := 'Failed to run EDR preflight cleanup before installing.';
end;

function EdrDeploymentPlanText: string;
var
  DiagnosticsPath: string;
begin
  DiagnosticsPath := ExpandConstant('{commonappdata}\FDSecurity\setup-ui\agent-diagnostics');

  Result :=
    'FDSecurity setup will run the following controlled stages:' + #13#10 + #13#10 +
    '  01  Stop old FDSecurity process and legacy runtime' + #13#10 +
    '  02  Clean runtime cache and stale queue locks' + #13#10 +
    '  03  Enroll endpoint and write agent.toml' + #13#10 +
    '  04  Validate and normalize configuration paths' + #13#10 +
    '  05  Install service/startup task according to selected options' + #13#10 +
    '  06  Start Agent runtime' + #13#10 +
    '  07  Pull runtime policy with endpoint identity' + #13#10 +
    '  08  Write health summary and diagnostics' + #13#10 + #13#10 +
    'Diagnostics will be written under:' + #13#10 +
    '  ' + DiagnosticsPath + #13#10 + #13#10 +
    'If setup fails, the error dialog will include the failed stage and a copyable diagnostics bundle path.';
end;

procedure InitializeWizard;
begin
  EnrollPage := CreateInputQueryPage(wpSelectDir,
    'Platform enrollment and network',
    'Enter the platform connection settings issued by the EDR management center.',
    'When API base URL and token are filled, setup enrolls this endpoint and writes a complete agent.toml. Leave both empty only for offline lab packaging.');
  EnrollPage.Add('Platform API base URL (example: https://platform.example:8080):', False);
  EnrollPage.Add('Enrollment token:', False);
  EnrollPage.Add('Proxy mode (auto, off, explicit):', False);
  EnrollPage.Add('Explicit proxy URL (optional, example: http://proxy.corp:8080):', False);
  EnrollPage.Add('Relay/Gateway URL (optional, example: https://relay.corp:443/api/v1):', False);
  if EdrHasCmdlineEnroll then
  begin
    EnrollPage.Values[0] := EdrCmdApiBase;
    EnrollPage.Values[1] := EdrCmdToken;
    EnrollPage.Values[2] := EdrCmdProxyMode;
    EnrollPage.Values[3] := EdrCmdProxyUrl;
    EnrollPage.Values[4] := EdrCmdRelayUrl;
  end
  else
  begin
    EnrollPage.Values[0] := '';
    EnrollPage.Values[1] := '';
    EnrollPage.Values[2] := 'auto';
    EnrollPage.Values[3] := '';
    EnrollPage.Values[4] := '';
  end;

  ReviewPage := CreateOutputMsgPage(wpSelectTasks,
    'Deployment plan',
    'Review the controlled installation stages before setup changes the endpoint.',
    EdrDeploymentPlanText);

  EdrProgressPage := CreateOutputProgressPage('Installing FDSecurity', 'Preparing controlled deployment...');
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = EnrollPage.ID) and (WizardSilent or EdrHasCmdlineEnroll);
end;

function NextButtonClick(CurPageID: Integer): Boolean;
var
  U, T, ProxyMode, ProxyUrl: string;
begin
  Result := True;
  if CurPageID = EnrollPage.ID then
  begin
    U := Trim(EnrollPage.Values[0]);
    T := Trim(EnrollPage.Values[1]);
    ProxyMode := EdrNormalizeProxyMode(EnrollPage.Values[2]);
    ProxyUrl := Trim(EnrollPage.Values[3]);
    if ((U <> '') and (T = '')) or ((U = '') and (T <> '')) then
    begin
      MsgBox('Provide both the API base URL and the enrollment token, or leave both empty to skip registration.', mbInformation, MB_OK);
      Result := False;
    end;
    if Result and (ProxyMode = 'explicit') and (ProxyUrl = '') then
    begin
      MsgBox('Proxy mode is explicit, so provide a proxy URL or change proxy mode to auto/off.', mbInformation, MB_OK);
      Result := False;
    end;
    if Result then
      SaveEnrollParamsFileIfNeeded;
  end;
end;

function EnrollParamsFileExists: Boolean;
begin
  Result := FileExists(ExpandConstant('{tmp}\edr_wizard_enroll.json'));
end;

function AgentTomlExistsForRun: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\agent.toml'));
end;

function EdrPowerShellPath: string;
begin
  Result := ExpandConstant('{sys}\WindowsPowerShell\v1.0\powershell.exe');
end;

function EdrCmdQuote(const S: string): string;
var
  V: string;
begin
  V := S;
  StringChange(V, '"', '\"');
  Result := '"' + V + '"';
end;

function EdrInstallerWorkerPath: string;
begin
  Result := ExpandConstant('{app}\FDSecurityInstallerWorker.exe');
end;

function EdrInstallerWorkerExists: Boolean;
begin
  Result := FileExists(EdrInstallerWorkerPath);
end;

function EdrPowerShellFallbackAllowed: Boolean;
begin
#ifdef EDR_ALLOW_POWERSHELL_FALLBACK
  Result := True;
#else
  Result := False;
#endif
end;

function EdrDiagnosticsFile(const FileName: string): string;
begin
  if EdrDiagnosticsDir <> '' then
    Result := EdrDiagnosticsDir + '\' + FileName
  else
    Result := ExpandConstant('{commonappdata}\FDSecurity\setup-ui\agent-diagnostics\') + FileName;
end;

procedure EdrAppendStageLog(const Message: string);
var
  Line: string;
begin
  Line := GetDateTimeString('yyyy-mm-dd hh:nn:ss', '-', ':') + ' ' + Message + #13#10;
  Log('EDR setup: ' + Message);
  if EdrStageLog <> '' then
    SaveStringToFile(EdrStageLog, Line, True);
end;

procedure EdrInitDiagnostics;
begin
  EdrInstallationRunId := GetDateTimeString('yyyymmddhhnnsszzz', #0, #0);
  EdrPolicyVerifyOk := False;
  EdrPresenceVerifyOk := False;
  EdrDiagnosticsDir := ExpandConstant('{commonappdata}\FDSecurity\setup-ui\agent-diagnostics');
  if not DirExists(EdrDiagnosticsDir) then
    ForceDirectories(EdrDiagnosticsDir);
  EdrDiagnosticsBundle := ExpandConstant('{commonappdata}\FDSecurity\setup-ui\install-diagnostics.zip');
  if FileExists(EdrDiagnosticsFile('install_runtime_verify.json')) and
      (not DeleteFile(EdrDiagnosticsFile('install_runtime_verify.json'))) then
    RaiseException('Cannot clear previous runtime verification report');
  if FileExists(EdrDiagnosticsFile('install_runtime_health.json')) and
      (not DeleteFile(EdrDiagnosticsFile('install_runtime_health.json'))) then
    RaiseException('Cannot clear previous runtime presence report');
  EdrStageLog := EdrDiagnosticsDir + '\install-stage.log';
  SaveStringToFile(EdrStageLog, 'FDSecurity setup diagnostics' + #13#10, False);
  EdrAppendStageLog('diagnostics_dir=' + EdrDiagnosticsDir);
end;

procedure EdrSetProgress(StageNo, StageTotal: Integer; const Title, Detail: string);
begin
  EdrCurrentStage := Title;
  EdrProgressPage.SetText(Title, Detail);
  EdrProgressPage.SetProgress(StageNo - 1, StageTotal);
  WizardForm.StatusLabel.Caption := Title;
end;

function EdrProductStageDetail(const Title, Status: string): string;
begin
  if Status = 'ok' then
  begin
    Result := 'Completed. Continuing setup.';
    Exit;
  end;
  if Status = 'skip' then
  begin
    Result := 'This step is not required for the selected options.';
    Exit;
  end;
  if Status = 'warn' then
  begin
    Result := 'Setup will continue and verify the endpoint status at the end.';
    Exit;
  end;
  if Status = 'failed' then
  begin
    Result := 'Setup could not complete this step. Diagnostics have been collected.';
    Exit;
  end;

  if Title = 'Stop old Agent runtime' then
    Result := 'Preparing the endpoint components.'
  else if Title = 'Clean runtime cache' then
    Result := 'Preparing local runtime data.'
  else if Title = 'Enroll and write configuration' then
    Result := 'Registering this endpoint and writing configuration.'
  else if Title = 'Write local configuration' then
    Result := 'Writing local configuration.'
  else if Title = 'Validate configuration' then
    Result := 'Validating endpoint configuration.'
  else if Title = 'Install service/startup task' then
    Result := 'Registering the endpoint service.'
  else if Title = 'Start Agent runtime' then
    Result := 'Starting endpoint protection components.'
  else if Title = 'Pull runtime policy' then
    Result := 'Synchronizing endpoint policy.'
  else if Title = 'Write health summary' then
    Result := 'Finalizing installation summary.'
  else
    Result := 'Setup is applying the selected configuration.';
end;

procedure EdrCreateDiagnosticsBundle;
var
  Code: Integer;
  Cmd: string;
begin
  if EdrDiagnosticsDir = '' then
    Exit;
  Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + 'if(Test-Path -LiteralPath ' + EdrPsSq(EdrDiagnosticsBundle) + '){Remove-Item -LiteralPath ' + EdrPsSq(EdrDiagnosticsBundle) + ' -Force -ErrorAction SilentlyContinue};'
    + 'Compress-Archive -Path ' + EdrPsSq(EdrDiagnosticsDir + '\*') + ' -DestinationPath ' + EdrPsSq(EdrDiagnosticsBundle) + ' -Force'
    + '"';
  if Exec(EdrPowerShellPath, Cmd, '', SW_HIDE, ewWaitUntilTerminated, Code) then
    EdrAppendStageLog('diagnostics_bundle=' + EdrDiagnosticsBundle + ' exit=' + IntToStr(Code))
  else
    EdrAppendStageLog('diagnostics_bundle_failed path=' + EdrDiagnosticsBundle);
end;

procedure EdrAbortInstall;
var
  Msg, Cmd: string;
  Code: Integer;
begin
  EdrInstallFailed := True;
  EdrAppendStageLog('INSTALL_WORKFLOW_FAILED stage=' + EdrCurrentStage + ' reason=' + EdrFailureReason);
  if not EdrHadExistingInstallation then
  begin
    EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK begin');
    Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "'
      + '$d=' + EdrPsSq(ExpandConstant('{app}')) + ';'
      + 'Stop-Service -Name ''{#MyServiceName}'' -Force -ErrorAction SilentlyContinue;'
      + 'Stop-Service -Name ''{#MyLegacyServiceName}'' -Force -ErrorAction SilentlyContinue;'
      + '& sc.exe delete ''{#MyServiceName}'' 2>$null | Out-Null;'
      + '& sc.exe delete ''{#MyLegacyServiceName}'' 2>$null | Out-Null;'
      + 'schtasks.exe /Delete /F /TN ''{#MyServiceName}'' 2>$null | Out-Null;'
      + 'schtasks.exe /Delete /F /TN ''{#MyLegacyServiceName}'' 2>$null | Out-Null;'
      + 'Stop-Process -Name ''FDSensor'' -Force -ErrorAction SilentlyContinue;'
      + 'Stop-Process -Name ''{#MyLegacyProcessName}'' -Force -ErrorAction SilentlyContinue;'
      + 'Remove-Item -LiteralPath $d -Recurse -Force -ErrorAction SilentlyContinue;'
      + 'exit 0"';
    if Exec(EdrPowerShellPath, Cmd, '', SW_HIDE, ewWaitUntilTerminated, Code) and (Code = 0) then
      EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK completed')
    else
      EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK incomplete exit=' + IntToStr(Code));
  end
  else
  begin
    EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK skipped_existing_installation=true');
    Cmd := '-NoProfile -ExecutionPolicy Bypass -Command "'
      + 'try { Start-Service -Name ''{#MyServiceName}'' -ErrorAction Stop } catch {'
      + 'try { schtasks.exe /Run /TN ''{#MyServiceName}'' | Out-Null } catch {}'
      + '}; exit 0"';
    if Exec(EdrPowerShellPath, Cmd, '', SW_HIDE, ewWaitUntilTerminated, Code) then
      EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK previous_runtime_restart exit=' + IntToStr(Code))
    else
      EdrAppendStageLog('INSTALL_FAILURE_ROLLBACK previous_runtime_restart could_not_start');
  end;
  EdrCreateDiagnosticsBundle;
  EdrProgressPage.Hide;
  Msg := 'FDSecurity setup failed.' + #13#10 + #13#10
    + 'Stage: ' + EdrCurrentStage + #13#10
    + 'Reason: ' + EdrFailureReason + #13#10 + #13#10
    + 'Diagnostics bundle:' + #13#10 + EdrDiagnosticsBundle + #13#10 + #13#10
    + 'Stage log:' + #13#10 + EdrStageLog;
  SuppressibleMsgBox(Msg, mbError, MB_OK, IDOK);
  RaiseException(EdrFailureReason);
end;

function EdrRunCommandStage(StageNo, StageTotal: Integer; const Title, Detail, FileName, Params: string; Critical: Boolean): Boolean;
var
  Code: Integer;
  Ok: Boolean;
begin
  Result := True;
  EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'start'));
  EdrAppendStageLog('START [' + Title + '] ' + FileName + ' ' + Params);
  Ok := Exec(FileName, Params, '', SW_HIDE, ewWaitUntilTerminated, Code);
  if Ok and (Code = 0) then
  begin
    if Title = 'Pull runtime policy' then EdrPolicyVerifyOk := True;
    if Title = 'Write health summary' then EdrPresenceVerifyOk := True;
    EdrAppendStageLog('OK [' + Title + '] exit=0');
    EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'ok'));
    EdrProgressPage.SetProgress(StageNo, StageTotal);
    Exit;
  end;

  if Ok then
    EdrFailureReason := Title + ' failed with exit code ' + IntToStr(Code)
  else
    EdrFailureReason := Title + ' could not be started';
  if Title = 'Enroll and write configuration' then
    EdrFailureReason := EdrFailureReason + '; enroll log: ' + EdrDiagnosticsFile('enroll-output.log');
  if Critical then
  begin
    EdrAppendStageLog('FAILED [' + Title + '] ' + EdrFailureReason);
    EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'failed'));
    Result := False;
    Exit;
  end;
  EdrAppendStageLog('WARN [' + Title + '] ' + EdrFailureReason);
  EdrAppendStageLog('NONCRITICAL [' + Title + '] continuing');
  EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'warn'));
  EdrProgressPage.SetProgress(StageNo, StageTotal);
end;

function EdrRunPowerShellStage(StageNo, StageTotal: Integer; const Title, Detail, Params: string; Critical: Boolean): Boolean;
begin
  Result := EdrRunCommandStage(StageNo, StageTotal, Title, Detail, EdrPowerShellPath, Params, Critical);
end;

function EdrRunInstallerWorkerStage(StageNo, StageTotal: Integer; const Title, Detail, Params: string; Critical: Boolean): Boolean;
begin
  Result := EdrRunCommandStage(StageNo, StageTotal, Title, Detail, EdrInstallerWorkerPath, Params, Critical);
end;

function EdrRunNoWaitStage(StageNo, StageTotal: Integer; const Title, Detail, FileName, Params, WorkDir: string; Critical: Boolean): Boolean;
var
  Code: Integer;
  Ok: Boolean;
begin
  Result := True;
  EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'start'));
  EdrAppendStageLog('START_NOWAIT [' + Title + '] ' + FileName + ' ' + Params);
  Ok := Exec(FileName, Params, WorkDir, SW_HIDE, ewNoWait, Code);
  if Ok then
  begin
    EdrAppendStageLog('OK_NOWAIT [' + Title + ']');
    EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'ok'));
    EdrProgressPage.SetProgress(StageNo, StageTotal);
    Exit;
  end;
  EdrFailureReason := Title + ' could not be started';
  EdrAppendStageLog('FAILED [' + Title + '] ' + EdrFailureReason);
  EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'failed'));
  if Critical then
  begin
    Result := False;
    Exit;
  end;
  EdrAppendStageLog('NONCRITICAL [' + Title + '] continuing');
  EdrProgressPage.SetProgress(StageNo, StageTotal);
end;

procedure EdrSkipStage(StageNo, StageTotal: Integer; const Title, Detail: string);
begin
  EdrSetProgress(StageNo, StageTotal, Title, EdrProductStageDetail(Title, 'skip'));
  EdrAppendStageLog('SKIP [' + Title + '] ' + Detail);
  EdrProgressPage.SetProgress(StageNo, StageTotal);
end;

function EdrWorkerBaseParams(const StageName: string): string;
begin
  Result := '--stage ' + StageName
    + ' --install-dir ' + EdrCmdQuote(ExpandConstant('{app}'))
    + ' --log ' + EdrCmdQuote(EdrDiagnosticsFile('installer-worker.log'));
end;

function EdrWorkerStopRuntimeParams: string;
begin
  Result := EdrWorkerBaseParams('stop-runtime');
end;

function EdrWorkerCleanCacheParams: string;
begin
  Result := EdrWorkerBaseParams('clean-cache')
    + ' --report ' + EdrCmdQuote(EdrDiagnosticsFile('install_preflight_report.json'));
  if ShouldKeepOfflineQueue then
    Result := Result + ' --keep-offline-queue';
  if ShouldKeepEvidenceCache then
    Result := Result + ' --keep-evidence-cache';
end;

function EdrWorkerValidateConfigParams: string;
begin
  Result := EdrWorkerBaseParams('validate-config')
    + ' --exe ' + EdrCmdQuote(ExpandConstant('{app}\{#MyAppExeName}'))
    + ' --config ' + EdrCmdQuote(ExpandConstant('{app}\agent.toml'));
end;

function EdrWorkerStartRuntimeParams: string;
begin
  Result := EdrWorkerBaseParams('start-runtime')
    + ' --exe ' + EdrCmdQuote(ExpandConstant('{app}\{#MyAppExeName}'))
    + ' --config ' + EdrCmdQuote(ExpandConstant('{app}\agent.toml'));
end;

function EdrWorkerStartAutorunParams: string;
begin
  Result := EdrWorkerBaseParams('start-autorun');
end;

function EdrWorkerStartServiceParams: string;
begin
  Result := EdrWorkerBaseParams('start-service')
    + ' --service-name ' + EdrCmdQuote('{#MyServiceName}');
end;

function EdrWorkerInstallServiceParams: string;
begin
  Result := EdrWorkerBaseParams('install-service')
    + ' --exe ' + EdrCmdQuote(ExpandConstant('{app}\{#MyAppExeName}'))
    + ' --config ' + EdrCmdQuote(ExpandConstant('{app}\agent.toml'))
    + ' --service-name ' + EdrCmdQuote('{#MyServiceName}')
    + ' --display-name ' + EdrCmdQuote('FDSecurity Endpoint Agent');
end;

function EdrWorkerInstallAutorunParams: string;
begin
  Result := EdrWorkerBaseParams('install-autorun')
    + ' --exe ' + EdrCmdQuote(ExpandConstant('{app}\{#MyAppExeName}'))
    + ' --config ' + EdrCmdQuote(ExpandConstant('{app}\agent.toml'));
end;

function EdrWorkerHardenAclParams: string;
begin
  Result := EdrWorkerBaseParams('harden-acl');
end;

function EdrExpectedRuntimeMode: string;
begin
  if WizardIsTaskSelected('windowsservice') then Result := 'service'
  else if WizardIsTaskSelected('windowsautorun') then Result := 'scheduled_task'
  else Result := 'manual';
end;

function EdrWorkerHealthSummaryParams: string;
begin
  Result := EdrWorkerBaseParams('write-health-summary')
    + ' --config ' + EdrCmdQuote(ExpandConstant('{app}\agent.toml'))
    + ' --report ' + EdrCmdQuote(EdrDiagnosticsFile('install_runtime_health.json'))
    + ' --runtime-mode ' + EdrCmdQuote(EdrExpectedRuntimeMode)
    + ' --run-id ' + EdrCmdQuote(EdrInstallationRunId);
end;

function EdrStopRuntimePsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$ErrorActionPreference=''SilentlyContinue'';'
    + 'try { $svc=Get-Service -Name ''{#MyServiceName}'' -ErrorAction SilentlyContinue; if($svc -and $svc.Status -ne ''Stopped''){Stop-Service -Name ''{#MyServiceName}'' -Force -ErrorAction SilentlyContinue} } catch {};'
    + 'try { $svc=Get-Service -Name ''{#MyLegacyServiceName}'' -ErrorAction SilentlyContinue; if($svc -and $svc.Status -ne ''Stopped''){Stop-Service -Name ''{#MyLegacyServiceName}'' -Force -ErrorAction SilentlyContinue} } catch {};'
    + 'try { Get-Process -Name ''FDSensor'' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } catch {};'
    + 'try { Get-Process -Name ''{#MyLegacyProcessName}'' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue } catch {};'
    + 'try { Remove-Item -LiteralPath ' + EdrPsSq(ExpandConstant('{app}\edr_agent.pid')) + ' -Force -ErrorAction SilentlyContinue } catch {};'
    + 'try { Remove-Item -LiteralPath ' + EdrPsSq(ExpandConstant('{app}\FDSensor.pid')) + ' -Force -ErrorAction SilentlyContinue } catch {};'
    + 'exit 0'
    + '"';
end;

function PreflightPsParameters(Param: string): string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\edr_agent_preflight.ps1') + '"'
    + ' -InstallDir "' + ExpandConstant('{app}') + '"'
    + ' -SkipStop'
    + ' -ReportPath "' + EdrDiagnosticsFile('install_preflight_report.json') + '"';
  if ShouldKeepOfflineQueue then
    Result := Result + ' -KeepOfflineQueue';
  if ShouldKeepEvidenceCache then
    Result := Result + ' -KeepEvidenceCache';
end;

function EdrEnrollPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\edr_install_wizard_enroll.ps1') + '" "'
    + ExpandConstant('{tmp}\edr_wizard_enroll.json') + '" "' + ExpandConstant('{app}\agent.toml') + '" "'
    + EdrDiagnosticsDir + '"';
end;

function EdrEnsureTomlPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$app=' + EdrPsSq(ExpandConstant('{app}')) + ';'
    + '$cfg=Join-Path $app ''agent.toml'';'
    + 'if(-not (Test-Path -LiteralPath $cfg)){throw ''agent.toml was not generated''};'
    + '$takeown=Get-Command ''takeown.exe'' -ErrorAction SilentlyContinue;'
    + 'if($takeown){try { & $takeown.Source /F $cfg /A | Out-Null } catch {}};'
    + '$icacls=Get-Command ''icacls.exe'' -ErrorAction SilentlyContinue;'
    + 'if($icacls){try { & $icacls.Source $cfg /inheritance:r /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /C /Q | Out-Null } catch {}};'
    + '$raw=[System.IO.File]::ReadAllText($cfg);'
    + 'if([string]::IsNullOrWhiteSpace($raw)){throw ''agent.toml is empty''};'
    + '$bad=0;$ln=0;foreach($line in [System.IO.File]::ReadLines($cfg)){$ln++;$t=$line.Trim();if($ln -eq 1 -and $t.Length -gt 0 -and [int][char]$t[0] -eq 65279){$t=$t.Substring(1)};if($t -eq '''' -or $t.StartsWith(''#'')){continue};if($t.StartsWith(''['') -and $t.EndsWith('']'')){continue};if(-not $t.Contains(''='')){$bad=$ln;break}};if($bad -gt 0){throw (''agent.toml syntax sanity failed at line ''+$bad)};'
    + '$exe=Join-Path $app ''FDSensor.exe'';if(Test-Path -LiteralPath $exe){& $exe --config $cfg --config-test;if($LASTEXITCODE -ne 0){throw (''agent config-test failed exit=''+$LASTEXITCODE)}};'
    + '$sha=(Get-FileHash -Algorithm SHA256 -LiteralPath $cfg -ErrorAction SilentlyContinue).Hash;'
    + 'Write-Host (''agent.toml present size=''+(Get-Item -LiteralPath $cfg).Length+'' sha256=''+$sha);'
    + 'if($icacls){try { & $icacls.Source $cfg /inheritance:r /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /C /Q | Out-Null } catch {}}'
    + '"';
end;

function EdrPolicyVerifyPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$out=' + EdrPsSq(EdrDiagnosticsFile('install_runtime_verify.output.log')) + ';'
    + '$script=' + EdrPsSq(ExpandConstant('{app}\edr_agent_postinstall_verify.ps1')) + ';'
    + '$env:EDR_VERIFY_REPORT_PATH=' + EdrPsSq(EdrDiagnosticsFile('install_runtime_verify.json')) + ';'
    + '$env:EDR_VERIFY_LOG_PATH=' + EdrPsSq(EdrDiagnosticsFile('install_runtime_verify.log')) + ';'
    + 'try{New-Item -ItemType File -Path $out -Force | Out-Null;Add-Content -LiteralPath $out -Value ((Get-Date).ToString(''o'')+'' wrapper_start script=''+$script) -Encoding UTF8}catch{};'
    + '$takeown=Get-Command ''takeown.exe'' -ErrorAction SilentlyContinue;'
    + '$icacls=Get-Command ''icacls.exe'' -ErrorAction SilentlyContinue;'
    + 'try{if((Test-Path -LiteralPath $script) -and $takeown){& $takeown.Source /F $script /A | Out-Null}}catch{};'
    + 'try{if((Test-Path -LiteralPath $script) -and $icacls){& $icacls.Source $script /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:RX'' /C /Q | Out-Null}}catch{};'
    + 'try{if(Test-Path -LiteralPath $script){Unblock-File -LiteralPath $script -ErrorAction SilentlyContinue}}catch{};'
    + 'try{'
    + '& $script -InstallDir ' + EdrPsSq(ExpandConstant('{app}')) + ' -ConfigPath ' + EdrPsSq(ExpandConstant('{app}\agent.toml')) + ' -PolicyTimeoutSec 15 -RuntimeMode ' + EdrPsSq(EdrExpectedRuntimeMode)
    + ' -InstallationRunId ' + EdrPsSq(EdrInstallationRunId) + ' *>> $out;'
    + '$ok=$?;'
    + '$code=1;if($ok){$code=0};'
    + 'if($LASTEXITCODE -ne $null){$code=$LASTEXITCODE};'
    + 'try{Add-Content -LiteralPath $out -Value ((Get-Date).ToString(''o'')+'' wrapper_exit_code=''+$code) -Encoding UTF8}catch{};'
    + '}catch{'
    + '$code=1;'
    + 'try{Add-Content -LiteralPath $out -Value ((Get-Date).ToString(''o'')+'' wrapper_exception=''+$_.Exception.Message) -Encoding UTF8}catch{};'
    + '};'
    + 'exit $code'
    + '"';
end;

function EdrHealthSummaryPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$ErrorActionPreference=''Stop'';'
    + '$r=Get-Content -LiteralPath ' + EdrPsSq(EdrDiagnosticsFile('install_runtime_verify.json')) + ' -Raw | ConvertFrom-Json;'
    + 'if($r.installation_run_id -eq ' + EdrPsSq(EdrInstallationRunId) + ' -and $r.status -eq ''ok''){exit 0};'
    + 'exit 2'
    + '"';
end;

function EdrCopyLocalConfigStage(StageNo, StageTotal: Integer): Boolean;
var
  AppToml, ExToml: string;
begin
  Result := True;
  EdrSetProgress(StageNo, StageTotal, 'Write local configuration', EdrProductStageDetail('Write local configuration', 'start'));
  AppToml := ExpandConstant('{app}\agent.toml');
  ExToml := ExpandConstant('{app}\agent.toml.example');
  if FileExists(AppToml) then
  begin
    EdrAppendStageLog('OK [Write local configuration] existing agent.toml=' + AppToml);
    EdrProgressPage.SetProgress(StageNo, StageTotal);
    Exit;
  end;
  if FileExists(ExToml) and CopyFile(ExToml, AppToml, False) then
  begin
    EdrAppendStageLog('OK [Write local configuration] copied agent.toml.example');
    EdrProgressPage.SetProgress(StageNo, StageTotal);
    Exit;
  end;
  EdrFailureReason := 'agent.toml was not generated and agent.toml.example is missing';
  EdrAppendStageLog('FAILED [Write local configuration] ' + EdrFailureReason);
  Result := False;
end;

function AutorunInstallPsParameters(Param: string): string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\edr_windows_autorun.ps1') + '" -Action Install -NoStart -HardenAcl';
end;

function WindowsServiceInstallPsParameters(Param: string): string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -File "' + ExpandConstant('{app}\windows_service_install.ps1') + '"'
    + ' -Action Install'
    + ' -ExePath "' + ExpandConstant('{app}\{#MyAppExeName}') + '"'
    + ' -ServiceName "{#MyServiceName}"'
    + ' -DisplayName "FDSecurity Endpoint Agent"'
    + ' -ConfigPath "' + ExpandConstant('{app}\agent.toml') + '"'
    + ' -InstallDir "' + ExpandConstant('{app}') + '"'
    + ' -DataDir "' + ExpandConstant('{app}') + '"'
    + ' -SkipPreflight'
    + ' -NoStart';
  if ShouldKeepOfflineQueue then
    Result := Result + ' -KeepOfflineQueue';
  if ShouldKeepEvidenceCache then
    Result := Result + ' -KeepEvidenceCache';
end;

function EdrStartServicePsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$ErrorActionPreference=''Stop'';'
    + '$log=' + EdrPsSq(EdrDiagnosticsFile('start-runtime.log')) + ';'
    + 'try { Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue } catch {};'
    + 'function L($m){try{Add-Content -LiteralPath $log -Value ((Get-Date).ToString(''o'')+'' ''+$m) -Encoding UTF8}catch{}};'
    + 'Start-Sleep -Seconds 1;'
    + 'try { Start-Service -Name ''{#MyServiceName}'' -ErrorAction Stop; L ''Start-Service invoked'' } catch { L (''Start-Service error: ''+$_.Exception.Message); exit 2 };'
    + '$deadline=(Get-Date).AddSeconds(15);$svc=$null;$p=$null;'
    + 'do { Start-Sleep -Milliseconds 500; $svc=Get-Service -Name ''{#MyServiceName}'' -ErrorAction SilentlyContinue; $p=Get-Process -Name ''FDSensor'' -ErrorAction SilentlyContinue } while((Get-Date) -lt $deadline -and (($null -eq $svc) -or $svc.Status -ne ''Running'' -or (-not $p)));'
    + 'if($svc){L (''service_status=''+$svc.Status)}else{L ''service_status=missing''};'
    + '$p | ForEach-Object { try { $_.PriorityClass = ''BelowNormal'' } catch {}; L (''process_pid=''+$_.Id) };'
    + 'if(($null -eq $svc) -or $svc.Status -ne ''Running'' -or (-not $p)){L ''runtime_not_started'';exit 3};'
    + 'exit 0'
    + '"';
end;

function EdrStartScheduledTaskPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$ErrorActionPreference=''SilentlyContinue'';'
    + '$log=' + EdrPsSq(EdrDiagnosticsFile('start-runtime.log')) + ';'
    + 'try { Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue } catch {};'
    + 'function L($m){try{Add-Content -LiteralPath $log -Value ((Get-Date).ToString(''o'')+'' ''+$m) -Encoding UTF8}catch{}};'
    + '$exe=' + EdrPsSq(ExpandConstant('{app}\{#MyAppExeName}')) + ';'
    + '$cfg=' + EdrPsSq(ExpandConstant('{app}\agent.toml')) + ';'
    + '$wd=' + EdrPsSq(ExpandConstant('{app}')) + ';'
    + '$takeown=Get-Command ''takeown.exe'' -ErrorAction SilentlyContinue;'
    + '$icacls=Get-Command ''icacls.exe'' -ErrorAction SilentlyContinue;'
    + 'function FixAcl{param($p,$cfgOnly) if(-not (Test-Path -LiteralPath $p)){L (''missing=''+$p);return};try{if($takeown){& $takeown.Source /F $p /A | Out-Null}}catch{L (''takeown_failed=''+$p+'' msg=''+$_.Exception.Message)};try{if($icacls){if($cfgOnly){& $icacls.Source $p /inheritance:r /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /C /Q | Out-Null}else{& $icacls.Source $p /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:RX'' /C /Q | Out-Null}}}catch{L (''icacls_failed=''+$p+'' msg=''+$_.Exception.Message)}};'
    + 'FixAcl $exe $false;'
    + 'FixAcl $cfg $true;'
    + '$certDir=Join-Path $wd ''certs'';'
    + '$logDir=Join-Path $wd ''logs'';'
    + 'try { if(-not (Test-Path -LiteralPath $logDir)){New-Item -ItemType Directory -Path $logDir -Force | Out-Null} } catch {};'
    + 'try { if($icacls -and (Test-Path -LiteralPath $certDir)){& $icacls.Source $certDir /inheritance:r /grant:r ''*S-1-5-18:(OI)(CI)F'' /grant:r ''*S-1-5-32-544:(OI)(CI)F'' /T /C /Q | Out-Null} } catch { L (''cert_acl_failed msg=''+$_.Exception.Message) };'
    + 'try { if($icacls -and (Test-Path -LiteralPath $logDir)){& $icacls.Source $logDir /inheritance:r /grant:r ''*S-1-5-18:(OI)(CI)F'' /grant:r ''*S-1-5-32-544:(OI)(CI)F'' /T /C /Q | Out-Null} } catch { L (''log_acl_failed msg=''+$_.Exception.Message) };'
    + 'foreach($scriptName in @(''edr_agent_postinstall_verify.ps1'',''FDSensorTaskLaunch.ps1'')){try{$sp=Join-Path $wd $scriptName;if((Test-Path -LiteralPath $sp) -and $icacls){& $icacls.Source $sp /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:RX'' /C /Q | Out-Null;Unblock-File -LiteralPath $sp -ErrorAction SilentlyContinue}}catch{}};'
    + 'try { Unblock-File -LiteralPath $exe -ErrorAction SilentlyContinue } catch {};'
    + 'try { L (''whoami=''+(& whoami.exe)) } catch {};'
    + 'try { L (''dir_acl=''+((& icacls.exe $wd) -join '' | '')) } catch {};'
    + 'try { L (''exe_acl=''+((& icacls.exe $exe) -join '' | '')) } catch {};'
    + 'try { L (''cfg_acl=''+((& icacls.exe $cfg) -join '' | '')) } catch {};'
    + 'foreach($n in @(''libcrypto-3-x64.dll'',''libssl-3-x64.dll'',''libcurl.dll'',''sqlite3.dll'',''pcre2-8.dll'',''edr_agent_postinstall_verify.ps1'',''certs\ca.pem'',''certs\client.pem'',''certs\client-key.pem'')){try{$fp=Join-Path $wd $n;if(Test-Path -LiteralPath $fp){L (''dep_acl ''+$n+''=''+((& icacls.exe $fp) -join '' | ''))}}catch{}};'
    + 'try { $task0=Get-ScheduledTask -TaskName ''{#MyServiceName}'' -ErrorAction SilentlyContinue; if($task0){foreach($a in @($task0.Actions)){L (''task_action execute=''+$a.Execute+'' args=''+$a.Arguments+'' wd=''+$a.WorkingDirectory)}; L (''task_principal user=''+$task0.Principal.UserId+'' logon=''+$task0.Principal.LogonType+'' runlevel=''+$task0.Principal.RunLevel)} } catch {};'
    + '$startupLog=Join-Path $wd ''logs\startup-task.log'';'
    + 'try { Remove-Item -LiteralPath $startupLog -Force -ErrorAction SilentlyContinue } catch {};'
    + 'Start-Sleep -Seconds 1;'
    + 'try { Start-ScheduledTask -TaskName ''{#MyServiceName}'' -ErrorAction Stop; L ''Start-ScheduledTask invoked'' } catch { L (''Start-ScheduledTask error: ''+$_.Exception.Message) };'
    + 'Start-Sleep -Seconds 5;'
    + 'try { if(Test-Path -LiteralPath $startupLog){Get-Content -LiteralPath $startupLog -Tail 30 -ErrorAction SilentlyContinue | ForEach-Object { L (''task_launcher ''+$_) }} } catch {};'
    + '$p=Get-Process -Name ''FDSensor'' -ErrorAction SilentlyContinue;'
    + 'Get-Process -Name ''FDSensor'' -ErrorAction SilentlyContinue | ForEach-Object { try { $_.PriorityClass = ''BelowNormal'' } catch {}; L (''process_pid=''+$_.Id) };'
    + 'try { $task=Get-ScheduledTask -TaskName ''{#MyServiceName}'' -ErrorAction SilentlyContinue; if($task){L (''task_state=''+$task.State)}; $info=Get-ScheduledTaskInfo -TaskName ''{#MyServiceName}'' -ErrorAction SilentlyContinue; if($info){L (''task_last_result=''+$info.LastTaskResult)} } catch {};'
    + 'if(-not $p){L ''runtime_not_started'';exit 1};'
    + 'exit 0'
    + '"';
end;

function EdrStartManualPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$ErrorActionPreference=''Stop'';'
    + '$log=' + EdrPsSq(EdrDiagnosticsFile('start-runtime.log')) + ';'
    + 'try { Remove-Item -LiteralPath $log -Force -ErrorAction SilentlyContinue } catch {};'
    + 'function L($m){try{Add-Content -LiteralPath $log -Value ((Get-Date).ToString(''o'')+'' ''+$m) -Encoding UTF8}catch{}};'
    + '$exe=' + EdrPsSq(ExpandConstant('{app}\{#MyAppExeName}')) + ';'
    + '$cfg=' + EdrPsSq(ExpandConstant('{app}\agent.toml')) + ';'
    + '$takeown=Get-Command ''takeown.exe'' -ErrorAction SilentlyContinue;'
    + '$icacls=Get-Command ''icacls.exe'' -ErrorAction SilentlyContinue;'
    + 'try { if($takeown){& $takeown.Source /F $exe /A | Out-Null} } catch {};'
    + 'try { if($icacls){& $icacls.Source $exe /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:RX'' /C /Q | Out-Null} } catch {};'
    + 'try { if($takeown){& $takeown.Source /F $cfg /A | Out-Null} } catch {};'
    + 'try { if($icacls){& $icacls.Source $cfg /inheritance:r /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /C /Q | Out-Null} } catch {};'
    + 'try { Unblock-File -LiteralPath $exe -ErrorAction SilentlyContinue } catch {};'
    + 'Start-Sleep -Seconds 1;'
    + '$q=[char]34;$agentArgs=''--config ''+$q+$cfg+$q;'
    + 'try{$p=Start-Process -FilePath $exe'
    + ' -ArgumentList $agentArgs'
    + ' -WorkingDirectory ' + EdrPsSq(ExpandConstant('{app}'))
    + ' -WindowStyle Hidden -PassThru -ErrorAction Stop}catch{L (''Start-Process error: ''+$_.Exception.Message);exit 2};'
    + 'try { $p.PriorityClass = ''BelowNormal'' } catch {};'
    + 'Start-Sleep -Seconds 4;try{$p.Refresh()}catch{};'
    + 'if($p.HasExited){L (''process_exited_early exit_code=''+$p.ExitCode);exit 3};'
    + '$live=Get-Process -Id $p.Id -ErrorAction SilentlyContinue;if(-not $live){L ''runtime_not_started'';exit 4};'
    + 'L (''process_pid=''+$p.Id);'
    + 'exit 0'
    + '"';
end;

function EdrHardenAclPsParameters: string;
begin
  Result := '-NoProfile -ExecutionPolicy Bypass -Command "'
    + '$d=' + EdrPsSq(ExpandConstant('{app}')) + ';'
    + 'if(Test-Path -LiteralPath $d){'
    + '& icacls.exe $d /grant:r ''*S-1-5-18:(OI)(CI)F'' /grant:r ''*S-1-5-32-544:(OI)(CI)F'' /grant:r ''*S-1-5-32-545:(OI)(CI)RX'' /C /Q | Out-Null;'
    + '$ux=Join-Path $d ''unins000.exe'';if(Test-Path -LiteralPath $ux){& icacls.exe $ux /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:RX'' /C /Q | Out-Null};'
    + '$ud=Join-Path $d ''unins000.dat'';if(Test-Path -LiteralPath $ud){& icacls.exe $ud /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /grant:r ''*S-1-5-32-545:R'' /C /Q | Out-Null}'
    + '};'
    + '$cfg=Join-Path $d ''agent.toml'';'
    + 'if(Test-Path -LiteralPath $cfg){'
    + 'try { & takeown.exe /F $cfg /A | Out-Null } catch {};'
    + '& icacls.exe $cfg /inheritance:r /grant:r ''*S-1-5-18:F'' /grant:r ''*S-1-5-32-544:F'' /C /Q | Out-Null'
    + '};'
    + 'exit 0'
    + '"';
end;

procedure EdrRunInstallWorkflow;
var
  Total: Integer;
  Enrolled: Boolean;
begin
  Total := 8;
  EdrInstallFailed := False;
  EdrFailureReason := '';
  EdrInitDiagnostics;
  if (not EdrInstallerWorkerExists) and (not EdrPowerShellFallbackAllowed) then
  begin
    EdrCurrentStage := 'Initialize native installer worker';
    EdrFailureReason := 'FDSecurityInstallerWorker.exe is required by commercial installers';
    EdrAbortInstall;
  end;
  EdrAppendStageLog('install_existing_installation=' + EdrBoolJson(EdrHadExistingInstallation));
  EdrAppendStageLog('upgrade_existing_mode=' + EdrBoolJson(EdrCmdUpgradeExisting));
  EdrAppendStageLog('repair_baseline_mode=' + EdrBoolJson(EdrCmdRepairBaseline));
  SaveEnrollParamsFileIfNeeded;
  Enrolled := EnrollParamsFileExists;

  EdrProgressPage.Show;
  if EdrInstallerWorkerExists then
  begin
    if not EdrRunInstallerWorkerStage(1, Total, 'Stop old Agent runtime', 'Stopping service/process and removing stale PID files.', EdrWorkerStopRuntimeParams, True) then
      EdrAbortInstall;
  end
  else if not EdrRunPowerShellStage(1, Total, 'Stop old Agent runtime', 'Stopping service/process and removing stale PID files.', EdrStopRuntimePsParameters, True) then
    EdrAbortInstall;

  if EdrInstallerWorkerExists then
  begin
    if not EdrRunInstallerWorkerStage(2, Total, 'Clean runtime cache', 'Cleaning queue locks and local evidence cache according to selected options.', EdrWorkerCleanCacheParams, True) then
      EdrAbortInstall;
  end
  else if not EdrRunPowerShellStage(2, Total, 'Clean runtime cache', 'Cleaning queue locks and local evidence cache according to selected options.', PreflightPsParameters(''), True) then
    EdrAbortInstall;

  if Enrolled then
  begin
    if not EdrRunPowerShellStage(3, Total, 'Enroll and write configuration', 'Calling platform enrollment API and writing agent.toml.', EdrEnrollPsParameters, True) then
      EdrAbortInstall;
  end
  else
  begin
    if not EdrCopyLocalConfigStage(3, Total) then
      EdrAbortInstall;
  end;

  if EdrInstallerWorkerExists then
  begin
    if not EdrRunInstallerWorkerStage(4, Total, 'Validate configuration', 'Ensuring agent.toml exists and is parseable.', EdrWorkerValidateConfigParams, True) then
      EdrAbortInstall;
  end
  else if not EdrRunPowerShellStage(4, Total, 'Validate configuration', 'Ensuring agent.toml exists and applying protected ACLs.', EdrEnsureTomlPsParameters, True) then
    EdrAbortInstall;

  if WizardIsTaskSelected('windowsservice') then
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(5, Total, 'Install service/startup task', 'Installing native Windows service for FDSecurity.', EdrWorkerInstallServiceParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(5, Total, 'Install service/startup task', 'Installing native Windows service for FDSecurity.', WindowsServiceInstallPsParameters(''), True) then
      EdrAbortInstall;
  end
  else if WizardIsTaskSelected('windowsautorun') then
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(5, Total, 'Install service/startup task', 'Installing SYSTEM startup task for FDSecurity.', EdrWorkerInstallAutorunParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(5, Total, 'Install service/startup task', 'Installing SYSTEM startup task for FDSecurity.', AutorunInstallPsParameters(''), True) then
      EdrAbortInstall;
  end
  else
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(5, Total, 'Install service/startup task', 'Applying install directory ACL hardening.', EdrWorkerHardenAclParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(5, Total, 'Install service/startup task', 'Applying install directory ACL hardening.', EdrHardenAclPsParameters, True) then
      EdrAbortInstall;
  end;

  if WizardIsTaskSelected('windowsservice') then
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(6, Total, 'Start Agent runtime', 'Starting FDSecurityAgent Windows service.', EdrWorkerStartServiceParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(6, Total, 'Start Agent runtime', 'Starting FDSecurityAgent Windows service.', EdrStartServicePsParameters, True) then
      EdrAbortInstall;
  end
  else if WizardIsTaskSelected('windowsautorun') then
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(6, Total, 'Start Agent runtime', 'Starting and verifying the FDSecurityAgent scheduled task.', EdrWorkerStartAutorunParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(6, Total, 'Start Agent runtime', 'Starting FDSecurityAgent scheduled task.', EdrStartScheduledTaskPsParameters, True) then
      EdrAbortInstall;
  end
  else
  begin
    if EdrInstallerWorkerExists then
    begin
      if not EdrRunInstallerWorkerStage(6, Total, 'Start Agent runtime', 'Starting FDSensor.exe with generated agent.toml.', EdrWorkerStartRuntimeParams, True) then
        EdrAbortInstall;
    end
    else if not EdrRunPowerShellStage(6, Total, 'Start Agent runtime', 'Starting FDSensor.exe with generated agent.toml.', EdrStartManualPsParameters, True) then
      EdrAbortInstall;
  end;

  if not EdrRunPowerShellStage(7, Total, 'Pull runtime policy', 'Verifying endpoint identity and pulling runtime policy when reachable.', EdrPolicyVerifyPsParameters, False) then
    EdrAbortInstall;

  if EdrInstallerWorkerExists then
  begin
    if not EdrRunInstallerWorkerStage(8, Total, 'Write health summary', 'Writing installation health report and diagnostics bundle.', EdrWorkerHealthSummaryParams, False) then
      EdrAbortInstall;
  end
  else if not EdrRunPowerShellStage(8, Total, 'Write health summary', 'Writing installation health report and diagnostics bundle.', EdrHealthSummaryPsParameters, False) then
    EdrAbortInstall;

  EdrCreateDiagnosticsBundle;
  EdrProgressPage.SetProgress(Total, Total);
  EdrAppendStageLog('INSTALL_WORKFLOW_OK');
  EdrProgressPage.Hide;
end;

procedure CurStepChanged(CurStep: TSetupStep);
begin
  if CurStep = ssPostInstall then
    EdrRunInstallWorkflow;
end;

function GetCustomSetupExitCode: Integer;
begin
  { Inno may handle a post-install script exception and otherwise exit successfully. }
  if EdrInstallFailed then Result := 4
  else Result := 0;
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = ReviewPage.ID then
    ReviewPage.MsgLabel.Caption := EdrDeploymentPlanText;
  if CurPageID <> wpFinished then Exit;
  if EdrPolicyVerifyOk and EdrPresenceVerifyOk then
    WizardForm.FinishedHeadingLabel.Caption := 'FDSecurity installed; runtime checks passed at installation'
  else
    WizardForm.FinishedHeadingLabel.Caption := 'FDSecurity installed; runtime verification needs attention';
  WizardForm.FinishedLabel.Caption := 'agent.toml: ' + ExpandConstant('{app}\agent.toml') + #13#10
    + 'Current verification: ' + EdrDiagnosticsFile('install_runtime_verify.json') + #13#10
    + 'Current presence: ' + EdrDiagnosticsFile('install_runtime_health.json') + #13#10
    + 'Installation history: ' + EdrDiagnosticsFile('install_health_report.json') + #13#10
    + 'Diagnostics bundle: ' + EdrDiagnosticsBundle;
end;

function InstallerWorkerPresentForUninstall: Boolean;
begin
  Result := FileExists(ExpandConstant('{app}\FDSecurityInstallerWorker.exe'));
end;

function AutorunScriptPresentForUninstall: Boolean;
begin
  Result := (not InstallerWorkerPresentForUninstall) and
    FileExists(ExpandConstant('{app}\edr_windows_autorun.ps1'));
end;

function ServiceScriptPresentForUninstall: Boolean;
begin
  Result := (not InstallerWorkerPresentForUninstall) and
    FileExists(ExpandConstant('{app}\windows_service_install.ps1'));
end;
