; Nazar Guard Windows Protection System - Inno Setup 6 Installer Script (v1.3.1)
; Build on Windows AFTER running scripts\build-exe.ps1:
;   "C:\Program Files (x86)\Inno Setup 6\ISCC.exe" installer\NazarGuard.iss
; Or simply run:
;   powershell -ExecutionPolicy Bypass -File .\scripts\build-exe.ps1 -BuildInstaller

#define MyAppName      "Nazar Guard Windows Protection"
#define MyAppVersion   "1.3.1"
#define MyAppPublisher "Nazar Guard"
#define MyAppExeName   "NazarGuardApp.exe"

[Setup]
AppId={{8E5F4E2D-6C91-4B3A-9D7A-2E7B11C4A131}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppPublisher={#MyAppPublisher}
DefaultDirName={autopf}\NazarGuard
DisableDirPage=yes
DisableProgramGroupPage=yes
PrivilegesRequired=admin
OutputDir=..\dist
OutputBaseFilename=NazarGuard-Setup-{#MyAppVersion}
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
ArchitecturesInstallIn64BitMode=x64compatible
SetupIconFile=..\build\nazar_guard.ico
UninstallDisplayIcon={app}\{#MyAppExeName}

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "setsystemdns"; Description: "Configure system-wide family-safe local DNS (127.0.0.1)"; Flags: checkedonce
Name: "installextension"; Description: "Stage optional Microsoft Edge extension and read-only Native Messaging Host"; Flags: unchecked

[Files]
; Stage PyInstaller EXEs into {tmp}\ngpkg\dist so scripts\install.ps1 finds them cleanly
Source: "..\dist\NazarGuardService.exe"; DestDir: "{tmp}\ngpkg\dist"; Flags: ignoreversion deleteafterinstall
Source: "..\dist\NazarGuardApp.exe";     DestDir: "{tmp}\ngpkg\dist"; Flags: ignoreversion deleteafterinstall
Source: "..\dist\NazarGuardAdmin.exe";   DestDir: "{tmp}\ngpkg\dist"; Flags: ignoreversion deleteafterinstall
Source: "..\dist\NazarGuardAgent.exe";   DestDir: "{tmp}\ngpkg\dist"; Flags: ignoreversion deleteafterinstall
Source: "..\dist\NazarGuardHost.exe";    DestDir: "{tmp}\ngpkg\dist"; Flags: ignoreversion deleteafterinstall; Tasks: installextension

; Stage config templates, scripts, and optional extension assets for install.ps1
Source: "..\config\*"; DestDir: "{tmp}\ngpkg\config"; Flags: ignoreversion deleteafterinstall
Source: "..\scripts\install.ps1";         DestDir: "{tmp}\ngpkg\scripts"; Flags: ignoreversion deleteafterinstall
Source: "..\scripts\migrate-user-policies.ps1"; DestDir: "{tmp}\ngpkg\scripts"; Flags: ignoreversion deleteafterinstall
Source: "..\scripts\uninstall.ps1";       DestDir: "{tmp}\ngpkg\scripts"; Flags: ignoreversion deleteafterinstall
Source: "..\scripts\verify-security.ps1"; DestDir: "{tmp}\ngpkg\scripts"; Flags: ignoreversion deleteafterinstall
Source: "..\..\extension\*"; DestDir: "{tmp}\ngpkg\extension"; Flags: ignoreversion recursesubdirs createallsubdirs deleteafterinstall; Tasks: installextension
Source: "..\native_host\com.nazarguard.host.json.template"; DestDir: "{tmp}\ngpkg\native_host"; Flags: ignoreversion deleteafterinstall; Tasks: installextension

[Run]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\ngpkg\scripts\install.ps1"" -RequireExe -SetSystemDns -InstallExtension"; Flags: runhidden waituntilterminated; Check: IsTaskSelected('setsystemdns') and IsTaskSelected('installextension')
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\ngpkg\scripts\install.ps1"" -RequireExe -SetSystemDns"; Flags: runhidden waituntilterminated; Check: IsTaskSelected('setsystemdns') and (not IsTaskSelected('installextension'))
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\ngpkg\scripts\install.ps1"" -RequireExe -InstallExtension"; Flags: runhidden waituntilterminated; Check: (not IsTaskSelected('setsystemdns')) and IsTaskSelected('installextension')
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{tmp}\ngpkg\scripts\install.ps1"" -RequireExe"; Flags: runhidden waituntilterminated; Check: (not IsTaskSelected('setsystemdns')) and (not IsTaskSelected('installextension'))
Filename: "{app}\{#MyAppExeName}"; Description: "Launch Nazar Guard"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -File ""{app}\scripts\uninstall.ps1"" -ResetDns"; Flags: runhidden waituntilterminated; RunOnceId: "NazarGuardUninstall"
