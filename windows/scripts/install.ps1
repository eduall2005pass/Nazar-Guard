#requires -RunAsAdministrator
<#
  Nazar Guard Windows Protection System - Machine-Wide Installer (v1.4.9)
  Windows 11 Pro | Windows PowerShell 5.1+

  Installs ONCE as Administrator for ALL existing and future Windows users:
  - Application binaries: C:\Program Files\NazarGuard (Admins Full, Users RX)
  - Protected data/config: C:\ProgramData\NazarGuard (SYSTEM + Admins Full only)
  - Public read-only snapshot: C:\ProgramData\NazarGuard\public (Users RX)
  - Windows Service: NazarGuardService (Automatic, LocalSystem, locked DACL)
  - All-Users Start Menu shortcut: CommonPrograms\Nazar Guard.lnk
  - Machine-wide Add/Remove Programs entry: HKLM\...\Uninstall\NazarGuard
  - Backend RBAC: Enforced inside NazarGuardService via ImpersonateNamedPipeClient
#>

param(
    [Parameter(Mandatory = $false)]
    [switch]$SetSystemDns,

    [Parameter(Mandatory = $false)]
    [switch]$InstallExtension,

    [Parameter(Mandatory = $false)]
    [string]$ExtensionId = "",

    [Parameter(Mandatory = $false)]
    [switch]$RequireExe,

    [Parameter(Mandatory = $false)]
    [switch]$CreateDesktopShortcut,

    [Parameter(Mandatory = $false)]
    [string]$PythonExe = "python"
)

$ErrorActionPreference = "Stop"

# Explicit runtime administrator guard
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "ERROR: Administrator privileges are required to install Nazar Guard machine-wide."
}

$AppVersion        = "1.4.9"
$ProjectRoot       = Split-Path -Parent $PSScriptRoot
$InstallDir        = "C:\Program Files\NazarGuard"
$ScriptsDest       = Join-Path $InstallDir "scripts"
$DataDir           = "C:\ProgramData\NazarGuard"
$ConfigDir         = Join-Path $DataDir "config"
$CacheDir          = Join-Path $DataDir "cache"
$LogDir            = Join-Path $DataDir "logs"
$PublicDir         = Join-Path $DataDir "public"
$ServiceName       = "NazarGuardService"
$NativeHostRegPath = "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.nazarguard.host"
$UninstallRegPath  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NazarGuard"

# Language-independent well-known SIDs (covers ALL existing and future Windows users)
$SidSystem = "*S-1-5-18"      # NT AUTHORITY\SYSTEM
$SidAdmins = "*S-1-5-32-544"  # BUILTIN\Administrators
$SidUsers  = "*S-1-5-32-545"  # BUILTIN\Users

# All-users shell folders (applies to every existing and future user profile)
$CommonPrograms = [Environment]::GetFolderPath("CommonPrograms")
if (-not $CommonPrograms) {
    $CommonPrograms = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
}
$CommonDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if (-not $CommonDesktop) {
    $CommonDesktop = "C:\Users\Public\Desktop"
}

Write-Host "=== Nazar Guard Machine-Wide Installer (v$AppVersion - Windows 11 Pro) ===" -ForegroundColor Cyan

# 0. Detect standalone .EXE mode vs Python script mode
$DistDir       = Join-Path $ProjectRoot "dist"
$ServiceExeSrc = Join-Path $DistDir "NazarGuardService.exe"
$AppExeSrc     = Join-Path $DistDir "NazarGuardApp.exe"
$AdminExeSrc   = Join-Path $DistDir "NazarGuardAdmin.exe"
$HostExeSrc    = Join-Path $DistDir "NazarGuardHost.exe"
$AgentExeSrc   = Join-Path $DistDir "NazarGuardAgent.exe"

$CoreExesPresent = (Test-Path $ServiceExeSrc) -and (Test-Path $AppExeSrc) -and (Test-Path $AdminExeSrc) -and (Test-Path $AgentExeSrc)
$HostExePresent  = Test-Path $HostExeSrc
$UseExeMode      = $CoreExesPresent

if ($RequireExe -and (-not $CoreExesPresent)) {
    throw "Required standalone EXEs not found in $DistDir. Run .\scripts\build-exe.ps1 first."
}
if ($RequireExe -and $InstallExtension -and (-not $HostExePresent)) {
    throw "NazarGuardHost.exe not found in $DistDir (required for -InstallExtension -RequireExe). Run .\scripts\build-exe.ps1 first."
}

$ResolvedPython = $null
if ($UseExeMode) {
    Write-Host "[INFO] Standalone .EXE build detected in $DistDir (all-users ready, no Python needed)." -ForegroundColor Green
    if ($InstallExtension -and (-not $HostExePresent)) {
        Write-Host "[INFO] NazarGuardHost.exe not found; checking Python for Native Messaging Host..." -ForegroundColor Yellow
        $pyCmd = Get-Command $PythonExe -ErrorAction SilentlyContinue
        if (-not $pyCmd) {
            throw "NazarGuardHost.exe is missing and Python '$PythonExe' was not found. Rebuild with .\scripts\build-exe.ps1."
        }
        $ResolvedPython = $pyCmd.Source
    }
} else {
    Write-Host "[INFO] No dist\*.exe build found; installing in Python script mode (requires ALL-USERS Python)." -ForegroundColor Yellow
    $pyCmd = Get-Command $PythonExe -ErrorAction SilentlyContinue
    if (-not $pyCmd) {
        throw "Python executable '$PythonExe' not found. Either run .\scripts\build-exe.ps1 first or install Python 3.11+ for ALL users."
    }
    $ResolvedPython = $pyCmd.Source
    Write-Host "[INFO] Using Python: $ResolvedPython"

    if ($ResolvedPython -match "\\Users\\") {
        Write-Host "[WARN] Python appears to be installed per-user ($ResolvedPython). Other Windows accounts may not be able to run the GUI. Use EXE mode or install Python for ALL users." -ForegroundColor Yellow
    }

    & $ResolvedPython -c "import win32serviceutil, servicemanager" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[INFO] Installing pywin32..." -ForegroundColor Yellow
        & $ResolvedPython -m pip install --upgrade "pywin32>=306"
        if ($LASTEXITCODE -ne 0) { throw "Failed to install pywin32." }
    }
}

# 1. Stop running GUI/Host processes and existing service cleanly if reinstalling
foreach ($procName in @("NazarGuardApp", "NazarGuardHost")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

# Start install transcript log for troubleshooting hidden Inno Setup runs
New-Item -Path $LogDir -ItemType Directory -Force | Out-Null
try { Start-Transcript -Path (Join-Path $LogDir "install.log") -Append | Out-Null } catch {}

# An old watchdog must not restart the service while files are being replaced
Unregister-ScheduledTask -TaskName "NazarGuardWatchdog" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null

$existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($existingSvc) {
    Set-Service -Name $ServiceName -StartupType Automatic -ErrorAction SilentlyContinue
    Write-Host "[INFO] Stopping existing $ServiceName..." -ForegroundColor Yellow
    if ($existingSvc.Status -ne "Stopped") {
        try {
            Stop-Service -Name $ServiceName -Force -ErrorAction SilentlyContinue
            $existingSvc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
        } catch {
            Write-Host "[WARN] Graceful stop timed out; forcing process cleanup." -ForegroundColor Yellow
        }
    }
}
foreach ($procName in @("NazarGuardService", "NazarGuardAgent")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}
Start-Sleep -Seconds 2

# 2. Copy core application files (.exe if built, else .py) and admin scripts to Program Files
New-Item -Path $InstallDir -ItemType Directory -Force | Out-Null
New-Item -Path $ScriptsDest -ItemType Directory -Force | Out-Null

$ShortcutPath = Join-Path $CommonPrograms "Nazar Guard.lnk"
$WshShell = New-Object -ComObject WScript.Shell
$Shortcut = $WshShell.CreateShortcut($ShortcutPath)
$Shortcut.WorkingDirectory = $InstallDir
$Shortcut.Description = "Nazar Guard Protection Status & Add-Only Blocker (All Users)"

if ($UseExeMode) {
    Copy-Item -Path $ServiceExeSrc -Destination (Join-Path $InstallDir "NazarGuardService.exe") -Force
    Copy-Item -Path $AppExeSrc     -Destination (Join-Path $InstallDir "NazarGuardApp.exe") -Force
    Copy-Item -Path $AdminExeSrc   -Destination (Join-Path $InstallDir "NazarGuardAdmin.exe") -Force
    Copy-Item -Path $AgentExeSrc   -Destination (Join-Path $InstallDir "NazarGuardAgent.exe") -Force
    $Shortcut.TargetPath = (Join-Path $InstallDir "NazarGuardApp.exe")
    $Shortcut.Arguments  = ""
} else {
    $ServiceDirDest = Join-Path $InstallDir "service"
    New-Item -Path $ServiceDirDest -ItemType Directory -Force | Out-Null
    Copy-Item -Path (Join-Path $ProjectRoot "service\*.py") -Destination $ServiceDirDest -Force
    $AgentDirDest = Join-Path $InstallDir "agent"
    New-Item -Path $AgentDirDest -ItemType Directory -Force | Out-Null
    Copy-Item -Path (Join-Path $ProjectRoot "agent\*.py") -Destination $AgentDirDest -Force
    Copy-Item -Path (Join-Path $ProjectRoot "nazar_guard_admin.py") -Destination $InstallDir -Force
    Copy-Item -Path (Join-Path $ProjectRoot "nazar_guard_app.py") -Destination $InstallDir -Force
    Copy-Item -Path (Join-Path $ProjectRoot "requirements.txt") -Destination $InstallDir -Force
    $Shortcut.TargetPath = $ResolvedPython
    $Shortcut.Arguments  = "`"$InstallDir\nazar_guard_app.py`""
}
$Shortcut.Save()
Write-Host "[OK] Created all-users Start Menu shortcut: $ShortcutPath" -ForegroundColor Green

if ($CreateDesktopShortcut) {
    $DesktopShortcutPath = Join-Path $CommonDesktop "Nazar Guard.lnk"
    $DeskShortcut = $WshShell.CreateShortcut($DesktopShortcutPath)
    $DeskShortcut.TargetPath = $Shortcut.TargetPath
    $DeskShortcut.Arguments = $Shortcut.Arguments
    $DeskShortcut.WorkingDirectory = $InstallDir
    $DeskShortcut.Description = "Nazar Guard Protection Status & Add-Only Blocker"
    $DeskShortcut.Save()
    Write-Host "[OK] Created all-users Desktop shortcut: $DesktopShortcutPath" -ForegroundColor Green
}

# Copy maintenance scripts so Admin-only uninstaller and verifier are always installed
Copy-Item -Path (Join-Path $PSScriptRoot "uninstall.ps1")       -Destination (Join-Path $ScriptsDest "uninstall.ps1") -Force
Copy-Item -Path (Join-Path $PSScriptRoot "verify-security.ps1") -Destination (Join-Path $ScriptsDest "verify-security.ps1") -Force
Write-Host "[OK] Installed core application files to $InstallDir (EXE mode: $UseExeMode)" -ForegroundColor Green

# 3. Initialize protected ProgramData directories (preserve existing admin configs on upgrade)
foreach ($dir in @($DataDir, $ConfigDir, $CacheDir, $LogDir, $PublicDir)) {
    New-Item -Path $dir -ItemType Directory -Force | Out-Null
}
foreach ($file in @("config.json", "manual_domains.txt", "keywords.txt", "allowlist.txt", "url_blocklist.txt", "url_allowlist.txt", "extension_allowlist.txt")) {
    $dest = Join-Path $ConfigDir $file
    if (-not (Test-Path $dest)) {
        Copy-Item -Path (Join-Path $ProjectRoot "config\$file") -Destination $dest -Force
        Write-Host "[OK] Created default config: $dest" -ForegroundColor Green
    } else {
        Write-Host "[KEEP] Existing config preserved: $dest" -ForegroundColor DarkGray
    }
}

# Upgrades keep existing lists, so append any new default entries they are missing
foreach ($listName in @("keywords.txt", "url_blocklist.txt", "url_allowlist.txt")) {
    $ListDest = Join-Path $ConfigDir $listName
    $ListSrc  = Join-Path $ProjectRoot "config\$listName"
    if ((Test-Path $ListDest) -and (Test-Path $ListSrc)) {
        $have = @(Get-Content $ListDest -Encoding UTF8 | ForEach-Object { $_.Trim() })
        $missing = @(Get-Content $ListSrc -Encoding UTF8 | ForEach-Object { $_.Trim() } | Where-Object { $_ -and ($_ -notmatch "^#") -and ($have -notcontains $_) })
        if ($missing.Count -gt 0) {
            Add-Content -Path $ListDest -Value (@("") + $missing) -Encoding UTF8
            Write-Host "[OK] Merged $($missing.Count) new default entries into $listName" -ForegroundColor Green
        }
    }
}

# Upgrade config.json safely: keep user filter lists & toggle, enable hosts guard + backup upstreams
$CfgDest = Join-Path $ConfigDir "config.json"
if (Test-Path $CfgDest) {
    try {
        $cfgObj = Get-Content $CfgDest -Raw -Encoding UTF8 | ConvertFrom-Json
        # Disable heavy hosts blocking by default (Local DNS handles blocking much faster).
        $cfgObj.enable_hosts_blocking = $false
        if ($cfgObj.dns_server) {
            $curUp = @($cfgObj.dns_server.upstreams)
            foreach ($u in @("1.1.1.3", "1.0.0.3", "94.140.14.15", "94.140.15.16")) {
                if ($curUp -notcontains $u) { $curUp += $u }
            }
            $cfgObj.dns_server.upstreams = $curUp
            $cfgObj.dns_server.upstream_timeout_seconds = 1.2
        }
        # Set-Content -Encoding UTF8 adds a BOM on PowerShell 5.1; write without one.
        $json = $cfgObj | ConvertTo-Json -Depth 10
        [IO.File]::WriteAllText($CfgDest, $json, (New-Object Text.UTF8Encoding($false)))
        Write-Host "[OK] Upgraded config.json (fast DNS cache mode + fallback upstreams)." -ForegroundColor Green
    } catch {
        Write-Host "[WARN] Could not auto-upgrade config.json: $_" -ForegroundColor Yellow
    }
}

# Remove per-user Edge policies that conflict with the machine policies (backup first)
& (Join-Path $PSScriptRoot "migrate-user-policies.ps1") -BackupDir (Join-Path $DataDir "backup")

# 4. Optionally copy Edge extension + read-only Native Messaging Host
if ($InstallExtension) {
    $ExtDest  = Join-Path $InstallDir "extension"
    $HostDest = Join-Path $InstallDir "native_host"
    if (Test-Path $ExtDest) { Remove-Item -Path $ExtDest -Recurse -Force }
    New-Item -Path $HostDest -ItemType Directory -Force | Out-Null

    # Installer staging keeps extension inside the package; the repo keeps it beside windows/
    $ExtSrc = Join-Path $ProjectRoot "extension"
    if (-not (Test-Path $ExtSrc)) { $ExtSrc = Join-Path (Split-Path -Parent $ProjectRoot) "extension" }
    Copy-Item -Path $ExtSrc -Destination $ExtDest -Recurse -Force

    if ($HostExePresent) {
        $HostExeDest = Join-Path $HostDest "NazarGuardHost.exe"
        Copy-Item -Path $HostExeSrc -Destination $HostExeDest -Force
        $WrapperCmd = "@echo off`r`n`"$HostExeDest`"`r`n"
    } else {
        $HostPyDest = Join-Path $HostDest "nazar_guard_host.py"
        Copy-Item -Path (Join-Path $ProjectRoot "native_host\nazar_guard_host.py") -Destination $HostPyDest -Force
        $WrapperCmd = "@echo off`r`n`"$ResolvedPython`" `"$HostPyDest`"`r`n"
    }
    Set-Content -Path (Join-Path $HostDest "nazar_guard_host.cmd") -Value $WrapperCmd -Encoding ASCII
    Write-Host "[OK] Installed optional Edge extension files to $ExtDest" -ForegroundColor Green
    Write-Host "[OK] Installed read-only Native Messaging Host to $HostDest (EXE: $HostExePresent)" -ForegroundColor Green

    if ($ExtensionId -match '^[a-p]{32}$') {
        $TemplatePath = Join-Path $ProjectRoot "native_host\com.nazarguard.host.json.template"
        $ManifestJson = (Get-Content $TemplatePath -Raw).Replace("REPLACE_WITH_EXTENSION_ID", $ExtensionId.ToLower())
        $HostManifestPath = Join-Path $HostDest "com.nazarguard.host.json"
        Set-Content -Path $HostManifestPath -Value $ManifestJson -Encoding UTF8

        if (-not (Test-Path $NativeHostRegPath)) {
            New-Item -Path $NativeHostRegPath -Force | Out-Null
        }
        Set-ItemProperty -Path $NativeHostRegPath -Name "(default)" -Value $HostManifestPath -Type String
        Write-Host "[OK] Registered Edge Native Messaging Host machine-wide for extension ID: $ExtensionId" -ForegroundColor Green
    } else {
        Write-Host "[INFO] Pass -ExtensionId <32-char-id> to register Edge Native Messaging sync." -ForegroundColor Yellow
        Write-Host "[INFO] Reminder: Load $ExtDest in Edge, copy its ID, then re-run with -InstallExtension -ExtensionId <id>." -ForegroundColor Yellow
    }
}

# 5. Apply strict, language-independent NTFS ACLs using well-known SIDs
# Program Files: SYSTEM + Admins Full, ALL existing & future Users Read & Execute
& icacls.exe $InstallDir /inheritance:r /grant:r "${SidSystem}:(OI)(CI)F" "${SidAdmins}:(OI)(CI)F" "${SidUsers}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to set NTFS ACL on $InstallDir" }

# ProgramData root (config/cache/logs): SYSTEM + Admins Full, ZERO access for Standard Users
& icacls.exe $DataDir /inheritance:r /grant:r "${SidSystem}:(OI)(CI)F" "${SidAdmins}:(OI)(CI)F" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to set NTFS ACL on $DataDir" }

# Explicit lock on config, cache, and logs subdirectories
foreach ($lockedSub in @($ConfigDir, $CacheDir, $LogDir)) {
    & icacls.exe $lockedSub /inheritance:r /grant:r "${SidSystem}:(OI)(CI)F" "${SidAdmins}:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set NTFS ACL on $lockedSub" }
}

# ProgramData\public: Read-only snapshot for the unprivileged Native Messaging Host
& icacls.exe $PublicDir /inheritance:r /grant:r "${SidSystem}:(OI)(CI)F" "${SidAdmins}:(OI)(CI)F" "${SidUsers}:(OI)(CI)RX" | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to set NTFS ACL on $PublicDir" }
Write-Host "[OK] Applied strict SID-based NTFS ACLs (ProgramData config/cache/logs Admin-only; Program Files & public Users RX)." -ForegroundColor Green

# 6. Register Windows Service system-wide via SCM
if ($UseExeMode) {
    $ServiceExe = Join-Path $InstallDir "NazarGuardService.exe"
    if (-not $existingSvc) {
        & $ServiceExe --startup auto install
        if ($LASTEXITCODE -ne 0) { throw "Failed to register $ServiceName from EXE." }
    } else {
        & $ServiceExe --startup auto update
        if ($LASTEXITCODE -ne 0) { throw "Failed to update $ServiceName from EXE." }
    }
} else {
    $ServiceScript = Join-Path $InstallDir "service\nazar_guard_service.py"
    $env:PYTHONPATH = $InstallDir
    if (-not $existingSvc) {
        & $ResolvedPython $ServiceScript --startup auto install
        if ($LASTEXITCODE -ne 0) { throw "Failed to register $ServiceName." }
    } else {
        & $ResolvedPython $ServiceScript --startup auto update
        if ($LASTEXITCODE -ne 0) { throw "Failed to update $ServiceName." }
    }
}

& sc.exe config $ServiceName start= auto obj= LocalSystem | Out-Null
& sc.exe failure $ServiceName reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null

# Lock Service DACL: SYSTEM + Administrators full control; Standard Users (BU) read/query only
$Sddl = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;BU)"
& sc.exe sdset $ServiceName $Sddl | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Failed to apply Service DACL on $ServiceName." }
Write-Host "[OK] Registered $ServiceName system-wide (Automatic, LocalSystem, failure recovery, locked DACL)." -ForegroundColor Green

# 7. Register machine-wide Add/Remove Programs entry (Administrator-only uninstall)
$UninstallCmd = "powershell.exe -NoProfile -ExecutionPolicy Bypass -File `"$ScriptsDest\uninstall.ps1`""
if (-not (Test-Path $UninstallRegPath)) {
    New-Item -Path $UninstallRegPath -Force | Out-Null
}
Set-ItemProperty -Path $UninstallRegPath -Name "DisplayName"     -Value "Nazar Guard Windows Protection" -Type String
Set-ItemProperty -Path $UninstallRegPath -Name "DisplayVersion"  -Value $AppVersion -Type String
Set-ItemProperty -Path $UninstallRegPath -Name "Publisher"       -Value "Nazar Guard" -Type String
Set-ItemProperty -Path $UninstallRegPath -Name "InstallLocation" -Value $InstallDir -Type String
Set-ItemProperty -Path $UninstallRegPath -Name "UninstallString" -Value $UninstallCmd -Type String
Set-ItemProperty -Path $UninstallRegPath -Name "NoModify"        -Value 1 -Type DWord
Set-ItemProperty -Path $UninstallRegPath -Name "NoRepair"        -Value 1 -Type DWord
if ($UseExeMode) {
    Set-ItemProperty -Path $UninstallRegPath -Name "DisplayIcon" -Value (Join-Path $InstallDir "NazarGuardApp.exe") -Type String
}
Write-Host "[OK] Registered machine-wide Add/Remove Programs entry (Admin-only uninstaller)." -ForegroundColor Green

# 8. Optional: Set system-wide family DNS on active physical adapters
if ($SetSystemDns) {
    $cfg = Get-Content (Join-Path $ConfigDir "config.json") -Raw | ConvertFrom-Json
    $dnsServers = @()
    if ($cfg.dns_server.enabled) {
        # Point Windows strictly to local loopback (IPv4 + IPv6) so Windows does not bypass
        # blocking via parallel queries to a secondary public or router/ISP IPv6 DNS server.
        $dnsServers += @($cfg.dns_server.bind_ip, "::1")
    } else {
        if ($cfg.dns.ipv4_servers) { $dnsServers += $cfg.dns.ipv4_servers }
        if ($cfg.dns.ipv6_servers) { $dnsServers += $cfg.dns.ipv6_servers }
    }
    if ($dnsServers.Count -gt 0) {
        $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback|Virtual" }
        foreach ($adapter in $adapters) {
            try {
                Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ServerAddresses $dnsServers
                Write-Host "[OK] Set system DNS on adapter '$($adapter.Name)' -> $($dnsServers -join ', ')" -ForegroundColor Green
            } catch {
                Write-Host "[WARN] Could not set DNS on adapter '$($adapter.Name)': $_" -ForegroundColor Yellow
            }
        }
        Clear-DnsClientCache
    }
}

# 9. Register SYSTEM self-healing watchdog task (auto-starts service if stopped/offline)
try {
    $WatchdogName = "NazarGuardWatchdog"
    $WatchdogCmd  = "if ((Get-Service -Name '$ServiceName' -ErrorAction SilentlyContinue).Status -ne 'Running') { Set-Service -Name '$ServiceName' -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service -Name '$ServiceName' -ErrorAction SilentlyContinue }"
    $Action   = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command `"$WatchdogCmd`""
    $TrigBoot = New-ScheduledTaskTrigger -AtStartup
    $TrigRep  = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2) -RepetitionDuration (New-TimeSpan -Days 3650)
    $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew
    Unregister-ScheduledTask -TaskName $WatchdogName -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
    Register-ScheduledTask -TaskName $WatchdogName -Action $Action -Trigger @($TrigBoot, $TrigRep) -Principal $Principal -Settings $Settings -Force | Out-Null
    Write-Host "[OK] Registered self-healing watchdog task: $WatchdogName (every 2 min)." -ForegroundColor Green
} catch {
    Write-Host "[WARN] Could not register watchdog task: $_" -ForegroundColor Yellow
}

# 10. Force-enable and start the service, then confirm it stays running.
# Registered after the watchdog so a failed start is still retried every 2 minutes.
& sc.exe failure $ServiceName reset= 60 actions= restart/2000/restart/2000/restart/5000 | Out-Null
$started = $false
for ($i = 1; $i -le 3; $i++) {
    try {
        Set-Service -Name $ServiceName -StartupType Automatic -ErrorAction Stop
        Start-Service -Name $ServiceName -ErrorAction Stop
        (Get-Service -Name $ServiceName).WaitForStatus("Running", [TimeSpan]::FromSeconds(25))
        # RUNNING is reported before initialisation, so check again for an early crash
        Start-Sleep -Seconds 5
        if ((Get-Service -Name $ServiceName).Status -ne "Running") { throw "$ServiceName stopped right after starting." }
        $started = $true
        break
    } catch {
        Write-Host "[WARN] Start-Service attempt $i failed: $_" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
    }
}
if (-not $started) {
    throw "$ServiceName did not stay running. See $LogDir\service.log and the Windows Application event log."
}

Write-Host "[OK] $ServiceName is now RUNNING for ALL Windows users." -ForegroundColor Green
try { Stop-Transcript | Out-Null } catch {}
Write-Host "`nNext steps:" -ForegroundColor Cyan
Write-Host "  1. Run .\scripts\verify-security.ps1 as Administrator."
Write-Host "  2. Sign into a Standard User account and run .\scripts\verify-security.ps1 again."
