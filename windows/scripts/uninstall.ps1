#requires -RunAsAdministrator
<#
  Nazar Guard Windows Protection System - Clean Administrator Uninstaller (v1.3.1)
  Windows 11 Pro | Windows PowerShell 5.1+

  Removes the machine-wide installation: service, running processes, all-users
  shortcuts, Add/Remove Programs entry, managed hosts-file block, firewall rule,
  Native Messaging registration, and Edge registry policies.
#>

param(
    [Parameter(Mandatory = $false)]
    [switch]$RemoveData,

    [Parameter(Mandatory = $false)]
    [switch]$ResetDns
)

$ErrorActionPreference = "Stop"

# Explicit runtime administrator guard (in addition to #requires -RunAsAdministrator)
$currentPrincipal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $currentPrincipal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "ERROR: Administrator privileges are required to uninstall Nazar Guard."
}

$InstallDir        = "C:\Program Files\NazarGuard"
$DataDir           = "C:\ProgramData\NazarGuard"
$ServiceName       = "NazarGuardService"
$HostsPath         = "C:\Windows\System32\drivers\etc\hosts"
$EdgePolicyPath    = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
$EdgeUrlBlPath     = "HKLM:\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist"
$NativeHostRegPath = "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.nazarguard.host"
$UninstallRegPath  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NazarGuard"
$FwRuleName        = "NazarGuard - Block Bypass DNS-over-TLS (TCP 853)"

$CommonPrograms = [Environment]::GetFolderPath("CommonPrograms")
if (-not $CommonPrograms) {
    $CommonPrograms = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
}
$CommonDesktop = [Environment]::GetFolderPath("CommonDesktopDirectory")
if (-not $CommonDesktop) {
    $CommonDesktop = "C:\Users\Public\Desktop"
}

Write-Host "=== Nazar Guard Machine-Wide Uninstaller (Admin Only) ===" -ForegroundColor Cyan

# 1. Stop running GUI/Host executables so files can be removed cleanly
foreach ($procName in @("NazarGuardApp", "NazarGuardHost", "NazarGuardAdmin")) {
    Get-Process -Name $procName -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
}

# 2. Stop & remove Windows Service
Unregister-ScheduledTask -TaskName "NazarGuardWatchdog" -Confirm:$false -ErrorAction SilentlyContinue | Out-Null
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne "Stopped") {
        Stop-Service -Name $ServiceName -Force
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(20))
    }
    & sc.exe delete $ServiceName | Out-Null
    Write-Host "[OK] Stopped and removed service: $ServiceName" -ForegroundColor Green
} else {
    Write-Host "[INFO] Service $ServiceName is not installed." -ForegroundColor DarkGray
}

Get-Process -Name "NazarGuardAgent" -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue

# 3. Remove managed section from hosts file (preserve everything else)
if (Test-Path $HostsPath) {
    $raw = Get-Content -Path $HostsPath -Raw
    $pattern = "(?s)# >>> NAZAR GUARD START >>>.*?# <<< NAZAR GUARD END <<<\r?\n?"
    $cleaned = [regex]::Replace($raw, $pattern, "").TrimEnd()
    if ($cleaned -ne $raw.TrimEnd()) {
        Set-Content -Path $HostsPath -Value ($cleaned + "`r`n") -Encoding UTF8
        Clear-DnsClientCache
        Write-Host "[OK] Removed Nazar Guard section from hosts file." -ForegroundColor Green
    }
}

# 4. Remove Nazar Guard Firewall rule
& netsh.exe advfirewall firewall delete rule name="$FwRuleName" | Out-Null
Write-Host "[OK] Removed firewall rule (if present): $FwRuleName" -ForegroundColor Green

# 5. Remove Native Messaging Host registration
if (Test-Path $NativeHostRegPath) {
    Remove-Item -Path $NativeHostRegPath -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[OK] Removed Edge Native Messaging Host registration." -ForegroundColor Green
}

# 6. Remove Edge policies managed by Nazar Guard
if (Test-Path $EdgePolicyPath) {
    $managedValues = @(
        "InPrivateModeAvailability",
        "BrowserGuestModeEnabled",
        "DeveloperToolsAvailability",
        "ForceGoogleSafeSearch",
        "ForceBingSafeSearch",
        "ForceYouTubeRestrict",
        "DnsOverHttpsMode",
        "DnsOverHttpsTemplates",
        "ExtensionSettings"
    )
    foreach ($val in $managedValues) {
        if (Get-ItemProperty -Path $EdgePolicyPath -Name $val -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -Path $EdgePolicyPath -Name $val -ErrorAction SilentlyContinue
        }
    }
    Write-Host "[OK] Removed Nazar Guard Edge policy values." -ForegroundColor Green
}
if (Test-Path $EdgeUrlBlPath) {
    Remove-Item -Path $EdgeUrlBlPath -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[OK] Removed Edge URLBlocklist subkey." -ForegroundColor Green
}

Remove-Item -Path "$EdgePolicyPath\URLAllowlist" -Recurse -Force -ErrorAction SilentlyContinue

# 7. Optional: Reset DNS back to automatic (DHCP)
if ($ResetDns) {
    $adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" -and $_.InterfaceDescription -notmatch "Loopback|Virtual" }
    foreach ($adapter in $adapters) {
        Set-DnsClientServerAddress -InterfaceIndex $adapter.ifIndex -ResetServerAddresses
        Write-Host "[OK] Reset DNS to DHCP on adapter: $($adapter.Name)" -ForegroundColor Green
    }
    Clear-DnsClientCache
}

# 8. Remove all-users Start Menu and Desktop shortcuts
foreach ($lnk in @((Join-Path $CommonPrograms "Nazar Guard.lnk"), (Join-Path $CommonDesktop "Nazar Guard.lnk"))) {
    if (Test-Path $lnk) {
        Remove-Item -Path $lnk -Force -ErrorAction SilentlyContinue
        Write-Host "[OK] Removed all-users shortcut: $lnk" -ForegroundColor Green
    }
}

# 9. Remove machine-wide Add/Remove Programs registry entry
if (Test-Path $UninstallRegPath) {
    Remove-Item -Path $UninstallRegPath -Recurse -Force -ErrorAction SilentlyContinue
    Write-Host "[OK] Removed Add/Remove Programs entry." -ForegroundColor Green
}

# 10. Remove Program Files (includes optional extension, native_host, and scripts)
if (Test-Path $InstallDir) {
    Remove-Item -Path $InstallDir -Recurse -Force
    Write-Host "[OK] Removed $InstallDir" -ForegroundColor Green
}

# 11. Optional: Remove ProgramData
if ($RemoveData -and (Test-Path $DataDir)) {
    Remove-Item -Path $DataDir -Recurse -Force
    Write-Host "[OK] Removed $DataDir" -ForegroundColor Green
} elseif (Test-Path $DataDir) {
    Write-Host "[KEEP] Configuration and logs preserved in $DataDir (use -RemoveData to delete)." -ForegroundColor Yellow
}

Write-Host "`nUninstall completed. Restart Microsoft Edge to reload policies." -ForegroundColor Cyan
