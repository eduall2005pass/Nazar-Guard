<#
  Nazar Guard Windows Protection System - Security & Machine-Wide Verification (v1.3.1)
  Windows 11 Pro | Windows PowerShell 5.1+

  Run as Administrator for full ACL/DACL/HKLM checks, then run again from a
  Standard User account to verify that read/write/stop/uninstall actions are denied.
#>

$ErrorActionPreference = "Continue"

$ServiceName       = "NazarGuardService"
$InstallDir        = "C:\Program Files\NazarGuard"
$DataDir           = "C:\ProgramData\NazarGuard"
$ConfigDir         = Join-Path $DataDir "config"
$PublicDir         = Join-Path $DataDir "public"
$HostsPath         = "C:\Windows\System32\drivers\etc\hosts"
$EdgePolicyPath    = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
$NativeHostRegPath = "HKLM:\SOFTWARE\Microsoft\Edge\NativeMessagingHosts\com.nazarguard.host"
$UninstallRegPath  = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\NazarGuard"
$FwRuleName        = "NazarGuard - Block Bypass DNS-over-TLS (TCP 853)"

$CommonPrograms = [Environment]::GetFolderPath("CommonPrograms")
if (-not $CommonPrograms) {
    $CommonPrograms = "C:\ProgramData\Microsoft\Windows\Start Menu\Programs"
}
$ShortcutPath = Join-Path $CommonPrograms "Nazar Guard.lnk"

$Results = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param([string]$Check, [string]$Status, [string]$Detail)
    $Results.Add([PSCustomObject]@{
        Status = $Status
        Check  = $Check
        Detail = $Detail
    })
}

function Invoke-NazarGuardIpc {
    param([string]$JsonPayload)
    $pipe = New-Object System.IO.Pipes.NamedPipeClientStream(".", "NazarGuardIPC", [System.IO.Pipes.PipeDirection]::InOut)
    try {
        $pipe.Connect(3000)
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($JsonPayload)
        $lenBytes = [System.BitConverter]::GetBytes([uint32]$bytes.Length)
        $pipe.Write($lenBytes, 0, 4)
        $pipe.Write($bytes, 0, $bytes.Length)
        $pipe.Flush()

        $respLenBuf = New-Object byte[] 4
        $read = $pipe.Read($respLenBuf, 0, 4)
        if ($read -lt 4) { return $null }
        $respLen = [System.BitConverter]::ToUInt32($respLenBuf, 0)
        $respBuf = New-Object byte[] $respLen
        $offset = 0
        while ($offset -lt $respLen) {
            $n = $pipe.Read($respBuf, $offset, ($respLen - $offset))
            if ($n -le 0) { break }
            $offset += $n
        }
        return ([System.Text.Encoding]::UTF8.GetString($respBuf, 0, $offset) | ConvertFrom-Json)
    } finally {
        $pipe.Dispose()
    }
}

# 1. Service existence, startup type, and running state (system-wide)
$svc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
Add-Check "Service Installed (System-Wide)" $(if ($svc) { "PASS" } else { "FAIL" }) $(if ($svc) { $svc.Name } else { "Not found" })
if ($svc) {
    $svcWmi = Get-CimInstance Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
    Add-Check "Service Running" $(if ($svc.Status -eq "Running") { "PASS" } else { "FAIL" }) "Status=$($svc.Status)"
    Add-Check "Service Auto-Start" $(if ($svcWmi.StartMode -eq "Auto") { "PASS" } else { "FAIL" }) "StartMode=$($svcWmi.StartMode)"
    Add-Check "Service Account" $(if ($svcWmi.StartName -eq "LocalSystem") { "PASS" } else { "FAIL" }) "Account=$($svcWmi.StartName)"
}

# 2. Service DACL check
$sddlOut = (& sc.exe sdshow $ServiceName 2>&1) -join " "
$daclLocked = $sddlOut -match "CCLCSWLOCRRC;;;BU"
Add-Check "Service DACL Locks Standard Users" $(if ($daclLocked) { "PASS" } else { "FAIL" }) $(if ($daclLocked) { "BU has read/query only" } else { $sddlOut })

# 3. Machine-wide Start Menu shortcut & Add/Remove Programs entry
Add-Check "All-Users Start Menu Shortcut" $(if (Test-Path $ShortcutPath) { "PASS" } else { "FAIL" }) $ShortcutPath
Add-Check "HKLM Add/Remove Programs Entry" $(if (Test-Path $UninstallRegPath) { "PASS" } else { "FAIL" }) $UninstallRegPath

# 4. NTFS protection checks
Add-Check "Install Dir Exists" $(if (Test-Path $InstallDir) { "PASS" } else { "FAIL" }) $InstallDir
if (Test-Path $InstallDir) {
    $aclText = (& icacls.exe $InstallDir 2>&1) -join " | "
    $usersReadOnly = ($aclText -match "(Users|S-1-5-32-545):\(OI\)\(CI\)\(RX\)") -and ($aclText -notmatch "(Users|S-1-5-32-545):[^|]*\((F|M|W)\)")
    Add-Check "Program Files ACL Read-Only for Users" $(if ($usersReadOnly) { "PASS" } else { "FAIL" }) "Checked $InstallDir"
}

if (Test-Path $PublicDir) {
    $pubAcl = (& icacls.exe $PublicDir 2>&1) -join " | "
    $pubRO = ($pubAcl -match "(Users|S-1-5-32-545):\(OI\)\(CI\)\(RX\)") -and ($pubAcl -notmatch "(Users|S-1-5-32-545):[^|]*\((F|M|W)\)")
    Add-Check "Public Snapshot ACL Read-Only for Users" $(if ($pubRO) { "PASS" } else { "FAIL" }) $PublicDir
}

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)

if ($isAdmin -and (Test-Path $ConfigDir)) {
    $cfgAcl = (& icacls.exe $ConfigDir 2>&1) -join " | "
    $noUsers = $cfgAcl -notmatch "(BUILTIN\\Users|Users|S-1-5-32-545):"
    Add-Check "ProgramData\config Admin-Only ACL" $(if ($noUsers) { "PASS" } else { "FAIL" }) $ConfigDir
}

if (-not $isAdmin) {
    try {
        Stop-Service -Name $ServiceName -ErrorAction Stop
        Add-Check "Standard User Cannot Stop Service" "FAIL" "Unexpectedly stopped service!"
    } catch {
        Add-Check "Standard User Cannot Stop Service" "PASS" "Access denied as expected"
    }
    try {
        Set-Content -Path (Join-Path $ConfigDir "tamper_test.txt") -Value "x" -ErrorAction Stop
        Add-Check "Standard User Cannot Write Config" "FAIL" "Unexpectedly wrote file!"
    } catch {
        Add-Check "Standard User Cannot Write Config" "PASS" "Access denied as expected"
    }
    try {
        Get-Content -Path (Join-Path $ConfigDir "config.json") -ErrorAction Stop | Out-Null
        Add-Check "Standard User Cannot Read Config" "FAIL" "Unexpectedly read config.json!"
    } catch {
        Add-Check "Standard User Cannot Read Config" "PASS" "Access denied as expected"
    }
    # Live backend IPC RBAC test (even with spoofed is_admin/role fields)
    try {
        $stResp = Invoke-NazarGuardIpc '{"action":"get_status"}'
        Add-Check "Standard User IPC get_status" $(if ($stResp -and $stResp.ok -and $stResp.role -eq "standard_user") { "PASS" } else { "FAIL" }) "Role=$($stResp.role)"

        $denyResp = Invoke-NazarGuardIpc '{"action":"remove_domain","value":"example.com","is_admin":true,"role":"administrator"}'
        Add-Check "Backend RBAC Blocks Spoofed remove_domain" $(if ($denyResp -and (-not $denyResp.ok) -and $denyResp.code -eq 403) { "PASS" } else { "FAIL" }) "Code=$($denyResp.code)"

        $denyToggle = Invoke-NazarGuardIpc '{"action":"set_protection_enabled","enabled":false,"is_admin":true}'
        Add-Check "Backend RBAC Blocks Spoofed Disable" $(if ($denyToggle -and (-not $denyToggle.ok) -and $denyToggle.code -eq 403) { "PASS" } else { "FAIL" }) "Code=$($denyToggle.code)"
    } catch {
        Add-Check "Standard User IPC RBAC Test" "FAIL" "$($_.Exception.Message)"
    }
}

# 5. Hosts file managed block
if (Test-Path $HostsPath) {
    $hostsText = Get-Content -Path $HostsPath -Raw -ErrorAction SilentlyContinue
    $hasMarkers = ($hostsText -match "# >>> NAZAR GUARD START >>>") -and ($hostsText -match "# <<< NAZAR GUARD END <<<")
    Add-Check "Hosts Managed Section Present" $(if ($hasMarkers) { "PASS" } else { "INFO" }) "Present=$hasMarkers (optional if DNS mode only)"
}

# 6. Edge Registry policies
if (Test-Path $EdgePolicyPath) {
    $ep = Get-ItemProperty -Path $EdgePolicyPath -ErrorAction SilentlyContinue
    Add-Check "Edge InPrivate Disabled" $(if ($ep.InPrivateModeAvailability -eq 1) { "PASS" } else { "FAIL" }) "InPrivateModeAvailability=$($ep.InPrivateModeAvailability)"
    Add-Check "Edge Guest Mode Disabled" $(if ($ep.BrowserGuestModeEnabled -eq 0) { "PASS" } else { "FAIL" }) "BrowserGuestModeEnabled=$($ep.BrowserGuestModeEnabled)"
    Add-Check "Edge SafeSearch Forced" $(if ($ep.ForceGoogleSafeSearch -eq 1) { "PASS" } else { "FAIL" }) "ForceGoogleSafeSearch=$($ep.ForceGoogleSafeSearch)"
    Add-Check "Edge YouTube Strict" $(if ($ep.ForceYouTubeRestrict -eq 2) { "PASS" } else { "FAIL" }) "ForceYouTubeRestrict=$($ep.ForceYouTubeRestrict)"
    $dohOk = ($ep.DnsOverHttpsMode -eq "secure" -and [bool]$ep.DnsOverHttpsTemplates) -or ($ep.DnsOverHttpsMode -eq "off")
    Add-Check "Edge DoH Locked" $(if ($dohOk) { "PASS" } else { "FAIL" }) "$($ep.DnsOverHttpsMode): $($ep.DnsOverHttpsTemplates)"
    Add-Check "Edge Force-Install Policy" $(if ($ep.ExtensionSettings) { "PASS" } else { "INFO" }) $(if ($ep.ExtensionSettings) { "Configured" } else { "Not set (extension may be removable)" })
} else {
    Add-Check "Edge Policies Present" "FAIL" "Registry key missing: $EdgePolicyPath"
}

# 7. Optional Edge extension & Native Messaging Host
$extDir = Join-Path $InstallDir "extension"
Add-Check "Optional Edge Extension Staged" $(if (Test-Path $extDir) { "PASS" } else { "INFO" }) $(if (Test-Path $extDir) { $extDir } else { "Not installed (optional)" })
Add-Check "Optional Native Messaging Host" $(if (Test-Path $NativeHostRegPath) { "PASS" } else { "INFO" }) $(if (Test-Path $NativeHostRegPath) { "Registered (read-only)" } else { "Not registered (optional)" })

# 8. Windows Defender Firewall rule
$fwOut = (& netsh.exe advfirewall firewall show rule name="$FwRuleName" 2>&1) -join " "
$fwActive = ($LASTEXITCODE -eq 0) -and ($fwOut -match "Block")
Add-Check "Firewall DoT Block Rule" $(if ($fwActive) { "PASS" } else { "FAIL" }) $FwRuleName

$Results | Format-Table -AutoSize
$failed = ($Results | Where-Object { $_.Status -eq "FAIL" }).Count
if ($failed -eq 0) {
    Write-Host "`nAll required security and machine-wide checks PASSED." -ForegroundColor Green
    exit 0
} else {
    Write-Host "`n$failed check(s) FAILED. Review the table above." -ForegroundColor Yellow
    exit 1
}
