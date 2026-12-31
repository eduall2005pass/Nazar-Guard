# Moves conflicting per-user Edge policies out of the way. Run as Administrator.
param([Parameter(Mandatory = $true)][string]$BackupDir)
$ErrorActionPreference = "Stop"
$machine = "HKLM:\SOFTWARE\Policies\Microsoft\Edge"
New-Item -Path $BackupDir -ItemType Directory -Force | Out-Null

function Get-ListValues($path) {
    if (-not (Test-Path $path)) { return @() }
    $key = Get-Item $path
    return @($key.GetValueNames() | ForEach-Object { $key.GetValue($_) })
}

# Only hives of users who are currently signed in are loaded under HKEY_USERS
$sids = Get-ChildItem Registry::HKEY_USERS | Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' }
foreach ($sid in $sids.PSChildName) {
    $user = "Registry::HKEY_USERS\$sid\SOFTWARE\Policies\Microsoft\Edge"
    if (-not (Test-Path $user)) { continue }
    $file = Join-Path $BackupDir ("edge-{0}-{1}.reg" -f $sid, (Get-Date -Format "yyyyMMdd-HHmmss"))
    & reg.exe export "HKU\$sid\SOFTWARE\Policies\Microsoft\Edge" $file /y | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Backup failed for $sid; nothing removed." }

    # Extension rules are merged into the machine policy so they stay in force
    foreach ($name in "ExtensionInstallAllowlist", "ExtensionInstallBlocklist") {
        $merged = @((Get-ListValues "$machine\$name") + (Get-ListValues "$user\$name") | Select-Object -Unique)
        if ($merged.Count -gt 0) {
            New-Item -Path "$machine\$name" -Force | Out-Null
            for ($i = 0; $i -lt $merged.Count; $i++) {
                Set-ItemProperty -Path "$machine\$name" -Name "$($i + 1)" -Value $merged[$i] -Type String
            }
        }
    }
    foreach ($name in "URLBlocklist", "URLAllowlist", "ExtensionInstallAllowlist", "ExtensionInstallBlocklist") {
        if (Test-Path "$user\$name") { Remove-Item -Path "$user\$name" -Recurse -Force }
    }
    Remove-ItemProperty -Path $user -Name "ForceBingSafeSearch" -ErrorAction SilentlyContinue
    Write-Host "[OK] Cleared per-user Edge policies for $sid (backup: $file)"
}
