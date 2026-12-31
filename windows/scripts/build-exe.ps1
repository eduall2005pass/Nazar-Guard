<#
  Nazar Guard Windows Protection System - PyInstaller EXE Builder (v1.3.1)
  Compatible with Windows PowerShell 5.1+

  Builds standalone Windows executables from the PyInstaller .spec files:
    - dist\NazarGuardService.exe  (Windows SCM service)
    - dist\NazarGuardApp.exe      (Desktop tkinter GUI)
    - dist\NazarGuardAdmin.exe    (Administrator CLI)
    - dist\NazarGuardHost.exe     (Read-only Edge Native Messaging Host)

  Optionally compiles the Inno Setup Windows installer if ISCC.exe is installed:
    - dist\NazarGuard-Setup-1.3.1.exe

  Usage (PowerShell 5.1 on Windows 10/11):
    powershell -ExecutionPolicy Bypass -File .\scripts\build-exe.ps1
    powershell -ExecutionPolicy Bypass -File .\scripts\build-exe.ps1 -Clean -BuildInstaller
#>

param(
    [Parameter(Mandatory = $false)]
    [string]$PythonExe = "python",

    [Parameter(Mandatory = $false)]
    [switch]$Clean,

    [Parameter(Mandatory = $false)]
    [switch]$SkipTests,

    [Parameter(Mandatory = $false)]
    [switch]$SkipPipInstall,

    [Parameter(Mandatory = $false)]
    [switch]$BuildInstaller
)

$ErrorActionPreference = "Stop"

# Enforce Windows PowerShell 5.1 or newer
if ($PSVersionTable.PSVersion.Major -lt 5) {
    throw "PowerShell 5.1 or newer is required. Detected: $($PSVersionTable.PSVersion)"
}

$ProjectRoot = Split-Path -Parent $PSScriptRoot
$DistDir     = Join-Path $ProjectRoot "dist"
$BuildDir    = Join-Path $ProjectRoot "build"
$IconPng     = Join-Path $ProjectRoot "..\extension\src\assets\nazar-guard-128.png"
$IconIco     = Join-Path $BuildDir "nazar_guard.ico"

$Specs = @(
    @{ Name = "NazarGuardService"; Spec = "NazarGuardService.spec"; Exe = "NazarGuardService.exe" },
    @{ Name = "NazarGuardApp";     Spec = "NazarGuardApp.spec";     Exe = "NazarGuardApp.exe"     },
    @{ Name = "NazarGuardAdmin";   Spec = "NazarGuardAdmin.spec";   Exe = "NazarGuardAdmin.exe"   },
    @{ Name = "NazarGuardAgent";   Spec = "NazarGuardAgent.spec";   Exe = "NazarGuardAgent.exe"   },
    @{ Name = "NazarGuardHost";    Spec = "NazarGuardHost.spec";    Exe = "NazarGuardHost.exe"    }
)

Write-Host "=== Nazar Guard Windows EXE Builder (v1.3.1) ===" -ForegroundColor Cyan
Write-Host "[INFO] Project root: $ProjectRoot"
Write-Host "[INFO] PowerShell:   $($PSVersionTable.PSVersion)"

# 1. Verify we are running on Windows
$isWindowsHost = $true
if ($PSVersionTable.PSVersion.Major -ge 6) {
    $isWindowsHost = [bool]$IsWindows
}
if (-not $isWindowsHost) {
    throw "PyInstaller must be run on Windows to produce native Windows .exe binaries."
}

# 2. Resolve Python executable
$pythonCmd = Get-Command $PythonExe -ErrorAction SilentlyContinue
if (-not $pythonCmd) {
    throw "Python executable '$PythonExe' not found in PATH. Install Python 3.11+ (with tcl/tk) for all users and retry."
}
$ResolvedPython = $pythonCmd.Source
Write-Host "[INFO] Using Python: $ResolvedPython" -ForegroundColor Green

$pyVerOut = (& $ResolvedPython -c "import sys; print('%d.%d' % (sys.version_info[0], sys.version_info[1]))" 2>&1) -join ""
if ($LASTEXITCODE -ne 0) {
    throw "Failed to execute Python: $ResolvedPython"
}
Write-Host "[INFO] Python version: $pyVerOut"

# Check tkinter availability for NazarGuardApp.exe
& $ResolvedPython -c "import tkinter" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Python tkinter module is missing. Reinstall Python from python.org with 'tcl/tk and IDLE' enabled."
}

# 3. Verify all required project files and .spec files exist
$requiredFiles = @(
    "requirements-build.txt",
    "nazar_guard_app.py",
    "nazar_guard_admin.py",
    "service\nazar_guard_service.py",
    "native_host\nazar_guard_host.py",
    "NazarGuardService.spec",
    "NazarGuardApp.spec",
    "NazarGuardAdmin.spec",
    "NazarGuardHost.spec",
    "NazarGuardAgent.spec",
    "agent\title_agent.py"
)
foreach ($rel in $requiredFiles) {
    $full = Join-Path $ProjectRoot $rel
    if (-not (Test-Path $full)) {
        throw "Required file missing: $full"
    }
}

# 4. Install / verify build dependencies
if (-not $SkipPipInstall) {
    Write-Host "[INFO] Installing/verifying build dependencies (requirements-build.txt)..." -ForegroundColor Yellow
    & $ResolvedPython -m pip install --upgrade -r (Join-Path $ProjectRoot "requirements-build.txt")
    if ($LASTEXITCODE -ne 0) {
        throw "pip install failed for requirements-build.txt."
    }
}

# Verify pywin32 and PyInstaller are importable
& $ResolvedPython -c "import win32serviceutil, servicemanager, PyInstaller" 2>$null
if ($LASTEXITCODE -ne 0) {
    throw "Missing pywin32 or PyInstaller. Run without -SkipPipInstall or run: $ResolvedPython -m pip install -r requirements-build.txt"
}

# 5. Clean previous artifacts if requested
if ($Clean) {
    Write-Host "[INFO] Cleaning build\ and dist\..." -ForegroundColor Yellow
    if (Test-Path $BuildDir) { Remove-Item -Path $BuildDir -Recurse -Force }
    if (Test-Path $DistDir)  { Remove-Item -Path $DistDir  -Recurse -Force }
}

New-Item -Path $BuildDir -ItemType Directory -Force | Out-Null
New-Item -Path $DistDir  -ItemType Directory -Force | Out-Null

# 6. Optional: convert PNG icon to .ico if Pillow is installed
if ((Test-Path $IconPng) -and (-not (Test-Path $IconIco))) {
    $prevEap = $ErrorActionPreference; $ErrorActionPreference = "Continue"; & $ResolvedPython -c "from PIL import Image; img = Image.open(r'$IconPng'); img.save(r'$IconIco', format='ICO', sizes=[(16,16),(32,32),(48,48),(64,64),(128,128)])" 2>$null; $ErrorActionPreference = $prevEap
    if ($LASTEXITCODE -eq 0 -and (Test-Path $IconIco)) {
        Write-Host "[OK] Generated application icon: $IconIco" -ForegroundColor Green
    } else {
        Write-Host "[INFO] Pillow not installed; building EXEs without custom .ico icon." -ForegroundColor DarkGray
    }
}

# 7. Run unit tests before packaging
if (-not $SkipTests) {
    Write-Host "[INFO] Running unit tests..." -ForegroundColor Yellow
    Push-Location $ProjectRoot
    try {
        & $ResolvedPython -m unittest discover -s tests -v
        if ($LASTEXITCODE -ne 0) {
            throw "Unit tests failed. Fix failing tests or re-run with -SkipTests."
        }
    } finally {
        Pop-Location
    }
    Write-Host "[OK] All unit tests passed." -ForegroundColor Green
}

# 8. Build each executable using its PyInstaller .spec file
Push-Location $ProjectRoot
try {
    foreach ($item in $Specs) {
        $specPath = Join-Path $ProjectRoot $item.Spec
        $exePath  = Join-Path $DistDir $item.Exe
        if (Test-Path $exePath) {
            Remove-Item -Path $exePath -Force
        }

        Write-Host "`n[BUILD] $($item.Exe) from $($item.Spec)..." -ForegroundColor Cyan
        & $ResolvedPython -m PyInstaller --noconfirm --clean --distpath $DistDir --workpath $BuildDir $specPath
        if ($LASTEXITCODE -ne 0) {
            throw "PyInstaller failed while building $($item.Exe)."
        }

        if (-not (Test-Path $exePath)) {
            throw "PyInstaller completed but expected output was not found: $exePath"
        }

        $fileInfo = Get-Item -Path $exePath
        $hash = (Get-FileHash -Path $exePath -Algorithm SHA256).Hash
        $sizeMb = [Math]::Round($fileInfo.Length / 1MB, 2)
        Write-Host "[OK] Built $($item.Exe) ($sizeMb MB) SHA256=$hash" -ForegroundColor Green
    }
} finally {
    Pop-Location
}

# 9. Optional: Build Inno Setup single-file installer if ISCC.exe is present
$issPath = Join-Path $ProjectRoot "installer\NazarGuard.iss"
$isccCandidates = @(
    "ISCC.exe",
    "C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    "C:\Program Files\Inno Setup 6\ISCC.exe"
)
$isccPath = $null
foreach ($cand in $isccCandidates) {
    $cmd = Get-Command $cand -ErrorAction SilentlyContinue
    if ($cmd) {
        $isccPath = $cmd.Source
        break
    }
    if (Test-Path $cand) {
        $isccPath = $cand
        break
    }
}

if ($BuildInstaller) {
    if (-not (Test-Path $issPath)) {
        throw "Inno Setup script not found: $issPath"
    }
    if (-not $isccPath) {
        throw "Inno Setup compiler (ISCC.exe) not found. Install Inno Setup 6 or run without -BuildInstaller."
    }
    Write-Host "`n[INSTALLER] Compiling Inno Setup installer with $isccPath..." -ForegroundColor Cyan
    & $isccPath $issPath
    if ($LASTEXITCODE -ne 0) {
        throw "Inno Setup compilation failed."
    }
    $setupExe = Join-Path $DistDir "NazarGuard-Setup-1.3.12.exe"
    if (Test-Path $setupExe) {
        $setupHash = (Get-FileHash -Path $setupExe -Algorithm SHA256).Hash
        $setupMb   = [Math]::Round((Get-Item -Path $setupExe).Length / 1MB, 2)
        Write-Host "[OK] Built installer: $setupExe ($setupMb MB) SHA256=$setupHash" -ForegroundColor Green
    }
} elseif ($isccPath -and (Test-Path $issPath)) {
    Write-Host "`n[INFO] Inno Setup detected ($isccPath). Pass -BuildInstaller to compile dist\NazarGuard-Setup-1.3.1.exe." -ForegroundColor Yellow
}

Write-Host "`n=== Build Complete ===" -ForegroundColor Green
Write-Host "Executables located in: $DistDir"
Write-Host "Next step (run as Administrator): powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1 -SetSystemDns -RequireExe" -ForegroundColor Cyan
