@echo off
setlocal
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges...
    powershell.exe -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)
set "SCRIPT_DIR=%~dp0scripts"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%SCRIPT_DIR%\uninstall.ps1" -ResetDns %*
if %errorlevel% neq 0 (
    echo.
    echo [ERROR] Uninstall failed with exit code %errorlevel%.
    pause
    exit /b %errorlevel%
)
echo.
pause
