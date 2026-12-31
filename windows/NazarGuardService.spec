# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for NazarGuardService.exe (Windows SCM Service)."""

from pathlib import Path

PROJECT_ROOT = Path(SPECPATH).resolve()
ICON_PATH = PROJECT_ROOT / "build" / "nazar_guard.ico"

block_cipher = None

hiddenimports = [
    "servicemanager",
    "win32service",
    "win32serviceutil",
    "win32event",
    "win32api",
    "win32con",
    "win32file",
    "win32pipe",
    "win32security",
    "win32timezone",
    "pywintypes",
    "winreg",
    "struct",
    "socket",
    "ssl",
    "http.client",
    "service",
    "service.blocklist_engine",
    "service.dns_server",
    "service.ipc_auth",
    "service.ipc_server",
    "service.windows_enforcer",
    "service.agent_monitor",
    "service.update_status",
    "win32job",
    "win32process",
    "win32profile",
    "win32ts",
]

a = Analysis(
    [str(PROJECT_ROOT / "service" / "nazar_guard_service.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=[],
    datas=[],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "unittest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="NazarGuardService",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH) if ICON_PATH.exists() else None,
)
