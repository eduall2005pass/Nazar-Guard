# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for NazarGuardApp.exe (Desktop tkinter GUI)."""

from pathlib import Path

PROJECT_ROOT = Path(SPECPATH).resolve()
ICON_PATH = PROJECT_ROOT / "build" / "nazar_guard.ico"
LOGO_PNG = PROJECT_ROOT.parent / "extension" / "src" / "assets" / "nazar-guard-48.png"

block_cipher = None

hiddenimports = [
    "win32file",
    "pywintypes",
    "service",
    "service.ipc_client",
    "tkinter",
    "tkinter.ttk",
    "tkinter.messagebox",
]

datas = []
if LOGO_PNG.exists():
    datas.append((str(LOGO_PNG), "."))

a = Analysis(
    [str(PROJECT_ROOT / "nazar_guard_app.py")],
    pathex=[str(PROJECT_ROOT)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["unittest"],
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
    name="NazarGuardApp",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    icon=str(ICON_PATH) if ICON_PATH.exists() else None,
)
