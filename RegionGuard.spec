# -*- mode: python ; coding: utf-8 -*-
# PyInstaller spec for building a portable single-file RegionGuard.exe on Windows.

import runpy

release = runpy.run_path('build_info.py')
metadata = release['capture']('windows')

a = Analysis(
    ['server.py'],
    pathex=['.'],
    binaries=[],
    datas=[('static', 'static'), (metadata, '.')],
    hiddenimports=['win_platform'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='RegionGuard',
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
)
