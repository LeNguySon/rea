# -*- mode: python ; coding: utf-8 -*-
import os

os.environ.setdefault("TIKTOK_REMOTE_SIGN_ONLY", "1")

a = Analysis(
    ['cli_entry_cloud.py'],
    pathex=['.'],
    binaries=[],
    datas=[],
    hiddenimports=[
        'sqlite3',
        'curl_cffi',
        'cryptography',
        'src.sdk',
        'src.legacy_cli_compat',
        'src.remote_mobile_signer',
        'src.signer',
        'src.ttencrypt',
        'src.device_register',
        'src.feature_suites',
        'src.transport_pipeline',
        'src.cookie_bridge',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PyQt5', 'PyQt6', 'numpy', 'pandas', 'scipy', 'matplotlib', 'IPython', 'tkinter', 'PIL', 'torch', 'cv2', 'src._local_crypto_fallback', 'Crypto', 'Crypto.Cipher'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='tiktok-re-cli',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name='tiktok-re-cli',
)
