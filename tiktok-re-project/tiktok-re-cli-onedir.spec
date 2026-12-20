# -*- mode: python ; coding: utf-8 -*-

import os
from pathlib import Path

_spec_root = Path(SPECPATH)
_catalog_path = _spec_root / "data" / "oem_device_catalog.json"
if not _catalog_path.is_file():
    raise RuntimeError(f"Fail-closed build violation: missing OEM catalog at {_catalog_path}")

hotmail_sdk_src = os.environ.get("HOTMAIL_OTP_SDK_PATH", r"D:\otpHotmail\src")
cli_pathex = ['.']
if os.path.isdir(hotmail_sdk_src):
    cli_pathex.append(hotmail_sdk_src)

a = Analysis(
    ['cli_entry.py'],
    pathex=cli_pathex,
    binaries=[],
    datas=[(str(_catalog_path), 'data')],
    hiddenimports=[
        'sqlite3',
        'curl_cffi',
        'Crypto',
        'cryptography',
        'src.sdk',
        'src.legacy_cli_compat',
        'src.signer',
        'src.ttencrypt',
        'src.device_register',
        'src.feature_suites',
        'src.vod_batch_finish',
        'src.transport_pipeline',
        'src.cookie_bridge',
        'src.oem_catalog',
        'hotmail_otp_sdk',
        'hotmail_otp_sdk.otp_extractor',
        'hotmail_otp_sdk.reader',
        'hotmail_otp_sdk.providers',
        'hotmail_otp_sdk.token_manager',
        'hotmail_otp_sdk.models',
        'hotmail_otp_sdk.parser',
        'hotmail_otp_sdk.exceptions',
        'html',
        'html.parser',
        'html.entities',
        'imaplib',
        'email',
        'email.message',
        'email.parser',
        'email.utils',
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=['PyQt5', 'PyQt6', 'numpy', 'pandas', 'scipy', 'matplotlib', 'IPython', 'tkinter', 'PIL', 'torch', 'cv2'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [('X utf8', None, 'OPTION')],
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
