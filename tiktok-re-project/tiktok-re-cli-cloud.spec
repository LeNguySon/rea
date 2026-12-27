# -*- mode: python ; coding: utf-8 -*-
import os

os.environ.setdefault("TIKTOK_REMOTE_SIGN_ONLY", "1")
from pathlib import Path
import importlib.util

_spec_root = Path(SPECPATH)
for _forbidden_rel in ("src/_local_crypto_fallback.py", "src/crypto_utils.py"):
    if (_spec_root / _forbidden_rel).exists():
        raise RuntimeError(f"Fail-closed Cloud-Thin build violation: forbidden file {_forbidden_rel!r} present in {_spec_root}")
_signer_py = _spec_root / "src" / "signer.py"
if _signer_py.exists():
    _signer_text = _signer_py.read_text(encoding="utf-8", errors="ignore")
    if "Cloud-Thin Signer Override" not in _signer_text or "_argus_mix" in _signer_text or "_ladon_keys" in _signer_text:
        raise RuntimeError("Fail-closed Cloud-Thin build violation: src/signer.py is not the Cloud-Thin override")
elif not list((_spec_root / "src").glob("signer*.pyd")):
    raise RuntimeError("Fail-closed Cloud-Thin build violation: missing src/signer.py and signer*.pyd")

_ttencrypt_py = _spec_root / "src" / "ttencrypt.py"
if _ttencrypt_py.exists():
    _ttencrypt_text = _ttencrypt_py.read_text(encoding="utf-8", errors="ignore")
    if "Cloud-Thin TTEncrypt" not in _ttencrypt_text:
        raise RuntimeError("Fail-closed Cloud-Thin build violation: src/ttencrypt.py is not the Cloud-Thin override")
elif not list((_spec_root / "src").glob("ttencrypt*.pyd")):
    raise RuntimeError("Fail-closed Cloud-Thin build violation: missing src/ttencrypt.py and ttencrypt*.pyd")
_catalog_path = _spec_root / "data" / "oem_device_catalog.json"
if not _catalog_path.is_file():
    raise RuntimeError(f"Fail-closed build violation: missing OEM catalog at {_catalog_path}")
hotmail_sdk_src = os.environ.get("HOTMAIL_OTP_SDK_PATH", r"D:\otpHotmail\src")
signing_sdk_src = os.environ.get("TIKTOK_SIGNING_SDK_PATH", r"D:\SDKtiktok\src")
cli_pathex = ['.']
if os.path.isdir(hotmail_sdk_src):
    cli_pathex.append(hotmail_sdk_src)
elif importlib.util.find_spec("hotmail_otp_sdk") is None:
    raise RuntimeError(f"hotmail_otp_sdk not found at {hotmail_sdk_src!r} or in site-packages")
if importlib.util.find_spec("tiktok_signing_sdk") is None:
    if os.path.isdir(signing_sdk_src):
        cli_pathex.append(signing_sdk_src)
    else:
        raise RuntimeError(f"tiktok_signing_sdk not found at {signing_sdk_src!r} or in site-packages")

a = Analysis(
    ['cli_entry_cloud.py'],
    pathex=cli_pathex,
    binaries=[],
    datas=[(str(_catalog_path), 'data')],
    hiddenimports=[
        *[f"src.{_p.stem}" for _p in sorted((_spec_root / "src").glob("*.py")) if _p.stem != "__init__"],
        'sqlite3',
        'primp',
        'curl_cffi',
        'cryptography',
        'zoneinfo',
        'uuid',
        'dataclasses',
        'concurrent.futures',
        'http.cookies',
        'urllib.parse',
        'urllib.request',
        'urllib.error',
        'ssl',
        'gzip',
        'hmac',
        'src.sdk',
        'src.legacy_cli_compat',
        'src.remote_mobile_signer',
        'src.signer',
        'src.ttencrypt',
        'src.device_register',
        'src.feature_suites',
        'src.vod_batch_finish',
        'src.transport_pipeline',
        'src.cookie_bridge',
        'src.oem_catalog',
        'src.security_2fa_passkey',
        'cryptography.hazmat.primitives.asymmetric.ec',
        'cryptography.hazmat.primitives.hashes',
        'hotmail_otp_sdk',
        'hotmail_otp_sdk.otp_extractor',
        'hotmail_otp_sdk.reader',
        'hotmail_otp_sdk.providers',
        'hotmail_otp_sdk.token_manager',
        'hotmail_otp_sdk.models',
        'hotmail_otp_sdk.parser',
        'hotmail_otp_sdk.exceptions',
        'tiktok_signing_sdk',
        'tiktok_signing_sdk.actions',
        'tiktok_signing_sdk.c_abi_bridge',
        'tiktok_signing_sdk.client',
        'tiktok_signing_sdk.config',
        'tiktok_signing_sdk.constants',
        'tiktok_signing_sdk.device_vault',
        'tiktok_signing_sdk.errors',
        'tiktok_signing_sdk.models',
        'tiktok_signing_sdk.redaction',
        'tiktok_signing_sdk.registry',
        'tiktok_signing_sdk.routing',
        'tiktok_signing_sdk.validation',
        'tiktok_signing_sdk.transport',
        'tiktok_signing_sdk.transport.base',
        'tiktok_signing_sdk.transport.cloud',
        'tiktok_signing_sdk.transport.cloud_errors',
        'tiktok_signing_sdk.transport.local_unidbg',
        'tiktok_signing_sdk.transport.pool',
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
    excludes=['PyQt5', 'PyQt6', 'numpy', 'pandas', 'scipy', 'matplotlib', 'IPython', 'tkinter', 'PIL', 'torch', 'cv2', 'src._local_crypto_fallback', 'src.crypto_utils', 'Crypto', 'Crypto.Cipher', 'tiktok_signing_internal', 'mitm_toolkit'],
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
