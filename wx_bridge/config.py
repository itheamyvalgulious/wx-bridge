"""Configuration, password hashing (scrypt), and runtime-editable settings."""
from __future__ import annotations

import copy
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

DEFAULT_BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CONFIG_FILE = DEFAULT_BASE_DIR / "server_config.json"

SCRYPT_N = 16384
SCRYPT_R = 8
SCRYPT_P = 1
SCRYPT_DKLEN = 32


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=SCRYPT_N,
        r=SCRYPT_R,
        p=SCRYPT_P,
        dklen=SCRYPT_DKLEN,
    )
    return f"scrypt${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n_s, r_s, p_s, salt_hex, hash_hex = stored.split("$", 5)
        if scheme != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        expected = bytes.fromhex(hash_hex)
        dk = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=int(n_s),
            r=int(r_s),
            p=int(p_s),
            dklen=len(expected),
        )
        return hmac.compare_digest(dk, expected)
    except Exception:
        return False


def default_wxdata_dir() -> Path:
    return Path.home() / "Documents" / "xwechat_files"


def default_config(base_dir: Path) -> dict[str, Any]:
    return {
        "server": {
            "host": "0.0.0.0",
            "port": 8443,
            "trust_proxy": False,
            "request_timeout_seconds": 30,
            "max_body_bytes": 65536,
            "log_file": str(base_dir / "https_server.log"),
        },
        "tls": {
            "enabled": True,
            "cert_file": str(base_dir / "certs" / "server.crt"),
            "key_file": str(base_dir / "certs" / "server.key"),
            "auto_generate": True,
            "extra_sans": [],
        },
        "auth": {
            "username": "admin",
            "password_hash": "",
            "jwt_secret": "",
            "jwt_ttl_seconds": 86400,
            "token_version": 1,
            "login_max_attempts": 5,
            "login_window_seconds": 300,
            "login_lockout_seconds": 900,
            "api_rate_limit_per_min": 240,
            "api_keys": [],
        },
        "wechat": {
            "data_dir": "",  # empty = auto-detect ~/Documents/xwechat_files
            "account": "",   # empty = auto-select active account matching keys
            "keys_file": str(base_dir / "all_keys.json"),
            "auto_extract_keys": True,
            "key_refresh_cooldown_seconds": 60,
            "image_aes_key": "",   # 16-char ASCII or 32-hex V2 .dat AES-128-ECB key
            "image_xor_key": "",   # hex byte e.g. "0x2c" (auto-detected if empty)
        },
        "archive": {
            "dir": str(base_dir / "archive"),
            "auto_sync": True,
            "sync_interval_seconds": 30,
            "archive_media_on_access": True,
            "archive_media_background": False,
        },
    }


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = dict(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = v
    return out


def save_config(cfg: dict[str, Any], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(cfg, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def load_or_init_config(
    config_path: Path | None = None,
    base_dir: Path | None = None,
) -> tuple[dict[str, Any], Path, str | None]:
    cfg_path = config_path or Path(os.environ.get("WX_BRIDGE_CONFIG", str(DEFAULT_CONFIG_FILE)))
    bdir = base_dir or cfg_path.parent
    cfg = default_config(bdir)
    dirty = False
    generated_password: str | None = None

    if cfg_path.exists():
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        cfg = _deep_merge(cfg, raw)
    else:
        dirty = True

    if not cfg["auth"].get("jwt_secret"):
        cfg["auth"]["jwt_secret"] = secrets.token_hex(32)
        dirty = True

    if not cfg["auth"].get("password_hash"):
        generated_password = secrets.token_urlsafe(18)
        cfg["auth"]["password_hash"] = hash_password(generated_password)
        dirty = True

    if os.environ.get("WX_DATA_DIR"):
        cfg["wechat"]["data_dir"] = os.environ["WX_DATA_DIR"]
    if os.environ.get("WX_KEYS_FILE"):
        cfg["wechat"]["keys_file"] = os.environ["WX_KEYS_FILE"]
    if os.environ.get("WX_ACCOUNT"):
        cfg["wechat"]["account"] = os.environ["WX_ACCOUNT"]
    if os.environ.get("WX_PORT"):
        cfg["server"]["port"] = int(os.environ["WX_PORT"])
    if os.environ.get("WX_HOST"):
        cfg["server"]["host"] = os.environ["WX_HOST"]
    if os.environ.get("WX_CERT_FILE"):
        cfg["tls"]["cert_file"] = os.environ["WX_CERT_FILE"]
    if os.environ.get("WX_KEY_FILE"):
        cfg["tls"]["key_file"] = os.environ["WX_KEY_FILE"]
    if os.environ.get("WX_ARCHIVE_DIR"):
        cfg["archive"]["dir"] = os.environ["WX_ARCHIVE_DIR"]

    if dirty:
        save_config(cfg, cfg_path)

    return cfg, cfg_path, generated_password


def safe_config_view(cfg: dict[str, Any]) -> dict[str, Any]:
    """Return a sanitized config copy safe to expose to the authenticated Admin UI."""
    view = copy.deepcopy(cfg)
    auth = view.get("auth", {})
    auth.pop("password_hash", None)
    auth.pop("jwt_secret", None)
    auth.pop("api_keys", None)
    wx = view.get("wechat", {})
    img_key = str(wx.get("image_aes_key") or "")
    wx["image_aes_key_configured"] = bool(img_key)
    wx["image_aes_key_masked"] = (img_key[:4] + "****" + img_key[-4:]) if len(img_key) >= 8 else ("****" if img_key else "")
    wx.pop("image_aes_key", None)
    return view


def resolve_wxdata_dir(cfg: dict[str, Any]) -> Path:
    custom = (cfg.get("wechat", {}).get("data_dir") or "").strip()
    if custom:
        return Path(custom).expanduser()
    return default_wxdata_dir()


def resolve_keys_file(cfg: dict[str, Any], base_dir: Path) -> Path:
    raw = (cfg.get("wechat", {}).get("keys_file") or "").strip()
    if not raw:
        return base_dir / "all_keys.json"
    p = Path(raw).expanduser()
    return p if p.is_absolute() else (base_dir / p)


def resolve_archive_dir(cfg: dict[str, Any], base_dir: Path) -> Path:
    raw = (cfg.get("archive", {}).get("dir") or "").strip()
    if not raw:
        return base_dir / "archive"
    p = Path(raw).expanduser()
    return p if p.is_absolute() else (base_dir / p)
