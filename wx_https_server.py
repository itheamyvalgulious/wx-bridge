#!/usr/bin/env python3
"""wx_https_server.py — Entry point for wx-bridge HTTPS WeChat Archive & Admin Server.

Usage:
  python wx_https_server.py                                          # Start HTTPS server + Web Admin UI
  python wx_https_server.py --set-auth -u admin -p <pass>            # Set username/password (revokes old JWTs)
  python wx_https_server.py --rotate-secret                          # Rotate JWT signing secret
  python wx_https_server.py --extract-keys                           # Extract WeChat DB keys (read-only)
  python wx_https_server.py --gen-cert                               # Regenerate self-signed TLS cert
  python wx_https_server.py --decrypt-backup in.wxbak -p pw -o a.db  # Decrypt standalone .wxbak backup
"""
from __future__ import annotations

import argparse
import io
import json
import secrets
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

from wx_bridge.archive import decrypt_backup_bytes  # noqa: E402
from wx_bridge.config import (  # noqa: E402
    hash_password,
    load_or_init_config,
    resolve_archive_dir,
    resolve_keys_file,
    resolve_wxdata_dir,
    save_config,
)
from wx_bridge.engine import WeChatEngine  # noqa: E402
from wx_bridge.keys import extract_keys_from_weixin  # noqa: E402
from wx_bridge.server import make_logger, run_server  # noqa: E402
from wx_bridge.tls import ensure_tls_files  # noqa: E402


def _setup_utf8_stdio() -> None:
    for name in ("stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None and hasattr(stream, "buffer"):
            try:
                setattr(sys, name, io.TextIOWrapper(stream.buffer, encoding="utf-8", errors="replace"))
            except Exception:
                pass


def main() -> int:
    _setup_utf8_stdio()

    ap = argparse.ArgumentParser(description="wx-bridge HTTPS WeChat Archive & Admin Server")
    ap.add_argument("--config", type=Path, default=BASE_DIR / "server_config.json", help="Path to server_config.json")
    ap.add_argument("--host", help="Bind address override")
    ap.add_argument("--port", type=int, help="Port override")
    ap.add_argument("--data-dir", help="Custom WeChat xwechat_files directory")
    ap.add_argument("--keys-file", help="Custom all_keys.json path")
    ap.add_argument("--archive-dir", help="Custom independent archive directory")
    ap.add_argument("--account", help="Explicit WeChat account folder name")
    ap.add_argument("--cert", help="Custom TLS certificate PEM path")
    ap.add_argument("--key", help="Custom TLS private key PEM path")
    ap.add_argument("--no-tls", action="store_true", help="Disable TLS (ONLY behind a TLS reverse proxy)")
    ap.add_argument("--no-auto-extract", action="store_true", help="Disable automatic Weixin.exe key extraction")

    ap.add_argument("--set-auth", action="store_true", help="Update username/password in config and exit")
    ap.add_argument("-u", "--username", help="Username for --set-auth")
    ap.add_argument("-p", "--password", help="Password for --set-auth or --decrypt-backup")
    ap.add_argument("--rotate-secret", action="store_true", help="Rotate JWT secret and exit")
    ap.add_argument("--extract-keys", action="store_true", help="Extract & verify DB keys from running Weixin.exe and exit")
    ap.add_argument("--gen-cert", action="store_true", help="Regenerate self-signed TLS cert and exit")
    ap.add_argument("--extra-san", action="append", default=[], help="Extra SAN (domain/IP) for --gen-cert")
    ap.add_argument("--decrypt-backup", type=Path, help="Decrypt a .wxbak encrypted archive backup")
    ap.add_argument("-o", "--output", type=Path, help="Output .db path for --decrypt-backup")
    args = ap.parse_args()

    if args.decrypt_backup:
        if not args.password:
            print("Error: -p <passphrase> is required for --decrypt-backup", file=sys.stderr)
            return 1
        out_p = args.output or args.decrypt_backup.with_suffix(".db")
        plain = decrypt_backup_bytes(args.decrypt_backup.read_bytes(), args.password)
        out_p.write_bytes(plain)
        print(f"Decrypted backup to {out_p} ({len(plain)} bytes)")
        return 0

    cfg, cfg_path, generated_pw = load_or_init_config(config_path=args.config, base_dir=BASE_DIR)

    if args.host:
        cfg["server"]["host"] = args.host
    if args.port:
        cfg["server"]["port"] = args.port
    if args.data_dir:
        cfg["wechat"]["data_dir"] = args.data_dir
    if args.keys_file:
        cfg["wechat"]["keys_file"] = args.keys_file
    if args.archive_dir:
        cfg["archive"]["dir"] = args.archive_dir
    if args.account:
        cfg["wechat"]["account"] = args.account
    if args.cert:
        cfg["tls"]["cert_file"] = args.cert
    if args.key:
        cfg["tls"]["key_file"] = args.key
    if args.no_tls:
        cfg["tls"]["enabled"] = False
    if args.no_auto_extract:
        cfg["wechat"]["auto_extract_keys"] = False
    if args.extra_san:
        existing_sans = list(cfg["tls"].get("extra_sans") or [])
        for s in args.extra_san:
            if s not in existing_sans:
                existing_sans.append(s)
        cfg["tls"]["extra_sans"] = existing_sans

    if args.set_auth:
        if args.username:
            cfg["auth"]["username"] = args.username
        pw = args.password or secrets.token_urlsafe(18)
        cfg["auth"]["password_hash"] = hash_password(pw)
        cfg["auth"]["token_version"] = int(cfg["auth"].get("token_version", 1)) + 1
        save_config(cfg, cfg_path)
        print(f"Updated credentials in {cfg_path}")
        print(f"  username: {cfg['auth']['username']}")
        if not args.password:
            print(f"  generated password: {pw}")
        print(f"  token_version: {cfg['auth']['token_version']} (all prior JWTs revoked)")
        return 0

    if args.rotate_secret:
        cfg["auth"]["jwt_secret"] = secrets.token_hex(32)
        cfg["auth"]["token_version"] = int(cfg["auth"].get("token_version", 1)) + 1
        save_config(cfg, cfg_path)
        print(f"Rotated JWT secret in {cfg_path}; all prior JWTs revoked.")
        return 0

    wxdata_dir = resolve_wxdata_dir(cfg)
    keys_file = resolve_keys_file(cfg, BASE_DIR)
    archive_dir = resolve_archive_dir(cfg, BASE_DIR)

    if args.extract_keys:
        res = extract_keys_from_weixin(wxdata_dir, keys_file, account=cfg["wechat"].get("account", ""))
        print(json.dumps(res, indent=2, ensure_ascii=False))
        return 0 if res.get("ok") else 1

    if args.gen_cert:
        save_config(cfg, cfg_path)
        cfile, kfile = ensure_tls_files(cfg["tls"], force_regenerate=True)
        print(f"Generated TLS cert: {cfile}\nGenerated TLS key:  {kfile}")
        return 0

    log_file = Path(cfg["server"]["log_file"]) if cfg["server"].get("log_file") else None
    log_fn = make_logger(log_file)

    def _persist_img_key(aes_key: str, xor_key: int | None) -> None:
        cfg["wechat"]["image_aes_key"] = aes_key
        if xor_key is not None:
            cfg["wechat"]["image_xor_key"] = hex(xor_key)
        save_config(cfg, cfg_path)

    engine = WeChatEngine(
        wxdata_dir=wxdata_dir,
        keys_file=keys_file,
        archive_dir=archive_dir,
        account=cfg["wechat"].get("account", ""),
        auto_extract_keys=bool(cfg["wechat"].get("auto_extract_keys", True)),
        key_refresh_cooldown=int(cfg["wechat"].get("key_refresh_cooldown_seconds", 60)),
        image_aes_key=str(cfg["wechat"].get("image_aes_key", "")),
        image_xor_key=str(cfg["wechat"].get("image_xor_key", "")),
        auto_sync=bool(cfg["archive"].get("auto_sync", True)),
        sync_interval_seconds=int(cfg["archive"].get("sync_interval_seconds", 30)),
        archive_media_on_access=bool(cfg["archive"].get("archive_media_on_access", True)),
        on_save_image_key=_persist_img_key,
        logger=log_fn,
    )
    run_server(cfg, cfg_path, BASE_DIR, engine, log_fn)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
