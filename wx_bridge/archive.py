"""Independent persistent SQLite archive (wx_archive.db) decoupled from WeChat's encryption.

Stores all synced contacts, sessions, messages, rich link/media metadata, and sync
watermarks in standard plaintext SQLite so your data remains 100% readable forever
regardless of future WeChat updates. Also supports exporting snapshots encrypted with
your own independent passphrase (never WeChat's keys).
"""
from __future__ import annotations

import ctypes
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import struct
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

BACKUP_MAGIC = b"WXBAK001"  # 8B magic + 16B salt + 16B iv + ciphertext + 32B HMAC-SHA256

SCHEMA_SQL = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA foreign_keys=OFF;

CREATE TABLE IF NOT EXISTS meta_kv (
    k TEXT PRIMARY KEY,
    v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS contacts (
    username TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    remark TEXT NOT NULL DEFAULT '',
    nick_name TEXT NOT NULL DEFAULT '',
    alias TEXT NOT NULL DEFAULT '',
    type TEXT NOT NULL DEFAULT 'dm',
    notified INTEGER NOT NULL DEFAULT 1,
    muted INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS sessions (
    session_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'dm',
    notified INTEGER NOT NULL DEFAULT 1,
    muted INTEGER NOT NULL DEFAULT 0,
    pinned INTEGER NOT NULL DEFAULT 0,
    is_hidden INTEGER NOT NULL DEFAULT 0,
    unread_count INTEGER NOT NULL DEFAULT 0,
    last_timestamp INTEGER NOT NULL DEFAULT 0,
    sort_timestamp INTEGER NOT NULL DEFAULT 0,
    last_clear_unread_timestamp INTEGER NOT NULL DEFAULT 0,
    last_sender TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '',
    draft TEXT NOT NULL DEFAULT '',
    updated_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_sessions_sort ON sessions(sort_timestamp DESC, last_timestamp DESC);

CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_uid TEXT NOT NULL UNIQUE,
    session_id TEXT NOT NULL,
    local_id INTEGER NOT NULL DEFAULT 0,
    server_id INTEGER NOT NULL DEFAULT 0,
    sort_seq INTEGER NOT NULL DEFAULT 0,
    create_time INTEGER NOT NULL DEFAULT 0,
    sender_id TEXT NOT NULL DEFAULT '',
    sender_name TEXT NOT NULL DEFAULT '',
    is_self INTEGER NOT NULL DEFAULT 0,
    msg_type INTEGER NOT NULL DEFAULT 1,
    sub_type INTEGER NOT NULL DEFAULT 0,
    type_label TEXT NOT NULL DEFAULT 'text',
    text TEXT NOT NULL DEFAULT '',
    raw_content TEXT NOT NULL DEFAULT '',
    raw_source TEXT NOT NULL DEFAULT '',
    meta_json TEXT NOT NULL DEFAULT '{}',
    media_id TEXT NOT NULL DEFAULT '',
    media_kind TEXT NOT NULL DEFAULT '',
    media_stem TEXT NOT NULL DEFAULT '',
    media_md5 TEXT NOT NULL DEFAULT '',
    media_name TEXT NOT NULL DEFAULT '',
    media_size INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_msg_sess_time ON messages(session_id, create_time, sort_seq, local_id);
CREATE INDEX IF NOT EXISTS idx_msg_time ON messages(create_time DESC);
CREATE INDEX IF NOT EXISTS idx_msg_media_id ON messages(media_id) WHERE media_id != '';

CREATE TABLE IF NOT EXISTS sync_cursors (
    shard_table TEXT PRIMARY KEY,
    max_local_id INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER NOT NULL DEFAULT 0
);
"""


class ArchiveStore:
    """Thread-safe wrapper around our independent plaintext SQLite archive."""

    def __init__(self, archive_dir: Path):
        self.archive_dir = archive_dir
        self.media_dir = archive_dir / "media"
        self.db_path = archive_dir / "wx_archive.db"
        self._write_lock = threading.RLock()
        self.archive_dir.mkdir(parents=True, exist_ok=True)
        self.media_dir.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._write_lock:
            conn = self._connect()
            try:
                conn.executescript(SCHEMA_SQL)
                conn.commit()
            finally:
                conn.close()

    def read(self, fn):
        conn = self._connect()
        try:
            return fn(conn)
        finally:
            conn.close()

    def write(self, fn):
        with self._write_lock:
            conn = self._connect()
            try:
                res = fn(conn)
                conn.commit()
                return res
            except Exception:
                conn.rollback()
                raise
            finally:
                conn.close()

    def get_stats(self) -> dict[str, Any]:
        def _q(conn: sqlite3.Connection) -> dict[str, Any]:
            c_cnt = conn.execute("SELECT count(*) FROM contacts").fetchone()[0]
            s_cnt = conn.execute("SELECT count(*) FROM sessions").fetchone()[0]
            m_cnt = conn.execute("SELECT count(*) FROM messages").fetchone()[0]
            med_cnt = conn.execute("SELECT count(*) FROM messages WHERE media_id != ''").fetchone()[0]
            min_ts, max_ts = conn.execute("SELECT min(create_time), max(create_time) FROM messages").fetchone()
            kv = {r[0]: r[1] for r in conn.execute("SELECT k, v FROM meta_kv")}
            return {
                "db_path": str(self.db_path),
                "db_size_bytes": self.db_path.stat().st_size if self.db_path.exists() else 0,
                "media_dir": str(self.media_dir),
                "contacts_count": c_cnt,
                "sessions_count": s_cnt,
                "messages_count": m_cnt,
                "media_messages_count": med_cnt,
                "earliest_msg_ts": int(min_ts or 0),
                "latest_msg_ts": int(max_ts or 0),
                "last_sync_at": int(kv.get("last_sync_at", 0) or 0),
                "last_sync_account": kv.get("last_sync_account", ""),
            }

        stats = self.read(_q)
        # Count archived plaintext media files on disk
        archived_files = 0
        archived_bytes = 0
        if self.media_dir.exists():
            for root, _dirs, fns in os.walk(self.media_dir):
                for fn in fns:
                    if fn.endswith(".tmp"):
                        continue
                    fp = Path(root) / fn
                    try:
                        archived_files += 1
                        archived_bytes += fp.stat().st_size
                    except OSError:
                        pass
        stats["archived_media_files"] = archived_files
        stats["archived_media_bytes"] = archived_bytes
        return stats

    def lookup_media_record(self, media_id: str) -> dict[str, Any] | None:
        def _q(conn: sqlite3.Connection) -> dict[str, Any] | None:
            row = conn.execute(
                "SELECT session_id, local_id, server_id, create_time, media_id, media_kind, "
                "media_stem, media_md5, media_name, media_size "
                "FROM messages WHERE media_id = ? LIMIT 1",
                (media_id,),
            ).fetchone()
            return dict(row) if row else None
        return self.read(_q)

    def create_snapshot_bytes(self) -> bytes:
        """Create a consistent SQLite backup snapshot in a temp file and return its bytes."""
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            tmp_path = Path(tf.name)
        try:
            src = self._connect()
            dst = sqlite3.connect(str(tmp_path))
            try:
                src.backup(dst)
            finally:
                dst.close()
                src.close()
            return tmp_path.read_bytes()
        finally:
            tmp_path.unlink(missing_ok=True)


# ============================================================
# Independent passphrase encryption (PBKDF2 + AES-256-CBC + HMAC-SHA256)
# Completely decoupled from WeChat's keys!
# ============================================================

def _cng_aes_cbc(key: bytes, iv: bytes, data: bytes, encrypt: bool) -> bytes:
    if sys.platform != "win32":
        raise RuntimeError("CNG AES-CBC backup encryption requires Windows")
    import ctypes.wintypes as wt

    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    _bcrypt.BCryptSetProperty.argtypes = [wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptEncrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    _bcrypt.BCryptDecrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    _bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    h_alg = wt.HANDLE()
    if _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        raise RuntimeError("BCryptOpenAlgorithmProvider failed")
    try:
        mode = "ChainingModeCBC\x00".encode("utf-16-le")
        _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0)
        hk = wt.HANDLE()
        if _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(hk), None, 0, key, len(key), 0) != 0:
            raise RuntimeError("BCryptGenerateSymmetricKey failed")
        try:
            ivb = ctypes.create_string_buffer(iv, len(iv))
            out = ctypes.create_string_buffer(len(data) + 32)
            rl = ctypes.c_ulong(0)
            fn = _bcrypt.BCryptEncrypt if encrypt else _bcrypt.BCryptDecrypt
            # BCRYPT_BLOCK_PADDING = 0x1
            if fn(hk, data, len(data), None, ivb, len(iv), out, len(out), ctypes.byref(rl), 0x1) != 0:
                raise RuntimeError("BCrypt AES-CBC operation failed")
            return out.raw[: rl.value]
        finally:
            _bcrypt.BCryptDestroyKey(hk)
    finally:
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def encrypt_backup_bytes(plain: bytes, passphrase: str) -> bytes:
    salt = secrets.token_bytes(16)
    iv = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    ct = _cng_aes_cbc(enc_key, iv, plain, encrypt=True)
    header = BACKUP_MAGIC + salt + iv
    tag = hmac.new(mac_key, header + ct, hashlib.sha256).digest()
    return header + ct + tag


def decrypt_backup_bytes(blob: bytes, passphrase: str) -> bytes:
    if len(blob) < 8 + 16 + 16 + 32 or not blob.startswith(BACKUP_MAGIC):
        raise ValueError("Invalid WXBAK backup header")
    salt = blob[8:24]
    iv = blob[24:40]
    ct = blob[40:-32]
    tag = blob[-32:]
    dk = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 200_000, dklen=64)
    enc_key, mac_key = dk[:32], dk[32:]
    expected = hmac.new(mac_key, blob[:-32], hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Wrong passphrase or corrupted backup file")
    return _cng_aes_cbc(enc_key, iv, ct, encrypt=False)
