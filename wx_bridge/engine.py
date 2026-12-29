"""WeChat decryption, incremental sync into independent plaintext SQLite archive, media & query engine."""
from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import json
import re
import sqlite3
import struct
import sys
import threading
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .archive import ArchiveStore
from .keys import (
    PAGE_SZ,
    SALT_SZ,
    ImageKeyCaptureJob,
    discover_db_files,
    extract_keys_from_weixin,
    find_v2_jpeg_samples,
    get_weixin_pids,
    verify_existing_keys,
)
from .media import (
    MediaResolver,
    NeedsImageKeyError,
    extract_packed_filename,
    extract_packed_stem,
)

try:
    import zstandard as zstd
except ImportError:
    zstd = None

IV_SZ = 16
RESERVE_SZ = 80
SQLITE_HDR = b"SQLite format 3\x00"

MSG_TYPES: dict[int, str] = {
    1: "text",
    3: "image",
    34: "voice",
    42: "card",
    43: "video",
    47: "sticker",
    48: "location",
    49: "appmsg",
    50: "call",
    62: "minivideo",
    10000: "system",
    10002: "revoke",
}

APPMSG_SUB: dict[int, str] = {
    4: "applet",
    5: "link",
    6: "file",
    19: "forward",
    24: "note",
    33: "applet",
    36: "applet",
    51: "finder",
    57: "quote",
    62: "pat",
    2000: "transfer",
    2001: "redpacket",
}

OFFICIAL_PREFIXES = (
    "gh_",
    "brandsessionholder",
    "newsapp",
    "fmessage",
    "medianote",
    "floatbottle",
    "qmessage",
    "tmessage",
    "qqmail",
    "notifymessage",
    "mphelper",
    "weixinguanhaozhushou",
    "weixin",
)

_zstd_tls = threading.local()


def _decompress(blob: Any, ct: int) -> str:
    if blob is None:
        return ""
    if ct == 4 and zstd is not None and isinstance(blob, (bytes, bytearray)):
        zd = getattr(_zstd_tls, "zd", None)
        if zd is None:
            zd = zstd.ZstdDecompressor()
            _zstd_tls.zd = zd
        try:
            return zd.decompress(blob, max_output_size=20 * 1024 * 1024).decode("utf-8", "replace")
        except Exception:
            return bytes(blob).decode("utf-8", "replace")
    if isinstance(blob, (bytes, bytearray)):
        return bytes(blob).decode("utf-8", "replace")
    return str(blob)


class QueryError(Exception):
    def __init__(self, message: str, status: int = 400, details: Any = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.details = details


# ============================================================
# Windows CNG bcrypt.dll AES-256-CBC (reused handle per DB)
# ============================================================

if sys.platform == "win32":
    import ctypes.wintypes as wt

    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [
        ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong,
    ]
    _bcrypt.BCryptSetProperty.argtypes = [
        wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong,
    ]
    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [
        wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p, ctypes.c_ulong,
        ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong,
    ]
    _bcrypt.BCryptDecrypt.argtypes = [
        wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p,
        ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong,
        ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong,
    ]
    _bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]


class _AesCbcCtx:
    def __init__(self, key: bytes):
        if sys.platform != "win32":
            raise RuntimeError("CNG bcrypt decryption is only supported on Windows")
        self.h_alg = wt.HANDLE()
        st = _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(self.h_alg), "AES", None, 0)
        if st != 0:
            raise RuntimeError(f"BCryptOpenAlgorithmProvider failed: {st:#x}")
        mode = "ChainingModeCBC\x00".encode("utf-16-le")
        st = _bcrypt.BCryptSetProperty(self.h_alg, "ChainingMode", mode, len(mode), 0)
        if st != 0:
            _bcrypt.BCryptCloseAlgorithmProvider(self.h_alg, 0)
            raise RuntimeError(f"BCryptSetProperty failed: {st:#x}")
        self.h_key = wt.HANDLE()
        st = _bcrypt.BCryptGenerateSymmetricKey(
            self.h_alg, ctypes.byref(self.h_key), None, 0, key, len(key), 0
        )
        if st != 0:
            _bcrypt.BCryptCloseAlgorithmProvider(self.h_alg, 0)
            raise RuntimeError(f"BCryptGenerateSymmetricKey failed: {st:#x}")
        self._out = ctypes.create_string_buffer(PAGE_SZ)
        self._rl = ctypes.c_ulong(0)

    def decrypt_page(self, page: bytes, pgno: int) -> bytes:
        iv = page[PAGE_SZ - RESERVE_SZ : PAGE_SZ - RESERVE_SZ + IV_SZ]
        ivb = ctypes.create_string_buffer(iv, IV_SZ)
        if pgno == 1:
            ct = page[SALT_SZ : PAGE_SZ - RESERVE_SZ]
            st = _bcrypt.BCryptDecrypt(
                self.h_key, ct, len(ct), None, ivb, IV_SZ,
                self._out, len(ct), ctypes.byref(self._rl), 0,
            )
            if st != 0:
                raise RuntimeError(f"BCryptDecrypt failed on page 1: {st:#x}")
            return SQLITE_HDR + self._out.raw[: self._rl.value] + (b"\x00" * RESERVE_SZ)
        ct = page[: PAGE_SZ - RESERVE_SZ]
        st = _bcrypt.BCryptDecrypt(
            self.h_key, ct, len(ct), None, ivb, IV_SZ,
            self._out, len(ct), ctypes.byref(self._rl), 0,
        )
        if st != 0:
            raise RuntimeError(f"BCryptDecrypt failed on page {pgno}: {st:#x}")
        return self._out.raw[: self._rl.value] + (b"\x00" * RESERVE_SZ)

    def close(self) -> None:
        if getattr(self, "h_key", None):
            _bcrypt.BCryptDestroyKey(self.h_key)
            self.h_key = None
        if getattr(self, "h_alg", None):
            _bcrypt.BCryptCloseAlgorithmProvider(self.h_alg, 0)
            self.h_alg = None

    def __enter__(self) -> "_AesCbcCtx":
        return self

    def __exit__(self, *args: Any) -> None:
        self.close()


def parse_wal_committed(wal: bytes) -> tuple[list[tuple[int, bytes]], int | None]:
    if len(wal) < 32:
        return [], None
    magic, _fmt, psz, _ckpt, s1, s2 = struct.unpack_from(">6I", wal, 0)
    if magic not in (0x377F0682, 0x377F0683) or psz != PAGE_SZ:
        return [], None
    committed: list[tuple[int, bytes]] = []
    pending: list[tuple[int, bytes]] = []
    final_dbsize: int | None = None
    off = 32
    while off + 24 + psz <= len(wal):
        pgno, dbsz, fs1, fs2 = struct.unpack_from(">4I", wal, off)
        if (fs1, fs2) != (s1, s2):
            break
        page = wal[off + 24 : off + 24 + psz]
        if 1 <= pgno <= 20_000_000:
            pending.append((pgno, page))
        if dbsz > 0:
            committed.extend(pending)
            pending.clear()
            final_dbsize = dbsz
        off += 24 + psz
    return committed, final_dbsize


class _CachedWeChatDb:
    """In-memory live reader for a single encrypted WeChat SQLite DB + WAL."""

    def __init__(self, rel: str, db_path: Path):
        self.rel = rel
        self.db_path = db_path
        self.wal_path = Path(str(db_path) + "-wal")
        self.lock = threading.RLock()
        self.db_sig: tuple[int, int] | None = None
        self.wal_sig: tuple[int, int] | None = None
        self.enc_key_hex: str = ""
        self.base_img: bytearray | None = None
        self.conn: sqlite3.Connection | None = None
        self.last_refresh_ts: float = 0.0

    def _stat_sig(self, path: Path) -> tuple[int, int]:
        try:
            st = path.stat()
            return (st.st_mtime_ns, st.st_size)
        except OSError:
            return (0, 0)

    def has_changed(self) -> bool:
        return (
            self.conn is None
            or self.db_sig != self._stat_sig(self.db_path)
            or self.wal_sig != self._stat_sig(self.wal_path)
        )

    def invalidate(self) -> None:
        with self.lock:
            self.db_sig = None
            self.wal_sig = None
            self.base_img = None
            if self.conn is not None:
                try:
                    self.conn.close()
                except Exception:
                    pass
                self.conn = None

    def _rebuild(self, enc_key_hex: str) -> bool:
        db_sig = self._stat_sig(self.db_path)
        wal_sig = self._stat_sig(self.wal_path)
        if (
            self.conn is not None
            and self.enc_key_hex == enc_key_hex
            and self.db_sig == db_sig
            and self.wal_sig == wal_sig
        ):
            return False

        key_bytes = bytes.fromhex(enc_key_hex)
        with _AesCbcCtx(key_bytes) as aes:
            if self.base_img is None or self.db_sig != db_sig or self.enc_key_hex != enc_key_hex:
                raw_db = self.db_path.read_bytes()
                if raw_db[:16] == SQLITE_HDR:
                    base = bytearray(raw_db)
                else:
                    n = len(raw_db) // PAGE_SZ
                    base = bytearray(n * PAGE_SZ)
                    for i in range(n):
                        pg = raw_db[i * PAGE_SZ : (i + 1) * PAGE_SZ]
                        base[i * PAGE_SZ : (i + 1) * PAGE_SZ] = aes.decrypt_page(pg, i + 1)
                self.base_img = base
                self.db_sig = db_sig
                self.enc_key_hex = enc_key_hex

            img = bytearray(self.base_img)
            if wal_sig[1] > 32:
                try:
                    wal_bytes = self.wal_path.read_bytes()
                except OSError:
                    wal_bytes = b""
                frames, commit_dbsize = parse_wal_committed(wal_bytes)
                for pgno, enc_page in frames:
                    end_off = pgno * PAGE_SZ
                    if end_off > len(img):
                        img.extend(b"\x00" * (end_off - len(img)))
                    img[(pgno - 1) * PAGE_SZ : end_off] = aes.decrypt_page(enc_page, pgno)
                if commit_dbsize is not None and commit_dbsize * PAGE_SZ < len(img):
                    del img[commit_dbsize * PAGE_SZ :]

        if len(img) >= 20:
            img[18] = 1
            img[19] = 1

        new_conn = sqlite3.connect(":memory:", check_same_thread=False)
        try:
            new_conn.deserialize(bytes(img))
            new_conn.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
        except Exception:
            new_conn.close()
            raise

        old = self.conn
        self.conn = new_conn
        self.wal_sig = wal_sig
        self.last_refresh_ts = time.time()
        if old is not None:
            try:
                old.close()
            except Exception:
                pass
        return True

    def query(self, enc_key_hex: str, fn):
        with self.lock:
            for attempt in range(2):
                try:
                    self._rebuild(enc_key_hex)
                    assert self.conn is not None
                    return fn(self.conn)
                except sqlite3.DatabaseError:
                    self.invalidate()
                    if attempt == 0:
                        time.sleep(0.1)
                        continue
                    raise


# ============================================================
# Range parser (unified across endpoints)
# ============================================================

@dataclass
class RangeSpec:
    kind: str  # "none" | "time" | "unread" | "last"
    raw: str
    start: int | None = None
    end: int | None = None
    count: int | None = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {"kind": self.kind, "raw": self.raw}
        if self.start is not None:
            d["start"] = self.start
            d["start_iso"] = fmt_ts(self.start)
        if self.end is not None:
            d["end"] = self.end
            d["end_iso"] = fmt_ts(self.end)
        if self.count is not None:
            d["count"] = self.count
        return d


_DUR_RE = re.compile(r"^([+-]?)(\d+)\s*(s|m|h|d|w)$", re.IGNORECASE)
_DUR_MULT = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


def fmt_ts(ts: int) -> str:
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(ts).astimezone().isoformat(timespec="seconds")


def fmt_short_ts(ts: int) -> str:
    if not ts:
        return ""
    return dt.datetime.fromtimestamp(ts).strftime("%m-%d %H:%M")


def _parse_time_point(token: str, now: int, is_end: bool = False) -> int:
    s = token.strip()
    if not s or s.lower() == "now":
        return now
    if s.lower() == "today":
        t = dt.datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0)
        return int(t.timestamp()) + (86399 if is_end else 0)
    if s.lower() == "yesterday":
        t = dt.datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0) - dt.timedelta(days=1)
        return int(t.timestamp()) + (86399 if is_end else 0)
    m = _DUR_RE.match(s)
    if m:
        sign, val_s, unit = m.groups()
        delta = int(val_s) * _DUR_MULT[unit.lower()]
        return now + delta if sign == "+" else now - delta
    if re.fullmatch(r"\d{9,13}", s):
        v = int(s)
        return v // 1000 if v > 10_000_000_000 else v
    try:
        iso = s.replace(" ", "T")
        if iso.endswith("Z"):
            iso = iso[:-1] + "+00:00"
        if len(iso) == 10 and re.fullmatch(r"\d{4}-\d{2}-\d{2}", iso):
            d = dt.datetime.strptime(iso, "%Y-%m-%d")
            if is_end:
                d = d.replace(hour=23, minute=59, second=59)
            return int(d.timestamp())
        d = dt.datetime.fromisoformat(iso)
        return int(d.timestamp())
    except ValueError:
        raise QueryError(
            f"Invalid time value '{token}'. Use Unix timestamp, ISO-8601 (2026-12-28 or 2026-12-28T09:00:00), or relative (-2h, 24h, 7d)."
        )


def parse_range(raw: str | None, default: str | None = None, now: int | None = None) -> RangeSpec:
    now_ts = int(time.time()) if now is None else now
    s = (raw if raw is not None else (default or "")).strip()
    if not s or s.lower() == "all":
        return RangeSpec(kind="none", raw=s or "all")

    low = s.lower()
    if low == "unread":
        return RangeSpec(kind="unread", raw="unread")

    if low.startswith("last:"):
        try:
            n = int(low.split(":", 1)[1])
            if n <= 0 or n > 1000:
                raise ValueError
        except ValueError:
            raise QueryError("Invalid 'last:N' range (N must be 1..1000)")
        return RangeSpec(kind="last", raw=s, count=n)

    if low == "today":
        start = int(dt.datetime.fromtimestamp(now_ts).replace(hour=0, minute=0, second=0, microsecond=0).timestamp())
        return RangeSpec(kind="time", raw="today", start=start, end=now_ts)

    if low == "yesterday":
        today0 = dt.datetime.fromtimestamp(now_ts).replace(hour=0, minute=0, second=0, microsecond=0)
        y0 = today0 - dt.timedelta(days=1)
        return RangeSpec(kind="time", raw="yesterday", start=int(y0.timestamp()), end=int(today0.timestamp()) - 1)

    m = _DUR_RE.match(s)
    if m and m.group(1) != "+":
        delta = int(m.group(2)) * _DUR_MULT[m.group(3).lower()]
        return RangeSpec(kind="time", raw=s, start=now_ts - delta, end=now_ts)

    if ".." in s or "~" in s:
        sep = ".." if ".." in s else "~"
        left, right = s.split(sep, 1)
        start = _parse_time_point(left, now_ts, is_end=False) if left.strip() else 0
        end = _parse_time_point(right, now_ts, is_end=True) if right.strip() else now_ts
        if end < start:
            raise QueryError(f"Invalid range '{s}': end is earlier than start")
        return RangeSpec(kind="time", raw=s, start=start, end=end)

    raise QueryError(
        f"Unsupported range '{s}'. Supported: 30m, 1h, 24h, 7d, today, yesterday, unread, last:50, <start>..<end>."
    )


# ============================================================
# Rich message decoder (text + links + images + videos + files + voices)
# ============================================================

def _human_size(n_val: int | str | None) -> str:
    try:
        n = float(int(n_val or 0))
    except (ValueError, TypeError):
        return ""
    if n <= 0:
        return ""
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024.0
    return ""


def _xml_text(root: ET.Element, path: str) -> str:
    el = root.find(path)
    if el is not None and el.text:
        return el.text.strip()
    return ""


def _parse_xml_safe(text: str) -> ET.Element | None:
    idx = text.find("<")
    if idx < 0:
        return None
    try:
        return ET.fromstring(text[idx:].strip())
    except Exception:
        return None


def _strip_tags(s: str) -> str:
    return re.sub(r"<[^>]+>", "", s).strip()


def _make_media_id(prefix: str, session_id: str, server_id: int, local_id: int, stem: str, md5: str) -> str:
    seed = f"{prefix}:{stem or md5 or f'{session_id}:{server_id}:{local_id}'}"
    return f"{prefix}_{hashlib.sha1(seed.encode('utf-8')).hexdigest()[:16]}"


def decode_message_full(
    typ: int,
    sub: int,
    content: str,
    packed_bytes: bytes | None = None,
    session_id: str = "",
    server_id: int = 0,
    local_id: int = 0,
) -> tuple[str, str, dict[str, Any], dict[str, Any]]:
    """Decode message body into (type_label, clean_text, meta_dict, media_record_dict)."""
    base_type = MSG_TYPES.get(typ, f"type{typ}")
    type_label = f"{base_type}/{APPMSG_SUB.get(sub, sub)}" if typ == 49 else base_type
    meta: dict[str, Any] = {}
    media: dict[str, Any] = {
        "media_id": "", "media_kind": "", "media_stem": "",
        "media_md5": "", "media_name": "", "media_size": 0,
    }

    if typ == 1:
        return type_label, content.strip(), meta, media

    if typ == 3:  # image
        stem = extract_packed_stem(packed_bytes)
        md5 = ""
        root = _parse_xml_safe(content)
        if root is not None:
            img_el = root.find(".//img")
            if img_el is not None:
                md5 = (img_el.attrib.get("md5") or img_el.attrib.get("cdnthumbmd5") or "").strip().lower()
                if img_el.attrib.get("length"):
                    try:
                        media["media_size"] = int(img_el.attrib["length"])
                    except ValueError:
                        pass
                w = img_el.attrib.get("cdnthumbwidth")
                h = img_el.attrib.get("cdnthumbheight")
                if w and h:
                    meta["thumb_size"] = f"{w}x{h}"
        mid = _make_media_id("img", session_id, server_id, local_id, stem, md5)
        media.update({"media_id": mid, "media_kind": "image", "media_stem": stem, "media_md5": md5})
        return type_label, "[图片]", meta, media

    if typ == 34:  # voice
        root = _parse_xml_safe(content)
        sec_str = ""
        if root is not None:
            vm = root.find(".//voicemsg")
            if vm is not None and vm.attrib.get("voicelength"):
                try:
                    sec = round(int(vm.attrib["voicelength"]) / 1000.0, 1)
                    meta["duration_sec"] = sec
                    sec_str = f" {sec}s"
                except ValueError:
                    pass
                if vm.attrib.get("length"):
                    try:
                        media["media_size"] = int(vm.attrib["length"])
                    except ValueError:
                        pass
        mid = _make_media_id("voc", session_id, server_id, local_id, "", "")
        media.update({"media_id": mid, "media_kind": "voice"})
        return type_label, f"[语音{sec_str}]", meta, media

    if typ == 42:
        root = _parse_xml_safe(content)
        if root is not None:
            nick = root.attrib.get("nickname") or ""
            return type_label, f"[名片] {nick}".strip(), meta, media
        return type_label, "[名片]", meta, media

    if typ in (43, 62):  # video / minivideo
        stem = extract_packed_stem(packed_bytes)
        md5 = ""
        playlen = ""
        root = _parse_xml_safe(content)
        if root is not None:
            vel = root.find(".//videomsg")
            if vel is not None:
                md5 = (vel.attrib.get("md5") or vel.attrib.get("rawmd5") or "").strip().lower()
                if vel.attrib.get("length"):
                    try:
                        media["media_size"] = int(vel.attrib["length"])
                    except ValueError:
                        pass
                if vel.attrib.get("playlength"):
                    playlen = f" {vel.attrib['playlength']}s"
                    try:
                        meta["duration_sec"] = int(vel.attrib["playlength"])
                    except ValueError:
                        pass
        mid = _make_media_id("vid", session_id, server_id, local_id, stem, md5)
        media.update({"media_id": mid, "media_kind": "video", "media_stem": stem, "media_md5": md5})
        sz = _human_size(media["media_size"])
        sz_s = f" ({sz})" if sz else ""
        return type_label, f"[视频{playlen}]{sz_s}", meta, media

    if typ == 47:
        return type_label, "[表情]", meta, media

    if typ == 48:
        root = _parse_xml_safe(content)
        if root is not None:
            loc = root.find(".//location")
            if loc is not None:
                lbl = loc.attrib.get("label") or loc.attrib.get("poiname") or ""
                if lbl:
                    meta["location"] = {
                        "label": lbl,
                        "x": loc.attrib.get("x", ""),
                        "y": loc.attrib.get("y", ""),
                    }
                    return type_label, f"[位置] {lbl}", meta, media
        return type_label, "[位置]", meta, media

    if typ == 50:
        root = _parse_xml_safe(content)
        if root is not None:
            msg = _xml_text(root, ".//VoIPBubbleMsg/msg")
            if msg:
                return type_label, f"[通话] {msg}", meta, media
        return type_label, "[通话]", meta, media

    if typ in (10000, 10002):
        root = _parse_xml_safe(content)
        if root is not None:
            rev = _xml_text(root, ".//revokemsg/content") or _xml_text(root, ".//replacemsg")
            if rev:
                return "system/revoke", f"[系统] {rev}", meta, media
            template = _xml_text(root, ".//template")
            if template:
                return type_label, f"[系统] {_strip_tags(template)}", meta, media
        clean = _strip_tags(content)
        return type_label, f"[系统] {clean}" if clean else "[系统消息]", meta, media

    if typ == 49:
        root = _parse_xml_safe(content)
        if root is None:
            return type_label, content[:300].strip(), meta, media
        app = root.find(".//appmsg")
        if app is None:
            app = root
        title = _xml_text(app, "title")
        des = _xml_text(app, "des")
        url = _xml_text(app, "url")
        src_name = _xml_text(app, "sourcedisplayname") or _xml_text(root, ".//appinfo/appname")

        if sub == 57:  # quote / reply
            ref_name = _xml_text(app, ".//refermsg/displayname")
            ref_content = _xml_text(app, ".//refermsg/content")
            ref_type = _xml_text(app, ".//refermsg/type")
            if ref_content.startswith("<"):
                if ref_type == "3":
                    ref_content = "[图片]"
                elif ref_type == "49":
                    rroot = _parse_xml_safe(ref_content)
                    ref_content = _xml_text(rroot, ".//title") if rroot is not None else "[引用内容]"
                else:
                    ref_content = _strip_tags(ref_content)[:80] or "[引用内容]"
            ref_snippet = ref_content.replace("\n", " ").strip()[:80]
            if ref_name or ref_snippet:
                meta["quote"] = {"sender": ref_name, "content": ref_snippet}
                who = f"{ref_name}: " if ref_name else ""
                return type_label, f"{title} [回复 {who}{ref_snippet}]", meta, media
            return type_label, title or "[引用消息]", meta, media

        if sub == 6:  # file
            fname = title or extract_packed_filename(packed_bytes)
            totallen_s = _xml_text(app, ".//appattach/totallen")
            try:
                fsize = int(totallen_s or 0)
            except ValueError:
                fsize = 0
            fmd5 = (_xml_text(app, ".//md5") or _xml_text(app, ".//appattach/md5") or "").strip().lower()
            mid = _make_media_id("fil", session_id, server_id, local_id, fname, fmd5)
            media.update({
                "media_id": mid,
                "media_kind": "file",
                "media_md5": fmd5,
                "media_name": fname,
                "media_size": fsize,
            })
            sz = _human_size(fsize)
            meta["file_name"] = fname
            if sz:
                meta["file_size"] = sz
            sz_part = f" ({sz})" if sz else ""
            return type_label, f"[文件] {fname}{sz_part}", meta, media

        if sub == 5:  # link / article
            meta["link"] = {"title": title, "description": des[:300], "url": url, "source": src_name}
            if url:
                meta["url"] = url
            parts = [f"[链接] {title or '无标题'}"]
            if des:
                parts.append(f"- {des[:120]}")
            if url:
                parts.append(f"({url})")
            return type_label, " ".join(parts), meta, media

        if sub in (4, 33, 36):  # applet / miniprogram
            meta["link"] = {"title": title, "description": des[:200], "url": url, "source": src_name}
            if url:
                meta["url"] = url
            tag = f"[小程序/{src_name}]" if src_name else "[小程序]"
            return type_label, f"{tag} {title}" + (f" ({url})" if url else ""), meta, media

        if sub == 19:  # forward-merge
            des_short = des.replace("\n", " | ")[:240]
            return type_label, f"[聊天记录] {title}" + (f": {des_short}" if des_short else ""), meta, media

        if sub == 51:  # finder
            fnick = _xml_text(app, ".//finderFeed/nickname")
            fdesc = _xml_text(app, ".//finderFeed/desc")
            detail = f"{fnick}: {fdesc}" if fnick and fdesc else (fdesc or fnick or title)
            return type_label, f"[视频号] {detail[:180]}".strip(), meta, media

        if sub == 62:  # pat
            return type_label, f"[拍一拍] {title}", meta, media

        if sub == 2000:  # transfer
            fee = _xml_text(app, ".//wcpayinfo/feedesc")
            memo = _xml_text(app, ".//wcpayinfo/pay_memo")
            detail = " ".join(p for p in (fee, memo) if p) or des or title
            return type_label, f"[转账] {detail}", meta, media

        if sub == 2001:  # redpacket
            stitle = _xml_text(app, ".//wcpayinfo/sendertitle") or des or title
            return type_label, f"[红包] {stitle}", meta, media

        if url:
            meta["link"] = {"title": title, "description": des[:200], "url": url, "source": src_name}
            meta["url"] = url
        if title:
            return type_label, f"[{type_label}] {title}" + (f" - {des[:100]}" if des else ""), meta, media
        return type_label, f"[{type_label}]", meta, media

    clean = _strip_tags(content) if content.lstrip().startswith("<") else content.strip()
    return type_label, (clean[:300] or f"[{type_label}]"), meta, media


def classify_session_type(username: str) -> str:
    if username.endswith("@chatroom"):
        return "chatroom"
    if username == "filehelper":
        return "dm"
    if username.startswith(OFFICIAL_PREFIXES):
        return "official"
    return "dm"


def table_for_username(username: str) -> str:
    return "Msg_" + hashlib.md5(username.encode("utf-8")).hexdigest()


# ============================================================
# Main WeChat + Independent Archive Engine
# ============================================================

class WeChatEngine:
    def __init__(
        self,
        wxdata_dir: Path,
        keys_file: Path,
        archive_dir: Path,
        account: str = "",
        auto_extract_keys: bool = True,
        key_refresh_cooldown: int = 60,
        image_aes_key: str = "",
        image_xor_key: str = "",
        auto_sync: bool = True,
        sync_interval_seconds: int = 30,
        archive_media_on_access: bool = True,
        on_save_image_key=None,
        logger=None,
    ):
        self.wxdata_dir = wxdata_dir
        self.keys_file = keys_file
        self.archive_dir = archive_dir
        self.configured_account = account.strip()
        self.auto_extract_keys = auto_extract_keys
        self.key_refresh_cooldown = key_refresh_cooldown
        self.image_aes_key = image_aes_key.strip()
        self.image_xor_key = self._parse_xor_key(image_xor_key)
        self.auto_sync = auto_sync
        self.sync_interval_seconds = max(5, int(sync_interval_seconds))
        self.archive_media_on_access = archive_media_on_access
        self.on_save_image_key = on_save_image_key
        self.log = logger or (lambda *a: None)

        self._meta_lock = threading.RLock()
        self._sync_lock = threading.Lock()
        self._keys: dict[str, Any] = {}
        self._active_account: str = ""
        self._self_wxid: str = ""
        self._dbs: dict[str, _CachedWeChatDb] = {}
        self._last_key_extract_ts: float = 0.0
        self._last_extract_result: dict[str, Any] = {}
        self._last_sync_ts: float = 0.0
        self._last_sync_result: dict[str, Any] = {}
        self._hardlink_stats: dict[str, int] = {}
        self._stop_sync = threading.Event()
        self._sync_thread: threading.Thread | None = None

        self.archive = ArchiveStore(self.archive_dir)
        self.media = MediaResolver(
            wxdata_dir=self.wxdata_dir,
            account="",
            archive_media_dir=self.archive.media_dir,
            image_aes_key=self.image_aes_key,
            image_xor_key=self.image_xor_key,
            archive_on_access=self.archive_media_on_access,
        )
        self.img_key_job = ImageKeyCaptureJob()

        self.initialize_keys(force_scan=False)
        self._start_sync_loop()

    @staticmethod
    def _parse_xor_key(val: Any) -> int | None:
        if val is None or val == "":
            return None
        if isinstance(val, int):
            return val & 0xFF
        s = str(val).strip()
        if not s:
            return None
        try:
            return int(s, 0) & 0xFF
        except ValueError:
            return None

    def apply_runtime_settings(self, cfg: dict[str, Any], base_dir: Path) -> None:
        """Hot-reload WeChat & Archive settings after UI config save."""
        from .config import resolve_archive_dir, resolve_keys_file, resolve_wxdata_dir

        with self._meta_lock:
            new_wxdata = resolve_wxdata_dir(cfg)
            new_keys_file = resolve_keys_file(cfg, base_dir)
            new_archive_dir = resolve_archive_dir(cfg, base_dir)
            wx_cfg = cfg.get("wechat", {})
            ar_cfg = cfg.get("archive", {})

            paths_changed = (
                new_wxdata != self.wxdata_dir
                or new_keys_file != self.keys_file
                or wx_cfg.get("account", "").strip() != self.configured_account
            )
            self.wxdata_dir = new_wxdata
            self.keys_file = new_keys_file
            self.configured_account = wx_cfg.get("account", "").strip()
            self.auto_extract_keys = bool(wx_cfg.get("auto_extract_keys", True))
            self.key_refresh_cooldown = int(wx_cfg.get("key_refresh_cooldown_seconds", 60))
            self.image_aes_key = str(wx_cfg.get("image_aes_key", "")).strip()
            self.image_xor_key = self._parse_xor_key(wx_cfg.get("image_xor_key", ""))
            self.auto_sync = bool(ar_cfg.get("auto_sync", True))
            self.sync_interval_seconds = max(5, int(ar_cfg.get("sync_interval_seconds", 30)))
            self.archive_media_on_access = bool(ar_cfg.get("archive_media_on_access", True))

            if new_archive_dir != self.archive_dir:
                self.archive_dir = new_archive_dir
                self.archive = ArchiveStore(self.archive_dir)

            if paths_changed:
                for db in self._dbs.values():
                    db.invalidate()
                self._dbs.clear()
                self.initialize_keys(force_scan=False)

            self.media.update_config(
                wxdata_dir=self.wxdata_dir,
                account=self._active_account,
                archive_media_dir=self.archive.media_dir,
                image_aes_key=self.image_aes_key,
                image_xor_key=self.image_xor_key,
                archive_on_access=self.archive_media_on_access,
            )

    def _load_keys_file(self) -> dict[str, Any]:
        if not self.keys_file.exists():
            return {}
        try:
            data = json.loads(self.keys_file.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _pick_active_account(self, keys: dict[str, Any]) -> str:
        if self.configured_account:
            return self.configured_account
        dbs = discover_db_files(self.wxdata_dir)
        scores: dict[str, int] = {}
        for rel, _path in dbs:
            acc = rel.split("/", 1)[0]
            if rel in keys:
                scores[acc] = scores.get(acc, 0) + 1
        if scores:
            return max(scores.items(), key=lambda kv: kv[1])[0]
        if dbs:
            return dbs[0][0].split("/", 1)[0]
        return ""

    def _derive_self_wxid(self, account_dir_name: str) -> str:
        m = re.match(r"^(wxid_[a-zA-Z0-9]+)_[0-9a-fA-F]{4}$", account_dir_name)
        return m.group(1) if m else account_dir_name

    def initialize_keys(self, force_scan: bool = False) -> dict[str, Any]:
        with self._meta_lock:
            keys = self._load_keys_file()
            ok, verified, failed = verify_existing_keys(
                self.wxdata_dir, keys, account=self.configured_account
            )
            scan_res: dict[str, Any] = {
                "scanned": False,
                "existing_verified": len(verified),
                "existing_failed_critical": failed,
            }
            if force_scan or (self.auto_extract_keys and not ok):
                self.log("Running read-only Weixin.exe Config.Cipher key extraction...")
                self._last_key_extract_ts = time.time()
                ext = extract_keys_from_weixin(
                    self.wxdata_dir, self.keys_file, account=self.configured_account
                )
                scan_res["scanned"] = True
                scan_res["extract"] = ext
                keys = self._load_keys_file()
                ok, verified, failed = verify_existing_keys(
                    self.wxdata_dir, keys, account=self.configured_account
                )
                scan_res["post_verified"] = len(verified)
                scan_res["post_failed_critical"] = failed

            self._keys = keys
            self._active_account = self._pick_active_account(keys)
            self._self_wxid = self._derive_self_wxid(self._active_account)

            # Auto-detect account XOR byte once if unset
            if self.image_xor_key is None and self._active_account:
                try:
                    _samples, xk = find_v2_jpeg_samples(self.wxdata_dir, self._active_account, limit=1)
                    if xk is not None:
                        self.image_xor_key = xk
                        self.log(f"Auto-detected V2 image XOR key: {hex(xk)}")
                except Exception:
                    pass

            self.media.update_config(
                wxdata_dir=self.wxdata_dir,
                account=self._active_account,
                archive_media_dir=self.archive.media_dir,
                image_aes_key=self.image_aes_key,
                image_xor_key=self.image_xor_key,
                archive_on_access=self.archive_media_on_access,
            )

            if force_scan:
                for db in self._dbs.values():
                    db.invalidate()
            self._last_extract_result = scan_res
            self.log(
                f"Engine ready: account={self._active_account}, keys={len(self._keys)}, "
                f"verified={len(verified)}, failed_critical={len(failed)}"
            )
            return scan_res

    def start_image_key_capture(self, timeout_seconds: int = 60) -> dict[str, Any]:
        if not self._active_account:
            raise QueryError("No active WeChat account configured", status=400)

        def _on_found(aes_key: str, xor_key: int | None):
            with self._meta_lock:
                self.image_aes_key = aes_key
                if xor_key is not None:
                    self.image_xor_key = xor_key
                self.media.image_aes_key = aes_key
                if xor_key is not None:
                    self.media.image_xor_key = xor_key
            if self.on_save_image_key:
                self.on_save_image_key(aes_key, xor_key)
            self.log(f"Captured & persisted V2 image AES key (xor={hex(xor_key) if xor_key is not None else 'auto'})")

        return self.img_key_job.start(
            self.wxdata_dir,
            self._active_account,
            timeout_seconds=max(10, min(180, timeout_seconds)),
            on_found=_on_found,
        )

    def _get_wx_db(self, rel_under_storage: str) -> tuple[_CachedWeChatDb, str] | None:
        with self._meta_lock:
            if not self._active_account:
                return None
            full_rel = f"{self._active_account}/db_storage/{rel_under_storage}"
            ki = self._keys.get(full_rel)
            if not ki or not ki.get("enc_key"):
                return None
            db_path = self.wxdata_dir / self._active_account / "db_storage" / Path(rel_under_storage)
            if not db_path.exists():
                return None
            cached = self._dbs.get(full_rel)
            if cached is None:
                cached = _CachedWeChatDb(full_rel, db_path)
                self._dbs[full_rel] = cached
            return cached, str(ki["enc_key"])

    def _message_db_rels(self) -> list[str]:
        with self._meta_lock:
            if not self._active_account:
                return []
            msg_dir = self.wxdata_dir / self._active_account / "db_storage" / "message"
            if not msg_dir.is_dir():
                return []
            return [
                f"message/{p.name}"
                for p in sorted(msg_dir.glob("message_*.db"))
                if re.fullmatch(r"message_\d+\.db", p.name)
            ]

    def _voice_db_rels(self) -> list[str]:
        with self._meta_lock:
            if not self._active_account:
                return []
            msg_dir = self.wxdata_dir / self._active_account / "db_storage" / "message"
            if not msg_dir.is_dir():
                return []
            return [
                f"message/{p.name}"
                for p in sorted(msg_dir.glob("media_*.db"))
                if re.fullmatch(r"media_\d+\.db", p.name)
            ]

    # ============================================================
    # Incremental Sync: WeChat encrypted DBs -> independent wx_archive.db
    # ============================================================

    def _start_sync_loop(self) -> None:
        def _loop():
            # Initial sync immediately in background so server starts without delay
            try:
                self.sync_archive(force=True)
            except Exception as e:
                self.log(f"Initial archive sync warning: {e}")
            while not self._stop_sync.is_set():
                self._stop_sync.wait(self.sync_interval_seconds)
                if self._stop_sync.is_set():
                    break
                if self.auto_sync:
                    try:
                        self.sync_archive(force=False)
                    except Exception as e:
                        self.log(f"Background archive sync error: {e}")

        self._sync_thread = threading.Thread(target=_loop, daemon=True, name="wx-archive-sync")
        self._sync_thread.start()

    def _ensure_fresh_sync(self, max_age_sec: float = 5.0) -> None:
        """If archive is empty or stale (>max_age_sec), trigger a quick incremental sync."""
        if not self._active_account:
            return
        if time.time() - self._last_sync_ts < max_age_sec and self._last_sync_ts > 0:
            return
        # Don't block request if a background sync is already running (unless archive has 0 sessions)
        if self._sync_lock.locked() and self._last_sync_ts > 0:
            return
        try:
            self.sync_archive(force=False)
        except Exception as e:
            self.log(f"On-demand sync skipped (serving from archive): {e}")

    def sync_archive(self, force: bool = False) -> dict[str, Any]:
        """Incrementally sync WeChat contacts, sessions, hardlinks, and new messages into wx_archive.db."""
        if not self._sync_lock.acquire(blocking=True, timeout=60):
            return {"ok": False, "reason": "Sync already in progress"}
        t0 = time.perf_counter()
        try:
            now_i = int(time.time())
            if not self._active_account:
                return {"ok": False, "reason": "No active WeChat account"}

            # 1. Load contacts & sessions if changed (or forced)
            c_pair = self._get_wx_db("contact/contact.db")
            s_pair = self._get_wx_db("session/session.db")
            if not c_pair or not s_pair:
                return {"ok": False, "reason": "WeChat contact.db or session.db key missing (serving archive)"}

            c_db, c_ek = c_pair
            s_db, s_ek = s_pair
            h_pair = self._get_wx_db("hardlink/hardlink.db")

            contacts_map: dict[str, dict[str, Any]] = {}
            tbl_to_user: dict[str, str] = {}

            contacts_changed = force or c_db.has_changed() or self._last_sync_ts == 0
            sessions_changed = force or s_db.has_changed() or self._last_sync_ts == 0

            # Always load contacts map in memory if needed for message syncing
            def _read_contacts(conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
                return conn.execute(
                    "SELECT username, remark, nick_name, alias, chat_room_notify, flag FROM contact"
                ).fetchall()

            c_rows = c_db.query(c_ek, _read_contacts)
            for uname, remark, nick, alias, crn, flag in c_rows:
                disp = (remark or "").strip() or (nick or "").strip() or uname
                is_room = uname.endswith("@chatroom")
                flag_i = int(flag or 0)
                notified = (int(crn or 0) == 1) if is_room else (not bool(flag_i & 512))
                ci = {
                    "username": uname,
                    "name": disp,
                    "remark": (remark or "").strip(),
                    "nick_name": (nick or "").strip(),
                    "alias": (alias or "").strip(),
                    "type": classify_session_type(uname),
                    "notified": notified,
                    "muted": not notified,
                    "pinned": bool(flag_i & 2048),
                }
                contacts_map[uname] = ci
                tname = table_for_username(uname)
                if tname not in tbl_to_user or is_room:
                    tbl_to_user[tname] = uname

            # Refresh hardlink index when hardlink.db changed
            if h_pair and (force or h_pair[0].has_changed() or not self._hardlink_stats):
                try:
                    self._hardlink_stats = h_pair[0].query(h_pair[1], self.media.load_hardlink_index)
                except Exception as e:
                    self.log(f"hardlink.db index warning: {e}")

            # 2. Upsert contacts + sessions into wx_archive.db
            s_rows = []
            if sessions_changed:
                def _read_sessions(conn: sqlite3.Connection) -> list[tuple[Any, ...]]:
                    return conn.execute(
                        "SELECT username, unread_count, is_hidden, summary, draft, "
                        "last_timestamp, sort_timestamp, last_clear_unread_timestamp, "
                        "last_msg_sender, last_sender_display_name FROM SessionTable"
                    ).fetchall()
                s_rows = s_db.query(s_ek, _read_sessions)
                for r in s_rows:
                    u = r[0]
                    tname = table_for_username(u)
                    if tname not in tbl_to_user:
                        tbl_to_user[tname] = u

            if contacts_changed or sessions_changed:
                def _write_meta(conn: sqlite3.Connection) -> None:
                    if contacts_changed:
                        conn.executemany(
                            "INSERT INTO contacts(username,name,remark,nick_name,alias,type,notified,muted,pinned,updated_at) "
                            "VALUES(?,?,?,?,?,?,?,?,?,?) "
                            "ON CONFLICT(username) DO UPDATE SET name=excluded.name, remark=excluded.remark, "
                            "nick_name=excluded.nick_name, alias=excluded.alias, type=excluded.type, "
                            "notified=excluded.notified, muted=excluded.muted, pinned=excluded.pinned, updated_at=excluded.updated_at",
                            [
                                (
                                    ci["username"], ci["name"], ci["remark"], ci["nick_name"], ci["alias"],
                                    ci["type"], int(ci["notified"]), int(ci["muted"]), int(ci["pinned"]), now_i,
                                )
                                for ci in contacts_map.values()
                            ],
                        )
                    if sessions_changed and s_rows:
                        sess_tuples = []
                        for r in s_rows:
                            u = r[0]
                            ci = contacts_map.get(u)
                            stype = ci["type"] if ci else classify_session_type(u)
                            name = ci["name"] if ci else u
                            notified = ci["notified"] if ci else (stype != "official")
                            muted = not notified
                            pinned = ci["pinned"] if ci else False
                            last_sender = (r[9] or "").strip()
                            if not last_sender and r[8]:
                                sci = contacts_map.get(r[8])
                                last_sender = sci["name"] if sci else r[8]
                            sess_tuples.append((
                                u, name, stype, int(notified), int(muted), int(pinned),
                                int(bool(r[2])), int(r[1] or 0), int(r[5] or 0), int(r[6] or 0),
                                int(r[7] or 0), last_sender, (r[3] or "").strip()[:300],
                                (r[4] or "").strip()[:300], now_i,
                            ))
                        conn.executemany(
                            "INSERT INTO sessions(session_id,name,type,notified,muted,pinned,is_hidden,"
                            "unread_count,last_timestamp,sort_timestamp,last_clear_unread_timestamp,"
                            "last_sender,summary,draft,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) "
                            "ON CONFLICT(session_id) DO UPDATE SET name=excluded.name, type=excluded.type, "
                            "notified=excluded.notified, muted=excluded.muted, pinned=excluded.pinned, "
                            "is_hidden=excluded.is_hidden, unread_count=excluded.unread_count, "
                            "last_timestamp=excluded.last_timestamp, sort_timestamp=excluded.sort_timestamp, "
                            "last_clear_unread_timestamp=excluded.last_clear_unread_timestamp, "
                            "last_sender=excluded.last_sender, summary=excluded.summary, "
                            "draft=excluded.draft, updated_at=excluded.updated_at",
                            sess_tuples,
                        )

                self.archive.write(_write_meta)

            # 3. Incrementally sync every message_<N>.db shard using sync_cursors
            cursors: dict[str, int] = self.archive.read(
                lambda conn: {r[0]: int(r[1]) for r in conn.execute("SELECT shard_table, max_local_id FROM sync_cursors")}
            )

            new_msg_total = 0
            shards_synced = 0
            for mrel in self._message_db_rels():
                mpair = self._get_wx_db(mrel)
                if not mpair:
                    continue
                mdb, mek = mpair
                # If DB & WAL haven't changed AND we already have cursors for this shard, skip!
                has_shard_cursor = any(k.startswith(mrel + "::") for k in cursors)
                if not force and has_shard_cursor and not mdb.has_changed():
                    continue
                shards_synced += 1

                def _extract_new_rows(conn: sqlite3.Connection) -> tuple[list[tuple[Any, ...]], list[tuple[str, int, int]]]:
                    tables = [
                        r[0] for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Msg_%'"
                        )
                    ]
                    names = {
                        int(r[0]): str(r[1])
                        for r in conn.execute("SELECT rowid, user_name FROM Name2Id")
                    } if conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='Name2Id'"
                    ).fetchone() else {}

                    batch: list[tuple[Any, ...]] = []
                    cursor_updates: list[tuple[str, int, int]] = []
                    for tbl in tables:
                        ckey = f"{mrel}::{tbl}"
                        last_lid = cursors.get(ckey, 0)
                        rows = conn.execute(
                            f"SELECT local_id, server_id, local_type, sort_seq, real_sender_id, "
                            f"create_time, message_content, WCDB_CT_message_content, "
                            f"source, WCDB_CT_source, packed_info_data "
                            f"FROM {tbl} WHERE local_id > ? ORDER BY local_id ASC",
                            (last_lid,),
                        ).fetchall()
                        if not rows:
                            continue
                        sess_id = tbl_to_user.get(tbl, tbl)
                        is_room = sess_id.endswith("@chatroom")
                        max_lid = last_lid
                        for r in rows:
                            lid, srv_id, lt, sseq, rsid, ts, cb, cct, sb, sct, pk = r
                            lid_i = int(lid or 0)
                            srv_i = int(srv_id or 0)
                            ts_i = int(ts or 0)
                            if lid_i > max_lid:
                                max_lid = lid_i
                            typ = int(lt or 0) & 0xFFFFFFFF
                            sub = int(lt or 0) >> 32
                            raw_content = _decompress(cb, int(cct or 0))
                            raw_source = _decompress(sb, int(sct or 0))
                            body = raw_content
                            sender_u = names.get(int(rsid or 0), "")
                            if is_room and ":\n" in raw_content[:80]:
                                su, _, rest = raw_content.partition(":\n")
                                if su and len(su) < 48 and " " not in su and "\t" not in su and "<" not in su:
                                    body = rest
                                    if not sender_u or sender_u == sess_id:
                                        sender_u = su
                            if not sender_u and not is_room and typ not in (10000, 10002):
                                sender_u = sess_id
                            sci = contacts_map.get(sender_u)
                            sender_name = sci["name"] if sci else (sender_u or "unknown")
                            is_self = int(bool(self._self_wxid and sender_u == self._self_wxid))
                            pk_bytes = bytes(pk) if isinstance(pk, (bytes, bytearray, memoryview)) else None
                            type_label, clean_text, meta, med = decode_message_full(
                                typ, sub, body, pk_bytes,
                                session_id=sess_id, server_id=srv_i, local_id=lid_i,
                            )
                            msg_uid = (
                                f"s:{sess_id}:{srv_i}" if srv_i != 0
                                else f"l:{sess_id}:{ts_i}:{lid_i}:{typ}"
                            )
                            batch.append((
                                msg_uid, sess_id, lid_i, srv_i, int(sseq or 0), ts_i,
                                sender_u, sender_name, is_self, typ, sub, type_label,
                                clean_text, raw_content[:4000], raw_source[:1500],
                                json.dumps(meta, ensure_ascii=False),
                                med["media_id"], med["media_kind"], med["media_stem"],
                                med["media_md5"], med["media_name"], int(med["media_size"] or 0),
                            ))
                        cursor_updates.append((ckey, max_lid, now_i))
                    return batch, cursor_updates

                batch, cur_upd = mdb.query(mek, _extract_new_rows)
                if batch or cur_upd:
                    def _write_msgs(conn: sqlite3.Connection) -> None:
                        if batch:
                            conn.executemany(
                                "INSERT OR IGNORE INTO messages("
                                "msg_uid,session_id,local_id,server_id,sort_seq,create_time,"
                                "sender_id,sender_name,is_self,msg_type,sub_type,type_label,"
                                "text,raw_content,raw_source,meta_json,"
                                "media_id,media_kind,media_stem,media_md5,media_name,media_size"
                                ") VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                                batch,
                            )
                        if cur_upd:
                            conn.executemany(
                                "INSERT INTO sync_cursors(shard_table,max_local_id,updated_at) VALUES(?,?,?) "
                                "ON CONFLICT(shard_table) DO UPDATE SET max_local_id=excluded.max_local_id, updated_at=excluded.updated_at",
                                cur_upd,
                            )
                    self.archive.write(_write_msgs)
                    new_msg_total += len(batch)

            def _touch_meta(conn: sqlite3.Connection) -> None:
                conn.execute("INSERT OR REPLACE INTO meta_kv(k,v) VALUES('last_sync_at', ?)", (str(now_i),))
                conn.execute("INSERT OR REPLACE INTO meta_kv(k,v) VALUES('last_sync_account', ?)", (self._active_account,))

            self.archive.write(_touch_meta)
            elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
            self._last_sync_ts = time.time()
            self._last_sync_result = {
                "ok": True,
                "synced_at": fmt_ts(now_i),
                "elapsed_ms": elapsed_ms,
                "contacts": len(contacts_map),
                "sessions_updated": len(s_rows),
                "shards_checked": shards_synced,
                "new_messages": new_msg_total,
            }
            if new_msg_total > 0 or force:
                self.log(
                    f"Archive sync complete: +{new_msg_total} msgs, {len(contacts_map)} contacts, "
                    f"{shards_synced} shards in {elapsed_ms}ms"
                )
            return self._last_sync_result
        finally:
            self._sync_lock.release()

    # ============================================================
    # Media serving (Images / Videos / Files / Voices)
    # ============================================================

    def resolve_media_file(self, media_id: str, want_thumb: bool = False) -> tuple[Path, str, str]:
        """Resolve media_id -> (plaintext_file_path, mime_type, download_filename)."""
        rec = self.archive.lookup_media_record(media_id)
        if not rec:
            raise QueryError(f"Media not found: {media_id}", status=404)

        kind = rec["media_kind"]
        if kind == "voice":
            return self._materialize_voice(rec)

        # Ensure hardlink index loaded once if possible
        if not self._hardlink_stats:
            h_pair = self._get_wx_db("hardlink/hardlink.db")
            if h_pair:
                try:
                    self._hardlink_stats = h_pair[0].query(h_pair[1], self.media.load_hardlink_index)
                except Exception:
                    pass

        try:
            return self.media.materialize_media(
                media_id=media_id,
                kind=kind,
                session_id=rec["session_id"],
                create_time=int(rec["create_time"] or 0),
                stem=rec["media_stem"],
                md5=rec["media_md5"],
                orig_name=rec["media_name"],
                want_thumb=want_thumb,
            )
        except NeedsImageKeyError as e:
            raise QueryError(str(e), status=424, details={"code": "NEEDS_IMAGE_KEY"})
        except FileNotFoundError as e:
            raise QueryError(str(e), status=404)

    def _materialize_voice(self, rec: dict[str, Any]) -> tuple[Path, str, str]:
        media_id = rec["media_id"]
        vdir = self.archive.media_dir / "voices"
        vdir.mkdir(parents=True, exist_ok=True)
        dest = vdir / f"{media_id}.silk"
        if dest.exists() and dest.stat().st_size > 0:
            return dest, "audio/silk", dest.name

        srv_id = int(rec["server_id"] or 0)
        lid = int(rec["local_id"] or 0)
        for vrel in self._voice_db_rels():
            vpair = self._get_wx_db(vrel)
            if not vpair:
                continue
            def _find(conn: sqlite3.Connection) -> bytes | None:
                if srv_id:
                    row = conn.execute("SELECT voice_data FROM VoiceInfo WHERE svr_id = ? LIMIT 1", (srv_id,)).fetchone()
                    if row and row[0]:
                        return bytes(row[0])
                row = conn.execute("SELECT voice_data FROM VoiceInfo WHERE local_id = ? LIMIT 1", (lid,)).fetchone()
                return bytes(row[0]) if row and row[0] else None
            blob = vpair[0].query(vpair[1], _find)
            if blob:
                dest.write_bytes(blob)
                return dest, "audio/silk", dest.name
        raise QueryError("Voice data not found in local media DB", status=404)

    # ============================================================
    # Fast Archive-Backed Query API
    # ============================================================

    def _row_to_session(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "session_id": r["session_id"],
            "name": r["name"],
            "type": r["type"],
            "notified": bool(r["notified"]),
            "muted": bool(r["muted"]),
            "pinned": bool(r["pinned"]),
            "is_hidden": bool(r["is_hidden"]),
            "unread_count": int(r["unread_count"] or 0),
            "last_timestamp": int(r["last_timestamp"] or 0),
            "last_time": fmt_ts(int(r["last_timestamp"] or 0)),
            "last_sender": r["last_sender"] or "",
            "summary": r["summary"] or "",
            "draft": r["draft"] or "",
        }

    def _row_to_message(self, r: sqlite3.Row, include_raw: bool = False) -> dict[str, Any]:
        try:
            meta = json.loads(r["meta_json"] or "{}")
        except Exception:
            meta = {}
        msg: dict[str, Any] = {
            "local_id": int(r["local_id"] or 0),
            "server_id": int(r["server_id"] or 0),
            "timestamp": int(r["create_time"] or 0),
            "time": fmt_ts(int(r["create_time"] or 0)),
            "sender_id": r["sender_id"] or "",
            "sender": r["sender_name"] or "unknown",
            "is_self": bool(r["is_self"]),
            "type": r["type_label"] or "text",
            "text": r["text"] or "",
        }
        if meta:
            msg["meta"] = meta
        mid = r["media_id"] or ""
        mkind = r["media_kind"] or ""
        if mid and mkind:
            m_obj: dict[str, Any] = {
                "id": mid,
                "kind": mkind,
                "url": f"/media/{mid}" + ("?download=1" if mkind == "file" else ""),
            }
            if mkind in ("image", "video"):
                m_obj["thumb_url"] = f"/media/{mid}?thumb=1"
            if r["media_name"]:
                m_obj["name"] = r["media_name"]
            if r["media_size"]:
                m_obj["size"] = int(r["media_size"])
                m_obj["size_human"] = _human_size(int(r["media_size"]))
            msg["media"] = m_obj
        if include_raw:
            msg["raw_content"] = r["raw_content"] or ""
            msg["raw_source"] = r["raw_source"] or ""
        return msg

    def _load_sessions_from_archive(self) -> list[dict[str, Any]]:
        self._ensure_fresh_sync()
        return self.archive.read(
            lambda conn: [
                self._row_to_session(r)
                for r in conn.execute(
                    "SELECT * FROM sessions ORDER BY sort_timestamp DESC, last_timestamp DESC"
                ).fetchall()
            ]
        )

    def _filter_sessions(
        self,
        sessions: list[dict[str, Any]],
        notified: str = "all",
        types: set[str] | None = None,
        include_hidden: bool = False,
        only_unread: bool = False,
        search: str = "",
        include_set: list[str] | None = None,
        exclude_set: list[str] | None = None,
    ) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        s_low = search.strip().lower()
        inc_low = [x.strip().lower() for x in (include_set or []) if x.strip()]
        exc_low = [x.strip().lower() for x in (exclude_set or []) if x.strip()]
        for s in sessions:
            if not include_hidden and s["is_hidden"]:
                continue
            if notified == "true" and not s["notified"]:
                continue
            if notified == "false" and s["notified"]:
                continue
            if types and "all" not in types and s["type"] not in types:
                continue
            if only_unread and s["unread_count"] <= 0:
                continue
            if s_low and s_low not in s["name"].lower() and s_low not in s["session_id"].lower():
                continue
            if inc_low and not any(tok == s["session_id"].lower() or tok in s["name"].lower() for tok in inc_low):
                continue
            if exc_low and any(tok == s["session_id"].lower() or tok in s["name"].lower() for tok in exc_low):
                continue
            out.append(s)
        return out

    def _resolve_single_session(self, query: str, sessions: list[dict[str, Any]]) -> dict[str, Any]:
        q = query.strip()
        if not q:
            raise QueryError("Missing required parameter 'session' (session_id or display name)")
        for s in sessions:
            if s["session_id"] == q:
                return s
        ql = q.lower()
        exact = [s for s in sessions if s["name"].lower() == ql]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise QueryError(
                f"Ambiguous session name '{q}'; specify exact session_id",
                status=400,
                details=[{"session_id": x["session_id"], "name": x["name"], "type": x["type"]} for x in exact[:10]],
            )
        partial = [s for s in sessions if ql in s["name"].lower()]
        if len(partial) == 1:
            return partial[0]
        if len(partial) > 1:
            raise QueryError(
                f"Multiple sessions match '{q}'; specify exact session_id",
                status=400,
                details=[{"session_id": x["session_id"], "name": x["name"], "type": x["type"]} for x in partial[:10]],
            )
        # Fallback: check contacts table in archive
        c_row = self.archive.read(
            lambda conn: conn.execute("SELECT * FROM contacts WHERE username = ? LIMIT 1", (q,)).fetchone()
        )
        if c_row:
            return {
                "session_id": c_row["username"],
                "name": c_row["name"],
                "type": c_row["type"],
                "notified": bool(c_row["notified"]),
                "muted": bool(c_row["muted"]),
                "pinned": bool(c_row["pinned"]),
                "is_hidden": False,
                "unread_count": 0,
                "last_timestamp": 0,
                "last_time": "",
                "last_sender": "",
                "summary": "",
                "draft": "",
            }
        raise QueryError(f"Session not found: '{q}'", status=404)

    def _query_archive_messages(
        self,
        session_info: dict[str, Any],
        rspec: RangeSpec,
        before: int | None = None,
        after: int | None = None,
        search: str = "",
        types_filter: set[str] | None = None,
        include_raw: bool = False,
    ) -> list[dict[str, Any]]:
        sid = session_info["session_id"]
        where = ["session_id = ?"]
        params: list[Any] = [sid]
        tail_n: int | None = None

        if rspec.kind == "time":
            if rspec.start is not None:
                where.append("create_time >= ?")
                params.append(rspec.start)
            if rspec.end is not None:
                where.append("create_time <= ?")
                params.append(rspec.end)
        elif rspec.kind == "unread":
            uc = int(session_info.get("unread_count") or 0)
            if uc <= 0:
                return []
            tail_n = uc
        elif rspec.kind == "last":
            tail_n = int(rspec.count or 50)

        if after is not None:
            where.append("create_time > ?")
            params.append(after)
        if before is not None:
            where.append("create_time < ?")
            params.append(before)
        if search.strip():
            where.append("(lower(text) LIKE ? OR lower(sender_name) LIKE ?)")
            pat = f"%{search.strip().lower()}%"
            params.extend([pat, pat])

        where_sql = " AND ".join(where)

        def _q(conn: sqlite3.Connection) -> list[sqlite3.Row]:
            if tail_n is not None and not types_filter:
                rows = conn.execute(
                    f"SELECT * FROM messages WHERE {where_sql} "
                    f"ORDER BY create_time DESC, sort_seq DESC, local_id DESC LIMIT ?",
                    (*params, tail_n),
                ).fetchall()
                return list(reversed(rows))
            return conn.execute(
                f"SELECT * FROM messages WHERE {where_sql} "
                f"ORDER BY create_time ASC, sort_seq ASC, local_id ASC",
                params,
            ).fetchall()

        rows = self.archive.read(_q)
        msgs = []
        for r in rows:
            tl = r["type_label"] or "text"
            if types_filter:
                base_t = tl.split("/", 1)[0]
                sub_t = tl.split("/", 1)[1] if "/" in tl else ""
                if tl not in types_filter and base_t not in types_filter and sub_t not in types_filter:
                    continue
            msgs.append(self._row_to_message(r, include_raw=include_raw))

        if tail_n is not None and len(msgs) > tail_n:
            msgs = msgs[-tail_n:]
        return msgs

    def get_session_list(
        self,
        notified: str = "all",
        types: set[str] | None = None,
        only_unread: bool = False,
        range_str: str | None = None,
        search: str = "",
        include_hidden: bool = False,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        rspec = parse_range(range_str, default=None)
        if rspec.kind == "last":
            raise QueryError("range='last:N' is only supported on /session_content")

        sessions = self._load_sessions_from_archive()
        effective_only_unread = only_unread or (rspec.kind == "unread")
        filtered = self._filter_sessions(
            sessions,
            notified=notified,
            types=types,
            include_hidden=include_hidden,
            only_unread=effective_only_unread,
            search=search,
        )

        # Also fetch total archived msg count per session (blazing fast SQL GROUP BY!)
        if rspec.kind == "time":
            start_ts = rspec.start or 0
            end_ts = rspec.end or int(time.time())
            counts: dict[str, int] = self.archive.read(
                lambda conn: {
                    r[0]: int(r[1])
                    for r in conn.execute(
                        "SELECT session_id, count(*) FROM messages "
                        "WHERE create_time >= ? AND create_time <= ? GROUP BY session_id",
                        (start_ts, end_ts),
                    )
                }
            )
            enriched = []
            for s in filtered:
                cnt = counts.get(s["session_id"], 0)
                if cnt > 0:
                    item = dict(s)
                    item["range_msg_count"] = cnt
                    item["new_count"] = cnt
                    enriched.append(item)
            filtered = enriched
        else:
            for s in filtered:
                s["new_count"] = s["unread_count"]

        total = len(filtered)
        page = filtered[offset : offset + limit]
        cleaned = [{k: v for k, v in s.items() if k != "is_hidden"} for s in page]
        return {
            "total": total,
            "returned": len(cleaned),
            "offset": offset,
            "limit": limit,
            "filters": {
                "notified": notified,
                "type": sorted(types) if types else ["all"],
                "only_unread": effective_only_unread,
                "range": rspec.to_dict(),
            },
            "sessions": cleaned,
        }

    def get_session_content(
        self,
        session_query: str,
        range_str: str | None = None,
        before: int | None = None,
        after: int | None = None,
        limit: int = 100,
        order: str = "asc",
        search: str = "",
        types_filter: set[str] | None = None,
        include_raw: bool = False,
    ) -> dict[str, Any]:
        default_range = None if (before is not None or after is not None) else "last:50"
        rspec = parse_range(range_str, default=default_range)
        sessions = self._load_sessions_from_archive()
        s_info = self._resolve_single_session(session_query, sessions)

        all_msgs = self._query_archive_messages(
            s_info,
            rspec,
            before=before,
            after=after,
            search=search,
            types_filter=types_filter,
            include_raw=include_raw,
        )

        total_in_range = len(all_msgs)
        truncated = total_in_range > limit
        selected = all_msgs[-limit:] if truncated else all_msgs
        if order == "desc":
            selected = list(reversed(selected))

        return {
            "session": {k: v for k, v in s_info.items() if k != "is_hidden"},
            "range": rspec.to_dict(),
            "total_in_range": total_in_range,
            "returned": len(selected),
            "truncated": truncated,
            "order": order,
            "messages": selected,
        }

    def get_news(
        self,
        range_str: str | None = "24h",
        notified: str = "true",
        types: set[str] | None = None,
        only_unread: bool = False,
        sessions_include: list[str] | None = None,
        sessions_exclude: list[str] | None = None,
        max_sessions: int = 30,
        max_per_session: int = 30,
        max_chars: int = 30000,
        include_raw: bool = False,
    ) -> dict[str, Any]:
        rspec = parse_range(range_str, default="24h")
        if rspec.kind == "last":
            raise QueryError("range='last:N' is only supported on /session_content")

        eff_types = types if types else {"dm", "chatroom"}
        sessions = self._load_sessions_from_archive()
        effective_only_unread = only_unread or (rspec.kind == "unread")

        filtered = self._filter_sessions(
            sessions,
            notified=notified,
            types=eff_types,
            include_hidden=False,
            only_unread=effective_only_unread,
            include_set=sessions_include,
            exclude_set=sessions_exclude,
        )

        if rspec.kind == "time" and rspec.start is not None:
            filtered = [s for s in filtered if s["last_timestamp"] >= rspec.start]

        results: list[dict[str, Any]] = []
        total_messages = 0
        returned_messages = 0
        sessions_truncated = False

        for s in filtered:
            if len(results) >= max_sessions:
                sessions_truncated = True
                break
            msgs = self._query_archive_messages(s, rspec, include_raw=include_raw)
            if not msgs:
                continue
            total_in_sess = len(msgs)
            omitted = max(0, total_in_sess - max_per_session)
            shown = msgs[-max_per_session:] if omitted > 0 else msgs
            total_messages += total_in_sess
            returned_messages += len(shown)
            results.append({
                "session": {k: v for k, v in s.items() if k != "is_hidden"},
                "total_in_range": total_in_sess,
                "omitted_earlier": omitted,
                "messages": shown,
            })

        return {
            "generated_at": fmt_ts(int(time.time())),
            "range": rspec.to_dict(),
            "filters": {
                "notified": notified,
                "type": sorted(eff_types),
                "only_unread": effective_only_unread,
            },
            "active_sessions": len(results),
            "sessions_truncated": sessions_truncated,
            "total_messages": total_messages,
            "returned_messages": returned_messages,
            "max_chars": max_chars,
            "sessions": results,
        }

    def search_messages(
        self,
        query: str,
        range_str: str | None = "7d",
        notified: str = "all",
        types: set[str] | None = None,
        limit: int = 50,
    ) -> dict[str, Any]:
        q = query.strip()
        if not q:
            raise QueryError("Missing required parameter 'q' (search keyword)")
        rspec = parse_range(range_str, default="7d")
        eff_types = types if types else {"dm", "chatroom"}
        sessions = self._load_sessions_from_archive()
        allowed = {
            s["session_id"]: s
            for s in self._filter_sessions(sessions, notified=notified, types=eff_types, include_hidden=False)
        }
        if not allowed:
            return {"query": q, "range": rspec.to_dict(), "total_hits": 0, "returned": 0, "hits": []}

        where = ["(lower(text) LIKE ? OR lower(sender_name) LIKE ?)"]
        pat = f"%{q.lower()}%"
        params: list[Any] = [pat, pat]
        if rspec.kind == "time":
            if rspec.start is not None:
                where.append("create_time >= ?")
                params.append(rspec.start)
            if rspec.end is not None:
                where.append("create_time <= ?")
                params.append(rspec.end)

        rows = self.archive.read(
            lambda conn: conn.execute(
                f"SELECT * FROM messages WHERE {' AND '.join(where)} ORDER BY create_time DESC, local_id DESC LIMIT 2000",
                params,
            ).fetchall()
        )
        hits = []
        for r in rows:
            s = allowed.get(r["session_id"])
            if not s:
                continue
            m = self._row_to_message(r)
            hits.append({
                "session_id": s["session_id"],
                "session_name": s["name"],
                "session_type": s["type"],
                "notified": s["notified"],
                **m,
            })
        return {
            "query": q,
            "range": rspec.to_dict(),
            "total_hits": len(hits),
            "returned": min(len(hits), limit),
            "hits": hits[:limit],
        }

    def get_status(self) -> dict[str, Any]:
        with self._meta_lock:
            pids = get_weixin_pids()
            return {
                "active_account": self._active_account,
                "wxdata_dir": str(self.wxdata_dir),
                "keys_file": str(self.keys_file),
                "weixin_running": len(pids) > 0,
                "weixin_process_count": len(pids),
                "loaded_keys_count": len(self._keys),
                "message_shards": self._message_db_rels(),
                "auto_extract_keys": self.auto_extract_keys,
                "image_aes_key_configured": bool(self.image_aes_key),
                "image_xor_key": hex(self.image_xor_key) if self.image_xor_key is not None else "",
                "image_key_capture": self.img_key_job.status(),
                "hardlink_index": self._hardlink_stats,
                "archive": self.archive.get_stats(),
                "last_sync": self._last_sync_result,
                "last_key_check": self._last_extract_result,
            }


# ============================================================
# Text / Markdown formatters (for agent-friendly format=text)
# ============================================================

def _type_zh(t: str) -> str:
    return {"chatroom": "群聊", "dm": "私聊", "official": "公众号"}.get(t, t)


def _format_msg_line_text(m: dict[str, Any]) -> str:
    txt = m["text"]
    med = m.get("media")
    if med and med.get("url"):
        if med["kind"] == "image":
            txt = f"[图片: {med['url']}]"
        elif med["kind"] == "video":
            txt = f"{txt} (视频: {med['url']} | 封面: {med.get('thumb_url', '')})"
        elif med["kind"] == "file":
            txt = f"{txt} (下载: {med['url']})"
        elif med["kind"] == "voice":
            txt = f"{txt} (音频: {med['url']})"
    return txt


def format_session_list_text(data: dict[str, Any]) -> str:
    lines = [
        f"# 微信会话列表 (共 {data['total']} 个，展示 {data['returned']} 个)",
        f"过滤: notified={data['filters']['notified']}, type={','.join(data['filters']['type'])}, "
        f"only_unread={data['filters']['only_unread']}, range={data['filters']['range'].get('raw', 'all')}",
        "",
    ]
    for i, s in enumerate(data["sessions"], 1):
        tags = [_type_zh(s["type"]), "提醒" if s["notified"] else "免打扰"]
        if s.get("pinned"):
            tags.append("置顶")
        if s.get("unread_count", 0) > 0:
            tags.append(f"未读:{s['unread_count']}")
        if "range_msg_count" in s:
            tags.append(f"区间消息:{s['range_msg_count']}")
        ts_str = fmt_short_ts(s["last_timestamp"])
        summ = f" | {s['summary'][:60]}" if s.get("summary") else ""
        lines.append(f"{i}. **{s['name']}** (`{s['session_id']}`) [{' · '.join(tags)}] {ts_str}{summ}")
    return "\n".join(lines) + "\n"


def format_session_content_text(data: dict[str, Any]) -> str:
    s = data["session"]
    tags = [_type_zh(s["type"]), "提醒" if s["notified"] else "免打扰"]
    if s.get("unread_count", 0) > 0:
        tags.append(f"未读:{s['unread_count']}")
    r = data["range"]
    r_desc = r.get("raw", "")
    if r.get("start_iso") and r.get("end_iso"):
        r_desc = f"{r['start_iso']} ~ {r['end_iso']} ({r_desc})"
    lines = [
        f"# {s['name']} (`{s['session_id']}` | {' · '.join(tags)})",
        f"范围: {r_desc} | 共 {data['total_in_range']} 条，展示 {data['returned']} 条"
        + (" (已截取最新部分)" if data["truncated"] else ""),
        "",
    ]
    for m in data["messages"]:
        t = fmt_short_ts(m["timestamp"])
        text = _format_msg_line_text(m).replace("\n", "\n    ")
        if m["type"].startswith("system") and m["sender"] == "unknown":
            lines.append(f"[{t}] {text}")
        else:
            who = f"{m['sender']}(我)" if m.get("is_self") else m["sender"]
            lines.append(f"[{t}] {who}: {text}")
    if not data["messages"]:
        lines.append("(该区间无消息)")
    return "\n".join(lines) + "\n"


def format_news_text(data: dict[str, Any]) -> str:
    r = data["range"]
    r_desc = r.get("raw", "")
    if r.get("start_iso") and r.get("end_iso"):
        r_desc = f"{r['start_iso']} ~ {r['end_iso']} ({r_desc})"
    f = data["filters"]
    header = [
        "# 微信消息汇总",
        f"生成时间: {data['generated_at']} | 范围: {r_desc}",
        f"过滤: notified={f['notified']}, type={','.join(f['type'])}, only_unread={f['only_unread']}",
        f"活跃会话: {data['active_sessions']} 个"
        + (" (已达会话上限)" if data["sessions_truncated"] else "")
        + f" | 消息总数: {data['total_messages']} 条，展示 {data['returned_messages']} 条",
        "",
    ]
    max_chars = int(data.get("max_chars") or 30000)
    out = "\n".join(header) + "\n"
    if not data["sessions"]:
        return out + "(当前过滤条件下暂无新消息)\n"

    for idx, entry in enumerate(data["sessions"], 1):
        s = entry["session"]
        tags = [_type_zh(s["type"]), "提醒" if s["notified"] else "免打扰"]
        if s.get("pinned"):
            tags.append("置顶")
        if s.get("unread_count", 0) > 0:
            tags.append(f"未读 {s['unread_count']}")
        block_lines = [
            f"## {idx}. {s['name']} [{' · '.join(tags)}] (`{s['session_id']}`)"
        ]
        if entry["omitted_earlier"] > 0:
            block_lines.append(f"_(... 已省略本区间更早的 {entry['omitted_earlier']} 条消息)_")
        for m in entry["messages"]:
            t = fmt_short_ts(m["timestamp"])
            txt = _format_msg_line_text(m).replace("\n", " ↵ ")
            if len(txt) > 500:
                txt = txt[:500] + "…"
            if m["type"].startswith("system") and m["sender"] == "unknown":
                block_lines.append(f"- [{t}] {txt}")
            else:
                who = f"{m['sender']}(我)" if m.get("is_self") else m["sender"]
                block_lines.append(f"- [{t}] {who}: {txt}")
        block_lines.append("")
        block = "\n".join(block_lines) + "\n"
        if len(out) + len(block) > max_chars:
            remaining = len(data["sessions"]) - idx + 1
            out += f"\n_(... 已达到 max_chars={max_chars} 字符上限，剩余 {remaining} 个会话未展开；可调大 max_chars 或按 session_id 单独调用 /session_content)_\n"
            break
        out += block
    return out


def format_search_text(data: dict[str, Any]) -> str:
    lines = [
        f"# 微信消息搜索: \"{data['query']}\"",
        f"范围: {data['range'].get('raw', '')} | 命中 {data['total_hits']} 条，展示 {data['returned']} 条",
        "",
    ]
    for h in data["hits"]:
        t = fmt_short_ts(h["timestamp"])
        who = f"{h['sender']}(我)" if h.get("is_self") else h["sender"]
        txt = _format_msg_line_text(h).replace("\n", " ↵ ")[:300]
        lines.append(f"- [{t}] **{h['session_name']}** (`{h['session_id']}`) | {who}: {txt}")
    if not data["hits"]:
        lines.append("(无匹配消息)")
    return "\n".join(lines) + "\n"
