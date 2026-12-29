"""Media resolver, WeChat .dat image decryptor (Legacy XOR / V1 / V2), and independent media archiver."""
from __future__ import annotations

import ctypes
import datetime as dt
import hashlib
import mimetypes
import os
import re
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

IMG_V1_MAGIC = b"\x07\x08V1\x08\x07"
IMG_V2_MAGIC = b"\x07\x08V2\x08\x07"
V1_AES_KEY = b"cfcd208495d565ef"

IMAGE_SIGNATURES: list[tuple[bytes, str, str]] = [
    (b"\xff\xd8\xff", ".jpg", "image/jpeg"),
    (b"\x89PNG\r\n\x1a\n", ".png", "image/png"),
    (b"GIF87a", ".gif", "image/gif"),
    (b"GIF89a", ".gif", "image/gif"),
    (b"RIFF", ".webp", "image/webp"),
    (b"BM", ".bmp", "image/bmp"),
]

_STEM32_RE = re.compile(rb"[0-9a-f]{32}")


def detect_image_format(data: bytes) -> tuple[str, str]:
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    for sig, ext, mime in IMAGE_SIGNATURES:
        if sig == b"RIFF":
            continue
        if data.startswith(sig):
            return ext, mime
    if data.startswith(b"wxgf"):
        return ".wxgf", "application/octet-stream"
    return ".bin", "application/octet-stream"


def _aes_ecb_decrypt_windows(key16: bytes, data: bytes) -> bytes:
    """AES-128-ECB decrypt via Windows CNG bcrypt.dll (zero third-party deps)."""
    if sys.platform != "win32":
        raise RuntimeError("AES-128-ECB CNG decryption is only supported on Windows")
    import ctypes.wintypes as wt

    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    _bcrypt.BCryptSetProperty.argtypes = [wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptDecrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    _bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    h_alg = wt.HANDLE()
    if _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        raise RuntimeError("BCryptOpenAlgorithmProvider failed")
    try:
        mode = "ChainingModeECB\x00".encode("utf-16-le")
        _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0)
        hk = wt.HANDLE()
        if _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(hk), None, 0, key16, len(key16), 0) != 0:
            raise RuntimeError("BCryptGenerateSymmetricKey failed")
        try:
            out = ctypes.create_string_buffer(len(data) + 16)
            rl = ctypes.c_ulong(0)
            st = _bcrypt.BCryptDecrypt(hk, data, len(data), None, None, 0, out, len(out), ctypes.byref(rl), 0)
            if st != 0:
                raise RuntimeError(f"BCryptDecrypt ECB failed: {st:#x}")
            return out.raw[: rl.value]
        finally:
            _bcrypt.BCryptDestroyKey(hk)
    finally:
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        return data
    pad = data[-1]
    if 1 <= pad <= 16 and data[-pad:] == bytes([pad]) * pad:
        return data[:-pad]
    return data


def _detect_tail_xor_key(tail: bytes, default_xor: int | None = None) -> int | None:
    if len(tail) >= 2:
        # JPEG EOI: FF D9
        if (tail[-2] ^ 0xFF) == (tail[-1] ^ 0xD9):
            return tail[-2] ^ 0xFF
        # GIF trailer: 00 3B
        if (tail[-2] ^ 0x00) == (tail[-1] ^ 0x3B) and default_xor is not None and (tail[-2] ^ 0x00) == default_xor:
            return default_xor
    if len(tail) >= 8:
        # PNG IEND chunk: 49 45 4E 44 AE 42 60 82
        iend = b"IEND\xaeB`\x82"
        k = tail[-8] ^ iend[0]
        if all((tail[-8 + i] ^ k) == iend[i] for i in range(8)):
            return k
    return default_xor


def _xor_bytes(data: bytes, key: int) -> bytes:
    if key == 0:
        return data
    table = bytes(i ^ key for i in range(256))
    return data.translate(table)


class NeedsImageKeyError(Exception):
    pass


def decrypt_dat_bytes(
    raw: bytes,
    v2_aes_key: str = "",
    default_xor_key: int | None = None,
) -> tuple[bytes, str, str]:
    """Decrypt a WeChat .dat image (Plain / Legacy XOR / V1 / V2).

    Returns (plaintext_bytes, extension, mime_type).
    Raises NeedsImageKeyError if file is V2 and v2_aes_key is missing/invalid.
    """
    if len(raw) < 16:
        raise ValueError("Empty or truncated .dat file")

    # Already plaintext image?
    ext, mime = detect_image_format(raw[:16])
    if ext != ".bin":
        return raw, ext, mime

    # WeChat 4.x V1 or V2 hybrid format
    if raw.startswith(IMG_V1_MAGIC) or raw.startswith(IMG_V2_MAGIC):
        is_v2 = raw.startswith(IMG_V2_MAGIC)
        aes_size, xor_size = struct.unpack_from("<II", raw, 6)
        aes_padded = ((aes_size // 16) + 1) * 16 if aes_size > 0 else 0
        if 15 + aes_padded + xor_size > len(raw):
            # Fallback if aes_size was already block-aligned without extra pad block
            aes_padded = ((aes_size + 15) // 16) * 16
        aes_end = 15 + aes_padded
        xor_start = len(raw) - xor_size

        if is_v2:
            k_str = v2_aes_key.strip()
            if not k_str:
                raise NeedsImageKeyError("V2 .dat image requires image_aes_key (capture in Admin UI)")
            if len(k_str) == 16:
                k16 = k_str.encode("ascii")
            elif len(k_str) == 32:
                k16 = k_str[:16].encode("ascii")
            else:
                raise NeedsImageKeyError("Invalid image_aes_key length (expected 16 ASCII or 32 hex chars)")
        else:
            k16 = V1_AES_KEY

        aes_plain = b""
        if aes_padded > 0:
            dec = _aes_ecb_decrypt_windows(k16, raw[15:aes_end])
            aes_plain = _pkcs7_unpad(dec)
            if len(aes_plain) > aes_size and aes_size > 0:
                aes_plain = aes_plain[:aes_size]
            ext_check, _ = detect_image_format(aes_plain[:16])
            if ext_check == ".bin" and is_v2 and len(k_str) == 32:
                # Try raw 16 bytes from 32-hex just in case
                try:
                    dec2 = _aes_ecb_decrypt_windows(bytes.fromhex(k_str), raw[15:aes_end])
                    aes_plain2 = _pkcs7_unpad(dec2)
                    if detect_image_format(aes_plain2[:16])[0] != ".bin":
                        aes_plain = aes_plain2
                except Exception:
                    pass

        ext_final, mime_final = detect_image_format(aes_plain[:16])
        if ext_final == ".bin" and is_v2:
            raise NeedsImageKeyError("Configured image_aes_key did not decrypt V2 .dat header")

        raw_mid = raw[aes_end:xor_start] if xor_start > aes_end else b""
        tail_enc = raw[xor_start:] if xor_size > 0 else b""
        xk = _detect_tail_xor_key(tail_enc, default_xor=default_xor_key)
        tail_plain = _xor_bytes(tail_enc, xk) if (tail_enc and xk is not None) else tail_enc

        plain = aes_plain + raw_mid + tail_plain
        ext_final, mime_final = detect_image_format(plain[:16])
        return plain, ext_final, mime_final

    # Legacy single-byte XOR format
    for sig, ext_c, mime_c in IMAGE_SIGNATURES:
        k = raw[0] ^ sig[0]
        if all((raw[i] ^ k) == sig[i] for i in range(len(sig))):
            plain = _xor_bytes(raw, k)
            if ext_c == ".webp" and plain[8:12] != b"WEBP":
                continue
            return plain, ext_c, mime_c

    raise ValueError("Unrecognized .dat image format")


def extract_packed_stem(packed_bytes: bytes | None) -> str:
    """Extract 32-hex media stem from WeChat 4.x protobuf packed_info_data."""
    if not packed_bytes:
        return ""
    m = _STEM32_RE.search(packed_bytes)
    return m.group(0).decode("ascii") if m else ""


def extract_packed_filename(packed_bytes: bytes | None) -> str:
    """Best-effort extract UTF-8 filename from protobuf packed_info_data for file msgs."""
    if not packed_bytes:
        return ""
    # Protobuf string field inside packed_info_data often starts with \x12<varint_len><utf8>
    idx = 0
    best = ""
    while idx < len(packed_bytes) - 3:
        if packed_bytes[idx] == 0x12:
            ln = packed_bytes[idx + 1]
            if 3 <= ln <= 240 and idx + 2 + ln <= len(packed_bytes):
                chunk = packed_bytes[idx + 2 : idx + 2 + ln]
                try:
                    s = chunk.decode("utf-8")
                    if "." in s and all(ord(c) >= 32 for c in s):
                        if len(s) > len(best):
                            best = s
                except UnicodeDecodeError:
                    pass
        idx += 1
    return best


def sanitize_filename(name: str) -> str:
    cleaned = re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", name.strip())
    return cleaned[:160] or "file"


def month_candidates(ts: int) -> list[str]:
    if not ts:
        return []
    d = dt.datetime.fromtimestamp(ts)
    months = [d.strftime("%Y-%m")]
    for delta_days in (-31, 31):
        m = (d + dt.timedelta(days=delta_days)).strftime("%Y-%m")
        if m not in months:
            months.append(m)
    return months


class MediaResolver:
    """Resolves WeChat images/videos/files/voices and archives plaintext copies into archive/media/."""

    def __init__(
        self,
        wxdata_dir: Path,
        account: str,
        archive_media_dir: Path,
        image_aes_key: str = "",
        image_xor_key: int | None = None,
        archive_on_access: bool = True,
    ):
        self.wxdata_dir = wxdata_dir
        self.account = account
        self.archive_media_dir = archive_media_dir
        self.image_aes_key = image_aes_key
        self.image_xor_key = image_xor_key
        self.archive_on_access = archive_on_access

        # In-memory index populated from hardlink.db (md5 -> Path, stem -> list[Path], fname -> list[Path])
        self.img_by_md5: dict[str, Path] = {}
        self.img_by_stem: dict[str, list[Path]] = {}
        self.vid_by_md5: dict[str, Path] = {}
        self.vid_by_stem: dict[str, list[Path]] = {}
        self.file_by_md5: dict[str, Path] = {}
        self.file_by_name: dict[str, list[Path]] = {}

    def update_config(
        self,
        wxdata_dir: Path,
        account: str,
        archive_media_dir: Path,
        image_aes_key: str,
        image_xor_key: int | None,
        archive_on_access: bool,
    ) -> None:
        self.wxdata_dir = wxdata_dir
        self.account = account
        self.archive_media_dir = archive_media_dir
        self.image_aes_key = image_aes_key
        self.image_xor_key = image_xor_key
        self.archive_on_access = archive_on_access

    def load_hardlink_index(self, hardlink_conn) -> dict[str, int]:
        """Populate fast lookup maps from decrypted hardlink.db connection."""
        acc_dir = self.wxdata_dir / self.account
        d2i = {
            int(r[0]): str(r[1])
            for r in hardlink_conn.execute("SELECT rowid, username FROM dir2id")
        }

        img_by_md5: dict[str, Path] = {}
        img_by_stem: dict[str, list[Path]] = {}
        for md5, fn, d1, d2 in hardlink_conn.execute(
            "SELECT md5, file_name, dir1, dir2 FROM image_hardlink_info_v4"
        ):
            s1, s2 = d2i.get(int(d1 or 0), ""), d2i.get(int(d2 or 0), "")
            if not (s1 and s2 and fn):
                continue
            p = acc_dir / "msg" / "attach" / s1 / s2 / "Img" / fn
            if md5:
                img_by_md5[str(md5).lower()] = p
            stem = fn.split(".", 1)[0].removesuffix("_h").removesuffix("_t").lower()
            if len(stem) >= 16:
                img_by_stem.setdefault(stem, []).append(p)

        vid_by_md5: dict[str, Path] = {}
        vid_by_stem: dict[str, list[Path]] = {}
        for md5, fn, d1 in hardlink_conn.execute(
            "SELECT md5, file_name, dir1 FROM video_hardlink_info_v4"
        ):
            s1 = d2i.get(int(d1 or 0), "")
            if not (s1 and fn):
                continue
            p = acc_dir / "msg" / "video" / s1 / fn
            if md5:
                vid_by_md5[str(md5).lower()] = p
            stem = fn.split(".", 1)[0].removesuffix("_raw").removesuffix("_thumb").lower()
            if len(stem) >= 16:
                vid_by_stem.setdefault(stem, []).append(p)

        file_by_md5: dict[str, Path] = {}
        file_by_name: dict[str, list[Path]] = {}
        for md5, fn, d1 in hardlink_conn.execute(
            "SELECT md5, file_name, dir1 FROM file_hardlink_info_v4"
        ):
            s1 = d2i.get(int(d1 or 0), "")
            if not (s1 and fn):
                continue
            p = acc_dir / "msg" / "file" / s1 / fn
            if md5:
                file_by_md5[str(md5).lower()] = p
            file_by_name.setdefault(str(fn), []).append(p)

        self.img_by_md5 = img_by_md5
        self.img_by_stem = img_by_stem
        self.vid_by_md5 = vid_by_md5
        self.vid_by_stem = vid_by_stem
        self.file_by_md5 = file_by_md5
        self.file_by_name = file_by_name
        return {
            "images": len(img_by_md5),
            "videos": len(vid_by_md5),
            "files": len(file_by_md5),
        }

    def _pick_image_variant(self, paths: list[Path], prefer_thumb: bool = False) -> Path | None:
        existing = [p for p in paths if p.exists()]
        if not existing:
            return None

        def score(p: Path) -> int:
            n = p.name.lower()
            if prefer_thumb:
                if n.endswith("_t.dat"):
                    return 0
                if not n.endswith("_h.dat"):
                    return 1
                return 2
            else:
                if n.endswith("_h.dat"):
                    return 0
                if not n.endswith("_t.dat"):
                    return 1
                return 2

        existing.sort(key=score)
        return existing[0]

    def locate_image_source(
        self,
        session_id: str,
        create_time: int,
        stem: str = "",
        md5: str = "",
        prefer_thumb: bool = False,
    ) -> Path | None:
        acc_dir = self.wxdata_dir / self.account
        st = stem.lower().strip()
        m = md5.lower().strip()

        if st and st in self.img_by_stem:
            hit = self._pick_image_variant(self.img_by_stem[st], prefer_thumb=prefer_thumb)
            if hit:
                return hit

        if m and m in self.img_by_md5 and self.img_by_md5[m].exists():
            return self.img_by_md5[m]

        # Direct filesystem lookup in msg/attach/<md5(session_id)>/<YYYY-MM>/Img/
        talker_md5 = hashlib.md5(session_id.encode("utf-8")).hexdigest()
        suffixes = ("_t.dat", ".dat", "_h.dat") if prefer_thumb else ("_h.dat", ".dat", "_t.dat")
        for month in month_candidates(create_time):
            img_dir = acc_dir / "msg" / "attach" / talker_md5 / month / "Img"
            if not img_dir.is_dir():
                continue
            for key in (st, m):
                if not key:
                    continue
                for suf in suffixes:
                    cand = img_dir / f"{key}{suf}"
                    if cand.exists():
                        return cand
        return None

    def locate_video_source(
        self,
        create_time: int,
        stem: str = "",
        md5: str = "",
        want_thumb: bool = False,
    ) -> Path | None:
        acc_dir = self.wxdata_dir / self.account
        st = stem.lower().strip()
        m = md5.lower().strip()

        if st and st in self.vid_by_stem:
            cands = [p for p in self.vid_by_stem[st] if p.exists()]
            if want_thumb:
                for p in cands:
                    if p.suffix.lower() in (".jpg", ".jpeg", ".png"):
                        return p
            else:
                mp4s = [p for p in cands if p.suffix.lower() == ".mp4"]
                if mp4s:
                    mp4s.sort(key=lambda p: (0 if "_raw" in p.name else 1, -p.stat().st_size))
                    return mp4s[0]

        if not want_thumb and m and m in self.vid_by_md5 and self.vid_by_md5[m].exists():
            return self.vid_by_md5[m]

        for month in month_candidates(create_time):
            vdir = acc_dir / "msg" / "video" / month
            if not vdir.is_dir():
                continue
            for key in (st, m):
                if not key:
                    continue
                if want_thumb:
                    for suf in ("_thumb.jpg", ".jpg"):
                        cand = vdir / f"{key}{suf}"
                        if cand.exists():
                            return cand
                else:
                    for suf in ("_raw.mp4", ".mp4"):
                        cand = vdir / f"{key}{suf}"
                        if cand.exists():
                            return cand
        return None

    def locate_file_source(
        self,
        create_time: int,
        file_name: str = "",
        md5: str = "",
    ) -> Path | None:
        acc_dir = self.wxdata_dir / self.account
        m = md5.lower().strip()
        fn = file_name.strip()

        if m and m in self.file_by_md5 and self.file_by_md5[m].exists():
            return self.file_by_md5[m]

        if fn and fn in self.file_by_name:
            for p in reversed(self.file_by_name[fn]):
                if p.exists():
                    return p

        if fn:
            for month in month_candidates(create_time):
                cand = acc_dir / "msg" / "file" / month / fn
                if cand.exists():
                    return cand
        return None

    def materialize_media(
        self,
        media_id: str,
        kind: str,
        session_id: str,
        create_time: int,
        stem: str = "",
        md5: str = "",
        orig_name: str = "",
        want_thumb: bool = False,
    ) -> tuple[Path, str, str]:
        """Return (plaintext_local_path, mime_type, download_filename), archiving into archive/media/ if enabled."""
        sub_dir = self.archive_media_dir / (
            "images" if kind == "image" else
            "videos" if kind in ("video", "video_thumb") else
            "files" if kind == "file" else
            "other"
        )
        sub_dir.mkdir(parents=True, exist_ok=True)
        cache_tag = f"{media_id}_thumb" if want_thumb else media_id

        # 1. Already archived in our independent archive/media/? Serve directly forever!
        for existing in sub_dir.glob(f"{cache_tag}.*"):
            if existing.is_file() and existing.stat().st_size > 0:
                mime, _ = mimetypes.guess_type(existing.name)
                dl_name = orig_name or existing.name
                return existing, (mime or "application/octet-stream"), dl_name

        # 2. Resolve & decrypt/copy from WeChat storage
        if kind == "image":
            src = self.locate_image_source(session_id, create_time, stem=stem, md5=md5, prefer_thumb=want_thumb)
            if not src:
                raise FileNotFoundError("Image file not found on disk (may not be downloaded by WeChat yet)")
            plain, ext, mime = decrypt_dat_bytes(
                src.read_bytes(),
                v2_aes_key=self.image_aes_key,
                default_xor_key=self.image_xor_key,
            )
            dest = sub_dir / f"{cache_tag}{ext}"
            tmp = dest.with_suffix(dest.suffix + ".tmp")
            tmp.write_bytes(plain)
            os.replace(tmp, dest)
            return dest, mime, f"{media_id}{ext}"

        if kind in ("video", "video_thumb"):
            is_thumb = want_thumb or kind == "video_thumb"
            src = self.locate_video_source(create_time, stem=stem, md5=md5, want_thumb=is_thumb)
            if not src:
                raise FileNotFoundError("Video file not found on disk (may not be downloaded by WeChat yet)")
            ext = src.suffix.lower() or (".jpg" if is_thumb else ".mp4")
            mime = "image/jpeg" if is_thumb else "video/mp4"
            if self.archive_on_access:
                dest = sub_dir / f"{cache_tag}{ext}"
                tmp = dest.with_suffix(dest.suffix + ".tmp")
                shutil.copy2(src, tmp)
                os.replace(tmp, dest)
                return dest, mime, (orig_name or dest.name)
            return src, mime, (orig_name or src.name)

        if kind == "file":
            src = self.locate_file_source(create_time, file_name=orig_name, md5=md5)
            if not src:
                raise FileNotFoundError(f"File '{orig_name}' not found on disk (may not be downloaded by WeChat yet)")
            safe_n = sanitize_filename(orig_name or src.name)
            mime, _ = mimetypes.guess_type(safe_n)
            mime = mime or "application/octet-stream"
            if self.archive_on_access:
                dest = sub_dir / f"{cache_tag}_{safe_n}"
                if not dest.exists():
                    tmp = dest.with_suffix(dest.suffix + ".tmp")
                    shutil.copy2(src, tmp)
                    os.replace(tmp, dest)
                return dest, mime, (orig_name or src.name)
            return src, mime, (orig_name or src.name)

        raise FileNotFoundError(f"Unsupported media kind: {kind}")
