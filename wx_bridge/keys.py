"""Read-only WeChat 4.x DB key extractor (Config.Cipher) + V2 .dat image key capture."""
from __future__ import annotations

import ctypes
import hashlib
import hmac as hmac_mod
import json
import os
import re
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

PAGE_SZ = 4096
SALT_SZ = 16
HMAC_SZ = 64

NEEDLE = b"com.Tencent.WCDB.Config.Cipher"
XOR_MASK = bytes.fromhex(
    "d2c7442458020000004889442450488b"
    "450048844c2448488944254048584c24"
)
MAX_USER_ADDR = 0x0000_8000_0000_0000
LITERAL_RE = re.compile(rb"[xX]'([0-9a-fA-F]{64,192})'")

PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400

IMG_V2_MAGIC = b"\x07\x08V2\x08\x07"
_IMG_HEX32_RE = re.compile(rb"[0-9a-f]{32}")
_IMG_ALNUM16_RE = re.compile(rb"\x00([0-9a-z]{16})\x00")


def mac_key_for(enc_key: bytes, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac(
        "sha512", enc_key, bytes(b ^ 0x3A for b in salt), 2, dklen=32
    )


def verify_page1_hmac(enc_key: bytes, page1: bytes) -> bool:
    if len(page1) < PAGE_SZ:
        return False
    salt = page1[:SALT_SZ]
    mk = mac_key_for(enc_key, salt)
    mac = hmac_mod.new(mk, digestmod=hashlib.sha512)
    mac.update(page1[SALT_SZ : PAGE_SZ - HMAC_SZ])
    mac.update(struct.pack("<I", 1))
    return hmac_mod.compare_digest(mac.digest(), page1[PAGE_SZ - HMAC_SZ : PAGE_SZ])


def read_page1(db_path: Path) -> bytes | None:
    try:
        with db_path.open("rb") as f:
            data = f.read(PAGE_SZ)
        return data if len(data) == PAGE_SZ else None
    except OSError:
        return None


def discover_db_files(wxdata_dir: Path, account: str = "") -> list[tuple[str, Path]]:
    if not wxdata_dir.exists():
        return []
    out: list[tuple[str, Path]] = []
    for acc_dir in sorted(wxdata_dir.iterdir()):
        if not acc_dir.is_dir():
            continue
        if account and acc_dir.name != account:
            continue
        db_root = acc_dir / "db_storage"
        if not db_root.is_dir():
            continue
        for db_path in sorted(db_root.rglob("*.db")):
            rel = f"{acc_dir.name}/db_storage/{db_path.relative_to(db_root).as_posix()}"
            out.append((rel, db_path))
    return out


def _is_critical_rel(rel: str) -> bool:
    return (
        rel.endswith("/session/session.db")
        or rel.endswith("/contact/contact.db")
        or rel.endswith("/hardlink/hardlink.db")
        or ("/message/message_" in rel and rel.endswith(".db") and "_fts" not in rel and "_resource" not in rel)
    )


def verify_existing_keys(
    wxdata_dir: Path,
    keys: dict[str, Any],
    account: str = "",
) -> tuple[bool, list[str], list[str]]:
    dbs = discover_db_files(wxdata_dir, account=account)
    if not dbs:
        return False, [], []

    by_acc: dict[str, list[tuple[str, Path]]] = {}
    for rel, path in dbs:
        acc_name = rel.split("/", 1)[0]
        by_acc.setdefault(acc_name, []).append((rel, path))

    target_accounts = [account] if account else [
        a for a in by_acc if any(k.startswith(a + "/") for k in keys)
    ]
    if not target_accounts:
        return False, [], [r for r, _ in dbs if _is_critical_rel(r)]

    verified: list[str] = []
    failed_critical: list[str] = []
    for acc_name in target_accounts:
        for rel, path in by_acc.get(acc_name, []):
            ki = keys.get(rel)
            p1 = read_page1(path)
            if p1 is None or p1.startswith(b"SQLite format 3\x00"):
                continue
            ok = False
            if ki and isinstance(ki, dict) and ki.get("enc_key"):
                try:
                    ok = verify_page1_hmac(bytes.fromhex(ki["enc_key"]), p1)
                except Exception:
                    ok = False
            if ok:
                verified.append(rel)
            elif _is_critical_rel(rel):
                failed_critical.append(rel)

    return (len(verified) > 0 and len(failed_critical) == 0), verified, failed_critical


def get_weixin_pids() -> list[tuple[int, int]]:
    if sys.platform != "win32":
        return []
    r = subprocess.run(
        ["tasklist", "/FI", "IMAGENAME eq Weixin.exe", "/FO", "CSV", "/NH"],
        capture_output=True,
        text=True,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )
    pids: list[tuple[int, int]] = []
    for line in r.stdout.splitlines():
        line = line.strip()
        if not line or "Weixin.exe" not in line:
            continue
        parts = line.strip('"').split('","')
        if len(parts) >= 5:
            try:
                pid = int(parts[1])
                mem = int(re.sub(r"[^\d]", "", parts[4]) or "0")
                pids.append((pid, mem))
            except ValueError:
                continue
    pids.sort(key=lambda x: x[1], reverse=True)
    return pids


def _scan_pid_candidates(pid: int) -> set[tuple[str, str]]:
    import ctypes.wintypes as wt

    kernel32 = ctypes.windll.kernel32

    class MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_p1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_p2", wt.DWORD),
        ]

    h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
    if not h:
        return set()

    def read_mem(addr: int, sz: int) -> bytes:
        buf = ctypes.create_string_buffer(sz)
        n = ctypes.c_size_t(0)
        if kernel32.ReadProcessMemory(h, ctypes.c_uint64(addr), buf, sz, ctypes.byref(n)):
            return buf.raw[: n.value]
        return b""

    def iter_regions() -> list[tuple[int, int]]:
        out: list[tuple[int, int]] = []
        a = 0
        m = MBI()
        while a < 0x7FFF_FFFF_FFFF:
            if kernel32.VirtualQueryEx(h, ctypes.c_uint64(a), ctypes.byref(m), ctypes.sizeof(m)) == 0:
                break
            if (
                m.State == 0x1000
                and m.Protect in (2, 4, 8, 16, 32, 64, 128)
                and 0 < m.RegionSize < 500 * 1024 * 1024
            ):
                out.append((m.BaseAddress, m.RegionSize))
            nxt = m.BaseAddress + m.RegionSize
            if nxt <= a:
                break
            a = nxt
        return out

    def iter_chunks(regs: list[tuple[int, int]], cs: int = 2 * 1024 * 1024, ov: int = 0x80):
        for base, size in regs:
            off = 0
            tail = b""
            tb = base
            while off < size:
                d = read_mem(base + off, min(cs, size - off))
                data = tail + d
                db = tb if tail else base + off
                if data:
                    yield db, data
                tail = data[-ov:] if ov else b""
                tb = db + max(0, len(data) - len(tail))
                off += cs

    def u64(d: bytes, o: int) -> int:
        return struct.unpack_from("<Q", d, o)[0]

    candidates: set[tuple[str, str]] = set()
    try:
        regs = iter_regions()
        needles: list[int] = []
        for base, d in iter_chunks(regs):
            i = d.find(NEEDLE)
            while i >= 0:
                needles.append(base + i)
                i = d.find(NEEDLE, i + 1)
        if not needles:
            return candidates

        needle_set = set(needles)
        pats = [struct.pack("<Q", a) + struct.pack("<Q", len(NEEDLE)) for a in needles]
        for base, d in iter_chunks(regs):
            for pat in pats:
                pos = d.find(pat)
                while pos >= 0:
                    qa = base + pos
                    node = read_mem(qa - 0x10, 0x50)
                    if len(node) >= 0x40 and u64(node, 0x10) in needle_set and u64(node, 0x18) == len(NEEDLE):
                        cp = u64(node, 0x28)
                        if 0x10000 <= cp < MAX_USER_ADDR:
                            obj = read_mem(cp + 0x88, 0x28)
                            if len(obj) >= 0x18:
                                dp, dl = u64(obj, 8), u64(obj, 0x10)
                                if 0 < dl <= 1024 and 0x10000 <= dp < MAX_USER_ADDR:
                                    blob = read_mem(dp, int(dl))
                                    if len(blob) == dl:
                                        unmasked = bytes(b ^ XOR_MASK[i % len(XOR_MASK)] for i, b in enumerate(blob))
                                        for variant in (unmasked, blob):
                                            for m in LITERAL_RE.finditer(variant):
                                                hx = m.group(1).decode("ascii").lower()
                                                if len(hx) >= 96:
                                                    candidates.add((hx[:64], hx[64:96]))
                                                elif len(hx) >= 64:
                                                    candidates.add((hx[:64], ""))
                    pos = d.find(pat, pos + 1)
    finally:
        kernel32.CloseHandle(h)

    return candidates


def extract_keys_from_weixin(
    wxdata_dir: Path,
    keys_file: Path,
    account: str = "",
) -> dict[str, Any]:
    existing: dict[str, Any] = {}
    if keys_file.exists():
        try:
            existing = json.loads(keys_file.read_text(encoding="utf-8"))
        except Exception:
            existing = {}

    pids = get_weixin_pids()
    if not pids:
        return {
            "ok": False,
            "reason": "Weixin.exe is not running",
            "pids_scanned": 0,
            "candidates": 0,
            "matched": 0,
            "total_keys": len(existing),
        }

    candidates: set[tuple[str, str]] = set()
    scanned = 0
    for pid, _mem in pids:
        try:
            cands = _scan_pid_candidates(pid)
            scanned += 1
            candidates.update(cands)
        except Exception:
            continue

    dbs = discover_db_files(wxdata_dir, account=account)
    db_pages: list[tuple[str, bytes, str]] = []
    for rel, path in dbs:
        p1 = read_page1(path)
        if p1 is None or p1.startswith(b"SQLite format 3\x00"):
            continue
        db_pages.append((rel, p1, p1[:SALT_SZ].hex()))

    by_salt: dict[str, list[str]] = {}
    unsalted: list[str] = []
    for ek, slt in candidates:
        if slt:
            by_salt.setdefault(slt, []).append(ek)
        else:
            unsalted.append(ek)

    updated = dict(existing)
    matched = 0
    newly_added = 0
    for rel, p1, salt_hex in db_pages:
        found_ek: str | None = None
        for ek in by_salt.get(salt_hex, []):
            if verify_page1_hmac(bytes.fromhex(ek), p1):
                found_ek = ek
                break
        if not found_ek:
            for ek in unsalted:
                if verify_page1_hmac(bytes.fromhex(ek), p1):
                    found_ek = ek
                    break
        if found_ek:
            matched += 1
            prev = updated.get(rel)
            if not isinstance(prev, dict) or prev.get("enc_key") != found_ek or prev.get("salt") != salt_hex:
                newly_added += 1
            updated[rel] = {"enc_key": found_ek, "salt": salt_hex}

    if newly_added > 0 or (matched > 0 and not keys_file.exists()):
        keys_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = keys_file.with_suffix(keys_file.suffix + ".tmp")
        tmp.write_text(json.dumps(updated, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, keys_file)

    return {
        "ok": matched > 0,
        "pids_scanned": scanned,
        "candidates": len(candidates),
        "matched": matched,
        "newly_added": newly_added,
        "total_keys": len(updated),
    }


# ============================================================
# V2 .dat image XOR & AES-128-ECB key detection / capture
# ============================================================

def find_v2_jpeg_samples(wxdata_dir: Path, account: str, limit: int = 3) -> tuple[list[bytes], int | None]:
    """Find up to `limit` V2 .dat JPEG first-16B ciphertext blocks and auto-detected XOR key."""
    attach = wxdata_dir / account / "msg" / "attach"
    if not attach.is_dir():
        return [], None
    blocks: list[bytes] = []
    xor_votes: dict[int, int] = {}
    scanned = 0
    for root, _dirs, files in os.walk(attach):
        for fn in files:
            if not fn.endswith(".dat"):
                continue
            scanned += 1
            if scanned > 400:
                break
            fp = Path(root) / fn
            try:
                sz = fp.stat().st_size
                if sz < 2048:
                    continue
                with fp.open("rb") as f:
                    hdr = f.read(31)
                    if not hdr.startswith(IMG_V2_MAGIC):
                        continue
                    f.seek(sz - 2)
                    tail2 = f.read(2)
            except OSError:
                continue
            if (tail2[0] ^ 0xFF) == (tail2[1] ^ 0xD9):
                xk = tail2[0] ^ 0xFF
                xor_votes[xk] = xor_votes.get(xk, 0) + 1
                if len(blocks) < limit:
                    blocks.append(hdr[15:31])
            if len(blocks) >= limit and sum(xor_votes.values()) >= 5:
                break
        if len(blocks) >= limit and sum(xor_votes.values()) >= 5:
            break
    best_xor = max(xor_votes.items(), key=lambda kv: kv[1])[0] if xor_votes else None
    return blocks, best_xor


def verify_v2_image_aes_key(key_str: str, samples: list[bytes]) -> bytes | None:
    """Validate a candidate V2 image AES-128-ECB key (16 ASCII bytes or 32 hex chars) against JPEG samples."""
    if sys.platform != "win32" or not samples:
        return None
    import ctypes.wintypes as wt

    raw_s = key_str.strip()
    candidates: list[bytes] = []
    if len(raw_s) == 16:
        candidates.append(raw_s.encode("ascii", "ignore"))
    elif len(raw_s) == 32:
        candidates.append(raw_s[:16].encode("ascii", "ignore"))
        try:
            candidates.append(bytes.fromhex(raw_s))
        except ValueError:
            pass
    elif len(raw_s) > 16:
        candidates.append(raw_s[:16].encode("ascii", "ignore"))

    candidates = [c for c in candidates if len(c) == 16]
    if not candidates:
        return None

    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    _bcrypt.BCryptSetProperty.argtypes = [wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptDecrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    _bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    h_alg = wt.HANDLE()
    if _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        return None
    try:
        mode = "ChainingModeECB\x00".encode("utf-16-le")
        _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0)
        out_buf = ctypes.create_string_buffer(32)
        rl = ctypes.c_ulong(0)
        for k16 in candidates:
            hk = wt.HANDLE()
            if _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(hk), None, 0, k16, 16, 0) != 0:
                continue
            try:
                ok_all = True
                for ct in samples:
                    if _bcrypt.BCryptDecrypt(hk, ct, 16, None, None, 0, out_buf, 16, ctypes.byref(rl), 0) != 0:
                        ok_all = False
                        break
                    pt = out_buf.raw[:16]
                    if pt[:3] != b"\xff\xd8\xff":
                        ok_all = False
                        break
                if ok_all:
                    return k16
            finally:
                _bcrypt.BCryptDestroyKey(hk)
    finally:
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)
    return None


def capture_image_aes_key_once(wxdata_dir: Path, account: str) -> dict[str, Any]:
    """Single-pass read-only memory scan of Weixin.exe for V2 .dat AES-128-ECB key."""
    if sys.platform != "win32":
        return {"ok": False, "reason": "Windows only"}
    samples, xor_key = find_v2_jpeg_samples(wxdata_dir, account, limit=2)
    if not samples:
        return {"ok": False, "reason": "No V2 .dat JPEG samples found to verify against", "xor_key": xor_key}
    pids = get_weixin_pids()
    if not pids:
        return {"ok": False, "reason": "Weixin.exe is not running", "xor_key": xor_key}

    import ctypes.wintypes as wt

    kernel32 = ctypes.windll.kernel32
    _bcrypt = ctypes.WinDLL("bcrypt")
    _bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(wt.HANDLE), ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_ulong]
    _bcrypt.BCryptSetProperty.argtypes = [wt.HANDLE, ctypes.c_wchar_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptGenerateSymmetricKey.argtypes = [wt.HANDLE, ctypes.POINTER(wt.HANDLE), ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_ulong]
    _bcrypt.BCryptDecrypt.argtypes = [wt.HANDLE, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_ulong, ctypes.c_char_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong), ctypes.c_ulong]
    _bcrypt.BCryptDestroyKey.argtypes = [wt.HANDLE]
    _bcrypt.BCryptCloseAlgorithmProvider.argtypes = [wt.HANDLE, ctypes.c_ulong]

    class MBI(ctypes.Structure):
        _fields_ = [
            ("BaseAddress", ctypes.c_uint64),
            ("AllocationBase", ctypes.c_uint64),
            ("AllocationProtect", wt.DWORD),
            ("_p1", wt.DWORD),
            ("RegionSize", ctypes.c_uint64),
            ("State", wt.DWORD),
            ("Protect", wt.DWORD),
            ("Type", wt.DWORD),
            ("_p2", wt.DWORD),
        ]

    h_alg = wt.HANDLE()
    if _bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(h_alg), "AES", None, 0) != 0:
        return {"ok": False, "reason": "BCrypt init failed", "xor_key": xor_key}
    mode = "ChainingModeECB\x00".encode("utf-16-le")
    _bcrypt.BCryptSetProperty(h_alg, "ChainingMode", mode, len(mode), 0)
    out_buf = ctypes.create_string_buffer(32)
    rl = ctypes.c_ulong(0)
    ct1 = samples[0]
    ct2 = samples[1] if len(samples) > 1 else samples[0]

    def test_k16(k16: bytes) -> bool:
        hk = wt.HANDLE()
        if _bcrypt.BCryptGenerateSymmetricKey(h_alg, ctypes.byref(hk), None, 0, k16, 16, 0) != 0:
            return False
        try:
            if _bcrypt.BCryptDecrypt(hk, ct1, 16, None, None, 0, out_buf, 16, ctypes.byref(rl), 0) == 0:
                if out_buf.raw[:3] == b"\xff\xd8\xff":
                    if _bcrypt.BCryptDecrypt(hk, ct2, 16, None, None, 0, out_buf, 16, ctypes.byref(rl), 0) == 0:
                        if out_buf.raw[:3] == b"\xff\xd8\xff":
                            return True
        finally:
            _bcrypt.BCryptDestroyKey(hk)
        return False

    tested = 0
    seen: set[bytes] = set()
    try:
        pid = pids[0][0]
        h = kernel32.OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, False, pid)
        if not h:
            return {"ok": False, "reason": f"OpenProcess failed for PID {pid}", "xor_key": xor_key}
        try:
            a = 0
            mbi = MBI()
            while a < 0x7FFF_FFFF_FFFF:
                if kernel32.VirtualQueryEx(h, ctypes.c_uint64(a), ctypes.byref(mbi), ctypes.sizeof(mbi)) == 0:
                    break
                if mbi.State == 0x1000 and mbi.Protect == 4 and 0 < mbi.RegionSize < 120 * 1024 * 1024:
                    off = 0
                    while off < mbi.RegionSize:
                        sz = min(4 * 1024 * 1024, mbi.RegionSize - off)
                        buf = ctypes.create_string_buffer(sz)
                        nr = ctypes.c_size_t(0)
                        if kernel32.ReadProcessMemory(h, ctypes.c_uint64(mbi.BaseAddress + off), buf, sz, ctypes.byref(nr)):
                            d = buf.raw[: nr.value]
                            for m in _IMG_HEX32_RE.finditer(d):
                                s = m.group(0)
                                k16 = s[:16]
                                if k16 not in seen:
                                    seen.add(k16)
                                    tested += 1
                                    if test_k16(k16):
                                        return {
                                            "ok": True,
                                            "image_aes_key": k16.decode("ascii"),
                                            "raw_key": s.decode("ascii"),
                                            "xor_key": xor_key,
                                            "tested": tested,
                                        }
                            for m in _IMG_ALNUM16_RE.finditer(d):
                                k16 = m.group(1)
                                if k16 not in seen:
                                    seen.add(k16)
                                    tested += 1
                                    if test_k16(k16):
                                        return {
                                            "ok": True,
                                            "image_aes_key": k16.decode("ascii"),
                                            "xor_key": xor_key,
                                            "tested": tested,
                                        }
                        off += sz
                nxt = mbi.BaseAddress + mbi.RegionSize
                if nxt <= a:
                    break
                a = nxt
        finally:
            kernel32.CloseHandle(h)
    finally:
        _bcrypt.BCryptCloseAlgorithmProvider(h_alg, 0)

    return {
        "ok": False,
        "reason": "Not currently in Weixin.exe memory. Open 1-2 images (click to view full size) in WeChat while capture is running.",
        "xor_key": xor_key,
        "tested": tested,
    }


class ImageKeyCaptureJob:
    """Async background monitor job for catching the transient V2 image AES key."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.state: dict[str, Any] = {"running": False, "status": "idle"}

    def start(self, wxdata_dir: Path, account: str, timeout_seconds: int, on_found) -> dict[str, Any]:
        with self._lock:
            if self._thread and self._thread.is_alive():
                return dict(self.state)
            self._stop.clear()
            self.state = {
                "running": True,
                "status": "scanning",
                "started_at": int(time.time()),
                "timeout_seconds": timeout_seconds,
                "attempts": 0,
                "message": "请在微信中点击打开任意 1~2 张图片查看原图，后台正在自动捕获 V2 图片密钥...",
            }

            def _worker():
                deadline = time.time() + timeout_seconds
                while not self._stop.is_set() and time.time() < deadline:
                    with self._lock:
                        self.state["attempts"] = int(self.state.get("attempts", 0)) + 1
                    res = capture_image_aes_key_once(wxdata_dir, account)
                    if res.get("ok"):
                        try:
                            on_found(res["image_aes_key"], res.get("xor_key"))
                        except Exception:
                            pass
                        with self._lock:
                            self.state.update({
                                "running": False,
                                "status": "found",
                                "xor_key": hex(res["xor_key"]) if res.get("xor_key") is not None else "",
                                "message": "成功捕获并永久保存 V2 图片 AES 密钥！",
                                "finished_at": int(time.time()),
                            })
                        return
                    self._stop.wait(2.5)
                with self._lock:
                    self.state.update({
                        "running": False,
                        "status": "timeout",
                        "message": "捕获超时未命中。请确认微信已打开图片后再点击重试。",
                        "finished_at": int(time.time()),
                    })

            self._thread = threading.Thread(target=_worker, daemon=True, name="img-key-capture")
            self._thread.start()
            return dict(self.state)

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return dict(self.state)
