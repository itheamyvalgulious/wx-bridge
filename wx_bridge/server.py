"""Hardened HTTPS server for wx_bridge: API + Media streaming + Admin Config/Logs + Web UI."""
from __future__ import annotations

import json
import re
import secrets
import ssl
import threading
import time
import traceback
from collections import deque
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, quote, urlparse

from . import __version__
from .archive import encrypt_backup_bytes
from .auth import AuthError, AuthManager
from .config import hash_password, safe_config_view, save_config, verify_password
from .docs import API_DOCS_MARKDOWN, build_openapi_spec
from .engine import (
    QueryError,
    WeChatEngine,
    _parse_time_point,
    format_news_text,
    format_search_text,
    format_session_content_text,
    format_session_list_text,
)
from .tls import ensure_tls_files
from .webui import render_admin_html

_RANGE_RE = re.compile(r"^bytes=(\d*)-(\d*)$")


def _q1(qs: dict[str, list[str]], *names: str, default: str | None = None) -> str | None:
    for n in names:
        vals = qs.get(n)
        if vals and vals[0] != "":
            return vals[0]
    return default


def _parse_bool(val: str | None, default: bool = False) -> bool:
    if val is None:
        return default
    v = val.strip().lower()
    if v in ("1", "true", "yes", "on"):
        return True
    if v in ("0", "false", "no", "off"):
        return False
    raise QueryError(f"Invalid boolean value '{val}'")


def _parse_notified(val: str | None, default: str = "all") -> str:
    if val is None:
        return default
    v = val.strip().lower()
    if v in ("all", "*"):
        return "all"
    if v in ("1", "true", "yes", "on"):
        return "true"
    if v in ("0", "false", "no", "off"):
        return "false"
    raise QueryError(f"Invalid notified value '{val}' (expected: true, false, or all)")


def _parse_int(val: str | None, default: int, lo: int, hi: int, name: str) -> int:
    if val is None:
        return default
    try:
        n = int(val)
    except ValueError:
        raise QueryError(f"Parameter '{name}' must be an integer")
    if n < lo or n > hi:
        raise QueryError(f"Parameter '{name}' must be between {lo} and {hi}")
    return n


def _parse_csv_set(val: str | None) -> set[str] | None:
    if not val:
        return None
    items = {x.strip().lower() for x in val.split(",") if x.strip()}
    return items or None


def _parse_csv_list(val: str | None) -> list[str] | None:
    if not val:
        return None
    items = [x.strip() for x in val.split(",") if x.strip()]
    return items or None


def _tail_file_lines(path: Path, max_lines: int = 200, keyword: str = "") -> list[str]:
    if not path.exists():
        return []
    kw = keyword.strip().lower()
    dq: deque[str] = deque(maxlen=max_lines)
    try:
        with path.open("r", encoding="utf-8", errors="replace") as f:
            for line in f:
                s = line.rstrip("\r\n")
                if kw and kw not in s.lower():
                    continue
                dq.append(s)
    except OSError:
        return []
    return list(dq)


class WxBridgeServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        cfg: dict[str, Any],
        cfg_path: Path,
        base_dir: Path,
        auth: AuthManager,
        engine: WeChatEngine,
        tls_enabled: bool,
        log_fn,
    ):
        self.cfg = cfg
        self.cfg_path = cfg_path
        self.base_dir = base_dir
        self.cfg_lock = threading.RLock()
        self.auth = auth
        self.engine = engine
        self.tls_enabled = tls_enabled
        self.ssl_context: ssl.SSLContext | None = None
        self.log_fn = log_fn
        self.trust_proxy = bool(cfg.get("server", {}).get("trust_proxy", False))
        self.max_body_bytes = int(cfg.get("server", {}).get("max_body_bytes", 65536))
        self.request_timeout = int(cfg.get("server", {}).get("request_timeout_seconds", 30))
        self._openapi_bytes = json.dumps(build_openapi_spec(), ensure_ascii=False, indent=2).encode("utf-8")
        self._admin_html_bytes = render_admin_html().encode("utf-8")
        super().__init__(server_address, WxBridgeHandler)

    def process_request_thread(self, request, client_address) -> None:
        """Perform TLS handshake inside the worker thread with timeout so slow/untrusted clients never block accept()."""
        try:
            if self.ssl_context is not None:
                request.settimeout(min(10, self.request_timeout))
                try:
                    request = self.ssl_context.wrap_socket(request, server_side=True)
                except (ssl.SSLError, OSError, TimeoutError):
                    return
            self.finish_request(request, client_address)
        except Exception:
            self.handle_error(request, client_address)
        finally:
            self.shutdown_request(request)

    def persist_and_apply_config(self, patch: dict[str, Any]) -> dict[str, Any]:
        """Validate & apply partial config patch from Admin UI, save to disk, hot-reload runtime."""
        restart_required = False
        with self.cfg_lock:
            if "wechat" in patch and isinstance(patch["wechat"], dict):
                w = patch["wechat"]
                for k in ("data_dir", "account", "keys_file", "image_xor_key"):
                    if k in w and w[k] is not None:
                        self.cfg["wechat"][k] = str(w[k]).strip()
                if "auto_extract_keys" in w:
                    self.cfg["wechat"]["auto_extract_keys"] = bool(w["auto_extract_keys"])
                if "key_refresh_cooldown_seconds" in w:
                    self.cfg["wechat"]["key_refresh_cooldown_seconds"] = max(10, int(w["key_refresh_cooldown_seconds"]))
                if "image_aes_key" in w and str(w["image_aes_key"]).strip():
                    self.cfg["wechat"]["image_aes_key"] = str(w["image_aes_key"]).strip()

            if "archive" in patch and isinstance(patch["archive"], dict):
                a = patch["archive"]
                if "dir" in a and str(a["dir"]).strip():
                    self.cfg["archive"]["dir"] = str(a["dir"]).strip()
                if "auto_sync" in a:
                    self.cfg["archive"]["auto_sync"] = bool(a["auto_sync"])
                if "sync_interval_seconds" in a:
                    self.cfg["archive"]["sync_interval_seconds"] = max(5, min(3600, int(a["sync_interval_seconds"])))
                if "archive_media_on_access" in a:
                    self.cfg["archive"]["archive_media_on_access"] = bool(a["archive_media_on_access"])

            if "server" in patch and isinstance(patch["server"], dict):
                s = patch["server"]
                if "trust_proxy" in s:
                    self.cfg["server"]["trust_proxy"] = bool(s["trust_proxy"])
                    self.trust_proxy = self.cfg["server"]["trust_proxy"]
                if "port" in s and int(s["port"]) != int(self.cfg["server"]["port"]):
                    p = int(s["port"])
                    if not (1 <= p <= 65535):
                        raise QueryError("Port must be 1..65535")
                    self.cfg["server"]["port"] = p
                    restart_required = True
                if "host" in s and str(s["host"]).strip() != self.cfg["server"]["host"]:
                    self.cfg["server"]["host"] = str(s["host"]).strip()
                    restart_required = True

            if "auth" in patch and isinstance(patch["auth"], dict):
                au = patch["auth"]
                if "jwt_ttl_seconds" in au:
                    ttl = max(300, min(86400 * 30, int(au["jwt_ttl_seconds"])))
                    self.cfg["auth"]["jwt_ttl_seconds"] = ttl
                    self.auth.jwt_ttl = ttl
                if "api_rate_limit_per_min" in au:
                    rpm = max(30, min(6000, int(au["api_rate_limit_per_min"])))
                    self.cfg["auth"]["api_rate_limit_per_min"] = rpm
                    self.auth.api_rpm = rpm
                if "login_max_attempts" in au:
                    ma = max(2, min(50, int(au["login_max_attempts"])))
                    self.cfg["auth"]["login_max_attempts"] = ma
                    self.auth.login_max_attempts = ma

            if "tls" in patch and isinstance(patch["tls"], dict):
                t = patch["tls"]
                if "extra_sans" in t:
                    if isinstance(t["extra_sans"], list):
                        self.cfg["tls"]["extra_sans"] = [str(x).strip() for x in t["extra_sans"] if str(x).strip()]
                    elif isinstance(t["extra_sans"], str):
                        self.cfg["tls"]["extra_sans"] = [x.strip() for x in t["extra_sans"].split(",") if x.strip()]
                for k in ("cert_file", "key_file"):
                    if k in t and str(t[k]).strip() != self.cfg["tls"].get(k):
                        self.cfg["tls"][k] = str(t[k]).strip()
                        restart_required = True

            save_config(self.cfg, self.cfg_path)
            self.engine.apply_runtime_settings(self.cfg, self.base_dir)
            self.log_fn("Config updated via Admin UI" + (" (restart required for host/port/TLS)" if restart_required else ""))
            return {"config": safe_config_view(self.cfg), "restart_required": restart_required}


class WxBridgeHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: WxBridgeServer

    def setup(self) -> None:
        super().setup()
        self.connection.settimeout(self.server.request_timeout)

    def log_message(self, format: str, *args: Any) -> None:
        pass

    def _client_ip(self) -> str:
        if self.server.trust_proxy:
            xff = self.headers.get("X-Forwarded-For", "").strip()
            if xff:
                return xff.split(",")[0].strip()
        return self.client_address[0] if self.client_address else "unknown"

    def _send_security_headers(self, cache_control: str = "no-store") -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", cache_control)
        self.send_header("Connection", "close")
        if self.server.tls_enabled:
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _send_bytes(
        self,
        status: int,
        body: bytes,
        content_type: str,
        extra_headers: dict[str, str] | None = None,
        cache_control: str = "no-store",
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers(cache_control=cache_control)
        if extra_headers:
            for k, v in extra_headers.items():
                self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _send_json(self, status: int, obj: Any, extra_headers: dict[str, str] | None = None) -> None:
        raw = json.dumps(obj, ensure_ascii=False, indent=2).encode("utf-8")
        self._send_bytes(status, raw, "application/json; charset=utf-8", extra_headers=extra_headers)

    def _send_text(self, status: int, text: str, content_type: str = "text/markdown; charset=utf-8") -> None:
        self._send_bytes(status, text.encode("utf-8"), content_type)

    def _stream_file(self, file_path: Path, mime_type: str, download_name: str, as_attachment: bool) -> int:
        total = file_path.stat().st_size
        disp = "attachment" if as_attachment else "inline"
        encoded_name = quote(download_name)
        disp_hdr = f"{disp}; filename*=UTF-8''{encoded_name}"

        range_hdr = self.headers.get("Range")
        start, end = 0, total - 1
        status = 200
        if range_hdr and total > 0:
            m = _RANGE_RE.match(range_hdr.strip())
            if m:
                s_str, e_str = m.groups()
                if s_str:
                    start = int(s_str)
                    end = int(e_str) if e_str else (total - 1)
                elif e_str:
                    suffix = int(e_str)
                    start = max(0, total - suffix)
                    end = total - 1
                if start >= total or end < start:
                    self.send_response(416)
                    self.send_header("Content-Range", f"bytes */{total}")
                    self._send_security_headers()
                    self.end_headers()
                    return 416
                end = min(end, total - 1)
                status = 206

        length = (end - start + 1) if total > 0 else 0
        self.send_response(status)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Accept-Ranges", "bytes")
        self.send_header("Content-Disposition", disp_hdr)
        if status == 206:
            self.send_header("Content-Range", f"bytes {start}-{end}/{total}")
        self._send_security_headers(cache_control="private, max-age=3600")
        self.end_headers()

        if self.command != "HEAD" and length > 0:
            with file_path.open("rb") as f:
                f.seek(start)
                remaining = length
                while remaining > 0:
                    chunk = f.read(min(65536, remaining))
                    if not chunk:
                        break
                    self.wfile.write(chunk)
                    remaining -= len(chunk)
        return status

    def _read_body_dict(self) -> dict[str, Any]:
        cl_raw = self.headers.get("Content-Length")
        if not cl_raw:
            return {}
        try:
            cl = int(cl_raw)
        except ValueError:
            raise QueryError("Invalid Content-Length header", status=400)
        if cl < 0 or cl > self.server.max_body_bytes:
            raise QueryError("Request body too large", status=413)
        raw = self.rfile.read(cl) if cl > 0 else b""
        ctype = (self.headers.get("Content-Type") or "").lower()
        if "application/x-www-form-urlencoded" in ctype:
            parsed = parse_qs(raw.decode("utf-8", "replace"), keep_blank_values=True)
            return {k: v[0] for k, v in parsed.items() if v}
        if not raw.strip():
            return {}
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            raise QueryError("Invalid JSON request body", status=400)
        if not isinstance(obj, dict):
            raise QueryError("JSON body must be an object", status=400)
        return obj

    def _require_auth(
        self,
        qs: dict[str, list[str]],
        allow_query_token: bool = False,
        require_admin: bool = False,
    ) -> dict[str, Any]:
        x_api_key = (self.headers.get("X-API-Key") or "").strip()
        auth_hdr = self.headers.get("Authorization")
        if x_api_key:
            principal = self.server.auth.verify_api_key(x_api_key)
        elif auth_hdr:
            principal = self.server.auth.require_bearer(auth_hdr)
        elif allow_query_token:
            tok = _q1(qs, "token", "api_key")
            if tok:
                principal = self.server.auth.authenticate_credential(tok)
            else:
                principal = self.server.auth.require_bearer(None)
        else:
            principal = self.server.auth.require_bearer(None)

        if require_admin and principal.get("role") != "admin":
            raise AuthError("Read-only API key cannot access admin endpoints; admin JWT required", status=403)
        return principal

    def _dispatch(self, method: str) -> None:
        t0 = time.perf_counter()
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        qs = parse_qs(parsed.query, keep_blank_values=False)
        ip = self._client_ip()
        status_code = 500
        try:
            self.server.auth.check_api_rate(ip)

            # ---- Public routes (zero private data) ----
            if method in ("GET", "HEAD") and path == "/admin":
                status_code = 200
                self._send_bytes(200, self.server._admin_html_bytes, "text/html; charset=utf-8")
                return

            if method in ("GET", "HEAD") and path == "/docs":
                status_code = 200
                self._send_text(200, API_DOCS_MARKDOWN, "text/markdown; charset=utf-8")
                return

            if method in ("GET", "HEAD") and path == "/":
                fmt = (_q1(qs, "format", default="") or "").lower()
                accept = (self.headers.get("Accept") or "").lower()
                if fmt == "json" or (not fmt and "application/json" in accept and "text/" not in accept):
                    status_code = 200
                    self._send_json(200, {
                        "service": "wx-bridge",
                        "version": __version__,
                        "web_ui": "/admin",
                        "docs": "/docs",
                        "openapi": "/openapi.json",
                        "auth": "POST /auth/login -> Authorization: Bearer <jwt>",
                    })
                elif fmt in ("md", "text", "markdown"):
                    status_code = 200
                    self._send_text(200, API_DOCS_MARKDOWN, "text/markdown; charset=utf-8")
                elif "text/html" in accept:
                    status_code = 200
                    self._send_bytes(200, self.server._admin_html_bytes, "text/html; charset=utf-8")
                else:
                    status_code = 200
                    self._send_text(200, API_DOCS_MARKDOWN, "text/markdown; charset=utf-8")
                return

            if method in ("GET", "HEAD") and path == "/openapi.json":
                status_code = 200
                self._send_bytes(200, self.server._openapi_bytes, "application/json; charset=utf-8")
                return

            if method in ("GET", "HEAD") and path == "/health":
                status_code = 200
                self._send_json(200, {"status": "ok", "service": "wx-bridge", "version": __version__})
                return

            # ---- Auth login ----
            if method == "POST" and path == "/auth/login":
                body = self._read_body_dict()
                username = str(body.get("username", ""))
                password = str(body.get("password", ""))
                ttl = body.get("ttl_seconds")
                ttl_i = int(ttl) if ttl is not None else None
                res = self.server.auth.login(username, password, client_ip=ip, ttl_seconds=ttl_i)
                status_code = 200
                self._send_json(200, res)
                return

            # ---- Media endpoint (supports ?token= for <img>/<video> tags + Bearer header) ----
            if method in ("GET", "HEAD") and path.startswith("/media/"):
                self._require_auth(qs, allow_query_token=True)
                media_id = path.split("/media/", 1)[1].strip("/")
                if not media_id or "/" in media_id:
                    raise QueryError("Invalid media_id", status=400)
                want_thumb = _parse_bool(_q1(qs, "thumb"), default=False)
                as_dl = _parse_bool(_q1(qs, "download"), default=False)
                fpath, mime, dl_name = self.server.engine.resolve_media_file(media_id, want_thumb=want_thumb)
                status_code = self._stream_file(fpath, mime, dl_name, as_attachment=as_dl)
                return

            # ---- Read-only WeChat data routes (accept BOTH Agent API Key & Admin JWT) ----
            if method == "GET" and path == "/session_list":
                self._require_auth(qs, allow_query_token=True, require_admin=False)
                notified = _parse_notified(_q1(qs, "notified"), default="all")
                types = _parse_csv_set(_q1(qs, "type", "types"))
                only_unread = _parse_bool(_q1(qs, "only_unread"), default=False)
                range_str = _q1(qs, "range")
                search = _q1(qs, "search", "q", default="") or ""
                include_hidden = _parse_bool(_q1(qs, "include_hidden"), default=False)
                limit = _parse_int(_q1(qs, "limit"), 50, 1, 500, "limit")
                offset = _parse_int(_q1(qs, "offset"), 0, 0, 100000, "offset")
                fmt = (_q1(qs, "format", default="json") or "json").lower()
                data = self.server.engine.get_session_list(
                    notified=notified, types=types, only_unread=only_unread,
                    range_str=range_str, search=search, include_hidden=include_hidden,
                    limit=limit, offset=offset,
                )
                status_code = 200
                if fmt == "text":
                    self._send_text(200, format_session_list_text(data))
                else:
                    self._send_json(200, data)
                return

            if method == "GET" and path == "/session_content":
                self._require_auth(qs, allow_query_token=True, require_admin=False)
                session_q = _q1(qs, "session", "session_id", "name", default="") or ""
                range_str = _q1(qs, "range")
                now_ts = int(time.time())
                before_raw = _q1(qs, "before")
                after_raw = _q1(qs, "after")
                before = _parse_time_point(before_raw, now_ts, is_end=True) if before_raw else None
                after = _parse_time_point(after_raw, now_ts, is_end=False) if after_raw else None
                limit = _parse_int(_q1(qs, "limit"), 100, 1, 1000, "limit")
                order = (_q1(qs, "order", default="asc") or "asc").lower()
                if order not in ("asc", "desc"):
                    raise QueryError("Parameter 'order' must be 'asc' or 'desc'")
                search = _q1(qs, "search", "q", default="") or ""
                types_filter = _parse_csv_set(_q1(qs, "types", "type"))
                include_raw = _parse_bool(_q1(qs, "include_raw"), default=False)
                fmt = (_q1(qs, "format", default="json") or "json").lower()
                data = self.server.engine.get_session_content(
                    session_query=session_q, range_str=range_str, before=before, after=after,
                    limit=limit, order=order, search=search, types_filter=types_filter,
                    include_raw=include_raw,
                )
                status_code = 200
                if fmt == "text":
                    self._send_text(200, format_session_content_text(data))
                else:
                    self._send_json(200, data)
                return

            if method == "GET" and path == "/news":
                self._require_auth(qs, allow_query_token=True, require_admin=False)
                range_str = _q1(qs, "range", default="24h")
                notified = _parse_notified(_q1(qs, "notified"), default="true")
                types = _parse_csv_set(_q1(qs, "type", "types"))
                only_unread = _parse_bool(_q1(qs, "only_unread"), default=False)
                sessions_inc = _parse_csv_list(_q1(qs, "sessions"))
                sessions_exc = _parse_csv_list(_q1(qs, "exclude"))
                max_sessions = _parse_int(_q1(qs, "max_sessions"), 30, 1, 200, "max_sessions")
                max_per_session = _parse_int(_q1(qs, "max_per_session"), 30, 1, 500, "max_per_session")
                max_chars = _parse_int(_q1(qs, "max_chars"), 30000, 2000, 200000, "max_chars")
                include_raw = _parse_bool(_q1(qs, "include_raw"), default=False)
                fmt = (_q1(qs, "format", default="text") or "text").lower()
                data = self.server.engine.get_news(
                    range_str=range_str, notified=notified, types=types, only_unread=only_unread,
                    sessions_include=sessions_inc, sessions_exclude=sessions_exc,
                    max_sessions=max_sessions, max_per_session=max_per_session,
                    max_chars=max_chars, include_raw=include_raw,
                )
                status_code = 200
                if fmt == "json":
                    self._send_json(200, data)
                else:
                    self._send_text(200, format_news_text(data))
                return

            if method == "GET" and path == "/search":
                self._require_auth(qs, allow_query_token=True, require_admin=False)
                q = _q1(qs, "q", "search", default="") or ""
                range_str = _q1(qs, "range", default="7d")
                notified = _parse_notified(_q1(qs, "notified"), default="all")
                types = _parse_csv_set(_q1(qs, "type", "types"))
                limit = _parse_int(_q1(qs, "limit"), 50, 1, 500, "limit")
                fmt = (_q1(qs, "format", default="json") or "json").lower()
                data = self.server.engine.search_messages(
                    query=q, range_str=range_str, notified=notified, types=types, limit=limit,
                )
                status_code = 200
                if fmt == "text":
                    self._send_text(200, format_search_text(data))
                else:
                    self._send_json(200, data)
                return

            # ---- All remaining routes strictly require Admin JWT (read-only API key -> 403) ----
            claims = self._require_auth(qs, allow_query_token=False, require_admin=True)

            if method == "POST" and path == "/auth/refresh":
                body = self._read_body_dict()
                ttl = body.get("ttl_seconds")
                ttl_i = int(ttl) if ttl is not None else None
                res = self.server.auth.issue_token(str(claims["sub"]), ttl_seconds=ttl_i)
                status_code = 200
                self._send_json(200, res)
                return

            if method == "GET" and path == "/admin/api_keys":
                status_code = 200
                self._send_json(200, {"api_keys": self.server.auth.list_api_keys()})
                return

            if method == "POST" and path == "/admin/api_keys":
                body = self._read_body_dict()
                try:
                    created = self.server.auth.create_api_key(
                        name=str(body.get("name", "")),
                        expires_days=int(body.get("expires_days", 0) or 0),
                        note=str(body.get("note", "")),
                    )
                except ValueError as e:
                    raise QueryError(str(e), status=400)
                self.server.log_fn(f"Created read-only Agent API key: {created['id']} ({created['name']})")
                status_code = 200
                self._send_json(200, created)
                return

            m_key = re.fullmatch(r"/admin/api_keys/([a-zA-Z0-9_-]+)", path)
            if m_key:
                kid = m_key.group(1)
                if method in ("PATCH", "PUT"):
                    body = self._read_body_dict()
                    try:
                        updated = self.server.auth.update_api_key(kid, body)
                    except ValueError as e:
                        raise QueryError(str(e), status=400)
                    if updated is None:
                        raise QueryError(f"API key not found: {kid}", status=404)
                    self.server.log_fn(f"Updated Agent API key {kid}: enabled={updated['enabled']}")
                    status_code = 200
                    self._send_json(200, updated)
                    return
                if method == "DELETE":
                    removed = self.server.auth.delete_api_key(kid)
                    if removed is None:
                        raise QueryError(f"API key not found: {kid}", status=404)
                    self.server.log_fn(f"Deleted Agent API key: {kid} ({removed['name']})")
                    status_code = 200
                    self._send_json(200, {"deleted": removed})
                    return

            if method == "GET" and path == "/status":
                status_code = 200
                self._send_json(200, self.server.engine.get_status())
                return

            if method == "POST" and path == "/keys/refresh":
                res = self.server.engine.initialize_keys(force_scan=True)
                status_code = 200
                self._send_json(200, {"status": "ok", "result": res})
                return

            if method == "GET" and path == "/keys/capture_image_key":
                status_code = 200
                self._send_json(200, self.server.engine.img_key_job.status())
                return

            if method == "POST" and path == "/keys/capture_image_key":
                body = self._read_body_dict()
                timeout = int(body.get("timeout_seconds", 60))
                res = self.server.engine.start_image_key_capture(timeout_seconds=timeout)
                status_code = 200
                self._send_json(200, res)
                return

            if method == "DELETE" and path == "/keys/capture_image_key":
                self.server.engine.img_key_job.stop()
                status_code = 200
                self._send_json(200, {"status": "stopped"})
                return

            # ---- Admin management endpoints ----
            if method == "GET" and path == "/admin/config":
                with self.server.cfg_lock:
                    view = safe_config_view(self.server.cfg)
                status_code = 200
                self._send_json(200, {"config": view, "config_path": str(self.server.cfg_path)})
                return

            if method in ("PUT", "POST") and path == "/admin/config":
                body = self._read_body_dict()
                res = self.server.persist_and_apply_config(body)
                status_code = 200
                self._send_json(200, res)
                return

            if method == "POST" and path == "/admin/auth/password":
                body = self._read_body_dict()
                cur_pw = str(body.get("current_password", ""))
                new_pw = str(body.get("new_password", ""))
                new_user = str(body.get("new_username", "")).strip()
                if not verify_password(cur_pw, self.server.auth.password_hash):
                    raise AuthError("Current password is incorrect", status=401)
                if len(new_pw) < 8:
                    raise QueryError("New password must be at least 8 characters")
                with self.server.cfg_lock:
                    if new_user:
                        self.server.cfg["auth"]["username"] = new_user
                        self.server.auth.username = new_user
                    new_hash = hash_password(new_pw)
                    self.server.cfg["auth"]["password_hash"] = new_hash
                    self.server.auth.password_hash = new_hash
                    self.server.cfg["auth"]["token_version"] = int(self.server.cfg["auth"].get("token_version", 1)) + 1
                    self.server.auth.token_version = self.server.cfg["auth"]["token_version"]
                    save_config(self.server.cfg, self.server.cfg_path)
                fresh = self.server.auth.issue_token(self.server.auth.username)
                self.server.log_fn(f"Admin credentials updated via UI (user={self.server.auth.username}, all prior JWTs revoked)")
                status_code = 200
                self._send_json(200, {"status": "ok", "username": self.server.auth.username, **fresh})
                return

            if method == "POST" and path == "/admin/auth/rotate":
                with self.server.cfg_lock:
                    sec = secrets.token_hex(32)
                    self.server.cfg["auth"]["jwt_secret"] = sec
                    self.server.auth.jwt_secret = sec.encode("utf-8")
                    self.server.cfg["auth"]["token_version"] = int(self.server.cfg["auth"].get("token_version", 1)) + 1
                    self.server.auth.token_version = self.server.cfg["auth"]["token_version"]
                    save_config(self.server.cfg, self.server.cfg_path)
                fresh = self.server.auth.issue_token(self.server.auth.username)
                self.server.log_fn("JWT secret rotated via Admin UI")
                status_code = 200
                self._send_json(200, {"status": "ok", **fresh})
                return

            if method == "POST" and path == "/admin/sync":
                body = self._read_body_dict()
                full = bool(body.get("full", False))
                res = self.server.engine.sync_archive(force=full)
                status_code = 200
                self._send_json(200, res)
                return

            if method == "POST" and path == "/admin/tls/regenerate":
                with self.server.cfg_lock:
                    cfile, kfile = ensure_tls_files(self.server.cfg["tls"], force_regenerate=True)
                self.server.log_fn(f"Regenerated self-signed TLS cert: {cfile}")
                status_code = 200
                self._send_json(200, {
                    "status": "ok",
                    "cert_file": str(cfile),
                    "key_file": str(kfile),
                    "restart_required": True,
                })
                return

            if method == "POST" and path == "/admin/archive/export":
                body = self._read_body_dict()
                fmt = str(body.get("format", "sqlite")).strip().lower()
                snap = self.server.engine.archive.create_snapshot_bytes()
                stamp = time.strftime("%Y%m%d_%H%M%S")
                if fmt == "encrypted":
                    pw = str(body.get("passphrase", ""))
                    if len(pw) < 6:
                        raise QueryError("Passphrase must be at least 6 characters for encrypted export")
                    blob = encrypt_backup_bytes(snap, pw)
                    fname = f"wx_archive_{stamp}.wxbak"
                    status_code = 200
                    self._send_bytes(
                        200, blob, "application/octet-stream",
                        extra_headers={"Content-Disposition": f"attachment; filename=\"{fname}\""},
                    )
                    return
                fname = f"wx_archive_{stamp}.db"
                status_code = 200
                self._send_bytes(
                    200, snap, "application/x-sqlite3",
                    extra_headers={"Content-Disposition": f"attachment; filename=\"{fname}\""},
                )
                return

            if method == "GET" and path == "/admin/logs":
                lines_n = _parse_int(_q1(qs, "lines"), 200, 10, 2000, "lines")
                q = _q1(qs, "q", default="") or ""
                src = (_q1(qs, "source", default="server") or "server").lower()
                if src == "runner":
                    lpath = self.server.base_dir / "runner.log"
                else:
                    lpath = Path(self.server.cfg["server"].get("log_file") or (self.server.base_dir / "https_server.log"))
                lines = _tail_file_lines(lpath, max_lines=lines_n, keyword=q)
                status_code = 200
                self._send_json(200, {
                    "source": src,
                    "path": str(lpath),
                    "count": len(lines),
                    "lines": lines,
                })
                return

            status_code = 404
            self._send_json(404, {"error": f"Unknown endpoint: {method} {path}"})

        except AuthError as e:
            status_code = e.status
            extra = {"Retry-After": str(e.retry_after)} if e.retry_after else None
            if e.status == 401:
                extra = {**(extra or {}), "WWW-Authenticate": 'Bearer realm="wx-bridge"'}
            self._send_json(e.status, {"error": e.message}, extra_headers=extra)
        except QueryError as e:
            status_code = e.status
            payload: dict[str, Any] = {"error": e.message}
            if e.details is not None:
                if isinstance(e.details, list):
                    payload["candidates"] = e.details
                else:
                    payload["details"] = e.details
            self._send_json(e.status, payload)
        except Exception:
            status_code = 500
            self.server.log_fn(f"ERROR {method} {path} from {ip}:\n{traceback.format_exc()}")
            self._send_json(500, {"error": "Internal server error"})
        finally:
            dt_ms = (time.perf_counter() - t0) * 1000.0
            # Never log query strings (which might contain ?token= for <img>/<video>)
            self.server.log_fn(f"{ip} {method} {path} -> {status_code} ({dt_ms:.1f}ms)")

    def do_GET(self) -> None:
        self._dispatch("GET")

    def do_HEAD(self) -> None:
        self._dispatch("HEAD")

    def do_POST(self) -> None:
        self._dispatch("POST")

    def do_PUT(self) -> None:
        self._dispatch("PUT")

    def do_PATCH(self) -> None:
        self._dispatch("PATCH")

    def do_DELETE(self) -> None:
        self._dispatch("DELETE")


def make_logger(log_file: Path | None):
    lock = threading.Lock()

    def _log(msg: str) -> None:
        line = time.strftime("%Y-%m-%d %H:%M:%S ") + str(msg)
        with lock:
            if log_file is not None:
                try:
                    log_file.parent.mkdir(parents=True, exist_ok=True)
                    with log_file.open("a", encoding="utf-8", errors="replace") as f:
                        f.write(line + "\n")
                except Exception:
                    pass
            try:
                print(line, flush=True)
            except Exception:
                pass

    return _log


def run_server(
    cfg: dict[str, Any],
    cfg_path: Path,
    base_dir: Path,
    engine: WeChatEngine,
    log_fn,
) -> None:
    srv_cfg = cfg["server"]
    tls_cfg = cfg["tls"]
    host = str(srv_cfg.get("host", "0.0.0.0"))
    port = int(srv_cfg.get("port", 8443))
    tls_enabled = bool(tls_cfg.get("enabled", True))

    cfg_save_lock = threading.RLock()

    def _save_api_keys(keys_snapshot: list[dict[str, Any]]) -> None:
        with cfg_save_lock:
            cfg["auth"]["api_keys"] = keys_snapshot
            save_config(cfg, cfg_path)

    auth = AuthManager(cfg["auth"], on_keys_changed=_save_api_keys)
    httpd = WxBridgeServer((host, port), cfg, cfg_path, base_dir, auth, engine, tls_enabled, log_fn)
    httpd.cfg_lock = cfg_save_lock

    if tls_enabled:
        cert_file, key_file = ensure_tls_files(tls_cfg)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
        httpd.ssl_context = ctx
        scheme = "https"
        log_fn(f"TLS enabled (TLSv1.2+, per-thread handshake): cert={cert_file}")
    else:
        scheme = "http"
        log_fn("WARNING: TLS disabled (running plain HTTP)")

    log_fn(f"wx-bridge listening on {scheme}://{host}:{port}/ (Admin UI: {scheme}://{host}:{port}/admin)")
    try:
        httpd.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        log_fn("Shutting down...")
    finally:
        httpd.server_close()
