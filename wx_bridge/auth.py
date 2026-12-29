"""JWT (HS256) admin auth, read-only Agent API Key auth, and sliding-window rate limiting."""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import threading
import time
from collections import deque
from typing import Any

from .config import verify_password

JWT_ISSUER = "wx-bridge"
API_KEY_PREFIX = "wxb_"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes:
    pad = "=" * (-len(segment) % 4)
    return base64.urlsafe_b64decode(segment + pad)


def _hash_api_key(plaintext: str) -> str:
    return "sha256$" + hashlib.sha256(plaintext.encode("utf-8")).hexdigest()


class AuthError(Exception):
    def __init__(self, message: str, status: int = 401, retry_after: int | None = None):
        super().__init__(message)
        self.message = message
        self.status = status
        self.retry_after = retry_after


class AuthManager:
    """Handles password->JWT admin auth, read-only Agent API keys, and brute-force defense."""

    def __init__(self, auth_cfg: dict[str, Any], on_keys_changed=None):
        self.username: str = str(auth_cfg["username"])
        self.password_hash: str = str(auth_cfg["password_hash"])
        self.jwt_secret: bytes = str(auth_cfg["jwt_secret"]).encode("utf-8")
        self.jwt_ttl: int = max(60, int(auth_cfg.get("jwt_ttl_seconds", 86400)))
        self.token_version: int = int(auth_cfg.get("token_version", 1))

        self.login_max_attempts: int = max(1, int(auth_cfg.get("login_max_attempts", 5)))
        self.login_window: int = max(10, int(auth_cfg.get("login_window_seconds", 300)))
        self.login_lockout: int = max(30, int(auth_cfg.get("login_lockout_seconds", 900)))
        self.api_rpm: int = max(10, int(auth_cfg.get("api_rate_limit_per_min", 240)))

        self._lock = threading.Lock()
        self._login_failures: dict[str, deque[float]] = {}
        self._login_locked_until: dict[str, float] = {}
        self._api_hits: dict[str, deque[float]] = {}

        self._api_keys: list[dict[str, Any]] = [
            dict(k) for k in (auth_cfg.get("api_keys") or []) if isinstance(k, dict) and k.get("id")
        ]
        self._on_keys_changed = on_keys_changed
        self._last_usage_flush: float = 0.0

    # ---- Rate limiting ----

    def check_api_rate(self, client_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - 60.0
        with self._lock:
            dq = self._api_hits.get(client_ip)
            if dq is None:
                dq = deque()
                self._api_hits[client_ip] = dq
            while dq and dq[0] < cutoff:
                dq.popleft()
            if len(dq) >= self.api_rpm:
                retry = max(1, int(60.0 - (now - dq[0])))
                raise AuthError("Rate limit exceeded", status=429, retry_after=retry)
            dq.append(now)

    def _check_login_lock(self, client_ip: str) -> None:
        now = time.monotonic()
        with self._lock:
            until = self._login_locked_until.get(client_ip, 0.0)
            if now < until:
                raise AuthError(
                    "Too many failed login attempts; temporarily locked",
                    status=429,
                    retry_after=max(1, int(until - now)),
                )

    def _record_login_failure(self, client_ip: str) -> None:
        now = time.monotonic()
        cutoff = now - self.login_window
        with self._lock:
            dq = self._login_failures.get(client_ip)
            if dq is None:
                dq = deque()
                self._login_failures[client_ip] = dq
            while dq and dq[0] < cutoff:
                dq.popleft()
            dq.append(now)
            if len(dq) >= self.login_max_attempts:
                self._login_locked_until[client_ip] = now + self.login_lockout
                dq.clear()

    def _clear_login_failures(self, client_ip: str) -> None:
        with self._lock:
            self._login_failures.pop(client_ip, None)
            self._login_locked_until.pop(client_ip, None)

    # ---- Admin JWT ----

    def issue_token(self, username: str, ttl_seconds: int | None = None) -> dict[str, Any]:
        ttl = self.jwt_ttl if ttl_seconds is None else max(60, min(int(ttl_seconds), self.jwt_ttl))
        now = int(time.time())
        exp = now + ttl
        header = {"alg": "HS256", "typ": "JWT"}
        payload = {
            "iss": JWT_ISSUER,
            "sub": username,
            "role": "admin",
            "iat": now,
            "nbf": now - 5,
            "exp": exp,
            "ver": self.token_version,
            "jti": secrets.token_hex(12),
        }
        h_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
        p_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        sig = hmac.new(self.jwt_secret, signing_input, hashlib.sha256).digest()
        token = f"{h_b64}.{p_b64}.{_b64url_encode(sig)}"
        return {
            "access_token": token,
            "token_type": "Bearer",
            "expires_in": ttl,
            "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(exp)),
        }

    def login(self, username: str, password: str, client_ip: str, ttl_seconds: int | None = None) -> dict[str, Any]:
        self._check_login_lock(client_ip)
        user_ok = hmac.compare_digest(username.encode("utf-8"), self.username.encode("utf-8"))
        pass_ok = verify_password(password, self.password_hash)
        if not (user_ok and pass_ok):
            self._record_login_failure(client_ip)
            raise AuthError("Invalid username or password", status=401)
        self._clear_login_failures(client_ip)
        return self.issue_token(self.username, ttl_seconds=ttl_seconds)

    def verify_token(self, token: str) -> dict[str, Any]:
        if not token or token.count(".") != 2:
            raise AuthError("Malformed Bearer token", status=401)
        h_b64, p_b64, s_b64 = token.split(".")
        try:
            header = json.loads(_b64url_decode(h_b64))
            payload = json.loads(_b64url_decode(p_b64))
            sig = _b64url_decode(s_b64)
        except Exception:
            raise AuthError("Invalid token encoding", status=401)

        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise AuthError("Unsupported token algorithm", status=401)

        signing_input = f"{h_b64}.{p_b64}".encode("ascii")
        expected_sig = hmac.new(self.jwt_secret, signing_input, hashlib.sha256).digest()
        if not hmac.compare_digest(sig, expected_sig):
            raise AuthError("Invalid token signature", status=401)

        now = int(time.time())
        if payload.get("iss") != JWT_ISSUER:
            raise AuthError("Invalid token issuer", status=401)
        if not hmac.compare_digest(str(payload.get("sub", "")).encode("utf-8"), self.username.encode("utf-8")):
            raise AuthError("Invalid token subject", status=401)
        if int(payload.get("ver", -1)) != self.token_version:
            raise AuthError("Token has been revoked", status=401)
        if now < int(payload.get("nbf", 0)):
            raise AuthError("Token not yet valid", status=401)
        if now >= int(payload.get("exp", 0)):
            raise AuthError("Token expired", status=401)
        payload.setdefault("role", "admin")
        payload["auth_type"] = "jwt"
        return payload

    # ---- Agent Read-Only API Keys ----

    def _notify_persist(self, snapshot: list[dict[str, Any]]) -> None:
        if self._on_keys_changed:
            try:
                self._on_keys_changed(snapshot)
            except Exception:
                pass

    @staticmethod
    def _public_key_view(k: dict[str, Any]) -> dict[str, Any]:
        now = int(time.time())
        exp = int(k.get("expires_at") or 0)
        return {
            "id": k["id"],
            "name": k.get("name", ""),
            "prefix": k.get("prefix", ""),
            "scope": k.get("scope", "readonly"),
            "enabled": bool(k.get("enabled", True)),
            "expired": bool(exp and now >= exp),
            "created_at": int(k.get("created_at") or 0),
            "expires_at": exp,
            "last_used_at": int(k.get("last_used_at") or 0),
            "use_count": int(k.get("use_count") or 0),
            "note": k.get("note", ""),
        }

    def list_api_keys(self) -> list[dict[str, Any]]:
        with self._lock:
            return [self._public_key_view(k) for k in self._api_keys]

    def create_api_key(self, name: str, expires_days: int = 0, note: str = "") -> dict[str, Any]:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("API Key 名称必填")
        if len(clean_name) > 80:
            raise ValueError("API Key 名称过长（最多 80 字）")
        now = int(time.time())
        exp_days = int(expires_days or 0)
        if exp_days < 0 or exp_days > 3650:
            raise ValueError("expires_days 需为 0（永不过期）或 1~3650")
        exp_at = (now + exp_days * 86400) if exp_days > 0 else 0

        plaintext = API_KEY_PREFIX + secrets.token_urlsafe(30)
        rec = {
            "id": "k_" + secrets.token_hex(6),
            "name": clean_name,
            "prefix": plaintext[:12] + "...",
            "key_hash": _hash_api_key(plaintext),
            "scope": "readonly",
            "enabled": True,
            "created_at": now,
            "expires_at": exp_at,
            "last_used_at": 0,
            "use_count": 0,
            "note": str(note or "").strip()[:200],
        }
        with self._lock:
            self._api_keys.append(rec)
            snap = [dict(k) for k in self._api_keys]
        self._notify_persist(snap)
        out = self._public_key_view(rec)
        out["api_key"] = plaintext  # returned ONCE only!
        return out

    def update_api_key(self, key_id: str, patch: dict[str, Any]) -> dict[str, Any] | None:
        with self._lock:
            target = next((k for k in self._api_keys if k["id"] == key_id), None)
            if target is None:
                return None
            if "name" in patch:
                n = str(patch["name"] or "").strip()
                if not n or len(n) > 80:
                    raise ValueError("名称需为 1~80 字符")
                target["name"] = n
            if "note" in patch:
                target["note"] = str(patch["note"] or "").strip()[:200]
            if "enabled" in patch:
                target["enabled"] = bool(patch["enabled"])
            snap = [dict(k) for k in self._api_keys]
            view = self._public_key_view(target)
        self._notify_persist(snap)
        return view

    def delete_api_key(self, key_id: str) -> dict[str, Any] | None:
        with self._lock:
            idx = next((i for i, k in enumerate(self._api_keys) if k["id"] == key_id), None)
            if idx is None:
                return None
            removed = self._api_keys.pop(idx)
            snap = [dict(k) for k in self._api_keys]
            view = self._public_key_view(removed)
        self._notify_persist(snap)
        return view

    def verify_api_key(self, raw_key: str) -> dict[str, Any]:
        candidate = (raw_key or "").strip()
        if not candidate.startswith(API_KEY_PREFIX) or len(candidate) < 20:
            raise AuthError("Invalid API key format", status=401)
        cand_hash = _hash_api_key(candidate).encode("ascii")
        now = int(time.time())
        snap_to_flush: list[dict[str, Any]] | None = None

        with self._lock:
            matched: dict[str, Any] | None = None
            for k in self._api_keys:
                stored = str(k.get("key_hash", "")).encode("ascii")
                if stored and hmac.compare_digest(cand_hash, stored):
                    matched = k
                    break
            if matched is None:
                raise AuthError("Invalid API key", status=401)
            if not matched.get("enabled", True):
                raise AuthError("API key is disabled", status=401)
            exp = int(matched.get("expires_at") or 0)
            if exp and now >= exp:
                raise AuthError("API key has expired", status=401)

            matched["last_used_at"] = now
            matched["use_count"] = int(matched.get("use_count") or 0) + 1
            if time.monotonic() - self._last_usage_flush >= 30.0:
                self._last_usage_flush = time.monotonic()
                snap_to_flush = [dict(k) for k in self._api_keys]
            principal = {
                "sub": matched["name"],
                "key_id": matched["id"],
                "role": "agent",
                "scope": matched.get("scope", "readonly"),
                "auth_type": "api_key",
            }

        if snap_to_flush is not None:
            self._notify_persist(snap_to_flush)
        return principal

    def authenticate_credential(self, credential: str) -> dict[str, Any]:
        c = (credential or "").strip()
        if c.startswith(API_KEY_PREFIX):
            return self.verify_api_key(c)
        return self.verify_token(c)

    def require_bearer(self, auth_header: str | None) -> dict[str, Any]:
        if not auth_header:
            raise AuthError("Missing credentials (use X-API-Key: wxb_... or Authorization: Bearer <jwt|api_key>)", status=401)
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            raise AuthError("Invalid Authorization scheme (expected: Bearer <jwt|api_key>)", status=401)
        return self.authenticate_credential(parts[1].strip())
