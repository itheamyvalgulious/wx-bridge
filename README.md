# wx-bridge

Read-only HTTPS bridge, local archive, Web Admin UI, and AI Agent API server for Windows WeChat 4.x.

## Features

- **HTTPS server with non-blocking TLS**: Runs TLS handshakes in worker threads with a timeout so half-open connections do not stall `accept()`. Auto-generates ECDSA P-256 self-signed SAN certificates via `openssl`.
- **Two-tier authentication**:
  - **Admin (JWT)**: `scrypt` password hashing, brute-force lockout, configurable TTL, secret rotation, and token revocation.
  - **Read-only Agent API Keys (`wxb_...`)**: Stored as SHA-256 hashes only, shown once at creation, scoped strictly to read-only endpoints (`/news`, `/session_list`, `/session_content`, `/search`, `/media/*`).
- **Web Admin UI (`/admin`)**: Manage settings, API Keys, message archive sync, encrypted `.wxbak` backup export, and built-in API documentation.
- **Read-only WeChat 4.x integration**: DB key extraction (`Config.Cipher`), V2 `.dat` image decryption, media archival, and incremental SQLite archive sync.
- **Self-describing API**: `GET /` (CLI User-Agent), `GET /docs`, and `GET /openapi.json` expose Markdown and OpenAPI specs directly for agents.

## Project Structure

```text
wx-bridge/
├── wx_https_server.py          # CLI & HTTPS server entry point
├── wx_bridge/
│   ├── __init__.py
│   ├── archive.py              # Incremental SQLite archive & encrypted .wxbak backup
│   ├── auth.py                 # JWT auth, API Keys, rate limiting & lockout
│   ├── config.py               # Config loader, scrypt hashing & defaults
│   ├── docs.py                 # Markdown docs & OpenAPI 3.x generator
│   ├── engine.py               # WeChat 4.x DB reader & query engine
│   ├── keys.py                 # Read-only DB key & image key extraction
│   ├── media.py                # Media discovery, decryption & streaming
│   ├── server.py               # Threading HTTPS server & HTTP router
│   ├── tls.py                  # Self-signed SAN cert generation via openssl
│   └── webui.py                # Single-page Admin UI (HTML/CSS/JS)
├── scripts/
│   └── setup_https_task.ps1    # Windows Task Scheduler & firewall setup
├── server_config.example.json  # Example config (copy to server_config.json)
└── requirements.txt
```

## Quick Start

Requires Python 3.11+ (Windows recommended for live WeChat 4.x access) and `openssl` in `PATH` if auto-generating TLS certificates.

```bash
pip install -r requirements.txt
python wx_https_server.py
```

On first run, `server_config.json` is initialized with a random `jwt_secret` and a generated admin password printed once to stdout. You can also set credentials explicitly:

```bash
python wx_https_server.py --set-auth -u admin -p "<strong-password>"
```

Open `https://127.0.0.1:8443/admin` in a browser.

## Common CLI Flags

```bash
python wx_https_server.py --host 0.0.0.0 --port 8443
python wx_https_server.py --extract-keys
python wx_https_server.py --rotate-secret
python wx_https_server.py --gen-cert --extra-san wx.example.com
python wx_https_server.py --decrypt-backup backup.wxbak -p "<passphrase>" -o archive.db
```

## Agent API Key Usage

Create a read-only API Key in **Admin UI → API Keys**, then call any read-only endpoint:

```bash
# Header (recommended)
curl -s -H "X-API-Key: wxb_YOUR_KEY" \
  "https://<your-host>/news?range=24h&notified=true"

# Bearer token (auto-detects wxb_ prefix)
curl -s -H "Authorization: Bearer wxb_YOUR_KEY" \
  "https://<your-host>/session_list?notified=true"

# Query parameter (convenient for media URLs)
curl -s "https://<your-host>/media/<media_id>?api_key=wxb_YOUR_KEY"
```

Requests using an API Key against `/admin/*`, `/keys/*`, `/status`, or `/auth/refresh` return `403 Forbidden`.

## Windows Background Service

To run silently at logon via Task Scheduler:

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\setup_https_task.ps1
```

Optional parameters: `-ProjectDir`, `-PythonW`, `-TaskName`, `-User`, `-Port`.

## Security Notes

- Never commit `server_config.json`, `all_keys.json`, `certs/`, `archive/`, or logs (all ignored in `.gitignore`).
- When running behind a reverse proxy or tunnel (e.g., Cloudflare Tunnel), enable `server.trust_proxy` so rate limiting and login lockout track the real client IP via `X-Forwarded-For`.
- Rotate the JWT secret (`--rotate-secret` or Admin UI) to immediately revoke all active admin JWTs.
