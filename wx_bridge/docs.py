"""API documentation (GET / & GET /docs) and OpenAPI 3.1 schema (GET /openapi.json)."""
from __future__ import annotations

from typing import Any

from . import __version__

API_DOCS_MARKDOWN = f"""# wx-bridge — WeChat Archive & Read-Only HTTPS API (v{__version__})

面向 AI Agent 与个人数据归档的微信 HTTPS 服务与管理后台。
- **Web 管理后台**：浏览器打开 `https://<host>:<port>/admin`（或直接打开 `/`）
- **API 文档**：`GET /docs`（或非浏览器客户端直接 `GET /`）
- **OpenAPI Schema**：`GET /openapi.json`

数据持久化策略：后台自动增量同步微信解密记录到**独立标准明文 SQLite 归档库** (`archive/wx_archive.db`) 与解密后的媒体目录 (`archive/media/`)，完全脱离微信自身加密与版本升级风险；亦支持使用**自定义独立密码**导出加密备份 (`.wxbak`)。

---

## 1. 认证方式 (Authentication)

支持两种凭证，按权限隔离：

### 方式 A：只读 Agent API Key（**推荐给 AI Agent**）
在管理后台「🔑 API Keys」页生成（格式 `wxb_...`，仅创建时展示一次明文，服务端仅存 SHA-256 哈希）。
- **权限范围**：仅限只读数据接口（`/news`、`/session_list`、`/session_content`、`/search`、`/media/*`），**无法访问 `/admin/*`、`/keys/*`、`/status` 等管理接口**（返回 `403`）。
- **传参方式**（三选一）：
  - Header `X-API-Key: wxb_...`
  - Header `Authorization: Bearer wxb_...`
  - Query 参数 `?api_key=wxb_...`（读取媒体图片/文件时最方便）

```bash
curl -s -H "X-API-Key: wxb_你的只读Key" \\
  "https://<host>:<port>/news?range=24h&notified=true"
```

### 方式 B：管理员账号密码换取 JWT（全权限，供管理后台使用）
#### `POST /auth/login`
```bash
curl -s -X POST https://<host>:<port>/auth/login \\
  -H "Content-Type: application/json" \\
  -d '{{"username": "admin", "password": "<your_password>"}}'
```
返回 `access_token`（HS256 JWT，默认 24 小时），后续请求在 Header 传入：`Authorization: Bearer <access_token>`。
#### `POST /auth/refresh`
携带当前有效管理员 JWT 换发新 Token。

---

## 2. 统一 `range` 参数语法

| 写法 | 含义 | 示例 |
|---|---|---|
| `<N>m` / `<N>h` / `<N>d` / `<N>w` | 过去 N 分钟/小时/天/周 | `30m`, `6h`, `24h`, `7d` |
| `today` / `yesterday` | 今天 / 昨天 | `today`, `yesterday` |
| `unread` | 仅当前未读消息 | `unread` |
| `last:<N>` | 最近 N 条消息（仅 `/session_content`） | `last:50`, `last:200` |
| `<start>..<end>` | 自定义区间（Unix 秒、ISO-8601、`-2h`、`now`） | `2026-12-28..2026-12-29`, `2026-12-28T09:00:00..` |

---

## 3. 核心聊天与媒体接口（均需 JWT）

### `GET /news` — 一键聚合多会话消息摘要（**推荐 Agent 首选**）
- `range`（默认 `24h`）、`notified`（默认 `true`，过滤免打扰群/私聊；可选 `all`/`false`）
- `type`（默认 `dm,chatroom`；可选 `official`/`all`）、`only_unread`（默认 `false`）
- `sessions` / `exclude`（逗号分隔）、`max_sessions`（默认 30）、`max_per_session`（默认 30）、`max_chars`（默认 30000）
- `format`：`text`（默认，Markdown 汇总，含链接与媒体 URL）或 `json`

### `GET /session_list` — 会话列表与新消息数
- `notified`（`all`/`true`/`false`）、`type`、`only_unread`、`range`（传入时精确统计 `range_msg_count`）、`search`、`limit`/`offset`、`format`（`json`/`text`）

### `GET /session_content` — 单会话消息记录（含图片/视频/文件/链接元数据）
- `session`（必填，`session_id` 或显示名）、`range`（默认 `last:50`）、`before`/`after`、`limit`（默认 100）、`order`（`asc`/`desc`）、`search`、`types`（如 `text,image,video,file,link,quote`）、`include_raw`、`format`（`json`/`text`）
- 每条媒体消息在 JSON 中包含 `media: {{"id", "kind", "url", "thumb_url", "name", "size", "size_human"}}`，链接消息包含 `meta.link: {{"title", "description", "url", "source"}}`。

### `GET /media/<media_id>` — 读取/下载解密后的图片、视频、文件、语音
- 支持 `Authorization: Bearer <token>` 或 `?token=<token>`（便于浏览器 `<img>` / `<video>` 直接加载）
- 支持 `?thumb=1`（缩略图/视频封面）、`?download=1`（强制附件下载）、HTTP `Range`（`206 Partial Content` 视频拖动播放）
- 自动解密微信 `.dat` 图片（旧 XOR / V1 / V2）并永久保存标准明文副本到 `archive/media/`

### `GET /search` — 全局关键词搜索
- `q`（必填）、`range`（默认 `7d`）、`notified`、`type`、`limit`、`format`（`json`/`text`）

---

## 4. 运维、设置与归档接口（需 JWT）

- `GET /status`：系统状态、微信进程、密钥、硬链接索引、归档统计
- `GET /admin/config` & `PUT /admin/config`：在线读取/热更新配置项（微信目录、密钥路径、归档目录、同步间隔、图片密钥等）
- `POST /admin/auth/password`：修改管理员账号密码并吊销旧 Token
- `POST /admin/sync`：立即触发增量同步（`{{"full": true}}` 强制全量校验）
- `POST /admin/archive/export`：导出独立 SQLite 快照（`format="sqlite"`）或使用自定义密码加密的备份（`format="encrypted", passphrase="..."`）
- `POST /keys/refresh`：只读内存扫描刷新微信数据库密钥
- `POST /keys/capture_image_key` & `GET /keys/capture_image_key`：启动/查询 V2 图片 AES 密钥捕获任务
- `GET /admin/api_keys`、`POST /admin/api_keys`、`PATCH /admin/api_keys/<id>`、`DELETE /admin/api_keys/<id>`：管理只读 Agent API Key（创建、启用/禁用、删除吊销、查看使用统计）
- `GET /admin/logs`：查看服务端与后台同步日志（`lines`, `q`, `source=server|runner`）
- `GET /health`（免认证）：存活探针
"""


def build_openapi_spec() -> dict[str, Any]:
    admin_only = [{"BearerAuth": []}]
    agent_or_admin = [{"ApiKeyAuth": []}, {"BearerAuth": []}]
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "wx-bridge WeChat Archive & API",
            "version": __version__,
            "description": "Authenticated HTTPS API & Web Admin UI for independent WeChat archiving, media decryption (images/videos/files/links), and AI agent queries.",
        },
        "components": {
            "securitySchemes": {
                "ApiKeyAuth": {"type": "apiKey", "in": "header", "name": "X-API-Key"},
                "BearerAuth": {"type": "http", "scheme": "bearer", "bearerFormat": "JWT or wxb_ API Key"},
            }
        },
        "paths": {
            "/": {"get": {"summary": "Web Admin UI (browser) or API docs Markdown (CLI/agent)", "responses": {"200": {"description": "OK"}}}},
            "/docs": {"get": {"summary": "Markdown API documentation", "responses": {"200": {"description": "Markdown"}}}},
            "/admin": {"get": {"summary": "Web Admin Dashboard UI", "responses": {"200": {"description": "HTML"}}}},
            "/health": {"get": {"summary": "Health check", "responses": {"200": {"description": "OK"}}}},
            "/auth/login": {
                "post": {
                    "summary": "Login with username/password to get JWT",
                    "requestBody": {
                        "required": True,
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "required": ["username", "password"],
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"},
                                        "ttl_seconds": {"type": "integer"},
                                    },
                                }
                            }
                        },
                    },
                    "responses": {"200": {"description": "JWT token"}},
                }
            },
            "/auth/refresh": {"post": {"summary": "Refresh active JWT (admin)", "security": admin_only, "responses": {"200": {"description": "JWT token"}}}},
            "/session_list": {
                "get": {
                    "summary": "List WeChat sessions with unread/new counts",
                    "security": agent_or_admin,
                    "parameters": [
                        {"name": "notified", "in": "query", "schema": {"type": "string", "enum": ["all", "true", "false"], "default": "all"}},
                        {"name": "type", "in": "query", "schema": {"type": "string", "default": "all"}},
                        {"name": "only_unread", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "range", "in": "query", "schema": {"type": "string"}},
                        {"name": "search", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50}},
                        {"name": "offset", "in": "query", "schema": {"type": "integer", "default": 0}},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "text"], "default": "json"}},
                    ],
                    "responses": {"200": {"description": "Sessions"}},
                }
            },
            "/session_content": {
                "get": {
                    "summary": "Get messages (including media & links) of one session",
                    "security": agent_or_admin,
                    "parameters": [
                        {"name": "session", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "range", "in": "query", "schema": {"type": "string", "default": "last:50"}},
                        {"name": "before", "in": "query", "schema": {"type": "string"}},
                        {"name": "after", "in": "query", "schema": {"type": "string"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 100}},
                        {"name": "order", "in": "query", "schema": {"type": "string", "enum": ["asc", "desc"], "default": "asc"}},
                        {"name": "search", "in": "query", "schema": {"type": "string"}},
                        {"name": "types", "in": "query", "schema": {"type": "string"}},
                        {"name": "include_raw", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "text"], "default": "json"}},
                    ],
                    "responses": {"200": {"description": "Messages"}},
                }
            },
            "/news": {
                "get": {
                    "summary": "Aggregate multi-session messages into a single agent digest",
                    "security": agent_or_admin,
                    "parameters": [
                        {"name": "range", "in": "query", "schema": {"type": "string", "default": "24h"}},
                        {"name": "notified", "in": "query", "schema": {"type": "string", "enum": ["true", "false", "all"], "default": "true"}},
                        {"name": "type", "in": "query", "schema": {"type": "string", "default": "dm,chatroom"}},
                        {"name": "only_unread", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "sessions", "in": "query", "schema": {"type": "string"}},
                        {"name": "exclude", "in": "query", "schema": {"type": "string"}},
                        {"name": "max_sessions", "in": "query", "schema": {"type": "integer", "default": 30}},
                        {"name": "max_per_session", "in": "query", "schema": {"type": "integer", "default": 30}},
                        {"name": "max_chars", "in": "query", "schema": {"type": "integer", "default": 30000}},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["text", "json"], "default": "text"}},
                    ],
                    "responses": {"200": {"description": "Aggregated news"}},
                }
            },
            "/media/{media_id}": {
                "get": {
                    "summary": "Serve decrypted image, video (with Range), file, or voice",
                    "security": agent_or_admin,
                    "parameters": [
                        {"name": "media_id", "in": "path", "required": True, "schema": {"type": "string"}},
                        {"name": "thumb", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "download", "in": "query", "schema": {"type": "boolean", "default": False}},
                        {"name": "api_key", "in": "query", "schema": {"type": "string"}},
                        {"name": "token", "in": "query", "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "Media binary"}, "206": {"description": "Partial content"}},
                }
            },
            "/search": {
                "get": {
                    "summary": "Search messages across archived sessions",
                    "security": agent_or_admin,
                    "parameters": [
                        {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}},
                        {"name": "range", "in": "query", "schema": {"type": "string", "default": "7d"}},
                        {"name": "notified", "in": "query", "schema": {"type": "string", "default": "all"}},
                        {"name": "type", "in": "query", "schema": {"type": "string", "default": "dm,chatroom"}},
                        {"name": "limit", "in": "query", "schema": {"type": "integer", "default": 50}},
                        {"name": "format", "in": "query", "schema": {"type": "string", "enum": ["json", "text"], "default": "json"}},
                    ],
                    "responses": {"200": {"description": "Search hits"}},
                }
            },
            "/status": {"get": {"summary": "System & archive status (admin)", "security": admin_only, "responses": {"200": {"description": "Status"}}}},
            "/keys/refresh": {"post": {"summary": "Refresh DB keys from running Weixin.exe (admin)", "security": admin_only, "responses": {"200": {"description": "Result"}}}},
            "/keys/capture_image_key": {
                "get": {"summary": "Get V2 image key capture status (admin)", "security": admin_only, "responses": {"200": {"description": "Status"}}},
                "post": {"summary": "Start async V2 image key capture (admin)", "security": admin_only, "responses": {"200": {"description": "Started"}}},
            },
            "/admin/api_keys": {
                "get": {"summary": "List read-only Agent API keys (admin)", "security": admin_only, "responses": {"200": {"description": "API keys"}}},
                "post": {"summary": "Create read-only Agent API key (admin)", "security": admin_only, "responses": {"200": {"description": "Created key (plaintext shown once)"}}},
            },
            "/admin/config": {
                "get": {"summary": "Get sanitized config (admin)", "security": admin_only, "responses": {"200": {"description": "Config"}}},
                "put": {"summary": "Update config & hot-reload (admin)", "security": admin_only, "responses": {"200": {"description": "Updated"}}},
            },
            "/admin/sync": {"post": {"summary": "Trigger immediate archive sync (admin)", "security": admin_only, "responses": {"200": {"description": "Sync result"}}}},
            "/admin/logs": {"get": {"summary": "Read server/daemon logs (admin)", "security": admin_only, "responses": {"200": {"description": "Logs"}}}},
            "/admin/archive/export": {"post": {"summary": "Export independent SQLite or passphrase-encrypted backup (admin)", "security": admin_only, "responses": {"200": {"description": "Backup file"}}}},
        },
    }
