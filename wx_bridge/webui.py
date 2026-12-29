"""Self-contained Web Admin UI (HTML/CSS/JS, zero external CDN dependencies) for wx-bridge."""
from __future__ import annotations

from . import __version__


def render_admin_html() -> str:
    return _ADMIN_HTML.replace("__VERSION__", __version__)


_ADMIN_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>wx-bridge 管理后台</title>
<style>
:root {
  --bg: #0f1419;
  --panel: #161d26;
  --panel2: #1c2531;
  --border: #2a3646;
  --text: #e6edf3;
  --muted: #8b9bb0;
  --accent: #22c55e;
  --accent-dim: rgba(34, 197, 94, 0.14);
  --blue: #3b82f6;
  --amber: #f59e0b;
  --red: #ef4444;
  --self-bg: #163b2b;
  --other-bg: #1e2938;
  --radius: 10px;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; background: var(--bg); color: var(--text); font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", sans-serif; font-size: 14px; }
a { color: #60a5fa; text-decoration: none; }
a:hover { text-decoration: underline; }
button { cursor: pointer; font-family: inherit; font-size: 13px; border: 1px solid var(--border); background: var(--panel2); color: var(--text); padding: 7px 13px; border-radius: 7px; transition: .15s; }
button:hover { border-color: #4b5e77; background: #243040; }
button.primary { background: var(--accent); color: #052011; border-color: var(--accent); font-weight: 600; }
button.primary:hover { filter: brightness(1.08); }
button.danger { background: rgba(239,68,68,.15); color: #fca5a5; border-color: rgba(239,68,68,.4); }
button.danger:hover { background: rgba(239,68,68,.26); }
button.small { padding: 4px 9px; font-size: 12px; }
button:disabled { opacity: .5; cursor: not-allowed; }
input, select, textarea { background: #0d1218; color: var(--text); border: 1px solid var(--border); border-radius: 7px; padding: 7px 10px; font-family: inherit; font-size: 13px; outline: none; }
input:focus, select:focus, textarea:focus { border-color: var(--accent); }

/* Login overlay */
#login-screen { position: fixed; inset: 0; background: radial-gradient(circle at top, #172433, #0b0f14 70%); display: flex; align-items: center; justify-content: center; z-index: 1000; }
.login-card { width: 360px; max-width: 92vw; background: var(--panel); border: 1px solid var(--border); border-radius: 14px; padding: 28px; box-shadow: 0 20px 60px rgba(0,0,0,.5); }
.login-card h1 { margin: 0 0 6px; font-size: 22px; display: flex; align-items: center; gap: 8px; }
.login-card p { margin: 0 0 20px; color: var(--muted); font-size: 13px; }
.field { margin-bottom: 14px; }
.field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 5px; }
.field input, .field select, .field textarea { width: 100%; }
.err { color: #fca5a5; font-size: 12px; margin-top: 8px; min-height: 18px; }

/* Main layout */
#app { display: none; height: 100vh; flex-direction: column; }
.topbar { height: 52px; background: var(--panel); border-bottom: 1px solid var(--border); display: flex; align-items: center; justify-content: space-between; padding: 0 18px; flex-shrink: 0; gap: 12px; }
.brand { font-weight: 700; font-size: 16px; display: flex; align-items: center; gap: 8px; white-space: nowrap; }
.brand .ver { font-size: 11px; color: var(--accent); background: var(--accent-dim); padding: 2px 7px; border-radius: 99px; font-weight: 600; }
.nav { display: flex; gap: 4px; overflow-x: auto; }
.nav button { border: none; background: transparent; color: var(--muted); padding: 8px 13px; border-radius: 7px; font-weight: 500; white-space: nowrap; }
.nav button:hover { color: var(--text); background: rgba(255,255,255,.05); }
.nav button.active { color: var(--accent); background: var(--accent-dim); font-weight: 600; }
.top-right { display: flex; align-items: center; gap: 8px; white-space: nowrap; }
.status-dot { width: 8px; height: 8px; border-radius: 50%; background: var(--accent); display: inline-block; }
.status-dot.warn { background: var(--amber); }

.main { flex: 1; min-height: 0; overflow: hidden; display: flex; flex-direction: column; }
.tab { display: none; flex: 1; min-height: 0; overflow: hidden; }
.tab.active { display: flex; }

/* Chat browser tab */
.chat-layout { display: flex; width: 100%; height: 100%; min-height: 0; }
.sess-col { width: 320px; min-width: 260px; max-width: 40vw; background: var(--panel); border-right: 1px solid var(--border); display: flex; flex-direction: column; min-height: 0; }
.sess-tools { padding: 10px; border-bottom: 1px solid var(--border); display: flex; flex-direction: column; gap: 8px; }
.pills { display: flex; flex-wrap: wrap; gap: 4px; }
.pills button { padding: 4px 8px; font-size: 12px; border-radius: 6px; }
.pills button.active { background: var(--accent-dim); border-color: var(--accent); color: var(--accent); }
.sess-list { flex: 1; overflow-y: auto; }
.sess-item { padding: 10px 12px; border-bottom: 1px solid rgba(42,54,70,.5); cursor: pointer; display: flex; flex-direction: column; gap: 4px; }
.sess-item:hover { background: rgba(255,255,255,.03); }
.sess-item.active { background: rgba(34,197,94,.12); border-left: 3px solid var(--accent); padding-left: 9px; }
.sess-row1 { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
.sess-name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sess-time { font-size: 11px; color: var(--muted); flex-shrink: 0; }
.sess-row2 { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; color: var(--muted); }
.sess-sum { overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.badge { font-size: 11px; padding: 1px 6px; border-radius: 99px; font-weight: 600; flex-shrink: 0; }
.badge.unread { background: var(--red); color: #fff; }
.badge.muted { background: #263140; color: var(--muted); }
.badge.pin { background: rgba(245,158,11,.2); color: #fbbf24; }
.badge.ok { background: var(--accent-dim); color: var(--accent); }

.msg-col { flex: 1; min-width: 0; display: flex; flex-direction: column; min-height: 0; background: var(--bg); }
.msg-header { padding: 10px 16px; background: var(--panel); border-bottom: 1px solid var(--border); display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 10px; }
.msg-title { font-weight: 700; font-size: 15px; }
.msg-sub { font-size: 12px; color: var(--muted); }
.msg-filters { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.msg-stream { flex: 1; overflow-y: auto; padding: 16px; display: flex; flex-direction: column; gap: 10px; }
.msg-wrap { display: flex; flex-direction: column; max-width: 78%; }
.msg-wrap.self { align-self: flex-end; align-items: flex-end; }
.msg-wrap.other { align-self: flex-start; align-items: flex-start; }
.msg-wrap.sys { align-self: center; align-items: center; max-width: 90%; }
.msg-meta { font-size: 11px; color: var(--muted); margin-bottom: 3px; display: flex; gap: 8px; }
.bubble { padding: 9px 13px; border-radius: 11px; background: var(--other-bg); border: 1px solid rgba(255,255,255,.06); line-height: 1.5; word-break: break-word; white-space: pre-wrap; }
.msg-wrap.self .bubble { background: var(--self-bg); border-color: rgba(34,197,94,.25); }
.msg-wrap.sys .bubble { background: transparent; border: none; color: var(--muted); font-size: 12px; padding: 2px 8px; }

/* Media cards inside bubbles */
.media-img { max-width: 300px; max-height: 280px; border-radius: 8px; cursor: zoom-in; display: block; margin-top: 4px; background: #0a0e13; }
.media-err { padding: 8px 10px; background: rgba(245,158,11,.12); border: 1px solid rgba(245,158,11,.35); border-radius: 8px; color: #fcd34d; font-size: 12px; margin-top: 4px; display: flex; flex-direction: column; gap: 6px; }
.media-video { max-width: 360px; max-height: 260px; border-radius: 8px; display: block; margin-top: 4px; background: #000; }
.file-card { display: flex; align-items: center; justify-content: space-between; gap: 12px; background: rgba(0,0,0,.22); border: 1px solid var(--border); border-radius: 8px; padding: 9px 12px; margin-top: 4px; min-width: 240px; }
.file-info { min-width: 0; }
.file-name { font-weight: 600; font-size: 13px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.file-sz { font-size: 11px; color: var(--muted); margin-top: 2px; }
.link-card { display: block; background: rgba(59,130,246,.08); border: 1px solid rgba(59,130,246,.3); border-radius: 8px; padding: 9px 12px; margin-top: 4px; color: var(--text); max-width: 420px; }
.link-card:hover { background: rgba(59,130,246,.15); text-decoration: none; }
.link-title { font-weight: 600; color: #93c5fd; margin-bottom: 3px; }
.link-des { font-size: 12px; color: var(--muted); display: -webkit-box; -webkit-line-clamp: 3; -webkit-box-orient: vertical; overflow: hidden; }
.link-url { font-size: 11px; color: #64748b; margin-top: 4px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.quote-box { border-left: 3px solid var(--accent); padding: 4px 9px; margin-bottom: 6px; background: rgba(0,0,0,.2); border-radius: 4px; font-size: 12px; color: var(--muted); }

/* Scrollable page tabs */
.page-scroll { flex: 1; overflow-y: auto; padding: 20px; width: 100%; }
.container { max-width: 1120px; margin: 0 auto; display: flex; flex-direction: column; gap: 16px; }
.card { background: var(--panel); border: 1px solid var(--border); border-radius: var(--radius); padding: 18px; }
.card h2 { margin: 0 0 12px; font-size: 16px; display: flex; align-items: center; justify-content: space-between; gap: 8px; }
.grid2 { display: grid; grid-template-columns: repeat(auto-fit, minmax(280px, 1fr)); gap: 14px; }
.grid4 { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 12px; }
.stat { background: var(--panel2); border: 1px solid var(--border); border-radius: 9px; padding: 13px 15px; }
.stat .k { font-size: 12px; color: var(--muted); }
.stat .v { font-size: 20px; font-weight: 700; margin-top: 4px; word-break: break-all; }
.stat .s { font-size: 11px; color: var(--muted); margin-top: 4px; }
.row-actions { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
pre.codebox { background: #0a0e14; border: 1px solid var(--border); border-radius: 8px; padding: 14px; overflow: auto; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; line-height: 1.55; white-space: pre-wrap; word-break: break-word; margin: 0; max-height: 68vh; }
.checkbox-row { display: flex; align-items: center; gap: 8px; margin: 6px 0; }
.checkbox-row input[type=checkbox] { width: auto; }
.toast { position: fixed; right: 20px; bottom: 20px; background: #1e293b; border: 1px solid var(--accent); color: var(--text); padding: 10px 16px; border-radius: 9px; box-shadow: 0 10px 30px rgba(0,0,0,.45); z-index: 2000; display: none; max-width: 420px; }
.toast.err-toast { border-color: var(--red); }
table.tbl { width: 100%; border-collapse: collapse; font-size: 13px; }
table.tbl th, table.tbl td { text-align: left; padding: 10px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
table.tbl th { color: var(--muted); font-weight: 600; font-size: 12px; }
.reveal-box { background: rgba(34,197,94,.1); border: 1px solid rgba(34,197,94,.45); border-radius: 9px; padding: 14px; margin-bottom: 14px; display: none; }
.reveal-key { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 14px; background: #0a0e14; padding: 9px 12px; border-radius: 7px; border: 1px solid var(--border); word-break: break-all; margin: 8px 0; color: #86efac; }

/* Lightbox */
#lightbox { position: fixed; inset: 0; background: rgba(0,0,0,.88); display: none; align-items: center; justify-content: center; z-index: 1500; flex-direction: column; gap: 12px; padding: 20px; }
#lightbox img { max-width: 92vw; max-height: 84vh; border-radius: 8px; box-shadow: 0 10px 40px rgba(0,0,0,.7); }
</style>
</head>
<body>

<div id="login-screen">
  <div class="login-card">
    <h1>🔐 wx-bridge</h1>
    <p>微信独立归档与 HTTPS API 管理控制台 (v__VERSION__)</p>
    <form id="login-form">
      <div class="field"><label>用户名</label><input id="l-user" value="admin" autocomplete="username" required></div>
      <div class="field"><label>密码</label><input id="l-pass" type="password" autocomplete="current-password" required></div>
      <button class="primary" type="submit" style="width:100%;padding:9px">登录</button>
      <div id="l-err" class="err"></div>
    </form>
  </div>
</div>

<div id="app">
  <div class="topbar">
    <div class="brand">
      <span>💬 wx-bridge</span>
      <span class="ver">v__VERSION__</span>
    </div>
    <div class="nav">
      <button data-tab="chats" class="active">聊天记录</button>
      <button data-tab="news">Agent 汇总</button>
      <button data-tab="apikeys">API Keys</button>
      <button data-tab="archive">归档与密钥</button>
      <button data-tab="settings">系统设置</button>
      <button data-tab="logs">运行日志</button>
      <button data-tab="docs">API 文档</button>
    </div>
    <div class="top-right">
      <span id="top-status" class="msg-sub"><span class="status-dot"></span> 已连接</span>
      <button class="small" id="btn-quick-sync" title="立即增量同步微信最新记录到独立归档">立即同步</button>
      <button class="small danger" id="btn-logout">退出</button>
    </div>
  </div>

  <div class="main">
    <!-- TAB 1: CHATS -->
    <div id="tab-chats" class="tab active">
      <div class="chat-layout">
        <div class="sess-col">
          <div class="sess-tools">
            <input id="sess-q" placeholder="搜索会话名称 / wxid...">
            <div class="pills" id="sess-pills">
              <button data-f="all" class="active">全部</button>
              <button data-f="notified">提醒</button>
              <button data-f="muted">免打扰</button>
              <button data-f="unread">未读</button>
              <button data-f="dm">私聊</button>
              <button data-f="chatroom">群聊</button>
            </div>
          </div>
          <div id="sess-list" class="sess-list"></div>
        </div>
        <div class="msg-col">
          <div class="msg-header">
            <div>
              <div id="cur-sess-title" class="msg-title">请选择左侧会话</div>
              <div id="cur-sess-sub" class="msg-sub">支持图片预览、视频流播放、文件下载与链接卡片</div>
            </div>
            <div class="msg-filters">
              <select id="msg-range">
                <option value="last:50">最近 50 条</option>
                <option value="last:200">最近 200 条</option>
                <option value="24h">近 24 小时</option>
                <option value="7d">近 7 天</option>
                <option value="30d">近 30 天</option>
                <option value="today">今天</option>
                <option value="unread">仅未读</option>
                <option value="all">全部历史(限500条)</option>
              </select>
              <select id="msg-type">
                <option value="">全部类型</option>
                <option value="text">纯文本</option>
                <option value="image">图片</option>
                <option value="video,minivideo">视频</option>
                <option value="file">文件</option>
                <option value="link,applet">链接</option>
                <option value="quote">引用回复</option>
                <option value="voice">语音</option>
              </select>
              <input id="msg-search" placeholder="会话内搜索..." style="width:150px">
              <button class="small primary" id="btn-reload-msgs">刷新</button>
            </div>
          </div>
          <div id="msg-stream" class="msg-stream"></div>
        </div>
      </div>
    </div>

    <!-- TAB 2: NEWS AGGREGATOR -->
    <div id="tab-news" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>📰 Agent 消息聚合预览 (<code>GET /news</code>)</h2>
            <div class="grid4" style="margin-bottom:12px">
              <div class="field"><label>范围 (range)</label><input id="n-range" value="24h" placeholder="24h / today / unread / 2026-12-28.."></div>
              <div class="field"><label>免打扰过滤 (notified)</label>
                <select id="n-notified"><option value="true" selected>true (仅提醒，过滤免打扰)</option><option value="all">all (全部)</option><option value="false">false (仅免打扰)</option></select>
              </div>
              <div class="field"><label>会话类型 (type)</label>
                <select id="n-type"><option value="dm,chatroom" selected>dm,chatroom (私聊+群聊)</option><option value="dm">dm (仅私聊)</option><option value="chatroom">chatroom (仅群聊)</option><option value="all">all (含公众号)</option></select>
              </div>
              <div class="field"><label>输出格式 (format)</label>
                <select id="n-fmt"><option value="text" selected>text (Markdown 摘要)</option><option value="json">json (结构化)</option></select>
              </div>
            </div>
            <div class="row-actions" style="margin-bottom:12px">
              <label class="checkbox-row"><input type="checkbox" id="n-unread"> 仅未读会话</label>
              <span class="msg-sub">最多会话:</span><input id="n-maxs" value="25" style="width:65px">
              <span class="msg-sub">每会话最多条数:</span><input id="n-maxp" value="25" style="width:65px">
              <button class="primary" id="btn-run-news">生成聚合摘要</button>
              <button id="btn-copy-news">复制结果</button>
              <button id="btn-copy-curl">复制 Agent curl</button>
            </div>
            <pre id="news-out" class="codebox">点击「生成聚合摘要」测试 Agent 单次调用效果...</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 2.5: AGENT API KEYS -->
    <div id="tab-apikeys" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>🔑 创建只读 Agent API Key</h2>
            <p class="msg-sub" style="margin-top:-6px;margin-bottom:14px">为外部 AI Agent 签发独立的<b>只读 API Key</b>（前缀 <code>wxb_</code>）。仅能访问 <code>/news</code>、<code>/session_list</code>、<code>/session_content</code>、<code>/search</code>、<code>/media/*</code>，无法修改设置、导出数据库或触碰管理接口；服务端仅存 SHA-256 哈希。</p>
            <div class="grid4" style="margin-bottom:12px">
              <div class="field"><label>名称（如 OpenCode / Claude）</label><input id="ak-name" placeholder="例如 OpenCode Agent"></div>
              <div class="field"><label>有效期</label>
                <select id="ak-exp">
                  <option value="0" selected>永不过期（手动吊销）</option>
                  <option value="7">7 天</option>
                  <option value="30">30 天</option>
                  <option value="90">90 天</option>
                  <option value="365">365 天</option>
                </select>
              </div>
              <div class="field"><label>备注（可选）</label><input id="ak-note" placeholder="用途说明"></div>
              <div class="field" style="display:flex;align-items:flex-end">
                <button class="primary" id="btn-create-ak" style="width:100%">生成只读 API Key</button>
              </div>
            </div>
            <div id="ak-reveal" class="reveal-box">
              <div style="font-weight:600;color:#86efac">✅ API Key 已创建（明文仅展示这一次，请立即保存！）</div>
              <div id="ak-reveal-val" class="reveal-key"></div>
              <div class="row-actions">
                <button class="small primary" id="btn-copy-ak">复制 API Key</button>
                <button class="small" id="btn-copy-ak-curl">复制 Agent curl 示例</button>
                <button class="small" onclick="document.getElementById('ak-reveal').style.display='none'">隐藏</button>
              </div>
            </div>
          </div>

          <div class="card">
            <h2>📋 已签发的 API Keys <button class="small" id="btn-reload-aks">刷新列表</button></h2>
            <div style="overflow-x:auto">
              <table class="tbl">
                <thead>
                  <tr><th>名称 / 备注</th><th>Key 前缀</th><th>权限</th><th>状态</th><th>到期时间</th><th>调用次数 / 最近使用</th><th>操作</th></tr>
                </thead>
                <tbody id="ak-tbody"><tr><td colspan="7" class="msg-sub">加载中...</td></tr></tbody>
              </table>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 3: ARCHIVE & KEYS -->
    <div id="tab-archive" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>💾 独立归档库与实时状态 <button class="small" id="btn-refresh-status">刷新状态</button></h2>
            <p class="msg-sub" style="margin-top:-6px;margin-bottom:14px">所有消息持续增量同步至本地标准明文 SQLite（<code>wx_archive.db</code>）与解密媒体目录（<code>archive/media/</code>），彻底脱离微信密钥与版本升级限制。</p>
            <div class="grid4" id="status-cards"></div>
          </div>

          <div class="grid2">
            <div class="card">
              <h2>🔑 微信密钥管理</h2>
              <p class="msg-sub">数据库密钥自动通过只读内存扫描获取；微信 4.x V2 图片 AES 密钥仅在微信查看图片时短暂载入内存，捕获一次后永久保存。</p>
              <div class="row-actions" style="margin:12px 0">
                <button class="primary" id="btn-refresh-db-keys">刷新微信 DB 密钥</button>
                <button id="btn-capture-img-key">捕获 V2 图片密钥 (60s)</button>
                <button class="danger small" id="btn-stop-img-key" style="display:none">停止捕获</button>
              </div>
              <div id="img-key-status" class="msg-sub" style="padding:10px;background:var(--panel2);border-radius:8px;border:1px solid var(--border)">状态加载中...</div>
            </div>

            <div class="card">
              <h2>📦 归档同步与独立备份导出</h2>
              <div class="row-actions" style="margin-bottom:14px">
                <button class="primary" id="btn-sync-inc">立即增量同步</button>
                <button id="btn-sync-full">强制全量校验同步</button>
                <button id="btn-exp-sqlite">导出明文 SQLite (.db)</button>
              </div>
              <div style="border-top:1px solid var(--border);padding-top:12px">
                <div class="msg-sub" style="margin-bottom:8px">使用<b>你自己的独立密码</b>导出 AES-256-CBC + HMAC 加密备份（完全不依赖微信密钥，随时可用 <code>--decrypt-backup</code> 还原）：</div>
                <div class="row-actions">
                  <input id="exp-pass" type="password" placeholder="输入你的自定义备份密码 (至少6位)" style="flex:1;min-width:200px">
                  <button id="btn-exp-enc">导出加密备份 (.wxbak)</button>
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 4: SETTINGS -->
    <div id="tab-settings" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>⚙️ 数据源、归档与网络设置 <button class="primary" id="btn-save-cfg">保存并立即生效</button></h2>
            <div class="grid2">
              <div>
                <h3 style="margin:0 0 10px;font-size:14px;color:var(--accent)">微信数据源 & 密钥</h3>
                <div class="field"><label>微信数据目录 (data_dir，留空自动检测默认路径)</label><input id="c-datadir" placeholder="例如 C:\Users\<user>\Documents\xwechat_files"></div>
                <div class="field"><label>指定账号目录 (account，留空自动选择活跃账号)</label><input id="c-account" placeholder="例如 wxid_example123456_0000"></div>
                <div class="field"><label>数据库密钥文件路径 (keys_file)</label><input id="c-keysfile"></div>
                <div class="field"><label>V2 图片 AES 密钥（留空保留现有；可手动填 16位ASCII 或 32位hex）</label><input id="c-imgaes" placeholder="留空表示不修改"></div>
                <div class="field"><label>V2 图片 XOR 字节（如 0x2c，留空自动检测）</label><input id="c-imgxor" placeholder="0x2c"></div>
                <label class="checkbox-row"><input type="checkbox" id="c-autoext"> 启动及解密失败时自动扫描 Weixin.exe 刷新 DB 密钥</label>
              </div>
              <div>
                <h3 style="margin:0 0 10px;font-size:14px;color:var(--accent)">独立归档存储</h3>
                <div class="field"><label>独立归档目录 (archive.dir，存放 wx_archive.db 与 media/)</label><input id="c-archivedir"></div>
                <div class="field"><label>后台自动同步间隔（秒，5~3600）</label><input id="c-syncint" type="number" min="5" max="3600"></div>
                <label class="checkbox-row"><input type="checkbox" id="c-autosync"> 开启后台定时增量同步</label>
                <label class="checkbox-row"><input type="checkbox" id="c-archmedia"> 访问图片/视频/文件时自动保存明文副本到 archive/media/</label>

                <h3 style="margin:18px 0 10px;font-size:14px;color:var(--accent)">HTTPS / TLS & 安全</h3>
                <div class="grid2">
                  <div class="field"><label>监听地址 (改后需重启)</label><input id="c-host"></div>
                  <div class="field"><label>监听端口 (改后需重启)</label><input id="c-port" type="number"></div>
                </div>
                <div class="field"><label>TLS 证书路径 (cert_file)</label><input id="c-cert"></div>
                <div class="field"><label>TLS 私钥路径 (key_file)</label><input id="c-key"></div>
                <div class="field"><label>自签证书额外 SAN（公网域名或 IP，逗号分隔）</label><input id="c-sans" placeholder="wx.example.com, 1.2.3.4"></div>
                <div class="grid2">
                  <div class="field"><label>JWT 有效期（秒）</label><input id="c-jwtttl" type="number"></div>
                  <div class="field"><label>单 IP 每分钟限流</label><input id="c-rpm" type="number"></div>
                </div>
                <label class="checkbox-row"><input type="checkbox" id="c-proxy"> 信任 X-Forwarded-For（仅挂在反代/CF Tunnel 后开启）</label>
                <div class="row-actions" style="margin-top:8px">
                  <button class="small" id="btn-regen-cert">按 SAN 重新生成自签证书</button>
                </div>
              </div>
            </div>
          </div>

          <div class="card">
            <h2>🛡️ 管理员账号密码与 Token 吊销</h2>
            <div class="grid4">
              <div class="field"><label>当前密码</label><input id="p-cur" type="password"></div>
              <div class="field"><label>新用户名（可选）</label><input id="p-user" placeholder="留空不变"></div>
              <div class="field"><label>新密码（至少 8 位）</label><input id="p-new" type="password"></div>
              <div class="field" style="display:flex;align-items:flex-end;gap:8px">
                <button class="primary" id="btn-change-pw">修改密码</button>
                <button class="danger" id="btn-rotate-jwt">轮换 JWT 密钥</button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 5: LOGS -->
    <div id="tab-logs" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>📜 运行与同步日志</h2>
            <div class="row-actions" style="margin-bottom:12px">
              <select id="log-src">
                <option value="server">https_server.log (HTTPS 服务 & 归档同步)</option>
                <option value="runner">runner.log (后台 wxmonitor 监控)</option>
              </select>
              <select id="log-lines">
                <option value="100">最近 100 行</option>
                <option value="200" selected>最近 200 行</option>
                <option value="500">最近 500 行</option>
                <option value="1000">最近 1000 行</option>
              </select>
              <input id="log-q" placeholder="按关键词过滤日志..." style="width:200px">
              <button class="primary small" id="btn-reload-logs">刷新</button>
              <label class="checkbox-row"><input type="checkbox" id="log-auto"> 每 5 秒自动刷新</label>
              <span id="log-meta" class="msg-sub"></span>
            </div>
            <pre id="log-out" class="codebox" style="max-height:72vh">加载中...</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- TAB 6: API DOCS -->
    <div id="tab-docs" class="tab">
      <div class="page-scroll">
        <div class="container">
          <div class="card">
            <h2>📖 Agent API 文档 <div class="row-actions"><a href="/openapi.json" target="_blank"><button class="small">打开 OpenAPI 3.1 JSON</button></a><button class="small" id="btn-copy-token">复制当前 JWT</button></div></h2>
            <pre id="docs-out" class="codebox" style="max-height:75vh">加载中...</pre>
          </div>
        </div>
      </div>
    </div>
  </div>
</div>

<div id="lightbox">
  <img id="lb-img" src="">
  <div class="row-actions">
    <a id="lb-dl" href="#" target="_blank"><button class="small">新窗口打开 / 下载原图</button></a>
    <button class="small primary" onclick="document.getElementById('lightbox').style.display='none'">关闭 (ESC)</button>
  </div>
</div>
<div id="toast" class="toast"></div>

<script>
const $ = s => document.querySelector(s);
const $$ = s => [...document.querySelectorAll(s)];
let TOKEN = localStorage.getItem('wx_bridge_jwt') || '';
let SESSIONS = [];
let CUR_SESSION = null;
let SESS_FILTER = 'all';
let LOG_TIMER = null;
let IMG_POLL_TIMER = null;

function toast(msg, isErr=false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (isErr ? ' err-toast' : '');
  el.style.display = 'block';
  clearTimeout(el._t);
  el._t = setTimeout(() => el.style.display = 'none', 3600);
}

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

function fmtBytes(b) {
  if (!b) return '0 B';
  const u = ['B','KB','MB','GB'];
  let v = Number(b), i = 0;
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return (i === 0 ? v : v.toFixed(1)) + ' ' + u[i];
}

function mediaUrl(url) {
  if (!url) return '';
  const sep = url.includes('?') ? '&' : '?';
  return url + sep + 'token=' + encodeURIComponent(TOKEN);
}

async function api(path, opts={}) {
  const headers = Object.assign({}, opts.headers || {});
  if (TOKEN) headers['Authorization'] = 'Bearer ' + TOKEN;
  if (opts.json !== undefined) {
    headers['Content-Type'] = 'application/json';
    opts.body = JSON.stringify(opts.json);
  }
  const resp = await fetch(path, { method: opts.method || 'GET', headers, body: opts.body });
  if (resp.status === 401 && path !== '/auth/login') {
    logout(false);
    throw new Error('登录已过期，请重新登录');
  }
  if (opts.raw) {
    if (!resp.ok) throw new Error(await resp.text());
    return resp;
  }
  const ct = resp.headers.get('Content-Type') || '';
  const data = ct.includes('application/json') ? await resp.json() : await resp.text();
  if (!resp.ok) throw new Error((data && data.error) ? data.error : String(data));
  return data;
}

function showApp() {
  $('#login-screen').style.display = 'none';
  $('#app').style.display = 'flex';
  loadSessions();
  loadStatus();
  loadDocs();
}

function logout(clearMsg=true) {
  TOKEN = '';
  localStorage.removeItem('wx_bridge_jwt');
  $('#app').style.display = 'none';
  $('#login-screen').style.display = 'flex';
  if (clearMsg) $('#l-err').textContent = '';
}

$('#login-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('#l-err').textContent = '';
  try {
    const res = await api('/auth/login', { method: 'POST', json: { username: $('#l-user').value.trim(), password: $('#l-pass').value } });
    TOKEN = res.access_token;
    localStorage.setItem('wx_bridge_jwt', TOKEN);
    $('#l-pass').value = '';
    showApp();
  } catch (err) {
    $('#l-err').textContent = err.message;
  }
});

$('#btn-logout').onclick = () => logout(true);

// Tab navigation
$$('.nav button').forEach(btn => {
  btn.onclick = () => {
    $$('.nav button').forEach(b => b.classList.remove('active'));
    $$('.tab').forEach(t => t.classList.remove('active'));
    btn.classList.add('active');
    const id = btn.dataset.tab;
    $('#tab-' + id).classList.add('active');
    if (id === 'apikeys') loadApiKeys();
    if (id === 'archive') loadStatus();
    if (id === 'settings') loadConfig();
    if (id === 'logs') loadLogs();
  };
});

// ---- Sessions & Messages ----
async function loadSessions() {
  const q = $('#sess-q').value.trim();
  const p = new URLSearchParams({ limit: '200' });
  if (q) p.set('search', q);
  if (SESS_FILTER === 'notified') p.set('notified', 'true');
  if (SESS_FILTER === 'muted') p.set('notified', 'false');
  if (SESS_FILTER === 'unread') p.set('only_unread', 'true');
  if (SESS_FILTER === 'dm') p.set('type', 'dm');
  if (SESS_FILTER === 'chatroom') p.set('type', 'chatroom');
  try {
    const data = await api('/session_list?' + p.toString());
    SESSIONS = data.sessions || [];
    renderSessions();
  } catch (e) { toast(e.message, true); }
}

function renderSessions() {
  const box = $('#sess-list');
  if (!SESSIONS.length) {
    box.innerHTML = '<div style="padding:20px;color:var(--muted);text-align:center">暂无匹配会话</div>';
    return;
  }
  box.innerHTML = SESSIONS.map(s => {
    const act = CUR_SESSION && CUR_SESSION.session_id === s.session_id ? ' active' : '';
    const badges = [];
    if (s.pinned) badges.push('<span class="badge pin">置顶</span>');
    if (s.unread_count > 0) badges.push(`<span class="badge unread">${s.unread_count}</span>`);
    if (s.muted) badges.push('<span class="badge muted">免打扰</span>');
    const shortTime = (s.last_time || '').slice(5, 16).replace('T', ' ');
    return `<div class="sess-item${act}" data-sid="${esc(s.session_id)}">
      <div class="sess-row1">
        <span class="sess-name">${s.type==='chatroom'?'👥 ':'👤 '}${esc(s.name)}</span>
        <span class="sess-time">${esc(shortTime)}</span>
      </div>
      <div class="sess-row2">
        <span class="sess-sum">${esc(s.summary || s.session_id)}</span>
        <span style="display:flex;gap:4px">${badges.join('')}</span>
      </div>
    </div>`;
  }).join('');
  $$('.sess-item').forEach(el => {
    el.onclick = () => {
      const sid = el.dataset.sid;
      CUR_SESSION = SESSIONS.find(x => x.session_id === sid);
      renderSessions();
      loadMessages();
    };
  });
}

$$('#sess-pills button').forEach(b => {
  b.onclick = () => {
    $$('#sess-pills button').forEach(x => x.classList.remove('active'));
    b.classList.add('active');
    SESS_FILTER = b.dataset.f;
    loadSessions();
  };
});
let _sqTimer = null;
$('#sess-q').oninput = () => { clearTimeout(_sqTimer); _sqTimer = setTimeout(loadSessions, 250); };

async function loadMessages() {
  if (!CUR_SESSION) return;
  $('#cur-sess-title').textContent = CUR_SESSION.name;
  $('#cur-sess-sub').textContent = `${CUR_SESSION.session_id} · ${CUR_SESSION.type==='chatroom'?'群聊':(CUR_SESSION.type==='official'?'公众号':'私聊')} · ${CUR_SESSION.notified?'提醒':'免打扰'} · 未读 ${CUR_SESSION.unread_count}`;
  const range = $('#msg-range').value;
  const p = new URLSearchParams({ session: CUR_SESSION.session_id, limit: range==='all' ? '500' : '250', order: 'asc' });
  if (range !== 'all') p.set('range', range);
  if ($('#msg-type').value) p.set('types', $('#msg-type').value);
  if ($('#msg-search').value.trim()) p.set('search', $('#msg-search').value.trim());
  const stream = $('#msg-stream');
  stream.innerHTML = '<div style="padding:20px;color:var(--muted)">加载消息中...</div>';
  try {
    const data = await api('/session_content?' + p.toString());
    renderMessages(data.messages || [], data);
  } catch (e) {
    stream.innerHTML = `<div class="err" style="padding:20px">${esc(e.message)}</div>`;
  }
}

function renderMediaContent(m) {
  const parts = [];
  const meta = m.meta || {};
  if (meta.quote) {
    parts.push(`<div class="quote-box"><b>${esc(meta.quote.sender || '引用')}</b>: ${esc(meta.quote.content || '')}</div>`);
  }
  const med = m.media;
  if (med && med.kind === 'image') {
    const thumb = mediaUrl(med.thumb_url || med.url);
    const full = mediaUrl(med.url);
    parts.push(`<img class="media-img" loading="lazy" src="${thumb}" data-full="${full}" onclick="openLightbox(this.dataset.full)" onerror="onImgErr(this, '${esc(med.id)}')">`);
    return parts.join('');
  }
  if (med && med.kind === 'video') {
    const src = mediaUrl(med.url);
    const poster = med.thumb_url ? ` poster="${mediaUrl(med.thumb_url)}"` : '';
    parts.push(`<video class="media-video" controls preload="none"${poster} src="${src}"></video>`);
    parts.push(`<div style="margin-top:4px;font-size:12px"><a href="${src}&download=1" target="_blank">⬇️ 下载视频 ${esc(med.size_human||'')}</a></div>`);
    return parts.join('');
  }
  if (med && med.kind === 'file') {
    const dl = mediaUrl(med.url);
    parts.push(`<div class="file-card">
      <div class="file-info"><div class="file-name">📄 ${esc(med.name || m.text)}</div><div class="file-sz">${esc(med.size_human || '文件')}</div></div>
      <a href="${dl}" target="_blank"><button class="small primary" type="button">下载</button></a>
    </div>`);
    return parts.join('');
  }
  if (med && med.kind === 'voice') {
    const dl = mediaUrl(med.url);
    parts.push(`<div>🎙️ ${esc(m.text)} · <a href="${dl}" target="_blank">下载原始音频</a></div>`);
    return parts.join('');
  }
  if (meta.link && (meta.link.url || meta.link.title)) {
    const lk = meta.link;
    const href = lk.url ? `href="${esc(lk.url)}" target="_blank" rel="noopener noreferrer"` : 'href="javascript:void(0)"';
    parts.push(`<a class="link-card" ${href}>
      <div class="link-title">🔗 ${esc(lk.title || '链接')}</div>
      ${lk.description ? `<div class="link-des">${esc(lk.description)}</div>` : ''}
      ${lk.url ? `<div class="link-url">${esc(lk.url)}</div>` : ''}
    </a>`);
    return parts.join('');
  }
  parts.push(esc(m.text));
  return parts.join('');
}

window.openLightbox = function(fullUrl) {
  $('#lb-img').src = fullUrl;
  $('#lb-dl').href = fullUrl;
  $('#lightbox').style.display = 'flex';
};

window.onImgErr = async function(imgEl, mediaId) {
  imgEl.onerror = null;
  let reason = '图片未下载或暂不可用';
  let needKey = false;
  try {
    const r = await fetch(mediaUrl('/media/' + mediaId + '?thumb=1'));
    if (r.status === 424) { needKey = true; reason = 'V2 加密图片需要一次性捕获图片 AES 密钥'; }
    else if (r.status === 404) { reason = '本地磁盘未缓存该图片（需先在微信中加载）'; }
  } catch (_) {}
  const wrap = document.createElement('div');
  wrap.className = 'media-err';
  wrap.innerHTML = `<span>🖼️ ${esc(reason)}</span>` + (needKey ? `<button class="small primary" onclick="goCaptureImgKey()">前往捕获 V2 图片密钥</button>` : '');
  imgEl.replaceWith(wrap);
};

window.goCaptureImgKey = function() {
  $$('.nav button').find(b => b.dataset.tab === 'archive').click();
  $('#btn-capture-img-key').click();
};

document.addEventListener('keydown', e => { if (e.key === 'Escape') $('#lightbox').style.display = 'none'; });

function renderMessages(msgs, info) {
  const stream = $('#msg-stream');
  if (!msgs.length) {
    stream.innerHTML = '<div style="padding:30px;color:var(--muted);text-align:center">该过滤条件下暂无消息</div>';
    return;
  }
  const head = info.truncated ? `<div style="text-align:center;font-size:12px;color:var(--muted);margin-bottom:6px">共 ${info.total_in_range} 条，仅展示最新 ${info.returned} 条</div>` : '';
  stream.innerHTML = head + msgs.map(m => {
    const isSys = m.type.startsWith('system');
    const cls = isSys ? 'sys' : (m.is_self ? 'self' : 'other');
    const t = (m.time || '').slice(5, 19).replace('T', ' ');
    return `<div class="msg-wrap ${cls}">
      ${isSys ? '' : `<div class="msg-meta"><span>${esc(m.sender)}${m.is_self?' (我)':''}</span><span>${esc(t)}</span></div>`}
      <div class="bubble">${renderMediaContent(m)}</div>
    </div>`;
  }).join('');
  stream.scrollTop = stream.scrollHeight;
}

$('#btn-reload-msgs').onclick = loadMessages;
$('#msg-range').onchange = loadMessages;
$('#msg-type').onchange = loadMessages;
$('#msg-search').onkeydown = e => { if (e.key === 'Enter') loadMessages(); };

// ---- News Aggregator ----
function buildNewsUrl() {
  const p = new URLSearchParams({
    range: $('#n-range').value.trim() || '24h',
    notified: $('#n-notified').value,
    type: $('#n-type').value,
    format: $('#n-fmt').value,
    max_sessions: $('#n-maxs').value || '25',
    max_per_session: $('#n-maxp').value || '25',
  });
  if ($('#n-unread').checked) p.set('only_unread', 'true');
  return '/news?' + p.toString();
}

$('#btn-run-news').onclick = async () => {
  $('#news-out').textContent = '聚合计算中...';
  try {
    const data = await api(buildNewsUrl());
    $('#news-out').textContent = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
  } catch (e) { $('#news-out').textContent = '错误: ' + e.message; }
};
$('#btn-copy-news').onclick = () => { navigator.clipboard.writeText($('#news-out').textContent); toast('已复制汇总内容'); };
$('#btn-copy-curl').onclick = () => {
  const cmd = `curl -sk -H "Authorization: Bearer ${TOKEN}" "${location.origin}${buildNewsUrl()}"`;
  navigator.clipboard.writeText(cmd);
  toast('已复制 curl 命令');
};

// ---- Agent API Keys ----
let LAST_CREATED_AK = '';

function fmtUnix(ts) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString();
}

async function loadApiKeys() {
  const tb = $('#ak-tbody');
  try {
    const res = await api('/admin/api_keys');
    const keys = res.api_keys || [];
    if (!keys.length) {
      tb.innerHTML = '<tr><td colspan="7" style="text-align:center;color:var(--muted);padding:24px">暂无 API Key，在上方创建一个给 AI Agent 使用吧</td></tr>';
      return;
    }
    tb.innerHTML = keys.map(k => {
      const stBadge = k.expired
        ? '<span class="badge unread">已过期</span>'
        : (k.enabled ? '<span class="badge ok">启用</span>' : '<span class="badge muted">已禁用</span>');
      const expStr = k.expires_at ? fmtUnix(k.expires_at) : '永不过期';
      const usageStr = `${k.use_count || 0} 次` + (k.last_used_at ? `<div class="msg-sub">${esc(fmtUnix(k.last_used_at))}</div>` : '');
      return `<tr>
        <td><b>${esc(k.name)}</b>${k.note ? `<div class="msg-sub">${esc(k.note)}</div>` : ''}</td>
        <td><code>${esc(k.prefix)}</code></td>
        <td><span class="badge muted">只读</span></td>
        <td>${stBadge}</td>
        <td>${esc(expStr)}</td>
        <td>${usageStr}</td>
        <td><div class="row-actions">
          <button class="small" onclick="toggleApiKey('${esc(k.id)}', ${!k.enabled})">${k.enabled ? '禁用' : '启用'}</button>
          <button class="small danger" onclick="deleteApiKey('${esc(k.id)}', '${esc(k.name)}')">删除</button>
        </div></td>
      </tr>`;
    }).join('');
  } catch (e) {
    tb.innerHTML = `<tr><td colspan="7" class="err">${esc(e.message)}</td></tr>`;
  }
}

$('#btn-reload-aks').onclick = loadApiKeys;
$('#btn-create-ak').onclick = async () => {
  const name = $('#ak-name').value.trim();
  if (!name) return toast('请填写 API Key 名称', true);
  try {
    const res = await api('/admin/api_keys', {
      method: 'POST',
      json: { name, expires_days: Number($('#ak-exp').value || 0), note: $('#ak-note').value.trim() }
    });
    LAST_CREATED_AK = res.api_key;
    $('#ak-reveal-val').textContent = res.api_key;
    $('#ak-reveal').style.display = 'block';
    $('#ak-name').value = '';
    $('#ak-note').value = '';
    toast('已生成只读 API Key');
    loadApiKeys();
  } catch (e) { toast(e.message, true); }
};
$('#btn-copy-ak').onclick = () => { navigator.clipboard.writeText(LAST_CREATED_AK); toast('已复制 API Key'); };
$('#btn-copy-ak-curl').onclick = () => {
  const cmd = `curl -s -H "X-API-Key: ${LAST_CREATED_AK}" "${location.origin}/news?range=24h&notified=true"`;
  navigator.clipboard.writeText(cmd);
  toast('已复制 Agent 调用示例');
};
window.toggleApiKey = async function(id, enabled) {
  try {
    await api('/admin/api_keys/' + encodeURIComponent(id), { method: 'PATCH', json: { enabled } });
    toast(enabled ? 'API Key 已启用' : 'API Key 已禁用');
    loadApiKeys();
  } catch (e) { toast(e.message, true); }
};
window.deleteApiKey = async function(id, name) {
  if (!confirm(`确认永久删除 API Key「${name}」？使用该 Key 的 Agent 将立刻失去访问权限。`)) return;
  try {
    await api('/admin/api_keys/' + encodeURIComponent(id), { method: 'DELETE' });
    toast('已删除 API Key');
    loadApiKeys();
  } catch (e) { toast(e.message, true); }
};

// ---- Status, Archive & Keys ----
async function loadStatus() {
  try {
    const s = await api('/status');
    const ar = s.archive || {};
    const hl = s.hardlink_index || {};
    $('#top-status').innerHTML = `<span class="status-dot ${s.weixin_running?'':'warn'}"></span> ${s.weixin_running?'微信在线':'仅归档模式'} · 已归档 ${(ar.messages_count||0).toLocaleString()} 条`;
    $('#status-cards').innerHTML = [
      ['已归档消息', (ar.messages_count||0).toLocaleString(), `会话 ${ar.sessions_count||0} · 联系人 ${ar.contacts_count||0}`],
      ['独立归档库 (明文SQLite)', fmtBytes(ar.db_size_bytes), ar.db_path || ''],
      ['媒体索引 / 已归档文件', `${hl.images||0}图 / ${hl.videos||0}视频 / ${hl.files||0}文件`, `已落盘 ${ar.archived_media_files||0} 个 (${fmtBytes(ar.archived_media_bytes)})`],
      ['微信状态 & 密钥', s.weixin_running ? `运行中 (${s.weixin_process_count}进程)` : '未运行', `DB密钥 ${s.loaded_keys_count||0} · 图片V2密钥 ${s.image_aes_key_configured?'✅已就绪':'⚠️未捕获'}`],
    ].map(([k,v,sub]) => `<div class="stat"><div class="k">${esc(k)}</div><div class="v">${esc(v)}</div><div class="s">${esc(sub)}</div></div>`).join('');

    const cap = s.image_key_capture || {};
    const imgKeyTxt = s.image_aes_key_configured
      ? `✅ V2 图片 AES 密钥已永久配置 (XOR: ${s.image_xor_key || 'auto'})，可正常解密并归档所有 .dat 图片。`
      : `⚠️ V2 图片 AES 密钥尚未捕获 (检测 XOR: ${s.image_xor_key || 'auto'})。点击上方按钮开始捕获，然后在微信中点开任意 1~2 张图片查看原图即可。`;
    $('#img-key-status').innerHTML = `<div>${esc(imgKeyTxt)}</div>` + (cap.status && cap.status !== 'idle' ? `<div style="margin-top:6px;color:var(--amber)">捕获任务 [${esc(cap.status)} · 第${cap.attempts||0}次扫描]: ${esc(cap.message||'')}</div>` : '');
    $('#btn-stop-img-key').style.display = cap.running ? 'inline-block' : 'none';
    if (cap.running && !IMG_POLL_TIMER) {
      IMG_POLL_TIMER = setInterval(async () => {
        const st = await api('/keys/capture_image_key');
        if (!st.running) { clearInterval(IMG_POLL_TIMER); IMG_POLL_TIMER = null; loadStatus(); if (st.status==='found') toast('成功捕获 V2 图片密钥！'); }
        else { loadStatus(); }
      }, 2500);
    }
  } catch (e) { toast(e.message, true); }
}

$('#btn-refresh-status').onclick = loadStatus;
async function doSync(full) {
  toast(full ? '正在执行全量校验同步...' : '正在增量同步...');
  try {
    const r = await api('/admin/sync', { method: 'POST', json: { full } });
    toast(`同步完成: 新增 ${r.new_messages || 0} 条消息 (${r.elapsed_ms || 0}ms)`);
    loadStatus();
    loadSessions();
    if (CUR_SESSION) loadMessages();
  } catch (e) { toast(e.message, true); }
}
$('#btn-quick-sync').onclick = () => doSync(false);
$('#btn-sync-inc').onclick = () => doSync(false);
$('#btn-sync-full').onclick = () => doSync(true);

$('#btn-refresh-db-keys').onclick = async () => {
  toast('正在只读扫描 Weixin.exe 提取 DB 密钥...');
  try {
    const r = await api('/keys/refresh', { method: 'POST' });
    toast(`密钥扫描完成: 校验通过 ${r.result.post_verified ?? r.result.existing_verified} 个库`);
    loadStatus();
  } catch (e) { toast(e.message, true); }
};

$('#btn-capture-img-key').onclick = async () => {
  try {
    await api('/keys/capture_image_key', { method: 'POST', json: { timeout_seconds: 60 } });
    toast('已启动 60 秒后台捕获：请立即在微信中点开 1~2 张图片看大图！');
    loadStatus();
  } catch (e) { toast(e.message, true); }
};
$('#btn-stop-img-key').onclick = async () => {
  await api('/keys/capture_image_key', { method: 'DELETE' });
  clearInterval(IMG_POLL_TIMER); IMG_POLL_TIMER = null;
  loadStatus();
};

async function exportArchive(fmt, passphrase='') {
  try {
    const resp = await api('/admin/archive/export', { method: 'POST', json: { format: fmt, passphrase }, raw: true });
    const blob = await resp.blob();
    const cd = resp.headers.get('Content-Disposition') || '';
    const m = cd.match(/filename="([^"]+)"/);
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = m ? m[1] : (fmt==='encrypted' ? 'wx_archive.wxbak' : 'wx_archive.db');
    a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 5000);
    toast('备份下载已开始');
  } catch (e) { toast(e.message, true); }
}
$('#btn-exp-sqlite').onclick = () => exportArchive('sqlite');
$('#btn-exp-enc').onclick = () => {
  const pw = $('#exp-pass').value;
  if (pw.length < 6) return toast('请先输入至少 6 位自定义备份密码', true);
  exportArchive('encrypted', pw);
};

// ---- Settings ----
async function loadConfig() {
  try {
    const res = await api('/admin/config');
    const c = res.config;
    $('#c-datadir').value = c.wechat.data_dir || '';
    $('#c-account').value = c.wechat.account || '';
    $('#c-keysfile').value = c.wechat.keys_file || '';
    $('#c-imgaes').value = '';
    $('#c-imgaes').placeholder = c.wechat.image_aes_key_configured ? `已配置 (${c.wechat.image_aes_key_masked})，留空不变` : '未配置（可自动捕获或手动填写）';
    $('#c-imgxor').value = c.wechat.image_xor_key || '';
    $('#c-autoext').checked = !!c.wechat.auto_extract_keys;
    $('#c-archivedir').value = c.archive.dir || '';
    $('#c-syncint').value = c.archive.sync_interval_seconds || 30;
    $('#c-autosync').checked = !!c.archive.auto_sync;
    $('#c-archmedia').checked = !!c.archive.archive_media_on_access;
    $('#c-host').value = c.server.host || '0.0.0.0';
    $('#c-port').value = c.server.port || 8443;
    $('#c-proxy').checked = !!c.server.trust_proxy;
    $('#c-cert').value = c.tls.cert_file || '';
    $('#c-key').value = c.tls.key_file || '';
    $('#c-sans').value = (c.tls.extra_sans || []).join(', ');
    $('#c-jwtttl').value = c.auth.jwt_ttl_seconds || 86400;
    $('#c-rpm').value = c.auth.api_rate_limit_per_min || 240;
  } catch (e) { toast(e.message, true); }
}

$('#btn-save-cfg').onclick = async () => {
  const patch = {
    wechat: {
      data_dir: $('#c-datadir').value.trim(),
      account: $('#c-account').value.trim(),
      keys_file: $('#c-keysfile').value.trim(),
      image_aes_key: $('#c-imgaes').value.trim(),
      image_xor_key: $('#c-imgxor').value.trim(),
      auto_extract_keys: $('#c-autoext').checked,
    },
    archive: {
      dir: $('#c-archivedir').value.trim(),
      sync_interval_seconds: Number($('#c-syncint').value || 30),
      auto_sync: $('#c-autosync').checked,
      archive_media_on_access: $('#c-archmedia').checked,
    },
    server: {
      host: $('#c-host').value.trim(),
      port: Number($('#c-port').value || 8443),
      trust_proxy: $('#c-proxy').checked,
    },
    tls: {
      cert_file: $('#c-cert').value.trim(),
      key_file: $('#c-key').value.trim(),
      extra_sans: $('#c-sans').value.split(',').map(x => x.trim()).filter(Boolean),
    },
    auth: {
      jwt_ttl_seconds: Number($('#c-jwtttl').value || 86400),
      api_rate_limit_per_min: Number($('#c-rpm').value || 240),
    },
  };
  try {
    const r = await api('/admin/config', { method: 'PUT', json: patch });
    toast(r.restart_required ? '设置已保存（修改监听地址/端口/TLS 后需重启服务生效）' : '设置已保存并热生效！');
    loadConfig();
    loadStatus();
  } catch (e) { toast(e.message, true); }
};

$('#btn-regen-cert').onclick = async () => {
  try {
    await api('/admin/tls/regenerate', { method: 'POST' });
    toast('已按当前 SAN 重新生成自签证书（重启 wxhttps 服务生效）');
  } catch (e) { toast(e.message, true); }
};

$('#btn-change-pw').onclick = async () => {
  try {
    const r = await api('/admin/auth/password', {
      method: 'POST',
      json: { current_password: $('#p-cur').value, new_username: $('#p-user').value.trim(), new_password: $('#p-new').value }
    });
    TOKEN = r.access_token;
    localStorage.setItem('wx_bridge_jwt', TOKEN);
    $('#p-cur').value = ''; $('#p-new').value = '';
    toast('密码已更新，所有旧 Token 已吊销');
  } catch (e) { toast(e.message, true); }
};

$('#btn-rotate-jwt').onclick = async () => {
  if (!confirm('确认轮换 JWT 签名密钥？所有外部 Agent 当前持有的 Token 将立即失效。')) return;
  try {
    const r = await api('/admin/auth/rotate', { method: 'POST' });
    TOKEN = r.access_token;
    localStorage.setItem('wx_bridge_jwt', TOKEN);
    toast('JWT 签名密钥已轮换');
  } catch (e) { toast(e.message, true); }
};

// ---- Logs ----
async function loadLogs() {
  const p = new URLSearchParams({ source: $('#log-src').value, lines: $('#log-lines').value });
  if ($('#log-q').value.trim()) p.set('q', $('#log-q').value.trim());
  try {
    const d = await api('/admin/logs?' + p.toString());
    $('#log-meta').textContent = `${d.path} (${d.count} 行)`;
    const out = $('#log-out');
    out.textContent = (d.lines || []).join('\n') || '(日志为空)';
    out.scrollTop = out.scrollHeight;
  } catch (e) { toast(e.message, true); }
}
$('#btn-reload-logs').onclick = loadLogs;
$('#log-src').onchange = loadLogs;
$('#log-lines').onchange = loadLogs;
$('#log-q').onkeydown = e => { if (e.key === 'Enter') loadLogs(); };
$('#log-auto').onchange = () => {
  clearInterval(LOG_TIMER);
  if ($('#log-auto').checked) LOG_TIMER = setInterval(loadLogs, 5000);
};

// ---- Docs ----
async function loadDocs() {
  try {
    const txt = await fetch('/docs').then(r => r.text());
    $('#docs-out').textContent = txt;
  } catch (_) {}
}
$('#btn-copy-token').onclick = () => { navigator.clipboard.writeText(TOKEN); toast('已复制当前 Bearer JWT'); };

// Boot
if (TOKEN) {
  api('/status').then(() => showApp()).catch(() => logout(false));
}
</script>
</body>
</html>
"""
