/*
 * Cloudflare Worker + Durable Object 中继（随身 WiFi 微型服务器远程唤醒局域网 PC）
 *
 * 页面：
 *   GET  /                未登录显示登录页，已登录显示控制台（均内嵌在本文件，无外部资源、无出站请求）
 *   POST /api/login       {"password":"..."} 密码登录，成功后下发 HttpOnly 会话 Cookie
 *   POST /api/logout      清除会话 Cookie
 *
 * API（Cookie 会话 或 Authorization: Bearer <ADMIN_TOKEN> 均可）：
 *   GET  /status  /api/status     设备在线状态
 *   POST /wake    /api/wake       {"mac":"AA:BB:CC:DD:EE:FF"} 远程唤醒
 * 设备端：
 *   GET  /device   TLS 1.3 + Upgrade: websocket；首包 {"op":"auth","token":"<DEVICE_TOKEN>"} 鉴权
 *
 * 鉴权：
 *   - 管理密码只存哈希：ADMIN_PASSWORD_HASH = SHA-256(ADMIN_PASSWORD_SALT + ":" + 密码)，
 *     或直接配置 ADMIN_PASSWORD（Secret，明文仅在 Cloudflare 侧）；二者都没有则禁止登录。
 *   - 会话 Cookie：HMAC-SHA256 签名，12 小时过期，HttpOnly + Secure + SameSite=Strict。
 *   - Cookie 方式的写操作校验 Origin / X-Requested-With，防 CSRF。
 *   - 设备令牌与管理员凭证分离；/wake 仅接受 POST、限 2048 字节、MAC 白名单、每分钟 30 次。
 *   - 保活使用 WebSocket 协议层 ping 帧（Cloudflare 自动 pong，不唤醒 DO、不计费）。
 */

const MAX_WAKE_PER_MIN = 30;
const MAX_BODY_BYTES = 2048;
const WAKE_TIMEOUT_MS_DEFAULT = 8000;
const DEVICE_AUTH_TIMEOUT_MS = 10000;
const SESSION_TTL_SEC = 12 * 3600;
const enc = new TextEncoder();
const dec = new TextDecoder();

function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store' },
  });
}
function html(body, status = 200) {
  return new Response(body, {
    status,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'x-frame-options': 'DENY',
      'x-content-type-options': 'nosniff',
      'referrer-policy': 'no-referrer',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  });
}

/* ---------------- 基础密码学 ---------------- */
async function sha256Bytes(data) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', data));
}
function toHex(bytes) {
  let s = '';
  for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
  return s;
}
async function sha256Hex(text) {
  return toHex(await sha256Bytes(enc.encode(text)));
}
async function hmacB64url(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
  return b64url(new Uint8Array(sig));
}
function b64url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function b64urlDecode(str) {
  try {
    const s = str.replace(/-/g, '+').replace(/_/g, '/');
    const pad = s.length % 4 ? '='.repeat(4 - (s.length % 4)) : '';
    const bin = atob(s + pad);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return dec.decode(out);
  } catch (e) { return null; }
}
async function timingSafeEqual(a, b) {
  const [ha, hb] = await Promise.all([sha256Bytes(enc.encode(a)), sha256Bytes(enc.encode(b))]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha[i] ^ hb[i];
  return diff === 0;
}
async function checkBearer(request, expected) {
  if (!expected) return false;
  const header = request.headers.get('Authorization') || '';
  const m = /^Bearer\s+(\S+)$/i.exec(header.trim());
  if (!m) return false;
  return timingSafeEqual(m[1], expected);
}
function normalizeMac(input) {
  if (typeof input !== 'string') return null;
  const s = input.trim().toLowerCase().replace(/[-:]/g, '');
  if (!/^[0-9a-f]{12}$/.test(s)) return null;
  return s.match(/.{2}/g).join(':');
}
function isOpen(ws) {
  const OPEN = typeof WebSocket !== 'undefined' && typeof WebSocket.OPEN === 'number' ? WebSocket.OPEN : 1;
  return ws && (ws.readyState === undefined || ws.readyState === OPEN);
}
/* 设备是否已通过首包密钥鉴权：优先看 Hibernation 可持久化的 attachment，其次看内存 WeakSet */
const WS_AUTHED = new WeakSet();
function wsAuthed(ws) {
  if (!ws) return false;
  if (WS_AUTHED.has(ws)) return true;
  try {
    const a = typeof ws.deserializeAttachment === 'function' ? ws.deserializeAttachment() : null;
    if (a && a.authed === true) { WS_AUTHED.add(ws); return true; }
  } catch (e) {}
  return false;
}
function wsMarkAuthed(ws) {
  WS_AUTHED.add(ws);
  try { if (typeof ws.serializeAttachment === 'function') ws.serializeAttachment({ authed: true }); } catch (e) {}
}

/* ---------------- 请求体（带大小上限） ---------------- */
async function readTextLimited(request, maxBytes) {
  const cl = request.headers.get('content-length');
  if (cl !== null) {
    const n = Number(cl);
    if (Number.isFinite(n) && n > maxBytes) return { tooLarge: true, text: null };
  }
  if (request.body && typeof request.body.getReader === 'function') {
    const reader = request.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : new Uint8Array(value);
        total += chunk.byteLength;
        if (total > maxBytes) { try { await reader.cancel(); } catch (e) {} return { tooLarge: true, text: null }; }
        chunks.push(chunk);
      }
    } finally {
      try { reader.releaseLock(); } catch (e) {}
    }
    const buf = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
    return { tooLarge: false, text: dec.decode(buf) };
  }
  const text = await request.text();
  if (enc.encode(text).byteLength > maxBytes) return { tooLarge: true, text: null };
  return { tooLarge: false, text };
}

/* ---------------- Cookie / 会话 ---------------- */
function getCookie(request, name) {
  const raw = request.headers.get('Cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return part.slice(i + 1).trim();
  }
  return '';
}
function sessionSecret(env) {
  if (env.SESSION_SECRET) return env.SESSION_SECRET;
  const base = env.ADMIN_PASSWORD_HASH || env.ADMIN_PASSWORD || '';
  return base ? 'msvd-session-v1:' + base : '';
}
async function createSession(env) {
  const secret = sessionSecret(env);
  if (!secret) return '';
  const payload = b64url(enc.encode(JSON.stringify({ exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SEC, n: b64url(crypto.getRandomValues(new Uint8Array(12))) })));
  const sig = await hmacB64url(secret, payload);
  return payload + '.' + sig;
}
async function verifySession(request, env) {
  const tok = getCookie(request, 'msid');
  if (!tok) return false;
  const dot = tok.indexOf('.');
  if (dot <= 0) return false;
  const secret = sessionSecret(env);
  if (!secret) return false;
  const payload = tok.slice(0, dot);
  const expected = await hmacB64url(secret, payload);
  if (!(await timingSafeEqual(expected, tok.slice(dot + 1)))) return false;
  const text = b64urlDecode(payload);
  if (!text) return false;
  try {
    const obj = JSON.parse(text);
    return typeof obj.exp === 'number' && obj.exp > Math.floor(Date.now() / 1000);
  } catch (e) { return false; }
}
/* 浏览器 Cookie 方式的写操作要求同源或自定义头，防 CSRF */
function csrfOk(request, url) {
  const origin = request.headers.get('Origin');
  if (origin) {
    try { return new URL(origin).host === url.host; } catch (e) { return false; }
  }
  return (request.headers.get('X-Requested-With') || '') === 'msvd';
}

/* ---------------- 管理员密码校验 ---------------- */
async function adminPasswordConfigured(env) {
  return Boolean((env.ADMIN_PASSWORD_HASH && env.ADMIN_PASSWORD_SALT) || env.ADMIN_PASSWORD);
}
async function verifyAdminPassword(env, password) {
  if (typeof password !== 'string' || !password) return false;
  if (env.ADMIN_PASSWORD_HASH && env.ADMIN_PASSWORD_SALT) {
    const h = await sha256Hex(env.ADMIN_PASSWORD_SALT + ':' + password);
    return timingSafeEqual(h, String(env.ADMIN_PASSWORD_HASH).toLowerCase());
  }
  if (env.ADMIN_PASSWORD) return timingSafeEqual(password, String(env.ADMIN_PASSWORD));
  return false;
}

/* ---------------- Durable Object：Relay ---------------- */
export class Relay {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
    this.pending = new Map(); // id -> { resolve, timer }
    this.lastSeen = 0;
    this.wakeTimes = null;
    this.authTimers = new Map();
  }

  async fetch(request) {
    const url = new URL(request.url);
    const p = url.pathname;
    if (p === '/device') return this.handleDevice(request);
    if (p === '/api/login') return this.handleLogin(request);
    if (p === '/wake' || p === '/api/wake') return this.handleWake(request);
    if (p === '/status' || p === '/api/status') return this.handleStatus(request);
    return json({ ok: false, error: 'not found' }, 404);
  }

  deviceSockets() { return this.ctx.getWebSockets('device').filter(ws => isOpen(ws) && wsAuthed(ws)); }

  failPending(error) {
    for (const [, p] of this.pending) { clearTimeout(p.timer); p.resolve({ ok: false, error }); }
    this.pending.clear();
  }

  async handleLogin(request) {
    if (request.method !== 'POST') return json({ ok: false, error: 'method not allowed' }, 405);
    if (!(await adminPasswordConfigured(this.env))) return json({ ok: false, error: 'admin password not configured' }, 503);
    const rd = await readTextLimited(request, MAX_BODY_BYTES);
    if (rd.tooLarge) return json({ ok: false, error: 'payload too large' }, 413);
    const text = rd.text || '';
    const ct = (request.headers.get('content-type') || '').toLowerCase();
    let password = null;
    if (ct.includes('application/json') || text.trim().startsWith('{')) {
      try { const b = JSON.parse(text); password = b && typeof b.password === 'string' ? b.password : null; }
      catch (e) { return json({ ok: false, error: 'bad json' }, 400); }
    } else {
      password = new URLSearchParams(text).get('password');
    }
    if (typeof password !== 'string' || !password) return json({ ok: false, error: 'missing password' }, 400);

    // 不做失败锁定：密码错误统一返回 401，不会因之前失败次数而拒绝正确密码。
    const ok = await verifyAdminPassword(this.env, password);
    if (!ok) return json({ ok: false, error: 'invalid password' }, 401);
    const tok = await createSession(this.env);
    if (!tok) return json({ ok: false, error: 'session secret unavailable' }, 500);
    return new Response(JSON.stringify({ ok: true }), {
      status: 200,
      headers: {
        'content-type': 'application/json; charset=utf-8',
        'cache-control': 'no-store',
        'set-cookie': 'msid=' + tok + '; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=' + SESSION_TTL_SEC,
      },
    });
  }

  async handleDevice(request) {
    if ((request.headers.get('Upgrade') || '').toLowerCase() !== 'websocket') return json({ ok: false, error: 'upgrade required' }, 426);
    // 设备是主动出站连接 Worker，使用普通 TLS 1.3（校验 Cloudflare 边缘证书）；这里强制要求 TLS 1.3。
    if (!request.cf || request.cf.tlsVersion !== 'TLSv1.3') {
      return json({ ok: false, error: 'tls 1.3 required' }, 403);
    }
    if (!this.env.DEVICE_TOKEN) return json({ ok: false, error: 'device token not configured' }, 503);
    // 鉴权放在 WebSocket 建立后的首包：{"op":"auth","token":"<DEVICE_TOKEN>"}。
    // 在收到正确 token 之前连接处于 pending 状态：不会收到 op=wol，也不能发送回执。
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    this.ctx.acceptWebSocket(server, ['device']);
    const timer = setTimeout(() => {
      if (!wsAuthed(server)) { try { server.close(4001, 'auth timeout'); } catch (e) {} }
    }, DEVICE_AUTH_TIMEOUT_MS);
    try { this.authTimers.set(server, timer); } catch (e) {}
    return new Response(null, { status: 101, webSocket: client });
  }

  async webSocketMessage(ws, message) {
    this.lastSeen = Date.now();
    let text;
    if (typeof message === 'string') text = message;
    else { try { text = dec.decode(message); } catch (e) { return; } }
    let msg;
    try { msg = JSON.parse(text); } catch (e) { return; }
    if (!msg || typeof msg !== 'object') return;
    // 首包鉴权：未认证的连接只接受 {"op":"auth","token":"..."}。
    if (!wsAuthed(ws)) {
      if (msg.op === 'auth' && typeof msg.token === 'string') {
        const expected = this.env.DEVICE_TOKEN;
        if (expected && await timingSafeEqual(msg.token, expected)) {
          wsMarkAuthed(ws);
          try { const t = this.authTimers.get(ws); if (t) { clearTimeout(t); this.authTimers.delete(ws); } } catch (e) {}
          this.lastSeen = Date.now();
          try { ws.send(JSON.stringify({ op: 'auth_ok' })); } catch (e) {}
          // 新设备认证成功：顶掉旧的已认证设备连接
          this.failPending('device replaced');
          for (const old of this.ctx.getWebSockets('device')) {
            if (old !== ws && isOpen(old)) { try { old.close(4000, 'replaced'); } catch (e) {} }
          }
        } else {
          try { ws.close(4003, 'auth failed'); } catch (e) {}
        }
      } else {
        try { ws.close(4003, 'auth required'); } catch (e) {}
      }
      return;
    }
    // 保活走 WebSocket 协议层 ping 帧：Cloudflare 自动回 pong，不唤醒 DO、不计费。
    if (typeof msg.id === 'string') {
      const p = this.pending.get(msg.id);
      if (p) {
        clearTimeout(p.timer);
        this.pending.delete(msg.id);
        p.resolve({ ok: msg.ok === true, error: msg.ok === true ? undefined : String(msg.error || 'device failed'), detail: msg.detail });
      }
    }
  }

  async webSocketClose(ws, code, reason, wasClean) {
    try { const t = this.authTimers.get(ws); if (t) { clearTimeout(t); this.authTimers.delete(ws); } } catch (e) {}
    this.failPending('device disconnected');
    try { ws.close(code === 1006 ? 1000 : code, reason || ''); } catch (e) {}
  }

  async webSocketError(ws, error) {
    try { const t = this.authTimers.get(ws); if (t) { clearTimeout(t); this.authTimers.delete(ws); } } catch (e) {}
    this.failPending('device error');
    try { ws.close(1011, 'error'); } catch (e) {}
  }

  async handleStatus(request) {
    const sockets = this.deviceSockets();
    return json({ ok: true, device_online: sockets.length > 0, connections: sockets.length, last_seen_ms: this.lastSeen || null });
  }

  async handleWake(request) {
    if (request.method !== 'POST') return json({ ok: false, error: 'method not allowed' }, 405);
    const rd = await readTextLimited(request, MAX_BODY_BYTES);
    if (rd.tooLarge) return json({ ok: false, error: 'payload too large' }, 413);
    let body;
    try { body = JSON.parse(rd.text || ''); } catch (e) { return json({ ok: false, error: 'bad json' }, 400); }
    if (!body || typeof body !== 'object' || Array.isArray(body)) return json({ ok: false, error: 'bad body' }, 400);
    const mac = normalizeMac(body.mac);
    if (!mac) return json({ ok: false, error: 'invalid mac' }, 400);
    const allow = String(this.env.ALLOWED_MACS || '').split(',').map(s => normalizeMac(s)).filter(Boolean);
    if (allow.length && !allow.includes(mac)) return json({ ok: false, error: 'mac not allowed' }, 403);

    const now = Date.now();
    let times = this.wakeTimes;
    const storage = this.ctx && this.ctx.storage;
    if (!times) {
      if (storage && typeof storage.get === 'function') { try { times = (await storage.get('wakeTimes')) || []; } catch (e) { times = []; } }
      else times = [];
    }
    times = times.filter(t => now - t < 60000);
    if (times.length >= MAX_WAKE_PER_MIN) { this.wakeTimes = times; return json({ ok: false, error: 'rate limited' }, 429); }
    times.push(now);
    this.wakeTimes = times;
    if (storage && typeof storage.put === 'function') { try { await storage.put('wakeTimes', times); } catch (e) {} }

    const sockets = this.deviceSockets();
    if (!sockets.length) return json({ ok: false, error: 'device offline' }, 503);
    const ws = sockets[sockets.length - 1];
    const id = crypto.randomUUID();
    const timeoutMs = Number(this.env.WAKE_TIMEOUT_MS || WAKE_TIMEOUT_MS_DEFAULT);
    const result = await new Promise((resolve) => {
      const timer = setTimeout(() => { this.pending.delete(id); resolve({ ok: false, error: 'device timeout' }); }, timeoutMs);
      this.pending.set(id, { resolve, timer });
      try { ws.send(JSON.stringify({ op: 'wol', id, mac })); }
      catch (e) { clearTimeout(timer); this.pending.delete(id); resolve({ ok: false, error: 'send failed' }); }
    });
    if (result.ok) return json({ ok: true, mac, detail: result.detail || 'magic packet sent' });
    return json({ ok: false, error: result.error || 'wake failed', mac }, result.error === 'device timeout' ? 504 : 502);
  }
}

/* ---------------- 内嵌前端页面 ---------------- */
const PAGE = `<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>远程唤醒</title>
<style>
:root{--bg:#0f1420;--card:#171e2e;--bd:#2a3448;--tx:#e6ebf5;--sub:#93a1bd;--ac:#4f8cff;--ac2:#3a6fd8;--ok:#38c172;--err:#e55353;--warn:#e6a23c}
@media (prefers-color-scheme: light){:root{--bg:#f2f4f8;--card:#fff;--bd:#dfe4ec;--tx:#1c2333;--sub:#5c6b85}}
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{font-family:system-ui,-apple-system,"Segoe UI","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--tx);display:flex;align-items:center;justify-content:center;padding:16px}
.wrap{width:100%;max-width:420px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:24px 22px;box-shadow:0 10px 30px rgba(0,0,0,.18)}
h1{font-size:20px;margin:0 0 4px;font-weight:650;letter-spacing:.3px}
.sub{color:var(--sub);font-size:13px;margin-bottom:18px}
label{display:block;font-size:13px;color:var(--sub);margin:14px 0 6px}
input{width:100%;height:44px;border-radius:10px;border:1px solid var(--bd);background:transparent;color:var(--tx);padding:0 12px;font-size:15px;outline:none}
input:focus{border-color:var(--ac);box-shadow:0 0 0 3px rgba(79,140,255,.18)}
button{width:100%;height:44px;border:0;border-radius:10px;background:var(--ac);color:#fff;font-size:15px;font-weight:600;cursor:pointer;margin-top:18px}
button:hover{background:var(--ac2)}button:disabled{opacity:.55;cursor:default}
.msg{font-size:13px;min-height:20px;margin-top:12px}
.msg.err{color:var(--err)}.msg.ok{color:var(--ok)}
.row{display:flex;gap:10px}.row button{flex:1}
.ghost{background:transparent;border:1px solid var(--bd);color:var(--tx)}.ghost:hover{background:rgba(127,127,127,.08)}
.status{display:flex;align-items:center;gap:8px;font-size:14px;margin:6px 0 16px}
.dot{width:10px;height:10px;border-radius:50%;background:var(--sub)}
.dot.on{background:var(--ok);box-shadow:0 0 0 4px rgba(56,193,114,.18)}.dot.off{background:var(--err);box-shadow:0 0 0 4px rgba(229,83,83,.15)}
.muted{color:var(--sub);font-size:12px}
.hint{font-size:12px;color:var(--sub);line-height:1.6;margin-top:14px}
.hidden{display:none!important}
@media (max-width:380px){.card{padding:20px 16px}}
</style>
</head>
<body>
<div class="wrap">
  <div class="card" id="loginView">
    <h1>远程唤醒</h1>
    <div class="sub">管理密码登录后，可在浏览器中唤醒局域网电脑</div>
    <label for="pw">管理密码</label>
    <input id="pw" type="password" autocomplete="current-password" placeholder="请输入管理密码">
    <button id="loginBtn">登录</button>
    <div class="msg" id="loginMsg"></div>
    <div class="hint">仅本人使用；连续输错 5 次将锁定 5 分钟。登录状态保存在 HttpOnly Cookie 中，有效期 12 小时。</div>
  </div>

  <div class="card hidden" id="panelView">
    <h1>远程唤醒</h1>
    <div class="status"><span class="dot" id="devDot"></span><span id="devText">正在检查设备状态…</span></div>
    <label for="mac">目标电脑 MAC 地址</label>
    <input id="mac" type="text" inputmode="latin" autocomplete="off" spellcheck="false" placeholder="AA:BB:CC:DD:EE:FF">
    <button id="wakeBtn">发送唤醒魔术包</button>
    <div class="msg" id="wakeMsg"></div>
    <div class="row" style="margin-top:14px">
      <button class="ghost" id="refreshBtn" type="button">刷新状态</button>
      <button class="ghost" id="logoutBtn" type="button">退出登录</button>
    </div>
    <div class="hint">唤醒只对已开启 Wake-on-LAN 的有线网卡有效；“已发送”表示魔术包已由设备发出，不代表电脑一定开机。返回状态最多等待 8 秒。</div>
  </div>
</div>
<script>
(function(){
  var $ = function(id){ return document.getElementById(id); };
  var loginView = $('loginView'), panelView = $('panelView');
  var macInput = $('mac'), wakeMsg = $('wakeMsg'), loginMsg = $('loginMsg');
  var devDot = $('devDot'), devText = $('devText');
  var pollTimer = null, lastMac = '';
  try { lastMac = localStorage.getItem('msvd_mac') || ''; } catch(e) {}
  if (lastMac) macInput.value = lastMac;

  function setMsg(el, text, cls){ el.textContent = text || ''; el.className = 'msg' + (cls ? ' ' + cls : ''); }
  function showPanel(){ loginView.classList.add('hidden'); panelView.classList.remove('hidden'); refreshStatus(); }
  function showLogin(){ panelView.classList.add('hidden'); loginView.classList.remove('hidden'); if(pollTimer){ clearInterval(pollTimer); pollTimer = null; } }

  function api(path, opts){
    opts = opts || {};
    opts.credentials = 'same-origin';
    opts.headers = Object.assign({ 'X-Requested-With': 'msvd' }, opts.headers || {});
    return fetch(path, opts).then(function(r){
      return r.json().catch(function(){ return { ok:false, error:'HTTP ' + r.status }; }).then(function(j){ return { status: r.status, body: j }; });
    });
  }

  function refreshStatus(){
    return api('/api/status', { method:'GET' }).then(function(res){
      if (res.status === 401){ showLogin(); return; }
      var on = !!(res.body && res.body.device_online);
      devDot.className = 'dot ' + (on ? 'on' : 'off');
      devText.textContent = on ? '设备在线，可以发送唤醒指令' : '设备离线（随身 WiFi 未连接或未联网）';
    }).catch(function(){ devDot.className = 'dot off'; devText.textContent = '无法连接 Worker，请检查网络'; });
  }

  $('loginBtn').addEventListener('click', function(){
    var pw = $('pw').value;
    if (!pw){ setMsg(loginMsg, '请输入密码', 'err'); return; }
    var btn = $('loginBtn'); btn.disabled = true; setMsg(loginMsg, '正在登录…');
    api('/api/login', { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify({ password: pw }) })
      .then(function(res){
        btn.disabled = false;
        if (res.status === 200 && res.body && res.body.ok){ $('pw').value = ''; setMsg(loginMsg, ''); showPanel(); }
        else if (res.status === 401){ setMsg(loginMsg, '密码错误', 'err'); }
        else if (res.status === 503){ setMsg(loginMsg, 'Worker 尚未配置管理密码，请先在 Cloudflare 设置 ADMIN_PASSWORD 或 ADMIN_PASSWORD_HASH/SALT', 'err'); }
        else { setMsg(loginMsg, (res.body && res.body.error) || ('登录失败 HTTP ' + res.status), 'err'); }
      })
      .catch(function(){ btn.disabled = false; setMsg(loginMsg, '网络错误，请重试', 'err'); });
  });
  $('pw').addEventListener('keydown', function(e){ if (e.key === 'Enter') $('loginBtn').click(); });

  $('wakeBtn').addEventListener('click', function(){
    var mac = macInput.value.trim();
    if (!/^[0-9a-fA-F]{2}([:\-]?[0-9a-fA-F]{2}){5}$/.test(mac)){ setMsg(wakeMsg, 'MAC 地址格式不正确，例如 AA:BB:CC:DD:EE:FF', 'err'); return; }
    try { localStorage.setItem('msvd_mac', mac); } catch(e) {}
    var btn = $('wakeBtn'); btn.disabled = true; setMsg(wakeMsg, '正在发送唤醒指令，最多等待 8 秒…');
    api('/api/wake', { method:'POST', headers:{ 'Content-Type':'application/json' }, body: JSON.stringify({ mac: mac }) })
      .then(function(res){
        btn.disabled = false;
        if (res.status === 401){ showLogin(); return; }
        if (res.status === 200 && res.body && res.body.ok){ setMsg(wakeMsg, '已发送唤醒魔术包（' + res.body.mac + '）。请稍等片刻查看电脑是否开机。', 'ok'); }
        else {
          var map = { 400:'参数错误', 403:'该 MAC 不在允许列表中', 413:'请求过大', 429:'操作过于频繁，请稍后再试', 502:'设备执行失败', 503:'设备离线', 504:'设备超时未响应' };
          setMsg(wakeMsg, (map[res.status] || '发送失败') + ((res.body && res.body.error) ? '（' + res.body.error + '）' : ''), 'err');
        }
        refreshStatus();
      })
      .catch(function(){ btn.disabled = false; setMsg(wakeMsg, '网络错误，请重试', 'err'); });
  });
  macInput.addEventListener('keydown', function(e){ if (e.key === 'Enter') $('wakeBtn').click(); });
  $('refreshBtn').addEventListener('click', refreshStatus);
  $('logoutBtn').addEventListener('click', function(){
    api('/api/logout', { method:'POST' }).then(function(){ setMsg(wakeMsg, ''); showLogin(); }).catch(function(){ showLogin(); });
  });

  // 启动：已登录直接进面板，否则显示登录页
  api('/api/status', { method:'GET' }).then(function(res){ if (res.status === 200) showPanel(); else showLogin(); }).catch(showLogin);
  // 面板可见时每 15 秒刷新一次在线状态
  pollTimer = setInterval(function(){ if (!panelView.classList.contains('hidden')) refreshStatus(); }, 15000);
})();
</script>
</body>
</html>`;

/* ---------------- Worker 入口 ---------------- */
export default {
  async fetch(request, env, ctx) {
    const url = new URL(request.url);
    const p = url.pathname;
    const method = request.method.toUpperCase();
    if (!env.RELAY) {
      return json({ ok: false, error: 'RELAY Durable Object binding missing: add a Durable Object binding named RELAY with class Relay' }, 500);
    }

    // 页面
    if (p === '/' && (method === 'GET' || method === 'HEAD')) {
      const authed = await verifySession(request, env);
      return html(authed ? PAGE : PAGE);
    }
    // 登出（清 Cookie，无需进 DO）
    if (p === '/api/logout' && method === 'POST') {
      if (!csrfOk(request, url) && !(await checkBearer(request, env.ADMIN_TOKEN))) return json({ ok: false, error: 'forbidden' }, 403);
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'set-cookie': 'msid=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0' } });
    }
    // 登录：交给 DO 做 IP 级限速与密码校验
    if (p === '/api/login') {
      if (method !== 'POST') return json({ ok: false, error: 'method not allowed' }, 405);
      return env.RELAY.get(env.RELAY.idFromName('main')).fetch(request);
    }
    // 设备连接
    if (p === '/device') {
      return env.RELAY.get(env.RELAY.idFromName('main')).fetch(request);
    }
    // 管理 API：Cookie 会话 或 Bearer ADMIN_TOKEN
    const isStatus = p === '/status' || p === '/api/status';
    const isWake = p === '/wake' || p === '/api/wake';
    if (isStatus || isWake) {
      if (isStatus && method !== 'GET') return json({ ok: false, error: 'method not allowed' }, 405);
      if (isWake && method !== 'POST') return json({ ok: false, error: 'method not allowed' }, 405);
      let authorized = false;
      if (await verifySession(request, env)) {
        // 浏览器会话方式：写操作校验同源/自定义头，防 CSRF
        if (isStatus || csrfOk(request, url)) authorized = true;
        else return json({ ok: false, error: 'forbidden' }, 403);
      } else if (await checkBearer(request, env.ADMIN_TOKEN)) {
        authorized = true;
      }
      if (!authorized) return json({ ok: false, error: 'unauthorized' }, 401);
      return env.RELAY.get(env.RELAY.idFromName('main')).fetch(request);
    }
    return json({ ok: false, error: 'not found' }, 404);
  },
};
