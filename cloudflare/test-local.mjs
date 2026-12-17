// 本地逻辑测试：最小 shim 模拟 Workers 运行时，通过真实 worker 入口测试
// 运行：node test-local.mjs
import assert from 'node:assert/strict';

class FakeHeaders {
  constructor(init) { this.map = new Map(); if (init) for (const [k, v] of Object.entries(init)) this.map.set(k.toLowerCase(), String(v)); }
  get(k) { return this.map.has(k.toLowerCase()) ? this.map.get(k.toLowerCase()) : null; }
  set(k, v) { this.map.set(k.toLowerCase(), String(v)); }
  has(k) { return this.map.has(k.toLowerCase()); }
  *[Symbol.iterator]() { yield* this.map; }
}
globalThis.Response = class {
  constructor(body, init = {}) { this.body = body; this.status = init.status || 200; this.headers = new FakeHeaders(init.headers); this.webSocket = init.webSocket || null; }
  async json() { return JSON.parse(this.body); }
  async text() { return this.body; }
};
class FakeSocket {
  constructor() { this.peer = null; this.listeners = {}; this.tags = []; this.closed = false; this.readyState = 1; }
  send(data) { if (this.peer && this.peer.listeners.message) this.peer.listeners.message(data); }
  close(code, reason) { this.closed = true; this.readyState = 3; }
  addEventListener(type, fn) { this.listeners[type] = fn; }
}
globalThis.WebSocketPair = class {
  constructor() { const a = new FakeSocket(), b = new FakeSocket(); a.peer = b; b.peer = a; return [a, b]; }
};
globalThis.WebSocket = { OPEN: 1, CLOSED: 3, CLOSING: 2, CONNECTING: 0 };

const { Relay } = await import('./worker.js');
const entry = (await import('./worker.js')).default;

const relayRef = { relay: null };
function makeEnv(overrides = {}) {
  const store = new Map();
  const sockets = [];
  const ctx = {
    sockets, store,
    acceptWebSocket(ws, tags) {
      ws.tags = tags || []; sockets.push(ws);
      ws.listeners.message = (data) => relayRef.relay.webSocketMessage(ws, data);
    },
    getWebSockets(tag) { return sockets.filter(s => !s.closed && (!tag || s.tags.includes(tag))); },
    storage: { async get(k) { return store.get(k); }, async put(k, v) { store.set(k, v); } },
  };
  const env = {
    DEVICE_TOKEN: 'devtok-1234567890', ADMIN_TOKEN: 'admintok-1234567890',
    ADMIN_PASSWORD: 'correct horse battery staple', ALLOWED_MACS: '', WAKE_TIMEOUT_MS: 300,
    ...overrides,
  };
  const relay = new Relay(ctx, env);
  relayRef.relay = relay;
  env.RELAY = { idFromName: (n) => 'id:' + n, get: (id) => ({ fetch: (rq) => relay.fetch(rq) }) };
  return { env, ctx, relay, store, sockets };
}
function makeReq(method, path, { headers = {}, body, rawBody } = {}) {
  const raw = rawBody !== undefined ? rawBody : (body !== undefined ? JSON.stringify(body) : undefined);
  const h = new Map(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  return {
    url: 'https://relay.example' + path, method,
    headers: { get: (k) => h.has(k.toLowerCase()) ? h.get(k.toLowerCase()) : null },
    async text() { return raw ?? ''; },
    async json() { return JSON.parse(raw); },
    body: raw !== undefined ? new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode(raw)); c.close(); } }) : null,
  };
}
const call = (env, req) => entry.fetch(req, env, {});

let n = 0, failed = 0;
function check(cond, name, extra) { if (cond) { n++; console.log('  ok  ' + name); } else { failed++; console.log('  FAIL ' + name + (extra !== undefined ? '  ' + JSON.stringify(extra) : '')); } }

async function main() {
  const { env, ctx } = makeEnv();
  const ADMIN = { Authorization: 'Bearer ' + env.ADMIN_TOKEN };
  const DEVICE = { Authorization: 'Bearer ' + env.DEVICE_TOKEN };
  const ORIGIN = { Origin: 'https://relay.example' };

  // —— 页面 ——
  let r = await call(env, makeReq('GET', '/'));
  check(r.status === 200 && (r.headers.get('content-type') || '').includes('text/html'), 'GET / 返回登录/控制台 HTML', r.status);
  check(r.body.includes('远程唤醒') && r.body.includes('/api/login'), '页面含登录界面与脚本');
  check(!/https?:\/\//.test(r.body.replace(/https:\/\/relay\.example/g, '')), '页面无外部资源引用');
  check(r.headers.get('x-frame-options') === 'DENY', '页面带 X-Frame-Options: DENY');
  r = await call(env, makeReq('GET', '/nope'));
  check(r.status === 404, '未知路径 404', r.status);

  // —— 登录 ——
  r = await call(env, makeReq('POST', '/api/login', { headers: { 'Content-Type': 'application/json' }, body: { password: 'wrong-password' } }));
  check(r.status === 401, '错误密码 → 401', r.status);
  r = await call(env, makeReq('POST', '/api/login', { headers: { 'Content-Type': 'application/json' }, body: {} }));
  check(r.status === 400, '缺少密码 → 400', r.status);
  r = await call(env, makeReq('GET', '/api/login'));
  check(r.status === 405, 'GET /api/login → 405', r.status);
  r = await call(env, makeReq('POST', '/api/login', { headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '1.1.1.1' }, body: { password: env.ADMIN_PASSWORD } }));
  check(r.status === 200, '正确密码 → 200', r.status);
  const setCookie = r.headers.get('set-cookie') || '';
  const msid = (setCookie.match(/msid=([^;]+)/) || [])[1];
  check(!!msid && setCookie.includes('HttpOnly') && setCookie.includes('Secure') && setCookie.includes('SameSite=Strict'), 'Set-Cookie 带 HttpOnly/Secure/SameSite=Strict', setCookie.slice(0, 90));
  const COOKIE = { Cookie: 'msid=' + msid };

  // —— 会话访问 ——
  r = await call(env, makeReq('GET', '/api/status', { headers: COOKIE }));
  check(r.status === 200 && (await r.json()).ok === true, 'Cookie 访问 /api/status → 200');
  r = await call(env, makeReq('GET', '/api/status', { headers: { Cookie: 'msid=' + msid.slice(0, -2) + 'xx' } }));
  check(r.status === 401, '篡改 Cookie → 401', r.status);
  r = await call(env, makeReq('GET', '/api/status'));
  check(r.status === 401, '无凭证 /api/status → 401', r.status);
  r = await call(env, makeReq('GET', '/api/status', { headers: { Authorization: 'Bearer ' + msid } }));
  check(r.status === 401, '会话令牌不能当 Bearer → 401', r.status);

  // —— CSRF ——
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...COOKIE, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 403, 'Cookie 写操作无 Origin/X-Requested-With → 403（CSRF）', r.status);
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...COOKIE, Origin: 'https://evil.example', 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 403, 'Cookie 写操作跨源 Origin → 403', r.status);
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...COOKIE, ...ORIGIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 503, 'Cookie 写操作同源 Origin → 通过鉴权（设备离线 503）', r.status);
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...COOKIE, 'X-Requested-With': 'msvd', 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 503, 'Cookie 写操作 X-Requested-With → 通过鉴权', r.status);

  // —— Bearer 兼容 ——
  r = await call(env, makeReq('GET', '/status', { headers: ADMIN }));
  check(r.status === 200 && (await r.json()).device_online === false, 'Bearer ADMIN_TOKEN 访问 /status → 200');
  r = await call(env, makeReq('POST', '/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 503, 'Bearer ADMIN_TOKEN 访问 /wake（设备离线）→ 503', r.status);
  r = await call(env, makeReq('POST', '/wake', { headers: { Authorization: 'Bearer wrong', 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 401, '错误 Bearer → 401', r.status);
  r = await call(env, makeReq('POST', '/wake', { headers: { ...DEVICE, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 401, '设备令牌不能调 /wake → 401', r.status);
  r = await call(env, makeReq('GET', '/status', { headers: DEVICE }));
  check(r.status === 401, '设备令牌不能调 /status → 401', r.status);
  r = await call(env, makeReq('GET', '/wake', { headers: ADMIN }));
  check(r.status === 405, 'GET /wake → 405', r.status);
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, rawBody: JSON.stringify({ mac: 'aa:bb:cc:dd:ee:ff', pad: 'x'.repeat(3000) }) }));
  check(r.status === 413, '超大请求体 → 413', r.status);
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'zz' } }));
  check(r.status === 400, '非法 MAC → 400', r.status);

  // —— 设备连接 ——
  r = await call(env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', Authorization: 'Bearer bad' } }));
  check(r.status === 401, '设备错误令牌 → 401', r.status);
  r = await call(env, makeReq('GET', '/device', { headers: DEVICE }));
  check(r.status === 426, '设备缺少 Upgrade → 426', r.status);
  r = await call(env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', ...ADMIN } }));
  check(r.status === 401, '管理员 Bearer 不能当设备令牌 → 401', r.status);
  r = await call(env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', ...DEVICE } }));
  check(r.status === 101 && ctx.sockets.length === 1, '设备正确令牌 → 101', r.status);
  const serverSock = ctx.sockets[0];
  const device = serverSock.peer; // 模拟设备端
  r = await call(env, makeReq('GET', '/api/status', { headers: COOKIE }));
  let j = await r.json(); check(j.device_online === true && j.connections === 1, 'Cookie /api/status 显示设备在线', j);

  // —— 唤醒：设备回 ok=true ——
  device.listeners.message = (data) => { const m = JSON.parse(data); if (m.op === 'wol') device.send(JSON.stringify({ op: 'wol_result', id: m.id, ok: true, detail: 'sent on br0,wlan0-vxd' })); };
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...COOKIE, 'X-Requested-With': 'msvd', 'Content-Type': 'application/json' }, body: { mac: 'AA-BB-CC-DD-EE-FF' } }));
  j = await r.json();
  check(r.status === 200 && j.ok === true && j.mac === 'aa:bb:cc:dd:ee:ff', 'Cookie 唤醒成功 → 200 且 MAC 规范化', j);

  // —— 唤醒：设备回 ok=false ——
  device.listeners.message = (data) => { const m = JSON.parse(data); if (m.op === 'wol') device.send(JSON.stringify({ op: 'wol_result', id: m.id, ok: false, error: 'mac not allowed on device' })); };
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  j = await r.json(); check(r.status === 502 && j.error === 'mac not allowed on device', '设备回 ok=false → 502 透传错误', { status: r.status, body: j });

  // —— 唤醒：设备超时 ——
  device.listeners.message = () => {};
  r = await call(env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  j = await r.json(); check(r.status === 504 && j.error === 'device timeout', '设备不回 → 504 device timeout', { status: r.status, body: j });

  // —— 设备断开：挂起请求立即失败 ——
  device.listeners.message = () => {};
  const pending = call(env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  await new Promise(res => setTimeout(res, 20));
  serverSock.closed = true; serverSock.readyState = 3;
  await relayRef.relay.webSocketClose(serverSock, 1006, '', false);
  r = await pending; j = await r.json();
  check(r.status === 502 && j.error === 'device disconnected', '设备断开 → 挂起 /wake 立即 502 device disconnected', { status: r.status, body: j });
  r = await call(env, makeReq('GET', '/api/status', { headers: COOKIE }));
  j = await r.json(); check(j.device_online === false, '断开后 /api/status 离线', j);

  // —— 新连接接管旧连接 ——
  serverSock.closed = false; serverSock.readyState = 1;
  r = await call(env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', ...DEVICE } }));
  check(r.status === 101 && ctx.sockets.length === 2 && serverSock.closed === true, '新设备连接接管：旧连接被关闭', { status: r.status, count: ctx.sockets.length, oldClosed: serverSock.closed });
  const newSock = ctx.sockets[1]; const device2 = newSock.peer;
  device2.listeners.message = (data) => { const m = JSON.parse(data); if (m.op === 'wol') device2.send(JSON.stringify({ op: 'wol_result', id: m.id, ok: true, detail: 'sent' })); };

  // —— 白名单 ——
  const e2 = makeEnv({ ALLOWED_MACS: '11:22:33:44:55:66' });
  await call(e2.env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', ...DEVICE } }));
  r = await call(e2.env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 403, 'ALLOWED_MACS 白名单外 → 403', r.status);

  // —— 唤醒限速（持久） ——
  const e3 = makeEnv({ WAKE_TIMEOUT_MS: 200 });
  await call(e3.env, makeReq('GET', '/device', { headers: { Upgrade: 'websocket', ...DEVICE } }));
  const s3 = e3.ctx.sockets[0]; const d3 = s3.peer;
  d3.listeners.message = (data) => { const m = JSON.parse(data); if (m.op === 'wol') d3.send(JSON.stringify({ op: 'wol_result', id: m.id, ok: true, detail: 'sent' })); };
  let okCount = 0;
  for (let i = 0; i < 30; i++) { r = await call(e3.env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } })); if (r.status === 200) okCount++; }
  check(okCount === 30, '前 30 次唤醒均 200', okCount);
  r = await call(e3.env, makeReq('POST', '/api/wake', { headers: { ...ADMIN, 'Content-Type': 'application/json' }, body: { mac: 'aa:bb:cc:dd:ee:ff' } }));
  check(r.status === 429, '第 31 次唤醒 → 429 rate limited', r.status);

  // —— 登录失败限速（持久） ——
  const e4 = makeEnv();
  const H = { 'Content-Type': 'application/json', 'CF-Connecting-IP': '9.9.9.9' };
  for (let i = 0; i < 5; i++) { r = await call(e4.env, makeReq('POST', '/api/login', { headers: H, body: { password: 'wrong-' + i } })); }
  check(r.status === 401, '连续 5 次错误密码仍 401（第 5 次触发锁定）', r.status);
  r = await call(e4.env, makeReq('POST', '/api/login', { headers: H, body: { password: e4.env.ADMIN_PASSWORD } }));
  check(r.status === 429, '锁定期间正确密码也 429', r.status);
  r = await call(e4.env, makeReq('POST', '/api/login', { headers: { ...H, 'CF-Connecting-IP': '8.8.8.8' }, body: { password: e4.env.ADMIN_PASSWORD } }));
  check(r.status === 200, '其他 IP 不受影响 → 200', r.status);

  // —— 哈希模式（ADMIN_PASSWORD_HASH/SALT） ——
  const salt = 'abc123salt';
  const hash = [...new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(salt + ':' + 'my-secret-pw')))]
    .map(b => b.toString(16).padStart(2, '0')).join('');
  const e5 = makeEnv({ ADMIN_PASSWORD: undefined, ADMIN_PASSWORD_SALT: salt, ADMIN_PASSWORD_HASH: hash });
  r = await call(e5.env, makeReq('POST', '/api/login', { headers: { 'Content-Type': 'application/json', 'CF-Connecting-IP': '2.2.2.2' }, body: { password: 'my-secret-pw' } }));
  check(r.status === 200, 'ADMIN_PASSWORD_HASH/SALT 模式登录 → 200', r.status);
  const e6 = makeEnv({ ADMIN_PASSWORD: undefined });
  r = await call(e6.env, makeReq('POST', '/api/login', { headers: { 'Content-Type': 'application/json' }, body: { password: 'anything' } }));
  check(r.status === 503, '未配置密码时 /api/login → 503', r.status);

  // —— 登出 ——
  r = await call(env, makeReq('POST', '/api/logout', { headers: { ...COOKIE, 'X-Requested-With': 'msvd' } }));
  check(r.status === 200 && (r.headers.get('set-cookie') || '').includes('Max-Age=0'), '登出清除 Cookie', r.status);

  console.log('\n结果: ' + n + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error('FATAL', e); process.exit(1); });
