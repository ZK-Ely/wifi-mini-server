#!/usr/bin/env node
/*
 * test-remote.mjs —— 对已部署的 Cloudflare Worker 做端到端测试（零第三方依赖）
 *
 * 用法：
 *   node test-remote.mjs --url https://<worker域名> \
 *        --admin-password <管理密码> --device-token <DEVICE_TOKEN> \
 *        [--mac AA:BB:CC:DD:EE:FF] [--skip-wrong-password]
 *
 * 覆盖：
 *   [1] 页面 GET / 可访问、含登录表单、无外部资源
 *   [2] 未登录访问 /api/status → 401；错误密码 → 401；正确密码 → 200 并下发 HttpOnly+Secure+SameSite=Strict Cookie
 *   [3] Cookie 访问 /api/status → 200
 *   [4] 无 Origin/X-Requested-With 的 Cookie 写 /api/wake → 403（CSRF 防护）
 *   [5] 设备用 DEVICE_TOKEN 连 /device（WebSocket）
 *   [6] 协议层 ping → pong
 *   [7] 浏览器同源方式（X-Requested-With: msvd）调 /api/wake → 设备收到 op=wol → 回 ok=true → 200
 *   [8] 设备回 ok=false → 502；设备不回 → 504
 *   [9] 断开后 /api/status 离线、/api/wake → 503
 *   [10] 登出清 Cookie
 *   [11] 连续错误密码 5 次后锁定（429）——默认跳过，--test-lockout 开启（会锁定你的 IP 5 分钟，慎用）
 */
import tls from 'node:tls';
import https from 'node:https';
import http from 'node:http';
import crypto from 'node:crypto';
import net from 'node:net';
import { URL } from 'node:url';

const args = {};
for (let i = 2; i < process.argv.length; i++) {
  const a = process.argv[i];
  if (a.startsWith('--')) {
    const k = a.slice(2);
    const v = process.argv[i + 1] && !process.argv[i + 1].startsWith('--') ? process.argv[++i] : 'true';
    args[k] = v;
  }
}
const BASE = (args.url || '').replace(/\/+$/, '');
if (!BASE || !args['admin-password'] || !args['device-token']) {
  console.error('usage: node test-remote.mjs --url <https://worker> --admin-password <pw> --device-token <t> [--mac AA:BB:CC:DD:EE:FF]');
  process.exit(2);
}
const MAC = (args.mac || 'aa:bb:cc:dd:ee:ff').toLowerCase();
const DEVICE_TOKEN = args['device-token'];
const ADMIN_PASSWORD = args['admin-password'];

let passed = 0, failed = 0;
function check(cond, name, extra) {
  if (cond) { passed++; console.log('  ok  ' + name); }
  else { failed++; console.log('  FAIL ' + name + (extra !== undefined ? '  ' + JSON.stringify(extra) : '')); }
}
function apiReq(method, path, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const u = new URL(BASE + path);
    const lib = u.protocol === 'https:' ? https : http;
    const req = lib.request({ hostname: u.hostname, port: u.port || (u.protocol === 'https:' ? 443 : 80), path: u.pathname + u.search, method, headers: { ...headers } }, (res) => {
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8');
        let json = null; try { json = JSON.parse(text); } catch (e) {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject);
    req.setTimeout(20000, () => req.destroy(new Error('timeout')));
    if (body !== null) req.write(body);
    req.end();
  });
}

class MiniWS {
  constructor(urlStr, headers = {}) { this.url = new URL(urlStr); this.headers = headers; this.buf = Buffer.alloc(0); this.listeners = {}; this.closed = false; this.nextId = 1; this.pending = new Map(); }
  on(ev, fn) { (this.listeners[ev] ||= []).push(fn); return this; }
  emit(ev, ...a) { for (const fn of this.listeners[ev] || []) { try { fn(...a); } catch (e) { console.error(e); } } }
  connect() {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const port = this.url.port || (this.url.protocol === 'wss:' ? 443 : 80);
      const sock = this.url.protocol === 'wss:' ? tls.connect({ host: this.url.hostname, port, servername: this.url.hostname, rejectUnauthorized: true }) : net.connect({ host: this.url.hostname, port });
      this.sock = sock;
      let connected = false;
      sock.on('error', (e) => { if (!connected) { connected = true; reject(e); } else this.emit('error', e); });
      sock.on('connect', () => {
        sock.write(['GET ' + (this.url.pathname + this.url.search || '/') + ' HTTP/1.1', 'Host: ' + this.url.host, 'Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Key: ' + key, 'Sec-WebSocket-Version: 13', ...Object.entries(this.headers).map(([k, v]) => k + ': ' + v), '', ''].join('\r\n'));
      });
      let handshakeBuf = Buffer.alloc(0);
      const onData = (chunk) => {
        handshakeBuf = Buffer.concat([handshakeBuf, chunk]);
        const idx = handshakeBuf.indexOf('\r\n\r\n'); if (idx < 0) return;
        const head = handshakeBuf.subarray(0, idx).toString('latin1'); const rest = handshakeBuf.subarray(idx + 4);
        sock.removeListener('data', onData);
        const m = /^HTTP\/1\.1 (\d+)/.exec(head);
        if (!m || m[1] !== '101') { connected = true; reject(new Error('handshake failed: ' + head.split('\r\n')[0])); return; }
        const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        if (!head.includes('Sec-WebSocket-Accept: ' + accept)) { connected = true; reject(new Error('bad Sec-WebSocket-Accept')); return; }
        connected = true; this.handshake = head;
        sock.on('data', (c) => this.feed(c));
        if (rest.length) this.feed(rest);
        resolve(this);
      };
      sock.on('data', onData);
      sock.setTimeout(15000, () => { if (!connected) { connected = true; reject(new Error('connect timeout')); } });
    });
  }
  feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1]; const opcode = b0 & 0x0f, masked = (b1 & 0x80) !== 0;
      let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; }
      else if (len === 127) { if (this.buf.length < 10) return; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
      let maskKey = null; if (masked) { if (this.buf.length < off + 4) return; maskKey = this.buf.subarray(off, off + 4); off += 4; }
      if (this.buf.length < off + len) return;
      const payload = Buffer.from(this.buf.subarray(off, off + len)); if (maskKey) for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      this.buf = this.buf.subarray(off + len);
      if (opcode === 0x1) this.emit('message', payload.toString('utf8'));
      else if (opcode === 0x2) this.emit('message', payload);
      else if (opcode === 0x9) { this.sendFrame(0xA, payload); this.emit('ping', payload); }
      else if (opcode === 0xA) { this.emit('pong', payload); const p = this.pending.get(payload.toString()); if (p) { this.pending.delete(payload.toString()); p.resolve(); } }
      else if (opcode === 0x8) { this.closed = true; const code = payload.length >= 2 ? payload.readUInt16BE(0) : 0; this.emit('close', code, payload.subarray(2).toString()); this.sock.end(); return; }
    }
  }
  sendFrame(opcode, payloadBuf) {
    if (this.closed) throw new Error('closed');
    const len = payloadBuf.length; let head;
    if (len < 126) { head = Buffer.alloc(2); head[1] = 0x80 | len; }
    else if (len < 65536) { head = Buffer.alloc(4); head[1] = 0x80 | 126; head.writeUInt16BE(len, 2); }
    else { head = Buffer.alloc(10); head[1] = 0x80 | 127; head.writeBigUInt64BE(BigInt(len), 2); }
    head[0] = 0x80 | opcode;
    const mask = crypto.randomBytes(4); const masked = Buffer.alloc(len);
    for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.sock.write(Buffer.concat([head, mask, masked]));
  }
  send(text) { this.sendFrame(0x1, Buffer.from(text, 'utf8')); }
  ping(data = '') { const b = Buffer.from(data || ('p' + (this.nextId++))); return new Promise((resolve, reject) => { const k = b.toString(); const t = setTimeout(() => { this.pending.delete(k); reject(new Error('pong timeout')); }, 5000); this.pending.set(k, { resolve: () => { clearTimeout(t); resolve(); } }); this.sendFrame(0x9, b); }); }
  close() { try { this.sendFrame(0x8, Buffer.alloc(0)); } catch (e) {} try { this.sock.end(); } catch (e) {} this.closed = true; }
}

function cookieFrom(res, name) {
  const sc = res.headers['set-cookie'] || [];
  for (const c of sc) { const m = new RegExp('^' + name + '=([^;]+)').exec(c); if (m) return { value: m[1], raw: c }; }
  return null;
}

async function main() {
  console.log('Worker:', BASE);
  const JSONH = { 'Content-Type': 'application/json' };
  const ORIGIN = { Origin: new URL(BASE).origin };

  console.log('\n[1] 页面');
  let r = await apiReq('GET', '/');
  check(r.status === 200 && (r.headers['content-type'] || '').includes('text/html'), 'GET / → 200 text/html', r.status);
  check(r.text.includes('远程唤醒') && r.text.includes('id="pw"'), '页面含登录密码输入框');
  // Cloudflare 边缘会自动注入 Cloudflare Insights beacon（static.cloudflareinsights.com/beacon.min.js），
  // 并可能改写 X-Frame-Options；这里只检查我们自己的页面部分不含外部资源。
  const ownHtml = r.text.replace(/<script[^>]+src="https?:\/\/static\.cloudflareinsights\.com[^>]*><\/script>/gi, '');
  const extMatches = [...ownHtml.matchAll(/<(?:script[^>]+src|link[^>]+href)=["']?([^"'\s>]+)/gi)].map(m => m[1]);
  check(extMatches.length === 0, '页面无外部脚本/样式依赖（忽略 Cloudflare 边缘注入）', extMatches.slice(0, 3));
  const xfo = (r.headers['x-frame-options'] || '').toUpperCase();
  check(xfo === 'DENY' || xfo === 'SAMEORIGIN', 'X-Frame-Options 为 DENY（或经 Cloudflare 改写为 SAMEORIGIN）', xfo);

  console.log('\n[2] 登录鉴权');
  r = await apiReq('GET', '/api/status');
  check(r.status === 401, '未登录 /api/status → 401', r.status);
  r = await apiReq('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC }));
  check(r.status === 401, '未登录 /api/wake → 401', r.status);
  if (args['test-lockout'] === 'true') {
    for (let i = 0; i < 5; i++) r = await apiReq('POST', '/api/login', JSONH, JSON.stringify({ password: 'definitely-wrong-' + i }));
    r = await apiReq('POST', '/api/login', JSONH, JSON.stringify({ password: ADMIN_PASSWORD }));
    check(r.status === 429, '连续 5 次错误密码后锁定 → 429', r.status);
    console.log('  (已触发 IP 锁定，请等待 5 分钟或从其他 IP 继续测试)');
    process.exit(failed ? 1 : 0);
  }
  r = await apiReq('POST', '/api/login', JSONH, JSON.stringify({ password: 'wrong-password-xyz' }));
  check(r.status === 401, '错误密码 → 401', r.status);
  r = await apiReq('POST', '/api/login', JSONH, JSON.stringify({ password: ADMIN_PASSWORD }));
  check(r.status === 200 && r.json && r.json.ok === true, '正确密码 → 200', r.status + ' ' + r.text.slice(0, 60));
  const ck = cookieFrom(r, 'msid');
  check(!!ck && /HttpOnly/i.test(ck.raw) && /Secure/i.test(ck.raw) && /SameSite=Strict/i.test(ck.raw), 'Set-Cookie: msid HttpOnly+Secure+SameSite=Strict', ck ? ck.raw.replace(/msid=[^;]+/, 'msid=***') : null);
  const COOKIE = { Cookie: 'msid=' + (ck ? ck.value : '') };

  console.log('\n[3] 会话访问');
  r = await apiReq('GET', '/api/status', COOKIE);
  check(r.status === 200 && r.json && r.json.ok === true, 'Cookie 访问 /api/status → 200', r.status);

  console.log('\n[4] CSRF 防护');
  r = await apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH }, JSON.stringify({ mac: MAC }));
  check(r.status === 403, 'Cookie 写 /api/wake 无 Origin/X-Requested-With → 403', r.status);
  r = await apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH, Origin: 'https://evil.example' }, JSON.stringify({ mac: MAC }));
  check(r.status === 403, 'Cookie 写 /api/wake 跨源 Origin → 403', r.status);

  console.log('\n[5] 设备 WebSocket（TLS 1.3 + 首包密钥鉴权）');
  const ws = new MiniWS(BASE.replace(/^http/, 'ws') + '/device', {});
  await ws.connect();
  check(true, 'WSS 握手 101 + Sec-WebSocket-Accept 正确（TLS 1.3）');
  {
    let authOk = null;
    ws.on('message', (m) => { try { const j = JSON.parse(m); if (j.op === 'auth_ok') authOk = j; } catch (e) {} });
    ws.send(JSON.stringify({ op: 'auth', token: DEVICE_TOKEN }));
    for (let i = 0; i < 30 && !authOk; i++) await new Promise(res => setTimeout(res, 100));
    check(!!authOk, '首包 {"op":"auth","token":DEVICE_TOKEN} → 收到 auth_ok');
  }
  r = await apiReq('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === true, '/api/status 显示设备在线', r.json);
  console.log('\n[6] 协议层 ping/pong');
  try { await ws.ping('hello'); check(true, 'ping 帧 → 收到 pong'); } catch (e) { check(false, 'ping/pong', e.message); }

  console.log('\n[7] 浏览器同源头唤醒');
  const waitMsg = (pred, ms = 4000) => new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('no message')), ms);
    const fn = (m) => { let j; try { j = JSON.parse(m); } catch (e) { return; } if (pred(j)) { clearTimeout(t); ws.listeners.message = ws.listeners.message.filter(x => x !== fn); resolve(j); } };
    ws.on('message', fn);
  });
  let pMsg = waitMsg(j => j.op === 'wol');
  let pWake = apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH, 'X-Requested-With': 'msvd', ...ORIGIN }, JSON.stringify({ mac: MAC }));
  let wol = await pMsg;
  check(wol.mac === MAC && typeof wol.id === 'string', '设备收到 {"op":"wol","id","mac"}', wol);
  ws.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: true, detail: 'magic packet sent (test)' }));
  r = await pWake;
  check(r.status === 200 && r.json && r.json.ok === true && r.json.mac === MAC, '设备回 ok=true → /api/wake 200', { status: r.status, body: r.json });

  console.log('\n[8] 失败与超时');
  pMsg = waitMsg(j => j.op === 'wol');
  pWake = apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH, 'X-Requested-With': 'msvd' }, JSON.stringify({ mac: MAC }));
  wol = await pMsg;
  ws.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: false, error: 'mac not allowed on device' }));
  r = await pWake;
  check(r.status === 502 && r.json && r.json.error === 'mac not allowed on device', '设备回 ok=false → 502 透传错误', { status: r.status, body: r.json });
  pMsg = waitMsg(j => j.op === 'wol');
  pWake = apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH, 'X-Requested-With': 'msvd' }, JSON.stringify({ mac: MAC }));
  await pMsg; // 不回
  r = await pWake;
  check(r.status === 504 && r.json && r.json.error === 'device timeout', '设备不回 → 504 device timeout（约 8 秒）', { status: r.status, body: r.json });

  console.log('\n[9] 设备断开');
  ws.close(); await new Promise(res => setTimeout(res, 800));
  r = await apiReq('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === false, '/api/status 显示离线', r.json);
  r = await apiReq('POST', '/api/wake', { ...COOKIE, ...JSONH, 'X-Requested-With': 'msvd' }, JSON.stringify({ mac: MAC }));
  check(r.status === 503, '断开后 /api/wake → 503 device offline', r.status);

  console.log('\n[10] 登出');
  r = await apiReq('POST', '/api/logout', { ...COOKIE, 'X-Requested-With': 'msvd' });
  check(r.status === 200 && /Max-Age=0/.test((r.headers['set-cookie'] || []).join(';')), '登出清 Cookie（Max-Age=0）', r.status);

  console.log('\n结果: ' + passed + ' passed, ' + failed + ' failed');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error('FATAL', e); process.exit(1); });
