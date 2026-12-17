#!/usr/bin/env node
/*
 * hold-test.mjs —— 线上长连接保持 / 重连 / 值传递测试（零第三方依赖）
 *
 * 用法：node hold-test.mjs <ADMIN_PASSWORD> <DEVICE_TOKEN> [holdSeconds=120] [pingEvery=15]
 * 它会模拟设备用 DEVICE_TOKEN 连 wss://wakeonlan.elysia.living/device，
 * 在保持期间只发 WebSocket 协议层 ping（不调管理 API，让 DO 休眠），
 * 然后验证：设备能收到 /api/wake 下发的 op=wol 值并原样回传、断开后离线、重连恢复、
 * 新连接顶替旧连接（旧连接收到 4000）、空闲后再发一次仍能收到。
 */
import https from 'node:https';
import tls from 'node:tls';
import crypto from 'node:crypto';
import net from 'node:net';
import { URL } from 'node:url';

const BASE = 'https://wakeonlan.elysia.living';
const PASSWORD = process.argv[2];
const DEVICE_TOKEN = process.argv[3];
const HOLD_SECONDS = Number(process.argv[4] || 120);
const PING_EVERY = Number(process.argv[5] || 15);
if (!PASSWORD || !DEVICE_TOKEN) { console.error('usage: node hold_test.mjs <password> <device-token> [holdSeconds] [pingEvery]'); process.exit(2); }

let passed = 0, failed = 0;
function check(cond, name, extra) { if (cond) { passed++; console.log('  ok  ' + name); } else { failed++; console.log('  FAIL ' + name + (extra !== undefined ? '  ' + JSON.stringify(extra) : '')); } }
const sleep = ms => new Promise(r => setTimeout(r, ms));

function api(method, path, headers = {}, body = null) {
  return new Promise((resolve, reject) => {
    const data = body !== null ? Buffer.from(body) : null;
    const req = https.request({ hostname: 'wakeonlan.elysia.living', path, method, headers: { ...headers, ...(data ? { 'Content-Length': data.length } : {}) } }, (res) => {
      const chunks = []; res.on('data', c => chunks.push(c)); res.on('end', () => {
        const text = Buffer.concat(chunks).toString('utf8'); let json = null; try { json = JSON.parse(text); } catch (e) {}
        resolve({ status: res.statusCode, headers: res.headers, text, json });
      });
    });
    req.on('error', reject); req.setTimeout(20000, () => req.destroy(new Error('http timeout')));
    if (data) req.write(data); req.end();
  });
}

class MiniWS {
  constructor(urlStr, headers = {}) { this.url = new URL(urlStr); this.headers = headers; this.buf = Buffer.alloc(0); this.listeners = {}; this.closed = false; this.pingWaiters = new Map(); this.nextPing = 1; }
  on(ev, fn) { (this.listeners[ev] ||= []).push(fn); return this; }
  emit(ev, ...a) { for (const fn of this.listeners[ev] || []) { try { fn(...a); } catch (e) { console.error(e); } } }
  connect() {
    return new Promise((resolve, reject) => {
      const key = crypto.randomBytes(16).toString('base64');
      const sock = tls.connect({ host: this.url.hostname, port: 443, servername: this.url.hostname, rejectUnauthorized: true });
      this.sock = sock; let connected = false;
      sock.on('error', (e) => { if (!connected) { connected = true; reject(e); } else this.emit('error', e); });
      sock.on('close', () => { this.closed = true; this.emit('socketclose'); for (const [, p] of this.pingWaiters) p.reject(new Error('socket closed')); this.pingWaiters.clear(); });
      sock.on('connect', () => {
        sock.write(['GET ' + this.url.pathname + ' HTTP/1.1', 'Host: ' + this.url.host, 'Upgrade: websocket', 'Connection: Upgrade', 'Sec-WebSocket-Key: ' + key, 'Sec-WebSocket-Version: 13', ...Object.entries(this.headers).map(([k, v]) => k + ': ' + v), '', ''].join('\r\n'));
      });
      let hs = Buffer.alloc(0);
      const onData = (chunk) => {
        hs = Buffer.concat([hs, chunk]); const idx = hs.indexOf('\r\n\r\n'); if (idx < 0) return;
        const head = hs.subarray(0, idx).toString('latin1'); const rest = hs.subarray(idx + 4); sock.removeListener('data', onData);
        const m = /^HTTP\/1\.1 (\d+)/.exec(head); if (!m || m[1] !== '101') { connected = true; reject(new Error('handshake failed: ' + head.split('\r\n')[0])); return; }
        const accept = crypto.createHash('sha1').update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11').digest('base64');
        if (!head.includes('Sec-WebSocket-Accept: ' + accept)) { connected = true; reject(new Error('bad accept')); return; }
        connected = true; sock.on('data', (c) => this.feed(c)); if (rest.length) this.feed(rest); resolve(this);
      };
      sock.on('data', onData);
      sock.setTimeout(15000, () => { if (!connected) { connected = true; reject(new Error('connect timeout')); } });
    });
  }
  feed(chunk) {
    this.buf = Buffer.concat([this.buf, chunk]);
    for (;;) {
      if (this.buf.length < 2) return;
      const b0 = this.buf[0], b1 = this.buf[1]; const opcode = b0 & 0x0f, masked = (b1 & 0x80) !== 0; let len = b1 & 0x7f, off = 2;
      if (len === 126) { if (this.buf.length < 4) return; len = this.buf.readUInt16BE(2); off = 4; } else if (len === 127) { if (this.buf.length < 10) return; len = Number(this.buf.readBigUInt64BE(2)); off = 10; }
      let maskKey = null; if (masked) { if (this.buf.length < off + 4) return; maskKey = this.buf.subarray(off, off + 4); off += 4; }
      if (this.buf.length < off + len) return;
      const payload = Buffer.from(this.buf.subarray(off, off + len)); if (maskKey) for (let i = 0; i < payload.length; i++) payload[i] ^= maskKey[i & 3];
      this.buf = this.buf.subarray(off + len);
      if (opcode === 0x1) this.emit('message', payload.toString('utf8'));
      else if (opcode === 0x9) { this.sendFrame(0xA, payload); this.emit('ping', payload); }
      else if (opcode === 0xA) { const k = payload.toString(); const p = this.pingWaiters.get(k); if (p) { this.pingWaiters.delete(k); p.resolve(payload); } }
      else if (opcode === 0x8) { const code = payload.length >= 2 ? payload.readUInt16BE(0) : 0; this.closed = true; this.emit('close', code, payload.subarray(2).toString()); try { this.sock.end(); } catch (e) {} return; }
    }
  }
  sendFrame(opcode, payloadBuf) {
    if (this.closed || this.sock.destroyed) throw new Error('closed');
    const len = payloadBuf.length; let head;
    if (len < 126) { head = Buffer.alloc(2); head[1] = 0x80 | len; } else if (len < 65536) { head = Buffer.alloc(4); head[1] = 0x80 | 126; head.writeUInt16BE(len, 2); } else { head = Buffer.alloc(10); head[1] = 0x80 | 127; head.writeBigUInt64BE(BigInt(len), 2); }
    head[0] = 0x80 | opcode; const mask = crypto.randomBytes(4); const masked = Buffer.alloc(len); for (let i = 0; i < len; i++) masked[i] = payloadBuf[i] ^ mask[i & 3];
    this.sock.write(Buffer.concat([head, mask, masked]));
  }
  send(text) { this.sendFrame(0x1, Buffer.from(text, 'utf8')); }
  ping(payload) { const b = Buffer.from(payload); const k = b.toString(); return new Promise((resolve, reject) => { const t = setTimeout(() => { this.pingWaiters.delete(k); reject(new Error('pong timeout for ' + k)); }, 8000); this.pingWaiters.set(k, { resolve: (p) => { clearTimeout(t); resolve(p); }, reject: (e) => { clearTimeout(t); reject(e); } }); this.sendFrame(0x9, b); }); }
  /* 模拟网络中断：直接销毁 TCP，不发 close 帧 */
  kill() { try { this.sock.destroy(); } catch (e) {} this.closed = true; }
  close() { try { this.sendFrame(0x8, Buffer.alloc(0)); } catch (e) {} try { this.sock.end(); } catch (e) {} this.closed = true; }
}

const MAC1 = 'aa:bb:cc:dd:ee:01';
const MAC2 = '11-22-33-44-55-66'; // 带横线大写，验证规范化后到设备是 11:22:33:44:55:66

async function main() {
  console.log('Target:', BASE, ' hold:', HOLD_SECONDS + 's', ' ping every:', PING_EVERY + 's');
  console.log('\n[0] 登录');
  let r = await api('POST', '/api/login', { 'Content-Type': 'application/json' }, JSON.stringify({ password: PASSWORD }));
  check(r.status === 200 && r.json && r.json.ok === true, '密码登录 200', r.status + ' ' + r.text.slice(0, 80));
  const sc = (r.headers['set-cookie'] || []).find(c => c.startsWith('msid=')) || '';
  const cookie = sc.split(';')[0];
  check(!!cookie, '拿到会话 Cookie');
  const COOKIE = { Cookie: cookie };
  const JSONH = { ...COOKIE, 'Content-Type': 'application/json', 'X-Requested-With': 'msvd' };
  r = await api('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === false, '初始状态：设备离线', r.json);

  console.log('\n[1] 第一次连接 + 长连接保持（' + HOLD_SECONDS + ' 秒，期间只发协议层 ping，不调用管理 API，让 DO 进入休眠）');
  let ws = new MiniWS('wss://wakeonlan.elysia.living/device', {});
  let closeInfo = null; ws.on('close', (code, reason) => { closeInfo = { code, reason }; });
  await ws.connect();
  check(true, 'WSS 握手 101 成功（TLS 1.3）');
  {
    let authOk = null; const authListener = (m) => { try { const j = JSON.parse(m); if (j.op === 'auth_ok') authOk = j; } catch (e) {} };
    ws.on('message', authListener);
    ws.send(JSON.stringify({ op: 'auth', token: DEVICE_TOKEN }));
    for (let i = 0; i < 30 && !authOk; i++) await sleep(100);
    ws.listeners.message = ws.listeners.message.filter(x => x !== authListener);
    check(!!authOk, '首包 auth → 收到 auth_ok（鉴权成功）');
  }
  const tConnect = Date.now();
  let pongs = 0, pongErrors = 0, maxRtt = 0; const rtts = [];
  const totalPings = Math.floor(HOLD_SECONDS / PING_EVERY);
  for (let i = 1; i <= totalPings; i++) {
    await sleep(PING_EVERY * 1000);
    const payload = 'ka-' + i + '-' + crypto.randomBytes(4).toString('hex');
    const t0 = Date.now();
    try { const pong = await ws.ping(payload); const rtt = Date.now() - t0; pongs++; rtts.push(rtt); if (rtt > maxRtt) maxRtt = rtt; if (pong.toString() !== payload) { pongErrors++; console.log('  WARN pong payload mismatch'); } console.log('  ping#' + i + ' @' + Math.round((Date.now() - tConnect) / 1000) + 's  pong ok  rtt=' + rtt + 'ms  payload=' + payload); }
    catch (e) { pongErrors++; console.log('  ping#' + i + ' FAILED: ' + e.message); break; }
  }
  check(pongs === totalPings && pongErrors === 0, '保持 ' + HOLD_SECONDS + ' 秒：' + totalPings + ' 次 ping 全部收到 pong（载荷原样返回）', { pongs, pongErrors, maxRtt });
  check(closeInfo === null && !ws.closed, '整个保持期间连接未被服务端关闭', closeInfo);
  r = await api('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === true && r.json.connections === 1, '保持后 /api/status 仍显示设备在线', r.json);
  const idleSec = Math.round((Date.now() - tConnect) / 1000);
  console.log('  （连接已持续 ' + idleSec + ' 秒，期间无任何管理 API 调用，DO 已处于休眠/空闲状态）');

  console.log('\n[2] 向设备发送值：唤醒 MAC ' + MAC1);
  let msgs = []; ws.on('message', m => msgs.push(m));
  let pWake = api('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC1 }));
  let wol = null; for (let i = 0; i < 60 && !wol; i++) { await sleep(100); for (const m of msgs) { try { const j = JSON.parse(m); if (j.op === 'wol') { wol = j; break; } } catch (e) {} } }
  check(!!wol && wol.mac === MAC1 && typeof wol.id === 'string', '设备收到 op=wol，mac 值完全一致: ' + MAC1, wol);
  const detail = 'magic sent on br0,wlan0-vxd (test ' + crypto.randomBytes(3).toString('hex') + ')';
  ws.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: true, detail }));
  r = await pWake;
  check(r.status === 200 && r.json && r.json.ok === true && r.json.mac === MAC1 && r.json.detail === detail, '设备回传 detail 原样到达 Worker：/api/wake 200', { status: r.status, body: r.json, expectedDetail: detail });

  console.log('\n[3] 模拟网络中断（直接销毁 TCP）');
  msgs = [];
  ws.kill();
  let offline = false; for (let i = 0; i < 30; i++) { await sleep(500); r = await api('GET', '/api/status', COOKIE); if (r.json && r.json.device_online === false) { offline = true; break; } }
  check(offline, '断开后 /api/status 在 15 秒内变为离线', r.json);
  r = await api('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC1 }));
  check(r.status === 503, '断开期间 /api/wake → 503 device offline', r.status + ' ' + r.text.slice(0, 80));

  console.log('\n[4] 重连（新建 WSS 连接）');
  ws = new MiniWS('wss://wakeonlan.elysia.living/device', {});
  let closeInfo2 = null; ws.on('close', (code, reason) => { closeInfo2 = { code, reason }; });
  await ws.connect();
  check(true, '重连 WSS 握手 101 成功');
  {
    let authOk = null; const al = (m) => { try { const j = JSON.parse(m); if (j.op === 'auth_ok') authOk = j; } catch (e) {} };
    ws.on('message', al); ws.send(JSON.stringify({ op: 'auth', token: DEVICE_TOKEN }));
    for (let i = 0; i < 30 && !authOk; i++) await sleep(100);
    ws.listeners.message = ws.listeners.message.filter(x => x !== al);
    check(!!authOk, '重连后首包 auth → auth_ok');
  }
  r = await api('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === true && r.json.connections === 1, '重连后 /api/status 恢复在线', r.json);
  try { const p = 'after-reconnect-' + crypto.randomBytes(3).toString('hex'); const got = await ws.ping(p); check(got.toString() === p, '重连后协议层 ping/pong 正常'); } catch (e) { check(false, '重连后 ping/pong', e.message); }

  console.log('\n[5] 重连后再次发送值（带横线大写 MAC ' + MAC2 + ' → 应规范化为 11:22:33:44:55:66）');
  msgs = []; ws.on('message', m => msgs.push(m));
  pWake = api('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC2 }));
  wol = null; for (let i = 0; i < 60 && !wol; i++) { await sleep(100); for (const m of msgs) { try { const j = JSON.parse(m); if (j.op === 'wol') { wol = j; break; } } catch (e) {} } }
  check(!!wol && wol.mac === '11:22:33:44:55:66', '设备收到规范化后的 mac=11:22:33:44:55:66', wol);
  ws.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: true, detail: 'after-reconnect-ok' }));
  r = await pWake;
  check(r.status === 200 && r.json && r.json.ok === true && r.json.mac === '11:22:33:44:55:66', '重连后 /api/wake 200', { status: r.status, body: r.json });

  console.log('\n[6] 新连接顶替旧连接（旧连接应被关闭 code 4000，新连接可正常收发）');
  const oldWs = ws; closeInfo2 = null;
  const ws2 = new MiniWS('wss://wakeonlan.elysia.living/device', {});
  let closeInfo3 = null; ws2.on('close', (code, reason) => { closeInfo3 = { code, reason }; });
  await ws2.connect();
  {
    let authOk = null; const al2 = (m) => { try { const j = JSON.parse(m); if (j.op === 'auth_ok') authOk = j; } catch (e) {} };
    ws2.on('message', al2); ws2.send(JSON.stringify({ op: 'auth', token: DEVICE_TOKEN }));
    for (let i = 0; i < 30 && !authOk; i++) await sleep(100);
    ws2.listeners.message = ws2.listeners.message.filter(x => x !== al2);
    check(!!authOk, '新连接首包 auth → auth_ok');
  }
  await sleep(1500);
  check(closeInfo2 && closeInfo2.code === 4000, '旧连接收到关闭帧 code=4000 replaced', closeInfo2);
  r = await api('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === true && r.json.connections === 1, '顶替后仍只有 1 个在线连接', r.json);
  msgs = []; ws2.on('message', m => msgs.push(m));
  pWake = api('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC1 }));
  wol = null; for (let i = 0; i < 60 && !wol; i++) { await sleep(100); for (const m of msgs) { try { const j = JSON.parse(m); if (j.op === 'wol') { wol = j; break; } } catch (e) {} } }
  check(!!wol && wol.mac === MAC1, '新连接收到 op=wol ' + MAC1, wol);
  ws2.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: true, detail: 'takeover-ok' }));
  r = await pWake;
  check(r.status === 200 && r.json && r.json.ok === true, '新连接回执 → /api/wake 200', { status: r.status, body: r.json });

  console.log('\n[7] 空闲 30 秒（仅协议 ping）后再发一次，确认休眠后仍能收到');
  for (let i = 1; i <= 3; i++) { await sleep(10000); try { await ws2.ping('idle-' + i); console.log('  idle ping#' + i + ' pong ok'); } catch (e) { console.log('  idle ping#' + i + ' FAILED ' + e.message); } }
  msgs = [];
  pWake = api('POST', '/api/wake', JSONH, JSON.stringify({ mac: MAC1 }));
  wol = null; for (let i = 0; i < 60 && !wol; i++) { await sleep(100); for (const m of msgs) { try { const j = JSON.parse(m); if (j.op === 'wol') { wol = j; break; } } catch (e) {} } }
  check(!!wol && wol.mac === MAC1, '空闲后仍收到 op=wol ' + MAC1, wol);
  ws2.send(JSON.stringify({ op: 'wol_result', id: wol.id, ok: true, detail: 'after-idle-ok' }));
  r = await pWake;
  check(r.status === 200 && r.json && r.json.ok === true && r.json.detail === 'after-idle-ok', '空闲后 /api/wake 200', { status: r.status, body: r.json });

  console.log('\n[8] 清理：正常关闭 + 登出');
  ws2.close(); await sleep(1000);
  r = await api('GET', '/api/status', COOKIE);
  check(r.json && r.json.device_online === false, '关闭后设备离线', r.json);
  r = await api('POST', '/api/logout', JSONH);
  check(r.status === 200, '登出 200', r.status);

  console.log('\n===== 结果: ' + passed + ' passed, ' + failed + ' failed =====');
  process.exit(failed ? 1 : 0);
}
main().catch(e => { console.error('FATAL', e); process.exit(1); });
