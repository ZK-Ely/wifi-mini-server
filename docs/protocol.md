# 设备 ↔ Worker 协议

## 1. 设备连接（WSS）

```http
GET wss://<worker域名>/device
Upgrade: websocket
Authorization: Bearer <DEVICE_TOKEN>
```

- 设备开机联网（并完成 SNTP 校时）后主动建立，保持常连。
- 只保留一个设备连接：新连接接管时旧连接被关闭，旧连接上挂起的唤醒请求立即返回 502 `device replaced`。
- 鉴权失败返回 401；缺少 Upgrade 头返回 426。

## 2. 保活

- 设备每 30~45 秒发送 **WebSocket 协议层 ping 帧**（opcode 0x9，2 字节载荷）。
- Cloudflare 运行时自动回复 pong，不唤醒 Durable Object、不计费、不触发 `webSocketMessage`。
- 不要使用应用层 JSON ping/pong。

## 3. 唤醒指令

Worker → 设备（文本帧 JSON）：

```json
{"op":"wol","id":"<uuid>","mac":"aa:bb:cc:dd:ee:ff"}
```

设备 → Worker（文本帧 JSON）：

```json
{"op":"wol_result","id":"<uuid>","ok":true,"detail":"sent on br0,wlan0-vxd"}
```

失败时：

```json
{"op":"wol_result","id":"<uuid>","ok":false,"error":"mac not allowed"}
```

- `id` 原样回传，Worker 据此匹配挂起的 `/api/wake` 请求；8 秒内无回执按超时（504）处理。
- 设备端必须再次校验 MAC 白名单，不能只依赖 Worker 端。

## 4. 设备端 WOL 发送约定

1. 将 MAC 规范化为 6 字节（小写 hex、可带 `:` 或 `-`）。
2. 构造魔术包：6 字节 `0xFF` + 目标 MAC 重复 16 次 = 102 字节。
3. 依次向以下接口发送 UDP 端口 9（可同时发端口 7 增强兼容）：
   - `br0` 的广播地址（AP 热点 + USB 网卡所在局域网）
   - `wlan0-vxd` 的广播地址（STA 连上级路由器，目标 PC 接在同一路由器）
   - 必要时加 `255.255.255.255` 受限广播
4. 每个接口重复发送 3 次，间隔约 50 ms；全部发送成功回 `ok:true`，否则回 `ok:false` 与原因。
5. 回执只表示“魔术包已发出”，不代表目标 PC 已开机。

## 5. 管理端 API（浏览器 / 脚本）

| 请求 | 鉴权 | 说明 |
|---|---|---|
| `GET /` | 无 | 登录页 / 控制台（内嵌 HTML） |
| `POST /api/login` `{"password":"..."}` | 无 | 成功 200 + Set-Cookie `msid`；401 密码错；429 锁定；503 未配置密码 |
| `POST /api/logout` | Cookie | 清除会话 |
| `GET /api/status` | Cookie 或 Bearer `ADMIN_TOKEN` | `{"ok":true,"device_online":bool,"connections":n,"last_seen_ms":...}` |
| `POST /api/wake` `{"mac":"AA:BB:CC:DD:EE:FF"}` | Cookie（需同源 Origin 或 `X-Requested-With: msvd`）或 Bearer `ADMIN_TOKEN` | 200 已发送 / 400 / 401 / 403 / 413 / 429 / 502 / 503 / 504 |
| `GET /status`、`POST /wake` | 同上（不带 `/api` 前缀的别名） | 兼容脚本调用 |

返回码：400 参数错误、401 未鉴权、403 MAC 白名单外或 CSRF、405 方法不允许、413 请求体超过 2048 字节、429 超频、502 设备执行失败或断开、503 设备离线、504 设备超时。
