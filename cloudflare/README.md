# Cloudflare Worker + Durable Object 中继（远程唤醒局域网 PC）

没有公网 IP 时，用 Cloudflare 做公网入口：随身 WiFi 主动出站连 Cloudflare；
你在手机/电脑浏览器打开 Worker 地址，登录后即可发送唤醒指令。

**Pages 不能直接跑 Durable Object 中继**（Pages Functions 不能定义 DO 类），所以用 Workers。
免费计划可用：DO 用 SQLite 后端；空闲 WebSocket Hibernation 不计时长；每天 10 万请求、13,000 GB-s。

## 文件

- `worker.js`：Worker 入口 + `Relay` Durable Object + 内嵌前端页面（约 26 KB，无外部依赖）
- `wrangler.toml`：`RELAY` 绑定（`new_sqlite_classes`，免费计划可用）、`ALLOWED_MACS`
- `test-local.mjs`：本地逻辑测试（Node 内置模块，无需安装依赖）：`node test-local.mjs`
- `test-remote.mjs`：部署后对真实 Worker 的端到端测试（零第三方依赖，自带最小 WebSocket 客户端）
- `package.json`：npm scripts

## 浏览器前端

访问 `https://<worker域名>/`：

- 未登录显示登录页（密码输入框，回车/按钮提交 `POST /api/login`）；
- 登录成功（HttpOnly Cookie）显示控制台：设备在线状态（绿/红点，每 15 秒刷新）、目标 MAC 输入框（格式校验、记住上次输入）、发送唤醒按钮、结果提示、刷新状态、退出登录；
- 页面完全内联（CSS/JS 都在 worker.js 里），不加载任何外部脚本/字体/图片，CSP 为 `default-src 'none'`；
- 发送唤醒时显示“最多等待 8 秒”，成功提示“已发送唤醒魔术包”，并明确说明不代表电脑一定开机；
- 响应头带 `X-Frame-Options: DENY`、`X-Content-Type-Options: nosniff`、`Referrer-Policy: no-referrer`。

## 鉴权

### 管理端（浏览器/人）

- 密码不存明文：`ADMIN_PASSWORD_HASH = SHA-256(ADMIN_PASSWORD_SALT + ":" + 密码)`（hex），与 `ADMIN_PASSWORD_SALT` 一起放 Secret；或直接配 `ADMIN_PASSWORD`（Secret）。两者都没配时 `/api/login` 返回 503，页面提示先配置。
- `POST /api/login` JSON `{"password":"..."}`：通过后下发
  `msid=<payload>.<sig>; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=43200`
  其中 payload 含过期时间（12 小时）与随机 nonce，sig 为 HMAC-SHA256（密钥 `SESSION_SECRET`，未设则从密码哈希派生）。
- 登录不做失败锁定：密码错误统一返回 401，不会因之前失败次数而拒绝正确密码（防止误操作把自己锁在外面）。
- 会话 Cookie 只能读状态（GET）；写操作（`/api/wake`）额外校验同源 `Origin` 或自定义头 `X-Requested-With: msvd`，防 CSRF。
- `POST /api/logout` 清 Cookie。
- 兼容脚本访问：`Authorization: Bearer <ADMIN_TOKEN>`（Secret）可直接调 `/wake`、`/status`，不需要 Origin 头；不配置 `ADMIN_TOKEN` 则只能用浏览器登录。

### 设备端

- `GET /device`（WebSocket Upgrade）+ `Authorization: Bearer <DEVICE_TOKEN>`；与管理员凭证完全分离，设备令牌不能调管理 API。
- 设备令牌只从 `Authorization` 头读取，不进 URL/日志；比较前先 SHA-256 再逐字节异或（恒定时间）。
- 可选 mTLS（需要托管在 Cloudflare 的域名）：启用 hostname mTLS 后，Worker 可校验 `request.cf.tlsClientAuth.certVerified === "SUCCESS"`、`certRevoked !== "1"` 并 pin `certFingerprintSHA256`；当前代码默认用 Bearer，mTLS 开关可后续加。

## 协议

设备连接：`GET wss://<worker>/device`，`Authorization: Bearer <DEVICE_TOKEN>`。
设备收到：`{"op":"wol","id":"<uuid>","mac":"aa:bb:cc:dd:ee:ff"}`，回：`{"op":"wol_result","id":"<uuid>","ok":true,"detail":"..."}`。
保活：设备每 30~45 秒发 **WebSocket 协议层 ping 帧**（opcode 0x9）；Cloudflare 自动回 pong，不唤醒 DO、不计费。不要用应用层 JSON ping。

浏览器 API：
- `POST /api/login` `{"password":"..."}` → 200 + Set-Cookie；401 密码错；503 未配置密码
- `POST /api/logout`
- `GET /api/status` → `{"ok":true,"device_online":bool,"connections":n,"last_seen_ms":...}`
- `POST /api/wake` `{"mac":"AA:BB:CC:DD:EE:FF"}`（需 `X-Requested-With: msvd` 或同源 Origin）→ 200/400/401/403/413/429/502/503/504

> **通过 GitHub 集成部署（Cloudflare Workers Builds）**：仓库根目录已有 `wrangler.toml`（`main = "cloudflare/worker.js"`），构建命令保持默认 `npx wrangler deploy` 即可，不要设置输出目录。运行时 Secret 请部署后在 Worker 的 Settings → Variables and Secrets 里添加，再重新部署一次。

## 纯网页 UI 部署（不用 wrangler / CLI）

> `worker.js` 是单文件、无 import、无外部依赖，可直接粘贴进 Cloudflare 仪表盘在线编辑器。
> 关键点：代码里用到了 Durable Object 绑定 `env.RELAY`（类名 `Relay`），**必须**在 Worker 的 Settings → Bindings 里手动添加这个绑定，否则访问会返回 500 并提示缺少 RELAY 绑定。

### 1. 创建 Worker

1. 登录 https://dash.cloudflare.com ，左侧 **Workers & Pages**（计算 → Workers 和 Pages）→ **创建 Create** → **创建 Worker / Create Worker**。
2. 给 Worker 起个名字（如 `wifi-mini-server-relay`），先点 **部署 Deploy**（用默认模板即可，部署后马上替换代码）。
3. 进入该 Worker → 右上角 **编辑代码 / Edit code**（Quick Edit 在线编辑器）→ 全选删除默认模板 → 粘贴 [worker.js](<C:/Users/26291/Desktop/wifi/wifi-mini-server/cloudflare/worker.js>) 全文 → **部署 Deploy**。

### 2. 添加 Durable Object 绑定（必须）

1. 在该 Worker 页面 → **设置 Settings** → **绑定 Bindings** → **添加 Add**。
2. 选择绑定类型 **Durable Object**。
3. 填写：
   - **变量名 Variable name**：`RELAY`（必须完全一致，大小写敏感）
   - **Durable Object 类名 Class name**：`Relay`（必须与 worker.js 里 `export class Relay` 一致）
4. 保存/部署。

说明：
- 若 UI 的 Durable Object 绑定让你选择“新建命名空间”，命名空间名称随意（如 `wifi-mini-server-relay`），关键是变量名 `RELAY` 与类名 `Relay`。
- 免费计划只能用 **SQLite 存储后端** 的 Durable Object；Cloudflare 控制台新创建的 DO 命名空间默认就是 SQLite 后端。若界面里出现存储后端选项，选 SQLite（不要选 KV）。
- 若你的账号 UI 版本里 Durable Object 绑定必须选一个已存在的命名空间，先在左侧 **Workers & Pages → Durable Objects** 页面创建一个命名空间，再回到 Worker → Settings → Bindings 添加绑定并选中它。
- 如果部署后访问页面显示 `RELAY Durable Object binding missing`，说明绑定没加成功或变量名/类名拼写不一致，回到 Bindings 检查。

### 3. 添加密码与密钥（Variables and Secrets）

在该 Worker → **设置 Settings** → **变量和机密 Variables and Secrets** → **添加 Add**，逐项添加（类型选 **Secret / 机密**，值只显示一次）：

| 变量名 | 类型 | 值 |
|---|---|---|
| `DEVICE_TOKEN` | Secret | 随机 32 字节 hex，例如在浏览器控制台 `crypto.getRandomValues(new Uint8Array(32)).reduce((s,b)=>s+b.toString(16).padStart(2,'0'),'')` |
| `ADMIN_PASSWORD_SALT` | Secret | 随机 16 字节 hex（同上方法，长度 16） |
| `ADMIN_PASSWORD_HASH` | Secret | `SHA-256(盐 + ":" + 你的密码)` 的 hex。可在浏览器控制台算：`crypto.subtle.digest('SHA-256', new TextEncoder().encode(SALT + ':' + '你的密码')).then(b=>console.log([...new Uint8Array(b)].map(x=>x.toString(16).padStart(2,'0')).join('')))` |
| `ADMIN_TOKEN` | Secret，可选 | 给脚本/curl 用的 Bearer 令牌，不用脚本可省略 |
| `SESSION_SECRET` | Secret，可选 | 会话 Cookie 的 HMAC 密钥；省略时自动从 `ADMIN_PASSWORD_HASH` 派生 |
| `ALLOWED_MACS` | Text，可选 | 允许唤醒的 MAC 白名单，逗号分隔，如 `AA:BB:CC:DD:EE:FF` |

> 不想算哈希也可以：只加一个 Secret `ADMIN_PASSWORD`（值=你的强密码），不设 `ADMIN_PASSWORD_HASH/SALT`，代码会自动用明文比较（仍走恒定时间比较）。推荐用哈希方式。
> 添加/修改变量后需要点一次 **部署 Deploy** 才生效。

### 4. 访问与验证

- 部署后地址形如 `https://wifi-mini-server-relay.<你的子域>.workers.dev/`，浏览器打开应看到“远程唤醒”登录页。
- 输入密码登录 → 看到在线状态与 MAC 输入框。此时设备还没连上，状态为离线；等设备端 WSS 客户端上线后变绿。
- 登录后可按 F12 看网络：`POST /api/login` 200，响应头 `Set-Cookie: msid=...; HttpOnly; Secure; SameSite=Strict`；`GET /api/status` 200。
- 本地也可以用 `test-remote.mjs` 对真实部署做自动化验证（需 Node，不必安装依赖）：`node test-remote.mjs --url https://... --admin-password '...' --device-token ...`。

### 5. 常见问题

- **页面提示“Worker 尚未配置管理密码”**：Variables and Secrets 里没加 `ADMIN_PASSWORD` 或 `ADMIN_PASSWORD_HASH+SALT`，或加了没重新部署。
- **500 RELAY binding missing**：没加 Durable Object 绑定，或变量名不是 `RELAY` / 类名不是 `Relay`。
- **部署时报 Durable Object 类相关错误**：确认绑定里类名填的是 `Relay`（与代码 `export class Relay` 完全一致），且用的是 SQLite 后端。
- **想绑自定义域**：Worker → 设置 → 域和路由（Domains & Routes）→ 添加自定义域（域名需托管在 Cloudflare）。workers.dev 在国内可能不稳定。
- **wrangler.toml 不用管**：那是给 CLI 部署用的参考配置，网页 UI 部署不需要它；UI 里的绑定与变量以面板设置为准。

## 部署（CLI / wrangler，可选）

```bash
cd wifi-mini-server/cloudflare
npm i -g wrangler
wrangler login

# 生成密钥
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"   # DEVICE_TOKEN
node -e "console.log(require('crypto').randomBytes(16).toString('hex'))"   # ADMIN_PASSWORD_SALT
# 计算密码哈希：SHA-256(salt + ':' + 密码)
node -e "const c=require('crypto');const salt=process.argv[1],pw=process.argv[2];console.log(c.createHash('sha256').update(salt+':'+pw).digest('hex'))" <SALT> <你的强密码>

wrangler secret put DEVICE_TOKEN
wrangler secret put ADMIN_PASSWORD_SALT
wrangler secret put ADMIN_PASSWORD_HASH
# 可选：wrangler secret put SESSION_SECRET；wrangler secret put ADMIN_TOKEN
# 可选：编辑 wrangler.toml 的 ALLOWED_MACS
wrangler deploy
```

部署后浏览器打开 `https://wifi-mini-server-relay.<子域>.workers.dev/`，输入密码即可看到控制台。
国内访问 workers.dev 不稳时，在 Cloudflare 控制台给 Worker 绑自定义域。

## 测试

```bash
cd wifi-mini-server/cloudflare
node test-local.mjs      # 46 项，全部通过
node test-remote.mjs --url https://<worker域名> --admin-password '<密码>' --device-token <DEVICE_TOKEN> [--mac AA:BB:CC:DD:EE:FF]
```

`test-remote.mjs` 22 项覆盖：页面可访问/含密码框/无外部资源/防点击劫持、未登录 401、错误密码 401、正确密码 200 且 Cookie 带 HttpOnly+Secure+SameSite=Strict、Cookie 访问 status、CSRF 403（无头/跨源）、设备 WS 握手、协议层 ping/pong、同源唤醒 200、设备失败 502、超时 504、断开后 503、登出清 Cookie。


### 长连接保持 / 重连 / 值传递测试

```bash
node hold-test.mjs <ADMIN_PASSWORD> <DEVICE_TOKEN> 120 15
```

模拟设备 WSS 长连接保持 120 秒（每 15 秒发协议层 ping，期间不调用管理 API，让 DO 休眠），然后依次验证：

1. 保持期间 N 次 ping 全部收到 pong 且载荷原样返回，连接未被服务端关闭，`/api/status` 仍在线；
2. `/api/wake` 下发 `op=wol` 的 `mac` 值设备完整收到，设备回传的 `detail` 原样到达 Worker；
3. 直接销毁 TCP 模拟断网 → `/api/status` 变离线、`/api/wake` 返回 503；
4. 重新建立 WSS → 状态恢复在线、ping/pong 正常、再次唤醒成功（带横线大写 MAC 规范化为小写冒号）；
5. 新连接顶替旧连接：旧连接收到 close 4000 `replaced`，只剩 1 个连接，新连接可正常收发；
6. 空闲 30 秒仅发协议 ping 后再唤醒一次，仍能收到并 200；
7. 正常关闭后设备离线，登出 200。

## 资源占用

| 方案 | Cloudflare 侧 | 设备侧 |
|---|---|---|
| **DO + WebSocket Hibernation（当前）** | 空闲休眠不计时长；协议 ping 免费不唤醒；建连 1 次请求；每次唤醒约 2~3 次请求当量；无出站 fetch | 一条常驻 TLS 连接，每 30~45 秒 2 字节 ping；CPU/流量几乎为零 |
| DO + 流式 HTTP（XHTTP 风格） | DO 整条连接常驻：128 MB × 86400 s ≈ 11,059 GB-s/天，接近免费 13,000 GB-s/天上限 | 同样常驻，还要分帧合包，更复杂 |
| 普通 Worker 轮询 | 每 2 秒一次 = 43,200 次/天，占免费额度近一半；KV 免费写入不够 | 每 2 秒唤醒 CPU/射频，功耗高 |

前端页面只在打开/刷新/操作时请求；在线状态每 15 秒轮询一次（仅登录后，每次 1 个 Worker 请求，不经过 DO，不计 DO 费用）。
