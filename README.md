# wifi-mini-server

把中兴微 ZX297520V3 平台的 4G 随身 WiFi（F31 Pro / MF922 等）改造成**微型服务器**：关闭移动网络以省电，保留 WiFi 与 USB 网卡，通过 Cloudflare 免费套餐实现**浏览器远程唤醒局域网电脑（Wake-on-LAN）**。

> 当前状态：**Cloudflare 端（Worker + Durable Object + 内嵌前端）已完成并通过本地测试**；设备端固件/守护进程尚在开发中（见[路线图](#路线图)）。

## 架构

```
手机/电脑浏览器
   │ HTTPS  （密码登录 → HttpOnly 会话 Cookie）
   ▼
Cloudflare Worker  ──►  Durable Object `Relay`（Hibernation WebSocket）
   │  WSS（设备主动出站，Bearer DEVICE_TOKEN）        │
   ▼                                                  │ POST /api/wake {mac}
随身 WiFi（设备端 msvd + WSS 客户端）                  ▼
   │  UDP 魔术包（br0 / wlan0-vxd 广播）
   ▼
局域网目标电脑（有线网卡，已开启 Wake-on-LAN）
```

- **无公网 IP 也能用**：设备作为客户端主动连接 Cloudflare，不需要端口映射/DDNS。
- **Cloudflare 免费计划即可**：Durable Object 使用 SQLite 后端 + Hibernation；空闲 WebSocket 不计时长，协议层 ping 不唤醒 DO、不计费。
- **公网只暴露最小接口**：`/api/login`、`/api/logout`、`/api/status`、`/api/wake` 与设备 `/device`；shell、WiFi 配置、ADB 开关等管理功能只留在局域网内的设备端 msvd，不经过公网。

## 目录结构

```text
wifi-mini-server/
├── cloudflare/                  # 已可用：Cloudflare Worker 中继
│   ├── worker.js                # 单文件：Worker 入口 + Relay DO + 内嵌登录/控制台页面
│   ├── wrangler.toml            # DO 绑定、SQLite 迁移（CLI 部署用）
│   ├── package.json
│   ├── README.md                # 协议、鉴权、网页 UI 部署、wrangler 部署、测试说明
│   ├── test-local.mjs           # 本地逻辑测试（46 项，零依赖）
│   └── test-remote.mjs          # 部署后端到端测试（22 项，零依赖，自带最小 WS 客户端）
├── src/                         # 进行中：设备端（ARMv7 静态 C）
│   ├── msvd.c                   # 设备端 HTTP 服务草稿：登录鉴权、状态、Shell、ADB/WiFi 开关
│   └── web_assets.h             # 设备端前端占位（待替换为真正页面）
├── scripts/                     # 预留：设备端部署/交叉编译脚本
├── docs/
│   └── protocol.md              # 设备 ↔ Worker 协议与 WOL 约定
└── .github/workflows/test.yml   # CI：运行 Worker 本地测试
```

## 快速开始（Cloudflare 端）

**方式一：网页 UI 部署**（不用装工具）——见 [cloudflare/README.md](cloudflare/README.md) 的“纯网页 UI 部署”一节：创建 Worker → 粘贴 `worker.js` → Settings → Bindings 添加 Durable Object 绑定（变量名 `RELAY`、类名 `Relay`）→ Variables and Secrets 添加 `DEVICE_TOKEN`、`ADMIN_PASSWORD_SALT`、`ADMIN_PASSWORD_HASH` → Deploy。

**方式二：wrangler 部署**

```bash
cd cloudflare
npm install -g wrangler
wrangler login
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"   # DEVICE_TOKEN
node -e "console.log(require('crypto').randomBytes(16).toString('hex'))"   # ADMIN_PASSWORD_SALT
node -e "const c=require('crypto');const s=process.argv[1],p=process.argv[2];console.log(c.createHash('sha256').update(s+':'+p).digest('hex'))" SALT 你的强密码   # ADMIN_PASSWORD_HASH
wrangler secret put DEVICE_TOKEN
wrangler secret put ADMIN_PASSWORD_SALT
wrangler secret put ADMIN_PASSWORD_HASH
wrangler deploy
```

部署后浏览器打开 `https://wifi-mini-server-relay.<子域>.workers.dev/`，输入密码进入控制台即可发送唤醒指令（设备端上线后状态会变为在线）。

**方式三：GitHub 集成自动部署（Cloudflare Workers Builds）**

Cloudflare 控制台 → Workers & Pages → 创建 → 连接到 Git → 选择 `ZK-Ely/wifi-mini-server`：
- 根目录保持仓库根（**不要**改成 `cloudflare/`）；仓库根目录的 `wrangler.toml` 已把入口指向 `cloudflare/worker.js`，并声明了 `RELAY` Durable Object 绑定与 SQLite 迁移。
- 构建命令默认 `npx wrangler deploy` 即可，无需填写构建输出目录。
- **运行时密钥**（`DEVICE_TOKEN`、`ADMIN_PASSWORD_SALT`、`ADMIN_PASSWORD_HASH` 等）不要只填在构建变量里：首次部署成功后，到 Worker → Settings → Variables and Secrets 添加为 Secret，然后重新 Deploy（或直接在面板里点部署/重新运行构建）。

## 测试

```bash
cd cloudflare
node test-local.mjs      # 本地逻辑测试，46 项全部通过
# 部署后（需真实 Worker 地址、管理密码、DEVICE_TOKEN）：
node test-remote.mjs --url https://<worker域名> --admin-password '<密码>' --device-token <DEVICE_TOKEN> --mac AA:BB:CC:DD:EE:FF
```

## 安全设计要点

- **设备通道**：`DEVICE_TOKEN`（随机 32 字节）Bearer 鉴权，只用于 `/device`；与管理员凭证完全分离。
- **管理端**：密码只存加盐 SHA-256 哈希；登录后下发 HMAC-SHA256 签名、12 小时过期的 `HttpOnly; Secure; SameSite=Strict` Cookie；不做失败锁定（密码错误统一返回 401，不影响随后正确密码登录）；Cookie 写操作校验同源 Origin / 自定义头防 CSRF。
- **最小暴露**：公网 Worker 不含任何出站 `fetch`，只做状态查询与唤醒指令转发；`/wake` 限制 2048 字节、可选 MAC 白名单、每分钟 30 次。
- **资源占用**：空闲时 DO 休眠不计时长，设备每 30~45 秒仅发 2 字节 WebSocket 协议层 ping。

## 路线图

- [x] Cloudflare Worker + Durable Object 中继（Hibernation WebSocket）
- [x] 内嵌浏览器前端（登录页 + 控制台）与密码鉴权
- [x] 本地逻辑测试 46 项、本地模拟器端到端 22 项
- [ ] 设备端 WSS 客户端 + WOL 魔术包发送（`/device` 协议见 [docs/protocol.md](docs/protocol.md)）
- [ ] 设备端 msvd 完善：内嵌前端页面、交叉编译（ARMv7 静态）、ADB 开关、WiFi STA/AP/桥接
- [ ] 关闭移动网络/基带省电策略、开机自启（`/etc/rc` 或 nv `path_sh` 钩子）
- [ ] 实机测试与部署脚本

## 许可

[MIT](LICENSE)
