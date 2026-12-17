# wifi-mini-server

把中兴微 ZX297520V3 平台的 4G 随身 WiFi（F31 Pro / MF922 等）改造成**微型服务器**：关闭移动网络以省电，保留 WiFi 与 USB 网卡，通过 Cloudflare 免费套餐实现**浏览器远程唤醒局域网电脑（Wake-on-LAN）**。

> 当前状态：**Cloudflare 端已完成并上线（wakeonlan.elysia.living）**；**设备端一整套已写好并交叉编译出 ARMv7 静态二进制**（`dist/msvd`、`dist/wss_client`），待实机部署验证。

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
├── cloudflare/                  # Cloudflare Worker 中继（已上线）
│   ├── worker.js                # 单文件：Worker + Relay DO + 内嵌前端；/device 强制 TLS1.3 + 首包 token 鉴权
│   ├── wrangler.toml            # 本地 wrangler 配置
│   ├── test-local.mjs           # 本地逻辑测试（58 项）
│   ├── test-remote.mjs          # 线上端到端测试（23 项）
│   └── hold-test.mjs            # 长连接保持/重连/值传递测试（27 项）
├── device/                      # 设备端 WSS 客户端
│   ├── wss_client.c             # mbedTLS TLS1.3 + WebSocket + 首包 auth + WOL 发送 + 重连
│   ├── mbedtls_user_config.h    # 精简 mbedTLS 配置
│   ├── ca_certs.h               # 内嵌根 CA（校验 Cloudflare 证书）
│   └── build_mbedtls.sh         # 交叉编译 mbedTLS 静态库
├── src/                         # 设备端微型服务器（msvd）
│   ├── msvd.c                   # HTTP 服务：登录、状态、Shell、ADB 开关、WiFi AP/STA/桥接、WOL、改密
│   ├── web/index.html           # 内嵌前端（登录页 + 状态/WiFi/唤醒/Shell/ADB/账户）
│   └── web_assets.h             # 由 scripts/gen_web_assets.py 从 index.html 生成
├── scripts/
│   ├── gen_web_assets.py        # html → C 头文件
│   ├── build.sh                 # 交叉编译 msvd + wss_client 到 dist/
│   ├── build_all.sh             # 一键：编译 mbedTLS + 两个程序
│   ├── global.sh                # 设备端 path_sh 开机钩子（拉起 msvd 与 wss_client）
│   ├── install.sh / uninstall.sh# 设备端安装/卸载
│   ├── wss.conf.example         # wss_client 配置模板（填 DEVICE_TOKEN）
│   └── deploy.ps1               # Windows ADB 一键部署
├── dist/                        # 构建产物（被 .gitignore 忽略）：msvd、wss_client（ARMv7 静态）
├── docs/protocol.md             # 协议与 API 文档
└── .github/workflows/test.yml   # CI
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


## 设备端（随身 WiFi 上的一整套）

### 组成

| 组件 | 作用 |
|---|---|
| `msvd`（约 710 KB，ARMv7 静态） | 设备端 HTTP 服务（端口 8080）：登录鉴权、状态面板、Shell（root）、ADB 开关、移动网络关闭、WiFi 热点配置/扫描/STA 连接/桥接、WOL 发送、修改密码；内嵌前端页面 |
| `wss_client`（约 1.0 MB，ARMv7 静态） | 主动连接 Cloudflare Worker `/device`：TLS 1.3（校验证书）、WebSocket、首包 `{"op":"auth","token":...}`、协议层 ping 保活、收到 `op=wol` 后向 `br0`/`wlan0-vxd` 发 WOL 魔术包并回执、断线重连 |
| `global.sh` + `nv path_sh` | 开机钩子：不修改只读 rootfs，由原厂脚本链以 root 拉起 msvd 与 wss_client |
| `wss.conf` | wss_client 配置：host/port/path/token/ifaces/allow_macs/ping_interval（权限 600） |

### 构建（Linux / WSL）

需要 ARM 交叉编译器 `arm-linux-gnueabi-gcc` 与 mbedTLS 3.6.x 源码：

```bash
export CC=arm-linux-gnueabi-gcc
MBEDTLS_SRC=/path/to/mbedtls-3.6.2 bash scripts/build_all.sh
# 产物: dist/msvd dist/wss_client（静态 ARMv7，已 strip）
```

### 部署（Windows，ADB）

```powershell
powershell -ExecutionPolicy Bypass -File scripts\deploy.ps1 -DeviceToken <DEVICE_TOKEN>
```

脚本会：校验 ARMv7 → 推送 `msvd`/`wss_client`/`global.sh` 到 `/mnt/userdata/msrv` → 生成 `wss.conf`（写入 token，600 权限）→ `nv set path_sh=/mnt/userdata/msrv` 等省电设置 → 重启。  
重启后浏览器访问 `http://<设备IP>:8080/`，用初始密码（`/mnt/userdata/msrv/initial_password`）登录即可看到完整控制台。

> 注意：`wss_client` 的 TLS 证书校验依赖系统时间，设备无 RTC，需要先联网做一次 SNTP 校时（例如上级 WiFi 路由器的 NTP），再启动 wss_client。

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
- [x] 设备端 WSS 客户端 + WOL 魔术包发送（`/device` 协议见 [docs/protocol.md](docs/protocol.md)）
- [x] 设备端 msvd 完善：内嵌前端页面、交叉编译（ARMv7 静态）、ADB 开关、WiFi STA/AP/桥接
- [x] 关闭移动网络/基带省电策略、开机自启（nv `path_sh` 钩子）
- [ ] 实机测试（部署脚本 `scripts/deploy.ps1` 已就绪）

## 许可

[MIT](LICENSE)
