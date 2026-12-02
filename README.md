# Drop

自托管的“文件传输助手”：在自己的电脑、手机之间互传文字和文件，所有内容端到端加密。

A self-hosted, end-to-end encrypted "send to my other devices" app (web + PWA + CLI).

## 特点

- **端到端加密**：文字、文件名、文件内容、缩略图都在设备上用 AES-256-GCM 加密后才上传，服务器和中间的 CDN 只能看到密文
- **一个密码**：设备用密码在本地派生出登录钥匙和加密钥匙，服务器不知道密码，也解不开数据
- **实时同步**：所有设备看到同一条消息流，新消息通过 SSE 即时推送
- **大文件**：分块上传、断点续传，边下边解密，视频可以直接播放和拖动进度
- **多端**：网页（回车发送、粘贴截图、拖拽文件）、安卓 PWA（系统“分享”直接发到 Drop）、命令行（macOS / Windows / Linux）
- **设备管理**：查看所有已登录设备，单独让某一台退出
- **简单**：Go 标准库 + 原生 JS，无第三方依赖，一个 Docker 镜像

## 部署

需要 Docker，以及一个 HTTPS 反向代理（Caddy、nginx、Cloudflare Tunnel 等）。浏览器只在 HTTPS 下提供加密接口和 Service Worker。

```bash
git clone https://github.com/Mashiro-Rm202/drop.git
cd drop/deploy
mkdir -p data && chown 10001:10001 data   # Linux 下避免容器非 root 用户无写权限
docker compose up -d --build

# 创建账号，随机密码只输出这一次，请存进密码管理器
docker exec drop /drop -init
```

然后把反向代理指向 `127.0.0.1:8080`，浏览器打开你的域名，输入密码即可。登录后可以在“设置”里改成自己的密码。

### 配置（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `DROP_FILE_TTL_DAYS` | `30` | 文件保留天数，`0` 为永久。单条消息可以设为“永久保留” |
| `DROP_TEXT_TTL_DAYS` | `0` | 文字保留天数，`0` 为永久 |
| `DROP_MAX_FILE_MB` | `20480` | 单个文件上限 |
| `DROP_MIN_FREE_MB` | `10240` | 磁盘剩余低于这个值时拒绝上传 |
| `DROP_CHUNK_MB` | `8` | 上传分块大小（1–90）。在 Cloudflare 后面要小于 100 |
| `DROP_TRUST_PROXY` | `loopback,private` | 允许读取反代客户端 IP 头的来源（支持 `none`、`loopback`、`private` 或逗号分隔 IP/CIDR） |
| `DROP_PROXY_HEADER` | `X-Real-IP` | 反向代理传递真实客户端 IP 的请求头（例如 `CF-Connecting-IP`） |

数据都在 `data/` 目录，备份整个目录即可。备份里只有密文。

### 忘记密码

密码无法找回，只能清空全部数据后重新创建账号：

```bash
docker compose stop drop
docker compose run --rm -T --no-deps drop -reset
docker compose up -d drop
```

## 命令行

镜像里自带各平台的命令行客户端，从你的服务器下载：

```bash
# macOS（Intel 用 darwin-amd64；Linux 用 linux-amd64 / linux-arm64）
curl -fLo /usr/local/bin/drop https://你的域名/dl/drop-darwin-arm64 && chmod +x /usr/local/bin/drop
# Windows (PowerShell)
curl.exe -fLo $HOME\drop.exe https://你的域名/dl/drop-windows-amd64.exe
```

```bash
drop login https://你的域名   # 只需一次
drop 文件1 文件2               # 发送文件
drop -t "一段文字"             # 发送文字
echo hi | drop                 # 发送管道内容
drop -c                        # 发送剪贴板
drop -p                        # 取最新一条文字并复制到剪贴板
drop -g 3                      # 下载最新 3 个文件
drop logout                    # 退出并删除本机密钥
```

## 加密设计

```
master   = PBKDF2-HMAC-SHA256(password, salt, 600000)
auth     = HKDF-SHA256(master, "drop-auth")   → 发给服务器登录，服务器只存它的 SHA-256
kek      = HKDF-SHA256(master, "drop-enc")    → 只在设备上，用来解开数据钥匙
data key = 随机 32 字节，服务器只存被 kek 加密后的版本
```

- 消息：`0x01 | 12 字节 nonce | AES-256-GCM 密文`，AAD 区分用途
- 文件：按块加密，每块独立 nonce，AAD 含块序号和总块数，不能被调换或截断
- 改密码只重新包裹数据钥匙，已有数据不用重新加密

**局限**：网页版的加密代码由服务器下发，如果服务器被完全控制，攻击者可以修改代码窃取密码。端到端加密防的是数据泄露（磁盘、备份、CDN、云厂商），不防服务器被接管后继续使用。命令行版不受此影响。服务器仍能看到文件大小、发送时间和设备名。

## 开发

```
main.go        路由与接口        account.go   账号、登录钥匙、改密码、-init/-reset
store.go       消息存储          sessions.go  已登录设备
upload.go      分块上传          hub.go       SSE 推送
auth.go        会话签名、限流    icon.go      PWA 图标
web/           页面、Service Worker、加解密（shared.js）
cmd/drop/      命令行客户端
```

需要 Go 1.24+。`go run . -init` 后 `DROP_DATA=./data go run .` 即可本地运行（本地调试可用 `http://localhost`）。

## 许可证

[MIT](LICENSE)
