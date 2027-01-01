# drivecat-115-relay

DriveCat **115 在线秒传分享**（协议 **dc115-v1**）的 Relay 服务与浏览器端客户端。

分享方用 DriveCat 的「115 秒传」插件（在 [drivecat-official-plugins](https://github.com/Bespertrijun/drivecat-official-plugins) 里）把 115 里的文件 / 目录生成加密分享链接；接收方用自己的 115 账号秒传保存——可以在 DriveCat 插件里导入，也可以不装 DriveCat，用本仓库的油猴脚本直接在 115 网页版导入。全程不传输文件内容、不走 115 官方分享。

Relay 只做三件事：保存分享方在本地加密后的清单密文；在接收方与在线分享方之间转发区间校验（challenge）；提供浏览器预览页。它接触不到任何 115 凭证、文件内容或解密密钥。协议细节以 [PROTOCOL.md](PROTOCOL.md) 为准。

## 组成

| 部分 | 位置 | 说明 |
|---|---|---|
| Relay 服务 | `cmd/`、`internal/` | Go 实现，单个静态二进制，见下文「自建 Relay」 |
| 预览页 | `web/static/` | 随 Relay 内嵌，浏览器里解密查看分享内容 |
| 油猴脚本 | `clients/userscript/` | 在 115 网页版里导入分享，无需安装 DriveCat |
| DriveCat 插件（分享方 / 接收方） | [drivecat-official-plugins](https://github.com/Bespertrijun/drivecat-official-plugins) 的 `plugins/rapid-upload/` | 在 DriveCat 里创建分享、在线应答区间校验、导入分享 |
| 协议与测试向量 | `PROTOCOL.md`、`testdata/` | 各实现共用的规范、`vectors.json` 与 Python 参考实现 |

## 油猴脚本（115 网页版导入）

**安装**：先在浏览器里安装 [Tampermonkey](https://www.tampermonkey.net/) 或 [Violentmonkey](https://violentmonkey.github.io/)，再打开 [安装链接](https://raw.githubusercontent.com/Bespertrijun/drivecat-115-relay/main/clients/userscript/dist/dc115-rapid.user.js)。脚本会按 `@updateURL` 自动检查更新。

**使用**：

1. 登录 115 网页版，进入要保存到的目录；
2. 点页面右下角的「秒传导入」（或扩展菜单里的「秒传导入」），粘贴分享链接后按提示操作。支持 `https://…/s/…#k=…`、`dc115://…`，以及旧格式的 `115://路径|大小|sha1` 行（每行一条）；
3. 也可以在分享预览页点「用油猴脚本存到 115」，会直接带着链接打开 115 网页版。

只有 115 上已存在的文件能秒传；分享方离线时，需要区间校验的文件要等对方上线后再试。扩展菜单的「秒传导入设置」里可以设置默认 Relay 地址（`dc115://` 链接没有 `?r=` 时使用）和文件间隔。

## 自建 Relay

分享方需要在 DriveCat 插件设置里填一个 Relay 地址，接收方的链接里也带着它。可以按下面的方式自己部署。

### 快速开始

需要 Go 1.25+。

```bash
go run ./cmd/relay
# 自定义端口与数据库位置
LISTEN_ADDR=127.0.0.1:9000 DB_PATH=/var/lib/relay/relay.db go run ./cmd/relay
```

启动后：

- `GET http://localhost:8080/healthz` → `{"status":"ok","online_connections":0}`
- 浏览器打开 `http://localhost:8080/s/{share_id}#k={key}` 查看分享

编译：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o relay ./cmd/relay
```

日志为 JSON（`log/slog`），输出到 stdout。收到 `SIGINT` / `SIGTERM` 后优雅停机：停止接受新请求，关闭所有应答者 WebSocket（关闭码 1001，等待中的 challenge 立即返回 504），等待进行中的 HTTP 请求结束（最长 20 秒）。

### Docker

```bash
docker build -t drivecat-115-relay .
docker run -d --name relay -p 127.0.0.1:8080:8080 -v relay-data:/data \
  -e TRUST_PROXY_HEADER=X-Real-IP drivecat-115-relay
```

镜像基于 `scratch`，只含一个静态二进制；以 UID 65532 运行，数据库在卷 `/data`。镜像自带 `HEALTHCHECK`（`/relay -healthcheck` 请求本机 `/healthz`）。端口只绑定本机，再由反向代理对外提供 HTTPS（见「部署说明」）；不要在 Relay 可被直接访问时信任 `TRUST_PROXY_HEADER`。

### 用 Docker Compose 部署（含 HTTPS）

推荐方式：仓库自带 `docker-compose.example.yml` 和 `Caddyfile.example`，Relay 与 [Caddy](https://caddyserver.com/) 一起运行，Caddy 自动申请并续期 Let's Encrypt 证书，HTTP 自动跳转 HTTPS。

准备：

1. 给 Relay 准备一个域名（如 `relay.example.com`），添加 A 记录指向服务器公网 IP；没配好 IPv6 就不要加 AAAA 记录。用 Cloudflare 时先设为「仅 DNS」；
2. 放行 80 和 443 端口（80 用于申请证书），且不被其他程序占用；
3. 服务器在中国大陆时，域名需要 ICP 备案，否则 80/443 会被拦截。

部署（在仓库目录下执行）：

```bash
cp docker-compose.example.yml docker-compose.yml
cp Caddyfile.example Caddyfile             # 把 relay.example.com 改成你的域名
mkdir -p data/relay data/caddy/data data/caddy/config
chown -R 65532:65532 data/relay            # relay 以 UID 65532 运行，必须能写这个目录
docker compose up -d --build
docker compose logs -f caddy               # 出现 certificate obtained successfully 即证书就绪
curl https://relay.example.com/healthz     # {"online_connections":0,"status":"ok"}
```

`docker-compose.yml`、`Caddyfile` 与 `data/` 都已被 `.gitignore` 忽略，可以放心改。之后：

- **更新**：`git pull && docker compose up -d --build`，`data/` 里的数据库和证书不受影响；
- **备份**：`data/` 就是全部数据。备份前先 `docker compose stop relay`，备份完再 `docker compose start relay`；
- **改了 Caddyfile**：`docker compose restart caddy`。

常见问题：

| 现象 | 原因 |
|---|---|
| relay 反复重启，日志 `unable to open database file (14)` | `data/relay` 不属于 UID 65532，执行上面的 `chown` 后 `docker compose restart relay` |
| Caddy 日志 `lookup relay ... no such host`，访问返回 502 | relay 容器没起来，先看 `docker compose logs relay` |
| 证书一直申请失败 | 域名解析未生效、80 端口没放行，或大陆服务器未备案 |
| Caddy 启动失败，日志里有 `is a directory` | 启动前没创建 `Caddyfile`，Docker 自动建了同名目录：`docker compose down`，删掉该目录，复制示例后重新启动 |

上线后日志里很快会出现大量 `/.env`、`/.git/HEAD`、`/wp-admin/…` 之类的请求，这是扫描器（新证书会公开记录在证书透明度日志里），Relay 一律返回 404，无需处理。

### 配置（环境变量）

| 变量 | 默认值 | 说明 |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | 监听地址 |
| `DB_PATH` | `./data/relay.db` | SQLite 文件路径，目录不存在会自动创建（Docker 镜像内为 `/data/relay.db`） |
| `MAX_MANIFEST_BYTES` | `2097152` | 清单密文解码后的上限（字节）。`POST /v1/shares` 请求体上限为 3 MiB，此值调大时自动放宽 |
| `MAX_RANGE_BYTES` | `1048576` | challenge 区间最大长度 `end - start + 1` |
| `CHALLENGE_TIMEOUT_SEC` | `28` | 等待应答者回复的最长时间 |
| `DEAD_SHARE_TTL_DAYS` | `30` | 长期分享在无活动多少天后被清理 |
| `RATE_CREATE_PER_HOUR` | `30` | 每个 IP 每小时可调用 `POST /v1/shares` 的次数（含失败请求） |
| `RATE_API_PER_SEC` | `15` | 其余 `/v1/*` 请求的每 IP 令牌桶速率（可为小数） |
| `RATE_API_BURST` | `30` | 令牌桶容量 |
| `MAX_WS_PER_IP` | `5` | 每个 IP 的 WebSocket 并发连接数 |
| `AUTH_FAIL_PER_HOUR` | `10` | 同一 (share_id, IP) 每小时 `invalid_auth_token` 次数上限，达到后该 IP 对该分享的鉴权请求一律 `429 too_many_attempts`，直到窗口滑出 |
| `TRUST_PROXY_HEADER` | 空 | 反向代理传递客户端 IP 的请求头，如 `X-Real-IP`、`CF-Connecting-IP`。为空时使用 TCP 对端地址 |
| `LOG_LEVEL` | `info` | `debug` / `info` / `warn` / `error` |

数值必须为正整数（`RATE_API_PER_SEC` 可为正小数），非法值会让程序启动失败并打印原因。

### 部署说明

**必须使用 HTTPS。** 预览页依赖 WebCrypto（`crypto.subtle`），浏览器只在安全上下文（HTTPS 或 `localhost`）里提供它；通过 `http://局域网IP` 打开预览页会提示"浏览器不支持"。分享链接的 origin 就是 Relay 地址，请用对外的 HTTPS 域名生成链接。

Relay 本身不做 TLS，请放在反向代理之后，并：

- 转发 WebSocket 升级（`/v1/ws`）；
- 代理读超时大于 60 秒（Relay 每 30 秒发一次 Ping，challenge 最长等待 28 秒）；
- 设置 `TRUST_PROXY_HEADER`，否则所有请求都会被当作来自代理的 IP 而共享限流额度。只有在 Relay 无法被绕过代理直接访问时才可信任该请求头。

nginx 示例：

```nginx
server {
    listen 443 ssl http2;
    server_name relay.example.com;
    # ssl_certificate ...;

    client_max_body_size 4m;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection $connection_upgrade;
        proxy_read_timeout 120s;
        proxy_send_timeout 120s;
    }
}
# http {} 中：
# map $http_upgrade $connection_upgrade { default upgrade; '' close; }
```

Caddy 示例（自动 HTTPS，WebSocket 无需额外配置；装在宿主机上时使用。用上面的 Compose 示例时 Caddy 已包含在内，配置见 `Caddyfile.example`）：

```
relay.example.com {
    reverse_proxy 127.0.0.1:8080 {
        header_up X-Real-IP {remote_host}
    }
}
```

使用 Cloudflare 时设置 `TRUST_PROXY_HEADER=CF-Connecting-IP`。设置为 `X-Forwarded-For` 时取最右侧的地址（即最近一层可信代理追加的那个）。IPv6 客户端按 /64 前缀计入限流。

### 接口一览

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/v1/shares` | 创建分享（§4.1） |
| `DELETE` | `/v1/shares/{share_id}` | 撤销分享，需 `X-Owner-Secret`（§4.2） |
| `GET` | `/v1/shares/{share_id}/meta` | 元信息，无需鉴权（§4.3） |
| `GET` | `/v1/shares/{share_id}` | 拉取清单密文，需 `X-Auth-Token`（§4.4） |
| `POST` | `/v1/shares/{share_id}/challenge` | 区间校验，需 `X-Auth-Token`（§4.5） |
| `GET` | `/v1/ws` | 应答者 WebSocket（§5） |
| `GET` | `/s/{share_id}` | 浏览器预览页（§7） |
| `GET` | `/healthz` | 健康检查（同时检查数据库） |

`/v1/*` 与 `/healthz` 均返回 `Access-Control-Allow-Origin: *`；预检请求 `OPTIONS` 直接返回 204。

### 实现细节与约定

以下是 PROTOCOL.md 未写明、由本实现确定的行为：

- **限流**：`OPTIONS` 预检不计入令牌桶（避免浏览器把 429 报成难以排查的 CORS 错误）；`/v1/ws` 握手计入令牌桶；`POST /v1/shares` 只受每小时次数限制，且无效请求也计数。被限流和被锁定的 429 响应带 `Retry-After` 头。
- **鉴权失败计数**：缺少 `X-Auth-Token` 也算一次失败。`GET /v1/shares/{id}` 与 challenge 共用同一计数。
- **在线即活跃**：每次清理前，先把当前有应答者在线的分享的 `last_active_at` 刷新为当前时间，因此长期保持连接、但 30 天内没有重新认领的分享不会在在线状态下被当作死分享清理。
- **认领上限**：一条连接认领超过 1000 个分享时，多出的部分以 `{"reason": "too_many_shares"}` 拒绝（协议只定义了 `not_found_or_expired`）。客户端遇到未知 `reason` 不应删除本地分享。另外注意 64 KiB 的单帧上限：每条认领约 90 字节，单帧最多约 700 条，1000 个分享需要拆成多个 `register` 帧发送（建议每帧不超过 500 条）。
- **认领时数据库出错**：不会回复 `rejected`（以免客户端误删分享），而是以关闭码 1011 断开，让客户端按退避策略重连并重新认领。
- **无效帧**：非 JSON、缺少 `type`、未知 `type`、二进制帧、字段类型错误等都会被忽略（debug 日志），不会断开连接。超过 64 KiB 的帧按 WebSocket 规范以 1009 断开。
- **应答方发送队列满**（256 帧未写出）时，challenge 返回 `429 provider_busy`。
- **challenge 错误分类**：缺字段、类型不对（如 `start` 为字符串或小数）、`item_id` 不是 1~32 个字符、`mac` 不是 64 位小写十六进制 → `400 invalid_request`；`start < 0`、`end < start`、区间超过 `MAX_RANGE_BYTES` → `400 invalid_range`。Relay 不校验 `ts`。应答方的 `message` 截断到 200 字符后透传给接收方。
- **过期分享**：`expire_at <= now` 的分享在被清理前对所有接口都表现为不存在（包括 `DELETE`）。
- 其他错误码：未知路径 `404 not_found`，方法不对 `405 method_not_allowed`，内部错误 `500 internal_error`。

### 日志与隐私

日志只记录方法、路径、状态码、耗时、客户端 IP、share_id 及计数类信息，**从不记录**请求头、请求体、查询串，因此不会出现 `encrypted_manifest`、`auth_token`、`owner_secret`、`mac` 的内容（有测试覆盖）。数据库只保存 `SHA-256(owner_secret)`。

### 预览页

位于 `web/static/`，随二进制内嵌：

- `index.html` / `style.css` / `app.mjs`：页面与 DOM 逻辑，无内联脚本和样式，不加载任何外部资源（CSP：`default-src 'self'` 等）。清单内容只通过 `textContent` 写入页面。
- `dc115.mjs`：协议逻辑（链接解析、HKDF 派生、AES-GCM 解密、gzip 解压、§3.1 清单校验、challenge MAC），不依赖 DOM，可在 Node 22 中直接测试，也可供其他浏览器端实现复用。
  - 提取码只去掉首尾 6 个 ASCII 空白（`\t\n\v\f\r` 和空格，见 PROTOCOL.md §2）；不能用 JS `String.prototype.trim()` 或 Python 默认的 `str.strip()`，它们会多去掉全角空格等字符，导致派生出不同的密钥。
  - 解压后的清单超过 16 MiB 会在解压过程中被拒绝（防 gzip 炸弹）；路径深度 / 长度、`empty_dirs` 数量按 §3.1 的上限校验。

"用油猴脚本存到 115"按钮打开 `https://115.com/#dc115=<encodeURIComponent(完整分享链接)>`，链接位于 fragment，不会发送给 115。油猴脚本会在 `document-start` 立即擦除地址栏中的 `#dc115=` / `#dc115g=`；若此时尚未登录 115 或停留在官网入口页（「进入115生活」），会在左下角显示非阻塞提示并将交接内容写入油猴扩展隔离存储（`GM_setValue`）以便登录/跳转后自动恢复：恢复有效期 10 分钟、页面存活期间尽力到期清理并尽力一次性消费（若脚本管理器缺失 `GM_deleteValue` 则回退写为 `null`，浏览器关闭期间的残留记录会在下次打开 `115.com` 读取时清除）；恢复后仍需用户确认 Relay 主机名才发请求。进入网盘后以右下角非阻塞可拖动悬浮窗展示，支持跟随网页目录自动同步 `cid` 与面板内目录选择。

## 开发与测试

```bash
go vet ./...
go test -race ./...                      # Go：API、Hub、限流、存储、配置
node --test web/test/*.test.mjs          # 预览页，协议模块对照 testdata/vectors.json

cd clients/userscript
node --test test/*.test.js               # 油猴脚本
node build.mjs                           # 由 src/ 生成 dist/dc115-rapid.user.js
node build.mjs --check                   # 检查 dist 是否与源码一致
```

油猴脚本修改 `src/` 后必须重新构建并一起提交 `dist/`（安装与自动更新都直接读仓库里的这个文件）；发布新版本时提高 `src/metadata.txt` 里的 `@version`，否则已安装的脚本不会更新。

Go 测试使用 `httptest` 与真实 WebSocket 客户端，时间相关逻辑（过期、清理、限流窗口）通过注入的假时钟测试。

目录结构：

```
cmd/relay/            入口：配置、优雅停机、-healthcheck
internal/config/      环境变量配置
internal/store/       SQLite（WAL）持久化与清理查询
internal/hub/         应答者连接、share_id→应答者路由（轮询）、待处理 challenge
internal/ratelimit/   令牌桶、滑动窗口、并发计数
internal/api/         HTTP 路由与中间件（CORS/限流/日志）、WebSocket、定时清理、静态页
internal/clock/       可注入时钟
web/                  内嵌预览页（static/）及其 Node 测试（test/）
clients/userscript/   油猴脚本：src/ 源码、dist/ 构建产物、test/ 测试
testdata/             跨实现测试向量与 Python 参考实现
```

## 许可证

[Apache License 2.0](LICENSE)
