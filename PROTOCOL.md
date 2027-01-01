# dc115-v1 协议规范

115 SHA1 在线秒传分享协议。参与方：

- **分享方 A**：持有源文件的 DriveCat 插件，主动出站以 WebSocket 连接 Relay，应答区间校验（challenge）。
- **Relay**：公网中转服务，只保存端侧加密后的清单密文，转发 challenge；不接触任何 115 凭证与文件字节。
- **接收方 B**：DriveCat 插件、115 网页油猴脚本、CLI 等，用自己的 115 账号秒传。

本文件是所有实现（Go Relay、Python 插件、浏览器预览页、油猴脚本）的唯一真相源。测试向量见 `testdata/vectors.json`，由 `testdata/gen_vectors.py` 生成，**所有实现都必须用它做字节级一致性测试**。

---

## 1. 分享链接

| 形式 | 格式 | 说明 |
|---|---|---|
| 网页短链（推荐） | `https://{relay_host}/s/{share_id}#k={key}` | Relay 地址就是链接的 origin（`scheme://host[:port]`） |
| 紧凑码 | `dc115://{share_id}#{key}` | 使用接收方配置的默认 Relay |
| 紧凑码（自建 Relay） | `dc115://{share_id}?r={relay_base_url_urlencoded}#{key}` | query 必须在 fragment 之前 |
| 旧格式（每行一条） | `115://{path}\|{size}\|{sha1}[\|{preid}]` | 无 Relay 降级模式，只能直秒或本地快路径应答 |

- `share_id`：Relay 生成的 12 位 `[A-Za-z0-9]`。
- `key`：A 本地生成的 16 字节随机数 `raw_k`，**无填充 Base64URL** 编码（恰好 22 字符）。
- `#` 之后的内容按 HTTP 规范不会发送给服务器；实现**不得**把 `key`、`enc_key`、`mac_key`、提取码发送给 Relay 或写入日志。
- 解析时去掉首尾空白；`k=` 之后、`#` 之后的 key 必须能解码为恰好 16 字节，否则视为链接不完整。
- Relay 地址（`r=` 的值 URL 解码后；网页短链取其 `scheme://host[:port]`）必须**整串**符合下面的语法，否则报 `invalid_relay`；解析结果的 scheme 转小写、去掉结尾 `/`，主机名大小写保持原样：

  ```
  relay  = ("http" | "https") "://" host [":" port] ["/"]     ; scheme 不分大小写
  host   = 1*( ALPHA | DIGIT | "-" | "." )                    ; 只限 ASCII，国际化域名请用 punycode
         | "[" 1*( HEXDIG | ":" | "." ) "]"                   ; IPv6 字面量
  port   = 1*5DIGIT                                           ; 数值 1~65535
  ```

  也就是说不得带 userinfo（`user@`）、路径、`?`（含空 query）、`#`、空白、`%`、`\`。网页短链按字面切分：第一个 `#` 之后是 fragment；其前第一个 `?` 起是 query（忽略）；剩余部分第一个 `/` 之前是 `host[:port]`，之后是路径（必须是 `/s/{share_id}`，可带结尾 `/`）。不要用会改写输入的 URL 解析器（如 Python `urlsplit` 会删掉 `\t\r\n`）。
- 本规范里的「空白」统一指 6 个 ASCII 空白字符：`\t` `\n` `\v` `\f` `\r` 和空格（U+0009–U+000D、U+0020）。

### 1.1 Relay 地址安全（防 SSRF）

接收方是服务端程序（如 DriveCat 插件）时，链接里的 Relay 地址由不可信的链接提供者决定。规则：

1. 与接收方**设置中配置的 Relay 地址**（scheme + host + port）相同的，直接使用；
2. 否则必须是 `https`，且主机名解析出的**所有** IP 都是公网地址（不得是回环、私网、链路本地、组播、保留、未指定地址；含 IPv4-mapped IPv6）；
3. 接收方 UI 应在预览中显示将要连接的 Relay 主机名。

想用局域网内的自建 Relay，请在接收方设置里配置它。浏览器端（预览页、油猴脚本）不受此限制。

---

## 2. 密钥派生

输入：`raw_k`（16 字节）、提取码 `pwd`（**只**去掉首尾的 ASCII 空白（§1），其余字符原样保留——全角空格 U+3000、NBSP U+00A0、BOM U+FEFF 等都算提取码的一部分；不做 Unicode 规范化；大小写敏感；转为 UTF-8；无提取码为空串 `""`）。

> 实现注意：JS 的 `String.prototype.trim()` 和 Python 的 `str.strip()` 默认都会去掉 Unicode 空白，**不能直接用**，必须显式指定上述 6 个字符。

```
enc_key    = HKDF-SHA256(ikm=raw_k, salt=b"dc115-salt-v1", info=b"dc115-enc-v1:" + pwd_utf8, length=32)
mac_key    = HKDF-SHA256(ikm=raw_k, salt=b"dc115-salt-v1", info=b"dc115-mac-v1:" + pwd_utf8, length=32)
auth_token = hex_lower(SHA-256(b"dc115-auth-v1:" + enc_key))        # 64 个字符
```

- Relay 只知道 `auth_token`，用它鉴权清单读取与 challenge 转发；无法由它反推 `enc_key` / `mac_key`。
- 提取码只是**弱保护**：拿到不含提取码的链接的人可以离线枚举候选 `auth_token`，只能靠 Relay 的失败次数限制（§4.6）挡住在线验证。建议提取码 ≥ 6 位。

---

## 3. 清单

### 3.1 明文

UTF-8 JSON，紧凑序列化（无多余空白），键顺序不限：

```json
{
  "v": 1,
  "title": "分享名称",
  "created_at": 1733500000,
  "items": [
    {"id": "1", "path": "Season 1/E01.mkv", "size": 4294967296, "sha1": "a1b2…(40 位小写)", "preid": ""}
  ],
  "empty_dirs": ["Season 1/Extras"]
}
```

| 字段 | 约束 |
|---|---|
| `v` | 必填，整数 `1`（`true` 等非整数不算） |
| `title` | 必填，字符串，≤ 200 个字符，可为空串 |
| `created_at` | 必填，整数，0 ~ 2^53−1（Unix 秒） |
| `items` | 必填，数组，1 ~ 100000 项（实际容量同时受 §3.2 密文 ≤ 2 MiB 与解压后明文 ≤ 16 MiB 约束） |
| `items[].id` | 必填，字符串，1 ~ 32 个字符，分享内唯一（建议 `"1"`、`"2"`…），只用于 challenge 路由 |
| `items[].path` | 必填，`/` 分隔的相对路径：非空；不以 `/` 开头或结尾；每段非空、不是 `.` / `..`；整串不含 `\x00` 与 `\`；**最多 32 段、每段 ≤ 255 个字符、整串 ≤ 1024 个字符**；同一清单内唯一 |
| `items[].size` | 必填，整数，0 ~ 2^53−1（JS 安全整数上限）；`1.5`、`true` 不算 |
| `items[].sha1` | 必填，40 位**小写**十六进制 |
| `items[].preid` | 可选；省略或空串表示没有；否则 40 位小写十六进制（文件前 128 KiB 的 SHA1）。`null` 不合法 |
| `empty_dirs` | 可选（省略 = 空数组）；数组，**最多 5000 项**，每项规则同 `path`，互不重复，且不得与任一文件路径相同 |

此外：

- **文件 / 目录冲突**：任一文件路径不得是另一个文件路径或空目录路径的上级（`"a"` 与 `"a/b"` 冲突）。空目录是某些文件的上级目录则允许（建目录是幂等的）。
- 「字符」按 Unicode 码点计数（JS 用 `[...s].length`，不能用 `s.length`；Go 用 `utf8.RuneCountInString`）。
- 未知字段一律忽略（包括顶层和 `items[]` 里的）。
- 发送方必须把整数序列化成不带小数点和指数的形式。JS 的 `JSON.parse` 分不出 `1` 与 `1.0`，所以 JS 接收方会放过 `1.0`，而 Python / Go 接收方会拒绝；这是允许的差异。
- 接收方必须按上述规则校验，任何一项不合法都整体拒绝（防路径遍历；深度 / 长度 / 数量上限防止恶意清单拖垮接收方或在其网盘里建出海量目录）。分享方生成清单时超出上限应明确报错，而不是生成接收方会拒绝的清单。`testdata/vectors.json` 的 `manifest_validation[]` 覆盖了每条规则。

### 3.2 加密封包

```
gz       = gzip(json_utf8)                        # RFC 1952；mtime 等头字段任意
nonce    = random(12)
ct       = AES-256-GCM-Encrypt(key=enc_key, nonce=nonce, plaintext=gz, aad=b"dc115-manifest-v1")   # 末尾带 16 字节 tag
payload  = 0x01 || nonce || ct
encrypted_manifest = base64_std_padded(payload)
```

- 首字节 `0x01` 是封包版本；解密方遇到其他值必须拒绝。
- 解码后的 `payload` ≤ 2 MiB（2097152 字节），且 > 29 字节。
- 解压后的 JSON ≤ 16 MiB（16777216 字节）。解密方必须**边解压边限长**，超过即拒绝（防 gzip 炸弹），不能先整体解压再判断。
- 解密失败（tag 不符）= 链接不完整或提取码错误。

---

## 4. Relay HTTP API

- 所有请求/响应为 JSON（`Content-Type: application/json`），错误统一为 `{"error": "<code>", "message": "<可选说明>"}`。
- 允许跨域：`Access-Control-Allow-Origin: *`，允许头 `Content-Type, X-Auth-Token, X-Owner-Secret`，方法 `GET, POST, DELETE, OPTIONS`。
- 请求体上限：`POST /v1/shares` 为 3 MiB，其余 16 KiB。
- 客户端 IP：默认取 TCP 对端地址；配置了 `TRUST_PROXY_HEADER`（如 `X-Real-IP`、`CF-Connecting-IP`、`X-Forwarded-For`）时取该头：把该头的**所有行**用逗号拼起来，只取**最右边**一项（可带端口）；这一项解析不出 IP 时退回 TCP 对端地址，绝不取更左边的项（那是客户端可以伪造的部分）。IPv6 按 /64 归并。

### 4.1 `POST /v1/shares` — 创建分享（A）

请求：

```json
{"encrypted_manifest": "<base64>", "auth_token": "<64 hex>", "ttl_seconds": 604800, "has_pwd": false}
```

- `ttl_seconds`：`0` = 长期（受 §6 死分享清理约束）；否则 `3600` ~ `2592000`。
- 校验 base64 可解码、首字节为 `0x01`、长度 > 29 且 ≤ 2 MiB；`auth_token` 为 64 位小写十六进制。

响应 `201`：

```json
{"share_id": "aB3k9Xm2Qp7Z", "owner_secret": "<32 字节随机数的无填充 Base64URL>", "expire_at": 1734104800}
```

长期分享 `expire_at` 为 `null`。Relay 只保存 `SHA-256(owner_secret)` 的十六进制。

错误：`400 invalid_request`、`413 too_large`、`429 rate_limited`。

### 4.2 `DELETE /v1/shares/{share_id}` — 撤销（A）

请求头 `X-Owner-Secret`。成功 `204`，同时断开该分享在 Hub 中的所有应答者路由。`owner_secret` 不符或分享不存在一律 `404 share_not_found`（不区分，防探测）。

### 4.3 `GET /v1/shares/{share_id}/meta` — 元信息（无需鉴权）

```json
{"share_id": "aB3k9Xm2Qp7Z", "has_pwd": true, "online": true, "online_providers": 1, "created_at": 1733500000, "expire_at": 1734104800}
```

不存在或已过期：`404 share_not_found`。

### 4.4 `GET /v1/shares/{share_id}` — 拉取密文清单（B）

请求头 `X-Auth-Token`。

```json
{"share_id": "aB3k9Xm2Qp7Z", "encrypted_manifest": "<base64>", "has_pwd": false, "online": true, "online_providers": 1, "expire_at": 1734104800}
```

错误：`404 share_not_found`、`403 invalid_auth_token`、`429 too_many_attempts`（见 §4.6）。

### 4.5 `POST /v1/shares/{share_id}/challenge` — 区间校验（B）

请求头 `X-Auth-Token`。请求体：

```json
{"item_id": "1", "start": 1048576, "end": 1179647, "ts": 1733500123, "mac": "<64 hex>"}
```

```
mac = hex_lower(HMAC-SHA256(mac_key, "dc115-challenge-v1|{share_id}|{item_id}|{start}|{end}|{ts}"))
```

`start`/`end` 为**闭区间**字节偏移（直接对应 115 的 `sign_check = "start-end"`），十进制无前导零；`ts` 为 Unix 秒。

Relay 校验（不通过直接返回，不转发）：

- 分享存在且未过期，`X-Auth-Token` 正确；
- `item_id` 为 1~32 字符字符串；`start`、`end`、`ts` 为整数，`0 <= start <= end`，`end - start + 1 <= 1048576`；
- `mac` 为 64 位小写十六进制（Relay 无法验证其内容，由 A 验证）。

然后从该分享的在线应答者中轮询选一个，生成 `req_id` 经 WebSocket 下推（§5.4），最多等 **28 秒**。

| 结果 | HTTP |
|---|---|
| 成功 | `200 {"sha1": "<40 位小写>"}` |
| 没有在线应答者 | `503 share_offline` |
| 应答方 `busy` | `429 provider_busy` |
| 应答方 `limit_exceeded` | `403 share_limit_exceeded` |
| 应答方 `rejected`（签名/时间戳不对） | `403 challenge_rejected` |
| 应答方 `not_found` | `404 item_not_found` |
| 应答方 `bad_request` | `400 invalid_range` |
| 应答方 `error` 或回包格式不对 | `502 provider_error` |
| 等待超时 / 应答者在等待中断线 | `504 challenge_timeout` |
| 请求格式不对 | `400 invalid_request` / `400 invalid_range` |
| 鉴权失败 | `403 invalid_auth_token`、`429 too_many_attempts` |

### 4.6 限流与防穷举

| 对象 | 默认值 |
|---|---|
| `POST /v1/shares`，按 IP | 每小时 30 次 → `429 rate_limited` |
| 其余 `/v1/*` HTTP 请求，按 IP | 令牌桶 15 次/秒，突发 30 → `429 rate_limited` |
| WebSocket 并发连接，按 IP | 5 条（超出在握手阶段拒绝，HTTP 429） |
| `invalid_auth_token`，按 (share_id, IP) | 每小时 10 次失败后，该 IP 对该分享的鉴权请求一律 `429 too_many_attempts`，直到窗口滑出 |
| 每条应答方连接上未完成的 challenge | 32 个。轮询选连接时跳过已满的；该分享所有在线连接都满时直接 `429 provider_busy`，不再转发 |
| 每条 WebSocket 连接的 `register` + `unregister` 帧 | 令牌桶突发 10、每秒补 1；超出即以 1008 断开 |

### 4.7 其他

- `GET /s/{share_id}`：内置静态预览页（§7）。响应头 `Cache-Control: public, max-age=300`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`，以及禁止外部资源的 CSP。
- `GET /healthz`：`200 {"status": "ok", "online_connections": N}`。

---

## 5. WebSocket `GET /v1/ws`（A ↔ Relay）

- 文本帧，每帧一个 JSON 对象；单帧上限 64 KiB。
- Relay 每 30 秒发 WebSocket Ping，60 秒内没有任何入站帧（含 Pong）就断开。客户端也可以发 `{"type": "ping"}`，Relay 回 `{"type": "pong"}`。
- 一条连接最多认领 1000 个分享；同一分享可被多条连接认领（应答者集合）。
- 单个 `register` 帧最多 500 个分享（保证不超过 64 KiB）；超过的请分多帧发送。帧超过 64 KiB 或 `register` 超过 500 项（格式不对的项也计入）时，Relay 以 1008 断开连接。`register` / `unregister` 帧另有频率限制（§4.6），正常的「连上后分批认领 + 偶尔暂停 / 恢复」不会触发。
- 「入站帧」包括数据帧、Pong 和客户端发来的 WebSocket Ping；Relay 在最后一个入站帧之后 60 秒（加少量调度误差）断开静默连接。
- 断线后客户端按 `1s → 2s → 5s → 10s → 30s`（加 ±20% 抖动，之后保持 30s）重连，并重新 `register`。

### 5.1 认领 `register`（A → Relay）

```json
{"type": "register", "shares": [{"share_id": "aB3k9Xm2Qp7Z", "owner_secret": "..."}]}
```

### 5.2 回执 `register_ack`（Relay → A）

```json
{"type": "register_ack", "accepted": ["aB3k9Xm2Qp7Z"], "rejected": [{"share_id": "expired12345", "reason": "not_found_or_expired"}]}
```

`reason` 取值：

| reason | 含义 | A 端处理 |
|---|---|---|
| `not_found_or_expired` | 分享不存在、已过期，或 `owner_secret` 不符 | 本地标记为已失效，不再认领 |
| `too_many_shares` | 这条连接已认领满 1000 个 | 保留分享，只是本连接暂时无法应答；**不得**标记为失效 |

A 端遇到未知 `reason` 按 `too_many_shares` 处理（不丢弃本地分享）。`share_id` 格式不对（不是 12 位 `[A-Za-z0-9]`、缺失或不是字符串）的项不出现在回执里（既不在 `accepted` 也不在 `rejected`），格式正确但 `owner_secret` 为空的报 `not_found_or_expired`。Relay 遇到数据库临时错误时不发 `register_ack`，直接断开连接（A 按重连流程重试）。

### 5.3 取消认领 `unregister`（A → Relay）

```json
{"type": "unregister", "share_ids": ["aB3k9Xm2Qp7Z"]}
```

无回执。分享暂停时使用，不断开整条连接。

### 5.4 下推 `challenge`（Relay → A）

```json
{"type": "challenge", "req_id": "c7f1a2…", "share_id": "aB3k9Xm2Qp7Z", "item_id": "1", "start": 1048576, "end": 1179647, "ts": 1733500123, "mac": "<64 hex>"}
```

### 5.5 回复 `challenge_result`（A → Relay）

```json
{"type": "challenge_result", "req_id": "c7f1a2…", "ok": true, "sha1": "<40 位小写>"}
{"type": "challenge_result", "req_id": "c7f1a2…", "ok": false, "code": "busy", "message": "provider busy"}
```

`code` 取值：`busy`、`limit_exceeded`、`rejected`、`not_found`、`bad_request`、`error`。Relay 忽略未知 `req_id` 和来自非目标连接的回复。

### 5.6 A 端应答规则（必须）

收到 challenge 后，按顺序检查，任何一步不过就回对应 `code`：

1. 待处理的 challenge 已达上限（默认 20）→ `busy`；
2. 分享存在、未暂停、未过期 → 否则 `not_found`；
3. `item_id` 在分享内 → 否则 `not_found`；
4. `mac` 用常数时间比较校验通过，且 `|now - ts| <= 300` → 否则 `rejected`；
5. `end < item.size`；区间长度 ≥ `min_range_bytes`（默认 4096），**除非** `end == item.size - 1` → 否则 `bad_request`；
6. 该分享的累计应答数未超 `max_challenges`（0 = 不限）；同一 item 在滑动 1 小时内**不同区间**数未超 `item_ranges_per_hour`（默认 8，重复的同一区间不计）→ 否则 `limit_exceeded`；
7. 计算区间 SHA1（DriveCat 宿主 `drive.hash_range(pickcode, start, end)`）；宿主报繁忙（`TimeoutError`）→ `busy`，参数不合法（`ValueError`，如区间超过宿主 1 MiB 上限）→ `bad_request`，其余异常 → `error`。

区间哈希预言机说明：持链者可以请求任意区间的 SHA1，已知部分内容时可逐字节推出相邻字节。第 4、6 步是对此的约束——签名防止 Relay 伪造请求，配额把"逐字节还原"的速度压到不可用。

---

## 6. 存储与清理（Relay）

- SQLite（WAL），表 `shares(share_id PK, owner_secret_hash, auth_token, encrypted_manifest BLOB, manifest_size, has_pwd, created_at, expire_at NULL, last_active_at)`。
- `last_active_at` 在创建、认领、拉取清单、challenge 时刷新；每轮清理开始时，**当前有应答者在线**的分享也会刷新（长期在线、无人访问的分享不会被当成死分享）。
- 每 10 分钟清理：`expire_at <= now` 的过期分享；`expire_at IS NULL AND last_active_at <= now - 30 天` 的死分享。清理同时断开 Hub 中的路由。
- 日志不得记录 `encrypted_manifest`、`auth_token`、`owner_secret`、`mac` 的内容。

---

## 7. 浏览器预览页 `/s/{share_id}`

单文件 HTML（随 Relay 二进制内嵌），不加载任何外部资源：

1. 读取 `location.hash` 中的 `k=`，缺失或不是 16 字节就提示"链接不完整"；
2. `GET /v1/shares/{id}/meta`；`has_pwd` 时显示提取码输入框；
3. WebCrypto 派生 `enc_key`、`auth_token`，带 `X-Auth-Token` 拉取密文，AES-GCM 解密 + `DecompressionStream("gzip")` 解压，按 §3.1 校验；
4. 展示标题、文件数、总大小、分享方在线状态、可折叠目录树；
5. 提供「复制分享链接」，以及「用油猴脚本存到 115」：打开 `https://115.com/#dc115=<encodeURIComponent(完整链接)>`（链接放在 fragment，不会发给 115）。

---

## 8. 接收方流程（规范性建议）

1. 解析链接（§1）→ `meta` → 需要时输入提取码 → 拉取并解密清单 → 用户勾选。
2. 目标目录下按清单相对路径逐级幂等建目录；先列一次已有文件，**同名且 SHA1 一致**的标记 `skipped`。
3. 逐文件（默认并发 1、文件间隔 500 ms）向自己的 115 发起秒传，最多 3 轮握手：
   - 直秒成功 → `success`；115 没有 → `unavailable`（不重试）；
   - 二次校验 `[s, e]`：`s == 0 且 e == size - 1` → 用清单 `sha1` 应答；有 `preid` 且区间为 `0-131071` → 用 `preid` 应答；否则向 Relay 发 challenge；
   - `503 share_offline` → `share_offline`；`429 provider_busy` / `504` → 退避 2s、5s 后从头重发秒传（拿新的 `sign_key`），仍失败 → `failed`；
   - 自己的 115 凭证失效 → 暂停整个任务，`auth_expired`。
4. 文件状态共 6 种：`success`、`skipped`、`unavailable`、`share_offline`、`failed`、`auth_expired`。

---

## 9. 测试向量

`testdata/vectors.json` 字段：

- `kdf[]`：`raw_k_b64u`、`pwd`、`enc_key_hex`、`mac_key_hex`、`auth_token`；
- `manifest[]`：`raw_k_b64u`、`pwd`、`nonce_hex`、`plaintext_json`、`encrypted_manifest`（固定 nonce，gzip 头 mtime=0；解密方只需能解出相同 JSON，加密方用相同 nonce 加密后**解密结果**相同即可，gzip 字节不要求一致）；
- `challenge_mac[]`：`raw_k_b64u`、`pwd`、`share_id`、`item_id`、`start`、`end`、`ts`、`mac`；
- `links[]`：`input` → 解析结果 `{kind, share_id, key_b64u, relay}` 或 `{error}`；
- `manifest_validation[]`：`name`、`manifest`（明文对象）、`valid`（按 §3.1 是否合法）。

`version` 字段为 2（v2 新增 `manifest_validation`、提取码空白用例、Relay 地址用例）。
