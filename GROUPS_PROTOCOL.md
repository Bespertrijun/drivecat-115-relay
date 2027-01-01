# dc115-group-v1 群组协议规范

115 秒传「群组」协议。它建立在 [`PROTOCOL.md`](PROTOCOL.md)（`dc115-v1`）之上，复用其清单格式、加密封包、
Relay 地址安全规则与 WebSocket 端点；`dc115-v1` 的普通分享接口、链接与帧**完全不变**。

参与方：

- **成员客户端**：DriveCat 插件（`client_type = "plugin"`，可保种、可被遥控秒存）与 Relay 内嵌的群组网页端
  （`client_type = "web"`，只做浏览 / 失效反馈 / 交接油猴，不保种）。
- **Relay**：保存群资料、成员凭证哈希、帖子密文，按成员身份做权限检查，转发群 challenge 与远程指令。
- **油猴脚本**：在 `115.com` 上执行秒传；只拿到**单帖**级密钥与短期交接令牌（§8）。

本文件是 Go Relay、Python 插件、浏览器 ESM、油猴脚本的唯一真相源。测试向量见
`testdata/group_vectors.json`，由 `testdata/gen_vectors.py` 生成，**所有实现都必须用它做字节级一致性测试**。

### 信任边界（必须在插件 UI 与网页端说明）

- 零知识：Relay 只见到密文、凭证哈希与少量明文元数据（成员角色 / 状态、帖子序号、大小、时间、在线人数），
  看不到群名、公告、昵称、帖子标题与文件清单。
- **不做「踢人后全群密钥轮换」**：被踢成员仍持有 `group_key`。他之后读不到新内容，完全依赖 Relay 诚实执行
  权限检查；网页端的 JS 也由 Relay 下发。站长必须保管好自建 Relay 服务器。
- 群内任何成员都能派生全部群级子密钥（§3），因此「只有群主能发远程指令 / 拉取绑定码」同样由 Relay 的权限
  检查保证，而非密码学保证。

---

## 0. 约定

- 「空白」、「字符」（按 Unicode 码点计数）、整数序列化规则同 `PROTOCOL.md` §1 / §3.1。
- `b64u(x)`：无填充 Base64URL；`b64std(x)`：带填充标准 Base64。解码时必须拒绝非法字符与错误长度。
  群组新增的 `b64u` 字段（`group_key`、交接载荷及其中的 `ek` / `mk`）一律**严格解码**：不得带 `=` 填充，
  且必须是规范编码（末尾多余的比特为 0，即重新编码后与输入逐字符相同）。`dc115-v1` 的旧链接规则不变。
- 所有 JSON 明文：UTF-8、紧凑序列化（`separators=(",", ":")`，不转义非 ASCII），未知字段一律忽略。
- `now` 为 Unix 秒；时间窗比较一律用整数。
- 实现**不得**把 `group_key`、任何派生密钥、`member_secret`、`invite_code`、`handoff_token`、`mac`、
  绑定码、密文体写入日志。

---

## 1. 标识符与凭证

| 名称 | 生成方 | 格式 | Relay 保存 |
|---|---|---|---|
| `group_id` | 客户端 | 12 位 `[A-Za-z0-9]` | 明文 |
| `member_id` | 客户端 | 12 位 `[A-Za-z0-9]` | 明文 |
| `post_id` | 客户端 | 12 位 `[A-Za-z0-9]` | 明文 |
| `cmd_id` | 客户端 | 16 位小写十六进制 | 仅内存（等待回执期间） |
| `invite_id` | Relay | 12 位 `[A-Za-z0-9]` | 明文 |
| `invite_code` | Relay | 16 位 `[A-Za-z0-9]` | `hex(SHA-256(invite_code))` |
| `member_secret` | Relay | 32 字节随机数的 `b64u`（43 字符） | `hex(SHA-256(member_secret))` |
| `group_key` | 建群客户端 | 16 字节随机数 `raw`，`b64u` 恰好 22 字符 | **从不发送** |
| 绑定码 | 成员客户端 | 8 位，字母表 `ABCDEFGHJKMNPQRSTUVWXYZ23456789` | 仅密文（§5.7） |

- 客户端生成的 ID 必须均匀随机；Relay 校验格式，碰撞返回 `409 already_exists`，客户端换 ID 重试。
  这样一次请求就能提交与 ID 绑定的 AAD 密文（§4）。
- `seq`：Relay 按群分配的帖子短编号（从 1 起单调递增，删帖不复用），仅用于展示与 `/save <序号>`。
- 绑定码规范化：去掉两端 ASCII 空白 → 必须全为 ASCII（否则拒绝：`"ſ".upper() == "S"` 在 Python / JS / Go 中都成立）
  → 转大写 → 必须恰好 8 位且全在字母表内。字母表不含易混淆的 `I L O 0 1`。

---

## 2. 链接

| 形式 | 格式 | 用途 |
|---|---|---|
| 网页邀请链接 | `https://{relay_host}/g/{group_id}#i={invite_code}&k={group_key}` | 发给新成员；浏览器打开即进入网页端入群流程 |
| 紧凑邀请码 | `dc115g://{group_id}?r={relay_urlencoded}#i={invite_code}&k={group_key}` | 粘贴进插件；`r=` 省略时用插件设置中的默认 Relay |
| 公屏入口 | `https://{relay_host}/g/{group_id}` 或 `…/g/{group_id}?p={post_id}` | TG / QQ 播报使用，**绝不含** `#i=` / `#k=` |
| 网页→油猴交接 | `https://115.com/#dc115g={handoff}` | 见 §8 |

- `invite_code` 与 `group_key` **全部在 fragment 里**，不会发给反代或 Relay。网页端读到后必须立刻
  `history.replaceState` 把 fragment 擦掉。
- 网页链接的路径必须是 `/g/{group_id}`（可带结尾 `/`）。

### 2.1 解析算法（`parse_group_link`）

输入先只去掉两端的 ASCII 空白，然后：

1. **紧凑码**：以 `dc115g://` 开头（不分大小写）。按第一个 `#` 切出 fragment，再按第一个 `?` 切出 `group_id`
   与 query。query 按 `&` 拆分、按第一个 `=` 切成键值：
   - `r`：URL 解码后必须符合 `PROTOCOL.md` §1 的 Relay 语法，否则 `invalid_relay`；规范化方式相同
     （scheme 小写、去掉结尾 `/`，主机名保持原样）；
   - `p`：可选，原样必须是合法 `post_id`，否则 `invalid_post_id`；
   - 其他键忽略。
2. **网页链接**：以 `http://` / `https://` 开头（不分大小写）。按 `PROTOCOL.md` §1 的字面切分规则切出
   host、路径、query、fragment。路径不是 `/g/{x}`（可带结尾 `/`）时返回 `not_a_group_link`。query 里只看 `p`
   （规则同上），其他键忽略。Relay 取 `scheme://host[:port]`，必须符合 Relay 语法。
3. 其他输入返回 `unrecognized`。

fragment 按 `&` 拆分、按第一个 `=` 切成键值，只看 `i` 和 `k`，同名键以最后一个为准：

- 网页链接的 fragment **为空**（或不含 `i` 和 `k`）时，结果为公屏入口 `kind = "group_public"`；
- 否则必须同时有合法的 `i`（16 位 `[A-Za-z0-9]`，否则 `invalid_invite`）和 `k`（22 字符，能解码为恰好
  16 字节，否则 `invalid_key`），结果为 `kind = "group_invite"`；
- 紧凑码没有公屏形式，fragment 必须同时含合法的 `i` 和 `k`。

按以下顺序校验，报**第一个**错误：`group_id`（`invalid_group_id`）→ `p` → `i` → `k` → Relay。

成功结果：

```json
{"kind": "group_invite", "group_id": "…", "relay": "https://relay.example.com" | null,
 "post_id": "…" | null, "invite_code": "…", "key_b64u": "…"}
{"kind": "group_public", "group_id": "…", "relay": "https://relay.example.com", "post_id": "…" | null}
```

`relay` 只有紧凑码省略 `r=` 时为 `null`。向量见 `group_vectors.json` 的 `links[]`。

### 2.2 Relay 地址安全

插件加入链接里的群时，Relay 地址同样由不可信的链接提供者决定，规则与 `PROTOCOL.md` §1.1 完全相同：
与设置中的 Relay 同源的直接使用，否则必须是 https 且解析出的所有地址都是公网地址，并且**每次连接**
（HTTP 与 WebSocket）都要再校验一次（防 DNS 重绑定）。是否可信按**当前**设置实时判断，不持久化。

---

## 3. 密钥派生

```text
salt = b"dc115-group-salt-v1"

# 第一层：群级子密钥（ikm = group_key 解码后的 16 字节）
group_meta_key = HKDF-SHA256(ikm=group_key, salt=salt, info=b"dc115-group-meta-v1", length=32)
group_post_key = HKDF-SHA256(ikm=group_key, salt=salt, info=b"dc115-group-post-v1", length=32)
group_mac_key  = HKDF-SHA256(ikm=group_key, salt=salt, info=b"dc115-group-mac-v1",  length=32)
group_cmd_key  = HKDF-SHA256(ikm=group_key, salt=salt, info=b"dc115-group-cmd-v1",  length=32)

# 第二层：帖子级子密钥
post_enc_key(gid, pid) = HKDF-SHA256(ikm=group_post_key, salt=salt,
                                     info=utf8("dc115-g-post-enc-v1|" + gid + "|" + pid), length=32)
post_mac_key(gid, pid) = HKDF-SHA256(ikm=group_mac_key,  salt=salt,
                                     info=utf8("dc115-g-post-mac-v1|" + gid + "|" + pid), length=32)
```

- 群组没有提取码，也没有 `auth_token`：读写权限由 `member_secret`（或单帖 `handoff_token`）鉴权。
- 交接给油猴脚本的只有 `post_enc_key` 与 `post_mac_key`（§8），泄露范围只限这一个帖子。

---

## 4. 加密封包与 AAD

封包格式与 `PROTOCOL.md` §3.2 相同，只是 AAD 换成下表中与上下文绑定的字符串：

```text
sealed = b64std(0x01 || nonce(12) || AES-256-GCM(key, nonce, gzip(json_utf8), aad))
```

| 密文对象 | 密钥 | AAD（UTF-8） | 解码后封包上限 | 解压后上限 |
|---|---|---|---|---|
| 群资料 / 公告 `encrypted_profile` | `group_meta_key` | `dc115-g-profile-v1\|{gid}\|{profile_version}` | 64 KiB | 256 KiB |
| 成员资料 `encrypted_member_profile` | `group_meta_key` | `dc115-g-member-v1\|{gid}\|{mid}` | 16 KiB | 64 KiB |
| 帖子卡片 `encrypted_card` | `post_enc_key(gid, pid)` | `dc115-g-card-v1\|{gid}\|{pid}\|{author_mid}\|{revision}` | 32 KiB | 128 KiB |
| 帖子清单 `encrypted_manifest` | `post_enc_key(gid, pid)` | `dc115-g-manifest-v1\|{gid}\|{pid}\|{author_mid}\|{revision}` | `MAX_MANIFEST_BYTES`（2 MiB） | 16 MiB |
| 远程指令 `encrypted_cmd` | `group_cmd_key` | `dc115-g-cmd-v1\|{gid}\|{target_mid}\|{cmd_id}` | 16 KiB | 64 KiB |
| 远程指令回执 `encrypted_reply` | `group_cmd_key` | `dc115-g-cmd-reply-v1\|{gid}\|{target_mid}\|{cmd_id}` | 16 KiB | 64 KiB |
| 绑定码登记 `encrypted_bind` | `group_cmd_key` | `dc115-g-bind-v1\|{gid}\|{member_id}` | 8 KiB | 32 KiB |

- `profile_version`、`revision` 用十进制、不带前导零。
- 解码后的封包必须 > 29 字节，首字节为 `0x01`，且不超过表中的上限；解密方必须**边解压边限长**。
- Relay 只校验 Base64 形状、首字节、长度上限，看不到也不校验内容。
- **防回滚**：AAD 绑定了版本号，Relay 无法把旧密文冒充成新版本。但它仍可能整体返回一个**旧的**
  （密文, 版本号）组合，所以客户端必须记住每个对象已见过的最高 `profile_version` / `revision`，
  遇到更低的版本时拒绝，保留本地缓存。
- **已知限制**：成员资料的 AAD 不含版本号，Relay 可以回滚某成员的昵称 / 备注。这两项不敏感，不再加版本。
- 解密失败统一按「数据被篡改或密钥不对」处理，不得回退去尝试别的 AAD。
- 测试向量：gzip 输出字节随实现而异，所以 `sealed[]` 只要求用给定密钥 + AAD 解密后与 `plaintext_json` 解析结果相同，
  且换成任何一个 `wrong_aads` / `wrong_keys_hex` 都必须解密失败；`sealed_rejects[]` 必须全部拒绝
  （超限封包、gzip 炸弹、版本字节错误、过短、夹带换行、非 Base64）。

---

## 5. 明文结构

长度按 Unicode 码点计；字符串字段不得含 `\x00`。违反任一约束都整体拒绝。

### 5.1 群资料 `encrypted_profile`

```json
{"v": 1, "name": "群名", "description": "简介", "announcement": "公告"}
```

`name` 1~64 个字符；`description` ≤ 2000；`announcement` ≤ 4000。**不含** `allow_member_invite` 等策略位，
这些只存在 Relay 的明文列里，避免两处不一致。

### 5.2 成员资料 `encrypted_member_profile`

```json
{"v": 1, "nickname": "昵称", "join_note": "入群备注"}
```

`nickname` 1~32 个字符；`join_note` ≤ 200。**不含** TG / QQ ID 和 `remote_save_enabled`。

### 5.3 帖子卡片 `encrypted_card`

```json
{"v": 1, "title": "标题", "description": "简介", "tags": ["动画", "2024"], "file_count": 12,
 "total_size": 52613349376, "is_series": true, "change_summary": "新增 E12", "created_at": 1733500000,
 "updated_at": 1733600000}
```

| 字段 | 约束 |
|---|---|
| `title` | 1~200 个字符 |
| `description` | ≤ 4000 个字符 |
| `tags` | 数组，≤ 16 项；每项 1~32 个字符、不含 `,`、**两端不得有 ASCII 空白**（发送方先去空白再填，接收方不做规范化）、互不重复（区分大小写） |
| `file_count` | 整数，1~100000，必须等于同版本清单的 `items` 数 |
| `total_size` | 整数，0~2^53−1，必须等于同版本清单 `items[].size` 之和 |
| `is_series` | 布尔 |
| `change_summary` | ≤ 500 个字符（首版通常为空串） |
| `created_at` / `updated_at` | 整数，0~2^53−1，`created_at <= updated_at` |

### 5.4 帖子清单 `encrypted_manifest`

完全按 `PROTOCOL.md` §3.1 校验，另加一条：

- `items[].id` 必须是**规范十进制整数**：`1`~`2147483647`，不带前导零、正负号与空白。这样保种声明才能
  用区间编码（§7）表示。

作者侧不变量（接收方无法验证，作者实现必须保证）：`item_id` 一旦分配，就永久绑定这一对 `(size, sha1)`。
同一帖子升级 `revision` 时绝不能把同一个 `item_id` 给不同的内容；新文件一律用新 ID（作者本地记录
`next_item_id`，只增不减），已删除的 ID 不复用。

### 5.5 远程指令 `encrypted_cmd`

```json
{"v": 1, "cmd": "save_post", "cmd_id": "0123456789abcdef", "post_id": "…", "seq": 42, "ts": 1733500123}
```

- `cmd` 目前只有 `save_post`；未知 `cmd` 回执 `unsupported`。
- `cmd_id` 必须与 AAD 中的一致；`ts` 与本机时间相差超过 120 秒则拒绝（`expired`）；同一 `cmd_id`
  在 10 分钟内只执行一次（`duplicate`）。

### 5.6 远程指令回执 `encrypted_reply`

```json
{"v": 1, "cmd_id": "0123456789abcdef", "ok": true, "code": "queued", "message": "已加入秒存队列：…"}
```

`code` 取值：`queued`、`already_saved`、`disabled`（目标关闭了远程秒存）、`no_target`（没有设置默认目录）、
`post_not_found`、`expired`、`duplicate`、`unsupported`、`error`。`message` ≤ 200 个字符，可以直接展示。

### 5.7 绑定码登记 `encrypted_bind`

```json
{"v": 1, "code": "K7MQ2XTA", "created_at": 1733500000}
```

有效期 10 分钟（`created_at + 600 > now`）。群主核销时按常数时间比较（先转大写）。

---

## 6. 群 Challenge

```text
msg = utf8("dc115-g-challenge-v1|{group_id}|{post_id}|{item_id}|{start}|{end}|{ts}")
mac = hex_lower(HMAC-SHA256(post_mac_key(group_id, post_id), msg))
```

`start` / `end` 为闭区间字节偏移，与 `dc115-v1` 相同；`end - start + 1 <= MAX_RANGE_BYTES`。

保种方按以下顺序检查，第一个不通过的检查决定返回码：

1. 帧格式（字段齐全、类型正确、`mac` 为 64 位小写十六进制）→ `bad_request`；
2. 本机在该群保种该帖且未暂停 → `not_found`；
3. 本机持有该 `item_id` 的当前映射（且 `(size, sha1)` 与当前清单一致）→ `not_found`；
4. MAC 常数时间比较 → `rejected`；
5. `|now - ts| <= 300` → `clock_skew`（MAC 正确、只是时钟不一致，Relay 会换下一个保种者）；
6. `0 <= start <= end < size` → `bad_request`；
7. 本机限额（并发、单文件每小时不同区间数）→ `busy` / `limit_exceeded`。

全部通过后读取区间 SHA1，`ok: true` 返回。读取失败返回 `error`；源文件已不存在返回 `not_found`，
同时把该文件从本地保种映射中摘除（自愈）。

---

## 7. 保种区间编码

`group_register` 用它声明本连接持有某帖的哪些 `item_id`：

- `"all"`：持有当前版本清单的全部文件；
- 否则为规范区间列表：用 `,` 分隔的段，每段为 `a` 或 `a-b`（`a < b`），数字为 §5.4 的规范十进制。
  各段严格升序且**不相邻**（后一段的起点 > 前一段的终点 + 1），也就是说相邻的段必须合并。
  例如 `{1,2,3,5,7,8}` → `"1-3,5,7-8"`。
- 最多 5000 段；不能为空串（什么都不持有时应 `group_unregister`）。
- 解码方必须拒绝任何不规范形式（`"1-1"`、`"3,1"`、`"1-2,3"`、`"01"`、`" 1"`、`"1-"`、空段等）。
  向量见 `ranges_encode[]` 与 `ranges_decode[]`。

---

## 8. 网页 → 油猴交接

网页端不能把 `group_key` 或 `member_secret` 带到 `115.com`。交接流程：

1. 网页端调用 `POST /v1/groups/{gid}/posts/{pid}/handoff-token`（`X-Member-Secret` 鉴权），拿到 `handoff_token`；
2. 本地派生 `post_enc_key(gid, pid)` 与 `post_mac_key(gid, pid)`；
3. 打开 `https://115.com/#dc115g={b64u(handoff_json)}`。

```json
{"v": 1, "r": "https://relay.example.com", "g": "<gid>", "p": "<pid>", "t": "<handoff_token>",
 "ek": "<b64u(post_enc_key)>", "mk": "<b64u(post_mac_key)>"}
```

- `handoff_json` 为紧凑 JSON，键按上面的顺序；`r` 必须是规范化的 Relay origin（§2.1）；`ek` / `mk`
  各为 43 字符，能解码为恰好 32 字节；`t` 只能由 `[A-Za-z0-9_.-]` 组成，长度 ≤ 512。
- 油猴脚本在 `document-start` 读取并立刻擦除 `#dc115g=`。执行前必须让用户确认 Relay 主机名。
- 油猴脚本请求单帖接口时带 `X-Handoff-Token`，**只能**访问这四个接口：
  `GET /v1/groups/{gid}/posts/{pid}`、`POST …/posts/{pid}/challenge`、`POST …/posts/{pid}/challenge-feedback`、
  `POST …/posts/{pid}/handoff-refresh`。

### 8.1 `handoff_token`（Relay 内部格式，客户端视为不透明字符串）

```text
payload = compact_json({"g": gid, "p": pid, "m": mid, "exp": now + 1800, "max_exp": now + 86400})   # 键按此顺序；旧令牌可省略 max_exp
token   = b64u(payload) + "." + hex_lower(HMAC-SHA256(handoff_hmac_key, payload))
```

校验顺序：格式 → HMAC（常数时间）→ `exp > now` 且 `max_exp > now` 且 `exp <= max_exp`（旧令牌缺 `max_exp` 时按
`max_exp = exp`）→ 路径中的 `gid` / `pid` 与令牌一致 → 查询 `group_members`，确认 `m` 仍为 `active`（被踢或退群后
令牌立即失效）。任何一步失败都返回 `403 invalid_handoff_token`，不区分原因。challenge 限流按令牌中的 `m` 记到该成员名下。

**无状态滑动续期**：单次令牌有效期仍为 30 分钟（`exp = now + 1800`），但携带不可变的 24 小时总上限 `max_exp`。
油猴带 `X-Handoff-Token` 调用 `GET /v1/groups/{gid}/posts/{pid}` 时，响应会附带当前令牌的服务端到期时间
`handoff_expire_at` 与 `handoff_max_expire_at`（可选字段，供精确安排首次续期）。在运行大型导入任务期间，
油猴可在令牌过期前调用 `POST /v1/groups/{gid}/posts/{pid}/handoff-refresh`（带 `X-Handoff-Token`），Relay 复核
令牌未过期、成员仍为 `active`、帖子仍存在并刷新 `last_seen_at` 后，签发新令牌（保持同一个 `max_exp`，
`exp = min(now + 1800, max_exp)`）。被踢、退群、删帖或达到 `max_exp` 后立即失效且不可再续期；删帖时同时清除
该帖已签发的 `provider_ref`，旧反馈引用不再触发隔离或举报计数。

`handoff_hmac_key` 取环境变量 `GROUP_TOKEN_SECRET`（hex，≥ 32 字节）；未配置时，Relay 首次启动生成 32 字节
随机密钥并存入 `relay_meta`，所以重启后签发的令牌在有效期内仍然有效。

---

## 9. Relay HTTP API（`/v1/groups/*`）

### 9.0 通用规则

- JSON 请求 / 响应，错误格式同 `PROTOCOL.md` §4：`{"error": "<code>", "message": "<可选>"}`。
- 密文字段一律 `b64std`，Relay 按 §4 的上限校验解码后的长度。
- **CORS 不放宽**：网页端与 Relay 同源，油猴脚本用 `GM_xmlhttpRequest`，插件走服务端请求，所以
  `/v1/groups/*` 不额外放开 `PATCH` / `PUT` 方法，也不放开 `X-Member-Secret` / `X-Handoff-Token` /
  `X-Group-Create-Token` 请求头。`/v1/shares*` 的 CORS 保持原样。
- 请求体上限：`POST /v1/groups/{gid}/posts` 与 `PUT …/posts/{pid}` 用 `CreateBodyLimit()`（读超时 60s）；
  `POST /v1/groups` 与 `PATCH /v1/groups/{gid}` 为 128 KiB；`POST …/join` 与 `PATCH …/me` 为 32 KiB
  （16 KiB 成员资料密文 Base64 后约 22 KiB，另留 JSON 余量）；其余 16 KiB。
- 读超时：上限 ≤ 128 KiB 的小请求体统一 15 秒读 deadline；大请求体（发帖 / 更新帖子）保留独立的 60 秒预算。
- **事务内复核操作人**：鉴权发生在读取请求体之前，期间权限可能被撤销（踢出、退群、转让、解散）。因此所有敏感写操作
  （发帖、改帖、删帖、失效反馈、改群设置、解散、建 / 作废邀请、审批 / 拒绝、踢人、转让、登记 / 核销绑定码）都在
  **同一个 SQLite 写事务内**重新校验操作人仍为 `active`；群主操作还要求 `groups.owner_member_id = 操作人` 且其角色为
  `owner`。校验失败时整个事务回滚：操作人已不是 `active` 返回 `403 member_inactive`，已不是群主返回
  `403 owner_only`，群在此期间被解散返回 `410 group_dissolved`。
- **成员鉴权**：除特别说明，请求头带 `X-Member-Secret`，Relay 用 `(group_id, SHA-256(secret))` 查成员：

| 情况 | 响应 |
|---|---|
| 群在墓碑期内（已解散） | `410 group_dissolved`（不看凭证） |
| 群不存在 | `404 group_not_found` |
| 凭证不匹配 | `403 invalid_member_secret`，计入 `(gid, IP)` 失败次数；超过 `AUTH_FAIL_PER_HOUR` 后 `429 too_many_attempts` |
| `pending` | `403 member_pending`（只有 `GET …/me` 返回 200） |
| `kicked` / `left` / `rejected` | `403 member_kicked` / `member_left` / `member_rejected` |
| `active` | 通过；`owner` 专属接口对普通成员返回 `403 owner_only` |

- 每次成功鉴权刷新 `last_seen_at`（最多每 60 秒写一次库）。
- **单帖令牌**：§8 列出的四个接口也接受 `X-Handoff-Token`，其他接口一律不接受。

### 9.1 群

**`POST /v1/groups`**：建群。`GROUP_CREATE_TOKEN` 非空时请求头 `X-Group-Create-Token` 必须匹配（常数时间比较），
否则返回 `403 invalid_create_token`；为空且 `ALLOW_OPEN_GROUP_CREATE != true` 时返回 `403 group_create_disabled`。
同一 IP 每小时最多 `RATE_GROUP_CREATE_PER_HOUR` 次。

```json
{"group_id": "…", "member_id": "…", "encrypted_profile": "…", "encrypted_member_profile": "…",
 "require_approval": false, "allow_member_invite": false}
```

`encrypted_profile` 的 AAD 用 `profile_version = 1`。响应 `201`：

```json
{"group_id": "…", "member_id": "…", "member_secret": "…", "role": "owner", "profile_version": 1,
 "max_posts": 500, "created_at": 1733500000}
```

**`GET /v1/groups/{gid}`**：

```json
{"group_id": "…", "owner_member_id": "…", "encrypted_profile": "…", "profile_version": 3,
 "require_approval": false, "allow_member_invite": false, "max_posts": 500, "max_posts_limit": 500,
 "max_storage_bytes": 104857600, "used_storage_bytes": 1234567, "post_count": 42, "posts_ver": 118,
 "last_event_id": 9031, "member_count": 17, "pending_count": 2, "created_at": 0, "updated_at": 0}
```

`pending_count` 只对群主返回，其他人看到的是 `0`。

**`PATCH /v1/groups/{gid}`**（群主）：字段都是可选的，包括 `encrypted_profile` + `profile_version`
（两者必须同时出现，且 `profile_version` 必须等于当前值 + 1，否则返回 `409 version_conflict`）、`require_approval`、
`allow_member_invite`、`max_posts`（1 ~ `MAX_POSTS_PER_GROUP`）。响应同 `GET`。
调低 `max_posts` 不会立即淘汰帖子，下一次发帖时再按 §9.5 规则淘汰。

**`DELETE /v1/groups/{gid}`**（群主）：解散群，返回 `204`。同一事务内删除该群所有数据并写入 `group_tombstones`
（保留 `GROUP_TOMBSTONE_DAYS` 天），然后向在线连接推送 `group_revoked{reason:"dissolved"}`，并清空 Hub 路由。

### 9.2 入群与本人

**`POST /v1/groups/{gid}/join`**（不需要成员凭证）：

```json
{"invite_code": "…", "member_id": "…", "encrypted_member_profile": "…", "client_type": "plugin" | "web"}
```

同一事务内依次执行：若 `require_approval` 打开，检查该群 `pending` 数是否小于 `MAX_PENDING_PER_GROUP`（否则返回
`429 too_many_pending`）→ 原子预占邀请名额（`UPDATE … used_count = used_count + 1 WHERE … 未作废、未过期、
未用尽`）→ 插入成员。邀请码错误、过期、作废、用尽一律返回 `403 invalid_invite`，不区分原因，并计入 `(gid, IP)`
失败次数。响应 `201 {"member_id", "member_secret", "role": "member", "status": "active" | "pending"}`。

**`GET /v1/groups/{gid}/me`**：`{"member_id", "role", "status", "client_type", "encrypted_profile",
"created_at", "approved_at"}`。`pending` 状态的成员也可以调用。

**`PATCH /v1/groups/{gid}/me`**：`{"encrypted_member_profile": "…"}`，返回 `204`。

**`POST /v1/groups/{gid}/leave`**：`{"delete_posts": false}`，返回 `204`。群主不能退群，返回
`409 owner_cannot_leave`（应先转让或解散）。退群后状态为 `left`，并断开该成员的 Hub 路由。
`pending` 状态的成员也可以调用，用来撤回入群申请：撤回后不再计入待审批人数，群主再批准返回 `409 not_pending`。
退群或撤回后，该 `member_secret` 调用任何成员接口都返回 `403 member_left`。

### 9.3 邀请

- **`GET …/invites`**：群主看全部；`allow_member_invite` 打开时，普通成员只看自己创建的。
  `{"invites": [{"invite_id", "created_by", "max_uses", "used_count", "expire_at", "revoked", "created_at"}]}`。
- **`POST …/invites`**：创建者是群主，或在 `allow_member_invite` 打开时为普通成员。请求
  `{"max_uses": 0 | 1..10000, "ttl_seconds": 0 | 3600..2592000}`（0 表示不限）。
  响应 `201 {"invite_id", "invite_code", "max_uses", "expire_at", "created_at"}`。**`invite_code` 只在这里返回一次。**
  每群最多 200 个未作废的邀请。
- **`DELETE …/invites/{iid}`**（群主或创建者）：作废，返回 `204`，可重复调用。

### 9.4 成员管理

- **`GET …/members?limit=L&after_created_at=T&after_member_id=M`**：`{"members": [{"member_id", "role", "status",
  "client_type", "encrypted_profile", "created_at", "approved_at", "last_seen_at", "online", "invite_id"}],
  "has_more": false, "next_cursor": {"after_created_at", "after_member_id"}}`。普通成员只看 `active` 成员，
  且看不到 `invite_id`；群主还能看到 `pending` 成员。`online` 表示该成员有一条已 `group_auth` 的 WS 连接。
  按 `(created_at, member_id)` 升序分页：`L` 默认 200，最大 1000；`after_created_at` 与 `after_member_id`
  必须同时出现（取自上一页的 `next_cursor`），否则 `400 invalid_request`。单页 `encrypted_profile` 累计约 3 MiB
  时提前截断（首项总能放下），保证响应 < 4 MiB。`next_cursor` 只在 `has_more: true` 时出现。
  **客户端必须循环拉取直到 `has_more: false`**；只读第一页的旧客户端在大群里只能看到前一页成员。
- **`POST …/members/{mid}/approve`**（群主）：把 `pending` 改为 `active`，不改 `used_count`；对非 `pending`
  成员返回 `409 not_pending`。
- **`POST …/members/{mid}/reject`**（群主）：同一事务内把 `pending` 改为 `rejected`，并回退
  `used_count = MAX(0, used_count - 1)`；对非 `pending` 成员返回 `409 not_pending`。
- **`DELETE …/members/{mid}?delete_posts=true|false&revoke_invite=true|false`**（群主，不能踢自己）：状态改为
  `kicked`，返回 `204`。可选同时删除其帖子（合并成一条 `posts_bulk_deleted` 事件）、作废其所用邀请码。
  **同一 SQLite 事务内**完成：复核群主身份 → 改状态 → 删除其绑定码 → 作废邀请码（可选）→ 删帖并写墓碑（可选）→
  写入 `posts_bulk_deleted`（有帖子被删时）与 `member_kicked` 事件。任一步失败整体回滚并返回 `5xx`，**绝不**在删帖
  失败时返回 `204`。提交后才统一清除 Hub 路由并广播事件。
  被踢成员的 WS 连接收到 `group_revoked{reason:"kicked"}`，路由立即清除，所有 `handoff_token` 立即失效。
  `POST …/leave` 的 `delete_posts` 同样与 `left` 状态、`member_left` 事件在同一事务内提交。
- **`POST …/transfer-owner`**（群主）：`{"member_id": "…"}`。目标必须是 `active` 的 `plugin` 成员，否则返回
  `409 invalid_target`。**同一事务内**复核调用者仍是 `active` 群主（否则 `403 owner_only`）、交换角色、更新
  `groups.owner_member_id` 并写入 `owner_transferred` 事件；广播的就是该事务写入的事件。

### 9.5 帖子

`posts_ver` 是每个群的变更计数器。发帖、更新、删帖、淘汰、失效反馈变化时都执行
`change_ver = ++posts_ver`，并写入该帖（或其墓碑）。

**`GET …/posts?since_ver=N&limit=L`** 或 **`GET …/posts?cursor=C&limit=L`**：按 `change_ver` 升序返回变更。
`L` 默认 200，最大 500；密文累计超过 2 MiB 时提前截断。每一页的 `posts_ver`、`tomb_gc_ver`、帖子与墓碑都在
**同一个只读事务（一致快照）**内读取。

```json
{"posts_ver": 118, "reset": false, "has_more": true, "next_since_ver": 64,
 "full": true, "snapshot_ver": 118, "next_cursor": "v1.118.64",
 "posts": [{"post_id", "seq", "author_member_id", "revision", "change_ver", "encrypted_card",
            "manifest_size", "invalid_reports", "my_report", "created_at", "updated_at"}],
 "deleted_post_ids": ["…"], "online": {"<post_id>": 3}}
```

两种模式：

- **全量快照**（`since_ver=0`、发生 `reset`、或带 `cursor`）：响应 `full: true`，`snapshot_ver` 为快照上界。
  `has_more: true` 时返回不透明的 `next_cursor`（格式 `v1.<snapshot_ver>.<after>`，客户端原样回传为 `?cursor=`）；
  带 `cursor` 时忽略 `since_ver`，只返回 `after < change_ver <= snapshot_ver` 的条目，**不再比对 `tomb_gc_ver`**，
  因此墓碑 GC 后继续翻页不会反复触发 `reset: true`（修复超过 200 条老帖时第二页死循环）。快照期间被修改 / 删除的帖子
  会移出窗口，由随后从 `snapshot_ver` 开始的增量同步补上。格式不合法的 `cursor` 返回 `400 invalid_request`；
  越界或不属于本群的 `cursor` 视为 `reset: true` 并从头开始新快照。
- **增量同步**（`since_ver = N > 0` 且不带 `cursor`）：返回 `N < change_ver <= posts_ver` 的帖子与墓碑，`full: false`，
  不返回 `next_cursor`。`N` 比已被 GC 的墓碑范围还旧（`N < tomb_gc_ver`）或大于 `posts_ver` 时，返回
  `reset: true` 并转为全量快照。

客户端同步流程：`since_ver=0`（或收到 `reset: true`）→ 丢弃本地列表 → 跟随 `next_cursor` 直到 `has_more: false` →
记下最后一页的 `next_since_ver`（= `snapshot_ver`）→ 之后用 `since_ver` 增量同步。若连续两页 `reset: true`
或游标没有前进，客户端必须停止并报告同步未完成，不得把未完成的同步当成功。

- `next_since_ver` 语义不变（`has_more` 时为本页最后一条的 `change_ver`，否则为上界），旧客户端按它继续拉取
  不会漏数据。
- `online` 是当前在线保种人数的实时快照，覆盖该群全部帖子（只列非 0 项），不受 `since_ver` 影响。

**`POST …/posts`**：`{"post_id", "revision": 1, "encrypted_card", "encrypted_manifest"}`，作者为调用者。
每成员每小时最多 `RATE_GROUP_POST_PER_HOUR` 次（超限返回 `429 rate_limited`）。同一事务内：若单帖清单大于
`MAX_GROUP_STORAGE_MB` 则返回 `413 too_large`；否则在帖子数 `>= min(max_posts, MAX_POSTS_PER_GROUP)`，
或总清单字节数加上本帖后超出上限时，按 `updated_at ASC, seq ASC` 依次淘汰最老的帖子（写入墓碑），直到能放下
为止，再插入新帖。响应 `201 {"post_id", "seq", "revision": 1, "change_ver", "evicted_post_ids": ["…"]}`。

**`GET …/posts/{pid}`**（成员或 `X-Handoff-Token`）：返回列表项的全部字段，外加 `encrypted_manifest` 与
`online_seeders`。

**`PUT …/posts/{pid}`**（仅作者）：`{"revision": 当前值 + 1, "encrypted_card", "encrypted_manifest"}`
（两份密文都必须用新的 `revision` 重新加密），版本号不对返回 `409 version_conflict`。存储配额检查同发帖，但不淘汰
本帖。同一事务内清空该帖的失效反馈。成功后 Hub 清除该帖全部保种路由，保种方核对后按新 `revision` 重新注册。
响应 `200 {"revision", "change_ver"}`。

**`DELETE …/posts/{pid}`**（作者或群主）：写入墓碑，清除路由，返回 `204`。

**`POST` / `DELETE …/posts/{pid}/report-invalid`**（`active` 成员）：登记或撤销「115 已和谐（`unavailable`）」
反馈，可重复调用，返回 `204`。`invalid_reports` 只统计当前 `revision` 的反馈。

**`POST …/posts/{pid}/handoff-token`**（`active` 成员）：`200 {"handoff_token", "expire_at", "max_expire_at"}`（§8.1）。

**`POST …/posts/{pid}/handoff-refresh`**（仅 `X-Handoff-Token`）：校验未过期令牌、成员仍 `active` 且帖子仍存在，按同一 `max_exp` 滑动续期 30 分钟，返回 `200 {"handoff_token", "expire_at", "max_expire_at"}`（§8.1）。每 `(gid, member)` 每分钟最多 30 次（超限返回 `429 rate_limited`）。

### 9.6 群 Challenge

**`POST …/posts/{pid}/challenge`**（成员或 `X-Handoff-Token`）：

```json
{"item_id": "12", "start": 1048576, "end": 1179647, "ts": 1733500123, "mac": "<64 hex>",
 "avoid": ["<provider_ref>"]}
```

`item_id` 按 §5.4 校验，区间校验同 `dc115-v1`。`avoid` 可选，最多 6 项。每个 `(gid, member)` 每小时最多
`RATE_GROUP_CHALLENGE_PER_HOUR` 次（超限返回 `429 rate_limited`）。

Hub 的选择与重试（总预算 `CHALLENGE_TIMEOUT_SEC`，默认 28 秒）：

1. 锁内筛选下一个候选（轮询）：声明持有该 `item_id`、不在本次 `tried` 中、不对应 `avoid` 里的 provider_ref、
   未被隔离、在途请求少于上限，且其注册的 `revision` 不低于 Hub 已知的该帖最新已提交 `revision`（帖子已删除则
   不路由）。登记在途后，在锁外等待；
2. 单次等待 `min(剩余, 12s)`；
3. `ok: true` → 若在途期间该帖已被更新到更高 `revision` 或被删除，丢弃该应答（视为 `error`）并换下一个候选；
   否则生成随机 `provider_ref`（`b64u` 16 字节，在内存中保存 5 分钟，映射到
   `(conn, 保种 member, 发起 challenge 的 requester_member_id, gid, pid)`），返回 `200 {"sha1", "provider_ref"}`；
4. `bad_request` / `rejected` → 立即返回，不再重试；
5. 其他失败（`clock_skew` / `not_found` / `busy` / `limit_exceeded` / `error` / 发送队列满 / 单次超时 / 断线）
   → 加入 `tried`；剩余时间 ≥ 3 秒且尝试次数未满 6 次时换下一个候选；
6. 全部失败时，按以下优先级返回最有诊断意义的错误：`clock_skew` > `limit_exceeded` > `provider_busy` >
   `challenge_timeout` > `provider_error` > `item_not_found`。一个候选都没有时返回 `503 seed_offline`。

**客户端如何判定坏保种者**（插件与油猴脚本一致，2.11）：本轮提交给 115 的 `sign_val` 来自群 challenge（带
`provider_ref`），而 115 的下一轮返回 2 / 1 / 7 以外的失败（登录失效、网络错误、响应不可解析除外）：
- **明确确认的校验值拒绝**（`status == 0` 且 `statuscode == 701` 或明确提示二次校验 / 签名 / SHA1 校验失败，且非频控 / 配额 / 目录错误）：把该 `provider_ref` 加入本文件的 `avoid`、调用 `challenge-feedback` 隔离并计入举报，再从头重新握手；
- **其他未知失败**（如 `status == 9`、缺 `status`、空错误或频控等）：允许把该 `provider_ref` 加入本文件的 `avoid` 换下一个保种者重试，但**不调用 `challenge-feedback`**，避免冤枉诚实的保种者。
同一文件最多换 3 个不同的保种者。下一轮再次要求区间校验（status 7）按正常的下一轮处理（115 可能合法地连续要求多轮校验，受最多 3 轮握手限制），改为要求真实上传（status 1）按 `unavailable` 处理，登录失效、网络错误等也都不归咎于保种者。
`invalid_handoff_token` 只有在令牌被伪造（格式 / HMAC 不对）时才计入 `(gid, IP)` 的失败次数；
真实但已过期、路径不符或成员已被移出的令牌直接返回 403，不计数。

**`POST …/posts/{pid}/challenge-feedback`**（成员或 `X-Handoff-Token`）：`{"provider_ref": "…"}`，**始终返回
`204`**（未知、过期、已用过或不属于调用者的 ref 也一样，避免被当成探测接口）。

- **归属绑定**：`provider_ref` 绑定发起该 challenge 的成员（`X-Handoff-Token` 调用时为令牌中的成员）。只有该成员
  的反馈生效；其他成员提交的反馈被忽略，且**不消耗**该 ref（防止第三方抢先作废）。
- **单次消费**：生效的反馈立即消费该 ref，重放无效。因此每个举报者需要自己的 challenge 产生的 ref。
- 生效后，该 ref 对应的连接在该帖上被隔离 1 小时。Relay 在内存中按 `(gid, 被举报成员)` 记录 24 小时内的不同
  举报者，第 3 个不同举报者出现时写入一条群主专属的 `provider_misbehaving` 事件（`ref_id = 被举报 member_id`）。
  保种者举报自己只隔离、不计数。每次反馈占用一次 challenge 配额。
- **内存上限**：`provider_ref`（默认 50000）、隔离项（20000）、举报目标（20000）与单目标举报者（64）均有全局容量
  上限；超限时在有限扫描（每次最多 256 项）内优先淘汰过期项，否则淘汰任意一项。连接断开时只清理该连接自己的条目，
  不在锁内遍历全局表。

### 9.7 事件

**`GET …/events?after_id=N&limit=L`**（`L` 默认 100，最大 500）：
`{"events": [{"event_id", "event_type", "ref_id", "meta", "created_at"}], "last_event_id", "has_more", "truncated"}`。
只返回调用者角色可见的事件（`target_role` 为空或等于调用者角色）。每群只保留最近 1000 条，`N` 早于保留范围时
`truncated: true`。

`meta` 只含非敏感明文（`seq`、`revision`、`author_member_id`、`count`、`reason` 等），**不含**标题等任何密文内容；
Bot 播报所需的标题由群主插件从本地解密缓存中取。

| `event_type` | 可见范围 | `ref_id` |
|---|---|---|
| `post_created` / `post_updated` / `post_deleted` | 全员 | `post_id` |
| `posts_bulk_deleted` | 全员 | 空；`meta = {count, reason: "evicted" \| "kicked" \| "left"}` |
| `profile_updated` | 全员 | 空 |
| `member_joined` / `member_left` / `member_kicked` | 全员 | `member_id` |
| `owner_transferred` | 全员 | 新群主 `member_id` |
| `member_pending` / `member_rejected` | 群主 | `member_id` |
| `bind_code_registered` | 群主 | `member_id` |
| `provider_misbehaving` | 群主 | 被举报的 `member_id` |

### 9.8 远程指令与绑定码

- **`POST …/commands`**（群主）：`{"target_member_id", "cmd_id", "encrypted_cmd"}`。目标必须是 `active` 的
  `plugin` 成员，且有一条已 `group_auth` 该群的在线连接，否则返回 `503 target_offline`。Relay 下推
  `group_cmd`，最多等 15 秒：收到回执返回 `200 {"encrypted_reply"}`，超时返回 `504 command_timeout`。
  每个群主每分钟最多 30 次。
- **`POST …/bind-codes`**（`active` 的 `plugin` 成员，只能登记自己）：`{"encrypted_bind"}`，返回 `204`。
  每个成员只保留最新一条（覆盖旧的），10 分钟后过期；写入 `bind_code_registered` 事件。写事务内复核该成员仍为
  `active`（否则 `403 member_inactive`）。
- **`GET …/bind-codes?limit=L&after_created_at=T&after_member_id=M`**（群主）：
  `{"bind_codes": [{"member_id", "encrypted_bind", "digest", "expire_at", "created_at"}], "has_more": false,
  "next_cursor": {"after_created_at", "after_member_id"}}`。只返回未过期、且成员仍为 `active` 的绑定码。
  `digest = hex(SHA-256(encrypted_bind 解码后的字节))`（64 位小写十六进制），是该条绑定码的唯一版本标识。
  按 `(created_at, member_id)` 升序分页：`L` 默认 200，最大 500；`after_created_at` 与 `after_member_id` 必须同时
  出现（取自上一页的 `next_cursor`），否则 `400 invalid_request`；单页密文累计约 3 MiB 时提前截断（首项总能放下）。
  客户端必须循环拉取直到 `has_more: false`。
- **`DELETE …/bind-codes/{mid}?digest=<64 hex>`**（群主）：**原子一次性核销**。`digest` 也可放在请求头
  `X-Bind-Digest`，必须原样回传 `GET …/bind-codes` 返回的值；缺失或格式不对返回 `400 invalid_request`。
  Relay 在**同一写事务内**：复核调用者仍是 `active` 群主（否则 `403 owner_only` / `403 member_inactive`）→
  校验存储的绑定码 `digest` 一致、未过期、该成员仍为 `active` → 条件删除并确认 `RowsAffected == 1`。
  成功返回 `204`；**没有删除任何行**（从未登记、已过期、已被新码覆盖、已被核销过、成员已不再 `active`）返回
  `404 bind_code_not_found`。**不再幂等**：同一条码最多只能被核销一次，并发核销只有一个返回 `204`。
  客户端（插件 Bot `/bind`）**只有在收到 `204` 后**才可落盘绑定；收到 `404 bind_code_not_found` 或网络错误时
  不得视为绑定成功。

---

## 10. WebSocket 帧（复用 `/v1/ws`）

群帧与 `dc115-v1` 的 `register` / `challenge` 帧共用同一条连接，互不影响。只有 `plugin` 成员可以 `group_auth`。

**限流**：`group_auth` / `group_register` / `group_unregister` 使用独立的令牌桶（突发 20，每秒补 2），不与
`register` 共用；超限以 1008 关闭连接。所有帧 ≤ 64 KiB，客户端按 JSON 字节数 < 60 KiB 分块发送。

### 10.1 客户端 → Relay

```json
{"type": "group_auth", "groups": [{"group_id": "…", "member_secret": "…"}]}
{"type": "group_register", "groups": [{"group_id": "…", "posts": [{"post_id": "…", "revision": 3, "items": "all" | "1-200,305"}]}]}
{"type": "group_unregister", "groups": [{"group_id": "…", "post_ids": ["…"]}]}
{"type": "challenge_result", "req_id": "…", "ok": true, "sha1": "…"}
{"type": "group_cmd_result", "req_id": "…", "encrypted_reply": "…"}
```

- `group_auth`：每帧最多 50 个群，每条连接累计最多 `MAX_GROUPS_PER_CONN` 个。对同一群重复认证是幂等的。
  认证失败计入 `(gid, IP)` 失败次数。
- `group_register`：只能注册本连接已认证的群；对同一 `(连接, 帖子)` 重复注册时整体替换 `items`；每条连接
  累计最多 `MAX_GROUP_POSTS_PER_CONN` 个帖子。
- `group_unregister`：省略 `post_ids` 表示释放该群全部帖子，**并**取消该群的认证（不再接收它的事件）。
- 群 challenge 的应答复用 `challenge_result` 帧，`code` 增加 `clock_skew`（§6）。

### 10.2 Relay → 客户端

```json
{"type": "group_auth_ack", "accepted": [{"group_id", "member_id", "role", "posts_ver", "profile_version", "last_event_id"}],
 "rejected": [{"group_id", "reason": "kicked" | "left" | "rejected" | "pending" | "dissolved" | "not_found" | "not_plugin" | "too_many_groups" | "rate_limited" | "retry_later"}]}
{"type": "group_register_ack", "accepted": [{"group_id", "post_id"}],
 "rejected": [{"group_id", "post_id", "reason": "not_found" | "stale_revision" | "not_authed" | "bad_items" | "too_many_posts"}]}
{"type": "group_challenge", "req_id", "group_id", "post_id", "item_id", "start", "end", "ts", "mac"}
{"type": "group_event", "group_id", "event": {"event_id", "event_type", "ref_id", "meta", "created_at"}}
{"type": "group_resync", "group_id"}
{"type": "group_revoked", "group_id", "reason": "kicked" | "left" | "dissolved"}
{"type": "group_cmd", "req_id", "group_id", "cmd_id", "encrypted_cmd"}
```

- **临时与永久拒绝原因（2.3）**：
  - **临时 / 可重试**：`"rate_limited"`（该群 + 出口 IP 的认证失败次数已达上限，处于锁定窗口内）、
    `"retry_later"`（认证期间 Hub 授权 / 撤权代次反复变化，重试次数耗尽）、`"too_many_groups"`（本连接已认证的群数达到上限）。
    客户端收到这些原因时**必须保留凭证并退避重试**，不得永久停用该群或清除凭证。
  - **永久失效**：`"kicked"` / `"left"` / `"rejected"` / `"dissolved"` / `"not_found"`，客户端据此停用该群。
  - `"pending"` 表示仍在等待审批；`"not_plugin"` 表示该成员不是插件客户端，不能通过 WebSocket 保种。
  - 认证锁定期间即使凭证正确也返回 `"rate_limited"`，不再返回 `"not_found"`。
- 凭证错误统一报 `not_found`，不单独报凭证错误。`group_auth_ack` 带上各群的当前版本号，客户端只对版本有变化的群
  做 HTTP 增量拉取，避免多群重连时集中请求触发 429。
- **ack 分帧**：`group_auth_ack` / `group_register_ack` 按序列化后的字节数分帧，每帧严格 ≤ 60 KiB（例如 2000 条
  `stale_revision` 拒绝约 71 KiB，会被拆成多帧）。除最后一帧外每帧带 `"more": true`，最后一帧不带 `more`；每帧都含
  `accepted` 与 `rejected` 两个数组（可为空），条目顺序与不分帧时一致（先全部 `accepted`，再全部 `rejected`）。
  内容放得下一帧时，帧与旧格式逐字节相同。客户端应把每帧独立处理（或按 `more` 拼接），不得假设一次请求只有一帧 ack。
- **认证与撤权的一致性**：Relay 在 `group_auth` 查库之前记录 Hub 的撤权代次；若查库与挂入 Hub 之间该成员（或整个群）
  被踢出 / 退群 / 转让 / 解散，挂入会被拒绝并重新查库，ack 中返回成员当前状态（如 `kicked` / `dissolved`），旧认证
  不会回流挂回 Hub。
- **注册与帖子更新的一致性**：Hub 为每个帖子记录最新已提交的 `revision`（或已删除标记）。`group_register` 的
  `revision` 低于该值返回 `stale_revision`，帖子已删除返回 `not_found`；帖子更新后 Hub 只清除旧 `revision` 的路由，
  已按新 `revision` 注册的保种者保留路由。
- **事件广播永远不踢断慢连接**：`group_event` 非阻塞入队，队列满时直接丢弃，并给该连接标记
  `resync_needed`；队列有空位时补发一条 `group_resync`，客户端据此按 `since_ver` / `after_id` 补拉。
  ack 等控制帧仍沿用现有行为（队列满时断开连接）。
- 收到 `group_revoked` 后，Relay 已清除该群的认证与路由，客户端应更新本地状态并停止保种。

---

## 11. 错误码与限额

在 `PROTOCOL.md` §4 的错误码基础上新增：

| HTTP | `error` | 含义 |
|---|---|---|
| 400 | `invalid_request` / `invalid_range` | 请求格式不对 / 区间非法 |
| 403 | `group_create_disabled` / `invalid_create_token` | 本 Relay 未开放建群 / 建群口令错误 |
| 403 | `invalid_member_secret` / `member_pending` / `member_kicked` / `member_left` / `member_rejected` | §9.0 |
| 403 | `member_inactive` | 鉴权通过后、写事务内复核时操作人已不是 `active`（§9.0） |
| 404 | `bind_code_not_found` | 绑定码核销未删除任何行：未登记 / 已过期 / 已被覆盖 / 已核销 / 成员不再 `active`（§9.8） |
| 403 | `owner_only` / `not_author` / `invalid_invite` / `invalid_handoff_token` | 无权限 / 不是作者 / 邀请无效 / 令牌无效 |
| 403 | `challenge_rejected` / `clock_skew` / `share_limit_exceeded` | 保种方拒绝 / 时钟相差超过 5 分钟 / 保种方配额用尽 |
| 404 | `group_not_found` / `post_not_found` / `member_not_found` / `invite_not_found` / `item_not_found` | 不存在 |
| 409 | `already_exists` / `version_conflict` / `not_pending` / `invalid_target` / `owner_cannot_leave` | 冲突 |
| 410 | `group_dissolved` | 群已解散（墓碑期内） |
| 413 | `too_large` | 密文或请求体超限 |
| 429 | `rate_limited` / `too_many_attempts` / `too_many_pending` / `provider_busy` | 限流 |
| 502 | `provider_error` | 保种方出错或应答格式不对 |
| 503 | `seed_offline` / `target_offline` | 没有在线保种者 / 指令目标不在线 |
| 504 | `challenge_timeout` / `command_timeout` | 超时 |

| 环境变量 | 默认值 | 说明 |
|---|---|---|
| `GROUP_CREATE_TOKEN` | 空 | 建群口令 |
| `ALLOW_OPEN_GROUP_CREATE` | `false` | 口令为空时是否允许任何人建群 |
| `GROUP_TOKEN_SECRET` | 空（自动生成并持久化） | `handoff_token` 的 HMAC 密钥（hex） |
| `RATE_GROUP_CREATE_PER_HOUR` | `5` | 每 IP 每小时建群次数 |
| `RATE_GROUP_POST_PER_HOUR` | `60` | 每成员每小时发帖次数 |
| `RATE_GROUP_CHALLENGE_PER_HOUR` | `600` | 每 `(gid, member)` 每小时群 challenge 次数 |
| `MAX_POSTS_PER_GROUP` | `500` | 单群帖子上限（群主可在 1 ~ 此值之间调整） |
| `MAX_GROUP_STORAGE_MB` | `100` | 单群加密清单总量上限 |
| `MAX_GROUPS_PER_CONN` | `50` | 每条 WS 连接可认证的群数 |
| `MAX_GROUP_POSTS_PER_CONN` | `2000` | 每条 WS 连接可保种的帖子数 |
| `MAX_PENDING_PER_GROUP` | `50` | 单群待审批成员上限 |
| `GROUP_TOMBSTONE_DAYS` | `7` | 解散群 / 删帖墓碑保留天数 |
