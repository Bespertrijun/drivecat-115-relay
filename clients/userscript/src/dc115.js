'use strict';
// dc115-v1 协议（PROTOCOL.md §1–§3、§4.5 challenge mac）：链接解析、密钥派生、清单解密与校验；
// 以及群组单帖交接（GROUPS_PROTOCOL.md §4–§6、§8）：交接载荷解码、封包解密、帖子清单 / 卡片校验、群 challenge mac。
// 参考实现：testdata/gen_vectors.py。key / enc_key / mac_key / 提取码 / 帖子密钥只在本地使用，不外发。

const { utf8Encode, utf8Decode, toHex, b64Decode, b64uDecode, b64uDecodeStrict, concatBytes } = require('./bytes');
const { sha256, hmacSha256Hex, hkdfSha256, aesGcmDecrypt } = require('./digest');

const SALT = utf8Encode('dc115-salt-v1');
const AAD = utf8Encode('dc115-manifest-v1');
const MAX_PAYLOAD = 2097152; // §3.2：解码后的封包 ≤ 2 MiB，且 > 29 字节
const MIN_PAYLOAD = 1 + 12 + 16;
const MAX_JSON_BYTES = 16 * 1024 * 1024; // §3.2：解压后 ≤ 16 MiB，边解压边限长（防 gzip 炸弹）
// §3.1 上限（与 testdata/gen_vectors.py 一致），长度按 Unicode 码点计
const MAX_ITEMS = 100000;
const MAX_EMPTY_DIRS = 5000;
const MAX_PATH_SEGMENTS = 32;
const MAX_SEGMENT_CHARS = 255;
const MAX_PATH_CHARS = 1024;
const SHA1_RE = /^[0-9a-f]{40}$/;
const PREID_END = 131071;

// §1/§2：「空白」只指 6 个 ASCII 字符 \t \n \v \f \r 和空格。String.prototype.trim()
// 与 Python 默认的 str.strip() 还会去掉 U+3000、U+00A0（trim() 连 U+FEFF 也去）等
// Unicode 空白，而这些在提取码里是有效字符，所以不能用。
const STRIP_RE = /^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g;

/** 只去掉首尾的 6 个 ASCII 空白字符。 */
function asciiStrip(text) {
  return String(text).replace(STRIP_RE, '');
}

class ManifestError extends Error {
  constructor(code, message) {
    super(message || code);
    this.code = code;
  }
}

// ── 链接（§1） ───────────────────────────────────────────────────────────

/** dict(p.partition("=")[::2] for p in s.split("&") if p) */
function splitPairs(text) {
  const out = new Map();
  for (const part of text.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq < 0) out.set(part, '');
    else out.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return out;
}

/** Python urllib.parse.unquote：%XX 连续段按 UTF-8（errors=replace）解码，不把 + 当空格。 */
function pyUnquote(text) {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = new Uint8Array(run.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.substr(i * 3 + 1, 2), 16);
    return new TextDecoder('utf-8').decode(bytes);
  });
}

// §1 Relay 地址语法：http(s)://host[:port]，最多一个结尾 /；host 只能是 ASCII 字母数字 "-" "."，
// 或方括号 IPv6 字面量；端口 1~65535；scheme 不分大小写。与 gen_vectors._RELAY_URL_RE 相同。
// 不带 m 标志，"$" 只匹配串尾（不会放过结尾换行）。
const RELAY_URL_RE = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?\/?$/i;

function validRelayUrl(url) {
  const m = RELAY_URL_RE.exec(url);
  if (!m) return false;
  return m[1] === undefined || (Number(m[1]) >= 1 && Number(m[1]) <= 65535);
}

/** "HTTPS://Host:443/" → "https://Host:443"（scheme 转小写、去掉结尾 /，主机名保持原样）。 */
function canonicalRelay(url) {
  const i = url.indexOf('://');
  return url.slice(0, i).toLowerCase() + url.slice(i).replace(/\/$/, '');
}

function validShareId(text) {
  return /^[A-Za-z0-9]{12}$/.test(text);
}

function validKey(text) {
  if (!/^[A-Za-z0-9_-]{22}$/.test(text)) return false;
  try {
    return b64uDecode(text).length === 16;
  } catch (e) {
    return false;
  }
}

/**
 * 解析网页短链 / dc115:// 紧凑码，结果格式与 testdata/vectors.json 的 links[].expected 相同。
 * 首尾只去掉 6 个 ASCII 空白（§1）。
 */
function parseLink(input) {
  const text = asciiStrip(input);
  const lower = text.toLowerCase();
  if (lower.startsWith('dc115://')) {
    let body = text.slice('dc115://'.length);
    let key = '';
    const hashAt = body.indexOf('#');
    if (hashAt >= 0) {
      key = body.slice(hashAt + 1);
      body = body.slice(0, hashAt);
    }
    const qAt = body.indexOf('?');
    const shareId = qAt >= 0 ? body.slice(0, qAt) : body;
    const query = qAt >= 0 ? body.slice(qAt + 1) : '';
    let relay = null;
    if (query) {
      const params = splitPairs(query);
      if (params.has('r')) {
        const raw = pyUnquote(params.get('r'));
        if (!validRelayUrl(raw)) return { error: 'invalid_relay' };
        relay = canonicalRelay(raw);
      }
    }
    if (!validShareId(shareId)) return { error: 'invalid_share_id' };
    if (!validKey(key)) return { error: 'invalid_key' };
    return { kind: 'dc115', share_id: shareId, key_b64u: key, relay };
  }
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    // §1 按字面切分（不用会改写输入的 URL 解析器）：第一个 # 之后是 fragment，
    // 其前第一个 ? 起是 query（忽略），剩余部分第一个 / 之前是 host[:port]，之后是路径。
    const sep = text.indexOf('://');
    const scheme = text.slice(0, sep).toLowerCase();
    let rest = text.slice(sep + 3);
    let fragment = '';
    const h = rest.indexOf('#');
    if (h >= 0) {
      fragment = rest.slice(h + 1);
      rest = rest.slice(0, h);
    }
    const q = rest.indexOf('?');
    if (q >= 0) rest = rest.slice(0, q);
    const slash = rest.indexOf('/');
    const netloc = slash >= 0 ? rest.slice(0, slash) : rest;
    const path = slash >= 0 ? rest.slice(slash) : '';
    const segs = path.replace(/\/+$/, '').split('/');
    if (segs.length !== 3 || segs[1] !== 's') return { error: 'not_a_share_link' };
    const shareId = segs[2];
    const key = splitPairs(fragment).get('k') || '';
    if (!validShareId(shareId)) return { error: 'invalid_share_id' };
    if (!validKey(key)) return { error: 'invalid_key' };
    const relay = `${scheme}://${netloc}`;
    if (!validRelayUrl(relay)) return { error: 'invalid_relay' };
    return { kind: 'web', share_id: shareId, key_b64u: key, relay };
  }
  return { error: 'unrecognized' };
}

/**
 * 旧格式：每行 `115://{path}|{size}|{sha1}[|{preid}]`。path 里允许出现 `|`（从右往左解析）。
 * 返回 { kind: 'legacy', manifest } 或 { error, line }。
 */
function parseLegacyLines(input) {
  const lines = String(input).split(/\r?\n/).map(asciiStrip).filter(Boolean);
  if (!lines.length) return { error: 'empty' };
  const items = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.toLowerCase().startsWith('115://')) return { error: 'invalid_legacy_line', line: i + 1 };
    const parts = line.slice('115://'.length).split('|');
    const hex40 = /^[0-9a-fA-F]{40}$/;
    let preid = '';
    if (parts.length >= 4 && hex40.test(parts[parts.length - 1]) && hex40.test(parts[parts.length - 2])
      && /^\d+$/.test(parts[parts.length - 3])) {
      preid = parts.pop().toLowerCase();
    }
    if (parts.length < 3) return { error: 'invalid_legacy_line', line: i + 1 };
    const sha1 = parts.pop();
    const sizeText = parts.pop();
    const path = parts.join('|').replace(/^\/+|\/+$/g, '');
    const size = Number(sizeText);
    if (!hex40.test(sha1) || !/^\d+$/.test(sizeText) || !Number.isSafeInteger(size)) {
      return { error: 'invalid_legacy_line', line: i + 1 };
    }
    items.push({ id: String(i + 1), path, size, sha1: sha1.toLowerCase(), preid });
  }
  try {
    return { kind: 'legacy', manifest: validateManifest({ v: 1, title: '', created_at: 0, items }) };
  } catch (e) {
    return { error: 'invalid_legacy_manifest', message: e.message };
  }
}

/** 用户输入：网页短链 / dc115:// 紧凑码（取第一行）或旧格式多行。 */
function parseShareInput(input) {
  const text = asciiStrip(input || '');
  if (!text) return { error: 'empty' };
  const firstLine = asciiStrip(text.split(/\r?\n/)[0]);
  if (/^115:\/\//i.test(firstLine)) return parseLegacyLines(text);
  return parseLink(firstLine);
}

// ── 密钥派生（§2） ─────────────────────────────────────────────────────

async function deriveKeys(rawK, pwd) {
  if (!(rawK instanceof Uint8Array) || rawK.length !== 16) throw new Error('raw_k must be 16 bytes');
  const pwdBytes = utf8Encode(asciiStrip(pwd || ''));
  const encKey = await hkdfSha256(rawK, SALT, concatBytes(utf8Encode('dc115-enc-v1:'), pwdBytes), 32);
  const macKey = await hkdfSha256(rawK, SALT, concatBytes(utf8Encode('dc115-mac-v1:'), pwdBytes), 32);
  const authToken = toHex(await sha256(concatBytes(utf8Encode('dc115-auth-v1:'), encKey)));
  return { encKey, macKey, authToken };
}

function rawKeyFromLink(link) {
  return b64uDecode(link.key_b64u);
}

// ── 清单（§3） ─────────────────────────────────────────────────────────

async function gunzip(bytes, maxOut, label = '清单') {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxOut) {
      await reader.cancel().catch(() => {});
      throw new ManifestError('too_large', `${label}解压后过大`);
    }
    chunks.push(value);
  }
  return concatBytes(...chunks);
}

function formatLimit(bytes) {
  return bytes % 1048576 === 0 ? `${bytes / 1048576} MiB` : `${bytes / 1024} KiB`;
}

/**
 * 打开封包 b64std(0x01 || nonce(12) || AES-256-GCM(key, nonce, gzip(json), aad))，返回 JSON.parse 的结果。
 * dc115-v1 清单（§3.2）与群组各类密文（GROUPS_PROTOCOL.md §4）共用：解码后 > 29 字节、首字节 0x01、
 * 不超过 maxPayload；边解压边限长（maxPlain）。
 * @param {object} o
 * @param {string} o.label 错误信息里的对象名（如「清单」「帖子卡片」）
 * @param {string} o.decryptFailed 解密失败（tag 不符）时的说明
 * @param {boolean} [o.keepBom] 解压后的文本保留开头的 BOM（JSON.parse 会拒绝它，与 Python json.loads 一致）
 */
async function openEnvelope(key, text, aad, { maxPayload, maxPlain, label, decryptFailed, keepBom = false }) {
  let payload;
  try {
    payload = b64Decode(text);
  } catch (e) {
    throw new ManifestError('bad_payload', `${label}密文不是合法的 Base64`);
  }
  if (payload.length > maxPayload) throw new ManifestError('bad_payload', `${label}密文超过 ${formatLimit(maxPayload)}`);
  if (payload.length <= MIN_PAYLOAD) throw new ManifestError('bad_payload', `${label}密文过短`);
  if (payload[0] !== 0x01) throw new ManifestError('bad_payload', `不支持的${label}封包版本 ${payload[0]}`);
  let gz;
  try {
    gz = await aesGcmDecrypt(key, payload.subarray(1, 13), payload.subarray(13), aad);
  } catch (e) {
    throw new ManifestError('decrypt_failed', decryptFailed);
  }
  try {
    return JSON.parse(utf8Decode(await gunzip(gz, maxPlain, label), keepBom));
  } catch (e) {
    if (e instanceof ManifestError) throw e;
    throw new ManifestError('bad_manifest', `${label}无法解析：${e.message}`);
  }
}

async function decryptManifest(encKey, encryptedManifest) {
  const obj = await openEnvelope(encKey, encryptedManifest, AAD, {
    maxPayload: MAX_PAYLOAD,
    maxPlain: MAX_JSON_BYTES,
    label: '清单',
    decryptFailed: '解密失败：链接不完整或提取码错误',
  });
  return validateManifest(obj);
}

function pathError(path) {
  if (typeof path !== 'string' || !path) return '路径为空';
  // 先查长度：后面的 split / 逐段检查就都限定在 MAX_PATH_CHARS 以内
  if (tooLong(path, MAX_PATH_CHARS)) return `路径超过 ${MAX_PATH_CHARS} 个字符`;
  if (path.startsWith('/') || path.endsWith('/')) return '路径不能以 / 开头或结尾';
  if (path.includes('\x00') || path.includes('\\')) return '路径含非法字符';
  const segs = path.split('/');
  if (segs.length > MAX_PATH_SEGMENTS) return `路径超过 ${MAX_PATH_SEGMENTS} 层`;
  for (const seg of segs) {
    if (!seg) return '路径含空段';
    if (seg === '.' || seg === '..') return '路径含 . 或 ..';
    if (tooLong(seg, MAX_SEGMENT_CHARS)) return `路径中有一段超过 ${MAX_SEGMENT_CHARS} 个字符`;
  }
  return null;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function hasOwn(o, k) {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Unicode 码点数（= Python len()；不能用 s.length）。 */
function codePoints(s) {
  let n = 0;
  for (const _ of s) n++; // eslint-disable-line no-unused-vars
  return n;
}

/** s 是否超过 max 个码点。一个码点占 1~2 个 UTF-16 单元，多数情况只看 s.length 就能判定，不必遍历超长串。 */
function tooLong(s, max) {
  if (s.length <= max) return false;
  return s.length > 2 * max || codePoints(s) > max;
}

/**
 * 按 §3.1 校验（判定与 gen_vectors.validate_manifest 一致），任何一项不合法整体拒绝，
 * 抛 ManifestError('invalid_manifest')；合法时返回规范化副本（preid 统一为字符串，未知字段丢弃）。
 * 注：JSON.parse 区分不了 1 与 1.0，所以 JSON 文本里的 1.0 这类整数值浮点数会被当作整数接受。
 */
function validateManifest(m) {
  const fail = (msg) => {
    throw new ManifestError('invalid_manifest', `清单不合法：${msg}`);
  };
  if (!isPlainObject(m)) fail('不是对象');
  if (m.v !== 1) fail(`不支持的版本 ${JSON.stringify(m.v)}（v 必须是整数 1）`);
  if (typeof m.title !== 'string' || tooLong(m.title, 200)) fail('title 必须是不超过 200 个字符的字符串');
  if (!Number.isSafeInteger(m.created_at) || m.created_at < 0) fail('created_at 必须是 0 ~ 2^53−1 的整数（Unix 秒）');
  if (!Array.isArray(m.items) || m.items.length < 1 || m.items.length > MAX_ITEMS) fail(`items 必须是 1~${MAX_ITEMS} 项的数组`);

  const ids = new Set();
  const files = new Set();
  const items = m.items.map((it, idx) => {
    const where = `items[${idx}]`;
    if (!isPlainObject(it)) fail(`${where} 不是对象`);
    if (typeof it.id !== 'string' || !it.id || tooLong(it.id, 32)) fail(`${where}.id 必须是 1~32 个字符的字符串`);
    if (ids.has(it.id)) fail(`${where}.id 重复`);
    ids.add(it.id);
    const perr = pathError(it.path);
    if (perr) fail(`${where}.path ${perr}`);
    if (files.has(it.path)) fail(`${where}.path 重复`);
    files.add(it.path);
    if (!Number.isSafeInteger(it.size) || it.size < 0) fail(`${where}.size 必须是 0 ~ 2^53−1 的整数`);
    if (typeof it.sha1 !== 'string' || !SHA1_RE.test(it.sha1)) fail(`${where}.sha1 必须是 40 位小写十六进制`);
    // preid：省略或 "" 表示没有；null 不合法
    const preid = hasOwn(it, 'preid') ? it.preid : '';
    if (typeof preid !== 'string' || (preid && !SHA1_RE.test(preid))) fail(`${where}.preid 必须为空串或 40 位小写十六进制`);
    return { id: it.id, path: it.path, size: it.size, sha1: it.sha1, preid };
  });

  const emptyDirs = hasOwn(m, 'empty_dirs') ? m.empty_dirs : [];
  if (!Array.isArray(emptyDirs)) fail('empty_dirs 必须是数组');
  if (emptyDirs.length > MAX_EMPTY_DIRS) fail(`empty_dirs 最多 ${MAX_EMPTY_DIRS} 项`);
  const dirs = new Set();
  for (const [idx, d] of emptyDirs.entries()) {
    const perr = pathError(d);
    if (perr) fail(`empty_dirs[${idx}] ${perr}`);
    if (dirs.has(d)) fail(`empty_dirs[${idx}] 重复`);
    if (files.has(d)) fail(`empty_dirs[${idx}] 与文件路径相同`);
    dirs.add(d);
  }

  // 文件路径不能是另一个文件或空目录的上级（"a" 与 "a/b" 冲突）；空目录是文件的上级则允许
  for (const p of [...files, ...dirs]) {
    for (let at = p.indexOf('/'); at >= 0; at = p.indexOf('/', at + 1)) {
      const parent = p.slice(0, at);
      if (files.has(parent)) fail(`路径冲突：“${parent}”既是文件又是“${p}”的上级目录`);
    }
  }

  return { v: 1, title: m.title, created_at: m.created_at, items, empty_dirs: [...dirs] };
}

// ── challenge（§4.5） ───────────────────────────────────────────────────

function challengeMac(macKey, shareId, itemId, start, end, ts) {
  return hmacSha256Hex(macKey, `dc115-challenge-v1|${shareId}|${itemId}|${start}|${end}|${ts}`);
}

// ── 群组单帖交接（GROUPS_PROTOCOL.md §4–§6、§8） ─────────────────────────
// 油猴脚本只拿到单帖级的 post_enc_key / post_mac_key 与短期 handoff_token（§8），不接触 group_key。

const GROUP_ID_RE = /^[A-Za-z0-9]{12}$/; // group_id / post_id / member_id（§1）
const HANDOFF_TOKEN_RE = /^[A-Za-z0-9_.-]{1,512}$/;
const MAX_HANDOFF_BYTES = 4096; // 交接 JSON 上限（与 gen_vectors.decode_handoff 一致）
const ITEM_ID_RE = /^[1-9][0-9]{0,9}$/;
const MAX_ITEM_ID = 2147483647;
// §4：各类密文的（解码后封包上限, 解压后上限）
const SEAL_LIMITS = Object.freeze({
  profile: [64 << 10, 256 << 10],
  member: [16 << 10, 64 << 10],
  card: [32 << 10, 128 << 10],
  manifest: [MAX_PAYLOAD, MAX_JSON_BYTES],
  cmd: [16 << 10, 64 << 10],
  reply: [16 << 10, 64 << 10],
  bind: [8 << 10, 32 << 10],
});
const SEAL_LABELS = Object.freeze({
  profile: '群资料', member: '成员资料', card: '帖子卡片', manifest: '帖子清单', cmd: '远程指令', reply: '指令回执', bind: '绑定码',
});

function validGroupId(text) {
  return typeof text === 'string' && GROUP_ID_RE.test(text);
}

/** §5.4：items[].id 必须是规范十进制整数 1~2147483647（无前导零、正负号、空白）。 */
function validItemId(text) {
  return typeof text === 'string' && ITEM_ID_RE.test(text) && Number(text) <= MAX_ITEM_ID;
}

/**
 * §8：解码 `#dc115g=` 之后的交接载荷 b64u(紧凑 JSON {"v":1,"r","g","p","t","ek","mk"})。严格校验：
 * b64u 无填充且规范、v 是整数 1、r 是规范化的 Relay origin（scheme 小写、无结尾 /）、g / p 为 12 位 [A-Za-z0-9]、
 * t 只含 [A-Za-z0-9_.-] 且 ≤ 512、ek / mk 恰好 32 字节。任何一项不合法都返回 {error: 'invalid_handoff'}（不区分原因）。
 * 成功结果对应 testdata/group_vectors.json 的 handoff_decode[].expected，只是两把密钥是字节而不是 hex。
 */
function decodeHandoff(text) {
  const bad = { error: 'invalid_handoff' };
  if (typeof text !== 'string' || text.length > Math.ceil((MAX_HANDOFF_BYTES * 4) / 3)) return bad;
  let d;
  try {
    const raw = b64uDecodeStrict(text);
    if (!raw.length || raw.length > MAX_HANDOFF_BYTES) return bad;
    d = JSON.parse(utf8Decode(raw, true));
  } catch (e) {
    return bad;
  }
  if (!isPlainObject(d) || d.v !== 1) return bad;
  const { r, g, p, t } = d;
  if (typeof r !== 'string' || !validRelayUrl(r) || r !== canonicalRelay(r)) return bad;
  if (!validGroupId(g) || !validGroupId(p)) return bad;
  if (typeof t !== 'string' || !HANDOFF_TOKEN_RE.test(t)) return bad;
  let encKey;
  let macKey;
  try {
    encKey = b64uDecodeStrict(d.ek, 32);
    macKey = b64uDecodeStrict(d.mk, 32);
  } catch (e) {
    return bad;
  }
  return { relay: r, group_id: g, post_id: p, handoff_token: t, enc_key: encKey, mac_key: macKey };
}

/**
 * §4：打开群组密文 b64std(0x01 || nonce || AES-256-GCM(key, nonce, gzip(json), aad))，返回 JSON.parse 的结果
 * （明文结构由调用方另行校验）。封包与解压上限按 kind 取 SEAL_LIMITS；解密失败不回退去尝试别的 AAD。
 * @param {keyof SEAL_LIMITS} kind
 * @param {string} aad 例如 `dc115-g-manifest-v1|{gid}|{pid}|{author}|{revision}`
 */
async function openSealed(kind, key, sealed, aad) {
  const limits = SEAL_LIMITS[kind];
  if (!limits) throw new Error(`unknown sealed kind: ${kind}`);
  const label = SEAL_LABELS[kind];
  return openEnvelope(key, sealed, utf8Encode(aad), {
    maxPayload: limits[0],
    maxPlain: limits[1],
    label,
    decryptFailed: `${label}解密失败：交接链接里的密钥不对，或数据已被篡改`,
    keepBom: true,
  });
}

/** §5.4：完全按 dc115-v1 §3.1 校验，另外 items[].id 必须是规范十进制 1~2147483647。返回规范化副本。 */
function validateGroupManifest(m) {
  const out = validateManifest(m);
  for (const [idx, it] of out.items.entries()) {
    if (!validItemId(it.id)) {
      throw new ManifestError('invalid_manifest', `清单不合法：items[${idx}].id 必须是 1~2147483647 的规范十进制整数`);
    }
  }
  return out;
}

/** 字符串、不含 \x00、码点数在 [lo, hi] 内（gen_vectors._text_ok）。 */
function textOk(value, lo, hi) {
  return typeof value === 'string' && !value.includes('\x00') && !tooLong(value, hi) && (lo <= 0 || codePoints(value) >= lo);
}

function intIn(value, lo, hi) {
  return Number.isSafeInteger(value) && value >= lo && value <= hi;
}

/**
 * §5.3 帖子卡片校验（判定与 gen_vectors.validate_card 一致），不合法抛 ManifestError('invalid_card')；
 * 合法时返回规范化副本（未知字段丢弃）。
 */
function validateCard(c) {
  const fail = (msg) => {
    throw new ManifestError('invalid_card', `帖子卡片不合法：${msg}`);
  };
  if (!isPlainObject(c) || c.v !== 1) fail('v 必须是整数 1');
  if (!textOk(c.title, 1, 200)) fail('title 必须是 1~200 个字符');
  if (!textOk(c.description, 0, 4000)) fail('description 最多 4000 个字符');
  if (!Array.isArray(c.tags) || c.tags.length > 16) fail('tags 必须是最多 16 项的数组');
  const seen = new Set();
  for (const [idx, tag] of c.tags.entries()) {
    // 1~32 个字符、不含 ","、两端没有 ASCII 空白（接收方不做规范化）、互不重复（区分大小写）
    if (!textOk(tag, 1, 32) || tag.includes(',') || tag !== asciiStrip(tag) || seen.has(tag)) fail(`tags[${idx}] 不合法`);
    seen.add(tag);
  }
  if (!intIn(c.file_count, 1, MAX_ITEMS)) fail(`file_count 必须是 1~${MAX_ITEMS} 的整数`);
  if (!intIn(c.total_size, 0, Number.MAX_SAFE_INTEGER)) fail('total_size 必须是 0 ~ 2^53−1 的整数');
  if (typeof c.is_series !== 'boolean') fail('is_series 必须是布尔值');
  if (!textOk(c.change_summary, 0, 500)) fail('change_summary 最多 500 个字符');
  if (!intIn(c.created_at, 0, Number.MAX_SAFE_INTEGER) || !intIn(c.updated_at, 0, Number.MAX_SAFE_INTEGER)
    || c.created_at > c.updated_at) {
    fail('created_at / updated_at 必须是整数且 created_at ≤ updated_at');
  }
  return {
    v: 1, title: c.title, description: c.description, tags: [...c.tags], file_count: c.file_count, total_size: c.total_size,
    is_series: c.is_series, change_summary: c.change_summary, created_at: c.created_at, updated_at: c.updated_at,
  };
}

/**
 * §5.3：卡片的 file_count / total_size 必须与同版本清单一致。
 * （各 size ≤ 2^53−1：真实总和不超过安全整数时浮点累加是精确的，超过时累加结果 ≥ 2^53，必然不等。）
 */
function cardMatchesManifest(card, manifest) {
  return card.file_count === manifest.items.length
    && card.total_size === manifest.items.reduce((acc, it) => acc + it.size, 0);
}

/**
 * 解密并校验 GET /v1/groups/{gid}/posts/{pid} 返回的卡片与清单（§4、§5.3、§5.4）。
 * AAD 里的作者与 revision 取自 Relay 的响应：Relay 改不了它们（AAD 不符即解密失败），
 * 但仍可能整体返回一个旧版本（§4 防回滚由调用方比对本机见过的最高 revision）。
 * @returns {Promise<{card: object, manifest: object}>}
 */
async function openGroupPost(encKey, { groupId, postId, authorMemberId, revision, encryptedCard, encryptedManifest }) {
  if (!validGroupId(groupId) || !validGroupId(postId) || !validGroupId(authorMemberId)
    || !Number.isSafeInteger(revision) || revision < 1) {
    throw new ManifestError('bad_payload', '帖子信息不完整（群 / 帖子 / 作者 ID 或版本号不合法）');
  }
  const ctx = `${groupId}|${postId}|${authorMemberId}|${revision}`;
  const card = validateCard(await openSealed('card', encKey, encryptedCard, `dc115-g-card-v1|${ctx}`));
  const manifest = validateGroupManifest(await openSealed('manifest', encKey, encryptedManifest, `dc115-g-manifest-v1|${ctx}`));
  if (!cardMatchesManifest(card, manifest)) {
    throw new ManifestError('invalid_card', '帖子卡片不合法：file_count / total_size 与清单不一致');
  }
  return { card, manifest };
}

/** §6：mac = hex_lower(HMAC-SHA256(post_mac_key, "dc115-g-challenge-v1|{gid}|{pid}|{item_id}|{start}|{end}|{ts}"))。 */
function groupChallengeMac(postMacKey, groupId, postId, itemId, start, end, ts) {
  return hmacSha256Hex(postMacKey, `dc115-g-challenge-v1|${groupId}|${postId}|${itemId}|${start}|${end}|${ts}`);
}

module.exports = {
  SHA1_RE, PREID_END, ManifestError, MAX_JSON_BYTES, SEAL_LIMITS,
  asciiStrip, parseLink, parseLegacyLines, parseShareInput,
  deriveKeys, rawKeyFromLink, decryptManifest, validateManifest, challengeMac,
  validGroupId, validItemId, decodeHandoff, openSealed, validateGroupManifest, validateCard, cardMatchesManifest,
  openGroupPost, groupChallengeMac,
};
