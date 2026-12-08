'use strict';
// dc115-v1 协议（PROTOCOL.md §1–§3、§4.5 challenge mac）：链接解析、密钥派生、清单解密与校验。
// 参考实现：testdata/gen_vectors.py。key / enc_key / mac_key / 提取码只在本地使用，不外发。

const { utf8Encode, utf8Decode, toHex, b64Decode, b64uDecode, concatBytes } = require('./bytes');
const { sha256, hmacSha256Hex, hkdfSha256, aesGcmDecrypt } = require('./digest');

const SALT = utf8Encode('dc115-salt-v1');
const AAD = utf8Encode('dc115-manifest-v1');
const MAX_PAYLOAD = 2097152; // §3.2：解码后的封包 ≤ 2 MiB，且 > 29 字节
const MIN_PAYLOAD = 1 + 12 + 16;
const MAX_JSON_BYTES = 16 * 1024 * 1024; // §3.2：解压后 ≤ 16 MiB，边解压边限长（防 gzip 炸弹）
// §3.1 上限（与 testdata/gen_vectors.py 一致），长度按 Unicode 码点计
const MAX_ITEMS = 5000;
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

async function gunzip(bytes, maxOut) {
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
      throw new ManifestError('too_large', '清单解压后过大');
    }
    chunks.push(value);
  }
  return concatBytes(...chunks);
}

async function decryptManifest(encKey, encryptedManifest) {
  let payload;
  try {
    payload = b64Decode(encryptedManifest);
  } catch (e) {
    throw new ManifestError('bad_payload', '清单密文不是合法的 Base64');
  }
  if (payload.length > MAX_PAYLOAD) throw new ManifestError('bad_payload', '清单密文超过 2 MiB');
  if (payload.length <= MIN_PAYLOAD) throw new ManifestError('bad_payload', '清单密文过短');
  if (payload[0] !== 0x01) throw new ManifestError('bad_payload', `不支持的清单封包版本 ${payload[0]}`);
  let gz;
  try {
    gz = await aesGcmDecrypt(encKey, payload.subarray(1, 13), payload.subarray(13), AAD);
  } catch (e) {
    throw new ManifestError('decrypt_failed', '解密失败：链接不完整或提取码错误');
  }
  let obj;
  try {
    obj = JSON.parse(utf8Decode(await gunzip(gz, MAX_JSON_BYTES)));
  } catch (e) {
    if (e instanceof ManifestError) throw e;
    throw new ManifestError('bad_manifest', `清单无法解析：${e.message}`);
  }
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

module.exports = {
  SHA1_RE, PREID_END, ManifestError, MAX_JSON_BYTES,
  asciiStrip, parseLink, parseLegacyLines, parseShareInput,
  deriveKeys, rawKeyFromLink, decryptManifest, validateManifest, challengeMac,
};
