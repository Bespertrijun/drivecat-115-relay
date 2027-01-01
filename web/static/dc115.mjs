// dc115-v1 protocol helpers (PROTOCOL.md §1–§3) for browsers and Node 22+.
// Pure functions over WebCrypto, CompressionStream/DecompressionStream and
// TextEncoder — no DOM access, so this module is unit-tested in Node against
// testdata/vectors.json.

const te = new TextEncoder();
const SALT = te.encode('dc115-salt-v1');
const AAD = te.encode('dc115-manifest-v1');

/** Max decoded encrypted_manifest payload (PROTOCOL.md §3.2); it must also be > 29 bytes. */
export const MAX_PAYLOAD_BYTES = 2 * 1024 * 1024;
/** Max decompressed manifest JSON (§3.2), enforced while decompressing (gzip-bomb guard). */
export const MAX_PLAINTEXT_BYTES = 16 * 1024 * 1024;
/** §3.1 limits (same as testdata/gen_vectors.py). Lengths are in Unicode code points. */
export const MAX_ITEMS = 100000;
export const MAX_EMPTY_DIRS = 5000;
export const MAX_PATH_SEGMENTS = 32;
export const MAX_SEGMENT_CHARS = 255;
export const MAX_PATH_CHARS = 1024;

/** Error with a machine-readable code. */
export class Dc115Error extends Error {
  constructor(code, message) {
    super(message || code);
    this.name = 'Dc115Error';
    this.code = code;
  }
}

function subtle() {
  const s = globalThis.crypto && globalThis.crypto.subtle;
  if (!s) throw new Dc115Error('no_webcrypto', '当前环境不支持 WebCrypto（浏览器需通过 HTTPS 访问）');
  return s;
}

// ---------- encoding helpers ----------

// PROTOCOL.md §1/§2: "whitespace" means exactly the six ASCII characters
// \t \n \v \f \r and space. String.prototype.trim() and Python's bare
// str.strip() also remove Unicode spaces (U+3000, U+00A0, trim() even U+FEFF),
// which are significant in an extraction code, so they must not be used.
const ASCII_WS_RE = /^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g;

/** Strip only the six ASCII whitespace characters from both ends. */
export function asciiStrip(s) {
  return String(s).replace(ASCII_WS_RE, '');
}

export function concatBytes(...parts) {
  let n = 0;
  for (const p of parts) n += p.length;
  const out = new Uint8Array(n);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

export function toHex(bytes) {
  let s = '';
  for (const b of bytes) s += b.toString(16).padStart(2, '0');
  return s;
}

export function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || /[^0-9a-fA-F]/.test(hex)) throw new Dc115Error('bad_hex');
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

/** Standard padded base64 → bytes (strict alphabet and padding). */
export function b64Decode(s) {
  if (typeof s !== 'string' || s.length % 4 !== 0 || !/^[A-Za-z0-9+/]*={0,2}$/.test(s)) {
    throw new Dc115Error('bad_base64', 'base64 格式错误');
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** bytes → standard padded base64. */
export function b64Encode(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
  }
  return btoa(bin);
}

/** Unpadded base64url → bytes. */
export function b64uDecode(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) {
    throw new Dc115Error('bad_base64', 'base64url 格式错误');
  }
  const std = s.replace(/-/g, '+').replace(/_/g, '/');
  return b64Decode(std + '='.repeat((4 - (std.length % 4)) % 4));
}

/** bytes → unpadded base64url. */
export function b64uEncode(bytes) {
  return b64Encode(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

// ---------- links (§1) ----------

/** share_id: 12 × [A-Za-z0-9]. */
export function isValidShareId(s) {
  return typeof s === 'string' && /^[A-Za-z0-9]{12}$/.test(s);
}

/** key: 22 base64url characters decoding to exactly 16 bytes. */
export function isValidKey(s) {
  if (typeof s !== 'string' || !/^[A-Za-z0-9_-]{22}$/.test(s)) return false;
  try {
    return b64uDecode(s).length === 16;
  } catch {
    return false;
  }
}

/** Parse "a=1&b=2" into a Map (no percent-decoding; later keys win). */
export function parsePairs(text) {
  const out = new Map();
  for (const part of String(text).split('&')) {
    if (!part) continue;
    const i = part.indexOf('=');
    if (i < 0) out.set(part, '');
    else out.set(part.slice(0, i), part.slice(i + 1));
  }
  return out;
}

/** Parse location.hash ("#k=…") into a Map. */
export function parseFragment(hash) {
  return parsePairs(String(hash || '').replace(/^#/, ''));
}

/**
 * Python urllib.parse.unquote: runs of %XX are decoded as UTF-8 with
 * errors="replace"; malformed escapes stay literal; "+" is not a space.
 */
export function pyUnquote(text) {
  return String(text).replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = new Uint8Array(run.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.substr(i * 3 + 1, 2), 16);
    return new TextDecoder('utf-8').decode(bytes);
  });
}

// PROTOCOL.md §1 relay grammar: http(s)://host[:port] with at most one
// trailing "/"; host is ASCII letters/digits/"-"/"." or a bracketed IPv6
// literal; port 1..65535; scheme case-insensitive. Same as _RELAY_URL_RE in
// testdata/gen_vectors.py. No "m" flag, so "$" only matches at the very end.
const RELAY_URL_RE = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?\/?$/i;

/** Is `url` an acceptable relay base (PROTOCOL.md §1)? */
export function isValidRelayUrl(url) {
  const m = RELAY_URL_RE.exec(url);
  if (!m) return false;
  return m[1] === undefined || (Number(m[1]) >= 1 && Number(m[1]) <= 65535);
}

/** "HTTPS://Host:443/" → "https://Host:443" (scheme lowercased, trailing "/" removed). */
function canonicalRelay(url) {
  const i = url.indexOf('://');
  return url.slice(0, i).toLowerCase() + url.slice(i).replace(/\/$/, '');
}

/**
 * Parse a web short link or dc115:// compact code (PROTOCOL.md §1).
 * Returns {kind, share_id, key_b64u, relay} or {error}; mirrors parse_link()
 * in testdata/gen_vectors.py. Legacy 115:// lines are not handled here.
 * Only the six ASCII whitespace characters are trimmed (§1).
 */
export function parseLink(input) {
  const text = asciiStrip(String(input));
  const lower = text.toLowerCase();
  if (lower.startsWith('dc115://')) {
    let body = text.slice('dc115://'.length);
    let key = '';
    const hashAt = body.indexOf('#');
    if (hashAt >= 0) {
      key = body.slice(hashAt + 1);
      body = body.slice(0, hashAt);
    }
    let shareId = body;
    let query = '';
    const qAt = body.indexOf('?');
    if (qAt >= 0) {
      shareId = body.slice(0, qAt);
      query = body.slice(qAt + 1);
    }
    let relay = null;
    if (query) {
      const params = parsePairs(query);
      if (params.has('r')) {
        const raw = pyUnquote(params.get('r'));
        if (!isValidRelayUrl(raw)) return { error: 'invalid_relay' };
        relay = canonicalRelay(raw);
      }
    }
    if (!isValidShareId(shareId)) return { error: 'invalid_share_id' };
    if (!isValidKey(key)) return { error: 'invalid_key' };
    return { kind: 'dc115', share_id: shareId, key_b64u: key, relay };
  }
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    // Literal split per §1 (no URL parser that rewrites the input):
    // fragment after the first "#", query from the first "?" before it,
    // then host[:port] up to the first "/", the rest is the path.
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
    const key = parsePairs(fragment).get('k') ?? '';
    if (!isValidShareId(shareId)) return { error: 'invalid_share_id' };
    if (!isValidKey(key)) return { error: 'invalid_key' };
    const relay = `${scheme}://${netloc}`;
    if (!isValidRelayUrl(relay)) return { error: 'invalid_relay' };
    return { kind: 'web', share_id: shareId, key_b64u: key, relay };
  }
  return { error: 'unrecognized' };
}

/** Build the canonical web short link. `origin` is scheme://host[:port]. */
export function shareLink(origin, shareId, keyB64u) {
  return `${String(origin).replace(/\/+$/, '')}/s/${shareId}#k=${keyB64u}`;
}

/** Userscript hand-off URL (the link travels in the fragment, never sent to 115). */
export function handoffUrl(link) {
  return `https://115.com/#dc115=${encodeURIComponent(link)}`;
}

/** Official userscript install URL (must stay in sync with clients/userscript/src/metadata.txt). */
export const USERSCRIPT_INSTALL_URL =
  'https://raw.githubusercontent.com/Bespertrijun/drivecat-115-relay/main/clients/userscript/dist/dc115-rapid.user.js';

// ---------- key derivation (§2) ----------

/**
 * Derive {encKey, macKey, authToken} from the 16-byte raw key and the
 * extraction code (§2: only the six ASCII whitespace characters are stripped
 * from the ends — U+3000, U+00A0, U+FEFF etc. are part of the code; no Unicode
 * normalisation; case-sensitive; "" when none).
 */
export async function deriveKeys(rawK, pwd = '') {
  if (!(rawK instanceof Uint8Array) || rawK.length !== 16) throw new Dc115Error('invalid_key', '密钥必须是 16 字节');
  const pwdBytes = te.encode(asciiStrip(pwd ?? ''));
  const s = subtle();
  const base = await s.importKey('raw', rawK, 'HKDF', false, ['deriveBits']);
  const hkdf = async (label) => new Uint8Array(await s.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: SALT, info: concatBytes(te.encode(label), pwdBytes) }, base, 256));
  const encKey = await hkdf('dc115-enc-v1:');
  const macKey = await hkdf('dc115-mac-v1:');
  const digest = await s.digest('SHA-256', concatBytes(te.encode('dc115-auth-v1:'), encKey));
  return { encKey, macKey, authToken: toHex(new Uint8Array(digest)) };
}

/** Challenge MAC (§4.5): hex HMAC-SHA256(mac_key, "dc115-challenge-v1|sid|item|start|end|ts"). */
export async function challengeMac(macKey, shareId, itemId, start, end, ts) {
  const s = subtle();
  const key = await s.importKey('raw', macKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const msg = `dc115-challenge-v1|${shareId}|${itemId}|${start}|${end}|${ts}`;
  return toHex(new Uint8Array(await s.sign('HMAC', key, te.encode(msg))));
}

// ---------- manifest envelope (§3.2) ----------

async function readAll(stream, maxBytes) {
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw new Dc115Error('too_large', '清单解压后过大');
    }
    chunks.push(value);
  }
  return concatBytes(...chunks);
}

/** gunzip with an output size cap. */
export async function gunzip(bytes, maxBytes = MAX_PLAINTEXT_BYTES) {
  try {
    return await readAll(new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip')), maxBytes);
  } catch (e) {
    if (e instanceof Dc115Error) throw e;
    throw new Dc115Error('bad_gzip', '清单解压失败');
  }
}

/** gzip (RFC 1952). */
export async function gzip(bytes) {
  return readAll(new Blob([bytes]).stream().pipeThrough(new CompressionStream('gzip')), Infinity);
}

async function aesKey(encKey, usage) {
  if (!(encKey instanceof Uint8Array) || encKey.length !== 32) throw new Dc115Error('invalid_key', 'enc_key 必须是 32 字节');
  return subtle().importKey('raw', encKey, { name: 'AES-GCM' }, false, [usage]);
}

/** Decrypt encrypted_manifest (base64) to the manifest JSON text. */
export async function decryptManifestText(encKey, encryptedManifest, maxPlainBytes = MAX_PLAINTEXT_BYTES) {
  let payload;
  try {
    payload = b64Decode(encryptedManifest);
  } catch {
    throw new Dc115Error('bad_payload', '清单密文格式错误');
  }
  if (payload.length <= 1 + 12 + 16 || payload.length > MAX_PAYLOAD_BYTES) {
    throw new Dc115Error('bad_payload', '清单密文长度不合法');
  }
  if (payload[0] !== 0x01) throw new Dc115Error('unsupported_version', `不支持的封包版本 ${payload[0]}`);
  const key = await aesKey(encKey, 'decrypt');
  let gz;
  try {
    gz = new Uint8Array(await subtle().decrypt(
      { name: 'AES-GCM', iv: payload.subarray(1, 13), additionalData: AAD, tagLength: 128 }, key, payload.subarray(13)));
  } catch {
    throw new Dc115Error('decrypt_failed', '解密失败：链接不完整或提取码错误');
  }
  const plain = await gunzip(gz, maxPlainBytes);
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(plain);
  } catch {
    throw new Dc115Error('invalid_manifest', '清单不是合法的 UTF-8');
  }
}

/** Decrypt, parse and validate (§3.1) a manifest. */
export async function openManifest(encKey, encryptedManifest) {
  const text = await decryptManifestText(encKey, encryptedManifest);
  let obj;
  try {
    obj = JSON.parse(text);
  } catch {
    throw new Dc115Error('invalid_manifest', '清单不是合法的 JSON');
  }
  return validateManifest(obj);
}

/** Encrypt manifest JSON text (used by tests and tools; senders normally live elsewhere). */
export async function encryptManifest(encKey, jsonText, nonce = globalThis.crypto.getRandomValues(new Uint8Array(12))) {
  if (!(nonce instanceof Uint8Array) || nonce.length !== 12) throw new Dc115Error('bad_nonce');
  const gz = await gzip(te.encode(jsonText));
  const key = await aesKey(encKey, 'encrypt');
  const ct = new Uint8Array(await subtle().encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: AAD, tagLength: 128 }, key, gz));
  return b64Encode(concatBytes(Uint8Array.of(0x01), nonce, ct));
}

// ---------- manifest validation (§3.1) ----------

const HEX40 = /^[0-9a-f]{40}$/;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function hasOwn(o, k) {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Number of Unicode code points (Python len(); never s.length). */
function codePoints(s) {
  let n = 0;
  for (const _ of s) n++; // eslint-disable-line no-unused-vars
  return n;
}

/**
 * Is `s` longer than `max` code points? A code point is 1 or 2 UTF-16 units,
 * so s.length decides most cases without walking a possibly huge string.
 */
function tooLong(s, max) {
  if (s.length <= max) return false;
  return s.length > 2 * max || codePoints(s) > max;
}

/** Returns why `p` is not a valid relative path (§3.1), or null when it is. */
export function pathError(p) {
  if (typeof p !== 'string' || p === '') return '路径为空或不是字符串';
  // Length first: everything below is then bounded by MAX_PATH_CHARS.
  if (tooLong(p, MAX_PATH_CHARS)) return `路径超过 ${MAX_PATH_CHARS} 个字符`;
  if (p.startsWith('/') || p.endsWith('/')) return '路径不能以 / 开头或结尾';
  if (p.includes('\0') || p.includes('\\')) return '路径含 NUL 或反斜杠';
  const segs = p.split('/');
  if (segs.length > MAX_PATH_SEGMENTS) return `路径超过 ${MAX_PATH_SEGMENTS} 层`;
  for (const seg of segs) {
    if (seg === '') return '路径含空段';
    if (seg === '.' || seg === '..') return '路径含 . 或 .. 段';
    if (tooLong(seg, MAX_SEGMENT_CHARS)) return `路径中有一段超过 ${MAX_SEGMENT_CHARS} 个字符`;
  }
  return null;
}

/**
 * Validate a parsed manifest object per PROTOCOL.md §3.1 (same decisions as
 * validate_manifest() in testdata/gen_vectors.py). Throws
 * Dc115Error('invalid_manifest') with a Chinese message on the first
 * violation; returns the object unchanged. Unknown keys are ignored.
 *
 * Note: JSON.parse cannot tell 1 from 1.0, so integer-valued floats in the
 * JSON text are accepted where the Python reference would reject them.
 */
export function validateManifest(m) {
  const fail = (msg) => {
    throw new Dc115Error('invalid_manifest', `清单不合法：${msg}`);
  };
  if (!isObject(m)) fail('不是 JSON 对象');
  if (m.v !== 1) fail('v 必须是整数 1');
  if (typeof m.title !== 'string' || tooLong(m.title, 200)) fail('title 必须是不超过 200 个字符的字符串');
  if (!Number.isSafeInteger(m.created_at) || m.created_at < 0) fail('created_at 必须是 0 ~ 2^53−1 的整数（Unix 秒）');
  if (!Array.isArray(m.items) || m.items.length < 1 || m.items.length > MAX_ITEMS) fail(`items 必须是 1~${MAX_ITEMS} 项的数组`);
  const ids = new Set();
  const files = new Set();
  m.items.forEach((it, i) => {
    const where = `items[${i}]`;
    if (!isObject(it)) fail(`${where} 不是对象`);
    if (typeof it.id !== 'string' || it.id === '' || tooLong(it.id, 32)) fail(`${where}.id 必须是 1~32 个字符的字符串`);
    if (ids.has(it.id)) fail(`${where}.id 重复`);
    ids.add(it.id);
    const pe = pathError(it.path);
    if (pe) fail(`${where}.path：${pe}`);
    if (files.has(it.path)) fail(`${where}.path 重复`);
    files.add(it.path);
    if (!Number.isSafeInteger(it.size) || it.size < 0) fail(`${where}.size 必须是 0 ~ 2^53−1 的整数`);
    if (typeof it.sha1 !== 'string' || !HEX40.test(it.sha1)) fail(`${where}.sha1 必须是 40 位小写十六进制`);
    // preid: absent or "" = none; null is not allowed.
    if (hasOwn(it, 'preid') && it.preid !== '' && !(typeof it.preid === 'string' && HEX40.test(it.preid))) {
      fail(`${where}.preid 必须为空串或 40 位小写十六进制`);
    }
  });
  const dirs = new Set();
  if (hasOwn(m, 'empty_dirs')) {
    if (!Array.isArray(m.empty_dirs)) fail('empty_dirs 必须是数组');
    if (m.empty_dirs.length > MAX_EMPTY_DIRS) fail(`empty_dirs 最多 ${MAX_EMPTY_DIRS} 项`);
    m.empty_dirs.forEach((d, i) => {
      const pe = pathError(d);
      if (pe) fail(`empty_dirs[${i}]：${pe}`);
      if (dirs.has(d)) fail(`empty_dirs[${i}] 重复`);
      if (files.has(d)) fail(`empty_dirs[${i}] 与文件路径相同`);
      dirs.add(d);
    });
  }
  // A file path must not be a proper ancestor of another file or empty-dir
  // path ("a" vs "a/b"); an empty dir above files is fine.
  for (const p of [...files, ...dirs]) {
    for (let at = p.indexOf('/'); at >= 0; at = p.indexOf('/', at + 1)) {
      const parent = p.slice(0, at);
      if (files.has(parent)) fail(`路径冲突：“${parent}”既是文件又是“${p}”的上级目录`);
    }
  }
  return m;
}

// ---------- presentation helpers ----------

/**
 * Build a directory tree: {name, dirs: Map<name, dir>, files: [{name, size, item}],
 * size, count, isEmptyDir}. size/count aggregate all descendants. Iterative
 * (no recursion), so even an unvalidated very deep path cannot overflow the stack.
 */
export function buildTree(manifest) {
  const mk = (name) => ({ name, dirs: new Map(), files: [], size: 0, count: 0, isEmptyDir: false });
  const root = mk('');
  const ensure = (parts) => {
    let d = root;
    for (const name of parts) {
      let c = d.dirs.get(name);
      if (!c) {
        c = mk(name);
        d.dirs.set(name, c);
      }
      d = c;
    }
    return d;
  };
  for (const it of manifest.items) {
    const parts = it.path.split('/');
    const name = parts.pop();
    ensure(parts).files.push({ name, size: it.size, item: it });
  }
  for (const p of manifest.empty_dirs || []) ensure(p.split('/')).isEmptyDir = true;
  // Pre-order list of directories; walking it backwards visits children before parents.
  const order = [];
  for (const stack = [root]; stack.length;) {
    const d = stack.pop();
    order.push(d);
    for (const c of d.dirs.values()) stack.push(c);
  }
  for (let i = order.length - 1; i >= 0; i--) {
    const d = order[i];
    let size = 0;
    let count = 0;
    for (const c of d.dirs.values()) {
      size += c.size;
      count += c.count;
    }
    for (const f of d.files) {
      size += f.size;
      count++;
    }
    d.size = size;
    d.count = count;
  }
  return root;
}

const collator = new Intl.Collator('zh-CN', { numeric: true, sensitivity: 'base' });

/** Sorted [subdirs, files] of a tree node (natural order). */
export function sortedChildren(dir) {
  const dirs = [...dir.dirs.values()].sort((a, b) => collator.compare(a.name, b.name));
  const files = [...dir.files].sort((a, b) => collator.compare(a.name, b.name));
  return [dirs, files];
}

/** Human-readable size with binary units. */
export function formatSize(n) {
  if (!Number.isFinite(n) || n < 0) return '-';
  if (n < 1024) return `${n} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB', 'EB'];
  let v = n;
  let i = -1;
  do {
    v /= 1024;
    i++;
  } while (v >= 1024 && i < units.length - 1);
  return `${v.toFixed(v < 10 ? 2 : v < 100 ? 1 : 0)} ${units[i]}`;
}
