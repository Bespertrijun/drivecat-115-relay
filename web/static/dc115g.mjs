// dc115-group-v1 protocol helpers (GROUPS_PROTOCOL.md §0–§8) for browsers and
// Node 22+. Pure functions over WebCrypto, DecompressionStream and
// TextEncoder — no DOM access, so this module is unit-tested in Node against
// testdata/group_vectors.json. dc115-v1 primitives (base64, gzip, the relay
// grammar, §3.1 manifest validation) are reused from dc115.mjs.
//
// §0: group_key, derived keys, member_secret, invite_code, handoff_token,
// MACs, bind codes and ciphertext must never be logged. Nothing here logs.
import * as dc from './dc115.mjs';

const { Dc115Error } = dc;
const te = new TextEncoder();
// ignoreBOM keeps a leading U+FEFF, so JSON.parse rejects it like the Python
// reference (bytes.decode("utf-8") + json.loads) instead of silently dropping it.
const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
const GROUP_SALT = te.encode('dc115-group-salt-v1');
const MAX_SAFE = Number.MAX_SAFE_INTEGER;

/** §5.4 / §7: canonical item ids are 1..2^31−1; a range list has ≤ 5000 segments. */
export const MAX_ITEM_ID = 2147483647;
export const MAX_RANGE_SEGMENTS = 5000;
/** §1 bind-code alphabet (no I L O 0 1). */
export const BIND_ALPHABET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';
/** Largest decoded hand-off payload accepted (§8, same bound as the reference decoder). */
export const MAX_HANDOFF_BYTES = 4096;
/** §5.5 / §5.7 time windows (seconds). */
export const CMD_MAX_SKEW = 120;
export const BIND_CODE_TTL = 600;
/** §5.6 reply codes. */
export const REPLY_CODES = Object.freeze(['queued', 'already_saved', 'disabled', 'no_target', 'post_not_found',
  'expired', 'duplicate', 'unsupported', 'error']);

/** §4: per object kind, max decoded sealed payload and max decompressed JSON (bytes). */
export const SEAL_LIMITS = Object.freeze({
  profile: Object.freeze({ payload: 64 << 10, plain: 256 << 10 }),
  member: Object.freeze({ payload: 16 << 10, plain: 64 << 10 }),
  card: Object.freeze({ payload: 32 << 10, plain: 128 << 10 }),
  manifest: Object.freeze({ payload: dc.MAX_PAYLOAD_BYTES, plain: dc.MAX_PLAINTEXT_BYTES }),
  cmd: Object.freeze({ payload: 16 << 10, plain: 64 << 10 }),
  reply: Object.freeze({ payload: 16 << 10, plain: 64 << 10 }),
  bind: Object.freeze({ payload: 8 << 10, plain: 32 << 10 }),
});

/** §4 AAD prefixes, one per object kind. */
export const AAD_PREFIX = Object.freeze({
  profile: 'dc115-g-profile-v1',
  member: 'dc115-g-member-v1',
  card: 'dc115-g-card-v1',
  manifest: 'dc115-g-manifest-v1',
  cmd: 'dc115-g-cmd-v1',
  reply: 'dc115-g-cmd-reply-v1',
  bind: 'dc115-g-bind-v1',
});

const KIND_LABEL = {
  profile: '群资料', member: '成员资料', card: '帖子卡片', manifest: '帖子清单',
  cmd: '远程指令', reply: '指令回执', bind: '绑定码登记',
};

function subtle() {
  const s = globalThis.crypto && globalThis.crypto.subtle;
  if (!s) throw new Dc115Error('no_webcrypto', '当前环境不支持 WebCrypto（浏览器需通过 HTTPS 访问）');
  return s;
}

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

/** Integer (not bool, not a non-integral float) in lo..hi. */
function intIn(v, lo, hi) {
  return Number.isSafeInteger(v) && v >= lo && v <= hi;
}

/**
 * Is `s` a string of lo..hi Unicode code points without NUL (§5)? Code
 * points, never UTF-16 units; long strings are rejected without walking them.
 */
function textOk(s, lo, hi) {
  if (typeof s !== 'string' || s.length < lo || s.length > 2 * hi || s.includes('\0')) return false;
  let n = 0;
  for (const _ of s) { // eslint-disable-line no-unused-vars
    if (++n > hi) return false;
  }
  return n >= lo;
}

/** {"v": 1, …}: an object whose v is the integer 1. */
function isV1(o) {
  return isObject(o) && o.v === 1;
}

// ---------- identifiers and encodings (§0, §1) ----------

const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const ID_RE = /^[A-Za-z0-9]{12}$/;
const INVITE_RE = /^[A-Za-z0-9]{16}$/;
const CMD_ID_RE = /^[0-9a-f]{16}$/;
const HANDOFF_TOKEN_RE = /^[A-Za-z0-9_.-]{1,512}$/;
const ITEM_ID_RE = /^[1-9][0-9]{0,9}$/;
const B64U_RE = /^[A-Za-z0-9_-]*$/;
const ASCII_RE = /^[\x00-\x7f]*$/;

/** group_id / member_id / post_id: 12 × [A-Za-z0-9]. */
export function isValidId(s) {
  return typeof s === 'string' && ID_RE.test(s);
}

/** invite_code: 16 × [A-Za-z0-9]. */
export function isValidInviteCode(s) {
  return typeof s === 'string' && INVITE_RE.test(s);
}

/** cmd_id: 16 lowercase hex digits. */
export function isValidCmdId(s) {
  return typeof s === 'string' && CMD_ID_RE.test(s);
}

/** handoff_token (opaque to clients, §8): [A-Za-z0-9_.-], 1..512 characters. */
export function isValidHandoffToken(s) {
  return typeof s === 'string' && HANDOFF_TOKEN_RE.test(s);
}

/** §5.4 canonical decimal item id: 1..2147483647, no leading zero, sign or space. */
export function isValidItemId(s) {
  return typeof s === 'string' && ITEM_ID_RE.test(s) && Number(s) <= MAX_ITEM_ID;
}

/**
 * Strict unpadded base64url (§0): only the URL-safe alphabet, no "=", and
 * canonical (unused trailing bits zero, i.e. re-encoding gives the input
 * back). With nBytes, the decoded length must match. Returns null on failure.
 */
export function b64uDecodeStrict(text, nBytes) {
  if (typeof text !== 'string' || !B64U_RE.test(text) || text.length % 4 === 1) return null;
  let raw;
  try {
    raw = dc.b64uDecode(text);
  } catch {
    return null;
  }
  if (dc.b64uEncode(raw) !== text) return null;
  if (nBytes !== undefined && raw.length !== nBytes) return null;
  return raw;
}

/** group_key: exactly 22 strict base64url characters decoding to 16 bytes. */
export function isValidGroupKey(s) {
  return b64uDecodeStrict(s, 16) !== null;
}

/** member_secret: strict base64url of 32 random bytes (43 characters). */
export function isValidMemberSecret(s) {
  return b64uDecodeStrict(s, 32) !== null;
}

/** n uniformly random [A-Za-z0-9] characters (rejection sampling, like the Relay). */
export function randomAlnum(n) {
  const buf = new Uint8Array(32);
  let out = '';
  while (out.length < n) {
    globalThis.crypto.getRandomValues(buf);
    for (const b of buf) {
      if (b >= 248) continue; // 248 = 4 × 62: keeps the distribution uniform
      out += ALNUM[b % 62];
      if (out.length === n) break;
    }
  }
  return out;
}

/**
 * §1 bind-code normalisation: strip ASCII whitespace → must be all ASCII
 * (before upper-casing: "ſ".toUpperCase() === "S") → upper-case → exactly 8
 * characters of BIND_ALPHABET. Returns the code or null.
 */
export function normalizeBindCode(text) {
  if (typeof text !== 'string') return null;
  const code = dc.asciiStrip(text);
  if (!ASCII_RE.test(code)) return null;
  const up = code.toUpperCase();
  if (up.length !== 8) return null;
  for (const ch of up) if (!BIND_ALPHABET.includes(ch)) return null;
  return up;
}

/** Constant-time comparison of two bind codes after normalisation (§5.7). */
export function bindCodesEqual(a, b) {
  const x = normalizeBindCode(a);
  const y = normalizeBindCode(b);
  if (x === null || y === null) return false;
  let diff = 0;
  for (let i = 0; i < 8; i++) diff |= x.charCodeAt(i) ^ y.charCodeAt(i);
  return diff === 0;
}

/** hex(SHA-256(utf8(text))) — how the Relay stores member_secret / invite_code (§1). */
export async function sha256Hex(text) {
  return dc.toHex(new Uint8Array(await subtle().digest('SHA-256', te.encode(String(text)))));
}

// ---------- links (§2) ----------

/**
 * "HTTPS://Host:8443/" → "https://Host:8443" (§2.1: scheme lowercased,
 * trailing "/" dropped, host kept as is). Only call it on a valid relay.
 */
export function canonicalRelay(raw) {
  const i = raw.indexOf('://');
  return `${raw.slice(0, i).toLowerCase()}://${raw.slice(i + 3).replace(/\/+$/, '')}`;
}

/** location.origin → canonical relay string, or null when it breaks the PROTOCOL.md §1 grammar. */
export function relayFromOrigin(origin) {
  const s = String(origin);
  return dc.isValidRelayUrl(s) ? canonicalRelay(s) : null;
}

/**
 * Shared tail of §2.1: check group_id → p → i → k in that order (the relay
 * comes last and is the caller's business).
 */
function groupLinkParts(gid, params, frag, kind) {
  const postId = params.has('p') ? params.get('p') : null;
  if (!isValidId(gid)) return { error: 'invalid_group_id' };
  if (postId !== null && !isValidId(postId)) return { error: 'invalid_post_id' };
  if (kind === 'group_invite') {
    const invite = frag.get('i') ?? '';
    const key = frag.get('k') ?? '';
    if (!isValidInviteCode(invite)) return { error: 'invalid_invite' };
    if (!isValidGroupKey(key)) return { error: 'invalid_key' };
    return { kind, group_id: gid, post_id: postId, invite_code: invite, key_b64u: key };
  }
  return { kind, group_id: gid, post_id: postId };
}

/**
 * parse_group_link (§2.1): web invite link, dc115g:// compact invite or
 * public entry link. Returns {kind: "group_invite", group_id, relay,
 * post_id, invite_code, key_b64u} / {kind: "group_public", group_id, relay,
 * post_id} or {error}; mirrors parse_group_link() in testdata/gen_vectors.py.
 * Only the six ASCII whitespace characters are trimmed.
 */
export function parseGroupLink(input) {
  const text = dc.asciiStrip(String(input));
  const low = text.toLowerCase();
  let res;
  let relayRaw;
  if (low.startsWith('dc115g://')) {
    let body = text.slice('dc115g://'.length);
    let fragment = '';
    const h = body.indexOf('#');
    if (h >= 0) {
      fragment = body.slice(h + 1);
      body = body.slice(0, h);
    }
    let gid = body;
    let query = '';
    const q = body.indexOf('?');
    if (q >= 0) {
      gid = body.slice(0, q);
      query = body.slice(q + 1);
    }
    const params = dc.parsePairs(query);
    relayRaw = params.has('r') ? dc.pyUnquote(params.get('r')) : null;
    // A compact code has no public form: i and k are always required.
    res = groupLinkParts(gid, params, dc.parsePairs(fragment), 'group_invite');
  } else if (low.startsWith('http://') || low.startsWith('https://')) {
    // Literal split (PROTOCOL.md §1): fragment after the first "#", query
    // after the first "?" before it, host[:port] up to the first "/".
    const sep = text.indexOf('://');
    const scheme = text.slice(0, sep).toLowerCase();
    let rest = text.slice(sep + 3);
    let fragment = '';
    const h = rest.indexOf('#');
    if (h >= 0) {
      fragment = rest.slice(h + 1);
      rest = rest.slice(0, h);
    }
    let query = '';
    const q = rest.indexOf('?');
    if (q >= 0) {
      query = rest.slice(q + 1);
      rest = rest.slice(0, q);
    }
    const slash = rest.indexOf('/');
    const netloc = slash >= 0 ? rest.slice(0, slash) : rest;
    const path = slash >= 0 ? rest.slice(slash) : '';
    res = parseGroupPath(path, query, fragment);
    relayRaw = `${scheme}://${netloc}`;
  } else {
    return { error: 'unrecognized' };
  }
  if (res.error) return res;
  let relay = null;
  if (relayRaw !== null) {
    if (!dc.isValidRelayUrl(relayRaw)) return { error: 'invalid_relay' };
    relay = canonicalRelay(relayRaw);
  }
  return { ...res, relay };
}

/**
 * The web-link half of §2.1 for a page that already knows its origin:
 * `path` must be /g/{group_id} (a trailing "/" allowed); `query` and
 * `fragment` are given without "?" / "#". A fragment without i and k is a
 * public entry ("group_public"); otherwise i and k must both be valid.
 */
export function parseGroupPath(path, query, fragment) {
  const segs = String(path).replace(/\/+$/, '').split('/');
  if (segs.length !== 3 || segs[0] !== '' || segs[1] !== 'g') return { error: 'not_a_group_link' };
  const frag = dc.parsePairs(String(fragment || ''));
  const kind = frag.has('i') || frag.has('k') ? 'group_invite' : 'group_public';
  return groupLinkParts(segs[2], dc.parsePairs(String(query || '')), frag, kind);
}

/** Public entry path (§2): /g/{gid} or /g/{gid}?p={pid}. Never carries #i= / #k=. */
export function groupPath(gid, pid) {
  if (!isValidId(gid) || (pid != null && !isValidId(pid))) throw new Dc115Error('bad_id', '群 ID 或帖子 ID 格式不正确');
  return pid == null ? `/g/${gid}` : `/g/${gid}?p=${pid}`;
}

// ---------- key derivation (§3) ----------

async function hkdf(ikm, info) {
  const s = subtle();
  const base = await s.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await s.deriveBits(
    { name: 'HKDF', hash: 'SHA-256', salt: GROUP_SALT, info: te.encode(info) }, base, 256));
}

function isKey(k, n) {
  return k instanceof Uint8Array && k.length === n;
}

/** §3 first layer: group_key (16 raw bytes) → {meta, post, mac, cmd}, 32 bytes each. */
export async function deriveGroupKeys(groupKey) {
  if (!isKey(groupKey, 16)) throw new Dc115Error('invalid_key', 'group_key 必须是 16 字节');
  const [meta, post, mac, cmd] = await Promise.all(
    ['meta', 'post', 'mac', 'cmd'].map((n) => hkdf(groupKey, `dc115-group-${n}-v1`)));
  return { meta, post, mac, cmd };
}

/** deriveGroupKeys() from the b64u group_key of a link or a stored credential. */
export async function groupKeysFromB64u(keyB64u) {
  const raw = b64uDecodeStrict(keyB64u, 16);
  if (raw === null) throw new Dc115Error('invalid_key', '群密钥格式不正确');
  return deriveGroupKeys(raw);
}

/**
 * §3 second layer: {enc: post_enc_key, mac: post_mac_key} of one post. These
 * two (never group_key) are what §8 hands to the userscript.
 */
export async function derivePostKeys(groupKeys, gid, pid) {
  if (!groupKeys || !isKey(groupKeys.post, 32) || !isKey(groupKeys.mac, 32)) {
    throw new Dc115Error('invalid_key', '群级子密钥必须是 32 字节');
  }
  if (!isValidId(gid) || !isValidId(pid)) throw new Dc115Error('bad_id', '群 ID 或帖子 ID 格式不正确');
  const [enc, mac] = await Promise.all([
    hkdf(groupKeys.post, `dc115-g-post-enc-v1|${gid}|${pid}`),
    hkdf(groupKeys.mac, `dc115-g-post-mac-v1|${gid}|${pid}`),
  ]);
  return { enc, mac };
}

// ---------- AAD (§4) ----------

function needId(v, what) {
  if (!isValidId(v)) throw new Dc115Error('bad_aad', `${what} 格式不正确`);
  return v;
}

/** Versions are positive integers written in decimal without leading zeros (§4). */
function needVersion(v, what) {
  if (!intIn(v, 1, MAX_SAFE)) throw new Dc115Error('bad_aad', `${what} 必须是正整数`);
  return String(v);
}

function needCmdId(v) {
  if (!isValidCmdId(v)) throw new Dc115Error('bad_aad', 'cmd_id 必须是 16 位小写十六进制');
  return v;
}

/** dc115-g-profile-v1|{gid}|{profile_version} */
export function profileAad(gid, profileVersion) {
  return `${AAD_PREFIX.profile}|${needId(gid, 'group_id')}|${needVersion(profileVersion, 'profile_version')}`;
}

/** dc115-g-member-v1|{gid}|{mid} */
export function memberAad(gid, mid) {
  return `${AAD_PREFIX.member}|${needId(gid, 'group_id')}|${needId(mid, 'member_id')}`;
}

/** dc115-g-card-v1|{gid}|{pid}|{author_mid}|{revision} */
export function cardAad(gid, pid, authorMid, revision) {
  return `${AAD_PREFIX.card}|${needId(gid, 'group_id')}|${needId(pid, 'post_id')}|${needId(authorMid, 'author_member_id')}|${needVersion(revision, 'revision')}`;
}

/** dc115-g-manifest-v1|{gid}|{pid}|{author_mid}|{revision} */
export function manifestAad(gid, pid, authorMid, revision) {
  return `${AAD_PREFIX.manifest}|${needId(gid, 'group_id')}|${needId(pid, 'post_id')}|${needId(authorMid, 'author_member_id')}|${needVersion(revision, 'revision')}`;
}

/** dc115-g-cmd-v1|{gid}|{target_mid}|{cmd_id} */
export function cmdAad(gid, targetMid, cmdId) {
  return `${AAD_PREFIX.cmd}|${needId(gid, 'group_id')}|${needId(targetMid, 'target_member_id')}|${needCmdId(cmdId)}`;
}

/** dc115-g-cmd-reply-v1|{gid}|{target_mid}|{cmd_id} */
export function replyAad(gid, targetMid, cmdId) {
  return `${AAD_PREFIX.reply}|${needId(gid, 'group_id')}|${needId(targetMid, 'target_member_id')}|${needCmdId(cmdId)}`;
}

/** dc115-g-bind-v1|{gid}|{member_id} */
export function bindAad(gid, mid) {
  return `${AAD_PREFIX.bind}|${needId(gid, 'group_id')}|${needId(mid, 'member_id')}`;
}

// ---------- sealed envelopes (§4) ----------

function limitsOf(kind) {
  const lim = Object.prototype.hasOwnProperty.call(SEAL_LIMITS, kind) ? SEAL_LIMITS[kind] : null;
  if (!lim) throw new Dc115Error('bad_kind', `未知的密文类型 ${kind}`);
  return lim;
}

function aadBytes(aad) {
  if (aad instanceof Uint8Array) return aad;
  if (typeof aad === 'string') return te.encode(aad);
  throw new Dc115Error('bad_aad', 'AAD 必须是字符串');
}

async function aesKey(key, usage) {
  if (!isKey(key, 32)) throw new Dc115Error('invalid_key', '密钥必须是 32 字节');
  return subtle().importKey('raw', key, { name: 'AES-GCM' }, false, [usage]);
}

function fmtLimit(n) {
  return n >= 1 << 20 ? `${n / (1 << 20)} MiB` : `${n / 1024} KiB`;
}

/**
 * gunzip with an output cap enforced while decompressing (gzip-bomb guard).
 * Like the reference (zlib stops after the first member and rejects the
 * rest), only a single gzip member is accepted: the last member's ISIZE
 * must account for the whole output.
 */
async function gunzipSealed(gz, maxPlain, label) {
  let out;
  try {
    out = await dc.gunzip(gz, maxPlain);
  } catch (e) {
    if (e && e.code === 'too_large') throw new Dc115Error('too_large', `${label}解压后超过 ${fmtLimit(maxPlain)}`);
    throw new Dc115Error('bad_gzip', `${label}解压失败`);
  }
  const n = gz.length;
  const isize = n >= 18 ? (gz[n - 4] | (gz[n - 3] << 8) | (gz[n - 2] << 16) | (gz[n - 1] << 24)) >>> 0 : -1;
  if (isize !== out.length >>> 0) throw new Dc115Error('bad_gzip', `${label}解压失败：只允许单个 gzip 成员`);
  return out;
}

/**
 * Seal a JSON value (§4): b64std(0x01 || nonce || AES-256-GCM(key, nonce,
 * gzip(compact JSON), aad)). Refuses output beyond the kind's limits.
 */
export async function seal(kind, key, obj, aad, nonce = globalThis.crypto.getRandomValues(new Uint8Array(12))) {
  const lim = limitsOf(kind);
  if (!isKey(nonce, 12)) throw new Dc115Error('bad_nonce', 'nonce 必须是 12 字节');
  const plain = te.encode(JSON.stringify(obj));
  if (plain.length > lim.plain) throw new Dc115Error('too_large', `${KIND_LABEL[kind]}超过 ${fmtLimit(lim.plain)}`);
  const gz = await dc.gzip(plain);
  const k = await aesKey(key, 'encrypt');
  const ct = new Uint8Array(await subtle().encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: aadBytes(aad), tagLength: 128 }, k, gz));
  const payload = dc.concatBytes(Uint8Array.of(0x01), nonce, ct);
  if (payload.length > lim.payload) throw new Dc115Error('too_large', `${KIND_LABEL[kind]}密文超过 ${fmtLimit(lim.payload)}`);
  return dc.b64Encode(payload);
}

/**
 * Open a sealed value of `kind` with exactly one AAD (§4) and return the
 * parsed JSON (not yet validated). The payload must decode as padded
 * standard base64, be > 29 bytes, start with 0x01 and fit the kind's limit;
 * the plaintext is size-capped while decompressing. A failed decryption is
 * final ("tampered or wrong key"): no other AAD is ever tried.
 */
export async function openSealed(kind, key, sealed, aad) {
  const lim = limitsOf(kind);
  const label = KIND_LABEL[kind];
  const aadB = aadBytes(aad);
  if (typeof sealed !== 'string') throw new Dc115Error('bad_payload', `${label}密文格式错误`);
  if (sealed.length > 4 * Math.ceil(lim.payload / 3)) throw new Dc115Error('too_large', `${label}密文超过 ${fmtLimit(lim.payload)}`);
  let payload;
  try {
    payload = dc.b64Decode(sealed);
  } catch {
    throw new Dc115Error('bad_payload', `${label}密文格式错误`);
  }
  if (payload.length <= 1 + 12 + 16) throw new Dc115Error('bad_payload', `${label}密文长度不合法`);
  if (payload.length > lim.payload) throw new Dc115Error('too_large', `${label}密文超过 ${fmtLimit(lim.payload)}`);
  if (payload[0] !== 0x01) throw new Dc115Error('unsupported_version', `不支持的封包版本 ${payload[0]}`);
  const k = await aesKey(key, 'decrypt');
  let gz;
  try {
    gz = new Uint8Array(await subtle().decrypt(
      { name: 'AES-GCM', iv: payload.subarray(1, 13), additionalData: aadB, tagLength: 128 }, k, payload.subarray(13)));
  } catch {
    throw new Dc115Error('decrypt_failed', `${label}解密失败：数据被篡改或密钥不对`);
  }
  const plain = await gunzipSealed(gz, lim.plain, label);
  try {
    return JSON.parse(utf8.decode(plain));
  } catch {
    throw new Dc115Error('bad_json', `${label}不是合法的 UTF-8 JSON`);
  }
}

// ---------- plaintext validation (§5) ----------
// Each validator throws Dc115Error(<code>) with a Chinese message on the
// first violation and returns the object unchanged; unknown keys are
// ignored. Like dc115.mjs, JSON.parse cannot tell 1 from 1.0, so
// integer-valued floats are accepted where the Python reference rejects them.

function failer(code, what) {
  return (msg) => {
    throw new Dc115Error(code, `${what}不合法：${msg}`);
  };
}

/** §5.1 {"v":1,"name","description","announcement"}. */
export function validateProfile(p) {
  const fail = failer('invalid_profile', '群资料');
  if (!isV1(p)) fail('v 必须是整数 1');
  if (!textOk(p.name, 1, 64)) fail('name 必须是 1~64 个字符');
  if (!textOk(p.description, 0, 2000)) fail('description 必须是不超过 2000 个字符的字符串');
  if (!textOk(p.announcement, 0, 4000)) fail('announcement 必须是不超过 4000 个字符的字符串');
  return p;
}

/** §5.2 {"v":1,"nickname","join_note"}. */
export function validateMemberProfile(p) {
  const fail = failer('invalid_member_profile', '成员资料');
  if (!isV1(p)) fail('v 必须是整数 1');
  if (!textOk(p.nickname, 1, 32)) fail('昵称必须是 1~32 个字符');
  if (!textOk(p.join_note, 0, 200)) fail('入群备注最多 200 个字符');
  return p;
}

/** §5.3 post card. */
export function validateCard(c) {
  const fail = failer('invalid_card', '帖子卡片');
  if (!isV1(c)) fail('v 必须是整数 1');
  if (!textOk(c.title, 1, 200)) fail('title 必须是 1~200 个字符');
  if (!textOk(c.description, 0, 4000)) fail('description 必须是不超过 4000 个字符的字符串');
  if (!Array.isArray(c.tags) || c.tags.length > 16) fail('tags 必须是最多 16 项的数组');
  const seen = new Set();
  c.tags.forEach((t, i) => {
    // No normalisation on the receiving side: padded tags are rejected.
    if (!textOk(t, 1, 32) || t.includes(',') || t !== dc.asciiStrip(t) || seen.has(t)) {
      fail(`tags[${i}] 必须是 1~32 个字符、不含逗号、两端无空白且不重复`);
    }
    seen.add(t);
  });
  if (!intIn(c.file_count, 1, dc.MAX_ITEMS)) fail(`file_count 必须是 1~${dc.MAX_ITEMS} 的整数`);
  if (!intIn(c.total_size, 0, MAX_SAFE)) fail('total_size 必须是 0 ~ 2^53−1 的整数');
  if (typeof c.is_series !== 'boolean') fail('is_series 必须是布尔值');
  if (!textOk(c.change_summary, 0, 500)) fail('change_summary 必须是不超过 500 个字符的字符串');
  if (!intIn(c.created_at, 0, MAX_SAFE) || !intIn(c.updated_at, 0, MAX_SAFE) || c.created_at > c.updated_at) {
    fail('created_at / updated_at 必须是整数且 created_at ≤ updated_at');
  }
  return c;
}

/** §5.4: PROTOCOL.md §3.1 plus canonical decimal item ids. Throws Dc115Error('invalid_manifest'). */
export function validateGroupManifest(m) {
  dc.validateManifest(m);
  m.items.forEach((it, i) => {
    if (!isValidItemId(it.id)) {
      throw new Dc115Error('invalid_manifest', `清单不合法：items[${i}].id 必须是 1~2147483647 的规范十进制整数`);
    }
  });
  return m;
}

/**
 * §5.3: the card must describe the same-revision manifest exactly
 * (file_count = number of items, total_size = sum of sizes).
 */
export function cardMatchesManifest(card, manifest) {
  if (card.file_count !== manifest.items.length) return false;
  let sum = 0;
  for (const it of manifest.items) {
    sum += it.size;
    if (!Number.isSafeInteger(sum)) return false;
  }
  return sum === card.total_size;
}

/**
 * §5.5 remote command. `cmdId` (from the AAD) must match when given. An
 * unknown `cmd` is structurally valid — the receiver answers "unsupported".
 */
export function validateCmd(c, cmdId) {
  const fail = failer('invalid_cmd', '远程指令');
  if (!isV1(c)) fail('v 必须是整数 1');
  if (!textOk(c.cmd, 1, 64)) fail('cmd 必须是 1~64 个字符的字符串');
  if (!isValidCmdId(c.cmd_id)) fail('cmd_id 必须是 16 位小写十六进制');
  if (cmdId !== undefined && c.cmd_id !== cmdId) fail('cmd_id 与 AAD 不一致');
  if (!intIn(c.ts, 0, MAX_SAFE)) fail('ts 必须是整数（Unix 秒）');
  if (c.cmd === 'save_post') {
    if (!isValidId(c.post_id)) fail('post_id 格式不正确');
    if (!intIn(c.seq, 1, MAX_SAFE)) fail('seq 必须是正整数');
  }
  return c;
}

/** §5.5: a command whose ts differs from `now` by more than 120 s is "expired". */
export function cmdExpired(c, now) {
  return Math.abs(now - c.ts) > CMD_MAX_SKEW;
}

/** §5.6 command reply. `cmdId` (from the AAD) must match when given. */
export function validateReply(r, cmdId) {
  const fail = failer('invalid_reply', '指令回执');
  if (!isV1(r)) fail('v 必须是整数 1');
  if (!isValidCmdId(r.cmd_id)) fail('cmd_id 必须是 16 位小写十六进制');
  if (cmdId !== undefined && r.cmd_id !== cmdId) fail('cmd_id 与 AAD 不一致');
  if (typeof r.ok !== 'boolean') fail('ok 必须是布尔值');
  if (!REPLY_CODES.includes(r.code)) fail('code 不是已知的回执码');
  if (!textOk(r.message, 0, 200)) fail('message 必须是不超过 200 个字符的字符串');
  return r;
}

/** §5.7 bind-code registration ({"v":1,"code","created_at"}); the code must already be normalised. */
export function validateBind(b) {
  const fail = failer('invalid_bind', '绑定码登记');
  if (!isV1(b)) fail('v 必须是整数 1');
  if (typeof b.code !== 'string' || normalizeBindCode(b.code) !== b.code) fail('code 必须是 8 位规范绑定码');
  if (!intIn(b.created_at, 0, MAX_SAFE)) fail('created_at 必须是整数（Unix 秒）');
  return b;
}

/** §5.7: a bind code is valid for 10 minutes (created_at + 600 > now). */
export function bindCodeFresh(b, now) {
  return b.created_at + BIND_CODE_TTL > now;
}

// ---------- typed open / seal helpers ----------

/** Decrypt and validate encrypted_profile of `profileVersion` (§4, §5.1). */
export async function openProfile(groupKeys, gid, profileVersion, sealed) {
  return validateProfile(await openSealed('profile', groupKeys.meta, sealed, profileAad(gid, profileVersion)));
}

/** Seal a group profile (§5.1) for `profileVersion`. */
export async function sealProfile(groupKeys, gid, profileVersion, profile, nonce) {
  return seal('profile', groupKeys.meta, validateProfile(profile), profileAad(gid, profileVersion), nonce);
}

/** Decrypt and validate a member's encrypted_member_profile (§4, §5.2). */
export async function openMemberProfile(groupKeys, gid, mid, sealed) {
  return validateMemberProfile(await openSealed('member', groupKeys.meta, sealed, memberAad(gid, mid)));
}

/** Seal a member profile (§5.2); the AAD binds it to `mid`. */
export async function sealMemberProfile(groupKeys, gid, mid, profile, nonce) {
  return seal('member', groupKeys.meta, validateMemberProfile(profile), memberAad(gid, mid), nonce);
}

/** Decrypt and validate encrypted_card (§4, §5.3) with the post keys of (gid, pid). */
export async function openCard(postKeys, gid, pid, authorMid, revision, sealed) {
  return validateCard(await openSealed('card', postKeys.enc, sealed, cardAad(gid, pid, authorMid, revision)));
}

/** Decrypt and validate encrypted_manifest (§4, §5.4) with the post keys of (gid, pid). */
export async function openGroupManifest(postKeys, gid, pid, authorMid, revision, sealed) {
  return validateGroupManifest(await openSealed('manifest', postKeys.enc, sealed, manifestAad(gid, pid, authorMid, revision)));
}

// ---------- group challenge (§6) ----------

/** hex HMAC-SHA256(post_mac_key, "dc115-g-challenge-v1|gid|pid|item_id|start|end|ts"). */
export async function groupChallengeMac(postMacKey, gid, pid, itemId, start, end, ts) {
  if (!isKey(postMacKey, 32)) throw new Dc115Error('invalid_key', 'post_mac_key 必须是 32 字节');
  if (!isValidId(gid) || !isValidId(pid) || !isValidItemId(itemId)) throw new Dc115Error('bad_challenge', 'challenge 参数格式不正确');
  if (![start, end, ts].every(Number.isSafeInteger)) throw new Dc115Error('bad_challenge', 'challenge 参数必须是整数');
  const s = subtle();
  const key = await s.importKey('raw', postMacKey, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const msg = `dc115-g-challenge-v1|${gid}|${pid}|${itemId}|${start}|${end}|${ts}`;
  return dc.toHex(new Uint8Array(await s.sign('HMAC', key, te.encode(msg))));
}

// ---------- seeding range lists (§7) ----------

/** Set of item ids (integers or canonical strings) → canonical range list ("1-3,5,7-8"). */
export function encodeRanges(ids) {
  const nums = new Set();
  for (const v of ids) {
    const n = typeof v === 'string' && isValidItemId(v) ? Number(v) : v;
    if (!intIn(n, 1, MAX_ITEM_ID)) throw new Dc115Error('bad_ranges', 'item_id 必须是 1~2147483647 的整数');
    nums.add(n);
  }
  if (nums.size === 0) throw new Dc115Error('bad_ranges', '区间列表不能为空');
  const sorted = [...nums].sort((a, b) => a - b);
  const segs = [];
  let start = sorted[0];
  let prev = start;
  for (let i = 1; i < sorted.length; i++) {
    const n = sorted[i];
    if (n !== prev + 1) {
      segs.push([start, prev]);
      start = n;
    }
    prev = n;
  }
  segs.push([start, prev]);
  if (segs.length > MAX_RANGE_SEGMENTS) throw new Dc115Error('bad_ranges', `区间列表最多 ${MAX_RANGE_SEGMENTS} 段`);
  return segs.map(([a, b]) => (a === b ? String(a) : `${a}-${b}`)).join(',');
}

/**
 * Decode a §7 range list: {all: true}, {segments: [[a, b], …]} (closed,
 * strictly ascending, non-adjacent) or {error: "bad_ranges"} for any
 * non-canonical form. Mirrors decode_ranges() in gen_vectors.py.
 */
export function decodeRanges(text) {
  const bad = { error: 'bad_ranges' };
  if (text === 'all') return { all: true };
  if (typeof text !== 'string' || text === '') return bad;
  const parts = text.split(',');
  if (parts.length > MAX_RANGE_SEGMENTS) return bad;
  const segments = [];
  let last = 0;
  for (const part of parts) {
    const dash = part.indexOf('-');
    const aTxt = dash >= 0 ? part.slice(0, dash) : part;
    const bTxt = dash >= 0 ? part.slice(dash + 1) : '';
    if (!isValidItemId(aTxt) || (dash >= 0 && !isValidItemId(bTxt))) return bad;
    const a = Number(aTxt);
    const b = dash >= 0 ? Number(bTxt) : a;
    if (dash >= 0 && a >= b) return bad;
    if (segments.length && a <= last + 1) return bad;
    segments.push([a, b]);
    last = b;
  }
  return { segments };
}

// ---------- web → userscript hand-off (§8) ----------

/**
 * Hand-off payload: b64u(compact JSON {"v","r","g","p","t","ek","mk"}, keys in
 * this order). It carries only one post's post_enc_key / post_mac_key and the
 * short-lived handoff_token — never group_key or member_secret.
 */
export function encodeHandoff({ relay, groupId, postId, token, encKey, macKey }) {
  if (typeof relay !== 'string' || !dc.isValidRelayUrl(relay) || canonicalRelay(relay) !== relay) {
    throw new Dc115Error('bad_handoff', 'Relay 地址不是规范的 origin');
  }
  if (!isValidId(groupId) || !isValidId(postId)) throw new Dc115Error('bad_handoff', '群 ID 或帖子 ID 格式不正确');
  if (!isValidHandoffToken(token)) throw new Dc115Error('bad_handoff', '交接令牌格式不正确');
  if (!isKey(encKey, 32) || !isKey(macKey, 32)) throw new Dc115Error('bad_handoff', '单帖密钥必须是 32 字节');
  const json = JSON.stringify({
    v: 1, r: relay, g: groupId, p: postId, t: token, ek: dc.b64uEncode(encKey), mk: dc.b64uEncode(macKey),
  });
  return dc.b64uEncode(te.encode(json));
}

/** The 115.com URL the userscript picks up (§2): the payload travels in the fragment only. */
export function handoffUrl(payload) {
  if (b64uDecodeStrict(payload) === null) throw new Dc115Error('bad_handoff', '交接载荷格式不正确');
  return `https://115.com/#dc115g=${payload}`;
}

/**
 * Decode and validate a hand-off payload: {relay, group_id, post_id,
 * handoff_token, post_enc_key_hex, post_mac_key_hex} or {error:
 * "invalid_handoff"}. Mirrors decode_handoff() in gen_vectors.py.
 */
export function decodeHandoff(text) {
  const bad = { error: 'invalid_handoff' };
  const raw = b64uDecodeStrict(text);
  if (raw === null || raw.length === 0 || raw.length > MAX_HANDOFF_BYTES) return bad;
  let d;
  try {
    d = JSON.parse(utf8.decode(raw));
  } catch {
    return bad;
  }
  if (!isV1(d)) return bad;
  const { r, g, p, t } = d;
  if (typeof r !== 'string' || !dc.isValidRelayUrl(r) || r !== canonicalRelay(r)) return bad;
  if (!isValidId(g) || !isValidId(p) || !isValidHandoffToken(t)) return bad;
  const ek = b64uDecodeStrict(d.ek, 32);
  const mk = b64uDecodeStrict(d.mk, 32);
  if (ek === null || mk === null) return bad;
  return { relay: r, group_id: g, post_id: p, handoff_token: t, post_enc_key_hex: dc.toHex(ek), post_mac_key_hex: dc.toHex(mk) };
}

// ---------- password-encrypted credential backups (web page only) ----------
// {"format":"dc115g-backup","v":1,"kdf":"PBKDF2-SHA256","iterations":N,
//  "salt":b64u(16),"cipher":"AES-256-GCM","nonce":b64u(12),"data":b64std(ct)}
// key = PBKDF2-SHA256(NFC(password), salt, N ≥ 310000) → AES-256-GCM with
// AAD "dc115g-backup-v1". Everything happens locally; nothing is uploaded.

export const BACKUP_FORMAT = 'dc115g-backup';
export const BACKUP_MIN_ITERATIONS = 310000;
export const BACKUP_MAX_ITERATIONS = 10000000;
const BACKUP_MAX_TEXT = 4 << 20;
const BACKUP_AAD = te.encode('dc115g-backup-v1');

async function backupKey(password, salt, iterations, usage) {
  if (typeof password !== 'string' || password === '') throw new Dc115Error('bad_password', '口令不能为空');
  const s = subtle();
  const base = await s.importKey('raw', te.encode(password.normalize('NFC')), 'PBKDF2', false, ['deriveKey']);
  return s.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, [usage]);
}

/** Encrypt a JSON value with a user password; returns the backup file text. */
export async function sealBackup(obj, password, {
  iterations = BACKUP_MIN_ITERATIONS,
  salt = globalThis.crypto.getRandomValues(new Uint8Array(16)),
  nonce = globalThis.crypto.getRandomValues(new Uint8Array(12)),
} = {}) {
  if (!intIn(iterations, BACKUP_MIN_ITERATIONS, BACKUP_MAX_ITERATIONS)) {
    throw new Dc115Error('bad_backup', `PBKDF2 迭代次数必须在 ${BACKUP_MIN_ITERATIONS}~${BACKUP_MAX_ITERATIONS} 之间`);
  }
  if (!isKey(salt, 16) || !isKey(nonce, 12)) throw new Dc115Error('bad_backup', 'salt 必须是 16 字节，nonce 必须是 12 字节');
  const key = await backupKey(password, salt, iterations, 'encrypt');
  const ct = new Uint8Array(await subtle().encrypt(
    { name: 'AES-GCM', iv: nonce, additionalData: BACKUP_AAD, tagLength: 128 }, key, te.encode(JSON.stringify(obj))));
  return `${JSON.stringify({
    format: BACKUP_FORMAT, v: 1, kdf: 'PBKDF2-SHA256', iterations, salt: dc.b64uEncode(salt),
    cipher: 'AES-256-GCM', nonce: dc.b64uEncode(nonce), data: dc.b64Encode(ct),
  }, null, 2)}\n`;
}

/** Decrypt a backup file produced by sealBackup(); throws Dc115Error on a bad file or password. */
export async function openBackup(text, password) {
  const bad = (msg) => new Dc115Error('bad_backup', `备份文件格式不正确：${msg}`);
  if (typeof text !== 'string' || text.length > BACKUP_MAX_TEXT) throw bad('文件过大或不是文本');
  let o;
  try {
    o = JSON.parse(text);
  } catch {
    throw bad('不是 JSON');
  }
  if (!isObject(o) || o.format !== BACKUP_FORMAT || o.v !== 1) throw bad('不是 DriveCat 群组凭证备份');
  if (o.kdf !== 'PBKDF2-SHA256' || o.cipher !== 'AES-256-GCM') throw bad('不支持的加密算法');
  if (!intIn(o.iterations, BACKUP_MIN_ITERATIONS, BACKUP_MAX_ITERATIONS)) throw bad('PBKDF2 迭代次数不在允许范围内');
  const salt = b64uDecodeStrict(o.salt, 16);
  const nonce = b64uDecodeStrict(o.nonce, 12);
  if (salt === null || nonce === null || typeof o.data !== 'string') throw bad('salt / nonce / data 格式错误');
  let ct;
  try {
    ct = dc.b64Decode(o.data);
  } catch {
    throw bad('data 不是 base64');
  }
  const key = await backupKey(password, salt, o.iterations, 'decrypt');
  let plain;
  try {
    plain = new Uint8Array(await subtle().decrypt(
      { name: 'AES-GCM', iv: nonce, additionalData: BACKUP_AAD, tagLength: 128 }, key, ct));
  } catch {
    throw new Dc115Error('bad_password', '口令错误，或备份文件已损坏');
  }
  try {
    return JSON.parse(utf8.decode(plain));
  } catch {
    throw bad('内容不是 JSON');
  }
}
