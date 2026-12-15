'use strict';
// 字节工具：UTF-8、hex、Base64 / Base64URL、拼接、小端整数。

const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function lookup(alphabet) {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i++) table[alphabet.charCodeAt(i)] = i;
  return table;
}
const STD_LOOKUP = lookup(B64_STD);
const URL_LOOKUP = lookup(B64_URL);

function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

/**
 * 严格 UTF-8 解码（非法字节抛错，与 Python bytes.decode('utf-8') 一致）。
 * @param {boolean} [keepBom] 保留开头的 BOM（U+FEFF）。TextDecoder 默认会悄悄去掉它；保留后 JSON.parse
 *   会拒绝 BOM 开头的文本，与 Python json.loads 一致。
 */
function utf8Decode(bytes, keepBom = false) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: keepBom }).decode(bytes);
}

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error('invalid hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function encode64(bytes, alphabet, pad) {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + alphabet[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + (pad ? '==' : '');
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + (pad ? '=' : '');
  }
  return out;
}

function decode64(text, table) {
  const len = text.length;
  if (len % 4 === 1) throw new Error('invalid base64 length');
  const out = new Uint8Array(Math.floor((len * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < len; i++) {
    const c = text.charCodeAt(i);
    const v = c < 128 ? table[c] : -1;
    if (v < 0) throw new Error('invalid base64 character');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out.subarray(0, o);
}

/** 标准 Base64（带 = 填充）。 */
function b64Encode(bytes) {
  return encode64(bytes, B64_STD, true);
}

/** 严格的标准 Base64 解码：只允许字母表字符，长度是 4 的倍数，= 只能出现在末尾 1~2 位。 */
function b64Decode(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0) throw new Error('invalid base64');
  const m = /^([A-Za-z0-9+/]*)(={0,2})$/.exec(text);
  if (!m) throw new Error('invalid base64');
  if (m[2] && (m[1].length + m[2].length) % 4 !== 0) throw new Error('invalid base64');
  return decode64(m[1], STD_LOOKUP);
}

/** 无填充 Base64URL。 */
function b64uEncode(bytes) {
  return encode64(bytes, B64_URL, false);
}

function b64uDecode(text) {
  return decode64(text.replace(/=+$/, ''), URL_LOOKUP);
}

/**
 * 严格的无填充 Base64URL 解码（GROUPS_PROTOCOL.md §0）：只允许字母表字符、不得带 = 填充、
 * 必须是规范编码（末尾多余的比特为 0，即重新编码后与输入逐字符相同）。不合法抛错。
 * @param {number} [length] 要求解码后恰好这么多字节
 */
function b64uDecodeStrict(text, length) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new Error('invalid base64url');
  }
  const raw = decode64(text, URL_LOOKUP);
  if (b64uEncode(raw) !== text) throw new Error('non-canonical base64url');
  if (length !== undefined && raw.length !== length) throw new Error('unexpected base64url length');
  return raw;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function writeU32LE(buf, off, value) {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >>> 8) & 0xff;
  buf[off + 2] = (value >>> 16) & 0xff;
  buf[off + 3] = (value >>> 24) & 0xff;
}

function bigToBytes(value, length) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error('integer too large');
  return out;
}

function bytesToBig(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

module.exports = {
  utf8Encode, utf8Decode, toHex, fromHex,
  b64Encode, b64Decode, b64uEncode, b64uDecode, b64uDecodeStrict,
  concatBytes, readU32LE, writeU32LE, bigToBytes, bytesToBig,
};
