'use strict';
// WebCrypto 摘要封装（浏览器与 Node 22 都有 globalThis.crypto.subtle）。

const { utf8Encode, toHex } = require('./bytes');

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('当前环境不支持 WebCrypto（需要 HTTPS 页面）');
  return c.subtle;
}

function asBytes(input) {
  return typeof input === 'string' ? utf8Encode(input) : input;
}

async function sha1Hex(input) {
  return toHex(new Uint8Array(await subtle().digest('SHA-1', asBytes(input))));
}

async function sha256(input) {
  return new Uint8Array(await subtle().digest('SHA-256', asBytes(input)));
}

async function hmacSha256Hex(key, message) {
  const k = await subtle().importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(new Uint8Array(await subtle().sign('HMAC', k, asBytes(message))));
}

async function hkdfSha256(ikm, salt, info, length) {
  const k = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, length * 8);
  return new Uint8Array(bits);
}

async function aesGcmDecrypt(key, iv, data, aad) {
  const k = await subtle().importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
  const out = await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, data);
  return new Uint8Array(out);
}

module.exports = { subtle, sha1Hex, sha256, hmacSha256Hex, hkdfSha256, aesGcmDecrypt };
