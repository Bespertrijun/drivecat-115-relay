'use strict';
// MD5 / CRC32 / AES-128-CBC / LZ4 / P-224 / Base64 已知答案，以及与 node:crypto 的随机交叉校验。
const test = require('node:test');
const assert = require('node:assert/strict');
const nodeCrypto = require('node:crypto');
const path = require('node:path');

const { md5Hex } = require('../src/md5');
const { crc32 } = require('../src/crc32');
const { aesCbcEncrypt, aesCbcDecrypt } = require('../src/aes');
const { blockUncompress } = require('../src/lz4');
const p224 = require('../src/p224');
const bytes = require('../src/bytes');

const fx = require(path.join(__dirname, 'fixtures', 'ecc115.json'));

function rand(n, seed) {
  // 确定性伪随机，便于复现
  const out = new Uint8Array(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) {
    x ^= x << 13; x >>>= 0;
    x ^= x >>> 17;
    x ^= x << 5; x >>>= 0;
    out[i] = x & 0xff;
  }
  return out;
}

test('md5: RFC 1321 known answers', () => {
  const cases = {
    '': 'd41d8cd98f00b204e9800998ecf8427e',
    a: '0cc175b9c0f1b6a831c399e269772661',
    abc: '900150983cd24fb0d6963f7d28e17f72',
    'message digest': 'f96b697d7cb7938d525a2f31aaf161d0',
    abcdefghijklmnopqrstuvwxyz: 'c3fcd3d76192e4007dfb496cca67e13b',
    '12345678901234567890123456789012345678901234567890123456789012345678901234567890': '57edf4a22be3c955ac49da2e2107b67a',
  };
  for (const [input, want] of Object.entries(cases)) assert.equal(md5Hex(input), want, input);
});

test('md5: Python hashlib fixtures and random lengths vs node:crypto', () => {
  for (const c of fx.md5) assert.equal(md5Hex(bytes.fromHex(c.input_hex)), c.md5);
  for (let n = 0; n < 300; n += 7) {
    const data = rand(n, n + 1);
    assert.equal(md5Hex(data), nodeCrypto.createHash('md5').update(data).digest('hex'), `len ${n}`);
  }
});

test('crc32: known answers and Python zlib fixtures', () => {
  assert.equal(crc32(bytes.utf8Encode('123456789')), 0xcbf43926);
  assert.equal(crc32(new Uint8Array(0)), 0);
  for (const c of fx.crc32) assert.equal(crc32(bytes.fromHex(c.input_hex)), c.crc32);
  // 分段续算
  const all = rand(1000, 9);
  assert.equal(crc32(all.subarray(500), crc32(all.subarray(0, 500))), crc32(all));
});

test('aes: FIPS-197 C.1 single block', () => {
  const key = bytes.fromHex('000102030405060708090a0b0c0d0e0f');
  const pt = bytes.fromHex('00112233445566778899aabbccddeeff');
  const ct = aesCbcEncrypt(key, new Uint8Array(16), pt);
  assert.equal(bytes.toHex(ct), '69c4e0d86a7b0430d8cdb78070b4c55a');
  assert.equal(bytes.toHex(aesCbcDecrypt(key, new Uint8Array(16), ct)), bytes.toHex(pt));
});

test('aes: CBC without padding matches node:crypto', () => {
  for (let blocks = 1; blocks <= 9; blocks++) {
    const key = rand(16, blocks * 3);
    const iv = rand(16, blocks * 5);
    const data = rand(blocks * 16, blocks * 7);
    const c = nodeCrypto.createCipheriv('aes-128-cbc', key, iv).setAutoPadding(false);
    const want = Buffer.concat([c.update(data), c.final()]);
    const got = aesCbcEncrypt(key, iv, data);
    assert.equal(bytes.toHex(got), want.toString('hex'));
    assert.equal(bytes.toHex(aesCbcDecrypt(key, iv, got)), bytes.toHex(data));
  }
  assert.throws(() => aesCbcEncrypt(rand(16, 1), rand(16, 2), rand(15, 3)), /multiple of 16/);
});

test('lz4: literals, overlapping match, extended lengths, truncation', () => {
  // "abcabcabcabc"：3 字面量 + 偏移 3 的 9 字节重叠匹配
  let src = new Uint8Array([0x35, 0x61, 0x62, 0x63, 0x03, 0x00]);
  let dst = new Uint8Array(12);
  assert.equal(blockUncompress(src, dst), 12);
  assert.equal(new TextDecoder().decode(dst), 'abcabcabcabc');

  // 字面量 20 字节（15 + 扩展 5），匹配 4+15+3=22 字节（偏移 1，行程编码），末尾 2 字节字面量
  const lit = 'ABCDEFGHIJKLMNOPQRST';
  src = new Uint8Array([0xff, 5, ...bytes.utf8Encode(lit), 0x01, 0x00, 3, 0x20, 0x78, 0x79]);
  dst = new Uint8Array(20 + 22 + 2);
  assert.equal(blockUncompress(src, dst), 44);
  assert.equal(new TextDecoder().decode(dst), `${lit}${'T'.repeat(22)}xy`);

  // 扩展长度里的 0xff 连续字节：字面量 15+255+0 = 270
  const big = rand(270, 4);
  src = new Uint8Array([0xf0, 0xff, 0x00, ...big]);
  dst = new Uint8Array(270);
  assert.equal(blockUncompress(src, dst), 270);
  assert.deepEqual(dst, big);

  // 截断：声明 5 字节字面量但只有 2 字节 → 停止，不抛错（与 Python 一致）
  dst = new Uint8Array(8);
  assert.equal(blockUncompress(new Uint8Array([0x50, 1, 2]), dst), 0);
  // 输出窗口不够 → 停止
  assert.equal(blockUncompress(new Uint8Array([0x30, 1, 2, 3]), new Uint8Array(2)), 0);
  // 偏移指向窗口之前 → 抛错
  assert.throws(() => blockUncompress(new Uint8Array([0x10, 1, 0x05, 0x00]), new Uint8Array(8)), /offset/);
});

test('p224: generator on curve, order, compressed encoding', () => {
  assert.ok(p224.isOnCurve(p224.G));
  assert.equal(p224.multiply(p224.N, p224.G), null);
  const twoG = p224.multiply(2n, p224.G);
  assert.deepEqual(twoG, p224.double(p224.G));
  assert.deepEqual(p224.multiply(3n, p224.G), p224.add(twoG, p224.G));
  assert.ok(p224.isOnCurve(twoG));
  const server = p224.decodeUncompressed(bytes.fromHex(fx.server_key_hex));
  assert.ok(p224.isOnCurve(server));
  const enc = p224.encodeCompressed(p224.G);
  assert.equal(enc.length, 29);
  assert.equal(enc[0], 0x02 | Number(p224.G.y & 1n));
  assert.throws(() => p224.decodeUncompressed(new Uint8Array(57).fill(4)), /not on P-224/);
});

test('bytes: base64 variants and strictness', () => {
  for (let n = 0; n < 40; n++) {
    const data = rand(n, n + 100);
    const std = Buffer.from(data).toString('base64');
    assert.equal(bytes.b64Encode(data), std);
    assert.deepEqual(bytes.b64Decode(std), data);
    const url = Buffer.from(data).toString('base64url');
    assert.equal(bytes.b64uEncode(data), url);
    assert.deepEqual(bytes.b64uDecode(url), data);
  }
  for (const bad of ['A', 'AA', 'AA=', 'A===', 'AA=A', 'AA-_', 'AB CD', '====']) {
    assert.throws(() => bytes.b64Decode(bad), undefined, bad);
  }
});
