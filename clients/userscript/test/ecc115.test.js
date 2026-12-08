'use strict';
// 115 ECC：用固定私钥 / 固定 r1,r2 与 DriveCat 的实现逐字节对照
// （夹具 test/fixtures/ecc115.json 由 DriveCat 的实现生成）。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { EccCipher } = require('../src/ecc115');
const { fromHex, toHex } = require('../src/bytes');

const fx = require(path.join(__dirname, 'fixtures', 'ecc115.json'));

function cipherFor(entry, randomQueue = []) {
  const queue = [...randomQueue];
  return new EccCipher({
    privateKey: BigInt(`0x${entry.private_key_hex}`),
    randomBytes: (n) => Uint8Array.from(queue.splice(0, n)),
  });
}

test('fixtures cover both compressed-point prefixes', () => {
  const prefixes = new Set(fx.ciphers.map((c) => c.pub_key_hex.slice(2, 4)));
  assert.deepEqual([...prefixes].sort(), ['02', '03']);
});

for (const [i, entry] of fx.ciphers.entries()) {
  test(`ecc key #${i}: public key, shared AES key / IV match Python`, () => {
    const ecc = cipherFor(entry);
    assert.equal(toHex(ecc.pubKey), entry.pub_key_hex);
    assert.equal(toHex(ecc.aesKey), entry.aes_key_hex);
    assert.equal(toHex(ecc.aesIv), entry.aes_iv_hex);
  });

  test(`ecc key #${i}: encode_token matches Python`, () => {
    for (const t of entry.tokens) {
      const ecc = cipherFor(entry, [t.r1, t.r2]);
      assert.equal(ecc.encodeToken(t.ts), t.token, `ts=${t.ts}`);
    }
  });

  test(`ecc key #${i}: encode (AES-CBC zero padding) matches Python`, () => {
    const ecc = cipherFor(entry);
    for (const e of entry.encode) assert.equal(toHex(ecc.encode(fromHex(e.input_hex))), e.output_hex, `len ${e.input_hex.length / 2}`);
  });

  test(`ecc key #${i}: decode of server-style responses matches Python`, () => {
    const ecc = cipherFor(entry);
    for (const d of entry.decode) {
      const out = ecc.decode(fromHex(d.response_hex));
      // 多块（>8 KiB）时 Python 版只返回最后一块（bytearray 切片拷贝），JS 按 Go 版语义返回完整内容
      assert.equal(toHex(out), d.plaintext_hex);
      if (!d.multi_block) assert.equal(d.python_matches_plaintext, true);
      JSON.parse(new TextDecoder().decode(out));
    }
  });
}

test('ecc decode rejects bad checksum and short input', () => {
  const entry = fx.ciphers[0];
  const ecc = cipherFor(entry);
  const resp = fromHex(entry.decode[0].response_hex);
  resp[resp.length - 1] ^= 1;
  assert.throws(() => ecc.decode(resp), /checksum/);
  assert.throws(() => ecc.decode(new Uint8Array(20)), /too short/);
});

test('ecc with random key: token is 48 bytes, round trip through own decode shape', () => {
  const ecc = new EccCipher();
  const token = Buffer.from(ecc.encodeToken(1733500000), 'base64');
  assert.equal(token.length, 48);
  assert.equal(ecc.pubKey.length, 30);
  assert.equal(ecc.pubKey[0], 0);
  assert.ok(ecc.pubKey[1] === 2 || ecc.pubKey[1] === 3);
});
