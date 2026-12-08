'use strict';
// dc115-v1 协议实现 vs testdata/vectors.json（PROTOCOL.md §9），以及清单校验 / 旧格式解析。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const zlib = require('node:zlib');
const nodeCrypto = require('node:crypto');

const dc = require('../src/dc115');
const { b64uDecode, toHex, b64Encode } = require('../src/bytes');

const VECTORS = require(path.resolve(__dirname, '..', '..', '..', 'testdata', 'vectors.json'));

function encrypt(encKey, obj, { version = 1, aad = 'dc115-manifest-v1' } = {}) {
  const gz = zlib.gzipSync(Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj)));
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(encKey), nonce);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(gz), c.final(), c.getAuthTag()]);
  return b64Encode(new Uint8Array(Buffer.concat([Buffer.from([version]), nonce, ct])));
}

test('kdf vectors: enc_key / mac_key / auth_token', async () => {
  for (const v of VECTORS.kdf) {
    const keys = await dc.deriveKeys(b64uDecode(v.raw_k_b64u), v.pwd);
    assert.equal(toHex(keys.encKey), v.enc_key_hex, JSON.stringify(v.pwd));
    assert.equal(toHex(keys.macKey), v.mac_key_hex);
    assert.equal(keys.authToken, v.auth_token);
  }
});

test('manifest vectors decrypt to the same JSON', async () => {
  for (const v of VECTORS.manifest) {
    const { encKey } = await dc.deriveKeys(b64uDecode(v.raw_k_b64u), v.pwd);
    const m = await dc.decryptManifest(encKey, v.encrypted_manifest);
    const want = JSON.parse(v.plaintext_json);
    assert.equal(m.title, want.title);
    assert.deepEqual(m.empty_dirs, want.empty_dirs);
    assert.deepEqual(m.items, want.items.map((it) => ({ ...it, preid: it.preid || '' })));
  }
});

test('manifest decrypt with wrong password fails as decrypt_failed', async () => {
  const v = VECTORS.manifest[1];
  const { encKey } = await dc.deriveKeys(b64uDecode(v.raw_k_b64u), 'wrong');
  await assert.rejects(dc.decryptManifest(encKey, v.encrypted_manifest), (e) => e.code === 'decrypt_failed');
});

test('challenge mac vectors', async () => {
  for (const v of VECTORS.challenge_mac) {
    const { macKey } = await dc.deriveKeys(b64uDecode(v.raw_k_b64u), v.pwd);
    assert.equal(await dc.challengeMac(macKey, v.share_id, v.item_id, v.start, v.end, v.ts), v.mac);
  }
});

test('link vectors', () => {
  for (const v of VECTORS.links) assert.deepEqual(dc.parseLink(v.input), v.expected, v.input);
});

test('link parsing extras: ASCII-only strip, first line, relay with port', () => {
  const key = 'AAECAwQFBgcICQoLDA0ODw';
  assert.deepEqual(dc.parseShareInput(`\t\v\f dc115://aB3k9Xm2Qp7Z?r=http%3A%2F%2F10.0.0.2%3A8080#${key} \r\nsecond line`), {
    kind: 'dc115', share_id: 'aB3k9Xm2Qp7Z', key_b64u: key, relay: 'http://10.0.0.2:8080',
  });
  // §1：链接首尾只去掉 6 个 ASCII 空白，全角空格不算
  assert.deepEqual(dc.parseShareInput(`　dc115://aB3k9Xm2Qp7Z#${key}`), { error: 'unrecognized' });
  assert.deepEqual(dc.parseLink(`dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fx.net%2Fpath#${key}`), { error: 'invalid_relay' });
  assert.deepEqual(dc.parseLink(`https://h/s/aB3k9Xm2Qp7Z#x=1&k=${key}`).key_b64u, key);
  assert.deepEqual(dc.parseShareInput('   '), { error: 'empty' });
  assert.deepEqual(dc.parseShareInput('　'), { error: 'unrecognized' });
});

// URL 解码后的 r= 值（§1）→ 期望的 relay；null 表示 {error: 'invalid_relay'}。
// 与 web/test/dc115.test.mjs 保持一致。标 * 的行比 gen_vectors._valid_relay_url 更严（参考实现会接受或抛异常）。
const RELAY_CASES = [
  ['https://x.com', 'https://x.com'],
  ['https://x.com/', 'https://x.com'],
  ['HTTPS://X.com:8443/', 'https://X.com:8443'],
  ['https://x.com:65535', 'https://x.com:65535'],
  ['https://x.com:65536', null],
  ['https://x.com:0', null],
  ['http://[::1]:8080', 'http://[::1]:8080'],
  ['https://x.com:', null],
  ['https://例子.测试', null],
  ['https://xn--fsqu00a.xn--0zwm56d', 'https://xn--fsqu00a.xn--0zwm56d'],
  ['https://x.com//', null],
  ['https://x.com/relay/', null],
  ['https://x.com#', null],
  ['https://x.com/#a', null],
  ['https://user:pw@x.com', null],
  ['https://@x.com', null],
  ['https://:8080', null],
  ['https://', null],
  ['https:x.com', null],
  ['//x.com', null],
  ['wss://x.com', null],
  ['https://x.com?', null], // *
  ['https://x.com/?', null], // *
  [' https://x.com', null], // *
  ['https://x.com ', null], // *
  ['ht\ttps://x.com', null], // *
  ['https://x .com', null], // *
  ['https://x.com\\evil', null], // *
  ['https://x.com%', null], // *
  ['https://x.com:abc', null], // *
  ['https://[::1', null], // *（urlsplit 抛异常）
  ['https://x[::1]', null], // *（urlsplit 抛异常）
  ['https://x.com／evil', null], // *（urlsplit 抛异常：NFKC 后 "／" → "/"）
  ['https://x.com＠y', null], // *（urlsplit 抛异常：NFKC 后 "＠" → "@"）
];

test('relay URL rules for dc115://…?r=', async (t) => {
  const key = 'AAECAwQFBgcICQoLDA0ODw';
  for (const [value, want] of RELAY_CASES) {
    await t.test(JSON.stringify(value), () => {
      const res = dc.parseLink(`dc115://aB3k9Xm2Qp7Z?r=${encodeURIComponent(value)}#${key}`);
      assert.deepEqual(res, want === null
        ? { error: 'invalid_relay' }
        : { kind: 'dc115', share_id: 'aB3k9Xm2Qp7Z', key_b64u: key, relay: want });
    });
  }
  // 与 parse_link() 一样，Relay 不合法优先于 share_id / key 错误
  assert.deepEqual(dc.parseLink('dc115://x?r=https%3A%2F%2Fu%40x.com#y'), { error: 'invalid_relay' });
});

test('pwd strips only the six ASCII whitespace characters, no normalisation', async () => {
  const raw = b64uDecode('jzocXpsNfyRorOE1eb3wJA');
  const a = await dc.deriveKeys(raw, 'Ab1');
  assert.equal((await dc.deriveKeys(raw, '\t\n\v\f\r Ab1 \r\n\t\v\f')).authToken, a.authToken);
  for (const keep of ['　Ab1', 'Ab1　', ' Ab1', 'Ab1﻿', '\x1cAb1', 'Ab1\x85', ' Ab1', 'ab1']) {
    assert.notEqual((await dc.deriveKeys(raw, keep)).authToken, a.authToken, JSON.stringify(keep));
  }
  assert.notEqual((await dc.deriveKeys(raw, 'é')).authToken, (await dc.deriveKeys(raw, 'é')).authToken);
  assert.equal(dc.asciiStrip('\t\n\v\f\r x y \r\n'), 'x y');
  assert.equal(dc.asciiStrip('　x '), '　x ');
  assert.equal(dc.asciiStrip(' ﻿x﻿ '), '﻿x﻿');
});

test('manifest_validation vectors: accept/reject matches §3.1', async (t) => {
  assert.ok(VECTORS.manifest_validation.length > 0);
  for (const c of VECTORS.manifest_validation) {
    await t.test(c.name, () => {
      let err = null;
      try {
        dc.validateManifest(JSON.parse(JSON.stringify(c.manifest)));
      } catch (e) {
        if (!(e instanceof dc.ManifestError) || e.code !== 'invalid_manifest') throw e;
        err = e;
      }
      assert.equal(err === null, c.valid,
        `${c.name}: expected ${c.valid ? 'accept' : 'reject'}, got ${err ? `reject (${err.message})` : 'accept'}`);
    });
  }
});

test('manifest validation counts code points and keeps its normalised return shape', () => {
  const emoji = '\u{1F600}'; // 1 个码点，2 个 UTF-16 单元
  const base = () => ({ v: 1, title: 't', created_at: 1, items: [{ id: '1', path: 'a/b.mkv', size: 1, sha1: 'a'.repeat(40), note: 'x' }], extra: 1 });
  assert.equal(dc.validateManifest({ ...base(), title: emoji.repeat(200) }).title, emoji.repeat(200));
  assert.throws(() => dc.validateManifest({ ...base(), title: emoji.repeat(201) }), dc.ManifestError);
  const id32 = base();
  id32.items[0].id = emoji.repeat(32);
  assert.equal(dc.validateManifest(id32).items[0].id, emoji.repeat(32));
  const id33 = base();
  id33.items[0].id = emoji.repeat(33);
  assert.throws(() => dc.validateManifest(id33), dc.ManifestError);
  // 规范化副本：preid 补成 ""，未知字段丢弃，empty_dirs 缺省为 []
  assert.deepEqual(dc.validateManifest(base()), {
    v: 1, title: 't', created_at: 1, items: [{ id: '1', path: 'a/b.mkv', size: 1, sha1: 'a'.repeat(40), preid: '' }], empty_dirs: [],
  });
  assert.deepEqual(dc.validateManifest({ ...base(), empty_dirs: ['a', 'a/c'] }).empty_dirs, ['a', 'a/c']);
  assert.equal(dc.validateManifest({ ...base(), created_at: Number.MAX_SAFE_INTEGER }).created_at, Number.MAX_SAFE_INTEGER);
  assert.throws(() => dc.validateManifest({ ...base(), created_at: 2 ** 60 }), dc.ManifestError); // §3.1 上限 2^53−1
  for (const mutate of [
    (m) => { m.empty_dirs = null; },
    (m) => { m.created_at = null; },
    (m) => { m.v = '1'; },
    (m) => { m.items[0].preid = 0; },
    (m) => { m.empty_dirs = ['a/b.mkv/c/d']; },
  ]) {
    const m = base();
    mutate(m);
    assert.throws(() => dc.validateManifest(m), dc.ManifestError, mutate.toString());
  }
});

test('manifest validation rejects path traversal and malformed fields', () => {
  const base = () => ({ v: 1, title: 't', created_at: 1, items: [{ id: '1', path: 'a/b.mkv', size: 1, sha1: 'a'.repeat(40) }] });
  const bad = [
    (m) => { m.v = 2; },
    (m) => { m.items = []; },
    (m) => { m.items[0].path = '../x'; },
    (m) => { m.items[0].path = 'a/./x'; },
    (m) => { m.items[0].path = '/abs'; },
    (m) => { m.items[0].path = 'dir/'; },
    (m) => { m.items[0].path = 'a//b'; },
    (m) => { m.items[0].path = 'a\\b'; },
    (m) => { m.items[0].path = 'a\u0000b'; },
    (m) => { m.items[0].sha1 = 'A'.repeat(40); },
    (m) => { m.items[0].preid = 'xyz'; },
    (m) => { m.items[0].size = -1; },
    (m) => { m.items[0].size = 1.5; },
    (m) => { m.items[0].size = 2 ** 60; },
    (m) => { m.items[0].id = ''; },
    (m) => { m.items[0].id = 'x'.repeat(33); },
    (m) => { m.items.push({ ...m.items[0], id: '2' }); },
    (m) => { m.items.push({ ...m.items[0], path: 'c' }); },
    (m) => { m.title = 'x'.repeat(201); },
    (m) => { m.empty_dirs = ['../up']; },
    (m) => { m.empty_dirs = ['a/b.mkv']; },
    (m) => { m.items.push({ id: '2', path: 'a/b.mkv/c', size: 1, sha1: 'b'.repeat(40) }); },
  ];
  for (const [i, mutate] of bad.entries()) {
    const m = base();
    mutate(m);
    assert.throws(() => dc.validateManifest(m), dc.ManifestError, `case ${i}`);
  }
  const ok = dc.validateManifest({ ...base(), empty_dirs: ['a/empty'] });
  assert.equal(ok.items[0].preid, '');
  assert.equal(dc.validateManifest({ ...base(), title: '中'.repeat(200) }).title.length, 200);
});

test('decryptManifest rejects bad envelope versions, AAD, sizes and gzip bombs', async () => {
  const encKey = new Uint8Array(32).fill(7);
  const good = { v: 1, title: '', created_at: 0, items: [{ id: '1', path: 'a', size: 0, sha1: 'a'.repeat(40) }] };
  assert.equal((await dc.decryptManifest(encKey, encrypt(encKey, good))).items.length, 1);
  await assert.rejects(dc.decryptManifest(encKey, encrypt(encKey, good, { version: 2 })), /版本/);
  await assert.rejects(dc.decryptManifest(encKey, encrypt(encKey, good, { aad: 'other' })), (e) => e.code === 'decrypt_failed');
  await assert.rejects(dc.decryptManifest(encKey, 'not base64!'), (e) => e.code === 'bad_payload');
  await assert.rejects(dc.decryptManifest(encKey, b64Encode(new Uint8Array(2097153).fill(1))), /2 MiB/);
  await assert.rejects(dc.decryptManifest(encKey, encrypt(encKey, '{"v":1,')), (e) => e.code === 'bad_manifest');
  // 70 MiB 的 0 压缩后很小，解压超过上限必须中止
  const bomb = zlib.gzipSync(Buffer.alloc(70 * 1024 * 1024));
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(encKey), nonce);
  c.setAAD(Buffer.from('dc115-manifest-v1'));
  const ct = Buffer.concat([c.update(bomb), c.final(), c.getAuthTag()]);
  const b64 = b64Encode(new Uint8Array(Buffer.concat([Buffer.from([1]), nonce, ct])));
  await assert.rejects(dc.decryptManifest(encKey, b64), (e) => e.code === 'too_large');
});

test('envelope limits: payload must be > 29 bytes; plaintext ≤ 16 MiB (§3.2)', async () => {
  const encKey = new Uint8Array(32).fill(9);
  const p29 = new Uint8Array(29);
  p29[0] = 1;
  await assert.rejects(dc.decryptManifest(encKey, b64Encode(p29)), (e) => e.code === 'bad_payload' && /过短/.test(e.message));
  assert.equal(dc.MAX_JSON_BYTES, 16 * 1024 * 1024);
  const head = '{"v":1,"title":"","created_at":0,"items":[{"id":"1","path":"a","size":0,"sha1":"' + 'a'.repeat(40) + '"}],"pad":"';
  const padded = (n) => head + 'x'.repeat(n - head.length - 2) + '"}';
  const exact = padded(dc.MAX_JSON_BYTES);
  assert.equal(Buffer.byteLength(exact), dc.MAX_JSON_BYTES);
  assert.equal((await dc.decryptManifest(encKey, encrypt(encKey, exact))).items.length, 1);
  await assert.rejects(dc.decryptManifest(encKey, encrypt(encKey, padded(dc.MAX_JSON_BYTES + 1))), (e) => e.code === 'too_large');
});

test('path depth / length limits reject the review\'s pathological manifest up front', () => {
  // 5000 项 × 400 层：第一项就因层数超限被拒，不会逐项展开
  const deep = Array(400).fill('d').join('/'); // 799 个字符：长度合法，层数超限
  const items = Array.from({ length: 5000 }, (_, i) => ({ id: String(i + 1), path: `${deep}/f${i}`, size: 1, sha1: 'a'.repeat(40) }));
  assert.throws(() => dc.validateManifest({ v: 1, title: '', created_at: 0, items }), /items\[0\]\.path 路径超过 32 层/);
  const base = () => ({ v: 1, title: '', created_at: 0, items: [{ id: '1', path: 'a', size: 1, sha1: 'a'.repeat(40) }] });
  const huge = 'x'.repeat(5 * 1024 * 1024);
  assert.throws(() => dc.validateManifest({ ...base(), items: [{ ...base().items[0], path: huge }] }), /超过 1024 个字符/);
  assert.throws(() => dc.validateManifest({ ...base(), title: huge }), /title/);
  assert.throws(() => dc.validateManifest({ ...base(), empty_dirs: Array.from({ length: 5001 }, (_, i) => `e${i}`) }), /empty_dirs 最多 5000 项/);
  // 按码点计：1024 个码点（2043 个 UTF-16 单元）的路径仍合法，多一个码点就不合法
  const e = '\u{1F600}';
  const okPath = [e.repeat(255), e.repeat(255), e.repeat(255), e.repeat(254), 'y'].join('/');
  assert.equal([...okPath].length, 1024);
  assert.equal(okPath.length, 2043);
  assert.equal(dc.validateManifest({ ...base(), items: [{ ...base().items[0], path: okPath }] }).items[0].path, okPath);
  assert.throws(() => dc.validateManifest({ ...base(), items: [{ ...base().items[0], path: `${okPath}z` }] }), /超过 1024 个字符/);
});

test('legacy 115:// lines', () => {
  const sha = 'A'.repeat(40);
  const pre = 'b'.repeat(40);
  const r = dc.parseShareInput(`115://Show/S1/E01.mkv|1024|${sha}\n\n115:///weird|name.txt|0|${sha.toLowerCase()}|${pre}\r\n`);
  assert.equal(r.kind, 'legacy');
  assert.deepEqual(r.manifest.items, [
    { id: '1', path: 'Show/S1/E01.mkv', size: 1024, sha1: 'a'.repeat(40), preid: '' },
    { id: '2', path: 'weird|name.txt', size: 0, sha1: 'a'.repeat(40), preid: pre },
  ]);
  assert.deepEqual(dc.parseShareInput(`115://a|x|${sha}`), { error: 'invalid_legacy_line', line: 1 });
  assert.deepEqual(dc.parseShareInput(`115://a|1|${sha}\nhello`), { error: 'invalid_legacy_line', line: 2 });
  assert.equal(dc.parseShareInput(`115://../a|1|${sha}`).error, 'invalid_legacy_manifest');
});
