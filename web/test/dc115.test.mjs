// Run: node --test web/test/
// Byte-level conformance of web/static/dc115.mjs against testdata/vectors.json.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import * as dc from '../static/dc115.mjs';

const vectors = JSON.parse(readFileSync(new URL('../../testdata/vectors.json', import.meta.url), 'utf8'));

const SAMPLE = JSON.parse(vectors.manifest[0].plaintext_json);
const clone = (o) => JSON.parse(JSON.stringify(o));

test('kdf vectors', async (t) => {
  assert.ok(vectors.kdf.length > 0);
  for (const v of vectors.kdf) {
    await t.test(`raw_k=${v.raw_k_b64u} pwd=${JSON.stringify(v.pwd)}`, async () => {
      const k = await dc.deriveKeys(dc.b64uDecode(v.raw_k_b64u), v.pwd);
      assert.equal(dc.toHex(k.encKey), v.enc_key_hex);
      assert.equal(dc.toHex(k.macKey), v.mac_key_hex);
      assert.equal(k.authToken, v.auth_token);
    });
  }
});

test('pwd strips only the six ASCII whitespace characters and is case-sensitive', async () => {
  const raw = dc.b64uDecode('jzocXpsNfyRorOE1eb3wJA');
  const a = await dc.deriveKeys(raw, 'Ab1');
  const b = await dc.deriveKeys(raw, '\t\n\v\f\r Ab1 \r\n\t\v\f');
  const c = await dc.deriveKeys(raw, 'ab1');
  assert.equal(a.authToken, b.authToken);
  assert.notEqual(a.authToken, c.authToken);
  for (const keep of ['\u3000Ab1', 'Ab1\u3000', '\u00a0Ab1', 'Ab1\ufeff', '\x1cAb1', 'Ab1\x85', '\u2003Ab1']) {
    const k = await dc.deriveKeys(raw, keep);
    assert.notEqual(k.authToken, a.authToken, JSON.stringify(keep));
  }
  assert.equal(dc.asciiStrip('\t\n\v\f\r x y \r\n'), 'x y');
  assert.equal(dc.asciiStrip('\u3000x\u00a0'), '\u3000x\u00a0');
  assert.equal(dc.asciiStrip(' \ufeffx\ufeff '), '\ufeffx\ufeff');
  assert.equal(dc.asciiStrip('\x1c\x85x\u2028'), '\x1c\x85x\u2028');
  // no Unicode normalisation: NFC and NFD forms of "\u00e9" are different codes
  const nfc = await dc.deriveKeys(raw, '\u00e9');
  const nfd = await dc.deriveKeys(raw, 'e\u0301');
  assert.notEqual(nfc.authToken, nfd.authToken);
});

test('manifest vectors decrypt to the exact plaintext JSON', async (t) => {
  for (const v of vectors.manifest) {
    await t.test(`raw_k=${v.raw_k_b64u} pwd=${JSON.stringify(v.pwd)}`, async () => {
      const k = await dc.deriveKeys(dc.b64uDecode(v.raw_k_b64u), v.pwd);
      const text = await dc.decryptManifestText(k.encKey, v.encrypted_manifest);
      assert.equal(text, v.plaintext_json);
      const m = await dc.openManifest(k.encKey, v.encrypted_manifest);
      assert.deepEqual(m, JSON.parse(v.plaintext_json));
      // payload header: version byte + the vector's fixed nonce
      const payload = dc.b64Decode(v.encrypted_manifest);
      assert.equal(payload[0], 1);
      assert.equal(dc.toHex(payload.subarray(1, 13)), v.nonce_hex);
    });
  }
});

test('encrypt with the vector nonce round-trips', async () => {
  for (const v of vectors.manifest) {
    const k = await dc.deriveKeys(dc.b64uDecode(v.raw_k_b64u), v.pwd);
    const enc = await dc.encryptManifest(k.encKey, v.plaintext_json, dc.fromHex(v.nonce_hex));
    assert.equal(dc.toHex(dc.b64Decode(enc).subarray(0, 13)), `01${v.nonce_hex}`);
    assert.equal(await dc.decryptManifestText(k.encKey, enc), v.plaintext_json);
  }
});

test('decryption failures', async () => {
  const v = vectors.manifest[1];
  const raw = dc.b64uDecode(v.raw_k_b64u);
  const wrong = await dc.deriveKeys(raw, 'wrong');
  await assert.rejects(dc.decryptManifestText(wrong.encKey, v.encrypted_manifest), { code: 'decrypt_failed' });

  const k = await dc.deriveKeys(raw, v.pwd);
  const payload = dc.b64Decode(v.encrypted_manifest);
  const badVersion = payload.slice();
  badVersion[0] = 2;
  await assert.rejects(dc.decryptManifestText(k.encKey, dc.b64Encode(badVersion)), { code: 'unsupported_version' });

  const tampered = payload.slice();
  tampered[tampered.length - 1] ^= 1;
  await assert.rejects(dc.decryptManifestText(k.encKey, dc.b64Encode(tampered)), { code: 'decrypt_failed' });

  await assert.rejects(dc.decryptManifestText(k.encKey, dc.b64Encode(payload.subarray(0, 29))), { code: 'bad_payload' });
  await assert.rejects(dc.decryptManifestText(k.encKey, 'not base64!'), { code: 'bad_payload' });
  await assert.rejects(dc.decryptManifestText(k.encKey, v.encrypted_manifest.replace(/=+$/, '')), { code: 'bad_payload' });
});

test('gzip bomb guard', async () => {
  const k = await dc.deriveKeys(new Uint8Array(16), '');
  const big = JSON.stringify({ pad: 'a'.repeat(4096) });
  const enc = await dc.encryptManifest(k.encKey, big);
  await assert.rejects(dc.decryptManifestText(k.encKey, enc, 1024), { code: 'too_large' });
  assert.equal(await dc.decryptManifestText(k.encKey, enc, 1 << 20), big);
});

test('envelope limits: payload > 29 bytes, plaintext ≤ 16 MiB by default (§3.2)', async () => {
  const k = await dc.deriveKeys(new Uint8Array(16), '');
  const p29 = new Uint8Array(29);
  p29[0] = 1;
  await assert.rejects(dc.decryptManifestText(k.encKey, dc.b64Encode(p29)), { code: 'bad_payload' });
  assert.equal(dc.MAX_PLAINTEXT_BYTES, 16 * 1024 * 1024);
  const head = `{"v":1,"title":"","created_at":0,"items":[{"id":"1","path":"a","size":0,"sha1":"${'a'.repeat(40)}"}],"pad":"`;
  const padded = (n) => `${head}${'x'.repeat(n - head.length - 2)}"}`;
  const exact = padded(dc.MAX_PLAINTEXT_BYTES);
  assert.equal(new TextEncoder().encode(exact).length, dc.MAX_PLAINTEXT_BYTES);
  assert.equal((await dc.openManifest(k.encKey, await dc.encryptManifest(k.encKey, exact))).items.length, 1);
  const over = await dc.encryptManifest(k.encKey, padded(dc.MAX_PLAINTEXT_BYTES + 1));
  await assert.rejects(dc.openManifest(k.encKey, over), { code: 'too_large' });
});

test('challenge_mac vectors', async (t) => {
  for (const v of vectors.challenge_mac) {
    await t.test(`${v.share_id}/${v.item_id}`, async () => {
      const k = await dc.deriveKeys(dc.b64uDecode(v.raw_k_b64u), v.pwd);
      const mac = await dc.challengeMac(k.macKey, v.share_id, v.item_id, v.start, v.end, v.ts);
      assert.equal(mac, v.mac);
    });
  }
});

test('link vectors', async (t) => {
  for (const v of vectors.links) {
    await t.test(JSON.stringify(v.input), () => {
      assert.deepEqual(dc.parseLink(v.input), v.expected);
    });
  }
});

test('link parsing extras', () => {
  const key = 'AAECAwQFBgcICQoLDA0ODw';
  assert.deepEqual(dc.parseLink(`https://r.example/s/aB3k9Xm2Qp7Z#x=1&k=${key}`).key_b64u, key);
  assert.equal(dc.parseLink(`https://r.example/s/aB3k9Xm2Qp7Z#k=${key}x`).error, 'invalid_key');
  assert.equal(dc.parseLink(`https://r.example/s/aB3k9Xm2Qp7Z#k=${key.slice(0, 21)}+`).error, 'invalid_key');
  assert.equal(dc.parseLink(`dc115://aB3k9Xm2Qp7Z?r=https%3A%2F%2Fr.example%2Fsub#${key}`).error, 'invalid_relay');
  assert.equal(dc.parseLink(`dc115://aB3k9Xm2Qp7Z?r=%E0%A4%A#${key}`).error, 'invalid_relay');
  assert.equal(dc.parseLink(`dc115://aB3k9Xm2Qp7Z?r=http%3A%2F%2F127.0.0.1%3A8080#${key}`).relay, 'http://127.0.0.1:8080');
  assert.equal(dc.parseLink(`dc115://aB3k9Xm2Qp7Z#${key}`).relay, null);
  assert.equal(dc.parseLink('').error, 'unrecognized');
  assert.equal(dc.parseLink('115://a.mkv|1|da39a3ee5e6b4b0d3255bfef95601890afd80709').error, 'unrecognized');
  // §1: only the six ASCII whitespace characters are trimmed from a link
  assert.equal(dc.parseLink(`\t\v\f dc115://aB3k9Xm2Qp7Z#${key}\r\n`).share_id, 'aB3k9Xm2Qp7Z');
  assert.equal(dc.parseLink(`　dc115://aB3k9Xm2Qp7Z#${key}`).error, 'unrecognized');

  assert.equal(dc.parseFragment('#k=abc&x=1').get('k'), 'abc');
  assert.equal(dc.parseFragment('').get('k'), undefined);
  assert.equal(dc.isValidKey(key), true);
  assert.equal(dc.isValidKey(`${key}=`), false);
  assert.equal(dc.isValidShareId('aB3k9Xm2Qp7Z'), true);
  assert.equal(dc.isValidShareId('aB3k9Xm2Qp7'), false);
  assert.equal(dc.isValidShareId('aB3k9Xm2Qp7_'), false);
});

// Decoded r= values (§1) → expected relay, or null for {error: 'invalid_relay'}.
// Keep in sync with clients/userscript/test/dc115.test.js. Rows marked * are
// stricter than gen_vectors._valid_relay_url, which accepts them (or raises).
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
  ['https://[::1', null], // * (urlsplit raises)
  ['https://x[::1]', null], // * (urlsplit raises)
  ['https://x.com／evil', null], // * (urlsplit raises: NFKC "／" → "/")
  ['https://x.com＠y', null], // * (urlsplit raises: NFKC "＠" → "@")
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
  // invalid relay wins over a bad share id / key, like parse_link()
  assert.deepEqual(dc.parseLink('dc115://x?r=https%3A%2F%2Fu%40x.com#y'), { error: 'invalid_relay' });
  // r= is decoded like Python unquote(): "+" stays, malformed escapes stay literal
  assert.equal(dc.pyUnquote('a+b%20c%2'), 'a+b c%2');
  assert.equal(dc.pyUnquote('%E4%BE%8B%FF'), '例�');
});

test('share link and userscript hand-off', () => {
  const key = 'AAECAwQFBgcICQoLDA0ODw';
  const link = dc.shareLink('https://relay.example.com:8443', 'aB3k9Xm2Qp7Z', key);
  assert.equal(link, `https://relay.example.com:8443/s/aB3k9Xm2Qp7Z#k=${key}`);
  assert.deepEqual(dc.parseLink(link), {
    kind: 'web', share_id: 'aB3k9Xm2Qp7Z', key_b64u: key, relay: 'https://relay.example.com:8443',
  });
  const url = dc.handoffUrl(link);
  assert.equal(url, `https://115.com/#dc115=${encodeURIComponent(link)}`);
  assert.ok(url.startsWith('https://115.com/#dc115=https%3A%2F%2F'));
  assert.equal(decodeURIComponent(url.split('#dc115=')[1]), link);
});

test('manifest validation accepts the vector manifest', () => {
  assert.equal(dc.validateManifest(clone(SAMPLE)).items.length, 3);
  const minimal = { v: 1, title: '', created_at: 0, items: [{ id: '1', path: 'a', size: 0, sha1: 'a'.repeat(40) }] };
  assert.ok(dc.validateManifest(minimal));
  const maxTitle = { ...clone(minimal), title: '字'.repeat(200) };
  assert.ok(dc.validateManifest(maxTitle));
  const fiveK = { ...clone(minimal), items: Array.from({ length: 5000 }, (_, i) => ({ id: String(i + 1), path: `f${i}`, size: i, sha1: 'b'.repeat(40) })) };
  assert.ok(dc.validateManifest(fiveK));
});

test('manifest_validation vectors: accept/reject matches §3.1', async (t) => {
  assert.ok(vectors.manifest_validation.length > 0);
  for (const c of vectors.manifest_validation) {
    await t.test(c.name, () => {
      let err = null;
      try {
        dc.validateManifest(clone(c.manifest));
      } catch (e) {
        if (e.code !== 'invalid_manifest') throw e;
        err = e;
      }
      assert.equal(err === null, c.valid,
        `${c.name}: expected ${c.valid ? 'accept' : 'reject'}, got ${err ? `reject (${err.message})` : 'accept'}`);
    });
  }
});

test('manifest validation edge cases beyond the vectors', async (t) => {
  const emoji = '\u{1F600}'; // one code point, two UTF-16 units
  const accept = {
    'title 200 astral code points': (m) => { m.title = emoji.repeat(200); },
    'id 32 astral code points': (m) => { m.items[0].id = emoji.repeat(32); },
    'created_at 0': (m) => { m.created_at = 0; },
    'created_at 2^53-1': (m) => { m.created_at = Number.MAX_SAFE_INTEGER; },
    'size 0': (m) => { m.items[0].size = 0; },
    'nested empty dirs': (m) => { m.empty_dirs = ['x', 'x/y', 'x/y/z']; },
    'empty dir above files and dirs': (m) => { m.empty_dirs = ['Season 1', 'Season 1/Extras']; },
    'file named like a dir prefix': (m) => { m.items[2].path = 'Season'; },
  };
  for (const [name, mutate] of Object.entries(accept)) {
    await t.test(`accept: ${name}`, () => {
      const m = clone(SAMPLE);
      mutate(m);
      assert.equal(dc.validateManifest(m), m);
    });
  }
  const reject = {
    'title 201 astral code points': (m) => { m.title = emoji.repeat(201); },
    'id 33 astral code points': (m) => { m.items[0].id = emoji.repeat(33); },
    'v "1"': (m) => { m.v = '1'; },
    'created_at 2^60': (m) => { m.created_at = 2 ** 60; },
    'v true': (m) => { m.v = true; },
    'created_at null': (m) => { m.created_at = null; },
    'created_at true': (m) => { m.created_at = true; },
    'size null': (m) => { m.items[0].size = null; },
    'size "1"': (m) => { m.items[0].size = '1'; },
    'preid number': (m) => { m.items[0].preid = 0; },
    'sha1 missing': (m) => { delete m.items[0].sha1; },
    'empty_dirs null': (m) => { m.empty_dirs = null; },
    'empty_dirs object': (m) => { m.empty_dirs = {}; },
    'empty_dir not a string': (m) => { m.empty_dirs = [1]; },
    'file is ancestor of a deeper file': (m) => { m.items[2].path = 'Season 1/E01.mkv/a/b'; },
    'file is ancestor of a deeper empty dir': (m) => { m.empty_dirs = ['readme.txt/a/b']; },
    'items not an array': (m) => { m.items = { 0: m.items[0] }; },
  };
  for (const [name, mutate] of Object.entries(reject)) {
    await t.test(`reject: ${name}`, () => {
      const m = clone(SAMPLE);
      mutate(m);
      assert.throws(() => dc.validateManifest(m), { code: 'invalid_manifest' });
    });
  }
});

test('manifest validation rejects every §3.1 violation', async (t) => {
  const cases = {
    'not an object': () => [],
    'v != 1': (m) => { m.v = 2; },
    'missing title': (m) => { delete m.title; },
    'title > 200': (m) => { m.title = 'x'.repeat(201); },
    'created_at float': (m) => { m.created_at = 1.5; },
    'created_at string': (m) => { m.created_at = '1733500000'; },
    'created_at negative': (m) => { m.created_at = -1; },
    'created_at missing': (m) => { delete m.created_at; },
    'items empty': (m) => { m.items = []; },
    'items > MAX_ITEMS': (m) => { m.items = Array.from({ length: dc.MAX_ITEMS + 1 }, (_, i) => ({ ...m.items[0], id: String(i), path: `f${i}` })); },
    'item not object': (m) => { m.items[0] = 'x'; },
    'id missing': (m) => { delete m.items[0].id; },
    'id empty': (m) => { m.items[0].id = ''; },
    'id > 32': (m) => { m.items[0].id = 'x'.repeat(33); },
    'id number': (m) => { m.items[0].id = 1; },
    'duplicate id': (m) => { m.items[1].id = m.items[0].id; },
    'path leading /': (m) => { m.items[0].path = '/etc/passwd'; },
    'path trailing /': (m) => { m.items[0].path = 'a/'; },
    'path ..': (m) => { m.items[0].path = 'a/../../b'; },
    'path .': (m) => { m.items[0].path = './a'; },
    'path empty segment': (m) => { m.items[0].path = 'a//b'; },
    'path backslash': (m) => { m.items[0].path = 'a\\b'; },
    'path NUL': (m) => { m.items[0].path = 'a\u0000b'; },
    'path empty': (m) => { m.items[0].path = ''; },
    'duplicate path': (m) => { m.items[1].path = m.items[0].path; },
    'size negative': (m) => { m.items[0].size = -1; },
    'size float': (m) => { m.items[0].size = 1.5; },
    'size unsafe': (m) => { m.items[0].size = 2 ** 53; },
    'sha1 uppercase': (m) => { m.items[0].sha1 = m.items[0].sha1.toUpperCase(); },
    'sha1 short': (m) => { m.items[0].sha1 = 'abc'; },
    'preid uppercase': (m) => { m.items[1].preid = m.items[1].preid.toUpperCase().replace(/^0/, 'A'); },
    'preid null': (m) => { m.items[1].preid = null; },
    'preid short': (m) => { m.items[1].preid = 'abcd'; },
    'empty_dirs not array': (m) => { m.empty_dirs = 'x'; },
    'empty_dirs traversal': (m) => { m.empty_dirs = ['../x']; },
    'empty_dirs equals file path': (m) => { m.empty_dirs = [m.items[0].path]; },
    'empty_dirs duplicate': (m) => { m.empty_dirs = ['d', 'd']; },
    'file/dir conflict': (m) => { m.items[2].path = 'Season 1'; },
    'file/dir conflict via empty dir': (m) => { m.empty_dirs = ['readme.txt/sub']; },
  };
  for (const [name, mutate] of Object.entries(cases)) {
    await t.test(name, () => {
      let m = clone(SAMPLE);
      const r = mutate(m);
      if (r !== undefined) m = r;
      assert.throws(() => dc.validateManifest(m), { code: 'invalid_manifest' });
    });
  }
});

test('path depth / length limits (§3.1) reject pathological manifests up front', () => {
  // The review's case: 5000 items × 400 levels → rejected at items[0] by the depth rule.
  const deep = Array(400).fill('d').join('/');
  const items = Array.from({ length: 5000 }, (_, i) => ({ id: String(i + 1), path: `${deep}/f${i}`, size: 1, sha1: 'a'.repeat(40) }));
  assert.throws(() => dc.validateManifest({ v: 1, title: '', created_at: 0, items }), /items\[0\]\.path：路径超过 32 层/);
  const huge = 'x'.repeat(5 * 1024 * 1024);
  assert.match(dc.pathError(huge), /超过 1024 个字符/);
  assert.match(dc.pathError(`a/${'x'.repeat(256)}`), /超过 255 个字符/);
  assert.throws(() => dc.validateManifest({ ...clone(SAMPLE), title: huge }), { code: 'invalid_manifest' });
  assert.throws(() => dc.validateManifest({ ...clone(SAMPLE), empty_dirs: Array.from({ length: 5001 }, (_, i) => `e${i}`) }),
    /empty_dirs 最多 5000 项/);
  // Code points, not UTF-16 units: 1024 code points / 2043 units is fine, one more is not.
  const e = '\u{1F600}';
  const ok = [e.repeat(255), e.repeat(255), e.repeat(255), e.repeat(254), 'y'].join('/');
  assert.equal([...ok].length, 1024);
  assert.equal(ok.length, 2043);
  assert.equal(dc.pathError(ok), null);
  assert.match(dc.pathError(`${ok}z`), /超过 1024 个字符/);
  assert.equal(dc.pathError(Array(32).fill('d').join('/')), null);
  assert.match(dc.pathError(Array(33).fill('d').join('/')), /超过 32 层/);
});

test('buildTree is iterative: an unvalidated 20000-level path does not overflow the stack', () => {
  const deep = Array.from({ length: 20000 }, (_, i) => `d${i}`).join('/');
  const tree = dc.buildTree({ items: [{ path: `${deep}/f.mkv`, size: 7 }, { path: 'top.mkv', size: 1 }], empty_dirs: [`${deep}/e`] });
  assert.equal(tree.count, 2);
  assert.equal(tree.size, 8);
  let d = tree.dirs.get('d0');
  for (let i = 1; i < 20000; i++) d = d.dirs.get(`d${i}`);
  assert.equal(d.count, 1);
  assert.equal(d.size, 7);
  assert.equal(d.dirs.get('e').isEmptyDir, true);
});

test('openManifest rejects an invalid manifest even when it decrypts', async () => {
  const k = await dc.deriveKeys(new Uint8Array(16), '');
  const bad = clone(SAMPLE);
  bad.items[0].path = '../escape';
  const enc = await dc.encryptManifest(k.encKey, JSON.stringify(bad));
  await assert.rejects(dc.openManifest(k.encKey, enc), { code: 'invalid_manifest' });
  const notJson = await dc.encryptManifest(k.encKey, '{"v":1,');
  await assert.rejects(dc.openManifest(k.encKey, notJson), { code: 'invalid_manifest' });
});

test('tree building and formatting', () => {
  const tree = dc.buildTree(SAMPLE);
  assert.equal(tree.count, 3);
  assert.equal(tree.size, 4294967296 + 131072);
  const season = tree.dirs.get('Season 1');
  assert.equal(season.count, 2);
  assert.equal(season.dirs.get('Extras').count, 0);
  assert.equal(season.dirs.get('Extras').isEmptyDir, true);
  assert.deepEqual(tree.files.map((f) => f.name), ['readme.txt']);

  const natural = dc.buildTree({ items: [
    { path: 'E10.mkv', size: 1 }, { path: 'E2.mkv', size: 1 }, { path: 'E1.mkv', size: 1 },
  ] });
  assert.deepEqual(dc.sortedChildren(natural)[1].map((f) => f.name), ['E1.mkv', 'E2.mkv', 'E10.mkv']);

  assert.equal(dc.formatSize(0), '0 B');
  assert.equal(dc.formatSize(1023), '1023 B');
  assert.equal(dc.formatSize(1024), '1.00 KB');
  assert.equal(dc.formatSize(131072), '128 KB');
  assert.equal(dc.formatSize(4294967296), '4.00 GB');
});

test('base64 helpers', () => {
  const bytes = Uint8Array.from({ length: 70000 }, (_, i) => i & 0xff);
  assert.deepEqual(dc.b64Decode(dc.b64Encode(bytes)), bytes);
  assert.deepEqual(dc.b64uDecode(dc.b64uEncode(bytes)), bytes);
  assert.throws(() => dc.b64Decode('abc'), { code: 'bad_base64' });
  assert.throws(() => dc.b64Decode('ab\ncd=='), { code: 'bad_base64' });
  assert.throws(() => dc.b64uDecode('ab+c'), { code: 'bad_base64' });
});

test('userscript install entry stays synced, hidden until wired, and carries no share data', () => {
  const url = new URL(dc.USERSCRIPT_INSTALL_URL);
  assert.equal(url.protocol, 'https:');
  assert.equal(url.search, '');
  assert.equal(url.hash, '');

  const meta = readFileSync(new URL('../../clients/userscript/src/metadata.txt', import.meta.url), 'utf8');
  for (const key of ['@updateURL', '@downloadURL']) {
    const m = meta.match(new RegExp(`^//\\s*${key}\\s+(\\S+)`, 'm'));
    assert.ok(m, `metadata.txt missing ${key}`);
    assert.equal(dc.USERSCRIPT_INSTALL_URL, m[1], `USERSCRIPT_INSTALL_URL must match ${key}`);
  }

  for (const [htmlFile, jsFile] of [['index.html', 'app.mjs'], ['group.html', 'group_app.mjs']]) {
    const html = readFileSync(new URL(`../static/${htmlFile}`, import.meta.url), 'utf8');
    const tagMatch = html.match(/<a\b[^>]*\bid="install-script"[^>]*>/);
    assert.ok(tagMatch, `${htmlFile} missing #install-script`);
    const tag = tagMatch[0];
    assert.match(tag, /\btarget="_blank"/, `${htmlFile} #install-script must open in a new tab`);
    assert.match(tag, /\brel="[^"]*\bnoopener\b[^"]*"/, `${htmlFile} #install-script missing noopener`);
    assert.match(tag, /\brel="[^"]*\bnoreferrer\b[^"]*"/, `${htmlFile} #install-script missing noreferrer`);
    assert.match(tag, /\bhidden\b/, `${htmlFile} #install-script must start hidden to avoid a dead button under stale JS`);
    assert.doesNotMatch(tag, /\bhref=/, `${htmlFile} #install-script must not hardcode an external href in HTML`);

    const js = readFileSync(new URL(`../static/${jsFile}`, import.meta.url), 'utf8');
    assert.match(js, /install\.href\s*=\s*dc\.USERSCRIPT_INSTALL_URL/, `${jsFile} must wire dc.USERSCRIPT_INSTALL_URL`);
    assert.match(js, /install\.hidden\s*=\s*false/, `${jsFile} must unhide #install-script after wiring href`);
    assert.match(js, /classList\.add\('has-install'\)/, `${jsFile} must mark actions container with has-install`);
  }
});
