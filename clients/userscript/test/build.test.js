'use strict';
// 构建产物：与 src 一致、node --check 通过、元数据块格式正确、打包后的模块能跑通协议向量。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const { spawnSync } = require('node:child_process');
const { pathToFileURL } = require('node:url');

const ROOT = path.resolve(__dirname, '..');
const DIST = path.join(ROOT, 'dist', 'dc115-rapid.user.js');
const VECTORS = require(path.resolve(ROOT, '..', '..', 'testdata', 'vectors.json'));

const loadBuild = () => import(pathToFileURL(path.join(ROOT, 'build.mjs')).href);

test('dist is up to date with src (run `node build.mjs` if this fails)', async () => {
  const { build } = await loadBuild();
  assert.equal(fs.readFileSync(DIST, 'utf8'), build());
});

test('built userscript passes node --check', () => {
  const r = spawnSync(process.execPath, ['--check', DIST], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr);
});

test('metadata block is well-formed', () => {
  const text = fs.readFileSync(DIST, 'utf8');
  const lines = text.split('\n');
  assert.equal(lines[0], '// ==UserScript==');
  const end = lines.indexOf('// ==/UserScript==');
  assert.ok(end > 0);
  const meta = {};
  for (const line of lines.slice(1, end)) {
    const m = /^\/\/ @([\w:-]+)(?:\s+(.*))?$/.exec(line);
    assert.ok(m, `bad metadata line: ${line}`);
    (meta[m[1]] = meta[m[1]] || []).push((m[2] || '').trim());
  }
  for (const key of ['name', 'namespace', 'version', 'description', 'match', 'grant', 'connect', 'run-at']) {
    assert.ok(meta[key] && meta[key][0], `missing @${key}`);
  }
  assert.deepEqual(meta.match, ['https://115.com/*']);
  // document-start：#dc115=…（含密钥）要在 115 自己的脚本读到地址之前抹掉（见 src/main.js boot）
  assert.deepEqual(meta['run-at'], ['document-start']);
  assert.ok(meta.noframes);
  assert.match(meta.version[0], /^\d+\.\d+\.\d+$/);
  assert.equal(meta.version[0], require(path.join(ROOT, 'package.json')).version);
  for (const g of ['GM_xmlhttpRequest', 'GM_getValue', 'GM_setValue']) assert.ok(meta.grant.includes(g), g);
  // 自建 Relay 的主机名事先未知（含群组交接载荷里的 Relay）：必须有 @connect *
  for (const c of ['115.com', 'proapi.115.com', 'webapi.115.com', 'uplb.115.com', '*']) assert.ok(meta.connect.includes(c), c);
  // 用到的 GM_* 都已声明
  const used = new Set(text.slice(text.indexOf('// ==/UserScript==')).match(/\bGM_\w+/g));
  for (const g of used) assert.ok(meta.grant.includes(g), `GM API ${g} used but not granted`);
});

test('bundle loads without a DOM and its modules pass the protocol vectors', async () => {
  // 生产产物：无 document 时静默退出
  vm.runInNewContext(fs.readFileSync(DIST, 'utf8'), { console });
  // 测试构建：同一份模块，只是把内部 require 暴露出来
  const { build } = await loadBuild();
  const ctx = {
    console, crypto: globalThis.crypto, TextEncoder, TextDecoder, Blob, DecompressionStream, URL, setTimeout,
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(build({ testHook: true }), ctx);
  const req = ctx.__dc115_require;
  const dc = req('./dc115');
  const { b64uDecode, toHex } = req('bytes');
  for (const v of VECTORS.links) assert.deepEqual(JSON.parse(JSON.stringify(dc.parseLink(v.input))), v.expected);
  for (const c of VECTORS.manifest_validation) {
    let accepted = true;
    try {
      dc.validateManifest(JSON.parse(JSON.stringify(c.manifest)));
    } catch (e) {
      assert.equal(e.code, 'invalid_manifest', c.name);
      accepted = false;
    }
    assert.equal(accepted, c.valid, c.name);
  }
  for (const k of VECTORS.kdf) {
    const d = await dc.deriveKeys(b64uDecode(k.raw_k_b64u), k.pwd);
    assert.equal(d.authToken, k.auth_token);
    assert.equal(toHex(d.macKey), k.mac_key_hex);
  }
  const v = VECTORS.manifest[1];
  const keys = await dc.deriveKeys(b64uDecode(v.raw_k_b64u), v.pwd);
  const m = await dc.decryptManifest(keys.encKey, v.encrypted_manifest);
  assert.equal(m.items.length, 3);
  const c = VECTORS.challenge_mac[0];
  const k0 = await dc.deriveKeys(b64uDecode(c.raw_k_b64u), c.pwd);
  assert.equal(await dc.challengeMac(k0.macKey, c.share_id, c.item_id, c.start, c.end, c.ts), c.mac);
  for (const name of ['ecc115', 'api115', 'relay', 'runner', 'tree', 'ui', 'main']) assert.ok(req(name), name);
});

test('bundled modules pass the group vectors (hand-off, sealed card / manifest, rejects, challenge mac)', async () => {
  const GROUP = require(path.resolve(ROOT, '..', '..', 'testdata', 'group_vectors.json'));
  const { build } = await loadBuild();
  const ctx = {
    console, crypto: globalThis.crypto, TextEncoder, TextDecoder, Blob, DecompressionStream, URL, setTimeout,
  };
  ctx.globalThis = ctx;
  vm.runInNewContext(build({ testHook: true }), ctx);
  const req = ctx.__dc115_require;
  const dc = req('dc115');
  const { fromHex, toHex } = req('bytes');
  for (const v of GROUP.handoff_decode) {
    const r = dc.decodeHandoff(v.input);
    const got = r.error ? { error: r.error } : {
      relay: r.relay, group_id: r.group_id, post_id: r.post_id, handoff_token: r.handoff_token,
      post_enc_key_hex: toHex(r.enc_key), post_mac_key_hex: toHex(r.mac_key),
    };
    assert.deepEqual(JSON.parse(JSON.stringify(got)), v.expected, v.name);
  }
  for (const s of GROUP.sealed.filter((x) => x.kind === 'manifest' || x.kind === 'card')) {
    const obj = await dc.openSealed(s.kind, fromHex(s.key_hex), s.sealed, s.aad);
    assert.deepEqual(JSON.parse(JSON.stringify(obj)), JSON.parse(s.plaintext_json), s.name);
    for (const aad of s.wrong_aads) await assert.rejects(dc.openSealed(s.kind, fromHex(s.key_hex), s.sealed, aad));
  }
  for (const s of GROUP.sealed_rejects) await assert.rejects(dc.openSealed(s.kind, fromHex(s.key_hex), s.sealed, s.aad), s.name);
  for (const c of GROUP.challenge_mac) {
    assert.equal(await dc.groupChallengeMac(fromHex(c.post_mac_key_hex), c.group_id, c.post_id, c.item_id, c.start, c.end, c.ts), c.mac);
  }
  for (const c of GROUP.group_manifest_validation) {
    let ok = true;
    try {
      dc.validateGroupManifest(JSON.parse(JSON.stringify(c.value)));
    } catch (e) {
      ok = false;
    }
    assert.equal(ok, c.valid, c.name);
  }
});

test('src never logs to the console (secrets must not end up in logs)', () => {
  for (const file of fs.readdirSync(path.join(ROOT, 'src')).filter((f) => f.endsWith('.js'))) {
    const code = fs.readFileSync(path.join(ROOT, 'src', file), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
    assert.doesNotMatch(code, /\bconsole\s*\./, file);
  }
});

test('main: #dc115= hand-off is taken from the hash and stripped; cid from URL', () => {
  const { takeDc115FromHash, cidFromUrl, getCurrentCid } = require('../src/main');
  const link = 'https://relay.example.com/s/aB3k9Xm2Qp7Z#k=AAECAwQFBgcICQoLDA0ODw';
  const calls = [];
  const hist = { state: { x: 1 }, replaceState: (...a) => calls.push(a) };
  const got = takeDc115FromHash({ hash: `#dc115=${encodeURIComponent(link)}`, pathname: '/', search: '?cid=5&offset=0' }, hist);
  assert.equal(got, link);
  assert.deepEqual(calls, [[{ x: 1 }, '', '/?cid=5&offset=0']]);
  calls.length = 0;
  assert.equal(takeDc115FromHash({ hash: `#a=1&dc115=${encodeURIComponent(link)}&b=2`, pathname: '/p', search: '' }, hist), link);
  assert.deepEqual(calls, [[{ x: 1 }, '', '/p#a=1&b=2']]);
  assert.equal(takeDc115FromHash({ hash: '#other', pathname: '/', search: '' }, hist), null);
  assert.equal(takeDc115FromHash({ hash: '', pathname: '/', search: '' }, hist), null);
  assert.equal(takeDc115FromHash({ hash: '#dc115=%E0%A4%A', pathname: '/', search: '' }, hist), '');

  assert.equal(cidFromUrl('https://115.com/?cid=2797483620349741229&offset=0&mode=wangpan'), '2797483620349741229');
  assert.equal(cidFromUrl('https://115.com/?cid=abc'), null);
  const doc = { querySelector: () => ({ contentWindow: { location: { href: 'https://115.com/?ct=file&ac=userfile&cid=77' } } }) };
  assert.equal(getCurrentCid(doc, { href: 'https://115.com/?cid=5' }), '77');
  assert.equal(getCurrentCid({ querySelector: () => null }, { href: 'https://115.com/?cid=5' }), '5');
  assert.equal(getCurrentCid({ querySelector: () => null }, { href: 'https://115.com/' }), '0');
});
