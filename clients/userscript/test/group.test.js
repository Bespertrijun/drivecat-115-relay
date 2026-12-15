'use strict';
// dc115-group-v1 单帖交接（GROUPS_PROTOCOL.md §0、§4–§6、§8）vs testdata/group_vectors.json：
// 交接载荷编解码、封包解密（manifest / card，以及全部 kind）、错误 AAD / 密钥、sealed_rejects、群 challenge mac、
// 帖子清单 / 卡片校验、item_id 规则；以及严格 Base64URL 解码。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const dc = require('../src/dc115');
const { fromHex, toHex, b64uDecodeStrict } = require('../src/bytes');
const { seal, encodeHandoff } = require('./helpers/fakes');

const V = require(path.resolve(__dirname, '..', '..', '..', 'testdata', 'group_vectors.json'));

/** decodeHandoff 的结果 → 向量里的形状（密钥换成 hex）。 */
function asVector(r) {
  if (r.error) return r;
  return {
    relay: r.relay, group_id: r.group_id, post_id: r.post_id, handoff_token: r.handoff_token,
    post_enc_key_hex: toHex(r.enc_key), post_mac_key_hex: toHex(r.mac_key),
  };
}

test('vector file is the frozen version 1 with every section this client uses', () => {
  assert.equal(V.version, 1);
  for (const k of ['handoff', 'handoff_decode', 'sealed', 'sealed_rejects', 'challenge_mac', 'group_manifest_validation', 'item_ids', 'card_validation']) {
    assert.ok(Array.isArray(V[k]) && V[k].length > 0, k);
  }
  const kinds = new Set(V.sealed.map((s) => s.kind));
  assert.ok(kinds.has('manifest') && kinds.has('card'));
});

test('handoff vectors: decoding the encoded payload yields every field; re-encoding is byte-identical', () => {
  for (const v of V.handoff) {
    const r = dc.decodeHandoff(v.encoded);
    assert.deepEqual(asVector(r), {
      relay: v.relay, group_id: v.group_id, post_id: v.post_id, handoff_token: v.handoff_token,
      post_enc_key_hex: v.post_enc_key_hex, post_mac_key_hex: v.post_mac_key_hex,
    });
    assert.ok(r.enc_key instanceof Uint8Array && r.enc_key.length === 32);
    // §8：紧凑 JSON、键顺序 v r g p t ek mk（测试里的编码器与参考实现逐字节相同）
    assert.equal(encodeHandoff({
      relay: v.relay, groupId: v.group_id, postId: v.post_id, token: v.handoff_token,
      encKey: fromHex(v.post_enc_key_hex), macKey: fromHex(v.post_mac_key_hex),
    }), v.encoded);
  }
});

test('handoff_decode vectors: strict accept / reject', async (t) => {
  for (const v of V.handoff_decode) {
    await t.test(v.name, () => assert.deepEqual(asVector(dc.decodeHandoff(v.input)), v.expected));
  }
});

test('handoff decoding rejects every malformed variant (not only the vectors)', () => {
  const good = V.handoff[0];
  const fields = {
    relay: good.relay, groupId: good.group_id, postId: good.post_id, token: good.handoff_token,
    encKey: fromHex(good.post_enc_key_hex), macKey: fromHex(good.post_mac_key_hex),
  };
  const enc = (over) => encodeHandoff({ ...fields, ...over });
  const json = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
  assert.equal(dc.decodeHandoff(enc({})).relay, good.relay);
  assert.equal(dc.decodeHandoff(enc({ relay: 'http://10.0.0.2:8080' })).relay, 'http://10.0.0.2:8080');
  assert.equal(dc.decodeHandoff(enc({ token: 'a'.repeat(512) })).handoff_token, 'a'.repeat(512));
  const bad = [
    enc({ token: 'a'.repeat(513) }),
    enc({ token: '' }),
    enc({ token: 'a/b' }),
    enc({ token: 'a%2Eb' }),
    enc({ relay: 'https://relay.example.com:0' }),
    enc({ relay: 'https://user@relay.example.com' }),
    enc({ relay: 'https://relay.example.com?x' }),
    enc({ relay: 'ftp://relay.example.com' }),
    enc({ relay: 'https://例子.测试' }),
    enc({ groupId: 'Gr0up1Abc2D!' }),
    enc({ postId: 'P0st1Xyz2Abc0' }),
    enc({ encKey: new Uint8Array(33) }),
    enc({ macKey: new Uint8Array(16) }),
    enc({ v: '1' }),
    enc({ v: 1.5 }),
    json({ v: 1, r: good.relay, g: good.group_id, p: good.post_id, t: good.handoff_token, ek: 1, mk: 2 }),
    json(null),
    json('x'),
    `${enc({})}\n`,
    ` ${enc({})}`,
    encodeURIComponent(`${enc({})}=`),
    Buffer.from(`\ufeff${Buffer.from(enc({}), 'base64url').toString()}`).toString('base64url'), // 带 BOM 的 JSON
    Buffer.from([0xff, 0xfe, 0x7b, 0x7d]).toString('base64url'), // 非 UTF-8
    Buffer.from(`{"v":1,"pad":"${'x'.repeat(4100)}"}`).toString('base64url'), // 超过 4096 字节
    '',
    undefined,
    null,
    42,
  ];
  for (const [i, input] of bad.entries()) assert.deepEqual(dc.decodeHandoff(input), { error: 'invalid_handoff' }, `case ${i}`);
  // ek / mk 必须是规范 b64u：把最后一个字符换成只改动「多余比特」的同义字符
  const ek = Buffer.from(fields.encKey).toString('base64url');
  const sloppy = ek.slice(0, -1) + String.fromCharCode(ek.charCodeAt(42) + 1);
  assert.deepEqual(Buffer.from(sloppy, 'base64url'), Buffer.from(fields.encKey)); // 宽松解码器看不出区别
  const payload = JSON.parse(Buffer.from(enc({}), 'base64url').toString());
  assert.deepEqual(dc.decodeHandoff(json({ ...payload, ek: sloppy })), { error: 'invalid_handoff' });
});

test('b64uDecodeStrict: alphabet only, no padding, canonical trailing bits, optional exact length', () => {
  assert.deepEqual([...b64uDecodeStrict('')], []);
  assert.deepEqual([...b64uDecodeStrict('AA')], [0]);
  assert.deepEqual([...b64uDecodeStrict('_-8')], [0xff, 0xef]);
  assert.deepEqual([...b64uDecodeStrict('AAEC', 3)], [0, 1, 2]);
  for (const bad of ['A', 'AB', 'AA==', 'AA=', '+/8', 'AA AA', 'AA\n', 'ＡＡ', null, 7]) {
    assert.throws(() => b64uDecodeStrict(bad), Error, JSON.stringify(bad));
  }
  assert.throws(() => b64uDecodeStrict('AAEC', 4), /length/);
});

test('sealed vectors: manifest and card decrypt to the same JSON; any wrong AAD or key fails', async (t) => {
  for (const s of V.sealed) {
    await t.test(s.name, async () => {
      const key = fromHex(s.key_hex);
      assert.deepEqual(await dc.openSealed(s.kind, key, s.sealed, s.aad), JSON.parse(s.plaintext_json));
      for (const aad of s.wrong_aads) {
        await assert.rejects(dc.openSealed(s.kind, key, s.sealed, aad), (e) => e.code === 'decrypt_failed', aad);
      }
      for (const k of s.wrong_keys_hex) {
        await assert.rejects(dc.openSealed(s.kind, fromHex(k), s.sealed, s.aad), (e) => e.code === 'decrypt_failed', k);
      }
    });
  }
});

test('sealed_rejects vectors are all rejected', async (t) => {
  for (const s of V.sealed_rejects) {
    await t.test(s.name, async () => {
      await assert.rejects(dc.openSealed(s.kind, fromHex(s.key_hex), s.sealed, s.aad),
        (e) => e instanceof dc.ManifestError && ['bad_payload', 'too_large', 'bad_manifest'].includes(e.code));
    });
  }
});

test('envelope limits follow the per-kind table (§4) and are enforced while decompressing', async () => {
  assert.deepEqual(dc.SEAL_LIMITS.card, [32 * 1024, 128 * 1024]);
  assert.deepEqual(dc.SEAL_LIMITS.manifest, [2 * 1024 * 1024, 16 * 1024 * 1024]);
  const key = new Uint8Array(32).fill(3);
  const aad = 'dc115-g-card-v1|Gr0up1Abc2De|P0st1Xyz2Abc|Memb3rMid567|1';
  // 解压后恰好 128 KiB 可以，多 1 字节就不行
  const head = '{"pad":"';
  const sized = (n) => `${head}${'x'.repeat(n - head.length - 2)}"}`;
  assert.equal((await dc.openSealed('card', key, seal(key, sized(128 * 1024), aad), aad)).pad.length, 128 * 1024 - 10);
  await assert.rejects(dc.openSealed('card', key, seal(key, sized(128 * 1024 + 1), aad), aad), (e) => e.code === 'too_large');
  // 封包本身超过 32 KiB（随机内容压不小）
  const noisy = JSON.stringify({ pad: require('node:crypto').randomBytes(40 * 1024).toString('hex') });
  await assert.rejects(dc.openSealed('card', key, seal(key, noisy, aad), aad), (e) => e.code === 'bad_payload' && /32 KiB/.test(e.message));
  await assert.rejects(dc.openSealed('card', key, seal(key, {}, aad, { version: 2 }), aad), (e) => e.code === 'bad_payload');
  await assert.rejects(dc.openSealed('card', key, seal(key, '{"a":', aad), aad), (e) => e.code === 'bad_manifest');
  await assert.rejects(dc.openSealed('nope', key, seal(key, {}, aad), aad), /unknown sealed kind/);
});

test('challenge_mac vectors (post_mac_key given directly)', async () => {
  for (const c of V.challenge_mac) {
    assert.equal(await dc.groupChallengeMac(fromHex(c.post_mac_key_hex), c.group_id, c.post_id, c.item_id, c.start, c.end, c.ts), c.mac);
  }
  // 与 dc115-v1 的 challenge mac 域分离：同样的参数，结果不同
  const c = V.challenge_mac[0];
  assert.notEqual(await dc.challengeMac(fromHex(c.post_mac_key_hex), c.group_id, c.item_id, c.start, c.end, c.ts), c.mac);
});

test('item_ids vectors: canonical decimal 1..2147483647', () => {
  for (const c of V.item_ids) assert.equal(dc.validItemId(c.id), c.valid, JSON.stringify(c.id));
  for (const bad of [1, null, undefined, '\u0661', '1\n', '00']) assert.equal(dc.validItemId(bad), false, JSON.stringify(bad));
});

test('group_manifest_validation vectors: §3.1 plus canonical item ids', async (t) => {
  for (const c of V.group_manifest_validation) {
    await t.test(c.name, () => {
      let err = null;
      try {
        dc.validateGroupManifest(JSON.parse(JSON.stringify(c.value)));
      } catch (e) {
        if (!(e instanceof dc.ManifestError) || e.code !== 'invalid_manifest') throw e;
        err = e;
      }
      assert.equal(err === null, c.valid, err ? err.message : 'accepted');
    });
  }
  // dc115-v1 允许的任意 id 在群组清单里不行
  const m = { v: 1, title: '', created_at: 0, items: [{ id: 'a1', path: 'x', size: 1, sha1: 'a'.repeat(40) }] };
  assert.equal(dc.validateManifest(m).items[0].id, 'a1');
  assert.throws(() => dc.validateGroupManifest(m), /items\[0\]\.id/);
});

test('card_validation vectors (§5.3)', async (t) => {
  for (const c of V.card_validation) {
    await t.test(c.name, () => {
      let err = null;
      try {
        dc.validateCard(JSON.parse(JSON.stringify(c.value)));
      } catch (e) {
        if (!(e instanceof dc.ManifestError) || e.code !== 'invalid_card') throw e;
        err = e;
      }
      assert.equal(err === null, c.valid, err ? err.message : 'accepted');
    });
  }
});

test('openGroupPost: card + manifest from the vectors, bound to (gid, pid, author, revision)', async () => {
  const card = V.sealed.find((s) => s.kind === 'card');
  const man = V.sealed.find((s) => s.kind === 'manifest');
  assert.equal(card.key_hex, man.key_hex);
  const [, gid, pid, author, rev] = man.aad.split('|');
  const ctx = {
    groupId: gid, postId: pid, authorMemberId: author, revision: Number(rev), encryptedCard: card.sealed, encryptedManifest: man.sealed,
  };
  const key = fromHex(man.key_hex);
  const post = await dc.openGroupPost(key, ctx);
  assert.deepEqual(post.card, JSON.parse(card.plaintext_json));
  const want = JSON.parse(man.plaintext_json);
  assert.deepEqual(post.manifest.items, want.items.map((it) => ({ ...it, preid: it.preid || '' })));
  assert.deepEqual(post.manifest.empty_dirs, want.empty_dirs);
  // Relay 改了作者 / 版本号 / 帖子 ID，或把卡片和清单对调：AAD 不符，解密失败（不回退去试别的 AAD）
  for (const over of [{ revision: Number(rev) + 1 }, { authorMemberId: 'Own3rMid1234' }, { postId: 'Zz9Post8Yy7X' },
    { encryptedCard: man.sealed, encryptedManifest: card.sealed }]) {
    await assert.rejects(dc.openGroupPost(key, { ...ctx, ...over }), (e) => e.code === 'decrypt_failed', JSON.stringify(over).slice(0, 60));
  }
  for (const over of [{ revision: 0 }, { revision: '2' }, { authorMemberId: 'short' }, { groupId: undefined }]) {
    await assert.rejects(dc.openGroupPost(key, { ...ctx, ...over }), (e) => e.code === 'bad_payload');
  }
});

test('openGroupPost: card must agree with the manifest (file_count / total_size)', async () => {
  const key = new Uint8Array(32).fill(5);
  const ctx = { groupId: 'Gr0up1Abc2De', postId: 'P0st1Xyz2Abc', authorMemberId: 'Memb3rMid567', revision: 4 };
  const at = (kind) => `dc115-g-${kind}-v1|${ctx.groupId}|${ctx.postId}|${ctx.authorMemberId}|${ctx.revision}`;
  const manifest = { v: 1, title: '', created_at: 1, items: [{ id: '3', path: 'a.mkv', size: 10, sha1: 'a'.repeat(40) }] };
  const card = (over) => ({
    v: 1, title: 'T', description: '', tags: [], file_count: 1, total_size: 10, is_series: false, change_summary: '',
    created_at: 1, updated_at: 2, ...over,
  });
  const open = (c, m = manifest) => dc.openGroupPost(key, { ...ctx, encryptedCard: seal(key, c, at('card')), encryptedManifest: seal(key, m, at('manifest')) });
  assert.equal((await open(card({}))).card.title, 'T');
  await assert.rejects(open(card({ file_count: 2 })), /与清单不一致/);
  await assert.rejects(open(card({ total_size: 11 })), /与清单不一致/);
  await assert.rejects(open(card({ title: '' })), (e) => e.code === 'invalid_card');
  await assert.rejects(open(card({}), { ...manifest, items: [{ ...manifest.items[0], id: '03' }] }), (e) => e.code === 'invalid_manifest');
});
