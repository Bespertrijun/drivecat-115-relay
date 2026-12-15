// dc115-group-v1 网页端实现（web/static/dc115g.mjs）vs testdata/group_vectors.json。
// 插件（tests/test_rapid_upload_group_crypto.py）与油猴脚本（clients/userscript/test/group.test.js）用的是同一份向量：
// 三端都通过，才说明网页、插件、油猴对同一份密文 / 链接 / 交接载荷 / challenge MAC 的理解一致。
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import * as g from '../static/dc115g.mjs';

const V = JSON.parse(readFileSync(new URL('../../testdata/group_vectors.json', import.meta.url), 'utf8'));
const KIB = 1024;

function fromHex(hex) {
  assert.match(hex, /^(?:[0-9a-f]{2})*$/i);
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(2 * i, 2 * i + 2), 16);
  return out;
}

const toHex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
const plainOf = (v) => (typeof v.plaintext_json === 'string' ? JSON.parse(v.plaintext_json) : v.plaintext_json);
const label = (x) => (typeof x === 'string' ? x : JSON.stringify(x)).slice(0, 80);

const SECTIONS = ['kdf', 'sealed', 'sealed_rejects', 'challenge_mac', 'links', 'item_ids', 'ranges_encode',
  'ranges_decode', 'handoff', 'handoff_decode', 'handoff_token', 'bind_codes', 'secret_hash', 'profile_validation',
  'member_validation', 'card_validation', 'group_manifest_validation'];

test('vector file is the frozen version 1 with every section', () => {
  assert.equal(V.version, 1);
  for (const k of SECTIONS) assert.ok(Array.isArray(V[k]) && V[k].length > 0, k);
  const kinds = new Set(V.sealed.map((s) => s.kind));
  for (const k of ['profile', 'member', 'card', 'manifest', 'cmd', 'reply', 'bind']) assert.ok(kinds.has(k), k);
});

// ---------- §3 密钥派生 ----------

test('kdf vectors: group-level sub-keys and per-post keys', async () => {
  for (const v of V.kdf) {
    const keys = await g.groupKeysFromB64u(v.group_key_b64u);
    assert.deepEqual(
      { meta: toHex(keys.meta), post: toHex(keys.post), mac: toHex(keys.mac), cmd: toHex(keys.cmd) },
      { meta: v.group_meta_key_hex, post: v.group_post_key_hex, mac: v.group_mac_key_hex, cmd: v.group_cmd_key_hex },
    );
    for (const p of v.posts) {
      const pk = await g.derivePostKeys(keys, p.group_id, p.post_id);
      assert.equal(toHex(pk.enc), p.post_enc_key_hex, `${p.group_id}/${p.post_id} enc`);
      assert.equal(toHex(pk.mac), p.post_mac_key_hex, `${p.group_id}/${p.post_id} mac`);
    }
    // 严格 b64u：带填充或长度不对都拒绝
    await assert.rejects(g.groupKeysFromB64u(`${v.group_key_b64u}=`));
    await assert.rejects(g.groupKeysFromB64u(v.group_key_b64u.slice(0, -2)));
  }
});

// ---------- §4 加密封包 ----------

test('sealed vectors: decrypt to the same JSON; any wrong AAD or key fails; re-seal round-trips', async (t) => {
  for (const v of V.sealed) {
    await t.test(`${v.kind}: ${v.name}`, async () => {
      const key = fromHex(v.key_hex);
      const want = plainOf(v);
      assert.deepEqual(await g.openSealed(v.kind, key, v.sealed, v.aad), want);
      for (const aad of v.wrong_aads) {
        await assert.rejects(g.openSealed(v.kind, key, v.sealed, aad), { code: 'decrypt_failed' }, `aad ${aad}`);
      }
      for (const hex of v.wrong_keys_hex) {
        await assert.rejects(g.openSealed(v.kind, fromHex(hex), v.sealed, v.aad), { code: 'decrypt_failed' });
      }
      const again = await g.seal(v.kind, key, want, v.aad, fromHex(v.nonce_hex));
      assert.deepEqual(await g.openSealed(v.kind, key, again, v.aad), want);
    });
  }
});

test('sealed_rejects vectors are all rejected', async (t) => {
  for (const v of V.sealed_rejects) {
    await t.test(`${v.kind}: ${v.name}`, async () => {
      await assert.rejects(g.openSealed(v.kind, fromHex(v.key_hex), v.sealed, v.aad));
    });
  }
});

test('envelope limits follow the per-kind table of §4; unknown kinds are refused', async () => {
  const want = {
    profile: [64, 256], member: [16, 64], card: [32, 128], manifest: [2048, 16384],
    cmd: [16, 64], reply: [16, 64], bind: [8, 32],
  };
  for (const [kind, [payload, plain]] of Object.entries(want)) {
    assert.equal(g.SEAL_LIMITS[kind].payload, payload * KIB, `${kind} payload`);
    assert.equal(g.SEAL_LIMITS[kind].plain, plain * KIB, `${kind} plain`);
  }
  const v = V.sealed[0];
  await assert.rejects(g.openSealed('no_such_kind', fromHex(v.key_hex), v.sealed, v.aad));
});

test('typed openers bind every AAD field taken from the vectors', async (t) => {
  const dummy = new Uint8Array(32);
  for (const v of V.sealed) {
    const key = fromHex(v.key_hex);
    const parts = v.aad.split('|');
    const want = plainOf(v);
    if (v.kind === 'card' || v.kind === 'manifest') {
      await t.test(`${v.kind}: ${v.name}`, async () => {
        const [, gid, pid, author, rev] = parts;
        const pk = { enc: key, mac: dummy };
        const open = v.kind === 'card' ? g.openCard : g.openGroupManifest;
        assert.deepEqual(await open(pk, gid, pid, author, Number(rev), v.sealed), want);
        await assert.rejects(open(pk, gid, pid, author, Number(rev) + 1, v.sealed), 'revision is bound');
        await assert.rejects(open(pk, gid, pid, 'Zz9Other8Mid', Number(rev), v.sealed), 'author is bound');
      });
    } else if (v.kind === 'profile') {
      await t.test(`profile: ${v.name}`, async () => {
        const [, gid, ver] = parts;
        const gk = { meta: key, post: dummy, mac: dummy, cmd: dummy };
        assert.deepEqual(await g.openProfile(gk, gid, Number(ver), v.sealed), want);
        await assert.rejects(g.openProfile(gk, gid, Number(ver) + 1, v.sealed), 'profile_version is bound');
      });
    } else if (v.kind === 'member') {
      await t.test(`member: ${v.name}`, async () => {
        const [, gid, mid] = parts;
        const gk = { meta: key, post: dummy, mac: dummy, cmd: dummy };
        assert.deepEqual(await g.openMemberProfile(gk, gid, mid, v.sealed), want);
        await assert.rejects(g.openMemberProfile(gk, gid, 'Zz9Other8Mid', v.sealed), 'member_id is bound');
      });
    }
  }
});

// ---------- §6 群 challenge ----------

test('challenge_mac vectors: post_mac_key derivation and HMAC', async () => {
  for (const v of V.challenge_mac) {
    const keys = await g.groupKeysFromB64u(v.group_key_b64u);
    const pk = await g.derivePostKeys(keys, v.group_id, v.post_id);
    assert.equal(toHex(pk.mac), v.post_mac_key_hex);
    const macKey = fromHex(v.post_mac_key_hex);
    const args = [v.group_id, v.post_id, v.item_id, v.start, v.end, v.ts];
    assert.equal(await g.groupChallengeMac(macKey, ...args), v.mac);
    assert.notEqual(await g.groupChallengeMac(macKey, v.group_id, v.post_id, v.item_id, v.start, v.end + 1, v.ts), v.mac);
    assert.notEqual(await g.groupChallengeMac(macKey, v.group_id, v.post_id, v.item_id, v.start, v.end, v.ts + 1), v.mac);
    await assert.rejects(g.groupChallengeMac(macKey, v.group_id, v.post_id, `0${v.item_id}`, v.start, v.end, v.ts));
  }
});

// ---------- §2 链接、§5.4 item_id、§7 区间编码 ----------

test('links vectors: parseGroupLink', async (t) => {
  for (const v of V.links) {
    await t.test(label(v.input), () => assert.deepEqual(g.parseGroupLink(v.input), v.expected));
  }
});

test('item_ids vectors: canonical decimal 1..2147483647', () => {
  for (const v of V.item_ids) assert.equal(g.isValidItemId(v.id), v.valid, label(v.id));
});

test('ranges_encode vectors', () => {
  for (const v of V.ranges_encode) {
    if (typeof v.expected === 'string') {
      assert.equal(g.encodeRanges(v.ids), v.expected, label(v.ids));
      assert.ok(!g.decodeRanges(v.expected).error, `round-trip ${v.expected}`);
    } else {
      assert.throws(() => g.encodeRanges(v.ids), label(v.ids));
    }
  }
});

test('ranges_decode vectors', async (t) => {
  for (const v of V.ranges_decode) {
    await t.test(label(v.input), () => assert.deepEqual(g.decodeRanges(v.input), v.expected));
  }
});

// ---------- §8 网页 → 油猴交接 ----------

test('handoff vectors: decode yields every field; re-encoding is byte-identical', () => {
  for (const v of V.handoff) {
    assert.deepEqual(g.decodeHandoff(v.encoded), {
      relay: v.relay, group_id: v.group_id, post_id: v.post_id, handoff_token: v.handoff_token,
      post_enc_key_hex: v.post_enc_key_hex, post_mac_key_hex: v.post_mac_key_hex,
    });
    assert.equal(g.encodeHandoff({
      relay: v.relay, groupId: v.group_id, postId: v.post_id, token: v.handoff_token,
      encKey: fromHex(v.post_enc_key_hex), macKey: fromHex(v.post_mac_key_hex),
    }), v.encoded);
    assert.equal(g.handoffUrl(v.encoded), `https://115.com/#dc115g=${v.encoded}`);
  }
});

test('handoff_decode vectors: strict accept / reject', async (t) => {
  for (const v of V.handoff_decode) {
    await t.test(v.name, () => assert.deepEqual(g.decodeHandoff(v.input), v.expected));
  }
});

test('handoff_token vectors are well-formed opaque tokens for the client', () => {
  // 令牌的 HMAC 由 Relay 校验（§8.1），客户端只检查形状
  for (const v of V.handoff_token) assert.equal(g.isValidHandoffToken(v.token), true, label(v.token));
});

// ---------- §5.7 绑定码、§1 secret_hash ----------

test('bind_codes vectors: normalisation and constant-time comparison', () => {
  for (const v of V.bind_codes) {
    const got = g.normalizeBindCode(v.input);
    if (v.expected && typeof v.expected.code === 'string') {
      assert.equal(got, v.expected.code, label(v.input));
      assert.equal(g.bindCodesEqual(v.input, v.expected.code), true, label(v.input));
    } else {
      assert.equal(got, null, label(v.input));
      assert.equal(g.bindCodesEqual(v.input, v.input), false, label(v.input));
    }
  }
});

test('secret_hash vectors: hex(SHA-256(utf8))', async () => {
  for (const v of V.secret_hash) assert.equal(await g.sha256Hex(v.secret), v.sha256_hex);
});

// ---------- §5 明文校验 ----------

// JSON.parse 分不出 1 和 1.0（dc115g.mjs 已注明）：Python 参考实现拒绝的「整数值浮点」向量在 JS 里
// 无法与整数区分。只有名字表明是这类用例、且确实被接受时才跳过，其余必须严格一致。
const FLOAT_ONLY = /float/i;
const VALIDATORS = {
  profile_validation: g.validateProfile,
  member_validation: g.validateMemberProfile,
  card_validation: g.validateCard,
  group_manifest_validation: g.validateGroupManifest,
};

for (const [section, validate] of Object.entries(VALIDATORS)) {
  test(`${section} vectors`, async (t) => {
    for (const v of V[section]) {
      await t.test(v.name, (st) => {
        let err = null;
        try {
          validate(structuredClone(v.value));
        } catch (e) {
          err = e;
        }
        if (v.valid) {
          assert.equal(err, null, err ? err.message : '');
          return;
        }
        if (err === null && FLOAT_ONLY.test(v.name)) {
          st.skip('JSON.parse 无法区分 1 与 1.0');
          return;
        }
        assert.ok(err instanceof Error, '应当被拒绝');
        // 必须是校验器主动拒绝，而不是访问 null / 非对象时崩出来的 TypeError
        assert.ok(!(err instanceof TypeError) && !(err instanceof RangeError), `意外异常：${err.name}: ${err.message}`);
      });
    }
  });
}

test('cardMatchesManifest: file_count and total_size must equal the manifest', () => {
  const manifest = V.group_manifest_validation.find((v) => v.valid).value;
  const base = V.card_validation.find((v) => v.valid).value;
  const card = {
    ...base,
    file_count: manifest.items.length,
    total_size: manifest.items.reduce((sum, item) => sum + item.size, 0),
  };
  assert.equal(g.cardMatchesManifest(card, manifest), true);
  assert.equal(g.cardMatchesManifest({ ...card, file_count: card.file_count + 1 }, manifest), false);
  assert.equal(g.cardMatchesManifest({ ...card, total_size: card.total_size + 1 }, manifest), false);
});
