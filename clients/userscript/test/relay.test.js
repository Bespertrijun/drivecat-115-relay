'use strict';
// Relay 群组单帖接口（GROUPS_PROTOCOL.md §8、§9.5–§9.6）：经 main.js 的 gmRequest → 假 GM_xmlhttpRequest。
// 只带 X-Handoff-Token、不带 Cookie、只发往给定基址；avoid；204 反馈；响应形状校验；错误码 → 中文提示。
const test = require('node:test');
const assert = require('node:assert/strict');

const { gmRequest } = require('../src/main');
const { RelayClient, RelayError, describeRelayError } = require('../src/relay');

const BASE = 'https://relay.example.com';
const GID = 'Gr0up1Abc2De';
const PID = 'P0st1Xyz2Abc';
const TOKEN = 'eyJnIjoiR3IwdXAxQWJjMkRlIn0.0123456789abcdef';
const MAC = 'ab'.repeat(32);

/** 假 GM_xmlhttpRequest：记录 details，按 responder(details) 回 {status, body} 或 {error}。 */
function fakeGM(responder) {
  const calls = [];
  globalThis.GM_xmlhttpRequest = (d) => {
    calls.push(d);
    setImmediate(() => {
      const r = responder(d);
      if (r.error) d.onerror({ error: r.error });
      else d.onload({ status: r.status, responseText: r.body, response: r.body });
    });
  };
  return calls;
}

const reply = (status, obj) => ({ status, body: obj === undefined ? '' : JSON.stringify(obj) });
const client = () => new RelayClient({ request: gmRequest, base: `${BASE}/` });
const POST = {
  post_id: PID, seq: 3, author_member_id: 'Memb3rMid567', revision: 2, change_ver: 9, encrypted_card: 'AQ==',
  encrypted_manifest: 'AQ==', manifest_size: 1, invalid_reports: 0, my_report: false, created_at: 1, updated_at: 2, online_seeders: 2,
};

test.afterEach(() => {
  delete globalThis.GM_xmlhttpRequest;
});

test('getGroupPost: GET with X-Handoff-Token only, anonymous, to the given relay origin', async () => {
  const calls = fakeGM(() => reply(200, POST));
  const relay = client();
  assert.equal(relay.host, 'relay.example.com');
  assert.deepEqual(await relay.getGroupPost(GID, PID, TOKEN), POST);
  assert.equal(calls.length, 1);
  const d = calls[0];
  assert.equal(d.method, 'GET');
  assert.equal(d.url, `${BASE}/v1/groups/${GID}/posts/${PID}`);
  assert.deepEqual(d.headers, { Accept: 'application/json', 'X-Handoff-Token': TOKEN });
  assert.equal(d.anonymous, true);
  assert.equal(d.data, undefined);
});

test('getGroupPost validates the response shape', async () => {
  for (const over of [{ post_id: 'Other1Post23' }, { author_member_id: 'bad' }, { author_member_id: 5 }, { revision: 0 },
    { revision: '2' }, { revision: 1.5 }, { encrypted_card: null }, { encrypted_manifest: undefined }]) {
    fakeGM(() => reply(200, { ...POST, ...over }));
    await assert.rejects(client().getGroupPost(GID, PID, TOKEN),
      (e) => e instanceof RelayError && e.code === 'bad_response' && e.scope === 'group', JSON.stringify(over));
  }
  fakeGM(() => ({ status: 200, body: '[]' }));
  await assert.rejects(client().getGroupPost(GID, PID, TOKEN), (e) => e.code === 'bad_response');
});

test('malformed ids never reach the network', async () => {
  const calls = fakeGM(() => reply(200, POST));
  const relay = client();
  for (const [gid, pid] of [['../v1/shares', PID], [GID, 'P0st1Xyz2Ab?'], [GID, `${PID}/x`], ['', PID]]) {
    await assert.rejects(relay.getGroupPost(gid, pid, TOKEN), /不合法/);
    await assert.rejects(relay.groupChallenge(gid, pid, TOKEN, { item_id: '1', start: 0, end: 1, ts: 1, mac: MAC }), /不合法/);
    await assert.rejects(relay.groupChallengeFeedback(gid, pid, TOKEN, 'ref'), /不合法/);
  }
  assert.equal(calls.length, 0);
});

test('groupChallenge: exact JSON body, avoid only when non-empty, returns sha1 + provider_ref', async () => {
  const sha1 = 'c'.repeat(40);
  const calls = fakeGM(() => reply(200, { sha1, provider_ref: 'Zm9vYmFyYmF6cXV4cXV1eA' }));
  const relay = client();
  const args = { item_id: '12', start: 1048576, end: 1179647, ts: 1733500123, mac: MAC };
  assert.deepEqual(await relay.groupChallenge(GID, PID, TOKEN, args), { sha1, providerRef: 'Zm9vYmFyYmF6cXV4cXV1eA' });
  assert.deepEqual(await relay.groupChallenge(GID, PID, TOKEN, { ...args, avoid: ['r1', 'r2'] }), { sha1, providerRef: 'Zm9vYmFyYmF6cXV4cXV1eA' });
  assert.deepEqual(calls.map((d) => [d.method, d.url]), [
    ['POST', `${BASE}/v1/groups/${GID}/posts/${PID}/challenge`],
    ['POST', `${BASE}/v1/groups/${GID}/posts/${PID}/challenge`],
  ]);
  assert.equal(calls[0].data, JSON.stringify(args));
  assert.equal(calls[1].data, JSON.stringify({ ...args, avoid: ['r1', 'r2'] }));
  assert.deepEqual(calls[0].headers, { Accept: 'application/json', 'X-Handoff-Token': TOKEN, 'Content-Type': 'application/json' });
  assert.ok(calls.every((d) => d.anonymous === true));
});

test('groupChallenge: avoid is capped at 6 provider_refs (checked before sending)', async () => {
  const calls = fakeGM(() => reply(200, { sha1: 'c'.repeat(40), provider_ref: 'r' }));
  const args = { item_id: '1', start: 0, end: 1, ts: 1, mac: MAC };
  await client().groupChallenge(GID, PID, TOKEN, { ...args, avoid: ['1', '2', '3', '4', '5', '6'] });
  for (const avoid of [['1', '2', '3', '4', '5', '6', '7'], [''], [7], 'r1', ['x'.repeat(65)]]) {
    await assert.rejects(client().groupChallenge(GID, PID, TOKEN, { ...args, avoid }), /avoid/, JSON.stringify(avoid));
  }
  assert.equal(calls.length, 1);
});

test('groupChallenge validates sha1 and provider_ref in the response', async () => {
  const args = { item_id: '1', start: 0, end: 1, ts: 1, mac: MAC };
  for (const body of [{ sha1: 'C'.repeat(40), provider_ref: 'r' }, { sha1: 'c'.repeat(39), provider_ref: 'r' },
    { sha1: 'c'.repeat(40) }, { sha1: 'c'.repeat(40), provider_ref: '' }, { sha1: 'c'.repeat(40), provider_ref: 'r'.repeat(65) }]) {
    fakeGM(() => reply(200, body));
    await assert.rejects(client().groupChallenge(GID, PID, TOKEN, args), (e) => e.code === 'bad_response', JSON.stringify(body));
  }
});

test('group error codes map to Chinese hints (§9.6 / §11)', async () => {
  const cases = [
    [503, 'seed_offline', /没有在线的保种者/],
    [403, 'clock_skew', /本机时间/],
    [403, 'invalid_handoff_token', /过期.*移出群组|移出群组.*过期/],
    [403, 'challenge_rejected', /保种者拒绝/],
    [403, 'share_limit_exceeded', /保种者设置的校验次数上限/],
    [429, 'provider_busy', /保种者繁忙/],
    [429, 'rate_limited', /过于频繁/],
    [429, 'too_many_attempts', /一小时后再试/],
    [504, 'challenge_timeout', /等待保种者应答超时/],
    [404, 'item_not_found', /保种者都没有这个文件/],
    [404, 'post_not_found', /帖子不存在或已被删除/],
    [404, 'group_not_found', /群组不存在/],
    [410, 'group_dissolved', /群组已解散/],
    [502, 'provider_error', /保种者读取文件出错/],
    [400, 'invalid_range', /校验区间不合法/],
  ];
  const args = { item_id: '1', start: 0, end: 1, ts: 1, mac: MAC };
  for (const [status, code, hint] of cases) {
    fakeGM(() => reply(status, { error: code, message: 'detail' }));
    const err = await client().groupChallenge(GID, PID, TOKEN, args).then(() => null, (e) => e);
    assert.ok(err instanceof RelayError, code);
    assert.equal(err.status, status);
    assert.equal(err.code, code);
    assert.equal(err.scope, 'group');
    const text = describeRelayError(err);
    assert.match(text, hint, code);
    assert.match(text, new RegExp(`HTTP ${status}`));
    assert.doesNotMatch(text, /分享方/, code);
  }
  // 普通分享接口的提示不变（仍然说「分享方」）
  fakeGM(() => reply(429, { error: 'provider_busy' }));
  const shareErr = await client().challenge('aB3k9Xm2Qp7Z', 'f'.repeat(64), args).then(() => null, (e) => e);
  assert.equal(shareErr.scope, 'share');
  assert.equal(describeRelayError(shareErr), '分享方繁忙（HTTP 429）');
  // 非 JSON 错误体
  fakeGM(() => ({ status: 500, body: '<html>' }));
  const raw = await client().getGroupPost(GID, PID, TOKEN).then(() => null, (e) => e);
  assert.equal(raw.code, 'http_500');
});

test('network failures become network_error', async () => {
  fakeGM(() => ({ error: 'offline' }));
  const err = await client().getGroupPost(GID, PID, TOKEN).then(() => null, (e) => e);
  assert.equal(err.code, 'network_error');
  assert.equal(err.status, 0);
  assert.match(describeRelayError(err), /无法连接 Relay/);
});

test('challenge-feedback: POST {provider_ref}, 204 with an empty body resolves; auth errors still surface', async () => {
  const calls = fakeGM(() => reply(204));
  const relay = client();
  assert.equal(await relay.groupChallengeFeedback(GID, PID, TOKEN, 'Zm9vYmFyYmF6cXV4cXV1eA'), undefined);
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].url, `${BASE}/v1/groups/${GID}/posts/${PID}/challenge-feedback`);
  assert.equal(calls[0].data, '{"provider_ref":"Zm9vYmFyYmF6cXV4cXV1eA"}');
  assert.equal(calls[0].headers['X-Handoff-Token'], TOKEN);
  fakeGM(() => ({ status: 200, body: 'not json' }));
  assert.equal(await relay.groupChallengeFeedback(GID, PID, TOKEN, 'r'), undefined);
  fakeGM(() => reply(403, { error: 'invalid_handoff_token' }));
  await assert.rejects(relay.groupChallengeFeedback(GID, PID, TOKEN, 'r'), (e) => e.code === 'invalid_handoff_token');
  await assert.rejects(relay.groupChallengeFeedback(GID, PID, TOKEN, ''), /provider_ref/);
});

test('the share endpoints still reject an empty 2xx body', async () => {
  fakeGM(() => reply(204));
  await assert.rejects(client().meta('aB3k9Xm2Qp7Z'), (e) => e.code === 'bad_response');
});

test('groupRefreshHandoff: POST with X-Handoff-Token, validates response shape and errors', async () => {
  const newTok = 'newTok.0123456789abcdef';
  const calls = fakeGM(() => reply(200, { handoff_token: newTok, expire_at: 1733503600, max_expire_at: 1733586400 }));
  const relay = client();
  assert.deepEqual(await relay.groupRefreshHandoff(GID, PID, TOKEN), {
    handoffToken: newTok, expireAt: 1733503600, maxExpireAt: 1733586400,
  });
  assert.equal(calls[0].method, 'POST');
  assert.equal(calls[0].url, `${BASE}/v1/groups/${GID}/posts/${PID}/handoff-refresh`);
  assert.deepEqual(calls[0].headers, { Accept: 'application/json', 'X-Handoff-Token': TOKEN });
  assert.equal(calls[0].anonymous, true);

  for (const bad of [{ handoff_token: 'bad token!', expire_at: 10 }, { handoff_token: newTok, expire_at: 0 }, {}]) {
    fakeGM(() => reply(200, bad));
    await assert.rejects(relay.groupRefreshHandoff(GID, PID, TOKEN),
      (e) => e instanceof RelayError && e.code === 'bad_response' && e.scope === 'group');
  }
  fakeGM(() => reply(403, { error: 'invalid_handoff_token' }));
  await assert.rejects(relay.groupRefreshHandoff(GID, PID, TOKEN),
    (e) => e instanceof RelayError && e.code === 'invalid_handoff_token' && e.scope === 'group');
});
