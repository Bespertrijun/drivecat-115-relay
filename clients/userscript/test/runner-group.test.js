'use strict';
// 群组帖子导入（GROUPS_PROTOCOL.md §6、§9.6）vs 假 115 + 假群组 Relay：
// 群 challenge（X-Handoff-Token + 帖子级 HMAC）；坏保种者 M3：提交保种者的答案后 115 直接返回失败才算——
// avoid + challenge-feedback、从头重新握手、最多 3 个不同保种者；再次要求校验（7）/ 要求真实上传（1）/ 登录失效 /
// 网络错误 / 响应无法解析都不举报；clock_skew、seed_offline、交接令牌失效后不再请求 Relay、密钥 / 令牌不外泄。
const test = require('node:test');
const assert = require('node:assert/strict');

const { Api115 } = require('../src/api115');
const { RelayClient } = require('../src/relay');
const { ImportJob, DEFAULTS } = require('../src/runner');
const { b64uEncode, toHex } = require('../src/bytes');
const { Fake115, FakeGroupRelay, router, IDENTITY_ECC, sha1 } = require('./helpers/fakes');

const BASE = 'https://relay.test';
const GID = 'Gr0up1Abc2De';
const PID = 'P0st1Xyz2Abc';
const TOKEN = 'eyJnIjoiR3IwdXAxQWJjMkRlIiwicCI6IlAwc3QxWHl6MkFiYyJ9.feedface';
const ENC_KEY = Uint8Array.from({ length: 32 }, (_, i) => 255 - i);
const MAC_KEY = Uint8Array.from({ length: 32 }, (_, i) => i * 3 + 1);
const NOW = 1733500000000;
const RANGE = [1048576, 1179647];

function item(id, path, size = 9000000, extra = {}) {
  return { id, path, size, sha1: sha1(`content-${id}`), preid: '', ...extra };
}

function setup(items, { options = {}, relayNow = () => NOW } = {}) {
  const fake = new Fake115();
  const relay = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: relayNow });
  const { request, log } = router(fake, relay);
  const api = new Api115({ request, eccFactory: IDENTITY_ECC, now: () => NOW });
  const sleeps = [];
  const job = new ImportJob({
    api,
    relay: new RelayClient({ request, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY },
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, ...options },
    sleep: async (ms) => { sleeps.push(ms); },
    now: () => NOW,
  });
  const status = () => Object.fromEntries(job.files.map((f) => [f.path, f.status]));
  // 假 115 默认：答错 → 直接返回失败（status 0「二次校验失败」），与真实 115 一致
  const challenge = (it, expect, extra = {}) => fake.behave(it.sha1, { mode: 'challenge', range: RANGE, expect, ...extra });
  // 第 n 次（从 1 起）initupload 换成 reply()（返回假响应，或抛错模拟网络错误），其余照常
  const replaceInit = (n, reply) => {
    const init = fake.init.bind(fake);
    fake.init = (url, req) => {
      if (fake.inits.length + 1 !== n) return init(url, req);
      fake.inits.push({ replaced: true });
      return reply();
    };
  };
  const logins = () => fake.calls.filter((c) => c.path === 'proapi.115.com/app/uploadinfo').length;
  return { fake, relay, log, api, job, sleeps, status, challenge, replaceInit, logins };
}

/** 假 115 的原始响应（IDENTITY_ECC：响应体就是 JSON 字节）。 */
const raw115 = (obj) => ({ status: 200, body: new TextEncoder().encode(typeof obj === 'string' ? obj : JSON.stringify(obj)) });

test('group challenge answered by a seeder: post-level HMAC, X-Handoff-Token, no avoid on the first try', async () => {
  const it = item('305', 'S01/E01.mkv');
  const t = setup([it]);
  const rangeSha = sha1('range');
  t.challenge(it, rangeSha);
  t.relay.addSeeder('A', rangeSha);
  await t.job.run();
  assert.equal(t.job.state, 'done');
  assert.equal(t.status()['S01/E01.mkv'], 'success');
  assert.deepEqual(t.relay.challenges.map((c) => [c.item_id, c.start, c.end, c.ts, c.macOk, c.avoid, c.seeder]), [
    ['305', RANGE[0], RANGE[1], NOW / 1000, true, undefined, 'A'],
  ]);
  assert.deepEqual(t.relay.feedback, []);
  assert.equal(t.fake.inits[1].sign_val, rangeSha.toUpperCase());
  assert.equal(t.job.stats.relayChallenges, 1);
  assert.equal(t.job.statusLabel('share_offline'), '保种者离线');
});

test('M3: 115 fails the seeder\'s answer → reported, avoided, handshake restarts, the next seeder succeeds', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  const rangeSha = sha1('good-range');
  t.challenge(it, rangeSha);
  t.relay.addSeeder('A', sha1('wrong-range'));
  t.relay.addSeeder('B', rangeSha);
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  // 115：①要求校验 ②A 的答案 → 直接返回失败 ③重新握手（不带 sign_key）④B 的答案通过
  assert.deepEqual(t.fake.inits.map((f) => f.sign_key || '-'), ['-', 'sk1', '-', 'sk2']);
  assert.equal(t.fake.inits[1].sign_val, sha1('wrong-range').toUpperCase());
  assert.equal(t.fake.inits[3].sign_val, rangeSha.toUpperCase());
  const [first, second] = t.relay.challenges;
  assert.equal(first.seeder, 'A');
  assert.deepEqual(t.relay.feedback, [first.ref]); // 举报的正是给出错误答案的那个 provider_ref
  assert.deepEqual(second.avoid, [first.ref]);
  assert.equal(second.seeder, 'B');
  assert.equal(t.job.stats.badSeeders, 1);
  assert.equal(t.logins(), 2); // 任务开始一次 + 举报前复核一次（登录失效不归咎于保种者）
  assert.deepEqual(t.sleeps, [DEFAULTS.intervalMs]); // 重新握手前歇一个文件间隔
  // 反馈请求同样只带交接令牌
  const fb = t.relay.calls.find((c) => c.path.endsWith('/challenge-feedback')).req;
  assert.equal(fb.headers['X-Handoff-Token'], TOKEN);
  assert.equal(fb.body, JSON.stringify({ provider_ref: first.ref }));
});

test('M3: at most 3 different seeders per file, then failed; the 4th is never asked', async () => {
  const it = item('1', 'a.mkv');
  const other = item('2', 'b.mkv', 100);
  const t = setup([it, other]);
  const rangeSha = sha1('good');
  t.challenge(it, rangeSha);
  for (const name of ['A', 'B', 'C']) t.relay.addSeeder(name, sha1(`bad-${name}`));
  t.relay.addSeeder('D', rangeSha);
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'failed', 'b.mkv': 'success' });
  assert.match(t.job.files[0].message,
    /^已尝试 3 个不同保种者的应答，115 都没有通过区间校验（最后一次：115 秒传失败\(status=0\)：二次校验失败）$/);
  const refs = t.relay.challenges.map((c) => c.ref);
  assert.deepEqual(t.relay.challenges.map((c) => c.seeder), ['A', 'B', 'C']);
  assert.deepEqual(t.relay.challenges.map((c) => c.avoid), [undefined, [refs[0]], [refs[0], refs[1]]]);
  assert.deepEqual(t.relay.feedback, refs); // 3 个都举报了
  assert.equal(t.fake.inits.filter((f) => f.filename === 'a.mkv').length, 6); // 3 次完整握手 × 2 轮
  assert.equal(t.job.stats.badSeeders, 3);
});

test('M3 budget is configurable and resets on "retry failed items"', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it], { options: { maxSeeders: 1 } });
  const rangeSha = sha1('good');
  t.challenge(it, rangeSha);
  t.relay.addSeeder('A', sha1('bad'));
  t.relay.addSeeder('B', rangeSha);
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.equal(t.relay.challenges.length, 1);
  await t.job.run('retry'); // A 已被隔离，重试时轮到 B
  assert.equal(t.status()['a.mkv'], 'success');
  assert.deepEqual(t.relay.challenges.map((c) => [c.seeder, c.avoid]), [['A', undefined], ['B', undefined]]);
});

test('a re-challenge after a local fast-path answer is not blamed on any seeder', async () => {
  const it = item('1', 'a.mkv', 100);
  const t = setup([it]);
  t.fake.behave(it.sha1, { mode: 'always7', range: [0, 99] }); // 整文件区间：本地用清单 sha1 应答
  t.relay.addSeeder('A', sha1('x'));
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /连续 3 轮/);
  assert.equal(t.relay.calls.length, 0);
  assert.deepEqual(t.relay.feedback, []);
});

test('status 7 again after a seeder answer is a normal next round: not reported, answered again', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  const RANGE2 = [4096, 8191];
  const shaOf = (start) => sha1(`range-${start}`);
  // 115 合法地连续要求两轮区间校验，两次答对后成功
  t.fake.behave(it.sha1, {
    mode: 'challenge', steps: [{ range: RANGE, expect: shaOf(RANGE[0]) }, { range: RANGE2, expect: shaOf(RANGE2[0]) }],
  });
  t.relay.addSeeder('A', (body) => shaOf(body.start));
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.equal(t.job.files[0].message, '已通过二次校验');
  assert.deepEqual(t.fake.inits.map((f) => f.sign_key || '-'), ['-', 'sk1', 'sk2']); // 一次握手、3 轮，没有重新握手
  assert.deepEqual(t.relay.challenges.map((c) => [c.start, c.end, c.seeder, c.avoid]), [
    [RANGE[0], RANGE[1], 'A', undefined], [RANGE2[0], RANGE2[1], 'A', undefined],
  ]);
  assert.deepEqual(t.relay.feedback, []);
  assert.equal(t.job.stats.badSeeders, 0);
});

test('status 7 again stays bounded by maxRounds and is never reported, even after a wrong answer', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  t.challenge(it, sha1('good'), { onWrong: 'rechallenge' }); // 答错时 115 再出一次题
  t.relay.addSeeder('A', sha1('bad'));
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /^115 连续 3 轮要求二次校验，已放弃$/);
  assert.equal(t.fake.inits.length, 3);
  assert.deepEqual(t.relay.challenges.map((c) => [c.seeder, c.avoid]), [['A', undefined], ['A', undefined]]);
  assert.deepEqual(t.relay.feedback, []);
  assert.equal(t.job.stats.badSeeders, 0);
});

test('status 1 after a seeder answer → unavailable, not reported (e.g. the file was pulled between rounds)', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  const rangeSha = sha1('good');
  t.fake.behave(it.sha1, { mode: 'challenge', steps: [{ range: RANGE, expect: rangeSha }, { status: 1 }] });
  t.relay.addSeeder('A', rangeSha);
  t.relay.addSeeder('B', rangeSha);
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'unavailable');
  assert.match(t.job.files[0].message, /需要真实上传/);
  assert.equal(t.fake.inits.length, 2);
  assert.deepEqual(t.relay.challenges.map((c) => c.seeder), ['A']);
  assert.deepEqual(t.relay.feedback, []);
  assert.equal(t.job.stats.badSeeders, 0);
  // 第一轮就是 status 1：真的没有这个文件，照旧 unavailable，不请求 Relay
  const t2 = setup([it]);
  t2.fake.behave(it.sha1, { mode: 'missing' });
  await t2.job.run();
  assert.equal(t2.status()['a.mkv'], 'unavailable');
  assert.equal(t2.relay.calls.length, 0);
});

test('2.11: only clear check-value rejections trigger challenge-feedback; unknown 115 failures switch seeders without reporting', async (t0) => {
  for (const [name, reply] of [
    ['status 9', { status: 9, statusmsg: '奇怪的错误' }],
    ['status 0 without message', { status: 0 }],
    ['object without status', { state: false, error: '请求过于频繁' }],
    ['status 0 rate limit', { status: 0, statuscode: 701, statusmsg: '请求过于频繁，请稍后' }],
    ['status 0 target missing', { status: 0, statusmsg: 'target missing' }],
  ]) {
    await t0.test(`no report: ${name}`, async () => {
      const it = item('1', 'a.mkv');
      const t = setup([it]);
      const rangeSha = sha1('good');
      t.challenge(it, rangeSha);
      t.relay.addSeeder('A', sha1('bad'));
      t.relay.addSeeder('B', rangeSha);
      t.replaceInit(2, () => raw115(reply)); // 第 2 次 initupload：提交了 A 的答案
      await t.job.run();
      assert.equal(t.status()['a.mkv'], 'success');
      assert.deepEqual(t.relay.challenges.map((c) => c.seeder), ['A', 'B']);
      assert.deepEqual(t.relay.challenges[1].avoid, [t.relay.challenges[0].ref]);
      assert.deepEqual(t.relay.feedback, []);
      assert.equal(t.job.stats.badSeeders, 0);
    });
  }
  for (const [name, reply] of [
    ['status 0 + code 701', { status: 0, statuscode: 701 }],
    ['status 0 + check failure text', { status: 0, statusmsg: '二次校验失败' }],
    ['status 0 + english sign error', { status: 0, statusmsg: 'sign check failed' }],
  ]) {
    await t0.test(`report: ${name}`, async () => {
      const it = item('1', 'a.mkv');
      const t = setup([it]);
      const rangeSha = sha1('good');
      t.challenge(it, rangeSha);
      t.relay.addSeeder('A', sha1('bad'));
      t.relay.addSeeder('B', rangeSha);
      t.replaceInit(2, () => raw115(reply));
      await t.job.run();
      assert.equal(t.status()['a.mkv'], 'success');
      assert.deepEqual(t.relay.challenges.map((c) => c.seeder), ['A', 'B']);
      assert.deepEqual(t.relay.feedback, [t.relay.challenges[0].ref]);
      assert.equal(t.job.stats.badSeeders, 1);
    });
  }
  // 本地应答（整文件区间）之后的失败、或第一轮就失败：没有保种者可举报，照旧 failed
  const local = item('1', 'a.mkv', 100);
  const t = setup([local]);
  t.fake.behave(local.sha1, { mode: 'challenge', range: [0, 99], expect: sha1('not-the-file-sha1') });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /^115 秒传失败\(status=0\)：二次校验失败$/);
  assert.equal(t.relay.calls.length, 0);
  const t2 = setup([item('2', 'b.mkv')]);
  t2.fake.behave(item('2', 'b.mkv').sha1, { mode: 'weird' });
  await t2.job.run();
  assert.equal(t2.status()['b.mkv'], 'failed');
  assert.equal(t2.relay.calls.length, 0);
});

test('not blamed on the seeder: login expiry, network errors and unparseable 115 responses after its answer', async (t0) => {
  await t0.test('login expired', async () => {
    const it = item('1', 'a.mkv');
    const t = setup([it]);
    t.challenge(it, sha1('good'));
    t.relay.addSeeder('A', sha1('bad'));
    t.fake.expireAfterInits = 1; // 提交 A 的答案时 115 登录已失效
    await t.job.run();
    assert.equal(t.job.state, 'paused');
    assert.equal(t.status()['a.mkv'], 'auth_expired');
    assert.deepEqual(t.relay.feedback, []);
    assert.equal(t.job.stats.badSeeders, 0);
  });
  for (const [name, reply, why] of [
    ['network error', () => { throw new Error('connection reset'); }, /115 网络错误/],
    ['unparseable', () => raw115('<html>busy</html>'), /115 秒传响应无法解析/],
    ['not a JSON object', () => raw115('[0]'), /115 秒传响应格式异常/],
    ['null', () => raw115('null'), /115 秒传响应格式异常/],
  ]) {
    await t0.test(name, async () => {
      const it = item('1', 'a.mkv');
      const t = setup([it]);
      t.challenge(it, sha1('good'));
      t.relay.addSeeder('A', sha1('bad'));
      t.replaceInit(2, reply);
      await t.job.run();
      assert.equal(t.status()['a.mkv'], 'failed');
      assert.match(t.job.files[0].message, why);
      assert.equal(t.relay.challenges.length, 1);
      assert.deepEqual(t.relay.feedback, []);
      assert.equal(t.job.stats.badSeeders, 0);
    });
  }
});

test('seed_offline → 保种者离线 (share_offline), no retry; retry later succeeds once a seeder is online', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  const rangeSha = sha1('later');
  t.challenge(it, rangeSha);
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'share_offline');
  assert.match(t.job.files[0].message, /当前没有在线的保种者/);
  assert.equal(t.job.statusLabel(t.job.files[0].status), '保种者离线');
  assert.deepEqual(t.sleeps, []);
  assert.equal(t.relay.challenges.length, 1);
  t.relay.addSeeder('A', rangeSha);
  await t.job.run('retry');
  assert.equal(t.status()['a.mkv'], 'success');
});

test('clock_skew: failed with a "check your clock" hint, no backoff, no feedback', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it], { relayNow: () => NOW + 301 * 1000 }); // 保种者的时钟比本机快 5 分钟以上
  t.challenge(it, sha1('r'));
  t.relay.addSeeder('A', sha1('r'));
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /区间校验失败：时间校验失败：本机时间与保种者相差超过 5 分钟，请检查本机时间/);
  assert.deepEqual(t.sleeps, []);
  assert.equal(t.relay.challenges.length, 1);
  assert.equal(t.relay.challenges[0].macOk, true);
  assert.deepEqual(t.relay.feedback, []);
});

test('provider_busy is retried with the usual 2s / 5s backoff, keeping the avoid list', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  const rangeSha = sha1('ok');
  t.challenge(it, rangeSha);
  t.relay.addSeeder('A', sha1('bad'));
  t.relay.addSeeder('B', rangeSha);
  t.relay.fail('1', { status: 429, error: 'provider_busy' });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.deepEqual(t.sleeps, [2000, 500]);
  const refs = t.relay.challenges.map((c) => c.ref);
  assert.deepEqual(t.relay.challenges.map((c) => c.avoid), [undefined, undefined, [refs[1]]]);
  assert.deepEqual(t.relay.challenges.map((c) => c.seeder), [null, 'A', 'B']);
});

test('expired / revoked hand-off token: no more relay requests this run; local answers still work', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv'), item('4', 'd.mkv', 5000)];
  const t = setup(items);
  for (const it of items.slice(0, 3)) t.challenge(it, sha1(`r${it.id}`));
  t.fake.behave(items[3].sha1, { mode: 'challenge', range: [0, 4999], expect: items[3].sha1 });
  t.relay.addSeeder('A', (body) => sha1(`r${body.item_id}`));
  // 第一个文件之后令牌失效（过期，或成员被移出群）
  const handle = t.relay.handle.bind(t.relay);
  t.relay.handle = async (req) => {
    const r = await handle(req);
    if (t.relay.challenges.length >= 1) t.relay.tokenValid = false;
    return r;
  };
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'failed', 'c.mkv': 'failed', 'd.mkv': 'success' });
  for (const f of t.job.files.slice(1, 3)) {
    assert.match(f.message, /交接令牌无效：可能已过期（有效期 30 分钟），或你已被移出群组/);
  }
  // b.mkv 撞到 403 之后，c.mkv 不再请求 Relay（同一个令牌再请求也不会成功，不发无意义的请求）
  assert.equal(t.relay.calls.filter((c) => c.path.endsWith('/challenge')).length, 2);
  // 重试会重新尝试一次 Relay（用户换了交接令牌之前仍然失败），不会无限撞
  await t.job.run('retry');
  assert.equal(t.relay.calls.filter((c) => c.path.endsWith('/challenge')).length, 3);
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'failed', 'c.mkv': 'failed', 'd.mkv': 'success' });
});

test('a blocked relay also stops challenge-feedback', async () => {
  const it = item('1', 'a.mkv');
  const t = setup([it]);
  t.challenge(it, sha1('good'));
  t.relay.addSeeder('A', sha1('bad'));
  t.relay.addSeeder('B', sha1('good'));
  const handle = t.relay.handle.bind(t.relay);
  t.relay.handle = async (req) => {
    if (req.url.endsWith('/challenge-feedback')) {
      t.relay.calls.push({ path: new URL(req.url).pathname, req });
      return { status: 410, body: JSON.stringify({ error: 'group_dissolved' }) };
    }
    return handle(req);
  };
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message,
    /^保种者的应答没有通过 115 的区间校验（115 秒传失败\(status=0\)：二次校验失败），且无法换保种者重试：群组已解散（HTTP 410）$/);
  assert.equal(t.relay.calls.filter((c) => c.path.endsWith('/challenge')).length, 1);
  assert.equal(t.relay.calls.filter((c) => c.path.endsWith('/challenge-feedback')).length, 1);
  assert.equal(t.fake.inits.length, 2); // 不再白白重新握手
});

test('post keys never leave the page; the hand-off token only goes to the relay, only in its header', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = setup(items);
  t.challenge(items[0], sha1('r1'));
  t.challenge(items[1], sha1('r2'));
  t.relay.addSeeder('A', (body) => (body.item_id === '1' ? sha1('nope') : sha1('r2')));
  t.relay.addSeeder('B', (body) => sha1(`r${body.item_id}`));
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success' });
  assert.ok(t.relay.feedback.length === 1);
  // A 被举报后在该帖上隔离：b.mkv 由 B 应答
  assert.deepEqual(t.relay.challenges.map((c) => c.seeder), ['A', 'B', 'B']);
  const keys = [toHex(ENC_KEY), toHex(MAC_KEY), b64uEncode(ENC_KEY), b64uEncode(MAC_KEY), Buffer.from(MAC_KEY).toString('base64')];
  for (const req of t.log) {
    const u = new URL(req.url);
    assert.ok(u.origin === BASE || u.hostname.endsWith('115.com'), req.url);
    const body = typeof req.body === 'string' ? req.body : Buffer.from(req.body || []).toString('latin1');
    const blob = [req.url, JSON.stringify(req.headers), body].join('\n');
    for (const k of keys) assert.equal(blob.includes(k), false, `post key leaked in ${req.url}`);
    if (u.origin === BASE) {
      assert.equal(req.headers['X-Handoff-Token'], TOKEN);
      assert.equal(req.anonymous, true);
      assert.equal(`${req.url}\n${body}`.includes(TOKEN), false);
    } else {
      assert.equal(blob.includes(TOKEN), false, `hand-off token leaked to ${req.url}`);
    }
  }
});

test('sliding handoff refresh keeps long-running group jobs alive and gracefully falls back on old relays', async () => {
  let clockMs = NOW;
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];
  const fake = new Fake115();
  const relay = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs });
  relay.maxExpireAt = Math.floor(NOW / 1000) + 3600; // 1 hour hard cap for test
  const { request } = router(fake, relay);
  const api = new Api115({ request, eccFactory: IDENTITY_ECC, now: () => clockMs });
  for (const it of items) fake.behave(it.sha1, { mode: 'challenge', range: RANGE, expect: sha1(`r${it.id}`) });
  relay.addSeeder('A', (body) => sha1(`r${body.item_id}`));

  const job = new ImportJob({
    api,
    relay: new RelayClient({ request, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY },
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 500 },
    sleep: async () => { clockMs += 26 * 60 * 1000; }, // advance 26m between files (past 20m initial & 25m sliding threshold)
    now: () => clockMs,
  });

  await job.run();
  assert.equal(job.state, 'done');
  assert.deepEqual(job.counts(), {
    total: 3, pending: 0, running: 0, success: 3, skipped: 0, unavailable: 0, share_offline: 0, failed: 0, auth_expired: 0,
  });
  assert.equal(job.stats.handoffRefreshes, 2);
  assert.equal(relay.refreshes.length, 2);
  assert.equal(job.group.handoffToken, relay.refreshes[1].token);
  assert.equal(relay.refreshes[1].expireAt, relay.maxExpireAt); // clamped to ceiling

  // Old Relay returning 404 not_found on /handoff-refresh degrades silently without blocking challenges.
  let clock2 = NOW;
  const fake2 = new Fake115();
  const relay2 = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clock2 });
  relay2.refreshUnsupported = true;
  const { request: req2 } = router(fake2, relay2);
  fake2.behave(items[0].sha1, { mode: 'challenge', range: RANGE, expect: sha1('r1') });
  fake2.behave(items[1].sha1, { mode: 'challenge', range: RANGE, expect: sha1('r2') });
  relay2.addSeeder('A', (body) => sha1(`r${body.item_id}`));
  const job2 = new ImportJob({
    api: new Api115({ request: req2, eccFactory: IDENTITY_ECC, now: () => clock2 }),
    relay: new RelayClient({ request: req2, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY },
    manifest: { items: items.slice(0, 2) },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 500 },
    sleep: async () => { clock2 += 25 * 60 * 1000; },
    now: () => clock2,
  });
  await job2.run();
  assert.equal(job2.state, 'done');
  assert.equal(job2.counts().success, 2);
  assert.equal(relay2.calls.filter((c) => c.path.endsWith('/handoff-refresh')).length, 1);
});

test('large directory dedup and O(1) counts handle 2,000 files cleanly', async () => {
  const N = 2000;
  const items = Array.from({ length: N }, (_, i) => item(String(i + 1), `Bulk/f${i}.mkv`, 100));
  const fake = new Fake115();
  const bulkCid = fake.addDir('0', 'Bulk');
  // Pre-seed half the files in target directory to exercise Map dedup.
  for (let i = 0; i < N / 2; i++) fake.addFile(bulkCid, `f${i}.mkv`, items[i].sha1, 100);
  const { request } = router(fake, null);
  const job = new ImportJob({
    api: new Api115({ request, eccFactory: IDENTITY_ECC, now: () => NOW }),
    manifest: { items },
    emptyDirs: ['Empty1', 'Empty2'],
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0 },
    sleep: async () => {},
    now: () => NOW,
  });
  await job.run();
  assert.equal(job.state, 'done');
  const c = job.counts();
  assert.equal(c.total, N);
  assert.equal(c.skipped, N / 2);
  assert.equal(c.success, N / 2);
  assert.equal(c.pending, 0);
  assert.equal(job.dirsSuccessCount(), 2);
  assert.equal(job.unfinishedCount(), 0);
});

test('P0-6: near-expiry token refreshes immediately on start and long _prepare (>30m) keeps token alive', async () => {
  // 1) Token starts with only 3 minutes remaining (expireAt = now + 180): refreshes immediately BEFORE _prepare()!
  let clockMs = NOW;
  const startSec = Math.floor(NOW / 1000);
  const it1 = item('1', 'D1/a.mkv');
  const fake1 = new Fake115();
  const relay1 = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs });
  fake1.behave(it1.sha1, { mode: 'challenge', range: RANGE, expect: sha1('r1') });
  relay1.addSeeder('A', sha1('r1'));
  const { request: req1 } = router(fake1, relay1);
  const job1 = new ImportJob({
    api: new Api115({ request: req1, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    relay: new RelayClient({ request: req1, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY, expireAt: startSec + 180 },
    manifest: { items: [it1] },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0 },
    sleep: async () => {},
    now: () => clockMs,
  });
  await job1.run();
  assert.equal(job1.state, 'done');
  assert.equal(job1.counts().success, 1);
  assert.equal(job1.stats.handoffRefreshes, 1);
  assert.equal(relay1.refreshes[0].at, startSec);

  // 2) _prepare() takes >60 minutes across 9 dirs (each prepIntervalMs advances clock 7 minutes):
  //    token would expire at +30m if _prepare() did not renew it; enforce strict expiry on relay.
  let clock2 = NOW;
  const items2 = Array.from({ length: 9 }, (_, i) => item(String(i + 1), `Dir${i}/f${i}.mkv`));
  const fake2 = new Fake115();
  const relay2 = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clock2 });
  let curExp2 = Math.floor(NOW / 1000) + 1800;
  const origHandle2 = relay2.handle.bind(relay2);
  relay2.handle = async (req) => {
    const nowSec = Math.floor(clock2 / 1000);
    if (nowSec >= curExp2) return { status: 403, body: JSON.stringify({ error: 'invalid_handoff_token' }) };
    const r = await origHandle2(req);
    if (req.url.endsWith('/handoff-refresh') && r.status === 200) {
      curExp2 = JSON.parse(r.body).expire_at;
    }
    return r;
  };
  for (const it of items2) fake2.behave(it.sha1, { mode: 'challenge', range: RANGE, expect: sha1(`r${it.id}`) });
  relay2.addSeeder('A', (b) => sha1(`r${b.item_id}`));
  const { request: req2 } = router(fake2, relay2);
  const job2 = new ImportJob({
    api: new Api115({ request: req2, eccFactory: IDENTITY_ECC, now: () => clock2 }),
    relay: new RelayClient({ request: req2, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY, expireAt: curExp2 },
    manifest: { items: items2 },
    targetCid: '0',
    options: { prepIntervalMs: 300, intervalMs: 0 },
    sleep: async () => { clock2 += 7 * 60 * 1000; }, // each dir op advances 7m; 9 dirs > 60m!
    now: () => clock2,
  });
  await job2.run();
  assert.equal(job2.state, 'done');
  assert.equal(job2.counts().success, 9);
  assert.ok(job2.stats.handoffRefreshes >= 2, `expected >=2 refreshes during long _prepare(), got ${job2.stats.handoffRefreshes}`);
});

test('P1-3 & P2-4: directory list failure is cached per run and non-JSON 404 refresh degrades without blocking', async () => {
  // P1-3: 15 files in one directory whose listDir fails -> only 1 listDir call + 1 recheckAuth call
  const items = Array.from({ length: 15 }, (_, i) => item(String(i + 1), `f${i}.mkv`));
  const fake = new Fake115();
  const { request } = router(fake, null);
  const api = new Api115({ request, eccFactory: IDENTITY_ECC, now: () => NOW });
  let listCalls = 0;
  let recheckCalls = 0;
  api.listDir = async () => { listCalls++; throw new Error('目标目录文件超过 100000 限制'); };
  api.recheckAuth = async () => { recheckCalls++; };
  const job = new ImportJob({
    api,
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0 },
    sleep: async () => {},
    now: () => NOW,
  });
  await job.run();
  assert.equal(job.state, 'done');
  assert.equal(job.counts().failed, 15);
  assert.equal(listCalls, 1);
  assert.equal(recheckCalls, 1);

  // P2-4: Plain HTML 404 (code http_404) on handoff-refresh marks unsupported and stops retrying
  let clockMs = NOW;
  const items2 = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const fake2 = new Fake115();
  const relay2 = new FakeGroupRelay({ base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs });
  const origH = relay2.handle.bind(relay2);
  relay2.handle = async (req) => {
    if (req.url.endsWith('/handoff-refresh')) {
      relay2.calls.push({ path: new URL(req.url).pathname, req });
      return { status: 404, body: '<html>404 Not Found</html>' };
    }
    return origH(req);
  };
  for (const it of items2) fake2.behave(it.sha1, { mode: 'challenge', range: RANGE, expect: sha1(`r${it.id}`) });
  relay2.addSeeder('A', (b) => sha1(`r${b.item_id}`));
  const { request: req2 } = router(fake2, relay2);
  const job2 = new ImportJob({
    api: new Api115({ request: req2, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    relay: new RelayClient({ request: req2, base: BASE }),
    group: { groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY, expireAt: Math.floor(NOW / 1000) + 120 },
    manifest: { items: items2 },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 500 },
    sleep: async () => { clockMs += 5 * 60 * 1000; },
    now: () => clockMs,
  });
  await job2.run();
  assert.equal(job2.state, 'done');
  assert.equal(job2.counts().success, 2);
  assert.equal(relay2.calls.filter((c) => c.path.endsWith('/handoff-refresh')).length, 1);
});

test('P0-R6: 600000ms intervalMs wakes mid-wait to refresh handoff token under strict expiry', async () => {
  let clockMs = NOW;
  const T0 = Math.floor(NOW / 1000);
  const items = [
    item('1', 'f1.mkv'),
    item('2', 'f2.mkv'),
    item('3', 'f3.mkv'),
    item('4', 'f4.mkv'),
    item('5', 'f5.mkv'),
  ];
  const fake = new Fake115();
  const relay = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs,
  });
  relay.tokenExpireAt = T0 + 1800;
  relay.maxExpireAt = T0 + 86400;
  for (const it of items) fake.behave(it.sha1, { mode: 'challenge', range: RANGE, expect: sha1(`r6_${it.id}`) });
  relay.addSeeder('A', (body) => sha1(`r6_${body.item_id}`));

  const sleeps = [];
  const { request } = router(fake, relay);
  const job = new ImportJob({
    api: new Api115({ request, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    relay: new RelayClient({ request, base: BASE }),
    group: {
      groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY,
      expireAt: T0 + 1800, maxExpireAt: T0 + 86400, receivedAt: T0,
    },
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 600_000 },
    sleep: async (ms) => {
      sleeps.push(ms);
      clockMs += ms;
    },
    now: () => clockMs,
  });

  await job.run();
  assert.equal(job.state, 'done');
  assert.equal(job.counts().success, 5);
  assert.equal(job.counts().failed, 0);
  assert.equal(relay.refreshes.length, 1);
  assert.equal(relay.refreshes[0].at, T0 + 1500);
  assert.deepEqual(sleeps, [600_000, 600_000, 300_000, 300_000, 600_000]);
  assert.equal(relay.challenges.length, 5);
});

test('P1-R6: transient listDir network/5xx errors retry before caching, deterministic errors cache immediately', async () => {
  const { Api115Error } = require('../src/api115');
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];

  // 1. Two transient network failures followed by success → all 3 files succeed
  const fake1 = new Fake115();
  const { request: req1 } = router(fake1, null);
  const api1 = new Api115({ request: req1, eccFactory: IDENTITY_ECC, now: () => NOW });
  let listCalls1 = 0;
  const origList1 = api1.listDir.bind(api1);
  api1.listDir = async (cid) => {
    listCalls1++;
    if (listCalls1 <= 2) throw new Api115Error('115 网络错误', { kind: 'network' });
    return origList1(cid);
  };
  const job1 = new ImportJob({
    api: api1,
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0, listRetryDelaysMs: [10, 20] },
    sleep: async () => {},
    now: () => NOW,
  });
  await job1.run();
  assert.equal(job1.state, 'done');
  assert.equal(listCalls1, 3);
  assert.equal(job1.counts().success, 3);

  // 2. Deterministic directory limit error → fails immediately without retries and caches across all 3 files
  const fake2 = new Fake115();
  const { request: req2 } = router(fake2, null);
  const api2 = new Api115({ request: req2, eccFactory: IDENTITY_ECC, now: () => NOW });
  let listCalls2 = 0;
  api2.listDir = async () => {
    listCalls2++;
    throw new Api115Error('目标目录文件超过 100000 个', { kind: 'list' });
  };
  const job2 = new ImportJob({
    api: api2,
    manifest: { items },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0, listRetryDelaysMs: [10, 20] },
    sleep: async () => {},
    now: () => NOW,
  });
  await job2.run();
  assert.equal(job2.state, 'done');
  assert.equal(listCalls2, 1);
  assert.equal(job2.counts().failed, 3);

  // 3. HTTP 429 / 503 transient errors retry up to 2 times then cache when exhausted (still only 3 total calls across 3 files)
  for (const status of [429, 503]) {
    const fake3 = new Fake115();
    const { request: req3 } = router(fake3, null);
    const api3 = new Api115({ request: req3, eccFactory: IDENTITY_ECC, now: () => NOW });
    let listCalls3 = 0;
    api3.listDir = async () => {
      listCalls3++;
      throw new Api115Error(`HTTP ${status}`, { kind: 'http', status });
    };
    const job3 = new ImportJob({
      api: api3,
      manifest: { items },
      targetCid: '0',
      options: { prepIntervalMs: 0, intervalMs: 0, listRetryDelaysMs: [5, 5] },
      sleep: async () => {},
      now: () => NOW,
    });
    await job3.run();
    assert.equal(job3.state, 'done');
    assert.equal(listCalls3, 3);
    assert.equal(job3.counts().failed, 3);
  }
});

test('P1-6: single long multi-page listDir refreshes handoff token mid-pagination under strict expiry', async () => {
  const T0 = Math.floor(NOW / 1000);
  // Start at +1400s (only 400s before initial +1800s expiry); 3 pages * 200s = 600s > remaining 400s!
  let clockMs = (T0 + 1400) * 1000;
  const targetItem = item('1', 'after_big_dir.mkv');
  const fake = new Fake115();
  // Seed 2500 existing files in root so listDir takes 3 pages (1000 + 1000 + 500)
  for (let i = 0; i < 2500; i++) {
    fake.addFile('0', `existing_${i}.bin`, sha1(`exist_${i}`), 10);
  }
  const relay = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs,
  });
  relay.tokenExpireAt = T0 + 1800;
  relay.maxExpireAt = T0 + 86400;
  fake.behave(targetItem.sha1, { mode: 'challenge', range: RANGE, expect: sha1('r_bigdir') });
  relay.addSeeder('A', sha1('r_bigdir'));

  const { request: baseReq } = router(fake, relay);
  let pageRequests = 0;
  const request = async (req) => {
    const res = await baseReq(req);
    if (req.url.startsWith('https://webapi.115.com/files?')) {
      pageRequests++;
      clockMs += 200 * 1000; // Each listDir page takes 200s; 3 pages = 600s crossing T0+1500 & T0+1800
    }
    return res;
  };
  const job = new ImportJob({
    api: new Api115({ request, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    relay: new RelayClient({ request, base: BASE }),
    group: {
      groupId: GID, postId: PID, handoffToken: TOKEN, macKey: MAC_KEY,
      expireAt: T0 + 1800, maxExpireAt: T0 + 86400, receivedAt: T0,
    },
    manifest: { items: [targetItem] },
    targetCid: '0',
    options: { prepIntervalMs: 0, intervalMs: 0 },
    sleep: async () => {},
    now: () => clockMs,
  });

  await job.run();
  assert.equal(pageRequests, 3);
  assert.equal(job.state, 'done');
  assert.equal(job.counts().success, 1);
  assert.ok(relay.refreshes.length >= 1, 'expected refresh during multi-page listDir');
  assert.equal(relay.challenges.length, 1);
});
