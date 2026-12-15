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
