'use strict';
// 导入状态机 vs 假 115 + 假 Relay：status 2/1/7、快路径、challenge(HMAC)、离线、繁忙退避、
// 登录失效暂停/继续、去重、建目录（幂等 + 20004 找回）、取消、重试失败项、旧格式、密钥不外泄。
const test = require('node:test');
const assert = require('node:assert/strict');

const { Api115 } = require('../src/api115');
const { RelayClient } = require('../src/relay');
const { ImportJob, AccountChangedError, DEFAULTS, ancestors } = require('../src/runner');
const { deriveKeys } = require('../src/dc115');
const { b64uEncode, toHex } = require('../src/bytes');
const { Fake115, FakeRelay, router, IDENTITY_ECC, sha1 } = require('./helpers/fakes');

const RAW_K = Uint8Array.from({ length: 16 }, (_, i) => i * 7 + 3);
const SHARE_ID = 'aB3k9Xm2Qp7Z';
const BASE = 'https://relay.test';
const NOW = 1733500000000;

function item(id, path, size = 1000000, extra = {}) {
  return { id, path, size, sha1: sha1(`content-${id}`), preid: '', ...extra };
}

// 准备阶段的节流（prepIntervalMs）单独测；其余用例关掉它，sleeps 只反映文件间隔与退避
async function setup(items, { emptyDirs = [], legacy = false, options = {}, targetCid = '0' } = {}) {
  const keys = await deriveKeys(RAW_K, '');
  const fake = new Fake115();
  const relay = new FakeRelay({ base: BASE, shareId: SHARE_ID, authToken: keys.authToken, macKey: keys.macKey, now: () => NOW });
  const { request, log } = router(fake, relay);
  const api = new Api115({ request, eccFactory: IDENTITY_ECC, now: () => NOW });
  const sleeps = [];
  const events = [];
  const job = new ImportJob({
    api,
    relay: legacy ? null : new RelayClient({ request, base: BASE }),
    share: legacy ? null : { shareId: SHARE_ID, authToken: keys.authToken, macKey: keys.macKey },
    manifest: { items, empty_dirs: emptyDirs },
    emptyDirs,
    targetCid,
    options: { prepIntervalMs: 0, ...options },
    sleep: async (ms) => { sleeps.push(ms); },
    now: () => NOW,
    onChange: (j, entry) => events.push(entry ? `${entry.path}:${entry.status}` : `job:${j.state}`),
  });
  const status = () => Object.fromEntries(job.files.map((f) => [f.path, f.status]));
  return { keys, fake, relay, log, api, job, sleeps, events, status };
}

test('direct success: nested dirs created once, files land in the right folder, 500ms interval', async () => {
  const items = [item('1', 'Show/S1/E01.mkv'), item('2', 'Show/S1/E02.mkv'), item('3', 'readme.txt', 0)];
  const t = await setup(items, { emptyDirs: ['Show/Extras'] });
  await t.job.run();
  assert.equal(t.job.state, 'done');
  assert.deepEqual(t.status(), { 'Show/S1/E01.mkv': 'success', 'Show/S1/E02.mkv': 'success', 'readme.txt': 'success' });
  assert.equal(t.job.dirs[0].status, 'success');
  const s1 = t.fake.findPath('Show/S1');
  assert.ok(s1 && s1.isDir);
  assert.ok(t.fake.findPath('Show/Extras').isDir);
  assert.equal(t.fake.findPath('Show/S1/E01.mkv').sha1, items[0].sha1.toUpperCase());
  assert.equal(t.fake.findPath('readme.txt').pid, '0');
  assert.equal(t.fake.calls.filter((c) => c.path === 'webapi.115.com/files/add').length, 3);
  assert.deepEqual(t.sleeps, [500, 500]);
  assert.equal(t.relay.challenges.length, 0);
  // 新建的目录不再列举
  const listed = t.fake.calls.filter((c) => c.path === 'webapi.115.com/files').map((c) => new URL(c.req.url).searchParams.get('cid'));
  assert.deepEqual(listed, ['0']);
});

test('existing dirs are reused; same name + same sha1 skipped; same name other sha1 uploaded', async () => {
  const items = [item('1', 'Show/S1/E01.mkv'), item('2', 'Show/S1/E02.mkv'), item('3', 'Show/S1/E03.mkv')];
  const t = await setup(items);
  const show = t.fake.addDir('0', 'Show');
  const s1 = t.fake.addDir(show, 'S1');
  t.fake.addFile(s1, 'E01.mkv', items[0].sha1);
  t.fake.addFile(s1, 'E02.mkv', sha1('different'));
  t.fake.addFile(s1, 'E03.mkv-other', items[2].sha1);
  await t.job.run();
  assert.deepEqual(t.status(), { 'Show/S1/E01.mkv': 'skipped', 'Show/S1/E02.mkv': 'success', 'Show/S1/E03.mkv': 'success' });
  assert.equal(t.fake.calls.filter((c) => c.path === 'webapi.115.com/files/add').length, 0);
  assert.deepEqual(t.fake.inits.map((f) => f.filename), ['E02.mkv', 'E03.mkv']);
  assert.deepEqual(t.sleeps, [500]); // 跳过的文件不占间隔
});

test('mkdir 20004 race: directory is found again by re-listing', async () => {
  const t = await setup([item('1', 'Race/E01.mkv')]);
  t.fake.raceNames.add('Race');
  await t.job.run();
  assert.equal(t.status()['Race/E01.mkv'], 'success');
  assert.equal(t.fake.children('0').filter((n) => n.name === 'Race').length, 1);
  assert.equal(t.fake.findPath('Race/E01.mkv').isDir, false);
});

test('mkdir failure that never resolves fails only the files below it', async () => {
  const t = await setup([item('1', 'Bad/E01.mkv'), item('2', 'ok.mkv')], { options: { verifyIntervalMs: 7 } });
  t.fake.mkdir = () => ({ status: 200, body: JSON.stringify({ state: false, error: '名称非法' }) });
  await t.job.run();
  assert.deepEqual(t.status(), { 'Bad/E01.mkv': 'failed', 'ok.mkv': 'success' });
  assert.match(t.job.files[0].message, /创建目录失败：无法创建 115 目录：Bad（115：名称非法）/);
  assert.deepEqual(t.sleeps, [7, 7]); // 3 次找回列举，间隔 2 次
});

test('mkdir HTTP / network failure is not mistaken for 20004: no re-list loop, real error shown', async () => {
  const t = await setup([item('1', 'Bad/E01.mkv'), item('2', 'ok.mkv')], { options: { verifyIntervalMs: 7 } });
  t.fake.mkdir = () => ({ status: 502, body: 'bad gateway' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'Bad/E01.mkv': 'failed', 'ok.mkv': 'success' });
  assert.match(t.job.files[0].message, /创建目录失败：115 接口返回 HTTP 502/);
  assert.deepEqual(t.sleeps, []); // 没有找回列举的等待
  const lists = t.fake.calls.filter((c) => c.path === 'webapi.115.com/files');
  assert.equal(lists.length, 1); // 只有最初列举目标目录那一次
});

test('preparation is paced: 300ms after each mkdir and each uncached listing', async () => {
  assert.equal(DEFAULTS.prepIntervalMs, 300);
  const t = await setup([item('1', 'A/B/x.mkv'), item('2', 'y.mkv')], { options: { prepIntervalMs: DEFAULTS.prepIntervalMs } });
  const order = [];
  const sleep = t.job.sleep;
  t.job.sleep = (ms) => { order.push(`sleep ${ms}`); return sleep(ms); };
  const handle = t.fake.handle.bind(t.fake);
  t.fake.handle = (req) => {
    const u = new URL(req.url);
    order.push(u.host + u.pathname);
    return handle(req);
  };
  await t.job.run();
  assert.deepEqual(t.status(), { 'A/B/x.mkv': 'success', 'y.mkv': 'success' });
  assert.deepEqual(order, [
    'proapi.115.com/app/uploadinfo',
    'webapi.115.com/files', 'sleep 300', // 列举目标目录
    'webapi.115.com/files/add', 'sleep 300', // 建 A（新建的目录不再列举）
    'webapi.115.com/files/add', 'sleep 300', // 建 A/B
    'uplb.115.com/4.0/initupload.php', 'sleep 500', 'uplb.115.com/4.0/initupload.php',
  ]);
});

test('re-run after 115 trimmed a directory name: 20004 then the trimmed name is adopted', async () => {
  const items = [item('1', 'Show /a.mkv')];
  const t = await setup(items);
  t.fake.trimDirNames = true;
  await t.job.run();
  assert.equal(t.status()['Show /a.mkv'], 'success');
  assert.ok(t.fake.findPath('Show/a.mkv')); // 115 存成了 "Show"
  const again = new ImportJob({
    api: t.api, relay: null, share: null, manifest: { items }, targetCid: '0', options: { prepIntervalMs: 0 }, sleep: async () => {},
  });
  await again.run();
  assert.equal(again.files[0].status, 'skipped');
  assert.equal(t.fake.children('0').filter((n) => n.isDir).length, 1);
  // 精确同名优先：同时存在 "Show " 与 "Show" 时不会误用后者
  const t2 = await setup([item('1', 'X /a.mkv')]);
  const exact = t2.fake.addDir('0', 'X ');
  t2.fake.addDir('0', 'X');
  await t2.job.run();
  assert.equal(t2.fake.findPath('X /a.mkv').pid, exact);
});

test('target folder that 115 resolves to root (deleted / mistyped cid) fails instead of importing into root', async () => {
  const items = [item('1', 'Show/E01.mkv'), item('2', 'x.mkv')];
  const t = await setup(items, { targetCid: '999' });
  t.fake.missingCidListsRoot = true;
  const show = t.fake.addDir('0', 'Show');
  t.fake.addFile('0', 'x.mkv', items[1].sha1);
  const before = t.fake.nodes.size;
  await t.job.run();
  assert.deepEqual(t.status(), { 'Show/E01.mkv': 'failed', 'x.mkv': 'failed' });
  for (const f of t.job.files) assert.match(f.message, /另一个目录/);
  assert.equal(t.fake.inits.length, 0);
  assert.equal(t.fake.nodes.size, before);
  assert.equal(t.fake.children(show).length, 0);
});

test('status 1 → unavailable without retry or relay call', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'missing' });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'unavailable');
  assert.equal(t.fake.inits.length, 1);
  assert.equal(t.relay.challenges.length, 0);
});

test('status 7 whole-file range is answered with the manifest sha1', async () => {
  const items = [item('1', 'a.mkv', 5000)];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [0, 4999], expect: items[0].sha1 });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.equal(t.relay.challenges.length, 0);
  assert.equal(t.fake.inits.length, 2);
  assert.equal(t.fake.inits[0].sign_key, undefined);
  assert.equal(t.fake.inits[1].sign_key, 'sk1');
  assert.equal(t.fake.inits[1].sign_val, items[0].sha1.toUpperCase());
});

test('status 7 0-131071 with preid is answered with preid', async () => {
  const preid = sha1('first-128k');
  const items = [item('1', 'a.mkv', 9000000, { preid })];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [0, 131071], expect: preid });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.equal(t.relay.challenges.length, 0);
  assert.equal(t.fake.inits[1].sign_val, preid.toUpperCase());
});

test('status 7 other range → relay challenge with HMAC and auth token; secrets never sent', async () => {
  const items = [item('7', 'dir/a.mkv', 9000000)];
  const t = await setup(items);
  const rangeSha = sha1('range-bytes');
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [1048576, 1179647], expect: rangeSha });
  t.relay.always('7', { sha1: rangeSha });
  await t.job.run();
  assert.equal(t.status()['dir/a.mkv'], 'success');
  assert.equal(t.relay.challenges.length, 1);
  const ch = t.relay.challenges[0];
  assert.equal(ch.macOk, true);
  assert.deepEqual({ ...ch, mac: undefined }, { item_id: '7', start: 1048576, end: 1179647, ts: NOW / 1000, mac: undefined, macOk: true });
  const relayReq = t.relay.calls[0].req;
  assert.equal(relayReq.headers['X-Auth-Token'], t.keys.authToken);
  assert.equal(relayReq.anonymous, true);
  assert.equal(t.fake.inits[1].sign_val, rangeSha.toUpperCase());
  // 任何请求（115 或 Relay）都不得带出原始 key / enc_key / mac_key
  const secrets = [b64uEncode(RAW_K), toHex(RAW_K), toHex(t.keys.encKey), toHex(t.keys.macKey)];
  for (const req of t.log) {
    const blob = [req.url, JSON.stringify(req.headers), typeof req.body === 'string' ? req.body : Buffer.from(req.body || []).toString('latin1')].join('\n');
    for (const s of secrets) assert.equal(blob.includes(s), false, `secret leaked in ${req.url}`);
  }
});

test('relay 503 share_offline → share_offline, no retry', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: 'x' });
  t.relay.always('1', { status: 503, error: 'share_offline' });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'share_offline');
  assert.equal(t.relay.challenges.length, 1);
  assert.deepEqual(t.sleeps, []);
});

test('provider_busy twice then ok: backoff 2s, 5s, each retry restarts initupload for a new sign_key', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  const rangeSha = sha1('r');
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: rangeSha });
  t.relay.respond('1', { status: 429, error: 'provider_busy' }, { status: 429, error: 'provider_busy' });
  t.relay.always('1', { sha1: rangeSha });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.deepEqual(t.sleeps, [2000, 5000]);
  assert.deepEqual(t.fake.inits.map((f) => f.sign_key || '-'), ['-', '-', '-', 'sk3']);
  assert.equal(t.relay.challenges.length, 3);
});

test('provider_busy every time → failed after 2 retries', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: 'x' });
  t.relay.always('1', { status: 429, error: 'provider_busy' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'failed', 'b.mkv': 'success' });
  assert.match(t.job.files[0].message, /繁忙.*已重试 2 次/);
  assert.deepEqual(t.sleeps, [2000, 5000, 500]);
});

test('504 challenge_timeout is retried like busy', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  const rangeSha = sha1('r2');
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: rangeSha });
  t.relay.respond('1', { status: 504, error: 'challenge_timeout' });
  t.relay.always('1', { sha1: rangeSha });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'success');
  assert.deepEqual(t.sleeps, [2000]);
});

test('other relay errors (403 share_limit_exceeded) → failed without retry', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: 'x' });
  t.relay.always('1', { status: 403, error: 'share_limit_exceeded' });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /校验次数上限/);
  assert.deepEqual(t.sleeps, []);
});

test('115 keeps asking status 7 → failed after 3 handshake rounds', async () => {
  const items = [item('1', 'a.mkv', 100)];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'always7', range: [0, 99] });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.equal(t.fake.inits.length, 3);
  assert.match(t.job.files[0].message, /3 轮/);
});

test('incomplete sign_check → failed', async () => {
  const items = [item('1', 'a.mkv', 100)];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'always7', range: [50, 10] });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /sign_check/);
});

test('sign_check outside the file or beyond safe integers → failed, never sent to the relay', async () => {
  for (const range of [[0, 100], [100, 100], [5, 2 ** 53], ['0', '99999999999999999999']]) {
    const items = [item('1', 'a.mkv', 100)];
    const t = await setup(items);
    t.fake.behave(items[0].sha1, { mode: 'always7', range });
    await t.job.run();
    assert.equal(t.status()['a.mkv'], 'failed', String(range));
    assert.match(t.job.files[0].message, /区间不合法：sign_check=.*文件大小 100/);
    assert.equal(t.relay.challenges.length, 0);
    assert.equal(t.fake.inits.length, 1);
  }
});

test('unknown status → failed after re-checking login', async () => {
  const items = [item('1', 'a.mkv')];
  const t = await setup(items);
  t.fake.behave(items[0].sha1, { mode: 'weird' });
  await t.job.run();
  assert.equal(t.status()['a.mkv'], 'failed');
  assert.match(t.job.files[0].message, /status=9/);
  assert.equal(t.fake.calls.filter((c) => c.path === 'proapi.115.com/app/uploadinfo').length, 2);
});

test('auth expiry mid-run pauses the whole job; resume after re-login finishes the rest', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];
  const t = await setup(items);
  t.fake.expireAfterInits = 1;
  await t.job.run();
  assert.equal(t.job.state, 'paused');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'auth_expired', 'c.mkv': 'pending' });
  assert.match(t.job.error, /登录已失效/);
  // 用户重新登录
  t.fake.loggedIn = true;
  t.fake.expireAfterInits = Infinity;
  await t.job.run('resume');
  assert.equal(t.job.state, 'done');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success', 'c.mkv': 'success' });
  assert.equal(t.fake.children('0').filter((n) => n.name === 'a.mkv').length, 1);
});

test('resume re-resolves directories (folder deleted while paused is recreated)', async () => {
  const items = [item('1', 'Show/a.mkv'), item('2', 'Show/b.mkv')];
  const t = await setup(items);
  t.fake.expireAfterInits = 1;
  await t.job.run();
  assert.equal(t.job.state, 'paused');
  const oldShow = t.fake.findPath('Show');
  for (const n of [...t.fake.nodes.values()]) if (n.pid === oldShow.id || n.id === oldShow.id) t.fake.nodes.delete(n.id);
  t.fake.loggedIn = true;
  t.fake.expireAfterInits = Infinity;
  await t.job.run('resume');
  assert.deepEqual(t.status(), { 'Show/a.mkv': 'success', 'Show/b.mkv': 'success' });
  const newShow = t.fake.findPath('Show');
  assert.notEqual(newShow.id, oldShow.id);
  assert.ok(t.fake.findPath('Show/b.mkv'));
});

test('every run re-reads the 115 login (a stale cached userkey is not reused)', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = await setup(items);
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [10, 20000], expect: sha1('rk') });
  t.relay.always('2', { status: 503, error: 'share_offline' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'share_offline' });
  t.fake.userkey = 'NEWKEY'; // 同一账号重新登录后 userkey 变了
  t.relay.always('2', { sha1: sha1('rk') });
  const before = t.fake.calls.length;
  await t.job.run('retry');
  assert.equal(t.fake.calls[before].path, 'proapi.115.com/app/uploadinfo');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success' });
  assert.equal(t.api.userkey, 'NEWKEY');
});

test('115 account switched mid-run → run aborts with a clear message; resume refused until switched back', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];
  const t = await setup(items);
  const init = t.fake.init.bind(t.fake);
  t.fake.init = (url, req) => {
    const r = init(url, req);
    if (t.fake.inits.length === 1) Object.assign(t.fake, { userId: '2002', userkey: 'OTHER' }); // 另一个标签页换了账号
    return r;
  };
  await t.job.run();
  assert.equal(t.job.state, 'error');
  assert.match(t.job.error, /115 账号已切换：任务开始时是 user_id=1001，现在登录的是 user_id=2002/);
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'pending', 'c.mkv': 'pending' });
  assert.equal(t.fake.inits.length, 2); // b.mkv 的那次签名不符，之后不再上传
  assert.equal(t.fake.children('0').filter((n) => !n.isDir).length, 1);

  // 仍是另一个账号：继续 → 立刻中止，什么都不动
  const callsBefore = t.fake.calls.length;
  await t.job.run('resume');
  assert.equal(t.job.state, 'error');
  assert.match(t.job.error, /账号已切换/);
  assert.deepEqual(t.fake.calls.slice(callsBefore).map((c) => c.path), ['proapi.115.com/app/uploadinfo']);

  // 切回原账号后继续
  Object.assign(t.fake, { userId: '1001', userkey: 'UKEY9' });
  await t.job.run('resume');
  assert.equal(t.job.state, 'done');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success', 'c.mkv': 'success' });
  assert.ok(new AccountChangedError('1', '2') instanceof Error);
});

test('unfinishedCount counts entries that can still be resumed or retried', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];
  const t = await setup(items, { emptyDirs: ['E'] });
  assert.equal(t.job.unfinishedCount(), 4);
  t.fake.behave(items[1].sha1, { mode: 'missing' });
  t.fake.behave(items[2].sha1, { mode: 'challenge', range: [10, 20000], expect: 'x' });
  t.relay.always('3', { status: 503, error: 'share_offline' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'unavailable', 'c.mkv': 'share_offline' });
  assert.equal(t.job.unfinishedCount(), 1);
});

test('ancestors() is linear and deep paths prepare without blowing up', async () => {
  assert.deepEqual(ancestors('a/b/c'), ['a', 'a/b']);
  assert.deepEqual(ancestors('a'), []);
  const deep = Array.from({ length: 20000 }, (_, i) => `d${i}`).join('/');
  const list = ancestors(`${deep}/f`);
  assert.equal(list.length, 20000);
  assert.equal(list.at(-1), deep);
  const path32 = `${Array.from({ length: 31 }, (_, i) => `d${i}`).join('/')}/f.mkv`;
  const t = await setup([item('1', path32)]);
  await t.job.run();
  assert.equal(t.status()[path32], 'success');
  assert.ok(t.fake.findPath(path32));
});

test('auth expired before start → paused, nothing touched', async () => {
  const t = await setup([item('1', 'x/a.mkv')]);
  t.fake.loggedIn = false;
  await t.job.run();
  assert.equal(t.job.state, 'paused');
  assert.equal(t.status()['x/a.mkv'], 'pending');
  assert.equal(t.fake.calls.filter((c) => c.path !== 'proapi.115.com/app/uploadinfo').length, 0);
});

test('cancel during backoff → cancelled, current file back to pending; resume completes', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = await setup(items);
  const rangeSha = sha1('rc');
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: rangeSha });
  t.relay.respond('1', { status: 429, error: 'provider_busy' });
  t.relay.always('1', { sha1: rangeSha });
  let release;
  t.job.sleep = (ms) => { t.sleeps.push(ms); return new Promise((r) => { release = r; }); };
  const running = t.job.run();
  while (!t.sleeps.length) await new Promise((r) => setImmediate(r));
  t.job.cancel();
  await running;
  release();
  assert.equal(t.job.state, 'cancelled');
  assert.deepEqual(t.status(), { 'a.mkv': 'pending', 'b.mkv': 'pending' });
  t.job.sleep = async () => {};
  await t.job.run('resume');
  assert.equal(t.job.state, 'done');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success' });
});

test('retry failed items: share_offline first, then the provider comes back', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = await setup(items);
  const rangeSha = sha1('later');
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [10, 20000], expect: rangeSha });
  t.relay.always('1', { status: 503, error: 'share_offline' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'share_offline', 'b.mkv': 'success' });
  t.relay.always('1', { sha1: rangeSha });
  const initsBefore = t.fake.inits.length;
  await t.job.run('retry');
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'success' });
  assert.ok(t.fake.inits.slice(initsBefore).every((f) => f.filename === 'a.mkv'));
});

test('legacy (no relay): fast paths still work, other ranges fail clearly', async () => {
  const items = [item('1', 'a.mkv', 100), item('2', 'b.mkv', 9000000)];
  const t = await setup(items, { legacy: true });
  t.fake.behave(items[0].sha1, { mode: 'challenge', range: [0, 99], expect: items[0].sha1 });
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [5, 9000], expect: 'x' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'success', 'b.mkv': 'failed' });
  assert.match(t.job.files[1].message, /旧格式/);
  assert.equal(t.relay.calls.length, 0);
});

test('v1 relay auth errors stay per file (the run-wide stop is group-only)', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv')];
  const t = await setup(items);
  for (const it of items) t.fake.behave(it.sha1, { mode: 'challenge', range: [10, 20000], expect: 'x' });
  t.relay.always('1', { status: 403, error: 'invalid_auth_token' });
  t.relay.always('2', { status: 403, error: 'invalid_auth_token' });
  await t.job.run();
  assert.deepEqual(t.status(), { 'a.mkv': 'failed', 'b.mkv': 'failed' });
  assert.equal(t.relay.challenges.length, 2);
  assert.match(t.job.files[0].message, /提取码错误或链接不完整/);
  assert.equal(t.job.relayBlocked, null);
});

test('itemIds selects a subset; interval option is honoured', async () => {
  const items = [item('1', 'a.mkv'), item('2', 'b.mkv'), item('3', 'c.mkv')];
  const t = await setup(items, { options: { intervalMs: 1200 } });
  const job = new ImportJob({
    api: t.api, relay: null, share: null, manifest: { items }, itemIds: ['1', '3'], targetCid: '0',
    options: { intervalMs: 1200, prepIntervalMs: 0 }, sleep: async (ms) => t.sleeps.push(ms),
  });
  await job.run();
  assert.deepEqual(job.files.map((f) => [f.path, f.status]), [['a.mkv', 'success'], ['c.mkv', 'success']]);
  assert.deepEqual(t.sleeps, [1200]);
});
