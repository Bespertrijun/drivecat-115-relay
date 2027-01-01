'use strict';
// 界面：群组网页交接的单帖秒存（#dc115g=，GROUPS_PROTOCOL.md §8）。先确认 Relay 主机名（确认前不发请求）→
// 拉取帖子 → 解密卡片 / 清单 → 勾选 → 导入；取消即丢弃密钥；载荷无效 / 篡改 / 令牌过期 / 版本回滚都拒绝。
const test = require('node:test');
const assert = require('node:assert/strict');

const { createDocument, findAll, button } = require('./helpers/minidom');
const { Fake115, FakeGroupRelay, router, IDENTITY_ECC, sha1, seal, encodeHandoff } = require('./helpers/fakes');
const { Api115 } = require('../src/api115');
const { App } = require('../src/ui');

const BASE = 'https://relay.test';
const GID = 'Gr0up1Abc2De';
const PID = 'P0st1Xyz2Abc';
const AUTHOR = 'Auth0rMid123';
const REV = 3;
const TOKEN = 'eyJnIjoiR3IwdXAxQWJjMkRlIn0.c0ffee';
const ENC_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 11 + 7) & 255);
const MAC_KEY = Uint8Array.from({ length: 32 }, (_, i) => (i * 5 + 2) & 255);
const EVIL = '<img src=x onerror=alert(1)>';

const items = [
  { id: '1', path: 'S01/E01.mkv', size: 1000, sha1: sha1('g1'), preid: '' },
  { id: '7', path: `S01/${EVIL}.mkv`, size: 9000000, sha1: sha1('g7'), preid: '' },
];
const manifest = { v: 1, title: '清单里的标题', created_at: 1, items, empty_dirs: [] };
const card = {
  v: 1, title: `卡片标题 ${EVIL}`, description: '简介', tags: ['动画'], file_count: 2, total_size: 9001000, is_series: false,
  change_summary: '', created_at: 1, updated_at: 2,
};

function sealPost(revision = REV, author = AUTHOR, c = card, m = manifest) {
  const ctx = `${GID}|${PID}|${author}|${revision}`;
  return {
    author_member_id: author, revision,
    encrypted_card: seal(ENC_KEY, c, `dc115-g-card-v1|${ctx}`),
    encrypted_manifest: seal(ENC_KEY, m, `dc115-g-manifest-v1|${ctx}`),
  };
}

async function until(pred, ms = 3000) {
  const t0 = Date.now();
  while (!pred()) {
    if (Date.now() - t0 > ms) throw new Error('timeout waiting for UI');
    await new Promise((r) => setTimeout(r, 5));
  }
}

function setup({ post = {}, store = {}, loggedIn = true, now = () => Date.now(), isPortalPage = () => false, enterPortal = null } = {}) {
  globalThis.document = createDocument();
  const fake = new Fake115();
  fake.loggedIn = loggedIn;
  const relay = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => Date.now(),
    post: { seq: 12, online_seeders: 2, ...sealPost(), ...post },
  });
  const { request: base, log } = router(fake, relay);
  const gates = [];
  const request = async (req) => {
    const g = gates.find((x) => !x.hit && x.match(req));
    if (g) {
      g.hit = true;
      await g.promise;
    }
    return base(req);
  };
  const hold = (match) => {
    const g = { match, hit: false };
    g.promise = new Promise((r) => { g.release = r; });
    gates.push(g);
    return g;
  };
  const settings = { intervalMs: 0, ...store };
  const app = new App({
    request,
    settings: {
      get: (k, d) => (k in settings ? settings[k] : d),
      set: (k, v) => {
        if (v === null || v === undefined) delete settings[k];
        else settings[k] = v;
      },
    },
    getCurrentCid: () => '0',
    api: new Api115({ request, eccFactory: IDENTITY_ECC }),
    now,
    isPortalPage,
    enterPortal,
    cidPollMs: 0,
  });
  app.mount();
  const payload = encodeHandoff({ relay: BASE, groupId: GID, postId: PID, token: TOKEN, encKey: ENC_KEY, macKey: MAC_KEY });
  return { app, fake, relay, log, settings, payload, hold, request };
}

test.after(async () => {
  await new Promise((r) => setTimeout(r, 100));
  delete globalThis.document;
});

test('hand-off: relay host is confirmed first, then the post is decrypted, selected and imported', async () => {
  const t = setup();
  const rangeSha = sha1('range7');
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: rangeSha });
  t.relay.addSeeder('A', rangeSha);

  await t.app.open({ group: t.payload, fromHash: true });
  assert.equal(t.app.view, 'confirm');
  assert.equal(t.app.overlay.hidden, false);
  assert.match(t.app.bodyEl.textContent, /来自群组网页的单帖秒存，将连接 Relay：relay\.test，是否继续？/);
  assert.equal(t.relay.calls.length, 0); // 确认之前不向 Relay 发任何请求
  assert.deepEqual(t.log.map((r) => r.url), ['https://proapi.115.com/app/uploadinfo']);
  assert.doesNotMatch(t.app.bodyEl.textContent, new RegExp(TOKEN.slice(0, 12)));

  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'select');
  const body = t.app.bodyEl;
  // 标题取卡片（不可信，原样作为文本）；序号、文件数、Relay、在线保种人数
  assert.ok(findAll(body, (n) => n.tagName === 'B' && n.textContent === card.title).length === 1);
  assert.doesNotMatch(body.textContent, /清单里的标题/);
  assert.match(body.textContent, /群帖 #12/);
  assert.match(body.textContent, /2 个文件/);
  assert.match(body.textContent, /relay\.test/);
  assert.match(body.textContent, /保种者在线（2）/);
  assert.ok(findAll(body, (n) => n.className === 'name' && n.textContent === `${EVIL}.mkv`).length === 1);
  assert.deepEqual(t.settings.groupRevisions, { [`${BASE}|${GID}/${PID}`]: REV });
  assert.deepEqual(t.relay.calls.map((r) => [r.req.method, r.req.url]), [['GET', `${BASE}/v1/groups/${GID}/posts/${PID}`]]);

  button(t.app.footEl, '开始导入').click();
  assert.equal(t.app.view, 'progress');
  await until(() => t.app.s.job.state === 'done');
  await new Promise((r) => setTimeout(r, 40));
  const badges = findAll(t.app.bodyEl, (n) => n.className.startsWith('badge')).map((b) => b.textContent);
  assert.deepEqual(badges, ['成功', '成功']);
  assert.equal(t.relay.challenges.length, 1);
  assert.equal(t.relay.challenges[0].macOk, true);
  assert.ok(t.fake.findPath(`S01/${EVIL}.mkv`));
});

test('cancel at the confirmation sends nothing and drops the hand-off secrets', async () => {
  const t = setup();
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '取消').click();
  assert.equal(t.app.view, 'input');
  assert.equal(t.app.s.group, null);
  assert.equal(t.app.s.relay, null);
  assert.equal(findAll(t.app.bodyEl, (n) => n.tagName === 'TEXTAREA')[0].value, ''); // 载荷不会进输入框
  // 关掉对话框再打开：确认被放弃，同样丢弃
  await t.app.open({ group: t.payload, fromHash: true });
  t.app.close();
  await t.app.open();
  assert.equal(t.app.view, 'input');
  assert.equal(t.app.s.group, null);
  assert.equal(t.relay.calls.length, 0);
});

test('an invalid hand-off payload is refused without any request', async () => {
  const t = setup();
  const nonCanonical = encodeHandoff({ relay: 'HTTPS://relay.test', groupId: GID, postId: PID, token: TOKEN, encKey: ENC_KEY, macKey: MAC_KEY });
  for (const bad of ['', 'garbage!', `${t.payload}=`, nonCanonical]) {
    await t.app.open({ group: bad, fromHash: true });
    assert.equal(t.app.view, 'input', bad.slice(0, 20));
    assert.match(t.app.bodyEl.textContent, /群组交接链接无效或不完整/);
    assert.equal(t.app.s.group, null);
  }
  assert.equal(t.relay.calls.length, 0);
});

test('a post the relay tampered with (author / revision) fails to decrypt; retry after it is fixed', async () => {
  const t = setup({ post: { revision: REV + 1 } }); // 密文是第 3 版，Relay 却说是第 4 版
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'group' && /失败/.test(t.app.bodyEl.textContent));
  assert.match(t.app.bodyEl.textContent, /读取群组帖子失败：帖子卡片解密失败：交接链接里的密钥不对，或数据已被篡改/);
  assert.equal(t.app.s.manifest, null);
  assert.equal(t.settings.groupRevisions, undefined); // 没通过认证的版本号不记
  t.relay.post.revision = REV;
  t.relay.post.author_member_id = 'Own3rMid1234';
  button(t.app.footEl, '重试').click();
  await until(() => /失败/.test(t.app.bodyEl.textContent) && t.relay.calls.length === 2);
  t.relay.post.author_member_id = AUTHOR;
  button(t.app.footEl, '重试').click();
  await until(() => t.app.view === 'select');
  // 「返回」回到输入页并丢弃交接状态
  button(t.app.footEl, '返回').click();
  assert.equal(t.app.view, 'input');
  assert.equal(t.app.s.group, null);
});

test('rollback protection: an older revision than one seen before is refused (§4), isolated per relay origin (2.7)', async () => {
  const t = setup({ store: { groupRevisions: { [`${BASE}|${GID}/${PID}`]: REV + 2, [`${GID}/${PID}`]: 99, 'bad key': 9 } } });
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'group' && /更旧/.test(t.app.bodyEl.textContent));
  assert.match(t.app.bodyEl.textContent, /第 3 版，比本机之前见过的第 5 版更旧/);
  assert.equal(t.app.s.manifest, null);

  // 先看过第 4 版，Relay 之后又拿出（合法加密的）第 3 版：拒绝
  const t2 = setup({ post: sealPost(4), store: { groupRevisions: { [`${GID}/${PID}`]: 99 } } }); // 旧版无 origin 键被忽略并在写入时清理
  await t2.app.open({ group: t2.payload, fromHash: true });
  button(t2.app.footEl, '继续').click();
  await until(() => t2.app.view === 'select');
  assert.deepEqual(t2.settings.groupRevisions, { [`${BASE}|${GID}/${PID}`]: 4 });
  Object.assign(t2.relay.post, sealPost(3));
  await t2.app.open({ group: t2.payload, fromHash: true });
  button(t2.app.footEl, '继续').click();
  await until(() => t2.app.view === 'group' && /更旧/.test(t2.app.bodyEl.textContent));
  // 新版本照常接受，并更新记录（只保留合法键）
  Object.assign(t2.relay.post, sealPost(5));
  button(t2.app.footEl, '重试').click();
  await until(() => t2.app.view === 'select');
  assert.deepEqual(t2.settings.groupRevisions, { [`${BASE}|${GID}/${PID}`]: 5 });

  // 不同 Relay origin 上恰好相同 gid/pid 的帖子互不影响（2.7）
  const OTHER = 'https://other.relay.test';
  const t3 = setup({ store: { groupRevisions: { [`${OTHER}|${GID}/${PID}`]: 99 } } });
  await t3.app.open({ group: t3.payload, fromHash: true });
  button(t3.app.footEl, '继续').click();
  await until(() => t3.app.view === 'select');
  assert.deepEqual(t3.settings.groupRevisions, {
    [`${OTHER}|${GID}/${PID}`]: 99,
    [`${BASE}|${GID}/${PID}`]: REV,
  });
});

test('expired / revoked hand-off token while reading the post shows a clear hint', async () => {
  const t = setup();
  t.relay.tokenValid = false;
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'group' && /失败/.test(t.app.bodyEl.textContent));
  assert.match(t.app.bodyEl.textContent, /交接令牌无效：可能已过期（有效期 30 分钟），或你已被移出群组.*（HTTP 403）/);
});

test('no seeder online and invalid reports are shown as warnings', async () => {
  const t = setup({ post: { online_seeders: 0, invalid_reports: 2 } });
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'select');
  assert.match(t.app.bodyEl.textContent, /保种者离线/);
  assert.match(t.app.bodyEl.textContent, /当前没有在线的保种者：需要区间校验的文件会标记为“保种者离线”/);
  assert.match(t.app.bodyEl.textContent, /有 2 位群成员反馈这个帖子在 115 上已失效/);

  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [10, 20000], expect: sha1('x') });
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job.state === 'done');
  await new Promise((r) => setTimeout(r, 40));
  const badges = findAll(t.app.bodyEl, (n) => n.className.startsWith('badge')).map((b) => b.textContent);
  assert.deepEqual(badges, ['成功', '保种者离线']);
  assert.match(t.app.bodyEl.textContent, /保种者离线 1/);
  assert.ok(button(t.app.footEl, '重试失败项'));
});

test('closing the dialog while the post loads keeps the loading view; it then continues to selection', async () => {
  const t = setup();
  const gate = t.hold((req) => req.url.endsWith(`/posts/${PID}`));
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => gate.hit);
  t.app.close();
  t.app.open();
  assert.equal(t.app.view, 'group');
  assert.match(t.app.bodyEl.textContent, /正在连接 Relay（relay\.test）读取群组帖子/);
  gate.release();
  await until(() => t.app.view === 'select');
  assert.equal(t.app.s.manifest.items.length, 2);
});

test('a hand-off does not silently drop an unfinished job; a stale load cannot overwrite a newer state', async () => {
  const t = setup();
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [10, 20000], expect: sha1('x') });
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'select');
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job.state === 'done');
  assert.equal(t.app.s.job.unfinishedCount(), 1); // 保种者离线

  await t.app.open({ group: t.payload, fromHash: true });
  assert.match(t.app.bodyEl.textContent, /还有 1 项没有完成/);
  button(t.app.footEl, '保留当前任务').click();
  assert.equal(t.app.view, 'progress');
  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '放弃并打开新链接').click();
  await until(() => t.app.view === 'confirm' && /群组帖子秒存/.test(t.app.titleEl.textContent));
  assert.equal(t.app.s.job, null);

  // 加载中换成了普通链接：迟到的帖子不会写进新状态
  const gate = t.hold((req) => req.url.endsWith(`/posts/${PID}`));
  button(t.app.footEl, '继续').click();
  await until(() => gate.hit);
  await t.app.open({ text: `115://legacy/b.mkv|100|${'A'.repeat(40)}`, auto: true });
  assert.equal(t.app.view, 'select');
  gate.release();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(t.app.view, 'select');
  assert.equal(t.app.s.legacy, true);
  assert.equal(t.app.s.group, null);
  assert.equal(t.app.s.manifest.items[0].path, 'legacy/b.mkv');
  await new Promise((r) => setTimeout(r, 40));
});

test('P0-6 & P1-8: GET /posts handoff_expire_at propagates into ImportJob and _reset clears cached refs', async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const t = setup({ post: { handoff_expire_at: nowSec + 120, handoff_max_expire_at: nowSec + 3600 } });
  const rangeSha = sha1('r7_exp');
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: rangeSha });
  t.relay.addSeeder('A', rangeSha);

  await t.app.open({ group: t.payload, fromHash: true });
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'select');
  assert.equal(t.app.s.group.expireAt, nowSec + 120);
  assert.equal(t.app.s.group.maxExpireAt, nowSec + 3600);
  assert.ok(Array.isArray(t.app._treeVisible) && t.app._treeVisible.length > 0);

  // Starting import immediately refreshes near-expiry token before challenges
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job.state === 'done');
  assert.equal(t.app.s.job.stats.handoffRefreshes, 1);
  assert.equal(t.app._treeVisible, null);
  assert.equal(t.app.checkRefs, null);

  // Reset releases all progress & tree references for GC
  t.app._reset();
  assert.equal(t.app._treeVisible, null);
  assert.equal(t.app.checkRefs, null);
  assert.equal(t.app.progressEntries, null);
  assert.equal(t.app.rowMap, null);
  assert.equal(t.app.progressListEl, null);
});

test('P0-R6 & P1-R7: first select view starts keep-alive timer, retries transient error past initial expiry, and startJob frees tree/manifest', async () => {
  globalThis.document = createDocument();
  let clockMs = 1_750_000_000_000;
  const T0 = Math.floor(clockMs / 1000);
  let nextTimerId = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    timers.set(id, { id, due: clockMs + Math.max(0, ms), fn });
    return id;
  };
  const fakeClearTimeout = (id) => {
    timers.delete(id);
  };
  const advanceTo = async (targetMs) => {
    for (;;) {
      let earliest = null;
      for (const entry of timers.values()) {
        if (entry.due <= targetMs && (!earliest || entry.due < earliest.due)) earliest = entry;
      }
      if (!earliest) {
        clockMs = Math.max(clockMs, targetMs);
        break;
      }
      timers.delete(earliest.id);
      clockMs = earliest.due;
      await earliest.fn();
    }
  };

  const fake = new Fake115();
  const relay = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs,
    post: {
      seq: 12, online_seeders: 2, ...sealPost(),
      handoff_expire_at: T0 + 1800, handoff_max_expire_at: T0 + 86400,
    },
  });
  relay.tokenExpireAt = T0 + 1800;
  let refreshAttempts = 0;
  const origHandle = relay.handle.bind(relay);
  relay.handle = async (req) => {
    if (req.url.endsWith('/handoff-refresh')) {
      refreshAttempts++;
      if (refreshAttempts === 1) return { status: 502, body: JSON.stringify({ error: 'bad_gateway' }) };
    }
    return origHandle(req);
  };
  const rangeSha = sha1('r6_select_keepalive');
  fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: rangeSha });
  relay.addSeeder('A', rangeSha);

  const { request } = router(fake, relay);
  const settings = { intervalMs: 0 };
  const app = new App({
    request,
    settings: { get: (k, d) => (k in settings ? settings[k] : d), set: (k, v) => { settings[k] = v; } },
    getCurrentCid: () => '0',
    api: new Api115({ request, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    now: () => clockMs,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    sleep: async () => {},
  });
  app.mount();
  const payload = encodeHandoff({ relay: BASE, groupId: GID, postId: PID, token: TOKEN, encKey: ENC_KEY, macKey: MAC_KEY });

  await app.open({ group: payload, fromHash: true });
  button(app.footEl, '继续').click();
  await until(() => app.view === 'select');

  // First open from group view MUST have scheduled the select keep-alive timer
  assert.notEqual(app._selectRefreshTimer, null);
  assert.equal(timers.size, 1);

  // Advance to 25m: first refresh hits transient 502, schedules 60s bounded retry
  await advanceTo((T0 + 1500) * 1000);
  assert.equal(refreshAttempts, 1);
  assert.equal(relay.refreshes.length, 0);
  assert.notEqual(app._selectRefreshTimer, null);

  // Advance 60s: retry succeeds and extends strict tokenExpireAt beyond T0+1800
  await advanceTo((T0 + 1560) * 1000);
  assert.equal(refreshAttempts, 2);
  assert.equal(relay.refreshes.length, 1);
  assert.equal(app.s.group.handoffToken, relay.refreshes[0].token);
  assert.ok(relay.tokenExpireAt > T0 + 1800);

  // Advance past original T0+1800 expiry while still on select page, then start import
  await advanceTo((T0 + 2000) * 1000);
  button(app.footEl, '开始导入').click();
  // P1-R7: entering progress view releases tree, selection, expanded, and manifest references
  assert.equal(app.view, 'progress');
  assert.equal(app.s.tree, null);
  assert.equal(app.s.selection, null);
  assert.equal(app.s.manifest, null);
  assert.equal(app.s.expanded.size, 0);
  assert.equal(app._selectRefreshTimer, null);

  await until(() => app.s.job.state === 'done');
  assert.equal(app.s.job.counts().success, 2);
  assert.equal(relay.challenges.length, 1);
  app._reset();
});

test('logged-out #dc115g= handoff stays non-blocking without leaking secrets, resumes after login reload, and clears on cancel', async () => {
  const clock = 1_700_000_000_000;
  const t = setup({ loggedIn: false, now: () => clock });
  await t.app.open({ group: t.payload, fromHash: true });
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.equal(t.relay.calls.length, 0);
  assert.match(t.app.noticeEl.textContent, /来自 relay\.test 的群组帖子/);
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(TOKEN.slice(0, 12)));
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(Buffer.from(ENC_KEY).toString('base64url').slice(0, 12)));
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(Buffer.from(MAC_KEY).toString('base64url').slice(0, 12)));
  assert.equal(t.settings.pendingHandoff.kind, 'group');
  assert.equal(t.settings.pendingHandoff.value, t.payload);

  // 取消会清除暂存并丢弃内存中的交接状态
  button(t.app.noticeFootEl, '取消').click();
  assert.equal(t.app.noticeEl.hidden, true);
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.app.s.group, null);

  // 重新收到群组交接并登录后刷新：自动恢复到 Relay 确认弹窗并完成导入
  await t.app.open({ group: t.payload, fromHash: true });
  assert.ok(t.settings.pendingHandoff);
  t.fake.loggedIn = true;
  const settingsApi = {
    get: (k, d) => (k in t.settings ? t.settings[k] : d),
    set: (k, v) => {
      if (v === null || v === undefined) delete t.settings[k];
      else t.settings[k] = v;
    },
  };
  const reloaded = new App({
    request: t.request,
    settings: settingsApi,
    getCurrentCid: () => '0',
    api: new Api115({ request: t.request, eccFactory: IDENTITY_ECC }),
    now: () => clock + 5000,
  });
  reloaded.mount();
  await reloaded.resumePendingHandoff();
  assert.equal(reloaded.overlay.hidden, false);
  assert.equal(reloaded.view, 'confirm');
  assert.match(reloaded.bodyEl.textContent, /来自群组网页的单帖秒存，将连接 Relay：relay\.test/);
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.relay.calls.length, 0);

  button(reloaded.footEl, '继续').click();
  await until(() => reloaded.view === 'select');
  button(reloaded.footEl, '开始导入').click();
  await until(() => reloaded.s.job && reloaded.s.job.state === 'done');
  assert.equal(reloaded.s.job.files[0].status, 'success');
  await new Promise((r) => setTimeout(r, 40));
});

test('logged-in portal page holds #dc115g= handoff without leaking secrets and resumes after entering wangpan', async () => {
  const clock = 1_700_000_000_000;
  let portal = true;
  const t = setup({ loggedIn: true, now: () => clock, isPortalPage: () => portal });
  await t.app.open({ group: t.payload, fromHash: true });
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.match(t.app.noticeEl.textContent, /请先进入 115 网盘页面/);
  assert.match(t.app.noticeEl.textContent, /来自 relay\.test 的群组帖子/);
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(TOKEN.slice(0, 12)));
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(Buffer.from(ENC_KEY).toString('base64url').slice(0, 12)));
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(Buffer.from(MAC_KEY).toString('base64url').slice(0, 12)));
  assert.equal(t.settings.pendingHandoff.kind, 'group');
  assert.equal(t.relay.calls.length, 0);

  portal = false;
  const settingsApi = {
    get: (k, d) => (k in t.settings ? t.settings[k] : d),
    set: (k, v) => {
      if (v === null || v === undefined) delete t.settings[k];
      else t.settings[k] = v;
    },
  };
  const reloaded = new App({
    request: t.request,
    settings: settingsApi,
    getCurrentCid: () => '0',
    api: new Api115({ request: t.request, eccFactory: IDENTITY_ECC }),
    now: () => clock + 3000,
    isPortalPage: () => false,
    cidPollMs: 0,
  });
  reloaded.mount();
  await reloaded.resumePendingHandoff();
  assert.equal(reloaded.overlay.hidden, false);
  assert.equal(reloaded.view, 'confirm');
  assert.match(reloaded.bodyEl.textContent, /来自群组网页的单帖秒存，将连接 Relay：relay\.test/);
  assert.equal(t.settings.pendingHandoff, undefined);
});

test('Scheme B: picker browsing keeps group handoff refresh alive, avoids duplicate in-flight refresh, hands off to ImportJob, and respects permanent stop', async () => {
  globalThis.document = createDocument();
  let clockMs = 1_750_000_000_000;
  const T0 = Math.floor(clockMs / 1000);
  let nextTimerId = 1;
  const timers = new Map();
  const fakeSetTimeout = (fn, ms) => {
    const id = nextTimerId++;
    timers.set(id, { id, due: clockMs + Math.max(0, ms), fn });
    return id;
  };
  const fakeClearTimeout = (id) => { timers.delete(id); };
  const advanceTo = async (targetMs) => {
    for (;;) {
      let earliest = null;
      for (const entry of timers.values()) {
        if (entry.due <= targetMs && (!earliest || entry.due < earliest.due)) earliest = entry;
      }
      if (!earliest) {
        clockMs = Math.max(clockMs, targetMs);
        break;
      }
      timers.delete(earliest.id);
      clockMs = earliest.due;
      await earliest.fn();
    }
  };

  const fake = new Fake115();
  const dirA = fake.addDir('0', 'PickerTarget');
  const relay = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs,
    post: {
      seq: 12, online_seeders: 2, ...sealPost(),
      handoff_expire_at: T0 + 1800, handoff_max_expire_at: T0 + 86400,
    },
  });
  relay.tokenExpireAt = T0 + 1800;
  const rangeSha = sha1('scheme_b_picker');
  fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: rangeSha });
  relay.addSeeder('A', rangeSha);

  let holdRefresh = null;
  const origHandle = relay.handle.bind(relay);
  relay.handle = async (req) => {
    if (req.url.endsWith('/handoff-refresh') && holdRefresh) {
      await holdRefresh.promise;
    }
    return origHandle(req);
  };

  const { request } = router(fake, relay);
  const settings = { intervalMs: 0 };
  const app = new App({
    request,
    settings: { get: (k, d) => (k in settings ? settings[k] : d), set: (k, v) => { settings[k] = v; } },
    getCurrentCid: () => '0',
    api: new Api115({ request, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    now: () => clockMs,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    sleep: async () => {},
    cidPollMs: 0,
  });
  app.mount();
  const payload = encodeHandoff({ relay: BASE, groupId: GID, postId: PID, token: TOKEN, encKey: ENC_KEY, macKey: MAC_KEY });

  await app.open({ group: payload, fromHash: true });
  button(app.footEl, '继续').click();
  await until(() => app.view === 'select');

  // 进入 picker 并停留超过原 25m 刷新点与 30m 过期点：_pickerGen 不打断保活，自动续期成功
  button(app.bodyEl, '选择目录').click();
  await until(() => app.view === 'picker' && !app.s.pickerLoading);
  await advanceTo((T0 + 1500) * 1000);
  assert.equal(relay.refreshes.length, 1);
  const tokenAfterFirst = relay.refreshes[0].token;
  assert.equal(app.s.group.handoffToken, tokenAfterFirst);

  // 第二个刷新点卡在途：往返 picker 不触发重复续期，点「开始导入」后 ImportJob 复用并接管新令牌
  let releaseRefresh;
  holdRefresh = { promise: new Promise((r) => { releaseRefresh = r; }) };
  const nextDue = [...timers.values()][0].due;
  const inflightAdvance = advanceTo(nextDue);
  await until(() => app.s.group.selectRefreshInFlight !== null);
  // 从 picker 选定目录返回 select：不能发出第二个并发续期
  findAll(app.bodyEl, (n) => n.className === 'picker-row')[0].click();
  await until(() => !app.s.pickerLoading);
  button(app.footEl, '保存到此目录').click();
  assert.equal(app.view, 'select');
  assert.equal(timers.size, 0); // 有在途续期时不重复安排定时器

  // 在途期间启动 ImportJob：放行续期后，最新令牌同步进 ImportJob 并成功完成导入
  button(app.footEl, '开始导入').click();
  assert.equal(app.view, 'progress');
  assert.equal(app.s.job._refreshPromise, app.s.group.selectRefreshInFlight);
  holdRefresh = null;
  releaseRefresh();
  await inflightAdvance;
  await until(() => app.s.job.state === 'done');
  assert.equal(relay.refreshes.length, 2);
  assert.equal(app.s.job.counts().success, 2);
  assert.ok(fake.findPath('PickerTarget/S01/E01.mkv'));
  assert.ok(fake.findPath(`PickerTarget/S01/${EVIL}.mkv`));
  assert.equal(dirA, app.s.targetCid);
  app._reset();

  // 404 不支持续期后置为停止，从 picker 返回 select 不复活定时器
  timers.clear();
  const T404 = Math.floor(clockMs / 1000);
  let notFoundCalls = 0;
  const relay404 = new FakeGroupRelay({
    base: BASE, groupId: GID, postId: PID, token: TOKEN, macKey: MAC_KEY, now: () => clockMs,
    post: { seq: 12, online_seeders: 2, ...sealPost(), handoff_expire_at: T404 + 1800, handoff_max_expire_at: T404 + 86400 },
  });
  const orig404 = relay404.handle.bind(relay404);
  relay404.handle = async (req) => {
    if (req.url.endsWith('/handoff-refresh')) {
      notFoundCalls++;
      return { status: 404, body: JSON.stringify({ error: 'not_found' }) };
    }
    return orig404(req);
  };
  const r404 = router(fake, relay404);
  const app404 = new App({
    request: r404.request,
    settings: { get: (k, d) => (k in settings ? settings[k] : d), set: (k, v) => { settings[k] = v; } },
    getCurrentCid: () => '0',
    api: new Api115({ request: r404.request, eccFactory: IDENTITY_ECC, now: () => clockMs }),
    now: () => clockMs,
    setTimeout: fakeSetTimeout,
    clearTimeout: fakeClearTimeout,
    cidPollMs: 0,
  });
  app404.mount();
  await app404.open({ group: payload, fromHash: true });
  button(app404.footEl, '继续').click();
  await until(() => app404.view === 'select');
  await advanceTo((T404 + 1500) * 1000);
  assert.equal(notFoundCalls, 1);
  assert.equal(app404.s.group.selectRefreshStopped, true);
  assert.equal(timers.size, 0);
  button(app404.bodyEl, '选择目录').click();
  await until(() => app404.view === 'picker' && !app404.s.pickerLoading);
  button(app404.footEl, '返回').click();
  assert.equal(app404.view, 'select');
  assert.equal(timers.size, 0); // 不得复活已停止的续期定时器
  app404._reset();
});
