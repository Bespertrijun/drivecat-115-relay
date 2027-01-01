'use strict';
// 界面流程（极简 DOM）：#dc115 链接自动打开 → 解密清单 → 勾选 → 导入 → 进度；提取码；缺 Relay；设置。
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const nodeCrypto = require('node:crypto');

const { createDocument, findAll, button } = require('./helpers/minidom');
const { Fake115, FakeRelay, router, IDENTITY_ECC, sha1 } = require('./helpers/fakes');
const { Api115 } = require('../src/api115');
const { deriveKeys } = require('../src/dc115');
const { b64uEncode, b64Encode } = require('../src/bytes');
const { App } = require('../src/ui');

const RAW_K = Uint8Array.from({ length: 16 }, (_, i) => 200 - i);
const KEY = b64uEncode(RAW_K);
const SHARE_ID = 'Zz9yX8wV7uT6';
const BASE = 'https://relay.test';
const EVIL = '<img src=x onerror=alert(1)>.mkv';

function encryptManifest(encKey, manifest) {
  const gz = zlib.gzipSync(Buffer.from(JSON.stringify(manifest)));
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(encKey), nonce);
  c.setAAD(Buffer.from('dc115-manifest-v1'));
  return b64Encode(new Uint8Array(Buffer.concat([Buffer.from([1]), nonce, c.update(gz), c.final(), c.getAuthTag()])));
}

async function until(pred, ms = 3000) {
  const t0 = Date.now();
  while (!pred()) {
    if (Date.now() - t0 > ms) throw new Error('timeout waiting for UI');
    await new Promise((r) => setTimeout(r, 5));
  }
}

const items = [
  { id: '1', path: 'Show/E01.mkv', size: 1000, sha1: sha1('u1'), preid: '' },
  { id: '2', path: 'Show/E02.mkv', size: 9000000, sha1: sha1('u2'), preid: '' },
  { id: '3', path: EVIL, size: 5, sha1: sha1('u3'), preid: '' },
];

/** 包一层传输：hold(pred) 让下一个匹配的请求停住，直到返回的 release() 被调用。 */
function gated(request) {
  const gates = [];
  const wrapped = async (req) => {
    const i = gates.findIndex((g) => g.match(req));
    if (i >= 0) {
      const [g] = gates.splice(i, 1);
      g.hit = true;
      await g.promise;
    }
    return request(req);
  };
  const hold = (match) => {
    const g = { match, hit: false };
    g.promise = new Promise((r) => { g.release = r; });
    gates.push(g);
    return g;
  };
  return { wrapped, hold };
}

async function setup({
  pwd = '', relayInLink = true, store = {}, manifest: customManifest = null, cid = '0', loggedIn = true,
  now = () => Date.now(), isPortalPage = () => false, enterPortal = null, cidPollMs = 0,
  setTimeout: setTimer, clearTimeout: clearTimer, setInterval: setInt, clearInterval: clearInt,
  settingsApi = null,
} = {}) {
  globalThis.document = createDocument();
  const keys = await deriveKeys(RAW_K, pwd);
  const manifest = customManifest || { v: 1, title: '测试分享', created_at: 1, items, empty_dirs: [] };
  const fake = new Fake115();
  fake.loggedIn = loggedIn;
  const relay = new FakeRelay({
    base: BASE, shareId: SHARE_ID, authToken: keys.authToken, macKey: keys.macKey, now: () => Date.now(),
    encryptedManifest: encryptManifest(keys.encKey, manifest), hasPwd: !!pwd,
  });
  const { request: base, log } = router(fake, relay);
  const gate = gated(base);
  const request = gate.wrapped;
  const settings = { intervalMs: 0, ...store };
  let curCid = cid;
  const app = new App({
    request,
    settings: settingsApi || {
      get: (k, d) => (k in settings ? settings[k] : d),
      set: (k, v) => {
        if (v === null || v === undefined) delete settings[k];
        else settings[k] = v;
      },
    },
    getCurrentCid: () => curCid,
    api: new Api115({ request, eccFactory: IDENTITY_ECC }),
    now,
    setTimeout: setTimer,
    clearTimeout: clearTimer,
    setInterval: setInt,
    clearInterval: clearInt,
    isPortalPage,
    enterPortal,
    cidPollMs,
  });
  app.mount();
  const link = relayInLink ? `${BASE}/s/${SHARE_ID}#k=${KEY}` : `dc115://${SHARE_ID}#${KEY}`;
  return {
    app, fake, relay, keys, settings, link, root: app.host, log, hold: gate.hold, request,
    setCid: (next) => { curCid = next === null ? null : String(next); },
  };
}

const LEGACY = `115://legacy/b.mkv|100|${'A'.repeat(40)}`;

test.after(async () => {
  await new Promise((r) => setTimeout(r, 100)); // 让排队中的界面刷新先跑完
  delete globalThis.document;
});

test('ui source never uses HTML-string sinks', () => {
  const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'ui.js'), 'utf8');
  const code = src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/\/\/.*$/gm, '');
  assert.doesNotMatch(code, /innerHTML|outerHTML|insertAdjacentHTML|document\.write/);
});

test('hash link → select → import → progress (web link, no password)', async () => {
  const t = await setup();
  const rangeSha = sha1('range');
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: rangeSha });
  t.fake.behave(items[2].sha1, { mode: 'missing' });
  t.relay.always('2', { sha1: rangeSha });

  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  assert.equal(t.app.overlay.hidden, false);
  const body = t.app.bodyEl;
  assert.match(body.textContent, /测试分享/);
  assert.match(body.textContent, /relay\.test/);
  assert.match(body.textContent, /分享方在线/);
  // 不可信文件名原样作为文本出现
  assert.ok(findAll(body, (n) => n.className === 'name' && n.textContent === EVIL).length === 1);
  assert.match(t.app.summaryEl.textContent, /已选 3 个文件/);

  // 取消勾选 E01 再勾回来，验证三态
  const rows = findAll(body, (n) => n.className === 'row');
  const e01 = rows.find((r) => r.textContent.includes('E01.mkv'));
  const cb = findAll(e01, (n) => n.tagName === 'INPUT')[0];
  cb.checked = false;
  cb.dispatch('change');
  assert.match(t.app.summaryEl.textContent, /已选 2 个文件/);
  const showCb = findAll(rows.find((r) => r.textContent.startsWith('▾Show/')), (n) => n.tagName === 'INPUT')[0];
  assert.equal(showCb.indeterminate, true);
  showCb.checked = true;
  showCb.dispatch('change');
  assert.match(t.app.summaryEl.textContent, /已选 3 个文件/);

  button(t.app.footEl, '开始导入').click();
  assert.equal(t.app.view, 'progress');
  await until(() => t.app.s.job.state === 'done');
  await new Promise((r) => setTimeout(r, 40));
  const badges = findAll(t.app.bodyEl, (n) => n.className.startsWith('badge')).map((b) => b.textContent);
  assert.deepEqual(badges, ['成功', '成功', '115 无此文件']);
  assert.match(t.app.bodyEl.textContent, /已完成/);
  assert.equal(t.app.fab.textContent, '秒传导入');
  assert.throws(() => button(t.app.footEl, '重试失败项'));
  assert.ok(button(t.app.footEl, '新的导入'));
  assert.equal(t.relay.challenges.length, 1);
  assert.ok(t.fake.findPath('Show/E02.mkv'));
});

test('password flow: wrong password then right password', async () => {
  const t = await setup({ pwd: 'Ab1234' });
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'password');
  const input = () => findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT')[0];
  input().value = 'nope';
  button(t.app.footEl, '确定').click();
  await until(() => t.app.view === 'password' && /提取码错误/.test(t.app.bodyEl.textContent));
  // §2：全角空格是提取码的一部分，不会被去掉
  input().value = '　Ab1234';
  button(t.app.footEl, '确定').click();
  await until(() => t.app.view === 'password' && /提取码错误/.test(t.app.bodyEl.textContent));
  input().value = '  Ab1234 ';
  button(t.app.footEl, '确定').click();
  await until(() => t.app.view === 'select');
  assert.match(t.app.summaryEl.textContent, /已选 3 个文件/);
});

test('a manifest that fails §3.1 validation is refused with a readable error', async () => {
  // 解密成功但清单不合法：回到输入页并显示中文原因，不进入勾选 / 导入
  const conflict = { v: 1, title: '坏清单', created_at: 1, items: [...items, { ...items[0], id: '4', path: 'Show/E01.mkv/x.mkv' }] };
  const t = await setup({ manifest: conflict });
  await t.app.open({ text: t.link, auto: true });
  await until(() => t.app.view === 'input');
  assert.match(t.app.bodyEl.textContent, /清单不合法：路径冲突/);
  assert.equal(t.app.s.manifest, null);

  const nullPreid = { v: 1, title: '坏清单', created_at: 1, items: [{ ...items[0], preid: null }] };
  const t2 = await setup({ pwd: 'Ab1234', manifest: nullPreid });
  await t2.app.open({ text: t2.link, auto: true });
  assert.equal(t2.app.view, 'password');
  findAll(t2.app.bodyEl, (n) => n.tagName === 'INPUT')[0].value = 'Ab1234';
  button(t2.app.footEl, '确定').click();
  await until(() => t2.app.view === 'input');
  assert.match(t2.app.bodyEl.textContent, /清单不合法：items\[0\]\.preid/);
  assert.equal(t2.app.s.manifest, null);
});

test('dc115 link without relay asks for one; default relay from settings is used', async () => {
  const t = await setup({ relayInLink: false });
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'input');
  assert.match(t.app.bodyEl.textContent, /没有附带 Relay/);
  const relayInput = findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT')[0];
  relayInput.value = `${BASE}/`;
  relayInput.dispatch('input');
  button(t.app.footEl, '解析').click();
  await until(() => t.app.view === 'select');

  const t2 = await setup({ relayInLink: false, store: { relayUrl: BASE } });
  await t2.app.open({ text: t2.link, auto: true });
  assert.equal(t2.app.view, 'select');
});

test('bad links and settings validation', async () => {
  const t = await setup();
  await t.app.open({ text: `${BASE}/s/${SHARE_ID}`, auto: true });
  assert.equal(t.app.view, 'input');
  assert.match(t.app.bodyEl.textContent, /链接不完整/);

  t.app.open({ view: 'settings' });
  assert.equal(t.app.view, 'settings');
  const [relay, interval] = findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT');
  relay.value = 'https://relay.example.com/path';
  button(t.app.footEl, '保存').click();
  assert.match(t.app.bodyEl.textContent, /只能包含/);
  relay.value = 'https://Relay.Example.com:8443/';
  interval.value = '800';
  button(t.app.footEl, '保存').click();
  assert.equal(t.settings.relayUrl, 'https://relay.example.com:8443');
  assert.equal(t.settings.intervalMs, 800);
  assert.equal(t.app.view, 'input');
});

test('legacy lines go straight to selection without a relay', async () => {
  const t = await setup();
  await t.app.open({ text: `115://a/b.mkv|100|${'A'.repeat(40)}`, auto: true });
  assert.equal(t.app.view, 'select');
  assert.match(t.app.bodyEl.textContent, /旧格式/);
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job.state === 'done');
  assert.equal(t.app.s.job.files[0].status, 'success');
  assert.equal(t.relay.calls.length, 0);
  await new Promise((r) => setTimeout(r, 40));
});

test('#dc115= link from a web page: relay host is confirmed before any request', async () => {
  const t = await setup();
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.equal(t.app.view, 'confirm');
  assert.match(t.app.bodyEl.textContent, /来自网页的分享链接，将连接 Relay：relay\.test，是否继续？/);
  assert.equal(t.relay.calls.length, 0);
  assert.deepEqual(t.log.map((r) => r.url), ['https://proapi.115.com/app/uploadinfo']);
  button(t.app.footEl, '继续').click();
  await until(() => t.app.view === 'select');
  assert.ok(t.relay.calls.length > 0);

  // 取消：回到输入页，链接留在输入框里，不发任何请求
  const t2 = await setup();
  await t2.app.open({ text: t2.link, auto: true, fromHash: true });
  button(t2.app.footEl, '取消').click();
  assert.equal(t2.app.view, 'input');
  assert.equal(findAll(t2.app.bodyEl, (n) => n.tagName === 'TEXTAREA')[0].value, t2.link);
  assert.equal(t2.relay.calls.length, 0);
  // 关掉对话框再打开：确认被放弃，不会自动连接
  await t2.app.open({ text: t2.link, auto: true, fromHash: true });
  t2.app.close();
  await t2.app.open();
  assert.equal(t2.app.view, 'input');
  assert.equal(t2.relay.calls.length, 0);

  // 不会发请求的链接（旧格式）不需要确认
  const t3 = await setup();
  await t3.app.open({ text: LEGACY, auto: true, fromHash: true });
  assert.equal(t3.app.view, 'select');
  assert.equal(t3.relay.calls.length, 0);
  // dc115:// 没带 Relay 时用设置里的默认 Relay，同样先确认
  const t4 = await setup({ relayInLink: false, store: { relayUrl: 'https://my.relay:8443' } });
  await t4.app.open({ text: t4.link, auto: true, fromHash: true });
  assert.match(t4.app.bodyEl.textContent, /将连接 Relay：my\.relay:8443/);
  assert.equal(t4.relay.calls.length, 0);
});

test('a new link does not silently drop an unfinished job', async () => {
  const t = await setup();
  t.fake.behave(items[1].sha1, { mode: 'challenge', range: [4096, 8191], expect: sha1('x') });
  t.relay.always('2', { status: 503, error: 'share_offline' });
  await t.app.open({ text: t.link, auto: true });
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job.state === 'done');
  const job = t.app.s.job;
  assert.equal(job.unfinishedCount(), 1);

  await t.app.open({ text: LEGACY, auto: true, fromHash: true });
  assert.equal(t.app.view, 'confirm');
  assert.match(t.app.bodyEl.textContent, /还有 1 项没有完成/);
  button(t.app.footEl, '保留当前任务').click();
  assert.equal(t.app.view, 'progress');
  assert.equal(t.app.s.job, job);

  await t.app.open({ text: LEGACY, auto: true, fromHash: true });
  button(t.app.footEl, '放弃并打开新链接').click();
  await until(() => t.app.view === 'select');
  assert.equal(t.app.s.job, null);
  assert.equal(t.app.s.legacy, true);

  // 全部完成的任务直接替换
  const t2 = await setup();
  await t2.app.open({ text: LEGACY, auto: true });
  button(t2.app.footEl, '开始导入').click();
  await until(() => t2.app.s.job.state === 'done');
  await t2.app.open({ text: t2.link, auto: true });
  assert.equal(t2.app.view, 'select');
  assert.equal(t2.app.s.legacy, false);
  await new Promise((r) => setTimeout(r, 40));
});

test('a stale meta() / getShare() continuation cannot overwrite the newer link', async () => {
  const t = await setup();
  const meta = t.hold((req) => req.url.endsWith('/meta'));
  const first = t.app.open({ text: t.link, auto: true });
  await until(() => meta.hit);
  await t.app.open({ text: LEGACY, auto: true }); // 用户在等待中换了链接
  assert.equal(t.app.view, 'select');
  meta.release();
  await first;
  assert.equal(t.app.view, 'select');
  assert.equal(t.app.s.legacy, true);
  assert.equal(t.app.s.link, null);
  assert.equal(t.app.s.meta, null);

  const t2 = await setup();
  const share = t2.hold((req) => req.url.endsWith(`/v1/shares/${SHARE_ID}`));
  const second = t2.app.open({ text: t2.link, auto: true });
  await until(() => share.hit);
  await t2.app.open({ text: LEGACY, auto: true });
  share.release();
  await second;
  assert.equal(t2.app.s.legacy, true);
  assert.equal(t2.app.s.keys, null);
  assert.equal(t2.app.s.manifest.items[0].path, 'legacy/b.mkv');

  // 同一个状态里重新解析（关掉再打开、点“解析”）也会让上一次的结果作废
  const t3 = await setup();
  const meta3 = t3.hold((req) => req.url.endsWith('/meta'));
  const third = t3.app.open({ text: t3.link, auto: true });
  await until(() => meta3.hit);
  t3.app.s.inputText = LEGACY;
  await t3.app.parse();
  meta3.release();
  await third;
  assert.equal(t3.app.s.legacy, true);
  assert.equal(t3.app.s.meta, null);
});

test('import into a non-root cid only starts after the folder is confirmed to exist', async () => {
  const t = await setup({ cid: '999' });
  t.fake.missingCidListsRoot = true; // 115 对不存在的 cid 返回根目录
  await t.app.open({ text: t.link, auto: true });
  await until(() => /无法读取/.test(t.app.bodyEl.textContent));
  await t.app.startJob('999');
  assert.equal(t.app.s.job, null);
  assert.equal(t.app.view, 'select');
  assert.match(t.app.bodyEl.textContent, /无法确认目标目录 cid=999：目录 999 不存在/);

  // 换成真实存在的目录：直接点“开始导入”也会先确认，再开始
  const target = t.fake.addDir('0', 'Target');
  const cidInput = findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT' && n.attrs.inputmode === 'numeric')[0];
  cidInput.value = target;
  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job && t.app.s.job.state === 'done');
  assert.equal(t.app.s.job.targetCid, target);
  assert.ok(t.fake.findPath('Target/Show/E01.mkv'));
  await new Promise((r) => setTimeout(r, 40));
});

test('beforeunload warns only while a job is running', async () => {
  const t = await setup();
  const ev = () => ({ prevented: false, returnValue: undefined, preventDefault() { this.prevented = true; } });
  await t.app.open({ text: LEGACY, auto: true });
  const idle = ev();
  assert.equal(t.app.onBeforeUnload(idle), undefined);
  assert.equal(idle.prevented, false);
  const init = t.hold((req) => req.url.includes('initupload'));
  button(t.app.footEl, '开始导入').click();
  await until(() => init.hit);
  const busy = ev();
  assert.match(t.app.onBeforeUnload(busy), /任务正在进行/);
  assert.equal(busy.prevented, true);
  assert.ok(busy.returnValue);
  init.release();
  await until(() => t.app.s.job.state === 'done');
  const after = ev();
  t.app.onBeforeUnload(after);
  assert.equal(after.prevented, false);
  await new Promise((r) => setTimeout(r, 40));
});

test('deep tree renders without recursion limits', async () => {
  const deep = `${Array.from({ length: 31 }, (_, i) => `d${i}`).join('/')}/f.mkv`;
  const t = await setup({ manifest: { v: 1, title: '', created_at: 1, items: [{ ...items[0], path: deep }] } });
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  const rows = findAll(t.app.bodyEl, (n) => n.className === 'row');
  assert.equal(rows.length, 32); // 31 层目录 + 文件，全部展开
  assert.ok(rows.at(-1).textContent.includes('f.mkv'));
  assert.equal(rows.at(-1).attrs.style, `padding-left:${8 + 31 * 18}px`);
});

test('large manifest (5,005 files) virtualizes both select tree and progress list DOM', async () => {
  const bigItems = Array.from({ length: 5005 }, (_, i) => ({
    id: String(i + 1),
    path: `Dir${String(i % 10).padStart(2, '0')}/f_${i}.mkv`,
    size: 100,
    sha1: sha1(`big-${i}`),
    preid: '',
  }));
  const t = await setup({ manifest: { v: 1, title: '超大清单', created_at: 1, items: bigItems, empty_dirs: ['EmptyZ'] } });
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  // P2-3：普通分享解密后不再在 s.meta 保留 encrypted_manifest 密文
  assert.equal(t.app.s.meta.encrypted_manifest, undefined);
  assert.match(t.app.summaryEl.textContent, /已选 5005 个文件.*1 个空目录/);
  // 预览树 DOM 节点受虚拟滚动视口约束，不会挂载 5005 个节点
  const treeRows = findAll(t.app.treeEl, (n) => n.className === 'row');
  assert.ok(treeRows.length > 0 && treeRows.length < 100, `treeRows=${treeRows.length}`);
  // 滚动预览树后仍然只挂载一个视口切片
  t.app.treeEl.scrollTop = 26 * 2000;
  t.app.treeEl.dispatch('scroll');
  const treeRowsScrolled = findAll(t.app.treeEl, (n) => n.className === 'row');
  assert.ok(treeRowsScrolled.length > 0 && treeRowsScrolled.length < 100);

  // 点击开始导入后，进度列表也虚拟化（rowMap 和 .item DOM 均远小于 5005），且大清单与目录树已释放
  button(t.app.footEl, '开始导入').click();
  assert.equal(t.app.view, 'progress');
  assert.equal(t.app.s.tree, null);
  assert.equal(t.app.s.selection, null);
  assert.equal(t.app.s.manifest, null);
  assert.equal(t.app.s.meta.encrypted_manifest, undefined);
  const progRowsInitial = findAll(t.app.progressListEl, (n) => n.className === 'item');
  assert.ok(progRowsInitial.length > 0 && progRowsInitial.length < 100, `progRows=${progRowsInitial.length}`);
  assert.equal(t.app.rowMap.size, progRowsInitial.length);
  await until(() => t.app.s.job.state === 'done', 10000);
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(t.app.s.job.counts().success, 5005);
  assert.equal(t.app.s.job.dirsSuccessCount(), 1);
  // 滚动进度列表，确认后面的完成条目正常渲染
  t.app.progressListEl.scrollTop = 46 * 4000;
  t.app.progressListEl.dispatch('scroll');
  const progRowsScrolled = findAll(t.app.progressListEl, (n) => n.className === 'item');
  assert.ok(progRowsScrolled.length > 0 && progRowsScrolled.length < 100);
  assert.ok(progRowsScrolled.every((r) => findAll(r, (n) => n.className.startsWith('badge'))[0].textContent === '成功'));
});

test('logged-out #dc115= handoff keeps overlay hidden, shows non-blocking notice, and resumes after login', async () => {
  let clock = 1_700_000_000_000;
  const t = await setup({ loggedIn: false, now: () => clock });
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.equal(t.app.fab.textContent, '待登录后导入');
  assert.equal(t.relay.calls.length, 0);
  assert.deepEqual(t.log.map((r) => r.url), ['https://proapi.115.com/app/uploadinfo']);
  assert.match(t.app.noticeEl.textContent, /请先登录 115 网页版/);
  assert.match(t.app.noticeEl.textContent, /来自 relay\.test 的分享链接/);
  assert.doesNotMatch(t.app.noticeEl.textContent, new RegExp(KEY));
  assert.equal(t.settings.pendingHandoff.kind, 'link');
  assert.equal(t.settings.pendingHandoff.value, t.link);

  // 尚未登录时点击「我已登录，继续」：保持非阻塞提示并给出内联反馈
  button(t.app.noticeFootEl, '我已登录，继续').click();
  await until(() => /尚未检测到 115 登录/.test(t.app.noticeBodyEl.textContent));
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.equal(t.relay.calls.length, 0);

  // 登录后点击「我已登录，继续」：清除暂存、隐藏提示、打开 Relay 确认弹窗（此时仍不向 Relay 发请求）
  t.fake.loggedIn = true;
  button(t.app.noticeFootEl, '我已登录，继续').click();
  await until(() => t.app.overlay.hidden === false && t.app.view === 'confirm');
  assert.equal(t.app.noticeEl.hidden, true);
  assert.equal(t.app.fab.textContent, '秒传导入');
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.relay.calls.length, 0);
});

test('logged-out #dc115= survives page reload after login and is consumed once', async () => {
  let clock = 1_700_000_000_000;
  const t = await setup({ loggedIn: false, now: () => clock });
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.ok(t.settings.pendingHandoff);

  // 模拟 115 扫码登录成功后刷新页面：重建 App 并调用 resumePendingHandoff()
  t.fake.loggedIn = true;
  clock += 30_000;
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
    now: () => clock,
  });
  reloaded.mount();
  await reloaded.resumePendingHandoff();
  assert.equal(reloaded.overlay.hidden, false);
  assert.equal(reloaded.view, 'confirm');
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.relay.calls.length, 0);

  button(reloaded.footEl, '继续').click();
  await until(() => reloaded.view === 'select');
  button(reloaded.footEl, '开始导入').click();
  await until(() => reloaded.s.job && reloaded.s.job.state === 'done');

  // 已经被消费一次：再次 resumePendingHandoff() 不做任何事也不发请求
  const before = t.log.length;
  await reloaded.resumePendingHandoff();
  assert.equal(t.log.length, before);
  await new Promise((r) => setTimeout(r, 40));
});

test('expired or malformed pendingHandoff is wiped with zero requests', async () => {
  const { PENDING_HANDOFF_TTL_MS } = require('../src/ui');
  let clock = 1_700_000_000_000;
  const t = await setup({ loggedIn: true, now: () => clock });
  await t.app.open({ text: t.link, auto: true, fromHash: true }); // logged in: does not write pendingHandoff
  assert.equal(t.settings.pendingHandoff, undefined);

  // 过期记录
  t.settings.pendingHandoff = { v: 1, id: 'old1', kind: 'link', value: t.link, savedAt: clock - PENDING_HANDOFF_TTL_MS - 1 };
  const before = t.log.length;
  await t.app.resumePendingHandoff();
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.log.length, before);

  // 损坏记录
  t.settings.pendingHandoff = { v: 2, id: '', kind: 'bad', value: 123, savedAt: clock };
  await t.app.resumePendingHandoff();
  assert.equal(t.settings.pendingHandoff, undefined);
  assert.equal(t.log.length, before);
});

test('dismissLoginNotice and multi-tab id checks do not clobber newer handoff', async () => {
  const t = await setup({ loggedIn: false });
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  const oldId = t.settings.pendingHandoff.id;

  // 另一个标签页写入了新的 pendingHandoff
  t.settings.pendingHandoff = { v: 1, id: 'newer_tab_id', kind: 'link', value: t.link, savedAt: Date.now() };
  t.app.dismissLoginNotice();
  assert.equal(t.app.noticeEl.hidden, true);
  assert.equal(t.app.fab.textContent, '秒传导入');
  assert.equal(t.settings.pendingHandoff.id, 'newer_tab_id'); // 没有被旧标签页误删

  // 正常同标签页取消：删除匹配 id 的暂存
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.notEqual(t.settings.pendingHandoff.id, oldId);
  button(t.app.noticeFootEl, '取消').click();
  assert.equal(t.app.noticeEl.hidden, true);
  assert.equal(t.settings.pendingHandoff, undefined);

  // checkPendingLogin({ silent: true }) 在暂存已被另一标签页消费时自动关闭提示
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.equal(t.app.noticeEl.hidden, false);
  delete t.settings.pendingHandoff;
  await t.app.checkPendingLogin({ silent: true });
  assert.equal(t.app.noticeEl.hidden, true);
});

test('logged-out invalid link, uploadinfo error, manual FAB, standalone settings, and login-check race', async () => {
  // 1. 未登录时传入无效链接：显示非阻塞「无法打开链接」，不写入 pendingHandoff
  const t = await setup({ loggedIn: false });
  await t.app.open({ text: `${BASE}/s/${SHARE_ID}`, auto: true, fromHash: true });
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.match(t.app.noticeEl.textContent, /无法打开链接/);
  assert.match(t.app.noticeEl.textContent, /链接不完整/);
  assert.equal(t.settings.pendingHandoff, undefined);

  // 2. uploadinfo 网络/HTTP 错误：显示「无法确认 115 登录状态」，可「仍要打开」
  const tErr = await setup({ loggedIn: false });
  tErr.app.api.login = async () => { throw new (require('../src/api115').Api115Error)('network fail', { kind: 'network' }); };
  await tErr.app.open({ text: tErr.link, auto: true, fromHash: true });
  assert.equal(tErr.app.overlay.hidden, true);
  assert.match(tErr.app.noticeEl.textContent, /无法确认 115 登录状态/);
  assert.match(tErr.app.noticeEl.textContent, /network fail/);
  button(tErr.app.noticeFootEl, '仍要打开').click();
  assert.equal(tErr.app.overlay.hidden, false);
  assert.equal(tErr.app.view, 'confirm');
  assert.equal(tErr.settings.pendingHandoff, undefined);

  // 3. 未登录时点浮动按钮 open() + 打开独立设置返回后不覆盖登录页
  const tMan = await setup({ loggedIn: false });
  await tMan.app.open();
  assert.equal(tMan.app.overlay.hidden, true);
  assert.equal(tMan.app.noticeEl.hidden, false);
  assert.equal(tMan.app.fab.textContent, '秒传导入');
  assert.match(tMan.app.noticeEl.textContent, /请先登录 115 网页版/);

  tMan.app.open({ view: 'settings' });
  assert.equal(tMan.app.overlay.hidden, false);
  assert.equal(tMan.app.view, 'settings');
  button(tMan.app.footEl, '返回').click();
  assert.equal(tMan.app.overlay.hidden, true);
  assert.equal(tMan.app.noticeEl.hidden, false);

  tMan.fake.loggedIn = true;
  button(tMan.app.noticeFootEl, '我已登录').click();
  await until(() => tMan.app.overlay.hidden === false && tMan.app.view === 'input');
  assert.equal(tMan.app.noticeEl.hidden, true);

  // 4. 在途 uploadinfo 检查被第二次 open() / dismissLoginNotice() 作废
  const tRace = await setup({ loggedIn: true });
  const gate = tRace.hold((req) => req.url.includes('uploadinfo'));
  const first = tRace.app.open({ text: tRace.link, auto: true, fromHash: true });
  await until(() => gate.hit);
  tRace.fake.loggedIn = true;
  await tRace.app.open({ text: LEGACY, auto: true });
  assert.equal(tRace.app.view, 'select');
  gate.release();
  await first;
  assert.equal(tRace.app.view, 'select');
  assert.equal(tRace.app.s.legacy, true);
});

test('logged-in portal page holds handoff and manual FAB in non-blocking notice until entering wangpan', async () => {
  let portal = true;
  let entered = 0;
  const clock = 1_700_000_000_000;
  const t = await setup({
    loggedIn: true,
    now: () => clock,
    isPortalPage: () => portal,
    enterPortal: () => { entered++; },
  });
  await t.app.open({ text: t.link, auto: true, fromHash: true });
  assert.equal(t.app.overlay.hidden, true);
  assert.equal(t.app.noticeEl.hidden, false);
  assert.match(t.app.noticeEl.textContent, /请先进入 115 网盘页面/);
  assert.match(t.app.noticeEl.textContent, /来自 relay\.test 的分享链接/);
  assert.equal(t.settings.pendingHandoff.kind, 'link');
  assert.equal(t.relay.calls.length, 0);

  button(t.app.noticeFootEl, '进入115生活').click();
  assert.equal(entered, 1);

  // 进入网盘页面后刷新恢复：消费暂存并打开确认弹窗
  portal = false;
  const settingsApi = {
    get: (k, d) => (k in t.settings ? t.settings[k] : d),
    set: (k, v) => {
      if (v === null || v === undefined) delete t.settings[k];
      else t.settings[k] = v;
    },
  };
  const inside = new App({
    request: t.request,
    settings: settingsApi,
    getCurrentCid: () => '0',
    api: new Api115({ request: t.request, eccFactory: IDENTITY_ECC }),
    now: () => clock + 3000,
    isPortalPage: () => false,
    cidPollMs: 0,
  });
  inside.mount();
  await inside.resumePendingHandoff();
  assert.equal(inside.overlay.hidden, false);
  assert.equal(inside.view, 'confirm');
  assert.equal(t.settings.pendingHandoff, undefined);

  // 在入口页直接点击浮动按钮 open() 也保持非阻塞提示
  portal = true;
  const tMan = await setup({ loggedIn: true, isPortalPage: () => portal, enterPortal: () => { entered++; } });
  await tMan.app.open();
  assert.equal(tMan.app.overlay.hidden, true);
  assert.equal(tMan.app.noticeEl.hidden, false);
  assert.match(tMan.app.noticeEl.textContent, /请先进入 115 网盘页面/);
});

test('syncPageCid follows 115 web folder navigation, pauses after manual edit, and resumes via 当前目录', async () => {
  const t = await setup();
  const d1 = t.fake.addDir('0', 'Movies');
  const d2 = t.fake.addDir(d1, '4K');
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  const cidInput = () => findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT' && n.attrs.inputmode === 'numeric')[0];
  assert.equal(cidInput().value, '0');
  assert.match(t.app.bodyEl.textContent, /随网页目录同步/);

  // 用户在 115 网页里打开 Movies -> 自动同步
  t.setCid(d1);
  t.app.syncPageCid();
  await until(() => cidInput().value === d1 && /根目录\/Movies/.test(t.app.bodyEl.textContent));

  // 手动输入 cid 后停止随网页自动覆盖
  cidInput().value = '0';
  cidInput().dispatch('change');
  assert.match(t.app.bodyEl.textContent, /已手动选定/);
  t.setCid(d2);
  t.app.syncPageCid();
  assert.equal(cidInput().value, '0');

  // 点击「当前目录」重新同步并恢复跟随
  button(t.app.bodyEl, '当前目录').click();
  await until(() => cidInput().value === d2 && /根目录\/Movies\/4K/.test(t.app.bodyEl.textContent));
  assert.match(t.app.bodyEl.textContent, /随网页目录同步/);
});

test('built-in folder picker browses subfolders, handles errors/retry, jumps to web dir, and imports into chosen folder', async () => {
  const t = await setup({ cid: '0' });
  const dAlpha = t.fake.addDir('0', 'Alpha');
  const dBeta = t.fake.addDir('0', 'Beta');
  const dSub = t.fake.addDir(dAlpha, 'Season 1');
  t.fake.addFile(dAlpha, 'ignore.txt', 'f'.repeat(40), 10);
  await t.app.open({ text: t.link, auto: true });

  // 取消勾选 E02 以便验证从 picker 返回时勾选状态保持不变
  const rows = findAll(t.app.bodyEl, (n) => n.className === 'row');
  const e02Cb = findAll(rows.find((r) => r.textContent.includes('E02.mkv')), (n) => n.tagName === 'INPUT')[0];
  e02Cb.checked = false;
  e02Cb.dispatch('change');
  assert.match(t.app.summaryEl.textContent, /已选 2 个文件/);

  button(t.app.bodyEl, '选择目录').click();
  await until(() => t.app.view === 'picker' && findAll(t.app.bodyEl, (n) => n.className === 'picker-row').length === 2);
  const pickerRows = () => findAll(t.app.bodyEl, (n) => n.className === 'picker-row');
  assert.deepEqual(pickerRows().map((r) => r.textContent), ['Alpha', 'Beta']);

  // 进入 Alpha -> Season 1
  pickerRows()[0].click();
  await until(() => findAll(t.app.bodyEl, (n) => n.className === 'picker-row').length === 1 && pickerRows()[0].textContent === 'Season 1');
  pickerRows()[0].click();
  await until(() => /该目录下没有子文件夹/.test(t.app.bodyEl.textContent));
  const crumbs = () => findAll(t.app.bodyEl, (n) => n.className.split(' ').includes('crumb'));
  assert.deepEqual(crumbs().map((c) => c.textContent), ['根目录', 'Alpha', 'Season 1']);

  // 网页当前目录跳转
  t.setCid(dBeta);
  button(t.app.footEl, '网页当前目录').click();
  await until(() => crumbs().at(-1).textContent === 'Beta');

  // 回到 Alpha/Season 1 并点「保存到此目录」
  button(t.app.bodyEl, '根目录').click();
  await until(() => pickerRows().length === 2);
  pickerRows()[0].click();
  await until(() => pickerRows().length === 1 && pickerRows()[0].textContent === 'Season 1');
  pickerRows()[0].click();
  await until(() => crumbs().at(-1).textContent === 'Season 1');

  button(t.app.footEl, '保存到此目录').click();
  assert.equal(t.app.view, 'select');
  await until(() => /根目录\/Alpha\/Season 1/.test(t.app.bodyEl.textContent));
  assert.match(t.app.bodyEl.textContent, /已手动选定/);
  assert.match(t.app.summaryEl.textContent, /已选 2 个文件/);
  // 验证手动选定后网页切换目录不会覆盖目标目录
  t.setCid('0');
  t.app.syncPageCid();
  assert.equal(t.app.s.targetCid, dSub);

  button(t.app.footEl, '开始导入').click();
  await until(() => t.app.s.job && t.app.s.job.state === 'done');
  assert.ok(t.fake.findPath('Alpha/Season 1/Show/E01.mkv'));
  assert.equal(t.fake.findPath('Alpha/Season 1/Show/E02.mkv'), null);
  await new Promise((r) => setTimeout(r, 40));

  // picker 遇错时禁用「保存到此目录」并支持「重试」
  const tErr = await setup({ cid: '999' });
  tErr.fake.missingCidListsRoot = true;
  await tErr.app.open({ text: tErr.link, auto: true });
  button(tErr.app.bodyEl, '选择目录').click();
  await until(() => tErr.app.view === 'picker' && /目录 999 不存在/.test(tErr.app.bodyEl.textContent));
  assert.equal(button(tErr.app.footEl, '保存到此目录').disabled, true);
  tErr.setCid('0');
  button(tErr.app.footEl, '网页当前目录').click();
  await until(() => /该目录下没有子文件夹/.test(tErr.app.bodyEl.textContent));
  assert.equal(button(tErr.app.footEl, '保存到此目录').disabled, false);
});

test('P0-1: in-flight login check never clobbers a newly started ImportJob and is not preempted by FAB or focus', async () => {
  // 1. 新链接等待 uploadinfo 期间，用户在旧勾选页点「开始导入」：迟到的登录检查不得覆盖运行中的任务
  const t = await setup();
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  const loginGate = t.hold((req) => req.url.includes('uploadinfo'));
  const incoming = t.app.open({ text: LEGACY, auto: true, fromHash: true });
  await until(() => loginGate.hit);
  // 放慢 initupload 让任务停在 running
  const uploadGate = t.hold((req) => req.url.includes('initupload.php'));
  button(t.app.footEl, '开始导入').click();
  assert.equal(t.app.view, 'progress');
  const runningJob = t.app.s.job;
  assert.equal(runningJob.state, 'running');
  // 此时新链接的 uploadinfo 返回：必须保留运行中的任务，且 beforeunload 依然生效
  loginGate.release();
  await incoming;
  assert.equal(t.app.s.job, runningJob);
  assert.equal(t.app.view, 'progress');
  assert.equal(t.app.isBusy(), true);
  assert.match(t.app.bodyEl.textContent, /新收到的链接未打开/);
  uploadGate.release();
  await until(() => runningJob.state === 'done');
  await new Promise((r) => setTimeout(r, 40));

  // 2. 新链接等待 uploadinfo 期间，用户点无参 FAB 或切回窗口触发 checkPendingLogin：不得作废在途交接
  const t2 = await setup({ loggedIn: true });
  const gate2 = t2.hold((req) => req.url.includes('uploadinfo'));
  const pIncoming = t2.app.open({ text: t2.link, auto: true, fromHash: true });
  await until(() => gate2.hit);
  const pFab = t2.app.open();
  await t2.app.checkPendingLogin({ silent: true });
  gate2.release();
  await Promise.all([pIncoming, pFab]);
  assert.equal(t2.app.overlay.hidden, false);
  assert.equal(t2.app.view, 'confirm');
  assert.match(t2.app.bodyEl.textContent, /relay\.test/);
});

test('P0-2 & P0-3 & P0-4: picker return resyncs page cid, startJob aborts on target change, unreadable cid keeps target, and interval lifecycle is clean', async () => {
  const intervals = new Map();
  let nextInt = 1;
  const fakeSetInterval = (fn, ms) => { const id = nextInt++; intervals.set(id, { fn, ms }); return id; };
  const fakeClearInterval = (id) => { intervals.delete(id); };

  const t = await setup({ cid: '0', cidPollMs: 600, setInterval: fakeSetInterval, clearInterval: fakeClearInterval });
  const dA = t.fake.addDir('0', 'DirA');
  const dB = t.fake.addDir('0', 'DirB');
  t.setCid(dA);
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.s.targetCid, dA);
  assert.equal(intervals.size, 1);

  // P0-2：进入 picker 后轮询停止；期间网页从 A 切到 B；点「返回」立刻同步目标到 B
  button(t.app.bodyEl, '选择目录').click();
  await until(() => t.app.view === 'picker' && !t.app.s.pickerLoading);
  assert.equal(intervals.size, 0);
  t.setCid(dB);
  button(t.app.footEl, '返回').click();
  assert.equal(t.app.view, 'select');
  assert.equal(t.app.s.targetCid, dB);
  assert.equal(intervals.size, 1);
  await until(() => /根目录\/DirB/.test(t.app.bodyEl.textContent));

  // P0-4：网页暂时读不到 cid（null）时，轮询保留 dB 不覆盖为根目录 0；页面隐藏停轮询、可见恢复
  t.setCid(null);
  for (const { fn } of [...intervals.values()]) fn();
  assert.equal(t.app.s.targetCid, dB);
  assert.match(t.app.bodyEl.textContent, /暂未识别网页目录/);
  t.app.onPageHidden();
  assert.equal(intervals.size, 0);
  t.setCid(dA);
  t.app.onPageVisible();
  assert.equal(intervals.size, 1);
  assert.equal(t.app.s.targetCid, dA);

  // 手动编辑 cid 后停止主动轮询；点「当前目录」重新开启
  const cidInput = () => findAll(t.app.bodyEl, (n) => n.tagName === 'INPUT' && n.attrs.inputmode === 'numeric')[0];
  cidInput().value = dB;
  cidInput().dispatch('input');
  assert.equal(intervals.size, 0);
  button(t.app.bodyEl, '当前目录').click();
  assert.equal(intervals.size, 1);

  // P0-3：startJob(dB) 异步校验 folderPath(dB) 期间，用户改选 dA：dB 校验返回后绝不向 dB 启动导入
  t.app.s.verifiedCid = null;
  cidInput().value = dB;
  const verifyGate = t.hold((req) => req.url.includes(`cid=${dB}`) && req.url.includes('limit=1'));
  const startP = t.app.startJob(dB);
  await until(() => verifyGate.hit);
  assert.equal(t.app.s.starting, true);
  assert.equal(intervals.size, 0);
  cidInput().value = dA;
  cidInput().dispatch('input');
  verifyGate.release();
  await startP;
  assert.equal(t.app.s.job, null);
  assert.equal(t.app.view, 'select');
  t.app.close();
  assert.equal(intervals.size, 0);
});

test('P1-1 & P1-2 & P1-3 & P2: pendingHandoff safety, check_error in-memory, expiry timer, DOM cleanup, settings & picker edge cases', async () => {
  const { PENDING_HANDOFF_TTL_MS, PENDING_HANDOFF_MAX_CHARS } = require('../src/ui');

  // 1. check_error 不写 GM 存储；_forceOpenPending 在已过期或被他标签消费后拒绝打开
  let clock = 1_700_000_000_000;
  const timers = new Map();
  let tid = 1;
  const fakeSetTimeout = (fn, ms) => { const id = tid++; timers.set(id, { id, due: clock + Math.max(0, ms), fn }); return id; };
  const fakeClearTimeout = (id) => { timers.delete(id); };
  const t1 = await setup({ loggedIn: false, now: () => clock, setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout });
  t1.app.api.login = async () => { throw new (require('../src/api115').Api115Error)('net down', { kind: 'network' }); };
  await t1.app.open({ text: `${t1.link}\nextra trailing noise`, auto: true, fromHash: true });
  assert.equal(t1.settings.pendingHandoff, undefined); // check_error 不落盘
  assert.equal(t1.app.noticeEl.hidden, false);
  assert.equal(t1.app._pendingLogin.opts.text, t1.link); // 短链只保留首行
  // 超过 TTL 后点击「仍要打开」被拒绝且收起提示
  clock += PENDING_HANDOFF_TTL_MS + 1000;
  button(t1.app.noticeFootEl, '仍要打开').click();
  assert.equal(t1.app.overlay.hidden, true);
  assert.equal(t1.app.noticeEl.hidden, true);

  // 2. 页面存活期到期定时器自动清理 GM 记录并收起 notice；GM 写入失败不谎称已暂存
  clock = 1_700_000_000_000;
  timers.clear();
  const t2 = await setup({ loggedIn: false, now: () => clock, setTimeout: fakeSetTimeout, clearTimeout: fakeClearTimeout });
  await t2.app.open({ text: t2.link, auto: true, fromHash: true });
  assert.ok(t2.settings.pendingHandoff);
  assert.equal(timers.size, 1);
  // 触发到期定时器
  const [entry] = [...timers.values()];
  clock = entry.due;
  entry.fn();
  assert.equal(t2.settings.pendingHandoff, undefined);
  assert.equal(t2.app.noticeEl.hidden, true);

  // GM 写入失败降级提示
  const tFail = await setup({
    loggedIn: false,
    settingsApi: { get: () => undefined, set: () => false },
  });
  await tFail.app.open({ text: tFail.link, auto: true, fromHash: true });
  assert.equal(tFail.app.noticeEl.hidden, false);
  assert.match(tFail.app.noticeEl.textContent, /无法将.*写入油猴存储|写入失败/);

  // 超大旧格式输入不落盘，保留内存提示
  const bigLines = Array.from({ length: 1200 }, (_, i) => `115://folder/very_long_filename_${String(i).padStart(4, '0')}.mkv|100|${'a'.repeat(40)}`).join('\n');
  assert.ok(bigLines.length > PENDING_HANDOFF_MAX_CHARS);
  const tBig = await setup({ loggedIn: false });
  await tBig.app.open({ text: bigLines, auto: true, fromHash: true });
  assert.equal(tBig.settings.pendingHandoff, undefined);
  assert.match(tBig.app.noticeEl.textContent, /超过暂存上限/);

  // 3. _openIncomingChecked 成功后不误删另一标签写入的 pendingHandoff
  const tCross = await setup({ loggedIn: true });
  const otherGate = tCross.hold((req) => req.url.includes('uploadinfo'));
  const pCross = tCross.app.open({ text: tCross.link, auto: true, fromHash: true });
  await until(() => otherGate.hit);
  tCross.settings.pendingHandoff = { v: 1, id: 'tab_b_id', kind: 'link', value: tCross.link, savedAt: Date.now() };
  otherGate.release();
  await pCross;
  assert.equal(tCross.settings.pendingHandoff.id, 'tab_b_id');

  // 4. _holdForLogin 彻底清空隐藏 overlay 里的 bodyEl/footEl 旧 DOM
  const tGc = await setup({ loggedIn: true });
  await tGc.app.open({ text: tGc.link, auto: true });
  assert.ok(tGc.app.bodyEl.children.length > 0);
  tGc.fake.loggedIn = false;
  await tGc.app.open({ text: LEGACY, auto: true, fromHash: true });
  assert.equal(tGc.app.overlay.hidden, true);
  assert.equal(tGc.app.bodyEl.children.length, 0);
  assert.equal(tGc.app.footEl.children.length, 0);

  // 5. 未登录且无 _pendingLogin 时打开独立设置并返回：直接关窗，不弹出 input 视图；confirm 页隐藏设置按钮
  const tSet = await setup({ loggedIn: false });
  tSet.app.open({ view: 'settings' });
  assert.equal(tSet.app.overlay.hidden, false);
  assert.equal(tSet.app.view, 'settings');
  tSet.app.showSettings(); // 重复点设置不破坏 standalone 标记
  button(tSet.app.footEl, '返回').click();
  assert.equal(tSet.app.overlay.hidden, true);

  const tConf = await setup({ relayInLink: false, store: { relayUrl: 'https://relay.test' } });
  await tConf.app.open({ text: tConf.link, auto: true, fromHash: true });
  assert.equal(tConf.app.view, 'confirm');
  assert.equal(tConf.app.settingsBtn.hidden, true);
  // 确认期间另一标签篡改默认 Relay：点击「继续」仍只连接已确认的 relay.test
  tConf.settings.relayUrl = 'https://hijacked.example';
  button(tConf.app.footEl, '继续').click();
  await until(() => tConf.app.view === 'select');
  assert.equal(tConf.app.s.relay.base, 'https://relay.test');

  // 6. done 任务遇无效链接后点 FAB 不产生双浮层；picker 报错清旧面包屑且展示 truncated 提示
  const tDual = await setup({ loggedIn: true });
  await tDual.app.open({ text: LEGACY, auto: true });
  button(tDual.app.footEl, '开始导入').click();
  await until(() => tDual.app.s.job && tDual.app.s.job.state === 'done');
  tDual.fake.loggedIn = false;
  await tDual.app.open({ text: `${BASE}/s/${SHARE_ID}`, auto: true, fromHash: true });
  assert.equal(tDual.app.noticeEl.hidden, false);
  await tDual.app.open();
  assert.equal(tDual.app.overlay.hidden, false);
  assert.equal(tDual.app.noticeEl.hidden, true);

  const tPick = await setup({ cid: '0' });
  tPick.fake.missingCidListsRoot = true;
  const dA = tPick.fake.addDir('0', 'OldDir');
  await tPick.app.open({ text: tPick.link, auto: true });
  button(tPick.app.bodyEl, '选择目录').click();
  await until(() => tPick.app.view === 'picker' && !tPick.app.s.pickerLoading);
  findAll(tPick.app.bodyEl, (n) => n.className === 'picker-row')[0].click();
  await until(() => findAll(tPick.app.bodyEl, (n) => n.className.split(' ').includes('crumb')).some((c) => c.textContent === 'OldDir'));
  // 切到不存在的目录：不残留 OldDir 面包屑
  tPick.setCid('999');
  button(tPick.app.footEl, '网页当前目录').click();
  await until(() => /目录 999 不存在/.test(tPick.app.bodyEl.textContent));
  assert.doesNotMatch(tPick.app.bodyEl.textContent, /OldDir/);

  // listSubdirs 返回 truncated: true 时展示截断提示
  tPick.app.api.listSubdirs = async () => ({ cid: dA, path: [{ cid: dA, name: 'OldDir' }], dirs: [], truncated: true, unsafeCidCount: 1 });
  await tPick.app.loadFolderPicker(dA);
  assert.match(tPick.app.bodyEl.textContent, /超过 10000 个/);
  assert.match(tPick.app.bodyEl.textContent, /精度异常/);
});

test('large manifest (5,005 files) preserves selection and virtualizes DOM across folder picker round-trip', async () => {
  const bigItems = Array.from({ length: 5005 }, (_, i) => ({
    id: String(i + 1),
    path: `Dir${String(i % 10).padStart(2, '0')}/f_${i}.mkv`,
    size: 100,
    sha1: sha1(`big-pick-${i}`),
    preid: '',
  }));
  const t = await setup({ manifest: { v: 1, title: '超大清单选目录', created_at: 1, items: bigItems, empty_dirs: [] } });
  const dst = t.fake.addDir('0', 'Target5k');
  await t.app.open({ text: t.link, auto: true });
  assert.equal(t.app.view, 'select');
  // 取消勾选第一个目录
  const firstCb = findAll(t.app.treeEl, (n) => n.tagName === 'INPUT')[0];
  firstCb.checked = false;
  firstCb.dispatch('change');
  const expectedSummary = t.app.summaryEl.textContent;
  assert.doesNotMatch(expectedSummary, /已选 5005 个文件/);

  // 往返目录选择器选中 Target5k
  button(t.app.bodyEl, '选择目录').click();
  await until(() => t.app.view === 'picker' && !t.app.s.pickerLoading);
  findAll(t.app.bodyEl, (n) => n.className === 'picker-row')[0].click();
  await until(() => !t.app.s.pickerLoading && t.app.s.pickerCid === dst);
  button(t.app.footEl, '保存到此目录').click();
  assert.equal(t.app.view, 'select');
  assert.equal(t.app.s.targetCid, dst);
  assert.equal(t.app.summaryEl.textContent, expectedSummary);
  const rows = findAll(t.app.treeEl, (n) => n.className === 'row');
  assert.ok(rows.length > 0 && rows.length < 100, `rows=${rows.length}`);
});
