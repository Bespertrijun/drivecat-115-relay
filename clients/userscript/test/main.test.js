'use strict';
// 入口 boot()（@run-at document-start）：#dc115=… / #dc115g=… 在 DOM 就绪前就被取出并抹掉；界面在 DOMContentLoaded 后挂上，
// 来自地址栏的链接 / 群组交接先确认 Relay 再发请求；hashchange 继续生效；beforeunload 已挂上。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { createDocument, findAll, button } = require('./helpers/minidom');

const LINK = 'https://relay.example.com/s/aB3k9Xm2Qp7Z#k=AAECAwQFBgcICQoLDA0ODw';
const GROUP = require(path.resolve(__dirname, '..', '..', '..', 'testdata', 'group_vectors.json')).handoff[0];
const GLOBALS = [
  'document', 'window', 'location', 'history', 'GM_xmlhttpRequest', 'GM_getValue', 'GM_setValue', 'GM_deleteValue',
];

function fakeBrowser({ hash, readyState, loggedIn = true, store = {} }) {
  const doc = createDocument();
  const docListeners = {};
  doc.readyState = readyState;
  doc.visibilityState = 'visible';
  doc.addEventListener = (type, fn) => { docListeners[type] = fn; };
  doc.querySelector = () => null;
  const winListeners = {};
  const win = { addEventListener: (type, fn) => { (winListeners[type] = winListeners[type] || []).push(fn); } };
  win.top = win;
  win.self = win;
  const loc = { hash, pathname: '/', search: '?cid=0', href: `https://115.com/?cid=0${hash}` };
  const replaced = [];
  const hist = {
    state: null,
    replaceState: (state, title, url) => {
      replaced.push(url);
      const at = url.indexOf('#');
      loc.hash = at < 0 ? '' : url.slice(at);
    },
  };
  const gm = [];
  const relayGm = [];
  const gmDetails = [];
  const gmOps = [];
  const state = { loggedIn };
  const gmXhr = (d) => {
    gm.push(d.url);
    gmDetails.push(d);
    if (d.url === 'https://proapi.115.com/app/uploadinfo') {
      if (state.loggedIn === 'error') {
        d.onerror({ error: 'network down' });
      } else if (state.loggedIn) {
        d.onload({ status: 200, responseText: JSON.stringify({ state: true, user_id: 1001, userkey: 'UKEY9' }) });
      } else {
        d.onload({ status: 200, responseText: JSON.stringify({ state: false, errno: 99, error: '请重新登录' }) });
      }
      return;
    }
    relayGm.push(d.url);
    d.onerror({ error: 'offline' });
  };
  Object.assign(globalThis, {
    document: doc,
    window: win,
    location: loc,
    history: hist,
    GM_xmlhttpRequest: gmXhr,
    GM_getValue: (k, d) => (k in store ? store[k] : d),
    GM_setValue: (k, v) => { store[k] = v; gmOps.push(['set', k, v]); },
    GM_deleteValue: (k) => { delete store[k]; gmOps.push(['delete', k]); },
  });
  return { doc, docListeners, winListeners, loc, replaced, gm, relayGm, gmDetails, gmOps, store, state, win };
}

function boot() {
  delete require.cache[require.resolve('../src/main')];
  require('../src/main').boot();
}

test.afterEach(() => {
  for (const k of GLOBALS) delete globalThis[k];
});

test('document-start: key is scrubbed from the URL before the DOM exists; UI mounts on DOMContentLoaded', async () => {
  const b = fakeBrowser({ hash: `#dc115=${encodeURIComponent(LINK)}`, readyState: 'loading' });
  boot();
  // 115 自己的脚本还没运行，地址栏里已经没有密钥了；界面尚未挂载
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.loc.hash, '');
  assert.equal(b.doc.body.children.length, 0);
  assert.equal(typeof b.docListeners.DOMContentLoaded, 'function');
  assert.equal(b.winListeners.beforeunload.length, 1);

  b.docListeners.DOMContentLoaded();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(b.doc.body.children.length, 1);
  const dialog = () => findAll(b.doc.body, (n) => n.className === 'dialog')[0];
  assert.match(dialog().textContent, /来自网页的分享链接，将连接 Relay：relay\.example\.com，是否继续？/);
  assert.deepEqual(b.relayGm, []); // 确认之前没有任何 Relay 请求

  // 之后的 hashchange：同样先抹掉、再确认
  b.loc.hash = `#x=1&dc115=${encodeURIComponent(LINK.replace('relay.example.com', 'other.example'))}`;
  for (const fn of b.winListeners.hashchange) fn();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.replaced, ['/?cid=0', '/?cid=0#x=1']);
  assert.match(dialog().textContent, /将连接 Relay：other\.example/);
  assert.deepEqual(b.relayGm, []);

  button(dialog(), '继续').click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.relayGm, ['https://other.example/v1/shares/aB3k9Xm2Qp7Z/meta']);

  // 没有任务时 beforeunload 不拦
  const ev = { prevented: false, preventDefault() { this.prevented = true; } };
  b.winListeners.beforeunload[0](ev);
  assert.equal(ev.prevented, false);
});

test('hashchange before DOMContentLoaded is queued; DOM already parsed mounts immediately', async () => {
  const b = fakeBrowser({ hash: '', readyState: 'loading' });
  boot();
  assert.deepEqual(b.replaced, []);
  b.loc.hash = `#dc115=${encodeURIComponent(LINK)}`;
  for (const fn of b.winListeners.hashchange) fn();
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.doc.body.children.length, 0);
  b.docListeners.DOMContentLoaded();
  await new Promise((r) => setTimeout(r, 10));
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /relay\.example\.com/);
  for (const k of GLOBALS) delete globalThis[k];

  const c = fakeBrowser({ hash: '', readyState: 'interactive' });
  boot();
  assert.equal(c.doc.body.children.length, 1);
  assert.equal(c.docListeners.DOMContentLoaded, undefined);
  assert.equal(findAll(c.doc.body, (n) => n.className === 'overlay')[0].hidden, true); // 没有链接就不弹窗
  assert.equal(findAll(c.doc.body, (n) => n.className === 'notice')[0].hidden, true);
  assert.deepEqual(c.gm, []); // 普通访问 115 不主动发起任何请求
});

test('#dc115g= hand-off: scrubbed at document-start before anything else; relay confirmed before any request', async () => {
  const b = fakeBrowser({ hash: `#dc115g=${GROUP.encoded}`, readyState: 'loading' });
  let readsBeforeScrub = 0;
  // 抹掉之前不得有任何别的副作用：挂监听、读 window.top 等都在 replaceState 之后
  b.win.addEventListener = ((orig) => (type, fn) => {
    if (!b.replaced.length) readsBeforeScrub++;
    orig(type, fn);
  })(b.win.addEventListener);
  boot();
  assert.equal(readsBeforeScrub, 0);
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.loc.hash, '');
  assert.equal(b.doc.body.children.length, 0);
  assert.deepEqual(b.gm, []);

  b.docListeners.DOMContentLoaded();
  await new Promise((r) => setTimeout(r, 10));
  const dialog = () => findAll(b.doc.body, (n) => n.className === 'dialog')[0];
  assert.match(dialog().textContent, /来自群组网页的单帖秒存，将连接 Relay：relay\.example\.com，是否继续？/);
  assert.deepEqual(b.relayGm, []);
  button(dialog(), '继续').click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.relayGm, [`${GROUP.relay}/v1/groups/${GROUP.group_id}/posts/${GROUP.post_id}`]);
  const d = b.gmDetails.at(-1);
  assert.equal(d.method, 'GET');
  assert.equal(d.anonymous, true);
  assert.deepEqual(d.headers, { Accept: 'application/json', 'X-Handoff-Token': GROUP.handoff_token });
  assert.match(dialog().textContent, /读取群组帖子失败：无法连接 Relay/);
  // 帖子密钥从不出现在请求里
  const blob = JSON.stringify({ url: d.url, headers: d.headers, data: d.data });
  for (const hex of [GROUP.post_enc_key_hex, GROUP.post_mac_key_hex]) {
    assert.equal(blob.includes(hex), false);
    assert.equal(blob.includes(Buffer.from(hex, 'hex').toString('base64url')), false);
  }
});

test('#dc115= and #dc115g= in one hash: both scrubbed in a single replaceState, other fragments kept', async () => {
  const b = fakeBrowser({
    hash: `#a=1&dc115=${encodeURIComponent(LINK)}&dc115g=${GROUP.encoded}&dc115g=second&b=2`, readyState: 'interactive',
  });
  boot();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.replaced, ['/?cid=0#a=1&b=2']);
  // 两者同时出现时处理群组交接
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /来自群组网页的单帖秒存/);
  assert.deepEqual(b.relayGm, []);

  // 之后的 hashchange 同样先抹掉；坏载荷提示无效，不发 Relay 请求
  b.loc.hash = '#dc115g=not-a-valid-payload&c=3';
  for (const fn of b.winListeners.hashchange) fn();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.replaced, ['/?cid=0#a=1&b=2', '/?cid=0#c=3']);
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /群组交接链接无效或不完整/);
  assert.deepEqual(b.relayGm, []);
});

test('in a frame the hand-off is still scrubbed, but nothing is mounted', () => {
  const b = fakeBrowser({ hash: `#dc115g=${GROUP.encoded}`, readyState: 'interactive' });
  b.win.top = {};
  boot();
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.doc.body.children.length, 0);
  assert.deepEqual(b.gm, []);
});

test('takeHashHandoffs / takeDc115FromHash', () => {
  const { takeHashHandoffs, takeDc115FromHash } = require('../src/main');
  const calls = [];
  const hist = { state: { s: 1 }, replaceState: (...a) => calls.push(a) };
  const loc = (hash) => ({ hash, pathname: '/p', search: '?cid=1' });
  assert.deepEqual(takeHashHandoffs(loc(`#dc115g=${GROUP.encoded}`), hist), { link: null, group: GROUP.encoded });
  assert.deepEqual(calls, [[{ s: 1 }, '', '/p?cid=1']]);
  calls.length = 0;
  // 群组载荷原样返回（不做 URL 解码）；dc115= 链接照旧 URL 解码
  assert.deepEqual(takeHashHandoffs(loc(`#dc115=${encodeURIComponent(LINK)}&&dc115g=%41`), hist), { link: LINK, group: '%41' });
  assert.deepEqual(calls, [[{ s: 1 }, '', '/p?cid=1']]);
  calls.length = 0;
  assert.equal(takeHashHandoffs(loc('#dc115gx=1&x=dc115g='), hist), null);
  assert.equal(takeHashHandoffs(loc(''), hist), null);
  assert.deepEqual(calls, []);
  // 只取 dc115= 的旧接口不动 #dc115g=
  assert.equal(takeDc115FromHash(loc(`#dc115g=${GROUP.encoded}`), hist), null);
  assert.deepEqual(calls, []);
  assert.equal(takeDc115FromHash(loc(`#dc115=${encodeURIComponent(LINK)}&dc115=x&dc115g=y`), hist), LINK);
  assert.deepEqual(calls, [[{ s: 1 }, '', '/p?cid=1#dc115g=y']]);
});

test('logged-out #dc115= / #dc115g= scrubs at document-start, stores via GM_setValue, and resumes via GM_deleteValue on reload', async () => {
  const store = {};
  const b = fakeBrowser({ hash: `#dc115=${encodeURIComponent(LINK)}`, readyState: 'loading', loggedIn: false, store });
  boot();
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.loc.hash, '');
  assert.deepEqual(b.gm, []);

  b.docListeners.DOMContentLoaded();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(b.doc.body, (n) => n.className === 'overlay')[0].hidden, true);
  const notice = findAll(b.doc.body, (n) => n.className === 'notice')[0];
  assert.equal(notice.hidden, false);
  assert.match(notice.textContent, /来自 relay\.example\.com 的分享链接/);
  assert.equal(store.pendingHandoff.kind, 'link');
  assert.equal(store.pendingHandoff.value, LINK);
  assert.deepEqual(b.relayGm, []);
  for (const k of GLOBALS) delete globalThis[k];

  // 登录后页面刷新（hash 为空，store 保留暂存）
  const r1 = fakeBrowser({ hash: '', readyState: 'interactive', loggedIn: true, store });
  boot();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(r1.doc.body, (n) => n.className === 'overlay')[0].hidden, false);
  assert.equal(findAll(r1.doc.body, (n) => n.className === 'notice')[0].hidden, true);
  assert.match(findAll(r1.doc.body, (n) => n.className === 'dialog')[0].textContent, /将连接 Relay：relay\.example\.com/);
  assert.equal('pendingHandoff' in store, false);
  assert.ok(r1.gmOps.some(([op, key]) => op === 'delete' && key === 'pendingHandoff'));
  assert.deepEqual(r1.relayGm, []);
  for (const k of GLOBALS) delete globalThis[k];

  // 群组交接 + focus / visibilitychange 静默重检自动恢复
  const gStore = {};
  const g = fakeBrowser({ hash: `#dc115g=${GROUP.encoded}`, readyState: 'interactive', loggedIn: false, store: gStore });
  boot();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(g.doc.body, (n) => n.className === 'overlay')[0].hidden, true);
  assert.equal(findAll(g.doc.body, (n) => n.className === 'notice')[0].hidden, false);
  assert.equal(gStore.pendingHandoff.kind, 'group');

  // 页面不可见时 visibilitychange 不发请求
  g.state.loggedIn = true;
  g.doc.visibilityState = 'hidden';
  g.docListeners.visibilitychange();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(g.doc.body, (n) => n.className === 'overlay')[0].hidden, true);

  // 切回可见标签页并触发 focus：自动检测到登录并打开群组确认弹窗
  g.doc.visibilityState = 'visible';
  for (const fn of g.winListeners.focus) fn();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(g.doc.body, (n) => n.className === 'overlay')[0].hidden, false);
  assert.equal(findAll(g.doc.body, (n) => n.className === 'notice')[0].hidden, true);
  assert.match(findAll(g.doc.body, (n) => n.className === 'dialog')[0].textContent, /来自群组网页的单帖秒存/);
  assert.equal('pendingHandoff' in gStore, false);
  assert.deepEqual(g.relayGm, []);
});

test('isPortalPage / portalEntryUrl / detectCurrentCid detection across portal and wangpan routes', () => {
  const { isPortalPage, portalEntryUrl, detectCurrentCid } = require('../src/main');
  const docWith = (map) => ({ querySelector: (sel) => map[sel] || null });

  assert.equal(isPortalPage(docWith({}), { pathname: '/', search: '', href: 'https://115.com/' }), true);
  assert.equal(isPortalPage(docWith({}), { pathname: '/', search: '?goto=http%3A%2F%2F115.com%2F%3Fmode%3Dwangpan', href: 'https://115.com/?goto=http%3A%2F%2F115.com%2F%3Fmode%3Dwangpan' }), true);
  assert.equal(isPortalPage(docWith({}), { pathname: '/', search: '?mode=other', href: 'https://115.com/?mode=other' }), true);
  assert.equal(isPortalPage(docWith({ '#js-login_box': {} }), { pathname: '/other', search: '?cid=0', href: 'https://115.com/other?cid=0' }), true);
  // 隐藏残留的 #js-login_box 不误判为入口页
  assert.equal(isPortalPage(docWith({ '#js-login_box': { hidden: true } }), { pathname: '/storage/allfiles', search: '?cid=0', href: 'https://115.com/storage/allfiles?cid=0' }), false);
  assert.equal(isPortalPage(docWith({ '#js-login_box': { style: { display: 'none' } } }), { pathname: '/storage/allfiles', search: '?cid=0', href: 'https://115.com/storage/allfiles?cid=0' }), false);
  assert.equal(isPortalPage(docWith({}), { pathname: '/storage/allfiles', search: '?cid=0&mode=wangpan', href: 'https://115.com/storage/allfiles?cid=0&mode=wangpan' }), false);
  assert.equal(isPortalPage(docWith({}), { pathname: '/', search: '?cid=0&offset=0&mode=wangpan', href: 'https://115.com/?cid=0&offset=0&mode=wangpan' }), false);
  assert.equal(isPortalPage(docWith({ 'iframe[name="wangpan"], iframe#wangpan': {}, '#js-login_box': {} }), { pathname: '/', search: '', href: 'https://115.com/' }), false);

  // portalEntryUrl 严格校验 115.com、无端口/凭据、真实 mode=wangpan、白名单路径并强制 https 且去 hash
  const DEF = 'https://115.com/storage/allfiles?cid=0&mode=wangpan';
  const entry = (href) => portalEntryUrl(docWith({ '#js-login_box a[href*="mode=wangpan"]': { href } }));
  assert.equal(portalEntryUrl(docWith({})), DEF);
  assert.equal(entry('//115.com/storage/allfiles?cid=0&mode=wangpan'), DEF);
  assert.equal(entry('http://115.com/?cid=0&mode=wangpan#frag'), 'https://115.com/?cid=0&mode=wangpan');
  assert.equal(entry('https://evil.example/?mode=wangpan'), DEF);
  assert.equal(entry('https://115.com:8443/storage/allfiles?mode=wangpan'), DEF);
  assert.equal(entry('https://user:pw@115.com/storage/allfiles?mode=wangpan'), DEF);
  assert.equal(entry('https://115.com/other?mode=wangpan'), DEF);
  assert.equal(entry('https://115.com/?goto=mode%3Dwangpan'), DEF);

  // detectCurrentCid 区分显式根目录 0 与无法读取（null）
  assert.equal(detectCurrentCid(docWith({}), { href: 'https://115.com/storage/allfiles?cid=0&mode=wangpan' }), '0');
  assert.equal(detectCurrentCid(docWith({}), { href: 'https://115.com/storage/allfiles?cid=98765' }), '98765');
  assert.equal(detectCurrentCid(docWith({}), { href: 'https://115.com/storage/allfiles' }), null);
  assert.equal(detectCurrentCid(docWith({ 'iframe[name="wangpan"], iframe#wangpan': { contentWindow: null } }), { href: 'https://115.com/' }), null);
});

test('logged-in portal page holds handoff in non-blocking notice, enters wangpan, and popstate syncs cid', async () => {
  const store = {};
  const b = fakeBrowser({ hash: `#dc115=${encodeURIComponent(LINK)}`, readyState: 'interactive', loggedIn: true, store });
  b.loc.pathname = '/';
  b.loc.search = '';
  b.loc.href = `https://115.com/#dc115=${encodeURIComponent(LINK)}`;
  b.doc.querySelector = (sel) => {
    if (sel === '#js-login_box') return {};
    if (sel === '#js-login_box a[href*="mode=wangpan"]') return { href: '//115.com/storage/allfiles?cid=0&mode=wangpan' };
    return null;
  };
  boot();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(b.doc.body, (n) => n.className === 'overlay')[0].hidden, true);
  const notice = findAll(b.doc.body, (n) => n.className === 'notice')[0];
  assert.equal(notice.hidden, false);
  assert.match(notice.textContent, /请先进入 115 网盘页面/);
  assert.equal(store.pendingHandoff.kind, 'link');
  assert.deepEqual(b.relayGm, []);

  // 点击「进入115生活」跳转到网盘入口页
  button(notice, '进入115生活').click();
  assert.equal(b.loc.href, 'https://115.com/storage/allfiles?cid=0&mode=wangpan');
  for (const k of GLOBALS) delete globalThis[k];

  // 进入网盘页面后重启脚本：消费暂存并打开确认弹窗，随后 popstate 可同步目标 cid
  const w = fakeBrowser({ hash: '', readyState: 'interactive', loggedIn: true, store });
  w.loc.pathname = '/storage/allfiles';
  w.loc.search = '?cid=0&mode=wangpan';
  w.loc.href = 'https://115.com/storage/allfiles?cid=0&mode=wangpan';
  boot();
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(findAll(w.doc.body, (n) => n.className === 'overlay')[0].hidden, false);
  assert.equal(findAll(w.doc.body, (n) => n.className === 'notice')[0].hidden, true);
  assert.equal('pendingHandoff' in store, false);
  assert.ok(w.winListeners.popstate && w.winListeners.popstate.length === 1);
  // 切到旧格式选择视图验证 popstate 同步 cid
  w.loc.hash = `#dc115=${encodeURIComponent(`115://a/b.mkv|10|${'a'.repeat(40)}`)}`;
  for (const fn of w.winListeners.hashchange) fn();
  await new Promise((r) => setTimeout(r, 10));
  const cidInput = findAll(w.doc.body, (n) => n.tagName === 'INPUT' && n.attrs.inputmode === 'numeric')[0];
  assert.equal(cidInput.value, '0');
  w.loc.search = '?cid=12345&mode=wangpan';
  w.loc.href = 'https://115.com/storage/allfiles?cid=12345&mode=wangpan';
  for (const fn of w.winListeners.popstate) fn();
  assert.equal(cidInput.value, '12345');
  // 结束测试前关闭浮窗，避免残留轮询定时器
  button(w.doc.body, '×').click();
});
