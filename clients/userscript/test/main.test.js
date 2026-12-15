'use strict';
// 入口 boot()（@run-at document-start）：#dc115=… / #dc115g=… 在 DOM 就绪前就被取出并抹掉；界面在 DOMContentLoaded 后挂上，
// 来自地址栏的链接 / 群组交接先确认 Relay 再发请求；hashchange 继续生效；beforeunload 已挂上。
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');

const { createDocument, findAll, button } = require('./helpers/minidom');

const LINK = 'https://relay.example.com/s/aB3k9Xm2Qp7Z#k=AAECAwQFBgcICQoLDA0ODw';
const GROUP = require(path.resolve(__dirname, '..', '..', '..', 'testdata', 'group_vectors.json')).handoff[0];
const GLOBALS = ['document', 'window', 'location', 'history', 'GM_xmlhttpRequest'];

function fakeBrowser({ hash, readyState }) {
  const doc = createDocument();
  const docListeners = {};
  doc.readyState = readyState;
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
  const gmDetails = [];
  const gmXhr = (d) => {
    gm.push(d.url);
    gmDetails.push(d);
    d.onerror({ error: 'offline' });
  };
  Object.assign(globalThis, { document: doc, window: win, location: loc, history: hist, GM_xmlhttpRequest: gmXhr });
  return { doc, docListeners, winListeners, loc, replaced, gm, gmDetails, win };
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
  assert.equal(b.doc.body.children.length, 1);
  const dialog = () => findAll(b.doc.body, (n) => n.className === 'dialog')[0];
  assert.match(dialog().textContent, /来自网页的分享链接，将连接 Relay：relay\.example\.com，是否继续？/);
  assert.deepEqual(b.gm, []); // 确认之前没有任何请求

  // 之后的 hashchange：同样先抹掉、再确认
  b.loc.hash = `#x=1&dc115=${encodeURIComponent(LINK.replace('relay.example.com', 'other.example'))}`;
  for (const fn of b.winListeners.hashchange) fn();
  assert.deepEqual(b.replaced, ['/?cid=0', '/?cid=0#x=1']);
  assert.match(dialog().textContent, /将连接 Relay：other\.example/);
  assert.deepEqual(b.gm, []);

  button(dialog(), '继续').click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.gm, ['https://other.example/v1/shares/aB3k9Xm2Qp7Z/meta']);

  // 没有任务时 beforeunload 不拦
  const ev = { prevented: false, preventDefault() { this.prevented = true; } };
  b.winListeners.beforeunload[0](ev);
  assert.equal(ev.prevented, false);
});

test('hashchange before DOMContentLoaded is queued; DOM already parsed mounts immediately', () => {
  const b = fakeBrowser({ hash: '', readyState: 'loading' });
  boot();
  assert.deepEqual(b.replaced, []);
  b.loc.hash = `#dc115=${encodeURIComponent(LINK)}`;
  for (const fn of b.winListeners.hashchange) fn();
  assert.deepEqual(b.replaced, ['/?cid=0']);
  assert.equal(b.doc.body.children.length, 0);
  b.docListeners.DOMContentLoaded();
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /relay\.example\.com/);
  for (const k of GLOBALS) delete globalThis[k];

  const c = fakeBrowser({ hash: '', readyState: 'interactive' });
  boot();
  assert.equal(c.doc.body.children.length, 1);
  assert.equal(c.docListeners.DOMContentLoaded, undefined);
  assert.equal(findAll(c.doc.body, (n) => n.className === 'overlay')[0].hidden, true); // 没有链接就不弹窗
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
  const dialog = () => findAll(b.doc.body, (n) => n.className === 'dialog')[0];
  assert.match(dialog().textContent, /来自群组网页的单帖秒存，将连接 Relay：relay\.example\.com，是否继续？/);
  assert.deepEqual(b.gm, []);
  button(dialog(), '继续').click();
  await new Promise((r) => setTimeout(r, 10));
  assert.deepEqual(b.gm, [`${GROUP.relay}/v1/groups/${GROUP.group_id}/posts/${GROUP.post_id}`]);
  const d = b.gmDetails[0];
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

test('#dc115= and #dc115g= in one hash: both scrubbed in a single replaceState, other fragments kept', () => {
  const b = fakeBrowser({
    hash: `#a=1&dc115=${encodeURIComponent(LINK)}&dc115g=${GROUP.encoded}&dc115g=second&b=2`, readyState: 'interactive',
  });
  boot();
  assert.deepEqual(b.replaced, ['/?cid=0#a=1&b=2']);
  // 两者同时出现时处理群组交接
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /来自群组网页的单帖秒存/);
  assert.deepEqual(b.gm, []);

  // 之后的 hashchange 同样先抹掉；坏载荷提示无效，不发请求
  b.loc.hash = '#dc115g=not-a-valid-payload&c=3';
  for (const fn of b.winListeners.hashchange) fn();
  assert.deepEqual(b.replaced, ['/?cid=0#a=1&b=2', '/?cid=0#c=3']);
  assert.match(findAll(b.doc.body, (n) => n.className === 'dialog')[0].textContent, /群组交接链接无效或不完整/);
  assert.deepEqual(b.gm, []);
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
