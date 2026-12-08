'use strict';
// 入口 boot()（@run-at document-start）：#dc115=… 在 DOM 就绪前就被取出并抹掉；界面在 DOMContentLoaded 后挂上，
// 来自地址栏的链接先确认 Relay 再发请求；hashchange 继续生效；beforeunload 已挂上。
const test = require('node:test');
const assert = require('node:assert/strict');

const { createDocument, findAll, button } = require('./helpers/minidom');

const LINK = 'https://relay.example.com/s/aB3k9Xm2Qp7Z#k=AAECAwQFBgcICQoLDA0ODw';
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
      loc.hash = '';
    },
  };
  const gm = [];
  const gmXhr = (d) => {
    gm.push(d.url);
    d.onerror({ error: 'offline' });
  };
  Object.assign(globalThis, { document: doc, window: win, location: loc, history: hist, GM_xmlhttpRequest: gmXhr });
  return { doc, docListeners, winListeners, loc, replaced, gm };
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
