'use strict';
// 入口：GM_xmlhttpRequest 传输层、设置存储、浮动按钮、#dc115=… 自动打开（PROTOCOL.md §7 第 5 步）。
// @run-at document-start：#dc115=… 里带着分享密钥，要在 115 自己的脚本读到 location.href 之前
// 取出并从地址栏抹掉；界面等 DOMContentLoaded 之后再挂。

/* global GM_xmlhttpRequest, GM_getValue, GM_setValue, GM_registerMenuCommand, GM */

function gmXhr() {
  if (typeof GM_xmlhttpRequest === 'function') return GM_xmlhttpRequest;
  if (typeof GM !== 'undefined' && GM && typeof GM.xmlHttpRequest === 'function') return (d) => GM.xmlHttpRequest(d);
  throw new Error('缺少 GM_xmlhttpRequest 权限');
}

/**
 * 统一传输层：{method,url,headers,body,responseType:'text'|'bytes',anonymous,timeout} → {status, body}
 * 115 请求带浏览器 Cookie（anonymous=false）；Relay 请求不带（anonymous=true）。
 */
function gmRequest({ method = 'GET', url, headers = {}, body, responseType = 'text', anonymous = false, timeout = 60000 }) {
  return new Promise((resolve, reject) => {
    const details = {
      method,
      url,
      headers,
      timeout,
      anonymous,
      onload: (r) => {
        const out = responseType === 'bytes'
          ? new Uint8Array(r.response || new ArrayBuffer(0))
          : (typeof r.responseText === 'string' ? r.responseText : String(r.response ?? ''));
        resolve({ status: r.status, body: out });
      },
      onerror: (r) => reject(new Error(r && r.error ? String(r.error) : '请求失败')),
      ontimeout: () => reject(new Error('请求超时')),
      onabort: () => reject(new Error('请求被中止')),
    };
    if (body !== undefined) details.data = body instanceof Uint8Array ? new Blob([body]) : body;
    if (responseType === 'bytes') details.responseType = 'arraybuffer';
    gmXhr()(details);
  });
}

function gmSettings() {
  const hasGM = typeof GM_getValue === 'function' && typeof GM_setValue === 'function';
  return {
    get: (key, def) => (hasGM ? GM_getValue(key, def) : def),
    set: (key, value) => {
      if (hasGM) GM_setValue(key, value);
    },
  };
}

function cidFromUrl(href) {
  try {
    const cid = new URL(href).searchParams.get('cid');
    return cid && /^\d+$/.test(cid) ? cid : null;
  } catch (e) {
    return null;
  }
}

/** 当前打开的 115 目录：优先读文件列表 iframe（wangpan）的地址，其次顶层地址，默认根目录 0。 */
function getCurrentCid(doc = document, loc = location) {
  try {
    const frame = doc.querySelector('iframe[name="wangpan"], iframe#wangpan');
    const href = frame && frame.contentWindow && frame.contentWindow.location.href;
    const cid = href && cidFromUrl(href);
    if (cid) return cid;
  } catch (e) {
    // 跨域或尚未加载
  }
  return cidFromUrl(loc.href) || '0';
}

/**
 * 从 location.hash 取出 dc115=<encodeURIComponent(链接)> 并立刻从地址栏抹掉（history.replaceState），
 * 其余 hash 片段原样保留。没有 dc115= 时返回 null。
 */
function takeDc115FromHash(loc, hist) {
  const hash = (loc.hash || '').replace(/^#/, '');
  if (!hash) return null;
  const parts = hash.split('&');
  const idx = parts.findIndex((p) => p.startsWith('dc115='));
  if (idx < 0) return null;
  let link = '';
  try {
    link = decodeURIComponent(parts[idx].slice('dc115='.length));
  } catch (e) {
    link = '';
  }
  const rest = parts.filter((p, i) => i !== idx && p);
  hist.replaceState(hist.state, '', loc.pathname + loc.search + (rest.length ? `#${rest.join('&')}` : ''));
  return link;
}

function boot() {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  if (window.top !== window.self) return; // 只在顶层页面挂按钮（@noframes 的兜底）

  // 1. 立刻（document-start）取出并抹掉 #dc115=…，此时界面还没挂上，先记下来
  let pending = takeDc115FromHash(location, history);
  let app = null;
  // 来自地址栏的链接可能是任何网页构造的：fromHash 让界面先确认 Relay 地址再发请求
  const deliver = (link) => app.open({ text: link, auto: !!link, fromHash: true });
  window.addEventListener('hashchange', () => {
    const link = takeDc115FromHash(location, history);
    if (link === null) return;
    if (app) deliver(link);
    else pending = link;
  });
  // 任务进行中离开 / 刷新页面先确认
  window.addEventListener('beforeunload', (ev) => (app ? app.onBeforeUnload(ev) : undefined));

  // 2. DOM 就绪后挂界面，再打开先前记下的链接
  const start = () => {
    if (app) return;
    const { App } = require('./ui');
    app = new App({ request: gmRequest, settings: gmSettings(), getCurrentCid: () => getCurrentCid() });
    app.mount();
    if (pending !== null) {
      const link = pending;
      pending = null;
      deliver(link);
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();

  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('秒传导入', () => app && app.open());
    GM_registerMenuCommand('秒传导入设置', () => app && app.open({ view: 'settings' }));
  }
}

module.exports = { boot, gmRequest, cidFromUrl, getCurrentCid, takeDc115FromHash };
