'use strict';
// 入口：GM_xmlhttpRequest 传输层、设置存储、浮动按钮、#dc115=… / #dc115g=… 自动打开
// （PROTOCOL.md §7 第 5 步；GROUPS_PROTOCOL.md §8 群组网页 → 油猴单帖交接）。
// @run-at document-start：#dc115=… 里带着分享密钥、#dc115g=… 里带着帖子密钥与交接令牌，要在 115 自己的脚本
// 读到 location.href 之前取出并从地址栏抹掉；界面等 DOMContentLoaded 之后再挂。

/* global GM_xmlhttpRequest, GM_getValue, GM_setValue, GM_deleteValue, GM_registerMenuCommand, GM */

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
    get: (key, def) => {
      if (!hasGM) return def;
      try {
        return GM_getValue(key, def);
      } catch (e) {
        return def;
      }
    },
    set: (key, value) => {
      if (!hasGM) return false;
      try {
        if ((value === null || value === undefined) && typeof GM_deleteValue === 'function') GM_deleteValue(key);
        else GM_setValue(key, value);
        return true;
      } catch (e) {
        return false;
      }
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

/** 读取当前 115 页面的显式目录 cid；无法可靠识别（iframe 跳转中/跨域/无 cid 参数）时返回 null。 */
function detectCurrentCid(doc = document, loc = location) {
  try {
    const frame = doc && typeof doc.querySelector === 'function'
      ? doc.querySelector('iframe[name="wangpan"], iframe#wangpan')
      : null;
    if (frame) {
      const href = frame.contentWindow && frame.contentWindow.location && frame.contentWindow.location.href;
      const cid = href && cidFromUrl(href);
      if (cid) return cid;
    }
  } catch (e) {
    // 跨域或尚未加载
  }
  return cidFromUrl(loc && loc.href) || null;
}

/** 当前打开的 115 目录：优先读文件列表 iframe（wangpan）的地址，其次顶层地址，默认根目录 0。 */
function getCurrentCid(doc = document, loc = location) {
  return detectCurrentCid(doc, loc) || '0';
}

function isHiddenElement(el) {
  if (!el) return true;
  if (el.hidden) return true;
  if (el.style && (el.style.display === 'none' || el.style.visibility === 'hidden')) return true;
  return false;
}

/** 当前是否在 115 官网 / 登录 / 「进入115生活」入口页，而非网盘文件界面。 */
function isPortalPage(doc = document, loc = location) {
  try {
    if (doc && typeof doc.querySelector === 'function') {
      if (doc.querySelector('iframe[name="wangpan"], iframe#wangpan')) return false;
      const loginBox = doc.querySelector('#js-login_box');
      if (loginBox && !isHiddenElement(loginBox)) return true;
    }
  } catch (e) {
    // 忽略选择器异常
  }
  try {
    const u = loc && loc.href ? new URL(loc.href) : null;
    const pathname = u ? u.pathname : (loc && loc.pathname) || '';
    if (pathname.startsWith('/storage/')) return false;
    if (pathname !== '/' && pathname !== '') return false;
    const params = u ? u.searchParams : new URLSearchParams((loc && loc.search) || '');
    const cid = params.get('cid');
    const mode = params.get('mode');
    return !(cid && /^\d+$/.test(cid)) && mode !== 'wangpan';
  } catch (e) {
    return false;
  }
}

const DEFAULT_PORTAL_ENTRY_URL = 'https://115.com/storage/allfiles?cid=0&mode=wangpan';

function portalEntryUrl(doc = document) {
  try {
    const link = doc && typeof doc.querySelector === 'function'
      ? doc.querySelector('#js-login_box a[href*="mode=wangpan"]')
      : null;
    const href = link && (link.href || (typeof link.getAttribute === 'function' && link.getAttribute('href')));
    if (href && typeof href === 'string') {
      const trimmed = href.trim();
      const raw = trimmed.startsWith('//') ? `https:${trimmed}` : trimmed;
      const u = new URL(raw, 'https://115.com');
      if ((u.protocol === 'https:' || u.protocol === 'http:')
          && u.hostname === '115.com'
          && !u.port
          && !u.username
          && !u.password
          && u.searchParams.get('mode') === 'wangpan'
          && (u.pathname === '/' || u.pathname.startsWith('/storage/'))) {
        u.protocol = 'https:';
        u.hash = '';
        return u.toString();
      }
    }
  } catch (e) {
    // 忽略
  }
  return DEFAULT_PORTAL_ENTRY_URL;
}

/**
 * 从 location.hash 里取出指定前缀的片段并立刻从地址栏抹掉：只调用一次 history.replaceState，
 * 同一前缀出现多次也全部抹掉（值取第一个），其余 hash 片段原样保留。
 * @param {string[]} prefixes 如 ['dc115=', 'dc115g=']
 * @returns {Map<string, string>|null} 前缀 → 原始值（未做 URL 解码）；一个都没有时返回 null，且不动地址栏
 */
function takeFromHash(loc, hist, prefixes) {
  const hash = (loc.hash || '').replace(/^#/, '');
  if (!hash) return null;
  const found = new Map();
  const rest = [];
  for (const part of hash.split('&')) {
    const prefix = prefixes.find((p) => part.startsWith(p));
    if (prefix === undefined) {
      if (part) rest.push(part);
    } else if (!found.has(prefix)) {
      found.set(prefix, part.slice(prefix.length));
    }
  }
  if (!found.size) return null;
  hist.replaceState(hist.state, '', loc.pathname + loc.search + (rest.length ? `#${rest.join('&')}` : ''));
  return found;
}

function decodeLink(value) {
  try {
    return decodeURIComponent(value);
  } catch (e) {
    return '';
  }
}

/**
 * 从 location.hash 取出 dc115=<encodeURIComponent(链接)> 并立刻从地址栏抹掉（history.replaceState），
 * 其余 hash 片段原样保留。没有 dc115= 时返回 null。
 */
function takeDc115FromHash(loc, hist) {
  const found = takeFromHash(loc, hist, ['dc115=']);
  return found ? decodeLink(found.get('dc115=')) : null;
}

/**
 * 同时取出并抹掉 #dc115=（分享链接，URL 编码）与 #dc115g=（群组交接载荷，b64u，原样不解码），一次 replaceState。
 * @returns {{link: string|null, group: string|null}|null} 两者都没有时返回 null
 */
function takeHashHandoffs(loc, hist) {
  const found = takeFromHash(loc, hist, ['dc115=', 'dc115g=']);
  if (!found) return null;
  return {
    link: found.has('dc115=') ? decodeLink(found.get('dc115=')) : null,
    group: found.has('dc115g=') ? found.get('dc115g=') : null,
  };
}

function boot() {
  if (typeof document === 'undefined' || typeof window === 'undefined') return;
  // 1. 最先（document-start）取出并抹掉 #dc115= / #dc115g=：在做任何其他事之前完成，
  //    115 自己的脚本读到的地址、浏览器历史记录里都不再有密钥与令牌。此时界面还没挂上，先记下来
  let pending = takeHashHandoffs(location, history);
  if (window.top !== window.self) return; // 只在顶层页面挂按钮（@noframes 的兜底）：frame 里只抹掉、不处理
  let app = null;
  // 来自地址栏的链接可能是任何网页构造的：fromHash 让界面先确认 Relay 地址再发请求（群组交接总是先确认）。
  // 两者同时出现时只处理群组交接。
  const deliver = (got) => (got.group !== null
    ? app.open({ group: got.group, fromHash: true })
    : app.open({ text: got.link, auto: !!got.link, fromHash: true }));
  window.addEventListener('hashchange', () => {
    const got = takeHashHandoffs(location, history);
    if (got === null) return;
    if (app) deliver(got);
    else pending = got;
  });
  // 切回标签页 / 窗口时静默复核登录状态并按可见性启停目录跟随轮询
  const onFocus = () => {
    if (!app || document.visibilityState === 'hidden') return;
    app.checkPendingLogin({ silent: true });
  };
  const onVisibility = () => {
    if (!app) return;
    if (document.visibilityState === 'hidden') {
      app.onPageHidden();
      return;
    }
    app.onPageVisible();
  };
  window.addEventListener('focus', onFocus);
  if (typeof document.addEventListener === 'function') document.addEventListener('visibilitychange', onVisibility);
  window.addEventListener('popstate', () => app && app.syncPageCid());
  window.addEventListener('resize', () => app && app.onViewportResize());
  // 任务进行中离开 / 刷新页面先确认
  window.addEventListener('beforeunload', (ev) => (app ? app.onBeforeUnload(ev) : undefined));

  // 2. DOM 就绪后挂界面，再打开先前记下的链接 / 交接（或继续登录前暂存的交接）
  const start = () => {
    if (app) return;
    const { App } = require('./ui');
    app = new App({
      request: gmRequest,
      settings: gmSettings(),
      getCurrentCid: () => detectCurrentCid(),
      isPortalPage: () => isPortalPage(),
      enterPortal: () => { location.href = portalEntryUrl(); },
    });
    app.mount();
    if (pending !== null) {
      const got = pending;
      pending = null;
      deliver(got);
    } else {
      app.resumePendingHandoff();
    }
  };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', start, { once: true });
  else start();

  if (typeof GM_registerMenuCommand === 'function') {
    GM_registerMenuCommand('秒传导入', () => app && app.open());
    GM_registerMenuCommand('秒传导入设置', () => app && app.open({ view: 'settings' }));
  }
}

module.exports = {
  boot, gmRequest, cidFromUrl, detectCurrentCid, getCurrentCid, isPortalPage, portalEntryUrl,
  takeDc115FromHash, takeHashHandoffs,
};
