// Preview page controller (PROTOCOL.md §7). All protocol logic lives in
// dc115.mjs; this file only touches the DOM. Manifest data is untrusted and
// is only ever inserted with textContent.
import * as dc from './dc115.mjs';

const $ = (id) => document.getElementById(id);

const state = { shareId: '', keyB64u: '', rawK: null, meta: null, busy: false };

const API_ERRORS = {
  share_not_found: '分享不存在、已过期或已被撤销。',
  invalid_auth_token: '链接不完整或提取码错误。',
  too_many_attempts: '尝试次数过多，请稍后（最长一小时）再试。',
  rate_limited: '请求过于频繁，请稍后再试。',
};

// dc115.mjs error codes for a manifest that decrypted but is unusable.
const MANIFEST_ERRORS = new Set(['invalid_manifest', 'bad_gzip', 'too_large']);

const LINK_ERRORS = {
  invalid_key: '链接不完整：缺少或损坏的密钥。',
  invalid_share_id: '分享 ID 无效。',
  invalid_relay: '链接中的 Relay 地址无效。',
  not_a_share_link: '这不是分享链接。',
  unrecognized: '无法识别的链接。',
};

function show(id, on = true) {
  $(id).hidden = !on;
}

function setStatus(text) {
  const el = $('status');
  el.textContent = text || '';
  el.hidden = !text;
}

function showError(text) {
  const el = $('error');
  el.textContent = text;
  el.hidden = false;
  setStatus('');
}

function fmtTime(sec) {
  return new Date(sec * 1000).toLocaleString('zh-CN', { hour12: false });
}

async function api(path, headers = {}) {
  let resp;
  try {
    resp = await fetch(path, { headers, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer' });
  } catch {
    throw Object.assign(new Error('网络错误，无法连接 Relay。'), { code: 'network' });
  }
  let body = null;
  try {
    body = await resp.json();
  } catch {
    body = null;
  }
  if (!resp.ok) {
    const code = body && typeof body.error === 'string' ? body.error : '';
    const msg = API_ERRORS[code] || `Relay 返回错误（HTTP ${resp.status}${code ? `，${code}` : ''}）。`;
    throw Object.assign(new Error(msg), { code, status: resp.status });
  }
  return body;
}

// ---------- landing page (no share in the URL) ----------

function showLanding() {
  setStatus('');
  show('landing');
  $('landing-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const res = dc.parseLink($('landing-input').value);
    const err = $('landing-error');
    if (res.error) {
      err.textContent = LINK_ERRORS[res.error] || res.error;
      err.hidden = false;
      return;
    }
    err.hidden = true;
    location.href = dc.shareLink(res.relay || location.origin, res.share_id, res.key_b64u);
  });
  $('landing-input').focus();
}

// ---------- share page ----------

async function main() {
  if (!(globalThis.crypto && globalThis.crypto.subtle) || typeof DecompressionStream === 'undefined') {
    showError('当前浏览器不支持所需的加密功能。请使用新版浏览器，并通过 HTTPS 访问此页面。');
    return;
  }
  const m = /^\/s\/([^/]+)\/?$/.exec(location.pathname);
  if (!m) {
    showLanding();
    return;
  }
  const shareId = m[1];
  if (!dc.isValidShareId(shareId)) {
    showError('链接无效：分享 ID 格式不正确。');
    return;
  }
  const key = dc.parseFragment(location.hash).get('k') || '';
  if (!dc.isValidKey(key)) {
    showError('链接不完整：缺少密钥（链接中 #k= 之后的部分）。请复制完整的分享链接。');
    return;
  }
  state.shareId = shareId;
  state.keyB64u = key;
  state.rawK = dc.b64uDecode(key);
  setupActions();

  setStatus('正在获取分享信息…');
  try {
    state.meta = await api(`/v1/shares/${shareId}/meta`);
  } catch (e) {
    showError(e.message);
    return;
  }
  if (state.meta.has_pwd) {
    setStatus('');
    show('pwd-card');
    $('pwd-form').addEventListener('submit', (ev) => {
      ev.preventDefault();
      unlock($('pwd-input').value);
    });
    $('pwd-input').focus();
  } else {
    await unlock('');
  }
}

async function unlock(pwd) {
  if (state.busy) return;
  state.busy = true;
  const pwdErr = $('pwd-error');
  pwdErr.hidden = true;
  setStatus('正在解密文件清单…');
  try {
    const keys = await dc.deriveKeys(state.rawK, pwd);
    const body = await api(`/v1/shares/${state.shareId}`, { 'X-Auth-Token': keys.authToken });
    const manifest = await dc.openManifest(keys.encKey, body.encrypted_manifest);
    show('pwd-card', false);
    setStatus('');
    render(manifest, body);
  } catch (e) {
    setStatus('');
    const pwdProblem = e.code === 'invalid_auth_token' || e.code === 'decrypt_failed' || e.code === 'too_many_attempts';
    if (state.meta.has_pwd && pwdProblem) {
      pwdErr.textContent = e.code === 'too_many_attempts' ? API_ERRORS.too_many_attempts : '提取码错误，请重试。';
      pwdErr.hidden = false;
      $('pwd-input').select();
    } else if (MANIFEST_ERRORS.has(e.code)) {
      // Decryption succeeded (so the extraction code was right) but the
      // content failed §3.1 validation: retrying the code cannot help.
      show('pwd-card', false);
      showError(`${e.message}。该分享的文件清单不符合 dc115-v1 协议，已整体拒绝显示；请联系分享方重新生成分享。`);
    } else {
      showError(e.message || String(e));
    }
  } finally {
    state.busy = false;
  }
}

function fullLink() {
  return dc.shareLink(location.origin, state.shareId, state.keyB64u);
}

function setupActions() {
  $('open-115').href = dc.handoffUrl(fullLink());
  $('copy-link').addEventListener('click', copyLink);
  $('expand-all').addEventListener('click', () => toggleAll(true));
  $('collapse-all').addEventListener('click', () => toggleAll(false));
}

async function copyLink() {
  const link = fullLink();
  const hint = $('copy-hint');
  try {
    await navigator.clipboard.writeText(link);
    hint.textContent = '已复制分享链接。';
    show('link-box', false);
  } catch {
    const box = $('link-box');
    box.value = link;
    show('link-box');
    box.focus();
    box.select();
    hint.textContent = '无法自动复制，请手动复制下面的链接。';
  }
  hint.hidden = false;
}

function toggleAll(open) {
  for (const d of document.querySelectorAll('#tree details')) d.open = open;
}

function render(manifest, body) {
  $('share-title').textContent = manifest.title || '（未命名分享）';
  document.title = `${manifest.title || '分享'} - DriveCat 秒传分享`;

  const online = $('online');
  online.textContent = body.online ? `分享方在线（${body.online_providers}）` : '分享方离线';
  online.className = `badge ${body.online ? 'online' : 'offline'}`;
  show('offline-hint', !body.online);

  const tree = dc.buildTree(manifest);
  $('file-count').textContent = String(manifest.items.length);
  $('total-size').textContent = dc.formatSize(tree.size);
  $('created-at').textContent = fmtTime(manifest.created_at);
  $('expire-at').textContent = body.expire_at == null ? '长期有效' : fmtTime(body.expire_at);
  $('pwd-note').hidden = !state.meta.has_pwd;
  show('share-card');

  const ul = $('tree');
  ul.replaceChildren(...renderTree(tree, manifest.items.length <= 300));
  show('tree-card');
}

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text != null) e.textContent = text;
  return e;
}

/**
 * Render the tree as <li> rows. Iterative (explicit work list, no recursion):
 * each directory's children go into its own <ul>, so sibling order is kept
 * whatever order the work list is processed in.
 */
function renderTree(root, openAll) {
  const top = [];
  const work = [[root, 0, (li) => top.push(li)]];
  while (work.length) {
    const [dir, depth, add] = work.pop();
    const [dirs, files] = dc.sortedChildren(dir);
    for (const d of dirs) {
      if (d.count === 0 && d.dirs.size === 0) {
        const li = el('li', 'dir empty');
        li.append(el('span', 'name', d.name), el('span', 'meta', '空目录'));
        add(li);
        continue;
      }
      const li = el('li', 'dir');
      const details = el('details');
      details.open = openAll || depth === 0;
      const summary = el('summary');
      summary.append(el('span', 'name', d.name));
      const info = d.count === 0 ? '空目录' : `${d.count} 个文件 · ${dc.formatSize(d.size)}`;
      summary.append(el('span', 'meta', info));
      // A non-empty directory always has at least one child row.
      const sub = el('ul');
      details.append(summary, sub);
      li.append(details);
      add(li);
      work.push([d, depth + 1, (child) => sub.append(child)]);
    }
    for (const f of files) {
      const li = el('li', 'file');
      li.append(el('span', 'name', f.name), el('span', 'meta', dc.formatSize(f.size)));
      li.title = f.item.path;
      add(li);
    }
  }
  return top;
}

main().catch((e) => showError(`页面出错：${e && e.message ? e.message : e}`));
