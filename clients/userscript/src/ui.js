'use strict';
// 115 页面上的浮动按钮 + 对话框（Shadow DOM 隔离样式）。
// 清单里的文件名来自不可信的分享方：只用 textContent / 文本节点输出，绝不拼 innerHTML。
// 两种来源：dc115-v1 分享链接（#dc115= / 手动粘贴），以及群组网页交接过来的单帖秒存（#dc115g=，
// GROUPS_PROTOCOL.md §8）：先让用户确认 Relay 主机名，再拉取帖子、解密卡片与清单，之后与普通分享共用勾选 / 导入流程。

const {
  parseShareInput, deriveKeys, rawKeyFromLink, decryptManifest, ManifestError, decodeHandoff, openGroupPost,
} = require('./dc115');
const { RelayClient, RelayError, describeRelayError, normalizeRelayBase } = require('./relay');
const { Api115, AuthExpiredError } = require('./api115');
const { ImportJob, STATUS_LABELS, DEFAULTS, GROUP_BLOCKING_CODES } = require('./runner');
const { buildTree, Selection, formatSize } = require('./tree');
const { toHex } = require('./bytes');

const CSS = `
:host { all: initial; }
.fab { position: fixed; right: 24px; bottom: 96px; z-index: 2147483000; padding: 8px 14px; border: none;
  border-radius: 18px; background: #2777f8; color: #fff; font: 13px/1.4 system-ui, sans-serif;
  box-shadow: 0 2px 8px rgba(0,0,0,.25); cursor: pointer; }
.fab:hover { background: #1a66e0; }
.notice { position: fixed; left: 24px; bottom: 24px; z-index: 2147483001; width: min(380px, calc(100vw - 48px));
  background: #fff; color: #222; border: 1px solid #e5e7eb; border-radius: 8px;
  box-shadow: 0 6px 24px rgba(0,0,0,.18);
  font: 13px/1.5 system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; }
.notice[hidden] { display: none; }
.notice-head { display: flex; align-items: center; gap: 8px; padding: 10px 12px 6px; }
.notice-title { flex: 1; font-weight: 600; font-size: 14px; }
.notice-body { padding: 0 12px 10px; color: #444; }
.notice-foot { display: flex; gap: 8px; justify-content: flex-end; align-items: center;
  padding: 8px 12px; border-top: 1px solid #eee; flex-wrap: wrap; }
.overlay { position: fixed; right: 20px; bottom: 20px; z-index: 2147483002; pointer-events: none; color: #222;
  font: 13px/1.5 system-ui, -apple-system, "PingFang SC", "Microsoft YaHei", sans-serif; }
.overlay[hidden] { display: none; }
.dialog { pointer-events: auto; width: min(540px, calc(100vw - 40px)); max-height: min(78vh, 680px);
  background: #fff; border: 1px solid #e5e7eb; border-radius: 8px; display: flex; flex-direction: column;
  box-shadow: 0 8px 32px rgba(0,0,0,.22); }
.head { display: flex; align-items: center; gap: 8px; padding: 10px 14px; border-bottom: 1px solid #eee;
  cursor: move; user-select: none; touch-action: none; }
.head button { cursor: pointer; }
.title { flex: 1; font-weight: 600; font-size: 15px; }
.icon { border: none; background: none; font: inherit; cursor: pointer; color: #666; padding: 2px 6px; }
.icon:hover { color: #000; }
.body { padding: 12px 14px; overflow: auto; flex: 1; min-height: 120px; }
.foot { display: flex; gap: 8px; justify-content: flex-end; align-items: center; padding: 10px 14px;
  border-top: 1px solid #eee; flex-wrap: wrap; }
.foot .spacer { flex: 1; }
.btn { padding: 6px 12px; border: 1px solid #ccc; border-radius: 4px; background: #fff; cursor: pointer; font: inherit; }
.btn.primary { background: #2777f8; border-color: #2777f8; color: #fff; }
.btn:disabled { opacity: .5; cursor: default; }
textarea, input.text { box-sizing: border-box; width: 100%; padding: 6px 8px; border: 1px solid #ccc;
  border-radius: 4px; font: 12px/1.5 ui-monospace, Consolas, monospace; }
textarea { resize: vertical; }
.field { display: block; margin: 10px 0; }
.field > span { display: block; color: #555; margin-bottom: 4px; }
.error { color: #d93025; margin: 8px 0; white-space: pre-wrap; word-break: break-all; }
.warn { color: #8a4b00; background: #fff4e5; padding: 6px 8px; border-radius: 4px; margin: 6px 0; }
.note { color: #888; font-size: 12px; margin-top: 8px; }
.info { display: flex; flex-wrap: wrap; gap: 4px 14px; margin-bottom: 8px; color: #444; }
.info b { font-weight: 600; }
.tree { position: relative; border: 1px solid #eee; border-radius: 4px; max-height: 36vh; overflow: auto; padding: 0; }
.vinner { position: relative; width: 100%; }
.vrows { position: absolute; left: 0; right: 0; top: 0; }
.row { display: flex; align-items: center; gap: 6px; padding: 0 8px; height: 26px; box-sizing: border-box; white-space: nowrap; }
.row:hover { background: #f5f8ff; }
.caret { width: 14px; cursor: pointer; color: #888; user-select: none; text-align: center; flex: none; }
.name { overflow: hidden; text-overflow: ellipsis; flex: 1; white-space: nowrap; }
.size { color: #888; font-size: 12px; flex: none; }
.target { display: flex; align-items: center; gap: 6px; margin-top: 10px; flex-wrap: wrap; }
.target-sub { display: flex; align-items: center; gap: 8px; margin-top: 6px; flex-wrap: wrap; }
.target-sub input.text { width: 170px; }
.path { color: #333; font-weight: 500; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; flex: 1; min-width: 100px; }
.hint { color: #888; font-size: 12px; }
.crumbs { display: flex; flex-wrap: wrap; align-items: center; gap: 4px; margin-bottom: 8px; font-size: 12px; }
.crumb { border: none; background: #f3f4f6; color: #2777f8; border-radius: 4px; padding: 2px 8px; cursor: pointer; font: inherit; }
.crumb:hover { background: #e5e7eb; }
.crumb.current { background: #e8f0fe; color: #1967d2; font-weight: 600; }
.picker-list { border: 1px solid #eee; border-radius: 4px; max-height: 38vh; overflow: auto; }
.picker-row { display: flex; align-items: center; gap: 8px; width: 100%; border: none; border-bottom: 1px solid #f3f3f3;
  background: #fff; padding: 7px 10px; text-align: left; cursor: pointer; font: inherit; color: #222; }
.picker-row:hover { background: #f5f8ff; }
.picker-row:last-child { border-bottom: none; }
.bar { height: 6px; background: #eee; border-radius: 3px; overflow: hidden; margin: 6px 0 10px; }
.bar > div { height: 100%; background: #2777f8; width: 0; transition: width .2s; }
.list { position: relative; border: 1px solid #eee; border-radius: 4px; max-height: 40vh; overflow: auto; }
.item { display: grid; grid-template-columns: 1fr auto; grid-template-rows: auto 1fr; align-items: center; gap: 0 8px;
  padding: 4px 8px; height: 46px; box-sizing: border-box; border-bottom: 1px solid #f3f3f3; overflow: hidden; }
.item .msg { grid-column: 1 / span 2; color: #888; font-size: 12px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.item .msg:empty { display: none; }
.badge { font-size: 12px; padding: 0 6px; border-radius: 8px; background: #eee; color: #555; white-space: nowrap; }
.badge.success { background: #e6f4ea; color: #137333; }
.badge.skipped, .badge.running { background: #e8f0fe; color: #1967d2; }
.badge.unavailable { background: #f1f3f4; color: #5f6368; }
.badge.share_offline, .badge.auth_expired { background: #fef7e0; color: #8a4b00; }
.badge.failed { background: #fce8e6; color: #c5221f; }
.summary { display: flex; flex-wrap: wrap; gap: 4px 12px; }
`;

const TREE_ROW_H = 26;
const TREE_OVERSCAN = 16;
const PROGRESS_ROW_H = 46;
const PROGRESS_OVERSCAN = 12;
const DEFAULT_VIEWPORT_H = 480;

const LINK_ERRORS = {
  empty: '请粘贴分享链接',
  invalid_key: '链接不完整：缺少或损坏的密钥（# 之后的部分）',
  invalid_share_id: '分享 ID 不正确',
  invalid_relay: '链接里的 Relay 地址不正确',
  not_a_share_link: '不是 dc115 分享链接',
  unrecognized: '无法识别的链接：支持 https://…/s/…#k=…、dc115://… 和旧格式 115:// 行',
};

function linkErrorText(r) {
  if (r.error === 'invalid_legacy_line') return `旧格式第 ${r.line} 行不正确，应为 115://路径|大小|sha1[|preid]`;
  if (r.error === 'invalid_legacy_manifest') return r.message;
  return LINK_ERRORS[r.error] || r.error;
}

function errText(e) {
  if (e instanceof RelayError) return describeRelayError(e);
  return e && e.message ? e.message : String(e);
}

function h(tag, props, ...children) {
  const el = document.createElement(tag);
  if (props) {
    for (const [k, v] of Object.entries(props)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') el.className = v;
      else if (k === 'text') el.textContent = v;
      else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
      else if (typeof v === 'boolean' || k === 'value') el[k] = v;
      else el.setAttribute(k, String(v));
    }
  }
  for (const c of children.flat()) {
    if (c === null || c === undefined || c === false) continue;
    el.append(typeof c === 'string' || typeof c === 'number' ? String(c) : c);
  }
  return el;
}

function btn(label, onclick, cls = '') {
  return h('button', { class: `btn ${cls}`.trim(), type: 'button', onclick }, label);
}

// GROUPS_PROTOCOL.md §4 防回滚：记住本机见过的每个帖子的最高 revision，Relay 返回更旧的版本时拒绝。
// 只存「Relay origin|群 ID/帖子 ID → 版本号」（Relay 本来就以明文保存它们），不存任何密钥或令牌；
// 按写入顺序保留最近的若干条。键里带上规范化的 Relay origin（scheme://host[:port]），不同 Relay 上恰好
// 同 ID 的群 / 帖子互不影响（2.7）。旧版不带 origin 的键读取时忽略、下次写入时清掉：沿用它们会让一个
// Relay 的版本号影响另一个 Relay，正是要修的问题。
const REVISIONS_KEY = 'groupRevisions';
const REVISIONS_KEEP = 500;
const REVISION_ORIGIN_RE = /^https?:\/\/[^\s|/?#@]{1,255}$/;
const REVISION_KEY_RE = /^(https?:\/\/[^\s|/?#@]{1,255})\|[A-Za-z0-9]{12}\/[A-Za-z0-9]{12}$/;

function revisionKey(origin, groupId, postId) {
  if (typeof origin !== 'string' || !REVISION_ORIGIN_RE.test(origin)) return null;
  const key = `${origin}|${groupId}/${postId}`;
  return REVISION_KEY_RE.test(key) ? key : null;
}

function readRevisions(settings) {
  const all = settings.get(REVISIONS_KEY, null);
  const out = new Map();
  if (!all || typeof all !== 'object' || Array.isArray(all)) return out;
  for (const [k, v] of Object.entries(all)) if (REVISION_KEY_RE.test(k) && Number.isSafeInteger(v) && v > 0) out.set(k, v);
  return out;
}

/** origin：RelayClient.base（normalizeRelayBase 的结果）。origin 不合法时返回 0，绝不退回到共享的键。 */
function seenRevision(settings, origin, groupId, postId) {
  const key = revisionKey(origin, groupId, postId);
  return key ? readRevisions(settings).get(key) || 0 : 0;
}

function rememberRevision(settings, origin, groupId, postId, revision) {
  const key = revisionKey(origin, groupId, postId);
  if (!key || !Number.isSafeInteger(revision) || revision < 1) return;
  const all = readRevisions(settings);
  const best = Math.max(revision, all.get(key) || 0);
  all.delete(key);
  all.set(key, best); // 移到最后（最近）
  const keep = [...all].slice(-REVISIONS_KEEP);
  settings.set(REVISIONS_KEY, Object.fromEntries(keep));
}

const PENDING_HANDOFF_KEY = 'pendingHandoff';
const PENDING_HANDOFF_TTL_MS = 10 * 60 * 1000;
const PENDING_FUTURE_SKEW_MS = 60 * 1000;
const PENDING_HANDOFF_MAX_CHARS = 65536;
const DIR_COLLATOR = new Intl.Collator('zh-CN', { numeric: true, sensitivity: 'base' });

function randomId() {
  const c = globalThis.crypto;
  if (c && typeof c.getRandomValues === 'function') {
    const buf = new Uint8Array(8);
    c.getRandomValues(buf);
    return toHex(buf);
  }
  return `${Date.now().toString(16)}${Math.random().toString(16).slice(2, 10)}`;
}

function safeSettingsGet(settings, key, def) {
  try {
    return settings.get(key, def);
  } catch (e) {
    return def;
  }
}

function safeSettingsSet(settings, key, value) {
  try {
    return settings.set(key, value) !== false;
  } catch (e) {
    return false;
  }
}

function readPendingHandoff(settings, nowMs = Date.now()) {
  const raw = safeSettingsGet(settings, PENDING_HANDOFF_KEY, null);
  if (raw === null || raw === undefined) return null;
  const valid = raw && typeof raw === 'object' && !Array.isArray(raw)
    && raw.v === 1
    && typeof raw.id === 'string' && raw.id.length > 0 && raw.id.length <= 64
    && (raw.kind === 'link' || raw.kind === 'group')
    && typeof raw.value === 'string' && raw.value.length > 0 && raw.value.length <= PENDING_HANDOFF_MAX_CHARS
    && Number.isSafeInteger(raw.savedAt) && raw.savedAt > 0
    && raw.savedAt <= nowMs + PENDING_FUTURE_SKEW_MS
    && nowMs - raw.savedAt <= PENDING_HANDOFF_TTL_MS;
  if (!valid) {
    safeSettingsSet(settings, PENDING_HANDOFF_KEY, null);
    return null;
  }
  return { id: raw.id, kind: raw.kind, value: raw.value, savedAt: raw.savedAt };
}

function writePendingHandoff(settings, kind, value, nowMs = Date.now()) {
  const rec = { v: 1, id: randomId(), kind, value, savedAt: Math.floor(nowMs) };
  if (typeof value !== 'string' || !value.length || value.length > PENDING_HANDOFF_MAX_CHARS) {
    return { ...rec, id: null, persisted: false, reason: 'oversize' };
  }
  const ok = safeSettingsSet(settings, PENDING_HANDOFF_KEY, rec);
  if (!ok) return { ...rec, id: null, persisted: false, reason: 'storage_failed' };
  return { ...rec, persisted: true };
}

function clearPendingHandoff(settings, expectedId = null) {
  const cur = safeSettingsGet(settings, PENDING_HANDOFF_KEY, null);
  if (cur === null || cur === undefined) return true;
  if (expectedId !== null && (!cur || typeof cur !== 'object' || Array.isArray(cur) || cur.id !== expectedId)) return false;
  return safeSettingsSet(settings, PENDING_HANDOFF_KEY, null);
}

class App {
  /**
   * @param {object} deps
   * @param {Function} deps.request GM 传输层
   * @param {{get:(k:string,d:any)=>any, set:(k:string,v:any)=>void}} deps.settings
   * @param {()=>string} [deps.getCurrentCid]
   * @param {Api115} [deps.api] 测试时注入
   * @param {()=>number} [deps.now] 毫秒时间戳
   * @param {()=>boolean} [deps.isPortalPage] 是否停留在 115 官网/入口页
   * @param {()=>void} [deps.enterPortal] 点击“进入115生活”时的跳转回调
   * @param {number} [deps.cidPollMs] 选文件界面轮询网页当前目录 cid 的间隔（默认 600ms，0 表示关闭）
   */
  constructor({
    request, settings, getCurrentCid, api, now, setTimeout: setTimer, clearTimeout: clearTimer,
    setInterval: setInt, clearInterval: clearInt, sleep,
    isPortalPage, enterPortal, cidPollMs,
  } = {}) {
    this.request = request;
    this.settings = settings;
    this.getCurrentCid = getCurrentCid || (() => '0');
    this.api = api || new Api115({ request });
    this.now = now || (() => Date.now());
    this._setTimeout = setTimer || ((fn, ms) => setTimeout(fn, ms));
    this._clearTimeout = clearTimer || ((id) => clearTimeout(id));
    this._setInterval = setInt || ((fn, ms) => setInterval(fn, ms));
    this._clearInterval = clearInt || ((id) => clearInterval(id));
    this._hasCustomInterval = !!(setInt && clearInt);
    this._sleep = sleep || null;
    this.isPortalPage = isPortalPage || (() => false);
    this.enterPortal = enterPortal || null;
    this.cidPollMs = cidPollMs === undefined ? 600 : cidPollMs;
    this.s = this._fresh();
    this.view = 'input';
    this._settingsBack = 'input';
    this._settingsStandalone = false;
    this._summaryQueued = false;
    this._footDirty = false;
    this._treeScrollQueued = false;
    this._progressScrollQueued = false;
    this._selectRefreshTimer = null;
    this._pendingExpiryTimer = null;
    // 代号：每次开始 parse / unlock、每次换掉状态都 +1。异步步骤 await 回来后代号变了就放弃，
    // 不把上一个链接的清单 / 密钥写进新链接的状态。
    this._gen = 0;
    this._pickerGen = 0;
    this._pathGen = 0;
    this._startGen = 0;
    this._pendingLogin = null;
    this._loginGen = 0;
    this._inflightIncoming = null;
    this._cidTimer = null;
    this._lastPageCid = null;
    this._selectControls = null;
    this._customPos = false;
    this._abortDrag = null;
    this._resizeObserver = null;
  }

  _isSelectSessionView() {
    return this.view === 'select'
      || this.view === 'picker'
      || (this.view === 'settings' && (this._settingsBack === 'select' || this._settingsBack === 'picker'));
  }

  _clearSelectRefreshTimer() {
    if (this._selectRefreshTimer !== null) {
      this._clearTimeout(this._selectRefreshTimer);
      this._selectRefreshTimer = null;
    }
  }

  _scheduleSelectHandoffRefresh(retryDelayMs = null) {
    const s = this.s;
    const g = s.group;
    if (!g || !s.relay || s.job || !this._isSelectSessionView()) {
      this._clearSelectRefreshTimer();
      return;
    }
    if (typeof s.relay.groupRefreshHandoff !== 'function' || g.selectRefreshStopped) return;
    if (g.maxExpireAt && g.expireAt && g.expireAt >= g.maxExpireAt) {
      g.selectRefreshStopped = true;
      this._clearSelectRefreshTimer();
      return;
    }
    if (g.selectRefreshInFlight) return;
    if (retryDelayMs === null && this._selectRefreshTimer !== null) return;
    this._clearSelectRefreshTimer();
    const nowMs = this.now();
    const targetMs = Number.isSafeInteger(g.expireAt) && g.expireAt > 0
      ? (g.expireAt - DEFAULTS.handoffRefreshBeforeSec) * 1000
      : ((g.receivedAt || Math.floor(nowMs / 1000)) + 900) * 1000;
    const dueMs = retryDelayMs !== null
      ? nowMs + retryDelayMs
      : Math.max(targetMs, g.selectNextRefreshAt || 0);
    const delayMs = Math.max(5000, dueMs - nowMs);
    const gen = this._gen;
    const timer = this._setTimeout(async () => {
      this._selectRefreshTimer = null;
      if (this._gen !== gen || this.s !== s || !this._isSelectSessionView() || s.job || g.selectRefreshStopped) return;
      g.selectNextRefreshAt = 0;
      let nextRetryMs = null;
      let shouldReschedule = false;
      const req = (async () => {
        try {
          const res = await s.relay.groupRefreshHandoff(g.groupId, g.postId, g.handoffToken);
          if (this._gen !== gen || this.s !== s) return;
          const nextExp = Number.isSafeInteger(res.expireAt) && res.expireAt > 0 ? res.expireAt : null;
          const curExp = Number.isSafeInteger(g.expireAt) && g.expireAt > 0 ? g.expireAt : 0;
          if (!curExp || !nextExp || nextExp >= curExp) {
            g.handoffToken = res.handoffToken;
            if (nextExp) g.expireAt = nextExp;
            if (res.maxExpireAt) g.maxExpireAt = res.maxExpireAt;
          }
          g.selectRefreshFails = 0;
          if (s.job && s.job.group && (!s.job.group.expireAt || !g.expireAt || g.expireAt >= s.job.group.expireAt)) {
            s.job.group.handoffToken = g.handoffToken;
            if (g.expireAt) s.job.group.expireAt = g.expireAt;
            if (g.maxExpireAt) s.job.group.maxExpireAt = g.maxExpireAt;
            const nowSec = Math.floor(this.now() / 1000);
            if (g.maxExpireAt && g.expireAt && g.expireAt >= g.maxExpireAt) {
              s.job._handoffNextRefreshAt = Infinity;
            } else if (g.expireAt) {
              s.job._handoffNextRefreshAt = Math.max(nowSec + 60, g.expireAt - s.job.options.handoffRefreshBeforeSec);
            }
          }
          shouldReschedule = true;
        } catch (e) {
          if (this._gen !== gen || this.s !== s || s.job) return;
          // 明确不支持（旧 Relay 404/405）或阻断性错误停止保活；瞬时网络/限流抖动做有界重试（60s，最多 5 次）
          if (e instanceof RelayError) {
            if ((e.status === 404 && (e.code === 'not_found' || e.code === 'http_404'))
                || e.status === 405
                || GROUP_BLOCKING_CODES.has(e.code)) {
              g.selectRefreshStopped = true;
              return;
            }
          }
          g.selectRefreshFails = (g.selectRefreshFails || 0) + 1;
          if (g.selectRefreshFails <= 5) {
            g.selectNextRefreshAt = this.now() + 60000;
            nextRetryMs = 60000;
            shouldReschedule = true;
          } else {
            g.selectRefreshStopped = true;
          }
        } finally {
          if (g.selectRefreshInFlight === req) g.selectRefreshInFlight = null;
          if (s.job && s.job._refreshPromise === req) s.job._refreshPromise = null;
        }
        if (shouldReschedule && this._gen === gen && this.s === s && !s.job && this._isSelectSessionView()) {
          this._scheduleSelectHandoffRefresh(nextRetryMs);
        }
      })();
      g.selectRefreshInFlight = req;
      await req;
    }, delayMs);
    if (timer && typeof timer.unref === 'function') timer.unref();
    this._selectRefreshTimer = timer;
  }

  _fresh() {
    return {
      inputText: '', relayInput: '', confirmedRelayBase: null, needRelay: false, link: null, relay: null, meta: null, keys: null,
      manifest: null, legacy: false, tree: null, selection: null, expanded: new Set(), job: null,
      targetCid: null, verifiedCid: null, followPageCid: true,
      pickerCid: '0', pickerPath: [], pickerDirs: null, pickerLoading: false, pickerError: '',
      pickerTruncated: false, pickerUnsafeCidCount: 0,
      starting: false, error: '',
      // 群组单帖交接：{groupId, postId, handoffToken, encKey, macKey, post, expireAt, maxExpireAt, receivedAt}；card 为解密后的帖子卡片
      group: null, card: null, groupError: '',
    };
  }

  /** 换成新的状态（丢弃当前链接 / 任务），释放大清单/虚拟滚动/隐藏 DOM 引用，并让进行中的异步步骤作废。 */
  _reset(keep = {}) {
    this._clearSelectRefreshTimer();
    this._stopCidWatch();
    this._gen++;
    this._pickerGen++;
    this._pathGen++;
    this._startGen++;
    this._selectControls = null;
    this._treeVisible = null;
    this._treeRange = null;
    this.checkRefs = null;
    this.treeEl = null;
    this.treeInnerEl = null;
    this.treeRowsEl = null;
    this.summaryEl = null;
    this.progressEntries = null;
    this._progressRange = null;
    this.rowMap = null;
    this.progressListEl = null;
    this.progressInnerEl = null;
    this.progressRowsEl = null;
    this.progressSummary = null;
    this.progressBar = null;
    this.progressState = null;
    if (this.bodyEl) this.bodyEl.replaceChildren();
    if (this.footEl) this.footEl.replaceChildren();
    this.s = { ...this._fresh(), ...keep };
  }

  /** 开始一个异步步骤：返回 stale()，await 之后调用，为 true 表示用户已经换了链接 / 状态。 */
  _begin() {
    const gen = ++this._gen;
    const s = this.s;
    return () => gen !== this._gen || s !== this.s;
  }

  /** 目录选择器独立代号：不触碰会话 _gen，避免打断勾选页群交接令牌保活。 */
  _beginPicker() {
    const gen = ++this._pickerGen;
    const s = this.s;
    return () => gen !== this._pickerGen || s !== this.s;
  }

  /** 导入任务正在进行：离开 / 刷新页面会中断它。 */
  isBusy() {
    return !!(this.s.job && this.s.job.state === 'running');
  }

  /** window 的 beforeunload：任务进行中时让浏览器弹出「确定离开？」。 */
  onBeforeUnload(ev) {
    if (!this.isBusy()) return undefined;
    const msg = '秒传导入任务正在进行，离开或刷新页面会中断任务';
    ev.preventDefault();
    ev.returnValue = msg; // 旧版 Chrome 需要设置 returnValue
    return msg;
  }

  intervalMs() {
    const v = Number(this.settings.get('intervalMs', DEFAULTS.intervalMs));
    return Number.isFinite(v) && v >= 0 ? v : DEFAULTS.intervalMs;
  }

  // ── 外壳 ───────────────────────────────────────────────────────────────

  mount() {
    this.host = h('div', { id: 'dc115-rapid-host' });
    const root = this.host.attachShadow({ mode: 'closed' });
    this.fab = h('button', { class: 'fab', type: 'button', onclick: () => this.open() }, '秒传导入');
    this.noticeTitleEl = h('div', { class: 'notice-title' });
    this.noticeBodyEl = h('div', { class: 'notice-body' });
    this.noticeFootEl = h('div', { class: 'notice-foot' });
    this.noticeEl = h('div', { class: 'notice', role: 'status', hidden: true },
      h('div', { class: 'notice-head' }, this.noticeTitleEl,
        h('button', { class: 'icon', type: 'button', title: '关闭', onclick: () => this.dismissLoginNotice() }, '×')),
      this.noticeBodyEl, this.noticeFootEl);
    this.titleEl = h('div', { class: 'title' }, 'dc115 秒传导入');
    this.bodyEl = h('div', { class: 'body' });
    this.footEl = h('div', { class: 'foot' });
    this.settingsBtn = h('button', { class: 'icon', type: 'button', title: '设置', onclick: () => this.showSettings() }, '设置');
    const head = h('div', { class: 'head' }, this.titleEl,
      this.settingsBtn,
      h('button', { class: 'icon', type: 'button', title: '关闭', onclick: () => this.close() }, '×'));
    this._bindDrag(head);
    this.dialogEl = h('div', { class: 'dialog', role: 'dialog' }, head, this.bodyEl, this.footEl);
    this.overlay = h('div', { class: 'overlay', hidden: true }, this.dialogEl);
    if (typeof ResizeObserver === 'function') {
      try {
        this._resizeObserver = new ResizeObserver(() => this._clampOverlayToViewport());
        this._resizeObserver.observe(this.dialogEl);
      } catch (e) {
        this._resizeObserver = null;
      }
    }
    root.append(h('style', { text: CSS }), this.fab, this.noticeEl, this.overlay);
    (document.body || document.documentElement).append(this.host);
  }

  _bindDrag(head) {
    if (typeof window === 'undefined' || typeof head.addEventListener !== 'function') return;
    const isBtnTarget = (t) => !!(t && ((typeof t.closest === 'function' && t.closest('button')) || t.tagName === 'BUTTON'));
    const begin = (ev, usePointer) => {
      if (ev.button !== 0 || isBtnTarget(ev.target)) return;
      if (usePointer && ev.isPrimary === false) return;
      if (typeof this.overlay.getBoundingClientRect !== 'function') return;
      if (this._abortDrag) this._abortDrag();
      const rect = this.overlay.getBoundingClientRect();
      const startX = ev.clientX;
      const startY = ev.clientY;
      const origLeft = rect.left;
      const origTop = rect.top;
      const pointerId = usePointer ? ev.pointerId : null;
      if (usePointer && typeof head.setPointerCapture === 'function' && pointerId !== undefined) {
        try { head.setPointerCapture(pointerId); } catch (e) { /* ignore */ }
      }
      const applyPos = (clientX, clientY) => {
        const curRect = this.overlay.getBoundingClientRect();
        const w = curRect.width || rect.width;
        const hgt = curRect.height || rect.height;
        const maxX = Math.max(0, (window.innerWidth || 800) - w);
        const maxY = Math.max(0, (window.innerHeight || 600) - hgt);
        const nx = Math.min(maxX, Math.max(0, origLeft + clientX - startX));
        const ny = Math.min(maxY, Math.max(0, origTop + clientY - startY));
        this._customPos = true;
        this.overlay.style.left = `${nx}px`;
        this.overlay.style.top = `${ny}px`;
        this.overlay.style.right = 'auto';
        this.overlay.style.bottom = 'auto';
      };
      const onMove = (me) => {
        if (usePointer && pointerId !== undefined && me.pointerId !== pointerId) return;
        applyPos(me.clientX, me.clientY);
      };
      const stop = () => {
        this._abortDrag = null;
        if (usePointer) {
          head.removeEventListener('pointermove', onMove);
          head.removeEventListener('pointerup', stop);
          head.removeEventListener('pointercancel', stop);
          head.removeEventListener('lostpointercapture', stop);
          if (typeof head.releasePointerCapture === 'function' && pointerId !== undefined) {
            try { head.releasePointerCapture(pointerId); } catch (e) { /* ignore */ }
          }
        } else {
          window.removeEventListener('mousemove', onMove);
          window.removeEventListener('mouseup', stop);
        }
        window.removeEventListener('blur', stop);
      };
      this._abortDrag = stop;
      if (usePointer) {
        head.addEventListener('pointermove', onMove);
        head.addEventListener('pointerup', stop);
        head.addEventListener('pointercancel', stop);
        head.addEventListener('lostpointercapture', stop);
      } else {
        window.addEventListener('mousemove', onMove);
        window.addEventListener('mouseup', stop);
      }
      window.addEventListener('blur', stop);
      if (typeof ev.preventDefault === 'function') ev.preventDefault();
    };
    if (typeof PointerEvent !== 'undefined' && typeof head.setPointerCapture === 'function') {
      head.addEventListener('pointerdown', (ev) => begin(ev, true));
    } else {
      head.addEventListener('mousedown', (ev) => begin(ev, false));
    }
  }

  _clampOverlayToViewport() {
    if (!this._customPos || !this.overlay || this.overlay.hidden) return;
    if (typeof window === 'undefined' || typeof this.overlay.getBoundingClientRect !== 'function') return;
    const rect = this.overlay.getBoundingClientRect();
    const maxX = Math.max(0, (window.innerWidth || 800) - rect.width);
    const maxY = Math.max(0, (window.innerHeight || 600) - rect.height);
    const nx = Math.min(maxX, Math.max(0, rect.left));
    const ny = Math.min(maxY, Math.max(0, rect.top));
    this.overlay.style.left = `${nx}px`;
    this.overlay.style.top = `${ny}px`;
    this.overlay.style.right = 'auto';
    this.overlay.style.bottom = 'auto';
  }

  onViewportResize() {
    this._clampOverlayToViewport();
    if (this.overlay && !this.overlay.hidden) {
      if (this.view === 'select') this._renderTreeSlice(false);
      else if (this.view === 'progress') this._renderProgressSlice(false);
    }
  }

  onPageHidden() {
    this._stopCidWatch();
  }

  onPageVisible() {
    if (this.view === 'select' && this.overlay && !this.overlay.hidden && this.s.followPageCid) {
      this.syncPageCid();
      this._startCidWatch();
    }
    this.checkPendingLogin({ silent: true });
  }

  async _checkLogin() {
    try {
      if (typeof this.api.probeLogin === 'function') await this.api.probeLogin();
      else await this.api.login();
      return this.isPortalPage() ? { status: 'portal' } : { status: 'logged_in' };
    } catch (e) {
      if (e instanceof AuthExpiredError) return { status: 'logged_out', error: e };
      return { status: 'error', error: e };
    }
  }

  _describeIncoming(opts) {
    if (opts.group !== undefined) {
      const handoff = decodeHandoff(opts.group);
      let relay = null;
      if (!handoff.error) {
        try {
          relay = new RelayClient({ request: this.request, base: handoff.relay });
        } catch (e) {
          relay = null;
        }
      }
      if (!relay) return { valid: false, kind: 'group', error: '群组交接链接无效或不完整，请回到群组网页重新发起秒存' };
      return { valid: true, kind: 'group', value: opts.group, relayHost: relay.host, label: `来自 ${relay.host} 的群组帖子` };
    }
    const r = parseShareInput(opts.text);
    if (r.error) return { valid: false, kind: 'link', error: linkErrorText(r) };
    // 普通短链 / dc115:// 只解析首行，暂存时只保留首行，避免无关尾随内容落盘
    const value = r.kind === 'legacy'
      ? String(opts.text || '')
      : String(opts.text || '').replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '').split(/\r?\n/)[0].replace(/^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g, '');
    const host = this._relayHostFor(value);
    return { valid: true, kind: 'link', value, relayHost: host, label: host ? `来自 ${host} 的分享链接` : '待导入的分享链接' };
  }

  _clearPendingExpiryTimer() {
    if (this._pendingExpiryTimer !== null) {
      this._clearTimeout(this._pendingExpiryTimer);
      this._pendingExpiryTimer = null;
    }
  }

  _schedulePendingExpiryTimer(p) {
    this._clearPendingExpiryTimer();
    if (!p || !p.opts || !Number.isSafeInteger(p.savedAt) || p.savedAt <= 0) return;
    const delayMs = Math.max(0, (p.savedAt + PENDING_HANDOFF_TTL_MS) - this.now());
    const timer = this._setTimeout(() => {
      this._pendingExpiryTimer = null;
      if (this._pendingLogin !== p) return;
      if (p.id) clearPendingHandoff(this.settings, p.id);
      this._hideLoginNotice();
    }, delayMs);
    if (timer && typeof timer.unref === 'function') timer.unref();
    this._pendingExpiryTimer = timer;
  }

  _hideLoginNotice() {
    this._clearPendingExpiryTimer();
    this._pendingLogin = null;
    this.noticeEl.hidden = true;
    this.updateFab();
  }

  dismissLoginNotice() {
    const p = this._pendingLogin;
    if (!this._inflightIncoming) this._loginGen++;
    if (p && p.id) clearPendingHandoff(this.settings, p.id);
    this._hideLoginNotice();
  }

  _renderLoginNotice() {
    const p = this._pendingLogin;
    if (!p) {
      this.noticeEl.hidden = true;
      this.updateFab();
      return;
    }
    let title;
    const body = [];
    const foot = [];
    if (p.mode === 'invalid') {
      title = '无法打开链接';
      body.push(h('div', { class: 'error' }, p.feedback));
      foot.push(btn('关闭', () => this.dismissLoginNotice()));
    } else if (p.mode === 'portal') {
      title = '请先进入 115 网盘页面';
      body.push(h('div', {}, p.opts
        ? (p.persisted
          ? `检测到已登录 115，但当前仍停留在入口页。已暂存${p.label}，请先点击「进入115生活」进入网盘页面，进入后将自动继续。`
          : `检测到已登录 115，但当前仍停留在入口页。无法将${p.label}写入油猴存储，仅保留在当前页面；刷新或跳转后需重新打开链接。`)
        : '检测到已登录 115，但当前仍停留在入口页。请先点击「进入115生活」进入网盘页面后再使用秒传导入。'));
      if (p.warn) body.push(h('div', { class: 'warn' }, p.warn));
      if (p.feedback) body.push(h('div', { class: 'error' }, p.feedback));
      const enter = btn('进入115生活', () => (this.enterPortal ? this.enterPortal() : this.checkPendingLogin({ silent: false })), 'primary');
      foot.push(btn(p.opts ? '取消' : '关闭', () => this.dismissLoginNotice()), enter);
    } else if (p.mode === 'logged_out') {
      title = '请先登录 115 网页版';
      body.push(h('div', {}, p.opts
        ? (p.persisted
          ? `已暂存${p.label}，请先在当前页面扫码或登录 115 账号，登录后将自动继续。`
          : `无法将${p.label}写入油猴存储，仅保留在当前页面；请先登录账号并点击「我已登录，继续」（刷新页面后需重新打开链接）。`)
        : '请先在当前页面扫码或登录 115 账号，登录后即可使用秒传导入。'));
      if (p.warn) body.push(h('div', { class: 'warn' }, p.warn));
      if (p.feedback) body.push(h('div', { class: 'error' }, p.feedback));
      const label = p.checking ? '检测中…' : (p.opts ? '我已登录，继续' : '我已登录');
      const primary = btn(label, () => this.checkPendingLogin({ silent: false }), 'primary');
      if (p.checking) primary.disabled = true;
      foot.push(btn(p.opts ? '取消' : '关闭', () => this.dismissLoginNotice()), primary);
    } else {
      title = '无法确认 115 登录状态';
      body.push(h('div', {}, p.opts
        ? `已保留${p.label}（仅保存在当前页面内存），检查 115 登录状态时出错；若确认已登录，可直接打开或重试检测。`
        : '检查 115 登录状态时出错；若确认已登录，可直接打开或重试检测。'));
      if (p.warn) body.push(h('div', { class: 'warn' }, p.warn));
      if (p.feedback) body.push(h('div', { class: 'error' }, p.feedback));
      const primary = btn(p.checking ? '检测中…' : '重试检测', () => this.checkPendingLogin({ silent: false }), 'primary');
      if (p.checking) primary.disabled = true;
      foot.push(
        btn(p.opts ? '取消' : '关闭', () => this.dismissLoginNotice()),
        btn('仍要打开', () => this._forceOpenPending()),
        primary,
      );
    }
    this.noticeTitleEl.textContent = title;
    this.noticeBodyEl.replaceChildren(...body);
    this.noticeFootEl.replaceChildren(...foot);
    this.noticeEl.hidden = false;
    this.updateFab();
  }

  _guardActiveJobForIncoming(opts) {
    if (this.s.starting || (this.s.job && this.s.job.state === 'running')) {
      this.flash('当前导入任务还在进行，新收到的链接未打开，请等它结束（或取消）后再试');
      return 'running';
    }
    if (this.s.job && this.s.job.unfinishedCount() > 0) {
      if (opts) this.open(opts);
      return 'unfinished';
    }
    return null;
  }

  _persistPendingRecord(p) {
    if (!p || !p.opts || p.id) return;
    const info = this._describeIncoming(p.opts);
    if (!info.valid) return;
    const rec = writePendingHandoff(this.settings, info.kind, info.value, this.now());
    p.savedAt = rec.savedAt;
    if (rec.persisted) {
      p.id = rec.id;
      p.persisted = true;
      p.warn = '';
    } else {
      p.id = null;
      p.persisted = false;
      p.warn = rec.reason === 'oversize'
        ? '链接内容超过暂存上限，仅保留在当前页面，刷新后会丢失。'
        : '油猴存储写入失败，仅保留在当前页面，刷新后会丢失。';
    }
    this._schedulePendingExpiryTimer(p);
  }

  _forceOpenPending() {
    const p = this._pendingLogin;
    if (!p) return undefined;
    if (this._guardActiveJobForIncoming(p.opts)) return undefined;
    // P1-1：「仍要打开」同样校验 TTL 与跨标签记录一致性，防止打开已过期或已被他标签消费的旧载荷
    if (p.id) {
      const stored = readPendingHandoff(this.settings, this.now());
      if (!stored || stored.id !== p.id) {
        this._hideLoginNotice();
        return undefined;
      }
      if (!clearPendingHandoff(this.settings, p.id)) {
        this._hideLoginNotice();
        return undefined;
      }
    } else if (p.opts && Number.isSafeInteger(p.savedAt) && p.savedAt > 0
        && this.now() - p.savedAt > PENDING_HANDOFF_TTL_MS) {
      this._hideLoginNotice();
      return undefined;
    }
    this._loginGen++;
    this._hideLoginNotice();
    this.overlay.hidden = false;
    return p.opts ? this._openIncoming(p.opts) : this.showInput();
  }

  _holdForLogin(opts, checkResult) {
    this._stopCidWatch();
    this.overlay.hidden = true;
    const mode = checkResult.status === 'portal' ? 'portal' : checkResult.status === 'logged_out' ? 'logged_out' : 'check_error';
    if (opts && (opts.text !== undefined || opts.group !== undefined)) {
      const info = this._describeIncoming(opts);
      if (!info.valid) {
        this._clearPendingExpiryTimer();
        this._pendingLogin = {
          id: null,
          opts: null,
          label: '',
          savedAt: 0,
          persisted: false,
          warn: '',
          mode: 'invalid',
          checking: false,
          feedback: info.error,
        };
        this._renderLoginNotice();
        return;
      }
      this._reset();
      this.view = 'input';
      const normalizedOpts = opts.group !== undefined ? { ...opts } : { ...opts, text: info.value };
      // check_error（网络异常）无需跨页刷新恢复，敏感载荷仅留内存，不落盘到 GM 存储
      if (mode === 'check_error') {
        const p = {
          id: null,
          opts: normalizedOpts,
          label: info.label,
          savedAt: Math.floor(this.now()),
          persisted: false,
          warn: '',
          mode,
          checking: false,
          feedback: errText(checkResult.error),
        };
        this._pendingLogin = p;
        this._schedulePendingExpiryTimer(p);
        this._renderLoginNotice();
        return;
      }
      const rec = writePendingHandoff(this.settings, info.kind, info.value, this.now());
      const p = {
        id: rec.persisted ? rec.id : null,
        opts: normalizedOpts,
        label: info.label,
        savedAt: rec.savedAt,
        persisted: rec.persisted,
        warn: rec.persisted ? '' : (rec.reason === 'oversize'
          ? '链接内容超过暂存上限，仅保留在当前页面，刷新后会丢失。'
          : '油猴存储写入失败，仅保留在当前页面，刷新后会丢失。'),
        mode,
        checking: false,
        feedback: '',
      };
      this._pendingLogin = p;
      this._schedulePendingExpiryTimer(p);
      this._renderLoginNotice();
      return;
    }
    this._clearPendingExpiryTimer();
    this._pendingLogin = {
      id: null,
      opts: null,
      label: '',
      savedAt: 0,
      persisted: false,
      warn: '',
      mode,
      checking: false,
      feedback: checkResult.status === 'error' ? errText(checkResult.error) : '',
    };
    this._renderLoginNotice();
  }

  async _openIncomingChecked(opts) {
    const gen = ++this._loginGen;
    const run = (async () => {
      const res = await this._checkLogin();
      if (gen !== this._loginGen) return undefined;
      if (this._guardActiveJobForIncoming(opts)) return undefined;
      if (res.status !== 'logged_in') {
        this._holdForLogin(opts, res);
        return undefined;
      }
      // 只清理本标签自己此前持有的 pendingLogin（带 expectedId），绝不无条件清全局暂存
      if (this._pendingLogin && this._pendingLogin.id) {
        clearPendingHandoff(this.settings, this._pendingLogin.id);
      }
      this._hideLoginNotice();
      this.overlay.hidden = false;
      return this._openIncoming(opts);
    })();
    const slot = { gen, promise: run };
    this._inflightIncoming = slot;
    try {
      return await run;
    } finally {
      if (this._inflightIncoming === slot) this._inflightIncoming = null;
    }
  }

  async resumePendingHandoff() {
    if (this._inflightIncoming || this._guardActiveJobForIncoming(null)) return undefined;
    const stored = readPendingHandoff(this.settings, this.now());
    if (!stored) return undefined;
    return this._resumeStoredHandoff(stored);
  }

  async _resumeStoredHandoff(stored) {
    const opts = stored.kind === 'group'
      ? { group: stored.value, fromHash: true }
      : { text: stored.value, auto: true, fromHash: true };
    const info = this._describeIncoming(opts);
    if (!info.valid) {
      clearPendingHandoff(this.settings, stored.id);
      return undefined;
    }
    const gen = ++this._loginGen;
    const res = await this._checkLogin();
    if (gen !== this._loginGen) return undefined;
    if (this._guardActiveJobForIncoming(opts)) return undefined;
    const latest = readPendingHandoff(this.settings, this.now());
    if (!latest || latest.id !== stored.id) {
      this._hideLoginNotice();
      return undefined;
    }
    if (res.status === 'logged_in') {
      if (!clearPendingHandoff(this.settings, stored.id)) {
        this._hideLoginNotice();
        return undefined;
      }
      this._hideLoginNotice();
      this.overlay.hidden = false;
      return this._openIncoming(opts);
    }
    this._stopCidWatch();
    this.overlay.hidden = true;
    this._reset();
    this.view = 'input';
    const p = {
      id: stored.id,
      opts,
      label: info.label,
      savedAt: stored.savedAt,
      persisted: true,
      warn: '',
      mode: res.status === 'portal' ? 'portal' : res.status === 'logged_out' ? 'logged_out' : 'check_error',
      checking: false,
      feedback: res.status === 'error' ? errText(res.error) : '',
    };
    this._pendingLogin = p;
    this._schedulePendingExpiryTimer(p);
    this._renderLoginNotice();
    return undefined;
  }

  async checkPendingLogin({ silent = false } = {}) {
    if (this._inflightIncoming) return undefined;
    const p = this._pendingLogin;
    if (!p || p.mode === 'invalid' || p.checking) return undefined;
    if (silent && !this.overlay.hidden) return undefined;
    if (p.id) {
      const stored = readPendingHandoff(this.settings, this.now());
      if (!stored || stored.id !== p.id) {
        this._hideLoginNotice();
        return undefined;
      }
    } else if (p.opts && Number.isSafeInteger(p.savedAt) && p.savedAt > 0
        && this.now() - p.savedAt > PENDING_HANDOFF_TTL_MS) {
      this._hideLoginNotice();
      return undefined;
    }
    const prevMode = p.mode;
    p.checking = true;
    const gen = ++this._loginGen;
    if (!silent) {
      p.feedback = '';
      this._renderLoginNotice();
    }
    const res = await this._checkLogin();
    if (gen !== this._loginGen || this._pendingLogin !== p) return undefined;
    p.checking = false;
    if (p.id) {
      const stored = readPendingHandoff(this.settings, this.now());
      if (!stored || stored.id !== p.id) {
        this._hideLoginNotice();
        return undefined;
      }
    } else if (p.opts && Number.isSafeInteger(p.savedAt) && p.savedAt > 0
        && this.now() - p.savedAt > PENDING_HANDOFF_TTL_MS) {
      this._hideLoginNotice();
      return undefined;
    }
    if (res.status === 'logged_in') {
      if (this._guardActiveJobForIncoming(p.opts)) return undefined;
      if (p.id && !clearPendingHandoff(this.settings, p.id)) {
        this._hideLoginNotice();
        return undefined;
      }
      this._hideLoginNotice();
      this.overlay.hidden = false;
      return p.opts ? this._openIncoming(p.opts) : this.showInput();
    }
    if (res.status === 'portal') {
      p.mode = 'portal';
      p.feedback = '';
      if (p.opts && !p.id) this._persistPendingRecord(p);
      if (!silent || prevMode !== 'portal') this._renderLoginNotice();
      return undefined;
    }
    if (res.status === 'logged_out') {
      p.mode = 'logged_out';
      if (p.opts && !p.id) this._persistPendingRecord(p);
      if (!silent) {
        p.feedback = '尚未检测到 115 登录，请先扫码或登录账号后再试';
        this._renderLoginNotice();
      } else if (prevMode !== 'logged_out') {
        p.feedback = '';
        this._renderLoginNotice();
      }
      return undefined;
    }
    p.mode = 'check_error';
    if (!silent || prevMode !== 'check_error') {
      p.feedback = errText(res.error);
      this._renderLoginNotice();
    }
    return undefined;
  }

  /**
   * @param {object} [opts]
   * @param {string} [opts.text] 要打开的链接（替换当前状态）
   * @param {string} [opts.group] 群组单帖交接载荷（#dc115g= 之后的部分，替换当前状态；总是先确认 Relay）
   * @param {boolean} [opts.auto] 立即解析
   * @param {boolean} [opts.fromHash] 链接来自页面地址 #dc115=…（任何网页都能构造）：连接 Relay 前先让用户确认
   * @param {'settings'} [opts.view]
   */
  async open(opts = {}) {
    if (opts.view === 'settings') {
      const standalone = this.overlay.hidden;
      this.overlay.hidden = false;
      return this.showSettings({ standalone });
    }
    const job = this.s.job;
    if (opts.text !== undefined || opts.group !== undefined) {
      if (this.s.starting || (job && job.state === 'running')) {
        this.overlay.hidden = false;
        if (job) this.showProgress();
        this.flash('当前导入任务还在进行，请等它结束（或取消）后再打开新的分享链接');
        return undefined;
      }
      const left = job ? job.unfinishedCount() : 0;
      if (left) {
        const s = this.s;
        this.overlay.hidden = false;
        return this.showConfirm('打开新的分享链接', [
          `当前导入任务还有 ${left} 项没有完成（等待、失败、${job.statusLabel('share_offline')}或登录失效）。`,
          '打开新的分享链接会放弃这个任务（已经导入到 115 的文件不受影响）。是否继续？',
        ], {
          cancel: '保留当前任务',
          ok: '放弃并打开新链接',
          onCancel: () => this.showProgress(),
          onOk: () => {
            if (this.s !== s) return undefined;
            this._reset();
            this.updateFab();
            this.setView('input', 'dc115 秒传导入', [h('div', { class: 'note' }, '正在检查 115 登录状态…')], []);
            return this._openIncomingChecked(opts);
          },
        });
      }
      return this._openIncomingChecked(opts);
    }
    // P0-1：若已有在途的新链接登录检查，无参点击 FAB 直接复用，不再递增 _loginGen 误作废交接
    if (this._inflightIncoming) return this._inflightIncoming.promise;
    if (this.s.job) {
      if (this._pendingLogin && this._pendingLogin.mode === 'invalid') this._hideLoginNotice();
      this.overlay.hidden = false;
      return this.showProgress();
    }
    if (this.view === 'select' || this.view === 'picker' || this.view === 'password' || (this.view === 'group' && this.s.group)) {
      if (this._pendingLogin && this._pendingLogin.mode === 'invalid') this._hideLoginNotice();
      this.overlay.hidden = false;
      return this.render();
    }
    if (this._pendingLogin) {
      if (this._pendingLogin.mode === 'invalid') {
        this.dismissLoginNotice();
      } else {
        return this.checkPendingLogin({ silent: false });
      }
    }
    const stored = readPendingHandoff(this.settings, this.now());
    if (stored) return this._resumeStoredHandoff(stored);
    const gen = ++this._loginGen;
    const res = await this._checkLogin();
    if (gen !== this._loginGen) return undefined;
    if (this._inflightIncoming) return undefined;
    if (res.status !== 'logged_in') {
      this._holdForLogin(null, res);
      return undefined;
    }
    this._hideLoginNotice();
    this.overlay.hidden = false;
    return this.showInput();
  }

  _openIncoming(opts) {
    return opts.group !== undefined ? this._openGroup(opts.group) : this._openLink(opts);
  }

  _openLink({ text, auto, fromHash }) {
    this._reset({ inputText: text });
    if (auto && fromHash) {
      const relayBase = this._relayBaseFor(text);
      if (relayBase) {
        const u = new URL(relayBase);
        const s = this.s;
        s.confirmedRelayBase = relayBase;
        const lines = [
          `来自网页的分享链接，将连接 Relay：${u.host}，是否继续？`,
          ...(u.protocol === 'http:' ? ['注意：该 Relay 使用未加密的 HTTP 连接（http://）。'] : []),
          '只有确认后才会向这个地址发送请求。不认识这个地址请点“取消”。',
        ];
        return this.showConfirm('打开分享链接', lines, {
          cancel: '取消',
          ok: '继续',
          onCancel: () => (this.s === s ? this.showInput() : undefined),
          onOk: () => (this.s === s ? this.parse() : undefined),
        });
      }
    }
    this.showInput();
    if (auto) return this.parse();
    return undefined;
  }

  /** parse() 会连接的规范化 Relay base；不会发请求（链接无效 / 旧格式 / 缺 Relay 地址）时返回 null。 */
  _relayBaseFor(text) {
    const r = parseShareInput(text);
    if (r.error || r.kind === 'legacy') return null;
    const base = r.relay || this.settings.get('relayUrl', '');
    if (!base) return null;
    try {
      return normalizeRelayBase(base);
    } catch (e) {
      return null;
    }
  }

  /** parse() 会连接的 Relay 主机；不会发请求（链接无效 / 旧格式 / 缺 Relay 地址）时返回 null。 */
  _relayHostFor(text) {
    const base = this._relayBaseFor(text);
    if (!base) return null;
    try {
      return new URL(base).host;
    } catch (e) {
      return null;
    }
  }

  // ── 群组单帖交接（#dc115g=，GROUPS_PROTOCOL.md §8） ──────────────────────

  /** 解码交接载荷 → 确认 Relay 主机名（确认之前不发任何请求）→ loadGroupPost()。 */
  _openGroup(text) {
    this._reset();
    const handoff = decodeHandoff(text);
    let relay = null;
    if (!handoff.error) {
      try {
        relay = new RelayClient({ request: this.request, base: handoff.relay });
      } catch (e) {
        relay = null;
      }
    }
    if (!relay) return this.showInput('群组交接链接无效或不完整，请回到群组网页重新发起秒存');
    const s = this.s;
    s.relay = relay;
    s.group = {
      groupId: handoff.group_id, postId: handoff.post_id, handoffToken: handoff.handoff_token,
      encKey: handoff.enc_key, macKey: handoff.mac_key, post: null,
      receivedAt: Math.floor(this.now() / 1000), expireAt: null, maxExpireAt: null,
    };
    return this.showConfirm('群组帖子秒存', [
      `来自群组网页的单帖秒存，将连接 Relay：${relay.host}，是否继续？`,
      '只有确认后才会向这个地址发送请求。不认识这个地址请点“取消”。',
    ], {
      cancel: '取消',
      ok: '继续',
      onCancel: () => (this.s === s ? this.showInput() : undefined), // showInput 会丢掉交接状态（密钥与令牌）
      onOk: () => (this.s === s ? this.loadGroupPost() : undefined),
    });
  }

  /** 拉取帖子 → 防回滚检查 → 解密校验卡片与清单 → 勾选页。 */
  async loadGroupPost() {
    const stale = this._begin();
    const s = this.s;
    const g = s.group;
    if (!g) return this.showInput();
    s.groupError = '';
    this.showGroupStatus();
    try {
      const post = await s.relay.getGroupPost(g.groupId, g.postId, g.handoffToken);
      if (stale()) return undefined;
      const seen = seenRevision(this.settings, s.relay.base, g.groupId, g.postId);
      if (post.revision < seen) {
        throw new Error(`Relay 返回的帖子是第 ${post.revision} 版，比本机之前见过的第 ${seen} 版更旧（可能被回滚），已拒绝`);
      }
      const { card, manifest } = await openGroupPost(g.encKey, {
        groupId: g.groupId,
        postId: g.postId,
        authorMemberId: post.author_member_id,
        revision: post.revision,
        encryptedCard: post.encrypted_card,
        encryptedManifest: post.encrypted_manifest,
      });
      if (stale()) return undefined;
      rememberRevision(this.settings, s.relay.base, g.groupId, g.postId, post.revision);
      const count = (v) => (Number.isSafeInteger(v) && v >= 0 ? v : null);
      g.post = {
        seq: count(post.seq), revision: post.revision, onlineSeeders: count(post.online_seeders),
        invalidReports: count(post.invalid_reports),
      };
      if (Number.isSafeInteger(post.handoff_expire_at) && post.handoff_expire_at > 0) {
        g.expireAt = post.handoff_expire_at;
      }
      if (Number.isSafeInteger(post.handoff_max_expire_at) && post.handoff_max_expire_at > 0) {
        g.maxExpireAt = post.handoff_max_expire_at;
      }
      s.card = card;
      s.manifest = manifest;
      return this.showSelect();
    } catch (e) {
      if (stale()) return undefined;
      s.groupError = `读取群组帖子失败：${errText(e)}`;
      return this.showGroupStatus();
    }
  }

  /** 群组帖子加载中 / 出错（view = 'group'）。关掉对话框再打开时原样显示。 */
  showGroupStatus() {
    const s = this.s;
    if (!s.group) return this.showInput();
    const relayInfo = h('div', { class: 'info' }, h('span', {}, 'Relay：', h('b', {}, s.relay.host)));
    if (!s.groupError) {
      return this.setView('group', '群组帖子秒存', [
        relayInfo, h('div', { class: 'note' }, `正在连接 Relay（${s.relay.host}）读取群组帖子…`),
      ], []);
    }
    return this.setView('group', '群组帖子秒存', [
      relayInfo,
      h('div', { class: 'error' }, s.groupError),
      h('div', { class: 'note' }, '交接令牌 30 分钟内有效；过期或无法读取时，请回到群组网页重新发起秒存。'),
    ], [btn('返回', () => this.showInput()), btn('重试', () => this.loadGroupPost(), 'primary')]);
  }

  showConfirm(title, lines, { ok, cancel, onOk, onCancel }) {
    this.setView('confirm', title, lines.map((line) => h('div', { class: 'note' }, line)),
      [btn(cancel, onCancel), btn(ok, onOk, 'primary')]);
  }

  close() {
    if (this._abortDrag) this._abortDrag();
    this._stopCidWatch();
    this._pathGen++;
    this._startGen++;
    this.overlay.hidden = true;
    this._settingsStandalone = false;
    if (this.view === 'settings') this.view = this._settingsBack || 'input';
    if (this.view === 'confirm' && this.s.group && !this.s.job) this._reset();
  }

  render() {
    const views = {
      input: () => this.showInput(), password: () => this.showPassword(), select: () => this.showSelect(),
      picker: () => this.showFolderPicker(this.s.pickerCid),
      progress: () => this.showProgress(), settings: () => this.showSettings(), group: () => this.showGroupStatus(),
    };
    return (views[this.view] || views.input)();
  }

  setView(view, title, body, foot) {
    if (view !== 'select') {
      this._selectControls = null;
      this._stopCidWatch();
      this._pathGen++;
    }
    this.view = view;
    if (this.settingsBtn) this.settingsBtn.hidden = (view === 'confirm');
    this.titleEl.textContent = title;
    this.bodyEl.replaceChildren(...body.filter(Boolean));
    this.footEl.replaceChildren(...foot.filter(Boolean));
    this._clampOverlayToViewport();
  }

  flash(text) {
    const el = h('div', { class: 'warn' }, text);
    this.bodyEl.prepend(el);
    this._clampOverlayToViewport();
  }

  showLoading(text) {
    this.setView(this.view, this.titleEl.textContent, [h('div', { class: 'note' }, text)], []);
  }

  // ── 1. 输入链接 ────────────────────────────────────────────────────────

  showInput(error) {
    // 输入页只处理分享链接：回到这里就丢掉群组交接状态（帖子密钥与交接令牌不再留在内存里）
    if (this.s.group && !this.s.job) this._reset();
    const ta = h('textarea', {
      rows: 5,
      placeholder: '粘贴分享链接，例如：\nhttps://relay.example.com/s/aB3k9Xm2Qp7Z#k=…\ndc115://aB3k9Xm2Qp7Z#…\n或旧格式（每行一条）：115://路径|大小|sha1[|preid]',
    });
    ta.value = this.s.inputText;
    ta.addEventListener('input', () => {
      this.s.inputText = ta.value;
    });
    let relayField = null;
    if (this.s.needRelay) {
      const input = h('input', { class: 'text', type: 'text', placeholder: 'https://relay.example.com' });
      input.value = this.s.relayInput || this.settings.get('relayUrl', '') || '';
      input.addEventListener('input', () => {
        this.s.relayInput = input.value;
      });
      relayField = h('label', { class: 'field' }, h('span', {}, 'Relay 地址（此链接没有附带，可在“设置”里保存默认值）'), input);
    }
    const msg = error || this.s.error;
    this.s.error = '';
    this.setView('input', 'dc115 秒传导入', [
      ta,
      relayField,
      msg ? h('div', { class: 'error' }, msg) : null,
      h('div', { class: 'note' }, '链接里的密钥只在本页解密，不会发送给 Relay 或 115；Relay 只收到由它派生的鉴权令牌。'),
    ], [btn('解析', () => this.parse(), 'primary')]);
    setTimeout(() => ta.focus(), 0);
  }

  async parse() {
    const stale = this._begin();
    const s = this.s;
    const r = parseShareInput(s.inputText);
    if (r.error) return this.showInput(linkErrorText(r));
    if (r.kind === 'legacy') {
      s.legacy = true;
      s.link = null;
      s.manifest = r.manifest;
      return this.showSelect();
    }
    s.legacy = false;
    s.link = r;
    const base = r.relay || s.relayInput || s.confirmedRelayBase || this.settings.get('relayUrl', '');
    if (!base) {
      s.needRelay = true;
      return this.showInput('该链接没有附带 Relay 地址，请填写');
    }
    try {
      s.relay = new RelayClient({ request: this.request, base });
    } catch (e) {
      s.needRelay = true;
      return this.showInput(errText(e));
    }
    this.showLoading(`正在连接 Relay（${s.relay.host}）读取分享信息…`);
    let meta;
    try {
      meta = await s.relay.meta(r.share_id);
    } catch (e) {
      if (stale()) return undefined;
      return this.showInput(`读取分享信息失败：${errText(e)}`);
    }
    if (stale()) return undefined;
    s.meta = meta;
    if (meta.has_pwd) return this.showPassword();
    return this.unlock('');
  }

  // ── 2. 提取码 ──────────────────────────────────────────────────────────

  showPassword(error) {
    const input = h('input', { class: 'text', type: 'password', placeholder: '提取码', autocomplete: 'off' });
    const submit = () => this.unlock(input.value);
    input.addEventListener('keydown', (ev) => {
      if (ev.key === 'Enter') submit();
    });
    this.setView('password', '输入提取码', [
      h('div', { class: 'info' }, h('span', {}, 'Relay：', h('b', {}, this.s.relay.host)), h('span', {}, `分享 ID：${this.s.link.share_id}`)),
      h('label', { class: 'field' }, h('span', {}, '该分享设置了提取码（区分大小写）'), input),
      error ? h('div', { class: 'error' }, error) : null,
    ], [btn('返回', () => this.showInput()), btn('确定', submit, 'primary')]);
    setTimeout(() => input.focus(), 0);
  }

  async unlock(pwd) {
    const stale = this._begin();
    const s = this.s;
    const { link, relay } = s;
    const hasPwd = !!(s.meta && s.meta.has_pwd);
    this.showLoading('正在拉取并解密清单…');
    try {
      const keys = await deriveKeys(rawKeyFromLink(link), pwd);
      if (stale()) return undefined;
      const share = await relay.getShare(link.share_id, keys.authToken);
      if (stale()) return undefined;
      const manifest = await decryptManifest(keys.encKey, share.encrypted_manifest);
      if (stale()) return undefined;
      s.keys = keys;
      s.manifest = manifest;
      // P2-3：清单已解密，不再在 s.meta 中保留高达 2 MiB 的 encrypted_manifest 密文
      const { encrypted_manifest: _dropManifest, ...shareMeta } = share;
      s.meta = { ...s.meta, ...shareMeta };
      return this.showSelect();
    } catch (e) {
      if (stale()) return undefined;
      if (e instanceof RelayError && e.code === 'invalid_auth_token') {
        return hasPwd ? this.showPassword('提取码错误') : this.showInput('链接不完整或已失效（鉴权失败）');
      }
      if (e instanceof RelayError && e.code === 'too_many_attempts') {
        return hasPwd ? this.showPassword(errText(e)) : this.showInput(errText(e));
      }
      if (e instanceof ManifestError && e.code === 'decrypt_failed' && hasPwd) return this.showPassword(e.message);
      return this.showInput(errText(e));
    }
  }

  // ── 3. 勾选 + 目标目录 ──────────────────────────────────────────────────

  _readPageCid() {
    const raw = this.getCurrentCid();
    if (raw === null || raw === undefined || raw === '') return null;
    const str = String(raw).trim();
    return /^\d+$/.test(str) ? str : null;
  }

  showSelect() {
    const s = this.s;
    if (!s.tree) {
      s.tree = buildTree(s.manifest);
      s.selection = new Selection(s.tree);
      s.selection.setAll(true);
      // 文件不多时默认全部展开，否则只展开第一层
      const expandAll = s.tree.leafCount <= 200;
      for (const [path, node] of s.tree.dirs) if (path && (expandAll || node.parent === s.tree.root)) s.expanded.add(path);
    }
    // P0-2 & P0-4：同一轮渲染只读一次网页 cid；跟随模式下回到 select 立即同步最新有效网页 cid，读不到则保留上次目标
    const pageCid = this._readPageCid();
    if (s.targetCid === null) {
      s.targetCid = pageCid !== null ? pageCid : '0';
    } else if (s.followPageCid && pageCid !== null) {
      s.targetCid = pageCid;
    }
    this._lastPageCid = pageCid;
    const m = s.manifest;
    const g = s.group;
    const totalSize = m.items.reduce((acc, it) => acc + it.size, 0);
    // 群组帖子的标题在卡片里（清单 title 可能为空）；保种人数是 Relay 的实时快照
    const title = g && s.card ? s.card.title : m.title;
    const seeders = g && g.post ? g.post.onlineSeeders : null;

    const info = h('div', { class: 'info' },
      title ? h('span', {}, '标题：', h('b', {}, title)) : null,
      g && g.post && g.post.seq ? h('span', {}, `群帖 #${g.post.seq}`) : null,
      h('span', {}, `${m.items.length} 个文件，${formatSize(totalSize)}`),
      s.legacy ? h('span', {}, '旧格式（无 Relay）') : h('span', {}, 'Relay：', h('b', {}, s.relay.host)),
      g && seeders !== null ? h('span', {}, seeders > 0 ? `保种者在线（${seeders}）` : '保种者离线') : null,
      !s.legacy && !g && s.meta ? h('span', {}, s.meta.online ? `分享方在线（${s.meta.online_providers || 1}）` : '分享方离线') : null);
    const warns = [];
    if (s.legacy) warns.push(h('div', { class: 'warn' }, '旧格式链接没有分享方应答：只有 115 直接秒传或可用本地信息（整文件 / preid）应答的文件能成功。'));
    else if (g) {
      if (seeders === 0) warns.push(h('div', { class: 'warn' }, '当前没有在线的保种者：需要区间校验的文件会标记为“保种者离线”，稍后可重试。'));
      const reports = g.post ? g.post.invalidReports : null;
      if (reports) warns.push(h('div', { class: 'warn' }, `有 ${reports} 位群成员反馈这个帖子在 115 上已失效，可能无法秒传。`));
    } else if (s.meta && !s.meta.online) warns.push(h('div', { class: 'warn' }, '分享方当前不在线：需要区间校验的文件会标记为“分享方离线”，稍后可重试。'));

    this.treeInnerEl = h('div', { class: 'vinner' });
    this.treeRowsEl = h('div', { class: 'vrows' });
    this.treeInnerEl.append(this.treeRowsEl);
    this.treeEl = h('div', { class: 'tree' }, this.treeInnerEl);
    this.treeEl.addEventListener('scroll', () => {
      if (this._treeScrollQueued) return;
      this._treeScrollQueued = true;
      const run = () => {
        this._treeScrollQueued = false;
        if (this.view === 'select') this._renderTreeSlice(false);
      };
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(run);
      else run();
    });
    this.summaryEl = h('span', { class: 'note' });
    this.renderTree();

    const cidInput = h('input', { class: 'text', type: 'text', inputmode: 'numeric', title: '目标目录 cid（0 = 根目录）' });
    cidInput.value = s.targetCid;
    const pathEl = h('span', { class: 'path' });
    const followEl = h('span', { class: 'hint' });
    const updateFollowHint = () => {
      if (!s.followPageCid) followEl.textContent = '已手动选定';
      else if (this._lastPageCid === null) followEl.textContent = '随网页目录同步（暂未识别网页目录）';
      else followEl.textContent = '随网页目录同步';
    };
    updateFollowHint();
    const refreshPath = async () => {
      const cid = cidInput.value.trim();
      const pgen = ++this._pathGen;
      if (!/^\d+$/.test(cid)) {
        pathEl.textContent = 'cid 只能是数字';
        return;
      }
      s.targetCid = cid;
      if (cid === '0') {
        pathEl.textContent = '根目录';
        return;
      }
      pathEl.textContent = '读取中…';
      try {
        const chain = await this.api.folderPath(cid);
        if (pgen !== this._pathGen || this.s !== s || this.view !== 'select' || cidInput.value.trim() !== cid) return;
        s.verifiedCid = cid;
        pathEl.textContent = `根目录/${chain.map((p) => p.name).join('/')}`;
      } catch (e) {
        if (pgen !== this._pathGen || this.s !== s || this.view !== 'select' || cidInput.value.trim() !== cid) return;
        if (s.verifiedCid === cid) s.verifiedCid = null;
        pathEl.textContent = `（无法读取：${errText(e)}）`;
      }
    };
    cidInput.addEventListener('input', () => {
      this._startGen++;
      s.followPageCid = false;
      this._stopCidWatch();
      updateFollowHint();
    });
    cidInput.addEventListener('change', () => {
      this._startGen++;
      s.followPageCid = false;
      this._stopCidWatch();
      updateFollowHint();
      refreshPath();
    });

    this.setView('select', '选择要导入的文件', [
      info, ...warns, this.treeEl,
      h('div', { class: 'target' },
        h('span', {}, '保存到'),
        pathEl,
        btn('选择目录', () => this.showFolderPicker(cidInput.value.trim())),
        btn('当前目录', () => {
          this._startGen++;
          const cur = this._readPageCid();
          s.followPageCid = true;
          this._lastPageCid = cur;
          if (cur !== null) {
            cidInput.value = cur;
            refreshPath();
          } else {
            this.flash('当前暂无法从 115 页面读取目录 cid，已保留原目标目录');
          }
          updateFollowHint();
          this._startCidWatch();
        })),
      h('div', { class: 'target-sub' }, h('span', {}, 'cid'), cidInput, followEl),
    ], [
      btn('全选', () => this.toggleAll(true)),
      btn('全不选', () => this.toggleAll(false)),
      this.summaryEl,
      h('span', { class: 'spacer' }),
      btn('返回', () => {
        this._reset({ inputText: this.s.inputText });
        this.showInput();
      }),
      btn('开始导入', () => this.startJob(cidInput.value.trim()), 'primary'),
    ]);
    refreshPath();
    this._selectControls = { cidInput, refreshPath, updateFollowHint };
    this._startCidWatch();
    // P0-R6：必须在 setView('select', ...) 之后启动勾选页保活，否则首次从 group 视图进入时会被拦截
    this._scheduleSelectHandoffRefresh();
    this.updateSelSummary();
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => {
        if (this.view === 'select') this._renderTreeSlice(false);
      });
    }
  }

  _startCidWatch() {
    this._stopCidWatch();
    if (!(this.cidPollMs > 0)) return;
    if (!this._hasCustomInterval && typeof window === 'undefined') return;
    if (this.view !== 'select' || !this.overlay || this.overlay.hidden || !this.s.followPageCid || this.s.starting) return;
    if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return;
    this._cidTimer = this._setInterval(() => this.syncPageCid(), this.cidPollMs);
    if (this._cidTimer && typeof this._cidTimer.unref === 'function') this._cidTimer.unref();
  }

  _stopCidWatch() {
    if (this._cidTimer !== null) {
      this._clearInterval(this._cidTimer);
      this._cidTimer = null;
    }
  }

  syncPageCid() {
    if (this.view !== 'select' || this.overlay.hidden || !this._selectControls || this.s.starting) return;
    if (!this.s.followPageCid) return;
    const pageCid = this._readPageCid();
    if (pageCid === null) {
      if (this._lastPageCid !== null) {
        this._lastPageCid = null;
        this._selectControls.updateFollowHint();
      }
      return;
    }
    if (pageCid === this._lastPageCid && this._selectControls.cidInput.value.trim() === pageCid) return;
    this._lastPageCid = pageCid;
    const { cidInput, refreshPath, updateFollowHint } = this._selectControls;
    cidInput.value = pageCid;
    updateFollowHint();
    refreshPath();
  }

  showFolderPicker(cid) {
    this._startGen++;
    const target = /^\d+$/.test(String(cid ?? '')) ? String(cid) : (this.s.targetCid || '0');
    return this.loadFolderPicker(target);
  }

  async loadFolderPicker(cid) {
    const target = /^\d+$/.test(String(cid ?? '')) ? String(cid) : '0';
    const stale = this._beginPicker();
    const s = this.s;
    s.pickerCid = target;
    s.pickerPath = [];
    s.pickerDirs = null;
    s.pickerTruncated = false;
    s.pickerUnsafeCidCount = 0;
    s.pickerLoading = true;
    s.pickerError = '';
    this._renderPicker();
    try {
      const res = await this.api.listSubdirs(target, { isCancelled: stale });
      if (stale() || res.cancelled || this.view !== 'picker') return undefined;
      s.pickerCid = res.cid;
      s.pickerPath = res.path;
      s.pickerDirs = [...res.dirs].sort((a, b) => DIR_COLLATOR.compare(a.name, b.name));
      s.pickerTruncated = !!res.truncated;
      s.pickerUnsafeCidCount = res.unsafeCidCount || 0;
      s.pickerLoading = false;
      return this._renderPicker();
    } catch (e) {
      if (stale() || this.view !== 'picker') return undefined;
      s.pickerLoading = false;
      s.pickerError = errText(e);
      return this._renderPicker();
    }
  }

  _renderPicker() {
    const s = this.s;
    const crumbs = [h('button', {
      class: `crumb ${s.pickerCid === '0' ? 'current' : ''}`.trim(),
      type: 'button',
      onclick: () => this.loadFolderPicker('0'),
    }, '根目录')];
    const pathChain = s.pickerCid === '0' ? [] : (s.pickerPath || []);
    if (s.pickerLoading && s.pickerCid !== '0') {
      crumbs.push(h('span', {}, '/'));
      crumbs.push(h('span', { class: 'crumb current' }, `cid ${s.pickerCid}`));
    } else if (!s.pickerError) {
      for (const seg of pathChain) {
        crumbs.push(h('span', {}, '/'));
        crumbs.push(h('button', {
          class: `crumb ${seg.cid === s.pickerCid ? 'current' : ''}`.trim(),
          type: 'button',
          onclick: () => this.loadFolderPicker(seg.cid),
        }, seg.name));
      }
    }
    const warns = [];
    if (s.pickerTruncated) {
      warns.push(h('div', { class: 'warn' }, '子目录超过 10000 个，仅展示前 10 页；若未找到目标目录，可返回后手动输入 cid 或在 115 网页中进入该目录。'));
    }
    if (s.pickerUnsafeCidCount > 0) {
      warns.push(h('div', { class: 'warn' }, `有 ${s.pickerUnsafeCidCount} 个子目录的 cid 精度异常已跳过，请改用网页切换或手动输入 cid。`));
    }
    let listChildren;
    if (s.pickerLoading) {
      listChildren = [h('div', { class: 'note', style: 'padding:12px' }, '正在读取目录…')];
    } else if (s.pickerError) {
      listChildren = [h('div', { class: 'error', style: 'padding:8px 12px' }, s.pickerError)];
    } else if (!s.pickerDirs || !s.pickerDirs.length) {
      listChildren = [h('div', { class: 'note', style: 'padding:12px' }, '该目录下没有子文件夹')];
    } else {
      listChildren = s.pickerDirs.map((d) => h('button', {
        class: 'picker-row',
        type: 'button',
        onclick: () => this.loadFolderPicker(d.cid),
      }, d.name));
    }
    const saveBtn = btn('保存到此目录', () => {
      this._startGen++;
      s.targetCid = s.pickerCid;
      s.verifiedCid = s.pickerCid;
      s.followPageCid = false;
      this._pickerGen++;
      this.showSelect();
    }, 'primary');
    if (s.pickerLoading || s.pickerError) saveBtn.disabled = true;
    const foot = [
      btn('返回', () => {
        this._pickerGen++;
        this.showSelect();
      }),
      btn('网页当前目录', () => {
        const cur = this._readPageCid();
        this.loadFolderPicker(cur !== null ? cur : '0');
      }),
      s.pickerError ? btn('重试', () => this.loadFolderPicker(s.pickerCid)) : null,
      h('span', { class: 'spacer' }),
      saveBtn,
    ];
    this.setView('picker', '选择保存目录', [
      h('div', { class: 'crumbs' }, ...crumbs),
      ...warns,
      h('div', { class: 'picker-list' }, ...listChildren),
    ], foot);
  }

  toggleAll(on) {
    this.s.selection.setAll(on);
    this.refreshChecks();
  }

  renderTree() {
    const { tree, expanded } = this.s;
    const flat = [];
    // 用显式栈做先序遍历（不递归）；子项倒序入栈，出栈顺序就是显示顺序
    const stack = [];
    const pushKids = (node, level) => {
      for (let i = node.sorted.length - 1; i >= 0; i--) stack.push([node.sorted[i], level]);
    };
    pushKids(tree.root, 0);
    while (stack.length) {
      const [kid, level] = stack.pop();
      const hasKids = kid.isDir && kid.sorted.length > 0;
      const isOpen = hasKids && expanded.has(kid.path);
      flat.push({ kid, level, hasKids, isOpen });
      if (isOpen) pushKids(kid, level + 1);
    }
    this._treeVisible = flat;
    this._treeRange = null;
    this._renderTreeSlice(true);
  }

  _renderTreeSlice(force) {
    if (!this.treeEl || !this._treeVisible) return;
    const { selection, expanded } = this.s;
    const flat = this._treeVisible;
    const totalH = flat.length * TREE_ROW_H;
    this.treeInnerEl.style.height = `${totalH}px`;
    const vh = this.treeEl.clientHeight || DEFAULT_VIEWPORT_H;
    const maxTop = Math.max(0, totalH - vh);
    if ((this.treeEl.scrollTop || 0) > maxTop) this.treeEl.scrollTop = maxTop;
    const top = this.treeEl.scrollTop || 0;
    const start = Math.max(0, Math.floor(top / TREE_ROW_H) - TREE_OVERSCAN);
    const end = Math.min(flat.length, Math.ceil((top + vh) / TREE_ROW_H) + TREE_OVERSCAN);
    if (!force && this._treeRange && this._treeRange[0] === start && this._treeRange[1] === end) return;
    this._treeRange = [start, end];
    this.treeRowsEl.style.transform = `translateY(${start * TREE_ROW_H}px)`;

    this.checkRefs = [];
    const rows = [];
    for (let i = start; i < end; i++) {
      const { kid, level, hasKids, isOpen } = flat[i];
      const cb = h('input', { type: 'checkbox' });
      cb.addEventListener('change', () => {
        selection.set(kid, cb.checked);
        this.refreshChecks();
      });
      this.checkRefs.push([kid, cb]);
      const caret = h('span', { class: 'caret' }, hasKids ? (isOpen ? '▾' : '▸') : '');
      if (hasKids) {
        caret.addEventListener('click', () => {
          if (expanded.has(kid.path)) expanded.delete(kid.path);
          else expanded.add(kid.path);
          const curTop = this.treeEl.scrollTop;
          this.renderTree();
          this.treeEl.scrollTop = Math.min(curTop, Math.max(0, this._treeVisible.length * TREE_ROW_H - (this.treeEl.clientHeight || DEFAULT_VIEWPORT_H)));
          this._renderTreeSlice(false);
        });
      }
      const label = kid.isDir
        ? `${kid.name}/${hasKids ? '' : '（空目录）'}`
        : kid.name;
      rows.push(h('div', { class: 'row', style: `padding-left:${8 + level * 18}px` },
        caret, cb, h('span', { class: 'name', title: kid.path }, label),
        h('span', { class: 'size' }, kid.isDir ? (hasKids ? `${kid.fileCount} 个文件 · ${formatSize(kid.size)}` : '') : formatSize(kid.size))));
    }
    this.treeRowsEl.replaceChildren(...rows);
    this.refreshChecks();
  }

  refreshChecks() {
    const { selection } = this.s;
    for (const [node, cb] of this.checkRefs || []) {
      const st = selection.state(node);
      cb.checked = st === 'all';
      cb.indeterminate = st === 'some';
    }
    this.updateSelSummary();
  }

  updateSelSummary() {
    if (!this.summaryEl || !this.s.selection) return;
    const sum = this.s.selection.summary();
    this.summaryEl.textContent = `已选 ${sum.files} 个文件（${formatSize(sum.size)}）${sum.dirs ? `，${sum.dirs} 个空目录` : ''}`;
  }

  async startJob(cid) {
    const s = this.s;
    if (s.starting || s.job) return undefined;
    if (!/^\d+$/.test(cid)) return this.flash('目标目录 cid 只能是数字（0 = 根目录）');
    const items = s.selection.selectedItems();
    const emptyDirs = s.selection.selectedEmptyDirs();
    if (!items.length && !emptyDirs.length) return this.flash('请至少勾选一个文件');
    const startGen = ++this._startGen;
    const sessionGen = this._gen;
    // 非根目录必须先确认它存在：115 列举不存在的 cid 时可能返回根目录，任务会误跑到根目录里
    if (cid !== '0' && s.verifiedCid !== cid) {
      s.starting = true;
      this._stopCidWatch();
      try {
        await this.api.folderPath(cid);
        if (this.s === s && this._gen === sessionGen && this._startGen === startGen) {
          s.verifiedCid = cid;
        }
      } catch (e) {
        if (this.s === s && this._gen === sessionGen && this._startGen === startGen && this.view === 'select') {
          this.flash(`无法确认目标目录 cid=${cid}：${errText(e)}。请检查 cid，或点“当前目录”`);
        }
        return undefined;
      } finally {
        s.starting = false;
        if (this.s === s && this.view === 'select' && !s.job && !this.overlay.hidden) {
          this._startCidWatch();
        }
      }
      const currentInputCid = this._selectControls ? this._selectControls.cidInput.value.trim() : s.targetCid;
      if (this.s !== s || this._gen !== sessionGen || this._startGen !== startGen
          || this.view !== 'select' || currentInputCid !== cid) {
        return undefined;
      }
    }
    this._clearSelectRefreshTimer();
    s.targetCid = cid;
    const g = s.group;
    s.job = new ImportJob({
      api: this.api,
      relay: s.legacy ? null : s.relay,
      share: s.legacy || g ? null : { shareId: s.link.share_id, authToken: s.keys.authToken, macKey: s.keys.macKey },
      group: g ? {
        groupId: g.groupId,
        postId: g.postId,
        handoffToken: g.handoffToken,
        macKey: g.macKey,
        expireAt: g.expireAt,
        maxExpireAt: g.maxExpireAt,
        receivedAt: g.receivedAt,
      } : null,
      manifest: s.manifest,
      itemIds: items.map((it) => it.id),
      emptyDirs,
      targetCid: cid,
      options: { intervalMs: this.intervalMs() },
      now: this.now,
      ...(this._sleep ? { sleep: this._sleep } : {}),
      onChange: (job, entry) => this.onJobChange(job, entry),
    });
    if (g && g.selectRefreshInFlight) {
      s.job._refreshPromise = g.selectRefreshInFlight;
    }
    // P1-R7：进入进度页前释放完整目录树、选择集、展开集合与原始大清单引用
    s.tree = null;
    s.selection = null;
    s.expanded = new Set();
    s.manifest = null;
    s.pickerDirs = null;
    s.pickerPath = [];
    s.pickerError = '';
    this.showProgress();
    this.runJob('resume');
    return undefined;
  }

  runJob(mode) {
    const job = this.s.job;
    job.run(mode).finally(() => {
      this.updateFab();
      if (this.view === 'progress') this.renderProgressFoot();
    });
    this.updateFab();
  }

  // ── 4. 进度 ────────────────────────────────────────────────────────────

  showProgress() {
    const job = this.s.job;
    if (!job) return this.showInput();
    this._clearSelectRefreshTimer();
    this._treeVisible = null;
    this._treeRange = null;
    this.checkRefs = null;
    this.treeEl = null;
    this.treeInnerEl = null;
    this.treeRowsEl = null;
    this.summaryEl = null;
    this.progressEntries = [...job.dirs, ...job.files];
    this.rowMap = new Map();
    this._progressRange = null;
    this.progressInnerEl = h('div', { class: 'vinner' });
    this.progressRowsEl = h('div', { class: 'vrows' });
    this.progressInnerEl.append(this.progressRowsEl);
    this.progressListEl = h('div', { class: 'list', style: 'margin-top:8px' }, this.progressInnerEl);
    this.progressListEl.addEventListener('scroll', () => {
      if (this._progressScrollQueued) return;
      this._progressScrollQueued = true;
      const run = () => {
        this._progressScrollQueued = false;
        if (this.view === 'progress') this._renderProgressSlice(false);
      };
      if (typeof requestAnimationFrame === 'function') requestAnimationFrame(run);
      else run();
    });
    this.progressSummary = h('div', { class: 'summary' });
    this.progressBar = h('div');
    this.progressState = h('div');
    this.setView('progress', '导入进度', [
      this.progressState,
      h('div', { class: 'bar' }, this.progressBar),
      this.progressSummary,
      this.progressListEl,
    ], []);
    this._renderProgressSlice(true);
    this.renderProgressHead();
    this.renderProgressFoot();
    if (typeof requestAnimationFrame === 'function') {
      requestAnimationFrame(() => {
        if (this.view === 'progress') this._renderProgressSlice(false);
      });
    }
    return undefined;
  }

  _renderProgressSlice(force) {
    if (!this.progressListEl || !this.progressEntries) return;
    const list = this.progressEntries;
    const totalH = list.length * PROGRESS_ROW_H;
    this.progressInnerEl.style.height = `${totalH}px`;
    const vh = this.progressListEl.clientHeight || DEFAULT_VIEWPORT_H;
    const maxTop = Math.max(0, totalH - vh);
    if ((this.progressListEl.scrollTop || 0) > maxTop) this.progressListEl.scrollTop = maxTop;
    const top = this.progressListEl.scrollTop || 0;
    const start = Math.max(0, Math.floor(top / PROGRESS_ROW_H) - PROGRESS_OVERSCAN);
    const end = Math.min(list.length, Math.ceil((top + vh) / PROGRESS_ROW_H) + PROGRESS_OVERSCAN);
    if (!force && this._progressRange && this._progressRange[0] === start && this._progressRange[1] === end) return;
    this._progressRange = [start, end];
    this.progressRowsEl.style.transform = `translateY(${start * PROGRESS_ROW_H}px)`;

    this.rowMap = new Map();
    const rows = [];
    for (let i = start; i < end; i++) {
      const entry = list[i];
      const badge = h('span', { class: 'badge' });
      const msg = h('div', { class: 'msg' });
      const label = entry.type === 'dir' ? `${entry.path}/（空目录）` : entry.path;
      rows.push(h('div', { class: 'item' }, h('span', { class: 'name', title: label }, label), badge, msg));
      this.rowMap.set(entry, { badge, msg });
      this.updateRow(entry);
    }
    this.progressRowsEl.replaceChildren(...rows);
  }

  updateRow(entry) {
    const refs = this.rowMap && this.rowMap.get(entry);
    if (!refs) return;
    const job = this.s.job;
    refs.badge.className = `badge ${entry.status}`;
    refs.badge.textContent = job ? job.statusLabel(entry.status) : STATUS_LABELS[entry.status] || entry.status;
    refs.msg.textContent = entry.message || '';
    if (entry.message) refs.msg.setAttribute('title', entry.message);
    else if (typeof refs.msg.removeAttribute === 'function') refs.msg.removeAttribute('title');
  }

  onJobChange(job, entry) {
    if (job !== this.s.job) return;
    if (this.view === 'progress' && entry) this.updateRow(entry);
    if (!entry) this._footDirty = true;
    if (this._summaryQueued) return;
    this._summaryQueued = true;
    const flush = () => {
      this._summaryQueued = false;
      const footDirty = this._footDirty;
      this._footDirty = false;
      this.updateFab();
      if (this.view === 'progress' && this.s.job === job) {
        this.renderProgressHead();
        if (footDirty) this.renderProgressFoot();
      }
    };
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(flush);
    else setTimeout(flush, 16);
  }

  renderProgressHead() {
    const job = this.s.job;
    const c = job.counts();
    const done = c.total - c.pending - c.running;
    this.progressBar.style.width = `${c.total ? Math.round((done / c.total) * 100) : 100}%`;
    const parts = [`共 ${c.total} 个文件`];
    for (const key of ['success', 'skipped', 'unavailable', 'share_offline', 'failed', 'auth_expired', 'pending']) {
      if (c[key]) parts.push(`${job.statusLabel(key)} ${c[key]}`);
    }
    if (job.dirs.length) parts.push(`空目录 ${job.dirsSuccessCount()}/${job.dirs.length}`);
    this.progressSummary.replaceChildren(...parts.map((p) => h('span', {}, p)));
    const stateText = {
      idle: '准备中…',
      running: job.cancelRequested ? '正在取消…' : `进行中（${done}/${c.total}）`,
      done: '已完成。刷新 115 页面即可看到导入的文件。',
      cancelled: '已取消，可点“继续”接着处理剩余文件。',
      paused: `已暂停：${job.error}`,
      error: `出错停止：${job.error}`,
    }[job.state] || job.state;
    this.progressState.className = job.state === 'paused' || job.state === 'error' ? 'warn' : 'note';
    this.progressState.textContent = stateText;
  }

  renderProgressFoot() {
    const job = this.s.job;
    if (!job) return;
    const c = job.counts();
    const buttons = [];
    if (job.state === 'running') {
      buttons.push(btn('取消', () => job.cancel()));
    } else {
      if (c.pending || c.auth_expired) buttons.push(btn('继续', () => this.runJob('resume'), 'primary'));
      if (c.failed || c.share_offline || c.auth_expired) buttons.push(btn('重试失败项', () => this.runJob('retry')));
      buttons.push(btn('新的导入', () => {
        this._reset();
        this.updateFab();
        this.showInput();
      }));
      buttons.push(btn('关闭', () => this.close()));
    }
    this.footEl.replaceChildren(...buttons);
    this.renderProgressHead();
    this._clampOverlayToViewport();
  }

  updateFab() {
    const job = this.s.job;
    if (job && job.state === 'running') {
      const c = job.counts();
      this.fab.textContent = `秒传中 ${c.total - c.pending - c.running}/${c.total}`;
    } else if (job && job.state === 'paused') {
      this.fab.textContent = '秒传已暂停';
    } else if (this._pendingLogin && this._pendingLogin.opts) {
      this.fab.textContent = '待登录后导入';
    } else {
      this.fab.textContent = '秒传导入';
    }
  }

  // ── 设置 ───────────────────────────────────────────────────────────────

  showSettings({ standalone = false } = {}) {
    if (this.view === 'settings') return;
    const back = this.view;
    this._settingsBack = back;
    this._settingsStandalone = !!standalone;
    const leave = () => {
      const wasStandalone = this._settingsStandalone;
      this._settingsStandalone = false;
      this.view = back;
      if (wasStandalone) this.close();
      else this.render();
    };
    const relay = h('input', { class: 'text', type: 'text', placeholder: '留空 = 不使用默认 Relay' });
    relay.value = this.settings.get('relayUrl', '') || '';
    const interval = h('input', { class: 'text', type: 'number', min: '0', step: '100' });
    interval.value = String(this.intervalMs());
    const errorEl = h('div', { class: 'error' });
    const save = () => {
      let base = '';
      if (relay.value.trim()) {
        try {
          base = normalizeRelayBase(relay.value);
        } catch (e) {
          errorEl.textContent = e.message;
          return;
        }
      }
      const ms = Number(interval.value);
      if (!Number.isFinite(ms) || ms < 0 || ms > 600000) {
        errorEl.textContent = '文件间隔必须是 0 ~ 600000 之间的毫秒数';
        return;
      }
      this.settings.set('relayUrl', base);
      this.settings.set('intervalMs', Math.round(ms));
      leave();
    };
    this.setView('settings', '设置', [
      h('label', { class: 'field' }, h('span', {}, '默认 Relay 地址（dc115:// 链接没有 ?r= 时使用）'), relay),
      h('label', { class: 'field' }, h('span', {}, '文件间隔（毫秒，默认 500）'), interval),
      errorEl,
      h('div', { class: 'note' }, '设置保存在油猴脚本存储里（GM_setValue），不会上传。'),
    ], [btn('返回', leave), btn('保存', save, 'primary')]);
  }
}

module.exports = {
  App, linkErrorText, h,
  PENDING_HANDOFF_KEY, PENDING_HANDOFF_TTL_MS, PENDING_HANDOFF_MAX_CHARS,
  readPendingHandoff, writePendingHandoff, clearPendingHandoff,
};
