'use strict';
// 导入任务状态机（PROTOCOL.md §8）：
//   建目录（列举 + files/add，幂等）→ 同名同 SHA1 去重 → 逐文件秒传（间隔 500ms，最多 3 轮握手）
//   二次校验：整文件区间 → 清单 sha1；有 preid 且 0-131071 → preid；否则向 Relay 发 challenge（带 HMAC）
//   Relay 429 provider_busy / 504 → 退避 2s、5s 后从头重发秒传；仍失败 → failed
//   自己的 115 凭证失效 → 整个任务暂停（auth_expired），重新登录后「继续」。
//   每次运行都重新读取 115 登录态；任务绑定第一次运行时的账号，换了账号立即中止。
// 群组帖子（GROUPS_PROTOCOL.md §6、§9.6）：challenge 走群接口（X-Handoff-Token + 帖子级 HMAC），应答方是保种者。
//   坏保种者（M3，§9.6）：本轮提交给 115 的 sign_val 来自群 challenge（带 provider_ref），而 115 下一轮直接返回失败
//   （2 / 1 / 7 以外的状态；登录失效、网络错误、响应无法解析除外）→ 把 provider_ref 记入该文件的 avoid、调用
//   challenge-feedback，再从头重新握手；同一文件最多换 3 个不同保种者，之后按失败处理。下一轮再次要求区间校验（7）
//   按正常的下一轮处理（仍受 maxRounds 限制），改为要求真实上传（1）按 unavailable 处理，都不举报。
//   群组 Relay 拒绝类错误（交接令牌过期 / 被移出群 / 群已解散…）之后，本次运行不再向 Relay 发请求（再请求也不会成功）。

const { AuthExpiredError, Api115Error, MKDIR_EXISTS } = require('./api115');
const { RelayError, describeRelayError } = require('./relay');
const { challengeMac, groupChallengeMac, PREID_END } = require('./dc115');

const FINAL_STATUSES = ['success', 'skipped', 'unavailable', 'share_offline', 'failed', 'auth_expired'];
const STATUS_LABELS = {
  pending: '等待',
  running: '进行中',
  success: '成功',
  skipped: '已存在',
  unavailable: '115 无此文件',
  share_offline: '分享方离线',
  failed: '失败',
  auth_expired: '登录失效',
};
// 群组帖子里同一状态的叫法（应答方是保种者）
const GROUP_STATUS_LABELS = { ...STATUS_LABELS, share_offline: '保种者离线' };
const RETRYABLE_RELAY_CODES = new Set(['provider_busy', 'challenge_timeout', 'rate_limited', 'network_error']);
const MAX_AVOID = 6; // GROUPS_PROTOCOL.md §9.6：avoid 最多 6 项（更早被举报的保种者已在 Relay 上被隔离）
// 群组：这些错误说明本次运行里再请求 Relay 也不会成功（令牌过期 / 成员已被移出、群已解散、帖子已删除…），
// 撞到一次就停，不再发无意义的请求（伪造的令牌还会计入 (群, IP) 的鉴权失败次数，§9.6）
const GROUP_BLOCKING_CODES = new Set([
  'invalid_handoff_token', 'too_many_attempts', 'group_not_found', 'group_dissolved', 'post_not_found',
]);
const DEFAULTS = Object.freeze({
  intervalMs: 500,
  prepIntervalMs: 300, // 准备阶段每次建目录 / 列举后的间隔（防 115 频率限制）
  backoffsMs: [2000, 5000],
  listRetryDelaysMs: [1000, 2000], // P1-R6：目录列举瞬时网络/5xx/429 错误的有界重试退避
  maxRounds: 3,
  maxSeeders: 3, // 群组：同一文件最多尝试几个不同保种者的应答
  verifyAttempts: 3,
  verifyIntervalMs: 1000,
  handoffRefreshBeforeSec: 300, // 群组交接令牌到期前 5 分钟自动滑动续期
  handoffRefreshIntervalSec: 1200, // 未知 expire_at 时按 20 分钟间隔自动续期（小于 30 分钟 TTL）
});

function isTransientListError(e) {
  if (e instanceof Api115Error) {
    return e.kind === 'network' || (e.kind === 'http' && (e.status === 429 || e.status >= 500));
  }
  return false;
}

class CancelledError extends Error {
  constructor() {
    super('已取消');
  }
}

/** 任务进行中（或暂停后继续时）当前 115 登录的账号与任务开始时不同。 */
class AccountChangedError extends Error {
  constructor(expected, actual) {
    super(`115 账号已切换：任务开始时是 user_id=${expected}，现在登录的是 user_id=${actual}。`
      + '任务已中止，以免把文件导入到另一个账号；请切回原账号后点“继续”，或开始新的导入');
    this.expected = expected;
    this.actual = actual;
  }
}

// 还能「继续」或「重试」的状态
const UNFINISHED_STATUSES = new Set(['pending', 'running', 'auth_expired', 'failed', 'share_offline']);

function parentOf(path) {
  const i = path.lastIndexOf('/');
  return i < 0 ? '' : path.slice(0, i);
}

function baseName(path) {
  return path.slice(path.lastIndexOf('/') + 1);
}

/** 'a/b/c' → ['a', 'a/b']（按 / 的位置切，线性，不反复 split / join）。 */
function ancestors(path) {
  const out = [];
  for (let at = path.indexOf('/'); at >= 0; at = path.indexOf('/', at + 1)) out.push(path.slice(0, at));
  return out;
}

function depth(path) {
  if (!path) return 0;
  let n = 1;
  for (let at = path.indexOf('/'); at >= 0; at = path.indexOf('/', at + 1)) n++;
  return n;
}

function errMessage(e) {
  return e && e.message ? e.message : String(e);
}

/** 数值型错误码（对齐 DriveCat 宿主 drive_115_upload.py `_status_code`）。 */
function statusCodeOf(res) {
  for (const k of ['statuscode', 'errno', 'code']) {
    const v = res[k];
    if (v === undefined || v === null || v === '') continue;
    const n = Number(v);
    if (Number.isSafeInteger(n)) return n;
  }
  return null;
}

const CHECK_VALUE_FAIL_RE = /二次校验|校验失败|校验错误|校验不通过|sign[\s_-]*(?:check[\s_-]*)?(?:fail|invalid|error|wrong|mismatch)|check[\s_-]*(?:fail|invalid|error|wrong|mismatch)|sha1[\s_-]*(?:fail|invalid|error|wrong|mismatch)/i;
const NON_SEEDER_FAIL_RE = /频繁|限流|空间不足|容量不足|目录不存在|target missing|rate[\s_-]*limit|quota|too many/i;

/**
 * 2.11：是否可以明确确认是 115 拒绝了本轮提交的区间校验值（而非未知状态 / 频控 / 配额等其他失败）。
 * 只有明确确认的校验值拒绝才向 Relay 发送 challenge-feedback 隔离并计入举报；其他未知失败仅通过 avoid 换节点重试。
 */
function isCheckValueRejection(res, msg) {
  if (!res || res.status !== 0) return false;
  if (NON_SEEDER_FAIL_RE.test(msg)) return false;
  if (statusCodeOf(res) === 701) return true;
  return CHECK_VALUE_FAIL_RE.test(msg);
}

class ImportJob {
  /**
   * @param {object} o
   * @param {import('./api115').Api115} o.api
   * @param {import('./relay').RelayClient|null} [o.relay] 旧格式链接为 null
   * @param {{shareId:string, authToken:string, macKey:Uint8Array}|null} [o.share] 普通分享
   * @param {{groupId:string, postId:string, handoffToken:string, macKey:Uint8Array}|null} [o.group] 群组单帖交接
   * @param {{items:object[]}} o.manifest 已校验的清单
   * @param {string[]} [o.itemIds] 勾选的 item id（默认全部）
   * @param {string[]} [o.emptyDirs] 勾选的空目录
   * @param {string} [o.targetCid] 目标目录 cid
   * @param {object} [o.options] intervalMs / backoffsMs / maxRounds / maxSeeders / verifyAttempts / verifyIntervalMs
   * @param {(ms:number)=>Promise} [o.sleep]
   * @param {()=>number} [o.now] 毫秒
   * @param {(job:ImportJob, entry?:object)=>void} [o.onChange]
   */
  constructor(o) {
    this.api = o.api;
    this.relay = o.relay || null;
    this.share = o.share || null;
    this.group = o.group || null;
    this.targetCid = String(o.targetCid ?? '0');
    this.options = { ...DEFAULTS, ...(o.options || {}) };
    this.sleep = o.sleep || ((ms) => new Promise((r) => setTimeout(r, ms)));
    this.now = o.now || (() => Date.now());
    this.onChange = o.onChange || (() => {});

    const wanted = o.itemIds ? new Set(o.itemIds) : null;
    this.files = o.manifest.items
      .filter((item) => !wanted || wanted.has(item.id))
      .map((item) => ({ type: 'file', item, path: item.path, status: 'pending', message: '' }));
    this.dirs = (o.emptyDirs || []).map((path) => ({ type: 'dir', path, status: 'pending', message: '' }));

    this.state = 'idle'; // idle | running | done | cancelled | paused | error
    this.error = '';
    this.current = null;
    this.cancelRequested = false;
    this.accountId = null; // 第一次运行时登录的 115 user_id；之后每次运行 / 复核都必须一致
    this.dirIds = new Map([['', this.targetCid]]);
    this.listings = new Map();
    this._listingIdx = new Map(); // cid → { dirs: Map<name, id>, dirsTrim: Map<trimmed, id>, fileKeys: Set }
    this._listErrors = new Map(); // cid → Error（单次任务内缓存确定性列举失败，避免同目录数万文件重复请求）
    this.relayBlocked = null; // 本次运行里 Relay 已拒绝鉴权：之后需要 challenge 的文件直接失败（值为提示文字）
    this.stats = { initCalls: 0, relayChallenges: 0, localAnswers: 0, dirsCreated: 0, badSeeders: 0, handoffRefreshes: 0 };
    this._cancelWaiters = new Set();
    this._counts = this._initCounts();
    this._dirsSuccess = 0;
    this._handoffRefreshUnsupported = false;
    this._refreshPromise = null;
    const nowSec = Math.floor(this.now() / 1000);
    if (this.group) {
      const exp = this.group.expireAt;
      const receivedAt = this.group.receivedAt;
      if (Number.isSafeInteger(exp) && exp > 0) {
        // 精确已知服务端到期时间：不加 60s 下限钳制，临近过期（<5m）在 run() 启动时立即续期
        this._handoffNextRefreshAt = exp - this.options.handoffRefreshBeforeSec;
      } else if (Number.isSafeInteger(receivedAt) && receivedAt > 0) {
        // 旧 Relay 未回传 handoff_expire_at：把勾选等待时长计入续期窗口（已等 >=5m 则启动立即续期）
        this._handoffNextRefreshAt = nowSec - receivedAt >= 300
          ? nowSec
          : receivedAt + Math.min(900, this.options.handoffRefreshIntervalSec);
      } else {
        this._handoffNextRefreshAt = nowSec + this.options.handoffRefreshIntervalSec;
      }
    } else {
      this._handoffNextRefreshAt = Infinity;
    }
  }

  _initCounts() {
    const c = { total: this.files.length, pending: 0, running: 0 };
    for (const s of FINAL_STATUSES) c[s] = 0;
    for (const f of this.files) c[f.status] = (c[f.status] || 0) + 1;
    return c;
  }

  _recountAll() {
    this._counts = this._initCounts();
    let ok = 0;
    for (const d of this.dirs) if (d.status === 'success') ok++;
    this._dirsSuccess = ok;
  }

  _setFileStatus(f, status, message) {
    const prev = f.status;
    if (prev !== status) {
      if (this._counts[prev] !== undefined) this._counts[prev]--;
      this._counts[status] = (this._counts[status] || 0) + 1;
      f.status = status;
    }
    if (message !== undefined) f.message = message;
  }

  _setDirStatus(d, status, message) {
    const prev = d.status;
    if (prev !== status) {
      if (prev === 'success') this._dirsSuccess--;
      if (status === 'success') this._dirsSuccess++;
      d.status = status;
    }
    if (message !== undefined) d.message = message;
  }

  /** 状态的中文名（群组帖子里应答方叫「保种者」）。 */
  statusLabel(status) {
    return (this.group ? GROUP_STATUS_LABELS : STATUS_LABELS)[status] || status;
  }

  emit(entry) {
    try {
      this.onChange(this, entry);
    } catch (e) {
      // 界面回调出错不影响任务
    }
  }

  /** 已成功创建 / 已存在的空目录数量（O(1)）。 */
  dirsSuccessCount() {
    return this._dirsSuccess;
  }

  /** 还没完成、可以「继续」或「重试」的条目数（文件 + 空目录，O(1)）。 */
  unfinishedCount() {
    const c = this._counts;
    let n = 0;
    for (const s of UNFINISHED_STATUSES) n += c[s] || 0;
    return n + (this.dirs.length - this._dirsSuccess);
  }

  counts() {
    return { ...this._counts };
  }

  cancel() {
    if (this.state !== 'running') return;
    this.cancelRequested = true;
    for (const fn of [...this._cancelWaiters]) fn();
    this.emit();
  }

  _checkCancel() {
    if (this.cancelRequested) throw new CancelledError();
  }

  /** 记下 / 核对任务所属的 115 账号（换了账号抛 AccountChangedError）。 */
  _checkAccount() {
    const uid = this.api.userId;
    if (!uid) return;
    if (this.accountId === null) this.accountId = uid;
    else if (uid !== this.accountId) throw new AccountChangedError(this.accountId, uid);
  }

  /** 失败后复核登录态（失效抛 AuthExpiredError），顺带核对账号没换。 */
  async _recheck() {
    await this.api.recheckAuth();
    this._checkAccount();
  }

  /** 准备阶段每次建目录 / 列举之后歇一下；取消时直接返回，由后面的 _checkCancel 处理。 */
  async _pace() {
    if (!(this.options.prepIntervalMs > 0) || this.cancelRequested) return;
    try {
      await this._wait(this.options.prepIntervalMs);
    } catch (e) {
      if (!(e instanceof CancelledError)) throw e;
    }
  }

  _wait(ms) {
    this._checkCancel();
    return new Promise((resolve, reject) => {
      let settled = false;
      const onCancel = () => {
        if (settled) return;
        settled = true;
        this._cancelWaiters.delete(onCancel);
        reject(new CancelledError());
      };
      this._cancelWaiters.add(onCancel);
      Promise.resolve(this.sleep(ms)).then(() => {
        if (settled) return;
        settled = true;
        this._cancelWaiters.delete(onCancel);
        resolve();
      });
    });
  }

  /**
   * P0-R6：覆盖长间隔等待（最长 600000ms）与重试退避的续期等待：
   * 若剩余等待跨过 _handoffNextRefreshAt，先在续期点唤醒刷新交接令牌，再继续睡完剩余时长。
   */
  async _waitWithHandoffRefresh(ms) {
    if (!(ms > 0)) return;
    let remaining = ms;
    while (remaining > 0) {
      this._checkCancel();
      if (!this.group || !this.relay || this.relayBlocked || this._handoffRefreshUnsupported
          || !Number.isFinite(this._handoffNextRefreshAt)) {
        await this._wait(remaining);
        return;
      }
      const untilRefreshMs = (this._handoffNextRefreshAt * 1000) - this.now();
      if (untilRefreshMs <= 0) {
        const prevNext = this._handoffNextRefreshAt;
        await this._maybeRefreshHandoff();
        if (!Number.isFinite(this._handoffNextRefreshAt)
            || ((this._handoffNextRefreshAt * 1000) - this.now() <= 0 && this._handoffNextRefreshAt === prevNext)) {
          await this._wait(remaining);
          return;
        }
        continue;
      }
      if (remaining <= untilRefreshMs) {
        await this._wait(remaining);
        return;
      }
      await this._wait(untilRefreshMs);
      remaining -= untilRefreshMs;
      await this._maybeRefreshHandoff();
    }
  }

  /**
   * @param {'resume'|'retry'} mode resume：处理 pending / auth_expired；retry：重试 failed / share_offline / auth_expired
   */
  async run(mode = 'resume') {
    if (this.state === 'running') return;
    const wanted = mode === 'retry'
      ? new Set(['failed', 'share_offline', 'auth_expired'])
      : new Set(['pending', 'auth_expired']);
    for (const f of this.files) {
      if (wanted.has(f.status)) {
        f.status = 'pending';
        f.message = '';
      }
    }
    for (const d of this.dirs) {
      if (d.status !== 'success') {
        d.status = 'pending';
        d.message = '';
      }
    }
    this._recountAll();
    // 每次运行都重新列举：暂停期间用户可能换了账号重新登录，或在 115 里删改了目录
    this.dirIds = new Map([['', this.targetCid]]);
    this.listings = new Map();
    this._listingIdx = new Map();
    this._listErrors = new Map();
    this.relayBlocked = null;
    this.state = 'running';
    this.error = '';
    this.cancelRequested = false;
    this.emit();

    try {
      // 不用缓存的 user_id / userkey：暂停期间用户可能换了账号
      await this.api.ensureLogin({ force: true });
      this._checkAccount();
      await this._maybeRefreshHandoff();
      await this._prepare();
      let first = true;
      for (const f of this.files) {
        if (f.status !== 'pending') continue;
        this._checkCancel();
        this._checkAccount();
        if (!first && this.options.intervalMs > 0) await this._waitWithHandoffRefresh(this.options.intervalMs);
        first = false;
        await this._maybeRefreshHandoff();
        this.current = f;
        await this._uploadOne(f);
        this.current = null;
      }
      this.state = 'done';
    } catch (e) {
      const f = this.current;
      if (e instanceof CancelledError) {
        if (f) this._setFileStatus(f, 'pending', '已取消');
        this.state = 'cancelled';
      } else if (e instanceof AuthExpiredError) {
        if (f) this._setFileStatus(f, 'auth_expired', e.message);
        this.state = 'paused';
        this.error = e.message;
      } else if (e instanceof AccountChangedError) {
        if (f) this._setFileStatus(f, 'pending', '115 账号已切换，未处理');
        this.state = 'error';
        this.error = e.message;
      } else {
        if (f) this._setFileStatus(f, 'failed', errMessage(e));
        this.state = 'error';
        this.error = errMessage(e);
      }
      if (f) this.emit(f);
    } finally {
      this.current = null;
      this.emit();
    }
  }

  // ── 群组交接令牌滑动续期（GROUPS_PROTOCOL.md §8.1） ─────────────────────

  async _maybeRefreshHandoff() {
    if (!this.group || !this.relay || this.relayBlocked || this._handoffRefreshUnsupported) return;
    if (typeof this.relay.groupRefreshHandoff !== 'function') return;
    const nowSec = Math.floor(this.now() / 1000);
    if (nowSec < this._handoffNextRefreshAt) return;
    if (this._refreshPromise) {
      await this._refreshPromise;
      return;
    }
    const { groupId, postId, handoffToken } = this.group;
    this._refreshPromise = (async () => {
      try {
        const res = await this.relay.groupRefreshHandoff(groupId, postId, handoffToken);
        this.group.handoffToken = res.handoffToken;
        this.group.expireAt = res.expireAt;
        this.stats.handoffRefreshes++;
        if (res.maxExpireAt && res.expireAt >= res.maxExpireAt) {
          this._handoffNextRefreshAt = Infinity;
        } else {
          this._handoffNextRefreshAt = Math.max(nowSec + 60, res.expireAt - this.options.handoffRefreshBeforeSec);
        }
      } catch (e) {
        if (!(e instanceof RelayError)) throw e;
        if ((e.status === 404 && (e.code === 'not_found' || e.code === 'http_404')) || e.status === 405) {
          // 旧版 Relay 或反代尚未支持 handoff-refresh（含非 JSON 404），回退到原令牌，不中断当前任务
          this._handoffRefreshUnsupported = true;
          this._handoffNextRefreshAt = Infinity;
        } else if (GROUP_BLOCKING_CODES.has(e.code)) {
          this.relayBlocked = describeRelayError(e);
        } else {
          // 临时网络或限流抖动：60 秒后再试，避免每个文件都打一次续期
          this._handoffNextRefreshAt = nowSec + 60;
        }
      } finally {
        this._refreshPromise = null;
      }
    })();
    await this._refreshPromise;
  }

  // ── 目录与去重 ─────────────────────────────────────────────────────────

  _indexListing(cid, entries) {
    const dirs = new Map();
    const dirsTrim = new Map();
    const fileKeys = new Set();
    for (const e of entries) {
      if (e.isDir) {
        if (!dirs.has(e.name)) dirs.set(e.name, e.id);
        const trimmed = e.name.trim();
        if (!dirsTrim.has(trimmed)) dirsTrim.set(trimmed, e.id);
      } else if (e.sha1) {
        fileKeys.add(`${e.name}\0${e.sha1}`);
      }
    }
    const idx = { dirs, dirsTrim, fileKeys };
    this._listingIdx.set(cid, idx);
    return idx;
  }

  _recordListingEntry(cid, entry) {
    const list = this.listings.get(cid);
    if (list) list.push(entry);
    const idx = this._listingIdx.get(cid);
    if (!idx) return;
    if (entry.isDir) {
      if (!idx.dirs.has(entry.name)) idx.dirs.set(entry.name, entry.id);
      const trimmed = entry.name.trim();
      if (!idx.dirsTrim.has(trimmed)) idx.dirsTrim.set(trimmed, entry.id);
    } else if (entry.sha1) {
      idx.fileKeys.add(`${entry.name}\0${entry.sha1}`);
    }
  }

  async _listCached(cid) {
    if (this.listings.has(cid)) return this.listings.get(cid);
    if (this._listErrors.has(cid)) throw this._listErrors.get(cid);
    const retryDelays = Array.isArray(this.options.listRetryDelaysMs) ? this.options.listRetryDelaysMs : [];
    let attempt = 0;
    try {
      for (;;) {
        this._checkCancel();
        try {
          const entries = await this.api.listDir(cid, {
            onPage: async () => {
              this._checkCancel();
              await this._maybeRefreshHandoff();
            },
          });
          await this._maybeRefreshHandoff();
          this.listings.set(cid, entries);
          this._indexListing(cid, entries);
          return entries;
        } catch (e) {
          if (e instanceof AuthExpiredError || e instanceof CancelledError) throw e;
          // P1-R6：瞬时网络/5xx/429 错误先按目录做有界重试，全部耗尽后再缓存失败，避免单次网络波动拖垮整目录
          if (isTransientListError(e) && attempt < retryDelays.length) {
            const delay = retryDelays[attempt++];
            if (delay > 0) await this._waitWithHandoffRefresh(delay);
            continue;
          }
          await this._recheck();
          this._listErrors.set(cid, e);
          throw e;
        }
      }
    } finally {
      await this._pace();
    }
  }

  /**
   * @param {boolean} [loose] 建目录被 115 拒绝（同名已存在）后的找回：精确名找不到时，再按去掉首尾空白的
   *   名字找——115 可能规整了目录名（如去掉结尾空格），否则重跑时会一直「已存在却找不到」。
   */
  async _findDir(parentCid, name, loose = false) {
    await this._listCached(parentCid);
    const idx = this._listingIdx.get(parentCid);
    if (!idx) return null;
    const exact = idx.dirs.get(name);
    if (exact !== undefined) return exact;
    if (loose) {
      const trimmed = idx.dirsTrim.get(name.trim());
      if (trimmed !== undefined) return trimmed;
    }
    return null;
  }

  /** DriveCat ensure_115_folder：先查后建；115 拒绝（多为 20004 同名已存在）再按列举找回。 */
  async _ensureDir(path) {
    if (this.dirIds.has(path)) return { id: this.dirIds.get(path), created: false };
    const parentCid = this.dirIds.get(parentOf(path));
    const name = baseName(path);
    const found = await this._findDir(parentCid, name);
    if (found) {
      this.dirIds.set(path, found);
      return { id: found, created: false };
    }
    let res;
    try {
      // 网络错误 / HTTP 错误在这里直接抛出：不当成「已存在」去反复列举
      res = await this.api.mkdir(parentCid, name);
    } finally {
      await this._pace();
    }
    if (res.id) {
      this.dirIds.set(path, res.id);
      this.listings.set(res.id, []);
      this._indexListing(res.id, []);
      this._recordListingEntry(parentCid, { id: res.id, name, isDir: true, size: 0, sha1: null });
      this.stats.dirsCreated++;
      return { id: res.id, created: true };
    }
    for (let attempt = 0; attempt < this.options.verifyAttempts; attempt++) {
      if (attempt) await this._wait(this.options.verifyIntervalMs);
      this.listings.delete(parentCid);
      this._listingIdx.delete(parentCid);
      const again = await this._findDir(parentCid, name, true);
      if (again) {
        this.dirIds.set(path, again);
        return { id: again, created: false };
      }
    }
    const why = res.errno === MKDIR_EXISTS
      ? '115 报同名目录已存在，但列举时找不到'
      : `115：${res.error}${res.errno !== null ? `（错误码 ${res.errno}）` : ''}`;
    throw new Error(`无法创建 115 目录：${path}（${why}）`);
  }

  async _prepare() {
    const pendingFiles = this.files.filter((f) => f.status === 'pending');
    const pendingDirs = this.dirs.filter((d) => d.status === 'pending');
    const needed = new Set();
    for (const f of pendingFiles) for (const a of ancestors(f.path)) needed.add(a);
    for (const d of pendingDirs) {
      for (const a of ancestors(d.path)) needed.add(a);
      needed.add(d.path);
    }
    const sorted = [...needed]
      .map((path) => ({ path, d: depth(path) }))
      .sort((a, b) => a.d - b.d || (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))
      .map((x) => x.path);

    const failedDirs = new Map();
    const createdDirs = new Set();
    for (const path of sorted) {
      this._checkCancel();
      await this._maybeRefreshHandoff();
      const parent = parentOf(path);
      if (failedDirs.has(parent)) {
        failedDirs.set(path, failedDirs.get(parent));
        continue;
      }
      try {
        const { created } = await this._ensureDir(path);
        if (created) createdDirs.add(path);
      } catch (e) {
        if (e instanceof AuthExpiredError || e instanceof CancelledError) throw e;
        if (!this._listErrors.has(this.dirIds.get(parent))) await this._recheck();
        failedDirs.set(path, `创建目录失败：${errMessage(e)}`);
      }
    }

    for (const d of pendingDirs) {
      if (failedDirs.has(d.path)) {
        this._setDirStatus(d, 'failed', failedDirs.get(d.path));
      } else {
        this._setDirStatus(d, 'success', createdDirs.has(d.path) ? '已创建' : '已存在');
      }
      this.emit(d);
    }

    for (const f of pendingFiles) {
      this._checkCancel();
      await this._maybeRefreshHandoff();
      const parent = parentOf(f.path);
      if (failedDirs.has(parent)) {
        this._setFileStatus(f, 'failed', failedDirs.get(parent));
        this.emit(f);
        continue;
      }
      const parentCid = this.dirIds.get(parent);
      try {
        await this._listCached(parentCid);
      } catch (e) {
        if (e instanceof AuthExpiredError || e instanceof CancelledError) throw e;
        if (!this._listErrors.has(parentCid)) await this._recheck();
        this._setFileStatus(f, 'failed', `列举目标目录失败：${errMessage(e)}`);
        this.emit(f);
        continue;
      }
      const name = baseName(f.path);
      const idx = this._listingIdx.get(parentCid);
      if (idx && idx.fileKeys.has(`${name}\0${f.item.sha1}`)) {
        this._setFileStatus(f, 'skipped', '目标目录已有同名且 SHA1 相同的文件');
        this.emit(f);
      }
    }
  }

  // ── 单文件秒传 ─────────────────────────────────────────────────────────

  async _uploadOne(f) {
    this._setFileStatus(f, 'running', '');
    this.emit(f);
    const backoffs = this.options.backoffsMs;
    let retries = 0;
    // 群组：115 没有通过的保种者（provider_ref），重新握手时让 Relay 避开（GROUPS_PROTOCOL.md §9.6 avoid）
    const avoid = [];
    for (;;) {
      const outcome = await this._attempt(f, avoid);
      if (outcome.badSeeder) {
        avoid.push(outcome.badSeeder);
        if (outcome.report) {
          this.stats.badSeeders++;
          await this._reportBadSeeder(outcome.badSeeder);
        }
        const rejected = outcome.report
          ? `保种者的应答没有通过 115 的区间校验（${outcome.message}）`
          : `115 返回了未知失败，未举报保种者（${outcome.message}）`;
        let why = '';
        if (this.relayBlocked) why = `${rejected}，且无法换保种者重试：${this.relayBlocked}`;
        else if (avoid.length >= this.options.maxSeeders) {
          why = outcome.report
            ? `已尝试 ${avoid.length} 个不同保种者的应答，115 都没有通过区间校验（最后一次：${outcome.message}）`
            : `已尝试 ${avoid.length} 个不同保种者，115 仍返回失败（最后一次：${outcome.message}）`;
        }
        if (why) {
          this._setFileStatus(f, 'failed', why);
          this.emit(f);
          return;
        }
        f.message = `${rejected}，换一个保种者重新秒传（${avoid.length}/${this.options.maxSeeders}）`;
        this.emit(f);
        // 从头重新握手（拿新的 sign_key）前歇一下，别连续轰炸 115
        if (this.options.intervalMs > 0) await this._waitWithHandoffRefresh(this.options.intervalMs);
        continue;
      }
      if (outcome.retry) {
        if (retries < backoffs.length) {
          const ms = backoffs[retries++];
          f.message = `${outcome.message}，${ms / 1000}s 后重试（${retries}/${backoffs.length}）`;
          this.emit(f);
          await this._waitWithHandoffRefresh(ms);
          continue;
        }
        this._setFileStatus(f, 'failed', `${outcome.message}，已重试 ${backoffs.length} 次`);
      } else {
        this._setFileStatus(f, outcome.status, outcome.message || '');
        if (outcome.status === 'success') {
          const cid = this.dirIds.get(parentOf(f.path));
          this._recordListingEntry(cid, { id: '', name: baseName(f.path), isDir: false, size: f.item.size, sha1: f.item.sha1 });
        }
      }
      this.emit(f);
      return;
    }
  }

  /**
   * 一次完整握手（最多 maxRounds 次 initupload）。
   * @param {string[]} avoid 群组：本文件要避开的保种者
   * @returns {Promise<object>} {status,message}、{retry:true,message} 或 {badSeeder: provider_ref, message}
   */
  async _attempt(f, avoid = []) {
    const { item } = f;
    const name = baseName(item.path);
    const cid = this.dirIds.get(parentOf(item.path));
    if (!name.trim()) return { status: 'failed', message: '文件名非法' };
    let signKey = '';
    let signValue = '';
    // 本轮提交给 115 的 sign_val 来自哪个保种者（群 challenge 的 provider_ref）；本地应答（整文件 / preid）时为 null
    let seederRef = null;
    for (let round = 1; round <= this.options.maxRounds; round++) {
      this._checkCancel();
      let res;
      try {
        this.stats.initCalls++;
        res = await this.api.initUpload({ name, size: item.size, sha1: item.sha1, cid, signKey, signValue });
      } catch (e) {
        // 登录失效、网络错误、响应无法解析：都不归咎于保种者
        if (e instanceof AuthExpiredError) throw e;
        // 响应解密/解析失败多半是凭证失效：复核一次（失效时抛 AuthExpiredError）
        if (!(e instanceof Api115Error) || e.kind !== 'network') await this._recheck();
        return { status: 'failed', message: errMessage(e) };
      }
      if (!res || typeof res !== 'object' || Array.isArray(res)) {
        await this._recheck();
        return { status: 'failed', message: '115 秒传响应格式异常' };
      }
      const status = res.status;
      if (status === 2) return { status: 'success', message: round > 1 ? '已通过二次校验' : '' };
      // 改为要求真实上传（1）、再次要求区间校验（7）都不归咎于保种者（§9.6）：1 按 unavailable 处理；
      // 7 按正常的下一轮处理（115 可能合法地连续要求多轮校验，仍受 maxRounds 限制）
      if (status === 1) return { status: 'unavailable', message: '115 服务器上没有该文件（需要真实上传）' };
      if (status === 7) {
        const newKey = String(res.sign_key || '');
        const check = String(res.sign_check || '');
        const m = /^(\d+)-(\d+)$/.exec(check);
        if (!newKey || !m) {
          return { status: 'failed', message: `115 二次校验参数不完整：sign_check=${check}` };
        }
        const start = Number(m[1]);
        const end = Number(m[2]);
        // 闭区间必须落在文件内：0 ≤ start ≤ end < size（超出安全整数的也不接受）
        if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || start > end || end >= item.size) {
          return { status: 'failed', message: `115 二次校验区间不合法：sign_check=${check}，文件大小 ${item.size}` };
        }
        if (round === this.options.maxRounds) {
          return { status: 'failed', message: `115 连续 ${round} 轮要求二次校验，已放弃` };
        }
        f.message = `二次校验 ${start}-${end}`;
        this.emit(f);
        const answer = await this._answer(item, start, end, avoid);
        if (!answer.sha1) return answer;
        signKey = newKey;
        signValue = answer.sha1.toUpperCase();
        seederRef = answer.providerRef || null;
        continue;
      }
      // 115 直接返回失败（2 / 1 / 7 以外的状态）。先复核登录态：已失效时抛 AuthExpiredError（任务暂停，不归咎于保种者）
      await this._recheck();
      const rawMsg = String(res.statusmsg || res.error || res.message || '');
      const msg = rawMsg || '未知错误';
      const failure = `115 秒传失败(status=${status})：${msg}`;
      // M3（2.11）：本轮提交的 sign_val 来自群 challenge → 明确确认是校验值被拒（status=0 且 statuscode=701 或校验失败文案）
      // 才上报 challenge-feedback 并隔离；其他未知失败允许用 avoid 换保种者重试，但不计入恶意举报。
      if (seederRef) return { badSeeder: seederRef, report: isCheckValueRejection(res, rawMsg), message: failure };
      return { status: 'failed', message: failure };
    }
    return { status: 'failed', message: '握手未完成' };
  }

  /** @returns {Promise<object>} {sha1[, providerRef]}，或 _attempt 的失败 / 重试结果 */
  async _answer(item, start, end, avoid = []) {
    if (start === 0 && end === item.size - 1) {
      this.stats.localAnswers++;
      return { sha1: item.sha1 };
    }
    if (item.preid && start === 0 && end === PREID_END) {
      this.stats.localAnswers++;
      return { sha1: item.preid };
    }
    if (!this.relay || (!this.share && !this.group)) {
      return { status: 'failed', message: `115 要求校验区间 ${start}-${end}，旧格式链接没有分享方可以应答` };
    }
    if (this.relayBlocked) return { status: 'failed', message: `区间校验失败：${this.relayBlocked}` };
    if (this.group) {
      await this._maybeRefreshHandoff();
      if (this.relayBlocked) return { status: 'failed', message: `区间校验失败：${this.relayBlocked}` };
    }
    const ts = Math.floor(this.now() / 1000);
    try {
      if (this.group) {
        const { groupId, postId, handoffToken, macKey } = this.group;
        const mac = await groupChallengeMac(macKey, groupId, postId, item.id, start, end, ts);
        this.stats.relayChallenges++;
        const r = await this.relay.groupChallenge(groupId, postId, handoffToken, {
          item_id: item.id, start, end, ts, mac, avoid: avoid.slice(-MAX_AVOID),
        });
        return { sha1: r.sha1, providerRef: r.providerRef };
      }
      const { shareId, authToken, macKey } = this.share;
      const mac = await challengeMac(macKey, shareId, item.id, start, end, ts);
      this.stats.relayChallenges++;
      const sha1 = await this.relay.challenge(shareId, authToken, { item_id: item.id, start, end, ts, mac });
      return { sha1 };
    } catch (e) {
      if (!(e instanceof RelayError)) throw e;
      if (e.code === 'share_offline' || e.code === 'seed_offline') {
        const who = this.group ? '当前没有在线的保种者' : '分享方当前不在线';
        return { status: 'share_offline', message: `${who}，无法应答 115 的区间校验` };
      }
      if (GROUP_BLOCKING_CODES.has(e.code) && this.group) {
        this.relayBlocked = describeRelayError(e);
        return { status: 'failed', message: `区间校验失败：${this.relayBlocked}` };
      }
      if (RETRYABLE_RELAY_CODES.has(e.code) || e.status === 504) {
        return { retry: true, message: describeRelayError(e) };
      }
      return { status: 'failed', message: `区间校验失败：${describeRelayError(e)}` };
    }
  }

  /** M3：把应答没通过 115 校验的保种者报告给 Relay（它在该帖上被隔离 1 小时）。尽力而为：失败也照样换保种者。 */
  async _reportBadSeeder(ref) {
    if (!this.group || this.relayBlocked) return;
    const { groupId, postId, handoffToken } = this.group;
    try {
      await this.relay.groupChallengeFeedback(groupId, postId, handoffToken, ref);
    } catch (e) {
      if (!(e instanceof RelayError)) throw e;
      if (GROUP_BLOCKING_CODES.has(e.code)) this.relayBlocked = describeRelayError(e);
    }
  }
}

module.exports = {
  ImportJob, CancelledError, AccountChangedError, FINAL_STATUSES, STATUS_LABELS, GROUP_STATUS_LABELS,
  GROUP_BLOCKING_CODES, DEFAULTS, parentOf, baseName, ancestors, isCheckValueRejection,
};
