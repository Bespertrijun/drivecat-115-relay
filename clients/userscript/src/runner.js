'use strict';
// 导入任务状态机（PROTOCOL.md §8）：
//   建目录（列举 + files/add，幂等）→ 同名同 SHA1 去重 → 逐文件秒传（间隔 500ms，最多 3 轮握手）
//   二次校验：整文件区间 → 清单 sha1；有 preid 且 0-131071 → preid；否则向 Relay 发 challenge（带 HMAC）
//   Relay 429 provider_busy / 504 → 退避 2s、5s 后从头重发秒传；仍失败 → failed
//   自己的 115 凭证失效 → 整个任务暂停（auth_expired），重新登录后「继续」。
//   每次运行都重新读取 115 登录态；任务绑定第一次运行时的账号，换了账号立即中止。

const { AuthExpiredError, Api115Error, MKDIR_EXISTS } = require('./api115');
const { RelayError, describeRelayError } = require('./relay');
const { challengeMac, PREID_END } = require('./dc115');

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
const RETRYABLE_RELAY_CODES = new Set(['provider_busy', 'challenge_timeout', 'rate_limited', 'network_error']);
const DEFAULTS = Object.freeze({
  intervalMs: 500,
  prepIntervalMs: 300, // 准备阶段每次建目录 / 列举后的间隔（防 115 频率限制）
  backoffsMs: [2000, 5000],
  maxRounds: 3,
  verifyAttempts: 3,
  verifyIntervalMs: 1000,
});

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

class ImportJob {
  /**
   * @param {object} o
   * @param {import('./api115').Api115} o.api
   * @param {import('./relay').RelayClient|null} [o.relay] 旧格式链接为 null
   * @param {{shareId:string, authToken:string, macKey:Uint8Array}|null} [o.share]
   * @param {{items:object[]}} o.manifest 已校验的清单
   * @param {string[]} [o.itemIds] 勾选的 item id（默认全部）
   * @param {string[]} [o.emptyDirs] 勾选的空目录
   * @param {string} [o.targetCid] 目标目录 cid
   * @param {object} [o.options] intervalMs / backoffsMs / maxRounds / verifyAttempts / verifyIntervalMs
   * @param {(ms:number)=>Promise} [o.sleep]
   * @param {()=>number} [o.now] 毫秒
   * @param {(job:ImportJob, entry?:object)=>void} [o.onChange]
   */
  constructor(o) {
    this.api = o.api;
    this.relay = o.relay || null;
    this.share = o.share || null;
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
    this.stats = { initCalls: 0, relayChallenges: 0, localAnswers: 0, dirsCreated: 0 };
    this._cancelWaiters = new Set();
  }

  emit(entry) {
    try {
      this.onChange(this, entry);
    } catch (e) {
      // 界面回调出错不影响任务
    }
  }

  /** 还没完成、可以「继续」或「重试」的条目数（文件 + 空目录）。 */
  unfinishedCount() {
    let n = 0;
    for (const e of this.files) if (UNFINISHED_STATUSES.has(e.status)) n++;
    for (const d of this.dirs) if (d.status !== 'success') n++;
    return n;
  }

  counts() {
    const c = { total: this.files.length, pending: 0, running: 0 };
    for (const s of FINAL_STATUSES) c[s] = 0;
    for (const f of this.files) c[f.status] = (c[f.status] || 0) + 1;
    return c;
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
    // 每次运行都重新列举：暂停期间用户可能换了账号重新登录，或在 115 里删改了目录
    this.dirIds = new Map([['', this.targetCid]]);
    this.listings = new Map();
    this.state = 'running';
    this.error = '';
    this.cancelRequested = false;
    this.emit();

    try {
      // 不用缓存的 user_id / userkey：暂停期间用户可能换了账号
      await this.api.ensureLogin({ force: true });
      this._checkAccount();
      await this._prepare();
      let first = true;
      for (const f of this.files) {
        if (f.status !== 'pending') continue;
        this._checkCancel();
        this._checkAccount();
        if (!first && this.options.intervalMs > 0) await this._wait(this.options.intervalMs);
        first = false;
        this.current = f;
        await this._uploadOne(f);
        this.current = null;
      }
      this.state = 'done';
    } catch (e) {
      const f = this.current;
      if (e instanceof CancelledError) {
        if (f) {
          f.status = 'pending';
          f.message = '已取消';
        }
        this.state = 'cancelled';
      } else if (e instanceof AuthExpiredError) {
        if (f) {
          f.status = 'auth_expired';
          f.message = e.message;
        }
        this.state = 'paused';
        this.error = e.message;
      } else if (e instanceof AccountChangedError) {
        if (f) {
          f.status = 'pending';
          f.message = '115 账号已切换，未处理';
        }
        this.state = 'error';
        this.error = e.message;
      } else {
        if (f) {
          f.status = 'failed';
          f.message = errMessage(e);
        }
        this.state = 'error';
        this.error = errMessage(e);
      }
      if (f) this.emit(f);
    } finally {
      this.current = null;
      this.emit();
    }
  }

  // ── 目录与去重 ─────────────────────────────────────────────────────────

  async _listCached(cid) {
    if (!this.listings.has(cid)) {
      try {
        this.listings.set(cid, await this.api.listDir(cid));
      } finally {
        await this._pace();
      }
    }
    return this.listings.get(cid);
  }

  /**
   * @param {boolean} [loose] 建目录被 115 拒绝（同名已存在）后的找回：精确名找不到时，再按去掉首尾空白的
   *   名字找——115 可能规整了目录名（如去掉结尾空格），否则重跑时会一直「已存在却找不到」。
   */
  async _findDir(parentCid, name, loose = false) {
    const entries = await this._listCached(parentCid);
    let hit = entries.find((e) => e.isDir && e.name === name);
    if (!hit && loose) {
      const trimmed = name.trim();
      hit = entries.find((e) => e.isDir && e.name.trim() === trimmed);
    }
    return hit ? hit.id : null;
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
      this.listings.get(parentCid).push({ id: res.id, name, isDir: true, size: 0, sha1: null });
      this.stats.dirsCreated++;
      return { id: res.id, created: true };
    }
    for (let attempt = 0; attempt < this.options.verifyAttempts; attempt++) {
      if (attempt) await this._wait(this.options.verifyIntervalMs);
      this.listings.delete(parentCid);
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
        await this._recheck();
        failedDirs.set(path, `创建目录失败：${errMessage(e)}`);
      }
    }

    for (const d of pendingDirs) {
      if (failedDirs.has(d.path)) {
        d.status = 'failed';
        d.message = failedDirs.get(d.path);
      } else {
        d.status = 'success';
        d.message = createdDirs.has(d.path) ? '已创建' : '已存在';
      }
      this.emit(d);
    }

    for (const f of pendingFiles) {
      this._checkCancel();
      const parent = parentOf(f.path);
      if (failedDirs.has(parent)) {
        f.status = 'failed';
        f.message = failedDirs.get(parent);
        this.emit(f);
        continue;
      }
      let entries;
      try {
        entries = await this._listCached(this.dirIds.get(parent));
      } catch (e) {
        if (e instanceof AuthExpiredError || e instanceof CancelledError) throw e;
        await this._recheck();
        f.status = 'failed';
        f.message = `列举目标目录失败：${errMessage(e)}`;
        this.emit(f);
        continue;
      }
      const name = baseName(f.path);
      if (entries.some((e) => !e.isDir && e.name === name && e.sha1 === f.item.sha1)) {
        f.status = 'skipped';
        f.message = '目标目录已有同名且 SHA1 相同的文件';
        this.emit(f);
      }
    }
  }

  // ── 单文件秒传 ─────────────────────────────────────────────────────────

  async _uploadOne(f) {
    f.status = 'running';
    f.message = '';
    this.emit(f);
    const backoffs = this.options.backoffsMs;
    let retries = 0;
    for (;;) {
      const outcome = await this._attempt(f);
      if (outcome.retry) {
        if (retries < backoffs.length) {
          const ms = backoffs[retries++];
          f.message = `${outcome.message}，${ms / 1000}s 后重试（${retries}/${backoffs.length}）`;
          this.emit(f);
          await this._wait(ms);
          continue;
        }
        f.status = 'failed';
        f.message = `${outcome.message}，已重试 ${backoffs.length} 次`;
      } else {
        f.status = outcome.status;
        f.message = outcome.message || '';
        if (outcome.status === 'success') {
          const cid = this.dirIds.get(parentOf(f.path));
          const listing = this.listings.get(cid);
          if (listing) listing.push({ id: '', name: baseName(f.path), isDir: false, size: f.item.size, sha1: f.item.sha1 });
        }
      }
      this.emit(f);
      return;
    }
  }

  /** 一次完整握手（最多 maxRounds 次 initupload）。返回 {status,message} 或 {retry:true,message}。 */
  async _attempt(f) {
    const { item } = f;
    const name = baseName(item.path);
    const cid = this.dirIds.get(parentOf(item.path));
    if (!name.trim()) return { status: 'failed', message: '文件名非法' };
    let signKey = '';
    let signValue = '';
    for (let round = 1; round <= this.options.maxRounds; round++) {
      this._checkCancel();
      let res;
      try {
        this.stats.initCalls++;
        res = await this.api.initUpload({ name, size: item.size, sha1: item.sha1, cid, signKey, signValue });
      } catch (e) {
        if (e instanceof AuthExpiredError) throw e;
        // 响应解密/解析失败多半是凭证失效：复核一次（失效时抛 AuthExpiredError）
        if (!(e instanceof Api115Error) || e.kind !== 'network') await this._recheck();
        return { status: 'failed', message: errMessage(e) };
      }
      if (!res || typeof res !== 'object') {
        await this._recheck();
        return { status: 'failed', message: '115 秒传响应格式异常' };
      }
      const status = res.status;
      if (status === 2) return { status: 'success', message: round > 1 ? '已通过二次校验' : '' };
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
        const answer = await this._answer(item, start, end);
        if (!answer.sha1) return answer;
        signKey = newKey;
        signValue = answer.sha1.toUpperCase();
        continue;
      }
      await this._recheck();
      const msg = String(res.statusmsg || res.error || res.message || '未知错误');
      return { status: 'failed', message: `115 秒传失败(status=${status})：${msg}` };
    }
    return { status: 'failed', message: '握手未完成' };
  }

  async _answer(item, start, end) {
    if (start === 0 && end === item.size - 1) {
      this.stats.localAnswers++;
      return { sha1: item.sha1 };
    }
    if (item.preid && start === 0 && end === PREID_END) {
      this.stats.localAnswers++;
      return { sha1: item.preid };
    }
    if (!this.relay || !this.share) {
      return { status: 'failed', message: `115 要求校验区间 ${start}-${end}，旧格式链接没有分享方可以应答` };
    }
    const ts = Math.floor(this.now() / 1000);
    const { shareId, authToken, macKey } = this.share;
    const mac = await challengeMac(macKey, shareId, item.id, start, end, ts);
    try {
      this.stats.relayChallenges++;
      const sha1 = await this.relay.challenge(shareId, authToken, { item_id: item.id, start, end, ts, mac });
      return { sha1 };
    } catch (e) {
      if (!(e instanceof RelayError)) throw e;
      if (e.code === 'share_offline') {
        return { status: 'share_offline', message: '分享方当前不在线，无法应答 115 的区间校验' };
      }
      if (RETRYABLE_RELAY_CODES.has(e.code) || e.status === 504) {
        return { retry: true, message: describeRelayError(e) };
      }
      return { status: 'failed', message: `区间校验失败：${describeRelayError(e)}` };
    }
  }
}

module.exports = {
  ImportJob, CancelledError, AccountChangedError, FINAL_STATUSES, STATUS_LABELS, DEFAULTS, parentOf, baseName, ancestors,
};
