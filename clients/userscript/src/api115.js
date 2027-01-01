'use strict';
// 115 网页 API，请求形状与 DriveCat 的 115 网盘实现逐项一致：
//   login()          ← uploadinfo → user_id / userkey
//   listDir()        ← 文件列表分页（含 sha）
//   mkdir()          ← files/add（pid, cname）
//   initUpload()     ← 上传签名 + token + initupload（k_ec + 加密表单 + 解密响应）
// 传输层 request() 由调用方注入：油猴环境下是 GM_xmlhttpRequest（带浏览器 Cookie），测试里是假 115。

const { utf8Encode, utf8Decode } = require('./bytes');
const { md5Hex } = require('./md5');
const { sha1Hex } = require('./digest');
const { EccCipher } = require('./ecc115');

const API_UPLOAD_INFO = 'https://proapi.115.com/app/uploadinfo';
const API_FILE_LIST = 'https://webapi.115.com/files';
const API_DIR_ADD = 'https://webapi.115.com/files/add';
const API_UPLOAD_INIT = 'https://uplb.115.com/4.0/initupload.php';
const APP_VERSION = '27.0.5.7';
// DriveCat 的默认请求头（Cookie 由浏览器自动附带）
const BASE_HEADERS = Object.freeze({
  'User-Agent': 'Mozilla/5.0 115Browser/27.0.5.7',
  Referer: 'https://115.com/',
  Accept: 'application/json',
});
const LIST_PAGE_LIMIT = 1000;
const MKDIR_EXISTS = 20004; // files/add：同名目录已存在
const LIST_MAX_PAGES = 100;
const TIMEOUT_MS = 60000;

class AuthExpiredError extends Error {}

class Api115Error extends Error {
  /** kind: network | http | parse | list | state */
  constructor(message, { kind = 'state', status = 0 } = {}) {
    super(message);
    this.kind = kind;
    this.status = status;
  }
}

/** Python urllib.parse.quote_plus：保留 [A-Za-z0-9_.~-]，空格 → +，其余按 UTF-8 %XX（大写）。 */
function quotePlus(value) {
  let out = '';
  for (const b of utf8Encode(String(value))) {
    if ((b >= 0x30 && b <= 0x39) || (b >= 0x41 && b <= 0x5a) || (b >= 0x61 && b <= 0x7a)
      || b === 0x2d || b === 0x2e || b === 0x5f || b === 0x7e) {
      out += String.fromCharCode(b);
    } else if (b === 0x20) {
      out += '+';
    } else {
      out += `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
    }
  }
  return out;
}

/** Python urllib.parse.urlencode（有序键值对）。 */
function urlencode(pairs) {
  return pairs.map(([k, v]) => `${quotePlus(k)}=${quotePlus(v)}`).join('&');
}

function extractSha1(f) {
  if (typeof f.sha === 'string') {
    const sha = f.sha.trim().toLowerCase();
    if (sha) return sha;
  }
  return null;
}

/**
 * 115 回显的 cid 是否就是请求的 cid。回显可能是字符串也可能是 JSON 数字；19 位的 cid 被
 * JSON.parse 成数字后会丢精度，所以数字按同样的方式（Number）比较。
 */
function sameCid(echoed, wanted) {
  if (typeof echoed === 'number') return echoed === Number(wanted);
  return String(echoed) === String(wanted);
}

/** 115 错误码（errno / errNo / code / statuscode 任一，数字或字符串），没有返回 null。 */
function errorCode(result) {
  for (const key of ['errno', 'errNo', 'code', 'statuscode']) {
    const n = Number(result[key]);
    if (result[key] !== undefined && result[key] !== null && result[key] !== '' && Number.isInteger(n)) return n;
  }
  return null;
}

/** 将服务端返回的 cid 规范为无损数字字符串；不安全的大整数（超过 MAX_SAFE_INTEGER）或非数字返回 null。 */
function safeCidStr(raw) {
  if (typeof raw === 'string') {
    const s = raw.trim();
    return /^\d+$/.test(s) ? s : null;
  }
  if (typeof raw === 'number') {
    return Number.isSafeInteger(raw) && raw >= 0 ? String(raw) : null;
  }
  return null;
}

/** 列表条目 → 文件信息：没有 fid 的是目录（cid 是它自己的 id），文件的 cid 是父目录。 */
function toEntry(f) {
  const isDir = !Object.prototype.hasOwnProperty.call(f, 'fid');
  return {
    id: String(f.fid || f.cid),
    name: typeof f.n === 'string' ? f.n : String(f.n ?? ''),
    size: f.s ? Number(f.s) : 0,
    isDir,
    sha1: isDir ? null : extractSha1(f),
    pickcode: isDir ? null : f.pc || null,
  };
}

class Api115 {
  /**
   * @param {object} opts
   * @param {Function} opts.request ({method,url,headers,body,responseType,timeout,anonymous}) => Promise<{status, body}>
   * @param {Function} [opts.eccFactory] 测试时注入固定密钥的 EccCipher
   * @param {Function} [opts.now] 毫秒时间戳
   * @param {object} [opts.headers] 覆盖默认请求头
   */
  constructor({ request, eccFactory, now, headers } = {}) {
    if (typeof request !== 'function') throw new Error('Api115 needs a request transport');
    this.request = request;
    this.eccFactory = eccFactory || (() => new EccCipher());
    this.now = now || (() => Date.now());
    this.headers = { ...BASE_HEADERS, ...(headers || {}) };
    this.userId = null;
    this.userkey = null;
    this._ecc = null;
  }

  get ecc() {
    if (!this._ecc) this._ecc = this.eccFactory();
    return this._ecc;
  }

  async _send(opts) {
    let resp;
    try {
      resp = await this.request({
        method: 'GET', timeout: TIMEOUT_MS, ...opts, headers: { ...this.headers, ...(opts.headers || {}) },
      });
    } catch (e) {
      throw new Api115Error(`115 网络错误：${e && e.message ? e.message : e}`, { kind: 'network' });
    }
    if (!resp || resp.status < 200 || resp.status >= 300) {
      const status = resp ? resp.status : 0;
      throw new Api115Error(`115 接口返回 HTTP ${status}`, { kind: 'http', status });
    }
    return resp.body;
  }

  /** _request_json：115 的 Content-Type 不标准，手动解析；解析失败返回 {}。 */
  async _json(opts) {
    const text = await this._send({ ...opts, responseType: 'text' });
    try {
      const value = JSON.parse(text);
      return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch (e) {
      return {};
    }
  }

  /** 校验登录态；凭证确定失效时抛 AuthExpiredError，响应无法解析时抛 Api115Error。 */
  async login({ updateCache = true } = {}) {
    const data = await this._json({ url: API_UPLOAD_INFO });
    if (!Object.keys(data).length) {
      throw new Api115Error('115 登录检查失败：uploadinfo 响应为空或无法解析', { kind: 'parse' });
    }
    const uid = data.user_id;
    if (uid && !['', 'None', '0'].includes(String(uid))) {
      if (updateCache) {
        this.userId = String(uid);
        this.userkey = data.userkey ? String(data.userkey) : null;
      }
      return true;
    }
    if (updateCache) {
      this.userId = null;
      this.userkey = null;
    }
    throw new AuthExpiredError('115 登录已失效，请在 115 网页重新登录后点“继续”');
  }

  /** 只读登录态探测：不改写 this.userId / this.userkey，避免预检查并发污染正在运行的 ImportJob。 */
  async probeLogin() {
    return this.login({ updateCache: false });
  }

  /** @param {{force?: boolean}} [opts] force：不用缓存的 user_id / userkey，重新读一次（每次任务开始时用，防止换了账号） */
  async ensureLogin({ force = false } = {}) {
    if (force || !this.userId || !this.userkey) await this.login();
    if (!this.userkey) throw new Api115Error('115 登录态不可用：uploadinfo 未返回 userkey');
  }

  /** 失败后复核凭证（DriveCat rapid_upload 的做法）：失效则抛 AuthExpiredError，其他错误忽略。 */
  async recheckAuth() {
    try {
      await this.login();
    } catch (e) {
      if (e instanceof AuthExpiredError) throw e;
    }
  }

  async calcSignature(fileId, target) {
    const digester = await sha1Hex(this.userId + fileId + target + '0');
    return (await sha1Hex(this.userkey + digester + '000000')).toUpperCase();
  }

  calcToken(fileId, fileSize, signKey, signValue, timestamp) {
    return md5Hex(
      'Qclm8MGWUv59TnrR0XPg' + fileId + String(fileSize) + signKey + signValue
      + this.userId + String(timestamp) + md5Hex(this.userId) + APP_VERSION,
    );
  }

  /**
   * 单次 initupload（与 DriveCat 秒传时发出的一次 initupload 请求相同）。
   * @returns {Promise<object>} 解密后的 JSON：status 2 成功 / 1 需真实上传 / 7 二次校验
   */
  async initUpload({ name, size, sha1, cid, signKey = '', signValue = '' }) {
    await this.ensureLogin();
    const fileId = String(sha1).toUpperCase();
    const target = `U_1_${cid}`;
    const signVal = String(signValue).toUpperCase();
    const signature = await this.calcSignature(fileId, target);
    const ecc = this.ecc;
    const now = Math.floor(this.now() / 1000);
    const form = [
      ['appid', '0'],
      ['appversion', APP_VERSION],
      ['userid', this.userId],
      ['filename', name],
      ['filesize', String(size)],
      ['fileid', fileId],
      ['target', target],
      ['sig', signature],
      ['t', String(now)],
      ['token', this.calcToken(fileId, size, signKey, signVal, now)],
    ];
    if (signKey && signVal) form.push(['sign_key', signKey], ['sign_val', signVal]);
    const url = `${API_UPLOAD_INIT}?k_ec=${encodeURIComponent(ecc.encodeToken(now))}`;
    const body = ecc.encode(utf8Encode(urlencode(form)));
    const raw = await this._send({
      method: 'POST',
      url,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body,
      responseType: 'bytes',
    });
    try {
      return JSON.parse(utf8Decode(ecc.decode(raw)));
    } catch (e) {
      throw new Api115Error(`115 秒传响应无法解析：${e.message}`, { kind: 'parse' });
    }
  }

  async _queryList(cid, params, { checkOffset = false, offset = 0, missingMsg = null } = {}) {
    const data = await this._json({ url: `${API_FILE_LIST}?${urlencode(params)}` });
    if (!Object.keys(data).length) {
      throw new Api115Error(`115 列举 cid=${cid} 响应无法解析`, { kind: 'list' });
    }
    if (Object.prototype.hasOwnProperty.call(data, 'state') && !data.state) {
      throw new Api115Error(`115 列举 cid=${cid} 失败：${data.error || data.errNo || data.errno || ''}`, { kind: 'list' });
    }
    // 目录不存在（已删除 / cid 打错）时 115 可能直接返回根目录的列表：回显的 cid 不符必须报错，
    // 否则会把根目录当成目标目录（沿用根目录里的同名文件夹、把文件误判为已存在）
    if (data.cid !== undefined && data.cid !== null && !sameCid(data.cid, cid)) {
      throw new Api115Error(
        missingMsg ? missingMsg(data.cid) : `115 列举 cid=${cid} 返回的是另一个目录（cid=${data.cid}），目标目录可能不存在或已被删除`,
        { kind: 'list' },
      );
    }
    if (checkOffset && data.offset !== undefined && data.offset !== null) {
      const echoed = Number(data.offset);
      if (!Number.isInteger(echoed) || echoed !== offset) {
        throw new Api115Error(`115 列举 cid=${cid} offset 回显不符：请求 ${offset}，回显 ${data.offset}`, { kind: 'list' });
      }
    }
    return data;
  }

  async _listPage(cid, offset, limit, order, asc) {
    const params = [
      ['aid', '1'], ['cid', String(cid)], ['o', order], ['asc', asc],
      ['offset', String(offset)], ['show_dir', '1'], ['limit', String(limit)],
      ['snap', '0'], ['record_open_time', '1'], ['format', 'json'], ['fc_mix', '0'],
    ];
    const data = await this._queryList(cid, params, { checkOffset: true, offset });
    const raw = Array.isArray(data.data) ? data.data : [];
    return { entries: raw.map(toEntry), count: parseInt(data.count || 0, 10) || 0 };
  }

  /** 列出目录下全部条目（自动翻页）。支持可选 onPage 回调用于分页间取消检查与交接令牌续期。失败抛 Api115Error。 */
  async listDir(cid, { onPage } = {}) {
    const all = [];
    let offset = 0;
    for (let page = 0; page < LIST_MAX_PAGES; page++) {
      if (onPage) await onPage(page);
      const { entries, count } = await this._listPage(cid, offset, LIST_PAGE_LIMIT, 'user_ptime', '0');
      all.push(...entries);
      if (entries.length < LIST_PAGE_LIMIT) return all;
      offset += entries.length;
      if (count > 0 && offset >= count) return all;
    }
    throw new Api115Error(`115 列举 cid=${cid} 超过 ${LIST_MAX_PAGES} 页上限`, { kind: 'list' });
  }

  /**
   * 列举目录下的子目录及完整面包屑路径（界面选目录用）：
   * { cid, path: [{cid, name}], dirs: [{cid, name}], truncated, unsafeCidCount? }。
   * 支持 isCancelled 回调在分页间提前中止，防御 19 位不安全数值 CID 与短页提前截断。
   */
  async listSubdirs(cid, { isCancelled } = {}) {
    const target = safeCidStr(cid ?? '0');
    if (target === null) {
      throw new Api115Error(`无效的目录 cid：${cid}`, { kind: 'list' });
    }
    const dirs = [];
    let path = [];
    let offset = 0;
    let truncated = false;
    let unsafeCidCount = 0;
    const maxPages = 10;
    for (let page = 0; page < maxPages; page++) {
      if (isCancelled && isCancelled()) return { cid: target, path, dirs, truncated: false, cancelled: true };
      const params = [
        ['aid', '1'], ['cid', target], ['o', 'user_ptime'], ['asc', '0'],
        ['offset', String(offset)], ['show_dir', '1'], ['limit', String(LIST_PAGE_LIMIT)],
        ['snap', '0'], ['record_open_time', '0'], ['format', 'json'], ['fc_mix', '0'],
      ];
      const data = await this._queryList(target, params, {
        checkOffset: true,
        offset,
        missingMsg: () => `目录 ${target} 不存在`,
      });
      if (isCancelled && isCancelled()) return { cid: target, path, dirs, truncated: false, cancelled: true };
      if (!Array.isArray(data.data)) {
        throw new Api115Error(`115 列举 cid=${target} 响应缺少目录列表`, { kind: 'list' });
      }
      if (page === 0) {
        if (target === '0') {
          path = [];
        } else {
          const rawPath = Array.isArray(data.path) ? data.path : [];
          path = [];
          for (const p of rawPath) {
            const pcid = safeCidStr(p && p.cid);
            if (!pcid || pcid === '0') continue;
            path.push({ cid: pcid, name: String(p.name || pcid) });
          }
        }
      }
      const raw = data.data;
      let sawFile = false;
      for (const item of raw) {
        if (!item || typeof item !== 'object') continue;
        const isDir = !Object.prototype.hasOwnProperty.call(item, 'fid');
        if (isDir) {
          const dcid = safeCidStr(item.cid);
          if (dcid && dcid !== '0') {
            dirs.push({ cid: dcid, name: typeof item.n === 'string' ? item.n : String(item.n ?? dcid) });
          } else {
            unsafeCidCount++;
          }
        } else {
          sawFile = true;
        }
      }
      const count = parseInt(data.count || 0, 10) || 0;
      if (raw.length === 0 || sawFile) break;
      offset += raw.length;
      if (count > 0) {
        if (offset >= count) break;
      } else if (raw.length < LIST_PAGE_LIMIT) {
        break;
      }
      if (page === maxPages - 1) truncated = true;
    }
    const out = { cid: target, path, dirs, truncated };
    if (unsafeCidCount > 0) out.unsafeCidCount = unsafeCidCount;
    return out;
  }

  /**
   * files/add。网络错误 / 非 2xx 抛 Api115Error（kind network / http），不会当成「已存在」吞掉。
   * @returns {Promise<{id: string|null, errno: number|null, error: string}>}
   *   成功：{id}；115 拒绝：id 为 null，errno 为 115 错误码（20004 = 同名目录已存在），error 为 115 的说明。
   */
  async mkdir(pid, name) {
    const result = await this._json({
      method: 'POST',
      url: API_DIR_ADD,
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: urlencode([['pid', String(pid)], ['cname', name]]),
    });
    const id = result.error ? null : result.cid || result.file_id;
    if (id) return { id: String(id), errno: null, error: '' };
    const error = result.error ? String(result.error) : Object.keys(result).length ? '未返回目录 id' : '响应无法解析';
    return { id: null, errno: errorCode(result), error };
  }

  /** 目录路径链（界面显示用，best-effort）：[{cid, name}]，不含根目录。 */
  async folderPath(cid) {
    if (String(cid) === '0') return [];
    const params = [['aid', '1'], ['cid', String(cid)], ['offset', '0'], ['limit', '1'], ['show_dir', '1'], ['format', 'json']];
    const data = await this._queryList(cid, params, { missingMsg: () => `目录 ${cid} 不存在` });
    return (Array.isArray(data.path) ? data.path : [])
      .filter((p) => String(p.cid) !== '0')
      .map((p) => ({ cid: String(p.cid), name: String(p.name || p.cid) }));
  }
}

module.exports = {
  Api115, AuthExpiredError, Api115Error, quotePlus, urlencode, toEntry, sameCid, safeCidStr, MKDIR_EXISTS,
  APP_VERSION, BASE_HEADERS, API_UPLOAD_INFO, API_FILE_LIST, API_DIR_ADD, API_UPLOAD_INIT,
};
