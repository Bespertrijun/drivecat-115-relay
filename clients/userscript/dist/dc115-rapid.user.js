// ==UserScript==
// @name         dc115 秒传导入（115 网页版）
// @namespace    dc115-rapid
// @version      0.3.1
// @description  在 115 网页上接收 dc115-v1 分享链接与 dc115 群组网页交接的单帖秒存，用自己的 115 账号秒传到当前目录（无需安装 DriveCat）
// @author       Bespertrijun
// @license      Apache-2.0
// @homepageURL  https://github.com/Bespertrijun/drivecat-115-relay
// @supportURL   https://github.com/Bespertrijun/drivecat-115-relay/issues
// @updateURL    https://raw.githubusercontent.com/Bespertrijun/drivecat-115-relay/main/clients/userscript/dist/dc115-rapid.user.js
// @downloadURL  https://raw.githubusercontent.com/Bespertrijun/drivecat-115-relay/main/clients/userscript/dist/dc115-rapid.user.js
// @match        https://115.com/*
// @noframes
// @run-at       document-start
// @grant        GM_xmlhttpRequest
// @grant        GM_getValue
// @grant        GM_setValue
// @grant        GM_deleteValue
// @grant        GM_registerMenuCommand
// @connect      115.com
// @connect      proapi.115.com
// @connect      webapi.115.com
// @connect      uplb.115.com
// @connect      *
// ==/UserScript==

/* 由 build.mjs 从 src/ 生成，请勿直接编辑。 */
(function () {
'use strict';
var __defs = {
"aes": function (module, exports, require) {
'use strict';
// AES-128 + CBC，不做任何填充（调用方负责补齐 16 字节）。
// WebCrypto 的 AES-CBC 强制 PKCS#7，而 115 用零填充、响应也不带填充，所以这里用纯 JS 实现。

const SBOX = new Uint8Array(256);
const INV_SBOX = new Uint8Array(256);

(function buildSbox() {
  const rotl8 = (x, s) => ((x << s) | (x >>> (8 - s))) & 0xff;
  let p = 1;
  let q = 1;
  do {
    // p *= 3, q /= 3（GF(2^8)），q 即 p 的乘法逆元
    p = (p ^ ((p << 1) & 0xff) ^ (p & 0x80 ? 0x1b : 0)) & 0xff;
    q ^= q << 1;
    q ^= q << 2;
    q ^= q << 4;
    q &= 0xff;
    if (q & 0x80) q ^= 0x09;
    SBOX[p] = (q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63) & 0xff;
  } while (p !== 1);
  SBOX[0] = 0x63;
  for (let i = 0; i < 256; i++) INV_SBOX[SBOX[i]] = i;
})();

function xtime(b) {
  return ((b << 1) ^ (b & 0x80 ? 0x1b : 0)) & 0xff;
}

function gmul(a, b) {
  let r = 0;
  while (b) {
    if (b & 1) r ^= a;
    a = xtime(a);
    b >>= 1;
  }
  return r;
}

function expandKey(key) {
  if (key.length !== 16) throw new Error('AES-128 key must be 16 bytes');
  const w = new Uint8Array(176);
  w.set(key);
  let rcon = 1;
  for (let i = 16; i < 176; i += 4) {
    let t0 = w[i - 4];
    let t1 = w[i - 3];
    let t2 = w[i - 2];
    let t3 = w[i - 1];
    if (i % 16 === 0) {
      const tmp = t0;
      t0 = SBOX[t1] ^ rcon;
      t1 = SBOX[t2];
      t2 = SBOX[t3];
      t3 = SBOX[tmp];
      rcon = xtime(rcon);
    }
    w[i] = w[i - 16] ^ t0;
    w[i + 1] = w[i - 15] ^ t1;
    w[i + 2] = w[i - 14] ^ t2;
    w[i + 3] = w[i - 13] ^ t3;
  }
  return w;
}

function addRoundKey(s, w, round) {
  const off = round * 16;
  for (let i = 0; i < 16; i++) s[i] ^= w[off + i];
}

function encryptBlock(s, w) {
  addRoundKey(s, w, 0);
  const t = new Uint8Array(16);
  for (let round = 1; round <= 10; round++) {
    // SubBytes + ShiftRows（state 按列存放：s[r + 4c]）
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) t[r + 4 * c] = SBOX[s[r + 4 * ((c + r) & 3)]];
    }
    if (round !== 10) {
      for (let c = 0; c < 4; c++) {
        const a0 = t[4 * c];
        const a1 = t[4 * c + 1];
        const a2 = t[4 * c + 2];
        const a3 = t[4 * c + 3];
        s[4 * c] = xtime(a0) ^ xtime(a1) ^ a1 ^ a2 ^ a3;
        s[4 * c + 1] = a0 ^ xtime(a1) ^ xtime(a2) ^ a2 ^ a3;
        s[4 * c + 2] = a0 ^ a1 ^ xtime(a2) ^ xtime(a3) ^ a3;
        s[4 * c + 3] = xtime(a0) ^ a0 ^ a1 ^ a2 ^ xtime(a3);
      }
    } else {
      s.set(t);
    }
    addRoundKey(s, w, round);
  }
}

function decryptBlock(s, w) {
  addRoundKey(s, w, 10);
  const t = new Uint8Array(16);
  for (let round = 9; round >= 0; round--) {
    // InvShiftRows + InvSubBytes
    for (let c = 0; c < 4; c++) {
      for (let r = 0; r < 4; r++) t[r + 4 * ((c + r) & 3)] = INV_SBOX[s[r + 4 * c]];
    }
    s.set(t);
    addRoundKey(s, w, round);
    if (round !== 0) {
      for (let c = 0; c < 4; c++) {
        const a0 = s[4 * c];
        const a1 = s[4 * c + 1];
        const a2 = s[4 * c + 2];
        const a3 = s[4 * c + 3];
        s[4 * c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
        s[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
        s[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
        s[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
      }
    }
  }
}

function checkArgs(iv, data) {
  if (iv.length !== 16) throw new Error('AES-CBC iv must be 16 bytes');
  if (data.length % 16 !== 0) throw new Error('AES-CBC data length must be a multiple of 16');
}

/** AES-128-CBC 加密，data 必须已是 16 的倍数（不填充）。 */
function aesCbcEncrypt(key, iv, data) {
  checkArgs(iv, data);
  const w = expandKey(key);
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(16);
  let prev = iv;
  for (let off = 0; off < data.length; off += 16) {
    for (let i = 0; i < 16; i++) block[i] = data[off + i] ^ prev[i];
    encryptBlock(block, w);
    out.set(block, off);
    prev = out.subarray(off, off + 16);
  }
  return out;
}

/** AES-128-CBC 解密，不去填充。 */
function aesCbcDecrypt(key, iv, data) {
  checkArgs(iv, data);
  const w = expandKey(key);
  const out = new Uint8Array(data.length);
  const block = new Uint8Array(16);
  let prev = iv;
  for (let off = 0; off < data.length; off += 16) {
    block.set(data.subarray(off, off + 16));
    decryptBlock(block, w);
    for (let i = 0; i < 16; i++) out[off + i] = block[i] ^ prev[i];
    prev = data.subarray(off, off + 16);
  }
  return out;
}

module.exports = { aesCbcEncrypt, aesCbcDecrypt, SBOX };
},
"api115": function (module, exports, require) {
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
},
"bytes": function (module, exports, require) {
'use strict';
// 字节工具：UTF-8、hex、Base64 / Base64URL、拼接、小端整数。

const B64_STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

function lookup(alphabet) {
  const table = new Int16Array(128).fill(-1);
  for (let i = 0; i < alphabet.length; i++) table[alphabet.charCodeAt(i)] = i;
  return table;
}
const STD_LOOKUP = lookup(B64_STD);
const URL_LOOKUP = lookup(B64_URL);

function utf8Encode(text) {
  return new TextEncoder().encode(text);
}

/**
 * 严格 UTF-8 解码（非法字节抛错，与 Python bytes.decode('utf-8') 一致）。
 * @param {boolean} [keepBom] 保留开头的 BOM（U+FEFF）。TextDecoder 默认会悄悄去掉它；保留后 JSON.parse
 *   会拒绝 BOM 开头的文本，与 Python json.loads 一致。
 */
function utf8Decode(bytes, keepBom = false) {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: keepBom }).decode(bytes);
}

function toHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, '0');
  return out;
}

function fromHex(hex) {
  if (typeof hex !== 'string' || hex.length % 2 || /[^0-9a-fA-F]/.test(hex)) {
    throw new Error('invalid hex');
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
  return out;
}

function encode64(bytes, alphabet, pad) {
  let out = '';
  let i = 0;
  for (; i + 2 < bytes.length; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + alphabet[n & 63];
  }
  const rest = bytes.length - i;
  if (rest === 1) {
    const n = bytes[i] << 16;
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + (pad ? '==' : '');
  } else if (rest === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out += alphabet[n >> 18] + alphabet[(n >> 12) & 63] + alphabet[(n >> 6) & 63] + (pad ? '=' : '');
  }
  return out;
}

function decode64(text, table) {
  const len = text.length;
  if (len % 4 === 1) throw new Error('invalid base64 length');
  const out = new Uint8Array(Math.floor((len * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < len; i++) {
    const c = text.charCodeAt(i);
    const v = c < 128 ? table[c] : -1;
    if (v < 0) throw new Error('invalid base64 character');
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >> bits) & 0xff;
    }
  }
  return out.subarray(0, o);
}

/** 标准 Base64（带 = 填充）。 */
function b64Encode(bytes) {
  return encode64(bytes, B64_STD, true);
}

/** 严格的标准 Base64 解码：只允许字母表字符，长度是 4 的倍数，= 只能出现在末尾 1~2 位。 */
function b64Decode(text) {
  if (typeof text !== 'string' || text.length % 4 !== 0) throw new Error('invalid base64');
  const m = /^([A-Za-z0-9+/]*)(={0,2})$/.exec(text);
  if (!m) throw new Error('invalid base64');
  if (m[2] && (m[1].length + m[2].length) % 4 !== 0) throw new Error('invalid base64');
  return decode64(m[1], STD_LOOKUP);
}

/** 无填充 Base64URL。 */
function b64uEncode(bytes) {
  return encode64(bytes, B64_URL, false);
}

function b64uDecode(text) {
  return decode64(text.replace(/=+$/, ''), URL_LOOKUP);
}

/**
 * 严格的无填充 Base64URL 解码（GROUPS_PROTOCOL.md §0）：只允许字母表字符、不得带 = 填充、
 * 必须是规范编码（末尾多余的比特为 0，即重新编码后与输入逐字符相同）。不合法抛错。
 * @param {number} [length] 要求解码后恰好这么多字节
 */
function b64uDecodeStrict(text, length) {
  if (typeof text !== 'string' || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    throw new Error('invalid base64url');
  }
  const raw = decode64(text, URL_LOOKUP);
  if (b64uEncode(raw) !== text) throw new Error('non-canonical base64url');
  if (length !== undefined && raw.length !== length) throw new Error('unexpected base64url length');
  return raw;
}

function concatBytes(...parts) {
  let total = 0;
  for (const p of parts) total += p.length;
  const out = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function readU32LE(buf, off) {
  return (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0;
}

function writeU32LE(buf, off, value) {
  buf[off] = value & 0xff;
  buf[off + 1] = (value >>> 8) & 0xff;
  buf[off + 2] = (value >>> 16) & 0xff;
  buf[off + 3] = (value >>> 24) & 0xff;
}

function bigToBytes(value, length) {
  const out = new Uint8Array(length);
  let v = value;
  for (let i = length - 1; i >= 0; i--) {
    out[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  if (v !== 0n) throw new Error('integer too large');
  return out;
}

function bytesToBig(bytes) {
  let v = 0n;
  for (const b of bytes) v = (v << 8n) | BigInt(b);
  return v;
}

module.exports = {
  utf8Encode, utf8Decode, toHex, fromHex,
  b64Encode, b64Decode, b64uEncode, b64uDecode, b64uDecodeStrict,
  concatBytes, readU32LE, writeU32LE, bigToBytes, bytesToBig,
};
},
"crc32": function (module, exports, require) {
'use strict';
// CRC-32（zlib / IEEE 802.3，多项式 0xEDB88320），与 Python zlib.crc32 一致。

const TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  TABLE[n] = c >>> 0;
}

/** @param {Uint8Array} bytes @param {number} [crc=0] 续算时传入上一段结果 @returns {number} 无符号 32 位 */
function crc32(bytes, crc = 0) {
  let c = (crc ^ 0xffffffff) >>> 0;
  for (let i = 0; i < bytes.length; i++) c = TABLE[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

module.exports = { crc32 };
},
"dc115": function (module, exports, require) {
'use strict';
// dc115-v1 协议（PROTOCOL.md §1–§3、§4.5 challenge mac）：链接解析、密钥派生、清单解密与校验；
// 以及群组单帖交接（GROUPS_PROTOCOL.md §4–§6、§8）：交接载荷解码、封包解密、帖子清单 / 卡片校验、群 challenge mac。
// 参考实现：testdata/gen_vectors.py。key / enc_key / mac_key / 提取码 / 帖子密钥只在本地使用，不外发。

const { utf8Encode, utf8Decode, toHex, b64Decode, b64uDecode, b64uDecodeStrict, concatBytes } = require('./bytes');
const { sha256, hmacSha256Hex, hkdfSha256, aesGcmDecrypt } = require('./digest');

const SALT = utf8Encode('dc115-salt-v1');
const AAD = utf8Encode('dc115-manifest-v1');
const MAX_PAYLOAD = 2097152; // §3.2：解码后的封包 ≤ 2 MiB，且 > 29 字节
const MIN_PAYLOAD = 1 + 12 + 16;
const MAX_JSON_BYTES = 16 * 1024 * 1024; // §3.2：解压后 ≤ 16 MiB，边解压边限长（防 gzip 炸弹）
// §3.1 上限（与 testdata/gen_vectors.py 一致），长度按 Unicode 码点计
const MAX_ITEMS = 100000;
const MAX_EMPTY_DIRS = 5000;
const MAX_PATH_SEGMENTS = 32;
const MAX_SEGMENT_CHARS = 255;
const MAX_PATH_CHARS = 1024;
const SHA1_RE = /^[0-9a-f]{40}$/;
const PREID_END = 131071;

// §1/§2：「空白」只指 6 个 ASCII 字符 \t \n \v \f \r 和空格。String.prototype.trim()
// 与 Python 默认的 str.strip() 还会去掉 U+3000、U+00A0（trim() 连 U+FEFF 也去）等
// Unicode 空白，而这些在提取码里是有效字符，所以不能用。
const STRIP_RE = /^[\t\n\v\f\r ]+|[\t\n\v\f\r ]+$/g;

/** 只去掉首尾的 6 个 ASCII 空白字符。 */
function asciiStrip(text) {
  return String(text).replace(STRIP_RE, '');
}

class ManifestError extends Error {
  constructor(code, message) {
    super(message || code);
    this.code = code;
  }
}

// ── 链接（§1） ───────────────────────────────────────────────────────────

/** dict(p.partition("=")[::2] for p in s.split("&") if p) */
function splitPairs(text) {
  const out = new Map();
  for (const part of text.split('&')) {
    if (!part) continue;
    const eq = part.indexOf('=');
    if (eq < 0) out.set(part, '');
    else out.set(part.slice(0, eq), part.slice(eq + 1));
  }
  return out;
}

/** Python urllib.parse.unquote：%XX 连续段按 UTF-8（errors=replace）解码，不把 + 当空格。 */
function pyUnquote(text) {
  return text.replace(/(?:%[0-9A-Fa-f]{2})+/g, (run) => {
    const bytes = new Uint8Array(run.length / 3);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(run.substr(i * 3 + 1, 2), 16);
    return new TextDecoder('utf-8').decode(bytes);
  });
}

// §1 Relay 地址语法：http(s)://host[:port]，最多一个结尾 /；host 只能是 ASCII 字母数字 "-" "."，
// 或方括号 IPv6 字面量；端口 1~65535；scheme 不分大小写。与 gen_vectors._RELAY_URL_RE 相同。
// 不带 m 标志，"$" 只匹配串尾（不会放过结尾换行）。
const RELAY_URL_RE = /^https?:\/\/(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:.]+\])(?::([0-9]{1,5}))?\/?$/i;

function validRelayUrl(url) {
  const m = RELAY_URL_RE.exec(url);
  if (!m) return false;
  return m[1] === undefined || (Number(m[1]) >= 1 && Number(m[1]) <= 65535);
}

/** "HTTPS://Host:443/" → "https://Host:443"（scheme 转小写、去掉结尾 /，主机名保持原样）。 */
function canonicalRelay(url) {
  const i = url.indexOf('://');
  return url.slice(0, i).toLowerCase() + url.slice(i).replace(/\/$/, '');
}

function validShareId(text) {
  return /^[A-Za-z0-9]{12}$/.test(text);
}

function validKey(text) {
  if (!/^[A-Za-z0-9_-]{22}$/.test(text)) return false;
  try {
    return b64uDecode(text).length === 16;
  } catch (e) {
    return false;
  }
}

/**
 * 解析网页短链 / dc115:// 紧凑码，结果格式与 testdata/vectors.json 的 links[].expected 相同。
 * 首尾只去掉 6 个 ASCII 空白（§1）。
 */
function parseLink(input) {
  const text = asciiStrip(input);
  const lower = text.toLowerCase();
  if (lower.startsWith('dc115://')) {
    let body = text.slice('dc115://'.length);
    let key = '';
    const hashAt = body.indexOf('#');
    if (hashAt >= 0) {
      key = body.slice(hashAt + 1);
      body = body.slice(0, hashAt);
    }
    const qAt = body.indexOf('?');
    const shareId = qAt >= 0 ? body.slice(0, qAt) : body;
    const query = qAt >= 0 ? body.slice(qAt + 1) : '';
    let relay = null;
    if (query) {
      const params = splitPairs(query);
      if (params.has('r')) {
        const raw = pyUnquote(params.get('r'));
        if (!validRelayUrl(raw)) return { error: 'invalid_relay' };
        relay = canonicalRelay(raw);
      }
    }
    if (!validShareId(shareId)) return { error: 'invalid_share_id' };
    if (!validKey(key)) return { error: 'invalid_key' };
    return { kind: 'dc115', share_id: shareId, key_b64u: key, relay };
  }
  if (lower.startsWith('http://') || lower.startsWith('https://')) {
    // §1 按字面切分（不用会改写输入的 URL 解析器）：第一个 # 之后是 fragment，
    // 其前第一个 ? 起是 query（忽略），剩余部分第一个 / 之前是 host[:port]，之后是路径。
    const sep = text.indexOf('://');
    const scheme = text.slice(0, sep).toLowerCase();
    let rest = text.slice(sep + 3);
    let fragment = '';
    const h = rest.indexOf('#');
    if (h >= 0) {
      fragment = rest.slice(h + 1);
      rest = rest.slice(0, h);
    }
    const q = rest.indexOf('?');
    if (q >= 0) rest = rest.slice(0, q);
    const slash = rest.indexOf('/');
    const netloc = slash >= 0 ? rest.slice(0, slash) : rest;
    const path = slash >= 0 ? rest.slice(slash) : '';
    const segs = path.replace(/\/+$/, '').split('/');
    if (segs.length !== 3 || segs[1] !== 's') return { error: 'not_a_share_link' };
    const shareId = segs[2];
    const key = splitPairs(fragment).get('k') || '';
    if (!validShareId(shareId)) return { error: 'invalid_share_id' };
    if (!validKey(key)) return { error: 'invalid_key' };
    const relay = `${scheme}://${netloc}`;
    if (!validRelayUrl(relay)) return { error: 'invalid_relay' };
    return { kind: 'web', share_id: shareId, key_b64u: key, relay };
  }
  return { error: 'unrecognized' };
}

/**
 * 旧格式：每行 `115://{path}|{size}|{sha1}[|{preid}]`。path 里允许出现 `|`（从右往左解析）。
 * 返回 { kind: 'legacy', manifest } 或 { error, line }。
 */
function parseLegacyLines(input) {
  const lines = String(input).split(/\r?\n/).map(asciiStrip).filter(Boolean);
  if (!lines.length) return { error: 'empty' };
  const items = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.toLowerCase().startsWith('115://')) return { error: 'invalid_legacy_line', line: i + 1 };
    const parts = line.slice('115://'.length).split('|');
    const hex40 = /^[0-9a-fA-F]{40}$/;
    let preid = '';
    if (parts.length >= 4 && hex40.test(parts[parts.length - 1]) && hex40.test(parts[parts.length - 2])
      && /^\d+$/.test(parts[parts.length - 3])) {
      preid = parts.pop().toLowerCase();
    }
    if (parts.length < 3) return { error: 'invalid_legacy_line', line: i + 1 };
    const sha1 = parts.pop();
    const sizeText = parts.pop();
    const path = parts.join('|').replace(/^\/+|\/+$/g, '');
    const size = Number(sizeText);
    if (!hex40.test(sha1) || !/^\d+$/.test(sizeText) || !Number.isSafeInteger(size)) {
      return { error: 'invalid_legacy_line', line: i + 1 };
    }
    items.push({ id: String(i + 1), path, size, sha1: sha1.toLowerCase(), preid });
  }
  try {
    return { kind: 'legacy', manifest: validateManifest({ v: 1, title: '', created_at: 0, items }) };
  } catch (e) {
    return { error: 'invalid_legacy_manifest', message: e.message };
  }
}

/** 用户输入：网页短链 / dc115:// 紧凑码（取第一行）或旧格式多行。 */
function parseShareInput(input) {
  const text = asciiStrip(input || '');
  if (!text) return { error: 'empty' };
  const firstLine = asciiStrip(text.split(/\r?\n/)[0]);
  if (/^115:\/\//i.test(firstLine)) return parseLegacyLines(text);
  return parseLink(firstLine);
}

// ── 密钥派生（§2） ─────────────────────────────────────────────────────

async function deriveKeys(rawK, pwd) {
  if (!(rawK instanceof Uint8Array) || rawK.length !== 16) throw new Error('raw_k must be 16 bytes');
  const pwdBytes = utf8Encode(asciiStrip(pwd || ''));
  const encKey = await hkdfSha256(rawK, SALT, concatBytes(utf8Encode('dc115-enc-v1:'), pwdBytes), 32);
  const macKey = await hkdfSha256(rawK, SALT, concatBytes(utf8Encode('dc115-mac-v1:'), pwdBytes), 32);
  const authToken = toHex(await sha256(concatBytes(utf8Encode('dc115-auth-v1:'), encKey)));
  return { encKey, macKey, authToken };
}

function rawKeyFromLink(link) {
  return b64uDecode(link.key_b64u);
}

// ── 清单（§3） ─────────────────────────────────────────────────────────

async function gunzip(bytes, maxOut, label = '清单') {
  const stream = new Blob([bytes]).stream().pipeThrough(new DecompressionStream('gzip'));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxOut) {
      await reader.cancel().catch(() => {});
      throw new ManifestError('too_large', `${label}解压后过大`);
    }
    chunks.push(value);
  }
  return concatBytes(...chunks);
}

function formatLimit(bytes) {
  return bytes % 1048576 === 0 ? `${bytes / 1048576} MiB` : `${bytes / 1024} KiB`;
}

/**
 * 打开封包 b64std(0x01 || nonce(12) || AES-256-GCM(key, nonce, gzip(json), aad))，返回 JSON.parse 的结果。
 * dc115-v1 清单（§3.2）与群组各类密文（GROUPS_PROTOCOL.md §4）共用：解码后 > 29 字节、首字节 0x01、
 * 不超过 maxPayload；边解压边限长（maxPlain）。
 * @param {object} o
 * @param {string} o.label 错误信息里的对象名（如「清单」「帖子卡片」）
 * @param {string} o.decryptFailed 解密失败（tag 不符）时的说明
 * @param {boolean} [o.keepBom] 解压后的文本保留开头的 BOM（JSON.parse 会拒绝它，与 Python json.loads 一致）
 */
async function openEnvelope(key, text, aad, { maxPayload, maxPlain, label, decryptFailed, keepBom = false }) {
  let payload;
  try {
    payload = b64Decode(text);
  } catch (e) {
    throw new ManifestError('bad_payload', `${label}密文不是合法的 Base64`);
  }
  if (payload.length > maxPayload) throw new ManifestError('bad_payload', `${label}密文超过 ${formatLimit(maxPayload)}`);
  if (payload.length <= MIN_PAYLOAD) throw new ManifestError('bad_payload', `${label}密文过短`);
  if (payload[0] !== 0x01) throw new ManifestError('bad_payload', `不支持的${label}封包版本 ${payload[0]}`);
  let gz;
  try {
    gz = await aesGcmDecrypt(key, payload.subarray(1, 13), payload.subarray(13), aad);
  } catch (e) {
    throw new ManifestError('decrypt_failed', decryptFailed);
  }
  try {
    return JSON.parse(utf8Decode(await gunzip(gz, maxPlain, label), keepBom));
  } catch (e) {
    if (e instanceof ManifestError) throw e;
    throw new ManifestError('bad_manifest', `${label}无法解析：${e.message}`);
  }
}

async function decryptManifest(encKey, encryptedManifest) {
  const obj = await openEnvelope(encKey, encryptedManifest, AAD, {
    maxPayload: MAX_PAYLOAD,
    maxPlain: MAX_JSON_BYTES,
    label: '清单',
    decryptFailed: '解密失败：链接不完整或提取码错误',
  });
  return validateManifest(obj);
}

function pathError(path) {
  if (typeof path !== 'string' || !path) return '路径为空';
  // 先查长度：后面的 split / 逐段检查就都限定在 MAX_PATH_CHARS 以内
  if (tooLong(path, MAX_PATH_CHARS)) return `路径超过 ${MAX_PATH_CHARS} 个字符`;
  if (path.startsWith('/') || path.endsWith('/')) return '路径不能以 / 开头或结尾';
  if (path.includes('\x00') || path.includes('\\')) return '路径含非法字符';
  const segs = path.split('/');
  if (segs.length > MAX_PATH_SEGMENTS) return `路径超过 ${MAX_PATH_SEGMENTS} 层`;
  for (const seg of segs) {
    if (!seg) return '路径含空段';
    if (seg === '.' || seg === '..') return '路径含 . 或 ..';
    if (tooLong(seg, MAX_SEGMENT_CHARS)) return `路径中有一段超过 ${MAX_SEGMENT_CHARS} 个字符`;
  }
  return null;
}

function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function hasOwn(o, k) {
  return Object.prototype.hasOwnProperty.call(o, k);
}

/** Unicode 码点数（= Python len()；不能用 s.length）。 */
function codePoints(s) {
  let n = 0;
  for (const _ of s) n++; // eslint-disable-line no-unused-vars
  return n;
}

/** s 是否超过 max 个码点。一个码点占 1~2 个 UTF-16 单元，多数情况只看 s.length 就能判定，不必遍历超长串。 */
function tooLong(s, max) {
  if (s.length <= max) return false;
  return s.length > 2 * max || codePoints(s) > max;
}

/**
 * 按 §3.1 校验（判定与 gen_vectors.validate_manifest 一致），任何一项不合法整体拒绝，
 * 抛 ManifestError('invalid_manifest')；合法时返回规范化副本（preid 统一为字符串，未知字段丢弃）。
 * 注：JSON.parse 区分不了 1 与 1.0，所以 JSON 文本里的 1.0 这类整数值浮点数会被当作整数接受。
 */
function validateManifest(m) {
  const fail = (msg) => {
    throw new ManifestError('invalid_manifest', `清单不合法：${msg}`);
  };
  if (!isPlainObject(m)) fail('不是对象');
  if (m.v !== 1) fail(`不支持的版本 ${JSON.stringify(m.v)}（v 必须是整数 1）`);
  if (typeof m.title !== 'string' || tooLong(m.title, 200)) fail('title 必须是不超过 200 个字符的字符串');
  if (!Number.isSafeInteger(m.created_at) || m.created_at < 0) fail('created_at 必须是 0 ~ 2^53−1 的整数（Unix 秒）');
  if (!Array.isArray(m.items) || m.items.length < 1 || m.items.length > MAX_ITEMS) fail(`items 必须是 1~${MAX_ITEMS} 项的数组`);

  const ids = new Set();
  const files = new Set();
  const items = m.items.map((it, idx) => {
    const where = `items[${idx}]`;
    if (!isPlainObject(it)) fail(`${where} 不是对象`);
    if (typeof it.id !== 'string' || !it.id || tooLong(it.id, 32)) fail(`${where}.id 必须是 1~32 个字符的字符串`);
    if (ids.has(it.id)) fail(`${where}.id 重复`);
    ids.add(it.id);
    const perr = pathError(it.path);
    if (perr) fail(`${where}.path ${perr}`);
    if (files.has(it.path)) fail(`${where}.path 重复`);
    files.add(it.path);
    if (!Number.isSafeInteger(it.size) || it.size < 0) fail(`${where}.size 必须是 0 ~ 2^53−1 的整数`);
    if (typeof it.sha1 !== 'string' || !SHA1_RE.test(it.sha1)) fail(`${where}.sha1 必须是 40 位小写十六进制`);
    // preid：省略或 "" 表示没有；null 不合法
    const preid = hasOwn(it, 'preid') ? it.preid : '';
    if (typeof preid !== 'string' || (preid && !SHA1_RE.test(preid))) fail(`${where}.preid 必须为空串或 40 位小写十六进制`);
    return { id: it.id, path: it.path, size: it.size, sha1: it.sha1, preid };
  });

  const emptyDirs = hasOwn(m, 'empty_dirs') ? m.empty_dirs : [];
  if (!Array.isArray(emptyDirs)) fail('empty_dirs 必须是数组');
  if (emptyDirs.length > MAX_EMPTY_DIRS) fail(`empty_dirs 最多 ${MAX_EMPTY_DIRS} 项`);
  const dirs = new Set();
  for (const [idx, d] of emptyDirs.entries()) {
    const perr = pathError(d);
    if (perr) fail(`empty_dirs[${idx}] ${perr}`);
    if (dirs.has(d)) fail(`empty_dirs[${idx}] 重复`);
    if (files.has(d)) fail(`empty_dirs[${idx}] 与文件路径相同`);
    dirs.add(d);
  }

  // 文件路径不能是另一个文件或空目录的上级（"a" 与 "a/b" 冲突）；空目录是文件的上级则允许
  for (const p of [...files, ...dirs]) {
    for (let at = p.indexOf('/'); at >= 0; at = p.indexOf('/', at + 1)) {
      const parent = p.slice(0, at);
      if (files.has(parent)) fail(`路径冲突：“${parent}”既是文件又是“${p}”的上级目录`);
    }
  }

  return { v: 1, title: m.title, created_at: m.created_at, items, empty_dirs: [...dirs] };
}

// ── challenge（§4.5） ───────────────────────────────────────────────────

function challengeMac(macKey, shareId, itemId, start, end, ts) {
  return hmacSha256Hex(macKey, `dc115-challenge-v1|${shareId}|${itemId}|${start}|${end}|${ts}`);
}

// ── 群组单帖交接（GROUPS_PROTOCOL.md §4–§6、§8） ─────────────────────────
// 油猴脚本只拿到单帖级的 post_enc_key / post_mac_key 与短期 handoff_token（§8），不接触 group_key。

const GROUP_ID_RE = /^[A-Za-z0-9]{12}$/; // group_id / post_id / member_id（§1）
const HANDOFF_TOKEN_RE = /^[A-Za-z0-9_.-]{1,512}$/;
const MAX_HANDOFF_BYTES = 4096; // 交接 JSON 上限（与 gen_vectors.decode_handoff 一致）
const ITEM_ID_RE = /^[1-9][0-9]{0,9}$/;
const MAX_ITEM_ID = 2147483647;
// §4：各类密文的（解码后封包上限, 解压后上限）
const SEAL_LIMITS = Object.freeze({
  profile: [64 << 10, 256 << 10],
  member: [16 << 10, 64 << 10],
  card: [32 << 10, 128 << 10],
  manifest: [MAX_PAYLOAD, MAX_JSON_BYTES],
  cmd: [16 << 10, 64 << 10],
  reply: [16 << 10, 64 << 10],
  bind: [8 << 10, 32 << 10],
});
const SEAL_LABELS = Object.freeze({
  profile: '群资料', member: '成员资料', card: '帖子卡片', manifest: '帖子清单', cmd: '远程指令', reply: '指令回执', bind: '绑定码',
});

function validGroupId(text) {
  return typeof text === 'string' && GROUP_ID_RE.test(text);
}

/** §5.4：items[].id 必须是规范十进制整数 1~2147483647（无前导零、正负号、空白）。 */
function validItemId(text) {
  return typeof text === 'string' && ITEM_ID_RE.test(text) && Number(text) <= MAX_ITEM_ID;
}

/**
 * §8：解码 `#dc115g=` 之后的交接载荷 b64u(紧凑 JSON {"v":1,"r","g","p","t","ek","mk"})。严格校验：
 * b64u 无填充且规范、v 是整数 1、r 是规范化的 Relay origin（scheme 小写、无结尾 /）、g / p 为 12 位 [A-Za-z0-9]、
 * t 只含 [A-Za-z0-9_.-] 且 ≤ 512、ek / mk 恰好 32 字节。任何一项不合法都返回 {error: 'invalid_handoff'}（不区分原因）。
 * 成功结果对应 testdata/group_vectors.json 的 handoff_decode[].expected，只是两把密钥是字节而不是 hex。
 */
function decodeHandoff(text) {
  const bad = { error: 'invalid_handoff' };
  if (typeof text !== 'string' || text.length > Math.ceil((MAX_HANDOFF_BYTES * 4) / 3)) return bad;
  let d;
  try {
    const raw = b64uDecodeStrict(text);
    if (!raw.length || raw.length > MAX_HANDOFF_BYTES) return bad;
    d = JSON.parse(utf8Decode(raw, true));
  } catch (e) {
    return bad;
  }
  if (!isPlainObject(d) || d.v !== 1) return bad;
  const { r, g, p, t } = d;
  if (typeof r !== 'string' || !validRelayUrl(r) || r !== canonicalRelay(r)) return bad;
  if (!validGroupId(g) || !validGroupId(p)) return bad;
  if (typeof t !== 'string' || !HANDOFF_TOKEN_RE.test(t)) return bad;
  let encKey;
  let macKey;
  try {
    encKey = b64uDecodeStrict(d.ek, 32);
    macKey = b64uDecodeStrict(d.mk, 32);
  } catch (e) {
    return bad;
  }
  return { relay: r, group_id: g, post_id: p, handoff_token: t, enc_key: encKey, mac_key: macKey };
}

/**
 * §4：打开群组密文 b64std(0x01 || nonce || AES-256-GCM(key, nonce, gzip(json), aad))，返回 JSON.parse 的结果
 * （明文结构由调用方另行校验）。封包与解压上限按 kind 取 SEAL_LIMITS；解密失败不回退去尝试别的 AAD。
 * @param {keyof SEAL_LIMITS} kind
 * @param {string} aad 例如 `dc115-g-manifest-v1|{gid}|{pid}|{author}|{revision}`
 */
async function openSealed(kind, key, sealed, aad) {
  const limits = SEAL_LIMITS[kind];
  if (!limits) throw new Error(`unknown sealed kind: ${kind}`);
  const label = SEAL_LABELS[kind];
  return openEnvelope(key, sealed, utf8Encode(aad), {
    maxPayload: limits[0],
    maxPlain: limits[1],
    label,
    decryptFailed: `${label}解密失败：交接链接里的密钥不对，或数据已被篡改`,
    keepBom: true,
  });
}

/** §5.4：完全按 dc115-v1 §3.1 校验，另外 items[].id 必须是规范十进制 1~2147483647。返回规范化副本。 */
function validateGroupManifest(m) {
  const out = validateManifest(m);
  for (const [idx, it] of out.items.entries()) {
    if (!validItemId(it.id)) {
      throw new ManifestError('invalid_manifest', `清单不合法：items[${idx}].id 必须是 1~2147483647 的规范十进制整数`);
    }
  }
  return out;
}

/** 字符串、不含 \x00、码点数在 [lo, hi] 内（gen_vectors._text_ok）。 */
function textOk(value, lo, hi) {
  return typeof value === 'string' && !value.includes('\x00') && !tooLong(value, hi) && (lo <= 0 || codePoints(value) >= lo);
}

function intIn(value, lo, hi) {
  return Number.isSafeInteger(value) && value >= lo && value <= hi;
}

/**
 * §5.3 帖子卡片校验（判定与 gen_vectors.validate_card 一致），不合法抛 ManifestError('invalid_card')；
 * 合法时返回规范化副本（未知字段丢弃）。
 */
function validateCard(c) {
  const fail = (msg) => {
    throw new ManifestError('invalid_card', `帖子卡片不合法：${msg}`);
  };
  if (!isPlainObject(c) || c.v !== 1) fail('v 必须是整数 1');
  if (!textOk(c.title, 1, 200)) fail('title 必须是 1~200 个字符');
  if (!textOk(c.description, 0, 4000)) fail('description 最多 4000 个字符');
  if (!Array.isArray(c.tags) || c.tags.length > 16) fail('tags 必须是最多 16 项的数组');
  const seen = new Set();
  for (const [idx, tag] of c.tags.entries()) {
    // 1~32 个字符、不含 ","、两端没有 ASCII 空白（接收方不做规范化）、互不重复（区分大小写）
    if (!textOk(tag, 1, 32) || tag.includes(',') || tag !== asciiStrip(tag) || seen.has(tag)) fail(`tags[${idx}] 不合法`);
    seen.add(tag);
  }
  if (!intIn(c.file_count, 1, MAX_ITEMS)) fail(`file_count 必须是 1~${MAX_ITEMS} 的整数`);
  if (!intIn(c.total_size, 0, Number.MAX_SAFE_INTEGER)) fail('total_size 必须是 0 ~ 2^53−1 的整数');
  if (typeof c.is_series !== 'boolean') fail('is_series 必须是布尔值');
  if (!textOk(c.change_summary, 0, 500)) fail('change_summary 最多 500 个字符');
  if (!intIn(c.created_at, 0, Number.MAX_SAFE_INTEGER) || !intIn(c.updated_at, 0, Number.MAX_SAFE_INTEGER)
    || c.created_at > c.updated_at) {
    fail('created_at / updated_at 必须是整数且 created_at ≤ updated_at');
  }
  return {
    v: 1, title: c.title, description: c.description, tags: [...c.tags], file_count: c.file_count, total_size: c.total_size,
    is_series: c.is_series, change_summary: c.change_summary, created_at: c.created_at, updated_at: c.updated_at,
  };
}

/**
 * §5.3：卡片的 file_count / total_size 必须与同版本清单一致。
 * （各 size ≤ 2^53−1：真实总和不超过安全整数时浮点累加是精确的，超过时累加结果 ≥ 2^53，必然不等。）
 */
function cardMatchesManifest(card, manifest) {
  return card.file_count === manifest.items.length
    && card.total_size === manifest.items.reduce((acc, it) => acc + it.size, 0);
}

/**
 * 解密并校验 GET /v1/groups/{gid}/posts/{pid} 返回的卡片与清单（§4、§5.3、§5.4）。
 * AAD 里的作者与 revision 取自 Relay 的响应：Relay 改不了它们（AAD 不符即解密失败），
 * 但仍可能整体返回一个旧版本（§4 防回滚由调用方比对本机见过的最高 revision）。
 * @returns {Promise<{card: object, manifest: object}>}
 */
async function openGroupPost(encKey, { groupId, postId, authorMemberId, revision, encryptedCard, encryptedManifest }) {
  if (!validGroupId(groupId) || !validGroupId(postId) || !validGroupId(authorMemberId)
    || !Number.isSafeInteger(revision) || revision < 1) {
    throw new ManifestError('bad_payload', '帖子信息不完整（群 / 帖子 / 作者 ID 或版本号不合法）');
  }
  const ctx = `${groupId}|${postId}|${authorMemberId}|${revision}`;
  const card = validateCard(await openSealed('card', encKey, encryptedCard, `dc115-g-card-v1|${ctx}`));
  const manifest = validateGroupManifest(await openSealed('manifest', encKey, encryptedManifest, `dc115-g-manifest-v1|${ctx}`));
  if (!cardMatchesManifest(card, manifest)) {
    throw new ManifestError('invalid_card', '帖子卡片不合法：file_count / total_size 与清单不一致');
  }
  return { card, manifest };
}

/** §6：mac = hex_lower(HMAC-SHA256(post_mac_key, "dc115-g-challenge-v1|{gid}|{pid}|{item_id}|{start}|{end}|{ts}"))。 */
function groupChallengeMac(postMacKey, groupId, postId, itemId, start, end, ts) {
  return hmacSha256Hex(postMacKey, `dc115-g-challenge-v1|${groupId}|${postId}|${itemId}|${start}|${end}|${ts}`);
}

module.exports = {
  SHA1_RE, PREID_END, ManifestError, MAX_JSON_BYTES, SEAL_LIMITS,
  asciiStrip, parseLink, parseLegacyLines, parseShareInput,
  deriveKeys, rawKeyFromLink, decryptManifest, validateManifest, challengeMac,
  validGroupId, validItemId, decodeHandoff, openSealed, validateGroupManifest, validateCard, cardMatchesManifest,
  openGroupPost, groupChallengeMac,
};
},
"digest": function (module, exports, require) {
'use strict';
// WebCrypto 摘要封装（浏览器与 Node 22 都有 globalThis.crypto.subtle）。

const { utf8Encode, toHex } = require('./bytes');

function subtle() {
  const c = globalThis.crypto;
  if (!c || !c.subtle) throw new Error('当前环境不支持 WebCrypto（需要 HTTPS 页面）');
  return c.subtle;
}

function asBytes(input) {
  return typeof input === 'string' ? utf8Encode(input) : input;
}

async function sha1Hex(input) {
  return toHex(new Uint8Array(await subtle().digest('SHA-1', asBytes(input))));
}

async function sha256(input) {
  return new Uint8Array(await subtle().digest('SHA-256', asBytes(input)));
}

async function hmacSha256Hex(key, message) {
  const k = await subtle().importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return toHex(new Uint8Array(await subtle().sign('HMAC', k, asBytes(message))));
}

async function hkdfSha256(ikm, salt, info, length) {
  const k = await subtle().importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  const bits = await subtle().deriveBits({ name: 'HKDF', hash: 'SHA-256', salt, info }, k, length * 8);
  return new Uint8Array(bits);
}

async function aesGcmDecrypt(key, iv, data, aad) {
  const k = await subtle().importKey('raw', key, { name: 'AES-GCM' }, false, ['decrypt']);
  const out = await subtle().decrypt({ name: 'AES-GCM', iv, additionalData: aad, tagLength: 128 }, k, data);
  return new Uint8Array(out);
}

module.exports = { subtle, sha1Hex, sha256, hmacSha256Hex, hkdfSha256, aesGcmDecrypt };
},
"ecc115": function (module, exports, require) {
'use strict';
// 115 上传接口的 ECC 传输加密，与 DriveCat 的实现逐项一致：
//   ECDH(P-224, 115 服务器公钥) → 共享密钥 x 坐标(28B)：前 16B 为 AES key，后 16B 为 IV；
//   encodeToken → k_ec 查询参数；encode → AES-128-CBC(零填充) 请求体；decode → 响应解密 + LZ4 解压。

const { fromHex, utf8Encode, b64Encode, concatBytes, readU32LE, writeU32LE, bigToBytes, bytesToBig } = require('./bytes');
const p224 = require('./p224');
const { aesCbcEncrypt, aesCbcDecrypt } = require('./aes');
const { crc32 } = require('./crc32');
const { blockUncompress } = require('./lz4');

const SERVER_KEY = fromHex(
  '0457a29257cd2320e5d6d143322fa4bb8a3cf9d3cc623ef5edac62b7678a89c9'
  + '1a83ba800d6129f522d034c895dd2465243addc250953beeba',
);
const CRC_SALT = utf8Encode('^j>WD3Kr?J2gLFjD4W2y@');
const BLOCK_OUT = 8192;
const MAX_OUTPUT = 16 * 1024 * 1024;

function defaultRandomBytes(n) {
  const out = new Uint8Array(n);
  globalThis.crypto.getRandomValues(out);
  return out;
}

class EccCipher {
  /**
   * @param {object} [opts]
   * @param {bigint|Uint8Array} [opts.privateKey] 仅测试用：固定 ECDH 私钥
   * @param {(n:number)=>Uint8Array} [opts.randomBytes] 随机源（测试时注入）
   */
  constructor(opts = {}) {
    this.randomBytes = opts.randomBytes || defaultRandomBytes;
    let d = opts.privateKey;
    if (d instanceof Uint8Array) d = bytesToBig(d);
    if (d === undefined || d === null) d = p224.randomScalar(this.randomBytes);
    if (typeof d !== 'bigint' || d <= 0n || d >= p224.N) throw new Error('invalid P-224 private key');

    const pub = p224.multiply(d, p224.G);
    const compressed = p224.encodeCompressed(pub); // 29 字节
    this.pubKey = new Uint8Array(compressed.length + 1); // 前面补一个 0，共 30 字节
    this.pubKey.set(compressed, 1);

    const shared = p224.multiply(d, p224.decodeUncompressed(SERVER_KEY));
    if (!shared) throw new Error('invalid shared secret');
    const secret = bigToBytes(shared.x, p224.BYTES);
    this.aesKey = secret.slice(0, 16);
    this.aesIv = secret.slice(secret.length - 16);
  }

  /** k_ec 参数：48 字节 → 标准 Base64。 */
  encodeToken(timestamp) {
    if (!Number.isInteger(timestamp) || timestamp < 0 || timestamp > 0xffffffff) {
      throw new Error('timestamp out of range');
    }
    const buf = new Uint8Array(48);
    buf.set(this.pubKey.subarray(0, 15), 0);
    buf.set(this.pubKey.subarray(15), 24);
    buf[16] = 115;
    buf[40] = 1;
    writeU32LE(buf, 20, timestamp);
    const [r1, r2] = this.randomBytes(2);
    for (let i = 0; i < 44; i++) buf[i] ^= i < 24 ? r1 : r2;
    writeU32LE(buf, 44, crc32(concatBytes(CRC_SALT, buf.subarray(0, 44))));
    return b64Encode(buf);
  }

  /** 请求体加密：末尾补 0 到 16 的倍数（已对齐则不补）后 AES-128-CBC。 */
  encode(input) {
    const pad = (16 - (input.length % 16)) % 16;
    const plain = new Uint8Array(input.length + pad);
    plain.set(input);
    return aesCbcEncrypt(this.aesKey, this.aesIv, plain);
  }

  /** 响应解密：校验尾部 12 字节 CRC，AES-CBC 解密后按 8 KiB 输出块做 LZ4 解压。 */
  decode(input) {
    const cryptosize = input.length - 12;
    if (cryptosize < 12) throw new Error('Invalid EC data: too short');
    const tail = input.slice(cryptosize);
    const checksum = crc32(concatBytes(CRC_SALT, tail.subarray(0, 8)));
    if (checksum !== readU32LE(tail, 8)) throw new Error('Invalid EC data: checksum mismatch');
    for (let i = 0; i < 4; i++) tail[i] ^= tail[7];
    let remaining = readU32LE(tail, 0);
    if (remaining > MAX_OUTPUT) throw new Error('Invalid EC data: output too large');

    const plain = aesCbcDecrypt(this.aesKey, this.aesIv, input.subarray(0, cryptosize));
    // 与 Go 版（elevengo）一致：每个压缩块解到输出的下一个 8 KiB 窗口。
    // Python 版在输出超过 8 KiB 时会因 bytearray 切片拷贝只返回最后一段，115 的
    // initupload 响应远小于 8 KiB，单块情况下两者逐字节一致。
    const output = new Uint8Array(remaining);
    let src = 0;
    let pos = 0;
    while (remaining > 0) {
      const bufSize = Math.min(remaining, BLOCK_OUT);
      if (src + 2 > plain.length) throw new Error('Invalid EC data: truncated block header');
      const srcSize = plain[src] | (plain[src + 1] << 8);
      blockUncompress(plain.subarray(src + 2, src + 2 + srcSize), output.subarray(pos));
      src += srcSize + 2;
      pos += bufSize;
      remaining -= bufSize;
    }
    return output;
  }
}

module.exports = { EccCipher, SERVER_KEY, CRC_SALT };
},
"lz4": function (module, exports, require) {
'use strict';
// LZ4 风格的块解压，与 DriveCat 的实现逐行一致：
// 读到越界时停止（不抛错），由上层的 JSON 解析发现数据损坏。
// 唯一差异：匹配偏移指向缓冲区之前（DriveCat 那边会因负下标回绕读到垃圾）时这里直接抛错。

/**
 * @param {Uint8Array} src 压缩块
 * @param {Uint8Array} dst 输出窗口（就地写入）
 * @returns {number} 写入 dst 的字节数
 */
function blockUncompress(src, dst) {
  let si = 0;
  let di = 0;
  const sl = src.length;
  const dl = dst.length;

  // 返回 -1 表示读越界（对应 Python 的 err 标志）
  function readExtraLength() {
    let length = 0;
    for (;;) {
      if (si >= sl) return -1;
      const v = src[si++];
      length += v;
      if (v !== 0xff) return length;
    }
  }

  for (;;) {
    if (si >= sl) break;
    const token = src[si++];
    let literalLen = token >> 4;
    let matchLen = 4 + (token & 0x0f);

    if (literalLen > 0) {
      if (literalLen === 0x0f) {
        const extra = readExtraLength();
        if (extra < 0) break;
        literalLen += extra;
      }
      if (si + literalLen > sl) break;
      if (di + literalLen > dl) break;
      dst.set(src.subarray(si, si + literalLen), di);
      si += literalLen;
      di += literalLen;
    }

    if (si >= sl) break;

    if (si + 2 > sl) break;
    const offset = src[si] | (src[si + 1] << 8);
    si += 2;

    if (matchLen === 0x13) {
      const extra = readExtraLength();
      if (extra < 0) break;
      matchLen += extra;
    }

    if (di + matchLen > dl) break;
    const start = di - offset;
    if (offset === 0 || start < 0) throw new Error('lz4: invalid match offset');
    // 逐字节复制，允许重叠（offset < matchLen 时是行程编码）
    for (let i = 0; i < matchLen; i++) dst[di + i] = dst[start + i];
    di += matchLen;
  }
  return di;
}

module.exports = { blockUncompress };
},
"main": function (module, exports, require) {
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
},
"md5": function (module, exports, require) {
'use strict';
// MD5（RFC 1321）。浏览器 WebCrypto 不提供 MD5，115 上传 token 需要它。

const S = [
  7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
  5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
  4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
  6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
];

const K = new Int32Array([
  0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
  0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
  0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
  0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
  0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
  0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
  0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
  0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
]);

/** @param {Uint8Array|string} input 字符串按 UTF-8 编码 @returns {Uint8Array} 16 字节摘要 */
function md5Bytes(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : input;
  const len = bytes.length;
  const nBlocks = ((len + 8) >>> 6) + 1;
  const words = new Int32Array(nBlocks * 16);
  for (let i = 0; i < len; i++) words[i >> 2] |= bytes[i] << ((i & 3) * 8);
  words[len >> 2] |= 0x80 << ((len & 3) * 8);
  words[nBlocks * 16 - 2] = (len * 8) | 0;
  words[nBlocks * 16 - 1] = Math.floor(len / 0x20000000) | 0;

  let a0 = 0x67452301;
  let b0 = 0xefcdab89 | 0;
  let c0 = 0x98badcfe | 0;
  let d0 = 0x10325476;
  for (let blk = 0; blk < nBlocks; blk++) {
    let a = a0;
    let b = b0;
    let c = c0;
    let d = d0;
    const base = blk * 16;
    for (let i = 0; i < 64; i++) {
      let f;
      let g;
      if (i < 16) {
        f = (b & c) | (~b & d);
        g = i;
      } else if (i < 32) {
        f = (d & b) | (~d & c);
        g = (5 * i + 1) & 15;
      } else if (i < 48) {
        f = b ^ c ^ d;
        g = (3 * i + 5) & 15;
      } else {
        f = c ^ (b | ~d);
        g = (7 * i) & 15;
      }
      f = (f + a + K[i] + words[base + g]) | 0;
      a = d;
      d = c;
      c = b;
      b = (b + ((f << S[i]) | (f >>> (32 - S[i])))) | 0;
    }
    a0 = (a0 + a) | 0;
    b0 = (b0 + b) | 0;
    c0 = (c0 + c) | 0;
    d0 = (d0 + d) | 0;
  }
  const out = new Uint8Array(16);
  [a0, b0, c0, d0].forEach((w, i) => {
    out[i * 4] = w & 0xff;
    out[i * 4 + 1] = (w >>> 8) & 0xff;
    out[i * 4 + 2] = (w >>> 16) & 0xff;
    out[i * 4 + 3] = (w >>> 24) & 0xff;
  });
  return out;
}

/** 小写十六进制 MD5。 */
function md5Hex(input) {
  let out = '';
  for (const b of md5Bytes(input)) out += b.toString(16).padStart(2, '0');
  return out;
}

module.exports = { md5Bytes, md5Hex };
},
"p224": function (module, exports, require) {
'use strict';
// NIST P-224 椭圆曲线（仿射坐标 + BigInt）。WebCrypto 只支持 P-256/384/521，115 用的是 P-224。
// 不追求常数时间：私钥是每次页面会话临时生成的 ECDH 密钥，只用于 115 上传接口的传输加密。

const { bigToBytes, bytesToBig } = require('./bytes');

const P = (1n << 224n) - (1n << 96n) + 1n;
const A = P - 3n;
const B = 0xb4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4n;
const N = 0xffffffffffffffffffffffffffff16a2e0b8f03e13dd29455c5c2a3dn;
const G = Object.freeze({
  x: 0xb70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21n,
  y: 0xbd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34n,
});
const BYTES = 28;

function mod(a) {
  const r = a % P;
  return r < 0n ? r + P : r;
}

function inv(a) {
  // 扩展欧几里得
  let [r0, r1] = [mod(a), P];
  let [s0, s1] = [1n, 0n];
  if (r0 === 0n) throw new Error('inverse of zero');
  while (r1 !== 0n) {
    const q = r0 / r1;
    [r0, r1] = [r1, r0 - q * r1];
    [s0, s1] = [s1, s0 - q * s1];
  }
  return mod(s0);
}

function isOnCurve(pt) {
  if (!pt) return false;
  const { x, y } = pt;
  if (x < 0n || x >= P || y < 0n || y >= P) return false;
  return mod(y * y - (x * x * x + A * x + B)) === 0n;
}

function double(pt) {
  if (!pt || pt.y === 0n) return null;
  const l = mod((3n * pt.x * pt.x + A) * inv(2n * pt.y));
  const x = mod(l * l - 2n * pt.x);
  return { x, y: mod(l * (pt.x - x) - pt.y) };
}

function add(p1, p2) {
  if (!p1) return p2;
  if (!p2) return p1;
  if (p1.x === p2.x) {
    if (mod(p1.y + p2.y) === 0n) return null;
    return double(p1);
  }
  const l = mod((p2.y - p1.y) * inv(p2.x - p1.x));
  const x = mod(l * l - p1.x - p2.x);
  return { x, y: mod(l * (p1.x - x) - p1.y) };
}

/** k·pt，null 表示无穷远点。 */
function multiply(k, pt) {
  let acc = null;
  for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) {
    acc = double(acc);
    if ((k >> i) & 1n) acc = add(acc, pt);
  }
  return acc;
}

/** 解析 04||X||Y 非压缩点并校验在曲线上。 */
function decodeUncompressed(bytes) {
  if (bytes.length !== 1 + 2 * BYTES || bytes[0] !== 0x04) throw new Error('bad uncompressed point');
  const pt = { x: bytesToBig(bytes.subarray(1, 1 + BYTES)), y: bytesToBig(bytes.subarray(1 + BYTES)) };
  if (!isOnCurve(pt)) throw new Error('point not on P-224');
  return pt;
}

/** 02/03||X 压缩点（29 字节）。 */
function encodeCompressed(pt) {
  const out = new Uint8Array(1 + BYTES);
  out[0] = 0x02 | Number(pt.y & 1n);
  out.set(bigToBytes(pt.x, BYTES), 1);
  return out;
}

/** 用 randomBytes(n) 生成 [1, N-1] 内的私钥（多取 8 字节使取模偏差可忽略）。 */
function randomScalar(randomBytes) {
  const raw = bytesToBig(randomBytes(BYTES + 8));
  return (raw % (N - 1n)) + 1n;
}

module.exports = {
  P, A, B, N, G, BYTES,
  isOnCurve, add, double, multiply, decodeUncompressed, encodeCompressed, randomScalar,
};
},
"relay": function (module, exports, require) {
'use strict';
// Relay HTTP 客户端（PROTOCOL.md §4.3–4.5；GROUPS_PROTOCOL.md §8、§9.5–§9.6 单帖接口）。
// 只发送 auth_token / handoff_token 与 challenge 的 HMAC，从不发送 key / enc_key / mac_key / 提取码 / 帖子密钥。
// 请求不带 Cookie（anonymous），只发往构造时给定的 Relay 基址。

const { asciiStrip } = require('./dc115');

class RelayError extends Error {
  /**
   * @param {'share'|'group'} [scope] 出错的是普通分享接口还是群组接口（决定提示里说「分享方」还是「保种者」）
   */
  constructor(status, code, message, scope = 'share') {
    super(message || code);
    this.status = status;
    this.code = code;
    this.scope = scope;
  }
}

const MESSAGES = {
  share_not_found: '分享不存在或已过期',
  invalid_auth_token: '提取码错误或链接不完整',
  too_many_attempts: '尝试次数过多，请一小时后再试',
  rate_limited: 'Relay 请求过于频繁',
  share_offline: '分享方不在线',
  provider_busy: '分享方繁忙',
  share_limit_exceeded: '已超过分享方设置的校验次数上限',
  challenge_rejected: '分享方拒绝了校验请求（签名或时间不对，请检查电脑时间）',
  item_not_found: '分享方找不到该文件',
  invalid_range: '校验区间不合法',
  provider_error: '分享方读取文件出错',
  challenge_timeout: '等待分享方应答超时',
  invalid_request: '请求格式不正确',
  network_error: '无法连接 Relay',
  bad_response: 'Relay 响应格式不正确',
  // 群组（GROUPS_PROTOCOL.md §11）
  seed_offline: '当前没有在线的保种者',
  clock_skew: '时间校验失败：本机时间与保种者相差超过 5 分钟，请检查本机时间是否准确（建议开启自动对时）',
  invalid_handoff_token: '交接令牌无效：可能已过期（有效期 30 分钟），或你已被移出群组。请回到群组网页重新发起秒存',
  group_dissolved: '群组已解散',
  group_not_found: '群组不存在',
  post_not_found: '帖子不存在或已被删除',
};

// 群组接口里应答 challenge 的是「保种者」（群里持有该文件的成员），不是「分享方」
const GROUP_MESSAGES = {
  too_many_attempts: '鉴权失败次数过多，请一小时后再试',
  rate_limited: 'Relay 请求过于频繁（每位成员每小时的校验次数有限），请稍后再试',
  provider_busy: '保种者繁忙',
  share_limit_exceeded: '已超过保种者设置的校验次数上限',
  challenge_rejected: '保种者拒绝了校验请求（签名不符：交接链接里的帖子密钥可能已损坏，请回到群组网页重新发起秒存）',
  item_not_found: '在线的保种者都没有这个文件',
  provider_error: '保种者读取文件出错',
  challenge_timeout: '等待保种者应答超时',
};

function describeRelayError(err) {
  if (!(err instanceof RelayError)) return String(err && err.message ? err.message : err);
  const base = (err.scope === 'group' && GROUP_MESSAGES[err.code]) || MESSAGES[err.code] || `Relay 错误 ${err.code}`;
  return err.status ? `${base}（HTTP ${err.status}）` : base;
}

/** Relay 基址只能是 scheme://host[:port]（http/https），返回规范化的 origin。 */
function normalizeRelayBase(input) {
  const text = asciiStrip(input || '').replace(/\/+$/, '');
  let u;
  try {
    u = new URL(text);
  } catch (e) {
    throw new Error('Relay 地址格式不正确，应为 https://host[:port]');
  }
  if (!['http:', 'https:'].includes(u.protocol) || !u.host) throw new Error('Relay 地址必须是 http(s)://');
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.username || u.password) {
    throw new Error('Relay 地址只能包含 scheme://host[:port]');
  }
  return `${u.protocol}//${u.host}`;
}

const ID12_RE = /^[A-Za-z0-9]{12}$/;
const SHA1_RE = /^[0-9a-f]{40}$/;
const HANDOFF_TOKEN_RE = /^[A-Za-z0-9_.-]{1,512}$/;
const MAX_AVOID = 6; // GROUPS_PROTOCOL.md §9.6：avoid 最多 6 项
const MAX_PROVIDER_REF = 64;

function validProviderRef(ref) {
  return typeof ref === 'string' && ref.length > 0 && ref.length <= MAX_PROVIDER_REF;
}

/** /v1/groups/{gid}/posts/{pid}；ID 先按 §1 校验，不合法的不发请求。 */
function groupPostPath(groupId, postId) {
  if (!ID12_RE.test(String(groupId)) || !ID12_RE.test(String(postId))) throw new Error('群 ID / 帖子 ID 不合法');
  return `/v1/groups/${encodeURIComponent(groupId)}/posts/${encodeURIComponent(postId)}`;
}

class RelayClient {
  constructor({ request, base, timeoutMs = 40000 }) {
    this.request = request;
    this.base = normalizeRelayBase(base);
    this.timeoutMs = timeoutMs;
  }

  get host() {
    return new URL(this.base).host;
  }

  /**
   * @param {object} [o]
   * @param {string} [o.authToken] X-Auth-Token（普通分享）
   * @param {string} [o.handoffToken] X-Handoff-Token（群组单帖交接，§8）
   * @param {'share'|'group'} [o.scope]
   * @param {boolean} [o.empty] 成功响应没有正文（如 204），不解析
   */
  async _call(method, path, { authToken, handoffToken, body, scope = 'share', empty = false } = {}) {
    const headers = { Accept: 'application/json' };
    if (authToken) headers['X-Auth-Token'] = authToken;
    if (handoffToken) headers['X-Handoff-Token'] = handoffToken;
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    let resp;
    try {
      resp = await this.request({
        method,
        url: this.base + path,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        responseType: 'text',
        anonymous: true,
        timeout: this.timeoutMs,
      });
    } catch (e) {
      throw new RelayError(0, 'network_error', `无法连接 Relay：${e && e.message ? e.message : e}`, scope);
    }
    if (empty && resp.status >= 200 && resp.status < 300) return null;
    let data = null;
    try {
      data = JSON.parse(resp.body);
    } catch (e) {
      data = null;
    }
    if (resp.status >= 200 && resp.status < 300) {
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new RelayError(resp.status, 'bad_response', 'Relay 响应格式不正确', scope);
      }
      return data;
    }
    const code = data && typeof data.error === 'string' ? data.error : `http_${resp.status}`;
    throw new RelayError(resp.status, code, (data && data.message) || '', scope);
  }

  meta(shareId) {
    return this._call('GET', `/v1/shares/${encodeURIComponent(shareId)}/meta`);
  }

  async getShare(shareId, authToken) {
    const data = await this._call('GET', `/v1/shares/${encodeURIComponent(shareId)}`, { authToken });
    if (typeof data.encrypted_manifest !== 'string') throw new RelayError(200, 'bad_response', '缺少 encrypted_manifest');
    return data;
  }

  /** @returns {Promise<string>} 区间 SHA1（40 位小写） */
  async challenge(shareId, authToken, { item_id, start, end, ts, mac }) {
    const data = await this._call('POST', `/v1/shares/${encodeURIComponent(shareId)}/challenge`, {
      authToken,
      body: { item_id, start, end, ts, mac },
    });
    if (typeof data.sha1 !== 'string' || !SHA1_RE.test(data.sha1)) {
      throw new RelayError(200, 'bad_response', 'challenge 响应缺少合法的 sha1');
    }
    return data.sha1;
  }

  // ── 群组单帖接口（交接令牌只能访问这四个，GROUPS_PROTOCOL.md §8） ─────────

  /**
   * GET /v1/groups/{gid}/posts/{pid}：帖子密文与明文元数据（作者、revision、在线保种人数…）。
   * 只校验形状；作者 / revision 是否可信由解密时的 AAD 决定（dc115.openGroupPost）。
   */
  async getGroupPost(groupId, postId, handoffToken) {
    const data = await this._call('GET', groupPostPath(groupId, postId), { handoffToken, scope: 'group' });
    const bad = (field) => new RelayError(200, 'bad_response', `帖子响应缺少合法的 ${field}`, 'group');
    if (data.post_id !== postId) throw bad('post_id');
    if (typeof data.author_member_id !== 'string' || !ID12_RE.test(data.author_member_id)) throw bad('author_member_id');
    if (!Number.isSafeInteger(data.revision) || data.revision < 1) throw bad('revision');
    if (typeof data.encrypted_card !== 'string') throw bad('encrypted_card');
    if (typeof data.encrypted_manifest !== 'string') throw bad('encrypted_manifest');
    return data;
  }

  /**
   * POST …/posts/{pid}/challenge（§9.6）。
   * @param {string[]} [o.avoid] 让 Relay 避开的保种者（之前拿到的 provider_ref），最多 6 个
   * @returns {Promise<{sha1: string, providerRef: string}>}
   */
  async groupChallenge(groupId, postId, handoffToken, { item_id, start, end, ts, mac, avoid = [] }) {
    if (!Array.isArray(avoid) || avoid.length > MAX_AVOID || !avoid.every(validProviderRef)) {
      throw new Error(`avoid 最多 ${MAX_AVOID} 个 provider_ref`);
    }
    const body = { item_id, start, end, ts, mac };
    if (avoid.length) body.avoid = [...avoid];
    const data = await this._call('POST', `${groupPostPath(groupId, postId)}/challenge`, { handoffToken, body, scope: 'group' });
    if (typeof data.sha1 !== 'string' || !SHA1_RE.test(data.sha1)) {
      throw new RelayError(200, 'bad_response', 'challenge 响应缺少合法的 sha1', 'group');
    }
    if (!validProviderRef(data.provider_ref)) {
      throw new RelayError(200, 'bad_response', 'challenge 响应缺少合法的 provider_ref', 'group');
    }
    return { sha1: data.sha1, providerRef: data.provider_ref };
  }

  /** POST …/posts/{pid}/challenge-feedback：举报给出错误区间 SHA1 的保种者（Relay 总是回 204）。 */
  async groupChallengeFeedback(groupId, postId, handoffToken, providerRef) {
    if (!validProviderRef(providerRef)) throw new Error('provider_ref 不合法');
    await this._call('POST', `${groupPostPath(groupId, postId)}/challenge-feedback`, {
      handoffToken, body: { provider_ref: providerRef }, scope: 'group', empty: true,
    });
  }

  /**
   * POST …/posts/{pid}/handoff-refresh（§8.1）：滑动续期交接令牌（单次续 30 分钟，受 24 小时总上限约束）。
   * @returns {Promise<{handoffToken: string, expireAt: number, maxExpireAt: number|null}>}
   */
  async groupRefreshHandoff(groupId, postId, handoffToken) {
    const data = await this._call('POST', `${groupPostPath(groupId, postId)}/handoff-refresh`, {
      handoffToken, scope: 'group',
    });
    if (typeof data.handoff_token !== 'string' || !HANDOFF_TOKEN_RE.test(data.handoff_token)) {
      throw new RelayError(200, 'bad_response', '续期响应缺少合法的 handoff_token', 'group');
    }
    if (!Number.isSafeInteger(data.expire_at) || data.expire_at < 1) {
      throw new RelayError(200, 'bad_response', '续期响应缺少合法的 expire_at', 'group');
    }
    const maxExpireAt = Number.isSafeInteger(data.max_expire_at) && data.max_expire_at >= 1 ? data.max_expire_at : null;
    return { handoffToken: data.handoff_token, expireAt: data.expire_at, maxExpireAt };
  }
}

module.exports = { RelayClient, RelayError, describeRelayError, normalizeRelayBase };
},
"runner": function (module, exports, require) {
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
},
"tree": function (module, exports, require) {
'use strict';
// 清单目录树 + 勾选模型（与 DOM 无关，便于测试）。
// 叶子 = 文件，或没有任何子项的空目录；目录节点的勾选状态由叶子推导（全选 / 部分 / 未选）。

function newDir(name, path, parent) {
  return {
    name, path, parent, isDir: true, children: new Map(), leaves: [],
    selCount: 0, selFiles: 0, selDirs: 0, selSize: 0, size: 0, fileCount: 0,
  };
}

/** 建树（全程迭代、不递归：即便是没校验过的超深路径也不会爆栈）。 */
function buildTree(manifest) {
  const root = newDir('', '', null);
  const dirs = new Map([['', root]]);

  function dirNode(path) {
    // 先往上找到最近的已有祖先，再自上而下补齐缺的目录
    const missing = [];
    let p = path;
    while (!dirs.has(p)) {
      missing.push(p);
      const i = p.lastIndexOf('/');
      p = i < 0 ? '' : p.slice(0, i);
    }
    let node = dirs.get(p);
    for (let k = missing.length - 1; k >= 0; k--) {
      const q = missing[k];
      const child = newDir(q.slice(q.lastIndexOf('/') + 1), q, node);
      node.children.set(child.name, child);
      dirs.set(q, child);
      node = child;
    }
    return node;
  }

  for (const item of manifest.items) {
    const i = item.path.lastIndexOf('/');
    const parent = dirNode(i < 0 ? '' : item.path.slice(0, i));
    const name = item.path.slice(i + 1);
    parent.children.set(name, {
      name, path: item.path, parent, isDir: false, item, key: `i:${item.id}`, selected: false, size: item.size,
    });
  }
  const emptyDirNodes = (manifest.empty_dirs || []).map((p) => dirNode(p));

  const collator = typeof Intl !== 'undefined' ? new Intl.Collator('zh', { numeric: true }) : null;
  const cmp = (a, b) => (collator ? collator.compare(a, b) : a < b ? -1 : a > b ? 1 : 0);

  // 先序列出所有目录并排好子项；倒序处理即「子目录先于父目录」，叶子顺序与递归版一致
  const order = [];
  for (const stack = [root]; stack.length;) {
    const node = stack.pop();
    node.sorted = [...node.children.values()].sort((a, b) => (a.isDir === b.isDir ? cmp(a.name, b.name) : a.isDir ? -1 : 1));
    order.push(node);
    for (const kid of node.sorted) if (kid.isDir) stack.push(kid);
  }
  for (let k = order.length - 1; k >= 0; k--) {
    const node = order[k];
    for (const kid of node.sorted) {
      if (kid.isDir) {
        for (const leaf of kid.leaves) node.leaves.push(leaf);
        node.size += kid.size;
        node.fileCount += kid.fileCount;
      } else {
        node.leaves.push(kid);
        node.size += kid.size;
        node.fileCount += 1;
      }
    }
    // 没有子项的目录（清单里的空目录）自身是叶子
    if (!node.sorted.length && node !== root) {
      node.key = `d:${node.path}`;
      node.selected = false;
      node.leaves.push(node);
    }
  }
  const leafCount = root.leaves.length;
  return { root, dirs, emptyDirNodes, leafCount };
}

class Selection {
  constructor(tree) {
    this.tree = tree;
  }

  _setLeaf(leaf, on) {
    if (leaf.selected === on) return;
    leaf.selected = on;
    const delta = on ? 1 : -1;
    const size = leaf.isDir ? 0 : leaf.size;
    const dFiles = leaf.isDir ? 0 : delta;
    const dDirs = leaf.isDir ? delta : 0;
    // 空目录叶子本身也是目录节点：它的 selCount / selDirs 计入自己
    for (let n = leaf.isDir ? leaf : leaf.parent; n; n = n.parent) {
      n.selCount += delta;
      n.selFiles += dFiles;
      n.selDirs += dDirs;
      n.selSize += delta * size;
    }
  }

  set(node, on) {
    if (node.isDir && node.leaves.length && node.leaves[0] !== node) {
      for (const leaf of node.leaves) this._setLeaf(leaf, on);
    } else {
      this._setLeaf(node, on);
    }
  }

  setAll(on) {
    this.set(this.tree.root, on);
  }

  /** 'all' | 'some' | 'none' */
  state(node) {
    if (!node.isDir) return node.selected ? 'all' : 'none';
    const total = node.leaves.length;
    if (!total || node.selCount === 0) return 'none';
    return node.selCount >= total ? 'all' : 'some';
  }

  selectedItems() {
    return this.tree.root.leaves.filter((l) => !l.isDir && l.selected).map((l) => l.item);
  }

  selectedEmptyDirs() {
    return this.tree.root.leaves.filter((l) => l.isDir && l.selected).map((l) => l.path);
  }

  summary() {
    const r = this.tree.root;
    return { files: r.selFiles, size: r.selSize, dirs: r.selDirs };
  }
}

function formatSize(bytes) {
  if (!Number.isFinite(bytes)) return '-';
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let v = bytes;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toFixed(v >= 100 ? 0 : v >= 10 ? 1 : 2)} ${units[i]}`;
}

module.exports = { buildTree, Selection, formatSize };
},
"ui": function (module, exports, require) {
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
},
};
var __cache = {};
function __require(id) {
  var key = String(id).replace(/^\.\//, '').replace(/\.js$/, '');
  if (__cache[key]) return __cache[key].exports;
  var def = __defs[key];
  if (!def) throw new Error('dc115: module not found: ' + id);
  var module = { exports: {} };
  __cache[key] = module;
  def.call(module.exports, module, module.exports, __require);
  return module.exports;
}
__require('main').boot();
})();
