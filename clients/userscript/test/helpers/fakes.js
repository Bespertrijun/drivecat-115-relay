'use strict';
// 假 115 + 假 Relay（只用 Node 内置模块），供 runner / api115 测试使用。
// 假 115 用 node:crypto 独立计算 sig / token 并校验，ECC 用恒等变换（真实 ECC 另有 Python 交叉校验）。

const nodeCrypto = require('node:crypto');

const sha1 = (s) => nodeCrypto.createHash('sha1').update(s).digest('hex');
const md5 = (s) => nodeCrypto.createHash('md5').update(s).digest('hex');

const IDENTITY_ECC = () => ({ encodeToken: () => 'K_EC_TOKEN', encode: (b) => b, decode: (b) => b });

function parseForm(text) {
  const out = {};
  for (const part of text.split('&')) {
    if (!part) continue;
    const [k, v = ''] = part.split('=');
    out[decodeURIComponent(k.replace(/\+/g, ' '))] = decodeURIComponent(v.replace(/\+/g, ' '));
  }
  return out;
}

function json(status, obj) {
  return { status, body: JSON.stringify(obj) };
}

class Fake115 {
  constructor({ userId = '1001', userkey = 'UKEY9', appVersion = '27.0.5.7' } = {}) {
    this.userId = userId;
    this.userkey = userkey;
    this.appVersion = appVersion;
    this.loggedIn = true;
    this.nodes = new Map([['0', { id: '0', isDir: true, name: '', pid: null }]]);
    this.nextId = 5000;
    this.behaviors = new Map(); // SHA1 大写 → { mode, range, expect }
    this.issued = new Map(); // SHA1 → 最近一次下发的 sign_key
    this.raceNames = new Set(); // files/add 时“外部已创建”的目录名
    this.calls = [];
    this.inits = [];
    this.keyCounter = 0;
    this.expireAfterInits = Infinity;
    this.missingCidListsRoot = false; // 列举不存在的 cid 时返回根目录（回显 cid: 0），模拟 115 的行为
    this.trimDirNames = false; // files/add 去掉目录名首尾空白
  }

  addDir(pid, name) {
    const id = String(this.nextId++);
    this.nodes.set(id, { id, isDir: true, name, pid: String(pid) });
    return id;
  }

  addFile(pid, name, sha, size = 1) {
    const id = String(this.nextId++);
    this.nodes.set(id, { id, isDir: false, name, pid: String(pid), sha1: sha.toUpperCase(), size });
    return id;
  }

  children(pid) {
    return [...this.nodes.values()].filter((n) => n.pid === String(pid));
  }

  findPath(path) {
    let cid = '0';
    for (const seg of path.split('/').filter(Boolean)) {
      const hit = this.children(cid).find((n) => n.name === seg);
      if (!hit) return null;
      cid = hit.id;
    }
    return this.nodes.get(cid);
  }

  behave(sha, behavior) {
    this.behaviors.set(sha.toUpperCase(), behavior);
  }

  async handle(req) {
    const url = new URL(req.url);
    const path = url.host + url.pathname;
    this.calls.push({ path, method: req.method, req });
    if (path === 'proapi.115.com/app/uploadinfo') {
      return this.loggedIn
        ? json(200, { state: true, user_id: Number(this.userId), userkey: this.userkey })
        : json(200, { state: false, error: '登录超时，请重新登录', errno: 99 });
    }
    if (path === 'webapi.115.com/files') return this.list(url.searchParams);
    if (path === 'webapi.115.com/files/add') return this.mkdir(parseForm(req.body));
    if (path === 'uplb.115.com/4.0/initupload.php') return this.init(url, req);
    return json(404, { error: 'unknown endpoint' });
  }

  list(q) {
    if (!this.loggedIn) return json(200, { state: false, error: '登录超时', errNo: 990001 });
    let cid = q.get('cid');
    const node = this.nodes.get(cid);
    if (!node || !node.isDir) {
      if (!this.missingCidListsRoot) return json(200, { state: false, error: '目录不存在' });
      cid = '0';
    }
    const offset = Number(q.get('offset'));
    const limit = Number(q.get('limit'));
    const all = this.children(cid).map((n) => (n.isDir
      ? { cid: n.id, pid: n.pid, n: n.name }
      : { fid: n.id, cid: n.pid, n: n.name, s: String(n.size), sha: n.sha1, pc: `pc${n.id}` }));
    const path = [{ cid: '0', name: '根目录' }];
    return json(200, {
      state: true, cid: cid === '0' ? 0 : cid, count: all.length, offset, data: all.slice(offset, offset + limit), path,
    });
  }

  mkdir(form) {
    if (!this.loggedIn) return json(200, { state: false, error: '登录超时' });
    const cname = this.trimDirNames ? form.cname.trim() : form.cname;
    if (this.children(form.pid).some((n) => n.name === cname)) {
      return json(200, { state: false, errno: 20004, error: '该目录名称已存在。' });
    }
    if (this.raceNames.has(cname)) {
      this.raceNames.delete(cname);
      this.addDir(form.pid, cname);
      return json(200, { state: false, errno: 20004, error: '该目录名称已存在。' });
    }
    const id = this.addDir(form.pid, cname);
    return json(200, { state: true, cid: id, cname });
  }

  init(url, req) {
    const form = parseForm(Buffer.from(req.body).toString('utf8'));
    const ok = (obj) => ({ status: 200, body: new TextEncoder().encode(JSON.stringify(obj)) });
    this.inits.push(form);
    if (!this.loggedIn || this.inits.length > this.expireAfterInits) {
      this.loggedIn = false;
      return ok({ state: false, error: '登录超时' });
    }
    // 独立校验签名与 token（与 DriveCat 同一公式）
    const sig = sha1(this.userkey + sha1(this.userId + form.fileid + form.target + '0') + '000000').toUpperCase();
    const token = md5('Qclm8MGWUv59TnrR0XPg' + form.fileid + form.filesize + (form.sign_key || '') + (form.sign_val || '')
      + this.userId + form.t + md5(this.userId) + this.appVersion);
    if (url.searchParams.get('k_ec') !== 'K_EC_TOKEN' || form.sig !== sig || form.token !== token
      || form.userid !== this.userId || form.appid !== '0' || form.appversion !== this.appVersion) {
      return ok({ status: 0, statuscode: 1, statusmsg: 'bad signature' });
    }
    const cid = form.target.replace(/^U_1_/, '');
    const parent = this.nodes.get(cid);
    if (!parent || !parent.isDir) return ok({ status: 0, statusmsg: 'target missing' });
    const b = this.behaviors.get(form.fileid) || { mode: 'instant' };
    const create = () => {
      const id = this.addFile(cid, form.filename, form.fileid, Number(form.filesize));
      return ok({ status: 2, statuscode: 0, file_id: id, pickcode: `pc${id}` });
    };
    if (b.mode === 'instant') return create();
    if (b.mode === 'missing') return ok({ status: 1, statuscode: 0, bucket: 'b', object: 'o' });
    if (b.mode === 'weird') return ok({ status: 9, statusmsg: '奇怪的错误' });
    if (b.mode === 'challenge' || b.mode === 'always7') {
      const issued = this.issued.get(form.fileid);
      if (b.mode === 'challenge' && form.sign_key && form.sign_key === issued && form.sign_val === b.expect.toUpperCase()) {
        return create();
      }
      const key = `sk${++this.keyCounter}`;
      this.issued.set(form.fileid, key);
      return ok({ status: 7, statuscode: 701, sign_key: key, sign_check: `${b.range[0]}-${b.range[1]}` });
    }
    return ok({ status: 0, statusmsg: 'unknown behavior' });
  }
}

class FakeRelay {
  /**
   * @param {object} o
   * @param {string} o.base
   * @param {string} o.shareId
   * @param {string} o.authToken
   * @param {Uint8Array} o.macKey
   * @param {()=>number} o.now 毫秒
   */
  constructor({ base, shareId, authToken, macKey, now, encryptedManifest = '', hasPwd = false, online = true }) {
    Object.assign(this, { base, shareId, authToken, macKey, now, encryptedManifest, hasPwd, online });
    this.queues = new Map(); // item_id → [response...]，空时用 fallback
    this.fallback = new Map(); // item_id → response
    this.challenges = [];
    this.calls = [];
  }

  respond(itemId, ...responses) {
    this.queues.set(itemId, responses);
  }

  always(itemId, response) {
    this.fallback.set(itemId, response);
  }

  async handle(req) {
    const url = new URL(req.url);
    this.calls.push({ path: url.pathname, req });
    const m = /^\/v1\/shares\/([^/]+)(\/meta|\/challenge)?$/.exec(url.pathname);
    if (!m || m[1] !== this.shareId) return json(404, { error: 'share_not_found' });
    if (m[2] === '/meta') {
      return json(200, { share_id: this.shareId, has_pwd: this.hasPwd, online: this.online, online_providers: this.online ? 1 : 0 });
    }
    if (req.headers['X-Auth-Token'] !== this.authToken) return json(403, { error: 'invalid_auth_token' });
    if (!m[2]) {
      return json(200, { share_id: this.shareId, encrypted_manifest: this.encryptedManifest, has_pwd: this.hasPwd, online: this.online });
    }
    const body = JSON.parse(req.body);
    const expectMac = nodeCrypto.createHmac('sha256', Buffer.from(this.macKey))
      .update(`dc115-challenge-v1|${this.shareId}|${body.item_id}|${body.start}|${body.end}|${body.ts}`)
      .digest('hex');
    const nowSec = Math.floor(this.now() / 1000);
    const macOk = body.mac === expectMac && Math.abs(nowSec - body.ts) <= 300;
    this.challenges.push({ ...body, macOk });
    if (!macOk) return json(403, { error: 'challenge_rejected' });
    const queue = this.queues.get(body.item_id) || [];
    const r = queue.length ? queue.shift() : this.fallback.get(body.item_id);
    if (!r) return json(404, { error: 'item_not_found' });
    if (r.sha1) return json(200, { sha1: r.sha1 });
    return json(r.status, { error: r.error });
  }
}

/** 组合传输层：relay 基址前缀的请求给 FakeRelay，其余给 Fake115；记录全部请求。 */
function router(fake115, relay) {
  const log = [];
  const request = async (req) => {
    log.push(req);
    if (relay && req.url.startsWith(relay.base)) return relay.handle(req);
    return fake115.handle(req);
  };
  return { request, log };
}

module.exports = { Fake115, FakeRelay, router, IDENTITY_ECC, parseForm, sha1, md5 };
