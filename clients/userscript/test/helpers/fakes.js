'use strict';
// 假 115 + 假 Relay（普通分享 / 群组单帖接口，只用 Node 内置模块），供 runner / api115 / ui 测试使用。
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
    this.behaviors = new Map(); // SHA1 大写 → { mode, range, expect, steps?, onWrong? }（见 init()）
    this.issued = new Map(); // SHA1 → 最近一次下发的 sign_key
    this.stepAt = new Map(); // SHA1 → challenge 模式下当前是第几步（steps 的下标）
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
    if (cid !== '0') {
      const chain = [];
      for (let cur = this.nodes.get(cid); cur && cur.id !== '0'; cur = this.nodes.get(cur.pid)) {
        chain.push({ cid: cur.id, name: cur.name });
      }
      chain.reverse();
      path.push(...chain);
    }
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
    const issue = (range) => {
      const key = `sk${++this.keyCounter}`;
      this.issued.set(form.fileid, key);
      return ok({ status: 7, statuscode: 701, sign_key: key, sign_check: `${range[0]}-${range[1]}` });
    };
    if (b.mode === 'always7') return issue(b.range);
    if (b.mode === 'challenge') {
      // 要求区间校验（status 7），答对（sign_key 是最近下发的那个、sign_val 等于 expect）→ 秒传成功。可选：
      //   steps：多步 [{range, expect} | {status: 1}, …]。答对一步就进入下一步：下一道题（115 合法地连续要求多轮校验），
      //     或 {status: 1}（两轮之间文件在 115 上失效，改为要求真实上传）；全部答对 → 成功。不带 sign_key 的新握手从头开始。
      //   onWrong：带了 sign_key 但答案不对时的回应。默认 'fail'：直接返回失败（status 0 + statusmsg，与真实 115
      //     二次校验失败时一致，sign_key 随之作废）；'rechallenge'：原题再出一次（换新的 sign_key）。
      const steps = b.steps || [{ range: b.range, expect: b.expect }];
      let at = 0;
      if (form.sign_key) {
        at = this.stepAt.get(form.fileid) || 0;
        const right = form.sign_key === this.issued.get(form.fileid) && form.sign_val === steps[at].expect.toUpperCase();
        if (right) {
          at += 1;
          if (at === steps.length) return create();
          if (steps[at].status === 1) return ok({ status: 1, statuscode: 0, bucket: 'b', object: 'o' });
        } else if ((b.onWrong || 'fail') === 'fail') {
          this.issued.delete(form.fileid);
          return ok({ status: 0, statuscode: 701, statusmsg: '二次校验失败' });
        }
      }
      this.stepAt.set(form.fileid, at);
      return issue(steps[at].range);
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

/** GROUPS_PROTOCOL.md §4 封包：b64std(0x01 || nonce || AES-256-GCM(key, nonce, gzip(json), aad))。 */
function seal(key, obj, aad, { version = 1 } = {}) {
  const zlib = require('node:zlib');
  const gz = zlib.gzipSync(Buffer.from(typeof obj === 'string' ? obj : JSON.stringify(obj)));
  const nonce = nodeCrypto.randomBytes(12);
  const c = nodeCrypto.createCipheriv('aes-256-gcm', Buffer.from(key), nonce);
  c.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([c.update(gz), c.final(), c.getAuthTag()]);
  return Buffer.concat([Buffer.from([version]), nonce, ct]).toString('base64');
}

/** §8：b64u(紧凑 JSON {v, r, g, p, t, ek, mk})，键顺序固定。 */
function encodeHandoff({ relay, groupId, postId, token, encKey, macKey, v = 1 }) {
  const json = JSON.stringify({
    v, r: relay, g: groupId, p: postId, t: token,
    ek: Buffer.from(encKey).toString('base64url'), mk: Buffer.from(macKey).toString('base64url'),
  });
  return Buffer.from(json).toString('base64url');
}

/**
 * 假 Relay 的群组单帖接口（GROUPS_PROTOCOL.md §8、§9.5–§9.6）：GET 帖子、群 challenge、challenge-feedback。
 * 用 node:crypto 独立校验 X-Handoff-Token、帖子级 HMAC 与时间戳；按 avoid / 隔离挑保种者（取第一个可用的），
 * 每次成功应答生成新的 provider_ref。
 */
class FakeGroupRelay {
  constructor({ base, groupId, postId, token, macKey, now, post = {} }) {
    Object.assign(this, { base, groupId, postId, token, macKey, now });
    this.post = {
      post_id: postId, seq: 7, author_member_id: 'Auth0rMid123', revision: 1, change_ver: 3, encrypted_card: '',
      encrypted_manifest: '', manifest_size: 0, invalid_reports: 0, my_report: false, created_at: 1, updated_at: 1,
      online_seeders: 1, ...post,
    };
    this.tokenValid = true;
    this.tokenExpireAt = null;
    this.seeders = []; // { name, answer(body) → sha1 }
    this.refs = new Map(); // provider_ref → 保种者名
    this.quarantined = new Set(); // 被 challenge-feedback 举报、在该帖上隔离的保种者
    this.forced = new Map(); // item_id → [{status, error}]：选保种者之前直接返回
    this.challenges = []; // { item_id, start, end, ts, avoid, macOk, seeder, ref }
    this.feedback = [];
    this.refreshes = [];
    this.refreshUnsupported = false;
    this.maxExpireAt = null;
    this.calls = [];
    this.refCounter = 0;
  }

  addSeeder(name, answer) {
    this.seeders.push({ name, answer: typeof answer === 'function' ? answer : () => answer });
  }

  fail(itemId, ...responses) {
    this.forced.set(itemId, responses);
  }

  async handle(req) {
    const url = new URL(req.url);
    this.calls.push({ path: url.pathname, req });
    const m = /^\/v1\/groups\/([^/]+)\/posts\/([^/]+)(\/challenge|\/challenge-feedback|\/handoff-refresh)?$/.exec(url.pathname);
    if (!m || url.search || m[1] !== this.groupId) return json(404, { error: 'group_not_found' });
    if (m[2] !== this.postId) return json(404, { error: 'post_not_found' });
    if (req.method !== (m[3] ? 'POST' : 'GET')) return json(405, { error: 'method_not_allowed' });
    if (m[3] === '/handoff-refresh' && this.refreshUnsupported) return json(404, { error: 'not_found' });
    if (!this.tokenValid || req.headers['X-Handoff-Token'] !== this.token || req.headers['X-Member-Secret'] !== undefined) {
      return json(403, { error: 'invalid_handoff_token' });
    }
    if (this.tokenExpireAt !== null && Math.floor(this.now() / 1000) >= this.tokenExpireAt) {
      return json(403, { error: 'invalid_handoff_token' });
    }
    if (!m[3]) return json(200, this.post);
    if (m[3] === '/handoff-refresh') {
      const nowSec = Math.floor(this.now() / 1000);
      const maxExp = this.maxExpireAt ?? (nowSec + 86400);
      if (nowSec >= maxExp) return json(403, { error: 'invalid_handoff_token' });
      const newExp = Math.min(nowSec + 1800, maxExp);
      const newTok = `refreshed_${this.refreshes.length + 1}.0123456789abcdef`;
      this.token = newTok;
      if (this.tokenExpireAt !== null) this.tokenExpireAt = newExp;
      this.refreshes.push({ at: nowSec, token: newTok, expireAt: newExp, maxExpireAt: maxExp });
      return json(200, { handoff_token: newTok, expire_at: newExp, max_expire_at: maxExp });
    }
    const body = JSON.parse(req.body);
    if (m[3] === '/challenge-feedback') {
      this.feedback.push(body.provider_ref);
      const name = this.refs.get(body.provider_ref);
      if (name) this.quarantined.add(name);
      return { status: 204, body: '' };
    }
    if (body.avoid !== undefined && (!Array.isArray(body.avoid) || body.avoid.length > 6)) {
      return json(400, { error: 'invalid_request' });
    }
    const expectMac = nodeCrypto.createHmac('sha256', Buffer.from(this.macKey))
      .update(`dc115-g-challenge-v1|${this.groupId}|${this.postId}|${body.item_id}|${body.start}|${body.end}|${body.ts}`)
      .digest('hex');
    const macOk = body.mac === expectMac;
    const rec = { item_id: body.item_id, start: body.start, end: body.end, ts: body.ts, avoid: body.avoid, macOk, seeder: null, ref: null };
    this.challenges.push(rec);
    if (!macOk) return json(403, { error: 'challenge_rejected' });
    const queue = this.forced.get(body.item_id) || [];
    if (queue.length) {
      const r = queue.shift();
      return json(r.status, { error: r.error });
    }
    const avoided = new Set((body.avoid || []).map((ref) => this.refs.get(ref)));
    const candidates = this.seeders.filter((s) => !avoided.has(s.name) && !this.quarantined.has(s.name));
    if (!candidates.length) return json(503, { error: 'seed_offline' });
    // 保种者按 §6 检查时间戳：MAC 对但时钟相差超过 300 秒 → clock_skew（Relay 换下一个，全都如此则返回 clock_skew）
    if (Math.abs(Math.floor(this.now() / 1000) - body.ts) > 300) return json(403, { error: 'clock_skew' });
    const seeder = candidates[0];
    const ref = `ref${++this.refCounter}${seeder.name}`;
    this.refs.set(ref, seeder.name);
    Object.assign(rec, { seeder: seeder.name, ref });
    return json(200, { sha1: seeder.answer(body), provider_ref: ref });
  }
}

module.exports = {
  Fake115, FakeRelay, FakeGroupRelay, router, IDENTITY_ECC, parseForm, sha1, md5, seal, encodeHandoff,
};
