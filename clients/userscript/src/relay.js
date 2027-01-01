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
