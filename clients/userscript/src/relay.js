'use strict';
// Relay HTTP 客户端（PROTOCOL.md §4.3–4.5）。只发送 auth_token 与 challenge 的 HMAC，
// 从不发送 key / enc_key / mac_key / 提取码。请求不带 Cookie（anonymous）。

const { asciiStrip } = require('./dc115');

class RelayError extends Error {
  constructor(status, code, message) {
    super(message || code);
    this.status = status;
    this.code = code;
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
};

function describeRelayError(err) {
  if (!(err instanceof RelayError)) return String(err && err.message ? err.message : err);
  const base = MESSAGES[err.code] || `Relay 错误 ${err.code}`;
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

class RelayClient {
  constructor({ request, base, timeoutMs = 40000 }) {
    this.request = request;
    this.base = normalizeRelayBase(base);
    this.timeoutMs = timeoutMs;
  }

  get host() {
    return new URL(this.base).host;
  }

  async _call(method, path, { authToken, body } = {}) {
    const headers = { Accept: 'application/json' };
    if (authToken) headers['X-Auth-Token'] = authToken;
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
      throw new RelayError(0, 'network_error', `无法连接 Relay：${e && e.message ? e.message : e}`);
    }
    let data = null;
    try {
      data = JSON.parse(resp.body);
    } catch (e) {
      data = null;
    }
    if (resp.status >= 200 && resp.status < 300) {
      if (!data || typeof data !== 'object' || Array.isArray(data)) {
        throw new RelayError(resp.status, 'bad_response', 'Relay 响应格式不正确');
      }
      return data;
    }
    const code = data && typeof data.error === 'string' ? data.error : `http_${resp.status}`;
    throw new RelayError(resp.status, code, (data && data.message) || '');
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
    if (typeof data.sha1 !== 'string' || !/^[0-9a-f]{40}$/.test(data.sha1)) {
      throw new RelayError(200, 'bad_response', 'challenge 响应缺少合法的 sha1');
    }
    return data.sha1;
  }
}

module.exports = { RelayClient, RelayError, describeRelayError, normalizeRelayBase };
