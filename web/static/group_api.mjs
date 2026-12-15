// HTTP client for the group API (/v1/groups/*, GROUPS_PROTOCOL.md §9) used by
// group_app.mjs. Same-origin requests only (CSP connect-src 'self'), no
// cookies, no referrer, no HTTP cache. member_secret travels only in the
// X-Member-Secret header; it, the invite code and handoff tokens are never
// logged or copied into error messages. Response shapes follow
// internal/api/groups.go and internal/api/group_posts.go; content checks of
// the decrypted data live in group_state.mjs / dc115g.mjs.
import * as g from './dc115g.mjs';

export const DEFAULT_TIMEOUT_MS = 30 * 1000;
export const POSTS_PAGE_LIMIT = 500;

/** An API failure: `code` is the Relay's error code (§11) or a local one. */
export class ApiError extends Error {
  constructor(code, message, status = 0, retryAfter = undefined) {
    super(message);
    this.name = 'ApiError';
    this.code = code;
    this.status = status;
    // Seconds (Retry-After); Poller honours it for the next delay.
    this.retryAfter = retryAfter;
  }
}

const MESSAGES = {
  network: '网络错误，无法连接 Relay。',
  timeout: '连接 Relay 超时，请稍后再试。',
  bad_response: 'Relay 返回的数据格式不正确。',
  invalid_id: '群 ID、成员 ID 或帖子 ID 格式不正确。',
  group_not_found: '群组不存在。',
  group_dissolved: '群组已被群主解散。',
  invalid_member_secret: '本机保存的成员凭证无效（可能已被导入的备份覆盖或在别处重置）。',
  member_pending: '入群申请还在等待群主审批。',
  member_kicked: '你已被移出群组。',
  member_left: '你已退出该群组。',
  member_rejected: '入群申请已被群主拒绝。',
  invalid_invite: '邀请链接无效、已过期、已被撤销或使用次数已满。',
  post_not_found: '帖子不存在或已被删除。',
  forbidden: '没有权限执行该操作。',
  too_many_attempts: '失败次数过多，请稍后（最长一小时）再试。',
  rate_limited: '请求过于频繁，请稍后再试。',
  invalid_request: '请求参数不正确。',
  payload_too_large: '提交的内容太大。',
  not_found: '接口不存在：这个 Relay 可能不支持群组功能。',
  internal_error: 'Relay 内部错误，请稍后再试。',
};

/** Human-readable text for an error code (falls back to the code itself). */
export function errorMessage(code) {
  if (Object.prototype.hasOwnProperty.call(MESSAGES, code)) return MESSAGES[code];
  const safe = typeof code === 'string' && /^[a-z0-9_]{1,64}$/.test(code) ? code : 'unknown';
  return `Relay 返回错误（${safe}）。`;
}

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function parseRetryAfter(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? Math.min(n, 3600) : undefined;
}

function seg(id) {
  if (!g.isValidId(id)) throw new ApiError('invalid_id', MESSAGES.invalid_id);
  return encodeURIComponent(id);
}

function badResponse(detail) {
  return new ApiError('bad_response', detail ? `${MESSAGES.bad_response}（${detail}）` : MESSAGES.bad_response);
}

const MEMBER_ROLES = new Set(['owner', 'member']);
const JOIN_STATUSES = new Set(['active', 'pending']);

/** Upper bound of GET …/members pages followed by listAllMembers() (2.18). */
export const MAX_MEMBER_PAGES = 500;

/** Is member cursor `b` strictly after `a` in (created_at, member_id) order? */
function memberCursorAfter(a, b) {
  return b.after_created_at > a.after_created_at
    || (b.after_created_at === a.after_created_at && b.after_member_id > a.after_member_id);
}

export class GroupApi {
  /**
   * `fetchFn` and `timers` are injectable for tests; `base` is '' in the
   * page (same origin) and only set by tests.
   */
  constructor({ fetchFn = (...a) => globalThis.fetch(...a), base = '', timers = globalThis,
    timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
    this.fetchFn = fetchFn;
    this.base = base;
    this.timers = timers;
    this.timeoutMs = timeoutMs;
  }

  /**
   * One request. Returns the parsed JSON object (null for 204). Throws
   * ApiError: the Relay's {error, message} code for non-2xx responses
   * (message replaced by a local text, the Relay's text is not shown),
   * 'network' / 'timeout', or 'bad_response' for a 2xx that is not a JSON
   * object.
   */
  async request(method, path, { secret, body } = {}) {
    const headers = { Accept: 'application/json' };
    if (secret !== undefined) {
      if (!g.isValidMemberSecret(secret)) throw new ApiError('invalid_member_secret', MESSAGES.invalid_member_secret);
      headers['X-Member-Secret'] = secret;
    }
    const init = {
      method, headers, cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
      redirect: 'error', mode: 'same-origin',
    };
    if (body !== undefined) {
      headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(body);
    }
    const ctrl = typeof AbortController === 'function' ? new AbortController() : null;
    let timedOut = false;
    let timer = null;
    if (ctrl) {
      init.signal = ctrl.signal;
      timer = this.timers.setTimeout(() => {
        timedOut = true;
        ctrl.abort();
      }, this.timeoutMs);
    }
    try {
      let resp;
      try {
        resp = await this.fetchFn(this.base + path, init);
      } catch {
        throw new ApiError(timedOut ? 'timeout' : 'network', timedOut ? MESSAGES.timeout : MESSAGES.network);
      }
      const retryAfter = parseRetryAfter(resp.headers && resp.headers.get ? resp.headers.get('Retry-After') : null);
      if (resp.status === 204) return null;
      let data = null;
      try {
        data = await resp.json();
      } catch {
        if (timedOut) throw new ApiError('timeout', MESSAGES.timeout);
        data = null;
      }
      if (!resp.ok) {
        const code = isObject(data) && typeof data.error === 'string' ? data.error : `http_${resp.status}`;
        throw new ApiError(code, errorMessage(code), resp.status, retryAfter);
      }
      if (!isObject(data)) throw badResponse();
      return data;
    } finally {
      if (timer !== null) this.timers.clearTimeout(timer);
    }
  }

  // ---- §9.1 group ----

  /** GET /v1/groups/{gid}: raw object, checked by normalizeGroupInfo(). */
  getGroup(gid, secret) {
    return this.request('GET', `/v1/groups/${seg(gid)}`, { secret });
  }

  // ---- §9.2 join and me ----

  /**
   * POST /v1/groups/{gid}/join as a web client. The member id is chosen by
   * the client (the member profile is sealed with AAD over it). Returns
   * {member_id, member_secret, role, status}; the response must echo the
   * requested member id.
   */
  async join(gid, { inviteCode, memberId, encryptedMemberProfile }) {
    if (!g.isValidInviteCode(inviteCode)) throw new ApiError('invalid_invite', MESSAGES.invalid_invite);
    const r = await this.request('POST', `/v1/groups/${seg(gid)}/join`, {
      body: {
        invite_code: inviteCode, member_id: memberId, encrypted_member_profile: encryptedMemberProfile,
        client_type: 'web',
      },
    });
    if (r.member_id !== memberId || !g.isValidMemberSecret(r.member_secret)
        || !MEMBER_ROLES.has(r.role) || !JOIN_STATUSES.has(r.status)) {
      throw badResponse('入群响应');
    }
    return { member_id: r.member_id, member_secret: r.member_secret, role: r.role, status: r.status };
  }

  /** GET /v1/groups/{gid}/me (also answers for a pending member). */
  getMe(gid, secret) {
    return this.request('GET', `/v1/groups/${seg(gid)}/me`, { secret });
  }

  /** PATCH /v1/groups/{gid}/me with a new sealed member profile. */
  patchMe(gid, secret, encryptedMemberProfile) {
    return this.request('PATCH', `/v1/groups/${seg(gid)}/me`, {
      secret, body: { encrypted_member_profile: encryptedMemberProfile },
    });
  }

  /** POST /v1/groups/{gid}/leave (also withdraws a pending application). */
  leave(gid, secret, deletePosts = false) {
    return this.request('POST', `/v1/groups/${seg(gid)}/leave`, { secret, body: { delete_posts: deletePosts === true } });
  }

  // ---- §9.4 members ----

  /**
   * One page of GET /v1/groups/{gid}/members (§9.4, 2.18). `cursor` is the
   * next_cursor of the previous page ({after_created_at, after_member_id}) or
   * null for the first page. Returns {members, has_more, next_cursor}; the
   * entries are checked later by normalizeMember(). A page with has_more must
   * carry a well-formed next_cursor; a Relay without paging (no has_more) is
   * a single complete page.
   */
  async listMembers(gid, secret, cursor = null) {
    let path = `/v1/groups/${seg(gid)}/members`;
    if (cursor) {
      path += `?after_created_at=${encodeURIComponent(String(cursor.after_created_at))}`
        + `&after_member_id=${encodeURIComponent(cursor.after_member_id)}`;
    }
    const r = await this.request('GET', path, { secret });
    if (!r || typeof r !== 'object' || !Array.isArray(r.members)
        || (r.has_more !== undefined && typeof r.has_more !== 'boolean')) {
      throw badResponse('成员列表');
    }
    const hasMore = r.has_more === true;
    let next = null;
    if (hasMore) {
      const c = r.next_cursor;
      if (!c || typeof c !== 'object' || !Number.isSafeInteger(c.after_created_at) || c.after_created_at < 0
          || !g.isValidId(c.after_member_id)) {
        throw badResponse('成员列表分页游标');
      }
      next = { after_created_at: c.after_created_at, after_member_id: c.after_member_id };
    }
    return { members: r.members, has_more: hasMore, next_cursor: next };
  }

  /**
   * Every member (active and, for the owner, pending) of gid, following
   * next_cursor page by page until has_more is no longer true (2.18).
   * Entries are de-duplicated by member_id (first occurrence wins). A cursor
   * that does not strictly advance, or more than `maxPages` pages, is a
   * misbehaving Relay: it throws bad_response instead of looping forever or
   * presenting a truncated list as complete.
   */
  async listAllMembers(gid, secret, maxPages = MAX_MEMBER_PAGES) {
    const byId = new Map();
    let cursor = null;
    for (let i = 0; i < maxPages; i++) {
      const page = await this.listMembers(gid, secret, cursor);
      for (const m of page.members) {
        const id = m && typeof m === 'object' ? m.member_id : undefined;
        if (typeof id === 'string' && !byId.has(id)) byId.set(id, m);
      }
      if (!page.has_more) return [...byId.values()];
      if (cursor && !memberCursorAfter(cursor, page.next_cursor)) throw badResponse('成员列表分页（游标未前进）');
      cursor = page.next_cursor;
    }
    throw badResponse('成员列表分页（页数超出上限）');
  }

  approve(gid, secret, mid) {
    return this.request('POST', `/v1/groups/${seg(gid)}/members/${seg(mid)}/approve`, { secret });
  }

  reject(gid, secret, mid) {
    return this.request('POST', `/v1/groups/${seg(gid)}/members/${seg(mid)}/reject`, { secret });
  }

  /**
   * DELETE …/members/{mid} (owner, §9.4, 2.19): kick an active member. The
   * Relay commits the status change, the optional invite revocation and the
   * optional post deletion in one transaction; a failure is an error, never a
   * silent success.
   */
  kick(gid, secret, mid, { deletePosts = false, revokeInvite = false } = {}) {
    const q = `delete_posts=${deletePosts === true}&revoke_invite=${revokeInvite === true}`;
    return this.request('DELETE', `/v1/groups/${seg(gid)}/members/${seg(mid)}?${q}`, { secret });
  }

  // ---- §9.5 posts ----

  /**
   * One page of GET …/posts (§9.5): raw page, applied with applyPostsPage().
   * With `cursor` (a next_cursor from the previous page of a full snapshot,
   * 2.2) the request continues that snapshot via ?cursor= and since_ver is
   * not sent; otherwise it is an ordinary ?since_ver= request.
   */
  listPosts(gid, secret, sinceVer, limit = POSTS_PAGE_LIMIT, cursor = null) {
    if (!Number.isSafeInteger(sinceVer) || sinceVer < 0) throw new ApiError('invalid_request', MESSAGES.invalid_request);
    const n = Math.max(1, Math.min(POSTS_PAGE_LIMIT, Math.trunc(limit) || POSTS_PAGE_LIMIT));
    if (cursor !== null && cursor !== undefined) {
      if (typeof cursor !== 'string' || cursor.length > 48 || !/^v1\.(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})$/.test(cursor)) {
        throw new ApiError('invalid_request', MESSAGES.invalid_request);
      }
      return this.request('GET', `/v1/groups/${seg(gid)}/posts?cursor=${encodeURIComponent(cursor)}&limit=${n}`, { secret });
    }
    return this.request('GET', `/v1/groups/${seg(gid)}/posts?since_ver=${sinceVer}&limit=${n}`, { secret });
  }

  /** GET …/posts/{pid}: the post with encrypted_manifest and online_seeders. */
  async getPost(gid, secret, pid) {
    const r = await this.request('GET', `/v1/groups/${seg(gid)}/posts/${seg(pid)}`, { secret });
    if (r.post_id !== pid || typeof r.encrypted_manifest !== 'string') throw badResponse('帖子详情');
    return r;
  }

  /** POST (add = true) or DELETE (add = false) …/posts/{pid}/report-invalid. */
  report(gid, secret, pid, add) {
    return this.request(add ? 'POST' : 'DELETE', `/v1/groups/${seg(gid)}/posts/${seg(pid)}/report-invalid`, { secret });
  }

  /**
   * POST …/posts/{pid}/handoff-token (§8): {handoff_token, expire_at}. The
   * token is opaque to the client and only checked for its format.
   */
  async handoffToken(gid, secret, pid) {
    const r = await this.request('POST', `/v1/groups/${seg(gid)}/posts/${seg(pid)}/handoff-token`, { secret });
    if (!g.isValidHandoffToken(r.handoff_token) || !Number.isSafeInteger(r.expire_at) || r.expire_at < 1) {
      throw badResponse('交接令牌');
    }
    return { handoff_token: r.handoff_token, expire_at: r.expire_at };
  }
}
