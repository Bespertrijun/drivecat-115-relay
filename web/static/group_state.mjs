// Pure state logic of the group page (/g/{id}, GROUPS_PROTOCOL.md): invite
// fragment handling, per-group credential storage, anti-rollback marks with a
// small ciphertext cache (§4), incremental merging of GET …/posts pages
// (§9.5), search / filters and polling with back-off. No direct DOM access —
// storage, location, history, document and timers are passed in — so it is
// unit-tested in Node (web/test/group_app.test.mjs); group_app.mjs wires it
// to the page.
//
// Secrets (group key, member_secret, invite code) are never logged here.
import * as dc from './dc115.mjs';
import * as g from './dc115g.mjs';

const { Dc115Error } = dc;

function isObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isUint(v) {
  return Number.isSafeInteger(v) && v >= 0;
}

// ---------- invite fragment (§2) ----------

/**
 * Read location.hash and erase it with history.replaceState before anything
 * else uses it: the invite code and group key in #i=…&k=… must leave the
 * address bar (and the session history entry) before any network request.
 * Any non-empty fragment is erased — the page never uses one itself. If
 * replaceState throws, so does this (callers must then stop).
 * Returns the fragment without "#" ('' when there is none).
 */
export function consumeFragment(loc, hist) {
  const hash = String(loc.hash || '');
  if (hash) hist.replaceState(hist.state ?? null, '', `${loc.pathname}${loc.search}`);
  return hash.replace(/^#/, '');
}

/**
 * Parse this page's URL with the §2.1 web-link rules (the relay is the
 * page's own origin): {kind: "group_invite" | "group_public", group_id,
 * post_id[, invite_code, key_b64u]} or {error}. `fragment` is the value
 * consumeFragment() returned, never location.hash.
 */
export function parsePageRoute(pathname, search, fragment) {
  return g.parseGroupPath(pathname, String(search || '').replace(/^\?/, ''), fragment);
}

// ---------- storage ----------

/** In-memory Storage stand-in (when localStorage is unavailable; also used by tests). */
export class MemoryStorage {
  constructor() {
    this.map = new Map();
  }

  get length() {
    return this.map.size;
  }

  key(i) {
    return [...this.map.keys()][i] ?? null;
  }

  getItem(k) {
    return this.map.has(String(k)) ? this.map.get(String(k)) : null;
  }

  setItem(k, v) {
    this.map.set(String(k), String(v));
  }

  removeItem(k) {
    this.map.delete(String(k));
  }

  clear() {
    this.map.clear();
  }
}

/** Can we write to `storage`? (Disabled storage, full quota or private modes throw.) */
export function storageWritable(storage) {
  const k = 'dc115g:probe';
  try {
    storage.setItem(k, '1');
    storage.removeItem(k);
    return true;
  } catch {
    return false;
  }
}

function readJson(storage, key) {
  let text;
  try {
    text = storage.getItem(key);
  } catch {
    return null;
  }
  if (text == null) return null;
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
}

// ---------- credentials (localStorage, one key per group) ----------

export const CRED_PREFIX = 'dc115g:cred:';
export const SEEN_PREFIX = 'dc115g:seen:';
const ROLES = new Set(['owner', 'member']);
const LIVE_STATUSES = new Set(['active', 'pending']);
const MEMBER_STATUSES = new Set(['active', 'pending', 'kicked', 'left', 'rejected']);
const CLIENT_TYPES = new Set(['plugin', 'web']);

/**
 * Validate a stored or imported credential {group_id, member_id,
 * member_secret, key_b64u, role, status, joined_at}; returns a clean copy
 * or null. With `gid`, the credential must belong to that group.
 */
export function normalizeCred(o, gid) {
  if (!isObject(o)) return null;
  const c = {
    v: 1,
    group_id: o.group_id,
    member_id: o.member_id,
    member_secret: o.member_secret,
    key_b64u: o.key_b64u,
    role: o.role,
    status: o.status,
    joined_at: isUint(o.joined_at) ? o.joined_at : 0,
  };
  if (!g.isValidId(c.group_id) || (gid !== undefined && c.group_id !== gid)) return null;
  if (!g.isValidId(c.member_id) || !g.isValidMemberSecret(c.member_secret) || !g.isValidGroupKey(c.key_b64u)) return null;
  if (!ROLES.has(c.role) || !LIVE_STATUSES.has(c.status)) return null;
  return c;
}

/** The stored credential for gid, or null (missing or malformed). */
export function loadCred(storage, gid) {
  return normalizeCred(readJson(storage, CRED_PREFIX + gid), gid);
}

/** Store a credential under its group id; throws if malformed or storage is unavailable. */
export function saveCred(storage, cred) {
  const c = normalizeCred(cred);
  if (!c) throw new Dc115Error('bad_credential', '成员凭证格式不正确');
  storage.setItem(CRED_PREFIX + c.group_id, JSON.stringify(c));
  return c;
}

/** Forget only the credential of gid (the anti-rollback marks stay, e.g. before re-joining). */
export function forgetCred(storage, gid) {
  try {
    storage.removeItem(CRED_PREFIX + gid);
  } catch {
    // storage unavailable: nothing to remove
  }
}

/** Forget everything stored for gid: the credential and the anti-rollback marks / cache. */
export function forgetGroup(storage, gid) {
  for (const prefix of [CRED_PREFIX, SEEN_PREFIX]) {
    try {
      storage.removeItem(prefix + gid);
    } catch {
      // storage unavailable: nothing to remove
    }
  }
}

/** Every valid stored credential, sorted by group id. */
export function listCreds(storage) {
  const keys = [];
  try {
    for (let i = 0; i < storage.length; i++) {
      const k = storage.key(i);
      if (k && k.startsWith(CRED_PREFIX)) keys.push(k);
    }
  } catch {
    return [];
  }
  const out = [];
  for (const k of keys.sort()) {
    const c = loadCred(storage, k.slice(CRED_PREFIX.length));
    if (c) out.push(c);
  }
  return out;
}

// ---------- credential backups (content sealed by dc115g.sealBackup) ----------

export const BACKUP_KIND = 'dc115g-credentials';
export const MAX_BACKUP_GROUPS = 1000;

/** The JSON value sealed into a backup file: credentials issued by `relay`. */
export function backupPayload(relay, creds, now) {
  return {
    kind: BACKUP_KIND,
    v: 1,
    relay,
    exported_at: now,
    groups: creds.map((c) => ({
      group_id: c.group_id, member_id: c.member_id, member_secret: c.member_secret, key_b64u: c.key_b64u,
      role: c.role, status: c.status, joined_at: c.joined_at || 0,
    })),
  };
}

/**
 * Validate a decrypted backup for `relay` (credentials only work on the
 * Relay that issued them). Returns {creds, skipped}; throws Dc115Error.
 */
export function readBackupPayload(obj, relay) {
  if (!isObject(obj) || obj.kind !== BACKUP_KIND || obj.v !== 1 || !Array.isArray(obj.groups)) {
    throw new Dc115Error('bad_backup', '备份内容不是 DriveCat 群组凭证');
  }
  if (obj.relay !== relay) {
    const from = typeof obj.relay === 'string' ? obj.relay.slice(0, 200) : '未知';
    throw new Dc115Error('wrong_relay',
      `该备份来自另一个 Relay（${from}）。凭证只能在签发它的 Relay 上使用，请打开那个 Relay 的群组网页导入。`);
  }
  if (obj.groups.length > MAX_BACKUP_GROUPS) {
    throw new Dc115Error('bad_backup', `备份中的群组过多（最多 ${MAX_BACKUP_GROUPS} 个）`);
  }
  const creds = [];
  let skipped = 0;
  for (const o of obj.groups) {
    const c = normalizeCred(o);
    if (c) creds.push(c);
    else skipped++;
  }
  return { creds, skipped };
}

// ---------- anti-rollback (§4) ----------

/** Cached ciphertext limits (characters): bigger ones keep only the version mark. */
export const MAX_CACHED_PROFILE = 96 * 1024; // ≥ b64 of the 64 KiB profile limit
export const MAX_CACHED_CARD = 8 * 1024;
export const CARD_CACHE_BUDGET = 1000000; // per group, oldest cards dropped first
export const MAX_SEEN_POSTS = 5000; // per group, oldest marks dropped first

const DIGEST_RE = /^[0-9a-f]{64}$/;

/** Is `d` a lowercase hex SHA-256 digest (as produced by sealedDigest())? */
export function isDigest(d) {
  return typeof d === 'string' && DIGEST_RE.test(d);
}

/**
 * Lowercase hex SHA-256 of a sealed (b64std) ciphertext string. Used as the
 * per-revision content tag of the anti-rollback marks (2.7): it survives when
 * the cached card itself is dropped for space.
 */
export async function sealedDigest(sealed) {
  if (typeof sealed !== 'string') return '';
  const buf = await globalThis.crypto.subtle.digest('SHA-256', new TextEncoder().encode(sealed));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Compare a version from the Relay with the highest one accepted before:
 * 'new' (higher, or nothing seen yet), 'same', 'rollback' (lower: reject it
 * and keep the cache) or 'invalid' (not a positive integer).
 */
export function versionCheck(seen, got) {
  if (!Number.isSafeInteger(got) || got < 1) return 'invalid';
  if (!Number.isSafeInteger(seen) || seen < 1 || got > seen) return 'new';
  return got === seen ? 'same' : 'rollback';
}

/**
 * Per-group anti-rollback marks persisted in storage (key dc115g:seen:{gid}):
 * the highest accepted profile_version and per-post revision, each with the
 * ciphertext it was accepted from (when small enough), so that a rolled-back
 * object can still be shown from the cache, also after a reload. Marks are
 * only raised for content that decrypted and validated. A deleted post keeps
 * its mark, so it cannot come back later in an older revision.
 *
 *   {"v":1, "pv":3, "profile":"<sealed>", "posts":[["<pid>", 2, "<author>", "<sealed card>"], …]}
 */
export class SeenStore {
  constructor(storage, gid) {
    this.storage = storage;
    this.key = SEEN_PREFIX + gid;
    this.pv = 0;
    this.profile = '';
    this.posts = new Map(); // pid → {r, a, c, d, m}, least recently changed first
    this.dirty = false;
    this.load(readJson(storage, this.key));
  }

  load(o) {
    if (!isObject(o) || o.v !== 1) return;
    if (Number.isSafeInteger(o.pv) && o.pv > 0) {
      this.pv = o.pv;
      if (typeof o.profile === 'string' && o.profile.length <= MAX_CACHED_PROFILE) this.profile = o.profile;
    }
    if (!Array.isArray(o.posts)) return;
    for (const e of o.posts.slice(-MAX_SEEN_POSTS)) {
      if (!Array.isArray(e)) continue;
      // [pid, revision, author, sealed card, card digest, manifest digest];
      // both digests (2.7) are optional so marks written before they existed
      // still load.
      const [pid, r, a, c, d, m] = e;
      if (!g.isValidId(pid) || !Number.isSafeInteger(r) || r < 1 || !g.isValidId(a)) continue;
      this.posts.delete(pid);
      this.posts.set(pid, {
        r, a, c: typeof c === 'string' && c.length <= MAX_CACHED_CARD ? c : '', d: isDigest(d) ? d : '',
        m: isDigest(m) ? m : '',
      });
    }
    this.trim();
  }

  profileVersion() {
    return this.pv;
  }

  profileCheck(version) {
    return versionCheck(this.pv, version);
  }

  /** Record a profile that decrypted and validated at `version`. */
  acceptProfile(version, sealed) {
    if (!Number.isSafeInteger(version) || version < 1 || version < this.pv) return;
    const cache = typeof sealed === 'string' && sealed.length <= MAX_CACHED_PROFILE ? sealed : '';
    if (version === this.pv && cache === this.profile) return;
    this.pv = version;
    this.profile = cache;
    this.dirty = true;
  }

  /** {version, sealed} of the cached profile, or null. */
  cachedProfile() {
    return this.pv > 0 && this.profile ? { version: this.pv, sealed: this.profile } : null;
  }

  postRevision(pid) {
    const e = this.posts.get(pid);
    return e ? e.r : 0;
  }

  postCheck(pid, revision) {
    return versionCheck(this.postRevision(pid), revision);
  }

  /**
   * Same-revision consistency (2.7): 'conflict' when `revision` equals the
   * accepted one but the author differs, or the card's (or, when given, the
   * manifest's) ciphertext digest differs from the one verified at that
   * revision; otherwise 'ok'. A digest never recorded for that revision
   * (older storage, or a revision only seen in the list view) is not compared.
   */
  postSameCheck(pid, revision, author, digest, manifestDigest = '') {
    const e = this.posts.get(pid);
    if (!e || e.r !== revision) return 'ok';
    if (e.a !== author) return 'conflict';
    if (e.d && isDigest(digest) && e.d !== digest) return 'conflict';
    if (e.m && isDigest(manifestDigest) && e.m !== manifestDigest) return 'conflict';
    return 'ok';
  }

  /**
   * Record a card that decrypted and validated at `revision`. `digest` is
   * sealedDigest(sealedCard); it is kept even when the cached card is
   * dropped, so a verified revision can never be overwritten by different
   * content (or another author) at the same revision (2.7).
   * `manifestDigest` is sealedDigest(encryptedManifest), passed only by the
   * detail view once the manifest verified. When omitted (list view) the
   * manifest digest already recorded for this revision is kept; a higher
   * revision starts without one.
   *
   * Returns true when the post is accepted (written, or already recorded
   * with exactly this content) and false when it is refused: invalid
   * arguments, a revision older than the accepted one, or a same-revision
   * author / card digest / manifest digest conflict. Callers that decrypted
   * asynchronously MUST treat false as a rollback: a concurrent open of the
   * same post may have recorded different content first (2.7).
   */
  acceptPost(pid, revision, author, sealedCard, digest = '', manifestDigest = '') {
    if (!g.isValidId(pid) || !Number.isSafeInteger(revision) || revision < 1 || !g.isValidId(author)) return false;
    const old = this.posts.get(pid);
    if (old && revision < old.r) return false;
    const d = isDigest(digest) ? digest : '';
    const m = isDigest(manifestDigest) ? manifestDigest : '';
    const same = !!old && old.r === revision;
    if (same && (old.a !== author || (old.d && d && old.d !== d) || (old.m && m && old.m !== m))) return false;
    const c = typeof sealedCard === 'string' && sealedCard.length <= MAX_CACHED_CARD ? sealedCard : '';
    const keepD = d || (same ? old.d || '' : '');
    const keepM = m || (same ? old.m || '' : '');
    if (same && old.a === author && old.c === c && (old.d || '') === keepD && (old.m || '') === keepM) return true;
    this.posts.delete(pid); // re-insert as the most recently changed
    this.posts.set(pid, { r: revision, a: author, c, d: keepD, m: keepM });
    this.trim();
    this.dirty = true;
    return true;
  }

  /** {revision, author, sealed} of the cached card, or null. */
  cachedPost(pid) {
    const e = this.posts.get(pid);
    return e && e.c ? { revision: e.r, author: e.a, sealed: e.c } : null;
  }

  /** A deleted post keeps its revision mark but no longer needs its cached card. */
  postDeleted(pid) {
    const e = this.posts.get(pid);
    if (e && e.c) {
      e.c = '';
      this.dirty = true;
    }
  }

  /** Enforce MAX_SEEN_POSTS and CARD_CACHE_BUDGET, dropping the oldest first. */
  trim() {
    for (const pid of this.posts.keys()) {
      if (this.posts.size <= MAX_SEEN_POSTS) break;
      this.posts.delete(pid);
    }
    let total = 0;
    for (const e of this.posts.values()) total += e.c.length;
    for (const e of this.posts.values()) {
      if (total <= CARD_CACHE_BUDGET) break;
      total -= e.c.length;
      e.c = '';
    }
  }

  serialize(withCards = true, withProfile = true) {
    return JSON.stringify({
      v: 1,
      pv: this.pv,
      profile: withProfile ? this.profile : '',
      // The digest (2.7) is always kept, even when cards are dropped for space.
      posts: [...this.posts].map(([pid, e]) => [pid, e.r, e.a, withCards ? e.c : '', e.d || '', e.m || '']),
    });
  }

  /**
   * Persist the marks. When storage is full, cached ciphertexts are dropped
   * first (the marks themselves matter most). Returns false if nothing could
   * be written (the marks then only live for this page view).
   */
  save() {
    if (!this.dirty) return true;
    for (const [cards, profile] of [[true, true], [false, true], [false, false]]) {
      try {
        this.storage.setItem(this.key, this.serialize(cards, profile));
        this.dirty = false;
        return true;
      } catch {
        // quota exceeded or storage disabled: try a smaller form
      }
    }
    return false;
  }
}

/**
 * Open the group profile under the §4 anti-rollback rule. Returns {state,
 * profile, version, relayVersion, error}:
 *  - 'ok': decrypted and validated at the Relay's version (mark raised);
 *  - 'rollback': the Relay sent an older version than one accepted before —
 *    its copy is not opened and `profile` comes from the cache (or is null);
 *  - 'error': decryption / validation failed ("tampered or wrong key", no
 *    other AAD is tried); the mark stays and `profile` is the cache (or null).
 */
export async function resolveProfile(seen, groupKeys, gid, version, sealed) {
  const fromCache = async () => {
    const cached = seen.cachedProfile();
    if (!cached) return { profile: null, version: seen.profileVersion() };
    try {
      return { profile: await g.openProfile(groupKeys, gid, cached.version, cached.sealed), version: cached.version };
    } catch {
      return { profile: null, version: cached.version };
    }
  };
  const check = seen.profileCheck(version);
  if (check === 'invalid') {
    return { state: 'error', relayVersion: version, error: new Dc115Error('bad_response', 'profile_version 不合法'), ...(await fromCache()) };
  }
  if (check === 'rollback') return { state: 'rollback', relayVersion: version, error: null, ...(await fromCache()) };
  try {
    const profile = await g.openProfile(groupKeys, gid, version, sealed);
    seen.acceptProfile(version, sealed);
    return { state: 'ok', profile, version, relayVersion: version, error: null };
  } catch (e) {
    return { state: 'error', relayVersion: version, error: e, ...(await fromCache()) };
  }
}

/**
 * Open a listed post's card under the anti-rollback rule. `post` is a
 * normalizePost() value. Returns {state: 'ok' | 'rollback' | 'error', card,
 * revision, author, relayRevision, error} with the same meaning as
 * resolveProfile(); for 'rollback' / 'error' the card comes from the cache.
 */
export async function resolveCard(seen, postKeys, gid, post) {
  const pid = post.post_id;
  const fromCache = async () => {
    const cached = seen.cachedPost(pid);
    if (!cached) return { card: null, revision: seen.postRevision(pid), author: post.author_member_id };
    // P2-08: never show a cached card written by someone other than the
    // post's author (a post's author cannot change).
    if (cached.author !== post.author_member_id) {
      return { card: null, revision: cached.revision, author: cached.author };
    }
    try {
      return {
        card: await g.openCard(postKeys, gid, pid, cached.author, cached.revision, cached.sealed),
        revision: cached.revision,
        author: cached.author,
      };
    } catch {
      return { card: null, revision: cached.revision, author: cached.author };
    }
  };
  if (seen.postCheck(pid, post.revision) === 'rollback') {
    return { state: 'rollback', relayRevision: post.revision, error: null, ...(await fromCache()) };
  }
  // 2.7: the same revision must carry the same author and ciphertext as the
  // one verified before; a swapped card at an unchanged revision is treated
  // like a rollback (the verified copy is shown from the cache).
  const digest = await sealedDigest(post.encrypted_card);
  if (seen.postSameCheck(pid, post.revision, post.author_member_id, digest) === 'conflict') {
    return {
      state: 'rollback', relayRevision: post.revision,
      error: new Dc115Error('rollback', `Relay 返回的 r${post.revision} 与本机已验证的同版本内容不一致，已拒绝。`),
      ...(await fromCache()),
    };
  }
  try {
    const card = await g.openCard(postKeys, gid, pid, post.author_member_id, post.revision, post.encrypted_card);
    // 2.7 re-check after the async decrypt: a concurrent open/refresh of the
    // same post may have recorded a newer revision, or a different author /
    // card at this revision, meanwhile. acceptPost refuses it then; never
    // return the conflicting card, fall back to the verified cache instead.
    if (!seen.acceptPost(pid, post.revision, post.author_member_id, post.encrypted_card, digest)) {
      return {
        state: 'rollback', relayRevision: post.revision,
        error: new Dc115Error('rollback',
          `Relay 返回的 r${post.revision} 与本机并发验证的内容不一致（或已被更新版本取代），已拒绝。`),
        ...(await fromCache()),
      };
    }
    return { state: 'ok', card, revision: post.revision, author: post.author_member_id, relayRevision: post.revision, error: null };
  } catch (e) {
    return { state: 'error', relayRevision: post.revision, error: e, ...(await fromCache()) };
  }
}

/**
 * Open a post for the detail view (GET …/posts/{pid}): anti-rollback check,
 * card + manifest decryption with the response's revision, §5.4 validation
 * and the §5.3 card ↔ manifest consistency rule. The mark is raised only
 * after everything verified. Throws Dc115Error (code 'rollback',
 * 'card_mismatch', 'decrypt_failed', 'invalid_manifest', 'invalid_card', …).
 */
export async function resolvePostDetail(seen, postKeys, gid, post, encryptedManifest) {
  const pid = post.post_id;
  if (seen.postCheck(pid, post.revision) === 'rollback') {
    throw new Dc115Error('rollback',
      `Relay 返回了旧版本 r${post.revision}（本机已见过 r${seen.postRevision(pid)}），可能遭到回滚，已拒绝打开。`);
  }
  // 2.7: same revision must mean the same author, card ciphertext AND
  // manifest ciphertext: a manifest swapped at an unchanged revision (even
  // one with the same file count and total size) is rejected like a rollback.
  const digest = await sealedDigest(post.encrypted_card);
  const manifestDigest = await sealedDigest(encryptedManifest);
  if (seen.postSameCheck(pid, post.revision, post.author_member_id, digest, manifestDigest) === 'conflict') {
    throw new Dc115Error('rollback',
      `Relay 返回的 r${post.revision} 与本机已验证的同版本内容不一致，可能遭到篡改，已拒绝打开。`);
  }
  const card = await g.openCard(postKeys, gid, pid, post.author_member_id, post.revision, post.encrypted_card);
  const manifest = await g.openGroupManifest(postKeys, gid, pid, post.author_member_id, post.revision, encryptedManifest);
  if (!g.cardMatchesManifest(card, manifest)) {
    throw new Dc115Error('card_mismatch', '帖子卡片与文件清单不一致（文件数或总大小不符），已整体拒绝显示。');
  }
  // 2.7 re-check after the async decrypts: a concurrent open/refresh of the
  // same post may have recorded a newer revision, or different content at
  // this revision, while we were decrypting. The pre-decrypt checks above
  // are then stale, so re-run them and only return what acceptPost actually
  // recorded — a conflicting manifest is never returned.
  if (seen.postCheck(pid, post.revision) === 'rollback'
      || seen.postSameCheck(pid, post.revision, post.author_member_id, digest, manifestDigest) === 'conflict'
      || !seen.acceptPost(pid, post.revision, post.author_member_id, post.encrypted_card, digest, manifestDigest)) {
    throw new Dc115Error('rollback',
      `Relay 返回的 r${post.revision} 与本机并发验证的内容不一致（或已被更新版本取代），可能遭到篡改，已拒绝打开。`);
  }
  return { card, manifest };
}

// ---------- Relay responses (§9; the Relay is not trusted for content) ----------

/** One post of GET …/posts or GET …/posts/{pid}, or null when malformed. */
export function normalizePost(p) {
  if (!isObject(p) || !g.isValidId(p.post_id) || !g.isValidId(p.author_member_id) || typeof p.encrypted_card !== 'string') {
    return null;
  }
  const ints = ['seq', 'revision', 'change_ver', 'manifest_size', 'invalid_reports', 'created_at', 'updated_at'];
  if (!ints.every((k) => isUint(p[k])) || p.seq < 1 || p.revision < 1) return null;
  return {
    post_id: p.post_id, seq: p.seq, author_member_id: p.author_member_id, revision: p.revision,
    change_ver: p.change_ver, encrypted_card: p.encrypted_card, manifest_size: p.manifest_size,
    invalid_reports: p.invalid_reports, my_report: p.my_report === true,
    created_at: p.created_at, updated_at: p.updated_at,
  };
}

/** GET /v1/groups/{gid} (§9.1), or null when malformed. */
export function normalizeGroupInfo(o) {
  if (!isObject(o) || !g.isValidId(o.group_id) || !g.isValidId(o.owner_member_id)
      || typeof o.encrypted_profile !== 'string' || !Number.isSafeInteger(o.profile_version) || o.profile_version < 1) {
    return null;
  }
  const n = (k) => (isUint(o[k]) ? o[k] : 0);
  return {
    group_id: o.group_id, owner_member_id: o.owner_member_id, encrypted_profile: o.encrypted_profile,
    profile_version: o.profile_version, require_approval: o.require_approval === true,
    allow_member_invite: o.allow_member_invite === true, max_posts: n('max_posts'),
    max_storage_bytes: n('max_storage_bytes'), used_storage_bytes: n('used_storage_bytes'),
    post_count: n('post_count'), posts_ver: n('posts_ver'), member_count: n('member_count'),
    pending_count: n('pending_count'), created_at: n('created_at'),
  };
}

/** `online` of GET …/posts: {post_id: seeders} → Map (only valid, positive entries). */
export function normalizeOnline(o) {
  const out = new Map();
  if (!isObject(o)) return out;
  for (const [pid, n] of Object.entries(o)) {
    if (g.isValidId(pid) && Number.isSafeInteger(n) && n > 0) out.set(pid, n);
  }
  return out;
}

/** One member of GET …/members or GET …/me, or null when malformed. */
export function normalizeMember(m) {
  if (!isObject(m) || !g.isValidId(m.member_id) || !ROLES.has(m.role) || typeof m.encrypted_profile !== 'string') return null;
  if (!MEMBER_STATUSES.has(m.status) || !CLIENT_TYPES.has(m.client_type) || !isUint(m.created_at) || !isUint(m.approved_at)) {
    return null;
  }
  return {
    member_id: m.member_id, role: m.role, status: m.status, client_type: m.client_type,
    encrypted_profile: m.encrypted_profile, created_at: m.created_at, approved_at: m.approved_at,
    last_seen_at: isUint(m.last_seen_at) ? m.last_seen_at : null,
    online: m.online === true,
  };
}

// Full-snapshot cursor of GET …/posts (§9.5): "v1.<snapshot_ver>.<after>".
const POST_CURSOR_RE = /^v1\.(0|[1-9]\d{0,18})\.(0|[1-9]\d{0,18})$/;

/** The resume point (`after`) of a posts cursor as a BigInt, or null when malformed. */
export function postCursorAfter(c) {
  if (typeof c !== 'string' || c.length > 48) return null;
  const m = POST_CURSOR_RE.exec(c);
  if (!m) return null;
  const snap = BigInt(m[1]);
  const after = BigInt(m[2]);
  return after <= snap ? after : null;
}

/**
 * Apply one page of GET …/posts (§9.5) to `posts` (Map post_id →
 * normalizePost()). With reset the local list is discarded first (the Relay
 * restarted a full snapshot); deleted_post_ids remove entries. `online` is a
 * full snapshot.
 *
 * `req` describes the request that produced the page: `cursor` (the
 * next_cursor that was sent, or null) and `afterReset` (the previous page of
 * this sync was a reset). A full-snapshot page with has_more continues with
 * the returned `cursor` (2.2); it only counts as progress when the cursor's
 * resume point moved forward. Without a cursor (older Relays) the page must
 * advance next_since_ver. A page that does not progress, or a second reset
 * in a row, is reported as `stalled` with hasMore = false, so a misbehaving
 * Relay can neither make the client loop nor pass an incomplete sync off as
 * complete. Malformed entries are dropped (counted); a malformed page throws
 * Dc115Error('bad_response') and leaves `posts` untouched.
 */
export function applyPostsPage(posts, sinceVer, page, req = {}) {
  if (!isObject(page) || !isUint(page.next_since_ver) || typeof page.has_more !== 'boolean'
      || typeof page.reset !== 'boolean' || !Array.isArray(page.posts) || !Array.isArray(page.deleted_post_ids)
      || (page.full !== undefined && typeof page.full !== 'boolean')
      || (page.snapshot_ver !== undefined && !isUint(page.snapshot_ver))
      || (page.next_cursor !== undefined && typeof page.next_cursor !== 'string')) {
    throw new Dc115Error('bad_response', 'Relay 返回的帖子列表格式不正确');
  }
  const { reset } = page;
  // A second reset in a row means the Relay keeps restarting: stop (2.2).
  const resetLoop = reset && req.afterReset === true;
  // Validate the continuation cursor before applying anything, so a malformed
  // page still leaves `posts` untouched.
  let nextAfter = null;
  if (page.next_cursor !== undefined) {
    nextAfter = postCursorAfter(page.next_cursor);
    if (nextAfter === null) throw new Dc115Error('bad_response', 'Relay 返回的帖子分页游标格式不正确');
  }
  if (reset) posts.clear();
  const changed = new Set();
  const deleted = new Set();
  let dropped = 0;
  for (const raw of page.posts) {
    const p = normalizePost(raw);
    if (!p) {
      dropped++;
      continue;
    }
    posts.set(p.post_id, p);
    changed.add(p.post_id);
    deleted.delete(p.post_id);
  }
  for (const pid of page.deleted_post_ids) {
    if (!g.isValidId(pid)) {
      dropped++;
      continue;
    }
    posts.delete(pid);
    changed.delete(pid);
    deleted.add(pid);
  }
  let cursor = null;
  let progressed;
  if (page.has_more && page.full === true && nextAfter !== null) {
    // Full-snapshot continuation (2.2): the resume point must move forward
    // from the cursor that was sent (none sent: the first page of a snapshot).
    const prevAfter = req.cursor ? postCursorAfter(req.cursor) : null;
    progressed = reset || prevAfter === null || nextAfter > prevAfter;
    cursor = page.next_cursor;
  } else {
    // Incremental sync, or an older Relay without cursors.
    progressed = reset || page.next_since_ver > sinceVer;
  }
  if (resetLoop) progressed = false;
  const hasMore = page.has_more && progressed;
  return {
    sinceVer: page.next_since_ver,
    cursor: hasMore ? cursor : null,
    hasMore,
    // Not progressing, or resetting twice in a row: the sync is incomplete.
    stalled: (page.has_more && !progressed) || resetLoop,
    reset,
    online: normalizeOnline(page.online),
    changed,
    deleted,
    dropped,
  };
}

// ---------- search, filters, sorting ----------

/**
 * Does a post view {post, card} match the filter {q, tag, author, onlineOnly}?
 * q: whitespace-separated terms that must all appear (case-insensitive) in
 * the title, description or a tag; "#12" also matches post #12. Posts
 * without a readable card only match an empty search and no tag.
 */
export function postMatches(view, filter, online) {
  const { post, card } = view;
  const f = filter || {};
  if (f.author && post.author_member_id !== f.author) return false;
  if (f.onlineOnly && !(online && online.get(post.post_id) > 0)) return false;
  if (f.tag && !(card && card.tags.includes(f.tag))) return false;
  const terms = String(f.q || '').toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return true;
  const hay = card ? [card.title, card.description, ...card.tags].map((s) => s.toLowerCase()) : [];
  return terms.every((t) => (/^#\d+$/.test(t) && Number(t.slice(1)) === post.seq) || hay.some((s) => s.includes(t)));
}

const SORTS = {
  updated: (a, b) => b.post.updated_at - a.post.updated_at || b.post.seq - a.post.seq,
  seq: (a, b) => b.post.seq - a.post.seq,
};

/** Filter and sort post views by 'updated' (default), 'seq' or 'online'. */
export function filterPosts(views, filter, online, sort = 'updated') {
  const out = views.filter((v) => postMatches(v, filter, online));
  const cmp = sort === 'online'
    ? (a, b) => ((online && online.get(b.post.post_id)) || 0) - ((online && online.get(a.post.post_id)) || 0) || SORTS.updated(a, b)
    : SORTS[sort] || SORTS.updated;
  return out.sort(cmp);
}

/** [tag, count] of all readable cards, most used first (then by tag). */
export function collectTags(views) {
  const counts = new Map();
  for (const { card } of views) if (card) for (const t of card.tags) counts.set(t, (counts.get(t) || 0) + 1);
  return [...counts].sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
}

// ---------- form input ----------

/** Nickname (§5.2): ASCII whitespace trimmed, 1–32 code points, no NUL. Returns {value} or {error}. */
export function cleanNickname(text) {
  const v = dc.asciiStrip(String(text ?? ''));
  if (v === '') return { error: '请填写昵称。' };
  if ([...v].length > 32) return { error: '昵称最多 32 个字。' };
  if (v.includes('\0')) return { error: '昵称不能包含 NUL 字符。' };
  return { value: v };
}

/** Join note (§5.2): ASCII whitespace trimmed, at most 200 code points, no NUL. */
export function cleanJoinNote(text) {
  const v = dc.asciiStrip(String(text ?? ''));
  if ([...v].length > 200) return { error: '入群备注最多 200 个字。' };
  if (v.includes('\0')) return { error: '入群备注不能包含 NUL 字符。' };
  return { value: v };
}

// ---------- polling ----------

export const POLL_MS = 20 * 1000;
export const PENDING_POLL_MS = 15 * 1000;
export const MAX_BACKOFF_MS = 5 * 60 * 1000;

/**
 * Delay before the next poll: `base` normally; after `failures`
 * consecutive errors exponential back-off up to MAX_BACKOFF_MS, never
 * sooner than the server's Retry-After (seconds, capped at one hour).
 * `rand` (0..1) adds ±10 % jitter so many tabs do not poll in lockstep.
 */
export function pollDelay(failures, retryAfterSec, base = POLL_MS, rand = Math.random) {
  let d = failures > 0 ? Math.min(MAX_BACKOFF_MS, base * 2 ** Math.min(failures, 16)) : base;
  if (Number.isFinite(retryAfterSec) && retryAfterSec > 0) d = Math.max(d, Math.min(retryAfterSec, 3600) * 1000);
  return Math.round(d * (0.9 + 0.2 * rand()));
}

/** Errors after which the credential can no longer be used (§9.0): stop polling. */
export const TERMINAL_ERRORS = Object.freeze(['group_not_found', 'group_dissolved', 'invalid_member_secret',
  'member_kicked', 'member_left', 'member_rejected']);

export function isTerminalError(code) {
  return TERMINAL_ERRORS.includes(code);
}

/**
 * Runs `task` every `baseMs` while the page is visible (GROUPS_PROTOCOL.md:
 * the web page polls over HTTP only): paused while doc.hidden and resumed on
 * visibilitychange (keeping any pending back-off), exponential back-off
 * after a failed run (pollDelay, honouring err.retryAfter in seconds), and
 * never two runs at once. The task may call stop(), e.g. on a terminal
 * error. Document, timers, clock and jitter are injectable for tests.
 */
export class Poller {
  constructor(task, { baseMs = POLL_MS, doc = globalThis.document, timers = globalThis,
    now = () => Date.now(), rand = Math.random } = {}) {
    this.task = task;
    this.baseMs = baseMs;
    this.doc = doc || null;
    this.timers = timers;
    this.now = now;
    this.rand = rand;
    this.timer = null;
    this.nextAt = 0;
    this.failures = 0;
    this.running = false;
    this.again = false;
    this.stopped = true;
    this.onVisibility = () => this.visibilityChanged();
  }

  /** Start polling; the first run happens after `delay` ms. */
  start(delay = 0) {
    if (!this.stopped) return;
    this.stopped = false;
    if (this.doc && this.doc.addEventListener) this.doc.addEventListener('visibilitychange', this.onVisibility);
    this.schedule(delay);
  }

  stop() {
    this.stopped = true;
    this.clear();
    if (this.doc && this.doc.removeEventListener) this.doc.removeEventListener('visibilitychange', this.onVisibility);
  }

  /** Run as soon as possible (after a user action). During a run, one more run follows it. */
  trigger() {
    if (this.stopped) return;
    if (this.running) {
      this.again = true;
      return;
    }
    this.schedule(0);
  }

  hidden() {
    return !!(this.doc && this.doc.hidden);
  }

  clear() {
    if (this.timer !== null) {
      this.timers.clearTimeout(this.timer);
      this.timer = null;
    }
  }

  schedule(delay) {
    this.clear();
    if (this.stopped) return;
    this.nextAt = this.now() + delay;
    // While hidden no timer runs at all; visibilitychange re-arms it.
    if (!this.hidden()) this.timer = this.timers.setTimeout(() => this.run(), delay);
  }

  visibilityChanged() {
    if (this.stopped || this.running) return;
    if (this.hidden()) this.clear();
    else this.schedule(Math.max(0, this.nextAt - this.now()));
  }

  async run() {
    this.timer = null;
    if (this.stopped || this.running || this.hidden()) return;
    this.running = true;
    let ok = true;
    let retryAfter;
    try {
      await this.task();
      this.failures = 0;
    } catch (e) {
      ok = false;
      this.failures++;
      retryAfter = e && e.retryAfter;
    } finally {
      this.running = false;
    }
    if (this.stopped) return;
    const again = this.again && ok;
    this.again = false;
    this.schedule(again ? 0 : pollDelay(this.failures, retryAfter, this.baseMs, this.rand));
  }
}
