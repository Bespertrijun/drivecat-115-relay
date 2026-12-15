// Tests of the group web page modules (group_state.mjs, group_api.mjs) and
// static safety checks of the group page sources. Run: node --test web/test/
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import * as dc from '../static/dc115.mjs';
import * as g from '../static/dc115g.mjs';
import * as st from '../static/group_state.mjs';
import { GroupApi, ApiError, errorMessage } from '../static/group_api.mjs';

const GID = 'GidGidGid123';
const PID = 'PidPidPid123';
const MID = 'MidMidMid123';
const MID2 = 'MemMemMem456';
const INVITE = 'InviteInvite1234';
const KEY_RAW = new Uint8Array(16).map((_, i) => i + 1);
const KEY = dc.b64uEncode(KEY_RAW);
const SECRET = dc.b64uEncode(new Uint8Array(32).fill(7));
const RELAY = 'https://relay.example.com';

const code = (c) => (e) => e && e.code === c;

function cred(over = {}) {
  return { group_id: GID, member_id: MID, member_secret: SECRET, key_b64u: KEY, role: 'member', status: 'active', joined_at: 5, ...over };
}

function card(over = {}) {
  return {
    v: 1, title: '标题', description: '简介', tags: ['动画', '2024'], file_count: 1, total_size: 10,
    is_series: false, change_summary: '', created_at: 1, updated_at: 2, ...over,
  };
}

function tamper(s) {
  const tail = s.slice(-4);
  return s.slice(0, -4) + (tail === 'AAAA' ? 'BBBB' : 'AAAA');
}

function rawPost(over = {}) {
  return {
    post_id: PID, seq: 1, author_member_id: MID, revision: 1, change_ver: 1, encrypted_card: 'x',
    manifest_size: 10, invalid_reports: 0, my_report: false, created_at: 1, updated_at: 2, ...over,
  };
}

// ---------- fragment and route (§2) ----------

test('consumeFragment erases the fragment with replaceState and returns it', () => {
  const calls = [];
  const hist = { state: null, replaceState: (...a) => calls.push(a) };
  const loc = { hash: `#i=${INVITE}&k=${KEY}`, pathname: `/g/${GID}`, search: `?p=${PID}` };
  assert.equal(st.consumeFragment(loc, hist), `i=${INVITE}&k=${KEY}`);
  assert.deepEqual(calls, [[null, '', `/g/${GID}?p=${PID}`]]);
  assert.ok(!calls[0][2].includes('#'));
});

test('consumeFragment without a fragment does nothing; a failing replaceState throws', () => {
  const hist = { replaceState: () => assert.fail('must not be called') };
  assert.equal(st.consumeFragment({ hash: '', pathname: '/g/x', search: '' }, hist), '');
  const bad = { replaceState: () => { throw new Error('denied'); } };
  assert.throws(() => st.consumeFragment({ hash: '#k=1', pathname: '/g/x', search: '' }, bad));
});

test('parsePageRoute: invite, public entry and errors', () => {
  const inv = st.parsePageRoute(`/g/${GID}`, '', `i=${INVITE}&k=${KEY}`);
  assert.equal(inv.kind, 'group_invite');
  assert.equal(inv.group_id, GID);
  assert.equal(inv.invite_code, INVITE);
  assert.equal(inv.key_b64u, KEY);
  const pub = st.parsePageRoute(`/g/${GID}/`, `?p=${PID}`, '');
  assert.equal(pub.kind, 'group_public');
  assert.equal(pub.post_id, PID);
  assert.equal(st.parsePageRoute(`/s/${GID}`, '', '').error, 'not_a_group_link');
  assert.equal(st.parsePageRoute('/g/short', '', '').error, 'invalid_group_id');
  assert.equal(st.parsePageRoute(`/g/${GID}`, '?p=bad', '').error, 'invalid_post_id');
  assert.equal(st.parsePageRoute(`/g/${GID}`, '', `i=${INVITE}&k=short`).error, 'invalid_key');
  assert.equal(st.parsePageRoute(`/g/${GID}`, '', `k=${KEY}`).error, 'invalid_invite');
});

// ---------- credentials and backups ----------

test('credentials: save, load, list, forget', () => {
  const s = new st.MemoryStorage();
  st.saveCred(s, cred());
  st.saveCred(s, cred({ group_id: 'AaaAaaAaa000', role: 'owner' }));
  assert.equal(st.loadCred(s, GID).member_secret, SECRET);
  assert.deepEqual(st.listCreds(s).map((c) => c.group_id), ['AaaAaaAaa000', GID]);
  s.setItem(st.SEEN_PREFIX + GID, '{"v":1,"pv":3}');
  st.forgetCred(s, GID);
  assert.equal(st.loadCred(s, GID), null);
  assert.notEqual(s.getItem(st.SEEN_PREFIX + GID), null, 'anti-rollback marks stay');
  st.forgetGroup(s, GID);
  assert.equal(s.getItem(st.SEEN_PREFIX + GID), null);
});

test('normalizeCred rejects malformed or foreign credentials', () => {
  assert.ok(st.normalizeCred(cred(), GID));
  assert.equal(st.normalizeCred(cred(), 'OtherOther12'), null);
  assert.equal(st.normalizeCred(cred({ status: 'kicked' })), null);
  assert.equal(st.normalizeCred(cred({ role: 'admin' })), null);
  assert.equal(st.normalizeCred(cred({ key_b64u: 'short' })), null);
  assert.equal(st.normalizeCred(cred({ member_secret: 'x' })), null);
  assert.throws(() => st.saveCred(new st.MemoryStorage(), cred({ member_id: 'bad' })), code('bad_credential'));
});

test('backup round trip, wrong password and wrong relay', async () => {
  const text = await g.sealBackup(st.backupPayload(RELAY, [cred()], 100), 'correct horse');
  assert.ok(!text.includes(SECRET) && !text.includes(KEY), 'backup file holds ciphertext only');
  const obj = await g.openBackup(text, 'correct horse');
  const { creds, skipped } = st.readBackupPayload(obj, RELAY);
  assert.equal(skipped, 0);
  assert.equal(creds[0].member_secret, SECRET);
  await assert.rejects(g.openBackup(text, 'wrong horse'), code('bad_password'));
  assert.throws(() => st.readBackupPayload(obj, 'https://other.example.com'), code('wrong_relay'));
  assert.throws(() => st.readBackupPayload({ kind: 'x' }, RELAY), code('bad_backup'));
});

// ---------- anti-rollback (§4) ----------

test('versionCheck', () => {
  assert.equal(st.versionCheck(0, 1), 'new');
  assert.equal(st.versionCheck(2, 3), 'new');
  assert.equal(st.versionCheck(2, 2), 'same');
  assert.equal(st.versionCheck(2, 1), 'rollback');
  assert.equal(st.versionCheck(2, 0), 'invalid');
  assert.equal(st.versionCheck(2, 1.5), 'invalid');
});

test('SeenStore persists marks; a deleted post keeps its revision', () => {
  const s = new st.MemoryStorage();
  const a = new st.SeenStore(s, GID);
  a.acceptProfile(3, 'sealed-profile');
  a.acceptPost(PID, 2, MID, 'sealed-card');
  assert.equal(a.save(), true);
  const b = new st.SeenStore(s, GID);
  assert.equal(b.profileVersion(), 3);
  assert.equal(b.profileCheck(2), 'rollback');
  assert.deepEqual(b.cachedPost(PID), { revision: 2, author: MID, sealed: 'sealed-card' });
  b.postDeleted(PID);
  assert.equal(b.cachedPost(PID), null);
  assert.equal(b.postCheck(PID, 1), 'rollback');
  b.acceptPost(PID, 1, MID, 'older');
  assert.equal(b.postRevision(PID), 2, 'marks never go down');
});

test('resolveProfile: ok, rollback served from cache, tampered', async () => {
  const keys = await g.deriveGroupKeys(KEY_RAW);
  const seen = new st.SeenStore(new st.MemoryStorage(), GID);
  const p1 = { v: 1, name: '旧群名', description: '', announcement: '' };
  const p2 = { v: 1, name: '新群名', description: 'd', announcement: 'a' };
  const s1 = await g.sealProfile(keys, GID, 1, p1);
  const s2 = await g.sealProfile(keys, GID, 2, p2);
  let r = await st.resolveProfile(seen, keys, GID, 2, s2);
  assert.equal(r.state, 'ok');
  assert.equal(r.profile.name, '新群名');
  r = await st.resolveProfile(seen, keys, GID, 1, s1);
  assert.equal(r.state, 'rollback');
  assert.equal(r.profile.name, '新群名', 'the older copy is not opened');
  r = await st.resolveProfile(seen, keys, GID, 3, tamper(s2));
  assert.equal(r.state, 'error');
  assert.equal(r.profile.name, '新群名');
  assert.equal(seen.profileVersion(), 2);
  // The profile is bound to its version by the AAD: s2 presented as version 3 fails.
  r = await st.resolveProfile(seen, keys, GID, 3, s2);
  assert.equal(r.state, 'error');
});

test('resolveCard and resolvePostDetail reject rolled-back revisions', async () => {
  const keys = await g.derivePostKeys(await g.deriveGroupKeys(KEY_RAW), GID, PID);
  const seen = new st.SeenStore(new st.MemoryStorage(), GID);
  const sealCard = (c, rev, author = MID) => g.seal('card', keys.enc, c, g.cardAad(GID, PID, author, rev));
  const c1 = await sealCard(card({ title: 'r1' }), 1);
  const c2 = await sealCard(card({ title: 'r2' }), 2);
  const post = (rev, sealed, author = MID) => st.normalizePost(rawPost({ revision: rev, encrypted_card: sealed, author_member_id: author }));
  let r = await st.resolveCard(seen, keys, GID, post(2, c2));
  assert.equal(r.state, 'ok');
  assert.equal(r.card.title, 'r2');
  r = await st.resolveCard(seen, keys, GID, post(1, c1));
  assert.equal(r.state, 'rollback');
  assert.equal(r.card.title, 'r2');
  // Card sealed for MID but presented with another author: AAD mismatch.
  r = await st.resolveCard(seen, keys, GID, post(3, c2, MID2));
  assert.equal(r.state, 'error');
  await assert.rejects(st.resolvePostDetail(seen, keys, GID, post(1, c1), 'x'), code('rollback'));
});

// ---------- Relay responses ----------

test('normalizePost / normalizeGroupInfo / normalizeMember drop malformed data', () => {
  assert.ok(st.normalizePost(rawPost()));
  assert.equal(st.normalizePost(rawPost({ post_id: '../x' })), null);
  assert.equal(st.normalizePost(rawPost({ seq: 0 })), null);
  assert.equal(st.normalizePost(rawPost({ revision: -1 })), null);
  assert.equal(st.normalizePost(rawPost({ encrypted_card: 5 })), null);
  const info = { group_id: GID, owner_member_id: MID, encrypted_profile: 'e', profile_version: 1, member_count: 3 };
  assert.equal(st.normalizeGroupInfo(info).member_count, 3);
  assert.equal(st.normalizeGroupInfo({ ...info, profile_version: 0 }), null);
  assert.equal(st.normalizeGroupInfo({ ...info, member_count: -4 }).member_count, 0);
  const m = { member_id: MID, role: 'member', status: 'active', client_type: 'web', encrypted_profile: 'e', created_at: 1, approved_at: 2 };
  assert.equal(st.normalizeMember(m).online, false);
  assert.equal(st.normalizeMember({ ...m, role: 'admin' }), null);
  assert.equal(st.normalizeMember({ ...m, client_type: 'bot' }), null);
  assert.deepEqual([...st.normalizeOnline({ [PID]: 2, bad: 3, [MID]: 0 })], [[PID, 2]]);
});

test('applyPostsPage: changes, deletions, reset, stalled paging', () => {
  const posts = new Map();
  const page = (o) => ({ posts_ver: 5, reset: false, has_more: false, next_since_ver: 5, posts: [], deleted_post_ids: [], online: {}, ...o });
  let r = st.applyPostsPage(posts, 0, page({ posts: [rawPost(), rawPost({ post_id: 'bad' })], has_more: true, online: { [PID]: 1 } }));
  assert.equal(posts.size, 1);
  assert.equal(r.dropped, 1);
  assert.equal(r.hasMore, true);
  assert.equal(r.online.get(PID), 1);
  r = st.applyPostsPage(posts, 5, page({ deleted_post_ids: [PID] }));
  assert.equal(posts.size, 0);
  assert.ok(r.deleted.has(PID));
  posts.set('OldOldOld123', {});
  r = st.applyPostsPage(posts, 9, page({ reset: true, next_since_ver: 2, posts: [rawPost()] }));
  assert.deepEqual([...posts.keys()], [PID]);
  r = st.applyPostsPage(posts, 5, page({ has_more: true, next_since_ver: 5 }));
  assert.equal(r.hasMore, false);
  assert.equal(r.stalled, true);
  assert.throws(() => st.applyPostsPage(posts, 5, { posts: [] }), code('bad_response'));
  assert.equal(posts.size, 1, 'a malformed page leaves the list untouched');
});

// ---------- filters ----------

test('filterPosts: search, tags, author, online and sorting', () => {
  const v = (pid, seq, upd, c, author = MID) => ({ post: { post_id: pid, seq, updated_at: upd, author_member_id: author }, card: c });
  const views = [
    v('AaaAaaAaa001', 1, 30, card({ title: 'Alpha 动画', tags: ['动画'] })),
    v('AaaAaaAaa002', 2, 10, card({ title: 'Beta', tags: ['2024'] }), MID2),
    v('AaaAaaAaa003', 3, 20, null),
  ];
  const online = new Map([['AaaAaaAaa002', 4]]);
  const ids = (f, sort) => st.filterPosts(views, f, online, sort).map((x) => x.post.seq);
  assert.deepEqual(ids({}), [1, 3, 2]);
  assert.deepEqual(ids({}, 'seq'), [3, 2, 1]);
  assert.deepEqual(ids({}, 'online'), [2, 1, 3]);
  assert.deepEqual(ids({ q: 'alpha' }), [1]);
  assert.deepEqual(ids({ q: '#3' }), [3]);
  assert.deepEqual(ids({ tag: '2024' }), [2]);
  assert.deepEqual(ids({ author: MID2 }), [2]);
  assert.deepEqual(ids({ onlineOnly: true }), [2]);
  assert.deepEqual(st.collectTags(views), [['2024', 1], ['动画', 1]]);
});

test('cleanNickname / cleanJoinNote', () => {
  assert.deepEqual(st.cleanNickname('  小明 \n'), { value: '小明' });
  assert.ok(st.cleanNickname('   ').error);
  assert.ok(st.cleanNickname('字'.repeat(33)).error);
  assert.ok(st.cleanNickname('a\0b').error);
  assert.deepEqual(st.cleanJoinNote(''), { value: '' });
  assert.ok(st.cleanJoinNote('字'.repeat(201)).error);
});

// ---------- polling ----------

test('pollDelay: base, back-off, Retry-After, jitter', () => {
  const mid = () => 0.5;
  assert.equal(st.pollDelay(0, undefined, 1000, mid), 1000);
  assert.equal(st.pollDelay(1, undefined, 1000, mid), 2000);
  assert.equal(st.pollDelay(30, undefined, 1000, mid), st.MAX_BACKOFF_MS);
  assert.equal(st.pollDelay(0, 30, 1000, mid), 30000);
  assert.equal(st.pollDelay(0, 99999, 1000, mid), 3600 * 1000);
  assert.equal(st.pollDelay(0, undefined, 1000, () => 0), 900);
  assert.ok(st.isTerminalError('member_kicked') && !st.isTerminalError('rate_limited'));
});

test('Poller: runs, backs off with Retry-After, pauses while hidden', async () => {
  let t = 0;
  const timers = new Map();
  let nextId = 1;
  const fake = {
    setTimeout: (fn, delay) => { const id = nextId++; timers.set(id, { fn, delay }); return id; },
    clearTimeout: (id) => timers.delete(id),
  };
  const doc = { hidden: false, listener: null, addEventListener(_, f) { this.listener = f; }, removeEventListener() { this.listener = null; } };
  const fire = async () => {
    const [[id, { fn }]] = [...timers];
    timers.delete(id);
    await fn();
  };
  let runs = 0;
  let failNext = false;
  const p = new st.Poller(async () => {
    runs++;
    if (failNext) throw Object.assign(new Error('x'), { retryAfter: 100 });
  }, { baseMs: 1000, doc, timers: fake, now: () => t, rand: () => 0.5 });
  p.start(0);
  assert.equal([...timers.values()][0].delay, 0);
  await fire();
  assert.equal(runs, 1);
  assert.equal([...timers.values()][0].delay, 1000);
  failNext = true;
  await fire();
  assert.equal([...timers.values()][0].delay, 100000, 'Retry-After wins over the back-off');
  t = 40000;
  doc.hidden = true;
  doc.listener();
  assert.equal(timers.size, 0, 'no timer while hidden');
  doc.hidden = false;
  doc.listener();
  assert.equal([...timers.values()][0].delay, 60000, 'the remaining back-off is kept');
  p.stop();
  assert.equal(timers.size, 0);
  assert.equal(doc.listener, null);
});

// ---------- HTTP client ----------

function fakeFetch(responses) {
  const calls = [];
  const fn = async (url, init) => {
    calls.push({ url, init });
    const r = responses.shift();
    if (r instanceof Error) throw r;
    const headers = new Map(Object.entries(r.headers || {}));
    return {
      status: r.status, ok: r.status >= 200 && r.status < 300,
      headers: { get: (k) => headers.get(k) ?? null },
      json: async () => { if (r.body === undefined) throw new Error('no body'); return r.body; },
    };
  };
  return { fn, calls };
}

test('GroupApi sends the member secret only as a header, without cookies or cache', async () => {
  const f = fakeFetch([{ status: 200, body: { group_id: GID } }]);
  const api = new GroupApi({ fetchFn: f.fn });
  assert.deepEqual(await api.getGroup(GID, SECRET), { group_id: GID });
  const { url, init } = f.calls[0];
  assert.equal(url, `/v1/groups/${GID}`);
  assert.equal(init.headers['X-Member-Secret'], SECRET);
  assert.ok(!url.includes(SECRET));
  assert.equal(init.credentials, 'omit');
  assert.equal(init.cache, 'no-store');
  assert.equal(init.referrerPolicy, 'no-referrer');
});

test('GroupApi maps errors, Retry-After and 204', async () => {
  const f = fakeFetch([
    { status: 429, headers: { 'Retry-After': '30' }, body: { error: 'rate_limited', message: '<b>relay text</b>' } },
    { status: 204 },
    new TypeError('offline'),
    { status: 200, body: [1, 2] },
  ]);
  const api = new GroupApi({ fetchFn: f.fn });
  await assert.rejects(api.getMe(GID, SECRET), (e) => e instanceof ApiError && e.code === 'rate_limited'
    && e.status === 429 && e.retryAfter === 30 && !e.message.includes('relay text'));
  assert.equal(await api.report(GID, SECRET, PID, true), null);
  assert.equal(f.calls[1].init.method, 'POST');
  await assert.rejects(api.getMe(GID, SECRET), code('network'));
  await assert.rejects(api.getMe(GID, SECRET), code('bad_response'));
  await assert.rejects(async () => api.getGroup('../etc', SECRET), code('invalid_id'));
  assert.equal(f.calls.length, 4, 'an invalid id never reaches fetch');
  assert.match(errorMessage('weird<code>'), /unknown/);
});

test('GroupApi.join posts a web client join and checks the echo', async () => {
  const ok = { status: 201, body: { member_id: MID, member_secret: SECRET, role: 'member', status: 'pending' } };
  const f = fakeFetch([ok, { ...ok, body: { ...ok.body, member_id: MID2 } }]);
  const api = new GroupApi({ fetchFn: f.fn });
  const r = await api.join(GID, { inviteCode: INVITE, memberId: MID, encryptedMemberProfile: 'sealed' });
  assert.equal(r.status, 'pending');
  const body = JSON.parse(f.calls[0].init.body);
  assert.deepEqual(body, { invite_code: INVITE, member_id: MID, encrypted_member_profile: 'sealed', client_type: 'web' });
  assert.equal(f.calls[0].init.headers['X-Member-Secret'], undefined);
  await assert.rejects(api.join(GID, { inviteCode: INVITE, memberId: MID, encryptedMemberProfile: 's' }), code('bad_response'));
  await assert.rejects(api.join(GID, { inviteCode: 'short', memberId: MID, encryptedMemberProfile: 's' }), code('invalid_invite'));
});

test('GroupApi.handoffToken validates the token format', async () => {
  const f = fakeFetch([
    { status: 200, body: { handoff_token: 'abc.0123', expire_at: 1800 } },
    { status: 200, body: { handoff_token: 'bad token!', expire_at: 1800 } },
  ]);
  const api = new GroupApi({ fetchFn: f.fn });
  assert.deepEqual(await api.handoffToken(GID, SECRET, PID), { handoff_token: 'abc.0123', expire_at: 1800 });
  assert.equal(f.calls[0].url, `/v1/groups/${GID}/posts/${PID}/handoff-token`);
  await assert.rejects(api.handoffToken(GID, SECRET, PID), code('bad_response'));
});

// ---------- hand-off payload (§8) ----------

test('the hand-off link carries one post key pair and the token only', async () => {
  const groupKeys = await g.deriveGroupKeys(KEY_RAW);
  const pk = await g.derivePostKeys(groupKeys, GID, PID);
  const payload = g.encodeHandoff({ relay: RELAY, groupId: GID, postId: PID, token: 'abc.0123', encKey: pk.enc, macKey: pk.mac });
  const url = g.handoffUrl(payload);
  assert.ok(url.startsWith('https://115.com/#dc115g='));
  const json = Buffer.from(payload, 'base64url').toString('utf8');
  assert.deepEqual(Object.keys(JSON.parse(json)), ['v', 'r', 'g', 'p', 't', 'ek', 'mk']);
  for (const secret of [KEY, SECRET, INVITE, dc.b64uEncode(groupKeys.post), dc.b64uEncode(groupKeys.mac), dc.b64uEncode(groupKeys.meta)]) {
    assert.ok(!json.includes(secret) && !url.includes(secret));
  }
  const back = g.decodeHandoff(payload);
  assert.equal(back.post_enc_key_hex, dc.toHex(pk.enc));
  assert.equal(back.post_mac_key_hex, dc.toHex(pk.mac));
});

// ---------- static safety checks of the page sources ----------

const src = (name) => readFileSync(new URL(`../static/${name}`, import.meta.url), 'utf8');
const PAGE_MODULES = ['group_early.js', 'group_app.mjs', 'group_panels.mjs', 'group_view.mjs', 'group_api.mjs', 'group_state.mjs', 'tree_view.mjs'];

// Source without comments (block comments, and line comments not preceded by
// a URL scheme colon or a quote), so a comment saying "no innerHTML" is fine.
const code_ = (text) => text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/.*$/gm, '$1');

test('group page modules never build markup from strings', () => {
  for (const name of PAGE_MODULES) {
    assert.doesNotMatch(code_(src(name)), /innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\(|new Function/, name);
  }
});

test('group.html has no inline script, style or event handlers (CSP)', () => {
  const html = src('group.html');
  assert.doesNotMatch(html, /<script(?![^>]*\bsrc=)[^>]*>/);
  assert.doesNotMatch(html, /<style/);
  assert.doesNotMatch(html, /\sstyle\s*=/);
  assert.doesNotMatch(html, /\son[a-z]+\s*=/i);
  assert.match(html, /<meta name="referrer" content="no-referrer">/);
});

test('group_app.mjs erases the fragment before touching storage or the network', () => {
  const s = src('group_app.mjs');
  const erase = s.indexOf('st.consumeFragment(');
  assert.ok(erase > 0);
  assert.ok(erase < s.indexOf('localStorage'));
  assert.ok(erase < s.indexOf('new GroupApi('));
});

// 2.7: the detail view also pins the manifest ciphertext per revision. A
// manifest swapped at an unchanged revision is rejected even when it decrypts
// and has the same file count and total size (cardMatchesManifest passes).
test('resolvePostDetail rejects a manifest swapped at the same revision', async () => {
  const keys = await g.derivePostKeys(await g.deriveGroupKeys(KEY_RAW), GID, PID);
  const storage = new st.MemoryStorage();
  let seen = new st.SeenStore(storage, GID);
  const sealCard = (c, rev) => g.seal('card', keys.enc, c, g.cardAad(GID, PID, MID, rev));
  const manifest = (path, sha1) => ({
    v: 1, title: 't', created_at: 1, items: [{ id: '1', path, size: 10, sha1 }], empty_dirs: [],
  });
  const sealManifest = (m, rev) => g.seal('manifest', keys.enc, m, g.manifestAad(GID, PID, MID, rev));
  const post = (rev, sealed) => st.normalizePost(rawPost({ revision: rev, encrypted_card: sealed }));
  const c1 = await sealCard(card({ title: 'r1' }), 1);
  const m1 = await sealManifest(manifest('a.mkv', 'a'.repeat(40)), 1);
  const m2 = await sealManifest(manifest('b.mkv', 'b'.repeat(40)), 1);

  // Both manifests are valid on their own and match the card.
  let r = await st.resolvePostDetail(seen, keys, GID, post(1, c1), m1);
  assert.equal(r.manifest.items[0].path, 'a.mkv');
  const mark = seen.posts.get(PID);
  assert.equal(mark.m, await st.sealedDigest(m1));
  assert.equal(mark.d, await st.sealedDigest(c1));
  await assert.rejects(st.resolvePostDetail(seen, keys, GID, post(1, c1), m2), code('rollback'));
  assert.equal(seen.posts.get(PID).m, await st.sealedDigest(m1), 'a refused manifest never overwrites the mark');

  // The manifest digest survives a reload, and the list view keeps it.
  assert.equal(seen.save(), true);
  seen = new st.SeenStore(storage, GID);
  assert.equal((await st.resolveCard(seen, keys, GID, post(1, c1))).state, 'ok');
  assert.equal(seen.posts.get(PID).m, await st.sealedDigest(m1), 'resolveCard keeps the manifest digest');
  await assert.rejects(st.resolvePostDetail(seen, keys, GID, post(1, c1), m2), code('rollback'));
  r = await st.resolvePostDetail(seen, keys, GID, post(1, c1), m1);
  assert.equal(r.manifest.items[0].path, 'a.mkv', 'the verified manifest still opens');

  // A higher revision starts without the old manifest digest.
  const c2 = await sealCard(card({ title: 'r2' }), 2);
  const m3 = await sealManifest(manifest('b.mkv', 'b'.repeat(40)), 2);
  const m4 = await sealManifest(manifest('c.mkv', 'c'.repeat(40)), 2);
  assert.equal((await st.resolveCard(seen, keys, GID, post(2, c2))).state, 'ok');
  assert.equal(seen.posts.get(PID).m, '', 'the r1 manifest digest is cleared at r2');
  r = await st.resolvePostDetail(seen, keys, GID, post(2, c2), m3);
  assert.equal(r.manifest.items[0].path, 'b.mkv');
  await assert.rejects(st.resolvePostDetail(seen, keys, GID, post(2, c2), m4), code('rollback'));

  // Marks stored before the manifest digest existed (5 fields) still load.
  const legacy = new st.MemoryStorage();
  legacy.setItem(st.SEEN_PREFIX + GID, JSON.stringify({ v: 1, pv: 0, profile: '', posts: [[PID, 1, MID, '', await st.sealedDigest(c1)]] }));
  const old = new st.SeenStore(legacy, GID);
  assert.equal(old.postRevision(PID), 1);
  assert.equal(old.posts.get(PID).m, '');
  r = await st.resolvePostDetail(old, keys, GID, post(1, c1), m2);
  assert.equal(r.manifest.items[0].path, 'b.mkv');
  assert.equal(old.posts.get(PID).m, await st.sealedDigest(m2));
});

// 2.7 re-review ③: two opens of the same post at the same revision can both
// pass the pre-decrypt checks. Whichever finishes second must be refused with
// 'rollback' after its decrypts — it must never return its conflicting
// manifest / card. `instrument` logs the pre-checks and acceptPost results so
// the test proves both opens really passed the pre-checks before either one
// was accepted (i.e. the race is exercised, not avoided).
function instrument(seen) {
  const log = [];
  const same = seen.postSameCheck.bind(seen);
  seen.postSameCheck = (...a) => { const r = same(...a); log.push(`check:${r}`); return r; };
  const accept = seen.acceptPost.bind(seen);
  seen.acceptPost = (...a) => { const r = accept(...a); log.push(`accept:${r}`); return r; };
  return log;
}

test('concurrent resolvePostDetail at one revision: the later conflicting manifest is refused', async () => {
  const keys = await g.derivePostKeys(await g.deriveGroupKeys(KEY_RAW), GID, PID);
  const seen = new st.SeenStore(new st.MemoryStorage(), GID);
  const manifest = (path, sha1) => ({
    v: 1, title: 't', created_at: 1, items: [{ id: '1', path, size: 10, sha1 }], empty_dirs: [],
  });
  const sealManifest = (m) => g.seal('manifest', keys.enc, m, g.manifestAad(GID, PID, MID, 1));
  // Same card ciphertext; two valid manifests with different content but the
  // same file count and total size, so cardMatchesManifest accepts both.
  const c1 = await g.seal('card', keys.enc, card({ title: 'r1' }), g.cardAad(GID, PID, MID, 1));
  const mf = { a: await sealManifest(manifest('a.mkv', 'a'.repeat(40))), b: await sealManifest(manifest('b.mkv', 'b'.repeat(40))) };
  const post = st.normalizePost(rawPost({ revision: 1, encrypted_card: c1 }));
  const log = instrument(seen);

  const done = [];
  const open = (name) => st.resolvePostDetail(seen, keys, GID, post, mf[name]).then(
    (r) => { done.push(name); return r; },
    (e) => { done.push(name); throw e; });
  const [ra, rb] = await Promise.allSettled([open('a'), open('b')]);
  const res = { a: ra, b: rb };
  const [first, second] = done;

  assert.deepEqual(log, ['check:ok', 'check:ok', 'check:ok', 'accept:true', 'check:conflict'],
    'both opens passed the pre-decrypt check; the later one is caught by the re-check');
  assert.equal(res[first].status, 'fulfilled');
  assert.equal(res[first].value.manifest.items[0].path, `${first}.mkv`);
  assert.equal(res[second].status, 'rejected', 'the later conflicting manifest is never returned');
  assert.ok(code('rollback')(res[second].reason), `got ${res[second].reason}`);
  assert.equal(seen.posts.get(PID).m, await st.sealedDigest(mf[first]), 'the mark keeps the first verified manifest');
  // Afterwards the winner still opens and the loser stays refused.
  assert.equal((await st.resolvePostDetail(seen, keys, GID, post, mf[first])).manifest.items[0].path, `${first}.mkv`);
  await assert.rejects(st.resolvePostDetail(seen, keys, GID, post, mf[second]), code('rollback'));
});

test('concurrent resolveCard at one revision: the later conflicting card falls back to the verified cache', async () => {
  const keys = await g.derivePostKeys(await g.deriveGroupKeys(KEY_RAW), GID, PID);
  const seen = new st.SeenStore(new st.MemoryStorage(), GID);
  const aad = g.cardAad(GID, PID, MID, 1);
  const sealed = { A: await g.seal('card', keys.enc, card({ title: 'A' }), aad), B: await g.seal('card', keys.enc, card({ title: 'B' }), aad) };
  const log = instrument(seen);

  const done = [];
  const open = (name) => st.resolveCard(seen, keys, GID, st.normalizePost(rawPost({ revision: 1, encrypted_card: sealed[name] })))
    .then((r) => { done.push(name); return r; });
  const [ra, rb] = await Promise.all([open('A'), open('B')]);
  const res = { A: ra, B: rb };
  const [first, second] = done;

  assert.deepEqual(log, ['check:ok', 'check:ok', 'accept:true', 'accept:false'],
    'both opens passed the pre-decrypt check; the later one is refused by acceptPost');
  assert.equal(res[first].state, 'ok');
  assert.equal(res[first].card.title, first);
  assert.equal(res[second].state, 'rollback', 'the later conflicting card is never returned as ok');
  assert.ok(code('rollback')(res[second].error));
  assert.equal(res[second].card.title, first, 'falls back to the verified cache, not the conflicting card');
  assert.equal(seen.posts.get(PID).d, await st.sealedDigest(sealed[first]));
});

// 2.18: the web page follows GET …/members page by page (after_created_at +
// after_member_id) until has_more is false, de-duplicates by member_id, and
// refuses a cursor that does not advance or an unbounded number of pages.
function pagedApi(pages) {
  const api = Object.create(GroupApi.prototype);
  api.paths = [];
  api.request = async (method, path) => {
    assert.equal(method, 'GET');
    api.paths.push(path);
    const p = typeof pages === 'function' ? pages(api.paths.length - 1) : pages[api.paths.length - 1];
    if (!p) throw new Error('unexpected extra page request');
    return p;
  };
  return api;
}
const mem = (id) => ({ member_id: id });
const cur = (at, id) => ({ after_created_at: at, after_member_id: id });
const badResp = (e) => e && e.code === 'bad_response';

test('listAllMembers follows every page and de-duplicates', async () => {
  const api = pagedApi([
    { members: [mem('MemberAaaa01'), mem('MemberAaaa02')], has_more: true, next_cursor: cur(10, 'MemberAaaa02') },
    { members: [mem('MemberAaaa02'), mem('MemberAaaa03')], has_more: true, next_cursor: cur(20, 'MemberAaaa03') },
    { members: [mem('MemberPend04')], has_more: false },
  ]);
  const all = await api.listAllMembers(GID, SECRET);
  assert.deepEqual(all.map((m) => m.member_id), ['MemberAaaa01', 'MemberAaaa02', 'MemberAaaa03', 'MemberPend04']);
  assert.equal(api.paths.length, 3);
  assert.equal(api.paths[0], `/v1/groups/${GID}/members`);
  assert.equal(api.paths[1], `/v1/groups/${GID}/members?after_created_at=10&after_member_id=MemberAaaa02`);
  assert.equal(api.paths[2], `/v1/groups/${GID}/members?after_created_at=20&after_member_id=MemberAaaa03`);

  // A Relay without paging (no has_more) is one complete page.
  const legacy = pagedApi([{ members: [mem('MemberAaaa01')] }]);
  assert.deepEqual((await legacy.listAllMembers(GID, SECRET)).map((m) => m.member_id), ['MemberAaaa01']);
  assert.equal(legacy.paths.length, 1);
});

test('listAllMembers refuses a stalled cursor, too many pages and bad cursors', async () => {
  // The same cursor twice: the Relay is not advancing.
  const stalled = pagedApi(() => ({ members: [mem('MemberAaaa01')], has_more: true, next_cursor: cur(10, 'MemberAaaa01') }));
  await assert.rejects(stalled.listAllMembers(GID, SECRET), badResp);
  assert.equal(stalled.paths.length, 2);
  // A cursor going backwards.
  const back = pagedApi([
    { members: [], has_more: true, next_cursor: cur(10, 'MemberBbbb01') },
    { members: [], has_more: true, next_cursor: cur(10, 'MemberAaaa01') },
  ]);
  await assert.rejects(back.listAllMembers(GID, SECRET), badResp);
  // Always advancing, but never ending: bounded by maxPages.
  const endless = pagedApi((i) => ({ members: [mem(`MemberEnd${String(i).padStart(3, '0')}`)], has_more: true,
    next_cursor: cur(i + 1, 'MemberAaaa01') }));
  await assert.rejects(endless.listAllMembers(GID, SECRET, 5), badResp);
  assert.equal(endless.paths.length, 5);
  // has_more without a (well-formed) next_cursor, or a non-boolean has_more.
  for (const page of [
    { members: [], has_more: true },
    { members: [], has_more: true, next_cursor: cur(-1, 'MemberAaaa01') },
    { members: [], has_more: true, next_cursor: cur(1.5, 'MemberAaaa01') },
    { members: [], has_more: true, next_cursor: cur(1, 'bad id') },
    { members: [], has_more: 'yes' },
    { members: 'x', has_more: false },
  ]) {
    await assert.rejects(pagedApi([page]).listAllMembers(GID, SECRET), badResp, JSON.stringify(page));
  }
});
