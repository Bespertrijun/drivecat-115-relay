// Group page controller (/g/{gid}, GROUPS_PROTOCOL.md). Protocol logic lives in
// dc115g.mjs / group_state.mjs, HTTP in group_api.mjs, rendering in
// group_view.mjs; the members / "me" / backup panels and the confirm dialog
// live in group_panels.mjs, which gets the `ctx` object below:
//   createPanels(ctx) → { bind(), confirm({title, text, okText, options}) →
//   Promise<null | {[key]: boolean}>, renderMembers(), renderMe() }.
//
// Security rules of this file:
//  - the invite fragment (#i=…&k=…) is read and erased from the address bar
//    before anything else runs (no request, no storage access before it);
//  - invite code and group key of an invite stay in memory only until the
//    join succeeds; member_secret only goes into the X-Member-Secret header;
//  - decrypted text is only ever written with textContent (no innerHTML);
//  - the hand-off link carries one post's keys and a short-lived token only.
import * as dc from './dc115.mjs';
import * as g from './dc115g.mjs';
import * as st from './group_state.mjs';
import { GroupApi, ApiError, errorMessage } from './group_api.mjs';
import * as view from './group_view.mjs';
import { mountVirtualTree } from './tree_view.mjs';
import { createPanels } from './group_panels.mjs';

// §2: erase the fragment first (group_early.js already ran synchronously in <head>;
// fall back to consumeFragment here if loaded standalone). If erasing fails the page stops.
let fragment = '';
let fragmentError = false;
const early = window.__dc115gEarly;
delete window.__dc115gEarly;
if (early && typeof early === 'object') {
  if (early.ok) fragment = String(early.fragment || '');
  else fragmentError = true;
}
if (!fragment && !fragmentError) {
  try {
    fragment = st.consumeFragment(window.location, window.history);
  } catch {
    fragmentError = true;
  }
}

const $ = (id) => document.getElementById(id);
const api = new GroupApi();
const MAX_POST_PAGES = 50;
const HANDOFF_MAX_MS = 30 * 60 * 1000;

const SECTIONS = ['join-card', 'pending-card', 'nocred-card', 'ended-card', 'group-card', 'tabs', 'posts-view',
  'post-detail', 'tree-card', 'members-view', 'me-view', 'import-card'];

const LINK_ERRORS = {
  not_a_group_link: '这不是群组链接（地址必须是 /g/群 ID）。',
  invalid_group_id: '链接中的群 ID 无效。',
  invalid_post_id: '链接中的帖子 ID 无效。',
  invalid_invite: '邀请链接不完整：缺少或损坏的邀请码。',
  invalid_key: '邀请链接不完整：缺少或损坏的群密钥。',
};

const ENDED = {
  group_dissolved: ['群组已解散', '群主已经解散了这个群组，内容无法再访问。'],
  group_not_found: ['群组不存在', '这个群组不存在，可能已被解散或被 Relay 清理。'],
  member_kicked: ['你已被移出群组', '群主已把你移出这个群组。'],
  member_left: ['你已退出群组', '你已经退出了这个群组。'],
  member_rejected: ['入群申请被拒绝', '群主拒绝了你的入群申请。'],
  invalid_member_secret: ['凭证已失效', '本浏览器保存的成员凭证不被 Relay 接受（可能来自另一个 Relay 或已被重置）。'],
};

function pickStorage() {
  try {
    const s = window.localStorage;
    if (s && st.storageWritable(s)) return { storage: s, persistent: true };
  } catch {
    // storage disabled
  }
  return { storage: new st.MemoryStorage(), persistent: false };
}

const { storage, persistent } = pickStorage();

const state = {
  relay: null, gid: '', route: null, invite: null, cred: null, groupKeys: null, seen: null,
  info: null, profile: null, profileState: 'ok',
  posts: new Map(), views: new Map(), postKeys: new Map(), online: new Map(), sinceVer: 0, dropped: 0, stalled: false,
  members: [], profileCache: new Map(), memberProfiles: new Map(), nicks: new Map(), me: null,
  tab: 'posts', detailPid: null, detail: null, detailSeq: 0, treeCtrl: null, handoffTimer: null,
  poller: null, pendingPoller: null, ended: false, busy: false, noticeTimer: null,
};

// ---------- small UI helpers ----------

function showOnly(ids) {
  const on = new Set(ids);
  for (const id of SECTIONS) $(id).hidden = !on.has(id);
}

function setStatus(text) {
  view.setText($('status'), text, true);
}

function fail(text) {
  stopAll();
  showOnly([]);
  setStatus('');
  view.setText($('error'), text, true);
}

function notify(text, isErr = false, ms = 6000) {
  const n = $('notice');
  n.className = isErr ? 'notice err' : 'notice';
  view.setText(n, text, true);
  clearTimeout(state.noticeTimer);
  state.noticeTimer = setTimeout(() => { n.hidden = true; }, ms);
}

function fieldError(id, text) {
  view.setText($(id), text, true);
}

function errText(e) {
  if (e instanceof ApiError || e instanceof dc.Dc115Error) return e.message;
  return '发生未知错误，请刷新后重试。';
}

function isTerminal(e) {
  return e instanceof ApiError && st.isTerminalError(e.code);
}

function secret() {
  return state.cred.member_secret;
}

function updateCred(patch) {
  state.cred = { ...state.cred, ...patch };
  try {
    st.saveCred(storage, state.cred);
  } catch {
    notify('无法更新本浏览器中保存的凭证。', true);
  }
}

function stopAll() {
  if (state.poller) state.poller.stop();
  if (state.pendingPoller) state.pendingPoller.stop();
  state.poller = null;
  state.pendingPoller = null;
  clearHandoff();
  if (state.treeCtrl) {
    state.treeCtrl.destroy();
    state.treeCtrl = null;
  }
  state.detailPid = null;
  state.detail = null;
  state.detailSeq++;
}

// ---------- entry screens ----------

function showJoin() {
  stopAll();
  showOnly(['join-card']);
  $('join-gid').textContent = state.gid;
  setStatus('');
}

function showNoCred() {
  stopAll();
  state.cred = null;
  showOnly(['nocred-card', 'import-card']);
  $('nocred-gid').textContent = state.gid;
  const others = st.listCreds(storage).filter((c) => c.group_id !== state.gid);
  $('nocred-groups-box').hidden = view.renderLocalGroups($('nocred-groups'), others, state.gid) === 0;
  setStatus('');
}

function showEnded(code) {
  stopAll();
  state.ended = true;
  const [title, text] = ENDED[code] || ['无法访问群组', errorMessage(code)];
  showOnly(['ended-card']);
  $('ended-title').textContent = title;
  $('ended-text').textContent = text;
  $('ended-rejoin').hidden = !state.invite || code === 'group_dissolved' || code === 'group_not_found';
  $('ended-forget').dataset.code = code;
  setStatus('');
}

function resetGroupData() {
  Object.assign(state, {
    info: null, profile: null, profileState: 'ok', posts: new Map(), views: new Map(), postKeys: new Map(),
    online: new Map(), sinceVer: 0, dropped: 0, stalled: false, members: [], profileCache: new Map(),
    memberProfiles: new Map(), nicks: new Map(), me: null, ended: false,
  });
}

async function startWithCred(cred) {
  stopAll();
  resetGroupData();
  state.cred = cred;
  state.groupKeys = await g.groupKeysFromB64u(cred.key_b64u);
  state.seen = new st.SeenStore(storage, state.gid);
  if (cred.status === 'pending') showPending();
  else enterGroup();
}

async function onJoin(e) {
  e.preventDefault();
  if (state.busy || !state.invite) return;
  const nick = st.cleanNickname($('join-nickname').value);
  const note = st.cleanJoinNote($('join-note').value);
  fieldError('join-error', nick.error || note.error || '');
  if (nick.error || note.error) return;
  state.busy = true;
  $('join-submit').disabled = true;
  setStatus('正在加入群组…');
  try {
    const keys = await g.groupKeysFromB64u(state.invite.key);
    let res = null;
    for (let i = 0; !res; i++) {
      const mid = g.randomAlnum(12); // §1: client-chosen, bound into the profile AAD
      const sealed = await g.sealMemberProfile(keys, state.gid, mid, { v: 1, nickname: nick.value, join_note: note.value });
      try {
        res = await api.join(state.gid, { inviteCode: state.invite.code, memberId: mid, encryptedMemberProfile: sealed });
      } catch (err) {
        if (!(err instanceof ApiError && err.code === 'already_exists') || i >= 2) throw err;
      }
    }
    const cred = st.normalizeCred({
      group_id: state.gid, member_id: res.member_id, member_secret: res.member_secret, key_b64u: state.invite.key,
      role: res.role, status: res.status, joined_at: Math.floor(Date.now() / 1000),
    }, state.gid);
    try {
      st.saveCred(storage, cred);
    } catch {
      notify('无法把凭证写入本浏览器：关闭本页后需要重新加入，请尽快在「我的」中导出加密备份。', true, 15000);
    }
    state.invite = null; // used: the invite code is no longer kept
    $('join-form').reset();
    await startWithCred(cred);
  } catch (err) {
    setStatus('');
    fieldError('join-error', errText(err));
  } finally {
    state.busy = false;
    $('join-submit').disabled = false;
  }
}

// ---------- pending approval ----------

function showPending() {
  showOnly(['pending-card']);
  setStatus('');
  state.pendingPoller = new st.Poller(checkPending, { baseMs: st.PENDING_POLL_MS });
  state.pendingPoller.start(0);
}

async function checkPending() {
  let me;
  try {
    me = st.normalizeMember(await api.getMe(state.gid, secret()));
  } catch (e) {
    if (isTerminal(e)) return showEnded(e.code);
    if (e instanceof ApiError && e.code === 'member_pending') return undefined;
    throw e;
  }
  if (!me || me.member_id !== state.cred.member_id) throw new ApiError('bad_response', errorMessage('bad_response'));
  if (me.status === 'pending') return undefined;
  if (me.status !== 'active') return showEnded(`member_${me.status}`);
  updateCred({ status: 'active', role: me.role });
  state.pendingPoller.stop();
  notify('群主已通过你的入群申请。');
  return enterGroup();
}

async function onWithdraw() {
  const ok = await panels.confirm({ title: '撤回入群申请', text: '撤回后需要重新打开邀请链接才能再次申请。', okText: '撤回申请' });
  if (!ok || !state.cred) return;
  try {
    await api.leave(state.gid, secret());
    notify('入群申请已撤回。');
  } catch (e) {
    if (!isTerminal(e) && !(e instanceof ApiError && e.code === 'member_pending')) {
      notify(errText(e), true);
      return;
    }
    notify('Relay 未确认撤回，申请可能仍显示给群主；本机凭证已清除。', true);
  }
  st.forgetCred(storage, state.gid);
  if (state.invite) showJoin();
  else showNoCred();
}

// ---------- group screen and polling ----------

function showGroupScreen() {
  const ids = ['group-card', 'tabs'];
  if (state.tab === 'posts') ids.push(...(state.detailPid ? ['post-detail'].concat(state.detail ? ['tree-card'] : []) : ['posts-view']));
  else if (state.tab === 'members') ids.push('members-view');
  else ids.push('me-view', 'import-card');
  showOnly(ids);
  for (const b of document.querySelectorAll('#tabs .tab')) b.classList.toggle('active', b.dataset.tab === state.tab);
}

function enterGroup() {
  state.ended = false;
  showGroupScreen();
  setStatus('正在加载群组…');
  state.poller = new st.Poller(refresh, { baseMs: st.POLL_MS });
  state.poller.start(0);
  const pid = state.route.post_id;
  state.route = { ...state.route, post_id: null };
  if (pid) openPost(pid, false);
}

async function refresh() {
  if (state.ended || !state.cred) return;
  $('sync-state').textContent = '同步中…';
  try {
    await loadGroupInfo();
    await loadMembers();
    await syncPosts();
  } catch (e) {
    if (isTerminal(e)) return showEnded(e.code);
    if (e instanceof ApiError && e.code === 'member_pending') {
      stopAll();
      updateCred({ status: 'pending' });
      return showPending();
    }
    $('sync-state').textContent = `同步失败：${errText(e)}（稍后自动重试）`;
    if (!state.info) setStatus(`加载失败：${errText(e)} 稍后自动重试。`);
    throw e; // Poller backs off
  }
  setStatus('');
  renderAll();
  $('sync-state').textContent = `已同步 ${new Date().toLocaleTimeString('zh-CN', { hour12: false })}`;
  return undefined;
}

async function loadGroupInfo() {
  const info = st.normalizeGroupInfo(await api.getGroup(state.gid, secret()));
  if (!info || info.group_id !== state.gid) throw new ApiError('bad_response', errorMessage('bad_response'));
  const r = await st.resolveProfile(state.seen, state.groupKeys, state.gid, info.profile_version, info.encrypted_profile);
  state.seen.save();
  state.info = info;
  state.profile = r.profile;
  state.profileState = r.state;
}

async function openMember(m) {
  const old = state.profileCache.get(m.member_id);
  if (old && old.sealed === m.encrypted_profile) return old.profile;
  try {
    return await g.openMemberProfile(state.groupKeys, state.gid, m.member_id, m.encrypted_profile);
  } catch {
    return null; // tampered or wrong key: shown as unreadable
  }
}

async function loadMembers() {
  // All pages (2.18): a big group's later members and pending applicants
  // must be visible for approval and kicking.
  const members = (await api.listAllMembers(state.gid, secret())).map(st.normalizeMember).filter(Boolean);
  let me = members.find((m) => m.member_id === state.cred.member_id) || null;
  if (!me) {
    me = st.normalizeMember(await api.getMe(state.gid, secret()));
    if (!me || me.member_id !== state.cred.member_id) throw new ApiError('bad_response', errorMessage('bad_response'));
  }
  const cache = new Map();
  for (const m of me === members.find((x) => x === me) ? members : [...members, me]) {
    cache.set(m.member_id, { sealed: m.encrypted_profile, profile: await openMember(m) });
  }
  state.profileCache = cache;
  state.members = members;
  state.me = me;
  state.memberProfiles = new Map([...cache].map(([mid, v]) => [mid, v.profile]));
  // Names of authors who left stay known for this page view.
  for (const [mid, v] of cache) if (v.profile) state.nicks.set(mid, v.profile.nickname);
  if (me.role !== state.cred.role) updateCred({ role: me.role });
}

async function postKeysFor(pid) {
  let k = state.postKeys.get(pid);
  if (!k) {
    k = await g.derivePostKeys(state.groupKeys, state.gid, pid);
    state.postKeys.set(pid, k);
  }
  return k;
}

// Sync posts (§9.5, 2.2): incremental from state.sinceVer, or a full
// snapshot followed page by page via next_cursor. The sync only counts as
// complete when a page says has_more: false; a stalled cursor, a second reset
// in a row or running out of MAX_POST_PAGES leaves state.stalled set, so an
// incomplete list is never presented as complete.
async function syncPosts() {
  let cursor = null;
  let afterReset = false;
  let complete = false;
  state.stalled = false;
  for (let i = 0; i < MAX_POST_PAGES; i++) {
    const since = state.sinceVer;
    const page = await api.listPosts(state.gid, secret(), since, undefined, cursor);
    const res = st.applyPostsPage(state.posts, since, page, { cursor, afterReset });
    state.sinceVer = res.sinceVer;
    state.online = res.online;
    state.dropped += res.dropped;
    if (res.reset) state.views.clear();
    for (const pid of res.deleted) {
      state.views.delete(pid);
      state.seen.postDeleted(pid);
    }
    for (const pid of res.changed) {
      const post = state.posts.get(pid);
      const r = await st.resolveCard(state.seen, await postKeysFor(pid), state.gid, post);
      state.views.set(pid, { post, card: r.card, state: r.state });
    }
    cursor = res.cursor;
    afterReset = res.reset;
    if (res.stalled) {
      state.stalled = true;
      break;
    }
    if (!res.hasMore) {
      complete = true;
      break;
    }
  }
  // Ran out of MAX_POST_PAGES (or stalled) with more to fetch: incomplete.
  if (!complete) state.stalled = true;
  state.seen.save();
}

function renderAll() {
  renderHeader();
  renderPosts();
  panels.renderMembers();
  panels.renderMe();
}

function renderHeader() {
  const { info, profile: p } = state;
  if (!info) return;
  $('group-name').textContent = p ? p.name : '（群资料无法显示）';
  view.setText($('group-desc'), p ? p.description : '', true);
  $('announcement-text').textContent = p ? p.announcement : '';
  $('announcement').hidden = !(p && p.announcement);
  $('my-role').textContent = view.roleText(state.cred.role);
  $('member-count').textContent = `${info.member_count} 人`;
  $('post-count').textContent = info.max_posts ? `${info.post_count} / ${info.max_posts}` : String(info.post_count);
  $('storage').textContent = info.max_storage_bytes
    ? `${dc.formatSize(info.used_storage_bytes)} / ${dc.formatSize(info.max_storage_bytes)}`
    : dc.formatSize(info.used_storage_bytes);
  $('group-id').textContent = state.gid;
  view.setText($('profile-warning'), view.stateNote(state.profileState, !!p), true);
  document.title = p ? `${view.clip(p.name, 40)} · DriveCat 秒传群组` : 'DriveCat 秒传群组';
  const pending = state.cred.role === 'owner' ? info.pending_count : 0;
  view.setText($('pending-badge'), pending > 0 ? String(pending) : '', true);
}

function renderPosts() {
  const views = [...state.views.values()];
  const filter = {
    q: $('f-q').value,
    tag: view.renderOptions($('f-tag'), st.collectTags(views).map(([t, n]) => [t, `${t}（${n}）`]), $('f-tag').value, '全部标签'),
    author: view.renderOptions($('f-author'),
      [...new Set(views.map((v) => v.post.author_member_id))].map((mid) => [mid, view.nickLabel(state.nicks, mid)]),
      $('f-author').value, '全部发布者'),
    onlineOnly: $('f-online').checked,
  };
  const list = st.filterPosts(views, filter, state.online, $('f-sort').value);
  view.renderPostList($('post-list'), state.gid, list, state.online, state.nicks, (pid) => openPost(pid, true));
  $('posts-summary').textContent = views.length ? `共 ${views.length} 个帖子，显示 ${list.length} 个。` : '';
  $('posts-empty').hidden = views.length > 0;
  const warn = [];
  if (state.dropped) warn.push(`Relay 返回了 ${state.dropped} 条格式不正确的帖子记录，已忽略。`);
  if (state.stalled) warn.push('Relay 的帖子分页没有前进，列表可能不完整。');
  view.setText($('posts-warning'), warn.join(' '), true);
}

// ---------- post detail and hand-off (§8) ----------

function detailIds() {
  const ids = { offlineHint: $('d-offline-hint') };
  for (const k of ['title', 'online', 'tags', 'desc', 'change', 'seq', 'author', 'files', 'size', 'rev', 'updated', 'reports']) {
    ids[k] = $(`d-${k}`);
  }
  return ids;
}

async function openPost(pid, push) {
  if (!g.isValidId(pid) || !state.cred || state.ended) return;
  if (push) window.history.pushState(null, '', g.groupPath(state.gid, pid));
  clearHandoff();
  state.tab = 'posts';
  state.detailPid = pid;
  state.detail = null;
  const seq = ++state.detailSeq;
  showGroupScreen();
  $('detail-body').hidden = true;
  $('detail-error').hidden = true;
  $('d-copy-box').hidden = true;
  $('d-copy-hint').hidden = true;
  view.setText($('detail-status'), '正在加载并解密帖子…', true);
  try {
    const raw = await api.getPost(state.gid, secret(), pid);
    const post = st.normalizePost(raw);
    if (!post || post.post_id !== pid) throw new ApiError('bad_response', errorMessage('bad_response'));
    const { card, manifest } = await st.resolvePostDetail(state.seen, await postKeysFor(pid), state.gid, post, raw.encrypted_manifest);
    state.seen.save();
    if (seq !== state.detailSeq) return;
    const seeders = Number.isSafeInteger(raw.online_seeders) && raw.online_seeders > 0 ? raw.online_seeders : 0;
    state.detail = { pid, post, card };
    if (state.views.has(pid)) state.views.set(pid, { post, card, state: 'ok' });
    view.renderPostDetail(detailIds(), { post, card, seeders, authorName: view.nickLabel(state.nicks, post.author_member_id) });
    $('d-report').textContent = post.my_report ? '撤回失效反馈' : '反馈失效';
    $('detail-body').hidden = false;
    $('tree-card').hidden = false;
    state.treeCtrl = mountVirtualTree($('tree'), dc.buildTree(manifest), manifest.items.length <= 300);
  } catch (e) {
    if (seq !== state.detailSeq) return;
    if (isTerminal(e)) {
      showEnded(e.code);
      return;
    }
    view.setText($('detail-error'), errText(e), true);
  } finally {
    if (seq === state.detailSeq) $('detail-status').hidden = true;
  }
}

function closeDetail(push) {
  if (push && state.detailPid) window.history.pushState(null, '', g.groupPath(state.gid));
  clearHandoff();
  if (state.treeCtrl) {
    state.treeCtrl.destroy();
    state.treeCtrl = null;
  }
  state.detailPid = null;
  state.detail = null;
  state.detailSeq++;
  if (state.cred && !state.ended && state.poller) showGroupScreen();
}

function clearHandoff() {
  clearTimeout(state.handoffTimer);
  state.handoffTimer = null;
  const a = $('handoff-link');
  if (a) a.removeAttribute('href');
  if ($('handoff-box')) $('handoff-box').hidden = true;
}

async function onHandoff() {
  const d = state.detail;
  if (!d) return;
  const btn = $('d-handoff');
  btn.disabled = true;
  clearHandoff();
  try {
    const { handoff_token: token, expire_at: exp } = await api.handoffToken(state.gid, secret(), d.pid);
    if (state.detail !== d) return;
    const keys = await postKeysFor(d.pid);
    // Only post_enc_key / post_mac_key of this post — never group_key or member_secret.
    const payload = g.encodeHandoff({ relay: state.relay, groupId: state.gid, postId: d.pid, token, encKey: keys.enc, macKey: keys.mac });
    $('handoff-link').href = g.handoffUrl(payload);
    $('handoff-host').textContent = new URL(state.relay).host;
    $('handoff-box').hidden = false;
    const ms = Math.min(HANDOFF_MAX_MS, Math.max(60 * 1000, exp * 1000 - Date.now()));
    state.handoffTimer = setTimeout(() => {
      clearHandoff();
      notify('交接链接已过期，如需继续请重新生成。');
    }, ms);
  } catch (e) {
    if (isTerminal(e)) showEnded(e.code);
    else notify(errText(e), true);
  } finally {
    btn.disabled = false;
  }
}

async function onReport() {
  const d = state.detail;
  if (!d) return;
  const btn = $('d-report');
  btn.disabled = true;
  try {
    await api.report(state.gid, secret(), d.pid, !d.post.my_report);
    notify(d.post.my_report ? '已撤回失效反馈。' : '已反馈失效，谢谢。');
    if (state.poller) state.poller.trigger();
    await openPost(d.pid, false);
  } catch (e) {
    if (isTerminal(e)) showEnded(e.code);
    else notify(errText(e), true);
  } finally {
    btn.disabled = false;
  }
}

async function onCopy() {
  const d = state.detail;
  if (!d) return;
  const link = window.location.origin + g.groupPath(state.gid, d.pid); // no key material
  try {
    await navigator.clipboard.writeText(link);
    notify('帖子链接已复制。');
  } catch {
    const box = $('d-copy-box');
    box.value = link;
    box.hidden = false;
    box.select();
    view.setText($('d-copy-hint'), '无法自动复制，请手动复制下面的链接。', true);
  }
}

// ---------- wiring and boot ----------

const ctx = {
  $, api, state, storage, persistent, notify, errText, isTerminal, fieldError, updateCred,
  showEnded, showNoCred, showJoin, startWithCred, stopAll,
  refreshNow: () => state.poller && state.poller.trigger(),
};
const panels = createPanels(ctx);

function bind() {
  $('join-form').addEventListener('submit', onJoin);
  $('pending-refresh').addEventListener('click', () => state.pendingPoller && state.pendingPoller.trigger());
  $('pending-withdraw').addEventListener('click', onWithdraw);
  $('ended-rejoin').addEventListener('click', () => {
    st.forgetCred(storage, state.gid);
    showJoin();
  });
  $('ended-forget').addEventListener('click', () => {
    const code = $('ended-forget').dataset.code;
    if (code === 'group_dissolved' || code === 'group_not_found') st.forgetGroup(storage, state.gid);
    else st.forgetCred(storage, state.gid); // keep anti-rollback marks for a later re-join
    notify('本机凭证已清除。');
    if (state.invite) showJoin();
    else showNoCred();
  });
  for (const b of document.querySelectorAll('#tabs .tab')) {
    b.addEventListener('click', () => {
      if (state.detailPid) closeDetail(true);
      state.tab = b.dataset.tab;
      showGroupScreen();
    });
  }
  $('refresh-btn').addEventListener('click', () => {
    if (state.poller) state.poller.trigger();
    if (state.detailPid) openPost(state.detailPid, false);
  });
  $('filter-form').addEventListener('submit', (e) => e.preventDefault());
  $('f-q').addEventListener('input', renderPosts);
  for (const id of ['f-tag', 'f-author', 'f-sort', 'f-online']) $(id).addEventListener('change', renderPosts);
  $('detail-back').addEventListener('click', () => closeDetail(true));
  $('d-handoff').addEventListener('click', onHandoff);
  $('d-report').addEventListener('click', onReport);
  $('d-copy').addEventListener('click', onCopy);
  const install = $('install-script');
  if (install) {
    install.href = dc.USERSCRIPT_INSTALL_URL;
    install.hidden = false;
    install.parentElement?.classList.add('has-install');
  }
  // Opening the link once is enough; the hand-off keys do not stay on the page.
  $('handoff-link').addEventListener('click', () => setTimeout(clearHandoff, 0));
  $('expand-all').addEventListener('click', () => { if (state.treeCtrl) state.treeCtrl.expandAll(); });
  $('collapse-all').addEventListener('click', () => { if (state.treeCtrl) state.treeCtrl.collapseAll(); });
  window.addEventListener('popstate', () => {
    if (!state.cred || state.ended || !state.poller) return;
    const r = st.parsePageRoute(window.location.pathname, window.location.search, '');
    if (!r.error && r.group_id === state.gid && r.post_id) openPost(r.post_id, false);
    else closeDetail(false);
  });
  panels.bind();
}

async function boot() {
  if (fragmentError) {
    fail('无法从地址栏清除邀请参数。为保护邀请码和群密钥，页面已停止，请换用较新的浏览器。');
    return;
  }
  state.relay = g.relayFromOrigin(window.location.origin);
  if (!state.relay) {
    fail('无法识别本 Relay 的地址。');
    return;
  }
  const route = st.parsePageRoute(window.location.pathname, window.location.search, fragment);
  fragment = ''; // what is needed lives in `route` / `state.invite` (memory only)
  if (route.error) {
    fail(LINK_ERRORS[route.error] || '无法识别的群组链接。');
    return;
  }
  state.gid = route.group_id;
  state.route = { kind: route.kind, group_id: route.group_id, post_id: route.post_id };
  if (route.kind === 'group_invite') state.invite = { code: route.invite_code, key: route.key_b64u };
  bind();
  if (!persistent) notify('本浏览器禁用了本地存储：凭证只保存在本页内存中，关闭页面后需要重新加入或导入备份。', true, 15000);
  const cred = st.loadCred(storage, state.gid);
  if (!cred) {
    if (state.invite) showJoin();
    else showNoCred();
    return;
  }
  if (state.invite && state.invite.key !== cred.key_b64u) {
    notify('本浏览器已保存该群组的另一份凭证，已忽略这个邀请链接；如需改用它，请先在「我的」中清除本机凭证。', true, 15000);
  } else if (state.invite) {
    notify('本浏览器已经加入了这个群组。');
  }
  await startWithCred(cred);
}

boot().catch((e) => fail(errText(e)));
