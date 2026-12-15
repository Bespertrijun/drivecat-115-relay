// DOM rendering helpers for the group page (group_app.mjs). Every decrypted
// string — group profile, nicknames, join notes, post cards — is untrusted:
// it only ever enters the page through textContent or attribute values set
// from code (el() in tree_view.mjs), never as markup. No innerHTML anywhere.
// Bidi isolation of these strings is done in group.css.
import * as dc from './dc115.mjs';
import * as g from './dc115g.mjs';
import { el } from './tree_view.mjs';

// ---------- formatting ----------

/** Unix seconds → local date/time, '—' for 0 / missing. */
export function fmtTime(sec) {
  if (!Number.isSafeInteger(sec) || sec <= 0) return '—';
  return new Date(sec * 1000).toLocaleString('zh-CN', { hour12: false });
}

/** At most `n` code points of `text`, with an ellipsis when cut. */
export function clip(text, n) {
  const cps = [...String(text ?? '')];
  return cps.length > n ? `${cps.slice(0, n).join('')}…` : cps.join('');
}

/** First 8 characters of an id (for display only). */
export function shortId(id) {
  return String(id ?? '').slice(0, 8);
}

/** Nickname of `mid` from the Map mid → nickname, or a neutral fallback. */
export function nickLabel(nicks, mid) {
  const n = nicks && nicks.get(mid);
  return n || `成员 ${shortId(mid)}`;
}

export const ROLE_TEXT = Object.freeze({ owner: '群主', member: '成员' });
export const CLIENT_TEXT = Object.freeze({ plugin: 'DriveCat 插件', web: '网页' });
export const STATUS_TEXT = Object.freeze({
  active: '正常', pending: '待审批', kicked: '已被移出', left: '已退出', rejected: '已被拒绝',
});

function label(map, key) {
  return Object.prototype.hasOwnProperty.call(map, key) ? map[key] : String(key ?? '');
}

export function roleText(role) {
  return label(ROLE_TEXT, role);
}

export function clientText(type) {
  return label(CLIENT_TEXT, type);
}

export function statusText(status) {
  return label(STATUS_TEXT, status);
}

/** Explanation for a card / profile that could not be shown as sent by the Relay. */
export function stateNote(state, hasCache) {
  if (state === 'rollback') {
    return hasCache
      ? 'Relay 返回了比本机见过的更旧的版本（可能遭到回滚），这里显示的是本机缓存的较新版本。'
      : 'Relay 返回了比本机见过的更旧的版本（可能遭到回滚），已拒绝显示。';
  }
  if (state === 'error') {
    return hasCache
      ? '解密或校验失败（内容被篡改或密钥不对），这里显示的是本机缓存的上一版本。'
      : '解密或校验失败（内容被篡改或密钥不对），无法显示。';
  }
  return '';
}

// ---------- generic helpers ----------

/** Set the text of an element by id-less reference; hides it when empty if `hideEmpty`. */
export function setText(node, text, hideEmpty = false) {
  node.textContent = text == null ? '' : String(text);
  if (hideEmpty) node.hidden = node.textContent === '';
}

/** Remove all children. */
export function clear(node) {
  node.replaceChildren();
}

/**
 * Fill a <select> with [value, label] options after an "all" option. Keeps
 * `current` selected when it is still offered, otherwise selects "all".
 * Returns the selected value.
 */
export function renderOptions(select, options, current, allLabel) {
  const opts = [el('option', null, allLabel)];
  opts[0].value = '';
  let found = false;
  for (const [value, text] of options) {
    const o = el('option', null, text);
    o.value = value;
    if (value === current) found = true;
    opts.push(o);
  }
  select.replaceChildren(...opts);
  select.value = found ? current : '';
  return select.value;
}

/** A checkbox row for the confirm dialog: returns {row, input}. */
export function checkOption(text, checked = false) {
  const row = el('label', 'check');
  const input = el('input');
  input.type = 'checkbox';
  input.checked = checked;
  row.append(input, document.createTextNode(` ${text}`));
  return { row, input };
}

/** Plain left-click without modifiers (other clicks keep the browser default, e.g. open in new tab). */
function plainClick(e) {
  return e.button === 0 && !e.metaKey && !e.ctrlKey && !e.shiftKey && !e.altKey;
}

// ---------- posts ----------

/**
 * One row of the post list. `view` is {post, card, state} (group_state
 * normalizePost() + resolveCard() result); `card` may be null. `onOpen(pid)`
 * is called on a plain click; the link itself (/g/{gid}?p={pid}) carries no
 * key material.
 */
export function renderPostItem(gid, view, online, nicks, onOpen) {
  const { post, card, state } = view;
  const li = el('li', 'post');
  const a = el('a', 'post-link');
  a.href = g.groupPath(gid, post.post_id);
  a.addEventListener('click', (e) => {
    if (!plainClick(e)) return;
    e.preventDefault();
    onOpen(post.post_id);
  });

  const head = el('div', 'post-head');
  head.append(el('span', 'post-seq mono', `#${post.seq}`));
  head.append(el('span', 'post-title', card ? card.title : '（无法显示的帖子）'));
  const seeders = (online && online.get(post.post_id)) || 0;
  head.append(el('span', seeders > 0 ? 'badge ok' : 'badge', seeders > 0 ? `${seeders} 人在线保种` : '无人在线'));
  a.append(head);

  if (card && card.description) a.append(el('p', 'post-desc', clip(card.description, 160)));
  if (card && card.tags.length) a.append(renderChips(card.tags));

  const meta = el('div', 'post-meta');
  meta.append(el('span', 'who', nickLabel(nicks, post.author_member_id)));
  if (card) {
    meta.append(el('span', null, `${card.file_count} 个文件`));
    meta.append(el('span', null, dc.formatSize(card.total_size)));
    if (card.is_series) meta.append(el('span', null, '连载'));
  }
  meta.append(el('span', null, `更新于 ${fmtTime(post.updated_at)}`));
  if (post.invalid_reports > 0) {
    meta.append(el('span', 'warn', `${post.invalid_reports} 人反馈失效${post.my_report ? '（含你）' : ''}`));
  }
  a.append(meta);

  const note = stateNote(state, !!card);
  if (note) a.append(el('p', 'hint warn', note));
  li.append(a);
  return li;
}

/** Render the (already filtered and sorted) post views into `ul`. */
export function renderPostList(ul, gid, views, online, nicks, onOpen) {
  ul.replaceChildren(...views.map((v) => renderPostItem(gid, v, online, nicks, onOpen)));
}

/** Tag chips (text only). */
export function renderChips(tags) {
  const box = el('div', 'chips');
  for (const t of tags) box.append(el('span', 'chip', t));
  return box;
}

// ---------- members ----------

/**
 * One member row. `m` is a normalizeMember() value, `profile` its decrypted
 * member profile ({nickname, join_note}) or null. `actions` (owner view of
 * pending members): {onApprove(mid), onReject(mid)}.
 */
export function renderMemberItem(m, profile, { meId, actions } = {}) {
  const li = el('li', 'member');
  const head = el('div', 'member-head');
  head.append(el('span', 'nick', profile ? profile.nickname : `成员 ${shortId(m.member_id)}`));
  if (m.member_id === meId) head.append(el('span', 'badge', '我'));
  head.append(el('span', m.role === 'owner' ? 'badge ok' : 'badge', roleText(m.role)));
  head.append(el('span', 'badge', clientText(m.client_type)));
  if (m.status !== 'active') head.append(el('span', 'badge warn', statusText(m.status)));
  if (m.status === 'active' && m.client_type === 'plugin') {
    head.append(el('span', m.online ? 'badge ok' : 'badge', m.online ? '在线' : '离线'));
  }
  li.append(head);

  const meta = el('div', 'member-meta');
  meta.append(el('span', 'mono', shortId(m.member_id)));
  if (m.status === 'pending') meta.append(el('span', null, `申请于 ${fmtTime(m.created_at)}`));
  else meta.append(el('span', null, `入群于 ${fmtTime(m.approved_at || m.created_at)}`));
  if (m.last_seen_at) meta.append(el('span', null, `最近在线 ${fmtTime(m.last_seen_at)}`));
  li.append(meta);

  if (!profile) li.append(el('p', 'hint warn', '成员资料无法解密或校验失败。'));
  else if (m.status === 'pending' && profile.join_note) li.append(el('p', 'note prewrap', profile.join_note));

  if (actions && m.status === 'pending' && actions.onApprove && actions.onReject) {
    const row = el('div', 'actions');
    const ok = el('button', 'primary', '通过');
    ok.type = 'button';
    ok.addEventListener('click', () => actions.onApprove(m.member_id));
    const no = el('button', 'danger', '拒绝');
    no.type = 'button';
    no.addEventListener('click', () => actions.onReject(m.member_id));
    row.append(ok, no);
    li.append(row);
  }
  // 2.19: owner view of active members — kick anyone but the owner / self.
  if (actions && actions.onKick && m.status === 'active' && m.role !== 'owner' && m.member_id !== meId) {
    const row = el('div', 'actions');
    const kick = el('button', 'danger', '移出');
    kick.type = 'button';
    kick.addEventListener('click', () => actions.onKick(m.member_id));
    row.append(kick);
    li.append(row);
  }
  return li;
}

/** Owner first, then by approval time; `profiles` is Map mid → profile | null. */
export function renderMemberList(ul, members, profiles, opts) {
  const sorted = [...members].sort((a, b) => (a.role === 'owner' ? -1 : 0) - (b.role === 'owner' ? -1 : 0)
    || (a.approved_at || a.created_at) - (b.approved_at || b.created_at)
    || (a.member_id < b.member_id ? -1 : 1));
  ul.replaceChildren(...sorted.map((m) => renderMemberItem(m, profiles.get(m.member_id) || null, opts)));
}

// ---------- locally stored groups ----------

/**
 * Links to the groups this browser holds credentials for (group names are
 * encrypted, so only ids are listed). The links carry no key material.
 */
export function renderLocalGroups(ul, creds, currentGid) {
  const items = creds.map((c) => {
    const li = el('li');
    const a = el('a', 'mono', c.group_id);
    a.href = g.groupPath(c.group_id);
    li.append(a);
    const bits = [roleText(c.role)];
    if (c.status !== 'active') bits.push(statusText(c.status));
    if (c.group_id === currentGid) bits.push('当前');
    li.append(el('span', 'hint', ` （${bits.join(' · ')}）`));
    return li;
  });
  if (!items.length) items.push(el('li', 'hint', '本浏览器还没有保存任何群组凭证。'));
  ul.replaceChildren(...items);
  return creds.length;
}

// ---------- post detail ----------

/**
 * Fill the detail view. `ids` maps the fixed element ids of group.html to
 * nodes (looked up by the controller). Only text is written.
 */
export function renderPostDetail(ids, { post, card, seeders, authorName }) {
  setText(ids.title, card.title);
  setText(ids.online, seeders > 0 ? `${seeders} 人在线保种` : '无人在线');
  ids.online.className = seeders > 0 ? 'badge ok' : 'badge';
  ids.tags.replaceChildren(...card.tags.map((t) => el('span', 'chip', t)));
  setText(ids.desc, card.description, true);
  setText(ids.change, card.change_summary ? `本次更新：${card.change_summary}` : '', true);
  setText(ids.seq, `#${post.seq}`);
  setText(ids.author, authorName);
  setText(ids.files, `${card.file_count} 个`);
  setText(ids.size, dc.formatSize(card.total_size));
  setText(ids.rev, `r${post.revision}${card.is_series ? ' · 连载' : ''}`);
  setText(ids.updated, fmtTime(post.updated_at));
  setText(ids.reports, post.invalid_reports > 0
    ? `${post.invalid_reports} 人${post.my_report ? '（含你）' : ''}`
    : '无');
  ids.offlineHint.hidden = seeders > 0;
}
