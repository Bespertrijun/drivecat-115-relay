// Members / "me" / backup panels and the confirm dialog of the group page.
// Created by group_app.mjs with its `ctx` (state, api, storage, helpers):
//   createPanels(ctx) → { bind(), confirm(opts), renderMembers(), renderMe() }.
//
// Decrypted nicknames and join notes are rendered by group_view.mjs with
// textContent only. Backup passwords never leave this module: they are read
// from the inputs, used for PBKDF2 locally and the inputs are cleared.
import * as g from './dc115g.mjs';
import * as st from './group_state.mjs';
import { ApiError } from './group_api.mjs';
import * as view from './group_view.mjs';

const MIN_BACKUP_PASSWORD = 8;
const MAX_IMPORT_BYTES = 4 << 20;
const EXPORT_URL_TTL_MS = 10 * 60 * 1000;

export function createPanels(ctx) {
  const { $, api, state, storage, notify, errText, isTerminal, fieldError } = ctx;

  // ---------- confirm dialog ----------

  let resolveDialog = null;
  let dialogInputs = [];

  function finishDialog(ok) {
    const resolve = resolveDialog;
    if (!resolve) return;
    resolveDialog = null;
    const out = {};
    for (const { key, input } of dialogInputs) out[key] = input.checked;
    dialogInputs = [];
    const dlg = $('confirm-dialog');
    if (dlg.open) dlg.close();
    $('cd-options').replaceChildren();
    resolve(ok ? out : null);
  }

  /**
   * Ask the user. `options`: [{key, text, checked}] rendered as checkboxes.
   * Resolves to null (cancelled) or {key: checked} ({} without options).
   */
  function confirm({ title, text = '', okText = '确定', options = [] }) {
    finishDialog(false); // only one question at a time
    const dlg = $('confirm-dialog');
    if (typeof dlg.showModal !== 'function') {
      // Very old browsers: plain confirm(), options keep their defaults.
      const ok = window.confirm(`${title}\n\n${text}`);
      if (!ok) return Promise.resolve(null);
      const out = {};
      for (const o of options) out[o.key] = o.checked === true;
      return Promise.resolve(out);
    }
    $('cd-title').textContent = title;
    $('cd-text').textContent = text;
    $('cd-ok').textContent = okText;
    dialogInputs = options.map((o) => ({ key: o.key, ...view.checkOption(o.text, o.checked === true) }));
    $('cd-options').replaceChildren(...dialogInputs.map((o) => o.row));
    return new Promise((resolve) => {
      resolveDialog = resolve;
      dlg.showModal();
      $('cd-cancel').focus();
    });
  }

  // ---------- error handling shared by the actions ----------

  /** Handle an action error: terminal codes end the session, others are shown. */
  function actionFailed(e, fieldId) {
    if (isTerminal(e)) {
      ctx.showEnded(e.code);
      return;
    }
    if (fieldId) fieldError(fieldId, errText(e));
    else notify(errText(e), true);
  }

  // ---------- members ----------

  const busyMembers = new Set();

  async function memberAction(mid, approve) {
    if (busyMembers.has(mid) || !state.cred) return;
    const nick = view.nickLabel(state.nicks, mid);
    if (!approve) {
      const ok = await confirm({
        title: '拒绝入群申请', text: `拒绝「${view.clip(nick, 32)}」的入群申请？对方需要新的邀请链接才能再次申请。`, okText: '拒绝',
      });
      if (!ok) return;
    }
    busyMembers.add(mid);
    try {
      if (approve) await api.approve(state.gid, state.cred.member_secret, mid);
      else await api.reject(state.gid, state.cred.member_secret, mid);
      notify(approve ? `已通过「${view.clip(nick, 32)}」的入群申请。` : '已拒绝该入群申请。');
    } catch (e) {
      if (e instanceof ApiError && e.code === 'not_pending') notify('该申请已被处理过了。');
      else actionFailed(e);
    } finally {
      busyMembers.delete(mid);
      ctx.refreshNow();
    }
  }

  // 2.19: the owner kicks an active member. The Relay commits the kick, the
  // optional invite revocation and the optional post deletion in ONE
  // transaction, so an error here means nothing was changed.
  async function kickAction(mid) {
    if (busyMembers.has(mid) || !state.cred || state.cred.role !== 'owner' || mid === state.cred.member_id) return;
    const nick = view.nickLabel(state.nicks, mid);
    const choice = await confirm({
      title: '移出成员',
      text: `把「${view.clip(nick, 32)}」移出群组？对方将立即失去访问权限并停止保种。`,
      okText: '移出',
      options: [
        { key: 'revokeInvite', text: '同时作废其入群所用的邀请码', checked: true },
        { key: 'deletePosts', text: '同时删除其发布的全部帖子（不可恢复）', checked: false },
      ],
    });
    if (!choice) return;
    busyMembers.add(mid);
    try {
      await api.kick(state.gid, state.cred.member_secret, mid, {
        revokeInvite: choice.revokeInvite === true, deletePosts: choice.deletePosts === true,
      });
      notify(`已将「${view.clip(nick, 32)}」移出群组。`);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'member_not_found') notify('该成员已不在群组中。');
      else if (e instanceof ApiError && e.code === 'invalid_target') notify('不能移出该成员（群主或本人）。', true);
      else actionFailed(e);
    } finally {
      busyMembers.delete(mid);
      ctx.refreshNow();
    }
  }

  function renderMembers() {
    if (!state.cred) return;
    const isOwner = state.cred.role === 'owner';
    const active = state.members.filter((m) => m.status === 'active');
    const pending = isOwner ? state.members.filter((m) => m.status === 'pending') : [];
    const opts = { meId: state.cred.member_id };
    $('pending-section').hidden = pending.length === 0;
    $('pending-count').textContent = String(pending.length);
    view.renderMemberList($('pending-list'), pending, state.memberProfiles, {
      ...opts,
      actions: { onApprove: (mid) => memberAction(mid, true), onReject: (mid) => memberAction(mid, false) },
    });
    view.renderMemberList($('member-list'), active, state.memberProfiles,
      isOwner ? { ...opts, actions: { onKick: (mid) => kickAction(mid) } } : opts);
    $('members-total').textContent = `共 ${active.length} 人`;
  }

  // ---------- me ----------

  function myProfile() {
    return (state.me && state.memberProfiles.get(state.me.member_id)) || null;
  }

  function renderMe() {
    if (!state.cred) return;
    const me = state.me;
    const p = myProfile();
    $('me-nickname').textContent = p ? p.nickname : '（无法显示）';
    $('me-role').textContent = view.roleText(state.cred.role);
    $('me-client').textContent = me ? view.clientText(me.client_type) : '—';
    $('me-joined').textContent = view.fmtTime(me ? me.approved_at || me.created_at : state.cred.joined_at);
    $('me-id').textContent = state.cred.member_id;
    const isOwner = state.cred.role === 'owner';
    $('leave-btn').disabled = isOwner;
    $('leave-hint').textContent = isOwner
      ? '群主不能退群：请先在 DriveCat 插件中转让群主或解散群组。「清除本机凭证」只删除本浏览器中保存的数据。'
      : '「退出群组」会通知 Relay 并清除本机凭证；「清除本机凭证」只删除本浏览器中保存的数据，你仍是群成员，可用备份或邀请链接恢复。';
    view.renderLocalGroups($('local-groups'), st.listCreds(storage), state.gid);
  }

  async function onNick(e) {
    e.preventDefault();
    if (!state.cred || !state.groupKeys) return;
    const nick = st.cleanNickname($('nick-input').value);
    fieldError('nick-error', nick.error || '');
    if (nick.error) return;
    const old = myProfile();
    const btn = e.submitter || null;
    if (btn) btn.disabled = true;
    try {
      const mid = state.cred.member_id;
      // Keep the join note; the AAD binds the profile to this member id.
      const sealed = await g.sealMemberProfile(state.groupKeys, state.gid, mid,
        { v: 1, nickname: nick.value, join_note: old ? old.join_note : '' });
      await api.patchMe(state.gid, state.cred.member_secret, sealed);
      state.nicks.set(mid, nick.value);
      $('nick-input').value = '';
      notify('昵称已修改。');
      ctx.refreshNow();
    } catch (err) {
      actionFailed(err, 'nick-error');
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function onLeave() {
    if (!state.cred || state.cred.role === 'owner') return;
    const ok = await confirm({
      title: '退出群组',
      text: '退出后本浏览器的凭证会被清除，需要新的邀请链接才能重新加入。',
      okText: '退出群组',
      options: [{ key: 'deletePosts', text: '同时删除我发布的帖子', checked: false }],
    });
    if (!ok || !state.cred) return;
    try {
      await api.leave(state.gid, state.cred.member_secret, ok.deletePosts);
    } catch (e) {
      if (e instanceof ApiError && e.code === 'owner_cannot_leave') {
        notify('群主不能退群：请先在 DriveCat 插件中转让群主或解散群组。', true);
        return;
      }
      if (!isTerminal(e)) {
        notify(errText(e), true);
        return;
      }
      // Already gone on the Relay side: just clear locally below.
    }
    st.forgetCred(storage, state.gid); // anti-rollback marks stay for a later re-join
    notify('已退出群组，本机凭证已清除。');
    if (state.invite) ctx.showJoin();
    else ctx.showNoCred();
  }

  async function onForget() {
    if (!state.cred) return;
    const ok = await confirm({
      title: '清除本机凭证',
      text: '将删除本浏览器中保存的这个群组的成员凭证、群密钥和缓存。你在 Relay 上仍是群成员；没有备份或邀请链接时将无法再从本浏览器访问。',
      okText: '清除',
    });
    if (!ok) return;
    st.forgetGroup(storage, state.gid);
    notify('本机凭证已清除。');
    ctx.showNoCred();
  }

  // ---------- backups ----------

  let exportUrl = null;
  let exportTimer = null;

  function dropExportUrl() {
    clearTimeout(exportTimer);
    exportTimer = null;
    if (exportUrl) URL.revokeObjectURL(exportUrl);
    exportUrl = null;
    const a = $('export-link');
    a.removeAttribute('href');
    a.hidden = true;
  }

  /** Stored credentials plus the in-memory one (e.g. when saving it failed). */
  function credsForBackup() {
    const byGid = new Map(st.listCreds(storage).map((c) => [c.group_id, c]));
    if (state.cred) byGid.set(state.cred.group_id, state.cred);
    return [...byGid.values()].sort((a, b) => (a.group_id < b.group_id ? -1 : 1));
  }

  async function onExport(e) {
    e.preventDefault();
    const pwd = $('export-pwd').value;
    const pwd2 = $('export-pwd2').value;
    dropExportUrl();
    fieldError('export-error', '');
    if ([...pwd].length < MIN_BACKUP_PASSWORD) {
      fieldError('export-error', `口令至少需要 ${MIN_BACKUP_PASSWORD} 个字符。`);
      return;
    }
    if (pwd !== pwd2) {
      fieldError('export-error', '两次输入的口令不一致。');
      return;
    }
    const creds = credsForBackup();
    if (!creds.length) {
      fieldError('export-error', '本浏览器没有可导出的群组凭证。');
      return;
    }
    const btn = e.submitter || null;
    if (btn) btn.disabled = true;
    try {
      const now = Math.floor(Date.now() / 1000);
      const text = await g.sealBackup(st.backupPayload(state.relay, creds, now), pwd);
      $('export-pwd').value = '';
      $('export-pwd2').value = '';
      exportUrl = URL.createObjectURL(new Blob([text], { type: 'application/json' }));
      const a = $('export-link');
      a.href = exportUrl;
      a.download = `dc115g-backup-${new Date(now * 1000).toISOString().slice(0, 10)}.json`;
      a.hidden = false;
      exportTimer = setTimeout(dropExportUrl, EXPORT_URL_TTL_MS);
      notify(`已生成 ${creds.length} 个群组的加密备份，请点击「下载备份文件」保存。`);
    } catch (err) {
      fieldError('export-error', errText(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function readImportText() {
    const file = $('import-file').files && $('import-file').files[0];
    if (file) {
      if (file.size > MAX_IMPORT_BYTES) throw new Error('too_large');
      return file.text();
    }
    return $('import-text').value;
  }

  async function onImport(e) {
    e.preventDefault();
    fieldError('import-error', '');
    const pwd = $('import-pwd').value;
    if (!pwd) {
      fieldError('import-error', '请输入备份口令。');
      return;
    }
    let text;
    try {
      text = await readImportText();
    } catch {
      fieldError('import-error', '无法读取备份文件（文件过大或无法访问）。');
      return;
    }
    if (!String(text || '').trim()) {
      fieldError('import-error', '请选择备份文件或粘贴备份内容。');
      return;
    }
    const btn = e.submitter || null;
    if (btn) btn.disabled = true;
    try {
      const obj = await g.openBackup(text, pwd);
      const { creds, skipped } = st.readBackupPayload(obj, state.relay);
      let saved = 0;
      let current = null;
      for (const c of creds) {
        try {
          st.saveCred(storage, c);
          saved++;
        } catch {
          // storage full: the current group still works for this page view
        }
        if (c.group_id === state.gid) current = c;
      }
      $('import-form').reset();
      const extra = skipped ? `，${skipped} 条格式不正确已跳过` : '';
      const lost = creds.length - saved;
      notify(`已导入 ${saved} 个群组的凭证${extra}${lost ? `，${lost} 个无法写入本浏览器` : ''}。`, lost > 0);
      if (current) await ctx.startWithCred(current);
      else if (state.cred) renderMe();
      else ctx.showNoCred(); // refresh the list of other local groups
    } catch (err) {
      $('import-pwd').value = '';
      fieldError('import-error', errText(err));
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  // ---------- wiring ----------

  function bind() {
    $('cd-ok').addEventListener('click', () => finishDialog(true));
    $('cd-cancel').addEventListener('click', () => finishDialog(false));
    const dlg = $('confirm-dialog');
    dlg.addEventListener('cancel', (e) => {
      e.preventDefault();
      finishDialog(false);
    });
    dlg.addEventListener('close', () => finishDialog(false));
    $('nick-form').addEventListener('submit', onNick);
    $('leave-btn').addEventListener('click', onLeave);
    $('forget-btn').addEventListener('click', onForget);
    $('export-form').addEventListener('submit', onExport);
    $('import-form').addEventListener('submit', onImport);
    $('import-file').addEventListener('change', () => {
      if ($('import-file').files.length) $('import-text').value = '';
    });
    window.addEventListener('pagehide', dropExportUrl);
  }

  return { bind, confirm, renderMembers, renderMe };
}
