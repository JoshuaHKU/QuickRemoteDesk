// QRDesk web console (read views plus confirmed writes; since 1.0
// b31 also MAC registration, update push and release upload; since b44 the
// DDNS page and the console whitelist). No
// dependencies, no external resources. Every write goes to
// /admin/api/action with the session's CSRF header and the admin's password
// typed again in a dialog. Every value from the server goes into the page through
// textContent / attribute setters, never as HTML.
'use strict';

(function () {
  const page = document.body.dataset.page;
  const lang = (navigator.language || 'zh').toLowerCase().startsWith('zh') ? 'zh' : 'en';
  let T = {};
  let CSRF = '';
  // Alarm types the server never lets anyone mark handled (relay summary, console log).
  const UNHANDLEABLE = [2002, 2004];

  function t(k) {
    return Object.prototype.hasOwnProperty.call(T, k) ? T[k] : k;
  }

  function el(tag, cls, text) {
    const e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined && text !== null) e.textContent = String(text);
    return e;
  }

  function tag(text, kind) {
    return el('span', 'tag tag-' + kind, text);
  }

  function clear(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function showError(msg) {
    const e = document.getElementById('error');
    if (!e) return;
    e.textContent = msg || '';
    e.hidden = !msg;
  }

  function fmtTime(iso) {
    if (!iso) return '';
    const d = new Date(iso);
    if (isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(lang === 'zh' ? 'zh-CN' : 'en-GB', { hour12: false });
  }

  function fmtBytes(n) {
    if (typeof n !== 'number') return '';
    const u = ['B', 'KB', 'MB', 'GB'];
    let i = 0;
    while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
    return (i === 0 ? n : n.toFixed(1)) + ' ' + u[i];
  }

  function fmtDuration(secs) {
    if (typeof secs !== 'number') return '';
    const d = Math.floor(secs / 86400);
    const h = Math.floor((secs % 86400) / 3600);
    const m = Math.floor((secs % 3600) / 60);
    if (d > 0) return d + t('unit_day') + ' ' + h + t('unit_hour');
    if (h > 0) return h + t('unit_hour') + ' ' + m + t('unit_min');
    return m + t('unit_min');
  }

  // Bytes (Uint8Array) -> base64.
  function b64(bytes) {
    let bin = '';
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode.apply(null, bytes.subarray(i, i + 0x8000));
    }
    return btoa(bin);
  }

  // Alarm type -> name in the page language; the server's (Chinese) name otherwise.
  function alarmName(r) {
    const k = 'alarm_' + r.typ;
    return t(k) !== k ? t(k) : r.name;
  }

  function errText(code) {
    const k = 'err_' + code;
    return t(k) !== k ? t(k) : t('err_generic') + (code ? ' (' + code + ')' : '');
  }

  async function api(path, opts) {
    let r;
    try {
      r = await fetch(path, Object.assign({ credentials: 'same-origin', headers: { Accept: 'application/json' } }, opts || {}));
    } catch (e) {
      throw new Error(t('err_network'));
    }
    if (r.status === 401 && page !== 'login') {
      location.href = '/admin/login';
      throw new Error('');
    }
    let body = null;
    try { body = await r.json(); } catch (e) { body = null; }
    if (!r.ok) {
      const msg = errText(body && body.error ? body.error : String(r.status));
      throw new Error(body && body.detail ? msg + ': ' + body.detail : msg);
    }
    return body;
  }

  // cols: [{ k: i18n key, v: row => string | Node, cls?: 'num' | 'mono' }]
  function table(cols, rows) {
    const wrap = el('div', 'table-wrap');
    if (!rows || rows.length === 0) {
      wrap.appendChild(el('div', 'empty', t('none')));
      return wrap;
    }
    const tb = el('table');
    const thead = el('thead');
    const hr = el('tr');
    cols.forEach(c => hr.appendChild(el('th', null, t(c.k))));
    thead.appendChild(hr);
    tb.appendChild(thead);
    const body = el('tbody');
    rows.forEach(row => body.appendChild(tableRow(cols, row)));
    tb.appendChild(body);
    wrap.appendChild(tb);
    return wrap;
  }

  function tableRow(cols, row) {
    const tr = el('tr');
    cols.forEach(c => {
      const td = el('td', c.cls || null);
      const v = c.v(row);
      if (v instanceof Node) td.appendChild(v);
      else if (v !== undefined && v !== null) td.textContent = String(v);
      tr.appendChild(td);
    });
    return tr;
  }

  function stack(main, sub) {
    const d = el('div');
    d.appendChild(el('div', null, main));
    if (sub) d.appendChild(el('div', 'sub', sub));
    return d;
  }

  function card(label, value) {
    const c = el('div', 'card');
    c.appendChild(el('div', 'label', label));
    c.appendChild(el('div', 'value', value === null || value === undefined ? '—' : value));
    return c;
  }

  function rowButtons(btns) {
    const d = el('div', 'row-actions');
    btns.filter(Boolean).forEach(b => d.appendChild(b));
    return d;
  }

  function smallBtn(label, onClick) {
    const b = el('button', 'btn-plain btn-small', label);
    b.type = 'button';
    b.addEventListener('click', onClick);
    return b;
  }

  // A confirmation dialog for one write. fields: [{ name, label, type }].
  // The admin's password is always asked for; extra holds fixed body values.
  function actionDialog(action, titleKey, target, fields, extra, onDone) {
    const dlg = el('dialog', 'action-dialog');
    const form = el('form');
    form.method = 'dialog';
    form.appendChild(el('h3', null, t(titleKey)));
    if (target) {
      const p = el('p', 'sub');
      p.textContent = t('confirm_target') + ': ' + target;
      form.appendChild(p);
    }
    const inputs = {};
    const addField = (name, label, type, value) => {
      const l = el('label', null, t(label));
      const i = el('input');
      i.type = type || 'text';
      i.name = name;
      i.autocomplete = type === 'password' ? (name === 'password' ? 'current-password' : 'new-password') : 'off';
      if (value != null) i.value = value;
      l.appendChild(i);
      form.appendChild(l);
      inputs[name] = i;
    };
    (fields || []).forEach(f => addField(f.name, f.label, f.type, f.value));
    addField('password', 'field_admin_password', 'password');
    const err = el('p', 'error');
    err.hidden = true;
    form.appendChild(err);
    const btns = el('div', 'dialog-buttons');
    const cancel = el('button', 'btn-plain', t('cancel'));
    cancel.type = 'button';
    const ok = el('button', 'btn', t('confirm'));
    ok.type = 'submit';
    btns.appendChild(cancel);
    btns.appendChild(ok);
    form.appendChild(btns);
    dlg.appendChild(form);
    document.body.appendChild(dlg);
    const close = () => { dlg.close(); dlg.remove(); };
    cancel.addEventListener('click', close);
    dlg.addEventListener('cancel', () => dlg.remove());
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      err.hidden = true;
      ok.disabled = true;
      const body = Object.assign({ action: action }, extra || {});
      Object.keys(inputs).forEach(k => { body[k] = inputs[k].value; });
      try {
        const resp = await api('/admin/api/action', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'X-QRD-CSRF': CSRF },
          body: JSON.stringify(body),
        });
        close();
        if (onDone) onDone(resp); else location.reload();
      } catch (e) {
        err.textContent = e.message;
        err.hidden = !e.message;
        ok.disabled = false;
        inputs.password.value = '';
        inputs.password.focus();
      }
    });
    dlg.showModal();
    const first = (fields && fields.length) ? inputs[fields[0].name] : inputs.password;
    first.focus();
  }

  function applyI18n() {
    document.documentElement.lang = lang === 'zh' ? 'zh-CN' : 'en';
    document.querySelectorAll('[data-i18n]').forEach(e => { e.textContent = t(e.dataset.i18n); });
    const title = document.getElementById('title');
    if (title) title.textContent = t('title_' + page);
    document.title = 'QRDesk · ' + (page === 'login' ? t('console') : t('title_' + page));
    document.querySelectorAll('nav a').forEach(a => {
      if (a.dataset.nav === page) a.classList.add('active');
    });
  }

  // ---------------------------------------------------------------- login

  function initLogin() {
    const form = document.getElementById('login');
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      showError('');
      const username = document.getElementById('username').value;
      const password = document.getElementById('password').value;
      try {
        await api('/admin/api/login', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
          body: JSON.stringify({ username: username, password: password }),
        });
        location.href = '/admin/';
      } catch (e) {
        showError(e.message);
      }
    });
  }

  // ---------------------------------------------------------------- pages

  const content = () => document.getElementById('content');
  const toolbar = () => document.getElementById('toolbar');

  async function viewOverview() {
    const d = await api('/admin/api/overview');
    const c = content();
    const cards = el('div', 'cards');
    cards.appendChild(card(t('devices_online'), d.devices_online + ' / ' + d.devices_total));
    cards.appendChild(card(t('connections_today'), d.connections_today));
    cards.appendChild(card(t('alarms_24h'), d.alarms_24h));
    const un = card(t('alarms_unhandled'), d.alarms_unhandled);
    if (d.alarms_unhandled > 0) un.classList.add('card-warn');
    cards.appendChild(un);
    cards.appendChild(card(t('cert_days_left'), d.cert_days_left));
    cards.appendChild(card(t('server_version'), d.server_version));
    const up = card(t('uptime'), fmtDuration(d.uptime_secs));
    up.title = t('started_at') + ' ' + fmtTime(d.started_at);
    cards.appendChild(up);
    c.appendChild(cards);

    c.appendChild(el('h2', null, t('recent_connections')));
    c.appendChild(table(auditCols('conn'), d.recent_connections || []));

    c.appendChild(el('h2', null, t('checks')));
    if (!d.checks_warn || d.checks_warn.length === 0) {
      c.appendChild(tag(t('checks_all_ok'), 'ok'));
    } else {
      c.appendChild(el('p', 'sub', d.checks_ok + ' ' + t('checks_ok_n')));
      c.appendChild(checkTable(d.checks_warn));
    }

    c.appendChild(el('h2', null, t('version_dist')));
    c.appendChild(table([
      { k: 'col_platform', v: r => r.platform },
      { k: 'col_version', v: r => r.version },
      { k: 'col_build', v: r => r.build, cls: 'num' },
      { k: 'col_devices', v: r => r.devices, cls: 'num' },
    ], d.versions));
  }

  function updateCell(u) {
    if (!u) return '';
    const kind = u.state === 'ok' ? 'ok' : (u.state === 'failed' || u.state === 'rolled_back' ? 'warn' : 'info');
    const d = el('div');
    d.appendChild(tag(u.state + ' ' + (u.from || '?') + '→' + (u.to || '?'), kind));
    if (u.error) d.appendChild(el('div', 'sub', u.error));
    if (u.at) d.appendChild(el('div', 'sub', fmtTime(u.at)));
    return d;
  }

  async function viewDevices() {
    const bar = toolbar();
    const q = el('input');
    q.type = 'search';
    q.placeholder = t('search');
    q.value = new URLSearchParams(location.search).get('q') || '';
    const go = el('button', 'btn', t('query'));
    go.type = 'button';
    bar.appendChild(q);
    bar.appendChild(go);
    const load = async () => {
      showError('');
      const d = await api('/admin/api/devices?' + new URLSearchParams({ q: q.value }).toString());
      const c = content();
      clear(c);
      c.appendChild(table([
        { k: 'col_name', v: r => stack(r.name || r.hostname || r.id, r.name && r.hostname && r.hostname !== r.name ? r.hostname : '') },
        { k: 'col_id', v: r => r.id, cls: 'mono' },
        { k: 'col_status', v: r => r.online ? tag(t('online'), 'ok') : tag(t('offline'), 'off') },
        { k: 'col_account', v: r => r.account || '' },
        { k: 'col_platform', v: r => r.platform },
        { k: 'col_version', v: r => stack((r.version || '') + (r.build ? ' (' + r.build + ')' : ''), '') },
        { k: 'col_channel', v: r => r.channel === 'stable' ? r.channel : tag(r.channel, 'info') },
        { k: 'col_update', v: r => updateCell(r.update) },
        { k: 'col_nics', v: r => (r.macs && r.macs.length) ? stack(String(r.macs.length), r.macs.join(' ')) : String(r.nics || 0) },
        { k: 'col_last_seen', v: r => fmtTime(r.last_seen) },
        { k: 'col_last_ip', v: r => r.last_ip, cls: 'mono' },
        {
          k: 'actions', v: r => rowButtons([
            smallBtn(t('act_device_bind'), () => actionDialog('device_bind', 'act_device_bind', r.id,
              [{ name: 'user', label: 'field_user' }], { id: r.id })),
            r.account ? smallBtn(t('act_device_unbind'), () => actionDialog('device_unbind', 'act_device_unbind',
              r.id + ' · ' + r.account, [], { id: r.id })) : null,
            r.channel === 'test'
              ? smallBtn(t('act_device_channel_stable'), () => actionDialog('device_channel', 'act_device_channel_stable', r.id, [], { id: r.id, channel: 'stable' }))
              : smallBtn(t('act_device_channel_test'), () => actionDialog('device_channel', 'act_device_channel_test', r.id, [], { id: r.id, channel: 'test' })),
            smallBtn(t('act_device_macs'), () => actionDialog('device_macs', 'act_device_macs', r.id,
              [{ name: 'macs', label: 'field_macs' }], { id: r.id })),
            r.online && r.build ? smallBtn(t('act_device_update_push'), () => actionDialog('device_update_push', 'act_device_update_push',
              r.id + (r.version ? ' · ' + r.version + ' (' + r.build + ')' : ''), [], { id: r.id })) : null,
          ]),
        },
      ], d.items));
    };
    go.addEventListener('click', () => load().catch(e => showError(e.message)));
    q.addEventListener('keydown', ev => { if (ev.key === 'Enter') go.click(); });
    await load();
  }

  function infoText(info) {
    if (info === null || info === undefined) return '';
    if (typeof info === 'string') return info;
    try { return JSON.stringify(info); } catch (e) { return ''; }
  }

  function deviceCell(r) {
    if (!r.device) return t('server_self');
    return stack(r.device_name || r.device, r.device_name ? r.device : '');
  }

  function handledCell(r) {
    if (UNHANDLEABLE.indexOf(r.typ) >= 0) return '';
    if (r.handled_at) return stack(tag(t('handled'), 'ok'), (r.handled_by || '') + ' · ' + fmtTime(r.handled_at));
    return smallBtn(t('act_alarm_handle'), () => actionDialog('alarm_handle', 'act_alarm_handle',
      r.name + ' #' + r.id, [], { ids: [r.id] }));
  }

  function auditCols(kind) {
    if (kind === 'file') {
      return [
        { k: 'col_time', v: r => fmtTime(r.at) },
        { k: 'col_device', v: deviceCell },
        { k: 'col_peer', v: r => r.peer_id || '', cls: 'mono' },
        { k: 'col_type', v: r => r.typ, cls: 'num' },
        { k: 'col_path', v: r => r.path || '', cls: 'mono' },
        { k: 'col_info', v: r => infoText(r.info), cls: 'mono' },
      ];
    }
    if (kind === 'alarm') {
      return [
        { k: 'col_time', v: r => fmtTime(r.at) },
        { k: 'col_device', v: deviceCell },
        { k: 'col_alarm', v: r => stack(alarmName(r), String(r.typ)) },
        { k: 'col_info', v: r => infoText(r.info), cls: 'mono' },
        { k: 'col_handled', v: handledCell },
      ];
    }
    return [
      { k: 'col_time', v: r => fmtTime(r.start || r.auth_at) },
      { k: 'col_device', v: deviceCell },
      { k: 'col_peer', v: r => stack(r.peer_name || r.peer_id || '', r.peer_name ? r.peer_id : '') },
      { k: 'col_ip', v: r => r.ip || '', cls: 'mono' },
      { k: 'col_auth', v: r => r.auth_at ? r.auth : tag(t('refused'), 'warn') },
      { k: 'col_end', v: r => r.end ? fmtTime(r.end) : (r.auth_at ? tag(t('live'), 'info') : '') },
    ];
  }

  async function viewAudit() {
    const bar = toolbar();
    const kind = el('select');
    ['conn', 'file', 'alarm'].forEach(k => {
      const o = el('option', null, t('kind_' + k));
      o.value = k;
      kind.appendChild(o);
    });
    const dev = el('input');
    dev.placeholder = t('device_filter');
    const since = el('input');
    since.placeholder = t('since');
    const go = el('button', 'btn', t('query'));
    go.type = 'button';
    const csv = el('a', 'btn-plain', t('export_csv'));
    [kind, dev, since, go, csv].forEach(x => bar.appendChild(x));

    let next = null;
    let tbody = null;
    const more = el('button', 'btn-plain more', t('load_more'));
    more.type = 'button';

    const params = () => {
      const p = { kind: kind.value };
      if (dev.value.trim()) p.device = dev.value.trim();
      if (since.value.trim()) p.since = since.value.trim();
      return p;
    };
    const refreshCsv = () => {
      const p = new URLSearchParams(Object.assign(params(), { format: 'csv' }));
      csv.href = '/admin/api/audit?' + p.toString();
    };
    const load = async append => {
      showError('');
      const p = params();
      if (append && next !== null) p.before = String(next);
      const d = await api('/admin/api/audit?' + new URLSearchParams(p).toString());
      const cols = auditCols(p.kind);
      const c = content();
      if (!append || !tbody) {
        clear(c);
        const w = table(cols, d.items);
        c.appendChild(w);
        tbody = w.querySelector('tbody');
        c.appendChild(more);
      } else {
        d.items.forEach(r => tbody.appendChild(tableRow(cols, r)));
      }
      next = d.next;
      more.hidden = next === null || next === undefined;
    };
    [kind, dev, since].forEach(x => x.addEventListener('change', refreshCsv));
    go.addEventListener('click', () => { refreshCsv(); load(false).catch(e => showError(e.message)); });
    more.addEventListener('click', () => load(true).catch(e => showError(e.message)));
    kind.addEventListener('change', () => go.click());
    refreshCsv();
    await load(false);
  }

  async function viewUsers() {
    const add = el('button', 'btn', t('act_user_create'));
    add.type = 'button';
    add.addEventListener('click', () => actionDialog('user_create', 'act_user_create', '',
      [{ name: 'name', label: 'field_name' }, { name: 'new_password', label: 'field_new_password', type: 'password' }], {}));
    toolbar().appendChild(add);
    const d = await api('/admin/api/users');
    content().appendChild(table([
      { k: 'col_account', v: r => r.name },
      { k: 'col_admin', v: r => r.is_admin ? tag(t('yes'), 'info') : t('no') },
      { k: 'col_status', v: r => r.enabled ? tag(t('enabled'), 'ok') : tag(t('disabled'), 'off') },
      { k: 'col_devices', v: r => r.devices, cls: 'num' },
      { k: 'col_logins', v: r => r.active_logins, cls: 'num' },
      { k: 'col_web', v: r => r.web_sessions, cls: 'num' },
      {
        k: 'col_login_list', v: r => {
          if (!r.logins.length) return '';
          const ul = el('ul', 'list');
          r.logins.forEach(l => {
            const li = el('li', 'mono', l.id + ' · ' + t('kind_' + l.kind) + ' · ' + (l.device || '') + ' · ' + l.created);
            ul.appendChild(li);
          });
          return ul;
        },
      },
      { k: 'col_channels', v: r => r.channels.map(c => c.kind + (c.host ? ' (' + c.host + ')' : '')).join(', ') },
      {
        k: 'actions', v: r => rowButtons([
          smallBtn(t('act_user_passwd'), () => actionDialog('user_passwd', 'act_user_passwd', r.name,
            [{ name: 'new_password', label: 'field_new_password', type: 'password' }], { name: r.name })),
          r.enabled
            ? smallBtn(t('act_user_disable'), () => actionDialog('user_disable', 'act_user_disable', r.name, [], { name: r.name }))
            : smallBtn(t('act_user_enable'), () => actionDialog('user_enable', 'act_user_enable', r.name, [], { name: r.name })),
        ]),
      },
    ], d.items));
  }

  async function viewReleases() {
    const d = await api('/admin/api/releases');
    const c = content();
    const cards = el('div', 'cards');
    cards.appendChild(card(t('distribution'), d.distribution ? t('on') : t('off')));
    cards.appendChild(card(t('test_devices'), d.test_devices));
    c.appendChild(cards);
    // Renewal reminder: the release devices are offered, signed 150+ days ago
    // (clients refuse a manifest older than 180 days).
    (d.renewal || []).forEach(r => {
      const msg = t(r.expired ? 'renew_expired' : 'renew_due')
        .replace('{platform}', r.platform).replace('{build}', r.build)
        .replace('{channel}', r.channel).replace('{days}', r.age_days)
        .replace('{left}', r.days_left);
      c.appendChild(el('p', 'error', msg));
    });
    c.appendChild(uploadForm(d.upload || {}, d.upload_max));
    c.appendChild(el('h2', null, t('title_releases')));
    c.appendChild(table([
      { k: 'col_platform', v: r => r.platform },
      { k: 'col_build', v: r => r.build, cls: 'num' },
      { k: 'col_version', v: r => r.version },
      { k: 'col_channel', v: r => r.channel === 'stable' ? r.channel : tag(r.channel, 'info') },
      { k: 'col_state', v: r => r.state === 'active' ? tag(r.state, 'ok') : tag(r.state, 'off') },
      { k: 'col_size', v: r => fmtBytes(r.size), cls: 'num' },
      { k: 'col_created', v: r => fmtTime(r.created) },
      {
        k: 'col_signed', v: r => {
          if (!r.issued_at) return '';
          const when = fmtTime(r.issued_at);
          if (!r.renew) return when;
          const box = el('span');
          box.appendChild(document.createTextNode(when + ' '));
          box.appendChild(tag(t(r.renew === 'expired' ? 'renew_tag_expired' : 'renew_tag_due'), 'warn'));
          return box;
        },
      },
      { k: 'col_installed', v: r => r.installed, cls: 'num' },
      { k: 'col_file', v: r => r.file, cls: 'mono' },
      { k: 'col_sha', v: r => r.sha256, cls: 'mono' },
      {
        k: 'actions', v: r => {
          if (r.state !== 'active') return '';
          const tgt = r.platform + ' build ' + r.build;
          const ex = { platform: r.platform, build: r.build };
          return rowButtons([
            r.channel === 'test' ? smallBtn(t('act_release_promote'), () => actionDialog('release_promote', 'act_release_promote', tgt, [], ex)) : null,
            smallBtn(t('act_release_withdraw'), () => actionDialog('release_withdraw', 'act_release_withdraw', tgt, [], ex)),
          ]);
        },
      },
    ], d.items));
  }

  // Release upload: manifest.json + manifest.sig + installer, checked by the
  // server against its release public key, then published like `release add`.
  function uploadForm(st, max) {
    const box = el('section', 'upload');
    box.appendChild(el('h2', null, t('upload_title')));
    if (!st.enabled) {
      box.appendChild(el('p', 'sub', t('upload_disabled_' + (st.reason || 'no_pubkey'))));
      return box;
    }
    box.appendChild(el('p', 'sub', t('upload_note') + (max ? ' (≤ ' + fmtBytes(max) + ')' : '')));
    const form = el('form', 'upload-form');
    const field = (label, type, accept) => {
      const l = el('label', null, t(label));
      const i = el('input');
      i.type = type;
      if (accept) i.accept = accept;
      if (type === 'password') i.autocomplete = 'current-password';
      l.appendChild(i);
      form.appendChild(l);
      return i;
    };
    const man = field('field_manifest', 'file', '.json,application/json');
    const sig = field('field_sig', 'file', '.sig');
    const inst = field('field_installer', 'file');
    const pw = field('field_admin_password', 'password');
    const err = el('p', 'error');
    err.hidden = true;
    const okMsg = el('p', 'sub');
    const btn = el('button', 'btn', t('upload_go'));
    btn.type = 'submit';
    form.appendChild(btn);
    form.appendChild(err);
    form.appendChild(okMsg);
    box.appendChild(form);
    form.addEventListener('submit', async ev => {
      ev.preventDefault();
      err.hidden = true;
      okMsg.textContent = '';
      const mf = man.files[0], sf = sig.files[0], fi = inst.files[0];
      if (!mf || !sf || !fi || !pw.value) {
        err.textContent = t('upload_missing');
        err.hidden = false;
        return;
      }
      btn.disabled = true;
      okMsg.textContent = t('uploading');
      try {
        const manifest = new Uint8Array(await mf.arrayBuffer());
        const sigText = (await sf.text()).trim();
        const r = await api('/admin/api/release/upload', {
          method: 'POST',
          headers: {
            Accept: 'application/json',
            'Content-Type': 'application/octet-stream',
            'X-QRD-CSRF': CSRF,
            'X-QRD-Password': b64(new TextEncoder().encode(pw.value)),
            'X-QRD-Manifest': b64(manifest),
            'X-QRD-Sig': sigText,
          },
          body: fi,
        });
        okMsg.textContent = r.message || t('upload_done');
        setTimeout(() => location.reload(), 1500);
      } catch (e) {
        okMsg.textContent = '';
        err.textContent = e.message;
        err.hidden = !e.message;
        btn.disabled = false;
      }
      pw.value = '';
    });
    return box;
  }

  function checkTable(rows) {
    return table([
      { k: 'col_item', v: r => t('item_' + r.item) },
      { k: 'col_status', v: r => r.ok ? tag(t('ok'), 'ok') : tag(t('warn'), 'warn') },
      { k: 'col_detail', v: r => r.detail, cls: 'mono' },
    ], rows);
  }

  async function viewHealth() {
    const d = await api('/admin/api/health');
    const c = content();
    c.appendChild(checkTable(d.checks));

    c.appendChild(el('h2', null, t('ports')));
    const p = d.ports;
    c.appendChild(table([
      { k: 'col_item', v: r => t(r[0]) },
      { k: 'col_detail', v: r => r[1], cls: 'mono' },
    ], [
      ['port_rendezvous', String(p.rendezvous)],
      ['port_relay', String(p.relay)],
      ['port_plain_api', p.plain_api + ' (' + p.plain_api_mode + ')'],
      ['port_tls_api', String(p.tls_api)],
    ]));

    c.appendChild(el('h2', null, t('switches')));
    c.appendChild(table([
      { k: 'col_item', v: r => r[0], cls: 'mono' },
      { k: 'col_detail', v: r => String(r[1]), cls: 'mono' },
    ], Object.keys(d.switches).map(k => [k, d.switches[k]])));

    // Cluster mirror (doc 17 §3.2).
    const cl = d.cluster || {};
    c.appendChild(el('h2', null, t('cluster')));
    if (!cl.peer) {
      c.appendChild(el('p', 'sub', t('cluster_off')));
    } else {
      const ago = ms => ms ? fmtTime(ms) : '—';
      c.appendChild(table([
        { k: 'col_item', v: r => t(r[0]) },
        { k: 'col_detail', v: r => r[1], cls: 'mono' },
      ], [
        ['cluster_role', t('cluster_role_' + cl.role)],
        ['cluster_peer', cl.peer],
        ['cluster_state', t('cluster_state_' + cl.state) + (cl.fails ? ' (' + cl.fails + ')' : '')],
        ['cluster_last_ok', ago(cl.last_ok)],
        ['cluster_last_change', ago(cl.last_change)],
        ['cluster_applied', String(cl.applied || 0)],
        ['cluster_snapshot', ago(cl.snapshot)],
        ['cluster_conflicts', String(cl.conflicts || 0)],
        ['cluster_inbound', ago(cl.inbound)],
        ['cluster_log', (cl.log_rows === null || cl.log_rows === undefined) ? '—' : cl.log_rows + ' / #' + cl.log_last],
      ]));
      if (cl.last_error && cl.state !== 'ok') c.appendChild(el('p', 'error', cl.last_error));
    }

    c.appendChild(el('h2', null, t('latest_backup')));
    if (d.backup) {
      c.appendChild(el('p', 'mono', d.backup.file + ' · ' + fmtTime(d.backup.at) + ' · ' + fmtBytes(d.backup.size)));
    } else {
      c.appendChild(el('p', 'sub', t('no_backup')));
    }
    c.appendChild(el('p', 'sub', t('backup_dir') + ': ' + d.backup_dir));
  }

  // ---------------------------------------------------------------- DDNS (doc 17 §5.1)

  function labeled(labelKey, input, hintText) {
    const l = el('label', 'field');
    l.appendChild(el('span', 'field-label', t(labelKey)));
    l.appendChild(input);
    if (hintText) l.appendChild(el('span', 'sub', hintText));
    return l;
  }

  function inputEl(type, value) {
    const i = el('input');
    i.type = type || 'text';
    if (type === 'checkbox') i.checked = !!value;
    else i.value = value === undefined || value === null ? '' : String(value);
    i.autocomplete = 'off';
    return i;
  }

  function textareaEl(lines, rows) {
    const a = el('textarea');
    a.rows = rows || 3;
    a.value = (lines || []).join('\n');
    a.spellcheck = false;
    return a;
  }

  function selectEl(options, value) {
    const s = el('select');
    options.forEach(o => {
      const op = el('option', null, o.label);
      op.value = o.value;
      if (String(o.value) === String(value)) op.selected = true;
      s.appendChild(op);
    });
    return s;
  }

  function radios(name, options, value, onChange) {
    const d = el('div', 'radios');
    options.forEach(o => {
      const l = el('label', 'radio');
      const i = el('input');
      i.type = 'radio';
      i.name = name;
      i.value = o.value;
      i.checked = o.value === value;
      i.addEventListener('change', () => onChange && onChange(o.value));
      l.appendChild(i);
      l.appendChild(document.createTextNode(' ' + o.label));
      d.appendChild(l);
    });
    d.value = () => { const c = d.querySelector('input:checked'); return c ? c.value : ''; };
    return d;
  }

  function section(titleKey) {
    const c = el('div', 'form-card');
    c.appendChild(el('h2', null, t(titleKey)));
    return c;
  }

  function lines(text) {
    return text.split(/[\n,]/).map(s => s.trim()).filter(Boolean);
  }

  // Which address a selection rule picks from the ranked candidates.
  function pickPreview(ranked, rule) {
    rule = (rule || '').trim();
    if (!ranked || !ranked.length) return null;
    if (!rule) return ranked[0];
    if (rule[0] === '@') {
      const n = parseInt(rule.slice(1), 10);
      return n >= 1 ? (ranked[n - 1] || null) : null;
    }
    try {
      const re = new RegExp(rule);
      return ranked.find(a => re.test(a)) || null;
    } catch (e) {
      return null;
    }
  }

  function ms(v) {
    return v ? fmtTime(new Date(v).toISOString()) : '—';
  }

  function verdict(v, yesKey, noKey, unknownKey) {
    if (v === true) return tag(t(yesKey), 'ok');
    if (v === false) return tag(t(noKey), 'warn');
    return tag(t(unknownKey), 'off');
  }

  function familyCard(f, fam, ifs, defaults) {
    const c = section(f === 6 ? 'ddns_v6' : 'ddns_v4');
    const enable = inputEl('checkbox', fam.enable);
    const en = el('label', 'check');
    en.appendChild(enable);
    en.appendChild(document.createTextNode(' ' + t('ddns_enable_family')));
    c.appendChild(en);
    const ifaceNames = f === 6 ? (ifs.v6 || []).map(i => i.iface) : Array.from(new Set((ifs.v4 || []).map(i => i.iface)));
    const ifaceSel = selectEl([{ value: '', label: t('ddns_any_iface') }].concat(ifaceNames.map(n => ({ value: n, label: n }))), fam.iface);
    const urls = textareaEl(fam.urls, 3);
    const ifBox = el('div');
    const urlBox = el('div');
    const get = radios('get' + f, [{ value: 'iface', label: t('ddns_get_iface') }, { value: 'url', label: t('ddns_get_url') }], fam.get, v => show(v));
    c.appendChild(labeled('ddns_get', get));
    ifBox.appendChild(labeled('ddns_iface', ifaceSel));
    const addrList = el('div', 'addr-list');
    ifBox.appendChild(addrList);
    let rule = null;
    let preview = null;
    if (f === 6) {
      rule = inputEl('text', fam.select);
      rule.placeholder = t('ddns_select_auto');
      preview = el('span', 'sub');
      ifBox.appendChild(labeled('ddns_select', rule, t('ddns_select_hint')));
      ifBox.appendChild(preview);
    }
    urlBox.appendChild(labeled('ddns_urls', urls, t(f === 6 ? 'ddns_urls_hint' : 'ddns_urls_hint4')));
    c.appendChild(ifBox);
    c.appendChild(urlBox);
    const doms = textareaEl(fam.domains, 3);
    doms.placeholder = 'rd.example.com\nrd:example.com';
    c.appendChild(labeled('ddns_domains', doms, t('ddns_domains_hint')));

    function refreshAddrs() {
      clear(addrList);
      const name = ifaceSel.value;
      if (f === 6) {
        (ifs.v6 || []).filter(i => !name || i.iface === name).forEach(i => {
          i.addrs.forEach(a => {
            const row = el('div', 'mono');
            row.appendChild(document.createTextNode(i.iface + '  ' + a.ip + '/' + a.prefix + '  '));
            row.appendChild(tag(t('kind_' + a.kind), a.usable ? 'ok' : 'off'));
            addrList.appendChild(row);
          });
        });
        const ranked = name ? (ifs.ranked || {})[name] : ifs.ranked_any;
        const p = pickPreview(ranked, rule.value);
        preview.textContent = p ? t('ddns_will_pick') + ' ' + p : t('ddns_picks_none');
      } else {
        (ifs.v4 || []).filter(i => !name || i.iface === name).forEach(i => {
          const row = el('div', 'mono');
          row.appendChild(document.createTextNode(i.iface + '  ' + i.ip + '  '));
          row.appendChild(tag(t(i.public ? 'v4_public' : 'v4_private'), i.public ? 'ok' : 'off'));
          addrList.appendChild(row);
        });
      }
    }
    function show(v) {
      ifBox.hidden = v !== 'iface';
      urlBox.hidden = v !== 'url' && f === 4;
      // IPv6 from an interface still uses the echo URLs for the outbound check.
      if (f === 6) urlBox.hidden = false;
    }
    ifaceSel.addEventListener('change', refreshAddrs);
    if (rule) rule.addEventListener('input', refreshAddrs);
    refreshAddrs();
    show(fam.get);
    c.read = () => ({
      enable: enable.checked, get: get.value(), iface: ifaceSel.value,
      urls: lines(urls.value), select: rule ? rule.value.trim() : '', domains: lines(doms.value),
    });
    void defaults;
    return c;
  }

  function statusCard(item) {
    const c = section('ddns_status');
    if (!item || !item.id) {
      c.appendChild(el('p', 'sub', t('ddns_not_saved')));
      return c;
    }
    [4, 6].forEach(f => {
      const s = item.state['v' + f];
      const fam = item['v' + f];
      if (!fam.enable || !fam.domains.length) return;
      const h = el('h3', null, 'IPv' + f);
      c.appendChild(h);
      const meta = el('div', 'status-meta');
      meta.appendChild(stack(t('ddns_local_ip'), s.last_ip || '—'));
      meta.appendChild(stack(t('ddns_last_check'), ms(s.last_check)));
      meta.appendChild(stack(t('ddns_last_update'), ms(s.last_update)));
      meta.appendChild(stack(t('ddns_fails'), String(s.fail_count)));
      if (f === 6) {
        const v = el('div');
        v.appendChild(verdict(s.out_ok, 'ddns_out_ok', 'ddns_out_fail', 'ddns_out_unknown'));
        v.appendChild(document.createTextNode(' '));
        v.appendChild(verdict(s.in_ok, 'ddns_in_ok', 'ddns_in_fail', 'ddns_in_unknown'));
        meta.appendChild(v);
      }
      c.appendChild(meta);
      const r = s.result || {};
      if (r.msg) c.appendChild(el('p', 'error', r.msg));
      c.appendChild(table([
        { k: 'col_domain', v: d => d.domain, cls: 'mono' },
        { k: 'col_dns', v: d => d.dns || '', cls: 'mono' },
        {
          k: 'col_match', v: d => d.status === 'error' ? tag(t('ddns_st_error'), 'warn')
            : (d.dns && d.dns === s.last_ip ? tag('✓ ' + t('ddns_st_' + d.status), 'ok') : tag(t('ddns_st_' + d.status), 'info')),
        },
        { k: 'col_detail', v: d => d.msg || '' },
      ], r.domains || []));
    });
    return c;
  }

  async function viewDdns() {
    const [d, ifs] = await Promise.all([api('/admin/api/ddns'), api('/admin/api/ifaces')]);
    const items = d.items || [];
    const params = new URLSearchParams(location.search);
    let cur = items.find(i => String(i.id) === params.get('id')) || items[0] || null;
    const bar = toolbar();
    const pick = selectEl(items.map(i => ({ value: i.id, label: i.name + (i.enabled ? '' : ' (' + t('disabled') + ')') })), cur ? cur.id : '');
    pick.addEventListener('change', () => { location.search = '?id=' + pick.value; });
    if (items.length) bar.appendChild(pick);
    const newBtn = el('button', 'btn-plain', t('ddns_new'));
    newBtn.type = 'button';
    newBtn.addEventListener('click', () => { cur = null; render(null); });
    bar.appendChild(newBtn);
    if (cur) {
      bar.appendChild(smallBtn(t('ddns_rename'), () => actionDialog('ddns_rename', 'ddns_rename', cur.name,
        [{ name: 'new_name', label: 'ddns_name' }], { id: cur.id })));
      bar.appendChild(smallBtn(t('ddns_remove'), () => actionDialog('ddns_remove', 'ddns_remove', cur.name, [], { id: cur.id },
        () => { location.search = ''; })));
      bar.appendChild(smallBtn(t('ddns_test'), () => actionDialog('ddns_test', 'ddns_test', cur.name, [], { id: cur.id }, r => {
        showResult(r && r.lines ? r.lines : [], r && r.test_ok);
      })));
      bar.appendChild(smallBtn(t('ddns_update_now'), () => actionDialog('ddns_update_now', 'ddns_update_now', cur.name, [], { id: cur.id })));
    }
    const result = el('div', 'test-result');
    result.hidden = true;
    function showResult(ls, ok) {
      clear(result);
      result.hidden = false;
      result.appendChild(el('h3', null, t(ok ? 'ddns_test_ok' : 'ddns_test_fail')));
      ls.forEach(l => result.appendChild(el('div', 'mono', l)));
    }

    function render(item) {
      const c = content();
      clear(c);
      c.appendChild(result);
      const it = item || {
        id: 0, name: '', enabled: true, provider: (d.providers[0] || {}).id, access_id: '', ttl: 0,
        interval_s: 60, compare_every: 30,
        v4: { enable: false, get: 'url', iface: '', urls: d.default_urls.v4, select: '', domains: [] },
        v6: { enable: true, get: 'iface', iface: '', urls: d.default_urls.v6, select: '', domains: [] },
      };
      const grid = el('div', 'form-grid');
      // provider
      const pc = section('ddns_provider');
      const name = inputEl('text', it.name);
      name.placeholder = t('ddns_name_ph');
      name.maxLength = 64;
      pc.appendChild(labeled('ddns_name', name));
      const prov = radios('provider', d.providers.map(p => ({ value: p.id, label: p.name + (p.experimental ? ' (' + t('experimental') + ')' : '') })), it.provider);
      pc.appendChild(labeled('ddns_provider', prov));
      const aid = inputEl('text', it.access_id);
      pc.appendChild(labeled('ddns_access_id', aid));
      const sec = inputEl('password', '');
      sec.autocomplete = 'new-password';
      sec.name = 'ddns-provider-secret';
      // Browsers fill saved login passwords into password fields; a read-only
      // field until it is focused is left alone.
      sec.readOnly = true;
      sec.addEventListener('focus', () => { sec.readOnly = false; });
      sec.placeholder = it.secret_hint ? t('ddns_secret_set') + ' …' + it.secret_hint : t('ddns_secret_unset');
      pc.appendChild(labeled('ddns_secret', sec, t('ddns_secret_hint')));
      const ttl = selectEl(d.ttls.map(v => ({ value: v, label: v === 0 ? t('ddns_ttl_auto') : (v < 3600 ? (v / 60) + ' ' + t('unit_min') : (v / 3600) + ' ' + t('unit_hour')) })), it.ttl);
      pc.appendChild(labeled('ddns_ttl', ttl));
      const enabled = inputEl('checkbox', it.enabled);
      const enl = el('label', 'check');
      enl.appendChild(enabled);
      enl.appendChild(document.createTextNode(' ' + t('ddns_enabled')));
      pc.appendChild(enl);
      grid.appendChild(pc);
      const v4 = familyCard(4, it.v4, ifs, d.default_urls.v4);
      const v6 = familyCard(6, it.v6, ifs, d.default_urls.v6);
      grid.appendChild(v6);
      grid.appendChild(v4);
      const oc = section('ddns_other');
      const iv = inputEl('number', it.interval_s);
      iv.min = 30; iv.max = 600;
      oc.appendChild(labeled('ddns_interval', iv, t('ddns_interval_hint')));
      const ce = inputEl('number', it.compare_every);
      ce.min = 1; ce.max = 1000;
      oc.appendChild(labeled('ddns_compare', ce, t('ddns_compare_hint')));
      grid.appendChild(oc);
      c.appendChild(grid);
      const save = el('button', 'btn', t('save'));
      const saveErr = el('span', 'error save-err');
      save.type = 'button';
      save.addEventListener('click', () => {
        const cfg = {
          id: it.id, name: name.value.trim(), enabled: enabled.checked, provider: prov.value(),
          access_id: aid.value.trim(), ttl: parseInt(ttl.value, 10), v4: v4.read(), v6: v6.read(),
          interval_s: parseInt(iv.value, 10), compare_every: parseInt(ce.value, 10),
        };
        // Check what needs no server before asking for the password.
        if (!cfg.name) {
          saveErr.textContent = t('err_bad_ddns_name');
          name.focus();
          name.scrollIntoView({ block: 'center' });
          return;
        }
        if (!cfg.v4.domains.length && !cfg.v6.domains.length && !confirm(t('ddns_no_domains'))) return;
        saveErr.textContent = '';
        const extra = { config: cfg };
        if (sec.value) extra.secret = sec.value;
        actionDialog('ddns_save', 'ddns_save', cfg.name, [], extra, () => {
          location.reload();
        });
      });
      const saveBar = el('div', 'save-bar');
      saveBar.appendChild(save);
      saveBar.appendChild(saveErr);
      c.appendChild(saveBar);
      c.appendChild(statusCard(item));
      const logs = section('ddns_logs');
      const logBox = el('div', 'log-box');
      logs.appendChild(logBox);
      c.appendChild(logs);
      async function loadLogs() {
        try {
          const l = await api('/admin/api/ddns/logs');
          clear(logBox);
          const rows = (l.items || []).slice().reverse();
          if (!rows.length) logBox.appendChild(el('div', 'empty', t('none')));
          rows.forEach(r => {
            const row = el('div', 'mono log-' + r.level);
            row.textContent = fmtTime(r.at) + '  ' + r.name + '  IPv' + r.family + '  ' + r.msg;
            logBox.appendChild(row);
          });
        } catch (e) { /* keep the old lines */ }
      }
      loadLogs();
      if (!window.__ddnsLogTimer) window.__ddnsLogTimer = setInterval(loadLogs, 5000);
    }
    render(cur);
  }

  // ---------------------------------------------------------------- settings: whitelist (§5.3)

  // ---------------------------------------------------------------- relays

  async function viewRelays() {
    const d = await api('/admin/api/relays');
    const c = content();
    const s = section('relays_title');
    s.appendChild(el('p', 'sub', t('relays_note')));
    const add = el('button', 'btn', t('relay_add'));
    add.type = 'button';
    add.addEventListener('click', () => actionDialog('relay_add', 'relay_add', '',
      [{ name: 'name', label: 'relay_name' }, { name: 'addr', label: 'relay_addr' }], {}));
    s.appendChild(add);
    const testOut = el('div', 'relay-test');
    const showTest = (label, r) => {
      testOut.textContent = '';
      const line = r.tcp_ms != null
        ? t('relay_test_ok').replace('{ms}', r.tcp_ms) + ' ' + (r.udp_ok ? t('relay_udp_ok') : t('relay_udp_no'))
        : t('relay_test_fail');
      testOut.appendChild(el('p', r.tcp_ms != null ? null : 'error', label + ': ' + line));
    };
    const health = r => {
      if (!r.enabled) return tag(t('relay_disabled'), 'off');
      if (r.tcp_ok === true) return tag(t('relay_up') + (r.tcp_ms != null ? ' ' + r.tcp_ms + ' ms' : ''), 'ok');
      if (r.tcp_ok === false) return tag(t('relay_down'), 'warn');
      return tag(t('relay_unchecked'), 'off');
    };
    const showToken = (name, tok, serverKey) => {
      testOut.textContent = '';
      testOut.appendChild(el('h3', null, t('relay_token_title').replace('{name}', name)));
      testOut.appendChild(el('p', 'sub', t('relay_token_note')));
      const pre = el('pre', 'mono token-box');
      // b47 (doc 22): with QRD_RELAY_SERVER_KEY the relay also accepts this
      // server's key-bound certificate, so the address may be an IP.
      const ipHost = /^[\d.]+$|^\[/.test(location.hostname);
      if (ipHost) testOut.appendChild(el('p', 'sub', t('relay_token_ip_note')));
      let lines = '[Service]\nEnvironment=QRD_RELAY_REGISTER=' + location.origin +
        '\nEnvironment=QRD_RELAY_TOKEN=' + tok;
      if (serverKey) lines += '\nEnvironment=QRD_RELAY_SERVER_KEY=' + serverKey;
      if (!ipHost) lines += '\nEnvironment=QRD_RELAY_CA=/home/QRDServer/tls/fullchain.pem';
      pre.textContent = lines;
      testOut.appendChild(pre);
    };
    const reg = r => {
      if (r.source === 'cli') return '—';
      if (r.registered) {
        const bits = [r.version || '', r.sessions != null ? t('relay_sessions').replace('{n}', r.sessions) : '',
          r.mbps != null ? r.mbps + ' Mbit/s' : ''].filter(x => x);
        const w = el('span');
        w.appendChild(tag(t('relay_registered'), 'ok'));
        w.appendChild(el('span', 'sub', ' ' + bits.join(' · ')));
        return w;
      }
      return r.has_token ? tag(t('relay_not_reported'), 'warn') : el('span', 'sub', t('relay_no_token'));
    };
    const addrCell = r => {
      if (r.addr !== 'auto') return r.addr;
      return 'auto → ' + (r.current_addr || t('relay_no_addr'));
    };
    const udp = r => r.udp_ok === true ? tag(t('relay_udp_yes'), 'ok') : (r.udp_ok === false ? tag(t('relay_udp_none'), 'off') : '—');
    s.appendChild(table([
      { k: 'relay_name', v: r => r.name },
      { k: 'relay_col_addr', v: addrCell, cls: 'mono' },
      { k: 'relay_source', v: r => r.source === 'cli' ? tag(t('relay_src_cli'), 'info') : t('relay_src_db') },
      { k: 'col_status', v: health },
      { k: 'relay_udp', v: udp },
      { k: 'relay_rotation', v: r => r.in_rotation ? t('yes') : t('no') },
      { k: 'relay_reg', v: reg },
      { k: 'relay_checked', v: r => r.tcp_at ? fmtTime(r.tcp_at) : '—' },
      {
        k: 'actions', v: r => {
          if (r.source === 'cli') return el('span', 'sub', t('relay_cli_hint'));
          const b = [
            smallBtn(t('relay_test'), () => actionDialog('relay_test', 'relay_test', r.name, [], { id: r.id }, resp => showTest(r.name, resp))),
            smallBtn(t('relay_edit'), () => actionDialog('relay_edit', 'relay_edit', r.name,
              [{ name: 'name', label: 'relay_name', value: r.name }, { name: 'addr', label: 'relay_addr', value: r.addr }], { id: r.id })),
            smallBtn(t(r.has_token ? 'relay_token_new' : 'relay_token'), () => actionDialog('relay_token', r.has_token ? 'relay_token_new' : 'relay_token', r.name, [], { id: r.id }, resp => showToken(r.name, resp.token, resp.server_key))),
            smallBtn(t(r.enabled ? 'relay_disable' : 'relay_enable'), () => actionDialog(r.enabled ? 'relay_disable' : 'relay_enable', r.enabled ? 'relay_disable' : 'relay_enable', r.name, [], { id: r.id })),
            smallBtn(t('relay_remove'), () => actionDialog('relay_remove', 'relay_remove', r.name, [], { id: r.id })),
          ];
          if (r.has_token) b.splice(3, 0, smallBtn(t('relay_token_clear'), () => actionDialog('relay_token_clear', 'relay_token_clear', r.name, [], { id: r.id })));
          return rowButtons(b);
        },
      },
    ], d.items));
    s.appendChild(testOut);
    c.appendChild(s);
    await idServersSection(c);
  }

  // S6b (doc 17 §3.3): backup ID servers handed to clients in the signed caps.
  async function idServersSection(c) {
    const d = await api('/admin/api/idsrv');
    const s = section('idsrv_title');
    s.appendChild(el('p', 'sub', t('idsrv_note')));
    const ro = d.role === 'backup';
    if (ro) s.appendChild(el('p', 'sub', t('backup_readonly_note')));
    else {
      const add = el('button', 'btn', t('idsrv_add'));
      add.type = 'button';
      add.addEventListener('click', () => actionDialog('idsrv_add', 'idsrv_add', '',
        [{ name: 'name', label: 'relay_name' }, { name: 'addr', label: 'idsrv_addr' }, { name: 'api', label: 'idsrv_api' }], {}));
      s.appendChild(add);
    }
    s.appendChild(table([
      { k: 'relay_name', v: r => r.name },
      { k: 'idsrv_addr', v: r => r.addr, cls: 'mono' },
      { k: 'idsrv_api', v: r => r.api, cls: 'mono' },
      { k: 'col_status', v: r => r.enabled ? tag(t('idsrv_on'), 'ok') : tag(t('relay_disabled'), 'off') },
      {
        k: 'actions', v: r => ro ? '—' : rowButtons([
          smallBtn(t('relay_edit'), () => actionDialog('idsrv_edit', 'idsrv_edit', r.name,
            [{ name: 'name', label: 'relay_name', value: r.name }, { name: 'addr', label: 'idsrv_addr', value: r.addr },
              { name: 'api', label: 'idsrv_api', value: r.api_set }], { id: r.id })),
          smallBtn(t(r.enabled ? 'relay_disable' : 'relay_enable'), () => actionDialog(r.enabled ? 'idsrv_disable' : 'idsrv_enable', r.enabled ? 'relay_disable' : 'relay_enable', r.name, [], { id: r.id })),
          smallBtn(t('relay_remove'), () => actionDialog('idsrv_remove', 'relay_remove', r.name, [], { id: r.id })),
        ]),
      },
    ], d.items));
    c.appendChild(s);
  }

  async function viewSettings() {
    const d = await api('/admin/api/allow');
    const c = content();
    const s = section('allow_title');
    s.appendChild(el('p', 'sub', t('allow_note')));
    s.appendChild(el('p', 'sub', t('allow_you') + ' ' + d.you));
    const add = el('button', 'btn', t('allow_add'));
    add.type = 'button';
    add.addEventListener('click', () => actionDialog('allow_add', 'allow_add', '',
      [{ name: 'cidr', label: 'field_cidr' }, { name: 'note', label: 'field_note' }], {}));
    s.appendChild(add);
    s.appendChild(table([
      { k: 'col_cidr', v: r => r.cidr, cls: 'mono' },
      { k: 'col_note', v: r => r.note },
      { k: 'col_created', v: r => fmtTime(r.created) },
      { k: 'actions', v: r => rowButtons([smallBtn(t('allow_remove'), () => actionDialog('allow_remove', 'allow_remove', r.cidr, [], { cidr: r.cidr }))]) },
    ], d.items));
    s.appendChild(el('h3', null, t('allow_env')));
    s.appendChild(el('p', 'mono', d.env.join(', ') || '—'));
    s.appendChild(el('p', 'sub', t('allow_lan_ranges') + ' ' + d.lan_ranges.join(', ')));
    c.appendChild(s);
  }

  const views = {
    overview: viewOverview,
    devices: viewDevices,
    audit: viewAudit,
    users: viewUsers,
    releases: viewReleases,
    relays: viewRelays,
    ddns: viewDdns,
    settings: viewSettings,
    health: viewHealth,
  };

  async function initShell() {
    document.getElementById('logout').addEventListener('click', async () => {
      try { await fetch('/admin/api/logout', { method: 'POST', credentials: 'same-origin', headers: { 'X-QRD-CSRF': CSRF } }); } catch (e) { /* signed out anyway */ }
      location.href = '/admin/login';
    });
    try {
      const me = await api('/admin/api/me');
      document.getElementById('who').textContent = me.name;
      CSRF = me.csrf || '';
      if (me.role === 'backup') {
        // S6b: say so on every page; primary-only writes answer backup_readonly.
        document.getElementById('who').textContent = me.name + ' · ' + t('backup_badge');
      }
      const v = views[page];
      if (v) await v();
    } catch (e) {
      if (e.message) showError(e.message);
    }
  }

  async function start() {
    try {
      const r = await fetch('/admin/static/i18n.json', { credentials: 'same-origin' });
      const all = await r.json();
      T = all[lang] || all.zh || {};
    } catch (e) {
      T = {};
    }
    applyI18n();
    if (page === 'login') initLogin();
    else initShell();
  }

  start();
})();
